//! Versioned State Fabric: compaction governor + streaming
//! snapshot / restart over [`crate::bank_accounts`].
//!
//! In simple words: the bank index remembers every version of
//! every account on every fork. That history is useful until the
//! root advances, then it is dead weight. This module is the
//! layer that (a) decides *when* pruning that history is worth
//! its cost, without ever deciding *which* slot is rooted —
//! that is a consensus decision supplied by the caller — and
//! (b) streams a frozen bank's live state out as bounded,
//! hash-chained frames and restarts a fresh bank index from
//! those frames, refusing to restart from anything that is not
//! pinned to a consensus-trusted bank hash + manifest hash.
//!
//! Example: banks 0 (rooted) -> 1 -> 2 -> 3 freeze in turn while
//! a fork 2' also exists. Index entries grow past the governor's
//! trigger. Consensus roots slot 2 and hands the governor that
//! candidate; the governor checks pressure and its per-step work
//! budget, then prunes everything at/below 2 except the one
//! rooted entry per live account and discards fork 2'. A
//! snapshot of slot 3 streams as header + manifest chunks + one
//! frame per account + trailer; a receiver verifies each frame
//! against the manifest as it arrives and only restarts when
//! the stream is complete *and* its trust label is pinned to
//! exactly the hashes the operator supplied out of band.
//!
//! # What this module is
//!
//! * [`Sha256BankHasher`]: the production [`BankHasher`] adapter
//!   (domain-separated SHA-256 via [`crate::hash::hash_domain`]).
//!   `bank_accounts` deliberately ships no hasher; this is the
//!   wiring. Every fabric operation assumes banks were frozen
//!   under this hasher — a bank frozen under another hasher
//!   fails verification here instead of being silently trusted.
//! * [`StateFabric`] + [`GovernorConfig`]: pressure measurement
//!   (index entries, banks, root distance, in permille of the
//!   configured caps) and governed compaction. Governed latency
//!   means the monolithic rooted prune only runs when its
//!   deterministic work estimate fits the per-step budget, or
//!   when pressure is critical (flagged `over_budget` in the
//!   outcome, never hidden). The governor never invents a root:
//!   no consensus candidate, no compaction, however high the
//!   pressure. That is fail-closed by design.
//! * [`Checkpoint`] / [`compare_checkpoints`]: differential
//!   checkpoints. Two nodes (or a source and its restart) prove
//!   they hold the same state by exchanging a fixed-size
//!   checkpoint; any divergence names the exact fields that
//!   differ. There is no "close enough".
//! * [`SnapshotStreamer`] / [`SnapshotReceiver`]: streaming
//!   snapshot + restart. The producer emits one bounded frame
//!   at a time and never materializes the account data as one
//!   blob (the manifest is encoded once; account data is cloned
//!   per frame). Frames are hash-chained and sequence-checked;
//!   duplicates, gaps, reordering, and corruption are rejected
//!   without mutating the receiver, so a transport can simply
//!   re-send. The receiver verifies every account frame against
//!   the manifest row (id, version, length, data hash) on
//!   arrival, can export/import its staged state mid-stream
//!   (crash recovery), and the producer can resume from a
//!   sequence number after proving the chain hash at that point.
//! * [`TrustLabel`]: fail-closed snapshot trust. A stream is
//!   `Untrusted`, `InternallyConsistent`, or `ConsensusPinned`.
//!   Only the last may restart, and only when the pins in the
//!   label equal both the manifest's hashes and the pins the
//!   operator passes to [`SnapshotReceiver::restart`]. The hash
//!   chain is integrity, not authentication: anyone can recompute
//!   it, so it never upgrades trust by itself.
//!
//! # Honest limits
//!
//! * This is an in-memory fabric over the in-memory bank index:
//!   no append-vecs, mmap, disk format, or network transport.
//!   Frames are bytes a transport can carry; staging a received
//!   snapshot holds its account data in memory (bounded by
//!   [`ReceiverConfig`]), because the restore API it feeds takes
//!   the verified data set. Per-frame memory is bounded; total
//!   staging is capped, not zero.
//! * Compaction admission is governed, but the prune itself is
//!   the existing monolithic rooted prune, not an incremental
//!   background cleaner. The work-unit estimate is deterministic
//!   (entries + banks scanned), not a wall-clock latency proof.
//!   Deferral is bounded ([`GOVERNOR_MAX_CONSECUTIVE_DEFERRALS`]):
//!   pressure can plateau below critical (e.g. root distance
//!   capped by `BankConfig` while the entry cap is generous),
//!   and an unbounded deferral would then starve compaction
//!   forever; after the bound the prune runs, flagged
//!   `over_budget` + `escalated_after_deferrals`, never silently.
//! * [`measure_growth`] / [`WriteAmplification`] are the exact
//!   state-growth harness: retained entries/bytes (all history,
//!   forks, tombstones) against one bank's live totals, in
//!   integer permille. Account-data payload only — container
//!   overhead is not measured and is never estimated into the
//!   numbers.
//! * A checkpoint proves two states commit identically under
//!   this hasher; it does not prove either is the canonical
//!   cluster state. Only consensus pins do that, and they must
//!   arrive out of band.

use std::collections::BTreeMap;
use std::fmt;

use crate::bank_accounts::{
    Account, AccountId, BankConfig, BankError, BankForks, BankHasher, Hash32, PruneReport, Slot,
    SnapshotManifest, ZERO_HASH,
};
use crate::hash::hash_domain;

/// Production [`BankHasher`]: domain-separated SHA-256.
///
/// The domain and every part are length-prefixed by
/// [`hash_domain`], so distinct part boundaries cannot alias.
/// This is a state commitment, not authorization cryptography.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sha256BankHasher;

impl BankHasher for Sha256BankHasher {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> Hash32 {
        hash_domain(domain, parts)
    }
}

/// Shared instance for call sites that need `&dyn BankHasher`.
pub const FABRIC_HASHER: Sha256BankHasher = Sha256BankHasher;

const FRAME_DOMAIN: &[u8] = b"shc-state-fabric-frame-v1";
const STAGED_DOMAIN: &[u8] = b"shc-state-fabric-staged-v1";
/// Must match `bank_accounts`' private account-data domain; the
/// streaming receiver verifies account frames against manifest
/// `data_hash` rows, which are computed under that domain. The
/// round-trip tests fail loudly if the two ever drift.
const ACCOUNT_DATA_DOMAIN: &[u8] = b"shc-bank-account-data-v1";

/// Magic prefix of an encoded snapshot frame.
pub const FRAME_MAGIC: &[u8; 8] = b"SHCFAB1\0";
/// Magic prefix of an encoded checkpoint.
pub const CHECKPOINT_MAGIC: &[u8; 8] = b"SHCCHK1\0";
/// Magic prefix of exported receiver staging state.
pub const STAGED_MAGIC: &[u8; 8] = b"SHCSTG1\0";
/// Largest frame payload accepted or produced: one canonical
/// maximum-size account (10 MiB) plus its frame metadata.
pub const MAX_FRAME_PAYLOAD: usize = 10 * 1024 * 1024 + 4096;
/// Largest manifest chunk a producer may emit per frame.
pub const MAX_MANIFEST_CHUNK_BYTES: usize = 1024 * 1024;
/// Smallest frame payload cap a receiver may configure; the
/// header frame must always fit.
pub const MIN_FRAME_PAYLOAD: usize = 1024;

/// Why a fabric operation failed. A failed operation mutates
/// nothing: receiver, governor, and bank index are all left
/// exactly as they were, so callers can retry or re-send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FabricError {
    /// Wrapped bank-index failure.
    Bank(BankError),
    /// Governor / receiver / streamer configuration is invalid.
    InvalidConfig(&'static str),
    /// Encoded bytes are malformed, truncated, oversized, or
    /// carry trailing data.
    Malformed(&'static str),
    /// Frame sequence is not the next expected sequence
    /// (gap, duplicate, or reorder).
    UnexpectedSequence { expected: u64, actual: u64 },
    /// Frame does not chain onto the receiver's current hash,
    /// or its own hash does not recompute.
    ChainMismatch,
    /// Frame kind is not valid in the receiver's current phase.
    UnexpectedFrame(&'static str),
    /// Stream content disagrees with its header / manifest.
    ContentMismatch(&'static str),
    /// Restart was attempted from a stream that is not complete.
    IncompleteStream,
    /// Restart was attempted without matching consensus pins.
    /// This is the fail-closed trust gate.
    UntrustedSnapshot(&'static str),
    /// A configured receiver bound would be exceeded.
    BoundExceeded { bound: &'static str, limit: u64 },
    /// Checked arithmetic overflow.
    Overflow,
}

impl fmt::Display for FabricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FabricError::Bank(e) => write!(f, "{e}"),
            FabricError::InvalidConfig(r) => write!(f, "invalid fabric configuration: {r}"),
            FabricError::Malformed(r) => write!(f, "malformed fabric encoding: {r}"),
            FabricError::UnexpectedSequence { expected, actual } => {
                write!(f, "frame sequence {actual}, expected {expected}")
            }
            FabricError::ChainMismatch => write!(f, "frame hash chain mismatch"),
            FabricError::UnexpectedFrame(r) => write!(f, "unexpected frame: {r}"),
            FabricError::ContentMismatch(r) => write!(f, "snapshot content mismatch: {r}"),
            FabricError::IncompleteStream => write!(f, "snapshot stream is not complete"),
            FabricError::UntrustedSnapshot(r) => write!(f, "untrusted snapshot: {r}"),
            FabricError::BoundExceeded { bound, limit } => {
                write!(f, "bound {bound} would exceed limit {limit}")
            }
            FabricError::Overflow => write!(f, "checked arithmetic overflow"),
        }
    }
}

impl std::error::Error for FabricError {}

impl From<BankError> for FabricError {
    fn from(e: BankError) -> Self {
        FabricError::Bank(e)
    }
}

type Result<T> = std::result::Result<T, FabricError>;

// ---------------------------------------------------------------------
// Trust labels and pins
// ---------------------------------------------------------------------

/// Consensus pins supplied out of band: the bank hash consensus
/// rooted and the manifest hash that binds every row (versions
/// included). Both must be non-zero to mean anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotPins {
    pub bank_hash: Hash32,
    pub manifest_hash: Hash32,
}

impl SnapshotPins {
    fn validate(&self) -> Result<()> {
        if self.bank_hash == ZERO_HASH || self.manifest_hash == ZERO_HASH {
            return Err(FabricError::UntrustedSnapshot(
                "zero pin is never a genuine consensus pin",
            ));
        }
        Ok(())
    }
}

/// How much a snapshot stream may be trusted. The label travels
/// in the stream header, but a label is a claim, not a proof:
/// restart re-verifies the pins against the manifest and against
/// operator-supplied pins, so relabelling a stream (even with a
/// recomputed hash chain) cannot upgrade it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLabel {
    /// No claim at all. Inspectable, never restartable.
    Untrusted,
    /// The producer claims the manifest is self-consistent.
    /// Self-consistency is not authenticity; never restartable.
    InternallyConsistent,
    /// The producer claims these consensus pins. Restartable
    /// only if they match the manifest and the operator's pins.
    ConsensusPinned(SnapshotPins),
}

impl TrustLabel {
    /// Whether this label may even be considered for restart.
    pub fn is_restartable(&self) -> bool {
        matches!(self, TrustLabel::ConsensusPinned(_))
    }
}

// ---------------------------------------------------------------------
// Differential checkpoints
// ---------------------------------------------------------------------

/// Fixed-size differential checkpoint for one frozen bank.
/// Exchanging checkpoints is how two nodes — or a source and
/// its restart — prove they hold identical committed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub slot: Slot,
    pub bank_hash: Hash32,
    pub state_root: Hash32,
    pub manifest_hash: Hash32,
    pub account_count: u64,
    pub total_lamports: u128,
    pub total_data_bytes: u64,
}

/// Encoded checkpoint length (magic + fixed fields).
pub const CHECKPOINT_BYTES: usize = 8 + 8 + 32 + 32 + 32 + 8 + 16 + 8;

impl Checkpoint {
    pub fn from_manifest(manifest: &SnapshotManifest) -> Self {
        Self {
            slot: manifest.slot,
            bank_hash: manifest.bank_hash,
            state_root: manifest.state_root,
            manifest_hash: manifest.manifest_hash(&FABRIC_HASHER),
            account_count: manifest.account_count,
            total_lamports: manifest.total_lamports,
            total_data_bytes: manifest.total_data_bytes,
        }
    }

    /// The consensus pins this checkpoint implies.
    pub fn pins(&self) -> SnapshotPins {
        SnapshotPins {
            bank_hash: self.bank_hash,
            manifest_hash: self.manifest_hash,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CHECKPOINT_BYTES);
        out.extend_from_slice(CHECKPOINT_MAGIC);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.bank_hash);
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.manifest_hash);
        out.extend_from_slice(&self.account_count.to_le_bytes());
        out.extend_from_slice(&self.total_lamports.to_le_bytes());
        out.extend_from_slice(&self.total_data_bytes.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.take(8)? != CHECKPOINT_MAGIC {
            return Err(FabricError::Malformed("bad checkpoint magic"));
        }
        let checkpoint = Self {
            slot: r.u64()?,
            bank_hash: r.hash()?,
            state_root: r.hash()?,
            manifest_hash: r.hash()?,
            account_count: r.u64()?,
            total_lamports: r.u128()?,
            total_data_bytes: r.u64()?,
        };
        r.finish()?;
        // A checkpoint with a zero bank/state/manifest hash
        // is never a genuine frozen-bank checkpoint (StreamHeader
        // and SnapshotPins already refuse zero hashes); decoding
        // one let a tampered/zeroed checkpoint compare "identical"
        // to another zeroed one and yield zero pins downstream.
        if checkpoint.bank_hash == ZERO_HASH
            || checkpoint.state_root == ZERO_HASH
            || checkpoint.manifest_hash == ZERO_HASH
        {
            return Err(FabricError::Malformed("checkpoint hash is zero"));
        }
        Ok(checkpoint)
    }
}

/// Result of comparing two checkpoints field by field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointComparison {
    pub identical: bool,
    /// Names of fields that differ, in declaration order.
    /// Empty iff `identical`.
    pub differing_fields: Vec<&'static str>,
}

/// Differential checkpoint comparison: exact equality or the
/// named fields that diverged. Never a similarity score.
pub fn compare_checkpoints(a: &Checkpoint, b: &Checkpoint) -> CheckpointComparison {
    let mut differing_fields = Vec::new();
    if a.slot != b.slot {
        differing_fields.push("slot");
    }
    if a.bank_hash != b.bank_hash {
        differing_fields.push("bank_hash");
    }
    if a.state_root != b.state_root {
        differing_fields.push("state_root");
    }
    if a.manifest_hash != b.manifest_hash {
        differing_fields.push("manifest_hash");
    }
    if a.account_count != b.account_count {
        differing_fields.push("account_count");
    }
    if a.total_lamports != b.total_lamports {
        differing_fields.push("total_lamports");
    }
    if a.total_data_bytes != b.total_data_bytes {
        differing_fields.push("total_data_bytes");
    }
    CheckpointComparison {
        identical: differing_fields.is_empty(),
        differing_fields,
    }
}

// ---------------------------------------------------------------------
// Compaction governor
// ---------------------------------------------------------------------

/// Compaction governor configuration. Caps are the pressure
/// denominators; they are local resource policy, not consensus
/// parameters, and never enter a bank hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovernorConfig {
    /// Index-entry cap pressure is measured against.
    pub max_index_entries: usize,
    /// Retained-bank cap pressure is measured against.
    pub max_banks: usize,
    /// Root-distance cap (slots) pressure is measured against.
    pub max_root_distance_slots: u64,
    /// Pressure (permille of the tightest cap) at which
    /// compaction becomes worthwhile.
    pub trigger_permille: u64,
    /// Pressure at which compaction runs even over the work
    /// budget (flagged in the outcome). Must be >= trigger.
    pub critical_permille: u64,
    /// Deterministic work budget per govern step, in work units
    /// (index entries + banks the prune scans). Governed
    /// latency: below critical pressure, a prune whose estimate
    /// exceeds this is deferred, not run late on the hot path.
    pub max_work_units_per_step: u64,
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self {
            max_index_entries: 4_000_000,
            max_banks: 1_024,
            max_root_distance_slots: 4_096,
            trigger_permille: 800,
            critical_permille: 950,
            max_work_units_per_step: 1_000_000,
        }
    }
}

impl GovernorConfig {
    fn validate(&self) -> Result<()> {
        if self.max_index_entries == 0
            || self.max_banks == 0
            || self.max_root_distance_slots == 0
            || self.max_work_units_per_step == 0
        {
            return Err(FabricError::InvalidConfig("governor caps must be non-zero"));
        }
        if self.trigger_permille == 0 || self.trigger_permille > self.critical_permille {
            return Err(FabricError::InvalidConfig(
                "trigger permille must be in 1..=critical permille",
            ));
        }
        if self.critical_permille > 100_000 {
            return Err(FabricError::InvalidConfig(
                "critical permille implausibly large",
            ));
        }
        Ok(())
    }
}

/// Measured fabric pressure at one instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FabricPressure {
    pub root_slot: Slot,
    pub banks: usize,
    pub index_entries: usize,
    pub index_account_ids: usize,
    pub max_root_distance: u64,
    pub entries_permille: u64,
    pub banks_permille: u64,
    pub distance_permille: u64,
    /// Tightest dimension; the governor's decision input.
    pub pressure_permille: u64,
}

fn permille(value: u64, cap: u64) -> u64 {
    // u128 intermediate: value and cap are each at most u64, the
    // product with 1000 cannot overflow u128; the quotient is
    // clamped to u64 for reporting (pressure that large is
    // critical under any sane config).
    let p = (value as u128 * 1000) / cap as u128;
    p.min(u64::MAX as u128) as u64
}

/// Maximum consecutive `DeferredOverBudget` outcomes for the
/// same candidate before the governor escalates and runs the
/// prune anyway (flagged in the outcome). Bounds deferral so
/// sub-critical pressure plateaus cannot starve compaction.
pub const GOVERNOR_MAX_CONSECUTIVE_DEFERRALS: u64 = 8;

// ---------------------------------------------------------------------
// State-growth / write-amplification measurement
// ---------------------------------------------------------------------

/// One exact growth measurement: everything the index retains
/// (live + historical + fork + tombstone entries) against the
/// live state of one chosen bank (`tip_slot`). All counts are
/// exact; ratios are integer permille (1000 = 1.0x), `None`
/// when the live denominator is zero — never a fabricated 0
/// or infinity. Retained bytes are account-data payload only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrowthMeasurement {
    pub root_slot: Slot,
    pub tip_slot: Slot,
    pub banks: usize,
    pub index_entries: usize,
    pub index_account_ids: usize,
    pub tombstone_entries: usize,
    pub account_entries: usize,
    pub retained_data_bytes: u128,
    pub live_accounts_tip: usize,
    pub live_data_bytes_tip: u64,
    /// `index_entries - live_accounts_tip`: entries retained
    /// beyond one per live-at-tip account (history, forks,
    /// tombstones, and accounts live only on other forks).
    pub non_live_entries: usize,
}

impl GrowthMeasurement {
    /// Retained entries per live-at-tip account, permille.
    pub fn entry_amplification_permille(&self) -> Option<u64> {
        if self.live_accounts_tip == 0 {
            return None;
        }
        Some(
            (self.index_entries as u128 * 1000 / self.live_accounts_tip as u128)
                .min(u64::MAX as u128) as u64,
        )
    }

    /// Retained data bytes per live-at-tip data byte, permille.
    pub fn data_amplification_permille(&self) -> Option<u64> {
        if self.live_data_bytes_tip == 0 {
            return None;
        }
        Some(
            (self.retained_data_bytes.saturating_mul(1000) / self.live_data_bytes_tip as u128)
                .min(u64::MAX as u128) as u64,
        )
    }
}

/// Measure retained-vs-live growth of `forks` as seen from
/// bank `tip_slot`. Fails only if that bank is unknown.
pub fn measure_growth(forks: &BankForks, tip_slot: Slot) -> Result<GrowthMeasurement> {
    let bank = forks
        .bank(tip_slot)
        .ok_or(FabricError::Bank(BankError::UnknownBank { slot: tip_slot }))?;
    let stats = forks.index().stats();
    Ok(GrowthMeasurement {
        root_slot: forks.root_slot(),
        tip_slot,
        banks: forks.bank_slots().len(),
        index_entries: stats.entries,
        index_account_ids: stats.account_ids,
        tombstone_entries: stats.tombstone_entries,
        account_entries: stats.account_entries,
        retained_data_bytes: stats.retained_data_bytes,
        live_accounts_tip: bank.live_accounts,
        live_data_bytes_tip: bank.total_data_bytes,
        non_live_entries: stats.entries.saturating_sub(bank.live_accounts),
    })
}

/// Write amplification between two measurements, given the
/// logical work the caller performed in between (accepted
/// writes and the sum of their account-data lengths; rejected
/// stale writes are the caller's to count separately — they
/// retain nothing, which the deltas prove). Deltas may be
/// negative (compaction); permille ratios are signed integer
/// division truncating toward zero, `None` on a zero logical
/// denominator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteAmplification {
    pub logical_writes: u64,
    pub logical_data_bytes: u128,
    pub entries_delta: i128,
    pub retained_data_bytes_delta: i128,
    pub live_accounts_delta: i128,
    pub entries_per_write_permille: Option<i128>,
    pub retained_bytes_per_logical_byte_permille: Option<i128>,
}

impl WriteAmplification {
    pub fn between(
        before: &GrowthMeasurement,
        after: &GrowthMeasurement,
        logical_writes: u64,
        logical_data_bytes: u128,
    ) -> Self {
        let entries_delta = after.index_entries as i128 - before.index_entries as i128;
        // `as i128` on a u128 above i128::MAX wraps negative
        // (hand-built measurements have public fields); saturate
        // the delta instead of reporting growth as shrinkage.
        let retained_data_bytes_delta = if after.retained_data_bytes >= before.retained_data_bytes {
            (after.retained_data_bytes - before.retained_data_bytes).min(i128::MAX as u128) as i128
        } else {
            -((before.retained_data_bytes - after.retained_data_bytes).min(i128::MAX as u128)
                as i128)
        };
        Self {
            logical_writes,
            logical_data_bytes,
            entries_delta,
            retained_data_bytes_delta,
            live_accounts_delta: after.live_accounts_tip as i128 - before.live_accounts_tip as i128,
            entries_per_write_permille: (logical_writes > 0)
                .then(|| entries_delta.saturating_mul(1000) / logical_writes as i128),
            retained_bytes_per_logical_byte_permille: (logical_data_bytes > 0).then(|| {
                retained_data_bytes_delta.saturating_mul(1000) / logical_data_bytes as i128
            }),
        }
    }
}

/// What the governor decided, and why. Every non-compaction
/// outcome names its blocker; nothing fails silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernorDecision {
    /// Pressure below trigger; history is still cheap to keep.
    Idle,
    /// Pressure warrants compaction but consensus supplied no
    /// root candidate. The governor never invents one.
    BlockedNoConsensusRoot,
    /// Candidate does not advance the root.
    BlockedCandidateNotAdvancing { candidate: Slot, root_slot: Slot },
    /// Candidate bank is unknown, open, or not a descendant of
    /// the current root.
    BlockedCandidateUnusable { candidate: Slot },
    /// Estimated prune work exceeds the per-step budget and
    /// pressure is below critical: deferred to protect latency.
    DeferredOverBudget { work_units: u64, budget: u64 },
    /// Compaction ran (see the outcome's prune report).
    Compacted { new_root: Slot },
}

/// Full result of one govern step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovernorOutcome {
    pub decision: GovernorDecision,
    pub pressure_before: FabricPressure,
    /// Pressure after compaction; `None` when nothing ran.
    pub pressure_after: Option<FabricPressure>,
    pub prune: Option<PruneReport>,
    /// Deterministic work estimate charged for this step
    /// (entries + banks scanned by the prune; 0 if none ran).
    pub work_units: u64,
    /// True when compaction ran over the work budget because
    /// pressure was critical. Explicit, never hidden.
    pub over_budget: bool,
    /// Upper bound on entries the candidate root could reclaim
    /// (`entries - live_at_candidate`); the prune report carries
    /// the exact figure after the fact.
    pub max_reclaimable_entries: Option<usize>,
    /// Consecutive over-budget deferrals for this candidate
    /// including this step (for an escalated compaction: the
    /// deferrals endured before it ran; 0 otherwise).
    pub consecutive_deferrals: u64,
    /// True when compaction ran over budget because the
    /// deferral bound was reached, not because pressure was
    /// critical. Explicit, never hidden.
    pub escalated_after_deferrals: bool,
}

// ---------------------------------------------------------------------
// Snapshot frames
// ---------------------------------------------------------------------

/// Header carried by frame 0 of every snapshot stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamHeader {
    pub slot: Slot,
    pub bank_hash: Hash32,
    pub state_root: Hash32,
    pub manifest_hash: Hash32,
    pub account_count: u64,
    pub total_lamports: u128,
    pub total_data_bytes: u64,
    pub manifest_len: u64,
    pub manifest_chunks: u32,
    pub trust: TrustLabel,
}

impl StreamHeader {
    /// Total frames in the stream: header + manifest chunks +
    /// one per account + trailer.
    pub fn frame_count(&self) -> Result<u64> {
        1u64.checked_add(self.manifest_chunks as u64)
            .and_then(|n| n.checked_add(self.account_count))
            .and_then(|n| n.checked_add(1))
            .ok_or(FabricError::Overflow)
    }

    fn validate(&self, config: &ReceiverConfig) -> Result<()> {
        if self.bank_hash == ZERO_HASH
            || self.state_root == ZERO_HASH
            || self.manifest_hash == ZERO_HASH
        {
            return Err(FabricError::ContentMismatch("header hash is zero"));
        }
        if self.account_count > config.max_accounts {
            return Err(FabricError::BoundExceeded {
                bound: "max_accounts",
                limit: config.max_accounts,
            });
        }
        if self.total_data_bytes > config.max_total_data_bytes {
            return Err(FabricError::BoundExceeded {
                bound: "max_total_data_bytes",
                limit: config.max_total_data_bytes,
            });
        }
        if self.manifest_len == 0 || self.manifest_len > config.max_manifest_bytes {
            return Err(FabricError::BoundExceeded {
                bound: "max_manifest_bytes",
                limit: config.max_manifest_bytes,
            });
        }
        // Every chunk carries at least one byte and at most one
        // frame payload; chunk counts outside that cannot be a
        // real stream of this manifest.
        let min_chunks = self.manifest_len.div_ceil(config.max_frame_payload as u64);
        if (self.manifest_chunks as u64) < min_chunks
            || self.manifest_chunks as u64 > self.manifest_len
        {
            return Err(FabricError::ContentMismatch(
                "manifest chunk count impossible",
            ));
        }
        if let TrustLabel::ConsensusPinned(pins) = self.trust {
            pins.validate()?;
            if pins.bank_hash != self.bank_hash || pins.manifest_hash != self.manifest_hash {
                return Err(FabricError::UntrustedSnapshot(
                    "pinned label does not match stream header hashes",
                ));
            }
        }
        self.frame_count()?;
        Ok(())
    }
}

/// One frame body. Account frames arrive in strictly increasing
/// account-id order (manifest row order), one per account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameBody {
    Header(StreamHeader),
    ManifestChunk {
        index: u32,
        bytes: Vec<u8>,
    },
    Account {
        index: u64,
        id: AccountId,
        version: u64,
        data: Vec<u8>,
    },
    Trailer {
        frame_count: u64,
        account_count: u64,
        total_data_bytes: u64,
        bank_hash: Hash32,
        manifest_hash: Hash32,
    },
}

impl FrameBody {
    fn kind(&self) -> u8 {
        match self {
            FrameBody::Header(_) => 0,
            FrameBody::ManifestChunk { .. } => 1,
            FrameBody::Account { .. } => 2,
            FrameBody::Trailer { .. } => 3,
        }
    }

    fn encode_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            FrameBody::Header(h) => {
                out.extend_from_slice(&h.slot.to_le_bytes());
                out.extend_from_slice(&h.bank_hash);
                out.extend_from_slice(&h.state_root);
                out.extend_from_slice(&h.manifest_hash);
                out.extend_from_slice(&h.account_count.to_le_bytes());
                out.extend_from_slice(&h.total_lamports.to_le_bytes());
                out.extend_from_slice(&h.total_data_bytes.to_le_bytes());
                out.extend_from_slice(&h.manifest_len.to_le_bytes());
                out.extend_from_slice(&h.manifest_chunks.to_le_bytes());
                match h.trust {
                    TrustLabel::Untrusted => out.push(0),
                    TrustLabel::InternallyConsistent => out.push(1),
                    TrustLabel::ConsensusPinned(pins) => {
                        out.push(2);
                        out.extend_from_slice(&pins.bank_hash);
                        out.extend_from_slice(&pins.manifest_hash);
                    }
                }
            }
            FrameBody::ManifestChunk { index, bytes } => {
                out.extend_from_slice(&index.to_le_bytes());
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
            }
            FrameBody::Account {
                index,
                id,
                version,
                data,
            } => {
                out.extend_from_slice(&index.to_le_bytes());
                out.extend_from_slice(id);
                out.extend_from_slice(&version.to_le_bytes());
                out.extend_from_slice(&(data.len() as u32).to_le_bytes());
                out.extend_from_slice(data);
            }
            FrameBody::Trailer {
                frame_count,
                account_count,
                total_data_bytes,
                bank_hash,
                manifest_hash,
            } => {
                out.extend_from_slice(&frame_count.to_le_bytes());
                out.extend_from_slice(&account_count.to_le_bytes());
                out.extend_from_slice(&total_data_bytes.to_le_bytes());
                out.extend_from_slice(bank_hash);
                out.extend_from_slice(manifest_hash);
            }
        }
        out
    }

    fn decode_payload(kind: u8, payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new(payload);
        let body = match kind {
            0 => {
                let slot = r.u64()?;
                let bank_hash = r.hash()?;
                let state_root = r.hash()?;
                let manifest_hash = r.hash()?;
                let account_count = r.u64()?;
                let total_lamports = r.u128()?;
                let total_data_bytes = r.u64()?;
                let manifest_len = r.u64()?;
                let manifest_chunks = r.u32()?;
                let trust = match r.u8()? {
                    0 => TrustLabel::Untrusted,
                    1 => TrustLabel::InternallyConsistent,
                    2 => TrustLabel::ConsensusPinned(SnapshotPins {
                        bank_hash: r.hash()?,
                        manifest_hash: r.hash()?,
                    }),
                    _ => return Err(FabricError::Malformed("unknown trust label")),
                };
                FrameBody::Header(StreamHeader {
                    slot,
                    bank_hash,
                    state_root,
                    manifest_hash,
                    account_count,
                    total_lamports,
                    total_data_bytes,
                    manifest_len,
                    manifest_chunks,
                    trust,
                })
            }
            1 => {
                let index = r.u32()?;
                let len = r.u32()? as usize;
                if len > MAX_MANIFEST_CHUNK_BYTES {
                    return Err(FabricError::Malformed("manifest chunk oversized"));
                }
                FrameBody::ManifestChunk {
                    index,
                    bytes: r.take(len)?.to_vec(),
                }
            }
            2 => {
                let index = r.u64()?;
                let id = r.hash()?;
                let version = r.u64()?;
                let len = r.u32()? as usize;
                if len > crate::bank_accounts::MAX_ACCOUNT_DATA_BYTES {
                    return Err(FabricError::Malformed("account data oversized"));
                }
                FrameBody::Account {
                    index,
                    id,
                    version,
                    data: r.take(len)?.to_vec(),
                }
            }
            3 => FrameBody::Trailer {
                frame_count: r.u64()?,
                account_count: r.u64()?,
                total_data_bytes: r.u64()?,
                bank_hash: r.hash()?,
                manifest_hash: r.hash()?,
            },
            _ => return Err(FabricError::Malformed("unknown frame kind")),
        };
        r.finish()?;
        Ok(body)
    }
}

/// One hash-chained snapshot frame. `hash` commits to the
/// sequence, previous hash, kind, and canonical payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub seq: u64,
    pub prev_hash: Hash32,
    pub body: FrameBody,
    pub hash: Hash32,
}

impl Frame {
    /// Build a frame, computing its chain hash. Public so
    /// transports and tests can construct frames; constructing
    /// a well-formed frame grants no trust (see [`TrustLabel`]).
    pub fn new(seq: u64, prev_hash: Hash32, body: FrameBody) -> Self {
        let hash = Self::compute_hash(seq, &prev_hash, &body);
        Self {
            seq,
            prev_hash,
            body,
            hash,
        }
    }

    pub fn compute_hash(seq: u64, prev_hash: &Hash32, body: &FrameBody) -> Hash32 {
        hash_domain(
            FRAME_DOMAIN,
            &[
                &seq.to_le_bytes(),
                prev_hash,
                &[body.kind()],
                &body.encode_payload(),
            ],
        )
    }

    fn verify_hash(&self) -> Result<()> {
        if self.hash != Self::compute_hash(self.seq, &self.prev_hash, &self.body) {
            return Err(FabricError::ChainMismatch);
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let payload = self.body.encode_payload();
        let mut out = Vec::with_capacity(8 + 8 + 32 + 1 + 4 + payload.len() + 32);
        out.extend_from_slice(FRAME_MAGIC);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.prev_hash);
        out.push(self.body.kind());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
        out.extend_from_slice(&self.hash);
        out
    }

    /// Decode exactly one frame. Oversized payloads are refused
    /// before allocation; trailing bytes and hash mismatches are
    /// refused outright.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.take(8)? != FRAME_MAGIC {
            return Err(FabricError::Malformed("bad frame magic"));
        }
        let seq = r.u64()?;
        let prev_hash = r.hash()?;
        let kind = r.u8()?;
        let payload_len = r.u32()? as usize;
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(FabricError::Malformed("frame payload oversized"));
        }
        let payload = r.take(payload_len)?;
        let hash = r.hash()?;
        r.finish()?;
        let frame = Self {
            seq,
            prev_hash,
            body: FrameBody::decode_payload(kind, payload)?,
            hash,
        };
        frame.verify_hash()?;
        Ok(frame)
    }
}

// ---------------------------------------------------------------------
// Streaming producer
// ---------------------------------------------------------------------

/// Streaming snapshot producer over one frozen bank. Emits
/// bounded frames one at a time; account data is borrowed from
/// the bank index and cloned per frame, so producer memory is
/// the manifest plus one frame, not the whole snapshot.
pub struct SnapshotStreamer<'a> {
    header: StreamHeader,
    manifest_bytes: Vec<u8>,
    manifest_chunk_bytes: usize,
    accounts: Vec<(AccountId, u64, &'a [u8])>,
    position: u64,
    chain_hash: Hash32,
}

impl<'a> SnapshotStreamer<'a> {
    /// Open a stream over frozen/rooted `slot`. A
    /// `ConsensusPinned` label whose pins do not match the
    /// bank's manifest is refused here, at the producer, rather
    /// than emitted as a stream no receiver may restart from.
    pub fn new(
        forks: &'a BankForks,
        slot: Slot,
        trust: TrustLabel,
        manifest_chunk_bytes: usize,
    ) -> Result<Self> {
        if manifest_chunk_bytes == 0 || manifest_chunk_bytes > MAX_MANIFEST_CHUNK_BYTES {
            return Err(FabricError::InvalidConfig(
                "manifest chunk bytes outside 1..=MAX_MANIFEST_CHUNK_BYTES",
            ));
        }
        let manifest = forks.snapshot_manifest(slot, &FABRIC_HASHER)?;
        let manifest_hash = manifest.manifest_hash(&FABRIC_HASHER);
        if let TrustLabel::ConsensusPinned(pins) = trust {
            pins.validate()?;
            if pins.bank_hash != manifest.bank_hash || pins.manifest_hash != manifest_hash {
                return Err(FabricError::UntrustedSnapshot(
                    "pinned label does not match bank manifest",
                ));
            }
        }
        let manifest_bytes = manifest.encode();
        let manifest_chunks = manifest_bytes.len().div_ceil(manifest_chunk_bytes);
        let manifest_chunks = u32::try_from(manifest_chunks).map_err(|_| FabricError::Overflow)?;
        let header = StreamHeader {
            slot: manifest.slot,
            bank_hash: manifest.bank_hash,
            state_root: manifest.state_root,
            manifest_hash,
            account_count: manifest.account_count,
            total_lamports: manifest.total_lamports,
            total_data_bytes: manifest.total_data_bytes,
            manifest_len: manifest_bytes.len() as u64,
            manifest_chunks,
            trust,
        };
        let accounts = forks
            .live_accounts(slot)?
            .into_iter()
            .map(|(id, version, account)| (id, version, account.data.as_slice()))
            .collect();
        Ok(Self {
            header,
            manifest_bytes,
            manifest_chunk_bytes,
            accounts,
            position: 0,
            chain_hash: ZERO_HASH,
        })
    }

    pub fn header(&self) -> &StreamHeader {
        &self.header
    }

    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            slot: self.header.slot,
            bank_hash: self.header.bank_hash,
            state_root: self.header.state_root,
            manifest_hash: self.header.manifest_hash,
            account_count: self.header.account_count,
            total_lamports: self.header.total_lamports,
            total_data_bytes: self.header.total_data_bytes,
        }
    }

    /// Total frames this stream will emit.
    pub fn frame_count(&self) -> u64 {
        // Header validation at construction bounds every term;
        // the checked form cannot overflow for a real manifest.
        self.header.frame_count().unwrap_or(u64::MAX)
    }

    /// Next sequence number to emit.
    pub fn position(&self) -> u64 {
        self.position
    }

    /// Chain hash the next frame must name as `prev_hash`.
    pub fn chain_hash(&self) -> Hash32 {
        self.chain_hash
    }

    pub fn is_exhausted(&self) -> bool {
        self.position >= self.frame_count()
    }

    fn body_at(&self, position: u64) -> Option<FrameBody> {
        let chunks = self.header.manifest_chunks as u64;
        if position == 0 {
            Some(FrameBody::Header(self.header))
        } else if position <= chunks {
            let index = (position - 1) as usize;
            let start = index * self.manifest_chunk_bytes;
            let end = (start + self.manifest_chunk_bytes).min(self.manifest_bytes.len());
            Some(FrameBody::ManifestChunk {
                index: index as u32,
                bytes: self.manifest_bytes[start..end].to_vec(),
            })
        } else if position <= chunks + self.header.account_count {
            let index = (position - chunks - 1) as usize;
            let (id, version, data) = self.accounts[index];
            Some(FrameBody::Account {
                index: index as u64,
                id,
                version,
                data: data.to_vec(),
            })
        } else if position == chunks + self.header.account_count + 1 {
            Some(FrameBody::Trailer {
                frame_count: self.frame_count(),
                account_count: self.header.account_count,
                total_data_bytes: self.header.total_data_bytes,
                bank_hash: self.header.bank_hash,
                manifest_hash: self.header.manifest_hash,
            })
        } else {
            None
        }
    }

    /// Emit the next frame, or `None` when exhausted.
    pub fn next_frame(&mut self) -> Option<Frame> {
        let body = self.body_at(self.position)?;
        let frame = Frame::new(self.position, self.chain_hash, body);
        self.chain_hash = frame.hash;
        self.position += 1;
        Some(frame)
    }

    /// Resume emission at `seq` (chaos recovery: the receiver
    /// reports its next expected sequence and chain hash after
    /// a crash or dropped frames). The prefix chain is
    /// recomputed and must land on `expected_prev_hash`;
    /// otherwise nothing changes and the resume is refused —
    /// producer and receiver are looking at different streams.
    pub fn resume_from(&mut self, seq: u64, expected_prev_hash: Hash32) -> Result<()> {
        if seq > self.frame_count() {
            return Err(FabricError::UnexpectedSequence {
                expected: self.frame_count(),
                actual: seq,
            });
        }
        let mut chain = ZERO_HASH;
        for position in 0..seq {
            let body = self.body_at(position).ok_or(FabricError::Overflow)?;
            chain = Frame::compute_hash(position, &chain, &body);
        }
        if chain != expected_prev_hash {
            return Err(FabricError::ChainMismatch);
        }
        self.position = seq;
        self.chain_hash = chain;
        Ok(())
    }
}

// ---------------------------------------------------------------------
// Streaming receiver + restart
// ---------------------------------------------------------------------

/// Receiver bounds. Staging is capped by configuration, never
/// by peer behaviour: a header declaring more than these is
/// refused before a single account byte is staged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverConfig {
    pub max_accounts: u64,
    pub max_total_data_bytes: u64,
    pub max_manifest_bytes: u64,
    pub max_frame_payload: usize,
}

impl Default for ReceiverConfig {
    fn default() -> Self {
        Self {
            max_accounts: 1_000_000,
            max_total_data_bytes: 1024 * 1024 * 1024,
            max_manifest_bytes: 256 * 1024 * 1024,
            max_frame_payload: MAX_FRAME_PAYLOAD,
        }
    }
}

impl ReceiverConfig {
    fn validate(&self) -> Result<()> {
        if self.max_total_data_bytes == 0 || self.max_manifest_bytes == 0 {
            return Err(FabricError::InvalidConfig(
                "receiver byte caps must be non-zero",
            ));
        }
        if !(MIN_FRAME_PAYLOAD..=MAX_FRAME_PAYLOAD).contains(&self.max_frame_payload) {
            return Err(FabricError::InvalidConfig(
                "max frame payload outside MIN..=MAX_FRAME_PAYLOAD",
            ));
        }
        Ok(())
    }
}

/// Receiver progress, for transport resume decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverProgress {
    pub next_seq: u64,
    pub frames_expected: Option<u64>,
    pub manifest_bytes_received: u64,
    pub manifest_bytes_expected: Option<u64>,
    pub accounts_received: u64,
    pub accounts_expected: Option<u64>,
    pub data_bytes_received: u64,
    pub complete: bool,
    pub chain_hash: Hash32,
}

/// Streaming snapshot receiver. Verifies the hash chain,
/// sequence, manifest, and every account frame on arrival;
/// a rejected frame mutates nothing.
#[derive(Debug, Clone)]
pub struct SnapshotReceiver {
    config: ReceiverConfig,
    header: Option<StreamHeader>,
    manifest_buffer: Vec<u8>,
    manifest: Option<SnapshotManifest>,
    staged: BTreeMap<AccountId, Vec<u8>>,
    staged_data_bytes: u64,
    next_seq: u64,
    chain_hash: Hash32,
    complete: bool,
}

impl SnapshotReceiver {
    pub fn new(config: ReceiverConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            header: None,
            manifest_buffer: Vec::new(),
            manifest: None,
            staged: BTreeMap::new(),
            staged_data_bytes: 0,
            next_seq: 0,
            chain_hash: ZERO_HASH,
            complete: false,
        })
    }

    pub fn header(&self) -> Option<&StreamHeader> {
        self.header.as_ref()
    }

    pub fn trust_label(&self) -> Option<TrustLabel> {
        self.header.map(|h| h.trust)
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn progress(&self) -> ReceiverProgress {
        ReceiverProgress {
            next_seq: self.next_seq,
            frames_expected: self.header.and_then(|h| h.frame_count().ok()),
            manifest_bytes_received: self.manifest_buffer.len() as u64,
            manifest_bytes_expected: self.header.map(|h| h.manifest_len),
            accounts_received: self.staged.len() as u64,
            accounts_expected: self.header.map(|h| h.account_count),
            data_bytes_received: self.staged_data_bytes,
            complete: self.complete,
            chain_hash: self.chain_hash,
        }
    }

    /// Accept one frame. All checks run before any mutation:
    /// sequence, chain linkage, frame hash, phase, bounds, and
    /// content against the header/manifest. On error the
    /// receiver is byte-for-byte as it was, so the correct
    /// frame can simply be re-sent.
    pub fn accept(&mut self, frame: Frame) -> Result<()> {
        if self.complete {
            return Err(FabricError::UnexpectedFrame("stream already complete"));
        }
        if frame.seq != self.next_seq {
            return Err(FabricError::UnexpectedSequence {
                expected: self.next_seq,
                actual: frame.seq,
            });
        }
        if frame.prev_hash != self.chain_hash {
            return Err(FabricError::ChainMismatch);
        }
        frame.verify_hash()?;
        if frame.body.encode_payload().len() > self.config.max_frame_payload {
            return Err(FabricError::BoundExceeded {
                bound: "max_frame_payload",
                limit: self.config.max_frame_payload as u64,
            });
        }

        match &frame.body {
            FrameBody::Header(header) => {
                if self.header.is_some() {
                    return Err(FabricError::UnexpectedFrame("duplicate header"));
                }
                header.validate(&self.config)?;
            }
            FrameBody::ManifestChunk { index, bytes } => {
                let header = self
                    .header
                    .ok_or(FabricError::UnexpectedFrame("manifest chunk before header"))?;
                if self.manifest.is_some() {
                    return Err(FabricError::UnexpectedFrame("manifest already complete"));
                }
                let expected_index = self.next_seq - 1;
                if *index as u64 != expected_index || *index >= header.manifest_chunks {
                    return Err(FabricError::ContentMismatch("manifest chunk index"));
                }
                if bytes.is_empty() {
                    return Err(FabricError::ContentMismatch("empty manifest chunk"));
                }
                let new_len = self
                    .manifest_buffer
                    .len()
                    .checked_add(bytes.len())
                    .ok_or(FabricError::Overflow)?;
                if new_len as u64 > header.manifest_len {
                    return Err(FabricError::ContentMismatch(
                        "manifest overruns header length",
                    ));
                }
                let is_last = *index + 1 == header.manifest_chunks;
                if is_last != (new_len as u64 == header.manifest_len) {
                    return Err(FabricError::ContentMismatch(
                        "manifest length disagrees with chunk count",
                    ));
                }
                if is_last {
                    // Parse and verify the assembled manifest
                    // before committing the final chunk.
                    let mut assembled = self.manifest_buffer.clone();
                    assembled.extend_from_slice(bytes);
                    let manifest = SnapshotManifest::decode(&assembled)?;
                    verify_manifest_against_header(&manifest, &header)?;
                }
            }
            FrameBody::Account {
                index,
                id,
                version,
                data,
            } => {
                let manifest = self
                    .manifest
                    .as_ref()
                    .ok_or(FabricError::UnexpectedFrame("account before manifest"))?;
                if *index != self.staged.len() as u64 {
                    return Err(FabricError::ContentMismatch("account index out of order"));
                }
                let row =
                    manifest
                        .accounts
                        .get(*index as usize)
                        .ok_or(FabricError::ContentMismatch(
                            "account index beyond manifest",
                        ))?;
                if row.id != *id || row.version != *version {
                    return Err(FabricError::ContentMismatch(
                        "account id/version vs manifest",
                    ));
                }
                if data.len() as u64 != row.data_len
                    || hash_domain(ACCOUNT_DATA_DOMAIN, &[data]) != row.data_hash
                {
                    return Err(FabricError::ContentMismatch(
                        "account data vs manifest hash",
                    ));
                }
                if self.staged.contains_key(id) {
                    return Err(FabricError::ContentMismatch("duplicate account"));
                }
                let new_total = self
                    .staged_data_bytes
                    .checked_add(data.len() as u64)
                    .ok_or(FabricError::Overflow)?;
                if new_total > self.config.max_total_data_bytes {
                    return Err(FabricError::BoundExceeded {
                        bound: "max_total_data_bytes",
                        limit: self.config.max_total_data_bytes,
                    });
                }
            }
            FrameBody::Trailer {
                frame_count,
                account_count,
                total_data_bytes,
                bank_hash,
                manifest_hash,
            } => {
                let header = self
                    .header
                    .ok_or(FabricError::UnexpectedFrame("trailer before header"))?;
                if self.manifest.is_none() {
                    return Err(FabricError::UnexpectedFrame("trailer before manifest"));
                }
                if *frame_count != frame.seq + 1
                    || *frame_count != header.frame_count()?
                    || *account_count != header.account_count
                    || *account_count != self.staged.len() as u64
                    || *total_data_bytes != header.total_data_bytes
                    || *total_data_bytes != self.staged_data_bytes
                    || *bank_hash != header.bank_hash
                    || *manifest_hash != header.manifest_hash
                {
                    return Err(FabricError::ContentMismatch(
                        "trailer disagrees with stream",
                    ));
                }
            }
        }

        // All checks passed; commit.
        match frame.body {
            FrameBody::Header(header) => self.header = Some(header),
            FrameBody::ManifestChunk { bytes, .. } => {
                self.manifest_buffer.extend_from_slice(&bytes);
                if self.manifest_buffer.len() as u64
                    == self.header.expect("header checked").manifest_len
                {
                    // Verified above; decode again for storage.
                    self.manifest = Some(SnapshotManifest::decode(&self.manifest_buffer)?);
                }
            }
            FrameBody::Account { id, data, .. } => {
                self.staged_data_bytes += data.len() as u64;
                self.staged.insert(id, data);
            }
            FrameBody::Trailer { .. } => self.complete = true,
        }
        self.chain_hash = frame.hash;
        self.next_seq += 1;
        Ok(())
    }

    /// Decode and accept one encoded frame.
    pub fn accept_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.accept(Frame::decode(bytes)?)
    }

    /// Checkpoint implied by the stream header, once received.
    /// Differential comparison against a trusted checkpoint is
    /// how an operator decides which pins to supply.
    pub fn checkpoint(&self) -> Option<Checkpoint> {
        self.header.map(|h| Checkpoint {
            slot: h.slot,
            bank_hash: h.bank_hash,
            state_root: h.state_root,
            manifest_hash: h.manifest_hash,
            account_count: h.account_count,
            total_lamports: h.total_lamports,
            total_data_bytes: h.total_data_bytes,
        })
    }

    /// Restart a bank index from the completed stream.
    ///
    /// Fail-closed, in order: the stream must be complete; its
    /// trust label must be `ConsensusPinned`; the label pins,
    /// the header, the manifest, and the operator-supplied
    /// `pins` must all agree exactly. Only then does the
    /// verified restore run, and the restored bank must
    /// re-export a checkpoint identical to the stream's.
    /// Takes `&self` (cloning staged data into the restore) so
    /// a refused restart does not destroy the staged snapshot.
    pub fn restart(&self, config: BankConfig, pins: SnapshotPins) -> Result<BankForks> {
        if !self.complete {
            return Err(FabricError::IncompleteStream);
        }
        let header = self.header.ok_or(FabricError::IncompleteStream)?;
        let label_pins = match header.trust {
            TrustLabel::ConsensusPinned(pins) => pins,
            TrustLabel::Untrusted => {
                return Err(FabricError::UntrustedSnapshot(
                    "stream is labelled untrusted",
                ));
            }
            TrustLabel::InternallyConsistent => {
                return Err(FabricError::UntrustedSnapshot(
                    "internal consistency is not authenticity",
                ));
            }
        };
        pins.validate()?;
        if label_pins != pins
            || pins.bank_hash != header.bank_hash
            || pins.manifest_hash != header.manifest_hash
        {
            return Err(FabricError::UntrustedSnapshot(
                "operator pins do not match stream pins",
            ));
        }
        let manifest = self
            .manifest
            .as_ref()
            .ok_or(FabricError::IncompleteStream)?;
        let account_data: Vec<(AccountId, Vec<u8>)> = self
            .staged
            .iter()
            .map(|(id, data)| (*id, data.clone()))
            .collect();
        let forks = BankForks::restore_from_snapshot_pinned(
            config,
            manifest,
            account_data,
            &pins.bank_hash,
            &pins.manifest_hash,
            &FABRIC_HASHER,
        )?;
        let restored =
            Checkpoint::from_manifest(&forks.snapshot_manifest(header.slot, &FABRIC_HASHER)?);
        let expected = self.checkpoint().expect("header present");
        if compare_checkpoints(&restored, &expected).identical {
            Ok(forks)
        } else {
            Err(FabricError::ContentMismatch(
                "restored checkpoint differs from stream checkpoint",
            ))
        }
    }

    /// Export staged state for crash recovery. The encoding is
    /// integrity-hashed and fully re-verified on import; it
    /// carries no trust of its own (restart still requires
    /// consensus pins).
    pub fn export_staged(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(STAGED_MAGIC);
        out.extend_from_slice(&self.config.max_accounts.to_le_bytes());
        out.extend_from_slice(&self.config.max_total_data_bytes.to_le_bytes());
        out.extend_from_slice(&self.config.max_manifest_bytes.to_le_bytes());
        out.extend_from_slice(&(self.config.max_frame_payload as u64).to_le_bytes());
        out.extend_from_slice(&self.next_seq.to_le_bytes());
        out.extend_from_slice(&self.chain_hash);
        out.push(self.complete as u8);
        match &self.header {
            None => out.push(0),
            Some(header) => {
                out.push(1);
                let payload = FrameBody::Header(*header).encode_payload();
                out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                out.extend_from_slice(&payload);
            }
        }
        out.extend_from_slice(&(self.manifest_buffer.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.manifest_buffer);
        out.extend_from_slice(&(self.staged.len() as u64).to_le_bytes());
        for (id, data) in &self.staged {
            out.extend_from_slice(id);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        }
        let integrity = hash_domain(STAGED_DOMAIN, &[&out]);
        out.extend_from_slice(&integrity);
        out
    }

    /// Import staged state exported by [`Self::export_staged`].
    /// Integrity hash, bounds, header, manifest, and every
    /// staged account are re-verified against the manifest rows
    /// in order; any inconsistency refuses the whole import.
    pub fn import_staged(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 32 {
            return Err(FabricError::Malformed("staged state truncated"));
        }
        let (body, integrity) = bytes.split_at(bytes.len() - 32);
        if hash_domain(STAGED_DOMAIN, &[body]) != integrity {
            return Err(FabricError::Malformed(
                "staged state integrity hash mismatch",
            ));
        }
        let mut r = Reader::new(body);
        if r.take(8)? != STAGED_MAGIC {
            return Err(FabricError::Malformed("bad staged magic"));
        }
        let config = ReceiverConfig {
            max_accounts: r.u64()?,
            max_total_data_bytes: r.u64()?,
            max_manifest_bytes: r.u64()?,
            max_frame_payload: usize::try_from(r.u64()?)
                .map_err(|_| FabricError::Malformed("frame payload cap overflow"))?,
        };
        config.validate()?;
        // Total size is bounded by the caps the encoding itself
        // declares, checked before any large allocation. The cap
        // sum saturates: an operator may configure caps near
        // `u64::MAX` (effectively unbounded), and that must not
        // turn every staged import into an overflow refusal —
        // the input slice is already in memory, so a saturated
        // cap simply never binds.
        let cap = config
            .max_manifest_bytes
            .saturating_add(config.max_total_data_bytes)
            .saturating_add(1024 * 1024)
            .saturating_add(config.max_accounts.saturating_mul(64));
        if bytes.len() as u64 > cap {
            return Err(FabricError::BoundExceeded {
                bound: "staged_state_bytes",
                limit: cap,
            });
        }
        let next_seq = r.u64()?;
        let chain_hash = r.hash()?;
        let complete = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(FabricError::Malformed("bad complete flag")),
        };
        let header = match r.u8()? {
            0 => None,
            1 => {
                let len = r.u32()? as usize;
                if len > MAX_FRAME_PAYLOAD {
                    return Err(FabricError::Malformed("staged header oversized"));
                }
                match FrameBody::decode_payload(0, r.take(len)?)? {
                    FrameBody::Header(header) => Some(header),
                    _ => return Err(FabricError::Malformed("staged header kind")),
                }
            }
            _ => return Err(FabricError::Malformed("bad header flag")),
        };
        let manifest_len = r.u64()?;
        if manifest_len > config.max_manifest_bytes {
            return Err(FabricError::BoundExceeded {
                bound: "max_manifest_bytes",
                limit: config.max_manifest_bytes,
            });
        }
        let manifest_buffer = r.take(manifest_len as usize)?.to_vec();
        let staged_count = r.u64()?;
        if staged_count > config.max_accounts {
            return Err(FabricError::BoundExceeded {
                bound: "max_accounts",
                limit: config.max_accounts,
            });
        }
        let mut staged = BTreeMap::new();
        let mut staged_data_bytes: u64 = 0;
        for _ in 0..staged_count {
            let id = r.hash()?;
            let len = r.u32()? as usize;
            if len > crate::bank_accounts::MAX_ACCOUNT_DATA_BYTES {
                return Err(FabricError::Malformed("staged account oversized"));
            }
            let data = r.take(len)?.to_vec();
            staged_data_bytes = staged_data_bytes
                .checked_add(len as u64)
                .ok_or(FabricError::Overflow)?;
            if staged_data_bytes > config.max_total_data_bytes {
                return Err(FabricError::BoundExceeded {
                    bound: "max_total_data_bytes",
                    limit: config.max_total_data_bytes,
                });
            }
            if staged.insert(id, data).is_some() {
                return Err(FabricError::Malformed("duplicate staged account"));
            }
        }
        r.finish()?;

        // Cross-verify the whole staged state, exactly as the
        // live accept path would have.
        let mut receiver = Self {
            config,
            header,
            manifest_buffer,
            manifest: None,
            staged,
            staged_data_bytes,
            next_seq,
            chain_hash,
            complete,
        };
        match receiver.header {
            None => {
                if receiver.next_seq != 0
                    || receiver.chain_hash != ZERO_HASH
                    || receiver.complete
                    || !receiver.manifest_buffer.is_empty()
                    || !receiver.staged.is_empty()
                {
                    return Err(FabricError::Malformed("staged state without header"));
                }
            }
            Some(header) => {
                header.validate(&receiver.config)?;
                if receiver.next_seq == 0 || receiver.chain_hash == ZERO_HASH {
                    return Err(FabricError::Malformed("staged sequence/chain inconsistent"));
                }
                if receiver.manifest_buffer.len() as u64 > header.manifest_len {
                    return Err(FabricError::Malformed("staged manifest overruns header"));
                }
                if receiver.manifest_buffer.len() as u64 == header.manifest_len {
                    let manifest = SnapshotManifest::decode(&receiver.manifest_buffer)?;
                    verify_manifest_against_header(&manifest, &header)?;
                    // Staged accounts must be exactly the first
                    // N manifest rows, data-hash verified.
                    if receiver.staged.len() as u64 > header.account_count {
                        return Err(FabricError::Malformed("too many staged accounts"));
                    }
                    for (index, row) in manifest.accounts.iter().enumerate() {
                        match receiver.staged.get(&row.id) {
                            Some(data) => {
                                if index as u64 >= receiver.staged.len() as u64
                                    || data.len() as u64 != row.data_len
                                    || hash_domain(ACCOUNT_DATA_DOMAIN, &[data]) != row.data_hash
                                {
                                    return Err(FabricError::Malformed(
                                        "staged account disagrees with manifest",
                                    ));
                                }
                            }
                            None => {
                                if (index as u64) < receiver.staged.len() as u64 {
                                    return Err(FabricError::Malformed(
                                        "staged accounts are not a manifest prefix",
                                    ));
                                }
                                break;
                            }
                        }
                    }
                    if receiver.staged.len() as u64 == header.account_count
                        && receiver.staged_data_bytes != header.total_data_bytes
                    {
                        return Err(FabricError::Malformed("staged totals disagree"));
                    }
                    receiver.manifest = Some(manifest);
                } else {
                    // Partial manifest: chunks received so far
                    // are exactly `next_seq - 1`, each non-empty,
                    // and the buffer is non-empty iff any chunk
                    // arrived. Anything else is a state the live
                    // accept path could never have produced.
                    if !receiver.staged.is_empty() || receiver.complete {
                        return Err(FabricError::Malformed(
                            "staged accounts before manifest complete",
                        ));
                    }
                    let chunks_received = receiver.next_seq - 1;
                    if chunks_received >= header.manifest_chunks as u64
                        || (chunks_received == 0) != receiver.manifest_buffer.is_empty()
                        || (receiver.manifest_buffer.len() as u64) < chunks_received
                    {
                        return Err(FabricError::Malformed(
                            "staged partial manifest inconsistent",
                        ));
                    }
                }
                let expected_next =
                    1 + if receiver.manifest.is_some() {
                        header.manifest_chunks as u64
                    } else {
                        // Partial manifest: chunk count is not
                        // derivable from bytes alone, but the
                        // sequence must sit inside the chunk run.
                        if receiver.next_seq > header.manifest_chunks as u64 {
                            return Err(FabricError::Malformed(
                                "staged sequence beyond manifest chunks",
                            ));
                        }
                        receiver.next_seq - 1
                    } + receiver.staged.len() as u64
                        + receiver.complete as u64;
                if receiver.next_seq != expected_next {
                    return Err(FabricError::Malformed("staged sequence inconsistent"));
                }
                if receiver.complete
                    && (receiver.staged.len() as u64 != header.account_count
                        || receiver.next_seq != header.frame_count()?)
                {
                    return Err(FabricError::Malformed("complete staged state inconsistent"));
                }
            }
        }
        Ok(receiver)
    }
}

fn verify_manifest_against_header(
    manifest: &SnapshotManifest,
    header: &StreamHeader,
) -> Result<()> {
    manifest.verify_internal_consistency(&FABRIC_HASHER)?;
    if manifest.slot != header.slot
        || manifest.bank_hash != header.bank_hash
        || manifest.state_root != header.state_root
        || manifest.account_count != header.account_count
        || manifest.total_lamports != header.total_lamports
        || manifest.total_data_bytes != header.total_data_bytes
        || manifest.manifest_hash(&FABRIC_HASHER) != header.manifest_hash
    {
        return Err(FabricError::ContentMismatch(
            "manifest disagrees with header",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Fabric facade
// ---------------------------------------------------------------------

/// The versioned state fabric: one bank index plus its
/// compaction governor. Consensus decisions (root candidate,
/// snapshot pins) are inputs, never invented here.
#[derive(Debug, Clone)]
pub struct StateFabric {
    forks: BankForks,
    governor: GovernorConfig,
    /// Anti-starvation state: consecutive over-budget deferrals
    /// for `deferred_candidate` (see
    /// [`GOVERNOR_MAX_CONSECUTIVE_DEFERRALS`]).
    consecutive_deferrals: u64,
    deferred_candidate: Option<Slot>,
}

impl StateFabric {
    pub fn genesis(
        config: BankConfig,
        governor: GovernorConfig,
        slot: Slot,
        accounts: Vec<(AccountId, Account)>,
    ) -> Result<Self> {
        governor.validate()?;
        Ok(Self {
            forks: BankForks::genesis(config, slot, accounts, &FABRIC_HASHER)?,
            governor,
            consecutive_deferrals: 0,
            deferred_candidate: None,
        })
    }

    /// Wrap an existing bank index. Banks in it must have been
    /// frozen under [`FABRIC_HASHER`]; verification operations
    /// fail closed if they were not.
    pub fn from_forks(forks: BankForks, governor: GovernorConfig) -> Result<Self> {
        governor.validate()?;
        Ok(Self {
            forks,
            governor,
            consecutive_deferrals: 0,
            deferred_candidate: None,
        })
    }

    /// Restart a fabric from a completed, consensus-pinned
    /// snapshot stream (see [`SnapshotReceiver::restart`]).
    pub fn restart(
        receiver: &SnapshotReceiver,
        config: BankConfig,
        governor: GovernorConfig,
        pins: SnapshotPins,
    ) -> Result<Self> {
        governor.validate()?;
        Ok(Self {
            forks: receiver.restart(config, pins)?,
            governor,
            consecutive_deferrals: 0,
            deferred_candidate: None,
        })
    }

    pub fn forks(&self) -> &BankForks {
        &self.forks
    }

    pub fn forks_mut(&mut self) -> &mut BankForks {
        &mut self.forks
    }

    pub fn into_forks(self) -> BankForks {
        self.forks
    }

    pub fn governor_config(&self) -> &GovernorConfig {
        &self.governor
    }

    /// Freeze an open bank under the fabric hasher.
    pub fn freeze_bank(&mut self, slot: Slot) -> Result<Hash32> {
        Ok(self.forks.freeze_bank(slot, &FABRIC_HASHER)?)
    }

    /// Differential checkpoint for a frozen bank.
    pub fn checkpoint(&self, slot: Slot) -> Result<Checkpoint> {
        Ok(Checkpoint::from_manifest(
            &self.forks.snapshot_manifest(slot, &FABRIC_HASHER)?,
        ))
    }

    /// Open a streaming snapshot over a frozen bank.
    pub fn streamer(
        &self,
        slot: Slot,
        trust: TrustLabel,
        manifest_chunk_bytes: usize,
    ) -> Result<SnapshotStreamer<'_>> {
        SnapshotStreamer::new(&self.forks, slot, trust, manifest_chunk_bytes)
    }

    /// Current compaction pressure.
    pub fn pressure(&self) -> FabricPressure {
        let bounds = self.forks.bounds_report();
        let entries_permille = permille(
            bounds.index_entries as u64,
            self.governor.max_index_entries as u64,
        );
        let banks_permille = permille(bounds.banks as u64, self.governor.max_banks as u64);
        let distance_permille = permille(
            bounds.max_root_distance,
            self.governor.max_root_distance_slots,
        );
        FabricPressure {
            root_slot: bounds.root_slot,
            banks: bounds.banks,
            index_entries: bounds.index_entries,
            index_account_ids: bounds.index_account_ids,
            max_root_distance: bounds.max_root_distance,
            entries_permille,
            banks_permille,
            distance_permille,
            pressure_permille: entries_permille.max(banks_permille).max(distance_permille),
        }
    }

    /// Exact retained-vs-live growth measurement as seen from
    /// bank `tip_slot`; see [`measure_growth`].
    pub fn measure_growth(&self, tip_slot: Slot) -> Result<GrowthMeasurement> {
        measure_growth(&self.forks, tip_slot)
    }

    fn reset_deferrals(&mut self) {
        self.consecutive_deferrals = 0;
        self.deferred_candidate = None;
    }

    /// One governed compaction step.
    ///
    /// `consensus_root_candidate` is the slot consensus has
    /// rooted (or `None`). Compaction — rooted pruning of all
    /// history at/below the candidate and of every fork not
    /// containing it — runs only when pressure is at/above the
    /// trigger, the candidate is a usable frozen descendant of
    /// the current root, and either the deterministic work
    /// estimate fits the per-step budget, pressure is critical,
    /// or the same candidate has already been deferred
    /// [`GOVERNOR_MAX_CONSECUTIVE_DEFERRALS`] times in a row
    /// (anti-starvation escalation, flagged in the outcome).
    /// Every other outcome is named in the decision and prunes
    /// nothing; only the deferral streak may change.
    pub fn govern(&mut self, consensus_root_candidate: Option<Slot>) -> Result<GovernorOutcome> {
        let pressure_before = self.pressure();
        let idle = |decision, max_reclaimable_entries, consecutive_deferrals| GovernorOutcome {
            decision,
            pressure_before,
            pressure_after: None,
            prune: None,
            work_units: 0,
            over_budget: false,
            max_reclaimable_entries,
            consecutive_deferrals,
            escalated_after_deferrals: false,
        };
        if pressure_before.pressure_permille < self.governor.trigger_permille {
            self.reset_deferrals();
            return Ok(idle(GovernorDecision::Idle, None, 0));
        }
        let Some(candidate) = consensus_root_candidate else {
            self.reset_deferrals();
            return Ok(idle(GovernorDecision::BlockedNoConsensusRoot, None, 0));
        };
        let root_slot = self.forks.root_slot();
        if candidate <= root_slot {
            self.reset_deferrals();
            return Ok(idle(
                GovernorDecision::BlockedCandidateNotAdvancing {
                    candidate,
                    root_slot,
                },
                None,
                0,
            ));
        }
        let usable = self
            .forks
            .bank(candidate)
            .is_some_and(|bank| bank.is_frozen() && bank.ancestors.contains(&root_slot));
        if !usable {
            self.reset_deferrals();
            return Ok(idle(
                GovernorDecision::BlockedCandidateUnusable { candidate },
                None,
                0,
            ));
        }
        let live_at_candidate = self.forks.live_accounts(candidate)?.len();
        let max_reclaimable_entries = Some(
            pressure_before
                .index_entries
                .saturating_sub(live_at_candidate),
        );
        let work_units = pressure_before.index_entries as u64 + pressure_before.banks as u64;
        let over_budget = work_units > self.governor.max_work_units_per_step;
        let mut escalated_after_deferrals = false;
        let mut deferrals_endured = 0;
        if over_budget && pressure_before.pressure_permille < self.governor.critical_permille {
            if self.deferred_candidate != Some(candidate) {
                self.reset_deferrals();
                self.deferred_candidate = Some(candidate);
            }
            if self.consecutive_deferrals >= GOVERNOR_MAX_CONSECUTIVE_DEFERRALS {
                // Bounded deferral exhausted: run the prune
                // rather than starve compaction on a
                // sub-critical pressure plateau. Flagged below.
                escalated_after_deferrals = true;
                deferrals_endured = self.consecutive_deferrals;
            } else {
                self.consecutive_deferrals += 1;
                return Ok(idle(
                    GovernorDecision::DeferredOverBudget {
                        work_units,
                        budget: self.governor.max_work_units_per_step,
                    },
                    max_reclaimable_entries,
                    self.consecutive_deferrals,
                ));
            }
        }
        // Verified rooting: the candidate's stored root/bank
        // hash must still match the index exactly before any
        // history is discarded. On error nothing was pruned and
        // the deferral streak is left intact for the retry.
        let prune = self.forks.set_root_verified(candidate, &FABRIC_HASHER)?;
        self.reset_deferrals();
        Ok(GovernorOutcome {
            decision: GovernorDecision::Compacted {
                new_root: candidate,
            },
            pressure_before,
            pressure_after: Some(self.pressure()),
            prune: Some(prune),
            work_units,
            over_budget,
            max_reclaimable_entries,
            consecutive_deferrals: deferrals_endured,
            escalated_after_deferrals,
        })
    }
}

// ---------------------------------------------------------------------
// Bounded reader for canonical encodings
// ---------------------------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(FabricError::Malformed("length overflow"))?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(FabricError::Malformed("truncated encoding"))?;
        self.offset = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }

    fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(
            self.take(16)?.try_into().expect("16 bytes"),
        ))
    }

    fn hash(&mut self) -> Result<Hash32> {
        Ok(self.take(32)?.try_into().expect("32 bytes"))
    }

    fn finish(&self) -> Result<()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(FabricError::Malformed("trailing bytes"))
        }
    }
}
