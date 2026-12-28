//! Turbine shred ingestion + repair service state machine (local model).
//!
//! Scope, exactly: a bounded, deterministic, in-memory model of the
//! pipeline a validator runs between "shreds arrive" and "repair
//! requests leave": dedup window, per-slot / per-FEC-set accounting,
//! missing-shred detection, FEC recovery accounting (32-of-64
//! threshold only; shard math lives in `canonical_net`), repair
//! request planning (deterministic peer selection, throttling,
//! outstanding tracking, timeout / retry caps, orphan and ancestor
//! resolution queue), a retransmit decision model, and metrics.
//!
//! What this is **not**: no sockets, no UDP/QUIC transport, no peer
//! contact, no keys, no funds, no mainnet, no custom crypto. Peer
//! selection here is a deterministic rendezvous-style model, **not**
//! Agave's stake-weighted Turbine shuffle and not Agave's repair
//! peer selection; both need differential proof against a pinned
//! reference client (see `docs/ARCHITECTURE.md`, rows
//! "Repair / Peer selection..." and "Turbine / Retransmit...").
//! Shred structural validation (SIMD-0504 checks, Merkle root,
//! leader signature) is the caller's job via
//! `net_runtime::parse_canonical_shred`; this module consumes
//! already-parsed shred metadata plus a caller-supplied content
//! digest used only for duplicate-vs-conflict detection.
//!
//! FEC threshold accounting is not Reed-Solomon recovery: if the
//! caller's actual RS recovery (over leader-verified leaves) refutes
//! a set's codeword, it must report that via
//! [`ShredIngest::note_fec_codeword_invalid`], which revokes the
//! set's threshold credit and reopens repair for its missing data
//! instead of leaving the slot stuck "complete" with unrecoverable
//! bytes. Without that report this module cannot know the codeword
//! is invalid (see [`AUTHENTICATED_INGEST_LABEL`]).
//!
//! Time is a caller-supplied logical millisecond clock. It is
//! clamped to be monotonic; regressions are counted, never trusted.
//! Every collection is capped by [`ShredIngestConfig`], every
//! counter saturates, and no input can panic this module.
//! Bounds: config rates/bursts/timeouts/horizon are
//! hard-capped (burst <= 60x sustained rate), slots at/above
//! [`MAX_SHRED_SLOT`] and absurd roots are refused before any
//! Merkle/signature work, repair planning charges response-size
//! weighted token cost ([`repair_cost`]) with nonce uniqueness
//! against outstanding/responded nonces, candidate generation
//! and orphan resolution do not rescan O(slots x cap) /
//! O(orphan queue) per call or per shred, responded-nonce
//! eviction is FIFO and never drops a still-outstanding nonce,
//! and an exact re-presentation of an already leader-verified
//! datagram is answered Duplicate without re-running Merkle
//! reconstruction + signature verification.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::hash::sha256;
use crate::net_runtime::{
    CanonicalShredError, CanonicalShredKind, DATA_SHRED_HEADER_BYTES, canonical_shred_merkle_root,
    parse_canonical_shred, turbine_children, turbine_layer_sizes,
    verify_canonical_shred_leader_signature,
};

/// Honest scope label for anything built on this module.
pub const SHRED_INGEST_LABEL: &str = "local shred-ingestion/repair-planning model only: \
    no transport, no peer contacted, peer selection and retransmit rules are models, \
    not Agave Turbine/repair behaviour, no mainnet";

/// Provenance carried by every completeness verdict this module
/// emits ([`SlotStatus::complete`], [`IngestSnapshot::complete_slots`],
/// `slot_complete` in [`IngestOutcome::Accepted`]). "Complete" here
/// is accounting over caller-asserted, unauthenticated shred
/// metadata: no Merkle root, leader signature, or recovered byte
/// was verified by this module, so it is never finality and never
/// proof that replayable block bytes exist. A conflicted slot is
/// never reported complete and never FEC-recovered.
pub const SLOT_COMPLETENESS_PROVENANCE_LABEL: &str = "model completeness only: caller-asserted unauthenticated shred metadata, \
     FEC threshold accounting with no recovered bytes verified, conflicted slots \
     never complete, not finality";

/// Provenance of [`ShredIngest::ingest_authenticated`] verdicts.
/// The leader key is caller-supplied schedule data: this module
/// verifies the signature over the reconstructed Merkle root and
/// the intra-slot chained-root linkage, but cannot know whether
/// the supplied leader is the canonical scheduled leader, whether
/// the FEC set is a valid Reed-Solomon codeword, or how the first
/// FEC set chains to the previous slot (cross-slot linkage is
/// must-prove against a pinned reference client; see
/// `docs/ARCHITECTURE.md`).
pub const AUTHENTICATED_INGEST_LABEL: &str = "authenticated local ingest only: SIMD-0504-shaped parse, Merkle root \
     reconstruction, leader signature over root under caller-supplied scheduled-leader \
     key, intra-slot chained-root linkage, FEC padding/data-complete consistency; \
     schedule canonicity, RS codeword validity, \
     and cross-slot chained-root linkage unverified, no peer contacted, not finality";

/// Provenance of [`DeshredReadiness`]. "Ready" means every data
/// index `0..=last` is accounted present (or FEC-threshold
/// accounted); it does not mean ledger bytes were joined or entry
/// decoding succeeded — that is `canonical_net::deshred_canonical_data_shreds`
/// over retained datagrams, which this accounting module does not retain.
pub const DESHRED_READINESS_LABEL: &str = "deshred accounting readiness only: data indices accounted present or \
     FEC-threshold-accounted, no ledger bytes joined, no entries decoded, \
     recovered bytes unverified, not finality";

/// What this module does **not** prove, however green its tests
/// are. Each item needs live-network proof against real peers
/// (and, for shuffle compatibility, a pinned reference client)
/// before any canonical Turbine claim: actual UDP datagram
/// send/receive and peer reachability, Agave's stake-weighted
/// per-shred shuffle and neighbour retransmit path, retransmit
/// timing under real loss/duplication/reordering, and repair
/// request/response exchange over the wire.
pub const TURBINE_LIVE_PROOF_LABEL: &str = "needs live UDP proof: no datagram sent or received here,     peer reachability, Agave stake-weighted shuffle compatibility, neighbour retransmit     behaviour, and wire repair exchange are all unproven by this local model";

/// Max missing indices sampled in one [`DeshredReadiness`].
pub const DESHRED_MISSING_SAMPLE: usize = 32;
/// Hard cap on [`ShredIngest::ancestor_chain`] walk depth.
pub const HARD_MAX_ANCESTOR_CHAIN: usize = 4_096;

/// SIMD-0504 proposal constant (mirrors `net_runtime::MAX_SHREDS_PER_SLOT`;
/// duplicated so this module stays self-contained for integration).
pub const MAX_SHREDS_PER_SLOT: u32 = 32_768;
/// SIMD-0317/0504 fixed FEC shape: 32 data + 32 coding shreds.
pub const FEC_DATA_SHREDS: u32 = 32;
pub const FEC_CODING_SHREDS: u32 = 32;
/// Present shreds (data + coding) at which a FEC set's missing data
/// shreds become recoverable in this accounting model.
pub const FEC_RECOVERY_THRESHOLD: u32 = 32;
/// Agave `DATA_PLANE_FANOUT` (source-text pin; see networking doc).
pub const TURBINE_DATA_PLANE_FANOUT: u32 = 200;
/// Ancestor-hashes responses carry at most this many pairs
/// (`MAX_ANCESTOR_RESPONSES` in `canonical_net`).
pub const MAX_ANCESTOR_RESPONSES: usize = 30;

// Hard caps: config values above these are rejected, so memory use
// is bounded no matter what a caller (or adversary driving a
// caller) asks for.
pub const HARD_MAX_TRACKED_SLOTS: usize = 4_096;
pub const HARD_MAX_DEDUP_ENTRIES: usize = 1 << 20;
pub const HARD_MAX_OUTSTANDING: usize = 65_536;
pub const HARD_MAX_PEERS: usize = 4_096;
pub const HARD_MAX_ORPHAN_QUEUE: usize = 4_096;
pub const HARD_MAX_RETRY_ENTRIES: usize = 65_536;
pub const HARD_MAX_RETRIES: u32 = 16;
pub const HARD_MAX_PLAN_BATCH: usize = 4_096;
/// Bounds (mirroring `repair_service`): absolute
/// slot sanity bound; a first-seen slot at/above this must not
/// become the `highest_seen` anchor and disable the ahead gate.
pub const MAX_SHRED_SLOT: u64 = 1 << 48;
/// Cap on `max_slots_ahead` (~77 days at 400 ms/slot).
pub const HARD_MAX_SLOTS_AHEAD: u64 = 16_777_216;
/// Rate/burst caps so config cannot disable throttling: repair
/// matches `repair_service::HARD_MAX_RATE_PER_SEC`; retransmit is
/// higher because one slot alone is up to 32,768 data + 32,768
/// coding shreds per ~400 ms.
pub const HARD_MAX_REPAIR_RATE_PER_SEC: u32 = 100_000;
pub const HARD_MAX_RETRANSMIT_RATE_PER_SEC: u32 = 1_000_000;
/// Timeout/backoff/cooldown/staleness cap (10 minutes), matching
/// `repair_service::HARD_MAX_TIMEOUT_MS`.
pub const HARD_MAX_TIMEOUT_MS: u64 = 600_000;
/// Largest datagram a shred can occupy (UDP ceiling in
/// `net_runtime`); plain-path `payload_len` accounting is clamped
/// to this instead of trusting a caller-asserted length.
pub const MAX_SHRED_DATAGRAM_BYTES: u32 = 1_232;
/// Repair token cost by response size (anti-amplification, same
/// weighting as `repair_service::serve_cost`): one shred = 1,
/// orphan chain (<=10 pairs) = 4, ancestor hashes (<=30) = 8.
/// A burst below a class cost can never plan that class
/// (fail-closed); size bursts >= 8 to plan all classes.
pub const REPAIR_COST_SHRED: u64 = 1;
pub const REPAIR_COST_ORPHAN: u64 = 4;
pub const REPAIR_COST_ANCESTOR: u64 = 8;

/// Token cost of planning `key`, proportional to the largest
/// response it can trigger.
pub fn repair_cost(key: &RepairKey) -> u64 {
    match key {
        RepairKey::AncestorHashes { .. } => REPAIR_COST_ANCESTOR,
        RepairKey::Orphan { .. } => REPAIR_COST_ORPHAN,
        _ => REPAIR_COST_SHRED,
    }
}
/// Per-second rate buckets retained (2 minutes of logical time).
pub const RATE_BUCKET_RETENTION_SECS: u64 = 120;

/// Bounded pipeline configuration. [`ShredIngest::new`] rejects
/// zero or over-hard-cap values instead of silently clamping, so a
/// misconfiguration is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShredIngestConfig {
    /// Max slots tracked at once (complete slots evict first).
    pub max_tracked_slots: usize,
    /// Dedup window capacity (FIFO eviction; slot masks remain the
    /// correctness backstop for tracked slots).
    pub dedup_capacity: usize,
    /// Max repair requests outstanding at once, all peers.
    pub max_outstanding: usize,
    /// Max repair requests outstanding to one peer.
    pub max_outstanding_per_peer: usize,
    /// Max registered repair peers.
    pub max_peers: usize,
    /// Max orphan slots queued for ancestry resolution.
    pub max_orphan_queue: usize,
    /// Max remembered retry/abandon states.
    pub max_retry_entries: usize,
    /// Slots further than this ahead of the highest rooted/seen
    /// slot are dropped as implausible.
    pub max_slots_ahead: u64,
    /// Repair request rate limit (token bucket, requests/second).
    pub repair_requests_per_sec: u32,
    /// Repair token-bucket burst capacity.
    pub repair_burst: u32,
    /// Outstanding request timeout in logical milliseconds.
    pub repair_timeout_ms: u64,
    /// Retry backoff cap in logical milliseconds.
    pub repair_max_backoff_ms: u64,
    /// Attempts per request key before abandonment (1 = no retry).
    pub max_retries: u32,
    /// How long an abandoned key stays abandoned before it may be
    /// planned fresh.
    pub abandon_cooldown_ms: u64,
    /// A slot with unknown extent and no shred for this long is
    /// planned a HighestWindowIndex request.
    pub slot_stale_ms: u64,
    /// Retransmit budget (token bucket, shreds/second).
    pub retransmit_per_sec: u32,
    /// Retransmit token-bucket burst capacity.
    pub retransmit_burst: u32,
    /// Max children one retransmit decision may name (<= fanout).
    pub retransmit_max_children: u32,
}

impl Default for ShredIngestConfig {
    fn default() -> Self {
        Self {
            max_tracked_slots: 512,
            dedup_capacity: 65_536,
            max_outstanding: 1_024,
            max_outstanding_per_peer: 64,
            max_peers: 512,
            max_orphan_queue: 256,
            max_retry_entries: 8_192,
            max_slots_ahead: 1_024,
            repair_requests_per_sec: 100,
            repair_burst: 200,
            repair_timeout_ms: 2_000,
            repair_max_backoff_ms: 30_000,
            max_retries: 5,
            abandon_cooldown_ms: 60_000,
            slot_stale_ms: 1_000,
            retransmit_per_sec: 5_000,
            retransmit_burst: 10_000,
            retransmit_max_children: TURBINE_DATA_PLANE_FANOUT,
        }
    }
}

/// Why a configuration was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShredIngestConfigError {
    Zero(&'static str),
    AboveHardCap(&'static str),
    /// Per-peer cap above global cap, burst below 1, etc.
    Inconsistent(&'static str),
}

impl ShredIngestConfig {
    pub fn validate(&self) -> Result<(), ShredIngestConfigError> {
        use ShredIngestConfigError::*;
        let caps: [(&'static str, usize, usize); 7] = [
            (
                "max_tracked_slots",
                self.max_tracked_slots,
                HARD_MAX_TRACKED_SLOTS,
            ),
            (
                "dedup_capacity",
                self.dedup_capacity,
                HARD_MAX_DEDUP_ENTRIES,
            ),
            (
                "max_outstanding",
                self.max_outstanding,
                HARD_MAX_OUTSTANDING,
            ),
            ("max_peers", self.max_peers, HARD_MAX_PEERS),
            (
                "max_orphan_queue",
                self.max_orphan_queue,
                HARD_MAX_ORPHAN_QUEUE,
            ),
            (
                "max_retry_entries",
                self.max_retry_entries,
                HARD_MAX_RETRY_ENTRIES,
            ),
            (
                "max_outstanding_per_peer",
                self.max_outstanding_per_peer,
                HARD_MAX_OUTSTANDING,
            ),
        ];
        for (name, value, cap) in caps {
            if value == 0 {
                return Err(Zero(name));
            }
            if value > cap {
                return Err(AboveHardCap(name));
            }
        }
        if self.max_outstanding_per_peer > self.max_outstanding {
            return Err(Inconsistent("max_outstanding_per_peer > max_outstanding"));
        }
        if self.max_slots_ahead == 0 {
            return Err(Zero("max_slots_ahead"));
        }
        if self.repair_requests_per_sec == 0 || self.repair_burst == 0 {
            return Err(Zero("repair rate/burst"));
        }
        if self.repair_timeout_ms == 0 {
            return Err(Zero("repair_timeout_ms"));
        }
        if self.repair_max_backoff_ms < self.repair_timeout_ms {
            return Err(Inconsistent("repair_max_backoff_ms < repair_timeout_ms"));
        }
        if self.max_retries == 0 {
            return Err(Zero("max_retries"));
        }
        if self.max_retries > HARD_MAX_RETRIES {
            return Err(AboveHardCap("max_retries"));
        }
        if self.retransmit_per_sec == 0 || self.retransmit_burst == 0 {
            return Err(Zero("retransmit rate/burst"));
        }
        if self.retransmit_max_children == 0 {
            return Err(Zero("retransmit_max_children"));
        }
        if self.retransmit_max_children > TURBINE_DATA_PLANE_FANOUT {
            return Err(AboveHardCap("retransmit_max_children"));
        }
        // Rates/bursts/timeouts/horizon cannot disable
        // throttling or strand repair in near-infinite backoff.
        if self.max_slots_ahead > HARD_MAX_SLOTS_AHEAD {
            return Err(AboveHardCap("max_slots_ahead"));
        }
        if self.repair_requests_per_sec > HARD_MAX_REPAIR_RATE_PER_SEC {
            return Err(AboveHardCap("repair_requests_per_sec"));
        }
        if self.repair_burst > HARD_MAX_REPAIR_RATE_PER_SEC {
            return Err(AboveHardCap("repair_burst"));
        }
        if self.retransmit_per_sec > HARD_MAX_RETRANSMIT_RATE_PER_SEC {
            return Err(AboveHardCap("retransmit_per_sec"));
        }
        if self.retransmit_burst > HARD_MAX_RETRANSMIT_RATE_PER_SEC {
            return Err(AboveHardCap("retransmit_burst"));
        }
        // Burst may not dwarf the sustained rate, or a 1/s limit
        // with a huge burst is an amplification window.
        if self.repair_burst > self.repair_requests_per_sec.saturating_mul(60).max(64) {
            return Err(Inconsistent(
                "repair_burst exceeds 60x sustained rate (min allowance 64)",
            ));
        }
        if self.retransmit_burst > self.retransmit_per_sec.saturating_mul(60).max(64) {
            return Err(Inconsistent(
                "retransmit_burst exceeds 60x sustained rate (min allowance 64)",
            ));
        }
        for (name, value) in [
            ("repair_timeout_ms", self.repair_timeout_ms),
            ("repair_max_backoff_ms", self.repair_max_backoff_ms),
            ("abandon_cooldown_ms", self.abandon_cooldown_ms),
            ("slot_stale_ms", self.slot_stale_ms),
        ] {
            if value > HARD_MAX_TIMEOUT_MS {
                return Err(AboveHardCap(name));
            }
        }
        Ok(())
    }
}

/// Data vs coding shred. Index spaces overlap (both live inside
/// `[fec_set_index, fec_set_index + 32)`), so kind is part of
/// identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShredKind {
    Data,
    Coding,
}

/// Where a shred came from. Drives repair fulfilment accounting and
/// the retransmit model (only Turbine first-seen shreds forward).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShredSource {
    Turbine,
    Repair,
    /// Rebuilt locally by FEC recovery (shard math elsewhere).
    Recovered,
    /// Produced by this node as leader.
    Local,
}

/// Identity of one shred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShredId {
    pub slot: u64,
    pub kind: ShredKind,
    pub index: u32,
}

/// One parsed shred presented to the pipeline. Structural validity
/// (variant, Merkle proof, leader signature) must already have been
/// checked by the caller; the checks repeated here are the cheap
/// index/FEC bounds the accounting depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngestShred {
    pub slot: u64,
    pub kind: ShredKind,
    pub index: u32,
    pub fec_set_index: u32,
    /// Data shreds only: slots back to the parent slot.
    pub parent_offset: Option<u16>,
    /// Data shreds only: this is the slot's final data shred.
    pub last_in_slot: bool,
    /// Payload length for byte accounting (bounded by caller).
    pub payload_len: u32,
    /// Caller-computed content digest; equality distinguishes a
    /// duplicate from a conflicting (equivocating) shred.
    pub content_digest: [u8; 32],
    pub source: ShredSource,
}

impl IngestShred {
    pub fn id(&self) -> ShredId {
        ShredId {
            slot: self.slot,
            kind: self.kind,
            index: self.index,
        }
    }
}

/// Why a shred was structurally invalid for accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidShred {
    IndexOutOfRange,
    FecSetIndexNotMultipleOf32,
    IndexOutsideFecSet,
    ParentOffsetOnCodingShred,
    LastInSlotOnCodingShred,
    ParentOffsetZero,
    ParentOffsetBeyondSlot,
}

/// Result of one [`ShredIngest::ingest`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    Accepted {
        /// Data shreds this arrival made FEC-recoverable.
        recovered_now: u32,
        /// The slot became (or already was) fully accounted.
        slot_complete: bool,
        /// An outstanding repair request this shred fulfilled.
        repair_fulfilled: bool,
    },
    /// Same identity, same digest (or already FEC-recovered; a
    /// real arrival for a recovered position still converts it to
    /// present data and records its digest). Also the outcome for
    /// a leader-signed copy disputing a plain first copy at the
    /// same identity: the slot is plain-tainted immediately and
    /// cannot read complete/deshred-ready until signed evidence
    /// adjudicates the whole slot; the caller must replace the
    /// plain copy with the signed datagram.
    Duplicate,
    /// Same identity, different digest: equivocation evidence.
    /// First copy wins; the slot is flagged conflicted.
    Conflict,
    /// Slot at or below the root: already finalized history.
    DroppedTooOld,
    /// Slot implausibly far ahead of anything rooted/seen.
    DroppedTooFarAhead,
    /// Slot table full and no complete slot evictable.
    DroppedSlotCapacity,
    Invalid(InvalidShred),
}

/// Per-FEC-set accounting. Masks are over positions `0..32` inside
/// the set; coding position = `index - fec_set_index`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FecSetAccounting {
    pub data_mask: u32,
    pub coding_mask: u32,
    /// Data positions accounted via the FEC threshold, not
    /// arrival. Threshold accounting only: no Reed-Solomon
    /// recovery ran and no recovered bytes exist in this module
    /// (see [`SLOT_COMPLETENESS_PROVENANCE_LABEL`]). Always zero
    /// for a conflicted slot and for a codeword-invalid set.
    pub recovered_mask: u32,
    /// The caller reported (via
    /// [`ShredIngest::note_fec_codeword_invalid`]) that actual
    /// Reed-Solomon recovery over this set's leaves refuted the
    /// codeword. Threshold credit is revoked and never re-granted
    /// for this set: only data shreds that actually arrive count
    /// toward completeness, and missing data is repair-plannable
    /// again. Present-leaf census (`data_mask`/`coding_mask`) is
    /// retained; the individual leader-signed leaves are not
    /// thereby distrusted, only recovery from them.
    pub codeword_invalid: bool,
}

impl FecSetAccounting {
    pub fn present(&self) -> u32 {
        self.data_mask.count_ones() + self.coding_mask.count_ones()
    }
    /// Threshold census reached **and** the codeword has not been
    /// refuted by the caller's RS recovery. A codeword-invalid
    /// set at/above threshold is not recoverable however many
    /// leaves are present.
    pub fn recoverable(&self) -> bool {
        !self.codeword_invalid && self.present() >= FEC_RECOVERY_THRESHOLD
    }
    /// Audit naming: the 32-of-64 threshold is reached. This
    /// does not mean any shard was actually recovered or verified.
    pub fn fec_threshold_reached(&self) -> bool {
        self.recoverable()
    }
    /// Data positions neither present nor recovered.
    pub fn missing_data_mask(&self) -> u32 {
        !(self.data_mask | self.recovered_mask)
    }
}

/// Snapshot of one tracked slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotStatus {
    pub slot: u64,
    pub parent_slot: Option<u64>,
    pub fec_sets: usize,
    pub data_present: u32,
    pub coding_present: u32,
    pub data_recovered: u32,
    pub highest_data_index: Option<u32>,
    pub last_in_slot_index: Option<u32>,
    /// Last index known, every data shred `0..=last` present or
    /// FEC-threshold-accounted, and the slot is not conflicted.
    /// Model accounting only; see `label`.
    pub complete: bool,
    /// Provenance of `complete`/`data_recovered`:
    /// [`SLOT_COMPLETENESS_PROVENANCE_LABEL`], carried in the value
    /// so a caller branching on `complete` cannot lose it.
    pub label: &'static str,
    /// A conflicting shred was seen for this slot.
    pub conflicted: bool,
    /// FEC sets whose codeword the caller refuted via RS
    /// recovery ([`ShredIngest::note_fec_codeword_invalid`]);
    /// those sets carry no threshold credit.
    pub fec_codeword_invalid_sets: usize,
    /// Placeholder created by `expect_slot`/ancestor resolution with
    /// no shred yet.
    pub wanted_only: bool,
    pub first_seen_ms: u64,
    pub last_shred_ms: u64,
}

/// One repair request identity. Mirrors the signed-header repair
/// kinds in `canonical_net` (WindowIndex 8, HighestWindowIndex 9,
/// Orphan 10, AncestorHashes 11); encoding/signing is that module's
/// job, planning is this one's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RepairKey {
    WindowIndex { slot: u64, index: u32 },
    HighestWindowIndex { slot: u64 },
    Orphan { slot: u64 },
    AncestorHashes { slot: u64 },
}

impl RepairKey {
    pub fn slot(&self) -> u64 {
        match *self {
            Self::WindowIndex { slot, .. }
            | Self::HighestWindowIndex { slot }
            | Self::Orphan { slot }
            | Self::AncestorHashes { slot } => slot,
        }
    }
    /// Canonical repair discriminant (see `canonical_net`).
    pub fn discriminant(&self) -> u32 {
        match self {
            Self::WindowIndex { .. } => 8,
            Self::HighestWindowIndex { .. } => 9,
            Self::Orphan { .. } => 10,
            Self::AncestorHashes { .. } => 11,
        }
    }
}

/// A repair request the caller should now send. The caller owns
/// transport, signing, and the recipient's repair socket; `nonce`
/// is a deterministic per-instance counter for response matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedRepair {
    pub key: RepairKey,
    pub peer: [u8; 32],
    /// 1-based attempt number for this key.
    pub attempt: u32,
    pub nonce: u32,
    pub sent_ms: u64,
    pub deadline_ms: u64,
}

/// One outstanding (sent, unanswered, unexpired) repair request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutstandingRepair {
    pub key: RepairKey,
    pub peer: [u8; 32],
    pub attempt: u32,
    pub nonce: u32,
    pub sent_ms: u64,
    pub deadline_ms: u64,
}

/// Retransmit decision for one shred (model only; Agave's
/// `tvu_forwards` neighbour path is unverified — see module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetransmitDecision {
    Forward {
        max_children: u32,
    },
    SuppressDuplicate,
    SuppressConflict,
    /// Repair/recovered/local shreds are not re-forwarded.
    SuppressSource,
    SuppressTooOld,
    SuppressRateLimited,
}

/// Intra-slot chained-root linkage verdict for one authenticated
/// shred. The chained root carried by FEC set `N > 0` must equal
/// the Merkle root of set `N - 32`; both directions are checked
/// whenever the neighbour anchor is known. Set 0's chained root
/// points outside the slot: recorded, never verified here
/// (cross-slot linkage is must-prove, see
/// [`AUTHENTICATED_INGEST_LABEL`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainLink {
    /// FEC set 0: chained root recorded, linkage unverified.
    FirstFecSetUnverified,
    /// Previous set not yet anchored; linkage will be checked
    /// when it arrives (its root must match this set's claim).
    PreviousSetUnknown,
    VerifiedAgainstPrevious,
    VerifiedAgainstNextClaim,
    VerifiedAgainstBothNeighbours,
}

/// Why authenticated ingest refused a shred. Refused shreds credit
/// no accounting state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthReject {
    /// SIMD-0504-shaped structural parse / root reconstruction.
    Parse(CanonicalShredError),
    /// Header signature does not verify under the supplied
    /// scheduled-leader key over the reconstructed Merkle root.
    BadLeaderSignature,
    /// Slot already pinned to a different leader key.
    LeaderMismatch,
    /// Slot already pinned to a different shred version.
    ShredVersionMismatch { pinned: u16, got: u16 },
    /// Chained vs chained-resigned family disagreement in slot.
    VariantFamilyMismatch,
    /// Same FEC set, different reconstructed Merkle root.
    FecMerkleRootMismatch { fec_set_index: u32 },
    /// Same FEC set, different chained-root field.
    FecChainedRootMismatch { fec_set_index: u32 },
    /// Chained root does not link to the neighbouring FEC set.
    ChainLinkMismatch { fec_set_index: u32 },
    /// Leader-signed data shreds of one FEC set break the
    /// size/padding rule `net_runtime::validate_canonical_fec_set`
    /// enforces over a whole set: after the first non-maximum-size
    /// data shred, later data shreds must be minimum-size, and a
    /// padded set's final data shred must be data-complete.
    /// Checked incrementally (arrival-order independent) before
    /// credit; the slot is flagged conflicted, exactly as for a
    /// Merkle-root mismatch, so the invalid set can never read
    /// complete or deshred-ready.
    FecPaddingInconsistent { fec_set_index: u32 },
    /// Slot already has conflicting evidence; authenticated
    /// shreds are not credited into it (root pruning clears it).
    SlotConflicted,
    /// Verified, but the accounting layer refused it.
    Accounting(IngestOutcome),
}

/// Result of [`ShredIngest::ingest_authenticated`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthIngestOutcome {
    Verified {
        outcome: IngestOutcome,
        merkle_root: [u8; 32],
        chained_root: [u8; 32],
        chain_link: ChainLink,
        /// [`AUTHENTICATED_INGEST_LABEL`].
        label: &'static str,
    },
    Rejected(AuthReject),
}

/// Deshred accounting state of one tracked slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeshredState {
    /// Every data index `0..=last` present as an arrived shred.
    Ready,
    /// Complete only via FEC-threshold accounting: caller must
    /// still run Reed-Solomon recovery and revalidate recovered
    /// shreds before any byte is trusted.
    ReadyViaFecThreshold,
    /// Extent known, data indices still missing.
    MissingData,
    /// Last-in-slot index not yet known.
    ExtentUnknown,
    /// Conflicting evidence: never deshred-ready. Authenticated
    /// (leader-signed) equivocation is permanent for the tracked
    /// slot; unauthenticated plain taint clears only once
    /// leader-signed evidence alone adjudicates the whole slot
    /// (see `authenticated_deshred_adjudicates` in this module).
    Conflicted,
    /// Wanted placeholder, no shred arrived yet.
    WantedOnly,
}

/// Deshred completeness verdict for one slot. See
/// [`DESHRED_READINESS_LABEL`] for exactly what "ready" means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeshredReadiness {
    pub slot: u64,
    pub state: DeshredState,
    pub parent_slot: Option<u64>,
    /// Parent is rooted or tracked (ancestry not blocking).
    pub parent_known: bool,
    pub last_in_slot_index: Option<u32>,
    pub data_present: u32,
    pub data_recovered: u32,
    /// Missing data indices at/below known extent (or highest
    /// seen index when extent is unknown).
    pub missing_count: u32,
    /// First missing indices, ascending, at most
    /// [`DESHRED_MISSING_SAMPLE`].
    pub missing_sample: Vec<u32>,
    /// Every credited shred arrived via authenticated ingest, a
    /// leader is pinned, every FEC set up to the last index has a
    /// verified anchor, and the extent and parent claims are
    /// themselves leader-signed (slot 0 has no parent). False if
    /// any plain credit exists.
    pub fully_authenticated: bool,
    /// FEC sets refuted as invalid codewords by the caller; a
    /// slot can still be `Ready` with a nonzero count when every
    /// data shred arrived present, but never
    /// `ReadyViaFecThreshold` on credit from such a set.
    pub fec_codeword_invalid_sets: usize,
    pub label: &'static str,
}

/// Result of [`ShredIngest::note_fec_codeword_invalid`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FecCodewordInvalidOutcome {
    /// Recorded: threshold credit revoked (`revoked_recovered`
    /// data positions), completeness recomputed, missing data
    /// repair-plannable again.
    Recorded {
        revoked_recovered: u32,
    },
    /// Already recorded for this set; nothing changed (idempotent
    /// under duplicate reports).
    AlreadyRecorded,
    UnknownSlot,
    UnknownFecSet,
    /// `fec_set_index` is not a multiple of 32.
    InvalidFecSetIndex,
    /// Fewer than [`FEC_RECOVERY_THRESHOLD`] leaves present: no
    /// threshold credit exists to revoke, and a premature report
    /// must not block recovery once enough leaves arrive. The
    /// caller should report only after RS recovery over at least
    /// a threshold of leaves refutes the codeword (or a recovered
    /// shred fails revalidation).
    BelowThreshold {
        present: u32,
    },
}

/// How an [`AncestorChain`] walk terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AncestorTermination {
    /// Reached a slot at/below the root: ancestry connected.
    Rooted {
        root: u64,
    },
    /// Parent slot is neither rooted nor tracked: this is the
    /// orphan gap repair must fill.
    UnknownParent {
        parent: u64,
    },
    /// A tracked slot has no recorded parent yet.
    NoParentRecorded {
        slot: u64,
    },
    /// Parent is not below its child (defensive; admission rules
    /// already forbid it, so this also covers cycles).
    NonDescendingParent {
        slot: u64,
        parent: u64,
    },
    DepthLimit,
    /// The starting slot itself is not tracked (and not rooted).
    NotTracked,
}

/// Bounded parent-chain walk from one slot toward the root: the
/// orphan-resolution model. `chain` starts at the queried slot
/// and descends through recorded parents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AncestorChain {
    pub chain: Vec<u64>,
    pub termination: AncestorTermination,
    /// True only for [`AncestorTermination::Rooted`].
    pub connected_to_root: bool,
}

/// Public per-peer repair counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerRepairStats {
    pub peer: [u8; 32],
    pub stake: u64,
    pub outstanding: usize,
    pub sent: u64,
    pub fulfilled: u64,
    pub timeouts: u64,
}

/// Verdict for one repair response presented by (peer, nonce).
/// Matching never fulfils the request: fulfilment is the arrival
/// of the requested shred (or ancestor/orphan resolution), so a
/// matched-but-empty response still times out and retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairResponseVerdict {
    Matched {
        key: RepairKey,
        attempt: u32,
        deadline_ms: u64,
    },
    UnknownNonce,
    WrongPeer {
        key: RepairKey,
        expected_peer: [u8; 32],
    },
    /// Deadline passed; the request was expired (retry/abandon
    /// scheduled) by this check.
    Expired {
        key: RepairKey,
    },
}

/// Counters. All saturate; none wraps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IngestMetrics {
    pub received: u64,
    pub accepted: u64,
    pub duplicates: u64,
    pub conflicts: u64,
    pub invalid: u64,
    pub dropped_too_old: u64,
    pub dropped_too_far_ahead: u64,
    pub dropped_slot_capacity: u64,
    pub bytes_received: u64,
    /// Data shreds accounted via the FEC threshold crossing.
    pub recovered_fec: u64,
    /// Recovered-source shreds ingested from elsewhere.
    pub recovered_ingested: u64,
    pub slots_completed: u64,
    pub slots_evicted: u64,
    pub slots_pruned_by_root: u64,
    pub repair_planned: u64,
    pub repair_fulfilled: u64,
    pub repair_timeouts: u64,
    pub repair_abandoned: u64,
    pub repair_throttled: u64,
    pub orphans_enqueued: u64,
    pub orphans_resolved: u64,
    pub ancestors_enqueued: u64,
    pub retransmitted: u64,
    pub retransmit_suppressed: u64,
    /// Retransmit decisions suppressed by the retransmit dedup
    /// window itself (subset of `retransmit_suppressed`): the same
    /// shred was presented for forwarding twice.
    pub retransmit_dedup_suppressed: u64,
    pub clock_regressions: u64,
    /// Shreds that passed every authenticated-ingest check
    /// (parse, root, leader signature, chain consistency),
    /// including exact duplicates of already-credited shreds.
    pub auth_verified: u64,
    pub auth_rejected_parse: u64,
    pub auth_rejected_signature: u64,
    /// Leader/version/family/FEC-root/chained-root/chain-link/
    /// FEC-padding or conflicted-slot rejections in authenticated
    /// ingest.
    pub auth_rejected_chain: u64,
    /// Authenticated shreds the accounting layer then refused
    /// (too old / too far ahead / slot capacity / digest conflict).
    pub auth_rejected_accounting: u64,
    /// Plain (unauthenticated) conflict taints cleared because
    /// leader-signed evidence alone adjudicated the full slot:
    /// authenticated parent + extent, a verified anchor for every
    /// FEC set up to the extent, every present data shred
    /// authenticated, and each missing data shred covered by an
    /// authenticated-only FEC threshold. Authenticated
    /// equivocation (`conflicted`) is never cleared this way.
    pub plain_taints_cleared_by_authenticated_deshred: u64,
    /// Repair responses matched to an outstanding (peer, nonce).
    pub repair_responses_matched: u64,
    /// Repair responses with unknown nonce, wrong peer, or past
    /// deadline (expired ones are expired by the check itself).
    pub repair_responses_rejected: u64,
    /// Caller reports of RS-refuted FEC codewords accepted by
    /// [`ShredIngest::note_fec_codeword_invalid`].
    pub fec_codeword_invalid_reports: u64,
    /// Threshold-accounted data positions revoked by those
    /// reports (cumulative events, like `recovered_fec`).
    pub fec_recovered_revoked: u64,
    /// Bandwidth accounting: child edges named by
    /// `plan_fanout` Forward plans (leader plans and bare
    /// `decide_retransmit` decisions name no children and add
    /// nothing). Planned, not sent: no datagram leaves here.
    pub retransmit_children_planned: u64,
    /// `children * min(payload_len,
    /// MAX_SHRED_DATAGRAM_BYTES)` summed over those plans.
    /// Caller-asserted payload length, clamped; planned egress
    /// bytes, never measured wire bytes.
    pub retransmit_bytes_planned: u64,
    /// Plans suppressed by a `TurbineBandwidthAccount`
    /// byte budget before the retransmit gate ran (no dedup
    /// entry or rate token consumed; retry may still forward).
    pub retransmit_bandwidth_suppressed: u64,
}

/// Metrics plus current gauges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngestSnapshot {
    /// Provenance of `complete_slots`:
    /// [`SLOT_COMPLETENESS_PROVENANCE_LABEL`].
    pub label: &'static str,
    pub metrics: IngestMetrics,
    pub tracked_slots: usize,
    pub complete_slots: usize,
    pub outstanding: usize,
    pub dedup_entries: usize,
    pub orphan_queue: usize,
    pub peers: usize,
    pub root_slot: Option<u64>,
    pub highest_seen_slot: Option<u64>,
}

/// Verified FEC-set anchor pinned by authenticated ingest: every
/// later authenticated shred of this set must reconstruct the same
/// Merkle root and carry the same chained root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuthFecAnchor {
    merkle_root: [u8; 32],
    chained_root: [u8; 32],
}

/// Compact summary of the leader-signed data-shred sizes seen in
/// one FEC set, sufficient to enforce the padding rule
/// incrementally in any arrival order without retaining sizes:
/// inconsistency is exactly `last_non_min_pos > first_padded_pos`
/// (a non-minimum data shred after padding started), or padding
/// having started while the set's final data shred (position 31)
/// is known not data-complete. Positions are `0..32` inside the
/// set. Only shreds that passed signature/root/chain checks and
/// were credited (or duplicate-upgraded) are recorded, so an
/// unverified datagram can never poison this state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AuthFecPadding {
    first_padded_pos: Option<u32>,
    last_non_min_pos: Option<u32>,
    end_data_complete: Option<bool>,
}

impl AuthFecPadding {
    /// Would recording one more leader-signed data shred
    /// (`position`, `size`, variant `max_size`, data-complete
    /// flag) break the padding rule?
    fn inconsistent_with(
        &self,
        position: u32,
        size: u16,
        max_size: u16,
        data_complete: bool,
    ) -> bool {
        let first_padded = match (self.first_padded_pos, size < max_size) {
            (Some(existing), true) => Some(existing.min(position)),
            (Some(existing), false) => Some(existing),
            (None, true) => Some(position),
            (None, false) => None,
        };
        let last_non_min = match (
            self.last_non_min_pos,
            usize::from(size) > DATA_SHRED_HEADER_BYTES,
        ) {
            (Some(existing), true) => Some(existing.max(position)),
            (Some(existing), false) => Some(existing),
            (None, true) => Some(position),
            (None, false) => None,
        };
        if let (Some(padded), Some(non_min)) = (first_padded, last_non_min)
            && non_min > padded
        {
            return true;
        }
        let end_data_complete = if position == FEC_DATA_SHREDS - 1 {
            Some(data_complete)
        } else {
            self.end_data_complete
        };
        first_padded.is_some() && end_data_complete == Some(false)
    }

    fn record(&mut self, position: u32, size: u16, max_size: u16, data_complete: bool) {
        if size < max_size {
            self.first_padded_pos = Some(
                self.first_padded_pos
                    .map_or(position, |existing| existing.min(position)),
            );
        }
        if usize::from(size) > DATA_SHRED_HEADER_BYTES {
            self.last_non_min_pos = Some(
                self.last_non_min_pos
                    .map_or(position, |existing| existing.max(position)),
            );
        }
        if position == FEC_DATA_SHREDS - 1 {
            self.end_data_complete = Some(data_complete);
        }
    }
}

#[derive(Debug, Clone)]
struct SlotState {
    parent_slot: Option<u64>,
    fec_sets: BTreeMap<u32, FecSetAccounting>,
    highest_data_index: Option<u32>,
    last_in_slot_index: Option<u32>,
    complete: bool,
    conflicted: bool,
    /// Unauthenticated conflict taint. Never blocks
    /// authenticated ingest, repair fulfilment, or retransmit of
    /// leader-signed shreds, and clears only when leader-signed
    /// evidence alone adjudicates the full deshred (see
    /// [`SlotState::authenticated_deshred_adjudicates`]); one
    /// authenticated shred never clears it slot-wide.
    plain_tainted: bool,
    parent_authenticated: bool,
    last_authenticated: bool,
    wanted_only: bool,
    first_seen_ms: u64,
    last_shred_ms: u64,
    /// Scheduled-leader key pinned by the first authenticated
    /// shred of this slot; a different key is a chain rejection.
    auth_leader: Option<[u8; 32]>,
    auth_shred_version: Option<u16>,
    /// Variant family pinned by authenticated ingest (`resigned`).
    auth_resigned: Option<bool>,
    auth_fec: BTreeMap<u32, AuthFecAnchor>,
    /// Leader-signed FEC padding summaries, per FEC set (see
    /// [`AuthFecPadding`]).
    auth_fec_padding: BTreeMap<u32, AuthFecPadding>,
    /// Data positions credited via authenticated ingest, per FEC set.
    auth_data_masks: BTreeMap<u32, u32>,
    auth_coding_masks: BTreeMap<u32, u32>,
    /// Positions this node already forwarded via
    /// `decide_retransmit`, per FEC set. Exact retransmit dedup
    /// for the life of the tracked slot, so a duplicate flood
    /// that evicts the bounded retransmit window (and the dedup
    /// window) can never make an already-forwarded shred forward
    /// again; bounded by the same slot/FEC-set caps as the
    /// authenticated masks.
    forwarded_data_masks: BTreeMap<u32, u32>,
    forwarded_coding_masks: BTreeMap<u32, u32>,
    /// Shreds credited via the unauthenticated path. Any plain
    /// credit makes the slot not fully authenticated, forever
    /// (until root pruning): provenance is never upgraded.
    plain_credits: u32,
}

impl SlotState {
    fn new(now_ms: u64, wanted_only: bool) -> Self {
        Self {
            parent_slot: None,
            fec_sets: BTreeMap::new(),
            highest_data_index: None,
            last_in_slot_index: None,
            complete: false,
            conflicted: false,
            plain_tainted: false,
            parent_authenticated: false,
            last_authenticated: false,
            wanted_only,
            first_seen_ms: now_ms,
            last_shred_ms: now_ms,
            auth_leader: None,
            auth_shred_version: None,
            auth_resigned: None,
            auth_fec: BTreeMap::new(),
            auth_fec_padding: BTreeMap::new(),
            auth_data_masks: BTreeMap::new(),
            auth_coding_masks: BTreeMap::new(),
            forwarded_data_masks: BTreeMap::new(),
            forwarded_coding_masks: BTreeMap::new(),
            plain_credits: 0,
        }
    }

    /// Highest data index known to exist (last-in-slot wins).
    fn extent(&self) -> Option<u32> {
        match (self.last_in_slot_index, self.highest_data_index) {
            (Some(last), _) => Some(last),
            (None, highest) => highest,
        }
    }

    /// Flag equivocation/conflict. A conflicted slot can never be
    /// complete or FEC-recovered: any threshold
    /// accounting already credited is revoked, so `complete` and
    /// `data_recovered` can never be read as clean verdicts for a
    /// slot with conflicting evidence. Irreversible for the life
    /// of the tracked slot; root advancement prunes it.
    fn mark_conflicted(&mut self) {
        self.conflicted = true;
        self.complete = false;
        for set in self.fec_sets.values_mut() {
            set.recovered_mask = 0;
        }
    }
    fn mark_plain_taint(&mut self) {
        self.plain_tainted = true;
        self.complete = false;
        for set in self.fec_sets.values_mut() {
            set.recovered_mask = 0;
        }
    }
    fn any_conflict(&self) -> bool {
        self.conflicted || self.plain_tainted
    }

    /// Whether leader-signed evidence alone adjudicates every
    /// plain dispute in this slot, so `plain_tainted` may clear.
    /// Deliberately strict, because clearing re-enables FEC
    /// threshold credit and the complete/deshred-ready verdicts:
    /// no authenticated equivocation, a pinned leader, the parent
    /// and last-in-slot claims themselves leader-signed, a
    /// verified FEC anchor for every set up to the extent, every
    /// present data shred at/below the extent authenticated (a
    /// plain-only present shred keeps the taint even if the FEC
    /// threshold is met, since deshred would join its bytes), no
    /// present data beyond the extent, and every FEC set with
    /// missing data reaching the recovery threshold from
    /// authenticated shreds alone (plain coding shreds cannot
    /// adjudicate). Plain credits still block
    /// `fully_authenticated`; this only resolves the conflict.
    fn authenticated_deshred_adjudicates(&self, slot: u64) -> bool {
        if self.conflicted || self.auth_leader.is_none() || !self.last_authenticated {
            return false;
        }
        if slot != 0 && !self.parent_authenticated {
            return false;
        }
        let last = match self.last_in_slot_index {
            Some(last) => last,
            None => return false,
        };
        if self.present_beyond(last, false) {
            return false;
        }
        // Leader-signed data beyond the leader-signed extent is
        // equivocation evidence, never adjudicated away (its
        // present bit may already have been pruned as plain junk
        // before the signed copy arrived via the dedup window).
        if self.present_beyond(last, true) {
            return false;
        }
        let mut fec = 0u32;
        while fec <= last {
            if !self.auth_fec.contains_key(&fec) {
                return false;
            }
            let clip = if last >= fec + FEC_DATA_SHREDS - 1 {
                u32::MAX
            } else {
                (1u32 << (last - fec + 1)) - 1
            };
            let present = self
                .fec_sets
                .get(&fec)
                .map_or(0, |set| set.data_mask & clip);
            let auth_data = self.auth_data_masks.get(&fec).copied().unwrap_or(0) & clip;
            if present & !auth_data != 0 {
                return false;
            }
            if clip & !present != 0 {
                // A refuted codeword cannot adjudicate missing
                // data, however many authenticated leaves exist.
                if self
                    .fec_sets
                    .get(&fec)
                    .is_some_and(|set| set.codeword_invalid)
                {
                    return false;
                }
                let auth_coding = self.auth_coding_masks.get(&fec).copied().unwrap_or(0);
                if auth_data.count_ones() + auth_coding.count_ones() < FEC_RECOVERY_THRESHOLD {
                    return false;
                }
            }
            fec += FEC_DATA_SHREDS;
        }
        true
    }

    /// Bits of `mask` (positions inside FEC set `fec`) whose data
    /// index is above `last`.
    fn beyond_bits(fec: u32, last: u32) -> u32 {
        if fec > last {
            u32::MAX
        } else if last >= fec + FEC_DATA_SHREDS - 1 {
            0
        } else {
            !((1u32 << (last - fec + 1)) - 1)
        }
    }

    /// Any credited data position above `last`; with
    /// `authenticated_only`, only leader-signed positions count.
    fn present_beyond(&self, last: u32, authenticated_only: bool) -> bool {
        self.fec_sets.iter().any(|(fec, set)| {
            let beyond = Self::beyond_bits(*fec, last);
            let present = if authenticated_only {
                self.auth_data_masks.get(fec).copied().unwrap_or(0)
            } else {
                set.data_mask
            };
            present & beyond != 0
        })
    }

    /// Drop threshold accounting above the known extent: recovered
    /// positions past the last data index are padding, never data.
    fn prune_recovered_beyond(&mut self, last: u32) {
        for (fec, set) in self.fec_sets.iter_mut() {
            set.recovered_mask &= !Self::beyond_bits(*fec, last);
        }
    }

    /// An authenticated extent is established: unauthenticated
    /// positions above it are junk the leader never signed, so
    /// their masks are dropped (plain-credit provenance is kept,
    /// so `fully_authenticated` still cannot be claimed).
    /// Authenticated positions above it are equivocation evidence
    /// and are retained for the conflicted verdict.
    fn prune_plain_beyond(&mut self, last: u32) {
        let auth_data = &self.auth_data_masks;
        let auth_coding = &self.auth_coding_masks;
        for (fec, set) in self.fec_sets.iter_mut() {
            let beyond = Self::beyond_bits(*fec, last);
            set.data_mask &= !beyond | auth_data.get(fec).copied().unwrap_or(0);
            if *fec > last {
                set.coding_mask &= auth_coding.get(fec).copied().unwrap_or(0);
            }
        }
        self.prune_recovered_beyond(last);
    }

    /// Adjudicate a last-in-slot claim by authentication level,
    /// mirroring the parent-offset rules: authenticated beats
    /// plain, plain never poisons authenticated state, and two
    /// authenticated claims (or authenticated data above an
    /// authenticated extent) are leader equivocation.
    fn note_last_claim(&mut self, index: u32, authenticated: bool) {
        match self.last_in_slot_index {
            None => {
                if authenticated {
                    if self.present_beyond(index, true) {
                        self.mark_conflicted();
                    }
                    self.last_in_slot_index = Some(index);
                    self.last_authenticated = true;
                    self.prune_plain_beyond(index);
                } else if self.present_beyond(index, true) {
                    // Plain truncation claim against leader-signed
                    // data above it: ignored, extent stays unknown
                    // until an authenticated last arrives. No taint:
                    // unauthenticated junk must not poison the slot.
                } else {
                    if self.present_beyond(index, false) {
                        self.mark_plain_taint();
                    }
                    self.last_in_slot_index = Some(index);
                    self.last_authenticated = false;
                    self.prune_recovered_beyond(index);
                }
            }
            Some(existing) if existing == index => {
                if authenticated && !self.last_authenticated {
                    self.last_authenticated = true;
                    if self.present_beyond(index, true) {
                        self.mark_conflicted();
                    }
                    self.prune_plain_beyond(index);
                }
            }
            Some(_) if authenticated && !self.last_authenticated => {
                if self.present_beyond(index, true) {
                    self.mark_conflicted();
                }
                self.last_in_slot_index = Some(index);
                self.last_authenticated = true;
                self.prune_plain_beyond(index);
            }
            Some(_) if authenticated => self.mark_conflicted(),
            Some(_) if !self.last_authenticated => self.mark_plain_taint(),
            // Plain claim against an authenticated extent: ignored.
            Some(_) => {}
        }
    }

    fn recompute_complete(&mut self) -> bool {
        let was = self.complete;
        self.complete = !self.conflicted
            && !self.plain_tainted
            && match self.last_in_slot_index {
                Some(last) => {
                    // Mask popcounts, not a per-index scan: O(FEC sets).
                    let mut accounted = 0u32;
                    for (fec, set) in &self.fec_sets {
                        if *fec > last {
                            break;
                        }
                        let clip = if last >= fec + FEC_DATA_SHREDS - 1 {
                            u32::MAX
                        } else {
                            (1u32 << (last - fec + 1)) - 1
                        };
                        accounted += ((set.data_mask | set.recovered_mask) & clip).count_ones();
                    }
                    accounted == last + 1
                }
                None => false,
            };
        self.complete && !was
    }

    /// Missing data indices at/below extent via mask iteration:
    /// O(FEC sets + missing), never O(extent) per call.
    fn missing_indices(&self, limit: usize) -> Vec<u32> {
        let mut out = Vec::new();
        let extent = match self.extent() {
            Some(extent) => extent,
            None => return out,
        };
        let mut fec = 0u32;
        while fec <= extent && out.len() < limit {
            let mut missing = match self.fec_sets.get(&fec) {
                Some(set) => set.missing_data_mask(),
                None => u32::MAX,
            };
            if extent < fec + FEC_DATA_SHREDS - 1 {
                missing &= (1u32 << (extent - fec + 1)) - 1;
            }
            while missing != 0 && out.len() < limit {
                let pos = missing.trailing_zeros();
                out.push(fec + pos);
                missing &= missing - 1;
            }
            fec += FEC_DATA_SHREDS;
        }
        out
    }
}

#[derive(Debug, Clone, Copy)]
struct PeerState {
    stake: u64,
    outstanding: usize,
    sent: u64,
    fulfilled: u64,
    timeouts: u64,
}

#[derive(Debug, Clone, Copy)]
struct RetryState {
    attempts: u32,
    next_eligible_ms: u64,
    abandoned_until_ms: u64,
}

/// Millitoken bucket: 1000 millitokens = 1 action. Integer-only so
/// throttling is exactly reproducible.
#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    millitokens: u64,
    rate_per_sec: u32,
    burst: u32,
    last_refill_ms: u64,
}

impl TokenBucket {
    fn new(rate_per_sec: u32, burst: u32) -> Self {
        Self {
            millitokens: u64::from(burst) * 1_000,
            rate_per_sec,
            burst,
            last_refill_ms: 0,
        }
    }
    fn refill(&mut self, now_ms: u64) {
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        if elapsed == 0 {
            return;
        }
        self.last_refill_ms = now_ms;
        // rate/sec * elapsed_ms = millitokens earned.
        let earned = u64::from(self.rate_per_sec).saturating_mul(elapsed);
        let cap = u64::from(self.burst) * 1_000;
        self.millitokens = self.millitokens.saturating_add(earned).min(cap);
    }
    fn try_take(&mut self, now_ms: u64) -> bool {
        self.try_take_n(now_ms, 1)
    }
    fn try_take_n(&mut self, now_ms: u64, n: u64) -> bool {
        self.refill(now_ms);
        let cost = n.saturating_mul(1_000);
        if self.millitokens >= cost {
            self.millitokens -= cost;
            true
        } else {
            false
        }
    }
}

/// The ingestion + repair-planning state machine.
#[derive(Debug)]
pub struct ShredIngest {
    config: ShredIngestConfig,
    slots: BTreeMap<u64, SlotState>,
    dedup_order: VecDeque<ShredId>,
    dedup: BTreeMap<ShredId, ([u8; 32], bool)>,
    peers: BTreeMap<[u8; 32], PeerState>,
    outstanding: BTreeMap<RepairKey, OutstandingRepair>,
    retries: BTreeMap<RepairKey, RetryState>,
    orphan_queue: BTreeSet<u64>,
    /// Retransmit dedup window: shreds already forwarded, so a
    /// second forward decision for the same shred is suppressed
    /// even if the caller presents it as first-seen again.
    retransmit_seen: BTreeMap<ShredId, [u8; 32]>,
    retransmit_seen_order: VecDeque<ShredId>,
    repair_bucket: TokenBucket,
    retransmit_bucket: TokenBucket,
    root_slot: Option<u64>,
    highest_seen_slot: Option<u64>,
    last_now_ms: u64,
    next_nonce: u32,
    responded_nonces: BTreeSet<u32>,
    /// FIFO order for `responded_nonces` eviction (the
    /// old clear-all at the cap re-enabled replay of every
    /// still-outstanding matched nonce at once).
    responded_nonce_order: VecDeque<u32>,
    /// Orphan-resolution state version: bumped when a slot is
    /// inserted/removed, a parent link changes, or the root
    /// moves. `resolve_orphans` skips its queue scan when the
    /// version is unchanged, so a shred flood on tracked slots
    /// cannot force an O(orphan-queue) scan per shred.
    orphan_state_version: u64,
    orphan_resolved_version: u64,
    rate_buckets: VecDeque<(u64, u64)>, // (second, received count)
    metrics: IngestMetrics,
}

fn sat(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

/// Deterministic 64-bit mix (splitmix64 finalizer). Not crypto; only
/// spreads peer-selection ranks reproducibly.
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

impl ShredIngest {
    pub fn new(config: ShredIngestConfig) -> Result<Self, ShredIngestConfigError> {
        config.validate()?;
        Ok(Self {
            repair_bucket: TokenBucket::new(config.repair_requests_per_sec, config.repair_burst),
            retransmit_bucket: TokenBucket::new(config.retransmit_per_sec, config.retransmit_burst),
            config,
            slots: BTreeMap::new(),
            dedup_order: VecDeque::new(),
            dedup: BTreeMap::new(),
            peers: BTreeMap::new(),
            outstanding: BTreeMap::new(),
            retries: BTreeMap::new(),
            orphan_queue: BTreeSet::new(),
            retransmit_seen: BTreeMap::new(),
            retransmit_seen_order: VecDeque::new(),
            root_slot: None,
            highest_seen_slot: None,
            last_now_ms: 0,
            next_nonce: 1,
            responded_nonces: BTreeSet::new(),
            responded_nonce_order: VecDeque::new(),
            orphan_state_version: 1,
            orphan_resolved_version: 0,
            rate_buckets: VecDeque::new(),
            metrics: IngestMetrics::default(),
        })
    }

    pub fn config(&self) -> &ShredIngestConfig {
        &self.config
    }

    /// Clamp caller time to monotonic; count regressions.
    fn now(&mut self, now_ms: u64) -> u64 {
        if now_ms < self.last_now_ms {
            sat(&mut self.metrics.clock_regressions);
            self.last_now_ms
        } else {
            self.last_now_ms = now_ms;
            now_ms
        }
    }

    fn touch_orphan_state(&mut self) {
        self.orphan_state_version = self.orphan_state_version.wrapping_add(1);
    }

    fn record_rate(&mut self, now_ms: u64) {
        let second = now_ms / 1_000;
        match self.rate_buckets.back_mut() {
            Some((sec, count)) if *sec == second => *count = count.saturating_add(1),
            _ => self.rate_buckets.push_back((second, 1)),
        }
        while let Some((sec, _)) = self.rate_buckets.front() {
            if second.saturating_sub(*sec) > RATE_BUCKET_RETENTION_SECS {
                self.rate_buckets.pop_front();
            } else {
                break;
            }
        }
    }

    /// Received shreds per second over the trailing `window_secs`
    /// (1..=120), in milli-shreds/sec for exact integer comparison.
    /// This is an input-rate measurement of what the caller fed the
    /// pipeline, never a network throughput claim.
    pub fn received_milli_per_sec(&self, now_ms: u64, window_secs: u64) -> u64 {
        let window = window_secs.clamp(1, RATE_BUCKET_RETENTION_SECS);
        let now_sec = now_ms.max(self.last_now_ms) / 1_000;
        let mut total: u64 = 0;
        for (sec, count) in &self.rate_buckets {
            if now_sec.saturating_sub(*sec) < window {
                total = total.saturating_add(*count);
            }
        }
        total.saturating_mul(1_000) / window
    }

    // -----------------------------------------------------------------
    // Peers
    // -----------------------------------------------------------------

    /// Register or update a repair peer. Returns false when the
    /// peer table is full and this is a new peer.
    pub fn register_peer(&mut self, peer: [u8; 32], stake: u64) -> bool {
        if let Some(state) = self.peers.get_mut(&peer) {
            state.stake = stake;
            return true;
        }
        if self.peers.len() >= self.config.max_peers {
            // A staked peer may displace an idle zero-stake
            // Sybil entry instead of being locked out.
            if stake > 0 {
                if let Some(victim) = self
                    .peers
                    .iter()
                    .find(|(_, st)| st.stake == 0 && st.outstanding == 0)
                    .map(|(p, _)| *p)
                {
                    self.peers.remove(&victim);
                } else {
                    return false;
                }
            } else {
                return false;
            }
        }
        self.peers.insert(
            peer,
            PeerState {
                stake,
                outstanding: 0,
                sent: 0,
                fulfilled: 0,
                timeouts: 0,
            },
        );
        true
    }

    /// Remove a peer; its outstanding requests are cancelled (keys
    /// become immediately re-plannable, attempts preserved).
    pub fn remove_peer(&mut self, peer: &[u8; 32]) -> usize {
        self.peers.remove(peer);
        let keys: Vec<RepairKey> = self
            .outstanding
            .values()
            .filter(|o| &o.peer == peer)
            .map(|o| o.key)
            .collect();
        for key in &keys {
            self.outstanding.remove(key);
        }
        keys.len()
    }

    /// Deterministic stake-weighted peer choice for one request:
    /// rendezvous rank `mix(key, peer, attempt) / max(stake, 1)`,
    /// lowest wins, peer id breaks ties. The division is compared
    /// exactly by u128 cross-multiplication: integer
    /// division collapsed every stake above the 64-bit mix to
    /// rank 0, so the lowest pubkey among whales won every key
    /// and attempt deterministically. Same inputs, same peer, on
    /// every machine; a different attempt re-rolls the rank so
    /// retries tend to land on a different peer. This is a model,
    /// not Agave's selection (see module docs).
    #[allow(clippy::chunks_exact_to_as_chunks)] // MSRV 1.87 < as_chunks 1.88
    fn select_peer(&self, key: &RepairKey, attempt: u32) -> Option<[u8; 32]> {
        let (slot, index, disc) = match *key {
            RepairKey::WindowIndex { slot, index } => (slot, u64::from(index), 8u64),
            RepairKey::HighestWindowIndex { slot } => (slot, 0, 9),
            RepairKey::Orphan { slot } => (slot, 0, 10),
            RepairKey::AncestorHashes { slot } => (slot, 0, 11),
        };
        let seed = mix64(
            slot ^ index.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                ^ disc.wrapping_mul(0xbf58_476d_1ce4_e5b9)
                ^ u64::from(attempt).wrapping_mul(0x94d0_49bb_1331_11eb),
        );
        // (mix, effective stake, peer); rank mix/stake compared
        // exactly below, never materialised by division.
        let mut best: Option<(u64, u64, [u8; 32])> = None;
        // Zero-stake peers only when no staked peer can
        // take the request. Availability, not mere
        // existence — a staked peer saturated at its outstanding
        // cap previously blocked the zero-stake fallback entirely
        // and repair stalled while an idle peer sat registered.
        let any_staked_available = self
            .peers
            .values()
            .any(|st| st.stake > 0 && st.outstanding < self.config.max_outstanding_per_peer);
        for (peer, state) in &self.peers {
            if state.outstanding >= self.config.max_outstanding_per_peer {
                continue;
            }
            if any_staked_available && state.stake == 0 {
                continue;
            }
            let mut peer_mix = seed;
            for chunk in peer.chunks_exact(8) {
                let word = u64::from_le_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
                ]);
                peer_mix = mix64(peer_mix ^ word);
            }
            let stake = state.stake.max(1);
            // mix/stake ? best_mix/best_stake, exact in u128:
            // (2^64-1) * u64::MAX still fits.
            let better = match best {
                None => true,
                Some((best_mix, best_stake, best_peer)) => {
                    let left = u128::from(peer_mix) * u128::from(best_stake);
                    let right = u128::from(best_mix) * u128::from(stake);
                    left < right || (left == right && *peer < best_peer)
                }
            };
            if better {
                best = Some((peer_mix, stake, *peer));
            }
        }
        best.map(|(_, _, peer)| peer)
    }

    // -----------------------------------------------------------------
    // Slot lifecycle
    // -----------------------------------------------------------------

    /// Advance the root: slots `<= root` are finalized history.
    /// Their state, outstanding requests, retries, and orphan
    /// entries are dropped. Root never moves backwards.
    pub fn set_root(&mut self, root: u64) {
        // An absurd root would prune everything and,
        // root being monotonic, brick ingestion permanently.
        if root >= MAX_SHRED_SLOT || self.root_slot.is_some_and(|r| root <= r) {
            return;
        }
        self.root_slot = Some(root);
        self.touch_orphan_state();
        let pruned: Vec<u64> = self.slots.keys().copied().filter(|s| *s <= root).collect();
        for slot in &pruned {
            self.slots.remove(slot);
            sat(&mut self.metrics.slots_pruned_by_root);
        }
        self.outstanding.retain(|key, _| key.slot() > root);
        self.retries.retain(|key, _| key.slot() > root);
        self.orphan_queue.retain(|slot| *slot > root);
        self.recount_peer_outstanding();
        // Orphans whose parent is now rooted are resolved.
        self.resolve_orphans();
    }

    fn recount_peer_outstanding(&mut self) {
        for state in self.peers.values_mut() {
            state.outstanding = 0;
        }
        let peers: Vec<[u8; 32]> = self.outstanding.values().map(|o| o.peer).collect();
        for peer in peers {
            if let Some(state) = self.peers.get_mut(&peer) {
                state.outstanding += 1;
            }
        }
    }

    /// Declare that a slot is wanted (e.g. from a leader schedule
    /// or ancestor resolution) before any shred arrives, so repair
    /// planning can ask for its highest shred. Returns false if the
    /// slot is rooted, implausibly ahead, or the table is full.
    pub fn expect_slot(&mut self, slot: u64, parent_slot: Option<u64>, now_ms: u64) -> bool {
        let now = self.now(now_ms);
        if slot >= MAX_SHRED_SLOT || self.root_slot.is_some_and(|r| slot <= r) {
            return false;
        }
        if self.too_far_ahead(slot) {
            return false;
        }
        if parent_slot.is_some_and(|parent| parent >= slot) {
            return false;
        }
        if self.slots.contains_key(&slot) {
            let mut parent_changed = false;
            if let Some(state) = self.slots.get_mut(&slot) {
                match (state.parent_slot, parent_slot) {
                    (None, parent) => {
                        parent_changed = parent.is_some();
                        state.parent_slot = parent;
                    }
                    (Some(existing), Some(parent))
                        if existing != parent && !state.parent_authenticated =>
                    {
                        state.mark_plain_taint();
                    }
                    _ => {}
                }
            }
            if parent_changed {
                self.touch_orphan_state();
            }
            self.maybe_enqueue_orphan(slot);
            self.resolve_orphans();
            return true;
        }
        if !self.make_slot_room() {
            return false;
        }
        let mut state = SlotState::new(now, true);
        state.parent_slot = parent_slot;
        self.slots.insert(slot, state);
        self.touch_orphan_state();
        self.note_seen(slot);
        self.maybe_enqueue_orphan(slot);
        // This slot may be the missing parent of a queued orphan:
        // resolve (and cancel its orphan/ancestor requests) now,
        // not at the next ingest/plan.
        self.resolve_orphans();
        true
    }

    fn note_seen(&mut self, slot: u64) {
        self.highest_seen_slot = Some(self.highest_seen_slot.map_or(slot, |h| h.max(slot)));
    }

    fn too_far_ahead(&self, slot: u64) -> bool {
        let anchor = match (self.root_slot, self.highest_seen_slot) {
            (Some(r), Some(h)) => r.max(h),
            (Some(r), None) => r,
            (None, Some(h)) => h,
            (None, None) => return false,
        };
        slot > anchor.saturating_add(self.config.max_slots_ahead)
    }

    /// Ensure room for one more slot, evicting the oldest complete
    /// slot if needed. In-progress slots are never evicted.
    fn make_slot_room(&mut self) -> bool {
        if self.slots.len() < self.config.max_tracked_slots {
            return true;
        }
        // Complete first, then oldest wanted-only placeholder
        // (never a slot with shreds in progress).
        let victim = self
            .slots
            .iter()
            .find(|(_, state)| state.complete)
            .map(|(slot, _)| *slot)
            .or_else(|| {
                self.slots
                    .iter()
                    .filter(|(_, state)| state.wanted_only)
                    .min_by_key(|(_, state)| state.first_seen_ms)
                    .map(|(slot, _)| *slot)
            });
        match victim {
            Some(slot) => {
                self.slots.remove(&slot);
                self.touch_orphan_state();
                self.outstanding.retain(|key, _| key.slot() != slot);
                self.retries.retain(|key, _| key.slot() != slot);
                self.orphan_queue.remove(&slot);
                self.recount_peer_outstanding();
                sat(&mut self.metrics.slots_evicted);
                true
            }
            None => false,
        }
    }

    fn maybe_enqueue_orphan(&mut self, slot: u64) {
        let parent = match self.slots.get(&slot) {
            Some(state) => state.parent_slot,
            None => return,
        };
        if let Some(parent) = parent {
            // Orphan = parent entirely unknown. A tracked but
            // incomplete parent is window-repair's problem, not
            // ancestry resolution's.
            let parent_known =
                self.root_slot.is_some_and(|r| parent <= r) || self.slots.contains_key(&parent);
            if !parent_known
                && !self.orphan_queue.contains(&slot)
                && self.orphan_queue.len() < self.config.max_orphan_queue
            {
                self.orphan_queue.insert(slot);
                sat(&mut self.metrics.orphans_enqueued);
            }
        }
    }

    /// Refill the orphan queue from tracked slots whose
    /// parent is still unknown. `maybe_enqueue_orphan` drops a
    /// slot silently when the queue is full, and nothing
    /// re-presented it once the queue drained — a burst of
    /// orphans permanently orphaned every later slot whose
    /// shreds had already arrived (duplicates return before the
    /// enqueue call). Refill is ascending-slot deterministic,
    /// bounded by the same queue cap, and runs at repair-plan
    /// time (the queue's only consumer), so the scan is
    /// O(tracked slots) per plan, like candidate generation.
    fn refill_orphan_queue(&mut self) {
        if self.orphan_queue.len() >= self.config.max_orphan_queue {
            return;
        }
        let candidates: Vec<u64> = self
            .slots
            .iter()
            .filter(|(slot, state)| {
                !self.orphan_queue.contains(slot)
                    && state.parent_slot.is_some_and(|parent| {
                        !self.root_slot.is_some_and(|r| parent <= r)
                            && !self.slots.contains_key(&parent)
                    })
            })
            .map(|(slot, _)| *slot)
            .collect();
        for slot in candidates {
            if self.orphan_queue.len() >= self.config.max_orphan_queue {
                break;
            }
            if self.orphan_queue.insert(slot) {
                sat(&mut self.metrics.orphans_enqueued);
            }
        }
    }

    fn resolve_orphans(&mut self) {
        // Nothing that can resolve an orphan changed
        // since the last scan (slot insert/remove, parent-link
        // change, root move all bump the version; enqueueing an
        // orphan cannot resolve one, its parent is by definition
        // still unknown). Skipping keeps ingest O(log n) instead
        // of O(orphan queue) per shred under a shred flood.
        if self.orphan_resolved_version == self.orphan_state_version {
            return;
        }
        self.orphan_resolved_version = self.orphan_state_version;
        let resolved: Vec<u64> = self
            .orphan_queue
            .iter()
            .copied()
            .filter(|slot| match self.slots.get(slot) {
                None => true,
                Some(state) => match state.parent_slot {
                    None => true,
                    Some(parent) => {
                        self.root_slot.is_some_and(|r| parent <= r)
                            || self.slots.contains_key(&parent)
                    }
                },
            })
            .collect();
        for slot in resolved {
            self.orphan_queue.remove(&slot);
            sat(&mut self.metrics.orphans_resolved);
            // Ancestry connected: orphan/ancestor requests for the
            // slot are moot.
            self.cancel_outstanding(RepairKey::Orphan { slot });
            self.cancel_outstanding(RepairKey::AncestorHashes { slot });
        }
    }

    /// Feed an ancestor-hashes response: `(slot, hash)` pairs in
    /// descending slot order, at most [`MAX_ANCESTOR_RESPONSES`].
    /// Unknown ancestors above the root become wanted slots.
    /// Returns how many were newly enqueued, or `None` if the
    /// response shape is invalid (too many, not descending, or an
    /// ancestor at/above the queried slot). Hashes are not verified
    /// here — blockstore comparison is the caller's job.
    pub fn note_ancestors(
        &mut self,
        slot: u64,
        ancestors: &[(u64, [u8; 32])],
        now_ms: u64,
    ) -> Option<usize> {
        let now = self.now(now_ms);
        if ancestors.len() > MAX_ANCESTOR_RESPONSES {
            return None;
        }
        // Only for a tracked/orphan slot or outstanding
        // ancestry request; hashes must be nonzero.
        let bound = self.slots.contains_key(&slot)
            || self.orphan_queue.contains(&slot)
            || self
                .outstanding
                .contains_key(&RepairKey::AncestorHashes { slot })
            || self.outstanding.contains_key(&RepairKey::Orphan { slot });
        if !bound || ancestors.iter().any(|(_, h)| *h == [0u8; 32]) {
            return None;
        }
        let mut previous = slot;
        for (ancestor, _) in ancestors {
            if *ancestor >= previous {
                return None;
            }
            previous = *ancestor;
        }
        let mut enqueued = 0usize;
        // Chain parents: each ancestor's parent is the next pair.
        for (i, (ancestor, _)) in ancestors.iter().enumerate() {
            if self.root_slot.is_some_and(|r| *ancestor <= r) {
                break;
            }
            if self.slots.contains_key(ancestor) {
                continue;
            }
            let parent = ancestors.get(i + 1).map(|(s, _)| *s);
            if self.expect_slot(*ancestor, parent, now) {
                enqueued += 1;
                sat(&mut self.metrics.ancestors_enqueued);
            }
        }
        self.resolve_orphans();
        Some(enqueued)
    }

    // -----------------------------------------------------------------
    // Ingestion
    // -----------------------------------------------------------------

    fn validate_shred(shred: &IngestShred) -> Result<(), InvalidShred> {
        if shred.index >= MAX_SHREDS_PER_SLOT {
            return Err(InvalidShred::IndexOutOfRange);
        }
        if !shred.fec_set_index.is_multiple_of(FEC_DATA_SHREDS) {
            return Err(InvalidShred::FecSetIndexNotMultipleOf32);
        }
        if shred.index < shred.fec_set_index
            || shred.index >= shred.fec_set_index.saturating_add(FEC_DATA_SHREDS)
        {
            return Err(InvalidShred::IndexOutsideFecSet);
        }
        match shred.kind {
            ShredKind::Coding => {
                if shred.parent_offset.is_some() {
                    return Err(InvalidShred::ParentOffsetOnCodingShred);
                }
                if shred.last_in_slot {
                    return Err(InvalidShred::LastInSlotOnCodingShred);
                }
            }
            ShredKind::Data => {
                if let Some(offset) = shred.parent_offset {
                    if offset == 0 {
                        return Err(InvalidShred::ParentOffsetZero);
                    }
                    if u64::from(offset) > shred.slot {
                        return Err(InvalidShred::ParentOffsetBeyondSlot);
                    }
                }
            }
        }
        Ok(())
    }

    /// Ingest one parsed shred. See [`IngestOutcome`]; first copy
    /// wins, conflicts are flagged, nothing panics. This is the
    /// unauthenticated path: caller-asserted metadata, credited
    /// as a plain credit (see [`DeshredReadiness::fully_authenticated`]).
    /// Prefer [`Self::ingest_authenticated`] for wire datagrams.
    pub fn ingest(&mut self, shred: &IngestShred, now_ms: u64) -> IngestOutcome {
        self.ingest_inner(shred, now_ms, false).0
    }

    /// Returns (outcome, anchor_pin_ok). Pin_ok is false
    /// when an authenticated shred hit an already-credited mask
    /// position whose incumbent digest is unknown (dedup evicted):
    /// such a shred must not pin leader/FEC anchors or upgrade
    /// provenance for bytes never compared.
    fn ingest_inner(
        &mut self,
        shred: &IngestShred,
        now_ms: u64,
        authenticated: bool,
    ) -> (IngestOutcome, bool) {
        let now = self.now(now_ms);
        sat(&mut self.metrics.received);
        self.metrics.bytes_received = self
            .metrics
            .bytes_received
            .saturating_add(u64::from(shred.payload_len.min(MAX_SHRED_DATAGRAM_BYTES)));
        self.record_rate(now);

        if let Err(reason) = Self::validate_shred(shred) {
            sat(&mut self.metrics.invalid);
            return (IngestOutcome::Invalid(reason), true);
        }
        if self.root_slot.is_some_and(|r| shred.slot <= r) {
            sat(&mut self.metrics.dropped_too_old);
            return (IngestOutcome::DroppedTooOld, true);
        }
        // Absolute slot bound even for the first-seen
        // slot (no anchor yet): it must not poison highest_seen.
        if shred.slot >= MAX_SHRED_SLOT {
            sat(&mut self.metrics.dropped_too_far_ahead);
            return (IngestOutcome::DroppedTooFarAhead, true);
        }
        if !self.slots.contains_key(&shred.slot) && self.too_far_ahead(shred.slot) {
            sat(&mut self.metrics.dropped_too_far_ahead);
            return (IngestOutcome::DroppedTooFarAhead, true);
        }

        // Dedup window: fast duplicate/conflict answer. Only for a
        // still-tracked slot: an entry whose slot was evicted,
        // purged, or root-pruned must not answer Duplicate for
        // accounting that no longer exists (an authenticated
        // Duplicate would otherwise report Verified with no slot
        // state and no anchor pinned). Such a shred falls through
        // and is credited fresh in a new slot incarnation.
        let id = shred.id();
        if self.slots.contains_key(&shred.slot)
            && let Some((digest, was_authenticated)) = self.dedup.get(&id).copied()
        {
            if authenticated {
                // The extent gate applies on dedup hits too: a
                // leader-signed shred beyond a leader-signed extent
                // is equivocation even when its position was first
                // credited plain and later pruned, and a signed
                // shred beyond a plain extent disproves that extent
                // exactly as a fresh arrival would.
                let mut equivocation = false;
                if let Some(state) = self.slots.get_mut(&shred.slot)
                    && let Some(last) = state.last_in_slot_index
                {
                    let beyond = match shred.kind {
                        ShredKind::Data => shred.index > last,
                        ShredKind::Coding => shred.fec_set_index > last,
                    };
                    if beyond && state.last_authenticated {
                        state.mark_conflicted();
                        equivocation = true;
                    } else if beyond {
                        state.last_in_slot_index = None;
                        state.last_authenticated = false;
                        state.complete = false;
                        for set in state.fec_sets.values_mut() {
                            set.recovered_mask = 0;
                        }
                    }
                }
                if equivocation {
                    sat(&mut self.metrics.conflicts);
                    return (IngestOutcome::Conflict, true);
                }
            }
            if digest == shred.content_digest {
                if authenticated && !was_authenticated {
                    self.dedup_insert_auth(id, digest, true);
                    self.auth_upgrade_slot(shred, false);
                }
                sat(&mut self.metrics.duplicates);
                return (IngestOutcome::Duplicate, true);
            }
            // Adjudication by authentication level.
            if authenticated && !was_authenticated {
                // Leader-signed copy disputes the plain first copy.
                // The slot is plain-tainted at once (revoking any
                // completeness/FEC credit) so it cannot read
                // complete/deshred-ready on the disproved plain
                // bytes; the taint clears only when leader-signed
                // evidence adjudicates the whole slot, by which
                // point the caller must have replaced the plain
                // copy with this signed datagram. The outcome
                // stays Duplicate (position already accounted,
                // anchor may still pin in `ingest_authenticated`).
                self.dedup_insert_auth(id, shred.content_digest, true);
                self.auth_upgrade_slot(shred, true);
                sat(&mut self.metrics.duplicates);
                return (IngestOutcome::Duplicate, true);
            }
            sat(&mut self.metrics.conflicts);
            let mut adjudicated = false;
            if let Some(state) = self.slots.get_mut(&shred.slot) {
                if authenticated && was_authenticated {
                    state.mark_conflicted();
                } else if !authenticated && !was_authenticated {
                    // A plain-vs-plain dispute over a plain-only
                    // position (e.g. an extra coding shred) cannot
                    // revoke a slot leader-signed evidence already
                    // adjudicates in full; otherwise it taints.
                    adjudicated = state.authenticated_deshred_adjudicates(shred.slot);
                    if !adjudicated {
                        state.mark_plain_taint();
                    }
                }
                // plain vs authenticated: no poisoning.
            }
            if adjudicated {
                // Covers a taint recorded before the adjudicating
                // evidence was complete: re-credit FEC/completeness.
                self.maybe_clear_plain_taint(shred.slot);
            }
            return (IngestOutcome::Conflict, true);
        }

        // Slot table admission.
        if !self.slots.contains_key(&shred.slot) {
            if !self.make_slot_room() {
                sat(&mut self.metrics.dropped_slot_capacity);
                return (IngestOutcome::DroppedSlotCapacity, true);
            }
            self.slots.insert(shred.slot, SlotState::new(now, false));
            self.touch_orphan_state();
        }
        self.note_seen(shred.slot);

        // Mask backstop: dedup may have evicted, accounting has not.
        let position = shred.index - shred.fec_set_index;
        let bit = 1u32 << position;
        let mut recovered_only = false;
        let mut parent_changed = false;
        {
            // Slot was admitted above; the None arm is unreachable
            // but returns instead of panicking.
            let state = match self.slots.get_mut(&shred.slot) {
                Some(state) => state,
                None => return (IngestOutcome::DroppedSlotCapacity, true),
            };
            // Extent gate: a data shred above the known last index
            // (or a coding shred of a FEC set above it) contradicts
            // the extent claim. Adjudicate by authentication level
            // exactly like a conflicting last claim: an
            // authenticated shred disproves a plain extent (extent
            // reopens, threshold accounting credited under it is
            // revoked); anything else is a conflict and credits
            // nothing, with plain junk never tainting an
            // authenticated extent.
            if let Some(last) = state.last_in_slot_index {
                let beyond = match shred.kind {
                    ShredKind::Data => shred.index > last,
                    ShredKind::Coding => shred.fec_set_index > last,
                };
                if beyond {
                    if authenticated && !state.last_authenticated {
                        state.last_in_slot_index = None;
                        state.last_authenticated = false;
                        state.complete = false;
                        for set in state.fec_sets.values_mut() {
                            set.recovered_mask = 0;
                        }
                    } else {
                        sat(&mut self.metrics.conflicts);
                        if authenticated {
                            state.mark_conflicted();
                        } else if !state.last_authenticated {
                            state.mark_plain_taint();
                        }
                        return (IngestOutcome::Conflict, true);
                    }
                }
            }
            let set = state.fec_sets.entry(shred.fec_set_index).or_default();
            let already = match shred.kind {
                ShredKind::Data => set.data_mask & bit != 0,
                ShredKind::Coding => set.coding_mask & bit != 0,
            };
            if already {
                // Incumbent digest unknown (dedup evicted):
                // do not upgrade provenance, clear taint, or pin
                // anchors from this uncompared shred.
                sat(&mut self.metrics.duplicates);
                return (IngestOutcome::Duplicate, false);
            }
            // A real arrival for a threshold-accounted position
            // converts recovered accounting into present data: the
            // digest is recorded below, so later copies are
            // duplicate/conflict-checked, and an authenticated
            // arrival may pin anchors for bytes actually compared.
            // The outcome stays `Duplicate` (already accounted).
            if shred.kind == ShredKind::Data && set.recovered_mask & bit != 0 {
                recovered_only = true;
                set.recovered_mask &= !bit;
            }
            match shred.kind {
                ShredKind::Data => set.data_mask |= bit,
                ShredKind::Coding => set.coding_mask |= bit,
            }
            if authenticated {
                match shred.kind {
                    ShredKind::Data => {
                        *state
                            .auth_data_masks
                            .entry(shred.fec_set_index)
                            .or_insert(0) |= bit;
                    }
                    ShredKind::Coding => {
                        *state
                            .auth_coding_masks
                            .entry(shred.fec_set_index)
                            .or_insert(0) |= bit;
                    }
                }
            } else {
                state.plain_credits = state.plain_credits.saturating_add(1);
            }
            state.wanted_only = false;
            state.last_shred_ms = now;
            if shred.kind == ShredKind::Data {
                state.highest_data_index = Some(
                    state
                        .highest_data_index
                        .map_or(shred.index, |h| h.max(shred.index)),
                );
                if shred.last_in_slot {
                    state.note_last_claim(shred.index, authenticated);
                } else if authenticated
                    && state.last_in_slot_index == Some(shred.index)
                    && !state.last_authenticated
                {
                    // Signed not-last at the plain extent's final
                    // index disproves the truncated extent (see
                    // `apply_auth_metadata`).
                    state.last_in_slot_index = None;
                    state.complete = false;
                    for set in state.fec_sets.values_mut() {
                        set.recovered_mask = 0;
                    }
                }
                if let Some(offset) = shred.parent_offset {
                    let parent = shred.slot - u64::from(offset);
                    match state.parent_slot {
                        None => {
                            parent_changed = true;
                            state.parent_slot = Some(parent);
                            state.parent_authenticated = authenticated;
                        }
                        Some(existing) if existing != parent => {
                            if authenticated && !state.parent_authenticated {
                                parent_changed = true;
                                state.parent_slot = Some(parent);
                                state.parent_authenticated = true;
                            } else if authenticated {
                                state.mark_conflicted();
                            } else if !state.parent_authenticated {
                                state.mark_plain_taint();
                            }
                        }
                        _ => {
                            if authenticated {
                                state.parent_authenticated = true;
                            }
                        }
                    }
                }
            }
        }
        if parent_changed {
            self.touch_orphan_state();
        }
        self.dedup_insert_auth(id, shred.content_digest, authenticated);
        if recovered_only {
            sat(&mut self.metrics.duplicates);
        } else {
            sat(&mut self.metrics.accepted);
        }
        if shred.source == ShredSource::Recovered {
            sat(&mut self.metrics.recovered_ingested);
        }

        // FEC recovery accounting: any set at/above threshold
        // accounts its missing data positions up to known extent.
        let recovered_now = self.apply_fec_recovery(shred.slot);
        let became_complete = {
            // Slot was admitted above; the None arm is unreachable
            // but returns instead of panicking.
            let state = match self.slots.get_mut(&shred.slot) {
                Some(state) => state,
                None => return (IngestOutcome::DroppedSlotCapacity, true),
            };
            state.recompute_complete()
        };
        if became_complete {
            sat(&mut self.metrics.slots_completed);
        }
        let slot_complete = self.slots.get(&shred.slot).is_some_and(|s| s.complete);

        // Repair fulfilment: exact window request, plus progress
        // cancels a highest-window request for the slot.
        let mut repair_fulfilled = false;
        // Conflict-causing shreds earn no repair credit;
        // coding shreds do not fulfil HighestWindowIndex.
        // plain taint alone does not deny credit to a leader-signed
        // shred; only authenticated equivocation does.
        let clean = !self.slots.get(&shred.slot).is_some_and(|st| st.conflicted);
        if authenticated && clean && shred.kind == ShredKind::Data {
            repair_fulfilled |= self.fulfill_outstanding(RepairKey::WindowIndex {
                slot: shred.slot,
                index: shred.index,
            });
            repair_fulfilled |=
                self.fulfill_outstanding(RepairKey::HighestWindowIndex { slot: shred.slot });
        }
        if authenticated && slot_complete {
            // Keep Orphan/AncestorHashes until ancestry resolves.
            let keys: Vec<RepairKey> = self
                .outstanding
                .keys()
                .copied()
                .filter(|k| {
                    k.slot() == shred.slot
                        && matches!(
                            k,
                            RepairKey::WindowIndex { .. } | RepairKey::HighestWindowIndex { .. }
                        )
                })
                .collect();
            for key in keys {
                self.cancel_outstanding(key);
            }
            self.retries.retain(|key, _| key.slot() != shred.slot);
        }

        self.maybe_enqueue_orphan(shred.slot);
        self.resolve_orphans();

        if recovered_only {
            return (IngestOutcome::Duplicate, true);
        }
        (
            IngestOutcome::Accepted {
                recovered_now,
                slot_complete,
                repair_fulfilled,
            },
            true,
        )
    }

    /// Authenticated ingest of one wire datagram: SIMD-0504-shaped
    /// parse, Merkle root reconstruction, leader-signature
    /// verification under the caller-supplied scheduled-leader key,
    /// then slot chain consistency (pinned leader / shred version
    /// / variant family, per-FEC-set root + chained-root anchors,
    /// FEC padding/data-complete consistency, intra-slot
    /// chained-root linkage to neighbouring sets).
    /// Only a shred passing every check is credited to accounting;
    /// rejections credit nothing. See [`AUTHENTICATED_INGEST_LABEL`]
    /// for what remains unverified (schedule canonicity, RS
    /// codeword validity, cross-slot linkage). No peer is contacted
    /// and no key material is held: `scheduled_leader` is a public key.
    pub fn ingest_authenticated(
        &mut self,
        datagram: &[u8],
        scheduled_leader: &[u8; 32],
        expected_shred_version: Option<u16>,
        source: ShredSource,
        now_ms: u64,
    ) -> AuthIngestOutcome {
        let header = match parse_canonical_shred(datagram, expected_shred_version) {
            Ok(header) => header,
            Err(err) => {
                sat(&mut self.metrics.auth_rejected_parse);
                return AuthIngestOutcome::Rejected(AuthReject::Parse(err));
            }
        };
        // Cheap slot-window gates before Merkle/signature work.
        if header.slot >= MAX_SHRED_SLOT
            || self.root_slot.is_some_and(|r| header.slot <= r)
            || (!self.slots.contains_key(&header.slot) && self.too_far_ahead(header.slot))
        {
            sat(&mut self.metrics.auth_rejected_accounting);
            return AuthIngestOutcome::Rejected(AuthReject::Accounting(
                if self.root_slot.is_some_and(|r| header.slot <= r) {
                    IngestOutcome::DroppedTooOld
                } else {
                    IngestOutcome::DroppedTooFarAhead
                },
            ));
        }
        // Anti-amplification: an exact re-presentation of
        // a datagram already leader-verified here (same signed
        // region digest in the dedup window, same pinned leader /
        // version / family, FEC anchor pinned, slot not
        // conflicted, not beyond the known extent) is a Duplicate
        // without re-running Merkle reconstruction + Ed25519
        // verification per copy. Identical signed bytes cannot
        // verify differently; any mismatch falls through to the
        // full path, preserving its exact verdicts.
        {
            let digest =
                sha256(&datagram[..header.trailer_range().map_or(datagram.len(), |r| r.start)]);
            let id = ShredId {
                slot: header.slot,
                kind: match header.kind {
                    CanonicalShredKind::Data => ShredKind::Data,
                    CanonicalShredKind::Coding => ShredKind::Coding,
                },
                index: header.index,
            };
            let mut chained = [0u8; 32];
            chained.copy_from_slice(&datagram[header.chained_root_range()]);
            let fast = (self.dedup.get(&id) == Some(&(digest, true)))
                .then(|| self.slots.get(&header.slot))
                .flatten()
                .and_then(|state| {
                    let anchor = state.auth_fec.get(&header.fec_set_index)?;
                    let beyond_extent =
                        state
                            .last_in_slot_index
                            .is_some_and(|last| match header.kind {
                                CanonicalShredKind::Data => header.index > last,
                                CanonicalShredKind::Coding => header.fec_set_index > last,
                            });
                    let parent_mismatch = header.parent_offset.is_some_and(|offset| {
                        offset != 0
                            && state.parent_authenticated
                            && state.parent_slot != Some(header.slot - u64::from(offset))
                    });
                    if state.conflicted
                        || beyond_extent
                        || parent_mismatch
                        || state.auth_leader != Some(*scheduled_leader)
                        || state.auth_shred_version != Some(header.shred_version)
                        || state.auth_resigned != Some(header.resigned)
                        || anchor.chained_root != chained
                    {
                        return None;
                    }
                    let prev_ok = if header.fec_set_index == 0 {
                        None
                    } else {
                        state
                            .auth_fec
                            .get(&(header.fec_set_index - FEC_DATA_SHREDS))
                            .map(|prev| prev.merkle_root == chained)
                    };
                    let next_ok = state
                        .auth_fec
                        .get(&(header.fec_set_index + FEC_DATA_SHREDS))
                        .map(|next| next.chained_root == anchor.merkle_root);
                    if prev_ok == Some(false) || next_ok == Some(false) {
                        return None;
                    }
                    let chain_link = match (header.fec_set_index, prev_ok, next_ok) {
                        (0, _, Some(true)) => ChainLink::VerifiedAgainstNextClaim,
                        (0, _, _) => ChainLink::FirstFecSetUnverified,
                        (_, Some(true), Some(true)) => ChainLink::VerifiedAgainstBothNeighbours,
                        (_, Some(true), _) => ChainLink::VerifiedAgainstPrevious,
                        (_, _, Some(true)) => ChainLink::VerifiedAgainstNextClaim,
                        _ => ChainLink::PreviousSetUnknown,
                    };
                    Some((anchor.merkle_root, chain_link))
                });
            if let Some((merkle_root, chain_link)) = fast {
                let now = self.now(now_ms);
                sat(&mut self.metrics.received);
                self.metrics.bytes_received = self
                    .metrics
                    .bytes_received
                    .saturating_add(datagram.len() as u64);
                self.record_rate(now);
                sat(&mut self.metrics.duplicates);
                self.maybe_clear_plain_taint(header.slot);
                sat(&mut self.metrics.auth_verified);
                return AuthIngestOutcome::Verified {
                    outcome: IngestOutcome::Duplicate,
                    merkle_root,
                    chained_root: chained,
                    chain_link,
                    label: AUTHENTICATED_INGEST_LABEL,
                };
            }
        }
        let merkle_root = match canonical_shred_merkle_root(&header, datagram) {
            Ok(root) => root,
            Err(err) => {
                sat(&mut self.metrics.auth_rejected_parse);
                return AuthIngestOutcome::Rejected(AuthReject::Parse(err));
            }
        };
        if !verify_canonical_shred_leader_signature(&header, &merkle_root, scheduled_leader) {
            sat(&mut self.metrics.auth_rejected_signature);
            return AuthIngestOutcome::Rejected(AuthReject::BadLeaderSignature);
        }
        let mut chained_root = [0u8; 32];
        chained_root.copy_from_slice(&datagram[header.chained_root_range()]);

        // Chain consistency against pinned slot state (if tracked).
        let mut chain_link = if header.fec_set_index == 0 {
            ChainLink::FirstFecSetUnverified
        } else {
            ChainLink::PreviousSetUnknown
        };
        // FEC padding parameters for a data shred: position inside
        // its set, signed `size`, this variant family's maximum
        // size, and the data-complete flag. `parse_canonical_shred`
        // has already bounded `size` to `[88, max_size]`.
        let padding = (header.kind == CanonicalShredKind::Data).then(|| {
            (
                header.index - header.fec_set_index,
                header.data_size.unwrap_or(0),
                (DATA_SHRED_HEADER_BYTES + header.payload_capacity()) as u16,
                header.is_data_complete(),
            )
        });
        // Specific mismatch reasons outrank SlotConflicted: the
        // exact equivocation/schedule evidence is more useful than
        // the generic conflicted verdict, which fires only for an
        // otherwise-consistent shred.
        let chain_reject: Option<AuthReject> = self.slots.get(&header.slot).and_then(|state| {
            if state.auth_leader.is_some_and(|l| l != *scheduled_leader) {
                return Some(AuthReject::LeaderMismatch);
            }
            if let Some(pinned) = state.auth_shred_version
                && pinned != header.shred_version
            {
                return Some(AuthReject::ShredVersionMismatch {
                    pinned,
                    got: header.shred_version,
                });
            }
            if state.auth_resigned.is_some_and(|r| r != header.resigned) {
                return Some(AuthReject::VariantFamilyMismatch);
            }
            if let Some(anchor) = state.auth_fec.get(&header.fec_set_index) {
                if anchor.merkle_root != merkle_root {
                    return Some(AuthReject::FecMerkleRootMismatch {
                        fec_set_index: header.fec_set_index,
                    });
                }
                if anchor.chained_root != chained_root {
                    return Some(AuthReject::FecChainedRootMismatch {
                        fec_set_index: header.fec_set_index,
                    });
                }
            }
            // FEC padding/data-complete consistency against the
            // leader-signed sizes already credited in this set
            // (arrival-order independent; see `AuthFecPadding`).
            if let Some((position, size, max_size, data_complete)) = padding {
                let summary = state
                    .auth_fec_padding
                    .get(&header.fec_set_index)
                    .copied()
                    .unwrap_or_default();
                if summary.inconsistent_with(position, size, max_size, data_complete) {
                    return Some(AuthReject::FecPaddingInconsistent {
                        fec_set_index: header.fec_set_index,
                    });
                }
            }
            // Linkage: this set's chained root must name the
            // previous set's root; the next set's chained root
            // (if anchored) must name this set's root.
            let prev_ok = if header.fec_set_index == 0 {
                None
            } else {
                state
                    .auth_fec
                    .get(&(header.fec_set_index - FEC_DATA_SHREDS))
                    .map(|prev| prev.merkle_root == chained_root)
            };
            let next_ok = state
                .auth_fec
                .get(&(header.fec_set_index + FEC_DATA_SHREDS))
                .map(|next| next.chained_root == merkle_root);
            if prev_ok == Some(false) || next_ok == Some(false) {
                return Some(AuthReject::ChainLinkMismatch {
                    fec_set_index: header.fec_set_index,
                });
            }
            if state.conflicted {
                return Some(AuthReject::SlotConflicted);
            }
            chain_link = match (header.fec_set_index, prev_ok, next_ok) {
                (0, _, Some(true)) => ChainLink::VerifiedAgainstNextClaim,
                (0, _, _) => ChainLink::FirstFecSetUnverified,
                (_, Some(true), Some(true)) => ChainLink::VerifiedAgainstBothNeighbours,
                (_, Some(true), _) => ChainLink::VerifiedAgainstPrevious,
                (_, _, Some(true)) => ChainLink::VerifiedAgainstNextClaim,
                _ => ChainLink::PreviousSetUnknown,
            };
            None
        });
        // Untracked slot: a shred that is padding-inconsistent on
        // its own (padded final data shred without data-complete)
        // is refused before it can create slot state. For a
        // tracked slot the check above already covers this case,
        // so this arm only fires when no state exists.
        let chain_reject = chain_reject.or_else(|| {
            padding
                .filter(|(position, size, max_size, data_complete)| {
                    AuthFecPadding::default().inconsistent_with(
                        *position,
                        *size,
                        *max_size,
                        *data_complete,
                    )
                })
                .map(|_| AuthReject::FecPaddingInconsistent {
                    fec_set_index: header.fec_set_index,
                })
        });
        if let Some(reason) = chain_reject {
            sat(&mut self.metrics.auth_rejected_chain);
            // A different Merkle/chained root or a broken chain
            // link under the pinned leader is leader-signed
            // equivocation evidence, not a caller error: flag the
            // slot conflicted so the first-seen fork can never be
            // reported complete or deshred-ready. Leader/version/
            // family mismatches may be caller schedule errors and
            // only reject.
            if matches!(
                reason,
                AuthReject::FecMerkleRootMismatch { .. }
                    | AuthReject::FecChainedRootMismatch { .. }
                    | AuthReject::ChainLinkMismatch { .. }
                    | AuthReject::FecPaddingInconsistent { .. }
            ) && let Some(state) = self.slots.get_mut(&header.slot)
            {
                state.mark_conflicted();
            }
            return AuthIngestOutcome::Rejected(reason);
        }

        let shred = IngestShred {
            slot: header.slot,
            kind: match header.kind {
                CanonicalShredKind::Data => ShredKind::Data,
                CanonicalShredKind::Coding => ShredKind::Coding,
            },
            index: header.index,
            fec_set_index: header.fec_set_index,
            // Slot 0 carries parent_offset 0; accounting wants None.
            parent_offset: header.parent_offset.filter(|offset| *offset != 0),
            last_in_slot: header.is_last_in_slot(),
            payload_len: datagram.len() as u32,
            // Digest leader-signed region only, excluding
            // resigned retransmitter trailer.
            content_digest: sha256(
                &datagram[..header.trailer_range().map_or(datagram.len(), |r| r.start)],
            ),
            source,
        };
        let (mut outcome, pin_ok) = self.ingest_inner(&shred, now_ms, true);
        match outcome {
            IngestOutcome::Accepted { .. } | IngestOutcome::Duplicate if pin_ok => {
                // Pin leader/version/family/anchor. A Duplicate of a
                // plain-credited shred pins the anchor but does not
                // upgrade provenance: plain_credits still blocks
                // fully_authenticated.
                if let Some(state) = self.slots.get_mut(&header.slot) {
                    state.auth_leader = Some(*scheduled_leader);
                    state.auth_shred_version = Some(header.shred_version);
                    state.auth_resigned = Some(header.resigned);
                    state.auth_fec.insert(
                        header.fec_set_index,
                        AuthFecAnchor {
                            merkle_root,
                            chained_root,
                        },
                    );
                    // Record the signed size only now: credited
                    // (or duplicate-upgraded) shreds are the only
                    // ones that may constrain later admission.
                    if let Some((position, size, max_size, data_complete)) = padding {
                        state
                            .auth_fec_padding
                            .entry(header.fec_set_index)
                            .or_default()
                            .record(position, size, max_size, data_complete);
                    }
                }
                // With this anchor pinned, leader-signed
                // evidence may now adjudicate an earlier plain
                // taint in full. Clearing re-credits FEC threshold
                // accounting and completeness that the taint had
                // revoked; fold that into the reported outcome so
                // it never understates the slot it just completed.
                let (_cleared, recovered_now, _became_complete) =
                    self.maybe_clear_plain_taint(header.slot);
                if (recovered_now > 0 || self.slots.get(&header.slot).is_some_and(|s| s.complete))
                    && let IngestOutcome::Accepted {
                        recovered_now: reported_recovered,
                        slot_complete,
                        ..
                    } = &mut outcome
                {
                    *reported_recovered = reported_recovered.saturating_add(recovered_now);
                    *slot_complete = self.slots.get(&header.slot).is_some_and(|s| s.complete);
                }
                sat(&mut self.metrics.auth_verified);
                AuthIngestOutcome::Verified {
                    outcome,
                    merkle_root,
                    chained_root,
                    chain_link,
                    label: AUTHENTICATED_INGEST_LABEL,
                }
            }
            refused => {
                sat(&mut self.metrics.auth_rejected_accounting);
                AuthIngestOutcome::Rejected(AuthReject::Accounting(refused))
            }
        }
    }

    /// Returns true when the recorded parent link changed.
    fn apply_auth_metadata(state: &mut SlotState, shred: &IngestShred) -> bool {
        if shred.kind != ShredKind::Data {
            return false;
        }
        if shred.last_in_slot {
            state.note_last_claim(shred.index, true);
        } else if state.last_in_slot_index == Some(shred.index) && !state.last_authenticated {
            // The leader signed this very index as not-last: a
            // plain extent claim ending here is disproved, so the
            // extent reopens and completeness/FEC credit granted
            // under the truncated extent is revoked. (An
            // authenticated extent ending here with a signed
            // not-last copy is root-anchor equivocation, caught
            // before this point.)
            state.last_in_slot_index = None;
            state.complete = false;
            for set in state.fec_sets.values_mut() {
                set.recovered_mask = 0;
            }
        }
        if let Some(offset) = shred.parent_offset {
            let parent = shred.slot - u64::from(offset);
            if state.parent_authenticated {
                // Two leader-signed parent claims that disagree
                // are equivocation, even when the second arrives
                // as a duplicate of a plain-credited position.
                if state.parent_slot != Some(parent) {
                    state.mark_conflicted();
                }
            } else {
                let changed = state.parent_slot != Some(parent);
                state.parent_slot = Some(parent);
                state.parent_authenticated = true;
                return changed;
            }
        }
        false
    }
    /// Record a leader-signed shred whose position was already
    /// credited plain. `disputed` is true when the signed digest
    /// differs from the plain first copy: signed evidence has
    /// proved the credited plain bytes are not the leader's, so
    /// the slot is plain-tainted immediately — completeness and
    /// FEC credit are revoked and it cannot read deshred-ready —
    /// until leader-signed evidence adjudicates the whole slot
    /// (`authenticated_deshred_adjudicates`), at which point the
    /// caller must have replaced the plain copy with the signed
    /// datagram it presented here. Without the taint, a
    /// plain-complete slot stayed complete/Ready in the window
    /// between the disputing signed copy and full adjudication.
    fn auth_upgrade_slot(&mut self, shred: &IngestShred, disputed: bool) {
        let mut parent_changed = false;
        if let Some(state) = self.slots.get_mut(&shred.slot) {
            // Taint is not cleared slot-wide by one shred.
            let position = shred.index - shred.fec_set_index;
            match shred.kind {
                ShredKind::Data => {
                    *state
                        .auth_data_masks
                        .entry(shred.fec_set_index)
                        .or_insert(0) |= 1u32 << position;
                }
                ShredKind::Coding => {
                    *state
                        .auth_coding_masks
                        .entry(shred.fec_set_index)
                        .or_insert(0) |= 1u32 << position;
                }
            }
            if disputed {
                state.mark_plain_taint();
            }
            parent_changed = Self::apply_auth_metadata(state, shred);
        }
        if parent_changed {
            self.touch_orphan_state();
        }
        // Metadata learned from the authenticated duplicate (last
        // index, parent) can unlock threshold accounting and
        // ancestry exactly as a fresh arrival would: re-run FEC
        // recovery instead of leaving the slot stuck incomplete
        // with every shred already present.
        self.apply_fec_recovery(shred.slot);
        let became_complete = self
            .slots
            .get_mut(&shred.slot)
            .is_some_and(|state| state.recompute_complete());
        if became_complete {
            sat(&mut self.metrics.slots_completed);
        }
        self.maybe_enqueue_orphan(shred.slot);
        self.resolve_orphans();
    }
    /// Purge wanted/incomplete slots idle beyond max_age.
    pub fn purge_stale_slots(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let now = self.now(now_ms);
        let victims: Vec<u64> = self
            .slots
            .iter()
            .filter(|(_, st)| {
                !st.complete
                    && now.saturating_sub(st.last_shred_ms.max(st.first_seen_ms)) > max_age_ms
            })
            .map(|(s, _)| *s)
            .collect();
        let n = victims.len();
        for slot in victims {
            self.slots.remove(&slot);
            self.outstanding.retain(|k, _| k.slot() != slot);
            self.retries.retain(|k, _| k.slot() != slot);
            self.orphan_queue.remove(&slot);
        }
        if n > 0 {
            self.touch_orphan_state();
            self.recount_peer_outstanding();
        }
        n
    }
    fn dedup_insert_auth(&mut self, id: ShredId, digest: [u8; 32], authenticated: bool) {
        if self.dedup.insert(id, (digest, authenticated)).is_none() {
            self.dedup_order.push_back(id);
        }
        while self.dedup.len() > self.config.dedup_capacity {
            match self.dedup_order.pop_front() {
                Some(oldest) => {
                    self.dedup.remove(&oldest);
                }
                None => break,
            }
        }
    }

    /// Clear a plain taint iff leader-signed evidence alone now
    /// adjudicates the full slot
    /// ([`SlotState::authenticated_deshred_adjudicates`]).
    /// Returns `(cleared, recovered_now, became_complete)`.
    /// Clearing re-runs the FEC threshold accounting and
    /// completeness recompute the taint had revoked, and cancels
    /// window/highest repair requests a completed slot no longer
    /// needs (orphan/ancestor requests stay until ancestry
    /// resolves, as in `ingest_inner`). Authenticated
    /// equivocation is never cleared here.
    fn maybe_clear_plain_taint(&mut self, slot: u64) -> (bool, u32, bool) {
        let adjudicated = self.slots.get(&slot).is_some_and(|state| {
            state.plain_tainted && state.authenticated_deshred_adjudicates(slot)
        });
        if !adjudicated {
            return (false, 0, false);
        }
        if let Some(state) = self.slots.get_mut(&slot) {
            state.plain_tainted = false;
        }
        sat(&mut self.metrics.plain_taints_cleared_by_authenticated_deshred);
        let recovered_now = self.apply_fec_recovery(slot);
        let became_complete = self
            .slots
            .get_mut(&slot)
            .is_some_and(|state| state.recompute_complete());
        if became_complete {
            sat(&mut self.metrics.slots_completed);
        }
        if self.slots.get(&slot).is_some_and(|state| state.complete) {
            let keys: Vec<RepairKey> = self
                .outstanding
                .keys()
                .copied()
                .filter(|key| {
                    key.slot() == slot
                        && matches!(
                            key,
                            RepairKey::WindowIndex { .. } | RepairKey::HighestWindowIndex { .. }
                        )
                })
                .collect();
            for key in keys {
                self.cancel_outstanding(key);
            }
            self.retries.retain(|key, _| key.slot() != slot);
        }
        (true, recovered_now, became_complete)
    }

    /// Mark missing data positions in threshold-reached FEC sets
    /// as threshold-accounted ("recovered" in the field names).
    /// Two gates: a conflicted slot is never credited,
    /// and credit requires the slot's last-in-slot index to be
    /// known — with unknown extent, missing positions may be
    /// padding past the slot end, so nothing is invented from the
    /// highest-seen index alone. No bytes are recovered here.
    fn apply_fec_recovery(&mut self, slot: u64) -> u32 {
        let mut recovered = 0u32;
        if let Some(state) = self.slots.get_mut(&slot) {
            if state.any_conflict() {
                return 0;
            }
            let extent = state.last_in_slot_index;
            for (fec_index, set) in state.fec_sets.iter_mut() {
                if !set.recoverable() {
                    continue;
                }
                let mut missing = set.missing_data_mask();
                if let Some(extent) = extent {
                    // Only positions at/below extent are real data.
                    let allowed = if extent >= fec_index.saturating_add(FEC_DATA_SHREDS - 1) {
                        u32::MAX
                    } else if extent >= *fec_index {
                        (1u32 << (extent - fec_index + 1)) - 1
                    } else {
                        0
                    };
                    missing &= allowed;
                } else {
                    // Last index unknown: claim nothing yet.
                    missing = 0;
                }
                if missing != 0 {
                    recovered = recovered.saturating_add(missing.count_ones());
                    set.recovered_mask |= missing;
                }
            }
        }
        self.metrics.recovered_fec = self
            .metrics
            .recovered_fec
            .saturating_add(u64::from(recovered));
        recovered
    }

    fn fulfill_outstanding(&mut self, key: RepairKey) -> bool {
        match self.outstanding.remove(&key) {
            Some(done) => {
                if let Some(peer) = self.peers.get_mut(&done.peer) {
                    peer.outstanding = peer.outstanding.saturating_sub(1);
                    peer.fulfilled = peer.fulfilled.saturating_add(1);
                }
                self.retries.remove(&key);
                sat(&mut self.metrics.repair_fulfilled);
                true
            }
            None => false,
        }
    }

    fn cancel_outstanding(&mut self, key: RepairKey) {
        if let Some(done) = self.outstanding.remove(&key)
            && let Some(peer) = self.peers.get_mut(&done.peer)
        {
            peer.outstanding = peer.outstanding.saturating_sub(1);
        }
    }

    // -----------------------------------------------------------------
    // Queries
    // -----------------------------------------------------------------

    pub fn slot_status(&self, slot: u64) -> Option<SlotStatus> {
        self.slots.get(&slot).map(|state| {
            let (mut data, mut coding, mut recovered) = (0u32, 0u32, 0u32);
            for set in state.fec_sets.values() {
                data += set.data_mask.count_ones();
                coding += set.coding_mask.count_ones();
                recovered += set.recovered_mask.count_ones();
            }
            SlotStatus {
                slot,
                parent_slot: state.parent_slot,
                fec_sets: state.fec_sets.len(),
                data_present: data,
                coding_present: coding,
                data_recovered: recovered,
                highest_data_index: state.highest_data_index,
                last_in_slot_index: state.last_in_slot_index,
                complete: state.complete,
                label: SLOT_COMPLETENESS_PROVENANCE_LABEL,
                conflicted: state.any_conflict(),
                fec_codeword_invalid_sets: state
                    .fec_sets
                    .values()
                    .filter(|set| set.codeword_invalid)
                    .count(),
                wanted_only: state.wanted_only,
                first_seen_ms: state.first_seen_ms,
                last_shred_ms: state.last_shred_ms,
            }
        })
    }

    /// Record the caller's verdict that Reed-Solomon recovery
    /// over this FEC set's leaves refuted its codeword (e.g.
    /// `canonical_net::fec_recover_shards` returned a codeword
    /// mismatch over more than 32 leaves, or a shred recovered
    /// from exactly 32 leaves failed parse/Merkle/signature
    /// revalidation). This module runs no RS math itself, so the
    /// verdict is caller-asserted: report only refutations over
    /// leader-verified leaves, never on unauthenticated junk,
    /// or a bad report needlessly forfeits recovery for the set.
    ///
    /// Effect: the set's threshold credit is revoked permanently
    /// (for the tracked slot's life), completeness is recomputed
    /// from present data only, and missing data indices become
    /// visible to [`Self::missing_data`] / [`Self::plan_repairs`]
    /// again — the repair path back from a threshold-complete
    /// slot whose bytes turned out unrecoverable. Present data
    /// shreds keep their credit; if every missing data shred
    /// later arrives, the slot completes on present data alone.
    /// Reports below the recovery threshold are refused (see
    /// [`FecCodewordInvalidOutcome::BelowThreshold`]) and
    /// duplicate reports are idempotent.
    pub fn note_fec_codeword_invalid(
        &mut self,
        slot: u64,
        fec_set_index: u32,
    ) -> FecCodewordInvalidOutcome {
        if !fec_set_index.is_multiple_of(FEC_DATA_SHREDS) {
            return FecCodewordInvalidOutcome::InvalidFecSetIndex;
        }
        let state = match self.slots.get_mut(&slot) {
            Some(state) => state,
            None => return FecCodewordInvalidOutcome::UnknownSlot,
        };
        let set = match state.fec_sets.get_mut(&fec_set_index) {
            Some(set) => set,
            None => return FecCodewordInvalidOutcome::UnknownFecSet,
        };
        if set.codeword_invalid {
            return FecCodewordInvalidOutcome::AlreadyRecorded;
        }
        let present = set.present();
        if present < FEC_RECOVERY_THRESHOLD {
            return FecCodewordInvalidOutcome::BelowThreshold { present };
        }
        set.codeword_invalid = true;
        let revoked_recovered = set.recovered_mask.count_ones();
        set.recovered_mask = 0;
        state.recompute_complete();
        sat(&mut self.metrics.fec_codeword_invalid_reports);
        self.metrics.fec_recovered_revoked = self
            .metrics
            .fec_recovered_revoked
            .saturating_add(u64::from(revoked_recovered));
        FecCodewordInvalidOutcome::Recorded { revoked_recovered }
    }

    pub fn fec_accounting(&self, slot: u64, fec_set_index: u32) -> Option<FecSetAccounting> {
        self.slots
            .get(&slot)
            .and_then(|s| s.fec_sets.get(&fec_set_index).copied())
    }

    /// Missing data indices at/below known extent, ascending,
    /// bounded by `limit` (and by [`HARD_MAX_PLAN_BATCH`]).
    /// Indices in FEC-recoverable sets are already accounted as
    /// recovered, so everything returned genuinely needs repair.
    pub fn missing_data(&self, slot: u64, limit: usize) -> Vec<u32> {
        let limit = limit.min(HARD_MAX_PLAN_BATCH);
        let mut out = Vec::new();
        if limit == 0 {
            return out;
        }
        if let Some(state) = self.slots.get(&slot) {
            out = state.missing_indices(limit);
        }
        out
    }

    pub fn outstanding(&self) -> Vec<OutstandingRepair> {
        self.outstanding.values().copied().collect()
    }

    pub fn orphan_queue(&self) -> Vec<u64> {
        self.orphan_queue.iter().copied().collect()
    }

    /// Deshred completeness verdict for one tracked slot (`None`
    /// if untracked). See [`DESHRED_READINESS_LABEL`].
    pub fn deshred_readiness(&self, slot: u64) -> Option<DeshredReadiness> {
        let state = self.slots.get(&slot)?;
        let (mut data_present, mut data_recovered) = (0u32, 0u32);
        for set in state.fec_sets.values() {
            data_present += set.data_mask.count_ones();
            data_recovered += set.recovered_mask.count_ones();
        }
        let missing_sample = state.missing_indices(DESHRED_MISSING_SAMPLE);
        let missing_count = match state.extent() {
            Some(extent) => {
                let mut accounted = 0u32;
                let mut fec = 0u32;
                while fec <= extent {
                    let clip = if extent >= fec + FEC_DATA_SHREDS - 1 {
                        u32::MAX
                    } else {
                        (1u32 << (extent - fec + 1)) - 1
                    };
                    if let Some(set) = state.fec_sets.get(&fec) {
                        accounted += ((set.data_mask | set.recovered_mask) & clip).count_ones();
                    }
                    fec += FEC_DATA_SHREDS;
                }
                (extent + 1).saturating_sub(accounted)
            }
            None => 0,
        };
        let deshred_state = if state.any_conflict() {
            DeshredState::Conflicted
        } else if state.wanted_only {
            DeshredState::WantedOnly
        } else if state.complete && data_recovered == 0 {
            DeshredState::Ready
        } else if state.complete {
            DeshredState::ReadyViaFecThreshold
        } else if state.last_in_slot_index.is_none() {
            DeshredState::ExtentUnknown
        } else {
            DeshredState::MissingData
        };
        // A conflicted/tainted slot is never fully authenticated,
        // however clean its credited shreds were before the
        // conflicting evidence arrived.
        let fully_authenticated = !state.any_conflict()
            && state.plain_credits == 0
            && state.auth_leader.is_some()
            && state.last_authenticated
            && (slot == 0 || state.parent_authenticated)
            && match state.last_in_slot_index {
                Some(last) => {
                    if state.present_beyond(last, true) {
                        false
                    } else {
                        let mut fec = 0u32;
                        let mut ok = true;
                        while fec <= last {
                            let clip = if last >= fec + FEC_DATA_SHREDS - 1 {
                                u32::MAX
                            } else {
                                (1u32 << (last - fec + 1)) - 1
                            };
                            let present = state
                                .fec_sets
                                .get(&fec)
                                .map_or(0, |set| set.data_mask & clip);
                            let authed =
                                state.auth_data_masks.get(&fec).copied().unwrap_or(0) & clip;
                            if !state.auth_fec.contains_key(&fec) || present & !authed != 0 {
                                ok = false;
                                break;
                            }
                            fec += FEC_DATA_SHREDS;
                        }
                        ok
                    }
                }
                None => false,
            };
        Some(DeshredReadiness {
            slot,
            state: deshred_state,
            parent_slot: state.parent_slot,
            parent_known: state.parent_slot.is_some_and(|parent| {
                self.root_slot.is_some_and(|r| parent <= r) || self.slots.contains_key(&parent)
            }),
            last_in_slot_index: state.last_in_slot_index,
            data_present,
            data_recovered,
            missing_count,
            missing_sample,
            fully_authenticated,
            fec_codeword_invalid_sets: state
                .fec_sets
                .values()
                .filter(|set| set.codeword_invalid)
                .count(),
            label: DESHRED_READINESS_LABEL,
        })
    }

    /// Walk recorded parents from `slot` toward the root, at most
    /// `max_depth` steps (clamped to [`HARD_MAX_ANCESTOR_CHAIN`]).
    /// This is the orphan-resolution model: [`AncestorTermination::UnknownParent`]
    /// names the exact gap orphan/ancestor repair must fill, and
    /// only `Rooted` means ancestry is connected. Parent hashes
    /// are not verified here (blockstore comparison is the caller's).
    pub fn ancestor_chain(&self, slot: u64, max_depth: usize) -> AncestorChain {
        let max_depth = max_depth.clamp(1, HARD_MAX_ANCESTOR_CHAIN);
        if let Some(root) = self.root_slot
            && slot <= root
        {
            return AncestorChain {
                chain: vec![slot],
                termination: AncestorTermination::Rooted { root },
                connected_to_root: true,
            };
        }
        if !self.slots.contains_key(&slot) {
            return AncestorChain {
                chain: vec![slot],
                termination: AncestorTermination::NotTracked,
                connected_to_root: false,
            };
        }
        let mut chain = vec![slot];
        let mut current = slot;
        let termination = loop {
            if chain.len() > max_depth {
                break AncestorTermination::DepthLimit;
            }
            let parent = match self.slots.get(&current).and_then(|s| s.parent_slot) {
                Some(parent) => parent,
                None => break AncestorTermination::NoParentRecorded { slot: current },
            };
            if parent >= current {
                break AncestorTermination::NonDescendingParent {
                    slot: current,
                    parent,
                };
            }
            if let Some(root) = self.root_slot
                && parent <= root
            {
                chain.push(parent);
                break AncestorTermination::Rooted { root };
            }
            if !self.slots.contains_key(&parent) {
                break AncestorTermination::UnknownParent { parent };
            }
            chain.push(parent);
            current = parent;
        };
        AncestorChain {
            connected_to_root: matches!(termination, AncestorTermination::Rooted { .. }),
            chain,
            termination,
        }
    }

    /// Outstanding repair requests to one peer, key order.
    pub fn outstanding_for_peer(&self, peer: &[u8; 32]) -> Vec<OutstandingRepair> {
        self.outstanding
            .values()
            .filter(|o| &o.peer == peer)
            .copied()
            .collect()
    }

    pub fn peer_repair_stats(&self, peer: &[u8; 32]) -> Option<PeerRepairStats> {
        self.peers.get(peer).map(|state| PeerRepairStats {
            peer: *peer,
            stake: state.stake,
            outstanding: state.outstanding,
            sent: state.sent,
            fulfilled: state.fulfilled,
            timeouts: state.timeouts,
        })
    }

    /// Match one repair response by (peer, nonce) against the
    /// outstanding table. A match does not fulfil or remove the
    /// request (see [`RepairResponseVerdict`]); an expired match
    /// is expired here, scheduling retry/abandon exactly as
    /// [`Self::expire_timeouts`] would. Nonces are per-instance
    /// counters wrapping at `u32::MAX`; after a wrap the first
    /// outstanding entry with that nonce wins.
    pub fn note_repair_response(
        &mut self,
        peer: &[u8; 32],
        nonce: u32,
        now_ms: u64,
    ) -> RepairResponseVerdict {
        let now = self.now(now_ms);
        let found = self
            .outstanding
            .values()
            .find(|o| o.nonce == nonce)
            .copied();
        let verdict = match found {
            None => RepairResponseVerdict::UnknownNonce,
            Some(outstanding) if &outstanding.peer != peer => RepairResponseVerdict::WrongPeer {
                key: outstanding.key,
                expected_peer: outstanding.peer,
            },
            Some(outstanding) if now >= outstanding.deadline_ms => {
                self.expire_timeouts(now);
                RepairResponseVerdict::Expired {
                    key: outstanding.key,
                }
            }
            Some(_outstanding) if self.responded_nonces.contains(&nonce) => {
                RepairResponseVerdict::UnknownNonce
            }
            Some(outstanding) => {
                // Consume nonce on match (replay rejected;
                // expiry at deadline still reported above).
                // Evict oldest-first, and never a nonce
                // whose request is still outstanding — clearing
                // the whole set at the cap re-enabled replay of
                // every still-outstanding matched response at once.
                if self.responded_nonces.insert(nonce) {
                    self.responded_nonce_order.push_back(nonce);
                }
                let outstanding_nonces: BTreeSet<u32> = if self.responded_nonces.len() > 65_536 {
                    self.outstanding.values().map(|o| o.nonce).collect()
                } else {
                    BTreeSet::new()
                };
                while self.responded_nonces.len() > 65_536 {
                    match self
                        .responded_nonce_order
                        .iter()
                        .position(|n| !outstanding_nonces.contains(n))
                    {
                        Some(pos) => {
                            if let Some(old) = self.responded_nonce_order.remove(pos) {
                                self.responded_nonces.remove(&old);
                            }
                        }
                        // Every remembered nonce is still
                        // outstanding (bounded by max_outstanding
                        // hard cap): keep them all.
                        None => break,
                    }
                }
                RepairResponseVerdict::Matched {
                    key: outstanding.key,
                    attempt: outstanding.attempt,
                    deadline_ms: outstanding.deadline_ms,
                }
            }
        };
        match verdict {
            RepairResponseVerdict::Matched { .. } => {
                sat(&mut self.metrics.repair_responses_matched)
            }
            _ => sat(&mut self.metrics.repair_responses_rejected),
        }
        verdict
    }

    /// Cancel one outstanding repair request. Retry state is
    /// preserved, so the key re-plans at its next attempt after
    /// backoff. Returns whether a request was outstanding.
    pub fn cancel_repair(&mut self, key: RepairKey) -> bool {
        let existed = self.outstanding.contains_key(&key);
        if existed {
            self.cancel_outstanding(key);
        }
        existed
    }

    pub fn snapshot(&self) -> IngestSnapshot {
        IngestSnapshot {
            label: SLOT_COMPLETENESS_PROVENANCE_LABEL,
            metrics: self.metrics,
            tracked_slots: self.slots.len(),
            complete_slots: self.slots.values().filter(|s| s.complete).count(),
            outstanding: self.outstanding.len(),
            dedup_entries: self.dedup.len(),
            orphan_queue: self.orphan_queue.len(),
            peers: self.peers.len(),
            root_slot: self.root_slot,
            highest_seen_slot: self.highest_seen_slot,
        }
    }

    pub fn metrics(&self) -> IngestMetrics {
        self.metrics
    }

    // -----------------------------------------------------------------
    // Repair planning
    // -----------------------------------------------------------------

    /// Expire outstanding requests past deadline. Returns the
    /// expired keys (ascending). Each expiry schedules the next
    /// attempt with capped exponential backoff, or abandons the key
    /// for the cooldown once `max_retries` attempts are spent.
    pub fn expire_timeouts(&mut self, now_ms: u64) -> Vec<RepairKey> {
        let now = self.now(now_ms);
        let expired: Vec<OutstandingRepair> = self
            .outstanding
            .values()
            .copied()
            .filter(|o| now >= o.deadline_ms)
            .collect();
        let mut keys = Vec::with_capacity(expired.len());
        for done in expired {
            self.outstanding.remove(&done.key);
            if let Some(peer) = self.peers.get_mut(&done.peer) {
                peer.outstanding = peer.outstanding.saturating_sub(1);
                peer.timeouts = peer.timeouts.saturating_add(1);
            }
            sat(&mut self.metrics.repair_timeouts);
            keys.push(done.key);
            if done.attempt >= self.config.max_retries {
                sat(&mut self.metrics.repair_abandoned);
                self.record_retry(
                    done.key,
                    RetryState {
                        attempts: done.attempt,
                        next_eligible_ms: now.saturating_add(self.config.abandon_cooldown_ms),
                        abandoned_until_ms: now.saturating_add(self.config.abandon_cooldown_ms),
                    },
                );
            } else {
                let shift = done.attempt.saturating_sub(1).min(20);
                let backoff = self
                    .config
                    .repair_timeout_ms
                    .saturating_mul(1u64 << shift)
                    .min(self.config.repair_max_backoff_ms);
                self.record_retry(
                    done.key,
                    RetryState {
                        attempts: done.attempt,
                        next_eligible_ms: now.saturating_add(backoff),
                        abandoned_until_ms: 0,
                    },
                );
            }
        }
        keys
    }

    fn record_retry(&mut self, key: RepairKey, state: RetryState) {
        if !self.retries.contains_key(&key) && self.retries.len() >= self.config.max_retry_entries {
            // Evict the entry eligible soonest (ties: smallest key);
            // bounded memory beats perfect retry memory.
            if let Some(victim) = self
                .retries
                .iter()
                .min_by_key(|(k, v)| (v.next_eligible_ms, **k))
                .map(|(k, _)| *k)
            {
                self.retries.remove(&victim);
            }
        }
        self.retries.insert(key, state);
    }

    fn key_plannable(&self, key: &RepairKey, now: u64) -> Option<u32> {
        if self.outstanding.contains_key(key) {
            return None;
        }
        match self.retries.get(key) {
            None => Some(1),
            Some(state) => {
                if now < state.next_eligible_ms {
                    None
                } else if state.abandoned_until_ms > 0 && now >= state.abandoned_until_ms {
                    Some(1) // cooldown served: fresh attempt budget
                } else {
                    Some(state.attempts.saturating_add(1))
                }
            }
        }
    }

    /// Candidate repair keys in deterministic priority order:
    /// orphan/ancestor resolution first (ancestry blocks replay),
    /// then per-slot ascending: missing window indices, then a
    /// highest-window probe for stale extent-unknown slots.
    /// Generation itself is bounded.
    fn repair_candidates(&self, now: u64) -> Vec<RepairKey> {
        let mut out = Vec::new();
        let scan_cap = HARD_MAX_PLAN_BATCH;
        for slot in &self.orphan_queue {
            // First try Orphan; after one timed-out attempt switch
            // to AncestorHashes for the same slot.
            let orphan_key = RepairKey::Orphan { slot: *slot };
            let attempts = self.retries.get(&orphan_key).map_or(0, |s| s.attempts);
            if attempts == 0 || self.outstanding.contains_key(&orphan_key) {
                out.push(orphan_key);
            } else {
                out.push(RepairKey::AncestorHashes { slot: *slot });
            }
            if out.len() >= scan_cap {
                return out;
            }
        }
        // Skip auth-conflicted slots; fair-share missing
        // indices round-robin across slots.
        // Per-slot missing generation is capped by the
        // fair share of the scan cap, not the whole cap per slot:
        // 4,096 tracked slots x 4,096 missing indices was a
        // ~16M-entry allocation on every plan call. Round-robin
        // can emit at most ceil(scan_cap / eligible) per slot
        // before the total cap binds, so this loses no candidate
        // the old code could have emitted.
        let eligible = self
            .slots
            .values()
            .filter(|state| !state.complete && !state.conflicted)
            .count();
        let per_slot_cap = scan_cap.div_ceil(eligible.max(1));
        let mut per_slot: Vec<(u64, Vec<u32>, bool)> = Vec::new();
        for (slot, state) in &self.slots {
            if state.complete || state.conflicted {
                continue;
            }
            let extent_unknown = state.last_in_slot_index.is_none();
            let stale = now.saturating_sub(state.last_shred_ms) >= self.config.slot_stale_ms;
            let highest = extent_unknown && (state.wanted_only || stale);
            per_slot.push((*slot, state.missing_indices(per_slot_cap), highest));
        }
        let mut round = 0usize;
        loop {
            let mut progressed = false;
            for (slot, missing, _) in &per_slot {
                if let Some(index) = missing.get(round) {
                    out.push(RepairKey::WindowIndex {
                        slot: *slot,
                        index: *index,
                    });
                    progressed = true;
                    if out.len() >= scan_cap {
                        return out;
                    }
                }
            }
            if !progressed {
                break;
            }
            round += 1;
        }
        for (slot, _, highest) in &per_slot {
            if *highest && out.len() < scan_cap {
                out.push(RepairKey::HighestWindowIndex { slot: *slot });
            }
        }
        out
    }

    /// Plan up to `max_requests` repair requests now: expires
    /// timeouts first, then walks candidates in priority order
    /// under the global outstanding cap, per-peer caps, and the
    /// token-bucket throttle. Planned requests become outstanding
    /// immediately; the caller sends them (or calls
    /// [`Self::remove_peer`]/root advancement to cancel).
    pub fn plan_repairs(&mut self, now_ms: u64, max_requests: usize) -> Vec<PlannedRepair> {
        let now = self.now(now_ms);
        self.expire_timeouts(now);
        self.resolve_orphans();
        self.refill_orphan_queue();
        let budget = max_requests.min(HARD_MAX_PLAN_BATCH);
        let mut planned = Vec::new();
        if budget == 0 || self.peers.is_empty() {
            return planned;
        }
        // Nonce uniqueness set built once per call;
        // truncated-mix nonces can collide among outstanding
        // requests (birthday bound at 65k outstanding), and a
        // colliding nonce makes response matching ambiguous.
        let mut used_nonces: BTreeSet<u32> = self.outstanding.values().map(|o| o.nonce).collect();
        let mut throttled_counted = false;
        for key in self.repair_candidates(now) {
            if planned.len() >= budget {
                break;
            }
            if self.outstanding.len() >= self.config.max_outstanding {
                break;
            }
            let attempt = match self.key_plannable(&key, now) {
                Some(attempt) => attempt,
                None => continue,
            };
            // Throttle check before peer selection cost.
            // Weighted by response size (see
            // `repair_cost`); an unaffordable orphan/ancestor
            // candidate does not block cheaper window candidates
            // behind it.
            let cost = repair_cost(&key);
            self.repair_bucket.refill(now);
            if self.repair_bucket.millitokens < cost.saturating_mul(1_000) {
                if !throttled_counted {
                    sat(&mut self.metrics.repair_throttled);
                    throttled_counted = true;
                }
                continue;
            }
            let peer = match self.select_peer(&key, attempt) {
                Some(peer) => peer,
                None => continue, // every peer at its cap
            };
            if !self.repair_bucket.try_take_n(now, cost) {
                if !throttled_counted {
                    sat(&mut self.metrics.repair_throttled);
                    throttled_counted = true;
                }
                continue;
            }
            // Unguessable-looking deterministic nonce.
            // Never reissue a nonce that is outstanding
            // or already responded to (replay window).
            let nonce = loop {
                let counter = self.next_nonce;
                self.next_nonce = self.next_nonce.wrapping_add(1);
                if self.next_nonce == 0 {
                    self.next_nonce = 1;
                }
                let nonce = (mix64(u64::from(counter) ^ 0x9e37_79b9_7f4a_7c15) as u32).max(1);
                if !used_nonces.contains(&nonce) && !self.responded_nonces.contains(&nonce) {
                    used_nonces.insert(nonce);
                    break nonce;
                }
            };
            let deadline_ms = now.saturating_add(self.config.repair_timeout_ms);
            self.outstanding.insert(
                key,
                OutstandingRepair {
                    key,
                    peer,
                    attempt,
                    nonce,
                    sent_ms: now,
                    deadline_ms,
                },
            );
            if let Some(state) = self.peers.get_mut(&peer) {
                state.outstanding += 1;
                state.sent = state.sent.saturating_add(1);
            }
            sat(&mut self.metrics.repair_planned);
            planned.push(PlannedRepair {
                key,
                peer,
                attempt,
                nonce,
                sent_ms: now,
                deadline_ms,
            });
        }
        planned
    }

    // -----------------------------------------------------------------
    // Retransmit model
    // -----------------------------------------------------------------

    /// Decide whether a shred should be forwarded to Turbine
    /// children, and to at most how many. Model rules: only
    /// first-seen Turbine shreds forward (call this with the
    /// ingest outcome), rooted slots never forward, a token
    /// bucket caps the forwarding rate, and a bounded dedup
    /// window (capacity = `dedup_capacity`, FIFO) plus exact
    /// per-slot forwarded masks suppress a second forward of the
    /// same shred even if the caller presents it as first-seen
    /// again, and even after a duplicate/distinct-shred flood
    /// evicts both bounded windows — a conflicting digest for an
    /// already-forwarded identity suppresses as conflict (when
    /// the digest is still known; after dedup eviction it
    /// suppresses as duplicate, never forwards).
    /// Rate-limited shreds are not recorded, so a later retry may
    /// still forward. Child *selection* is modelled separately by
    /// [`ShredIngest::plan_fanout`] over a caller-supplied ordering
    /// (see [`FANOUT_LABEL`]); this decision alone names no peers.
    pub fn decide_retransmit(
        &mut self,
        shred: &IngestShred,
        outcome: &IngestOutcome,
        now_ms: u64,
    ) -> RetransmitDecision {
        let now = self.now(now_ms);
        let decision = match outcome {
            IngestOutcome::Duplicate => RetransmitDecision::SuppressDuplicate,
            IngestOutcome::Conflict => RetransmitDecision::SuppressConflict,
            IngestOutcome::DroppedTooOld => RetransmitDecision::SuppressTooOld,
            IngestOutcome::Accepted { .. } => {
                // Forward only shreds this ingest actually
                // authenticated (dedup entry bound to same digest),
                // never caller-asserted Accepted/plain shreds.
                // The dedup entry alone is not enough: it outlives
                // its slot (eviction / purge / root pruning), so
                // the slot must still be tracked with this exact
                // position in its authenticated mask. A stale
                // dedup hit for a slot this node no longer holds
                // suppresses instead of forwarding on memory.
                let authenticated_here = Self::validate_shred(shred).is_ok()
                    && self
                        .dedup
                        .get(&shred.id())
                        .is_some_and(|(digest, was_auth)| {
                            *was_auth && *digest == shred.content_digest
                        })
                    && self.slots.get(&shred.slot).is_some_and(|state| {
                        let bit = 1u32 << (shred.index - shred.fec_set_index);
                        let masks = match shred.kind {
                            ShredKind::Data => &state.auth_data_masks,
                            ShredKind::Coding => &state.auth_coding_masks,
                        };
                        masks
                            .get(&shred.fec_set_index)
                            .is_some_and(|mask| mask & bit != 0)
                    });
                // Specific suppressions first (all suppress, never
                // forward): already-forwarded identity and
                // equivocating slot report conflict/duplicate even
                // for a plain copy; the auth gate then decides
                // forwarding eligibility.
                // Exact forwarded-mask dedup first: it outlives
                // both FIFO windows for the tracked slot's life.
                let already_forwarded = Self::validate_shred(shred).is_ok()
                    && self.slots.get(&shred.slot).is_some_and(|state| {
                        let bit = 1u32 << (shred.index - shred.fec_set_index);
                        let masks = match shred.kind {
                            ShredKind::Data => &state.forwarded_data_masks,
                            ShredKind::Coding => &state.forwarded_coding_masks,
                        };
                        masks
                            .get(&shred.fec_set_index)
                            .is_some_and(|mask| mask & bit != 0)
                    });
                if already_forwarded {
                    sat(&mut self.metrics.retransmit_dedup_suppressed);
                    match self.dedup.get(&shred.id()) {
                        Some((digest, _)) if *digest != shred.content_digest => {
                            RetransmitDecision::SuppressConflict
                        }
                        _ => RetransmitDecision::SuppressDuplicate,
                    }
                } else if let Some(digest) = self.retransmit_seen.get(&shred.id()) {
                    sat(&mut self.metrics.retransmit_dedup_suppressed);
                    if *digest == shred.content_digest {
                        RetransmitDecision::SuppressDuplicate
                    } else {
                        RetransmitDecision::SuppressConflict
                    }
                } else if self.slots.get(&shred.slot).is_some_and(|state| {
                    // Authenticated equivocation suppresses every
                    // side; plain taint suppresses only shreds that
                    // are not themselves leader-signed here (
                    // unauthenticated junk must not stop Turbine
                    // propagation of the genuine shred).
                    state.conflicted || (state.plain_tainted && !authenticated_here)
                }) {
                    RetransmitDecision::SuppressConflict
                } else if !authenticated_here || shred.source != ShredSource::Turbine {
                    RetransmitDecision::SuppressSource
                } else if self.root_slot.is_some_and(|r| shred.slot <= r) {
                    RetransmitDecision::SuppressTooOld
                } else if !self.retransmit_bucket.try_take(now) {
                    RetransmitDecision::SuppressRateLimited
                } else {
                    let id = shred.id();
                    if self
                        .retransmit_seen
                        .insert(id, shred.content_digest)
                        .is_none()
                    {
                        self.retransmit_seen_order.push_back(id);
                    }
                    while self.retransmit_seen.len() > self.config.dedup_capacity {
                        match self.retransmit_seen_order.pop_front() {
                            Some(oldest) => {
                                self.retransmit_seen.remove(&oldest);
                            }
                            None => break,
                        }
                    }
                    // Exact dedup record (slot is tracked and the
                    // position authenticated: `authenticated_here`).
                    if let Some(state) = self.slots.get_mut(&shred.slot) {
                        let bit = 1u32 << (shred.index - shred.fec_set_index);
                        let masks = match shred.kind {
                            ShredKind::Data => &mut state.forwarded_data_masks,
                            ShredKind::Coding => &mut state.forwarded_coding_masks,
                        };
                        *masks.entry(shred.fec_set_index).or_insert(0) |= bit;
                    }
                    RetransmitDecision::Forward {
                        max_children: self.config.retransmit_max_children,
                    }
                }
            }
            _ => RetransmitDecision::SuppressSource,
        };
        match decision {
            RetransmitDecision::Forward { .. } => sat(&mut self.metrics.retransmitted),
            _ => sat(&mut self.metrics.retransmit_suppressed),
        }
        decision
    }
}

// ---------------------------------------------------------------------
// Turbine retransmit fanout model (child selection)
//
// What this adds over `decide_retransmit`: concrete child peers.
// The ordering is a deterministic stake-weighted rendezvous model
// (`turbine_order_peers`) and the tree shape is the layer arithmetic
// in `net_runtime` (`turbine_layer_sizes` / `turbine_children`:
// layer 0 is the single root, each node forwards to one contiguous
// block of at most `fanout` children in the next layer). A plan is
// data only: nothing here opens a socket or sends a datagram; the
// transport boundary (loopback-only today) is `udp_ingest`.
// ---------------------------------------------------------------------

/// Provenance of every [`FanoutPlan`]. The ordering is this
/// module's rendezvous model, **not** Agave's stake-weighted
/// per-shred shuffle (different seed derivation and sampling), and
/// the neighbour `tvu_forwards` path is not modelled at all.
/// Differential proof against a pinned reference client is required
/// before any canonical Turbine claim.
pub const FANOUT_LABEL: &str = "turbine fanout model only: deterministic stake-weighted \
    rendezvous ordering (not Agave's per-shred shuffle), layer arithmetic over a \
    caller-supplied peer set, plan is data only, no datagram sent, no peer contacted, \
    no mainnet";

/// One peer that may appear in a Turbine tree. `stake` is
/// caller-supplied schedule/stake data (lamports or any consistent
/// unit); this module cannot verify it against the stake table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurbinePeer {
    pub pubkey: [u8; 32],
    pub stake: u64,
}

/// Why a fanout tree input was refused. Refusal happens **before**
/// any retransmit state is consumed: a caller that fixes the tree
/// and retries the same shred can still forward it (no dedup entry
/// or rate token was spent on the invalid attempt).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FanoutTreeError {
    /// No peers: there is no root to send to / forward from.
    EmptyTree,
    /// More peers than [`HARD_MAX_PEERS`]; ordering/planning work
    /// is bounded, so oversized inputs are refused, not truncated.
    TooManyPeers { got: usize, cap: usize },
    /// The same pubkey appears twice in an ordered tree.
    DuplicatePeer { pubkey: [u8; 32] },
    /// The slot leader is in the tree; canonical Turbine removes
    /// the leader from the retransmit tree (it is the source).
    LeaderInTree,
    /// This node's pubkey is not in the tree, so it has no
    /// children to plan (it should not have received via Turbine).
    SelfNotInTree,
}

/// This node's position in one shred's Turbine tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FanoutRole {
    /// Slot leader (source; not a tree member). Sends to the root.
    Leader,
    /// Layer 0: the single first retransmitter.
    Root,
    /// Has children in the next layer.
    Interior,
    /// Last layer (or a layer whose child block is empty): the
    /// shred stops here. Forwarding with zero children is a valid
    /// terminal plan, not an error.
    Leaf,
}

/// Concrete retransmit plan for one shred: exactly which peers
/// this node should send it to, in tree order. Data only — see
/// [`FANOUT_LABEL`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanoutPlan {
    pub shred: ShredId,
    pub role: FanoutRole,
    /// Tree layer of this node (`None` for the leader, who is not
    /// in the tree; the root is layer 0).
    pub layer: Option<usize>,
    /// This node's index in the ordered tree (`None` for leader).
    pub self_index: Option<usize>,
    /// Child indices in the ordered tree, ascending, contiguous.
    pub child_indices: Vec<usize>,
    /// Child pubkeys, parallel to `child_indices`. Never contains
    /// this node, the leader, or a duplicate.
    pub children: Vec<[u8; 32]>,
    /// Effective fanout used: `min(retransmit_max_children,
    /// TURBINE_DATA_PLANE_FANOUT)` for retransmit plans.
    pub fanout: u32,
    /// True when local config capped the fanout below
    /// [`TURBINE_DATA_PLANE_FANOUT`], so the tree shape differs
    /// from the sourced cluster shape.
    pub fanout_capped: bool,
    /// [`FANOUT_LABEL`].
    pub label: &'static str,
}

/// Result of [`ShredIngest::plan_fanout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FanoutDecision {
    /// Forward to exactly these children (possibly zero: leaf).
    Forward(FanoutPlan),
    /// The retransmit gate suppressed forwarding; no children.
    Suppress(RetransmitDecision),
    /// Tree input invalid; no retransmit state was consumed.
    InvalidTree(FanoutTreeError),
}

/// Seed for the ordering model for one shred. Domain-separated
/// SHA-256 over leader/slot/index/kind, so different shreds get
/// different trees (root load spreads across peers) and a data
/// shred never shares a tree with the coding shred of the same
/// index. This is **not** Agave's shuffle seed; see [`FANOUT_LABEL`].
pub fn turbine_seed(leader: &[u8; 32], slot: u64, index: u32, kind: ShredKind) -> [u8; 32] {
    let mut input = Vec::with_capacity(32 + 32 + 8 + 4 + 1);
    input.extend_from_slice(b"SHC_TURBINE_ORDER_MODEL_V1");
    input.extend_from_slice(leader);
    input.extend_from_slice(&slot.to_le_bytes());
    input.extend_from_slice(&index.to_le_bytes());
    input.push(match kind {
        ShredKind::Data => 0,
        ShredKind::Coding => 1,
    });
    sha256(&input)
}

/// Deterministic stake-weighted ordering of `peers` for one shred
/// (weighted rendezvous / highest-random-weight model):
///
/// - the leader is removed (source, not a tree member);
/// - duplicate pubkeys collapse to their **maximum** stake entry,
///   so a duplicated gossip entry cannot buy extra tree positions;
/// - staked peers sort by `hash(seed, pubkey) / stake` ascending
///   (64-bit hash prefix, compared exactly by u128
///   cross-multiplication — `(2^64-1) * u64::MAX` still fits
///   u128 — no floats), which makes early positions — root above
///   all — more likely for higher-stake peers without making
///   them certain. Root probability under `hash / stake` is
///   monotonic in stake but **not** proportional to it (a 3:1
///   stake pair roots the larger peer about 5/6 of the time, not
///   3/4): proportional sampling is Agave's weighted shuffle,
///   which this model does not claim to reproduce;
/// - zero-stake peers sort after every staked peer, by hash, so
///   they can still fill leaf positions but never root ahead of a
///   staked peer;
/// - ties break by pubkey, so the result is a pure function of
///   `(peers, seed, leader)` regardless of input order.
///
/// Model only: not Agave's shuffle (see [`FANOUT_LABEL`]), and the
/// stakes are caller-asserted. Input above [`HARD_MAX_PEERS`] is
/// refused rather than truncated.
pub fn turbine_order_peers(
    peers: &[TurbinePeer],
    seed: &[u8; 32],
    leader: &[u8; 32],
) -> Result<Vec<TurbinePeer>, FanoutTreeError> {
    if peers.len() > HARD_MAX_PEERS {
        return Err(FanoutTreeError::TooManyPeers {
            got: peers.len(),
            cap: HARD_MAX_PEERS,
        });
    }
    let mut by_pubkey: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for peer in peers {
        if &peer.pubkey == leader {
            continue;
        }
        let entry = by_pubkey.entry(peer.pubkey).or_insert(0);
        *entry = (*entry).max(peer.stake);
    }
    // 64-bit hash prefix: hash(64) x stake(64) cross-products fit
    // u128 exactly, keeping the comparison float-free while
    // making a ground low-hash identity (root capture) a 2^64
    // search per seed instead of 2^32.
    let mut keyed: Vec<(u64, TurbinePeer)> = by_pubkey
        .into_iter()
        .map(|(pubkey, stake)| {
            let mut input = Vec::with_capacity(32 + 32);
            input.extend_from_slice(seed);
            input.extend_from_slice(&pubkey);
            let digest = sha256(&input);
            let hash = u64::from_le_bytes([
                digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                digest[7],
            ]);
            (hash, TurbinePeer { pubkey, stake })
        })
        .collect();
    keyed.sort_by(|(hash_a, a), (hash_b, b)| {
        match (a.stake == 0, b.stake == 0) {
            (false, true) => std::cmp::Ordering::Less,
            (true, false) => std::cmp::Ordering::Greater,
            (true, true) => hash_a.cmp(hash_b).then_with(|| a.pubkey.cmp(&b.pubkey)),
            (false, false) => {
                // hash_a / stake_a  ?  hash_b / stake_b
                let left = u128::from(*hash_a) * u128::from(b.stake);
                let right = u128::from(*hash_b) * u128::from(a.stake);
                left.cmp(&right).then_with(|| a.pubkey.cmp(&b.pubkey))
            }
        }
    });
    Ok(keyed.into_iter().map(|(_, peer)| peer).collect())
}

/// Coverage arithmetic for a tree of `peer_count` ordered peers
/// (leader excluded) at `fanout`: how many layers, how many hops
/// from the root / from the leader to the deepest leaf, and how
/// many retransmit edges exist in total. Pure arithmetic over the
/// layer model; says nothing about whether any peer is reachable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanoutCoverage {
    pub peer_count: usize,
    pub fanout: usize,
    /// Peers per layer, root first (see `turbine_layer_sizes`).
    pub layers: Vec<usize>,
    /// Retransmit hops from the root to the deepest leaf
    /// (0 when there is only the root).
    pub hops_from_root: usize,
    /// Hops from the leader to the deepest leaf (leader -> root
    /// is the first hop; 0 when there are no peers).
    pub hops_from_leader: usize,
    /// Total parent->child edges: every non-root peer has exactly
    /// one parent, so this is `peer_count - 1` (0 when empty).
    /// This is the exact datagram count one shred costs the
    /// cluster in this model, leader->root included separately.
    pub retransmit_edges: usize,
    /// Peers with no children.
    pub leaf_count: usize,
}

/// Compute [`FanoutCoverage`]. `fanout == 0` or `peer_count == 0`
/// yields empty layers and zero hops/edges (no tree, no claim).
pub fn fanout_coverage(peer_count: usize, fanout: usize) -> FanoutCoverage {
    let layers = turbine_layer_sizes(peer_count, fanout);
    let hops_from_root = layers.len().saturating_sub(1);
    let hops_from_leader = if layers.is_empty() {
        0
    } else {
        hops_from_root.saturating_add(1)
    };
    // Analytic leaf count (no per-peer loop, so huge pure-number
    // inputs stay O(layers)): every layer above the last two is
    // full, so all its nodes have children; in the layer above
    // the last, only the first `ceil(last_size / fanout)` nodes
    // have a non-empty child block.
    let leaf_count = match layers.len() {
        0 => 0,
        1 => peer_count,
        _ => {
            let last_size = layers[layers.len() - 1];
            let prev_size = layers[layers.len() - 2];
            let prev_with_children = last_size.div_ceil(fanout);
            last_size + prev_size.saturating_sub(prev_with_children)
        }
    };
    FanoutCoverage {
        peer_count,
        fanout,
        layers,
        hops_from_root,
        hops_from_leader,
        retransmit_edges: if fanout == 0 {
            0
        } else {
            peer_count.saturating_sub(1)
        },
        leaf_count,
    }
}

/// Parent index of the peer at `index` in the ordered tree, the
/// exact inverse of `turbine_children`: `None` for the root, for
/// an out-of-range index, and when `fanout == 0`. A node that
/// knows its parent knows where a missing shred *should* have
/// come from in this model (repair itself stays `plan_repairs`).
pub fn turbine_parent(peer_count: usize, fanout: usize, index: usize) -> Option<usize> {
    if fanout == 0 || index == 0 || index >= peer_count {
        return None;
    }
    let layers = turbine_layer_sizes(peer_count, fanout);
    let mut layer_start = 0usize;
    for (depth, &size) in layers.iter().enumerate() {
        if index < layer_start + size {
            if depth == 0 {
                return None;
            }
            let prev_size = layers[depth - 1];
            let prev_start = layer_start - prev_size;
            let position_in_layer = index - layer_start;
            return Some(prev_start + position_in_layer / fanout);
        }
        layer_start += size;
    }
    None
}

/// Validate an ordered tree input shared by the plan entry points.
/// Returns this node's index when `self_pubkey` is given.
fn validate_ordered_tree(
    ordered_peers: &[[u8; 32]],
    leader: &[u8; 32],
    self_pubkey: Option<&[u8; 32]>,
) -> Result<Option<usize>, FanoutTreeError> {
    if ordered_peers.is_empty() {
        return Err(FanoutTreeError::EmptyTree);
    }
    if ordered_peers.len() > HARD_MAX_PEERS {
        return Err(FanoutTreeError::TooManyPeers {
            got: ordered_peers.len(),
            cap: HARD_MAX_PEERS,
        });
    }
    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut self_index = None;
    for (index, pubkey) in ordered_peers.iter().enumerate() {
        if pubkey == leader {
            return Err(FanoutTreeError::LeaderInTree);
        }
        if !seen.insert(*pubkey) {
            return Err(FanoutTreeError::DuplicatePeer { pubkey: *pubkey });
        }
        if self_pubkey == Some(pubkey) {
            self_index = Some(index);
        }
    }
    if self_pubkey.is_some() && self_index.is_none() {
        return Err(FanoutTreeError::SelfNotInTree);
    }
    Ok(self_index)
}

/// Leader-side fanout plan: the leader sends the shred to the
/// tree root (`ordered_peers[0]`) only; the root's retransmit
/// plan fans out from there. Pure planning — the leader's own
/// rate/dedup policy is the caller's (this module's retransmit
/// gate deliberately suppresses `Local`-source shreds, so leader
/// origination must not be routed through it). `fanout` is the
/// tree fanout the ordering was built for, clamped to
/// `1..=TURBINE_DATA_PLANE_FANOUT` exactly as retransmit plans
/// clamp it, so layer arithmetic built from the leader plan's
/// fanout describes the same tree retransmitters plan from
/// (a recorded 0 or 10_000 previously described a different
/// tree than any retransmitter would use).
pub fn leader_fanout_plan(
    shred: ShredId,
    ordered_peers: &[[u8; 32]],
    leader: &[u8; 32],
    fanout: u32,
) -> Result<FanoutPlan, FanoutTreeError> {
    validate_ordered_tree(ordered_peers, leader, None)?;
    let fanout = fanout.clamp(1, TURBINE_DATA_PLANE_FANOUT);
    Ok(FanoutPlan {
        shred,
        role: FanoutRole::Leader,
        layer: None,
        self_index: None,
        child_indices: vec![0],
        children: vec![ordered_peers[0]],
        fanout,
        fanout_capped: fanout < TURBINE_DATA_PLANE_FANOUT,
        label: FANOUT_LABEL,
    })
}

impl ShredIngest {
    /// Plan concrete Turbine retransmit children for one shred.
    ///
    /// Order of checks is load-bearing:
    /// 1. the ordered tree is validated first — an invalid tree
    ///    ([`FanoutDecision::InvalidTree`]) consumes **no** dedup
    ///    entry and **no** rate token, so fixing the tree and
    ///    retrying the same shred can still forward;
    /// 2. the existing retransmit gate then decides
    ///    ([`ShredIngest::decide_retransmit`]: first-seen Turbine
    ///    only, rooted/conflicted/duplicate/rate suppression);
    /// 3. on `Forward`, children are this node's contiguous block
    ///    in the next layer at the effective fanout
    ///    `min(retransmit_max_children, TURBINE_DATA_PLANE_FANOUT)`.
    ///    A leaf forwards to zero children — a valid terminal
    ///    plan that still consumed the gate, so the same shred
    ///    presented again is duplicate-suppressed, not re-planned.
    ///
    /// `ordered_peers` is the tree order for this shred (e.g. from
    /// [`turbine_order_peers`] with [`turbine_seed`]), leader
    /// excluded. The plan is data only; sending is the transport
    /// boundary's job (`udp_ingest`, loopback-only today).
    pub fn plan_fanout(
        &mut self,
        shred: &IngestShred,
        outcome: &IngestOutcome,
        ordered_peers: &[[u8; 32]],
        self_pubkey: &[u8; 32],
        leader: &[u8; 32],
        now_ms: u64,
    ) -> FanoutDecision {
        let self_index = match validate_ordered_tree(ordered_peers, leader, Some(self_pubkey)) {
            Ok(Some(index)) => index,
            Ok(None) => return FanoutDecision::InvalidTree(FanoutTreeError::SelfNotInTree),
            Err(err) => return FanoutDecision::InvalidTree(err),
        };
        match self.decide_retransmit(shred, outcome, now_ms) {
            RetransmitDecision::Forward { max_children } => {
                let fanout = max_children.min(TURBINE_DATA_PLANE_FANOUT);
                let child_indices =
                    turbine_children(ordered_peers.len(), fanout as usize, self_index);
                let layers = turbine_layer_sizes(ordered_peers.len(), fanout as usize);
                let mut layer_start = 0usize;
                let mut layer = 0usize;
                for (depth, &size) in layers.iter().enumerate() {
                    if self_index < layer_start + size {
                        layer = depth;
                        break;
                    }
                    layer_start += size;
                }
                let role = if self_index == 0 {
                    FanoutRole::Root
                } else if child_indices.is_empty() {
                    FanoutRole::Leaf
                } else {
                    FanoutRole::Interior
                };
                // Bandwidth accounting (planned, not sent).
                self.metrics.retransmit_children_planned = self
                    .metrics
                    .retransmit_children_planned
                    .saturating_add(child_indices.len() as u64);
                self.metrics.retransmit_bytes_planned = self
                    .metrics
                    .retransmit_bytes_planned
                    .saturating_add(fanout_plan_bytes_for(
                        child_indices.len(),
                        shred.payload_len,
                    ));
                FanoutDecision::Forward(FanoutPlan {
                    shred: shred.id(),
                    role,
                    layer: Some(layer),
                    self_index: Some(self_index),
                    children: child_indices
                        .iter()
                        .map(|&index| ordered_peers[index])
                        .collect(),
                    child_indices,
                    fanout,
                    fanout_capped: fanout < TURBINE_DATA_PLANE_FANOUT,
                    label: FANOUT_LABEL,
                })
            }
            suppress => FanoutDecision::Suppress(suppress),
        }
    }
}

// ---------------------------------------------------------------------
// Canonical-distribution stake-weighted shuffle, byte-bandwidth
// accounting, loss simulation
// ---------------------------------------------------------------------
//
// The rendezvous ordering above (`turbine_order_peers`) is kept for
// compatibility, but its root probability is NOT proportional to
// stake (3:1 stake roots ~5/6, documented there). Canonical Turbine
// shuffles peers with probability proportional to stake, sampled
// without replacement, regenerated per shred from a seed derived
// from leader/slot/index/type. `turbine_shuffle_peers` implements
// exactly that distribution. What it does NOT reproduce is Agave's
// exact draw stream (ChaChaRng + weighted-shuffle internals): no
// RNG crate is in this tree and none is hand-rolled, so draws are
// SHA-256(seed || counter) with rejection sampling (no modulo
// bias). Same distribution, different concrete permutation for a
// given seed — differential proof against a pinned reference
// client is on the live seam, and no canonical-compatibility
// claim is made until then.

/// Provenance of [`turbine_shuffle_peers`] orderings.
pub const TURBINE_SHUFFLE_LABEL: &str = "turbine shuffle model only: canonical stake-proportional \
    weighted sampling without replacement, per-shred seed from leader/slot/index/kind, \
    SHA-256 counter draws with rejection sampling (not Agave's ChaCha draw stream, so the \
    concrete permutation differs from a reference client), caller-asserted stakes, \
    no datagram sent, no peer contacted, not mainnet";

/// What still needs live proof before this can be called
/// live-ready. Until every item is met, this is a local model.
pub const LIVE_TURBINE_NR11_SEAM: &[&str] = &[
    "exact Agave draw stream (ChaChaRng + weighted shuffle) via an established rand_chacha dependency decision, differentially verified against a pinned reference client on identical stake/peer sets",
    "real epoch stake snapshot and gossip contact-info peer set wired in (stakes and peers are caller-asserted here; gossip-claimed stake must never raise weight)",
    "neighbour tvu_forwards retransmit path and resigned-shred handling, not modelled here",
    "UDP send/receive to real peers under loss/duplication/reordering (loopback only today; loss here is a pure simulation over the tree shape)",
    "byte-bandwidth budget calibrated to the real NIC/uplink and charged at the transport boundary on actual datagram bytes, not caller-asserted payload_len",
    "FEC Reed-Solomon recovery over leader-verified leaves feeding note_fec_codeword_invalid in production glue (canonical_net math; erasure partial-codeword check is the XOR-code analogue, not 32-of-64 RS)",
];

/// Planned egress bytes for sending one shred of `payload_len`
/// (clamped to [`MAX_SHRED_DATAGRAM_BYTES`], never trusting a
/// caller-asserted length) to `children` peers. Saturating.
pub fn fanout_plan_bytes_for(children: usize, payload_len: u32) -> u64 {
    (children as u64).saturating_mul(u64::from(payload_len.min(MAX_SHRED_DATAGRAM_BYTES)))
}

/// Planned egress bytes of a concrete [`FanoutPlan`] for a shred
/// of `payload_len`. See [`fanout_plan_bytes_for`].
pub fn fanout_plan_bytes(plan: &FanoutPlan, payload_len: u32) -> u64 {
    fanout_plan_bytes_for(plan.children.len(), payload_len)
}

fn shuffle_draw_below(seed: &[u8; 32], counter: &mut u64, total: u128) -> u128 {
    debug_assert!(total > 0);
    // Rejection sampling over 128-bit draws: accepted range is an
    // exact multiple of `total`, so the result is uniform in
    // [0, total) with no modulo bias. total <= 4096 * u64::MAX
    // < 2^76, so rejection probability is below 2^-52 per draw.
    let limit = u128::MAX - (u128::MAX % total);
    loop {
        let mut input = Vec::with_capacity(32 + 32 + 8);
        input.extend_from_slice(b"SHC_TURBINE_SHUFFLE_V1");
        input.extend_from_slice(seed);
        input.extend_from_slice(&counter.to_le_bytes());
        *counter = counter.wrapping_add(1);
        let digest = sha256(&input);
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        let draw = u128::from_le_bytes(bytes);
        if draw < limit {
            return draw % total;
        }
    }
}

/// Stake-weighted shuffle of `peers` for one shred: sampling
/// without replacement with probability proportional to stake at
/// every position (root included — a 3:1 stake pair roots the
/// larger peer 3/4 of the time, unlike the rendezvous model).
///
/// - leader removed (source, not a tree member);
/// - duplicate pubkeys collapse to maximum stake (a duplicated
///   gossip entry buys no extra positions or weight);
/// - zero-stake peers sort after every staked peer, in
///   seed-keyed hash order, so Sybils fill leaves but never
///   root ahead of stake and cannot arrange the tail order;
/// - pure function of `(peer set, seed, leader)`: input order
///   is irrelevant (canonical pubkey order before sampling);
/// - stakes summed in u128: 4,096 peers at `u64::MAX` cannot
///   overflow; input above [`HARD_MAX_PEERS`] is refused.
///
/// Distribution-canonical only; see [`TURBINE_SHUFFLE_LABEL`].
pub fn turbine_shuffle_peers(
    peers: &[TurbinePeer],
    seed: &[u8; 32],
    leader: &[u8; 32],
) -> Result<Vec<TurbinePeer>, FanoutTreeError> {
    if peers.len() > HARD_MAX_PEERS {
        return Err(FanoutTreeError::TooManyPeers {
            got: peers.len(),
            cap: HARD_MAX_PEERS,
        });
    }
    let mut by_pubkey: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for peer in peers {
        if &peer.pubkey == leader {
            continue;
        }
        let entry = by_pubkey.entry(peer.pubkey).or_insert(0);
        *entry = (*entry).max(peer.stake);
    }
    let (mut staked, zero): (Vec<TurbinePeer>, Vec<TurbinePeer>) = by_pubkey
        .into_iter()
        .map(|(pubkey, stake)| TurbinePeer { pubkey, stake })
        .partition(|peer| peer.stake > 0);
    let mut counter: u64 = 0;
    let mut ordered: Vec<TurbinePeer> = Vec::with_capacity(staked.len() + zero.len());
    while !staked.is_empty() {
        let total: u128 = staked.iter().map(|peer| u128::from(peer.stake)).sum();
        let mut pick = shuffle_draw_below(seed, &mut counter, total);
        let mut chosen = staked.len() - 1;
        for (index, peer) in staked.iter().enumerate() {
            let weight = u128::from(peer.stake);
            if pick < weight {
                chosen = index;
                break;
            }
            pick -= weight;
        }
        ordered.push(staked.remove(chosen));
    }
    // Precompute each zero-stake key once. Hashing inside
    // the comparator cost O(n log n) SHA-256 over a caller-sized
    // Sybil tail (4,096 zero-stake peers: ~100k hashes per
    // shred); the ordering is byte-identical.
    let mut zero_keyed: Vec<([u8; 32], TurbinePeer)> = zero
        .into_iter()
        .map(|peer| {
            let mut input = Vec::with_capacity(32 + 32 + 32);
            input.extend_from_slice(b"SHC_TURBINE_SHUFFLE_ZERO_V1");
            input.extend_from_slice(seed);
            input.extend_from_slice(&peer.pubkey);
            (sha256(&input), peer)
        })
        .collect();
    zero_keyed
        .sort_by(|(key_a, a), (key_b, b)| key_a.cmp(key_b).then_with(|| a.pubkey.cmp(&b.pubkey)));
    ordered.extend(zero_keyed.into_iter().map(|(_, peer)| peer));
    Ok(ordered)
}

/// [`turbine_shuffle_peers`] with the per-shred seed derived by
/// [`turbine_seed`] from leader/slot/index/kind, so every shred
/// gets its own tree and root load spreads across peers.
pub fn turbine_shuffle_for_shred(
    peers: &[TurbinePeer],
    leader: &[u8; 32],
    slot: u64,
    index: u32,
    kind: ShredKind,
) -> Result<Vec<TurbinePeer>, FanoutTreeError> {
    turbine_shuffle_peers(peers, &turbine_seed(leader, slot, index, kind), leader)
}

/// Hard cap on a [`TurbineBandwidthAccount`] sustained rate
/// (10 GB/s): config cannot effectively disable the budget.
pub const HARD_MAX_TURBINE_BANDWIDTH_BYTES_PER_SEC: u64 = 10_000_000_000;

/// Why a [`TurbineBandwidthAccount`] configuration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BandwidthConfigError {
    Zero(&'static str),
    AboveHardCap(&'static str),
    /// Burst above 60x the sustained rate (min allowance 1 MiB):
    /// a huge burst under a small rate is an amplification window.
    BurstExceedsRate,
}

/// Byte token bucket for planned Turbine egress. The existing
/// retransmit gate charges one token per shred regardless of
/// whether it fans out to 0 or 200 children; this account
/// charges `children * shred_bytes`, all-or-nothing, so a root
/// forwarding a full slot cannot silently plan 200x the bytes
/// of a leaf under the same budget. Caller-owned: the transport
/// boundary should charge actual datagram bytes when sending;
/// here it gates plans (see
/// [`ShredIngest::plan_fanout_with_bandwidth`]).
///
/// Time is a caller-supplied logical millisecond clock, clamped
/// monotonic: a regressed clock grants no refill. Counters
/// saturate; charging zero bytes always succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurbineBandwidthAccount {
    bytes_per_sec: u64,
    burst_bytes: u64,
    millibytes: u128,
    last_refill_ms: u64,
    charged_bytes: u64,
    suppressed_charges: u64,
}

impl TurbineBandwidthAccount {
    pub fn new(bytes_per_sec: u64, burst_bytes: u64) -> Result<Self, BandwidthConfigError> {
        if bytes_per_sec == 0 {
            return Err(BandwidthConfigError::Zero("bytes_per_sec"));
        }
        if burst_bytes == 0 {
            return Err(BandwidthConfigError::Zero("burst_bytes"));
        }
        if bytes_per_sec > HARD_MAX_TURBINE_BANDWIDTH_BYTES_PER_SEC {
            return Err(BandwidthConfigError::AboveHardCap("bytes_per_sec"));
        }
        if burst_bytes > HARD_MAX_TURBINE_BANDWIDTH_BYTES_PER_SEC {
            return Err(BandwidthConfigError::AboveHardCap("burst_bytes"));
        }
        if burst_bytes > bytes_per_sec.saturating_mul(60).max(1 << 20) {
            return Err(BandwidthConfigError::BurstExceedsRate);
        }
        Ok(Self {
            bytes_per_sec,
            burst_bytes,
            millibytes: u128::from(burst_bytes) * 1_000,
            last_refill_ms: 0,
            charged_bytes: 0,
            suppressed_charges: 0,
        })
    }

    fn refill(&mut self, now_ms: u64) {
        if now_ms <= self.last_refill_ms {
            return; // clamped clock: regressions grant nothing
        }
        let elapsed = now_ms - self.last_refill_ms;
        self.last_refill_ms = now_ms;
        // bytes/sec * elapsed_ms = millibytes earned.
        let earned = u128::from(self.bytes_per_sec) * u128::from(elapsed);
        let cap = u128::from(self.burst_bytes) * 1_000;
        self.millibytes = self.millibytes.saturating_add(earned).min(cap);
    }

    /// Whole bytes currently affordable at `now_ms`.
    pub fn available_bytes(&mut self, now_ms: u64) -> u64 {
        self.refill(now_ms);
        u64::try_from(self.millibytes / 1_000).unwrap_or(u64::MAX)
    }

    /// Would `bytes` be affordable at `now_ms`? Charges nothing.
    pub fn can_afford(&mut self, bytes: u64, now_ms: u64) -> bool {
        self.refill(now_ms);
        self.millibytes >= u128::from(bytes) * 1_000
    }

    /// Charge `bytes` all-or-nothing at `now_ms`. On refusal
    /// nothing is charged and the refusal is counted, so a
    /// caller may retry the same plan after refill.
    pub fn try_charge(&mut self, bytes: u64, now_ms: u64) -> bool {
        if !self.can_afford(bytes, now_ms) {
            sat(&mut self.suppressed_charges);
            return false;
        }
        self.millibytes -= u128::from(bytes) * 1_000;
        self.charged_bytes = self.charged_bytes.saturating_add(bytes);
        true
    }

    pub fn charged_bytes(&self) -> u64 {
        self.charged_bytes
    }

    pub fn suppressed_charges(&self) -> u64 {
        self.suppressed_charges
    }

    pub fn bytes_per_sec(&self) -> u64 {
        self.bytes_per_sec
    }

    pub fn burst_bytes(&self) -> u64 {
        self.burst_bytes
    }
}

/// Outcome of [`simulate_turbine_delivery`]: who received one
/// shred when the named tree positions' inbound edge (or the
/// node itself) is lost. A node that never receives cannot
/// forward, so an interior loss cascades to its whole subtree —
/// those peers must recover via FEC or repair. Pure arithmetic
/// over the layer model; says nothing about real reachability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurbineDeliveryReport {
    pub peer_count: usize,
    pub fanout: usize,
    /// Tree indices that received the shred, ascending.
    pub delivered: Vec<usize>,
    /// Tree indices that did not (dropped nodes and their
    /// subtrees), ascending: the repair/FEC-needed set.
    pub repair_needed: Vec<usize>,
    /// Parent->child edges actually attempted by delivered
    /// nodes (an edge to a dropped child was attempted and
    /// lost; edges below an undelivered node never happen).
    pub edges_attempted: usize,
    /// Edges that delivered: `delivered.len() - 1` when the
    /// root received, else 0 (leader->root not counted).
    pub edges_delivered: usize,
}

/// Simulate one shred's delivery over an ordered tree of
/// `peer_count` peers (leader excluded) at `fanout`, with the
/// tree indices in `dropped` losing their inbound copy.
/// Duplicate/out-of-range dropped indices are ignored (a
/// duplicated loss report is still one loss). Returns `None`
/// for `fanout == 0` or `peer_count > HARD_MAX_PEERS` (bounded
/// work, refused rather than truncated). An empty tree yields
/// an empty report.
pub fn simulate_turbine_delivery(
    peer_count: usize,
    fanout: usize,
    dropped: &[usize],
) -> Option<TurbineDeliveryReport> {
    if fanout == 0 || peer_count > HARD_MAX_PEERS {
        return None;
    }
    let dropped_set: BTreeSet<usize> = dropped
        .iter()
        .copied()
        .filter(|&index| index < peer_count)
        .collect();
    // Parent indices are always below child indices in the
    // layer layout, so one ascending pass resolves delivery.
    let mut received = vec![false; peer_count];
    let mut edges_attempted = 0usize;
    for index in 0..peer_count {
        received[index] = !dropped_set.contains(&index)
            && match turbine_parent(peer_count, fanout, index) {
                None => index == 0,
                Some(parent) => received[parent],
            };
        if received[index] {
            edges_attempted += turbine_children(peer_count, fanout, index).len();
        }
    }
    let delivered: Vec<usize> = (0..peer_count).filter(|&i| received[i]).collect();
    let repair_needed: Vec<usize> = (0..peer_count).filter(|&i| !received[i]).collect();
    let edges_delivered = delivered.len().saturating_sub(1);
    Some(TurbineDeliveryReport {
        peer_count,
        fanout,
        delivered,
        repair_needed,
        edges_attempted,
        edges_delivered,
    })
}

impl ShredIngest {
    /// [`ShredIngest::plan_fanout`] gated additionally by a byte
    /// budget: the plan's `children * clamped payload_len` must
    /// be affordable by `account`, charged only if the plan
    /// actually forwards.
    ///
    /// Order of checks is load-bearing:
    /// 1. invalid tree -> [`FanoutDecision::InvalidTree`],
    ///    nothing charged, no gate state consumed;
    /// 2. unaffordable bytes -> `Suppress(SuppressRateLimited)`
    ///    **before** the retransmit gate runs, so no dedup
    ///    entry or rate token is spent and the same shred may
    ///    forward once the budget refills (this precedence
    ///    means an unaffordable duplicate also reports
    ///    rate-limited; it still forwards nothing);
    /// 3. the gate decides as in `plan_fanout`; only a Forward
    ///    plan charges the account (a duplicate/conflict/source
    ///    suppression charges nothing, however often repeated).
    ///
    /// A leaf plan costs zero bytes and forwards even on an
    /// empty budget.
    pub fn plan_fanout_with_bandwidth(
        &mut self,
        shred: &IngestShred,
        outcome: &IngestOutcome,
        ordered_peers: &[[u8; 32]],
        self_pubkey: &[u8; 32],
        leader: &[u8; 32],
        now_ms: u64,
        account: &mut TurbineBandwidthAccount,
    ) -> FanoutDecision {
        let self_index = match validate_ordered_tree(ordered_peers, leader, Some(self_pubkey)) {
            Ok(Some(index)) => index,
            Ok(None) => return FanoutDecision::InvalidTree(FanoutTreeError::SelfNotInTree),
            Err(err) => return FanoutDecision::InvalidTree(err),
        };
        let fanout = self
            .config
            .retransmit_max_children
            .min(TURBINE_DATA_PLANE_FANOUT);
        let children = turbine_children(ordered_peers.len(), fanout as usize, self_index).len();
        let bytes = fanout_plan_bytes_for(children, shred.payload_len);
        if !account.can_afford(bytes, now_ms) {
            // Count the suppressed charge on the account
            // too, as `try_charge` does — the plan path bypassed
            // it, so account-level suppression accounting read 0
            // however many plans the budget turned away.
            sat(&mut account.suppressed_charges);
            sat(&mut self.metrics.retransmit_bandwidth_suppressed);
            sat(&mut self.metrics.retransmit_suppressed);
            return FanoutDecision::Suppress(RetransmitDecision::SuppressRateLimited);
        }
        let decision = self.plan_fanout(shred, outcome, ordered_peers, self_pubkey, leader, now_ms);
        if matches!(decision, FanoutDecision::Forward(_)) {
            // Same logical instant, nothing else charged the
            // account in between: this cannot newly fail.
            let charged = account.try_charge(bytes, now_ms);
            debug_assert!(charged);
        }
        decision
    }

    /// Shuffle `peers` for this shred
    /// ([`turbine_shuffle_for_shred`]) and plan this node's
    /// children in that tree. Shuffle/tree refusal is
    /// [`FanoutDecision::InvalidTree`] and consumes no
    /// retransmit state. Ordering provenance:
    /// [`TURBINE_SHUFFLE_LABEL`].
    pub fn plan_fanout_shuffled(
        &mut self,
        shred: &IngestShred,
        outcome: &IngestOutcome,
        peers: &[TurbinePeer],
        self_pubkey: &[u8; 32],
        leader: &[u8; 32],
        now_ms: u64,
    ) -> FanoutDecision {
        let ordered =
            match turbine_shuffle_for_shred(peers, leader, shred.slot, shred.index, shred.kind) {
                Ok(ordered) => ordered,
                Err(err) => return FanoutDecision::InvalidTree(err),
            };
        let ordered_pubkeys: Vec<[u8; 32]> = ordered.iter().map(|peer| peer.pubkey).collect();
        self.plan_fanout(
            shred,
            outcome,
            &ordered_pubkeys,
            self_pubkey,
            leader,
            now_ms,
        )
    }
}
