//! Block reconstruction from deshredded components + replay
//! accounting (standalone subset; no peer, no keys, no funds, no
//! mainnet, no network).
//!
//! In simple words: deshredding joins data shreds back into ledger
//! bytes, and entry decoding reads those bytes as Proof-of-History
//! entries (ticks and transaction entries). This module combines
//! the two outputs into one reconstructed block — slot, parent,
//! entries in order, the transaction wire list in block order,
//! tick accounting, and a completeness verdict — and then accounts
//! for a replay of that block with exact
//! covered / matched / diverged / uncovered counts. Example: a
//! block with 10 transactions where replay covered 3, matched 2,
//! diverged on 1, and could not cover 7 is reported as exactly
//! that. It is never reported as "the block matched".
//!
//! # Inputs, exactly
//!
//! - [`reconstruct_from_deshredded_runs`] takes
//!   `shc_core::canonical_net::DeshreddedRun` values, one per
//!   data-complete component. A run whose `component_ends` shows
//!   more than one component (or a component ending before the
//!   run's last shred) is rejected as unsplittable: that type
//!   concatenates ledger bytes without per-component byte offsets,
//!   so the component boundary inside the bytes is not known and
//!   is never guessed. Deshred per component instead.
//! - [`reconstruct_from_components`] takes
//!   `shc_core::entry_decode::ComponentInput` values directly, for
//!   callers who already hold per-component bytes.
//!
//! Structural completeness (shred gaps, data-complete and
//! last-in-slot flags, final-tick and tick-count rules) is decided
//! by `entry_decode::reconstruct_block`; this module cross-checks
//! its own entry/transaction extraction against that report and
//! fails closed on any disagreement instead of trusting either.
//!
//! # Proof discipline
//!
//! The claimed final entry hash is **not** a proven blockhash, and
//! a replay state root is **unknown unless proven**. A blockhash
//! is [`BlockHashStatus::Proven`] only when the block is
//! structurally complete, the PoH chain recomputes from a
//! caller-supplied parent blockhash, and a supplied expected
//! blockhash (if any) matches. Matching an expected blockhash
//! without those conditions is reported as a match of the
//! *claimed* hash, never as proof. Likewise a root is proven only
//! when every transaction was covered and compared, the block is
//! complete, and the caller asserts a proven pre-state; equality
//! under weaker conditions is `MatchedUnproven` with the exact
//! blockers named. All caller-supplied facts (parent blockhash,
//! expected blockhash/root, pre-state provenance, shred signature
//! and FEC validity upstream) are labelled as supplied, not
//! established here. See [`BLOCK_RECONSTRUCT_MUST_PROVE`].
//!
//! This file is standalone (not yet wired into `lib.rs`): it
//! depends only on `shc_core` and plain-data inputs, so the
//! integration test includes it by path and adapts the existing
//! bundle/replay reports into [`ReplayTxInput`] values. Wiring it
//! into `lib.rs` later needs no code change here.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use shc_core::canonical_net::DeshreddedRun;
use shc_core::entry_decode::{
    BlockCompleteness, BlockExpectations, BlockIssue, ComponentInput, ComponentReport, EntryBatch,
    EntryDecodeError, EntryDecodeLimits, EntryKind, EntryTxVersion, PohIssue, decode_entry_batch,
    reconstruct_block, verify_poh_chain,
};
use shc_core::hash::sha256;

/// Label for every result from this module.
pub const BLOCK_RECONSTRUCT_LABEL: &str = "block reconstruction + replay accounting subset only: \
    deshredded components decoded as legacy/v0 entry batches, completeness and PoH recomputed \
    from caller-supplied parent facts, root unknown unless proven, not proven against a running \
    reference client or real shred bytes, no peer contacted";

/// Exact remaining blockers. Nothing here is canonical compatibility.
pub const BLOCK_RECONSTRUCT_MUST_PROVE: &[&str] = &[
    "serializer byte-identity: inherited from entry_decode — the u64le counts + shortvec \
     wire-transaction entry grammar is pinned from Agave crate source text, not from \
     reference-generated deshredded batches; v1 transactions inside entries are rejected, \
     never decoded by guesswork",
    "component byte offsets: a DeshreddedRun holding several components cannot be split into \
     entry batches (component_ends are shred indices over concatenated bytes), so such runs \
     are rejected here; callers must deshred per component or extend that type",
    "shred provenance: leader signature, FEC/root validity, leader schedule, and shred \
     version correctness are upstream caller-supplied facts; reconstruction proves internal \
     consistency of the supplied components, not that a real leader produced them",
    "parent facts: parent slot derives from the shred parent_offset and the parent blockhash \
     is caller-supplied; neither is checked against a parent block, so a proven blockhash is \
     proven relative to those supplied inputs only",
    "slot parameters: ticks-per-slot and hashes-per-tick expectations are caller-supplied; \
     unset expectations are not checked and never assumed canonical",
    "replay pre-state: a proven root requires the caller to assert a proven pre-block state; \
     this module cannot establish pre-state provenance, account loading, or execution \
     semantics, and uncovered transactions' state effects are absent from any replay",
    "differential proof: accept/reject and reconstruction agreement on reference block shreds \
     and entry batches (and mutated variants) from a pinned Agave/Firedancer binary",
    "post-state provenance: compare_post_state snapshots, fees, root, closure denominator, and \
     the state_complete assertion are caller-supplied; it proves exact agreement/disagreement \
     of the supplied evidence under that assertion, not that the snapshots came from a real \
     post-block state, and executable/rent-epoch/nonce/version fields are not compared",
];

/// Default cap on components in one reconstruction (one slot holds
/// at most 32,768 data shreds, so components cannot exceed that).
pub const DEFAULT_MAX_COMPONENTS: usize = 32_768;
/// Default cap on total ledger bytes across components (above the
/// maximum one slot can carry; see entry_decode batch ceiling).
pub const DEFAULT_MAX_TOTAL_LEDGER_BYTES: usize = 32 * 1024 * 1024;
/// Default cap on total entries across components.
pub const DEFAULT_MAX_ENTRIES: usize = 1_000_000;
/// Default cap on total transactions extracted into the wire list.
pub const DEFAULT_MAX_TRANSACTIONS: usize = 1_000_000;
/// Cap on stored replay mismatch messages. The exact total is
/// always counted; only the stored strings are capped.
pub const MAX_STORED_MISMATCH_MESSAGES: usize = 1_000;
/// Cap on stored mismatching indices in a wire-list comparison.
/// The exact mismatch count is always reported.
pub const MAX_STORED_MISMATCH_INDICES: usize = 100;

/// Bounds for reconstruction, checked before allocating copies of
/// transaction wire bytes. Per-component grammar bounds live in
/// [`EntryDecodeLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconstructLimits {
    pub max_components: usize,
    pub max_total_ledger_bytes: usize,
    pub max_entries: usize,
    pub max_transactions: usize,
    /// Total PoH hashes recomputed across all components, so a
    /// hostile `num_hashes` cannot turn verification into
    /// unbounded work.
    pub max_poh_hashes: u64,
}

impl Default for ReconstructLimits {
    fn default() -> Self {
        Self {
            max_components: DEFAULT_MAX_COMPONENTS,
            max_total_ledger_bytes: DEFAULT_MAX_TOTAL_LEDGER_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_transactions: DEFAULT_MAX_TRANSACTIONS,
            max_poh_hashes: shc_core::entry_decode::DEFAULT_MAX_POH_HASHES,
        }
    }
}

/// Caller-supplied reconstruction inputs beyond the components
/// themselves. `None` means "not supplied / not checked", never
/// "assumed canonical".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconstructOptions {
    pub decode_limits: EntryDecodeLimits,
    pub limits: ReconstructLimits,
    pub expectations: BlockExpectations,
    /// Parent blockhash (PoH start hash), if the caller has one.
    /// Without it the PoH interior is not recomputed and the
    /// blockhash stays unknown.
    pub parent_blockhash: Option<[u8; 32]>,
    /// Expected final blockhash from an external source, if any.
    /// Compared against the claimed final entry hash; a match
    /// alone is not proof (see module docs).
    pub expected_blockhash: Option<[u8; 32]>,
}

/// Errors from reconstruction / replay accounting. Every variant
/// is a fail-closed rejection; no partial block is returned.
/// Mutated inputs must produce one of these, never panic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconstructError {
    /// No deshredded runs supplied.
    EmptyRuns,
    /// Entry decoding / structural reconstruction rejected the
    /// components (undecodable bytes, overlap, slot disagreement).
    EntryDecode(EntryDecodeError),
    /// A run's shred range is inverted or its component ends are
    /// outside the run / not strictly ascending.
    InvalidRun {
        run_index: usize,
        reason: &'static str,
    },
    /// A run contains bytes from more than one component (or a
    /// complete component plus a partial one) and cannot be split
    /// without per-component byte offsets. Never guessed.
    UnsplittableRun {
        run_index: usize,
        component_ends: Vec<u32>,
        last_index: u32,
    },
    /// Runs disagree on a field that must be uniform per block.
    RunDisagreement {
        run_index: usize,
        field: &'static str,
    },
    /// A configured bound was exceeded, checked before allocating
    /// proportionally to the offending count.
    BoundsExceeded {
        what: &'static str,
        got: usize,
        limit: usize,
    },
    /// Replay inputs do not number exactly the block's
    /// transactions. Extra or missing inputs are never silently
    /// truncated or padded.
    ReplayInputLengthMismatch { expected: usize, got: usize },
    /// This module's extraction disagreed with the entry_decode
    /// structural report. Defensive: indicates a bug, reported
    /// instead of returning an inconsistent block.
    InternalCountMismatch { what: &'static str },
}

impl fmt::Display for ReconstructError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ReconstructError {}

impl From<EntryDecodeError> for ReconstructError {
    fn from(source: EntryDecodeError) -> Self {
        ReconstructError::EntryDecode(source)
    }
}

/// Why the parent slot is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentUnknownReason {
    /// Caller supplied components without a parent offset.
    NoParentOffsetSupplied,
    /// Parent offset was zero on a non-genesis slot: a block's
    /// parent is a strictly earlier slot, so this is inconsistent
    /// input, not "parent is itself".
    ZeroParentOffset,
    /// Parent offset exceeds the slot, so no such parent exists.
    ParentOffsetExceedsSlot { slot: u64, parent_offset: u16 },
    /// Slot zero has no parent.
    GenesisNoParent,
}

/// Parent slot of the reconstructed block, derived from the shred
/// `parent_offset` (`parent = slot - parent_offset`) when that
/// derivation is consistent, and explicitly unknown otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentSlot {
    Known(u64),
    Unknown(ParentUnknownReason),
}

impl ParentSlot {
    pub fn known(self) -> Option<u64> {
        match self {
            ParentSlot::Known(slot) => Some(slot),
            ParentSlot::Unknown(_) => None,
        }
    }
}

fn derive_parent(slot: u64, parent_offset: Option<u16>) -> ParentSlot {
    match parent_offset {
        None => ParentSlot::Unknown(ParentUnknownReason::NoParentOffsetSupplied),
        Some(0) if slot == 0 => ParentSlot::Unknown(ParentUnknownReason::GenesisNoParent),
        Some(0) => ParentSlot::Unknown(ParentUnknownReason::ZeroParentOffset),
        Some(offset) if u64::from(offset) > slot => {
            ParentSlot::Unknown(ParentUnknownReason::ParentOffsetExceedsSlot {
                slot,
                parent_offset: offset,
            })
        }
        Some(offset) => ParentSlot::Known(slot - u64::from(offset)),
    }
}

/// One transaction in the reconstructed wire list, in block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconstructedTx {
    /// Global index in block order.
    pub index: usize,
    /// Global index of the entry carrying this transaction.
    pub entry_index: usize,
    pub component_index: usize,
    pub version: EntryTxVersion,
    pub signatures: Vec<[u8; 64]>,
    /// Exact wire bytes as located inside the component's entry
    /// batch. Structure only: signatures are not verified here.
    pub wire_bytes: Vec<u8>,
}

/// One entry in the reconstructed block, in block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconstructedEntry {
    /// Global index in block order.
    pub index: usize,
    pub component_index: usize,
    pub index_in_component: usize,
    pub num_hashes: u64,
    pub hash: [u8; 32],
    pub kind: EntryKind,
    /// Global index of this entry's first transaction, if any.
    pub first_tx_index: Option<usize>,
    pub tx_count: usize,
}

impl ReconstructedEntry {
    pub fn is_tick(&self) -> bool {
        self.kind == EntryKind::Tick
    }
}

/// PoH chain status for the reconstructed entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PohStatus {
    /// No parent blockhash supplied: the chain interior was not
    /// recomputed. Boundary equality with an expected blockhash,
    /// if any, is reported separately and is not verification.
    NotCheckedNoParentHash,
    /// Shred gaps mean entries are missing, so recomputing the
    /// present entries would manufacture a mismatch that proves
    /// nothing. Not checked, with the gaps named in the block.
    NotCheckedIncomplete { gap_count: usize },
    /// No entries present to verify.
    NoEntries,
    /// Every present entry's hash recomputed from the supplied
    /// parent blockhash and matched. `issues` carries non-fatal
    /// producer-shape observations (zero-hash entries), with
    /// global entry indices.
    Verified {
        entries_verified: u64,
        hashes_computed: u64,
        final_hash: [u8; 32],
        issues: Vec<PohIssue>,
    },
    /// First entry whose recomputed hash disagrees, global index.
    /// This is divergence from the supplied parent hash, reported
    /// as data; the block itself is still returned for accounting.
    Mismatch {
        entry_index: usize,
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// Verification would exceed the hash budget; nothing was
    /// concluded about the chain.
    BudgetExceeded { needed: u64, limit: u64 },
}

impl PohStatus {
    pub fn is_verified(&self) -> bool {
        matches!(self, PohStatus::Verified { .. })
    }
}

/// Why a claimed final entry hash is not a proven blockhash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockHashBlocker {
    /// Structural completeness is `Incomplete`.
    IncompleteBlock,
    /// PoH chain was not verified (see [`PohStatus`]).
    PohNotVerified,
    /// No entries, so there is no final entry hash at all.
    NoEntries,
    /// A supplied expected blockhash disagrees with the claimed
    /// final entry hash.
    ExpectedBlockhashMismatch,
}

/// Blockhash status: proven only under the conditions in the
/// module docs, otherwise unknown with the claimed hash and the
/// exact blockers carried along.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockHashStatus {
    Proven {
        hash: [u8; 32],
    },
    Unknown {
        claimed_final_entry_hash: Option<[u8; 32]>,
        blockers: Vec<BlockHashBlocker>,
    },
}

impl BlockHashStatus {
    pub fn proven_hash(&self) -> Option<[u8; 32]> {
        match self {
            BlockHashStatus::Proven { hash } => Some(*hash),
            BlockHashStatus::Unknown { .. } => None,
        }
    }
}

/// Overall reconstruction verdict. There is deliberately no
/// "canonical block" variant: the strongest claim is complete and
/// proven relative to the supplied inputs, under the must-prove
/// list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconstructionVerdict {
    /// Structurally complete and blockhash proven from the
    /// supplied parent blockhash.
    CompleteAndProven,
    /// Structurally complete, but the blockhash is not proven
    /// (no parent hash, PoH mismatch/budget, or expected-hash
    /// disagreement). See `poh` / `blockhash` for which.
    CompleteButUnproven,
    /// Structural issues exist (gaps, missing flags, tick rules);
    /// entries/transactions present are still accounted exactly.
    Incomplete,
}

impl ReconstructionVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            ReconstructionVerdict::CompleteAndProven => "complete-and-proven",
            ReconstructionVerdict::CompleteButUnproven => "complete-but-unproven",
            ReconstructionVerdict::Incomplete => "incomplete",
        }
    }
}

/// One reconstructed block: slot, parent, ordered entries, the
/// transaction wire list, tick accounting, and completeness /
/// proof verdicts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconstructedBlock {
    pub slot: u64,
    /// Raw shred parent offset, when supplied.
    pub parent_offset: Option<u16>,
    pub parent: ParentSlot,
    /// Shred version, when supplied via deshredded runs.
    pub shred_version: Option<u16>,
    pub entries: Vec<ReconstructedEntry>,
    pub transactions: Vec<ReconstructedTx>,
    /// Global indices of tick entries, in order.
    pub tick_entry_indices: Vec<usize>,
    pub tick_count: u64,
    pub transaction_entry_count: u64,
    pub total_num_hashes: u128,
    pub components: Vec<ComponentReport>,
    /// Missing shred ranges, inclusive, in order.
    pub gaps: Vec<(u32, u32)>,
    pub issues: Vec<BlockIssue>,
    pub completeness: BlockCompleteness,
    pub poh: PohStatus,
    pub blockhash: BlockHashStatus,
    /// Whether a supplied expected blockhash equals the claimed
    /// final entry hash. `None` when no expectation was supplied
    /// or no entry exists. A `Some(true)` here is **not** proof.
    pub expected_blockhash_matches_claimed: Option<bool>,
    pub verdict: ReconstructionVerdict,
    pub label: &'static str,
}

impl ReconstructedBlock {
    pub fn is_complete(&self) -> bool {
        self.completeness == BlockCompleteness::Complete
    }

    /// Transaction wire bytes in block order: the list a replay
    /// or bundle comparison consumes.
    pub fn tx_wire_list(&self) -> Vec<&[u8]> {
        self.transactions
            .iter()
            .map(|tx| tx.wire_bytes.as_slice())
            .collect()
    }
}

fn check_bound(what: &'static str, got: usize, limit: usize) -> Result<(), ReconstructError> {
    if got > limit {
        return Err(ReconstructError::BoundsExceeded { what, got, limit });
    }
    Ok(())
}

/// Reconstructs a block from per-component deshredded runs. Runs
/// must agree on slot, shred version, and parent offset, and each
/// run must hold exactly one component (see module docs).
pub fn reconstruct_from_deshredded_runs(
    runs: &[DeshreddedRun],
    options: &ReconstructOptions,
) -> Result<ReconstructedBlock, ReconstructError> {
    if runs.is_empty() {
        return Err(ReconstructError::EmptyRuns);
    }
    check_bound("components", runs.len(), options.limits.max_components)?;
    let first = &runs[0];
    let mut components: Vec<ComponentInput<'_>> = Vec::with_capacity(runs.len());
    for (run_index, run) in runs.iter().enumerate() {
        if run.slot != first.slot {
            return Err(ReconstructError::RunDisagreement {
                run_index,
                field: "slot",
            });
        }
        if run.shred_version != first.shred_version {
            return Err(ReconstructError::RunDisagreement {
                run_index,
                field: "shred_version",
            });
        }
        if run.parent_offset != first.parent_offset {
            return Err(ReconstructError::RunDisagreement {
                run_index,
                field: "parent_offset",
            });
        }
        if run.last_index < run.first_index {
            return Err(ReconstructError::InvalidRun {
                run_index,
                reason: "last shred index below first shred index",
            });
        }
        let mut previous_end: Option<u32> = None;
        for &end in &run.component_ends {
            if end < run.first_index || end > run.last_index {
                return Err(ReconstructError::InvalidRun {
                    run_index,
                    reason: "component end outside run shred range",
                });
            }
            if previous_end.is_some_and(|prev| end <= prev) {
                return Err(ReconstructError::InvalidRun {
                    run_index,
                    reason: "component ends not strictly ascending",
                });
            }
            previous_end = Some(end);
        }
        // Exactly one component, ending at the run's last shred,
        // or no complete component at all (one partial component
        // spanning the run). Anything else concatenates component
        // bytes with no known boundary.
        let data_complete_end = match run.component_ends.as_slice() {
            [] => false,
            [end] if *end == run.last_index => true,
            _ => {
                return Err(ReconstructError::UnsplittableRun {
                    run_index,
                    component_ends: run.component_ends.clone(),
                    last_index: run.last_index,
                });
            }
        };
        components.push(ComponentInput {
            slot: run.slot,
            first_shred_index: run.first_index,
            last_shred_index: run.last_index,
            data_complete_end,
            last_in_slot: run.last_in_slot,
            bytes: &run.bytes,
        });
    }
    build_block(
        first.slot,
        Some(first.parent_offset),
        Some(first.shred_version),
        &components,
        options,
    )
}

/// Reconstructs a block from per-component inputs directly.
/// `parent_offset` / `shred_version` are `None` when the caller
/// does not hold them; the parent slot is then explicitly
/// unknown rather than guessed.
pub fn reconstruct_from_components(
    slot: u64,
    parent_offset: Option<u16>,
    shred_version: Option<u16>,
    components: &[ComponentInput<'_>],
    options: &ReconstructOptions,
) -> Result<ReconstructedBlock, ReconstructError> {
    build_block(slot, parent_offset, shred_version, components, options)
}

fn build_block(
    slot: u64,
    parent_offset: Option<u16>,
    shred_version: Option<u16>,
    components: &[ComponentInput<'_>],
    options: &ReconstructOptions,
) -> Result<ReconstructedBlock, ReconstructError> {
    check_bound(
        "components",
        components.len(),
        options.limits.max_components,
    )?;
    let mut total_bytes: usize = 0;
    for component in components {
        total_bytes = total_bytes.saturating_add(component.bytes.len());
    }
    check_bound(
        "total ledger bytes",
        total_bytes,
        options.limits.max_total_ledger_bytes,
    )?;
    for (component_index, component) in components.iter().enumerate() {
        if component.slot != slot {
            return Err(EntryDecodeError::SlotMismatch {
                component_index,
                expected: slot,
                got: component.slot,
            }
            .into());
        }
    }

    // Structural verdict from entry_decode (hard errors propagate:
    // undecodable bytes, ordering/overlap, slot disagreement).
    let report = reconstruct_block(components, &options.decode_limits, &options.expectations)?;

    // Extract entries and the transaction wire list, bounded, and
    // cross-check every count against the structural report.
    let mut entries: Vec<ReconstructedEntry> = Vec::new();
    let mut transactions: Vec<ReconstructedTx> = Vec::new();
    let mut tick_entry_indices: Vec<usize> = Vec::new();
    let mut batches: Vec<EntryBatch> = Vec::with_capacity(components.len());
    for (component_index, component) in components.iter().enumerate() {
        // Mirror entry_decode: empty/padding-only component bytes
        // are an accounting issue (already in the report), not a
        // decode failure of the whole block.
        let batch = if component.bytes.is_empty() {
            EntryBatch {
                entries: Vec::new(),
                byte_len: 0,
                tick_count: 0,
                transaction_entry_count: 0,
                transaction_count: 0,
                total_num_hashes: 0,
            }
        } else {
            decode_entry_batch(component.bytes, &options.decode_limits).map_err(|source| {
                EntryDecodeError::ComponentDecode {
                    component_index,
                    source: Box::new(source),
                }
            })?
        };
        check_bound(
            "entries",
            entries.len().saturating_add(batch.entries.len()),
            options.limits.max_entries,
        )?;
        check_bound(
            "transactions",
            transactions
                .len()
                .saturating_add(batch.transaction_count as usize),
            options.limits.max_transactions,
        )?;
        for entry in &batch.entries {
            let global_index = entries.len();
            let first_tx_index = if entry.transactions.is_empty() {
                None
            } else {
                Some(transactions.len())
            };
            for tx in &entry.transactions {
                let wire = component.bytes.get(tx.range.clone()).ok_or(
                    ReconstructError::InternalCountMismatch {
                        what: "transaction range outside component bytes",
                    },
                )?;
                transactions.push(ReconstructedTx {
                    index: transactions.len(),
                    entry_index: global_index,
                    component_index,
                    version: tx.version,
                    signatures: tx.signatures.clone(),
                    wire_bytes: wire.to_vec(),
                });
            }
            if entry.is_tick() {
                tick_entry_indices.push(global_index);
            }
            entries.push(ReconstructedEntry {
                index: global_index,
                component_index,
                index_in_component: entry.index,
                num_hashes: entry.num_hashes,
                hash: entry.hash,
                kind: entry.kind,
                first_tx_index,
                tx_count: entry.transactions.len(),
            });
        }
        batches.push(batch);
    }
    if entries.len() as u64 != report.entry_count {
        return Err(ReconstructError::InternalCountMismatch {
            what: "entry count disagrees with structural report",
        });
    }
    if transactions.len() as u64 != report.transaction_count {
        return Err(ReconstructError::InternalCountMismatch {
            what: "transaction count disagrees with structural report",
        });
    }
    if tick_entry_indices.len() as u64 != report.tick_count {
        return Err(ReconstructError::InternalCountMismatch {
            what: "tick count disagrees with structural report",
        });
    }

    // PoH verification, per component chained, global indices.
    let poh = verify_poh(&batches, &report.gaps, entries.len(), options);
    let claimed_final = entries.last().map(|entry| entry.hash);
    let expected_matches = match (claimed_final, options.expected_blockhash) {
        (Some(claimed), Some(expected)) => Some(claimed == expected),
        _ => None,
    };
    let mut blockers: Vec<BlockHashBlocker> = Vec::new();
    if claimed_final.is_none() {
        blockers.push(BlockHashBlocker::NoEntries);
    }
    if report.completeness != BlockCompleteness::Complete {
        blockers.push(BlockHashBlocker::IncompleteBlock);
    }
    if !poh.is_verified() {
        blockers.push(BlockHashBlocker::PohNotVerified);
    }
    if expected_matches == Some(false) {
        blockers.push(BlockHashBlocker::ExpectedBlockhashMismatch);
    }
    let blockhash = match (claimed_final, blockers.is_empty()) {
        (Some(hash), true) => BlockHashStatus::Proven { hash },
        _ => BlockHashStatus::Unknown {
            claimed_final_entry_hash: claimed_final,
            blockers,
        },
    };
    let verdict = if report.completeness != BlockCompleteness::Complete {
        ReconstructionVerdict::Incomplete
    } else if blockhash.proven_hash().is_some() {
        ReconstructionVerdict::CompleteAndProven
    } else {
        ReconstructionVerdict::CompleteButUnproven
    };

    Ok(ReconstructedBlock {
        slot,
        parent_offset,
        parent: derive_parent(slot, parent_offset),
        shred_version,
        entries,
        transactions,
        tick_entry_indices,
        tick_count: report.tick_count,
        transaction_entry_count: report.transaction_entry_count,
        total_num_hashes: report.total_num_hashes,
        components: report.components,
        gaps: report.gaps,
        issues: report.issues,
        completeness: report.completeness,
        poh,
        blockhash,
        expected_blockhash_matches_claimed: expected_matches,
        verdict,
        label: BLOCK_RECONSTRUCT_LABEL,
    })
}

fn verify_poh(
    batches: &[EntryBatch],
    gaps: &[(u32, u32)],
    entry_count: usize,
    options: &ReconstructOptions,
) -> PohStatus {
    if entry_count == 0 {
        return PohStatus::NoEntries;
    }
    let Some(parent_hash) = options.parent_blockhash else {
        return PohStatus::NotCheckedNoParentHash;
    };
    if !gaps.is_empty() {
        return PohStatus::NotCheckedIncomplete {
            gap_count: gaps.len(),
        };
    }
    let mut current = parent_hash;
    let mut hashes_computed: u64 = 0;
    let mut entries_verified: u64 = 0;
    let mut issues: Vec<PohIssue> = Vec::new();
    let mut global_offset: usize = 0;
    for batch in batches {
        let remaining = options
            .limits
            .max_poh_hashes
            .saturating_sub(hashes_computed);
        match verify_poh_chain(&batch.entries, &current, &sha256, remaining) {
            Ok(chain) => {
                hashes_computed = hashes_computed.saturating_add(chain.hashes_computed);
                entries_verified = entries_verified.saturating_add(chain.entries_verified);
                for issue in chain.issues {
                    issues.push(match issue {
                        PohIssue::ZeroHashTick { entry_index } => PohIssue::ZeroHashTick {
                            entry_index: global_offset.saturating_add(entry_index),
                        },
                        PohIssue::ZeroHashTransactionEntry { entry_index } => {
                            PohIssue::ZeroHashTransactionEntry {
                                entry_index: global_offset.saturating_add(entry_index),
                            }
                        }
                    });
                }
                current = chain.final_hash;
            }
            Err(EntryDecodeError::PohMismatch {
                entry_index,
                expected,
                actual,
            }) => {
                return PohStatus::Mismatch {
                    entry_index: global_offset.saturating_add(entry_index),
                    expected,
                    actual,
                };
            }
            Err(EntryDecodeError::HashBudgetExceeded { needed, limit }) => {
                // `needed`/`limit` are relative to this component's
                // remaining budget; restate them against the total.
                return PohStatus::BudgetExceeded {
                    needed: hashes_computed.saturating_add(needed),
                    limit: hashes_computed.saturating_add(limit),
                };
            }
            Err(_) => {
                // verify_poh_chain only fails on mismatch/budget;
                // anything else is treated as not verified rather
                // than panicking or claiming success.
                return PohStatus::BudgetExceeded {
                    needed: hashes_computed,
                    limit: options.limits.max_poh_hashes,
                };
            }
        }
        global_offset = global_offset.saturating_add(batch.entries.len());
    }
    PohStatus::Verified {
        entries_verified,
        hashes_computed,
        final_hash: current,
        issues,
    }
}

// Transaction wire-list equivalence

/// Exact comparison of two transaction wire lists, in order.
/// `equal` is true only when counts match and every position is
/// byte-identical; mismatches, missing, and extra transactions
/// are counted separately and exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxListEquivalence {
    pub equal: bool,
    pub actual_count: usize,
    pub expected_count: usize,
    /// Positions present in both lists whose bytes differ.
    pub mismatched_count: usize,
    pub first_mismatch_index: Option<usize>,
    /// First [`MAX_STORED_MISMATCH_INDICES`] mismatching positions.
    pub mismatched_indices: Vec<usize>,
    /// Expected transactions with no actual counterpart.
    pub missing_count: usize,
    /// Actual transactions beyond the expected list.
    pub extra_count: usize,
}

/// Compares a reconstructed block's wire list against an expected
/// list (for example a cached bundle's transactions, in order).
pub fn compare_block_tx_wire_list<E: AsRef<[u8]>>(
    block: &ReconstructedBlock,
    expected: &[E],
) -> TxListEquivalence {
    let actual: Vec<&[u8]> = block.tx_wire_list();
    compare_tx_wire_lists(&actual, expected)
}

/// Compares two wire lists position by position. Order matters:
/// the same transactions in a different order are mismatches, not
/// equality.
pub fn compare_tx_wire_lists<A: AsRef<[u8]>, E: AsRef<[u8]>>(
    actual: &[A],
    expected: &[E],
) -> TxListEquivalence {
    let overlap = actual.len().min(expected.len());
    let mut mismatched_count: usize = 0;
    let mut first_mismatch_index: Option<usize> = None;
    let mut mismatched_indices: Vec<usize> = Vec::new();
    for index in 0..overlap {
        if actual[index].as_ref() != expected[index].as_ref() {
            mismatched_count += 1;
            if first_mismatch_index.is_none() {
                first_mismatch_index = Some(index);
            }
            if mismatched_indices.len() < MAX_STORED_MISMATCH_INDICES {
                mismatched_indices.push(index);
            }
        }
    }
    let missing_count = expected.len().saturating_sub(actual.len());
    let extra_count = actual.len().saturating_sub(expected.len());
    TxListEquivalence {
        equal: mismatched_count == 0 && missing_count == 0 && extra_count == 0,
        actual_count: actual.len(),
        expected_count: expected.len(),
        mismatched_count,
        first_mismatch_index,
        mismatched_indices,
        missing_count,
        extra_count,
    }
}

// Replay accounting

/// One transaction's replay outcome, as plain data. Adapters map
/// the existing bundle/replay reports into these values; keeping
/// this interface plain is what lets the module stay standalone
/// until it is wired into `lib.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayTxInput {
    /// Covered and every compared field matched.
    CoveredMatched,
    /// Covered and at least one compared field differed; one
    /// message per differing field.
    CoveredDiverged { details: Vec<String> },
    /// Covered but not compared (for example no recorded
    /// expectation). Not compared is a reported outcome, never a
    /// pass.
    CoveredNotCompared { reason: String },
    /// Outside the covered subset: not executed, whatever was
    /// recorded. Reasons name the gap per transaction.
    Uncovered { reasons: Vec<String> },
}

impl ReplayTxInput {
    pub fn is_covered(&self) -> bool {
        !matches!(self, ReplayTxInput::Uncovered { .. })
    }
}

/// Root inputs for replay accounting. `pre_state_proven` is a
/// caller assertion about pre-block state provenance; this module
/// records it, it cannot establish it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RootInput {
    pub expected_root: Option<[u8; 32]>,
    pub actual_root: Option<[u8; 32]>,
    pub pre_state_proven: bool,
}

/// Block context a root proof depends on. Derived from a
/// [`ReconstructedBlock`] by [`account_replay`]; supplied
/// directly by [`account_replay_standalone`] callers replaying a
/// bundle without reconstruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayContext {
    pub block_complete: bool,
    pub poh_proven: bool,
}

/// Why a root is not proven. Every applicable blocker is listed,
/// so "unknown" always says exactly what is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootBlocker {
    IncompleteBlock,
    PohUnproven,
    UncoveredTransactions { count: usize },
    DivergedTransactions { count: usize },
    NotComparedTransactions { count: usize },
    MissingExpectedRoot,
    MissingActualRoot,
    PreStateUnproven,
    RootMismatch,
}

/// State-root accounting: unknown unless proven (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootAccounting {
    /// Expected and actual roots are equal and every proof
    /// condition held: complete block, PoH proven, all
    /// transactions covered and matched, caller-asserted proven
    /// pre-state.
    MatchedProven { root: [u8; 32] },
    /// Roots are equal but proof conditions did not all hold.
    /// Equality is reported; it is not proof.
    MatchedUnproven {
        root: [u8; 32],
        blockers: Vec<RootBlocker>,
    },
    /// Roots differ and conditions held under which the
    /// difference is attributable to replay divergence (complete
    /// block, no uncovered/not-compared transactions, proven
    /// pre-state). Diverged transactions corroborate; they do not
    /// block this verdict.
    DivergedProven {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// Root cannot be concluded: missing, or differing under
    /// conditions where a difference is expected (uncovered
    /// effects absent, incomplete block, unproven pre-state).
    Unknown { blockers: Vec<RootBlocker> },
}

impl RootAccounting {
    pub fn is_proven(&self) -> bool {
        matches!(
            self,
            RootAccounting::MatchedProven { .. } | RootAccounting::DivergedProven { .. }
        )
    }
}

/// Overall replay-accounting verdict. Deliberately has no "block
/// matched" variant: the strongest claim is that the compared
/// covered subset matched, with `fully_compared` saying whether
/// that subset was the whole block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayAccountingVerdict {
    Diverged,
    ComparedSubsetMatched { fully_compared: bool },
    NothingCompared,
}

impl ReplayAccountingVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayAccountingVerdict::Diverged => "diverged",
            ReplayAccountingVerdict::ComparedSubsetMatched { .. } => "compared-subset-matched",
            ReplayAccountingVerdict::NothingCompared => "nothing-compared",
        }
    }
}

/// One transaction's accounting entry, in block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayAccountingEntry {
    pub index: usize,
    pub input: ReplayTxInput,
}

/// Exact replay accounting over one block.
///
/// Counting invariants, always:
/// `covered + uncovered == total`,
/// `matched + diverged + covered_not_compared == covered`,
/// `compared == matched + diverged`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayAccounting {
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    pub compared: usize,
    pub matched: usize,
    pub diverged: usize,
    pub covered_not_compared: usize,
    pub entries: Vec<ReplayAccountingEntry>,
    /// Stored divergence messages, capped at
    /// [`MAX_STORED_MISMATCH_MESSAGES`]; totals below are exact.
    pub mismatch_messages: Vec<String>,
    pub mismatch_message_total: usize,
    pub mismatch_messages_truncated: usize,
    pub root: RootAccounting,
    pub verdict: ReplayAccountingVerdict,
    pub label: &'static str,
}

impl ReplayAccounting {
    /// Covered but not matched, on the covered denominator:
    /// diverged plus covered-not-compared. Never folded into
    /// matched; `matched + covered_not_matched == covered`.
    pub fn covered_not_matched(&self) -> usize {
        self.diverged + self.covered_not_compared
    }

    /// Exact partition over the same sample: every transaction is
    /// covered or uncovered, and every covered transaction is
    /// matched, diverged, or covered-not-compared.
    pub fn partition_is_exact(&self) -> bool {
        self.covered + self.uncovered == self.total
            && self.matched + self.diverged + self.covered_not_compared == self.covered
            && self.matched + self.covered_not_matched() == self.covered
            && self.compared == self.matched + self.diverged
            && self.matched <= self.covered
            && self.covered <= self.total
            && self.entries.len() == self.total
    }
}

/// Accounts for a replay of a reconstructed block. `inputs` must
/// number exactly the block's transactions, in block order.
pub fn account_replay(
    block: &ReconstructedBlock,
    inputs: Vec<ReplayTxInput>,
    root: RootInput,
) -> Result<ReplayAccounting, ReconstructError> {
    let context = ReplayContext {
        block_complete: block.is_complete(),
        poh_proven: block.poh.is_verified() && block.blockhash.proven_hash().is_some(),
    };
    account_replay_standalone(block.transactions.len(), context, inputs, root)
}

/// Accounts for a replay without a reconstructed block (for
/// example directly over a cached bundle's transaction count and
/// an existing replay report's per-transaction verdicts).
/// `inputs` must number exactly `total_transactions`.
pub fn account_replay_standalone(
    total_transactions: usize,
    context: ReplayContext,
    inputs: Vec<ReplayTxInput>,
    root: RootInput,
) -> Result<ReplayAccounting, ReconstructError> {
    if inputs.len() != total_transactions {
        return Err(ReconstructError::ReplayInputLengthMismatch {
            expected: total_transactions,
            got: inputs.len(),
        });
    }
    let mut covered = 0usize;
    let mut uncovered = 0usize;
    let mut matched = 0usize;
    let mut diverged = 0usize;
    let mut covered_not_compared = 0usize;
    let mut mismatch_messages: Vec<String> = Vec::new();
    let mut mismatch_message_total = 0usize;
    let mut entries: Vec<ReplayAccountingEntry> = Vec::with_capacity(inputs.len());
    for (index, input) in inputs.into_iter().enumerate() {
        match &input {
            ReplayTxInput::CoveredMatched => {
                covered += 1;
                matched += 1;
            }
            ReplayTxInput::CoveredDiverged { details } => {
                covered += 1;
                diverged += 1;
                mismatch_message_total = mismatch_message_total.saturating_add(details.len());
                for detail in details {
                    if mismatch_messages.len() < MAX_STORED_MISMATCH_MESSAGES {
                        mismatch_messages.push(detail.clone());
                    }
                }
            }
            ReplayTxInput::CoveredNotCompared { .. } => {
                covered += 1;
                covered_not_compared += 1;
            }
            ReplayTxInput::Uncovered { .. } => {
                uncovered += 1;
            }
        }
        entries.push(ReplayAccountingEntry { index, input });
    }
    let compared = matched + diverged;
    let mismatch_messages_truncated = mismatch_message_total - mismatch_messages.len();

    let root_accounting = account_root(context, uncovered, diverged, covered_not_compared, root);
    let verdict =
        if diverged > 0 || matches!(root_accounting, RootAccounting::DivergedProven { .. }) {
            ReplayAccountingVerdict::Diverged
        } else if compared == 0 {
            ReplayAccountingVerdict::NothingCompared
        } else {
            ReplayAccountingVerdict::ComparedSubsetMatched {
                fully_compared: uncovered == 0 && covered_not_compared == 0,
            }
        };

    Ok(ReplayAccounting {
        total: total_transactions,
        covered,
        uncovered,
        compared,
        matched,
        diverged,
        covered_not_compared,
        entries,
        mismatch_messages,
        mismatch_message_total,
        mismatch_messages_truncated,
        root: root_accounting,
        verdict,
        label: BLOCK_RECONSTRUCT_LABEL,
    })
}

fn account_root(
    context: ReplayContext,
    uncovered: usize,
    diverged: usize,
    covered_not_compared: usize,
    root: RootInput,
) -> RootAccounting {
    // Blockers for a matched-root proof: everything must hold.
    let mut match_blockers: Vec<RootBlocker> = Vec::new();
    if !context.block_complete {
        match_blockers.push(RootBlocker::IncompleteBlock);
    }
    if !context.poh_proven {
        match_blockers.push(RootBlocker::PohUnproven);
    }
    if uncovered > 0 {
        match_blockers.push(RootBlocker::UncoveredTransactions { count: uncovered });
    }
    if diverged > 0 {
        match_blockers.push(RootBlocker::DivergedTransactions { count: diverged });
    }
    if covered_not_compared > 0 {
        match_blockers.push(RootBlocker::NotComparedTransactions {
            count: covered_not_compared,
        });
    }
    if !root.pre_state_proven {
        match_blockers.push(RootBlocker::PreStateUnproven);
    }
    match (root.expected_root, root.actual_root) {
        (Some(expected), Some(actual)) if expected == actual => {
            if match_blockers.is_empty() {
                RootAccounting::MatchedProven { root: expected }
            } else {
                RootAccounting::MatchedUnproven {
                    root: expected,
                    blockers: match_blockers,
                }
            }
        }
        (Some(expected), Some(actual)) => {
            // A root difference is attributable only when the
            // replay state should have been whole: complete block,
            // nothing uncovered or not-compared, proven pre-state.
            // PoH proof is not required for state attribution, and
            // diverged transactions corroborate rather than block.
            let mut blockers: Vec<RootBlocker> = Vec::new();
            if !context.block_complete {
                blockers.push(RootBlocker::IncompleteBlock);
            }
            if uncovered > 0 {
                blockers.push(RootBlocker::UncoveredTransactions { count: uncovered });
            }
            if covered_not_compared > 0 {
                blockers.push(RootBlocker::NotComparedTransactions {
                    count: covered_not_compared,
                });
            }
            if !root.pre_state_proven {
                blockers.push(RootBlocker::PreStateUnproven);
            }
            if blockers.is_empty() {
                RootAccounting::DivergedProven { expected, actual }
            } else {
                blockers.push(RootBlocker::RootMismatch);
                RootAccounting::Unknown { blockers }
            }
        }
        (expected, actual) => {
            let mut blockers = match_blockers;
            if expected.is_none() {
                blockers.push(RootBlocker::MissingExpectedRoot);
            }
            if actual.is_none() {
                blockers.push(RootBlocker::MissingActualRoot);
            }
            RootAccounting::Unknown { blockers }
        }
    }
}

// Post-state comparison (beyond status + fee)

/// Label for every post-state comparison from this module. The
/// compared scope is exactly presence, lamport balance, owner,
/// data (length + SHA-256), per-transaction fees, and one state
/// root. Executable flags, rent epochs, and nonce/version fields
/// are not carried by these snapshots and are never claimed
/// compared.
pub const POST_STATE_LABEL: &str = "post-state compare subset only: presence/balance/owner/\
    data(len+sha256)/fees/root over the supplied closure denominator; executable, rent-epoch, \
    and nonce/version fields are not carried and not compared; incomplete state is \
    not-comparable, never matched";

/// One account's post-state snapshot, as plain data. Data is
/// committed by exact length plus SHA-256, so an expected snapshot
/// can come from a fetched account without storing its bytes here;
/// a data divergence is therefore a length/hash divergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostStateAccountSnapshot {
    pub lamports: u64,
    pub owner: [u8; 32],
    pub data_len: u64,
    pub data_sha256: [u8; 32],
}

impl PostStateAccountSnapshot {
    pub fn new(lamports: u64, owner: [u8; 32], data: &[u8]) -> Self {
        Self {
            lamports,
            owner,
            data_len: data.len() as u64,
            data_sha256: sha256(data),
        }
    }

    pub fn from_parts(
        lamports: u64,
        owner: [u8; 32],
        data_len: u64,
        data_sha256: [u8; 32],
    ) -> Self {
        Self {
            lamports,
            owner,
            data_len,
            data_sha256,
        }
    }
}

/// Which definition an expected state root claims to be. Only the
/// Hypercore replay root is comparable against a Hypercore replay
/// actual root; a Solana canonical root commits state this subset
/// does not carry, and an unlabelled root is never guessed into a
/// definition. Both are `not-comparable`, even if bytes are equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostStateRootDefinition {
    HypercoreReplayV1,
    SolanaCanonical,
    Unknown,
}

impl PostStateRootDefinition {
    pub fn as_str(self) -> &'static str {
        match self {
            PostStateRootDefinition::HypercoreReplayV1 => "hypercore-replay-v1",
            PostStateRootDefinition::SolanaCanonical => "solana-canonical",
            PostStateRootDefinition::Unknown => "unknown",
        }
    }
}

/// One compared post-state field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostStateField {
    Presence,
    Balance,
    Ownership,
    Data,
    Fee,
    Root,
}

impl PostStateField {
    pub fn as_str(self) -> &'static str {
        match self {
            PostStateField::Presence => "presence",
            PostStateField::Balance => "balance",
            PostStateField::Ownership => "ownership",
            PostStateField::Data => "data",
            PostStateField::Fee => "fee",
            PostStateField::Root => "root",
        }
    }
}

/// Exact partition of one field over its denominator. Invariant,
/// always: `matched + diverged + missing_expected +
/// missing_actual + not_comparable == denominator`. A missing map
/// key is unknown (never treated as absent); a key mapped to
/// `None` is known-absent. Absent-vs-absent matches every account
/// field; absent-vs-present diverges on every account field
/// (absent is distinct from a present zero-balance account).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PostStateFieldPartition {
    pub denominator: usize,
    pub matched: usize,
    pub diverged: usize,
    pub missing_expected: usize,
    pub missing_actual: usize,
    pub not_comparable: usize,
}

impl PostStateFieldPartition {
    pub fn accounted(&self) -> usize {
        self.matched
            + self.diverged
            + self.missing_expected
            + self.missing_actual
            + self.not_comparable
    }

    pub fn is_exact(&self) -> bool {
        self.accounted() == self.denominator
    }

    fn record(&mut self, outcome: FieldOutcome) {
        match outcome {
            FieldOutcome::Matched => self.matched += 1,
            FieldOutcome::Diverged => self.diverged += 1,
            FieldOutcome::MissingExpected => self.missing_expected += 1,
            FieldOutcome::MissingActual => self.missing_actual += 1,
            FieldOutcome::NotComparable => self.not_comparable += 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldOutcome {
    Matched,
    Diverged,
    MissingExpected,
    MissingActual,
    NotComparable,
}

/// One structured post-state divergence. Stored divergences are
/// capped at [`MAX_STORED_MISMATCH_MESSAGES`]; the total is exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostStateDivergence {
    /// Closure account, for account fields.
    pub account: Option<[u8; 32]>,
    /// Transaction index, for fee divergences.
    pub tx_index: Option<usize>,
    pub field: PostStateField,
    pub expected: String,
    pub actual: String,
}

impl PostStateDivergence {
    pub fn to_log_line(&self) -> String {
        format!(
            "post-state divergence account={} tx={} field={} expected={} actual={}",
            self.account
                .map(|key| hex32(&key))
                .unwrap_or_else(|| "-".to_string()),
            self.tx_index
                .map(|index| index.to_string())
                .unwrap_or_else(|| "-".to_string()),
            self.field.as_str(),
            self.expected,
            self.actual
        )
    }
}

fn hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Overall post-state verdict. `Matched` requires complete state,
/// every denominator non-empty, and every field matched with no
/// missing, unexpected, duplicate, or inconsistent evidence.
/// Equality under incomplete state is
/// `NotComparableIncompleteState`, never `Matched`; a balance
/// mutated under incomplete state is likewise not attributed as
/// diverged, because the state it was computed from is missing
/// effects — it is caught as not-comparable, not passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostStateVerdict {
    Matched,
    Diverged,
    Incomplete,
    NotComparableIncompleteState,
    /// No post-state evidence was supplied at all (balances-only
    /// legacy path). Explicitly incomplete, never a match.
    NotSupplied,
}

impl PostStateVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            PostStateVerdict::Matched => "matched",
            PostStateVerdict::Diverged => "diverged",
            PostStateVerdict::Incomplete => "incomplete",
            PostStateVerdict::NotComparableIncompleteState => "not-comparable-incomplete-state",
            PostStateVerdict::NotSupplied => "not-supplied-incomplete-post-state",
        }
    }
}

/// Inputs to [`compare_post_state`]. `expected` / `actual` must be
/// scoped to the closure denominator: keys outside it are listed
/// as unexpected and block a match, never silently dropped.
/// `state_complete` is the caller's proof obligation (complete
/// closure, real pre-state, full-coverage replay); this module
/// records it and fails closed when it is false, it cannot
/// establish it. `incomplete_reasons` should name why, exactly.
pub struct PostStateCompareInputs<'a> {
    pub closure_keys: &'a [[u8; 32]],
    /// Key present with `None` = known-absent after the block;
    /// key missing = unknown / not supplied.
    pub expected: &'a BTreeMap<[u8; 32], Option<PostStateAccountSnapshot>>,
    pub actual: &'a BTreeMap<[u8; 32], Option<PostStateAccountSnapshot>>,
    pub tx_total: usize,
    /// Per-transaction expected fees in block order; a short slice
    /// or a `None` entry is missing-expected, entries past
    /// `tx_total` are unexpected.
    pub expected_fees: &'a [Option<u64>],
    /// Per-transaction actual fees charged; `None` = not executed /
    /// not recorded, counted missing-actual, never zero.
    pub actual_fees: &'a [Option<u64>],
    pub expected_root: Option<[u8; 32]>,
    pub actual_root: Option<[u8; 32]>,
    pub root_definition: PostStateRootDefinition,
    pub state_complete: bool,
    pub incomplete_reasons: Vec<String>,
}

/// Exact post-state accounting. Account-field denominators are the
/// unique closure size, the fee denominator is `tx_total`, and the
/// root denominator is exactly 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostStateAccounting {
    /// Unique closure accounts: the account-field denominator.
    pub closure_total: usize,
    /// Closure keys as supplied, before de-duplication.
    pub supplied_closure_keys: usize,
    pub duplicate_closure_keys: Vec<[u8; 32]>,
    pub tx_total: usize,
    pub presence: PostStateFieldPartition,
    pub balances: PostStateFieldPartition,
    pub ownership: PostStateFieldPartition,
    pub data: PostStateFieldPartition,
    pub fees: PostStateFieldPartition,
    pub root: PostStateFieldPartition,
    pub root_definition: PostStateRootDefinition,
    pub divergences: Vec<PostStateDivergence>,
    pub divergence_total: usize,
    pub divergences_truncated: usize,
    pub unexpected_expected_keys: Vec<[u8; 32]>,
    pub unexpected_actual_keys: Vec<[u8; 32]>,
    pub unexpected_expected_fees: usize,
    pub unexpected_actual_fees: usize,
    pub state_complete: bool,
    pub incomplete_reasons: Vec<String>,
    /// Evidence that contradicts itself (for example an actual
    /// snapshot whose balance disagrees with the replay report's
    /// final balance). Recorded via
    /// [`PostStateAccounting::record_inconsistency`].
    pub inconsistencies: Vec<String>,
    pub blockers: Vec<String>,
    pub verdict: PostStateVerdict,
    pub label: &'static str,
}

impl PostStateAccounting {
    /// True only for a full post-state match under complete state.
    pub fn is_matched(&self) -> bool {
        self.verdict == PostStateVerdict::Matched
    }

    /// Every field partition accounts for its whole denominator.
    pub fn partitions_exact(&self) -> bool {
        [
            self.presence,
            self.balances,
            self.ownership,
            self.data,
            self.fees,
            self.root,
        ]
        .iter()
        .all(|partition| partition.is_exact())
    }

    /// Record self-contradictory evidence. Under complete state
    /// this is a divergence (the evidence bundle cannot all be
    /// true); under incomplete state the verdict stays
    /// not-comparable. Never leaves a `Matched` verdict standing.
    pub fn record_inconsistency(&mut self, detail: String) {
        self.blockers.push(detail.clone());
        self.inconsistencies.push(detail);
        if self.state_complete && self.verdict != PostStateVerdict::NotSupplied {
            self.verdict = PostStateVerdict::Diverged;
        }
    }

    /// The fail-closed accounting for a balances-only path that
    /// supplied no post-state evidence: exact denominators, every
    /// field not-comparable, verdict `NotSupplied`.
    pub fn not_supplied(closure_total: usize, tx_total: usize) -> Self {
        let account_partition = PostStateFieldPartition {
            denominator: closure_total,
            not_comparable: closure_total,
            ..PostStateFieldPartition::default()
        };
        Self {
            closure_total,
            supplied_closure_keys: closure_total,
            duplicate_closure_keys: Vec::new(),
            tx_total,
            presence: account_partition,
            balances: account_partition,
            ownership: account_partition,
            data: account_partition,
            fees: PostStateFieldPartition {
                denominator: tx_total,
                not_comparable: tx_total,
                ..PostStateFieldPartition::default()
            },
            root: PostStateFieldPartition {
                denominator: 1,
                not_comparable: 1,
                ..PostStateFieldPartition::default()
            },
            root_definition: PostStateRootDefinition::Unknown,
            divergences: Vec::new(),
            divergence_total: 0,
            divergences_truncated: 0,
            unexpected_expected_keys: Vec::new(),
            unexpected_actual_keys: Vec::new(),
            unexpected_expected_fees: 0,
            unexpected_actual_fees: 0,
            state_complete: false,
            incomplete_reasons: vec![
                "incomplete-post-state: no post-state evidence supplied; ownership, data, \
                 fees, and root were not compared on this path (balances-only is not a \
                 post-state match)"
                    .to_string(),
            ],
            inconsistencies: Vec::new(),
            blockers: vec!["incomplete-post-state: post-state not supplied".to_string()],
            verdict: PostStateVerdict::NotSupplied,
            label: POST_STATE_LABEL,
        }
    }
}

fn describe_snapshot(snapshot: &Option<PostStateAccountSnapshot>) -> String {
    match snapshot {
        None => "absent".to_string(),
        Some(account) => format!(
            "lamports={} owner={} data_len={} data_sha256={}",
            account.lamports,
            hex32(&account.owner),
            account.data_len,
            hex32(&account.data_sha256)
        ),
    }
}

/// Compare expected vs actual post-state over an exact closure
/// denominator, plus per-transaction fees and one state root.
/// Pure and offline. See [`PostStateVerdict`] for the fail-closed
/// incomplete-state rule.
pub fn compare_post_state(inputs: &PostStateCompareInputs<'_>) -> PostStateAccounting {
    let comparable = inputs.state_complete;
    let mut blockers: Vec<String> = Vec::new();
    let mut has_divergence = false;
    let mut has_incomplete = false;

    // Denominator: unique closure keys, sorted. Duplicates are
    // named and block a match; they never inflate the denominator.
    let mut unique_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut duplicate_closure_keys: Vec<[u8; 32]> = Vec::new();
    for key in inputs.closure_keys {
        if !unique_keys.insert(*key) && !duplicate_closure_keys.contains(key) {
            duplicate_closure_keys.push(*key);
        }
    }
    duplicate_closure_keys.sort_unstable();
    if !duplicate_closure_keys.is_empty() {
        has_incomplete = true;
        blockers.push(format!(
            "{} duplicate closure key(s) supplied; denominator is the {} unique account(s)",
            duplicate_closure_keys.len(),
            unique_keys.len()
        ));
    }
    let closure_total = unique_keys.len();
    if closure_total == 0 {
        has_incomplete = true;
        blockers.push(
            "closure denominator is empty: 0/0 post-state accounts is no evidence".to_string(),
        );
    }
    if inputs.tx_total == 0 {
        has_incomplete = true;
        blockers.push("fee denominator is empty: 0/0 transaction fees is no evidence".to_string());
    }
    if !comparable {
        blockers.push(
            "incomplete-state: post-state is not-comparable (equality or divergence under \
             incomplete state proves nothing and is never reported as matched)"
                .to_string(),
        );
        for reason in &inputs.incomplete_reasons {
            blockers.push(format!("incomplete-state: {reason}"));
        }
    }

    let unexpected_expected_keys: Vec<[u8; 32]> = inputs
        .expected
        .keys()
        .copied()
        .filter(|key| !unique_keys.contains(key))
        .collect();
    let unexpected_actual_keys: Vec<[u8; 32]> = inputs
        .actual
        .keys()
        .copied()
        .filter(|key| !unique_keys.contains(key))
        .collect();
    if !unexpected_expected_keys.is_empty() || !unexpected_actual_keys.is_empty() {
        has_incomplete = true;
        blockers.push(format!(
            "post-state evidence outside the closure denominator: {} unexpected expected \
             key(s), {} unexpected actual key(s); scope evidence to the closure",
            unexpected_expected_keys.len(),
            unexpected_actual_keys.len()
        ));
    }
    let unexpected_expected_fees = inputs.expected_fees.len().saturating_sub(inputs.tx_total);
    let unexpected_actual_fees = inputs.actual_fees.len().saturating_sub(inputs.tx_total);
    if unexpected_expected_fees > 0 || unexpected_actual_fees > 0 {
        has_incomplete = true;
        blockers.push(format!(
            "fee evidence past the transaction denominator: {unexpected_expected_fees} \
             unexpected expected fee(s), {unexpected_actual_fees} unexpected actual fee(s) \
             for {} transaction(s)",
            inputs.tx_total
        ));
    }

    let mut presence = PostStateFieldPartition {
        denominator: closure_total,
        ..PostStateFieldPartition::default()
    };
    let mut balances = presence;
    let mut ownership = presence;
    let mut data = presence;
    let mut divergences: Vec<PostStateDivergence> = Vec::new();
    let mut divergence_total = 0usize;
    let mut push_divergence =
        |divergence: PostStateDivergence, divergences: &mut Vec<PostStateDivergence>| {
            divergence_total += 1;
            if divergences.len() < MAX_STORED_MISMATCH_MESSAGES {
                divergences.push(divergence);
            }
        };

    for key in &unique_keys {
        let expected = inputs.expected.get(key);
        let actual = inputs.actual.get(key);
        let outcomes: [(PostStateField, FieldOutcome); 4] = match (expected, actual) {
            (None, _) => [
                (PostStateField::Presence, FieldOutcome::MissingExpected),
                (PostStateField::Balance, FieldOutcome::MissingExpected),
                (PostStateField::Ownership, FieldOutcome::MissingExpected),
                (PostStateField::Data, FieldOutcome::MissingExpected),
            ],
            (Some(_), None) => [
                (PostStateField::Presence, FieldOutcome::MissingActual),
                (PostStateField::Balance, FieldOutcome::MissingActual),
                (PostStateField::Ownership, FieldOutcome::MissingActual),
                (PostStateField::Data, FieldOutcome::MissingActual),
            ],
            (Some(_), Some(_)) if !comparable => [
                (PostStateField::Presence, FieldOutcome::NotComparable),
                (PostStateField::Balance, FieldOutcome::NotComparable),
                (PostStateField::Ownership, FieldOutcome::NotComparable),
                (PostStateField::Data, FieldOutcome::NotComparable),
            ],
            (Some(expected), Some(actual)) => {
                let presence_outcome = if expected.is_some() == actual.is_some() {
                    FieldOutcome::Matched
                } else {
                    FieldOutcome::Diverged
                };
                let balance_outcome = match (expected, actual) {
                    (None, None) => FieldOutcome::Matched,
                    (Some(e), Some(a)) if e.lamports == a.lamports => FieldOutcome::Matched,
                    _ => FieldOutcome::Diverged,
                };
                let ownership_outcome = match (expected, actual) {
                    (None, None) => FieldOutcome::Matched,
                    (Some(e), Some(a)) if e.owner == a.owner => FieldOutcome::Matched,
                    _ => FieldOutcome::Diverged,
                };
                let data_outcome = match (expected, actual) {
                    (None, None) => FieldOutcome::Matched,
                    (Some(e), Some(a))
                        if e.data_len == a.data_len && e.data_sha256 == a.data_sha256 =>
                    {
                        FieldOutcome::Matched
                    }
                    _ => FieldOutcome::Diverged,
                };
                [
                    (PostStateField::Presence, presence_outcome),
                    (PostStateField::Balance, balance_outcome),
                    (PostStateField::Ownership, ownership_outcome),
                    (PostStateField::Data, data_outcome),
                ]
            }
        };
        for (field, outcome) in outcomes {
            match field {
                PostStateField::Presence => presence.record(outcome),
                PostStateField::Balance => balances.record(outcome),
                PostStateField::Ownership => ownership.record(outcome),
                PostStateField::Data => data.record(outcome),
                PostStateField::Fee | PostStateField::Root => {
                    unreachable!("account loop records account fields only")
                }
            }
            if outcome == FieldOutcome::Diverged {
                has_divergence = true;
                push_divergence(
                    PostStateDivergence {
                        account: Some(*key),
                        tx_index: None,
                        field,
                        expected: describe_snapshot(expected.expect("diverged implies supplied")),
                        actual: describe_snapshot(actual.expect("diverged implies supplied")),
                    },
                    &mut divergences,
                );
            }
        }
    }

    // Fees: denominator is exactly tx_total.
    let mut fees = PostStateFieldPartition {
        denominator: inputs.tx_total,
        ..PostStateFieldPartition::default()
    };
    for index in 0..inputs.tx_total {
        let expected = inputs.expected_fees.get(index).copied().flatten();
        let actual = inputs.actual_fees.get(index).copied().flatten();
        let outcome = match (expected, actual) {
            (None, _) => FieldOutcome::MissingExpected,
            (Some(_), None) => FieldOutcome::MissingActual,
            (Some(_), Some(_)) if !comparable => FieldOutcome::NotComparable,
            (Some(e), Some(a)) if e == a => FieldOutcome::Matched,
            (Some(_), Some(_)) => FieldOutcome::Diverged,
        };
        fees.record(outcome);
        if outcome == FieldOutcome::Diverged {
            has_divergence = true;
            push_divergence(
                PostStateDivergence {
                    account: None,
                    tx_index: Some(index),
                    field: PostStateField::Fee,
                    expected: format!("{} lamports", expected.expect("diverged implies supplied")),
                    actual: format!("{} lamports", actual.expect("diverged implies supplied")),
                },
                &mut divergences,
            );
        }
    }

    // Root: denominator is exactly 1.
    let mut root = PostStateFieldPartition {
        denominator: 1,
        ..PostStateFieldPartition::default()
    };
    let root_outcome = match (inputs.expected_root, inputs.actual_root) {
        (None, _) => FieldOutcome::MissingExpected,
        (Some(_), None) => FieldOutcome::MissingActual,
        (Some(_), Some(_))
            if inputs.root_definition != PostStateRootDefinition::HypercoreReplayV1 =>
        {
            FieldOutcome::NotComparable
        }
        (Some(_), Some(_)) if !comparable => FieldOutcome::NotComparable,
        (Some(e), Some(a)) if e == a => FieldOutcome::Matched,
        (Some(_), Some(_)) => FieldOutcome::Diverged,
    };
    root.record(root_outcome);
    if inputs.expected_root.is_some()
        && inputs.root_definition != PostStateRootDefinition::HypercoreReplayV1
    {
        has_incomplete = true;
        blockers.push(format!(
            "expected root definition is {}: not comparable against a hypercore-replay-v1 \
             actual root, even if the bytes were equal",
            inputs.root_definition.as_str()
        ));
    }
    if root_outcome == FieldOutcome::Diverged {
        has_divergence = true;
        push_divergence(
            PostStateDivergence {
                account: None,
                tx_index: None,
                field: PostStateField::Root,
                expected: hex32(&inputs.expected_root.expect("diverged implies supplied")),
                actual: hex32(&inputs.actual_root.expect("diverged implies supplied")),
            },
            &mut divergences,
        );
    }

    for (name, partition) in [
        ("presence", presence),
        ("balance", balances),
        ("ownership", ownership),
        ("data", data),
        ("fee", fees),
        ("root", root),
    ] {
        if partition.missing_expected > 0 || partition.missing_actual > 0 {
            has_incomplete = true;
            blockers.push(format!(
                "{name}: {} missing-expected and {} missing-actual of {} denominator",
                partition.missing_expected, partition.missing_actual, partition.denominator
            ));
        }
        if partition.diverged > 0 {
            blockers.push(format!(
                "{name}: {} diverged of {} denominator",
                partition.diverged, partition.denominator
            ));
        }
    }

    let verdict = if !comparable {
        PostStateVerdict::NotComparableIncompleteState
    } else if has_divergence {
        PostStateVerdict::Diverged
    } else if has_incomplete {
        PostStateVerdict::Incomplete
    } else {
        PostStateVerdict::Matched
    };
    let divergences_truncated = divergence_total - divergences.len();

    PostStateAccounting {
        closure_total,
        supplied_closure_keys: inputs.closure_keys.len(),
        duplicate_closure_keys,
        tx_total: inputs.tx_total,
        presence,
        balances,
        ownership,
        data,
        fees,
        root,
        root_definition: inputs.root_definition,
        divergences,
        divergence_total,
        divergences_truncated,
        unexpected_expected_keys,
        unexpected_actual_keys,
        unexpected_expected_fees,
        unexpected_actual_fees,
        state_complete: inputs.state_complete,
        incomplete_reasons: inputs.incomplete_reasons.clone(),
        inconsistencies: Vec::new(),
        blockers,
        verdict,
        label: POST_STATE_LABEL,
    }
}
