//! Transaction execution: sequential reference semantics and a parallel
//! wave executor that must reproduce them exactly.
//!
//! # Semantics (see `CONTRACT.md`)
//!
//! Transactions are executed in canonical order: ascending `seq`, with
//! input order breaking `seq` ties (the sort is stable). Outcomes are
//! returned in that canonical order, not input order.
//!
//! For each transaction, checks run in this order:
//!
//! 1. Duplicate id -> [`TxError::Duplicate`], no fee, no diff. An id is
//!    consumed only when its transaction lands (a diff commits, fee
//!    charged or not): a transient pre-check failure
//!    (unknown fee payer, insufficient-for-fee, nonce mismatch,
//!    invalid owner, overflow, commit failure with no fee) does not
//!    burn the id, so an observer cannot preplay a signed
//!    transaction before the payer is funded and grief the
//!    legitimate later submission. Within one batch the first
//!    presentation still decides: a second copy in the same batch is
//!    a duplicate even if the first failed transiently (separate
//!    intra-batch set), which keeps duplicate flags computable
//!    before parallel execution and parallel/sequential outcomes
//!    identical; the id may be resubmitted in a later batch.
//! 2. Unknown fee payer -> [`TxError::UnknownFeePayer`], no fee;
//!    non-system-owned fee payer -> [`TxError::InvalidOwner`], no fee.
//! 3. Nonce mismatch -> [`TxError::InvalidNonce`], no fee.
//! 4. Payer balance below the fee -> [`TxError::InsufficientForFee`],
//!    no fee.
//! 5. Payer nonce or account version at `u64::MAX` (cannot be
//!    incremented/bumped) -> [`TxError::Overflow`], no fee.
//!
//! Past those pre-checks the fee is charged and the payer nonce is
//! incremented even if the transfers then fail; the diff in that case
//! carries only the fee/nonce change. Transfers are applied in list
//! order to a working copy (so an account created as a destination can
//! be a source later in the same transaction) and are atomic: any
//! failure rolls back every transfer. Per transfer, checks run in this
//! order: zero amount, self-transfer, unknown source, non-system
//! owner, insufficient funds, destination balance overflow,
//! account-version overflow. A
//! destination account that does not exist is created with zero owner
//! (`[0; 32]`), empty data, and nonce 0. Declared read/write accounts
//! that no transfer touches are not written.
//!
//! Lamports are conserved except for fees actually charged: fees leave
//! the state (they are not credited anywhere here).
//!
//! # Authorized mode
//!
//! [`Engine::execute_batch_authorized`] and
//! [`Engine::execute_parallel_authorized`] are for transactions that
//! have already passed signature authorization upstream (the pipeline
//! module): the account-nonce check (step 3 above) is skipped, because
//! a verified signature plus duplicate-id rejection is the replay
//! guard there, and wire transactions carry no account nonce to check.
//! Everything else is identical: duplicate ids are still rejected with
//! no fee, the fee is still charged and the payer nonce still
//! incremented past the remaining pre-checks (including the
//! nonce-overflow pre-check, so the increment is always
//! representable), and transfer semantics, ordering, and parallel
//! equivalence are unchanged. Phase-1 methods keep checking the nonce.
//!
//! # Parallel execution
//!
//! [`Engine::execute_parallel`] builds scheduler metadata in canonical
//! order, takes the implicit plan's waves, and executes each wave
//! against the state as of the start of that wave, using
//! `std::thread::scope` with at most `workers` threads per wave (the
//! wave is chunked, never one thread per transaction). Diffs are then
//! committed in canonical `seq` order before the next wave starts.
//!
//! Within a wave, transactions are conflict-free by the scheduler's
//! dependency rules (write-write, write-read, and read-write on the
//! same account all create dependencies), and the accesses used for
//! scheduling are exactly the accesses recorded in each diff's
//! `read_versions`. So no diff in a wave can be made stale by another
//! diff in the same wave. In particular the fee payer is writable, so
//! same-payer transactions conflict and land in different waves: nonce
//! sequencing and fee deduction serialize in canonical order exactly
//! as in sequential execution.
//!
//! As a reconciliation safeguard, if a diff nevertheless fails
//! validation at commit time, that transaction is re-executed against
//! the current state at its commit turn and the fresh diff is
//! committed instead. Outcomes and the final state root therefore
//! match [`Engine::execute_batch`] on the same input.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::metadata::derive_accesses;
use crate::sbpf::{
    CpiEngine, CpiExecutorFn, CpiFrame, CpiInstruction, CpiOutcome, CpiSignerSeeds, SbpfError,
    SharedComputeBudget,
};
use crate::scheduler::plan_implicit;
use crate::state::{AccountState, State, StateDiff};
use crate::types::{AccountId, Transaction, TxError, TxId, TxMetadata, TxOutcome};

/// Default bound on retained duplicate-detection ids (
/// finding 3). Retention is a FIFO window: once more than this many
/// distinct ids have been presented, the oldest ids are evicted and a
/// resubmission of an evicted id is no longer detected as a duplicate
/// by this guard. That is only safe while some other replay guard
/// (blockhash lifetime / durable nonce, in the pipeline) rejects
/// transactions old enough to fall out of the window; with no lifetime
/// enforcement an evicted id can execute again. The default is a
/// hypothesis sized to cover the local 1M-transaction sustained
/// harness, not a tuned production value; operators must size it to
/// their replay window via [`Engine::with_seen_capacity`].
/// Sized for the 151-block validity window at the
/// 100K TPS target assuming ~400ms blocks (151*0.4*100_000 ~= 6.0M),
/// with headroom. Expiry-aware recording (below) is the real guard:
/// unexpired ids are never evicted; a full window fails closed.
pub const DEFAULT_SEEN_CAPACITY: usize = 8_000_000;

/// Result of expiry-aware duplicate recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeenRecord {
    Recorded,
    Duplicate,
    /// Window full of unexpired ids: fail closed, do not evict.
    WindowFull,
}

/// Explicit trusted-input wrapper. Internal
/// `Transaction`s carry no signatures; constructing this asserts
/// authorization happened upstream (pipeline) or the input is a
/// synthetic/local workload. Never wrap untrusted decoded bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedTransaction(pub Transaction);
impl TrustedTransaction {
    pub fn assume_authorized(tx: Transaction) -> Self {
        Self(tx)
    }
}

/// Hard ceiling on scoped worker threads per wave, however large a
/// `workers` value the caller passes.
pub const MAX_WORKERS: usize = 256;

/// Maximum ids consumed by one restore call.
pub const MAX_RESTORE_SEEN: usize = 16_000_000;

/// The execution engine: current state plus the bounded set of
/// landed transaction ids (see [`DEFAULT_SEEN_CAPACITY`]).
///
/// Seen-id storage: `seen_order` is presentation
/// order and is never rotated; eviction candidates live in two
/// side structures so no operation scans the window — ids with no
/// expiry (or already expired on insert) queue in
/// `evictable_order` in presentation order, and unexpired ids
/// bucket by `last_valid_height` in `expiry_buckets` for pruning
/// when the height advances past them. Unexpired ids are never
/// evicted for count: a window full of them fails closed. Stale
/// `seen_order` entries (evicted/pruned ids) are compacted
/// amortized, keeping the last occurrence of each live id.
pub struct Engine {
    pub state: State,
    /// id -> last-valid block height (`None` = no expiry known:
    /// internal/durable/restored; FIFO-evictable only).
    seen: HashMap<TxId, Option<u64>>,
    seen_order: VecDeque<TxId>,
    /// Evictable ids (no expiry, or expired on insert), oldest
    /// first. Every entry is live until popped for eviction.
    evictable_order: VecDeque<TxId>,
    /// Unexpired ids by last-valid height, for expiry pruning.
    expiry_buckets: BTreeMap<u64, Vec<TxId>>,
    /// Live entries in `evictable_order`.
    evictable_count: usize,
    seen_capacity: usize,
    seen_height: u64,
}

impl Engine {
    pub fn new(state: State) -> Self {
        Self::with_seen_capacity(state, DEFAULT_SEEN_CAPACITY)
    }

    /// An engine retaining at most `seen_capacity` duplicate-detection
    /// ids (clamped to at least 1: a zero window would silently
    /// disable duplicate detection). See [`DEFAULT_SEEN_CAPACITY`]
    /// for the eviction/replay tradeoff.
    pub fn with_seen_capacity(state: State, seen_capacity: usize) -> Self {
        Self {
            state,
            seen: HashMap::new(),
            seen_order: VecDeque::new(),
            evictable_order: VecDeque::new(),
            expiry_buckets: BTreeMap::new(),
            evictable_count: 0,
            seen_capacity: seen_capacity.max(1),
            seen_height: 0,
        }
    }

    /// Current duplicate-detection retention bound.
    pub fn seen_capacity(&self) -> usize {
        self.seen_capacity
    }

    /// Resize the retention window, evicting oldest evictable ids
    /// immediately if it shrinks below the current count. Unexpired
    /// ids are never evicted, so the count may stay above the new
    /// capacity until they expire; recording then fails closed.
    /// Clamped to at least 1.
    pub fn set_seen_capacity(&mut self, seen_capacity: usize) {
        self.seen_capacity = seen_capacity.max(1);
        while self.seen.len() > self.seen_capacity && self.evict_one_evictable() {}
        self.compact_seen_order();
    }

    /// Insert a not-yet-present id into every seen structure.
    fn insert_seen(&mut self, id: TxId, last_valid: Option<u64>) {
        debug_assert!(!self.seen.contains_key(&id));
        self.seen.insert(id, last_valid);
        self.seen_order.push_back(id);
        match last_valid {
            Some(height) if height >= self.seen_height => {
                self.expiry_buckets.entry(height).or_default().push(id);
            }
            _ => {
                self.evictable_order.push_back(id);
                self.evictable_count += 1;
            }
        }
    }

    /// Remove a live id. `was_counted_evictable` must say whether
    /// the id sits in `evictable_order` (expiry-bucket ids do not,
    /// even once their height has passed, because
    /// `advance_seen_height` prunes them from the bucket).
    fn remove_seen(&mut self, id: &TxId, was_counted_evictable: bool) {
        if self.seen.remove(id).is_some() && was_counted_evictable {
            self.evictable_count = self.evictable_count.saturating_sub(1);
        }
    }

    /// Evict the oldest evictable id, if any. O(1) amortized: the
    /// queue front is always the oldest evictable id, never a scan
    /// past unexpired entries.
    fn evict_one_evictable(&mut self) -> bool {
        while let Some(oldest) = self.evictable_order.pop_front() {
            if self.seen.contains_key(&oldest) {
                self.remove_seen(&oldest, true);
                return true;
            }
            // Stale queue entry (already removed): not counted.
        }
        false
    }

    /// Evict evictable ids until a new id fits under the capacity
    /// or none are left. Never touches unexpired ids and never
    /// scans them.
    fn evict_seen_to_fit(&mut self) {
        while self.seen.len() >= self.seen_capacity && self.evict_one_evictable() {}
        self.compact_seen_order();
    }

    /// Drop stale `seen_order` entries once they dominate, keeping
    /// the last occurrence of each live id. Amortized O(1) per
    /// removal: compaction at least halves the deque.
    fn compact_seen_order(&mut self) {
        if self.seen_order.len() <= self.seen.len() * 2 + 64 {
            return;
        }
        let mut kept: Vec<TxId> = Vec::with_capacity(self.seen.len());
        let mut emitted: HashSet<TxId> = HashSet::with_capacity(self.seen.len());
        for id in self.seen_order.iter().rev() {
            if self.seen.contains_key(id) && emitted.insert(*id) {
                kept.push(*id);
            }
        }
        kept.reverse();
        self.seen_order = kept.into();
    }

    /// Advance the height used for seen-id expiry (monotonic) and
    /// prune ids whose last-valid height has passed. Costs
    /// O(expired buckets + expired ids); an unchanged height with
    /// nothing expired is O(1), never a window scan.
    pub fn advance_seen_height(&mut self, height: u64) {
        if height > self.seen_height {
            self.seen_height = height;
        }
        let mut pruned = false;
        while self
            .expiry_buckets
            .first_key_value()
            .is_some_and(|(last_valid, _)| *last_valid < self.seen_height)
        {
            let (_, ids) = self.expiry_buckets.pop_first().expect("bucket checked");
            for id in &ids {
                self.remove_seen(id, false);
            }
            pruned = true;
        }
        if pruned {
            self.compact_seen_order();
        }
    }

    pub fn seen_height(&self) -> u64 {
        self.seen_height
    }

    /// How many further ids can be recorded before the window is
    /// full of unexpired ids, evicting evictable ids as needed.
    /// Callers that must fail closed *before* executing (so a
    /// landed transaction is never left unrecorded) reserve
    /// against this count without recording yet.
    pub fn seen_recordable_slots(&self) -> usize {
        let unexpired = self.seen.len() - self.evictable_count;
        self.seen_capacity.saturating_sub(unexpired)
    }

    /// Whether one more id could be recorded right now.
    pub fn can_record_seen(&self) -> bool {
        self.seen_recordable_slots() > 0
    }

    /// Record `id` retained until `last_valid_height` (inclusive).
    /// Unexpired ids are never evicted for count: if the window is
    /// full of them, returns `WindowFull` (fail closed) and records
    /// nothing.
    pub fn record_seen_until(&mut self, id: TxId, last_valid_height: u64) -> SeenRecord {
        if self.seen.contains_key(&id) {
            return SeenRecord::Duplicate;
        }
        self.evict_seen_to_fit();
        if self.seen.len() >= self.seen_capacity {
            return SeenRecord::WindowFull;
        }
        self.insert_seen(id, Some(last_valid_height));
        SeenRecord::Recorded
    }

    /// Whether `id` is inside the current retention window. O(1);
    /// callers must use this / [`Engine::record_seen`] per batch
    /// instead of cloning and sorting [`Engine::seen_ids`], which is
    /// a persistence snapshot only.
    pub fn contains_seen(&self, id: &TxId) -> bool {
        self.seen.contains_key(id)
    }

    /// Record `id` as landed, evicting the oldest evictable id if
    /// the window is full. Returns `true` if it was already present
    /// (a duplicate within the window) **or** the window is full of
    /// unexpired ids and the id could not be recorded — fail
    /// closed like [`Engine::record_seen_until`] instead of
    /// evicting the just-recorded id and silently losing duplicate
    /// protection for it. `false` means recorded.
    pub fn record_seen(&mut self, id: TxId) -> bool {
        if self.seen.contains_key(&id) {
            return true;
        }
        self.evict_seen_to_fit();
        if self.seen.len() >= self.seen_capacity {
            return true;
        }
        self.insert_seen(id, None);
        false
    }

    /// Number of distinct transaction ids currently retained.
    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }

    /// Live ids in presentation order (last presentation wins for
    /// an id recorded again after eviction/expiry).
    fn seen_snapshot_ids(&self) -> Vec<TxId> {
        let mut kept: Vec<TxId> = Vec::with_capacity(self.seen.len());
        let mut emitted: HashSet<TxId> = HashSet::with_capacity(self.seen.len());
        for id in self.seen_order.iter().rev() {
            if self.seen.contains_key(id) && emitted.insert(*id) {
                kept.push(*id);
            }
        }
        kept.reverse();
        kept
    }

    /// Every transaction id currently in the retention window, in
    /// presentation order. This is the persistence snapshot of the duplicate /
    /// replay guard: save it alongside the state and hand it back to
    /// [`Engine::restore_seen`] on a fresh engine so ids presented
    /// before a restart stay rejected as duplicates. Persistence
    /// only: this clones the whole window, so per-batch duplicate
    /// checks must use [`Engine::contains_seen`] /
    /// [`Engine::record_seen`] instead.
    pub fn seen_ids(&self) -> Vec<TxId> {
        self.seen_snapshot_ids()
    }

    /// Snapshot with expiry heights, presentation order.
    pub fn seen_entries(&self) -> Vec<(TxId, Option<u64>)> {
        self.seen_snapshot_ids()
            .into_iter()
            .filter_map(|id| self.seen.get(&id).map(|lv| (id, *lv)))
            .collect()
    }

    /// Restore ids with expiry heights. The capacity bound is
    /// enforced: evictable ids evict oldest-first to make
    /// room, and once the window is full of unexpired ids the
    /// remaining entries are dropped rather than retained past
    /// `seen_capacity` — an over-capacity restore must size the
    /// window first via [`Engine::set_seen_capacity`].
    pub fn restore_seen_entries(&mut self, entries: impl IntoIterator<Item = (TxId, Option<u64>)>) {
        for (id, lv) in entries.into_iter().take(MAX_RESTORE_SEEN) {
            if self.seen.contains_key(&id) {
                continue;
            }
            if self.seen.len() >= self.seen_capacity {
                self.evict_seen_to_fit();
                if self.seen.len() >= self.seen_capacity {
                    // Full of unexpired ids; no later entry can fit
                    // either (height does not move during restore).
                    break;
                }
            }
            self.insert_seen(id, lv);
        }
    }

    /// Restore previously seen transaction ids (see
    /// [`Engine::seen_ids`]) into this engine's duplicate guard.
    /// Ids already present are kept; duplicates in `ids` collapse;
    /// the retention bound still applies (oldest restored ids evict
    /// first).
    /// Restoring does not touch state and charges nothing: a restored
    /// id presented later is rejected as [`TxError::Duplicate`] with
    /// no fee, exactly as if it had been presented to this engine.
    pub fn restore_seen(&mut self, ids: impl IntoIterator<Item = TxId>) {
        // Hard cap on restore work; bounded like live
        // recording (only the last `seen_capacity` are retained).
        for id in ids.into_iter().take(MAX_RESTORE_SEEN) {
            self.record_seen(id);
        }
    }

    /// Execute `txs` sequentially in canonical `seq` order. This is the
    /// reference semantics; [`Engine::execute_parallel`] must match it.
    pub fn execute_batch(&mut self, txs: &[Transaction]) -> Vec<TxOutcome> {
        self.execute_batch_inner(txs, true)
    }

    /// Sequential execution for already-authorized transactions:
    /// identical to [`Engine::execute_batch`] except the account-nonce
    /// check is skipped (signature verification plus duplicate-id
    /// rejection is the replay guard; see the module documentation).
    /// The fee is still charged and the payer nonce still incremented.
    pub fn execute_batch_authorized(&mut self, txs: &[Transaction]) -> Vec<TxOutcome> {
        self.execute_batch_inner(txs, false)
    }

    /// Explicit trusted-input entry point.
    pub fn execute_trusted_batch(&mut self, txs: &[TrustedTransaction]) -> Vec<TxOutcome> {
        let inner: Vec<Transaction> = txs.iter().map(|t| t.0.clone()).collect();
        self.execute_batch_inner(&inner, true)
    }

    fn execute_batch_inner(&mut self, txs: &[Transaction], check_nonce: bool) -> Vec<TxOutcome> {
        let order = canonical_order(txs);
        let mut outcomes = Vec::with_capacity(txs.len());
        // Intra-batch duplicate set: the first presentation
        // in this batch decides, later copies are duplicates even
        // if the first failed transiently; only a landed
        // transaction is recorded in the persistent seen window.
        let mut batch_seen: HashSet<TxId> = HashSet::with_capacity(txs.len());
        for &index in &order {
            let tx = &txs[index];
            let duplicate = self.contains_seen(&tx.id) || !batch_seen.insert(tx.id);
            // Fail closed before executing if a landed id could not
            // be recorded (window full of unexpired ids); reported
            // as Duplicate, no fee, id not consumed.
            let already_seen = duplicate || !self.can_record_seen();
            let (diff, outcome) = execute_one_inner(tx, &self.state, already_seen, check_nonce);
            let (outcome, landed) = self.commit(tx, already_seen, diff, outcome, check_nonce);
            if landed {
                let recorded_duplicate = self.record_seen(tx.id);
                debug_assert!(!recorded_duplicate, "slot reserved by can_record_seen");
            }
            outcomes.push(outcome);
        }
        outcomes
    }

    /// Execute `txs` wave by wave from the implicit scheduler plan,
    /// running transactions inside a wave concurrently on at most
    /// `workers` scoped threads (`workers == 0` behaves as 1). Diffs
    /// commit in canonical `seq` order. Outcomes are returned in
    /// canonical `seq` order and equal [`Engine::execute_batch`]
    /// outcomes, as does the final state root.
    pub fn execute_parallel(&mut self, txs: &[Transaction], workers: usize) -> Vec<TxOutcome> {
        self.execute_parallel_inner(txs, workers, true)
    }

    /// Parallel execution for already-authorized transactions:
    /// identical to [`Engine::execute_parallel`] except the
    /// account-nonce check is skipped (see the module documentation).
    /// Outcomes and the final state root equal
    /// [`Engine::execute_batch_authorized`] on the same input. The fee
    /// payer is still writable in the scheduler metadata, so same-payer
    /// transactions still serialize in canonical order for fee
    /// deduction and nonce increment.
    pub fn execute_parallel_authorized(
        &mut self,
        txs: &[Transaction],
        workers: usize,
    ) -> Vec<TxOutcome> {
        self.execute_parallel_inner(txs, workers, false)
    }

    fn execute_parallel_inner(
        &mut self,
        txs: &[Transaction],
        workers: usize,
        check_nonce: bool,
    ) -> Vec<TxOutcome> {
        if txs.is_empty() {
            return Vec::new();
        }
        let workers = workers.clamp(1, MAX_WORKERS);

        // Canonical order first: scheduler metadata, duplicate flags,
        // and outcome positions all refer to positions in this order.
        let order = canonical_order(txs);
        let canonical: Vec<&Transaction> = order.iter().map(|&index| &txs[index]).collect();

        // Duplicate detection in canonical order, before any execution,
        // so every worker sees the same flags sequential execution
        // would produce. Flags come from the persistent window plus
        // an intra-batch set: nothing is recorded yet, so a
        // transient pre-check failure does not burn the id beyond
        // this batch. Recordable slots are reserved in canonical
        // order so a landed transaction can always be recorded at
        // commit; presentations past the reservation fail closed
        // as Duplicate with no fee and no id consumed.
        let mut slots = self.seen_recordable_slots();
        let mut batch_seen: HashSet<TxId> = HashSet::with_capacity(canonical.len());
        let mut duplicate_flags: Vec<bool> = Vec::with_capacity(canonical.len());
        for tx in &canonical {
            let mut duplicate = self.contains_seen(&tx.id) || !batch_seen.insert(tx.id);
            if !duplicate {
                if slots == 0 {
                    duplicate = true;
                } else {
                    slots -= 1;
                }
            }
            duplicate_flags.push(duplicate);
        }

        // Metadata in canonical order. Partitioning derive_accesses
        // into reads/writes is exactly derive_metadata's rule; building
        // it here avoids cloning transactions just to reorder them.
        let meta: Vec<TxMetadata> = canonical
            .iter()
            .enumerate()
            .map(|(tx_index, tx)| {
                let mut reads = Vec::new();
                let mut writes = Vec::new();
                for access in derive_accesses(tx) {
                    if access.writable {
                        writes.push(access.account);
                    } else {
                        reads.push(access.account);
                    }
                }
                TxMetadata {
                    tx_index,
                    id: tx.id,
                    seq: tx.seq,
                    reads,
                    writes,
                    compute_units: tx.compute_units,
                }
            })
            .collect();
        let plan = plan_implicit(&meta);

        let mut outcomes: Vec<Option<TxOutcome>> = (0..canonical.len()).map(|_| None).collect();
        let mut landed_positions: Vec<bool> = vec![false; canonical.len()];

        for wave in &plan.waves {
            // Commit in canonical order regardless of the order the
            // scheduler listed the wave in.
            let mut positions: Vec<usize> = wave.clone();
            positions.sort_unstable();

            // Execute the whole wave against the state snapshot at the
            // start of the wave. The snapshot borrow ends before any
            // commit below mutates the state.
            let mut results: Vec<(usize, Option<StateDiff>, TxOutcome)> = {
                let snapshot = &self.state;
                let canonical_ref = &canonical;
                let flags_ref = &duplicate_flags;
                // Small waves run sequentially: spawning scoped threads per
                // wave costs more than executing a handful of transfers.
                let thread_count = if positions.len() < 64 {
                    1
                } else {
                    workers.min(positions.len())
                };
                if thread_count <= 1 {
                    positions
                        .iter()
                        .map(|&pos| {
                            let (diff, outcome) = execute_one_inner(
                                canonical_ref[pos],
                                snapshot,
                                flags_ref[pos],
                                check_nonce,
                            );
                            (pos, diff, outcome)
                        })
                        .collect()
                } else {
                    // Chunk the wave so at most `workers` threads run,
                    // however large the wave is.
                    let chunk_size = positions.len().div_ceil(thread_count);
                    let chunks: Vec<&[usize]> = positions.chunks(chunk_size).collect();
                    let run_chunk = |chunk: &[usize]| {
                        chunk
                            .iter()
                            .map(|&pos| {
                                let (diff, outcome) = execute_one_inner(
                                    canonical_ref[pos],
                                    snapshot,
                                    flags_ref[pos],
                                    check_nonce,
                                );
                                (pos, diff, outcome)
                            })
                            .collect::<Vec<_>>()
                    };
                    // Spawn failure / panic -> sequential
                    // recompute of that chunk (inputs are borrowed).
                    let mut slots: Vec<Option<Vec<_>>> = (0..chunks.len()).map(|_| None).collect();
                    std::thread::scope(|scope| {
                        let mut handles = Vec::new();
                        for (index, chunk) in chunks.iter().enumerate() {
                            let chunk: &[usize] = chunk;
                            let run_ref = &run_chunk;
                            if let Ok(h) = std::thread::Builder::new()
                                .spawn_scoped(scope, move || (index, run_ref(chunk)))
                            {
                                handles.push(h);
                            }
                        }
                        for h in handles {
                            if let Ok((index, done)) = h.join() {
                                slots[index] = Some(done);
                            }
                        }
                    });
                    let mut out = Vec::new();
                    for (index, slot) in slots.into_iter().enumerate() {
                        match slot {
                            Some(done) => out.extend(done),
                            None => out.extend(run_chunk(chunks[index])),
                        }
                    }
                    out
                }
            };

            results.sort_by_key(|(pos, _, _)| *pos);
            for (pos, diff, outcome) in results {
                let tx = canonical[pos];
                let (outcome, landed) =
                    self.commit(tx, duplicate_flags[pos], diff, outcome, check_nonce);
                landed_positions[pos] = landed;
                outcomes[pos] = Some(outcome);
            }
        }

        // Record landed ids in canonical presentation order, not
        // wave/commit order, so seen_ids()/eviction order match
        // sequential execution exactly. Slots were reserved above.
        for (pos, landed) in landed_positions.into_iter().enumerate() {
            if landed {
                let recorded_duplicate = self.record_seen(canonical[pos].id);
                debug_assert!(!recorded_duplicate, "slot reserved before waves");
            }
        }
        outcomes
            .into_iter()
            .map(|outcome| outcome.expect("scheduler plan covers every transaction once"))
            .collect()
    }

    /// Commit one transaction's diff at its turn, returning the
    /// outcome and whether the transaction landed (a diff
    /// committed). Only landed transactions are recorded in the
    /// seen window by the caller. A diff that fails
    /// validation (stale read versions) is reconciled by
    /// re-executing the transaction against the current state and
    /// committing the fresh result. A fresh diff that still cannot
    /// commit is an internal invariant break; it is reported as a
    /// no-fee failure (state unchanged) instead of panicking the
    /// validator, and the id is not consumed.
    fn commit(
        &mut self,
        tx: &Transaction,
        already_seen: bool,
        diff: Option<StateDiff>,
        outcome: TxOutcome,
        check_nonce: bool,
    ) -> (TxOutcome, bool) {
        let Some(diff) = diff else {
            return (outcome, false);
        };
        if self.state.commit_diff(diff).is_ok() {
            return (outcome, true);
        }
        let (fresh_diff, fresh_outcome) =
            execute_one_inner(tx, &self.state, already_seen, check_nonce);
        match fresh_diff {
            None => (fresh_outcome, false),
            Some(fresh_diff) => {
                if self.state.commit_diff(fresh_diff).is_ok() {
                    (fresh_outcome, true)
                } else {
                    (make_outcome(tx, false, Some(TxError::Overflow), 0), false)
                }
            }
        }
    }
}

/// Indices of `txs` in canonical order: ascending `seq`, stable so
/// equal-`seq` transactions keep their input order.
fn canonical_order(txs: &[Transaction]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..txs.len()).collect();
    order.sort_by_key(|&index| txs[index].seq);
    order
}

fn make_outcome(
    tx: &Transaction,
    success: bool,
    error: Option<TxError>,
    fee_charged: u64,
) -> TxOutcome {
    TxOutcome {
        id: tx.id,
        seq: tx.seq,
        success,
        error,
        fee_charged,
        compute_units: tx.compute_units,
    }
}

/// A pre-check failure: no fee charged and no diff.
fn pre_check_failure(tx: &Transaction, error: TxError) -> (Option<StateDiff>, TxOutcome) {
    (None, make_outcome(tx, false, Some(error), 0))
}

/// Execute one transaction against `state` without mutating it,
/// returning the diff to commit (if any) and the outcome.
///
/// `already_seen` is the caller's duplicate verdict for `tx.id`; this
/// function does not track ids itself. See the module documentation
/// for the exact check order and fee rules. The diff's `read_versions`
/// lists every accessed account present in `state` (fee payer,
/// transfer parties, declared read/write accounts), in sorted account
/// order; absent accounts (such as a destination about to be created)
/// have no version to record. Written accounts carry their pre-commit
/// version (0 for a created account); `State::commit_diff` applies
/// the version bump.
pub fn execute_one(
    tx: &Transaction,
    state: &State,
    already_seen: bool,
) -> (Option<StateDiff>, TxOutcome) {
    execute_one_inner(tx, state, already_seen, true)
}

/// [`execute_one`] with the account-nonce check switchable.
/// `check_nonce == false` is authorized mode (see the module
/// documentation): the nonce comparison is skipped, but the fee is
/// still charged, the payer nonce still incremented, and every other
/// check — duplicate, unknown payer, fee balance, nonce/version
/// overflow, transfer rules — runs in the same order.
fn execute_one_inner(
    tx: &Transaction,
    state: &State,
    already_seen: bool,
    check_nonce: bool,
) -> (Option<StateDiff>, TxOutcome) {
    if already_seen {
        return pre_check_failure(tx, TxError::Duplicate);
    }
    let Some(payer) = state.get(&tx.fee_payer) else {
        return pre_check_failure(tx, TxError::UnknownFeePayer);
    };
    // Only system-owned accounts may pay fees / be debited by
    // synthetic transfers; program-owned lamports
    // move only through that program.
    if payer.owner != [0; 32] {
        return pre_check_failure(tx, TxError::InvalidOwner);
    }
    if check_nonce && tx.nonce != payer.nonce {
        return pre_check_failure(
            tx,
            TxError::InvalidNonce {
                expected: payer.nonce,
                got: tx.nonce,
            },
        );
    }
    if payer.lamports < tx.fee {
        return pre_check_failure(tx, TxError::InsufficientForFee);
    }
    if payer.nonce == u64::MAX || payer.version == u64::MAX {
        // The nonce increment / version bump cannot be represented.
        return pre_check_failure(tx, TxError::Overflow);
    }

    let read_versions: Vec<(AccountId, u64)> = derive_accesses(tx)
        .iter()
        .filter_map(|access| {
            state
                .version_of(&access.account)
                .map(|version| (access.account, version))
        })
        .collect();

    // Fee and nonce apply from here on, whatever the transfers do.
    let mut payer_after = payer.clone();
    payer_after.lamports -= tx.fee;
    payer_after.nonce += 1;

    let mut working: BTreeMap<AccountId, AccountState> = BTreeMap::new();
    working.insert(tx.fee_payer, payer_after.clone());

    match apply_transfers(tx, state, &mut working) {
        Ok(()) => {
            let diff = StateDiff {
                tx_id: tx.id,
                seq: tx.seq,
                read_versions,
                // BTreeMap iteration: writes sorted by account id,
                // each account exactly once.
                writes: working.into_iter().collect(),
                fee_charged: tx.fee,
                success: true,
            };
            (Some(diff), make_outcome(tx, true, None, tx.fee))
        }
        Err(error) => {
            // Roll back every transfer; only fee and nonce remain.
            let diff = StateDiff {
                tx_id: tx.id,
                seq: tx.seq,
                read_versions,
                writes: vec![(tx.fee_payer, payer_after)],
                fee_charged: tx.fee,
                success: false,
            };
            (Some(diff), make_outcome(tx, false, Some(error), tx.fee))
        }
    }
}

/// Apply `tx.transfers` in order to `working`, loading accounts from
/// `state` on first touch. On error the caller discards `working`, so
/// partial application here is never visible.
fn apply_transfers(
    tx: &Transaction,
    state: &State,
    working: &mut BTreeMap<AccountId, AccountState>,
) -> Result<(), TxError> {
    for transfer in &tx.transfers {
        if transfer.lamports == 0 {
            return Err(TxError::ZeroAmount);
        }
        if transfer.from == transfer.to {
            return Err(TxError::SelfTransfer);
        }

        // Source must already exist, in the working copy (touched or
        // created earlier in this transaction) or in state.
        let (from_balance, from_version) = match working.get(&transfer.from) {
            Some(account) => (account.lamports, account.version),
            None => match state.get(&transfer.from) {
                Some(account) => {
                    let loaded = (account.lamports, account.version);
                    working.insert(transfer.from, account.clone());
                    loaded
                }
                None => return Err(TxError::UnknownAccount),
            },
        };
        if working
            .get(&transfer.from)
            .expect("source loaded into working copy")
            .owner
            != [0; 32]
        {
            return Err(TxError::InvalidOwner);
        }
        if from_balance < transfer.lamports {
            return Err(TxError::InsufficientFunds);
        }

        // Destination may be created. Read its balance/version without
        // inserting yet, so a failed check leaves no trace even in
        // the working copy.
        let (to_balance, to_version) = match working.get(&transfer.to) {
            Some(account) => (account.lamports, account.version),
            None => match state.get(&transfer.to) {
                Some(account) => (account.lamports, account.version),
                None => (0, 0),
            },
        };
        let to_after = to_balance
            .checked_add(transfer.lamports)
            .ok_or(TxError::Overflow)?;
        if from_version == u64::MAX || to_version == u64::MAX {
            // Committing would need a version bump past u64::MAX.
            return Err(TxError::Overflow);
        }

        working
            .entry(transfer.to)
            .or_insert_with(|| match state.get(&transfer.to) {
                Some(account) => account.clone(),
                None => AccountState {
                    lamports: 0,
                    owner: [0; 32],
                    data: Vec::new(),
                    nonce: 0,
                    version: 0,
                },
            });
        // from != to was checked above, so these two updates cannot
        // alias the same entry.
        working
            .get_mut(&transfer.from)
            .expect("source loaded into working copy")
            .lamports -= transfer.lamports;
        working
            .get_mut(&transfer.to)
            .expect("destination loaded into working copy")
            .lamports = to_after;
    }
    Ok(())
}

// ---- CPI / PDA transaction execution -----------------------------------
//
// The sBPF module's `CpiEngine` models one invoke (privilege ceiling,
// PDA signer seeds derived under the caller program only, depth limit,
// shared compute pool, snapshot rollback) over its own account map.
// What it cannot do is land that invoke as a transaction in this
// module's versioned [`State`]: fee/nonce handling, duplicate-id
// recording, `read_versions` coverage, owner-write authorization for
// `State::commit_diff_with_owner_writes`, and an independent
// post-invoke account-change verification (the canonical runtime's
// borrow / `check_account_changes` step) all belong to the execution
// layer. That bridge is [`execute_cpi_one`] /
// [`Engine::execute_cpi_tx`].
//
// Semantics, mirroring [`execute_one`] where they overlap:
//
// * Host-configuration errors (depth outside `1..=MAX_CPI_DEPTH`,
//   executor registration rejected) and transaction pre-checks
//   (unknown / non-system fee payer, nonce mismatch, insufficient
//   fee, nonce/version overflow) charge no fee and produce no diff.
// * Past the pre-checks the fee is debited and the payer nonce
//   incremented *before* dispatch, so the callee observes the
//   post-fee balance exactly as in canonical execution. Every later
//   failure — borrow violation, privilege escalation, PDA signer
//   forgery, depth exhaustion, callee error, account-change
//   violation — rolls the invoke back atomically and lands a diff
//   carrying only the fee/nonce change. Compute charged to the
//   shared pool is kept, as canonical compute is consumed by a
//   failed instruction.
// * The callee sees only the caller frame's accounts (seeded from
//   state) plus the fee payer for the fee debit; accounts outside
//   the frame are invisible and cannot be changed. The callee
//   program account must be held by the caller frame read-only and
//   non-signer (canonical CPI requires the program account among
//   the caller's accounts, borrowed read-only as an executable);
//   this tx layer enforces it for the system program too, where the
//   sBPF subset alone does not. The fee payer must be held writable
//   signer. Program accounts may not be passed writable or as
//   signer: signer privilege for a program account is forgery,
//   never a PDA grant. That protection covers every program
//   account this layer can identify — caller, callee, the system
//   program, every known native program, every registered
//   executor (a potential nested callee), and every known sysvar
//   account (clock, rent, recent blockhashes, fees, epoch
//   schedule/rewards, slot hashes/history, stake history, last
//   restart slot, instructions, rewards, and the sysvar owner) —
//   not just the two ends of the top-level invoke, so a
//   callee cannot be handed the system program (or a nested
//   callee's program account) writable and credit or rewrite it.
//   The callee program account must also exist in state, the fee
//   payer may not be a program account, and the caller may not be
//   the system program (it never invokes; a frame claiming it
//   would let signer seeds derive under the system id). Accounts
//   whose executable status this layer cannot know (an
//   unregistered, unknown program account) remain a seam: the
//   account model carries no executable flag. State still narrows
//   it: any sysvar-owner-owned account is protected whether
//   or not its sysvar is modelled, the callee program account
//   must have a program-shaped owner (not system/sysvar/caller/
//   callee/self), and every registered nested executor other than
//   the caller must be handed to the callee read-only in the
//   metas with a program-shaped account in state, so a callee
//   cannot nested-invoke a program it was never handed.
// * Duplicate account metas are privilege-merged before borrowing
//   (canonical merging); the merged union is what the privilege
//   ceiling checks, so splitting signer and writable across two
//   entries for one account cannot smuggle either privilege.
// * PDA signer seeds are derived by the sBPF engine under the
//   caller program's id with the existing canonical
//   `create_program_address` (no hand-rolled crypto here, no bump
//   search: the caller supplies the bump seed). Seeds can mint
//   signer only, never writable, and only for an account the caller
//   frame already holds.
// * After a successful dispatch the bridge independently verifies
//   account changes before building the diff: read-only and program
//   accounts unchanged, no change outside the merged metas (fee
//   payer excepted for the fee itself), owner reassignment only
//   from the system owner, data rewrite / debit of a program-owned
//   account only when its owner program is the callee or a
//   registered executor (the programs that can actually dispatch
//   in this invoke; the caller alone does not authorize, since it
//   does not execute here — a nested invoke back into the caller
//   requires it registered, which puts it in the executor set),
//   owner reassignment / creation under a non-system owner only
//   for a signer meta (canonical assign/create-account; a PDA
//   signer meta counts, with-seed variants are not modelled),
//   recorded in `owner_writes` for the commit, nonce field staying
//   or advancing by one (a created account starts at nonce 0),
//   data within the canonical cap and within the canonical
//   per-instruction growth bound (`MAX_PERMITTED_DATA_INCREASE`,
//   netted over the nesting levels this invoke could contain;
//   creation / allocate from an absent or empty system account is
//   exempt, as canonical create/allocate may size an account in
//   one instruction), system-owned data staying zeroed or
//   nonce-sized, and lamports conserved except the fee. A
//   writable account whose local version cannot be bumped
//   (`u64::MAX`) is rejected before dispatch with the fee charged,
//   instead of producing a diff that only fails at commit with no
//   fee and no id consumed. A
//   violation discards the whole invoke (fee-only diff), so a buggy
//   or hostile executor cannot land a change the checks forbid even
//   if the engine's structural checks missed it. A failed dispatch
//   is likewise verified to have left the seeded map untouched.
// * Return data is surfaced on [`CpiTxExecution`] (setter program
//   id plus bytes, at most the canonical `MAX_RETURN_DATA`): the
//   slot is cleared before dispatch by the engine, a nested
//   setter's data stands unless an outer frame overwrites or
//   clears it, setting empty data stamps the setter with length
//   zero (distinct from no return data), and a failed or rejected
//   invoke surfaces none. The bridge independently verifies the
//   setter actually dispatched in this invoke (callee or a
//   registered nested executor, never the system program) and
//   that the outcome's `(setter, length)` agrees with the bytes;
//   a mismatch discards the invoke like any other account-change
//   violation. A sysvar account likewise never invokes and can
//   never be registered as an executor here (host configuration,
//   no fee), exactly as for the system program caller.
// * Limits, stated plainly: this is one top-level invoke per
//   transaction (no multi-instruction transaction composition);
//   executors are host-registered model /
//   native-adapter functions, not interpreted sBPF callees (the
//   system program executes for real); a created zero-lamport
//   account carrying data or a non-system owner cannot be
//   represented in the diff model (zero writes purge) and is
//   rejected rather than silently dropped; data changes to
//   system-owned accounts cannot be attributed to a specific
//   program at this layer and are accepted as the engine produced
//   them (system-program allocate/assign is the canonical path).

/// How an account is borrowed for one invoke: shared (read-only) or
/// exclusive (writable), as in the canonical runtime's account
/// borrowing. An executable program account is borrowed shared for
/// the whole invoke, which is what makes passing it writable a
/// borrow conflict rather than a privilege the caller can grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BorrowKind {
    Shared,
    Exclusive,
}

/// Borrow ledger for one invoke. Re-borrowing with the same kind is
/// a refcounted no-op (duplicate metas, program account also listed
/// read-only); upgrading shared to exclusive, or taking a shared
/// borrow of an exclusively held account, is a violation. The
/// ledger is deliberately independent of the sBPF engine's
/// privilege ceiling: the ceiling compares against the caller
/// frame, the ledger compares borrows within the invoke itself.
#[derive(Debug, Default)]
pub struct AccountBorrowLedger {
    held: BTreeMap<AccountId, (BorrowKind, usize)>,
}

impl AccountBorrowLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Borrow `account` as `kind` for the rest of the invoke.
    pub fn acquire(&mut self, account: AccountId, kind: BorrowKind) -> Result<(), CpiExecError> {
        match self.held.get_mut(&account) {
            None => {
                self.held.insert(account, (kind, 1));
                Ok(())
            }
            Some((held_kind, refs)) if *held_kind == kind => {
                *refs = refs.saturating_add(1);
                Ok(())
            }
            Some(_) => Err(CpiExecError::BorrowViolation {
                account,
                reason: "account already borrowed with a conflicting kind",
            }),
        }
    }

    /// Release one borrow of `account`; releasing an unheld account
    /// is a no-op. The bridge holds every borrow until the invoke
    /// ends (canonical borrows span the callee's execution); this
    /// exists for hosts modelling nested borrow scopes.
    pub fn release(&mut self, account: &AccountId) {
        if let Some((_, refs)) = self.held.get_mut(account) {
            *refs = refs.saturating_sub(1);
            if *refs == 0 {
                self.held.remove(account);
            }
        }
    }

    /// Current borrow kind for `account`, if held.
    pub fn kind_of(&self, account: &AccountId) -> Option<BorrowKind> {
        self.held.get(account).map(|(kind, _)| *kind)
    }
}

/// Why a CPI transaction did not execute its invoke. The variant
/// says whether a fee was charged: `PreCheck` and `HostConfig`
/// never charge and produce no diff; `Cpi`, `BorrowViolation`, and
/// `AccountChangeViolation` land the fee-only rollback diff.
/// `CommitRejected` means the produced diff failed state validation
/// at commit (state unchanged, id not consumed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpiExecError {
    /// Transaction pre-check failure, same rules as [`execute_one`]
    /// (including `Duplicate` from [`Engine::execute_cpi_tx`]).
    PreCheck(TxError),
    /// Host supplied an unusable configuration (depth bound,
    /// executor registration, oversized seeded account). Not the
    /// guest's fault; no fee.
    HostConfig(SbpfError),
    /// The sBPF CPI engine rejected or failed the invoke:
    /// privilege escalation, account not in caller, PDA signer
    /// seeds deriving an on-curve or non-held address, depth
    /// exceeded, compute budget, callee error, and so on.
    Cpi(SbpfError),
    /// Account-borrowing rule violated at this layer (program
    /// account writable/signer or absent from the caller frame,
    /// fee payer not writable signer in the frame, conflicting
    /// borrows).
    BorrowViolation {
        account: AccountId,
        reason: &'static str,
    },
    /// Post-invoke account-change verification failed; the whole
    /// invoke was discarded.
    AccountChangeViolation {
        account: AccountId,
        reason: &'static str,
    },
    /// The diff failed `State` validation at commit time.
    CommitRejected(String),
}

/// One CPI transaction: a single top-level invoke from `caller`
/// (the host-trusted privilege ceiling; guest input never defines
/// it) plus the transaction fields [`execute_one`] would check.
/// `executors` are host-registered callees for non-system programs;
/// the system program always executes for real. `max_depth` is the
/// nested-CPI bound, `1..=MAX_CPI_DEPTH` (canonical stack depth:
/// top-level instruction plus that many CPI levels).
pub struct CpiTxRequest<'a> {
    pub tx_id: TxId,
    pub seq: u64,
    pub fee_payer: AccountId,
    pub fee: u64,
    pub nonce: u64,
    pub caller: &'a CpiFrame,
    pub instruction: &'a CpiInstruction,
    pub signer_seeds: &'a CpiSignerSeeds,
    pub executors: &'a [(AccountId, CpiExecutorFn)],
    pub max_depth: usize,
}

/// Result of [`execute_cpi_one`]: the diff to commit (if any), the
/// owner-write authorizations that commit needs, and the invoke
/// outcome. A fee-only rollback diff has `result` as `Err` and
/// still lands (fee charged, id consumed) when committed.
pub struct CpiTxExecution {
    pub diff: Option<StateDiff>,
    pub owner_writes: Vec<(AccountId, AccountId)>,
    pub result: Result<CpiOutcome, CpiExecError>,
    /// Return data left by the invoke: `(setter program id, bytes)`.
    /// `Some` only on a successful invoke whose callee (or a nested
    /// executor it did not overwrite/clear) set return data; empty
    /// bytes mean the setter explicitly set empty data. Always
    /// `None` on failure, rollback, pre-check, and host-config
    /// outcomes, so stale return data can never be observed.
    pub return_data: Option<(AccountId, Vec<u8>)>,
}

/// Canonical `MAX_PERMITTED_DATA_INCREASE`: account data may grow
/// by at most this many bytes per instruction (realloc bound).
/// The bridge verifies the net change of one top-level invoke, so
/// it applies this bound times the number of instruction levels
/// the invoke could contain; per-level enforcement inside nested
/// dispatch remains the engine's / executor's seam.
pub const MAX_PERMITTED_DATA_INCREASE: usize = 10 * 1024;

/// Instructions sysvar account id (base58
/// `Sysvar1nstructions1111111111111111111111111`). Not defined by
/// the sBPF module's sysvar inventory; defined here because the
/// borrow rules must protect it exactly like the modelled sysvars
/// (handing it writable is the classic instruction-introspection
/// forgery shape).
pub const INSTRUCTIONS_SYSVAR_ID: AccountId = [
    6, 167, 213, 23, 24, 123, 209, 102, 53, 218, 212, 4, 85, 253, 194, 192, 193, 36, 198, 143, 33,
    86, 117, 165, 219, 186, 203, 95, 8, 0, 0, 0,
];
/// SlotHistory sysvar account id (base58
/// `SysvarS1otHistory11111111111111111111111111`).
pub const SLOT_HISTORY_SYSVAR_ID: AccountId = [
    6, 167, 213, 23, 25, 47, 10, 175, 200, 117, 226, 225, 132, 87, 124, 80, 105, 207, 200, 70, 73,
    227, 235, 146, 120, 47, 149, 141, 72, 0, 0, 0,
];
/// Rewards sysvar account id (base58
/// `SysvarRewards111111111111111111111111111111`, deprecated but
/// still a sysvar account, never a writable/signer grant).
pub const REWARDS_SYSVAR_ID: AccountId = [
    6, 167, 213, 23, 25, 44, 97, 55, 206, 224, 146, 217, 182, 146, 62, 225, 204, 214, 25, 3, 250,
    130, 184, 161, 97, 145, 87, 141, 128, 0, 0, 0,
];

/// Every sysvar account id this layer knows: the sBPF module's
/// inventory plus the three above and the sysvar owner account.
/// A sysvar never invokes, is never an executor, and is borrowed
/// shared (never writable, never signer) in every invoke.
fn is_known_sysvar_account(id: &AccountId) -> bool {
    *id == crate::system_program::RECENT_BLOCKHASHES_SYSVAR_ID
        || *id == crate::rent_sysvar::RENT_SYSVAR_ID
        || *id == crate::rent_sysvar::CLOCK_SYSVAR_ID
        || *id == crate::rent_sysvar::SYSVAR_OWNER_ID
        || *id == crate::sbpf::FEES_SYSVAR_ID
        || *id == crate::sbpf::EPOCH_SCHEDULE_SYSVAR_ID
        || *id == crate::sbpf::LAST_RESTART_SLOT_SYSVAR_ID
        || *id == crate::sbpf::EPOCH_REWARDS_SYSVAR_ID
        || *id == crate::sbpf::SLOT_HASHES_SYSVAR_ID
        || *id == crate::sbpf::STAKE_HISTORY_SYSVAR_ID
        || *id == INSTRUCTIONS_SYSVAR_ID
        || *id == SLOT_HISTORY_SYSVAR_ID
        || *id == REWARDS_SYSVAR_ID
}

/// Whether `id` is an account this layer must treat as an
/// executable program account or sysvar: borrowed shared for the
/// invoke, never writable, never signer. Covers the caller and
/// callee, the system program and every known native program
/// (via the sBPF module's native inventory), every registered
/// executor (a potential nested callee), and the modelled
/// sysvars. An unknown, unregistered program account cannot be
/// identified here because the account model has no executable
/// flag; that is a stated seam, not a grant.
fn is_protected_program_account(
    id: &AccountId,
    caller_program: &AccountId,
    callee: &AccountId,
    executors: &[(AccountId, CpiExecutorFn)],
) -> bool {
    *id == *caller_program
        || *id == *callee
        || crate::sbpf::cpi_native_callee_label(id).is_some()
        || executors.iter().any(|(program, _)| program == id)
        || is_known_sysvar_account(id)
}

/// State-aware protection: in addition to the id-based set
/// above, any account in state owned by the sysvar owner is a
/// sysvar account, modelled or not — canonical sysvars are never
/// writable or signer, and an unmodelled sysvar id must not become
/// a credit/rewrite target just because this layer has no name for
/// it. Loader-owned accounts are deliberately not protected by
/// owner alone: programdata/buffer accounts share the loader owner
/// with executable program accounts and are canonically writable,
/// and the account model carries no executable flag to tell them
/// apart (stated seam).
fn is_state_protected_account(
    state: &State,
    id: &AccountId,
    caller_program: &AccountId,
    callee: &AccountId,
    executors: &[(AccountId, CpiExecutorFn)],
) -> bool {
    is_protected_program_account(id, caller_program, callee, executors)
        || state
            .get(id)
            .is_some_and(|account| account.owner == crate::rent_sysvar::SYSVAR_OWNER_ID)
}

/// Whether the account in state at `id` can be the program account
/// of a program that dispatches in this invoke. Canonical
/// program accounts are loader-owned (native programs native-loader
/// owned, the system program system-owned); this layer cannot
/// require a specific loader id (the model has no executable flag
/// and host fixtures stand a loader in), but it can reject shapes
/// that are never a program account: absent from state, a
/// system-owned wallet, a sysvar account, or an account owned by
/// the caller, the callee, or itself. Dispatching into such an
/// account would let a model executor run "as" a wallet/sysvar id
/// and stamp nested invokes and return data under it.
fn program_account_shape_ok(
    state: &State,
    id: &AccountId,
    caller_program: &AccountId,
    callee: &AccountId,
) -> bool {
    let Some(account) = state.get(id) else {
        return false;
    };
    if *id == crate::system_program::SYSTEM_PROGRAM_ID {
        return account.owner == crate::system_program::SYSTEM_PROGRAM_ID;
    }
    account.owner != crate::system_program::SYSTEM_PROGRAM_ID
        && account.owner != crate::rent_sysvar::SYSVAR_OWNER_ID
        && account.owner != *caller_program
        && account.owner != *callee
        && account.owner != *id
}

fn cpi_no_diff(result: Result<CpiOutcome, CpiExecError>) -> CpiTxExecution {
    CpiTxExecution {
        diff: None,
        owner_writes: Vec::new(),
        result,
        return_data: None,
    }
}

/// Logical account equality for change detection: the local
/// `version` concurrency token is excluded (the engine bumps it on
/// checked writes; a touch that changes nothing logical must not
/// become a diff write).
fn same_logical_account(
    a: Option<&crate::system_program::Account>,
    b: Option<&AccountState>,
) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            x.lamports == y.lamports && x.owner == y.owner && x.data == y.data && x.nonce == y.nonce
        }
        _ => false,
    }
}

/// Execute one CPI transaction against `state` without mutating it,
/// returning the diff to commit. See the section documentation for
/// the exact check order, fee, borrowing, and rollback rules.
/// `budget` is the shared compute pool for the caller and every
/// nested invoke; charges are kept on failure.
pub fn execute_cpi_one(
    state: &State,
    request: &CpiTxRequest<'_>,
    budget: &mut SharedComputeBudget,
) -> CpiTxExecution {
    // Host configuration first: an unusable engine is not the
    // guest's fault and must not charge a fee.
    let mut engine = match CpiEngine::new(BTreeMap::new(), request.max_depth) {
        Ok(engine) => engine,
        Err(error) => return cpi_no_diff(Err(CpiExecError::HostConfig(error))),
    };
    for (program_id, executor) in request.executors {
        // A sysvar account never executes: registering one as a
        // model executor would let a callee dispatch "into" the
        // clock/rent/instructions account and stamp return data or
        // nested invokes under its id. The engine's registration
        // rejects system/native ids; sysvars are this layer's
        // inventory, so they are rejected here.
        if is_known_sysvar_account(program_id) {
            return cpi_no_diff(Err(CpiExecError::HostConfig(
                SbpfError::CpiMalformedInstruction("executor program is a sysvar account"),
            )));
        }
        if let Err(error) = engine.register_executor(*program_id, *executor) {
            return cpi_no_diff(Err(CpiExecError::HostConfig(error)));
        }
    }
    // The system program never invokes: a caller frame claiming it
    // is host misconfiguration, and accepting it would let signer
    // seeds derive (and sign) under the system program id.
    if request.caller.program_id() == crate::system_program::SYSTEM_PROGRAM_ID {
        return cpi_no_diff(Err(CpiExecError::HostConfig(
            SbpfError::CpiMalformedInstruction("caller program is the system program"),
        )));
    }
    // Same rule for a sysvar caller: sysvars never invoke, and a
    // frame claiming one would let signer seeds derive (and sign)
    // under the sysvar account id.
    if is_known_sysvar_account(&request.caller.program_id()) {
        return cpi_no_diff(Err(CpiExecError::HostConfig(
            SbpfError::CpiMalformedInstruction("caller program is a sysvar account"),
        )));
    }

    // Transaction pre-checks, identical to execute_one_inner.
    let Some(payer) = state.get(&request.fee_payer) else {
        return cpi_no_diff(Err(CpiExecError::PreCheck(TxError::UnknownFeePayer)));
    };
    if payer.owner != [0; 32] {
        return cpi_no_diff(Err(CpiExecError::PreCheck(TxError::InvalidOwner)));
    }
    if request.nonce != payer.nonce {
        return cpi_no_diff(Err(CpiExecError::PreCheck(TxError::InvalidNonce {
            expected: payer.nonce,
            got: request.nonce,
        })));
    }
    if payer.lamports < request.fee {
        return cpi_no_diff(Err(CpiExecError::PreCheck(TxError::InsufficientForFee)));
    }
    if payer.nonce == u64::MAX || payer.version == u64::MAX {
        return cpi_no_diff(Err(CpiExecError::PreCheck(TxError::Overflow)));
    }

    // read_versions covers every frame account present in state
    // plus the fee payer, sorted and deduplicated, so any write
    // the invoke produces to an existing account is covered.
    let mut read_versions: Vec<(AccountId, u64)> = Vec::new();
    {
        let mut covered: BTreeMap<AccountId, u64> = BTreeMap::new();
        for meta in request.caller.accounts() {
            if let Some(version) = state.version_of(&meta.id) {
                covered.insert(meta.id, version);
            }
        }
        covered.insert(request.fee_payer, payer.version);
        read_versions.extend(covered);
    }

    // Fee and nonce apply from here on, whatever the invoke does.
    let mut payer_after = payer.clone();
    payer_after.lamports -= request.fee;
    payer_after.nonce += 1;
    let fee_only_diff = |success: bool| StateDiff {
        tx_id: request.tx_id,
        seq: request.seq,
        read_versions: read_versions.clone(),
        writes: vec![(request.fee_payer, payer_after.clone())],
        fee_charged: request.fee,
        success,
    };
    let rolled_back = |error: CpiExecError| CpiTxExecution {
        diff: Some(fee_only_diff(false)),
        owner_writes: Vec::new(),
        result: Err(error),
        return_data: None,
    };

    // Seed the engine with exactly what the callee may see: caller
    // frame accounts present in state, plus the fee payer, with the
    // fee already debited and nonce already incremented.
    let mut seeded: BTreeMap<AccountId, crate::system_program::Account> = BTreeMap::new();
    for meta in request.caller.accounts() {
        if let Some(account) = state.get(&meta.id) {
            seeded
                .entry(meta.id)
                .or_insert_with(|| crate::system_program::Account {
                    lamports: account.lamports,
                    owner: account.owner,
                    data: account.data.clone(),
                    nonce: account.nonce,
                    version: account.version,
                });
        }
    }
    seeded.insert(
        request.fee_payer,
        crate::system_program::Account {
            lamports: payer_after.lamports,
            owner: payer_after.owner,
            data: payer_after.data.clone(),
            nonce: payer_after.nonce,
            version: payer_after.version,
        },
    );
    for (id, account) in &seeded {
        if let Err(error) = engine.insert_account(*id, account.clone()) {
            return cpi_no_diff(Err(CpiExecError::HostConfig(error)));
        }
    }

    // Borrowing rules at this layer, before dispatch. Merged metas
    // (privilege union per account, first-occurrence order) are the
    // borrow set; the engine re-derives the same merge for its
    // privilege-ceiling check.
    let callee = request.instruction.program_id();
    let caller_program = request.caller.program_id();
    let mut merged: Vec<crate::system_program::AccountMeta> = Vec::new();
    for meta in request.instruction.accounts() {
        match merged.iter_mut().find(|m| m.id == meta.id) {
            Some(existing) => {
                existing.is_signer |= meta.is_signer;
                existing.is_writable |= meta.is_writable;
            }
            None => merged.push(*meta),
        }
    }
    let frame_meta = |id: &AccountId| {
        request
            .caller
            .accounts()
            .iter()
            .find(|m| m.id == *id)
            .copied()
    };
    // The fee payer is a regular account, never a program account:
    // debiting the fee from the caller/callee program account (or
    // any identified program/sysvar account) is forgery, however
    // the frame holds it.
    if is_state_protected_account(
        state,
        &request.fee_payer,
        &caller_program,
        &callee,
        request.executors,
    ) {
        return rolled_back(CpiExecError::BorrowViolation {
            account: request.fee_payer,
            reason: "fee payer is a program or sysvar account",
        });
    }
    // Fee payer is writable signer in every canonical transaction;
    // a frame holding it otherwise cannot authorize the fee debit
    // this layer already applied.
    match frame_meta(&request.fee_payer) {
        Some(meta) if meta.is_signer && meta.is_writable => {}
        _ => {
            return rolled_back(CpiExecError::BorrowViolation {
                account: request.fee_payer,
                reason: "fee payer not held writable signer in caller frame",
            });
        }
    }
    // Callee program account: held by the caller frame, read-only,
    // non-signer. Absence is the canonical missing-program-account
    // failure; writable/signer is executable-account forgery.
    match frame_meta(&callee) {
        None => {
            return rolled_back(CpiExecError::BorrowViolation {
                account: callee,
                reason: "callee program account not in caller frame",
            });
        }
        Some(meta) if meta.is_writable || meta.is_signer => {
            return rolled_back(CpiExecError::BorrowViolation {
                account: callee,
                reason: "callee program account held writable or signer in caller frame",
            });
        }
        Some(_) => {}
    }
    // The callee program account must exist in state: dispatching
    // to a program with no program account is the canonical
    // missing-program failure, not a model-executor success.
    if state.get(&callee).is_none() {
        return rolled_back(CpiExecError::BorrowViolation {
            account: callee,
            reason: "callee program account absent from state",
        });
    }
    // Present is not enough: a system-owned wallet, a sysvar
    // account, or a caller/callee/self-owned data account at the
    // callee id is not a program account, and dispatching into it
    // would run the executor under a forged program identity.
    if !program_account_shape_ok(state, &callee, &caller_program, &callee) {
        return rolled_back(CpiExecError::BorrowViolation {
            account: callee,
            reason: "callee program account has a non-program owner",
        });
    }
    let mut ledger = AccountBorrowLedger::new();
    // Executable program accounts are borrowed shared for the
    // invoke; passing one writable then conflicts in the ledger,
    // and passing one as signer is rejected outright (no PDA seed
    // set can sign for a program account: seeds derive under the
    // caller, and a program id is not its own PDA in any frame
    // this layer accepts). Every identified program/sysvar
    // account gets the shared borrow, so the system program, a
    // known native, or a registered nested callee handed to this
    // callee writable or as signer is rejected exactly like the
    // caller/callee program accounts.
    for program in [caller_program, callee] {
        if let Err(error) = ledger.acquire(program, BorrowKind::Shared) {
            return rolled_back(error);
        }
    }
    for meta in &merged {
        if is_state_protected_account(state, &meta.id, &caller_program, &callee, request.executors)
        {
            if meta.is_signer {
                return rolled_back(CpiExecError::BorrowViolation {
                    account: meta.id,
                    reason: "program or sysvar account passed as signer",
                });
            }
            if let Err(error) = ledger.acquire(meta.id, BorrowKind::Shared) {
                return rolled_back(error);
            }
            if meta.is_writable {
                return rolled_back(CpiExecError::BorrowViolation {
                    account: meta.id,
                    reason: "program or sysvar account passed writable",
                });
            }
            continue;
        }
        // A writable account whose local version cannot be bumped
        // can never land in a diff; reject before dispatch (fee
        // charged, no compute) instead of failing only at commit.
        if meta.is_writable
            && state
                .get(&meta.id)
                .is_some_and(|account| account.version == u64::MAX)
        {
            return rolled_back(CpiExecError::AccountChangeViolation {
                account: meta.id,
                reason: "writable account version cannot be bumped",
            });
        }
        let kind = if meta.is_writable {
            BorrowKind::Exclusive
        } else {
            BorrowKind::Shared
        };
        if let Err(error) = ledger.acquire(meta.id, kind) {
            return rolled_back(error);
        }
    }

    // Registered nested callees: registration declares a
    // program dispatchable in this invoke and authorizes its owner
    // writes, so every registered executor other than the caller
    // (whose program account may be absent; it is the running
    // program, a stated seam) and the callee (checked above) must
    // be handed to the callee read-only non-signer in the merged
    // metas — the nested analogue of the callee-in-caller-frame
    // rule, since the callee frame is exactly the merged metas —
    // and must have a program-shaped account in state. Without
    // this, a callee could nested-invoke a program whose account
    // it was never handed (or that does not exist) and debit that
    // program's vaults, which canonical CPI cannot do. The merged
    // loop above already rejected writable/signer handing, so
    // presence here means read-only non-signer.
    for (program, _) in request.executors {
        if *program == caller_program || *program == callee {
            continue;
        }
        if !merged.iter().any(|meta| meta.id == *program) {
            return rolled_back(CpiExecError::BorrowViolation {
                account: *program,
                reason: "registered nested callee program account not handed to callee",
            });
        }
        if !program_account_shape_ok(state, program, &caller_program, &callee) {
            return rolled_back(CpiExecError::BorrowViolation {
                account: *program,
                reason: "registered nested callee program account absent or non-program owner",
            });
        }
    }

    let outcome = match engine.invoke_signed(
        request.caller,
        request.instruction,
        request.signer_seeds,
        budget,
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            // Rollback atomicity, verified not assumed: a failed
            // dispatch must leave the seeded map logically
            // untouched and create nothing. If it did not, the
            // changes are still discarded (fee-only diff) and the
            // violation is reported instead of the callee error.
            for (id, before) in &seeded {
                let before_state = AccountState {
                    lamports: before.lamports,
                    owner: before.owner,
                    data: before.data.clone(),
                    nonce: before.nonce,
                    version: before.version,
                };
                if !same_logical_account(engine.account(id), Some(&before_state)) {
                    return rolled_back(CpiExecError::AccountChangeViolation {
                        account: *id,
                        reason: "failed invoke left account changed (rollback breach)",
                    });
                }
            }
            if let Some((id, _)) = engine
                .accounts()
                .iter()
                .find(|(id, _)| !seeded.contains_key(*id))
            {
                return rolled_back(CpiExecError::AccountChangeViolation {
                    account: *id,
                    reason: "failed invoke created an account (rollback breach)",
                });
            }
            return rolled_back(CpiExecError::Cpi(error));
        }
    };

    // Independent post-invoke account-change verification.
    // Owner programs that can actually dispatch in this invoke:
    // the callee, plus registered executors as nested callees.
    // The caller does not execute here, so caller ownership alone
    // authorizes nothing (a nested invoke back into the caller
    // needs it registered, which puts it in the executor set).
    let mut owner_programs: Vec<AccountId> = vec![callee];
    owner_programs.extend(request.executors.iter().map(|(id, _)| *id));
    // Net data-growth bound over every instruction level this
    // invoke could contain (top-level callee plus nested levels).
    let data_growth_bound =
        MAX_PERMITTED_DATA_INCREASE.saturating_mul(request.max_depth.saturating_add(1));
    let mut owner_writes: Vec<(AccountId, AccountId)> = Vec::new();
    let mut writes: Vec<(AccountId, AccountState)> = Vec::new();
    let mut lamport_delta: i128 = 0;
    let mut all_ids: std::collections::BTreeSet<AccountId> = seeded.keys().copied().collect();
    all_ids.extend(engine.accounts().keys().copied());
    for id in &all_ids {
        let before = state.get(id);
        let seeded_account = seeded.get(id);
        let after = engine.account(id);
        let meta = merged.iter().find(|m| m.id == *id);
        let changed_from_seeded = !same_logical_account(
            after,
            seeded_account
                .map(|a| AccountState {
                    lamports: a.lamports,
                    owner: a.owner,
                    data: a.data.clone(),
                    nonce: a.nonce,
                    version: a.version,
                })
                .as_ref(),
        );
        if changed_from_seeded {
            // Only merged metas may change; the fee payer's seeded
            // entry already carries the fee, so any further payer
            // change also needs a writable meta.
            match meta {
                None => {
                    return rolled_back(CpiExecError::AccountChangeViolation {
                        account: *id,
                        reason: "account changed outside the invoke metas",
                    });
                }
                Some(meta) if !meta.is_writable => {
                    return rolled_back(CpiExecError::AccountChangeViolation {
                        account: *id,
                        reason: "read-only account changed during invoke",
                    });
                }
                Some(_) => {}
            }
            if is_state_protected_account(state, id, &caller_program, &callee, request.executors) {
                return rolled_back(CpiExecError::AccountChangeViolation {
                    account: *id,
                    reason: "program or sysvar account changed during invoke",
                });
            }
        }
        if let Some(after) = after
            && after.data.len() > crate::state::MAX_ACCOUNT_DATA_BYTES
        {
            return rolled_back(CpiExecError::AccountChangeViolation {
                account: *id,
                reason: "account data over canonical maximum",
            });
        }
        // Data growth (canonical realloc bound, netted over the
        // nesting levels). Creation and allocate from an absent or
        // empty system account may size an account in one
        // instruction and are exempt; growth of any other existing
        // account is not. A zeroed but non-empty system account is
        // not exempt: canonical allocate requires an empty
        // account, so assign-then-grow past the bound in one invoke
        // has no canonical producer.
        if let (Some(before), Some(after)) = (before, after) {
            let create_or_allocate_shape = before.owner == [0; 32] && before.data.is_empty();
            if !create_or_allocate_shape
                && after.data.len() > before.data.len().saturating_add(data_growth_bound)
            {
                return rolled_back(CpiExecError::AccountChangeViolation {
                    account: *id,
                    reason: "account data grew past the permitted increase",
                });
            }
        }
        // System-owned data is zeroed (allocate/create) or
        // nonce-sized (durable-nonce state); a data change landing
        // any other non-zero system-owned payload has no canonical
        // producer at this layer.
        if changed_from_seeded
            && let Some(after) = after
            && after.owner == [0; 32]
            && seeded_account.is_none_or(|seeded| seeded.data != after.data)
            && after.data.len() != crate::system_program::NONCE_STATE_SIZE
            && after.data.iter().any(|byte| *byte != 0)
        {
            return rolled_back(CpiExecError::AccountChangeViolation {
                account: *id,
                reason: "system-owned account data is neither zeroed nor nonce state",
            });
        }
        // A created account starts at nonce 0; anything else would
        // only fail at commit, with no fee and no id consumed.
        if before.is_none()
            && let Some(after) = after
            && after.nonce != 0
        {
            return rolled_back(CpiExecError::AccountChangeViolation {
                account: *id,
                reason: "created account nonce is not zero",
            });
        }
        // Owner assignment requires the account's own signature
        // (canonical assign / create-account; a PDA signer meta
        // counts, since the merged meta is what dispatch saw).
        // Reassigning a system-owned account, or creating an
        // account directly under a non-system owner, without a
        // signer meta has no canonical producer: a buggy or
        // hostile executor must not land it even if the engine's
        // structural checks missed it. (With-seed system variants,
        // where a base account signs instead, are not modelled by
        // the system program subset and cannot produce this shape.)
        let owner_assigned = match (before, after) {
            (Some(before), Some(after)) => before.owner == [0; 32] && after.owner != before.owner,
            (None, Some(after)) => after.owner != [0; 32],
            _ => false,
        };
        if owner_assigned && !meta.is_some_and(|meta| meta.is_signer) {
            return rolled_back(CpiExecError::AccountChangeViolation {
                account: *id,
                reason: "owner assigned without the account signing",
            });
        }
        if let (Some(before), Some(after)) = (before, after) {
            if after.owner != before.owner && before.owner != [0; 32] {
                return rolled_back(CpiExecError::AccountChangeViolation {
                    account: *id,
                    reason: "owner reassigned from a non-system owner",
                });
            }
            // Nonce field: payer already advanced in the seeded
            // entry; every account may stay or advance by one.
            let nonce_before = seeded_account.map_or(before.nonce, |a| a.nonce);
            if after.nonce != nonce_before && nonce_before.checked_add(1) != Some(after.nonce) {
                return rolled_back(CpiExecError::AccountChangeViolation {
                    account: *id,
                    reason: "account nonce moved other than by one",
                });
            }
            if before.owner != [0; 32]
                && (after.data != before.data || after.lamports < before.lamports)
            {
                if !owner_programs.contains(&before.owner) {
                    return rolled_back(CpiExecError::AccountChangeViolation {
                        account: *id,
                        reason: "program-owned account debited or rewritten by a non-owner",
                    });
                }
                owner_writes.push((*id, before.owner));
            }
        }
        if before.is_none()
            && let Some(after) = after
            && after.lamports == 0
            && (after.owner != [0; 32] || !after.data.is_empty())
        {
            return rolled_back(CpiExecError::AccountChangeViolation {
                account: *id,
                reason: "created zero-lamport account cannot be represented in a diff",
            });
        }
        // Build the write set against original state.
        let before_lamports = before.map_or(0, |a| a.lamports);
        let after_lamports = after.map_or(0, |a| a.lamports);
        lamport_delta += i128::from(after_lamports) - i128::from(before_lamports);
        let logically_changed = !same_logical_account(after, before);
        if logically_changed {
            match after {
                Some(after) => writes.push((
                    *id,
                    AccountState {
                        lamports: after.lamports,
                        owner: after.owner,
                        data: after.data.clone(),
                        nonce: after.nonce,
                        version: after.version,
                    },
                )),
                None => {
                    // Purged (drained writable account): a
                    // zero-lamport write; owner-write authorization
                    // for a program-owned purge was recorded above
                    // only when the account still exists, so record
                    // it here under the same owner rule.
                    let before = before.expect("absent-after implies present-before here");
                    if before.owner != [0; 32] {
                        if !owner_programs.contains(&before.owner) {
                            return rolled_back(CpiExecError::AccountChangeViolation {
                                account: *id,
                                reason: "program-owned account purged by a non-owner",
                            });
                        }
                        owner_writes.push((*id, before.owner));
                    }
                    writes.push((
                        *id,
                        AccountState {
                            lamports: 0,
                            owner: before.owner,
                            data: before.data.clone(),
                            nonce: before.nonce,
                            version: before.version,
                        },
                    ));
                }
            }
        }
    }
    if lamport_delta != -i128::from(request.fee) {
        return rolled_back(CpiExecError::AccountChangeViolation {
            account: request.fee_payer,
            reason: "lamports not conserved except the fee",
        });
    }
    // Return-data verification, independent of the engine: the
    // setter must be a program that actually dispatched in this
    // invoke (the callee or a registered nested executor; the
    // system program never sets return data), the bytes must fit
    // the canonical cap, and the outcome's `(setter, length)` must
    // agree with the slot. Anything else is a forged or stale
    // return-data stamp and discards the whole invoke.
    let return_data = match engine.return_data() {
        None => {
            if outcome.return_data.is_some() {
                return rolled_back(CpiExecError::AccountChangeViolation {
                    account: callee,
                    reason: "outcome claims return data the slot does not hold",
                });
            }
            None
        }
        Some((setter, data)) => {
            let setter = *setter;
            if setter == crate::system_program::SYSTEM_PROGRAM_ID
                || !owner_programs.contains(&setter)
                || data.len() > crate::sbpf::MAX_RETURN_DATA
                || outcome.return_data != Some((setter, data.len()))
            {
                return rolled_back(CpiExecError::AccountChangeViolation {
                    account: setter,
                    reason: "return data setter did not dispatch in this invoke",
                });
            }
            Some((setter, data.to_vec()))
        }
    };
    owner_writes.sort_unstable();
    owner_writes.dedup();
    CpiTxExecution {
        diff: Some(StateDiff {
            tx_id: request.tx_id,
            seq: request.seq,
            read_versions,
            writes,
            fee_charged: request.fee,
            success: true,
        }),
        owner_writes,
        result: Ok(outcome),
        return_data,
    }
}

impl Engine {
    /// Execute one CPI transaction and commit it: duplicate-id
    /// rejection and seen recording exactly as in
    /// [`Engine::execute_batch`] (a landed fee-only rollback diff
    /// consumes the id; a pre-check or host-config failure does
    /// not), commit through `commit_diff_with_owner_writes` with
    /// the authorizations [`execute_cpi_one`] verified. Returns
    /// the invoke outcome or the failure; on `Err` with a landed
    /// diff the fee was charged and the invoke fully rolled back.
    pub fn execute_cpi_tx(
        &mut self,
        request: &CpiTxRequest<'_>,
        budget: &mut SharedComputeBudget,
    ) -> Result<CpiOutcome, CpiExecError> {
        self.execute_cpi_tx_with_return_data(request, budget)
            .map(|(outcome, _return_data)| outcome)
    }

    /// [`Engine::execute_cpi_tx`] also surfacing the invoke's
    /// verified return data (`(setter program id, bytes)`; see
    /// [`CpiTxExecution::return_data`]). On `Err` no return data is
    /// surfaced, whatever the callee set before failing.
    pub fn execute_cpi_tx_with_return_data(
        &mut self,
        request: &CpiTxRequest<'_>,
        budget: &mut SharedComputeBudget,
    ) -> Result<(CpiOutcome, Option<(AccountId, Vec<u8>)>), CpiExecError> {
        if self.contains_seen(&request.tx_id) || !self.can_record_seen() {
            return Err(CpiExecError::PreCheck(TxError::Duplicate));
        }
        let execution = execute_cpi_one(&self.state, request, budget);
        if let Some(diff) = execution.diff {
            self.state
                .commit_diff_with_owner_writes(diff, &execution.owner_writes)
                .map_err(CpiExecError::CommitRejected)?;
            let recorded_duplicate = self.record_seen(request.tx_id);
            debug_assert!(!recorded_duplicate, "slot reserved by can_record_seen");
        }
        execution
            .result
            .map(|outcome| (outcome, execution.return_data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Transfer, account_id, tx_id};

    fn acct(seed: u64) -> AccountId {
        account_id(seed)
    }

    fn account(lamports: u64) -> AccountState {
        AccountState {
            lamports,
            owner: [0; 32],
            data: Vec::new(),
            nonce: 0,
            version: 0,
        }
    }

    /// State with each `(seed, lamports)` account funded, nonce 0.
    fn funded(entries: &[(u64, u64)]) -> State {
        let mut state = State::new();
        for &(seed, lamports) in entries {
            state.insert(acct(seed), account(lamports));
        }
        state
    }

    fn tr(from: u64, to: u64, lamports: u64) -> Transfer {
        Transfer {
            from: acct(from),
            to: acct(to),
            lamports,
        }
    }

    fn make_tx(
        id_seed: u64,
        seq: u64,
        fee_payer: AccountId,
        fee: u64,
        nonce: u64,
        transfers: Vec<Transfer>,
    ) -> Transaction {
        Transaction {
            id: tx_id(id_seed),
            seq,
            fee_payer,
            fee,
            nonce,
            recent_blockhash: [0; 32],
            transfers,
            read_accounts: Vec::new(),
            write_accounts: Vec::new(),
            compute_units: 100,
        }
    }

    fn balance(state: &State, seed: u64) -> u64 {
        state.get(&acct(seed)).expect("account exists").lamports
    }

    fn nonce_of(state: &State, seed: u64) -> u64 {
        state.get(&acct(seed)).expect("account exists").nonce
    }

    #[test]
    fn independent_transfers_succeed_and_charge_fees() {
        let state = funded(&[(1, 1_000), (2, 0), (3, 1_000), (4, 0), (5, 1_000), (6, 0)]);
        let txs = vec![
            make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 100)]),
            make_tx(2, 1, acct(3), 5, 0, vec![tr(3, 4, 200)]),
            make_tx(3, 2, acct(5), 5, 0, vec![tr(5, 6, 300)]),
        ];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&txs);
        assert_eq!(outcomes.len(), 3);
        assert!(outcomes.iter().all(|o| o.success && o.error.is_none()));
        assert!(outcomes.iter().all(|o| o.fee_charged == 5));
        assert_eq!(balance(&engine.state, 1), 895);
        assert_eq!(balance(&engine.state, 2), 100);
        assert_eq!(balance(&engine.state, 3), 795);
        assert_eq!(balance(&engine.state, 4), 200);
        assert_eq!(balance(&engine.state, 5), 695);
        assert_eq!(balance(&engine.state, 6), 300);
        assert_eq!(nonce_of(&engine.state, 1), 1);
        assert_eq!(engine.seen_count(), 3);
    }

    #[test]
    fn conflicting_hot_account_serializes_in_seq_order() {
        // Hot source 10 holds 100. Different fee payers, so only the
        // hot account serializes these: 60 succeeds, the next 60
        // cannot, then 40 exactly drains it.
        let state = funded(&[
            (10, 100),
            (11, 0),
            (12, 0),
            (13, 0),
            (21, 50),
            (22, 50),
            (23, 50),
        ]);
        let txs = vec![
            make_tx(1, 0, acct(21), 5, 0, vec![tr(10, 11, 60)]),
            make_tx(2, 1, acct(22), 5, 0, vec![tr(10, 12, 60)]),
            make_tx(3, 2, acct(23), 5, 0, vec![tr(10, 13, 40)]),
        ];

        let mut sequential = Engine::new(state.clone());
        let seq_outcomes = sequential.execute_batch(&txs);
        assert!(seq_outcomes[0].success);
        assert_eq!(seq_outcomes[1].error, Some(TxError::InsufficientFunds));
        assert_eq!(seq_outcomes[1].fee_charged, 5);
        assert!(seq_outcomes[2].success);
        // Drained to exactly zero: purged, not retained.
        assert!(sequential.state.get(&acct(10)).is_none());
        assert_eq!(balance(&sequential.state, 11), 60);
        assert_eq!(balance(&sequential.state, 12), 0);
        assert_eq!(balance(&sequential.state, 13), 40);

        let mut parallel = Engine::new(state);
        let par_outcomes = parallel.execute_parallel(&txs, 4);
        assert_eq!(par_outcomes, seq_outcomes);
        assert_eq!(parallel.state.state_root(), sequential.state.state_root());
    }

    #[test]
    fn same_fee_payer_serializes_for_nonce_in_parallel() {
        // The fee payer is writable, so same-payer transactions
        // conflict and must not run in one wave against one snapshot:
        // nonces 0, 1, 2 all succeed in canonical order.
        let state = funded(&[(1, 1_000), (2, 0), (3, 0), (4, 0)]);
        let txs = vec![
            make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 10)]),
            make_tx(2, 1, acct(1), 5, 1, vec![tr(1, 3, 20)]),
            make_tx(3, 2, acct(1), 5, 2, vec![tr(1, 4, 30)]),
        ];
        let mut parallel = Engine::new(state.clone());
        let outcomes = parallel.execute_parallel(&txs, 8);
        assert!(outcomes.iter().all(|o| o.success), "{outcomes:?}");
        assert_eq!(balance(&parallel.state, 1), 1_000 - 15 - 60);
        assert_eq!(nonce_of(&parallel.state, 1), 3);

        let mut sequential = Engine::new(state);
        assert_eq!(sequential.execute_batch(&txs), outcomes);
        assert_eq!(sequential.state.state_root(), parallel.state.state_root());
    }

    #[test]
    fn insufficient_funds_charges_fee_and_rolls_back_transfers() {
        let state = funded(&[(1, 1_000), (2, 7), (3, 9)]);
        let txs = vec![
            // Second transfer cannot be covered: the first must roll
            // back, but fee and nonce still apply.
            make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 100), tr(1, 3, 10_000)]),
            make_tx(2, 1, acct(1), 5, 1, vec![tr(1, 2, 10)]),
        ];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&txs);
        assert_eq!(outcomes[0].error, Some(TxError::InsufficientFunds));
        assert!(!outcomes[0].success);
        assert_eq!(outcomes[0].fee_charged, 5);
        assert!(outcomes[1].success, "nonce advanced despite failure");
        assert_eq!(balance(&engine.state, 1), 1_000 - 5 - 5 - 10);
        assert_eq!(balance(&engine.state, 2), 17);
        assert_eq!(balance(&engine.state, 3), 9);
        assert_eq!(nonce_of(&engine.state, 1), 2);
    }

    #[test]
    fn invalid_nonce_charges_no_fee() {
        let state = funded(&[(1, 1_000), (2, 0)]);
        let txs = vec![make_tx(1, 0, acct(1), 5, 3, vec![tr(1, 2, 100)])];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&txs);
        assert_eq!(
            outcomes[0].error,
            Some(TxError::InvalidNonce {
                expected: 0,
                got: 3
            })
        );
        assert_eq!(outcomes[0].fee_charged, 0);
        assert_eq!(balance(&engine.state, 1), 1_000);
        assert_eq!(balance(&engine.state, 2), 0);
        assert_eq!(nonce_of(&engine.state, 1), 0);
    }

    #[test]
    fn duplicate_rejected_within_and_across_batches() {
        let state = funded(&[(1, 1_000), (2, 0)]);
        let tx = make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 100)]);
        let mut engine = Engine::new(state);
        // Same id twice in one batch; the copy even carries the next
        // nonce, so only duplicate detection can reject it.
        let copy = make_tx(1, 1, acct(1), 5, 1, vec![tr(1, 2, 100)]);
        let outcomes = engine.execute_batch(&[tx.clone(), copy]);
        assert!(outcomes[0].success);
        assert_eq!(outcomes[1].error, Some(TxError::Duplicate));
        assert_eq!(outcomes[1].fee_charged, 0);
        assert_eq!(balance(&engine.state, 2), 100);
        assert_eq!(engine.seen_count(), 1);

        // And again in a later batch.
        let outcomes = engine.execute_batch(&[tx]);
        assert_eq!(outcomes[0].error, Some(TxError::Duplicate));
        assert_eq!(balance(&engine.state, 1), 895);
        assert_eq!(engine.seen_count(), 1);
    }

    #[test]
    fn a4_02_transient_failure_does_not_burn_id_across_batches() {
        // A transient pre-check failure (here nonce mismatch)
        // must not permanently consume the id — preplay griefing.
        // Within the same batch the second copy is still a
        // duplicate (intra-batch set, parallel determinism), but a
        // later batch may land it.
        let state = funded(&[(1, 1_000), (2, 0)]);
        let bad_nonce = make_tx(1, 0, acct(1), 5, 9, vec![tr(1, 2, 100)]);
        let corrected = make_tx(1, 1, acct(1), 5, 0, vec![tr(1, 2, 100)]);
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&[bad_nonce, corrected.clone()]);
        assert_eq!(
            outcomes[0].error,
            Some(TxError::InvalidNonce {
                expected: 0,
                got: 9
            })
        );
        assert_eq!(outcomes[1].error, Some(TxError::Duplicate));
        assert_eq!(balance(&engine.state, 2), 0);
        assert_eq!(engine.seen_count(), 0, "nothing landed, nothing recorded");

        // Later batch: the same id lands, and only then is consumed.
        let outcomes = engine.execute_batch(std::slice::from_ref(&corrected));
        assert!(outcomes[0].success);
        assert_eq!(balance(&engine.state, 2), 100);
        assert_eq!(engine.seen_count(), 1);
        let outcomes = engine.execute_batch(&[corrected]);
        assert_eq!(outcomes[0].error, Some(TxError::Duplicate));
    }

    #[test]
    fn a4_02_unknown_payer_preplay_then_funded_lands() {
        // Attacker presents the tx before the payer exists; the
        // legitimate submission after funding must still land, in
        // both sequential and parallel modes with equal outcomes.
        let tx = make_tx(7, 0, acct(1), 5, 0, vec![tr(1, 2, 100)]);
        for parallel in [false, true] {
            let mut engine = Engine::new(funded(&[(2, 0)]));
            let run = |engine: &mut Engine| {
                if parallel {
                    engine.execute_parallel(std::slice::from_ref(&tx), 4)
                } else {
                    engine.execute_batch(std::slice::from_ref(&tx))
                }
            };
            assert_eq!(run(&mut engine)[0].error, Some(TxError::UnknownFeePayer));
            engine.state.insert(acct(1), account(1_000));
            assert!(run(&mut engine)[0].success, "parallel={parallel}");
            assert_eq!(balance(&engine.state, 2), 100);
            assert_eq!(run(&mut engine)[0].error, Some(TxError::Duplicate));
        }
    }

    #[test]
    fn a4_03_record_seen_fails_closed_instead_of_evicting_itself() {
        // Window full of unexpired ids: record_seen must not insert
        // then evict itself while reporting "not duplicate".
        let mut engine = Engine::with_seen_capacity(funded(&[(1, 1_000)]), 2);
        engine.advance_seen_height(100);
        assert_eq!(
            engine.record_seen_until(tx_id(1), 250),
            SeenRecord::Recorded
        );
        assert_eq!(
            engine.record_seen_until(tx_id(2), 250),
            SeenRecord::Recorded
        );
        assert!(engine.record_seen(tx_id(3)), "fail closed");
        assert!(!engine.contains_seen(&tx_id(3)));
        assert_eq!(engine.seen_count(), 2);
        assert_eq!(engine.seen_ids(), vec![tx_id(1), tx_id(2)]);
        // Shrinking capacity below the unexpired count keeps them;
        // recording still fails closed until expiry.
        engine.set_seen_capacity(1);
        assert_eq!(engine.seen_count(), 2);
        assert!(engine.record_seen(tx_id(3)));
        engine.advance_seen_height(251);
        assert_eq!(engine.seen_count(), 0);
        assert!(!engine.record_seen(tx_id(3)));
        assert!(engine.contains_seen(&tx_id(3)));
    }

    #[test]
    fn a4_03_eviction_preserves_fifo_order_and_restore_enforces_capacity() {
        // Mixed window: unexpired ids at the front must not be
        // rotated behind newer ids; eviction takes the oldest
        // evictable, and presentation order survives.
        let mut engine = Engine::with_seen_capacity(funded(&[(1, 1_000)]), 4);
        engine.advance_seen_height(100);
        assert_eq!(
            engine.record_seen_until(tx_id(1), 250),
            SeenRecord::Recorded
        );
        assert_eq!(
            engine.record_seen_until(tx_id(2), 250),
            SeenRecord::Recorded
        );
        assert!(!engine.record_seen(tx_id(3)));
        assert!(!engine.record_seen(tx_id(4)));
        // Full: recording evicts tx 3 (oldest evictable), not tx 1/2.
        assert!(!engine.record_seen(tx_id(5)));
        assert_eq!(
            engine.seen_ids(),
            vec![tx_id(1), tx_id(2), tx_id(4), tx_id(5)]
        );
        assert!(!engine.record_seen(tx_id(6)));
        assert_eq!(
            engine.seen_ids(),
            vec![tx_id(1), tx_id(2), tx_id(5), tx_id(6)]
        );
        // advance at unchanged height is a no-op for live ids.
        engine.advance_seen_height(100);
        assert_eq!(engine.seen_count(), 4);

        // Restore over capacity: bound enforced, excess dropped.
        let mut restored = Engine::with_seen_capacity(funded(&[(1, 1_000)]), 3);
        restored.advance_seen_height(100);
        restored.restore_seen_entries((10..20u64).map(|i| (tx_id(i), Some(250))));
        assert_eq!(restored.seen_count(), 3);
        assert_eq!(restored.seen_ids(), vec![tx_id(10), tx_id(11), tx_id(12)]);
    }

    #[test]
    fn unknown_fee_payer_charges_no_fee() {
        let state = funded(&[(1, 1_000), (2, 0)]);
        let txs = vec![make_tx(1, 0, acct(999), 5, 0, vec![tr(1, 2, 100)])];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&txs);
        assert_eq!(outcomes[0].error, Some(TxError::UnknownFeePayer));
        assert_eq!(outcomes[0].fee_charged, 0);
        assert_eq!(balance(&engine.state, 1), 1_000);
        assert_eq!(balance(&engine.state, 2), 0);
    }

    #[test]
    fn insufficient_for_fee_charges_no_fee() {
        let state = funded(&[(1, 3), (2, 0)]);
        let txs = vec![make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 1)])];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&txs);
        assert_eq!(outcomes[0].error, Some(TxError::InsufficientForFee));
        assert_eq!(outcomes[0].fee_charged, 0);
        assert_eq!(balance(&engine.state, 1), 3);
        assert_eq!(nonce_of(&engine.state, 1), 0);
    }

    #[test]
    fn zero_amount_and_self_transfer_charge_fee_only() {
        let state = funded(&[(1, 1_000), (2, 0)]);
        let txs = vec![
            make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 0)]),
            make_tx(2, 1, acct(1), 5, 1, vec![tr(1, 1, 10)]),
        ];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&txs);
        assert_eq!(outcomes[0].error, Some(TxError::ZeroAmount));
        assert_eq!(outcomes[1].error, Some(TxError::SelfTransfer));
        assert!(outcomes.iter().all(|o| o.fee_charged == 5));
        assert_eq!(balance(&engine.state, 1), 990);
        assert_eq!(balance(&engine.state, 2), 0);
        assert_eq!(nonce_of(&engine.state, 1), 2);
    }

    #[test]
    fn destination_overflow_charges_fee_and_rolls_back() {
        let mut state = funded(&[(1, 1_000), (2, 1_000)]);
        state.insert(acct(3), account(u64::MAX - 10));
        let txs = vec![make_tx(1, 0, acct(1), 5, 0, vec![tr(2, 3, 100)])];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&txs);
        assert_eq!(outcomes[0].error, Some(TxError::Overflow));
        assert_eq!(outcomes[0].fee_charged, 5);
        assert_eq!(balance(&engine.state, 1), 995);
        assert_eq!(balance(&engine.state, 2), 1_000);
        assert_eq!(balance(&engine.state, 3), u64::MAX - 10);
        assert_eq!(nonce_of(&engine.state, 1), 1);
    }

    #[test]
    fn nonce_and_version_overflow_do_not_panic() {
        // Payer nonce at u64::MAX: pre-check Overflow, no fee.
        let mut state = funded(&[(2, 0)]);
        let mut payer = account(1_000);
        payer.nonce = u64::MAX;
        state.insert(acct(1), payer);
        let tx = make_tx(1, 0, acct(1), 5, u64::MAX, vec![tr(1, 2, 10)]);
        let (diff, outcome) = execute_one(&tx, &state, false);
        assert_eq!(outcome.error, Some(TxError::Overflow));
        assert_eq!(outcome.fee_charged, 0);
        assert!(diff.is_none());

        // Transfer source version at u64::MAX: fee charged, transfer
        // rejected, commit of the fee-only diff still works.
        let mut state = funded(&[(1, 1_000), (3, 0)]);
        let mut source = account(1_000);
        source.version = u64::MAX;
        state.insert(acct(2), source);
        let txs = vec![make_tx(2, 0, acct(1), 5, 0, vec![tr(2, 3, 10)])];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&txs);
        assert_eq!(outcomes[0].error, Some(TxError::Overflow));
        assert_eq!(outcomes[0].fee_charged, 5);
        assert_eq!(balance(&engine.state, 2), 1_000);
        assert_eq!(balance(&engine.state, 3), 0);
    }

    #[test]
    fn unknown_source_and_destination_creation() {
        let state = funded(&[(1, 1_000)]);
        let txs = vec![
            // Source 77 does not exist.
            make_tx(1, 0, acct(1), 5, 0, vec![tr(77, 1, 10)]),
            // Destination 78 is created with zero owner.
            make_tx(2, 1, acct(1), 5, 1, vec![tr(1, 78, 250)]),
            // Created account can be a source within the same
            // transaction after being created there.
            make_tx(3, 2, acct(1), 5, 2, vec![tr(1, 79, 100), tr(79, 78, 40)]),
        ];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&txs);
        assert_eq!(outcomes[0].error, Some(TxError::UnknownAccount));
        assert_eq!(outcomes[0].fee_charged, 5);
        assert!(outcomes[1].success);
        assert!(outcomes[2].success, "{outcomes:?}");
        let created = engine.state.get(&acct(78)).expect("created");
        assert_eq!(created.lamports, 290);
        assert_eq!(created.owner, [0; 32]);
        assert_eq!(created.nonce, 0);
        assert_eq!(created.version, 2, "created at 1, bumped once more");
        assert_eq!(balance(&engine.state, 79), 60);
        assert_eq!(balance(&engine.state, 1), 1_000 - 15 - 350);
    }

    #[test]
    fn execute_one_diff_records_read_versions_and_writes() {
        let mut state = funded(&[(1, 1_000), (2, 500), (3, 0), (4, 10), (5, 10)]);
        // Give accounts distinct versions to check they are recorded.
        for (seed, version) in [(1, 11), (2, 22), (3, 33), (4, 44), (5, 55)] {
            let mut entry = account(balance(&state, seed));
            entry.version = version;
            state.insert(acct(seed), entry);
        }
        let mut tx = make_tx(1, 0, acct(1), 5, 0, vec![tr(2, 3, 100)]);
        tx.read_accounts = vec![acct(4), acct(404)]; // 404 absent
        tx.write_accounts = vec![acct(5)];
        let (diff, outcome) = execute_one(&tx, &state, false);
        assert!(outcome.success);
        let diff = diff.expect("success carries a diff");
        assert!(diff.success);
        assert_eq!(diff.fee_charged, 5);
        // Every accessed account present in state, sorted by id; the
        // absent read account has no version to record.
        let mut expected_reads = vec![
            (acct(1), 11),
            (acct(2), 22),
            (acct(3), 33),
            (acct(4), 44),
            (acct(5), 55),
        ];
        expected_reads.sort();
        assert_eq!(diff.read_versions, expected_reads);
        // Writes are payer + transfer parties only, sorted; declared
        // read/write accounts are not written.
        let write_ids: Vec<AccountId> = diff.writes.iter().map(|(id, _)| *id).collect();
        let mut expected_writes = vec![acct(1), acct(2), acct(3)];
        expected_writes.sort();
        assert_eq!(write_ids, expected_writes);

        // Duplicate verdict short-circuits everything.
        let (diff, outcome) = execute_one(&tx, &state, true);
        assert!(diff.is_none());
        assert_eq!(outcome.error, Some(TxError::Duplicate));
        assert_eq!(outcome.fee_charged, 0);
        assert_eq!(outcome.compute_units, tx.compute_units);
    }

    #[test]
    fn outcomes_returned_in_canonical_seq_order() {
        let state = funded(&[(1, 1_000), (2, 0), (3, 0), (4, 0)]);
        // Input deliberately shuffled; nonces match seq order.
        let txs = vec![
            make_tx(3, 2, acct(1), 5, 2, vec![tr(1, 4, 30)]),
            make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 10)]),
            make_tx(2, 1, acct(1), 5, 1, vec![tr(1, 3, 20)]),
        ];
        let mut sequential = Engine::new(state.clone());
        let outcomes = sequential.execute_batch(&txs);
        assert_eq!(
            outcomes.iter().map(|o| o.seq).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert!(outcomes.iter().all(|o| o.success));

        let mut parallel = Engine::new(state);
        let par_outcomes = parallel.execute_parallel(&txs, 4);
        assert_eq!(par_outcomes, outcomes);
        assert_eq!(parallel.state.state_root(), sequential.state.state_root());
    }

    #[test]
    fn empty_batch_and_zero_workers() {
        let state = funded(&[(1, 1_000), (2, 0)]);
        let mut engine = Engine::new(state);
        assert!(engine.execute_batch(&[]).is_empty());
        assert!(engine.execute_parallel(&[], 4).is_empty());
        let txs = vec![make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 10)])];
        let outcomes = engine.execute_parallel(&txs, 0);
        assert!(outcomes[0].success);
        assert_eq!(balance(&engine.state, 2), 10);
    }

    #[test]
    fn lamports_conserved_except_fees() {
        let state = funded(&[(1, 1_000), (2, 500), (3, 0), (4, 0)]);
        let initial_total = state.total_lamports();
        let txs = vec![
            make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 3, 100), tr(2, 4, 50)]),
            make_tx(2, 1, acct(2), 7, 0, vec![tr(2, 3, 10_000)]), // fails, fee only
            make_tx(3, 2, acct(1), 5, 99, vec![tr(1, 3, 1)]),     // bad nonce, no fee
            make_tx(4, 3, acct(1), 5, 1, vec![tr(1, 99, 25)]),    // creates 99
        ];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&txs);
        let fees: u128 = outcomes.iter().map(|o| o.fee_charged as u128).sum();
        assert_eq!(fees, 5 + 7 + 5);
        assert_eq!(initial_total - engine.state.total_lamports(), fees);
    }

    #[test]
    fn authorized_mode_skips_nonce_check_but_charges_fee_and_increments() {
        // Payer nonce is 7 in state; authorized transactions carry
        // nonce 0 (wire transactions have no account nonce). Phase-1
        // execution rejects that, authorized execution must not.
        let mut state = funded(&[(2, 0), (3, 0)]);
        let mut payer = account(1_000);
        payer.nonce = 7;
        state.insert(acct(1), payer);
        let txs = vec![
            make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 100)]),
            make_tx(2, 1, acct(1), 5, 0, vec![tr(1, 3, 10_000)]), // fails, fee only
            make_tx(1, 2, acct(1), 5, 0, vec![tr(1, 2, 100)]),    // duplicate id
        ];

        let mut phase1 = Engine::new(state.clone());
        let outcomes = phase1.execute_batch(&txs[..1]);
        assert_eq!(
            outcomes[0].error,
            Some(TxError::InvalidNonce {
                expected: 7,
                got: 0
            })
        );
        assert_eq!(outcomes[0].fee_charged, 0);

        let mut sequential = Engine::new(state.clone());
        let outcomes = sequential.execute_batch_authorized(&txs);
        assert!(outcomes[0].success, "{outcomes:?}");
        assert_eq!(outcomes[0].fee_charged, 5);
        assert_eq!(outcomes[1].error, Some(TxError::InsufficientFunds));
        assert_eq!(
            outcomes[1].fee_charged, 5,
            "fee charged on transfer failure"
        );
        assert_eq!(outcomes[2].error, Some(TxError::Duplicate));
        assert_eq!(outcomes[2].fee_charged, 0, "duplicate is the replay guard");
        assert_eq!(balance(&sequential.state, 1), 1_000 - 5 - 100 - 5);
        assert_eq!(balance(&sequential.state, 2), 100, "no double commit");
        assert_eq!(nonce_of(&sequential.state, 1), 9, "nonce still increments");

        let mut parallel = Engine::new(state);
        let par_outcomes = parallel.execute_parallel_authorized(&txs, 4);
        assert_eq!(par_outcomes, outcomes);
        assert_eq!(parallel.state.state_root(), sequential.state.state_root());
    }

    #[test]
    fn authorized_mode_keeps_other_pre_checks() {
        // Unknown payer, insufficient-for-fee, and nonce overflow are
        // still pre-check failures with no fee in authorized mode.
        let mut state = funded(&[(1, 3), (2, 0)]);
        let mut maxed = account(1_000);
        maxed.nonce = u64::MAX;
        state.insert(acct(3), maxed);
        let txs = vec![
            make_tx(1, 0, acct(999), 5, 0, vec![tr(1, 2, 1)]),
            make_tx(2, 1, acct(1), 5, 0, vec![tr(1, 2, 1)]),
            make_tx(3, 2, acct(3), 5, 0, vec![tr(3, 2, 1)]),
        ];
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_parallel_authorized(&txs, 4);
        assert_eq!(outcomes[0].error, Some(TxError::UnknownFeePayer));
        assert_eq!(outcomes[1].error, Some(TxError::InsufficientForFee));
        assert_eq!(outcomes[2].error, Some(TxError::Overflow));
        assert!(outcomes.iter().all(|o| o.fee_charged == 0));
        assert_eq!(balance(&engine.state, 2), 0);
    }

    #[test]
    fn audit3_a02_unexpired_ids_never_evicted() {
        let mut engine = Engine::with_seen_capacity(funded(&[(1, 1_000)]), 2);
        engine.advance_seen_height(100);
        assert_eq!(
            engine.record_seen_until(tx_id(1), 250),
            SeenRecord::Recorded
        );
        assert_eq!(
            engine.record_seen_until(tx_id(2), 250),
            SeenRecord::Recorded
        );
        // Full of unexpired: fail closed, oldest still duplicate.
        assert_eq!(
            engine.record_seen_until(tx_id(3), 250),
            SeenRecord::WindowFull
        );
        assert_eq!(
            engine.record_seen_until(tx_id(1), 250),
            SeenRecord::Duplicate
        );
        // After expiry height passes, pruning frees the window.
        engine.advance_seen_height(251);
        assert_eq!(engine.seen_count(), 0);
        assert_eq!(
            engine.record_seen_until(tx_id(3), 400),
            SeenRecord::Recorded
        );
    }

    #[test]
    fn seen_ids_presentation_order_and_restore_seen_blocks_replay() {
        let state = funded(&[(1, 1_000), (2, 0)]);
        let txs = vec![
            make_tx(30, 0, acct(1), 5, 0, vec![tr(1, 2, 10)]),
            make_tx(10, 1, acct(1), 5, 0, vec![tr(1, 2, 10)]),
            make_tx(20, 2, acct(1), 5, 0, vec![tr(1, 2, 10)]),
        ];
        let mut engine = Engine::new(state.clone());
        assert!(
            engine
                .execute_batch_authorized(&txs)
                .iter()
                .all(|o| o.success)
        );
        let expected = vec![tx_id(30), tx_id(10), tx_id(20)];
        assert_eq!(engine.seen_ids(), expected);
        assert_eq!(engine.seen_count(), 3);

        // A fresh engine over the post-execution state, with the seen
        // set restored (duplicates in the input collapse), rejects
        // every replay with no fee and no state change.
        let root = engine.state.state_root();
        let mut restored = Engine::new(engine.state.clone());
        let mut snapshot = engine.seen_ids();
        snapshot.push(tx_id(10));
        restored.restore_seen(snapshot);
        assert_eq!(restored.seen_ids(), expected);
        let outcomes = restored.execute_batch_authorized(&txs);
        assert!(
            outcomes
                .iter()
                .all(|o| o.error == Some(TxError::Duplicate) && o.fee_charged == 0)
        );
        assert_eq!(restored.state.state_root(), root);

        // Restoring into an engine that already saw ids merges.
        let mut merged = Engine::new(state);
        merged.restore_seen([tx_id(1)]);
        merged.restore_seen([tx_id(1), tx_id(2)]);
        assert_eq!(merged.seen_count(), 2);
    }

    /// Deterministic xorshift64 for the synthetic workload below.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    #[test]
    fn parallel_matches_sequential_on_pseudo_random_workload() {
        // Synthetic workload: hot account, same-payer chains,
        // duplicates, bad nonces, unknown payers/sources, zero and
        // self transfers, oversized transfers, account creation.
        const ACCOUNTS: u64 = 24;
        const TXS: u64 = 600;
        let entries: Vec<(u64, u64)> = (0..ACCOUNTS).map(|seed| (seed, 1_000_000)).collect();
        let state = funded(&entries);
        let initial_total = state.total_lamports();

        let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
        let pick = |rng: &mut XorShift| -> u64 {
            // Account 0 is hot: picked a quarter of the time.
            if rng.below(4) == 0 {
                0
            } else {
                rng.below(ACCOUNTS)
            }
        };
        let mut nonces = vec![0u64; ACCOUNTS as usize];
        let mut txs: Vec<Transaction> = Vec::new();
        for seq in 0..TXS {
            let roll = rng.below(100);
            if roll < 5 && !txs.is_empty() {
                // Duplicate of an earlier id, new seq.
                let mut copy = txs[rng.below(txs.len() as u64) as usize].clone();
                copy.seq = seq;
                txs.push(copy);
                continue;
            }
            let payer = pick(&mut rng);
            let from = if rng.below(2) == 0 {
                payer
            } else {
                pick(&mut rng)
            };
            let to = pick(&mut rng);
            let mut amount = 1 + rng.below(500);
            let mut from_id = acct(from);
            let mut to_id = acct(to);
            match roll {
                20..=21 => amount = 0,                // ZeroAmount
                22..=23 => to_id = from_id,           // SelfTransfer
                24..=25 => amount = 10_000_000,       // InsufficientFunds
                26..=27 => from_id = acct(888_888),   // UnknownAccount
                28..=29 => to_id = acct(5_000 + seq), // creation
                _ => {}
            }
            let transfer = Transfer {
                from: from_id,
                to: to_id,
                lamports: amount,
            };
            let tx = if roll < 10 {
                // Invalid nonce: no fee, nonce counter does not move.
                let bad = nonces[payer as usize] + 7;
                make_tx(10_000 + seq, seq, acct(payer), 5, bad, vec![transfer])
            } else if roll < 13 {
                // Unknown fee payer: no fee.
                make_tx(10_000 + seq, seq, acct(999_999), 5, 0, vec![transfer])
            } else {
                // Fee is charged (success or transfer failure), so
                // the payer nonce advances.
                let nonce = nonces[payer as usize];
                nonces[payer as usize] += 1;
                make_tx(10_000 + seq, seq, acct(payer), 5, nonce, vec![transfer])
            };
            txs.push(tx);
        }
        // Shuffle input order; seq still defines canonical order.
        for i in (1..txs.len()).rev() {
            let j = rng.below(i as u64 + 1) as usize;
            txs.swap(i, j);
        }

        let mut sequential = Engine::new(state.clone());
        let seq_outcomes = sequential.execute_batch(&txs);
        assert_eq!(seq_outcomes.len(), TXS as usize);
        assert!(
            seq_outcomes.iter().map(|o| o.seq).eq(0..TXS),
            "outcomes in canonical seq order"
        );
        let successes = seq_outcomes.iter().filter(|o| o.success).count();
        let failures = seq_outcomes.len() - successes;
        assert!(successes > 50, "workload must mostly succeed: {successes}");
        assert!(failures > 20, "workload must include failures: {failures}");
        for expected in [
            TxError::Duplicate,
            TxError::InvalidNonce {
                expected: 0,
                got: 0,
            },
            TxError::UnknownFeePayer,
            TxError::ZeroAmount,
            TxError::SelfTransfer,
            TxError::InsufficientFunds,
            TxError::UnknownAccount,
        ] {
            let present = seq_outcomes.iter().any(|o| match (o.error, expected) {
                (Some(TxError::InvalidNonce { .. }), TxError::InvalidNonce { .. }) => true,
                (Some(actual), wanted) => actual == wanted,
                (None, _) => false,
            });
            assert!(present, "workload must produce {expected:?}");
        }
        let fees: u128 = seq_outcomes.iter().map(|o| o.fee_charged as u128).sum();
        assert_eq!(initial_total - sequential.state.total_lamports(), fees);

        for workers in [1usize, 2, 4, 7] {
            let mut parallel = Engine::new(state.clone());
            let par_outcomes = parallel.execute_parallel(&txs, workers);
            assert_eq!(par_outcomes, seq_outcomes, "workers={workers}");
            assert_eq!(
                parallel.state.state_root(),
                sequential.state.state_root(),
                "workers={workers}"
            );
            assert_eq!(
                parallel.state.total_lamports(),
                sequential.state.total_lamports()
            );
            assert_eq!(parallel.seen_count(), sequential.seen_count());
        }
    }

    #[test]
    fn multi_transfer_atomicity_chained_creation_and_late_failure() {
        // Chained success: account 2 is created by transfer 1 and
        // spends in transfer 2 of the same transaction; account 3
        // is created by transfer 2 and spends in transfer 3.
        let state = funded(&[(1, 10_000)]);
        let chained = make_tx(
            1,
            0,
            acct(1),
            5,
            0,
            vec![tr(1, 2, 1_000), tr(2, 3, 400), tr(3, 4, 150)],
        );
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&[chained]);
        assert!(outcomes[0].success, "{outcomes:?}");
        assert_eq!(balance(&engine.state, 1), 10_000 - 5 - 1_000);
        assert_eq!(balance(&engine.state, 2), 600);
        assert_eq!(balance(&engine.state, 3), 250);
        assert_eq!(balance(&engine.state, 4), 150);

        // Late failure: the first two transfers would succeed, the
        // third cannot be covered by the chained balance. Every
        // transfer rolls back (created accounts do not exist), only
        // fee and payer nonce survive, and no version bumps leak.
        let state = funded(&[(1, 10_000), (5, 77)]);
        let root_versions: Vec<(AccountId, u64)> = [acct(1), acct(5)]
            .iter()
            .map(|id| (*id, engine_version(&state, id)))
            .collect();
        let failing = make_tx(
            2,
            0,
            acct(1),
            5,
            0,
            vec![tr(1, 2, 1_000), tr(2, 5, 400), tr(2, 3, 601)],
        );
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&[failing]);
        assert_eq!(outcomes[0].error, Some(TxError::InsufficientFunds));
        assert_eq!(outcomes[0].fee_charged, 5);
        assert_eq!(balance(&engine.state, 1), 10_000 - 5);
        assert_eq!(nonce_of(&engine.state, 1), 1);
        assert!(engine.state.get(&acct(2)).is_none(), "creation rolled back");
        assert!(engine.state.get(&acct(3)).is_none());
        assert_eq!(balance(&engine.state, 5), 77, "credit rolled back");
        for (id, version) in root_versions {
            let expected = if id == acct(1) { version + 1 } else { version };
            assert_eq!(engine_version(&engine.state, &id), expected);
        }
    }

    fn engine_version(state: &State, id: &AccountId) -> u64 {
        state.get(id).expect("account exists").version
    }

    #[test]
    fn multi_transfer_failure_kinds_all_roll_back_to_fee_only() {
        // Each transaction starts with a good transfer, then fails
        // for a different reason. In every case the good transfer
        // must be invisible afterwards: destination keeps its
        // seeded balance, payer loses exactly the fee.
        let cases: Vec<(Vec<Transfer>, TxError)> = vec![
            (vec![tr(1, 2, 100), tr(1, 3, 0)], TxError::ZeroAmount),
            (vec![tr(1, 2, 100), tr(1, 1, 1)], TxError::SelfTransfer),
            (vec![tr(1, 2, 100), tr(404, 3, 1)], TxError::UnknownAccount),
            (
                vec![tr(1, 2, 100), tr(1, 3, 1_000_000)],
                TxError::InsufficientFunds,
            ),
        ];
        for (index, (transfers, error)) in cases.into_iter().enumerate() {
            let state = funded(&[(1, 10_000), (2, 7), (3, 9)]);
            let tx = make_tx(100 + index as u64, 0, acct(1), 5, 0, transfers);
            let mut engine = Engine::new(state);
            let outcomes = engine.execute_batch(&[tx]);
            assert_eq!(outcomes[0].error, Some(error), "case {index}");
            assert_eq!(outcomes[0].fee_charged, 5, "case {index}");
            assert_eq!(balance(&engine.state, 1), 10_000 - 5, "case {index}");
            assert_eq!(balance(&engine.state, 2), 7, "case {index}");
            assert_eq!(balance(&engine.state, 3), 9, "case {index}");
            assert_eq!(nonce_of(&engine.state, 1), 1, "case {index}");
        }

        // Destination overflow mid-list: first transfer lands in
        // the working copy, second would overflow a near-max
        // balance; both roll back.
        let mut state = funded(&[(1, 10_000), (2, 7)]);
        state.insert(acct(3), account(u64::MAX - 10));
        let tx = make_tx(200, 0, acct(1), 5, 0, vec![tr(1, 2, 100), tr(1, 3, 100)]);
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&[tx]);
        assert_eq!(outcomes[0].error, Some(TxError::Overflow));
        assert_eq!(balance(&engine.state, 2), 7);
        assert_eq!(balance(&engine.state, 3), u64::MAX - 10);
        assert_eq!(balance(&engine.state, 1), 10_000 - 5);
    }

    #[test]
    fn fee_exactly_equal_to_balance_and_zero_fee() {
        // Payer balance exactly covers the fee: pre-checks pass,
        // the transfer then fails for lack of funds, fee charged,
        // payer drained to zero. One lamport less and the fee
        // pre-check itself fails with nothing charged.
        let state = funded(&[(1, 5), (2, 0)]);
        let tx = make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 1)]);
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&[tx]);
        assert_eq!(outcomes[0].error, Some(TxError::InsufficientFunds));
        assert_eq!(outcomes[0].fee_charged, 5);
        // Payer drained to zero by the fee: purged; its nonce
        // increment survives in the tombstone.
        assert!(engine.state.get(&acct(1)).is_none());

        let state = funded(&[(1, 4), (2, 0)]);
        let tx = make_tx(1, 0, acct(1), 5, 0, vec![tr(1, 2, 1)]);
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&[tx]);
        assert_eq!(outcomes[0].error, Some(TxError::InsufficientForFee));
        assert_eq!(outcomes[0].fee_charged, 0);
        assert_eq!(balance(&engine.state, 1), 4);
        assert_eq!(nonce_of(&engine.state, 1), 0);

        // Zero fee is representable at this layer (the pipeline
        // never builds one: base fee is per signature): transfers
        // still apply atomically and the nonce still increments.
        let state = funded(&[(1, 100), (2, 0)]);
        let tx = make_tx(2, 0, acct(1), 0, 0, vec![tr(1, 2, 100)]);
        let mut engine = Engine::new(state);
        let outcomes = engine.execute_batch(&[tx]);
        assert!(outcomes[0].success);
        assert_eq!(outcomes[0].fee_charged, 0);
        assert!(engine.state.get(&acct(1)).is_none(), "drained payer purged");
        assert_eq!(balance(&engine.state, 2), 100);
    }
}
