//! Implicit conflict-graph scheduler.
//!
//! Builds per-account dependency chains, then groups transactions into
//! execution waves by longest-path level. Transactions in the same wave
//! have no dependency path between them and may execute concurrently;
//! every dependency of a transaction lies in a strictly earlier wave.
//!
//! # Canonical order precondition
//!
//! The input slice order is the canonical order, and each transaction's
//! `seq` must increase with its position in the slice. Dependency semantics
//! are defined by slice position (an earlier slice entry is ordered before a
//! later one). Within a wave, indices are additionally sorted by `seq`, which
//! coincides with slice order when the precondition holds.
//!
//! # How the conflict graph is built (engineer-15 redo)
//!
//! The previous implementation walked transactions in slice order and kept
//! one chain record per account in a `HashMap<AccountId, _>` (SipHash),
//! allocating three deduplication `HashSet`s and two `Vec`s per transaction
//! even for canonical metadata that is already sorted and deduplicated.
//! Measured on this workspace's shared VM (interleaved rounds, min of 15,
//! synthetic 8,192-transaction shapes; see
//! `tests/eng15_redo_scheduler_determinism.rs`), planning cost was dominated
//! by that hashing and allocation churn, not by the graph itself.
//!
//! The graph is now built by fingerprint sort instead:
//!
//! 1. Flatten every access into a 16-byte record
//!    `(fingerprint(account), tx << 1 | is_write, access_index)`, emitted in
//!    transaction-major order, alongside a flat copy of the account ids.
//! 2. Stable-sort the records by fingerprint only. Stability preserves
//!    transaction order inside each fingerprint group, which is exactly the
//!    order a per-account chain scan needs; no secondary key is compared.
//! 3. Scan each group as one account's chain (immediate-predecessor edges:
//!    WAW/RAW depend on the previous writer, WAR on every reader since the
//!    previous writer, RAR never). Duplicate accesses and an account that
//!    is both read and written by one transaction collapse in the scan,
//!    with write winning, so non-canonical metadata needs no pre-pass.
//! 4. Counting-sort the emitted edges by transaction into one flat array.
//!    [`plan_implicit`] levels directly over the flat edges (duplicate
//!    edges cannot change a `max`, so it pays no per-transaction
//!    sort/dedup and allocates no per-transaction `Vec`);
//!    [`dependencies`] materialises the sorted, deduplicated form.
//!
//! # Determinism and adversarial inputs
//!
//! There is no hash map, no random seed, and no iteration-order input to
//! the output: the same metadata always produces byte-identical
//! dependencies and waves, on every run and every machine. The 64-bit
//! fingerprint is only a grouping key, never an identity: records sharing
//! a fingerprint are verified against the exact 32-byte account ids, and
//! a genuine fingerprint collision between distinct accounts is split by
//! sorting that run by `(account, tx)` and scanning each account
//! separately, so collisions cost time, never correctness. Because
//! grouping is sort-based, an attacker who chooses account ids cannot
//! force quadratic behaviour the way crafted collisions against a
//! deterministic hash table could: worst case stays `O(A log A + E)` for
//! `A` accesses and `E` emitted edges, with `O(A + E)` transient memory
//! (32 bytes of id copy plus a 16-byte record per access, plus the stable
//! sort's scratch buffer).
//!
//! Checked entry points ([`plan_implicit_checked`], [`validate_plan`],
//! [`validate_plan_with_limits`]) reject non-canonical metadata and
//! invalid plans fail-closed, and [`plan_packed_cu`] adds deterministic
//! critical-path packing under hard per-wave CU / transaction bounds.
//!
//! Measured improvement over the previous implementation (in-repo
//! harness above, min of 15 interleaved rounds, exact wave counts and
//! plan hashes unchanged on every shape): independent 6.50 ms -> 1.13 ms
//! (5.8x), hot-account 5.23 -> 1.08 (4.9x), mixed 6.58 -> 1.46 (4.5x),
//! contended-pool 3.92 -> 1.09 (3.6x), read-heavy 5.12 -> 0.98 (5.2x),
//! paired-conflicts 3.55 -> 0.58 (6.1x), wide 64-lock 59.8 -> 9.00
//! (6.6x), WAR fan-in 10.7 -> 1.72 (6.2x); small batches improve too
//! (mixed n=256: 0.200 -> 0.032 ms, 6.3x). Local synthetic numbers on a
//! shared VM; re-measure on uncontended hardware before quoting. An
//! unkeyed fast-hash table was measured slightly faster still on some
//! shapes but was rejected: account ids are attacker-chosen, and a
//! deterministic hash table admits crafted-collision degradation that
//! the sort-based grouping does not.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use crate::types::{AccountId, TxMetadata};

/// A deterministic parallel execution schedule over transaction indices.
///
/// Indices refer to positions in the `&[TxMetadata]` slice the plan was built
/// from. `order` is `waves` flattened; every transaction index appears
/// exactly once across the waves.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExecutionPlan {
    /// All transaction indices, wave by wave.
    pub order: Vec<usize>,
    /// Transaction indices grouped by dependency level. Indices inside a
    /// wave are sorted by `seq` (then by index, for determinism).
    pub waves: Vec<Vec<usize>>,
    /// Length of the longest dependency chain, equal to the wave count.
    /// Zero for an empty input.
    pub critical_path: usize,
    /// Sum of `compute_units` over all transactions. Saturates at
    /// `u64::MAX` rather than overflowing.
    pub total_compute: u64,
}

/// Grouping fingerprint for an account id: a splitmix-style mix over all
/// four 64-bit chunks, so ids sharing a long common prefix (structured or
/// ground ids) still spread across groups. Not cryptographic and never
/// used as identity — exact ids decide grouping (see module docs).
#[inline]
fn fingerprint(account: &AccountId) -> u64 {
    let mut h = 0x9E37_79B9_7F4A_7C15u64;
    for chunk in account.as_chunks::<8>().0 {
        let word = u64::from_le_bytes(*chunk);
        h = (h ^ word).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h = h.rotate_left(27);
    }
    h ^ (h >> 31)
}

/// One flattened access: `(fingerprint, tx << 1 | is_write, access_index)`.
/// Sixteen bytes; `access_index` addresses the flat account-id copy and is
/// only consulted to verify fingerprint groups against exact ids.
type AccessRecord = (u64, u32, u32);

/// Scan one account's accesses, which must be in ascending transaction
/// order, appending immediate-predecessor edges `(tx, dep)`.
///
/// Only the immediate predecessors needed for future edges are retained:
/// the most recent writer, and every reader since that writer. Anything
/// older is already ordered transitively through those transactions.
/// Records of one transaction are grouped first, so duplicate accesses
/// collapse and write wins over read within the transaction; a
/// transaction therefore never depends on itself. `readers` is caller
/// scratch, cleared on entry, so a whole plan reuses one allocation.
fn scan_account(records: &[AccessRecord], edges: &mut Vec<(u32, u32)>, readers: &mut Vec<u32>) {
    readers.clear();
    let mut last_writer: Option<u32> = None;
    let mut idx = 0;
    while idx < records.len() {
        let tx = records[idx].1 >> 1;
        let mut write = false;
        while idx < records.len() && records[idx].1 >> 1 == tx {
            write |= records[idx].1 & 1 == 1;
            idx += 1;
        }
        if write {
            if readers.is_empty() {
                if let Some(writer) = last_writer {
                    edges.push((tx, writer));
                }
            } else {
                // The previous writer is already ordered before every
                // reader, so edges to the readers alone order this write
                // after it transitively.
                edges.extend(readers.iter().map(|&reader| (tx, reader)));
            }
            last_writer = Some(tx);
            readers.clear();
        } else {
            if let Some(writer) = last_writer {
                edges.push((tx, writer));
            }
            readers.push(tx);
        }
    }
}

/// Scan one fingerprint run: normally a single account, verified against
/// the exact ids. A fingerprint collision between distinct accounts is
/// split by exact id (then tx) and each account scanned separately, so
/// exactness never depends on the fingerprint.
fn scan_fingerprint_run(
    run: &[AccessRecord],
    ids: &[AccountId],
    edges: &mut Vec<(u32, u32)>,
    readers: &mut Vec<u32>,
) {
    let first = ids[run[0].2 as usize];
    if run.iter().all(|record| ids[record.2 as usize] == first) {
        scan_account(run, edges, readers);
        return;
    }
    let mut split: Vec<AccessRecord> = run.to_vec();
    split.sort_by(|a, b| {
        ids[a.2 as usize]
            .cmp(&ids[b.2 as usize])
            .then_with(|| a.1.cmp(&b.1))
    });
    let mut start = 0;
    while start < split.len() {
        let mut end = start + 1;
        while end < split.len() && ids[split[end].2 as usize] == ids[split[start].2 as usize] {
            end += 1;
        }
        scan_account(&split[start..end], edges, readers);
        start = end;
    }
}

/// Flat conflict edges: `deps[offsets[i]..offsets[i + 1]]` are the direct
/// dependencies of transaction `i`, in no particular order and possibly
/// with duplicates (one per conflicting account). Every dep is `< i`.
/// [`dependencies`] sorts and deduplicates; [`plan_implicit`] levels over
/// the raw form, where duplicates cannot change the maximum.
fn conflict_edges(meta: &[TxMetadata]) -> (Vec<usize>, Vec<u32>) {
    let total_accesses: usize = meta
        .iter()
        .map(|tx| tx.reads.len().saturating_add(tx.writes.len()))
        .fold(0usize, usize::saturating_add);
    // Records pack tx and access index into u32s. Inputs past those bounds
    // cannot exist in memory as `TxMetadata` (each entry carries two
    // `Vec`s), but fail safe to the hash-map walk rather than truncating.
    if meta.len() > (u32::MAX >> 1) as usize || total_accesses > u32::MAX as usize {
        return conflict_edges_fallback(meta);
    }

    let mut ids: Vec<AccountId> = Vec::with_capacity(total_accesses);
    let mut records: Vec<AccessRecord> = Vec::with_capacity(total_accesses);
    for (i, tx) in meta.iter().enumerate() {
        let packed = (i as u32) << 1;
        for account in &tx.writes {
            records.push((fingerprint(account), packed | 1, ids.len() as u32));
            ids.push(*account);
        }
        for account in &tx.reads {
            records.push((fingerprint(account), packed, ids.len() as u32));
            ids.push(*account);
        }
    }
    // Stable sort by fingerprint only: transaction-major emission order is
    // preserved inside each group, giving the chain scan ascending tx.
    records.sort_by_key(|record| record.0);

    let mut edges: Vec<(u32, u32)> = Vec::new();
    let mut readers: Vec<u32> = Vec::new();
    let mut idx = 0;
    while idx < records.len() {
        let mut run_end = idx + 1;
        while run_end < records.len() && records[run_end].0 == records[idx].0 {
            run_end += 1;
        }
        scan_fingerprint_run(&records[idx..run_end], &ids, &mut edges, &mut readers);
        idx = run_end;
    }
    drop(records);
    drop(ids);

    // Counting-sort edges by transaction into flat offsets + deps.
    let mut offsets = vec![0usize; meta.len() + 1];
    for &(tx, _) in &edges {
        offsets[tx as usize + 1] += 1;
    }
    for i in 0..meta.len() {
        offsets[i + 1] += offsets[i];
    }
    let mut deps = vec![0u32; edges.len()];
    let mut cursor = offsets.clone();
    for &(tx, dep) in &edges {
        deps[cursor[tx as usize]] = dep;
        cursor[tx as usize] += 1;
    }
    (offsets, deps)
}

/// Hash-map chain walk, retained only for inputs too large to pack into
/// the fingerprint-sort records (see [`conflict_edges`]). Same edge
/// semantics; output is the same flat form, transaction-major.
fn conflict_edges_fallback(meta: &[TxMetadata]) -> (Vec<usize>, Vec<u32>) {
    #[derive(Default)]
    struct AccountChain {
        last_writer: Option<usize>,
        readers_since_writer: Vec<usize>,
    }

    let mut chains: HashMap<AccountId, AccountChain> = HashMap::new();
    let mut offsets: Vec<usize> = Vec::with_capacity(meta.len() + 1);
    offsets.push(0);
    let mut deps: Vec<u32> = Vec::new();

    for (i, tx) in meta.iter().enumerate() {
        // Deduplicate accesses at intake: duplicate reads/writes in
        // manually built metadata must not inflate reader lists or
        // dependency work. First-occurrence order.
        let write_set: HashSet<&AccountId> = if tx.reads.is_empty() {
            HashSet::new()
        } else {
            tx.writes.iter().collect()
        };
        let mut seen_writes: HashSet<&AccountId> = HashSet::new();
        let unique_writes: Vec<&AccountId> =
            tx.writes.iter().filter(|a| seen_writes.insert(a)).collect();
        let mut seen_reads: HashSet<&AccountId> = HashSet::new();
        let unique_reads: Vec<&AccountId> =
            tx.reads.iter().filter(|a| seen_reads.insert(a)).collect();

        // Phase 1: collect edges from the chain state left by earlier
        // transactions only, so a transaction never depends on itself.
        for account in &unique_writes {
            if let Some(chain) = chains.get(*account) {
                if chain.readers_since_writer.is_empty() {
                    if let Some(writer) = chain.last_writer {
                        deps.push(writer as u32);
                    }
                } else {
                    deps.extend(chain.readers_since_writer.iter().map(|&r| r as u32));
                }
            }
        }
        for account in &unique_reads {
            if write_set.contains(account) {
                continue;
            }
            if let Some(chain) = chains.get(*account)
                && let Some(writer) = chain.last_writer
            {
                deps.push(writer as u32);
            }
        }
        offsets.push(deps.len());

        // Phase 2: advance the chains.
        for account in &unique_writes {
            let chain = chains.entry(**account).or_default();
            chain.last_writer = Some(i);
            chain.readers_since_writer.clear();
        }
        for account in &unique_reads {
            if write_set.contains(account) {
                continue;
            }
            chains
                .entry(**account)
                .or_default()
                .readers_since_writer
                .push(i);
        }
    }
    (offsets, deps)
}

/// Computes the direct dependencies of every transaction.
///
/// `deps[i]` lists the indices that must complete before transaction `i`,
/// sorted ascending with duplicates removed. A dependency exists exactly for
/// the immediate predecessors in each touched account's chain:
///
/// - write after write: depends on the previous writer;
/// - read after write: depends on the previous writer;
/// - write after read: depends on every reader since the previous writer
///   (those readers are mutually independent, so each edge is required, and
///   they already order the previous writer transitively);
/// - read after read: no dependency.
///
/// Older conflicting transactions are ordered transitively through these
/// immediate predecessors, so every conflicting pair still executes in
/// canonical order even though only immediate edges are emitted. All
/// dependency indices are smaller than `i`.
///
/// `reads`/`writes` are expected to be deduplicated with write winning over
/// read (as produced by metadata derivation), but duplicates and an account
/// appearing as both read and write are handled without self-dependencies:
/// such an account is treated as written.
pub fn dependencies(meta: &[TxMetadata]) -> Vec<Vec<usize>> {
    let (offsets, flat) = conflict_edges(meta);
    (0..meta.len())
        .map(|i| {
            let mut deps: Vec<usize> = flat[offsets[i]..offsets[i + 1]]
                .iter()
                .map(|&dep| dep as usize)
                .collect();
            deps.sort_unstable();
            deps.dedup();
            deps
        })
        .collect()
}

/// Builds the implicit execution plan for `meta`.
///
/// Each transaction's level is `0` when it has no dependencies, otherwise
/// `1 + max(level of its dependencies)`. Waves group transactions by level,
/// sorted by `seq` inside each wave; `order` is the waves flattened. Because
/// dependency indices always precede the dependent transaction, levels are
/// assigned in one forward pass over the flat conflict edges.
pub fn plan_implicit(meta: &[TxMetadata]) -> ExecutionPlan {
    let (offsets, flat) = conflict_edges(meta);

    let mut levels: Vec<usize> = Vec::with_capacity(meta.len());
    let mut wave_count = 0usize;
    for i in 0..meta.len() {
        let level = flat[offsets[i]..offsets[i + 1]]
            .iter()
            .map(|&dep| levels[dep as usize] + 1)
            .max()
            .unwrap_or(0);
        wave_count = wave_count.max(level + 1);
        levels.push(level);
    }

    // Exact-capacity waves from a level histogram: no growth reallocations
    // when one wave holds most of the batch.
    let mut counts = vec![0usize; wave_count];
    for &level in &levels {
        counts[level] += 1;
    }
    let mut waves: Vec<Vec<usize>> = counts.iter().map(|&c| Vec::with_capacity(c)).collect();
    for (i, &level) in levels.iter().enumerate() {
        waves[level].push(i);
    }
    for wave in &mut waves {
        // Indices enter a wave in slice order, which is already `seq`
        // order under the canonical precondition; only pay the sort when
        // a caller handed over out-of-order `seq` values.
        let sorted = wave
            .windows(2)
            .all(|pair| (meta[pair[0]].seq, pair[0]) <= (meta[pair[1]].seq, pair[1]));
        if !sorted {
            wave.sort_by_key(|&i| (meta[i].seq, i));
        }
    }

    let order: Vec<usize> = waves.iter().flatten().copied().collect();
    let total_compute = meta
        .iter()
        .fold(0u64, |sum, tx| sum.saturating_add(tx.compute_units));

    ExecutionPlan {
        order,
        critical_path: waves.len(),
        waves,
        total_compute,
    }
}

/// Why a metadata slice, an [`ExecutionPlan`], or a CU-packing request was
/// rejected by the checked entry points in this module
/// ([`plan_implicit_checked`], [`plan_packed_cu`], [`validate_plan`],
/// [`validate_plan_with_limits`]).
///
/// Rejection is fail-closed and deterministic: checks run in a fixed order
/// over slice/wave order, so the same invalid input always yields the same
/// first error. Nothing is silently dropped, clamped, or repaired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlanError {
    /// `seq` did not strictly increase with slice position; `index` is the
    /// first offending transaction. Canonical order is a precondition of
    /// the conflict semantics, so checked planning refuses to guess.
    SeqNotStrictlyIncreasing { index: usize },
    /// Two transactions carry the same id; `index` is the repeat. A batch
    /// containing the same transaction twice must not be scheduled twice.
    DuplicateTxId { index: usize },
    /// `tx_index` disagrees with the slice position. Plan indices are
    /// slice positions, so mismatched metadata would mislabel execution.
    TxIndexMismatch { index: usize, tx_index: usize },
    /// A wave contains no transactions. Empty waves are never produced by
    /// this module and would inflate `critical_path`.
    EmptyWave { wave: usize },
    /// A wave references an index outside the metadata slice.
    IndexOutOfRange { index: usize },
    /// A transaction appears in the waves more than once.
    DuplicateIndex { index: usize },
    /// A transaction never appears in the waves.
    MissingIndex { index: usize },
    /// `order` is not exactly `waves` flattened.
    OrderMismatch,
    /// `critical_path` does not equal the wave count.
    CriticalPathMismatch { expected: usize, actual: usize },
    /// `total_compute` does not equal the saturating CU sum of `meta`.
    TotalComputeMismatch { expected: u64, actual: u64 },
    /// Indices inside a wave are not sorted by `(seq, index)`.
    WaveNotSeqSorted { wave: usize },
    /// `tx` is scheduled in the same wave as, or an earlier wave than, a
    /// transaction it directly depends on. Conflicting transactions must
    /// land in strictly increasing waves.
    DependencyNotEarlier { tx: usize, dep: usize },
    /// The per-wave CU limit is zero; no transaction could ever be packed
    /// (not even a zero-CU one is admitted under a zero bound, so the
    /// misconfiguration surfaces instead of packing unboundedly).
    ZeroWaveCuLimit,
    /// The per-wave transaction-count limit is zero.
    ZeroWaveTxLimit,
    /// One transaction's CU alone exceeds the per-wave CU limit, so no
    /// valid packing exists. Reported for the first such transaction in
    /// slice order; the transaction is never split or dropped.
    TxExceedsWaveCu {
        tx: usize,
        compute_units: u64,
        limit: u64,
    },
    /// A wave's CU sum exceeds the per-wave CU limit. `total` saturates
    /// at `u64::MAX` on overflow rather than wrapping under the limit.
    WaveCuExceeded { wave: usize, total: u64, limit: u64 },
    /// A wave holds more transactions than the per-wave limit.
    WaveTxCountExceeded {
        wave: usize,
        count: usize,
        limit: usize,
    },
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanError::SeqNotStrictlyIncreasing { index } => {
                write!(f, "seq not strictly increasing at index {index}")
            }
            PlanError::DuplicateTxId { index } => {
                write!(f, "duplicate transaction id at index {index}")
            }
            PlanError::TxIndexMismatch { index, tx_index } => write!(
                f,
                "tx_index {tx_index} does not match slice position {index}"
            ),
            PlanError::EmptyWave { wave } => write!(f, "wave {wave} is empty"),
            PlanError::IndexOutOfRange { index } => {
                write!(f, "plan index {index} is out of range")
            }
            PlanError::DuplicateIndex { index } => {
                write!(f, "plan index {index} appears more than once")
            }
            PlanError::MissingIndex { index } => {
                write!(f, "plan index {index} is missing")
            }
            PlanError::OrderMismatch => write!(f, "order is not waves flattened"),
            PlanError::CriticalPathMismatch { expected, actual } => write!(
                f,
                "critical_path {actual} does not equal wave count {expected}"
            ),
            PlanError::TotalComputeMismatch { expected, actual } => {
                write!(f, "total_compute {actual} does not equal CU sum {expected}")
            }
            PlanError::WaveNotSeqSorted { wave } => {
                write!(f, "wave {wave} is not sorted by (seq, index)")
            }
            PlanError::DependencyNotEarlier { tx, dep } => write!(
                f,
                "transaction {tx} is not in a strictly later wave than dependency {dep}"
            ),
            PlanError::ZeroWaveCuLimit => write!(f, "per-wave CU limit is zero"),
            PlanError::ZeroWaveTxLimit => {
                write!(f, "per-wave transaction limit is zero")
            }
            PlanError::TxExceedsWaveCu {
                tx,
                compute_units,
                limit,
            } => write!(
                f,
                "transaction {tx} needs {compute_units} CU, over the per-wave limit {limit}"
            ),
            PlanError::WaveCuExceeded { wave, total, limit } => write!(
                f,
                "wave {wave} totals {total} CU, over the per-wave limit {limit}"
            ),
            PlanError::WaveTxCountExceeded { wave, count, limit } => write!(
                f,
                "wave {wave} holds {count} transactions, over the per-wave limit {limit}"
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// Hard bounds for CU-packed scheduling ([`plan_packed_cu`]) and for
/// validating a plan against those bounds ([`validate_plan_with_limits`]).
///
/// Both bounds must be non-zero. A wave is valid only when its transaction
/// count is at most `max_tx_per_wave` **and** the sum of its transactions'
/// `compute_units` is at most `max_cu_per_wave` (equality is allowed).
/// These are packing bounds for one wave (one parallel step), not a block
/// CU budget: total block CU is still `plan.total_compute`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CuPackingLimits {
    /// Maximum summed `compute_units` in any single wave.
    pub max_cu_per_wave: u64,
    /// Maximum number of transactions in any single wave.
    pub max_tx_per_wave: usize,
}

impl CuPackingLimits {
    fn check(&self) -> Result<(), PlanError> {
        if self.max_cu_per_wave == 0 {
            return Err(PlanError::ZeroWaveCuLimit);
        }
        if self.max_tx_per_wave == 0 {
            return Err(PlanError::ZeroWaveTxLimit);
        }
        Ok(())
    }
}

/// Enforce the canonical-order precondition the conflict semantics rely on:
/// `seq` strictly increasing with slice position, unique transaction ids,
/// and `tx_index` equal to slice position. First violation in slice order
/// is reported.
fn validate_canonical(meta: &[TxMetadata]) -> Result<(), PlanError> {
    let mut ids: BTreeSet<crate::types::TxId> = BTreeSet::new();
    for (index, tx) in meta.iter().enumerate() {
        if tx.tx_index != index {
            return Err(PlanError::TxIndexMismatch {
                index,
                tx_index: tx.tx_index,
            });
        }
        if index > 0 && tx.seq <= meta[index - 1].seq {
            return Err(PlanError::SeqNotStrictlyIncreasing { index });
        }
        if !ids.insert(tx.id) {
            return Err(PlanError::DuplicateTxId { index });
        }
    }
    Ok(())
}

/// [`plan_implicit`] with the canonical-order precondition enforced instead
/// of assumed: non-increasing `seq`, duplicate transaction ids, and
/// `tx_index`/position mismatches are rejected with [`PlanError`].
/// On canonical metadata the result is identical to [`plan_implicit`].
pub fn plan_implicit_checked(meta: &[TxMetadata]) -> Result<ExecutionPlan, PlanError> {
    validate_canonical(meta)?;
    Ok(plan_implicit(meta))
}

/// Validate that `plan` is a well-formed, conflict-safe schedule for
/// `meta`, rejecting any invalid plan rather than trusting its producer
/// (a plan may come from another scheduler, a cache, or the wire).
///
/// Checks, in deterministic order: every wave non-empty; every index in
/// range and appearing exactly once across the waves (none missing);
/// `order` exactly `waves` flattened; `critical_path` equal to the wave
/// count; `total_compute` equal to the saturating CU sum; indices inside
/// each wave sorted by `(seq, index)`; and every direct dependency (see
/// [`dependencies`]) in a strictly earlier wave than its dependent, which
/// also orders every conflicting pair into strictly increasing waves.
///
/// This validates the plan against the metadata as given; it does not
/// require canonical `seq`/id metadata (use [`plan_implicit_checked`] or
/// [`plan_packed_cu`] for that) and imposes no CU bound (see
/// [`validate_plan_with_limits`]).
pub fn validate_plan(meta: &[TxMetadata], plan: &ExecutionPlan) -> Result<(), PlanError> {
    let mut wave_of: Vec<Option<usize>> = vec![None; meta.len()];
    for (wave, indices) in plan.waves.iter().enumerate() {
        if indices.is_empty() {
            return Err(PlanError::EmptyWave { wave });
        }
        for &index in indices {
            if index >= meta.len() {
                return Err(PlanError::IndexOutOfRange { index });
            }
            if wave_of[index].is_some() {
                return Err(PlanError::DuplicateIndex { index });
            }
            wave_of[index] = Some(wave);
        }
    }
    for (index, wave) in wave_of.iter().enumerate() {
        if wave.is_none() {
            return Err(PlanError::MissingIndex { index });
        }
    }
    if plan.order.len() != meta.len()
        || plan
            .order
            .iter()
            .copied()
            .ne(plan.waves.iter().flatten().copied())
    {
        return Err(PlanError::OrderMismatch);
    }
    if plan.critical_path != plan.waves.len() {
        return Err(PlanError::CriticalPathMismatch {
            expected: plan.waves.len(),
            actual: plan.critical_path,
        });
    }
    let expected_compute = meta
        .iter()
        .fold(0u64, |sum, tx| sum.saturating_add(tx.compute_units));
    if plan.total_compute != expected_compute {
        return Err(PlanError::TotalComputeMismatch {
            expected: expected_compute,
            actual: plan.total_compute,
        });
    }
    for (wave, indices) in plan.waves.iter().enumerate() {
        let sorted = indices
            .windows(2)
            .all(|pair| (meta[pair[0]].seq, pair[0]) < (meta[pair[1]].seq, pair[1]));
        if !sorted {
            return Err(PlanError::WaveNotSeqSorted { wave });
        }
    }
    for (tx, deps) in dependencies(meta).iter().enumerate() {
        for &dep in deps {
            // Both are present: completeness was checked above.
            if wave_of[dep] >= wave_of[tx] {
                return Err(PlanError::DependencyNotEarlier { tx, dep });
            }
        }
    }
    Ok(())
}

/// [`validate_plan`] plus the CU packing bounds: zero limits are rejected,
/// and every wave must satisfy both `max_tx_per_wave` and
/// `max_cu_per_wave` (equality allowed; the CU sum saturates instead of
/// wrapping, so overflow can never sneak under the limit).
pub fn validate_plan_with_limits(
    meta: &[TxMetadata],
    plan: &ExecutionPlan,
    limits: CuPackingLimits,
) -> Result<(), PlanError> {
    limits.check()?;
    validate_plan(meta, plan)?;
    for (wave, indices) in plan.waves.iter().enumerate() {
        if indices.len() > limits.max_tx_per_wave {
            return Err(PlanError::WaveTxCountExceeded {
                wave,
                count: indices.len(),
                limit: limits.max_tx_per_wave,
            });
        }
        let total = indices.iter().fold(0u64, |sum, &index| {
            sum.saturating_add(meta[index].compute_units)
        });
        if total > limits.max_cu_per_wave {
            return Err(PlanError::WaveCuExceeded {
                wave,
                total,
                limit: limits.max_cu_per_wave,
            });
        }
    }
    Ok(())
}

/// Deterministic conflict scheduling under hard per-wave CU and
/// transaction-count bounds (ACGE critical-path packing).
///
/// Waves are built one at a time. A transaction is *ready* when every
/// direct dependency (see [`dependencies`]) sits in a strictly earlier
/// wave. Ready transactions are considered in a fixed priority order —
/// downstream critical-path height descending (longest dependency chain
/// starting at the transaction), then `seq`, then slice index — and each
/// is admitted to the current wave if it still fits both bounds;
/// one that does not fit the remaining CU is deferred to a later wave
/// while smaller ready transactions behind it may still fill the wave
/// (scan-fill). Newly unblocked transactions never join the wave that
/// unblocked them. Indices inside each emitted wave are sorted by
/// `(seq, index)`, matching [`ExecutionPlan`]'s contract; selection
/// priority decides membership, not presentation order.
///
/// Guarantees on success: every transaction appears exactly once;
/// conflicting pairs land in strictly increasing waves; every wave
/// satisfies both bounds; and the plan passes
/// [`validate_plan_with_limits`] (it is re-validated before returning, so
/// an internal bug fails closed instead of emitting an invalid plan).
/// With bounds large enough for the whole batch the result equals
/// [`plan_implicit`]. The same metadata and bounds always produce a
/// byte-identical plan: no hashing, randomness, or wall-clock input.
///
/// Rejections (never a partial or clamped plan): zero limits,
/// non-canonical metadata (see [`plan_implicit_checked`]), and any single
/// transaction whose CU exceeds `max_cu_per_wave`
/// ([`PlanError::TxExceedsWaveCu`], first in slice order).
///
/// Cost: `O(E + n log n + R)` where `E` is the dependency-edge count and
/// `R` the ready-set scans; a wave scan stops once the transaction bound
/// fills, but CU-bound waves may scan the whole ready set, so the worst
/// case is `O(n * waves)`. `critical_path` in the result is the wave
/// count (packing can exceed the dependency critical path), matching the
/// greedy baseline's convention.
pub fn plan_packed_cu(
    meta: &[TxMetadata],
    limits: CuPackingLimits,
) -> Result<ExecutionPlan, PlanError> {
    limits.check()?;
    validate_canonical(meta)?;
    for (index, tx) in meta.iter().enumerate() {
        if tx.compute_units > limits.max_cu_per_wave {
            return Err(PlanError::TxExceedsWaveCu {
                tx: index,
                compute_units: tx.compute_units,
                limit: limits.max_cu_per_wave,
            });
        }
    }

    let deps = dependencies(meta);
    let n = meta.len();
    // Successors and downstream critical-path height. Dependency indices
    // are always smaller than the dependent, so one reverse pass levels
    // heights exactly.
    let mut successors: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut remaining_deps: Vec<usize> = Vec::with_capacity(n);
    for (tx, tx_deps) in deps.iter().enumerate() {
        remaining_deps.push(tx_deps.len());
        for &dep in tx_deps {
            successors[dep].push(tx);
        }
    }
    let mut height = vec![1usize; n];
    for tx in (0..n).rev() {
        for &succ in &successors[tx] {
            height[tx] = height[tx].max(height[succ] + 1);
        }
    }

    // Ready set keyed by the fixed priority order; the key is total
    // (index breaks every tie), so iteration is fully deterministic.
    type Priority = (Reverse<usize>, u64, usize);
    let priority = |tx: usize| -> Priority { (Reverse(height[tx]), meta[tx].seq, tx) };
    let mut ready: BTreeSet<Priority> = (0..n)
        .filter(|&tx| remaining_deps[tx] == 0)
        .map(priority)
        .collect();

    let mut waves: Vec<Vec<usize>> = Vec::new();
    let mut scheduled = 0usize;
    while scheduled < n {
        // `ready` cannot be empty here: dependencies only point to
        // earlier indices, so the unscheduled subgraph is acyclic and
        // always has a source; and the first ready transaction always
        // fits an empty wave (its CU was checked against the limit), so
        // every wave makes progress.
        let mut wave: Vec<usize> = Vec::new();
        let mut wave_cu: u64 = 0;
        for &(_, _, tx) in ready.iter() {
            if wave.len() >= limits.max_tx_per_wave {
                break;
            }
            let cu = meta[tx].compute_units;
            if wave_cu.saturating_add(cu) <= limits.max_cu_per_wave {
                wave.push(tx);
                wave_cu = wave_cu.saturating_add(cu);
            }
        }
        debug_assert!(!wave.is_empty(), "packing wave made no progress");
        for &tx in &wave {
            ready.remove(&priority(tx));
        }
        scheduled += wave.len();
        // Unblock successors only after the wave closes: a dependent
        // must land in a strictly later wave than its dependency.
        let mut unblocked: Vec<usize> = Vec::new();
        for &tx in &wave {
            for &succ in &successors[tx] {
                remaining_deps[succ] -= 1;
                if remaining_deps[succ] == 0 {
                    unblocked.push(succ);
                }
            }
        }
        for tx in unblocked {
            ready.insert(priority(tx));
        }
        wave.sort_by_key(|&tx| (meta[tx].seq, tx));
        waves.push(wave);
    }

    let order: Vec<usize> = waves.iter().flatten().copied().collect();
    let total_compute = meta
        .iter()
        .fold(0u64, |sum, tx| sum.saturating_add(tx.compute_units));
    let plan = ExecutionPlan {
        order,
        critical_path: waves.len(),
        waves,
        total_compute,
    };
    validate_plan_with_limits(meta, &plan, limits)?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acct(n: u8) -> AccountId {
        [n; 32]
    }

    fn meta(seq: u64, reads: &[u8], writes: &[u8], compute_units: u64) -> TxMetadata {
        TxMetadata {
            tx_index: seq as usize,
            id: [seq as u8; 32],
            seq,
            reads: reads.iter().map(|&n| acct(n)).collect(),
            writes: writes.iter().map(|&n| acct(n)).collect(),
            compute_units,
        }
    }

    #[test]
    fn empty_input_is_empty_plan() {
        assert_eq!(dependencies(&[]), Vec::<Vec<usize>>::new());
        let plan = plan_implicit(&[]);
        assert!(plan.order.is_empty());
        assert!(plan.waves.is_empty());
        assert_eq!(plan.critical_path, 0);
        assert_eq!(plan.total_compute, 0);
    }

    #[test]
    fn independent_transactions_form_one_wave() {
        let txs: Vec<TxMetadata> = (0..8)
            .map(|i| meta(i, &[100 + i as u8], &[i as u8], 10))
            .collect();
        assert!(dependencies(&txs).iter().all(|d| d.is_empty()));
        let plan = plan_implicit(&txs);
        assert_eq!(plan.waves, vec![(0..8).collect::<Vec<usize>>()]);
        assert_eq!(plan.order, (0..8).collect::<Vec<usize>>());
        assert_eq!(plan.critical_path, 1);
        assert_eq!(plan.total_compute, 80);
    }

    #[test]
    fn hot_account_writers_serialize_with_immediate_edges_only() {
        let txs: Vec<TxMetadata> = (0..6).map(|i| meta(i, &[], &[7], 1)).collect();
        let deps = dependencies(&txs);
        assert_eq!(deps[0], Vec::<usize>::new());
        for (i, dep) in deps.iter().enumerate().take(6).skip(1) {
            // Only the immediate predecessor, never the whole history.
            assert_eq!(*dep, vec![i - 1]);
        }
        let plan = plan_implicit(&txs);
        assert_eq!(plan.waves.len(), 6);
        assert!(plan.waves.iter().all(|w| w.len() == 1));
        assert_eq!(plan.order, (0..6).collect::<Vec<usize>>());
        assert_eq!(plan.critical_path, 6);
    }

    #[test]
    fn read_read_has_no_dependency() {
        let txs = vec![
            meta(0, &[1], &[], 1),
            meta(1, &[1], &[], 1),
            meta(2, &[1], &[], 1),
        ];
        assert!(dependencies(&txs).iter().all(|d| d.is_empty()));
        assert_eq!(plan_implicit(&txs).waves.len(), 1);
    }

    #[test]
    fn write_read_and_read_write_conflicts() {
        // Write then read: reader depends on writer.
        let txs = vec![meta(0, &[], &[1], 1), meta(1, &[1], &[], 1)];
        assert_eq!(dependencies(&txs), vec![vec![], vec![0]]);

        // Read then write: writer depends on reader.
        let txs = vec![meta(0, &[1], &[], 1), meta(1, &[], &[1], 1)];
        assert_eq!(dependencies(&txs), vec![vec![], vec![0]]);
    }

    #[test]
    fn writer_depends_on_every_reader_since_last_writer() {
        let txs = vec![
            meta(0, &[], &[1], 1), // writer
            meta(1, &[1], &[], 1), // reader
            meta(2, &[1], &[], 1), // reader, independent of tx 1
            meta(3, &[], &[1], 1), // must wait for both readers, not tx 0
            meta(4, &[1], &[], 1), // depends only on the latest writer
        ];
        let deps = dependencies(&txs);
        assert_eq!(deps[1], vec![0]);
        assert_eq!(deps[2], vec![0]);
        assert_eq!(deps[3], vec![1, 2]);
        assert_eq!(deps[4], vec![3]);
        let plan = plan_implicit(&txs);
        assert_eq!(plan.waves, vec![vec![0], vec![1, 2], vec![3], vec![4]]);
    }

    #[test]
    fn transitive_predecessors_get_no_direct_edge() {
        // W, R, W: the second writer reaches the first through the reader.
        let txs = vec![
            meta(0, &[], &[1], 1),
            meta(1, &[1], &[], 1),
            meta(2, &[], &[1], 1),
        ];
        assert_eq!(dependencies(&txs)[2], vec![1]);

        // W, W, R: the reader depends only on the latest writer.
        let txs = vec![
            meta(0, &[], &[1], 1),
            meta(1, &[], &[1], 1),
            meta(2, &[1], &[], 1),
        ];
        assert_eq!(dependencies(&txs)[2], vec![1]);
    }

    #[test]
    fn diamond_levels_and_total_compute() {
        let txs = vec![
            meta(0, &[], &[1], 100),
            meta(1, &[1], &[2], 200),
            meta(2, &[1], &[3], 300),
            meta(3, &[2, 3], &[], 400),
        ];
        let plan = plan_implicit(&txs);
        assert_eq!(plan.waves, vec![vec![0], vec![1, 2], vec![3]]);
        assert_eq!(plan.order, vec![0, 1, 2, 3]);
        assert_eq!(plan.critical_path, 3);
        assert_eq!(plan.total_compute, 1000);
    }

    #[test]
    fn wave_indices_sorted_by_seq() {
        // Independent transactions: no deps, so wave order follows seq.
        let mut txs = vec![
            meta(2, &[], &[1], 1),
            meta(0, &[], &[2], 1),
            meta(1, &[], &[3], 1),
        ];
        for (i, tx) in txs.iter_mut().enumerate() {
            tx.tx_index = i;
        }
        let plan = plan_implicit(&txs);
        assert_eq!(plan.waves, vec![vec![1, 2, 0]]);
        assert_eq!(plan.order, vec![1, 2, 0]);
    }

    #[test]
    fn duplicate_and_read_write_same_account_has_no_self_dependency() {
        let txs = vec![
            meta(0, &[1, 1], &[1, 1], 1),
            meta(1, &[1], &[], 1),
            meta(2, &[], &[1, 1], 1),
        ];
        let deps = dependencies(&txs);
        assert_eq!(deps[0], Vec::<usize>::new());
        assert_eq!(deps[1], vec![0]);
        assert_eq!(deps[2], vec![1]);
    }

    #[test]
    fn total_compute_saturates_instead_of_overflowing() {
        let txs = vec![meta(0, &[], &[1], u64::MAX), meta(1, &[], &[2], 1)];
        assert_eq!(plan_implicit(&txs).total_compute, u64::MAX);
    }

    /// Deterministic xorshift64* PRNG for property-style workloads.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    fn random_workload(seed: u64, tx_count: usize, account_pool: u64) -> Vec<TxMetadata> {
        let mut rng = XorShift(seed | 1);
        (0..tx_count)
            .map(|i| {
                let mut reads = Vec::new();
                let mut writes = Vec::new();
                for _ in 0..rng.below(4) {
                    reads.push(rng.below(account_pool) as u8);
                }
                for _ in 0..rng.below(3) {
                    writes.push(rng.below(account_pool) as u8);
                }
                reads.sort_unstable();
                reads.dedup();
                writes.sort_unstable();
                writes.dedup();
                // Write wins over read, as metadata derivation guarantees.
                reads.retain(|r| !writes.contains(r));
                meta(i as u64, &reads, &writes, rng.below(1_000))
            })
            .collect()
    }

    /// True when transactions `a` and `b` conflict on some account with at
    /// least one of the two accesses being a write.
    fn conflicts(a: &TxMetadata, b: &TxMetadata) -> bool {
        let writes_a: Vec<&AccountId> = a.writes.iter().collect();
        let writes_b: Vec<&AccountId> = b.writes.iter().collect();
        writes_a
            .iter()
            .any(|w| b.reads.contains(w) || b.writes.contains(w))
            || writes_b.iter().any(|w| a.reads.contains(w))
    }

    fn check_properties(txs: &[TxMetadata]) {
        let deps = dependencies(txs);
        let plan = plan_implicit(txs);

        // Deterministic: identical inputs give identical outputs.
        assert_eq!(deps, dependencies(txs));
        assert_eq!(plan, plan_implicit(txs));

        // Every transaction exactly once; order is waves flattened.
        let mut seen: Vec<usize> = plan.order.clone();
        seen.sort_unstable();
        assert_eq!(seen, (0..txs.len()).collect::<Vec<usize>>());
        let flattened: Vec<usize> = plan.waves.iter().flatten().copied().collect();
        assert_eq!(plan.order, flattened);
        assert_eq!(plan.critical_path, plan.waves.len());
        assert_eq!(
            plan.total_compute,
            txs.iter().map(|t| t.compute_units).sum::<u64>()
        );

        // Wave index per transaction and position in the flattened order.
        let mut wave_of = vec![usize::MAX; txs.len()];
        for (level, wave) in plan.waves.iter().enumerate() {
            // Indices sorted by seq inside the wave.
            let seqs: Vec<u64> = wave.iter().map(|&i| txs[i].seq).collect();
            let mut sorted = seqs.clone();
            sorted.sort_unstable();
            assert_eq!(seqs, sorted);
            for &i in wave {
                wave_of[i] = level;
            }
        }
        let mut position = vec![usize::MAX; txs.len()];
        for (pos, &i) in plan.order.iter().enumerate() {
            position[i] = pos;
        }

        for (i, tx_deps) in deps.iter().enumerate() {
            // Sorted, deduplicated, strictly earlier indices, no self-edge.
            let mut sorted = tx_deps.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(*tx_deps, sorted);
            for &dep in tx_deps {
                assert!(dep < i, "dep {dep} of {i} is not earlier");
                // All deps lie in strictly earlier waves.
                assert!(wave_of[dep] < wave_of[i]);
                // No spurious edges: every direct dep is a real conflict.
                assert!(conflicts(&txs[dep], &txs[i]), "spurious dep {dep} -> {i}");
            }
        }

        // Every conflicting pair preserves canonical order, in strictly
        // increasing waves (there is always a dependency path between them).
        for i in 0..txs.len() {
            for j in (i + 1)..txs.len() {
                if conflicts(&txs[i], &txs[j]) {
                    assert!(position[i] < position[j], "order flipped for {i},{j}");
                    assert!(wave_of[i] < wave_of[j], "same wave for conflict {i},{j}");
                }
            }
        }
    }

    #[test]
    fn property_random_workloads() {
        // Small pools force heavy contention; large pools are mostly
        // independent. Fixed seeds keep failures reproducible.
        for (seed, tx_count, pool) in [
            (1u64, 0usize, 4u64),
            (2, 1, 1),
            (3, 50, 1),
            (4, 200, 2),
            (5, 200, 8),
            (6, 200, 64),
            (7, 500, 4),
            (8, 500, 256),
            (0xDEAD_BEEF, 300, 16),
            (0x1234_5678_9ABC_DEF0, 300, 3),
        ] {
            check_properties(&random_workload(seed, tx_count, pool));
        }
    }

    #[test]
    fn property_hot_account_fully_serializes() {
        // Every transaction writes the same account: one wave each.
        let txs: Vec<TxMetadata> = (0..128).map(|i| meta(i, &[], &[42], 1)).collect();
        let plan = plan_implicit(&txs);
        assert_eq!(plan.critical_path, 128);
        assert_eq!(plan.order, (0..128).collect::<Vec<usize>>());
        check_properties(&txs);
    }

    #[test]
    fn property_read_only_workload_is_one_wave() {
        let mut rng = XorShift(99);
        let txs: Vec<TxMetadata> = (0..128)
            .map(|i| meta(i, &[rng.below(4) as u8], &[], 1))
            .collect();
        assert!(dependencies(&txs).iter().all(|d| d.is_empty()));
        assert_eq!(plan_implicit(&txs).waves.len(), 1);
        check_properties(&txs);
    }

    #[test]
    fn fingerprint_collision_run_splits_by_exact_account() {
        // Fabricate a run where two distinct accounts share one
        // fingerprint, interleaved in transaction order. Account A:
        // tx0 writes, tx2 reads. Account B: tx1 writes, tx3 writes.
        // Exact splitting must yield edges (2,0) and (3,1) only — a
        // fingerprint-trusting scan would invent cross-account edges.
        let ids = vec![acct(1), acct(2), acct(1), acct(2)];
        let run: Vec<AccessRecord> = vec![
            (0xDEAD, 1, 0),          // tx0 write A
            (0xDEAD, 1 << 1 | 1, 1), // tx1 write B
            (0xDEAD, 2 << 1, 2),     // tx2 read A
            (0xDEAD, 3 << 1 | 1, 3), // tx3 write B
        ];
        let mut edges = Vec::new();
        let mut readers = Vec::new();
        scan_fingerprint_run(&run, &ids, &mut edges, &mut readers);
        edges.sort_unstable();
        assert_eq!(edges, vec![(2, 0), (3, 1)]);
    }

    #[test]
    fn fallback_edges_match_fingerprint_sort_edges() {
        // The oversized-input fallback must emit the same edge set as the
        // fingerprint-sort path (order may differ; sorted sets must not).
        let sorted_set = |meta: &[TxMetadata], edges: (Vec<usize>, Vec<u32>)| -> Vec<Vec<usize>> {
            let (offsets, flat) = edges;
            (0..meta.len())
                .map(|i| {
                    let mut deps: Vec<usize> = flat[offsets[i]..offsets[i + 1]]
                        .iter()
                        .map(|&dep| dep as usize)
                        .collect();
                    deps.sort_unstable();
                    deps.dedup();
                    deps
                })
                .collect()
        };
        for (seed, tx_count, pool) in [(1u64, 200usize, 2u64), (2, 300, 8), (3, 300, 64)] {
            let txs = random_workload(seed, tx_count, pool);
            assert_eq!(
                sorted_set(&txs, conflict_edges(&txs)),
                sorted_set(&txs, conflict_edges_fallback(&txs)),
                "seed {seed}"
            );
        }
        // Duplicates and read/write overlap take the same set both ways.
        let txs = vec![
            meta(0, &[1, 1, 2], &[1, 1], 1),
            meta(1, &[1], &[2, 2], 1),
            meta(2, &[], &[1, 2], 1),
        ];
        assert_eq!(
            sorted_set(&txs, conflict_edges(&txs)),
            sorted_set(&txs, conflict_edges_fallback(&txs))
        );
    }

    #[test]
    fn access_record_is_sixteen_bytes() {
        // The measured design point: one 16-byte record per access.
        assert_eq!(std::mem::size_of::<AccessRecord>(), 16);
    }
}
