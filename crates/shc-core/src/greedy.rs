//! Greedy account-lock batching simulation and plan metrics.
//!
//! [`plan_greedy`] models the classic account-lock batching strategy used as
//! a comparison baseline for the implicit dependency scheduler in
//! [`crate::scheduler`]: transactions are scanned once in canonical order
//! and admitted to the current batch while they hold no conflicting lock
//! against that batch and the batch has room. The first transaction that
//! cannot be admitted closes the batch and starts the next one.
//!
//! This is a simulation of scheduling shape only. It executes nothing and
//! makes no claim about any external client's exact internal behaviour.
//!
//! Conventions shared with [`crate::scheduler`]:
//!
//! - Input is assumed to already be in canonical order: slice order is
//!   canonical order, and the indices in a plan are slice positions in
//!   `meta` (which coincide with `TxMetadata::tx_index` for metadata built
//!   by `crate::metadata::derive_metadata`).
//! - A lock conflict between two transactions is a shared account where at
//!   least one side writes (write-write, write-read, or read-write).
//!   Read-read sharing never conflicts.
//! - Metadata is expected to have reads and writes disjoint (write wins),
//!   but both functions here stay correct if an account appears in both
//!   lists or more than once: such an account is treated as written.

use std::collections::{BTreeMap, BTreeSet};

use crate::scheduler::{ExecutionPlan, plan_implicit};
use crate::types::{AccountId, TxMetadata};

/// Summary measurements for an [`ExecutionPlan`] over a metadata slice.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PlanMetrics {
    /// Number of waves/batches in the plan (`plan.waves.len()`).
    pub batches: usize,
    /// The plan's own critical path, passed through from
    /// `plan.critical_path`. For the implicit plan this is the longest
    /// dependency chain; for the greedy plan it equals the batch count,
    /// because batches run strictly one after another.
    pub critical_path: usize,
    /// Size of the largest wave/batch, or 0 for an empty plan.
    pub max_batch: usize,
    /// Mean wave/batch size over the transactions placed in waves, or 0.0
    /// for an empty plan.
    pub avg_batch: f64,
    /// Number of conflicting transaction pairs in the metadata (see
    /// [`plan_metrics`]). This is a property of the workload, not of the
    /// plan, so both sides of [`compare_plans`] report the same value.
    pub lock_conflicts: usize,
}

/// Build a plan by greedy account-lock batching.
///
/// Transactions are scanned once in canonical (slice) order. A transaction
/// is admitted to the current batch if and only if:
///
/// - it has no lock conflict with any transaction already in the batch
///   (no shared account where either side writes), and
/// - the batch currently holds fewer than `workers` transactions.
///
/// Otherwise the current batch is closed and the transaction starts a new
/// batch. There is deliberately no look-ahead: a later transaction is
/// never pulled forward into an earlier batch past a transaction that did
/// not fit, so `order` is exactly canonical order and every transaction
/// appears exactly once. That head-of-line behaviour is the point of the
/// baseline — it is what the implicit dependency scheduler improves on.
///
/// `workers == 0` is clamped to 1 so that every transaction is still
/// placed (one per batch) instead of the plan silently dropping work.
///
/// The returned plan's `critical_path` is the batch count (batches are
/// sequential; 0 for empty input) and `total_compute` is the saturating
/// sum of `compute_units` over all transactions.
pub fn plan_greedy(meta: &[TxMetadata], workers: usize) -> ExecutionPlan {
    let workers = workers.max(1);
    let mut waves: Vec<Vec<usize>> = Vec::new();
    let mut batch: Vec<usize> = Vec::new();
    // Lock state of the current batch: every account it writes, and every
    // account it touches at all. A candidate conflicts iff it writes an
    // account in `batch_accessed` or reads an account in `batch_writes`.
    let mut batch_writes: BTreeSet<AccountId> = BTreeSet::new();
    let mut batch_accessed: BTreeSet<AccountId> = BTreeSet::new();
    let mut total_compute: u64 = 0;

    for (index, tx) in meta.iter().enumerate() {
        total_compute = total_compute.saturating_add(tx.compute_units);
        let conflicts = tx.writes.iter().any(|a| batch_accessed.contains(a))
            || tx.reads.iter().any(|a| batch_writes.contains(a));
        if !batch.is_empty() && (conflicts || batch.len() >= workers) {
            waves.push(std::mem::take(&mut batch));
            batch_writes.clear();
            batch_accessed.clear();
        }
        batch.push(index);
        batch_writes.extend(tx.writes.iter().copied());
        batch_accessed.extend(tx.writes.iter().copied());
        batch_accessed.extend(tx.reads.iter().copied());
    }
    if !batch.is_empty() {
        waves.push(batch);
    }

    let order: Vec<usize> = waves.iter().flat_map(|wave| wave.iter().copied()).collect();
    ExecutionPlan {
        critical_path: waves.len(),
        order,
        waves,
        total_compute,
    }
}

/// Measure `plan` over `meta`.
///
/// - `batches` is `plan.waves.len()`.
/// - `critical_path` is passed through from `plan.critical_path`.
/// - `max_batch` / `avg_batch` describe wave sizes; `avg_batch` divides
///   the number of transactions placed in waves by `batches` and is 0.0
///   when there are no waves.
/// - `lock_conflicts` counts unordered pairs of distinct transactions
///   (earlier, later in canonical slice order) that share at least one
///   account where at least one of the two writes. A pair conflicting on
///   several accounts is counted once; read-read sharing never counts.
///
/// Complexity: an account index is built once, then each transaction's
/// conflicting later neighbours are collected through that index, so the
/// work is proportional to the number of (transaction, conflicting
/// neighbour) incidences rather than to all pairs of transactions. In the
/// worst case — every transaction writing one hot account — that is
/// quadratic, which is inherent: the conflict count itself is quadratic
/// there. Memory stays linear in the input plus one neighbour set. All
/// structures are ordered (`BTreeMap`/`BTreeSet`), so results are
/// deterministic.
pub fn plan_metrics(meta: &[TxMetadata], plan: &ExecutionPlan) -> PlanMetrics {
    let batches = plan.waves.len();
    let placed: usize = plan.waves.iter().map(Vec::len).sum();
    PlanMetrics {
        batches,
        critical_path: plan.critical_path,
        max_batch: plan.waves.iter().map(Vec::len).max().unwrap_or(0),
        avg_batch: if batches == 0 {
            0.0
        } else {
            placed as f64 / batches as f64
        },
        lock_conflicts: count_lock_conflicts(meta),
    }
}

/// Compare the implicit dependency plan against greedy lock batching on
/// the same workload. Returns `(implicit, greedy)`.
///
/// Note the two plans are not bounded the same way: the implicit plan's
/// waves are limited only by dependencies, while greedy batches are also
/// capped at `workers` (clamped to at least 1, as in [`plan_greedy`]).
/// `lock_conflicts` is identical on both sides because it depends only on
/// `meta`.
pub fn compare_plans(meta: &[TxMetadata], workers: usize) -> (PlanMetrics, PlanMetrics) {
    let implicit = plan_implicit(meta);
    let greedy = plan_greedy(meta, workers);
    (plan_metrics(meta, &implicit), plan_metrics(meta, &greedy))
}

/// Count conflicting pairs as documented on [`plan_metrics`].
fn count_lock_conflicts(meta: &[TxMetadata]) -> usize {
    // Per account: indices that write it, and indices that touch it at all.
    // Indices are appended in slice order, so both lists are ascending.
    let mut writers: BTreeMap<AccountId, Vec<usize>> = BTreeMap::new();
    let mut accessors: BTreeMap<AccountId, Vec<usize>> = BTreeMap::new();
    // Normalised per-transaction accesses: deduplicated, write wins.
    let mut normalised: Vec<(BTreeSet<AccountId>, BTreeSet<AccountId>)> =
        Vec::with_capacity(meta.len());
    for (index, tx) in meta.iter().enumerate() {
        let writes: BTreeSet<AccountId> = tx.writes.iter().copied().collect();
        let reads: BTreeSet<AccountId> = tx
            .reads
            .iter()
            .copied()
            .filter(|a| !writes.contains(a))
            .collect();
        for account in &writes {
            writers.entry(*account).or_default().push(index);
            accessors.entry(*account).or_default().push(index);
        }
        for account in &reads {
            accessors.entry(*account).or_default().push(index);
        }
        normalised.push((reads, writes));
    }

    let mut conflicts = 0usize;
    for (index, (reads, writes)) in normalised.iter().enumerate() {
        // Later transactions conflicting with `index`: everyone touching an
        // account it writes, plus everyone writing an account it reads.
        // The set deduplicates neighbours reached via several accounts, so
        // each pair is counted once, at its earlier member.
        let mut neighbours: BTreeSet<usize> = BTreeSet::new();
        for account in writes {
            if let Some(touching) = accessors.get(account) {
                neighbours.extend(touching.iter().copied().filter(|&j| j > index));
            }
        }
        for account in reads {
            if let Some(writing) = writers.get(account) {
                neighbours.extend(writing.iter().copied().filter(|&j| j > index));
            }
        }
        conflicts += neighbours.len();
    }
    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(seed: u8) -> AccountId {
        [seed; 32]
    }

    /// Metadata for transaction `index` reading/writing the given account
    /// seeds. Compute units are `index + 1` so sums are easy to check.
    fn meta(index: usize, reads: &[u8], writes: &[u8]) -> TxMetadata {
        TxMetadata {
            tx_index: index,
            id: [index as u8; 32],
            seq: index as u64,
            reads: reads.iter().map(|&s| account(s)).collect(),
            writes: writes.iter().map(|&s| account(s)).collect(),
            compute_units: index as u64 + 1,
        }
    }

    fn writers(seeds: &[u8]) -> Vec<TxMetadata> {
        seeds
            .iter()
            .enumerate()
            .map(|(i, &s)| meta(i, &[], &[s]))
            .collect()
    }

    #[test]
    fn empty_input() {
        let plan = plan_greedy(&[], 4);
        assert!(plan.order.is_empty());
        assert!(plan.waves.is_empty());
        assert_eq!(plan.critical_path, 0);
        assert_eq!(plan.total_compute, 0);

        let metrics = plan_metrics(&[], &plan);
        assert_eq!(
            metrics,
            PlanMetrics {
                batches: 0,
                critical_path: 0,
                max_batch: 0,
                avg_batch: 0.0,
                lock_conflicts: 0,
            }
        );

        let (implicit, greedy) = compare_plans(&[], 4);
        assert_eq!(implicit, metrics);
        assert_eq!(greedy, metrics);
    }

    #[test]
    fn independent_transactions_fill_batches_to_worker_limit() {
        let meta = writers(&[1, 2, 3, 4, 5, 6]);
        let plan = plan_greedy(&meta, 3);
        assert_eq!(plan.waves, vec![vec![0, 1, 2], vec![3, 4, 5]]);
        assert_eq!(plan.order, vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(plan.critical_path, 2);
        assert_eq!(plan.total_compute, 1 + 2 + 3 + 4 + 5 + 6);

        let metrics = plan_metrics(&meta, &plan);
        assert_eq!(metrics.batches, 2);
        assert_eq!(metrics.critical_path, 2);
        assert_eq!(metrics.max_batch, 3);
        assert_eq!(metrics.avg_batch, 3.0);
        assert_eq!(metrics.lock_conflicts, 0);
    }

    #[test]
    fn more_workers_than_transactions_is_one_batch() {
        let meta = writers(&[1, 2, 3, 4]);
        let plan = plan_greedy(&meta, 100);
        assert_eq!(plan.waves, vec![vec![0, 1, 2, 3]]);
        assert_eq!(plan.critical_path, 1);
        let metrics = plan_metrics(&meta, &plan);
        assert_eq!(metrics.batches, 1);
        assert_eq!(metrics.max_batch, 4);
        assert_eq!(metrics.avg_batch, 4.0);
    }

    #[test]
    fn one_worker_is_fully_sequential() {
        let meta = writers(&[1, 2, 3, 4]);
        let plan = plan_greedy(&meta, 1);
        assert_eq!(plan.waves, vec![vec![0], vec![1], vec![2], vec![3]]);
        assert_eq!(plan.order, vec![0, 1, 2, 3]);
        assert_eq!(plan.critical_path, 4);
        let metrics = plan_metrics(&meta, &plan);
        assert_eq!(metrics.max_batch, 1);
        assert_eq!(metrics.avg_batch, 1.0);
        assert_eq!(metrics.lock_conflicts, 0);
    }

    #[test]
    fn zero_workers_clamps_to_one() {
        let meta = writers(&[1, 2]);
        assert_eq!(plan_greedy(&meta, 0).waves, vec![vec![0], vec![1]]);
    }

    #[test]
    fn hot_account_serialises_everything() {
        let meta = writers(&[9, 9, 9, 9, 9]);
        let plan = plan_greedy(&meta, 8);
        assert_eq!(
            plan.waves,
            vec![vec![0], vec![1], vec![2], vec![3], vec![4]]
        );
        assert_eq!(plan.critical_path, 5);
        let metrics = plan_metrics(&meta, &plan);
        assert_eq!(metrics.batches, 5);
        assert_eq!(metrics.max_batch, 1);
        assert_eq!(metrics.avg_batch, 1.0);
        // Every pair conflicts: 5 choose 2.
        assert_eq!(metrics.lock_conflicts, 10);
    }

    #[test]
    fn read_read_sharing_never_conflicts() {
        let meta = vec![
            meta(0, &[7], &[1]),
            meta(1, &[7], &[2]),
            meta(2, &[7], &[3]),
        ];
        let plan = plan_greedy(&meta, 8);
        assert_eq!(plan.waves, vec![vec![0, 1, 2]]);
        assert_eq!(plan_metrics(&meta, &plan).lock_conflicts, 0);
    }

    #[test]
    fn read_write_and_write_read_conflict() {
        // tx0 reads 7, tx1 writes 7, tx2 reads 7: pairs (0,1) and (1,2)
        // conflict, (0,2) is read-read and does not.
        let meta = vec![meta(0, &[7], &[]), meta(1, &[], &[7]), meta(2, &[7], &[])];
        let plan = plan_greedy(&meta, 8);
        assert_eq!(plan.waves, vec![vec![0], vec![1], vec![2]]);
        assert_eq!(plan_metrics(&meta, &plan).lock_conflicts, 2);
    }

    #[test]
    fn mixed_workload_has_head_of_line_blocking() {
        // tx1 conflicts with tx0 and closes the first batch; tx2 is
        // independent of tx0 but is not pulled forward past tx1.
        let meta = writers(&[1, 1, 2]);
        let plan = plan_greedy(&meta, 10);
        assert_eq!(plan.waves, vec![vec![0], vec![1, 2]]);
        assert_eq!(plan.order, vec![0, 1, 2]);
        let metrics = plan_metrics(&meta, &plan);
        assert_eq!(metrics.batches, 2);
        assert_eq!(metrics.max_batch, 2);
        assert_eq!(metrics.avg_batch, 1.5);
        assert_eq!(metrics.lock_conflicts, 1);
    }

    #[test]
    fn mixed_workload_batches_and_conflict_pairs() {
        // Writes: tx0{1} tx1{2} tx2{1} tx3{3} tx4{2,3} tx5{4}, 3 workers.
        // Greedy: [0,1] (2 conflicts with 0), [2,3] (4 conflicts with 3),
        // [4,5]. Conflicting pairs: (0,2), (1,4), (3,4).
        let meta = vec![
            meta(0, &[], &[1]),
            meta(1, &[], &[2]),
            meta(2, &[], &[1]),
            meta(3, &[], &[3]),
            meta(4, &[], &[2, 3]),
            meta(5, &[], &[4]),
        ];
        let plan = plan_greedy(&meta, 3);
        assert_eq!(plan.waves, vec![vec![0, 1], vec![2, 3], vec![4, 5]]);
        assert_eq!(plan.order, vec![0, 1, 2, 3, 4, 5]);
        let metrics = plan_metrics(&meta, &plan);
        assert_eq!(metrics.batches, 3);
        assert_eq!(metrics.max_batch, 2);
        assert_eq!(metrics.avg_batch, 2.0);
        assert_eq!(metrics.lock_conflicts, 3);
    }

    #[test]
    fn pair_conflicting_on_several_accounts_counts_once() {
        let meta = vec![meta(0, &[3], &[1, 2]), meta(1, &[1], &[2, 3])];
        let plan = plan_greedy(&meta, 8);
        assert_eq!(plan.waves, vec![vec![0], vec![1]]);
        assert_eq!(plan_metrics(&meta, &plan).lock_conflicts, 1);
    }

    #[test]
    fn account_in_both_reads_and_writes_counts_as_write() {
        // Malformed metadata (derive_metadata would drop the read), but the
        // write must still win for locking and conflict counting.
        let meta = vec![meta(0, &[7], &[7]), meta(1, &[7], &[])];
        let plan = plan_greedy(&meta, 8);
        assert_eq!(plan.waves, vec![vec![0], vec![1]]);
        assert_eq!(plan_metrics(&meta, &plan).lock_conflicts, 1);
    }

    #[test]
    fn metrics_pass_through_plan_critical_path() {
        let meta = writers(&[1, 2, 3]);
        let plan = ExecutionPlan {
            order: vec![0, 1, 2],
            waves: vec![vec![0, 1], vec![2]],
            critical_path: 7,
            total_compute: 6,
        };
        let metrics = plan_metrics(&meta, &plan);
        assert_eq!(metrics.batches, 2);
        assert_eq!(metrics.critical_path, 7);
        assert_eq!(metrics.max_batch, 2);
        assert_eq!(metrics.avg_batch, 1.5);
        assert_eq!(metrics.lock_conflicts, 0);
    }

    #[test]
    fn compare_plans_independent_workload() {
        let meta = writers(&[1, 2, 3, 4, 5, 6]);
        let (implicit, greedy) = compare_plans(&meta, 2);
        // No dependencies: the implicit plan is a single wave; greedy is
        // capped at 2 per batch.
        assert_eq!(implicit.batches, 1);
        assert_eq!(implicit.max_batch, 6);
        assert_eq!(implicit.avg_batch, 6.0);
        assert_eq!(greedy.batches, 3);
        assert_eq!(greedy.critical_path, 3);
        assert_eq!(greedy.max_batch, 2);
        assert_eq!(greedy.avg_batch, 2.0);
        assert_eq!(implicit.lock_conflicts, 0);
        assert_eq!(greedy.lock_conflicts, 0);
    }

    #[test]
    fn compare_plans_hot_account() {
        let meta = writers(&[9, 9, 9, 9]);
        let (implicit, greedy) = compare_plans(&meta, 8);
        // A single dependency chain: both plans serialise fully.
        assert_eq!(implicit.batches, 4);
        assert_eq!(implicit.max_batch, 1);
        assert_eq!(greedy.batches, 4);
        assert_eq!(greedy.critical_path, 4);
        assert_eq!(implicit.lock_conflicts, 6);
        assert_eq!(greedy.lock_conflicts, 6);
    }

    #[test]
    fn compare_plans_mixed_workload_shows_greedy_gap() {
        // tx0{1} tx1{1} tx2{2} tx3{3}: implicit waves are [0,2,3] then
        // [1]. Greedy head-of-line blocking gives [0], [1,2], [3]: tx2/tx3
        // cannot move up into the first batch past the conflicting tx1.
        let meta = writers(&[1, 1, 2, 3]);
        let (implicit, greedy) = compare_plans(&meta, 2);
        assert_eq!(implicit.batches, 2);
        assert_eq!(implicit.max_batch, 3);
        assert_eq!(greedy.batches, 3);
        assert_eq!(greedy.max_batch, 2);
        assert_eq!(implicit.lock_conflicts, 1);
        assert_eq!(greedy.lock_conflicts, 1);
    }
}
