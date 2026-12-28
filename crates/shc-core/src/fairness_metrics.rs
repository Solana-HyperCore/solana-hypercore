//! Ordering fairness measurement for one already-ordered transaction list.
//!
//! This module is measurement only, inside the existing protocol rules:
//! it reads an ordered list (for example a replayed block in canonical
//! order) plus a caller-supplied arrival index per transaction, and
//! reports descriptive statistics about how that order relates to fees,
//! arrival, and sender concentration. It never reorders anything, never
//! proposes a different order, and needs no consensus or ordering-rule
//! change. The input slice order is the ordered position; only internal
//! copies are sorted (for arrival ranks and value compression).
//!
//! # What the numbers do and do not show (read before quoting them)
//!
//! - **No MEV verdict.** A high fee placed early, or a late arrival
//!   jumping ahead, is consistent with ordinary fee-priority inclusion
//!   as well as with extraction. These metrics describe an ordering;
//!   they cannot establish intent, profit, or that any transaction was
//!   harmed. There is deliberately no fairness score and no threshold.
//! - **Arrival is observer-dependent.** `arrival_index` is whatever the
//!   caller observed (first-seen order at one node, gossip order, a
//!   fixture's submission order). Different observers see different
//!   arrivals, so displacement and arrival correlation are only as
//!   meaningful as that observation. Gaps in the indices are fine;
//!   only their relative order is used. Equal indices are treated as
//!   simultaneous: such pairs count as tied, and for displacement the
//!   tied transactions keep their ordered relative rank, which gives
//!   the smallest displacement consistent with the observation.
//! - **Sender is a proxy.** `sender` is normally the fee payer. One
//!   actor can control many senders and one sender can serve many
//!   actors, so concentration is a lower bound on actor concentration,
//!   never proof of it.
//! - **Exact integers, no floats.** Correlations are permille in
//!   `-1000..=1000`, truncated toward zero; shares and means are
//!   floored. `None` means the quantity is undefined for this input
//!   (for example every fee equal, or no transactions), not zero.
//!
//! Pair counts are Kendall-style concordant/discordant counts computed
//! in `O(n log n)` with a Fenwick tree over compressed fee/arrival
//! values, so a full block is cheap to measure. Everything is
//! deterministic: the same input always yields the same metrics, and
//! per-sender output has a total sort order with no map-iteration
//! randomness.

use std::collections::BTreeMap;

use crate::types::{AccountId, Transaction};

/// One transaction in an already-ordered list, reduced to the fields
/// fairness measurement needs.
///
/// The transaction's position in the slice handed to
/// [`measure_fairness`] is its ordered position (0-based). `fee` is in
/// lamports (or any consistent unit; only relative order and shares
/// are used). `arrival_index` orders transactions by observed arrival:
/// smaller arrived earlier; gaps and duplicates are allowed (see the
/// module docs for how ties are handled).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OrderedTx {
    /// Sender identity, normally the fee payer. A proxy for the
    /// actor, not proof of one (see module docs).
    pub sender: AccountId,
    /// Fee paid, in lamports.
    pub fee: u64,
    /// Caller-observed arrival order key; smaller arrived earlier.
    pub arrival_index: u64,
}

impl OrderedTx {
    /// Build from parts. The ordered position is supplied later by
    /// the transaction's place in the slice.
    pub fn new(sender: AccountId, fee: u64, arrival_index: u64) -> Self {
        Self {
            sender,
            fee,
            arrival_index,
        }
    }

    /// Reduce a [`Transaction`] to its measurement fields, taking the
    /// fee payer as the sender proxy and `fee` as declared. The
    /// caller supplies the observed `arrival_index`; the transaction
    /// itself carries no arrival information.
    pub fn from_transaction(tx: &Transaction, arrival_index: u64) -> Self {
        Self {
            sender: tx.fee_payer,
            fee: tx.fee,
            arrival_index,
        }
    }
}

/// Fairness statistics for one ordered list. See the module docs for
/// exactly what each family of numbers can and cannot establish.
///
/// Displacement is `ordered_position - arrival_rank`, where
/// `arrival_rank` is the position the transaction would hold if the
/// list were sorted by `(arrival_index, ordered_position)`. Negative
/// displacement means the transaction was placed earlier than its
/// arrival rank (it advanced / jumped ahead); positive means it was
/// placed later than its arrival rank (it was delayed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FairnessMetrics {
    /// Transactions measured.
    pub tx_count: usize,
    /// Distinct sender values present.
    pub distinct_senders: usize,
    /// Sum of all fees. `u128` so no realistic block can overflow it.
    pub total_fees: u128,

    /// Pairs where the earlier-placed transaction paid a strictly
    /// higher fee than the later-placed one: consistent with
    /// highest-fee-first ordering.
    pub fee_priority_pairs: u64,
    /// Pairs where the earlier-placed transaction paid a strictly
    /// lower fee than the later-placed one.
    pub fee_anti_priority_pairs: u64,
    /// Pairs with equal fees; excluded from the correlation.
    pub fee_tied_pairs: u64,
    /// Kendall-style correlation between ordered position and fee,
    /// permille: `(anti_priority - priority) * 1000 /
    /// (anti_priority + priority)`, truncated toward zero.
    /// `-1000` is a perfect highest-fee-first order, `+1000` a
    /// perfect lowest-fee-first order, `0` no net fee ordering.
    /// `None` when there is no untied pair (fewer than two
    /// transactions, or all fees equal): undefined, not zero.
    pub fee_order_correlation_permille: Option<i32>,

    /// Pairs placed in the same relative order they arrived.
    pub arrival_in_order_pairs: u64,
    /// Pairs placed in the opposite relative order to arrival: the
    /// later arrival was placed first.
    pub arrival_inversion_pairs: u64,
    /// Pairs with equal arrival indices (observed simultaneous);
    /// excluded from the correlation.
    pub arrival_tied_pairs: u64,
    /// Kendall-style correlation between arrival order and ordered
    /// position, permille: `(in_order - inversions) * 1000 /
    /// (in_order + inversions)`, truncated toward zero. `+1000` is
    /// perfect first-come-first-served, `-1000` a perfect reversal.
    /// `None` when there is no untied pair.
    pub arrival_order_correlation_permille: Option<i32>,

    /// Transactions placed earlier than their arrival rank.
    pub advanced_count: usize,
    /// Transactions placed later than their arrival rank.
    pub delayed_count: usize,
    /// Transactions placed exactly at their arrival rank.
    pub in_place_count: usize,
    /// Largest advance, `arrival_rank - ordered_position`, or 0 when
    /// nothing advanced.
    pub max_advance: u64,
    /// Largest delay, `ordered_position - arrival_rank`, or 0 when
    /// nothing was delayed.
    pub max_delay: u64,
    /// Sum of absolute displacements over all transactions.
    pub sum_abs_displacement: u64,
    /// Mean absolute displacement times 1000, floored. `None` for an
    /// empty list.
    pub mean_abs_displacement_milli: Option<u64>,
    /// Median absolute displacement times 1000 (exact: for an even
    /// count the two middle values are averaged). `None` for an
    /// empty list.
    pub median_abs_displacement_milli: Option<u64>,
    /// 95th-percentile absolute displacement by nearest rank
    /// (`ceil(0.95 * n)`-th smallest). `None` for an empty list.
    pub p95_abs_displacement: Option<u64>,

    /// Most transactions from any single sender.
    pub max_sender_txs: usize,
    /// That sender's share of all transactions, permille, floored.
    /// `None` for an empty list.
    pub max_sender_share_permille: Option<u64>,
    /// Largest single sender's share of total fees, permille,
    /// floored. The largest fee share may belong to a different
    /// sender than the largest transaction share. `None` when total
    /// fees are zero (including an empty list).
    pub max_sender_fee_share_permille: Option<u64>,
    /// Herfindahl-Hirschman index of sender transaction shares,
    /// scaled so a single sender is 10000 and `k` equal senders give
    /// about `10000 / k`: `sum(count^2) * 10000 / tx_count^2`,
    /// floored (so it can floor to 0 with more than 10000 equal
    /// senders; [`Self::effective_senders_milli`] stays informative
    /// there). `None` for an empty list.
    pub sender_hhi: Option<u64>,
    /// Effective number of senders (inverse HHI) times 1000,
    /// floored: 1000 for a single sender, `k * 1000` for `k` equal
    /// senders. `None` for an empty list.
    pub effective_senders_milli: Option<u64>,
    /// Longest run of consecutive transactions from one sender.
    /// Adjacency concentration that share statistics alone miss.
    pub longest_sender_run: usize,
}

/// One sender's share of an ordered list, from
/// [`sender_concentration`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderShare {
    /// The sender value as supplied.
    pub sender: AccountId,
    /// Transactions from this sender.
    pub txs: usize,
    /// Share of all transactions, permille, floored.
    pub tx_share_permille: u64,
    /// Sum of this sender's fees.
    pub total_fees: u128,
    /// Share of total fees, permille, floored. `None` when total
    /// fees are zero.
    pub fee_share_permille: Option<u64>,
}

/// Measure ordering fairness of `txs`, whose slice order is the
/// ordered position. Pure and deterministic; the input is not
/// modified and no alternative order is computed or suggested.
pub fn measure_fairness(txs: &[OrderedTx]) -> FairnessMetrics {
    let n = txs.len();
    let total_fees: u128 = txs.iter().map(|tx| u128::from(tx.fee)).sum();

    // Fee pairs: iterating in ordered position, a previous fee above
    // the current one is a fee-priority pair, below it anti-priority.
    let (fee_anti_priority_pairs, fee_tied_pairs, fee_priority_pairs) =
        pair_counts(txs.iter().map(|tx| tx.fee));
    // Arrival pairs: a previous arrival below the current one is
    // in-order, above it an inversion.
    let (arrival_in_order_pairs, arrival_tied_pairs, arrival_inversion_pairs) =
        pair_counts(txs.iter().map(|tx| tx.arrival_index));

    // Displacement against arrival rank. Ties in arrival keep their
    // ordered relative rank (smallest consistent displacement).
    let mut by_arrival: Vec<usize> = (0..n).collect();
    by_arrival.sort_by_key(|&pos| (txs[pos].arrival_index, pos));
    let mut arrival_rank = vec![0usize; n];
    for (rank, pos) in by_arrival.into_iter().enumerate() {
        arrival_rank[pos] = rank;
    }
    let mut advanced_count = 0usize;
    let mut delayed_count = 0usize;
    let mut in_place_count = 0usize;
    let mut max_advance = 0u64;
    let mut max_delay = 0u64;
    let mut abs_displacements: Vec<u64> = Vec::with_capacity(n);
    for (pos, &rank) in arrival_rank.iter().enumerate() {
        let displacement = pos as i128 - rank as i128;
        match displacement.cmp(&0) {
            std::cmp::Ordering::Less => {
                advanced_count += 1;
                max_advance = max_advance.max((-displacement) as u64);
            }
            std::cmp::Ordering::Greater => {
                delayed_count += 1;
                max_delay = max_delay.max(displacement as u64);
            }
            std::cmp::Ordering::Equal => in_place_count += 1,
        }
        abs_displacements.push(displacement.unsigned_abs() as u64);
    }
    let sum_abs_displacement: u64 = abs_displacements.iter().sum();
    let (mean_abs_displacement_milli, median_abs_displacement_milli, p95_abs_displacement) =
        if n == 0 {
            (None, None, None)
        } else {
            let mean = (u128::from(sum_abs_displacement) * 1000 / n as u128) as u64;
            let mut sorted = abs_displacements;
            sorted.sort_unstable();
            let median = if n % 2 == 1 {
                sorted[n / 2] * 1000
            } else {
                (sorted[n / 2 - 1] + sorted[n / 2]) * 500
            };
            // Nearest rank: ceil(95n/100)-th smallest, 1-based.
            let p95_rank = (95 * n).div_ceil(100);
            (Some(mean), Some(median), Some(sorted[p95_rank - 1]))
        };

    // Sender concentration. BTreeMap keeps aggregation deterministic;
    // only order-independent aggregates are taken from it here.
    let mut senders: BTreeMap<AccountId, (usize, u128)> = BTreeMap::new();
    for tx in txs {
        let entry = senders.entry(tx.sender).or_insert((0, 0));
        entry.0 += 1;
        entry.1 += u128::from(tx.fee);
    }
    let distinct_senders = senders.len();
    let max_sender_txs = senders.values().map(|&(count, _)| count).max().unwrap_or(0);
    let max_sender_fees = senders.values().map(|&(_, fees)| fees).max().unwrap_or(0);
    let sum_count_squares: u128 = senders
        .values()
        .map(|&(count, _)| (count as u128) * (count as u128))
        .sum();
    let (max_sender_share_permille, sender_hhi, effective_senders_milli) = if n == 0 {
        (None, None, None)
    } else {
        let n128 = n as u128;
        (
            Some((max_sender_txs as u128 * 1000 / n128) as u64),
            Some((sum_count_squares * 10_000 / (n128 * n128)) as u64),
            Some((1000 * n128 * n128 / sum_count_squares) as u64),
        )
    };
    let max_sender_fee_share_permille = (max_sender_fees * 1000)
        .checked_div(total_fees)
        .map(|v| v as u64);

    let mut longest_sender_run = 0usize;
    let mut current_run = 0usize;
    let mut previous_sender: Option<AccountId> = None;
    for tx in txs {
        if previous_sender == Some(tx.sender) {
            current_run += 1;
        } else {
            previous_sender = Some(tx.sender);
            current_run = 1;
        }
        longest_sender_run = longest_sender_run.max(current_run);
    }

    FairnessMetrics {
        tx_count: n,
        distinct_senders,
        total_fees,
        fee_priority_pairs,
        fee_anti_priority_pairs,
        fee_tied_pairs,
        fee_order_correlation_permille: correlation_permille(
            fee_anti_priority_pairs,
            fee_priority_pairs,
        ),
        arrival_in_order_pairs,
        arrival_inversion_pairs,
        arrival_tied_pairs,
        arrival_order_correlation_permille: correlation_permille(
            arrival_in_order_pairs,
            arrival_inversion_pairs,
        ),
        advanced_count,
        delayed_count,
        in_place_count,
        max_advance,
        max_delay,
        sum_abs_displacement,
        mean_abs_displacement_milli,
        median_abs_displacement_milli,
        p95_abs_displacement,
        max_sender_txs,
        max_sender_share_permille,
        max_sender_fee_share_permille,
        sender_hhi,
        effective_senders_milli,
        longest_sender_run,
    }
}

/// Per-sender shares of `txs`, sorted by transaction count
/// descending, then total fees descending, then sender bytes
/// ascending, so the output order is total and deterministic.
pub fn sender_concentration(txs: &[OrderedTx]) -> Vec<SenderShare> {
    let n = txs.len();
    let total_fees: u128 = txs.iter().map(|tx| u128::from(tx.fee)).sum();
    let mut senders: BTreeMap<AccountId, (usize, u128)> = BTreeMap::new();
    for tx in txs {
        let entry = senders.entry(tx.sender).or_insert((0, 0));
        entry.0 += 1;
        entry.1 += u128::from(tx.fee);
    }
    let mut shares: Vec<SenderShare> = senders
        .into_iter()
        .map(|(sender, (count, fees))| SenderShare {
            sender,
            txs: count,
            tx_share_permille: (count as u128 * 1000 / n as u128) as u64,
            total_fees: fees,
            fee_share_permille: (fees * 1000).checked_div(total_fees).map(|v| v as u64),
        })
        .collect();
    shares.sort_by(|a, b| {
        b.txs
            .cmp(&a.txs)
            .then_with(|| b.total_fees.cmp(&a.total_fees))
            .then_with(|| a.sender.cmp(&b.sender))
    });
    shares
}

/// `(positive - negative) * 1000 / (positive + negative)` truncated
/// toward zero, or `None` when both counts are zero. The result is
/// always within `-1000..=1000`.
fn correlation_permille(positive: u64, negative: u64) -> Option<i32> {
    let total = u128::from(positive) + u128::from(negative);
    if total == 0 {
        return None;
    }
    let diff = i128::from(positive) - i128::from(negative);
    Some((diff * 1000 / total as i128) as i32)
}

/// For values in ordered position, count pairs `(earlier, later)`
/// with `earlier < later`, `earlier == later`, and `earlier > later`,
/// returned in that order. `O(n log n)` via coordinate compression
/// and a Fenwick tree; counts are exact.
fn pair_counts(values: impl Iterator<Item = u64> + Clone) -> (u64, u64, u64) {
    let values: Vec<u64> = values.collect();
    let mut unique = values.clone();
    unique.sort_unstable();
    unique.dedup();
    let mut tree = Fenwick::new(unique.len());
    let (mut less, mut equal, mut greater) = (0u64, 0u64, 0u64);
    for (seen, value) in values.iter().enumerate() {
        // Compressed index, 0-based; always present by construction.
        let idx = unique.binary_search(value).unwrap_or(0);
        let prev_less = tree.prefix_sum(idx);
        let prev_equal = tree.prefix_sum(idx + 1) - prev_less;
        less += prev_less;
        equal += prev_equal;
        greater += seen as u64 - prev_less - prev_equal;
        tree.add(idx, 1);
    }
    (less, equal, greater)
}

/// Minimal Fenwick (binary indexed) tree of `u64` counts.
struct Fenwick {
    /// 1-based internal storage; `tree[0]` is unused padding.
    tree: Vec<u64>,
}

impl Fenwick {
    fn new(size: usize) -> Self {
        Self {
            tree: vec![0; size + 1],
        }
    }

    /// Add `delta` at 0-based `idx`.
    fn add(&mut self, idx: usize, delta: u64) {
        let mut i = idx + 1;
        while i < self.tree.len() {
            self.tree[i] += delta;
            i += i.isolate_lowest_one();
        }
    }

    /// Sum of the first `count` slots (0-based indices `< count`).
    fn prefix_sum(&self, count: usize) -> u64 {
        let mut i = count;
        let mut sum = 0u64;
        while i > 0 {
            sum += self.tree[i];
            i -= i.isolate_lowest_one();
        }
        sum
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Transaction, account_id, tx_id};

    /// Ordered list from `(sender_seed, fee, arrival_index)` triples;
    /// slice order is the ordered position.
    fn ordered(rows: &[(u64, u64, u64)]) -> Vec<OrderedTx> {
        rows.iter()
            .map(|&(sender, fee, arrival)| OrderedTx::new(account_id(sender), fee, arrival))
            .collect()
    }

    #[test]
    fn empty_list_is_all_undefined_or_zero() {
        let m = measure_fairness(&[]);
        assert_eq!(m.tx_count, 0);
        assert_eq!(m.distinct_senders, 0);
        assert_eq!(m.total_fees, 0);
        assert_eq!(m.fee_order_correlation_permille, None);
        assert_eq!(m.arrival_order_correlation_permille, None);
        assert_eq!(m.mean_abs_displacement_milli, None);
        assert_eq!(m.median_abs_displacement_milli, None);
        assert_eq!(m.p95_abs_displacement, None);
        assert_eq!(m.max_sender_share_permille, None);
        assert_eq!(m.max_sender_fee_share_permille, None);
        assert_eq!(m.sender_hhi, None);
        assert_eq!(m.effective_senders_milli, None);
        assert_eq!(m.longest_sender_run, 0);
        assert!(sender_concentration(&[]).is_empty());
    }

    #[test]
    fn single_transaction() {
        let m = measure_fairness(&ordered(&[(1, 5000, 42)]));
        assert_eq!(m.tx_count, 1);
        assert_eq!(m.distinct_senders, 1);
        assert_eq!(m.total_fees, 5000);
        // No pairs exist, so both correlations are undefined.
        assert_eq!(m.fee_order_correlation_permille, None);
        assert_eq!(m.arrival_order_correlation_permille, None);
        assert_eq!(m.in_place_count, 1);
        assert_eq!(m.sum_abs_displacement, 0);
        assert_eq!(m.mean_abs_displacement_milli, Some(0));
        assert_eq!(m.median_abs_displacement_milli, Some(0));
        assert_eq!(m.p95_abs_displacement, Some(0));
        assert_eq!(m.max_sender_share_permille, Some(1000));
        assert_eq!(m.max_sender_fee_share_permille, Some(1000));
        assert_eq!(m.sender_hhi, Some(10_000));
        assert_eq!(m.effective_senders_milli, Some(1000));
        assert_eq!(m.longest_sender_run, 1);
    }

    #[test]
    fn highest_fee_first_and_arrival_preserved() {
        // Fees strictly descending, arrivals in order, 4 senders.
        let m = measure_fairness(&ordered(&[(1, 40, 0), (2, 30, 1), (3, 20, 2), (4, 10, 3)]));
        assert_eq!(m.fee_priority_pairs, 6);
        assert_eq!(m.fee_anti_priority_pairs, 0);
        assert_eq!(m.fee_tied_pairs, 0);
        assert_eq!(m.fee_order_correlation_permille, Some(-1000));
        assert_eq!(m.arrival_in_order_pairs, 6);
        assert_eq!(m.arrival_inversion_pairs, 0);
        assert_eq!(m.arrival_order_correlation_permille, Some(1000));
        assert_eq!(m.in_place_count, 4);
        assert_eq!(m.advanced_count, 0);
        assert_eq!(m.delayed_count, 0);
        assert_eq!(m.sum_abs_displacement, 0);
        assert_eq!(m.max_sender_share_permille, Some(250));
        // 4 equal senders: HHI 10000/4, effective senders 4.
        assert_eq!(m.sender_hhi, Some(2500));
        assert_eq!(m.effective_senders_milli, Some(4000));
        assert_eq!(m.longest_sender_run, 1);
    }

    #[test]
    fn fully_reversed_arrival_and_lowest_fee_first() {
        // Arrival exactly reversed; fees strictly ascending.
        let m = measure_fairness(&ordered(&[(1, 10, 3), (2, 20, 2), (3, 30, 1), (4, 40, 0)]));
        assert_eq!(m.fee_priority_pairs, 0);
        assert_eq!(m.fee_anti_priority_pairs, 6);
        assert_eq!(m.fee_order_correlation_permille, Some(1000));
        assert_eq!(m.arrival_in_order_pairs, 0);
        assert_eq!(m.arrival_inversion_pairs, 6);
        assert_eq!(m.arrival_order_correlation_permille, Some(-1000));
        // Displacements: -3, -1, +1, +3.
        assert_eq!(m.advanced_count, 2);
        assert_eq!(m.delayed_count, 2);
        assert_eq!(m.in_place_count, 0);
        assert_eq!(m.max_advance, 3);
        assert_eq!(m.max_delay, 3);
        assert_eq!(m.sum_abs_displacement, 8);
        assert_eq!(m.mean_abs_displacement_milli, Some(2000));
        assert_eq!(m.median_abs_displacement_milli, Some(2000));
        assert_eq!(m.p95_abs_displacement, Some(3));
    }

    #[test]
    fn one_late_arrival_jumps_to_front() {
        // Arrival order 1,2,0 placed as-is: the last arrival is first.
        let m = measure_fairness(&ordered(&[(1, 10, 1), (2, 10, 2), (3, 10, 0)]));
        // Pairs: (1,2) in order; (1,0) and (2,0) inversions.
        assert_eq!(m.arrival_in_order_pairs, 1);
        assert_eq!(m.arrival_inversion_pairs, 2);
        // (1 - 2) * 1000 / 3 = -333.33, truncated toward zero.
        assert_eq!(m.arrival_order_correlation_permille, Some(-333));
        // Displacements: -1, -1, +2.
        assert_eq!(m.advanced_count, 2);
        assert_eq!(m.delayed_count, 1);
        assert_eq!(m.max_advance, 1);
        assert_eq!(m.max_delay, 2);
        assert_eq!(m.sum_abs_displacement, 4);
        assert_eq!(m.mean_abs_displacement_milli, Some(1333));
        assert_eq!(m.median_abs_displacement_milli, Some(1000));
        assert_eq!(m.p95_abs_displacement, Some(2));
        // All fees equal: fee correlation undefined, all pairs tied.
        assert_eq!(m.fee_tied_pairs, 3);
        assert_eq!(m.fee_order_correlation_permille, None);
    }

    #[test]
    fn fee_ties_are_excluded_from_correlation() {
        // Fees 20, 20, 10: two priority pairs, one tied pair.
        let m = measure_fairness(&ordered(&[(1, 20, 0), (2, 20, 1), (3, 10, 2)]));
        assert_eq!(m.fee_priority_pairs, 2);
        assert_eq!(m.fee_anti_priority_pairs, 0);
        assert_eq!(m.fee_tied_pairs, 1);
        assert_eq!(m.fee_order_correlation_permille, Some(-1000));
    }

    #[test]
    fn single_sender_monopoly() {
        let m = measure_fairness(&ordered(&[
            (7, 10, 0),
            (7, 10, 1),
            (7, 10, 2),
            (7, 10, 3),
            (7, 10, 4),
        ]));
        assert_eq!(m.distinct_senders, 1);
        assert_eq!(m.max_sender_txs, 5);
        assert_eq!(m.max_sender_share_permille, Some(1000));
        assert_eq!(m.max_sender_fee_share_permille, Some(1000));
        assert_eq!(m.sender_hhi, Some(10_000));
        assert_eq!(m.effective_senders_milli, Some(1000));
        assert_eq!(m.longest_sender_run, 5);
    }

    #[test]
    fn sender_concentration_known_shares() {
        // Sender 1: 3 txs paying 10 each. Sender 2: 1 tx paying 70.
        let txs = ordered(&[(1, 10, 0), (2, 70, 1), (1, 10, 2), (1, 10, 3)]);
        let m = measure_fairness(&txs);
        assert_eq!(m.distinct_senders, 2);
        assert_eq!(m.total_fees, 100);
        assert_eq!(m.max_sender_txs, 3);
        assert_eq!(m.max_sender_share_permille, Some(750));
        // Largest fee share is sender 2's 70/100, not sender 1's.
        assert_eq!(m.max_sender_fee_share_permille, Some(700));
        // (9 + 1) * 10000 / 16 = 6250; effective = 1000*16/10.
        assert_eq!(m.sender_hhi, Some(6250));
        assert_eq!(m.effective_senders_milli, Some(1600));
        assert_eq!(m.longest_sender_run, 2);

        let shares = sender_concentration(&txs);
        assert_eq!(shares.len(), 2);
        // Sorted by count descending: sender 1 first despite lower fees.
        assert_eq!(shares[0].sender, account_id(1));
        assert_eq!(shares[0].txs, 3);
        assert_eq!(shares[0].tx_share_permille, 750);
        assert_eq!(shares[0].total_fees, 30);
        assert_eq!(shares[0].fee_share_permille, Some(300));
        assert_eq!(shares[1].sender, account_id(2));
        assert_eq!(shares[1].txs, 1);
        assert_eq!(shares[1].tx_share_permille, 250);
        assert_eq!(shares[1].total_fees, 70);
        assert_eq!(shares[1].fee_share_permille, Some(700));
    }

    #[test]
    fn zero_fees_have_no_fee_share() {
        let txs = ordered(&[(1, 0, 0), (2, 0, 1)]);
        let m = measure_fairness(&txs);
        assert_eq!(m.total_fees, 0);
        assert_eq!(m.max_sender_fee_share_permille, None);
        assert_eq!(m.fee_order_correlation_permille, None);
        assert!(
            sender_concentration(&txs)
                .iter()
                .all(|s| s.fee_share_permille.is_none())
        );
    }

    #[test]
    fn sparse_and_duplicate_arrival_indices() {
        // Gaps do not matter, only relative order; the duplicate
        // arrival pair is tied and keeps its ordered rank, so
        // displacement is zero throughout.
        let m = measure_fairness(&ordered(&[(1, 10, 10), (2, 10, 10), (3, 10, 30)]));
        assert_eq!(m.arrival_tied_pairs, 1);
        assert_eq!(m.arrival_in_order_pairs, 2);
        assert_eq!(m.arrival_inversion_pairs, 0);
        assert_eq!(m.arrival_order_correlation_permille, Some(1000));
        assert_eq!(m.in_place_count, 3);
        assert_eq!(m.sum_abs_displacement, 0);

        // Sparse reversed arrivals displace by rank, not by the raw
        // index gap.
        let m = measure_fairness(&ordered(&[(1, 10, 1000), (2, 10, 5)]));
        assert_eq!(m.arrival_inversion_pairs, 1);
        assert_eq!(m.max_advance, 1);
        assert_eq!(m.max_delay, 1);
        assert_eq!(m.sum_abs_displacement, 2);
    }

    #[test]
    fn longest_sender_run_with_interleaving() {
        let m = measure_fairness(&ordered(&[
            (1, 10, 0),
            (1, 10, 1),
            (2, 10, 2),
            (1, 10, 3),
            (1, 10, 4),
            (1, 10, 5),
        ]));
        assert_eq!(m.longest_sender_run, 3);
        assert_eq!(m.max_sender_txs, 5);
    }

    #[test]
    fn measurement_is_deterministic_and_does_not_mutate_input() {
        let txs = ordered(&[(3, 30, 2), (1, 10, 0), (3, 20, 1), (2, 20, 3)]);
        let before = txs.clone();
        let first = measure_fairness(&txs);
        let second = measure_fairness(&txs);
        assert_eq!(first, second);
        assert_eq!(txs, before);
        assert_eq!(sender_concentration(&txs), sender_concentration(&txs));
    }

    #[test]
    fn from_transaction_uses_fee_payer_and_fee() {
        let tx = Transaction {
            id: tx_id(9),
            seq: 3,
            fee_payer: account_id(5),
            fee: 5000,
            nonce: 1,
            recent_blockhash: [7u8; 32],
            transfers: Vec::new(),
            read_accounts: Vec::new(),
            write_accounts: Vec::new(),
            compute_units: 200_000,
        };
        assert_eq!(
            OrderedTx::from_transaction(&tx, 11),
            OrderedTx::new(account_id(5), 5000, 11)
        );
    }

    /// Independent O(n^2) oracle over a deterministic pseudo-random
    /// workload: pair counts, displacement, and concentration must
    /// match the Fenwick/rank implementation exactly.
    #[test]
    fn matches_brute_force_oracle() {
        // Small LCG; fixed seed, no external randomness.
        let mut state = 0x853c_49e6_748f_ea9bu64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state >> 33
        };
        let n = 200usize;
        // Arrival indices are a shuffled permutation of 0..n.
        let mut arrivals: Vec<u64> = (0..n as u64).collect();
        for i in (1..n).rev() {
            let j = (next() % (i as u64 + 1)) as usize;
            arrivals.swap(i, j);
        }
        let txs: Vec<OrderedTx> = (0..n)
            .map(|i| {
                OrderedTx::new(
                    account_id(next() % 7),
                    // Few distinct fees, so ties are common.
                    (next() % 5) * 10,
                    arrivals[i],
                )
            })
            .collect();
        let m = measure_fairness(&txs);

        let (mut priority, mut anti, mut fee_tied) = (0u64, 0u64, 0u64);
        let (mut in_order, mut inversions, mut arrival_tied) = (0u64, 0u64, 0u64);
        for i in 0..n {
            for j in (i + 1)..n {
                match txs[i].fee.cmp(&txs[j].fee) {
                    std::cmp::Ordering::Greater => priority += 1,
                    std::cmp::Ordering::Less => anti += 1,
                    std::cmp::Ordering::Equal => fee_tied += 1,
                }
                match txs[i].arrival_index.cmp(&txs[j].arrival_index) {
                    std::cmp::Ordering::Less => in_order += 1,
                    std::cmp::Ordering::Greater => inversions += 1,
                    std::cmp::Ordering::Equal => arrival_tied += 1,
                }
            }
        }
        assert_eq!(m.fee_priority_pairs, priority);
        assert_eq!(m.fee_anti_priority_pairs, anti);
        assert_eq!(m.fee_tied_pairs, fee_tied);
        assert_eq!(m.arrival_in_order_pairs, in_order);
        assert_eq!(m.arrival_inversion_pairs, inversions);
        assert_eq!(m.arrival_tied_pairs, arrival_tied);
        let total_pairs = (n as u64) * (n as u64 - 1) / 2;
        assert_eq!(priority + anti + fee_tied, total_pairs);
        assert_eq!(in_order + inversions + arrival_tied, total_pairs);

        // Arrival is a permutation, so arrival_index is its own rank.
        let mut sum_abs = 0u64;
        let mut advanced = 0usize;
        let mut delayed = 0usize;
        for (pos, tx) in txs.iter().enumerate() {
            let displacement = pos as i128 - tx.arrival_index as i128;
            sum_abs += displacement.unsigned_abs() as u64;
            if displacement < 0 {
                advanced += 1;
            } else if displacement > 0 {
                delayed += 1;
            }
        }
        assert_eq!(m.sum_abs_displacement, sum_abs);
        assert_eq!(m.advanced_count, advanced);
        assert_eq!(m.delayed_count, delayed);
        assert_eq!(m.advanced_count + m.delayed_count + m.in_place_count, n);

        // Concentration oracle from the per-sender breakdown.
        let shares = sender_concentration(&txs);
        assert_eq!(shares.iter().map(|s| s.txs).sum::<usize>(), n);
        assert_eq!(m.distinct_senders, shares.len());
        assert_eq!(m.max_sender_txs, shares[0].txs);
        let sum_squares: u128 = shares
            .iter()
            .map(|s| (s.txs as u128) * (s.txs as u128))
            .sum();
        assert_eq!(
            m.sender_hhi,
            Some((sum_squares * 10_000 / ((n as u128) * (n as u128))) as u64)
        );
        // Correlations stay in range whenever defined.
        for corr in [
            m.fee_order_correlation_permille,
            m.arrival_order_correlation_permille,
        ] {
            assert!(corr.is_some_and(|c| (-1000..=1000).contains(&c)));
        }
    }
}
