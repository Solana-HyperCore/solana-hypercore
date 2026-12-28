//! Cache-aware account-access planning: locality ordering, bounded
//! prefetch lists, and estimated cache footprint.
//!
//! Given the deduplicated read/write access sets in [`TxMetadata`]
//! (produced by `crate::metadata` or `crate::access`), this module plans
//! *when accounts should be loaded* so that transactions touching the
//! same accounts are considered close together and the unique-account
//! working set over any short window stays small.
//!
//! # What this is, and what it is not
//!
//! - This is planning only. [`locality_order`] is an order for issuing
//!   prefetches / warming a cache, **not** an execution order: canonical
//!   `seq` order and the scheduler's dependency waves still define
//!   execution semantics. The one execution-adjacent helper,
//!   [`locality_order_within_waves`], only permutes transactions inside
//!   each scheduler wave, where they are already independent.
//! - Nothing here loads accounts, touches a real cache, or measures
//!   hardware. [`CacheFootprint`] is an estimate driven by a
//!   caller-supplied bytes-per-entry assumption, and
//!   [`WorkingSetStats`] is an exact count over the access sets plus a
//!   simulated LRU cache of a stated capacity. Neither is a TPS claim.
//! - The synthetic shapes in [`default_synthetic_shapes`] are generated
//!   in-process to compare orderings on identical inputs. They are not
//!   mainnet workloads. Shapes where locality cannot help (one hot
//!   account, fully independent transactions) are included on purpose
//!   and their zero gain is reported as-is; a regression on the hot
//!   shape would kill this idea (see `docs/STATUS.md`, F4).
//!
//! # Locality ordering algorithm
//!
//! A bounded greedy maximum-overlap walk, fully deterministic:
//!
//! 1. Each transaction's accesses are normalised: reads and writes are
//!    merged, duplicates collapse, and write wins over read.
//! 2. The walk starts at the first transaction in the input (canonical
//!    order is assumed) and keeps a resident set: the accounts touched
//!    by the last [`RESIDENT_TXS`] selected transactions.
//! 3. Candidates are unselected transactions sharing an account with
//!    the most recently selected transaction, found through an inverted
//!    account -> transactions index. At most
//!    [`MAX_CANDIDATES_PER_STEP`] candidates are scored per step (split
//!    across the last transaction's accounts, with a bounded scan of
//!    each posting list), so a hot account cannot make the walk
//!    quadratic in the batch size.
//! 4. A candidate scores the sum, over its accounts currently resident,
//!    of a rarity weight `1_000_000 / frequency`: sharing a
//!    cluster-local account counts far more than sharing a ubiquitous
//!    program/sysvar account that is resident anyway. Ties break by
//!    lower `seq`, then lower input index.
//! 5. When no candidate shares an account with the last transaction,
//!    the walk jumps to the next unselected transaction in input order.
//!
//! Complexity is `O(A log a + n * C * a)` for `n` transactions, `A`
//! total accesses, `a` accesses per transaction, and candidate cap
//! `C = `[`MAX_CANDIDATES_PER_STEP`]. Accounts are interned to dense
//! ids in one hash-map pass and every later structure is a vector
//! indexed by id; hash iteration never reaches the output, so
//! identical inputs always produce identical plans.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use crate::types::{AccountId, TxMetadata, account_id, tx_id};

/// Maximum candidate transactions scored per greedy step. Bounds the
/// walk's work on hot-account batches; see the module documentation.
pub const MAX_CANDIDATES_PER_STEP: usize = 128;
/// How many recently selected transactions' accounts count as resident
/// when scoring candidates.
pub const RESIDENT_TXS: usize = 32;
/// Default cap on prefetch entries emitted.
pub const DEFAULT_MAX_PREFETCH: usize = 4_096;
/// Default number of upcoming transactions a prefetch list covers.
pub const DEFAULT_LOOKAHEAD_TXS: usize = 512;
/// Default planning assumption for bytes per cached account entry
/// (key, metadata, and average data). An assumption, not a measurement:
/// callers with a real account store should pass their own number.
pub const DEFAULT_ACCOUNT_ENTRY_BYTES: u64 = 128;
/// Default simulated cache capacity, in accounts, for working-set stats.
pub const DEFAULT_CACHE_CAPACITY_ACCOUNTS: usize = 256;
/// Default sliding-window length, in transactions, for working-set stats.
pub const DEFAULT_WINDOW_TXS: usize = 64;

/// Knobs for prefetch planning and working-set measurement.
///
/// Zero values are honoured literally where they are meaningful:
/// `max_prefetch = 0` emits no entries, `lookahead_txs = 0` considers
/// no transactions, and `cache_capacity_accounts = 0` simulates a cache
/// that holds nothing (every access misses). `window_txs = 0` is
/// clamped to 1, since a zero-length window has no working set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefetchConfig {
    /// Hard bound on emitted prefetch entries. Unique accounts beyond
    /// the bound are counted in `omitted_unique_accounts`, never
    /// silently dropped.
    pub max_prefetch: usize,
    /// How many transactions (in the given order) a prefetch list
    /// looks ahead over.
    pub lookahead_txs: usize,
    /// Assumed bytes per cached account entry for footprint estimates.
    pub account_entry_bytes: u64,
    /// Simulated LRU cache capacity in accounts for miss counting.
    pub cache_capacity_accounts: usize,
    /// Sliding-window length in transactions for working-set stats.
    pub window_txs: usize,
}

impl Default for PrefetchConfig {
    fn default() -> Self {
        PrefetchConfig {
            max_prefetch: DEFAULT_MAX_PREFETCH,
            lookahead_txs: DEFAULT_LOOKAHEAD_TXS,
            account_entry_bytes: DEFAULT_ACCOUNT_ENTRY_BYTES,
            cache_capacity_accounts: DEFAULT_CACHE_CAPACITY_ACCOUNTS,
            window_txs: DEFAULT_WINDOW_TXS,
        }
    }
}

/// One account to prefetch, in first-use order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefetchEntry {
    pub account: AccountId,
    /// True when any considered transaction writes this account, so the
    /// loader knows it needs the mutable copy, not a shared snapshot.
    pub writable: bool,
    /// Position in the planned order of the first considered
    /// transaction touching this account (absolute, so rolling windows
    /// keep the caller's coordinates).
    pub first_position: usize,
    /// Input index of that first transaction.
    pub first_tx_index: usize,
    /// How many considered transactions touch this account. A loader
    /// under pressure can drop single-use entries first.
    pub uses: usize,
}

/// A bounded, deduplicated prefetch list over a lookahead window.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrefetchList {
    /// Entries in first-use order (writable accounts before read-only
    /// ones within the same transaction, then account bytes). Each
    /// account appears at most once and `entries.len()` never exceeds
    /// the configured `max_prefetch`.
    pub entries: Vec<PrefetchEntry>,
    /// Unique accounts in the considered window that were not emitted
    /// because the bound was reached.
    pub omitted_unique_accounts: usize,
    /// Unique accounts touched by the considered transactions.
    pub unique_accounts: usize,
    /// Transactions actually considered (lookahead clamped to the
    /// order's length).
    pub considered_txs: usize,
}

/// Estimated cache footprint of a set of access sets.
///
/// `estimated_bytes` is `unique_accounts * account_entry_bytes` with
/// saturating arithmetic. It is only as good as the caller's
/// bytes-per-entry assumption; the account counts themselves are exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheFootprint {
    pub tx_count: usize,
    /// Deduplicated accesses across all transactions (an account
    /// touched twice by one transaction counts once).
    pub access_count: usize,
    pub read_accesses: usize,
    pub write_accesses: usize,
    pub unique_accounts: usize,
    /// Accounts written by at least one transaction.
    pub unique_writable_accounts: usize,
    /// Accounts only ever read.
    pub unique_read_only_accounts: usize,
    pub account_entry_bytes: u64,
    pub estimated_bytes: u64,
}

/// Exact unique-account working set of one transaction order, plus a
/// simulated LRU cache over the same access sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WorkingSetStats {
    pub tx_count: usize,
    pub access_count: usize,
    pub unique_accounts: usize,
    /// Effective sliding-window length in transactions (clamped to at
    /// least 1 and at most the transaction count).
    pub window_txs: usize,
    /// Number of sliding windows measured. An order no longer than the
    /// window is one window.
    pub windows: usize,
    /// Largest unique-account count in any window: the footprint a
    /// cache must hold to serve that stretch without reloading.
    pub max_window_unique: usize,
    pub min_window_unique: usize,
    /// Mean unique accounts per window, multiplied by 1000 so the
    /// value stays an exact integer.
    pub mean_window_unique_milli: u64,
    pub cache_capacity_accounts: usize,
    /// Simulated LRU hits/misses over the access sequence (per
    /// transaction: writable accounts first, then read-only, each by
    /// account bytes). `cache_misses` is at least `unique_accounts`.
    pub cache_hits: usize,
    pub cache_misses: usize,
    /// `cache_misses / access_count` in parts per million; 0 when
    /// there are no accesses.
    pub cache_miss_ppm: u64,
}

/// Naive (input) order versus locality order on the same transactions.
/// Reductions are signed parts per million of the naive value, so a
/// regression shows up negative instead of being hidden.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderingComparison {
    /// The locality order: a permutation of `0..meta.len()`.
    pub order: Vec<usize>,
    pub naive: WorkingSetStats,
    pub locality: WorkingSetStats,
    pub window_mean_reduction_ppm: i64,
    pub cache_miss_reduction_ppm: i64,
}

/// A complete prefetch plan for one batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalityPlan {
    /// Locality order for prefetch issuance. Not an execution order;
    /// see the module documentation.
    pub order: Vec<usize>,
    /// Bounded prefetch list over the first `lookahead_txs`
    /// transactions of `order`.
    pub prefetch: PrefetchList,
    /// Footprint of the whole batch's unique accounts.
    pub footprint: CacheFootprint,
    /// Bytes for the emitted prefetch entries themselves
    /// (`entries.len() * size_of::<PrefetchEntry>()`).
    pub prefetch_list_bytes: u64,
    pub naive: WorkingSetStats,
    pub locality: WorkingSetStats,
    pub window_mean_reduction_ppm: i64,
    pub cache_miss_reduction_ppm: i64,
}

/// Normalised access sets with accounts interned to dense `u32` ids.
///
/// Interning once (the only hash-map pass over 32-byte keys) lets every
/// later structure — postings, resident refcounts, LRU ticks — be a
/// plain vector indexed by id, which keeps planning cheap relative to
/// execution. Ids are assigned in first-seen order, but no output
/// order depends on them: per-transaction accesses are sorted by
/// account bytes, and every tie-break uses `seq`/index/account bytes.
struct Normalized {
    accounts: Vec<AccountId>,
    /// Per transaction: `(account id, writable)` sorted by account
    /// bytes, duplicates collapsed, write winning over read.
    per_tx: Vec<Vec<(u32, bool)>>,
}

fn normalize(meta: &[TxMetadata]) -> Normalized {
    let mut ids: HashMap<AccountId, u32> = HashMap::new();
    let mut accounts: Vec<AccountId> = Vec::new();
    let mut per_tx: Vec<Vec<(u32, bool)>> = Vec::with_capacity(meta.len());
    for tx in meta {
        let mut accesses: Vec<(u32, bool)> = Vec::with_capacity(tx.reads.len() + tx.writes.len());
        for (account, writable) in tx
            .reads
            .iter()
            .map(|account| (account, false))
            .chain(tx.writes.iter().map(|account| (account, true)))
        {
            let next = accounts.len() as u32;
            let id = *ids.entry(*account).or_insert(next);
            if id == next {
                accounts.push(*account);
            }
            accesses.push((id, writable));
        }
        // Collapse duplicates by id, write winning over read.
        accesses.sort_unstable_by_key(|&(id, _)| id);
        let mut deduped: Vec<(u32, bool)> = Vec::with_capacity(accesses.len());
        for (id, writable) in accesses {
            match deduped.last_mut() {
                Some((last_id, last_writable)) if *last_id == id => {
                    *last_writable |= writable;
                }
                _ => deduped.push((id, writable)),
            }
        }
        deduped.sort_unstable_by_key(|&(id, _)| accounts[id as usize]);
        per_tx.push(deduped);
    }
    Normalized { accounts, per_tx }
}

/// Keep the in-range, first-occurrence entries of a caller-supplied
/// order. Defensive against manually built orders; plans produced by
/// this module are already clean permutations.
fn sanitize_order(meta_len: usize, order: &[usize]) -> Vec<usize> {
    let mut seen = vec![false; meta_len];
    let mut clean = Vec::with_capacity(order.len().min(meta_len));
    for &index in order {
        if index < meta_len && !seen[index] {
            seen[index] = true;
            clean.push(index);
        }
    }
    clean
}

/// Rarity weight for candidate scoring: sharing a rarely touched
/// account is strong locality evidence; sharing a ubiquitous account
/// (program, sysvar) is almost none, since it stays resident anyway.
fn rarity_weight(frequency: usize) -> u64 {
    1_000_000 / frequency.max(1) as u64
}

/// Greedy locality walk over `subset` (deduplicated, in-range input
/// indices, in the order jumps should follow). See module docs.
fn locality_order_subset(
    meta: &[TxMetadata],
    normalized: &Normalized,
    subset: &[usize],
) -> Vec<usize> {
    if subset.is_empty() {
        return Vec::new();
    }
    let account_count = normalized.accounts.len();

    // Inverted index: account id -> subset transactions touching it, in
    // subset order. Frequencies are within the subset, so a wave-local
    // walk judges rarity by the wave, not the whole batch.
    let mut postings: Vec<Vec<usize>> = vec![Vec::new(); account_count];
    for &index in subset {
        for &(id, _) in &normalized.per_tx[index] {
            postings[id as usize].push(index);
        }
    }
    let weight: Vec<u64> = postings
        .iter()
        .map(|posting| rarity_weight(posting.len()))
        .collect();
    // Per-account scan cursor: entries before it are all selected, so
    // each posting entry is skipped past at most once.
    let mut cursors = vec![0usize; account_count];

    let mut visited = vec![false; meta.len()];
    let mut order: Vec<usize> = Vec::with_capacity(subset.len());
    // Resident account refcounts over the last RESIDENT_TXS picks.
    let mut resident_counts = vec![0usize; account_count];
    let mut resident_queue: VecDeque<usize> = VecDeque::new();

    let select = |index: usize,
                  visited: &mut Vec<bool>,
                  order: &mut Vec<usize>,
                  resident_counts: &mut Vec<usize>,
                  resident_queue: &mut VecDeque<usize>| {
        visited[index] = true;
        order.push(index);
        resident_queue.push_back(index);
        for &(id, _) in &normalized.per_tx[index] {
            resident_counts[id as usize] += 1;
        }
        if resident_queue.len() > RESIDENT_TXS {
            let evicted = resident_queue.pop_front().expect("queue non-empty");
            for &(id, _) in &normalized.per_tx[evicted] {
                resident_counts[id as usize] -= 1;
            }
        }
    };

    select(
        subset[0],
        &mut visited,
        &mut order,
        &mut resident_counts,
        &mut resident_queue,
    );
    let mut jump_pointer = 1usize;

    while order.len() < subset.len() {
        let last = *order.last().expect("order non-empty");
        let last_accesses = &normalized.per_tx[last];
        // Split the candidate budget across the last transaction's
        // accounts so one hot account cannot starve the others, and
        // bound the raw posting scan (visited holes included) so the
        // per-step work stays capped however selections are scattered.
        let per_account_cap = (MAX_CANDIDATES_PER_STEP / last_accesses.len().max(1)).max(8);
        let scan_budget = per_account_cap.saturating_mul(4);

        let mut candidates: Vec<usize> = Vec::new();
        for &(id, _) in last_accesses {
            let posting = &postings[id as usize];
            let cursor = &mut cursors[id as usize];
            while *cursor < posting.len() && visited[posting[*cursor]] {
                *cursor += 1;
            }
            let mut found = 0usize;
            let mut scanned = 0usize;
            let mut i = *cursor;
            while i < posting.len() && found < per_account_cap && scanned < scan_budget {
                scanned += 1;
                let candidate = posting[i];
                i += 1;
                if !visited[candidate] {
                    candidates.push(candidate);
                    found += 1;
                }
            }
        }
        candidates.sort_unstable();
        candidates.dedup();

        // Best score wins; ties break by lower seq, then lower index.
        // Candidates iterate in ascending index order and the
        // comparison is total, so the pick never depends on hash
        // iteration order.
        let mut best: Option<(u64, usize)> = None;
        for candidate in candidates {
            let score: u64 = normalized.per_tx[candidate]
                .iter()
                .filter(|&&(id, _)| resident_counts[id as usize] > 0)
                .map(|&(id, _)| weight[id as usize])
                .sum();
            let better = match best {
                None => true,
                Some((best_score, best_index)) => {
                    score > best_score
                        || (score == best_score
                            && (meta[candidate].seq, candidate)
                                < (meta[best_index].seq, best_index))
                }
            };
            if better {
                best = Some((score, candidate));
            }
        }

        let next = match best {
            Some((_, candidate)) => candidate,
            None => {
                // No unselected transaction shares an account with the
                // last pick (within the scan budget): jump to the next
                // unselected transaction in input order.
                while jump_pointer < subset.len() && visited[subset[jump_pointer]] {
                    jump_pointer += 1;
                }
                if jump_pointer < subset.len() {
                    subset[jump_pointer]
                } else {
                    // Unreachable for a deduplicated subset (an
                    // unselected transaction remains, and the pointer
                    // only skips selected ones); scan rather than
                    // panic if a caller ever breaks that precondition.
                    *subset
                        .iter()
                        .find(|&&index| !visited[index])
                        .expect("unselected transaction remains")
                }
            }
        };
        select(
            next,
            &mut visited,
            &mut order,
            &mut resident_counts,
            &mut resident_queue,
        );
    }
    order
}

/// Locality order for the whole batch: a permutation of `0..meta.len()`
/// grouping transactions that share accounts. For prefetch issuance,
/// not execution; see the module documentation.
pub fn locality_order(meta: &[TxMetadata]) -> Vec<usize> {
    let normalized = normalize(meta);
    let subset: Vec<usize> = (0..meta.len()).collect();
    locality_order_subset(meta, &normalized, &subset)
}

/// Locality order that respects scheduler waves: transactions are
/// permuted only inside each wave (where the scheduler already proved
/// them independent), waves stay in the given sequence, and the
/// resident set resets per wave. Out-of-range and duplicate wave
/// entries are ignored (first occurrence wins); transactions missing
/// from every wave are appended in input order, so the result is
/// always a permutation of `0..meta.len()`.
pub fn locality_order_within_waves(meta: &[TxMetadata], waves: &[Vec<usize>]) -> Vec<usize> {
    let normalized = normalize(meta);
    let mut placed = vec![false; meta.len()];
    let mut order = Vec::with_capacity(meta.len());
    for wave in waves {
        // Mark placed as entries are accepted, so a duplicate inside
        // the same wave is dropped, not just duplicates across waves.
        let mut subset: Vec<usize> = Vec::with_capacity(wave.len());
        for &index in wave {
            if index < meta.len() && !placed[index] {
                placed[index] = true;
                subset.push(index);
            }
        }
        order.extend(locality_order_subset(meta, &normalized, &subset));
    }
    order.extend((0..meta.len()).filter(|&index| !placed[index]));
    order
}

fn prefetch_normalized(
    normalized: &Normalized,
    order: &[usize],
    start: usize,
    config: &PrefetchConfig,
) -> PrefetchList {
    let start = start.min(order.len());
    let end = start.saturating_add(config.lookahead_txs).min(order.len());
    let considered = &order[start..end];

    // First-use emission order plus per-account facts over the whole
    // considered window (uses/writable need the full window, so facts
    // are gathered before the bound truncates emission).
    let mut facts: Vec<Option<PrefetchEntry>> = vec![None; normalized.accounts.len()];
    let mut first_use_order: Vec<u32> = Vec::new();
    for (offset, &index) in considered.iter().enumerate() {
        let position = start + offset;
        // Within one transaction, writable accounts are emitted before
        // read-only ones (they need the exclusive copy), then by
        // account bytes. Normalised accesses are already byte-sorted,
        // so a stable partition by writability gives that order.
        let accesses = &normalized.per_tx[index];
        let ordered = accesses
            .iter()
            .filter(|(_, writable)| *writable)
            .chain(accesses.iter().filter(|(_, writable)| !*writable));
        for &(id, writable) in ordered {
            match &mut facts[id as usize] {
                Some(entry) => {
                    entry.writable |= writable;
                    entry.uses += 1;
                }
                None => {
                    facts[id as usize] = Some(PrefetchEntry {
                        account: normalized.accounts[id as usize],
                        writable,
                        first_position: position,
                        first_tx_index: index,
                        uses: 1,
                    });
                    first_use_order.push(id);
                }
            }
        }
    }

    let unique_accounts = first_use_order.len();
    let entries: Vec<PrefetchEntry> = first_use_order
        .iter()
        .take(config.max_prefetch)
        .map(|&id| facts[id as usize].expect("fact recorded at first use"))
        .collect();
    PrefetchList {
        omitted_unique_accounts: unique_accounts - entries.len(),
        entries,
        unique_accounts,
        considered_txs: considered.len(),
    }
}

/// Bounded, deduplicated prefetch list over the first
/// `config.lookahead_txs` transactions of `order`, in first-use order.
/// Out-of-range and duplicate order entries are ignored.
pub fn prefetch_list(
    meta: &[TxMetadata],
    order: &[usize],
    config: &PrefetchConfig,
) -> PrefetchList {
    let normalized = normalize(meta);
    let order = sanitize_order(meta.len(), order);
    prefetch_normalized(&normalized, &order, 0, config)
}

/// Like [`prefetch_list`], but for a rolling window starting at
/// position `start` in `order` — the list a loader issues while
/// execution is at `start` to warm accounts for what follows.
/// `first_position` values stay in absolute order coordinates.
pub fn prefetch_window(
    meta: &[TxMetadata],
    order: &[usize],
    start: usize,
    config: &PrefetchConfig,
) -> PrefetchList {
    let normalized = normalize(meta);
    let order = sanitize_order(meta.len(), order);
    prefetch_normalized(&normalized, &order, start, config)
}

fn footprint_normalized(normalized: &Normalized, account_entry_bytes: u64) -> CacheFootprint {
    let mut writable_anywhere: Vec<Option<bool>> = vec![None; normalized.accounts.len()];
    let mut read_accesses = 0usize;
    let mut write_accesses = 0usize;
    for accesses in &normalized.per_tx {
        for &(id, writable) in accesses {
            if writable {
                write_accesses += 1;
            } else {
                read_accesses += 1;
            }
            let entry = &mut writable_anywhere[id as usize];
            *entry = Some(entry.unwrap_or(false) | writable);
        }
    }
    let unique_accounts = writable_anywhere.iter().filter(|e| e.is_some()).count();
    let unique_writable_accounts = writable_anywhere
        .iter()
        .filter(|e| **e == Some(true))
        .count();
    CacheFootprint {
        tx_count: normalized.per_tx.len(),
        access_count: read_accesses + write_accesses,
        read_accesses,
        write_accesses,
        unique_accounts,
        unique_writable_accounts,
        unique_read_only_accounts: unique_accounts - unique_writable_accounts,
        account_entry_bytes,
        estimated_bytes: (unique_accounts as u64).saturating_mul(account_entry_bytes),
    }
}

/// Estimated cache footprint of the batch's unique accounts at
/// `account_entry_bytes` per entry. Counts are exact; bytes are only
/// as good as the per-entry assumption.
pub fn estimated_footprint(meta: &[TxMetadata], account_entry_bytes: u64) -> CacheFootprint {
    footprint_normalized(&normalize(meta), account_entry_bytes)
}

fn working_set_normalized(
    normalized: &Normalized,
    order: &[usize],
    window_txs: usize,
    cache_capacity_accounts: usize,
) -> WorkingSetStats {
    let access_count: usize = order.iter().map(|&i| normalized.per_tx[i].len()).sum();
    let mut seen = vec![false; normalized.accounts.len()];
    let mut unique_accounts = 0usize;
    for &index in order {
        for &(id, _) in &normalized.per_tx[index] {
            if !seen[id as usize] {
                seen[id as usize] = true;
                unique_accounts += 1;
            }
        }
    }
    let window_txs = window_txs.max(1).min(order.len().max(1));

    // Sliding-window unique counts with refcounts: each access enters
    // and leaves the window once, so this is O(accesses).
    let (windows, max_window_unique, min_window_unique, mean_window_unique_milli) =
        if order.is_empty() {
            (0, 0, 0, 0)
        } else {
            let mut refcounts = vec![0usize; normalized.accounts.len()];
            let mut unique_in_window = 0usize;
            let add_tx = |index: usize, refcounts: &mut Vec<usize>, unique: &mut usize| {
                for &(id, _) in &normalized.per_tx[index] {
                    if refcounts[id as usize] == 0 {
                        *unique += 1;
                    }
                    refcounts[id as usize] += 1;
                }
            };
            for &index in &order[..window_txs] {
                add_tx(index, &mut refcounts, &mut unique_in_window);
            }
            let mut windows = 1usize;
            let mut max_unique = unique_in_window;
            let mut min_unique = unique_in_window;
            let mut total_unique = unique_in_window as u128;
            for start in 1..=(order.len() - window_txs) {
                for &(id, _) in &normalized.per_tx[order[start - 1]] {
                    refcounts[id as usize] -= 1;
                    if refcounts[id as usize] == 0 {
                        unique_in_window -= 1;
                    }
                }
                add_tx(
                    order[start + window_txs - 1],
                    &mut refcounts,
                    &mut unique_in_window,
                );
                windows += 1;
                max_unique = max_unique.max(unique_in_window);
                min_unique = min_unique.min(unique_in_window);
                total_unique += unique_in_window as u128;
            }
            let mean_milli = (total_unique * 1_000 / windows as u128) as u64;
            (windows, max_unique, min_unique, mean_milli)
        };

    // Simulated LRU cache. `recency` maps (last-access tick, account
    // id) so the eviction victim is its first entry; `tick_of` finds
    // an account's current tick in O(1), with 0 meaning absent.
    // Capacity 0 holds nothing.
    let mut cache_hits = 0usize;
    let mut cache_misses = 0usize;
    if cache_capacity_accounts == 0 {
        cache_misses = access_count;
    } else {
        let mut tick_of = vec![0u64; normalized.accounts.len()];
        let mut cached = 0usize;
        let mut recency: BTreeMap<(u64, u32), ()> = BTreeMap::new();
        let mut tick = 0u64;
        for &index in order {
            let accesses = &normalized.per_tx[index];
            let ordered = accesses
                .iter()
                .filter(|(_, writable)| *writable)
                .chain(accesses.iter().filter(|(_, writable)| !*writable));
            for &(id, _) in ordered {
                tick += 1;
                let old_tick = tick_of[id as usize];
                tick_of[id as usize] = tick;
                if old_tick != 0 {
                    cache_hits += 1;
                    recency.remove(&(old_tick, id));
                } else {
                    cache_misses += 1;
                    cached += 1;
                    if cached > cache_capacity_accounts {
                        let (victim_tick, victim) =
                            *recency.keys().next().expect("cache non-empty");
                        recency.remove(&(victim_tick, victim));
                        tick_of[victim as usize] = 0;
                        cached -= 1;
                    }
                }
                recency.insert((tick, id), ());
            }
        }
    }

    WorkingSetStats {
        tx_count: order.len(),
        access_count,
        unique_accounts,
        window_txs: if order.is_empty() { 0 } else { window_txs },
        windows,
        max_window_unique,
        min_window_unique,
        mean_window_unique_milli,
        cache_capacity_accounts,
        cache_hits,
        cache_misses,
        cache_miss_ppm: if access_count == 0 {
            0
        } else {
            (cache_misses as u128 * 1_000_000 / access_count as u128) as u64
        },
    }
}

/// Working-set stats for one caller-supplied order. Out-of-range and
/// duplicate order entries are ignored, so the stats describe exactly
/// the transactions that remain.
pub fn working_set_stats(
    meta: &[TxMetadata],
    order: &[usize],
    window_txs: usize,
    cache_capacity_accounts: usize,
) -> WorkingSetStats {
    let normalized = normalize(meta);
    let order = sanitize_order(meta.len(), order);
    working_set_normalized(&normalized, &order, window_txs, cache_capacity_accounts)
}

/// Signed reduction of `locality` versus `naive` in parts per million
/// of `naive`. Negative means locality was worse; 0 when `naive` is 0.
fn reduction_ppm(naive: u64, locality: u64) -> i64 {
    if naive == 0 {
        return 0;
    }
    let delta = naive as i128 - locality as i128;
    (delta * 1_000_000 / naive as i128) as i64
}

fn compare_normalized(
    meta: &[TxMetadata],
    normalized: &Normalized,
    config: &PrefetchConfig,
) -> OrderingComparison {
    let subset: Vec<usize> = (0..meta.len()).collect();
    let order = locality_order_subset(meta, normalized, &subset);
    let naive = working_set_normalized(
        normalized,
        &subset,
        config.window_txs,
        config.cache_capacity_accounts,
    );
    let locality = working_set_normalized(
        normalized,
        &order,
        config.window_txs,
        config.cache_capacity_accounts,
    );
    OrderingComparison {
        window_mean_reduction_ppm: reduction_ppm(
            naive.mean_window_unique_milli,
            locality.mean_window_unique_milli,
        ),
        cache_miss_reduction_ppm: reduction_ppm(
            naive.cache_misses as u64,
            locality.cache_misses as u64,
        ),
        order,
        naive,
        locality,
    }
}

/// Compare naive input order against locality order on identical
/// transactions: sliding-window unique accounts and simulated LRU
/// misses for both, with signed reductions.
pub fn compare_orderings(meta: &[TxMetadata], config: &PrefetchConfig) -> OrderingComparison {
    compare_normalized(meta, &normalize(meta), config)
}

/// Full plan for a batch: locality order, bounded prefetch list over
/// its head, whole-batch footprint, and naive-vs-locality working-set
/// comparison, all from one normalisation pass.
pub fn plan_prefetch(meta: &[TxMetadata], config: &PrefetchConfig) -> LocalityPlan {
    let normalized = normalize(meta);
    let comparison = compare_normalized(meta, &normalized, config);
    let prefetch = prefetch_normalized(&normalized, &comparison.order, 0, config);
    let prefetch_list_bytes =
        (prefetch.entries.len() as u64).saturating_mul(size_of::<PrefetchEntry>() as u64);
    LocalityPlan {
        footprint: footprint_normalized(&normalized, config.account_entry_bytes),
        prefetch,
        prefetch_list_bytes,
        order: comparison.order,
        naive: comparison.naive,
        locality: comparison.locality,
        window_mean_reduction_ppm: comparison.window_mean_reduction_ppm,
        cache_miss_reduction_ppm: comparison.cache_miss_reduction_ppm,
    }
}

/// Synthetic access-set shapes for ordering comparison. Generated
/// in-process with deterministic ids; not mainnet workloads. Every
/// transaction writes a unique fee payer, as real transactions do, so
/// no shape gets locality credit for accounts that never repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntheticShape {
    /// Transactions round-robin across `clusters` program clusters.
    /// Each writes its payer and two accounts from its cluster's
    /// 32-account pool, and reads its cluster config plus one shared
    /// sysvar. Input order interleaves clusters maximally.
    InterleavedClusters { clusters: usize, per_cluster: usize },
    /// Every transaction writes the same hot account (plus its payer)
    /// and reads a shared sysvar. Locality cannot help; the kill gate
    /// is that it must not hurt.
    HotAccount { txs: usize },
    /// Every transaction touches only its own accounts. No reuse, so
    /// every order has the same working set.
    Independent { txs: usize },
    /// A chain where transaction `i` writes account `i` and reads
    /// `i + 1` and `i + 2`, presented in a deterministic stride
    /// permutation so neighbours start far apart in input order.
    ShuffledChain { txs: usize },
    /// Each transaction touches `accounts_per_tx` accounts drawn from a
    /// shared pool by a fixed-seed xorshift PRNG (first half writes,
    /// rest reads), plus its payer.
    RandomPool {
        txs: usize,
        pool: usize,
        accounts_per_tx: usize,
        seed: u64,
    },
}

impl SyntheticShape {
    pub fn name(&self) -> &'static str {
        match self {
            SyntheticShape::InterleavedClusters { .. } => "interleaved-clusters",
            SyntheticShape::HotAccount { .. } => "hot-account",
            SyntheticShape::Independent { .. } => "independent",
            SyntheticShape::ShuffledChain { .. } => "shuffled-chain",
            SyntheticShape::RandomPool { .. } => "random-pool",
        }
    }
}

/// The default comparison shapes, 4,096 transactions each.
pub fn default_synthetic_shapes() -> Vec<SyntheticShape> {
    vec![
        SyntheticShape::InterleavedClusters {
            clusters: 16,
            per_cluster: 256,
        },
        SyntheticShape::HotAccount { txs: 4_096 },
        SyntheticShape::Independent { txs: 4_096 },
        SyntheticShape::ShuffledChain { txs: 4_096 },
        SyntheticShape::RandomPool {
            txs: 4_096,
            pool: 512,
            accounts_per_tx: 5,
            seed: 0x5EED,
        },
    ]
}

fn synthetic_tx(index: usize, reads: Vec<AccountId>, writes: Vec<AccountId>) -> TxMetadata {
    TxMetadata {
        tx_index: index,
        id: tx_id(index as u64),
        seq: index as u64,
        reads,
        writes,
        compute_units: 1_000,
    }
}

/// Generate the metadata for one synthetic shape. Account-id seed
/// ranges are disjoint per role at the default sizes; absurd sizes
/// (tens of millions of transactions) can make ranges overlap, which
/// only blurs the shape, never panics.
pub fn synthetic_metadata(shape: SyntheticShape) -> Vec<TxMetadata> {
    // Disjoint seed ranges per account role.
    const PAYER: u64 = 1_000_000;
    const CLUSTER_CONFIG: u64 = 2_000_000;
    const CLUSTER_POOL: u64 = 3_000_000;
    const SHARED: u64 = 4_000_000;
    const INDEPENDENT: u64 = 5_000_000;
    const CHAIN: u64 = 6_000_000;
    const POOL: u64 = 7_000_000;
    let sysvar = account_id(SHARED);

    match shape {
        SyntheticShape::InterleavedClusters {
            clusters,
            per_cluster,
        } => {
            let clusters = clusters.max(1);
            let mut meta = Vec::with_capacity(clusters.saturating_mul(per_cluster));
            for round in 0..per_cluster {
                for cluster in 0..clusters {
                    let index = meta.len();
                    let pool_base = CLUSTER_POOL + (cluster as u64) * 1_024;
                    let pool_a = account_id(pool_base + ((round * 2) % 32) as u64);
                    let pool_b = account_id(pool_base + ((round * 2 + 1) % 32) as u64);
                    meta.push(synthetic_tx(
                        index,
                        vec![account_id(CLUSTER_CONFIG + cluster as u64), sysvar],
                        vec![account_id(PAYER + index as u64), pool_a, pool_b],
                    ));
                }
            }
            meta
        }
        SyntheticShape::HotAccount { txs } => {
            let hot = account_id(SHARED + 1);
            (0..txs)
                .map(|index| {
                    synthetic_tx(
                        index,
                        vec![sysvar],
                        vec![account_id(PAYER + index as u64), hot],
                    )
                })
                .collect()
        }
        SyntheticShape::Independent { txs } => (0..txs)
            .map(|index| {
                let base = INDEPENDENT + (index as u64) * 4;
                synthetic_tx(
                    index,
                    vec![account_id(base + 2)],
                    vec![account_id(PAYER + index as u64), account_id(base + 1)],
                )
            })
            .collect(),
        SyntheticShape::ShuffledChain { txs } => {
            if txs == 0 {
                return Vec::new();
            }
            // 1021 is coprime with the default 4096 and with most
            // sizes; fall back to identity stride if it is not, so the
            // permutation still covers every chain position once.
            let stride = if (0..txs)
                .map(|p| (p * 1021) % txs)
                .collect::<BTreeSet<_>>()
                .len()
                == txs
            {
                1021
            } else {
                1
            };
            (0..txs)
                .map(|position| {
                    let i = (position * stride) % txs;
                    synthetic_tx(
                        position,
                        vec![
                            account_id(CHAIN + (i + 1) as u64),
                            account_id(CHAIN + (i + 2) as u64),
                        ],
                        vec![
                            account_id(PAYER + position as u64),
                            account_id(CHAIN + i as u64),
                        ],
                    )
                })
                .collect()
        }
        SyntheticShape::RandomPool {
            txs,
            pool,
            accounts_per_tx,
            seed,
        } => {
            let pool = pool.max(1) as u64;
            let mut state = seed | 1;
            let mut next = move || {
                let mut x = state;
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                state = x;
                x.wrapping_mul(0x2545_F491_4F6C_DD1D)
            };
            (0..txs)
                .map(|index| {
                    let mut reads = Vec::new();
                    let mut writes = vec![account_id(PAYER + index as u64)];
                    for slot in 0..accounts_per_tx {
                        let account = account_id(POOL + next() % pool);
                        if slot * 2 < accounts_per_tx {
                            writes.push(account);
                        } else {
                            reads.push(account);
                        }
                    }
                    synthetic_tx(index, reads, writes)
                })
                .collect()
        }
    }
}

/// Naive-vs-locality comparison for one synthetic shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeComparison {
    pub shape: &'static str,
    pub txs: usize,
    pub unique_accounts: usize,
    pub naive: WorkingSetStats,
    pub locality: WorkingSetStats,
    pub window_mean_reduction_ppm: i64,
    pub cache_miss_reduction_ppm: i64,
}

/// Compare orderings on every default synthetic shape under `config`.
pub fn compare_synthetic_shapes(config: &PrefetchConfig) -> Vec<ShapeComparison> {
    default_synthetic_shapes()
        .into_iter()
        .map(|shape| {
            let meta = synthetic_metadata(shape);
            let comparison = compare_orderings(&meta, config);
            ShapeComparison {
                shape: shape.name(),
                txs: meta.len(),
                unique_accounts: comparison.naive.unique_accounts,
                naive: comparison.naive,
                locality: comparison.locality,
                window_mean_reduction_ppm: comparison.window_mean_reduction_ppm,
                cache_miss_reduction_ppm: comparison.cache_miss_reduction_ppm,
            }
        })
        .collect()
}

/// Format a milli-scaled mean as `123.456`.
fn format_milli(milli: u64) -> String {
    format!("{}.{:03}", milli / 1_000, milli % 1_000)
}

/// Format signed ppm as a signed percent with two decimals.
fn format_ppm_percent(ppm: i64) -> String {
    let sign = if ppm < 0 { "-" } else { "+" };
    let magnitude = ppm.unsigned_abs();
    format!(
        "{sign}{}.{:02}%",
        magnitude / 10_000,
        (magnitude % 10_000) / 100
    )
}

/// Human-readable table of shape comparisons, for reports and CLI
/// output. States the measurement parameters and publishes zero or
/// negative gains as-is.
pub fn shape_comparisons_human(comparisons: &[ShapeComparison], config: &PrefetchConfig) -> String {
    let mut out = format!(
        "cache-aware ordering on synthetic shapes (window {} txs, simulated LRU {} accounts)\n",
        config.window_txs, config.cache_capacity_accounts
    );
    out.push_str(
        "shape                  txs  unique  window-mean-unique naive->locality (reduction)  \
         window-max naive->locality  lru-misses naive->locality (reduction)\n",
    );
    for comparison in comparisons {
        out.push_str(&format!(
            "{:<22} {:>5} {:>7}  {} -> {} ({})  {} -> {}  {} -> {} ({})\n",
            comparison.shape,
            comparison.txs,
            comparison.unique_accounts,
            format_milli(comparison.naive.mean_window_unique_milli),
            format_milli(comparison.locality.mean_window_unique_milli),
            format_ppm_percent(comparison.window_mean_reduction_ppm),
            comparison.naive.max_window_unique,
            comparison.locality.max_window_unique,
            comparison.naive.cache_misses,
            comparison.locality.cache_misses,
            format_ppm_percent(comparison.cache_miss_reduction_ppm),
        ));
    }
    out.push_str(
        "synthetic access sets only; unique fee payers included. \
         planning order, not execution order; no hardware cache measured.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Distinct test account id from a single seed byte; byte order of
    /// the seed matches sorted order of the ids.
    fn acct(seed: u8) -> AccountId {
        [seed; 32]
    }

    fn meta(index: usize, reads: &[u8], writes: &[u8]) -> TxMetadata {
        TxMetadata {
            tx_index: index,
            id: [index as u8; 32],
            seq: index as u64,
            reads: reads.iter().map(|&n| acct(n)).collect(),
            writes: writes.iter().map(|&n| acct(n)).collect(),
            compute_units: 1_000,
        }
    }

    fn is_permutation(order: &[usize], n: usize) -> bool {
        let mut sorted = order.to_vec();
        sorted.sort_unstable();
        sorted == (0..n).collect::<Vec<_>>()
    }

    #[test]
    fn empty_and_single_transaction() {
        let config = PrefetchConfig::default();
        assert!(locality_order(&[]).is_empty());
        let plan = plan_prefetch(&[], &config);
        assert!(plan.order.is_empty());
        assert!(plan.prefetch.entries.is_empty());
        assert_eq!(plan.footprint.unique_accounts, 0);
        assert_eq!(plan.naive.windows, 0);
        assert_eq!(plan.window_mean_reduction_ppm, 0);

        let one = vec![meta(0, &[2], &[1])];
        assert_eq!(locality_order(&one), vec![0]);
        let plan = plan_prefetch(&one, &config);
        // Writable payer emitted before the read-only account.
        assert_eq!(plan.prefetch.entries.len(), 2);
        assert_eq!(plan.prefetch.entries[0].account, acct(1));
        assert!(plan.prefetch.entries[0].writable);
        assert_eq!(plan.prefetch.entries[1].account, acct(2));
        assert!(!plan.prefetch.entries[1].writable);
        assert_eq!(plan.naive.max_window_unique, 2);
        assert_eq!(plan.naive.cache_misses, 2);
    }

    #[test]
    fn duplicates_collapse_and_write_wins() {
        // Account 2 is read twice and written once: one access, writable.
        let txs = vec![meta(0, &[2, 2, 3], &[1, 2, 2])];
        let footprint = estimated_footprint(&txs, 100);
        assert_eq!(footprint.access_count, 3);
        assert_eq!(footprint.write_accesses, 2);
        assert_eq!(footprint.read_accesses, 1);
        assert_eq!(footprint.unique_accounts, 3);
        assert_eq!(footprint.unique_writable_accounts, 2);
        assert_eq!(footprint.unique_read_only_accounts, 1);
        assert_eq!(footprint.estimated_bytes, 300);

        let list = prefetch_list(&txs, &[0], &PrefetchConfig::default());
        assert_eq!(list.entries.len(), 3);
        let two = list.entries.iter().find(|e| e.account == acct(2)).unwrap();
        assert!(two.writable);
        assert_eq!(two.uses, 1);
    }

    #[test]
    fn footprint_counts_and_saturating_bytes() {
        let txs = vec![meta(0, &[9], &[1, 2]), meta(1, &[2], &[1, 3])];
        let footprint = estimated_footprint(&txs, 128);
        assert_eq!(footprint.tx_count, 2);
        assert_eq!(footprint.access_count, 6);
        assert_eq!(footprint.unique_accounts, 4);
        // 2 is read by tx 1 but written by tx 0: writable overall.
        assert_eq!(footprint.unique_writable_accounts, 3);
        assert_eq!(footprint.unique_read_only_accounts, 1);
        assert_eq!(footprint.estimated_bytes, 512);
        // Absurd entry size saturates instead of overflowing.
        assert_eq!(
            estimated_footprint(&txs, u64::MAX).estimated_bytes,
            u64::MAX
        );
    }

    #[test]
    fn locality_order_is_deterministic_permutation() {
        let meta = synthetic_metadata(SyntheticShape::RandomPool {
            txs: 500,
            pool: 64,
            accounts_per_tx: 5,
            seed: 42,
        });
        let first = locality_order(&meta);
        assert!(is_permutation(&first, meta.len()));
        assert_eq!(first, locality_order(&meta));
        let config = PrefetchConfig::default();
        assert_eq!(plan_prefetch(&meta, &config), plan_prefetch(&meta, &config));
    }

    #[test]
    fn interleaved_clusters_are_grouped() {
        let meta = synthetic_metadata(SyntheticShape::InterleavedClusters {
            clusters: 4,
            per_cluster: 64,
        });
        // Cluster of a transaction, from its config read (seed range
        // 2_000_000 + cluster). Recover it by matching generated ids.
        let config_ids: Vec<AccountId> = (0..4).map(|c| account_id(2_000_000 + c)).collect();
        let cluster_of = |index: usize| {
            config_ids
                .iter()
                .position(|id| meta[index].reads.contains(id))
                .expect("every tx reads its cluster config")
        };
        let switches = |order: &[usize]| {
            order
                .windows(2)
                .filter(|pair| cluster_of(pair[0]) != cluster_of(pair[1]))
                .count()
        };
        let naive: Vec<usize> = (0..meta.len()).collect();
        let locality = locality_order(&meta);
        assert!(is_permutation(&locality, meta.len()));
        // Naive round-robin switches cluster almost every transaction;
        // locality order switches only between cluster blocks.
        assert_eq!(switches(&naive), meta.len() - 1);
        assert_eq!(switches(&locality), 3);
    }

    #[test]
    fn hot_account_order_is_canonical_no_regression() {
        // Kill gate: locality must not hurt the hot shape. Every
        // candidate scores identically, so seq tie-breaking reproduces
        // input order exactly and both stats match.
        let meta = synthetic_metadata(SyntheticShape::HotAccount { txs: 1_000 });
        let comparison = compare_orderings(&meta, &PrefetchConfig::default());
        assert_eq!(comparison.order, (0..meta.len()).collect::<Vec<_>>());
        assert_eq!(comparison.naive, comparison.locality);
        assert_eq!(comparison.window_mean_reduction_ppm, 0);
        assert_eq!(comparison.cache_miss_reduction_ppm, 0);
    }

    #[test]
    fn independent_transactions_gain_nothing() {
        let meta = synthetic_metadata(SyntheticShape::Independent { txs: 500 });
        let comparison = compare_orderings(&meta, &PrefetchConfig::default());
        assert!(is_permutation(&comparison.order, meta.len()));
        // No reuse: window unique and misses are order-invariant.
        assert_eq!(
            comparison.naive.mean_window_unique_milli,
            comparison.locality.mean_window_unique_milli
        );
        assert_eq!(
            comparison.naive.cache_misses,
            comparison.locality.cache_misses
        );
        assert_eq!(
            comparison.naive.cache_misses,
            comparison.naive.unique_accounts
        );
        assert_eq!(comparison.naive.cache_hits, 0);
    }

    #[test]
    fn shuffled_chain_locality_recovers_neighbours() {
        let meta = synthetic_metadata(SyntheticShape::ShuffledChain { txs: 1_024 });
        let comparison = compare_orderings(&meta, &PrefetchConfig::default());
        assert!(is_permutation(&comparison.order, meta.len()));
        assert!(
            comparison.locality.mean_window_unique_milli
                < comparison.naive.mean_window_unique_milli,
            "naive {} locality {}",
            comparison.naive.mean_window_unique_milli,
            comparison.locality.mean_window_unique_milli
        );
        assert!(comparison.locality.cache_misses < comparison.naive.cache_misses);
        assert!(comparison.window_mean_reduction_ppm > 0);
    }

    #[test]
    fn prefetch_list_is_bounded_deduplicated_first_use() {
        // tx0: write 1, read 2. tx1: write 3, read 2. tx2: write 4.
        let txs = vec![meta(0, &[2], &[1]), meta(1, &[2], &[3]), meta(2, &[], &[4])];
        let config = PrefetchConfig {
            max_prefetch: 3,
            lookahead_txs: 2,
            ..PrefetchConfig::default()
        };
        let list = prefetch_list(&txs, &[0, 1, 2], &config);
        // Lookahead covers tx0+tx1 only: accounts 1, 2, 3. Account 4
        // is outside the window, not "omitted".
        assert_eq!(list.considered_txs, 2);
        assert_eq!(list.unique_accounts, 3);
        assert_eq!(list.omitted_unique_accounts, 0);
        let accounts: Vec<AccountId> = list.entries.iter().map(|e| e.account).collect();
        assert_eq!(accounts, vec![acct(1), acct(2), acct(3)]);
        assert_eq!(list.entries[1].uses, 2);
        assert_eq!(list.entries[1].first_position, 0);
        assert_eq!(list.entries[2].first_position, 1);
        assert_eq!(list.entries[2].first_tx_index, 1);

        // Tighter bound truncates emission and counts the omission.
        let tight = PrefetchConfig {
            max_prefetch: 2,
            lookahead_txs: 3,
            ..PrefetchConfig::default()
        };
        let list = prefetch_list(&txs, &[0, 1, 2], &tight);
        assert_eq!(list.entries.len(), 2);
        assert_eq!(list.unique_accounts, 4);
        assert_eq!(list.omitted_unique_accounts, 2);

        // Zero bounds are literal.
        let zero = PrefetchConfig {
            max_prefetch: 0,
            lookahead_txs: 3,
            ..PrefetchConfig::default()
        };
        let list = prefetch_list(&txs, &[0, 1, 2], &zero);
        assert!(list.entries.is_empty());
        assert_eq!(list.omitted_unique_accounts, 4);
        let no_lookahead = PrefetchConfig {
            lookahead_txs: 0,
            ..PrefetchConfig::default()
        };
        let list = prefetch_list(&txs, &[0, 1, 2], &no_lookahead);
        assert_eq!(list.considered_txs, 0);
        assert_eq!(list.unique_accounts, 0);
    }

    #[test]
    fn prefetch_window_rolls_and_keeps_absolute_positions() {
        let txs = vec![
            meta(0, &[], &[1]),
            meta(1, &[], &[2]),
            meta(2, &[2], &[3]),
            meta(3, &[], &[4]),
        ];
        let config = PrefetchConfig {
            lookahead_txs: 2,
            ..PrefetchConfig::default()
        };
        let list = prefetch_window(&txs, &[0, 1, 2, 3], 2, &config);
        assert_eq!(list.considered_txs, 2);
        let accounts: Vec<AccountId> = list.entries.iter().map(|e| e.account).collect();
        // tx2 writes 3 before reading 2; then tx3's 4.
        assert_eq!(accounts, vec![acct(3), acct(2), acct(4)]);
        assert_eq!(list.entries[0].first_position, 2);
        assert_eq!(list.entries[2].first_position, 3);
        // Start past the end considers nothing.
        let list = prefetch_window(&txs, &[0, 1, 2, 3], 99, &config);
        assert_eq!(list.considered_txs, 0);
        assert!(list.entries.is_empty());
    }

    #[test]
    fn invalid_order_entries_are_ignored() {
        let txs = vec![meta(0, &[], &[1]), meta(1, &[], &[2])];
        // Duplicate and out-of-range entries never reach the plan.
        let list = prefetch_list(&txs, &[1, 1, 99, 0], &PrefetchConfig::default());
        assert_eq!(list.considered_txs, 2);
        let accounts: Vec<AccountId> = list.entries.iter().map(|e| e.account).collect();
        assert_eq!(accounts, vec![acct(2), acct(1)]);
        let stats = working_set_stats(&txs, &[7, 0, 0], 64, 256);
        assert_eq!(stats.tx_count, 1);
        assert_eq!(stats.unique_accounts, 1);
    }

    #[test]
    fn working_set_stats_hand_computed() {
        // Access sequence (writable first): 1,2 | 2,3 | 1,3.
        let txs = vec![
            meta(0, &[2], &[1]),
            meta(1, &[3], &[2]),
            meta(2, &[3], &[1]),
        ];
        // Window 2: {1,2,3} and {1,2,3} -> mean/max/min all 3.
        let stats = working_set_stats(&txs, &[0, 1, 2], 2, 2);
        assert_eq!(stats.windows, 2);
        assert_eq!(stats.max_window_unique, 3);
        assert_eq!(stats.min_window_unique, 3);
        assert_eq!(stats.mean_window_unique_milli, 3_000);
        assert_eq!(stats.unique_accounts, 3);
        assert_eq!(stats.access_count, 6);
        // LRU capacity 2 over 1,2,2,3,1,3: misses on 1,2,3,1 (the
        // second 2 hits; 3 evicts 1, then 1 evicts 2, final 3 hits).
        assert_eq!(stats.cache_misses, 4);
        assert_eq!(stats.cache_hits, 2);
        assert_eq!(stats.cache_miss_ppm, 666_666);

        // Capacity 0: everything misses. Capacity 3: only first loads.
        let stats = working_set_stats(&txs, &[0, 1, 2], 2, 0);
        assert_eq!(stats.cache_misses, 6);
        assert_eq!(stats.cache_hits, 0);
        let stats = working_set_stats(&txs, &[0, 1, 2], 2, 3);
        assert_eq!(stats.cache_misses, 3);
        assert_eq!(stats.cache_hits, 3);

        // Window longer than the order is a single whole-order window;
        // window 0 clamps to 1 (each tx alone: 2 unique each).
        let stats = working_set_stats(&txs, &[0, 1, 2], 64, 256);
        assert_eq!(stats.windows, 1);
        assert_eq!(stats.window_txs, 3);
        assert_eq!(stats.max_window_unique, 3);
        let stats = working_set_stats(&txs, &[0, 1, 2], 0, 256);
        assert_eq!(stats.window_txs, 1);
        assert_eq!(stats.windows, 3);
        assert_eq!(stats.mean_window_unique_milli, 2_000);
    }

    #[test]
    fn within_waves_never_crosses_wave_boundary() {
        // Two waves, each with two interleaved cluster pairs.
        let meta = synthetic_metadata(SyntheticShape::InterleavedClusters {
            clusters: 2,
            per_cluster: 32,
        });
        let wave_a: Vec<usize> = (0..32).collect();
        let wave_b: Vec<usize> = (32..64).collect();
        let order = locality_order_within_waves(&meta, &[wave_a.clone(), wave_b.clone()]);
        assert!(is_permutation(&order, meta.len()));
        let mut first_half = order[..32].to_vec();
        first_half.sort_unstable();
        assert_eq!(first_half, wave_a);
        let mut second_half = order[32..].to_vec();
        second_half.sort_unstable();
        assert_eq!(second_half, wave_b);

        // Missing transactions append in input order; duplicates and
        // out-of-range entries are ignored.
        let partial = locality_order_within_waves(&meta, &[vec![5, 5, 999, 3]]);
        assert!(is_permutation(&partial, meta.len()));
        assert_eq!(&partial[..2], &[5, 3]);
        assert_eq!(partial[2], 0);
    }

    #[test]
    fn tie_break_prefers_lower_seq_over_index() {
        // All three write hot account 9. Seed is index 0; the remaining
        // candidates tie on score, so lower seq (index 2, seq 1) is
        // picked before index 1 (seq 5).
        let mut txs = vec![meta(0, &[], &[9]), meta(1, &[], &[9]), meta(2, &[], &[9])];
        txs[0].seq = 0;
        txs[1].seq = 5;
        txs[2].seq = 1;
        assert_eq!(locality_order(&txs), vec![0, 2, 1]);
    }

    #[test]
    fn plan_prefetch_is_consistent() {
        let meta = synthetic_metadata(SyntheticShape::InterleavedClusters {
            clusters: 16,
            per_cluster: 256,
        });
        let config = PrefetchConfig::default();
        let plan = plan_prefetch(&meta, &config);
        assert!(is_permutation(&plan.order, meta.len()));
        assert_eq!(plan.prefetch.considered_txs, config.lookahead_txs);
        assert!(plan.prefetch.entries.len() <= config.max_prefetch);
        // Deduplicated: no account twice in the prefetch list.
        let accounts: BTreeSet<AccountId> =
            plan.prefetch.entries.iter().map(|e| e.account).collect();
        assert_eq!(accounts.len(), plan.prefetch.entries.len());
        assert_eq!(
            plan.prefetch_list_bytes,
            plan.prefetch.entries.len() as u64 * size_of::<PrefetchEntry>() as u64
        );
        assert_eq!(plan.footprint.unique_accounts, plan.naive.unique_accounts);
        assert_eq!(
            plan.footprint.estimated_bytes,
            plan.footprint.unique_accounts as u64 * config.account_entry_bytes
        );
        // The clustered shape is the case locality exists for: the
        // window working set must shrink materially.
        assert!(plan.window_mean_reduction_ppm > 200_000);
        assert!(plan.locality.max_window_unique < plan.naive.max_window_unique);
    }

    #[test]
    fn synthetic_shape_comparison_publishes_zero_gains() {
        let config = PrefetchConfig::default();
        let comparisons = compare_synthetic_shapes(&config);
        assert_eq!(comparisons.len(), 5);
        let by_name = |name: &str| {
            comparisons
                .iter()
                .find(|c| c.shape == name)
                .expect("shape present")
        };
        // Gains where structure exists.
        assert!(by_name("interleaved-clusters").window_mean_reduction_ppm > 200_000);
        assert!(by_name("shuffled-chain").window_mean_reduction_ppm > 0);
        // Honest zeroes where it cannot help.
        assert_eq!(by_name("hot-account").window_mean_reduction_ppm, 0);
        assert_eq!(by_name("hot-account").cache_miss_reduction_ppm, 0);
        assert_eq!(by_name("independent").window_mean_reduction_ppm, 0);
        assert_eq!(by_name("independent").cache_miss_reduction_ppm, 0);
        // Every shape: misses never below the unique-account floor.
        for comparison in &comparisons {
            assert_eq!(comparison.txs, 4_096);
            assert!(comparison.locality.cache_misses >= comparison.unique_accounts);
            assert!(comparison.naive.cache_misses >= comparison.unique_accounts);
        }
        let human = shape_comparisons_human(&comparisons, &config);
        for name in [
            "interleaved-clusters",
            "hot-account",
            "independent",
            "shuffled-chain",
            "random-pool",
        ] {
            assert!(human.contains(name), "missing {name} in:\n{human}");
        }
        assert!(human.contains("not execution order"));
    }

    #[test]
    fn synthetic_shapes_are_deterministic() {
        for shape in default_synthetic_shapes() {
            assert_eq!(synthetic_metadata(shape), synthetic_metadata(shape));
        }
        assert!(synthetic_metadata(SyntheticShape::ShuffledChain { txs: 0 }).is_empty());
        // Non-coprime size still yields every chain position once:
        // payers are unique per transaction either way, and the walk
        // still returns a permutation.
        let meta = synthetic_metadata(SyntheticShape::ShuffledChain { txs: 1021 });
        assert_eq!(meta.len(), 1021);
        assert!(is_permutation(&locality_order(&meta), meta.len()));
    }
}
