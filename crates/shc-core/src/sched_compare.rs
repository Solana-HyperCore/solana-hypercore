//! Adaptive (implicit conflict-graph) vs greedy account-lock scheduler
//! comparison on identical synthetic workloads.
//!
//! Both sides run on the same transactions and clones of the same initial
//! state, and the comparison reports whether they produced the same final
//! state root and the same per-transaction outcomes. A speed delta is only
//! meaningful when roots and outcomes match; [`comparison_human`] refuses
//! to claim a win otherwise, and publishes negative deltas as-is.
//!
//! # What is actually measured (read before quoting numbers)
//!
//! - Workloads are synthetic and local: generated in-process by the
//!   `workload_*` functions below, executed by this crate's simple
//!   transfer semantics. This is not a mainnet measurement and not a
//!   benchmark of any external client; the greedy side is the account-lock
//!   batching simulation in [`crate::greedy`], not another validator.
//! - Adaptive execution is [`Engine::execute_parallel`]: implicit-plan
//!   waves executed concurrently on up to `workers` threads, diffs
//!   committed in canonical order. Its internal metadata derivation and
//!   planning are inside the timed region.
//! - Greedy execution is wave-by-wave: metadata derivation and
//!   [`plan_greedy`] are inside the timed region, then each greedy wave
//!   is executed sequentially with [`Engine::execute_batch`] (transactions
//!   sorted by `seq` inside the wave) before the next wave starts. So the
//!   measured delta mixes two effects: schedule shape (wave count and
//!   head-of-line blocking) and parallel-vs-sequential wave execution.
//!   It does not isolate either effect, and the wave counts are reported
//!   alongside so the shape difference is visible on its own.
//! - Timing takes the minimum elapsed seconds over `repeats` runs per
//!   side (clamped to at least 1), each run starting from a fresh clone
//!   of the same initial state. State cloning itself is not timed.

use std::time::Instant;

use crate::exec::Engine;
use crate::greedy::plan_greedy;
use crate::hash::to_hex;
use crate::metadata::derive_metadata;
use crate::scheduler::plan_implicit;
use crate::state::{AccountState, State};
use crate::types::{AccountId, Transaction, Transfer, TxOutcome, account_id, tx_id};

/// Fee charged by every generated transaction.
const FEE: u64 = 5;
/// Declared compute units of every generated transaction. Scheduling and
/// execution here do not meter compute; the value only fills the field.
const COMPUTE_UNITS: u64 = 1_000;
/// Number of shared hot accounts in [`workload_mixed`].
const MIXED_HOT_ACCOUNTS: usize = 4;
/// Percentage of [`workload_mixed`] transactions that touch a hot account.
const MIXED_HOT_PERCENT: u64 = 25;

/// Result of one adaptive-vs-greedy comparison. See the module docs for
/// exactly what the timings do and do not measure.
#[derive(Debug, Clone, PartialEq)]
pub struct SchedulerComparison {
    /// Caller-supplied workload label, echoed verbatim.
    pub workload: String,
    /// Number of transactions executed by each side.
    pub txs: usize,
    /// Effective worker count (the requested count clamped to at least 1).
    /// Caps adaptive wave threads and greedy batch size.
    pub workers: usize,
    /// Wave count of the implicit (adaptive) plan; the dependency
    /// critical-path length.
    pub adaptive_waves: usize,
    /// Batch count of the greedy account-lock plan.
    pub greedy_waves: usize,
    /// Largest adaptive wave size, or 0 for no transactions.
    pub adaptive_max_wave: usize,
    /// Largest greedy batch size, or 0 for no transactions.
    pub greedy_max_wave: usize,
    /// Minimum adaptive execution seconds over the repeats.
    pub adaptive_secs: f64,
    /// Minimum greedy execution seconds over the repeats.
    pub greedy_secs: f64,
    /// `txs / adaptive_secs`, or 0.0 when there is nothing to measure.
    pub adaptive_tps: f64,
    /// `txs / greedy_secs`, or 0.0 when there is nothing to measure.
    pub greedy_tps: f64,
    /// `(adaptive_tps / greedy_tps - 1) * 100`. Negative values are
    /// published as-is: they mean adaptive measured slower. 0.0 when
    /// either side has no measurable throughput.
    pub delta_percent: f64,
    /// True when both sides ended at the same state root.
    pub roots_match: bool,
    /// True when both sides produced identical outcomes in canonical
    /// `seq` order.
    pub outcomes_match: bool,
    /// Hex final state root of the adaptive run. When `roots_match` is
    /// true this is also the greedy root; when false it is only the
    /// adaptive side's root and no speed claim follows from it.
    pub state_root: String,
}

/// Compare the adaptive implicit scheduler against the greedy
/// account-lock baseline on the same workload and initial state.
///
/// `txs` are canonicalised first (stable sort by `seq`), so metadata,
/// both plans, and both executions all see canonical order regardless of
/// input order. `workers` and `repeats` are clamped to at least 1.
///
/// Adaptive execution runs [`Engine::execute_parallel`] on a clone of
/// `state`; greedy execution derives metadata, builds [`plan_greedy`]
/// batches, and executes them wave by wave with
/// [`Engine::execute_batch`], transactions sorted by `seq` inside each
/// wave, on a clone of the same `state`. Each side is timed over
/// `repeats` runs and the minimum seconds are kept; the reported root
/// and outcome comparison come from those fastest runs (execution is
/// deterministic, so every repeat agrees). See the module docs for the
/// exact timed regions and their limits.
pub fn compare_schedulers(
    workload: &str,
    state: State,
    txs: &[Transaction],
    workers: usize,
    repeats: usize,
) -> SchedulerComparison {
    let workers = workers.max(1);
    let repeats = repeats.max(1);

    let mut canonical: Vec<Transaction> = txs.to_vec();
    canonical.sort_by_key(|tx| tx.seq);

    // Plan shapes, computed once for reporting. The timed runs below
    // re-derive their own metadata/plans inside the timed region.
    let meta = derive_metadata(&canonical);
    let adaptive_plan = plan_implicit(&meta);
    let greedy_plan = plan_greedy(&meta, workers);

    // Adaptive: parallel wave execution. execute_parallel derives
    // metadata and the implicit plan internally, so planning is timed.
    let mut adaptive_best: Option<(f64, Vec<TxOutcome>, [u8; 32])> = None;
    for _ in 0..repeats {
        let mut engine = Engine::new(state.clone());
        let start = Instant::now();
        let outcomes = engine.execute_parallel(&canonical, workers);
        let secs = start.elapsed().as_secs_f64();
        let root = engine.state.state_root();
        if adaptive_best
            .as_ref()
            .is_none_or(|(best, _, _)| secs < *best)
        {
            adaptive_best = Some((secs, outcomes, root));
        }
    }
    let (adaptive_secs, adaptive_outcomes, adaptive_root) =
        adaptive_best.expect("repeats clamped to at least 1");

    // Greedy: metadata + plan + sequential wave-by-wave execution, all
    // inside the timed region, mirroring the adaptive side's planning.
    let mut greedy_best: Option<(f64, Vec<TxOutcome>, [u8; 32])> = None;
    for _ in 0..repeats {
        let mut engine = Engine::new(state.clone());
        let start = Instant::now();
        let meta = derive_metadata(&canonical);
        let plan = plan_greedy(&meta, workers);
        let outcomes = execute_greedy_waves(&mut engine, &canonical, &plan.waves);
        let secs = start.elapsed().as_secs_f64();
        let root = engine.state.state_root();
        if greedy_best.as_ref().is_none_or(|(best, _, _)| secs < *best) {
            greedy_best = Some((secs, outcomes, root));
        }
    }
    let (greedy_secs, greedy_outcomes, greedy_root) =
        greedy_best.expect("repeats clamped to at least 1");

    let adaptive_tps = tps(canonical.len(), adaptive_secs);
    let greedy_tps = tps(canonical.len(), greedy_secs);
    let delta_percent = if greedy_tps > 0.0 {
        (adaptive_tps / greedy_tps - 1.0) * 100.0
    } else {
        0.0
    };

    SchedulerComparison {
        workload: workload.to_string(),
        txs: canonical.len(),
        workers,
        adaptive_waves: adaptive_plan.waves.len(),
        greedy_waves: greedy_plan.waves.len(),
        adaptive_max_wave: adaptive_plan.waves.iter().map(Vec::len).max().unwrap_or(0),
        greedy_max_wave: greedy_plan.waves.iter().map(Vec::len).max().unwrap_or(0),
        adaptive_secs,
        greedy_secs,
        adaptive_tps,
        greedy_tps,
        delta_percent,
        roots_match: adaptive_root == greedy_root,
        outcomes_match: adaptive_outcomes == greedy_outcomes,
        state_root: to_hex(&adaptive_root),
    }
}

/// Transactions per second, or 0.0 when there is nothing measurable
/// (no transactions, or a zero-length timing). Never infinite or NaN
/// for finite inputs.
fn tps(txs: usize, secs: f64) -> f64 {
    if txs == 0 || secs.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater) {
        0.0
    } else {
        txs as f64 / secs
    }
}

/// Execute greedy `waves` (indices into `canonical`) one wave at a time
/// on `engine`, sequentially within each wave in `seq` order, and return
/// outcomes reassembled in canonical position order so they compare
/// directly against `execute_parallel` outcomes.
fn execute_greedy_waves(
    engine: &mut Engine,
    canonical: &[Transaction],
    waves: &[Vec<usize>],
) -> Vec<TxOutcome> {
    let mut slots: Vec<Option<TxOutcome>> = (0..canonical.len()).map(|_| None).collect();
    for wave in waves {
        // Canonical seq order inside the wave; index breaks seq ties the
        // same way execute_batch's stable sort would.
        let mut indices: Vec<usize> = wave.clone();
        indices.sort_by_key(|&i| (canonical[i].seq, i));
        let batch: Vec<Transaction> = indices.iter().map(|&i| canonical[i].clone()).collect();
        let outcomes = engine.execute_batch(&batch);
        debug_assert_eq!(outcomes.len(), indices.len());
        for (index, outcome) in indices.into_iter().zip(outcomes) {
            slots[index] = Some(outcome);
        }
    }
    slots
        .into_iter()
        .map(|slot| slot.expect("greedy plan covers every transaction once"))
        .collect()
}

/// Human-readable summary of a comparison, with honest wording:
///
/// - always labelled synthetic/local, never a mainnet or external-client
///   claim, and disclosing that greedy waves executed sequentially;
/// - a root or outcome mismatch is reported as NO CLAIM, whatever the
///   measured delta says;
/// - a negative or zero delta is reported as no win, with the signed
///   number shown as measured.
pub fn comparison_human(c: &SchedulerComparison) -> String {
    let verdict = if !c.roots_match || !c.outcomes_match {
        format!(
            "NO CLAIM: roots_match={} outcomes_match={}; the two schedulers \
             did not produce the same result, so the measured delta \
             ({:+.2}%) proves nothing about speed.",
            c.roots_match, c.outcomes_match, c.delta_percent
        )
    } else if c.delta_percent > 0.0 {
        format!(
            "Adaptive measured {:+.2}% TPS vs the greedy baseline in this \
             run, with matching roots and outcomes. That is a local \
             synthetic result only, not a general or mainnet claim.",
            c.delta_percent
        )
    } else if c.delta_percent < 0.0 {
        format!(
            "Adaptive measured {:+.2}% TPS vs the greedy baseline in this \
             run (negative delta, no win), with matching roots and \
             outcomes. The loss is published as measured.",
            c.delta_percent
        )
    } else {
        "No measured TPS difference (delta +0.00%, no win), with matching \
         roots and outcomes."
            .to_string()
    };

    format!(
        "Scheduler comparison '{workload}' (synthetic local workload only; \
         not mainnet, not an external-client benchmark)\n\
         txs={txs} workers={workers}\n\
         adaptive: waves={adaptive_waves} max_wave={adaptive_max_wave} \
         secs={adaptive_secs:.6} tps={adaptive_tps:.1}\n\
         greedy:   waves={greedy_waves} max_wave={greedy_max_wave} \
         secs={greedy_secs:.6} tps={greedy_tps:.1} \
         (greedy waves executed sequentially wave-by-wave)\n\
         delta_percent={delta:+.2}\n\
         roots_match={roots_match} outcomes_match={outcomes_match} \
         state_root={state_root}\n\
         {verdict}",
        workload = c.workload,
        txs = c.txs,
        workers = c.workers,
        adaptive_waves = c.adaptive_waves,
        adaptive_max_wave = c.adaptive_max_wave,
        adaptive_secs = c.adaptive_secs,
        adaptive_tps = c.adaptive_tps,
        greedy_waves = c.greedy_waves,
        greedy_max_wave = c.greedy_max_wave,
        greedy_secs = c.greedy_secs,
        greedy_tps = c.greedy_tps,
        delta = c.delta_percent,
        roots_match = c.roots_match,
        outcomes_match = c.outcomes_match,
        state_root = c.state_root,
    )
}

// ---------------------------------------------------------------------------
// Deterministic synthetic workload generators.
//
// Every generator is a pure function of its arguments: same arguments,
// same state and transactions. Accounts are funded well past total fees
// plus transfer amounts, amounts are non-zero, sources differ from
// destinations, and each fee payer's nonce is its per-payer ordinal in
// `seq` order, so every generated transaction succeeds under
// `Engine::execute_batch` semantics (and therefore the nonce sequence
// stays correct: the fee is charged and the nonce advances every time).
// `seq` is the transaction's index, so slice order is canonical order.
// ---------------------------------------------------------------------------

/// Deterministic xorshift64* PRNG; synthetic workloads only.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // `| 1` keeps the state non-zero, which xorshift requires.
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        debug_assert!(bound > 0);
        self.next() % bound
    }
}

/// Account seed for one role pool. Roles are separated by 2^40 and
/// indices stay far below that in any realistic workload, so distinct
/// (role, index) pairs never collide for a fixed `seed`.
fn pool_account(seed: u64, role: u64, index: usize) -> AccountId {
    account_id(
        seed.wrapping_mul(1_000_000_007)
            .wrapping_add(role.wrapping_mul(1 << 40))
            .wrapping_add(index as u64),
    )
}

const ROLE_PAYER: u64 = 0;
const ROLE_DEST: u64 = 1;
const ROLE_HOT: u64 = 2;
const ROLE_TX: u64 = 3;

fn funded(lamports: u64) -> AccountState {
    AccountState {
        lamports,
        owner: [0; 32],
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
}

/// Balance that covers `n` transactions' fees plus maximum amounts with
/// wide margin, saturating instead of overflowing.
fn funding_for(n: usize) -> u64 {
    (n as u64).saturating_mul(1_000).saturating_add(1_000_000)
}

fn make_tx(
    seed: u64,
    seq: usize,
    fee_payer: AccountId,
    nonce: u64,
    from: AccountId,
    to: AccountId,
    lamports: u64,
) -> Transaction {
    Transaction {
        id: tx_id(
            seed.wrapping_mul(1_000_000_007)
                .wrapping_add(ROLE_TX.wrapping_mul(1 << 40))
                .wrapping_add(seq as u64),
        ),
        seq: seq as u64,
        fee_payer,
        fee: FEE,
        nonce,
        recent_blockhash: [0; 32],
        transfers: vec![Transfer { from, to, lamports }],
        read_accounts: Vec::new(),
        write_accounts: Vec::new(),
        compute_units: COMPUTE_UNITS,
    }
}

/// Independent transfers: `accounts` funded payers and `accounts`
/// destinations, transactions round-robin over payer/destination pairs
/// (rotated by `seed`), amounts 1..=100 from the seeded PRNG.
///
/// When `accounts >= n` every transaction touches accounts no other
/// transaction touches, so the adaptive plan is a single wave. When
/// `accounts < n`, transactions sharing a payer form dependency chains
/// (the fee payer is writable), which is reported honestly in the wave
/// counts rather than hidden. `accounts == 0` is clamped to 1.
pub fn workload_independent(n: usize, accounts: usize, seed: u64) -> (State, Vec<Transaction>) {
    let accounts = accounts.max(1);
    let mut state = State::new();
    for i in 0..accounts {
        state.insert(pool_account(seed, ROLE_PAYER, i), funded(funding_for(n)));
        state.insert(pool_account(seed, ROLE_DEST, i), funded(0));
    }

    let mut rng = Rng::new(seed);
    let offset = (seed % accounts as u64) as usize;
    let mut nonces = vec![0u64; accounts];
    let mut txs = Vec::with_capacity(n);
    for seq in 0..n {
        let payer = (seq + offset) % accounts;
        let nonce = nonces[payer];
        nonces[payer] += 1;
        txs.push(make_tx(
            seed,
            seq,
            pool_account(seed, ROLE_PAYER, payer),
            nonce,
            pool_account(seed, ROLE_PAYER, payer),
            pool_account(seed, ROLE_DEST, payer),
            1 + rng.below(100),
        ));
    }
    (state, txs)
}

/// Hot-account contention: every transaction transfers out of one shared
/// hot account to its own destination, with a distinct funded fee payer
/// per transaction so the hot account is the only source of conflicts
/// (nonce 0 for every payer). Both schedulers must fully serialise:
/// `n` waves of size 1. This is the workload where no scheduler win is
/// expected, and the comparison says so if the delta is not positive.
pub fn workload_hot(n: usize, seed: u64) -> (State, Vec<Transaction>) {
    let hot = pool_account(seed, ROLE_HOT, 0);
    let mut state = State::new();
    state.insert(hot, funded(funding_for(n)));
    for i in 0..n {
        state.insert(pool_account(seed, ROLE_PAYER, i), funded(funding_for(1)));
        state.insert(pool_account(seed, ROLE_DEST, i), funded(0));
    }

    let mut rng = Rng::new(seed);
    let mut txs = Vec::with_capacity(n);
    for seq in 0..n {
        txs.push(make_tx(
            seed,
            seq,
            pool_account(seed, ROLE_PAYER, seq),
            0,
            hot,
            pool_account(seed, ROLE_DEST, seq),
            1 + rng.below(100),
        ));
    }
    (state, txs)
}

/// Mixed workload: `accounts` payer/destination pairs round-robin as in
/// [`workload_independent`], but about [`MIXED_HOT_PERCENT`]% of
/// transactions (seeded PRNG choice) instead transfer out of one of
/// [`MIXED_HOT_ACCOUNTS`] shared hot accounts into a destination-pool
/// account. The fee payer is still the round-robin payer, so per-payer
/// nonce ordinals stay correct for every transaction. `accounts == 0`
/// is clamped to 1.
pub fn workload_mixed(n: usize, accounts: usize, seed: u64) -> (State, Vec<Transaction>) {
    let accounts = accounts.max(1);
    let mut state = State::new();
    for i in 0..accounts {
        state.insert(pool_account(seed, ROLE_PAYER, i), funded(funding_for(n)));
        state.insert(pool_account(seed, ROLE_DEST, i), funded(0));
    }
    for h in 0..MIXED_HOT_ACCOUNTS {
        state.insert(pool_account(seed, ROLE_HOT, h), funded(funding_for(n)));
    }

    let mut rng = Rng::new(seed);
    let offset = (seed % accounts as u64) as usize;
    let mut nonces = vec![0u64; accounts];
    let mut txs = Vec::with_capacity(n);
    for seq in 0..n {
        let payer = (seq + offset) % accounts;
        let nonce = nonces[payer];
        nonces[payer] += 1;
        let (from, to) = if rng.below(100) < MIXED_HOT_PERCENT {
            let hot = pool_account(
                seed,
                ROLE_HOT,
                rng.below(MIXED_HOT_ACCOUNTS as u64) as usize,
            );
            // A destination-pool account, never the hot account itself,
            // so the transfer is never a self-transfer.
            let dest = (seq.wrapping_mul(7).wrapping_add(3)) % accounts;
            (hot, pool_account(seed, ROLE_DEST, dest))
        } else {
            (
                pool_account(seed, ROLE_PAYER, payer),
                pool_account(seed, ROLE_DEST, payer),
            )
        };
        txs.push(make_tx(
            seed,
            seq,
            pool_account(seed, ROLE_PAYER, payer),
            nonce,
            from,
            to,
            1 + rng.below(100),
        ));
    }
    (state, txs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_sane(c: &SchedulerComparison) {
        assert!(c.roots_match, "roots must match: {c:?}");
        assert!(c.outcomes_match, "outcomes must match: {c:?}");
        assert_eq!(c.state_root.len(), 64, "hex root: {c:?}");
        // The greedy batch count can never beat the dependency critical
        // path: conflicting chain neighbours land in strictly later
        // batches, and the worker cap only adds batches.
        assert!(
            c.adaptive_waves <= c.greedy_waves,
            "adaptive waves {} > greedy waves {}",
            c.adaptive_waves,
            c.greedy_waves
        );
        assert!(c.adaptive_max_wave <= c.txs.max(1));
        assert!(c.greedy_max_wave <= c.workers.max(1));
        assert!(c.delta_percent.is_finite(), "delta finite: {c:?}");
        assert!(c.adaptive_tps.is_finite() && c.greedy_tps.is_finite());
    }

    #[test]
    fn independent_workload_roots_and_outcomes_match() {
        // accounts >= n: fully independent, one adaptive wave; greedy is
        // capped at `workers` per batch.
        let (state, txs) = workload_independent(128, 128, 42);
        let c = compare_schedulers("independent", state, &txs, 8, 3);
        assert_sane(&c);
        assert_eq!(c.txs, 128);
        assert_eq!(c.adaptive_waves, 1);
        assert_eq!(c.adaptive_max_wave, 128);
        assert_eq!(c.greedy_waves, 16);
        assert_eq!(c.greedy_max_wave, 8);
        assert!(c.adaptive_secs > 0.0 && c.greedy_secs > 0.0);
        assert!(c.adaptive_tps > 0.0 && c.greedy_tps > 0.0);
    }

    #[test]
    fn hot_workload_roots_and_outcomes_match_and_serialises() {
        let (state, txs) = workload_hot(96, 7);
        let c = compare_schedulers("hot", state, &txs, 8, 3);
        assert_sane(&c);
        // One shared hot account: both schedulers fully serialise.
        assert_eq!(c.adaptive_waves, 96);
        assert_eq!(c.greedy_waves, 96);
        assert_eq!(c.adaptive_max_wave, 1);
        assert_eq!(c.greedy_max_wave, 1);
    }

    #[test]
    fn mixed_workload_roots_and_outcomes_match() {
        let (state, txs) = workload_mixed(256, 32, 99);
        let c = compare_schedulers("mixed", state, &txs, 8, 3);
        assert_sane(&c);
        assert_eq!(c.txs, 256);
        // Payer reuse (256 txs over 32 payers) and hot accounts force
        // multiple waves, but far fewer than full serialisation: the
        // longest possible chain through one payer is 8, and through
        // one hot account at most the number of hot transactions.
        assert!(c.adaptive_waves > 1, "contention forces waves: {c:?}");
        assert!(c.adaptive_waves < c.txs, "not fully serialised: {c:?}");
    }

    #[test]
    fn generators_are_deterministic_and_every_tx_succeeds() {
        // Same arguments -> identical state and transactions; different
        // seed -> different transactions. Executing each workload
        // sequentially succeeds end to end, which pins the funding and
        // per-payer nonce sequencing.
        let workloads: Vec<(State, Vec<Transaction>)> = vec![
            workload_independent(200, 16, 5),
            workload_hot(200, 5),
            workload_mixed(200, 16, 5),
        ];
        let repeats: Vec<(State, Vec<Transaction>)> = vec![
            workload_independent(200, 16, 5),
            workload_hot(200, 5),
            workload_mixed(200, 16, 5),
        ];
        for ((state, txs), (state2, txs2)) in workloads.into_iter().zip(repeats) {
            assert_eq!(state.state_root(), state2.state_root());
            assert_eq!(txs, txs2);
            assert!(txs.iter().enumerate().all(|(i, tx)| tx.seq == i as u64));
            let mut engine = Engine::new(state);
            let outcomes = engine.execute_batch(&txs);
            assert!(
                outcomes.iter().all(|o| o.success),
                "every generated tx must succeed: {:?}",
                outcomes.iter().find(|o| !o.success)
            );
        }
        let (_, a) = workload_mixed(64, 16, 1);
        let (_, b) = workload_mixed(64, 16, 2);
        assert_ne!(a, b, "seed must change the workload");
    }

    #[test]
    fn empty_workload_and_clamped_arguments() {
        let (state, txs) = workload_independent(0, 4, 3);
        assert!(txs.is_empty());
        // workers/repeats of 0 clamp to 1 instead of dropping work.
        let c = compare_schedulers("empty", state, &txs, 0, 0);
        assert_sane(&c);
        assert_eq!(c.workers, 1);
        assert_eq!(c.adaptive_waves, 0);
        assert_eq!(c.greedy_waves, 0);
        assert_eq!(c.adaptive_max_wave, 0);
        assert_eq!(c.greedy_max_wave, 0);
        assert_eq!(c.delta_percent, 0.0);
        assert!(comparison_human(&c).contains("no win"));

        // Clamping also holds on a non-empty workload.
        let (state, txs) = workload_mixed(64, 16, 3);
        let c = compare_schedulers("mixed-clamped", state, &txs, 0, 0);
        assert_sane(&c);
        assert_eq!(c.workers, 1);
        assert_eq!(c.greedy_max_wave, 1);
    }

    /// Hand-built comparison for wording tests, independent of timing.
    fn manual(delta_percent: f64, roots_match: bool, outcomes_match: bool) -> SchedulerComparison {
        SchedulerComparison {
            workload: "manual".to_string(),
            txs: 100,
            workers: 4,
            adaptive_waves: 10,
            greedy_waves: 12,
            adaptive_max_wave: 20,
            greedy_max_wave: 4,
            adaptive_secs: 0.002,
            greedy_secs: 0.001,
            adaptive_tps: 50_000.0,
            greedy_tps: 100_000.0,
            delta_percent,
            roots_match,
            outcomes_match,
            state_root: "00".repeat(32),
        }
    }

    #[test]
    fn human_reports_negative_delta_as_no_win() {
        let text = comparison_human(&manual(-12.5, true, true));
        assert!(text.contains("-12.50"), "signed delta shown: {text}");
        assert!(text.contains("negative delta, no win"), "{text}");
        assert!(text.contains("published as measured"), "{text}");
        assert!(text.contains("synthetic local"), "{text}");
        assert!(!text.contains("higher"), "no win wording: {text}");

        // Zero delta is also no win, not a victory.
        let text = comparison_human(&manual(0.0, true, true));
        assert!(text.contains("no win"), "{text}");
        assert!(!text.contains("higher"), "{text}");
    }

    #[test]
    fn human_refuses_claim_on_root_or_outcome_mismatch() {
        for (roots, outcomes) in [(false, true), (true, false), (false, false)] {
            // Even a large positive delta must not become a claim.
            let text = comparison_human(&manual(250.0, roots, outcomes));
            assert!(text.contains("NO CLAIM"), "{text}");
            assert!(text.contains("proves nothing"), "{text}");
            assert!(!text.contains("higher"), "{text}");
        }
    }

    #[test]
    fn human_positive_delta_is_scoped_to_this_local_run() {
        let text = comparison_human(&manual(37.25, true, true));
        assert!(text.contains("+37.25"), "{text}");
        assert!(text.contains("in this run"), "{text}");
        assert!(text.contains("not a general or mainnet claim"), "{text}");
        assert!(text.contains("synthetic local"), "{text}");
        assert!(text.contains("sequentially wave-by-wave"), "{text}");
    }
}
