//! Synthetic local benchmark workload generation and measurement.
//!
//! Everything here is synthetic and local: generated transfers against an
//! in-memory [`State`], executed by the Phase 1 engine. Numbers produced by
//! this module describe this local synthetic workload only; they are not a
//! claim about any network, validator, or production throughput.
//!
//! Latency method (honest labelling): per-transaction latency is **not**
//! measured individually. Execution runs wave by wave (scheduler waves from
//! [`plan_implicit`]); each wave is timed as a whole while it executes via
//! [`Engine::execute_parallel`], and the wave time divided by the wave size
//! is recorded once per transaction in that wave. The p50/p95/p99 figures
//! are therefore *wave-amortized per-transaction estimates*: they include
//! per-wave scheduling/thread overhead spread across the wave, and a fast
//! transaction in a slow wave is charged the wave average. They must not be
//! quoted as isolated per-transaction latencies.
//!
//! The signed benchmark ([`run_signed_bench`]) is likewise synthetic and
//! local: generated Ed25519-signed legacy System Program transfers fed
//! through sanitize, authorization, and a fresh admission pipeline. It
//! involves no networking, no consensus, and no programs beyond the
//! System Program transfer conversion in the pipeline. Workload
//! generation (key derivation, signing, wire encoding) is **not** timed;
//! signature *verification* is timed, in the authorize phase and again
//! inside the end-to-end phase.
//!
//! The signed cluster smoke helper ([`run_signed_cluster_smoke`]) replays
//! one generated signed workload through N independent local pipelines
//! (one per node, sequentially in this process, identical genesis and
//! identical wire bytes). Every node therefore re-verifies every
//! signature itself. Cluster accounting is the **slowest node's** rate,
//! never the sum across nodes, and a run is only labelled sustained
//! when the slowest node meets the elapsed/committed thresholds with
//! identical roots on every node; see `docs/BENCHMARKS.md`.
//! This is replicated local execution only: no networking, no
//! consensus, no leader, and not a mainnet/cluster throughput proof.
//! (`shc_core::cluster` remains an unsigned `SimTx` simulation; this
//! helper deliberately does not route signed bytes through it.)

use std::time::Instant;

use shc_core::auth::{authorize_batch, sign_message};
use shc_core::exec::Engine;
use shc_core::hash::{hash_domain, to_hex};
use shc_core::metadata::derive_metadata;
use shc_core::pipeline::Pipeline;
use shc_core::scheduler::plan_implicit;
use shc_core::state::{AccountState, State};
use shc_core::types::{AccountId, Transaction, Transfer, account_id, tx_id};
use shc_core::wire::{
    BASE_FEE_PER_SIGNATURE, CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID,
    encode_legacy_message, encode_transaction, sanitize_transaction, system_transfer_data,
};

/// Fee charged per generated transaction, in lamports. Small relative to the
/// funded balance so fee payment never decides the outcome of a bench run.
const FEE_LAMPORTS: u64 = 5_000;
/// Transfer amounts are drawn uniformly from `1..=MAX_AMOUNT_LAMPORTS`.
const MAX_AMOUNT_LAMPORTS: u64 = 1_000;
/// Synthetic compute-unit figure stamped on every generated transaction.
/// This is a workload label, not a measured cost.
const COMPUTE_UNITS_PER_TX: u64 = 200;
/// Base balance funded to every generated account, before the per-transaction
/// top-up in [`funding_per_account`].
const BASE_FUNDING_LAMPORTS: u64 = 10_000_000_000;

/// Benchmark configuration.
///
/// `profile` is one of `"independent"`, `"hot-account"`, or `"mixed"`
/// (case-insensitive; `"hot_account"` is also accepted). An unrecognized
/// profile falls back to `"mixed"` behaviour, and [`BenchResult::profile`]
/// reports the profile that actually ran, not the unrecognized string.
/// `accounts` below 2 is raised to 2 (a transfer needs a distinct sender and
/// recipient) and `workers` below 1 is raised to 1; the result reports the
/// effective values that were used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchConfig {
    pub profile: String,
    pub txs: usize,
    pub accounts: usize,
    pub workers: usize,
    pub seed: u64,
}

/// Benchmark outcome.
///
/// Five-number accounting, exactly as defined here:
/// - `offered`: transactions generated for the run.
/// - `accepted`: offered transactions admitted after duplicate-id rejection
///   (generated ids are unique, so this equals `offered` unless generation
///   changes; it is computed from the ids, not assumed).
/// - `executed`: outcomes produced by the engine.
/// - `committed`: outcomes that succeeded.
/// - `finalized`: equal to `committed`. This is a local engine where commit
///   is final; there is no separate finality gadget, and the label says so
///   wherever the number is printed.
///
/// `failed` counts non-success outcomes, so `offered == committed + failed`
/// whenever every offered transaction was executed.
///
/// `elapsed_secs` is measured wall time for scheduling plus execution. It
/// excludes synthetic workload generation. `committed_tps` is
/// `committed / elapsed_secs` for this run only.
///
/// `p50_us`/`p95_us`/`p99_us` are wave-amortized per-transaction estimates;
/// see the module documentation for the method and its limits.
#[derive(Debug, Clone, PartialEq)]
pub struct BenchResult {
    pub profile: String,
    pub offered: usize,
    pub accepted: usize,
    pub executed: usize,
    pub committed: usize,
    pub finalized: usize,
    pub failed: usize,
    pub elapsed_secs: f64,
    pub committed_tps: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub state_root_hex: String,
    pub workers: usize,
    pub accounts: usize,
    pub seed: u64,
}

/// Deterministic xorshift64* PRNG (Marsaglia/Vigna family), implemented here
/// so workload generation needs no external crate and is reproducible from
/// the seed alone.
///
/// This is a workload generator, not cryptography: output is predictable
/// from the seed by design, and it must never be used for keys, ids that
/// need unguessability, or any security decision. The state is seeded with
/// `seed` scrambled by a fixed odd constant and forced non-zero (zero is a
/// fixed point of xorshift). Bounded draws use the multiply-high method,
/// which keeps modulo bias negligible for synthetic account/amount picks.
struct XorShift64Star {
    state: u64,
}

impl XorShift64Star {
    fn new(seed: u64) -> Self {
        // Fixed odd scramble so nearby seeds (0, 1, 2, ...) do not produce
        // visibly correlated opening draws; `| 1` guarantees non-zero state.
        let state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform draw from `0..bound`. `bound` must be non-zero.
    fn next_below(&mut self, bound: u64) -> u64 {
        debug_assert!(bound > 0);
        ((self.next_u64() as u128 * bound as u128) >> 64) as u64
    }
}

/// Canonical profile name that will actually run for `profile`.
fn effective_profile(profile: &str) -> &'static str {
    match profile.trim().to_ascii_lowercase().as_str() {
        "independent" => "independent",
        "hot-account" | "hot_account" => "hot-account",
        // "mixed" and anything unrecognized: mixed is the documented
        // fallback, and the result reports "mixed" so it is never mislabelled.
        _ => "mixed",
    }
}

fn effective_accounts(cfg: &BenchConfig) -> usize {
    cfg.accounts.max(2)
}

fn effective_workers(cfg: &BenchConfig) -> usize {
    cfg.workers.max(1)
}

/// Balance funded to each generated account.
///
/// Generous by construction: even if one account were the fee payer/sender
/// for every transaction, its total fees plus amounts are bounded by
/// `txs * (FEE_LAMPORTS + MAX_AMOUNT_LAMPORTS)`, and the top-up below covers
/// that bound with headroom on top of the base balance. A bench failure
/// therefore signals an engine or generation bug, not an underfunded account.
fn funding_per_account(txs: usize) -> u64 {
    let worst_case_spend = (txs as u64).saturating_mul(FEE_LAMPORTS + MAX_AMOUNT_LAMPORTS);
    BASE_FUNDING_LAMPORTS.saturating_add(worst_case_spend.saturating_mul(2))
}

/// Generate a deterministic synthetic workload: funded genesis state plus
/// transactions in canonical sequence order (`seq` = position, starting at 0).
///
/// Same config (including seed) always produces the same state and the same
/// transactions. Properties of every generated transaction:
/// - fee payer is the transfer sender;
/// - nonces are per-payer sequential: each payer's transactions carry nonce
///   0, 1, 2, ... in sequence order, matching the genesis nonce 0;
/// - ids are unique, derived as `tx_id(seed ^ seq)`;
/// - one transfer of 1..=1000 lamports, fee 5000 lamports, sender != recipient;
/// - `read_accounts`/`write_accounts` are empty: account access is derived
///   from the fee payer and the transfer itself;
/// - `recent_blockhash` is all zero; the local engine semantics do not
///   validate it, and no real blockhash is being claimed.
///
/// Profiles:
/// - `"independent"`: disjoint sender/recipient pairs cycle round-robin
///   (pair `i % (accounts/2)`), so with at least `2 * txs` accounts no two
///   transactions touch a common account. With fewer accounts, pairs repeat
///   and those transactions correctly serialize through the scheduler.
/// - `"hot-account"`: every transaction transfers into account 0, the hot
///   account. Senders cycle through the remaining accounts. The shared
///   writable hot account makes every transaction conflict with every other,
///   so the scheduler places each in its own wave.
/// - `"mixed"`: per transaction, a PRNG draw sends roughly one in four
///   transactions into the hot account 0; the rest pick sender and recipient
///   pseudo-randomly (distinct). This mixes parallel and contended work.
pub fn generate_workload(cfg: &BenchConfig) -> (State, Vec<Transaction>) {
    let profile = effective_profile(&cfg.profile);
    let accounts = effective_accounts(cfg);
    let mut rng = XorShift64Star::new(cfg.seed);

    let account_ids: Vec<AccountId> = (0..accounts)
        .map(|i| account_id(cfg.seed.wrapping_add(i as u64)))
        .collect();

    let mut state = State::new();
    let funding = funding_per_account(cfg.txs);
    for id in &account_ids {
        state.insert(
            *id,
            AccountState {
                lamports: funding,
                // System owner (all-zero id), matching account creation in
                // the engine semantics; genesis accounts start at nonce 0,
                // version 0.
                owner: [0u8; 32],
                data: Vec::new(),
                nonce: 0,
                version: 0,
            },
        );
    }

    // Next nonce per account index; only senders consume nonces.
    let mut next_nonce = vec![0u64; accounts];
    let mut txs = Vec::with_capacity(cfg.txs);

    for seq in 0..cfg.txs {
        let (from_idx, to_idx) = match profile {
            "independent" => {
                let pairs = accounts / 2;
                let pair = seq % pairs;
                (pair * 2, pair * 2 + 1)
            }
            "hot-account" => {
                // Senders cycle through accounts 1..accounts; recipient is
                // always the hot account 0.
                (1 + seq % (accounts - 1), 0)
            }
            _ => {
                // mixed: ~1 in 4 into the hot account, rest pseudo-random.
                if rng.next_below(4) == 0 {
                    let from = 1 + rng.next_below((accounts - 1) as u64) as usize;
                    (from, 0)
                } else {
                    let from = rng.next_below(accounts as u64) as usize;
                    // Offset in 1..accounts guarantees recipient != sender.
                    let offset = 1 + rng.next_below((accounts - 1) as u64) as usize;
                    (from, (from + offset) % accounts)
                }
            }
        };

        let amount = 1 + rng.next_below(MAX_AMOUNT_LAMPORTS);
        let nonce = next_nonce[from_idx];
        next_nonce[from_idx] += 1;

        let from = account_ids[from_idx];
        let to = account_ids[to_idx];
        txs.push(Transaction {
            id: tx_id(cfg.seed ^ seq as u64),
            seq: seq as u64,
            fee_payer: from,
            fee: FEE_LAMPORTS,
            nonce,
            recent_blockhash: [0u8; 32],
            transfers: vec![Transfer {
                from,
                to,
                lamports: amount,
            }],
            read_accounts: Vec::new(),
            write_accounts: Vec::new(),
            compute_units: COMPUTE_UNITS_PER_TX,
        });
    }

    (state, txs)
}

/// Nearest-rank percentile of `samples` (assumed finite). Empty input is 0.0.
/// `p` is in `0.0..=100.0`; the rank is `ceil(p/100 * n)`, clamped to the
/// sample range, so p50 of an even-sized set is the lower-middle value's
/// next rank rather than an interpolated midpoint. No interpolation is done:
/// every reported percentile is an actually recorded estimate.
fn percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let rank = (p / 100.0 * sorted.len() as f64).ceil() as usize;
    let idx = rank.clamp(1, sorted.len()) - 1;
    sorted[idx]
}

/// Run the benchmark: generate the workload, schedule it into waves, and
/// execute wave by wave through [`Engine::execute_parallel`] with the
/// configured worker count.
///
/// Executing per wave (rather than one call for the whole batch) is what
/// makes the wave-amortized latency estimates possible; waves are
/// conflict-free groups in canonical order, so the outcomes and final state
/// root are the same as a single batch execution. The timer covers
/// scheduling plus execution and excludes workload generation; see
/// [`BenchResult`] for the accounting definitions and the module docs for
/// the latency method.
pub fn run_bench(cfg: &BenchConfig) -> BenchResult {
    let profile = effective_profile(&cfg.profile).to_string();
    let accounts = effective_accounts(cfg);
    let workers = effective_workers(cfg);

    let (state, txs) = generate_workload(cfg);
    let offered = txs.len();

    // Accepted = admitted after duplicate-id rejection, computed from the
    // generated ids rather than assumed equal to offered.
    let accepted = {
        let mut ids: Vec<_> = txs.iter().map(|tx| tx.id).collect();
        ids.sort();
        ids.dedup();
        ids.len()
    };

    let started = Instant::now();
    let metadata = derive_metadata(&txs);
    let plan = plan_implicit(&metadata);

    let mut engine = Engine::new(state);
    let mut executed = 0usize;
    let mut committed = 0usize;
    let mut failed = 0usize;
    // One wave-amortized estimate per executed transaction.
    let mut latency_estimates_us: Vec<f64> = Vec::with_capacity(offered);

    for wave in &plan.waves {
        if wave.is_empty() {
            continue;
        }
        let wave_txs: Vec<Transaction> = wave.iter().map(|&i| txs[i].clone()).collect();
        let wave_started = Instant::now();
        let outcomes = engine.execute_parallel(&wave_txs, workers);
        let wave_elapsed_us = wave_started.elapsed().as_secs_f64() * 1_000_000.0;

        executed += outcomes.len();
        for outcome in &outcomes {
            if outcome.success {
                committed += 1;
            } else {
                failed += 1;
            }
        }
        if !outcomes.is_empty() {
            let per_tx_us = wave_elapsed_us / outcomes.len() as f64;
            latency_estimates_us.extend(std::iter::repeat_n(per_tx_us, outcomes.len()));
        }
    }
    let elapsed_secs = started.elapsed().as_secs_f64();

    let committed_tps = if elapsed_secs > 0.0 {
        committed as f64 / elapsed_secs
    } else {
        0.0
    };

    BenchResult {
        profile,
        offered,
        accepted,
        executed,
        committed,
        // Local engine: commit is final. There is no separate finality
        // stage being measured; the human/JSON output labels this.
        finalized: committed,
        failed,
        elapsed_secs,
        committed_tps,
        p50_us: percentile(&latency_estimates_us, 50.0),
        p95_us: percentile(&latency_estimates_us, 95.0),
        p99_us: percentile(&latency_estimates_us, 99.0),
        state_root_hex: to_hex(&engine.state.state_root()),
        workers,
        accounts,
        seed: cfg.seed,
    }
}

/// JSON string escaping: quotes, backslash, the short control escapes, and
/// `\u00XX` for other control characters. Non-ASCII text passes through as
/// UTF-8, which is valid JSON.
fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Format an f64 as a JSON number. Non-finite values (which would be invalid
/// JSON) are reported as 0.0; measured values here are always finite.
fn json_f64(v: f64) -> String {
    if v.is_finite() {
        format!("{v}")
    } else {
        "0.0".to_string()
    }
}

/// Serialize a result as one JSON object (hand-written; no external crate).
/// Includes the method labels so the numbers cannot be lifted out of context:
/// synthetic workload, wave-amortized latency, local-commit finality.
pub fn result_json(r: &BenchResult) -> String {
    format!(
        concat!(
            "{{\"profile\":\"{profile}\",\"synthetic\":true,",
            "\"offered\":{offered},\"accepted\":{accepted},\"executed\":{executed},",
            "\"committed\":{committed},\"finalized\":{finalized},\"failed\":{failed},",
            "\"finality\":\"local engine: commit is final\",",
            "\"elapsed_secs\":{elapsed_secs},\"committed_tps\":{committed_tps},",
            "\"latency_method\":\"wave-amortized per-transaction estimate ",
            "(wave wall time / wave size), not isolated per-transaction latency\",",
            "\"p50_us\":{p50_us},\"p95_us\":{p95_us},\"p99_us\":{p99_us},",
            "\"state_root_hex\":\"{state_root_hex}\",",
            "\"workers\":{workers},\"accounts\":{accounts},\"seed\":{seed}}}"
        ),
        profile = escape_json_string(&r.profile),
        offered = r.offered,
        accepted = r.accepted,
        executed = r.executed,
        committed = r.committed,
        finalized = r.finalized,
        failed = r.failed,
        elapsed_secs = json_f64(r.elapsed_secs),
        committed_tps = json_f64(r.committed_tps),
        p50_us = json_f64(r.p50_us),
        p95_us = json_f64(r.p95_us),
        p99_us = json_f64(r.p99_us),
        state_root_hex = escape_json_string(&r.state_root_hex),
        workers = r.workers,
        accounts = r.accounts,
        seed = r.seed,
    )
}

/// Human-readable result with the accounting definitions and method labels
/// inline, so the printed numbers carry their own caveats.
pub fn result_human(r: &BenchResult) -> String {
    format!(
        "Solana Hypercore local synthetic benchmark\n\
         profile: {profile} (synthetic workload, local engine only)\n\
         workers: {workers}  accounts: {accounts}  seed: {seed}\n\
         offered:   {offered} (transactions generated)\n\
         accepted:  {accepted} (admitted after duplicate-id rejection)\n\
         executed:  {executed} (outcomes produced)\n\
         committed: {committed} (successful outcomes)\n\
         finalized: {finalized} (local engine: commit is final; no separate finality stage)\n\
         failed:    {failed}\n\
         elapsed:   {elapsed_secs:.6} s measured (scheduling + execution; excludes workload generation)\n\
         committed TPS: {committed_tps:.2} (committed / measured elapsed, this run only)\n\
         latency p50/p95/p99: {p50_us:.2} / {p95_us:.2} / {p99_us:.2} us \
         (wave-amortized per-transaction estimates: wave wall time / wave size; \
         not isolated per-transaction latency)\n\
         state root: {state_root_hex}",
        profile = r.profile,
        workers = r.workers,
        accounts = r.accounts,
        seed = r.seed,
        offered = r.offered,
        accepted = r.accepted,
        executed = r.executed,
        committed = r.committed,
        finalized = r.finalized,
        failed = r.failed,
        elapsed_secs = r.elapsed_secs,
        committed_tps = r.committed_tps,
        p50_us = r.p50_us,
        p95_us = r.p95_us,
        p99_us = r.p99_us,
        state_root_hex = r.state_root_hex,
    )
}

// Signed end-to-end benchmark

/// Lamports moved by each signed-bench transfer. One lamport keeps the
/// workload about admission/execution mechanics, not balance size; the
/// fee (5000 lamports, [`BASE_FEE_PER_SIGNATURE`] for the single
/// signature) dominates the per-transaction spend.
const SIGNED_TRANSFER_LAMPORTS: u64 = 1;

/// Signed benchmark configuration.
///
/// `accounts` caps the number of distinct sender keypairs:
/// `senders = min(max(accounts, 1), txs)` distinct senders are
/// generated, and transaction `seq` is sent by sender `seq % senders`.
/// When `txs > senders` senders are therefore reused round-robin; the
/// reused sender (and its destination) is a write conflict, so those
/// transactions serialize through the scheduler instead of running in
/// parallel waves. That is the intended contention knob, not a failure
/// mode: each sender is funded for every reuse, and each transaction
/// carries a distinct synthetic recent blockhash (see
/// [`run_signed_bench`]) so reused-sender transactions are distinct
/// wire transactions, not duplicates. `workers` below 1 is raised to 1.
/// The result reports the effective sender count in `accounts` and the
/// effective worker count in `workers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedBenchConfig {
    pub txs: usize,
    pub accounts: usize,
    pub workers: usize,
    pub seed: u64,
}

/// Signed benchmark outcome.
///
/// The five-number accounting comes from the end-to-end pipeline run:
/// `offered` wire transactions handed in, `accepted` passed sanitize +
/// authorize + resolve/convert, `executed` handed to the engine,
/// `committed` executed successfully, and `finalized == committed`
/// (local engine: commit is final; there is no separate finality
/// stage). `failed == offered - committed`, so it counts admission
/// rejections and execution failures together.
///
/// Phase rates, each measured on this run only:
/// - `sanitize_tps`: successfully sanitized transactions /
///   `sanitize_secs` (structural wire parsing only, single-threaded).
/// - `authorize_tps`: successfully authorized transactions /
///   `authorize_secs` (strict Ed25519 verification of the sanitized
///   batch via `authorize_batch` with `workers` threads).
/// - `end_to_end_committed_tps`: `committed` / `end_to_end_secs`,
///   where the end-to-end phase is a fresh pipeline processing every
///   wire transaction: sanitize + authorize + resolve/convert +
///   schedule + execute + commit.
///
/// Workload generation (key derivation, signing, wire encoding,
/// genesis funding) is excluded from every phase timer. `state_root`
/// is the hex state root after the end-to-end run. `machine` is
/// `os/arch parallelism=N` for the machine that ran the benchmark
/// (`parallelism=unknown` if the OS does not report it). `accounts` is
/// the effective distinct sender count actually used (each sender also
/// has one distinct destination account, not counted here).
#[derive(Debug, Clone, PartialEq)]
pub struct SignedBenchResult {
    pub offered: usize,
    pub accepted: usize,
    pub executed: usize,
    pub committed: usize,
    pub finalized: usize,
    pub failed: usize,
    pub sanitize_tps: f64,
    pub authorize_tps: f64,
    pub end_to_end_committed_tps: f64,
    pub sanitize_secs: f64,
    pub authorize_secs: f64,
    pub end_to_end_secs: f64,
    pub workers: usize,
    pub accounts: usize,
    pub seed: u64,
    pub state_root: String,
    pub machine: String,
}

/// One splitmix64 step (Steele/Lea/Flood): advance `state` by the
/// golden-gamma increment and return the Stafford mix of the new state.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Expand a 64-bit base into a 32-byte Ed25519 seed: four splitmix64
/// outputs starting from `base`, each written little-endian.
///
/// This is deterministic synthetic key material for a local benchmark,
/// reproducible from the config seed alone. It is predictable by
/// design, is not secret, and must never hold real funds or be used
/// outside this generated workload.
fn signed_seed_bytes(base: u64) -> [u8; 32] {
    let mut state = base;
    let mut seed = [0u8; 32];
    for chunk in seed.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&splitmix64(&mut state).to_le_bytes());
    }
    seed
}

/// `count / secs`, or 0.0 when there is nothing to rate or no measured
/// time. Never NaN or infinite, so JSON output stays valid.
fn rate(count: usize, secs: f64) -> f64 {
    if count == 0 || secs <= 0.0 {
        0.0
    } else {
        count as f64 / secs
    }
}

/// `os/arch parallelism=N` label for the machine running the bench.
fn machine_label() -> String {
    let parallelism = match std::thread::available_parallelism() {
        Ok(cores) => cores.to_string(),
        Err(_) => "unknown".to_string(),
    };
    format!(
        "{}/{} parallelism={parallelism}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

/// Generate the signed workload shared by [`run_signed_bench`] and
/// [`run_signed_cluster_smoke`]: funded genesis state, the signed wire
/// transactions, and the effective distinct sender count
/// (`min(max(accounts, 1), txs)`; 0 when `txs == 0`).
///
/// Deterministic in `(txs, accounts, seed)` and **not timed** by any
/// caller: key derivation, signing, and wire encoding are generation.
/// Every cluster node must receive a clone of this exact genesis and
/// these exact wire bytes, or identical-root comparison is meaningless.
fn generate_signed_workload(
    txs: usize,
    accounts: usize,
    seed: u64,
) -> (State, Vec<Vec<u8>>, usize) {
    let senders = accounts.max(1).min(txs);
    // Generation (excluded from every timer)
    let mut genesis = State::new();
    let funding = funding_per_account(txs);
    // (seed bytes, sender public key, destination) per sender.
    let mut sender_keys: Vec<([u8; 32], AccountId, AccountId)> = Vec::with_capacity(senders);
    for i in 0..senders {
        let seed_bytes = signed_seed_bytes(seed.wrapping_add(i as u64));
        // Public key via sign_message (signing an empty message).
        let (_, sender) = sign_message(&seed_bytes, b"");
        let destination = hash_domain(
            b"shc/signed-bench/destination/v1",
            &[&seed.to_be_bytes(), &(i as u64).to_be_bytes()],
        );
        genesis.insert(
            sender,
            AccountState {
                lamports: funding,
                owner: SYSTEM_PROGRAM_ID,
                data: Vec::new(),
                nonce: 0,
                version: 0,
            },
        );
        genesis.insert(
            destination,
            AccountState {
                lamports: 0,
                owner: SYSTEM_PROGRAM_ID,
                data: Vec::new(),
                nonce: 0,
                version: 0,
            },
        );
        sender_keys.push((seed_bytes, sender, destination));
    }

    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let mut wire_txs: Vec<Vec<u8>> = Vec::with_capacity(txs);
    for seq in 0..txs {
        let (seed_bytes, sender, destination) = sender_keys[seq % senders];
        let recent_blockhash = hash_domain(
            b"shc/signed-bench/blockhash/v1",
            &[&seed.to_be_bytes(), &(seq as u64).to_be_bytes()],
        );
        let message = encode_legacy_message(
            &header,
            &[sender, destination, SYSTEM_PROGRAM_ID],
            &recent_blockhash,
            &[CompiledInstruction {
                program_id_index: 2,
                account_indices: vec![0, 1],
                data: system_transfer_data(SIGNED_TRANSFER_LAMPORTS),
            }],
        );
        let (signature, signer) = sign_message(&seed_bytes, &message);
        debug_assert_eq!(signer, sender);
        wire_txs.push(encode_transaction(&[signature], &message));
    }
    // Funding sanity, by construction: funding_per_account covers
    // txs * (fee + max amount) with headroom, and each signed transfer
    // spends BASE_FEE_PER_SIGNATURE (== FEE_LAMPORTS) + 1 lamport.
    debug_assert_eq!(BASE_FEE_PER_SIGNATURE, FEE_LAMPORTS);

    (genesis, wire_txs, senders)
}

/// Run the signed end-to-end benchmark.
///
/// Generation (not timed): `senders = min(max(accounts, 1), txs)`
/// distinct Ed25519 sender keypairs are derived deterministically —
/// sender `i` uses seed bytes from [`signed_seed_bytes`] over base
/// `cfg.seed + i` (wrapping), and its public key is obtained from
/// [`sign_message`] (signing an empty message once per sender, then
/// signing each transaction message). Each sender is funded in the
/// genesis state with [`funding_per_account`], which covers the fee
/// plus amount for every transaction even under full sender reuse.
/// Each sender has one distinct destination account,
/// `hash_domain(b"shc/signed-bench/destination/v1", seed, i)`,
/// inserted empty. Transaction `seq` is a legacy System Program
/// transfer of 1 lamport from sender `seq % senders` to that sender's
/// destination (account keys `[sender, destination, system program]`,
/// header `(1, 0, 1)`, fee 5000 lamports charged by the pipeline as
/// the per-signature base fee), with a synthetic recent blockhash
/// `hash_domain(b"shc/signed-bench/blockhash/v1", seed, seq)`. The
/// per-transaction blockhash makes reused-sender transactions distinct
/// wire bytes (not duplicate ids); it is not a real blockhash and no
/// recency is claimed or checked. Signing every transaction during
/// generation can be slow; that cost is generation and is excluded
/// from all timers. Signature *verification* is inside the authorize
/// and end-to-end timers.
///
/// Timed phases, in order, over the same generated wire transactions:
/// sanitize all (single-threaded), `authorize_batch` all with
/// `workers`, then a fresh [`Pipeline`] over the genesis state
/// processing all wire transactions end to end (sanitize +
/// authorize + resolve/convert + schedule + execute + commit).
///
/// Synthetic local signed transfers only: no networking, no
/// consensus, and no programs beyond the System Program transfer
/// conversion. Numbers describe this workload on this machine only.
pub fn run_signed_bench(cfg: &SignedBenchConfig) -> SignedBenchResult {
    let workers = cfg.workers.max(1);

    // Generation (excluded from every timer)
    let (genesis, wire_txs, senders) = generate_signed_workload(cfg.txs, cfg.accounts, cfg.seed);

    // Phase 1: sanitize all wire transactions
    let sanitize_started = Instant::now();
    let mut sanitized = Vec::with_capacity(wire_txs.len());
    for wire_tx in &wire_txs {
        if let Ok(tx) = sanitize_transaction(wire_tx) {
            sanitized.push(tx);
        }
    }
    let sanitize_secs = sanitize_started.elapsed().as_secs_f64();
    let sanitized_count = sanitized.len();

    // Phase 2: authorize the sanitized batch (verification)
    let authorize_started = Instant::now();
    let authorized = authorize_batch(sanitized, workers);
    let authorize_secs = authorize_started.elapsed().as_secs_f64();
    let authorized_count = authorized.iter().filter(|result| result.is_ok()).count();
    // Authorized transactions are not reused: the end-to-end phase
    // starts again from wire bytes in a fresh pipeline.
    drop(authorized);

    // Phase 3: end to end through a fresh pipeline
    let mut pipeline = Pipeline::new(genesis);
    // The bench workload is a recorded batch larger than the
    // default ingress bound; raise it explicitly for exactly
    // this workload (the bound itself stays for live ingress).
    pipeline.set_ingress_limits(
        wire_txs.len(),
        wire_txs.iter().map(|tx| tx.len() as u64).sum(),
    );
    pipeline.set_batch_compute_budget(None);
    let end_to_end_started = Instant::now();
    let report = pipeline.process_batch(&wire_txs, workers);
    let end_to_end_secs = end_to_end_started.elapsed().as_secs_f64();

    let metrics = report.metrics;
    SignedBenchResult {
        offered: metrics.offered,
        accepted: metrics.accepted,
        executed: metrics.executed,
        committed: metrics.committed,
        finalized: metrics.finalized,
        // Every offered transaction that did not commit: admission
        // rejections plus execution failures.
        failed: metrics.offered.saturating_sub(metrics.committed),
        sanitize_tps: rate(sanitized_count, sanitize_secs),
        authorize_tps: rate(authorized_count, authorize_secs),
        end_to_end_committed_tps: rate(metrics.committed, end_to_end_secs),
        sanitize_secs,
        authorize_secs,
        end_to_end_secs,
        workers,
        accounts: senders,
        seed: cfg.seed,
        state_root: to_hex(&report.state_root),
        machine: machine_label(),
    }
}

/// Serialize a signed result as one JSON object (hand-written; no
/// external crate), with the honesty labels inline: synthetic local
/// signed transfers, generation excluded, no networking/consensus/
/// programs beyond system-transfer conversion, local finality.
pub fn signed_result_json(r: &SignedBenchResult) -> String {
    format!(
        concat!(
            "{{\"synthetic\":true,",
            "\"workload\":\"synthetic local signed legacy system transfers ",
            "(1 lamport, fee 5000 lamports per signature)\",",
            "\"generation_excluded\":true,",
            "\"generation_note\":\"key derivation, signing, and wire encoding are not timed; ",
            "signature verification is timed in authorize and end-to-end\",",
            "\"scope\":\"no networking, no consensus, no programs beyond system transfer conversion\",",
            "\"offered\":{offered},\"accepted\":{accepted},\"executed\":{executed},",
            "\"committed\":{committed},\"finalized\":{finalized},\"failed\":{failed},",
            "\"finality\":\"local engine: commit is final\",",
            "\"sanitize_tps\":{sanitize_tps},\"authorize_tps\":{authorize_tps},",
            "\"end_to_end_committed_tps\":{end_to_end_committed_tps},",
            "\"sanitize_secs\":{sanitize_secs},\"authorize_secs\":{authorize_secs},",
            "\"end_to_end_secs\":{end_to_end_secs},",
            "\"workers\":{workers},\"accounts\":{accounts},\"seed\":{seed},",
            "\"state_root\":\"{state_root}\",\"machine\":\"{machine}\"}}"
        ),
        offered = r.offered,
        accepted = r.accepted,
        executed = r.executed,
        committed = r.committed,
        finalized = r.finalized,
        failed = r.failed,
        sanitize_tps = json_f64(r.sanitize_tps),
        authorize_tps = json_f64(r.authorize_tps),
        end_to_end_committed_tps = json_f64(r.end_to_end_committed_tps),
        sanitize_secs = json_f64(r.sanitize_secs),
        authorize_secs = json_f64(r.authorize_secs),
        end_to_end_secs = json_f64(r.end_to_end_secs),
        workers = r.workers,
        accounts = r.accounts,
        seed = r.seed,
        state_root = escape_json_string(&r.state_root),
        machine = escape_json_string(&r.machine),
    )
}

/// Human-readable signed result with the method labels inline, so the
/// printed numbers carry their own caveats.
pub fn signed_result_human(r: &SignedBenchResult) -> String {
    let reuse_note = if r.offered > r.accounts && r.accounts > 0 {
        format!(
            "\nsender reuse: {} transactions over {} senders (round-robin; \
             reused senders conflict and serialize)",
            r.offered, r.accounts
        )
    } else {
        String::new()
    };
    format!(
        "Solana Hypercore local synthetic signed benchmark\n\
         workload: synthetic local signed legacy system transfers \
         (1 lamport each, fee 5000 lamports per signature)\n\
         scope: no networking, no consensus, no programs beyond system transfer conversion\n\
         generation excluded: key derivation, signing, and wire encoding are not timed; \
         signature verification is timed in authorize and end-to-end\n\
         machine: {machine}\n\
         workers: {workers}  sender accounts: {accounts} \
         (plus one distinct destination per sender)  seed: {seed}{reuse_note}\n\
         offered:   {offered} (wire transactions handed to the pipeline)\n\
         accepted:  {accepted} (passed sanitize + authorize + resolve/convert)\n\
         executed:  {executed} (handed to the engine)\n\
         committed: {committed} (executed successfully)\n\
         finalized: {finalized} (local engine: commit is final; no separate finality stage)\n\
         failed:    {failed} (offered - committed: rejections + execution failures)\n\
         sanitize:  {sanitize_tps:.2} tx/s in {sanitize_secs:.6} s \
         (structural wire parsing only, single-threaded)\n\
         authorize: {authorize_tps:.2} tx/s in {authorize_secs:.6} s \
         (strict Ed25519 verification, {workers} workers)\n\
         end-to-end committed: {end_to_end_committed_tps:.2} tx/s in {end_to_end_secs:.6} s \
         (fresh pipeline: sanitize + authorize + schedule + execute + commit; this run only)\n\
         state root: {state_root}",
        machine = r.machine,
        workers = r.workers,
        accounts = r.accounts,
        seed = r.seed,
        reuse_note = reuse_note,
        offered = r.offered,
        accepted = r.accepted,
        executed = r.executed,
        committed = r.committed,
        finalized = r.finalized,
        failed = r.failed,
        sanitize_tps = r.sanitize_tps,
        sanitize_secs = r.sanitize_secs,
        authorize_tps = r.authorize_tps,
        authorize_secs = r.authorize_secs,
        end_to_end_committed_tps = r.end_to_end_committed_tps,
        end_to_end_secs = r.end_to_end_secs,
        state_root = r.state_root,
    )
}

// Signed cluster smoke accounting
//
// Replicated signed execution, accounted honestly. One generated signed
// workload (identical genesis, identical wire bytes) is replayed through
// N independent local pipelines; every node re-verifies every signature
// itself. This section is the accounting + runner for that proof path.
// It does not use `shc_core::cluster` (unsigned `SimTx` simulation, no
// signed-wire entry point) and it is not networking or consensus: nodes
// run sequentially in this process so they do not contend for CPU, which
// means wall time is roughly N x one node and must never be quoted as
// cluster elapsed time. The cluster rate is the slowest node's rate.

/// Label attached to every signed-cluster result, in every format.
pub const SIGNED_CLUSTER_LABEL: &str = "local signed cluster, smoke unless the \
    verdict field says sustained: replicated synthetic signed transfers in \
    one process, no networking, no consensus, no leader, no mainnet; \
    cluster TPS is the slowest node's rate, never summed";

/// Hard cap on replicated nodes in one smoke run (mirrors the unsigned
/// harness cap in `shc_core::cluster`). The runner clamps to `1..=64`
/// and reports the effective count.
pub const MAX_SIGNED_CLUSTER_NODES: usize = 64;

/// Default sustained thresholds, mirroring `cluster::SustainedConfig`:
/// the slowest node must run at least this long ...
pub const SIGNED_CLUSTER_SUSTAINED_MIN_ELAPSED_SECS: f64 = 60.0;
/// ... and commit at least this many transactions, before any run may
/// be labelled sustained. Lowering them does not create a sustained
/// proof of anything larger; the thresholds used are always reported.
pub const SIGNED_CLUSTER_SUSTAINED_MIN_COMMITTED: usize = 1_000_000;

/// The five accounting numbers for one node (see `docs/BENCHMARKS.md`):
/// offered signed wire transactions presented, accepted after sanitize +
/// authorize + resolve/convert, executed (presented to the engine),
/// committed (executed successfully), finalized (local engine: commit
/// is final, so `finalized == committed`; never network finality).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FiveNumbers {
    pub offered: usize,
    pub accepted: usize,
    pub executed: usize,
    pub committed: usize,
    pub finalized: usize,
}

impl FiveNumbers {
    /// Funnel shape only: each stage is a subset of the previous one
    /// and local finality holds. Full reconciliation against the
    /// rejection/failure counters is
    /// [`SignedClusterNodeResult::reconciles`].
    pub fn is_funnel(&self) -> bool {
        self.offered >= self.accepted
            && self.accepted >= self.executed
            && self.executed >= self.committed
            && self.committed == self.finalized
    }

    /// Offered transactions that did not commit (admission rejections
    /// plus execution failures). Not an execution-failure count alone.
    pub fn failed_total(&self) -> usize {
        self.offered.saturating_sub(self.committed)
    }
}

/// The five numbers as per-second rates for one node, or the
/// component-wise minimum across nodes for the cluster (see
/// [`account_signed_cluster`]).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct FiveNumberRates {
    pub offered: f64,
    pub accepted: f64,
    pub executed: f64,
    pub committed: f64,
    pub finalized: f64,
}

impl FiveNumberRates {
    fn of_node(node: &SignedClusterNodeResult) -> Self {
        let rate = |n: usize| {
            if node.elapsed_secs.is_finite() && node.elapsed_secs > 0.0 {
                n as f64 / node.elapsed_secs
            } else {
                0.0
            }
        };
        Self {
            offered: rate(node.five.offered),
            accepted: rate(node.five.accepted),
            executed: rate(node.five.executed),
            committed: rate(node.five.committed),
            finalized: rate(node.five.finalized),
        }
    }

    fn min_with(self, other: Self) -> Self {
        Self {
            offered: self.offered.min(other.offered),
            accepted: self.accepted.min(other.accepted),
            executed: self.executed.min(other.executed),
            committed: self.committed.min(other.committed),
            finalized: self.finalized.min(other.finalized),
        }
    }
}

/// Signed cluster smoke configuration. `txs` is per node (every node
/// executes every transaction: replicated execution). `accounts` caps
/// distinct senders exactly as in [`SignedBenchConfig`].
/// `workers_per_node` is the authorize/execute worker count inside each
/// node's pipeline; nodes themselves run sequentially.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SignedClusterConfig {
    pub nodes: usize,
    pub txs: usize,
    pub accounts: usize,
    pub workers_per_node: usize,
    pub seed: u64,
    pub sustained_min_elapsed_secs: f64,
    pub sustained_min_committed: usize,
}

impl Default for SignedClusterConfig {
    /// Smoke-sized: 4 nodes x 10,000 signed transfers, default
    /// sustained thresholds (which a smoke run will not meet, and will
    /// say so). Generation (signing) is excluded from every timer.
    fn default() -> Self {
        Self {
            nodes: 4,
            txs: 10_000,
            accounts: 10_000,
            workers_per_node: 4,
            seed: 1,
            sustained_min_elapsed_secs: SIGNED_CLUSTER_SUSTAINED_MIN_ELAPSED_SECS,
            sustained_min_committed: SIGNED_CLUSTER_SUSTAINED_MIN_COMMITTED,
        }
    }
}

/// One node's signed-cluster outcome: five numbers, the counters that
/// explain every gap between them, its own timed elapsed, and its final
/// state root (64 lowercase hex chars).
#[derive(Debug, Clone, PartialEq)]
pub struct SignedClusterNodeResult {
    pub node: usize,
    pub five: FiveNumbers,
    pub rejected_sanitize: usize,
    pub rejected_auth: usize,
    pub rejected_unsupported: usize,
    pub rejected_compute_budget: usize,
    pub rejected_lifetime: usize,
    /// Accepted and executed, but execution failed
    /// (`executed - committed` in a reconciling report).
    pub failed_execution: usize,
    /// Timed `Pipeline::process_batch` wall time for this node only.
    /// Generation, genesis cloning, and pipeline construction excluded.
    pub elapsed_secs: f64,
    pub state_root: String,
}

impl SignedClusterNodeResult {
    /// Admission rejections: `offered - accepted` in a reconciling
    /// report. Rejected transactions charge no fee and change no state.
    pub fn rejected_total(&self) -> usize {
        self.rejected_sanitize
            .saturating_add(self.rejected_auth)
            .saturating_add(self.rejected_unsupported)
            .saturating_add(self.rejected_compute_budget)
            .saturating_add(self.rejected_lifetime)
    }

    /// Exact reconciliation: funnel shape, every offered-but-not-
    /// accepted transaction explained by a rejection counter, and
    /// every executed-but-not-committed transaction counted as an
    /// execution failure. A non-reconciling node invalidates the run;
    /// its numbers must not be quoted.
    pub fn reconciles(&self) -> bool {
        self.five.is_funnel()
            && self.five.offered - self.five.accepted == self.rejected_total()
            && self.five.executed - self.five.committed == self.failed_execution
    }

    /// This node's committed rate. 0.0 for non-positive/non-finite
    /// elapsed (which accounting treats as an invalid report).
    pub fn committed_tps(&self) -> f64 {
        FiveNumberRates::of_node(self).committed
    }

    fn root_is_well_formed(&self) -> bool {
        self.state_root.len() == 64
            && self
                .state_root
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

/// Run verdict. `Invalid` is a failed proof (divergent/missing/
/// non-reconciling nodes), not a slow success: it must never be
/// reported as smoke or sustained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedClusterVerdict {
    /// Correct replicated run that does not meet sustained thresholds.
    Smoke,
    /// Correct run meeting every sustained rule in
    /// [`account_signed_cluster`]. Still local replicated execution,
    /// not a network/mainnet throughput proof.
    Sustained,
    /// Proof failed: see `invalid_reasons`.
    Invalid,
}

impl SignedClusterVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            SignedClusterVerdict::Smoke => "smoke",
            SignedClusterVerdict::Sustained => "sustained",
            SignedClusterVerdict::Invalid => "invalid",
        }
    }
}

/// Cluster-level accounting derived from per-node reports by
/// [`account_signed_cluster`]. Pure: no I/O, no timing, fully testable
/// with fabricated node reports.
#[derive(Debug, Clone, PartialEq)]
pub struct SignedClusterAccounting {
    pub nodes_configured: usize,
    pub nodes_reported: usize,
    /// Configured node ids with no report.
    pub missing_nodes: Vec<usize>,
    /// Node ids reported more than once, or outside the configured set.
    pub duplicate_nodes: Vec<usize>,
    /// Nodes whose root differs from the plurality root (bookkeeping
    /// only, not consensus). Empty iff all reported roots agree.
    pub divergent_nodes: Vec<usize>,
    /// True iff at least one node reported and every reported root is
    /// byte-identical. Missing nodes are reported separately and still
    /// invalidate the run.
    pub all_roots_identical: bool,
    /// The common root, present only when every configured node
    /// reported and all roots are identical.
    pub common_root: Option<String>,
    /// Slowest node: lowest committed TPS; ties broken by larger
    /// elapsed, then smaller node id. `None` iff no node reported.
    pub slowest_node: Option<usize>,
    pub slowest_elapsed_secs: f64,
    pub slowest_committed: usize,
    /// Component-wise minimum of per-node five-number rates. In a
    /// correct run every node has identical counts, so each component
    /// is the slowest node's rate; if counts ever differ, the minimum
    /// is the conservative figure. Never a sum across nodes: summing
    /// would multiply-count the same replicated work.
    pub cluster_tps: FiveNumberRates,
    pub reconciles_all: bool,
    pub verdict: SignedClusterVerdict,
    /// Why the proof failed; empty unless `verdict == Invalid`.
    pub invalid_reasons: Vec<String>,
    /// Why the run is not sustained; empty iff `verdict == Sustained`.
    pub sustained_unmet: Vec<String>,
    pub sustained_min_elapsed_secs: f64,
    pub sustained_min_committed: usize,
}

/// Account a signed cluster run from its per-node reports.
///
/// `expected_offered` is the per-node offered count every node must
/// report (the same signed workload on every node).
///
/// **Invalid** (proof failed) if any of: no nodes configured; a
/// configured node missing, duplicated, or an unconfigured node
/// reported; roots not identical or malformed; any node not
/// reconciling; any node reporting `offered != expected_offered`;
/// any non-positive/non-finite node elapsed.
///
/// **Sustained** only if not invalid *and* all of: at least 2 nodes;
/// positive sustained thresholds; slowest-node elapsed >=
/// `sustained_min_elapsed_secs` (per-node elapsed, never the
/// sequential wall time); slowest-node committed >=
/// `sustained_min_committed`; every node committed everything offered
/// (`failed_total == 0`, which also excludes an empty workload).
/// Otherwise a correct run is **smoke**, with each unmet rule named.
pub fn account_signed_cluster(
    nodes_configured: usize,
    expected_offered: usize,
    sustained_min_elapsed_secs: f64,
    sustained_min_committed: usize,
    per_node: &[SignedClusterNodeResult],
) -> SignedClusterAccounting {
    let mut invalid: Vec<String> = Vec::new();
    if nodes_configured == 0 {
        invalid.push("no nodes configured".to_string());
    }

    // Node-id coverage: exactly 0..nodes_configured, once each.
    let mut seen: Vec<usize> = per_node.iter().map(|n| n.node).collect();
    seen.sort_unstable();
    let missing_nodes: Vec<usize> = (0..nodes_configured)
        .filter(|id| !seen.contains(id))
        .collect();
    let mut duplicate_nodes: Vec<usize> = Vec::new();
    for (i, id) in seen.iter().enumerate() {
        let repeated = i > 0 && seen[i - 1] == *id;
        if (repeated || *id >= nodes_configured) && !duplicate_nodes.contains(id) {
            duplicate_nodes.push(*id);
        }
    }
    if !missing_nodes.is_empty() {
        invalid.push(format!("missing node reports: {missing_nodes:?}"));
    }
    if !duplicate_nodes.is_empty() {
        invalid.push(format!(
            "duplicate or unconfigured node reports: {duplicate_nodes:?}"
        ));
    }

    // Roots: plurality root is bookkeeping for naming divergent nodes,
    // never a consensus claim. Ties break to the lexicographically
    // smallest root so the choice is deterministic.
    let mut root_counts: Vec<(&str, usize)> = Vec::new();
    for node in per_node {
        match root_counts.iter_mut().find(|(r, _)| *r == node.state_root) {
            Some((_, count)) => *count += 1,
            None => root_counts.push((node.state_root.as_str(), 1)),
        }
    }
    root_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let plurality_root: Option<&str> = root_counts.first().map(|(r, _)| *r);
    let divergent_nodes: Vec<usize> = match plurality_root {
        Some(root) => per_node
            .iter()
            .filter(|n| n.state_root != root)
            .map(|n| n.node)
            .collect(),
        None => Vec::new(),
    };
    let all_roots_identical = !per_node.is_empty() && divergent_nodes.is_empty();
    if per_node.is_empty() {
        invalid.push("no node reports".to_string());
    } else if !all_roots_identical {
        invalid.push(format!(
            "roots are not identical across nodes; divergent nodes: {divergent_nodes:?}"
        ));
    }
    for node in per_node {
        if !node.root_is_well_formed() {
            invalid.push(format!(
                "node {} state root is not 64 lowercase hex chars",
                node.node
            ));
        }
        if !node.reconciles() {
            invalid.push(format!(
                "node {} five numbers do not reconcile (offered={} accepted={} \
                 executed={} committed={} finalized={} rejected={} failed_execution={})",
                node.node,
                node.five.offered,
                node.five.accepted,
                node.five.executed,
                node.five.committed,
                node.five.finalized,
                node.rejected_total(),
                node.failed_execution,
            ));
        }
        if node.five.offered != expected_offered {
            invalid.push(format!(
                "node {} offered {} != expected per-node offered {expected_offered} \
                 (nodes did not run the same workload)",
                node.node, node.five.offered
            ));
        }
        if !node.elapsed_secs.is_finite() || node.elapsed_secs <= 0.0 {
            invalid.push(format!(
                "node {} elapsed {}s is not positive and finite",
                node.node, node.elapsed_secs
            ));
        }
    }
    let reconciles_all = !per_node.is_empty() && per_node.iter().all(|n| n.reconciles());
    let common_root =
        if all_roots_identical && missing_nodes.is_empty() && duplicate_nodes.is_empty() {
            plurality_root.map(str::to_string)
        } else {
            None
        };

    // Slowest node + component-wise-minimum cluster rates.
    let slowest = per_node.iter().min_by(|a, b| {
        a.committed_tps()
            .partial_cmp(&b.committed_tps())
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.elapsed_secs
                    .partial_cmp(&a.elapsed_secs)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.node.cmp(&b.node))
    });
    let cluster_tps = per_node
        .iter()
        .map(FiveNumberRates::of_node)
        .reduce(FiveNumberRates::min_with)
        .unwrap_or_default();
    let slowest_elapsed_secs = slowest.map(|n| n.elapsed_secs).unwrap_or(0.0);
    let slowest_committed = slowest.map(|n| n.five.committed).unwrap_or(0);

    // Sustained rules (evaluated even when invalid, so the report
    // names every gap; the verdict still puts Invalid first).
    let mut unmet: Vec<String> = Vec::new();
    if nodes_configured < 2 {
        unmet.push(format!(
            "nodes {nodes_configured} < 2 (one node is a signed bench, not a cluster)"
        ));
    }
    if !sustained_min_elapsed_secs.is_finite()
        || sustained_min_elapsed_secs <= 0.0
        || sustained_min_committed == 0
    {
        unmet.push(
            "sustained thresholds must be positive (elapsed > 0s and committed > 0); \
             zero thresholds cannot label a run sustained"
                .to_string(),
        );
    }
    if slowest_elapsed_secs < sustained_min_elapsed_secs {
        unmet.push(format!(
            "slowest-node elapsed {slowest_elapsed_secs:.3}s < sustained minimum \
             {sustained_min_elapsed_secs}s (per-node elapsed, not sequential wall time)"
        ));
    }
    if slowest_committed < sustained_min_committed {
        unmet.push(format!(
            "slowest-node committed {slowest_committed} < sustained minimum \
             {sustained_min_committed}"
        ));
    }
    let failed_nodes: Vec<usize> = per_node
        .iter()
        .filter(|n| n.five.failed_total() > 0)
        .map(|n| n.node)
        .collect();
    if !failed_nodes.is_empty() {
        unmet.push(format!(
            "nodes did not commit everything offered (failed_total > 0): {failed_nodes:?}"
        ));
    }
    if expected_offered == 0 {
        unmet.push("empty workload (offered 0 per node) cannot be sustained".to_string());
    }

    let verdict = if !invalid.is_empty() {
        SignedClusterVerdict::Invalid
    } else if unmet.is_empty() {
        SignedClusterVerdict::Sustained
    } else {
        SignedClusterVerdict::Smoke
    };

    SignedClusterAccounting {
        nodes_configured,
        nodes_reported: per_node.len(),
        missing_nodes,
        duplicate_nodes,
        divergent_nodes,
        all_roots_identical,
        common_root,
        slowest_node: slowest.map(|n| n.node),
        slowest_elapsed_secs,
        slowest_committed,
        cluster_tps,
        reconciles_all,
        verdict,
        invalid_reasons: invalid,
        sustained_unmet: unmet,
        sustained_min_elapsed_secs,
        sustained_min_committed,
    }
}

/// Whole signed-cluster smoke result: effective config echo, per-node
/// reports, and the derived [`SignedClusterAccounting`].
#[derive(Debug, Clone, PartialEq)]
pub struct SignedClusterResult {
    /// Effective node count actually run (clamped to `1..=64`).
    pub nodes: usize,
    /// Signed transactions offered to *each* node.
    pub txs_per_node: usize,
    /// Effective distinct sender count (see [`SignedBenchConfig`]).
    pub accounts: usize,
    pub workers_per_node: usize,
    pub seed: u64,
    /// Wall time of the sequential node phase (generation excluded).
    /// Roughly `nodes` x one node; reporting only, never the sustained
    /// elapsed and never a cluster rate denominator.
    pub wall_elapsed_secs: f64,
    pub machine: String,
    pub per_node: Vec<SignedClusterNodeResult>,
    pub accounting: SignedClusterAccounting,
}

/// Run the signed cluster smoke: generate one signed workload, then
/// replay it through `nodes` independent fresh pipelines, sequentially.
///
/// Every node gets a clone of the same genesis and the same wire bytes,
/// so every node sanitizes and strict-verifies every signature itself
/// inside its own timed `process_batch`. Generation (key derivation,
/// signing, encoding), genesis cloning, and pipeline construction are
/// excluded from per-node timers. Sequential execution is deliberate:
/// parallel in-process nodes would contend for the same CPUs and the
/// slowest-node rate would measure self-contention, not replicated
/// work. The cost is wall time ~`nodes` x one node, which is reported
/// as wall time only and never used for the sustained verdict.
///
/// `nodes` is clamped to `1..=`[`MAX_SIGNED_CLUSTER_NODES`] and
/// `workers_per_node` raised to at least 1; the result reports the
/// effective values. A 1-node run is valid accounting but can only
/// ever be smoke (see [`account_signed_cluster`]).
pub fn run_signed_cluster_smoke(cfg: &SignedClusterConfig) -> SignedClusterResult {
    let nodes = cfg.nodes.clamp(1, MAX_SIGNED_CLUSTER_NODES);
    let workers_per_node = cfg.workers_per_node.max(1);
    let (genesis, wire_txs, senders) = generate_signed_workload(cfg.txs, cfg.accounts, cfg.seed);

    let wall_started = Instant::now();
    let mut per_node = Vec::with_capacity(nodes);
    for node in 0..nodes {
        let mut pipeline = Pipeline::new(genesis.clone());
        pipeline.set_ingress_limits(
            wire_txs.len(),
            wire_txs.iter().map(|tx| tx.len() as u64).sum(),
        );
        pipeline.set_batch_compute_budget(None);
        let started = Instant::now();
        let report = pipeline.process_batch(&wire_txs, workers_per_node);
        let elapsed_secs = started.elapsed().as_secs_f64();
        let m = report.metrics;
        per_node.push(SignedClusterNodeResult {
            node,
            five: FiveNumbers {
                offered: m.offered,
                accepted: m.accepted,
                executed: m.executed,
                committed: m.committed,
                finalized: m.finalized,
            },
            rejected_sanitize: m.rejected_sanitize,
            rejected_auth: m.rejected_auth,
            rejected_unsupported: m.rejected_unsupported,
            rejected_compute_budget: m.rejected_compute_budget,
            rejected_lifetime: m.rejected_lifetime,
            failed_execution: m.failed_execution,
            elapsed_secs,
            state_root: to_hex(&report.state_root),
        });
    }
    let wall_elapsed_secs = wall_started.elapsed().as_secs_f64();
    let accounting = account_signed_cluster(
        nodes,
        cfg.txs,
        cfg.sustained_min_elapsed_secs,
        cfg.sustained_min_committed,
        &per_node,
    );
    SignedClusterResult {
        nodes,
        txs_per_node: cfg.txs,
        accounts: senders,
        workers_per_node,
        seed: cfg.seed,
        wall_elapsed_secs,
        machine: machine_label(),
        per_node,
        accounting,
    }
}

/// Stable `key=value` lines for scripts to assert on, mirroring the
/// unsigned harness report shape, plus one `node_result ...` line per
/// node carrying its five numbers.
#[allow(dead_code)] // harness/key=value API, exercised by tests
pub fn signed_cluster_result_lines(r: &SignedClusterResult) -> Vec<String> {
    let a = &r.accounting;
    let ids = |v: &[usize]| {
        v.iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut lines = vec![
        format!("label={SIGNED_CLUSTER_LABEL}"),
        "mode=replicated-signed-in-process-sequential".to_string(),
        format!("nodes={}", r.nodes),
        format!("txs_per_node={}", r.txs_per_node),
        format!("accounts={}", r.accounts),
        format!("workers_per_node={}", r.workers_per_node),
        format!("seed={}", r.seed),
        format!("machine={}", r.machine),
        format!("wall_elapsed_secs={:.6}", r.wall_elapsed_secs),
        format!(
            "slowest_node={}",
            a.slowest_node
                .map(|n| n.to_string())
                .unwrap_or_else(|| "none".to_string())
        ),
        format!("slowest_elapsed_secs={:.6}", a.slowest_elapsed_secs),
        format!("slowest_committed={}", a.slowest_committed),
        format!("all_roots_identical={}", a.all_roots_identical),
        format!("common_root={}", a.common_root.as_deref().unwrap_or("none")),
        format!("missing_nodes={}", ids(&a.missing_nodes)),
        format!("duplicate_nodes={}", ids(&a.duplicate_nodes)),
        format!("divergent_nodes={}", ids(&a.divergent_nodes)),
        format!("reconciles_all={}", a.reconciles_all),
        format!("cluster_offered_tps={:.1}", a.cluster_tps.offered),
        format!("cluster_accepted_tps={:.1}", a.cluster_tps.accepted),
        format!("cluster_executed_tps={:.1}", a.cluster_tps.executed),
        format!("cluster_committed_tps={:.1}", a.cluster_tps.committed),
        format!("cluster_finalized_tps={:.1}", a.cluster_tps.finalized),
        format!("verdict={}", a.verdict.as_str()),
    ];
    for reason in &a.invalid_reasons {
        lines.push(format!("invalid_reason={reason}"));
    }
    for reason in &a.sustained_unmet {
        lines.push(format!("sustained_unmet={reason}"));
    }
    for node in &r.per_node {
        lines.push(format!(
            "node_result node={} root={} offered={} accepted={} executed={} \
             committed={} finalized={} failed_total={} rejected_auth={} \
             failed_execution={} elapsed_secs={:.6} committed_tps={:.1}",
            node.node,
            node.state_root,
            node.five.offered,
            node.five.accepted,
            node.five.executed,
            node.five.committed,
            node.five.finalized,
            node.five.failed_total(),
            node.rejected_auth,
            node.failed_execution,
            node.elapsed_secs,
            node.committed_tps(),
        ));
    }
    lines
}

/// Serialize a signed-cluster result as one JSON object (hand-written;
/// no external crate), honesty labels inline.
pub fn signed_cluster_result_json(r: &SignedClusterResult) -> String {
    let a = &r.accounting;
    let ids_json = |v: &[usize]| {
        v.iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    let strings_json = |v: &[String]| {
        v.iter()
            .map(|s| format!("\"{}\"", escape_json_string(s)))
            .collect::<Vec<_>>()
            .join(",")
    };
    let per_node_json = r
        .per_node
        .iter()
        .map(|n| {
            format!(
                concat!(
                    "{{\"node\":{node},\"offered\":{offered},\"accepted\":{accepted},",
                    "\"executed\":{executed},\"committed\":{committed},",
                    "\"finalized\":{finalized},\"failed_total\":{failed_total},",
                    "\"rejected_sanitize\":{rs},\"rejected_auth\":{ra},",
                    "\"rejected_unsupported\":{ru},\"rejected_compute_budget\":{rcb},",
                    "\"rejected_lifetime\":{rl},\"failed_execution\":{fe},",
                    "\"elapsed_secs\":{elapsed},\"committed_tps\":{tps},",
                    "\"state_root\":\"{root}\"}}"
                ),
                node = n.node,
                offered = n.five.offered,
                accepted = n.five.accepted,
                executed = n.five.executed,
                committed = n.five.committed,
                finalized = n.five.finalized,
                failed_total = n.five.failed_total(),
                rs = n.rejected_sanitize,
                ra = n.rejected_auth,
                ru = n.rejected_unsupported,
                rcb = n.rejected_compute_budget,
                rl = n.rejected_lifetime,
                fe = n.failed_execution,
                elapsed = json_f64(n.elapsed_secs),
                tps = json_f64(n.committed_tps()),
                root = escape_json_string(&n.state_root),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        concat!(
            "{{\"synthetic\":true,\"label\":\"{label}\",",
            "\"mode\":\"replicated-signed-in-process-sequential\",",
            "\"generation_excluded\":true,",
            "\"generation_note\":\"key derivation, signing, and wire encoding are not timed; ",
            "every node re-verifies every signature inside its own timed process_batch\",",
            "\"scope\":\"no networking, no consensus, no leader, no mainnet; ",
            "cluster TPS is the slowest node's rate, never summed across nodes\",",
            "\"nodes\":{nodes},\"txs_per_node\":{txs},\"accounts\":{accounts},",
            "\"workers_per_node\":{workers},\"seed\":{seed},\"machine\":\"{machine}\",",
            "\"wall_elapsed_secs\":{wall},",
            "\"slowest_node\":{slowest_node},\"slowest_elapsed_secs\":{slowest_elapsed},",
            "\"slowest_committed\":{slowest_committed},",
            "\"all_roots_identical\":{identical},\"common_root\":{common_root},",
            "\"missing_nodes\":[{missing}],\"duplicate_nodes\":[{duplicate}],",
            "\"divergent_nodes\":[{divergent}],\"reconciles_all\":{reconciles},",
            "\"cluster_offered_tps\":{c_offered},\"cluster_accepted_tps\":{c_accepted},",
            "\"cluster_executed_tps\":{c_executed},\"cluster_committed_tps\":{c_committed},",
            "\"cluster_finalized_tps\":{c_finalized},",
            "\"finality\":\"local engine: commit is final\",",
            "\"verdict\":\"{verdict}\",\"invalid_reasons\":[{invalid}],",
            "\"sustained_unmet\":[{unmet}],",
            "\"sustained_min_elapsed_secs\":{min_elapsed},",
            "\"sustained_min_committed\":{min_committed},",
            "\"per_node\":[{per_node}]}}"
        ),
        label = escape_json_string(SIGNED_CLUSTER_LABEL),
        nodes = r.nodes,
        txs = r.txs_per_node,
        accounts = r.accounts,
        workers = r.workers_per_node,
        seed = r.seed,
        machine = escape_json_string(&r.machine),
        wall = json_f64(r.wall_elapsed_secs),
        slowest_node = a
            .slowest_node
            .map(|n| n.to_string())
            .unwrap_or_else(|| "null".to_string()),
        slowest_elapsed = json_f64(a.slowest_elapsed_secs),
        slowest_committed = a.slowest_committed,
        identical = a.all_roots_identical,
        common_root = a
            .common_root
            .as_ref()
            .map(|root| format!("\"{}\"", escape_json_string(root)))
            .unwrap_or_else(|| "null".to_string()),
        missing = ids_json(&a.missing_nodes),
        duplicate = ids_json(&a.duplicate_nodes),
        divergent = ids_json(&a.divergent_nodes),
        reconciles = a.reconciles_all,
        c_offered = json_f64(a.cluster_tps.offered),
        c_accepted = json_f64(a.cluster_tps.accepted),
        c_executed = json_f64(a.cluster_tps.executed),
        c_committed = json_f64(a.cluster_tps.committed),
        c_finalized = json_f64(a.cluster_tps.finalized),
        verdict = a.verdict.as_str(),
        invalid = strings_json(&a.invalid_reasons),
        unmet = strings_json(&a.sustained_unmet),
        min_elapsed = json_f64(a.sustained_min_elapsed_secs),
        min_committed = a.sustained_min_committed,
        per_node = per_node_json,
    )
}

/// Human-readable signed-cluster result with the method labels inline,
/// so the printed numbers carry their own caveats.
pub fn signed_cluster_result_human(r: &SignedClusterResult) -> String {
    let a = &r.accounting;
    let mut out = format!(
        "Solana Hypercore local signed cluster smoke\n\
         label: {SIGNED_CLUSTER_LABEL}\n\
         workload: synthetic local signed legacy system transfers \
         (1 lamport each, fee 5000 lamports per signature), same genesis and \
         same wire bytes on every node; every node re-verifies every signature\n\
         generation excluded: key derivation, signing, and wire encoding are not timed\n\
         machine: {machine}\n\
         nodes: {nodes} (sequential in-process pipelines; wall time is roughly \
         nodes x one node and is not cluster elapsed)  txs per node: {txs}  \
         sender accounts: {accounts}  workers per node: {workers}  seed: {seed}\n\
         wall elapsed: {wall:.6} s (sequential node phase, reporting only)\n\
         slowest node: {slowest_node}  slowest elapsed: {slowest_elapsed:.6} s  \
         slowest committed: {slowest_committed}\n\
         cluster five-number TPS (slowest-node/component-wise minimum, never summed): \
         offered {c_offered:.2}  accepted {c_accepted:.2}  executed {c_executed:.2}  \
         committed {c_committed:.2}  finalized {c_finalized:.2} \
         (local engine: commit is final)\n\
         all roots identical: {identical}  common root: {common_root}\n\
         reconciles all: {reconciles}  missing: {missing:?}  duplicate: {duplicate:?}  \
         divergent: {divergent:?}\n\
         verdict: {verdict} (sustained requires >=2 nodes, slowest elapsed >= \
         {min_elapsed}s, slowest committed >= {min_committed}, identical roots, \
         and every node committing everything offered)",
        machine = r.machine,
        nodes = r.nodes,
        txs = r.txs_per_node,
        accounts = r.accounts,
        workers = r.workers_per_node,
        seed = r.seed,
        wall = r.wall_elapsed_secs,
        slowest_node = a
            .slowest_node
            .map(|n| n.to_string())
            .unwrap_or_else(|| "none".to_string()),
        slowest_elapsed = a.slowest_elapsed_secs,
        slowest_committed = a.slowest_committed,
        c_offered = a.cluster_tps.offered,
        c_accepted = a.cluster_tps.accepted,
        c_executed = a.cluster_tps.executed,
        c_committed = a.cluster_tps.committed,
        c_finalized = a.cluster_tps.finalized,
        identical = a.all_roots_identical,
        common_root = a.common_root.as_deref().unwrap_or("none"),
        reconciles = a.reconciles_all,
        missing = a.missing_nodes,
        duplicate = a.duplicate_nodes,
        divergent = a.divergent_nodes,
        verdict = a.verdict.as_str(),
        min_elapsed = a.sustained_min_elapsed_secs,
        min_committed = a.sustained_min_committed,
    );
    for reason in &a.invalid_reasons {
        out.push_str(&format!("\ninvalid: {reason}"));
    }
    for reason in &a.sustained_unmet {
        out.push_str(&format!("\nsustained unmet: {reason}"));
    }
    for node in &r.per_node {
        out.push_str(&format!(
            "\nnode {}: offered {} accepted {} executed {} committed {} finalized {} \
             failed_total {} rejected_auth {} failed_execution {} \
             elapsed {:.6} s committed {:.2} tx/s root {}",
            node.node,
            node.five.offered,
            node.five.accepted,
            node.five.executed,
            node.five.committed,
            node.five.finalized,
            node.five.failed_total(),
            node.rejected_auth,
            node.failed_execution,
            node.elapsed_secs,
            node.committed_tps(),
            node.state_root,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(profile: &str, txs: usize, accounts: usize, seed: u64) -> BenchConfig {
        BenchConfig {
            profile: profile.to_string(),
            txs,
            accounts,
            workers: 4,
            seed,
        }
    }

    #[test]
    fn workload_is_deterministic_for_same_seed() {
        let c = cfg("mixed", 200, 32, 42);
        let (state_a, txs_a) = generate_workload(&c);
        let (state_b, txs_b) = generate_workload(&c);
        assert_eq!(state_a.state_root(), state_b.state_root());
        assert_eq!(txs_a.len(), txs_b.len());
        for (a, b) in txs_a.iter().zip(txs_b.iter()) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.seq, b.seq);
            assert_eq!(a.fee_payer, b.fee_payer);
            assert_eq!(a.nonce, b.nonce);
            assert_eq!(a.transfers.len(), b.transfers.len());
            assert_eq!(a.transfers[0].from, b.transfers[0].from);
            assert_eq!(a.transfers[0].to, b.transfers[0].to);
            assert_eq!(a.transfers[0].lamports, b.transfers[0].lamports);
        }

        // Same seed through the full bench: identical final root and counts.
        let run_a = run_bench(&c);
        let run_b = run_bench(&c);
        assert_eq!(run_a.state_root_hex, run_b.state_root_hex);
        assert_eq!(run_a.committed, run_b.committed);
        assert_eq!(run_a.failed, run_b.failed);

        // A different seed is a different workload and a different root.
        let other = run_bench(&cfg("mixed", 200, 32, 43));
        assert_ne!(run_a.state_root_hex, other.state_root_hex);
    }

    #[test]
    fn counts_reconcile_for_every_profile() {
        for profile in ["independent", "hot-account", "mixed"] {
            let r = run_bench(&cfg(profile, 300, 64, 7));
            assert_eq!(r.profile, profile);
            assert_eq!(r.offered, 300, "{profile}");
            assert_eq!(r.accepted, r.offered, "{profile}");
            assert_eq!(r.executed, r.offered, "{profile}");
            assert_eq!(r.committed + r.failed, r.offered, "{profile}");
            assert_eq!(r.finalized, r.committed, "{profile}");
            // Funded accounts, correct nonces, unique ids: nothing should
            // fail. A failure here is a generation or engine bug.
            assert_eq!(r.failed, 0, "{profile}");
            assert_eq!(r.committed, r.offered, "{profile}");
            assert!(r.elapsed_secs > 0.0, "{profile}");
            assert!(r.committed_tps > 0.0, "{profile}");
            assert_eq!(r.state_root_hex.len(), 64, "{profile}");
        }
    }

    #[test]
    fn per_payer_nonces_are_sequential_and_ids_unique() {
        for profile in ["independent", "hot-account", "mixed"] {
            let (_, txs) = generate_workload(&cfg(profile, 500, 16, 99));
            let mut seen_ids: Vec<_> = txs.iter().map(|tx| tx.id).collect();
            seen_ids.sort();
            seen_ids.dedup();
            assert_eq!(seen_ids.len(), txs.len(), "{profile}: duplicate ids");

            // In seq order, each payer's nonces must be 0, 1, 2, ...
            let mut expected: Vec<(AccountId, u64)> = Vec::new();
            for tx in &txs {
                assert_eq!(tx.fee_payer, tx.transfers[0].from, "{profile}");
                assert_ne!(tx.transfers[0].from, tx.transfers[0].to, "{profile}");
                let want = match expected.iter_mut().find(|(id, _)| *id == tx.fee_payer) {
                    Some((_, next)) => {
                        let want = *next;
                        *next += 1;
                        want
                    }
                    None => {
                        expected.push((tx.fee_payer, 1));
                        0
                    }
                };
                assert_eq!(tx.nonce, want, "{profile} seq {}", tx.seq);
            }
        }
    }

    #[test]
    fn hot_account_profile_serializes_into_singleton_waves() {
        let (_, txs) = generate_workload(&cfg("hot-account", 50, 16, 5));
        let plan = plan_implicit(&derive_metadata(&txs));
        // Every transaction writes the hot account, so every pair conflicts
        // and each transaction gets its own wave.
        assert_eq!(plan.waves.len(), txs.len());
        assert!(plan.waves.iter().all(|wave| wave.len() == 1));

        // Contrast: independent transactions with enough accounts for
        // disjoint pairs all fit in one wave.
        let (_, txs) = generate_workload(&cfg("independent", 50, 128, 5));
        let plan = plan_implicit(&derive_metadata(&txs));
        assert_eq!(plan.waves.len(), 1);
        assert_eq!(plan.waves[0].len(), 50);
    }

    #[test]
    fn json_contains_fields_and_escapes_profile() {
        let r = run_bench(&cfg("mixed", 20, 8, 1));
        let json = result_json(&r);
        for field in [
            "\"profile\":\"mixed\"",
            "\"synthetic\":true",
            "\"offered\":20",
            "\"accepted\":20",
            "\"executed\":20",
            "\"committed\":20",
            "\"finalized\":20",
            "\"failed\":0",
            "\"elapsed_secs\":",
            "\"committed_tps\":",
            "\"latency_method\":\"wave-amortized",
            "\"p50_us\":",
            "\"p95_us\":",
            "\"p99_us\":",
            "\"state_root_hex\":\"",
            "\"workers\":4",
            "\"accounts\":8",
            "\"seed\":1",
        ] {
            assert!(json.contains(field), "missing {field} in {json}");
        }
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(!json.contains('\n'), "JSON must be a single line: {json}");

        // A hostile profile string is escaped, never emitted raw.
        let hostile = BenchResult {
            profile: "a\"b\\c\nd\te\u{01}f".to_string(),
            ..r.clone()
        };
        let json = result_json(&hostile);
        assert!(
            json.contains("\"profile\":\"a\\\"b\\\\c\\nd\\te\\u0001f\""),
            "{json}"
        );
        assert!(!json.contains('\n'), "{json}");
    }

    #[test]
    fn human_output_labels_method_and_finality() {
        let r = run_bench(&cfg("independent", 20, 64, 3));
        let human = result_human(&r);
        for needle in [
            "synthetic",
            "offered:",
            "accepted:",
            "executed:",
            "committed:",
            "finalized:",
            "local engine: commit is final",
            "wave-amortized",
            "not isolated per-transaction latency",
            "state root:",
        ] {
            assert!(human.contains(needle), "missing {needle:?} in:\n{human}");
        }
        assert!(human.contains(&r.state_root_hex));
    }

    #[test]
    fn zero_transactions_is_a_valid_empty_run() {
        let r = run_bench(&cfg("mixed", 0, 8, 1));
        assert_eq!(r.offered, 0);
        assert_eq!(r.accepted, 0);
        assert_eq!(r.executed, 0);
        assert_eq!(r.committed, 0);
        assert_eq!(r.finalized, 0);
        assert_eq!(r.failed, 0);
        assert_eq!(r.committed_tps, 0.0);
        assert_eq!(r.p50_us, 0.0);
        assert_eq!(r.p95_us, 0.0);
        assert_eq!(r.p99_us, 0.0);
        assert_eq!(r.state_root_hex.len(), 64);
        assert!(result_json(&r).contains("\"offered\":0"));
    }

    #[test]
    fn unknown_profile_falls_back_to_mixed_and_reports_it() {
        let r = run_bench(&cfg("nonsense", 20, 8, 1));
        assert_eq!(r.profile, "mixed");
        assert_eq!(r.committed + r.failed, r.offered);
    }

    #[test]
    fn percentile_is_nearest_rank_without_interpolation() {
        let samples: Vec<f64> = (1..=100).map(|i| i as f64).collect();
        assert_eq!(percentile(&samples, 50.0), 50.0);
        assert_eq!(percentile(&samples, 95.0), 95.0);
        assert_eq!(percentile(&samples, 99.0), 99.0);
        assert_eq!(percentile(&samples, 100.0), 100.0);
        assert_eq!(percentile(&[], 50.0), 0.0);
        assert_eq!(percentile(&[3.5], 99.0), 3.5);
    }

    #[test]
    fn signed_bench_small_run_commits_everything() {
        let r = run_signed_bench(&SignedBenchConfig {
            txs: 32,
            accounts: 32,
            workers: 4,
            seed: 7,
        });
        assert_eq!(r.offered, 32);
        assert_eq!(r.accepted, 32);
        assert_eq!(r.executed, 32);
        assert_eq!(r.committed, r.offered);
        assert_eq!(r.finalized, r.committed);
        assert_eq!(r.failed, 0);
        assert_eq!(r.accounts, 32);
        assert_eq!(r.workers, 4);
        assert_eq!(r.seed, 7);
        assert!(!r.state_root.is_empty());
        assert_eq!(r.state_root.len(), 64);
        assert!(r.sanitize_tps > 0.0);
        assert!(r.authorize_tps > 0.0);
        assert!(r.end_to_end_committed_tps > 0.0);
        assert!(r.sanitize_secs > 0.0);
        assert!(r.authorize_secs > 0.0);
        assert!(r.end_to_end_secs > 0.0);
        assert!(r.machine.contains('/'));
        assert!(r.machine.contains("parallelism="));

        // Deterministic generation: same config, same final root.
        let again = run_signed_bench(&SignedBenchConfig {
            txs: 32,
            accounts: 32,
            workers: 1,
            seed: 7,
        });
        assert_eq!(again.state_root, r.state_root);
        assert_eq!(again.committed, r.committed);
    }

    #[test]
    fn signed_bench_reused_senders_still_commit() {
        // 40 transactions over 4 senders: each sender is reused 10
        // times. Distinct per-transaction blockhashes keep the wire
        // transactions from being duplicates, funding covers every
        // reuse, and the scheduler serializes the conflicts.
        let r = run_signed_bench(&SignedBenchConfig {
            txs: 40,
            accounts: 4,
            workers: 4,
            seed: 11,
        });
        assert_eq!(r.accounts, 4);
        assert_eq!(r.offered, 40);
        assert_eq!(r.committed, r.offered);
        assert_eq!(r.failed, 0);
        assert_eq!(r.state_root.len(), 64);
        assert!(signed_result_human(&r).contains("sender reuse"));
    }

    #[test]
    fn signed_result_output_carries_honesty_labels() {
        let r = run_signed_bench(&SignedBenchConfig {
            txs: 8,
            accounts: 8,
            workers: 2,
            seed: 3,
        });
        let human = signed_result_human(&r);
        for needle in [
            "synthetic local signed",
            "no networking, no consensus",
            "generation excluded",
            "local engine: commit is final",
            "sanitize:",
            "authorize:",
            "end-to-end committed:",
            "state root:",
            "machine:",
        ] {
            assert!(human.contains(needle), "missing {needle:?} in:\n{human}");
        }
        assert!(human.contains(&r.state_root));

        let json = signed_result_json(&r);
        for field in [
            "\"synthetic\":true",
            "\"generation_excluded\":true",
            "\"offered\":8",
            "\"committed\":8",
            "\"failed\":0",
            "\"sanitize_tps\":",
            "\"authorize_tps\":",
            "\"end_to_end_committed_tps\":",
            "\"workers\":2",
            "\"accounts\":8",
            "\"seed\":3",
            "\"state_root\":\"",
            "\"machine\":\"",
        ] {
            assert!(json.contains(field), "missing {field} in {json}");
        }
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(!json.contains('\n'), "JSON must be a single line: {json}");
    }

    #[test]
    fn prng_is_deterministic_and_bounded() {
        let mut a = XorShift64Star::new(0);
        let mut b = XorShift64Star::new(0);
        for _ in 0..1_000 {
            let (x, y) = (a.next_below(7), b.next_below(7));
            assert_eq!(x, y);
            assert!(x < 7);
        }
        // Seed 0 must not be stuck at the xorshift fixed point.
        let mut z = XorShift64Star::new(0);
        let first = z.next_u64();
        assert_ne!(first, 0);
        assert_ne!(first, z.next_u64());
    }
    // Signed cluster smoke accounting

    fn cluster_node(
        node: usize,
        offered: usize,
        committed: usize,
        elapsed_secs: f64,
        root_byte: char,
    ) -> SignedClusterNodeResult {
        // Reconciling by construction: everything accepted/executed,
        // shortfall is execution failure only.
        SignedClusterNodeResult {
            node,
            five: FiveNumbers {
                offered,
                accepted: offered,
                executed: offered,
                committed,
                finalized: committed,
            },
            rejected_sanitize: 0,
            rejected_auth: 0,
            rejected_unsupported: 0,
            rejected_compute_budget: 0,
            rejected_lifetime: 0,
            failed_execution: offered - committed,
            elapsed_secs,
            state_root: root_byte.to_string().repeat(64),
        }
    }

    #[test]
    fn signed_cluster_smoke_replicates_signed_workload_with_identical_roots() {
        let cfg = SignedClusterConfig {
            nodes: 3,
            txs: 48,
            accounts: 48,
            workers_per_node: 2,
            seed: 7,
            ..SignedClusterConfig::default()
        };
        let r = run_signed_cluster_smoke(&cfg);
        assert_eq!(r.nodes, 3);
        assert_eq!(r.txs_per_node, 48);
        assert_eq!(r.per_node.len(), 3);
        for node in &r.per_node {
            assert_eq!(node.five.offered, 48);
            assert_eq!(node.five.accepted, 48);
            assert_eq!(node.five.executed, 48);
            assert_eq!(node.five.committed, 48);
            assert_eq!(node.five.finalized, 48);
            assert_eq!(node.five.failed_total(), 0);
            // Every node verified every signature itself: no auth
            // rejections on any node.
            assert_eq!(node.rejected_auth, 0);
            assert!(node.reconciles());
            assert!(node.elapsed_secs > 0.0);
        }
        let a = &r.accounting;
        assert!(a.all_roots_identical);
        assert!(a.divergent_nodes.is_empty());
        assert!(a.missing_nodes.is_empty());
        assert!(a.reconciles_all);
        assert_eq!(
            a.common_root.as_deref(),
            Some(r.per_node[0].state_root.as_str())
        );
        // Cross-check: replicated root equals the single-node signed
        // bench root for the same workload (same genesis + wire bytes).
        let single = run_signed_bench(&SignedBenchConfig {
            txs: 48,
            accounts: 48,
            workers: 1,
            seed: 7,
        });
        assert_eq!(a.common_root.as_deref(), Some(single.state_root.as_str()));
        // Slowest node defines cluster committed TPS; never summed.
        let slowest = a.slowest_node.expect("slowest node");
        assert_eq!(a.cluster_tps.committed, r.per_node[slowest].committed_tps());
        let summed: f64 = r.per_node.iter().map(|n| n.committed_tps()).sum();
        assert!(a.cluster_tps.committed < summed);
        assert_eq!(a.slowest_committed, 48);
        // Correct but far below sustained thresholds: smoke, named.
        assert_eq!(a.verdict, SignedClusterVerdict::Smoke);
        assert!(a.invalid_reasons.is_empty());
        assert!(
            a.sustained_unmet.iter().any(|s| s.contains("elapsed")),
            "{:?}",
            a.sustained_unmet
        );
        assert!(
            a.sustained_unmet.iter().any(|s| s.contains("committed")),
            "{:?}",
            a.sustained_unmet
        );
    }

    #[test]
    fn signed_cluster_sustained_requires_slowest_node_thresholds() {
        // Node 1 is slower (75s vs 61s) at the same committed count:
        // it, not node 0 and not the sum, sets the cluster rate.
        let nodes = vec![
            cluster_node(0, 1_000_000, 1_000_000, 61.0, 'a'),
            cluster_node(1, 1_000_000, 1_000_000, 75.0, 'a'),
        ];
        let a = account_signed_cluster(2, 1_000_000, 60.0, 1_000_000, &nodes);
        assert_eq!(a.verdict, SignedClusterVerdict::Sustained);
        assert!(a.sustained_unmet.is_empty(), "{:?}", a.sustained_unmet);
        assert!(a.invalid_reasons.is_empty());
        assert_eq!(a.slowest_node, Some(1));
        assert_eq!(a.slowest_elapsed_secs, 75.0);
        assert_eq!(a.cluster_tps.committed, 1_000_000.0 / 75.0);
        assert_eq!(a.cluster_tps.offered, a.cluster_tps.committed);
        assert!(a.all_roots_identical);
        assert_eq!(a.common_root.as_deref(), Some("a".repeat(64).as_str()));

        // One committed short on the slowest node: back to smoke.
        let short = vec![
            cluster_node(0, 1_000_000, 1_000_000, 61.0, 'a'),
            cluster_node(1, 1_000_000, 999_999, 75.0, 'a'),
        ];
        let a = account_signed_cluster(2, 1_000_000, 60.0, 1_000_000, &short);
        assert_eq!(a.verdict, SignedClusterVerdict::Smoke);
        assert!(
            a.sustained_unmet
                .iter()
                .any(|s| s.contains("slowest-node committed 999999")),
            "{:?}",
            a.sustained_unmet
        );
    }

    #[test]
    fn signed_cluster_divergent_root_is_invalid_not_smoke() {
        let nodes = vec![
            cluster_node(0, 100, 100, 2.0, 'a'),
            cluster_node(1, 100, 100, 2.0, 'a'),
            cluster_node(2, 100, 100, 2.0, 'b'),
        ];
        let a = account_signed_cluster(3, 100, 60.0, 1_000_000, &nodes);
        assert_eq!(a.verdict, SignedClusterVerdict::Invalid);
        assert!(!a.all_roots_identical);
        assert_eq!(a.divergent_nodes, vec![2]);
        assert_eq!(a.common_root, None);
        assert!(
            a.invalid_reasons
                .iter()
                .any(|s| s.contains("roots are not identical")),
            "{:?}",
            a.invalid_reasons
        );
    }

    #[test]
    fn signed_cluster_missing_duplicate_and_mismatched_offered_are_invalid() {
        // Node 2 missing, node 1 duplicated.
        let nodes = vec![
            cluster_node(0, 100, 100, 2.0, 'a'),
            cluster_node(1, 100, 100, 2.0, 'a'),
            cluster_node(1, 100, 100, 2.0, 'a'),
        ];
        let a = account_signed_cluster(3, 100, 60.0, 1_000_000, &nodes);
        assert_eq!(a.verdict, SignedClusterVerdict::Invalid);
        assert_eq!(a.missing_nodes, vec![2]);
        assert_eq!(a.duplicate_nodes, vec![1]);
        assert_eq!(a.common_root, None);

        // A node that ran a different-sized workload.
        let nodes = vec![
            cluster_node(0, 100, 100, 2.0, 'a'),
            cluster_node(1, 90, 90, 2.0, 'a'),
        ];
        let a = account_signed_cluster(2, 100, 60.0, 1_000_000, &nodes);
        assert_eq!(a.verdict, SignedClusterVerdict::Invalid);
        assert!(
            a.invalid_reasons
                .iter()
                .any(|s| s.contains("did not run the same workload")),
            "{:?}",
            a.invalid_reasons
        );

        // No reports at all.
        let a = account_signed_cluster(2, 100, 60.0, 1_000_000, &[]);
        assert_eq!(a.verdict, SignedClusterVerdict::Invalid);
        assert_eq!(a.slowest_node, None);
        assert_eq!(a.cluster_tps.committed, 0.0);
        assert!(!a.all_roots_identical);
    }

    #[test]
    fn signed_cluster_non_reconciling_node_is_invalid() {
        let mut bad = cluster_node(1, 100, 100, 2.0, 'a');
        // 10 offered-but-not-accepted with no rejection counter.
        bad.five.accepted = 90;
        bad.five.executed = 90;
        bad.five.committed = 90;
        bad.five.finalized = 90;
        assert!(!bad.reconciles());
        let nodes = vec![cluster_node(0, 100, 100, 2.0, 'a'), bad];
        let a = account_signed_cluster(2, 100, 60.0, 1_000_000, &nodes);
        assert_eq!(a.verdict, SignedClusterVerdict::Invalid);
        assert!(!a.reconciles_all);
        assert!(
            a.invalid_reasons
                .iter()
                .any(|s| s.contains("do not reconcile")),
            "{:?}",
            a.invalid_reasons
        );

        // Auth rejections that do reconcile are accounting, not
        // invalidity -- but they block sustained (failed_total > 0).
        let mut auth = cluster_node(1, 100, 90, 61.0, 'a');
        auth.five.accepted = 90;
        auth.five.executed = 90;
        auth.failed_execution = 0;
        auth.rejected_auth = 10;
        assert!(auth.reconciles());
        let nodes = vec![cluster_node(0, 100, 100, 61.0, 'a'), auth];
        let a = account_signed_cluster(2, 100, 60.0, 90, &nodes);
        assert_eq!(a.verdict, SignedClusterVerdict::Smoke);
        assert!(a.invalid_reasons.is_empty(), "{:?}", a.invalid_reasons);
        assert!(
            a.sustained_unmet
                .iter()
                .any(|s| s.contains("did not commit everything")),
            "{:?}",
            a.sustained_unmet
        );
    }

    #[test]
    fn signed_cluster_single_node_and_zero_thresholds_cannot_be_sustained() {
        let one = vec![cluster_node(0, 1_000_000, 1_000_000, 120.0, 'a')];
        let a = account_signed_cluster(1, 1_000_000, 60.0, 1_000_000, &one);
        assert_eq!(a.verdict, SignedClusterVerdict::Smoke);
        assert!(
            a.sustained_unmet
                .iter()
                .any(|s| s.contains("not a cluster")),
            "{:?}",
            a.sustained_unmet
        );

        // Thresholds lowered to zero must not manufacture "sustained".
        let two = vec![
            cluster_node(0, 10, 10, 0.5, 'a'),
            cluster_node(1, 10, 10, 0.5, 'a'),
        ];
        let a = account_signed_cluster(2, 10, 0.0, 0, &two);
        assert_eq!(a.verdict, SignedClusterVerdict::Smoke);
        assert!(
            a.sustained_unmet
                .iter()
                .any(|s| s.contains("thresholds must be positive")),
            "{:?}",
            a.sustained_unmet
        );
    }

    #[test]
    fn signed_cluster_empty_workload_is_smoke_with_identical_roots() {
        let r = run_signed_cluster_smoke(&SignedClusterConfig {
            nodes: 2,
            txs: 0,
            accounts: 8,
            workers_per_node: 1,
            seed: 3,
            ..SignedClusterConfig::default()
        });
        assert!(r.accounting.all_roots_identical);
        assert!(r.accounting.common_root.is_some());
        assert_eq!(r.accounting.slowest_committed, 0);
        assert_eq!(r.accounting.verdict, SignedClusterVerdict::Smoke);
        assert!(
            r.accounting
                .sustained_unmet
                .iter()
                .any(|s| s.contains("empty workload")),
            "{:?}",
            r.accounting.sustained_unmet
        );
    }

    #[test]
    fn signed_cluster_output_carries_labels_five_numbers_and_verdict() {
        let r = run_signed_cluster_smoke(&SignedClusterConfig {
            nodes: 2,
            txs: 16,
            accounts: 16,
            workers_per_node: 2,
            seed: 5,
            ..SignedClusterConfig::default()
        });
        let human = signed_cluster_result_human(&r);
        for needle in [
            "smoke unless the verdict field says sustained",
            "no networking, no consensus",
            "never summed",
            "generation excluded",
            "slowest node:",
            "cluster five-number TPS",
            "all roots identical: true",
            "verdict: smoke",
            "sustained unmet:",
            "node 0: offered 16 accepted 16 executed 16 committed 16 finalized 16",
        ] {
            assert!(human.contains(needle), "missing {needle:?} in:\n{human}");
        }

        let json = signed_cluster_result_json(&r);
        for field in [
            "\"synthetic\":true",
            "\"mode\":\"replicated-signed-in-process-sequential\"",
            "\"generation_excluded\":true",
            "\"nodes\":2",
            "\"txs_per_node\":16",
            "\"all_roots_identical\":true",
            "\"cluster_committed_tps\":",
            "\"verdict\":\"smoke\"",
            "\"sustained_min_elapsed_secs\":60",
            "\"sustained_min_committed\":1000000",
            "\"per_node\":[{\"node\":0,\"offered\":16",
        ] {
            assert!(json.contains(field), "missing {field} in {json}");
        }
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(!json.contains('\n'), "JSON must be a single line: {json}");

        let lines = signed_cluster_result_lines(&r);
        for needle in [
            "verdict=smoke",
            "all_roots_identical=true",
            "reconciles_all=true",
            "missing_nodes=",
            "divergent_nodes=",
        ] {
            assert!(
                lines.iter().any(|l| l == needle),
                "missing line {needle:?} in {lines:?}"
            );
        }
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("cluster_committed_tps="))
        );
        assert!(lines.iter().any(|l| l.starts_with("node_result node=1 ")));
        assert!(lines.iter().any(|l| l.starts_with("sustained_unmet=")));
    }
}
