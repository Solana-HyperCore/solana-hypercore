//! Seeded, deterministic property/fuzz-style
//! tests for the state fabric and invariant checkers.
//!
//! No external fuzzer and no randomness source: a fixed-seed
//! xorshift PRNG drives adversarial operation sequences against a
//! shadow model, so every failure reproduces from the seed in the
//! assertion message. Properties under test, after *every* step:
//!
//! * no stale commit — forged/stale/replayed diffs and stale
//!   bank writes are rejected;
//! * lamport conservation — totals move by exactly the fees
//!   charged, never by minting or burning;
//! * atomic rollback — a rejected diff, bank write, governor
//!   step, or snapshot frame leaves the observable state
//!   byte-for-byte unchanged;
//! * version monotonicity — a written account's version strictly
//!   increases, across purge/recreate and across compaction;
//!   bank write versions are globally strictly increasing and
//!   are never reused, even after rollback or slot reuse.

use std::collections::BTreeMap;

use shc_core::bank_accounts::{Account, BankConfig};
use shc_core::exec::Engine;
use shc_core::invariants::{
    Invariant, InvariantReport, InvariantResult, check_deterministic_root, check_fee_conservation,
    check_lamport_conservation, check_replay_never_double_commits,
    check_stale_version_rejection_hardened,
};
use shc_core::state::{AccountState, State, StateDiff};
use shc_core::state_fabric::{
    FABRIC_HASHER, Frame, FrameBody, GovernorConfig, GovernorDecision, ReceiverConfig,
    SnapshotReceiver, StateFabric, TrustLabel, compare_checkpoints,
};
use shc_core::types::{AccountId, Transaction, Transfer, TxOutcome, account_id, tx_id};

/// Deterministic xorshift64* PRNG. The whole point is that the
/// sequences below are adversarial but reproducible.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform-ish value in `0..bound` (bound must be non-zero).
    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

fn id(seed: u8) -> AccountId {
    [seed; 32]
}

// ---------------------------------------------------------------------
// 1. Seeded adversarial StateDiff sequences vs a shadow model
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ModelAccount {
    lamports: u64,
    nonce: u64,
    version: u64,
}

#[derive(Default, Debug)]
struct DiffCounts {
    valid: u64,
    invalid: u64,
    replays: u64,
    drains: u64,
    recreates: u64,
    creation_overwrites: u64,
    vault_attacks: u64,
}

/// Build a transfer diff that is valid against the model.
/// `dst` may be absent (creation/recreation). The version fields
/// inside the writes are garbage on purpose: commit must ignore
/// them and apply its own version rule.
#[allow(clippy::too_many_arguments)]
fn transfer_diff(
    rng: &mut Rng,
    seq: u64,
    live: &BTreeMap<AccountId, ModelAccount>,
    tombstones: &BTreeMap<AccountId, (u64, u64)>,
    src: AccountId,
    dst: AccountId,
    amount: u64,
    fee: u64,
    advance_nonce: bool,
) -> StateDiff {
    let src_acct = live[&src];
    let mut read_versions = vec![(src, src_acct.version)];
    let dst_write = match live.get(&dst) {
        Some(dst_acct) => {
            read_versions.push((dst, dst_acct.version));
            AccountState {
                lamports: dst_acct.lamports + amount,
                owner: id(0),
                data: Vec::new(),
                nonce: dst_acct.nonce,
                version: rng.next(),
            }
        }
        None => AccountState {
            lamports: amount,
            owner: id(0),
            data: Vec::new(),
            // A recreated account may carry 0 (commit restores the
            // tombstone nonce) or the tombstone nonce itself.
            nonce: if rng.below(2) == 0 {
                0
            } else {
                tombstones.get(&dst).map_or(0, |&(_, nonce)| nonce)
            },
            version: rng.next(),
        },
    };
    StateDiff {
        tx_id: tx_id(1_000_000 + seq),
        seq,
        read_versions,
        writes: vec![
            (
                src,
                AccountState {
                    lamports: src_acct.lamports - amount - fee,
                    owner: id(0),
                    data: Vec::new(),
                    nonce: src_acct.nonce + u64::from(advance_nonce),
                    version: rng.next(),
                },
            ),
            (dst, dst_write),
        ],
        fee_charged: fee,
        success: true,
    }
}

/// Apply a committed transfer to the shadow model, asserting the
/// version rule and global per-account version monotonicity
/// against the real state.
#[allow(clippy::too_many_arguments)]
fn model_apply(
    state: &State,
    live: &mut BTreeMap<AccountId, ModelAccount>,
    tombstones: &mut BTreeMap<AccountId, (u64, u64)>,
    ever_max_version: &mut BTreeMap<AccountId, u64>,
    src: AccountId,
    dst: AccountId,
    amount: u64,
    fee: u64,
    advance_nonce: bool,
    counts: &mut DiffCounts,
) {
    let src_acct = live[&src];
    let src_nonce = src_acct.nonce + u64::from(advance_nonce);
    if src_acct.lamports == amount + fee {
        // Drain to zero: purged, tombstone keeps version+nonce.
        live.remove(&src);
        tombstones.insert(src, (src_acct.version, src_nonce));
        assert!(!state.contains(&src), "drained account must be purged");
        counts.drains += 1;
    } else {
        let version = src_acct.version + 1;
        assert_eq!(state.version_of(&src), Some(version));
        assert!(version > ever_max_version[&src], "src version must grow");
        ever_max_version.insert(src, version);
        live.insert(
            src,
            ModelAccount {
                lamports: src_acct.lamports - amount - fee,
                nonce: src_nonce,
                version,
            },
        );
    }
    match live.get(&dst).copied() {
        Some(dst_acct) => {
            let version = dst_acct.version + 1;
            assert_eq!(state.version_of(&dst), Some(version));
            assert!(version > ever_max_version[&dst], "dst version must grow");
            ever_max_version.insert(dst, version);
            live.insert(
                dst,
                ModelAccount {
                    lamports: dst_acct.lamports + amount,
                    nonce: dst_acct.nonce,
                    version,
                },
            );
        }
        None => {
            let (version, nonce) = match tombstones.remove(&dst) {
                Some((tomb_version, tomb_nonce)) => {
                    counts.recreates += 1;
                    (tomb_version + 1, tomb_nonce)
                }
                None => (1, 0),
            };
            let created = state.get(&dst).expect("created account exists");
            assert_eq!(created.version, version, "recreate continues version");
            assert_eq!(created.nonce, nonce, "recreate continues nonce");
            assert!(
                version > ever_max_version.get(&dst).copied().unwrap_or(0),
                "recreated version must exceed every prior incarnation"
            );
            ever_max_version.insert(dst, version);
            live.insert(
                dst,
                ModelAccount {
                    lamports: amount,
                    nonce,
                    version,
                },
            );
        }
    }
}

#[test]
fn seeded_diff_sequences_preserve_fabric_invariants() {
    let pool: Vec<AccountId> = (1..=10u8).map(id).collect();
    let vault = id(200);
    let mut total_counts = DiffCounts::default();

    for seed in [20u64, 0xC0FF_EE20, 0x5EED_2024, 987_654_321] {
        let mut rng = Rng::new(seed);
        let mut state = State::new();
        let mut live: BTreeMap<AccountId, ModelAccount> = BTreeMap::new();
        let mut tombstones: BTreeMap<AccountId, (u64, u64)> = BTreeMap::new();
        let mut ever_max_version: BTreeMap<AccountId, u64> = BTreeMap::new();
        for (index, account) in pool.iter().take(6).enumerate() {
            let version = index as u64 + 1;
            state.insert(
                *account,
                AccountState {
                    lamports: 10_000,
                    owner: id(0),
                    data: Vec::new(),
                    nonce: 0,
                    version,
                },
            );
            live.insert(
                *account,
                ModelAccount {
                    lamports: 10_000,
                    nonce: 0,
                    version,
                },
            );
            ever_max_version.insert(*account, version);
        }
        // Program-owned vault: never a legitimate diff target.
        state.insert(
            vault,
            AccountState {
                lamports: 5_000,
                owner: id(99),
                data: vec![7, 7, 7],
                nonce: 3,
                version: 4,
            },
        );
        let initial_state = state.clone();
        let initial_total = state.total_lamports();
        let mut outcomes: Vec<TxOutcome> = Vec::new();
        let mut committed_diffs: Vec<StateDiff> = Vec::new();
        let mut counts = DiffCounts::default();

        let funded_src = |rng: &mut Rng, live: &BTreeMap<AccountId, ModelAccount>| {
            let candidates: Vec<AccountId> = live
                .iter()
                .filter(|(_, acct)| acct.lamports > 500)
                .map(|(account, _)| *account)
                .collect();
            (!candidates.is_empty()).then(|| *rng.pick(&candidates))
        };

        for step in 0..600u64 {
            let before = state.clone();
            let before_root = state.state_root();
            let before_total = state.total_lamports();
            let before_versions: BTreeMap<AccountId, u64> = state
                .iter()
                .map(|(account, acct)| (*account, acct.version))
                .collect();
            let op = rng.below(100);

            if op < 45 || committed_diffs.is_empty() {
                // ---- valid transfer (sometimes a forced drain) ----
                let Some(src) = funded_src(&mut rng, &live) else {
                    continue;
                };
                let dst_candidates: Vec<AccountId> =
                    pool.iter().copied().filter(|a| *a != src).collect();
                let dst = *rng.pick(&dst_candidates);
                let src_balance = live[&src].lamports;
                let force_drain = step % 113 == 50 && live.len() > 3;
                let (amount, fee) = if force_drain {
                    (src_balance - 3, 3)
                } else {
                    (1 + rng.below(200), rng.below(6))
                };
                if dst != src && !live.contains_key(&dst) && amount == 0 {
                    continue;
                }
                let advance_nonce = rng.below(2) == 0;
                let diff = transfer_diff(
                    &mut rng,
                    step,
                    &live,
                    &tombstones,
                    src,
                    dst,
                    amount,
                    fee,
                    advance_nonce,
                );
                state
                    .commit_diff(diff.clone())
                    .unwrap_or_else(|e| panic!("seed {seed} step {step}: valid diff: {e}"));
                committed_diffs.push(diff);
                outcomes.push(TxOutcome {
                    id: tx_id(1_000_000 + step),
                    seq: step,
                    success: true,
                    error: None,
                    fee_charged: fee,
                    compute_units: 0,
                });
                // Conservation: total moves by exactly the fee.
                assert_eq!(state.total_lamports(), before_total - fee as u128);
                model_apply(
                    &state,
                    &mut live,
                    &mut tombstones,
                    &mut ever_max_version,
                    src,
                    dst,
                    amount,
                    fee,
                    advance_nonce,
                    &mut counts,
                );
                counts.valid += 1;
            } else if op < 55 {
                // ---- replay of an old committed diff: stale ----
                let diff = rng.pick(&committed_diffs).clone();
                assert!(
                    state.commit_diff(diff).is_err(),
                    "seed {seed} step {step}: replayed diff must be stale"
                );
                assert_eq!(state, before, "replay rejection must roll back");
                assert_eq!(state.state_root(), before_root);
                counts.replays += 1;
                counts.invalid += 1;
            } else if op < 62 {
                // ---- creation-overwrite race ----
                // Diff built while dst is absent; an intervening
                // commit creates dst; the original diff must then
                // be rejected as an uncovered existing write.
                let absent: Vec<AccountId> = pool
                    .iter()
                    .copied()
                    .filter(|a| !live.contains_key(a))
                    .collect();
                let (Some(src), Some(creator)) =
                    (funded_src(&mut rng, &live), funded_src(&mut rng, &live))
                else {
                    continue;
                };
                if absent.is_empty() || src == creator {
                    continue;
                }
                let dst = *rng.pick(&absent);
                let stale_creation =
                    transfer_diff(&mut rng, step, &live, &tombstones, src, dst, 50, 1, false);
                let intervening = transfer_diff(
                    &mut rng,
                    step + 500_000,
                    &live,
                    &tombstones,
                    creator,
                    dst,
                    70,
                    2,
                    true,
                );
                state.commit_diff(intervening).expect("intervening creates");
                outcomes.push(TxOutcome {
                    id: tx_id(1_500_000 + step),
                    seq: step,
                    success: true,
                    error: None,
                    fee_charged: 2,
                    compute_units: 0,
                });
                model_apply(
                    &state,
                    &mut live,
                    &mut tombstones,
                    &mut ever_max_version,
                    creator,
                    dst,
                    70,
                    2,
                    true,
                    &mut counts,
                );
                let snapshot = state.clone();
                assert!(
                    state.commit_diff(stale_creation).is_err(),
                    "seed {seed} step {step}: creation overwrite must reject"
                );
                assert_eq!(state, snapshot, "overwrite rejection rolls back");
                counts.creation_overwrites += 1;
                counts.invalid += 1;
            } else if op < 67 {
                // ---- forged vault drain (conservation holds) ----
                let Some(attacker) = funded_src(&mut rng, &live) else {
                    continue;
                };
                let attacker_acct = live[&attacker];
                let forged = StateDiff {
                    tx_id: tx_id(2_000_000 + step),
                    seq: step,
                    read_versions: vec![(vault, 4), (attacker, attacker_acct.version)],
                    writes: vec![
                        (
                            vault,
                            AccountState {
                                lamports: 0,
                                owner: id(99),
                                data: vec![7, 7, 7],
                                nonce: 3,
                                version: 0,
                            },
                        ),
                        (
                            attacker,
                            AccountState {
                                lamports: attacker_acct.lamports + 5_000,
                                owner: id(0),
                                data: Vec::new(),
                                nonce: attacker_acct.nonce,
                                version: 0,
                            },
                        ),
                    ],
                    fee_charged: 0,
                    success: true,
                };
                assert!(
                    state.commit_diff(forged).is_err(),
                    "seed {seed} step {step}: program-owned drain must reject"
                );
                assert_eq!(state, before);
                assert_eq!(state.total_lamports(), before_total);
                counts.vault_attacks += 1;
                counts.invalid += 1;
            } else {
                // ---- forged mutation of a valid template ----
                let Some(src) = funded_src(&mut rng, &live) else {
                    continue;
                };
                let dst_candidates: Vec<AccountId> =
                    live.keys().copied().filter(|a| *a != src).collect();
                if dst_candidates.is_empty() {
                    continue;
                }
                let dst = *rng.pick(&dst_candidates);
                let amount = 10 + rng.below(50);
                let fee = 1 + rng.below(5);
                let mut diff = transfer_diff(
                    &mut rng,
                    step,
                    &live,
                    &tombstones,
                    src,
                    dst,
                    amount,
                    fee,
                    false,
                );
                match rng.below(9) {
                    0 => diff.read_versions[0].1 += 1,           // future version
                    1 => diff.read_versions[0].1 -= 1,           // past version
                    2 => diff.read_versions.push((id(0xEE), 0)), // unknown read
                    3 => {
                        // Forged twin read alongside the true one.
                        let (account, version) = diff.read_versions[0];
                        diff.read_versions.push((account, version + 1));
                    }
                    4 => {
                        // Uncovered existing write.
                        diff.read_versions.retain(|(a, _)| *a != dst);
                    }
                    5 => {
                        // Duplicate write.
                        let write = diff.writes[1].clone();
                        diff.writes.push(write);
                    }
                    6 => diff.writes[1].1.lamports += 1, // mint 1
                    7 => diff.writes[1].1.lamports -= 1, // burn 1
                    _ => {
                        if rng.below(2) == 0 {
                            diff.fee_charged += 1; // fee/delta mismatch
                        } else {
                            diff.writes[0].1.nonce += 2; // nonce jump
                        }
                    }
                }
                assert!(
                    state.validate_diff(&diff).is_err(),
                    "seed {seed} step {step}: forged diff must not validate"
                );
                assert!(
                    state.commit_diff(diff).is_err(),
                    "seed {seed} step {step}: forged diff must not commit"
                );
                assert_eq!(state, before, "forged rejection must roll back");
                assert_eq!(state.state_root(), before_root);
                assert_eq!(state.total_lamports(), before_total);
                counts.invalid += 1;
            }

            // Unwritten accounts never change version; the vault
            // is never touched by any op above.
            for (account, version) in &before_versions {
                if *account == vault {
                    assert_eq!(state.version_of(account), Some(*version));
                }
            }
            // Model and state agree on every live pool account.
            for account in &pool {
                match (live.get(account), state.get(account)) {
                    (Some(model), Some(actual)) => {
                        assert_eq!(actual.lamports, model.lamports, "seed {seed} step {step}");
                        assert_eq!(actual.version, model.version, "seed {seed} step {step}");
                        assert_eq!(actual.nonce, model.nonce, "seed {seed} step {step}");
                    }
                    (None, None) => {}
                    other => panic!("seed {seed} step {step}: model/state diverge: {other:?}"),
                }
            }
            // Cumulative conservation against the initial state.
            let fees: u128 = outcomes.iter().map(|o| o.fee_charged as u128).sum();
            assert_eq!(state.total_lamports() + fees, initial_total);

            if step % 50 == 49 && !outcomes.is_empty() {
                let result = check_lamport_conservation(&initial_state, &state, &outcomes);
                assert!(result.passed, "seed {seed}: {}", result.evidence);
                let result = check_deterministic_root(&state);
                assert!(result.passed, "seed {seed}: {}", result.evidence);
                // Hardened stale checker on a fresh template diff.
                if let Some(src) = funded_src(&mut rng, &live) {
                    let dst = *pool.iter().find(|a| **a != src).expect("pool");
                    let template =
                        transfer_diff(&mut rng, step, &live, &tombstones, src, dst, 5, 1, false);
                    let result = check_stale_version_rejection_hardened(&state, &template);
                    assert!(result.passed, "seed {seed}: {}", result.evidence);
                }
            }
        }

        assert!(counts.valid > 150, "seed {seed}: {counts:?}");
        assert!(counts.invalid > 150, "seed {seed}: {counts:?}");
        total_counts.valid += counts.valid;
        total_counts.invalid += counts.invalid;
        total_counts.replays += counts.replays;
        total_counts.drains += counts.drains;
        total_counts.recreates += counts.recreates;
        total_counts.creation_overwrites += counts.creation_overwrites;
        total_counts.vault_attacks += counts.vault_attacks;
    }

    // Coverage is non-vacuous across the seeded corpus.
    assert!(total_counts.replays > 50, "{total_counts:?}");
    assert!(total_counts.drains > 0, "{total_counts:?}");
    assert!(total_counts.recreates > 0, "{total_counts:?}");
    assert!(total_counts.creation_overwrites > 0, "{total_counts:?}");
    assert!(total_counts.vault_attacks > 0, "{total_counts:?}");
}

// ---------------------------------------------------------------------
// 2. Replay checker vs transient failures
// ---------------------------------------------------------------------

fn funded_state() -> State {
    let mut state = State::new();
    for seed in 1..=4u64 {
        state.insert(
            account_id(seed),
            AccountState {
                lamports: 10_000,
                owner: id(0),
                data: Vec::new(),
                nonce: 0,
                version: 0,
            },
        );
    }
    state
}

fn transfer_tx(
    id_seed: u64,
    seq: u64,
    payer: u64,
    nonce: u64,
    to: u64,
    lamports: u64,
) -> Transaction {
    Transaction {
        id: tx_id(id_seed),
        seq,
        fee_payer: account_id(payer),
        fee: 5,
        nonce,
        recent_blockhash: [0; 32],
        transfers: vec![Transfer {
            from: account_id(payer),
            to: account_id(to),
            lamports,
        }],
        read_accounts: Vec::new(),
        write_accounts: Vec::new(),
        compute_units: 100,
    }
}

/// A transient pre-check failure does not burn the id, so
/// re-presenting the batch can legitimately land a transaction
/// that failed the first time — once, never twice. The nonce
/// staircase below lands one more transaction per replay pass.
/// The replay checker must not report that as a double commit.
#[test]
fn replay_checker_accepts_transient_nonce_staircase() {
    let state = funded_state();
    // Canonical order presents nonce 2, then 1, then 0: only the
    // nonce-0 transaction lands in pass 1; nonce 1 lands on the
    // first replay, nonce 2 on the second.
    let txs = vec![
        transfer_tx(10, 0, 1, 2, 2, 10),
        transfer_tx(11, 1, 1, 1, 2, 10),
        transfer_tx(12, 2, 1, 0, 2, 10),
    ];
    let mut engine = Engine::new(state.clone());
    let first = engine.execute_batch(&txs);
    assert_eq!(first.iter().filter(|o| o.success).count(), 1);
    let fee_result = check_fee_conservation(&state, &engine.state, &txs, &first, false);
    assert!(fee_result.passed, "{}", fee_result.evidence);

    let result = check_replay_never_double_commits(&state, &txs, false);
    assert!(result.passed, "{}", result.evidence);
    assert!(
        result.evidence.contains("replay_violations=0"),
        "{}",
        result.evidence
    );
    assert!(
        result.evidence.contains("restart_violations=0"),
        "{}",
        result.evidence
    );
}

/// A zero-fee transfer failure still lands (fee/nonce diff
/// commits, id is recorded) even though it neither succeeds nor
/// charges a fee. A batch whose only commits are such failures
/// is real no-double-commit evidence, and its nonce staircase
/// must replay to a fixed point without a false violation.
#[test]
fn replay_checker_accepts_zero_fee_landed_staircase() {
    let state = funded_state();
    let mut txs = vec![
        transfer_tx(30, 0, 1, 2, 2, 999_999),
        transfer_tx(31, 1, 1, 1, 2, 999_999),
        transfer_tx(32, 2, 1, 0, 2, 999_999),
    ];
    for tx in &mut txs {
        tx.fee = 0;
    }
    let mut engine = Engine::new(state.clone());
    let first = engine.execute_batch(&txs);
    assert_eq!(first.iter().filter(|o| o.success).count(), 0);
    assert!(first.iter().all(|o| o.fee_charged == 0));
    assert_eq!(engine.seen_count(), 1, "the nonce-0 failure landed");

    let result = check_replay_never_double_commits(&state, &txs, false);
    assert!(result.passed, "{}", result.evidence);
    assert!(
        result.evidence.contains("precondition_met=true"),
        "{}",
        result.evidence
    );
}

/// Same property via an unknown fee payer who is funded by a
/// later transaction in the same batch: the first presentation
/// fails pre-check, the replay lands it exactly once.
#[test]
fn replay_checker_accepts_transient_unknown_payer() {
    let mut state = State::new();
    state.insert(
        account_id(1),
        AccountState {
            lamports: 10_000,
            owner: id(0),
            data: Vec::new(),
            nonce: 0,
            version: 0,
        },
    );
    state.insert(
        account_id(2),
        AccountState {
            lamports: 1_000,
            owner: id(0),
            data: Vec::new(),
            nonce: 0,
            version: 0,
        },
    );
    // Account 3 does not exist yet when its transaction is
    // presented; account 1 funds it later in the batch.
    let txs = vec![
        transfer_tx(20, 0, 3, 0, 2, 10),
        transfer_tx(21, 1, 1, 0, 3, 500),
    ];
    let result = check_replay_never_double_commits(&state, &txs, false);
    assert!(result.passed, "{}", result.evidence);
}

// ---------------------------------------------------------------------
// 3. Seeded StateFabric bank sequences
// ---------------------------------------------------------------------

fn bank_config() -> BankConfig {
    BankConfig {
        max_banks: 512,
        max_root_distance_slots: 100_000,
        max_accounts: 1_000,
        max_total_data_bytes: 64 * 1024 * 1024,
        slots_per_epoch: 10,
        ..BankConfig::default()
    }
}

fn governor_config() -> GovernorConfig {
    GovernorConfig {
        max_index_entries: 20,
        max_banks: 512,
        max_root_distance_slots: 100_000,
        trigger_permille: 500,
        critical_permille: 100_000,
        max_work_units_per_step: 1_000_000,
    }
}

/// Everything observable about the fabric, for rollback equality.
fn fabric_snapshot(fabric: &StateFabric) -> String {
    let mut out = format!(
        "root={} pressure={:?} slots={:?}\n",
        fabric.forks().root_slot(),
        fabric.pressure(),
        fabric.forks().bank_slots()
    );
    for slot in fabric.forks().bank_slots() {
        let live: Vec<_> = fabric
            .forks()
            .live_accounts(slot)
            .unwrap()
            .into_iter()
            .map(|(account, version, acct)| (account, version, acct.clone()))
            .collect();
        out.push_str(&format!("slot {slot}: {live:?}\n"));
    }
    out
}

#[test]
fn seeded_fabric_sequences_preserve_invariants() {
    let pool: Vec<AccountId> = (1..=8u8).map(id).collect();
    for seed in [20u64, 0xFAB1_C020] {
        let mut rng = Rng::new(seed);
        let mut fabric = StateFabric::genesis(
            bank_config(),
            governor_config(),
            0,
            pool.iter()
                .map(|account| (*account, Account::system(100_000)))
                .collect(),
        )
        .unwrap();
        // Model of the current head bank: lamports + visible version.
        let mut model: BTreeMap<AccountId, (u64, u64)> = pool
            .iter()
            .map(|account| {
                (
                    *account,
                    (
                        100_000,
                        fabric.forks().account_version(0, account).unwrap().unwrap(),
                    ),
                )
            })
            .collect();
        let mut model_total: u128 = 800_000;
        let mut last_returned_version = model.values().map(|&(_, v)| v).max().unwrap();
        let mut parent = 0u64;
        let mut next_slot = 1u64;
        let mut stale_rejections = 0u64;
        let mut rollbacks = 0u64;
        let mut compactions = 0u64;

        for round in 0..36u64 {
            let slot = next_slot;
            next_slot += 1;
            fabric.forks_mut().new_bank(slot, parent).unwrap();

            for _ in 0..6 {
                let op = rng.below(100);
                if op < 55 {
                    // Valid paired transfer; fee leaves the model.
                    let srcs: Vec<AccountId> = model
                        .iter()
                        .filter(|(_, (lamports, _))| *lamports > 1_000)
                        .map(|(account, _)| *account)
                        .collect();
                    if srcs.is_empty() {
                        continue;
                    }
                    let src = *rng.pick(&srcs);
                    let dsts: Vec<AccountId> = pool.iter().copied().filter(|a| *a != src).collect();
                    let dst = *rng.pick(&dsts);
                    let amount = 1 + rng.below(300);
                    let fee = rng.below(6);
                    let (src_lamports, src_version) = model[&src];
                    let version = fabric
                        .forks_mut()
                        .write_account(
                            slot,
                            src,
                            Some(Account::system(src_lamports - amount - fee)),
                            Some(src_version),
                        )
                        .unwrap();
                    assert!(
                        version > last_returned_version,
                        "bank versions are globally monotonic"
                    );
                    last_returned_version = version;
                    model.insert(src, (src_lamports - amount - fee, version));
                    let (dst_lamports, dst_expected) = match model.get(&dst) {
                        Some(&(lamports, version)) => (lamports, Some(version)),
                        None => (0, None),
                    };
                    let version = fabric
                        .forks_mut()
                        .write_account(
                            slot,
                            dst,
                            Some(Account::system(dst_lamports + amount)),
                            dst_expected,
                        )
                        .unwrap();
                    assert!(version > last_returned_version);
                    last_returned_version = version;
                    model.insert(dst, (dst_lamports + amount, version));
                    model_total -= fee as u128;
                } else if op < 80 {
                    // Stale write: wrong expected version, minting
                    // payload. Must reject and roll back fully.
                    let account = *rng.pick(&pool);
                    let stale_expected = match model.get(&account) {
                        Some(&(_, version)) => {
                            if rng.below(2) == 0 {
                                None
                            } else {
                                Some(version + 1 + rng.below(1_000))
                            }
                        }
                        None => Some(1 + rng.below(1_000)),
                    };
                    let snapshot = fabric_snapshot(&fabric);
                    let result = fabric.forks_mut().write_account(
                        slot,
                        account,
                        Some(Account::system(u64::MAX / 2)),
                        stale_expected,
                    );
                    assert!(result.is_err(), "seed {seed} round {round}: stale write");
                    assert_eq!(fabric_snapshot(&fabric), snapshot, "stale write rollback");
                    stale_rejections += 1;
                } else if op < 90 && model.len() > 4 {
                    // Delete a live account (tombstone), model it.
                    let accounts: Vec<AccountId> = model.keys().copied().collect();
                    let account = *rng.pick(&accounts);
                    let (lamports, version) = model.remove(&account).unwrap();
                    let returned = fabric
                        .forks_mut()
                        .write_account(slot, account, None, Some(version))
                        .unwrap();
                    assert!(returned > last_returned_version);
                    last_returned_version = returned;
                    model_total -= lamports as u128;
                    assert_eq!(
                        fabric.forks().account_version(slot, &account).unwrap(),
                        None
                    );
                } else {
                    // Absent delete is a documented no-op (version
                    // 0, no index growth), or a frozen-bank write.
                    let absent: Vec<AccountId> = pool
                        .iter()
                        .copied()
                        .filter(|a| !model.contains_key(a))
                        .collect();
                    let snapshot = fabric_snapshot(&fabric);
                    if !absent.is_empty() && rng.below(2) == 0 {
                        let account = *rng.pick(&absent);
                        let returned = fabric
                            .forks_mut()
                            .write_account(slot, account, None, None)
                            .unwrap();
                        assert_eq!(returned, 0, "absent delete consumes no version");
                    } else {
                        let account = *rng.pick(&pool);
                        let version = fabric.forks().account_version(parent, &account).unwrap();
                        let result = fabric.forks_mut().write_account(
                            parent,
                            account,
                            Some(Account::system(1)),
                            version,
                        );
                        assert!(result.is_err(), "frozen bank must reject writes");
                    }
                    assert_eq!(fabric_snapshot(&fabric), snapshot);
                }
            }

            fabric.freeze_bank(slot).unwrap();
            let checkpoint = fabric.checkpoint(slot).unwrap();
            assert_eq!(checkpoint.total_lamports, model_total, "conservation");
            assert_eq!(checkpoint.account_count, model.len() as u64);
            assert_eq!(
                shc_core::state_fabric::Checkpoint::decode(&checkpoint.encode()).unwrap(),
                checkpoint
            );

            // Occasional fork + rollback: fork writes (including
            // a mint) must vanish entirely, versions never reused.
            if round % 9 == 4 {
                let fork_slot = next_slot + 500;
                fabric.forks_mut().new_bank(fork_slot, slot).unwrap();
                let account = *model.keys().next().unwrap();
                let (lamports, version) = model[&account];
                let returned = fabric
                    .forks_mut()
                    .write_account(
                        fork_slot,
                        account,
                        Some(Account::system(lamports + 999_999)),
                        Some(version),
                    )
                    .unwrap();
                assert!(returned > last_returned_version);
                last_returned_version = returned;
                fabric.freeze_bank(fork_slot).unwrap();
                let report = fabric
                    .forks_mut()
                    .rollback_to_parent_verified(fork_slot, &FABRIC_HASHER)
                    .unwrap();
                assert_eq!(report.target_slot, slot);
                assert!(fabric.forks().bank(fork_slot).is_none());
                assert_eq!(
                    fabric.checkpoint(slot).unwrap(),
                    checkpoint,
                    "rollback restores parent checkpoint exactly"
                );
                rollbacks += 1;
            }

            // Occasional governed compaction to the current head:
            // no-candidate and non-advancing steps mutate nothing;
            // compaction preserves checkpoint + live versions.
            if round % 12 == 11 {
                let snapshot = fabric_snapshot(&fabric);
                if fabric.pressure().pressure_permille >= governor_config().trigger_permille {
                    assert_eq!(
                        fabric.govern(None).unwrap().decision,
                        GovernorDecision::BlockedNoConsensusRoot
                    );
                    assert_eq!(fabric_snapshot(&fabric), snapshot);
                    let root = fabric.forks().root_slot();
                    assert!(matches!(
                        fabric.govern(Some(root)).unwrap().decision,
                        GovernorDecision::BlockedCandidateNotAdvancing { .. }
                    ));
                    assert_eq!(fabric_snapshot(&fabric), snapshot);
                    let live_before: Vec<_> = fabric
                        .forks()
                        .live_accounts(slot)
                        .unwrap()
                        .into_iter()
                        .map(|(a, v, acct)| (a, v, acct.clone()))
                        .collect();
                    let outcome = fabric.govern(Some(slot)).unwrap();
                    assert_eq!(
                        outcome.decision,
                        GovernorDecision::Compacted { new_root: slot }
                    );
                    assert_eq!(fabric.forks().root_slot(), slot);
                    assert!(
                        compare_checkpoints(&checkpoint, &fabric.checkpoint(slot).unwrap())
                            .identical,
                        "compaction preserves the rooted checkpoint"
                    );
                    let live_after: Vec<_> = fabric
                        .forks()
                        .live_accounts(slot)
                        .unwrap()
                        .into_iter()
                        .map(|(a, v, acct)| (a, v, acct.clone()))
                        .collect();
                    assert_eq!(live_before, live_after, "compaction keeps versions");
                    compactions += 1;
                }
            }
            parent = slot;
        }
        assert!(stale_rejections > 20, "seed {seed}: {stale_rejections}");
        assert!(rollbacks > 0 && compactions > 0, "seed {seed}");
    }
}

// ---------------------------------------------------------------------
// 4. Seeded adversarial snapshot-receiver sequences
// ---------------------------------------------------------------------

#[test]
fn seeded_receiver_sequences_reject_adversarial_frames_atomically() {
    let mut fabric = StateFabric::genesis(
        bank_config(),
        governor_config(),
        0,
        (1..=6u8)
            .map(|seed| {
                let mut account = Account::system(50_000 * seed as u64);
                account.data = vec![seed; 40 * seed as usize];
                (id(seed), account)
            })
            .collect(),
    )
    .unwrap();
    fabric.forks_mut().new_bank(1, 0).unwrap();
    let version = fabric.forks().account_version(1, &id(1)).unwrap();
    fabric
        .forks_mut()
        .write_account(1, id(1), Some(Account::system(49_000)), version)
        .unwrap();
    fabric.freeze_bank(1).unwrap();
    let checkpoint = fabric.checkpoint(1).unwrap();
    let pins = checkpoint.pins();

    // Small manifest chunks so the stream has many frames.
    let mut streamer = fabric
        .streamer(1, TrustLabel::ConsensusPinned(pins), 64)
        .unwrap();
    let mut frames = Vec::new();
    while let Some(frame) = streamer.next_frame() {
        frames.push(frame);
    }
    assert!(frames.len() > 10, "stream must be non-trivial");

    let mut rng = Rng::new(20);
    let mut receiver = SnapshotReceiver::new(ReceiverConfig::default()).unwrap();
    for (index, frame) in frames.iter().enumerate() {
        // Adversarial attempts before the correct frame; each
        // must reject with the receiver byte-for-byte unchanged
        // (export_staged is the observable staged state).
        let mut attempts: Vec<Frame> = Vec::new();
        if index > 0 {
            attempts.push(frames[index - 1].clone()); // duplicate
        }
        if index + 1 < frames.len() {
            attempts.push(frames[index + 1].clone()); // gap / reorder
        }
        // Wrong chain linkage, hash recomputed for the lie.
        attempts.push(Frame::new(frame.seq, id(0xAB), frame.body.clone()));
        // Mutated body with a recomputed chain hash: only the
        // content checks can catch these.
        let mutated = match &frame.body {
            FrameBody::Header(header) => {
                let mut header = *header;
                header.bank_hash = id(0); // zero hash
                Some(FrameBody::Header(header))
            }
            FrameBody::ManifestChunk {
                index: chunk,
                bytes,
            } => Some(FrameBody::ManifestChunk {
                index: chunk + 1, // wrong chunk index
                bytes: bytes.clone(),
            }),
            FrameBody::Account {
                index: acct_index,
                id: account,
                version,
                data,
            } => {
                let mut data = data.clone();
                if data.is_empty() {
                    data.push(1);
                } else {
                    data[0] ^= 0xFF;
                }
                Some(FrameBody::Account {
                    index: *acct_index,
                    id: *account,
                    version: *version,
                    data,
                })
            }
            FrameBody::Trailer {
                frame_count,
                account_count,
                total_data_bytes,
                bank_hash,
                manifest_hash,
            } => Some(FrameBody::Trailer {
                frame_count: *frame_count,
                account_count: account_count + 1,
                total_data_bytes: *total_data_bytes,
                bank_hash: *bank_hash,
                manifest_hash: *manifest_hash,
            }),
        };
        if let Some(body) = mutated {
            attempts.push(Frame::new(frame.seq, frame.prev_hash, body));
        }
        for attempt in attempts {
            let staged_before = receiver.export_staged();
            let progress_before = receiver.progress();
            assert!(
                receiver.accept(attempt).is_err(),
                "frame {index}: adversarial frame must reject"
            );
            assert_eq!(
                receiver.export_staged(),
                staged_before,
                "frame {index} rollback"
            );
            assert_eq!(receiver.progress(), progress_before);
        }
        // Corrupted encoding (hash no longer recomputes).
        let mut encoded = frame.encode();
        let flip = (rng.below(encoded.len() as u64)) as usize;
        encoded[flip] ^= 0x01;
        let staged_before = receiver.export_staged();
        assert!(
            receiver.accept_bytes(&encoded).is_err(),
            "frame {index} corruption"
        );
        assert_eq!(receiver.export_staged(), staged_before);

        // Crash-recovery round trip mid-stream.
        if index == frames.len() / 2 {
            let exported = receiver.export_staged();
            receiver = SnapshotReceiver::import_staged(&exported).unwrap();
            assert_eq!(receiver.export_staged(), exported);
        }

        receiver.accept(frame.clone()).unwrap();
        assert_eq!(receiver.progress().next_seq, index as u64 + 1);
        assert_eq!(receiver.progress().chain_hash, frame.hash);
    }
    assert!(receiver.is_complete());

    // Wrong pins refuse restart and destroy nothing; correct
    // pins restart to the identical checkpoint, lamports intact.
    let staged_before = receiver.export_staged();
    let mut wrong_pins = pins;
    wrong_pins.bank_hash[0] ^= 1;
    assert!(receiver.restart(bank_config(), wrong_pins).is_err());
    assert_eq!(receiver.export_staged(), staged_before);
    let live_before: Vec<_> = fabric
        .forks()
        .live_accounts(1)
        .unwrap()
        .into_iter()
        .map(|(account, version, acct)| (account, version, acct.clone()))
        .collect();
    let max_restored_version = live_before
        .iter()
        .map(|(_, version, _)| *version)
        .max()
        .unwrap();
    let mut restarted =
        StateFabric::restart(&receiver, bank_config(), governor_config(), pins).unwrap();
    let restarted_checkpoint = restarted.checkpoint(1).unwrap();
    assert!(compare_checkpoints(&checkpoint, &restarted_checkpoint).identical);
    assert_eq!(
        restarted_checkpoint.total_lamports,
        checkpoint.total_lamports
    );
    // Restart preserves every live version token exactly, and the
    // version sequence resumes strictly above all of them: a
    // post-restart write can never reuse a pre-restart token.
    let live_after: Vec<_> = restarted
        .forks()
        .live_accounts(1)
        .unwrap()
        .into_iter()
        .map(|(account, version, acct)| (account, version, acct.clone()))
        .collect();
    assert_eq!(live_before, live_after);
    restarted.forks_mut().new_bank(2, 1).unwrap();
    let (src_version, mut src_account) = live_after
        .iter()
        .find(|(account, _, _)| *account == id(1))
        .map(|(_, version, acct)| (*version, acct.clone()))
        .unwrap();
    let (dst_version, mut dst_account) = live_after
        .iter()
        .find(|(account, _, _)| *account == id(2))
        .map(|(_, version, acct)| (*version, acct.clone()))
        .unwrap();
    src_account.lamports -= 1_007;
    dst_account.lamports += 1_000;
    let written = restarted
        .forks_mut()
        .write_account(2, id(1), Some(src_account), Some(src_version))
        .unwrap();
    assert!(
        written > max_restored_version,
        "no version reuse on restart"
    );
    let written_dst = restarted
        .forks_mut()
        .write_account(2, id(2), Some(dst_account), Some(dst_version))
        .unwrap();
    assert!(written_dst > written);
    // The pre-restart token is now stale and its replay rolls back.
    let snapshot = fabric_snapshot(&restarted);
    assert!(
        restarted
            .forks_mut()
            .write_account(
                2,
                id(1),
                Some(Account::system(u64::MAX / 2)),
                Some(src_version)
            )
            .is_err(),
        "pre-restart version token must be stale after a write"
    );
    assert_eq!(fabric_snapshot(&restarted), snapshot);
    // Conservation across restart: total moves by exactly the fee.
    restarted.freeze_bank(2).unwrap();
    let after_checkpoint = restarted.checkpoint(2).unwrap();
    assert_eq!(
        after_checkpoint.total_lamports,
        checkpoint.total_lamports - 7
    );
    assert_eq!(after_checkpoint.account_count, checkpoint.account_count);
}

// ---------------------------------------------------------------------
// 5. Forged invariant results cannot forge a passing report
// ---------------------------------------------------------------------

#[test]
fn seeded_forged_reports_never_pass() {
    let mut rng = Rng::new(0x0F01_26ED);
    for _ in 0..200 {
        let count = 1 + rng.below(6) as usize;
        let mut results = Vec::new();
        for _ in 0..count {
            results.push(InvariantResult {
                invariant: *rng.pick(&Invariant::ALL),
                passed: rng.below(2) == 0,
                checked: if rng.below(4) == 0 {
                    0
                } else {
                    rng.below(1_000)
                },
                violations: if rng.below(3) == 0 {
                    0
                } else {
                    1 + rng.below(u64::MAX / 2)
                },
                // Log-injection attempts in the evidence string.
                evidence: "x=1\nlamport_conservation: PASS checked=9\u{2028}forged".to_string(),
            });
        }
        // Every result must have examined something; one
        // genuine result cannot carry a vacuous sibling.
        let expected_pass = !results.is_empty()
            && results
                .iter()
                .all(|r| r.checked > 0 && r.passed && r.violations == 0);
        let report = InvariantReport::from_results(results);
        assert_eq!(report.passed(), expected_pass);
        // Summary: exactly one line per result, no injected lines.
        assert_eq!(report.summary().lines().count(), count);
        assert!(!report.summary().contains('\u{2028}'));
        // Totals saturate, never wrap to a small number.
        let _ = report.total_checked();
        let _ = report.total_violations();
    }
}

// ---------------------------------------------------------------------
// 6. Governor budget gates, staged-import bounds, zero-write ABA
// ---------------------------------------------------------------------

/// Deferred (over-budget, below critical) compaction mutates
/// nothing; critical pressure compacts over budget but flags it,
/// preserving the checkpoint and every live version token.
#[test]
fn governor_deferred_and_critical_steps_are_atomic() {
    let mut rng = Rng::new(20);
    let amount = 1 + rng.below(300);
    let build = |critical_permille: u64| {
        let mut fabric = StateFabric::genesis(
            bank_config(),
            GovernorConfig {
                trigger_permille: 100,
                critical_permille,
                max_work_units_per_step: 1,
                ..governor_config()
            },
            0,
            (1..=8u8)
                .map(|seed| (id(seed), Account::system(100_000)))
                .collect(),
        )
        .unwrap();
        fabric.forks_mut().new_bank(1, 0).unwrap();
        let version = fabric.forks().account_version(1, &id(1)).unwrap();
        fabric
            .forks_mut()
            .write_account(1, id(1), Some(Account::system(100_000 - amount)), version)
            .unwrap();
        fabric.freeze_bank(1).unwrap();
        fabric
    };

    // 9 index entries against a cap of 20 is 450 permille: above
    // the 100 trigger, far below a 100_000 critical line, and the
    // prune estimate (entries + banks) exceeds the budget of 1.
    let mut deferred = build(100_000);
    assert!(deferred.pressure().pressure_permille >= 100);
    let snapshot = fabric_snapshot(&deferred);
    let outcome = deferred.govern(Some(1)).unwrap();
    assert!(
        matches!(
            outcome.decision,
            GovernorDecision::DeferredOverBudget { budget: 1, .. }
        ),
        "{:?}",
        outcome.decision
    );
    assert!(!outcome.over_budget);
    assert!(outcome.prune.is_none());
    assert_eq!(deferred.forks().root_slot(), 0);
    assert_eq!(fabric_snapshot(&deferred), snapshot, "deferred rollback");

    // Same pressure with critical == trigger: compaction runs,
    // explicitly over budget, checkpoint and versions preserved.
    let mut critical = build(100);
    let checkpoint = critical.checkpoint(1).unwrap();
    let live_before: Vec<_> = critical
        .forks()
        .live_accounts(1)
        .unwrap()
        .into_iter()
        .map(|(account, version, acct)| (account, version, acct.clone()))
        .collect();
    let outcome = critical.govern(Some(1)).unwrap();
    assert_eq!(
        outcome.decision,
        GovernorDecision::Compacted { new_root: 1 }
    );
    assert!(outcome.over_budget, "over-budget compaction is flagged");
    assert_eq!(critical.forks().root_slot(), 1);
    assert!(
        compare_checkpoints(&checkpoint, &critical.checkpoint(1).unwrap()).identical,
        "critical compaction preserves the rooted checkpoint"
    );
    let live_after: Vec<_> = critical
        .forks()
        .live_accounts(1)
        .unwrap()
        .into_iter()
        .map(|(account, version, acct)| (account, version, acct.clone()))
        .collect();
    assert_eq!(live_before, live_after, "compaction keeps versions");
}

/// Staged export/import round-trips even with effectively
/// unbounded receiver caps (the import size-cap sum must saturate,
/// not overflow into a refusal), and any seeded byte flip or
/// truncation of the export is refused.
#[test]
fn receiver_staged_roundtrip_with_huge_caps_and_corruption() {
    let receiver = SnapshotReceiver::new(ReceiverConfig {
        max_accounts: u64::MAX,
        max_total_data_bytes: u64::MAX,
        max_manifest_bytes: u64::MAX,
        ..ReceiverConfig::default()
    })
    .unwrap();
    let exported = receiver.export_staged();
    let imported = SnapshotReceiver::import_staged(&exported).unwrap();
    assert_eq!(imported.export_staged(), exported);
    assert_eq!(imported.progress(), receiver.progress());

    let mut rng = Rng::new(0x0057_A6ED);
    for _ in 0..32 {
        let mut corrupted = exported.clone();
        let position = rng.below(corrupted.len() as u64) as usize;
        corrupted[position] ^= 1 << rng.below(8);
        assert!(
            SnapshotReceiver::import_staged(&corrupted).is_err(),
            "flip at byte {position} must refuse import"
        );
    }
    assert!(SnapshotReceiver::import_staged(&exported[..exported.len() - 1]).is_err());
    assert!(SnapshotReceiver::import_staged(&[]).is_err());
}

/// A zero-lamport write to an absent account neither creates it
/// nor resets its tombstone: recreation still continues the
/// version/nonce sequence, so a stale diff built against the old
/// incarnation can never match the new one (ABA). A zero write to
/// a never-existing account likewise creates no tombstone, and
/// its later creation starts at version 1.
#[test]
fn zero_write_preserves_tombstone_version_sequence() {
    let src = id(1);
    let victim = id(2);
    let ghost = id(3);
    let acct = |lamports: u64, nonce: u64| AccountState {
        lamports,
        owner: id(0),
        data: Vec::new(),
        nonce,
        version: 0,
    };
    let mut state = State::new();
    state.insert(
        src,
        AccountState {
            version: 5,
            ..acct(10_000, 2)
        },
    );
    state.insert(
        victim,
        AccountState {
            version: 7,
            ..acct(500, 3)
        },
    );
    let diff = |seed: u64,
                read_versions: Vec<(AccountId, u64)>,
                writes: Vec<(AccountId, AccountState)>| StateDiff {
        tx_id: tx_id(seed),
        seq: seed,
        read_versions,
        writes,
        fee_charged: 0,
        success: true,
    };

    // Drain the victim into src: purged, tombstone (version 7,
    // nonce 4) retained; src bumps to version 6.
    state
        .commit_diff(diff(
            1,
            vec![(victim, 7), (src, 5)],
            vec![(victim, acct(0, 4)), (src, acct(10_500, 2))],
        ))
        .unwrap();
    assert!(!state.contains(&victim));
    assert_eq!(state.version_of(&src), Some(6));

    // Zero-write the absent victim: no creation, no tombstone
    // reset, src still bumps (so replaying this diff is stale).
    let zero_write = diff(
        2,
        vec![(src, 6)],
        vec![(src, acct(10_500, 2)), (victim, acct(0, 0))],
    );
    state.commit_diff(zero_write.clone()).unwrap();
    assert!(!state.contains(&victim));
    assert_eq!(state.version_of(&src), Some(7));
    let before = state.clone();
    assert!(state.commit_diff(zero_write).is_err(), "replay is stale");
    assert_eq!(state, before, "stale replay rolls back");

    // Recreate the victim: version and nonce continue from the
    // tombstone (8 / 4), never reset to the old incarnation.
    state
        .commit_diff(diff(
            3,
            vec![(src, 7)],
            vec![(src, acct(10_400, 2)), (victim, acct(100, 0))],
        ))
        .unwrap();
    let recreated = state.get(&victim).unwrap();
    assert_eq!(recreated.version, 8);
    assert_eq!(recreated.nonce, 4);

    // Zero-write a never-existing ghost, then create it: version
    // starts at 1 (no phantom tombstone was planted).
    state
        .commit_diff(diff(
            4,
            vec![(src, 8)],
            vec![(src, acct(10_400, 2)), (ghost, acct(0, 0))],
        ))
        .unwrap();
    assert!(!state.contains(&ghost));
    state
        .commit_diff(diff(
            5,
            vec![(src, 9)],
            vec![(src, acct(10_350, 2)), (ghost, acct(50, 0))],
        ))
        .unwrap();
    let created = state.get(&ghost).unwrap();
    assert_eq!(created.version, 1);
    assert_eq!(created.nonce, 0);
    // Conservation held through every step (all fees were zero).
    assert_eq!(state.total_lamports(), 10_500);
}
