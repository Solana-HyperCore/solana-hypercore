#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Adversarial tests for the Phase 1 core, through the public API only.
//!
//! These tests encode the semantics stated in CONTRACT.md: duplicate and
//! nonce replay rejection, fee charging bounds, checked overflow, atomic
//! transfers, stale state-diff rejection, strict canonical decoding,
//! scheduler determinism, and parallel execution equal to the sequential
//! reference under an adversarial mix. They assert no behaviour that the
//! contract does not specify (for example, whether a pre-fee rejection
//! consumes a transaction id is deliberately not asserted).

use shc_core::encode::{decode_transaction, encode_transaction};
use shc_core::exec::{Engine, execute_one};
use shc_core::greedy::plan_greedy;
use shc_core::metadata::derive_metadata;
use shc_core::scheduler::{dependencies, plan_implicit};
use shc_core::state::{AccountState, State, StateDiff};
use shc_core::types::{Transaction, Transfer, TxError, TxOutcome, account_id, tx_id};

// ---------- helpers ----------

fn account(lamports: u64) -> AccountState {
    AccountState {
        lamports,
        owner: [0u8; 32],
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
}

/// State with `(seed, lamports)` accounts inserted.
fn state_with(entries: &[(u64, u64)]) -> State {
    let mut state = State::new();
    for &(seed, lamports) in entries {
        state.insert(account_id(seed), account(lamports));
    }
    state
}

/// Transaction with fee 1 and the given `(from_seed, to_seed, lamports)`
/// transfers. Tests override the fee with `with_fee` where needed.
fn make_tx(
    id_seed: u64,
    seq: u64,
    payer_seed: u64,
    nonce: u64,
    transfers: &[(u64, u64, u64)],
) -> Transaction {
    Transaction {
        id: tx_id(id_seed),
        seq,
        fee_payer: account_id(payer_seed),
        fee: 1,
        nonce,
        recent_blockhash: [7u8; 32],
        transfers: transfers
            .iter()
            .map(|&(from, to, lamports)| Transfer {
                from: account_id(from),
                to: account_id(to),
                lamports,
            })
            .collect(),
        read_accounts: Vec::new(),
        write_accounts: Vec::new(),
        compute_units: 100,
    }
}

fn with_fee(mut tx: Transaction, fee: u64) -> Transaction {
    tx.fee = fee;
    tx
}

fn balance(state: &State, seed: u64) -> u64 {
    state
        .get(&account_id(seed))
        .unwrap_or_else(|| panic!("account seed {seed} must exist"))
        .lamports
}

fn nonce_of(state: &State, seed: u64) -> u64 {
    state
        .get(&account_id(seed))
        .unwrap_or_else(|| panic!("account seed {seed} must exist"))
        .nonce
}

type OutcomeKey = ([u8; 32], u64, bool, Option<TxError>, u64, u64);

#[allow(clippy::clone_on_copy)] // contract guarantees Clone, not Copy
fn outcome_key(outcome: &TxOutcome) -> OutcomeKey {
    (
        outcome.id,
        outcome.seq,
        outcome.success,
        outcome.error.clone(),
        outcome.fee_charged,
        outcome.compute_units,
    )
}

fn outcome_keys(outcomes: &[TxOutcome]) -> Vec<OutcomeKey> {
    outcomes.iter().map(outcome_key).collect()
}

fn total_fees(outcomes: &[TxOutcome]) -> u128 {
    outcomes.iter().map(|o| u128::from(o.fee_charged)).sum()
}

fn assert_tx_eq(a: &Transaction, b: &Transaction) {
    assert_eq!(a.id, b.id);
    assert_eq!(a.seq, b.seq);
    assert_eq!(a.fee_payer, b.fee_payer);
    assert_eq!(a.fee, b.fee);
    assert_eq!(a.nonce, b.nonce);
    assert_eq!(a.recent_blockhash, b.recent_blockhash);
    assert_eq!(a.transfers.len(), b.transfers.len());
    for (x, y) in a.transfers.iter().zip(b.transfers.iter()) {
        assert_eq!(x.from, y.from);
        assert_eq!(x.to, y.to);
        assert_eq!(x.lamports, y.lamports);
    }
    assert_eq!(a.read_accounts, b.read_accounts);
    assert_eq!(a.write_accounts, b.write_accounts);
    assert_eq!(a.compute_units, b.compute_units);
}

// ---------- duplicates ----------

#[test]
fn duplicate_flood_in_one_batch_charges_and_credits_once() {
    let state = state_with(&[(1, 10_000), (2, 0)]);
    let tx = make_tx(500, 0, 1, 0, &[(1, 2, 100)]);
    // A flood of identical copies, each with its own seq slot.
    let batch: Vec<Transaction> = (0..100u64)
        .map(|seq| {
            let mut copy = tx.clone();
            copy.seq = seq;
            copy
        })
        .collect();

    let mut engine = Engine::new(state);
    let outcomes = engine.execute_batch(&batch);

    assert_eq!(outcomes.len(), 100);
    assert_eq!(outcomes.iter().filter(|o| o.success).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| o.error == Some(TxError::Duplicate))
            .count(),
        99
    );
    assert_eq!(total_fees(&outcomes), 1, "fee must be charged exactly once");
    assert_eq!(balance(&engine.state, 2), 100, "credited exactly once");
    assert_eq!(balance(&engine.state, 1), 10_000 - 1 - 100);
    assert_eq!(nonce_of(&engine.state, 1), 1);
    assert_eq!(engine.seen_count(), 1);
}

#[test]
fn duplicate_across_batches_and_with_changed_content_is_rejected() {
    let state = state_with(&[(1, 10_000), (2, 0)]);
    let mut engine = Engine::new(state);

    let first = make_tx(500, 0, 1, 0, &[(1, 2, 100)]);
    let outcomes = engine.execute_batch(std::slice::from_ref(&first));
    assert!(outcomes[0].success);

    // Same id, larger amount, next nonce: still a duplicate, never applied.
    let changed = make_tx(500, 1, 1, 1, &[(1, 2, 9_999)]);
    let outcomes = engine.execute_batch(&[changed]);
    assert!(!outcomes[0].success);
    assert_eq!(outcomes[0].error, Some(TxError::Duplicate));
    assert_eq!(outcomes[0].fee_charged, 0);
    assert_eq!(balance(&engine.state, 2), 100);
    assert_eq!(balance(&engine.state, 1), 10_000 - 1 - 100);
    assert_eq!(nonce_of(&engine.state, 1), 1, "duplicate consumes no nonce");
}

// ---------- hot account flood ----------

#[test]
fn hot_account_flood_non_hot_still_commit() {
    const HOT: u64 = 999;
    const HOT_TXS: u64 = 40;
    const NON_HOT_TXS: u64 = 20;

    let mut entries: Vec<(u64, u64)> = vec![(HOT, 0)];
    for i in 0..HOT_TXS {
        entries.push((100 + i, 1_000));
    }
    for i in 0..NON_HOT_TXS {
        entries.push((200 + i, 1_000));
        entries.push((300 + i, 0));
    }
    let initial = state_with(&entries);

    // Interleave: hot transfers on even seq, independent transfers on odd.
    let mut txs: Vec<Transaction> = Vec::new();
    let mut seq = 0u64;
    for i in 0..NON_HOT_TXS {
        txs.push(make_tx(1_000 + i, seq, 100 + i, 0, &[(100 + i, HOT, 10)]));
        seq += 1;
        txs.push(make_tx(
            2_000 + i,
            seq,
            200 + i,
            0,
            &[(200 + i, 300 + i, 5)],
        ));
        seq += 1;
    }
    for i in NON_HOT_TXS..HOT_TXS {
        txs.push(make_tx(1_000 + i, seq, 100 + i, 0, &[(100 + i, HOT, 10)]));
        seq += 1;
    }

    // Scheduler: no wave may contain two writers of the hot account, every
    // transaction appears exactly once, and non-hot work is not pushed
    // behind the whole hot queue.
    let meta = derive_metadata(&txs);
    let plan = plan_implicit(&meta);
    let mut flattened = plan.order.clone();
    flattened.sort_unstable();
    assert_eq!(flattened, (0..txs.len()).collect::<Vec<_>>());
    let hot_indices: Vec<usize> = txs
        .iter()
        .enumerate()
        .filter(|(_, tx)| tx.transfers.iter().any(|t| t.to == account_id(HOT)))
        .map(|(i, _)| i)
        .collect();
    for wave in &plan.waves {
        let hot_in_wave = wave.iter().filter(|i| hot_indices.contains(i)).count();
        assert!(hot_in_wave <= 1, "wave {wave:?} has two hot writers");
    }
    assert!(
        plan.waves[0].len() > 1,
        "first wave must admit non-hot work alongside the first hot tx"
    );

    // Sequential and parallel execution: everything commits.
    let mut sequential = Engine::new(initial.clone());
    let seq_outcomes = sequential.execute_batch(&txs);
    assert!(seq_outcomes.iter().all(|o| o.success));
    assert_eq!(balance(&sequential.state, HOT), HOT_TXS * 10);
    for i in 0..NON_HOT_TXS {
        assert_eq!(balance(&sequential.state, 300 + i), 5);
    }

    let mut parallel = Engine::new(initial);
    let par_outcomes = parallel.execute_parallel(&txs, 4);
    assert!(par_outcomes.iter().all(|o| o.success));
    assert_eq!(outcome_keys(&par_outcomes), outcome_keys(&seq_outcomes));
    assert_eq!(parallel.state.state_root(), sequential.state.state_root());
}

// ---------- nonce replay ----------

#[test]
fn invalid_nonce_replay_after_success() {
    let state = state_with(&[(1, 10_000), (2, 0)]);
    let mut engine = Engine::new(state);

    let outcomes = engine.execute_batch(&[make_tx(1, 0, 1, 0, &[(1, 2, 100)])]);
    assert!(outcomes[0].success);

    // New id, replayed nonce 0: rejected, no fee, nothing moves.
    let outcomes = engine.execute_batch(&[make_tx(2, 1, 1, 0, &[(1, 2, 100)])]);
    assert!(!outcomes[0].success);
    assert_eq!(
        outcomes[0].error,
        Some(TxError::InvalidNonce {
            expected: 1,
            got: 0
        })
    );
    assert_eq!(outcomes[0].fee_charged, 0);
    assert_eq!(balance(&engine.state, 2), 100);
    assert_eq!(balance(&engine.state, 1), 10_000 - 1 - 100);

    // The correct next nonce still works.
    let outcomes = engine.execute_batch(&[make_tx(3, 2, 1, 1, &[(1, 2, 100)])]);
    assert!(outcomes[0].success);
    assert_eq!(balance(&engine.state, 2), 200);
}

#[test]
fn nonce_gap_rejected_then_correct_nonce_succeeds() {
    let state = state_with(&[(1, 10_000), (2, 0)]);
    let mut engine = Engine::new(state);

    let outcomes = engine.execute_batch(&[make_tx(1, 0, 1, 5, &[(1, 2, 100)])]);
    assert_eq!(
        outcomes[0].error,
        Some(TxError::InvalidNonce {
            expected: 0,
            got: 5
        })
    );
    assert_eq!(outcomes[0].fee_charged, 0);
    assert_eq!(balance(&engine.state, 1), 10_000);
    assert_eq!(
        nonce_of(&engine.state, 1),
        0,
        "gap attempt consumes nothing"
    );

    let outcomes = engine.execute_batch(&[make_tx(2, 1, 1, 0, &[(1, 2, 100)])]);
    assert!(outcomes[0].success);
    assert_eq!(balance(&engine.state, 2), 100);
}

#[test]
fn nonce_consumed_by_failed_transfer_blocks_replay() {
    let state = state_with(&[(1, 1_000), (2, 0)]);
    let mut engine = Engine::new(state);

    // Transfer fails (insufficient funds) but fee and nonce are consumed.
    let outcomes = engine.execute_batch(&[make_tx(1, 0, 1, 0, &[(1, 2, 5_000)])]);
    assert_eq!(outcomes[0].error, Some(TxError::InsufficientFunds));
    assert_eq!(outcomes[0].fee_charged, 1);
    assert_eq!(nonce_of(&engine.state, 1), 1);
    assert_eq!(balance(&engine.state, 2), 0);

    // Replaying nonce 0 with an affordable amount is still a replay.
    let outcomes = engine.execute_batch(&[make_tx(2, 1, 1, 0, &[(1, 2, 10)])]);
    assert_eq!(
        outcomes[0].error,
        Some(TxError::InvalidNonce {
            expected: 1,
            got: 0
        })
    );
    assert_eq!(balance(&engine.state, 2), 0);

    let outcomes = engine.execute_batch(&[make_tx(3, 2, 1, 1, &[(1, 2, 10)])]);
    assert!(outcomes[0].success);
    assert_eq!(balance(&engine.state, 2), 10);
}

// ---------- fee bounds ----------

#[test]
fn fee_drain_by_repeated_failing_transfers_is_bounded_by_balance() {
    // Balance 1000, fee 100, transfer always unaffordable. Exactly ten
    // fees can be taken; after that the payer cannot pay the fee and no
    // further charge or transfer may happen. The balance never underflows
    // and total fees never exceed the starting balance.
    let state = state_with(&[(1, 1_000), (2, 0)]);
    let initial_total = state.total_lamports();
    let mut engine = Engine::new(state);

    let batch: Vec<Transaction> = (0..12u64)
        .map(|i| with_fee(make_tx(100 + i, i, 1, i, &[(1, 2, 5_000)]), 100))
        .collect();
    let outcomes = engine.execute_batch(&batch);

    for outcome in &outcomes[..10] {
        assert_eq!(outcome.error, Some(TxError::InsufficientFunds));
        assert_eq!(outcome.fee_charged, 100);
    }
    // Drained to zero by the tenth fee: payer is purged, so
    // later attempts see an unknown fee payer and charge nothing.
    assert_eq!(outcomes[10].error, Some(TxError::UnknownFeePayer));
    assert_eq!(outcomes[10].fee_charged, 0);
    assert_eq!(outcomes[11].error, Some(TxError::UnknownFeePayer));
    assert_eq!(outcomes[11].fee_charged, 0);

    assert_eq!(total_fees(&outcomes), 1_000);
    assert!(engine.state.get(&account_id(1)).is_none(), "payer purged");
    assert_eq!(balance(&engine.state, 2), 0, "no transfer ever applied");
    assert_eq!(
        engine.state.total_lamports(),
        initial_total - total_fees(&outcomes),
        "lamports are conserved except for charged fees"
    );
}

#[test]
fn fee_equal_to_balance_leaves_nothing_for_transfer() {
    let state = state_with(&[(1, 100), (2, 0)]);
    let mut engine = Engine::new(state);

    let tx = with_fee(make_tx(1, 0, 1, 0, &[(1, 2, 1)]), 100);
    let outcomes = engine.execute_batch(&[tx]);
    assert_eq!(outcomes[0].error, Some(TxError::InsufficientFunds));
    assert_eq!(outcomes[0].fee_charged, 100);
    assert!(engine.state.get(&account_id(1)).is_none(), "payer purged");
    assert_eq!(balance(&engine.state, 2), 0);
}

#[test]
fn insufficient_for_fee_applies_no_transfer_and_charges_nothing() {
    let state = state_with(&[(1, 50), (2, 0)]);
    let mut engine = Engine::new(state);

    let tx = with_fee(make_tx(1, 0, 1, 0, &[(1, 2, 1)]), 100);
    let outcomes = engine.execute_batch(&[tx]);
    assert_eq!(outcomes[0].error, Some(TxError::InsufficientForFee));
    assert_eq!(outcomes[0].fee_charged, 0);
    assert_eq!(balance(&engine.state, 1), 50);
    assert_eq!(balance(&engine.state, 2), 0);
    assert_eq!(nonce_of(&engine.state, 1), 0, "nonce not consumed");

    // A corrected fee with the same nonce succeeds.
    let tx = with_fee(make_tx(2, 1, 1, 0, &[(1, 2, 1)]), 10);
    let outcomes = engine.execute_batch(&[tx]);
    assert!(outcomes[0].success);
    assert_eq!(balance(&engine.state, 1), 50 - 10 - 1);
    assert_eq!(balance(&engine.state, 2), 1);
}

#[test]
fn unknown_fee_payer_charges_nothing_and_moves_nothing() {
    let state = state_with(&[(2, 0)]);
    let mut engine = Engine::new(state);

    let outcomes = engine.execute_batch(&[make_tx(1, 0, 99, 0, &[(99, 2, 1)])]);
    assert_eq!(outcomes[0].error, Some(TxError::UnknownFeePayer));
    assert_eq!(outcomes[0].fee_charged, 0);
    assert_eq!(balance(&engine.state, 2), 0);
    assert!(!engine.state.contains(&account_id(99)));
}

// ---------- overflow, zero, self, unknown accounts ----------

#[test]
fn overflow_recipient_rejected_atomically() {
    let state = state_with(&[(1, 10_000), (2, u64::MAX - 10)]);
    let mut engine = Engine::new(state);

    let outcomes = engine.execute_batch(&[make_tx(1, 0, 1, 0, &[(1, 2, 100)])]);
    assert_eq!(outcomes[0].error, Some(TxError::Overflow));
    assert_eq!(outcomes[0].fee_charged, 1);
    assert_eq!(balance(&engine.state, 2), u64::MAX - 10, "no wraparound");
    assert_eq!(balance(&engine.state, 1), 10_000 - 1, "only the fee left");
    assert_eq!(nonce_of(&engine.state, 1), 1);
}

#[test]
fn cumulative_transfers_overflow_and_insufficient_are_atomic() {
    // Each transfer fits alone; together they overflow the recipient.
    let state = state_with(&[(1, 10_000), (2, u64::MAX - 150)]);
    let mut engine = Engine::new(state);
    let outcomes = engine.execute_batch(&[make_tx(1, 0, 1, 0, &[(1, 2, 100), (1, 2, 100)])]);
    assert_eq!(outcomes[0].error, Some(TxError::Overflow));
    assert_eq!(balance(&engine.state, 2), u64::MAX - 150, "neither applied");
    assert_eq!(balance(&engine.state, 1), 10_000 - 1);

    // Each transfer fits alone; together they exceed the sender.
    let state = state_with(&[(1, 1_000), (2, 0), (3, 0)]);
    let mut engine = Engine::new(state);
    let outcomes = engine.execute_batch(&[make_tx(1, 0, 1, 0, &[(1, 2, 600), (1, 3, 600)])]);
    assert_eq!(outcomes[0].error, Some(TxError::InsufficientFunds));
    assert_eq!(balance(&engine.state, 2), 0, "first transfer not applied");
    assert_eq!(balance(&engine.state, 3), 0);
    assert_eq!(balance(&engine.state, 1), 1_000 - 1);
}

#[test]
fn zero_amount_and_self_transfer_rejected_fee_only() {
    let state = state_with(&[(1, 1_000), (2, 0), (3, 0)]);
    let mut engine = Engine::new(state);

    let outcomes = engine.execute_batch(&[make_tx(1, 0, 1, 0, &[(1, 2, 0)])]);
    assert_eq!(outcomes[0].error, Some(TxError::ZeroAmount));
    assert_eq!(outcomes[0].fee_charged, 1);
    assert_eq!(balance(&engine.state, 1), 999);
    assert_eq!(balance(&engine.state, 2), 0);

    let outcomes = engine.execute_batch(&[make_tx(2, 1, 1, 1, &[(1, 1, 10)])]);
    assert_eq!(outcomes[0].error, Some(TxError::SelfTransfer));
    assert_eq!(outcomes[0].fee_charged, 1);
    assert_eq!(balance(&engine.state, 1), 998);

    // A zero transfer poisons the whole atomic set: the valid first
    // transfer must not be applied.
    let outcomes = engine.execute_batch(&[make_tx(3, 2, 1, 2, &[(1, 2, 100), (1, 3, 0)])]);
    assert_eq!(outcomes[0].error, Some(TxError::ZeroAmount));
    assert_eq!(balance(&engine.state, 2), 0, "atomic: nothing applied");
    assert_eq!(balance(&engine.state, 3), 0);
    assert_eq!(balance(&engine.state, 1), 997);
    assert_eq!(nonce_of(&engine.state, 1), 3);
}

#[test]
fn unknown_sender_rejected_new_recipient_created() {
    let state = state_with(&[(1, 1_000), (2, 0)]);
    let mut engine = Engine::new(state);

    // Sender account 42 does not exist: rejected, fee only.
    let outcomes = engine.execute_batch(&[make_tx(1, 0, 1, 0, &[(42, 2, 10)])]);
    assert_eq!(outcomes[0].error, Some(TxError::UnknownAccount));
    assert_eq!(outcomes[0].fee_charged, 1);
    assert_eq!(balance(&engine.state, 2), 0);
    assert!(!engine.state.contains(&account_id(42)));

    // Recipient account 60 does not exist: created by the transfer.
    let outcomes = engine.execute_batch(&[make_tx(2, 1, 1, 1, &[(1, 60, 250)])]);
    assert!(outcomes[0].success);
    let created = engine
        .state
        .get(&account_id(60))
        .expect("recipient must be created");
    assert_eq!(created.lamports, 250);
    assert_eq!(created.owner, [0u8; 32]);
    assert_eq!(
        engine.state.version_of(&account_id(60)),
        Some(1),
        "new accounts start at version 1 on commit"
    );
    assert_eq!(balance(&engine.state, 1), 1_000 - 1 - 1 - 250);
}

// ---------- execute_one pre-fee rejections ----------

#[test]
fn execute_one_pre_fee_rejections_produce_no_diff_and_do_not_mutate() {
    let state = state_with(&[(1, 50), (2, 0)]);
    let root_before = state.state_root();

    let cases: Vec<(Transaction, bool, TxError)> = vec![
        (make_tx(1, 0, 1, 0, &[(1, 2, 1)]), true, TxError::Duplicate),
        (
            make_tx(2, 0, 99, 0, &[(99, 2, 1)]),
            false,
            TxError::UnknownFeePayer,
        ),
        (
            make_tx(3, 0, 1, 7, &[(1, 2, 1)]),
            false,
            TxError::InvalidNonce {
                expected: 0,
                got: 7,
            },
        ),
        (
            with_fee(make_tx(4, 0, 1, 0, &[(1, 2, 1)]), 100),
            false,
            TxError::InsufficientForFee,
        ),
    ];
    for (tx, seen, expected) in cases {
        let (diff, outcome) = execute_one(&tx, &state, seen);
        assert!(diff.is_none(), "{expected:?} must produce no diff");
        assert!(!outcome.success);
        assert_eq!(outcome.error, Some(expected));
        assert_eq!(outcome.fee_charged, 0);
    }
    assert_eq!(state.state_root(), root_before, "execute_one never mutates");

    // A successful execute_one also leaves the input state untouched; the
    // change exists only inside the returned diff until commit.
    let tx = make_tx(5, 0, 1, 0, &[(1, 2, 10)]);
    let (diff, outcome) = execute_one(&tx, &state, false);
    assert!(outcome.success);
    assert!(diff.is_some());
    assert_eq!(state.state_root(), root_before);
    assert_eq!(balance(&state, 2), 0);
}

// ---------- stale and forged diffs ----------

#[test]
fn stale_diff_second_commit_rejected_no_double_credit() {
    let mut state = state_with(&[(1, 1_000), (2, 0)]);
    let version_before = state.version_of(&account_id(2)).unwrap();

    let tx = make_tx(1, 0, 1, 0, &[(1, 2, 100)]);
    let (diff, outcome) = execute_one(&tx, &state, false);
    assert!(outcome.success);
    let diff = diff.expect("success must produce a diff");

    state
        .commit_diff(diff.clone())
        .expect("first commit must succeed");
    assert_eq!(balance(&state, 2), 100);
    assert_eq!(
        state.version_of(&account_id(2)),
        Some(version_before + 1),
        "commit bumps each written version by exactly one"
    );

    // Committing the same diff again is stale: rejected, no double credit.
    let root_before = state.state_root();
    assert!(state.validate_diff(&diff).is_err());
    assert!(state.commit_diff(diff).is_err());
    assert_eq!(balance(&state, 2), 100);
    assert_eq!(
        state.state_root(),
        root_before,
        "failed commit changes nothing"
    );
}

#[test]
fn stale_diff_after_intervening_commit_rejected() {
    let state = state_with(&[(1, 1_000), (2, 0)]);

    // Diff computed against the starting state...
    let old_tx = make_tx(1, 0, 1, 0, &[(1, 2, 100)]);
    let (old_diff, outcome) = execute_one(&old_tx, &state, false);
    assert!(outcome.success);
    let old_diff = old_diff.expect("success must produce a diff");

    // ...then a different transaction commits first, moving the versions.
    let mut engine = Engine::new(state);
    let outcomes = engine.execute_batch(&[make_tx(2, 1, 1, 0, &[(1, 2, 50)])]);
    assert!(outcomes[0].success);
    assert_eq!(balance(&engine.state, 2), 50);

    let root_before = engine.state.state_root();
    assert!(engine.state.validate_diff(&old_diff).is_err());
    assert!(engine.state.commit_diff(old_diff).is_err());
    assert_eq!(balance(&engine.state, 2), 50, "stale credit never lands");
    assert_eq!(engine.state.state_root(), root_before);
}

#[test]
fn forged_diff_with_wrong_read_version_rejected() {
    let mut state = state_with(&[(1, 1_000), (2, 0)]);
    let root_before = state.state_root();
    let real_version = state.version_of(&account_id(1)).unwrap();

    let forged_writes = vec![(account_id(2), account(999_999))];

    // Read version that does not match current state.
    let forged = StateDiff {
        tx_id: tx_id(999),
        seq: 99,
        read_versions: vec![(account_id(1), real_version + 999)],
        writes: forged_writes.clone(),
        fee_charged: 0,
        success: true,
    };
    assert!(state.validate_diff(&forged).is_err());
    assert!(state.commit_diff(forged).is_err());

    // Read version for an account that does not exist.
    let forged = StateDiff {
        tx_id: tx_id(998),
        seq: 99,
        read_versions: vec![(account_id(77), 0)],
        writes: forged_writes,
        fee_charged: 0,
        success: true,
    };
    assert!(state.validate_diff(&forged).is_err());
    assert!(state.commit_diff(forged).is_err());

    assert_eq!(balance(&state, 2), 0, "forged balance never lands");
    assert_eq!(state.state_root(), root_before);
}

// ---------- encoding ----------

fn sample_tx() -> Transaction {
    let mut tx = make_tx(42, 3, 1, 2, &[(1, 2, 100), (1, 3, 50)]);
    tx.read_accounts = vec![account_id(9), account_id(10)];
    tx.write_accounts = vec![account_id(11)];
    tx
}

#[test]
fn encode_round_trip_edge_values() {
    let mut tx = sample_tx();
    tx.seq = u64::MAX;
    tx.fee = u64::MAX;
    tx.nonce = u64::MAX;
    tx.compute_units = u64::MAX;
    tx.transfers = vec![Transfer {
        from: account_id(1),
        to: account_id(2),
        lamports: u64::MAX,
    }];
    tx.read_accounts = (0..100u64).map(account_id).collect();
    let decoded = decode_transaction(&encode_transaction(&tx)).expect("round trip");
    assert_tx_eq(&decoded, &tx);

    // Empty transfers and empty account lists also round-trip.
    let tx = make_tx(7, 0, 1, 0, &[]);
    let decoded = decode_transaction(&encode_transaction(&tx)).expect("round trip");
    assert_tx_eq(&decoded, &tx);
}

#[test]
fn malformed_encode_bytes_rejected() {
    let encoded = encode_transaction(&sample_tx());
    assert!(!encoded.is_empty());

    // Empty input.
    assert!(decode_transaction(&[]).is_err());

    // Every proper prefix is truncated and must be rejected.
    for len in 0..encoded.len() {
        assert!(
            decode_transaction(&encoded[..len]).is_err(),
            "prefix of length {len} must be rejected"
        );
    }

    // Trailing bytes of any kind must be rejected.
    for extra in [&[0u8][..], &[0xffu8][..], &encoded[..]] {
        let mut with_trailing = encoded.clone();
        with_trailing.extend_from_slice(extra);
        assert!(decode_transaction(&with_trailing).is_err());
    }

    // Oversize garbage must be rejected, not panic or allocate without bound.
    assert!(decode_transaction(&vec![0xffu8; 1 << 20]).is_err());
    assert!(decode_transaction(&vec![0u8; 1 << 20]).is_err());
}

#[test]
fn mutated_encode_bytes_never_panic_and_are_canonical_if_accepted() {
    let encoded = encode_transaction(&sample_tx());
    for pos in 0..encoded.len() {
        for value in [0u8, 1, 0xff, encoded[pos] ^ 0xff] {
            if value == encoded[pos] {
                continue;
            }
            let mut mutated = encoded.clone();
            mutated[pos] = value;
            // Must return, never panic. If a mutation is still a valid
            // transaction, canonical encoding must reproduce it exactly;
            // accepting a non-canonical form would break that equality.
            if let Ok(decoded) = decode_transaction(&mutated) {
                assert_eq!(
                    encode_transaction(&decoded),
                    mutated,
                    "accepted bytes at pos {pos} must be canonical"
                );
            }
        }
    }
}

// ---------- scheduler ----------

/// Adversarial mix shared by the scheduler and parallel-equivalence tests.
/// Nonces are correct in seq order; the mix contains a duplicate, zero and
/// self transfers, insufficient funds, recipient overflow, an unknown fee
/// payer, a nonce gap, account creation, and hot-account contention.
fn adversarial_mix() -> (State, Vec<Transaction>) {
    let state = state_with(&[
        (1, 10_000),
        (2, 10_000),
        (3, 500),
        (4, u64::MAX - 1_000),
        (5, 10_000),
        (6, 10_000),
        (7, 10_000),
        (8, 10_000),
        (50, 100), // hot account
    ]);
    let duplicate = make_tx(10, 0, 1, 0, &[(1, 50, 100)]);
    let mut duplicate_copy = duplicate.clone();
    duplicate_copy.seq = 2;
    let txs = vec![
        duplicate,                                        // 0 hot, ok
        make_tx(11, 1, 2, 0, &[(2, 50, 100)]),            // 1 hot, ok
        duplicate_copy,                                   // 2 duplicate id
        make_tx(13, 3, 1, 1, &[(1, 2, 0)]),               // 3 zero amount
        make_tx(14, 4, 1, 2, &[(1, 1, 10)]),              // 4 self transfer
        make_tx(15, 5, 3, 0, &[(3, 50, 10_000)]),         // 5 insufficient funds
        make_tx(16, 6, 3, 1, &[(3, 2, 100)]),             // 6 ok
        make_tx(17, 7, 1, 3, &[(1, 4, 2_000)]),           // 7 recipient overflow
        make_tx(18, 8, 99, 0, &[(99, 2, 1)]),             // 8 unknown fee payer
        make_tx(19, 9, 2, 5, &[(2, 50, 1)]),              // 9 nonce gap
        make_tx(20, 10, 2, 1, &[(2, 60, 777)]),           // 10 creates account 60
        make_tx(21, 11, 5, 0, &[(5, 50, 100)]),           // 11 hot, ok
        make_tx(22, 12, 6, 0, &[(6, 7, 100)]),            // 12 ok
        make_tx(23, 13, 7, 0, &[(7, 8, 100)]),            // 13 ok
        make_tx(24, 14, 8, 0, &[(8, 9, 100)]),            // 14 creates account 9
        make_tx(25, 15, 1, 4, &[(1, 2, 10), (1, 3, 10)]), // 15 ok
    ];
    (state, txs)
}

#[test]
fn scheduler_determinism_repeated_runs() {
    let (_state, txs) = adversarial_mix();
    let meta = derive_metadata(&txs);

    let first_plan = plan_implicit(&meta);
    let first_deps = dependencies(&meta);
    let first_greedy = plan_greedy(&meta, 4);
    for _ in 0..50 {
        let plan = plan_implicit(&meta);
        assert_eq!(plan.order, first_plan.order);
        assert_eq!(plan.waves, first_plan.waves);
        assert_eq!(plan.critical_path, first_plan.critical_path);
        assert_eq!(plan.total_compute, first_plan.total_compute);
        assert_eq!(dependencies(&meta), first_deps);
        let greedy = plan_greedy(&meta, 4);
        assert_eq!(greedy.order, first_greedy.order);
        assert_eq!(greedy.waves, first_greedy.waves);
    }

    // Wave validity: every transaction exactly once, order is the waves
    // flattened, dependencies sit in strictly earlier waves, and no wave
    // contains a conflicting pair.
    let mut flattened = first_plan.order.clone();
    flattened.sort_unstable();
    assert_eq!(flattened, (0..txs.len()).collect::<Vec<_>>());
    let wave_of: Vec<usize> = {
        let mut wave_of = vec![usize::MAX; txs.len()];
        for (wave_index, wave) in first_plan.waves.iter().enumerate() {
            for &index in wave {
                wave_of[index] = wave_index;
            }
        }
        wave_of
    };
    let waves_flattened: Vec<usize> = first_plan.waves.iter().flatten().copied().collect();
    assert_eq!(first_plan.order, waves_flattened);
    for (index, deps) in first_deps.iter().enumerate() {
        for &dep in deps {
            assert!(
                wave_of[dep] < wave_of[index],
                "dependency {dep} must be in an earlier wave than {index}"
            );
        }
    }
    for wave in &first_plan.waves {
        for &a in wave {
            for &b in wave {
                if a >= b {
                    continue;
                }
                let a_writes_conflict = meta[a]
                    .writes
                    .iter()
                    .any(|w| meta[b].reads.contains(w) || meta[b].writes.contains(w));
                let b_writes_conflict = meta[b]
                    .writes
                    .iter()
                    .any(|w| meta[a].reads.contains(w) || meta[a].writes.contains(w));
                assert!(
                    !a_writes_conflict && !b_writes_conflict,
                    "conflicting transactions {a} and {b} share a wave"
                );
            }
        }
    }
}

#[test]
fn read_write_conflicts_respect_seq_order_read_read_does_not() {
    // Reader of account 2 first, writer of account 2 second.
    let mut reader = make_tx(1, 0, 1, 0, &[(1, 3, 1)]);
    reader.read_accounts = vec![account_id(2)];
    let writer = make_tx(2, 1, 2, 0, &[(2, 4, 1)]);
    let meta = derive_metadata(&[reader, writer]);
    let deps = dependencies(&meta);
    assert!(deps[0].is_empty());
    assert_eq!(deps[1], vec![0], "writer must wait for the earlier reader");
    let plan = plan_implicit(&meta);
    assert_eq!(plan.order, vec![0, 1]);
    assert_eq!(plan.waves.len(), 2);

    // Writer first, reader second: the reader must wait.
    let writer = make_tx(3, 0, 2, 0, &[(2, 4, 1)]);
    let mut reader = make_tx(4, 1, 1, 0, &[(1, 3, 1)]);
    reader.read_accounts = vec![account_id(2)];
    let meta = derive_metadata(&[writer, reader]);
    let deps = dependencies(&meta);
    assert_eq!(deps[1], vec![0], "reader must wait for the earlier writer");

    // Two readers of the same account do not conflict.
    let mut reader_a = make_tx(5, 0, 1, 0, &[(1, 3, 1)]);
    reader_a.read_accounts = vec![account_id(2)];
    let mut reader_b = make_tx(6, 1, 4, 0, &[(4, 5, 1)]);
    reader_b.read_accounts = vec![account_id(2)];
    let meta = derive_metadata(&[reader_a, reader_b]);
    let deps = dependencies(&meta);
    assert!(deps[0].is_empty() && deps[1].is_empty());
    let plan = plan_implicit(&meta);
    assert_eq!(plan.waves.len(), 1, "read-read shares a wave");
}

// ---------- parallel equals sequential ----------

#[test]
fn parallel_equals_sequential_under_adversarial_mix() {
    let (initial, txs) = adversarial_mix();
    let initial_total = initial.total_lamports();

    let mut sequential = Engine::new(initial.clone());
    let seq_outcomes = sequential.execute_batch(&txs);
    let expected_success: Vec<bool> = vec![
        true, true, false, false, false, false, true, false, false, false, true, true, true, true,
        true, true,
    ];
    assert_eq!(
        seq_outcomes.iter().map(|o| o.success).collect::<Vec<_>>(),
        expected_success
    );
    assert_eq!(
        seq_outcomes.iter().map(|o| o.seq).collect::<Vec<_>>(),
        (0..txs.len() as u64).collect::<Vec<_>>(),
        "outcomes are reported in canonical seq order"
    );
    // Fees are charged for every transaction except the duplicate, the
    // unknown fee payer, and the nonce gap: 13 fees of 1.
    assert_eq!(total_fees(&seq_outcomes), 13);
    assert_eq!(
        sequential.state.total_lamports(),
        initial_total - 13,
        "conservation except fees under the adversarial mix"
    );
    assert_eq!(balance(&sequential.state, 60), 777, "account created");
    assert_eq!(
        balance(&sequential.state, 50),
        100 + 300,
        "three hot credits"
    );

    for workers in [1usize, 2, 4, 8] {
        let mut parallel = Engine::new(initial.clone());
        let par_outcomes = parallel.execute_parallel(&txs, workers);
        assert_eq!(
            outcome_keys(&par_outcomes),
            outcome_keys(&seq_outcomes),
            "workers={workers}: outcomes must equal the sequential reference"
        );
        assert_eq!(
            parallel.state.state_root(),
            sequential.state.state_root(),
            "workers={workers}: state root must equal the sequential reference"
        );
        assert_eq!(parallel.seen_count(), sequential.seen_count());
        assert_eq!(
            parallel.state.total_lamports(),
            sequential.state.total_lamports()
        );
    }

    // Input presented in reverse seq order: canonical ordering still wins,
    // for both the sequential reference and the parallel path.
    let reversed: Vec<Transaction> = txs.iter().rev().cloned().collect();
    let mut sequential_rev = Engine::new(initial.clone());
    let seq_rev_outcomes = sequential_rev.execute_batch(&reversed);
    assert_eq!(outcome_keys(&seq_rev_outcomes), outcome_keys(&seq_outcomes));
    assert_eq!(
        sequential_rev.state.state_root(),
        sequential.state.state_root()
    );

    let mut parallel_rev = Engine::new(initial);
    let par_rev_outcomes = parallel_rev.execute_parallel(&reversed, 4);
    assert_eq!(outcome_keys(&par_rev_outcomes), outcome_keys(&seq_outcomes));
    assert_eq!(
        parallel_rev.state.state_root(),
        sequential.state.state_root()
    );
}

#[test]
fn parallel_equals_sequential_empty_and_single() {
    let initial = state_with(&[(1, 1_000), (2, 0)]);

    let mut sequential = Engine::new(initial.clone());
    let mut parallel = Engine::new(initial.clone());
    assert!(sequential.execute_batch(&[]).is_empty());
    assert!(parallel.execute_parallel(&[], 4).is_empty());
    assert_eq!(parallel.state.state_root(), sequential.state.state_root());
    assert_eq!(parallel.state.state_root(), initial.state_root());

    let tx = make_tx(1, 0, 1, 0, &[(1, 2, 100)]);
    let seq_outcomes = sequential.execute_batch(std::slice::from_ref(&tx));
    let par_outcomes = parallel.execute_parallel(std::slice::from_ref(&tx), 4);
    assert_eq!(outcome_keys(&par_outcomes), outcome_keys(&seq_outcomes));
    assert_eq!(parallel.state.state_root(), sequential.state.state_root());
    assert_eq!(balance(&parallel.state, 2), 100);
}
