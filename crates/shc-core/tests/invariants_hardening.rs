#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Adversarial hardening tests for the `invariants` executable checks.
//!
//! Each section attacks one invariant the way a forged artifact or a
//! hostile input would, through the public API only:
//!
//! 1. **Deterministic root** — insertion-order permutations, every
//!    account field's contribution to the root, empty-vs-zero state,
//!    and whole-execution determinism under worker/input reordering.
//! 2. **No double commit** — duplicate floods with mutated content,
//!    replay across batches and across a seen-set restart.
//! 3. **Fee conservation** — minting, burning, compensated theft
//!    (net-zero, invisible to totals), lying fees, fee drain to
//!    exhaustion, and conservation at `u64` extremes.
//! 4. **Unauthorized never executes** — tampered amount, wrong
//!    signer, zero signature, unauthorized second signer, batch
//!    isolation beside an authorized neighbour, and proof that no
//!    fee, state, seen id, or `seq` is consumed.
//! 5. **Stale version rejection** — diff replay, intervening commit,
//!    forged past/future/unknown read versions, duplicate-read
//!    laundering, uncovered writes, and the empty-read-versions diff
//!    that carries no staleness evidence at all.
//! 6. **Report forgery / extremes** — forged `InvariantResult`s
//!    (passed flag trusted over violations; `u64` total overflow on
//!    forged counts), worker-count extremes (`0`, `usize::MAX`),
//!    conservation/double-commit forgeries at `u64` extremes, and
//!    equal-`seq` determinism.
//!
//! Passing proves these properties on these local cases only. It is
//! not a mainnet, audit, or production-readiness claim.

use shc_core::auth::sign_message;
use shc_core::exec::{Engine, execute_one};
use shc_core::invariants::{
    Invariant, InvariantReport, check_deterministic_execution, check_deterministic_root,
    check_fee_conservation, check_lamport_conservation, check_no_double_commit,
    check_parallel_equals_sequential, check_replay_never_double_commits,
    check_stale_diff_is_rejected, check_stale_version_rejection_hardened,
    check_unauthorized_no_fee_no_state, check_unauthorized_wire_never_executes,
};
use shc_core::pipeline::{Pipeline, PipelineStatus};
use shc_core::state::{AccountState, State, StateDiff};
use shc_core::types::{AccountId, Transaction, Transfer, TxError, account_id, tx_id};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
    encode_transaction, system_transfer_data,
};

// ---------- helpers ----------

fn account(lamports: u64) -> AccountState {
    AccountState {
        lamports,
        owner: [0; 32],
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
}

/// Accounts 1..=4 funded with 1,000 lamports each.
fn funded() -> State {
    let mut state = State::new();
    for seed in 1..=4u64 {
        state.insert(account_id(seed), account(1_000));
    }
    state
}

fn tx(
    id_seed: u64,
    seq: u64,
    payer: u64,
    fee: u64,
    nonce: u64,
    to: u64,
    lamports: u64,
) -> Transaction {
    Transaction {
        id: tx_id(id_seed),
        seq,
        fee_payer: account_id(payer),
        fee,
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

fn balance(state: &State, seed: u64) -> u64 {
    state
        .get(&account_id(seed))
        .expect("account exists")
        .lamports
}

/// Adversarial mix: success, same-payer chain, duplicate id, zero
/// amount, self transfer, insufficient funds, unknown payer, nonce
/// gap, account creation, hot-account contention.
fn adversarial_workload() -> Vec<Transaction> {
    let mut workload = vec![
        tx(1, 0, 1, 5, 0, 2, 100),
        tx(2, 1, 1, 5, 1, 3, 50),
        tx(3, 2, 4, 5, 0, 2, 25),      // hot destination 2
        tx(1, 3, 1, 5, 2, 2, 100),     // duplicate id
        tx(4, 4, 1, 5, 2, 2, 0),       // zero amount, fee charged
        tx(5, 5, 1, 5, 3, 1, 10),      // self transfer, fee charged
        tx(6, 6, 1, 5, 4, 2, 999_999), // insufficient funds, fee charged
        tx(7, 7, 999, 5, 0, 2, 10),    // unknown payer, no fee
        tx(8, 8, 1, 5, 99, 2, 10),     // nonce gap, no fee
        tx(9, 9, 1, 5, 5, 777, 40),    // creates account 777
    ];
    // Destination-overflow leg needs a near-max account; the caller
    // seeds it. Source is account 4 (nonce 1 after seq 2).
    workload.push(tx(10, 10, 4, 5, 1, 888, 100));
    workload
}

fn adversarial_state() -> State {
    let mut state = funded();
    state.insert(account_id(888), account(u64::MAX - 10));
    state
}

// ---------- 1. deterministic root ----------

#[test]
fn root_is_insertion_order_independent_for_every_permutation() {
    let entries: Vec<(AccountId, AccountState)> = (1..=4u64)
        .map(|seed| {
            let mut entry = account(seed * 111);
            entry.nonce = seed;
            entry.version = seed * 7;
            entry.data = vec![seed as u8; seed as usize];
            (account_id(seed), entry)
        })
        .collect();
    let mut reference = State::new();
    for (id, entry) in &entries {
        reference.insert(*id, entry.clone());
    }
    let root = reference.state_root();

    // All 24 insertion permutations of four accounts.
    let mut permutations = 0;
    for a in 0..4 {
        for b in 0..4 {
            for c in 0..4 {
                for d in 0..4 {
                    let order = [a, b, c, d];
                    let mut sorted = order;
                    sorted.sort_unstable();
                    if sorted != [0, 1, 2, 3] {
                        continue;
                    }
                    permutations += 1;
                    let mut state = State::new();
                    for index in order {
                        let (id, entry) = &entries[index];
                        state.insert(*id, entry.clone());
                    }
                    assert_eq!(state, reference);
                    assert_eq!(state.state_root(), root);
                    assert!(check_deterministic_root(&state).passed);
                }
            }
        }
    }
    assert_eq!(permutations, 24);
}

#[test]
fn root_is_sensitive_to_every_account_field() {
    let mut base_account = account(500);
    base_account.owner = account_id(42);
    base_account.data = vec![1, 2, 3];
    base_account.nonce = 3;
    base_account.version = 9;
    let mut base = State::new();
    base.insert(account_id(1), base_account.clone());
    let root = base.state_root();

    let mutations: Vec<(&str, AccountState)> = {
        let mut by_lamports = base_account.clone();
        by_lamports.lamports += 1;
        let mut by_owner = base_account.clone();
        by_owner.owner = account_id(43);
        let mut by_data = base_account.clone();
        by_data.data = vec![1, 2, 4];
        let mut by_data_len = base_account.clone();
        by_data_len.data = vec![1, 2, 3, 0];
        let mut by_nonce = base_account.clone();
        by_nonce.nonce += 1;
        vec![
            ("lamports", by_lamports),
            ("owner", by_owner),
            ("data", by_data),
            ("data_len", by_data_len),
            ("nonce", by_nonce),
        ]
    };
    for (field, mutated) in mutations {
        let mut state = State::new();
        state.insert(account_id(1), mutated);
        assert_ne!(state.state_root(), root, "root must commit to {field}");
    }
    // Version is a local concurrency token, excluded from the root
    // preimage: identical logical state, different write
    // history, same commitment.
    let mut by_version = base_account.clone();
    by_version.version += 1;
    let mut state = State::new();
    state.insert(account_id(1), by_version);
    assert_eq!(state.state_root(), root, "root excludes version");

    // Empty state vs one zero-lamport account: different roots, so
    // account existence itself is committed.
    let empty = State::new();
    let mut zero = State::new();
    zero.insert(account_id(1), account(0));
    assert_ne!(empty.state_root(), zero.state_root());
    assert!(
        !check_deterministic_root(&empty).passed,
        "empty state is no evidence"
    );
    assert!(check_deterministic_root(&zero).passed);

    // Data boundary aliasing: [1, 23] and [12, 3] must not collide
    // through concatenation ambiguity.
    let mut left = State::new();
    let mut entry = account(1);
    entry.data = vec![1, 23];
    left.insert(account_id(1), entry);
    let mut right = State::new();
    let mut entry = account(1);
    entry.data = vec![12, 3];
    right.insert(account_id(1), entry);
    assert_ne!(left.state_root(), right.state_root());
}

#[test]
fn execution_root_is_deterministic_under_reordering_and_workers() {
    let initial = adversarial_state();
    let workload = adversarial_workload();
    for workers in [1usize, 2, 4, 8] {
        let result = check_deterministic_execution(&initial, &workload, workers);
        assert!(result.passed, "workers={workers}: {}", result.evidence);
    }
    // The caller's initial state is untouched by every leg.
    assert_eq!(initial, adversarial_state());

    // Independent oracle: reversed input (distinct seqs) and
    // parallel execution land on the sequential root and outcomes.
    let mut sequential = Engine::new(initial.clone());
    let outcomes = sequential.execute_batch(&workload);
    let reversed: Vec<Transaction> = workload.iter().rev().cloned().collect();
    let mut reversed_engine = Engine::new(initial.clone());
    assert_eq!(reversed_engine.execute_batch(&reversed), outcomes);
    assert_eq!(
        reversed_engine.state.state_root(),
        sequential.state.state_root()
    );
    let mut parallel = Engine::new(initial);
    assert_eq!(parallel.execute_parallel(&workload, 4), outcomes);
    assert_eq!(parallel.state, sequential.state);
}

// ---------- 2. no double commit ----------

#[test]
fn duplicate_flood_with_mutated_content_commits_exactly_once() {
    let initial = funded();
    // 50 presentations of one id; every copy after the first tries
    // to move a different (larger) amount under the same id.
    let batch: Vec<Transaction> = (0..50u64)
        .map(|seq| tx(1, seq, 1, 5, seq, 2, 100 + seq))
        .collect();
    let mut engine = Engine::new(initial.clone());
    let outcomes = engine.execute_batch(&batch);
    assert!(outcomes[0].success);
    assert!(
        outcomes[1..]
            .iter()
            .all(|o| o.error == Some(TxError::Duplicate) && o.fee_charged == 0)
    );
    assert_eq!(balance(&engine.state, 2), 1_100, "credited exactly once");
    assert_eq!(balance(&engine.state, 1), 895, "fee charged exactly once");
    assert_eq!(engine.seen_count(), 1);

    // The executable replay checker agrees, including the restart
    // leg, and the list checker catches a forged committed list.
    let result = check_replay_never_double_commits(&initial, &batch, false);
    assert!(result.passed, "{}", result.evidence);
    let forged = check_no_double_commit(&engine.seen_ids(), &[tx_id(1), tx_id(1)]);
    assert!(!forged.passed);
    assert!(forged.evidence.contains("repeat_commits=1"));
}

#[test]
fn replay_across_batches_and_restart_never_double_commits() {
    let initial = funded();
    let batch = vec![tx(1, 0, 1, 5, 0, 2, 100), tx(2, 1, 4, 5, 0, 3, 50)];
    let mut engine = Engine::new(initial);
    let first = engine.execute_batch(&batch);
    assert!(first.iter().all(|o| o.success));
    let root = engine.state.state_root();
    let state_after = engine.state.clone();

    // Same engine, later batch: pure duplicates.
    let replay = engine.execute_batch(&batch);
    assert!(
        replay
            .iter()
            .all(|o| o.error == Some(TxError::Duplicate) && o.fee_charged == 0)
    );
    assert_eq!(engine.state, state_after);
    assert_eq!(engine.state.state_root(), root);

    // Restart: fresh engine, post-run state, restored seen set.
    let mut restarted = Engine::new(state_after.clone());
    restarted.restore_seen(engine.seen_ids());
    let replay = restarted.execute_batch(&batch);
    assert!(
        replay
            .iter()
            .all(|o| o.error == Some(TxError::Duplicate) && o.fee_charged == 0)
    );
    assert_eq!(restarted.state, state_after);
    assert_eq!(balance(&restarted.state, 2), 1_100);
    assert_eq!(balance(&restarted.state, 3), 1_050);
}

// ---------- 3. fee conservation ----------

#[test]
fn fee_conservation_holds_on_adversarial_mix_and_catches_forgeries() {
    let before = adversarial_state();
    let workload = adversarial_workload();
    let mut engine = Engine::new(before.clone());
    let outcomes = engine.execute_batch(&workload);

    let result = check_fee_conservation(&before, &engine.state, &workload, &outcomes, false);
    assert!(result.passed, "{}", result.evidence);
    assert!(check_lamport_conservation(&before, &engine.state, &outcomes).passed);

    // Mint one lamport.
    let mut minted = engine.state.clone();
    let mut entry = minted.get(&account_id(2)).expect("exists").clone();
    entry.lamports += 1;
    minted.insert(account_id(2), entry);
    assert!(!check_fee_conservation(&before, &minted, &workload, &outcomes, false).passed);
    assert!(!check_lamport_conservation(&before, &minted, &outcomes).passed);

    // Burn one lamport.
    let mut burned = engine.state.clone();
    let mut entry = burned.get(&account_id(2)).expect("exists").clone();
    entry.lamports -= 1;
    burned.insert(account_id(2), entry);
    assert!(!check_fee_conservation(&before, &burned, &workload, &outcomes, false).passed);

    // Compensated theft: total unchanged. Totals-only conservation
    // is blind to it; fee conservation's replay leg is not.
    let mut stolen = engine.state.clone();
    let mut victim = stolen.get(&account_id(3)).expect("exists").clone();
    victim.lamports -= 100;
    stolen.insert(account_id(3), victim);
    let mut thief = stolen.get(&account_id(2)).expect("exists").clone();
    thief.lamports += 100;
    stolen.insert(account_id(2), thief);
    assert!(
        check_lamport_conservation(&before, &stolen, &outcomes).passed,
        "documented blindness of the totals-only check"
    );
    let result = check_fee_conservation(&before, &stolen, &workload, &outcomes, false);
    assert!(!result.passed);
    assert!(result.evidence.contains("replay_state_match=false"));

    // Lying outcomes: hide a fee, invent a fee on a duplicate,
    // claim a failure succeeded.
    let mut lying = outcomes.clone();
    lying[0].fee_charged = 0;
    assert!(!check_fee_conservation(&before, &engine.state, &workload, &lying, false).passed);
    let mut lying = outcomes.clone();
    lying[3].fee_charged = 5; // duplicate position
    assert!(!check_fee_conservation(&before, &engine.state, &workload, &lying, false).passed);
    let mut lying = outcomes.clone();
    lying[4].success = true; // zero-amount failure claimed as success
    lying[4].error = None;
    assert!(!check_fee_conservation(&before, &engine.state, &workload, &lying, false).passed);
}

#[test]
fn fee_drain_is_bounded_and_conserved_to_exhaustion() {
    // Payer holds exactly three fees. Repeated failing transfers
    // charge until the balance is exhausted, then stop charging.
    let mut initial = State::new();
    initial.insert(account_id(1), account(15));
    initial.insert(account_id(2), account(0));
    let batch: Vec<Transaction> = (0..6u64)
        .map(|seq| tx(100 + seq, seq, 1, 5, seq, 2, 1_000_000))
        .collect();
    let mut engine = Engine::new(initial.clone());
    let outcomes = engine.execute_batch(&batch);
    let fees: Vec<u64> = outcomes.iter().map(|o| o.fee_charged).collect();
    assert_eq!(fees, vec![5, 5, 5, 0, 0, 0]);
    assert_eq!(
        outcomes[3].error,
        Some(TxError::UnknownFeePayer),
        "payer drained to zero and purged (H-2); charges nothing"
    );
    assert!(
        engine.state.get(&account_id(1)).is_none(),
        "never underflows; drained payer purged"
    );
    assert_eq!(balance(&engine.state, 2), 0, "no transfer ever applied");
    let result = check_fee_conservation(&initial, &engine.state, &batch, &outcomes, false);
    assert!(result.passed, "{}", result.evidence);
}

#[test]
fn fee_conservation_at_u64_extremes() {
    let mut initial = State::new();
    initial.insert(account_id(1), account(u64::MAX));
    initial.insert(account_id(2), account(u64::MAX - 5));
    // Success moves 5 (destination reaches exactly u64::MAX);
    // the next transfer overflows the destination and charges fee.
    let batch = vec![tx(1, 0, 1, 7, 0, 2, 5), tx(2, 1, 1, 7, 1, 2, 1)];
    let mut engine = Engine::new(initial.clone());
    let outcomes = engine.execute_batch(&batch);
    assert!(outcomes[0].success, "{outcomes:?}");
    assert_eq!(outcomes[1].error, Some(TxError::Overflow));
    assert_eq!(outcomes[1].fee_charged, 7);
    assert_eq!(balance(&engine.state, 2), u64::MAX, "never wraps");
    let result = check_fee_conservation(&initial, &engine.state, &batch, &outcomes, false);
    assert!(result.passed, "{}", result.evidence);

    // One forged lamport at this scale is still caught exactly.
    let mut forged = engine.state.clone();
    let mut entry = forged.get(&account_id(1)).expect("exists").clone();
    entry.lamports -= 1;
    forged.insert(account_id(1), entry);
    assert!(!check_fee_conservation(&initial, &forged, &batch, &outcomes, false).passed);
}

#[test]
fn fee_conservation_authorized_mode() {
    // Authorized mode skips the account-nonce check; the checker
    // must replay in the same mode or it would manufacture a
    // mismatch. Wrong-mode replay is itself detected.
    let before = funded();
    let batch = vec![tx(1, 0, 1, 5, 0, 2, 100), tx(2, 1, 1, 5, 0, 3, 50)];
    let mut engine = Engine::new(before.clone());
    let outcomes = engine.execute_batch_authorized(&batch);
    assert!(outcomes.iter().all(|o| o.success));
    let result = check_fee_conservation(&before, &engine.state, &batch, &outcomes, true);
    assert!(result.passed, "{}", result.evidence);
    let wrong_mode = check_fee_conservation(&before, &engine.state, &batch, &outcomes, false);
    assert!(
        !wrong_mode.passed,
        "phase-1 replay cannot reproduce authorized run"
    );
}

// ---------- 4. unauthorized never executes ----------

fn keypair(seed: u8) -> ([u8; 32], AccountId) {
    let secret = [seed; 32];
    let public = sign_message(&secret, b"").1;
    (secret, public)
}

/// Legacy transfer message: payer (signer) -> destination, system
/// program last. Returns the message bytes.
fn transfer_message(payer: AccountId, destination: AccountId, lamports: u64) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let instruction = CompiledInstruction {
        program_id_index: 2,
        account_indices: vec![0, 1],
        data: system_transfer_data(lamports),
    };
    encode_legacy_message(
        &header,
        &[payer, destination, SYSTEM_PROGRAM_ID],
        &[7; 32],
        &[instruction],
    )
}

fn signed_transfer(
    secret: &[u8; 32],
    payer: AccountId,
    destination: AccountId,
    lamports: u64,
) -> Vec<u8> {
    let message = transfer_message(payer, destination, lamports);
    let signature = sign_message(secret, &message).0;
    encode_transaction(&[signature], &message)
}

fn wire_state(payer: AccountId) -> State {
    let mut state = State::new();
    state.insert(payer, account(1_000_000));
    state
}

#[test]
fn unauthorized_variants_never_execute() {
    let (payer_secret, payer) = keypair(1);
    let destination = keypair(2).1;
    let initial = wire_state(payer);

    // Control: the genuinely signed transfer commits.
    let valid = signed_transfer(&payer_secret, payer, destination, 100);
    let mut pipeline = Pipeline::new(initial.clone());
    let report = pipeline.process_batch(std::slice::from_ref(&valid), 2);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert!(report.outcomes[0].fee_charged > 0);

    // Tampered amount: signature over 100, message now says 999.
    let message_100 = transfer_message(payer, destination, 100);
    let signature = sign_message(&payer_secret, &message_100).0;
    let tampered = encode_transaction(&[signature], &transfer_message(payer, destination, 999));
    // Wrong signer: valid signature, but from another key.
    let (attacker_secret, _) = keypair(9);
    let wrong_signer = signed_transfer(&attacker_secret, payer, destination, 100);
    // Zero signature.
    let zero_signature = encode_transaction(&[[0; 64]], &message_100);
    // Signature over different bytes entirely (replay from another
    // message shape).
    let foreign_signature = sign_message(&payer_secret, b"not this message").0;
    let foreign = encode_transaction(&[foreign_signature], &message_100);

    let attacks = vec![tampered, wrong_signer, zero_signature, foreign];
    for workers in [1usize, 4] {
        let result = check_unauthorized_wire_never_executes(&initial, &attacks, workers);
        assert!(result.passed, "workers={workers}: {}", result.evidence);
        assert!(result.evidence.contains("rejected_auth=4"));
        assert!(result.evidence.contains("seq_unconsumed=true"));
        assert!(result.evidence.contains("seen_empty=true"));
    }
    // Bracket check agrees; caller's state untouched.
    assert!(check_unauthorized_no_fee_no_state(&initial, &initial.clone(), &[0, 0, 0, 0]).passed);
    assert_eq!(initial, wire_state(payer));

    // Direct pipeline proof: nothing consumed, and the next
    // authorized transaction still executes normally afterwards.
    let mut pipeline = Pipeline::new(initial.clone());
    let report = pipeline.process_batch(&attacks, 2);
    assert!(
        report
            .outcomes
            .iter()
            .all(|o| o.status == PipelineStatus::Rejected && o.fee_charged == 0)
    );
    assert_eq!(pipeline.next_seq(), 0);
    assert_eq!(pipeline.engine().seen_count(), 0);
    assert_eq!(pipeline.engine().state, initial);
    let report = pipeline.process_batch(&[valid], 2);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(pipeline.next_seq(), 1);
}

#[test]
fn unauthorized_second_signer_never_executes() {
    // Two required signers: fee payer signs correctly, the transfer
    // source does not. One good signature must not launder the
    // missing authorization.
    let (payer_secret, payer) = keypair(1);
    let source = keypair(3).1;
    let destination = keypair(2).1;
    let mut initial = wire_state(payer);
    initial.insert(source, account(500_000));

    let header = MessageHeader {
        num_required_signatures: 2,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let instruction = CompiledInstruction {
        program_id_index: 3,
        account_indices: vec![1, 2],
        data: system_transfer_data(100),
    };
    let message = encode_legacy_message(
        &header,
        &[payer, source, destination, SYSTEM_PROGRAM_ID],
        &[7; 32],
        &[instruction],
    );
    let payer_signature = sign_message(&payer_secret, &message).0;
    let attacks = vec![
        encode_transaction(&[payer_signature, [0; 64]], &message),
        // Source slot signed by the payer's key instead of its own.
        encode_transaction(&[payer_signature, payer_signature], &message),
    ];
    let result = check_unauthorized_wire_never_executes(&initial, &attacks, 2);
    assert!(result.passed, "{}", result.evidence);
    assert!(result.evidence.contains("rejected_auth=2"));
}

#[test]
fn unauthorized_neighbours_do_not_block_or_charge_authorized() {
    let (payer_secret, payer) = keypair(1);
    let destination = keypair(2).1;
    let initial = wire_state(payer);
    let valid = signed_transfer(&payer_secret, payer, destination, 100);
    let message = transfer_message(payer, destination, 100);
    let attack = encode_transaction(&[[0; 64]], &message);

    let mut pipeline = Pipeline::new(initial.clone());
    let report = pipeline.process_batch(&[attack.clone(), valid, attack], 4);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    assert_eq!(report.outcomes[1].status, PipelineStatus::Committed);
    assert_eq!(report.outcomes[2].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[2].fee_charged, 0);
    assert_eq!(report.metrics.committed, 1);
    assert_eq!(report.metrics.rejected_auth, 2);
    // Destination credited once, by the authorized transfer only.
    let credited = pipeline
        .engine()
        .state
        .get(&destination)
        .expect("destination created")
        .lamports;
    assert_eq!(credited, 100);

    // A batch mixing an authorized transaction is not unauthorized
    // evidence: the checker must refuse to pass it.
    let valid_again = signed_transfer(&payer_secret, payer, destination, 100);
    let mixed = vec![encode_transaction(&[[0; 64]], &message), valid_again];
    let result = check_unauthorized_wire_never_executes(&initial, &mixed, 2);
    assert!(!result.passed);
    assert!(result.evidence.contains("not_rejected=1"));
}

// ---------- 5. stale version rejection ----------

#[test]
fn stale_diff_replay_and_intervening_commit_never_double_credit() {
    let state = funded();
    let transaction = tx(1, 0, 1, 5, 0, 2, 100);
    let (diff, outcome) = execute_one(&transaction, &state, false);
    assert!(outcome.success);
    let diff = diff.expect("success carries a diff");

    // Commit once, then replay the identical diff: rejected, and
    // the recipient is not credited twice.
    let mut committed = state.clone();
    committed
        .commit_diff(diff.clone())
        .expect("fresh diff commits");
    assert_eq!(balance(&committed, 2), 1_100);
    let snapshot = committed.clone();
    assert!(committed.commit_diff(diff.clone()).is_err());
    assert_eq!(committed, snapshot);
    assert_eq!(balance(&committed, 2), 1_100);

    // Intervening commit moves a read account's version; the
    // original diff is now stale against that state.
    let result = check_stale_diff_is_rejected(&committed, &diff);
    assert!(result.passed, "{}", result.evidence);

    // The hardened checker attacks the fresh diff every way.
    let result = check_stale_version_rejection_hardened(&state, &diff);
    assert!(result.passed, "{}", result.evidence);
    assert!(result.evidence.contains("forged_violations=0"));
    assert_eq!(state, funded(), "checker never mutates caller state");
}

#[test]
fn forged_read_versions_are_rejected_atomically() {
    let state = funded();
    let transaction = tx(1, 0, 1, 5, 0, 2, 100);
    let (diff, _) = execute_one(&transaction, &state, false);
    let diff = diff.expect("diff");

    // Future version, far-future version, unknown read account,
    // and a duplicate read entry laundering a forged twin: every
    // forgery rejected with the state byte-for-byte unchanged,
    // including the write that would have credited account 2.
    let mut forgeries: Vec<StateDiff> = Vec::new();
    let mut future = diff.clone();
    future.read_versions[0].1 += 1;
    forgeries.push(future);
    let mut far_future = diff.clone();
    far_future.read_versions[0].1 = u64::MAX;
    forgeries.push(far_future);
    let mut unknown = diff.clone();
    unknown.read_versions.push((account_id(404), 0));
    forgeries.push(unknown);
    let mut twin = diff.clone();
    let (id, version) = twin.read_versions[0];
    twin.read_versions.push((id, version + 1));
    forgeries.push(twin);
    // Past version: advance the state first so version 0 is past.
    let mut advanced = state.clone();
    let mut bumped = advanced.get(&account_id(1)).expect("exists").clone();
    bumped.version = 5;
    advanced.insert(account_id(1), bumped);
    let result = check_stale_diff_is_rejected(&advanced, &diff);
    assert!(result.passed, "{}", result.evidence);

    for forgery in forgeries {
        let result = check_stale_diff_is_rejected(&state, &forgery);
        assert!(result.passed, "{}", result.evidence);
        let mut attempt = state.clone();
        assert!(attempt.commit_diff(forgery).is_err());
        assert_eq!(attempt, state);
        assert_eq!(balance(&attempt, 2), 1_000, "no partial credit");
    }
}

#[test]
fn uncovered_and_blind_diffs_carry_no_staleness_evidence() {
    let state = funded();
    let transaction = tx(1, 0, 1, 5, 0, 2, 100);
    let (diff, _) = execute_one(&transaction, &state, false);
    let diff = diff.expect("diff");

    // Write to account 2 without recording its read version.
    let mut uncovered = diff.clone();
    uncovered
        .read_versions
        .retain(|(id, _)| *id != account_id(2));
    let result = check_stale_version_rejection_hardened(&state, &uncovered);
    assert!(!result.passed);
    assert!(result.evidence.contains("uncovered_writes=1"));

    // Empty read versions: audit fix 2026-12-16 — a blind diff no
    // longer commits. Writes to existing accounts without
    // read-version coverage are rejected, and the checker refuses
    // to call a blind diff evidence.
    let mut blind = diff.clone();
    blind.read_versions.clear();
    let result = check_stale_version_rejection_hardened(&state, &blind);
    assert!(!result.passed);
    assert!(result.evidence.contains("precondition_met=false"));

    let mut hazard = state.clone();
    assert!(
        hazard.commit_diff(blind).is_err(),
        "blind diff must be rejected"
    );
    assert_eq!(balance(&hazard, 2), 1_000);
}

// ---------- full report ----------

#[test]
fn full_hardened_report_all_seven_invariants_pass() {
    let before = adversarial_state();
    let workload = adversarial_workload();
    let mut engine = Engine::new(before.clone());
    let outcomes = engine.execute_batch(&workload);
    let committed: Vec<_> = outcomes
        .iter()
        .filter(|o| o.success)
        .map(|o| o.id)
        .collect();

    // A stale diff against the post-run state.
    let (stale_diff, _) = execute_one(&tx(50, 99, 1, 5, 0, 2, 10), &before, false);
    let stale_diff = stale_diff.expect("diff");

    // Unauthorized wire evidence against its own initial state.
    let (payer_secret, payer) = keypair(1);
    let destination = keypair(2).1;
    let wire_initial = wire_state(payer);
    let message = transfer_message(payer, destination, 100);
    let _ = payer_secret;
    let attacks = vec![encode_transaction(&[[0; 64]], &message)];

    let report = InvariantReport::from_results(vec![
        check_fee_conservation(&before, &engine.state, &workload, &outcomes, false),
        check_deterministic_execution(&before, &workload, 4),
        check_stale_version_rejection_hardened(
            &before,
            &execute_one(&workload[0], &before, false).0.expect("diff"),
        ),
        check_no_double_commit(&engine.seen_ids(), &committed),
        check_replay_never_double_commits(&before, &workload, false),
        check_unauthorized_wire_never_executes(&wire_initial, &attacks, 2),
        check_parallel_equals_sequential(&before, &workload, 4),
        check_lamport_conservation(&before, &engine.state, &outcomes),
        check_stale_diff_is_rejected(&engine.state, &stale_diff),
        check_deterministic_root(&engine.state),
    ]);
    assert!(report.passed(), "{}", report.summary());
    assert_eq!(report.total_violations(), 0);
    for invariant in Invariant::ALL {
        assert!(
            report.get(invariant).expect("present").passed,
            "{}",
            invariant.name()
        );
    }
    // Deterministic summary regardless of construction order.
    let mut reversed = report.results.clone();
    reversed.reverse();
    assert_eq!(
        InvariantReport::from_results(reversed).summary(),
        report.summary()
    );
}

// ---------- 6. report forgery, worker extremes, overflow edges ----------
//
// Added in the round-4 security pack update. Two hazards are pinned
// here as characterization tests (the `invariants` source is outside
// this pack's owned files, so they are documented, not fixed):
//
// * `InvariantResult` fields are public, so a forged result can set
//   `passed = true` with `violations > 0`, and `InvariantReport::
//   passed()` trusts the flag. A gate must therefore check
//   `total_violations() == 0` as well, and must never accept results
//   constructed by an untrusted party as evidence.
// * `total_checked()` / `total_violations()` sum `u64` counts, so
//   forged results with near-`u64::MAX` counts overflow (panic in
//   debug/overflow-checked builds, wrap otherwise). Real checkers
//   produce counts bounded by input lengths; forged ones do not.

#[test]
fn forged_report_results_are_visible_not_silently_trusted() {
    use shc_core::invariants::InvariantResult;

    // Empty report: no evidence is not a pass.
    let empty = InvariantReport::default();
    assert!(!empty.passed());
    assert_eq!(empty.total_checked(), 0);
    assert!(empty.failed().is_empty());

    // Forged pass with violations: the flag is trusted by passed(),
    // so the inconsistency must be caught via total_violations().
    let forged = InvariantReport::from_results(vec![InvariantResult {
        invariant: Invariant::LamportConservation,
        passed: true,
        checked: 10,
        violations: 5,
        evidence: "forged".to_string(),
    }]);
    assert!(
        !forged.passed(),
        "forged pass with violations must not pass"
    );
    assert_eq!(
        forged.total_violations(),
        5,
        "gate must also require total_violations() == 0"
    );

    // Forged fail with zero violations is likewise visible.
    let forged_fail = InvariantReport::from_results(vec![InvariantResult {
        invariant: Invariant::NoDoubleCommit,
        passed: false,
        checked: 3,
        violations: 0,
        evidence: "forged".to_string(),
    }]);
    assert!(!forged_fail.passed());
    assert_eq!(forged_fail.failed(), vec![Invariant::NoDoubleCommit]);
    assert_eq!(forged_fail.total_violations(), 0);

    // Duplicate invariants: both results survive, order is canonical
    // regardless of construction order, and get() returns the
    // failing duplicate in preference to the passing one, so a
    // forged pass whose evidence sorts first cannot mask it.
    let dup = |evidence: &str, violations: u64| InvariantResult {
        invariant: Invariant::DeterministicRoot,
        passed: violations == 0,
        checked: 1,
        violations,
        evidence: evidence.to_string(),
    };
    let forward = InvariantReport::from_results(vec![dup("b", 1), dup("a", 0)]);
    let backward = InvariantReport::from_results(vec![dup("a", 0), dup("b", 1)]);
    assert_eq!(forward.summary(), backward.summary());
    assert_eq!(forward.results.len(), 2);
    assert!(!forward.passed());
    assert_eq!(
        forward.get(Invariant::DeterministicRoot).unwrap().evidence,
        "b"
    );
    assert!(forward.get(Invariant::FeeConservation).is_none());
}

#[test]
fn worker_count_extremes_stay_bounded_and_deterministic() {
    // workers == 0 behaves as 1; workers == usize::MAX is capped by
    // wave size (small waves run sequentially), so neither spawns
    // unbounded threads. Callers should still pass a sane count:
    // the cap is the batch/wave size, which the caller controls.
    let before = adversarial_state();
    let workload = adversarial_workload();
    for workers in [0usize, 1, 2, 64, usize::MAX] {
        let result = check_parallel_equals_sequential(&before, &workload, workers);
        assert!(result.passed, "workers={workers}: {}", result.evidence);
    }
    // Empty batch at extreme worker counts: no evidence, not a pass.
    let result = check_parallel_equals_sequential(&before, &[], usize::MAX);
    assert!(!result.passed, "{}", result.evidence);
    assert!(result.evidence.contains("precondition_met=false"));
}

#[test]
fn conservation_and_double_commit_forgeries_at_extremes() {
    use shc_core::types::TxOutcome;

    // Two near-max accounts: totals exceed u64, so conservation must
    // be decided in u128 (a u64 sum would wrap and could pass a
    // forged after-state).
    let mut before = State::new();
    before.insert(account_id(1), account(u64::MAX));
    before.insert(account_id(2), account(u64::MAX));
    let outcome = |fee: u64| TxOutcome {
        id: tx_id(1),
        seq: 0,
        success: true,
        error: None,
        fee_charged: fee,
        compute_units: 0,
    };
    // Honest: after = before - 10.
    let mut after = before.clone();
    let mut drained = after.get(&account_id(1)).unwrap().clone();
    drained.lamports -= 10;
    after.insert(account_id(1), drained);
    assert!(check_lamport_conservation(&before, &after, &[outcome(10)]).passed);
    // Forged: same after-state, fee claimed as 0 (burn) or 11 (mint).
    assert!(!check_lamport_conservation(&before, &after, &[outcome(0)]).passed);
    assert!(!check_lamport_conservation(&before, &after, &[outcome(11)]).passed);
    // Forged outcomes with huge fees cannot wrap the u128 sum into
    // equality with a small before-total.
    let small = funded();
    assert!(
        !check_lamport_conservation(&small, &small, &[outcome(u64::MAX), outcome(u64::MAX)]).passed
    );

    // Double-commit forgeries: repeat commit, commit missing from
    // seen, duplicate inside seen itself — each is a violation.
    let (a, b) = (tx_id(1), tx_id(2));
    assert!(check_no_double_commit(&[a, b], &[a, b]).passed);
    assert!(
        !check_no_double_commit(&[a, b], &[a, a]).passed,
        "repeat commit"
    );
    assert!(
        !check_no_double_commit(&[a], &[a, b]).passed,
        "commit not seen"
    );
    assert!(
        !check_no_double_commit(&[a, a, b], &[a, b]).passed,
        "seen duplicate"
    );
    assert!(
        !check_no_double_commit(&[], &[]).passed,
        "empty committed list is no evidence, not a vacuous pass"
    );
    assert_eq!(check_no_double_commit(&[], &[]).checked, 0);

    // Unauthorized checker: any nonzero fee or any state change —
    // including a version-only bump with identical balances — fails.
    let state = funded();
    assert!(check_unauthorized_no_fee_no_state(&state, &state, &[0, 0]).passed);
    assert!(!check_unauthorized_no_fee_no_state(&state, &state, &[0, 1]).passed);
    let mut version_bumped = state.clone();
    let mut bumped = version_bumped.get(&account_id(1)).unwrap().clone();
    bumped.version += 1;
    version_bumped.insert(account_id(1), bumped);
    assert_eq!(
        balance(&version_bumped, 1),
        balance(&state, 1),
        "balances identical; only version moved"
    );
    assert!(!check_unauthorized_no_fee_no_state(&state, &version_bumped, &[0]).passed);
}

#[test]
fn equal_seq_and_empty_state_determinism() {
    // Equal seqs keep input order (stable canonical order), so the
    // same input order is deterministic and parallel == sequential,
    // while a different input order of equal-seq txs is a different
    // execution — pinned so nobody claims order-independence for ties.
    let before = funded();
    let workload = vec![
        tx(1, 0, 1, 5, 0, 2, 100),
        tx(2, 0, 2, 5, 0, 3, 50),
        tx(3, 0, 3, 5, 0, 4, 25),
    ];
    for workers in [1usize, 4] {
        let result = check_parallel_equals_sequential(&before, &workload, workers);
        assert!(result.passed, "workers={workers}: {}", result.evidence);
    }
    let mut first = Engine::new(before.clone());
    let outcomes_a = first.execute_batch(&workload);
    let mut second = Engine::new(before.clone());
    let outcomes_b = second.execute_batch(&workload);
    assert_eq!(outcomes_a, outcomes_b);
    assert_eq!(first.state.state_root(), second.state.state_root());

    // Empty state vs one zero-balance account: different roots, both
    // deterministic (a zero account is still committed state).
    let empty = State::new();
    let mut zero = State::new();
    zero.insert(account_id(1), account(0));
    assert_ne!(empty.state_root(), zero.state_root());
    assert!(
        !check_deterministic_root(&empty).passed,
        "empty state is no evidence"
    );
    assert!(check_deterministic_root(&zero).passed);
    assert_eq!(empty.total_lamports(), 0);
    assert_eq!(zero.total_lamports(), 0);
}
