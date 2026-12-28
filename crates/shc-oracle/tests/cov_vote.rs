#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Vote program coverage: exact covered subset wired into both
//! `shc_core::pipeline` and `block_replay`.
//!
//! Covered (exact data + positional accounts, transition
//! executed against V1_14_11/V3 vote account state):
//! withdrawer-authority rotation via Authorize /
//! AuthorizeChecked / AuthorizeWithSeed /
//! AuthorizeCheckedWithSeed, Withdraw (rent-exempt reserve
//! retained under caller rent parameters), UpdateValidatorIdentity,
//! and UpdateCommission (commission > 100 is covered shape and
//! execution-fails with the fee, as on chain). Everything else
//! Vote — InitializeAccount(+V2), voter rotation in every
//! authorize form, Vote/VoteSwitch, UpdateVoteState(+Switch),
//! CompactUpdateVoteState(+Switch), TowerSync(+Switch),
//! UpdateCommissionCollector/Bps, DepositDelegatorRewards —
//! needs slot hashes / clock epoch / BLS / VoteStateV4 feature
//! state neither caller carries and stays uncovered/rejected
//! with the reason named. No fake matched: uncovered
//! transactions are never executed or compared, covered
//! execution failures match only a recorded failure, and
//! synthetic replay state invents no vote accounts.
//!
//! Cached fixture coverage, exact before/after this change
//! (synthetic labelled pre-state, `ReplayOptions::default()`,
//! all nine cached bundles): before total 289, covered 30,
//! uncovered 259, matched 2, diverged 0, with 0 Vote
//! transactions and 0 Vote instructions; after is identical
//! (asserted below) because the sample contains no Vote
//! instruction at all. The coverage gain is therefore exactly
//! the synthetic covered shapes in this file (7 instruction
//! kinds), not a fixture gain. (Counts are as of this change;
//! other programs' coverage work moves them independently.)

use shc_core::compute_budget::{
    COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit, encode_set_compute_unit_price,
};
use shc_core::native_programs::VOTE_PROGRAM_ID;
use shc_core::pipeline::{Pipeline, PipelineStatus};
use shc_core::rent_sysvar::CLOCK_SYSVAR_ID;
use shc_core::state::{AccountState, State};
use shc_core::system_program::{
    Account, AccountMap, AccountMeta, RentParams, SYSTEM_PROGRAM_ID, SystemContext,
};
use shc_core::vote_program::{
    VoteCoveredInstruction, apply_vote_covered, decode_vote_covered, derive_vote_authority,
    vote_account_data_v3, vote_covered_shape,
};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
};
use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{
    PreState, PreStateSource, ReplayOptions, ReplayUncoveredKind, SYNTHETIC_ACCOUNT_LAMPORTS,
    replay_block,
};

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn build_signed(
    signers: &[([u8; 32], [u8; 32])],
    account_keys: Vec<[u8; 32]>,
    header: (u8, u8, u8),
    instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: header.0,
        num_readonly_signed_accounts: header.1,
        num_readonly_unsigned_accounts: header.2,
    };
    let instructions: Vec<CompiledInstruction> = instructions
        .into_iter()
        .map(
            |(program_id_index, account_indices, data)| CompiledInstruction {
                program_id_index,
                account_indices,
                data,
            },
        )
        .collect();
    let message = encode_legacy_message(&header, &account_keys, &[9; 32], &instructions);
    let signatures: Vec<[u8; 64]> = signers
        .iter()
        .map(|(secret, _)| shc_core::auth::sign_message(secret, &message).0)
        .collect();
    encode_transaction(&signatures, &message)
}

fn bundle(txs: Vec<BlockTx>) -> BlockBundle {
    BlockBundle {
        name: "cov-vote-test".to_string(),
        cluster: "synthetic".to_string(),
        provenance: "synthetic-example".to_string(),
        slot: 123_456,
        parent_slot: Some(123_455),
        blockhash: None,
        lookups: Vec::new(),
        txs,
        expected_root: None,
    }
}

fn tx(wire_bytes: Vec<u8>, status: OutcomeStatus, fee: u64) -> BlockTx {
    BlockTx {
        wire_bytes,
        expected: Some(TxOutcome {
            status,
            fee_lamports: Some(fee),
            compute_units: None,
        }),
    }
}

fn funded(entries: &[([u8; 32], Account)]) -> ReplayOptions {
    ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "synthetic-test-pre-state".to_string(),
            accounts: entries.iter().cloned().collect(),
        }),
        ..ReplayOptions::default()
    }
}

// ---- Vote instruction data builders (bincode discriminants) ----

fn disc(kind: u32) -> Vec<u8> {
    kind.to_le_bytes().to_vec()
}

fn authorize_data(new_authority: [u8; 32], authorize_type: u32) -> Vec<u8> {
    let mut data = disc(1);
    data.extend_from_slice(&new_authority);
    data.extend_from_slice(&authorize_type.to_le_bytes());
    data
}

fn authorize_checked_data(authorize_type: u32) -> Vec<u8> {
    let mut data = disc(7);
    data.extend_from_slice(&authorize_type.to_le_bytes());
    data
}

fn withdraw_data(lamports: u64) -> Vec<u8> {
    let mut data = disc(3);
    data.extend_from_slice(&lamports.to_le_bytes());
    data
}

fn commission_data(commission: u8) -> Vec<u8> {
    let mut data = disc(5);
    data.push(commission);
    data
}

fn authorize_with_seed_data(
    new_authority: [u8; 32],
    authorize_type: u32,
    seed: &str,
    owner: [u8; 32],
) -> Vec<u8> {
    let mut data = disc(10);
    data.extend_from_slice(&authorize_type.to_le_bytes());
    data.extend_from_slice(&owner);
    data.extend_from_slice(&(seed.len() as u64).to_le_bytes());
    data.extend_from_slice(seed.as_bytes());
    data.extend_from_slice(&new_authority);
    data
}

fn authorize_checked_with_seed_data(authorize_type: u32, seed: &str, owner: [u8; 32]) -> Vec<u8> {
    let mut data = disc(11);
    data.extend_from_slice(&authorize_type.to_le_bytes());
    data.extend_from_slice(&owner);
    data.extend_from_slice(&(seed.len() as u64).to_le_bytes());
    data.extend_from_slice(seed.as_bytes());
    data
}

/// Classic rent-exempt reserve for the synthetic V3 vote data.
fn reserve() -> u64 {
    RentParams::CLASSIC
        .minimum_balance(vote_account_data_v3([0; 32], [0; 32], 0).len() as u64)
        .expect("classic rent parameters")
}

/// V3 vote account: node, stored withdrawer, commission,
/// funded at reserve + extra.
fn vote_account(node: [u8; 32], withdrawer: [u8; 32], commission: u8, extra: u64) -> Account {
    Account {
        lamports: reserve() + extra,
        owner: VOTE_PROGRAM_ID,
        data: vote_account_data_v3(node, withdrawer, commission),
        nonce: 0,
        version: 0,
    }
}

// ---- Fixture coverage: exact before/after ----

#[test]
fn cached_fixtures_have_zero_vote_and_unchanged_coverage() {
    // (label, text, total, covered); before == after for every
    // bundle because none contains a Vote instruction.
    let fixtures: [(&str, &str, usize, usize); 9] = [
        (
            "devnet-block-533729155.bundle",
            include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
            18,
            5,
        ),
        (
            "devnet-block-533729156.bundle",
            include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
            94,
            13,
        ),
        (
            "devnet-block-533729157.bundle",
            include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
            15,
            1,
        ),
        (
            "devnet-block-533907253.bundle",
            include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907253.bundle"),
            18,
            6,
        ),
        (
            "devnet-block-533907254.bundle",
            include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907254.bundle"),
            8,
            1,
        ),
        (
            "devnet-block-533907255.bundle",
            include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907255.bundle"),
            9,
            1,
        ),
        (
            "devnet-block-533944950.bundle",
            include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944950.bundle"),
            9,
            0,
        ),
        (
            "devnet-block-533944951.bundle",
            include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944951.bundle"),
            8,
            2,
        ),
        (
            "devnet-block-533944952.bundle",
            include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944952.bundle"),
            110,
            1,
        ),
    ];
    let (mut total, mut covered, mut matched, mut diverged, mut vote_ixs) = (0, 0, 0, 0, 0);
    for (label, text, want_total, want_covered) in fixtures {
        let bundle = parse_block_bundle(text)
            .unwrap_or_else(|err| panic!("{label}: cached fixture must parse: {err}"));
        let report = replay_block(&bundle, &ReplayOptions::default());
        assert_eq!(
            (report.total, report.covered),
            (want_total, want_covered),
            "{label}"
        );
        for entry in &report.entries {
            for ix in &entry.classification.instructions {
                if ix.program_id == VOTE_PROGRAM_ID {
                    vote_ixs += 1;
                }
            }
        }
        total += report.total;
        covered += report.covered;
        matched += report.matched_txs;
        diverged += report.diverged_txs;
    }
    assert_eq!(
        (total, covered, matched, diverged, vote_ixs),
        (289, 30, 2, 0, 0)
    );
}

// ---- Replay: covered shapes commit and match ----

#[test]
fn replay_vote_sequence_matches() {
    let payer = keypair(1); // initial withdrawer
    let new_withdrawer = keypair(2);
    let new_node = keypair(3);
    let vote = keypair(7).1;
    let recipient = keypair(8).1;
    let node = keypair(9).1;

    // Tx1: UpdateCommission 10. Keys: payer WS, vote W, vote
    // program R.
    let wire1 = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, VOTE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1, 0], commission_data(10))],
    );
    // Tx2: Authorize withdrawer payer -> new_withdrawer.
    // Keys: payer WS, new RS, vote W, clock R, vote program R.
    let wire2 = build_signed(
        &[payer, new_withdrawer],
        vec![
            payer.1,
            new_withdrawer.1,
            vote,
            CLOCK_SYSVAR_ID,
            VOTE_PROGRAM_ID,
        ],
        (2, 1, 2),
        vec![(4, vec![2, 3, 0], authorize_data(new_withdrawer.1, 1))],
    );
    // Tx3: UpdateCommission 20 signed by the new withdrawer.
    // Keys: payer WS, new RS, vote W, vote program R.
    let wire3 = build_signed(
        &[payer, new_withdrawer],
        vec![payer.1, new_withdrawer.1, vote, VOTE_PROGRAM_ID],
        (2, 1, 1),
        vec![(3, vec![2, 1], commission_data(20))],
    );
    // Tx4: Withdraw 400,000 to recipient, reserve retained.
    // Keys: payer WS, new RS, vote W, recipient W, program R.
    let wire4 = build_signed(
        &[payer, new_withdrawer],
        vec![payer.1, new_withdrawer.1, vote, recipient, VOTE_PROGRAM_ID],
        (2, 1, 1),
        vec![(4, vec![2, 3, 1], withdraw_data(400_000))],
    );
    // Tx5: UpdateValidatorIdentity to new_node.
    // Keys: payer WS, new RS, node RS, vote W, program R.
    let wire5 = build_signed(
        &[payer, new_withdrawer, new_node],
        vec![payer.1, new_withdrawer.1, new_node.1, vote, VOTE_PROGRAM_ID],
        (3, 2, 1),
        vec![(4, vec![3, 2, 1], disc(4))],
    );

    let report = replay_block(
        &bundle(vec![
            tx(wire1, OutcomeStatus::Committed, 5_000),
            tx(wire2, OutcomeStatus::Committed, 10_000),
            tx(wire3, OutcomeStatus::Committed, 10_000),
            tx(wire4, OutcomeStatus::Committed, 10_000),
            tx(wire5, OutcomeStatus::Committed, 15_000),
        ]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (vote, vote_account(node, payer.1, 0, 1_000_000)),
        ]),
    );
    assert_eq!(
        (report.covered, report.matched_txs, report.diverged_txs),
        (5, 5, 0),
        "{:?}",
        report
            .entries
            .iter()
            .map(|e| &e.classification.reasons)
            .collect::<Vec<_>>()
    );
    assert_eq!(report.final_balances[&payer.1], 10_000_000 - 50_000);
    assert_eq!(report.final_balances[&vote], reserve() + 600_000);
    assert_eq!(report.final_balances[&recipient], 400_000);
}

#[test]
fn replay_authorize_checked_and_seed_forms_match() {
    let payer = keypair(1);
    let new_withdrawer = keypair(2);
    let vote = keypair(7).1;
    let node = keypair(9).1;

    // AuthorizeChecked: new authority is the trailing signer.
    // Keys: payer WS, new RS, vote W, clock R, program R.
    let wire = build_signed(
        &[payer, new_withdrawer],
        vec![
            payer.1,
            new_withdrawer.1,
            vote,
            CLOCK_SYSVAR_ID,
            VOTE_PROGRAM_ID,
        ],
        (2, 1, 2),
        vec![(4, vec![2, 3, 0, 1], authorize_checked_data(1))],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 10_000)]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (vote, vote_account(node, payer.1, 0, 0)),
        ]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1), "checked");

    // AuthorizeWithSeed: stored withdrawer is the seed-derived
    // authority of the base signer (payer).
    let derived = derive_vote_authority(&payer.1, "seed", &VOTE_PROGRAM_ID);
    // Keys: payer WS, vote W, clock R, program R.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, CLOCK_SYSVAR_ID, VOTE_PROGRAM_ID],
        (1, 0, 2),
        vec![(
            3,
            vec![1, 2, 0],
            authorize_with_seed_data(new_withdrawer.1, 1, "seed", VOTE_PROGRAM_ID),
        )],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (vote, vote_account(node, derived, 0, 0)),
        ]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1), "with-seed");

    // AuthorizeCheckedWithSeed: derived current authority, new
    // authority is the trailing signer.
    // Keys: payer WS, new RS, vote W, clock R, program R.
    let wire = build_signed(
        &[payer, new_withdrawer],
        vec![
            payer.1,
            new_withdrawer.1,
            vote,
            CLOCK_SYSVAR_ID,
            VOTE_PROGRAM_ID,
        ],
        (2, 1, 2),
        vec![(
            4,
            vec![2, 3, 0, 1],
            authorize_checked_with_seed_data(1, "seed", VOTE_PROGRAM_ID),
        )],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 10_000)]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (vote, vote_account(node, derived, 0, 0)),
        ]),
    );
    assert_eq!(
        (report.covered, report.matched_txs),
        (1, 1),
        "checked-with-seed"
    );
}

#[test]
fn replay_synthetic_absent_vote_execution_fails_labelled() {
    let payer = keypair(1);
    let vote = keypair(7).1;
    // Covered shape, absent vote account: synthetic state
    // invents no vote account, so this execution-fails with
    // the fee and matches only a recorded failure.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, VOTE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1, 0], commission_data(10))],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
        &ReplayOptions::default(),
    );
    assert_eq!(
        (report.covered, report.matched_txs, report.diverged_txs),
        (1, 1, 0)
    );
    assert_eq!(
        report.final_balances[&payer.1],
        SYNTHETIC_ACCOUNT_LAMPORTS - 5_000
    );
    assert!(!report.final_balances.contains_key(&vote));
}

// ---- Replay: uncovered shapes are not executed ----

#[test]
fn replay_uncovered_vote_shapes_are_not_executed() {
    let payer = keypair(1);
    let vote = keypair(7).1;
    let other = keypair(2).1;
    let node = keypair(9).1;
    // (label, keys, header, ix accounts, data, detail fragment)
    let cases: Vec<(&str, Vec<[u8; 32]>, (u8, u8, u8), Vec<u8>, Vec<u8>, &str)> = vec![
        (
            "voter authorize",
            vec![payer.1, vote, CLOCK_SYSVAR_ID, VOTE_PROGRAM_ID],
            (1, 0, 2),
            vec![1, 2, 0],
            authorize_data(other, 0),
            "voter rotation",
        ),
        (
            "initialize",
            vec![payer.1, vote, CLOCK_SYSVAR_ID, VOTE_PROGRAM_ID],
            (1, 0, 2),
            vec![1, 2],
            {
                let mut d = disc(0);
                d.resize(101, 0);
                d
            },
            "initialization needs the clock epoch",
        ),
        (
            "update-commission-collector",
            vec![payer.1, vote, VOTE_PROGRAM_ID],
            (1, 0, 1),
            vec![1, 0],
            {
                let mut d = disc(17);
                d.extend_from_slice(&0u32.to_le_bytes());
                d
            },
            "VoteStateV4",
        ),
        (
            "deposit-delegator-rewards",
            vec![payer.1, vote, VOTE_PROGRAM_ID],
            (1, 0, 1),
            vec![1, 0],
            {
                let mut d = disc(19);
                d.extend_from_slice(&1_000u64.to_le_bytes());
                d
            },
            "VoteStateV4",
        ),
        (
            "unknown discriminant",
            vec![payer.1, vote, VOTE_PROGRAM_ID],
            (1, 0, 1),
            vec![1],
            disc(99),
            "unknown-99",
        ),
        (
            "withdraw extra account",
            vec![payer.1, vote, other, VOTE_PROGRAM_ID],
            (1, 0, 1),
            vec![1, 2, 0, 2],
            withdraw_data(1_000),
            "outside the covered shape (exactly 3)",
        ),
        (
            "authorize wrong clock position",
            vec![payer.1, vote, other, VOTE_PROGRAM_ID],
            (1, 0, 2),
            vec![1, 2, 0],
            authorize_data(other, 1),
            "clock sysvar",
        ),
        (
            "commission authority not signer",
            vec![payer.1, vote, other, VOTE_PROGRAM_ID],
            (1, 0, 2),
            vec![1, 2],
            commission_data(10),
            "authority account is not a signer",
        ),
        (
            "authorize-checked new authority not signer",
            vec![payer.1, vote, CLOCK_SYSVAR_ID, other, VOTE_PROGRAM_ID],
            (1, 0, 3),
            vec![1, 2, 0, 3],
            authorize_checked_data(1),
            "new authority account is not a signer",
        ),
    ];
    for (label, keys, header, accounts, data, fragment) in cases {
        let program_index = (keys.len() - 1) as u8;
        let wire = build_signed(
            std::slice::from_ref(&payer),
            keys,
            header,
            vec![(program_index, accounts, data)],
        );
        let report = replay_block(
            &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
            &funded(&[
                (payer.1, Account::system(10_000_000)),
                (vote, vote_account(node, payer.1, 0, 1_000_000)),
            ]),
        );
        assert_eq!((report.covered, report.uncovered), (0, 1), "{label}");
        assert_eq!(report.compared, 0, "{label}: never compared/matched");
        assert_eq!(report.matched_txs, 0, "{label}");
        assert_eq!(
            report.reason_counts[&ReplayUncoveredKind::UnsupportedNativeShape],
            1,
            "{label}"
        );
        let entry = &report.entries[0];
        assert!(entry.actual.is_none(), "{label}");
        assert!(
            entry
                .classification
                .reasons
                .iter()
                .any(|r| r.detail.contains(fragment)),
            "{label}: {:?}",
            entry.classification.reasons
        );
        assert!(
            !entry.classification.instructions[0].covered_shape,
            "{label}"
        );
        // Not executed: balances untouched.
        assert_eq!(report.final_balances[&payer.1], 10_000_000, "{label}");
        assert_eq!(
            report.final_balances[&vote],
            reserve() + 1_000_000,
            "{label}"
        );
    }
}

#[test]
fn replay_vote_cu_bound_and_priced_default_are_uncovered() {
    let payer = keypair(1);
    let vote = keypair(7).1;
    let node = keypair(9).1;
    let keys = vec![payer.1, vote, VOTE_PROGRAM_ID, COMPUTE_BUDGET_PROGRAM_ID];
    // Explicit CU limit below the 200,000 allocation bound.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        keys.clone(),
        (1, 0, 2),
        vec![
            (3, vec![], encode_set_compute_unit_limit(100_000).to_vec()),
            (2, vec![1, 0], commission_data(10)),
        ],
    );
    // Priority price with no explicit limit: fee would depend
    // on the unmodelled default-limit classification.
    let wire_priced = build_signed(
        std::slice::from_ref(&payer),
        keys.clone(),
        (1, 0, 2),
        vec![
            (3, vec![], encode_set_compute_unit_price(1_000).to_vec()),
            (2, vec![1, 0], commission_data(10)),
        ],
    );
    for (label, wire) in [("below bound", wire), ("priced no limit", wire_priced)] {
        let report = replay_block(
            &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
            &funded(&[
                (payer.1, Account::system(10_000_000)),
                (vote, vote_account(node, payer.1, 0, 0)),
            ]),
        );
        assert_eq!(
            (report.covered, report.uncovered, report.matched_txs),
            (0, 1, 0),
            "{label}"
        );
        assert_eq!(
            report.reason_counts[&ReplayUncoveredKind::UnsupportedNativeShape],
            1,
            "{label}"
        );
        assert_eq!(report.final_balances[&payer.1], 10_000_000, "{label}");
    }
    // Limit exactly covering bound + compute-budget 150 commits.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        keys,
        (1, 0, 2),
        vec![
            (3, vec![], encode_set_compute_unit_limit(200_150).to_vec()),
            (2, vec![1, 0], commission_data(10)),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (vote, vote_account(node, payer.1, 0, 0)),
        ]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));
}

// ---- Replay: covered execution failures keep fee, roll back ----

#[test]
fn replay_vote_execution_failures_keep_fee_and_roll_back() {
    let payer = keypair(1);
    let other = keypair(2);
    let vote = keypair(7).1;
    let recipient = keypair(8).1;
    let node = keypair(9).1;

    // Commission 101: covered shape, execution failure.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, VOTE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1, 0], commission_data(101))],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (vote, vote_account(node, payer.1, 7, 0)),
        ]),
    );
    assert_eq!(
        (report.covered, report.matched_txs),
        (1, 1),
        "commission 101"
    );
    assert_eq!(report.final_balances[&payer.1], 10_000_000 - 5_000);
    assert_eq!(report.final_balances[&vote], reserve());

    // Wrong authority signer: stored withdrawer is payer.
    // Keys: payer WS, other RS, vote W, program R.
    let wire = build_signed(
        &[payer, other],
        vec![payer.1, other.1, vote, VOTE_PROGRAM_ID],
        (2, 1, 1),
        vec![(3, vec![2, 1], commission_data(10))],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 10_000)]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (vote, vote_account(node, payer.1, 0, 0)),
        ]),
    );
    assert_eq!(
        (report.covered, report.matched_txs),
        (1, 1),
        "wrong authority"
    );
    assert_eq!(report.final_balances[&payer.1], 10_000_000 - 10_000);

    // Withdraw below the rent-exempt reserve.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, recipient, VOTE_PROGRAM_ID],
        (1, 0, 1),
        vec![(3, vec![1, 2, 0], withdraw_data(1_000_001))],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (vote, vote_account(node, payer.1, 0, 1_000_000)),
        ]),
    );
    assert_eq!(
        (report.covered, report.matched_txs),
        (1, 1),
        "below reserve"
    );
    assert_eq!(report.final_balances[&vote], reserve() + 1_000_000);
    assert!(!report.final_balances.contains_key(&recipient));

    // V4-tagged vote account: covered shape, execution
    // failure (version named), never approximated as V3.
    let mut v4 = vote_account(node, payer.1, 0, 0);
    v4.data[0..4].copy_from_slice(&3u32.to_le_bytes());
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, VOTE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1, 0], commission_data(10))],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
        &funded(&[(payer.1, Account::system(10_000_000)), (vote, v4)]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1), "v4 account");
    assert_eq!(report.final_balances[&vote], reserve());
}

// ---- Pipeline ----

fn pipeline_state(entries: &[([u8; 32], AccountState)]) -> State {
    let mut state = State::new();
    for (id, account) in entries {
        state.insert(*id, account.clone());
    }
    state
}

fn system_account_state(lamports: u64) -> AccountState {
    AccountState {
        lamports,
        owner: SYSTEM_PROGRAM_ID,
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
}

fn vote_account_state(account: &Account) -> AccountState {
    AccountState {
        lamports: account.lamports,
        owner: account.owner,
        data: account.data.clone(),
        nonce: 0,
        version: 0,
    }
}

#[test]
fn pipeline_vote_sequence_exact_bytes() {
    let payer = keypair(1); // initial withdrawer
    let new_withdrawer = keypair(2);
    let new_node = keypair(3);
    let vote = keypair(7).1;
    let recipient = keypair(8).1;
    let node = keypair(9).1;
    let original = vote_account(node, payer.1, 0, 1_000_000);

    let wire1 = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, VOTE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1, 0], commission_data(10))],
    );
    let wire2 = build_signed(
        &[payer, new_withdrawer],
        vec![
            payer.1,
            new_withdrawer.1,
            vote,
            CLOCK_SYSVAR_ID,
            VOTE_PROGRAM_ID,
        ],
        (2, 1, 2),
        vec![(4, vec![2, 3, 0], authorize_data(new_withdrawer.1, 1))],
    );
    let wire3 = build_signed(
        &[payer, new_withdrawer],
        vec![payer.1, new_withdrawer.1, vote, VOTE_PROGRAM_ID],
        (2, 1, 1),
        vec![(3, vec![2, 1], commission_data(20))],
    );
    let wire4 = build_signed(
        &[payer, new_withdrawer],
        vec![payer.1, new_withdrawer.1, vote, recipient, VOTE_PROGRAM_ID],
        (2, 1, 1),
        vec![(4, vec![2, 3, 1], withdraw_data(400_000))],
    );
    let wire5 = build_signed(
        &[payer, new_withdrawer, new_node],
        vec![payer.1, new_withdrawer.1, new_node.1, vote, VOTE_PROGRAM_ID],
        (3, 2, 1),
        vec![(4, vec![3, 2, 1], disc(4))],
    );

    let mut pipeline = Pipeline::new(pipeline_state(&[
        (payer.1, system_account_state(10_000_000)),
        (vote, vote_account_state(&original)),
    ]));
    let report = pipeline.process_batch(&[wire1, wire2, wire3, wire4, wire5], 1);
    for (i, outcome) in report.outcomes.iter().enumerate() {
        assert_eq!(
            outcome.status,
            PipelineStatus::Committed,
            "tx{i}: {:?}",
            outcome.error
        );
    }
    assert_eq!(report.outcomes[0].fee_charged, 5_000);
    assert_eq!(report.outcomes[4].fee_charged, 15_000);

    let account = pipeline.engine().state.get(&vote).unwrap();
    assert_eq!(account.lamports, reserve() + 600_000);
    assert_eq!(account.owner, VOTE_PROGRAM_ID);
    // Exact field writes: node, withdrawer, commission.
    assert_eq!(&account.data[4..36], &new_node.1);
    assert_eq!(&account.data[36..68], &new_withdrawer.1);
    assert_eq!(account.data[68], 20);
    // Version tag and every tail byte preserved.
    assert_eq!(&account.data[0..4], &original.data[0..4]);
    assert_eq!(&account.data[69..], &original.data[69..]);
    assert_eq!(
        pipeline.engine().state.get(&recipient).unwrap().lamports,
        400_000
    );
    assert_eq!(
        pipeline.engine().state.get(&payer.1).unwrap().lamports,
        10_000_000 - 50_000
    );
}

#[test]
fn pipeline_vote_rejections_and_execution_failures() {
    let payer = keypair(1);
    let other = keypair(2);
    let vote = keypair(7).1;
    let node = keypair(9).1;
    let fresh = || {
        Pipeline::new(pipeline_state(&[
            (payer.1, system_account_state(10_000_000)),
            (vote, vote_account_state(&vote_account(node, payer.1, 7, 0))),
        ]))
    };

    // Voter rotation: admission rejection, no fee.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, CLOCK_SYSVAR_ID, VOTE_PROGRAM_ID],
        (1, 0, 2),
        vec![(3, vec![1, 2, 0], authorize_data(other.1, 0))],
    );
    let mut pipeline = fresh();
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    assert_eq!(
        pipeline.engine().state.get(&payer.1).unwrap().lamports,
        10_000_000
    );

    // TowerSync: admission rejection, no fee.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, VOTE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1, 0], disc(14))],
    );
    let mut pipeline = fresh();
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[0].fee_charged, 0);

    // CU limit below the allocation bound: admission rejection.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, VOTE_PROGRAM_ID, COMPUTE_BUDGET_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (3, vec![], encode_set_compute_unit_limit(100_000).to_vec()),
            (2, vec![1, 0], commission_data(10)),
        ],
    );
    let mut pipeline = fresh();
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[0].fee_charged, 0);

    // Commission 101: execution failure, fee charged, unchanged.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, vote, VOTE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1, 0], commission_data(101))],
    );
    let mut pipeline = fresh();
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[0].fee_charged, 5_000);
    assert_eq!(pipeline.engine().state.get(&vote).unwrap().data[68], 7);

    // Wrong authority: execution failure, fee charged.
    // Keys: payer WS, other RS, vote W, program R.
    let wire = build_signed(
        &[payer, other],
        vec![payer.1, other.1, vote, VOTE_PROGRAM_ID],
        (2, 1, 1),
        vec![(3, vec![2, 1], commission_data(10))],
    );
    let mut pipeline = fresh();
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[0].fee_charged, 10_000);
    assert_eq!(pipeline.engine().state.get(&vote).unwrap().data[68], 7);
}

// ---- Direct shape/apply checks ----

#[test]
fn vote_shape_table_and_apply_preserves_tail_bytes() {
    let payer = keypair(1).1;
    let vote = keypair(7).1;
    let node = keypair(9).1;

    // Covered kinds decode; every other discriminant is
    // outside with a named reason.
    let covered: Vec<Vec<u8>> = vec![
        authorize_data(payer, 1),
        withdraw_data(1_000),
        disc(4),
        commission_data(101), // covered shape, execution-fails
        authorize_checked_data(1),
        authorize_with_seed_data(payer, 1, "seed", VOTE_PROGRAM_ID),
        authorize_checked_with_seed_data(1, "seed", VOTE_PROGRAM_ID),
    ];
    assert_eq!(covered.len(), 7);
    for data in &covered {
        assert!(decode_vote_covered(data).is_ok(), "{data:?}");
    }
    for (kind, fragment) in [
        (0u32, "initialization needs the clock epoch"),
        (2, "tower transition"),
        (6, "tower transition"),
        (8, "tower transition"),
        (12, "tower transition"),
        (14, "tower transition"),
        (15, "tower transition"),
        (16, "BLS proof verification"),
        (17, "VoteStateV4"),
        (18, "VoteStateV4"),
        (19, "VoteStateV4"),
        (99, "unknown-99"),
    ] {
        let mut data = disc(kind);
        data.resize(256, 0);
        let error = decode_vote_covered(&data).expect_err("outside covered subset");
        assert!(
            error.detail.contains(fragment),
            "kind {kind}: {}",
            error.detail
        );
    }
    // Voter rotation in every authorize form is outside.
    for data in [
        authorize_data(payer, 0),
        authorize_checked_data(0),
        authorize_with_seed_data(payer, 0, "seed", VOTE_PROGRAM_ID),
        authorize_checked_with_seed_data(0, "seed", VOTE_PROGRAM_ID),
    ] {
        let error = decode_vote_covered(&data).expect_err("voter rotation outside");
        assert!(error.detail.contains("voter rotation"), "{}", error.detail);
    }

    // Apply preserves version, tail, and zero padding exactly.
    let mut account = vote_account(node, payer, 7, 0);
    account.data.resize(account.data.len() + 100, 0);
    account.lamports = RentParams::CLASSIC
        .minimum_balance(account.data.len() as u64)
        .unwrap();
    let mut state: AccountMap = [(vote, account)].into_iter().collect();
    let metas = [
        AccountMeta::writable(vote),
        AccountMeta::readonly_signer(payer),
    ];
    let covered = vote_covered_shape(&commission_data(42), &metas).expect("covered shape");
    assert_eq!(
        covered,
        VoteCoveredInstruction::UpdateCommission { commission: 42 }
    );
    apply_vote_covered(&mut state, &metas, &covered, &SystemContext::default())
        .expect("apply commission");
    let after = &state[&vote];
    assert_eq!(after.data[68], 42);
    assert_eq!(
        after.data.len(),
        vote_account_data_v3(node, payer, 7).len() + 100
    );
    assert!(after.data[after.data.len() - 100..].iter().all(|b| *b == 0));

    // Non-zero padding is invalid state: execution failure,
    // no write.
    let mut account = vote_account(node, payer, 7, 0);
    account.data.push(1);
    let mut state: AccountMap = [(vote, account)].into_iter().collect();
    let error = apply_vote_covered(&mut state, &metas, &covered, &SystemContext::default())
        .expect_err("non-zero padding rejected");
    assert!(error.to_string().contains("padding"), "{error}");
    assert_eq!(state[&vote].data[68], 7);
}
