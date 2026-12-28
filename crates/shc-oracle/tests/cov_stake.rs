#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Stake program coverage: exact covered subset wired into both
//! `shc_core::pipeline` and `block_replay`.
//!
//! Covered (exact data + positional accounts, transition
//! executed): Initialize, InitializeChecked, staker-authority
//! rotation via Authorize / AuthorizeChecked / AuthorizeWithSeed
//! / AuthorizeCheckedWithSeed, and GetMinimumDelegation (no
//! state effect; return data not modelled). Everything else
//! Stake — DelegateStake, Split, Withdraw, Deactivate, Merge,
//! SetLockup(+Checked), DeactivateDelinquent, Redelegate,
//! MoveStake, MoveLamports, and withdrawer rotation in every
//! authorize form — needs epoch / stake-history / vote state
//! neither caller carries and stays uncovered/rejected with the
//! reason named. No fake matched: uncovered transactions are
//! never executed or compared, covered execution failures match
//! only a recorded failure, and synthetic replay state invents
//! no stake accounts.
//!
//! Cached fixture coverage, exact before/after this change
//! (synthetic labelled pre-state, `ReplayOptions::default()`):
//! - `fixtures/devnet` (127 txs): covered 19 before and after
//!   Stake wiring — the sample contains 0 Stake instructions.
//! - `fixtures/devnet-2026-12-17` (35 txs): covered 8 before
//!   and after Stake wiring — 0 Stake instructions.
//! - All nine cached bundles (incl. `devnet-2026-12-17-0450z`)
//!   contain 0 Stake instructions, asserted below; the coverage
//!   gain is therefore exactly the synthetic shapes in this
//!   file, not a fixture gain. (Counts are as of this change;
//!   other programs' coverage work moves them independently.)

use shc_core::compute_budget::{
    COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit, encode_set_compute_unit_price,
};
use shc_core::native_programs::STAKE_PROGRAM_ID;
use shc_core::pipeline::{Pipeline, PipelineStatus};
use shc_core::rent_sysvar::{CLOCK_SYSVAR_ID, RENT_SYSVAR_ID};
use shc_core::stake_program::{
    STAKE_ACCOUNT_BYTES, StakeCoveredInstruction, apply_stake_covered, derive_authority,
    stake_covered_data_shape, stake_covered_shape,
};
use shc_core::state::{AccountState, State};
use shc_core::system_program::{
    Account, AccountMeta, RentParams, SYSTEM_PROGRAM_ID, SystemContext, SystemInstruction,
};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{
    PreState, PreStateSource, ReplayOptions, ReplayUncoveredKind, replay_block,
};

/// Classic rent-exempt minimum for a 200-byte stake account.
const RESERVE: u64 = 2_282_880;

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
        name: "cov-stake-test".to_string(),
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

// ---- Stake instruction data builders (bincode discriminants) ----

fn disc(kind: u32) -> Vec<u8> {
    kind.to_le_bytes().to_vec()
}

fn initialize_data(staker: [u8; 32], withdrawer: [u8; 32]) -> Vec<u8> {
    let mut data = disc(0);
    data.extend_from_slice(&staker);
    data.extend_from_slice(&withdrawer);
    data.extend_from_slice(&0i64.to_le_bytes()); // lockup timestamp
    data.extend_from_slice(&0u64.to_le_bytes()); // lockup epoch
    data.extend_from_slice(&[0; 32]); // lockup custodian
    data
}

fn authorize_data(new_authority: [u8; 32], authorize_type: u32) -> Vec<u8> {
    let mut data = disc(1);
    data.extend_from_slice(&new_authority);
    data.extend_from_slice(&authorize_type.to_le_bytes());
    data
}

fn authorize_checked_data(authorize_type: u32) -> Vec<u8> {
    let mut data = disc(10);
    data.extend_from_slice(&authorize_type.to_le_bytes());
    data
}

fn seed_string(data: &mut Vec<u8>, seed: &str) {
    data.extend_from_slice(&(seed.len() as u64).to_le_bytes());
    data.extend_from_slice(seed.as_bytes());
}

fn authorize_with_seed_data(
    new_authority: [u8; 32],
    authorize_type: u32,
    seed: &str,
    owner: [u8; 32],
) -> Vec<u8> {
    let mut data = disc(8);
    data.extend_from_slice(&new_authority);
    data.extend_from_slice(&authorize_type.to_le_bytes());
    seed_string(&mut data, seed);
    data.extend_from_slice(&owner);
    data
}

fn authorize_checked_with_seed_data(authorize_type: u32, seed: &str, owner: [u8; 32]) -> Vec<u8> {
    let mut data = disc(11);
    data.extend_from_slice(&authorize_type.to_le_bytes());
    seed_string(&mut data, seed);
    data.extend_from_slice(&owner);
    data
}

/// Uninitialized stake-owned account, funded at reserve + extra.
fn uninitialized_stake(extra: u64) -> Account {
    Account {
        lamports: RESERVE + extra,
        owner: STAKE_PROGRAM_ID,
        data: vec![0; STAKE_ACCOUNT_BYTES],
        nonce: 0,
        version: 0,
    }
}

/// Initialized stake account data with the given authorities.
fn initialized_stake_data(staker: [u8; 32], withdrawer: [u8; 32]) -> Vec<u8> {
    let mut data = vec![0u8; STAKE_ACCOUNT_BYTES];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..12].copy_from_slice(&RESERVE.to_le_bytes());
    data[12..44].copy_from_slice(&staker);
    data[44..76].copy_from_slice(&withdrawer);
    data
}

fn initialized_stake(staker: [u8; 32], withdrawer: [u8; 32], extra: u64) -> Account {
    Account {
        lamports: RESERVE + extra,
        owner: STAKE_PROGRAM_ID,
        data: initialized_stake_data(staker, withdrawer),
        nonce: 0,
        version: 0,
    }
}

// ---- Fixture coverage: exact before/after ----

#[test]
fn cached_fixtures_have_zero_stake_and_unchanged_coverage() {
    // (label, text, total, covered) after this change; before ==
    // after for every bundle because none contains Stake.
    let fixtures: [(&str, &str, usize, usize); 6] = [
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
    ];
    let (mut total, mut covered, mut stake_ixs) = (0, 0, 0);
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
                if ix.program_id == STAKE_PROGRAM_ID {
                    stake_ixs += 1;
                }
            }
        }
        total += report.total;
        covered += report.covered;
    }
    assert_eq!((total, covered, stake_ixs), (162, 27, 0)); // +1 SPL Token covered tx; Stake still 0

    // The remaining cached bundles also contain no Stake
    // instruction (coverage counts there are other programs'
    // moving surface, not asserted here).
    for text in [
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944950.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944951.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944952.bundle"),
    ] {
        let bundle = parse_block_bundle(text).expect("cached fixture parses");
        let report = replay_block(&bundle, &ReplayOptions::default());
        assert!(
            report.entries.iter().all(|entry| entry
                .classification
                .instructions
                .iter()
                .all(|ix| ix.program_id != STAKE_PROGRAM_ID)),
            "0450z fixture unexpectedly contains Stake"
        );
    }
}

// ---- Replay: covered shapes commit and match ----

#[test]
fn replay_create_initialize_authorize_checked_sequence_matches() {
    let payer = keypair(1); // also withdrawer
    let stake = keypair(7);
    let staker_a = keypair(2).1;
    let staker_b = keypair(3);
    let staker_c = keypair(4);
    let create_lamports = RESERVE + 1_000_000;
    // Tx1: CreateAccount + Initialize. Keys: payer WS, stake WS,
    // system R, stake program R, rent R.
    let create = SystemInstruction::CreateAccount {
        lamports: create_lamports,
        space: STAKE_ACCOUNT_BYTES as u64,
        owner: STAKE_PROGRAM_ID,
    }
    .encode();
    let wire1 = build_signed(
        &[payer, stake],
        vec![
            payer.1,
            stake.1,
            SYSTEM_PROGRAM_ID,
            STAKE_PROGRAM_ID,
            RENT_SYSVAR_ID,
        ],
        (2, 0, 3),
        vec![
            (2, vec![0, 1], create),
            (3, vec![1, 4], initialize_data(staker_a, payer.1)),
        ],
    );
    // Tx2: Authorize staker A -> B, signed by withdrawer (payer).
    // Keys: payer WS, stake W, clock R, stake program R.
    let wire2 = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, stake.1, CLOCK_SYSVAR_ID, STAKE_PROGRAM_ID],
        (1, 0, 2),
        vec![(3, vec![1, 2, 0], authorize_data(staker_b.1, 0))],
    );
    // Tx3: AuthorizeChecked staker B -> C (B and C sign, payer
    // pays). Keys: payer WS, B RS, C RS, stake W, stake program R.
    let wire3 = build_signed(
        &[payer, staker_b, staker_c],
        vec![payer.1, staker_b.1, staker_c.1, stake.1, STAKE_PROGRAM_ID],
        (3, 2, 1),
        vec![(4, vec![3, 1, 2], authorize_checked_data(0))],
    );
    let report = replay_block(
        &bundle(vec![
            tx(wire1, OutcomeStatus::Committed, 10_000),
            tx(wire2, OutcomeStatus::Committed, 5_000),
            tx(wire3, OutcomeStatus::Committed, 15_000),
        ]),
        &funded(&[(payer.1, Account::system(10_000_000))]),
    );
    assert_eq!((report.total, report.covered, report.uncovered), (3, 3, 0));
    assert_eq!(
        (report.compared, report.matched_txs, report.diverged_txs),
        (3, 3, 0)
    );
    assert_eq!(
        report.entries[0].classification.instructions[1].kind,
        "stake:initialize"
    );
    assert_eq!(
        report.entries[1].classification.instructions[0].kind,
        "stake:authorize"
    );
    assert_eq!(
        report.entries[2].classification.instructions[0].kind,
        "stake:authorize-checked"
    );
    for entry in &report.entries {
        for ix in &entry.classification.instructions {
            assert!(ix.covered_shape, "{ix:?}");
        }
        // Stake metering unmodelled: CU never compared/matched.
        let actual = entry.actual.as_ref().unwrap();
        assert_eq!(actual.compute_units, None);
    }
    assert_eq!(report.final_balances[&stake.1], create_lamports);
    assert_eq!(
        report.final_balances[&payer.1],
        10_000_000 - create_lamports - 30_000
    );
    assert!(!report.state_source.is_synthetic());
}

#[test]
fn replay_initialize_checked_seed_authorize_and_get_minimum_match() {
    let payer = keypair(1); // withdrawer
    let stake = keypair(7).1;
    let base = keypair(5);
    let owner = STAKE_PROGRAM_ID;
    let derived = derive_authority(&base.1, "cov-stake", &owner);
    let new_staker = keypair(6).1;
    // Tx1: InitializeChecked (staker = derived, withdrawer =
    // payer signer). Keys: payer WS, stake W, derived R, rent R,
    // stake program R.
    let wire1 = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, stake, derived, RENT_SYSVAR_ID, STAKE_PROGRAM_ID],
        (1, 0, 3),
        vec![(4, vec![1, 3, 2, 0], disc(9))],
    );
    // Tx2: AuthorizeWithSeed staker derived -> new_staker, base
    // signs. Keys: payer WS, base RS, stake W, stake program R.
    let wire2 = build_signed(
        &[payer, base],
        vec![payer.1, base.1, stake, STAKE_PROGRAM_ID],
        (2, 1, 1),
        vec![(
            3,
            vec![2, 1],
            authorize_with_seed_data(new_staker, 0, "cov-stake", owner),
        )],
    );
    // Tx3: GetMinimumDelegation, no accounts.
    let wire3 = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, STAKE_PROGRAM_ID],
        (1, 0, 1),
        vec![(1, vec![], disc(13))],
    );
    let report = replay_block(
        &bundle(vec![
            tx(wire1, OutcomeStatus::Committed, 5_000),
            tx(wire2, OutcomeStatus::Committed, 10_000),
            tx(wire3, OutcomeStatus::Committed, 5_000),
        ]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (stake, uninitialized_stake(1_000_000)),
        ]),
    );
    assert_eq!(
        (report.covered, report.matched_txs, report.diverged_txs),
        (3, 3, 0)
    );
    assert_eq!(
        report.entries[0].classification.instructions[0].kind,
        "stake:initialize-checked"
    );
    assert_eq!(
        report.entries[1].classification.instructions[0].kind,
        "stake:authorize-with-seed"
    );
    assert_eq!(
        report.entries[2].classification.instructions[0].kind,
        "stake:get-minimum-delegation"
    );
    assert_eq!(report.final_balances[&stake], RESERVE + 1_000_000);
    assert_eq!(report.final_balances[&payer.1], 10_000_000 - 20_000);
}

#[test]
fn replay_synthetic_create_initialize_matches_labelled_synthetic() {
    // No stake account is invented: create+initialize in one
    // transaction executes against invented payer funding only,
    // and the match carries the synthetic label.
    let payer = keypair(1);
    let stake = keypair(7);
    let create = SystemInstruction::CreateAccount {
        lamports: RESERVE + 500_000,
        space: STAKE_ACCOUNT_BYTES as u64,
        owner: STAKE_PROGRAM_ID,
    }
    .encode();
    let wire = build_signed(
        &[payer, stake],
        vec![
            payer.1,
            stake.1,
            SYSTEM_PROGRAM_ID,
            STAKE_PROGRAM_ID,
            RENT_SYSVAR_ID,
        ],
        (2, 0, 3),
        vec![
            (2, vec![0, 1], create),
            (3, vec![1, 4], initialize_data(payer.1, payer.1)),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 10_000)]),
        &ReplayOptions::default(),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));
    assert!(report.state_source.is_synthetic());
}

// ---- Replay: uncovered shapes never execute or match ----

#[test]
fn replay_uncovered_stake_shapes_are_not_executed() {
    let payer = keypair(1);
    let stake = keypair(7).1;
    let other = keypair(2).1;
    // (label, keys, header, ix accounts, data, detail fragment)
    let cases: Vec<(&str, Vec<[u8; 32]>, (u8, u8, u8), Vec<u8>, Vec<u8>, &str)> = vec![
        (
            "delegate",
            vec![payer.1, stake, STAKE_PROGRAM_ID],
            (1, 0, 1),
            vec![1],
            disc(2),
            "vote-account state",
        ),
        (
            "withdrawer authorize",
            vec![payer.1, stake, STAKE_PROGRAM_ID],
            (1, 0, 1),
            vec![1, 0],
            authorize_data(other, 1),
            "withdrawer rotation needs lockup vs clock",
        ),
        (
            "set-lockup",
            vec![payer.1, stake, STAKE_PROGRAM_ID],
            (1, 0, 1),
            vec![1, 0],
            {
                let mut d = disc(6);
                d.extend_from_slice(&[0, 0, 0]);
                d
            },
            "stored lockup is in force",
        ),
        (
            "split",
            vec![payer.1, stake, other, STAKE_PROGRAM_ID],
            (1, 0, 1),
            vec![1, 2, 0],
            {
                let mut d = disc(3);
                d.extend_from_slice(&1_000_000u64.to_le_bytes());
                d
            },
            "activation state from stake history",
        ),
        (
            "unknown discriminant",
            vec![payer.1, stake, STAKE_PROGRAM_ID],
            (1, 0, 1),
            vec![1],
            disc(99),
            "unknown-99",
        ),
        (
            "initialize extra account",
            vec![payer.1, stake, RENT_SYSVAR_ID, other, STAKE_PROGRAM_ID],
            (1, 0, 3),
            vec![1, 2, 3],
            initialize_data(payer.1, payer.1),
            "outside the covered shape",
        ),
        (
            "initialize wrong rent position",
            vec![payer.1, stake, other, STAKE_PROGRAM_ID],
            (1, 0, 2),
            vec![1, 2],
            initialize_data(payer.1, payer.1),
            "rent sysvar",
        ),
        (
            "authorize-checked new authority not signer",
            vec![payer.1, stake, other, STAKE_PROGRAM_ID],
            (1, 0, 2),
            vec![1, 0, 2],
            authorize_checked_data(0),
            "new authority account is not a signer",
        ),
        (
            "get-minimum-delegation with account",
            vec![payer.1, stake, STAKE_PROGRAM_ID],
            (1, 0, 1),
            vec![1],
            disc(13),
            "outside the covered shape",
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
                (stake, uninitialized_stake(1_000_000)),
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
            report.final_balances[&stake],
            RESERVE + 1_000_000,
            "{label}"
        );
    }
}

#[test]
fn replay_stake_cu_bound_and_priced_default_are_uncovered() {
    let payer = keypair(1);
    let stake = keypair(7).1;
    // Explicit CU limit below the 200,000 allocation bound.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            stake,
            RENT_SYSVAR_ID,
            STAKE_PROGRAM_ID,
            COMPUTE_BUDGET_PROGRAM_ID,
        ],
        (1, 0, 3),
        vec![
            (4, vec![], encode_set_compute_unit_limit(100_000).to_vec()),
            (3, vec![1, 2], initialize_data(payer.1, payer.1)),
        ],
    );
    // Priority price with no explicit limit: fee would depend on
    // the unmodelled default-limit classification.
    let wire_priced = build_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            stake,
            RENT_SYSVAR_ID,
            STAKE_PROGRAM_ID,
            COMPUTE_BUDGET_PROGRAM_ID,
        ],
        (1, 0, 3),
        vec![
            (4, vec![], encode_set_compute_unit_price(1_000).to_vec()),
            (3, vec![1, 2], initialize_data(payer.1, payer.1)),
        ],
    );
    for (label, wire) in [("below bound", wire), ("priced no limit", wire_priced)] {
        let report = replay_block(
            &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
            &funded(&[
                (payer.1, Account::system(10_000_000)),
                (stake, uninitialized_stake(1_000_000)),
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
        vec![
            payer.1,
            stake,
            RENT_SYSVAR_ID,
            STAKE_PROGRAM_ID,
            COMPUTE_BUDGET_PROGRAM_ID,
        ],
        (1, 0, 3),
        vec![
            (4, vec![], encode_set_compute_unit_limit(200_150).to_vec()),
            (3, vec![1, 2], initialize_data(payer.1, payer.1)),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (stake, uninitialized_stake(1_000_000)),
        ]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));
}

// ---- Replay: covered execution failures keep fee, roll back ----

#[test]
fn replay_stake_execution_failures_keep_fee_and_roll_back() {
    let payer = keypair(1);
    let stake = keypair(7).1;
    let destination = keypair(8).1;
    let wrong_authority = keypair(9);
    // (label, wire, pre-state stake, error fragment)
    let init_wire = |payer: &([u8; 32], [u8; 32])| {
        build_signed(
            std::slice::from_ref(payer),
            vec![payer.1, stake, RENT_SYSVAR_ID, STAKE_PROGRAM_ID],
            (1, 0, 2),
            vec![(3, vec![1, 2], initialize_data(payer.1, payer.1))],
        )
    };
    let mut wrong_owner = uninitialized_stake(1_000_000);
    wrong_owner.owner = SYSTEM_PROGRAM_ID;
    let cases: Vec<(&str, Vec<u8>, Option<Account>, &str)> = vec![
        (
            "absent stake account",
            init_wire(&payer),
            None,
            "absent from state",
        ),
        (
            "wrong owner",
            init_wire(&payer),
            Some(wrong_owner),
            "not owned by the stake program",
        ),
        (
            "already initialized",
            init_wire(&payer),
            Some(initialized_stake(payer.1, payer.1, 1_000_000)),
            "already initialized",
        ),
        (
            "underfunded rent",
            init_wire(&payer),
            Some(Account {
                lamports: RESERVE - 1,
                ..uninitialized_stake(0)
            }),
            "rent-exempt minimum",
        ),
    ];
    for (label, wire, stake_state, fragment) in cases {
        let mut entries = vec![(payer.1, Account::system(10_000_000))];
        if let Some(account) = stake_state {
            entries.push((stake, account));
        }
        let report = replay_block(
            &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
            &funded(&entries),
        );
        // Covered, and matched only as a recorded failure.
        assert_eq!((report.covered, report.matched_txs), (1, 1), "{label}");
        let actual = report.entries[0].actual.as_ref().unwrap();
        assert_eq!(actual.status, OutcomeStatus::ExecutionFailed, "{label}");
        assert_eq!(actual.fee_charged, 5_000, "{label}");
        assert!(
            actual
                .error
                .as_deref()
                .unwrap_or_default()
                .contains(fragment),
            "{label}: {actual:?}"
        );
        assert_eq!(
            report.final_balances[&payer.1],
            10_000_000 - 5_000,
            "{label}"
        );
    }

    // Transfer + authorize by a non-authority: whole tx rolls
    // back, fee kept.
    let wire = build_signed(
        &[payer, wrong_authority],
        vec![
            payer.1,
            wrong_authority.1,
            stake,
            destination,
            SYSTEM_PROGRAM_ID,
            STAKE_PROGRAM_ID,
        ],
        (2, 1, 2),
        vec![
            (4, vec![0, 3], system_transfer_data(50_000)),
            (5, vec![2, 1], authorize_data(destination, 0)),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 10_000)]),
        &funded(&[
            (payer.1, Account::system(10_000_000)),
            (stake, initialized_stake(payer.1, payer.1, 1_000_000)),
        ]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));
    assert_eq!(report.final_balances[&payer.1], 10_000_000 - 10_000);
    assert!(!report.final_balances.contains_key(&destination));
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

fn stake_account_state(account: &Account) -> AccountState {
    AccountState {
        lamports: account.lamports,
        owner: account.owner,
        data: account.data.clone(),
        nonce: 0,
        version: 0,
    }
}

#[test]
fn pipeline_create_initialize_then_rotate_staker_exact_bytes() {
    let payer = keypair(1);
    let stake = keypair(7);
    let staker_a = keypair(2).1;
    let staker_b = keypair(3).1;
    let create_lamports = RESERVE + 1_000_000;
    let create = SystemInstruction::CreateAccount {
        lamports: create_lamports,
        space: STAKE_ACCOUNT_BYTES as u64,
        owner: STAKE_PROGRAM_ID,
    }
    .encode();
    let wire1 = build_signed(
        &[payer, stake],
        vec![
            payer.1,
            stake.1,
            SYSTEM_PROGRAM_ID,
            STAKE_PROGRAM_ID,
            RENT_SYSVAR_ID,
        ],
        (2, 0, 3),
        vec![
            (2, vec![0, 1], create),
            (3, vec![1, 4], initialize_data(staker_a, payer.1)),
        ],
    );
    // Rotate staker A -> B signed by withdrawer (payer), new-form
    // account list (no clock sysvar).
    let wire2 = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, stake.1, STAKE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1, 0], authorize_data(staker_b, 0))],
    );
    let mut pipeline = Pipeline::new(pipeline_state(&[(
        payer.1,
        system_account_state(10_000_000),
    )]));
    let report = pipeline.process_batch(&[wire1, wire2], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(report.outcomes[0].fee_charged, 10_000);
    assert_eq!(
        report.outcomes[1].status,
        PipelineStatus::Committed,
        "{:?}",
        report.outcomes[1].error
    );
    assert_eq!(report.outcomes[1].fee_charged, 5_000);
    let account = pipeline.engine().state.get(&stake.1).unwrap();
    assert_eq!(account.lamports, create_lamports);
    assert_eq!(account.owner, STAKE_PROGRAM_ID);
    assert_eq!(account.data.len(), STAKE_ACCOUNT_BYTES);
    assert_eq!(&account.data[0..4], &1u32.to_le_bytes());
    assert_eq!(&account.data[4..12], &RESERVE.to_le_bytes());
    assert_eq!(&account.data[12..44], &staker_b);
    assert_eq!(&account.data[44..76], &payer.1);
    assert!(account.data[76..].iter().all(|b| *b == 0));
    let payer_after = pipeline.engine().state.get(&payer.1).unwrap();
    assert_eq!(payer_after.lamports, 10_000_000 - create_lamports - 15_000);
}

#[test]
fn pipeline_stake_rejections_and_execution_failure() {
    let payer = keypair(1);
    let stake = keypair(7).1;
    let other = keypair(2).1;
    let fresh = || {
        Pipeline::new(pipeline_state(&[
            (payer.1, system_account_state(10_000_000)),
            (stake, stake_account_state(&uninitialized_stake(1_000_000))),
        ]))
    };
    // Delegate: admission rejection, no fee, no state change.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, stake, STAKE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1], disc(2))],
    );
    let mut pipeline = fresh();
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    assert_eq!(report.metrics.rejected_unsupported, 1);
    assert_eq!(
        pipeline.engine().state.get(&payer.1).unwrap().lamports,
        10_000_000
    );
    // Withdrawer rotation: admission rejection (lockup vs clock).
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, stake, STAKE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1, 0], authorize_data(other, 1))],
    );
    let mut pipeline = fresh();
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    // CU limit below the allocation bound: admission rejection.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            stake,
            RENT_SYSVAR_ID,
            STAKE_PROGRAM_ID,
            COMPUTE_BUDGET_PROGRAM_ID,
        ],
        (1, 0, 3),
        vec![
            (4, vec![], encode_set_compute_unit_limit(100_000).to_vec()),
            (3, vec![1, 2], initialize_data(payer.1, payer.1)),
        ],
    );
    let mut pipeline = fresh();
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    // Initialize an already-initialized account: execution
    // failure, fee charged, data unchanged.
    let mut pipeline = Pipeline::new(pipeline_state(&[
        (payer.1, system_account_state(10_000_000)),
        (
            stake,
            stake_account_state(&initialized_stake(other, other, 1_000_000)),
        ),
    ]));
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, stake, RENT_SYSVAR_ID, STAKE_PROGRAM_ID],
        (1, 0, 2),
        vec![(3, vec![1, 2], initialize_data(payer.1, payer.1))],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[0].fee_charged, 5_000);
    let account = pipeline.engine().state.get(&stake).unwrap();
    assert_eq!(&account.data[12..44], &other);
    // GetMinimumDelegation commits with no state effect.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, STAKE_PROGRAM_ID],
        (1, 0, 1),
        vec![(1, vec![], disc(13))],
    );
    let mut pipeline = fresh();
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(report.outcomes[0].fee_charged, 5_000);
}

// ---- Direct shape/apply checks ----

#[test]
fn stake_shape_table_and_apply_preserves_capacity_bytes() {
    let stake = keypair(7).1;
    let authority = keypair(1).1;
    let metas = [
        AccountMeta::writable(stake),
        AccountMeta::readonly_signer(authority),
    ];
    // Every discriminant: covered kinds pass data shape, the
    // rest are outside with a named reason.
    let amount = |kind: u32| {
        let mut d = disc(kind);
        d.extend_from_slice(&1u64.to_le_bytes());
        d
    };
    let cases: Vec<(Vec<u8>, bool)> = vec![
        (initialize_data(authority, authority), true),
        (authorize_data(authority, 0), true),
        (authorize_data(authority, 1), false),
        (disc(2), false),   // delegate
        (amount(3), false), // split
        (amount(4), false), // withdraw
        (disc(5), false),   // deactivate
        (
            {
                let mut d = disc(6);
                d.extend_from_slice(&[0, 0, 0]);
                d
            },
            false,
        ), // set-lockup
        (disc(7), false),   // merge
        (
            authorize_with_seed_data(authority, 0, "s", STAKE_PROGRAM_ID),
            true,
        ),
        (disc(9), true), // initialize-checked
        (authorize_checked_data(0), true),
        (authorize_checked_data(1), false),
        (
            authorize_checked_with_seed_data(0, "s", STAKE_PROGRAM_ID),
            true,
        ),
        (
            {
                let mut d = disc(12);
                d.extend_from_slice(&[0, 0, 0]);
                d
            },
            false,
        ), // set-lockup-checked
        (disc(13), true), // get-minimum-delegation
        (disc(14), false),
        (disc(15), false),
        (amount(16), false),
        (amount(17), false),
        (disc(18), false),
    ];
    for (data, covered) in cases {
        assert_eq!(
            stake_covered_data_shape(&data).is_ok(),
            covered,
            "data {data:?}"
        );
    }
    // Full shape: authorize needs the authority signer flag.
    assert!(stake_covered_shape(&authorize_data(authority, 0), &metas).is_ok());
    let unsigned = [
        AccountMeta::writable(stake),
        AccountMeta::readonly(authority),
    ];
    assert!(stake_covered_shape(&authorize_data(authority, 0), &unsigned).is_err());

    // Apply initialize preserves capacity bytes past [124, 200).
    let mut account = uninitialized_stake(0);
    account.data[150] = 0xAB;
    account.data[199] = 0xCD;
    let mut state: shc_core::system_program::AccountMap = [(stake, account)].into_iter().collect();
    let ix = StakeCoveredInstruction::Initialize {
        staker: authority,
        withdrawer: authority,
        lockup_timestamp: 0,
        lockup_epoch: 0,
        lockup_custodian: [0; 32],
    };
    apply_stake_covered(
        &mut state,
        &[AccountMeta::writable(stake)],
        &ix,
        &SystemContext::default(),
    )
    .unwrap();
    let after = &state[&stake];
    assert_eq!(&after.data[4..12], &RESERVE.to_le_bytes());
    assert_eq!(after.data[150], 0xAB);
    assert_eq!(after.data[199], 0xCD);
    // Rent parameters are the caller's: classic reserve pinned.
    assert_eq!(
        RentParams::CLASSIC.minimum_balance(STAKE_ACCOUNT_BYTES as u64),
        Some(RESERVE)
    );
}
