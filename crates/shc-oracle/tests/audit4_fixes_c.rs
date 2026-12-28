//! Audit lot 4 track C oracle regressions (replay + sBPF harness).
use shc_core::memo_program::MEMO_PROGRAM_ID;
use shc_core::native_programs::{ED25519_PROGRAM_ID, SECP256R1_PROGRAM_ID};
use shc_core::system_program::{Account, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_oracle::block_bundle::{BlockBundle, BlockTx, OutcomeStatus, TxOutcome};
use shc_oracle::block_replay::{
    BlockReplayVerdict, PreState, PreStateSource, ReplayNotCompared, ReplayOptions,
    ReplayTxVerdict, ReplayUncoveredKind, classify_replay_tx, replay_block,
};
use shc_oracle::sbpf_devnet::{
    HarnessAccount, diff_accounts, parse_input_for_accounts, serialize_input,
};

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn build_signed(
    payer: &([u8; 32], [u8; 32]),
    keys: Vec<[u8; 32]>,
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
    let message = encode_legacy_message(&header, &keys, &[9; 32], &instructions);
    let sig = shc_core::auth::sign_message(&payer.0, &message).0;
    encode_transaction(&[sig], &message)
}

fn transfer(payer: &([u8; 32], [u8; 32]), dest: [u8; 32], lamports: u64) -> Vec<u8> {
    build_signed(
        payer,
        vec![payer.1, dest, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![0, 1], system_transfer_data(lamports))],
    )
}

fn bundle(txs: Vec<BlockTx>) -> BlockBundle {
    BlockBundle {
        name: "audit4-c".to_string(),
        cluster: "synthetic".to_string(),
        provenance: "synthetic-example".to_string(),
        slot: 1,
        parent_slot: Some(0),
        blockhash: None,
        lookups: Vec::new(),
        txs,
        expected_root: None,
    }
}

fn tx(wire: Vec<u8>) -> BlockTx {
    BlockTx {
        wire_bytes: wire,
        expected: Some(TxOutcome {
            status: OutcomeStatus::Committed,
            fee_lamports: Some(5_000),
            compute_units: Some(150),
        }),
    }
}

fn funded(payer: [u8; 32]) -> ReplayOptions {
    ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "test".to_string(),
            accounts: [(payer, Account::system(1_000_000))].into_iter().collect(),
        }),
        ..ReplayOptions::default()
    }
}

// Covered after uncovered is not compared; status-only is
// not fully_covered; full evidence (fee+CU+balances+pinned root) is.
#[test]
fn c4_04_incomplete_state_and_fully_covered() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let other = keypair(3).1;
    let unsupported = build_signed(
        &payer,
        vec![payer.1, dest, other],
        (1, 0, 1),
        vec![(2, vec![0, 1], system_transfer_data(100))],
    );
    let report = replay_block(
        &bundle(vec![tx(unsupported), tx(transfer(&payer, dest, 10_000))]),
        &funded(payer.1),
    );
    assert_eq!(report.compared, 0);
    assert_eq!(report.matched_txs, 0);
    assert_eq!(report.not_compared_incomplete_state, 1);
    assert_eq!(
        report.entries[1].verdict,
        ReplayTxVerdict::NotCompared(ReplayNotCompared::IncompleteState)
    );

    // Status+fee+CU+balances but no pinned root: not fully covered.
    let mut options = funded(payer.1);
    options.expected_final_balances.insert(dest, 10_000);
    let b = bundle(vec![tx(transfer(&payer, dest, 10_000))]);
    let report = replay_block(&b, &options);
    assert_eq!(
        report.verdict,
        BlockReplayVerdict::ComparedSubsetMatched {
            fully_covered: false,
            synthetic_state: false,
        }
    );
    // Pin the root from the first pass: now fully covered.
    let mut b2 = b.clone();
    b2.expected_root = Some(report.actual_state_root);
    let report2 = replay_block(&b2, &options);
    assert_eq!(
        report2.verdict,
        BlockReplayVerdict::ComparedSubsetMatched {
            fully_covered: true,
            synthetic_state: false,
        }
    );
}

// Over-cap pre-state refused, nothing executed.
#[test]
fn c4_10_prestate_over_cap_refused() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let mut accounts: std::collections::BTreeMap<[u8; 32], Account> =
        [(payer.1, Account::system(1_000_000))]
            .into_iter()
            .collect();
    for i in 0..100_001u32 {
        let mut id = [0u8; 32];
        id[0..4].copy_from_slice(&i.to_le_bytes());
        id[31] = 0xEE;
        accounts.insert(id, Account::system(1));
    }
    let options = ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "over-cap".to_string(),
            accounts,
        }),
        ..ReplayOptions::default()
    };
    let report = replay_block(&bundle(vec![tx(transfer(&payer, dest, 1))]), &options);
    assert_eq!(report.compared, 0);
    assert!(report.entries[0].actual.is_none());
    assert_eq!(
        report.entries[0].verdict,
        ReplayTxVerdict::NotCompared(ReplayNotCompared::PreStateOverCap)
    );
    assert_eq!(report.verdict, BlockReplayVerdict::NothingCompared);
}

// Additional native classified as native shape; memo
// duplicate account uncovered; ed25519 entry cap.
#[test]
fn c4_15_17_09_classification() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    // secp256r1 program instruction.
    let wire = build_signed(
        &payer,
        vec![payer.1, SECP256R1_PROGRAM_ID],
        (1, 0, 1),
        vec![(1, vec![], vec![0, 0])],
    );
    let class = classify_replay_tx(0, &wire, &[]);
    assert!(
        class
            .reasons
            .iter()
            .any(|r| r.kind == ReplayUncoveredKind::UnsupportedNativeShape),
        "{:?}",
        class.reasons
    );
    assert_eq!(class.instructions[0].kind, "secp256r1-precompile");

    // Memo with duplicate account.
    let wire = build_signed(
        &payer,
        vec![payer.1, dest, MEMO_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![0, 0], b"hi".to_vec())],
    );
    let class = classify_replay_tx(0, &wire, &[]);
    assert!(
        class
            .reasons
            .iter()
            .any(|r| r.kind == ReplayUncoveredKind::UnsupportedMemoShape),
        "{:?}",
        class.reasons
    );

    // Ed25519 with 33 entries exceeds covered cap.
    let mut data = vec![33u8, 0];
    data.extend_from_slice(&vec![0u8; 33 * 14]);
    let wire = build_signed(
        &payer,
        vec![payer.1, ED25519_PROGRAM_ID],
        (1, 0, 1),
        vec![(1, vec![], data)],
    );
    let class = classify_replay_tx(0, &wire, &[]);
    assert!(
        class
            .reasons
            .iter()
            .any(|r| r.detail.contains("covered Ed25519 caps")),
        "{:?}",
        class.reasons
    );
}

// Marker rewrite rejected; duplicate padding violation in diff.
#[test]
fn c4_05_marker_and_duplicate_padding() {
    const PROG: [u8; 32] = [200; 32];
    let accts = vec![
        HarnessAccount::new([1; 32], PROG, 1_000, vec![7u8; 4]),
        HarnessAccount::new([2; 32], PROG, 2_000, vec![9u8; 4]),
    ];
    let mut buf = serialize_input(&PROG, &accts, &[]).unwrap();
    // Second record marker offset: count(8) + header(88) + data(4)
    // + reserve(10240) + rent_epoch(8), aligned.
    let second = 8 + 88 + 4 + 10_240 + 4 + 8; // +4 align pad
    assert_eq!(buf[second], 0xff);
    buf[second] = 0; // rewrite full record as duplicate of 0
    assert!(parse_input_for_accounts(&buf, &accts).is_err());

    // Duplicate account with nonzero padding -> diff violation.
    let dup_accts = vec![
        HarnessAccount::new([1; 32], PROG, 1_000, vec![7u8; 4]),
        HarnessAccount::new([1; 32], PROG, 1_000, vec![7u8; 4]),
    ];
    let mut buf = serialize_input(&PROG, &dup_accts, &[]).unwrap();
    let dup_off = 8 + 88 + 4 + 10_240 + 4 + 8;
    assert_eq!(buf[dup_off], 0);
    buf[dup_off + 1] = 0xAA; // padding byte
    let (parsed, _, _) = parse_input_for_accounts(&buf, &dup_accts).unwrap();
    let diffs = diff_accounts(&PROG, &dup_accts, &parsed);
    assert!(
        diffs
            .iter()
            .any(|d| d.violations.iter().any(|v| v.contains("duplicate"))),
        "{diffs:?}"
    );
}
