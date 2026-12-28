#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Native/precompile coverage tests for `block_replay`.
//!
//! Covered native shapes: Ed25519 precompile with strict
//! verification passing (cross-instruction references included)
//! and upgradeable-loader `Write` with modelled account checks.
//! Everything else native (Secp256k1 shape-only, Vote, Stake,
//! Config, other loader variants, unknown
//! discriminants, malformed shapes, Ed25519 strict failures) is
//! uncovered with `unsupported-native-shape`, never executed on
//! classification alone.
//!
//! Cached devnet fixtures (`fixtures/devnet/*.bundle`, real
//! finalized devnet blocks exported 2026-12-16, synthetic labelled
//! pre-state) exact before/after:
//! - before: total 127, covered 3, matched 3, diverged 0,
//!   uncovered 124 (per bundle 18/0/0, 94/2/2, 15/1/1);
//! - after: total 127, covered 18, matched 18, diverged 0,
//!   uncovered 109 (per bundle 18/4/4, 94/13/13, 15/1/1).
//!   The gain is the 15 single-instruction loader `Write`
//!   transactions. All 6 Ed25519 transactions also invoke an
//!   application program and stay uncovered for that program (their
//!   Ed25519 entries strict-verify); the one Memo transaction under
//!   a 150,000 CU limit stays uncovered because Memo metering
//!   below the 200,000 allocation bound is unmodelled. Matched
//!   under synthetic labelled state is status/fee evidence under
//!   invented funding/buffers only, not source-chain state evidence
//!   and not client equivalence.

use shc_core::compute_budget::{
    COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit, encode_set_compute_unit_price,
};
use shc_core::memo_program::MEMO_PROGRAM_ID;
use shc_core::native_programs::{
    ADDRESS_LOOKUP_TABLE_PROGRAM_ID, BPF_LOADER_UPGRADEABLE_PROGRAM_ID, CONFIG_PROGRAM_ID,
    ED25519_PROGRAM_ID, SECP256K1_PROGRAM_ID, STAKE_PROGRAM_ID, VOTE_PROGRAM_ID,
};
use shc_core::system_program::{Account, RentParams, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_core::wire_v1::{
    HeaderV1, InstructionV1, TransactionConfigV1, encode_v1_message, encode_v1_transaction,
};
use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{
    LOADER_BUFFER_METADATA_BYTES, PreState, PreStateSource, ReplayOptions, ReplayUncoveredKind,
    replay_block,
};

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

/// Signed legacy transaction from (program index, account indices,
/// data) instructions over `account_keys` with the given header.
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
        name: "native-coverage-test".to_string(),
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

/// Self-contained Ed25519 precompile data for one entry signing
/// `message` with `signer` (or, when `message_ix` is set, a
/// message slice at offset 0 of that instruction's data, whose
/// bytes the caller must make equal `message`).
fn ed25519_data(signer: &([u8; 32], [u8; 32]), message: &[u8], message_ix: Option<u16>) -> Vec<u8> {
    let signature = shc_core::auth::sign_message(&signer.0, message).0;
    // Header 2 + one 14-byte record, then signature, key, message.
    let sig_offset = 16u16;
    let key_offset = sig_offset + 64;
    let msg_offset = key_offset + 32;
    let mut data = vec![1u8, 0];
    let record: [u16; 7] = [
        sig_offset,
        u16::MAX,
        key_offset,
        u16::MAX,
        if message_ix.is_some() { 0 } else { msg_offset },
        message.len() as u16,
        message_ix.unwrap_or(u16::MAX),
    ];
    for field in record {
        data.extend_from_slice(&field.to_le_bytes());
    }
    data.extend_from_slice(&signature);
    data.extend_from_slice(&signer.1);
    if message_ix.is_none() {
        data.extend_from_slice(message);
    }
    data
}

fn loader_write_data(offset: u32, bytes: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&offset.to_le_bytes());
    data.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    data.extend_from_slice(bytes);
    data
}

/// A loader-owned `Buffer` account naming `authority`, with
/// `data_len` total bytes, funded at the classic rent minimum.
fn buffer_account(authority: [u8; 32], data_len: usize) -> Account {
    let mut data = vec![0u8; data_len];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4] = 1;
    data[5..LOADER_BUFFER_METADATA_BYTES].copy_from_slice(&authority);
    Account {
        lamports: RentParams::CLASSIC
            .minimum_balance(data_len as u64)
            .unwrap(),
        owner: BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
        data,
        nonce: 0,
        version: 0,
    }
}

/// Payer-as-authority loader `Write` transaction.
fn loader_write_tx(
    payer: &([u8; 32], [u8; 32]),
    buffer: [u8; 32],
    offset: u32,
    bytes: &[u8],
) -> Vec<u8> {
    build_signed(
        std::slice::from_ref(payer),
        vec![payer.1, buffer, BPF_LOADER_UPGRADEABLE_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![1, 0], loader_write_data(offset, bytes))],
    )
}

#[test]
fn cached_devnet_fixtures_native_coverage_exact_counts() {
    // (label, text, total, covered, matched) after native coverage;
    // matched is 0: every covered tx follows an uncovered tx, so
    // Incomplete-state verdicts never count as matched.
    // before counts are in the module docs.
    let fixtures: [(&str, &str, usize, usize, usize); 3] = [
        (
            "devnet-block-533729155.bundle",
            include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
            18,
            5,
            0,
        ),
        (
            "devnet-block-533729156.bundle",
            include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
            94,
            13,
            0,
        ),
        (
            "devnet-block-533729157.bundle",
            include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
            15,
            1,
            0,
        ),
    ];
    let (mut total, mut covered, mut matched, mut diverged, mut uncovered) = (0, 0, 0, 0, 0);
    let mut reason_totals: std::collections::BTreeMap<ReplayUncoveredKind, usize> =
        std::collections::BTreeMap::new();
    for (label, text, want_total, want_covered, want_matched) in fixtures {
        let bundle = parse_block_bundle(text)
            .unwrap_or_else(|err| panic!("{label}: cached fixture must parse: {err}"));
        let report = replay_block(&bundle, &ReplayOptions::default());
        assert_eq!(
            (
                report.total,
                report.covered,
                report.matched_txs,
                report.diverged_txs
            ),
            (want_total, want_covered, want_matched, 0),
            "{label}"
        );
        assert_eq!(report.uncovered, want_total - want_covered, "{label}");
        assert_eq!(report.compared, want_matched, "{label}");
        assert!(report.state_source.is_synthetic(), "{label}");
        total += report.total;
        covered += report.covered;
        matched += report.matched_txs;
        diverged += report.diverged_txs;
        uncovered += report.uncovered;
        for (kind, count) in &report.reason_counts {
            *reason_totals.entry(*kind).or_insert(0) += count;
        }
        // Every covered loader Write matched; every Ed25519
        // instruction is the covered shape but its transaction
        // stays uncovered for an application program.
        for entry in &report.entries {
            for ix in &entry.classification.instructions {
                if ix.kind == "bpf-loader-upgradeable:write" {
                    assert!(entry.classification.covered(), "{label} tx {}", entry.index);
                }
                if ix.kind == "ed25519-precompile" {
                    assert!(
                        !entry.classification.covered(),
                        "{label} tx {}",
                        entry.index
                    );
                    assert!(
                        entry
                            .classification
                            .reasons
                            .iter()
                            .any(|r| r.kind == ReplayUncoveredKind::UnsupportedProgram),
                        "{label} tx {}: {:?}",
                        entry.index,
                        entry.classification.reasons
                    );
                }
            }
        }
    }
    assert_eq!(
        (total, covered, matched, diverged, uncovered),
        (127, 19, 0, 0, 108)
    );
    assert_eq!(reason_totals[&ReplayUncoveredKind::UnsupportedProgram], 107);
    assert_eq!(reason_totals[&ReplayUncoveredKind::UnsupportedMemoShape], 2);
    assert_eq!(reason_totals[&ReplayUncoveredKind::LookupTableMissing], 3);
    // One priced Ed25519 transaction (533729156 tx 14) also names
    // the default-limit fee ambiguity; the other five Ed25519
    // transactions are uncovered only for their app program.
    assert_eq!(
        reason_totals[&ReplayUncoveredKind::UnsupportedNativeShape],
        1
    );
    // One uncovered transaction (533729156 tx9) also carries a
    // covered-shape SPL Token transfer under a CU limit below
    // the allocation bound: named unsupported-token-shape.
    assert_eq!(
        reason_totals[&ReplayUncoveredKind::UnsupportedTokenShape],
        1
    );
}

#[test]
fn ed25519_self_contained_and_cross_instruction_covered_and_matched() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let attester = keypair(3);
    // Ed25519 (self-contained) + System transfer.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, destination, SYSTEM_PROGRAM_ID, ED25519_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (3, vec![], ed25519_data(&attester, b"attest-42", None)),
            (2, vec![0, 1], system_transfer_data(50_000)),
        ],
    );
    // Memo whose data is the Ed25519 message (cross-instruction
    // reference to instruction 0), then the precompile.
    let wire_cross = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, MEMO_PROGRAM_ID, ED25519_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (1, vec![0], b"hello-memo".to_vec()),
            (2, vec![], ed25519_data(&attester, b"hello-memo", Some(0))),
        ],
    );
    let report = replay_block(
        &bundle(vec![
            tx(wire, OutcomeStatus::Committed, 5_000),
            tx(wire_cross, OutcomeStatus::Committed, 5_000),
        ]),
        &funded(&[(payer.1, Account::system(1_000_000))]),
    );
    assert_eq!((report.total, report.covered, report.uncovered), (2, 2, 0));
    assert_eq!(
        (report.compared, report.matched_txs, report.diverged_txs),
        (2, 2, 0)
    );
    assert_eq!(
        report.entries[0].classification.instructions[0].kind,
        "ed25519-precompile"
    );
    assert_eq!(report.final_balances[&destination], 50_000);
    assert_eq!(report.final_balances[&payer.1], 1_000_000 - 10_000 - 50_000);
}

#[test]
fn ed25519_uncovered_shapes_are_not_executed() {
    let payer = keypair(1);
    let attester = keypair(3);
    let mut bad_sig = ed25519_data(&attester, b"attest-42", None);
    bad_sig[16] ^= 0xFF; // first signature byte
    let cases: Vec<(Vec<u8>, Vec<u8>, &str)> = vec![
        // (instruction data, accounts, detail fragment)
        (bad_sig, vec![], "did not strict-verify"),
        (vec![0, 0], vec![], "zero entries"),
        (
            ed25519_data(&attester, b"attest-42", None),
            vec![0],
            "exactly 0 accounts",
        ),
        (vec![1, 0, 7], vec![], "malformed shape"),
    ];
    for (data, accounts, fragment) in cases {
        let wire = build_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, ED25519_PROGRAM_ID],
            (1, 0, 1),
            vec![(1, accounts, data)],
        );
        let report = replay_block(
            &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
            &funded(&[(payer.1, Account::system(1_000_000))]),
        );
        assert_eq!((report.covered, report.uncovered), (0, 1), "{fragment}");
        assert_eq!(report.compared, 0, "{fragment}");
        assert_eq!(
            report.reason_counts[&ReplayUncoveredKind::UnsupportedNativeShape],
            1,
            "{fragment}"
        );
        let entry = &report.entries[0];
        assert!(entry.actual.is_none(), "{fragment}");
        assert!(
            entry.classification.reasons[0].detail.contains(fragment),
            "{fragment}: {:?}",
            entry.classification.reasons
        );
        // Not executed: payer balance untouched.
        assert_eq!(report.final_balances[&payer.1], 1_000_000);
    }
}

#[test]
fn loader_write_against_caller_pre_state_commits_and_checks() {
    let payer = keypair(1);
    let buffer = keypair(4).1;
    let data_len = LOADER_BUFFER_METADATA_BYTES + 64;
    let wire = loader_write_tx(&payer, buffer, 8, b"program-bytes");
    let wire2 = loader_write_tx(&payer, buffer, 32, b"more-bytes");
    let report = replay_block(
        &bundle(vec![
            tx(wire, OutcomeStatus::Committed, 5_000),
            tx(wire2, OutcomeStatus::Committed, 5_000),
        ]),
        &funded(&[
            (payer.1, Account::system(1_000_000)),
            (buffer, buffer_account(payer.1, data_len)),
        ]),
    );
    assert_eq!(
        (report.covered, report.matched_txs, report.diverged_txs),
        (2, 2, 0)
    );
    assert_eq!(
        report.entries[0].classification.instructions[0].kind,
        "bpf-loader-upgradeable:write"
    );
    // Lamports never move for a Write; only fees leave the payer.
    assert_eq!(report.final_balances[&payer.1], 1_000_000 - 10_000);
    assert_eq!(
        report.final_balances[&buffer],
        RentParams::CLASSIC
            .minimum_balance(data_len as u64)
            .unwrap()
    );
    assert!(!report.state_source.is_synthetic());
}

#[test]
fn loader_write_failures_keep_fee_and_roll_back() {
    let payer = keypair(1);
    let buffer = keypair(4).1;
    let other_authority = keypair(5).1;
    let data_len = LOADER_BUFFER_METADATA_BYTES + 16;

    let mut wrong_owner = buffer_account(payer.1, data_len);
    wrong_owner.owner = SYSTEM_PROGRAM_ID;
    let mut not_buffer = buffer_account(payer.1, data_len);
    not_buffer.data[0..4].copy_from_slice(&2u32.to_le_bytes()); // Program state
    // (label, pre-state buffer, write offset, error fragment)
    let cases: Vec<(&str, Option<Account>, u32, &str)> = vec![
        ("absent buffer", None, 0, "absent from replay state"),
        (
            "wrong owner",
            Some(wrong_owner),
            0,
            "not owned by the upgradeable loader",
        ),
        (
            "not buffer state",
            Some(not_buffer),
            0,
            "not in Buffer state",
        ),
        (
            "wrong authority",
            Some(buffer_account(other_authority, data_len)),
            0,
            "does not match buffer authority",
        ),
        (
            "out of bounds",
            Some(buffer_account(payer.1, data_len)),
            8,
            "past buffer data length",
        ),
    ];
    for (label, buffer_state, offset, fragment) in cases {
        let wire = loader_write_tx(&payer, buffer, offset, b"0123456789abcdef");
        let mut entries = vec![(payer.1, Account::system(1_000_000))];
        if let Some(account) = buffer_state {
            entries.push((buffer, account));
        }
        let report = replay_block(
            &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
            &funded(&entries),
        );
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
            1_000_000 - 5_000,
            "{label}"
        );
    }

    // Authority named by the buffer but not a transaction signer.
    let authority = keypair(6).1;
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            buffer,
            authority,
            BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
        ],
        (1, 0, 2),
        vec![(3, vec![1, 2], loader_write_data(0, b"bytes"))],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
        &funded(&[
            (payer.1, Account::system(1_000_000)),
            (buffer, buffer_account(authority, data_len)),
        ]),
    );
    assert_eq!(report.matched_txs, 1);
    assert!(
        report.entries[0]
            .actual
            .as_ref()
            .unwrap()
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("missing required signature")
    );

    // Readonly buffer account.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, buffer, BPF_LOADER_UPGRADEABLE_PROGRAM_ID],
        (1, 0, 2),
        vec![(2, vec![1, 0], loader_write_data(0, b"bytes"))],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
        &funded(&[
            (payer.1, Account::system(1_000_000)),
            (buffer, buffer_account(payer.1, data_len)),
        ]),
    );
    assert_eq!(report.matched_txs, 1);
    assert!(
        report.entries[0]
            .actual
            .as_ref()
            .unwrap()
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("is not writable")
    );
}

#[test]
fn loader_write_synthetic_buffer_is_labelled_invention() {
    let payer = keypair(1);
    let buffer = keypair(4).1;
    let wire = loader_write_tx(&payer, buffer, 100, b"synthetic-bytes");
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &ReplayOptions::default(),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));
    assert!(report.state_source.is_synthetic());
    // Invented buffer: exactly sized to the write end, rent-funded.
    let data_len = (LOADER_BUFFER_METADATA_BYTES + 100 + 15) as u64;
    assert_eq!(
        report.final_balances[&buffer],
        RentParams::CLASSIC.minimum_balance(data_len).unwrap()
    );

    // Conflicting authorities for one buffer: nothing invented,
    // both writes execution-fail as absent rather than assuming an
    // authority change.
    let payer2 = keypair(7);
    let report = replay_block(
        &bundle(vec![
            tx(
                loader_write_tx(&payer, buffer, 0, b"bytes"),
                OutcomeStatus::ExecutionFailed,
                5_000,
            ),
            tx(
                loader_write_tx(&payer2, buffer, 0, b"bytes"),
                OutcomeStatus::ExecutionFailed,
                5_000,
            ),
        ]),
        &ReplayOptions::default(),
    );
    assert_eq!(
        (report.covered, report.matched_txs, report.diverged_txs),
        (2, 2, 0)
    );
    assert!(!report.final_balances.contains_key(&buffer));

    // Oversized write end: not seeded (allocation cap), fails absent.
    let report = replay_block(
        &bundle(vec![tx(
            loader_write_tx(&payer, buffer, 20_000_000, b"bytes"),
            OutcomeStatus::ExecutionFailed,
            5_000,
        )]),
        &ReplayOptions::default(),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));
    assert!(!report.final_balances.contains_key(&buffer));
}

#[test]
fn other_native_shapes_uncovered_with_precise_reasons() {
    let payer = keypair(1);
    // Secp256k1 shape-valid data: count 1, one 11-byte record,
    // 65-byte signature (recovery id 0), 20-byte eth address,
    // 3-byte message. Shape only; never verified here.
    let mut secp = vec![1u8];
    secp.extend_from_slice(&12u16.to_le_bytes());
    secp.push(u8::MAX);
    secp.extend_from_slice(&77u16.to_le_bytes());
    secp.push(u8::MAX);
    secp.extend_from_slice(&97u16.to_le_bytes());
    secp.extend_from_slice(&3u16.to_le_bytes());
    secp.push(u8::MAX);
    secp.extend_from_slice(&[7u8; 65]);
    secp.extend_from_slice(&[8u8; 20]);
    secp.extend_from_slice(b"msg");

    let mut vote_withdraw = 3u32.to_le_bytes().to_vec();
    vote_withdraw.extend_from_slice(&1_000u64.to_le_bytes());
    let mut config_store = 0u64.to_le_bytes().to_vec();
    config_store.extend_from_slice(b"config-data");

    // (program, data, kind label, detail fragment)
    let cases: Vec<([u8; 32], Vec<u8>, &str, &str)> = vec![
        (
            SECP256K1_PROGRAM_ID,
            secp,
            "secp256k1-precompile",
            "no secp256k1/keccak verification primitive",
        ),
        (
            VOTE_PROGRAM_ID,
            vote_withdraw,
            "vote:withdraw",
            "outside the covered shape (exactly 3)",
        ),
        (
            STAKE_PROGRAM_ID,
            5u32.to_le_bytes().to_vec(),
            "stake:deactivate",
            "deactivation writes the current epoch from the clock sysvar",
        ),
        (
            CONFIG_PROGRAM_ID,
            config_store,
            "config:store",
            "config store state transition not modelled",
        ),
        (
            ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            1u32.to_le_bytes().to_vec(),
            "address-lookup-table:freeze-lookup-table",
            "outside the covered strict subset",
        ),
        (
            BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
            5u32.to_le_bytes().to_vec(),
            "bpf-loader-upgradeable:close",
            "loader state transition not modelled (only Write is)",
        ),
        (
            VOTE_PROGRAM_ID,
            99u32.to_le_bytes().to_vec(),
            "vote:unknown-99",
            "vote shape outside the covered subset",
        ),
    ];
    for (program, data, kind, fragment) in cases {
        let wire = build_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, program],
            (1, 0, 1),
            vec![(1, vec![], data)],
        );
        let report = replay_block(
            &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
            &funded(&[(payer.1, Account::system(1_000_000))]),
        );
        assert_eq!(
            (report.covered, report.uncovered, report.compared),
            (0, 1, 0),
            "{kind}"
        );
        assert_eq!(
            report.reason_counts[&ReplayUncoveredKind::UnsupportedNativeShape],
            1,
            "{kind}"
        );
        let entry = &report.entries[0];
        assert_eq!(entry.classification.instructions[0].kind, kind);
        assert!(entry.actual.is_none(), "{kind}");
        assert!(
            entry.classification.reasons[0].detail.contains(fragment),
            "{kind}: {:?}",
            entry.classification.reasons
        );
        assert_eq!(report.final_balances[&payer.1], 1_000_000, "{kind}");
    }
}

#[test]
fn native_cu_bound_and_priced_default_limit_rules() {
    let payer = keypair(1);
    let attester = keypair(3);
    let buffer = keypair(4).1;

    // Enforced limit below the 200,000 allocation bound: uncovered.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, COMPUTE_BUDGET_PROGRAM_ID, ED25519_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (1, vec![], encode_set_compute_unit_limit(10_000).to_vec()),
            (2, vec![], ed25519_data(&attester, b"attest", None)),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[(payer.1, Account::system(1_000_000))]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert!(
        report.entries[0].classification.reasons[0]
            .detail
            .contains("below the covered native allocation bound 200150"),
        "{:?}",
        report.entries[0].classification.reasons
    );

    // Explicit limit exactly at the bound plus exact costs, with a
    // price: fee is priced against the explicit limit, covered.
    // Priority fee = ceil(1_000 * 200_150 / 1_000_000) = 201.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, COMPUTE_BUDGET_PROGRAM_ID, ED25519_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (1, vec![], encode_set_compute_unit_limit(200_300).to_vec()),
            (1, vec![], encode_set_compute_unit_price(1_000).to_vec()),
            (2, vec![], ed25519_data(&attester, b"attest", None)),
        ],
    );
    // Bound total = 200_000 + 2*150 = 200_300; priority fee =
    // ceil(1_000 * 200_300 / 1_000_000) = 201.
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_201)]),
        &funded(&[(payer.1, Account::system(1_000_000))]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));

    // Price with no explicit limit + covered native instruction:
    // fee would depend on unmodelled default classification.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            buffer,
            COMPUTE_BUDGET_PROGRAM_ID,
            BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
        ],
        (1, 0, 2),
        vec![
            (2, vec![], encode_set_compute_unit_price(1_000).to_vec()),
            (3, vec![1, 0], loader_write_data(0, b"bytes")),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[
            (payer.1, Account::system(1_000_000)),
            (
                buffer,
                buffer_account(payer.1, LOADER_BUFFER_METADATA_BYTES + 16),
            ),
        ]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert!(
        report.entries[0]
            .classification
            .reasons
            .iter()
            .any(|r| r.detail.contains("default-limit classification")),
        "{:?}",
        report.entries[0].classification.reasons
    );

    // Short Memo under a 150,000 limit stays uncovered: the bound
    // is not tightened without a metering model.
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, COMPUTE_BUDGET_PROGRAM_ID, MEMO_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (1, vec![], encode_set_compute_unit_limit(150_000).to_vec()),
            (2, vec![0], b"short memo".to_vec()),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[(payer.1, Account::system(1_000_000))]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedMemoShape],
        1
    );
}

#[test]
fn v1_ed25519_covered_at_bound_loader_write_below_bound_uncovered() {
    let payer = keypair(1);
    let attester = keypair(3);
    let buffer = keypair(4).1;
    let v1_tx = |addresses: &[[u8; 32]], readonly_unsigned: u8, limit: u32, ix: InstructionV1| {
        let header = HeaderV1 {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: readonly_unsigned,
        };
        let config = TransactionConfigV1 {
            priority_fee_lamports: None,
            compute_unit_limit: Some(limit),
            loaded_accounts_data_size_limit: Some(1_000_000),
            heap_size: None,
        };
        let message = encode_v1_message(&header, &config, &[9; 32], addresses, &[ix]).unwrap();
        let signature = shc_core::auth::sign_message(&payer.0, &message).0;
        encode_v1_transaction(&message, &[signature])
    };

    let wire = v1_tx(
        &[payer.1, ED25519_PROGRAM_ID],
        1,
        200_000,
        InstructionV1 {
            program_account_index: 1,
            account_indices: vec![],
            data: ed25519_data(&attester, b"v1-attest", None),
        },
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[(payer.1, Account::system(1_000_000))]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));

    let wire = v1_tx(
        &[payer.1, buffer, BPF_LOADER_UPGRADEABLE_PROGRAM_ID],
        1,
        199_999,
        InstructionV1 {
            program_account_index: 2,
            account_indices: vec![1, 0],
            data: loader_write_data(0, b"bytes"),
        },
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[
            (payer.1, Account::system(1_000_000)),
            (
                buffer,
                buffer_account(payer.1, LOADER_BUFFER_METADATA_BYTES + 16),
            ),
        ]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedNativeShape],
        1
    );
}
