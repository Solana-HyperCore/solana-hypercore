#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! ALT coverage in block replay: ALT program instructions execute
//! in the covered subset, and v0 lookups resolve from fetched
//! contents / pre-state ALT accounts with exact slot rules.
//!
//! Exact coverage before/after on the saved real-block samples
//! (all three sets contain zero ALT-program transactions and no
//! declared lookup contents, so ALT wiring cannot change them):
//! - `fixtures/devnet` (slots 533729155-157): before 18/127
//!   covered, 109 uncovered; after 18/127 covered, 109 uncovered.
//! - `fixtures/devnet-2026-12-17` (533907253-255): before 8/35
//!   covered, 27 uncovered; after 8/35 covered, 27 uncovered.
//! - `fixtures/devnet-2026-12-17-0450z` (533944950-952): before
//!   2/127 covered, 125 uncovered; after 2/127 covered, 125
//!   uncovered.
//!   The gain is in the synthetic exact shapes below: ALT
//!   create/extend/freeze/deactivate/close and v0 resolution from
//!   real table accounts / fetched contents, previously uncovered
//!   (`unsupported-native-shape` / `lookup-table-missing`).

use shc_core::alt_program::{ALT_PROGRAM_ID, AltAccount, find_table_address};
use shc_core::system_program::{Account, RentParams, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    encode_v0_message, system_transfer_data,
};
use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{
    AltContents, PreState, PreStateSource, ReplayOptions, ReplayUncoveredKind, replay_block,
};

const SLOT: u64 = 1_000;

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn rent_min(data_len: u64) -> u64 {
    RentParams::CLASSIC.minimum_balance(data_len).unwrap()
}

fn bundle(txs: Vec<BlockTx>) -> BlockBundle {
    BlockBundle {
        name: "alt-coverage-test".to_string(),
        cluster: "synthetic".to_string(),
        provenance: "synthetic-example".to_string(),
        slot: SLOT,
        parent_slot: Some(SLOT - 1),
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

fn options(entries: &[([u8; 32], Account)]) -> ReplayOptions {
    ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "synthetic-test-pre-state".to_string(),
            accounts: entries.iter().cloned().collect(),
        }),
        slot_hashes: Some(vec![SLOT - 1, SLOT - 2]),
        ..ReplayOptions::default()
    }
}

fn alt_table_account(table: &AltAccount) -> Account {
    Account {
        lamports: rent_min(table.encode().len() as u64),
        owner: ALT_PROGRAM_ID,
        data: table.encode(),
        nonce: 0,
        version: 0,
    }
}

fn usable_table(authority: [u8; 32], addresses: Vec<[u8; 32]>) -> AltAccount {
    AltAccount {
        deactivation_slot: u64::MAX,
        last_extended_slot: 10,
        last_extended_slot_start_index: 0,
        authority: Some(authority),
        addresses,
    }
}

/// Legacy ALT tx: keys [payer, table, system, ALT], payer is
/// authority and payer.
fn alt_tx(
    payer: &([u8; 32], [u8; 32]),
    table_id: [u8; 32],
    instructions: Vec<(Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 2,
    };
    let keys = vec![payer.1, table_id, SYSTEM_PROGRAM_ID, ALT_PROGRAM_ID];
    let instructions: Vec<CompiledInstruction> = instructions
        .into_iter()
        .map(|(account_indices, data)| CompiledInstruction {
            program_id_index: 3,
            account_indices,
            data,
        })
        .collect();
    let message = encode_legacy_message(&header, &keys, &[9; 32], &instructions);
    encode_transaction(
        &[shc_core::auth::sign_message(&payer.0, &message).0],
        &message,
    )
}

fn create_data(recent_slot: u64, bump: u8) -> Vec<u8> {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&recent_slot.to_le_bytes());
    data.push(bump);
    data
}

fn extend_data(addresses: &[[u8; 32]]) -> Vec<u8> {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&(addresses.len() as u64).to_le_bytes());
    for address in addresses {
        data.extend_from_slice(address);
    }
    data
}

fn v0_transfer_tx(payer: &([u8; 32], [u8; 32]), table_id: [u8; 32], lamports: u64) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let keys = vec![payer.1, SYSTEM_PROGRAM_ID];
    let instructions = vec![CompiledInstruction {
        program_id_index: 1,
        account_indices: vec![0, 2],
        data: system_transfer_data(lamports),
    }];
    let lookups = vec![AddressLookup {
        account_key: table_id,
        writable_indices: vec![0],
        readonly_indices: vec![],
    }];
    let message = encode_v0_message(&header, &keys, &[9; 32], &instructions, &lookups);
    encode_transaction(
        &[shc_core::auth::sign_message(&payer.0, &message).0],
        &message,
    )
}

#[test]
fn alt_create_extend_covered_and_matched() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let (table_id, bump) = find_table_address(&payer.1, SLOT - 1).unwrap();
    let wire = alt_tx(
        &payer,
        table_id,
        vec![
            (vec![1, 0, 0, 2], create_data(SLOT - 1, bump)),
            (vec![1, 0, 0, 2], extend_data(&[dest])),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &options(&[(payer.1, Account::system(10_000_000))]),
    );
    assert_eq!(
        (
            report.covered,
            report.uncovered,
            report.matched_txs,
            report.diverged_txs
        ),
        (1, 0, 1, 0),
        "{:?}",
        report.entries[0].classification.reasons
    );
    assert_eq!(report.final_balances[&table_id], rent_min(88));

    // Create without slot hashes: uncovered, never guessed.
    let wire = alt_tx(
        &payer,
        table_id,
        vec![(vec![1, 0, 0, 2], create_data(SLOT - 1, bump))],
    );
    let mut opts = options(&[(payer.1, Account::system(10_000_000))]);
    opts.slot_hashes = None;
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &opts,
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedNativeShape],
        1
    );
    assert!(
        report.entries[0].classification.reasons[0]
            .detail
            .contains("slot hashes"),
        "{:?}",
        report.entries[0].classification.reasons
    );
}

#[test]
fn v0_resolves_from_prestate_alt_account_exact_slot_rules() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let table_id = keypair(7).1;
    let table = usable_table(payer.1, vec![dest]);
    let report = replay_block(
        &bundle(vec![tx(
            v0_transfer_tx(&payer, table_id, 50_000),
            OutcomeStatus::Committed,
            5_000,
        )]),
        &options(&[
            (payer.1, Account::system(10_000_000)),
            (table_id, alt_table_account(&table)),
        ]),
    );
    assert_eq!(
        (report.covered, report.matched_txs, report.diverged_txs),
        (1, 1, 0),
        "{:?}",
        report.entries[0].classification.reasons
    );
    assert_eq!(report.final_balances[&dest], 50_000);

    // Extended in the bundle slot: index 0 not usable yet.
    let mut fresh = table.clone();
    fresh.last_extended_slot = SLOT;
    fresh.last_extended_slot_start_index = 0;
    let report = replay_block(
        &bundle(vec![tx(
            v0_transfer_tx(&payer, table_id, 50_000),
            OutcomeStatus::Committed,
            5_000,
        )]),
        &options(&[
            (payer.1, Account::system(10_000_000)),
            (table_id, alt_table_account(&fresh)),
        ]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::LookupIndexOutOfRange],
        1
    );

    // Declared contents conflicting with the pre-state account:
    // invalid table, uncovered, no source silently picked.
    let mut conflict_bundle = bundle(vec![tx(
        v0_transfer_tx(&payer, table_id, 50_000),
        OutcomeStatus::Committed,
        5_000,
    )]);
    conflict_bundle.lookups = vec![(table_id, vec![keypair(3).1])];
    let report = replay_block(
        &conflict_bundle,
        &options(&[
            (payer.1, Account::system(10_000_000)),
            (table_id, alt_table_account(&table)),
        ]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("conflict")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn v0_resolves_from_fetched_contents_exact_filter() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let table_id = keypair(7).1;
    let fetched = AltContents {
        table: table_id,
        addresses: vec![dest],
        source_label: "synthetic-fetch context-slot=999".to_string(),
        deactivation_slot: Some(u64::MAX),
        last_extended_slot: Some(900),
        authority: Some(Some(payer.1)),
    };
    let mut opts = options(&[(payer.1, Account::system(10_000_000))]);
    opts.alt_contents = vec![fetched.clone()];
    let report = replay_block(
        &bundle(vec![tx(
            v0_transfer_tx(&payer, table_id, 50_000),
            OutcomeStatus::Committed,
            5_000,
        )]),
        &opts,
    );
    assert_eq!(
        (report.covered, report.matched_txs),
        (1, 1),
        "{:?}",
        report.entries[0].classification.reasons
    );
    assert_eq!(report.final_balances[&dest], 50_000);

    // Fetched table extended at the bundle slot: usable slice
    // cannot be decided from the fetched shape; refused.
    let mut late = fetched.clone();
    late.last_extended_slot = Some(SLOT);
    let mut opts = options(&[(payer.1, Account::system(10_000_000))]);
    opts.alt_contents = vec![late];
    let report = replay_block(
        &bundle(vec![tx(
            v0_transfer_tx(&payer, table_id, 50_000),
            OutcomeStatus::Committed,
            5_000,
        )]),
        &opts,
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::LookupTableMissing],
        1
    );

    // Fetched deactivating table without slot hashes: refused.
    let mut deactivating = fetched;
    deactivating.deactivation_slot = Some(950);
    let mut opts = options(&[(payer.1, Account::system(10_000_000))]);
    opts.alt_contents = vec![deactivating];
    opts.slot_hashes = None;
    let report = replay_block(
        &bundle(vec![tx(
            v0_transfer_tx(&payer, table_id, 50_000),
            OutcomeStatus::Committed,
            5_000,
        )]),
        &opts,
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
}

#[test]
fn alt_close_covered_with_slot_hashes_only() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let table_id = keypair(7).1;
    let mut table = usable_table(payer.1, vec![dest]);
    table.deactivation_slot = 10;
    let table_lamports = rent_min(table.encode().len() as u64);
    // Close recipient is the payer (keys[0]).
    let wire = alt_tx(
        &payer,
        table_id,
        vec![(vec![1, 0, 0], 4u32.to_le_bytes().to_vec())],
    );
    let report = replay_block(
        &bundle(vec![tx(wire.clone(), OutcomeStatus::Committed, 5_000)]),
        &options(&[
            (payer.1, Account::system(10_000_000)),
            (table_id, alt_table_account(&table)),
        ]),
    );
    assert_eq!(
        (report.covered, report.matched_txs, report.diverged_txs),
        (1, 1, 0),
        "{:?}",
        report.entries[0].classification.reasons
    );
    assert_eq!(
        report.final_balances[&payer.1],
        10_000_000 - 5_000 + table_lamports
    );

    let mut opts = options(&[
        (payer.1, Account::system(10_000_000)),
        (table_id, alt_table_account(&table)),
    ]);
    opts.slot_hashes = None;
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &opts,
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
}

#[test]
fn saved_samples_coverage_unchanged_exact() {
    // (label, bundle text, total, covered) — before == after:
    // zero ALT-program transactions in every saved sample.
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
    let (mut total, mut covered) = (0usize, 0usize);
    for (label, text, want_total, want_covered) in fixtures {
        let bundle = parse_block_bundle(text)
            .unwrap_or_else(|err| panic!("{label}: cached fixture must parse: {err}"));
        let report = replay_block(&bundle, &ReplayOptions::default());
        assert_eq!(report.total, want_total, "{label}");
        assert_eq!(report.covered, want_covered, "{label}");
        assert_eq!(report.uncovered, want_total - want_covered, "{label}");
        assert_eq!(report.diverged_txs, 0, "{label}");
        total += report.total;
        covered += report.covered;
    }
    // 19/127 + 8/35 + 3/127 = 30/289, uncovered 259
    // (re-measured after SPL Token coverage flipped
    // 533729155 tx4 and 533944951 tx1; ALT itself flips none).
    assert_eq!((total, covered, total - covered), (289, 30, 259));
}
