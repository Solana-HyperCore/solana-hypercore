#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! SPL Token coverage in block replay: covered-shape Token
//! instructions execute against the replay state; shapes outside
//! the subset are uncovered as `unsupported-token-shape`.
//!
//! Exact coverage before/after on the saved real-block samples
//! (synthetic labelled pre-state, `ReplayOptions::default()`;
//! synthetic state invents no token/mint accounts):
//! - `fixtures/devnet` (127 txs): before covered 18, after
//!   covered 19 — slot 533729155 tx4 (TransferChecked +
//!   CloseAccount, no other program) flips to covered. It
//!   executes after uncovered transactions against absent token
//!   state, so it is not compared and never matched.
//! - `fixtures/devnet-2026-12-17` (35 txs): before covered 8,
//!   after covered 8 — the 3 Token transactions also invoke
//!   ATA + an application program under a CU limit below the
//!   allocation bound; the sole-ATA transaction stays uncovered
//!   (ATA program not modelled here).
//! - `fixtures/devnet-2026-12-17-0450z` (127 txs): before
//!   covered 2, after covered 3 — slot 533944951 tx1 (v1,
//!   sole MintTo) flips to covered, likewise not compared.
//! - All nine bundles: total 289, covered 28 -> 30, uncovered
//!   261 -> 259, compared 2 -> 2, matched 2 -> 2, diverged
//!   0 -> 0. No synthetic matched claim: both flipped
//!   transactions execution-fail under synthetic state (absent
//!   token accounts are not invented) and are counted
//!   covered-after-uncovered / not-compared, exactly as the
//!   report labels them.

use shc_core::auth::sign_message;
use shc_core::compute_budget::{COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit};
use shc_core::native_programs::SPL_TOKEN_PROGRAM_ID;
use shc_core::system_program::{Account, AccountMap, RentParams};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
};
use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{
    PreState, PreStateSource, ReplayOptions, ReplayUncoveredKind, replay_block,
};

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, sign_message(&secret, b"").1)
}

fn token_data(mint: [u8; 32], owner: [u8; 32], amount: u64) -> Vec<u8> {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(&mint);
    data[32..64].copy_from_slice(&owner);
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    data[108] = 1;
    data
}

fn bundle(txs: Vec<BlockTx>) -> BlockBundle {
    BlockBundle {
        name: "token-coverage-test".to_string(),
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

/// Legacy Token transfer tx: payer/owner signer, source, dest,
/// Token + Compute Budget read-only.
fn token_tx(
    payer: &([u8; 32], [u8; 32]),
    source: [u8; 32],
    dest: [u8; 32],
    instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 2,
    };
    let keys = vec![
        payer.1,
        source,
        dest,
        SPL_TOKEN_PROGRAM_ID,
        COMPUTE_BUDGET_PROGRAM_ID,
    ];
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
    let signature = sign_message(&payer.0, &message).0;
    encode_transaction(&[signature], &message)
}

fn transfer_data(amount: u64) -> Vec<u8> {
    let mut data = vec![3u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data
}

#[test]
fn replay_token_transfer_with_real_prestate_commits_and_matches() {
    let payer = keypair(1);
    let (mint, source, dest) = ([10; 32], [13; 32], [14; 32]);
    let rent = RentParams::CLASSIC.minimum_balance(165).unwrap();
    let mut accounts = AccountMap::new();
    accounts.insert(payer.1, Account::system(10_000_000));
    for (id, owner, amount) in [(source, payer.1, 1_000u64), (dest, [12; 32], 50)] {
        accounts.insert(
            id,
            Account {
                lamports: rent,
                owner: SPL_TOKEN_PROGRAM_ID,
                data: token_data(mint, owner, amount),
                nonce: 0,
                version: 0,
            },
        );
    }
    let wire = token_tx(
        &payer,
        source,
        dest,
        vec![(3, vec![1, 2, 0], transfer_data(400))],
    );
    let options = ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "cov-token-test-prestate".to_string(),
            accounts,
        }),
        ..ReplayOptions::default()
    };
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &options,
    );
    assert_eq!((report.covered, report.uncovered), (1, 0));
    assert_eq!(
        (report.compared, report.matched_txs, report.diverged_txs),
        (1, 1, 0)
    );
    assert_eq!(report.final_balances[&payer.1], 9_995_000);
    // Token amounts moved in replay state (lamports unchanged).
    assert_eq!(report.final_balances[&source], rent);
    assert_eq!(report.final_balances[&dest], rent);
    let entry = &report.entries[0];
    assert_eq!(
        entry.classification.instructions[0].kind,
        "spl-token-transfer"
    );
    assert!(entry.classification.instructions[0].covered_shape);
}

#[test]
fn replay_token_below_bound_and_outside_subset_uncovered() {
    let payer = keypair(1);
    let (source, dest) = ([13; 32], [14; 32]);
    // CU limit below the allocation bound.
    let below = token_tx(
        &payer,
        source,
        dest,
        vec![
            (4, vec![], encode_set_compute_unit_limit(20_000).to_vec()),
            (3, vec![1, 2, 0], transfer_data(1)),
        ],
    );
    // InitializeMint with one account (rent sysvar missing):
    // outside the covered shape.
    let init_mint = token_tx(&payer, source, dest, vec![(3, vec![1], vec![0u8; 35])]);
    let report = replay_block(
        &bundle(vec![
            tx(below, OutcomeStatus::Committed, 5_000),
            tx(init_mint, OutcomeStatus::Committed, 5_000),
        ]),
        &ReplayOptions::default(),
    );
    assert_eq!((report.covered, report.uncovered), (0, 2));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedTokenShape],
        2
    );
    assert_eq!(report.matched_txs, 0);
}

#[test]
fn saved_samples_token_coverage_exact_before_after() {
    // (label, bundle text, total, covered after) — before counts
    // in the module docs; only 533729155 (+1) and 533944951 (+1)
    // move, both sole-Token transactions.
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
    let (mut total, mut covered, mut compared, mut matched, mut diverged) = (0, 0, 0, 0, 0);
    for (label, text, want_total, want_covered) in fixtures {
        let bundle = parse_block_bundle(text)
            .unwrap_or_else(|err| panic!("{label}: cached fixture must parse: {err}"));
        let report = replay_block(&bundle, &ReplayOptions::default());
        assert_eq!(
            (report.total, report.covered, report.uncovered),
            (want_total, want_covered, want_total - want_covered),
            "{label}"
        );
        assert!(report.state_source.is_synthetic(), "{label}");
        total += report.total;
        covered += report.covered;
        compared += report.compared;
        matched += report.matched_txs;
        diverged += report.diverged_txs;
        // The two flipped sole-Token transactions are covered
        // with exact instruction kinds, and neither is matched
        // (synthetic state invents no token accounts).
        if label == "devnet-block-533729155.bundle" {
            let entry = &report.entries[4];
            assert!(entry.classification.covered());
            let kinds: Vec<&str> = entry
                .classification
                .instructions
                .iter()
                .map(|ix| ix.kind.as_str())
                .collect();
            assert_eq!(
                kinds,
                ["spl-token-transfer-checked", "spl-token-close-account"]
            );
        }
        if label == "devnet-block-533944951.bundle" {
            let entry = &report.entries[1];
            assert!(entry.classification.covered());
            assert_eq!(
                entry.classification.instructions[0].kind,
                "spl-token-mint-to"
            );
        }
    }
    // Before: covered 28, uncovered 261. After: covered 30,
    // uncovered 259. Compared/matched/diverged unchanged.
    assert_eq!(
        (total, covered, total - covered, compared, matched, diverged),
        (289, 30, 259, 2, 2, 0)
    );
}
