#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Coverage tests for `block_replay`: the v1 / compute-budget /
//! System replay paths the pipeline already supports, the honest
//! uncovered taxonomy, and the saved real-block sample.
//!
//! Synthetic bundles are hand-built and labelled as such. The saved
//! fixture (`fixtures/real-block-sample.json`, slot 482183926) is a
//! truncated summary of the bundle-v2 re-export: all 276 transactions
//! exported (54 large v1 transactions over 1,232 bytes represented in
//! full, 0 skipped), but wire bytes carried for only the first 10
//! block transactions. Tests here measure exactly those 10 and assert
//! the summary metadata, so the numbers can never be quoted as
//! whole-block coverage. Whole-block replay numbers (measured on the
//! full bundle, not saved in the repo) are recorded in
//! `docs/ARCHITECTURE.md`.

use shc_core::compute_budget::{
    COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit, encode_set_compute_unit_price,
    encode_set_loaded_accounts_data_size_limit,
};
use shc_core::system_program::{Account, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_core::wire_v1::{
    HeaderV1, InstructionV1, TransactionConfigV1, encode_v1_message, encode_v1_transaction,
};
use shc_oracle::block_bundle::{BlockBundle, BlockTx, OutcomeStatus, TxOutcome};
use shc_oracle::block_replay::{
    PreState, PreStateSource, ReplayOptions, ReplayTxVersion, ReplayUncoveredKind, replay_block,
};

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn bundle(txs: Vec<BlockTx>) -> BlockBundle {
    BlockBundle {
        name: "synthetic-coverage-test".to_string(),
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

fn funded(entries: &[([u8; 32], u64)]) -> ReplayOptions {
    ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "synthetic-test-pre-state".to_string(),
            accounts: entries
                .iter()
                .map(|(id, lamports)| (*id, Account::system(*lamports)))
                .collect(),
        }),
        ..ReplayOptions::default()
    }
}

/// Signed v1 transaction over `addresses` (payer first, readonly
/// unsigned count given) with the given config and instructions.
fn v1_tx(
    payer: &([u8; 32], [u8; 32]),
    addresses: &[[u8; 32]],
    readonly_unsigned: u8,
    config: &TransactionConfigV1,
    instructions: &[InstructionV1],
) -> Vec<u8> {
    let header = HeaderV1 {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: readonly_unsigned,
    };
    let message = encode_v1_message(&header, config, &[9; 32], addresses, instructions).unwrap();
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    encode_v1_transaction(&message, &[signature])
}

fn configured() -> TransactionConfigV1 {
    TransactionConfigV1 {
        priority_fee_lamports: Some(1_234),
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: Some(1_000_000),
        heap_size: None,
    }
}

fn transfer_ix(program_index: u8, lamports: u64) -> InstructionV1 {
    InstructionV1 {
        program_account_index: program_index,
        account_indices: vec![0, 1],
        data: system_transfer_data(lamports),
    }
}

#[test]
fn v1_configured_transfer_is_covered_and_commits() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let wire = v1_tx(
        &payer,
        &[payer.1, destination, SYSTEM_PROGRAM_ID],
        1,
        &configured(),
        &[transfer_ix(2, 250_000)],
    );
    // Fee = 5_000 base + 1_234 config priority fee (total lamports,
    // not a per-CU price).
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 6_234)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.total, report.covered, report.uncovered), (1, 1, 0));
    assert_eq!(report.version_counts[&ReplayTxVersion::V1], 1);
    assert_eq!(report.covered_by_version[&ReplayTxVersion::V1], 1);
    assert_eq!(report.matched_txs, 1);
    assert_eq!(report.final_balances[&destination], 250_000);
    assert_eq!(report.final_balances[&payer.1], 1_000_000 - 6_234 - 250_000);
    assert!(report.to_json().contains("\"version\": \"v1\""));
}

#[test]
fn v1_other_program_is_uncovered_for_the_program_not_the_version() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let other_program = keypair(3).1;
    let wire = v1_tx(
        &payer,
        &[payer.1, destination, SYSTEM_PROGRAM_ID, other_program],
        2,
        &configured(),
        &[
            transfer_ix(2, 1_000),
            InstructionV1 {
                program_account_index: 3,
                account_indices: vec![0],
                data: vec![7, 7, 7],
            },
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 6_234)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedProgram],
        1
    );
    assert!(
        !report
            .reason_counts
            .contains_key(&ReplayUncoveredKind::UnsupportedVersion),
        "v1 must not mask the real gap: {:?}",
        report.reason_counts
    );
    // The gap is named per program id for the next coverage step.
    let program_hex: String = other_program.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(report.uncovered_program_counts[&program_hex], 1);
    assert_eq!(report.not_compared_uncovered, 1);
    assert!(report.entries[0].actual.is_none());
}

#[test]
fn v1_config_above_pipeline_maxima_is_uncovered() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let config = TransactionConfigV1 {
        priority_fee_lamports: None,
        compute_unit_limit: Some(1_400_001), // above MAX_COMPUTE_UNIT_LIMIT
        loaded_accounts_data_size_limit: Some(64 * 1024 * 1024 + 1),
        heap_size: None,
    };
    let wire = v1_tx(
        &payer,
        &[payer.1, destination, SYSTEM_PROGRAM_ID],
        1,
        &config,
        &[transfer_ix(2, 1_000)],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    // Both bounds reported as reasons; the kind counts the tx once.
    assert_eq!(report.entries[0].classification.reasons.len(), 2);
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::InvalidTransactionConfig],
        1
    );
}

#[test]
fn v1_compute_budget_instruction_is_ignored_noop() {
    // Pipeline semantics: in v1, compute-budget instructions are not
    // parsed for configuration. Even undecodable data is a no-op;
    // fee/limits come from the message config.
    let payer = keypair(1);
    let destination = keypair(2).1;
    let wire = v1_tx(
        &payer,
        &[
            payer.1,
            destination,
            SYSTEM_PROGRAM_ID,
            COMPUTE_BUDGET_PROGRAM_ID,
        ],
        2,
        &configured(),
        &[
            InstructionV1 {
                program_account_index: 3,
                account_indices: vec![],
                data: vec![0xFF, 0xFF],
            },
            transfer_ix(2, 10_000),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 6_234)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!(report.covered, 1);
    assert_eq!(report.matched_txs, 1);
    assert_eq!(
        report.entries[0].classification.instructions[0].kind,
        "compute-budget-undecodable"
    );
    assert_eq!(report.final_balances[&destination], 10_000);
}

#[test]
fn legacy_compute_budget_model_limits_fail_execution_with_fee() {
    // CU limit 299 is one below the exact charge (150 for the
    // compute-budget instruction + 150 for the transfer): covered,
    // executed, execution-failed with the fee kept and the transfer
    // rolled back — not committed, not uncovered.
    let payer = keypair(1);
    let destination = keypair(2).1;
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 2,
    };
    let instructions = vec![
        CompiledInstruction {
            program_id_index: 3,
            account_indices: vec![],
            data: encode_set_compute_unit_limit(299).to_vec(),
        },
        CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(50_000),
        },
    ];
    let message = encode_legacy_message(
        &header,
        &[
            payer.1,
            destination,
            SYSTEM_PROGRAM_ID,
            COMPUTE_BUDGET_PROGRAM_ID,
        ],
        &[9; 32],
        &instructions,
    );
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    let wire = encode_transaction(&[signature], &message);
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!(report.covered, 1);
    assert_eq!(report.matched_txs, 1);
    assert_eq!(report.final_balances[&payer.1], 995_000);
    assert!(!report.final_balances.contains_key(&destination));

    // Loaded-accounts limit below the payer's data size (seeded with
    // data via a second account in state is not needed: limit 0 with
    // any loaded data fails; here accounts carry no data, so use a
    // limit that the post-execution state breaks is not available —
    // instead pin the pre-check with data-carrying pre-state).
    // Funded rent-exempt for 64 data bytes so the loaded-data
    // limit, not the rent pre-check, is the failure point.
    let mut options = funded(&[(payer.1, 2_000_000)]);
    if let Some(pre) = &mut options.pre_state {
        pre.accounts.get_mut(&payer.1).unwrap().data = vec![0; 64];
    }
    let instructions = vec![
        CompiledInstruction {
            program_id_index: 3,
            account_indices: vec![],
            data: encode_set_loaded_accounts_data_size_limit(32).to_vec(),
        },
        CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(50_000),
        },
    ];
    let message = encode_legacy_message(
        &header,
        &[
            payer.1,
            destination,
            SYSTEM_PROGRAM_ID,
            COMPUTE_BUDGET_PROGRAM_ID,
        ],
        &[9; 32],
        &instructions,
    );
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    let wire = encode_transaction(&[signature], &message);
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
        &options,
    );
    assert_eq!(report.covered, 1);
    assert_eq!(report.matched_txs, 1);
    let actual = report.entries[0].actual.as_ref().unwrap();
    assert!(
        actual
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("loaded accounts data size limit exceeded"),
        "{actual:?}"
    );
}

/// Extract `"key": "value"` / `"key": number` fields from the saved
/// fixture without a JSON dependency (the oracle crate is std-only
/// apart from the PQ study). Only used on this known fixture shape.
fn fixture_txs() -> (String, Vec<BlockTx>) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/real-block-sample.json"
    );
    let text = std::fs::read_to_string(path).expect("saved real-block sample fixture");
    let mut txs = Vec::new();
    for chunk in text.split("\"wire_hex\": \"").skip(1) {
        let hex = chunk.split('"').next().unwrap();
        let wire_bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let expect = chunk
            .split("\"expect\": \"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let fee: u64 = chunk
            .split("\"fee_lamports\": ")
            .nth(1)
            .unwrap()
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap();
        txs.push(BlockTx {
            wire_bytes,
            expected: Some(TxOutcome {
                status: OutcomeStatus::parse(expect).unwrap(),
                fee_lamports: Some(fee),
                compute_units: None,
            }),
        });
    }
    (text, txs)
}

#[test]
fn saved_real_block_sample_coverage_is_honest() {
    let (text, txs) = fixture_txs();
    // Pin the v2 re-export: 276 exported of 276, 54 large (>1,232 B)
    // transactions represented in full, 0 skipped, wire bytes for 10.
    assert!(text.contains("\"exported_tx_count\": 276"), "{text:.200}");
    assert!(text.contains("\"original_tx_count\": 276"));
    assert!(text.contains("\"bundle_format_version\": 2"));
    assert!(text.contains("\"large_tx_count\": 54"));
    assert!(text.contains("\"skipped_oversized_count\": 0"));
    assert!(text.contains("\"incomplete\": false"));
    // The saved 10 are true block positions 0..10 now (no renumbering),
    // and include the oversized v1 transaction at index 2 (2,731 B).
    assert_eq!(txs.iter().map(|t| t.wire_bytes.len()).max(), Some(2_731));
    assert!(text.contains("\"summary_tx_count\": 10"));
    assert!(text.contains("\"summary_truncated\": true"));
    assert_eq!(txs.len(), 10);

    let bundle = BlockBundle {
        name: "real-block-sample".to_string(),
        cluster: "mainnet-beta".to_string(),
        provenance: "getblock-export".to_string(),
        slot: 482_183_926,
        parent_slot: Some(482_183_925),
        blockhash: None,
        lookups: Vec::new(),
        txs,
        expected_root: None,
    };
    let report = replay_block(&bundle, &ReplayOptions::default());

    // Measured on the 10 saved transactions: every one invokes a
    // non-System/non-Compute-Budget program, so covered stays 0.
    // Before v1 replay support this read 3 unsupported-program +
    // 7 unsupported-version; now the version no longer masks the
    // program gap and all 10 name it.
    assert_eq!(
        (report.total, report.covered, report.uncovered),
        (10, 0, 10)
    );
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedProgram],
        10
    );
    assert!(
        !report
            .reason_counts
            .contains_key(&ReplayUncoveredKind::UnsupportedVersion)
    );
    assert_eq!(report.version_counts[&ReplayTxVersion::V1], 8);
    let legacy_v0 = report
        .version_counts
        .get(&ReplayTxVersion::Legacy)
        .copied()
        .unwrap_or(0)
        + report
            .version_counts
            .get(&ReplayTxVersion::V0)
            .copied()
            .unwrap_or(0);
    assert_eq!(legacy_v0, 2);
    assert!(report.covered_by_version.is_empty());
    // Every uncovered tx names at least one unsupported program.
    let program_txs: usize = report.uncovered_program_counts.values().sum();
    assert!(program_txs >= 10, "{:?}", report.uncovered_program_counts);
    assert_eq!(report.compared, 0);
    assert_eq!(report.not_compared_uncovered, 10);
}

#[test]
fn v1_system_discriminant3_is_uncovered_not_approximated() {
    // Real-block evidence (slot 482183926): 2 v1 transactions carry a
    // System discriminant-3 (CreateAccountWithSeed) instruction, each
    // also invoking another program. Seed/PDA derivation is not
    // modelled, so the instruction must stay uncovered with its own
    // reason — never approximated as a plain create/transfer — and it
    // must not mask the unsupported-program reason (or vice versa).
    let payer = keypair(1);
    let destination = keypair(2).1;
    let other_program = keypair(3).1;
    let seed_ix = InstructionV1 {
        program_account_index: 2,
        account_indices: vec![0, 1],
        data: 3u32.to_le_bytes().to_vec(),
    };

    // Discriminant 3 alone: uncovered for exactly that reason.
    let wire = v1_tx(
        &payer,
        &[payer.1, destination, SYSTEM_PROGRAM_ID],
        1,
        &configured(),
        std::slice::from_ref(&seed_ix),
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 6_234)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedSystemInstruction],
        1
    );
    assert!(report.entries[0].actual.is_none());
    assert_eq!(report.not_compared_uncovered, 1);

    // Discriminant 3 plus another program (the real-block shape):
    // both reasons collected, still not executed.
    let wire = v1_tx(
        &payer,
        &[payer.1, destination, SYSTEM_PROGRAM_ID, other_program],
        2,
        &configured(),
        &[
            seed_ix,
            InstructionV1 {
                program_account_index: 3,
                account_indices: vec![0],
                data: vec![7, 7, 7],
            },
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 6_234)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedSystemInstruction],
        1
    );
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedProgram],
        1
    );
    assert!(report.entries[0].actual.is_none());
}

#[test]
fn real_block_cu_limit_shapes_commit_at_exactly_150_per_instruction() {
    // The 4 diverged transactions in mainnet slot 482183926, as
    // shapes: v1 single System transfer with config CU limit 150
    // (indices 86/200/211) and legacy SetComputeUnitLimit(450) +
    // SetComputeUnitPrice + System transfer (index 193). Under the
    // old 1,000-per-System-instruction model all 4 replayed
    // execution-failed against a committed expectation; at the
    // exact 150 CUs per top-level instruction (compute-budget
    // instructions included) each limit is met exactly and commits.
    // One unit below each limit must still fail — the boundary is
    // exact, not a fudge factor.
    let payer = keypair(1);
    let destination = keypair(2).1;

    for (limit, status) in [
        (150, OutcomeStatus::Committed),
        (149, OutcomeStatus::ExecutionFailed),
    ] {
        let config = TransactionConfigV1 {
            priority_fee_lamports: Some(0),
            compute_unit_limit: Some(limit),
            loaded_accounts_data_size_limit: Some(1_000_000),
            heap_size: None,
        };
        let wire = v1_tx(
            &payer,
            &[payer.1, destination, SYSTEM_PROGRAM_ID],
            1,
            &config,
            &[transfer_ix(2, 10_000)],
        );
        let report = replay_block(
            &bundle(vec![tx(wire, status, 5_000)]),
            &funded(&[(payer.1, 1_000_000)]),
        );
        assert_eq!(
            (report.covered, report.matched_txs, report.diverged_txs),
            (1, 1, 0),
            "v1 limit {limit}"
        );
        if status == OutcomeStatus::Committed {
            assert_eq!(report.final_balances[&destination], 10_000);
        } else {
            assert!(!report.final_balances.contains_key(&destination));
        }
    }

    // Legacy: limit + price + transfer = 3 instructions = 450 CUs.
    // Price 3_000 micro-lamports/CU at limit 450 gives priority fee
    // ceil(3_000 * 450 / 1_000_000) = 2, total fee 5_002; at 449
    // the same price gives ceil(3_000 * 449 / 1_000_000) = 2 too.
    for (limit, status) in [
        (450, OutcomeStatus::Committed),
        (449, OutcomeStatus::ExecutionFailed),
    ] {
        let header = MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 2,
        };
        let instructions = vec![
            CompiledInstruction {
                program_id_index: 3,
                account_indices: vec![],
                data: encode_set_compute_unit_limit(limit).to_vec(),
            },
            CompiledInstruction {
                program_id_index: 3,
                account_indices: vec![],
                data: encode_set_compute_unit_price(3_000).to_vec(),
            },
            CompiledInstruction {
                program_id_index: 2,
                account_indices: vec![0, 1],
                data: system_transfer_data(10_000),
            },
        ];
        let message = encode_legacy_message(
            &header,
            &[
                payer.1,
                destination,
                SYSTEM_PROGRAM_ID,
                COMPUTE_BUDGET_PROGRAM_ID,
            ],
            &[9; 32],
            &instructions,
        );
        let signature = shc_core::auth::sign_message(&payer.0, &message).0;
        let wire = encode_transaction(&[signature], &message);
        let report = replay_block(
            &bundle(vec![tx(wire, status, 5_002)]),
            &funded(&[(payer.1, 1_000_000)]),
        );
        assert_eq!(
            (report.covered, report.matched_txs, report.diverged_txs),
            (1, 1, 0),
            "legacy limit {limit}"
        );
        if status == OutcomeStatus::Committed {
            assert_eq!(report.final_balances[&destination], 10_000);
        } else {
            assert!(!report.final_balances.contains_key(&destination));
        }
    }
}
