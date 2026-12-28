//! Coverage classification / matched-diverged
//! honesty. Synthetic hand-built bundles only; nothing here is
//! source-chain evidence.
//!
//! Pins: synthetic-state balances are not-comparable (never matched
//! or diverged), non-comparable balances never render as DIVERGED,
//! recorded CU on an uncovered tx is flagged not-compared on the
//! entry, `fully_covered` requires CU actually compared for every
//! tx, allocation-bound / priced-native gaps unmark `covered_shape`
//! and appear in `uncovered_program_counts`, an already-uncovered
//! Memo collects no spurious below-bound reason, and a v1
//! compute-budget no-op is a covered shape.

use shc_core::compute_budget::{
    COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit, encode_set_compute_unit_price,
};
use shc_core::memo_program::MEMO_PROGRAM_ID;
use shc_core::native_programs::ED25519_PROGRAM_ID;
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
    BlockReplayVerdict, CuComparisonStatus, CuNotModelledReason, PreState, PreStateSource,
    ReplayNotCompared, ReplayOptions, ReplayTxVerdict, ReplayUncoveredKind, replay_block,
};

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn build_signed(
    payer: &([u8; 32], [u8; 32]),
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
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    encode_transaction(&[signature], &message)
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
        name: "cont19-synthetic".to_string(),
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

fn tx(wire_bytes: Vec<u8>, expected: Option<TxOutcome>) -> BlockTx {
    BlockTx {
        wire_bytes,
        expected,
    }
}

fn expect(cu: Option<u64>) -> Option<TxOutcome> {
    Some(TxOutcome {
        status: OutcomeStatus::Committed,
        fee_lamports: Some(5_000),
        compute_units: cu,
    })
}

fn funded(payer: [u8; 32]) -> ReplayOptions {
    ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "cont19-test-pre-state".to_string(),
            accounts: [(payer, Account::system(1_000_000))].into_iter().collect(),
        }),
        ..ReplayOptions::default()
    }
}

fn hex(id: &[u8; 32]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn ed25519_data(signer: &([u8; 32], [u8; 32]), message: &[u8]) -> Vec<u8> {
    let signature = shc_core::auth::sign_message(&signer.0, message).0;
    let sig_offset = 16u16;
    let key_offset = sig_offset + 64;
    let msg_offset = key_offset + 32;
    let mut data = vec![1u8, 0];
    for field in [
        sig_offset,
        u16::MAX,
        key_offset,
        u16::MAX,
        msg_offset,
        message.len() as u16,
        u16::MAX,
    ] {
        data.extend_from_slice(&field.to_le_bytes());
    }
    data.extend_from_slice(&signature);
    data.extend_from_slice(&signer.1);
    data.extend_from_slice(message);
    data
}

#[test]
fn synthetic_balances_are_not_comparable_never_matched_or_diverged() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    // Wrong recorded balance under invented funding: not a divergence.
    let mut options = ReplayOptions::default();
    options.expected_final_balances.insert(dest, 999_999);
    let report = replay_block(
        &bundle(vec![tx(transfer(&payer, dest, 10_000), expect(None))]),
        &options,
    );
    assert_eq!(report.matched_txs, 1);
    assert_eq!(report.balance_divergences, 0);
    assert!(!report.balance_checks[0].comparable);
    assert!(!report.balance_checks[0].matched);
    assert_eq!(
        report.verdict,
        BlockReplayVerdict::ComparedSubsetMatched {
            fully_covered: false,
            synthetic_state: true,
        }
    );
    let text = report.to_string();
    assert!(text.contains("not-comparable"), "{text}");
    assert!(!text.contains("DIVERGED"), "{text}");
    assert!(
        report.to_json().contains("\"comparable\": false"),
        "{}",
        report.to_json()
    );

    // Equal recorded balance under invented funding, nothing else
    // compared: still nothing compared, never a match.
    let mut options = ReplayOptions::default();
    options.expected_final_balances.insert(dest, 10_000);
    let report = replay_block(
        &bundle(vec![tx(transfer(&payer, dest, 10_000), None)]),
        &options,
    );
    assert_eq!(report.compared, 0);
    assert_eq!(report.balance_divergences, 0);
    assert_eq!(report.verdict, BlockReplayVerdict::NothingCompared);
}

#[test]
fn uncovered_recorded_cu_flagged_and_balance_not_rendered_diverged() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let other = keypair(3).1;
    let unsupported = build_signed(
        &payer,
        vec![payer.1, dest, other],
        (1, 0, 1),
        vec![(2, vec![0, 1], system_transfer_data(100))],
    );
    let mut options = funded(payer.1);
    options.expected_final_balances.insert(dest, 100);
    let report = replay_block(
        &bundle(vec![
            tx(unsupported, expect(Some(42_000))),
            tx(transfer(&payer, dest, 10_000), expect(Some(150))),
        ]),
        &options,
    );
    assert_eq!(
        (report.compared, report.matched_txs, report.diverged_txs),
        (0, 0, 0)
    );
    // Entry flag agrees with the structured CU recording.
    assert!(report.entries[0].cu_not_compared);
    assert_eq!(
        report.entries[0].cu_comparison.status,
        CuComparisonStatus::NotCompared(CuNotModelledReason::Uncovered)
    );
    assert_eq!(
        report.entries[1].verdict,
        ReplayTxVerdict::NotCompared(ReplayNotCompared::IncompleteState)
    );
    assert!(report.entries[1].cu_not_compared);
    // Counter scope stays compared-txs only, as documented.
    assert_eq!(report.cu_not_compared_txs, 0);
    assert!(!report.balance_checks[0].comparable);
    assert_eq!(report.balance_divergences, 0);
    let text = report.to_string();
    assert!(text.contains("incomplete-state=1"), "{text}");
    assert!(text.contains("not-comparable"), "{text}");
    assert!(!text.contains("DIVERGED"), "{text}");
}

#[test]
fn fully_covered_requires_cu_actually_compared_for_every_tx() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    // Memo shape: status/fee/balances/root all match, recorded CU
    // is allocation-bound only, so this is not fully covered.
    let memo_wire = build_signed(
        &payer,
        vec![
            payer.1,
            dest,
            SYSTEM_PROGRAM_ID,
            COMPUTE_BUDGET_PROGRAM_ID,
            MEMO_PROGRAM_ID,
        ],
        (1, 0, 3),
        vec![
            (3, vec![], encode_set_compute_unit_limit(400_000).to_vec()),
            (2, vec![0, 1], system_transfer_data(10_000)),
            (4, vec![], b"hi".to_vec()),
        ],
    );
    let mut options = funded(payer.1);
    options.expected_final_balances.insert(dest, 10_000);
    let b = bundle(vec![tx(memo_wire, expect(Some(999)))]);
    let first = replay_block(&b, &options);
    assert_eq!(first.matched_txs, 1);
    assert_eq!(first.cu_not_compared_txs, 1);
    let mut b2 = b.clone();
    b2.expected_root = Some(first.actual_state_root);
    let report = replay_block(&b2, &options);
    assert_eq!(
        report.verdict,
        BlockReplayVerdict::ComparedSubsetMatched {
            fully_covered: false,
            synthetic_state: false,
        }
    );

    // Control: exact-builtin CU compared + fee + balances + root
    // does reach fully_covered, so the gate is reachable.
    let b = bundle(vec![tx(transfer(&payer, dest, 10_000), expect(Some(150)))]);
    let first = replay_block(&b, &options);
    let mut b2 = b.clone();
    b2.expected_root = Some(first.actual_state_root);
    let report = replay_block(&b2, &options);
    assert_eq!(
        report.verdict,
        BlockReplayVerdict::ComparedSubsetMatched {
            fully_covered: true,
            synthetic_state: false,
        }
    );
}

#[test]
fn bound_gaps_unmark_covered_shape_and_name_program_gap() {
    let payer = keypair(1);
    let attester = keypair(3);
    // Enforced limit below the Ed25519 allocation bound.
    let wire = build_signed(
        &payer,
        vec![payer.1, COMPUTE_BUDGET_PROGRAM_ID, ED25519_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (1, vec![], encode_set_compute_unit_limit(10_000).to_vec()),
            (2, vec![], ed25519_data(&attester, b"attest")),
        ],
    );
    let report = replay_block(&bundle(vec![tx(wire, expect(None))]), &funded(payer.1));
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert!(!report.entries[0].classification.instructions[1].covered_shape);
    assert_eq!(
        report.uncovered_program_counts[&hex(&ED25519_PROGRAM_ID)],
        1
    );
    assert!(
        report.to_json().contains("\"covered_shape\": false"),
        "{}",
        report.to_json()
    );

    // Priced with no explicit limit: same honesty for the native gap.
    let wire = build_signed(
        &payer,
        vec![payer.1, COMPUTE_BUDGET_PROGRAM_ID, ED25519_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (1, vec![], encode_set_compute_unit_price(1_000).to_vec()),
            (2, vec![], ed25519_data(&attester, b"attest")),
        ],
    );
    let report = replay_block(&bundle(vec![tx(wire, expect(None))]), &funded(payer.1));
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedNativeShape],
        1
    );
    assert!(!report.entries[0].classification.instructions[1].covered_shape);
    assert_eq!(
        report.uncovered_program_counts[&hex(&ED25519_PROGRAM_ID)],
        1
    );
}

#[test]
fn already_uncovered_memo_collects_no_spurious_bound_reason() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    // Oversize memo (567 bytes) under a low limit: one shape reason.
    let wire = build_signed(
        &payer,
        vec![payer.1, dest, COMPUTE_BUDGET_PROGRAM_ID, MEMO_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (2, vec![], encode_set_compute_unit_limit(1_000).to_vec()),
            (3, vec![], vec![b'a'; 567]),
        ],
    );
    let report = replay_block(&bundle(vec![tx(wire, expect(None))]), &funded(payer.1));
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(report.entries[0].classification.reasons.len(), 1);
    assert_eq!(
        report.entries[0].classification.reasons[0].kind,
        ReplayUncoveredKind::UnsupportedMemoShape
    );
    assert!(!report.entries[0].classification.instructions[1].covered_shape);

    // Duplicate-account memo under a low limit: duplicate reason only.
    let wire = build_signed(
        &payer,
        vec![payer.1, dest, COMPUTE_BUDGET_PROGRAM_ID, MEMO_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (2, vec![], encode_set_compute_unit_limit(1_000).to_vec()),
            (3, vec![0, 0], b"hi".to_vec()),
        ],
    );
    let report = replay_block(&bundle(vec![tx(wire, expect(None))]), &funded(payer.1));
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(report.entries[0].classification.reasons.len(), 1);
    assert!(
        report.entries[0].classification.reasons[0]
            .detail
            .contains("duplicate"),
        "{:?}",
        report.entries[0].classification.reasons
    );
    assert!(!report.entries[0].classification.instructions[1].covered_shape);
}

#[test]
fn v1_compute_budget_noop_is_covered_shape() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let header = HeaderV1 {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 2,
    };
    let config = TransactionConfigV1 {
        priority_fee_lamports: None,
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: Some(1_000_000),
        heap_size: None,
    };
    let message = encode_v1_message(
        &header,
        &config,
        &[9; 32],
        &[payer.1, dest, SYSTEM_PROGRAM_ID, COMPUTE_BUDGET_PROGRAM_ID],
        &[
            InstructionV1 {
                program_account_index: 3,
                account_indices: vec![],
                data: vec![0xFF, 0xFF],
            },
            InstructionV1 {
                program_account_index: 2,
                account_indices: vec![0, 1],
                data: system_transfer_data(10_000),
            },
        ],
    )
    .unwrap();
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    let wire = encode_v1_transaction(&message, &[signature]);
    let report = replay_block(&bundle(vec![tx(wire, expect(None))]), &funded(payer.1));
    assert_eq!((report.covered, report.matched_txs), (1, 1));
    assert_eq!(
        report.entries[0].classification.instructions[0].kind,
        "compute-budget-undecodable"
    );
    assert!(report.entries[0].classification.instructions[0].covered_shape);
}
