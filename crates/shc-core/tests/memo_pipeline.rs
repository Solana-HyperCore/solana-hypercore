#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Memo v2 through the public pipeline API: covered shape commits
//! with no state effect beyond the other instructions; invalid
//! memo execution-fails with the fee; shapes outside the covered
//! bound are admission rejections (no fee), never approximated.

use shc_core::auth::sign_message;
use shc_core::compute_budget::{COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit};
use shc_core::memo_program::MEMO_PROGRAM_ID;
use shc_core::pipeline::{Pipeline, PipelineStatus};
use shc_core::state::{AccountState, State};
use shc_core::types::AccountId;
use shc_core::wire::{
    CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
    encode_transaction, system_transfer_data,
};

fn keypair(seed: u8) -> ([u8; 32], AccountId) {
    let secret = [seed; 32];
    (secret, sign_message(&secret, b"").1)
}

fn funded(payer: AccountId, lamports: u64) -> State {
    let mut state = State::new();
    state.insert(
        payer,
        AccountState {
            lamports,
            owner: SYSTEM_PROGRAM_ID,
            data: Vec::new(),
            nonce: 0,
            version: 0,
        },
    );
    state
}

fn balance(pipeline: &Pipeline, id: &AccountId) -> u64 {
    pipeline
        .engine()
        .state
        .get(id)
        .map_or(0, |account| account.lamports)
}

/// Legacy tx: payer, destination, System, Memo, Compute Budget.
/// Instructions are (program index, account indices, data).
fn legacy_tx(
    payer: &([u8; 32], AccountId),
    destination: AccountId,
    instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 3,
    };
    let keys = vec![
        payer.1,
        destination,
        SYSTEM_PROGRAM_ID,
        MEMO_PROGRAM_ID,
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

#[test]
fn transfer_plus_memo_commits_exactly() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let wire = legacy_tx(
        &payer,
        destination,
        vec![
            (2, vec![0, 1], system_transfer_data(50_000)),
            (3, vec![], b"8f0603f3-8e37-4509-b139-9b0bb5d48413".to_vec()),
        ],
    );
    let mut pipeline = Pipeline::new(funded(payer.1, 1_000_000));
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(report.outcomes[0].fee_charged, 5_000);
    assert_eq!(balance(&pipeline, &destination), 50_000);
    assert_eq!(balance(&pipeline, &payer.1), 945_000);
    assert_eq!(report.metrics.committed, 1);
    assert_eq!(report.metrics.rejected_unsupported, 0);
}

#[test]
fn invalid_memo_fails_execution_with_fee_and_rollback() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    for memo_ix in [
        (3, vec![1], b"non-signer account".to_vec()),
        (3, vec![], vec![b'o', b'k', 0xff]),
    ] {
        let wire = legacy_tx(
            &payer,
            destination,
            vec![(2, vec![0, 1], system_transfer_data(50_000)), memo_ix],
        );
        let mut pipeline = Pipeline::new(funded(payer.1, 1_000_000));
        let report = pipeline.process_batch(&[wire], 1);
        assert_eq!(
            report.outcomes[0].status,
            PipelineStatus::ExecutionFailed,
            "{:?}",
            report.outcomes[0].error
        );
        assert_eq!(report.outcomes[0].fee_charged, 5_000);
        assert_eq!(balance(&pipeline, &payer.1), 995_000);
        assert_eq!(balance(&pipeline, &destination), 0);
    }
}

#[test]
fn memo_outside_covered_bound_is_rejected_without_fee() {
    let payer = keypair(1);
    let destination = keypair(2).1;

    // Valid non-ASCII memo: outside the covered shape.
    let wire = legacy_tx(
        &payer,
        destination,
        vec![(3, vec![], "héllo".as_bytes().to_vec())],
    );
    let mut pipeline = Pipeline::new(funded(payer.1, 1_000_000));
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    assert_eq!(balance(&pipeline, &payer.1), 1_000_000);

    // Explicit CU limit below the Memo allocation bound.
    let wire = legacy_tx(
        &payer,
        destination,
        vec![
            (4, vec![], encode_set_compute_unit_limit(20_000).to_vec()),
            (3, vec![], b"memo".to_vec()),
        ],
    );
    let mut pipeline = Pipeline::new(funded(payer.1, 1_000_000));
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[0].fee_charged, 0);

    // Limit covering the bound commits.
    let wire = legacy_tx(
        &payer,
        destination,
        vec![
            (4, vec![], encode_set_compute_unit_limit(200_300).to_vec()),
            (2, vec![0, 1], system_transfer_data(50_000)),
            (3, vec![], b"memo".to_vec()),
        ],
    );
    let mut pipeline = Pipeline::new(funded(payer.1, 1_000_000));
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(balance(&pipeline, &destination), 50_000);
}
