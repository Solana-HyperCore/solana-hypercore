#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! End-to-end signed-pipeline integration tests: v1 wire,
//! compute budget, blockhash/durable-nonce lifetime, and the
//! System Program instructions, through the public pipeline API.
//!
//! Fee semantics asserted here are the local documented rules in
//! `pipeline` module docs: admission rejections (unauthorized,
//! expired blockhash, bad nonce, invalid compute budget) charge no
//! fee and change no state; execution failures after the fee
//! pre-checks charge base + priority fee, roll back instruction
//! effects atomically, and keep a validated durable-nonce rotation.

use shc_core::auth::sign_message;
use shc_core::blockhash_nonce::{
    DURABLE_NONCE_HASH_PREFIX, DurableNonceAccount, NonceData, NonceState, NonceVersion,
};
use shc_core::compute_budget::{
    COMPUTE_BUDGET_PROGRAM_ID, encode_request_heap_frame, encode_set_compute_unit_limit,
    encode_set_compute_unit_price,
};
use shc_core::hash::sha256;
use shc_core::pipeline::{Pipeline, PipelineStatus};
use shc_core::state::{AccountState, State};
use shc_core::system_program::{RentParams, SystemInstruction};
use shc_core::types::AccountId;
use shc_core::wire::{
    BASE_FEE_PER_SIGNATURE, CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID,
    encode_legacy_message, encode_transaction,
};
use shc_core::wire_v1::{
    HeaderV1, InstructionV1, TransactionConfigV1, encode_v1_message, encode_v1_transaction,
};

fn keypair(seed: u8) -> ([u8; 32], AccountId) {
    let secret = [seed; 32];
    let public = sign_message(&secret, b"").1;
    (secret, public)
}

/// One legacy instruction as (program index, account indices, data).
type Ix = (u8, Vec<u8>, Vec<u8>);

fn legacy_signed(
    signers: &[([u8; 32], AccountId)],
    account_keys: Vec<AccountId>,
    header: (u8, u8, u8),
    recent_blockhash: [u8; 32],
    instructions: Vec<Ix>,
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
    let message = encode_legacy_message(&header, &account_keys, &recent_blockhash, &instructions);
    let signatures: Vec<[u8; 64]> = signers
        .iter()
        .map(|(secret, _)| sign_message(secret, &message).0)
        .collect();
    encode_transaction(&signatures, &message)
}

fn v1_signed(
    signers: &[([u8; 32], AccountId)],
    addresses: Vec<AccountId>,
    header: (u8, u8, u8),
    config: TransactionConfigV1,
    lifetime_specifier: [u8; 32],
    instructions: Vec<Ix>,
) -> Vec<u8> {
    let header = HeaderV1 {
        num_required_signatures: header.0,
        num_readonly_signed_accounts: header.1,
        num_readonly_unsigned_accounts: header.2,
    };
    let instructions: Vec<InstructionV1> = instructions
        .into_iter()
        .map(
            |(program_account_index, account_indices, data)| InstructionV1 {
                program_account_index,
                account_indices,
                data,
            },
        )
        .collect();
    let message = encode_v1_message(
        &header,
        &config,
        &lifetime_specifier,
        &addresses,
        &instructions,
    )
    .expect("test v1 message encodes");
    let signatures: Vec<[u8; 64]> = signers
        .iter()
        .map(|(secret, _)| sign_message(secret, &message).0)
        .collect();
    encode_v1_transaction(&message, &signatures)
}

fn transfer_ix(program: u8, from: u8, to: u8, lamports: u64) -> Ix {
    (
        program,
        vec![from, to],
        SystemInstruction::Transfer { lamports }.encode(),
    )
}

fn funded(entries: &[(AccountId, u64)]) -> State {
    let mut state = State::new();
    for &(id, lamports) in entries {
        state.insert(
            id,
            AccountState {
                lamports,
                owner: SYSTEM_PROGRAM_ID,
                data: Vec::new(),
                nonce: 0,
                version: 0,
            },
        );
    }
    state
}

fn balance(pipeline: &Pipeline, id: &AccountId) -> u64 {
    pipeline
        .engine()
        .state
        .get(id)
        .map_or(0, |account| account.lamports)
}

fn rent(space: u64) -> u64 {
    RentParams::CLASSIC.minimum_balance(space).unwrap()
}

fn derived_nonce(last_blockhash: [u8; 32]) -> [u8; 32] {
    let mut input = DURABLE_NONCE_HASH_PREFIX.to_vec();
    input.extend_from_slice(&last_blockhash);
    sha256(&input)
}

#[test]
fn v1_system_transfer_e2e_with_priority_fee() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));

    let config = TransactionConfigV1 {
        priority_fee_lamports: Some(12_345),
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: Some(1_000_000),
        heap_size: None,
    };
    let wire = v1_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, destination, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        config,
        [9; 32],
        vec![transfer_ix(2, 0, 1, 250_000)],
    );
    let report = pipeline.process_batch(&[wire], 4);

    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Committed);
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 12_345);
    assert_eq!(outcome.priority_fee_charged, 12_345);
    assert_eq!(outcome.compute_unit_limit, Some(200_000));
    assert_eq!(report.metrics.committed, 1);
    assert_eq!(report.metrics.total_priority_fees_charged, 12_345);
    assert_eq!(
        balance(&pipeline, &payer.1),
        2_000_000 - BASE_FEE_PER_SIGNATURE - 12_345 - 250_000
    );
    assert_eq!(balance(&pipeline, &destination), 250_000);
    assert_eq!(
        pipeline.engine().state.get(&destination).unwrap().owner,
        SYSTEM_PROGRAM_ID
    );
}

#[test]
fn v1_unauthorized_rejected_no_fee_no_state() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let root_before = pipeline.engine().state.state_root();

    let config = TransactionConfigV1 {
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: Some(1_000_000),
        ..Default::default()
    };
    let mut wire = v1_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, destination, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        config,
        [9; 32],
        vec![transfer_ix(2, 0, 1, 250_000)],
    );
    let last = wire.len() - 1;
    wire[last] ^= 0xFF; // corrupt the trailing v1 signature
    let report = pipeline.process_batch(&[wire], 1);

    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Rejected);
    assert_eq!(outcome.fee_charged, 0);
    assert_eq!(outcome.priority_fee_charged, 0);
    assert_eq!(report.metrics.rejected_auth, 1);
    assert_eq!(report.state_root, root_before);
    assert_eq!(balance(&pipeline, &payer.1), 2_000_000);
    assert_eq!(pipeline.next_seq(), 0);
}

#[test]
fn v1_unset_compute_limit_fails_execution_with_fee() {
    // Absent v1 compute-unit limit means 0 under the documented
    // absent-field semantics, so the local model limit is exceeded:
    // execution failure, fee charged, transfer rolled back.
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));

    let wire = v1_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, destination, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        TransactionConfigV1::default(),
        [9; 32],
        vec![transfer_ix(2, 0, 1, 250_000)],
    );
    let report = pipeline.process_batch(&[wire], 1);

    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE);
    assert_eq!(outcome.compute_unit_limit, Some(0));
    assert_eq!(
        balance(&pipeline, &payer.1),
        2_000_000 - BASE_FEE_PER_SIGNATURE
    );
    assert!(pipeline.engine().state.get(&destination).is_none());
}

#[test]
fn v1_compute_budget_instruction_ignored_config_used() {
    // In v1, compute-budget instructions do not configure the
    // transaction; even undecodable data there is a no-op locally,
    // and the config priority fee is what is charged.
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));

    let config = TransactionConfigV1 {
        priority_fee_lamports: Some(100),
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: Some(1_000_000),
        heap_size: None,
    };
    let wire = v1_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            destination,
            COMPUTE_BUDGET_PROGRAM_ID,
            SYSTEM_PROGRAM_ID,
        ],
        (1, 0, 2),
        config,
        [9; 32],
        vec![(2, vec![], vec![99]), transfer_ix(3, 0, 1, 10_000)],
    );
    let report = pipeline.process_batch(&[wire], 1);

    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Committed);
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 100);
    assert_eq!(outcome.priority_fee_charged, 100);
    assert_eq!(balance(&pipeline, &destination), 10_000);
}

#[test]
fn legacy_compute_budget_plus_transfer_priority_fee() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));

    // Limit 50,000 CUs at 10,000 micro-lamports/CU:
    // priority = ceil(10,000 * 50,000 / 1,000,000) = 500 lamports.
    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            destination,
            COMPUTE_BUDGET_PROGRAM_ID,
            SYSTEM_PROGRAM_ID,
        ],
        (1, 0, 2),
        [9; 32],
        vec![
            (2, vec![], encode_set_compute_unit_limit(50_000).to_vec()),
            (2, vec![], encode_set_compute_unit_price(10_000).to_vec()),
            transfer_ix(3, 0, 1, 100_000),
        ],
    );
    let report = pipeline.process_batch(&[wire], 4);

    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Committed);
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 500);
    assert_eq!(outcome.priority_fee_charged, 500);
    assert_eq!(outcome.compute_unit_limit, Some(50_000));
    assert_eq!(report.metrics.total_priority_fees_charged, 500);
    assert_eq!(
        balance(&pipeline, &payer.1),
        5_000_000 - BASE_FEE_PER_SIGNATURE - 500 - 100_000
    );
    assert_eq!(balance(&pipeline, &destination), 100_000);
}

#[test]
fn compute_budget_invalid_rejected_no_fee_no_state() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    let root_before = pipeline.engine().state.state_root();
    let keys = vec![
        payer.1,
        destination,
        COMPUTE_BUDGET_PROGRAM_ID,
        SYSTEM_PROGRAM_ID,
    ];

    // Duplicate SetComputeUnitLimit variant.
    let duplicate = legacy_signed(
        std::slice::from_ref(&payer),
        keys.clone(),
        (1, 0, 2),
        [9; 32],
        vec![
            (2, vec![], encode_set_compute_unit_limit(50_000).to_vec()),
            (2, vec![], encode_set_compute_unit_limit(60_000).to_vec()),
            transfer_ix(3, 0, 1, 100_000),
        ],
    );
    // Invalid heap frame (below the 32 KiB minimum).
    let bad_heap = legacy_signed(
        std::slice::from_ref(&payer),
        keys,
        (1, 0, 2),
        [8; 32],
        vec![
            (2, vec![], encode_request_heap_frame(1024).to_vec()),
            transfer_ix(3, 0, 1, 100_000),
        ],
    );
    let report = pipeline.process_batch(&[duplicate, bad_heap], 1);

    assert!(
        report
            .outcomes
            .iter()
            .all(|o| o.status == PipelineStatus::Rejected && o.fee_charged == 0)
    );
    assert_eq!(report.metrics.rejected_compute_budget, 2);
    assert_eq!(report.metrics.accepted, 0);
    assert_eq!(report.metrics.executed, 0);
    assert_eq!(report.state_root, root_before);
    assert_eq!(balance(&pipeline, &payer.1), 5_000_000);
    assert_eq!(pipeline.next_seq(), 0);
}

#[test]
fn expired_and_unknown_blockhash_rejected_no_fee() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    // 152 blocks: blockhash [0; 32] is age 151 (too old), [151; 32]
    // is the newest (age 0).
    for slot in 0..152u64 {
        pipeline.register_block(slot, [slot as u8; 32]).unwrap();
    }
    let root_before = pipeline.engine().state.state_root();
    let transfer = |blockhash: [u8; 32], lamports: u64| {
        legacy_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, destination, SYSTEM_PROGRAM_ID],
            (1, 0, 1),
            blockhash,
            vec![transfer_ix(2, 0, 1, lamports)],
        )
    };

    let report = pipeline.process_batch(
        &[transfer([0; 32], 100_000), transfer([200; 32], 100_000)],
        1,
    );
    assert!(
        report
            .outcomes
            .iter()
            .all(|o| o.status == PipelineStatus::Rejected && o.fee_charged == 0)
    );
    assert_eq!(report.metrics.rejected_lifetime, 2);
    assert_eq!(report.metrics.executed, 0);
    assert_eq!(report.state_root, root_before);
    assert_eq!(balance(&pipeline, &payer.1), 5_000_000);
    assert_eq!(pipeline.next_seq(), 0, "lifetime rejections consume no seq");

    // A fresh blockhash under the same queue commits.
    let report = pipeline.process_batch(&[transfer([151; 32], 100_000)], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(balance(&pipeline, &destination), 100_000);
    assert_eq!(pipeline.next_seq(), 1);
}

/// Pipeline with a funded payer, an initialized durable nonce
/// account (authority = payer, stored value `nonce_value`), and a
/// configured queue whose newest blockhash is `last_blockhash`.
fn durable_setup(
    payer: &([u8; 32], AccountId),
    nonce_account: AccountId,
    nonce_value: [u8; 32],
    last_blockhash: [u8; 32],
    payer_lamports: u64,
) -> Pipeline {
    let mut state = funded(&[(payer.1, payer_lamports)]);
    let durable = DurableNonceAccount {
        owner: SYSTEM_PROGRAM_ID,
        version: NonceVersion::Current,
        state: NonceState::Initialized(NonceData {
            authority: payer.1,
            durable_nonce: nonce_value,
            lamports_per_signature: BASE_FEE_PER_SIGNATURE,
        }),
    };
    state.insert(
        nonce_account,
        AccountState {
            lamports: rent(80),
            owner: SYSTEM_PROGRAM_ID,
            data: durable.encode().to_vec(),
            nonce: 0,
            version: 0,
        },
    );
    let mut pipeline = Pipeline::new(state);
    pipeline.register_block(10, last_blockhash).unwrap();
    pipeline
}

fn durable_transfer(
    payer: &([u8; 32], AccountId),
    nonce_account: AccountId,
    destination: AccountId,
    nonce_value: [u8; 32],
    lamports: u64,
) -> Vec<u8> {
    let sysvar = shc_core::blockhash_nonce::RECENT_BLOCKHASHES_SYSVAR_ID;
    legacy_signed(
        std::slice::from_ref(payer),
        vec![
            payer.1,
            nonce_account,
            destination,
            sysvar,
            SYSTEM_PROGRAM_ID,
        ],
        (1, 0, 2),
        nonce_value,
        vec![
            (
                4,
                vec![1, 3, 0],
                SystemInstruction::AdvanceNonceAccount.encode(),
            ),
            transfer_ix(4, 0, 2, lamports),
        ],
    )
}

fn stored_nonce(pipeline: &Pipeline, nonce_account: &AccountId) -> [u8; 32] {
    let account = pipeline.engine().state.get(nonce_account).unwrap();
    DurableNonceAccount::decode(account.owner, &account.data)
        .unwrap()
        .data()
        .unwrap()
        .durable_nonce
}

#[test]
fn durable_nonce_advance_e2e_and_bad_nonce_rejected() {
    let payer = keypair(1);
    let nonce_account = keypair(3).1;
    let destination = keypair(2).1;
    let nonce_value = [0xAA; 32];
    let last_blockhash = [0xBB; 32];
    let mut pipeline = durable_setup(
        &payer,
        nonce_account,
        nonce_value,
        last_blockhash,
        2_000_000,
    );

    let wire = durable_transfer(&payer, nonce_account, destination, nonce_value, 100_000);
    let report = pipeline.process_batch(std::slice::from_ref(&wire), 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Committed);
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE);
    assert_eq!(balance(&pipeline, &destination), 100_000);
    assert_eq!(
        stored_nonce(&pipeline, &nonce_account),
        derived_nonce(last_blockhash),
        "nonce rotated to the derived next value"
    );

    // A different transaction carrying the consumed nonce value is
    // a bad-nonce rejection: no fee, no state change, no seq.
    let root_before = pipeline.engine().state.state_root();
    let seq_before = pipeline.next_seq();
    let stale = durable_transfer(&payer, nonce_account, destination, nonce_value, 50_000);
    let report = pipeline.process_batch(&[stale], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Rejected);
    assert_eq!(outcome.fee_charged, 0);
    assert_eq!(report.metrics.rejected_lifetime, 1);
    assert_eq!(report.state_root, root_before);
    assert_eq!(pipeline.next_seq(), seq_before);
    assert_eq!(balance(&pipeline, &destination), 100_000);

    // Exact replay of the committed transaction is a duplicate
    // execution failure with no fee and no second rotation.
    let report = pipeline.process_batch(&[wire], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, 0);
    assert_eq!(
        stored_nonce(&pipeline, &nonce_account),
        derived_nonce(last_blockhash)
    );
    assert_eq!(balance(&pipeline, &destination), 100_000);
}

#[test]
fn durable_nonce_failed_execution_keeps_rotation_and_fee() {
    let payer = keypair(1);
    let nonce_account = keypair(3).1;
    let destination = keypair(2).1;
    let nonce_value = [0xAA; 32];
    let last_blockhash = [0xBB; 32];
    // Payer can pay the fee but not the transfer.
    let mut pipeline = durable_setup(&payer, nonce_account, nonce_value, last_blockhash, 200_000);

    let wire = durable_transfer(&payer, nonce_account, destination, nonce_value, 500_000);
    let report = pipeline.process_batch(&[wire], 1);

    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE);
    assert_eq!(
        balance(&pipeline, &payer.1),
        200_000 - BASE_FEE_PER_SIGNATURE,
        "only the fee left the payer; the transfer rolled back"
    );
    assert!(pipeline.engine().state.get(&destination).is_none());
    assert_eq!(
        stored_nonce(&pipeline, &nonce_account),
        derived_nonce(last_blockhash),
        "validated rotation persists despite execution failure"
    );
}

#[test]
fn create_account_allocate_assign_e2e() {
    let payer = keypair(1);
    let new_account = keypair(5);
    let new_owner = keypair(77).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));

    let create = legacy_signed(
        &[payer, new_account],
        vec![payer.1, new_account.1, SYSTEM_PROGRAM_ID],
        (2, 0, 1),
        [9; 32],
        vec![(
            2,
            vec![0, 1],
            SystemInstruction::CreateAccount {
                // Funded for the 16 bytes allocated below: the
                // final rent check requires the
                // account to stay rent-exempt after Allocate.
                lamports: rent(16),
                space: 0,
                owner: SYSTEM_PROGRAM_ID,
            }
            .encode(),
        )],
    );
    let report = pipeline.process_batch(&[create], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    let created = pipeline.engine().state.get(&new_account.1).unwrap();
    assert_eq!(created.lamports, rent(16));
    assert_eq!(created.owner, SYSTEM_PROGRAM_ID);
    assert!(created.data.is_empty());

    let allocate_assign = legacy_signed(
        &[payer, new_account],
        vec![payer.1, new_account.1, SYSTEM_PROGRAM_ID],
        (2, 0, 1),
        [8; 32],
        vec![
            (
                2,
                vec![1],
                SystemInstruction::Allocate { space: 16 }.encode(),
            ),
            (
                2,
                vec![1],
                SystemInstruction::Assign { owner: new_owner }.encode(),
            ),
        ],
    );
    let report = pipeline.process_batch(&[allocate_assign], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    let account = pipeline.engine().state.get(&new_account.1).unwrap();
    assert_eq!(account.data, vec![0; 16]);
    assert_eq!(account.owner, new_owner);
    assert_eq!(
        balance(&pipeline, &payer.1),
        5_000_000 - rent(16) - 2 * (2 * BASE_FEE_PER_SIGNATURE),
        "two signatures per transaction, two transactions"
    );
}

#[test]
fn nonce_account_lifecycle_e2e() {
    // Create (space 80) -> initialize -> authorize -> withdraw,
    // with a configured queue so initialize derives the nonce from
    // the newest blockhash. Together with the other tests this
    // covers all eight supported System instructions end to end.
    let payer = keypair(1);
    let nonce_account = keypair(3);
    let new_authority = keypair(4);
    let destination = keypair(2).1;
    let sysvar_a = shc_core::blockhash_nonce::RECENT_BLOCKHASHES_SYSVAR_ID;
    let sysvar_b = shc_core::rent_sysvar::RENT_SYSVAR_ID;
    let last_blockhash = [0xCC; 32];
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 10_000_000)]));
    pipeline.register_block(10, last_blockhash).unwrap();

    let create = legacy_signed(
        &[payer, nonce_account],
        vec![payer.1, nonce_account.1, SYSTEM_PROGRAM_ID],
        (2, 0, 1),
        last_blockhash,
        vec![(
            2,
            vec![0, 1],
            SystemInstruction::CreateAccount {
                lamports: rent(80) + 500_000,
                space: 80,
                owner: SYSTEM_PROGRAM_ID,
            }
            .encode(),
        )],
    );
    let report = pipeline.process_batch(&[create], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);

    let initialize = legacy_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            nonce_account.1,
            sysvar_a,
            sysvar_b,
            SYSTEM_PROGRAM_ID,
        ],
        (1, 0, 3),
        last_blockhash,
        vec![(
            4,
            vec![1, 2, 3],
            SystemInstruction::InitializeNonceAccount { authority: payer.1 }.encode(),
        )],
    );
    let report = pipeline.process_batch(&[initialize], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(
        stored_nonce(&pipeline, &nonce_account.1),
        derived_nonce(last_blockhash)
    );

    let authorize = legacy_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, nonce_account.1, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        last_blockhash,
        vec![(
            2,
            vec![1, 0],
            SystemInstruction::AuthorizeNonceAccount {
                new_authority: new_authority.1,
            }
            .encode(),
        )],
    );
    let report = pipeline.process_batch(&[authorize], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);

    let withdraw = legacy_signed(
        &[payer, new_authority],
        vec![
            payer.1,
            new_authority.1,
            nonce_account.1,
            destination,
            sysvar_a,
            sysvar_b,
            SYSTEM_PROGRAM_ID,
        ],
        (2, 0, 3),
        last_blockhash,
        vec![(
            6,
            vec![2, 3, 4, 5, 1],
            SystemInstruction::WithdrawNonceAccount { lamports: 100_000 }.encode(),
        )],
    );
    let report = pipeline.process_batch(&[withdraw], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(balance(&pipeline, &destination), 100_000);
    assert_eq!(
        balance(&pipeline, &nonce_account.1),
        rent(80) + 400_000,
        "remainder stays rent-exempt"
    );
    let account = pipeline.engine().state.get(&nonce_account.1).unwrap();
    let authority = DurableNonceAccount::decode(account.owner, &account.data)
        .unwrap()
        .data()
        .unwrap()
        .authority;
    assert_eq!(authority, new_authority.1);
}

#[test]
fn atomic_failure_rollback_create_plus_failing_transfer() {
    let payer = keypair(1);
    let new_account = keypair(5);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 3_000_000)]));

    let wire = legacy_signed(
        &[payer, new_account],
        vec![payer.1, new_account.1, destination, SYSTEM_PROGRAM_ID],
        (2, 0, 1),
        [9; 32],
        vec![
            (
                3,
                vec![0, 1],
                SystemInstruction::CreateAccount {
                    lamports: rent(0),
                    space: 0,
                    owner: SYSTEM_PROGRAM_ID,
                }
                .encode(),
            ),
            transfer_ix(3, 0, 2, 10_000_000),
        ],
    );
    let report = pipeline.process_batch(&[wire], 1);

    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, 2 * BASE_FEE_PER_SIGNATURE);
    assert!(
        pipeline.engine().state.get(&new_account.1).is_none(),
        "create rolled back with the failing transfer"
    );
    assert!(pipeline.engine().state.get(&destination).is_none());
    assert_eq!(
        balance(&pipeline, &payer.1),
        3_000_000 - 2 * BASE_FEE_PER_SIGNATURE,
        "only the fee was charged"
    );
    assert_eq!(report.metrics.failed_execution, 1);
    assert_eq!(report.metrics.committed, 0);
}

#[test]
fn mixed_legacy_v1_compute_budget_batch_reconciles() {
    let payer = keypair(1);
    let other_payer = keypair(6);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000), (other_payer.1, 5_000_000)]));

    let legacy = legacy_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, destination, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        [9; 32],
        vec![transfer_ix(2, 0, 1, 10_000)],
    );
    let config = TransactionConfigV1 {
        priority_fee_lamports: Some(700),
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: Some(1_000_000),
        heap_size: None,
    };
    let v1 = v1_signed(
        std::slice::from_ref(&other_payer),
        vec![other_payer.1, destination, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        config,
        [9; 32],
        vec![transfer_ix(2, 0, 1, 20_000)],
    );
    let report = pipeline.process_batch(&[legacy, v1], 4);

    assert!(
        report
            .outcomes
            .iter()
            .all(|o| o.status == PipelineStatus::Committed)
    );
    let m = report.metrics;
    assert_eq!(m.offered, 2);
    assert_eq!(m.committed, 2);
    assert_eq!(m.finalized, 2);
    assert_eq!(
        m.offered,
        m.committed
            + m.failed_execution
            + m.rejected_sanitize
            + m.rejected_auth
            + m.rejected_unsupported
            + m.rejected_compute_budget
            + m.rejected_lifetime
    );
    assert_eq!(m.total_priority_fees_charged, 700);
    assert_eq!(balance(&pipeline, &destination), 30_000);
}

#[test]
fn durable_nonce_with_compute_budget_after_advance() {
    // Advance first (durable marker), then compute-budget
    // instructions, then the transfer: priority fee from the
    // compute-budget price/limit is charged on top of the base fee.
    let payer = keypair(1);
    let nonce_account = keypair(3).1;
    let destination = keypair(2).1;
    let sysvar = shc_core::blockhash_nonce::RECENT_BLOCKHASHES_SYSVAR_ID;
    let nonce_value = [0xAA; 32];
    let last_blockhash = [0xBB; 32];
    let mut pipeline = durable_setup(
        &payer,
        nonce_account,
        nonce_value,
        last_blockhash,
        2_000_000,
    );

    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            nonce_account,
            destination,
            sysvar,
            COMPUTE_BUDGET_PROGRAM_ID,
            SYSTEM_PROGRAM_ID,
        ],
        (1, 0, 3),
        nonce_value,
        vec![
            (
                5,
                vec![1, 3, 0],
                SystemInstruction::AdvanceNonceAccount.encode(),
            ),
            (4, vec![], encode_set_compute_unit_limit(50_000).to_vec()),
            (4, vec![], encode_set_compute_unit_price(10_000).to_vec()),
            transfer_ix(5, 0, 2, 100_000),
        ],
    );
    let report = pipeline.process_batch(&[wire], 1);

    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Committed);
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 500);
    assert_eq!(outcome.priority_fee_charged, 500);
    assert_eq!(balance(&pipeline, &destination), 100_000);
    assert_eq!(
        stored_nonce(&pipeline, &nonce_account),
        derived_nonce(last_blockhash)
    );
}

#[test]
fn v1_create_account_e2e() {
    let payer = keypair(1);
    let new_account = keypair(5);
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));

    let config = TransactionConfigV1 {
        priority_fee_lamports: None,
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: Some(1_000_000),
        heap_size: None,
    };
    let wire = v1_signed(
        &[payer, new_account],
        vec![payer.1, new_account.1, SYSTEM_PROGRAM_ID],
        (2, 0, 1),
        config,
        [9; 32],
        vec![(
            2,
            vec![0, 1],
            SystemInstruction::CreateAccount {
                lamports: rent(80),
                space: 80,
                owner: SYSTEM_PROGRAM_ID,
            }
            .encode(),
        )],
    );
    let report = pipeline.process_batch(&[wire], 1);

    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Committed);
    assert_eq!(outcome.fee_charged, 2 * BASE_FEE_PER_SIGNATURE);
    let created = pipeline.engine().state.get(&new_account.1).unwrap();
    assert_eq!(created.lamports, rent(80));
    assert_eq!(created.data, vec![0; 80]);
}
