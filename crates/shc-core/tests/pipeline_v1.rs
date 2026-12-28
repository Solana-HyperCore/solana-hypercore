#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! V1 pipeline execution coverage: config-mask priority fee,
//! compute-unit limit, loaded-accounts limit, and heap size
//! enforced in execution; failure fee semantics (admission
//! rejection vs fee pre-check vs post-pre-check failure);
//! multi-instruction System Program atomicity; adversarial wire
//! mutations through the public pipeline API.
//!
//! Compute reminders (pipeline module docs): every top-level
//! instruction consumes a fixed 150 CUs
//! (`SYSTEM_IX_COMPUTE_UNITS_MODEL`, compute-budget no-ops
//! included); v1 absent compute-unit and
//! loaded-accounts limits mean 0; absent heap means 32 KiB and a
//! valid heap has no System-instruction effect (no sBPF heap
//! consumer is admitted yet); total fee is
//! `5,000 * signatures + config priority fee`.

use shc_core::auth::sign_message;
use shc_core::blockhash_nonce::{
    DURABLE_NONCE_HASH_PREFIX, DurableNonceAccount, NonceData, NonceState, NonceVersion,
};
use shc_core::compute_budget::{
    COMPUTE_BUDGET_PROGRAM_ID, MAX_COMPUTE_UNIT_LIMIT, MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
    encode_request_heap_frame, encode_set_compute_unit_limit, encode_set_compute_unit_price,
};
use shc_core::hash::{hash_domain, sha256};
use shc_core::pipeline::{Pipeline, PipelineStatus, SYSTEM_IX_COMPUTE_UNITS_MODEL};
use shc_core::state::{AccountState, State};
use shc_core::system_program::{RentParams, SystemInstruction};
use shc_core::types::AccountId;
use shc_core::wire::{BASE_FEE_PER_SIGNATURE, SYSTEM_PROGRAM_ID};
use shc_core::wire_v1::{
    HeaderV1, InstructionV1, TransactionConfigV1, encode_v1_message, encode_v1_transaction,
};

fn keypair(seed: u8) -> ([u8; 32], AccountId) {
    let secret = [seed; 32];
    let public = sign_message(&secret, b"").1;
    (secret, public)
}

/// One instruction as (program index, account indices, data).
type Ix = (u8, Vec<u8>, Vec<u8>);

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

/// Config with every mask field present unless overridden by the
/// caller constructing `TransactionConfigV1` directly.
fn cfg(
    priority_fee_lamports: Option<u64>,
    compute_unit_limit: Option<u32>,
    loaded_accounts_data_size_limit: Option<u32>,
    heap_size: Option<u32>,
) -> TransactionConfigV1 {
    TransactionConfigV1 {
        priority_fee_lamports,
        compute_unit_limit,
        loaded_accounts_data_size_limit,
        heap_size,
    }
}

/// Generous limits: execution should succeed on config grounds.
fn generous(priority: u64) -> TransactionConfigV1 {
    cfg(
        Some(priority),
        Some(200_000),
        Some(1_000_000),
        Some(64 * 1024),
    )
}

fn transfer_ix(program: u8, from: u8, to: u8, lamports: u64) -> Ix {
    (
        program,
        vec![from, to],
        SystemInstruction::Transfer { lamports }.encode(),
    )
}

/// Standard 1-signer transfer shape: [payer, destination, system],
/// header (1, 0, 1), program index 2.
fn v1_transfer(
    payer: &([u8; 32], AccountId),
    destination: AccountId,
    lamports: u64,
    config: TransactionConfigV1,
) -> Vec<u8> {
    v1_signed(
        std::slice::from_ref(payer),
        vec![payer.1, destination, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        config,
        [9; 32],
        vec![transfer_ix(2, 0, 1, lamports)],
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

// ---- Config mask: priority / CU / loaded / heap in execution -----

#[test]
fn config_mask_all_fields_execute_and_report() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));

    // Two transfers: model units = 2 * 1,000, inside the limit.
    let wire = v1_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, destination, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        cfg(
            Some(12_345),
            Some(200_000),
            Some(1_000_000),
            Some(64 * 1024),
        ),
        [9; 32],
        vec![transfer_ix(2, 0, 1, 100_000), transfer_ix(2, 0, 1, 50_000)],
    );
    let report = pipeline.process_batch(&[wire], 4);

    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Committed);
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 12_345);
    assert_eq!(outcome.priority_fee_charged, 12_345);
    assert_eq!(outcome.compute_unit_limit, Some(200_000));
    assert_eq!(outcome.heap_size, Some(64 * 1024));
    assert_eq!(report.metrics.total_priority_fees_charged, 12_345);
    assert_eq!(balance(&pipeline, &destination), 150_000);
    assert_eq!(
        balance(&pipeline, &payer.1),
        2_000_000 - BASE_FEE_PER_SIGNATURE - 12_345 - 150_000
    );
}

#[test]
fn heap_absent_defaults_and_valid_heap_has_no_system_effect() {
    // Absent heap reports the 32 KiB effective value; every valid
    // heap size commits the same System transfer to the same state
    // root (heap is the sBPF frame; no heap consumer is admitted).
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut roots = Vec::new();
    for (heap, reported) in [
        (None, 32 * 1024),
        (Some(32 * 1024), 32 * 1024),
        (Some(33 * 1024), 33 * 1024),
        (Some(256 * 1024), 256 * 1024),
    ] {
        let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
        let wire = v1_transfer(
            &payer,
            destination,
            10_000,
            cfg(Some(100), Some(200_000), Some(1_000_000), heap),
        );
        let report = pipeline.process_batch(&[wire], 1);
        let outcome = &report.outcomes[0];
        assert_eq!(outcome.status, PipelineStatus::Committed, "heap {heap:?}");
        assert_eq!(outcome.heap_size, Some(reported), "heap {heap:?}");
        assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 100);
        roots.push(report.state_root);
    }
    assert!(
        roots.windows(2).all(|pair| pair[0] == pair[1]),
        "valid heap size must not change System execution state"
    );
}

#[test]
fn heap_invalid_values_rejected_at_sanitize_no_fee() {
    // Mutate the heap config slot of an otherwise valid signed
    // transaction. Layout: 42-byte prefix + 3 addresses * 32 +
    // priority(8) + CU(4) + loaded(4) => heap slot at 154.
    // Sanitize runs before authorization, so the now-invalid
    // signature does not mask the heap rejection.
    let payer = keypair(1);
    let destination = keypair(2).1;
    let valid = v1_transfer(&payer, destination, 10_000, generous(100));
    let heap_offset = 42 + 3 * 32 + 8 + 4 + 4;
    assert_eq!(
        u32::from_le_bytes(valid[heap_offset..heap_offset + 4].try_into().unwrap()),
        64 * 1024,
        "offset sanity: heap slot holds the encoded value"
    );

    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let root_before = pipeline.engine().state.state_root();
    let batch: Vec<Vec<u8>> = [0u32, 1024, 31 * 1024, 32 * 1024 + 1, 257 * 1024, u32::MAX]
        .iter()
        .map(|heap| {
            let mut wire = valid.clone();
            wire[heap_offset..heap_offset + 4].copy_from_slice(&heap.to_le_bytes());
            wire
        })
        .collect();
    let report = pipeline.process_batch(&batch, 1);

    assert!(report.outcomes.iter().all(|o| {
        o.status == PipelineStatus::Rejected
            && o.fee_charged == 0
            && o.priority_fee_charged == 0
            && o.heap_size.is_none()
            && o.error.as_deref().unwrap().contains("heap")
    }));
    assert_eq!(report.metrics.rejected_sanitize, batch.len());
    assert_eq!(report.metrics.accepted, 0);
    assert_eq!(report.state_root, root_before);
    assert_eq!(pipeline.next_seq(), 0);
    assert_eq!(balance(&pipeline, &payer.1), 2_000_000);
}

#[test]
fn cu_limit_exact_boundary_multi_instruction() {
    // Three transfers consume 3 * 150 CUs. Limit exactly
    // at the total (450, the real-block legacy shape) commits; one
    // unit below fails execution
    // with base + priority charged and every transfer rolled back.
    let payer = keypair(1);
    let destination = keypair(2).1;
    let three_transfers = |cu: u32| {
        v1_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, destination, SYSTEM_PROGRAM_ID],
            (1, 0, 1),
            cfg(Some(700), Some(cu), Some(1_000_000), None),
            [9; 32],
            vec![
                transfer_ix(2, 0, 1, 1_000),
                transfer_ix(2, 0, 1, 2_000),
                transfer_ix(2, 0, 1, 3_000),
            ],
        )
    };
    let model_total = 3 * SYSTEM_IX_COMPUTE_UNITS_MODEL as u32;

    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let report = pipeline.process_batch(&[three_transfers(model_total)], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(balance(&pipeline, &destination), 6_000);

    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let report = pipeline.process_batch(&[three_transfers(model_total - 1)], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 700);
    assert_eq!(outcome.priority_fee_charged, 700);
    assert_eq!(outcome.compute_unit_limit, Some(model_total - 1));
    assert!(outcome.error.as_deref().unwrap().contains("compute unit"));
    assert!(pipeline.engine().state.get(&destination).is_none());
    assert_eq!(
        balance(&pipeline, &payer.1),
        2_000_000 - BASE_FEE_PER_SIGNATURE - 700
    );
    let payer_account = pipeline.engine().state.get(&payer.1).unwrap();
    assert_eq!(payer_account.nonce, 1, "nonce increments on failure");
    assert_eq!(payer_account.version, 1, "only the fee write bumps");
}

#[test]
fn cu_absent_and_explicit_zero_both_fail_with_fee() {
    // Loaded limit is generous here to isolate the CU rule: absent
    // and explicit 0 are the same effective limit and both fail.
    let payer = keypair(1);
    let destination = keypair(2).1;
    for cu in [None, Some(0)] {
        let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
        let wire = v1_transfer(
            &payer,
            destination,
            10_000,
            cfg(Some(300), cu, Some(1_000_000), None),
        );
        let report = pipeline.process_batch(&[wire], 1);
        let outcome = &report.outcomes[0];
        assert_eq!(outcome.status, PipelineStatus::ExecutionFailed, "cu {cu:?}");
        assert_eq!(outcome.compute_unit_limit, Some(0));
        assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 300);
        assert_eq!(outcome.priority_fee_charged, 300);
        assert!(pipeline.engine().state.get(&destination).is_none());
    }
}

#[test]
fn loaded_limit_exact_boundary_preexisting_and_growth() {
    let payer = keypair(1);
    let destination = keypair(2).1;

    // Pre-existing data: destination carries 100 data bytes, so a
    // loaded limit of 99 fails before execution (fee charged) and
    // 100 commits.
    for (limit, committed) in [(99u32, false), (100, true)] {
        let mut state = funded(&[(payer.1, 2_000_000), (destination, 1_000)]);
        let mut entry = state.get(&destination).unwrap().clone();
        entry.data = vec![1; 100];
        state.insert(destination, entry);
        let mut pipeline = Pipeline::new(state);
        let wire = v1_transfer(
            &payer,
            destination,
            10_000,
            cfg(Some(0), Some(200_000), Some(limit), None),
        );
        let report = pipeline.process_batch(&[wire], 1);
        let outcome = &report.outcomes[0];
        if committed {
            assert_eq!(outcome.status, PipelineStatus::Committed, "limit {limit}");
            assert_eq!(balance(&pipeline, &destination), 11_000);
        } else {
            assert_eq!(
                outcome.status,
                PipelineStatus::ExecutionFailed,
                "limit {limit}"
            );
            assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE);
            assert!(outcome.error.as_deref().unwrap().contains("loaded"));
            assert_eq!(balance(&pipeline, &destination), 1_000);
        }
    }

    // Growth: creating an 80-byte account under a 79-byte loaded
    // limit fails and rolls the creation back; 80 commits. Two
    // signatures, so the failure fee is 2 * base + priority.
    let new_account = keypair(5);
    for (limit, committed) in [(79u32, false), (80, true)] {
        let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
        let wire = v1_signed(
            &[payer, new_account],
            vec![payer.1, new_account.1, SYSTEM_PROGRAM_ID],
            (2, 0, 1),
            cfg(Some(400), Some(200_000), Some(limit), None),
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
        if committed {
            assert_eq!(outcome.status, PipelineStatus::Committed, "limit {limit}");
            assert_eq!(
                pipeline
                    .engine()
                    .state
                    .get(&new_account.1)
                    .unwrap()
                    .data
                    .len(),
                80
            );
        } else {
            assert_eq!(
                outcome.status,
                PipelineStatus::ExecutionFailed,
                "limit {limit}"
            );
            assert_eq!(outcome.fee_charged, 2 * BASE_FEE_PER_SIGNATURE + 400);
            assert_eq!(outcome.priority_fee_charged, 400);
            assert!(pipeline.engine().state.get(&new_account.1).is_none());
            assert_eq!(
                balance(&pipeline, &payer.1),
                5_000_000 - 2 * BASE_FEE_PER_SIGNATURE - 400
            );
        }
    }
}

#[test]
fn loaded_growth_preflight_rejects_huge_space_before_materializing() {
    // A 10 MiB CreateAccount (and a u64::MAX Allocate) under a
    // 1,000-byte loaded limit must fail as a loaded-limit error,
    // not as rent/space errors after allocation: the preflight
    // projects growth before the transition materializes data.
    let payer = keypair(1);
    let new_account = keypair(5);
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));

    let create_huge = v1_signed(
        &[payer, new_account],
        vec![payer.1, new_account.1, SYSTEM_PROGRAM_ID],
        (2, 0, 1),
        cfg(Some(0), Some(200_000), Some(1_000), None),
        [9; 32],
        vec![(
            2,
            vec![0, 1],
            SystemInstruction::CreateAccount {
                lamports: rent(80),
                space: 10 * 1024 * 1024,
                owner: SYSTEM_PROGRAM_ID,
            }
            .encode(),
        )],
    );
    let allocate_huge = v1_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        cfg(Some(0), Some(200_000), Some(1_000), None),
        [8; 32],
        vec![(
            1,
            vec![0],
            SystemInstruction::Allocate { space: u64::MAX }.encode(),
        )],
    );
    let report = pipeline.process_batch(&[create_huge, allocate_huge], 1);

    for outcome in &report.outcomes {
        assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap()
                .contains("loaded accounts"),
            "preflight error precedence: {:?}",
            outcome.error
        );
    }
    assert_eq!(report.outcomes[0].fee_charged, 2 * BASE_FEE_PER_SIGNATURE);
    assert_eq!(report.outcomes[1].fee_charged, BASE_FEE_PER_SIGNATURE);
    assert!(pipeline.engine().state.get(&new_account.1).is_none());
    assert!(
        pipeline
            .engine()
            .state
            .get(&payer.1)
            .unwrap()
            .data
            .is_empty(),
        "allocate never materialized"
    );
}

#[test]
fn config_above_local_maxima_rejected_no_fee_boundaries_commit() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let root_before = pipeline.engine().state.state_root();

    let batch = vec![
        v1_transfer(
            &payer,
            destination,
            1,
            cfg(None, Some(MAX_COMPUTE_UNIT_LIMIT + 1), Some(1_000), None),
        ),
        v1_transfer(
            &payer,
            destination,
            1,
            cfg(None, Some(u32::MAX), Some(1_000), None),
        ),
        v1_transfer(
            &payer,
            destination,
            1,
            cfg(
                None,
                Some(200_000),
                Some(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES + 1),
                None,
            ),
        ),
        v1_transfer(
            &payer,
            destination,
            1,
            cfg(None, Some(200_000), Some(u32::MAX), None),
        ),
    ];
    let report = pipeline.process_batch(&batch, 1);
    assert!(report.outcomes.iter().all(|o| {
        o.status == PipelineStatus::Rejected && o.fee_charged == 0 && o.heap_size.is_none()
    }));
    assert_eq!(report.metrics.rejected_compute_budget, 4);
    assert_eq!(report.state_root, root_before);
    assert_eq!(pipeline.next_seq(), 0);

    // Exactly at both maxima commits.
    let wire = v1_transfer(
        &payer,
        destination,
        1,
        cfg(
            None,
            Some(MAX_COMPUTE_UNIT_LIMIT),
            Some(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES),
            None,
        ),
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(
        report.outcomes[0].compute_unit_limit,
        Some(MAX_COMPUTE_UNIT_LIMIT)
    );
}

// ---- Failure fee semantics ----------------------------------------

#[test]
fn priority_fee_exact_balance_precheck_vs_instruction_failure() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let priority = 2_500u64;
    let total_fee = BASE_FEE_PER_SIGNATURE + priority;

    // One lamport short of the total fee: fee pre-check failure,
    // nothing charged (priority included), nonce untouched.
    let mut pipeline = Pipeline::new(funded(&[(payer.1, total_fee - 1)]));
    let wire = v1_transfer(&payer, destination, 1, generous(priority));
    let report = pipeline.process_batch(&[wire], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, 0);
    assert_eq!(outcome.priority_fee_charged, 0);
    assert!(
        outcome
            .error
            .as_deref()
            .unwrap()
            .contains("insufficient funds for fee")
    );
    assert_eq!(balance(&pipeline, &payer.1), total_fee - 1);
    assert_eq!(pipeline.engine().state.get(&payer.1).unwrap().nonce, 0);
    assert!(pipeline.engine().state.get(&destination).is_none());
    assert_eq!(report.metrics.total_priority_fees_charged, 0);

    // Exactly the total fee: pre-checks pass, the transfer fails,
    // the whole fee including priority is charged, payer drained.
    let mut pipeline = Pipeline::new(funded(&[(payer.1, total_fee)]));
    let wire = v1_transfer(&payer, destination, 1, generous(priority));
    let report = pipeline.process_batch(&[wire], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, total_fee);
    assert_eq!(outcome.priority_fee_charged, priority);
    assert_eq!(balance(&pipeline, &payer.1), 0);
    // Zero-lamport payer is purged, not retained.
    assert!(pipeline.engine().state.get(&payer.1).is_none());
    assert!(pipeline.engine().state.get(&destination).is_none());
    assert_eq!(report.metrics.total_priority_fees_charged, priority);

    // Exactly fee + transfer: commits, payer drained to zero.
    let mut pipeline = Pipeline::new(funded(&[(payer.1, total_fee + 1)]));
    let wire = v1_transfer(&payer, destination, 1, generous(priority));
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(balance(&pipeline, &payer.1), 0);
    assert_eq!(balance(&pipeline, &destination), 1);
}

#[test]
fn priority_overflow_admission_vs_unaffordable_fee() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let root_before = pipeline.engine().state.state_root();

    // Base + priority overflows u64: admission rejection, no fee,
    // no seq, no state change.
    let wire = v1_transfer(&payer, destination, 1, generous(u64::MAX));
    let report = pipeline.process_batch(&[wire], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Rejected);
    assert_eq!(outcome.fee_charged, 0);
    assert_eq!(report.metrics.rejected_compute_budget, 1);
    assert_eq!(report.state_root, root_before);
    assert_eq!(pipeline.next_seq(), 0);

    // Priority exactly u64::MAX - base: total fee is u64::MAX,
    // representable but unaffordable: execution pre-check failure
    // with nothing charged. The id/seq are consumed (executed),
    // unlike the admission rejection above.
    let wire = v1_transfer(
        &payer,
        destination,
        1,
        generous(u64::MAX - BASE_FEE_PER_SIGNATURE),
    );
    let report = pipeline.process_batch(&[wire], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, 0);
    assert_eq!(outcome.priority_fee_charged, 0);
    assert_eq!(balance(&pipeline, &payer.1), 2_000_000);
    assert_eq!(pipeline.next_seq(), 1);
}

#[test]
fn unknown_fee_payer_with_priority_charges_nothing() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(State::new());
    let wire = v1_transfer(&payer, destination, 1, generous(9_999));
    let report = pipeline.process_batch(&[wire], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, 0);
    assert_eq!(outcome.priority_fee_charged, 0);
    assert_eq!(outcome.heap_size, Some(64 * 1024));
    assert!(pipeline.engine().state.get(&destination).is_none());
}

#[test]
fn duplicate_v1_never_double_charges_priority() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let wire = v1_transfer(&payer, destination, 10_000, generous(777));

    let report = pipeline.process_batch(&[wire.clone(), wire.clone()], 4);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(report.outcomes[0].priority_fee_charged, 777);
    assert_eq!(report.outcomes[1].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[1].fee_charged, 0);
    assert_eq!(report.outcomes[1].priority_fee_charged, 0);
    assert!(
        report.outcomes[1]
            .error
            .as_deref()
            .unwrap()
            .contains("duplicate")
    );
    assert_eq!(report.metrics.total_priority_fees_charged, 777);
    assert_eq!(balance(&pipeline, &destination), 10_000);

    // Replay in a later batch is still a duplicate, still free.
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    assert_eq!(balance(&pipeline, &destination), 10_000);
    assert_eq!(
        balance(&pipeline, &payer.1),
        2_000_000 - BASE_FEE_PER_SIGNATURE - 777 - 10_000
    );
}

#[test]
fn v1_compute_budget_instructions_neither_configure_nor_rescue_but_consume() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    // [payer, destination, compute-budget, system], header (1,0,2).
    let addresses = vec![
        payer.1,
        destination,
        COMPUTE_BUDGET_PROGRAM_ID,
        SYSTEM_PROGRAM_ID,
    ];
    let cb_instructions = vec![
        (2, vec![], encode_set_compute_unit_limit(200_000).to_vec()),
        (2, vec![], encode_set_compute_unit_price(u64::MAX).to_vec()),
        (2, vec![], encode_request_heap_frame(256 * 1024).to_vec()),
        transfer_ix(3, 0, 1, 10_000),
    ];

    // Absent config CU limit stays 0 despite the CB limit
    // instruction: execution fails, config priority (100) charged,
    // CB price ignored.
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let wire = v1_signed(
        std::slice::from_ref(&payer),
        addresses.clone(),
        (1, 0, 2),
        cfg(Some(100), None, Some(1_000_000), None),
        [9; 32],
        cb_instructions.clone(),
    );
    let report = pipeline.process_batch(&[wire], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.compute_unit_limit, Some(0));
    assert_eq!(outcome.heap_size, Some(32 * 1024), "CB heap frame ignored");
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 100);
    assert!(pipeline.engine().state.get(&destination).is_none());

    // With config limits present the same CB instructions are
    // configuration no-ops that add no fee — but each still
    // consumes 150 CUs, so the 3 CB instructions + transfer need
    // exactly 600: limit 600 commits, 599 fails with the fee kept.
    for (limit, status) in [
        (
            4 * SYSTEM_IX_COMPUTE_UNITS_MODEL as u32,
            PipelineStatus::Committed,
        ),
        (
            4 * SYSTEM_IX_COMPUTE_UNITS_MODEL as u32 - 1,
            PipelineStatus::ExecutionFailed,
        ),
    ] {
        let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
        let wire = v1_signed(
            std::slice::from_ref(&payer),
            addresses.clone(),
            (1, 0, 2),
            cfg(Some(100), Some(limit), Some(1_000_000), None),
            [9; 32],
            cb_instructions.clone(),
        );
        let report = pipeline.process_batch(&[wire], 1);
        let outcome = &report.outcomes[0];
        assert_eq!(outcome.status, status, "limit {limit}");
        assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 100);
        assert_eq!(outcome.priority_fee_charged, 100);
        if status == PipelineStatus::Committed {
            assert_eq!(balance(&pipeline, &destination), 10_000);
        } else {
            assert!(pipeline.engine().state.get(&destination).is_none());
        }
    }
}

// ---- Multi-instruction System Program atomicity -------------------

/// Create (space 0) -> allocate 16 -> assign -> transfer from the
/// new account -> transfer from payer. Addresses:
/// [payer, new, destination, system], header (2, 0, 1).
fn chained_system_tx(
    payer: &([u8; 32], AccountId),
    new_account: &([u8; 32], AccountId),
    destination: AccountId,
    new_owner: AccountId,
    last_transfer: u64,
    config: TransactionConfigV1,
) -> Vec<u8> {
    v1_signed(
        &[*payer, *new_account],
        vec![payer.1, new_account.1, destination, SYSTEM_PROGRAM_ID],
        (2, 0, 1),
        config,
        [9; 32],
        vec![
            (
                3,
                vec![0, 1],
                SystemInstruction::CreateAccount {
                    lamports: rent(16) + 50_000,
                    space: 0,
                    owner: SYSTEM_PROGRAM_ID,
                }
                .encode(),
            ),
            (
                3,
                vec![1],
                SystemInstruction::Allocate { space: 16 }.encode(),
            ),
            (
                3,
                vec![1],
                SystemInstruction::Assign { owner: new_owner }.encode(),
            ),
            // Callers pass new_owner == SYSTEM_PROGRAM_ID so the
            // created account stays system-owned and can spend in
            // the chained transfer below.
            transfer_ix(3, 1, 2, 20_000),
            transfer_ix(3, 0, 2, last_transfer),
        ],
    )
}

#[test]
fn multi_instruction_atomic_success_chained_effects() {
    let payer = keypair(1);
    let new_account = keypair(5);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));

    // Assign to the System Program itself (no-op owner change) so
    // the chained transfer from the created account stays valid;
    // owner-change assign is covered by pipeline_e2e.
    let wire = chained_system_tx(
        &payer,
        &new_account,
        destination,
        SYSTEM_PROGRAM_ID,
        5_000,
        generous(900),
    );
    let report = pipeline.process_batch(&[wire], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Committed, "{outcome:?}");
    assert_eq!(outcome.fee_charged, 2 * BASE_FEE_PER_SIGNATURE + 900);
    assert_eq!(outcome.priority_fee_charged, 900);

    let created = pipeline.engine().state.get(&new_account.1).unwrap();
    assert_eq!(created.data, vec![0; 16], "allocate effect committed");
    assert_eq!(created.owner, SYSTEM_PROGRAM_ID);
    assert_eq!(created.lamports, rent(16) + 50_000 - 20_000);
    assert_eq!(balance(&pipeline, &destination), 25_000);
    assert_eq!(
        balance(&pipeline, &payer.1),
        5_000_000 - 2 * BASE_FEE_PER_SIGNATURE - 900 - (rent(16) + 50_000) - 5_000
    );
}

#[test]
fn multi_instruction_atomic_failure_rolls_back_everything() {
    let payer = keypair(1);
    let new_account = keypair(5);
    let destination = keypair(2).1;

    // Failure at the last instruction: create/allocate/assign and
    // the chained transfer all roll back; only fee + priority and
    // the payer nonce/version bump survive.
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    let wire = chained_system_tx(
        &payer,
        &new_account,
        destination,
        SYSTEM_PROGRAM_ID,
        10_000_000,
        generous(900),
    );
    let report = pipeline.process_batch(&[wire], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, 2 * BASE_FEE_PER_SIGNATURE + 900);
    assert_eq!(outcome.priority_fee_charged, 900);
    assert!(outcome.error.as_deref().unwrap().contains("instruction 4"));
    assert!(pipeline.engine().state.get(&new_account.1).is_none());
    assert!(pipeline.engine().state.get(&destination).is_none());
    assert_eq!(
        balance(&pipeline, &payer.1),
        5_000_000 - 2 * BASE_FEE_PER_SIGNATURE - 900
    );
    let payer_account = pipeline.engine().state.get(&payer.1).unwrap();
    assert_eq!((payer_account.nonce, payer_account.version), (1, 1));
    assert_eq!(report.metrics.failed_execution, 1);
    assert_eq!(report.metrics.committed, 0);

    // Failure in the middle: a later instruction that would have
    // succeeded must not run, and the earlier create rolls back.
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    let wire = v1_signed(
        &[payer, new_account],
        vec![payer.1, new_account.1, destination, SYSTEM_PROGRAM_ID],
        (2, 0, 1),
        generous(0),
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
            transfer_ix(3, 0, 2, 1_000),
        ],
    );
    let report = pipeline.process_batch(&[wire], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert!(outcome.error.as_deref().unwrap().contains("instruction 1"));
    assert!(pipeline.engine().state.get(&new_account.1).is_none());
    assert!(
        pipeline.engine().state.get(&destination).is_none(),
        "instruction after the failure did not run"
    );
    assert_eq!(
        balance(&pipeline, &payer.1),
        5_000_000 - 2 * BASE_FEE_PER_SIGNATURE
    );
}

#[test]
fn two_creates_loaded_limit_rolls_back_first_create() {
    // Each create grows data by 50; together 100. A 99-byte loaded
    // limit passes the first create's preflight and fails the
    // second's: the first creation must roll back with it.
    let payer = keypair(1);
    let first = keypair(5);
    let second = keypair(6);
    let build = |limit: u32| {
        v1_signed(
            &[payer, first, second],
            vec![payer.1, first.1, second.1, SYSTEM_PROGRAM_ID],
            (3, 0, 1),
            cfg(Some(0), Some(200_000), Some(limit), None),
            [9; 32],
            vec![
                (
                    3,
                    vec![0, 1],
                    SystemInstruction::CreateAccount {
                        lamports: rent(50),
                        space: 50,
                        owner: SYSTEM_PROGRAM_ID,
                    }
                    .encode(),
                ),
                (
                    3,
                    vec![0, 2],
                    SystemInstruction::CreateAccount {
                        lamports: rent(50),
                        space: 50,
                        owner: SYSTEM_PROGRAM_ID,
                    }
                    .encode(),
                ),
            ],
        )
    };

    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    let report = pipeline.process_batch(&[build(99)], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert!(outcome.error.as_deref().unwrap().contains("instruction 1"));
    assert_eq!(outcome.fee_charged, 3 * BASE_FEE_PER_SIGNATURE);
    assert!(pipeline.engine().state.get(&first.1).is_none());
    assert!(pipeline.engine().state.get(&second.1).is_none());
    assert_eq!(
        balance(&pipeline, &payer.1),
        5_000_000 - 3 * BASE_FEE_PER_SIGNATURE
    );

    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    let report = pipeline.process_batch(&[build(100)], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(
        pipeline.engine().state.get(&first.1).unwrap().data.len(),
        50
    );
    assert_eq!(
        pipeline.engine().state.get(&second.1).unwrap().data.len(),
        50
    );
}

#[test]
fn v1_zero_and_self_transfer_system_semantics() {
    // V1 executes through System Program semantics: zero and
    // self transfers are allowed (unlike legacy pure transfers).
    let payer = keypair(1);
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let wire = v1_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        generous(0),
        [9; 32],
        vec![transfer_ix(1, 0, 0, 0), transfer_ix(1, 0, 0, 100_000)],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(
        balance(&pipeline, &payer.1),
        2_000_000 - BASE_FEE_PER_SIGNATURE,
        "only the fee left the payer"
    );

    // Self-transfer above the balance still fails with the fee.
    let wire = v1_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        generous(0),
        [8; 32],
        vec![transfer_ix(1, 0, 0, 10_000_000)],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[0].fee_charged, BASE_FEE_PER_SIGNATURE);
    assert_eq!(
        balance(&pipeline, &payer.1),
        2_000_000 - 2 * BASE_FEE_PER_SIGNATURE
    );
}

// ---- Adversarial wire mutations through the pipeline --------------

#[test]
fn adversarial_config_mask_mutations_rejected_no_fee() {
    // Full mask is 0b11111 (priority bits 0-1, CU 2, loaded 3,
    // heap 4) at bytes 4..8. Partial priority bits and unknown
    // bits are sanitize rejections before authorization.
    let payer = keypair(1);
    let destination = keypair(2).1;
    let valid = v1_transfer(&payer, destination, 10_000, generous(100));
    assert_eq!(
        u32::from_le_bytes(valid[4..8].try_into().unwrap()),
        0b11111,
        "offset sanity: full config mask"
    );

    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let root_before = pipeline.engine().state.state_root();
    let batch: Vec<Vec<u8>> = [0b11110u32, 0b11101, 0b11111 | (1 << 5), 0b11111 | (1 << 31)]
        .iter()
        .map(|mask| {
            let mut wire = valid.clone();
            wire[4..8].copy_from_slice(&mask.to_le_bytes());
            wire
        })
        .collect();
    let report = pipeline.process_batch(&batch, 1);
    assert!(report.outcomes.iter().all(|o| {
        o.status == PipelineStatus::Rejected && o.fee_charged == 0 && o.tx_id.is_none()
    }));
    assert_eq!(report.metrics.rejected_sanitize, batch.len());
    assert_eq!(report.state_root, root_before);
    assert_eq!(pipeline.next_seq(), 0);
}

#[test]
fn adversarial_structural_mutations_rejected_no_fee() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let valid = v1_transfer(&payer, destination, 10_000, generous(100));

    let mut appended = valid.clone();
    appended.push(0);
    let truncated = valid[..valid.len() - 1].to_vec();
    let mut extra_signature = valid.clone();
    extra_signature.extend_from_slice(&[0; 64]);
    // Duplicate address: overwrite destination (address 1 at
    // 42+32) with the payer address.
    let mut duplicate_address = valid.clone();
    duplicate_address[74..106].copy_from_slice(&payer.1);
    // Instruction header at 42 + 3*32 + 20 (config) = 158:
    // [program, num_accounts, data_len u16]. Payload follows at 162.
    let header_offset = 42 + 3 * 32 + 20;
    let mut program_oob = valid.clone();
    program_oob[header_offset] = 99;
    let mut account_oob = valid.clone();
    account_oob[header_offset + 4] = 99;
    // Header claims a second required signature that is not there
    // (readonly-signed 0 < 2 still holds, addresses 3 >= 2 + 1).
    let mut extra_signer = valid.clone();
    extra_signer[1] = 2;

    let batch = vec![
        appended,
        truncated,
        extra_signature,
        duplicate_address,
        program_oob,
        account_oob,
        extra_signer,
    ];
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000)]));
    let root_before = pipeline.engine().state.state_root();
    let report = pipeline.process_batch(&batch, 4);
    assert!(
        report.outcomes.iter().all(|o| {
            o.status == PipelineStatus::Rejected && o.fee_charged == 0 && o.tx_id.is_none()
        }),
        "{:?}",
        report.outcomes
    );
    assert_eq!(report.metrics.offered, batch.len());
    assert_eq!(report.metrics.rejected_sanitize, batch.len());
    assert_eq!(report.metrics.accepted, 0);
    assert_eq!(report.state_root, root_before);
    assert_eq!(pipeline.next_seq(), 0);
    assert_eq!(balance(&pipeline, &payer.1), 2_000_000);
}

#[test]
fn adversarial_second_signer_authorization() {
    let payer = keypair(1);
    let new_account = keypair(5);
    let wrong = keypair(6);
    let build = |signers: &[([u8; 32], AccountId)]| {
        v1_signed(
            signers,
            vec![payer.1, new_account.1, SYSTEM_PROGRAM_ID],
            (2, 0, 1),
            generous(500),
            [9; 32],
            vec![(
                2,
                vec![0, 1],
                SystemInstruction::CreateAccount {
                    lamports: rent(0),
                    space: 0,
                    owner: SYSTEM_PROGRAM_ID,
                }
                .encode(),
            )],
        )
    };
    let valid = build(&[payer, new_account]);

    let mut corrupt_second = valid.clone();
    let last = corrupt_second.len() - 1;
    corrupt_second[last] ^= 0xFF;
    let mut corrupt_first = valid.clone();
    let first_sig = corrupt_first.len() - 128;
    corrupt_first[first_sig] ^= 0xFF;
    // Swap the two trailing signatures.
    let mut swapped = valid.clone();
    let split = swapped.len() - 128;
    let (head, sigs) = swapped.split_at_mut(split);
    let _ = head;
    let (sig_a, sig_b) = sigs.split_at_mut(64);
    sig_a.swap_with_slice(sig_b);
    // Second signature made by the wrong key over the right message.
    let wrong_signer = build(&[payer, wrong]);

    let batch = vec![corrupt_second, corrupt_first, swapped, wrong_signer];
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    let root_before = pipeline.engine().state.state_root();
    let report = pipeline.process_batch(&batch, 4);
    assert!(report.outcomes.iter().all(|o| {
        o.status == PipelineStatus::Rejected
            && o.fee_charged == 0
            && o.priority_fee_charged == 0
            && o.tx_id.is_some()
            && o.error.as_deref().unwrap().contains("authorization")
    }));
    assert_eq!(report.metrics.rejected_auth, batch.len());
    assert_eq!(report.state_root, root_before);
    assert_eq!(pipeline.next_seq(), 0);
    assert!(pipeline.engine().state.get(&new_account.1).is_none());
}

// ---- V1 durable nonce with config ---------------------------------

fn derived_nonce(last_blockhash: [u8; 32]) -> [u8; 32] {
    let mut input = DURABLE_NONCE_HASH_PREFIX.to_vec();
    input.extend_from_slice(&last_blockhash);
    sha256(&input)
}

#[test]
fn v1_durable_nonce_config_fee_and_rotation_persists_on_failure() {
    let payer = keypair(1);
    let nonce_account = keypair(3).1;
    let destination = keypair(2).1;
    let sysvar = shc_core::blockhash_nonce::RECENT_BLOCKHASHES_SYSVAR_ID;
    let nonce_value = [0xAA; 32];
    let last_blockhash = [0xBB; 32];

    let setup = |payer_lamports: u64| {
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
    };
    let build = |lamports: u64| {
        v1_signed(
            std::slice::from_ref(&payer),
            vec![
                payer.1,
                nonce_account,
                destination,
                sysvar,
                SYSTEM_PROGRAM_ID,
            ],
            (1, 0, 2),
            generous(999),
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
    };
    let stored_nonce = |pipeline: &Pipeline| {
        let account = pipeline.engine().state.get(&nonce_account).unwrap();
        DurableNonceAccount::decode(account.owner, &account.data)
            .unwrap()
            .data()
            .unwrap()
            .durable_nonce
    };

    // Success: base + config priority charged, nonce rotated.
    let mut pipeline = setup(2_000_000);
    let report = pipeline.process_batch(&[build(100_000)], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::Committed, "{outcome:?}");
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 999);
    assert_eq!(outcome.priority_fee_charged, 999);
    assert_eq!(outcome.heap_size, Some(64 * 1024));
    assert_eq!(balance(&pipeline, &destination), 100_000);
    assert_eq!(stored_nonce(&pipeline), derived_nonce(last_blockhash));

    // Instruction failure: fee + priority charged, transfer rolled
    // back, validated rotation still persists.
    let mut pipeline = setup(200_000);
    let report = pipeline.process_batch(&[build(500_000)], 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
    assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE + 999);
    assert_eq!(outcome.priority_fee_charged, 999);
    assert!(pipeline.engine().state.get(&destination).is_none());
    assert_eq!(
        balance(&pipeline, &payer.1),
        200_000 - BASE_FEE_PER_SIGNATURE - 999
    );
    assert_eq!(stored_nonce(&pipeline), derived_nonce(last_blockhash));
}

// ---- Parallel equivalence and metrics reconciliation --------------

#[test]
fn parallel_workers_identical_mixed_v1_batch() {
    // 80 independent payers (wave large enough for the threaded
    // path), a hot payer serializing on itself, and atomic
    // multi-instruction failures. Workers 1 and 8 must produce
    // identical outcomes, metrics, and state root.
    let payers: Vec<([u8; 32], AccountId)> = (1..=80u8).map(keypair).collect();
    let hot_payer = keypair(250);
    let hot_destination = hash_domain(b"shc/pipeline-v1-test/hot", &[b"destination"]);
    let mut entries: Vec<(AccountId, u64)> =
        payers.iter().map(|payer| (payer.1, 2_000_000)).collect();
    entries.push((hot_payer.1, 2_000_000));
    let state = funded(&entries);

    let mut batch: Vec<Vec<u8>> = payers
        .iter()
        .enumerate()
        .map(|(i, payer)| {
            let destination =
                hash_domain(b"shc/pipeline-v1-test/dest", &[&(i as u64).to_le_bytes()]);
            v1_transfer(payer, destination, 1_000 + i as u64, generous(i as u64))
        })
        .collect();
    for i in 0..10u64 {
        batch.push(v1_transfer(
            &hot_payer,
            hot_destination,
            500 + i,
            generous(10),
        ));
    }
    // Atomic failures from independent payers already used above
    // would serialize on the payer; use fresh failing transfers
    // from the hot payer instead (fee charged, nothing moves).
    for _ in 0..3 {
        batch.push(v1_signed(
            std::slice::from_ref(&hot_payer),
            vec![hot_payer.1, hot_destination, SYSTEM_PROGRAM_ID],
            (1, 0, 1),
            generous(10),
            [7; 32],
            vec![transfer_ix(2, 0, 1, 100), transfer_ix(2, 0, 1, 10_000_000)],
        ));
    }

    let mut sequential = Pipeline::new(state.clone());
    let seq_report = sequential.process_batch(&batch, 1);
    assert_eq!(seq_report.metrics.committed, 90);
    assert_eq!(seq_report.metrics.failed_execution, 3);

    let mut parallel = Pipeline::new(state);
    let par_report = parallel.process_batch(&batch, 8);
    assert_eq!(par_report.outcomes, seq_report.outcomes);
    assert_eq!(par_report.metrics, seq_report.metrics);
    assert_eq!(par_report.state_root, seq_report.state_root);
    assert_eq!(
        balance(&parallel, &hot_destination),
        (0..10u64).map(|i| 500 + i).sum::<u64>(),
        "failing atomic transfers credited nothing"
    );
}

#[test]
fn mixed_adversarial_batch_metrics_reconcile() {
    let payer = keypair(1);
    let other_payer = keypair(6);
    let destination = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 2_000_000), (other_payer.1, 2_000_000)]));

    let valid = v1_transfer(&payer, destination, 10_000, generous(100));
    let mut bad_sig = v1_transfer(&payer, destination, 10_000, generous(100));
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0xFF;
    // Distinct lifetime specifier so this is not the valid tx.
    let cu_fail = v1_signed(
        std::slice::from_ref(&other_payer),
        vec![other_payer.1, destination, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        cfg(Some(200), Some(0), Some(1_000_000), None),
        [8; 32],
        vec![transfer_ix(2, 0, 1, 10_000)],
    );
    let config_reject = v1_transfer(
        &other_payer,
        destination,
        10_000,
        cfg(None, Some(u32::MAX), Some(1_000), None),
    );
    let batch = vec![
        valid.clone(),
        vec![0x81, 0x00], // sanitize reject (v1 discriminator, truncated)
        bad_sig,          // auth reject
        config_reject,    // compute-budget/config reject
        cu_fail,          // execution failure, fee + priority charged
        valid,            // duplicate, no fee
    ];
    let report = pipeline.process_batch(&batch, 4);

    let statuses: Vec<PipelineStatus> = report.outcomes.iter().map(|o| o.status).collect();
    assert_eq!(
        statuses,
        vec![
            PipelineStatus::Committed,
            PipelineStatus::Rejected,
            PipelineStatus::Rejected,
            PipelineStatus::Rejected,
            PipelineStatus::ExecutionFailed,
            PipelineStatus::ExecutionFailed,
        ]
    );
    let m = report.metrics;
    assert_eq!(m.offered, 6);
    assert_eq!(m.committed, 1);
    assert_eq!(m.finalized, 1);
    assert_eq!(m.failed_execution, 2);
    assert_eq!(m.rejected_sanitize, 1);
    assert_eq!(m.rejected_auth, 1);
    assert_eq!(m.rejected_compute_budget, 1);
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
    // Priority charged only on the commit (100) and the CU failure
    // (200); rejects and the duplicate contribute nothing.
    assert_eq!(m.total_priority_fees_charged, 300);
    assert_eq!(balance(&pipeline, &destination), 10_000);
}
