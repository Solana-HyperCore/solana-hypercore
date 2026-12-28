#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Regression tests: core execution /
//! wire / auth / scheduler / state / pipeline fixes.

use shc_core::admission_control::{
    AdmissionConfig, AdmissionController, AdmissionRequest, PriorityClass,
};
use shc_core::auth::sign_message;
use shc_core::auth_batch::{MAX_AUTH_WORKERS, resolve_workers};
use shc_core::blockhash_nonce::{
    BlockhashEntry, BlockhashQueue, DurableNonceAccount, LifetimeError,
};
use shc_core::compute_budget::{COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit};
use shc_core::pipeline::{Pipeline, PipelineStatus};
use shc_core::scheduler_adaptive::{AdaptiveConfig, TxAccess, detect_hot, plan_adaptive};
use shc_core::state::{AccountState, State, StateDiff};
use shc_core::system_program::{
    Account, AccountMap, AccountMeta, RentParams, SystemContext, SystemError, SystemInstruction,
    apply,
};
use shc_core::types::AccountId;
use shc_core::wire::{
    CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
    encode_transaction,
};
use shc_core::wire_v1::{HeaderV1, InstructionV1, TransactionConfigV1, V1Error, encode_v1_message};

fn keypair(seed: u8) -> ([u8; 32], AccountId) {
    let secret = [seed; 32];
    (secret, sign_message(&secret, b"").1)
}

type Ix = (u8, Vec<u8>, Vec<u8>);

fn legacy_signed(
    signers: &[([u8; 32], AccountId)],
    keys: Vec<AccountId>,
    header: (u8, u8, u8),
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
    let message = encode_legacy_message(&header, &keys, &[7; 32], &instructions);
    let signatures: Vec<[u8; 64]> = signers
        .iter()
        .map(|(secret, _)| sign_message(secret, &message).0)
        .collect();
    encode_transaction(&signatures, &message)
}

fn account(lamports: u64, owner: AccountId, data: Vec<u8>) -> AccountState {
    AccountState {
        lamports,
        owner,
        data,
        nonce: 0,
        version: 0,
    }
}

fn funded(entries: &[(AccountId, u64)]) -> State {
    let mut state = State::new();
    for &(id, lamports) in entries {
        state.insert(id, account(lamports, SYSTEM_PROGRAM_ID, Vec::new()));
    }
    state
}

fn balance(pipeline: &Pipeline, id: &AccountId) -> u64 {
    pipeline.engine().state.get(id).map_or(0, |a| a.lamports)
}

fn rent(space: u64) -> u64 {
    RentParams::CLASSIC.minimum_balance(space).unwrap()
}

fn transfer_ix(program: u8, from: u8, to: u8, lamports: u64) -> Ix {
    (
        program,
        vec![from, to],
        SystemInstruction::Transfer { lamports }.encode(),
    )
}

// Allocate large data without rent funding fails with fee,
// effects rolled back; allocate-then-fund in one tx passes.
#[test]
fn a01_allocate_without_rent_fails_and_funded_allocate_passes() {
    let payer = keypair(1);
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 1_000_000)]));
    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        vec![(
            1,
            vec![0],
            SystemInstruction::Allocate { space: 1_000_000 }.encode(),
        )],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[0].fee_charged, 5_000);
    assert!(
        report.outcomes[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("insufficient funds for rent")
    );
    assert_eq!(balance(&pipeline, &payer.1), 995_000);
    assert!(
        pipeline
            .engine()
            .state
            .get(&payer.1)
            .unwrap()
            .data
            .is_empty()
    );

    // Allocate then fund to rent exemption in the same transaction.
    let dest = keypair(2);
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    let wire = legacy_signed(
        &[payer, dest],
        vec![payer.1, dest.1, SYSTEM_PROGRAM_ID],
        (2, 0, 1),
        vec![
            (
                2,
                vec![1],
                SystemInstruction::Allocate { space: 80 }.encode(),
            ),
            transfer_ix(2, 0, 1, rent(80)),
        ],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(balance(&pipeline, &dest.1), rent(80));
    assert_eq!(pipeline.engine().state.get(&dest.1).unwrap().data.len(), 80);
}

// Program-owned source/payer cannot be drained on legacy path;
// program-owned payer on the system path charges no fee.
#[test]
fn a02_program_owned_accounts_cannot_be_drained() {
    let payer = keypair(1);
    let source = keypair(2);
    let dest = keypair(3).1;
    let mut state = funded(&[(payer.1, 5_000_000)]);
    state.insert(source.1, account(1_000_000, [42; 32], Vec::new()));
    let mut pipeline = Pipeline::new(state);
    let wire = legacy_signed(
        &[payer, source],
        vec![payer.1, source.1, dest, SYSTEM_PROGRAM_ID],
        (2, 0, 1),
        vec![transfer_ix(3, 1, 2, 900_000)],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[0].fee_charged, 10_000); // 2 signatures
    assert_eq!(balance(&pipeline, &source.1), 1_000_000);
    assert_eq!(balance(&pipeline, &dest), 0);
    assert_eq!(balance(&pipeline, &payer.1), 5_000_000 - 10_000);

    // Program-owned fee payer, system-path instruction: no fee.
    let mut state = State::new();
    state.insert(payer.1, account(1_000_000, [42; 32], Vec::new()));
    let mut pipeline = Pipeline::new(state);
    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        vec![(
            1,
            vec![0],
            SystemInstruction::Allocate { space: 8 }.encode(),
        )],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    assert_eq!(balance(&pipeline, &payer.1), 1_000_000);
}

// Journal apply is atomic; pipeline with a large readonly
// account and many system instructions still commits correctly.
#[test]
fn a03_apply_journal_atomic_and_large_readonly_pipeline() {
    let ctx = SystemContext {
        next_durable_nonce: [9; 32],
        ..Default::default()
    };
    let mut map: AccountMap = AccountMap::new();
    map.insert([1; 32], Account::system(1_000));
    let mut big = Account::system(rent(1_000_000));
    big.data = vec![7; 1_000_000];
    map.insert([9; 32], big);
    let before = map.clone();
    let metas = [
        AccountMeta::writable_signer([1; 32]),
        AccountMeta::writable([2; 32]),
    ];
    assert!(
        apply(
            &mut map,
            &metas,
            &SystemInstruction::Transfer { lamports: 2_000 },
            &ctx
        )
        .is_err()
    );
    assert_eq!(map, before, "failed apply leaves map byte-identical");

    let payer = keypair(1);
    let dest = keypair(2).1;
    let large = keypair(3).1;
    let mut state = funded(&[(payer.1, 5_000_000)]);
    state.insert(
        large,
        account(rent(100_000), SYSTEM_PROGRAM_ID, vec![3; 100_000]),
    );
    let mut pipeline = Pipeline::new(state);
    let mut ixs: Vec<Ix> = vec![(4, vec![], encode_set_compute_unit_limit(200_000).to_vec())];
    for _ in 0..20 {
        ixs.push(transfer_ix(3, 0, 1, 1_000));
    }
    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            dest,
            large,
            SYSTEM_PROGRAM_ID,
            COMPUTE_BUDGET_PROGRAM_ID,
        ],
        (1, 0, 3),
        ixs,
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(balance(&pipeline, &dest), 20_000);
    assert_eq!(
        pipeline.engine().state.get(&large).unwrap().data.len(),
        100_000
    );
}

// Admitted pipeline processing removes its own queue entry,
// not a pre-queued fee-paying entry.
#[test]
fn a04_admitted_processing_cancels_own_entry() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let mut controller = AdmissionController::new(AdmissionConfig::default()).unwrap();
    let decision = controller.admit(
        AdmissionRequest {
            source: 99,
            class: PriorityClass::FeePaying,
            bytes: 200,
            signatures: 1,
            cu_estimate: 0,
            payload_id: 100,
        },
        1_000,
    );
    assert!(matches!(
        decision,
        shc_core::admission_control::AdmissionDecision::Admitted { .. }
    ));
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    pipeline.set_admission_controller(Some(controller));
    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, dest, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        vec![transfer_ix(2, 0, 1, 100_000)],
    );
    let report = pipeline.process_batch_admitted(&[wire], 1, 7, 1_000);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    let controller = pipeline.admission_controller().unwrap();
    assert_eq!(controller.queue_count_class(PriorityClass::FeePaying), 1);
    assert_eq!(controller.queue_count_class(PriorityClass::Unknown), 0);
}

// System-program nonce and account rules.
#[test]
fn a05_a06_a07_a19_a21_a22_system_program_rules() {
    let ctx = SystemContext {
        next_durable_nonce: [9; 32],
        ..Default::default()
    };
    let sysvar = AccountMeta::readonly(shc_core::blockhash_nonce::RECENT_BLOCKHASHES_SYSVAR_ID);
    let sysvar_rent = AccountMeta::readonly(shc_core::rent_sysvar::RENT_SYSVAR_ID);

    // Zero transfer does not create the destination.
    let mut map: AccountMap = [([1; 32], Account::system(1_000))].into_iter().collect();
    apply(
        &mut map,
        &[
            AccountMeta::writable_signer([1; 32]),
            AccountMeta::writable([2; 32]),
        ],
        &SystemInstruction::Transfer { lamports: 0 },
        &ctx,
    )
    .unwrap();
    assert!(!map.contains_key(&[2; 32]));

    // Initialize on a 100-byte account is rejected, and zero
    // authority is rejected.
    let mut acct = Account::system(rent(100));
    acct.data = vec![0; 100];
    let mut map: AccountMap = [([1; 32], acct)].into_iter().collect();
    assert_eq!(
        apply(
            &mut map,
            &[AccountMeta::writable([1; 32]), sysvar, sysvar_rent],
            &SystemInstruction::InitializeNonceAccount { authority: [2; 32] },
            &ctx
        ),
        Err(SystemError::InvalidNonceState([1; 32]))
    );
    let mut acct = Account::system(rent(80));
    acct.data = vec![0; 80];
    let mut map: AccountMap = [([1; 32], acct)].into_iter().collect();
    assert_eq!(
        apply(
            &mut map,
            &[AccountMeta::writable([1; 32]), sysvar, sysvar_rent],
            &SystemInstruction::InitializeNonceAccount { authority: [0; 32] },
            &ctx
        ),
        Err(SystemError::ZeroNonceAuthority)
    );
    apply(
        &mut map,
        &[AccountMeta::writable([1; 32]), sysvar, sysvar_rent],
        &SystemInstruction::InitializeNonceAccount { authority: [2; 32] },
        &ctx,
    )
    .unwrap();
    // Authorize to zero authority rejected.
    assert_eq!(
        apply(
            &mut map,
            &[
                AccountMeta::writable([1; 32]),
                AccountMeta::readonly_signer([2; 32])
            ],
            &SystemInstruction::AuthorizeNonceAccount {
                new_authority: [0; 32]
            },
            &ctx
        ),
        Err(SystemError::ZeroNonceAuthority)
    );
    // Withdraw everything: nonce state cleared, not still initialized.
    let bal = map[&[1; 32]].lamports;
    apply(
        &mut map,
        &[
            AccountMeta::writable([1; 32]),
            AccountMeta::writable([3; 32]),
            sysvar,
            sysvar_rent,
            AccountMeta::readonly_signer([2; 32]),
        ],
        &SystemInstruction::WithdrawNonceAccount { lamports: bal },
        &ctx,
    )
    .unwrap();
    assert_eq!(map[&[1; 32]].lamports, 0);
    let state = shc_core::system_program::parse_nonce_state(&[1; 32], &map[&[1; 32]].data).unwrap();
    assert!(
        !state.initialized,
        "drained nonce must not stay initialized"
    );

    // Legacy-version nonce cannot advance via system path.
    let mut acct = Account::system(rent(80));
    acct.data = vec![0; 80];
    acct.data[4..8].copy_from_slice(&1u32.to_le_bytes()); // initialized, version 0
    acct.data[8..40].copy_from_slice(&[2; 32]);
    acct.data[40..72].copy_from_slice(&[5; 32]);
    let mut map: AccountMap = [([1; 32], acct)].into_iter().collect();
    assert_eq!(
        apply(
            &mut map,
            &[
                AccountMeta::writable([1; 32]),
                sysvar,
                AccountMeta::readonly_signer([2; 32])
            ],
            &SystemInstruction::AdvanceNonceAccount,
            &ctx
        ),
        Err(SystemError::InvalidNonceState([1; 32]))
    );

    // Same-owner assign requires signer/writable.
    let mut map: AccountMap = [([1; 32], Account::system(1_000))].into_iter().collect();
    assert_eq!(
        apply(
            &mut map,
            &[AccountMeta::readonly([1; 32])],
            &SystemInstruction::Assign { owner: [0; 32] },
            &ctx
        ),
        Err(SystemError::MissingSigner([1; 32]))
    );

    // CreateAccount over an empty account preserves nonce.
    let mut empty = Account::system(0);
    empty.nonce = 41;
    empty.version = 7;
    let mut map: AccountMap = [([1; 32], Account::system(5_000_000)), ([2; 32], empty)]
        .into_iter()
        .collect();
    apply(
        &mut map,
        &[
            AccountMeta::writable_signer([1; 32]),
            AccountMeta::writable_signer([2; 32]),
        ],
        &SystemInstruction::CreateAccount {
            lamports: rent(0),
            space: 0,
            owner: [3; 32],
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(map[&[2; 32]].nonce, 41);
    assert_eq!(map[&[2; 32]].version, 7);
}

// A large v1 batch authorizes correctly (parallel path) and
// matches sequential verdicts, including an invalid signature.
#[test]
fn a08_v1_batch_authorization_parallel() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 100_000_000)]));
    let config = TransactionConfigV1 {
        priority_fee_lamports: None,
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: Some(1_000_000),
        heap_size: None,
    };
    let build = |lamports: u64, lifetime: u8| {
        let header = HeaderV1 {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        };
        let message = encode_v1_message(
            &header,
            &config,
            &[lifetime; 32],
            &[payer.1, dest, SYSTEM_PROGRAM_ID],
            &[InstructionV1 {
                program_account_index: 2,
                account_indices: vec![0, 1],
                data: SystemInstruction::Transfer { lamports }.encode(),
            }],
        )
        .unwrap();
        let sig = sign_message(&payer.0, &message).0;
        shc_core::wire_v1::encode_v1_transaction(&message, &[sig])
    };
    // 300 > parallel-stage threshold; vary lifetime so ids differ.
    let mut batch: Vec<Vec<u8>> = (0..300u16).map(|i| build(1_000, (i % 251) as u8)).collect();
    // Make ids unique via lamports too, then corrupt one signature.
    for (i, tx) in batch.iter_mut().enumerate() {
        *tx = build(1_000 + i as u64, (i % 251) as u8);
    }
    let last = batch[299].len() - 1;
    batch[299][last] ^= 0xff;
    let report = pipeline.process_batch(&batch, 4);
    assert_eq!(report.metrics.committed, 299);
    assert_eq!(report.metrics.rejected_auth, 1);
    assert_eq!(report.outcomes[299].status, PipelineStatus::Rejected);
}

// Worker count is hard-capped.
#[test]
fn a09_auth_workers_capped() {
    // Also capped at 2x hardware parallelism (floor 8).
    let hw_cap =
        std::thread::available_parallelism().map_or(8, |n| n.get().saturating_mul(2).max(8));
    assert_eq!(
        resolve_workers(100_000, 100_000),
        MAX_AUTH_WORKERS.min(hw_cap)
    );
    assert_eq!(
        resolve_workers(0, 100_000),
        MAX_AUTH_WORKERS.min(std::thread::available_parallelism().map_or(1, |n| n.get()))
    );
    assert_eq!(resolve_workers(4, 100), 4);
}

// State root cache stays correct across mutation; diff
// validation caps data and protects owner/nonce.
#[test]
fn a10_a20_state_root_cache_and_diff_validation() {
    let mut state = funded(&[([1; 32], 100)]);
    let root1 = state.state_root();
    assert_eq!(state.state_root(), root1, "cached root stable");
    state.insert([2; 32], account(50, SYSTEM_PROGRAM_ID, Vec::new()));
    let root2 = state.state_root();
    assert_ne!(root1, root2, "insert invalidates cache");

    let diff = |writes: Vec<(AccountId, AccountState)>| StateDiff {
        tx_id: [9; 32],
        seq: 1,
        read_versions: vec![([1; 32], 0)],
        writes,
        fee_charged: 0,
        success: true,
    };
    // Oversized data in a forged diff.
    let mut big = account(0, [7; 32], vec![0; 10 * 1024 * 1024 + 1]);
    big.lamports = 0;
    assert!(state.validate_diff(&diff(vec![([3; 32], big)])).is_err());
    // Owner rewrite of a program-owned account.
    let mut state2 = State::new();
    state2.insert([1; 32], account(100, [42; 32], Vec::new()));
    let mut written = account(100, [43; 32], Vec::new());
    written.nonce = 0;
    assert!(
        state2
            .validate_diff(&StateDiff {
                tx_id: [9; 32],
                seq: 1,
                read_versions: vec![([1; 32], 0)],
                writes: vec![([1; 32], written)],
                fee_charged: 0,
                success: true,
            })
            .is_err()
    );
    // Nonce moving backwards.
    let mut state3 = State::new();
    let mut acct = account(100, SYSTEM_PROGRAM_ID, Vec::new());
    acct.nonce = 5;
    state3.insert([1; 32], acct);
    assert!(
        state3
            .validate_diff(&diff(vec![(
                [1; 32],
                account(100, SYSTEM_PROGRAM_ID, Vec::new())
            )]))
            .is_err()
    );
}

// Adaptive scheduler lanes correct with many hot
// accounts; extreme threshold does not overflow.
#[test]
fn a11_a17_adaptive_scheduler() {
    // 200 paired-conflict accounts: each written by 2 txs.
    let mut txs = Vec::new();
    for i in 0..400u64 {
        txs.push(TxAccess::new(i, &[], &[i / 2]));
    }
    let plan = plan_adaptive(
        &txs,
        AdaptiveConfig {
            workers: 4,
            hot_write_threshold: Some(2),
        },
    );
    assert_eq!(plan.lane_of.len(), 400);
    assert!(plan.lane_of.iter().all(|&lane| lane != 0));
    // Paired txs share a lane.
    for pair in 0..200 {
        assert_eq!(plan.lane_of[pair * 2], plan.lane_of[pair * 2 + 1]);
    }
    // Extreme threshold: no panic/wrap, nothing hot.
    let hot = detect_hot(
        &txs,
        AdaptiveConfig {
            workers: 4,
            hot_write_threshold: Some(usize::MAX / 2),
        },
    );
    assert!(hot.is_empty());
}

// Offered cap bounds outcomes; excess counted as ingress.
#[test]
fn a12_offered_cap() {
    let payer = keypair(1);
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    pipeline.set_ingress_limits(2, 32 * 1024 * 1024);
    // Cap = max(2*16, DEFAULT) = 16384; offer cap+5 garbage txs.
    let batch: Vec<Vec<u8>> = vec![vec![0u8; 4]; 16_389];
    let report = pipeline.process_batch(&batch, 1);
    assert_eq!(report.metrics.offered, 16_389);
    assert_eq!(report.outcomes.len(), 16_384);
    assert!(report.metrics.rejected_ingress >= 5);
}

// (blockhash side): backfill rejected, heights validated,
// zero authority rejected.
#[test]
fn a13_a19_blockhash_queue_and_nonce_authority() {
    let mut queue = BlockhashQueue::new(0, 0);
    queue.register_block(0, [1; 32]).unwrap();
    queue.advance_clock_to(1_000).unwrap();
    assert!(matches!(
        queue.register_block(50, [2; 32]),
        Err(LifetimeError::NonMonotonicSlot { .. })
    ));
    // Registering at the current slot is allowed.
    queue.register_block(1_000, [2; 32]).unwrap();

    let entries = vec![
        BlockhashEntry {
            slot: 0,
            block_height: 10,
            blockhash: [1; 32],
        },
        BlockhashEntry {
            slot: 1,
            block_height: 10,
            blockhash: [2; 32],
        },
    ];
    assert!(matches!(
        BlockhashQueue::from_entries(1, entries),
        Err(LifetimeError::NonMonotonicBlockHeight { .. })
    ));

    let mut nonce = DurableNonceAccount::uninitialized();
    assert_eq!(
        nonce.initialize([0; 32], [5; 32], 5_000),
        Err(LifetimeError::ZeroNonceAuthority)
    );
    nonce.initialize([7; 32], [5; 32], 5_000).unwrap();
    assert_eq!(
        nonce.authorize_new_authority(&[[7; 32]], [0; 32]),
        Err(LifetimeError::ZeroNonceAuthority)
    );
}

// Wire encoders never silently truncate; v1 rejects oversized
// parts before copying.
#[test]
fn a14_wire_encoders_checked() {
    // >u16 instruction data panics (documented hard precondition).
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 0,
    };
    let ix = CompiledInstruction {
        program_id_index: 0,
        account_indices: vec![],
        data: vec![0; 65_536],
    };
    let result =
        std::panic::catch_unwind(|| encode_legacy_message(&header, &[[1; 32]], &[0; 32], &[ix]));
    assert!(result.is_err(), "oversized data must not truncate");

    // v1: huge instruction data rejected as Oversized from lengths.
    let header = HeaderV1 {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 0,
    };
    let config = TransactionConfigV1 {
        priority_fee_lamports: None,
        compute_unit_limit: None,
        loaded_accounts_data_size_limit: None,
        heap_size: None,
    };
    // Data fitting u16 but exceeding the 4096-byte message cap is
    // rejected as Oversized from lengths alone, before copying.
    let ix = InstructionV1 {
        program_account_index: 0,
        account_indices: vec![],
        data: vec![0; 5_000],
    };
    assert!(matches!(
        encode_v1_message(&header, &config, &[0; 32], &[[1; 32]], &[ix]),
        Err(V1Error::Oversized { .. })
    ));
}

// Accepted counts durable no-queue lifetime rejections;
// seq exhaustion fails closed without reuse.
#[test]
fn a15_a16_metrics_and_seq_exhaustion() {
    // Durable-first tx with no queue configured: accepted=1,
    // executed=0, rejected_lifetime=1.
    let payer = keypair(1);
    let nonce_acct = keypair(2).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        vec![
            payer.1,
            nonce_acct,
            shc_core::blockhash_nonce::RECENT_BLOCKHASHES_SYSVAR_ID,
            SYSTEM_PROGRAM_ID,
        ],
        (1, 0, 2),
        vec![(
            3,
            vec![1, 2, 0],
            SystemInstruction::AdvanceNonceAccount.encode(),
        )],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.metrics.accepted, 1);
    assert_eq!(report.metrics.executed, 0);
    assert_eq!(report.metrics.rejected_lifetime, 1);

    // Seq exhaustion: next_seq = MAX-1 allows one tx, then fails.
    let dest = keypair(3).1;
    let mut pipeline = Pipeline::new(funded(&[(payer.1, 5_000_000)]));
    pipeline.set_next_seq(u64::MAX - 1);
    let mk = |lamports: u64| {
        legacy_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, dest, SYSTEM_PROGRAM_ID],
            (1, 0, 1),
            vec![transfer_ix(2, 0, 1, lamports)],
        )
    };
    let report = pipeline.process_batch(&[mk(1_000), mk(2_000)], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    assert_eq!(report.outcomes[1].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[1].fee_charged, 0);
    assert_eq!(pipeline.next_seq(), u64::MAX);
    assert_eq!(balance(&pipeline, &dest), 1_000);
}

// Duplicate reads/writes in scheduler metadata do not create
// duplicate dependencies or reader inflation.
#[test]
fn a18_scheduler_duplicate_accesses() {
    use shc_core::scheduler::dependencies;
    use shc_core::types::TxMetadata;
    let a = [1; 32];
    let meta = vec![
        TxMetadata {
            tx_index: 0,
            id: [10; 32],
            seq: 0,
            reads: vec![a, a, a],
            writes: vec![],
            compute_units: 1,
        },
        TxMetadata {
            tx_index: 1,
            id: [11; 32],
            seq: 1,
            reads: vec![],
            writes: vec![a, a],
            compute_units: 1,
        },
    ];
    let deps = dependencies(&meta);
    assert_eq!(deps[1], vec![0], "exactly one WAR dependency");
}
