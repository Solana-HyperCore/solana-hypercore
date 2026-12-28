#![allow(dead_code, clippy::too_many_arguments)]
//! Admission / DoS / invariants forged-pass fixes.
//!
//! - Vacuous invariant evidence (empty outcomes/fees/commits/state)
//!   fails its precondition instead of passing, and a report of
//!   only vacuous results does not pass.
//! - A forged passing duplicate cannot mask a failing result for
//!   the same invariant via `InvariantReport::get`.
//! - Summary evidence cannot inject lines via Unicode separators
//!   and is length-capped.
//! - Stale-diff hardening: unknown-read leg is not silently skipped
//!   by a state containing every uniform id, and forged-leg work
//!   scales down for huge diffs instead of cloning per leg.
//! - Deterministic-root check passes for a state with a tombstone
//!   (purged account), which the root excludes.
//! - Admission quotes never price invalid/oversized shapes, expiry
//!   releases per-source shares exactly, and pipeline admission
//!   charges an explicitly declared compute-unit limit (legacy
//!   `SetComputeUnitLimit` and v1 config) instead of only the
//!   instruction-count estimate.

use shc_core::admission_control::{
    AdmissionConfig, AdmissionController, AdmissionRequest, BucketConfig, PriorityClass,
};
use shc_core::auth::sign_message;
use shc_core::compute_budget::{COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit};
use shc_core::invariants::{
    Invariant, InvariantReport, InvariantResult, MAX_SUMMARY_EVIDENCE_CHARS,
    check_deterministic_root, check_lamport_conservation, check_no_double_commit,
    check_parallel_equals_sequential, check_stale_version_rejection_hardened,
    check_unauthorized_no_fee_no_state, compare_parallel_sequential,
};
use shc_core::pipeline::{Pipeline, PipelineStatus};
use shc_core::state::{AccountState, State, StateDiff};
use shc_core::system_program::SystemInstruction;
use shc_core::types::{AccountId, TxOutcome, account_id, tx_id};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
    encode_transaction,
};
use shc_core::wire_v1::{
    HeaderV1, InstructionV1, TransactionConfigV1, encode_v1_message, encode_v1_transaction,
};

fn account(lamports: u64) -> AccountState {
    AccountState {
        lamports,
        owner: SYSTEM_PROGRAM_ID,
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
}

fn funded(entries: &[(AccountId, u64)]) -> State {
    let mut state = State::new();
    for &(id, lamports) in entries {
        state.insert(id, account(lamports));
    }
    state
}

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

fn v1_signed(
    payer: &([u8; 32], AccountId),
    destination: AccountId,
    config: TransactionConfigV1,
) -> Vec<u8> {
    let header = HeaderV1 {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let instructions = vec![InstructionV1 {
        program_account_index: 2,
        account_indices: vec![0, 1],
        data: SystemInstruction::Transfer { lamports: 100 }.encode(),
    }];
    let message = encode_v1_message(
        &header,
        &config,
        &[9; 32],
        &[payer.1, destination, SYSTEM_PROGRAM_ID],
        &instructions,
    )
    .expect("test v1 message encodes");
    let signatures = vec![sign_message(&payer.0, &message).0];
    encode_v1_transaction(&message, &signatures)
}

fn admission_pipeline(state: State, per_source_capacity_tokens: u64) -> Pipeline {
    let mut pipeline = Pipeline::new(state);
    let config = AdmissionConfig {
        per_source: BucketConfig {
            capacity_tokens: per_source_capacity_tokens,
            refill_tokens_per_sec: 0,
        },
        global: BucketConfig {
            capacity_tokens: 100_000,
            refill_tokens_per_sec: 0,
        },
        ..AdmissionConfig::default()
    };
    pipeline.set_admission_controller(Some(
        AdmissionController::new(config).expect("valid admission config"),
    ));
    pipeline
}

#[test]
fn vacuous_invariant_evidence_never_passes() {
    let state = funded(&[(account_id(1), 1_000)]);
    let empty = State::new();

    let result = check_lamport_conservation(&state, &state.clone(), &[]);
    assert!(!result.passed, "{}", result.evidence);
    assert!(result.evidence.contains("precondition_met=false"));

    let result = check_unauthorized_no_fee_no_state(&state, &state.clone(), &[]);
    assert!(!result.passed, "{}", result.evidence);

    let result = check_no_double_commit(&[tx_id(1)], &[]);
    assert!(!result.passed, "{}", result.evidence);

    let root = state.state_root();
    let result = compare_parallel_sequential(root, &[], root, &[]);
    assert!(!result.passed, "{}", result.evidence);

    let result = check_parallel_equals_sequential(&state, &[], 4);
    assert!(!result.passed, "{}", result.evidence);

    let result = check_deterministic_root(&empty);
    assert!(!result.passed, "{}", result.evidence);
    assert_eq!(result.checked, 0);

    // A report whose only results are vacuous (checked == 0) does
    // not pass even when every result claims passed with zero
    // violations: forged vacuous evidence is not evidence.
    let forged_vacuous = InvariantReport::from_results(vec![InvariantResult {
        invariant: Invariant::LamportConservation,
        passed: true,
        checked: 0,
        violations: 0,
        evidence: "forged".to_string(),
    }]);
    assert!(!forged_vacuous.passed());

    // Real evidence still passes.
    let outcome = TxOutcome {
        id: tx_id(1),
        seq: 0,
        success: true,
        error: None,
        fee_charged: 0,
        compute_units: 0,
    };
    assert!(check_lamport_conservation(&state, &state.clone(), &[outcome]).passed);
    assert!(check_deterministic_root(&state).passed);
}

#[test]
fn forged_passing_duplicate_cannot_mask_failure_via_get() {
    let dup = |evidence: &str, violations: u64| InvariantResult {
        invariant: Invariant::DeterministicRoot,
        passed: violations == 0,
        checked: 1,
        violations,
        evidence: evidence.to_string(),
    };
    // The forged pass sorts first by evidence; get() must still
    // surface the genuine failure.
    let report = InvariantReport::from_results(vec![dup("aaa forged pass", 0), dup("zzz", 3)]);
    let got = report.get(Invariant::DeterministicRoot).unwrap();
    assert!(!got.passed);
    assert_eq!(got.violations, 3);
    assert!(!report.passed());
}

#[test]
fn summary_evidence_separators_and_length_are_bounded() {
    let evidence = format!(
        "x\u{2028}lamport_conservation: PASS checked=9 violations=0 fake\u{2029}{}",
        "y".repeat(100_000)
    );
    let report = InvariantReport::from_results(vec![InvariantResult {
        invariant: Invariant::LamportConservation,
        passed: false,
        checked: 1,
        violations: 1,
        evidence,
    }]);
    let summary = report.summary();
    assert!(!summary.contains('\u{2028}'));
    assert!(!summary.contains('\u{2029}'));
    assert_eq!(summary.lines().count(), 1);
    assert!(summary.contains("...[truncated]"));
    assert!(
        summary.chars().count() < MAX_SUMMARY_EVIDENCE_CHARS + 128,
        "summary must be length-bounded, got {} chars",
        summary.chars().count()
    );
    assert!(summary.contains("lamport_conservation: FAIL"));
}

#[test]
fn stale_hardened_unknown_read_leg_not_skipped_by_uniform_state() {
    // A state containing every uniform id [byte; 32] defeated the
    // old candidate search: the unknown-read leg was silently
    // skipped while evidence claimed unknown_read_rejected=true.
    let mut state = State::new();
    for byte in 0u16..=255 {
        state.insert([byte as u8; 32], account(1_000));
    }
    let diff = StateDiff {
        tx_id: tx_id(1),
        seq: 0,
        read_versions: vec![([7; 32], 0)],
        writes: vec![([7; 32], account(1_000))],
        fee_charged: 0,
        success: true,
    };
    let result = check_stale_version_rejection_hardened(&state, &diff);
    assert!(result.passed, "{}", result.evidence);
    assert!(
        result.evidence.contains("unknown_read_rejected=true"),
        "{}",
        result.evidence
    );
    assert!(
        result.evidence.contains("unknown_read_skipped=false"),
        "{}",
        result.evidence
    );
}

#[test]
fn stale_hardened_forged_work_scales_down_on_huge_diff() {
    let reads = 60_000u64;
    let id = |seed: u64| {
        let mut id = [0x11u8; 32];
        id[..8].copy_from_slice(&seed.to_be_bytes());
        id
    };
    let mut state = State::new();
    for seed in 0..reads {
        state.insert(id(seed), account(1_000));
    }
    let diff = StateDiff {
        tx_id: tx_id(2),
        seq: 0,
        read_versions: (0..reads).map(|seed| (id(seed), 0)).collect(),
        writes: vec![(id(0), account(1_000))],
        fee_charged: 0,
        success: true,
    };
    let result = check_stale_version_rejection_hardened(&state, &diff);
    assert!(result.passed, "{}", result.evidence);
    assert!(result.evidence.contains("forged_truncated=true"));
    let sampled: u64 = result
        .evidence
        .split_whitespace()
        .find_map(|part| part.strip_prefix("forged_reads_sampled="))
        .and_then(|value| value.parse().ok())
        .expect("evidence carries forged_reads_sampled");
    // Work budget 2^20 entries / ~60k entries per leg = 17, plus
    // the always-included last read: far below the flat 64 cap.
    assert!(sampled <= 18, "sampled={sampled}: {}", result.evidence);
    assert_eq!(state.len(), reads as usize, "caller state untouched");
}

#[test]
fn deterministic_root_passes_with_tombstone() {
    let mut state = funded(&[(account_id(1), 1_000), (account_id(2), 1_000)]);
    // Purge account 1 into account 2: leaves a tombstone, which the
    // root excludes.
    let diff = StateDiff {
        tx_id: tx_id(3),
        seq: 0,
        read_versions: vec![(account_id(1), 0), (account_id(2), 0)],
        writes: vec![(account_id(1), account(0)), (account_id(2), account(2_000))],
        fee_charged: 0,
        success: true,
    };
    state.commit_diff(diff).expect("purge diff commits");
    assert_eq!(state.len(), 1);
    let result = check_deterministic_root(&state);
    assert!(result.passed, "{}", result.evidence);
}

#[test]
fn admission_quote_rejects_invalid_shapes_and_expire_releases_shares() {
    let mut config = AdmissionConfig::default();
    config.per_source.capacity_tokens = 100_000;
    config.global.capacity_tokens = 100_000;
    let mut controller = AdmissionController::new(config).unwrap();
    let valid = AdmissionRequest {
        source: 1,
        class: PriorityClass::Unknown,
        bytes: 100,
        signatures: 1,
        cu_estimate: 0,
        payload_id: 0,
    };
    assert!(controller.cost_milli(&valid).is_some());
    for invalid in [
        AdmissionRequest { bytes: 0, ..valid },
        AdmissionRequest {
            bytes: config.max_request_bytes + 1,
            ..valid
        },
        AdmissionRequest {
            signatures: 0,
            ..valid
        },
        AdmissionRequest {
            signatures: 65,
            ..valid
        },
        AdmissionRequest {
            cu_estimate: 1_400_001,
            ..valid
        },
    ] {
        assert_eq!(controller.cost_milli(&invalid), None, "{invalid:?}");
    }

    // Expiry releases queue bytes and per-source shares exactly.
    for i in 0..100u64 {
        let decision = controller.admit(
            AdmissionRequest {
                payload_id: i,
                ..valid
            },
            0,
        );
        assert!(matches!(
            decision,
            shc_core::admission_control::AdmissionDecision::Admitted { .. }
        ));
    }
    assert_eq!(controller.queued_for_source(1), (100, 10_000));
    assert_eq!(controller.expire_older_than(1_000, 100), 100);
    assert_eq!(controller.queue_count(), 0);
    assert_eq!(controller.queue_bytes(), 0);
    assert_eq!(controller.queued_for_source(1), (0, 0));
}

#[test]
fn pipeline_admission_charges_declared_legacy_compute_limit() {
    let payer = keypair(1);
    let dest = account_id(99);
    let keys = vec![payer.1, dest, SYSTEM_PROGRAM_ID, COMPUTE_BUDGET_PROGRAM_ID];
    let transfer: Ix = (
        2,
        vec![0, 1],
        SystemInstruction::Transfer { lamports: 100 }.encode(),
    );

    // Declaring the 1,400,000 maximum with one transfer instruction
    // must not be charged as a ~6,000-CU tiny transfer: a
    // 100-token per-source bucket cannot afford it.
    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        keys.clone(),
        (1, 0, 2),
        vec![
            (3, vec![], encode_set_compute_unit_limit(1_400_000).to_vec()),
            transfer.clone(),
        ],
    );
    let mut pipeline = admission_pipeline(funded(&[(payer.1, 1_000_000), (dest, 1_000_000)]), 100);
    let report = pipeline.process_batch_admitted(&[wire], 1, 7, 1_000);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.metrics.rejected_ingress, 1);
    assert_eq!(
        pipeline
            .admission_controller()
            .unwrap()
            .metrics()
            .admitted_total,
        0
    );

    // Duplicate limits charge the largest declared value.
    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        keys.clone(),
        (1, 0, 2),
        vec![
            (3, vec![], encode_set_compute_unit_limit(50_000).to_vec()),
            (3, vec![], encode_set_compute_unit_limit(1_400_000).to_vec()),
            transfer.clone(),
        ],
    );
    let mut pipeline = admission_pipeline(funded(&[(payer.1, 1_000_000), (dest, 1_000_000)]), 100);
    let report = pipeline.process_batch_admitted(&[wire], 1, 7, 1_000);
    assert_eq!(report.metrics.rejected_ingress, 1);

    // Malformed limit instruction (tag 2, wrong length) pays the
    // maximum, not a guessed small value.
    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        keys.clone(),
        (1, 0, 2),
        vec![(3, vec![], vec![2, 1, 2, 3]), transfer.clone()],
    );
    let mut pipeline = admission_pipeline(funded(&[(payer.1, 1_000_000), (dest, 1_000_000)]), 100);
    let report = pipeline.process_batch_admitted(&[wire], 1, 7, 1_000);
    assert_eq!(report.metrics.rejected_ingress, 1);

    // A modest declared limit is admitted and executes: the floor
    // does not collapse legitimate traffic to the maximum.
    let wire = legacy_signed(
        std::slice::from_ref(&payer),
        keys,
        (1, 0, 2),
        vec![
            (3, vec![], encode_set_compute_unit_limit(3_000).to_vec()),
            transfer,
        ],
    );
    let mut pipeline = admission_pipeline(funded(&[(payer.1, 1_000_000), (dest, 1_000_000)]), 100);
    let report = pipeline.process_batch_admitted(&[wire], 1, 7, 1_000);
    assert_eq!(
        report.outcomes[0].status,
        PipelineStatus::Committed,
        "{:?}",
        report.outcomes[0].error
    );
}

#[test]
fn pipeline_admission_charges_declared_v1_compute_limit() {
    let payer = keypair(2);
    let dest = account_id(98);
    let config = |limit: u32| TransactionConfigV1 {
        priority_fee_lamports: Some(0),
        compute_unit_limit: Some(limit),
        loaded_accounts_data_size_limit: Some(1_000_000),
        heap_size: Some(64 * 1024),
    };

    // Maximum declared limit, priority fee present (config-value
    // offset must skip it): 100-token bucket cannot afford it.
    let wire = v1_signed(&payer, dest, config(1_400_000));
    let mut pipeline = admission_pipeline(funded(&[(payer.1, 1_000_000), (dest, 1_000_000)]), 100);
    let report = pipeline.process_batch_admitted(&[wire], 1, 7, 1_000);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.metrics.rejected_ingress, 1);
    assert_eq!(
        pipeline
            .admission_controller()
            .unwrap()
            .metrics()
            .admitted_total,
        0
    );

    // 200,000 declared limit fits a 500-token bucket and executes.
    let wire = v1_signed(&payer, dest, config(200_000));
    let mut pipeline = admission_pipeline(funded(&[(payer.1, 1_000_000), (dest, 1_000_000)]), 500);
    let report = pipeline.process_batch_admitted(&[wire], 1, 7, 1_000);
    assert_eq!(
        report.outcomes[0].status,
        PipelineStatus::Committed,
        "{:?}",
        report.outcomes[0].error
    );
}
