#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Regression tests for internal audit findings (some fixes
//! partial), 2026-12-16.
//!
//! Exact blockers / honest limits pinned here and in module docs:
//! - Absence versioning covers *writes* only, via the uncovered-write
//!   guard in `State::validate_diff` (no API change). Absence of a
//!   purely read account is still unversioned: recording it needs an
//!   `absent_reads: Vec<AccountId>` or `Option<u64>` read-version
//!   field on `StateDiff`, which breaks every struct literal
//!   constructing one (`invariants.rs`, `tests/adversarial.rs`,
//!   `tests/fuzz_corpus3.rs`, `tests/invariants_hardening.rs`).
//! - The uncovered-write + conservation guards change one pinned
//!   hazard expectation outside this track's ownership:
//!   `tests/invariants_hardening.rs` expects a blind diff (empty
//!   `read_versions`) to commit and replay; it now must be rejected,
//!   so that test needs its owner to update it.
//! - Duplicate-id retention is a bounded FIFO window, not forever:
//!   an evicted id is no longer duplicate-detected. Safe only with a
//!   lifetime guard (blockhash/durable nonce) rejecting transactions
//!   older than the window; default capacity is a hypothesis.
//! - Admission wiring charges bytes + declared signatures pre-sanitize
//!   as `Unknown`; CU is not charged (unknown pre-convert) and plain
//!   `process_batch` ignores the controller. Lookup-table provenance
//!   remains operator-trusted; only entry count is bounded.

use shc_core::admission_control::{
    AdmissionConfig, AdmissionController, AdmissionDecision, AdmissionRequest, BucketConfig,
    CostWeights, PriorityClass,
};
use shc_core::exec::{Engine, execute_one};
use shc_core::pipeline::{Pipeline, PipelineStatus};
use shc_core::state::{AccountState, State, StateDiff};
use shc_core::types::{Transaction, Transfer, TxError, account_id, tx_id};

fn account(lamports: u64) -> AccountState {
    AccountState {
        lamports,
        owner: [0; 32],
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
}

fn transfer_tx(id_seed: u64, seq: u64, nonce: u64, to_seed: u64, lamports: u64) -> Transaction {
    Transaction {
        id: tx_id(id_seed),
        seq,
        fee_payer: account_id(1),
        fee: 5,
        nonce,
        recent_blockhash: [0; 32],
        transfers: vec![Transfer {
            from: account_id(1),
            to: account_id(to_seed),
            lamports,
        }],
        read_accounts: Vec::new(),
        write_accounts: Vec::new(),
        compute_units: 100,
    }
}

#[test]
fn stale_creation_diff_cannot_overwrite_intervening_creation() {
    // Two diffs built from one snapshot, each
    // creating account 2 (100 vs 7 lamports). First commits; the
    // second is stale and must not overwrite.
    let mut state = State::new();
    state.insert(account_id(1), account(1_000));
    let (diff_a, out_a) = execute_one(&transfer_tx(1, 0, 0, 2, 100), &state, false);
    let (diff_b, out_b) = execute_one(&transfer_tx(2, 1, 0, 2, 7), &state, false);
    assert!(out_a.success && out_b.success);
    state
        .commit_diff(diff_a.expect("diff"))
        .expect("first commits");
    assert_eq!(state.get(&account_id(2)).unwrap().lamports, 100);
    let before = state.clone();
    assert!(state.commit_diff(diff_b.expect("diff")).is_err());
    assert_eq!(state, before, "stale creation leaves state unchanged");
}

#[test]
fn forged_mint_and_blind_write_rejected() {
    // Defence in depth: empty read_versions minting
    // u64::MAX into a fresh account (conservation), and a blind write
    // to an existing account (uncovered-write guard).
    let mut state = State::new();
    state.insert(account_id(1), account(100));
    let before = state.clone();
    let mint = StateDiff {
        tx_id: tx_id(99),
        seq: 0,
        read_versions: Vec::new(),
        writes: vec![(account_id(2), account(u64::MAX))],
        fee_charged: 0,
        success: true,
    };
    assert!(state.commit_diff(mint).is_err());
    let blind = StateDiff {
        tx_id: tx_id(100),
        seq: 1,
        read_versions: Vec::new(),
        writes: vec![(account_id(1), account(100))],
        fee_charged: 0,
        success: true,
    };
    assert!(state.commit_diff(blind).is_err());
    assert_eq!(state, before);
}

#[test]
fn seen_window_is_bounded_fifo() {
    // Retention bounded, oldest evicted first,
    // duplicates inside the window still detected.
    let mut state = State::new();
    state.insert(account_id(1), account(1_000_000));
    let mut engine = Engine::with_seen_capacity(state, 3);
    for seed in 0..5u64 {
        let tx = transfer_tx(seed, seed, seed, 2, 1);
        let outcomes = engine.execute_batch_authorized(&[tx]);
        assert!(outcomes[0].success, "{outcomes:?}");
    }
    assert_eq!(engine.seen_count(), 3);
    assert!(!engine.contains_seen(&tx_id(0)), "oldest evicted");
    assert!(!engine.contains_seen(&tx_id(1)));
    assert!(engine.contains_seen(&tx_id(4)));
    // Duplicate inside the window: rejected, no fee.
    let dup = transfer_tx(4, 99, 0, 2, 1);
    let outcomes = engine.execute_batch_authorized(&[dup]);
    assert_eq!(outcomes[0].error, Some(TxError::Duplicate));
    // Shrinking the window evicts immediately; restore is bounded too.
    engine.set_seen_capacity(1);
    assert_eq!(engine.seen_count(), 1);
    engine.restore_seen((10..20u64).map(tx_id));
    assert_eq!(engine.seen_count(), 1);
    assert!(engine.contains_seen(&tx_id(19)));
}

#[test]
fn pipeline_ingress_bound_rejects_before_sanitize() {
    // Garbage bytes would be sanitize rejections; past
    // the ingress bound they must be ingress rejections instead,
    // proving no sanitize/auth work was spent on them.
    let mut pipeline = Pipeline::new(State::new());
    pipeline.set_ingress_limits(2, 1_000_000);
    let batch = vec![vec![0xFFu8; 10]; 5];
    let report = pipeline.process_batch(&batch, 1);
    assert_eq!(report.metrics.offered, 5);
    assert_eq!(report.metrics.rejected_sanitize, 2);
    assert_eq!(report.metrics.rejected_ingress, 3);
    assert!(
        report.outcomes[4]
            .error
            .as_deref()
            .unwrap()
            .contains("ingress")
    );
    assert_eq!(pipeline.next_seq(), 0);
    assert_eq!(pipeline.engine().seen_count(), 0);

    // Byte bound: cumulative admitted bytes; a later smaller
    // transaction that fits is still admitted to sanitize.
    let mut pipeline = Pipeline::new(State::new());
    pipeline.set_ingress_limits(100, 15);
    let batch = vec![vec![0xFFu8; 10], vec![0xFFu8; 10], vec![0xFFu8; 5]];
    let report = pipeline.process_batch(&batch, 1);
    assert_eq!(report.metrics.rejected_sanitize, 2);
    assert_eq!(report.metrics.rejected_ingress, 1);
    assert_eq!(report.outcomes[1].status, PipelineStatus::Rejected);
}

fn tiny_controller() -> AdmissionController {
    // Pipeline charges max CU pre-sanitize, so one
    // garbage request costs 1000+100+5000+1_400_000 milli =
    // 1406.1 tokens; a 1500-token bucket admits exactly one.
    AdmissionController::new(AdmissionConfig {
        per_source: BucketConfig {
            capacity_tokens: 1_500,
            refill_tokens_per_sec: 0,
        },
        global: BucketConfig {
            capacity_tokens: 100_000,
            refill_tokens_per_sec: 0,
        },
        weights: CostWeights::default(),
        max_queue_count: 100,
        max_queue_bytes: 1_000_000,
        max_request_bytes: 4_096,
        max_tracked_sources: 16,
        unknown_reserve_count: 10,
        unknown_reserve_bytes: 1_000,
        max_consecutive_priority: 4,
    })
    .expect("valid config")
}

#[test]
fn admission_controller_charges_before_sanitize_when_wired() {
    let mut pipeline = Pipeline::new(State::new());
    pipeline.set_admission_controller(Some(tiny_controller()));
    // First byte 1 = one declared signature; rest is garbage that
    // sanitize will reject after admission charges it.
    let garbage = {
        let mut bytes = vec![0xFFu8; 10];
        bytes[0] = 1;
        bytes
    };
    let batch = vec![garbage.clone(), garbage];
    let report = pipeline.process_batch_admitted(&batch, 1, 42, 1_000);
    // First was charged + admitted, then sanitize-rejected; second
    // never reached sanitize (rate-limited at ingress).
    assert_eq!(report.metrics.rejected_sanitize, 1);
    assert_eq!(report.metrics.rejected_ingress, 1);
    assert!(
        report.outcomes[1]
            .error
            .as_deref()
            .unwrap()
            .contains("admission control")
    );
    let controller = pipeline.admission_controller().unwrap();
    assert_eq!(controller.metrics().admitted_total, 1);
    assert_eq!(controller.queue_count(), 0, "dequeued synchronously");

    // Plain process_batch ignores the controller (trusted/local path):
    // both reach sanitize, no further charge.
    let report = pipeline.process_batch(&batch, 1);
    assert_eq!(report.metrics.rejected_sanitize, 2);
    assert_eq!(report.metrics.rejected_ingress, 0);
    assert_eq!(
        pipeline
            .admission_controller()
            .unwrap()
            .metrics()
            .admitted_total,
        1
    );
}

#[test]
fn admission_default_admits_v1_sized_request() {
    // Default max_request_bytes must not reject v1.
    let mut controller = AdmissionController::new(AdmissionConfig::default()).unwrap();
    let decision = controller.admit(
        AdmissionRequest {
            source: 1,
            class: PriorityClass::Unknown,
            bytes: 4_096,
            signatures: 1,
            cu_estimate: 0,
            payload_id: 0,
        },
        0,
    );
    assert!(matches!(decision, AdmissionDecision::Admitted { .. }));
}

#[test]
fn huge_worker_count_is_clamped_not_fatal() {
    // (owned call sites).
    let mut state = State::new();
    state.insert(account_id(1), account(1_000));
    let mut engine = Engine::new(state);
    let txs: Vec<Transaction> = (0..70u64)
        .map(|seed| transfer_tx(seed, seed, seed, 2, 1))
        .collect();
    let outcomes = engine.execute_parallel_authorized(&txs, usize::MAX);
    assert!(outcomes.iter().all(|o| o.success));
    let mut pipeline = Pipeline::new(State::new());
    let report = pipeline.process_batch(&vec![vec![0xFFu8; 10]; 300], usize::MAX);
    assert_eq!(report.metrics.rejected_sanitize, 300);
}
