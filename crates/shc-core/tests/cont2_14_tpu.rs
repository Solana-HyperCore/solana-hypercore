//! TPU/admission clock-poisoning (DoS/rate) hardening.
//!
//! Gap fixed in `tpu_service`: ingress committed the claimed
//! `now_ms` as the monotonic high-water mark on *every* attempt —
//! including free invalid/duplicate/queue-full packets — and
//! bucket checks committed refill timestamps on rejection. One
//! future-dated packet (buggy coordinator clock feed, or any
//! peer influence over it) refilled every bucket once and then
//! froze refill forever, made every source idle-evictable
//! (bucket reset), and poisoned receipt times. Now, at parity
//! with `admission_control`: effective time is peeked, committed
//! only on admission, and one admission advances it by at most
//! `MAX_CLOCK_ADVANCE_MS`; bucket balances are peeked; a stake
//! downgrade still bites on rejection while an upgrade commits
//! only with the charge. The admission tests pin the same
//! discipline there as a regression guard.
//!
//! No socket, QUIC, peer, keys, or funds: decision models only.

use shc_core::admission_control::{
    AdmissionConfig, AdmissionController, AdmissionDecision, AdmissionRequest, BucketConfig,
    CostWeights, PriorityClass, RejectionReason,
};
use shc_core::tpu_service::{
    IngestOutcome, InvalidReason, MAX_CLOCK_ADVANCE_MS, RateLimitScope, StakeQosConfig, TpuConfig,
    TpuQueue,
};

/// Structurally valid legacy tx, distinct per seed.
fn wire_tx(seed: u32) -> Vec<u8> {
    let mut wire = vec![1u8];
    let mut sig = [0u8; 64];
    sig[..4].copy_from_slice(&seed.to_le_bytes());
    sig[4] = 0xA5;
    wire.extend_from_slice(&sig);
    wire.extend_from_slice(&[1, 0, 1]); // header
    wire.push(2); // account keys
    let mut k1 = [0u8; 32];
    k1[..4].copy_from_slice(&seed.to_le_bytes());
    k1[4] = 1;
    let mut k2 = k1;
    k2[4] = 2;
    wire.extend_from_slice(&k1);
    wire.extend_from_slice(&k2);
    wire.extend_from_slice(&[7u8; 32]); // blockhash
    wire.extend_from_slice(&[1, 1, 1, 0, 0]); // 1 ix: program 1, acct 0, no data
    wire
}

fn config() -> TpuConfig {
    TpuConfig {
        queue_capacity: 512,
        dedup_capacity: 1_024,
        max_sources: 64,
        global_burst: 100_000,
        global_rate_per_sec: 100_000,
        source_burst: 10_000,
        source_rate_per_sec: 10_000,
        max_forward_slots_ahead: 2,
        max_drain_batch: 512,
        max_priority: 1_000_000,
        max_queued_per_source: 512,
    }
}

fn accepted(outcome: IngestOutcome) -> bool {
    matches!(outcome, IngestOutcome::Accepted { .. })
}

// ---------------------------------------------------------------------------
// Rejected future-dated packets commit nothing.
// ---------------------------------------------------------------------------

#[test]
fn future_duplicate_and_invalid_do_not_poison_clock_or_refill() {
    // One burst token, refilling 1/sec: refill timing is exact.
    let mut queue = TpuQueue::new(TpuConfig {
        source_burst: 1,
        source_rate_per_sec: 1,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    // Free rejections claimed at u64::MAX: replay, garbage wire,
    // bad source id, impossible stake share. None may move the
    // clock, mint refill, or freeze it.
    assert_eq!(
        queue.ingest("a", &wire_tx(1), 0, None, u64::MAX),
        IngestOutcome::Duplicate
    );
    assert!(matches!(
        queue.ingest("a", &[0u8], 0, None, u64::MAX),
        IngestOutcome::Invalid(_)
    ));
    assert_eq!(
        queue.ingest("bad source", &wire_tx(2), 0, None, u64::MAX),
        IngestOutcome::Invalid(InvalidReason::BadSourceId)
    );
    assert_eq!(
        queue.ingest_staked("a", &wire_tx(2), 0, None, u64::MAX, 10_001),
        IngestOutcome::Invalid(InvalidReason::BadStakeShare)
    );
    assert!(queue.metrics().clock_clamped >= 4);
    // No refill was minted by the future claims: at t=0 the spent
    // bucket still refuses, with the exact honest retry.
    assert_eq!(
        queue.ingest("a", &wire_tx(2), 0, None, 0),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            retry_after_ms: Some(1_000),
        }
    );
    // And refill is not frozen at a poisoned mark: one token per
    // real second, receipt times are the real claimed times.
    assert!(accepted(queue.ingest("a", &wire_tx(2), 0, None, 1_000)));
    assert!(accepted(queue.ingest("a", &wire_tx(3), 0, None, 2_000)));
    let received: Vec<u64> = queue
        .drain_batch(3)
        .iter()
        .map(|tx| tx.received_at_ms)
        .collect();
    assert_eq!(received, vec![0, 1_000, 2_000]);
}

#[test]
fn future_queue_full_and_source_cap_do_not_poison_clock() {
    let mut queue = TpuQueue::new(TpuConfig {
        queue_capacity: 1,
        dedup_capacity: 16,
        max_queued_per_source: 1,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    // Equal priority against a full queue, and the holder at its
    // per-source queued cap: both free, both future-dated.
    assert_eq!(
        queue.ingest("b", &wire_tx(2), 0, None, u64::MAX),
        IngestOutcome::QueueFull
    );
    assert_eq!(
        queue.ingest("a", &wire_tx(3), 0, None, u64::MAX),
        IngestOutcome::SourceQueueFull
    );
    assert!(queue.pop_next().is_some());
    assert!(accepted(queue.ingest("b", &wire_tx(2), 0, None, 1_000)));
    assert_eq!(queue.peek_next().unwrap().received_at_ms, 1_000);
}

#[test]
fn rejected_first_attempt_establishes_no_clock_baseline() {
    // Epoch-ms callers establish the baseline on first admission;
    // a rejected first attempt (even at u64::MAX) sets nothing.
    let mut queue = TpuQueue::new(config()).unwrap();
    assert_eq!(
        queue.ingest("bad source", &wire_tx(1), 0, None, u64::MAX),
        IngestOutcome::Invalid(InvalidReason::BadSourceId)
    );
    assert!(matches!(
        queue.ingest("a", &[0u8], 0, None, u64::MAX),
        IngestOutcome::Invalid(_)
    ));
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 42)));
    assert_eq!(queue.peek_next().unwrap().received_at_ms, 42);
    assert_eq!(queue.metrics().clock_clamped, 0);
}

#[test]
fn clock_regression_clamps_to_committed_time() {
    let mut queue = TpuQueue::new(config()).unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 5_000)));
    assert!(accepted(queue.ingest("a", &wire_tx(2), 0, None, 1_000)));
    let received: Vec<u64> = queue
        .drain_batch(2)
        .iter()
        .map(|tx| tx.received_at_ms)
        .collect();
    assert_eq!(received, vec![5_000, 5_000]);
    assert_eq!(queue.metrics().clock_clamped, 1);
}

// ---------------------------------------------------------------------------
// Future-dated admissions advance at most one capped step each.
// ---------------------------------------------------------------------------

#[test]
fn future_admission_advances_at_most_max_clock_advance() {
    let mut queue = TpuQueue::new(TpuConfig {
        source_burst: 1,
        source_rate_per_sec: 1,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    // A valid future-dated admission is admitted at the capped
    // effective time, not at u64::MAX: refill for one capped
    // step, receipt stamped with the capped time.
    assert!(accepted(queue.ingest("a", &wire_tx(2), 0, None, u64::MAX)));
    // Real time has not caught up with the capped step, so the
    // spent bucket refuses with the exact retry from the capped
    // mark — refill resumes one second past it, not never.
    assert_eq!(
        queue.ingest("a", &wire_tx(3), 0, None, 1_000),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            retry_after_ms: Some(1_000),
        }
    );
    assert!(accepted(queue.ingest(
        "a",
        &wire_tx(3),
        0,
        None,
        MAX_CLOCK_ADVANCE_MS + 1_000
    )));
    // A second future-dated admission advances one more capped
    // step from the new committed time, no further.
    assert!(accepted(queue.ingest("a", &wire_tx(4), 0, None, u64::MAX)));
    let received: Vec<u64> = queue
        .drain_batch(4)
        .iter()
        .map(|tx| tx.received_at_ms)
        .collect();
    assert_eq!(
        received,
        vec![
            0,
            MAX_CLOCK_ADVANCE_MS,
            MAX_CLOCK_ADVANCE_MS + 1_000,
            2 * MAX_CLOCK_ADVANCE_MS + 1_000,
        ]
    );
    assert!(queue.metrics().clock_clamped >= 2);
}

#[test]
fn future_duplicate_touch_is_capped_not_permanent_slot_lock() {
    // Active-source idle refresh on rejections is preserved, but
    // a future-dated replay refreshes only to the capped peek:
    // the genuinely idle peer is still the eviction victim, and
    // the touching source keeps its spent bucket (no reset).
    let mut queue = TpuQueue::new(TpuConfig {
        max_sources: 2,
        source_burst: 1,
        source_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    assert!(accepted(queue.ingest("b", &wire_tx(2), 0, None, 1)));
    assert_eq!(
        queue.ingest("a", &wire_tx(1), 0, None, u64::MAX),
        IngestOutcome::Duplicate
    );
    assert!(accepted(queue.ingest("c", &wire_tx(3), 0, None, 61_002)));
    assert_eq!(queue.metrics().sources_evicted, 1);
    assert!(matches!(
        queue.ingest("a", &wire_tx(4), 0, None, 61_003),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// Stake resize under a poisoned clock claim.
// ---------------------------------------------------------------------------

fn qos() -> StakeQosConfig {
    StakeQosConfig {
        unstaked_burst: 1,
        unstaked_rate_per_sec: 0,
        staked_pool_burst: 10_000,
        staked_pool_rate_per_sec: 10_000,
        max_share_bps: 2_500,
    }
}

#[test]
fn future_stake_upgrade_rejected_mints_nothing_and_freezes_nothing() {
    let mut queue = TpuQueue::new(config()).unwrap();
    queue.enable_stake_qos(qos()).unwrap();
    // Spend the unstaked floor.
    assert!(accepted(queue.ingest_staked(
        "peer",
        &wire_tx(1),
        0,
        None,
        0,
        0
    )));
    // Upgrade report claimed at u64::MAX: tentative allowance
    // holds no instant token, so it is source-limited — and the
    // rejected upgrade commits no refill timestamp.
    assert!(matches!(
        queue.ingest_staked("peer", &wire_tx(2), 0, None, u64::MAX, 1_000),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
    // Re-reported at real time: still no minted token, refill at
    // the new rate (1_000/s) earns one in exactly 1 ms. Under
    // the old clock commit this stayed limited forever.
    assert!(matches!(
        queue.ingest_staked("peer", &wire_tx(2), 0, None, 1_000, 1_000),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            retry_after_ms: Some(1),
        }
    ));
    assert!(accepted(queue.ingest_staked(
        "peer",
        &wire_tx(2),
        0,
        None,
        1_001,
        1_000
    )));
    assert_eq!(
        queue
            .drain_batch(2)
            .iter()
            .map(|tx| tx.received_at_ms)
            .collect::<Vec<_>>(),
        vec![0, 1_001]
    );
}

#[test]
fn future_stake_downgrade_still_bites_on_rejection() {
    let mut queue = TpuQueue::new(config()).unwrap();
    queue
        .enable_stake_qos(StakeQosConfig {
            unstaked_burst: 0,
            unstaked_rate_per_sec: 0,
            ..qos()
        })
        .unwrap();
    // 10% stake: burst 1_000, rate 1_000/s. One admission.
    assert!(accepted(queue.ingest_staked(
        "val",
        &wire_tx(1),
        0,
        None,
        0,
        1_000
    )));
    // Downgrade to zero claimed far in the future: zero
    // allowance refuses it, and the pure downgrade is applied
    // despite the rejection — held tokens are capped to zero.
    assert!(matches!(
        queue.ingest_staked("val", &wire_tx(2), 0, None, u64::MAX, 0),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            retry_after_ms: None,
        }
    ));
    // Reporting the old share again at real time finds no
    // lingering pre-downgrade balance (had the downgrade not
    // bitten, ~999 tokens would admit instantly), and refill
    // is not frozen at the future claim: one token in 1 ms at
    // the restored rate.
    assert!(matches!(
        queue.ingest_staked("val", &wire_tx(2), 0, None, 1, 1_000),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            retry_after_ms: Some(1),
        }
    ));
    assert!(accepted(queue.ingest_staked(
        "val",
        &wire_tx(2),
        0,
        None,
        2,
        1_000
    )));
    assert_eq!(
        queue
            .drain_batch(2)
            .iter()
            .map(|tx| tx.received_at_ms)
            .collect::<Vec<_>>(),
        vec![0, 2]
    );
}

// ---------------------------------------------------------------------------
// Admission-control parity (regression guard, same discipline).
// ---------------------------------------------------------------------------

fn admission_config() -> AdmissionConfig {
    // Standard request (100 bytes, 1 sig, 0 CU) costs 7 tokens.
    AdmissionConfig {
        per_source: BucketConfig {
            capacity_tokens: 7,
            refill_tokens_per_sec: 7,
        },
        global: BucketConfig {
            capacity_tokens: 700,
            refill_tokens_per_sec: 70,
        },
        weights: CostWeights::default(),
        max_queue_count: 100,
        max_queue_bytes: 10_000,
        max_request_bytes: 1_232,
        max_tracked_sources: 16,
        unknown_reserve_count: 10,
        unknown_reserve_bytes: 1_000,
        max_consecutive_priority: 4,
    }
}

fn adm_req(source: u64, payload_id: u64) -> AdmissionRequest {
    AdmissionRequest {
        source,
        class: PriorityClass::Unknown,
        bytes: 100,
        signatures: 1,
        cu_estimate: 0,
        payload_id,
    }
}

#[test]
fn admission_future_rejections_and_peeks_commit_nothing() {
    let mut c = AdmissionController::new(admission_config()).unwrap();
    assert!(matches!(
        c.admit(adm_req(1, 0), 0),
        AdmissionDecision::Admitted { .. }
    ));
    // Source bucket spent. Future-dated invalid, oversized, and
    // rate-limited attempts, plus a balance peek at u64::MAX,
    // mint nothing and freeze nothing.
    let mut invalid = adm_req(1, 1);
    invalid.bytes = 0;
    assert_eq!(
        c.admit(invalid, u64::MAX),
        AdmissionDecision::Rejected(RejectionReason::InvalidRequest)
    );
    let mut oversized = adm_req(1, 2);
    oversized.bytes = 1_233;
    assert_eq!(
        c.admit(oversized, u64::MAX),
        AdmissionDecision::Rejected(RejectionReason::OversizedRequest)
    );
    assert_eq!(c.source_available_milli(1, u64::MAX), Some(7_000));
    assert_eq!(
        c.admit(adm_req(1, 3), 0),
        AdmissionDecision::Rejected(RejectionReason::SourceRateLimited {
            retry_after_ms: Some(1_000)
        })
    );
    // Refill resumes on the real schedule; enqueue time is real.
    assert!(matches!(
        c.admit(adm_req(1, 3), 1_000),
        AdmissionDecision::Admitted { .. }
    ));
    assert_eq!(c.pop_next(1_000).unwrap().enqueued_ms, 0);
    assert_eq!(c.pop_next(1_000).unwrap().enqueued_ms, 1_000);
}
