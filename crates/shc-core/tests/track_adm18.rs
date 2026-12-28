//! Track adm18: forged priority pass + queue-monopolisation DoS.
//!
//! The admission controller cannot verify that a `FeePaying` claim
//! is backed by a real fee, and one source must not be able to
//! occupy the whole queue. These tests pin the two fixes:
//!
//! 1. Priority is priced, not trusted: a fee-paying request pays
//!    `PRIORITY_COST_MULTIPLIER` times the unknown-class cost, so a
//!    forged pass at least halves the forger's sustained throughput
//!    in the priority lane and drains the global (Sybil-backstop)
//!    bucket twice as fast.
//! 2. Per-source queue share: no single source of either class may
//!    hold more than the queue minus the unknown reserve, in count
//!    or bytes, so the reserve survives a single-source flood. The
//!    share is tracked per queued entry, so pruning/re-inserting a
//!    source's token bucket does not reset it.
//!
//! Standard request below (100 bytes, 1 signature, 0 CU) costs
//! exactly 7,000 milli-tokens as `Unknown` and 14,000 as
//! `FeePaying` under the default weights.

use shc_core::admission_control::{
    AdmissionConfig, AdmissionController, AdmissionDecision, AdmissionRequest, BucketConfig,
    CostWeights, PRIORITY_COST_MULTIPLIER, PriorityClass, RejectionReason,
};

fn config() -> AdmissionConfig {
    AdmissionConfig {
        per_source: BucketConfig {
            capacity_tokens: 70,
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

fn req(source: u64, class: PriorityClass, payload_id: u64) -> AdmissionRequest {
    AdmissionRequest {
        source,
        class,
        bytes: 100,
        signatures: 1,
        cu_estimate: 0,
        payload_id,
    }
}

fn admitted(decision: AdmissionDecision) -> (u64, u64) {
    match decision {
        AdmissionDecision::Admitted {
            seq, cost_milli, ..
        } => (seq, cost_milli),
        other => panic!("expected admission, got {other:?}"),
    }
}

#[test]
fn forged_fee_pass_is_priced_not_free() {
    assert_eq!(PRIORITY_COST_MULTIPLIER, 2);
    let probe = AdmissionController::new(config()).unwrap();
    assert_eq!(
        probe.cost_milli(&req(1, PriorityClass::Unknown, 0)),
        Some(7_000)
    );
    assert_eq!(
        probe.cost_milli(&req(1, PriorityClass::FeePaying, 0)),
        Some(14_000),
        "claiming FeePaying must never cost the unknown price"
    );

    // Same 70-token bucket: honest unknown traffic bursts 10,
    // forged fee-paying traffic bursts exactly half that.
    let mut unknown = AdmissionController::new(config()).unwrap();
    for i in 0..10 {
        admitted(unknown.admit(req(1, PriorityClass::Unknown, i), 0));
    }
    assert!(matches!(
        unknown.admit(req(1, PriorityClass::Unknown, 99), 0),
        AdmissionDecision::Rejected(RejectionReason::SourceRateLimited { .. })
    ));

    let mut forged = AdmissionController::new(config()).unwrap();
    for i in 0..5 {
        let (_, cost) = admitted(forged.admit(req(1, PriorityClass::FeePaying, i), 0));
        assert_eq!(cost, 14_000);
    }
    // Deficit 14,000 milli at 7 milli/ms = exactly 2,000 ms.
    assert_eq!(
        forged.admit(req(1, PriorityClass::FeePaying, 99), 0),
        AdmissionDecision::Rejected(RejectionReason::SourceRateLimited {
            retry_after_ms: Some(2_000)
        })
    );
    // Both spent the whole bucket; the forger got half the entries.
    assert_eq!(unknown.metrics().charged_milli_total, 70_000);
    assert_eq!(forged.metrics().charged_milli_total, 70_000);
    assert_eq!(unknown.queue_count(), 10);
    assert_eq!(forged.queue_count(), 5);
}

#[test]
fn fee_surcharge_fails_closed_on_capacity_and_overflow() {
    // A request that fits as Unknown but not at the priority price
    // is never-admissible as FeePaying, not silently discounted.
    let mut cfg = config();
    cfg.per_source.capacity_tokens = 10; // 10,000 milli
    cfg.global.capacity_tokens = 100_000;
    let mut c = AdmissionController::new(cfg).unwrap();
    admitted(c.admit(req(1, PriorityClass::Unknown, 0), 0));
    assert!(c.pop_next(0).is_some());
    assert_eq!(
        c.admit(req(1, PriorityClass::FeePaying, 1), 0),
        AdmissionDecision::Rejected(RejectionReason::CostExceedsCapacity)
    );
    assert_eq!(c.queue_count(), 0);
    assert_eq!(c.metrics().charged_milli_total, 7_000);
    assert_eq!(c.source_available_milli(1, 0), Some(3_000));

    // Surcharge overflow rejects as CostOverflow, never wraps to a
    // small (or free) priority price.
    let mut cfg = config();
    cfg.weights = CostWeights {
        base_milli: u64::MAX / 2 + 1,
        per_byte_milli: 1,
        per_signature_milli: 1,
        per_cu_milli: 1,
    };
    let c = AdmissionController::new(cfg).unwrap();
    assert!(c.cost_milli(&req(1, PriorityClass::Unknown, 0)).is_some());
    assert_eq!(c.cost_milli(&req(1, PriorityClass::FeePaying, 0)), None);
    let mut c = c;
    assert_eq!(
        c.admit(req(1, PriorityClass::FeePaying, 0), 0),
        AdmissionDecision::Rejected(RejectionReason::CostOverflow)
    );
    assert_eq!(c.tracked_sources(), 0);
    assert_eq!(c.queue_count(), 0);
}

#[test]
fn single_source_cannot_take_reserve_slots() {
    let mut cfg = config();
    cfg.per_source.capacity_tokens = 100_000;
    cfg.global.capacity_tokens = 100_000;
    cfg.max_queue_count = 11;
    cfg.unknown_reserve_count = 1;
    let mut c = AdmissionController::new(cfg).unwrap();
    // One unknown-class source fills its share: 11 - 1 = 10 slots.
    for i in 0..10 {
        admitted(c.admit(req(1, PriorityClass::Unknown, i), 0));
    }
    assert_eq!(c.queued_for_source(1), (10, 1_000));
    // The 11th is refused even though a queue slot is still free:
    // that slot is the reserve, and it is not this source's to take.
    assert_eq!(
        c.admit(req(1, PriorityClass::Unknown, 99), 0),
        AdmissionDecision::Rejected(RejectionReason::QueueFullCount)
    );
    assert_eq!(c.queue_count(), 10);
    // Another source can still enter the reserve slot.
    admitted(c.admit(req(2, PriorityClass::Unknown, 100), 0));
    assert_eq!(c.queue_count(), 11);
    // Now the queue really is full for everyone.
    assert_eq!(
        c.admit(req(3, PriorityClass::Unknown, 101), 0),
        AdmissionDecision::Rejected(RejectionReason::QueueFullCount)
    );
    assert_eq!(c.metrics().rejected_queue_full_count, 2);

    // Same bound for a fee-paying flood (share == class cap here).
    let mut cfg = config();
    cfg.per_source.capacity_tokens = 100_000;
    cfg.global.capacity_tokens = 100_000;
    cfg.max_queue_count = 6;
    cfg.unknown_reserve_count = 2;
    let mut c = AdmissionController::new(cfg).unwrap();
    for i in 0..4 {
        admitted(c.admit(req(1, PriorityClass::FeePaying, i), 0));
    }
    assert_eq!(
        c.admit(req(1, PriorityClass::FeePaying, 99), 0),
        AdmissionDecision::Rejected(RejectionReason::QueueFullCount)
    );
    for i in 0..2 {
        admitted(c.admit(req(2, PriorityClass::Unknown, 100 + i), 0));
    }
    assert_eq!(c.queue_count(), 6);
}

#[test]
fn single_source_cannot_take_reserve_bytes() {
    let mut cfg = config();
    cfg.per_source.capacity_tokens = 100_000;
    cfg.global.capacity_tokens = 100_000;
    cfg.max_queue_bytes = 1_000;
    cfg.unknown_reserve_bytes = 100;
    cfg.max_request_bytes = 500;
    let mut c = AdmissionController::new(cfg).unwrap();
    // Per-source byte share: 1,000 - 100 = 900.
    for i in 0..9 {
        admitted(c.admit(req(1, PriorityClass::Unknown, i), 0));
    }
    assert_eq!(c.queued_for_source(1), (9, 900));
    assert_eq!(
        c.admit(req(1, PriorityClass::Unknown, 99), 0),
        AdmissionDecision::Rejected(RejectionReason::QueueFullBytes)
    );
    assert_eq!(c.queue_bytes(), 900, "reserve bytes still free");
    // Another source may use the reserved bytes.
    admitted(c.admit(req(2, PriorityClass::Unknown, 100), 0));
    assert_eq!(c.queue_bytes(), 1_000);
    assert_eq!(
        c.admit(req(3, PriorityClass::Unknown, 101), 0),
        AdmissionDecision::Rejected(RejectionReason::QueueFullBytes)
    );
}

#[test]
fn max_size_request_fits_empty_queue_despite_large_reserve() {
    // Reserve nearly as large as the queue must not make every real
    // request inadmissible: the byte share is floored at
    // max_request_bytes.
    let mut cfg = config();
    cfg.per_source.capacity_tokens = 100_000;
    cfg.global.capacity_tokens = 100_000;
    cfg.max_queue_count = 10;
    cfg.unknown_reserve_count = 1;
    cfg.max_queue_bytes = 1_000;
    cfg.unknown_reserve_bytes = 900;
    cfg.max_request_bytes = 1_000;
    let mut c = AdmissionController::new(cfg).unwrap();
    let mut big = req(1, PriorityClass::Unknown, 0);
    big.bytes = 1_000;
    admitted(c.admit(big, 0));
    assert_eq!(c.queued_for_source(1), (1, 1_000));
}

#[test]
fn share_is_freed_by_pop_cancel_expire_and_never_refunded() {
    let mut cfg = config();
    cfg.per_source = BucketConfig {
        capacity_tokens: 100_000,
        refill_tokens_per_sec: 0,
    };
    cfg.global.capacity_tokens = 100_000;
    cfg.global.refill_tokens_per_sec = 0;
    cfg.max_queue_count = 6;
    cfg.unknown_reserve_count = 2; // per-source share: 4
    let mut c = AdmissionController::new(cfg).unwrap();
    for i in 0..4 {
        admitted(c.admit(req(1, PriorityClass::Unknown, i), 0));
    }
    assert_eq!(
        c.admit(req(1, PriorityClass::Unknown, 90), 0),
        AdmissionDecision::Rejected(RejectionReason::QueueFullCount)
    );
    // Pop frees one share slot.
    assert!(c.pop_next(0).is_some());
    assert_eq!(c.queued_for_source(1), (3, 300));
    let (seq, _) = admitted(c.admit(req(1, PriorityClass::Unknown, 91), 0));
    // Cancel frees it again.
    assert!(c.cancel(seq).is_some());
    assert_eq!(c.queued_for_source(1), (3, 300));
    admitted(c.admit(req(1, PriorityClass::Unknown, 92), 0));
    assert_eq!(c.queued_for_source(1), (4, 400));
    // Expiry frees the whole share.
    assert_eq!(c.expire_older_than(1_000, 500), 4);
    assert_eq!(c.queued_for_source(1), (0, 0));
    admitted(c.admit(req(1, PriorityClass::Unknown, 93), 1_000));
    // No refund anywhere: 7 admissions x 7,000 milli charged.
    assert_eq!(c.metrics().charged_milli_total, 49_000);
    assert_eq!(
        c.source_available_milli(1, 1_000),
        Some(100_000_000 - 49_000)
    );
}

#[test]
fn share_survives_bucket_prune_and_reinsert() {
    let mut cfg = config();
    cfg.global.capacity_tokens = 100_000;
    cfg.global.refill_tokens_per_sec = 100_000;
    cfg.max_queue_count = 6;
    cfg.unknown_reserve_count = 2; // per-source share: 4
    cfg.max_tracked_sources = 2;
    let mut c = AdmissionController::new(cfg).unwrap();
    // Source 1 fills its queue share; source 2 takes one slot.
    for i in 0..4 {
        admitted(c.admit(req(1, PriorityClass::Unknown, i), 0));
    }
    admitted(c.admit(req(2, PriorityClass::Unknown, 100), 0));
    assert_eq!(c.tracked_sources(), 2);
    // At t=4,000 both buckets have refilled to full (source 1 spent
    // 28,000 milli at 7 milli/ms), so a new source prunes both.
    admitted(c.admit(req(3, PriorityClass::Unknown, 200), 4_000));
    assert_eq!(c.metrics().source_buckets_pruned, 2);
    assert_eq!(c.tracked_sources(), 1);
    assert_eq!(c.source_available_milli(1, 4_000), None);
    // Pruning the bucket did not reset source 1's queued share:
    // returning with a fresh bucket still cannot exceed it, and the
    // rejection does not re-insert the source.
    assert_eq!(c.queued_for_source(1), (4, 400));
    assert_eq!(
        c.admit(req(1, PriorityClass::Unknown, 300), 4_000),
        AdmissionDecision::Rejected(RejectionReason::QueueFullCount)
    );
    assert_eq!(c.tracked_sources(), 1);
    // Once one of its entries actually leaves, it may queue again.
    let entry = c.pop_next(4_000).unwrap();
    assert_eq!(entry.source, 1);
    assert_eq!(c.queued_for_source(1), (3, 300));
    admitted(c.admit(req(1, PriorityClass::Unknown, 301), 4_000));
    assert_eq!(c.queued_for_source(1), (4, 400));
    assert_eq!(c.tracked_sources(), 2);
}

#[test]
fn sybil_forged_fee_drains_global_bucket_at_double_rate() {
    // Fresh source ids cannot escape the global bucket, and forged
    // fee claims drain it twice as fast as honest unknown traffic.
    let mut cfg = config();
    cfg.per_source.refill_tokens_per_sec = 0;
    cfg.global = BucketConfig {
        capacity_tokens: 70,
        refill_tokens_per_sec: 0,
    };
    let mut forged = AdmissionController::new(cfg).unwrap();
    for source in 0..5 {
        admitted(forged.admit(req(source, PriorityClass::FeePaying, source), 0));
    }
    assert_eq!(
        forged.admit(req(99, PriorityClass::FeePaying, 99), 0),
        AdmissionDecision::Rejected(RejectionReason::GlobalRateLimited {
            retry_after_ms: None
        })
    );
    assert_eq!(forged.tracked_sources(), 5, "rejected Sybil not inserted");

    let mut honest = AdmissionController::new(cfg).unwrap();
    for source in 0..10 {
        admitted(honest.admit(req(source, PriorityClass::Unknown, source), 0));
    }
    assert!(matches!(
        honest.admit(req(99, PriorityClass::Unknown, 99), 0),
        AdmissionDecision::Rejected(RejectionReason::GlobalRateLimited { .. })
    ));
}

#[test]
fn mixed_flood_never_breaks_share_or_queue_caps() {
    let mut cfg = config();
    cfg.per_source = BucketConfig {
        capacity_tokens: 700,
        refill_tokens_per_sec: 70,
    };
    cfg.global = BucketConfig {
        capacity_tokens: 7_000,
        refill_tokens_per_sec: 700,
    };
    cfg.max_queue_count = 32;
    cfg.unknown_reserve_count = 4; // per-source count share: 28
    cfg.max_queue_bytes = 8_192;
    cfg.unknown_reserve_bytes = 1_024; // per-source byte share: 7,168
    let mut c = AdmissionController::new(cfg).unwrap();
    let mut last_seq = None;
    for i in 0..600u64 {
        let now = i * 10;
        let class = if i % 3 == 0 {
            PriorityClass::FeePaying
        } else {
            PriorityClass::Unknown
        };
        if let AdmissionDecision::Admitted { seq, .. } = c.admit(req(i % 7, class, i), now) {
            last_seq = Some(seq);
        }
        if i % 5 == 4 {
            let _ = c.pop_next(now);
        }
        if i % 11 == 10
            && let Some(seq) = last_seq.take()
        {
            let _ = c.cancel(seq);
        }
        if i % 13 == 12 {
            let _ = c.expire_older_than(now, 200);
        }
        assert!(c.queue_count() <= 32, "queue count cap at op {i}");
        assert!(c.queue_bytes() <= 8_192, "queue byte cap at op {i}");
        let mut share_count = 0usize;
        let mut share_bytes = 0u64;
        for source in 0..7 {
            let (count, bytes) = c.queued_for_source(source);
            assert!(count <= 28, "source {source} count share at op {i}");
            assert!(bytes <= 7_168, "source {source} byte share at op {i}");
            share_count += count;
            share_bytes += bytes;
        }
        assert_eq!(share_count, c.queue_count(), "share sum at op {i}");
        assert_eq!(share_bytes, c.queue_bytes(), "share bytes at op {i}");
        let m = c.metrics();
        assert_eq!(
            m.admitted_total,
            m.dequeued_total + m.cancelled_total + m.expired_total + c.queue_count() as u64,
            "entry accounting at op {i}"
        );
    }
}
