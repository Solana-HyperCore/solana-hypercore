#![allow(dead_code)]
//! TPU ingress bounds, dedup, stake-weighted QoS, and
//! forwarding safety for `src/tpu_service.rs`. Included by path so
//! the module is tested standalone; no socket, QUIC, peer, keys, or
//! funds exist here — stake shares are caller-reported values in a
//! decision model, exactly as the module documents.

#[path = "../src/tpu_service.rs"]
mod tpu_service;

use tpu_service::{
    ForwardDecision, HoldReason, IngestOutcome, InvalidReason, LeaderContext, MAX_REQUEUES_PER_TX,
    MAX_STAKE_BPS, NextLeader, RateLimitScope, StakeQosConfig, TpuConfig, TpuQueue, decide_forward,
    decide_forward_checked, validate_wire_tx,
};

/// Structurally valid legacy tx, distinct per seed.
fn wire_tx(seed: u16) -> Vec<u8> {
    let mut wire = vec![1u8];
    let mut sig = [0u8; 64];
    sig[0] = seed as u8;
    sig[1] = (seed >> 8) as u8;
    sig[2] = 0xA5;
    wire.extend_from_slice(&sig);
    wire.extend_from_slice(&[1, 0, 1]); // header
    wire.push(2); // account keys
    let mut k1 = [0u8; 32];
    k1[0] = seed as u8;
    k1[1] = (seed >> 8) as u8;
    k1[2] = 1;
    let mut k2 = k1;
    k2[2] = 2;
    wire.extend_from_slice(&k1);
    wire.extend_from_slice(&k2);
    wire.extend_from_slice(&[7u8; 32]); // blockhash
    wire.extend_from_slice(&[1, 1, 1, 0, 0]); // 1 ix: program 1, acct 0, no data
    wire
}

fn config() -> TpuConfig {
    TpuConfig {
        queue_capacity: 64,
        dedup_capacity: 128,
        max_sources: 16,
        global_burst: 10_000,
        global_rate_per_sec: 10_000,
        source_burst: 100,
        source_rate_per_sec: 100,
        max_forward_slots_ahead: 2,
        max_drain_batch: 8,
        max_priority: 1_000_000,
        max_queued_per_source: 64,
    }
}

fn qos() -> StakeQosConfig {
    StakeQosConfig {
        unstaked_burst: 2,
        unstaked_rate_per_sec: 0,
        staked_pool_burst: 100,
        staked_pool_rate_per_sec: 1_000,
        max_share_bps: 2_500,
    }
}

fn accepted(outcome: IngestOutcome) -> bool {
    matches!(outcome, IngestOutcome::Accepted { .. })
}

// ---------------------------------------------------------------------------
// Stake-weighted QoS
// ---------------------------------------------------------------------------

#[test]
fn stake_allowance_math_is_monotonic_capped_and_floored() {
    let q = qos();
    assert_eq!(q.allowance(0), Some((2, 0)), "unstaked floor only");
    assert_eq!(q.allowance(1_000), Some((12, 100)), "10% of pool + floor");
    assert_eq!(q.allowance(2_500), Some((27, 250)), "at the share cap");
    assert_eq!(
        q.allowance(10_000),
        Some((27, 250)),
        "whale capped, not whole pool"
    );
    assert_eq!(
        q.allowance(MAX_STAKE_BPS + 1),
        None,
        ">100% is impossible, not clamped"
    );
    let mut prev = (0, 0);
    for bps in (0..=10_000).step_by(137) {
        let cur = q.allowance(bps).unwrap();
        assert!(cur.0 >= prev.0 && cur.1 >= prev.1, "monotonic at {bps}");
        prev = cur;
    }
    // Invalid policies are refused, not silently repaired.
    let mut queue = TpuQueue::new(config()).unwrap();
    assert!(
        queue
            .enable_stake_qos(StakeQosConfig {
                max_share_bps: 0,
                ..q
            })
            .is_err()
    );
    assert!(
        queue
            .enable_stake_qos(StakeQosConfig {
                max_share_bps: 10_001,
                ..q
            })
            .is_err()
    );
    assert!(
        queue
            .enable_stake_qos(StakeQosConfig {
                staked_pool_burst: 1_000_001,
                ..q
            })
            .is_err()
    );
    assert_eq!(queue.stake_qos(), None, "failed enable leaves QoS off");
    queue.enable_stake_qos(q).unwrap();
    assert_eq!(queue.stake_qos(), Some(q));
}

#[test]
fn staked_peer_outruns_unstaked_floor_but_global_still_bounds() {
    let mut queue = TpuQueue::new(config()).unwrap();
    queue.enable_stake_qos(qos()).unwrap();
    // Unstaked: floor of 2, then source-limited with no refill.
    assert!(accepted(queue.ingest_staked(
        "anon",
        &wire_tx(1),
        0,
        None,
        0,
        0
    )));
    assert!(accepted(queue.ingest_staked(
        "anon",
        &wire_tx(2),
        0,
        None,
        0,
        0
    )));
    assert!(matches!(
        queue.ingest_staked("anon", &wire_tx(3), 0, None, 0, 0),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            retry_after_ms: None
        }
    ));
    // 10%-stake peer: burst 12 at the same instant.
    for seed in 10..22 {
        assert!(
            accepted(queue.ingest_staked("validator", &wire_tx(seed), 0, None, 0, 1_000)),
            "seed {seed}"
        );
    }
    assert!(matches!(
        queue.ingest_staked("validator", &wire_tx(22), 0, None, 0, 1_000),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
    // Refills at its stake-weighted rate (100/s => 1 token per 10ms).
    assert!(accepted(queue.ingest_staked(
        "validator",
        &wire_tx(22),
        0,
        None,
        10,
        1_000
    )));

    // Stake never overrides the global bucket.
    let mut queue = TpuQueue::new(TpuConfig {
        global_burst: 1,
        global_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    queue.enable_stake_qos(qos()).unwrap();
    assert!(accepted(queue.ingest_staked(
        "whale",
        &wire_tx(1),
        0,
        None,
        0,
        10_000
    )));
    assert!(matches!(
        queue.ingest_staked("whale", &wire_tx(2), 0, None, 0, 10_000),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Global,
            ..
        }
    ));
}

#[test]
fn stake_downgrade_bites_immediately_upgrade_mints_no_burst() {
    let mut queue = TpuQueue::new(config()).unwrap();
    queue.enable_stake_qos(qos()).unwrap();
    // Spend the unstaked floor, then "gain stake": no instant tokens.
    assert!(accepted(queue.ingest_staked(
        "peer",
        &wire_tx(1),
        0,
        None,
        0,
        0
    )));
    assert!(accepted(queue.ingest_staked(
        "peer",
        &wire_tx(2),
        0,
        None,
        0,
        0
    )));
    assert!(
        matches!(
            queue.ingest_staked("peer", &wire_tx(3), 0, None, 0, 1_000),
            IngestOutcome::RateLimited { .. }
        ),
        "upgrade must not mint a burst"
    );
    assert!(
        accepted(queue.ingest_staked("peer", &wire_tx(3), 0, None, 10, 1_000)),
        "refill at new rate"
    );

    // Downgrade: held tokens are capped to the new allowance at once.
    let mut queue = TpuQueue::new(config()).unwrap();
    queue.enable_stake_qos(qos()).unwrap();
    assert!(accepted(queue.ingest_staked(
        "peer",
        &wire_tx(1),
        0,
        None,
        0,
        1_000
    ))); // 11 of 12 left
    assert!(accepted(queue.ingest_staked(
        "peer",
        &wire_tx(2),
        0,
        None,
        0,
        0
    ))); // capped to 2, spends 1
    assert!(accepted(queue.ingest_staked(
        "peer",
        &wire_tx(3),
        0,
        None,
        0,
        0
    )));
    assert!(
        matches!(
            queue.ingest_staked("peer", &wire_tx(4), 0, None, 0, 0),
            IngestOutcome::RateLimited { .. }
        ),
        "pre-downgrade allowance must not linger"
    );
}

#[test]
fn bad_stake_share_and_plain_ingest_semantics() {
    let mut queue = TpuQueue::new(config()).unwrap();
    queue.enable_stake_qos(qos()).unwrap();
    assert_eq!(
        queue.ingest_staked("peer", &wire_tx(1), 0, None, 0, MAX_STAKE_BPS + 1),
        IngestOutcome::Invalid(InvalidReason::BadStakeShare)
    );
    // Invalid consumed nothing: the same tx is still admissible.
    assert!(accepted(queue.ingest_staked(
        "peer",
        &wire_tx(1),
        0,
        None,
        0,
        0
    )));
    // Plain ingest of a new source gets the unstaked floor (2 total
    // across both paths for a fresh identity)...
    assert!(accepted(queue.ingest("fresh", &wire_tx(2), 0, None, 0)));
    assert!(accepted(queue.ingest("fresh", &wire_tx(3), 0, None, 0)));
    assert!(matches!(
        queue.ingest("fresh", &wire_tx(4), 0, None, 0),
        IngestOutcome::RateLimited { .. }
    ));
    // ...but plain ingest does not downgrade a known staked peer.
    for seed in 10..22 {
        assert!(accepted(queue.ingest_staked(
            "val",
            &wire_tx(seed),
            0,
            None,
            0,
            1_000
        )));
    }
    // Without QoS enabled the share is validated, legacy limits apply.
    let mut legacy = TpuQueue::new(TpuConfig {
        source_burst: 1,
        source_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    assert_eq!(
        legacy.ingest_staked("p", &wire_tx(1), 0, None, 0, 99_999),
        IngestOutcome::Invalid(InvalidReason::BadStakeShare)
    );
    assert!(accepted(legacy.ingest_staked(
        "p",
        &wire_tx(1),
        0,
        None,
        0,
        10_000
    )));
    assert!(
        matches!(
            legacy.ingest_staked("p", &wire_tx(2), 0, None, 0, 10_000),
            IngestOutcome::RateLimited { .. }
        ),
        "100% stake claim buys nothing when QoS is off"
    );
}

// ---------------------------------------------------------------------------
// Dedup bounds
// ---------------------------------------------------------------------------

#[test]
fn dedup_never_evicts_a_still_queued_transaction() {
    // Small dedup window; churn many drained txs past a queued one.
    let cfg = TpuConfig {
        queue_capacity: 4,
        dedup_capacity: 8,
        max_queued_per_source: 4,
        ..config()
    };
    let mut queue = TpuQueue::new(cfg).unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0))); // stays queued (low priority)
    for seed in 10..40u16 {
        assert!(accepted(queue.ingest("a", &wire_tx(seed), 10, None, 0)));
        let popped = queue.pop_next().unwrap();
        assert_ne!(popped.signature[0], 1, "queued tx must not drain first");
    }
    assert_eq!(queue.len(), 1);
    assert_eq!(
        queue.ingest("b", &wire_tx(1), 99, None, 0),
        IngestOutcome::Duplicate,
        "same wire must not enter as a second queued copy"
    );
    assert_eq!(queue.len(), 1);
}

#[test]
fn priority_eviction_churn_keeps_dedup_exact() {
    let cfg = TpuConfig {
        queue_capacity: 2,
        dedup_capacity: 4,
        source_burst: 10_000,
        ..config()
    };
    let mut queue = TpuQueue::new(cfg).unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 1, None, 0)));
    assert!(accepted(queue.ingest("a", &wire_tx(2), 2, None, 0)));
    // Each admission evicts the lowest priority; evicted txs may return.
    for seed in 3..300u16 {
        assert!(
            accepted(queue.ingest("a", &wire_tx(seed), seed as u64, None, 0)),
            "seed {seed}"
        );
        assert_eq!(queue.len(), 2);
    }
    let head = queue.peek_next().unwrap().clone();
    assert_eq!(
        queue.ingest("a", &head.wire, 0, None, 0),
        IngestOutcome::Duplicate,
        "queued head still deduped after churn"
    );
    assert!(queue.metrics().evicted_for_priority > 250);
}

// ---------------------------------------------------------------------------
// Requeue lease integrity + forwarding safety
// ---------------------------------------------------------------------------

#[test]
fn requeue_refuses_mutated_leases() {
    let mut queue = TpuQueue::new(config()).unwrap();
    assert!(accepted(queue.ingest(
        "peer",
        &wire_tx(1),
        5,
        Some(200),
        100
    )));
    let drained = queue.drain_batch(1);
    let original = drained[0].clone();

    let mut mutations = Vec::new();
    let mut m = original.clone();
    m.last_valid_block_height = Some(u64::MAX);
    mutations.push(m);
    let mut m = original.clone();
    m.priority = 1_000_000;
    mutations.push(m);
    let mut m = original.clone();
    m.source = "other".to_string();
    mutations.push(m);
    let mut m = original.clone();
    m.seq = 999;
    mutations.push(m);
    let mut m = original.clone();
    m.received_at_ms = 0;
    mutations.push(m);
    let mut m = original.clone();
    m.source = "x".repeat(10_000);
    mutations.push(m);
    for forged in mutations {
        assert_eq!(queue.requeue(vec![forged]), 0, "mutated lease refused");
        assert_eq!(queue.len(), 0);
    }
    assert_eq!(
        queue.requeue(vec![original.clone()]),
        1,
        "exact lease returns"
    );
    assert_eq!(
        queue.requeue(vec![original]),
        0,
        "already queued: no second copy"
    );
    assert_eq!(queue.len(), 1);
}

#[test]
fn requeue_batch_and_loop_bounds() {
    let cfg = TpuConfig {
        max_drain_batch: 2,
        ..config()
    };
    let mut queue = TpuQueue::new(cfg).unwrap();
    for seed in 1..=3 {
        assert!(accepted(queue.ingest("a", &wire_tx(seed), 0, None, 0)));
    }
    let mut batch = queue.drain_batch(2);
    batch.push(queue.pop_next().unwrap());
    assert_eq!(
        queue.requeue(batch),
        2,
        "only one drain batch may return at once"
    );

    // Drain/requeue loop is capped per transaction.
    let mut queue = TpuQueue::new(config()).unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    for _ in 0..MAX_REQUEUES_PER_TX {
        let drained = queue.drain_batch(1);
        assert_eq!(queue.requeue(drained), 1);
    }
    let drained = queue.drain_batch(1);
    assert_eq!(queue.requeue(drained), 0, "lease exhausted");
}

fn ctx(next: Option<NextLeader>) -> LeaderContext {
    LeaderContext {
        current_slot: 100,
        current_block_height: 90,
        my_next_leader_slot: None,
        next_leader: next,
    }
}

#[test]
fn forwarding_never_targets_zero_or_self() {
    let zero = NextLeader {
        slot: 101,
        peer_id: [0u8; 32],
        tpu_endpoint_known: true,
    };
    assert_eq!(
        decide_forward(2, &ctx(Some(zero)), None),
        ForwardDecision::Hold {
            reason: HoldReason::LeaderEndpointUnknown { leader_slot: 101 }
        }
    );
    let me = [9u8; 32];
    let self_next = NextLeader {
        slot: 101,
        peer_id: me,
        tpu_endpoint_known: true,
    };
    assert_eq!(
        decide_forward_checked(2, &ctx(Some(self_next)), None, me),
        ForwardDecision::Hold {
            reason: HoldReason::WaitingForLocalLeader { leader_slot: 101 }
        },
        "schedule naming us next must not forward to ourselves"
    );
    let self_now = NextLeader {
        slot: 100,
        peer_id: me,
        tpu_endpoint_known: true,
    };
    assert_eq!(
        decide_forward_checked(2, &ctx(Some(self_now)), None, me),
        ForwardDecision::ExecuteLocally { leader_slot: 100 }
    );
    // Queue level: checked drain to self hands out nothing; to a
    // real next leader it drains, expiring stale entries first.
    let mut queue = TpuQueue::new(config()).unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 10, Some(200), 0)));
    assert!(accepted(queue.ingest("a", &wire_tx(2), 1, Some(89), 0))); // expired at height 90
    let held = queue.drain_for_forward_checked(&ctx(Some(self_next)), 8, me);
    assert!(held.txs.is_empty());
    assert_eq!(
        held.expired.len(),
        1,
        "non-head expired tx evicted before decision"
    );
    let other = NextLeader {
        slot: 101,
        peer_id: [3u8; 32],
        tpu_endpoint_known: true,
    };
    let sent = queue.drain_for_forward_checked(&ctx(Some(other)), 8, me);
    assert_eq!(
        sent.decision,
        ForwardDecision::Forward {
            peer_id: [3u8; 32],
            leader_slot: 101
        }
    );
    assert_eq!(sent.txs.len(), 1);
}

// ---------------------------------------------------------------------------
// Wire bounds + source identity + metrics invariant
// ---------------------------------------------------------------------------

#[test]
fn wire_account_ceiling_and_lookup_uniqueness() {
    // 65 static keys exceeds the canonical account-lock ceiling.
    let mut wire = vec![1u8];
    wire.extend_from_slice(&[1u8; 64]);
    wire.extend_from_slice(&[1, 0, 0]);
    wire.push(65);
    for i in 0..65u8 {
        let mut key = [0u8; 32];
        key[0] = i;
        key[1] = 9;
        wire.extend_from_slice(&key);
    }
    wire.extend_from_slice(&[7u8; 32]);
    wire.extend_from_slice(&[1, 1, 1, 0, 0]);
    assert!(validate_wire_tx(&wire).is_err(), "65 accounts rejected");

    // v0 with a lookup loading index 5 writable and readonly: reject.
    let v0 = |writable: &[u8], readonly: &[u8]| {
        let mut w = vec![1u8];
        w.extend_from_slice(&[2u8; 64]);
        w.push(0x80); // v0
        w.extend_from_slice(&[1, 0, 1]);
        w.push(2);
        w.extend_from_slice(&[1u8; 32]);
        w.extend_from_slice(&[2u8; 32]);
        w.extend_from_slice(&[7u8; 32]);
        w.extend_from_slice(&[1, 1, 2, 0, 2, 0]); // ix program 1 (static), accts 0,2(loaded)
        w.push(1); // one lookup
        w.extend_from_slice(&[8u8; 32]);
        w.push(writable.len() as u8);
        w.extend_from_slice(writable);
        w.push(readonly.len() as u8);
        w.extend_from_slice(readonly);
        w
    };
    assert!(
        validate_wire_tx(&v0(&[5], &[6])).is_ok(),
        "disjoint lookup indices valid"
    );
    assert!(
        validate_wire_tx(&v0(&[5], &[5])).is_err(),
        "writable/readonly overlap rejected"
    );
    assert!(
        validate_wire_tx(&v0(&[5, 5], &[])).is_err(),
        "duplicate index rejected"
    );
}

#[test]
fn source_identity_bounds_and_metrics_invariant() {
    let cfg = TpuConfig {
        max_queued_per_source: 1,
        ..config()
    };
    let mut queue = TpuQueue::new(cfg).unwrap();
    assert_eq!(
        queue.ingest("peer\ninjected", &wire_tx(1), 0, None, 0),
        IngestOutcome::Invalid(InvalidReason::BadSourceId)
    );
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    assert_eq!(
        queue.ingest("a", &wire_tx(2), 0, None, 0),
        IngestOutcome::SourceQueueFull
    );
    assert_eq!(
        queue.ingest("b", &wire_tx(1), 0, None, 0),
        IngestOutcome::Duplicate
    );
    let m = queue.metrics();
    assert_eq!(
        m.attempts,
        m.accepted + m.duplicates + m.rate_limited + m.queue_full + m.source_queue_full + m.invalid,
        "every attempt counted exactly once"
    );
}
