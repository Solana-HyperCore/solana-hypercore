#![allow(dead_code)]
//! Track TPU-15: QoS / admission / DoS hardening for
//! `src/tpu_service.rs` — staked global reserve, source-table
//! Sybil resistance, active-source eviction safety, policy-change
//! bite, index-exact queue/dedup behavior under churn, and bounded
//! requeue lease validation. Included by path so the module is
//! tested standalone; no socket, QUIC, peer, keys, or funds.

#[path = "../src/tpu_service.rs"]
mod tpu_service;

use tpu_service::{IngestOutcome, QueuedTx, RateLimitScope, StakeQosConfig, TpuConfig, TpuQueue};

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

fn qos_floor(unstaked_burst: u64) -> StakeQosConfig {
    StakeQosConfig {
        unstaked_burst,
        unstaked_rate_per_sec: 0,
        staked_pool_burst: 10_000,
        staked_pool_rate_per_sec: 10_000,
        max_share_bps: 2_500,
    }
}

// ---------------------------------------------------------------------------
// Staked global reserve: unstaked Sybils cannot starve staked peers.
// ---------------------------------------------------------------------------

#[test]
fn unstaked_ingress_cannot_drain_staked_global_reserve() {
    let mut queue = TpuQueue::new(TpuConfig {
        global_burst: 100,
        global_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    queue.enable_stake_qos(qos_floor(1_000)).unwrap();

    // Unstaked flood spends 75 of 100 global tokens, then hits the
    // reserve wall even though its own floor bucket is nearly full.
    for seed in 0..75 {
        assert!(
            accepted(queue.ingest_staked("anon", &wire_tx(seed), 0, None, 0, 0)),
            "seed {seed}"
        );
    }
    assert_eq!(
        queue.ingest_staked("anon", &wire_tx(75), 0, None, 0, 0),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Global,
            retry_after_ms: None,
        },
        "last quarter of global burst is staked-only"
    );
    // A staked peer can still spend the reserve, to empty.
    for seed in 100..125 {
        assert!(
            accepted(queue.ingest_staked("validator", &wire_tx(seed), 0, None, 0, 1_000)),
            "seed {seed}"
        );
    }
    assert!(matches!(
        queue.ingest_staked("validator", &wire_tx(125), 0, None, 0, 1_000),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Global,
            ..
        }
    ));
    assert_eq!(queue.metrics().accepted, 100);
}

#[test]
fn plain_ingest_is_unstaked_for_reserve_and_small_bursts_still_admit() {
    // Burst 4: reserve is 1 token; plain ingest gets 3, staked 1.
    let mut queue = TpuQueue::new(TpuConfig {
        global_burst: 4,
        global_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    queue.enable_stake_qos(qos_floor(1_000)).unwrap();
    for seed in 0..3 {
        assert!(accepted(queue.ingest("anon", &wire_tx(seed), 0, None, 0)));
    }
    assert!(matches!(
        queue.ingest("anon", &wire_tx(3), 0, None, 0),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Global,
            ..
        }
    ));
    assert!(accepted(queue.ingest_staked(
        "validator",
        &wire_tx(4),
        0,
        None,
        0,
        500
    )));

    // Burst 1: the reserve is capped away so unstaked admission at
    // a full bucket is never impossible.
    let mut queue = TpuQueue::new(TpuConfig {
        global_burst: 1,
        global_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    queue.enable_stake_qos(qos_floor(1_000)).unwrap();
    assert!(accepted(queue.ingest("anon", &wire_tx(1), 0, None, 0)));
}

#[test]
fn reserve_retry_after_reflects_reserve_threshold() {
    let mut queue = TpuQueue::new(TpuConfig {
        global_burst: 100,
        global_rate_per_sec: 100, // 100 milli-tokens per ms
        ..config()
    })
    .unwrap();
    queue.enable_stake_qos(qos_floor(1_000)).unwrap();
    for seed in 0..75 {
        assert!(accepted(queue.ingest_staked(
            "anon",
            &wire_tx(seed),
            0,
            None,
            0,
            0
        )));
    }
    // 25 tokens held, unstaked threshold is 26: 1 token of refill
    // at 100/s is 10ms.
    assert_eq!(
        queue.ingest_staked("anon", &wire_tx(75), 0, None, 0, 0),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Global,
            retry_after_ms: Some(10),
        }
    );
    assert!(accepted(queue.ingest_staked(
        "anon",
        &wire_tx(75),
        0,
        None,
        10,
        0
    )));
}

#[test]
fn no_reserve_without_qos_and_no_privilege_from_unenabled_stake_claim() {
    let mut queue = TpuQueue::new(TpuConfig {
        global_burst: 4,
        global_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    for seed in 0..4 {
        assert!(accepted(queue.ingest("anon", &wire_tx(seed), 0, None, 0)));
    }
    assert!(matches!(
        queue.ingest_staked("whale-claim", &wire_tx(4), 0, None, 0, 10_000),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Global,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// Source-table Sybil resistance.
// ---------------------------------------------------------------------------

#[test]
fn zero_floor_unstaked_sybils_never_fill_source_table() {
    let mut queue = TpuQueue::new(TpuConfig {
        max_sources: 4,
        ..config()
    })
    .unwrap();
    queue.enable_stake_qos(qos_floor(0)).unwrap(); // staked-only
    for i in 0..20 {
        let source = format!("sybil-{i}");
        assert!(matches!(
            queue.ingest_staked(&source, &wire_tx(i), 0, None, 0, 0),
            IngestOutcome::RateLimited {
                scope: RateLimitScope::Source,
                ..
            }
        ));
        assert!(matches!(
            queue.ingest(&source, &wire_tx(100 + i), 0, None, 0),
            IngestOutcome::RateLimited {
                scope: RateLimitScope::Source,
                ..
            }
        ));
    }
    assert_eq!(queue.tracked_sources(), 0, "refused Sybils hold no slot");
    // A legitimate staked peer is admitted immediately after.
    assert!(accepted(queue.ingest_staked(
        "validator",
        &wire_tx(999),
        0,
        None,
        0,
        1_000
    )));
    assert_eq!(queue.tracked_sources(), 1);
}

#[test]
fn staked_zero_rounded_allowance_is_tracked_so_upgrade_mints_nothing() {
    let mut queue = TpuQueue::new(config()).unwrap();
    queue
        .enable_stake_qos(StakeQosConfig {
            unstaked_burst: 0,
            unstaked_rate_per_sec: 0,
            staked_pool_burst: 100,
            staked_pool_rate_per_sec: 10_000,
            max_share_bps: 2_500,
        })
        .unwrap();
    // 1bp of a 100-burst pool rounds to a 0 burst: refused, but
    // tracked (this identity does hold stake).
    assert!(matches!(
        queue.ingest_staked("peer", &wire_tx(1), 0, None, 0, 1),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
    assert_eq!(queue.tracked_sources(), 1);
    // Upgrade to 25% (burst 25, rate 2_500/s) mints no instant
    // token; refill earns the first token within 1ms.
    assert!(matches!(
        queue.ingest_staked("peer", &wire_tx(1), 0, None, 0, 2_500),
        IngestOutcome::RateLimited { .. }
    ));
    assert!(accepted(queue.ingest_staked(
        "peer",
        &wire_tx(1),
        0,
        None,
        1,
        2_500
    )));
}

#[test]
fn actively_attempting_source_is_not_evicted_or_reset() {
    let mut queue = TpuQueue::new(TpuConfig {
        max_sources: 2,
        source_burst: 1,
        source_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    assert!(accepted(queue.ingest("b", &wire_tx(2), 0, None, 1)));
    // "a" keeps attempting while rate-limited: its idle clock
    // refreshes, so at t=61_002 the idle victim is "b", not "a".
    for t in [30_000, 59_000] {
        assert!(matches!(
            queue.ingest("a", &wire_tx(3), 0, None, t),
            IngestOutcome::RateLimited {
                scope: RateLimitScope::Source,
                ..
            }
        ));
    }
    assert!(accepted(queue.ingest("c", &wire_tx(4), 0, None, 61_002)));
    assert_eq!(queue.metrics().sources_evicted, 1);
    // "a" was not reset: its spent bucket still refuses.
    assert!(matches!(
        queue.ingest("a", &wire_tx(3), 0, None, 61_003),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
    assert_eq!(queue.tracked_sources(), 2);
}

#[test]
fn source_table_idle_eviction_is_exact() {
    let mut queue = TpuQueue::new(TpuConfig {
        max_sources: 3,
        source_burst: 10,
        source_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    assert!(accepted(queue.ingest("b", &wire_tx(2), 0, None, 10)));
    assert!(accepted(queue.ingest("c", &wire_tx(3), 0, None, 20)));
    // Table full, nobody idle: new source refused, nothing evicted.
    assert!(matches!(
        queue.ingest("d", &wire_tx(4), 0, None, 30),
        IngestOutcome::RateLimited { .. }
    ));
    assert_eq!(queue.metrics().sources_evicted, 0);
    // Refresh "a"; then "b" is idlest and is the victim for "d".
    assert!(accepted(queue.ingest("a", &wire_tx(5), 0, None, 40_000)));
    assert!(accepted(queue.ingest("d", &wire_tx(4), 0, None, 61_001)));
    assert_eq!(queue.metrics().sources_evicted, 1);
    // "c" is now idlest and idle: "b" returns by evicting it.
    assert!(accepted(queue.ingest("b", &wire_tx(6), 0, None, 61_002)));
    assert_eq!(queue.metrics().sources_evicted, 2);
    // Nobody idle now: "c" cannot return.
    assert!(matches!(
        queue.ingest("c", &wire_tx(7), 0, None, 61_003),
        IngestOutcome::RateLimited { .. }
    ));
    assert_eq!(queue.tracked_sources(), 3);
}

// ---------------------------------------------------------------------------
// Policy change bites immediately; identical re-enable is a no-op.
// ---------------------------------------------------------------------------

#[test]
fn qos_policy_change_caps_existing_buckets_same_policy_noop() {
    let mut queue = TpuQueue::new(TpuConfig {
        source_burst: 100,
        source_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("peer", &wire_tx(1), 0, None, 0)));
    // Enabling QoS caps the legacy 99-token remainder to the floor.
    let qos = StakeQosConfig {
        unstaked_burst: 2,
        unstaked_rate_per_sec: 0,
        staked_pool_burst: 1_000,
        staked_pool_rate_per_sec: 0,
        max_share_bps: 2_500,
    };
    queue.enable_stake_qos(qos).unwrap();
    assert!(accepted(queue.ingest("peer", &wire_tx(2), 0, None, 0)));
    assert!(accepted(queue.ingest("peer", &wire_tx(3), 0, None, 0)));
    assert!(matches!(
        queue.ingest("peer", &wire_tx(4), 0, None, 0),
        IngestOutcome::RateLimited { .. }
    ));
    // A staked peer builds a large bucket; re-enabling the
    // identical policy must not cap it.
    for seed in 10..20 {
        assert!(accepted(queue.ingest_staked(
            "val",
            &wire_tx(seed),
            0,
            None,
            0,
            1_000
        )));
    }
    queue.enable_stake_qos(qos).unwrap();
    for seed in 20..30 {
        assert!(
            accepted(queue.ingest_staked("val", &wire_tx(seed), 0, None, 0, 1_000)),
            "seed {seed}: identical re-enable capped a live bucket"
        );
    }
    // A changed, tighter policy caps everyone to the new floor at
    // once, and the next stake report mints nothing back.
    queue
        .enable_stake_qos(StakeQosConfig {
            unstaked_burst: 0,
            ..qos
        })
        .unwrap();
    assert!(matches!(
        queue.ingest("val", &wire_tx(30), 0, None, 0),
        IngestOutcome::RateLimited { .. }
    ));
    assert!(matches!(
        queue.ingest_staked("val", &wire_tx(30), 0, None, 0, 1_000),
        IngestOutcome::RateLimited { .. }
    ));
}

// ---------------------------------------------------------------------------
// Queue-order / dedup index exactness under churn.
// ---------------------------------------------------------------------------

#[test]
fn full_queue_eviction_and_drain_order_exact() {
    let mut queue = TpuQueue::new(TpuConfig {
        queue_capacity: 8,
        dedup_capacity: 64,
        max_queued_per_source: 8,
        ..config()
    })
    .unwrap();
    let priorities = [5u64, 1, 5, 1, 3, 1, 5, 3];
    for (i, priority) in priorities.iter().enumerate() {
        assert!(accepted(queue.ingest(
            "a",
            &wire_tx(i as u32 + 1),
            *priority,
            None,
            0
        )));
    }
    assert_eq!(queue.peek_next().map(|tx| tx.seq), Some(1));
    // Equal-or-lower than the lowest queued priority: refused.
    assert_eq!(
        queue.ingest("b", &wire_tx(90), 1, None, 0),
        IngestOutcome::QueueFull
    );
    assert_eq!(
        queue.ingest("b", &wire_tx(91), 0, None, 0),
        IngestOutcome::QueueFull
    );
    // Strictly higher evicts the newest lowest-priority entry
    // (seq 6), protecting older equal-priority entries. Source
    // "a" is at its queued cap (8) but the victim is its own
    // entry, so its share does not grow and replacement is
    // allowed.
    assert!(accepted(queue.ingest("a", &wire_tx(9), 2, None, 0)));
    assert_eq!(queue.metrics().evicted_for_priority, 1);
    let drained: Vec<u64> = queue.drain_batch(8).iter().map(|tx| tx.seq).collect();
    assert_eq!(drained, vec![1, 3, 7, 5, 8, 9, 2, 4]);
    // The evicted transaction's dedup credit was returned.
    assert!(accepted(queue.ingest("a", &wire_tx(6), 1, None, 0)));
}

#[test]
fn churn_keeps_metrics_equation_and_drain_sorted() {
    let mut queue = TpuQueue::new(TpuConfig {
        queue_capacity: 16,
        dedup_capacity: 64,
        max_queued_per_source: 16,
        max_drain_batch: 16,
        ..config()
    })
    .unwrap();
    let mut seed = 0u32;
    for i in 0..600u64 {
        seed += 1;
        let source = format!("s{}", i % 5);
        let _ = queue.ingest(&source, &wire_tx(seed), i % 7, Some(1_000 + i), i);
        if i % 3 == 0 {
            let _ = queue.pop_next();
        }
        if i % 11 == 0 {
            let _ = queue.drain_batch(3);
        }
        if i % 13 == 0 {
            let _ = queue.expire(i);
        }
        assert!(queue.len() <= 16);
    }
    let m = queue.metrics();
    assert_eq!(
        m.attempts,
        m.accepted + m.duplicates + m.rate_limited + m.queue_full + m.source_queue_full + m.invalid,
        "exactly one outcome counter per attempt"
    );
    let drained = queue.drain_batch(16);
    for pair in drained.windows(2) {
        assert!(
            pair[0].priority > pair[1].priority
                || (pair[0].priority == pair[1].priority && pair[0].seq < pair[1].seq),
            "drain order violated: {:?} before {:?}",
            (pair[0].priority, pair[0].seq),
            (pair[1].priority, pair[1].seq)
        );
    }
    assert!(queue.is_empty());
    assert_eq!(queue.peek_next(), None);
}

#[test]
fn dedup_evicts_oldest_nonqueued_and_protects_queued() {
    let mut queue = TpuQueue::new(TpuConfig {
        queue_capacity: 4,
        dedup_capacity: 8,
        max_queued_per_source: 4,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    for seed in 10..40 {
        assert!(accepted(queue.ingest("a", &wire_tx(seed), 10, None, 0)));
        let popped = queue.pop_next().unwrap();
        assert_eq!(popped.priority, 10);
    }
    // Still-queued seed 1 is duplicate-protected; long-drained
    // seed 10 fell out of the window and may be admitted again.
    assert_eq!(
        queue.ingest("b", &wire_tx(1), 99, None, 0),
        IngestOutcome::Duplicate
    );
    let sig10 = tpu_service::validate_wire_tx(&wire_tx(10)).unwrap();
    assert!(!queue.seen_signature(&sig10));
    assert!(accepted(queue.ingest("a", &wire_tx(10), 10, None, 0)));
    assert_eq!(queue.pop_next().unwrap().priority, 10);
    // Expiry keeps dedup credit and index sync.
    assert!(accepted(queue.ingest("a", &wire_tx(50), 5, Some(10), 0)));
    assert!(accepted(queue.ingest("a", &wire_tx(51), 5, Some(100), 0)));
    let expired = queue.expire(11);
    assert_eq!(expired.len(), 1);
    assert_eq!(
        queue.ingest("a", &wire_tx(50), 5, Some(10), 0),
        IngestOutcome::Duplicate
    );
    assert_eq!(queue.peek_next().map(|tx| tx.priority), Some(5));
}

// ---------------------------------------------------------------------------
// Requeue lease bounds.
// ---------------------------------------------------------------------------

#[test]
fn requeue_refuses_oversized_forged_lease_and_keeps_indexes_exact() {
    let mut queue = TpuQueue::new(TpuConfig {
        queue_capacity: 2,
        dedup_capacity: 8,
        max_queued_per_source: 2,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 1, None, 0)));
    assert!(accepted(queue.ingest("a", &wire_tx(2), 5, None, 0)));
    let head = queue.pop_next().unwrap();
    assert_eq!(head.priority, 5);

    // Forged leases with oversized fields are refused before any
    // hashing of the oversized input.
    let mut forged: QueuedTx = head.clone();
    forged.wire = vec![0u8; 1_000_000];
    assert_eq!(queue.requeue(vec![forged]), 0);
    let mut forged: QueuedTx = head.clone();
    forged.source = "x".repeat(100_000);
    assert_eq!(queue.requeue(vec![forged]), 0);
    let mut forged: QueuedTx = head.clone();
    forged.priority += 1;
    assert_eq!(queue.requeue(vec![forged]), 0);

    // The genuine lease returns, exactly once.
    assert_eq!(queue.requeue(vec![head.clone()]), 1);
    assert_eq!(queue.requeue(vec![head]), 0, "already queued");
    assert_eq!(queue.len(), 2);
    // Queue-order index knows the requeued head and the low tail:
    // a priority-2 admission evicts the priority-1 entry.
    assert!(accepted(queue.ingest("a", &wire_tx(3), 2, None, 0)));
    let drained: Vec<u64> = queue.drain_batch(2).iter().map(|tx| tx.priority).collect();
    assert_eq!(drained, vec![5, 2]);
}

#[test]
fn source_at_cap_may_replace_own_lowest_but_not_evict_others() {
    let mut queue = TpuQueue::new(TpuConfig {
        queue_capacity: 2,
        dedup_capacity: 8,
        max_queued_per_source: 1,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 1, None, 0)));
    assert!(accepted(queue.ingest("b", &wire_tx(2), 1, None, 0)));
    // Queue full; eviction victim is the newest lowest entry
    // ("b", seq 2). "a" is at its cap and the victim is not its
    // own, so the fairness cap still refuses it.
    assert_eq!(
        queue.ingest("a", &wire_tx(3), 5, None, 0),
        IngestOutcome::SourceQueueFull
    );
    // "b" replacing its own entry is allowed; share stays 1 each.
    assert!(accepted(queue.ingest("b", &wire_tx(3), 5, None, 0)));
    assert_eq!(queue.len(), 2);
    let drained: Vec<(u64, String)> = queue
        .drain_batch(2)
        .iter()
        .map(|tx| (tx.priority, tx.source.clone()))
        .collect();
    assert_eq!(drained, vec![(5, "b".to_string()), (1, "a".to_string())]);
}
