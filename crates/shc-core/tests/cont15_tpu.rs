#![allow(dead_code)]
//! Cont-15: TPU QoS / admission / security hardening for
//! `src/tpu_service.rs` — stake-aware source-table admission
//! (active unstaked Sybils must not lock a staked peer out of the
//! bounded source table forever), active-source idle-clock refresh
//! on every rejection path (no eviction-and-bucket-reset reward),
//! self-forward guard completeness, stale-own-slot forwarding, and
//! incoherent stake-QoS config rejection. Included by path so the
//! module is tested standalone; no socket, QUIC, peer, keys, funds.

#[path = "../src/tpu_service.rs"]
mod tpu_service;

use tpu_service::{
    ForwardDecision, HoldReason, IngestOutcome, LeaderContext, NextLeader, RateLimitScope,
    StakeQosConfig, TpuConfig, TpuQueue, decide_forward, decide_forward_checked,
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

fn qos(unstaked_burst: u64) -> StakeQosConfig {
    StakeQosConfig {
        unstaked_burst,
        unstaked_rate_per_sec: 0,
        staked_pool_burst: 10_000,
        staked_pool_rate_per_sec: 0,
        max_share_bps: 2_500,
    }
}

// ---------------------------------------------------------------------------
// Stake-aware source-table admission.
// ---------------------------------------------------------------------------

#[test]
fn staked_peer_preempts_active_unstaked_source_table_sybils() {
    let mut queue = TpuQueue::new(TpuConfig {
        max_sources: 2,
        ..config()
    })
    .unwrap();
    queue.enable_stake_qos(qos(1)).unwrap();
    // Two unstaked identities fill the table and stay active
    // (rate-limited attempts refresh their idle clocks), so idle
    // eviction can never make room.
    assert!(accepted(queue.ingest("sybil-a", &wire_tx(1), 0, None, 0)));
    assert!(accepted(queue.ingest("sybil-b", &wire_tx(2), 0, None, 0)));
    assert!(matches!(
        queue.ingest("sybil-b", &wire_tx(3), 0, None, 1_000),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
    // A staked peer is admitted anyway: it preempts the idlest
    // unstaked slot instead of being locked out indefinitely.
    assert!(accepted(queue.ingest_staked(
        "validator",
        &wire_tx(4),
        0,
        None,
        2_000,
        1_000
    )));
    assert_eq!(queue.tracked_sources(), 2);
    assert_eq!(queue.metrics().sources_evicted, 1);
    // The surviving Sybil kept its (spent) bucket: no reset.
    assert!(matches!(
        queue.ingest("sybil-b", &wire_tx(3), 0, None, 2_001),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
    // The preempted Sybil cannot preempt anyone back: unstaked
    // ingress still needs an idle victim.
    assert_eq!(
        queue.ingest("sybil-a", &wire_tx(5), 0, None, 2_002),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            retry_after_ms: None,
        }
    );
    assert_eq!(queue.metrics().sources_evicted, 1);
}

#[test]
fn staked_peer_cannot_preempt_protected_or_with_zero_allowance() {
    let mut queue = TpuQueue::new(TpuConfig {
        max_sources: 2,
        ..config()
    })
    .unwrap();
    queue
        .enable_stake_qos(StakeQosConfig {
            unstaked_burst: 0,
            unstaked_rate_per_sec: 0,
            staked_pool_burst: 100,
            staked_pool_rate_per_sec: 10_000,
            max_share_bps: 2_500,
        })
        .unwrap();
    // Two genuinely staked peers (burst 10 each) fill the table.
    assert!(accepted(queue.ingest_staked(
        "val-1",
        &wire_tx(1),
        0,
        None,
        0,
        1_000
    )));
    assert!(accepted(queue.ingest_staked(
        "val-2",
        &wire_tx(2),
        0,
        None,
        0,
        1_000
    )));
    // A third staked peer cannot preempt protected peers.
    assert!(matches!(
        queue.ingest_staked("val-3", &wire_tx(3), 0, None, 1_000, 1_000),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
    // A 1bp peer whose allowance rounds to a zero burst holds no
    // QoS to protect and cannot preempt either (and takes no slot
    // while the table is full of active peers).
    assert!(matches!(
        queue.ingest_staked("tiny", &wire_tx(4), 0, None, 1_000, 1),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
    assert_eq!(queue.tracked_sources(), 2);
    assert_eq!(queue.metrics().sources_evicted, 0);
    // Once val-1 reports a stake downgrade to zero it loses
    // protection, and val-3 may preempt its slot.
    assert!(matches!(
        queue.ingest_staked("val-1", &wire_tx(5), 0, None, 2_000, 0),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
    assert!(accepted(queue.ingest_staked(
        "val-3",
        &wire_tx(3),
        0,
        None,
        2_001,
        1_000
    )));
    assert_eq!(queue.metrics().sources_evicted, 1);
    assert_eq!(queue.tracked_sources(), 2);
}

#[test]
fn idle_eviction_prefers_unprotected_over_protected() {
    let mut queue = TpuQueue::new(TpuConfig {
        max_sources: 2,
        ..config()
    })
    .unwrap();
    queue.enable_stake_qos(qos(1)).unwrap();
    // The protected peer is the idlest overall; the unstaked peer
    // is merely idle. Idle eviction must take the unstaked slot.
    assert!(accepted(queue.ingest_staked(
        "validator",
        &wire_tx(1),
        0,
        None,
        0,
        1_000
    )));
    assert!(accepted(queue.ingest("anon", &wire_tx(2), 0, None, 1_000)));
    assert!(accepted(queue.ingest(
        "anon-2",
        &wire_tx(3),
        0,
        None,
        62_000
    )));
    assert_eq!(queue.metrics().sources_evicted, 1);
    // The validator was never evicted: its next admission needs
    // no further eviction (a returning validator would have had
    // to preempt anon-2, moving the counter again).
    assert!(accepted(queue.ingest_staked(
        "validator",
        &wire_tx(4),
        0,
        None,
        62_001,
        1_000
    )));
    assert_eq!(queue.metrics().sources_evicted, 1);
}

#[test]
fn policy_change_resets_source_table_protection_until_stake_report() {
    let mut queue = TpuQueue::new(TpuConfig {
        max_sources: 2,
        ..config()
    })
    .unwrap();
    queue.enable_stake_qos(qos(1)).unwrap();
    assert!(accepted(queue.ingest_staked(
        "val-1",
        &wire_tx(1),
        0,
        None,
        0,
        1_000
    )));
    assert!(accepted(queue.ingest("anon", &wire_tx(2), 0, None, 1)));
    // A changed policy caps every bucket to the floor; protection
    // earned under the old policy must not survive it, so a peer
    // reporting stake under the new policy may preempt the idlest
    // (formerly protected) slot.
    queue.enable_stake_qos(qos(2)).unwrap();
    assert!(accepted(queue.ingest_staked(
        "val-2",
        &wire_tx(3),
        0,
        None,
        2,
        1_000
    )));
    assert_eq!(queue.metrics().sources_evicted, 1);
    assert_eq!(queue.tracked_sources(), 2);
}

// ---------------------------------------------------------------------------
// Active sources are never evicted (and bucket-reset) under any
// rejection path, not only rate limiting.
// ---------------------------------------------------------------------------

#[test]
fn queue_full_attempts_refresh_active_source() {
    let mut queue = TpuQueue::new(TpuConfig {
        queue_capacity: 2,
        dedup_capacity: 16,
        max_sources: 2,
        source_burst: 1,
        source_rate_per_sec: 0,
        max_queued_per_source: 2,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 1, None, 0)));
    assert!(accepted(queue.ingest("b", &wire_tx(2), 1, None, 1)));
    // "a" keeps attempting against the full queue. Those attempts
    // never reach the rate stage, but "a" is still active: it
    // must not become the idle-eviction victim whose spent
    // bucket then resets.
    for t in [30_000, 59_000] {
        assert_eq!(
            queue.ingest("a", &wire_tx(3), 1, None, t),
            IngestOutcome::QueueFull
        );
    }
    // "c" (higher priority, so it reaches the rate stage) evicts
    // the genuinely idle "b" from the source table.
    assert!(accepted(queue.ingest("c", &wire_tx(4), 5, None, 61_002)));
    assert_eq!(queue.metrics().sources_evicted, 1);
    // "a" was not reset: its spent burst still refuses even a
    // priority-eviction admission.
    assert!(matches!(
        queue.ingest("a", &wire_tx(3), 5, None, 61_003),
        IngestOutcome::RateLimited {
            scope: RateLimitScope::Source,
            ..
        }
    ));
}

#[test]
fn duplicate_and_invalid_attempts_refresh_active_source() {
    let mut queue = TpuQueue::new(TpuConfig {
        max_sources: 2,
        source_burst: 1,
        source_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    assert!(accepted(queue.ingest("b", &wire_tx(2), 0, None, 1)));
    // Replay and garbage from "a" are still activity from an
    // authenticated source; rewarding them with eviction plus a
    // fresh bucket would pay for flooding.
    assert_eq!(
        queue.ingest("a", &wire_tx(1), 0, None, 30_000),
        IngestOutcome::Duplicate
    );
    assert!(matches!(
        queue.ingest("a", &[0u8], 0, None, 59_000),
        IngestOutcome::Invalid(_)
    ));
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
// Forward-decision safety.
// ---------------------------------------------------------------------------

fn ctx(current_slot: u64, mine: Option<u64>, next: Option<NextLeader>) -> LeaderContext {
    LeaderContext {
        current_slot,
        current_block_height: 90,
        my_next_leader_slot: mine,
        next_leader: next,
    }
}

fn leader(slot: u64, peer_id: [u8; 32]) -> Option<NextLeader> {
    Some(NextLeader {
        slot,
        peer_id,
        tpu_endpoint_known: true,
    })
}

#[test]
fn self_forward_guard_covers_later_and_stale_own_slot() {
    let own = [9u8; 32];
    // The schedule names this node as next leader at 101 while
    // the caller's own-slot view says 104 (or a stale 99): the
    // decision must hold for the local window, never forward
    // transactions to this node's own peer id.
    for mine in [Some(104), Some(99), None] {
        assert_eq!(
            decide_forward_checked(2, &ctx(100, mine, leader(101, own)), None, own),
            ForwardDecision::Hold {
                reason: HoldReason::WaitingForLocalLeader { leader_slot: 101 }
            },
            "mine={mine:?}"
        );
    }
    // Self as leader in the current slot executes locally even
    // when the own-slot view points further out.
    assert_eq!(
        decide_forward_checked(2, &ctx(100, Some(104), leader(100, own)), None, own),
        ForwardDecision::ExecuteLocally { leader_slot: 100 }
    );
    // End to end: drain_for_forward_checked hands nothing out
    // for a self-forward.
    let mut queue = TpuQueue::new(config()).unwrap();
    assert!(accepted(queue.ingest("a", &wire_tx(1), 0, None, 0)));
    let drain = queue.drain_for_forward_checked(&ctx(100, Some(104), leader(101, own)), 8, own);
    assert_eq!(
        drain.decision,
        ForwardDecision::Hold {
            reason: HoldReason::WaitingForLocalLeader { leader_slot: 101 }
        }
    );
    assert!(drain.txs.is_empty());
    assert_eq!(queue.len(), 1);
}

#[test]
fn stale_own_slot_does_not_block_forward_to_valid_next_leader() {
    let other = [42u8; 32];
    // Our recorded leader slot already passed, but a valid next
    // leader is known: forward to them instead of holding on
    // the stale own-slot entry forever.
    assert_eq!(
        decide_forward(2, &ctx(100, Some(99), leader(102, other)), None),
        ForwardDecision::Forward {
            peer_id: other,
            leader_slot: 102
        }
    );
    // With no valid next leader, the stale schedule still holds.
    assert_eq!(
        decide_forward(2, &ctx(100, Some(99), None), None),
        ForwardDecision::Hold {
            reason: HoldReason::StaleSchedule {
                leader_slot: 99,
                current_slot: 100
            }
        }
    );
    assert_eq!(
        decide_forward(2, &ctx(100, Some(99), leader(98, other)), None),
        ForwardDecision::Hold {
            reason: HoldReason::StaleSchedule {
                leader_slot: 99,
                current_slot: 100
            }
        }
    );
}

// ---------------------------------------------------------------------------
// Incoherent stake-QoS configuration fails fast.
// ---------------------------------------------------------------------------

#[test]
fn stake_qos_zero_burst_with_positive_rate_is_rejected() {
    // A zero burst capacity can never accumulate a token, so a
    // positive rate beside it is a silent blackhole, not a drip.
    let bad_floor = StakeQosConfig {
        unstaked_burst: 0,
        unstaked_rate_per_sec: 10,
        staked_pool_burst: 1_000,
        staked_pool_rate_per_sec: 1_000,
        max_share_bps: 2_500,
    };
    assert!(bad_floor.validate().is_err());
    let bad_pool = StakeQosConfig {
        unstaked_burst: 0,
        unstaked_rate_per_sec: 0,
        staked_pool_burst: 0,
        staked_pool_rate_per_sec: 10,
        max_share_bps: 2_500,
    };
    assert!(bad_pool.validate().is_err());
    // A failed enable leaves QoS off.
    let mut queue = TpuQueue::new(config()).unwrap();
    assert!(queue.enable_stake_qos(bad_floor).is_err());
    assert_eq!(queue.stake_qos(), None);
    // Deliberate staked-only (zero floor, zero floor rate) and a
    // zero pool burst beside a real floor remain valid policies.
    assert!(
        StakeQosConfig {
            unstaked_burst: 0,
            unstaked_rate_per_sec: 0,
            ..bad_floor
        }
        .validate()
        .is_ok()
    );
    assert!(
        StakeQosConfig {
            unstaked_burst: 5,
            unstaked_rate_per_sec: 5,
            staked_pool_burst: 0,
            staked_pool_rate_per_sec: 10,
            max_share_bps: 2_500,
        }
        .validate()
        .is_ok()
    );
}

// ---------------------------------------------------------------------------
// Churn: indexes stay exact across stake changes and policy swaps.
// ---------------------------------------------------------------------------

#[test]
fn churn_with_stake_changes_keeps_bounds_and_metrics_equation() {
    let mut queue = TpuQueue::new(TpuConfig {
        queue_capacity: 16,
        dedup_capacity: 64,
        max_sources: 4,
        max_queued_per_source: 16,
        max_drain_batch: 16,
        ..config()
    })
    .unwrap();
    queue.enable_stake_qos(qos(3)).unwrap();
    let mut seed = 0u32;
    for i in 0..800u64 {
        seed += 1;
        let source = format!("s{}", i % 9);
        let stake = [0u32, 1, 100, 1_000, 2_500][(i % 5) as usize];
        let _ = queue.ingest_staked(&source, &wire_tx(seed), i % 7, Some(1_000 + i), i, stake);
        if i % 97 == 0 {
            // Alternate policies mid-churn; protection resets and
            // is re-earned only through stake reports.
            let _ = queue.enable_stake_qos(qos(2 + (i / 97) % 2));
        }
        if i % 3 == 0 {
            let _ = queue.pop_next();
        }
        if i % 11 == 0 {
            let _ = queue.drain_batch(3);
        }
        assert!(queue.len() <= 16);
        assert!(queue.tracked_sources() <= 4);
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
            "drain order violated"
        );
    }
    assert!(queue.is_empty());
}
