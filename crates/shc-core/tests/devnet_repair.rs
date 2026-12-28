#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Integration tests for `src/repair_service.rs` (devnet repair
//! service state machine: request tracking, peer selection,
//! throttling, orphan resolution, inbound serve gate). The module
//! is included by path because `lib.rs` does not declare it yet; it
//! is std-only and self-contained, so no re-export shim is needed.
//! No network, keys, or funds exist in this test: dispatches are
//! handed back to the caller and responses are presented by hand,
//! exactly as the model's honest label states.

#[path = "../src/repair_service.rs"]
mod repair_service;

use std::net::SocketAddr;

use repair_service::{
    AncestorHashesVerdict, MAX_ORPHAN_RESPONSES, MAX_SHREDS_PER_SLOT, OrphanResponseVerdict,
    ParentNote, PeerInfo, PeerUpsert, Priority, REPAIR_SERVICE_LABEL, RepairConfig,
    RepairConfigError, RepairDispatch, RepairKey, RepairService, ServeDecision,
    ShredResponseVerdict, WantOutcome,
};

fn peer_id(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn endpoint(port: u16) -> Option<SocketAddr> {
    Some(SocketAddr::from(([93, 184, 216, 34], port)))
}

fn info(seed: u8, stake: u64) -> PeerInfo {
    PeerInfo {
        id: peer_id(seed),
        stake,
        endpoint: endpoint(8_000 + u16::from(seed)),
        shred_version: 0,
    }
}

fn service() -> RepairService {
    RepairService::new(RepairConfig::default()).unwrap()
}

fn service_with(config: RepairConfig) -> RepairService {
    RepairService::new(config).unwrap()
}

/// Service with `n` equal peers (seeds 1..=n) registered at t=0.
fn service_with_peers(n: u8) -> RepairService {
    let mut svc = service();
    for seed in 1..=n {
        assert_eq!(
            svc.upsert_peer(info(seed, 1_000), 0),
            PeerUpsert::Registered
        );
    }
    svc
}

fn dispatch_one(svc: &mut RepairService, now: u64) -> RepairDispatch {
    let outcome = svc.tick(now);
    assert_eq!(
        outcome.dispatches.len(),
        1,
        "expected exactly one dispatch, got {outcome:?}"
    );
    outcome.dispatches[0]
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

#[test]
fn config_defaults_valid_and_bad_configs_rejected() {
    assert!(RepairConfig::default().validate().is_ok());
    let mut cfg = RepairConfig::default();
    cfg.max_peers = 0;
    assert!(matches!(
        RepairService::new(cfg),
        Err(RepairConfigError::Zero("max_peers"))
    ));
    let mut cfg = RepairConfig::default();
    cfg.max_wants = usize::MAX;
    assert!(matches!(
        RepairService::new(cfg),
        Err(RepairConfigError::OverHardCap {
            field: "max_wants",
            ..
        })
    ));
    let mut cfg = RepairConfig::default();
    cfg.max_outstanding_per_peer = cfg.max_outstanding + 1;
    assert!(matches!(
        RepairService::new(cfg),
        Err(RepairConfigError::Inconsistent(_))
    ));
    let mut cfg = RepairConfig::default();
    cfg.max_backoff_ms = cfg.base_backoff_ms - 1;
    assert!(matches!(
        RepairService::new(cfg),
        Err(RepairConfigError::Inconsistent(_))
    ));
    let mut cfg = RepairConfig::default();
    cfg.global_burst = 0;
    assert!(matches!(
        RepairService::new(cfg),
        Err(RepairConfigError::Zero(_))
    ));
}

#[test]
fn snapshot_carries_honest_label() {
    let svc = service();
    assert_eq!(svc.config(), &RepairConfig::default());
    let snap = svc.snapshot();
    assert_eq!(snap.label, REPAIR_SERVICE_LABEL);
    assert!(snap.label.contains("no peer contacted"));
    assert!(snap.label.contains("not Agave"));
}

// ---------------------------------------------------------------------------
// Peer registry + selection
// ---------------------------------------------------------------------------

#[test]
fn peer_registry_capacity_update_and_stats() {
    let mut cfg = RepairConfig::default();
    cfg.max_peers = 2;
    let mut svc = service_with(cfg);
    assert_eq!(svc.upsert_peer(info(1, 100), 0), PeerUpsert::Registered);
    assert_eq!(svc.upsert_peer(info(2, 100), 0), PeerUpsert::Registered);
    assert_eq!(
        svc.upsert_peer(info(3, 100), 0),
        PeerUpsert::RejectedCapacity
    );
    // Update preserves registration and refreshes stake/liveness.
    assert_eq!(svc.upsert_peer(info(1, 999), 50), PeerUpsert::Updated);
    let stats = svc.peer_stats(&peer_id(1)).unwrap();
    assert_eq!(stats.stake, 999);
    assert_eq!(stats.last_seen_ms, 50);
    assert_eq!(stats.success_permille, 250);
    assert_eq!(svc.peers().len(), 2);
    assert_eq!(svc.snapshot().metrics.peers_rejected_capacity, 1);
}

#[test]
fn selection_prefers_higher_stake_then_success() {
    let mut svc = service();
    svc.upsert_peer(info(1, 1_000), 0);
    svc.upsert_peer(info(2, 1_000_000_000), 0);
    svc.want_shred(100, 0, 0);
    let d = dispatch_one(&mut svc, 0);
    assert_eq!(d.peer, peer_id(2), "higher stake bucket wins");
    // Fulfil it; peer 2's success EWMA rises, still preferred.
    assert!(matches!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 0, 10),
        ShredResponseVerdict::Fulfilled { .. }
    ));
    assert!(svc.peer_stats(&peer_id(2)).unwrap().success_permille > 250);
    svc.want_shred(100, 1, 10);
    let d = dispatch_one(&mut svc, 10);
    assert_eq!(d.peer, peer_id(2));
}

#[test]
fn selection_excludes_endpointless_stale_version_and_unstaked() {
    let mut cfg = RepairConfig::default();
    cfg.shred_version = 42;
    cfg.require_stake = true;
    let mut svc = service_with(cfg);
    let mut no_endpoint = info(1, 1_000);
    no_endpoint.endpoint = None;
    no_endpoint.shred_version = 42;
    svc.upsert_peer(no_endpoint, 0);
    let mut wrong_version = info(2, 1_000);
    wrong_version.shred_version = 7;
    svc.upsert_peer(wrong_version, 0);
    let mut unstaked = info(3, 0);
    unstaked.shred_version = 42;
    svc.upsert_peer(unstaked, 0);
    let mut good = info(4, 1_000);
    good.shred_version = 42;
    svc.upsert_peer(good, 0);
    svc.want_shred(100, 0, 0);
    let d = dispatch_one(&mut svc, 0);
    assert_eq!(d.peer, peer_id(4));

    // After the staleness window with no gossip refresh, nobody is
    // eligible; refreshing one peer makes exactly it eligible.
    svc.want_shred(100, 1, 0);
    let outcome = svc.tick(1_000_000);
    // First request timed out; both wants now wait with no peer.
    assert_eq!(outcome.dispatches.len(), 0);
    assert!(outcome.no_peer >= 1);
    svc.note_peer_seen(&peer_id(4), 1_000_000);
    let outcome = svc.tick(1_000_000);
    assert!(!outcome.dispatches.is_empty());
    assert!(outcome.dispatches.iter().all(|d| d.peer == peer_id(4)));
}

#[test]
fn selection_spreads_load_across_equal_peers() {
    let mut svc = service_with_peers(4);
    for index in 0..8 {
        svc.want_shred(100, index, 0);
    }
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 8);
    let mut used: Vec<[u8; 32]> = outcome.dispatches.iter().map(|d| d.peer).collect();
    used.sort();
    used.dedup();
    assert!(
        used.len() >= 3,
        "load penalty should spread dispatches, used {} peers",
        used.len()
    );
    // Single-flight: a second tick dispatches nothing new.
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 0);
    assert_eq!(outcome.already_outstanding, 8);
}

#[test]
fn retry_avoids_previous_peer_when_alternative_exists() {
    let mut cfg = RepairConfig::default();
    cfg.request_timeout_ms = 100;
    cfg.base_backoff_ms = 10;
    let mut svc = service_with(cfg);
    svc.upsert_peer(info(1, 1_000), 0);
    svc.upsert_peer(info(2, 1_000), 0);
    svc.want_shred(100, 0, 0);
    let first = dispatch_one(&mut svc, 0);
    // Let it time out, wait out backoff, redispatch.
    let outcome = svc.tick(101);
    assert_eq!(outcome.timed_out, 1);
    assert_eq!(outcome.dispatches.len(), 0, "still in backoff");
    assert_eq!(outcome.in_backoff, 1);
    let second = dispatch_one(&mut svc, 1_000);
    assert_ne!(second.peer, first.peer, "retry must try another peer");
    assert_eq!(second.attempt, 2);
    assert_ne!(second.nonce, first.nonce);
}

// ---------------------------------------------------------------------------
// Want intake
// ---------------------------------------------------------------------------

#[test]
fn want_intake_rooted_invalid_duplicate_priority_merge() {
    let mut cfg = RepairConfig::default();
    cfg.root_slot = 50;
    let mut svc = service_with(cfg);
    assert_eq!(
        svc.want_shred(50, 0, 0),
        WantOutcome::RejectedRooted { root_slot: 50 }
    );
    assert_eq!(
        svc.want_shred(100, MAX_SHREDS_PER_SLOT, 0),
        WantOutcome::RejectedInvalid
    );
    assert_eq!(svc.want_shred(100, 0, 0), WantOutcome::Added);
    assert_eq!(
        svc.want(
            RepairKey::WindowIndex {
                slot: 100,
                index: 0
            },
            Priority::Critical,
            0
        ),
        WantOutcome::AlreadyWanted {
            priority: Priority::Critical
        }
    );
    // Discriminants mirror the canonical repair protocol.
    assert_eq!(
        RepairKey::WindowIndex { slot: 1, index: 0 }.discriminant(),
        8
    );
    assert_eq!(RepairKey::HighestWindowIndex { slot: 1 }.discriminant(), 9);
    assert_eq!(RepairKey::Orphan { slot: 1 }.discriminant(), 10);
    assert_eq!(RepairKey::AncestorHashes { slot: 1 }.discriminant(), 11);
}

#[test]
fn want_capacity_evicts_only_strictly_lower_priority() {
    let mut cfg = RepairConfig::default();
    cfg.max_wants = 2;
    let mut svc = service_with(cfg);
    svc.want(
        RepairKey::WindowIndex {
            slot: 100,
            index: 0,
        },
        Priority::Normal,
        0,
    );
    svc.want(
        RepairKey::WindowIndex {
            slot: 100,
            index: 1,
        },
        Priority::Normal,
        10,
    );
    // Equal priority cannot displace.
    assert_eq!(
        svc.want(
            RepairKey::WindowIndex {
                slot: 100,
                index: 2
            },
            Priority::Normal,
            10
        ),
        WantOutcome::RejectedCapacity
    );
    // Critical evicts a Normal want (most recently enqueued).
    assert_eq!(
        svc.want(
            RepairKey::WindowIndex {
                slot: 100,
                index: 3
            },
            Priority::Critical,
            10
        ),
        WantOutcome::AddedEvicting {
            evicted: RepairKey::WindowIndex {
                slot: 100,
                index: 1
            }
        }
    );
    assert!(!svc.is_wanted(&RepairKey::WindowIndex {
        slot: 100,
        index: 1
    }));
}

#[test]
fn dispatch_order_is_priority_then_slot() {
    let mut svc = service_with_peers(2);
    svc.want(
        RepairKey::WindowIndex {
            slot: 200,
            index: 0,
        },
        Priority::Low,
        0,
    );
    svc.want_shred(150, 0, 0); // Normal
    svc.want_orphan(300, 0); // High
    svc.want(
        RepairKey::WindowIndex {
            slot: 120,
            index: 0,
        },
        Priority::Critical,
        0,
    );
    let outcome = svc.tick(0);
    let slots: Vec<u64> = outcome.dispatches.iter().map(|d| d.key.slot()).collect();
    assert_eq!(slots, vec![120, 300, 150, 200]);
}

// ---------------------------------------------------------------------------
// Throttling
// ---------------------------------------------------------------------------

#[test]
fn global_token_bucket_throttles_and_refills() {
    let mut cfg = RepairConfig::default();
    cfg.global_requests_per_sec = 10;
    cfg.global_burst = 3;
    cfg.per_peer_requests_per_sec = 1_000;
    cfg.per_peer_burst = 1_000;
    let mut svc = service_with(cfg);
    svc.upsert_peer(info(1, 1_000), 0);
    for index in 0..10 {
        svc.want_shred(100, index, 0);
    }
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 3, "burst capacity");
    assert_eq!(outcome.throttled, 7);
    // 100 ms later exactly one token has refilled (10/s).
    let outcome = svc.tick(100);
    assert_eq!(outcome.dispatches.len(), 1);
    // Fulfilled wants free outstanding room but not tokens.
    for d in svc.outstanding() {
        svc.on_shred_response(
            &d.peer,
            d.nonce,
            100,
            match d.key {
                RepairKey::WindowIndex { index, .. } => index,
                _ => unreachable!(),
            },
            100,
        );
    }
    let outcome = svc.tick(100);
    assert_eq!(outcome.dispatches.len(), 0, "bucket still empty");
    // Refill is capped by burst (3), so the last 6 wants take
    // two more seconds to drain at 10/s.
    let outcome = svc.tick(1_100);
    assert_eq!(outcome.dispatches.len(), 3, "burst-capped refill");
    let outcome = svc.tick(2_100);
    assert_eq!(outcome.dispatches.len(), 3, "remaining wants dispatch");
}

#[test]
fn per_peer_bucket_and_outstanding_caps_throttle() {
    let mut cfg = RepairConfig::default();
    cfg.per_peer_requests_per_sec = 1;
    cfg.per_peer_burst = 2;
    cfg.max_outstanding_per_peer = 2;
    let mut svc = service_with(cfg);
    svc.upsert_peer(info(1, 1_000), 0);
    for index in 0..5 {
        svc.want_shred(100, index, 0);
    }
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 2);
    assert_eq!(outcome.throttled, 3);
    // Even after fulfilment, the per-peer bucket (1/s) gates.
    for d in svc.outstanding() {
        if let RepairKey::WindowIndex { index, .. } = d.key {
            svc.on_shred_response(&d.peer, d.nonce, 100, index, 0);
        }
    }
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 0);
    assert_eq!(outcome.throttled, 3);
    let outcome = svc.tick(1_000);
    assert_eq!(outcome.dispatches.len(), 1);
}

#[test]
fn global_outstanding_cap_throttles() {
    let mut cfg = RepairConfig::default();
    cfg.max_outstanding = 2;
    cfg.max_outstanding_per_peer = 2;
    let mut svc = service_with(cfg);
    svc.upsert_peer(info(1, 1_000), 0);
    svc.upsert_peer(info(2, 1_000), 0);
    for index in 0..4 {
        svc.want_shred(100, index, 0);
    }
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 2);
    assert_eq!(outcome.throttled, 2);
    assert_eq!(svc.snapshot().outstanding, 2);
}

// ---------------------------------------------------------------------------
// Response tracking
// ---------------------------------------------------------------------------

#[test]
fn shred_response_fulfilment_and_rejections() {
    let mut svc = service_with_peers(2);
    svc.want_shred(100, 5, 0);
    let d = dispatch_one(&mut svc, 0);
    // Unknown nonce.
    assert_eq!(
        svc.on_shred_response(&d.peer, d.nonce + 999, 100, 5, 10),
        ShredResponseVerdict::UnknownNonce
    );
    // Wrong peer cannot fulfil (anti-spoof).
    let other = if d.peer == peer_id(1) {
        peer_id(2)
    } else {
        peer_id(1)
    };
    assert!(matches!(
        svc.on_shred_response(&other, d.nonce, 100, 5, 10),
        ShredResponseVerdict::WrongPeer { .. }
    ));
    // Wrong index cannot fulfil.
    assert!(matches!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 6, 10),
        ShredResponseVerdict::KeyMismatch { .. }
    ));
    assert_eq!(svc.snapshot().outstanding, 1, "still outstanding");
    // Correct response fulfils with latency recorded.
    assert_eq!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 5, 40),
        ShredResponseVerdict::Fulfilled {
            key: RepairKey::WindowIndex {
                slot: 100,
                index: 5
            },
            attempt: 1,
            latency_ms: 40
        }
    );
    assert_eq!(svc.snapshot().wants, 0);
    assert_eq!(svc.peer_stats(&d.peer).unwrap().latency_ewma_ms, Some(40));
    // Replay of the same nonce is unknown now.
    assert_eq!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 5, 50),
        ShredResponseVerdict::UnknownNonce
    );
}

#[test]
fn highest_response_records_extent() {
    // One peer's report is provisional; a second
    // distinct peer corroborating the extent fulfils it.
    let mut svc = service_with_peers(2);
    svc.want_highest(100, 0);
    let d = dispatch_one(&mut svc, 0);
    assert!(matches!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 31, 10),
        ShredResponseVerdict::Provisional { .. }
    ));
    assert_eq!(svc.highest_known(100), None);
    let d2 = dispatch_one(&mut svc, 10);
    assert_ne!(d2.peer, d.peer);
    assert!(matches!(
        svc.on_shred_response(&d2.peer, d2.nonce, 100, 31, 20),
        ShredResponseVerdict::Fulfilled { .. }
    ));
    assert_eq!(svc.highest_known(100), Some(31));
    // Root advancement prunes the extent hint.
    svc.set_root(100);
    assert_eq!(svc.highest_known(100), None);
}

#[test]
fn unsolicited_shred_cancels_want_without_peer_credit() {
    let mut svc = service_with_peers(1);
    svc.want_shred(100, 0, 0);
    let d = dispatch_one(&mut svc, 0);
    assert!(svc.on_shred_unsolicited(100, 0));
    assert!(!svc.on_shred_unsolicited(100, 0));
    let stats = svc.peer_stats(&d.peer).unwrap();
    assert_eq!(stats.fulfilled, 0);
    assert_eq!(stats.timeouts, 0);
    assert_eq!(stats.outstanding, 0);
    assert_eq!(svc.snapshot().metrics.fulfilled_unsolicited, 1);
}

#[test]
fn late_response_expires_instead_of_crediting() {
    let mut cfg = RepairConfig::default();
    cfg.request_timeout_ms = 100;
    let mut svc = service_with(cfg);
    svc.upsert_peer(info(1, 1_000), 0);
    svc.want_shred(100, 0, 0);
    let d = dispatch_one(&mut svc, 0);
    assert!(matches!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 0, 101),
        ShredResponseVerdict::Expired { .. }
    ));
    let stats = svc.peer_stats(&d.peer).unwrap();
    assert_eq!(stats.fulfilled, 0);
    assert_eq!(stats.timeouts, 1);
    assert_eq!(svc.snapshot().wants, 1, "want requeued for retry");
}

#[test]
fn attempts_exhausted_abandons_want() {
    let mut cfg = RepairConfig::default();
    cfg.request_timeout_ms = 100;
    cfg.base_backoff_ms = 10;
    cfg.max_attempts = 2;
    let mut svc = service_with(cfg);
    svc.upsert_peer(info(1, 1_000), 0);
    svc.want_shred(100, 0, 0);
    dispatch_one(&mut svc, 0);
    let outcome = svc.tick(101);
    assert_eq!(outcome.timed_out, 1);
    assert!(outcome.abandoned.is_empty());
    dispatch_one(&mut svc, 1_000);
    let outcome = svc.tick(1_101);
    assert_eq!(outcome.abandoned.len(), 1);
    assert_eq!(outcome.abandoned[0].attempts, 2);
    assert_eq!(svc.snapshot().wants, 0);
    assert_eq!(svc.snapshot().metrics.abandoned, 1);
}

#[test]
fn repeated_timeouts_cool_peer_down_then_recover() {
    let mut cfg = RepairConfig::default();
    cfg.request_timeout_ms = 100;
    cfg.base_backoff_ms = 10;
    cfg.cooldown_after_timeouts = 2;
    cfg.base_cooldown_ms = 5_000;
    cfg.max_attempts = 10;
    let mut svc = service_with(cfg);
    svc.upsert_peer(info(1, 1_000), 0);
    svc.upsert_peer(info(2, 1_000), 0);
    // Drive peer 1 into cooldown: it must be the only peer for
    // two attempts, so remove peer 2 first, re-add after.
    svc.remove_peer(&peer_id(2), 0);
    svc.want_shred(100, 0, 0);
    dispatch_one(&mut svc, 0);
    svc.tick(101);
    dispatch_one(&mut svc, 1_000);
    svc.tick(1_101);
    let stats = svc.peer_stats(&peer_id(1)).unwrap();
    assert!(stats.cooldown_until_ms > 1_101, "peer cooling down");
    assert_eq!(svc.snapshot().metrics.cooldowns_started, 1);
    // During cooldown: no dispatch even though want is eligible.
    let outcome = svc.tick(2_000);
    assert_eq!(outcome.dispatches.len(), 0);
    assert_eq!(outcome.no_peer, 1);
    // After cooldown the peer is selectable again.
    svc.note_peer_seen(&peer_id(1), 10_000);
    let d = dispatch_one(&mut svc, 10_000);
    assert_eq!(d.peer, peer_id(1));
    svc.on_shred_response(&d.peer, d.nonce, 100, 0, 10_010);
    let stats = svc.peer_stats(&peer_id(1)).unwrap();
    assert_eq!(stats.consecutive_timeouts, 0);
}

#[test]
fn remove_peer_requeues_outstanding_immediately() {
    let mut svc = service_with_peers(2);
    svc.want_shred(100, 0, 0);
    let d = dispatch_one(&mut svc, 0);
    let abandoned = svc.remove_peer(&d.peer, 10);
    assert!(abandoned.is_empty());
    // No backoff: the surviving peer gets it on the next tick.
    let next = dispatch_one(&mut svc, 10);
    assert_ne!(next.peer, d.peer);
    assert_eq!(next.attempt, 2);
    assert_eq!(svc.peer_stats(&next.peer).unwrap().timeouts, 0);
}

// ---------------------------------------------------------------------------
// Orphan resolution
// ---------------------------------------------------------------------------

#[test]
fn orphan_chain_response_resolves_to_root() {
    let mut cfg = RepairConfig::default();
    cfg.root_slot = 90;
    let mut svc = service_with(cfg);
    svc.upsert_peer(info(1, 1_000), 0);
    svc.want_orphan(100, 0);
    svc.want_orphan(98, 0);
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 2);
    let d100 = outcome
        .dispatches
        .iter()
        .find(|d| d.key.slot() == 100)
        .copied()
        .unwrap();
    // Chain 100 -> 98 -> 95 -> 90(root): connects everything.
    let verdict =
        svc.on_orphan_response(&d100.peer, d100.nonce, &[(100, 98), (98, 95), (95, 90)], 10);
    match verdict {
        OrphanResponseVerdict::Accepted {
            resolved,
            gap,
            gap_wanted,
        } => {
            assert_eq!(resolved, vec![98], "other orphan want resolved");
            assert_eq!(gap, None);
            assert!(!gap_wanted);
        }
        other => panic!("expected Accepted, got {other:?}"),
    }
    assert!(svc.is_connected(100));
    assert_eq!(svc.known_parent(100), Some(98));
    assert_eq!(svc.snapshot().wants, 0);
    assert_eq!(svc.snapshot().metrics.orphans_resolved, 1);
}

#[test]
fn orphan_partial_chain_wants_the_gap() {
    let mut cfg = RepairConfig::default();
    cfg.root_slot = 90;
    let mut svc = service_with(cfg);
    svc.upsert_peer(info(1, 1_000), 0);
    svc.want_orphan(100, 0);
    let d = dispatch_one(&mut svc, 0);
    // Chain stops at 95 whose parent is unknown: gap = 95.
    let verdict = svc.on_orphan_response(&d.peer, d.nonce, &[(100, 98), (98, 95)], 10);
    match verdict {
        OrphanResponseVerdict::Accepted {
            gap, gap_wanted, ..
        } => {
            assert_eq!(gap, Some(95));
            assert!(gap_wanted);
        }
        other => panic!("expected Accepted, got {other:?}"),
    }
    assert!(svc.is_wanted(&RepairKey::Orphan { slot: 95 }));
    assert!(!svc.is_connected(100));
    // Answer the gap request; now the whole chain connects.
    let d = dispatch_one(&mut svc, 20);
    assert_eq!(d.key, RepairKey::Orphan { slot: 95 });
    let verdict = svc.on_orphan_response(&d.peer, d.nonce, &[(95, 92), (92, 90)], 30);
    assert!(matches!(
        verdict,
        OrphanResponseVerdict::Accepted { gap: None, .. }
    ));
    assert!(svc.is_connected(100));
    assert_eq!(svc.snapshot().wants, 0);
}

#[test]
fn orphan_malformed_and_empty_responses() {
    let mut svc = service_with_peers(1);
    svc.want_orphan(100, 0);
    let d = dispatch_one(&mut svc, 0);
    // Wrong first slot.
    assert!(matches!(
        svc.on_orphan_response(&d.peer, d.nonce, &[(99, 98)], 10),
        OrphanResponseVerdict::Malformed { .. }
    ));
    // Discontinuity.
    assert!(matches!(
        svc.on_orphan_response(&d.peer, d.nonce, &[(100, 98), (97, 95)], 10),
        OrphanResponseVerdict::Malformed { .. }
    ));
    // Parent not below slot.
    assert!(matches!(
        svc.on_orphan_response(&d.peer, d.nonce, &[(100, 100)], 10),
        OrphanResponseVerdict::Malformed { .. }
    ));
    // Over cap.
    let long: Vec<(u64, u64)> = (0..=MAX_ORPHAN_RESPONSES as u64)
        .map(|i| (100 - i, 99 - i))
        .collect();
    assert!(matches!(
        svc.on_orphan_response(&d.peer, d.nonce, &long, 10),
        OrphanResponseVerdict::Malformed { .. }
    ));
    assert_eq!(svc.snapshot().outstanding, 1, "malformed keeps request");
    assert_eq!(svc.known_parent(100), None, "nothing recorded");
    // Empty: no progress, retry scheduled, peer not credited.
    match svc.on_orphan_response(&d.peer, d.nonce, &[], 10) {
        OrphanResponseVerdict::Empty { retry_at_ms } => assert!(retry_at_ms > 10),
        other => panic!("expected Empty, got {other:?}"),
    }
    assert_eq!(svc.snapshot().outstanding, 0);
    assert_eq!(svc.snapshot().wants, 1);
    assert_eq!(svc.peer_stats(&d.peer).unwrap().fulfilled, 0);
    assert_eq!(svc.peer_stats(&d.peer).unwrap().empty_responses, 1);
}

#[test]
fn orphan_conflicting_parent_rejected_atomically() {
    let mut svc = service_with_peers(1);
    assert!(matches!(
        svc.note_slot_parent(100, 98, 0),
        ParentNote::Recorded { .. }
    ));
    svc.want_orphan(100, 0);
    // note_slot_parent also auto-wanted the gap (98); take the
    // dispatch for slot 100 specifically.
    let outcome = svc.tick(0);
    let d = outcome
        .dispatches
        .iter()
        .find(|d| d.key == RepairKey::Orphan { slot: 100 })
        .copied()
        .unwrap();
    // Peer claims a different parent for 100.
    assert!(matches!(
        svc.on_orphan_response(&d.peer, d.nonce, &[(100, 97), (97, 90)], 10),
        OrphanResponseVerdict::Malformed { .. }
    ));
    assert_eq!(svc.known_parent(100), Some(98), "recorded link kept");
    assert_eq!(svc.known_parent(97), None, "nothing from response kept");
    assert_eq!(svc.peer_stats(&d.peer).unwrap().conflicts, 1);
}

#[test]
fn note_slot_parent_resolves_and_reports_gap() {
    let mut cfg = RepairConfig::default();
    cfg.root_slot = 90;
    let mut svc = service_with(cfg);
    svc.want_orphan(100, 0);
    // 100 -> 95, but 95's parent unknown: gap wanted.
    match svc.note_slot_parent(100, 95, 0) {
        ParentNote::Recorded {
            resolved,
            gap,
            gap_wanted,
        } => {
            assert!(resolved.is_empty());
            assert_eq!(gap, Some(95));
            assert!(gap_wanted);
        }
        other => panic!("expected Recorded, got {other:?}"),
    }
    assert!(svc.is_wanted(&RepairKey::Orphan { slot: 95 }));
    // 95 -> 90 (root): both orphan wants resolve.
    match svc.note_slot_parent(95, 90, 0) {
        ParentNote::Recorded { resolved, gap, .. } => {
            assert_eq!(resolved, vec![95, 100]);
            assert_eq!(gap, None);
        }
        other => panic!("expected Recorded, got {other:?}"),
    }
    assert_eq!(svc.snapshot().wants, 0);
    // Duplicate and conflict notes.
    assert_eq!(
        svc.note_slot_parent(100, 95, 0),
        ParentNote::AlreadyKnown {
            existing_parent: 95
        }
    );
    assert_eq!(
        svc.note_slot_parent(100, 94, 0),
        ParentNote::Conflict {
            existing_parent: 95
        }
    );
    assert_eq!(svc.note_slot_parent(100, 100, 0), ParentNote::Invalid);
    assert_eq!(svc.note_slot_parent(90, 89, 0), ParentNote::Rooted);
}

// ---------------------------------------------------------------------------
// Ancestor hashes
// ---------------------------------------------------------------------------

#[test]
fn ancestor_hashes_record_conflict_and_malformed() {
    let mut svc = service_with_peers(1);
    svc.want_ancestor_hashes(100, 0);
    let d = dispatch_one(&mut svc, 0);
    let pairs = [(100, [1u8; 32]), (99, [2u8; 32]), (95, [3u8; 32])];
    assert_eq!(
        svc.on_ancestor_hashes_response(&d.peer, d.nonce, &pairs, 10),
        AncestorHashesVerdict::Accepted {
            recorded: 3,
            already_known: 0
        }
    );
    assert_eq!(svc.ancestor_hash(99), Some([2u8; 32]));

    // Second request: one pair conflicts -> whole response rejected.
    svc.want_ancestor_hashes(100, 20);
    let d = dispatch_one(&mut svc, 20);
    let conflicting = [(100, [1u8; 32]), (99, [9u8; 32]), (90, [4u8; 32])];
    assert_eq!(
        svc.on_ancestor_hashes_response(&d.peer, d.nonce, &conflicting, 30),
        AncestorHashesVerdict::Conflict { slot: 99 }
    );
    assert_eq!(svc.ancestor_hash(90), None, "atomic: nothing recorded");
    assert_eq!(svc.ancestor_hash(99), Some([2u8; 32]), "original kept");
    assert_eq!(svc.peer_stats(&d.peer).unwrap().conflicts, 1);
    // Non-descending is malformed; request still outstanding.
    let bad = [(100, [1u8; 32]), (100, [1u8; 32])];
    assert!(matches!(
        svc.on_ancestor_hashes_response(&d.peer, d.nonce, &bad, 30),
        AncestorHashesVerdict::Malformed { .. }
    ));
    // Consistent response now fulfils, counting already-known.
    let good = [(100, [1u8; 32]), (99, [2u8; 32])];
    assert_eq!(
        svc.on_ancestor_hashes_response(&d.peer, d.nonce, &good, 40),
        AncestorHashesVerdict::Accepted {
            recorded: 0,
            already_known: 2
        }
    );
}

// ---------------------------------------------------------------------------
// Root advancement, clock, eviction
// ---------------------------------------------------------------------------

#[test]
fn root_advancement_prunes_and_resolves() {
    let mut svc = service_with_peers(1);
    svc.want_shred(100, 0, 0);
    svc.want_shred(200, 0, 0);
    svc.want_orphan(150, 0);
    svc.note_slot_parent(150, 140, 0);
    // note_slot_parent auto-wanted the gap (orphan 140), so four
    // requests dispatch.
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 4);
    // Root to 145: shred want 100 and gap want 140 pruned, orphan
    // 150 now connected via 140 <= root, shred 200 remains.
    let pruned = svc.set_root(145);
    assert_eq!(pruned, 2);
    assert_eq!(svc.snapshot().wants, 1);
    assert!(svc.is_connected(150));
    assert_eq!(svc.snapshot().outstanding, 1);
    // Root never moves backwards.
    assert_eq!(svc.set_root(100), 0);
    assert_eq!(svc.root_slot(), 145);
    // New wants at/below root refused.
    assert!(matches!(
        svc.want_shred(145, 0, 0),
        WantOutcome::RejectedRooted { .. }
    ));
}

#[test]
fn clock_regressions_clamped_and_counted() {
    let mut svc = service_with_peers(1);
    svc.want_shred(100, 0, 1_000);
    let d = dispatch_one(&mut svc, 1_000);
    // Response stamped in the past is clamped to last seen time,
    // latency 0, not a panic or negative.
    assert_eq!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 0, 10),
        ShredResponseVerdict::Fulfilled {
            key: RepairKey::WindowIndex {
                slot: 100,
                index: 0
            },
            attempt: 1,
            latency_ms: 0
        }
    );
    assert_eq!(svc.snapshot().metrics.clock_regressions, 1);
}

#[test]
fn stale_peer_eviction_requeues() {
    let mut cfg = RepairConfig::default();
    cfg.peer_stale_ms = 1_000;
    cfg.request_timeout_ms = 100_000;
    let mut svc = service_with(cfg);
    svc.upsert_peer(info(1, 1_000), 0);
    svc.upsert_peer(info(2, 1_000), 0);
    svc.want_shred(100, 0, 0);
    let d = dispatch_one(&mut svc, 0);
    // Keep the other peer fresh, let the dispatched peer go stale.
    let other = if d.peer == peer_id(1) {
        peer_id(2)
    } else {
        peer_id(1)
    };
    svc.note_peer_seen(&other, 2_000);
    let (evicted, abandoned) = svc.evict_stale_peers(2_000);
    assert_eq!(evicted, 1);
    assert!(abandoned.is_empty());
    let next = dispatch_one(&mut svc, 2_000);
    assert_eq!(next.peer, other);
}

// ---------------------------------------------------------------------------
// Inbound serve gate
// ---------------------------------------------------------------------------

#[test]
fn serve_gate_rate_duplicate_and_not_have() {
    let mut cfg = RepairConfig::default();
    cfg.serve_per_peer_per_sec = 1;
    cfg.serve_per_peer_burst = 2;
    cfg.serve_dedup_ms = 1_000;
    let mut svc = service_with(cfg);
    let peer = peer_id(9);
    let key = RepairKey::WindowIndex {
        slot: 100,
        index: 0,
    };
    assert_eq!(svc.check_serve(&peer, key, true, 0), ServeDecision::Serve);
    // Exact replay inside dedup window.
    assert_eq!(
        svc.check_serve(&peer, key, true, 100),
        ServeDecision::DenyDuplicate
    );
    // Different key, not held: charged but denied.
    let key2 = RepairKey::WindowIndex {
        slot: 100,
        index: 1,
    };
    assert_eq!(
        svc.check_serve(&peer, key2, false, 100),
        ServeDecision::DenyNotHave
    );
    // Burst of 2 exhausted (serve + not-have probe): rate limited.
    let key3 = RepairKey::WindowIndex {
        slot: 100,
        index: 2,
    };
    assert_eq!(
        svc.check_serve(&peer, key3, true, 100),
        ServeDecision::DenyRateLimited
    );
    // A different peer has its own bucket.
    assert_eq!(
        svc.check_serve(&peer_id(10), key3, true, 100),
        ServeDecision::Serve
    );
    // After refill + dedup expiry the original key serves again.
    assert_eq!(
        svc.check_serve(&peer, key, true, 2_000),
        ServeDecision::Serve
    );
    // Invalid key never charged.
    assert_eq!(
        svc.check_serve(
            &peer,
            RepairKey::WindowIndex {
                slot: 100,
                index: MAX_SHREDS_PER_SLOT
            },
            true,
            2_000
        ),
        ServeDecision::DenyInvalid
    );
    let metrics = svc.snapshot().metrics;
    assert_eq!(metrics.serve_allowed, 3);
    assert_eq!(metrics.serve_denied_duplicate, 1);
    assert_eq!(metrics.serve_denied_not_have, 1);
    assert_eq!(metrics.serve_denied_rate_limited, 1);
}

#[test]
fn serve_gate_capacity_evicts_only_idle_peers() {
    let mut cfg = RepairConfig::default();
    cfg.max_serve_peers = 1;
    cfg.peer_stale_ms = 1_000;
    let mut svc = service_with(cfg);
    let key = RepairKey::Orphan { slot: 100 };
    assert_eq!(
        svc.check_serve(&peer_id(1), key, true, 0),
        ServeDecision::Serve
    );
    // Table full of a recently-active peer: new peer denied.
    assert_eq!(
        svc.check_serve(&peer_id(2), key, true, 100),
        ServeDecision::DenyCapacity
    );
    // After the idle window the stale entry is evicted.
    assert_eq!(
        svc.check_serve(&peer_id(2), key, true, 2_000),
        ServeDecision::Serve
    );
}

// ---------------------------------------------------------------------------
// Determinism / stress shape
// ---------------------------------------------------------------------------

#[test]
fn identical_inputs_produce_identical_dispatches() {
    let run = || {
        let mut svc = service_with_peers(8);
        for slot in 100..140 {
            svc.want_shred(slot, 0, 0);
            svc.want_orphan(slot + 1_000, 0);
        }
        svc.tick(0).dispatches
    };
    assert_eq!(run(), run());
}

#[test]
fn many_wants_stay_bounded_and_single_flight() {
    let mut cfg = RepairConfig::default();
    cfg.max_wants = 500;
    cfg.max_outstanding = 100;
    cfg.max_outstanding_per_peer = 50;
    let mut svc = service_with(cfg);
    for seed in 1..=4 {
        svc.upsert_peer(info(seed, 1_000), 0);
    }
    for i in 0..2_000u64 {
        svc.want_shred(1_000 + i, 0, 0);
    }
    assert_eq!(svc.snapshot().wants, 500);
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 100);
    let mut keys: Vec<RepairKey> = outcome.dispatches.iter().map(|d| d.key).collect();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), 100, "no key dispatched twice");
    let mut nonces: Vec<u32> = outcome.dispatches.iter().map(|d| d.nonce).collect();
    nonces.sort_unstable();
    nonces.dedup();
    assert_eq!(nonces.len(), 100, "nonces unique");
}
