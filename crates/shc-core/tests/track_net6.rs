#![allow(dead_code, clippy::field_reassign_with_default)]
//! Repair anti-amplification / quota /
//! nonce hardening beyond. Path-included, std-only.

#[path = "../src/repair_service.rs"]
mod repair_service;

use std::collections::BTreeSet;
use std::net::SocketAddr;

use repair_service::{
    MAX_REPAIR_SLOT, ParentNote, PeerInfo, Priority, RepairConfig, RepairKey, RepairService,
    ServeDecision, ShredResponseVerdict, WantOutcome, request_cost, serve_cost,
};

fn peer_id(seed: u8) -> [u8; 32] {
    [seed; 32]
}
fn info(seed: u8) -> PeerInfo {
    PeerInfo {
        id: peer_id(seed),
        stake: 1_000,
        endpoint: Some(SocketAddr::from((
            [93, 184, 216, 34],
            8_000 + u16::from(seed),
        ))),
        shred_version: 0,
    }
}
fn make_svc(cfg: RepairConfig, peers: u8) -> RepairService {
    let mut svc = RepairService::new(cfg).unwrap();
    for seed in 1..=peers {
        svc.upsert_peer(info(seed), 0);
    }
    svc
}

#[test]
fn outbound_dispatch_charges_response_size_cost() {
    assert_eq!(
        request_cost(&RepairKey::AncestorHashes { slot: 1 }),
        serve_cost(&RepairKey::AncestorHashes { slot: 1 })
    );
    // Per-peer burst of exactly 8: one ancestor dispatch drains
    // it; a following shred dispatch is throttled, not free.
    let mut cfg = RepairConfig::default();
    cfg.per_peer_requests_per_sec = 1;
    cfg.per_peer_burst = 8;
    cfg.global_requests_per_sec = 1;
    cfg.global_burst = 8;
    let mut svc = make_svc(cfg, 1);
    svc.want_ancestor_hashes(100, 0);
    svc.want_shred(100, 0, 0);
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 1, "{outcome:?}");
    // Dispatch order is priority-based; either the ancestor
    // request (cost 8) or the shred (cost 1, leaving 7 < 8)
    // goes first, and the other is throttled by size cost.
    assert!(matches!(
        outcome.dispatches[0].key,
        RepairKey::AncestorHashes { .. } | RepairKey::WindowIndex { .. }
    ));
    assert_eq!(outcome.throttled, 1);
    // Orphan (cost 4) + shred (1) fit a burst of 5 exactly once.
    let mut cfg = RepairConfig::default();
    cfg.per_peer_requests_per_sec = 1;
    cfg.per_peer_burst = 5;
    cfg.global_requests_per_sec = 1;
    cfg.global_burst = 64;
    let mut svc = make_svc(cfg, 1);
    svc.want_orphan(100, 0);
    svc.want_shred(100, 0, 0);
    svc.want_shred(100, 1, 0);
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 2, "{outcome:?}");
    assert_eq!(outcome.throttled, 1);
}

#[test]
fn remove_and_reregister_cannot_reset_cooldown_or_bucket() {
    let mut cfg = RepairConfig::default();
    cfg.request_timeout_ms = 100;
    cfg.cooldown_after_timeouts = 1;
    cfg.base_cooldown_ms = 60_000;
    cfg.max_cooldown_ms = 60_000;
    cfg.per_peer_requests_per_sec = 1;
    cfg.per_peer_burst = 1;
    let mut svc = make_svc(cfg, 1);
    svc.want_shred(100, 0, 0);
    let d = svc.tick(0).dispatches[0];
    // Time out -> cooldown + debited success + bucket spent.
    svc.tick(101);
    let before = svc.peer_stats(&d.peer).unwrap();
    assert!(before.cooldown_until_ms > 101);
    assert!(before.success_permille < 250);
    // Remove + re-register the same identity: nothing resets.
    svc.remove_peer(&d.peer, 200);
    svc.upsert_peer(info(1), 200);
    let after = svc.peer_stats(&d.peer).unwrap();
    assert_eq!(after.cooldown_until_ms, before.cooldown_until_ms);
    assert_eq!(after.success_permille, before.success_permille);
    assert!(
        svc.tick(300).dispatches.is_empty(),
        "cooldown survives re-registration"
    );
    // After cooldown expiry the want can dispatch again.
    let outcome = svc.tick(before.cooldown_until_ms + 1);
    assert_eq!(outcome.dispatches.len(), 1, "{outcome:?}");
}

#[test]
fn serve_table_not_filled_by_unservable_requests() {
    // Global burst 1: first peer serves and takes the only slot.
    // Wait: use max_serve_peers=2, drain global with peer 1, then
    // rotating new ids during exhaustion must not take slot 2.
    let mut cfg = RepairConfig::default();
    cfg.max_serve_peers = 2;
    cfg.serve_global_per_sec = 1;
    cfg.serve_global_burst = 1;
    cfg.serve_dedup_ms = 0;
    let mut svc = RepairService::new(cfg).unwrap();
    let key = RepairKey::WindowIndex {
        slot: 100,
        index: 0,
    };
    assert_eq!(
        svc.check_serve(&peer_id(1), key, true, 0),
        ServeDecision::Serve
    );
    for seed in 2..=20u8 {
        assert_eq!(
            svc.check_serve(&peer_id(seed), key, true, 0),
            ServeDecision::DenyRateLimited,
            "seed {seed} denied without table entry"
        );
    }
    // After global refill, a legitimate new peer still gets in
    // (slot 2 was never consumed by the rotating ids).
    assert_eq!(
        svc.check_serve(&peer_id(50), key, true, 1_000),
        ServeDecision::Serve
    );
    // A class costing more than the per-peer burst never
    // allocates an entry either.
    let mut cfg = RepairConfig::default();
    cfg.max_serve_peers = 1;
    cfg.serve_per_peer_per_sec = 1;
    cfg.serve_per_peer_burst = 2; // ancestor costs 8
    let mut svc = RepairService::new(cfg).unwrap();
    assert_eq!(
        svc.check_serve(
            &peer_id(1),
            RepairKey::AncestorHashes { slot: 100 },
            true,
            0
        ),
        ServeDecision::DenyRateLimited
    );
    assert_eq!(
        svc.check_serve(&peer_id(2), key, true, 0),
        ServeDecision::Serve
    );
}

#[test]
fn serve_eviction_cannot_bypass_live_dedup_window() {
    let mut cfg = RepairConfig::default();
    cfg.max_serve_peers = 1;
    cfg.peer_stale_ms = 1_000;
    cfg.serve_dedup_ms = 60_000; // dedup outlives staleness
    let mut svc = RepairService::new(cfg).unwrap();
    let key = RepairKey::WindowIndex {
        slot: 100,
        index: 0,
    };
    assert_eq!(
        svc.check_serve(&peer_id(1), key, true, 0),
        ServeDecision::Serve
    );
    // Peer 1 idle past staleness but dedup still live: peer 2
    // cannot evict it (which would let peer 1 replay the key).
    assert_eq!(
        svc.check_serve(&peer_id(2), key, true, 2_000),
        ServeDecision::DenyCapacity
    );
    assert_eq!(
        svc.check_serve(&peer_id(1), key, true, 2_000),
        ServeDecision::DenyDuplicate
    );
    // Once the dedup window passes, eviction works again.
    assert_eq!(
        svc.check_serve(&peer_id(2), key, true, 61_000),
        ServeDecision::Serve
    );
}

#[test]
fn dedup_retains_every_serve_the_bucket_can_emit_in_window() {
    // Burst 40 + rate 20/s over a 1s window can emit up to ~60
    // serves; flooding distinct keys must not evict the first
    // key's dedup entry before the window ends.
    let mut cfg = RepairConfig::default();
    cfg.serve_global_per_sec = 100_000;
    cfg.serve_global_burst = 100_000;
    // per-peer defaults: 20/s, burst 40, dedup 1_000ms.
    let mut svc = RepairService::new(cfg).unwrap();
    let peer = peer_id(9);
    let key = |index: u32| RepairKey::WindowIndex { slot: 100, index };
    for index in 0..40u32 {
        assert_eq!(
            svc.check_serve(&peer, key(index), true, 0),
            ServeDecision::Serve
        );
    }
    // Refill ~19 more tokens inside the same dedup window.
    for index in 40..59u32 {
        assert_eq!(
            svc.check_serve(&peer, key(index), true, 1_000 - 1),
            ServeDecision::Serve,
            "index {index}"
        );
    }
    assert_eq!(
        svc.check_serve(&peer, key(0), true, 999),
        ServeDecision::DenyDuplicate,
        "oldest key still deduped inside its window"
    );
}

#[test]
fn orphan_gap_auto_want_never_evicts_caller_wants() {
    let mut cfg = RepairConfig::default();
    cfg.max_wants = 3;
    let mut svc = make_svc(cfg, 1);
    svc.want_shred(101, 0, 0);
    svc.want_shred(102, 0, 0);
    svc.want_shred(103, 0, 0); // table full of caller wants
    // Parent note leaves a gap at 95; auto-wanting it (High)
    // must not evict a Normal caller want.
    match svc.note_slot_parent(100, 95, 10) {
        ParentNote::Recorded {
            gap, gap_wanted, ..
        } => {
            assert_eq!(gap, Some(95));
            assert!(!gap_wanted, "gap want rejected, nothing evicted");
        }
        other => panic!("{other:?}"),
    }
    for slot in [101, 102, 103] {
        assert!(svc.is_wanted(&RepairKey::WindowIndex { slot, index: 0 }));
    }
    // Explicit caller want at higher priority may still evict.
    assert!(matches!(
        svc.want(
            RepairKey::WindowIndex {
                slot: 104,
                index: 0
            },
            Priority::Critical,
            20
        ),
        WantOutcome::AddedEvicting { .. }
    ));
}

#[test]
fn absurd_root_cannot_brick_repair() {
    let mut svc = make_svc(RepairConfig::default(), 1);
    assert_eq!(svc.set_root(u64::MAX), 0);
    assert_eq!(svc.set_root(MAX_REPAIR_SLOT), 0);
    assert_eq!(svc.root_slot(), 0);
    svc.want_shred(100, 0, 0);
    assert_eq!(svc.tick(0).dispatches.len(), 1);
    let mut cfg = RepairConfig::default();
    cfg.root_slot = u64::MAX;
    assert!(RepairService::new(cfg).is_err());
}

#[test]
fn secret_nonces_unique_nonzero_and_replay_dead_at_scale() {
    let mut cfg = RepairConfig::default();
    cfg.global_requests_per_sec = 100_000;
    cfg.global_burst = 100_000;
    cfg.per_peer_requests_per_sec = 100_000;
    cfg.per_peer_burst = 100_000;
    cfg.max_outstanding = 4_096;
    cfg.max_outstanding_per_peer = 4_096;
    cfg.max_dispatch_per_tick = 4_096;
    let mut svc = make_svc(cfg, 1);
    assert!(svc.set_nonce_secret([42u8; 32]));
    for slot in 100..2_100u64 {
        svc.want_shred(slot, 0, 0);
    }
    let dispatches = svc.tick(0).dispatches;
    assert_eq!(dispatches.len(), 2_000);
    let nonces: BTreeSet<u32> = dispatches.iter().map(|d| d.nonce).collect();
    assert_eq!(nonces.len(), 2_000, "all unique");
    assert!(!nonces.contains(&0));
    // Fulfil one; its replay is dead, and the next dispatch does
    // not reuse the tombstoned nonce.
    let d = dispatches[0];
    let slot = d.key.slot();
    assert!(matches!(
        svc.on_shred_response(&d.peer, d.nonce, slot, 0, 10),
        ShredResponseVerdict::Fulfilled { .. }
    ));
    assert_eq!(
        svc.on_shred_response(&d.peer, d.nonce, slot, 0, 11),
        ShredResponseVerdict::UnknownNonce
    );
    svc.want_shred(9_999, 0, 12);
    let next = svc.tick(12).dispatches;
    assert_eq!(next.len(), 1);
    assert_ne!(next[0].nonce, d.nonce);
}
