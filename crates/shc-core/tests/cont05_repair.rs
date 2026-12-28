#![allow(dead_code, clippy::field_reassign_with_default)]
//! Repair anti-amplification /
//! correctness fixes. Path-included like `track06_repair.rs`;
//! std-only, no network/keys/funds, no Devnet-join claim.
//!
//! Covers: tick peer-census (no rescan when no candidate can
//! dispatch, exact throttled/no-peer counts), orphan-resolve
//! scan skip preserving resolution/gap behaviour, repeat
//! provisional extent reports backing off instead of
//! ping-ponging, unauthenticated serve capped to a quarter of
//! the global budget, not-have probes pinning no serve-table
//! entry, and near-root retention in extent-state eviction.

#[path = "../src/repair_service.rs"]
mod repair_service;

use std::net::SocketAddr;

use repair_service::{
    OrphanResponseVerdict, ParentNote, PeerInfo, RepairConfig, RepairDispatch, RepairKey,
    RepairService, ServeDecision, ShredResponseVerdict,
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

fn svc_with_peers(cfg: RepairConfig, n: u8) -> RepairService {
    let mut svc = RepairService::new(cfg).unwrap();
    for seed in 1..=n {
        svc.upsert_peer(info(seed), 0);
    }
    svc
}

fn dispatch_one(svc: &mut RepairService, now: u64) -> RepairDispatch {
    let outcome = svc.tick(now);
    assert_eq!(outcome.dispatches.len(), 1, "{outcome:?}");
    outcome.dispatches[0]
}

// ------------------------------------------------------------------
// Tick census: exact counts, no candidate => no dispatch
// ------------------------------------------------------------------

#[test]
fn tick_no_eligible_peer_counts_no_peer_for_every_cost_class() {
    let mut svc = RepairService::new(RepairConfig::default()).unwrap();
    // Only a private-endpoint peer: never eligible by default.
    svc.upsert_peer(
        PeerInfo {
            endpoint: Some(SocketAddr::from(([127, 0, 0, 1], 8000))),
            ..info(1)
        },
        0,
    );
    svc.want_shred(100, 0, 0);
    svc.want_orphan(101, 0);
    svc.want_ancestor_hashes(102, 0);
    let outcome = svc.tick(0);
    assert!(outcome.dispatches.is_empty(), "{outcome:?}");
    assert_eq!(outcome.no_peer, 3, "{outcome:?}");
    assert_eq!(outcome.throttled, 0, "{outcome:?}");
}

#[test]
fn tick_census_tracks_bucket_drain_across_cost_classes() {
    // Per-peer burst 8: orphan (High, cost 4) dispatches first,
    // leaving 4 tokens — ancestor (cost 8) can no longer be
    // taken by any peer, four shreds (cost 1) drain the rest,
    // and the fifth shred is throttled. Counts must stay exact
    // as the census is updated per dispatch.
    let mut cfg = RepairConfig::default();
    cfg.per_peer_requests_per_sec = 1;
    cfg.per_peer_burst = 8;
    let mut svc = svc_with_peers(cfg, 1);
    svc.want_orphan(106, 0);
    svc.want_ancestor_hashes(100, 0);
    for slot in 101..=105 {
        svc.want_shred(slot, 0, 0);
    }
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 5, "{outcome:?}");
    assert_eq!(outcome.throttled, 2, "{outcome:?}");
    assert_eq!(outcome.no_peer, 0, "{outcome:?}");
    assert_eq!(outcome.dispatches[0].key, RepairKey::Orphan { slot: 106 });
}

#[test]
fn tick_census_tracks_outstanding_cap_saturation() {
    let mut cfg = RepairConfig::default();
    cfg.max_outstanding_per_peer = 1;
    let mut svc = svc_with_peers(cfg, 1);
    for slot in 100..=102 {
        svc.want_shred(slot, 0, 0);
    }
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 1, "{outcome:?}");
    // Eligible peer exists but is saturated: throttled, not no-peer.
    assert_eq!(outcome.throttled, 2, "{outcome:?}");
    assert_eq!(outcome.no_peer, 0, "{outcome:?}");
}

// ------------------------------------------------------------------
// Provisional extent reports
// ------------------------------------------------------------------

#[test]
fn repeat_provisional_report_backs_off_instead_of_ping_ponging() {
    // Sole peer: first report is new information, so the want
    // re-dispatches immediately to seek corroboration...
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    svc.want_highest(100, 0);
    let d1 = dispatch_one(&mut svc, 0);
    assert!(matches!(
        svc.on_shred_response(&d1.peer, d1.nonce, 100, 31, 10),
        ShredResponseVerdict::Provisional { reporters: 1, .. }
    ));
    let d2 = dispatch_one(&mut svc, 10);
    assert_eq!(d2.attempt, 2);
    // ...but the identical repeat report is no-progress: the
    // want backs off instead of immediately re-dispatching to
    // the same peer and burning attempts/tokens in a loop.
    assert!(matches!(
        svc.on_shred_response(&d2.peer, d2.nonce, 100, 31, 20),
        ShredResponseVerdict::Provisional { reporters: 1, .. }
    ));
    let outcome = svc.tick(20);
    assert!(outcome.dispatches.is_empty(), "{outcome:?}");
    assert_eq!(outcome.in_backoff, 1, "{outcome:?}");
    // No debit for a possibly-honest provisional report.
    assert_eq!(svc.peer_stats(&d1.peer).unwrap().success_permille, 250);
    // After backoff the want is still alive and dispatchable.
    let d3 = dispatch_one(&mut svc, 20 + 10_000);
    assert_eq!(d3.attempt, 3);
}

#[test]
fn new_provisional_report_still_seeks_corroboration_immediately() {
    // Two peers: first report re-dispatches at once to the other
    // peer, whose corroborating report fulfils the want.
    let mut svc = svc_with_peers(RepairConfig::default(), 2);
    svc.want_highest(100, 0);
    let d1 = dispatch_one(&mut svc, 0);
    assert!(matches!(
        svc.on_shred_response(&d1.peer, d1.nonce, 100, 31, 10),
        ShredResponseVerdict::Provisional { .. }
    ));
    let d2 = dispatch_one(&mut svc, 10);
    assert_ne!(d2.peer, d1.peer);
    assert!(matches!(
        svc.on_shred_response(&d2.peer, d2.nonce, 100, 31, 20),
        ShredResponseVerdict::Fulfilled { .. }
    ));
    assert_eq!(svc.highest_known(100), Some(31));
}

#[test]
fn highest_extent_eviction_retains_near_root() {
    let mut cfg = RepairConfig::default();
    cfg.max_highest_known = 2;
    let mut svc = svc_with_peers(cfg, 1);
    for slot in [100u64, 101, 102] {
        svc.want_highest(slot, slot);
        let d = dispatch_one(&mut svc, slot);
        assert!(matches!(
            svc.on_shred_response_with_evidence(&d.peer, d.nonce, slot, 3, slot, true),
            ShredResponseVerdict::Fulfilled { .. }
        ));
    }
    // Policy (supersedes the expectation that 102
    // displaced 101): a far-future report must not evict
    // nearer-root extent state from a full table. 102 is
    // answered (Fulfilled above) but not retained; the
    // near-root entries stay.
    assert_eq!(svc.highest_known(100), Some(3));
    assert_eq!(svc.highest_known(101), Some(3));
    assert_eq!(svc.highest_known(102), None);
    // A nearer slot still displaces the farthest retained entry.
    svc.want_highest(99, 103);
    let d = dispatch_one(&mut svc, 103);
    assert!(matches!(
        svc.on_shred_response_with_evidence(&d.peer, d.nonce, 99, 3, 103, true),
        ShredResponseVerdict::Fulfilled { .. }
    ));
    assert_eq!(svc.highest_known(99), Some(3));
    assert_eq!(svc.highest_known(100), Some(3));
    assert_eq!(svc.highest_known(101), None, "farthest evicted");
}

// ------------------------------------------------------------------
// Orphan resolution skip: behaviour preserved
// ------------------------------------------------------------------

#[test]
fn unconnected_parent_note_resolves_nothing_and_wants_gap() {
    let mut cfg = RepairConfig::default();
    cfg.root_slot = 90;
    let mut svc = svc_with_peers(cfg, 1);
    svc.want_orphan(100, 0);
    for slot in 200..220 {
        svc.want_orphan(slot, 0);
    }
    match svc.note_slot_parent(100, 95, 10) {
        ParentNote::Recorded {
            resolved,
            gap,
            gap_wanted,
        } => {
            assert!(resolved.is_empty());
            assert_eq!(gap, Some(95));
            assert!(gap_wanted);
        }
        other => panic!("{other:?}"),
    }
    // Connecting the gap resolves both the gap want and the
    // original orphan want; unrelated orphans stay wanted.
    match svc.note_slot_parent(95, 90, 20) {
        ParentNote::Recorded { resolved, gap, .. } => {
            assert_eq!(gap, None);
            assert_eq!(resolved, vec![95, 100]);
        }
        other => panic!("{other:?}"),
    }
    assert!(svc.is_wanted(&RepairKey::Orphan { slot: 210 }));
    assert!(!svc.is_wanted(&RepairKey::Orphan { slot: 100 }));
}

#[test]
fn unconnected_orphan_response_resolves_nothing_and_wants_gap() {
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    svc.want_orphan(100, 0);
    let d = dispatch_one(&mut svc, 0);
    match svc.on_orphan_response(&d.peer, d.nonce, &[(100, 95), (95, 90)], 10) {
        OrphanResponseVerdict::Accepted {
            resolved,
            gap,
            gap_wanted,
        } => {
            assert!(resolved.is_empty());
            assert_eq!(gap, Some(90));
            assert!(gap_wanted);
        }
        other => panic!("{other:?}"),
    }
    // The auto-wanted gap dispatches and, once connected to the
    // root, resolves.
    let d = dispatch_one(&mut svc, 20);
    assert_eq!(d.key, RepairKey::Orphan { slot: 90 });
    match svc.on_orphan_response(&d.peer, d.nonce, &[(90, 0)], 30) {
        OrphanResponseVerdict::Accepted { resolved, gap, .. } => {
            assert_eq!(gap, None);
            // The fulfilled gap want itself is already removed;
            // no other orphan wants were waiting on it.
            assert!(resolved.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert!(svc.is_connected(100));
    assert!(!svc.is_wanted(&RepairKey::Orphan { slot: 90 }));
}

#[test]
fn orphan_want_added_after_connection_still_resolves_on_next_note() {
    // The resolve-scan skip must stay exact: a want created for
    // an already-connected slot is cleaned up by the next parent
    // note even when that note's own slot stays unconnected.
    let mut cfg = RepairConfig::default();
    cfg.root_slot = 90;
    let mut svc = svc_with_peers(cfg, 1);
    svc.note_slot_parent(100, 95, 0);
    svc.note_slot_parent(95, 90, 0);
    assert!(svc.is_connected(100));
    svc.want_orphan(100, 10);
    match svc.note_slot_parent(300, 295, 20) {
        ParentNote::Recorded { resolved, gap, .. } => {
            assert_eq!(gap, Some(295));
            assert_eq!(resolved, vec![100]);
        }
        other => panic!("{other:?}"),
    }
    assert!(!svc.is_wanted(&RepairKey::Orphan { slot: 100 }));
}

// ------------------------------------------------------------------
// Serve gate: unauthenticated reserve + not-have table entry
// ------------------------------------------------------------------

#[test]
fn unauthenticated_serve_cannot_starve_authenticated_peers() {
    // Per-peer budget far exceeds the global budget: without the
    // quarter cap, rotating unauthenticated ids would drain the
    // whole global bucket (4) before any authenticated peer.
    let mut cfg = RepairConfig::default();
    cfg.serve_global_per_sec = 4;
    cfg.serve_global_burst = 4;
    cfg.serve_per_peer_per_sec = 100;
    cfg.serve_per_peer_burst = 100;
    let mut svc = RepairService::new(cfg).unwrap();
    let key = RepairKey::WindowIndex {
        slot: 100,
        index: 0,
    };
    // Unauthenticated burst is capped at global_burst / 4 = 1.
    assert_eq!(
        svc.check_serve_authenticated(&peer_id(1), key, true, 0, false),
        ServeDecision::Serve
    );
    assert_eq!(
        svc.check_serve_authenticated(&peer_id(2), key, true, 0, false),
        ServeDecision::DenyRateLimited
    );
    // The reserved three quarters still serve authenticated peers.
    for seed in 3..=5u8 {
        assert_eq!(
            svc.check_serve(&peer_id(seed), key, true, 0),
            ServeDecision::Serve,
            "seed {seed}"
        );
    }
    assert_eq!(
        svc.check_serve(&peer_id(6), key, true, 0),
        ServeDecision::DenyRateLimited,
        "global bucket now genuinely empty"
    );
    // Sustained: unauthenticated refill is capped at 1/s too.
    assert_eq!(
        svc.check_serve_authenticated(&peer_id(1), key, true, 1_000, false),
        ServeDecision::Serve
    );
    assert_eq!(
        svc.check_serve_authenticated(&peer_id(2), key, true, 1_000, false),
        ServeDecision::DenyRateLimited
    );
    assert_eq!(
        svc.check_serve(&peer_id(3), key, true, 1_000),
        ServeDecision::Serve
    );

    // Tiny global budget (< 4): unauthenticated fails closed,
    // authenticated still serves.
    let mut cfg = RepairConfig::default();
    cfg.serve_global_per_sec = 2;
    cfg.serve_global_burst = 2;
    cfg.serve_per_peer_per_sec = 100;
    cfg.serve_per_peer_burst = 100;
    let mut svc = RepairService::new(cfg).unwrap();
    assert_eq!(
        svc.check_serve_authenticated(&peer_id(1), key, true, 0, false),
        ServeDecision::DenyRateLimited
    );
    assert_eq!(
        svc.check_serve(&peer_id(1), key, true, 0),
        ServeDecision::Serve
    );
}

#[test]
fn not_have_probe_from_new_peer_pins_no_serve_table_entry() {
    let key = RepairKey::WindowIndex {
        slot: 100,
        index: 0,
    };
    // One table slot: a not-have probe must not lock it up.
    let mut cfg = RepairConfig::default();
    cfg.max_serve_peers = 1;
    let mut svc = RepairService::new(cfg).unwrap();
    assert_eq!(
        svc.check_serve(&peer_id(1), key, false, 0),
        ServeDecision::DenyNotHave
    );
    assert_eq!(
        svc.check_serve(&peer_id(2), key, true, 0),
        ServeDecision::Serve,
        "legitimate peer not locked out by the probe"
    );
    // An established peer keeps its entry through a not-have.
    let key2 = RepairKey::WindowIndex {
        slot: 100,
        index: 1,
    };
    assert_eq!(
        svc.check_serve(&peer_id(2), key2, false, 0),
        ServeDecision::DenyNotHave
    );
    assert_eq!(
        svc.check_serve(&peer_id(3), key, true, 0),
        ServeDecision::DenyCapacity,
        "established entry retained"
    );

    // Probing is still charged to the global bucket.
    let mut cfg = RepairConfig::default();
    cfg.serve_global_per_sec = 1;
    cfg.serve_global_burst = 2;
    let mut svc = RepairService::new(cfg).unwrap();
    assert_eq!(
        svc.check_serve(&peer_id(1), key, false, 0),
        ServeDecision::DenyNotHave
    );
    assert_eq!(
        svc.check_serve(&peer_id(2), key, false, 0),
        ServeDecision::DenyNotHave
    );
    assert_eq!(
        svc.check_serve(&peer_id(3), key, true, 0),
        ServeDecision::DenyRateLimited,
        "two probes drained the global burst"
    );
}
