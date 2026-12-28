#![allow(dead_code, clippy::field_reassign_with_default)]
//! Repair request/response bounds, rate
//! limits, nonce/auth, anti-amplification. Included by path like
//! `devnet_repair.rs`; std-only, no network/keys/funds.

#[path = "../src/repair_service.rs"]
mod repair_service;

use std::collections::BTreeSet;
use std::net::SocketAddr;

use repair_service::{
    AncestorHashesVerdict, MAX_INVALID_RESPONSES_PER_REQUEST, MAX_REPAIR_SLOT, MAX_SLOT_AHEAD,
    OrphanResponseVerdict, ParentNote, PeerInfo, Priority, RepairConfig, RepairDispatch, RepairKey,
    RepairService, SERVE_COST_ANCESTOR, SERVE_COST_ORPHAN, SERVE_COST_SHRED, ServeDecision,
    ShredResponseVerdict, WantOutcome, serve_cost,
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
// Nonce / auth
// ------------------------------------------------------------------

#[test]
fn nonce_secret_makes_nonces_nonsequential_unique_and_replay_dead() {
    let run = |secret: [u8; 32]| -> Vec<u32> {
        let mut cfg = RepairConfig::default();
        cfg.global_burst = 1_000;
        cfg.per_peer_burst = 1_000;
        cfg.max_outstanding_per_peer = 512;
        let mut svc = svc_with_peers(cfg, 1);
        assert!(!svc.set_nonce_secret([0u8; 32]), "zero secret rejected");
        assert!(!svc.nonce_secret_set());
        assert!(svc.set_nonce_secret(secret));
        for slot in 100..300 {
            svc.want_shred(slot, 0, 0);
        }
        let nonces: Vec<u32> = svc.tick(0).dispatches.iter().map(|d| d.nonce).collect();
        assert_eq!(nonces.len(), 200);
        assert!(nonces.iter().all(|&n| n != 0));
        let unique: BTreeSet<u32> = nonces.iter().copied().collect();
        assert_eq!(unique.len(), 200, "nonces unique among outstanding");
        nonces
    };
    let a = run([7u8; 32]);
    assert_eq!(a, run([7u8; 32]), "same secret+sequence is deterministic");
    assert_ne!(a, run([8u8; 32]), "different secret, different nonces");
    assert!(
        a.windows(2).any(|w| w[1] != w[0].wrapping_add(1)),
        "not sequential: {a:?}"
    );

    // Replay of a fulfilled (peer, nonce, key) is dead.
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    assert!(svc.set_nonce_secret([9u8; 32]));
    svc.want_shred(100, 5, 0);
    let d = dispatch_one(&mut svc, 0);
    assert!(matches!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 5, 10),
        ShredResponseVerdict::Fulfilled { .. }
    ));
    assert_eq!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 5, 20),
        ShredResponseVerdict::UnknownNonce
    );
    // Rotating the secret does not invalidate outstanding requests.
    svc.want_shred(101, 5, 30);
    let d2 = dispatch_one(&mut svc, 30);
    assert!(svc.set_nonce_secret([10u8; 32]));
    assert!(matches!(
        svc.on_shred_response(&d2.peer, d2.nonce, 101, 5, 40),
        ShredResponseVerdict::Fulfilled { .. }
    ));
}

#[test]
fn wrong_peer_spam_cannot_burn_budget_or_debit_victim() {
    let mut svc = svc_with_peers(RepairConfig::default(), 2);
    svc.want_shred(100, 5, 0);
    let d = dispatch_one(&mut svc, 0);
    let before = svc.peer_stats(&d.peer).unwrap().success_permille;
    for i in 0..50 {
        // Spoofed/unattributable: correct nonce, wrong peer, and
        // unknown nonces. Neither may terminate the request.
        assert!(matches!(
            svc.on_shred_response(&peer_id(200), d.nonce, 100, 5, 10 + i),
            ShredResponseVerdict::WrongPeer { .. }
        ));
        assert_eq!(
            svc.on_shred_response(
                &d.peer,
                d.nonce.wrapping_add(1_000 + i as u32),
                100,
                5,
                10 + i
            ),
            ShredResponseVerdict::UnknownNonce
        );
    }
    assert_eq!(svc.outstanding().len(), 1, "request survives spoof spam");
    assert_eq!(svc.peer_stats(&d.peer).unwrap().success_permille, before);
    assert_eq!(svc.snapshot().metrics.invalid_responses, 0);
    assert!(matches!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 5, 100),
        ShredResponseVerdict::Fulfilled { .. }
    ));
}

#[test]
fn invalid_response_budget_terminates_and_requeues_with_backoff() {
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    svc.want_shred(100, 5, 0);
    let d = dispatch_one(&mut svc, 0);
    for i in 0..MAX_INVALID_RESPONSES_PER_REQUEST {
        assert!(matches!(
            svc.on_shred_response(&d.peer, d.nonce, 100, 6, 10 + u64::from(i)),
            ShredResponseVerdict::KeyMismatch { .. }
        ));
    }
    assert!(svc.outstanding().is_empty(), "budget exhausted: terminated");
    assert!(svc.is_wanted(&RepairKey::WindowIndex {
        slot: 100,
        index: 5
    }));
    let metrics = svc.snapshot().metrics;
    assert_eq!(
        metrics.invalid_responses,
        u64::from(MAX_INVALID_RESPONSES_PER_REQUEST)
    );
    assert_eq!(metrics.response_budget_exhausted, 1);
    assert!(
        svc.peer_stats(&d.peer).unwrap().success_permille < 250,
        "junk-sending peer debited"
    );
    // Backoff: no immediate redispatch at the same instant.
    assert!(svc.tick(20).dispatches.is_empty());
    // A late correct response to the dead nonce is rejected.
    assert_eq!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 5, 30),
        ShredResponseVerdict::UnknownNonce
    );
}

#[test]
fn malformed_orphan_and_ancestor_responses_share_the_budget() {
    // Orphan: 8 malformed chains terminate the request.
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    svc.want_orphan(100, 0);
    let d = dispatch_one(&mut svc, 0);
    for i in 0..MAX_INVALID_RESPONSES_PER_REQUEST {
        assert!(matches!(
            svc.on_orphan_response(&d.peer, d.nonce, &[(99, 98)], 10 + u64::from(i)),
            OrphanResponseVerdict::Malformed { .. }
        ));
    }
    assert!(svc.outstanding().is_empty());
    assert_eq!(svc.snapshot().metrics.response_budget_exhausted, 1);
    assert_eq!(svc.known_parent(99), None, "nothing recorded from junk");

    // Ancestor: huge over-cap slice is rejected by length first,
    // records nothing, and counts toward the budget.
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    svc.want_ancestor_hashes(100, 0);
    let d = dispatch_one(&mut svc, 0);
    let huge: Vec<(u64, [u8; 32])> = (0..100_000u64)
        .map(|i| (100 - (i % 50), [1u8; 32]))
        .collect();
    assert!(matches!(
        svc.on_ancestor_hashes_response(&d.peer, d.nonce, &huge, 10),
        AncestorHashesVerdict::Malformed { .. }
    ));
    assert_eq!(svc.ancestor_hash(100), None);
    assert_eq!(svc.snapshot().metrics.invalid_responses, 1);
}

// ------------------------------------------------------------------
// Request bounds
// ------------------------------------------------------------------

#[test]
fn slot_horizon_bounds_wants_serve_and_parent_notes() {
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    // Absurd slots rejected even before any root/tip is known.
    assert_eq!(svc.want_shred(u64::MAX, 0, 0), WantOutcome::RejectedInvalid);
    assert_eq!(
        svc.want_shred(MAX_REPAIR_SLOT, 0, 0),
        WantOutcome::RejectedInvalid
    );
    // Bootstrap (no root/tip): a real far slot is allowed.
    assert_eq!(svc.want_shred(400_000_000, 0, 0), WantOutcome::Added);
    svc.cancel_want(&RepairKey::WindowIndex {
        slot: 400_000_000,
        index: 0,
    });
    // Once a tip is known, far-future wants are rejected...
    svc.note_observed_tip(1_000);
    svc.note_observed_tip(500); // monotonic: ignored
    assert_eq!(svc.observed_tip(), 1_000);
    assert_eq!(
        svc.want_shred(1_000 + MAX_SLOT_AHEAD, 0, 0),
        WantOutcome::Added
    );
    assert_eq!(
        svc.want_shred(1_001 + MAX_SLOT_AHEAD, 0, 0),
        WantOutcome::RejectedInvalid
    );
    // ...serve of far-future data is invalid (we cannot have it)...
    assert_eq!(
        svc.check_serve(
            &peer_id(9),
            RepairKey::WindowIndex {
                slot: 1_001 + MAX_SLOT_AHEAD,
                index: 0
            },
            true,
            0
        ),
        ServeDecision::DenyInvalid
    );
    // ...and parent notes beyond the horizon are invalid.
    assert_eq!(
        svc.note_slot_parent(1_001 + MAX_SLOT_AHEAD, MAX_SLOT_AHEAD, 0),
        ParentNote::Invalid
    );
    // Absurd tip notes are ignored, not anchoring the horizon.
    svc.note_observed_tip(u64::MAX);
    assert_eq!(svc.observed_tip(), 1_000);
}

#[test]
fn rooted_ancestor_and_parent_records_are_not_stored() {
    let mut cfg = RepairConfig::default();
    cfg.root_slot = 90;
    let mut svc = svc_with_peers(cfg, 1);
    svc.want_ancestor_hashes(100, 0);
    let d = dispatch_one(&mut svc, 0);
    let pairs: Vec<(u64, [u8; 32])> = vec![
        (100, [1u8; 32]),
        (95, [2u8; 32]),
        (90, [3u8; 32]),
        (85, [4u8; 32]),
    ];
    match svc.on_ancestor_hashes_response(&d.peer, d.nonce, &pairs, 10) {
        AncestorHashesVerdict::Accepted { recorded, .. } => assert_eq!(recorded, 2),
        other => panic!("{other:?}"),
    }
    assert_eq!(svc.ancestor_hash(90), None);
    assert_eq!(svc.ancestor_hash(85), None);

    // Orphan chain crossing the root connects without storing
    // rooted links.
    svc.want_orphan(100, 20);
    let d = dispatch_one(&mut svc, 20);
    let verdict = svc.on_orphan_response(&d.peer, d.nonce, &[(100, 95), (95, 90)], 30);
    assert!(matches!(
        verdict,
        OrphanResponseVerdict::Accepted { gap: None, .. }
    ));
    assert!(svc.is_connected(100));
    assert_eq!(svc.known_parent(95), Some(90));
    assert_eq!(svc.snapshot().known_parents, 2); // 100, 95 only
}

#[test]
fn burst_may_not_dwarf_sustained_rate() {
    let mut cfg = RepairConfig::default();
    cfg.serve_per_peer_per_sec = 1;
    cfg.serve_per_peer_burst = 100_000;
    assert!(RepairService::new(cfg).is_err());
    let mut cfg = RepairConfig::default();
    cfg.global_requests_per_sec = 1;
    cfg.global_burst = 100_000;
    assert!(RepairService::new(cfg).is_err());
    // 60x allowance (min 64) is accepted.
    let mut cfg = RepairConfig::default();
    cfg.serve_per_peer_per_sec = 1;
    cfg.serve_per_peer_burst = 64;
    assert!(RepairService::new(cfg).is_ok());
    let mut cfg = RepairConfig::default();
    cfg.per_peer_requests_per_sec = 20;
    cfg.per_peer_burst = 1_200;
    assert!(RepairService::new(cfg).is_ok());
}

// ------------------------------------------------------------------
// Serve anti-amplification
// ------------------------------------------------------------------

#[test]
fn serve_cost_classes_charge_by_response_size() {
    assert_eq!(
        serve_cost(&RepairKey::WindowIndex { slot: 1, index: 0 }),
        SERVE_COST_SHRED
    );
    assert_eq!(
        serve_cost(&RepairKey::HighestWindowIndex { slot: 1 }),
        SERVE_COST_SHRED
    );
    assert_eq!(
        serve_cost(&RepairKey::Orphan { slot: 1 }),
        SERVE_COST_ORPHAN
    );
    assert_eq!(
        serve_cost(&RepairKey::AncestorHashes { slot: 1 }),
        SERVE_COST_ANCESTOR
    );
    // One ancestor serve drains a burst of exactly 8.
    let mut cfg = RepairConfig::default();
    cfg.serve_per_peer_per_sec = 1;
    cfg.serve_per_peer_burst = 8;
    cfg.serve_dedup_ms = 0;
    let mut svc = RepairService::new(cfg).unwrap();
    let peer = peer_id(9);
    assert_eq!(
        svc.check_serve(&peer, RepairKey::AncestorHashes { slot: 100 }, true, 0),
        ServeDecision::Serve
    );
    assert_eq!(
        svc.check_serve(
            &peer,
            RepairKey::WindowIndex {
                slot: 100,
                index: 0
            },
            true,
            0
        ),
        ServeDecision::DenyRateLimited
    );
}

#[test]
fn unauthenticated_serve_shares_one_bucket_and_never_fills_table() {
    let mut cfg = RepairConfig::default();
    cfg.max_serve_peers = 1;
    cfg.serve_per_peer_per_sec = 1;
    cfg.serve_per_peer_burst = 2;
    cfg.serve_dedup_ms = 60_000;
    let mut svc = RepairService::new(cfg).unwrap();
    let key = RepairKey::WindowIndex {
        slot: 100,
        index: 0,
    };
    // Rotating claimed ids: only the shared burst of 2 serves.
    assert_eq!(
        svc.check_serve_authenticated(&peer_id(1), key, true, 0, false),
        ServeDecision::Serve
    );
    assert_eq!(
        svc.check_serve_authenticated(&peer_id(2), key, true, 0, false),
        ServeDecision::Serve
    );
    assert_eq!(
        svc.check_serve_authenticated(&peer_id(3), key, true, 0, false),
        ServeDecision::DenyRateLimited
    );
    // Unauthenticated spam did not fill the 1-slot table nor
    // dedup-poison the key: the authenticated peer still serves.
    assert_eq!(
        svc.check_serve(&peer_id(1), key, true, 0),
        ServeDecision::Serve
    );
    // ...and now the table really is full for another peer.
    assert_eq!(
        svc.check_serve(&peer_id(2), key, true, 0),
        ServeDecision::DenyCapacity
    );
    // Unauthenticated probing (not-have) is charged too.
    let mut cfg = RepairConfig::default();
    cfg.serve_per_peer_per_sec = 1;
    cfg.serve_per_peer_burst = 1;
    let mut svc = RepairService::new(cfg).unwrap();
    assert_eq!(
        svc.check_serve_authenticated(&peer_id(1), key, false, 0, false),
        ServeDecision::DenyNotHave
    );
    assert_eq!(
        svc.check_serve_authenticated(&peer_id(2), key, true, 0, false),
        ServeDecision::DenyRateLimited
    );
}

#[test]
fn serve_capacity_evicts_stalest_not_refreshed_peer() {
    let mut cfg = RepairConfig::default();
    cfg.max_serve_peers = 2;
    cfg.peer_stale_ms = 1_000;
    cfg.serve_dedup_ms = 0;
    let mut svc = RepairService::new(cfg).unwrap();
    let key = |index: u32| RepairKey::WindowIndex { slot: 100, index };
    assert_eq!(
        svc.check_serve(&peer_id(1), key(0), true, 0),
        ServeDecision::Serve
    );
    assert_eq!(
        svc.check_serve(&peer_id(2), key(0), true, 0),
        ServeDecision::Serve
    );
    // Refresh peer 1; peer 2 is now the stalest.
    assert_eq!(
        svc.check_serve(&peer_id(1), key(1), true, 5_000),
        ServeDecision::Serve
    );
    // New peer evicts idle peer 2, not refreshed peer 1.
    assert_eq!(
        svc.check_serve(&peer_id(3), key(0), true, 5_100),
        ServeDecision::Serve
    );
    assert_eq!(
        svc.check_serve(&peer_id(1), key(2), true, 5_200),
        ServeDecision::Serve,
        "peer 1 retained"
    );
}

#[test]
fn serve_dedup_is_hard_capped() {
    let mut cfg = RepairConfig::default();
    cfg.serve_global_per_sec = 100_000;
    cfg.serve_global_burst = 100_000;
    cfg.serve_per_peer_per_sec = 100_000;
    cfg.serve_per_peer_burst = 100_000;
    cfg.serve_dedup_ms = 600_000;
    let mut svc = RepairService::new(cfg).unwrap();
    let peer = peer_id(9);
    let key = |index: u32| RepairKey::WindowIndex { slot: 100, index };
    for index in 0..9_000u32 {
        assert_eq!(
            svc.check_serve(&peer, key(index), true, 0),
            ServeDecision::Serve
        );
    }
    // Most recent key is still deduped...
    assert_eq!(
        svc.check_serve(&peer, key(8_999), true, 0),
        ServeDecision::DenyDuplicate
    );
    // ...but the oldest fell out of the hard-capped window.
    assert_eq!(
        svc.check_serve(&peer, key(0), true, 0),
        ServeDecision::Serve
    );
}

#[test]
fn priority_wants_still_dispatch_after_hardening() {
    // Smoke: normal flow unchanged (want -> tick -> fulfil).
    let mut svc = svc_with_peers(RepairConfig::default(), 2);
    assert_eq!(
        svc.want(
            RepairKey::WindowIndex {
                slot: 100,
                index: 0
            },
            Priority::High,
            0
        ),
        WantOutcome::Added
    );
    let d = dispatch_one(&mut svc, 0);
    assert!(matches!(
        svc.on_shred_response(&d.peer, d.nonce, 100, 0, 5),
        ShredResponseVerdict::Fulfilled { .. }
    ));
}
