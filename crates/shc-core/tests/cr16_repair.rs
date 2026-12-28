#![allow(dead_code, clippy::field_reassign_with_default)]
//! (track 16/20): repair peer selection, throttling,
//! outstanding tracking, and orphan/ancestor resolution against
//! the local blockstore model, with response-matching /
//! forgery-rejection tests.
//!
//! Path-included like `cont05_repair.rs`; std-only, no network,
//! no keys, no funds. Everything here is a local model test:
//! see `REPAIR_LIVE_PROOF_REMAINDER` for what is NOT proven
//! (no live Devnet peer, no UDP/QUIC, no real blockstore).

#[path = "../src/repair_service.rs"]
mod repair_service;

use std::net::SocketAddr;

use repair_service::{
    AncestorHashesVerdict, BlockstoreNote, LocalBlockstore, OrphanResponseVerdict, PeerInfo,
    Priority, REPAIR_LIVE_PROOF_REMAINDER, RepairConfig, RepairDispatch, RepairKey, RepairService,
    ServeDecision, ShredResponseVerdict,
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

fn cfg_root100() -> RepairConfig {
    let mut cfg = RepairConfig::default();
    cfg.root_slot = 100;
    cfg
}

fn svc_with_peers(cfg: RepairConfig, n: u8) -> RepairService {
    let mut svc = RepairService::new(cfg).unwrap();
    for seed in 1..=n {
        svc.upsert_peer(info(seed), 0);
    }
    svc
}

fn dispatch_for(svc: &mut RepairService, now: u64, key: RepairKey) -> RepairDispatch {
    let outcome = svc.tick(now);
    outcome
        .dispatches
        .iter()
        .find(|d| d.key == key)
        .copied()
        .unwrap_or_else(|| panic!("no dispatch for {key:?} in {outcome:?}"))
}

fn hash(seed: u8) -> [u8; 32] {
    [seed; 32]
}

// ------------------------------------------------------------------
// Local blockstore model: ground-truth recording rules
// ------------------------------------------------------------------

#[test]
fn blockstore_conflicts_are_atomic_and_capacity_fails_closed() {
    assert!(LocalBlockstore::new(100, 0).is_err());
    assert!(LocalBlockstore::new(100, usize::MAX).is_err());

    let mut store = LocalBlockstore::new(100, 2).unwrap();
    assert_eq!(
        store.note_slot(101, Some(100), Some(hash(1))),
        BlockstoreNote::Recorded
    );
    // Contradicting parent AND hash: nothing changes, no partial.
    assert_eq!(
        store.note_slot(101, Some(99), Some(hash(2))),
        BlockstoreNote::Conflict
    );
    assert_eq!(store.parent(101), Some(100));
    assert_eq!(store.block_hash(101), Some(hash(1)));
    assert_eq!(
        store.note_slot(101, Some(100), Some(hash(1))),
        BlockstoreNote::AlreadyKnown
    );
    assert!(matches!(
        store.note_slot(102, Some(102), None),
        BlockstoreNote::Invalid { .. }
    ));
    assert!(matches!(
        store.note_slot(102, None, Some([0u8; 32])),
        BlockstoreNote::Invalid { .. }
    ));
    assert_eq!(
        store.note_slot(99, Some(98), None),
        BlockstoreNote::Rooted { root_slot: 100 }
    );

    // Capacity: ground truth is never evicted to make room.
    assert_eq!(
        store.note_slot(102, Some(101), Some(hash(2))),
        BlockstoreNote::Recorded
    );
    assert_eq!(
        store.note_slot(103, Some(102), None),
        BlockstoreNote::RejectedCapacity
    );
    assert_eq!(store.parent(101), Some(100), "known truth retained");
    // Advancing the root prunes below it, keeps the anchor.
    assert_eq!(store.set_root(102), 1);
    assert_eq!(store.parent(101), None);
    assert_eq!(store.parent(102), Some(101), "root anchor retained");
    assert_eq!(
        store.note_slot(103, Some(102), None),
        BlockstoreNote::Recorded
    );
    assert_eq!(store.set_root(50), 0, "root never moves backwards");
}

#[test]
fn blockstore_extent_and_missing_indices_are_exact() {
    let mut store = LocalBlockstore::new(100, 16).unwrap();
    // Unknown extent is not an empty slot.
    store.note_slot(110, Some(100), None);
    assert_eq!(store.missing_indices(110, usize::MAX), None);
    assert!(!store.is_complete(110));

    assert_eq!(store.record_shred(110, 5, true), BlockstoreNote::Recorded);
    assert_eq!(store.known_extent(110), Some(5));
    // Past the known extent, and a contradicting last-in-slot
    // flag, are conflicts that record nothing.
    assert_eq!(store.record_shred(110, 6, false), BlockstoreNote::Conflict);
    assert_eq!(store.record_shred(110, 3, true), BlockstoreNote::Conflict);
    assert!(!store.has_shred(110, 6));
    assert!(!store.has_shred(110, 3));
    assert_eq!(store.record_shred(110, 4, false), BlockstoreNote::Recorded);
    assert_eq!(
        store.record_shred(110, 4, false),
        BlockstoreNote::AlreadyKnown
    );
    assert_eq!(
        store.missing_indices(110, usize::MAX),
        Some(vec![0, 1, 2, 3])
    );
    assert_eq!(store.missing_indices(110, 2), Some(vec![0, 1]));
    for index in 0..=3 {
        assert_eq!(
            store.record_shred(110, index, false),
            BlockstoreNote::Recorded
        );
    }
    assert!(store.is_complete(110));
    assert_eq!(store.missing_indices(110, usize::MAX), Some(vec![]));
    assert_eq!(store.total_shreds(), 6);
}

#[test]
fn blockstore_serve_payloads_stop_at_unknown_truth() {
    let mut store = LocalBlockstore::new(100, 16).unwrap();
    store.note_slot(101, Some(100), Some(hash(1)));
    store.note_slot(102, Some(101), Some(hash(2)));
    store.note_slot(103, Some(102), None); // hash unknown
    store.note_slot(104, Some(103), Some(hash(4)));

    assert_eq!(
        store.orphan_chain(104),
        Some(vec![(104, 103), (103, 102), (102, 101), (101, 100)])
    );
    assert_eq!(
        store.orphan_chain(105),
        None,
        "unknown parent: serve nothing"
    );
    assert_eq!(
        store.ancestor_hashes(102),
        Some(vec![(102, hash(2)), (101, hash(1))]),
        "stops at the root anchor whose hash is unknown"
    );
    assert_eq!(
        store.ancestor_hashes(104),
        Some(vec![(104, hash(4))]),
        "never skips an unknown ancestor hash"
    );
    assert_eq!(store.ancestor_hashes(103), None);

    assert!(store.has(&RepairKey::Orphan { slot: 104 }));
    assert!(!store.has(&RepairKey::Orphan { slot: 105 }));
    assert!(store.has(&RepairKey::AncestorHashes { slot: 104 }));
    assert!(!store.has(&RepairKey::AncestorHashes { slot: 103 }));
    assert!(!store.has(&RepairKey::HighestWindowIndex { slot: 104 }));
    store.record_shred(104, 0, true);
    assert!(store.has(&RepairKey::HighestWindowIndex { slot: 104 }));
    assert!(store.has(&RepairKey::WindowIndex {
        slot: 104,
        index: 0
    }));
    assert!(!store.has(&RepairKey::WindowIndex {
        slot: 104,
        index: 1
    }));
}

// ------------------------------------------------------------------
// Want derivation from the blockstore
// ------------------------------------------------------------------

#[test]
fn sync_derives_missing_wants_and_cancels_held_wants() {
    let mut svc = svc_with_peers(cfg_root100(), 2);
    let mut store = LocalBlockstore::new(100, 16).unwrap();
    store.note_slot(110, Some(109), Some(hash(9)));
    store.record_shred(110, 4, true); // extent 4
    store.record_shred(110, 0, false);
    store.record_shred(110, 2, false);
    // Stale wants local truth makes pointless.
    svc.want_shred(110, 0, 0);
    svc.want_highest(110, 0);
    svc.want_orphan(110, 0);
    svc.want_ancestor_hashes(110, 0);

    let out = svc.sync_wants_from_blockstore(&store, 110, Priority::Normal, true, 0);
    assert_eq!(out.missing_wanted, 2, "{out:?}"); // indices 1 and 3
    assert_eq!(out.stale_wants_cancelled, 4, "{out:?}");
    assert!(!out.orphan_wanted && !out.highest_wanted && !out.ancestor_hashes_wanted);
    assert!(svc.is_wanted(&RepairKey::WindowIndex {
        slot: 110,
        index: 1
    }));
    assert!(svc.is_wanted(&RepairKey::WindowIndex {
        slot: 110,
        index: 3
    }));
    assert!(!svc.is_wanted(&RepairKey::WindowIndex {
        slot: 110,
        index: 0
    }));
    // Parent 109 is known as a link but its own parent is the
    // ancestry gap, so the gap is wanted instead of slot 110.
    assert!(svc.is_wanted(&RepairKey::Orphan { slot: 109 }));
    assert!(!svc.is_connected(110));

    let again = svc.sync_wants_from_blockstore(&store, 110, Priority::Normal, true, 0);
    assert_eq!(again.missing_wanted, 0);
    assert_eq!(again.missing_already_wanted, 2);
    assert_eq!(again.stale_wants_cancelled, 0);

    // A slot the store knows nothing about: orphan + extent +
    // (on caller policy) ancestor hashes, no per-index wants.
    let unknown = svc.sync_wants_from_blockstore(&store, 111, Priority::Normal, true, 0);
    assert!(unknown.orphan_wanted && unknown.highest_wanted && unknown.ancestor_hashes_wanted);
    assert_eq!(unknown.missing_wanted, 0);
    // Without the policy flag, no ancestor-hash want is implied.
    let no_hash = svc.sync_wants_from_blockstore(&store, 112, Priority::Normal, false, 0);
    assert!(no_hash.orphan_wanted && no_hash.highest_wanted);
    assert!(!no_hash.ancestor_hashes_wanted);

    assert!(
        svc.sync_wants_from_blockstore(&store, 100, Priority::Normal, true, 0)
            .rooted
    );
    assert!(
        svc.sync_wants_from_blockstore(&store, u64::MAX, Priority::Normal, true, 0)
            .invalid
    );
}

#[test]
fn sync_local_parent_overrides_forged_link_and_resolves_descendants() {
    let mut svc = svc_with_peers(cfg_root100(), 1);
    // A forged orphan chain was recorded before local truth was
    // seeded: 110 -> 105 (gap), descendant 111 -> 110 wanted.
    svc.want_orphan(111, 0);
    svc.note_slot_parent(111, 110, 0);
    svc.note_slot_parent(110, 105, 0);
    assert_eq!(svc.known_parent(110), Some(105));
    assert!(!svc.is_connected(111));

    // Local truth: 110's parent is the root. Sync corrects the
    // recorded link and resolves the descendant orphan want.
    let mut store = LocalBlockstore::new(100, 16).unwrap();
    store.note_slot(110, Some(100), None);
    svc.sync_wants_from_blockstore(&store, 110, Priority::Normal, false, 0);
    assert_eq!(svc.known_parent(110), Some(100));
    assert!(svc.is_connected(111));
    assert!(!svc.is_wanted(&RepairKey::Orphan { slot: 111 }));
    assert!(!svc.is_wanted(&RepairKey::Orphan { slot: 110 }));
}

// ------------------------------------------------------------------
// Forgery rejection: checked responses vs local ground truth
// ------------------------------------------------------------------

#[test]
fn checked_orphan_forgery_rejected_honest_chain_accepted() {
    let mut svc = svc_with_peers(cfg_root100(), 2);
    let mut store = LocalBlockstore::new(100, 16).unwrap();
    store.note_slot(110, Some(109), None);
    store.note_slot(109, Some(108), None);

    svc.want_orphan(110, 0);
    let d = dispatch_for(&mut svc, 0, RepairKey::Orphan { slot: 110 });
    let forged = [(110, 107), (107, 106)];

    // Wrong peer presenting the forged chain: unattributable,
    // debits nobody, consumes nothing.
    let other = if d.peer == peer_id(1) {
        peer_id(2)
    } else {
        peer_id(1)
    };
    assert!(matches!(
        svc.on_orphan_response_checked(&other, d.nonce, &forged, &store, 10),
        OrphanResponseVerdict::WrongPeer { .. }
    ));
    assert_eq!(
        svc.on_orphan_response_checked(&d.peer, d.nonce ^ 0xdead, &forged, &store, 10),
        OrphanResponseVerdict::UnknownNonce
    );
    assert_eq!(svc.peer_stats(&d.peer).unwrap().conflicts, 0);

    // Expected peer, forged parent vs local truth: rejected,
    // nothing recorded, want stays outstanding, peer debited.
    let before = svc.peer_stats(&d.peer).unwrap();
    assert_eq!(
        svc.on_orphan_response_checked(&d.peer, d.nonce, &forged, &store, 10),
        OrphanResponseVerdict::Malformed {
            reason: "parent conflicts with local blockstore"
        }
    );
    assert_eq!(svc.known_parent(110), None, "forged link not recorded");
    assert_eq!(svc.outstanding().len(), 1, "want stays outstanding");
    let after = svc.peer_stats(&d.peer).unwrap();
    assert_eq!(after.conflicts, before.conflicts + 1);
    assert!(after.success_permille < before.success_permille);
    assert_eq!(after.fulfilled, 0);

    // Honest chain matching local truth: accepted, gap wanted.
    assert_eq!(
        svc.on_orphan_response_checked(&d.peer, d.nonce, &[(110, 109), (109, 108)], &store, 20),
        OrphanResponseVerdict::Accepted {
            resolved: vec![],
            gap: Some(108),
            gap_wanted: true,
        }
    );
    assert_eq!(svc.known_parent(110), Some(109));
    assert!(svc.is_wanted(&RepairKey::Orphan { slot: 108 }));
    // Replay of the fulfilled nonce matches nothing.
    assert_eq!(
        svc.on_orphan_response_checked(&d.peer, d.nonce, &[(110, 109)], &store, 30),
        OrphanResponseVerdict::UnknownNonce
    );
}

#[test]
fn checked_ancestor_forgery_rejects_whole_response_atomically() {
    let mut svc = svc_with_peers(cfg_root100(), 1);
    let mut store = LocalBlockstore::new(100, 16).unwrap();
    store.note_slot(110, Some(109), Some(hash(1)));
    store.note_slot(109, Some(108), Some(hash(2)));

    svc.want_ancestor_hashes(110, 0);
    let d = dispatch_for(&mut svc, 0, RepairKey::AncestorHashes { slot: 110 });
    // Honest first pair, forged second: the honest prefix must
    // not be recorded either (no riding in behind honest pairs,
    // no first-writer poisoning of a locally known slot).
    assert_eq!(
        svc.on_ancestor_hashes_response_checked(
            &d.peer,
            d.nonce,
            &[(110, hash(1)), (109, hash(0xee))],
            &store,
            10,
        ),
        AncestorHashesVerdict::Conflict { slot: 109 }
    );
    assert_eq!(svc.ancestor_hash(110), None);
    assert_eq!(svc.ancestor_hash(109), None);
    assert_eq!(svc.outstanding().len(), 1);
    assert_eq!(svc.peer_stats(&d.peer).unwrap().conflicts, 1);

    assert_eq!(
        svc.on_ancestor_hashes_response_checked(
            &d.peer,
            d.nonce,
            &[(110, hash(1)), (109, hash(2))],
            &store,
            20,
        ),
        AncestorHashesVerdict::Accepted {
            recorded: 2,
            already_known: 0,
        }
    );
    assert_eq!(svc.ancestor_hash(110), Some(hash(1)));
}

#[test]
fn checked_shred_and_extent_forgery_rejected_local_extent_fulfils() {
    let mut svc = svc_with_peers(cfg_root100(), 1);
    let mut store = LocalBlockstore::new(100, 16).unwrap();
    store.note_slot(110, Some(100), None);
    store.record_shred(110, 4, true); // extent 4

    // A shred index past the known extent cannot exist.
    svc.want_shred(110, 7, 0);
    let d = dispatch_for(
        &mut svc,
        0,
        RepairKey::WindowIndex {
            slot: 110,
            index: 7,
        },
    );
    assert!(matches!(
        svc.on_shred_response_checked(&d.peer, d.nonce, 110, 7, &store, 10),
        ShredResponseVerdict::KeyMismatch { .. }
    ));
    assert_eq!(svc.outstanding().len(), 1);
    assert_eq!(svc.peer_stats(&d.peer).unwrap().conflicts, 1);
    assert!(svc.cancel_want(&RepairKey::WindowIndex {
        slot: 110,
        index: 7
    }));

    // Inflated and deflated extent reports are both forgeries
    // against local truth; neither records a provisional report.
    svc.want_highest(110, 20);
    let d = dispatch_for(&mut svc, 20, RepairKey::HighestWindowIndex { slot: 110 });
    for reported in [99, 2] {
        assert!(matches!(
            svc.on_shred_response_checked(&d.peer, d.nonce, 110, reported, &store, 30),
            ShredResponseVerdict::KeyMismatch { .. }
        ));
    }
    assert_eq!(svc.highest_known(110), None);
    assert_eq!(svc.highest_reporters(110), 0);
    // The exact local extent is corroborated by ground truth:
    // fulfils immediately, no second peer needed.
    assert!(matches!(
        svc.on_shred_response_checked(&d.peer, d.nonce, 110, 4, &store, 40),
        ShredResponseVerdict::Fulfilled { .. }
    ));
    assert_eq!(svc.highest_known(110), Some(4));
}

// ------------------------------------------------------------------
// Peer selection, throttling, outstanding tracking
// ------------------------------------------------------------------

#[test]
fn peer_selection_excludes_ineligible_and_retry_avoids_previous() {
    let mut cfg = cfg_root100();
    cfg.shred_version = 7;
    cfg.require_stake = true;
    let mut svc = RepairService::new(cfg).unwrap();
    // 1: private endpoint, 2: wrong version, 3: zero stake,
    // 4: no endpoint — all ineligible. 5: eligible, small stake.
    // 6: eligible, large stake (stake bucket dominates the
    // rendezvous tie-break, so selection is deterministic).
    svc.upsert_peer(
        PeerInfo {
            endpoint: Some(SocketAddr::from(([127, 0, 0, 1], 8000))),
            shred_version: 7,
            ..info(1)
        },
        0,
    );
    svc.upsert_peer(
        PeerInfo {
            shred_version: 6,
            ..info(2)
        },
        0,
    );
    svc.upsert_peer(
        PeerInfo {
            stake: 0,
            shred_version: 7,
            ..info(3)
        },
        0,
    );
    svc.upsert_peer(
        PeerInfo {
            endpoint: None,
            shred_version: 7,
            ..info(4)
        },
        0,
    );
    svc.upsert_peer(
        PeerInfo {
            shred_version: 7,
            ..info(5)
        },
        0,
    );
    svc.upsert_peer(
        PeerInfo {
            stake: 1_000_000_000,
            shred_version: 7,
            ..info(6)
        },
        0,
    );

    svc.want_shred(110, 0, 0);
    let d1 = dispatch_for(
        &mut svc,
        0,
        RepairKey::WindowIndex {
            slot: 110,
            index: 0,
        },
    );
    assert_eq!(d1.peer, peer_id(6), "highest-scored eligible peer");

    // Timeout, then retry after backoff: the previous peer is
    // avoided while any alternative exists, despite its stake.
    let timed = svc.tick(d1.deadline_ms + 1);
    assert_eq!(timed.timed_out, 1);
    assert_eq!(timed.in_backoff, 1);
    let d2 = dispatch_for(
        &mut svc,
        d1.deadline_ms + 2_000,
        RepairKey::WindowIndex {
            slot: 110,
            index: 0,
        },
    );
    assert_eq!(d2.attempt, 2);
    assert_eq!(d2.peer, peer_id(5), "retry avoids the previous peer");
    assert_ne!(d2.nonce, d1.nonce);
}

#[test]
fn peer_selection_stale_peer_is_no_peer_not_throttled() {
    let mut cfg = cfg_root100();
    cfg.peer_stale_ms = 1_000;
    let mut svc = svc_with_peers(cfg, 1);
    svc.want_shred(110, 0, 0);
    let outcome = svc.tick(2_000);
    assert!(outcome.dispatches.is_empty());
    assert_eq!(outcome.no_peer, 1);
    assert_eq!(outcome.throttled, 0);
    // A liveness refresh makes the same peer selectable again.
    svc.note_peer_seen(&peer_id(1), 2_000);
    assert_eq!(svc.tick(2_000).dispatches.len(), 1);
}

#[test]
fn throttling_global_bucket_per_peer_cap_and_cost_classes() {
    // Global bucket: burst 3, refill 1/s.
    let mut cfg = cfg_root100();
    cfg.global_requests_per_sec = 1;
    cfg.global_burst = 3;
    let mut svc = svc_with_peers(cfg, 2);
    for slot in 110..115 {
        svc.want_shred(slot, 0, 0);
    }
    let first = svc.tick(0);
    assert_eq!(first.dispatches.len(), 3);
    assert_eq!(first.throttled, 2);
    assert_eq!(first.no_peer, 0);
    // One second later exactly one more token exists.
    let second = svc.tick(1_000);
    assert_eq!(second.dispatches.len(), 1);
    assert_eq!(second.throttled, 1);
    assert_eq!(second.already_outstanding, 3);

    // Per-peer outstanding cap: saturated peer is throttled,
    // not "no peer".
    let mut cfg = cfg_root100();
    cfg.max_outstanding_per_peer = 1;
    let mut svc = svc_with_peers(cfg, 1);
    for slot in 110..113 {
        svc.want_shred(slot, 0, 0);
    }
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 1);
    assert_eq!(outcome.throttled, 2);
    assert_eq!(outcome.no_peer, 0);

    // Cost classes: an ancestor request (cost 8) cannot be
    // bought with a per-peer burst of 4, while a shred
    // (cost 1) to the same peer still dispatches.
    let mut cfg = cfg_root100();
    cfg.per_peer_requests_per_sec = 1;
    cfg.per_peer_burst = 4;
    let mut svc = svc_with_peers(cfg, 1);
    svc.want_ancestor_hashes(110, 0);
    svc.want_shred(111, 0, 0);
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 1);
    assert_eq!(
        outcome.dispatches[0].key,
        RepairKey::WindowIndex {
            slot: 111,
            index: 0
        }
    );
    assert_eq!(outcome.throttled, 1);
}

#[test]
fn outstanding_timeout_backoff_abandon_and_peer_removal() {
    let mut cfg = cfg_root100();
    cfg.max_attempts = 2;
    cfg.request_timeout_ms = 1_000;
    let mut svc = svc_with_peers(cfg, 2);
    svc.want_shred(110, 0, 0);
    let d1 = dispatch_for(
        &mut svc,
        0,
        RepairKey::WindowIndex {
            slot: 110,
            index: 0,
        },
    );
    let outstanding = svc.outstanding();
    assert_eq!(outstanding.len(), 1);
    assert_eq!(outstanding[0].nonce, d1.nonce);
    assert_eq!(outstanding[0].peer, d1.peer);
    assert_eq!(outstanding[0].deadline_ms, 1_000);

    // At the deadline: not yet expired. Past it: timeout +
    // backoff, no dispatch, no abandonment yet.
    assert_eq!(svc.tick(1_000).timed_out, 0);
    let expired = svc.tick(1_001);
    assert_eq!(expired.timed_out, 1);
    assert_eq!(expired.in_backoff, 1);
    assert!(expired.abandoned.is_empty());
    // A late response from the timed-out request matches nothing.
    assert_eq!(
        svc.on_shred_response(&d1.peer, d1.nonce, 110, 0, 1_100),
        ShredResponseVerdict::UnknownNonce
    );

    let d2 = dispatch_for(
        &mut svc,
        3_000,
        RepairKey::WindowIndex {
            slot: 110,
            index: 0,
        },
    );
    assert_eq!(d2.attempt, 2);
    let expired = svc.tick(d2.deadline_ms + 1);
    assert_eq!(expired.timed_out, 1);
    assert_eq!(expired.abandoned.len(), 1);
    assert_eq!(expired.abandoned[0].attempts, 2);
    assert!(!svc.is_wanted(&RepairKey::WindowIndex {
        slot: 110,
        index: 0
    }));

    // Peer removal requeues immediately (no backoff, no
    // penalty) and the removed peer's nonce is dead.
    svc.want_shred(111, 0, 5_000);
    let d = dispatch_for(
        &mut svc,
        5_000,
        RepairKey::WindowIndex {
            slot: 111,
            index: 0,
        },
    );
    assert!(svc.remove_peer(&d.peer, 5_100).is_empty());
    let d2 = dispatch_for(
        &mut svc,
        5_100,
        RepairKey::WindowIndex {
            slot: 111,
            index: 0,
        },
    );
    assert_ne!(d2.peer, d.peer);
    assert_eq!(
        svc.on_shred_response(&d.peer, d.nonce, 111, 0, 5_200),
        ShredResponseVerdict::UnknownNonce
    );
    assert!(matches!(
        svc.on_shred_response(&d2.peer, d2.nonce, 111, 0, 5_200),
        ShredResponseVerdict::Fulfilled { .. }
    ));
    // Replay after fulfilment matches nothing.
    assert_eq!(
        svc.on_shred_response(&d2.peer, d2.nonce, 111, 0, 5_300),
        ShredResponseVerdict::UnknownNonce
    );
}

// ------------------------------------------------------------------
// Serve gate from blockstore + end-to-end loop + honest label
// ------------------------------------------------------------------

#[test]
fn serve_gate_reads_have_from_blockstore() {
    let mut svc = svc_with_peers(cfg_root100(), 1);
    let mut store = LocalBlockstore::new(100, 16).unwrap();
    store.note_slot(110, Some(100), None); // hash unknown
    store.record_shred(110, 1, true); // extent 1, held {1}

    let held = RepairKey::WindowIndex {
        slot: 110,
        index: 1,
    };
    assert_eq!(
        svc.check_serve_from_blockstore(&peer_id(9), held, &store, 0, true),
        ServeDecision::Serve
    );
    assert_eq!(
        svc.check_serve_from_blockstore(&peer_id(9), held, &store, 10, true),
        ServeDecision::DenyDuplicate
    );
    assert_eq!(
        svc.check_serve_from_blockstore(
            &peer_id(9),
            RepairKey::WindowIndex {
                slot: 110,
                index: 0
            },
            &store,
            20,
            true,
        ),
        ServeDecision::DenyNotHave,
        "missing index is not served on a caller's say-so"
    );
    assert_eq!(
        svc.check_serve_from_blockstore(
            &peer_id(9),
            RepairKey::Orphan { slot: 110 },
            &store,
            30,
            true,
        ),
        ServeDecision::Serve
    );
    assert_eq!(
        svc.check_serve_from_blockstore(
            &peer_id(9),
            RepairKey::AncestorHashes { slot: 110 },
            &store,
            40,
            true,
        ),
        ServeDecision::DenyNotHave
    );
}

#[test]
fn end_to_end_blockstore_repair_loop_completes_slot() {
    let mut svc = svc_with_peers(cfg_root100(), 2);
    let mut store = LocalBlockstore::new(100, 16).unwrap();
    store.note_slot(110, Some(100), Some(hash(7)));
    store.record_shred(110, 3, true); // extent 3
    store.record_shred(110, 0, false);

    let out = svc.sync_wants_from_blockstore(&store, 110, Priority::High, false, 0);
    assert_eq!(out.missing_wanted, 2); // indices 1, 2
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 2);
    for dispatch in &outcome.dispatches {
        let RepairKey::WindowIndex { slot, index } = dispatch.key else {
            panic!("unexpected dispatch {dispatch:?}");
        };
        // A wrong peer cannot fulfil it, even with the nonce.
        let wrong = if dispatch.peer == peer_id(1) {
            peer_id(2)
        } else {
            peer_id(1)
        };
        assert!(matches!(
            svc.on_shred_response_checked(&wrong, dispatch.nonce, slot, index, &store, 10),
            ShredResponseVerdict::WrongPeer { .. }
        ));
        assert!(matches!(
            svc.on_shred_response_checked(&dispatch.peer, dispatch.nonce, slot, index, &store, 10),
            ShredResponseVerdict::Fulfilled { .. }
        ));
        // Caller verified the shred bytes (its job) and only
        // then seeds local truth.
        assert_eq!(
            store.record_shred(slot, index, false),
            BlockstoreNote::Recorded
        );
    }
    assert!(store.is_complete(110));
    let out = svc.sync_wants_from_blockstore(&store, 110, Priority::High, false, 20);
    assert_eq!(out.missing_wanted, 0);
    assert_eq!(svc.snapshot().wants, 0);
    assert_eq!(svc.snapshot().outstanding, 0);
}

#[test]
fn live_proof_remainder_is_labelled_not_claimed() {
    assert!(REPAIR_LIVE_PROOF_REMAINDER.contains("live-proof remainder"));
    assert!(REPAIR_LIVE_PROOF_REMAINDER.contains("no live Devnet peer contacted"));
    assert!(REPAIR_LIVE_PROOF_REMAINDER.contains("no UDP/QUIC"));
    assert!(REPAIR_LIVE_PROOF_REMAINDER.contains("no real blockstore"));
    assert!(REPAIR_LIVE_PROOF_REMAINDER.contains("no Devnet join/vote"));
    let svc = svc_with_peers(cfg_root100(), 0);
    assert!(svc.snapshot().label.contains("local blockstore model"));
    assert!(svc.snapshot().label.contains("no peer contacted"));
}
