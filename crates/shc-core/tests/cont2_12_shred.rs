//! Shred/repair anti-amplification, Merkle,
//! and bounds regressions for `shred_ingest` + `repair_service`.
//!
//! Covers: config hard caps (rates/bursts/timeouts/horizon,
//! burst-vs-rate ratio), absolute slot bound + absurd-root
//! refusal before Merkle/signature work, payload-length
//! accounting clamp, response-size-weighted repair planning
//! cost, repair nonce uniqueness + replay rejection, fair-share
//! candidate generation, orphan resolution after a shred flood,
//! authenticated-duplicate fast path (exact copy only; wrong
//! leader / tampered / conflicted-slot copies still take the
//! full path), serve-gate not-have probe rotation, tick
//! no-dispatch outcome counting, and eligible-only peer
//! selection. Synthetic signed FEC sets only; no peer contacted,
//! no Agave-compatibility or Devnet-join claim.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use shc_core::auth::sign_message;
use shc_core::hash::sha256;
use shc_core::repair_service as repair;
use shc_core::shred_ingest::*;

const VERSION: u16 = 42;
const LEADER_SEED: [u8; 32] = [7u8; 32];

fn leader_key() -> [u8; 32] {
    sign_message(&LEADER_SEED, b"probe").1
}

/// One synthetic signed 32 data + 32 coding FEC set (same
/// construction as `cont04_shred.rs`).
fn signed_fec_set(
    slot: u64,
    fec: u32,
    chained_root: [u8; 32],
    last_in_slot: bool,
    parent_offset: u16,
    payload_tag: u8,
) -> (Vec<Vec<u8>>, [u8; 32]) {
    let mut shreds: Vec<Vec<u8>> = Vec::new();
    for i in 0..32u32 {
        let mut d: Vec<u8> = (0..1203)
            .map(|j| ((j * 7 + usize::from(payload_tag)) % 256) as u8)
            .collect();
        d[64] = 0x96;
        d[65..73].copy_from_slice(&slot.to_le_bytes());
        d[73..77].copy_from_slice(&(fec + i).to_le_bytes());
        d[77..79].copy_from_slice(&VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&fec.to_le_bytes());
        d[83..85].copy_from_slice(&parent_offset.to_le_bytes());
        d[85] = if i == 31 && last_in_slot { 0xc0 } else { 0 };
        d[86..88].copy_from_slice(&1051u16.to_le_bytes());
        shreds.push(d);
    }
    for pos in 0..32u32 {
        let mut d: Vec<u8> = (0..1228)
            .map(|j| ((j * 5 + usize::from(payload_tag)) % 256) as u8)
            .collect();
        d[64] = 0x66;
        d[65..73].copy_from_slice(&slot.to_le_bytes());
        d[73..77].copy_from_slice(&(fec + pos).to_le_bytes());
        d[77..79].copy_from_slice(&VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&fec.to_le_bytes());
        d[83..85].copy_from_slice(&32u16.to_le_bytes());
        d[85..87].copy_from_slice(&32u16.to_le_bytes());
        d[87..89].copy_from_slice(&(pos as u16).to_le_bytes());
        shreds.push(d);
    }
    for (leaf, shred) in shreds.iter_mut().enumerate() {
        let proof_start = if leaf < 32 { 1083 } else { 1108 };
        shred[proof_start - 32..proof_start].copy_from_slice(&chained_root);
    }
    let mut level: Vec<[u8; 32]> = shreds
        .iter()
        .enumerate()
        .map(|(leaf, shred)| {
            let proof_start = if leaf < 32 { 1083 } else { 1108 };
            let mut input = vec![0x00];
            input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_LEAF");
            input.extend_from_slice(&shred[64..proof_start]);
            sha256(&input)
        })
        .collect();
    let mut levels = vec![level.clone()];
    while level.len() > 1 {
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let mut input = vec![0x01];
                input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_NODE");
                input.extend_from_slice(&pair[0][..20]);
                input.extend_from_slice(&pair[1][..20]);
                sha256(&input)
            })
            .collect();
        levels.push(level.clone());
    }
    let root = levels.last().unwrap()[0];
    for (leaf, shred) in shreds.iter_mut().enumerate() {
        let proof_start = if leaf < 32 { 1083 } else { 1108 };
        let mut index = leaf;
        for (depth, level) in levels.iter().take(6).enumerate() {
            let sibling = level[index ^ 1];
            let at = proof_start + depth * 20;
            shred[at..at + 20].copy_from_slice(&sibling[..20]);
            index /= 2;
        }
    }
    let (signature, _) = sign_message(&LEADER_SEED, &root);
    for shred in &mut shreds {
        shred[..64].copy_from_slice(&signature);
    }
    (shreds, root)
}

fn auth(ing: &mut ShredIngest, datagram: &[u8], now: u64) -> AuthIngestOutcome {
    ing.ingest_authenticated(
        datagram,
        &leader_key(),
        Some(VERSION),
        ShredSource::Turbine,
        now,
    )
}

fn plain(slot: u64, kind: ShredKind, index: u32, last: bool, digest: [u8; 32]) -> IngestShred {
    IngestShred {
        slot,
        kind,
        index,
        fec_set_index: index / 32 * 32,
        parent_offset: (kind == ShredKind::Data).then_some(1),
        last_in_slot: last,
        payload_len: 100,
        content_digest: digest,
        source: ShredSource::Turbine,
    }
}

fn new_ing() -> ShredIngest {
    ShredIngest::new(ShredIngestConfig::default()).unwrap()
}

// ------------------------------------------------------------------
// Config bounds
// ------------------------------------------------------------------

#[test]
fn config_rates_bursts_timeouts_and_horizon_are_hard_capped() {
    assert!(ShredIngestConfig::default().validate().is_ok());
    let over: Vec<ShredIngestConfig> = vec![
        ShredIngestConfig {
            max_slots_ahead: HARD_MAX_SLOTS_AHEAD + 1,
            ..Default::default()
        },
        ShredIngestConfig {
            repair_requests_per_sec: HARD_MAX_REPAIR_RATE_PER_SEC + 1,
            ..Default::default()
        },
        ShredIngestConfig {
            repair_burst: HARD_MAX_REPAIR_RATE_PER_SEC + 1,
            ..Default::default()
        },
        ShredIngestConfig {
            retransmit_per_sec: HARD_MAX_RETRANSMIT_RATE_PER_SEC + 1,
            ..Default::default()
        },
        ShredIngestConfig {
            retransmit_burst: HARD_MAX_RETRANSMIT_RATE_PER_SEC + 1,
            ..Default::default()
        },
        ShredIngestConfig {
            repair_timeout_ms: HARD_MAX_TIMEOUT_MS + 1,
            repair_max_backoff_ms: HARD_MAX_TIMEOUT_MS + 1,
            ..Default::default()
        },
        ShredIngestConfig {
            abandon_cooldown_ms: HARD_MAX_TIMEOUT_MS + 1,
            ..Default::default()
        },
        ShredIngestConfig {
            slot_stale_ms: HARD_MAX_TIMEOUT_MS + 1,
            ..Default::default()
        },
        // Burst dwarfing the sustained rate is an amplification
        // window even under the absolute caps.
        ShredIngestConfig {
            repair_requests_per_sec: 1,
            repair_burst: 10_000,
            ..Default::default()
        },
        ShredIngestConfig {
            retransmit_per_sec: 1,
            retransmit_burst: 10_000,
            ..Default::default()
        },
    ];
    for cfg in over {
        assert!(cfg.validate().is_err(), "{cfg:?}");
        assert!(ShredIngest::new(cfg).is_err(), "{cfg:?}");
    }
    // Boundary values are accepted.
    let at_cap = ShredIngestConfig {
        max_slots_ahead: HARD_MAX_SLOTS_AHEAD,
        repair_requests_per_sec: HARD_MAX_REPAIR_RATE_PER_SEC,
        repair_burst: HARD_MAX_REPAIR_RATE_PER_SEC,
        retransmit_per_sec: HARD_MAX_RETRANSMIT_RATE_PER_SEC,
        retransmit_burst: HARD_MAX_RETRANSMIT_RATE_PER_SEC,
        repair_timeout_ms: HARD_MAX_TIMEOUT_MS,
        repair_max_backoff_ms: HARD_MAX_TIMEOUT_MS,
        abandon_cooldown_ms: HARD_MAX_TIMEOUT_MS,
        slot_stale_ms: HARD_MAX_TIMEOUT_MS,
        ..Default::default()
    };
    assert!(at_cap.validate().is_ok(), "{:?}", at_cap.validate());
}

#[test]
fn absolute_slot_bound_and_absurd_root_cannot_poison_state() {
    let mut ing = new_ing();
    // First-seen absurd slot: dropped, and does not become the
    // highest-seen anchor that would disable the ahead gate.
    assert_eq!(
        ing.ingest(
            &plain(MAX_SHRED_SLOT, ShredKind::Data, 0, true, [1u8; 32]),
            1_000
        ),
        IngestOutcome::DroppedTooFarAhead
    );
    assert_eq!(ing.snapshot().highest_seen_slot, None);
    assert!(!ing.expect_slot(u64::MAX, None, 1_000));
    assert!(matches!(
        ing.ingest(&plain(100, ShredKind::Data, 0, true, [1u8; 32]), 1_001),
        IngestOutcome::Accepted { .. }
    ));

    // Absurd root is ignored, not a permanent brick.
    ing.set_root(u64::MAX);
    ing.set_root(MAX_SHRED_SLOT);
    assert_eq!(ing.snapshot().root_slot, None);
    assert!(matches!(
        ing.ingest(&plain(101, ShredKind::Data, 0, true, [2u8; 32]), 1_002),
        IngestOutcome::Accepted { .. }
    ));
    ing.set_root(100);
    assert_eq!(ing.snapshot().root_slot, Some(100));

    // Authenticated path refuses the absurd slot before any
    // signature verdict is reached.
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(MAX_SHRED_SLOT, 0, [9u8; 32], true, 1, 3);
    assert_eq!(
        auth(&mut ing, &set[0], 1_000),
        AuthIngestOutcome::Rejected(AuthReject::Accounting(IngestOutcome::DroppedTooFarAhead))
    );
    assert_eq!(ing.metrics().auth_rejected_signature, 0);
    assert_eq!(ing.snapshot().tracked_slots, 0);
}

#[test]
fn payload_len_accounting_is_clamped_to_datagram_ceiling() {
    let mut ing = new_ing();
    let mut shred = plain(100, ShredKind::Data, 0, true, [1u8; 32]);
    shred.payload_len = u32::MAX;
    assert!(matches!(
        ing.ingest(&shred, 1_000),
        IngestOutcome::Accepted { .. }
    ));
    assert_eq!(
        ing.metrics().bytes_received,
        u64::from(MAX_SHRED_DATAGRAM_BYTES)
    );
}

// ------------------------------------------------------------------
// Repair planning: weighted cost, nonce uniqueness/replay
// ------------------------------------------------------------------

#[test]
fn repair_planning_charges_response_size_weighted_cost() {
    assert_eq!(
        repair_cost(&RepairKey::WindowIndex { slot: 1, index: 0 }),
        REPAIR_COST_SHRED
    );
    assert_eq!(
        repair_cost(&RepairKey::HighestWindowIndex { slot: 1 }),
        REPAIR_COST_SHRED
    );
    assert_eq!(
        repair_cost(&RepairKey::Orphan { slot: 1 }),
        REPAIR_COST_ORPHAN
    );
    assert_eq!(
        repair_cost(&RepairKey::AncestorHashes { slot: 1 }),
        REPAIR_COST_ANCESTOR
    );

    // Burst 3 cannot afford an orphan request (cost 4), but the
    // cheaper highest-window candidate behind it still plans.
    let cfg = ShredIngestConfig {
        repair_requests_per_sec: 1,
        repair_burst: 3,
        ..Default::default()
    };
    let mut ing = ShredIngest::new(cfg).unwrap();
    ing.register_peer([1u8; 32], 1_000);
    assert!(ing.expect_slot(101, Some(100), 0));
    let planned = ing.plan_repairs(0, 16);
    assert!(
        planned
            .iter()
            .all(|p| !matches!(p.key, RepairKey::Orphan { .. })),
        "{planned:?}"
    );
    assert!(
        planned
            .iter()
            .any(|p| matches!(p.key, RepairKey::HighestWindowIndex { slot: 101 })),
        "{planned:?}"
    );
    assert_eq!(ing.metrics().repair_throttled, 1);

    // Burst exactly 4 affords the orphan and drains the bucket:
    // nothing else plans in the same call.
    let cfg = ShredIngestConfig {
        repair_requests_per_sec: 1,
        repair_burst: 4,
        ..Default::default()
    };
    let mut ing = ShredIngest::new(cfg).unwrap();
    ing.register_peer([1u8; 32], 1_000);
    assert!(ing.expect_slot(101, Some(100), 0));
    let planned = ing.plan_repairs(0, 16);
    assert_eq!(planned.len(), 1, "{planned:?}");
    assert_eq!(planned[0].key, RepairKey::Orphan { slot: 101 });
}

#[test]
fn planned_nonces_are_unique_and_responses_cannot_replay() {
    let mut ing = new_ing();
    ing.set_root(99);
    ing.register_peer([1u8; 32], 1_000);
    // Slot 100 extent known (last = 31), indices 0..31 missing.
    assert!(matches!(
        ing.ingest(&plain(100, ShredKind::Data, 31, true, [1u8; 32]), 0),
        IngestOutcome::Accepted { .. }
    ));
    let planned = ing.plan_repairs(0, 16);
    assert_eq!(planned.len(), 16);
    let nonces: BTreeSet<u32> = planned.iter().map(|p| p.nonce).collect();
    assert_eq!(nonces.len(), planned.len(), "nonce collision in batch");

    let first = planned[0];
    assert!(matches!(
        ing.note_repair_response(&first.peer, first.nonce, 1),
        RepairResponseVerdict::Matched { .. }
    ));
    // Replay of the same (peer, nonce) is rejected even though
    // the request is still outstanding.
    assert_eq!(
        ing.note_repair_response(&first.peer, first.nonce, 2),
        RepairResponseVerdict::UnknownNonce
    );
    // Cancelling and re-planning the same key never reissues the
    // responded nonce.
    assert!(ing.cancel_repair(first.key));
    let replanned = ing.plan_repairs(3, 16);
    assert!(
        replanned.iter().all(|p| p.nonce != first.nonce),
        "{replanned:?}"
    );
    let all: BTreeSet<u32> = replanned.iter().map(|p| p.nonce).collect();
    assert_eq!(all.len(), replanned.len());
}

#[test]
fn candidate_generation_stays_fair_share_across_slots() {
    let mut ing = new_ing();
    ing.set_root(99);
    ing.register_peer([1u8; 32], 1_000);
    for slot in 100..110u64 {
        assert!(matches!(
            ing.ingest(&plain(slot, ShredKind::Data, 31, true, [slot as u8; 32]), 0),
            IngestOutcome::Accepted { .. }
        ));
    }
    let planned = ing.plan_repairs(0, 20);
    assert_eq!(planned.len(), 20);
    let mut per_slot = std::collections::BTreeMap::new();
    for p in &planned {
        *per_slot.entry(p.key.slot()).or_insert(0usize) += 1;
    }
    assert_eq!(per_slot.len(), 10, "{per_slot:?}");
    assert!(per_slot.values().all(|&n| n == 2), "{per_slot:?}");
}

#[test]
fn orphan_resolution_still_fires_after_tracked_slot_flood() {
    let mut ing = new_ing();
    ing.set_root(99);
    // 102's parent 101 is unknown: queued orphan.
    assert!(ing.expect_slot(102, Some(101), 0));
    assert_eq!(ing.orphan_queue(), vec![102]);
    // Flood of shreds on an unrelated tracked slot must neither
    // resolve nor lose the orphan.
    for i in 0..32u32 {
        ing.ingest(
            &plain(100, ShredKind::Data, i, i == 31, [i as u8; 32]),
            1 + u64::from(i),
        );
    }
    assert_eq!(ing.orphan_queue(), vec![102]);
    // The missing parent arriving resolves it immediately.
    assert!(ing.expect_slot(101, Some(100), 100));
    assert!(ing.orphan_queue().is_empty());
    assert_eq!(ing.metrics().orphans_resolved, 1);
}

// ------------------------------------------------------------------
// Authenticated duplicate fast path (Merkle/signature bounds)
// ------------------------------------------------------------------

#[test]
fn exact_authenticated_duplicate_verifies_and_non_exact_copies_do_not() {
    let mut ing = new_ing();
    let (set, root) = signed_fec_set(100, 0, [9u8; 32], true, 1, 3);
    match auth(&mut ing, &set[0], 1_000) {
        AuthIngestOutcome::Verified {
            outcome,
            merkle_root,
            ..
        } => {
            assert!(matches!(outcome, IngestOutcome::Accepted { .. }));
            assert_eq!(merkle_root, root);
        }
        other => panic!("expected verified accepted, got {other:?}"),
    }
    // Exact re-presentation: verified duplicate, same root.
    for now in [1_001, 1_002] {
        match auth(&mut ing, &set[0], now) {
            AuthIngestOutcome::Verified {
                outcome,
                merkle_root,
                ..
            } => {
                assert_eq!(outcome, IngestOutcome::Duplicate);
                assert_eq!(merkle_root, root);
            }
            other => panic!("expected verified duplicate, got {other:?}"),
        }
    }
    assert_eq!(ing.metrics().duplicates, 2);
    assert_eq!(ing.metrics().auth_verified, 3);

    // Same datagram under a different claimed leader is not
    // fast-pathed: full signature verification rejects it.
    let wrong_leader = sign_message(&[8u8; 32], b"probe").1;
    assert_eq!(
        ing.ingest_authenticated(
            &set[0],
            &wrong_leader,
            Some(VERSION),
            ShredSource::Turbine,
            1_003
        ),
        AuthIngestOutcome::Rejected(AuthReject::BadLeaderSignature)
    );

    // Tampered payload at the same identity is not fast-pathed.
    let mut tampered = set[0].clone();
    tampered[200] ^= 0xff;
    assert_eq!(
        auth(&mut ing, &tampered, 1_004),
        AuthIngestOutcome::Rejected(AuthReject::BadLeaderSignature)
    );

    // Once the slot is conflicted by a leader-signed fork root,
    // even the exact original copy is refused, not fast-pathed
    // into a verified duplicate.
    let (fork, _fork_root) = signed_fec_set(100, 0, [9u8; 32], true, 1, 99);
    assert_eq!(
        auth(&mut ing, &fork[1], 1_005),
        AuthIngestOutcome::Rejected(AuthReject::FecMerkleRootMismatch { fec_set_index: 0 })
    );
    assert_eq!(
        auth(&mut ing, &set[0], 1_006),
        AuthIngestOutcome::Rejected(AuthReject::SlotConflicted)
    );
}

// ------------------------------------------------------------------
// repair_service: serve gate rotation, tick counting, selection
// ------------------------------------------------------------------

fn repair_peer(seed: u8, ip: [u8; 4]) -> repair::PeerInfo {
    repair::PeerInfo {
        id: [seed; 32],
        stake: 1_000,
        endpoint: Some(SocketAddr::from((ip, 8_000 + u16::from(seed)))),
        shred_version: 0,
    }
}

#[test]
fn serve_not_have_probe_rotation_neither_fills_table_nor_breaks_dedup() {
    let cfg = repair::RepairConfig {
        max_serve_peers: 2,
        serve_global_per_sec: 100_000,
        serve_global_burst: 100_000,
        serve_per_peer_per_sec: 100_000,
        serve_per_peer_burst: 100_000,
        ..Default::default()
    };
    let mut svc = repair::RepairService::new(cfg).unwrap();
    let key = repair::RepairKey::WindowIndex {
        slot: 100,
        index: 0,
    };
    // Rotating ids probing for data we do not hold.
    for i in 0..1_000u32 {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&i.to_le_bytes());
        id[4] = 0xaa;
        assert_eq!(
            svc.check_serve(&id, key, false, 0),
            repair::ServeDecision::DenyNotHave
        );
    }
    // A legitimate peer is still admitted and served, and its
    // duplicate inside the dedup window is still suppressed.
    let legit = [7u8; 32];
    assert_eq!(
        svc.check_serve(&legit, key, true, 0),
        repair::ServeDecision::Serve
    );
    assert_eq!(
        svc.check_serve(&legit, key, true, 0),
        repair::ServeDecision::DenyDuplicate
    );
}

#[test]
fn tick_with_empty_global_bucket_counts_without_dispatching() {
    let cfg = repair::RepairConfig {
        global_requests_per_sec: 1,
        global_burst: 1,
        ..Default::default()
    };
    let mut svc = repair::RepairService::new(cfg).unwrap();
    svc.upsert_peer(repair_peer(1, [93, 184, 216, 34]), 0);
    svc.want_shred(100, 0, 0);
    svc.want_shred(100, 1, 0);
    svc.want_shred(100, 2, 0);
    let first = svc.tick(0);
    assert_eq!(first.dispatches.len(), 1, "{first:?}");

    // Global bucket drained: exact counts, no dispatch.
    let second = svc.tick(0);
    assert!(second.dispatches.is_empty(), "{second:?}");
    assert_eq!(second.already_outstanding, 1, "{second:?}");
    assert_eq!(second.throttled, 2, "{second:?}");
    assert_eq!(second.no_peer, 0, "{second:?}");
    assert_eq!(second.in_backoff, 0, "{second:?}");

    // After refill, dispatch resumes.
    let third = svc.tick(1_000);
    assert_eq!(third.dispatches.len(), 1, "{third:?}");
}

#[test]
fn tick_no_eligible_peer_counts_no_peer_and_backoff_exactly() {
    let mut svc = repair::RepairService::new(repair::RepairConfig::default()).unwrap();
    // Only a private-endpoint peer: never eligible by default.
    svc.upsert_peer(repair_peer(1, [127, 0, 0, 1]), 0);
    svc.want_shred(100, 0, 0);
    svc.want_orphan(101, 0);
    svc.want_ancestor_hashes(102, 0);
    let outcome = svc.tick(0);
    assert!(outcome.dispatches.is_empty(), "{outcome:?}");
    assert_eq!(outcome.no_peer, 3, "{outcome:?}");
    assert_eq!(outcome.throttled, 0, "{outcome:?}");
}

#[test]
fn selection_picks_the_eligible_peer_among_many_ineligible() {
    let mut svc = repair::RepairService::new(repair::RepairConfig::default()).unwrap();
    for seed in 1..=100u8 {
        svc.upsert_peer(repair_peer(seed, [127, 0, 0, 1]), 0);
    }
    svc.upsert_peer(repair_peer(200, [93, 184, 216, 34]), 0);
    svc.want_shred(100, 0, 0);
    let outcome = svc.tick(0);
    assert_eq!(outcome.dispatches.len(), 1, "{outcome:?}");
    assert_eq!(outcome.dispatches[0].peer, [200u8; 32]);
}
