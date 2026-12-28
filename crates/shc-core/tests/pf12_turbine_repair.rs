//! Track 12/20: Turbine + repair hardening.
//!
//! Local models only — no datagram is sent, no peer is contacted,
//! and nothing here proves live UDP behaviour, Agave's exact
//! ChaCha shuffle stream, or wire repair exchange (see
//! `TURBINE_LIVE_PROOF_LABEL` / `REPAIR_LIVE_PROOF_REMAINDER`).
//! Differential checks compare the models against brute-force
//! re-derivations of their own stated rules; adversarial checks
//! cover poisoned/duplicate floods and amplification caps.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use shc_core::erasure::{
    ErasureError, ErasureParams, PartialCodewordVerdict, encode, reconstruct,
    verify_partial_codeword,
};
use shc_core::net_runtime::turbine_children;
use shc_core::repair_service::{
    AncestorHashesVerdict, FecRepairPlan, FecSetObservation, FecWantOutcome, PeerInfo, Priority,
    REPAIR_LIVE_PROOF_REMAINDER, RepairConfig, RepairKey as SvcKey, RepairService, ServeDecision,
    ShredResponseVerdict, plan_fec_repair,
};
use shc_core::shred_ingest::{
    FanoutDecision, FanoutTreeError, IngestOutcome, IngestShred, RepairKey, RepairResponseVerdict,
    RetransmitDecision, ShredIngest, ShredIngestConfig, ShredKind, ShredSource,
    TURBINE_LIVE_PROOF_LABEL, TurbineBandwidthAccount, TurbinePeer, fanout_coverage,
    simulate_turbine_delivery, turbine_order_peers, turbine_parent, turbine_seed,
    turbine_shuffle_for_shred, turbine_shuffle_peers,
};

fn peer(seed: u8, stake: u64) -> TurbinePeer {
    TurbinePeer {
        pubkey: [seed; 32],
        stake,
    }
}

fn plain_data(slot: u64, index: u32, last: bool, tag: u8) -> IngestShred {
    IngestShred {
        slot,
        kind: ShredKind::Data,
        index,
        fec_set_index: index / 32 * 32,
        parent_offset: Some(1),
        last_in_slot: last,
        payload_len: 1_051,
        content_digest: [tag; 32],
        source: ShredSource::Turbine,
    }
}

/// Ingest with a known extent and many missing indices, root just
/// below the slot so no orphan candidate competes.
fn ingest_with_missing(config: ShredIngestConfig) -> ShredIngest {
    let mut ing = ShredIngest::new(config).unwrap();
    ing.set_root(99);
    let outcome = ing.ingest(&plain_data(100, 999, true, 7), 0);
    assert!(matches!(outcome, IngestOutcome::Accepted { .. }));
    ing
}

fn fast_repair_config() -> ShredIngestConfig {
    ShredIngestConfig {
        repair_requests_per_sec: 100_000,
        repair_burst: 100_000,
        ..ShredIngestConfig::default()
    }
}

// ------------------------------------------------------------------
// Stake-weighted shuffle differential
// ------------------------------------------------------------------

#[test]
fn shuffle_is_permutation_input_order_invariant_and_collapses_duplicates() {
    let leader = [99u8; 32];
    let peers = vec![
        peer(1, 500),
        peer(2, 0),
        peer(3, 5_000),
        peer(4, 50),
        peer(5, 0),
        peer(3, 1),         // duplicate: max stake wins, no extra position
        peer(99, u64::MAX), // leader: removed despite max stake
        peer(6, u64::MAX),
    ];
    let seed = turbine_seed(&leader, 100, 0, ShredKind::Data);
    let ordered = turbine_shuffle_peers(&peers, &seed, &leader).unwrap();
    assert_eq!(ordered.len(), 6);
    let mut reversed = peers.clone();
    reversed.reverse();
    assert_eq!(
        ordered,
        turbine_shuffle_peers(&reversed, &seed, &leader).unwrap(),
        "pure function of the peer set"
    );
    let keys: BTreeSet<_> = ordered.iter().map(|p| p.pubkey).collect();
    assert_eq!(keys.len(), 6, "no duplicate positions");
    assert!(!keys.contains(&leader));
    assert_eq!(
        ordered
            .iter()
            .find(|p| p.pubkey == [3u8; 32])
            .unwrap()
            .stake,
        5_000,
        "duplicate collapses to max stake, never summed"
    );
    // Zero-stake Sybils fill only the tail, behind every staked peer.
    assert!(ordered[..4].iter().all(|p| p.stake > 0));
    assert!(ordered[4..].iter().all(|p| p.stake == 0));
    // Per-shred derivation agrees with the explicit-seed form.
    assert_eq!(
        ordered,
        turbine_shuffle_for_shred(&peers, &leader, 100, 0, ShredKind::Data).unwrap()
    );
    // Data and coding shreds of one index get different trees.
    let coding = turbine_shuffle_for_shred(&peers, &leader, 100, 0, ShredKind::Coding).unwrap();
    assert_ne!(
        turbine_seed(&leader, 100, 0, ShredKind::Data),
        turbine_seed(&leader, 100, 0, ShredKind::Coding)
    );
    let _ = coding;
    // Bounds: empty is an empty tree; oversize is refused whole.
    assert_eq!(turbine_shuffle_peers(&[], &seed, &leader).unwrap().len(), 0);
    let flood: Vec<TurbinePeer> = (0..4_097u32)
        .map(|i| TurbinePeer {
            pubkey: {
                let mut k = [0u8; 32];
                k[..4].copy_from_slice(&i.to_le_bytes());
                k
            },
            stake: 1,
        })
        .collect();
    assert!(matches!(
        turbine_shuffle_peers(&flood, &seed, &leader),
        Err(FanoutTreeError::TooManyPeers { got: 4_097, .. })
    ));
}

#[test]
fn shuffle_root_is_stake_proportional_unlike_rendezvous() {
    // Differential distribution check over deterministic seeds:
    // a 3:1 stake pair must root the larger peer ~3/4 of the time
    // under the shuffle, measurably less often than under the
    // rendezvous ordering (~5/6, documented in turbine_order_peers).
    let leader = [99u8; 32];
    let peers = vec![peer(1, 3), peer(2, 1)];
    let trials = 4_000u64;
    let mut shuffle_roots = 0u64;
    let mut rendezvous_roots = 0u64;
    for slot in 0..trials {
        let seed = turbine_seed(&leader, slot, 0, ShredKind::Data);
        if turbine_shuffle_peers(&peers, &seed, &leader).unwrap()[0].pubkey == [1u8; 32] {
            shuffle_roots += 1;
        }
        if turbine_order_peers(&peers, &seed, &leader).unwrap()[0].pubkey == [1u8; 32] {
            rendezvous_roots += 1;
        }
    }
    let shuffle_frac = shuffle_roots as f64 / trials as f64;
    let rendezvous_frac = rendezvous_roots as f64 / trials as f64;
    assert!(
        (0.68..=0.82).contains(&shuffle_frac),
        "shuffle root fraction {shuffle_frac} not ~3/4"
    );
    assert!(
        rendezvous_frac > shuffle_frac + 0.03,
        "rendezvous {rendezvous_frac} should exceed shuffle {shuffle_frac}"
    );
}

#[test]
fn shuffle_equal_stake_roots_spread_across_peers() {
    let leader = [99u8; 32];
    let peers: Vec<TurbinePeer> = (1..=16u8).map(|s| peer(s, 100)).collect();
    let mut roots = BTreeSet::new();
    for slot in 0..256u64 {
        let ordered = turbine_shuffle_for_shred(&peers, &leader, slot, 0, ShredKind::Data).unwrap();
        roots.insert(ordered[0].pubkey);
    }
    assert!(
        roots.len() >= 12,
        "root load spreads: {} roots",
        roots.len()
    );
}

// ------------------------------------------------------------------
// Fanout tree / loss simulation differential (brute force)
// ------------------------------------------------------------------

#[test]
fn fanout_coverage_and_parent_match_brute_force_children() {
    for peer_count in 0..=130usize {
        for fanout in [1usize, 2, 3, 7, 200] {
            let coverage = fanout_coverage(peer_count, fanout);
            assert_eq!(coverage.layers.iter().sum::<usize>(), peer_count);
            let mut edges = 0usize;
            let mut leaves = 0usize;
            for index in 0..peer_count {
                let children = turbine_children(peer_count, fanout, index);
                edges += children.len();
                if children.is_empty() {
                    leaves += 1;
                }
                for child in children {
                    assert_eq!(
                        turbine_parent(peer_count, fanout, child),
                        Some(index),
                        "parent is the exact inverse of children"
                    );
                }
            }
            assert_eq!(coverage.leaf_count, leaves, "n={peer_count} f={fanout}");
            assert_eq!(coverage.retransmit_edges, edges);
            assert_eq!(turbine_parent(peer_count, fanout, 0), None);
            assert_eq!(turbine_parent(peer_count, fanout, peer_count), None);
        }
    }
    assert_eq!(fanout_coverage(10, 0).retransmit_edges, 0);
    assert_eq!(turbine_parent(10, 0, 5), None);
}

#[test]
fn delivery_simulation_matches_brute_force_under_loss() {
    // Deterministic LCG drop sets; brute force walks children.
    let mut state = 0x1234_5678u64;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as usize
    };
    for peer_count in [1usize, 2, 5, 17, 64, 80] {
        for fanout in [1usize, 2, 3, 5, 200] {
            for _ in 0..20 {
                let dropped: Vec<usize> = (0..peer_count).filter(|_| next() % 4 == 0).collect();
                let report = simulate_turbine_delivery(peer_count, fanout, &dropped).unwrap();
                let dropped_set: BTreeSet<usize> = dropped.iter().copied().collect();
                let mut received = BTreeSet::new();
                let mut stack = vec![0usize];
                let mut edges_attempted = 0usize;
                while let Some(node) = stack.pop() {
                    if dropped_set.contains(&node) || !received.insert(node) {
                        continue;
                    }
                    let children = turbine_children(peer_count, fanout, node);
                    edges_attempted += children.len();
                    stack.extend(children);
                }
                let delivered: Vec<usize> = received.iter().copied().collect();
                assert_eq!(report.delivered, delivered);
                assert_eq!(report.edges_attempted, edges_attempted);
                assert_eq!(
                    report.repair_needed.len() + report.delivered.len(),
                    peer_count,
                    "every peer is delivered or repair-needed, never both"
                );
                assert_eq!(
                    report.edges_delivered,
                    report.delivered.len().saturating_sub(1)
                );
            }
        }
    }
    // Root loss cascades to everyone; duplicate/out-of-range loss
    // reports are one loss; invalid shapes refused.
    let report = simulate_turbine_delivery(50, 7, &[0, 0, 999]).unwrap();
    assert!(report.delivered.is_empty());
    assert_eq!(report.repair_needed.len(), 50);
    assert_eq!(report.edges_attempted, 0);
    assert!(simulate_turbine_delivery(50, 0, &[]).is_none());
    assert!(simulate_turbine_delivery(4_097, 7, &[]).is_none());
}

// ------------------------------------------------------------------
// Retransmit dedup / poisoned shreds
// ------------------------------------------------------------------

#[test]
fn plain_poisoned_and_conflicting_shreds_never_forward() {
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    ing.set_root(99);
    let accepted = IngestOutcome::Accepted {
        recovered_now: 0,
        slot_complete: false,
        repair_fulfilled: false,
    };
    let shred = plain_data(100, 0, false, 1);
    assert!(matches!(
        ing.ingest(&shred, 0),
        IngestOutcome::Accepted { .. }
    ));
    // Caller-asserted Accepted on an unauthenticated shred: the
    // auth gate suppresses, however often it is re-presented.
    for _ in 0..100 {
        assert_eq!(
            ing.decide_retransmit(&shred, &accepted, 0),
            RetransmitDecision::SuppressSource
        );
    }
    // Equivocating copy: conflict outcome, conflict suppression.
    let evil = plain_data(100, 0, false, 2);
    assert_eq!(ing.ingest(&evil, 0), IngestOutcome::Conflict);
    assert_eq!(
        ing.decide_retransmit(&evil, &IngestOutcome::Conflict, 0),
        RetransmitDecision::SuppressConflict
    );
    // Exact duplicate flood: duplicate suppression, no forwards.
    assert_eq!(ing.ingest(&shred, 0), IngestOutcome::Duplicate);
    for _ in 0..100 {
        assert_eq!(
            ing.decide_retransmit(&shred, &IngestOutcome::Duplicate, 0),
            RetransmitDecision::SuppressDuplicate
        );
    }
    assert_eq!(ing.metrics().retransmitted, 0);
}

#[test]
fn bandwidth_suppression_is_counted_on_the_account() {
    // Regression: plan-path suppression bypassed try_charge,
    // so the account counter read 0.
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    let accepted = IngestOutcome::Accepted {
        recovered_now: 0,
        slot_complete: false,
        repair_fulfilled: false,
    };
    let ordered = vec![[1u8; 32], [2u8; 32], [3u8; 32]];
    let mut account = TurbineBandwidthAccount::new(1, 100).unwrap();
    let decision = ing.plan_fanout_with_bandwidth(
        &plain_data(100, 0, false, 1),
        &accepted,
        &ordered,
        &[1u8; 32],
        &[99u8; 32],
        0,
        &mut account,
    );
    assert_eq!(
        decision,
        FanoutDecision::Suppress(RetransmitDecision::SuppressRateLimited)
    );
    assert_eq!(account.suppressed_charges(), 1);
    assert_eq!(account.charged_bytes(), 0, "nothing charged on refusal");
    assert_eq!(ing.metrics().retransmit_bandwidth_suppressed, 1);
}

// ------------------------------------------------------------------
// Repair peer selection / outstanding / orphan resolution (fixes)
// ------------------------------------------------------------------

#[test]
fn saturated_staked_peer_does_not_block_zero_stake_fallback() {
    // Regression: any_staked checked existence, not
    // availability, so one saturated staked peer stalled repair.
    let config = ShredIngestConfig {
        max_outstanding_per_peer: 1,
        ..fast_repair_config()
    };
    let mut ing = ingest_with_missing(config);
    assert!(ing.register_peer([1u8; 32], 1_000));
    assert!(ing.register_peer([2u8; 32], 0));
    let planned = ing.plan_repairs(0, 2);
    assert_eq!(planned.len(), 2, "second request falls back to zero-stake");
    assert_eq!(planned[0].peer, [1u8; 32], "staked peer preferred first");
    assert_eq!(planned[1].peer, [2u8; 32]);
    // Both saturated: no third plan, no cap violation.
    assert!(ing.plan_repairs(0, 2).is_empty());
    assert_eq!(ing.outstanding().len(), 2);
}

#[test]
fn whale_stakes_do_not_collapse_repair_selection_to_lowest_pubkey() {
    // Regression: rank = mix / stake was 0 for every whale,
    // so the lowest pubkey won every key deterministically.
    let mut ing = ingest_with_missing(fast_repair_config());
    assert!(ing.register_peer([1u8; 32], u64::MAX));
    assert!(ing.register_peer([2u8; 32], u64::MAX / 2));
    let planned = ing.plan_repairs(0, 64);
    assert_eq!(planned.len(), 64);
    let to_one = planned.iter().filter(|p| p.peer == [1u8; 32]).count();
    let to_two = planned.iter().filter(|p| p.peer == [2u8; 32]).count();
    assert!(
        to_one > 0 && to_two > 0,
        "both whales selected: {to_one}/{to_two}"
    );
    assert!(
        to_one > to_two,
        "larger stake still favoured: {to_one}/{to_two}"
    );
    // Nonces are unique across outstanding (response matching).
    let nonces: BTreeSet<u32> = planned.iter().map(|p| p.nonce).collect();
    assert_eq!(nonces.len(), planned.len());
}

#[test]
fn orphan_dropped_by_full_queue_is_refilled_at_plan_time() {
    // Regression: maybe_enqueue_orphan silently dropped the
    // second orphan and nothing re-presented it after the drain.
    let config = ShredIngestConfig {
        max_orphan_queue: 1,
        ..fast_repair_config()
    };
    let mut ing = ShredIngest::new(config).unwrap();
    assert!(ing.register_peer([1u8; 32], 1_000));
    assert!(ing.expect_slot(110, Some(109), 0));
    assert!(ing.expect_slot(120, Some(119), 0));
    assert_eq!(ing.orphan_queue(), vec![110], "queue full: 120 dropped");
    // Parent of 110 arrives: 110 resolves, queue drains.
    assert!(ing.expect_slot(109, None, 0));
    assert!(ing.orphan_queue().is_empty());
    let planned = ing.plan_repairs(0, 10);
    assert!(
        planned
            .iter()
            .any(|p| p.key == RepairKey::Orphan { slot: 120 }),
        "refilled orphan is planned: {planned:?}"
    );
}

#[test]
fn repair_response_matching_replay_and_retry_backoff() {
    let config = ShredIngestConfig {
        repair_timeout_ms: 1_000,
        repair_max_backoff_ms: 30_000,
        ..fast_repair_config()
    };
    let mut ing = ingest_with_missing(config);
    assert!(ing.register_peer([1u8; 32], 1_000));
    let planned = ing.plan_repairs(0, 1);
    assert_eq!(planned.len(), 1);
    let first = planned[0];
    // Wrong peer and unknown nonce are rejected, request survives.
    assert!(matches!(
        ing.note_repair_response(&[2u8; 32], first.nonce, 0),
        RepairResponseVerdict::WrongPeer { .. }
    ));
    assert_eq!(
        ing.note_repair_response(&[1u8; 32], first.nonce ^ 0xffff, 0),
        RepairResponseVerdict::UnknownNonce
    );
    // Matched once; replay of the same (peer, nonce) is unknown.
    assert!(matches!(
        ing.note_repair_response(&[1u8; 32], first.nonce, 0),
        RepairResponseVerdict::Matched { .. }
    ));
    assert_eq!(
        ing.note_repair_response(&[1u8; 32], first.nonce, 0),
        RepairResponseVerdict::UnknownNonce,
        "matched nonce cannot be replayed"
    );
    // Matching does not fulfil: it still times out and retries
    // only after backoff, as attempt 2 with a fresh nonce.
    assert_eq!(ing.expire_timeouts(1_000), vec![first.key]);
    assert!(
        ing.plan_repairs(1_999, 1)
            .iter()
            .all(|p| p.key != first.key),
        "backoff not yet served"
    );
    let retry: Vec<_> = ing
        .plan_repairs(2_000, 4)
        .into_iter()
        .filter(|p| p.key == first.key)
        .collect();
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].attempt, 2);
    assert_ne!(retry[0].nonce, first.nonce);
}

#[test]
fn repair_planning_amplification_is_capped_by_bucket_and_cost() {
    // 999 missing indices, huge budget, one peer: the token
    // bucket (burst 64) is the hard cap, not the caller's budget.
    let config = ShredIngestConfig {
        repair_requests_per_sec: 1,
        repair_burst: 64,
        max_outstanding: 4_096,
        max_outstanding_per_peer: 4_096,
        ..ShredIngestConfig::default()
    };
    let mut ing = ingest_with_missing(config);
    assert!(ing.register_peer([1u8; 32], 1_000));
    let planned = ing.plan_repairs(0, 4_096);
    assert_eq!(planned.len(), 64);
    assert!(ing.plan_repairs(0, 4_096).is_empty(), "bucket empty");
    assert_eq!(ing.outstanding().len(), 64);
}

// ------------------------------------------------------------------
// Repair service: eviction poisoning, serve amplification, FEC wants
// ------------------------------------------------------------------

fn svc_peer(seed: u8) -> PeerInfo {
    PeerInfo {
        id: [seed; 32],
        stake: 1_000,
        endpoint: Some(SocketAddr::from((
            [93, 184, 216, 34],
            8_000 + u16::from(seed),
        ))),
        shred_version: 0,
    }
}

#[test]
fn far_future_parent_cannot_evict_near_root_ancestry() {
    // Regression: evicting the maximum to insert beyond it
    // shed near-root links and kept the farthest entries.
    let cfg = RepairConfig {
        root_slot: 100,
        max_known_parents: 2,
        ..RepairConfig::default()
    };
    let mut svc = RepairService::new(cfg).unwrap();
    svc.note_slot_parent(101, 100, 0);
    svc.note_slot_parent(1_000, 999, 0);
    svc.note_slot_parent(5_000, 4_999, 0);
    assert_eq!(svc.known_parent(101), Some(100), "near-root retained");
    assert_eq!(svc.known_parent(1_000), Some(999));
    assert_eq!(svc.known_parent(5_000), None, "far-future not retained");
    // A nearer slot still displaces the farthest entry.
    svc.note_slot_parent(102, 101, 0);
    assert_eq!(svc.known_parent(102), Some(101));
    assert_eq!(svc.known_parent(1_000), None, "farthest evicted");
    assert!(svc.is_connected(102));
}

#[test]
fn far_future_ancestor_hash_cannot_evict_near_root_hashes() {
    let cfg = RepairConfig {
        root_slot: 100,
        max_ancestor_hashes: 2,
        ..RepairConfig::default()
    };
    let mut svc = RepairService::new(cfg).unwrap();
    svc.upsert_peer(svc_peer(1), 0);
    svc.want_ancestor_hashes(102, 0);
    let dispatch = svc
        .tick(0)
        .dispatches
        .into_iter()
        .find(|d| d.key == SvcKey::AncestorHashes { slot: 102 })
        .unwrap();
    let verdict = svc.on_ancestor_hashes_response(
        &dispatch.peer,
        dispatch.nonce,
        &[(102, [2u8; 32]), (101, [1u8; 32])],
        0,
    );
    assert_eq!(
        verdict,
        AncestorHashesVerdict::Accepted {
            recorded: 2,
            already_known: 0
        }
    );
    svc.want_ancestor_hashes(5_000, 0);
    let dispatch = svc
        .tick(0)
        .dispatches
        .into_iter()
        .find(|d| d.key == SvcKey::AncestorHashes { slot: 5_000 })
        .unwrap();
    let verdict =
        svc.on_ancestor_hashes_response(&dispatch.peer, dispatch.nonce, &[(5_000, [5u8; 32])], 0);
    assert_eq!(
        verdict,
        AncestorHashesVerdict::Accepted {
            recorded: 0,
            already_known: 0
        },
        "far-future hash answered but not recorded"
    );
    assert_eq!(svc.ancestor_hash(102), Some([2u8; 32]));
    assert_eq!(svc.ancestor_hash(101), Some([1u8; 32]));
    assert_eq!(svc.ancestor_hash(5_000), None);
}

#[test]
fn far_future_highest_report_cannot_evict_near_root_extent() {
    let cfg = RepairConfig {
        root_slot: 100,
        max_highest_known: 2,
        ..RepairConfig::default()
    };
    let mut svc = RepairService::new(cfg).unwrap();
    svc.upsert_peer(svc_peer(1), 0);
    for slot in [101u64, 102, 5_000] {
        svc.want_highest(slot, 0);
        let dispatch = svc
            .tick(0)
            .dispatches
            .into_iter()
            .find(|d| d.key == SvcKey::HighestWindowIndex { slot })
            .unwrap_or_else(|| panic!("no dispatch for {slot}"));
        let verdict = svc.on_shred_response(&dispatch.peer, dispatch.nonce, slot, 10, 0);
        assert!(
            matches!(verdict, ShredResponseVerdict::Provisional { .. }),
            "slot {slot}: {verdict:?}"
        );
    }
    assert_eq!(svc.highest_reporters(101), 1, "near-root extent retained");
    assert_eq!(svc.highest_reporters(102), 1);
    assert_eq!(svc.highest_reporters(5_000), 0, "far-future not retained");
}

#[test]
fn unauthenticated_serve_flood_cannot_drain_authenticated_budget() {
    let cfg = RepairConfig {
        root_slot: 100,
        ..RepairConfig::default()
    };
    let mut svc = RepairService::new(cfg).unwrap();
    let key = SvcKey::AncestorHashes { slot: 101 }; // cost 8
    let mut allowed = 0usize;
    for i in 0..500u32 {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&i.to_le_bytes());
        if svc.check_serve_authenticated(&id, key, true, 0, false) == ServeDecision::Serve {
            allowed += 1;
        }
    }
    // Unauth share is a quarter of the 400 burst: at most 12
    // cost-8 responses, however many ids rotate.
    assert!(allowed <= 12, "unauth allowed {allowed}");
    // Authenticated peer still served from the reserved budget.
    assert_eq!(
        svc.check_serve(&[7u8; 32], key, true, 0),
        ServeDecision::Serve
    );
    // Authenticated duplicate flood: one serve, rest dedup-denied.
    let mut dup_allowed = 0usize;
    for _ in 0..100 {
        if svc.check_serve(&[7u8; 32], key, true, 0) == ServeDecision::Serve {
            dup_allowed += 1;
        }
    }
    assert_eq!(dup_allowed, 0, "replays inside dedup window denied");
}

#[test]
fn fec_deficit_plan_requests_exactly_the_deficit() {
    // 30 verified data leaves (5, 6 missing), no coding: deficit 2.
    let mask = ((1u64 << 32) - 1) & !(1u64 << 5) & !(1u64 << 6);
    let plan = plan_fec_repair(&FecSetObservation {
        slot: 101,
        fec_set_index: 32,
        verified_leaf_mask: mask,
    });
    assert_eq!(
        plan,
        FecRepairPlan::Deficit {
            verified_leaves: 30,
            deficit: 2,
            request_indices: vec![37, 38],
        }
    );
    // Coding leaves count toward the threshold: 16 data + 16
    // coding is recoverable, request nothing.
    let mask = ((1u64 << 16) - 1) | (((1u64 << 16) - 1) << 32);
    assert_eq!(
        plan_fec_repair(&FecSetObservation {
            slot: 101,
            fec_set_index: 0,
            verified_leaf_mask: mask,
        }),
        FecRepairPlan::Recoverable {
            verified_leaves: 32
        }
    );
    // Malformed sets are invalid, never planned.
    assert!(matches!(
        plan_fec_repair(&FecSetObservation {
            slot: 101,
            fec_set_index: 16,
            verified_leaf_mask: u64::MAX,
        }),
        FecRepairPlan::Invalid { .. }
    ));
    assert!(matches!(
        plan_fec_repair(&FecSetObservation {
            slot: 101,
            fec_set_index: 32_768,
            verified_leaf_mask: 0,
        }),
        FecRepairPlan::Invalid { .. }
    ));
    // Applying the deficit cancels surplus wants in the set.
    let cfg = RepairConfig {
        root_slot: 100,
        ..RepairConfig::default()
    };
    let mut svc = RepairService::new(cfg).unwrap();
    for index in 32..=42u32 {
        svc.want_shred(101, index, 0);
    }
    let mask = ((1u64 << 32) - 1) & !(1u64 << 5) & !(1u64 << 6);
    let outcome = svc.apply_fec_observation(
        &FecSetObservation {
            slot: 101,
            fec_set_index: 32,
            verified_leaf_mask: mask,
        },
        Priority::Normal,
        0,
    );
    assert!(matches!(
        outcome,
        FecWantOutcome::Deficit {
            deficit: 2,
            cancelled_surplus: 9,
            ..
        }
    ));
    assert!(svc.is_wanted(&SvcKey::WindowIndex {
        slot: 101,
        index: 37
    }));
    assert!(!svc.is_wanted(&SvcKey::WindowIndex {
        slot: 101,
        index: 40
    }));
}

// ------------------------------------------------------------------
// FEC recovery edge cases (erasure analogue, not 32-of-64 RS)
// ------------------------------------------------------------------

fn sample(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

#[test]
fn erasure_every_pair_loss_recovers_and_triple_corruption_fails_closed() {
    let params = ErasureParams::new(4, 2).unwrap();
    let data = sample(1_000, 3);
    let encoded = encode(params, &data).unwrap();
    // Every 2-shard loss pattern (incl. both parity, both data).
    for a in 0..6 {
        for b in (a + 1)..6 {
            let shards: Vec<Option<&[u8]>> = encoded
                .shards
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    if i == a || i == b {
                        None
                    } else {
                        Some(s.as_slice())
                    }
                })
                .collect();
            assert_eq!(reconstruct(&encoded.manifest, &shards).unwrap(), data);
        }
    }
    // Three corrupt shards exceed m=2: dropped as erasures, no bytes.
    let mut corrupt: Vec<Vec<u8>> = encoded.shards.clone();
    for shard in corrupt.iter_mut().take(3) {
        shard[0] ^= 0xff;
    }
    let shards: Vec<Option<&[u8]>> = corrupt.iter().map(|s| Some(s.as_slice())).collect();
    assert!(matches!(
        reconstruct(&encoded.manifest, &shards),
        Err(ErasureError::InsufficientShards {
            valid: 3,
            needed: 4,
            corrupt: 3
        })
    ));
    assert_eq!(
        verify_partial_codeword(&encoded.manifest, &shards).unwrap(),
        PartialCodewordVerdict::Insufficient {
            valid: 3,
            corrupt: 3,
            needed: 4
        },
        "below threshold is neither consistent nor refuted"
    );
}

#[test]
fn partial_codeword_refutes_poisoned_surplus_parity() {
    let params = ErasureParams::new(4, 2).unwrap();
    let data = sample(777, 9);
    let encoded = encode(params, &data).unwrap();
    // Consistent partial set: 3 data + row parity.
    let shards: Vec<Option<&[u8]>> = vec![
        Some(&encoded.shards[0]),
        Some(&encoded.shards[1]),
        Some(&encoded.shards[2]),
        None,
        Some(&encoded.shards[4]),
        None,
    ];
    assert_eq!(
        verify_partial_codeword(&encoded.manifest, &shards).unwrap(),
        PartialCodewordVerdict::Consistent {
            valid: 4,
            corrupt: 0,
            surplus: 0
        }
    );
    // Poisoned surplus: another codeword's diagonal parity with
    // its hash transplanted into the manifest. Reconstruction of
    // the data still succeeds, but the set is refuted at index 5:
    // recovery credit from it must be revoked, not trusted.
    let other = encode(params, &sample(777, 42)).unwrap();
    let mut manifest = encoded.manifest.clone();
    manifest.shard_hashes[5] = other.manifest.shard_hashes[5];
    let shards: Vec<Option<&[u8]>> = encoded
        .shards
        .iter()
        .enumerate()
        .map(|(i, s)| {
            if i == 5 {
                Some(other.shards[5].as_slice())
            } else {
                Some(s.as_slice())
            }
        })
        .collect();
    assert_eq!(reconstruct(&manifest, &shards).unwrap(), data);
    assert_eq!(
        verify_partial_codeword(&manifest, &shards).unwrap(),
        PartialCodewordVerdict::InvalidCodeword {
            index: Some(5),
            valid: 6,
            corrupt: 0
        }
    );
    // Duplicate transplant: data shard 0 presented as parity is a
    // hash mismatch at that index (hash binds the index), counted
    // corrupt, and the remaining valid set still verifies.
    let shards: Vec<Option<&[u8]>> = vec![
        Some(&encoded.shards[0]),
        Some(&encoded.shards[1]),
        Some(&encoded.shards[2]),
        Some(&encoded.shards[3]),
        Some(&encoded.shards[0]),
        None,
    ];
    assert_eq!(
        verify_partial_codeword(&encoded.manifest, &shards).unwrap(),
        PartialCodewordVerdict::Consistent {
            valid: 4,
            corrupt: 1,
            surplus: 0
        }
    );
}

#[test]
fn labels_name_the_live_proof_gaps() {
    assert!(TURBINE_LIVE_PROOF_LABEL.contains("needs live UDP proof"));
    assert!(REPAIR_LIVE_PROOF_REMAINDER.contains("no live"));
}
