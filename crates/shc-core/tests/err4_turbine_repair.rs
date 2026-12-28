#![allow(dead_code, clippy::field_reassign_with_default)]
//! (Verified Turbine part B): FEC-aware
//! deficit repair, opt-in hedged repair with anti-amplification
//! bounds, and the verified-response gate in `repair_service`.
//! Included by path like `track06_repair.rs`; std-only, no
//! network/keys/funds. Evidence flags are caller-asserted in
//! this model; these tests prove the state machine never
//! fulfils without them, not that any signature verifies.

#[path = "../src/repair_service.rs"]
mod repair_service;

use std::collections::BTreeSet;
use std::net::SocketAddr;

use repair_service::{
    FEC_DATA_SHREDS, FecRepairPlan, FecSetObservation, FecWantOutcome, PeerInfo, Priority,
    RepairConfig, RepairDispatch, RepairKey, RepairService, ShredResponseVerdict,
    VerifiedShredEvidence, VerifiedShredKind, VerifiedShredVerdict, plan_fec_repair,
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

fn hedge_cfg(fanout: u32) -> RepairConfig {
    let mut cfg = RepairConfig::default();
    cfg.hedge_fanout = fanout;
    cfg.hedge_after_ms = 250;
    cfg
}

fn evidence(slot: u64, index: u32) -> VerifiedShredEvidence {
    VerifiedShredEvidence {
        slot,
        index,
        fec_set_index: index - (index % FEC_DATA_SHREDS),
        kind: VerifiedShredKind::Data,
        shred_version: 42,
        leader_signature_verified: true,
        merkle_proof_verified: true,
        chained_root: [7u8; 32],
        last_in_slot: false,
    }
}

fn dispatch_one(svc: &mut RepairService, now: u64) -> RepairDispatch {
    let outcome = svc.tick(now);
    assert_eq!(outcome.dispatches.len(), 1, "{outcome:?}");
    outcome.dispatches[0]
}

// ------------------------------------------------------------------
// FEC-aware planning
// ------------------------------------------------------------------

#[test]
fn fec_plan_recoverable_at_32_mixed_leaves_and_deficit_math() {
    // 20 data + 12 coding verified = 32: recover, request nothing.
    let mask = ((1u64 << 20) - 1) | (((1u64 << 12) - 1) << 32);
    assert_eq!(
        plan_fec_repair(&FecSetObservation {
            slot: 100,
            fec_set_index: 64,
            verified_leaf_mask: mask,
        }),
        FecRepairPlan::Recoverable {
            verified_leaves: 32
        }
    );
    // All 64 leaves, and exactly the 32 coding leaves, recover too.
    for mask in [u64::MAX, u64::MAX << 32] {
        assert!(matches!(
            plan_fec_repair(&FecSetObservation {
                slot: 100,
                fec_set_index: 0,
                verified_leaf_mask: mask,
            }),
            FecRepairPlan::Recoverable { .. }
        ));
    }
    // 30 verified (data leaves 2..32): deficit 2, lowest missing.
    let mask = ((1u64 << 32) - 1) & !0b11u64;
    assert_eq!(
        plan_fec_repair(&FecSetObservation {
            slot: 100,
            fec_set_index: 32,
            verified_leaf_mask: mask,
        }),
        FecRepairPlan::Deficit {
            verified_leaves: 30,
            deficit: 2,
            request_indices: vec![32, 33],
        }
    );
    // Nothing verified: deficit is the whole data set, never more.
    match plan_fec_repair(&FecSetObservation {
        slot: 100,
        fec_set_index: 0,
        verified_leaf_mask: 0,
    }) {
        FecRepairPlan::Deficit {
            deficit,
            request_indices,
            ..
        } => {
            assert_eq!(deficit, 32);
            assert_eq!(request_indices, (0..32).collect::<Vec<_>>());
        }
        other => panic!("{other:?}"),
    }
    // Coding leaves shrink the deficit below the missing-data
    // count: 0 data + 31 coding -> request 1 data shred, not 32.
    match plan_fec_repair(&FecSetObservation {
        slot: 100,
        fec_set_index: 0,
        verified_leaf_mask: ((1u64 << 31) - 1) << 32,
    }) {
        FecRepairPlan::Deficit {
            deficit,
            request_indices,
            ..
        } => {
            assert_eq!(deficit, 1);
            assert_eq!(request_indices, vec![0]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn fec_plan_rejects_unaligned_and_overflowing_sets() {
    for fec_set_index in [1, 31, 33, 32_768, u32::MAX - 31] {
        assert!(
            matches!(
                plan_fec_repair(&FecSetObservation {
                    slot: 100,
                    fec_set_index,
                    verified_leaf_mask: u64::MAX,
                }),
                FecRepairPlan::Invalid { .. }
            ),
            "fec {fec_set_index}"
        );
    }
    // Last valid set ends exactly at MAX_SHREDS_PER_SLOT.
    assert!(matches!(
        plan_fec_repair(&FecSetObservation {
            slot: 100,
            fec_set_index: 32_736,
            verified_leaf_mask: u64::MAX,
        }),
        FecRepairPlan::Recoverable { .. }
    ));
}

#[test]
fn apply_fec_recoverable_cancels_wants_and_outstanding() {
    let mut svc = svc_with_peers(RepairConfig::default(), 2);
    for index in 64..72 {
        svc.want_shred(100, index, 0);
    }
    svc.want_shred(100, 96, 0); // different FEC set: untouched
    let dispatched = svc.tick(0).dispatches;
    assert_eq!(dispatched.len(), 9);
    let outcome = svc.apply_fec_observation(
        &FecSetObservation {
            slot: 100,
            fec_set_index: 64,
            verified_leaf_mask: u64::MAX,
        },
        Priority::High,
        10,
    );
    assert_eq!(
        outcome,
        FecWantOutcome::Recoverable {
            verified_leaves: 64,
            cancelled_wants: 8,
        }
    );
    assert_eq!(svc.outstanding().len(), 1, "only the other set remains");
    assert!(svc.is_wanted(&RepairKey::WindowIndex {
        slot: 100,
        index: 96
    }));
    assert_eq!(svc.snapshot().metrics.fec_recoverable_wants_cancelled, 8);
    // No peer was penalised for the cancellations.
    assert!(svc.peers().iter().all(|p| p.timeouts == 0));
}

#[test]
fn apply_fec_deficit_wants_only_deficit_and_cancels_surplus() {
    let mut svc = svc_with_peers(RepairConfig::default(), 2);
    // Caller had naively wanted every missing data shred.
    for index in 0..10 {
        svc.want_shred(100, index, 0);
    }
    // 30 verified leaves (data 10..32 + coding 0..8): deficit 2.
    let mask = (((1u64 << 32) - 1) & !((1u64 << 10) - 1)) | (0xffu64 << 32);
    let outcome = svc.apply_fec_observation(
        &FecSetObservation {
            slot: 100,
            fec_set_index: 0,
            verified_leaf_mask: mask,
        },
        Priority::High,
        0,
    );
    assert_eq!(
        outcome,
        FecWantOutcome::Deficit {
            verified_leaves: 30,
            deficit: 2,
            request_indices: vec![0, 1],
            cancelled_surplus: 8,
            rejected_capacity: 0,
        }
    );
    let wanted: Vec<u32> = (0..32)
        .filter(|&index| svc.is_wanted(&RepairKey::WindowIndex { slot: 100, index }))
        .collect();
    assert_eq!(wanted, vec![0, 1], "only the deficit is repaired");
    assert_eq!(svc.snapshot().metrics.fec_surplus_wants_cancelled, 8);
    assert_eq!(svc.snapshot().metrics.fec_deficit_wants_planned, 2);
    // Rooted / out-of-horizon observations change nothing.
    svc.set_root(100);
    assert_eq!(
        svc.apply_fec_observation(
            &FecSetObservation {
                slot: 100,
                fec_set_index: 0,
                verified_leaf_mask: 0,
            },
            Priority::High,
            10,
        ),
        FecWantOutcome::RejectedRooted { root_slot: 100 }
    );
    assert!(matches!(
        svc.apply_fec_observation(
            &FecSetObservation {
                slot: u64::MAX,
                fec_set_index: 0,
                verified_leaf_mask: 0,
            },
            Priority::High,
            10,
        ),
        FecWantOutcome::Invalid { .. }
    ));
}

// ------------------------------------------------------------------
// Hedged repair
// ------------------------------------------------------------------

#[test]
fn hedge_config_validation() {
    let mut cfg = hedge_cfg(0);
    assert!(RepairService::new(cfg).is_err(), "fanout 0");
    cfg = hedge_cfg(5);
    assert!(RepairService::new(cfg).is_err(), "fanout over hard cap");
    cfg = hedge_cfg(2);
    cfg.hedge_after_ms = 0;
    assert!(RepairService::new(cfg).is_err(), "zero hedge delay");
    cfg.hedge_after_ms = cfg.request_timeout_ms;
    assert!(RepairService::new(cfg).is_err(), "hedge at/after timeout");
    cfg.hedge_after_ms = 250;
    assert!(RepairService::new(cfg).is_ok());
    // Default config is single-flight.
    assert_eq!(RepairConfig::default().hedge_fanout, 1);
}

#[test]
fn hedge_dispatches_to_distinct_peer_same_attempt_first_answer_wins() {
    let mut svc = svc_with_peers(hedge_cfg(2), 3);
    let key = RepairKey::WindowIndex {
        slot: 100,
        index: 5,
    };
    svc.want(key, Priority::High, 0);
    let first = dispatch_one(&mut svc, 0);
    assert!(!first.hedge);
    assert!(svc.tick(249).dispatches.is_empty(), "not yet due");
    let outcome = svc.tick(250);
    assert_eq!(outcome.hedges, 1);
    assert_eq!(outcome.dispatches.len(), 1);
    let hedge = outcome.dispatches[0];
    assert!(hedge.hedge);
    assert_ne!(hedge.peer, first.peer, "distinct peer");
    assert_eq!(hedge.attempt, first.attempt, "same attempt budget");
    assert_ne!(hedge.nonce, first.nonce);
    assert_eq!(svc.outstanding().len(), 2);
    // Fanout reached: no third request however long we wait
    // (before either deadline).
    assert!(svc.tick(1_000).dispatches.is_empty());
    // Hedge answers first (verified): want fulfilled, original
    // cancelled, its late answer is an unknown nonce.
    assert!(matches!(
        svc.on_verified_shred_response(&hedge.peer, hedge.nonce, &evidence(100, 5), 1_100),
        VerifiedShredVerdict::Fulfilled { .. }
    ));
    assert!(svc.outstanding().is_empty());
    assert!(!svc.is_wanted(&key));
    assert_eq!(
        svc.on_verified_shred_response(&first.peer, first.nonce, &evidence(100, 5), 1_200),
        VerifiedShredVerdict::UnknownNonce
    );
    assert_eq!(svc.snapshot().metrics.hedges_dispatched, 1);
    assert_eq!(svc.snapshot().metrics.fulfilled, 1);
}

#[test]
fn hedge_only_high_priority_window_index_and_only_when_enabled() {
    // Normal priority: never hedged.
    let mut svc = svc_with_peers(hedge_cfg(3), 3);
    svc.want_shred(100, 5, 0);
    dispatch_one(&mut svc, 0);
    assert!(svc.tick(1_000).dispatches.is_empty());
    // Orphan (High) and ancestor hashes (Critical): large
    // responses are never hedged.
    let mut svc = svc_with_peers(hedge_cfg(3), 3);
    svc.want_orphan(100, 0);
    svc.want(
        RepairKey::AncestorHashes { slot: 101 },
        Priority::Critical,
        0,
    );
    assert_eq!(svc.tick(0).dispatches.len(), 2);
    assert!(svc.tick(1_000).dispatches.is_empty());
    // Default single-flight config: High want is not hedged.
    let mut svc = svc_with_peers(RepairConfig::default(), 3);
    svc.want(
        RepairKey::WindowIndex {
            slot: 100,
            index: 5,
        },
        Priority::Critical,
        0,
    );
    dispatch_one(&mut svc, 0);
    assert!(svc.tick(1_000).dispatches.is_empty());
}

#[test]
fn hedge_fanout_three_staggers_and_uses_distinct_peers() {
    let mut svc = svc_with_peers(hedge_cfg(3), 4);
    svc.want(
        RepairKey::WindowIndex {
            slot: 100,
            index: 5,
        },
        Priority::High,
        0,
    );
    let first = dispatch_one(&mut svc, 0);
    let hedge1 = dispatch_one(&mut svc, 250);
    assert!(
        svc.tick(499).dispatches.is_empty(),
        "second hedge staggered"
    );
    let hedge2 = dispatch_one(&mut svc, 500);
    let peers: BTreeSet<_> = [first.peer, hedge1.peer, hedge2.peer].into_iter().collect();
    assert_eq!(peers.len(), 3, "all distinct");
    assert!(svc.tick(1_500).dispatches.is_empty(), "fanout cap");
}

#[test]
fn hedge_is_bucket_charged_anti_amplification() {
    let mut cfg = hedge_cfg(2);
    cfg.global_requests_per_sec = 1;
    cfg.global_burst = 1;
    let mut svc = svc_with_peers(cfg, 2);
    svc.want(
        RepairKey::WindowIndex {
            slot: 100,
            index: 5,
        },
        Priority::High,
        0,
    );
    dispatch_one(&mut svc, 0); // drains the single global token
    let outcome = svc.tick(250);
    assert!(outcome.dispatches.is_empty(), "hedge cannot bypass bucket");
    assert_eq!(outcome.hedges, 0);
    // After refill the hedge goes out, still before the deadline.
    let outcome = svc.tick(1_000);
    assert_eq!(outcome.hedges, 1);
}

#[test]
fn hedge_loser_timeout_neither_requeues_nor_is_replaced() {
    let mut svc = svc_with_peers(hedge_cfg(2), 3);
    let key = RepairKey::WindowIndex {
        slot: 100,
        index: 5,
    };
    svc.want(key, Priority::High, 0);
    let first = dispatch_one(&mut svc, 0);
    let hedge = dispatch_one(&mut svc, 250);
    // Original times out at 2000; hedge (deadline 2250) remains.
    let outcome = svc.tick(2_001);
    assert_eq!(outcome.timed_out, 1);
    assert!(outcome.abandoned.is_empty());
    assert!(
        outcome.dispatches.is_empty(),
        "no replacement hedge inside the same attempt: {outcome:?}"
    );
    assert!(svc.is_wanted(&key));
    assert_eq!(svc.outstanding().len(), 1);
    assert_eq!(svc.outstanding()[0].nonce, hedge.nonce);
    // Removing the hedge peer requeues (last parallel gone);
    // removing the original peer earlier would not have.
    let abandoned = svc.remove_peer(&hedge.peer, 2_100);
    assert!(abandoned.is_empty());
    assert!(svc.outstanding().is_empty());
    // Immediate re-dispatch is a new attempt (attempt 2), and it
    // does not hedge in the same tick it was dispatched.
    let retry = dispatch_one(&mut svc, 2_100);
    assert_eq!(retry.attempt, 2);
    assert!(!retry.hedge);
    let _ = first;
}

#[test]
fn hedge_both_timeout_backs_off_and_attempt_budget_not_burned() {
    let mut cfg = hedge_cfg(2);
    cfg.max_attempts = 2;
    let mut svc = svc_with_peers(cfg, 2);
    svc.want(
        RepairKey::WindowIndex {
            slot: 100,
            index: 5,
        },
        Priority::High,
        0,
    );
    dispatch_one(&mut svc, 0);
    dispatch_one(&mut svc, 250);
    let outcome = svc.tick(2_251); // both deadlines passed
    assert_eq!(outcome.timed_out, 2);
    assert!(outcome.abandoned.is_empty(), "one attempt spent, not two");
    assert!(outcome.dispatches.is_empty(), "retry waits out backoff");
    assert_eq!(outcome.in_backoff, 1);
    let retry = dispatch_one(&mut svc, 3_000);
    assert_eq!(retry.attempt, 2);
    assert!(!retry.hedge);
}

// ------------------------------------------------------------------
// Verified-response gate
// ------------------------------------------------------------------

#[test]
fn unverified_evidence_never_fulfils_and_budgets_out() {
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    svc.want_shred(100, 5, 0);
    let d = dispatch_one(&mut svc, 0);
    let mut bad = evidence(100, 5);
    bad.leader_signature_verified = false;
    assert!(matches!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &bad, 10),
        VerifiedShredVerdict::Unverified {
            reason: "leader signature not verified",
            ..
        }
    ));
    bad = evidence(100, 5);
    bad.merkle_proof_verified = false;
    assert!(matches!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &bad, 20),
        VerifiedShredVerdict::Unverified {
            reason: "merkle proof not verified",
            ..
        }
    ));
    bad = evidence(100, 5);
    bad.chained_root = [0u8; 32];
    assert!(matches!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &bad, 30),
        VerifiedShredVerdict::Unverified {
            reason: "zero chained root",
            ..
        }
    ));
    bad = evidence(100, 5);
    bad.fec_set_index = 32; // index 5 is not in set 32
    assert!(matches!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &bad, 40),
        VerifiedShredVerdict::Unverified {
            reason: "index outside its fec set",
            ..
        }
    ));
    assert_eq!(svc.outstanding().len(), 1, "want survives bad evidence");
    assert_eq!(svc.snapshot().metrics.fulfilled, 0);
    assert_eq!(svc.snapshot().metrics.verified_responses_rejected, 4);
    // Fully verified evidence fulfils and credits the peer.
    assert!(matches!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &evidence(100, 5), 50),
        VerifiedShredVerdict::Fulfilled { .. }
    ));
    assert_eq!(svc.peer_stats(&d.peer).unwrap().fulfilled, 1);

    // Eight unverified responses exhaust the invalid budget:
    // request terminated, want requeued with backoff.
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    svc.want_shred(100, 5, 0);
    let d = dispatch_one(&mut svc, 0);
    let mut bad = evidence(100, 5);
    bad.leader_signature_verified = false;
    for i in 0..8 {
        svc.on_verified_shred_response(&d.peer, d.nonce, &bad, 10 + i);
    }
    assert!(svc.outstanding().is_empty());
    assert!(svc.is_wanted(&RepairKey::WindowIndex {
        slot: 100,
        index: 5
    }));
    assert_eq!(svc.snapshot().metrics.response_budget_exhausted, 1);
}

#[test]
fn coding_shred_is_fec_progress_not_data_fulfilment() {
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    svc.want_shred(100, 37, 0); // FEC set 32, data leaf 5
    let d = dispatch_one(&mut svc, 0);
    let mut coding = evidence(100, 37);
    coding.kind = VerifiedShredKind::Coding;
    assert_eq!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &coding, 10),
        VerifiedShredVerdict::CodingLeaf {
            key: RepairKey::WindowIndex {
                slot: 100,
                index: 37
            },
            leaf_index: 32 + 5,
        }
    );
    assert_eq!(svc.outstanding().len(), 1, "data want still outstanding");
    assert_eq!(svc.snapshot().metrics.fulfilled, 0);
    assert_eq!(svc.snapshot().metrics.coding_leaf_responses, 1);
    // The data shred itself then fulfils.
    assert!(matches!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &evidence(100, 37), 20),
        VerifiedShredVerdict::Fulfilled { .. }
    ));
}

#[test]
fn verified_gate_wrong_peer_and_version_mismatch() {
    let mut cfg = RepairConfig::default();
    cfg.shred_version = 42;
    let mut svc = RepairService::new(cfg).unwrap();
    for seed in 1..=2 {
        let mut peer = info(seed);
        peer.shred_version = 42;
        svc.upsert_peer(peer, 0);
    }
    svc.want_shred(100, 5, 0);
    let d = dispatch_one(&mut svc, 0);
    let before = svc.peer_stats(&d.peer).unwrap().success_permille;
    // Spoofed wrong-peer verified-looking response: no debit.
    assert!(matches!(
        svc.on_verified_shred_response(&peer_id(200), d.nonce, &evidence(100, 5), 10),
        VerifiedShredVerdict::WrongPeer { .. }
    ));
    assert_eq!(svc.peer_stats(&d.peer).unwrap().success_permille, before);
    assert_eq!(svc.snapshot().metrics.invalid_responses, 0);
    // Wrong shred version from the expected peer: unverified.
    let mut wrong_version = evidence(100, 5);
    wrong_version.shred_version = 41;
    assert!(matches!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &wrong_version, 20),
        VerifiedShredVerdict::Unverified {
            reason: "shred version mismatch",
            ..
        }
    ));
    // Key mismatch (different index) is not fulfilment either.
    assert!(matches!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &evidence(100, 6), 30),
        VerifiedShredVerdict::KeyMismatch { .. }
    ));
    assert_eq!(svc.outstanding().len(), 1);
}

#[test]
fn verified_unsolicited_only_verified_data_cancels_want() {
    let mut svc = svc_with_peers(RepairConfig::default(), 1);
    svc.want_shred(100, 5, 0);
    let mut bad = evidence(100, 5);
    bad.merkle_proof_verified = false;
    assert!(!svc.on_verified_shred_unsolicited(&bad));
    let mut coding = evidence(100, 5);
    coding.kind = VerifiedShredKind::Coding;
    assert!(!svc.on_verified_shred_unsolicited(&coding));
    assert!(svc.is_wanted(&RepairKey::WindowIndex {
        slot: 100,
        index: 5
    }));
    assert!(svc.on_verified_shred_unsolicited(&evidence(100, 5)));
    assert!(!svc.is_wanted(&RepairKey::WindowIndex {
        slot: 100,
        index: 5
    }));
}

#[test]
fn verified_highest_extent_needs_corroboration_or_last_in_slot() {
    let mut svc = svc_with_peers(RepairConfig::default(), 2);
    svc.want_highest(100, 0);
    let first = dispatch_one(&mut svc, 0);
    // One verified report is provisional, extent not set.
    assert!(matches!(
        svc.on_verified_shred_response(&first.peer, first.nonce, &evidence(100, 40), 10),
        VerifiedShredVerdict::Provisional {
            reported_index: 40,
            reporters: 1,
            ..
        }
    ));
    assert_eq!(svc.highest_known(100), None);
    // Second distinct peer corroborates: fulfilled, extent set.
    let second = dispatch_one(&mut svc, 10);
    assert_ne!(second.peer, first.peer);
    assert!(matches!(
        svc.on_verified_shred_response(&second.peer, second.nonce, &evidence(100, 40), 20),
        VerifiedShredVerdict::Fulfilled { .. }
    ));
    assert_eq!(svc.highest_known(100), Some(40));
    // Verified last-in-slot evidence sets the extent at once.
    svc.want_highest(101, 30);
    let d = dispatch_one(&mut svc, 30);
    let mut last = evidence(101, 63);
    last.last_in_slot = true;
    assert!(matches!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &last, 40),
        VerifiedShredVerdict::Fulfilled { .. }
    ));
    assert_eq!(svc.highest_known(101), Some(63));
    // But unverified last-in-slot claims nothing.
    svc.want_highest(102, 50);
    let d = dispatch_one(&mut svc, 50);
    let mut fake_last = evidence(102, 63);
    fake_last.last_in_slot = true;
    fake_last.leader_signature_verified = false;
    assert!(matches!(
        svc.on_verified_shred_response(&d.peer, d.nonce, &fake_last, 60),
        VerifiedShredVerdict::Unverified { .. }
    ));
    assert_eq!(svc.highest_known(102), None);
}

// ------------------------------------------------------------------
// Integration: FEC deficit + hedging + recoverable cancellation
// ------------------------------------------------------------------

#[test]
fn fec_deficit_hedged_then_recoverable_cancels_everything() {
    let mut svc = svc_with_peers(hedge_cfg(2), 4);
    // 30 verified leaves in set 0 of slot 100: deficit indices 0,1.
    let mask = ((1u64 << 32) - 1) & !0b11u64;
    let outcome = svc.apply_fec_observation(
        &FecSetObservation {
            slot: 100,
            fec_set_index: 0,
            verified_leaf_mask: mask,
        },
        Priority::High,
        0,
    );
    assert!(matches!(
        outcome,
        FecWantOutcome::Deficit { deficit: 2, .. }
    ));
    let first = svc.tick(0);
    assert_eq!(first.dispatches.len(), 2, "deficit only, not 32");
    let hedged = svc.tick(250);
    assert_eq!(hedged.hedges, 2);
    assert_eq!(svc.outstanding().len(), 4);
    // Each key's two parallel requests go to distinct peers.
    for index in [0, 1] {
        let peers: BTreeSet<_> = svc
            .outstanding()
            .iter()
            .filter(|req| req.key == RepairKey::WindowIndex { slot: 100, index })
            .map(|req| req.peer)
            .collect();
        assert_eq!(peers.len(), 2, "index {index}");
    }
    // A coding leaf arrives via Turbine census: now 31 verified
    // leaves, deficit 1. Surplus want (index 1) is cancelled
    // with both its parallel requests.
    let outcome = svc.apply_fec_observation(
        &FecSetObservation {
            slot: 100,
            fec_set_index: 0,
            verified_leaf_mask: mask | (1u64 << 32),
        },
        Priority::High,
        300,
    );
    assert!(matches!(
        outcome,
        FecWantOutcome::Deficit {
            deficit: 1,
            cancelled_surplus: 1,
            ..
        }
    ));
    assert_eq!(svc.outstanding().len(), 2, "only index 0 parallels");
    // One more verified leaf: recoverable, everything cancels.
    let outcome = svc.apply_fec_observation(
        &FecSetObservation {
            slot: 100,
            fec_set_index: 0,
            verified_leaf_mask: mask | (0b11u64 << 32),
        },
        Priority::High,
        400,
    );
    assert!(matches!(
        outcome,
        FecWantOutcome::Recoverable {
            cancelled_wants: 1,
            ..
        }
    ));
    assert!(svc.outstanding().is_empty());
    assert!(svc.tick(500).dispatches.is_empty());
    // Legacy caller-asserted path still works for compatibility.
    svc.want_shred(101, 0, 500);
    let d = dispatch_one(&mut svc, 500);
    assert!(matches!(
        svc.on_shred_response(&d.peer, d.nonce, 101, 0, 510),
        ShredResponseVerdict::Fulfilled { .. }
    ));
}
