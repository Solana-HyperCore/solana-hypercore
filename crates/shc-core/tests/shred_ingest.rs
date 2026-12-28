#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Turbine shred ingestion + repair planning model tests.
//! Local model only: no transport, no peer, no mainnet.

use shc_core::shred_ingest::*;

fn cfg() -> ShredIngestConfig {
    ShredIngestConfig::default()
}

fn ingest_new() -> ShredIngest {
    ShredIngest::new(cfg()).unwrap()
}

fn digest(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn data(slot: u64, index: u32) -> IngestShred {
    IngestShred {
        slot,
        kind: ShredKind::Data,
        index,
        fec_set_index: index - (index % 32),
        parent_offset: Some(1),
        last_in_slot: false,
        payload_len: 1_000,
        content_digest: digest((index % 251) as u8),
        source: ShredSource::Turbine,
    }
}

fn coding(slot: u64, index: u32) -> IngestShred {
    IngestShred {
        kind: ShredKind::Coding,
        parent_offset: None,
        content_digest: digest(200u8.wrapping_add((index % 50) as u8)),
        ..data(slot, index)
    }
}

fn peer(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn with_peers(n: u8) -> ShredIngest {
    let mut ing = ingest_new();
    for i in 1..=n {
        assert!(ing.register_peer(peer(i), u64::from(i) * 1_000));
    }
    ing
}

/// Fill data shreds `0..count` of `slot`, marking the last one.
fn fill_slot(ing: &mut ShredIngest, slot: u64, count: u32, now: u64) {
    for i in 0..count {
        let mut shred = data(slot, i);
        shred.last_in_slot = i + 1 == count;
        match ing.ingest(&shred, now) {
            IngestOutcome::Accepted { .. } => {}
            other => panic!("fill {slot}/{i}: {other:?}"),
        }
    }
}

#[test]
fn config_validation_rejects_zero_and_over_cap() {
    assert!(ShredIngest::new(cfg()).is_ok());
    let mut c = cfg();
    c.max_tracked_slots = 0;
    assert_eq!(
        ShredIngest::new(c).unwrap_err(),
        ShredIngestConfigError::Zero("max_tracked_slots")
    );
    let mut c = cfg();
    c.dedup_capacity = HARD_MAX_DEDUP_ENTRIES + 1;
    assert!(matches!(
        ShredIngest::new(c).unwrap_err(),
        ShredIngestConfigError::AboveHardCap(_)
    ));
    let mut c = cfg();
    c.max_outstanding_per_peer = c.max_outstanding + 1;
    assert!(matches!(
        ShredIngest::new(c).unwrap_err(),
        ShredIngestConfigError::Inconsistent(_)
    ));
    let mut c = cfg();
    c.retransmit_max_children = TURBINE_DATA_PLANE_FANOUT + 1;
    assert!(ShredIngest::new(c).is_err());
    let mut c = cfg();
    c.max_retries = HARD_MAX_RETRIES + 1;
    assert!(ShredIngest::new(c).is_err());
}

#[test]
fn accept_duplicate_conflict_and_metrics() {
    let mut ing = ingest_new();
    let shred = data(100, 0);
    assert!(matches!(
        ing.ingest(&shred, 1_000),
        IngestOutcome::Accepted {
            recovered_now: 0,
            slot_complete: false,
            ..
        }
    ));
    assert_eq!(ing.ingest(&shred, 1_001), IngestOutcome::Duplicate);
    let mut conflicting = shred;
    conflicting.content_digest = digest(99);
    assert_eq!(ing.ingest(&conflicting, 1_002), IngestOutcome::Conflict);
    // First copy still wins afterwards.
    assert_eq!(ing.ingest(&shred, 1_003), IngestOutcome::Duplicate);

    let status = ing.slot_status(100).unwrap();
    assert_eq!(status.data_present, 1);
    assert_eq!(status.parent_slot, Some(99));
    assert!(status.conflicted);
    assert!(!status.complete);
    let m = ing.metrics();
    assert_eq!(
        (m.received, m.accepted, m.duplicates, m.conflicts),
        (4, 1, 2, 1)
    );
    assert_eq!(m.bytes_received, 4_000);
}

#[test]
fn invalid_shreds_rejected_without_state() {
    let mut ing = ingest_new();
    let mut s = data(100, MAX_SHREDS_PER_SLOT);
    s.fec_set_index = MAX_SHREDS_PER_SLOT;
    assert_eq!(
        ing.ingest(&s, 0),
        IngestOutcome::Invalid(InvalidShred::IndexOutOfRange)
    );
    let mut s = data(100, 5);
    s.fec_set_index = 1;
    assert_eq!(
        ing.ingest(&s, 0),
        IngestOutcome::Invalid(InvalidShred::FecSetIndexNotMultipleOf32)
    );
    let mut s = data(100, 5);
    s.fec_set_index = 32;
    assert_eq!(
        ing.ingest(&s, 0),
        IngestOutcome::Invalid(InvalidShred::IndexOutsideFecSet)
    );
    let mut s = coding(100, 5);
    s.parent_offset = Some(1);
    assert_eq!(
        ing.ingest(&s, 0),
        IngestOutcome::Invalid(InvalidShred::ParentOffsetOnCodingShred)
    );
    let mut s = coding(100, 5);
    s.last_in_slot = true;
    assert_eq!(
        ing.ingest(&s, 0),
        IngestOutcome::Invalid(InvalidShred::LastInSlotOnCodingShred)
    );
    let mut s = data(100, 5);
    s.parent_offset = Some(0);
    assert_eq!(
        ing.ingest(&s, 0),
        IngestOutcome::Invalid(InvalidShred::ParentOffsetZero)
    );
    let mut s = data(3, 5);
    s.parent_offset = Some(4);
    assert_eq!(
        ing.ingest(&s, 0),
        IngestOutcome::Invalid(InvalidShred::ParentOffsetBeyondSlot)
    );
    assert_eq!(ing.snapshot().tracked_slots, 0);
    assert_eq!(ing.metrics().invalid, 7);
}

#[test]
fn slot_completes_and_missing_detection() {
    let mut ing = ingest_new();
    // Out of order, gap at 2, last = 4.
    for i in [4u32, 0, 1, 3] {
        let mut s = data(100, i);
        s.last_in_slot = i == 4;
        ing.ingest(&s, 1_000);
    }
    assert_eq!(ing.missing_data(100, 10), vec![2]);
    assert!(!ing.slot_status(100).unwrap().complete);
    let outcome = ing.ingest(&data(100, 2), 1_001);
    assert!(matches!(
        outcome,
        IngestOutcome::Accepted {
            slot_complete: true,
            ..
        }
    ));
    assert!(ing.missing_data(100, 10).is_empty());
    assert_eq!(ing.metrics().slots_completed, 1);
    // Missing is bounded and unknown slots are empty, not panics.
    assert!(ing.missing_data(999, 10).is_empty());
    assert!(ing.missing_data(100, 0).is_empty());
}

#[test]
fn fec_threshold_recovers_missing_data() {
    let mut ing = ingest_new();
    // 30 data (missing 5, 9) + coding until threshold 32.
    for i in 0..32u32 {
        if i == 5 || i == 9 {
            continue;
        }
        let mut s = data(100, i);
        s.last_in_slot = i == 31;
        ing.ingest(&s, 1_000);
    }
    assert_eq!(ing.missing_data(100, 10), vec![5, 9]);
    let out = ing.ingest(&coding(100, 0), 1_001); // present = 31
    assert!(matches!(
        out,
        IngestOutcome::Accepted {
            recovered_now: 0,
            ..
        }
    ));
    let out = ing.ingest(&coding(100, 1), 1_002); // present = 32
    assert!(matches!(
        out,
        IngestOutcome::Accepted {
            recovered_now: 2,
            slot_complete: true,
            ..
        }
    ));
    let status = ing.slot_status(100).unwrap();
    assert_eq!(
        (
            status.data_present,
            status.coding_present,
            status.data_recovered
        ),
        (30, 2, 2)
    );
    assert!(status.complete);
    assert_eq!(ing.metrics().recovered_fec, 2);
    // A late arrival of a recovered shred is a duplicate.
    assert_eq!(ing.ingest(&data(100, 5), 1_003), IngestOutcome::Duplicate);
    let fec = ing.fec_accounting(100, 0).unwrap();
    assert!(fec.recoverable());
    assert_eq!(fec.missing_data_mask(), 0);
}

#[test]
fn fec_recovery_never_invents_past_extent() {
    let mut ing = ingest_new();
    // Slot ends at data 3; full coding set arrives. Positions
    // 4..32 are padding and must not be "recovered".
    for i in 0..4u32 {
        let mut s = data(100, i);
        s.last_in_slot = i == 3;
        ing.ingest(&s, 0);
    }
    for i in 0..32u32 {
        ing.ingest(&coding(100, i), 1);
    }
    let status = ing.slot_status(100).unwrap();
    assert_eq!(status.data_recovered, 0);
    assert!(status.complete);
    assert_eq!(ing.metrics().recovered_fec, 0);
}

#[test]
fn coding_only_slot_recovers_once_extent_known() {
    let mut ing = ingest_new();
    for i in 0..32u32 {
        let out = ing.ingest(&coding(100, i), 0);
        assert!(matches!(
            out,
            IngestOutcome::Accepted {
                recovered_now: 0,
                ..
            }
        ));
    }
    // One data shred reveals extent 31 (last) -> other 31 recover.
    let mut s = data(100, 31);
    s.last_in_slot = true;
    let out = ing.ingest(&s, 1);
    assert!(matches!(
        out,
        IngestOutcome::Accepted {
            recovered_now: 31,
            slot_complete: true,
            ..
        }
    ));
}

#[test]
fn dedup_eviction_falls_back_to_masks() {
    let mut c = cfg();
    c.dedup_capacity = 4;
    let mut ing = ShredIngest::new(c).unwrap();
    for i in 0..8u32 {
        ing.ingest(&data(100, i), 0);
    }
    assert!(ing.snapshot().dedup_entries <= 4);
    // Evicted from dedup, still a duplicate via accounting masks.
    assert_eq!(ing.ingest(&data(100, 0), 1), IngestOutcome::Duplicate);
    assert_eq!(ing.slot_status(100).unwrap().data_present, 8);
}

#[test]
fn root_prunes_and_rejects_old() {
    let mut ing = with_peers(2);
    fill_slot(&mut ing, 100, 4, 0);
    ing.ingest(&data(101, 0), 0);
    assert_eq!(ing.missing_data(101, 4), Vec::<u32>::new()); // extent 0 present
    ing.set_root(100);
    assert!(ing.slot_status(100).is_none());
    assert_eq!(ing.ingest(&data(100, 0), 1), IngestOutcome::DroppedTooOld);
    assert_eq!(ing.ingest(&data(99, 0), 1), IngestOutcome::DroppedTooOld);
    // Root never moves backwards.
    ing.set_root(50);
    assert_eq!(ing.snapshot().root_slot, Some(100));
    assert_eq!(ing.metrics().slots_pruned_by_root, 1);
    assert_eq!(ing.metrics().dropped_too_old, 2);
}

#[test]
fn too_far_ahead_dropped() {
    let mut c = cfg();
    c.max_slots_ahead = 10;
    let mut ing = ShredIngest::new(c).unwrap();
    ing.ingest(&data(100, 0), 0);
    assert!(matches!(
        ing.ingest(&data(110, 0), 0),
        IngestOutcome::Accepted { .. }
    ));
    assert_eq!(
        ing.ingest(&data(121, 0), 0),
        IngestOutcome::DroppedTooFarAhead
    );
    assert!(!ing.expect_slot(1_000, None, 0));
    assert_eq!(ing.metrics().dropped_too_far_ahead, 1);
}

#[test]
fn slot_capacity_evicts_complete_only() {
    let mut c = cfg();
    c.max_tracked_slots = 2;
    let mut ing = ShredIngest::new(c).unwrap();
    fill_slot(&mut ing, 100, 2, 0); // complete
    ing.ingest(&data(101, 0), 0); // in progress
    // New slot evicts the complete one.
    assert!(matches!(
        ing.ingest(&data(102, 0), 0),
        IngestOutcome::Accepted { .. }
    ));
    assert!(ing.slot_status(100).is_none());
    assert_eq!(ing.metrics().slots_evicted, 1);
    // Both remaining slots in progress: new slot dropped.
    assert_eq!(
        ing.ingest(&data(103, 0), 0),
        IngestOutcome::DroppedSlotCapacity
    );
    assert_eq!(ing.metrics().dropped_slot_capacity, 1);
}

#[test]
fn repair_plans_missing_then_fulfilled_by_arrival() {
    let mut ing = with_peers(3);
    ing.set_root(99); // parent known: no orphan candidate
    for i in [0u32, 1, 3] {
        let mut s = data(100, i);
        s.last_in_slot = i == 3;
        ing.ingest(&s, 1_000);
    }
    let planned = ing.plan_repairs(1_000, 10);
    assert_eq!(planned.len(), 1);
    assert_eq!(
        planned[0].key,
        RepairKey::WindowIndex {
            slot: 100,
            index: 2
        }
    );
    assert_eq!(planned[0].attempt, 1);
    assert_eq!(planned[0].deadline_ms, 1_000 + cfg().repair_timeout_ms);
    assert_eq!(planned[0].key.discriminant(), 8);
    // No duplicate planning while outstanding.
    assert!(ing.plan_repairs(1_100, 10).is_empty());
    // Plain (unauthenticated) arrival does NOT fulfil repair
    // only authenticated ingest does.
    let mut s = data(100, 2);
    s.source = ShredSource::Repair;
    let out = ing.ingest(&s, 1_200);
    assert!(matches!(
        out,
        IngestOutcome::Accepted {
            repair_fulfilled: false,
            slot_complete: true,
            ..
        }
    ));
    assert_eq!(ing.outstanding().len(), 1);
    assert_eq!(ing.metrics().repair_fulfilled, 0);
    assert_eq!(ing.metrics().repair_planned, 1);
}

#[test]
fn peer_selection_is_deterministic_and_stake_weighted() {
    let plan_once = || {
        let mut ing = with_peers(8);
        ing.ingest(&data(100, 1), 0); // missing 0
        ing.plan_repairs(0, 1)[0].peer
    };
    assert_eq!(plan_once(), plan_once());
    // Across many slots, the highest-stake peer wins a clear share
    // (rendezvous rank divided by stake), and every peer can win.
    let mut wins = [0u32; 9];
    for slot in 100..300u64 {
        let mut ing = with_peers(8);
        ing.ingest(&data(slot, 1), 0);
        let chosen = ing.plan_repairs(0, 1)[0].peer[0];
        wins[usize::from(chosen)] += 1;
    }
    assert!(wins[8] > wins[1], "stake weighting: {wins:?}");
    assert!(
        wins[1..].iter().filter(|w| **w > 0).count() >= 4,
        "{wins:?}"
    );
}

#[test]
fn repair_throttle_and_caps() {
    let mut c = cfg();
    c.repair_requests_per_sec = 2;
    c.repair_burst = 3;
    c.max_outstanding_per_peer = 2;
    let mut ing = ShredIngest::new(c).unwrap();
    ing.register_peer(peer(1), 1_000);
    ing.register_peer(peer(2), 1_000);
    // Missing 0..10 (extent 10, only index 10 present).
    let mut s = data(100, 10);
    s.last_in_slot = true;
    ing.ingest(&s, 0);
    // Burst allows 3, then throttled.
    let planned = ing.plan_repairs(0, 100);
    assert_eq!(planned.len(), 3);
    assert_eq!(ing.metrics().repair_throttled, 1);
    // After 1s, 2 more tokens; per-peer cap 2+2=4 outstanding max,
    // so only 1 more fits despite tokens.
    let planned = ing.plan_repairs(1_000, 100);
    assert_eq!(planned.len(), 1);
    assert_eq!(ing.outstanding().len(), 4);
    // Global cap variant.
    let mut c = cfg();
    c.max_outstanding = 2;
    c.max_outstanding_per_peer = 2;
    let mut ing = ShredIngest::new(c).unwrap();
    ing.register_peer(peer(1), 1);
    ing.ingest(&s, 0);
    assert_eq!(ing.plan_repairs(0, 100).len(), 2);
}

#[test]
fn repair_timeout_backoff_retry_and_abandon() {
    let mut c = cfg();
    c.max_retries = 2;
    c.repair_timeout_ms = 1_000;
    c.repair_max_backoff_ms = 10_000;
    c.abandon_cooldown_ms = 5_000;
    let mut ing = ShredIngest::new(c).unwrap();
    ing.register_peer(peer(1), 1_000);
    ing.register_peer(peer(2), 1_000);
    ing.set_root(99);
    let mut s = data(100, 1);
    s.last_in_slot = true; // extent known: only window repair for 0
    ing.ingest(&s, 0);
    let first = ing.plan_repairs(0, 1);
    assert_eq!(first[0].attempt, 1);
    // Not expired before deadline.
    assert!(ing.expire_timeouts(999).is_empty());
    let expired = ing.expire_timeouts(1_000);
    assert_eq!(
        expired,
        vec![RepairKey::WindowIndex {
            slot: 100,
            index: 0
        }]
    );
    // Backoff: next eligible at 1000 + 1000.
    assert!(ing.plan_repairs(1_999, 1).is_empty());
    let second = ing.plan_repairs(2_000, 1);
    assert_eq!(second[0].attempt, 2);
    assert_ne!(second[0].nonce, first[0].nonce);
    // Second timeout exhausts retries -> abandoned for cooldown.
    ing.expire_timeouts(3_000);
    assert_eq!(ing.metrics().repair_timeouts, 2);
    assert_eq!(ing.metrics().repair_abandoned, 1);
    assert!(ing.plan_repairs(7_999, 1).is_empty());
    // Cooldown served: fresh attempt budget.
    let third = ing.plan_repairs(8_000, 1);
    assert_eq!(third[0].attempt, 1);
}

#[test]
fn highest_window_for_wanted_and_stale_slots() {
    let mut ing = with_peers(2);
    assert!(ing.expect_slot(100, Some(99), 0));
    // Parent 99 unknown -> orphan queued; orphan planned first.
    assert_eq!(ing.orphan_queue(), vec![100]);
    let planned = ing.plan_repairs(0, 10);
    assert_eq!(planned[0].key, RepairKey::Orphan { slot: 100 });
    assert!(
        planned
            .iter()
            .any(|p| p.key == RepairKey::HighestWindowIndex { slot: 100 })
    );
    // Plain progress does not cancel it (authenticated only).
    ing.ingest(&data(100, 0), 100);
    assert!(
        ing.outstanding()
            .iter()
            .any(|o| o.key == RepairKey::HighestWindowIndex { slot: 100 })
    );
    let stale_at = 100 + cfg().slot_stale_ms;
    // Knowing the last index stops highest-window planning.
    let mut s = data(100, 1);
    s.last_in_slot = true;
    ing.ingest(&s, stale_at + 1);
    let planned = ing.plan_repairs(stale_at + 100_000, 10);
    assert!(
        !planned
            .iter()
            .any(|p| matches!(p.key, RepairKey::HighestWindowIndex { .. }))
    );
}

#[test]
fn orphan_resolution_via_parent_completion_and_root() {
    let mut ing = with_peers(2);
    ing.set_root(99);
    // Slot 102's parent is 100 (offset 2); 100 unknown -> orphan.
    let mut s = data(102, 0);
    s.parent_offset = Some(2);
    s.last_in_slot = true;
    ing.ingest(&s, 0);
    assert_eq!(ing.orphan_queue(), vec![102]);
    // Completing the parent resolves the orphan.
    fill_slot(&mut ing, 100, 2, 1);
    assert!(ing.orphan_queue().is_empty());
    assert_eq!(ing.metrics().orphans_resolved, 1);

    // Root advancing past the parent also resolves.
    let mut s = data(105, 0);
    s.parent_offset = Some(3); // parent 102, complete already
    ing.ingest(&s, 2);
    assert!(ing.orphan_queue().is_empty());
    let mut s = data(110, 0);
    s.parent_offset = Some(4); // parent 106 unknown
    ing.ingest(&s, 3);
    assert_eq!(ing.orphan_queue(), vec![110]);
    ing.set_root(106);
    assert!(ing.orphan_queue().is_empty());
}

#[test]
fn orphan_switches_to_ancestor_hashes_after_timeout() {
    let mut c = cfg();
    c.repair_timeout_ms = 500;
    let mut ing = ShredIngest::new(c).unwrap();
    ing.register_peer(peer(1), 1_000);
    assert!(ing.expect_slot(100, Some(90), 0));
    let planned = ing.plan_repairs(0, 1);
    assert_eq!(planned[0].key, RepairKey::Orphan { slot: 100 });
    ing.expire_timeouts(500);
    // Backoff 500ms, then ancestor-hashes instead of orphan.
    let planned = ing.plan_repairs(1_000, 1);
    assert_eq!(planned[0].key, RepairKey::AncestorHashes { slot: 100 });
    assert_eq!(planned[0].key.discriminant(), 11);
}

#[test]
fn note_ancestors_enqueues_and_validates() {
    let mut ing = with_peers(1);
    assert!(ing.expect_slot(100, Some(97), 0));
    assert_eq!(ing.orphan_queue(), vec![100]);
    // Invalid shapes.
    assert_eq!(ing.note_ancestors(100, &[(100, digest(1))], 0), None);
    assert_eq!(
        ing.note_ancestors(100, &[(99, digest(1)), (99, digest(2))], 0),
        None
    );
    let too_many: Vec<(u64, [u8; 32])> = (0..31).map(|i| (99 - i, digest(1))).collect();
    assert_eq!(ing.note_ancestors(100, &too_many, 0), None);
    // Valid descending chain above root: ancestors become wanted.
    ing.set_root(94);
    let enqueued = ing
        .note_ancestors(100, &[(97, digest(1)), (95, digest(2)), (94, digest(3))], 1)
        .unwrap();
    assert_eq!(enqueued, 2); // 97 and 95; 94 is rooted
    assert!(ing.slot_status(97).unwrap().wanted_only);
    assert_eq!(ing.slot_status(97).unwrap().parent_slot, Some(95));
    assert_eq!(ing.metrics().ancestors_enqueued, 2);
    // Re-noting known ancestors enqueues nothing new.
    assert_eq!(ing.note_ancestors(100, &[(97, digest(1))], 2), Some(0));
}

#[test]
fn retransmit_decision_model() {
    // Plain (unauthenticated) shreds never forward, even
    // with a caller-asserted Accepted outcome and Turbine source.
    let mut ing = ShredIngest::new(cfg()).unwrap();
    let s0 = data(100, 0);
    let out = ing.ingest(&s0, 0);
    assert_eq!(
        ing.decide_retransmit(&s0, &out, 0),
        RetransmitDecision::SuppressSource
    );
    let out = ing.ingest(&s0, 0);
    assert_eq!(
        ing.decide_retransmit(&s0, &out, 0),
        RetransmitDecision::SuppressDuplicate
    );
    assert_eq!(ing.metrics().retransmitted, 0);
}

#[test]
fn rate_measurement_buckets() {
    let mut ing = ingest_new();
    for i in 0..10u32 {
        ing.ingest(&data(100, i), 5_000);
    }
    for i in 10..15u32 {
        ing.ingest(&data(100, i), 6_000);
    }
    // Trailing 1s at t=6.5s: only the second bucket (5 shreds).
    assert_eq!(ing.received_milli_per_sec(6_500, 1), 5_000);
    // Trailing 2s: 15 shreds / 2s = 7.5/s.
    assert_eq!(ing.received_milli_per_sec(6_500, 2), 7_500);
    // Window clamps; old buckets age out.
    assert_eq!(ing.received_milli_per_sec(1_000_000, 10_000), 0);
}

#[test]
fn clock_regression_clamped() {
    let mut ing = with_peers(1);
    ing.ingest(&data(100, 1), 5_000);
    let planned = ing.plan_repairs(1_000, 1); // backwards clock
    assert_eq!(planned[0].sent_ms, 5_000);
    assert!(ing.metrics().clock_regressions >= 1);
}

#[test]
fn peer_table_caps_and_removal_cancels() {
    let mut c = cfg();
    c.max_peers = 2;
    let mut ing = ShredIngest::new(c).unwrap();
    assert!(ing.register_peer(peer(1), 1));
    assert!(ing.register_peer(peer(2), 1));
    assert!(!ing.register_peer(peer(3), 1));
    assert!(ing.register_peer(peer(1), 5)); // update existing
    ing.ingest(&data(100, 3), 0); // missing 0,1,2
    let planned = ing.plan_repairs(0, 3);
    assert_eq!(planned.len(), 3);
    let victim = planned[0].peer;
    let cancelled = ing.remove_peer(&victim);
    assert!(cancelled >= 1);
    assert_eq!(ing.outstanding().len(), 3 - cancelled);
    // Cancelled keys replan immediately to the remaining peer.
    let replanned = ing.plan_repairs(0, 3);
    assert_eq!(replanned.len(), cancelled);
    assert!(replanned.iter().all(|p| p.peer != victim));
}

#[test]
fn no_peers_no_plan_no_panic() {
    let mut ing = ingest_new();
    ing.ingest(&data(100, 5), 0);
    assert!(ing.plan_repairs(0, 10).is_empty());
    assert!(ing.plan_repairs(0, 0).is_empty());
    assert_eq!(ing.missing_data(100, 100), vec![0, 1, 2, 3, 4]);
}

#[test]
fn conflicting_parent_and_last_flagged() {
    let mut ing = ingest_new();
    let mut s = data(100, 0);
    s.parent_offset = Some(1);
    ing.ingest(&s, 0);
    let mut s = data(100, 1);
    s.parent_offset = Some(2); // disagrees: parent 98 vs 99
    s.last_in_slot = true;
    ing.ingest(&s, 0);
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted);
    assert_eq!(status.parent_slot, Some(99)); // first wins
    let mut s = data(100, 5);
    s.last_in_slot = true; // second, different last
    ing.ingest(&s, 0);
    assert_eq!(ing.slot_status(100).unwrap().last_in_slot_index, Some(1));
}

#[test]
fn adversarial_flood_stays_bounded() {
    let mut c = cfg();
    c.max_tracked_slots = 16;
    c.dedup_capacity = 128;
    c.max_outstanding = 64;
    c.max_outstanding_per_peer = 64;
    c.repair_burst = 10_000;
    c.repair_requests_per_sec = 10_000;
    let mut ing = ShredIngest::new(c).unwrap();
    ing.register_peer(peer(1), 1);
    // 50k shreds across far-apart slots, huge indices, duplicates.
    for n in 0..50_000u64 {
        let slot = 1_000 + (n % 5_000);
        let index = ((n * 7) % u64::from(MAX_SHREDS_PER_SLOT)) as u32;
        let mut s = data(slot, index);
        s.parent_offset = Some(1);
        s.payload_len = u32::MAX;
        ing.ingest(&s, n);
    }
    let snap = ing.snapshot();
    assert!(snap.tracked_slots <= 16);
    assert!(snap.dedup_entries <= 128);
    assert_eq!(snap.metrics.received, 50_000);
    // Planning stays bounded too.
    let planned = ing.plan_repairs(60_000, usize::MAX);
    assert!(planned.len() <= 64);
    assert!(ing.outstanding().len() <= 64);
    // Expiry drains everything eventually.
    ing.expire_timeouts(u64::MAX / 2);
    assert!(ing.outstanding().is_empty());
}

#[test]
fn deterministic_end_to_end_replay() {
    let run = || {
        let mut ing = with_peers(4);
        let mut log = Vec::new();
        for slot in 100..110u64 {
            for i in 0..40u32 {
                if (slot + u64::from(i)) % 7 == 0 {
                    continue; // deterministic loss
                }
                let mut s = data(slot, i);
                s.last_in_slot = i == 39;
                log.push(format!("{:?}", ing.ingest(&s, slot * 10)));
            }
            for p in ing.plan_repairs(slot * 10 + 5, 20) {
                log.push(format!("plan {:?} {:?} {}", p.key, p.peer[0], p.nonce));
            }
        }
        log.push(format!("{:?}", ing.snapshot()));
        log
    };
    assert_eq!(run(), run());
}

#[test]
fn label_is_honest() {
    assert!(SHRED_INGEST_LABEL.contains("no peer contacted"));
    assert!(SHRED_INGEST_LABEL.contains("not Agave"));
}
