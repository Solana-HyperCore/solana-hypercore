#![allow(dead_code, clippy::field_reassign_with_default)]
//! Continuous-following tests.
//!
//! Two evidence classes, labelled as such:
//! - SAVED: the three saved devnet bundle sequences in `fixtures/`
//!   (historical blocks fetched earlier; replaying them here is
//!   NOT live following).
//! - SIMULATED: hand-built slot sequences for forks, skips, gaps,
//!   lag, and restart/resync. No network is touched anywhere in
//!   this file; `LiveRpcReadOnly` appears only to pin its label.

use shc_oracle::block_bundle::parse_block_bundle;
use shc_oracle::devnet_observer::{
    FollowConfig, FollowError, FollowEvent, FollowSnapshot, FollowSource, FollowState, MAX_SLOT,
    OBSERVER_ONLY_LABEL, ResyncReason, SlotFollower, SlotObservation,
};

fn follower() -> SlotFollower {
    SlotFollower::new(FollowConfig::default()).expect("default config valid")
}

fn hash(byte: u8) -> [u8; 32] {
    [byte; 32]
}

/// Simulated block with known hashes: hash = [slot as u8; 32] style
/// tag chosen by caller so forks can differ at the same slot.
fn sim(slot: u64, parent: u64, tag: u8) -> SlotObservation {
    let mut obs = SlotObservation::simulated(slot, Some(parent));
    obs.blockhash = Some(hash(tag));
    obs.parent_blockhash = Some(hash(tag.wrapping_sub(1)));
    obs
}

/// Chain 100(tag10) -> 101(tag11) -> 102(tag12), parent hashes link.
fn chain3() -> SlotFollower {
    let mut f = follower();
    assert_eq!(
        f.observe(sim(100, 99, 10)).unwrap(),
        FollowEvent::Anchored { slot: 100 }
    );
    assert!(matches!(
        f.observe(sim(101, 100, 11)).unwrap(),
        FollowEvent::Advanced {
            slot: 101,
            skipped_slots: 0,
            drained_pending: 0
        }
    ));
    assert!(matches!(
        f.observe(sim(102, 101, 12)).unwrap(),
        FollowEvent::Advanced { slot: 102, .. }
    ));
    f
}

// SAVED bundle sequences (historical, not live)

const SAVED: [(&str, [&str; 3], [u64; 3]); 3] = [
    (
        "fixtures/devnet",
        [
            include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
            include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
            include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
        ],
        [533_729_155, 533_729_156, 533_729_157],
    ),
    (
        "fixtures/devnet-2026-12-17",
        [
            include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907253.bundle"),
            include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907254.bundle"),
            include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907255.bundle"),
        ],
        [533_907_253, 533_907_254, 533_907_255],
    ),
    (
        "fixtures/devnet-2026-12-17-0450z",
        [
            include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944950.bundle"),
            include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944951.bundle"),
            include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944952.bundle"),
        ],
        [533_944_950, 533_944_951, 533_944_952],
    ),
];

#[test]
fn saved_bundle_sequences_follow_slot_after_slot() {
    for (label, texts, slots) in SAVED {
        let bundles: Vec<_> = texts
            .iter()
            .map(|t| parse_block_bundle(t).unwrap_or_else(|e| panic!("{label}: {e}")))
            .collect();
        // Fixture sanity: consecutive slots, parent = previous slot.
        for (bundle, &slot) in bundles.iter().zip(&slots) {
            assert_eq!(bundle.slot, slot, "{label}");
            assert_eq!(bundle.parent_slot, Some(slot - 1), "{label}");
            assert!(bundle.blockhash.is_some(), "{label}");
        }
        let mut f = follower();
        // Finalized known only at the end (= last slot): lag must be
        // unknown (None), not zero, before that.
        assert_eq!(
            f.observe(SlotObservation::from_bundle(&bundles[0], None))
                .unwrap(),
            FollowEvent::Anchored { slot: slots[0] },
            "{label}"
        );
        assert_eq!(f.report().lag_behind_finalized, None, "{label}");
        assert!(matches!(
            f.observe(SlotObservation::from_bundle(&bundles[1], None))
                .unwrap(),
            FollowEvent::Advanced { slot, skipped_slots: 0, .. } if slot == slots[1]
        ));
        assert!(matches!(
            f.observe(SlotObservation::from_bundle(
                &bundles[2],
                Some(slots[2])
            ))
            .unwrap(),
            FollowEvent::Advanced { slot, .. } if slot == slots[2]
        ));
        let r = f.report();
        assert_eq!(r.state, FollowState::Following, "{label}");
        assert_eq!(r.head_slot, Some(slots[2]), "{label}");
        assert!(r.head_hash_known, "{label}");
        assert_eq!(r.lag_behind_finalized, Some(0), "{label}");
        assert_eq!(r.head_ahead_of_finalized, Some(0), "{label}");
        assert_eq!(r.counters.advanced, 2, "{label}");
        assert_eq!(r.counters.skipped_slots, 0, "{label}");
        assert_eq!(r.counters.forks, 0, "{label}");
        // Bundles carry no parent hash: parent-slot linkage was
        // checked, parent-hash linkage honestly was not.
        assert_eq!(r.counters.unverified_hash, 2, "{label}");
        assert_eq!(r.last_source, Some(FollowSource::SavedBundle), "{label}");
        assert!(
            r.label().contains("saved-bundle (historical, not live)"),
            "{label}"
        );
        assert!(r.label().contains(OBSERVER_ONLY_LABEL), "{label}");
    }
}

#[test]
fn saved_sequence_out_of_order_gap_then_fill_and_restart_midway() {
    let (_, texts, slots) = &SAVED[0];
    let bundles: Vec<_> = texts
        .iter()
        .map(|t| parse_block_bundle(t).unwrap())
        .collect();

    // Out of order: anchor, then third block (gap), then second.
    let mut f = follower();
    f.observe(SlotObservation::from_bundle(&bundles[0], None))
        .unwrap();
    assert_eq!(
        f.observe(SlotObservation::from_bundle(&bundles[2], None))
            .unwrap(),
        FollowEvent::BufferedGap {
            slot: slots[2],
            missing_from: slots[1],
            missing_to: slots[1],
        }
    );
    assert_eq!(
        f.report().state,
        FollowState::Gap {
            head_slot: slots[0],
            lowest_pending_slot: slots[2],
        }
    );
    assert_eq!(
        f.observe(SlotObservation::from_bundle(&bundles[1], None))
            .unwrap(),
        FollowEvent::Advanced {
            slot: slots[2],
            skipped_slots: 0,
            drained_pending: 1,
        }
    );
    let r = f.report();
    assert_eq!(r.state, FollowState::Following);
    assert_eq!(r.counters.buffered, 1);
    assert_eq!(r.counters.gap_filled, 1);
    assert_eq!(r.pending_slots, 0);

    // Restart midway: snapshot after block 1, restore, continue.
    let mut f = follower();
    f.observe(SlotObservation::from_bundle(&bundles[0], Some(slots[0])))
        .unwrap();
    let text = f.snapshot().to_text();
    let restored_snapshot = FollowSnapshot::from_text(&text).unwrap();
    assert_eq!(restored_snapshot, f.snapshot());
    let mut g = SlotFollower::restore(FollowConfig::default(), restored_snapshot).unwrap();
    assert_eq!(g.report().head_slot, Some(slots[0]));
    assert_eq!(g.report().lag_behind_finalized, Some(0));
    // Re-feeding the anchor after restart is a verified duplicate.
    assert_eq!(
        g.observe(SlotObservation::from_bundle(&bundles[0], None))
            .unwrap(),
        FollowEvent::DuplicateIgnored {
            slot: slots[0],
            hash_verified: true,
        }
    );
    g.observe(SlotObservation::from_bundle(&bundles[1], None))
        .unwrap();
    g.observe(SlotObservation::from_bundle(&bundles[2], None))
        .unwrap();
    assert_eq!(g.report().head_slot, Some(slots[2]));
    assert_eq!(g.report().state, FollowState::Following);
}

// SIMULATED forks / skips / gaps

#[test]
fn simulated_skipped_slots_advance_and_are_counted_not_gaps() {
    let mut f = follower();
    f.observe(sim(100, 99, 10)).unwrap();
    // Parent is head (100) but slot is 104: 101..=103 skipped.
    let mut obs = sim(104, 100, 11);
    obs.parent_blockhash = Some(hash(10));
    assert_eq!(
        f.observe(obs).unwrap(),
        FollowEvent::Advanced {
            slot: 104,
            skipped_slots: 3,
            drained_pending: 0,
        }
    );
    let r = f.report();
    assert_eq!(r.counters.skipped_slots, 3);
    assert_eq!(r.state, FollowState::Following);
    // A late block for a "skipped" slot cannot be verified against
    // retained history: stale-unverified, never adopted, no fork
    // claim either way.
    assert_eq!(
        f.observe(sim(102, 101, 77)).unwrap(),
        FollowEvent::StaleIgnored {
            slot: 102,
            hash_verified: false,
        }
    );
    assert_eq!(f.report().head_slot, Some(104));
}

#[test]
fn simulated_same_slot_fork_freezes_head_until_explicit_resync() {
    let mut f = chain3();
    // Same slot 102, different hash: fork. No rollback, no choice.
    assert_eq!(
        f.observe(sim(102, 101, 99)).unwrap(),
        FollowEvent::ForkDetected {
            fork_slot: 102,
            incoming_slot: 102,
        }
    );
    assert_eq!(f.report().state, FollowState::Forked { fork_slot: 102 });
    assert_eq!(f.report().head_slot, Some(102));
    // Even a perfectly extending block is ignored while forked.
    assert_eq!(
        f.observe(sim(103, 102, 13)).unwrap(),
        FollowEvent::IgnoredUntilResync { slot: 103 }
    );
    assert_eq!(f.report().head_slot, Some(102));
    assert_eq!(f.report().counters.ignored_until_resync, 1);
    // Explicit resync is the only way forward; fork evidence stays
    // in the cumulative counters.
    assert_eq!(
        f.resync_from(sim(200, 199, 50), ResyncReason::Manual)
            .unwrap(),
        FollowEvent::ResyncCompleted {
            slot: 200,
            discarded_pending: 0,
            reason: ResyncReason::Manual,
        }
    );
    assert_eq!(f.report().state, FollowState::Following);
    assert_eq!(f.report().counters.forks, 1);
    assert_eq!(f.report().counters.resyncs, 1);
    assert!(matches!(
        f.observe(sim(201, 200, 51)).unwrap(),
        FollowEvent::Advanced { slot: 201, .. }
    ));
}

#[test]
fn simulated_branch_off_earlier_parent_is_fork_not_adoption() {
    let mut f = chain3(); // head 102
    // Claims slot 105 but parent 100: competing branch.
    assert_eq!(
        f.observe(sim(105, 100, 60)).unwrap(),
        FollowEvent::ForkDetected {
            fork_slot: 100,
            incoming_slot: 105,
        }
    );
    assert_eq!(f.report().head_slot, Some(102));
}

#[test]
fn simulated_parent_hash_mismatch_is_fork() {
    let mut f = chain3(); // head 102 hash tag12
    let mut obs = sim(103, 102, 13);
    obs.parent_blockhash = Some(hash(88)); // not head's hash
    assert_eq!(
        f.observe(obs).unwrap(),
        FollowEvent::ForkDetected {
            fork_slot: 102,
            incoming_slot: 103,
        }
    );
    assert_eq!(f.report().head_slot, Some(102));
}

#[test]
fn simulated_finalized_conflict_requires_resync_never_rollback() {
    let mut f = chain3();
    f.observe_finalized(102, FollowSource::Simulated).unwrap();
    assert_eq!(
        f.observe(sim(101, 100, 99)).unwrap(),
        FollowEvent::ResyncRequired {
            reason: ResyncReason::FinalizedConflict,
            incoming_slot: Some(101),
        }
    );
    let r = f.report();
    assert_eq!(
        r.state,
        FollowState::ResyncRequired {
            reason: ResyncReason::FinalizedConflict,
        }
    );
    assert_eq!(r.head_slot, Some(102));
    assert_eq!(r.counters.finalized_conflicts, 1);
    assert!(r.label().contains("simulated (not live)"));
    assert!(r.label().contains("not a validator"));
}

#[test]
fn simulated_gap_too_large_and_pending_overflow_require_resync() {
    let config = FollowConfig {
        max_gap_slots: 4,
        max_pending: 2,
        ..FollowConfig::default()
    };
    let mut f = SlotFollower::new(config).unwrap();
    f.observe(sim(100, 99, 10)).unwrap();
    // Parent 110: gap of 10 > bound 4.
    assert_eq!(
        f.observe(sim(111, 110, 11)).unwrap(),
        FollowEvent::ResyncRequired {
            reason: ResyncReason::GapTooLarge,
            incoming_slot: Some(111),
        }
    );
    assert_eq!(f.report().pending_slots, 0);

    // Overflow: buffer 2, third distinct future block overflows.
    let mut f = SlotFollower::new(config).unwrap();
    f.observe(sim(100, 99, 10)).unwrap();
    assert!(matches!(
        f.observe(sim(102, 101, 12)).unwrap(),
        FollowEvent::BufferedGap { .. }
    ));
    assert!(matches!(
        f.observe(sim(103, 102, 13)).unwrap(),
        FollowEvent::BufferedGap { .. }
    ));
    assert_eq!(
        f.observe(sim(104, 103, 14)).unwrap(),
        FollowEvent::ResyncRequired {
            reason: ResyncReason::PendingOverflow,
            incoming_slot: Some(104),
        }
    );
    // Resync discards the buffer and counts the discard.
    assert_eq!(
        f.resync_from(sim(500, 499, 1), ResyncReason::Manual)
            .unwrap(),
        FollowEvent::ResyncCompleted {
            slot: 500,
            discarded_pending: 2,
            reason: ResyncReason::Manual,
        }
    );
    assert_eq!(f.report().counters.discarded_pending, 2);
}

#[test]
fn simulated_buffered_conflict_surfaces_on_drain() {
    let mut f = follower();
    f.observe(sim(100, 99, 10)).unwrap();
    // Buffer 102 (tag 12), then advance via a different 101/102 path:
    // 101 lands, drains buffered 102 — consistent. Instead test the
    // conflict: buffer 102 tag99, then 101 tag11, drain must fork
    // only if hashes conflict with history — buffered 102 becomes
    // head, so instead feed real 102 afterwards.
    let mut buffered = sim(102, 101, 99);
    buffered.parent_blockhash = Some(hash(11)); // links to 101
    f.observe(buffered).unwrap();
    assert_eq!(
        f.observe(sim(101, 100, 11)).unwrap(),
        FollowEvent::Advanced {
            slot: 102,
            skipped_slots: 0,
            drained_pending: 1,
        }
    );
    assert_eq!(
        f.observe(sim(102, 101, 12)).unwrap(),
        FollowEvent::ForkDetected {
            fork_slot: 102,
            incoming_slot: 102,
        }
    );
}

// SIMULATED lag / finalized / duplicates / validation

#[test]
fn simulated_lag_behind_finalized_and_catch_up() {
    let mut f = chain3(); // head 102
    assert_eq!(f.report().lag_behind_finalized, None);
    assert_eq!(
        f.observe_finalized(202, FollowSource::Simulated).unwrap(),
        FollowEvent::FinalizedAdvanced {
            finalized_slot: 202,
            lag_behind_finalized: Some(100),
        }
    );
    // Default healthy ceiling is 64: 100 behind = catching up.
    assert_eq!(
        f.report().state,
        FollowState::CatchingUp {
            lag_behind_finalized: 100,
        }
    );
    assert_eq!(f.report().head_ahead_of_finalized, Some(0));
    // Blocks land slot-after-slot; lag shrinks exactly.
    for slot in 103..=202u64 {
        let tag = (slot % 200) as u8;
        let mut obs = sim(slot, slot - 1, tag);
        obs.parent_blockhash = None; // parent-hash link unverified here
        assert!(matches!(
            f.observe(obs).unwrap(),
            FollowEvent::Advanced { .. }
        ));
    }
    let r = f.report();
    assert_eq!(r.lag_behind_finalized, Some(0));
    assert_eq!(r.state, FollowState::Following);
    // Head running ahead of finalized is normal and separate.
    let mut obs = sim(210, 202, 42);
    obs.parent_blockhash = None;
    f.observe(obs).unwrap();
    assert_eq!(f.report().head_ahead_of_finalized, Some(8));
    assert_eq!(f.report().lag_behind_finalized, Some(0));
    assert_eq!(f.report().counters.skipped_slots, 7);
    // Finalized regression is rejected, state unchanged.
    assert_eq!(
        f.observe_finalized(201, FollowSource::Simulated),
        Err(FollowError::FinalizedRegression {
            previous: 202,
            received: 201,
        })
    );
    assert_eq!(
        f.observe_finalized(202, FollowSource::Simulated).unwrap(),
        FollowEvent::FinalizedUnchanged {
            finalized_slot: 202,
        }
    );
}

#[test]
fn simulated_duplicates_stale_and_unknown_hashes_are_honest() {
    let mut f = chain3();
    assert_eq!(
        f.observe(sim(102, 101, 12)).unwrap(),
        FollowEvent::DuplicateIgnored {
            slot: 102,
            hash_verified: true,
        }
    );
    assert_eq!(
        f.observe(sim(100, 99, 10)).unwrap(),
        FollowEvent::StaleIgnored {
            slot: 100,
            hash_verified: true,
        }
    );
    // Unknown hash at head: duplicate, but NOT verified.
    let mut obs = SlotObservation::simulated(102, Some(101));
    obs.blockhash = None;
    assert_eq!(
        f.observe(obs).unwrap(),
        FollowEvent::DuplicateIgnored {
            slot: 102,
            hash_verified: false,
        }
    );
    let r = f.report();
    assert_eq!(r.counters.duplicates, 2);
    assert_eq!(r.counters.stale, 1);
    assert_eq!(r.counters.unverified_hash, 1);
    assert_eq!(r.head_slot, Some(102));
}

#[test]
fn simulated_unknown_parent_only_extends_immediate_next_slot() {
    let mut f = chain3();
    let mut obs = SlotObservation::simulated(103, None);
    obs.blockhash = Some(hash(13));
    assert!(matches!(
        f.observe(obs).unwrap(),
        FollowEvent::Advanced { slot: 103, .. }
    ));
    assert_eq!(f.report().counters.unverified_parent, 1);
    // Unknown parent with a jump is a gap, not an assumed skip.
    let obs = SlotObservation::simulated(110, None);
    assert_eq!(
        f.observe(obs).unwrap(),
        FollowEvent::BufferedGap {
            slot: 110,
            missing_from: 104,
            missing_to: 109,
        }
    );
}

#[test]
fn validation_rejects_bad_slots_parents_finalized_and_configs() {
    let mut f = chain3();
    let before = f.report();
    assert_eq!(
        f.observe(sim(MAX_SLOT + 1, MAX_SLOT, 1)),
        Err(FollowError::SlotTooLarge { slot: MAX_SLOT + 1 })
    );
    assert_eq!(
        f.observe(sim(103, 103, 1)),
        Err(FollowError::ParentNotBeforeSlot {
            slot: 103,
            parent_slot: 103,
        })
    );
    let mut obs = sim(103, 102, 13);
    obs.finalized_slot = Some(50);
    f.observe_finalized(60, FollowSource::Simulated).unwrap();
    assert_eq!(
        f.observe(obs),
        Err(FollowError::FinalizedRegression {
            previous: 60,
            received: 50,
        })
    );
    // Rejected observations changed no head/counters (finalized 60
    // from the accepted call is the only difference).
    let after = f.report();
    assert_eq!(after.head_slot, before.head_slot);
    assert_eq!(after.counters, before.counters);
    assert_eq!(after.finalized_slot, Some(60));

    for bad in [
        FollowConfig {
            max_pending: 0,
            ..FollowConfig::default()
        },
        FollowConfig {
            max_history: 0,
            ..FollowConfig::default()
        },
        FollowConfig {
            max_gap_slots: 0,
            ..FollowConfig::default()
        },
        FollowConfig {
            max_healthy_lag_slots: MAX_SLOT + 1,
            ..FollowConfig::default()
        },
    ] {
        assert!(SlotFollower::new(bad).is_err());
    }
}

// Restart / snapshot integrity (simulated)

#[test]
fn snapshot_round_trip_and_tamper_rejection() {
    let mut f = chain3();
    f.observe_finalized(101, FollowSource::Simulated).unwrap();
    let snap = f.snapshot();
    let text = snap.to_text();
    assert!(text.starts_with("shc-follow-snapshot 1\n"));
    assert_eq!(FollowSnapshot::from_text(&text).unwrap(), snap);

    // Restored follower re-detects a fork against retained history.
    let mut g = SlotFollower::restore(
        FollowConfig::default(),
        FollowSnapshot::from_text(&text).unwrap(),
    )
    .unwrap();
    assert_eq!(g.report().lag_behind_finalized, Some(0)); // head 102 > fin 101
    assert_eq!(g.report().head_ahead_of_finalized, Some(1));
    assert!(matches!(
        g.observe(sim(102, 101, 99)).unwrap(),
        FollowEvent::ForkDetected { .. } | FollowEvent::ResyncRequired { .. }
    ));

    // Tampered / malformed snapshots are rejected, never guessed.
    for bad in [
        String::new(),
        "shc-follow-snapshot 2\n".to_string(),
        text.replace("head_slot=102", "head_slot=abc"),
        text.replace("head_slot=102", "head_slot=101"), // history above head
        text.replace("last_source=simulated", "last_source=live"),
        format!("{text}unknown_key=1\n"),
        format!("{text}head_slot=102\n"), // duplicate key
        text.replace("counter.forks=0", "counter.forks=-1"),
    ] {
        assert!(
            FollowSnapshot::from_text(&bad).is_err(),
            "must reject: {bad:?}"
        );
    }
    // Empty follower snapshot also round-trips (awaiting anchor).
    let empty = follower().snapshot();
    assert_eq!(FollowSnapshot::from_text(&empty.to_text()).unwrap(), empty);
    let g = SlotFollower::restore(FollowConfig::default(), empty).unwrap();
    assert_eq!(g.report().state, FollowState::AwaitingAnchor);
}

#[test]
fn history_eviction_is_bounded_and_counted_as_unverified() {
    let config = FollowConfig {
        max_history: 4,
        ..FollowConfig::default()
    };
    let mut f = SlotFollower::new(config).unwrap();
    for slot in 100..=110u64 {
        let mut obs = sim(slot, slot - 1, (slot % 200) as u8);
        obs.parent_blockhash = None;
        f.observe(obs).unwrap();
    }
    assert_eq!(f.report().history_slots, 4);
    assert_eq!(f.report().head_slot, Some(110));
    // Slot 100 evicted: a conflicting late block there is
    // stale-unverified (stated limit), not a claimed fork match.
    assert_eq!(
        f.observe(sim(100, 99, 99)).unwrap(),
        FollowEvent::StaleIgnored {
            slot: 100,
            hash_verified: false,
        }
    );
}

#[test]
fn source_labels_never_present_simulated_or_saved_as_live() {
    assert!(!FollowSource::Simulated.is_live());
    assert!(!FollowSource::SavedBundle.is_live());
    assert!(FollowSource::LiveRpcReadOnly.is_live());
    assert!(FollowSource::Simulated.label().contains("not live"));
    assert!(FollowSource::SavedBundle.label().contains("not live"));
    // Default observation constructor is simulated.
    assert_eq!(
        SlotObservation::simulated(1, Some(0)).source,
        FollowSource::Simulated
    );
    // A fresh follower says no observations, observer-only.
    let label = follower().report().label();
    assert!(label.contains("no observations yet"), "{label}");
    assert!(label.contains(OBSERVER_ONLY_LABEL), "{label}");
}

// Real-transaction drop accounting on SAVED sequences (exact counts)

/// Partition invariant: every observed transaction is in exactly
/// one category; nothing dropped silently, nothing double-counted.
fn assert_tx_partition(f: &SlotFollower) {
    let r = f.report();
    let c = r.counters;
    assert_eq!(
        c.tx_observed,
        c.tx_anchored
            + c.tx_advanced
            + r.pending_tx
            + c.tx_duplicate_ignored
            + c.tx_stale_ignored
            + c.tx_ignored_until_resync
            + c.tx_discarded_pending
            + c.tx_not_adopted,
        "tx partition broken: {c:?} pending_tx={}",
        r.pending_tx
    );
}

/// Exact per-bundle tx counts in the saved fixtures.
const SAVED_TX: [[u64; 3]; 3] = [[18, 94, 15], [18, 8, 9], [9, 8, 110]];

#[test]
fn saved_sequences_drop_zero_real_transactions_exact_counts() {
    let mut grand_total = 0u64;
    for (i, (label, texts, slots)) in SAVED.iter().enumerate() {
        let bundles: Vec<_> = texts
            .iter()
            .map(|t| parse_block_bundle(t).unwrap())
            .collect();
        for (bundle, &want) in bundles.iter().zip(&SAVED_TX[i]) {
            assert_eq!(
                bundle.txs.len() as u64,
                want,
                "{label} slot {}",
                bundle.slot
            );
        }
        let total: u64 = SAVED_TX[i].iter().sum();
        grand_total += total;

        // In-order following: anchor tx + advanced tx == all tx.
        let mut f = follower();
        for (bundle, &slot) in bundles.iter().zip(slots.iter()) {
            f.observe(SlotObservation::from_bundle(bundle, Some(slot)))
                .unwrap();
            assert_tx_partition(&f);
        }
        let c = f.report().counters;
        assert_eq!(c.tx_observed, total, "{label}");
        assert_eq!(c.tx_anchored, SAVED_TX[i][0], "{label}");
        assert_eq!(c.tx_advanced, SAVED_TX[i][1] + SAVED_TX[i][2], "{label}");
        assert_eq!(
            c.tx_anchored + c.tx_advanced,
            total,
            "{label}: zero dropped"
        );
        assert_eq!(c.tx_duplicate_ignored + c.tx_stale_ignored, 0, "{label}");
        assert_eq!(c.tx_not_adopted + c.tx_discarded_pending, 0, "{label}");
        assert_eq!(f.report().pending_tx, 0, "{label}");
        assert_eq!(f.report().lag_behind_finalized, Some(0), "{label}");

        // Out-of-order (anchor, 3rd, 2nd): 3rd block's tx are
        // pending behind the gap — counted, not dropped — then
        // drain into advanced. Final totals identical to in-order.
        let mut f = follower();
        f.observe(SlotObservation::from_bundle(&bundles[0], None))
            .unwrap();
        f.observe(SlotObservation::from_bundle(&bundles[2], None))
            .unwrap();
        assert_eq!(f.report().pending_tx, SAVED_TX[i][2], "{label} gap pending");
        assert_tx_partition(&f);
        f.observe(SlotObservation::from_bundle(&bundles[1], None))
            .unwrap();
        let c = f.report().counters;
        assert_eq!(c.tx_observed, total, "{label} ooo");
        assert_eq!(
            c.tx_anchored + c.tx_advanced,
            total,
            "{label} ooo zero dropped"
        );
        assert_eq!(f.report().pending_tx, 0, "{label} ooo");
        assert_tx_partition(&f);

        // Duplicate + stale re-feeds: tx categorized as ignored,
        // never double-counted as advanced, never vanished.
        f.observe(SlotObservation::from_bundle(&bundles[2], None))
            .unwrap();
        f.observe(SlotObservation::from_bundle(&bundles[0], None))
            .unwrap();
        let c = f.report().counters;
        assert_eq!(
            c.tx_observed,
            total + SAVED_TX[i][2] + SAVED_TX[i][0],
            "{label}"
        );
        assert_eq!(c.tx_duplicate_ignored, SAVED_TX[i][2], "{label}");
        assert_eq!(c.tx_stale_ignored, SAVED_TX[i][0], "{label}");
        assert_eq!(
            c.tx_anchored + c.tx_advanced,
            total,
            "{label} no double count"
        );
        assert_tx_partition(&f);
    }
    // 127 + 35 + 127 across the three saved sequences.
    assert_eq!(grand_total, 289);
}

#[test]
fn saved_sequence_fork_and_resync_quantify_not_adopted_tx() {
    // Saved sequence 1 (18/94/15 tx), then a SIMULATED conflicting
    // block at the head slot carrying 7 tx, then the real next
    // saved block of sequence 2 re-fed while forked: exact counts
    // of what was not followed, so a resync knows what to re-fetch.
    let bundles: Vec<_> = SAVED[0]
        .1
        .iter()
        .map(|t| parse_block_bundle(t).unwrap())
        .collect();
    let mut f = follower();
    for bundle in &bundles {
        f.observe(SlotObservation::from_bundle(bundle, None))
            .unwrap();
    }
    assert_eq!(
        f.report().counters.tx_anchored + f.report().counters.tx_advanced,
        127
    );

    let mut fork = sim(SAVED[0].2[2], SAVED[0].2[1], 99);
    fork.tx_count = 7;
    assert!(matches!(
        f.observe(fork).unwrap(),
        FollowEvent::ForkDetected { .. }
    ));
    assert_eq!(f.report().counters.tx_not_adopted, 7);
    assert_tx_partition(&f);

    // While forked, a real saved block (18 tx) is ignored — counted
    // exactly, head unchanged; these 18 must be re-fetched post-resync.
    let next = parse_block_bundle(SAVED[1].1[0]).unwrap();
    assert_eq!(next.txs.len(), 18);
    assert!(matches!(
        f.observe(SlotObservation::from_bundle(&next, None))
            .unwrap(),
        FollowEvent::IgnoredUntilResync { .. }
    ));
    let c = f.report().counters;
    assert_eq!(c.tx_ignored_until_resync, 18);
    assert_eq!(c.tx_observed, 127 + 7 + 18);
    assert_eq!(c.tx_anchored + c.tx_advanced, 127);
    assert_tx_partition(&f);

    // Resync onto that same saved block: its 18 tx now anchored.
    f.resync_from(
        SlotObservation::from_bundle(&next, None),
        ResyncReason::Manual,
    )
    .unwrap();
    let c = f.report().counters;
    assert_eq!(c.tx_anchored, 18 + 18);
    assert_tx_partition(&f);
}

#[test]
fn simulated_gap_discard_and_overflow_tx_counts_exact() {
    // Buffered tx discarded by resync, and unbufferable-gap tx
    // not adopted: both exact, partition holds throughout.
    let mut f = follower();
    let mut anchor = sim(100, 99, 10);
    anchor.tx_count = 5;
    f.observe(anchor).unwrap();
    let mut future = sim(103, 102, 13);
    future.tx_count = 11;
    f.observe(future).unwrap();
    assert_eq!(f.report().pending_tx, 11);
    assert_tx_partition(&f);
    let mut new_anchor = sim(500, 499, 1);
    new_anchor.tx_count = 3;
    f.resync_from(new_anchor, ResyncReason::Manual).unwrap();
    let c = f.report().counters;
    assert_eq!(c.tx_discarded_pending, 11);
    assert_eq!(c.tx_observed, 5 + 11 + 3);
    assert_tx_partition(&f);

    // Lag does not drop tx: finalized far ahead, blocks still all
    // advance and count while state is CatchingUp.
    f.observe_finalized(600, FollowSource::Simulated).unwrap();
    assert!(matches!(
        f.report().state,
        FollowState::CatchingUp {
            lag_behind_finalized: 100
        }
    ));
    let mut obs = sim(501, 500, 2);
    obs.tx_count = 4;
    f.observe(obs).unwrap();
    assert_eq!(f.report().counters.tx_advanced, 4);
    assert_eq!(f.report().lag_behind_finalized, Some(99));
    assert_tx_partition(&f);

    // Oversized tx_count rejected, nothing accounted.
    let mut bad = sim(502, 501, 3);
    bad.tx_count = shc_oracle::devnet_observer::MAX_TX_PER_BLOCK + 1;
    assert!(matches!(
        f.observe(bad),
        Err(FollowError::TxCountTooLarge { .. })
    ));
    assert_tx_partition(&f);
}
