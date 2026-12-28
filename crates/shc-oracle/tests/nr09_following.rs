//! Continuous-following tests: the fail-closed
//! edges around the `SlotFollower`.
//!
//! Evidence classes, labelled as such:
//! - RECORDED: four consecutive finalized devnet blocks fetched
//!   2026-12-25 via read-only RPC (`getSlot` finalized =
//!   536720275, then `getBlock` walking `parentSlot`), replayed
//!   offline here. Historical, NOT live following; source is
//!   `RecordedRpc`, never `LiveRpcReadOnly`.
//! - SAVED: saved devnet bundle sequences in `fixtures/`.
//! - SIMULATED: hand-built labelled forks/skips/gaps for the
//!   fail-closed rules. No network is touched in this file.

use shc_oracle::block_bundle::parse_block_bundle;
use shc_oracle::devnet_observer::{
    Distribution, FollowConfig, FollowError, FollowEvent, FollowSnapshot, FollowSource,
    FollowState, MAX_LAG_SAMPLES, ResyncReason, SlotFollower, SlotObservation,
};

fn follower() -> SlotFollower {
    SlotFollower::new(FollowConfig::default()).expect("default config valid")
}

fn hash(byte: u8) -> [u8; 32] {
    [byte; 32]
}

/// Simulated block: hash tag chosen by caller, parent hash = tag-1
/// so consecutive tags link.
fn sim(slot: u64, parent: u64, tag: u8) -> SlotObservation {
    let mut obs = SlotObservation::simulated(slot, Some(parent));
    obs.blockhash = Some(hash(tag));
    obs.parent_blockhash = Some(hash(tag.wrapping_sub(1)));
    obs
}

fn hex32(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    out
}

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

// RECORDED read-only RPC chain (historical replay, not live)

/// (slot, parent_slot, blockhash hex, signature count) recorded
/// 2026-12-25 from api.devnet.solana.com finalized commitment.
const RECORDED: [(u64, u64, &str, u64); 4] = [
    (
        536_720_272,
        536_720_271,
        "7d7efb8d149e338216734bc2d8faf28389a2f60f2151640cf8334aa893778024",
        17,
    ),
    (
        536_720_273,
        536_720_272,
        "a9f4bc9c6db67eae370e61eed052704b133492c291d1b8bf8c9d3c41f6d17a0c",
        10,
    ),
    (
        536_720_274,
        536_720_273,
        "7e0088a1a141539149c54ebfa0de0f647f54f850eb384f337bdf5c357100d209",
        11,
    ),
    (
        536_720_275,
        536_720_274,
        "b3055f2df7ea93bf9ae1b22b500b0308511e31827e7f16702d5049675797eb8b",
        8,
    ),
];

fn recorded(index: usize) -> SlotObservation {
    let (slot, parent, blockhash, tx_count) = RECORDED[index];
    SlotObservation {
        slot,
        parent_slot: Some(parent),
        blockhash: Some(hex32(blockhash)),
        parent_blockhash: (index > 0).then(|| hex32(RECORDED[index - 1].2)),
        finalized_slot: Some(536_720_275),
        source: FollowSource::RecordedRpc,
        tx_count,
    }
}

#[test]
fn recorded_rpc_chain_follows_with_exact_lag_distribution() {
    let mut f = follower();
    assert_eq!(
        f.observe(recorded(0)).unwrap(),
        FollowEvent::Anchored { slot: 536_720_272 }
    );
    for index in 1..4 {
        assert!(matches!(
            f.observe(recorded(index)).unwrap(),
            FollowEvent::Advanced {
                skipped_slots: 0,
                drained_pending: 0,
                ..
            }
        ));
    }
    let r = f.report();
    assert_eq!(r.state, FollowState::Following);
    assert_eq!(r.head_slot, Some(536_720_275));
    assert_eq!(r.lag_behind_finalized, Some(0));
    assert_eq!(r.last_source, Some(FollowSource::RecordedRpc));
    assert!(!FollowSource::RecordedRpc.is_live());
    assert!(
        r.label()
            .contains("recorded read-only RPC (historical, not live)")
    );
    // Lag samples 3,2,1,0 (finalized fixed at the last slot).
    assert_eq!(r.lag_samples, 4);
    assert_eq!(
        r.lag_distribution,
        Some(Distribution {
            count: 4,
            min: 0,
            p50: 1,
            p95: 3,
            p99: 3,
            max: 3,
            mean_milli: 1_500,
        })
    );
    // Parent hashes were recorded, so linkage was hash-verified.
    assert_eq!(r.counters.unverified_hash, 0);
    assert_eq!(r.counters.tx_anchored + r.counters.tx_advanced, 46);
    assert_tx_partition(&f);

    // Out-of-order replay of the same recorded chain: gap, then fill.
    let mut g = follower();
    g.observe(recorded(0)).unwrap();
    assert!(matches!(
        g.observe(recorded(2)).unwrap(),
        FollowEvent::BufferedGap { .. }
    ));
    assert_eq!(
        g.observe(recorded(1)).unwrap(),
        FollowEvent::Advanced {
            slot: 536_720_274,
            skipped_slots: 0,
            drained_pending: 1,
        }
    );
    // Duplicate of head is hash-verified; older is stale-verified.
    assert_eq!(
        g.observe(recorded(2)).unwrap(),
        FollowEvent::DuplicateIgnored {
            slot: 536_720_274,
            hash_verified: true,
        }
    );
    assert_eq!(
        g.observe(recorded(0)).unwrap(),
        FollowEvent::StaleIgnored {
            slot: 536_720_272,
            hash_verified: true,
        }
    );
    assert_tx_partition(&g);
}

// SIMULATED fail-closed skip/gap bounds

#[test]
fn simulated_oversized_skip_from_head_freezes_instead_of_leaping() {
    let config = FollowConfig {
        max_gap_slots: 4,
        ..FollowConfig::default()
    };
    let mut f = SlotFollower::new(config).unwrap();
    f.observe(sim(100, 99, 10)).unwrap();
    // Within bound: parent=head, 4 skipped slots advance.
    let mut ok = sim(105, 100, 11);
    ok.parent_blockhash = Some(hash(10));
    assert_eq!(
        f.observe(ok).unwrap(),
        FollowEvent::Advanced {
            slot: 105,
            skipped_slots: 4,
            drained_pending: 0,
        }
    );
    // Beyond bound: parent claims head, slot leaps 94 ahead.
    let mut leap = sim(200, 105, 12);
    leap.parent_blockhash = Some(hash(11));
    leap.tx_count = 9;
    assert_eq!(
        f.observe(leap).unwrap(),
        FollowEvent::ResyncRequired {
            reason: ResyncReason::GapTooLarge,
            incoming_slot: Some(200),
        }
    );
    let r = f.report();
    assert_eq!(r.head_slot, Some(105), "head must not leap");
    assert_eq!(r.counters.tx_not_adopted, 9);
    // The real next block is now ignored-until-resync, counted.
    assert!(matches!(
        f.observe(sim(106, 105, 12)).unwrap(),
        FollowEvent::IgnoredUntilResync { .. }
    ));
    assert_tx_partition(&f);
    // Explicit resync from that real block recovers following.
    f.resync_from(sim(106, 105, 12), ResyncReason::GapTooLarge)
        .unwrap();
    assert_eq!(f.report().state, FollowState::Following);
}

#[test]
fn simulated_buffered_far_slot_with_near_parent_is_gap_too_large() {
    let config = FollowConfig {
        max_gap_slots: 4,
        ..FollowConfig::default()
    };
    let mut f = SlotFollower::new(config).unwrap();
    f.observe(sim(100, 99, 10)).unwrap();
    // Parent 101 is near, but slot 500 implies 398 skipped slots
    // after the parent: buffering it would drain into a leap.
    assert_eq!(
        f.observe(sim(500, 101, 11)).unwrap(),
        FollowEvent::ResyncRequired {
            reason: ResyncReason::GapTooLarge,
            incoming_slot: Some(500),
        }
    );
    assert_eq!(f.report().pending_slots, 0);
    assert_eq!(f.report().head_slot, Some(100));
}

#[test]
fn simulated_pending_sibling_branch_is_fork_not_permanent_gap() {
    let mut f = follower();
    f.observe(sim(100, 99, 10)).unwrap();
    // Two buffered siblings both claim parent 101.
    let mut a = sim(103, 101, 13);
    a.parent_blockhash = None;
    a.tx_count = 3;
    let mut b = sim(104, 101, 14);
    b.parent_blockhash = None;
    b.tx_count = 5;
    assert!(matches!(
        f.observe(a).unwrap(),
        FollowEvent::BufferedGap { .. }
    ));
    assert!(matches!(
        f.observe(b).unwrap(),
        FollowEvent::BufferedGap { .. }
    ));
    // 101 lands, then 102 (parent 101): head passes both siblings'
    // parent. Draining 103? No: 103's parent is 101, not 102, so
    // neither sibling can ever extend this chain -> fork freeze.
    let mut n101 = sim(101, 100, 11);
    n101.parent_blockhash = Some(hash(10));
    // Advancing to 101 drains the lowest sibling (103, skipping
    // 102); the other sibling's parent (101) is then behind the
    // head, so it surfaces as a fork in the same call, never Gap.
    assert_eq!(
        f.observe(n101).unwrap(),
        FollowEvent::ForkDetected {
            fork_slot: 101,
            incoming_slot: 104,
        }
    );
    assert_eq!(f.report().head_slot, Some(103));
    let r = f.report();
    assert!(
        matches!(r.state, FollowState::Forked { .. }),
        "expected fork freeze, got {:?}",
        r.state
    );
    assert_eq!(r.counters.forks, 1);
    assert_eq!(r.pending_slots, 0);
    assert_tx_partition(&f);
}

#[test]
fn simulated_pending_same_slot_conflicting_parent_is_fork() {
    let mut f = follower();
    f.observe(sim(100, 99, 10)).unwrap();
    assert!(matches!(
        f.observe(sim(103, 102, 13)).unwrap(),
        FollowEvent::BufferedGap { .. }
    ));
    // Same slot and hash, different claimed parent: inconsistent.
    assert_eq!(
        f.observe(sim(103, 101, 13)).unwrap(),
        FollowEvent::ForkDetected {
            fork_slot: 103,
            incoming_slot: 103,
        }
    );
    assert_eq!(f.report().head_slot, Some(100));
    assert_tx_partition(&f);
}

// SIMULATED restart / resync from finalized, fail-closed

#[test]
fn simulated_resync_below_or_conflicting_finalized_rejected_unchanged() {
    let mut f = follower();
    f.observe(sim(100, 99, 10)).unwrap();
    f.observe(sim(101, 100, 11)).unwrap();
    f.observe(sim(102, 101, 12)).unwrap();
    f.observe_finalized(102, FollowSource::Simulated).unwrap();
    let before = f.report();

    // Anchor below finalized: rollback, rejected, nothing changes.
    assert_eq!(
        f.resync_from(sim(101, 100, 11), ResyncReason::Manual),
        Err(FollowError::ResyncAnchorBelowFinalized {
            anchor_slot: 101,
            finalized_slot: 102,
        })
    );
    // Anchor at finalized with a conflicting hash: rejected.
    assert_eq!(
        f.resync_from(sim(102, 101, 99), ResyncReason::Manual),
        Err(FollowError::ResyncAnchorConflictsFinalized { slot: 102 })
    );
    // Anchor carrying a finalized slot ahead of itself: rejected.
    let mut stale = sim(103, 102, 13);
    stale.finalized_slot = Some(200);
    assert_eq!(
        f.resync_from(stale, ResyncReason::Manual),
        Err(FollowError::ResyncAnchorBelowFinalized {
            anchor_slot: 103,
            finalized_slot: 200,
        })
    );
    assert_eq!(f.report(), before, "rejected resyncs change nothing");

    // Resync exactly from finalized with the matching hash works.
    assert!(matches!(
        f.resync_from(sim(102, 101, 12), ResyncReason::Manual)
            .unwrap(),
        FollowEvent::ResyncCompleted { slot: 102, .. }
    ));
    // Resync from finalized without a hash: allowed, unverified.
    let mut no_hash = SlotObservation::simulated(102, Some(101));
    no_hash.finalized_slot = Some(102);
    let unverified_before = f.report().counters.unverified_hash;
    f.resync_from(no_hash, ResyncReason::Manual).unwrap();
    assert_eq!(f.report().counters.unverified_hash, unverified_before + 1);
    assert!(!f.report().head_hash_known);
}

#[test]
fn simulated_restart_preserves_fork_freeze_and_lag_distribution() {
    let mut f = follower();
    f.observe(sim(100, 99, 10)).unwrap();
    f.observe_finalized(100, FollowSource::Simulated).unwrap();
    f.observe(sim(101, 100, 11)).unwrap();
    // Fork at head (unfinalized): freeze.
    assert!(matches!(
        f.observe(sim(101, 100, 99)).unwrap(),
        FollowEvent::ForkDetected { .. }
    ));
    let snap = f.snapshot();
    let text = snap.to_text();
    assert_eq!(FollowSnapshot::from_text(&text).unwrap(), snap);

    // Restart: still forked; a perfectly good next block is ignored
    // until explicit resync (restart must not unfreeze).
    let mut g = SlotFollower::restore(
        FollowConfig::default(),
        FollowSnapshot::from_text(&text).unwrap(),
    )
    .unwrap();
    assert_eq!(g.report().state, FollowState::Forked { fork_slot: 101 });
    assert_eq!(g.report().lag_distribution, f.report().lag_distribution);
    assert!(g.report().lag_samples >= 2);
    assert!(matches!(
        g.observe(sim(102, 101, 12)).unwrap(),
        FollowEvent::IgnoredUntilResync { .. }
    ));
    // Resync from finalized (110) recovers; lag samples keep accruing.
    let mut anchor = sim(110, 109, 20);
    anchor.finalized_slot = Some(110);
    g.resync_from(anchor, ResyncReason::Manual).unwrap();
    assert_eq!(g.report().state, FollowState::Following);
    assert_eq!(g.report().lag_behind_finalized, Some(0));
    assert_tx_partition(&g);

    // Tampered mode lines are rejected, never guessed.
    for bad in [
        text.replace("fork_slot=101", "fork_slot=abc"),
        text.replace("resync_reason=none", "resync_reason=bogus"),
        format!("{text}lag_sample=99999999999999999999\n"),
    ] {
        assert!(
            FollowSnapshot::from_text(&bad).is_err(),
            "must reject: {bad:?}"
        );
    }
}

#[test]
fn simulated_restart_preserves_resync_required_mode() {
    let mut f = follower();
    f.observe(sim(100, 99, 10)).unwrap();
    f.observe_finalized(100, FollowSource::Simulated).unwrap();
    // Finalized conflict -> resync-required.
    assert!(matches!(
        f.observe(sim(100, 99, 99)).unwrap(),
        FollowEvent::ResyncRequired {
            reason: ResyncReason::FinalizedConflict,
            ..
        }
    ));
    let text = f.snapshot().to_text();
    let mut g = SlotFollower::restore(
        FollowConfig::default(),
        FollowSnapshot::from_text(&text).unwrap(),
    )
    .unwrap();
    assert_eq!(
        g.report().state,
        FollowState::ResyncRequired {
            reason: ResyncReason::FinalizedConflict,
        }
    );
    assert!(matches!(
        g.observe(sim(101, 100, 11)).unwrap(),
        FollowEvent::IgnoredUntilResync { .. }
    ));
}

// SIMULATED lag distribution semantics

#[test]
fn simulated_lag_distribution_unknown_never_zero_and_bounded() {
    let mut f = follower();
    // No finalized known: no samples, distribution None (not zero).
    f.observe(sim(100, 99, 10)).unwrap();
    f.observe(sim(101, 100, 11)).unwrap();
    assert_eq!(f.report().lag_samples, 0);
    assert_eq!(f.report().lag_distribution, None);

    // Finalized jumps ahead, then head catches up slot by slot.
    f.observe_finalized(105, FollowSource::Simulated).unwrap(); // lag 4
    f.observe(sim(102, 101, 12)).unwrap(); // lag 3
    f.observe(sim(103, 102, 13)).unwrap(); // lag 2
    // Duplicate/stale do not add samples.
    f.observe(sim(103, 102, 13)).unwrap();
    f.observe(sim(101, 100, 11)).unwrap();
    let r = f.report();
    assert_eq!(r.lag_samples, 3);
    assert_eq!(
        r.lag_distribution,
        Some(Distribution {
            count: 3,
            min: 2,
            p50: 3,
            p95: 4,
            p99: 4,
            max: 4,
            mean_milli: 3_000,
        })
    );
    assert_eq!(r.state, FollowState::Following);

    // Bounded retention: evictions counted, distribution is over
    // the retained window only.
    let mut g = follower();
    g.observe(sim(0, 0, 1)).err(); // parent == slot rejected; use anchor below
    let mut anchor = SlotObservation::simulated(1, Some(0));
    anchor.blockhash = Some(hash(1));
    anchor.finalized_slot = Some(1);
    g.observe(anchor).unwrap();
    for slot in 2..=(MAX_LAG_SAMPLES as u64 + 10) {
        g.observe_finalized(slot, FollowSource::Simulated).unwrap();
    }
    let r = g.report();
    assert_eq!(r.lag_samples, MAX_LAG_SAMPLES);
    assert!(r.counters.lag_samples_evicted >= 10);
    let dist = r.lag_distribution.unwrap();
    assert_eq!(dist.count, MAX_LAG_SAMPLES);
    assert_eq!(dist.max, MAX_LAG_SAMPLES as u64 + 9);
}

// SAVED bundles: restart mid-gap, then resync from finalized

#[test]
fn saved_bundle_restart_mid_gap_then_resync_from_finalized() {
    let texts = [
        include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
    ];
    let bundles: Vec<_> = texts
        .iter()
        .map(|t| parse_block_bundle(t).unwrap())
        .collect();

    let mut f = follower();
    f.observe(SlotObservation::from_bundle(
        &bundles[0],
        Some(bundles[0].slot),
    ))
    .unwrap();
    // Third block first: gap. Snapshot does not save pending.
    assert!(matches!(
        f.observe(SlotObservation::from_bundle(&bundles[2], None))
            .unwrap(),
        FollowEvent::BufferedGap { .. }
    ));
    let text = f.snapshot().to_text();
    let mut g = SlotFollower::restore(
        FollowConfig::default(),
        FollowSnapshot::from_text(&text).unwrap(),
    )
    .unwrap();
    assert_eq!(g.report().pending_slots, 0, "pending must be re-fetched");
    // The dropped pending block (15 tx) is counted discarded, so
    // the tx partition survives the restart exactly.
    assert_eq!(g.report().counters.discarded_pending, 1);
    assert_eq!(g.report().counters.tx_discarded_pending, 15);
    assert_tx_partition(&g);
    assert_eq!(g.report().head_slot, Some(bundles[0].slot));
    // Re-fetch in order and follow to the end.
    g.observe(SlotObservation::from_bundle(&bundles[1], None))
        .unwrap();
    g.observe(SlotObservation::from_bundle(
        &bundles[2],
        Some(bundles[2].slot),
    ))
    .unwrap();
    assert_eq!(g.report().state, FollowState::Following);
    assert_eq!(g.report().lag_behind_finalized, Some(0));
    assert!(g.report().lag_distribution.is_some());
    assert_tx_partition(&g);
}
