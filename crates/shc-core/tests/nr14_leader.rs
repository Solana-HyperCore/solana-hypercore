//! Leader-schedule exactness, round 2.
//!
//! What is proven here, and what is not:
//! * PROVEN: the weighted-draw arithmetic is the current canonical
//!   one. Current Agave (rand 0.9 / rand_chacha 0.9 workspace)
//!   preserves rand <=0.8.5 `WeightedIndex` instance-sample zone
//!   rejection via `agave-random::WeightedU64Index` /
//!   `UniformU64Sampler::new_like_instance_sample`:
//!   `ints_to_reject = (u64::MAX - total + 1) % total`,
//!   `zone = u64::MAX - ints_to_reject`, accept `lo <= zone`,
//!   `chosen = hi`. Zone vectors below are hand-computed from
//!   that formula. Rand 0.9 `WeightedIndex` (Lemire low-`lo`
//!   rejection) and `sample_single` (different zone) are pinned
//!   as *different* so nobody "modernises" into a wrong schedule.
//! * PROVEN: snapshot -> keyed stakes -> plan bridge (zero-stake
//!   retained, snapshot sort order cannot leak, stakes-epoch
//!   provenance recorded, u64-overflow total rejected), and the
//!   derivation-vs-imported differential harness.
//! * NOT PROVEN: any real epoch's schedule. No reference vectors
//!   (epoch keyed stakes + `getLeaderSchedule`) exist in
//!   repo/fixtures, and the ChaCha20 stream itself remains the
//!   seam: closing it needs an established `rand_chacha` 0.9
//!   dependency feeding `ChaChaRng::from_seed(plan.seed())`
//!   `next_u64` draws into `execute_from_draw_stream`, then a
//!   full-epoch `matches_imported` differential. No hand-rolled
//!   ChaCha, ever.

use shc_core::consensus_model::{
    ConsensusModelError, LeaderSchedule, LeaderWindow, ReferenceDrawOutcome, ScheduleProvenance,
    StakeEntry, StakeSnapshot, ValidatorId, import_leader_schedule, reference_chosen_weight,
    reference_keyed_stakes_from_snapshot, reference_leader_schedule_plan,
    reference_leader_schedule_plan_from_snapshot, reference_weighted_index_zone,
};
use shc_core::consensus_runtime::{
    ConsensusRuntime, ConsensusRuntimeConfig, ConsensusRuntimeError, SimVote, VoteTiming,
    classify_vote_timing, sim_root,
};
use std::collections::BTreeMap;

fn id(byte: u8) -> ValidatorId {
    [byte; 32]
}

fn entry(byte: u8, stake: u64) -> StakeEntry {
    StakeEntry {
        validator: id(byte),
        stake_lamports: stake,
    }
}

#[test]
fn zone_vectors_match_agave_random_instance_sample_formula() {
    // Hand-computed: ints_to_reject = (2^64 - total) % total,
    // zone = u64::MAX - ints_to_reject.
    assert_eq!(reference_weighted_index_zone(0), None);
    assert_eq!(reference_weighted_index_zone(1), Some(u64::MAX));
    assert_eq!(reference_weighted_index_zone(3), Some(u64::MAX - 1));
    assert_eq!(reference_weighted_index_zone(100), Some(u64::MAX - 16));
    assert_eq!(reference_weighted_index_zone(175), Some(u64::MAX - 16));
    // agave-random's own example range_end.
    assert_eq!(
        reference_weighted_index_zone(294_533),
        Some(0xffff_ffff_fffd_baae)
    );
    assert_eq!(
        reference_weighted_index_zone(1_000_000_000),
        Some(0xffff_ffff_d5b5_19ff)
    );
    // Realistic total-stake scale (400M SOL in lamports): rejection
    // probability is ints_to_reject / 2^64, here ~0.25% per window,
    // so zone-vs-Lemire divergence is not a rounding curiosity.
    assert_eq!(
        reference_weighted_index_zone(400_000_000_000_000_000),
        Some(0xff59_ee83_3b2f_ffff)
    );
    // Power-of-two totals divide 2^64: nothing is ever rejected.
    assert_eq!(reference_weighted_index_zone(1 << 40), Some(u64::MAX));
}

#[test]
fn chosen_weight_is_zone_not_lemire_not_sample_single() {
    // Total 3: zone = MAX-1. Lemire (rand 0.9 WeightedIndex) would
    // reject lo < 1 (i.e. lo == 0) and accept lo == MAX; the
    // canonical compatibility sampler does the exact opposite.
    assert_eq!(
        reference_chosen_weight(3, 0),
        ReferenceDrawOutcome::Accepted { chosen: 0 }
    );
    assert_eq!(
        reference_chosen_weight(3, 0x5555_5555_5555_5555),
        ReferenceDrawOutcome::Rejected // lo == u64::MAX > zone
    );
    assert_eq!(
        reference_chosen_weight(3, u64::MAX),
        ReferenceDrawOutcome::Accepted { chosen: 2 }
    );
    assert_eq!(
        reference_chosen_weight(0, 123),
        ReferenceDrawOutcome::InvalidTotal
    );
    // Total 1: every draw accepted, chosen always 0, one draw/window.
    for draw in [0, 1, u64::MAX, 0xdead_beef] {
        assert_eq!(
            reference_chosen_weight(1, draw),
            ReferenceDrawOutcome::Accepted { chosen: 0 }
        );
    }
    // sample_single zone for total 3 would be
    // (3 << leading_zeros(3)) - 1 = 3<<62 - 1, rejecting far more
    // draws (e.g. lo = MAX-2 above); canonical accepts it.
    let sample_single_zone = (3u64 << 3u64.leading_zeros()) - 1;
    assert!(u64::MAX - 2 > sample_single_zone);
    assert_ne!(reference_weighted_index_zone(3), Some(sample_single_zone));
}

#[test]
fn plan_zone_and_rejection_count_agree_with_formula() {
    let plan =
        reference_leader_schedule_plan(7, 0, 16, 4, &[entry(3, 100), entry(2, 50), entry(1, 25)])
            .unwrap();
    assert_eq!(plan.total_stake(), 175);
    assert_eq!(plan.zone(), u64::MAX - 16);
    assert_eq!(plan.ints_to_reject(), 16);
    assert_eq!(plan.stakes_epoch(), None); // raw keyed stakes: unknown
}

#[test]
fn snapshot_bridge_retains_zero_and_records_stakes_epoch() {
    // Snapshot canonicalises by validator id; derivation must
    // re-order by stake desc / pubkey desc regardless.
    let snapshot = StakeSnapshot::new(
        41,
        vec![entry(1, 25), entry(9, 0), entry(3, 100), entry(2, 50)],
    )
    .unwrap();
    assert_eq!(reference_keyed_stakes_from_snapshot(&snapshot).len(), 4);
    // Schedule epoch deliberately != stakes epoch (computed ahead);
    // provenance is recorded, equality is not asserted.
    let plan = reference_leader_schedule_plan_from_snapshot(42, 4_000, 16, 4, &snapshot).unwrap();
    assert_eq!(plan.epoch(), 42);
    assert_eq!(plan.stakes_epoch(), Some(41));
    assert_eq!(
        plan.ordered_stakes(),
        &[entry(3, 100), entry(2, 50), entry(1, 25), entry(9, 0)]
    );
    assert_eq!(plan.cumulative_weights(), &[100, 150, 175]);
    // Identical to the raw-keyed-stakes plan except provenance.
    let raw = reference_leader_schedule_plan(
        42,
        4_000,
        16,
        4,
        &[entry(9, 0), entry(1, 25), entry(2, 50), entry(3, 100)],
    )
    .unwrap();
    assert_eq!(plan.ordered_stakes(), raw.ordered_stakes());
    assert_eq!(plan.cumulative_weights(), raw.cumulative_weights());
    assert_eq!(plan.seed(), raw.seed());
    let draws = [0u64, u64::MAX, 0x8000_0000_0000_0000, 42];
    let a = plan
        .execute_from_draw_stream(&mut draws.into_iter())
        .unwrap();
    let b = raw
        .execute_from_draw_stream(&mut draws.into_iter())
        .unwrap();
    assert_eq!(a.windows, b.windows);
    assert_eq!(a.stakes_epoch, Some(41));
    assert_eq!(b.stakes_epoch, None);
    // Zero-stake validator never leads, whatever the draws.
    assert!(a.windows.iter().all(|w| w.leader != id(9)));
}

#[test]
fn snapshot_bridge_rejects_u64_overflow_total() {
    // StakeSnapshot totals in u128; upstream WeightedU64Index
    // overflow-errors, and so must the bridge.
    let snapshot = StakeSnapshot::new(1, vec![entry(1, u64::MAX), entry(2, 1)]).unwrap();
    assert_eq!(
        reference_leader_schedule_plan_from_snapshot(2, 0, 16, 4, &snapshot),
        Err(ConsensusModelError::StakeOverflow)
    );
}

#[test]
fn differential_harness_finds_first_mismatch_exactly() {
    let plan = reference_leader_schedule_plan(
        9,
        4_000,
        16,
        4,
        &[entry(3, 100), entry(2, 50), entry(1, 25)],
    )
    .unwrap();
    let draws = [0u64, 0x9249_2492_4924_924a, 0xdb6d_b6db_6db6_db6e, 0];
    let derived = plan
        .execute_from_draw_stream(&mut draws.into_iter())
        .unwrap();
    // Imported schedule built from the same windows matches.
    let mut relative: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
    for window in &derived.windows {
        for slot in window.start_slot..window.start_slot + window.slot_count {
            relative
                .entry(window.leader)
                .or_default()
                .push(slot - 4_000);
        }
    }
    let imported = import_leader_schedule(9, 4_000, 16, &relative).unwrap();
    assert!(derived.matches_imported(&imported));
    assert_eq!(derived.first_mismatch(&imported), None);
    assert_eq!(derived.leader_at(4_000), Some(derived.windows[0].leader));
    assert_eq!(derived.leader_at(3_999), None);
    assert_eq!(derived.leader_at(4_016), None);

    // One window flipped: mismatch reported at that window only.
    let mut flipped = derived.windows.clone();
    flipped[2].leader = id(3);
    let other =
        LeaderSchedule::new(9, 4_000, 16, ScheduleProvenance::ImportedCanonical, flipped).unwrap();
    assert!(!derived.matches_imported(&other));
    assert_eq!(
        derived.first_mismatch(&other),
        Some((2, Some(derived.windows[2].leader), Some(id(3))))
    );
    // Wrong epoch never matches, even with identical windows.
    let wrong_epoch = LeaderSchedule::new(
        10,
        4_000,
        16,
        ScheduleProvenance::ImportedCanonical,
        derived.windows.clone(),
    )
    .unwrap();
    assert_eq!(derived.first_mismatch(&wrong_epoch), Some((0, None, None)));
}

#[test]
fn window_at_never_merges_adjacent_same_leader_windows() {
    let windows = vec![
        LeaderWindow {
            start_slot: 100,
            slot_count: 4,
            leader: id(1),
        },
        LeaderWindow {
            start_slot: 104,
            slot_count: 4,
            leader: id(1),
        },
        LeaderWindow {
            start_slot: 108,
            slot_count: 2,
            leader: id(2),
        },
    ];
    let schedule =
        LeaderSchedule::new(5, 100, 10, ScheduleProvenance::ImportedCanonical, windows).unwrap();
    assert_eq!(schedule.window_at(103).unwrap().start_slot, 100);
    assert_eq!(schedule.window_at(104).unwrap().start_slot, 104);
    assert_eq!(schedule.window_at(109).unwrap().slot_count, 2);
    assert_eq!(schedule.window_at(99), None);
    assert_eq!(schedule.window_at(110), None);
}

fn runtime() -> ConsensusRuntime {
    let snapshot = StakeSnapshot::new(7, vec![entry(1, 80), entry(2, 20)]).unwrap();
    // Leader tenure: id1 for 8 slots (two windows), then id2.
    let windows = vec![
        LeaderWindow {
            start_slot: 1_000,
            slot_count: 4,
            leader: id(1),
        },
        LeaderWindow {
            start_slot: 1_004,
            slot_count: 4,
            leader: id(1),
        },
        LeaderWindow {
            start_slot: 1_008,
            slot_count: 4,
            leader: id(2),
        },
    ];
    let schedule =
        LeaderSchedule::new(7, 1_000, 12, ScheduleProvenance::ImportedCanonical, windows).unwrap();
    ConsensusRuntime::new(snapshot, schedule, ConsensusRuntimeConfig::default()).unwrap()
}

#[test]
fn leader_window_timing_helpers_are_exact() {
    let rt = runtime();
    assert_eq!(rt.leader_window_at(1_003).unwrap().start_slot, 1_000);
    assert_eq!(rt.slots_remaining_in_leader_window(1_000), Some(4));
    assert_eq!(rt.slots_remaining_in_leader_window(1_003), Some(1));
    assert_eq!(rt.slots_remaining_in_leader_window(999), None);
    // Same-leader adjacent windows are one tenure for change slot.
    assert_eq!(rt.next_leader_change_slot(1_000), Some(1_008));
    assert_eq!(rt.next_leader_change_slot(1_007), Some(1_008));
    assert_eq!(rt.next_leader_change_slot(1_008), None); // holds to epoch end
    assert_eq!(rt.next_leader_change_slot(999), None);
}

#[test]
fn vote_timing_boundaries_are_exact() {
    // first=1000, current=2000, max_age=512.
    assert_eq!(
        classify_vote_timing(1_000, 2_000, 999, Some(512)),
        VoteTiming::BeforeEpoch
    );
    assert_eq!(
        classify_vote_timing(1_000, 2_000, 2_001, Some(512)),
        VoteTiming::Future { slots_ahead: 1 }
    );
    assert_eq!(
        classify_vote_timing(1_000, 2_000, 2_000, Some(512)),
        VoteTiming::Current
    );
    // age == max_age is still recent; max_age+1 is stale.
    assert_eq!(
        classify_vote_timing(1_000, 2_000, 2_000 - 512, Some(512)),
        VoteTiming::Recent { age_slots: 512 }
    );
    assert_eq!(
        classify_vote_timing(1_000, 2_000, 2_000 - 513, Some(512)),
        VoteTiming::Stale { age_slots: 513 }
    );
    // Disabled age check: arbitrarily old in-epoch vote is recent,
    // but before-epoch is still refused.
    assert_eq!(
        classify_vote_timing(1_000, 2_000, 1_000, None),
        VoteTiming::Recent { age_slots: 1_000 }
    );
    assert_eq!(
        classify_vote_timing(1_000, 2_000, 999, None),
        VoteTiming::BeforeEpoch
    );
}

#[test]
fn cast_vote_uses_same_timing_boundaries() {
    let mut rt = runtime();
    rt.propose_block(id(1), sim_root(1), None).unwrap();
    // Future vote refused before proposal lookup matters.
    let future = SimVote {
        validator: id(1),
        slot: 1_001,
        root: sim_root(1),
        round: 1,
        for_block: true,
    };
    assert_eq!(
        rt.cast_vote(future),
        Err(ConsensusRuntimeError::VoteForFutureSlot {
            current_slot: 1_000,
            got_slot: 1_001
        })
    );
    // Before-epoch vote is stale-classified, never counted.
    let old = SimVote {
        validator: id(1),
        slot: 999,
        root: sim_root(1),
        round: 1,
        for_block: true,
    };
    assert!(matches!(
        rt.cast_vote(old),
        Err(ConsensusRuntimeError::StaleVoteSlot { got_slot: 999, .. })
    ));
    assert_eq!(rt.vote_timing(1_000), VoteTiming::Current);
}
