//! Exact leader-schedule derivation differential tests.
//!
//! Vectors are hand-computed from the reference semantics (Agave
//! `stake_weighted_slot_leaders` + `sort_stakes`, `rand` 0.8
//! `WeightedIndex`/`UniformInt<u64>`), not from this crate's output.
//! The ChaCha stream itself is the documented seam: these tests feed
//! chosen `u64` draws directly, so they prove seed/ordering/
//! cumulative/chosen-weight/window arithmetic, and explicitly do
//! NOT prove any real epoch's canonical schedule.

use shc_core::consensus_model::{
    ConsensusModelError, LeaderWindow, REFERENCE_LEADER_SCHEDULE_LABEL, StakeEntry, ValidatorId,
    import_leader_schedule, reference_domain_separated_seed, reference_leader_schedule_plan,
    reference_leader_schedule_seed, reference_order_stakes, sample_weighted_index_rejection,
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
fn seed_is_epoch_le_in_first_8_bytes_rest_zero() {
    assert_eq!(reference_leader_schedule_seed(0), [0u8; 32]);
    let seed = reference_leader_schedule_seed(123);
    assert_eq!(&seed[0..8], &123u64.to_le_bytes());
    assert_eq!(&seed[8..], &[0u8; 24]);
    let seed = reference_leader_schedule_seed(u64::MAX);
    assert_eq!(&seed[0..8], &[0xff; 8]);
    assert_eq!(&seed[8..], &[0u8; 24]);
    // Not a hash of anything: distinct epochs differ only in [0..8].
    let a = reference_leader_schedule_seed(1);
    let b = reference_leader_schedule_seed(2);
    assert_eq!(a[8..], b[8..]);
    assert_ne!(a[0..8], b[0..8]);
}

#[test]
fn domain_separated_seed_writes_domain_at_offset_8_truncated_to_24() {
    let seed = reference_domain_separated_seed(123, b"mcp:proposer");
    assert_eq!(&seed[0..8], &123u64.to_le_bytes());
    assert_eq!(&seed[8..20], b"mcp:proposer");
    assert_eq!(&seed[20..], &[0u8; 12]);
    assert_ne!(seed, reference_leader_schedule_seed(123));
    // Over-long domains truncate to the 24 available bytes.
    let long = [b'x'; 40];
    let seed = reference_domain_separated_seed(1, &long);
    assert_eq!(&seed[8..], &[b'x'; 24]);
}

#[test]
fn ordering_is_stake_desc_then_pubkey_desc_with_exact_dedup_only() {
    // Reference test_sort_stakes_* semantics, pinned exactly.
    let ordered = reference_order_stakes(&[entry(1, 1), entry(2, 2)]).unwrap();
    assert_eq!(ordered, vec![entry(2, 2), entry(1, 1)]);

    // Exact (pubkey, stake) duplicates dedup.
    let ordered = reference_order_stakes(&[entry(1, 1), entry(2, 2), entry(1, 1)]).unwrap();
    assert_eq!(ordered, vec![entry(2, 2), entry(1, 1)]);

    // Equal stakes: pubkey descending (not ascending).
    let ordered = reference_order_stakes(&[entry(0, 1), entry(9, 1), entry(5, 1)]).unwrap();
    assert_eq!(ordered, vec![entry(9, 1), entry(5, 1), entry(0, 1)]);

    // Same validator at different stakes is retained twice.
    let ordered = reference_order_stakes(&[entry(7, 10), entry(8, 50), entry(7, 30)]).unwrap();
    assert_eq!(ordered, vec![entry(8, 50), entry(7, 30), entry(7, 10)]);

    // Zero-stake entries retained, last, pubkey-desc among themselves.
    let ordered = reference_order_stakes(&[entry(3, 0), entry(4, 5), entry(6, 0)]).unwrap();
    assert_eq!(ordered, vec![entry(4, 5), entry(6, 0), entry(3, 0)]);

    // Input order is irrelevant.
    let a = reference_order_stakes(&[entry(1, 10), entry(2, 10), entry(3, 99), entry(4, 0)]);
    let b = reference_order_stakes(&[entry(4, 0), entry(3, 99), entry(2, 10), entry(1, 10)]);
    assert_eq!(a, b);
}

#[test]
fn plan_cumulative_weights_exclude_total() {
    // Ordered stakes 100/50/25: WeightedIndex cumulative = [100, 150].
    let plan = reference_leader_schedule_plan(
        7,
        1_000,
        16,
        4,
        &[entry(1, 25), entry(3, 100), entry(2, 50)],
    )
    .unwrap();
    assert_eq!(plan.epoch(), 7);
    assert_eq!(plan.seed(), reference_leader_schedule_seed(7));
    assert_eq!(
        plan.ordered_stakes(),
        &[entry(3, 100), entry(2, 50), entry(1, 25)]
    );
    assert_eq!(plan.cumulative_weights(), &[100, 150]);
    assert_eq!(plan.total_stake(), 175);
    assert_eq!(plan.window_count(), 4);
}

#[test]
fn chosen_weight_boundaries_map_to_exact_leaders() {
    // Total 175, cumulative [100, 150]. Draws hand-computed so
    // widening_mul(draw, 175) >> 64 = chosen, lo <= zone (accepted):
    //   chosen 0 -> A, 99 -> A, 100 -> B, 149 -> B, 150 -> C, 174 -> C
    // (chosen == cumulative weight moves to the NEXT validator:
    // first cumulative > chosen wins.)
    let draws: [u64; 6] = [
        0x0000_0000_0000_0000,
        0x90d2_a6c4_05d9_f73a,
        0x9249_2492_4924_924a,
        0xd9f7_390d_2a6c_405e,
        0xdb6d_b6db_6db6_db6e,
        0xfe89_8231_bc05_64f0,
    ];
    let plan =
        reference_leader_schedule_plan(7, 0, 24, 4, &[entry(3, 100), entry(2, 50), entry(1, 25)])
            .unwrap();
    let out = plan
        .execute_from_draw_stream(&mut draws.into_iter())
        .unwrap();
    let leaders: Vec<ValidatorId> = out.windows.iter().map(|w| w.leader).collect();
    assert_eq!(leaders, vec![id(3), id(3), id(2), id(2), id(1), id(1)]);
    assert_eq!(out.draws_consumed, 6);
    assert_eq!(out.epoch, 7);
    assert_eq!(out.seed, reference_leader_schedule_seed(7));
    // Honest seam label travels with the result.
    assert_eq!(out.label, REFERENCE_LEADER_SCHEDULE_LABEL);
    assert!(out.label.contains("not canonical"));
}

#[test]
fn rejection_is_rand08_zone_not_lemire_low_lo() {
    // Total 3 (equal stakes, pubkey-desc order 3,2,1), cumulative [1,2].
    // rand 0.8: ints_to_reject = (2^64-3) % 3 = 1, zone = MAX-1.
    // draw 0x5555..55: product lo = u64::MAX > zone -> REJECTED.
    // draw 0: lo = 0 <= zone -> accepted, chosen 0. (rand 0.9 Lemire
    // would do the opposite on both; this pins 0.8 semantics.)
    let plan = reference_leader_schedule_plan(0, 0, 4, 4, &[entry(1, 1), entry(2, 1), entry(3, 1)])
        .unwrap();
    assert_eq!(plan.cumulative_weights(), &[1, 2]);
    let out = plan
        .execute_from_draw_stream(&mut [0x5555_5555_5555_5555u64, 0].into_iter())
        .unwrap();
    assert_eq!(out.windows.len(), 1);
    assert_eq!(out.windows[0].leader, id(3));
    assert_eq!(out.draws_consumed, 2);

    // u64::MAX draw: hi = 2, lo = MAX-2 <= zone -> chosen 2 -> last.
    let out = plan
        .execute_from_draw_stream(&mut [u64::MAX].into_iter())
        .unwrap();
    assert_eq!(out.windows[0].leader, id(1));
    assert_eq!(out.draws_consumed, 1);
}

#[test]
fn zero_stake_never_selected_and_windows_not_merged() {
    // One positive validator + zero-stake entries: every window is
    // the positive validator, windows stay separate 4-slot units.
    let plan =
        reference_leader_schedule_plan(3, 100, 12, 4, &[entry(9, 0), entry(1, 5), entry(8, 0)])
            .unwrap();
    assert_eq!(plan.cumulative_weights(), &[5, 5]);
    let out = plan
        .execute_from_draw_stream(&mut [0u64, u64::MAX, 0x8000_0000_0000_0000].into_iter())
        .unwrap();
    assert_eq!(
        out.windows,
        vec![
            LeaderWindow {
                start_slot: 100,
                slot_count: 4,
                leader: id(1)
            },
            LeaderWindow {
                start_slot: 104,
                slot_count: 4,
                leader: id(1)
            },
            LeaderWindow {
                start_slot: 108,
                slot_count: 4,
                leader: id(1)
            },
        ]
    );
}

#[test]
fn repeat_and_partial_final_window_layout() {
    let stakes = [entry(1, 10)];
    // repeat 4, len 10 -> windows 4/4/2, one draw each.
    let plan = reference_leader_schedule_plan(1, 50, 10, 4, &stakes).unwrap();
    assert_eq!(plan.window_count(), 3);
    let out = plan
        .execute_from_draw_stream(&mut [1u64, 2, 3].into_iter())
        .unwrap();
    let shape: Vec<(u64, u64)> = out
        .windows
        .iter()
        .map(|w| (w.start_slot, w.slot_count))
        .collect();
    assert_eq!(shape, vec![(50, 4), (54, 4), (58, 2)]);
    assert_eq!(out.draws_consumed, 3);

    // repeat 2 (proposed SIMD direction) -> 5 windows of 2.
    let plan = reference_leader_schedule_plan(1, 50, 10, 2, &stakes).unwrap();
    assert_eq!(plan.window_count(), 5);

    // repeat > len -> single partial window, single draw.
    let plan = reference_leader_schedule_plan(1, 50, 10, 64, &stakes).unwrap();
    assert_eq!(plan.window_count(), 1);
    let out = plan
        .execute_from_draw_stream(&mut [7u64].into_iter())
        .unwrap();
    assert_eq!(out.windows[0].slot_count, 10);
}

#[test]
fn derivation_roundtrips_through_get_leader_schedule_shape() {
    // Differential vs the import path: windows -> identity ->
    // epoch-relative indices -> import_leader_schedule == windows.
    let plan = reference_leader_schedule_plan(
        9,
        4_000,
        16,
        4,
        &[entry(3, 100), entry(2, 50), entry(1, 25)],
    )
    .unwrap();
    let draws = [0u64, 0x9249_2492_4924_924a, 0xdb6d_b6db_6db6_db6e, 0];
    let out = plan
        .execute_from_draw_stream(&mut draws.into_iter())
        .unwrap();
    let mut relative: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
    for window in &out.windows {
        for slot in window.start_slot..window.start_slot + window.slot_count {
            relative
                .entry(window.leader)
                .or_default()
                .push(slot - 4_000);
        }
    }
    let imported = import_leader_schedule(9, 4_000, 16, &relative).unwrap();
    assert_eq!(imported.windows(), out.windows.as_slice());
}

#[test]
fn agrees_with_existing_weighted_sampler_on_same_stream() {
    // Internal differential: plan execution index-by-index equals
    // sample_weighted_index_rejection over the ordered weights.
    let stakes = [
        entry(5, 7),
        entry(4, 13),
        entry(3, 1),
        entry(2, 29),
        entry(1, 3),
    ];
    let plan = reference_leader_schedule_plan(2, 0, 40, 4, &stakes).unwrap();
    let weights: Vec<u64> = plan
        .ordered_stakes()
        .iter()
        .map(|e| e.stake_lamports)
        .collect();
    let stream: Vec<u64> = (0..64u64)
        .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(17))
        .collect();
    let out = plan
        .execute_from_draw_stream(&mut stream.iter().copied())
        .unwrap();
    let mut draws = stream.into_iter();
    for window in &out.windows {
        let (index, _) = sample_weighted_index_rejection(&weights, &mut draws).unwrap();
        assert_eq!(window.leader, plan.ordered_stakes()[index].validator);
    }
}

#[test]
fn fail_closed_errors_no_partial_schedule() {
    let stakes = [entry(1, 10), entry(2, 10)];
    // Exhausted mid-epoch: error, not partial windows.
    let plan = reference_leader_schedule_plan(1, 0, 16, 4, &stakes).unwrap();
    assert_eq!(
        plan.execute_from_draw_stream(&mut [0u64, 1].into_iter()),
        Err(ConsensusModelError::LeaderScheduleDrawStreamExhausted)
    );
    // Rejection cap: total-3 rejected draw repeated forever.
    let plan3 =
        reference_leader_schedule_plan(1, 0, 4, 4, &[entry(1, 1), entry(2, 1), entry(3, 1)])
            .unwrap();
    assert_eq!(
        plan3.execute_from_draw_stream(&mut std::iter::repeat(0x5555_5555_5555_5555u64)),
        Err(ConsensusModelError::LeaderScheduleDrawRejectionLimit)
    );

    // Plan-construction errors mirror reference panics as typed errors.
    assert_eq!(
        reference_leader_schedule_plan(1, 0, 16, 4, &[]),
        Err(ConsensusModelError::EmptyStakeSnapshot)
    );
    assert_eq!(
        reference_leader_schedule_plan(1, 0, 16, 4, &[entry(1, 0), entry(2, 0)]),
        Err(ConsensusModelError::ZeroTotalStake)
    );
    assert_eq!(
        reference_leader_schedule_plan(1, 0, 16, 4, &[entry(1, u64::MAX), entry(2, 1)]),
        Err(ConsensusModelError::StakeOverflow)
    );
    assert_eq!(
        reference_leader_schedule_plan(1, 0, 0, 4, &stakes),
        Err(ConsensusModelError::ZeroSlotsPerEpoch)
    );
    assert_eq!(
        reference_leader_schedule_plan(1, 0, 16, 0, &stakes),
        Err(ConsensusModelError::InvalidLeaderRepeat(0))
    );
    assert_eq!(
        reference_leader_schedule_plan(1, u64::MAX - 3, 16, 4, &stakes),
        Err(ConsensusModelError::SlotRangeOverflow)
    );
    // Single u64::MAX stake is representable (total == u64::MAX).
    let plan = reference_leader_schedule_plan(1, 0, 4, 4, &[entry(1, u64::MAX)]).unwrap();
    assert_eq!(plan.total_stake(), u64::MAX);
    assert!(plan.cumulative_weights().is_empty());
}
