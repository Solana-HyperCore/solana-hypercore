#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Observer-only vote/consensus accounting tests.
//!
//! The module under test is not wired into `lib.rs` yet (that file is
//! owned elsewhere), so it is included by path, mirroring how
//! `consensus_model.rs` was verified standalone. Nothing here casts
//! votes, touches keys/funds/mainnet, or claims canonical finality:
//! every assertion is about observation accounting over synthetic,
//! unauthenticated inputs.

#[path = "../src/vote_observe.rs"]
mod vote_observe;

use vote_observe::*;

fn validator(n: u8) -> ValidatorId {
    let mut id = [0u8; 32];
    id[0] = n;
    id[1] = 0xA0;
    id
}

fn root(n: u8) -> Hash32 {
    let mut hash = [0u8; 32];
    hash[0] = n;
    hash[1] = 0xB0;
    hash
}

fn stakes(weights: &[u64]) -> Vec<StakeEntry> {
    weights
        .iter()
        .enumerate()
        .map(|(index, stake)| StakeEntry {
            validator: validator(index as u8 + 1),
            stake: *stake,
        })
        .collect()
}

fn disc(data: &mut Vec<u8>, discriminant: u32) {
    data.extend_from_slice(&discriminant.to_le_bytes());
}

fn legacy_vote_data(slots: &[u64], hash: Hash32, timestamp: Option<i64>, switch: bool) -> Vec<u8> {
    let mut data = Vec::new();
    disc(&mut data, if switch { 6 } else { 2 });
    data.extend_from_slice(&(slots.len() as u64).to_le_bytes());
    for slot in slots {
        data.extend_from_slice(&slot.to_le_bytes());
    }
    data.extend_from_slice(&hash);
    match timestamp {
        Some(ts) => {
            data.push(1);
            data.extend_from_slice(&ts.to_le_bytes());
        }
        None => data.push(0),
    }
    if switch {
        data.extend_from_slice(&root(0xEE));
    }
    data
}

fn plain_update_data(
    lockouts: &[(u64, u32)],
    root_slot: Option<u64>,
    hash: Hash32,
    switch: bool,
) -> Vec<u8> {
    let mut data = Vec::new();
    disc(&mut data, if switch { 9 } else { 8 });
    data.extend_from_slice(&(lockouts.len() as u64).to_le_bytes());
    for (slot, count) in lockouts {
        data.extend_from_slice(&slot.to_le_bytes());
        data.extend_from_slice(&count.to_le_bytes());
    }
    match root_slot {
        Some(slot) => {
            data.push(1);
            data.extend_from_slice(&slot.to_le_bytes());
        }
        None => data.push(0),
    }
    data.extend_from_slice(&hash);
    data.push(0); // timestamp none
    if switch {
        data.extend_from_slice(&root(0xDD));
    }
    data
}

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            return out;
        }
        out.push(low | 0x80);
    }
}

/// Compact grammar: root (MAX = none), short-vec of (varint offset,
/// u8 count), hash, timestamp, optional block_id, optional switch hash.
fn compact_data(
    discriminant: u32,
    root_slot: Option<u64>,
    lockouts: &[(u64, u8)],
    hash: Hash32,
    block_id: Option<Hash32>,
    switch: bool,
) -> Vec<u8> {
    let mut data = Vec::new();
    disc(&mut data, discriminant);
    data.extend_from_slice(&root_slot.unwrap_or(u64::MAX).to_le_bytes());
    data.extend_from_slice(&varint(lockouts.len() as u64));
    let mut previous = root_slot.unwrap_or(0);
    for (slot, count) in lockouts {
        data.extend_from_slice(&varint(slot - previous));
        data.push(*count);
        previous = *slot;
    }
    data.extend_from_slice(&hash);
    data.push(0); // timestamp none
    if let Some(block_id) = block_id {
        data.extend_from_slice(&block_id);
    }
    if switch {
        data.extend_from_slice(&root(0xCC));
    }
    data
}

#[test]
fn labels_and_blockers_are_honest() {
    assert!(OBSERVER_LABEL.contains("observation accounting only"));
    assert!(OBSERVER_LABEL.contains("not canonical"));
    assert!(FORK_CHOICE_OBSERVATION_LABEL.contains("not Solana fork choice"));
    assert!(CERTIFICATE_OBSERVATION_LABEL.contains("no BLS"));
    let blockers = OBSERVATION_BLOCKERS.join("\n");
    assert!(blockers.contains("BLS library"));
    assert!(blockers.contains("Wire grammar differential"));
    assert!(blockers.contains("TowerSync compact layout"));
    assert!(blockers.contains("no-custom-crypto"));
}

#[test]
fn parse_legacy_vote_and_switch() {
    let data = legacy_vote_data(&[10, 11, 13], root(7), Some(1_700_000_000), false);
    let parsed = parse_vote_instruction_data(&data).unwrap();
    assert_eq!(parsed.kind, VoteInstructionKind::Vote);
    assert_eq!(parsed.vote_slots, vec![10, 11, 13]);
    assert_eq!(parsed.hash, Some(root(7)));
    assert_eq!(parsed.timestamp, Some(1_700_000_000));
    assert_eq!(parsed.last_voted_slot(), Some(13));
    assert_eq!(parsed.trailing_bytes, 0);

    let data = legacy_vote_data(&[20], root(8), None, true);
    let parsed = parse_vote_instruction_data(&data).unwrap();
    assert_eq!(parsed.kind, VoteInstructionKind::VoteSwitch);
    assert_eq!(parsed.switch_proof_hash, Some(root(0xEE)));
    assert_eq!(parsed.timestamp, None);
}

#[test]
fn parse_plain_and_compact_updates_agree() {
    let lockouts = [(100u64, 3u32), (101, 2), (103, 1)];
    let plain = plain_update_data(&lockouts, Some(99), root(9), false);
    let parsed_plain = parse_vote_instruction_data(&plain).unwrap();
    assert_eq!(parsed_plain.kind, VoteInstructionKind::UpdateVoteState);
    assert_eq!(parsed_plain.root, Some(99));
    assert_eq!(parsed_plain.lockouts.len(), 3);
    assert_eq!(parsed_plain.lockouts[2].slot, 103);
    assert_eq!(parsed_plain.lockouts[0].confirmation_count, 3);

    let compact = compact_data(
        12,
        Some(99),
        &[(100, 3), (101, 2), (103, 1)],
        root(9),
        None,
        false,
    );
    let parsed_compact = parse_vote_instruction_data(&compact).unwrap();
    assert_eq!(
        parsed_compact.kind,
        VoteInstructionKind::CompactUpdateVoteState
    );
    assert_eq!(parsed_compact.lockouts, parsed_plain.lockouts);
    assert_eq!(parsed_compact.root, parsed_plain.root);
    assert_eq!(parsed_compact.hash, parsed_plain.hash);

    // Compact with no root: u64::MAX sentinel, offsets from slot 0.
    let compact = compact_data(13, None, &[(5, 2), (9, 1)], root(10), None, true);
    let parsed = parse_vote_instruction_data(&compact).unwrap();
    assert_eq!(parsed.root, None);
    assert_eq!(parsed.lockouts[0].slot, 5);
    assert_eq!(parsed.lockouts[1].slot, 9);
    assert_eq!(parsed.switch_proof_hash, Some(root(0xCC)));
}

#[test]
fn parse_tower_sync_shape() {
    let data = compact_data(
        14,
        Some(50),
        &[(51, 2), (52, 1)],
        root(11),
        Some(root(12)),
        false,
    );
    let parsed = parse_vote_instruction_data(&data).unwrap();
    assert_eq!(parsed.kind, VoteInstructionKind::TowerSync);
    assert_eq!(parsed.hash, Some(root(11)));
    assert_eq!(parsed.block_id, Some(root(12)));
    assert_eq!(parsed.last_voted_slot(), Some(52));

    let data = compact_data(15, None, &[(7, 1)], root(13), Some(root(14)), true);
    let parsed = parse_vote_instruction_data(&data).unwrap();
    assert_eq!(parsed.kind, VoteInstructionKind::TowerSyncSwitch);
    assert_eq!(parsed.switch_proof_hash, Some(root(0xCC)));
}

#[test]
fn non_vote_kinds_classified_not_parsed_and_unknown_rejected() {
    for discriminant in [0u32, 1, 3, 4, 5, 7, 10, 11] {
        let mut data = Vec::new();
        disc(&mut data, discriminant);
        data.extend_from_slice(&[9u8; 40]);
        let parsed = parse_vote_instruction_data(&data).unwrap();
        assert!(!parsed.kind.is_simple_vote());
        assert_eq!(parsed.unparsed_payload_bytes, 40);
        assert_eq!(parsed.last_voted_slot(), None);
    }
    let mut data = Vec::new();
    disc(&mut data, 16);
    assert_eq!(
        parse_vote_instruction_data(&data),
        Err(VoteObserveError::UnknownDiscriminant(16))
    );
    // Discriminant round-trip for the whole pinned enum.
    for discriminant in 0..=15u32 {
        let kind = VoteInstructionKind::from_discriminant(discriminant).unwrap();
        assert_eq!(kind.discriminant(), discriminant);
    }
    assert_eq!(VoteInstructionKind::from_discriminant(16), None);
}

#[test]
fn parser_rejects_malformed_without_panic() {
    // Empty and short inputs.
    assert!(matches!(
        parse_vote_instruction_data(&[]),
        Err(VoteObserveError::Truncated { .. })
    ));
    assert!(matches!(
        parse_vote_instruction_data(&[2, 0]),
        Err(VoteObserveError::Truncated { .. })
    ));
    // Oversized instruction data.
    let big = vec![0u8; MAX_VOTE_INSTRUCTION_DATA_BYTES + 1];
    assert!(matches!(
        parse_vote_instruction_data(&big),
        Err(VoteObserveError::InstructionDataTooLarge { .. })
    ));
    // Length prefix beyond bound (no huge allocation).
    let mut data = Vec::new();
    disc(&mut data, 2);
    data.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        parse_vote_instruction_data(&data),
        Err(VoteObserveError::LengthExceedsBound { .. })
    ));
    // Invalid option tag.
    let mut data = legacy_vote_data(&[1], root(1), None, false);
    let last = data.len() - 1;
    data[last] = 7;
    assert_eq!(
        parse_vote_instruction_data(&data),
        Err(VoteObserveError::InvalidOptionTag(7))
    );
    // Truncated hash.
    let data = legacy_vote_data(&[1, 2], root(1), None, false);
    assert!(matches!(
        parse_vote_instruction_data(&data[..data.len() - 20]),
        Err(VoteObserveError::Truncated { .. })
    ));
    // Non-canonical varint offset in compact form (offset 1 as 0x81 0x00).
    let mut data = Vec::new();
    disc(&mut data, 12);
    data.extend_from_slice(&0u64.to_le_bytes());
    data.push(1); // one lockout
    data.extend_from_slice(&[0x81, 0x00]);
    data.push(1);
    data.extend_from_slice(&root(1));
    data.push(0);
    assert_eq!(
        parse_vote_instruction_data(&data),
        Err(VoteObserveError::NonCanonicalVarint)
    );
    // Compact lockout count above bound.
    let mut data = Vec::new();
    disc(&mut data, 12);
    data.extend_from_slice(&u64::MAX.to_le_bytes());
    data.extend_from_slice(&varint(65));
    assert!(matches!(
        parse_vote_instruction_data(&data),
        Err(VoteObserveError::LengthExceedsBound { .. })
    ));
    // Compact offset overflow.
    let mut data = Vec::new();
    disc(&mut data, 12);
    data.extend_from_slice(&(u64::MAX - 1).to_le_bytes());
    data.push(1);
    data.extend_from_slice(&varint(10));
    data.push(1);
    assert_eq!(
        parse_vote_instruction_data(&data),
        Err(VoteObserveError::LockoutOffsetOverflow)
    );
    // Trailing bytes are rejected, not counted-and-kept.
    let mut data = legacy_vote_data(&[3], root(2), None, false);
    data.extend_from_slice(&[0xFF; 5]);
    assert!(matches!(
        parse_vote_instruction_data(&data),
        Err(VoteObserveError::NonCanonicalTower(_))
    ));
    // Every truncation of a valid payload errors or parses, never panics.
    let full = compact_data(
        14,
        Some(50),
        &[(51, 2), (52, 1)],
        root(3),
        Some(root(4)),
        false,
    );
    for cut in 0..full.len() {
        let _ = parse_vote_instruction_data(&full[..cut]);
    }
    // Deterministic garbage sweep: no panics.
    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..2_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = (state % 200) as usize;
        let bytes: Vec<u8> = (0..len)
            .map(|i| (state >> (i % 56)) as u8 ^ i as u8)
            .collect();
        let _ = parse_vote_instruction_data(&bytes);
    }
}

#[test]
fn instruction_shape_extracts_accounts_and_flags_anomalies() {
    let data = compact_data(12, Some(99), &[(100, 1)], root(9), None, false);
    let accounts = [
        AccountShape {
            key: root(0x51),
            is_signer: false,
            is_writable: true,
        },
        AccountShape {
            key: root(0x52),
            is_signer: true,
            is_writable: false,
        },
    ];
    let report = observe_vote_instruction_shape(&VOTE_PROGRAM_ID, &accounts, &data).unwrap();
    assert_eq!(report.vote_account, Some(root(0x51)));
    assert_eq!(report.vote_authority, Some(root(0x52)));
    assert!(report.anomalies.is_empty());
    assert_eq!(report.label, OBSERVER_LABEL);

    // Wrong program, too few accounts, not writable, not signer.
    assert_eq!(
        observe_vote_instruction_shape(&root(1), &accounts, &data),
        Err(VoteObserveError::WrongProgramId)
    );
    let bad_accounts = [AccountShape {
        key: root(0x51),
        is_signer: false,
        is_writable: false,
    }];
    let report = observe_vote_instruction_shape(&VOTE_PROGRAM_ID, &bad_accounts, &data).unwrap();
    assert!(report.anomalies.contains(&ShapeAnomaly::TooFewAccounts {
        expected_at_least: 2,
        got: 1
    }));
    assert!(
        report
            .anomalies
            .contains(&ShapeAnomaly::VoteAccountNotWritable)
    );
    assert_eq!(report.vote_authority, None);

    // Legacy vote: authority at index 3.
    let data = legacy_vote_data(&[10, 11], root(7), None, false);
    let accounts = [
        AccountShape {
            key: root(0x51),
            is_signer: false,
            is_writable: true,
        },
        AccountShape {
            key: root(0x53),
            is_signer: false,
            is_writable: false,
        },
        AccountShape {
            key: root(0x54),
            is_signer: false,
            is_writable: false,
        },
        AccountShape {
            key: root(0x52),
            is_signer: false,
            is_writable: false,
        },
    ];
    let report = observe_vote_instruction_shape(&VOTE_PROGRAM_ID, &accounts, &data).unwrap();
    assert_eq!(report.vote_authority, Some(root(0x52)));
    assert!(
        report
            .anomalies
            .contains(&ShapeAnomaly::VoteAuthorityNotSigner)
    );
    assert!(
        !report
            .anomalies
            .contains(&ShapeAnomaly::NonMonotonicVoteSlots)
    );
    // Duplicate slots are now a hard non-canonical tower rejection.
    let dup = legacy_vote_data(&[10, 10], root(7), None, false);
    assert_eq!(
        observe_vote_instruction_shape(&VOTE_PROGRAM_ID, &accounts, &dup),
        Err(VoteObserveError::NonCanonicalTower(
            "vote slots not strictly increasing"
        ))
    );
}

#[test]
fn tower_lockout_accounting() {
    assert_eq!(observed_lockout_slots(1), Some(2));
    assert_eq!(observed_lockout_slots(31), Some(1 << 31));
    assert_eq!(observed_lockout_slots(32), Some(1 << 32));
    assert_eq!(observed_lockout_slots(0), None);
    assert_eq!(observed_lockout_slots(33), None);

    let lockouts = [
        ObservedLockout {
            slot: 100,
            confirmation_count: 3,
        },
        ObservedLockout {
            slot: 101,
            confirmation_count: 2,
        },
        ObservedLockout {
            slot: 103,
            confirmation_count: 1,
        },
    ];
    let report = account_tower_observation(Some(99), &lockouts, Some(104));
    assert!(report.anomalies.is_empty());
    assert_eq!(report.last_voted_slot, Some(103));
    assert_eq!(report.deepest_confirmation_count, Some(3));
    // 100+8=108, 101+4=105, 103+2=105.
    assert_eq!(report.locked_until_slot, Some(108));
    assert_eq!(report.all_lockouts_expired, Some(false));
    assert_eq!(report.entries[0].last_locked_out_slot, Some(108));
    assert_eq!(report.entries[2].expired_at_current_slot, Some(false));

    let report = account_tower_observation(Some(99), &lockouts, Some(109));
    assert_eq!(report.all_lockouts_expired, Some(true));

    // Anomalous tower: root not before first, counts not decreasing,
    // zero count, future last vote, oversized.
    let bad: Vec<ObservedLockout> = (0..32)
        .map(|i| ObservedLockout {
            slot: 200 + i,
            confirmation_count: if i == 0 { 0 } else { 5 },
        })
        .collect();
    let report = account_tower_observation(Some(200), &bad, Some(210));
    assert!(
        report
            .anomalies
            .contains(&TowerAnomaly::TooManyLockouts { count: 32 })
    );
    assert!(
        report
            .anomalies
            .contains(&TowerAnomaly::RootNotBeforeFirstLockout {
                root: 200,
                first_slot: 200
            })
    );
    assert!(
        report
            .anomalies
            .contains(&TowerAnomaly::ZeroConfirmationCount { slot: 200 })
    );
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, TowerAnomaly::ConfirmationCountsNotDecreasing { .. }))
    );
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, TowerAnomaly::LastVotedSlotInFuture { .. }))
    );

    let report = account_tower_observation(None, &[], None);
    assert_eq!(report.anomalies, vec![TowerAnomaly::EmptyTower]);
    assert_eq!(report.locked_until_slot, None);
    assert_eq!(report.all_lockouts_expired, None);
}

#[test]
fn tower_diff_accounting() {
    let previous = [
        ObservedLockout {
            slot: 100,
            confirmation_count: 3,
        },
        ObservedLockout {
            slot: 101,
            confirmation_count: 2,
        },
        ObservedLockout {
            slot: 103,
            confirmation_count: 1,
        },
    ];
    let next = [
        ObservedLockout {
            slot: 101,
            confirmation_count: 3,
        },
        ObservedLockout {
            slot: 103,
            confirmation_count: 2,
        },
        ObservedLockout {
            slot: 104,
            confirmation_count: 1,
        },
    ];
    // Root advanced past dropped slot 100: clean diff.
    let diff = diff_tower_observations(Some(99), &previous, Some(100), &next);
    assert_eq!(diff.new_slots, vec![104]);
    assert_eq!(diff.dropped_slots, vec![100]);
    assert_eq!(diff.confirmation_increases, 2);
    assert!(diff.anomalies.is_empty());

    // Root regressed, slot dropped without rooting, count decreased.
    let next_bad = [ObservedLockout {
        slot: 103,
        confirmation_count: 1,
    }];
    let diff = diff_tower_observations(Some(99), &previous, Some(98), &next_bad);
    assert!(diff.anomalies.contains(&TowerDiffAnomaly::RootRegressed {
        previous: 99,
        next: 98
    }));
    assert!(
        diff.anomalies
            .contains(&TowerDiffAnomaly::SlotDroppedWithoutRooting { slot: 100 })
    );
    assert!(
        !diff
            .anomalies
            .contains(&TowerDiffAnomaly::ConfirmationCountDecreased {
                slot: 103,
                previous: 1,
                next: 1
            })
    );
    let previous2 = [ObservedLockout {
        slot: 103,
        confirmation_count: 4,
    }];
    let diff = diff_tower_observations(None, &previous2, None, &next_bad);
    assert!(
        diff.anomalies
            .contains(&TowerDiffAnomaly::ConfirmationCountDecreased {
                slot: 103,
                previous: 4,
                next: 1
            })
    );
}

#[test]
fn fork_choice_observation_ranking_and_ties() {
    // Genesis 10 -> A(11) and B(11); A -> A2(12). Stakes 50/30/20.
    let candidates = [
        ForkCandidateInput {
            root: root(1),
            slot: 10,
            parent_root: None,
        },
        ForkCandidateInput {
            root: root(2),
            slot: 11,
            parent_root: Some(root(1)),
        },
        ForkCandidateInput {
            root: root(3),
            slot: 11,
            parent_root: Some(root(1)),
        },
        ForkCandidateInput {
            root: root(4),
            slot: 12,
            parent_root: Some(root(2)),
        },
    ];
    let votes = [
        ObservedForkVote {
            validator: validator(1),
            slot: 12,
            root: root(4),
        },
        ObservedForkVote {
            validator: validator(2),
            slot: 11,
            root: root(3),
        },
        ObservedForkVote {
            validator: validator(3),
            slot: 11,
            root: root(2),
        },
    ];
    let report =
        account_fork_choice_observation(&stakes(&[50, 30, 20]), &candidates, &votes, None, 12, 32)
            .unwrap();
    assert_eq!(report.label, FORK_CHOICE_OBSERVATION_LABEL);
    assert_eq!(report.observed_leader_root, Some(root(4)));
    assert_eq!(report.leader_margin_stake, Some(20)); // 50 vs 30
    assert_eq!(report.counted_stake, 100);
    assert_eq!(report.counted_basis_points, 10_000);
    // Subtree: genesis gets all 100, A gets 50+20, B gets 30.
    let by_root = |r: Hash32| report.ranked.iter().find(|e| e.root == r).unwrap();
    assert_eq!(by_root(root(1)).subtree_stake, 100);
    assert_eq!(by_root(root(2)).subtree_stake, 70);
    assert_eq!(by_root(root(3)).subtree_stake, 30);
    assert!(!by_root(root(1)).eligible); // not a leaf
    assert!(by_root(root(4)).eligible);

    // Deterministic tie: equal stake leaves, higher slot wins; then
    // smallest root bytes.
    let tie_candidates = [
        ForkCandidateInput {
            root: root(9),
            slot: 11,
            parent_root: None,
        },
        ForkCandidateInput {
            root: root(8),
            slot: 11,
            parent_root: None,
        },
        ForkCandidateInput {
            root: root(7),
            slot: 12,
            parent_root: None,
        },
    ];
    let tie_votes = [
        ObservedForkVote {
            validator: validator(1),
            slot: 11,
            root: root(9),
        },
        ObservedForkVote {
            validator: validator(2),
            slot: 11,
            root: root(8),
        },
        ObservedForkVote {
            validator: validator(3),
            slot: 12,
            root: root(7),
        },
    ];
    let report = account_fork_choice_observation(
        &stakes(&[10, 10, 10]),
        &tie_candidates,
        &tie_votes,
        None,
        12,
        32,
    )
    .unwrap();
    assert_eq!(report.observed_leader_root, Some(root(7))); // higher slot
    assert_eq!(report.ranked[1].root, root(8)); // smaller bytes next
    assert_eq!(report.ranked[2].root, root(9));

    // Finalized root constrains eligibility; conflicting leaf refused.
    let report = account_fork_choice_observation(
        &stakes(&[50, 30, 20]),
        &candidates,
        &votes,
        Some(root(3)),
        12,
        32,
    )
    .unwrap();
    assert_eq!(report.observed_leader_root, Some(root(3)));
}

#[test]
fn fork_choice_observation_exclusions() {
    let candidates = [
        ForkCandidateInput {
            root: root(1),
            slot: 18,
            parent_root: None,
        },
        ForkCandidateInput {
            root: root(2),
            slot: 18,
            parent_root: None,
        },
        ForkCandidateInput {
            root: root(3),
            slot: 10,
            parent_root: None,
        },
    ];
    let votes = [
        // Equivocator: two roots in slot 18 (fresh).
        ObservedForkVote {
            validator: validator(1),
            slot: 18,
            root: root(1),
        },
        ObservedForkVote {
            validator: validator(1),
            slot: 18,
            root: root(2),
        },
        // Stale (age 10 > 5), future, unknown root, unknown validator,
        // slot mismatch.
        ObservedForkVote {
            validator: validator(2),
            slot: 10,
            root: root(3),
        },
        ObservedForkVote {
            validator: validator(2),
            slot: 99,
            root: root(1),
        },
        ObservedForkVote {
            validator: validator(2),
            slot: 20,
            root: root(0x77),
        },
        ObservedForkVote {
            validator: validator(9),
            slot: 18,
            root: root(1),
        },
        ObservedForkVote {
            validator: validator(2),
            slot: 20,
            root: root(1),
        },
    ];
    let report =
        account_fork_choice_observation(&stakes(&[60, 40]), &candidates, &votes, None, 20, 5)
            .unwrap();
    assert_eq!(report.equivocating_validators, vec![validator(1)]);
    assert_eq!(report.stale_votes_excluded, 1);
    assert_eq!(report.future_votes_excluded, 1);
    assert_eq!(report.unknown_votes_excluded, 2);
    assert_eq!(report.slot_mismatch_votes_excluded, 1);
    // Equivocator excluded: no counted stake, no leader named.
    assert_eq!(report.counted_stake, 0);
    assert_eq!(report.observed_leader_root, None);

    // Invalid inputs are errors, not panics.
    assert!(account_fork_choice_observation(&[], &candidates, &[], None, 20, 5).is_err());
    assert!(account_fork_choice_observation(&stakes(&[0]), &candidates, &[], None, 20, 5).is_err());
    let dup = [
        ForkCandidateInput {
            root: root(1),
            slot: 10,
            parent_root: None,
        },
        ForkCandidateInput {
            root: root(1),
            slot: 11,
            parent_root: None,
        },
    ];
    assert!(account_fork_choice_observation(&stakes(&[1]), &dup, &[], None, 20, 5).is_err());
    let orphan = [ForkCandidateInput {
        root: root(1),
        slot: 10,
        parent_root: Some(root(2)),
    }];
    assert!(account_fork_choice_observation(&stakes(&[1]), &orphan, &[], None, 20, 5).is_err());
}

fn alpenglow_vote(
    validator_id: u8,
    slot: u64,
    kind: ObservedAlpenglowVoteKind,
    root_id: Option<u8>,
) -> ObservedAlpenglowVote {
    ObservedAlpenglowVote {
        validator: validator(validator_id),
        slot,
        kind,
        root: root_id.map(root),
        observed_at_slot: Some(slot),
    }
}

#[test]
fn certificate_thresholds_fast_slow_skip() {
    // Total 100. Fast: 80 notarize.
    let votes = [
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(2, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
    ];
    let report = account_certificate_observations(&stakes(&[50, 30, 20]), 50, &votes).unwrap();
    assert_eq!(report.label, CERTIFICATE_OBSERVATION_LABEL);
    assert_eq!(report.roots.len(), 1);
    assert_eq!(
        report.roots[0].outcome,
        ObservedRootOutcome::FastThresholdObserved
    );
    assert!(
        report.roots[0]
            .certificates_met
            .contains(&ObservedCertificateKind::FastFinalization)
    );
    assert_eq!(report.roots[0].stake_needed_for_fast, 0);
    assert!(!report.skip_threshold_met);
    assert!(report.conflicting_certificates.is_empty());

    // Slow: 60 notarize + 60 finalize (different validators overlap).
    let votes = [
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Finalize, Some(1)),
    ];
    let report = account_certificate_observations(&stakes(&[60, 20, 20]), 50, &votes).unwrap();
    assert_eq!(
        report.roots[0].outcome,
        ObservedRootOutcome::SlowThresholdObserved
    );
    assert_eq!(report.roots[0].stake_needed_for_fast, 20);

    // Boundary exactness: 59/100 does not meet 60; 60/100 does.
    let votes = [alpenglow_vote(
        1,
        50,
        ObservedAlpenglowVoteKind::Notarize,
        Some(1),
    )];
    let report = account_certificate_observations(&stakes(&[59, 41]), 50, &votes).unwrap();
    assert_eq!(report.roots[0].outcome, ObservedRootOutcome::Undecided);
    assert_eq!(report.roots[0].stake_needed_for_notarization, 1);
    let report = account_certificate_observations(&stakes(&[60, 40]), 50, &votes).unwrap();
    assert!(
        report.roots[0]
            .certificates_met
            .contains(&ObservedCertificateKind::Notarization)
    );

    // Skip union: skip + skip-fallback, per-validator union (no
    // double count when one validator does both).
    let votes = [
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Skip, None),
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::SkipFallback, None),
        alpenglow_vote(2, 50, ObservedAlpenglowVoteKind::SkipFallback, None),
    ];
    let report = account_certificate_observations(&stakes(&[40, 20, 40]), 50, &votes).unwrap();
    assert_eq!(report.skip_union_stake, 60);
    assert!(report.skip_threshold_met);
    assert_eq!(report.stake_needed_for_skip, 0);

    // Notar-fallback union without notarization certificate.
    let votes = [
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(2, 50, ObservedAlpenglowVoteKind::NotarizeFallback, Some(1)),
    ];
    let report = account_certificate_observations(&stakes(&[30, 30, 40]), 50, &votes).unwrap();
    assert!(
        report.roots[0]
            .certificates_met
            .contains(&ObservedCertificateKind::NotarFallback)
    );
    assert!(
        !report.roots[0]
            .certificates_met
            .contains(&ObservedCertificateKind::Notarization)
    );
}

#[test]
fn certificate_conflicts_and_exclusions() {
    // Two roots both notarized at 60 of 100: minimum overlap 20.
    let votes = [
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(2, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(2, 50, ObservedAlpenglowVoteKind::Notarize, Some(2)),
        alpenglow_vote(3, 50, ObservedAlpenglowVoteKind::Notarize, Some(2)),
    ];
    let report = account_certificate_observations(&stakes(&[40, 20, 40]), 50, &votes).unwrap();
    assert_eq!(report.roots.len(), 2);
    assert!(!report.conflicting_certificates.is_empty());
    assert!(
        report
            .conflicting_certificates
            .iter()
            .all(|c| c.minimum_overlap_stake == 20)
    );
    assert_eq!(report.conflicting_validators, vec![validator(2)]);

    // Fast-finalized root + skip threshold in same slot conflicts.
    let votes = [
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Skip, None),
        alpenglow_vote(2, 50, ObservedAlpenglowVoteKind::Skip, None),
    ];
    let report = account_certificate_observations(&stakes(&[80, 20]), 50, &votes).unwrap();
    assert!(report.skip_threshold_met);
    assert!(
        report
            .conflicting_certificates
            .iter()
            .any(|c| c.minimum_overlap_stake == 80)
    ); // 80 + 100 - 100

    // Exclusions: duplicate, wrong slot, invalid shape, unknown.
    let votes = [
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(1, 51, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Skip, Some(1)),
        alpenglow_vote(9, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
    ];
    let report = account_certificate_observations(&stakes(&[100]), 50, &votes).unwrap();
    assert_eq!(report.duplicate_votes_ignored, 1);
    assert_eq!(report.wrong_slot_votes_excluded, 1);
    assert_eq!(report.invalid_shape_votes_excluded, 1);
    assert_eq!(report.unknown_validator_votes_excluded, 1);
    assert_eq!(report.roots[0].notarize_stake, 100);

    assert_eq!(ObservedAlpenglowVoteKind::Notarize.round(), 1);
    assert_eq!(ObservedAlpenglowVoteKind::Finalize.round(), 2);
    // Huge stakes: exact arithmetic, no overflow/panic.
    let big = stakes(&[u64::MAX, u64::MAX]);
    let votes = [alpenglow_vote(
        1,
        50,
        ObservedAlpenglowVoteKind::Notarize,
        Some(1),
    )];
    let report = account_certificate_observations(&big, 50, &votes).unwrap();
    assert_eq!(report.roots[0].outcome, ObservedRootOutcome::Undecided); // 50%
    assert_eq!(stake_needed_for_percent(59, 100, 60), 1);
    assert_eq!(stake_needed_for_percent(1, 3, 60), 1); // 2/3 >= 60%
    assert_eq!(stake_needed_for_percent(80, 100, 80), 0);
}

#[test]
fn finality_lag_metrics_accounting() {
    let observations = [
        FinalityObservation {
            slot: 100,
            root: Some(root(1)),
            first_seen_slot: Some(100),
            notarized_observed_slot: Some(100),
            resolved_observed_slot: Some(101),
            kind: ObservedResolutionKind::Fast,
        },
        FinalityObservation {
            slot: 101,
            root: Some(root(2)),
            first_seen_slot: Some(101),
            notarized_observed_slot: Some(102),
            resolved_observed_slot: Some(104),
            kind: ObservedResolutionKind::Slow,
        },
        FinalityObservation {
            slot: 102,
            root: None,
            first_seen_slot: None,
            notarized_observed_slot: None,
            resolved_observed_slot: Some(105),
            kind: ObservedResolutionKind::Skip,
        },
        FinalityObservation {
            slot: 103,
            root: Some(root(3)),
            first_seen_slot: Some(103),
            notarized_observed_slot: None,
            resolved_observed_slot: None,
            kind: ObservedResolutionKind::Unresolved,
        },
    ];
    let report = finality_lag_metrics(&observations, 110).unwrap();
    assert_eq!(report.observations, 4);
    assert_eq!(report.fast_count, 1);
    assert_eq!(report.slow_count, 1);
    assert_eq!(report.skip_count, 1);
    assert_eq!(report.unresolved_count, 1);
    assert_eq!(report.oldest_unresolved_age_slots, Some(7));
    let lag = report.finality_lag.unwrap();
    assert_eq!(lag.count, 2);
    assert_eq!(lag.min_slots, 1);
    assert_eq!(lag.max_slots, 3);
    assert_eq!(lag.mean_slots, 2);
    assert_eq!(report.fast_lag.unwrap().median_slots, 1);
    assert_eq!(report.slow_lag.unwrap().p95_slots, 3);
    assert_eq!(report.skip_lag.unwrap().median_slots, 3);
    assert_eq!(report.notarized_to_resolved_lag.unwrap().count, 2);
    assert!(report.anomalies.is_empty());

    // Anomalies: resolved before slot, duplicate, kind mismatch,
    // notarized after resolved, future slot.
    let bad = [
        FinalityObservation {
            slot: 100,
            root: Some(root(1)),
            first_seen_slot: None,
            notarized_observed_slot: None,
            resolved_observed_slot: Some(99),
            kind: ObservedResolutionKind::Fast,
        },
        FinalityObservation {
            slot: 100,
            root: Some(root(1)),
            first_seen_slot: None,
            notarized_observed_slot: None,
            resolved_observed_slot: Some(101),
            kind: ObservedResolutionKind::Fast,
        },
        FinalityObservation {
            slot: 200,
            root: Some(root(2)),
            first_seen_slot: Some(205),
            notarized_observed_slot: Some(206),
            resolved_observed_slot: Some(204),
            kind: ObservedResolutionKind::Unresolved,
        },
    ];
    let report = finality_lag_metrics(&bad, 150).unwrap();
    assert_eq!(report.observations, 2);
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, FinalityObservationAnomaly::ResolvedBeforeSlot { .. }))
    );
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, FinalityObservationAnomaly::DuplicateObservation { .. }))
    );
    assert!(report.anomalies.iter().any(|a| matches!(
        a,
        FinalityObservationAnomaly::ResolutionKindSlotMismatch { .. }
    )));
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, FinalityObservationAnomaly::NotarizedAfterResolved { .. }))
    );
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, FinalityObservationAnomaly::SlotInFuture { .. }))
    );

    let empty = finality_lag_metrics(&[], 10).unwrap();
    assert_eq!(empty.finality_lag, None);
    assert_eq!(empty.observations, 0);
}

#[test]
fn equivocation_evidence_records() {
    let votes = [
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(1, 50, ObservedAlpenglowVoteKind::Finalize, Some(2)),
        // Fallback transition: not evidence.
        alpenglow_vote(2, 50, ObservedAlpenglowVoteKind::Skip, None),
        alpenglow_vote(2, 50, ObservedAlpenglowVoteKind::NotarizeFallback, Some(1)),
        // Root vote + skip same slot: evidence.
        alpenglow_vote(3, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
        alpenglow_vote(3, 50, ObservedAlpenglowVoteKind::Skip, None),
        // Exact duplicate: not evidence.
        alpenglow_vote(3, 50, ObservedAlpenglowVoteKind::Notarize, Some(1)),
    ];
    let records = detect_alpenglow_equivocation_evidence(&votes, &stakes(&[10, 20, 30])).unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].validator, validator(1));
    assert_eq!(
        records[0].conflict,
        ObservedVoteConflictKind::ConflictingRoots
    );
    assert_eq!(records[0].stake, Some(10));
    assert_eq!(
        records[0].authentication,
        AuthenticationStatus::UnauthenticatedObservation
    );
    assert_eq!(records[1].validator, validator(3));
    assert_eq!(
        records[1].conflict,
        ObservedVoteConflictKind::RootVoteAndSkipSameSlot
    );

    // Tower evidence: same slot, different hash / block id.
    let tower = [
        TowerVoteObservation {
            validator: validator(1),
            slot: 100,
            hash: root(1),
            block_id: Some(root(5)),
            observed_at_slot: Some(101),
        },
        TowerVoteObservation {
            validator: validator(1),
            slot: 100,
            hash: root(2),
            block_id: Some(root(6)),
            observed_at_slot: Some(102),
        },
        TowerVoteObservation {
            validator: validator(1),
            slot: 100,
            hash: root(1),
            block_id: Some(root(5)),
            observed_at_slot: Some(103),
        },
        TowerVoteObservation {
            validator: validator(2),
            slot: 100,
            hash: root(1),
            block_id: None,
            observed_at_slot: None,
        },
    ];
    let records = detect_tower_equivocation_evidence(&tower, &stakes(&[10, 20])).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].first.source, EvidenceSource::VoteInstruction);
    assert_eq!(records[0].first.root, Some(root(5)));
    assert_eq!(records[0].second.root, Some(root(6)));
    assert_eq!(records[0].stake, Some(10));

    // Bounds are errors, not panics.
    let many = vec![votes[0]; MAX_OBSERVED_VOTES + 1];
    assert!(detect_alpenglow_equivocation_evidence(&many, &[]).is_err());
}
