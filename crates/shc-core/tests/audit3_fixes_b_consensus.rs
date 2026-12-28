//! Consensus regression tests. Observe-only models: no keys, funds, or finality
//! claims; every "finalized" below is model arithmetic.
use std::collections::BTreeMap;

use shc_core::consensus_model::*;
use shc_core::consensus_runtime::*;
use shc_core::vote_observe::{
    LiveAnomaly, LiveBlockObservation, LiveClusterObserver, LiveClusterSnapshot, LiveHaltReason,
    LiveObserverConfig, LiveVoteAccountObservation, ObservedLeaderSchedule, ObservedLeaderWindow,
    ScheduleProvenanceObservation, VoteObserveError, parse_vote_instruction_data,
    stake_needed_for_percent,
};

const EPOCH: u64 = 7;
const FIRST: u64 = 1_000;

fn snap(stakes: &[u64]) -> StakeSnapshot {
    StakeSnapshot::new(
        EPOCH,
        stakes
            .iter()
            .enumerate()
            .map(|(i, s)| StakeEntry {
                validator: sim_validator(i as u64 + 1),
                stake_lamports: *s,
            })
            .collect(),
    )
    .unwrap()
}

fn runtime(stakes: &[u64]) -> ConsensusRuntime {
    let windows: Vec<LeaderWindow> = [1u64, 2, 1, 2]
        .iter()
        .enumerate()
        .map(|(i, leader)| LeaderWindow {
            start_slot: FIRST + (i as u64) * 4,
            slot_count: 4,
            leader: sim_validator(*leader),
        })
        .collect();
    let schedule = LeaderSchedule::new(
        EPOCH,
        FIRST,
        16,
        ScheduleProvenance::ImportedCanonical,
        windows,
    )
    .unwrap();
    ConsensusRuntime::new(snap(stakes), schedule, ConsensusRuntimeConfig::default()).unwrap()
}

fn vote(v: u64, slot: u64, root: SimBlockRoot, round: u8) -> SimVote {
    SimVote {
        validator: sim_validator(v),
        slot,
        root,
        round,
        for_block: true,
    }
}

fn root(n: u64) -> BlockRoot {
    sim_root(n)
}

#[test]
fn b3_01_provenance_and_epoch_immutable_getters() {
    let snapshot = snap(&[50, 50]);
    assert_eq!(snapshot.epoch(), EPOCH);
    let schedule = simulate_leader_schedule(&snapshot, FIRST, 16, 42).unwrap();
    assert!(schedule.provenance().is_simulation());
    assert_eq!(schedule.epoch(), EPOCH);
    assert_eq!(schedule.first_slot(), FIRST);
    assert_eq!(schedule.slots_per_epoch(), 16);
    assert_eq!(schedule.checked_last_slot(), Some(FIRST + 15));
    assert_eq!(schedule.last_slot(), FIRST + 15);
    // Fields are private: relabelling simulation as canonical or
    // retargeting the epoch does not compile (by construction).
}

#[test]
fn b3_02_tower_requires_fork_ancestry() {
    let mut tower = LegacyVoteTower::new();
    tower.push_vote(10, root(10), None).unwrap();
    tower.push_vote(11, root(11), Some(root(10))).unwrap();
    // Higher slot on a conflicting fork: refused, counts unmoved.
    assert!(matches!(
        tower.push_vote(12, root(99), Some(root(98))),
        Err(ConsensusModelError::TowerAncestryUnproven(_))
    ));
    assert_eq!(tower.votes().len(), 2);
    assert_eq!(tower.votes().front().unwrap().confirmation_count, 2);
    // Descendant via explicit ancestor chain works.
    tower
        .push_vote_descendant(13, root(13), Some(root(12)), &[root(12), root(11)])
        .unwrap();
    assert_eq!(tower.votes().len(), 3);
    // Slot-only tower from a vote account refuses pushes.
    let account = VoteAccount {
        vote_pubkey: sim_validator(101),
        node_pubkey: sim_validator(1),
        authorized_voter: sim_validator(1),
        authorized_withdrawer: sim_validator(1),
        commission_percent: 0,
        votes: vec![Lockout {
            slot: 10,
            confirmation_count: 1,
        }],
        root_slot: None,
        epoch_credits: vec![],
        last_timestamp: None,
    };
    let mut slot_only = account.to_legacy_tower().unwrap();
    assert!(!slot_only.ancestry_verified());
    assert!(slot_only.push_vote(11, root(11), Some(root(10))).is_err());
}

#[test]
fn b3_03_b3_04_equivocator_stake_removed_across_rounds() {
    // v1=80 alone model-finalizes A; then v1 supports B in round 2.
    // Cross-round equivocation removes v1 from A too: finality revoked.
    let mut rt = runtime(&[80, 20]);
    let (a, b) = (sim_root(1), sim_root(2));
    rt.propose_block(sim_validator(1), a, None).unwrap();
    rt.propose_block(sim_validator(1), b, None).unwrap();
    let receipt = rt.cast_vote(vote(1, FIRST, a, 1)).unwrap();
    assert!(receipt.newly_model_finalized);
    assert_eq!(rt.model_finalized_root(FIRST), Some(a));
    let conflict = rt.cast_vote(vote(1, FIRST, b, 2)).unwrap();
    assert!(matches!(
        conflict.outcome,
        VoteOutcome::EquivocationFlagged(_)
    ));
    assert_eq!(rt.tally(FIRST, a).unwrap().round1_for_stake(), 0);
    assert_eq!(
        rt.tally(FIRST, b).unwrap().round2_for_stake().unwrap_or(0),
        0
    );
    assert_eq!(rt.model_finalized_root(FIRST), None);
    assert_eq!(rt.equivocating_validators(FIRST), vec![sim_validator(1)]);
    // Fork choice: A has no counted support, B none either.
    let choice = rt.fork_choice(FIRST).unwrap().unwrap();
    assert_eq!(choice.chosen_root, None);
    assert_eq!(choice.reason, ForkChoiceReason::NoSupport);
    assert!(!choice.safety_violation);
}

#[test]
fn b3_05_alpenglow_excludes_equivocators_and_gates_finalization() {
    let snapshot = snap(&[40, 20, 20, 20]);
    let r = root(3);
    let v = |n: u64, kind: AlpenglowVoteKind, root: Option<BlockRoot>| AlpenglowVote {
        validator: sim_validator(n),
        slot: 50,
        kind,
        root,
    };
    // v1 notarizes both roots (equivocator, 40 excluded everywhere);
    // v2+v3 notarize r = 40 < 60: no certificate met.
    let votes = [
        v(1, AlpenglowVoteKind::Notarize, Some(r)),
        v(1, AlpenglowVoteKind::Notarize, Some(root(4))),
        v(2, AlpenglowVoteKind::Notarize, Some(r)),
        v(3, AlpenglowVoteKind::Notarize, Some(r)),
        v(2, AlpenglowVoteKind::Finalize, Some(r)),
        v(3, AlpenglowVoteKind::Finalize, Some(r)),
        v(4, AlpenglowVoteKind::Finalize, Some(r)),
    ];
    let report = evaluate_alpenglow_certificates(&snapshot, 50, r, &votes).unwrap();
    assert_eq!(report.notarize_stake, 40);
    assert_eq!(report.conflicting_validators, vec![sim_validator(1)]);
    assert!(report.certificates_met.is_empty());
    assert_eq!(report.outcome, AlpenglowFinalityModel::Undecided);
    // Finalize 60 without notarization 60: Finalization not listed.
    let votes = [
        v(1, AlpenglowVoteKind::Finalize, Some(r)),
        v(2, AlpenglowVoteKind::Finalize, Some(r)),
        v(1, AlpenglowVoteKind::Notarize, Some(r)),
    ];
    let report = evaluate_alpenglow_certificates(&snapshot, 50, r, &votes).unwrap();
    assert_eq!(report.finalize_stake, 60);
    assert!(
        !report
            .certificates_met
            .contains(&AlpenglowCertificateKind::Finalization)
    );
    // Skip-fallback + notarize: counted in neither union.
    let votes = [
        v(1, AlpenglowVoteKind::Notarize, Some(r)),
        v(1, AlpenglowVoteKind::SkipFallback, None),
        v(2, AlpenglowVoteKind::Skip, None),
        v(3, AlpenglowVoteKind::Skip, None),
    ];
    let report = evaluate_alpenglow_certificates(&snapshot, 50, r, &votes).unwrap();
    assert_eq!(report.notarize_stake, 0);
    assert_eq!(report.skip_union_stake, 40);
    assert_eq!(report.conflicting_validators, vec![sim_validator(1)]);
}

#[test]
fn b3_06_fork_choice_zero_support_quarantine_and_stale_equivocation() {
    let snapshot = snap(&[50, 50]);
    let tree = ForkTree::new(vec![
        ForkBlock {
            slot: 0,
            root: root(0),
            parent_root: None,
        },
        ForkBlock {
            slot: 1,
            root: root(1),
            parent_root: Some(root(0)),
        },
        ForkBlock {
            slot: 1,
            root: root(2),
            parent_root: Some(root(0)),
        },
    ])
    .unwrap();
    // No votes: nothing chosen.
    let report = score_fork_choice(&snapshot, &tree, &[], None, 10, 100).unwrap();
    assert_eq!(report.chosen_root, None);
    // One bad vote quarantined; honest vote still decides.
    let votes = [
        ForkVote {
            validator: sim_validator(99),
            slot: 1,
            root: root(2),
        },
        ForkVote {
            validator: sim_validator(1),
            slot: 99,
            root: root(2),
        },
        ForkVote {
            validator: sim_validator(1),
            slot: 1,
            root: root(1),
        },
    ];
    let report = score_fork_choice(&snapshot, &tree, &votes, None, 10, 100).unwrap();
    assert_eq!(report.invalid_votes_excluded, 2);
    assert_eq!(report.chosen_root, Some(root(1)));
    // Stale equivocation then fresh vote: still excluded.
    let votes = [
        ForkVote {
            validator: sim_validator(1),
            slot: 1,
            root: root(1),
        },
        ForkVote {
            validator: sim_validator(1),
            slot: 1,
            root: root(2),
        },
        ForkVote {
            validator: sim_validator(2),
            slot: 1,
            root: root(2),
        },
    ];
    // current 100, max age 10: slot-1 votes are stale, but the
    // equivocation is still detected before staleness filtering.
    let report = score_fork_choice(&snapshot, &tree, &votes, None, 100, 10).unwrap();
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.chosen_root, None);
}

#[test]
fn b3_07_caps_and_import_without_huge_table() {
    // Snapshot cap.
    let many: Vec<StakeEntry> = (0..=MAX_STAKE_SNAPSHOT_ENTRIES as u64)
        .map(|i| StakeEntry {
            validator: sim_validator(i + 1),
            stake_lamports: 1,
        })
        .collect();
    assert!(matches!(
        StakeSnapshot::new(EPOCH, many),
        Err(ConsensusModelError::InputTooLarge(_))
    ));
    // Fork tree / votes caps.
    let blocks: Vec<ForkBlock> = (0..=MAX_FORK_BLOCKS as u64)
        .map(|i| ForkBlock {
            slot: i,
            root: root(i),
            parent_root: None,
        })
        .collect();
    assert!(ForkTree::new(blocks).is_err());
    // Import: duplicate indices error without a slots-sized table;
    // a sparse huge-epoch import reports the missing slot.
    let mut rel: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
    rel.insert(sim_validator(1), vec![0, 1, 2, 3]);
    rel.insert(sim_validator(2), vec![3]);
    assert!(matches!(
        import_leader_schedule(EPOCH, FIRST, 4_320_000, &rel),
        Err(ConsensusModelError::DuplicateLeaderSlot(_))
    ));
    let mut sparse: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
    sparse.insert(sim_validator(1), vec![0, 1, 2, 3]);
    assert!(matches!(
        import_leader_schedule(EPOCH, FIRST, 4_320_000, &sparse),
        Err(ConsensusModelError::MissingLeaderSlot(_))
    ));
}

#[test]
fn b3_08_exact_threshold_no_saturation() {
    // 50% of a huge total never meets 80%, via aggregate + evaluate.
    let snapshot = StakeSnapshot::new(
        EPOCH,
        vec![
            StakeEntry {
                validator: sim_validator(1),
                stake_lamports: u64::MAX,
            },
            StakeEntry {
                validator: sim_validator(2),
                stake_lamports: u64::MAX,
            },
        ],
    )
    .unwrap();
    let tally = aggregate_votes(
        &snapshot,
        &[VoteEntry {
            validator: sim_validator(1),
            round: 1,
            for_block: true,
        }],
    )
    .unwrap();
    assert_eq!(
        evaluate_finality(&tally).unwrap(),
        FinalityThresholdOutcome::ThresholdNotMet
    );
    // vote_observe percent helpers are exact at u128 extremes.
    assert_eq!(stake_needed_for_percent(u128::MAX / 2, u128::MAX, 80), {
        let required = (u128::MAX / 100) * 80 + ((u128::MAX % 100) * 80).div_ceil(100);
        required - u128::MAX / 2
    });
}

#[test]
fn b3_09_duplicate_stake_account_errors_and_label_travels() {
    let account = |vote: u64, node: u64| VoteAccount {
        vote_pubkey: sim_validator(vote),
        node_pubkey: sim_validator(node),
        authorized_voter: sim_validator(node),
        authorized_withdrawer: sim_validator(node),
        commission_percent: 0,
        votes: vec![],
        root_slot: None,
        epoch_credits: vec![],
        last_timestamp: None,
    };
    let delegation = |stake: u64, act: u64| StakeDelegation {
        stake_pubkey: sim_validator(201),
        voter_pubkey: sim_validator(101),
        stake_lamports: stake,
        activation_epoch: act,
        deactivation_epoch: None,
    };
    // Inactive first record must not suppress the active one.
    assert!(matches!(
        derive_stake_snapshot(
            EPOCH,
            &[account(101, 1)],
            &[delegation(0, 99), delegation(80, 0)]
        ),
        Err(ConsensusModelError::DuplicateStakeAccount(_))
    ));
    let derived = derive_stake_snapshot(EPOCH, &[account(101, 1)], &[delegation(80, 0)]).unwrap();
    assert_eq!(derived.derivation_label(), Some(STAKE_DERIVATION_LABEL));
    assert_eq!(snap(&[80]).derivation_label(), None);
}

// ---- Live observer helpers ----

fn live_schedule() -> ObservedLeaderSchedule {
    ObservedLeaderSchedule {
        epoch: EPOCH,
        first_slot: FIRST,
        slots_per_epoch: 16,
        provenance: ScheduleProvenanceObservation::ImportedCanonicalShape,
        windows: [1u64, 2, 1, 3]
            .iter()
            .enumerate()
            .map(|(i, leader)| ObservedLeaderWindow {
                start_slot: FIRST + (i as u64) * 4,
                slot_count: 4,
                leader: sim_validator(*leader),
            })
            .collect(),
    }
}

fn live_block(slot: u64, seed: u64, parent: Option<(u64, u64)>) -> LiveBlockObservation {
    LiveBlockObservation {
        slot,
        root: sim_root(seed),
        parent_slot: parent.map(|(s, _)| s),
        parent_root: parent.map(|(_, seed)| sim_root(seed)),
        claimed_leader: None,
    }
}

fn live_chain(count: u64) -> Vec<LiveBlockObservation> {
    (0..count)
        .map(|i| {
            let slot = FIRST + i;
            let parent = (i > 0).then(|| (slot - 1, slot - 1));
            live_block(slot, slot, parent)
        })
        .collect()
}

fn live_snapshot(sequence: u64, processed: u64) -> LiveClusterSnapshot {
    LiveClusterSnapshot {
        source_tag: 42,
        sequence,
        epoch: EPOCH,
        processed_slot: processed,
        confirmed_slot: None,
        finalized_slot: None,
        finalized_root: None,
        schedule: None,
        vote_accounts: None,
        blocks: Vec::new(),
        block_coverage_from_slot: None,
    }
}

fn live_account(v: u64, stake: u64, slot: u64) -> LiveVoteAccountObservation {
    LiveVoteAccountObservation {
        validator: sim_validator(v),
        vote_account: sim_validator(100 + v),
        activated_stake: stake,
        root_slot: Some(slot),
        last_vote_slot: Some(slot),
        last_vote_root: None,
        delinquent: false,
    }
}

#[test]
fn b3_10_live_jump_bounds_and_trusted_anchor() {
    // Trusted anchor required but absent: construction fails.
    assert!(
        LiveClusterObserver::new(
            42,
            LiveObserverConfig {
                require_trusted_anchor: true,
                ..LiveObserverConfig::default()
            }
        )
        .is_err()
    );
    let mut obs = LiveClusterObserver::new(
        42,
        LiveObserverConfig {
            trusted_first_epoch: Some(EPOCH),
            ..LiveObserverConfig::default()
        },
    )
    .unwrap();
    let mut snap = live_snapshot(1, FIRST + 3);
    snap.epoch = EPOCH + 5;
    let report = obs.ingest(&snap).unwrap();
    assert!(!report.accepted);
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, LiveAnomaly::TrustedAnchorMismatch { .. }))
    );
    // Epoch jump > 1 rejected.
    let mut snap = live_snapshot(1, FIRST + 3);
    snap.schedule = Some(live_schedule());
    assert!(obs.ingest(&snap).unwrap().accepted);
    let mut snap = live_snapshot(2, FIRST + 4);
    snap.epoch = EPOCH + 2;
    let report = obs.ingest(&snap).unwrap();
    assert!(!report.accepted);
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, LiveAnomaly::EpochJump { .. }))
    );
    // Processed jump beyond bound rejected.
    let snap = live_snapshot(2, FIRST + 500_000);
    let report = obs.ingest(&snap).unwrap();
    assert!(!report.accepted);
}

#[test]
fn b3_11_rootless_finalized_rejected_and_unproven_ancestry_halts() {
    let mut obs = LiveClusterObserver::new(42, LiveObserverConfig::default()).unwrap();
    let mut snap = live_snapshot(1, FIRST + 7);
    snap.schedule = Some(live_schedule());
    snap.finalized_slot = Some(FIRST + 4);
    // No root: rejected, state untouched.
    let report = obs.ingest(&snap).unwrap();
    assert!(!report.accepted);
    assert_eq!(obs.finalized_slot(), None);
    // Root without observed block ancestry: halts (proof required).
    snap.finalized_root = Some(sim_root(FIRST + 4));
    let report = obs.ingest(&snap).unwrap();
    assert!(matches!(
        report.halted,
        Some(LiveHaltReason::FinalizedAncestryUnproven { .. })
    ));
    // With the chain supplied, the same pin is proven.
    let mut obs = LiveClusterObserver::new(42, LiveObserverConfig::default()).unwrap();
    snap.blocks = live_chain(8);
    let report = obs.ingest(&snap).unwrap();
    assert!(report.accepted);
    assert_eq!(obs.halted(), None);
    assert_eq!(obs.finalized_pin(), Some((FIRST + 4, sim_root(FIRST + 4))));
    // Advance with chain reaching the previous pin: proven even
    // though below-finalized blocks were pruned (chain retained).
    let mut snap = live_snapshot(2, FIRST + 11);
    snap.finalized_slot = Some(FIRST + 8);
    snap.finalized_root = Some(sim_root(FIRST + 8));
    snap.blocks = (8..12)
        .map(|i| {
            let slot = FIRST + i;
            live_block(slot, slot, Some((slot - 1, slot - 1)))
        })
        .collect();
    let report = obs.ingest(&snap).unwrap();
    assert!(report.accepted, "anomalies: {:?}", report.anomalies);
    assert_eq!(obs.halted(), None);
}

#[test]
fn b3_12_vote_account_merge_omission_duplicate_sticky_exclusion() {
    let mut obs = LiveClusterObserver::new(42, LiveObserverConfig::default()).unwrap();
    let mut snap = live_snapshot(1, FIRST + 7);
    snap.schedule = Some(live_schedule());
    snap.blocks = live_chain(8);
    snap.vote_accounts = Some(vec![
        live_account(1, 50, FIRST + 7),
        live_account(2, 30, FIRST + 7),
        live_account(3, 20, FIRST + 7),
    ]);
    assert!(obs.ingest(&snap).unwrap().accepted);
    assert_eq!(obs.vote_account_count(), 3);
    // Omission + duplicate injection: honest records survive.
    let mut snap = live_snapshot(2, FIRST + 8);
    snap.vote_accounts = Some(vec![
        live_account(1, 50, FIRST + 7),
        live_account(1, 50, FIRST + 7), // duplicate v1
        live_account(2, 30, FIRST + 7),
        // v3 omitted
    ]);
    let report = obs.ingest(&snap).unwrap();
    assert!(report.accepted);
    assert_eq!(obs.vote_account_count(), 3);
    assert_eq!(
        report.finality.unwrap().total_activated_stake,
        100,
        "omission/duplication must not erase stake"
    );
    // Regression: excluded, and stays excluded next snapshot with
    // the same regressed values; clears only at high-water.
    let mut regressed = vec![
        live_account(1, 50, FIRST + 6),
        live_account(2, 30, FIRST + 7),
        live_account(3, 20, FIRST + 7),
    ];
    let mut snap = live_snapshot(3, FIRST + 9);
    snap.vote_accounts = Some(regressed.clone());
    let report = obs.ingest(&snap).unwrap();
    assert_eq!(report.fork_choice.unwrap().counted_stake, 50);
    let mut snap = live_snapshot(4, FIRST + 10);
    snap.vote_accounts = Some(regressed.clone());
    let report = obs.ingest(&snap).unwrap();
    assert_eq!(
        report.fork_choice.unwrap().counted_stake,
        50,
        "exclusion is sticky, regressed record is not a new baseline"
    );
    regressed[0] = live_account(1, 50, FIRST + 7);
    let mut snap = live_snapshot(5, FIRST + 11);
    snap.vote_accounts = Some(regressed);
    let report = obs.ingest(&snap).unwrap();
    assert_eq!(report.fork_choice.unwrap().counted_stake, 100);
    // Stake-total change within epoch: update rejected.
    let mut snap = live_snapshot(6, FIRST + 12);
    snap.vote_accounts = Some(vec![
        live_account(1, 60, FIRST + 7),
        live_account(2, 30, FIRST + 7),
        live_account(3, 20, FIRST + 7),
    ]);
    let report = obs.ingest(&snap).unwrap();
    assert_eq!(report.finality.unwrap().total_activated_stake, 100);
}

#[test]
fn b3_13_parser_rejects_noncanonical_towers() {
    let disc = |data: &mut Vec<u8>, d: u32| data.extend_from_slice(&d.to_le_bytes());
    // Legacy duplicate slots.
    let mut data = Vec::new();
    disc(&mut data, 2);
    data.extend_from_slice(&2u64.to_le_bytes());
    data.extend_from_slice(&10u64.to_le_bytes());
    data.extend_from_slice(&10u64.to_le_bytes());
    data.extend_from_slice(&[7u8; 32]);
    data.push(0);
    assert!(matches!(
        parse_vote_instruction_data(&data),
        Err(VoteObserveError::NonCanonicalTower(_))
    ));
    // Compact zero offset + count > 31 + trailing bytes.
    let compact = |offsets_counts: &[(u8, u8)], trailing: &[u8]| {
        let mut data = Vec::new();
        disc(&mut data, 12);
        data.extend_from_slice(&99u64.to_le_bytes()); // root
        data.push(offsets_counts.len() as u8);
        for (offset, count) in offsets_counts {
            data.push(*offset);
            data.push(*count);
        }
        data.extend_from_slice(&[7u8; 32]);
        data.push(0);
        data.extend_from_slice(trailing);
        data
    };
    assert!(parse_vote_instruction_data(&compact(&[(0, 1)], &[])).is_err());
    assert!(parse_vote_instruction_data(&compact(&[(1, 32)], &[])).is_err());
    assert!(parse_vote_instruction_data(&compact(&[(1, 0)], &[])).is_err());
    assert!(parse_vote_instruction_data(&compact(&[(1, 1)], &[0xFF])).is_err());
    let parsed = parse_vote_instruction_data(&compact(&[(1, 2), (1, 1)], &[])).unwrap();
    assert_eq!(parsed.lockouts.len(), 2);
    assert!(!parsed.layout_inferred);
    // TowerSync layout is marked inferred in the returned type.
    let mut data = Vec::new();
    disc(&mut data, 14);
    data.extend_from_slice(&50u64.to_le_bytes());
    data.push(1);
    data.push(1); // offset
    data.push(1); // count
    data.extend_from_slice(&[7u8; 32]);
    data.push(0);
    data.extend_from_slice(&[9u8; 32]); // inferred block_id
    let parsed = parse_vote_instruction_data(&data).unwrap();
    assert!(parsed.layout_inferred);
    assert_eq!(parsed.block_id, Some([9u8; 32]));
}

#[test]
fn b3_14_proposer_parent_ancestry_and_truncation() {
    let mut rt = runtime(&[80, 20]);
    let a = sim_root(1);
    // Non-leader claim refused, not re-attributed.
    assert!(rt.propose_block(sim_validator(2), a, None).is_err());
    rt.propose_block(sim_validator(1), a, None).unwrap();
    rt.cast_vote(vote(1, FIRST, a, 1)).unwrap();
    assert_eq!(rt.model_finalized_root(FIRST), Some(a));
    // Advance: parentless and unknown-parent proposals refused.
    rt.advance_slot().unwrap();
    let b = sim_root(2);
    assert!(rt.propose_block(sim_validator(1), b, None).is_err());
    assert!(
        rt.propose_block(sim_validator(1), b, Some(sim_root(99)))
            .is_err()
    );
    // Competing root at FIRST+1 whose parent is not the finalized
    // root cannot be proposed (unknown parent) — and a root
    // descending from `a` is eligible in fork choice.
    rt.propose_block(sim_validator(1), b, Some(a)).unwrap();
    rt.cast_vote(vote(2, FIRST + 1, b, 1)).unwrap();
    let choice = rt.fork_choice(FIRST + 1).unwrap().unwrap();
    assert_eq!(choice.chosen_root, Some(b));
    assert!(choice.ranked_candidates[0].eligible);
    // Leader sequence truncation is reported.
    let report = rt.leader_sequence_report(FIRST, FIRST + 200_000);
    assert!(report.entries.len() <= 16);
    let mut rt = runtime(&[50, 50]);
    let report = rt.leader_sequence_report(FIRST, FIRST + 15);
    assert!(!report.truncated);
    assert_eq!(report.entries.len(), 16);
    let _ = &mut rt;
}
