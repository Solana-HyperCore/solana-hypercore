#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Live consensus observation tests (observe-only).
//!
//! Fixtures are deterministic RPC-shaped snapshots modelled on
//! devnet responses (`getSlot` commitments, `getEpochInfo`,
//! `getLeaderSchedule`, `getVoteAccounts`, `getBlock`): no network,
//! keys, funds, or votes exist here, and nothing asserts canonical
//! finality or fork choice. The point under test is hardening:
//! replay/regression rejection, finalized-pin halting, schedule
//! pinning, vote-account anomaly exclusion, fork ranking over
//! unauthenticated data, skipped-slot accounting, and cross-source
//! disagreement detection.

use shc_core::consensus_model::{
    LeaderSchedule, LeaderWindow, ScheduleProvenance, StakeEntry, StakeSnapshot, sim_validator,
};
use shc_core::consensus_runtime::{
    AuthShapeStatus, AuthenticatedShapedProposal, ConsensusRuntime, ConsensusRuntimeConfig,
    LiveConsensusObserver, compare_live_sources, live_block_from_proposal, sim_root,
};
use shc_core::vote_observe::*;

const EPOCH: u64 = 7;
const FIRST: u64 = 1_000;
/// 16 slots, four 4-slot windows: v1, v2, v1, v3.
const SLOTS: u64 = 16;

fn schedule(leaders: &[u64]) -> ObservedLeaderSchedule {
    ObservedLeaderSchedule {
        epoch: EPOCH,
        first_slot: FIRST,
        slots_per_epoch: SLOTS,
        provenance: ScheduleProvenanceObservation::ImportedCanonicalShape,
        windows: leaders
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

fn default_schedule() -> ObservedLeaderSchedule {
    schedule(&[1, 2, 1, 3])
}

fn account(
    validator: u64,
    stake: u64,
    root_slot: Option<u64>,
    last_vote_slot: Option<u64>,
) -> LiveVoteAccountObservation {
    LiveVoteAccountObservation {
        validator: sim_validator(validator),
        // Vote-account key distinct from validator identity.
        vote_account: sim_validator(100 + validator),
        activated_stake: stake,
        root_slot,
        last_vote_slot,
        last_vote_root: None,
        delinquent: false,
    }
}

/// v1=50, v2=30, v3=20 (total 100), all voting/rooting at `slot`.
fn accounts_at(slot: u64) -> Vec<LiveVoteAccountObservation> {
    vec![
        account(1, 50, Some(slot), Some(slot)),
        account(2, 30, Some(slot), Some(slot)),
        account(3, 20, Some(slot), Some(slot)),
    ]
}

fn block(slot: u64, root_seed: u64, parent: Option<(u64, u64)>) -> LiveBlockObservation {
    LiveBlockObservation {
        slot,
        root: sim_root(root_seed),
        parent_slot: parent.map(|(slot, _)| slot),
        parent_root: parent.map(|(_, seed)| sim_root(seed)),
        claimed_leader: None,
    }
}

/// Chain of blocks FIRST..=FIRST+count-1, roots seeded by slot.
fn chain(count: u64) -> Vec<LiveBlockObservation> {
    (0..count)
        .map(|i| {
            let slot = FIRST + i;
            let parent = if i == 0 {
                None
            } else {
                Some((slot - 1, slot - 1))
            };
            block(slot, slot, parent)
        })
        .collect()
}

fn snapshot(sequence: u64, processed: u64) -> LiveClusterSnapshot {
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

fn observer() -> LiveClusterObserver {
    LiveClusterObserver::new(42, LiveObserverConfig::default()).unwrap()
}

fn has_anomaly(report: &LiveIngestReport, needle: &LiveAnomaly) -> bool {
    report.anomalies.contains(needle)
}

#[test]
fn labels_and_blockers_are_honest() {
    assert!(LIVE_OBSERVATION_LABEL.contains("unauthenticated"));
    assert!(LIVE_OBSERVATION_LABEL.contains("no fork decided"));
    assert!(LIVE_OBSERVATION_LABEL.contains("not canonical finality"));
    let blockers = LIVE_OBSERVATION_BLOCKERS.join("\n");
    assert!(blockers.contains("lying or"));
    assert!(blockers.contains("never upgraded"));
    assert!(blockers.contains("not TowerBFT/Alpenglow"));
    // Zero stall threshold is refused.
    assert!(
        LiveClusterObserver::new(
            1,
            LiveObserverConfig {
                stall_threshold_slots: 0,
                ..LiveObserverConfig::default()
            }
        )
        .is_err()
    );
}

#[test]
fn happy_path_finality_fork_and_leader() {
    let mut obs = observer();
    let mut snap = snapshot(1, FIRST + 7);
    snap.confirmed_slot = Some(FIRST + 6);
    snap.finalized_slot = Some(FIRST + 4);
    snap.finalized_root = Some(sim_root(FIRST + 4));
    snap.schedule = Some(default_schedule());
    snap.vote_accounts = Some(accounts_at(FIRST + 7));
    snap.blocks = chain(8);
    snap.block_coverage_from_slot = Some(FIRST);
    let report = obs.ingest(&snap).unwrap();
    assert!(report.accepted, "anomalies: {:?}", report.anomalies);
    assert_eq!(report.anomaly_count, 0);
    assert_eq!(report.current_leader, Some(sim_validator(2)));
    assert_eq!(report.next_leader_change_slot, Some(FIRST + 8));
    assert_eq!(obs.finalized_pin(), Some((FIRST + 4, sim_root(FIRST + 4))));

    let finality = report.finality.unwrap();
    assert_eq!(finality.finalized_lag_slots, Some(3));
    assert_eq!(finality.confirmed_lag_slots, Some(1));
    assert_eq!(finality.total_activated_stake, 100);
    assert_eq!(finality.stake_rooted_at_or_past_finalized, 100);
    assert!(finality.supermajority_rooted_model);
    assert_eq!(finality.liveness, LiveLiveness::LiveModel);

    let fork = report.fork_choice.unwrap();
    assert_eq!(fork.observed_leader_root, Some(sim_root(FIRST + 7)));
    assert_eq!(fork.reason, LiveForkReason::OnlyEligibleLeaf);
    assert_eq!(fork.counted_stake, 100);
    // No root hashes supplied: support is slot-attributed.
    assert_eq!(fork.slot_attributed_validators, 3);
    assert_eq!(fork.root_attributed_validators, 0);

    let skipped = report.skipped.unwrap();
    assert_eq!(skipped.through_finalized_slot, FIRST + 4);
    assert_eq!(skipped.scheduled_slots, 5);
    assert_eq!(skipped.produced_slots, 5);
    assert_eq!(skipped.skipped_slots, 0);

    let upcoming = obs.upcoming_leader_windows(2);
    assert_eq!(upcoming.len(), 2);
    assert_eq!(upcoming[0].leader, sim_validator(2));
    assert_eq!(upcoming[0].start_slot, FIRST + 7);
    assert_eq!(upcoming[1].leader, sim_validator(1));
}

#[test]
fn replay_regression_and_foreign_source_rejected_state_untouched() {
    let mut obs = observer();
    let mut snap = snapshot(5, FIRST + 7);
    snap.confirmed_slot = Some(FIRST + 6);
    snap.finalized_slot = Some(FIRST + 4);
    snap.finalized_root = Some(sim_root(FIRST + 4));
    snap.blocks = chain(8);
    snap.schedule = Some(default_schedule());
    assert!(obs.ingest(&snap).unwrap().accepted);

    // Replay: same sequence.
    let report = obs.ingest(&snap).unwrap();
    assert!(!report.accepted);
    assert!(has_anomaly(
        &report,
        &LiveAnomaly::SequenceNotIncreasing { last: 5, got: 5 }
    ));
    assert_eq!(obs.processed_slot(), Some(FIRST + 7));

    // Foreign source.
    let mut foreign = snapshot(6, FIRST + 8);
    foreign.source_tag = 99;
    let report = obs.ingest(&foreign).unwrap();
    assert!(!report.accepted);
    assert!(has_anomaly(
        &report,
        &LiveAnomaly::ForeignSource {
            expected: 42,
            got: 99
        }
    ));

    // Processed regression (lagging replica): rejected, and the
    // sequence is not consumed, so a corrected retry succeeds.
    let report = obs.ingest(&snapshot(6, FIRST + 3)).unwrap();
    assert!(!report.accepted);
    assert!(has_anomaly(
        &report,
        &LiveAnomaly::ProcessedRegression {
            last: FIRST + 7,
            got: FIRST + 3
        }
    ));
    assert!(obs.ingest(&snapshot(6, FIRST + 8)).unwrap().accepted);

    // Commitment inversion and finalized regression.
    let mut inverted = snapshot(7, FIRST + 9);
    inverted.confirmed_slot = Some(FIRST + 10);
    let report = obs.ingest(&inverted).unwrap();
    assert!(!report.accepted);
    assert!(has_anomaly(&report, &LiveAnomaly::CommitmentInversion));

    let mut fin_regress = snapshot(7, FIRST + 9);
    fin_regress.finalized_slot = Some(FIRST + 2);
    let report = obs.ingest(&fin_regress).unwrap();
    assert!(!report.accepted);
    assert!(has_anomaly(
        &report,
        &LiveAnomaly::FinalizedRegression {
            last: FIRST + 4,
            got: FIRST + 2
        }
    ));
    assert_eq!(obs.finalized_slot(), Some(FIRST + 4));
}

#[test]
fn finalized_root_conflict_halts_permanently() {
    let mut obs = observer();
    let mut snap = snapshot(1, FIRST + 7);
    snap.schedule = Some(default_schedule());
    snap.finalized_slot = Some(FIRST + 4);
    snap.finalized_root = Some(sim_root(FIRST + 4));
    snap.blocks = chain(8);
    assert!(obs.ingest(&snap).unwrap().accepted);
    assert_eq!(obs.halted(), None);

    // Same finalized slot, different root: safety-shaped conflict.
    let mut conflict = snapshot(2, FIRST + 8);
    conflict.finalized_slot = Some(FIRST + 4);
    conflict.finalized_root = Some(sim_root(9_999));
    let report = obs.ingest(&conflict).unwrap();
    assert!(matches!(
        report.halted,
        Some(LiveHaltReason::FinalizedRootConflict { slot, .. }) if slot == FIRST + 4
    ));
    // Pin is never rewritten.
    assert_eq!(obs.finalized_pin(), Some((FIRST + 4, sim_root(FIRST + 4))));
    // Further snapshots are refused; fork ranking refuses too.
    let report = obs.ingest(&snapshot(3, FIRST + 9)).unwrap();
    assert!(!report.accepted);
    assert!(has_anomaly(&report, &LiveAnomaly::ObserverHalted));
    assert_eq!(obs.fork_choice().reason, LiveForkReason::Halted);
    assert_eq!(
        obs.finality_accounting().unwrap().liveness,
        LiveLiveness::Halted
    );
}

#[test]
fn finalized_ancestry_excluding_pin_halts() {
    let mut obs = observer();
    let mut snap = snapshot(1, FIRST + 3);
    snap.schedule = Some(default_schedule());
    snap.finalized_slot = Some(FIRST + 1);
    snap.finalized_root = Some(sim_root(FIRST + 1));
    snap.blocks = chain(4);
    assert!(obs.ingest(&snap).unwrap().accepted);

    // A later finalized root whose complete ancestry anchors
    // elsewhere and never visits the earlier pin.
    let mut snap = snapshot(2, FIRST + 7);
    snap.finalized_slot = Some(FIRST + 6);
    snap.finalized_root = Some(sim_root(6_006));
    snap.blocks = vec![
        block(FIRST + 5, 6_005, None),
        block(FIRST + 6, 6_006, Some((FIRST + 5, 6_005))),
    ];
    let report = obs.ingest(&snap).unwrap();
    assert!(matches!(
        report.halted,
        Some(LiveHaltReason::FinalizedAncestryExcludesPin {
            pin_slot,
            finalized_slot
        }) if pin_slot == FIRST + 1 && finalized_slot == FIRST + 6
    ));
}

#[test]
fn schedule_pinning_divergence_and_unknown_provenance() {
    let mut obs = observer();
    let mut snap = snapshot(1, FIRST + 1);
    snap.schedule = Some(default_schedule());
    assert!(obs.ingest(&snap).unwrap().accepted);
    assert_eq!(obs.scheduled_leader_at(FIRST + 5), Some(sim_validator(2)));

    // Divergent schedule for the same epoch: flagged, not adopted.
    let mut snap = snapshot(2, FIRST + 2);
    snap.schedule = Some(schedule(&[2, 2, 1, 3]));
    let report = obs.ingest(&snap).unwrap();
    assert!(report.accepted);
    assert!(report.anomalies.iter().any(|anomaly| matches!(
        anomaly,
        LiveAnomaly::ScheduleDivergedFromPinned {
            mismatched_slots: 4,
            ..
        }
    )));
    assert_eq!(obs.scheduled_leader_at(FIRST + 1), Some(sim_validator(1)));

    // Unknown provenance never gates leader checks.
    let mut obs2 = observer();
    let mut unknown = default_schedule();
    unknown.provenance = ScheduleProvenanceObservation::Unknown;
    let mut snap = snapshot(1, FIRST + 1);
    snap.schedule = Some(unknown);
    let report = obs2.ingest(&snap).unwrap();
    assert!(has_anomaly(
        &report,
        &LiveAnomaly::ScheduleUnknownProvenance { epoch: EPOCH }
    ));
    assert!(has_anomaly(
        &report,
        &LiveAnomaly::ScheduleMissingForEpoch { epoch: EPOCH }
    ));
    assert_eq!(obs2.scheduled_leader_at(FIRST + 1), None);
    assert_eq!(report.current_leader, None);

    // Malformed schedule shape: ignored, snapshot still accepted.
    let mut obs3 = observer();
    let mut bad = default_schedule();
    bad.windows[1].start_slot += 1; // gap
    let mut snap = snapshot(1, FIRST + 1);
    snap.schedule = Some(bad);
    let report = obs3.ingest(&snap).unwrap();
    assert!(report.accepted);
    assert!(has_anomaly(
        &report,
        &LiveAnomaly::ScheduleInvalidShape { epoch: EPOCH }
    ));

    // Epoch/slot mismatch against the gating schedule rejects.
    let mut obs4 = observer();
    let mut snap = snapshot(1, FIRST + SLOTS + 4);
    snap.schedule = Some(default_schedule());
    let report = obs4.ingest(&snap).unwrap();
    assert!(!report.accepted);
    assert!(has_anomaly(
        &report,
        &LiveAnomaly::EpochSlotMismatch {
            epoch: EPOCH,
            processed_slot: FIRST + SLOTS + 4
        }
    ));
}

#[test]
fn vote_account_anomalies_exclude_not_repair() {
    let mut obs = observer();
    let mut snap = snapshot(1, FIRST + 7);
    snap.schedule = Some(default_schedule());
    snap.blocks = chain(8);
    let mut accounts = accounts_at(FIRST + 7);
    // Duplicate validator (v3 twice): both copies excluded.
    accounts.push(account(3, 20, Some(FIRST + 7), Some(FIRST + 7)));
    // Future vote (v2): excluded.
    accounts[1].last_vote_slot = Some(FIRST + 99);
    // Root after last vote (v1): excluded.
    accounts[0].root_slot = Some(FIRST + 7);
    accounts[0].last_vote_slot = Some(FIRST + 5);
    snap.vote_accounts = Some(accounts);
    let report = obs.ingest(&snap).unwrap();
    assert!(report.accepted);
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, LiveAnomaly::DuplicateValidatorVoteAccounts { .. }))
    );
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, LiveAnomaly::VoteAccountFromFuture { .. }))
    );
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, LiveAnomaly::RootAfterLastVote { .. }))
    );
    assert_eq!(obs.vote_account_count(), 0);
    assert_eq!(
        report.fork_choice.unwrap().reason,
        LiveForkReason::NoStakeObserved
    );

    // Clean accounts, then a last-vote regression: support for
    // that validator is excluded, stake accounting keeps it.
    let mut snap = snapshot(2, FIRST + 8);
    snap.vote_accounts = Some(accounts_at(FIRST + 7));
    assert!(obs.ingest(&snap).unwrap().accepted);
    let mut regressed = accounts_at(FIRST + 7);
    regressed[0].last_vote_slot = Some(FIRST + 6);
    regressed[0].root_slot = Some(FIRST + 6);
    let mut snap = snapshot(3, FIRST + 9);
    snap.vote_accounts = Some(regressed);
    let report = obs.ingest(&snap).unwrap();
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| matches!(a, LiveAnomaly::LastVoteRegression { .. }))
    );
    let fork = report.fork_choice.unwrap();
    // v1 (50) excluded; v2+v3 (50) still attributed.
    assert_eq!(fork.counted_stake, 50);
    assert_eq!(fork.stale_support_excluded, 1);
}

#[test]
fn fork_ranking_taint_conflict_and_ambiguous_attribution() {
    let mut obs = observer();
    let mut snap = snapshot(1, FIRST + 7);
    snap.schedule = Some(default_schedule());
    snap.finalized_slot = Some(FIRST + 3);
    snap.finalized_root = Some(sim_root(FIRST + 3));
    // Main chain to FIRST+6, then two conflicting roots at FIRST+7.
    let mut blocks = chain(7);
    blocks.push(block(FIRST + 7, 7_001, Some((FIRST + 6, FIRST + 6))));
    blocks.push(block(FIRST + 7, 7_002, Some((FIRST + 6, FIRST + 6))));
    snap.blocks = blocks;
    // Slot-only support at the conflicted slot is ambiguous.
    snap.vote_accounts = Some(accounts_at(FIRST + 7));
    let report = obs.ingest(&snap).unwrap();
    assert!(has_anomaly(
        &report,
        &LiveAnomaly::ConflictingBlocksForSlot { slot: FIRST + 7 }
    ));
    let fork = report.fork_choice.unwrap();
    assert_eq!(fork.ambiguous_slot_attribution_excluded, 3);
    assert_eq!(fork.counted_stake, 0);
    assert_eq!(fork.observed_leader_root, None);
    assert_eq!(fork.reason, LiveForkReason::NoEligibleLeaf);
    assert!(fork.ranked_leaves.iter().all(|leaf| {
        leaf.ineligibility_reasons
            .contains(&LiveForkIneligibility::SlotConflictUnresolved)
    }));

    // Root-attributed support resolves attribution but the slot
    // conflict still makes both leaves ineligible until finalized.
    let mut accounts = accounts_at(FIRST + 7);
    for account in &mut accounts {
        account.last_vote_root = Some(sim_root(7_001));
    }
    let mut snap = snapshot(2, FIRST + 8);
    snap.vote_accounts = Some(accounts);
    let report = obs.ingest(&snap).unwrap();
    let fork = report.fork_choice.unwrap();
    assert_eq!(fork.root_attributed_validators, 3);
    assert_eq!(fork.counted_stake, 100);
    assert_eq!(fork.observed_leader_root, None);
}

#[test]
fn wrong_leader_and_incomplete_ancestry_ineligible() {
    let mut obs = observer();
    let mut snap = snapshot(1, FIRST + 7);
    snap.schedule = Some(default_schedule());
    let mut blocks = chain(7);
    // Claimed leader v3 at FIRST+7, scheduled is v2.
    let mut wrong = block(FIRST + 7, 7_001, Some((FIRST + 6, FIRST + 6)));
    wrong.claimed_leader = Some(sim_validator(3));
    blocks.push(wrong);
    // Orphan whose parent was never supplied.
    blocks.push(block(FIRST + 7, 7_003, Some((FIRST + 6, 8_888))));
    snap.blocks = blocks;
    let mut accounts = accounts_at(FIRST + 7);
    accounts[0].last_vote_root = Some(sim_root(7_001));
    accounts[1].last_vote_root = Some(sim_root(7_003));
    accounts[2].last_vote_slot = Some(FIRST + 6);
    accounts[2].root_slot = Some(FIRST + 6);
    snap.vote_accounts = Some(accounts);
    let report = obs.ingest(&snap).unwrap();
    assert!(report.anomalies.iter().any(|a| matches!(
        a,
        LiveAnomaly::BlockWrongLeader { slot, .. } if *slot == FIRST + 7
    )));
    let fork = report.fork_choice.unwrap();
    assert_eq!(fork.observed_leader_root, None);
    let wrong_leaf = fork
        .ranked_leaves
        .iter()
        .find(|leaf| leaf.root == sim_root(7_001))
        .unwrap();
    assert!(
        wrong_leaf
            .ineligibility_reasons
            .contains(&LiveForkIneligibility::WrongLeader)
    );
    let orphan = fork
        .ranked_leaves
        .iter()
        .find(|leaf| leaf.root == sim_root(7_003))
        .unwrap();
    assert!(
        orphan
            .ineligibility_reasons
            .contains(&LiveForkIneligibility::IncompleteAncestry)
    );
}

#[test]
fn skipped_slots_exact_inside_coverage_only() {
    let mut obs = observer();
    let mut snap = snapshot(1, FIRST + 11);
    snap.schedule = Some(default_schedule());
    snap.finalized_slot = Some(FIRST + 11);
    snap.finalized_root = Some(sim_root(FIRST + 11));
    // Produce all except FIRST+5 (v2 window) and FIRST+9, FIRST+10
    // (v1 window). Chain parent links skip the gaps.
    let produced: Vec<u64> = (0..12)
        .map(|i| FIRST + i)
        .filter(|slot| ![FIRST + 5, FIRST + 9, FIRST + 10].contains(slot))
        .collect();
    snap.blocks = produced
        .iter()
        .enumerate()
        .map(|(i, slot)| {
            let parent = if i == 0 {
                None
            } else {
                Some((produced[i - 1], produced[i - 1]))
            };
            block(*slot, *slot, parent)
        })
        .collect();
    snap.block_coverage_from_slot = Some(FIRST);
    let report = obs.ingest(&snap).unwrap();
    let skipped = report.skipped.unwrap();
    assert_eq!(skipped.scheduled_slots, 12);
    assert_eq!(skipped.produced_slots, 9);
    assert_eq!(skipped.skipped_slots, 3);
    assert_eq!(
        skipped.skipped_sample,
        vec![
            (FIRST + 5, sim_validator(2)),
            (FIRST + 9, sim_validator(1)),
            (FIRST + 10, sim_validator(1)),
        ]
    );
    assert_eq!(
        skipped.skipped_by_leader,
        vec![(sim_validator(1), 2), (sim_validator(2), 1)]
    );
    assert_eq!(skipped.unscheduled_slots, 0);
}

#[test]
fn finality_stall_and_supermajority_edges() {
    let config = LiveObserverConfig {
        stall_threshold_slots: 4,
        ..LiveObserverConfig::default()
    };
    let mut obs = LiveClusterObserver::new(42, config).unwrap();
    let mut snap = snapshot(1, FIRST + 7);
    snap.schedule = Some(default_schedule());
    snap.finalized_slot = Some(FIRST + 4);
    snap.finalized_root = Some(sim_root(FIRST + 4));
    snap.blocks = chain(8);
    snap.confirmed_slot = Some(FIRST + 6);
    // Exactly 2/3 rooted is not a strict supermajority: stakes
    // 50+30 rooted of 120 total (v3 has 40, not rooted).
    snap.vote_accounts = Some(vec![
        account(1, 50, Some(FIRST + 4), Some(FIRST + 6)),
        account(2, 30, Some(FIRST + 4), Some(FIRST + 6)),
        account(3, 40, Some(FIRST + 1), Some(FIRST + 2)),
    ]);
    let report = obs.ingest(&snap).unwrap();
    let finality = report.finality.unwrap();
    assert_eq!(finality.stake_rooted_at_or_past_finalized, 80);
    assert!(!finality.supermajority_rooted_model);
    assert_eq!(finality.liveness, LiveLiveness::LiveModel);

    // Processed advances 4 more slots, finalized does not: stall.
    let report = obs.ingest(&snapshot(2, FIRST + 11)).unwrap();
    let finality = report.finality.unwrap();
    assert_eq!(finality.slots_since_finalized_advance, 4);
    assert_eq!(finality.liveness, LiveLiveness::StalledModel);
    // Vote accounts were not refreshed: age is reported, not hidden.
    assert_eq!(finality.vote_accounts_age_slots, Some(4));
}

#[test]
fn cross_source_comparison() {
    let mut a = snapshot(1, FIRST + 7);
    a.finalized_slot = Some(FIRST + 4);
    a.finalized_root = Some(sim_root(FIRST + 4));
    a.confirmed_slot = Some(FIRST + 6);
    a.schedule = Some(default_schedule());
    a.vote_accounts = Some(accounts_at(FIRST + 7));

    let mut b = a.clone();
    b.source_tag = 43;
    b.processed_slot = FIRST + 5; // lagging processed is agreement
    let comparison = compare_live_sources(&a, &b).unwrap();
    assert_eq!(comparison.verdict, LiveSourceComparisonVerdict::Agree);
    assert_eq!(comparison.processed_delta, 2);

    b.finalized_root = Some(sim_root(9_999));
    let comparison = compare_live_sources(&a, &b).unwrap();
    assert_eq!(
        comparison.verdict,
        LiveSourceComparisonVerdict::FinalizedConflict
    );
    assert!(comparison.finalized_root_conflict);

    let mut c = a.clone();
    c.schedule = Some(schedule(&[2, 2, 1, 3]));
    let comparison = compare_live_sources(&a, &c).unwrap();
    assert_eq!(comparison.verdict, LiveSourceComparisonVerdict::Divergent);
    assert_eq!(comparison.schedule.unwrap().mismatched_slots, 4);
}

#[test]
fn runtime_bound_observer_cross_checks() {
    let snapshot_stake = StakeSnapshot::new(
        EPOCH,
        vec![
            StakeEntry {
                validator: sim_validator(1),
                stake_lamports: 50,
            },
            StakeEntry {
                validator: sim_validator(2),
                stake_lamports: 30,
            },
            StakeEntry {
                validator: sim_validator(3),
                stake_lamports: 20,
            },
        ],
    )
    .unwrap();
    let windows: Vec<LeaderWindow> = [1u64, 2, 1, 3]
        .iter()
        .enumerate()
        .map(|(i, leader)| LeaderWindow {
            start_slot: FIRST + (i as u64) * 4,
            slot_count: 4,
            leader: sim_validator(*leader),
        })
        .collect();
    let leader_schedule = LeaderSchedule::new(
        EPOCH,
        FIRST,
        SLOTS,
        ScheduleProvenance::ImportedCanonical,
        windows,
    )
    .unwrap();
    let runtime = ConsensusRuntime::new(
        snapshot_stake,
        leader_schedule,
        ConsensusRuntimeConfig::default(),
    )
    .unwrap();
    let mut live =
        LiveConsensusObserver::from_runtime(&runtime, 42, LiveObserverConfig::default()).unwrap();
    assert_eq!(live.bound_epoch(), EPOCH);
    // Runtime schedule is pinned before any live snapshot.
    assert_eq!(live.scheduled_leader_at(FIRST + 5), Some(sim_validator(2)));

    let mut snap = snapshot(1, FIRST + 7);
    snap.schedule = Some(default_schedule());
    snap.vote_accounts = Some(accounts_at(FIRST + 7));
    snap.blocks = chain(8);
    snap.finalized_slot = Some(FIRST + 4);
    snap.finalized_root = Some(sim_root(FIRST + 4));
    let report = live.ingest(&snap).unwrap();
    assert!(report.ingest.accepted);
    assert_eq!(report.schedule_matches_runtime, Some(true));
    assert_eq!(report.stake_matches_runtime, Some(true));
    assert_eq!(report.unknown_live_validators, 0);
    assert_eq!(
        live.fork_choice().observed_leader_root,
        Some(sim_root(FIRST + 7))
    );

    // Divergent live schedule + unknown validator: cross-checks
    // flag both, pinned runtime schedule still gates leaders.
    let mut snap = snapshot(2, FIRST + 8);
    snap.schedule = Some(schedule(&[2, 2, 1, 3]));
    let mut accounts = accounts_at(FIRST + 8);
    accounts.push(account(9, 10, Some(FIRST + 8), Some(FIRST + 8)));
    snap.vote_accounts = Some(accounts);
    let report = live.ingest(&snap).unwrap();
    assert_eq!(report.schedule_matches_runtime, Some(false));
    assert_eq!(report.stake_matches_runtime, Some(false));
    assert_eq!(report.unknown_live_validators, 1);
    assert_eq!(live.scheduled_leader_at(FIRST + 1), Some(sim_validator(1)));
}

#[test]
fn proposal_conversion_downgrades_trust() {
    let proposal = AuthenticatedShapedProposal {
        slot: FIRST + 1,
        root: sim_root(5),
        parent_root: Some(sim_root(4)),
        claimed_leader: sim_validator(1),
        auth: AuthShapeStatus::CallerAssertedVerified,
        proof_digest: Some([7u8; 32]),
    };
    assert!(proposal.is_decision_eligible());
    let observed = live_block_from_proposal(&proposal);
    assert_eq!(observed.slot, FIRST + 1);
    assert_eq!(observed.claimed_leader, Some(sim_validator(1)));
    // The live type carries no auth field at all: conversion can
    // only downgrade trust, never upgrade it.
}

#[test]
fn bounds_are_errors_not_panics() {
    let mut obs = observer();
    let mut snap = snapshot(1, FIRST + 1);
    snap.blocks = (0..=MAX_LIVE_BLOCKS_PER_SNAPSHOT as u64)
        .map(|i| block(FIRST, i, None))
        .collect();
    assert!(matches!(
        obs.ingest(&snap),
        Err(VoteObserveError::TooManyObservations { .. })
    ));
    let mut snap = snapshot(1, FIRST + 1);
    snap.vote_accounts = Some(
        (0..=MAX_LIVE_VOTE_ACCOUNTS as u64)
            .map(|i| account(i + 1, 1, None, None))
            .collect(),
    );
    assert!(matches!(
        obs.ingest(&snap),
        Err(VoteObserveError::TooManyObservations { .. })
    ));
}

#[test]
fn epoch_transition_with_prefetched_schedule() {
    let mut obs = observer();
    // Prefetch next epoch's schedule while still in EPOCH.
    let next_schedule = ObservedLeaderSchedule {
        epoch: EPOCH + 1,
        first_slot: FIRST + SLOTS,
        slots_per_epoch: SLOTS,
        provenance: ScheduleProvenanceObservation::ImportedCanonicalShape,
        windows: [3u64, 1, 2, 1]
            .iter()
            .enumerate()
            .map(|(i, leader)| ObservedLeaderWindow {
                start_slot: FIRST + SLOTS + (i as u64) * 4,
                slot_count: 4,
                leader: sim_validator(*leader),
            })
            .collect(),
    };
    let mut snap = snapshot(1, FIRST + 15);
    snap.schedule = Some(default_schedule());
    assert!(obs.ingest(&snap).unwrap().accepted);
    let mut snap = snapshot(2, FIRST + 15);
    snap.schedule = Some(next_schedule);
    let report = obs.ingest(&snap).unwrap();
    assert!(report.accepted, "anomalies: {:?}", report.anomalies);
    assert_eq!(report.anomaly_count, 0);

    // Cross into the next epoch: prefetched schedule gates leaders,
    // old epoch schedule is pruned.
    let mut snap = snapshot(3, FIRST + SLOTS + 1);
    snap.epoch = EPOCH + 1;
    let report = obs.ingest(&snap).unwrap();
    assert!(report.accepted, "anomalies: {:?}", report.anomalies);
    assert_eq!(report.current_leader, Some(sim_validator(3)));
    assert!(obs.pinned_schedule(EPOCH).is_none());
    assert!(obs.pinned_schedule(EPOCH + 1).is_some());

    // Epoch regression is rejected.
    let report = obs.ingest(&snapshot(4, FIRST + SLOTS + 2)).unwrap();
    assert!(!report.accepted);
    assert!(has_anomaly(
        &report,
        &LiveAnomaly::EpochRegression {
            last: EPOCH + 1,
            got: EPOCH
        }
    ));
}

#[test]
fn delinquent_and_stale_support_excluded_from_fork() {
    let config = LiveObserverConfig {
        max_vote_age_slots: 2,
        ..LiveObserverConfig::default()
    };
    let mut obs = LiveClusterObserver::new(42, config).unwrap();
    let mut snap = snapshot(1, FIRST + 7);
    snap.schedule = Some(default_schedule());
    snap.blocks = chain(8);
    let mut accounts = accounts_at(FIRST + 7);
    accounts[0].delinquent = true; // v1, stake 50
    accounts[1].last_vote_slot = Some(FIRST + 3); // v2 stale (age 4 > 2)
    accounts[1].root_slot = Some(FIRST + 3);
    // v3 (20) votes the tip by root.
    accounts[2].last_vote_root = Some(sim_root(FIRST + 7));
    snap.vote_accounts = Some(accounts);
    let report = obs.ingest(&snap).unwrap();
    let fork = report.fork_choice.unwrap();
    assert_eq!(fork.delinquent_support_excluded, 1);
    assert_eq!(fork.stale_support_excluded, 1);
    assert_eq!(fork.counted_stake, 20);
    assert_eq!(fork.observed_leader_root, Some(sim_root(FIRST + 7)));
    let finality = report.finality.unwrap();
    assert_eq!(finality.delinquent_stake, 50);
    assert_eq!(finality.delinquent_count, 1);
}
