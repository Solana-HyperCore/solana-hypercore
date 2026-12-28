#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Validator consensus decision-layer tests.
//!
//! Observe-only: nothing here casts, signs, or sends a vote, touches
//! keys/stake/mainnet, or claims canonical Tower/Alpenglow/Votor
//! behaviour. Inputs are authenticated-*shaped* and caller-asserted;
//! assertions cover fail-closed handling of unauthenticated,
//! equivocating, wrong-leader, stale, and otherwise adversarial
//! inputs, hardened leader-schedule comparison, lockout/finality/
//! fork-choice model decisions, and the BLS established-library gate.

use shc_core::consensus_model::{
    AlpenglowCertificateKind, AlpenglowVote, AlpenglowVoteKind, LeaderSchedule, LeaderWindow,
    ScheduleProvenance, StakeEntry as ModelStakeEntry, StakeSnapshot, sim_validator,
};
use shc_core::consensus_runtime::{
    AuthShapeStatus, AuthenticatedShapedProposal, AuthenticatedShapedTowerVote,
    AuthenticatedShapedVote, BlsCertificateShape, BlsGateStatus, CandidateAncestor,
    ConsensusRuntime, ConsensusRuntimeConfig, ConsensusRuntimeError, DoubleVoteClassification,
    FinalityDecision, ForkDecisionReason, ForkIneligibilityReason, LeaderScheduleComparisonVerdict,
    LockoutDecision, RawLeaderSchedule, SimBlockRoot, SwitchThresholdModel, TowerDecisionState,
    account_leader_schedule_stake, bls_gate_status, classify_vote_pair, compare_leader_schedules,
    compare_raw_leader_schedules, decide_finality, decide_fork_choice, decide_lockout,
    detect_double_votes, require_bls_certificate_verification, sim_root,
    validate_raw_leader_schedule,
};
use shc_core::vote_observe::{self, VoteObserveError};

const EPOCH: u64 = 7;
const FIRST: u64 = 1_000;

fn snapshot(stakes: &[u64]) -> StakeSnapshot {
    StakeSnapshot::new(
        EPOCH,
        stakes
            .iter()
            .enumerate()
            .map(|(i, stake)| ModelStakeEntry {
                validator: sim_validator(i as u64 + 1),
                stake_lamports: *stake,
            })
            .collect(),
    )
    .unwrap()
}

/// Windows of 4 slots led by `leaders` in order from FIRST.
fn schedule(leaders: &[u64]) -> LeaderSchedule {
    schedule_with_provenance(leaders, ScheduleProvenance::ImportedCanonical)
}

fn schedule_with_provenance(leaders: &[u64], provenance: ScheduleProvenance) -> LeaderSchedule {
    let windows = leaders
        .iter()
        .enumerate()
        .map(|(i, leader)| LeaderWindow {
            start_slot: FIRST + (i as u64) * 4,
            slot_count: 4,
            leader: sim_validator(*leader),
        })
        .collect();
    LeaderSchedule::new(
        EPOCH,
        FIRST,
        (leaders.len() as u64) * 4,
        provenance,
        windows,
    )
    .unwrap()
}

fn raw_schedule(
    epoch: u64,
    first_slot: u64,
    slots_per_epoch: u64,
    provenance: ScheduleProvenance,
    windows: Vec<(u64, u64, u64)>,
) -> RawLeaderSchedule {
    RawLeaderSchedule {
        epoch,
        first_slot,
        slots_per_epoch,
        provenance,
        windows: windows
            .into_iter()
            .map(|(start_slot, slot_count, leader)| LeaderWindow {
                start_slot,
                slot_count,
                leader: sim_validator(leader),
            })
            .collect(),
    }
}

fn digest(n: u8) -> Option<[u8; 32]> {
    Some([n.max(1); 32])
}

fn vote(
    validator: u64,
    slot: u64,
    kind: AlpenglowVoteKind,
    root: Option<SimBlockRoot>,
) -> AuthenticatedShapedVote {
    AuthenticatedShapedVote {
        vote: AlpenglowVote {
            validator: sim_validator(validator),
            slot,
            kind,
            root,
        },
        observed_at_slot: Some(slot),
        auth: AuthShapeStatus::CallerAssertedVerified,
        proof_digest: digest(0xD1),
    }
}

fn notarize(validator: u64, slot: u64, root: SimBlockRoot) -> AuthenticatedShapedVote {
    vote(validator, slot, AlpenglowVoteKind::Notarize, Some(root))
}

fn finalize(validator: u64, slot: u64, root: SimBlockRoot) -> AuthenticatedShapedVote {
    vote(validator, slot, AlpenglowVoteKind::Finalize, Some(root))
}

fn skip(validator: u64, slot: u64) -> AuthenticatedShapedVote {
    vote(validator, slot, AlpenglowVoteKind::Skip, None)
}

fn proposal(
    slot: u64,
    root: SimBlockRoot,
    parent_root: Option<SimBlockRoot>,
    claimed_leader: u64,
) -> AuthenticatedShapedProposal {
    AuthenticatedShapedProposal {
        slot,
        root,
        parent_root,
        claimed_leader: sim_validator(claimed_leader),
        auth: AuthShapeStatus::CallerAssertedVerified,
        proof_digest: digest(0xD2),
    }
}

fn tower_vote(
    slot: u64,
    root: SimBlockRoot,
    confirmation_count: u32,
) -> AuthenticatedShapedTowerVote {
    AuthenticatedShapedTowerVote {
        slot,
        root,
        confirmation_count,
        auth: AuthShapeStatus::CallerAssertedVerified,
        proof_digest: digest(0xD3),
    }
}

// ---------------------------------------------------------------------
// Leader schedule comparison hardening
// ---------------------------------------------------------------------

#[test]
fn schedule_identical_is_equivalent() {
    let a = schedule(&[1, 2, 1, 3]);
    let report = compare_leader_schedules(&a, &a.clone()).unwrap();
    assert_eq!(report.verdict, LeaderScheduleComparisonVerdict::Equivalent);
    assert_eq!(report.matching_slots, 16);
    assert_eq!(report.mismatched_slots, 0);
    assert_eq!(report.first_divergence, None);
    assert!(report.provenance_matches);
}

#[test]
fn schedule_merged_run_is_equivalent_assignment_noncanonical_shape() {
    // Same per-slot leaders, one side merged into an 8-slot run.
    let split = raw_schedule(
        EPOCH,
        FIRST,
        8,
        ScheduleProvenance::ImportedCanonical,
        vec![(FIRST, 4, 1), (FIRST + 4, 4, 1)],
    );
    let merged = raw_schedule(
        EPOCH,
        FIRST,
        8,
        ScheduleProvenance::ImportedCanonical,
        vec![(FIRST, 8, 1)],
    );
    let report = compare_raw_leader_schedules(&split, &merged).unwrap();
    assert_eq!(
        report.verdict,
        LeaderScheduleComparisonVerdict::EquivalentAssignmentNoncanonicalShape
    );
    assert_eq!(report.matching_slots, 8);
    assert_eq!(report.noncanonical_windows_b, 1);
    assert_eq!(
        validate_raw_leader_schedule(&merged).unwrap().window_count,
        1
    );
}

#[test]
fn schedule_divergence_counts_runs_and_first_divergence() {
    let a = schedule(&[1, 2, 1, 2]);
    let b = schedule(&[1, 3, 1, 3]);
    let report = compare_leader_schedules(&a, &b).unwrap();
    assert_eq!(report.verdict, LeaderScheduleComparisonVerdict::Divergent);
    assert_eq!(report.matching_slots, 8);
    assert_eq!(report.mismatched_slots, 8);
    assert_eq!(report.divergence_runs, 2);
    let first = report.first_divergence.unwrap();
    assert_eq!(first.slot, FIRST + 4);
    assert_eq!(first.leader_a, sim_validator(2));
    assert_eq!(first.leader_b, sim_validator(3));
    assert_eq!(first.run_slots, 4);
}

#[test]
fn schedule_provenance_mismatch_never_cleanly_equivalent() {
    let imported = schedule(&[1, 2]);
    let simulated =
        schedule_with_provenance(&[1, 2], ScheduleProvenance::SimulationSeeded { seed: 42 });
    let report = compare_leader_schedules(&imported, &simulated).unwrap();
    assert_eq!(
        report.verdict,
        LeaderScheduleComparisonVerdict::EquivalentAssignmentProvenanceMismatch
    );
    assert_eq!(report.mismatched_slots, 0);
    assert!(!report.provenance_matches);

    // Two simulations with different seeds also mismatch.
    let other_seed =
        schedule_with_provenance(&[1, 2], ScheduleProvenance::SimulationSeeded { seed: 43 });
    let report = compare_leader_schedules(&simulated, &other_seed).unwrap();
    assert_eq!(
        report.verdict,
        LeaderScheduleComparisonVerdict::EquivalentAssignmentProvenanceMismatch
    );
}

#[test]
fn schedule_incomparable_on_epoch_or_range_mismatch() {
    let a = RawLeaderSchedule::from_schedule(&schedule(&[1, 2]));
    for (epoch, first, slots) in [
        (EPOCH + 1, FIRST, 8),
        (EPOCH, FIRST + 8, 8),
        (EPOCH, FIRST, 12),
    ] {
        let windows = (0..slots / 4)
            .map(|i| (first + i * 4, 4, 1))
            .collect::<Vec<_>>();
        let b = raw_schedule(
            epoch,
            first,
            slots,
            ScheduleProvenance::ImportedCanonical,
            windows,
        );
        let report = compare_raw_leader_schedules(&a, &b).unwrap();
        assert_eq!(
            report.verdict,
            LeaderScheduleComparisonVerdict::Incomparable,
            "epoch={epoch} first={first} slots={slots}"
        );
        assert!(report.incomparable_reason.is_some());
        assert_eq!(report.mismatched_slots, 0);
    }
}

#[test]
fn schedule_raw_validation_rejects_adversarial_shapes() {
    let cases: Vec<RawLeaderSchedule> = vec![
        // Gap.
        raw_schedule(
            EPOCH,
            FIRST,
            8,
            ScheduleProvenance::ImportedCanonical,
            vec![(FIRST, 4, 1), (FIRST + 8, 4, 2)],
        ),
        // Overlap.
        raw_schedule(
            EPOCH,
            FIRST,
            8,
            ScheduleProvenance::ImportedCanonical,
            vec![(FIRST, 4, 1), (FIRST + 2, 4, 2), (FIRST + 6, 2, 1)],
        ),
        // Zero-size window.
        raw_schedule(
            EPOCH,
            FIRST,
            8,
            ScheduleProvenance::ImportedCanonical,
            vec![(FIRST, 0, 1), (FIRST, 8, 1)],
        ),
        // Reordered windows.
        raw_schedule(
            EPOCH,
            FIRST,
            8,
            ScheduleProvenance::ImportedCanonical,
            vec![(FIRST + 4, 4, 2), (FIRST, 4, 1)],
        ),
        // Short coverage.
        raw_schedule(
            EPOCH,
            FIRST,
            12,
            ScheduleProvenance::ImportedCanonical,
            vec![(FIRST, 4, 1), (FIRST + 4, 4, 2)],
        ),
        // Past epoch end.
        raw_schedule(
            EPOCH,
            FIRST,
            8,
            ScheduleProvenance::ImportedCanonical,
            vec![(FIRST, 4, 1), (FIRST + 4, 8, 2)],
        ),
        // Empty windows.
        raw_schedule(
            EPOCH,
            FIRST,
            8,
            ScheduleProvenance::ImportedCanonical,
            vec![],
        ),
        // Zero epoch length.
        raw_schedule(
            EPOCH,
            FIRST,
            0,
            ScheduleProvenance::ImportedCanonical,
            vec![],
        ),
        // Epoch range overflow.
        raw_schedule(
            EPOCH,
            u64::MAX - 3,
            8,
            ScheduleProvenance::ImportedCanonical,
            vec![(u64::MAX - 3, 4, 1)],
        ),
        // Window end overflow.
        raw_schedule(
            EPOCH,
            FIRST,
            u64::MAX - FIRST,
            ScheduleProvenance::ImportedCanonical,
            vec![(FIRST, u64::MAX, 1)],
        ),
    ];
    for (index, case) in cases.iter().enumerate() {
        assert!(
            matches!(
                validate_raw_leader_schedule(case),
                Err(ConsensusRuntimeError::InvalidRawLeaderSchedule(_))
            ),
            "case {index} must be rejected"
        );
        // Comparison against an invalid schedule is an error, never
        // a verdict.
        let good = RawLeaderSchedule::from_schedule(&schedule(&[1, 2]));
        assert!(
            compare_raw_leader_schedules(&good, case).is_err(),
            "case {index}"
        );
    }
}

#[test]
fn schedule_window_count_bound_enforced() {
    let windows = (0..=262_144u64)
        .map(|i| (FIRST + i * 4, 4, 1))
        .collect::<Vec<_>>();
    let too_many = raw_schedule(
        EPOCH,
        FIRST,
        262_145 * 4,
        ScheduleProvenance::ImportedCanonical,
        windows,
    );
    assert!(matches!(
        validate_raw_leader_schedule(&too_many),
        Err(ConsensusRuntimeError::InvalidRawLeaderSchedule(_))
    ));
}

#[test]
fn schedule_huge_epoch_compares_by_intervals_not_slots() {
    // 2^40 slots in two windows: per-slot iteration would hang;
    // the interval sweep must answer exactly and immediately.
    let slots = 1u64 << 40;
    let a = raw_schedule(
        EPOCH,
        FIRST,
        slots,
        ScheduleProvenance::ImportedCanonical,
        vec![(FIRST, slots / 2, 1), (FIRST + slots / 2, slots / 2, 2)],
    );
    let b = raw_schedule(
        EPOCH,
        FIRST,
        slots,
        ScheduleProvenance::ImportedCanonical,
        vec![(FIRST, slots / 2, 1), (FIRST + slots / 2, slots / 2, 3)],
    );
    let report = compare_raw_leader_schedules(&a, &b).unwrap();
    assert_eq!(report.matching_slots, slots / 2);
    assert_eq!(report.mismatched_slots, slots / 2);
    assert_eq!(report.divergence_runs, 1);
    assert_eq!(report.first_divergence.unwrap().run_slots, slots / 2);
}

#[test]
fn schedule_stake_accounting_flags_unknown_and_zero_leaders() {
    let snap = snapshot(&[50, 0, 50]);
    let raw = raw_schedule(
        EPOCH,
        FIRST,
        16,
        ScheduleProvenance::ImportedCanonical,
        vec![
            (FIRST, 4, 1),
            (FIRST + 4, 4, 2), // zero stake
            (FIRST + 8, 4, 9), // unknown
            (FIRST + 12, 4, 3),
        ],
    );
    let report = account_leader_schedule_stake(&snap, &raw).unwrap();
    assert_eq!(report.zero_stake_leader_slots, 4);
    assert_eq!(report.unknown_leader_slots, 4);
    assert_eq!(report.unknown_leaders, vec![sim_validator(9)]);
    assert_eq!(report.slots_per_leader.len(), 4);
}

#[test]
fn runtime_schedule_comparison_and_stake_accounting() {
    let runtime = ConsensusRuntime::new(
        snapshot(&[50, 50]),
        schedule(&[1, 2]),
        ConsensusRuntimeConfig::default(),
    )
    .unwrap();
    let other = raw_schedule(
        EPOCH,
        FIRST,
        8,
        ScheduleProvenance::ImportedCanonical,
        vec![(FIRST, 4, 1), (FIRST + 4, 4, 1)],
    );
    let report = runtime.compare_raw_schedule(&other).unwrap();
    assert_eq!(report.verdict, LeaderScheduleComparisonVerdict::Divergent);
    assert_eq!(report.mismatched_slots, 4);
    let accounting = runtime.schedule_stake_accounting().unwrap();
    assert_eq!(accounting.unknown_leader_slots, 0);
    assert_eq!(accounting.zero_stake_leader_slots, 0);
}

// ---------------------------------------------------------------------
// Lockout decision
// ---------------------------------------------------------------------

fn ancestor(slot: u64, root: SimBlockRoot) -> CandidateAncestor {
    CandidateAncestor { slot, root }
}

#[test]
fn lockout_candidate_extending_locked_fork() {
    let (root_a, root_b) = (sim_root(1), sim_root(2));
    let report = decide_lockout(
        Some(ancestor(90, root_a)),
        &[tower_vote(100, root_b, 3)],
        &[
            ancestor(90, root_a),
            ancestor(100, root_b),
            ancestor(104, sim_root(3)),
        ],
        104,
        104,
        None,
    )
    .unwrap();
    assert_eq!(report.decision, LockoutDecision::CandidateExtendsLockedFork);
    assert!(report.conflicting_locked_slots.is_empty());
}

#[test]
fn lockout_expiry_boundary_is_exact() {
    // Locked vote at 100, count 3 => lockout 8, last locked 108.
    let locked = sim_root(1);
    let candidate = [ancestor(104, sim_root(2))];
    let blocked = decide_lockout(
        None,
        &[tower_vote(100, locked, 3)],
        &candidate,
        104,
        108,
        None,
    )
    .unwrap();
    assert_eq!(
        blocked.decision,
        LockoutDecision::BlockedByLockout {
            blocking_slot: 100,
            last_locked_out_slot: 108,
            earliest_switch_slot: Some(109),
        }
    );
    let allowed = decide_lockout(
        None,
        &[tower_vote(100, locked, 3)],
        &candidate,
        104,
        109,
        None,
    )
    .unwrap();
    assert_eq!(
        allowed.decision,
        LockoutDecision::SwitchAllowedAfterLockoutExpiry
    );
    assert_eq!(allowed.earliest_switch_slot, Some(109));
    assert_eq!(allowed.conflicting_locked_slots, vec![100]);
}

#[test]
fn lockout_root_conflict_never_expires_or_thresholds() {
    let report = decide_lockout(
        Some(ancestor(90, sim_root(1))),
        &[],
        &[ancestor(104, sim_root(2))],
        104,
        1_000_000,
        Some(SwitchThresholdModel {
            candidate_support_stake: 100,
            total_stake: 100,
            threshold_percent: 1,
        }),
    )
    .unwrap();
    assert_eq!(
        report.decision,
        LockoutDecision::BlockedByRoot { root_slot: 90 }
    );
}

#[test]
fn lockout_same_slot_different_root_and_skipped_slot_conflict() {
    // Same slot, different root: ancestry by slot alone would pass;
    // exact (slot, root) containment must conflict.
    let same_slot = decide_lockout(
        None,
        &[tower_vote(100, sim_root(1), 5)],
        &[ancestor(100, sim_root(2))],
        100,
        100,
        None,
    )
    .unwrap();
    assert!(matches!(
        same_slot.decision,
        LockoutDecision::BlockedByLockout { .. }
    ));
    // Candidate fork jumps over the locked slot entirely.
    let skipped = decide_lockout(
        None,
        &[tower_vote(100, sim_root(1), 5)],
        &[ancestor(96, sim_root(3)), ancestor(104, sim_root(2))],
        104,
        104,
        None,
    )
    .unwrap();
    assert!(matches!(
        skipped.decision,
        LockoutDecision::BlockedByLockout { .. }
    ));
    assert_eq!(skipped.conflicting_locked_slots, vec![100]);
}

#[test]
fn lockout_invalid_tower_fails_closed() {
    let candidate = [ancestor(104, sim_root(2))];
    let mut unauthenticated = tower_vote(100, sim_root(1), 3);
    unauthenticated.auth = AuthShapeStatus::ProofPresentUnverified;
    let mut zero_digest = tower_vote(100, sim_root(1), 3);
    zero_digest.proof_digest = Some([0u8; 32]);
    let cases: Vec<(Option<CandidateAncestor>, Vec<AuthenticatedShapedTowerVote>)> = vec![
        // Non-monotonic slots.
        (
            None,
            vec![
                tower_vote(100, sim_root(1), 3),
                tower_vote(99, sim_root(2), 2),
            ],
        ),
        // Zero confirmation count.
        (None, vec![tower_vote(100, sim_root(1), 0)]),
        // Count above root.
        (None, vec![tower_vote(100, sim_root(1), 33)]),
        // Counts not decreasing toward tip.
        (
            None,
            vec![
                tower_vote(96, sim_root(1), 2),
                tower_vote(100, sim_root(2), 2),
            ],
        ),
        // Root not before first lockout.
        (
            Some(ancestor(100, sim_root(9))),
            vec![tower_vote(100, sim_root(1), 3)],
        ),
        // Last voted slot in the future.
        (None, vec![tower_vote(200, sim_root(1), 3)]),
        // Unauthenticated-shaped tower vote.
        (None, vec![unauthenticated]),
        // Zero proof digest.
        (None, vec![zero_digest]),
    ];
    for (index, (root, votes)) in cases.iter().enumerate() {
        let report = decide_lockout(*root, votes, &candidate, 104, 104, None).unwrap();
        assert_eq!(
            report.decision,
            LockoutDecision::InvalidTower,
            "case {index} must fail closed"
        );
    }
}

#[test]
fn lockout_switch_threshold_model_and_invalid_parameters() {
    let candidate = [ancestor(104, sim_root(2))];
    let tower = [tower_vote(100, sim_root(1), 10)];
    let met = decide_lockout(
        None,
        &tower,
        &candidate,
        104,
        104,
        Some(SwitchThresholdModel {
            candidate_support_stake: 38,
            total_stake: 100,
            threshold_percent: 38,
        }),
    )
    .unwrap();
    assert_eq!(met.decision, LockoutDecision::SwitchAllowedByThresholdModel);
    let not_met = decide_lockout(
        None,
        &tower,
        &candidate,
        104,
        104,
        Some(SwitchThresholdModel {
            candidate_support_stake: 37,
            total_stake: 100,
            threshold_percent: 38,
        }),
    )
    .unwrap();
    assert!(matches!(
        not_met.decision,
        LockoutDecision::BlockedByLockout { .. }
    ));
    for model in [
        SwitchThresholdModel {
            candidate_support_stake: 0,
            total_stake: 0,
            threshold_percent: 38,
        },
        SwitchThresholdModel {
            candidate_support_stake: 101,
            total_stake: 100,
            threshold_percent: 38,
        },
        SwitchThresholdModel {
            candidate_support_stake: 50,
            total_stake: 100,
            threshold_percent: 0,
        },
        SwitchThresholdModel {
            candidate_support_stake: 50,
            total_stake: 100,
            threshold_percent: 101,
        },
    ] {
        assert!(matches!(
            decide_lockout(None, &tower, &candidate, 104, 104, Some(model)),
            Err(ConsensusRuntimeError::InvalidDecisionInput(_))
        ));
    }
}

#[test]
fn lockout_malformed_ancestry_rejected() {
    let tower = [tower_vote(100, sim_root(1), 3)];
    // Empty.
    assert!(decide_lockout(None, &tower, &[], 104, 104, None).is_err());
    // Non-increasing slots.
    assert!(
        decide_lockout(
            None,
            &tower,
            &[ancestor(104, sim_root(2)), ancestor(104, sim_root(3))],
            104,
            104,
            None
        )
        .is_err()
    );
    // Duplicate root.
    assert!(
        decide_lockout(
            None,
            &tower,
            &[ancestor(100, sim_root(2)), ancestor(104, sim_root(2))],
            104,
            104,
            None
        )
        .is_err()
    );
    // Does not end at candidate slot.
    assert!(decide_lockout(None, &tower, &[ancestor(100, sim_root(2))], 104, 104, None).is_err());
    // Candidate in the future.
    assert!(decide_lockout(None, &tower, &[ancestor(200, sim_root(2))], 200, 104, None).is_err());
    // Over bound.
    let huge: Vec<CandidateAncestor> = (0..4_097u64)
        .map(|i| ancestor(i, sim_root(i + 1)))
        .collect();
    assert!(decide_lockout(None, &tower, &huge, 4_096, 4_096, None).is_err());
}

#[test]
fn lockout_expiry_overflow_never_switchable() {
    let tower_slot = u64::MAX - 10;
    let report = decide_lockout(
        None,
        &[tower_vote(tower_slot, sim_root(1), 32)],
        &[ancestor(u64::MAX - 5, sim_root(2))],
        u64::MAX - 5,
        u64::MAX,
        None,
    )
    .unwrap();
    assert!(matches!(
        report.decision,
        LockoutDecision::BlockedByLockout {
            earliest_switch_slot: None,
            ..
        }
    ));
    assert_eq!(report.earliest_switch_slot, None);
}

#[test]
fn lockout_empty_tower_no_conflict() {
    let report = decide_lockout(None, &[], &[ancestor(104, sim_root(2))], 104, 104, None).unwrap();
    assert_eq!(report.decision, LockoutDecision::NoLockoutConflict);
}

// ---------------------------------------------------------------------
// Double-vote classification and detection
// ---------------------------------------------------------------------

#[test]
fn double_vote_classification_matrix() {
    let (a, b) = (sim_root(1), sim_root(2));
    let notarize_a = notarize(1, FIRST, a);
    assert_eq!(
        classify_vote_pair(&notarize_a, &notarize_a),
        DoubleVoteClassification::ExactDuplicate
    );
    assert_eq!(
        classify_vote_pair(&notarize_a, &finalize(1, FIRST, a)),
        DoubleVoteClassification::LegitimateProgression
    );
    assert_eq!(
        classify_vote_pair(
            &skip(1, FIRST),
            &vote(1, FIRST, AlpenglowVoteKind::NotarizeFallback, Some(a))
        ),
        DoubleVoteClassification::FallbackTransition
    );
    assert_eq!(
        classify_vote_pair(
            &notarize_a,
            &vote(1, FIRST, AlpenglowVoteKind::SkipFallback, None)
        ),
        DoubleVoteClassification::FallbackTransition
    );
    assert_eq!(
        classify_vote_pair(&notarize_a, &notarize(1, FIRST, b)),
        DoubleVoteClassification::ConflictingRoots
    );
    assert_eq!(
        classify_vote_pair(&notarize_a, &skip(1, FIRST)),
        DoubleVoteClassification::RootVoteAndSkipSameSlot
    );
    assert_eq!(
        classify_vote_pair(&notarize_a, &notarize(1, FIRST + 4, b)),
        DoubleVoteClassification::DifferentValidatorOrSlot
    );
    assert_eq!(
        classify_vote_pair(&notarize_a, &notarize(2, FIRST, b)),
        DoubleVoteClassification::DifferentValidatorOrSlot
    );
    // Forged/unauthenticated side cannot manufacture evidence.
    let mut forged = notarize(1, FIRST, b);
    forged.auth = AuthShapeStatus::ProofPresentUnverified;
    assert_eq!(
        classify_vote_pair(&notarize_a, &forged),
        DoubleVoteClassification::UnauthenticatedShape
    );
    let mut zero_digest = notarize(1, FIRST, b);
    zero_digest.proof_digest = Some([0u8; 32]);
    assert_eq!(
        classify_vote_pair(&notarize_a, &zero_digest),
        DoubleVoteClassification::UnauthenticatedShape
    );
    let mut missing = notarize(1, FIRST, b);
    missing.auth = AuthShapeStatus::MissingProof;
    missing.proof_digest = None;
    assert_eq!(
        classify_vote_pair(&notarize_a, &missing),
        DoubleVoteClassification::UnauthenticatedShape
    );
    assert!(DoubleVoteClassification::ConflictingRoots.is_equivocation());
    assert!(!DoubleVoteClassification::FallbackTransition.is_equivocation());
}

#[test]
fn double_vote_detection_exact_total_and_bounded_sample() {
    // One validator, 50 distinct roots in one slot: C(50,2)=1225
    // records; sample capped, total exact, no pair enumeration blowup.
    let votes: Vec<AuthenticatedShapedVote> = (0..50u64)
        .map(|i| notarize(1, FIRST, sim_root(i + 1)))
        .collect();
    let report = detect_double_votes(&votes, Some(&snapshot(&[100]))).unwrap();
    assert_eq!(report.total_records, 1_225);
    assert_eq!(report.records.len(), 1_024);
    assert!(report.truncated);
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.records[0].stake_lamports, Some(100));
}

#[test]
fn double_vote_detection_excludes_unauthenticated_and_duplicates() {
    let mut forged = notarize(1, FIRST, sim_root(2));
    forged.auth = AuthShapeStatus::MissingProof;
    forged.proof_digest = None;
    let invalid_shape = vote(1, FIRST, AlpenglowVoteKind::Skip, Some(sim_root(3)));
    let votes = vec![
        notarize(1, FIRST, sim_root(1)),
        notarize(1, FIRST, sim_root(1)), // exact duplicate
        forged,
        invalid_shape,
        skip(2, FIRST),
        notarize(2, FIRST, sim_root(1)), // root + skip conflict
    ];
    let report = detect_double_votes(&votes, Some(&snapshot(&[60, 40]))).unwrap();
    assert_eq!(report.total_records, 1);
    assert_eq!(report.equivocating_validators, vec![sim_validator(2)]);
    assert_eq!(report.unauthenticated_votes_excluded, 1);
    assert_eq!(report.invalid_shape_votes_excluded, 1);
    assert_eq!(report.duplicate_votes_ignored, 1);
}

#[test]
fn double_vote_detection_input_bound() {
    let votes: Vec<AuthenticatedShapedVote> = (0..16_385)
        .map(|_| notarize(1, FIRST, sim_root(1)))
        .collect();
    assert!(matches!(
        detect_double_votes(&votes, None),
        Err(ConsensusRuntimeError::DecisionInputTooLarge { .. })
    ));
}

// ---------------------------------------------------------------------
// Finality decision
// ---------------------------------------------------------------------

#[test]
fn finality_fast_at_exact_80_percent() {
    let snap = snapshot(&[80, 20]);
    let root = sim_root(1);
    let report = decide_finality(&snap, FIRST, &[notarize(1, FIRST, root)], FIRST).unwrap();
    assert_eq!(
        report.decision,
        FinalityDecision::FastFinalizedModel { root }
    );
    assert_eq!(report.roots[0].notarize_stake, 80);
    assert_eq!(report.roots[0].stake_needed_for_fast, 0);
    assert_eq!(report.bls_gate, BlsGateStatus::BlockedNoEstablishedLibrary);
}

#[test]
fn finality_slow_at_exact_60_plus_60() {
    let snap = snapshot(&[60, 40]);
    let root = sim_root(1);
    let votes = [notarize(1, FIRST, root), finalize(1, FIRST, root)];
    let report = decide_finality(&snap, FIRST, &votes, FIRST).unwrap();
    assert_eq!(
        report.decision,
        FinalityDecision::SlowFinalizedModel { root }
    );
}

#[test]
fn finality_skip_and_notarized_only_and_undecided() {
    let snap = snapshot(&[60, 40]);
    let root = sim_root(1);
    let skipped = decide_finality(&snap, FIRST, &[skip(1, FIRST)], FIRST).unwrap();
    assert_eq!(skipped.decision, FinalityDecision::SkipDecidedModel);
    assert!(skipped.skip_threshold_met);

    let snap = snapshot(&[70, 30]);
    let notarized = decide_finality(&snap, FIRST, &[notarize(1, FIRST, root)], FIRST).unwrap();
    assert_eq!(
        notarized.decision,
        FinalityDecision::NotarizedOnlyModel { root }
    );
    assert_eq!(notarized.roots[0].stake_needed_for_fast, 10);

    let snap = snapshot(&[50, 50]);
    let undecided = decide_finality(&snap, FIRST, &[notarize(1, FIRST, root)], FIRST).unwrap();
    assert_eq!(undecided.decision, FinalityDecision::Undecided);
    assert_eq!(undecided.roots[0].stake_needed_for_notarization, 10);
}

#[test]
fn finality_double_voters_cannot_manufacture_conflicting_finality() {
    // Both validators vote for both roots: naive tallying would see
    // two fast-finalized roots. Equivocator exclusion must decide
    // nothing and exclude all stake.
    let snap = snapshot(&[50, 50]);
    let (a, b) = (sim_root(1), sim_root(2));
    let votes = [
        notarize(1, FIRST, a),
        notarize(1, FIRST, b),
        notarize(2, FIRST, a),
        notarize(2, FIRST, b),
        finalize(1, FIRST, a),
        finalize(2, FIRST, b),
    ];
    let report = decide_finality(&snap, FIRST, &votes, FIRST).unwrap();
    assert_eq!(report.decision, FinalityDecision::Undecided);
    assert_eq!(report.equivocating_validators.len(), 2);
    assert_eq!(report.equivocating_stake_excluded, 100);
    assert!(report.roots.is_empty());
}

#[test]
fn finality_equivocator_stake_excluded_from_tally() {
    // v1 (60) double-votes A and B; v2 (40) notarizes A. A must
    // tally 40 only: undecided, not notarized.
    let snap = snapshot(&[60, 40]);
    let (a, b) = (sim_root(1), sim_root(2));
    let votes = [
        notarize(1, FIRST, a),
        notarize(1, FIRST, b),
        notarize(2, FIRST, a),
    ];
    let report = decide_finality(&snap, FIRST, &votes, FIRST).unwrap();
    assert_eq!(report.decision, FinalityDecision::Undecided);
    assert_eq!(report.roots.len(), 1);
    assert_eq!(report.roots[0].root, a);
    assert_eq!(report.roots[0].notarize_stake, 40);
}

#[test]
fn finality_unauthenticated_votes_never_count() {
    let snap = snapshot(&[80, 20]);
    let root = sim_root(1);
    for auth in [
        AuthShapeStatus::MissingProof,
        AuthShapeStatus::ProofPresentUnverified,
    ] {
        let mut forged = notarize(1, FIRST, root);
        forged.auth = auth;
        let report = decide_finality(&snap, FIRST, &[forged], FIRST).unwrap();
        assert_eq!(report.decision, FinalityDecision::Undecided);
        assert_eq!(report.unauthenticated_votes_excluded, 1);
    }
    let mut zero_digest = notarize(1, FIRST, root);
    zero_digest.proof_digest = Some([0u8; 32]);
    let report = decide_finality(&snap, FIRST, &[zero_digest], FIRST).unwrap();
    assert_eq!(report.decision, FinalityDecision::Undecided);
    assert_eq!(report.unauthenticated_votes_excluded, 1);
}

#[test]
fn finality_duplicates_never_double_count() {
    let snap = snapshot(&[50, 50]);
    let root = sim_root(1);
    let votes: Vec<AuthenticatedShapedVote> = (0..5).map(|_| notarize(1, FIRST, root)).collect();
    let report = decide_finality(&snap, FIRST, &votes, FIRST).unwrap();
    assert_eq!(report.decision, FinalityDecision::Undecided);
    assert_eq!(report.roots[0].notarize_stake, 50);
    assert_eq!(report.duplicate_votes_ignored, 4);
}

#[test]
fn finality_excludes_unknown_wrong_slot_and_bad_timing() {
    let snap = snapshot(&[80, 20]);
    let root = sim_root(1);
    let mut early = notarize(1, FIRST, root);
    early.observed_at_slot = Some(FIRST - 1);
    let mut late = notarize(1, FIRST, root);
    late.observed_at_slot = Some(FIRST + 10);
    let votes = [
        notarize(9, FIRST, root),     // unknown validator
        notarize(1, FIRST + 4, root), // wrong slot
        early,                        // observed before slot
        late,                         // observed after current slot
    ];
    let report = decide_finality(&snap, FIRST, &votes, FIRST).unwrap();
    assert_eq!(report.decision, FinalityDecision::Undecided);
    assert_eq!(report.unknown_validator_votes_excluded, 1);
    assert_eq!(report.wrong_slot_votes_excluded, 1);
    assert_eq!(report.invalid_timing_votes_excluded, 2);
}

#[test]
fn finality_future_slot_and_input_bound_rejected() {
    let snap = snapshot(&[100]);
    assert!(matches!(
        decide_finality(&snap, FIRST + 4, &[], FIRST),
        Err(ConsensusRuntimeError::InvalidDecisionInput(_))
    ));
    let votes: Vec<AuthenticatedShapedVote> = (0..16_385)
        .map(|_| notarize(1, FIRST, sim_root(1)))
        .collect();
    assert!(matches!(
        decide_finality(&snap, FIRST, &votes, FIRST),
        Err(ConsensusRuntimeError::DecisionInputTooLarge { .. })
    ));
}

#[test]
fn finality_order_independent() {
    let snap = snapshot(&[30, 30, 40]);
    let root = sim_root(1);
    let votes = [
        notarize(1, FIRST, root),
        notarize(2, FIRST, root),
        finalize(3, FIRST, root),
        notarize(3, FIRST, root),
        finalize(1, FIRST, root),
        finalize(2, FIRST, root),
    ];
    let forward = decide_finality(&snap, FIRST, &votes, FIRST).unwrap();
    let mut reversed = votes;
    reversed.reverse();
    let backward = decide_finality(&snap, FIRST, &reversed, FIRST).unwrap();
    assert_eq!(forward.decision, backward.decision);
    assert_eq!(forward.roots, backward.roots);
    assert_eq!(
        forward.decision,
        FinalityDecision::FastFinalizedModel { root }
    );
}

// ---------------------------------------------------------------------
// Fork-choice decision
// ---------------------------------------------------------------------

/// Genesis A1 at FIRST (leader 1), leaves A2/B2 in the next window
/// (leader 2). Schedule leaders [1,2,1,2], current slot FIRST+15.
fn fork_blocks() -> (
    SimBlockRoot,
    SimBlockRoot,
    SimBlockRoot,
    Vec<AuthenticatedShapedProposal>,
) {
    let (a1, a2, b2) = (sim_root(1), sim_root(2), sim_root(3));
    let blocks = vec![
        proposal(FIRST, a1, None, 1),
        proposal(FIRST + 4, a2, Some(a1), 2),
        proposal(FIRST + 5, b2, Some(a1), 2),
    ];
    (a1, a2, b2, blocks)
}

#[test]
fn fork_choice_heavier_subtree_wins_with_margin() {
    let snap = snapshot(&[40, 35, 25]);
    let (_a1, a2, b2, blocks) = fork_blocks();
    let votes = [
        notarize(1, FIRST + 4, a2),
        notarize(3, FIRST + 4, a2),
        notarize(2, FIRST + 5, b2),
    ];
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        None,
        FIRST + 15,
        512,
    )
    .unwrap();
    assert_eq!(report.chosen_root, Some(a2));
    assert_eq!(report.reason, ForkDecisionReason::HigherSubtreeStake);
    assert_eq!(report.leader_margin_stake, Some(30));
    assert_eq!(report.counted_stake, 100);
    assert!(!report.schedule_is_simulation);
}

#[test]
fn fork_choice_ties_break_by_slot_then_root_bytes() {
    let snap = snapshot(&[50, 50]);
    let (_a1, a2, b2, blocks) = fork_blocks();
    // Equal stake: B2 is one slot higher and wins.
    let votes = [notarize(1, FIRST + 4, a2), notarize(2, FIRST + 5, b2)];
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        None,
        FIRST + 15,
        512,
    )
    .unwrap();
    assert_eq!(report.chosen_root, Some(b2));
    assert_eq!(report.reason, ForkDecisionReason::HigherSlotTieBreak);

    // Equal stake and slot: smallest root bytes win (sim_root(2) < sim_root(3)).
    let (a1, a2, b2) = (sim_root(1), sim_root(2), sim_root(3));
    let blocks = vec![
        proposal(FIRST, a1, None, 1),
        proposal(FIRST + 4, a2, Some(a1), 2),
        proposal(FIRST + 4, b2, Some(a1), 2),
    ];
    let votes = [notarize(1, FIRST + 4, a2), notarize(2, FIRST + 4, b2)];
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        None,
        FIRST + 15,
        512,
    )
    .unwrap();
    assert_eq!(report.chosen_root, Some(a2));
    assert_eq!(report.reason, ForkDecisionReason::LexicographicRootTieBreak);
}

#[test]
fn fork_choice_wrong_leader_block_taints_descendants() {
    let snap = snapshot(&[40, 35, 25]);
    let (a1, a2, b2, mut blocks) = fork_blocks();
    // B2 claimed by leader 1 in leader 2's window; B3 extends it.
    blocks[2].claimed_leader = sim_validator(1);
    let b3 = sim_root(4);
    blocks.push(proposal(FIRST + 8, b3, Some(b2), 1));
    let votes = [
        notarize(1, FIRST + 8, b3),
        notarize(2, FIRST + 8, b3),
        notarize(3, FIRST + 4, a2),
    ];
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        None,
        FIRST + 15,
        512,
    )
    .unwrap();
    assert_eq!(report.chosen_root, Some(a2));
    assert_eq!(report.wrong_leader_blocks.len(), 1);
    assert_eq!(report.wrong_leader_blocks[0].1, b2);
    assert_eq!(report.wrong_leader_blocks[0].3, sim_validator(2));
    let b3_entry = report.ranked.iter().find(|entry| entry.root == b3).unwrap();
    assert!(!b3_entry.eligible);
    assert!(
        b3_entry
            .ineligibility_reasons
            .contains(&ForkIneligibilityReason::TaintedAncestry)
    );
    let _ = a1;
}

#[test]
fn fork_choice_unauthenticated_block_taints_descendants() {
    let snap = snapshot(&[60, 40]);
    let (_a1, a2, b2, mut blocks) = fork_blocks();
    blocks[2].auth = AuthShapeStatus::ProofPresentUnverified;
    let b3 = sim_root(4);
    blocks.push(proposal(FIRST + 8, b3, Some(b2), 1));
    let votes = [notarize(1, FIRST + 8, b3), notarize(2, FIRST + 4, a2)];
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        None,
        FIRST + 15,
        512,
    )
    .unwrap();
    assert_eq!(report.chosen_root, Some(a2));
    assert_eq!(report.unauthenticated_blocks_excluded, 1);
}

#[test]
fn fork_choice_finalized_root_constrains_choice() {
    let snap = snapshot(&[30, 70]);
    let (_a1, a2, b2, blocks) = fork_blocks();
    let votes = [notarize(1, FIRST + 4, a2), notarize(2, FIRST + 5, b2)];
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        Some(a2),
        None,
        FIRST + 15,
        512,
    )
    .unwrap();
    assert_eq!(report.chosen_root, Some(a2));
    let b2_entry = report.ranked.iter().find(|entry| entry.root == b2).unwrap();
    assert!(
        b2_entry
            .ineligibility_reasons
            .contains(&ForkIneligibilityReason::ConflictsFinalizedRoot)
    );
}

#[test]
fn fork_choice_lockout_and_root_block_heavier_fork() {
    let snap = snapshot(&[30, 70]);
    let (a1, a2, b2, blocks) = fork_blocks();
    let votes = [notarize(1, FIRST + 4, a2), notarize(2, FIRST + 5, b2)];
    // Tower locked on A2 (count 5: last locked FIRST+36).
    let tower = TowerDecisionState {
        root: Some(ancestor(FIRST, a1)),
        votes: vec![vote_observe::AuthenticatedShapedTowerVote {
            slot: FIRST + 4,
            root: a2,
            confirmation_count: 5,
            auth: AuthShapeStatus::CallerAssertedVerified,
            proof_digest: digest(0xD3),
        }],
    };
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        Some(&tower),
        FIRST + 15,
        512,
    )
    .unwrap();
    assert_eq!(report.chosen_root, Some(a2));
    let b2_entry = report.ranked.iter().find(|entry| entry.root == b2).unwrap();
    assert!(
        b2_entry
            .ineligibility_reasons
            .contains(&ForkIneligibilityReason::BlockedByLockout)
    );

    // Rooted at A2: B2 ancestry lacks the root forever.
    let rooted = TowerDecisionState {
        root: Some(ancestor(FIRST + 4, a2)),
        votes: vec![],
    };
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        Some(&rooted),
        FIRST + 15,
        512,
    )
    .unwrap();
    assert_eq!(report.chosen_root, Some(a2));
    let b2_entry = report.ranked.iter().find(|entry| entry.root == b2).unwrap();
    assert!(
        b2_entry
            .ineligibility_reasons
            .contains(&ForkIneligibilityReason::BlockedByRoot)
    );
}

#[test]
fn fork_choice_equivocator_votes_excluded() {
    // v1 (60) votes both leaves same slot; v2 (40) votes B2.
    // Without exclusion A2 would carry 60; with exclusion B2 wins.
    let snap = snapshot(&[60, 40]);
    let (a1, a2, b2) = (sim_root(1), sim_root(2), sim_root(3));
    let blocks = vec![
        proposal(FIRST, a1, None, 1),
        proposal(FIRST + 4, a2, Some(a1), 2),
        proposal(FIRST + 4, b2, Some(a1), 2),
    ];
    let votes = [
        notarize(1, FIRST + 4, a2),
        notarize(1, FIRST + 4, b2),
        notarize(2, FIRST + 4, b2),
    ];
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        None,
        FIRST + 15,
        512,
    )
    .unwrap();
    assert_eq!(report.chosen_root, Some(b2));
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.counted_stake, 40);
}

#[test]
fn fork_choice_vote_filtering_and_refusals() {
    let snap = snapshot(&[50, 50]);
    let (_a1, a2, _b2, blocks) = fork_blocks();
    let mut forged = notarize(1, FIRST + 4, a2);
    forged.auth = AuthShapeStatus::MissingProof;
    forged.proof_digest = None;
    let votes = [
        forged,                               // unauthenticated
        notarize(9, FIRST + 4, a2),           // unknown validator
        notarize(1, FIRST + 5, a2),           // slot mismatch
        skip(2, FIRST + 4),                   // non-supporting
        notarize(2, FIRST + 20, sim_root(9)), // future + unknown root
    ];
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        None,
        FIRST + 15,
        512,
    )
    .unwrap();
    // No counted stake: refuse to name a leader from nothing.
    assert_eq!(report.chosen_root, None);
    assert_eq!(report.reason, ForkDecisionReason::ZeroStakeRefusal);
    assert_eq!(report.unauthenticated_votes_excluded, 1);
    assert_eq!(report.unknown_votes_excluded, 1);
    assert_eq!(report.slot_mismatch_votes_excluded, 1);
    assert_eq!(report.non_supporting_votes_excluded, 1);
    assert_eq!(report.future_votes_excluded, 1);

    // Stale vote excluded by age window.
    let votes = [notarize(1, FIRST + 4, a2)];
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        None,
        FIRST + 15,
        4,
    )
    .unwrap();
    assert_eq!(report.stale_votes_excluded, 1);
    assert_eq!(report.chosen_root, None);
}

#[test]
fn fork_choice_no_eligible_candidate_refuses() {
    let snap = snapshot(&[100]);
    let (a1, a2, _b2, mut blocks) = fork_blocks();
    // Every block claimed by the wrong leader.
    for block in &mut blocks {
        block.claimed_leader = sim_validator(9);
    }
    let votes = [notarize(1, FIRST + 4, a2)];
    let report = decide_fork_choice(
        &snap,
        &schedule(&[1, 2, 1, 2]),
        &blocks,
        &votes,
        None,
        None,
        FIRST + 15,
        512,
    )
    .unwrap();
    assert_eq!(report.chosen_root, None);
    assert_eq!(report.reason, ForkDecisionReason::NoEligibleCandidate);
    let _ = a1;
}

#[test]
fn fork_choice_structural_errors() {
    let snap = snapshot(&[100]);
    let sched = schedule(&[1, 2, 1, 2]);
    let (a1, a2, _b2, blocks) = fork_blocks();
    // Duplicate root.
    let mut dup = blocks.clone();
    dup.push(blocks[1]);
    assert!(decide_fork_choice(&snap, &sched, &dup, &[], None, None, FIRST + 15, 512).is_err());
    // Unknown parent.
    let orphan = vec![proposal(FIRST + 4, a2, Some(sim_root(99)), 2)];
    assert!(decide_fork_choice(&snap, &sched, &orphan, &[], None, None, FIRST + 15, 512).is_err());
    // Parent not earlier.
    let backwards = vec![
        proposal(FIRST + 4, a1, None, 2),
        proposal(FIRST + 4, a2, Some(a1), 2),
    ];
    assert!(
        decide_fork_choice(&snap, &sched, &backwards, &[], None, None, FIRST + 15, 512).is_err()
    );
    // Empty blocks.
    assert!(decide_fork_choice(&snap, &sched, &[], &[], None, None, FIRST + 15, 512).is_err());
    // Unknown finalized root.
    assert!(
        decide_fork_choice(
            &snap,
            &sched,
            &blocks,
            &[],
            Some(sim_root(99)),
            None,
            FIRST + 15,
            512
        )
        .is_err()
    );
}

#[test]
fn fork_choice_simulation_schedule_flagged() {
    let snap = snapshot(&[100]);
    let (_a1, a2, _b2, blocks) = fork_blocks();
    let simulated = schedule_with_provenance(
        &[1, 2, 1, 2],
        ScheduleProvenance::SimulationSeeded { seed: 7 },
    );
    let votes = [notarize(1, FIRST + 4, a2)];
    let report = decide_fork_choice(
        &snap,
        &simulated,
        &blocks,
        &votes,
        None,
        None,
        FIRST + 15,
        512,
    )
    .unwrap();
    assert!(report.schedule_is_simulation);
    assert_eq!(report.chosen_root, Some(a2));
}

#[test]
fn fork_choice_unknown_provenance_schedule_rejected_in_observe_core() {
    let stakes = vec![vote_observe::StakeEntry {
        validator: sim_validator(1),
        stake: 100,
    }];
    let unknown_schedule = vote_observe::ObservedLeaderSchedule {
        epoch: EPOCH,
        first_slot: FIRST,
        slots_per_epoch: 8,
        provenance: vote_observe::ScheduleProvenanceObservation::Unknown,
        windows: vec![
            vote_observe::ObservedLeaderWindow {
                start_slot: FIRST,
                slot_count: 4,
                leader: sim_validator(1),
            },
            vote_observe::ObservedLeaderWindow {
                start_slot: FIRST + 4,
                slot_count: 4,
                leader: sim_validator(1),
            },
        ],
    };
    let blocks = vec![vote_observe::AuthenticatedShapedBlock {
        root: sim_root(1),
        slot: FIRST,
        parent_root: None,
        claimed_leader: sim_validator(1),
        auth: AuthShapeStatus::CallerAssertedVerified,
        proof_digest: digest(0xD2),
    }];
    let result = vote_observe::decide_fork_choice_observation(
        &stakes,
        &unknown_schedule,
        &blocks,
        &[],
        None,
        None,
        FIRST + 7,
        512,
    );
    assert!(matches!(
        result,
        Err(VoteObserveError::InvalidLeaderSchedule(_))
    ));
}

#[test]
fn runtime_decision_integration() {
    let mut runtime = ConsensusRuntime::new(
        snapshot(&[80, 20]),
        schedule(&[1, 2, 1, 2]),
        ConsensusRuntimeConfig::default(),
    )
    .unwrap();
    let root = sim_root(1);
    let report = runtime
        .decide_finality_at(FIRST, &[notarize(1, FIRST, root)])
        .unwrap();
    assert_eq!(
        report.decision,
        FinalityDecision::FastFinalizedModel { root }
    );
    // Advance into the second window and decide a fork choice there.
    for _ in 0..4 {
        runtime.advance_slot().unwrap();
    }
    let (_a1, a2, _b2, blocks) = fork_blocks();
    let report = runtime
        .decide_fork_choice_decision(&blocks, &[notarize(1, FIRST + 4, a2)], None, None)
        .unwrap();
    assert_eq!(report.chosen_root, Some(a2));
}

// ---------------------------------------------------------------------
// BLS gate
// ---------------------------------------------------------------------

fn bls_shape() -> BlsCertificateShape {
    BlsCertificateShape {
        slot: FIRST,
        root: Some(sim_root(1)),
        kind: AlpenglowCertificateKind::FastFinalization,
        signer_count: 10,
        signer_bitmap: vec![0xFF, 0x03],
        aggregate_signature: vec![0xAB; 96],
    }
}

#[test]
fn bls_gate_blocks_even_perfectly_shaped_certificate() {
    assert_eq!(
        bls_gate_status(),
        BlsGateStatus::BlockedNoEstablishedLibrary
    );
    assert!(matches!(
        require_bls_certificate_verification(&bls_shape()),
        Err(ConsensusRuntimeError::BlsVerificationBlocked(_))
    ));
    // Same gate in the observation core.
    let observe_shape = vote_observe::BlsCertificateShape {
        slot: FIRST,
        root: Some(sim_root(1)),
        kind: vote_observe::ObservedCertificateKind::FastFinalization,
        signer_count: 10,
        signer_bitmap: vec![0xFF, 0x03],
        aggregate_signature: vec![0xAB; 96],
    };
    assert!(matches!(
        vote_observe::require_bls_certificate_verification(&observe_shape),
        Err(VoteObserveError::BlsVerificationBlocked(_))
    ));
}

#[test]
fn bls_gate_shape_errors_are_distinct_from_blocked() {
    let mut cases = Vec::new();
    let mut zero_signers = bls_shape();
    zero_signers.signer_count = 0;
    cases.push(zero_signers);
    let mut empty_bitmap = bls_shape();
    empty_bitmap.signer_bitmap = vec![];
    cases.push(empty_bitmap);
    let mut huge_bitmap = bls_shape();
    huge_bitmap.signer_bitmap = vec![1; 1_025];
    cases.push(huge_bitmap);
    let mut empty_sig = bls_shape();
    empty_sig.aggregate_signature = vec![];
    cases.push(empty_sig);
    let mut zero_sig = bls_shape();
    zero_sig.aggregate_signature = vec![0; 96];
    cases.push(zero_sig);
    let mut huge_sig = bls_shape();
    huge_sig.aggregate_signature = vec![1; 513];
    cases.push(huge_sig);
    let mut skip_with_root = bls_shape();
    skip_with_root.kind = AlpenglowCertificateKind::Skip;
    cases.push(skip_with_root);
    let mut notar_without_root = bls_shape();
    notar_without_root.root = None;
    cases.push(notar_without_root);
    for (index, case) in cases.iter().enumerate() {
        assert!(
            matches!(
                require_bls_certificate_verification(case),
                Err(ConsensusRuntimeError::InvalidDecisionInput(_))
            ),
            "case {index} must be a shape error, not blocked/ok"
        );
    }
    // A well-shaped skip certificate (no root) is blocked, not shape-error.
    let mut skip_shape = bls_shape();
    skip_shape.kind = AlpenglowCertificateKind::Skip;
    skip_shape.root = None;
    assert!(matches!(
        require_bls_certificate_verification(&skip_shape),
        Err(ConsensusRuntimeError::BlsVerificationBlocked(_))
    ));
}

#[test]
fn blockers_and_gate_criteria_are_explicit() {
    assert!(!vote_observe::CONSENSUS_DECISION_BLOCKERS.is_empty());
    assert!(
        vote_observe::CONSENSUS_DECISION_BLOCKERS
            .iter()
            .any(|blocker| blocker.contains("BLS"))
    );
    assert!(
        vote_observe::CONSENSUS_DECISION_BLOCKERS
            .iter()
            .any(|blocker| blocker.contains("switch proof"))
    );
    assert!(
        vote_observe::CONSENSUS_DECISION_BLOCKERS
            .iter()
            .any(|blocker| blocker.contains("safe-to-notar"))
    );
    assert!(!vote_observe::BLS_GATE_CRITERIA.is_empty());
    assert!(
        vote_observe::BLS_GATE_CRITERIA
            .iter()
            .any(|criterion| criterion.contains("subgroup"))
    );
    assert!(vote_observe::DECISION_OBSERVATION_LABEL.contains("caller-asserted"));
}

#[test]
fn finality_notar_fallback_only_is_distinct_from_notarized() {
    // 60% notarize-fallback, 0% notarize: fallback certificate only.
    let snap = snapshot(&[60, 40]);
    let root = sim_root(1);
    let votes = [vote(
        1,
        FIRST,
        AlpenglowVoteKind::NotarizeFallback,
        Some(root),
    )];
    let report = decide_finality(&snap, FIRST, &votes, FIRST).unwrap();
    assert_eq!(
        report.decision,
        FinalityDecision::NotarFallbackOnlyModel { root }
    );
    assert_eq!(report.roots[0].notarize_stake, 0);
    assert_eq!(report.roots[0].notar_fallback_union_stake, 60);
}

#[test]
fn observe_core_authenticated_shaped_equivocation_excludes_forged() {
    let shaped = |validator: u64, root: SimBlockRoot, auth: AuthShapeStatus| {
        vote_observe::AuthenticatedShapedVote {
            vote: vote_observe::ObservedAlpenglowVote {
                validator: sim_validator(validator),
                slot: FIRST,
                kind: vote_observe::ObservedAlpenglowVoteKind::Notarize,
                root: Some(root),
                observed_at_slot: Some(FIRST),
            },
            auth,
            proof_digest: digest(0xD1),
        }
    };
    let votes = vec![
        shaped(1, sim_root(1), AuthShapeStatus::CallerAssertedVerified),
        shaped(1, sim_root(2), AuthShapeStatus::CallerAssertedVerified),
        // Forged third root must neither add evidence nor mask it.
        shaped(1, sim_root(3), AuthShapeStatus::ProofPresentUnverified),
        shaped(2, sim_root(1), AuthShapeStatus::CallerAssertedVerified),
    ];
    let stakes = vec![
        vote_observe::StakeEntry {
            validator: sim_validator(1),
            stake: 60,
        },
        vote_observe::StakeEntry {
            validator: sim_validator(2),
            stake: 40,
        },
    ];
    let report = vote_observe::detect_authenticated_shaped_equivocation(&votes, &stakes).unwrap();
    assert_eq!(report.evidence.total_records, 1);
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.unauthenticated_votes_excluded, 1);
    // Pair classification in the observe core agrees.
    assert_eq!(
        vote_observe::classify_authenticated_shaped_vote_pair(&votes[0], &votes[1]),
        DoubleVoteClassification::ConflictingRoots
    );
    assert_eq!(
        vote_observe::classify_authenticated_shaped_vote_pair(&votes[0], &votes[2]),
        DoubleVoteClassification::UnauthenticatedShape
    );
}
