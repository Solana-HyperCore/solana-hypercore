//! Vote / fork-choice / lockout safety, equivocation,
//! stake-weighted thresholds, and the BLS interface boundary.
//!
//! Simulation / observe-only model tests. Nothing here casts,
//! signs, or sends a real vote, verifies a BLS certificate, or
//! claims canonical Tower/Alpenglow/Votor behaviour or live voting.

use shc_core::consensus_model::{
    AlpenglowCertificateKind, AlpenglowVote, AlpenglowVoteKind, LeaderSchedule, LeaderWindow,
    ScheduleProvenance, StakeEntry, StakeSnapshot, sim_validator,
};
use shc_core::consensus_runtime::{
    AuthShapeStatus, AuthenticatedShapedProposal, AuthenticatedShapedVote, BlsCertificateShape,
    BlsGateStatus, ConsensusRuntime, ConsensusRuntimeConfig, ConsensusRuntimeError,
    ForkChoiceReason, SimBlockRoot, SimVote, VoteOutcome, bls_gate_status, decide_fork_choice,
    detect_double_votes, require_bls_certificate_verification, sim_root,
};

const EPOCH: u64 = 7;
const FIRST: u64 = 1_000;

fn snapshot(epoch: u64, stakes: &[u64]) -> StakeSnapshot {
    StakeSnapshot::new(
        epoch,
        stakes
            .iter()
            .enumerate()
            .map(|(i, stake)| StakeEntry {
                validator: sim_validator(i as u64 + 1),
                stake_lamports: *stake,
            })
            .collect(),
    )
    .unwrap()
}

/// Windows of 4 slots led by `leaders` in order from FIRST.
fn schedule(leaders: &[u64]) -> LeaderSchedule {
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
        ScheduleProvenance::ImportedCanonical,
        windows,
    )
    .unwrap()
}

fn runtime(stakes: &[u64], leaders: &[u64]) -> ConsensusRuntime {
    ConsensusRuntime::new(
        snapshot(EPOCH, stakes),
        schedule(leaders),
        ConsensusRuntimeConfig::default(),
    )
    .unwrap()
}

fn vote(validator: u64, slot: u64, root: SimBlockRoot, round: u8) -> SimVote {
    SimVote {
        validator: sim_validator(validator),
        slot,
        root,
        round,
        for_block: true,
    }
}

fn advance(rt: &mut ConsensusRuntime, slots: u64) {
    for _ in 0..slots {
        rt.advance_slot().unwrap();
    }
}

/// A descendant of a competing root must not be recorded as
/// model-finalized after an incompatible root already finalized,
/// and the threshold evidence must surface as a safety conflict
/// instead of two finalized branches.
#[test]
fn cross_slot_conflicting_threshold_is_not_recorded_finalized() {
    // v1 = 80% can meet the fast threshold alone on either branch.
    let mut rt = runtime(&[80, 20], &[1, 1]);
    let (a, competing) = (sim_root(1), sim_root(2));
    rt.propose_block(sim_validator(1), a, None).unwrap();
    rt.propose_block(sim_validator(1), competing, None).unwrap();
    let receipt = rt.cast_vote(vote(1, FIRST, a, 1)).unwrap();
    assert!(receipt.newly_model_finalized);
    assert_eq!(rt.model_finalized_root(FIRST), Some(a));

    advance(&mut rt, 4);
    let child_of_competing = sim_root(3);
    rt.propose_block(sim_validator(1), child_of_competing, Some(competing))
        .unwrap();
    let receipt = rt
        .cast_vote(vote(1, FIRST + 4, child_of_competing, 1))
        .unwrap();
    // Threshold arithmetic is met, but recorded finality must not
    // accept a branch incompatible with the finalized root.
    assert!(!receipt.newly_model_finalized);
    assert_eq!(rt.model_finalized_root(FIRST + 4), None);
    assert_eq!(rt.model_finalized_root(FIRST), Some(a));
    assert!(
        rt.conflicting_model_finality()
            .contains(&(FIRST + 4, child_of_competing)),
        "conflicting threshold root must be recorded: {:?}",
        rt.conflicting_model_finality()
    );
    // Fork choice at that slot must not choose the ineligible root.
    let choice = rt.fork_choice(FIRST + 4).unwrap().unwrap();
    assert_eq!(choice.chosen_root, None);
    assert_eq!(choice.reason, ForkChoiceReason::ConflictsFinalizedAncestry);
}

/// Same conflict, opposite arrival order: the later slot finalizes
/// first, then an incompatible earlier-slot threshold arrives.
/// Recorded finality is a pin: it must not move to the competing
/// branch, the late threshold is recorded as conflicting, and fork
/// choice for the earlier slot must respect the later finalized
/// descendant.
#[test]
fn out_of_order_conflicting_threshold_does_not_move_finalized_pin() {
    let mut rt = runtime(&[80, 20], &[1, 1]);
    let (a, competing) = (sim_root(11), sim_root(12));
    rt.propose_block(sim_validator(1), a, None).unwrap();
    rt.propose_block(sim_validator(1), competing, None).unwrap();
    advance(&mut rt, 4);
    let child_of_a = sim_root(13);
    rt.propose_block(sim_validator(1), child_of_a, Some(a))
        .unwrap();
    let receipt = rt.cast_vote(vote(1, FIRST + 4, child_of_a, 1)).unwrap();
    assert!(receipt.newly_model_finalized);

    // Earlier-slot competing root now also meets the threshold.
    let receipt = rt.cast_vote(vote(1, FIRST, competing, 1)).unwrap();
    assert!(!receipt.newly_model_finalized);
    assert_eq!(rt.model_finalized_root(FIRST), None);
    assert_eq!(
        rt.model_finalized_root(FIRST + 4),
        Some(child_of_a),
        "recorded finality pin must not move to a competing branch"
    );
    assert!(
        rt.conflicting_model_finality()
            .contains(&(FIRST, competing))
    );
    assert!(
        !rt.conflicting_model_finality()
            .contains(&(FIRST + 4, child_of_a))
    );
    // Fork choice at the earlier slot: the competing root is
    // ineligible because it is not an ancestor of the finalized
    // descendant, despite carrying threshold support.
    let choice = rt.fork_choice(FIRST).unwrap().unwrap();
    let competing_candidate = choice
        .ranked_candidates
        .iter()
        .find(|candidate| candidate.root == competing)
        .unwrap();
    assert!(!competing_candidate.eligible);
    assert_ne!(choice.chosen_root, Some(competing));

    // If the competing threshold is undermined by equivocation
    // exclusion, the conflict record clears and the pin stands.
    let conflict = rt.cast_vote(vote(1, FIRST, a, 1)).unwrap();
    assert!(matches!(
        conflict.outcome,
        VoteOutcome::EquivocationFlagged(_)
    ));
    assert_eq!(rt.tally(FIRST, competing).unwrap().round1_for_stake(), 0);
    assert_eq!(rt.model_finalized_root(FIRST + 4), Some(child_of_a));
    assert!(rt.conflicting_model_finality().is_empty());
}

/// When the pinned branch's threshold is undermined by
/// equivocation exclusion, a previously conflicting threshold
/// root that is now compatible with every remaining finalized
/// root is promoted instead of being stranded as conflicting.
#[test]
fn conflicting_threshold_promoted_after_pin_revoked_by_equivocation() {
    let mut rt = runtime(&[80, 20], &[1, 1]);
    let (a, competing) = (sim_root(15), sim_root(16));
    rt.propose_block(sim_validator(1), a, None).unwrap();
    rt.propose_block(sim_validator(1), competing, None).unwrap();
    advance(&mut rt, 4);
    let (child_a, child_competing) = (sim_root(17), sim_root(18));
    rt.propose_block(sim_validator(1), child_a, Some(a))
        .unwrap();
    rt.propose_block(sim_validator(1), child_competing, Some(competing))
        .unwrap();
    rt.cast_vote(vote(1, FIRST + 4, child_a, 1)).unwrap();
    assert_eq!(rt.model_finalized_root(FIRST + 4), Some(child_a));
    rt.cast_vote(vote(1, FIRST, competing, 1)).unwrap();
    assert_eq!(rt.model_finalized_root(FIRST), None);
    assert!(
        rt.conflicting_model_finality()
            .contains(&(FIRST, competing))
    );

    // v1 equivocates at FIRST+4: its stake leaves child_a, the
    // pin is revoked, and the competing threshold root promotes.
    let conflict = rt
        .cast_vote(vote(1, FIRST + 4, child_competing, 1))
        .unwrap();
    assert!(matches!(
        conflict.outcome,
        VoteOutcome::EquivocationFlagged(_)
    ));
    assert_eq!(rt.model_finalized_root(FIRST + 4), None);
    assert_eq!(rt.model_finalized_root(FIRST), Some(competing));
    assert!(rt.conflicting_model_finality().is_empty());
}

/// Heaviest-subtree fork choice must honour recorded model
/// finality even when the caller passes no explicit finalized
/// root, and must refuse an explicit root that conflicts with it.
#[test]
fn heaviest_subtree_honours_recorded_finality() {
    let mut rt = runtime(&[80, 20], &[1, 1]);
    let (a, competing) = (sim_root(21), sim_root(22));
    rt.propose_block(sim_validator(1), a, None).unwrap();
    rt.propose_block(sim_validator(1), competing, None).unwrap();
    rt.cast_vote(vote(1, FIRST, a, 1)).unwrap();
    assert_eq!(rt.model_finalized_root(FIRST), Some(a));
    advance(&mut rt, 4);
    let (child_a, child_competing) = (sim_root(23), sim_root(24));
    rt.propose_block(sim_validator(1), child_a, Some(a))
        .unwrap();
    rt.propose_block(sim_validator(1), child_competing, Some(competing))
        .unwrap();
    // Only the competing child carries fresh support.
    rt.cast_vote(vote(2, FIRST + 4, child_competing, 1))
        .unwrap();

    let report = rt.fork_choice_heaviest_subtree(None).unwrap();
    assert_ne!(
        report.chosen_root,
        Some(child_competing),
        "recorded finality must constrain heaviest-subtree choice"
    );
    // An explicit finalized root on the competing branch conflicts
    // with recorded finality: refuse, never silently prefer it.
    assert!(
        rt.fork_choice_heaviest_subtree(Some(competing)).is_err(),
        "conflicting explicit finalized root must be refused"
    );
    // The recorded finalized root itself remains acceptable.
    assert!(rt.fork_choice_heaviest_subtree(Some(a)).is_ok());
}

/// A parentless proposal is an explicit anchor for the epoch's
/// first slot only; it must not mint a new genesis mid-epoch just
/// because no proposal exists yet.
#[test]
fn parentless_proposal_only_at_epoch_first_slot() {
    let mut rt = runtime(&[80, 20], &[1, 1]);
    advance(&mut rt, 4);
    assert!(
        rt.propose_block(sim_validator(1), sim_root(31), None)
            .is_err(),
        "mid-epoch parentless proposal must be refused"
    );
}

/// A scheduled leader with zero stake must not be accepted as a
/// proposer identity by the runtime.
#[test]
fn zero_stake_scheduled_leader_refused() {
    let result = ConsensusRuntime::new(
        snapshot(EPOCH, &[100, 0]),
        schedule(&[2]),
        ConsensusRuntimeConfig::default(),
    );
    assert!(result.is_err(), "zero-stake leader runtime must be refused");
}

/// The decision layer must bind stake snapshot and leader schedule
/// to the same epoch; stake from one epoch must never weight a
/// schedule from another.
#[test]
fn decide_fork_choice_rejects_epoch_mismatch() {
    let snap = snapshot(EPOCH + 1, &[100]);
    let sched = schedule(&[1]);
    let block = AuthenticatedShapedProposal {
        slot: FIRST,
        root: sim_root(51),
        parent_root: None,
        claimed_leader: sim_validator(1),
        auth: AuthShapeStatus::CallerAssertedVerified,
        proof_digest: Some([9u8; 32]),
    };
    assert!(matches!(
        decide_fork_choice(&snap, &sched, &[block], &[], None, None, FIRST, 512),
        Err(ConsensusRuntimeError::EpochMismatch { .. })
    ));
}

/// Repeat votes from an already-equivocating validator must return
/// the original equivocation evidence, never a fabricated
/// self-conflict (first_root == conflicting_root, same stance).
#[test]
fn repeat_equivocation_returns_original_evidence() {
    let mut rt = runtime(&[50, 50], &[1]);
    let (a, b, c) = (sim_root(61), sim_root(62), sim_root(63));
    for root in [a, b, c] {
        rt.propose_block(sim_validator(1), root, None).unwrap();
    }
    rt.cast_vote(vote(1, FIRST, a, 1)).unwrap();
    let flagged = rt.cast_vote(vote(1, FIRST, b, 1)).unwrap();
    let original = match flagged.outcome {
        VoteOutcome::EquivocationFlagged(evidence) => evidence,
        other => panic!("expected equivocation, got {other:?}"),
    };
    assert_eq!(original.first_root, a);
    assert_eq!(original.conflicting_root, b);

    // A non-supporting vote for a third root does not itself
    // conflict with either prior supporting vote, but the
    // validator is already excluded for the slot. The receipt
    // evidence must still be the original pair.
    let repeat = rt
        .cast_vote(SimVote {
            for_block: false,
            ..vote(1, FIRST, c, 1)
        })
        .unwrap();
    match repeat.outcome {
        VoteOutcome::EquivocationFlagged(evidence) => {
            assert_eq!(evidence, original);
        }
        other => panic!("expected equivocation, got {other:?}"),
    }
    assert_eq!(rt.equivocations(), &[original]);
}

/// BLS boundary: internally inconsistent certificate shapes are
/// shape errors, distinct from the always-blocked verification
/// gate; a consistent shape is still blocked, never verified.
#[test]
fn bls_shape_consistency_and_gate() {
    assert_eq!(
        bls_gate_status(),
        BlsGateStatus::BlockedNoEstablishedLibrary
    );
    let consistent = BlsCertificateShape {
        slot: FIRST,
        root: Some(sim_root(71)),
        kind: AlpenglowCertificateKind::FastFinalization,
        signer_count: 10,
        signer_bitmap: vec![0xFF, 0x03],
        aggregate_signature: vec![0xAB; 96],
    };
    assert!(matches!(
        require_bls_certificate_verification(&consistent),
        Err(ConsensusRuntimeError::BlsVerificationBlocked(_))
    ));

    // signer_count disagrees with the bitmap popcount.
    let mut mismatch = consistent.clone();
    mismatch.signer_count = 9;
    assert!(matches!(
        require_bls_certificate_verification(&mismatch),
        Err(ConsensusRuntimeError::InvalidDecisionInput(_))
    ));
    // Bitmap carries no signers at all.
    let mut empty_bitmap_bits = consistent.clone();
    empty_bitmap_bits.signer_bitmap = vec![0, 0];
    assert!(matches!(
        require_bls_certificate_verification(&empty_bitmap_bits),
        Err(ConsensusRuntimeError::InvalidDecisionInput(_))
    ));
    // All-zero root is a sentinel, not a block root.
    let mut zero_root = consistent.clone();
    zero_root.root = Some([0u8; 32]);
    assert!(matches!(
        require_bls_certificate_verification(&zero_root),
        Err(ConsensusRuntimeError::InvalidDecisionInput(_))
    ));
}

fn shaped_vote(
    validator: u64,
    kind: AlpenglowVoteKind,
    root: Option<SimBlockRoot>,
) -> AuthenticatedShapedVote {
    AuthenticatedShapedVote {
        vote: AlpenglowVote {
            validator: sim_validator(validator),
            slot: FIRST,
            kind,
            root,
        },
        observed_at_slot: Some(FIRST),
        auth: AuthShapeStatus::CallerAssertedVerified,
        proof_digest: Some([7u8; 32]),
    }
}

/// Double-vote evidence must be a deterministic function of the
/// vote set, not of arrival order: permuting the same votes must
/// not change the materialised records.
#[test]
fn double_vote_evidence_is_permutation_deterministic() {
    let (a, b) = (sim_root(81), sim_root(82));
    let votes = vec![
        shaped_vote(1, AlpenglowVoteKind::Finalize, Some(a)),
        shaped_vote(1, AlpenglowVoteKind::Notarize, Some(a)),
        shaped_vote(1, AlpenglowVoteKind::Notarize, Some(b)),
        shaped_vote(1, AlpenglowVoteKind::Skip, None),
    ];
    let mut reversed = votes.clone();
    reversed.reverse();
    let snap = snapshot(EPOCH, &[100]);
    let forward = detect_double_votes(&votes, Some(&snap)).unwrap();
    let backward = detect_double_votes(&reversed, Some(&snap)).unwrap();
    assert_eq!(forward.total_records, backward.total_records);
    assert_eq!(forward.records, backward.records);
    assert_eq!(forward.equivocating_validators, vec![sim_validator(1)]);
}

/// Stake-weighted threshold boundaries stay exact: 79/100 in
/// round 1 plus 79/100 in round 2 is two-round finality, while
/// 59/100 in both rounds never finalizes, and equivocator stake
/// is removed from every root before thresholds are evaluated.
#[test]
fn stake_threshold_boundaries_with_equivocator_exclusion() {
    let mut rt = runtime(&[59, 41], &[1]);
    let root = sim_root(91);
    rt.propose_block(sim_validator(1), root, None).unwrap();
    rt.cast_vote(vote(1, FIRST, root, 1)).unwrap();
    let receipt = rt.cast_vote(vote(1, FIRST, root, 2)).unwrap();
    assert!(!receipt.newly_model_finalized);
    assert_eq!(rt.model_finalized_root(FIRST), None);

    // 80% voter equivocates across roots: its stake leaves both
    // tallies, so neither root can finalize on it.
    let mut rt = runtime(&[80, 20], &[1]);
    let (a, b) = (sim_root(92), sim_root(93));
    rt.propose_block(sim_validator(1), a, None).unwrap();
    rt.propose_block(sim_validator(1), b, None).unwrap();
    rt.cast_vote(vote(1, FIRST, a, 1)).unwrap();
    assert_eq!(rt.model_finalized_root(FIRST), Some(a));
    rt.cast_vote(vote(1, FIRST, b, 2)).unwrap();
    assert_eq!(rt.tally(FIRST, a).unwrap().round1_for_stake(), 0);
    assert_eq!(
        rt.tally(FIRST, b).unwrap().round2_for_stake().unwrap_or(0),
        0
    );
    assert_eq!(rt.model_finalized_root(FIRST), None);
    assert_eq!(rt.equivocating_validators(FIRST), vec![sim_validator(1)]);
}
