//! Consensus/vote/BLS fail-closed regression tests.
//!
//! Covers the double-count holes closed in this pass: a validator
//! whose slot vote set contains root-bearing + skip-family votes,
//! or two distinct round-2 kinds, loses all its stake in every
//! decision tally (it must never feed two opposing unions);
//! a Finalization certificate is never listed without
//! Notarization; the direct BLS gate is exactly as strict as the
//! runtime wrapper and still always blocked (no fake BLS verify);
//! all-zero roots are sentinels everywhere in the decision layer.
//!
//! Observe-only model tests: nothing casts/signs/sends a vote and
//! no BLS certificate is verified here.

use shc_core::consensus_model::{
    AlpenglowVote, AlpenglowVoteKind, LeaderSchedule, LeaderWindow, ScheduleProvenance,
    StakeEntry as ModelStakeEntry, StakeSnapshot, evaluate_alpenglow_certificates, sim_validator,
};
use shc_core::consensus_runtime::{
    AuthShapeStatus, AuthenticatedShapedProposal, AuthenticatedShapedVote, CandidateAncestor,
    ConsensusRuntime, ConsensusRuntimeConfig, ConsensusRuntimeError, FinalityDecision,
    decide_finality, decide_fork_choice, decide_lockout, sim_root,
};
use shc_core::vote_observe::{
    self, ObservedAlpenglowVote, ObservedAlpenglowVoteKind, ObservedCertificateKind,
    StakeEntry as ObserveStakeEntry, VoteObserveError,
};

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

fn vote(
    validator: u64,
    kind: AlpenglowVoteKind,
    root: Option<[u8; 32]>,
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
        proof_digest: Some([0xD1; 32]),
    }
}

#[test]
fn root_plus_skip_fallback_never_feeds_both_unions() {
    // v1 (40) notarizes A and also skip-fallbacks; v2 (40)
    // notarizes A; v3 (20) skips. Counting v1 in both unions
    // would show 80% notarize and 60% skip from 100 stake.
    let a = sim_root(1);
    let votes = [
        vote(1, AlpenglowVoteKind::Notarize, Some(a)),
        vote(1, AlpenglowVoteKind::SkipFallback, None),
        vote(2, AlpenglowVoteKind::Notarize, Some(a)),
        vote(3, AlpenglowVoteKind::Skip, None),
    ];
    let report = decide_finality(&snapshot(&[40, 40, 20]), FIRST, &votes, FIRST).unwrap();
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.equivocating_stake_excluded, 40);
    assert_eq!(report.roots.len(), 1);
    assert_eq!(report.roots[0].notarize_stake, 40);
    assert_eq!(report.skip_union_stake, 20);
    assert!(!report.skip_threshold_met);
    assert_eq!(report.decision, FinalityDecision::Undecided);
}

#[test]
fn skip_plus_notarize_fallback_counted_in_neither_union() {
    let a = sim_root(1);
    let votes = [
        vote(1, AlpenglowVoteKind::Skip, None),
        vote(1, AlpenglowVoteKind::NotarizeFallback, Some(a)),
        vote(2, AlpenglowVoteKind::Skip, None),
        vote(3, AlpenglowVoteKind::Notarize, Some(a)),
    ];
    let report = decide_finality(&snapshot(&[40, 40, 20]), FIRST, &votes, FIRST).unwrap();
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.skip_union_stake, 40);
    assert_eq!(report.roots[0].notar_fallback_union_stake, 20);
    assert_eq!(report.decision, FinalityDecision::Undecided);
}

#[test]
fn two_round2_kinds_excluded_from_finality_tally() {
    // v1 (40) finalize + notarize-fallback on A: two round-2
    // votes. v2 (40) notarize + finalize, v3 (20) notarize.
    // Notarization is 60 without v1; finalize must be 40, not 80.
    let a = sim_root(1);
    let votes = [
        vote(1, AlpenglowVoteKind::Finalize, Some(a)),
        vote(1, AlpenglowVoteKind::NotarizeFallback, Some(a)),
        vote(2, AlpenglowVoteKind::Notarize, Some(a)),
        vote(2, AlpenglowVoteKind::Finalize, Some(a)),
        vote(3, AlpenglowVoteKind::Notarize, Some(a)),
    ];
    let report = decide_finality(&snapshot(&[40, 40, 20]), FIRST, &votes, FIRST).unwrap();
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.roots[0].notarize_stake, 60);
    assert_eq!(report.roots[0].finalize_stake, 40);
    assert_eq!(
        report.decision,
        FinalityDecision::NotarizedOnlyModel { root: a }
    );
}

#[test]
fn finalize_without_notarization_is_not_a_met_certificate() {
    let a = sim_root(1);
    let votes = [
        vote(1, AlpenglowVoteKind::Finalize, Some(a)),
        vote(2, AlpenglowVoteKind::Finalize, Some(a)),
    ];
    let report = decide_finality(&snapshot(&[40, 40, 20]), FIRST, &votes, FIRST).unwrap();
    assert_eq!(report.roots[0].finalize_stake, 80);
    assert!(report.roots[0].certificates_met.is_empty());
    assert_eq!(report.decision, FinalityDecision::Undecided);
}

#[test]
fn evaluate_certificates_excludes_two_round2_kinds() {
    let a = sim_root(1);
    let plain = |validator: u64, kind: AlpenglowVoteKind| AlpenglowVote {
        validator: sim_validator(validator),
        slot: FIRST,
        kind,
        root: Some(a),
    };
    let votes = [
        plain(1, AlpenglowVoteKind::Finalize),
        plain(1, AlpenglowVoteKind::NotarizeFallback),
        plain(2, AlpenglowVoteKind::Notarize),
        plain(3, AlpenglowVoteKind::Notarize),
    ];
    let report =
        evaluate_alpenglow_certificates(&snapshot(&[40, 40, 20]), FIRST, a, &votes).unwrap();
    assert_eq!(report.conflicting_validators, vec![sim_validator(1)]);
    assert_eq!(report.finalize_stake, 0);
    assert_eq!(report.notarize_stake, 60);
    assert_eq!(report.notar_fallback_union_stake, 60);
}

#[test]
fn account_layer_flags_root_plus_skip_family_and_gates_finalization() {
    let stakes: Vec<ObserveStakeEntry> = [40u64, 40, 20]
        .iter()
        .enumerate()
        .map(|(i, stake)| ObserveStakeEntry {
            validator: sim_validator(i as u64 + 1),
            stake: *stake,
        })
        .collect();
    let observed = |validator: u64, kind: ObservedAlpenglowVoteKind, root: Option<[u8; 32]>| {
        ObservedAlpenglowVote {
            validator: sim_validator(validator),
            slot: FIRST,
            kind,
            root,
            observed_at_slot: Some(FIRST),
        }
    };
    let a = sim_root(1);
    // v1 root + skip-fallback: flagged conflicting (accounting
    // layer tallies and flags; decision layer excludes).
    let votes = [
        observed(1, ObservedAlpenglowVoteKind::Notarize, Some(a)),
        observed(1, ObservedAlpenglowVoteKind::SkipFallback, None),
        observed(2, ObservedAlpenglowVoteKind::Notarize, Some(a)),
    ];
    let report = vote_observe::account_certificate_observations(&stakes, FIRST, &votes).unwrap();
    assert_eq!(report.conflicting_validators, vec![sim_validator(1)]);
    // Finalize-only stake never lists a Finalization certificate.
    let votes = [
        observed(1, ObservedAlpenglowVoteKind::Finalize, Some(a)),
        observed(2, ObservedAlpenglowVoteKind::Finalize, Some(a)),
    ];
    let report = vote_observe::account_certificate_observations(&stakes, FIRST, &votes).unwrap();
    assert_eq!(report.roots[0].finalize_stake, 80);
    assert!(
        !report.roots[0]
            .certificates_met
            .contains(&ObservedCertificateKind::Finalization)
    );
    assert_eq!(
        report.roots[0].outcome,
        vote_observe::ObservedRootOutcome::Undecided
    );
}

#[test]
fn fork_choice_excludes_root_plus_skip_family_validator() {
    // v1 (40) notarizes A and skip-fallbacks, v3 (20) notarizes
    // A, v2 (40) notarizes B. With v1 excluded A weighs 20, B 40.
    let (a, b) = (sim_root(1), sim_root(2));
    let proposal = |root: [u8; 32]| AuthenticatedShapedProposal {
        slot: FIRST,
        root,
        parent_root: None,
        claimed_leader: sim_validator(1),
        auth: AuthShapeStatus::CallerAssertedVerified,
        proof_digest: Some([0xD2; 32]),
    };
    let votes = [
        vote(1, AlpenglowVoteKind::Notarize, Some(a)),
        vote(1, AlpenglowVoteKind::SkipFallback, None),
        vote(3, AlpenglowVoteKind::Notarize, Some(a)),
        vote(2, AlpenglowVoteKind::Notarize, Some(b)),
    ];
    let report = decide_fork_choice(
        &snapshot(&[40, 40, 20]),
        &schedule(&[1]),
        &[proposal(a), proposal(b)],
        &votes,
        None,
        None,
        FIRST,
        512,
    )
    .unwrap();
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.chosen_root, Some(b));
    assert_eq!(report.counted_stake, 60);
}

#[test]
fn bls_direct_gate_shape_parity_and_always_blocked() {
    let shape = |signer_count: u32, bitmap: Vec<u8>, root: Option<[u8; 32]>| {
        vote_observe::BlsCertificateShape {
            slot: FIRST,
            root,
            kind: ObservedCertificateKind::Finalization,
            signer_count,
            signer_bitmap: bitmap,
            aggregate_signature: vec![0xAB; 96],
        }
    };
    // Perfectly shaped: still blocked, never Ok (no fake verify).
    assert!(matches!(
        vote_observe::require_bls_certificate_verification(&shape(
            2,
            vec![0b0000_0011],
            Some(sim_root(1))
        )),
        Err(VoteObserveError::BlsVerificationBlocked(_))
    ));
    // Popcount mismatch is a shape error, not "blocked".
    assert!(matches!(
        vote_observe::require_bls_certificate_verification(&shape(
            3,
            vec![0b0000_0011],
            Some(sim_root(1))
        )),
        Err(VoteObserveError::InvalidDecisionInput(_))
    ));
    // All-zero root sentinel is a shape error.
    assert!(matches!(
        vote_observe::require_bls_certificate_verification(&shape(
            2,
            vec![0b0000_0011],
            Some([0u8; 32])
        )),
        Err(VoteObserveError::InvalidDecisionInput(_))
    ));
    assert_eq!(
        vote_observe::bls_gate_status(),
        vote_observe::BlsGateStatus::BlockedNoEstablishedLibrary
    );
}

#[test]
fn zero_root_is_sentinel_across_decision_layer() {
    // Vote validation rejects it.
    let zero_vote = AlpenglowVote {
        validator: sim_validator(1),
        slot: FIRST,
        kind: AlpenglowVoteKind::Notarize,
        root: Some([0u8; 32]),
    };
    assert!(zero_vote.validate().is_err());
    // Finality decision excludes it as unauthenticated shape.
    let votes = [vote(1, AlpenglowVoteKind::Notarize, Some([0u8; 32]))];
    let report = decide_finality(&snapshot(&[100]), FIRST, &votes, FIRST).unwrap();
    assert_eq!(report.unauthenticated_votes_excluded, 1);
    assert!(report.roots.is_empty());
    assert_eq!(report.decision, FinalityDecision::Undecided);
    // Runtime refuses a zero-root proposal.
    let mut runtime = ConsensusRuntime::new(
        snapshot(&[100]),
        schedule(&[1]),
        ConsensusRuntimeConfig::default(),
    )
    .unwrap();
    assert!(matches!(
        runtime.propose_block(sim_validator(1), [0u8; 32], None),
        Err(ConsensusRuntimeError::InvalidDecisionInput(_))
    ));
    // Lockout ancestry containing the sentinel is malformed.
    assert!(
        decide_lockout(
            None,
            &[],
            &[CandidateAncestor {
                slot: FIRST,
                root: [0u8; 32],
            }],
            FIRST,
            FIRST,
            None,
        )
        .is_err()
    );
}
