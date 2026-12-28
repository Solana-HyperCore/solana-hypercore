//! Consensus double-vote / finalized-pin /
//! epoch / fork-choice fail-closed bugfix tests.
//!
//! Model/simulation only: unauthenticated shaped inputs, no BLS
//! verification, no vote cast or signed, no cluster contact, and
//! nothing here claims devnet/mainnet validator behaviour.

use shc_core::consensus_model::*;
use shc_core::consensus_runtime::*;

const EPOCH: u64 = 7;
const FIRST: u64 = 1_000;

fn snapshot(stakes: &[u64]) -> StakeSnapshot {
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

/// Windows of 4 slots led by `leaders`, starting at FIRST.
fn schedule(leaders: &[u64]) -> LeaderSchedule {
    LeaderSchedule::new(
        EPOCH,
        FIRST,
        leaders.len() as u64 * 4,
        ScheduleProvenance::ImportedCanonical,
        leaders
            .iter()
            .enumerate()
            .map(|(i, leader)| LeaderWindow {
                start_slot: FIRST + i as u64 * 4,
                slot_count: 4,
                leader: sim_validator(*leader),
            })
            .collect(),
    )
    .unwrap()
}

fn runtime(stakes: &[u64], leaders: &[u64]) -> ConsensusRuntime {
    ConsensusRuntime::new(
        snapshot(stakes),
        schedule(leaders),
        ConsensusRuntimeConfig::default(),
    )
    .unwrap()
}

fn sim_vote(validator: u64, slot: u64, root: SimBlockRoot) -> SimVote {
    SimVote {
        validator: sim_validator(validator),
        slot,
        root,
        round: 1,
        for_block: true,
    }
}

fn shaped(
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
        proof_digest: Some([7u8; 32]),
    }
}

fn shaped_block(
    slot: u64,
    root: SimBlockRoot,
    parent_root: Option<SimBlockRoot>,
) -> AuthenticatedShapedProposal {
    AuthenticatedShapedProposal {
        slot,
        root,
        parent_root,
        claimed_leader: sim_validator(1),
        auth: AuthShapeStatus::CallerAssertedVerified,
        proof_digest: Some([9u8; 32]),
    }
}

/// genesis g@0 -> a@1 -> a2@2 ; g -> b@1 -> b2@2
fn fork_tree() -> ForkTree {
    let (g, a, a2, b, b2) = (
        sim_root(0),
        sim_root(1),
        sim_root(2),
        sim_root(3),
        sim_root(4),
    );
    ForkTree::new(vec![
        ForkBlock {
            slot: 0,
            root: g,
            parent_root: None,
        },
        ForkBlock {
            slot: 1,
            root: a,
            parent_root: Some(g),
        },
        ForkBlock {
            slot: 2,
            root: a2,
            parent_root: Some(a),
        },
        ForkBlock {
            slot: 1,
            root: b,
            parent_root: Some(g),
        },
        ForkBlock {
            slot: 2,
            root: b2,
            parent_root: Some(b),
        },
    ])
    .unwrap()
}

fn fork_vote(validator: u64, slot: u64, root: SimBlockRoot) -> ForkVote {
    ForkVote {
        validator: sim_validator(validator),
        slot,
        root,
    }
}

/// A double vote must exclude the equivocator even when the second
/// root is not in the tree: quarantining the unknown-root vote
/// before equivocation recording let the first vote (60% stake)
/// still swing fork choice.
#[test]
fn fork_choice_unknown_root_double_vote_still_excludes_equivocator() {
    let (a2, b2) = (sim_root(2), sim_root(4));
    let report = score_fork_choice(
        &snapshot(&[60, 40]),
        &fork_tree(),
        &[
            fork_vote(1, 2, a2),
            // Second root in the same slot, unknown to the tree.
            fork_vote(1, 2, sim_root(99)),
            fork_vote(2, 2, b2),
        ],
        None,
        2,
        100,
    )
    .unwrap();
    assert_eq!(report.invalid_votes_excluded, 1);
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(
        report.chosen_root,
        Some(b2),
        "equivocator's first vote must not swing the choice"
    );
}

/// Same for a slot-mismatched second vote (root exists, but at a
/// different slot than claimed) and for a future-slot double vote:
/// conflict evidence is recorded before quarantine, as in the
/// shared decision core.
#[test]
fn fork_choice_mismatched_and_future_double_votes_still_exclude() {
    let (a, a2, b2) = (sim_root(1), sim_root(2), sim_root(4));
    // v1 votes a2@2, then claims a@2 (a is really at slot 1).
    let report = score_fork_choice(
        &snapshot(&[60, 40]),
        &fork_tree(),
        &[fork_vote(1, 2, a2), fork_vote(1, 2, a), fork_vote(2, 2, b2)],
        None,
        2,
        100,
    )
    .unwrap();
    assert_eq!(report.invalid_votes_excluded, 1);
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.chosen_root, Some(b2));

    // v1 double-votes at a future slot; its earlier valid vote
    // must not stay counted either.
    let report = score_fork_choice(
        &snapshot(&[60, 40]),
        &fork_tree(),
        &[
            fork_vote(1, 2, a2),
            fork_vote(1, 9, a2),
            fork_vote(1, 9, b2),
            fork_vote(2, 2, b2),
        ],
        None,
        2,
        100,
    )
    .unwrap();
    assert_eq!(report.invalid_votes_excluded, 2);
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.chosen_root, Some(b2));

    // An unknown validator's double vote manufactures no
    // equivocator entry and disturbs nothing.
    let report = score_fork_choice(
        &snapshot(&[60, 40]),
        &fork_tree(),
        &[
            fork_vote(9, 2, a2),
            fork_vote(9, 2, sim_root(99)),
            fork_vote(2, 2, b2),
        ],
        None,
        2,
        100,
    )
    .unwrap();
    assert!(report.equivocating_validators.is_empty());
    assert_eq!(report.chosen_root, Some(b2));
}

/// Runtime-bound finality decision: a slot before the epoch must
/// not finalize on this epoch's stake, however much stake votes.
#[test]
fn decide_finality_at_rejects_pre_epoch_slot() {
    let rt = runtime(&[80, 20], &[1, 2]);
    let root = sim_root(1);
    // In-epoch baseline still decides.
    let report = rt
        .decide_finality_at(
            FIRST,
            &[shaped(1, FIRST, AlpenglowVoteKind::Notarize, Some(root))],
        )
        .unwrap();
    assert_eq!(
        report.decision,
        FinalityDecision::FastFinalizedModel { root }
    );
    // Pre-epoch slot with the same 80% stake: refused.
    assert!(
        rt.decide_finality_at(
            FIRST - 1,
            &[shaped(
                1,
                FIRST - 1,
                AlpenglowVoteKind::Notarize,
                Some(root)
            )],
        )
        .is_err(),
        "pre-epoch finality decision must fail closed"
    );
}

/// A recorded model-finalized pin binds the runtime decision
/// layer: a competing root (or a skip decision) for the pinned
/// slot must be refused, never returned as decided finality.
#[test]
fn decide_finality_at_honours_recorded_pin() {
    let mut rt = runtime(&[80, 20], &[1, 2]);
    let (pin, competing) = (sim_root(10), sim_root(11));
    rt.propose_block(sim_validator(1), pin, None).unwrap();
    rt.propose_block(sim_validator(1), competing, None).unwrap();
    rt.cast_vote(sim_vote(1, FIRST, pin)).unwrap();
    assert_eq!(rt.model_finalized_root(FIRST), Some(pin));

    // The pin itself still decides cleanly.
    let report = rt
        .decide_finality_at(
            FIRST,
            &[shaped(1, FIRST, AlpenglowVoteKind::Notarize, Some(pin))],
        )
        .unwrap();
    assert_eq!(
        report.decision,
        FinalityDecision::FastFinalizedModel { root: pin }
    );
    // Competing root at 80%: refused, not FastFinalizedModel.
    assert!(
        rt.decide_finality_at(
            FIRST,
            &[shaped(
                1,
                FIRST,
                AlpenglowVoteKind::Notarize,
                Some(competing)
            )],
        )
        .is_err(),
        "competing finality over a recorded pin must fail closed"
    );
    // Skip decision for the pinned slot: refused.
    assert!(
        rt.decide_finality_at(FIRST, &[shaped(1, FIRST, AlpenglowVoteKind::Skip, None)],)
            .is_err(),
        "skip decision over a recorded pin must fail closed"
    );
    // An undecided tally is evidence only and still reports.
    let report = rt
        .decide_finality_at(
            FIRST,
            &[shaped(
                2,
                FIRST,
                AlpenglowVoteKind::Notarize,
                Some(competing),
            )],
        )
        .unwrap();
    assert_eq!(report.decision, FinalityDecision::Undecided);
}

/// Runtime-bound fork-choice decision must honour the recorded
/// pin exactly like heaviest-subtree fork choice: no explicit
/// finalized root still constrains to the pin's descendants, and
/// an explicit competing finalized root is refused.
#[test]
fn decide_fork_choice_decision_honours_recorded_pin() {
    let mut rt = runtime(&[80, 20], &[1, 1]);
    let (pin, competing) = (sim_root(20), sim_root(21));
    rt.propose_block(sim_validator(1), pin, None).unwrap();
    rt.propose_block(sim_validator(1), competing, None).unwrap();
    rt.cast_vote(sim_vote(1, FIRST, pin)).unwrap();
    assert_eq!(rt.model_finalized_root(FIRST), Some(pin));
    for _ in 0..4 {
        rt.advance_slot().unwrap();
    }
    let (child_pin, child_competing) = (sim_root(22), sim_root(23));
    let blocks = vec![
        shaped_block(FIRST, pin, None),
        shaped_block(FIRST, competing, None),
        shaped_block(FIRST + 4, child_pin, Some(pin)),
        shaped_block(FIRST + 4, child_competing, Some(competing)),
    ];
    // Only the competing child carries support.
    let votes = [shaped(
        2,
        FIRST + 4,
        AlpenglowVoteKind::Notarize,
        Some(child_competing),
    )];

    // No explicit finalized root: pin still constrains, so the
    // competing child is never chosen (pin descendant has no
    // support, hence no choice at all).
    let report = rt
        .decide_fork_choice_decision(&blocks, &votes, None, None)
        .unwrap();
    assert_ne!(report.chosen_root, Some(child_competing));
    assert_eq!(report.chosen_root, None);

    // Explicit competing finalized root: refused.
    assert!(
        rt.decide_fork_choice_decision(&blocks, &votes, Some(competing), None)
            .is_err(),
        "competing explicit finalized root must be refused"
    );
    // Explicit pin, and explicit descendant of the pin, are fine.
    let votes_pin = [shaped(
        1,
        FIRST + 4,
        AlpenglowVoteKind::Notarize,
        Some(child_pin),
    )];
    let report = rt
        .decide_fork_choice_decision(&blocks, &votes_pin, Some(pin), None)
        .unwrap();
    assert_eq!(report.chosen_root, Some(child_pin));
    let report = rt
        .decide_fork_choice_decision(&blocks, &votes_pin, Some(child_pin), None)
        .unwrap();
    assert_eq!(report.chosen_root, Some(child_pin));

    // Pin block omitted from the decision inputs: ancestry to the
    // pin is unproven, so the decision fails closed instead of
    // choosing the competing branch.
    let blocks_without_pin = vec![
        shaped_block(FIRST, competing, None),
        shaped_block(FIRST + 4, child_competing, Some(competing)),
    ];
    assert!(
        rt.decide_fork_choice_decision(&blocks_without_pin, &votes, None, None)
            .is_err(),
        "unproven ancestry to the recorded pin must fail closed"
    );
}
