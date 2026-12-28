//! Certificate race + fallback decision engines: adversarial and
//! composition tests through the public API only.
//!
//! Model only: unauthenticated vote-shaped data, no BLS
//! certificate verified, not finality evidence. See
//! `docs/ARCHITECTURE.md`.

use shc_core::certificate_race::{
    CERTIFICATE_RACE_LABEL, CertificateRaceOutcome, FallbackContext, FallbackDecision,
    RaceDecisionKind, TimedVoteEvent, WaitReason, decide_fallback, run_certificate_race,
};
use shc_core::consensus_model::{
    AlpenglowVote, AlpenglowVoteKind, BlockRoot, StakeEntry, StakeSnapshot, sim_validator,
};

const SLOT: u64 = 9_001;

fn snapshot(stakes: &[u64]) -> StakeSnapshot {
    StakeSnapshot::new(
        3,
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

fn root(n: u8) -> BlockRoot {
    let mut r = [0u8; 32];
    r[0] = n;
    r[31] = 0xCD;
    r
}

fn vote(validator: u64, kind: AlpenglowVoteKind, root: Option<BlockRoot>) -> AlpenglowVote {
    AlpenglowVote {
        validator: sim_validator(validator),
        slot: SLOT,
        kind,
        root,
    }
}

fn event(seq: u64, at_ms: u64, vote: AlpenglowVote) -> TimedVoteEvent {
    TimedVoteEvent {
        seq,
        observed_at_ms: at_ms,
        vote,
    }
}

#[test]
fn identical_trace_latency_is_comparable_across_arrival_patterns() {
    // Same vote set, two arrival patterns: the race report
    // quantifies exactly how much later the decision lands and
    // how many events were processed to reach it.
    let snap = snapshot(&[40, 40, 20]);
    let r = root(1);
    let fast_trace = vec![
        event(1, 10, vote(1, AlpenglowVoteKind::Notarize, Some(r))),
        event(2, 30, vote(2, AlpenglowVoteKind::Notarize, Some(r))),
        event(3, 40, vote(3, AlpenglowVoteKind::Skip, None)),
    ];
    let slow_trace = vec![
        event(1, 10, vote(3, AlpenglowVoteKind::Skip, None)),
        event(2, 500, vote(1, AlpenglowVoteKind::Notarize, Some(r))),
        event(3, 900, vote(2, AlpenglowVoteKind::Notarize, Some(r))),
    ];
    let a = run_certificate_race(&snap, SLOT, Some(0), &fast_trace).unwrap();
    let b = run_certificate_race(&snap, SLOT, Some(0), &slow_trace).unwrap();
    assert_eq!(a.decision_latency_from_slot_start_ms, Some(30));
    assert_eq!(b.decision_latency_from_slot_start_ms, Some(900));
    assert_eq!(a.events_processed_until_decision, Some(2));
    assert_eq!(b.events_processed_until_decision, Some(3));
    assert_eq!(a.label, CERTIFICATE_RACE_LABEL);
    assert_eq!(b.label, CERTIFICATE_RACE_LABEL);
}

#[test]
fn competing_roots_split_stake_and_stay_undecided() {
    // Two leaders' blocks split notarize stake 50/40, skip 10:
    // no certificate crosses, tallies show both roots.
    let snap = snapshot(&[50, 40, 10]);
    let (a, b) = (root(1), root(2));
    let events = vec![
        event(1, 10, vote(1, AlpenglowVoteKind::Notarize, Some(a))),
        event(2, 20, vote(2, AlpenglowVoteKind::Notarize, Some(b))),
        event(3, 30, vote(3, AlpenglowVoteKind::Skip, None)),
    ];
    let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
    assert_eq!(report.outcome, CertificateRaceOutcome::Undecided);
    assert_eq!(report.root_tallies.len(), 2);
    assert_eq!(report.skip_union_stake, 10);
    assert_eq!(report.required_stake_60, 60);
}

#[test]
fn equivocator_flood_cannot_force_a_decision_or_fake_safety() {
    // Validators 1..=3 equivocate across roots; only validator 4
    // (10) is clean. Race stays undecided and fallback does not
    // declare skip safe: conflicting stake counts as swing.
    let snap = snapshot(&[30, 30, 30, 10]);
    let (a, b) = (root(1), root(2));
    let mut votes = Vec::new();
    for v in 1..=3 {
        votes.push(vote(v, AlpenglowVoteKind::Notarize, Some(a)));
        votes.push(vote(v, AlpenglowVoteKind::Notarize, Some(b)));
    }
    votes.push(vote(4, AlpenglowVoteKind::Skip, None));
    let events: Vec<_> = votes
        .iter()
        .enumerate()
        .map(|(i, v)| event(i as u64 + 1, (i as u64 + 1) * 10, *v))
        .collect();
    let race = run_certificate_race(&snap, SLOT, None, &events).unwrap();
    assert_eq!(race.outcome, CertificateRaceOutcome::Undecided);
    assert_eq!(race.conflicting_stake_excluded, 90);
    assert_eq!(race.skip_union_stake, 10);

    // Own node is validator 4; it already skipped. Even past the
    // round-2 deadline it must not be told skip is "safe": 90
    // conflicting stake could adversarially be counted notarizing.
    let ctx = FallbackContext {
        own_validator: sim_validator(4),
        slot: SLOT,
        known_valid_root: None,
        now_ms: 1_000,
        round1_deadline_ms: 100,
        round2_deadline_ms: 200,
    };
    let decision = decide_fallback(&snap, &ctx, &votes).unwrap();
    assert!(!decision.safe_to_skip_fallback);
    assert_ne!(decision.decision, FallbackDecision::CastSkipFallback);
}

#[test]
fn recovered_node_walks_wait_to_safe_skip_fallback_as_votes_arrive() {
    // Own validator 5 (10) was offline in round 1. As skip votes
    // arrive and notarization becomes impossible, the decision
    // moves Wait -> CastSkipFallback, never earlier.
    let snap = snapshot(&[25, 25, 20, 20, 10]);
    let r = root(1);
    let ctx = FallbackContext {
        own_validator: sim_validator(5),
        slot: SLOT,
        known_valid_root: None,
        now_ms: 1_000,
        round1_deadline_ms: 100,
        round2_deadline_ms: 200,
    };
    // Stage 1: only notarize 25 observed; 65 unseen could do
    // anything. Not safe.
    let stage1 = vec![vote(1, AlpenglowVoteKind::Notarize, Some(r))];
    let d = decide_fallback(&snap, &ctx, &stage1).unwrap();
    assert!(matches!(d.decision, FallbackDecision::Wait { .. }));
    // Stage 2: skip 50, notarize 25, finalize 20 observed.
    // Unseen = own 10. Notarization potential 35 < 60: safe.
    // Skip potential 60: viable.
    let stage2 = vec![
        vote(1, AlpenglowVoteKind::Notarize, Some(r)),
        vote(2, AlpenglowVoteKind::Skip, None),
        vote(3, AlpenglowVoteKind::Skip, None),
        vote(4, AlpenglowVoteKind::Finalize, Some(r)),
    ];
    // Skip union is 45 here (25+20), potential 55 < 60: safe but
    // not viable, and notar-fallback potential 10: no viable
    // certificate is the honest answer.
    let d = decide_fallback(&snap, &ctx, &stage2).unwrap();
    assert!(d.safe_to_skip_fallback);
    assert_eq!(d.decision, FallbackDecision::NoViableCertificate);
    // Stage 3: validator 4 skip-fallbacks instead of finalizing:
    // skip union 65 already decided.
    let stage3 = vec![
        vote(1, AlpenglowVoteKind::Notarize, Some(r)),
        vote(2, AlpenglowVoteKind::Skip, None),
        vote(3, AlpenglowVoteKind::Skip, None),
        vote(4, AlpenglowVoteKind::SkipFallback, None),
    ];
    let d = decide_fallback(&snap, &ctx, &stage3).unwrap();
    assert_eq!(
        d.decision,
        FallbackDecision::AlreadyDecided {
            kind: RaceDecisionKind::Skip,
            root: None
        }
    );
}

#[test]
fn fallback_never_votes_unvalidated_root_over_generated_states() {
    // Property: over generated vote sets and contexts, any
    // root-bearing cast decision names the locally validated
    // root, skip-fallback implies safe_to_skip_fallback, and
    // notarize-fallback implies safe_to_notarize_fallback.
    let snap = snapshot(&[10, 15, 20, 25, 30]);
    let roots = [root(1), root(2)];
    let kinds = [
        AlpenglowVoteKind::Notarize,
        AlpenglowVoteKind::Finalize,
        AlpenglowVoteKind::Skip,
        AlpenglowVoteKind::NotarizeFallback,
        AlpenglowVoteKind::SkipFallback,
    ];
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u32
    };
    for _round in 0..500 {
        let n = (next() % 16) as usize;
        let votes: Vec<AlpenglowVote> = (0..n)
            .map(|_| {
                let validator = (next() % 5) as u64 + 1;
                let kind = kinds[(next() % 5) as usize];
                let r = if kind.requires_root() {
                    Some(roots[(next() % 2) as usize])
                } else {
                    None
                };
                vote(validator, kind, r)
            })
            .collect();
        let known = match next() % 3 {
            0 => None,
            1 => Some(roots[0]),
            _ => Some(roots[1]),
        };
        let ctx = FallbackContext {
            own_validator: sim_validator((next() % 5) as u64 + 1),
            slot: SLOT,
            known_valid_root: known,
            now_ms: (next() % 400) as u64,
            round1_deadline_ms: 100,
            round2_deadline_ms: 200,
        };
        let report = decide_fallback(&snap, &ctx, &votes).unwrap();
        match report.decision {
            FallbackDecision::CastNotarize { root }
            | FallbackDecision::CastFinalize { root }
            | FallbackDecision::CastNotarizeFallback { root } => {
                assert_eq!(Some(root), known, "voted an unvalidated root");
            }
            _ => {}
        }
        if report.decision == FallbackDecision::CastSkipFallback {
            assert!(report.safe_to_skip_fallback);
            assert!(ctx.now_ms >= ctx.round2_deadline_ms);
        }
        if matches!(
            report.decision,
            FallbackDecision::CastNotarizeFallback { .. }
        ) {
            assert!(report.safe_to_notarize_fallback);
            assert!(ctx.now_ms >= ctx.round2_deadline_ms);
        }
        assert_eq!(report.label, CERTIFICATE_RACE_LABEL);
    }
}

#[test]
fn race_undecided_trace_feeds_fallback_decision() {
    // Composition: race over a trace stays undecided; the same
    // votes drive the fallback engine to a safe action.
    let snap = snapshot(&[25, 25, 40, 10]);
    let r = root(1);
    let votes = vec![
        vote(1, AlpenglowVoteKind::Skip, None),
        vote(2, AlpenglowVoteKind::Skip, None),
        vote(3, AlpenglowVoteKind::Notarize, Some(r)),
    ];
    let events: Vec<_> = votes
        .iter()
        .enumerate()
        .map(|(i, v)| event(i as u64 + 1, (i as u64 + 1) * 10, *v))
        .collect();
    let race = run_certificate_race(&snap, SLOT, None, &events).unwrap();
    assert_eq!(race.outcome, CertificateRaceOutcome::Undecided);
    assert_eq!(race.skip_union_stake, 50);

    let ctx = FallbackContext {
        own_validator: sim_validator(4),
        slot: SLOT,
        known_valid_root: None,
        now_ms: 300,
        round1_deadline_ms: 100,
        round2_deadline_ms: 200,
    };
    let decision = decide_fallback(&snap, &ctx, &votes).unwrap();
    assert_eq!(decision.decision, FallbackDecision::CastSkipFallback);
    // Between deadlines with no validated block, the round-1
    // timeout skip is cast instead of waiting to skip-fallback.
    let early = FallbackContext { now_ms: 150, ..ctx };
    let decision = decide_fallback(&snap, &early, &votes).unwrap();
    assert_eq!(decision.decision, FallbackDecision::CastSkip);
    // With a validated block in the same window, fallback waits
    // for the round-2 deadline.
    let early_known = FallbackContext {
        now_ms: 150,
        known_valid_root: Some(r),
        ..ctx
    };
    let decision = decide_fallback(&snap, &early_known, &votes).unwrap();
    assert_eq!(
        decision.decision,
        FallbackDecision::Wait {
            reason: WaitReason::Round2Open
        }
    );
}

#[test]
fn non_dividing_total_boundary_is_exact() {
    // Total 101: 60% requires 61, 80% requires 81.
    let snap = snapshot(&[61, 20, 20]);
    let r = root(1);
    let events = vec![
        event(1, 10, vote(1, AlpenglowVoteKind::Notarize, Some(r))),
        event(2, 20, vote(2, AlpenglowVoteKind::Notarize, Some(r))),
    ];
    let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
    assert_eq!(report.required_stake_60, 61);
    assert_eq!(report.required_stake_80, 81);
    // 61 crosses notarization exactly; 81 crosses fast exactly.
    assert_eq!(report.crossings.len(), 3);
    assert!(report.crossings.iter().all(|c| c.overshoot_stake == 0));
    match report.outcome {
        CertificateRaceOutcome::Decided(d) => {
            assert_eq!(d.kind, RaceDecisionKind::FastFinalization);
            assert_eq!(d.at_ms, 20);
        }
        other => panic!("expected fast decision, got {other:?}"),
    }
}
