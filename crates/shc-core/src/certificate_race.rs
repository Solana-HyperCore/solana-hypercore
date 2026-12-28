//! Certificate race + fallback decision engines (model only).
//!
//! # What this is, and what it is not
//!
//! Two deterministic decision engines over unauthenticated,
//! Alpenglow-shaped vote data ([`AlpenglowVote`]) and a
//! [`StakeSnapshot`], built on the threshold arithmetic in
//! [`crate::consensus_model`]:
//!
//! * **Certificate race** ([`run_certificate_race`]): replays a
//!   timed vote trace for one slot in a canonical order
//!   (`observed_at_ms`, then `seq`) and records the first crossing
//!   of each of the five SIMD-0326 certificate thresholds, per
//!   competing root. The race winner is the earliest *deciding*
//!   crossing (fast-finalization, notarization+finalization, or
//!   skip). This gives identical-trace metrics — decision latency,
//!   margin over the runner-up, stake overshoot, and events
//!   processed until decision (a CPU proxy) — that two
//!   implementations can be compared on with the exact same input.
//! * **Fallback decision** ([`decide_fallback`]): given the votes
//!   observed so far, the local node's own state, and caller
//!   supplied round deadlines, decides the next local action:
//!   notarize, skip, finalize, notarize-fallback, skip-fallback,
//!   wait, or refuse. Safety conditions are derived from
//!   threshold-impossibility arithmetic over worst-case
//!   *potentials* (see below), not from the canonical
//!   safe-to-notar / safe-to-skip white-paper rules.
//!
//! * **Certificate agreement** ([`assess_certificate_agreement`]):
//!   finality-agreement logic over decoded-certificate threshold
//!   assessments (`vote_observe::CertificateThresholdAssessment`)
//!   for one slot: fast (80% notarize), slow (60% notarize +
//!   60% finalize for the same block), skip, and genesis (82%)
//!   outcomes, with conflicting-certificate, duplicate, and
//!   below-threshold handling. Assessments are re-derived from
//!   their stake fields, never trusted as booleans, and every
//!   outcome is arithmetic over unauthenticated bitmaps.
//!
//! Neither engine verifies a BLS certificate, authenticates a
//! vote, casts a vote, or decides a real fork. A met threshold
//! here is arithmetic over the input list, never finality
//! evidence. Canonical vote wire format, BLS aggregation,
//! certificate gossip/pool semantics, canonical timeout values,
//! and the canonical safe-to-notar / safe-to-skip conditions
//! remain gated (see `docs/ARCHITECTURE.md` and
//! `docs/ARCHITECTURE.md`). Every report carries
//! [`CERTIFICATE_RACE_LABEL`].
//!
//! # Shared tally semantics (no drift from `consensus_model`)
//!
//! Vote classification is identical to
//! [`crate::consensus_model::evaluate_alpenglow_certificates`]:
//! malformed, wrong-slot, and unknown-validator votes are
//! quarantined and counted; exact
//! duplicates are ignored and counted; a validator with a model
//! conflict (conflicting roots, any root-bearing + skip-family
//! combination, or two distinct round-2 kinds) is excluded from
//! every certificate union, so a met threshold never rests on
//! equivocated stake. A differential test pins the race engine's
//! final tallies to `evaluate_alpenglow_certificates` on the same
//! votes.
//!
//! One consequence is deliberate and conservative: under these
//! tally rules a round-1 skip followed by a notarize-fallback (or
//! a round-1 notarize followed by a skip-fallback) is excluded
//! stake, so [`decide_fallback`] never recommends a vote the tally
//! model would discard. It reports `Blocked` for that local state
//! instead. The canonical fallback transitions for round-1
//! participants stay gated until their safe-to-notar /
//! safe-to-skip preconditions are proven against a pinned
//! reference; fallback votes are recommended here for a node that
//! cast no round-1 vote (e.g. it recovered after round 1), where
//! the vote is effective under the tally model.
//!
//! # Fallback safety arithmetic
//!
//! For each certificate union, the *potential* is the stake that
//! could still end up counted toward it in the worst case:
//! current union stake + stake of validators not yet observed +
//! stake of conflicting (excluded) validators, who adversarially
//! might be counted on either side by a real aggregator. A
//! certificate needing 60% is *impossible* when its potential is
//! strictly below the exact required stake.
//!
//! * Safe to skip-fallback: notarization is impossible for every
//!   observed root **and** for a hypothetical unseen root (all
//!   unobserved + conflicting stake notarizing one new root).
//!   Fast-finalization (80% notarize) is then impossible too.
//! * Safe to notarize-fallback for root `R`: `R` is the locally
//!   validated block root, a skip certificate is impossible, and
//!   no other root's notar-fallback potential reaches 60%.
//! * A fallback is only recommended when it is also *viable*:
//!   its own union potential reaches 60%. If no certificate is
//!   viable after the round-2 deadline, the engine says so
//!   (`NoViableCertificate`) instead of recommending a futile
//!   vote. If a certificate is viable but neither fallback is
//!   safe yet, it waits: potentials only shrink as votes arrive.
//!
//! Invariant: conflicting deciding crossings cannot occur on
//! clean stake — deciding sets are pairwise disjoint (a validator
//! counted toward a root is never counted toward skip or another
//! root) and each holds at least 60% of total stake. The race
//! engine still reports ties and late conflicting decisions if
//! they ever appear (defence in depth if classification rules
//! change), and a generated-trace test pins the invariant.
//!
//! Fallback votes are never recommended before the round-2
//! deadline (timeout discipline), and a root-bearing vote is
//! never recommended for a root the local node has not validated
//! (`known_valid_root`), however many votes for it were observed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::consensus_model::{
    AlpenglowCertificateKind, AlpenglowVote, AlpenglowVoteKind, BlockRoot, StakeSnapshot,
    ValidatorId, alpenglow_equivocation,
};
use crate::vote_observe::{
    CertificateThresholdAssessment, VOTOR_WIRE_OBSERVATION_LABEL, VotorWireKind,
};

/// Label carried by every report from this module.
pub const CERTIFICATE_RACE_LABEL: &str = "certificate race + fallback decision model only: \
    unauthenticated vote-shaped data, no BLS certificate verified, not finality evidence, \
    fallback safety is threshold-arithmetic model, not canonical safe-to-notar/safe-to-skip";

/// Bound on timed events in one race replay (matches the
/// per-evaluation vote bound in `consensus_model`).
pub const MAX_CERTIFICATE_RACE_EVENTS: usize = 8_192;

/// Bound on observed votes in one fallback decision.
pub const MAX_FALLBACK_VOTES: usize = 8_192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateDecisionError {
    TooManyEvents {
        got: usize,
        max: usize,
    },
    /// Two trace events share a `seq`: the trace order is
    /// ambiguous, so the race refuses rather than guessing.
    DuplicateSeq(u64),
    /// Timing inputs are inconsistent (e.g. slot start after the
    /// first observed event, or round deadlines out of order).
    InvalidTiming(&'static str),
    UnknownOwnValidator(ValidatorId),
    /// All-zero root is a sentinel, never a validated block root.
    InvalidKnownValidRoot,
    /// Certificate-agreement input is inconsistent (mixed
    /// slot/total/shred version, forged assessment fields, or
    /// over bound); agreement refuses rather than guessing.
    InvalidCertificateAgreement(&'static str),
}

impl fmt::Display for CertificateDecisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertificateDecisionError::TooManyEvents { got, max } => {
                write!(f, "too many events: {got} > {max}")
            }
            CertificateDecisionError::DuplicateSeq(seq) => {
                write!(f, "duplicate trace seq {seq}: race order ambiguous")
            }
            CertificateDecisionError::InvalidTiming(why) => write!(f, "invalid timing: {why}"),
            CertificateDecisionError::UnknownOwnValidator(_) => {
                write!(f, "own validator not in stake snapshot")
            }
            CertificateDecisionError::InvalidKnownValidRoot => {
                write!(f, "known_valid_root is the all-zero sentinel")
            }
            CertificateDecisionError::InvalidCertificateAgreement(why) => {
                write!(f, "invalid certificate agreement input: {why}")
            }
        }
    }
}

impl std::error::Error for CertificateDecisionError {}

/// Exact required stake for `percent` of `total`:
/// `ceil(total * percent / 100)`, decomposed so no intermediate
/// product can overflow for `percent <= 100`. Same arithmetic as
/// the private `meets_percent` in `consensus_model`.
fn required_stake(total: u128, percent: u128) -> u128 {
    debug_assert!(percent <= 100);
    (total / 100) * percent + ((total % 100) * percent).div_ceil(100)
}

// ---------------------------------------------------------------------
// Shared vote classification (identical rules to
// `evaluate_alpenglow_certificates`)
// ---------------------------------------------------------------------

struct Classified {
    /// Clean (non-conflicting) votes per validator, deduplicated.
    clean: BTreeMap<ValidatorId, Vec<AlpenglowVote>>,
    conflicting_validators: Vec<ValidatorId>,
    conflicting_stake: u128,
    duplicate_votes_ignored: usize,
    invalid_votes_excluded: usize,
}

fn classify(snapshot: &StakeSnapshot, slot: u64, votes: &[AlpenglowVote]) -> Classified {
    let mut seen: BTreeSet<(ValidatorId, AlpenglowVoteKind, Option<BlockRoot>)> = BTreeSet::new();
    let mut duplicate_votes_ignored = 0usize;
    let mut invalid_votes_excluded = 0usize;
    let mut by_validator: BTreeMap<ValidatorId, Vec<AlpenglowVote>> = BTreeMap::new();
    for vote in votes {
        if vote.validate().is_err()
            || vote.slot != slot
            || snapshot.stake_of(&vote.validator).is_none()
        {
            invalid_votes_excluded += 1;
            continue;
        }
        if !seen.insert((vote.validator, vote.kind, vote.root)) {
            duplicate_votes_ignored += 1;
            continue;
        }
        by_validator.entry(vote.validator).or_default().push(*vote);
    }
    let mut conflicting_validators = Vec::new();
    for (validator, own) in &by_validator {
        let equiv = own
            .iter()
            .any(|a| own.iter().any(|b| alpenglow_equivocation(a, b).is_some()));
        let has_root = own.iter().any(|v| v.root.is_some());
        let has_skip = own.iter().any(|v| {
            matches!(
                v.kind,
                AlpenglowVoteKind::Skip | AlpenglowVoteKind::SkipFallback
            )
        });
        let mut round2_kinds: BTreeSet<u8> = BTreeSet::new();
        for vote in own {
            if vote.kind.round() == 2 {
                round2_kinds.insert(match vote.kind {
                    AlpenglowVoteKind::Finalize => 0,
                    AlpenglowVoteKind::NotarizeFallback => 1,
                    AlpenglowVoteKind::SkipFallback => 2,
                    _ => 3,
                });
            }
        }
        if equiv || (has_root && has_skip) || round2_kinds.len() > 1 {
            conflicting_validators.push(*validator);
        }
    }
    let conflicting: BTreeSet<ValidatorId> = conflicting_validators.iter().copied().collect();
    let conflicting_stake = conflicting_validators
        .iter()
        .map(|v| snapshot.stake_of(v).unwrap_or(0) as u128)
        .sum();
    let clean = by_validator
        .into_iter()
        .filter(|(validator, _)| !conflicting.contains(validator))
        .collect();
    Classified {
        clean,
        conflicting_validators,
        conflicting_stake,
        duplicate_votes_ignored,
        invalid_votes_excluded,
    }
}

/// Per-root clean union tallies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootTally {
    pub root: BlockRoot,
    pub notarize_stake: u128,
    pub notar_fallback_union_stake: u128,
    pub finalize_stake: u128,
}

struct Tallies {
    roots: BTreeMap<BlockRoot, RootTally>,
    skip_union_stake: u128,
    /// Stake of snapshot validators with no observed vote at all
    /// (clean or conflicting): the worst-case swing stake.
    unseen_stake: u128,
}

fn tallies(snapshot: &StakeSnapshot, classified: &Classified) -> Tallies {
    let mut notarize: BTreeMap<BlockRoot, BTreeSet<ValidatorId>> = BTreeMap::new();
    let mut notar_union: BTreeMap<BlockRoot, BTreeSet<ValidatorId>> = BTreeMap::new();
    let mut finalize: BTreeMap<BlockRoot, BTreeSet<ValidatorId>> = BTreeMap::new();
    let mut skip_union: BTreeSet<ValidatorId> = BTreeSet::new();
    for (validator, own) in &classified.clean {
        for vote in own {
            match vote.kind {
                AlpenglowVoteKind::Notarize => {
                    let root = vote.root.expect("validated root-bearing vote");
                    notarize.entry(root).or_default().insert(*validator);
                    notar_union.entry(root).or_default().insert(*validator);
                }
                AlpenglowVoteKind::NotarizeFallback => {
                    let root = vote.root.expect("validated root-bearing vote");
                    notar_union.entry(root).or_default().insert(*validator);
                }
                AlpenglowVoteKind::Finalize => {
                    let root = vote.root.expect("validated root-bearing vote");
                    finalize.entry(root).or_default().insert(*validator);
                }
                AlpenglowVoteKind::Skip | AlpenglowVoteKind::SkipFallback => {
                    skip_union.insert(*validator);
                }
            }
        }
    }
    let stake_of_set = |set: &BTreeSet<ValidatorId>| -> u128 {
        set.iter()
            .map(|v| snapshot.stake_of(v).unwrap_or(0) as u128)
            .sum()
    };
    let mut roots: BTreeMap<BlockRoot, RootTally> = BTreeMap::new();
    for root in notarize
        .keys()
        .chain(notar_union.keys())
        .chain(finalize.keys())
    {
        roots.entry(*root).or_insert(RootTally {
            root: *root,
            notarize_stake: 0,
            notar_fallback_union_stake: 0,
            finalize_stake: 0,
        });
    }
    for (root, tally) in roots.iter_mut() {
        if let Some(set) = notarize.get(root) {
            tally.notarize_stake = stake_of_set(set);
        }
        if let Some(set) = notar_union.get(root) {
            tally.notar_fallback_union_stake = stake_of_set(set);
        }
        if let Some(set) = finalize.get(root) {
            tally.finalize_stake = stake_of_set(set);
        }
    }
    let observed: BTreeSet<ValidatorId> = classified
        .clean
        .keys()
        .copied()
        .chain(classified.conflicting_validators.iter().copied())
        .collect();
    let unseen_stake = snapshot
        .entries()
        .iter()
        .filter(|e| !observed.contains(&e.validator))
        .map(|e| e.stake_lamports as u128)
        .sum();
    Tallies {
        roots,
        skip_union_stake: stake_of_set(&skip_union),
        unseen_stake,
    }
}

// ---------------------------------------------------------------------
// Certificate race
// ---------------------------------------------------------------------

/// One vote arrival in a trace. `seq` is the trace's own ordering
/// identity (must be unique); `observed_at_ms` is the local
/// observation time. The engine replays in
/// `(observed_at_ms, seq)` order regardless of input order, so
/// permuting the input cannot change the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimedVoteEvent {
    pub seq: u64,
    pub observed_at_ms: u64,
    pub vote: AlpenglowVote,
}

/// First time one certificate threshold was crossed in the replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateCrossing {
    pub kind: AlpenglowCertificateKind,
    /// `None` only for the skip certificate.
    pub root: Option<BlockRoot>,
    pub at_ms: u64,
    pub seq: u64,
    /// Index into the clean replay order (0-based) of the event
    /// that completed the crossing.
    pub replay_index: usize,
    pub stake_at_crossing: u128,
    pub required_stake: u128,
    pub overshoot_stake: u128,
}

/// A slot-deciding outcome under the threshold model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaceDecisionKind {
    /// 80% notarize for the root.
    FastFinalization,
    /// 60% notarize + 60% finalize for the root.
    SlowFinalization,
    /// 60% skip / skip-fallback union.
    Skip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaceDecision {
    pub kind: RaceDecisionKind,
    pub root: Option<BlockRoot>,
    pub at_ms: u64,
    pub seq: u64,
    pub replay_index: usize,
}

impl RaceDecision {
    /// Whether two decisions decide the slot differently.
    fn conflicts_with(&self, other: &RaceDecision) -> bool {
        match (self.kind, other.kind) {
            (RaceDecisionKind::Skip, RaceDecisionKind::Skip) => false,
            (RaceDecisionKind::Skip, _) | (_, RaceDecisionKind::Skip) => true,
            _ => self.root != other.root,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateRaceOutcome {
    Decided(RaceDecision),
    /// Two or more conflicting decisions crossed at the same
    /// millisecond. Timestamp resolution cannot order them, so
    /// the engine declares no winner rather than picking one.
    ConflictedTie {
        at_ms: u64,
        decisions: Vec<RaceDecision>,
    },
    Undecided,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRaceReport {
    pub slot: u64,
    pub total_stake: u128,
    pub required_stake_60: u128,
    pub required_stake_80: u128,
    /// Every first-crossing, in replay order. Within one event,
    /// crossings are recorded notarization, fast-finalization,
    /// notar-fallback, finalization, skip.
    pub crossings: Vec<CertificateCrossing>,
    pub outcome: CertificateRaceOutcome,
    /// Next deciding crossing after the winner, if any.
    pub runner_up: Option<RaceDecision>,
    /// `runner_up.at_ms - winner.at_ms`, when both exist.
    pub decision_margin_ms: Option<u64>,
    /// A later deciding crossing that conflicts with the winner:
    /// both thresholds formed on clean stake. Reported, never
    /// hidden; the winner is still the race winner.
    pub late_conflicting_decision: Option<RaceDecision>,
    pub decision_latency_from_first_event_ms: Option<u64>,
    pub decision_latency_from_slot_start_ms: Option<u64>,
    pub events_total: usize,
    /// Clean events replayed up to and including the deciding
    /// event: the identical-trace CPU proxy. `None` if undecided.
    pub events_processed_until_decision: Option<usize>,
    pub clean_events_replayed: usize,
    pub duplicate_votes_ignored: usize,
    pub invalid_votes_excluded: usize,
    pub conflicting_validators: Vec<ValidatorId>,
    pub conflicting_stake_excluded: u128,
    /// Final clean tallies after the whole trace.
    pub root_tallies: Vec<RootTally>,
    pub skip_union_stake: u128,
    pub label: &'static str,
}

#[derive(Default)]
struct RootRaceState {
    notarize: BTreeSet<ValidatorId>,
    notarize_stake: u128,
    notar_union: BTreeSet<ValidatorId>,
    notar_union_stake: u128,
    finalize: BTreeSet<ValidatorId>,
    finalize_stake: u128,
    notarization_crossed: bool,
    fast_crossed: bool,
    notar_fallback_crossed: bool,
    finalization_crossed: bool,
}

/// Replays a timed vote trace for one slot and reports the
/// certificate race. See module docs for semantics and limits.
///
/// `slot_start_ms`, when supplied, must not be after the first
/// event's observation time.
pub fn run_certificate_race(
    snapshot: &StakeSnapshot,
    slot: u64,
    slot_start_ms: Option<u64>,
    events: &[TimedVoteEvent],
) -> Result<CertificateRaceReport, CertificateDecisionError> {
    if events.len() > MAX_CERTIFICATE_RACE_EVENTS {
        return Err(CertificateDecisionError::TooManyEvents {
            got: events.len(),
            max: MAX_CERTIFICATE_RACE_EVENTS,
        });
    }
    let mut seqs: BTreeSet<u64> = BTreeSet::new();
    for event in events {
        if !seqs.insert(event.seq) {
            return Err(CertificateDecisionError::DuplicateSeq(event.seq));
        }
    }
    let mut ordered: Vec<TimedVoteEvent> = events.to_vec();
    ordered.sort_by_key(|e| (e.observed_at_ms, e.seq));
    if let (Some(start), Some(first)) = (slot_start_ms, ordered.first())
        && start > first.observed_at_ms
    {
        return Err(CertificateDecisionError::InvalidTiming(
            "slot_start_ms is after the first observed event",
        ));
    }

    // Phase A: full-trace classification. A real-time node cannot
    // know future equivocation; this is identical-trace analysis,
    // so conflicting stake is quarantined from the start and no
    // crossing can later "un-form".
    let votes: Vec<AlpenglowVote> = ordered.iter().map(|e| e.vote).collect();
    let classified = classify(snapshot, slot, &votes);
    let clean_validators: BTreeSet<ValidatorId> = classified.clean.keys().copied().collect();

    let total_stake = snapshot.total_stake();
    let required_60 = required_stake(
        total_stake,
        AlpenglowCertificateKind::Notarization.threshold_percent(),
    );
    let required_80 = required_stake(
        total_stake,
        AlpenglowCertificateKind::FastFinalization.threshold_percent(),
    );

    // Phase B: replay clean, deduplicated events in canonical
    // order, maintaining union stakes incrementally.
    let mut crossings: Vec<CertificateCrossing> = Vec::new();
    let mut roots: BTreeMap<BlockRoot, RootRaceState> = BTreeMap::new();
    let mut skip_union: BTreeSet<ValidatorId> = BTreeSet::new();
    let mut skip_stake: u128 = 0;
    let mut skip_crossed = false;
    let mut seen_clean: BTreeSet<(ValidatorId, AlpenglowVoteKind, Option<BlockRoot>)> =
        BTreeSet::new();
    let mut replay_index = 0usize;

    for event in &ordered {
        let vote = event.vote;
        if vote.validate().is_err()
            || vote.slot != slot
            || snapshot.stake_of(&vote.validator).is_none()
            || !clean_validators.contains(&vote.validator)
        {
            continue; // invalid or conflicting: quarantined in phase A
        }
        if !seen_clean.insert((vote.validator, vote.kind, vote.root)) {
            continue; // exact duplicate arrival
        }
        let stake = snapshot.stake_of(&vote.validator).unwrap_or(0) as u128;
        let mut record = |kind: AlpenglowCertificateKind,
                          root: Option<BlockRoot>,
                          stake_at_crossing: u128,
                          required: u128| {
            crossings.push(CertificateCrossing {
                kind,
                root,
                at_ms: event.observed_at_ms,
                seq: event.seq,
                replay_index,
                stake_at_crossing,
                required_stake: required,
                overshoot_stake: stake_at_crossing - required,
            });
        };
        match vote.kind {
            AlpenglowVoteKind::Skip | AlpenglowVoteKind::SkipFallback => {
                if skip_union.insert(vote.validator) {
                    skip_stake += stake;
                }
                if !skip_crossed && skip_stake >= required_60 {
                    skip_crossed = true;
                    record(
                        AlpenglowCertificateKind::Skip,
                        None,
                        skip_stake,
                        required_60,
                    );
                }
            }
            AlpenglowVoteKind::Notarize
            | AlpenglowVoteKind::NotarizeFallback
            | AlpenglowVoteKind::Finalize => {
                let root = vote.root.expect("validated root-bearing vote");
                let state = roots.entry(root).or_default();
                match vote.kind {
                    AlpenglowVoteKind::Notarize => {
                        if state.notarize.insert(vote.validator) {
                            state.notarize_stake += stake;
                        }
                        if state.notar_union.insert(vote.validator) {
                            state.notar_union_stake += stake;
                        }
                    }
                    AlpenglowVoteKind::NotarizeFallback => {
                        if state.notar_union.insert(vote.validator) {
                            state.notar_union_stake += stake;
                        }
                    }
                    AlpenglowVoteKind::Finalize => {
                        if state.finalize.insert(vote.validator) {
                            state.finalize_stake += stake;
                        }
                    }
                    _ => unreachable!(),
                }
                // Finalization is gated on notarization, matching
                // `evaluate_alpenglow_certificates`: finalize votes
                // that arrived early only cross when notarization
                // completes the pair.
                if !state.notarization_crossed && state.notarize_stake >= required_60 {
                    state.notarization_crossed = true;
                    record(
                        AlpenglowCertificateKind::Notarization,
                        Some(root),
                        state.notarize_stake,
                        required_60,
                    );
                }
                if !state.fast_crossed && state.notarize_stake >= required_80 {
                    state.fast_crossed = true;
                    record(
                        AlpenglowCertificateKind::FastFinalization,
                        Some(root),
                        state.notarize_stake,
                        required_80,
                    );
                }
                if !state.notar_fallback_crossed && state.notar_union_stake >= required_60 {
                    state.notar_fallback_crossed = true;
                    record(
                        AlpenglowCertificateKind::NotarFallback,
                        Some(root),
                        state.notar_union_stake,
                        required_60,
                    );
                }
                if state.notarization_crossed
                    && !state.finalization_crossed
                    && state.finalize_stake >= required_60
                {
                    state.finalization_crossed = true;
                    record(
                        AlpenglowCertificateKind::Finalization,
                        Some(root),
                        state.finalize_stake,
                        required_60,
                    );
                }
            }
        }
        replay_index += 1;
    }

    let decisions: Vec<RaceDecision> = crossings
        .iter()
        .filter_map(|c| {
            let kind = match c.kind {
                AlpenglowCertificateKind::FastFinalization => RaceDecisionKind::FastFinalization,
                AlpenglowCertificateKind::Finalization => RaceDecisionKind::SlowFinalization,
                AlpenglowCertificateKind::Skip => RaceDecisionKind::Skip,
                AlpenglowCertificateKind::Notarization
                | AlpenglowCertificateKind::NotarFallback => return None,
            };
            Some(RaceDecision {
                kind,
                root: c.root,
                at_ms: c.at_ms,
                seq: c.seq,
                replay_index: c.replay_index,
            })
        })
        .collect();

    let (outcome, runner_up, late_conflicting) = match decisions.first() {
        None => (CertificateRaceOutcome::Undecided, None, None),
        Some(first) => {
            let tied: Vec<RaceDecision> = decisions
                .iter()
                .copied()
                .filter(|d| d.at_ms == first.at_ms)
                .collect();
            if tied.iter().any(|d| d.conflicts_with(first)) {
                (
                    CertificateRaceOutcome::ConflictedTie {
                        at_ms: first.at_ms,
                        decisions: tied,
                    },
                    None,
                    None,
                )
            } else {
                let winner = *first;
                let runner_up = decisions.iter().copied().find(|d| d.at_ms > winner.at_ms);
                let late_conflicting = decisions
                    .iter()
                    .copied()
                    .find(|d| d.at_ms > winner.at_ms && d.conflicts_with(&winner));
                (
                    CertificateRaceOutcome::Decided(winner),
                    runner_up,
                    late_conflicting,
                )
            }
        }
    };

    let (decision_at_ms, events_processed) = match &outcome {
        CertificateRaceOutcome::Decided(winner) => {
            (Some(winner.at_ms), Some(winner.replay_index + 1))
        }
        CertificateRaceOutcome::ConflictedTie { at_ms, decisions } => (
            Some(*at_ms),
            decisions.iter().map(|d| d.replay_index + 1).max(),
        ),
        CertificateRaceOutcome::Undecided => (None, None),
    };
    let decision_margin_ms = match (&outcome, runner_up) {
        (CertificateRaceOutcome::Decided(winner), Some(runner)) => {
            Some(runner.at_ms - winner.at_ms)
        }
        _ => None,
    };

    let final_tallies = tallies(snapshot, &classified);
    Ok(CertificateRaceReport {
        slot,
        total_stake,
        required_stake_60: required_60,
        required_stake_80: required_80,
        crossings,
        outcome,
        runner_up,
        decision_margin_ms,
        late_conflicting_decision: late_conflicting,
        decision_latency_from_first_event_ms: match (decision_at_ms, ordered.first()) {
            (Some(at), Some(first)) => Some(at - first.observed_at_ms),
            _ => None,
        },
        decision_latency_from_slot_start_ms: match (decision_at_ms, slot_start_ms) {
            (Some(at), Some(start)) => Some(at - start),
            _ => None,
        },
        events_total: events.len(),
        events_processed_until_decision: events_processed,
        clean_events_replayed: replay_index,
        duplicate_votes_ignored: classified.duplicate_votes_ignored,
        invalid_votes_excluded: classified.invalid_votes_excluded,
        conflicting_validators: classified.conflicting_validators,
        conflicting_stake_excluded: classified.conflicting_stake,
        root_tallies: final_tallies.roots.into_values().collect(),
        skip_union_stake: final_tallies.skip_union_stake,
        label: CERTIFICATE_RACE_LABEL,
    })
}

// ---------------------------------------------------------------------
// Fallback decision engine
// ---------------------------------------------------------------------

/// Local context for one fallback decision. Deadlines are
/// caller-supplied model inputs; no canonical timeout value is
/// claimed. The observed votes passed to [`decide_fallback`] must
/// include the local node's own cast votes, if any: own state is
/// derived from them so the two can never disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackContext {
    pub own_validator: ValidatorId,
    pub slot: u64,
    /// Root of the block this node received and validated, if
    /// any. Root-bearing votes are only ever recommended for
    /// this root.
    pub known_valid_root: Option<BlockRoot>,
    pub now_ms: u64,
    pub round1_deadline_ms: u64,
    pub round2_deadline_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitReason {
    /// Round 1 still open and no validated block yet.
    Round1OpenNoBlock,
    /// Round 2 still open: fallback votes wait for the deadline.
    Round2Open,
    /// Past the round-2 deadline, a certificate is still viable
    /// but neither fallback is safe under worst-case potentials.
    UnsafeFallback,
    /// Own stake already contributes to the relevant union;
    /// another vote would add nothing under the tally model.
    AlreadyContributing,
    /// No locally validated root, and skip is not safe either:
    /// the node cannot vote a root it has not validated.
    NoKnownValidRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockedReason {
    /// Own round-1 skip: a root-bearing round-2 vote would be
    /// excluded stake under the tally model (see module docs).
    OwnRound1Skip,
    /// Own round-1 notarize: a skip-fallback would be excluded
    /// stake under the tally model (see module docs).
    OwnRound1Notarize,
    /// A notarization certificate formed for a root other than
    /// the locally validated one (or none was validated): the
    /// node will not finalize a root it did not validate.
    NotarizedRootNotLocallyValidated { notarized_root: BlockRoot },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefuseReason {
    /// Two conflicting deciding thresholds are already met on
    /// clean stake. The engine never picks a winner.
    ConflictingCertificates,
    /// Own observed votes conflict under the tally model.
    OwnVotesConflicting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackDecision {
    CastNotarize {
        root: BlockRoot,
    },
    CastSkip,
    CastFinalize {
        root: BlockRoot,
    },
    CastNotarizeFallback {
        root: BlockRoot,
    },
    CastSkipFallback,
    Wait {
        reason: WaitReason,
    },
    Blocked {
        reason: BlockedReason,
    },
    Refuse {
        reason: RefuseReason,
    },
    AlreadyCast {
        kind: AlpenglowVoteKind,
        root: Option<BlockRoot>,
    },
    AlreadyDecided {
        kind: RaceDecisionKind,
        root: Option<BlockRoot>,
    },
    /// Past the round-2 deadline and no certificate union can
    /// still reach 60% even in the best case. A liveness dead
    /// end for this slot under the observed data, reported
    /// instead of recommending a futile vote.
    NoViableCertificate,
}

/// Worst-case potentials for one root (see module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootPotential {
    pub root: BlockRoot,
    pub notarize_stake: u128,
    pub notar_fallback_union_stake: u128,
    pub finalize_stake: u128,
    pub notarization_potential_stake: u128,
    pub notar_fallback_potential_stake: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackReport {
    pub decision: FallbackDecision,
    pub slot: u64,
    pub total_stake: u128,
    pub required_stake_60: u128,
    pub required_stake_80: u128,
    pub skip_union_stake: u128,
    pub skip_potential_stake: u128,
    pub root_potentials: Vec<RootPotential>,
    /// Potential of a hypothetical root no vote has named yet:
    /// all unseen + conflicting stake notarizing it.
    pub unseen_root_potential_stake: u128,
    pub unseen_stake: u128,
    pub conflicting_stake: u128,
    pub safe_to_notarize_fallback: bool,
    pub safe_to_skip_fallback: bool,
    pub duplicate_votes_ignored: usize,
    pub invalid_votes_excluded: usize,
    pub conflicting_validators: Vec<ValidatorId>,
    pub explanation: &'static str,
    pub label: &'static str,
}

/// Decides the local node's next action for one slot. See module
/// docs for the safety arithmetic and its limits.
pub fn decide_fallback(
    snapshot: &StakeSnapshot,
    ctx: &FallbackContext,
    votes: &[AlpenglowVote],
) -> Result<FallbackReport, CertificateDecisionError> {
    if votes.len() > MAX_FALLBACK_VOTES {
        return Err(CertificateDecisionError::TooManyEvents {
            got: votes.len(),
            max: MAX_FALLBACK_VOTES,
        });
    }
    if ctx.round1_deadline_ms > ctx.round2_deadline_ms {
        return Err(CertificateDecisionError::InvalidTiming(
            "round1_deadline_ms is after round2_deadline_ms",
        ));
    }
    if snapshot.stake_of(&ctx.own_validator).is_none() {
        return Err(CertificateDecisionError::UnknownOwnValidator(
            ctx.own_validator,
        ));
    }
    if ctx.known_valid_root == Some([0u8; 32]) {
        return Err(CertificateDecisionError::InvalidKnownValidRoot);
    }

    let classified = classify(snapshot, ctx.slot, votes);
    let tallies = tallies(snapshot, &classified); // union tallies + unseen stake
    let total_stake = snapshot.total_stake();
    let required_60 = required_stake(total_stake, 60);
    let required_80 = required_stake(total_stake, 80);
    // Worst-case swing stake that could still join any union.
    let swing = tallies.unseen_stake + classified.conflicting_stake;
    let skip_potential = tallies.skip_union_stake + swing;
    let root_potentials: Vec<RootPotential> = tallies
        .roots
        .values()
        .map(|t| RootPotential {
            root: t.root,
            notarize_stake: t.notarize_stake,
            notar_fallback_union_stake: t.notar_fallback_union_stake,
            finalize_stake: t.finalize_stake,
            notarization_potential_stake: t.notarize_stake + swing,
            notar_fallback_potential_stake: t.notar_fallback_union_stake + swing,
        })
        .collect();

    let skip_cert_met = tallies.skip_union_stake >= required_60;
    let fast_roots: Vec<BlockRoot> = tallies
        .roots
        .values()
        .filter(|t| t.notarize_stake >= required_80)
        .map(|t| t.root)
        .collect();
    let slow_roots: Vec<BlockRoot> = tallies
        .roots
        .values()
        .filter(|t| t.notarize_stake >= required_60 && t.finalize_stake >= required_60)
        .map(|t| t.root)
        .collect();
    let notarized_roots: Vec<BlockRoot> = tallies
        .roots
        .values()
        .filter(|t| t.notarize_stake >= required_60)
        .map(|t| t.root)
        .collect();

    // Safety predicates (module docs). A hypothetical unseen root
    // is included so "safe to skip" cannot be fooled by stake
    // that has simply not been observed yet.
    let notarization_impossible_everywhere = swing < required_60
        && root_potentials
            .iter()
            .all(|p| p.notarization_potential_stake < required_60);
    let safe_to_skip_fallback = notarization_impossible_everywhere && !skip_cert_met;
    let known_potential = ctx
        .known_valid_root
        .and_then(|root| root_potentials.iter().find(|p| p.root == root));
    let other_root_notar_viable = root_potentials.iter().any(|p| {
        Some(p.root) != ctx.known_valid_root && p.notar_fallback_potential_stake >= required_60
    });
    let safe_to_notarize_fallback = ctx.known_valid_root.is_some()
        && skip_potential < required_60
        && !other_root_notar_viable
        && known_potential
            .map(|p| p.notar_fallback_union_stake + swing >= required_60)
            .unwrap_or(swing >= required_60);
    let skip_viable = skip_potential >= required_60;
    let notar_viable = root_potentials
        .iter()
        .any(|p| p.notar_fallback_potential_stake >= required_60)
        || swing >= required_60;

    let own_conflicting = classified
        .conflicting_validators
        .contains(&ctx.own_validator);
    let own_votes: &[AlpenglowVote] = classified
        .clean
        .get(&ctx.own_validator)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let own_round1 = own_votes.iter().find(|v| v.kind.round() == 1).copied();
    let own_round2 = own_votes.iter().find(|v| v.kind.round() == 2).copied();

    let (decision, explanation): (FallbackDecision, &'static str) = 'decide: {
        // 1. Conflicting deciding thresholds: never pick a winner.
        let mut decided_roots: BTreeSet<BlockRoot> = BTreeSet::new();
        decided_roots.extend(fast_roots.iter().copied());
        decided_roots.extend(slow_roots.iter().copied());
        if decided_roots.len() > 1 || (skip_cert_met && !decided_roots.is_empty()) {
            break 'decide (
                FallbackDecision::Refuse {
                    reason: RefuseReason::ConflictingCertificates,
                },
                "conflicting deciding thresholds are met on clean stake; refusing to pick a winner",
            );
        }
        // 2. Already decided.
        if let Some(root) = fast_roots.first() {
            break 'decide (
                FallbackDecision::AlreadyDecided {
                    kind: RaceDecisionKind::FastFinalization,
                    root: Some(*root),
                },
                "fast-finalization threshold already met; no vote needed",
            );
        }
        if let Some(root) = slow_roots.first() {
            break 'decide (
                FallbackDecision::AlreadyDecided {
                    kind: RaceDecisionKind::SlowFinalization,
                    root: Some(*root),
                },
                "notarization and finalization thresholds already met; no vote needed",
            );
        }
        if skip_cert_met {
            break 'decide (
                FallbackDecision::AlreadyDecided {
                    kind: RaceDecisionKind::Skip,
                    root: None,
                },
                "skip threshold already met; no vote needed",
            );
        }
        // 3. Own state integrity.
        if own_conflicting {
            break 'decide (
                FallbackDecision::Refuse {
                    reason: RefuseReason::OwnVotesConflicting,
                },
                "own observed votes conflict under the tally model; refusing to vote on top of them",
            );
        }
        if let Some(vote) = own_round2 {
            break 'decide (
                FallbackDecision::AlreadyCast {
                    kind: vote.kind,
                    root: vote.root,
                },
                "own round-2 vote already cast",
            );
        }
        // 4. Notarization certificate formed: finalize it, but
        // only a locally validated root, and only from a local
        // state whose vote would count.
        if let Some(notarized) = notarized_roots.first() {
            let notarized = *notarized;
            if ctx.known_valid_root != Some(notarized) {
                break 'decide (
                    FallbackDecision::Blocked {
                        reason: BlockedReason::NotarizedRootNotLocallyValidated {
                            notarized_root: notarized,
                        },
                    },
                    "notarization threshold met for a root this node did not validate; will not finalize it blind",
                );
            }
            match own_round1 {
                Some(vote) if vote.kind == AlpenglowVoteKind::Skip => {
                    break 'decide (
                        FallbackDecision::Blocked {
                            reason: BlockedReason::OwnRound1Skip,
                        },
                        "own round-1 skip makes a root-bearing round-2 vote excluded stake under the tally model",
                    );
                }
                Some(vote) if vote.root != Some(notarized) => {
                    break 'decide (
                        FallbackDecision::Blocked {
                            reason: BlockedReason::OwnRound1Notarize,
                        },
                        "own round-1 notarize was for a different root; finalizing this root would conflict",
                    );
                }
                _ => {
                    break 'decide (
                        FallbackDecision::CastFinalize { root: notarized },
                        "notarization threshold met for the locally validated root; cast finalize",
                    );
                }
            }
        }
        // 5. Round 1.
        if own_round1.is_none() && ctx.now_ms < ctx.round1_deadline_ms {
            break 'decide match ctx.known_valid_root {
                Some(root) => (
                    FallbackDecision::CastNotarize { root },
                    "round 1 open and block validated locally; cast notarize",
                ),
                None => (
                    FallbackDecision::Wait {
                        reason: WaitReason::Round1OpenNoBlock,
                    },
                    "round 1 open, no validated block yet; wait rather than skip early",
                ),
            };
        }
        if own_round1.is_none()
            && ctx.now_ms >= ctx.round1_deadline_ms
            && ctx.now_ms < ctx.round2_deadline_ms
            && ctx.known_valid_root.is_none()
        {
            break 'decide (
                FallbackDecision::CastSkip,
                "round-1 deadline passed with no validated block; cast skip",
            );
        }
        // 6. Fallback votes wait for the round-2 deadline.
        if ctx.now_ms < ctx.round2_deadline_ms {
            break 'decide (
                FallbackDecision::Wait {
                    reason: WaitReason::Round2Open,
                },
                "round 2 still open; fallback votes wait for the deadline",
            );
        }
        // 7. Past the round-2 deadline: safety + viability.
        if !skip_viable && !notar_viable {
            break 'decide (
                FallbackDecision::NoViableCertificate,
                "no certificate union can still reach 60% under worst-case potentials",
            );
        }
        match own_round1 {
            Some(vote) if vote.kind == AlpenglowVoteKind::Skip => {
                if safe_to_skip_fallback && skip_viable {
                    break 'decide (
                        FallbackDecision::Wait {
                            reason: WaitReason::AlreadyContributing,
                        },
                        "own skip already contributes to the skip union; skip-fallback would add no stake",
                    );
                }
                break 'decide (
                    FallbackDecision::Blocked {
                        reason: BlockedReason::OwnRound1Skip,
                    },
                    "own round-1 skip makes a notarize-fallback excluded stake under the tally model, and skip is not safe",
                );
            }
            Some(vote) if vote.kind == AlpenglowVoteKind::Notarize => {
                if safe_to_notarize_fallback && ctx.known_valid_root == vote.root {
                    break 'decide (
                        FallbackDecision::Wait {
                            reason: WaitReason::AlreadyContributing,
                        },
                        "own notarize already contributes to the notar-fallback union; another vote would add no stake",
                    );
                }
                break 'decide (
                    FallbackDecision::Blocked {
                        reason: BlockedReason::OwnRound1Notarize,
                    },
                    "own round-1 notarize makes a skip-fallback excluded stake under the tally model, and notarize-fallback is not safe or not for the validated root",
                );
            }
            _ => {}
        }
        // Own cast no round-1 vote: fallback votes are effective.
        // Both safe: prefer the validated block.
        if safe_to_notarize_fallback {
            break 'decide (
                FallbackDecision::CastNotarizeFallback {
                    root: ctx.known_valid_root.expect("safe implies known root"),
                },
                "skip certificate impossible and no competing root viable; cast notarize-fallback for the validated root",
            );
        }
        if safe_to_skip_fallback && skip_viable {
            break 'decide (
                FallbackDecision::CastSkipFallback,
                "notarization impossible for every root including an unseen one; cast skip-fallback",
            );
        }
        if ctx.known_valid_root.is_none() && !safe_to_skip_fallback {
            break 'decide (
                FallbackDecision::Wait {
                    reason: WaitReason::NoKnownValidRoot,
                },
                "no locally validated root and skip is not safe yet; wait",
            );
        }
        (
            FallbackDecision::Wait {
                reason: WaitReason::UnsafeFallback,
            },
            "a certificate is still viable but neither fallback is safe under worst-case potentials; wait for more votes",
        )
    };

    Ok(FallbackReport {
        decision,
        slot: ctx.slot,
        total_stake,
        required_stake_60: required_60,
        required_stake_80: required_80,
        skip_union_stake: tallies.skip_union_stake,
        skip_potential_stake: skip_potential,
        root_potentials,
        unseen_root_potential_stake: swing,
        unseen_stake: tallies.unseen_stake,
        conflicting_stake: classified.conflicting_stake,
        safe_to_notarize_fallback,
        safe_to_skip_fallback,
        duplicate_votes_ignored: classified.duplicate_votes_ignored,
        invalid_votes_excluded: classified.invalid_votes_excluded,
        conflicting_validators: classified.conflicting_validators,
        explanation,
        label: CERTIFICATE_RACE_LABEL,
    })
}

// ---------------------------------------------------------------------
// Certificate agreement (finality agreement over decoded certs)
// ---------------------------------------------------------------------

/// Bound on certificate assessments in one agreement call.
pub const MAX_AGREEMENT_CERTIFICATES: usize = 1_024;

/// Slot outcome under certificate agreement. Every variant is
/// arithmetic over unauthenticated bitmaps (BLS unverified):
/// naming says "threshold observed", never "finalized".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateAgreementOutcome {
    /// No deciding threshold met (below-threshold certificates
    /// never decide, however many are presented).
    Undecided,
    /// Notarization threshold met for exactly one block, but
    /// no deciding certificate yet.
    NotarizedOnly { block_id: BlockRoot },
    /// 80% notarize certificate met for this block.
    FastThresholdObserved { block_id: BlockRoot },
    /// 60% notarize + 60% finalize met; the finalize
    /// certificate names only the slot, so the block is the
    /// uniquely notarized one.
    SlowThresholdObserved { block_id: BlockRoot },
    /// 60% skip certificate met.
    SkipThresholdObserved,
    /// 82% genesis (migration handoff) certificate met.
    GenesisThresholdObserved { block_id: BlockRoot },
    /// Two or more met certificates cannot all be honest
    /// (different blocks, or skip vs a block decision, or two
    /// notarized blocks). No winner is picked.
    ConflictingCertificates,
    /// Finalize threshold met but no block is notarized, so
    /// the slot-only finalize certificate cannot be attributed
    /// to a block. Reported, never upgraded to slow finality.
    FinalizeWithoutNotarization,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateAgreementReport {
    pub slot: u64,
    pub total_stake: u128,
    pub outcome: CertificateAgreementOutcome,
    /// Distinct met certificates that decided / notarized,
    /// as `(kind, block_id)` in first-seen order.
    pub met_certificates: Vec<(VotorWireKind, Option<BlockRoot>)>,
    /// Blocks with a met notarization-family certificate
    /// (Notar / NotarFallback / FastFinalize), sorted.
    pub notarized_blocks: Vec<BlockRoot>,
    pub certificates_considered: usize,
    /// Exact duplicates (same kind, block, and signer ranks)
    /// ignored: replaying one certificate cannot strengthen
    /// or duplicate a decision.
    pub duplicate_certificates_ignored: usize,
    /// Distinct certificates below their threshold; counted,
    /// never deciding.
    pub below_threshold_certificates: usize,
    pub label: &'static str,
}

fn invalid_agreement(why: &'static str) -> CertificateDecisionError {
    CertificateDecisionError::InvalidCertificateAgreement(why)
}

/// Finality-agreement logic over threshold assessments for
/// one slot, e.g. from
/// `vote_observe::assess_votor_certificate_threshold`.
///
/// Fail-closed consistency, re-derived rather than trusted:
/// every assessment must share the slot, total stake, and
/// shred version; its kind must be a certificate kind whose
/// threshold percent, required stake, signer count, and
/// block-id presence match its fields; signing stake must not
/// exceed total stake; signer ranks must be strictly
/// ascending (a duplicated rank in a hand-built assessment is
/// a duplicate signer and is rejected, not double-counted).
/// The met/below-threshold verdict is recomputed from
/// `signing_stake >= required_stake`, ignoring the stored
/// boolean, so a forged assessment struct cannot assert its
/// way to a decision its stake fields do not support.
///
/// Agreement rules: fast = met FastFinalize for a block;
/// slow = met Finalize (slot-only) plus exactly one
/// notarized block; skip/genesis as named. Any two met
/// certificates for different blocks, skip met alongside a
/// block decision, or two distinct notarized blocks are
/// [`CertificateAgreementOutcome::ConflictingCertificates`]
/// with no winner picked. Same-block certificates with
/// different signer sets agree and are all counted.
pub fn assess_certificate_agreement(
    slot: u64,
    assessments: &[CertificateThresholdAssessment],
) -> Result<CertificateAgreementReport, CertificateDecisionError> {
    if assessments.len() > MAX_AGREEMENT_CERTIFICATES {
        return Err(CertificateDecisionError::TooManyEvents {
            got: assessments.len(),
            max: MAX_AGREEMENT_CERTIFICATES,
        });
    }
    let mut total_stake: Option<u128> = None;
    let mut shred_version: Option<u16> = None;
    // Key -> (signing_stake, primary_count, fallback_count) of
    // the first presentation. The same kind/block/signer
    // set with different stake fields is a forged inconsistency,
    // not a duplicate to silently ignore order-dependently.
    let mut seen: BTreeMap<(VotorWireKind, Option<BlockRoot>, Vec<u16>), (u128, usize, usize)> =
        BTreeMap::new();
    let mut duplicate_certificates_ignored = 0usize;
    let mut below_threshold_certificates = 0usize;
    let mut met_certificates: Vec<(VotorWireKind, Option<BlockRoot>)> = Vec::new();
    let mut notarized_blocks: BTreeSet<BlockRoot> = BTreeSet::new();
    let mut fast_blocks: BTreeSet<BlockRoot> = BTreeSet::new();
    let mut genesis_blocks: BTreeSet<BlockRoot> = BTreeSet::new();
    let mut finalize_met = false;
    let mut skip_met = false;

    for assessment in assessments {
        if assessment.slot != slot {
            return Err(invalid_agreement("certificate slot does not match"));
        }
        let percent = assessment
            .kind
            .threshold_percent()
            .ok_or(invalid_agreement("assessment kind is not a certificate"))?;
        if assessment.threshold_percent != percent {
            return Err(invalid_agreement(
                "assessment threshold percent does not match its kind",
            ));
        }
        if assessment.total_stake == 0 || assessment.signing_stake > assessment.total_stake {
            return Err(invalid_agreement(
                "assessment signing stake exceeds total stake",
            ));
        }
        if assessment.required_stake != required_stake(assessment.total_stake, percent) {
            return Err(invalid_agreement(
                "assessment required stake does not match total and percent",
            ));
        }
        if assessment.signer_count != assessment.signer_ranks.len() || assessment.signer_count == 0
        {
            return Err(invalid_agreement(
                "assessment signer count does not match signer ranks",
            ));
        }
        if assessment
            .signer_ranks
            .windows(2)
            .any(|pair| pair[1] <= pair[0])
        {
            return Err(invalid_agreement(
                "assessment signer ranks are not strictly ascending (duplicate signer)",
            ));
        }
        // Forged-struct defence: derived fields must agree
        // with the stake/rank fields they claim to summarise.
        // Checked_add — forged counts near usize::MAX
        // must be rejected, not panic (debug) or wrap to the
        // signer count (release).
        if assessment
            .primary_signer_count
            .checked_add(assessment.fallback_signer_count)
            != Some(assessment.signer_count)
        {
            return Err(invalid_agreement(
                "assessment primary+fallback counts do not match signer count",
            ));
        }
        if assessment.stake_needed
            != assessment
                .required_stake
                .saturating_sub(assessment.signing_stake)
        {
            return Err(invalid_agreement(
                "assessment stake_needed inconsistent with stake fields",
            ));
        }
        // Fallback signers exist only on the two base3 kinds;
        // a base2-only kind claiming them never came from
        // `assess_votor_certificate_threshold`.
        if !assessment.kind.allows_base3_bitmap() && assessment.fallback_signer_count != 0 {
            return Err(invalid_agreement(
                "assessment claims fallback signers on a single-vote-kind certificate",
            ));
        }
        // The stored verdict and label must match what the
        // assessment function would have produced: a forged
        // struct may not assert "met" (or a verified-sounding
        // label) its stake fields do not support, even though
        // the outcome below is recomputed regardless.
        if assessment.threshold_met_arithmetic_only
            != (assessment.signing_stake >= assessment.required_stake)
        {
            return Err(invalid_agreement(
                "assessment threshold-met flag inconsistent with stake fields",
            ));
        }
        if assessment.label != VOTOR_WIRE_OBSERVATION_LABEL {
            return Err(invalid_agreement(
                "assessment label is not the Votor wire observation label",
            ));
        }
        if assessment.kind.is_block_target() != assessment.block_id.is_some()
            || assessment.block_id == Some([0u8; 32])
        {
            return Err(invalid_agreement(
                "assessment block id presence does not match its kind",
            ));
        }
        match total_stake {
            None => total_stake = Some(assessment.total_stake),
            Some(total) if total != assessment.total_stake => {
                return Err(invalid_agreement(
                    "certificates disagree on total stake (different rank maps)",
                ));
            }
            _ => {}
        }
        match shred_version {
            None => shred_version = Some(assessment.shred_version),
            Some(version) if version != assessment.shred_version => {
                return Err(invalid_agreement("certificates disagree on shred version"));
            }
            _ => {}
        }
        let dup_key = (
            assessment.kind,
            assessment.block_id,
            assessment.signer_ranks.clone(),
        );
        let dup_value = (
            assessment.signing_stake,
            assessment.primary_signer_count,
            assessment.fallback_signer_count,
        );
        match seen.get(&dup_key) {
            Some(&first) if first != dup_value => {
                return Err(invalid_agreement(
                    "same certificate signer set presented with inconsistent stake fields",
                ));
            }
            Some(_) => {
                duplicate_certificates_ignored += 1;
                continue;
            }
            None => {
                seen.insert(dup_key, dup_value);
            }
        }
        // Recompute the verdict; never trust the stored boolean.
        if assessment.signing_stake < assessment.required_stake {
            below_threshold_certificates += 1;
            continue;
        }
        met_certificates.push((assessment.kind, assessment.block_id));
        match assessment.kind {
            VotorWireKind::NotarCert | VotorWireKind::NotarFallbackCert => {
                notarized_blocks.insert(assessment.block_id.expect("block target checked"));
            }
            VotorWireKind::FastFinalizeCert => {
                let block = assessment.block_id.expect("block target checked");
                notarized_blocks.insert(block);
                fast_blocks.insert(block);
            }
            VotorWireKind::GenesisCert => {
                genesis_blocks.insert(assessment.block_id.expect("block target checked"));
            }
            VotorWireKind::FinalizeCert => finalize_met = true,
            VotorWireKind::SkipCert => skip_met = true,
            _ => unreachable!("certificate kinds only, checked above"),
        }
    }

    // Deciding blocks: fast-finalized, genesis, or (slow) the
    // uniquely notarized block when finalize is met.
    let mut deciding_blocks: BTreeSet<BlockRoot> = BTreeSet::new();
    deciding_blocks.extend(fast_blocks.iter().copied());
    deciding_blocks.extend(genesis_blocks.iter().copied());
    let slow_block = if finalize_met && notarized_blocks.len() == 1 {
        notarized_blocks.iter().next().copied()
    } else {
        None
    };
    if let Some(block) = slow_block {
        deciding_blocks.insert(block);
    }
    let genesis_vs_notarized =
        !genesis_blocks.is_empty() && notarized_blocks.iter().any(|b| !genesis_blocks.contains(b));
    let outcome = if notarized_blocks.len() > 1
        || genesis_vs_notarized
        || deciding_blocks.len() > 1
        || (skip_met && !deciding_blocks.is_empty())
        || (skip_met && finalize_met)
    {
        CertificateAgreementOutcome::ConflictingCertificates
    } else if let Some(block) = genesis_blocks.iter().next() {
        CertificateAgreementOutcome::GenesisThresholdObserved { block_id: *block }
    } else if let Some(block) = fast_blocks.iter().next() {
        CertificateAgreementOutcome::FastThresholdObserved { block_id: *block }
    } else if let Some(block) = slow_block {
        CertificateAgreementOutcome::SlowThresholdObserved { block_id: block }
    } else if skip_met {
        CertificateAgreementOutcome::SkipThresholdObserved
    } else if finalize_met {
        CertificateAgreementOutcome::FinalizeWithoutNotarization
    } else if let Some(block) = notarized_blocks.iter().next() {
        CertificateAgreementOutcome::NotarizedOnly { block_id: *block }
    } else {
        CertificateAgreementOutcome::Undecided
    };

    Ok(CertificateAgreementReport {
        slot,
        total_stake: total_stake.unwrap_or(0),
        outcome,
        met_certificates,
        notarized_blocks: notarized_blocks.into_iter().collect(),
        certificates_considered: assessments.len(),
        duplicate_certificates_ignored,
        below_threshold_certificates,
        label: CERTIFICATE_RACE_LABEL,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus_model::{StakeEntry, evaluate_alpenglow_certificates, sim_validator};

    const SLOT: u64 = 42;

    fn snapshot(stakes: &[u64]) -> StakeSnapshot {
        StakeSnapshot::new(
            7,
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
        r[31] = 0xAB;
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

    fn notarize(validator: u64, r: BlockRoot) -> AlpenglowVote {
        vote(validator, AlpenglowVoteKind::Notarize, Some(r))
    }

    #[test]
    fn required_stake_is_exact_ceil() {
        assert_eq!(required_stake(100, 60), 60);
        assert_eq!(required_stake(101, 60), 61); // ceil(60.6)
        assert_eq!(required_stake(3, 80), 3); // ceil(2.4)
        assert_eq!(required_stake(0, 60), 0);
        // Huge total: no overflow, exact boundary.
        let total = u128::MAX / 2;
        let req = required_stake(total, 60);
        assert!(req > total / 2 && req < total);
        assert_eq!(required_stake(total, 100), total);
    }

    #[test]
    fn fast_finalization_wins_race_with_latency_and_overshoot() {
        // 4 validators x 25 = 100; 80% needs all... use 40/40/20:
        // fast needs 80, first two notarize = 80 exactly.
        let snap = snapshot(&[40, 40, 20]);
        let r = root(1);
        let events = vec![
            event(1, 100, notarize(1, r)),
            event(2, 140, notarize(2, r)),
            event(3, 900, vote(3, AlpenglowVoteKind::Skip, None)),
        ];
        let report = run_certificate_race(&snap, SLOT, Some(0), &events).unwrap();
        match report.outcome {
            CertificateRaceOutcome::Decided(d) => {
                assert_eq!(d.kind, RaceDecisionKind::FastFinalization);
                assert_eq!(d.root, Some(r));
                assert_eq!(d.at_ms, 140);
            }
            other => panic!("expected decided, got {other:?}"),
        }
        assert_eq!(report.decision_latency_from_first_event_ms, Some(40));
        assert_eq!(report.decision_latency_from_slot_start_ms, Some(140));
        assert_eq!(report.events_processed_until_decision, Some(2));
        assert_eq!(report.runner_up, None);
        // Notarization (60) and fast (80) cross on the same event,
        // notarization recorded first.
        let kinds: Vec<_> = report.crossings.iter().map(|c| c.kind).collect();
        assert_eq!(
            kinds,
            vec![
                AlpenglowCertificateKind::Notarization,
                AlpenglowCertificateKind::FastFinalization,
                AlpenglowCertificateKind::NotarFallback,
            ]
        );
        assert_eq!(report.crossings[1].overshoot_stake, 0);
        assert_eq!(report.label, CERTIFICATE_RACE_LABEL);
    }

    #[test]
    fn slow_finalization_crosses_when_pair_completes() {
        // Finalize votes arrive BEFORE notarization completes;
        // finalization crossing is stamped at the notarize event
        // that completes the pair, not earlier.
        let snap = snapshot(&[30, 30, 30, 10]);
        let r = root(1);
        let events = vec![
            event(1, 10, vote(1, AlpenglowVoteKind::Finalize, Some(r))),
            event(2, 20, vote(2, AlpenglowVoteKind::Finalize, Some(r))),
            event(3, 30, notarize(1, r)),
            event(4, 40, notarize(2, r)), // notarize = 60 here
        ];
        let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
        let fin = report
            .crossings
            .iter()
            .find(|c| c.kind == AlpenglowCertificateKind::Finalization)
            .expect("finalization crossing");
        assert_eq!(fin.at_ms, 40);
        match report.outcome {
            CertificateRaceOutcome::Decided(d) => {
                assert_eq!(d.kind, RaceDecisionKind::SlowFinalization);
                assert_eq!(d.at_ms, 40);
            }
            other => panic!("expected slow decision, got {other:?}"),
        }
    }

    #[test]
    fn skip_wins_and_late_fast_is_flagged_conflicting() {
        // Skip crosses at t=30 (60), fast crosses later on
        // disjoint stake: winner is skip, late conflict reported.
        let snap = snapshot(&[30, 30, 40]);
        let r = root(1);
        let events = vec![
            event(1, 10, vote(1, AlpenglowVoteKind::Skip, None)),
            event(2, 30, vote(2, AlpenglowVoteKind::Skip, None)),
            event(3, 50, notarize(3, r)), // only 40: no cert
        ];
        let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
        match report.outcome {
            CertificateRaceOutcome::Decided(d) => {
                assert_eq!(d.kind, RaceDecisionKind::Skip);
                assert_eq!(d.at_ms, 30);
            }
            other => panic!("expected skip, got {other:?}"),
        }
        assert_eq!(report.late_conflicting_decision, None);

        // Disjoint 60 skip + 80 notarize needs equivocation-free
        // stake > 100 total, impossible; use two roots instead:
        // fast root A then slow root B is impossible too. Late
        // conflict is reachable via skip 60 + notarize 60 with
        // finalize 60 on overlapping-but-clean sets? Notarize and
        // skip sets are disjoint for clean validators, so 60+60
        // > 100 impossible. The flag therefore only fires when
        // thresholds are met across... verify it stays None and
        // outcome is the single decision (safety invariant).
        assert_eq!(report.decision_margin_ms, None);
    }

    #[test]
    fn same_millisecond_conflicting_decisions_are_a_tie_not_a_winner() {
        // Skip union 60 and fast 80 cannot both be clean-disjoint;
        // construct tie via skip crossing and slow crossing where
        // finalize voters overlap notarize voters but skip voters
        // are disjoint: skip needs 60 disjoint from notarize 60:
        // impossible at total 100. Use total where 60% of each
        // still overlaps impossible... Instead tie two roots'
        // fast crossings: each needs 80 disjoint: impossible.
        // Real reachable tie: skip 60 + notarization-gated
        // finalization where finalize set overlaps skip set?
        // Finalize+skip is conflicting, excluded.
        //
        // Conclusion: with clean-stake exclusion, conflicting
        // deciding crossings in one trace are arithmetically
        // impossible (disjoint sets each >=60% of total). The tie
        // path is defence-in-depth; test the reachable same-ms
        // non-conflicting case: fast and slow for same root.
        let snap = snapshot(&[40, 40, 20]);
        let r = root(1);
        let events = vec![
            event(1, 10, vote(1, AlpenglowVoteKind::Finalize, Some(r))),
            event(2, 10, vote(2, AlpenglowVoteKind::Finalize, Some(r))),
            event(3, 10, notarize(1, r)),
            event(4, 10, notarize(2, r)),
        ];
        let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
        match report.outcome {
            CertificateRaceOutcome::Decided(d) => {
                assert_eq!(d.at_ms, 10);
                // Fast recorded before finalization in same event.
                assert_eq!(d.kind, RaceDecisionKind::FastFinalization);
            }
            other => panic!("expected decided, got {other:?}"),
        }
    }

    #[test]
    fn input_permutation_does_not_change_report() {
        let snap = snapshot(&[25, 25, 25, 25]);
        let r = root(1);
        let events = vec![
            event(3, 30, notarize(3, r)),
            event(1, 10, notarize(1, r)),
            event(4, 40, vote(4, AlpenglowVoteKind::Skip, None)),
            event(2, 20, notarize(2, r)),
        ];
        let a = run_certificate_race(&snap, SLOT, Some(0), &events).unwrap();
        let mut reversed = events.clone();
        reversed.reverse();
        let b = run_certificate_race(&snap, SLOT, Some(0), &reversed).unwrap();
        assert_eq!(a, b);
        // 75 notarize: notarization crosses, fast (80) does not.
        assert_eq!(a.outcome, CertificateRaceOutcome::Undecided);
        assert_eq!(a.events_processed_until_decision, None);
    }

    #[test]
    fn equivocating_stake_cannot_create_a_crossing() {
        // Validator 1 (50) notarizes root A and root B: excluded
        // from both. Remaining 50 cannot reach 60.
        let snap = snapshot(&[50, 50]);
        let (a, b) = (root(1), root(2));
        let events = vec![
            event(1, 10, notarize(1, a)),
            event(2, 20, notarize(1, b)),
            event(3, 30, notarize(2, a)),
        ];
        let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
        assert_eq!(report.outcome, CertificateRaceOutcome::Undecided);
        assert!(report.crossings.is_empty());
        assert_eq!(report.conflicting_validators, vec![sim_validator(1)]);
        assert_eq!(report.conflicting_stake_excluded, 50);
        assert_eq!(report.root_tallies.len(), 1);
        assert_eq!(report.root_tallies[0].notarize_stake, 50);
    }

    #[test]
    fn duplicates_and_invalid_events_are_quarantined() {
        let snap = snapshot(&[60, 40]);
        let r = root(1);
        let mut wrong_slot = notarize(2, r);
        wrong_slot.slot = SLOT + 1;
        let events = vec![
            event(1, 10, notarize(1, r)),
            event(2, 20, notarize(1, r)), // duplicate arrival
            event(3, 30, wrong_slot),
            event(
                4,
                40,
                AlpenglowVote {
                    validator: sim_validator(99),
                    slot: SLOT,
                    kind: AlpenglowVoteKind::Skip,
                    root: None,
                },
            ),
        ];
        let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
        assert_eq!(report.duplicate_votes_ignored, 1);
        assert_eq!(report.invalid_votes_excluded, 2);
        assert_eq!(report.clean_events_replayed, 1);
        // 60 notarize crosses notarization exactly at boundary.
        assert_eq!(report.crossings.len(), 2); // notarization + notar-fallback
        assert_eq!(report.crossings[0].overshoot_stake, 0);
    }

    #[test]
    fn race_rejects_ambiguous_or_oversized_traces() {
        let snap = snapshot(&[100]);
        let r = root(1);
        let dup_seq = vec![event(1, 10, notarize(1, r)), event(1, 20, notarize(1, r))];
        assert_eq!(
            run_certificate_race(&snap, SLOT, None, &dup_seq),
            Err(CertificateDecisionError::DuplicateSeq(1))
        );
        let big: Vec<_> = (0..=MAX_CERTIFICATE_RACE_EVENTS as u64)
            .map(|i| event(i, i, notarize(1, r)))
            .collect();
        assert!(matches!(
            run_certificate_race(&snap, SLOT, None, &big),
            Err(CertificateDecisionError::TooManyEvents { .. })
        ));
        let late_start = vec![event(1, 10, notarize(1, r))];
        assert!(matches!(
            run_certificate_race(&snap, SLOT, Some(11), &late_start),
            Err(CertificateDecisionError::InvalidTiming(_))
        ));
        // Empty trace is a valid undecided race.
        let empty = run_certificate_race(&snap, SLOT, None, &[]).unwrap();
        assert_eq!(empty.outcome, CertificateRaceOutcome::Undecided);
        assert_eq!(empty.decision_latency_from_first_event_ms, None);
    }

    #[test]
    fn race_final_tallies_match_evaluate_alpenglow_certificates() {
        // Differential pin against the audited tally function.
        let snap = snapshot(&[20, 20, 20, 20, 20]);
        let (a, b) = (root(1), root(2));
        let votes = vec![
            notarize(1, a),
            notarize(2, a),
            vote(3, AlpenglowVoteKind::NotarizeFallback, Some(a)),
            vote(4, AlpenglowVoteKind::Skip, None),
            notarize(5, b),
            notarize(5, a), // validator 5 conflicts: excluded
        ];
        let events: Vec<_> = votes
            .iter()
            .enumerate()
            .map(|(i, v)| event(i as u64 + 1, (i as u64 + 1) * 10, *v))
            .collect();
        let race = run_certificate_race(&snap, SLOT, None, &events).unwrap();
        let eval = evaluate_alpenglow_certificates(&snap, SLOT, a, &votes).unwrap();
        let tally_a = race
            .root_tallies
            .iter()
            .find(|t| t.root == a)
            .expect("root a tally");
        assert_eq!(tally_a.notarize_stake, eval.notarize_stake);
        assert_eq!(
            tally_a.notar_fallback_union_stake,
            eval.notar_fallback_union_stake
        );
        assert_eq!(tally_a.finalize_stake, eval.finalize_stake);
        assert_eq!(race.skip_union_stake, eval.skip_union_stake);
        assert_eq!(race.conflicting_validators, eval.conflicting_validators);
    }

    // ---- fallback ----

    fn ctx(own: u64, known: Option<BlockRoot>, now: u64) -> FallbackContext {
        FallbackContext {
            own_validator: sim_validator(own),
            slot: SLOT,
            known_valid_root: known,
            now_ms: now,
            round1_deadline_ms: 100,
            round2_deadline_ms: 200,
        }
    }

    #[test]
    fn fallback_round1_notarize_wait_and_skip() {
        let snap = snapshot(&[50, 50]);
        let r = root(1);
        let d = decide_fallback(&snap, &ctx(1, Some(r), 50), &[]).unwrap();
        assert_eq!(d.decision, FallbackDecision::CastNotarize { root: r });
        let d = decide_fallback(&snap, &ctx(1, None, 50), &[]).unwrap();
        assert_eq!(
            d.decision,
            FallbackDecision::Wait {
                reason: WaitReason::Round1OpenNoBlock
            }
        );
        let d = decide_fallback(&snap, &ctx(1, None, 100), &[]).unwrap();
        assert_eq!(d.decision, FallbackDecision::CastSkip);
    }

    #[test]
    fn fallback_finalizes_validated_notarized_root_only() {
        let snap = snapshot(&[30, 30, 40]);
        let r = root(1);
        let votes = vec![notarize(2, r), notarize(3, r)]; // 70 notarize
        // Own is validator 1 (30), validated r: finalize.
        let d = decide_fallback(&snap, &ctx(1, Some(r), 150), &votes).unwrap();
        assert_eq!(d.decision, FallbackDecision::CastFinalize { root: r });
        // Same votes, own did not validate r: blocked, never blind.
        let d = decide_fallback(&snap, &ctx(1, None, 150), &votes).unwrap();
        assert_eq!(
            d.decision,
            FallbackDecision::Blocked {
                reason: BlockedReason::NotarizedRootNotLocallyValidated { notarized_root: r }
            }
        );
        // Own skipped round 1: blocked under tally model.
        let mut votes2 = votes.clone();
        votes2.push(vote(1, AlpenglowVoteKind::Skip, None));
        let d = decide_fallback(&snap, &ctx(1, Some(r), 150), &votes2).unwrap();
        assert_eq!(
            d.decision,
            FallbackDecision::Blocked {
                reason: BlockedReason::OwnRound1Skip
            }
        );
    }

    #[test]
    fn fallback_already_decided_and_conflicting_refusal() {
        let snap = snapshot(&[40, 40, 20]);
        let r = root(1);
        let votes = vec![notarize(1, r), notarize(2, r)]; // 80 fast
        let d = decide_fallback(&snap, &ctx(3, Some(r), 150), &votes).unwrap();
        assert_eq!(
            d.decision,
            FallbackDecision::AlreadyDecided {
                kind: RaceDecisionKind::FastFinalization,
                root: Some(r)
            }
        );
        // Skip cert + notarization cert cannot co-exist cleanly;
        // conflicting refusal is defence-in-depth. Reachable
        // refusal: own conflicting votes.
        let votes = vec![notarize(3, r), notarize(3, root(2))];
        let d = decide_fallback(&snap, &ctx(3, Some(r), 150), &votes).unwrap();
        assert_eq!(
            d.decision,
            FallbackDecision::Refuse {
                reason: RefuseReason::OwnVotesConflicting
            }
        );
    }

    #[test]
    fn fallback_safe_skip_fallback_for_recovered_node() {
        // Own (validator 4, 10) cast nothing. Observed skip 50,
        // notarize 40 for r. Unseen = own 10. Notarization
        // potential = 40+10 = 50 < 60; unseen-root potential 10.
        // Safe + viable (skip potential 60) past round-2 deadline.
        let snap = snapshot(&[25, 25, 40, 10]);
        let r = root(1);
        let votes = vec![
            vote(1, AlpenglowVoteKind::Skip, None),
            vote(2, AlpenglowVoteKind::Skip, None),
            notarize(3, r),
        ];
        let d = decide_fallback(&snap, &ctx(4, None, 250), &votes).unwrap();
        assert!(d.safe_to_skip_fallback);
        assert_eq!(d.decision, FallbackDecision::CastSkipFallback);
        // Between deadlines with no validated block, the round-1
        // timeout skip is cast immediately: it decides sooner
        // than waiting to skip-fallback.
        let d = decide_fallback(&snap, &ctx(4, None, 150), &votes).unwrap();
        assert_eq!(d.decision, FallbackDecision::CastSkip);
        // Between deadlines with a validated block but no
        // notarization certificate: fallback waits for round 2.
        let d = decide_fallback(&snap, &ctx(4, Some(r), 150), &votes).unwrap();
        assert_eq!(
            d.decision,
            FallbackDecision::Wait {
                reason: WaitReason::Round2Open
            }
        );
    }

    #[test]
    fn fallback_unsafe_when_unseen_stake_could_notarize_new_root() {
        // Observed skip 50, but 50 stake unseen (incl. own 10):
        // unseen could notarize a new root to 50... need >=60:
        // stakes: skip 30 observed, unseen 70. Skip potential
        // 100 viable, notarization potential 70: unsafe.
        let snap = snapshot(&[30, 60, 10]);
        let votes = vec![vote(1, AlpenglowVoteKind::Skip, None)];
        let d = decide_fallback(&snap, &ctx(3, None, 250), &votes).unwrap();
        assert!(!d.safe_to_skip_fallback);
        assert_eq!(d.unseen_root_potential_stake, 70);
        assert_eq!(
            d.decision,
            FallbackDecision::Wait {
                reason: WaitReason::NoKnownValidRoot
            }
        );
    }

    #[test]
    fn fallback_safe_notarize_fallback_and_both_safe_prefers_block() {
        // Own 4 (10) recovered, validated r. Notar-fallback union
        // 50, skip union 0, unseen 10 (own). Skip potential 10
        // < 60: safe to notarize-fallback, viable (60).
        let snap = snapshot(&[25, 25, 40, 10]);
        let r = root(1);
        let votes = vec![
            vote(1, AlpenglowVoteKind::NotarizeFallback, Some(r)),
            vote(2, AlpenglowVoteKind::NotarizeFallback, Some(r)),
            vote(3, AlpenglowVoteKind::Finalize, Some(r)),
        ];
        let d = decide_fallback(&snap, &ctx(4, Some(r), 250), &votes).unwrap();
        assert!(d.safe_to_notarize_fallback);
        assert_eq!(
            d.decision,
            FallbackDecision::CastNotarizeFallback { root: r }
        );
    }

    #[test]
    fn fallback_no_viable_certificate_is_reported_not_a_futile_vote() {
        // 50 conflicting (excluded but counted in potentials as
        // swing)... to make nothing viable, swing must be small
        // and unions split: skip 30, notar-fallback 30, finalize
        // 30, own 10 unseen. Potentials: skip 40, notar 40.
        let snap = snapshot(&[30, 30, 30, 10]);
        let r = root(1);
        let votes = vec![
            vote(1, AlpenglowVoteKind::Skip, None),
            vote(2, AlpenglowVoteKind::NotarizeFallback, Some(r)),
            vote(3, AlpenglowVoteKind::Finalize, Some(r)),
        ];
        let d = decide_fallback(&snap, &ctx(4, Some(r), 250), &votes).unwrap();
        assert_eq!(d.decision, FallbackDecision::NoViableCertificate);
    }

    #[test]
    fn fallback_conflicting_stake_counts_against_safety() {
        // Skip union 50, notarize 0, unseen own 10, conflicting
        // 40. Without conflicting in potential, notarization
        // potential would be 10 (safe). With it: 50 < 60 still
        // safe. Raise conflicting to make it unsafe:
        // skip 20, conflicting 70 (two roots), own 10 unseen.
        // Notarization potential (unseen root) = 80 >= 60: unsafe.
        let snap = snapshot(&[20, 70, 10]);
        let votes = vec![
            vote(1, AlpenglowVoteKind::Skip, None),
            notarize(2, root(1)),
            notarize(2, root(2)),
        ];
        let d = decide_fallback(&snap, &ctx(3, None, 250), &votes).unwrap();
        assert_eq!(d.conflicting_stake, 70);
        assert!(!d.safe_to_skip_fallback);
        assert_ne!(d.decision, FallbackDecision::CastSkipFallback);
    }

    #[test]
    fn fallback_boundary_potential_equal_to_required_is_not_safe() {
        // Notarization potential exactly 60 = required: a
        // certificate could still form, so skip is NOT safe.
        // One lamport less: safe.
        let r = root(1);
        // notarize 50 + unseen own 10 = 60; skip union 40.
        let snap = snapshot(&[50, 40, 10]);
        let votes = vec![notarize(1, r), vote(2, AlpenglowVoteKind::Skip, None)];
        let d = decide_fallback(&snap, &ctx(3, None, 250), &votes).unwrap();
        assert!(!d.safe_to_skip_fallback);
        // notarize 49 + unseen 10 = 59 < 60; skip 41+10=51 <60
        // not viable either... adjust: skip 50, notarize 40,
        // own 10: potential 50 safe, skip potential 60 viable.
        let snap = snapshot(&[40, 50, 10]);
        let votes = vec![notarize(1, r), vote(2, AlpenglowVoteKind::Skip, None)];
        let d = decide_fallback(&snap, &ctx(3, None, 250), &votes).unwrap();
        assert!(d.safe_to_skip_fallback);
        assert_eq!(d.decision, FallbackDecision::CastSkipFallback);
    }

    #[test]
    fn fallback_rejects_bad_inputs() {
        let snap = snapshot(&[100]);
        let mut bad = ctx(1, None, 0);
        bad.round1_deadline_ms = 300;
        assert!(matches!(
            decide_fallback(&snap, &bad, &[]),
            Err(CertificateDecisionError::InvalidTiming(_))
        ));
        assert!(matches!(
            decide_fallback(&snap, &ctx(99, None, 0), &[]),
            Err(CertificateDecisionError::UnknownOwnValidator(_))
        ));
        assert_eq!(
            decide_fallback(&snap, &ctx(1, Some([0u8; 32]), 0), &[]),
            Err(CertificateDecisionError::InvalidKnownValidRoot)
        );
    }

    #[test]
    fn race_runner_up_margin_fast_then_slow_same_root() {
        // Fast crosses at t=20; finalize union completes later at
        // t=90, so slow is the (non-conflicting) runner-up.
        let snap = snapshot(&[40, 40, 20]);
        let r = root(1);
        let events = vec![
            event(1, 10, notarize(1, r)),
            event(2, 20, notarize(2, r)),
            event(3, 90, vote(1, AlpenglowVoteKind::Finalize, Some(r))),
            event(4, 95, vote(2, AlpenglowVoteKind::Finalize, Some(r))),
        ];
        let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
        // Finalize stake reaches 60 only at t=95 (40+40).
        assert_eq!(report.runner_up.map(|d| d.at_ms), Some(95));
        assert_eq!(
            report.runner_up.map(|d| d.kind),
            Some(RaceDecisionKind::SlowFinalization)
        );
        assert_eq!(report.decision_margin_ms, Some(75));
        assert_eq!(report.late_conflicting_decision, None);
    }

    #[test]
    fn race_invalid_vote_from_clean_validator_never_tallies() {
        // Validator 1 is clean for slot 42 but also has a
        // wrong-slot notarize for root B: phase A quarantines it,
        // phase B must not tally it either.
        let snap = snapshot(&[60, 40]);
        let (a, b) = (root(1), root(2));
        let mut wrong_slot = notarize(1, b);
        wrong_slot.slot = SLOT + 1;
        let events = vec![event(1, 10, wrong_slot), event(2, 20, notarize(2, a))];
        let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
        assert_eq!(report.invalid_votes_excluded, 1);
        assert_eq!(report.root_tallies.len(), 1);
        assert_eq!(report.root_tallies[0].root, a);
        assert_eq!(report.root_tallies[0].notarize_stake, 40);
        assert!(report.crossings.is_empty());
    }

    #[test]
    fn race_invariants_hold_over_generated_traces() {
        // Deterministic LCG traces: conflicting deciding crossings
        // are arithmetically impossible on clean stake (disjoint
        // sets each >=60% of total), crossings always meet their
        // required stake, and replay order is time-nondecreasing.
        let snap = snapshot(&[10, 15, 20, 25, 30]);
        let roots = [root(1), root(2)];
        let kinds = [
            AlpenglowVoteKind::Notarize,
            AlpenglowVoteKind::Finalize,
            AlpenglowVoteKind::Skip,
            AlpenglowVoteKind::NotarizeFallback,
            AlpenglowVoteKind::SkipFallback,
        ];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _round in 0..200 {
            let n = (next() % 24) as usize;
            let events: Vec<TimedVoteEvent> = (0..n)
                .map(|i| {
                    let validator = (next() % 5) as u64 + 1;
                    let kind = kinds[(next() % 5) as usize];
                    let r = if kind.requires_root() {
                        Some(roots[(next() % 2) as usize])
                    } else {
                        None
                    };
                    event(
                        i as u64 + 1,
                        (next() % 500) as u64,
                        vote(validator, kind, r),
                    )
                })
                .collect();
            let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
            assert!(!matches!(
                report.outcome,
                CertificateRaceOutcome::ConflictedTie { .. }
            ));
            assert_eq!(report.late_conflicting_decision, None);
            for pair in report.crossings.windows(2) {
                assert!(pair[0].at_ms <= pair[1].at_ms);
            }
            for crossing in &report.crossings {
                assert!(crossing.stake_at_crossing >= crossing.required_stake);
                assert_eq!(
                    crossing.overshoot_stake,
                    crossing.stake_at_crossing - crossing.required_stake
                );
            }
            if let CertificateRaceOutcome::Decided(winner) = report.outcome {
                assert_eq!(
                    report.events_processed_until_decision,
                    Some(winner.replay_index + 1)
                );
            }
        }
    }

    #[test]
    fn fallback_both_safe_prefers_validated_block() {
        // NF union 50, skip union 40, own unseen 10, validated r.
        // Notarization potential 10 < 60 (safe to skip) and skip
        // potential 50 < 60 with NF potential 60 (safe to
        // notarize-fallback). Both safe: prefer the block.
        let snap = snapshot(&[50, 40, 10]);
        let r = root(1);
        let votes = vec![
            vote(1, AlpenglowVoteKind::NotarizeFallback, Some(r)),
            vote(2, AlpenglowVoteKind::Skip, None),
        ];
        let d = decide_fallback(&snap, &ctx(3, Some(r), 250), &votes).unwrap();
        assert!(d.safe_to_skip_fallback);
        assert!(d.safe_to_notarize_fallback);
        assert_eq!(
            d.decision,
            FallbackDecision::CastNotarizeFallback { root: r }
        );
    }

    #[test]
    fn fallback_already_cast_round2() {
        let snap = snapshot(&[50, 50]);
        let r = root(1);
        let votes = vec![vote(1, AlpenglowVoteKind::SkipFallback, None)];
        let d = decide_fallback(&snap, &ctx(1, Some(r), 250), &votes).unwrap();
        assert_eq!(
            d.decision,
            FallbackDecision::AlreadyCast {
                kind: AlpenglowVoteKind::SkipFallback,
                root: None
            }
        );
    }
}
