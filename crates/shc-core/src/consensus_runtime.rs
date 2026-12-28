//! Consensus runtime **simulation**: leader rotation, slot progression,
//! vote collection, finality-threshold evaluation, fork choice among
//! competing roots, equivocation detection, and liveness stall
//! detection, wired over the data models in
//! [`crate::consensus_model`] and the root type from [`crate::cluster`].
//!
//! # Simulation / model only — read this first
//!
//! This module is a deterministic, in-process **simulation**. It
//! implements **no custom consensus** and claims **no canonical
//! Alpenglow or TowerBFT compatibility**: no BLS certificates, no vote
//! authenticity, no skip/notarize/finalize vote kinds, no Rotor, no
//! networking, no block production, and no contact with any cluster.
//! Every report it produces carries [`SIMULATION_LABEL`].
//!
//! What it does is bookkeeping over model inputs so Hypercore
//! experiments can rehearse the *shape* of consensus-adjacent runtime
//! behaviour reproducibly:
//!
//! * **Leader rotation / slot progression**: the runtime walks a
//!   [`LeaderSchedule`] slot by slot. The schedule may be imported
//!   canonical data or a seeded simulation (see
//!   [`ScheduleProvenance`]); either way, walking it here decides
//!   nothing about any real cluster.
//! * **Vote collection**: supporting / non-supporting votes per
//!   `(slot, root, round)` are tallied with stake weights from a
//!   [`StakeSnapshot`] via [`aggregate_votes`], so stake is never
//!   double-counted.
//! * **Finality threshold evaluation**: [`evaluate_finality`]'s
//!   threshold arithmetic (≥80% of stake in round 1, or ≥60% in each
//!   of two rounds) applied to the collected tally. "Finalized" in
//!   this module always means *model-finalized*: the tally met the
//!   arithmetic threshold. It is not evidence any real block
//!   finalized. Recorded model finality is a pin: a threshold
//!   root incompatible with a recorded pin at any slot is
//!   conflicting evidence, never a replacement pin; a pin is
//!   revoked only when its own tally stops meeting a threshold.
//! * **Fork choice among competing roots** uses this module's own
//!   documented *model rules* (see [`ConsensusRuntime::fork_choice`]),
//!   chosen for determinism in experiments. They are **not** Solana's
//!   fork-choice rules and must never be presented as such.
//! * **Equivocation / double-vote detection**: a validator supporting
//!   two different roots in the same slot and round (or flipping its
//!   stance on one root) is flagged with evidence and the conflicting
//!   vote is not counted; a leader proposing two roots for one slot
//!   is likewise recorded ([`LeaderEquivocationEvidence`]). Detection
//!   here is over unauthenticated simulation data; it proves nothing
//!   about any real validator.
//! * **Stale/future votes**: future votes and votes older than the
//!   configured model freshness window
//!   ([`ConsensusRuntimeConfig::max_vote_age_slots`], a model
//!   parameter, not a protocol constant) are rejected uncounted, so
//!   replayed old stake cannot manufacture finality.
//! * **Vote-account-derived stake**: [`ConsensusRuntime::from_vote_accounts`]
//!   derives stake from vote accounts + delegations keyed by node
//!   identity, and [`ConsensusRuntime::fork_choice_heaviest_subtree`]
//!   exposes the model's heaviest-subtree scoring over proposals.
//!   Both inherit the labelled simplifications in `consensus_model`.
//! * **Lockout**: the `SimVote` runtime carries no tower/lockout
//!   state and enforces no switch rule between slots; lockout is
//!   only the separate fail-closed model decision
//!   ([`decide_lockout`]) over caller-asserted tower shapes. No
//!   vote is cast, signed, or sent anywhere in this module.
//! * **Liveness stall detection**: if no slot reaches model-finality
//!   for a configurable number of slots, the runtime reports a model
//!   stall. It does not diagnose a cause.
//!
//! * **Decision layer over authenticated-shaped inputs**
//!   ([`decide_finality`], [`decide_fork_choice`],
//!   [`decide_lockout`], [`compare_leader_schedules`],
//!   [`compare_raw_leader_schedules`]): fail-closed model
//!   fork-choice/lockout/finality decisions bound to this runtime's
//!   stake snapshot and leader schedule, hardened leader-schedule
//!   comparison (interval sweep, provenance-exact), double-vote
//!   classification/detection, and a BLS gate that always fails
//!   closed until an established library is integrated
//!   ([`require_bls_certificate_verification`]). Inputs are
//!   authenticated-*shaped* and caller-asserted only; no signature
//!   or BLS proof is verified, no vote is cast or signed, and
//!   nothing here is canonical Tower/Alpenglow/Votor behaviour.
//!   The decision core is shared with [`crate::vote_observe`] so
//!   lockout/finality semantics cannot diverge between modules;
//!   missing-versus-canonical blockers are listed in
//!   [`crate::vote_observe::CONSENSUS_DECISION_BLOCKERS`].
//! * **Live consensus observation** ([`LiveConsensusObserver`]):
//!   observe-only ingestion of unauthenticated RPC-shaped
//!   snapshots bound to this runtime's snapshot/schedule, with
//!   finalized-pin halting, schedule pinning, and model
//!   fork/finality/skipped-slot accounting. Live data is never
//!   upgraded to decision input; see
//!   [`crate::vote_observe::LIVE_OBSERVATION_BLOCKERS`].
//!
//! Checked arithmetic throughout; no `unsafe`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::cluster::StateRoot;
use crate::consensus_model::{
    AlpenglowCertificateKind, AlpenglowVote, AlpenglowVoteKind, ConsensusModelError,
    FinalityThresholdOutcome, ForkBlock, ForkChoiceModelReport, ForkTree, ForkVote, LeaderSchedule,
    LeaderWindow, ScheduleProvenance, StakeDelegation, StakeSnapshot, ValidatorId, VoteAccount,
    VoteConflictKind, VoteEntry, VoteTally, alpenglow_equivocation, derive_stake_snapshot,
    evaluate_finality, score_fork_choice,
};
use crate::vote_observe;

/// Label attached to every output this module produces.
pub const SIMULATION_LABEL: &str = "consensus runtime simulation/model only: \
    not canonical Alpenglow/TowerBFT compatibility, no custom consensus, no mainnet";

/// A competing block root in the simulation. Reuses the cluster
/// harness's non-cryptographic state-root type; it authenticates
/// nothing and is not a Solana bank hash.
pub type SimBlockRoot = StateRoot;

/// Deterministic simulated root for tests and synthetic scenarios.
/// Not a hash of anything; carries no authority.
pub fn sim_root(n: u64) -> SimBlockRoot {
    let mut root = [0u8; 32];
    root[..8].copy_from_slice(&n.to_le_bytes());
    root[8] = 0xE0;
    root
}

/// Default model vote-freshness window. A model parameter chosen for
/// experiments, **not** a Solana protocol constant: canonical vote
/// freshness follows Tower lockouts / Alpenglow certificate timing,
/// neither of which this simulation reproduces.
pub const DEFAULT_MAX_VOTE_AGE_SLOTS: u64 = 512;

/// Runtime parameters. All values are model parameters chosen by the
/// experiment, not protocol constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusRuntimeConfig {
    /// Slots without model-finality progress before
    /// [`ConsensusRuntime::liveness`] reports a model stall. Must be
    /// greater than zero.
    pub stall_threshold_slots: u64,
    /// Votes older than this many slots behind the current slot (or
    /// before the epoch) are rejected as stale and never counted.
    /// `None` disables the age check (epoch bound still applies).
    pub max_vote_age_slots: Option<u64>,
}

impl Default for ConsensusRuntimeConfig {
    fn default() -> Self {
        Self {
            stall_threshold_slots: 32,
            max_vote_age_slots: Some(DEFAULT_MAX_VOTE_AGE_SLOTS),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusRuntimeError {
    /// Wrapped model-layer error (stake snapshot, schedule, tally).
    Model(ConsensusModelError),
    ZeroStallThreshold,
    /// Snapshot epoch and schedule epoch disagree.
    EpochMismatch {
        snapshot_epoch: u64,
        schedule_epoch: u64,
    },
    /// Proposals are only accepted for the runtime's current slot.
    ProposalNotCurrentSlot {
        current_slot: u64,
        got_slot: u64,
    },
    /// The same root was proposed twice for one slot.
    DuplicateProposal {
        slot: u64,
        root: SimBlockRoot,
    },
    /// Vote for a `(slot, root)` that was never proposed.
    UnknownProposal {
        slot: u64,
        root: SimBlockRoot,
    },
    /// Vote for a slot the runtime has not reached yet.
    VoteForFutureSlot {
        current_slot: u64,
        got_slot: u64,
    },
    /// Vote for a slot before the epoch, or older than the configured
    /// model freshness window. Rejected; never counted.
    StaleVoteSlot {
        current_slot: u64,
        got_slot: u64,
        max_vote_age_slots: Option<u64>,
    },
    /// Advancing would leave the schedule's epoch.
    EpochExhausted {
        last_slot: u64,
    },
    SlotOverflow,
    /// Raw (unvalidated) leader schedule shape invalid: coverage,
    /// overflow, zero-size window, or window-count bound.
    InvalidRawLeaderSchedule(&'static str),
    /// Decision input malformed (ancestry, timing, model
    /// parameters, or BLS certificate shape).
    InvalidDecisionInput(&'static str),
    /// Decision input list over its strict bound.
    DecisionInputTooLarge {
        count: usize,
        max: usize,
    },
    /// BLS certificate verification is gated on an established
    /// library that is not in tree; always fail-closed today.
    BlsVerificationBlocked(&'static str),
}

impl From<ConsensusModelError> for ConsensusRuntimeError {
    fn from(error: ConsensusModelError) -> Self {
        ConsensusRuntimeError::Model(error)
    }
}

impl fmt::Display for ConsensusRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConsensusRuntimeError::Model(error) => write!(f, "{error}"),
            ConsensusRuntimeError::ZeroStallThreshold => {
                write!(f, "stall_threshold_slots must be greater than zero")
            }
            ConsensusRuntimeError::EpochMismatch {
                snapshot_epoch,
                schedule_epoch,
            } => write!(
                f,
                "stake snapshot epoch {snapshot_epoch} != schedule epoch {schedule_epoch}"
            ),
            ConsensusRuntimeError::ProposalNotCurrentSlot {
                current_slot,
                got_slot,
            } => write!(
                f,
                "proposal for slot {got_slot}, but current slot is {current_slot}"
            ),
            ConsensusRuntimeError::DuplicateProposal { slot, .. } => {
                write!(f, "root already proposed for slot {slot}")
            }
            ConsensusRuntimeError::UnknownProposal { slot, .. } => {
                write!(f, "no proposal with that root for slot {slot}")
            }
            ConsensusRuntimeError::VoteForFutureSlot {
                current_slot,
                got_slot,
            } => write!(
                f,
                "vote for future slot {got_slot}, current slot is {current_slot}"
            ),
            ConsensusRuntimeError::StaleVoteSlot {
                current_slot,
                got_slot,
                max_vote_age_slots,
            } => write!(
                f,
                "stale vote for slot {got_slot}, current slot is {current_slot}, \
                 max vote age is {max_vote_age_slots:?}"
            ),
            ConsensusRuntimeError::EpochExhausted { last_slot } => {
                write!(f, "epoch exhausted at last slot {last_slot}")
            }
            ConsensusRuntimeError::SlotOverflow => write!(f, "slot arithmetic overflows u64"),
            ConsensusRuntimeError::InvalidRawLeaderSchedule(why) => {
                write!(f, "invalid raw leader schedule: {why}")
            }
            ConsensusRuntimeError::InvalidDecisionInput(why) => {
                write!(f, "invalid decision input: {why}")
            }
            ConsensusRuntimeError::DecisionInputTooLarge { count, max } => {
                write!(f, "decision input list {count} exceeds bound {max}")
            }
            ConsensusRuntimeError::BlsVerificationBlocked(why) => {
                write!(f, "BLS verification blocked: {why}")
            }
        }
    }
}

impl std::error::Error for ConsensusRuntimeError {}

/// One proposed block root for a slot, as simulation data. `leader`
/// is whoever the schedule assigns to the slot; nothing authenticates
/// that the leader produced this root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimBlockProposal {
    pub slot: u64,
    pub leader: ValidatorId,
    pub root: SimBlockRoot,
    pub parent_root: Option<SimBlockRoot>,
    pub label: &'static str,
}

/// One vote cast into the simulation. Unauthenticated data: `validator`
/// is a claimed identity, checked only against the stake snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimVote {
    pub validator: ValidatorId,
    pub slot: u64,
    pub root: SimBlockRoot,
    /// Finality round, 1 or 2 (model rounds; see module docs).
    pub round: u8,
    /// Supporting vote for `root`, or a non-supporting vote recorded
    /// for duplicate/equivocation detection with no supporting stake.
    pub for_block: bool,
}

/// Evidence that one validator cast conflicting votes in one slot and
/// round. Simulation data only; not proof about any real validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EquivocationEvidence {
    pub validator: ValidatorId,
    pub slot: u64,
    pub round: u8,
    /// Root of the first (counted) vote.
    pub first_root: SimBlockRoot,
    pub first_for_block: bool,
    /// Root of the conflicting (rejected, uncounted) vote.
    pub conflicting_root: SimBlockRoot,
    pub conflicting_for_block: bool,
    pub label: &'static str,
}

/// Evidence that the scheduled leader proposed two different roots
/// for one slot (leader equivocation in the model). Both proposals
/// stay available to fork choice; this records the conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaderEquivocationEvidence {
    pub slot: u64,
    pub leader: ValidatorId,
    pub first_root: SimBlockRoot,
    pub conflicting_root: SimBlockRoot,
    pub label: &'static str,
}

/// What happened to one cast vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteOutcome {
    /// Recorded and included in the root's tally.
    Counted,
    /// Exact repeat of an earlier vote; ignored, never double-counted.
    DuplicateIgnored,
    /// Conflicts with an earlier vote by the same validator in the
    /// same slot and round; flagged and not counted.
    EquivocationFlagged(EquivocationEvidence),
}

/// Receipt for one cast vote, including the root's tally and
/// model-finality outcome after the vote (when it was counted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteReceipt {
    pub outcome: VoteOutcome,
    pub tally_after: Option<VoteTally>,
    pub finality_after: Option<FinalityThresholdOutcome>,
    /// True iff this vote made the root the recorded
    /// model-finalized pin for its slot. `finality_after` alone
    /// is threshold arithmetic and may describe a conflicting
    /// root that was not recorded.
    pub newly_model_finalized: bool,
    pub label: &'static str,
}

/// Model-finality evaluation for one `(slot, root)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalityReport {
    pub slot: u64,
    pub root: SimBlockRoot,
    pub tally: VoteTally,
    pub outcome: FinalityThresholdOutcome,
    /// The tally met a threshold. Threshold arithmetic only: this
    /// does not by itself mean the root is the recorded pin for
    /// its slot (see `ConsensusRuntime::model_finalized_root`).
    pub model_finalized: bool,
    pub label: &'static str,
}

/// One competing root in a fork-choice evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkCandidate {
    pub slot: u64,
    pub root: SimBlockRoot,
    pub round1_for_stake: u128,
    pub round2_for_stake: Option<u128>,
    /// Threshold arithmetic only; see `FinalityReport`.
    pub model_finalized: bool,
    /// Compatible with every recorded model-finalized pin;
    /// ineligible candidates can never be chosen.
    pub eligible: bool,
}

/// Which model rule decided a fork choice. These are this module's
/// simulation rules, not Solana's fork-choice rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkChoiceReason {
    OnlyCandidate,
    /// A model-finalized root beats every non-finalized root.
    ModelFinalized,
    HigherRound1Stake,
    HigherRound2Stake,
    /// Exact stake tie broken by lexicographically smallest root
    /// bytes, so the choice is deterministic and order-independent.
    LexicographicRootTieBreak,
    /// Two roots meet thresholds for one slot. Explicit
    /// safety violation; no root is chosen.
    SafetyViolation,
    /// No eligible candidate carries positive support.
    NoSupport,
    /// Every candidate conflicts with finalized ancestry.
    ConflictsFinalizedAncestry,
}

/// Fork-choice result for one slot: the chosen root plus every
/// candidate ranked by the model rules, best first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkChoiceReport {
    pub slot: u64,
    /// `None` on safety violation / no support / ancestry conflict:
    /// "chosen" always implies eligible positive support.
    pub chosen_root: Option<SimBlockRoot>,
    pub reason: ForkChoiceReason,
    pub ranked_candidates: Vec<ForkCandidate>,
    /// More than one root met a finality threshold.
    pub safety_violation: bool,
    pub label: &'static str,
}

/// Leader sequence with explicit truncation reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderSequenceReport {
    pub entries: Vec<(u64, ValidatorId)>,
    /// True when the 100k cap cut the requested range short.
    pub truncated: bool,
    pub label: &'static str,
}

/// Liveness status under the model stall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LivenessStatus {
    /// Model-finality progress within the stall threshold.
    LiveModel,
    /// No model-finality progress for at least the threshold number
    /// of slots. A model observation, not a diagnosis.
    StalledModel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivenessReport {
    pub current_slot: u64,
    pub last_model_finalized_slot: Option<u64>,
    /// Slots from the last model-finalized slot (or the epoch's first
    /// slot, if none) to the current slot.
    pub slots_since_model_finality: u64,
    pub stall_threshold_slots: u64,
    pub status: LivenessStatus,
    pub label: &'static str,
}

/// Result of advancing the runtime by one slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotAdvance {
    pub previous_slot: u64,
    pub current_slot: u64,
    pub previous_leader: ValidatorId,
    pub current_leader: ValidatorId,
    /// True iff the leader changed (a window boundary was crossed;
    /// adjacent windows may share a leader, then this is false).
    pub leader_changed: bool,
    pub label: &'static str,
}

/// Vote timing classification against the runtime clock (model
/// freshness window only; not Tower/Alpenglow timing). Boundaries
/// are exact: age == `max_vote_age_slots` is still `Recent`,
/// age == max+1 is `Stale`; a vote before the epoch's first slot
/// is `BeforeEpoch` even when the age check is disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteTiming {
    BeforeEpoch,
    Future { slots_ahead: u64 },
    Current,
    Recent { age_slots: u64 },
    Stale { age_slots: u64 },
}

/// Pure timing classification used by
/// [`ConsensusRuntime::cast_vote`]; single source for the
/// future/stale boundaries so callers can pre-check identically.
pub fn classify_vote_timing(
    first_slot: u64,
    current_slot: u64,
    vote_slot: u64,
    max_vote_age_slots: Option<u64>,
) -> VoteTiming {
    if vote_slot < first_slot {
        return VoteTiming::BeforeEpoch;
    }
    if vote_slot > current_slot {
        return VoteTiming::Future {
            slots_ahead: vote_slot - current_slot,
        };
    }
    let age_slots = current_slot - vote_slot;
    if age_slots == 0 {
        return VoteTiming::Current;
    }
    match max_vote_age_slots {
        Some(max_age) if age_slots > max_age => VoteTiming::Stale { age_slots },
        _ => VoteTiming::Recent { age_slots },
    }
}

/// The consensus runtime simulation. See module docs: simulation /
/// model only, no custom consensus, no canonical compatibility claim.
pub struct ConsensusRuntime {
    snapshot: StakeSnapshot,
    schedule: LeaderSchedule,
    config: ConsensusRuntimeConfig,
    current_slot: u64,
    proposals: BTreeMap<(u64, SimBlockRoot), SimBlockProposal>,
    /// Root -> slot index for O(log n) uniqueness/parent checks.
    proposals_by_root: BTreeMap<SimBlockRoot, u64>,
    /// Counted votes per `(slot, root)`, in cast order.
    votes: BTreeMap<(u64, SimBlockRoot), Vec<VoteEntry>>,
    tallies: BTreeMap<(u64, SimBlockRoot), VoteTally>,
    counted_votes: usize,
    /// Every vote by `(validator, slot)` as `(round, root, for)`.
    /// Equivocation is per-slot across ALL rounds.
    seen: BTreeMap<(ValidatorId, u64), Vec<(u8, SimBlockRoot, bool)>>,
    /// Validators excluded for equivocating in a slot; all
    /// their stake for that slot is removed from every tally. The
    /// value is the original evidence, returned verbatim on every
    /// later flagged vote so receipts never fabricate a
    /// self-conflict for an already-excluded validator.
    equivocating: BTreeMap<(ValidatorId, u64), EquivocationEvidence>,
    equivocations: Vec<EquivocationEvidence>,
    leader_equivocations: Vec<LeaderEquivocationEvidence>,
    /// Chronologically first proposed root per slot (proposals map is
    /// root-ordered, so it cannot answer this).
    first_proposal_by_slot: BTreeMap<u64, SimBlockRoot>,
    /// Recorded model-finalized root per slot. Recorded finality
    /// is a pin: a later threshold root incompatible with any
    /// recorded root (same slot, ancestor, or descendant) is
    /// conflicting evidence, never a replacement pin. A pin is
    /// revoked only when its own tally stops meeting a threshold
    /// (equivocator exclusion), after which a previously
    /// conflicting root may be promoted.
    model_finalized: BTreeMap<u64, SimBlockRoot>,
    /// Threshold roots that could not be recorded as finalized
    /// because they conflict with a recorded root or with another
    /// threshold root for the same slot: a model safety violation,
    /// recorded once per `(slot, root)`.
    conflicting_model_finality: Vec<(u64, SimBlockRoot)>,
    last_model_finalized_slot: Option<u64>,
}

impl ConsensusRuntime {
    /// Builds a runtime over one epoch's stake snapshot and leader
    /// schedule. The runtime starts at the schedule's first slot.
    pub fn new(
        snapshot: StakeSnapshot,
        schedule: LeaderSchedule,
        config: ConsensusRuntimeConfig,
    ) -> Result<Self, ConsensusRuntimeError> {
        if config.stall_threshold_slots == 0 {
            return Err(ConsensusRuntimeError::ZeroStallThreshold);
        }
        if snapshot.epoch() != schedule.epoch() {
            return Err(ConsensusRuntimeError::EpochMismatch {
                snapshot_epoch: snapshot.epoch(),
                schedule_epoch: schedule.epoch(),
            });
        }
        // Schedule leaders must exist in stake snapshot with
        // positive stake. A zero-stake scheduled leader is not a
        // proposer identity this runtime will accept.
        for window in schedule.windows() {
            match snapshot.stake_of(&window.leader) {
                None => {
                    return Err(ConsensusRuntimeError::InvalidDecisionInput(
                        "schedule leader not in stake snapshot",
                    ));
                }
                Some(0) => {
                    return Err(ConsensusRuntimeError::InvalidDecisionInput(
                        "schedule leader has zero stake",
                    ));
                }
                Some(_) => {}
            }
        }
        let current_slot = schedule.first_slot();
        Ok(Self {
            snapshot,
            schedule,
            config,
            current_slot,
            proposals: BTreeMap::new(),
            proposals_by_root: BTreeMap::new(),
            votes: BTreeMap::new(),
            tallies: BTreeMap::new(),
            counted_votes: 0,
            seen: BTreeMap::new(),
            equivocating: BTreeMap::new(),
            equivocations: Vec::new(),
            leader_equivocations: Vec::new(),
            first_proposal_by_slot: BTreeMap::new(),
            model_finalized: BTreeMap::new(),
            conflicting_model_finality: Vec::new(),
            last_model_finalized_slot: None,
        })
    }

    /// Builds a runtime deriving the stake snapshot from vote
    /// accounts + stake delegations (keyed by node identity; see
    /// `derive_stake_snapshot` for the labelled simplifications).
    pub fn from_vote_accounts(
        epoch: u64,
        vote_accounts: &[VoteAccount],
        delegations: &[StakeDelegation],
        schedule: LeaderSchedule,
        config: ConsensusRuntimeConfig,
    ) -> Result<Self, ConsensusRuntimeError> {
        let snapshot = derive_stake_snapshot(epoch, vote_accounts, delegations)?;
        Self::new(snapshot, schedule, config)
    }

    pub fn label(&self) -> &'static str {
        SIMULATION_LABEL
    }

    /// Provenance label of the underlying leader schedule (imported
    /// canonical data vs seeded simulation).
    pub fn schedule_label(&self) -> &'static str {
        self.schedule.label()
    }

    pub fn snapshot(&self) -> &StakeSnapshot {
        &self.snapshot
    }

    pub fn schedule(&self) -> &LeaderSchedule {
        &self.schedule
    }

    pub fn current_slot(&self) -> u64 {
        self.current_slot
    }

    /// Last slot of the schedule's epoch.
    pub fn last_slot(&self) -> u64 {
        // LeaderSchedule::new already checked first_slot +
        // slots_per_epoch does not overflow and slots_per_epoch > 0.
        self.schedule.last_slot()
    }

    /// Leader the schedule assigns to `slot`, or `None` outside the epoch.
    pub fn leader_at(&self, slot: u64) -> Option<ValidatorId> {
        self.schedule.leader_at(slot)
    }

    /// Exact leader window containing `slot` (never merged with
    /// adjacent same-leader windows), or `None` outside the epoch.
    pub fn leader_window_at(&self, slot: u64) -> Option<LeaderWindow> {
        self.schedule.window_at(slot)
    }

    /// Slots remaining in `slot`'s leader window, including
    /// `slot` itself; `None` outside the epoch.
    pub fn slots_remaining_in_leader_window(&self, slot: u64) -> Option<u64> {
        let window = self.schedule.window_at(slot)?;
        window.end_slot_exclusive().map(|end| end - slot)
    }

    /// First slot after `slot` whose scheduled leader differs
    /// from `slot`'s leader (adjacent same-leader windows are
    /// skipped as one tenure); `None` if the leader holds through
    /// the epoch end or `slot` is outside the epoch.
    pub fn next_leader_change_slot(&self, slot: u64) -> Option<u64> {
        let leader = self.schedule.leader_at(slot)?;
        let mut cursor = slot;
        loop {
            let window = self.schedule.window_at(cursor)?;
            let end = window.end_slot_exclusive()?;
            if end > self.last_slot() {
                return None;
            }
            if self.schedule.leader_at(end)? != leader {
                return Some(end);
            }
            cursor = end;
        }
    }

    /// Timing classification of a hypothetical vote for
    /// `vote_slot` at the current slot (see [`VoteTiming`]).
    pub fn vote_timing(&self, vote_slot: u64) -> VoteTiming {
        classify_vote_timing(
            self.schedule.first_slot(),
            self.current_slot,
            vote_slot,
            self.config.max_vote_age_slots,
        )
    }

    /// Leader of the current slot. Always present: the runtime never
    /// advances past the epoch.
    pub fn current_leader(&self) -> ValidatorId {
        self.schedule
            .leader_at(self.current_slot)
            .expect("current slot is inside the schedule epoch")
    }

    /// The full leader rotation as windows, in slot order.
    pub fn leader_rotation(&self) -> &[LeaderWindow] {
        self.schedule.windows()
    }

    /// Deterministic per-slot leader sequence for
    /// `[from_slot, to_slot]` inclusive, clipped to the epoch and
    /// capped at 100k entries. Use [`Self::leader_sequence_report`]
    /// to see whether the cap truncated the range.
    pub fn leader_sequence(&self, from_slot: u64, to_slot: u64) -> Vec<(u64, ValidatorId)> {
        self.leader_sequence_report(from_slot, to_slot).entries
    }

    pub fn leader_sequence_report(&self, from_slot: u64, to_slot: u64) -> LeaderSequenceReport {
        let start = from_slot.max(self.schedule.first_slot());
        let epoch_end = to_slot.min(self.last_slot());
        let capped_end = epoch_end.min(start.saturating_add(99_999));
        let truncated = capped_end < epoch_end;
        let entries = if start > capped_end {
            Vec::new()
        } else {
            (start..=capped_end)
                .filter_map(|slot| self.schedule.leader_at(slot).map(|leader| (slot, leader)))
                .collect()
        };
        LeaderSequenceReport {
            entries,
            truncated,
            label: SIMULATION_LABEL,
        }
    }

    /// Advances one slot. Errors, leaving state unchanged, at the
    /// epoch's last slot.
    pub fn advance_slot(&mut self) -> Result<SlotAdvance, ConsensusRuntimeError> {
        let previous_slot = self.current_slot;
        if previous_slot >= self.last_slot() {
            return Err(ConsensusRuntimeError::EpochExhausted {
                last_slot: self.last_slot(),
            });
        }
        let current_slot = previous_slot
            .checked_add(1)
            .ok_or(ConsensusRuntimeError::SlotOverflow)?;
        let previous_leader = self.current_leader();
        self.current_slot = current_slot;
        let current_leader = self.current_leader();
        Ok(SlotAdvance {
            previous_slot,
            current_slot,
            previous_leader,
            current_leader,
            leader_changed: previous_leader != current_leader,
            label: SIMULATION_LABEL,
        })
    }

    /// Proposes a competing root for the current slot.
    ///
    /// `claimed_leader` must be the scheduled leader for the
    /// slot (claimed identity only — this simulation authenticates
    /// nothing, but a non-leader claim is refused instead of being
    /// silently re-attributed to the leader), and `parent_root`
    /// must be a known earlier proposal. `None` parent is accepted
    /// only at the epoch's first slot (explicit anchor), never as
    /// an implicit genesis for later slots.
    pub fn propose_block(
        &mut self,
        claimed_leader: ValidatorId,
        root: SimBlockRoot,
        parent_root: Option<SimBlockRoot>,
    ) -> Result<SimBlockProposal, ConsensusRuntimeError> {
        self.propose_block_at(claimed_leader, self.current_slot, root, parent_root)
    }

    pub fn propose_block_at(
        &mut self,
        claimed_leader: ValidatorId,
        slot: u64,
        root: SimBlockRoot,
        parent_root: Option<SimBlockRoot>,
    ) -> Result<SimBlockProposal, ConsensusRuntimeError> {
        if slot != self.current_slot {
            return Err(ConsensusRuntimeError::ProposalNotCurrentSlot {
                current_slot: self.current_slot,
                got_slot: slot,
            });
        }
        if claimed_leader != self.current_leader() {
            return Err(ConsensusRuntimeError::InvalidDecisionInput(
                "claimed proposer is not the scheduled leader",
            ));
        }
        if root == [0u8; 32] {
            return Err(ConsensusRuntimeError::InvalidDecisionInput(
                "proposal root is all-zero sentinel",
            ));
        }
        if self.proposals.contains_key(&(slot, root)) || self.proposals_by_root.contains_key(&root)
        {
            return Err(ConsensusRuntimeError::DuplicateProposal { slot, root });
        }
        if self.proposals_at(slot).len() >= 64 || self.proposals.len() >= 100_000 {
            return Err(ConsensusRuntimeError::InvalidDecisionInput("proposal cap"));
        }
        match parent_root {
            None => {
                // Explicit anchor at the epoch's first slot only.
                // "No proposals yet" must not mint a new genesis
                // mid-epoch: that would bypass ancestry/finality
                // compatibility for every later fork-choice call.
                if slot != self.schedule.first_slot() {
                    return Err(ConsensusRuntimeError::InvalidDecisionInput(
                        "parentless proposal after epoch first slot",
                    ));
                }
            }
            Some(parent) => {
                if parent == root
                    || self
                        .proposals_by_root
                        .get(&parent)
                        .is_none_or(|parent_slot| *parent_slot >= slot)
                {
                    return Err(ConsensusRuntimeError::InvalidDecisionInput(
                        "unknown or non-earlier parent proposal",
                    ));
                }
            }
        }
        match self.first_proposal_by_slot.get(&slot) {
            Some(first_root) => {
                let first_root = *first_root;
                // Bounded by the total proposal cap above; evidence
                // is never silently dropped at an arbitrary count.
                self.leader_equivocations.push(LeaderEquivocationEvidence {
                    slot,
                    leader: self.current_leader(),
                    first_root,
                    conflicting_root: root,
                    label: SIMULATION_LABEL,
                });
            }
            None => {
                self.first_proposal_by_slot.insert(slot, root);
            }
        }
        let proposal = SimBlockProposal {
            slot,
            leader: claimed_leader,
            root,
            parent_root,
            label: SIMULATION_LABEL,
        };
        self.proposals.insert((slot, root), proposal);
        self.proposals_by_root.insert(root, slot);
        Ok(proposal)
    }

    /// All proposals for `slot`, ordered by root bytes.
    pub fn proposals_at(&self, slot: u64) -> Vec<SimBlockProposal> {
        self.proposals
            .range((slot, [0u8; 32])..=(slot, [0xffu8; 32]))
            .map(|(_, proposal)| *proposal)
            .collect()
    }

    /// Casts one vote into the simulation.
    ///
    /// Supporting two different roots in one slot in
    /// ANY round (or flipping stance on one root) is equivocation.
    /// The equivocator's stake is then removed from every tally
    /// for that slot — the first vote does not stay counted — and
    /// any model-finality that rested on it is revoked. Further
    /// votes from that validator in the slot are flagged, never
    /// counted. Identities remain claimed/unauthenticated (observe-
    /// only simulation); exclusion is what stops a raced/forged
    /// first vote from finalizing once a conflict appears.
    pub fn cast_vote(&mut self, vote: SimVote) -> Result<VoteReceipt, ConsensusRuntimeError> {
        if vote.round != 1 && vote.round != 2 {
            return Err(ConsensusModelError::InvalidVoteRound(vote.round).into());
        }
        if self.snapshot.stake_of(&vote.validator).is_none() {
            return Err(ConsensusModelError::UnknownValidator(vote.validator).into());
        }
        // Single timing classification; boundaries pinned
        // by `classify_vote_timing` tests (age == max is recent).
        match self.vote_timing(vote.slot) {
            VoteTiming::Future { .. } => {
                return Err(ConsensusRuntimeError::VoteForFutureSlot {
                    current_slot: self.current_slot,
                    got_slot: vote.slot,
                });
            }
            VoteTiming::BeforeEpoch | VoteTiming::Stale { .. } => {
                return Err(ConsensusRuntimeError::StaleVoteSlot {
                    current_slot: self.current_slot,
                    got_slot: vote.slot,
                    max_vote_age_slots: self.config.max_vote_age_slots,
                });
            }
            VoteTiming::Current | VoteTiming::Recent { .. } => {}
        }
        if !self.proposals.contains_key(&(vote.slot, vote.root)) {
            return Err(ConsensusRuntimeError::UnknownProposal {
                slot: vote.slot,
                root: vote.root,
            });
        }

        let prior = self
            .seen
            .get(&(vote.validator, vote.slot))
            .cloned()
            .unwrap_or_default();
        // Exact repeat (same round/root/stance): duplicate, unless
        // the validator already equivocated in this slot.
        if !self.equivocating.contains_key(&(vote.validator, vote.slot))
            && prior
                .iter()
                .any(|(r, root, f)| *r == vote.round && *root == vote.root && *f == vote.for_block)
        {
            return Ok(VoteReceipt {
                outcome: VoteOutcome::DuplicateIgnored,
                tally_after: None,
                finality_after: None,
                newly_model_finalized: false,
                label: SIMULATION_LABEL,
            });
        }
        let conflict = prior.iter().find(|(_, prior_root, prior_for)| {
            (*prior_root == vote.root && *prior_for != vote.for_block)
                || (*prior_root != vote.root && *prior_for && vote.for_block)
        });
        if conflict.is_some() || self.equivocating.contains_key(&(vote.validator, vote.slot)) {
            // First detection constructs evidence from the actual
            // conflicting pair. An already-excluded validator gets
            // the original evidence back verbatim: a later vote
            // that does not itself conflict (e.g. non-supporting
            // for a third root) must not fabricate a self-conflict.
            let (evidence, first_detection) =
                match self.equivocating.get(&(vote.validator, vote.slot)) {
                    Some(original) => (*original, false),
                    None => {
                        let (_, first_root, first_for) =
                            conflict.expect("conflict present when not already equivocating");
                        let evidence = EquivocationEvidence {
                            validator: vote.validator,
                            slot: vote.slot,
                            round: vote.round,
                            first_root: *first_root,
                            first_for_block: *first_for,
                            conflicting_root: vote.root,
                            conflicting_for_block: vote.for_block,
                            label: SIMULATION_LABEL,
                        };
                        self.equivocating
                            .insert((vote.validator, vote.slot), evidence);
                        // One record per (validator, slot), the same
                        // bound as the exclusion map itself; evidence
                        // is never silently dropped at a count cap.
                        self.equivocations.push(evidence);
                        (evidence, true)
                    }
                };
            let seen_entry = self.seen.entry((vote.validator, vote.slot)).or_default();
            if seen_entry.len() < 64
                && !seen_entry.contains(&(vote.round, vote.root, vote.for_block))
            {
                seen_entry.push((vote.round, vote.root, vote.for_block));
            }
            // Remove the equivocator's stake from every root at the
            // slot and re-derive model finality from clean tallies.
            // Exclusion can revoke a pin and promote a previously
            // conflicting root (possibly this vote's root, on other
            // validators' stake); report that accurately.
            let was_finalized = self.model_finalized.get(&vote.slot).copied();
            if first_detection {
                let roots: Vec<SimBlockRoot> = self
                    .proposals_at(vote.slot)
                    .iter()
                    .map(|p| p.root)
                    .collect();
                for root in roots {
                    self.recompute_tally(vote.slot, root);
                }
                self.refresh_model_finality(vote.slot);
            }
            let report = self.finality(vote.slot, vote.root)?;
            return Ok(VoteReceipt {
                outcome: VoteOutcome::EquivocationFlagged(evidence),
                tally_after: Some(report.tally),
                finality_after: Some(report.outcome),
                newly_model_finalized: was_finalized != Some(vote.root)
                    && self.model_finalized.get(&vote.slot) == Some(&vote.root),
                label: SIMULATION_LABEL,
            });
        }

        if self.counted_votes >= 1_000_000 {
            return Err(ConsensusRuntimeError::InvalidDecisionInput("vote cap"));
        }
        self.seen
            .entry((vote.validator, vote.slot))
            .or_default()
            .push((vote.round, vote.root, vote.for_block));
        self.votes
            .entry((vote.slot, vote.root))
            .or_default()
            .push(VoteEntry {
                validator: vote.validator,
                round: vote.round,
                for_block: vote.for_block,
            });
        self.counted_votes += 1;
        {
            let stake = self.snapshot.stake_of(&vote.validator).unwrap_or(0) as u128;
            let tally = self
                .tallies
                .entry((vote.slot, vote.root))
                .or_insert_with(|| VoteTally::empty(self.snapshot.total_stake()));
            tally.record(vote.round, stake, vote.for_block);
        }
        let was_finalized = self.model_finalized.get(&vote.slot).copied();
        self.refresh_model_finality(vote.slot);
        let report = self.finality(vote.slot, vote.root)?;
        let newly_model_finalized =
            was_finalized.is_none() && self.model_finalized.get(&vote.slot) == Some(&vote.root);
        Ok(VoteReceipt {
            outcome: VoteOutcome::Counted,
            tally_after: Some(report.tally),
            finality_after: Some(report.outcome),
            newly_model_finalized,
            label: SIMULATION_LABEL,
        })
    }

    /// Rebuilds one tally from counted votes, excluding equivocators.
    fn recompute_tally(&mut self, slot: u64, root: SimBlockRoot) {
        let mut tally = VoteTally::empty(self.snapshot.total_stake());
        if let Some(entries) = self.votes.get(&(slot, root)) {
            for entry in entries {
                if self.equivocating.contains_key(&(entry.validator, slot)) {
                    continue;
                }
                let stake = self.snapshot.stake_of(&entry.validator).unwrap_or(0) as u128;
                tally.record(entry.round, stake, entry.for_block);
            }
        }
        self.tallies.insert((slot, root), tally);
    }

    /// Ancestor chain of `root`, itself first, following proposal
    /// parents. Parent slots strictly decrease (enforced at
    /// proposal time), so this terminates; the length bound is
    /// defensive only.
    fn root_chain(&self, root: SimBlockRoot) -> Vec<SimBlockRoot> {
        let mut chain = vec![root];
        let mut cursor = root;
        while chain.len() <= self.proposals.len() {
            let Some(slot) = self.proposals_by_root.get(&cursor) else {
                break;
            };
            let Some(proposal) = self.proposals.get(&(*slot, cursor)) else {
                break;
            };
            let Some(parent) = proposal.parent_root else {
                break;
            };
            chain.push(parent);
            cursor = parent;
        }
        chain
    }

    /// Two roots can both stand as recorded finality iff the
    /// earlier-slot root is an ancestor-or-self of the later-slot
    /// root (equal roots at one slot are the same root).
    fn roots_compatible(
        &self,
        a_slot: u64,
        a_root: SimBlockRoot,
        b_slot: u64,
        b_root: SimBlockRoot,
    ) -> bool {
        if a_slot == b_slot {
            return a_root == b_root;
        }
        if a_slot < b_slot {
            self.root_chain(b_root).contains(&a_root)
        } else {
            self.root_chain(a_root).contains(&b_root)
        }
    }

    /// Compatible with every recorded model-finalized root:
    /// descendant of earlier pins, ancestor of later pins, the pin
    /// itself at its own slot, never on a competing branch.
    fn compatible_with_recorded_finality(&self, slot: u64, root: SimBlockRoot) -> bool {
        self.model_finalized
            .iter()
            .all(|(recorded_slot, recorded_root)| {
                self.roots_compatible(slot, root, *recorded_slot, *recorded_root)
            })
    }

    /// Threshold-meeting roots proposed for `slot`, root-ordered.
    fn threshold_roots(&self, slot: u64) -> Vec<SimBlockRoot> {
        self.proposals_at(slot)
            .iter()
            .filter(|proposal| {
                self.finality(slot, proposal.root)
                    .is_ok_and(|report| report.model_finalized)
            })
            .map(|proposal| proposal.root)
            .collect()
    }

    /// Re-derives recorded model finality for `slot` from current
    /// (equivocator-excluded) tallies, under pin semantics:
    ///
    /// * a sole threshold root compatible with every recorded pin
    ///   is recorded;
    /// * a threshold root incompatible with a recorded pin (any
    ///   slot: competing branch, non-ancestor of a later pin, or
    ///   non-descendant of an earlier pin) is listed in
    ///   `conflicting_model_finality` and never replaces the pin;
    /// * two threshold roots for one slot are a safety violation:
    ///   with no prior pin neither is recorded for that slot, but
    ///   a prior pin that still meets its threshold stands and
    ///   only the other root(s) are conflicting evidence — a
    ///   second threshold must never erase recorded finality;
    /// * a pin is revoked only when its own tally stops meeting a
    ///   threshold, and previously conflicting roots are then
    ///   re-evaluated in slot order for promotion.
    fn refresh_model_finality(&mut self, slot: u64) {
        let met = self.threshold_roots(slot);
        let recorded = self.model_finalized.get(&slot).copied();
        let pin_revoked = recorded.is_some_and(|root| !met.contains(&root));
        if pin_revoked {
            self.model_finalized.remove(&slot);
        }
        self.conflicting_model_finality.retain(|(s, _)| *s != slot);
        if let Some(pin) = recorded.filter(|_| !pin_revoked) {
            for root in met.into_iter().filter(|root| *root != pin) {
                self.conflicting_model_finality.push((slot, root));
            }
        } else if met.len() == 1 && self.compatible_with_recorded_finality(slot, met[0]) {
            self.model_finalized.insert(slot, met[0]);
        } else {
            for root in met {
                self.conflicting_model_finality.push((slot, root));
            }
        }
        if pin_revoked {
            self.promote_conflicting_finality();
        }
        self.conflicting_model_finality.sort();
        self.conflicting_model_finality.dedup();
        self.last_model_finalized_slot = self.model_finalized.keys().next_back().copied();
    }

    /// After a pin revocation, promotes previously conflicting
    /// threshold roots that are now the sole threshold root for
    /// their slot and compatible with every remaining pin.
    /// Deterministic: lowest slot first, restarting after each
    /// promotion so a promoted pin constrains later candidates.
    fn promote_conflicting_finality(&mut self) {
        loop {
            let mut candidate_slots: Vec<u64> = self
                .conflicting_model_finality
                .iter()
                .map(|(slot, _)| *slot)
                .collect();
            candidate_slots.sort_unstable();
            candidate_slots.dedup();
            let mut promoted = false;
            for slot in candidate_slots {
                if let Some(pin) = self.model_finalized.get(&slot).copied() {
                    // A standing pin is never displaced here; keep
                    // only still-threshold non-pin roots as
                    // conflicting evidence for this slot.
                    let met = self.threshold_roots(slot);
                    self.conflicting_model_finality.retain(|(s, _)| *s != slot);
                    for root in met.into_iter().filter(|root| *root != pin) {
                        self.conflicting_model_finality.push((slot, root));
                    }
                    continue;
                }
                let met = self.threshold_roots(slot);
                // Normalise stale conflict records for this slot
                // to the current threshold set.
                self.conflicting_model_finality.retain(|(s, _)| *s != slot);
                if met.len() == 1 && self.compatible_with_recorded_finality(slot, met[0]) {
                    self.model_finalized.insert(slot, met[0]);
                    promoted = true;
                    break;
                }
                for root in met {
                    self.conflicting_model_finality.push((slot, root));
                }
            }
            if !promoted {
                break;
            }
        }
    }

    /// Validators excluded for equivocating in `slot`.
    pub fn equivocating_validators(&self, slot: u64) -> Vec<ValidatorId> {
        self.equivocating
            .keys()
            .filter(|(_, s)| *s == slot)
            .map(|(v, _)| *v)
            .collect()
    }

    /// Stake-weighted tally for one proposed `(slot, root)`.
    pub fn tally(&self, slot: u64, root: SimBlockRoot) -> Result<VoteTally, ConsensusRuntimeError> {
        if !self.proposals.contains_key(&(slot, root)) {
            return Err(ConsensusRuntimeError::UnknownProposal { slot, root });
        }
        Ok(self
            .tallies
            .get(&(slot, root))
            .copied()
            .unwrap_or_else(|| VoteTally::empty(self.snapshot.total_stake())))
    }

    /// Model-finality threshold evaluation for one proposed root.
    /// `model_finalized` in the report is threshold arithmetic
    /// only: a threshold root incompatible with a recorded pin is
    /// conflicting evidence, not recorded finality. Recorded
    /// finality is [`Self::model_finalized_root`].
    pub fn finality(
        &self,
        slot: u64,
        root: SimBlockRoot,
    ) -> Result<FinalityReport, ConsensusRuntimeError> {
        let tally = self.tally(slot, root)?;
        let outcome = evaluate_finality(&tally)?;
        Ok(FinalityReport {
            slot,
            root,
            tally,
            outcome,
            model_finalized: outcome != FinalityThresholdOutcome::ThresholdNotMet,
            label: SIMULATION_LABEL,
        })
    }

    /// The recorded model-finalized root for `slot`, if any.
    pub fn model_finalized_root(&self, slot: u64) -> Option<SimBlockRoot> {
        self.model_finalized.get(&slot).copied()
    }

    /// All equivocation evidence recorded so far, in detection order.
    pub fn equivocations(&self) -> &[EquivocationEvidence] {
        &self.equivocations
    }

    /// Leader double-proposal evidence, in detection order.
    pub fn leader_equivocations(&self) -> &[LeaderEquivocationEvidence] {
        &self.leader_equivocations
    }

    /// `(slot, root)` pairs that met a threshold but could not be
    /// recorded as model-finalized because they conflict with a
    /// recorded pin or another threshold root for the same slot.
    /// Non-empty means the simulation's inputs violated model
    /// safety; it says nothing about any real cluster.
    pub fn conflicting_model_finality(&self) -> &[(u64, SimBlockRoot)] {
        &self.conflicting_model_finality
    }

    /// Fork choice among the competing roots proposed for `slot`
    /// (model rules, not Solana's fork choice):
    ///
    /// 0. Two threshold roots = safety violation, none chosen;
    ///    Candidates incompatible with any recorded
    ///    model-finalized pin (competing branch, non-descendant of
    ///    an earlier pin, non-ancestor of a later pin) are
    ///    ineligible; zero support chooses nothing.
    /// 1. a model-finalized root beats a non-finalized root;
    /// 2. higher round-1, then round-2 supporting stake;
    /// 3. lexicographically smallest root bytes.
    ///
    /// `None` when nothing was proposed for the slot.
    pub fn fork_choice(
        &self,
        slot: u64,
    ) -> Result<Option<ForkChoiceReport>, ConsensusRuntimeError> {
        let proposals = self.proposals_at(slot);
        if proposals.is_empty() {
            return Ok(None);
        }
        // Ancestry eligibility against every recorded finalized
        // pin: descendant of earlier pins, ancestor of later
        // pins, the pin itself at its own slot. A competing
        // branch is ineligible however much stake it carries.
        let mut ranked: Vec<ForkCandidate> = Vec::with_capacity(proposals.len());
        let mut threshold_roots = 0usize;
        for proposal in &proposals {
            let report = self.finality(slot, proposal.root)?;
            if report.model_finalized {
                threshold_roots += 1;
            }
            ranked.push(ForkCandidate {
                slot,
                root: proposal.root,
                round1_for_stake: report.tally.round1_for_stake(),
                round2_for_stake: report.tally.round2_for_stake(),
                model_finalized: report.model_finalized,
                eligible: self.compatible_with_recorded_finality(slot, proposal.root),
            });
        }
        let safety_violation = threshold_roots > 1;
        ranked.sort_by(|a, b| {
            b.eligible
                .cmp(&a.eligible)
                .then_with(|| b.model_finalized.cmp(&a.model_finalized))
                .then_with(|| b.round1_for_stake.cmp(&a.round1_for_stake))
                .then_with(|| {
                    b.round2_for_stake
                        .unwrap_or(0)
                        .cmp(&a.round2_for_stake.unwrap_or(0))
                })
                .then_with(|| a.root.cmp(&b.root))
        });
        let eligible: Vec<&ForkCandidate> = ranked.iter().filter(|c| c.eligible).collect();
        let (chosen_root, reason) = if safety_violation {
            (None, ForkChoiceReason::SafetyViolation)
        } else if eligible.is_empty() {
            (None, ForkChoiceReason::ConflictsFinalizedAncestry)
        } else if eligible[0].round1_for_stake == 0
            && eligible[0].round2_for_stake.unwrap_or(0) == 0
            && !eligible[0].model_finalized
        {
            (None, ForkChoiceReason::NoSupport)
        } else if ranked.len() == 1 {
            (Some(ranked[0].root), ForkChoiceReason::OnlyCandidate)
        } else {
            let winner = eligible[0];
            let runner_up = eligible.get(1).copied();
            let reason = match runner_up {
                // Sole eligible candidate because every competitor
                // is ineligible against the finalized pin: the
                // deciding rule is still model finality, not the
                // absence of competition.
                None if winner.model_finalized
                    && ranked
                        .iter()
                        .any(|c| c.root != winner.root && !c.model_finalized) =>
                {
                    ForkChoiceReason::ModelFinalized
                }
                None => ForkChoiceReason::OnlyCandidate,
                Some(r) if winner.model_finalized != r.model_finalized => {
                    ForkChoiceReason::ModelFinalized
                }
                Some(r) if winner.round1_for_stake != r.round1_for_stake => {
                    ForkChoiceReason::HigherRound1Stake
                }
                Some(r)
                    if winner.round2_for_stake.unwrap_or(0) != r.round2_for_stake.unwrap_or(0) =>
                {
                    ForkChoiceReason::HigherRound2Stake
                }
                Some(_) => ForkChoiceReason::LexicographicRootTieBreak,
            };
            (Some(winner.root), reason)
        };
        Ok(Some(ForkChoiceReport {
            slot,
            chosen_root,
            reason,
            ranked_candidates: ranked,
            safety_violation,
            label: SIMULATION_LABEL,
        }))
    }

    /// Heaviest-subtree-inspired fork-choice model over every
    /// proposal so far (see `score_fork_choice` for the documented
    /// model rules; not Solana fork choice). Counted round-1
    /// supporting votes weight the tree; a proposal whose parent was
    /// never proposed is treated as a genesis root of the model tree.
    /// `finalized_root`, when supplied, constrains eligible leaves to
    /// its descendants. Recorded model finality always constrains
    /// the choice too: with no supplied root the latest recorded
    /// pin is used, a supplied ancestor of that pin is tightened
    /// to the pin, a supplied descendant is honoured, and a
    /// supplied root on a competing branch is refused rather than
    /// silently preferred over the pin.
    pub fn fork_choice_heaviest_subtree(
        &self,
        finalized_root: Option<SimBlockRoot>,
    ) -> Result<ForkChoiceModelReport, ConsensusRuntimeError> {
        let effective_finalized_root =
            match (finalized_root, self.model_finalized.iter().next_back()) {
                (None, None) => None,
                (None, Some((_, pin))) => Some(*pin),
                (Some(root), None) => Some(root),
                (Some(root), Some((pin_slot, pin))) => match self.proposals_by_root.get(&root) {
                    // Unknown supplied root: preserve the model layer's
                    // unknown-block error from `score_fork_choice`.
                    None => Some(root),
                    Some(root_slot) => {
                        if !self.roots_compatible(*root_slot, root, *pin_slot, *pin) {
                            return Err(ConsensusRuntimeError::InvalidDecisionInput(
                                "finalized_root conflicts with recorded model finality",
                            ));
                        }
                        // Compatible: the later-slot root is the
                        // stricter constraint.
                        Some(if root_slot >= pin_slot { root } else { *pin })
                    }
                },
            };
        // Exclude malformed/duplicate-root proposals instead
        // of failing whole fork choice.
        let mut by_root: BTreeMap<SimBlockRoot, &SimBlockProposal> = BTreeMap::new();
        for p in self.proposals.values() {
            by_root
                .entry(p.root)
                .and_modify(|e| {
                    if p.slot < e.slot {
                        *e = p;
                    }
                })
                .or_insert(p);
        }
        let slot_of: BTreeMap<SimBlockRoot, u64> =
            by_root.iter().map(|(r, p)| (*r, p.slot)).collect();
        let blocks: Vec<ForkBlock> = by_root
            .values()
            .map(|p| ForkBlock {
                slot: p.slot,
                root: p.root,
                parent_root: p.parent_root.filter(|parent| {
                    *parent != p.root && slot_of.get(parent).is_some_and(|ps| *ps < p.slot)
                }),
            })
            .collect();
        let tree = ForkTree::new(blocks)?;
        let mut votes = Vec::new();
        for ((slot, root), entries) in &self.votes {
            for entry in entries {
                // Same exclusion as tallies/fork choice.
                if entry.round == 1
                    && entry.for_block
                    && !self.equivocating.contains_key(&(entry.validator, *slot))
                {
                    votes.push(ForkVote {
                        validator: entry.validator,
                        slot: *slot,
                        root: *root,
                    });
                }
            }
        }
        Ok(score_fork_choice(
            &self.snapshot,
            &tree,
            &votes,
            effective_finalized_root,
            self.current_slot,
            self.config.max_vote_age_slots.unwrap_or(u64::MAX),
        )?)
    }

    /// Liveness under the model stall rule: stalled iff the current
    /// slot is at least `stall_threshold_slots` past the last
    /// model-finalized slot (or the epoch's first slot if nothing has
    /// model-finalized yet).
    pub fn liveness(&self) -> LivenessReport {
        let anchor = self
            .last_model_finalized_slot
            .unwrap_or(self.schedule.first_slot());
        let slots_since = self.current_slot.saturating_sub(anchor);
        LivenessReport {
            current_slot: self.current_slot,
            last_model_finalized_slot: self.last_model_finalized_slot,
            slots_since_model_finality: slots_since,
            stall_threshold_slots: self.config.stall_threshold_slots,
            status: if slots_since >= self.config.stall_threshold_slots {
                LivenessStatus::StalledModel
            } else {
                LivenessStatus::LiveModel
            },
            label: SIMULATION_LABEL,
        }
    }
}

// ---------------------------------------------------------------------
// Decision layer over authenticated-shaped inputs
// ---------------------------------------------------------------------
//
// Observe-only model decisions bound to a stake snapshot and leader
// schedule. No vote is cast, signed, or sent; no keys, stake, or
// cluster are touched. Inputs are authenticated-*shaped* and
// caller-asserted only (see [`AuthShapeStatus`]); the decision core
// is shared with [`crate::vote_observe`] so fork-choice, lockout,
// and finality semantics cannot diverge between modules. BLS
// verification is gated on an established library and always fails
// closed today. Missing-versus-canonical Tower/Alpenglow/Votor
// blockers: [`vote_observe::CONSENSUS_DECISION_BLOCKERS`].

/// Label attached to every decision-layer report.
pub const DECISION_LABEL: &str = vote_observe::DECISION_OBSERVATION_LABEL;
/// Bound on votes in one decision call.
pub const MAX_DECISION_VOTES: usize = vote_observe::MAX_OBSERVED_VOTES;
/// Bound on blocks in one fork-choice decision call.
pub const MAX_DECISION_BLOCKS: usize = vote_observe::MAX_FORK_CANDIDATES;
/// Bound on windows in one raw leader schedule.
pub const MAX_RAW_SCHEDULE_WINDOWS: usize = vote_observe::MAX_LEADER_SCHEDULE_WINDOWS;
/// Bound on double-vote evidence records materialised per call;
/// the exact total is always counted and reported.
pub const MAX_DOUBLE_VOTE_EVIDENCE: usize = 1_024;

pub use vote_observe::AuthShapeStatus;
pub use vote_observe::BlsGateStatus;
pub use vote_observe::CandidateAncestor;
pub use vote_observe::DoubleVoteClassification;
pub use vote_observe::FinalityDecision;
pub use vote_observe::FinalityDecisionReport;
pub use vote_observe::ForkChoiceDecisionReport;
pub use vote_observe::ForkDecisionReason;
pub use vote_observe::ForkIneligibilityReason;
pub use vote_observe::LeaderScheduleComparison;
pub use vote_observe::LeaderScheduleComparisonVerdict;
pub use vote_observe::LockoutDecision;
pub use vote_observe::LockoutDecisionReport;
pub use vote_observe::ScheduleDivergence;
pub use vote_observe::SwitchThresholdModel;
pub use vote_observe::TowerDecisionState;
pub use vote_observe::VerifiedBlsCertificate;

impl From<vote_observe::VoteObserveError> for ConsensusRuntimeError {
    fn from(error: vote_observe::VoteObserveError) -> Self {
        match error {
            vote_observe::VoteObserveError::InvalidLeaderSchedule(why) => {
                ConsensusRuntimeError::InvalidRawLeaderSchedule(why)
            }
            vote_observe::VoteObserveError::InvalidDecisionInput(why) => {
                ConsensusRuntimeError::InvalidDecisionInput(why)
            }
            vote_observe::VoteObserveError::BlsVerificationBlocked(why) => {
                ConsensusRuntimeError::BlsVerificationBlocked(why)
            }
            vote_observe::VoteObserveError::TooManyObservations { count, max } => {
                ConsensusRuntimeError::DecisionInputTooLarge { count, max }
            }
            vote_observe::VoteObserveError::InvalidForkCandidates(why) => {
                ConsensusRuntimeError::InvalidDecisionInput(why)
            }
            vote_observe::VoteObserveError::InvalidStakeList(why) => {
                ConsensusRuntimeError::InvalidDecisionInput(why)
            }
            vote_observe::VoteObserveError::ZeroTotalStake => {
                ConsensusRuntimeError::InvalidDecisionInput("total stake is zero")
            }
            _ => ConsensusRuntimeError::InvalidDecisionInput("decision core rejected input"),
        }
    }
}

/// One Alpenglow-shaped vote with its authentication shape.
/// Decision-eligible only when the caller asserts verification and
/// a non-zero proof digest identifies the proof the caller checked;
/// this module verifies nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedShapedVote {
    pub vote: AlpenglowVote,
    pub observed_at_slot: Option<u64>,
    pub auth: AuthShapeStatus,
    pub proof_digest: Option<[u8; 32]>,
}

impl AuthenticatedShapedVote {
    pub fn is_decision_eligible(&self) -> bool {
        self.vote.validate().is_ok()
            && self.auth == AuthShapeStatus::CallerAssertedVerified
            && self.proof_digest.is_some_and(|digest| digest != [0u8; 32])
    }

    fn to_observe(self) -> vote_observe::AuthenticatedShapedVote {
        vote_observe::AuthenticatedShapedVote {
            vote: vote_observe::ObservedAlpenglowVote {
                validator: self.vote.validator,
                slot: self.vote.slot,
                kind: match self.vote.kind {
                    AlpenglowVoteKind::Notarize => {
                        vote_observe::ObservedAlpenglowVoteKind::Notarize
                    }
                    AlpenglowVoteKind::Finalize => {
                        vote_observe::ObservedAlpenglowVoteKind::Finalize
                    }
                    AlpenglowVoteKind::Skip => vote_observe::ObservedAlpenglowVoteKind::Skip,
                    AlpenglowVoteKind::NotarizeFallback => {
                        vote_observe::ObservedAlpenglowVoteKind::NotarizeFallback
                    }
                    AlpenglowVoteKind::SkipFallback => {
                        vote_observe::ObservedAlpenglowVoteKind::SkipFallback
                    }
                },
                root: self.vote.root,
                observed_at_slot: self.observed_at_slot,
            },
            auth: self.auth,
            proof_digest: self.proof_digest,
        }
    }
}

/// One block proposal with claimed leader and authentication shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedShapedProposal {
    pub slot: u64,
    pub root: SimBlockRoot,
    pub parent_root: Option<SimBlockRoot>,
    pub claimed_leader: ValidatorId,
    pub auth: AuthShapeStatus,
    pub proof_digest: Option<[u8; 32]>,
}

impl AuthenticatedShapedProposal {
    pub fn is_decision_eligible(&self) -> bool {
        self.root != [0u8; 32]
            && self.auth == AuthShapeStatus::CallerAssertedVerified
            && self.proof_digest.is_some_and(|digest| digest != [0u8; 32])
    }

    fn to_observe(self) -> vote_observe::AuthenticatedShapedBlock {
        vote_observe::AuthenticatedShapedBlock {
            root: self.root,
            slot: self.slot,
            parent_root: self.parent_root,
            claimed_leader: self.claimed_leader,
            auth: self.auth,
            proof_digest: self.proof_digest,
        }
    }
}

/// One tower vote with root and authentication shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedShapedTowerVote {
    pub slot: u64,
    pub root: SimBlockRoot,
    pub confirmation_count: u32,
    pub auth: AuthShapeStatus,
    pub proof_digest: Option<[u8; 32]>,
}

impl AuthenticatedShapedTowerVote {
    pub fn is_decision_eligible(&self) -> bool {
        self.root != [0u8; 32]
            && self.auth == AuthShapeStatus::CallerAssertedVerified
            && self.proof_digest.is_some_and(|digest| digest != [0u8; 32])
    }
}

impl AuthenticatedShapedTowerVote {
    fn to_observe(self) -> vote_observe::AuthenticatedShapedTowerVote {
        vote_observe::AuthenticatedShapedTowerVote {
            slot: self.slot,
            root: self.root,
            confirmation_count: self.confirmation_count,
            auth: self.auth,
            proof_digest: self.proof_digest,
        }
    }
}

fn observe_stakes(snapshot: &StakeSnapshot) -> Vec<vote_observe::StakeEntry> {
    snapshot
        .entries()
        .iter()
        .map(|entry| vote_observe::StakeEntry {
            validator: entry.validator,
            stake: entry.stake_lamports,
        })
        .collect()
}

fn observe_provenance(
    provenance: ScheduleProvenance,
) -> vote_observe::ScheduleProvenanceObservation {
    match provenance {
        ScheduleProvenance::ImportedCanonical => {
            vote_observe::ScheduleProvenanceObservation::ImportedCanonicalShape
        }
        ScheduleProvenance::SimulationSeeded { seed } => {
            vote_observe::ScheduleProvenanceObservation::SimulationSeeded { seed }
        }
    }
}

fn observe_schedule(
    epoch: u64,
    first_slot: u64,
    slots_per_epoch: u64,
    provenance: ScheduleProvenance,
    windows: &[LeaderWindow],
) -> vote_observe::ObservedLeaderSchedule {
    vote_observe::ObservedLeaderSchedule {
        epoch,
        first_slot,
        slots_per_epoch,
        provenance: observe_provenance(provenance),
        windows: windows
            .iter()
            .map(|window| vote_observe::ObservedLeaderWindow {
                start_slot: window.start_slot,
                slot_count: window.slot_count,
                leader: window.leader,
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------
// Leader schedule comparison hardening (raw + validated schedules)
// ---------------------------------------------------------------------

/// A leader schedule as raw imported data, before shape validation.
/// Windows may be merged runs (not only canonical 4-slot windows);
/// non-canonical sizes are reported, never silently normalised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawLeaderSchedule {
    pub epoch: u64,
    pub first_slot: u64,
    pub slots_per_epoch: u64,
    pub provenance: ScheduleProvenance,
    pub windows: Vec<LeaderWindow>,
}

impl RawLeaderSchedule {
    /// Raw form of a validated schedule (exact window list kept).
    pub fn from_schedule(schedule: &LeaderSchedule) -> Self {
        Self {
            epoch: schedule.epoch(),
            first_slot: schedule.first_slot(),
            slots_per_epoch: schedule.slots_per_epoch(),
            provenance: schedule.provenance(),
            windows: schedule.windows().to_vec(),
        }
    }

    fn to_observe(&self) -> vote_observe::ObservedLeaderSchedule {
        observe_schedule(
            self.epoch,
            self.first_slot,
            self.slots_per_epoch,
            self.provenance,
            &self.windows,
        )
    }
}

/// Structural validation result for one raw leader schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawScheduleValidation {
    pub window_count: usize,
    pub noncanonical_window_count: usize,
    pub distinct_leaders: usize,
    pub label: &'static str,
}

/// Validates raw schedule shape: bounded windows, non-zero epoch,
/// no slot-range overflow, exact contiguous coverage with no gaps,
/// overlaps, zero-size windows, or reordering. Linear in the
/// bounded window count; never per-slot.
pub fn validate_raw_leader_schedule(
    schedule: &RawLeaderSchedule,
) -> Result<RawScheduleValidation, ConsensusRuntimeError> {
    let validation = vote_observe::validate_observed_leader_schedule(&schedule.to_observe())?;
    Ok(RawScheduleValidation {
        window_count: validation.window_count,
        noncanonical_window_count: validation.noncanonical_window_count,
        distinct_leaders: validation.distinct_leaders,
        label: DECISION_LABEL,
    })
}

/// Hardened comparison of two raw leader schedules: interval sweep
/// O(windows), exact mismatched-slot and divergence-run counts,
/// first divergence, provenance compared exactly (imported vs
/// simulation, or different simulation seeds, never cleanly
/// equivalent), epoch/range disagreement reported as incomparable.
/// An invalid schedule on either side is an error.
pub fn compare_raw_leader_schedules(
    a: &RawLeaderSchedule,
    b: &RawLeaderSchedule,
) -> Result<LeaderScheduleComparison, ConsensusRuntimeError> {
    Ok(vote_observe::compare_observed_leader_schedules(
        &a.to_observe(),
        &b.to_observe(),
    )?)
}

/// Hardened comparison of two validated leader schedules. Same
/// rules as [`compare_raw_leader_schedules`]; validated schedules
/// can still diverge or differ in provenance.
pub fn compare_leader_schedules(
    a: &LeaderSchedule,
    b: &LeaderSchedule,
) -> Result<LeaderScheduleComparison, ConsensusRuntimeError> {
    compare_raw_leader_schedules(
        &RawLeaderSchedule::from_schedule(a),
        &RawLeaderSchedule::from_schedule(b),
    )
}

/// Stake accounting over one raw schedule's leader assignments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderScheduleStakeAccounting {
    pub unknown_leader_slots: u64,
    pub zero_stake_leader_slots: u64,
    pub unknown_leaders: Vec<ValidatorId>,
    pub slots_per_leader: Vec<(ValidatorId, u64)>,
    pub label: &'static str,
}

/// Accounts leader assignments against the stake snapshot: slots
/// assigned to unknown or zero-stake leaders are flagged with exact
/// counts. The schedule is shape-validated first, and snapshot and
/// schedule must belong to the same epoch: stake from one epoch
/// must never validate (or condemn) another epoch's leaders.
pub fn account_leader_schedule_stake(
    snapshot: &StakeSnapshot,
    schedule: &RawLeaderSchedule,
) -> Result<LeaderScheduleStakeAccounting, ConsensusRuntimeError> {
    if snapshot.epoch() != schedule.epoch {
        return Err(ConsensusRuntimeError::EpochMismatch {
            snapshot_epoch: snapshot.epoch(),
            schedule_epoch: schedule.epoch,
        });
    }
    validate_raw_leader_schedule(schedule)?;
    let mut unknown_leader_slots: u64 = 0;
    let mut zero_stake_leader_slots: u64 = 0;
    let mut unknown_leaders: BTreeSet<ValidatorId> = BTreeSet::new();
    let mut slots_per_leader_map: BTreeMap<ValidatorId, u64> = BTreeMap::new();
    for window in &schedule.windows {
        let entry = slots_per_leader_map.entry(window.leader).or_insert(0);
        *entry = entry.saturating_add(window.slot_count);
        match snapshot.stake_of(&window.leader) {
            None => {
                unknown_leader_slots = unknown_leader_slots.saturating_add(window.slot_count);
                unknown_leaders.insert(window.leader);
            }
            Some(0) => {
                zero_stake_leader_slots = zero_stake_leader_slots.saturating_add(window.slot_count);
            }
            Some(_) => {}
        }
    }
    Ok(LeaderScheduleStakeAccounting {
        unknown_leader_slots,
        zero_stake_leader_slots,
        unknown_leaders: unknown_leaders.into_iter().collect(),
        slots_per_leader: slots_per_leader_map.into_iter().collect(),
        label: DECISION_LABEL,
    })
}

// ---------------------------------------------------------------------
// Lockout / finality / fork-choice decisions (shared core)
// ---------------------------------------------------------------------

/// Model lockout decision for one candidate fork. Fail-closed:
/// invalid or unauthenticated-shaped towers never read as
/// switchable, rooted-block conflicts never expire, exact
/// `(slot, root)` ancestry containment is required, and the
/// switch threshold is a caller-supplied model parameter, not a
/// canonical switch proof. See
/// [`vote_observe::decide_lockout_observation`] for the full rules.
pub fn decide_lockout(
    root: Option<CandidateAncestor>,
    tower_votes: &[AuthenticatedShapedTowerVote],
    candidate_ancestors: &[CandidateAncestor],
    candidate_slot: u64,
    current_slot: u64,
    switch_threshold: Option<SwitchThresholdModel>,
) -> Result<LockoutDecisionReport, ConsensusRuntimeError> {
    let observe_votes: Vec<vote_observe::AuthenticatedShapedTowerVote> =
        tower_votes.iter().map(|vote| vote.to_observe()).collect();
    Ok(vote_observe::decide_lockout_observation(
        root,
        &observe_votes,
        candidate_ancestors,
        candidate_slot,
        current_slot,
        switch_threshold,
    )?)
}

/// Model finality decision for one slot over authenticated-shaped
/// votes bound to `snapshot`. Equivocators lose all their stake,
/// conflicting certificates decide nothing, and the BLS gate in
/// the report is always blocked today. See
/// [`vote_observe::decide_finality_observation`] for the full rules.
pub fn decide_finality(
    snapshot: &StakeSnapshot,
    slot: u64,
    votes: &[AuthenticatedShapedVote],
    current_slot: u64,
) -> Result<FinalityDecisionReport, ConsensusRuntimeError> {
    if votes.len() > MAX_DECISION_VOTES {
        return Err(ConsensusRuntimeError::DecisionInputTooLarge {
            count: votes.len(),
            max: MAX_DECISION_VOTES,
        });
    }
    let observe_votes: Vec<vote_observe::AuthenticatedShapedVote> =
        votes.iter().map(|vote| vote.to_observe()).collect();
    Ok(vote_observe::decide_finality_observation(
        &observe_stakes(snapshot),
        slot,
        &observe_votes,
        current_slot,
    )?)
}

/// Model fork-choice decision over authenticated-shaped proposals
/// and votes, gated by `schedule` leader validity and optionally a
/// tower lockout state. Wrong-leader or unauthenticated blocks
/// taint descendants, equivocators lose all their votes, eligible
/// leaves rank by subtree stake then slot then root bytes, and a
/// zero-stake leader is refused. See
/// [`vote_observe::decide_fork_choice_observation`] for full rules.
#[allow(clippy::too_many_arguments)]
pub fn decide_fork_choice(
    snapshot: &StakeSnapshot,
    schedule: &LeaderSchedule,
    blocks: &[AuthenticatedShapedProposal],
    votes: &[AuthenticatedShapedVote],
    finalized_root: Option<SimBlockRoot>,
    tower: Option<&TowerDecisionState>,
    current_slot: u64,
    max_vote_age_slots: u64,
) -> Result<ForkChoiceDecisionReport, ConsensusRuntimeError> {
    // Bind stake and schedule to one epoch: stake from one epoch
    // must never weight leader validity or fork choice for a
    // schedule from another. The shared core receives stakes and
    // schedule separately and cannot check this itself.
    if snapshot.epoch() != schedule.epoch() {
        return Err(ConsensusRuntimeError::EpochMismatch {
            snapshot_epoch: snapshot.epoch(),
            schedule_epoch: schedule.epoch(),
        });
    }
    if blocks.len() > MAX_DECISION_BLOCKS {
        return Err(ConsensusRuntimeError::DecisionInputTooLarge {
            count: blocks.len(),
            max: MAX_DECISION_BLOCKS,
        });
    }
    if votes.len() > MAX_DECISION_VOTES {
        return Err(ConsensusRuntimeError::DecisionInputTooLarge {
            count: votes.len(),
            max: MAX_DECISION_VOTES,
        });
    }
    let observe_blocks: Vec<vote_observe::AuthenticatedShapedBlock> =
        blocks.iter().map(|block| block.to_observe()).collect();
    let observe_votes: Vec<vote_observe::AuthenticatedShapedVote> =
        votes.iter().map(|vote| vote.to_observe()).collect();
    let observe_schedule = observe_schedule(
        schedule.epoch(),
        schedule.first_slot(),
        schedule.slots_per_epoch(),
        schedule.provenance(),
        schedule.windows(),
    );
    Ok(vote_observe::decide_fork_choice_observation(
        &observe_stakes(snapshot),
        &observe_schedule,
        &observe_blocks,
        &observe_votes,
        finalized_root,
        tower,
        current_slot,
        max_vote_age_slots,
    )?)
}

impl ConsensusRuntime {
    /// Hardened comparison of this runtime's schedule against
    /// another validated schedule.
    pub fn compare_schedule(
        &self,
        other: &LeaderSchedule,
    ) -> Result<LeaderScheduleComparison, ConsensusRuntimeError> {
        compare_leader_schedules(&self.schedule, other)
    }

    /// Hardened comparison of this runtime's schedule against raw
    /// imported schedule data (e.g. a second RPC source). A
    /// divergent or provenance-mismatched result means the two
    /// sources must not be treated as the same schedule.
    pub fn compare_raw_schedule(
        &self,
        other: &RawLeaderSchedule,
    ) -> Result<LeaderScheduleComparison, ConsensusRuntimeError> {
        compare_raw_leader_schedules(&RawLeaderSchedule::from_schedule(&self.schedule), other)
    }

    /// Leader-assignment stake accounting for this runtime's own
    /// schedule against its own snapshot.
    pub fn schedule_stake_accounting(
        &self,
    ) -> Result<LeaderScheduleStakeAccounting, ConsensusRuntimeError> {
        account_leader_schedule_stake(
            &self.snapshot,
            &RawLeaderSchedule::from_schedule(&self.schedule),
        )
    }

    /// Model finality decision for `slot` over authenticated-shaped
    /// votes, at this runtime's current slot.
    ///
    /// Epoch- and pin-bound: `slot` must lie inside this
    /// runtime's epoch — stake from one epoch must never finalize
    /// another epoch's slot — and a decision that asserts finality
    /// (fast/slow) or a skip must not contradict a recorded
    /// model-finalized pin. A fast/slow root is returned only when
    /// it is a known proposal at `slot` compatible with every
    /// recorded pin (or when no pin is recorded); a skip decision
    /// is refused for a pinned slot, and for an earlier slot that
    /// a later pin's ancestry proves held a finalized block.
    /// Undecided/notarized-only reports are evidence only and are
    /// returned unchanged.
    pub fn decide_finality_at(
        &self,
        slot: u64,
        votes: &[AuthenticatedShapedVote],
    ) -> Result<FinalityDecisionReport, ConsensusRuntimeError> {
        if slot < self.schedule.first_slot() || slot > self.last_slot() {
            return Err(ConsensusRuntimeError::InvalidDecisionInput(
                "finality slot outside runtime epoch",
            ));
        }
        let report = decide_finality(&self.snapshot, slot, votes, self.current_slot)?;
        let conflicts_pin = match report.decision {
            FinalityDecision::FastFinalizedModel { root }
            | FinalityDecision::SlowFinalizedModel { root } => {
                !self.model_finalized.is_empty()
                    && (self.proposals_by_root.get(&root) != Some(&slot)
                        || !self.compatible_with_recorded_finality(slot, root))
            }
            FinalityDecision::SkipDecidedModel => {
                self.model_finalized.contains_key(&slot)
                    || self.model_finalized.iter().any(|(pin_slot, pin_root)| {
                        *pin_slot > slot
                            && self
                                .root_chain(*pin_root)
                                .iter()
                                .any(|ancestor| self.proposals_by_root.get(ancestor) == Some(&slot))
                    })
            }
            _ => false,
        };
        if conflicts_pin {
            return Err(ConsensusRuntimeError::InvalidDecisionInput(
                "finality decision conflicts with recorded model finality",
            ));
        }
        Ok(report)
    }

    /// Model fork-choice decision bound to this runtime's snapshot,
    /// schedule, current slot, and vote-age config.
    ///
    /// Pin-bound, exactly like
    /// [`Self::fork_choice_heaviest_subtree`]: recorded model
    /// finality always constrains the choice. With no supplied
    /// `finalized_root` the latest recorded pin is used (so the
    /// pin block must be among `blocks`, proving ancestry, or the
    /// decision fails closed); a supplied descendant-or-self of
    /// the pin in the supplied blocks is honoured, a supplied
    /// ancestor of the pin is tightened to the pin, and a supplied
    /// root on a competing branch — or one whose ancestry to the
    /// pin the supplied blocks do not prove — is refused rather
    /// than silently preferred over the pin.
    pub fn decide_fork_choice_decision(
        &self,
        blocks: &[AuthenticatedShapedProposal],
        votes: &[AuthenticatedShapedVote],
        finalized_root: Option<SimBlockRoot>,
        tower: Option<&TowerDecisionState>,
    ) -> Result<ForkChoiceDecisionReport, ConsensusRuntimeError> {
        let effective_finalized_root = match self.model_finalized.iter().next_back() {
            None => finalized_root,
            Some((pin_slot, pin_root)) => {
                let (pin_slot, pin_root) = (*pin_slot, *pin_root);
                // The pin block, when supplied, must be the block
                // that was pinned: same root at a different slot
                // is a different block claim.
                if blocks
                    .iter()
                    .any(|block| block.root == pin_root && block.slot != pin_slot)
                {
                    return Err(ConsensusRuntimeError::InvalidDecisionInput(
                        "finalized pin block slot does not match recorded pin",
                    ));
                }
                // Ancestry in the supplied blocks only: parent
                // pointers are caller-asserted, so the walk is
                // bounded and cycle-safe, and unproven ancestry
                // fails closed below.
                let ancestry_contains = |tip: SimBlockRoot, wanted: SimBlockRoot| {
                    let mut cursor = Some(tip);
                    let mut visited: BTreeSet<SimBlockRoot> = BTreeSet::new();
                    while let Some(root) = cursor {
                        if root == wanted {
                            return true;
                        }
                        if !visited.insert(root) || visited.len() > blocks.len() {
                            return false;
                        }
                        cursor = blocks
                            .iter()
                            .find(|block| block.root == root)
                            .and_then(|block| block.parent_root);
                    }
                    false
                };
                match finalized_root {
                    None => Some(pin_root),
                    Some(root) if ancestry_contains(root, pin_root) => Some(root),
                    Some(root) if ancestry_contains(pin_root, root) => Some(pin_root),
                    Some(_) => {
                        return Err(ConsensusRuntimeError::InvalidDecisionInput(
                            "finalized_root conflicts with recorded model finality",
                        ));
                    }
                }
            }
        };
        decide_fork_choice(
            &self.snapshot,
            &self.schedule,
            blocks,
            votes,
            effective_finalized_root,
            tower,
            self.current_slot,
            self.config.max_vote_age_slots.unwrap_or(u64::MAX),
        )
    }
}

// ---------------------------------------------------------------------
// Double-vote / equivocation classification and detection
// ---------------------------------------------------------------------

/// Deterministic representative ordering for double-vote
/// evidence: round-1 kinds before round-2 kinds, so the
/// materialised records are a function of the vote set, not of
/// arrival order.
fn vote_kind_rank(kind: AlpenglowVoteKind) -> u8 {
    match kind {
        AlpenglowVoteKind::Notarize => 0,
        AlpenglowVoteKind::Skip => 1,
        AlpenglowVoteKind::Finalize => 2,
        AlpenglowVoteKind::NotarizeFallback => 3,
        AlpenglowVoteKind::SkipFallback => 4,
    }
}

fn is_fallback_kind(kind: AlpenglowVoteKind) -> bool {
    matches!(
        kind,
        AlpenglowVoteKind::NotarizeFallback | AlpenglowVoteKind::SkipFallback
    )
}

/// Classifies one pair of authenticated-shaped votes.
/// Unauthenticated-shaped inputs classify first, so forged inputs
/// cannot manufacture evidence. Fallback transitions are legitimate
/// model moves whose safe-to-notar/safe-to-skip preconditions are
/// not modelled: "not a model conflict", never "canonically valid".
pub fn classify_vote_pair(
    a: &AuthenticatedShapedVote,
    b: &AuthenticatedShapedVote,
) -> DoubleVoteClassification {
    if !a.is_decision_eligible() || !b.is_decision_eligible() {
        return DoubleVoteClassification::UnauthenticatedShape;
    }
    let (a, b) = (&a.vote, &b.vote);
    if a.validator != b.validator || a.slot != b.slot {
        return DoubleVoteClassification::DifferentValidatorOrSlot;
    }
    if a.kind == b.kind && a.root == b.root {
        return DoubleVoteClassification::ExactDuplicate;
    }
    match alpenglow_equivocation(a, b) {
        Some(VoteConflictKind::ConflictingRoots) => DoubleVoteClassification::ConflictingRoots,
        Some(VoteConflictKind::RootVoteAndSkipSameSlot) => {
            DoubleVoteClassification::RootVoteAndSkipSameSlot
        }
        None => {
            if is_fallback_kind(a.kind) || is_fallback_kind(b.kind) {
                if a.root.is_some() && a.root == b.root {
                    DoubleVoteClassification::LegitimateProgression
                } else {
                    DoubleVoteClassification::FallbackTransition
                }
            } else {
                DoubleVoteClassification::LegitimateProgression
            }
        }
    }
}

/// One double-vote evidence record over authenticated-shaped
/// inputs. Caller assertion is not verification: this is not
/// slashing evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoubleVoteEvidence {
    pub validator: ValidatorId,
    pub slot: u64,
    pub conflict: VoteConflictKind,
    pub first: AlpenglowVote,
    pub second: AlpenglowVote,
    pub stake_lamports: Option<u64>,
    pub label: &'static str,
}

/// Double-vote detection report: bounded sample, exact total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoubleVoteReport {
    pub records: Vec<DoubleVoteEvidence>,
    /// Exact deduplicated conflict-record total, including any
    /// omitted from the bounded sample.
    pub total_records: u64,
    pub truncated: bool,
    pub equivocating_validators: Vec<ValidatorId>,
    pub unauthenticated_votes_excluded: usize,
    pub invalid_shape_votes_excluded: usize,
    pub duplicate_votes_ignored: usize,
    pub label: &'static str,
}

/// Detects double votes among decision-eligible votes only.
/// When a stake snapshot is supplied, votes from validators
/// absent from that snapshot are excluded as unauthenticated for
/// that epoch: an unknown identity must not manufacture
/// equivocation evidence or an equivocating-validator entry
/// against a snapshot it is not part of. (With no snapshot there
/// is no membership set to check against, and records carry no
/// stake.) Exact duplicates are ignored; the exact total is counted
/// combinatorially per `(validator, slot)` group
/// (`C(distinct roots, 2)` plus one root-vs-skip record per
/// distinct non-fallback root when a non-fallback skip exists),
/// never by enumerating pairs, and at most
/// [`MAX_DOUBLE_VOTE_EVIDENCE`] records are materialised.
/// Materialised records are permutation-deterministic: permuting
/// the same vote set does not change the evidence.
pub fn detect_double_votes(
    votes: &[AuthenticatedShapedVote],
    snapshot: Option<&StakeSnapshot>,
) -> Result<DoubleVoteReport, ConsensusRuntimeError> {
    if votes.len() > MAX_DECISION_VOTES {
        return Err(ConsensusRuntimeError::DecisionInputTooLarge {
            count: votes.len(),
            max: MAX_DECISION_VOTES,
        });
    }
    let mut unauthenticated_votes_excluded = 0usize;
    let mut invalid_shape_votes_excluded = 0usize;
    let mut duplicate_votes_ignored = 0usize;
    #[derive(Default)]
    struct Group {
        representative_by_root: BTreeMap<SimBlockRoot, AlpenglowVote>,
        representative_nonfallback_by_root: BTreeMap<SimBlockRoot, AlpenglowVote>,
        nonfallback_skip: Option<AlpenglowVote>,
    }
    let mut groups: BTreeMap<(ValidatorId, u64), Group> = BTreeMap::new();
    let mut seen: BTreeSet<(ValidatorId, u64, AlpenglowVoteKind, Option<SimBlockRoot>)> =
        BTreeSet::new();
    for shaped in votes {
        if shaped.vote.validate().is_err() {
            invalid_shape_votes_excluded += 1;
            continue;
        }
        if !shaped.is_decision_eligible()
            || snapshot.is_some_and(|snap| snap.stake_of(&shaped.vote.validator).is_none())
        {
            unauthenticated_votes_excluded += 1;
            continue;
        }
        let vote = shaped.vote;
        if !seen.insert((vote.validator, vote.slot, vote.kind, vote.root)) {
            duplicate_votes_ignored += 1;
            continue;
        }
        let group = groups.entry((vote.validator, vote.slot)).or_default();
        // Keep the lowest-rank vote per root as representative,
        // independent of arrival order.
        fn keep_representative(
            map: &mut BTreeMap<SimBlockRoot, AlpenglowVote>,
            root: SimBlockRoot,
            vote: AlpenglowVote,
        ) {
            match map.get(&root) {
                Some(existing) if vote_kind_rank(existing.kind) <= vote_kind_rank(vote.kind) => {}
                _ => {
                    map.insert(root, vote);
                }
            }
        }
        match vote.root {
            Some(root) => {
                keep_representative(&mut group.representative_by_root, root, vote);
                if !is_fallback_kind(vote.kind) {
                    keep_representative(&mut group.representative_nonfallback_by_root, root, vote);
                }
            }
            None => {
                if !is_fallback_kind(vote.kind) && group.nonfallback_skip.is_none() {
                    group.nonfallback_skip = Some(vote);
                }
            }
        }
    }
    let mut total_records: u64 = 0;
    let mut records: Vec<DoubleVoteEvidence> = Vec::new();
    let mut equivocating: BTreeSet<ValidatorId> = BTreeSet::new();
    for ((validator, slot), group) in &groups {
        let distinct_roots = group.representative_by_root.len() as u64;
        let group_total = distinct_roots * distinct_roots.saturating_sub(1) / 2
            + if group.nonfallback_skip.is_some() {
                group.representative_nonfallback_by_root.len() as u64
            } else {
                0
            };
        total_records = total_records.saturating_add(group_total);
        if group_total > 0 {
            equivocating.insert(*validator);
        }
        if records.len() >= MAX_DOUBLE_VOTE_EVIDENCE {
            continue;
        }
        let stake_lamports = snapshot.and_then(|snap| snap.stake_of(validator));
        macro_rules! push_evidence {
            ($conflict:expr, $first:expr, $second:expr) => {
                if records.len() < MAX_DOUBLE_VOTE_EVIDENCE {
                    records.push(DoubleVoteEvidence {
                        validator: *validator,
                        slot: *slot,
                        conflict: $conflict,
                        first: $first,
                        second: $second,
                        stake_lamports,
                        label: DECISION_LABEL,
                    });
                }
            };
        }
        if let Some(skip_vote) = group.nonfallback_skip {
            for root_vote in group.representative_nonfallback_by_root.values() {
                let (first, second) =
                    if vote_kind_rank(root_vote.kind) <= vote_kind_rank(skip_vote.kind) {
                        (*root_vote, skip_vote)
                    } else {
                        (skip_vote, *root_vote)
                    };
                push_evidence!(VoteConflictKind::RootVoteAndSkipSameSlot, first, second);
            }
        }
        // BTreeMap values are root-ordered: pairs are generated in
        // deterministic root order regardless of arrival order.
        let representatives: Vec<&AlpenglowVote> = group.representative_by_root.values().collect();
        'pairs: for (pos_a, a) in representatives.iter().enumerate() {
            for b in representatives.iter().skip(pos_a + 1) {
                if records.len() >= MAX_DOUBLE_VOTE_EVIDENCE {
                    break 'pairs;
                }
                push_evidence!(VoteConflictKind::ConflictingRoots, **a, **b);
            }
        }
    }
    let conflict_rank = |conflict: VoteConflictKind| match conflict {
        VoteConflictKind::ConflictingRoots => 0u8,
        VoteConflictKind::RootVoteAndSkipSameSlot => 1u8,
    };
    records.sort_by(|a, b| {
        a.validator
            .cmp(&b.validator)
            .then_with(|| a.slot.cmp(&b.slot))
            .then_with(|| conflict_rank(a.conflict).cmp(&conflict_rank(b.conflict)))
            .then_with(|| a.first.root.cmp(&b.first.root))
            .then_with(|| a.second.root.cmp(&b.second.root))
            .then_with(|| vote_kind_rank(a.first.kind).cmp(&vote_kind_rank(b.first.kind)))
            .then_with(|| vote_kind_rank(a.second.kind).cmp(&vote_kind_rank(b.second.kind)))
    });
    Ok(DoubleVoteReport {
        truncated: total_records > records.len() as u64,
        records,
        total_records,
        equivocating_validators: equivocating.into_iter().collect(),
        unauthenticated_votes_excluded,
        invalid_shape_votes_excluded,
        duplicate_votes_ignored,
        label: DECISION_LABEL,
    })
}

// ---------------------------------------------------------------------
// BLS gate: honestly blocked on an established library
// ---------------------------------------------------------------------

/// Current BLS gate status: always blocked in this tree. Criteria
/// for unblocking: [`vote_observe::BLS_GATE_CRITERIA`].
pub fn bls_gate_status() -> BlsGateStatus {
    vote_observe::bls_gate_status()
}

/// Shape of one BLS certificate as observed. Carrying these fields
/// proves nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlsCertificateShape {
    pub slot: u64,
    pub root: Option<SimBlockRoot>,
    pub kind: AlpenglowCertificateKind,
    pub signer_count: u32,
    pub signer_bitmap: Vec<u8>,
    pub aggregate_signature: Vec<u8>,
}

/// Gate for BLS certificate verification. Shape errors are reported
/// distinctly; a perfectly shaped certificate is still
/// [`ConsensusRuntimeError::BlsVerificationBlocked`], because no
/// established BLS12-381 library is integrated and hand-rolling BLS
/// would break no-custom-crypto. Never returns `Ok` in this tree;
/// threshold arithmetic must never be presented as verification.
pub fn require_bls_certificate_verification(
    certificate: &BlsCertificateShape,
) -> Result<VerifiedBlsCertificate, ConsensusRuntimeError> {
    // Internal shape consistency first, so an inconsistent shape
    // is a shape error and never reads as "would verify if only
    // the library existed": the signer bitmap's popcount must be
    // the claimed signer count, and an all-zero root is a
    // sentinel, not a block root. No canonical encoding, length,
    // or subgroup property is claimed or checked here.
    // Oversized bitmaps are the core gate's shape error; do not
    // scan an unbounded bitmap here first.
    let bitmap_signers: u32 =
        if certificate.signer_bitmap.len() <= vote_observe::MAX_BLS_SIGNER_BITMAP_BYTES {
            certificate
                .signer_bitmap
                .iter()
                .map(|byte| byte.count_ones())
                .sum()
        } else {
            certificate.signer_count
        };
    if bitmap_signers != certificate.signer_count {
        return Err(ConsensusRuntimeError::InvalidDecisionInput(
            "BLS signer_count does not match signer bitmap popcount",
        ));
    }
    if certificate.root == Some([0u8; 32]) {
        return Err(ConsensusRuntimeError::InvalidDecisionInput(
            "BLS certificate root is all-zero sentinel",
        ));
    }
    let observe_shape = vote_observe::BlsCertificateShape {
        slot: certificate.slot,
        root: certificate.root,
        kind: match certificate.kind {
            AlpenglowCertificateKind::Notarization => {
                vote_observe::ObservedCertificateKind::Notarization
            }
            AlpenglowCertificateKind::Skip => vote_observe::ObservedCertificateKind::Skip,
            AlpenglowCertificateKind::Finalization => {
                vote_observe::ObservedCertificateKind::Finalization
            }
            AlpenglowCertificateKind::FastFinalization => {
                vote_observe::ObservedCertificateKind::FastFinalization
            }
            AlpenglowCertificateKind::NotarFallback => {
                vote_observe::ObservedCertificateKind::NotarFallback
            }
        },
        signer_count: certificate.signer_count,
        signer_bitmap: certificate.signer_bitmap.clone(),
        aggregate_signature: certificate.aggregate_signature.clone(),
    };
    Ok(vote_observe::require_bls_certificate_verification(
        &observe_shape,
    )?)
}

// ---------------------------------------------------------------------
// Live consensus observation (observe-only, unauthenticated RPC shape)
// ---------------------------------------------------------------------
//
// Stateful live observation bound to this runtime's stake snapshot
// and leader schedule, delegating the consistency state machine to
// [`vote_observe::LiveClusterObserver`] so live and decision
// semantics cannot diverge. Live data is unauthenticated: it is
// never upgraded to caller-asserted-verified decision input, no
// vote is cast or signed, and the fork ranking is a labelled model
// over observations, not a chosen fork. Blockers:
// [`vote_observe::LIVE_OBSERVATION_BLOCKERS`].

/// Label attached to every live-observation report.
pub const LIVE_LABEL: &str = vote_observe::LIVE_OBSERVATION_LABEL;

pub use vote_observe::LiveAnomaly;
pub use vote_observe::LiveBlockObservation;
pub use vote_observe::LiveClusterSnapshot;
pub use vote_observe::LiveFinalityAccounting;
pub use vote_observe::LiveForkChoiceReport;
pub use vote_observe::LiveForkIneligibility;
pub use vote_observe::LiveForkLeaf;
pub use vote_observe::LiveForkReason;
pub use vote_observe::LiveHaltReason;
pub use vote_observe::LiveIngestReport;
pub use vote_observe::LiveLiveness;
pub use vote_observe::LiveObserverConfig;
pub use vote_observe::LiveSkippedSlotsReport;
pub use vote_observe::LiveSourceComparison;
pub use vote_observe::LiveSourceComparisonVerdict;
pub use vote_observe::LiveVoteAccountObservation;

/// Cross-checks of one live snapshot against the bound runtime
/// snapshot/schedule, plus the observer's ingest report. A
/// mismatch means the live source and the runtime's epoch data
/// disagree; neither side is silently preferred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveRuntimeIngestReport {
    pub ingest: LiveIngestReport,
    /// `Some(true/false)` when the snapshot carried a schedule for
    /// the bound epoch; `None` when there was nothing to compare.
    pub schedule_matches_runtime: Option<bool>,
    /// `Some(true/false)` when the snapshot carried vote accounts
    /// for the bound epoch and every validator/stake was compared
    /// against the bound snapshot; `None` otherwise.
    pub stake_matches_runtime: Option<bool>,
    /// Live vote-account validators absent from the bound snapshot
    /// (bound epoch only; 0 when not compared).
    pub unknown_live_validators: usize,
    pub label: &'static str,
}

/// Live consensus observer bound to one runtime epoch's stake
/// snapshot and leader schedule. Observe-only: see section header.
pub struct LiveConsensusObserver {
    inner: vote_observe::LiveClusterObserver,
    bound_snapshot: StakeSnapshot,
    bound_schedule: LeaderSchedule,
}

impl LiveConsensusObserver {
    /// Binds a live observer to `runtime`'s snapshot/schedule and
    /// pins the runtime schedule as the first schedule for its
    /// epoch, so a divergent live schedule for that epoch is
    /// flagged and never adopted over it. Snapshots for later
    /// epochs are still observed (their schedules pin normally);
    /// runtime cross-checks simply stop applying.
    pub fn from_runtime(
        runtime: &ConsensusRuntime,
        source_tag: u64,
        config: LiveObserverConfig,
    ) -> Result<Self, ConsensusRuntimeError> {
        let mut inner = vote_observe::LiveClusterObserver::new(source_tag, config)?;
        let schedule = observe_schedule(
            runtime.schedule.epoch(),
            runtime.schedule.first_slot(),
            runtime.schedule.slots_per_epoch(),
            runtime.schedule.provenance(),
            runtime.schedule.windows(),
        );
        inner.seed_pinned_schedule(schedule)?;
        Ok(Self {
            inner,
            bound_snapshot: runtime.snapshot.clone(),
            bound_schedule: runtime.schedule.clone(),
        })
    }

    pub fn bound_epoch(&self) -> u64 {
        self.bound_snapshot.epoch()
    }

    pub fn halted(&self) -> Option<LiveHaltReason> {
        self.inner.halted()
    }

    pub fn finalized_pin(&self) -> Option<(u64, SimBlockRoot)> {
        self.inner.finalized_pin()
    }

    pub fn processed_slot(&self) -> Option<u64> {
        self.inner.processed_slot()
    }

    /// Scheduled leader for `slot` from pinned schedules.
    /// Presumed producer, never verified.
    pub fn scheduled_leader_at(&self, slot: u64) -> Option<ValidatorId> {
        self.inner.scheduled_leader_at(slot)
    }

    pub fn finality(&self) -> Option<LiveFinalityAccounting> {
        self.inner.finality_accounting()
    }

    /// Model fork ranking over live observations. Observe-only:
    /// `observed_leader_root` is not a chosen fork.
    pub fn fork_choice(&self) -> LiveForkChoiceReport {
        self.inner.fork_choice()
    }

    pub fn skipped_slots(&self, coverage_from_slot: u64) -> Option<LiveSkippedSlotsReport> {
        self.inner.skipped_slots(coverage_from_slot)
    }

    pub fn upcoming_leader_windows(
        &self,
        max_windows: usize,
    ) -> Vec<vote_observe::ObservedLeaderWindow> {
        self.inner.upcoming_leader_windows(max_windows)
    }

    /// Ingests one live snapshot, cross-checking any schedule /
    /// vote accounts for the bound epoch against the runtime's
    /// snapshot and schedule before delegating to the observer.
    pub fn ingest(
        &mut self,
        snapshot: &LiveClusterSnapshot,
    ) -> Result<LiveRuntimeIngestReport, ConsensusRuntimeError> {
        let bound = snapshot.epoch == self.bound_epoch();
        let schedule_matches_runtime = if bound {
            snapshot.schedule.as_ref().and_then(|schedule| {
                if schedule.epoch != self.bound_epoch() {
                    return None;
                }
                let raw = RawLeaderSchedule {
                    epoch: schedule.epoch,
                    first_slot: schedule.first_slot,
                    slots_per_epoch: schedule.slots_per_epoch,
                    provenance: match schedule.provenance {
                        vote_observe::ScheduleProvenanceObservation::ImportedCanonicalShape => {
                            ScheduleProvenance::ImportedCanonical
                        }
                        vote_observe::ScheduleProvenanceObservation::SimulationSeeded { seed } => {
                            ScheduleProvenance::SimulationSeeded { seed }
                        }
                        vote_observe::ScheduleProvenanceObservation::Unknown => {
                            return Some(false);
                        }
                    },
                    windows: schedule
                        .windows
                        .iter()
                        .map(|window| LeaderWindow {
                            start_slot: window.start_slot,
                            slot_count: window.slot_count,
                            leader: window.leader,
                        })
                        .collect(),
                };
                match compare_raw_leader_schedules(
                    &RawLeaderSchedule::from_schedule(&self.bound_schedule),
                    &raw,
                ) {
                    Ok(comparison) => Some(
                        comparison.mismatched_slots == 0
                            && comparison.provenance_matches
                            && comparison.verdict != LeaderScheduleComparisonVerdict::Incomparable,
                    ),
                    Err(_) => Some(false),
                }
            })
        } else {
            None
        };
        let (stake_matches_runtime, unknown_live_validators) = if bound {
            match &snapshot.vote_accounts {
                Some(accounts) => {
                    let mut unknown = 0usize;
                    let mut matches = accounts.len() == self.bound_snapshot.entries().len();
                    let mut seen: BTreeSet<ValidatorId> = BTreeSet::new();
                    for account in accounts {
                        if !seen.insert(account.validator) {
                            matches = false;
                        }
                        match self.bound_snapshot.stake_of(&account.validator) {
                            Some(stake) => {
                                if stake != account.activated_stake {
                                    matches = false;
                                }
                            }
                            None => {
                                unknown += 1;
                                matches = false;
                            }
                        }
                    }
                    (Some(matches), unknown)
                }
                None => (None, 0),
            }
        } else {
            (None, 0)
        };
        let ingest = self.inner.ingest(snapshot)?;
        Ok(LiveRuntimeIngestReport {
            ingest,
            schedule_matches_runtime,
            stake_matches_runtime,
            unknown_live_validators,
            label: LIVE_LABEL,
        })
    }
}

/// Converts an authenticated-shaped proposal into a live block
/// observation. The authentication assertion is **dropped**, not
/// transferred: live observation treats the block as
/// unauthenticated RPC-shaped data, so this conversion can only
/// ever downgrade trust, never upgrade it.
pub fn live_block_from_proposal(proposal: &AuthenticatedShapedProposal) -> LiveBlockObservation {
    LiveBlockObservation {
        slot: proposal.slot,
        root: proposal.root,
        parent_slot: None,
        parent_root: proposal.parent_root,
        claimed_leader: Some(proposal.claimed_leader),
    }
}

/// Compares two live snapshots from different sources. Agreement
/// is not truth; finalized conflict dominates. Observe-only.
pub fn compare_live_sources(
    a: &LiveClusterSnapshot,
    b: &LiveClusterSnapshot,
) -> Result<LiveSourceComparison, ConsensusRuntimeError> {
    Ok(vote_observe::compare_live_snapshots(a, b)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus_model::{
        LeaderWindow, ScheduleProvenance, StakeEntry, sim_validator, simulate_leader_schedule,
    };

    const EPOCH: u64 = 7;
    const FIRST_SLOT: u64 = 1_000;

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

    /// Explicit imported-shape schedule: windows of 4 slots led by
    /// `leaders` in order, starting at FIRST_SLOT.
    fn schedule(leaders: &[u64]) -> LeaderSchedule {
        let windows = leaders
            .iter()
            .enumerate()
            .map(|(i, leader)| LeaderWindow {
                start_slot: FIRST_SLOT + (i as u64) * 4,
                slot_count: 4,
                leader: sim_validator(*leader),
            })
            .collect();
        LeaderSchedule::new(
            EPOCH,
            FIRST_SLOT,
            (leaders.len() as u64) * 4,
            ScheduleProvenance::ImportedCanonical,
            windows,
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

    fn vote(validator: u64, slot: u64, root: SimBlockRoot, round: u8) -> SimVote {
        SimVote {
            validator: sim_validator(validator),
            slot,
            root,
            round,
            for_block: true,
        }
    }

    #[test]
    fn leader_rotation_sequence_is_deterministic() {
        // Windows: v1, v2, v1, v3 — 16 slots from FIRST_SLOT.
        let mut rt = runtime(&[40, 30, 30], &[1, 2, 1, 3]);
        assert_eq!(rt.label(), SIMULATION_LABEL);
        assert_eq!(rt.current_slot(), FIRST_SLOT);
        assert_eq!(rt.current_leader(), sim_validator(1));

        let sequence = rt.leader_sequence(FIRST_SLOT, FIRST_SLOT + 15);
        let leaders: Vec<ValidatorId> = sequence.iter().map(|(_, leader)| *leader).collect();
        let expected: Vec<ValidatorId> = [1u64, 2, 1, 3]
            .iter()
            .flat_map(|leader| std::iter::repeat_n(sim_validator(*leader), 4))
            .collect();
        assert_eq!(leaders, expected);
        assert_eq!(sequence[0].0, FIRST_SLOT);
        assert_eq!(sequence[15].0, FIRST_SLOT + 15);
        // Clipped outside the epoch.
        assert!(rt.leader_sequence(0, FIRST_SLOT - 1).is_empty());
        assert_eq!(rt.leader_at(FIRST_SLOT + 16), None);

        // Walking slot by slot reproduces the same sequence, with
        // leader changes exactly at window boundaries.
        let mut walked = vec![rt.current_leader()];
        let mut changes = Vec::new();
        for _ in 0..15 {
            let advance = rt.advance_slot().unwrap();
            assert_eq!(advance.label, SIMULATION_LABEL);
            if advance.leader_changed {
                changes.push(advance.current_slot);
            }
            walked.push(advance.current_leader);
        }
        assert_eq!(walked, expected);
        assert_eq!(
            changes,
            vec![FIRST_SLOT + 4, FIRST_SLOT + 8, FIRST_SLOT + 12]
        );
        // Epoch exhausted: error, state unchanged.
        assert_eq!(rt.current_slot(), FIRST_SLOT + 15);
        assert_eq!(
            rt.advance_slot().unwrap_err(),
            ConsensusRuntimeError::EpochExhausted {
                last_slot: FIRST_SLOT + 15
            }
        );
        assert_eq!(rt.current_slot(), FIRST_SLOT + 15);
    }

    #[test]
    fn simulated_schedule_runtime_is_labelled_simulation() {
        let snap = snapshot(&[50, 50]);
        let sched = simulate_leader_schedule(&snap, FIRST_SLOT, 40, 42).unwrap();
        let rt = ConsensusRuntime::new(snap, sched, ConsensusRuntimeConfig::default()).unwrap();
        assert_eq!(rt.label(), SIMULATION_LABEL);
        assert!(rt.schedule_label().contains("simulation only"));
        assert_eq!(rt.leader_rotation().len(), 10);
    }

    #[test]
    fn finality_reached_at_threshold() {
        // Exactly 80% of stake in round 1: fast threshold met.
        let mut rt = runtime(&[80, 20], &[1, 2]);
        let root = sim_root(1);
        let proposal = rt.propose_block(sim_validator(1), root, None).unwrap();
        assert_eq!(proposal.leader, sim_validator(1));
        assert_eq!(proposal.label, SIMULATION_LABEL);

        let receipt = rt.cast_vote(vote(1, FIRST_SLOT, root, 1)).unwrap();
        assert_eq!(receipt.outcome, VoteOutcome::Counted);
        assert_eq!(
            receipt.finality_after,
            Some(FinalityThresholdOutcome::FastThresholdMet)
        );
        assert!(receipt.newly_model_finalized);
        assert_eq!(receipt.label, SIMULATION_LABEL);

        let report = rt.finality(FIRST_SLOT, root).unwrap();
        assert!(report.model_finalized);
        assert_eq!(report.tally.round1_for_stake(), 80);
        assert_eq!(report.tally.total_stake(), 100);
        assert_eq!(rt.model_finalized_root(FIRST_SLOT), Some(root));
        assert_eq!(rt.liveness().last_model_finalized_slot, Some(FIRST_SLOT));
    }

    #[test]
    fn below_threshold_not_finalized_until_second_round() {
        // 70% in round 1 alone: below the 80% fast threshold and no
        // round 2 yet, so not model-finalized.
        let mut rt = runtime(&[70, 30], &[1, 2]);
        let root = sim_root(2);
        rt.propose_block(sim_validator(1), root, None).unwrap();

        let receipt = rt.cast_vote(vote(1, FIRST_SLOT, root, 1)).unwrap();
        assert_eq!(
            receipt.finality_after,
            Some(FinalityThresholdOutcome::ThresholdNotMet)
        );
        assert!(!receipt.newly_model_finalized);
        assert_eq!(rt.model_finalized_root(FIRST_SLOT), None);
        assert!(!rt.finality(FIRST_SLOT, root).unwrap().model_finalized);

        // 70% again in round 2: ≥60% in each round, threshold met.
        let receipt = rt.cast_vote(vote(1, FIRST_SLOT, root, 2)).unwrap();
        assert_eq!(
            receipt.finality_after,
            Some(FinalityThresholdOutcome::TwoRoundThresholdMet)
        );
        assert!(receipt.newly_model_finalized);
        assert_eq!(rt.model_finalized_root(FIRST_SLOT), Some(root));

        // 59% can never meet either threshold on its own.
        let mut rt = runtime(&[59, 41], &[1, 2]);
        rt.propose_block(sim_validator(1), root, None).unwrap();
        rt.cast_vote(vote(1, FIRST_SLOT, root, 1)).unwrap();
        let receipt = rt.cast_vote(vote(1, FIRST_SLOT, root, 2)).unwrap();
        assert_eq!(
            receipt.finality_after,
            Some(FinalityThresholdOutcome::ThresholdNotMet)
        );
        assert_eq!(rt.model_finalized_root(FIRST_SLOT), None);
    }

    #[test]
    fn double_vote_flagged_and_not_counted() {
        let mut rt = runtime(&[50, 50], &[1, 2]);
        let root_a = sim_root(10);
        let root_b = sim_root(11);
        rt.propose_block(sim_validator(1), root_a, None).unwrap();
        rt.propose_block(sim_validator(1), root_b, None).unwrap();

        let first = rt.cast_vote(vote(1, FIRST_SLOT, root_a, 1)).unwrap();
        assert_eq!(first.outcome, VoteOutcome::Counted);

        // Exact repeat: duplicate, ignored, stake not double-counted.
        let dup = rt.cast_vote(vote(1, FIRST_SLOT, root_a, 1)).unwrap();
        assert_eq!(dup.outcome, VoteOutcome::DuplicateIgnored);
        assert_eq!(rt.tally(FIRST_SLOT, root_a).unwrap().round1_for_stake(), 50);
        assert!(rt.equivocations().is_empty());

        // Supporting a second root in the same slot+round:
        // equivocation, flagged with evidence, not counted.
        let conflict = rt.cast_vote(vote(1, FIRST_SLOT, root_b, 1)).unwrap();
        match conflict.outcome {
            VoteOutcome::EquivocationFlagged(evidence) => {
                assert_eq!(evidence.validator, sim_validator(1));
                assert_eq!(evidence.slot, FIRST_SLOT);
                assert_eq!(evidence.round, 1);
                assert_eq!(evidence.first_root, root_a);
                assert_eq!(evidence.conflicting_root, root_b);
                assert_eq!(evidence.label, SIMULATION_LABEL);
            }
            other => panic!("expected equivocation, got {other:?}"),
        }
        assert_eq!(rt.equivocations().len(), 1);
        assert_eq!(rt.tally(FIRST_SLOT, root_b).unwrap().round1_for_stake(), 0);

        // Flipping stance on the same root is also flagged.
        let flip = rt
            .cast_vote(SimVote {
                for_block: false,
                ..vote(1, FIRST_SLOT, root_a, 1)
            })
            .unwrap();
        assert!(matches!(flip.outcome, VoteOutcome::EquivocationFlagged(_)));
        // Evidence recorded once per equivocator/slot.
        assert_eq!(rt.equivocations().len(), 1);
        // First vote's stake was removed too.
        assert_eq!(rt.tally(FIRST_SLOT, root_a).unwrap().round1_for_stake(), 0);

        // A different round supporting another root is
        // still equivocation, never counted.
        let round2 = rt.cast_vote(vote(1, FIRST_SLOT, root_b, 2)).unwrap();
        assert!(matches!(
            round2.outcome,
            VoteOutcome::EquivocationFlagged(_)
        ));
    }

    #[test]
    fn fork_choice_deterministic_tie_break() {
        // Equal supporting stake on both roots: lexicographically
        // smallest root wins, regardless of proposal/vote order.
        let root_small = sim_root(20);
        let root_large = sim_root(21);
        assert!(root_small < root_large);

        let mut rt1 = runtime(&[50, 50], &[1, 2]);
        rt1.propose_block(sim_validator(1), root_large, None)
            .unwrap();
        rt1.propose_block(sim_validator(1), root_small, None)
            .unwrap();
        rt1.cast_vote(vote(1, FIRST_SLOT, root_large, 1)).unwrap();
        rt1.cast_vote(vote(2, FIRST_SLOT, root_small, 1)).unwrap();

        let mut rt2 = runtime(&[50, 50], &[1, 2]);
        rt2.propose_block(sim_validator(1), root_small, None)
            .unwrap();
        rt2.propose_block(sim_validator(1), root_large, None)
            .unwrap();
        rt2.cast_vote(vote(2, FIRST_SLOT, root_small, 1)).unwrap();
        rt2.cast_vote(vote(1, FIRST_SLOT, root_large, 1)).unwrap();

        for rt in [&rt1, &rt2] {
            let choice = rt.fork_choice(FIRST_SLOT).unwrap().unwrap();
            assert_eq!(choice.chosen_root, Some(root_small));
            assert_eq!(choice.reason, ForkChoiceReason::LexicographicRootTieBreak);
            assert_eq!(choice.ranked_candidates.len(), 2);
            assert_eq!(choice.label, SIMULATION_LABEL);
        }

        // Higher round-1 stake beats the tie-break.
        let mut rt = runtime(&[60, 40], &[1, 2]);
        rt.propose_block(sim_validator(1), root_small, None)
            .unwrap();
        rt.propose_block(sim_validator(1), root_large, None)
            .unwrap();
        rt.cast_vote(vote(2, FIRST_SLOT, root_small, 1)).unwrap();
        rt.cast_vote(vote(1, FIRST_SLOT, root_large, 1)).unwrap();
        let choice = rt.fork_choice(FIRST_SLOT).unwrap().unwrap();
        assert_eq!(choice.chosen_root, Some(root_large));
        assert_eq!(choice.reason, ForkChoiceReason::HigherRound1Stake);

        // A model-finalized root (80% in round 1) beats the
        // non-finalized competing root.
        let mut rt = runtime(&[80, 20], &[1, 2]);
        rt.propose_block(sim_validator(1), root_small, None)
            .unwrap();
        rt.propose_block(sim_validator(1), root_large, None)
            .unwrap();
        rt.cast_vote(vote(1, FIRST_SLOT, root_large, 1)).unwrap();
        let choice = rt.fork_choice(FIRST_SLOT).unwrap().unwrap();
        assert_eq!(choice.chosen_root, Some(root_large));
        assert_eq!(choice.reason, ForkChoiceReason::ModelFinalized);
        assert!(choice.ranked_candidates[0].model_finalized);

        // Nothing proposed: no choice.
        assert_eq!(rt.fork_choice(FIRST_SLOT + 1).unwrap(), None);
    }

    #[test]
    fn liveness_stall_detection() {
        let mut rt = ConsensusRuntime::new(
            snapshot(&[80, 20]),
            schedule(&[1, 2, 1, 2, 1, 2, 1, 2, 1, 2]),
            ConsensusRuntimeConfig {
                stall_threshold_slots: 8,
                ..ConsensusRuntimeConfig::default()
            },
        )
        .unwrap();
        assert_eq!(rt.liveness().status, LivenessStatus::LiveModel);
        // Anchor proposal at the epoch's first slot (parentless is
        // only accepted there); it receives no votes yet.
        let anchor = sim_root(29);
        rt.propose_block(sim_validator(1), anchor, None).unwrap();

        // 8 slots with no model-finality: stalled under the model rule.
        for _ in 0..8 {
            rt.advance_slot().unwrap();
        }
        let report = rt.liveness();
        assert_eq!(report.status, LivenessStatus::StalledModel);
        assert_eq!(report.slots_since_model_finality, 8);
        assert_eq!(report.last_model_finalized_slot, None);
        assert_eq!(report.label, SIMULATION_LABEL);

        // Model-finalizing the current slot clears the stall.
        let root = sim_root(30);
        let slot = rt.current_slot();
        rt.propose_block(sim_validator(1), root, Some(anchor))
            .unwrap();
        rt.cast_vote(vote(1, slot, root, 1)).unwrap();
        let report = rt.liveness();
        assert_eq!(report.status, LivenessStatus::LiveModel);
        assert_eq!(report.slots_since_model_finality, 0);
        assert_eq!(report.last_model_finalized_slot, Some(slot));
    }

    #[test]
    fn invalid_inputs_rejected() {
        // Epoch mismatch and zero stall threshold.
        let wrong_epoch = StakeSnapshot::new(
            EPOCH + 1,
            vec![StakeEntry {
                validator: sim_validator(1),
                stake_lamports: 1,
            }],
        )
        .unwrap();
        assert_eq!(
            ConsensusRuntime::new(
                wrong_epoch,
                schedule(&[1]),
                ConsensusRuntimeConfig::default()
            )
            .err(),
            Some(ConsensusRuntimeError::EpochMismatch {
                snapshot_epoch: EPOCH + 1,
                schedule_epoch: EPOCH
            })
        );
        assert_eq!(
            ConsensusRuntime::new(
                snapshot(&[1]),
                schedule(&[1]),
                ConsensusRuntimeConfig {
                    stall_threshold_slots: 0,
                    ..ConsensusRuntimeConfig::default()
                }
            )
            .err(),
            Some(ConsensusRuntimeError::ZeroStallThreshold)
        );

        let mut rt = runtime(&[50, 50], &[1, 2]);
        let root = sim_root(40);
        // Proposal for a non-current slot.
        assert!(matches!(
            rt.propose_block_at(sim_validator(1), FIRST_SLOT + 1, root, None),
            Err(ConsensusRuntimeError::ProposalNotCurrentSlot { .. })
        ));
        rt.propose_block(sim_validator(1), root, None).unwrap();
        // Duplicate proposal.
        assert!(matches!(
            rt.propose_block(sim_validator(1), root, None),
            Err(ConsensusRuntimeError::DuplicateProposal { .. })
        ));
        // Vote for unproposed root / future slot / unknown validator /
        // invalid round.
        assert!(matches!(
            rt.cast_vote(vote(1, FIRST_SLOT, sim_root(41), 1)),
            Err(ConsensusRuntimeError::UnknownProposal { .. })
        ));
        assert!(matches!(
            rt.cast_vote(vote(1, FIRST_SLOT + 1, root, 1)),
            Err(ConsensusRuntimeError::VoteForFutureSlot { .. })
        ));
        assert!(matches!(
            rt.cast_vote(vote(9, FIRST_SLOT, root, 1)),
            Err(ConsensusRuntimeError::Model(
                ConsensusModelError::UnknownValidator(_)
            ))
        ));
        assert!(matches!(
            rt.cast_vote(vote(1, FIRST_SLOT, root, 3)),
            Err(ConsensusRuntimeError::Model(
                ConsensusModelError::InvalidVoteRound(3)
            ))
        ));
    }

    #[test]
    fn equivocation_blocking_prevents_conflicting_finality() {
        // With equivocation votes uncounted, supporting stake for
        // competing roots is disjoint within each round, and both
        // thresholds exceed 50% — so a second root cannot also meet
        // a threshold for the same slot. The conflicting-finality
        // record is defensive; this asserts it stays empty and the
        // first model-finalized root stands.
        let mut rt = runtime(&[30, 30, 40], &[1, 2, 3]);
        let root_a = sim_root(50);
        let root_b = sim_root(51);
        rt.propose_block(sim_validator(1), root_a, None).unwrap();
        rt.propose_block(sim_validator(1), root_b, None).unwrap();
        for round in [1u8, 2] {
            rt.cast_vote(vote(1, FIRST_SLOT, root_a, round)).unwrap();
            rt.cast_vote(vote(2, FIRST_SLOT, root_a, round)).unwrap();
        }
        assert_eq!(rt.model_finalized_root(FIRST_SLOT), Some(root_a));
        // v1/v2 trying to also support B in round 1: equivocation.
        for validator in [1u64, 2] {
            let receipt = rt
                .cast_vote(vote(validator, FIRST_SLOT, root_b, 1))
                .unwrap();
            assert!(matches!(
                receipt.outcome,
                VoteOutcome::EquivocationFlagged(_)
            ));
        }
        rt.cast_vote(vote(3, FIRST_SLOT, root_b, 1)).unwrap();
        rt.cast_vote(vote(3, FIRST_SLOT, root_b, 2)).unwrap();
        assert!(!rt.finality(FIRST_SLOT, root_b).unwrap().model_finalized);
        assert!(rt.conflicting_model_finality().is_empty());
        // V1/v2 equivocated, so their stake left A too and
        // A's model finality is revoked, not left standing.
        assert_eq!(rt.tally(FIRST_SLOT, root_a).unwrap().round1_for_stake(), 0);
        assert_eq!(rt.model_finalized_root(FIRST_SLOT), None);
    }
}

#[cfg(test)]
mod adversarial_tests {
    use super::*;
    use crate::consensus_model::{LeaderWindow, ScheduleProvenance, StakeEntry, sim_validator};

    const EPOCH: u64 = 7;
    const FIRST: u64 = 1_000;

    fn runtime(stakes: &[u64], windows: u64, config: ConsensusRuntimeConfig) -> ConsensusRuntime {
        let snapshot = StakeSnapshot::new(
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
        .unwrap();
        let leaders: Vec<LeaderWindow> = (0..windows)
            .map(|i| LeaderWindow {
                start_slot: FIRST + i * 4,
                slot_count: 4,
                leader: sim_validator(1),
            })
            .collect();
        let schedule = LeaderSchedule::new(
            EPOCH,
            FIRST,
            windows * 4,
            ScheduleProvenance::ImportedCanonical,
            leaders,
        )
        .unwrap();
        ConsensusRuntime::new(snapshot, schedule, config).unwrap()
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

    #[test]
    fn stale_and_pre_epoch_votes_rejected_uncounted() {
        let config = ConsensusRuntimeConfig {
            max_vote_age_slots: Some(4),
            ..ConsensusRuntimeConfig::default()
        };
        let mut rt = runtime(&[80, 20], 4, config);
        let root = sim_root(1);
        rt.propose_block(sim_validator(1), root, None).unwrap();
        // Pre-epoch vote: stale, even though root was proposed later.
        assert!(matches!(
            rt.cast_vote(vote(1, FIRST - 1, root, 1)),
            Err(ConsensusRuntimeError::StaleVoteSlot { .. })
        ));
        // Advance 5 slots: the slot-FIRST proposal is now too old.
        for _ in 0..5 {
            rt.advance_slot().unwrap();
        }
        assert!(matches!(
            rt.cast_vote(vote(1, FIRST, root, 1)),
            Err(ConsensusRuntimeError::StaleVoteSlot {
                got_slot: FIRST,
                ..
            })
        ));
        // Tally unchanged: stale stake never counted, not finalized.
        assert_eq!(rt.tally(FIRST, root).unwrap().round1_for_stake(), 0);
        assert_eq!(rt.model_finalized_root(FIRST), None);
        // Within-window vote still counts (age exactly 4 at FIRST+4
        // would pass; here propose fresh at current slot instead).
        let fresh = sim_root(2);
        let slot = rt.current_slot();
        rt.propose_block(sim_validator(1), fresh, Some(root))
            .unwrap();
        let receipt = rt.cast_vote(vote(1, slot, fresh, 1)).unwrap();
        assert!(receipt.newly_model_finalized);
    }

    #[test]
    fn double_vote_cannot_manufacture_finality() {
        // v1=50, v2=30, v3=20. Root A gets 50; v1 double-voting B
        // plus v2 on B must not finalize B (50 equivocation-excluded
        // + 30 = 30 counted), and duplicate A votes add nothing.
        let mut rt = runtime(&[50, 30, 20], 2, ConsensusRuntimeConfig::default());
        let (a, b) = (sim_root(10), sim_root(11));
        rt.propose_block(sim_validator(1), a, None).unwrap();
        rt.propose_block(sim_validator(1), b, None).unwrap();
        rt.cast_vote(vote(1, FIRST, a, 1)).unwrap();
        let dup = rt.cast_vote(vote(1, FIRST, a, 1)).unwrap();
        assert_eq!(dup.outcome, VoteOutcome::DuplicateIgnored);
        let eq = rt.cast_vote(vote(1, FIRST, b, 1)).unwrap();
        assert!(matches!(eq.outcome, VoteOutcome::EquivocationFlagged(_)));
        rt.cast_vote(vote(2, FIRST, b, 1)).unwrap();
        // Equivocator v1 excluded from A as well.
        assert_eq!(rt.tally(FIRST, a).unwrap().round1_for_stake(), 0);
        assert_eq!(rt.tally(FIRST, b).unwrap().round1_for_stake(), 30);
        assert_eq!(rt.model_finalized_root(FIRST), None);
        // Leader double-proposal recorded as evidence.
        assert_eq!(rt.leader_equivocations().len(), 1);
        assert_eq!(rt.leader_equivocations()[0].leader, sim_validator(1));
        assert_eq!(rt.leader_equivocations()[0].first_root, a);
        assert_eq!(rt.leader_equivocations()[0].conflicting_root, b);
        // Heaviest-subtree model uses the same exclusion: B (30)
        // beats A (0 counted).
        let report = rt.fork_choice_heaviest_subtree(None).unwrap();
        assert_eq!(report.chosen_root, Some(b));
    }

    #[test]
    fn insufficient_stake_never_finalizes() {
        // 79% round 1 only; then round 2 from the other 21%: neither
        // 80% fast nor 60/60 (round 2 = 21) is met.
        let mut rt = runtime(&[79, 21], 2, ConsensusRuntimeConfig::default());
        let root = sim_root(20);
        rt.propose_block(sim_validator(1), root, None).unwrap();
        let r = rt.cast_vote(vote(1, FIRST, root, 1)).unwrap();
        assert_eq!(
            r.finality_after,
            Some(FinalityThresholdOutcome::ThresholdNotMet)
        );
        let r = rt.cast_vote(vote(2, FIRST, root, 2)).unwrap();
        assert_eq!(
            r.finality_after,
            Some(FinalityThresholdOutcome::ThresholdNotMet)
        );
        assert_eq!(rt.model_finalized_root(FIRST), None);
        assert!(!rt.finality(FIRST, root).unwrap().model_finalized);
    }

    #[test]
    fn from_vote_accounts_keys_stake_by_node() {
        use crate::consensus_model::{StakeDelegation, VoteAccount};
        let account = |vote_key: u64, node: u64| VoteAccount {
            vote_pubkey: sim_validator(vote_key),
            node_pubkey: sim_validator(node),
            authorized_voter: sim_validator(node),
            authorized_withdrawer: sim_validator(node),
            commission_percent: 0,
            votes: vec![],
            root_slot: None,
            epoch_credits: vec![],
            last_timestamp: None,
        };
        let delegations = vec![
            StakeDelegation {
                stake_pubkey: sim_validator(201),
                voter_pubkey: sim_validator(101),
                stake_lamports: 80,
                activation_epoch: 0,
                deactivation_epoch: None,
            },
            StakeDelegation {
                stake_pubkey: sim_validator(202),
                voter_pubkey: sim_validator(102),
                stake_lamports: 20,
                activation_epoch: 0,
                deactivation_epoch: None,
            },
        ];
        let schedule = LeaderSchedule::new(
            EPOCH,
            FIRST,
            4,
            ScheduleProvenance::ImportedCanonical,
            vec![LeaderWindow {
                start_slot: FIRST,
                slot_count: 4,
                leader: sim_validator(1),
            }],
        )
        .unwrap();
        let mut rt = ConsensusRuntime::from_vote_accounts(
            EPOCH,
            &[account(101, 1), account(102, 2)],
            &delegations,
            schedule,
            ConsensusRuntimeConfig::default(),
        )
        .unwrap();
        assert_eq!(rt.snapshot().stake_of(&sim_validator(1)), Some(80));
        assert_eq!(rt.snapshot().stake_of(&sim_validator(101)), None);
        // Node identity votes with its derived stake: 80% finalizes.
        let root = sim_root(30);
        rt.propose_block(sim_validator(1), root, None).unwrap();
        let receipt = rt.cast_vote(vote(1, FIRST, root, 1)).unwrap();
        assert!(receipt.newly_model_finalized);
        // Vote-account key itself is not a voter identity here.
        assert!(matches!(
            rt.cast_vote(vote(101, FIRST, root, 1)),
            Err(ConsensusRuntimeError::Model(
                ConsensusModelError::UnknownValidator(_)
            ))
        ));
    }

    #[test]
    fn second_threshold_root_never_erases_recorded_pin() {
        // White-box defensive test: two same-slot threshold roots
        // are unreachable through cast_vote today (disjoint
        // >50% round-1 support plus equivocator exclusion), but
        // pin semantics must hold regardless of tally source: a
        // pin still meeting its threshold stands, and only the
        // competing root is conflicting evidence.
        let mut rt = runtime(&[80, 20], 1, ConsensusRuntimeConfig::default());
        let (a, b) = (sim_root(40), sim_root(41));
        rt.propose_block(sim_validator(1), a, None).unwrap();
        rt.propose_block(sim_validator(1), b, None).unwrap();
        rt.cast_vote(vote(1, FIRST, a, 1)).unwrap();
        assert_eq!(rt.model_finalized_root(FIRST), Some(a));

        let mut tally_b = VoteTally::empty(rt.snapshot.total_stake());
        tally_b.record(1, 80, true);
        rt.tallies.insert((FIRST, b), tally_b);
        rt.refresh_model_finality(FIRST);

        assert_eq!(rt.model_finalized_root(FIRST), Some(a));
        assert_eq!(rt.conflicting_model_finality(), &[(FIRST, b)]);
        let choice = rt.fork_choice(FIRST).unwrap().unwrap();
        assert!(choice.safety_violation);
        assert_eq!(choice.chosen_root, None);
        assert_eq!(choice.reason, ForkChoiceReason::SafetyViolation);
    }
}
