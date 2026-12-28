//! Consensus-compatibility data models: leader schedule, vote tallies,
//! and the legacy Tower lockout arithmetic subset.
//!
//! # No custom consensus — read this first
//!
//! This module implements **no consensus protocol**: no fork choice, no
//! block production, no vote casting, no certificate verification, no
//! networking, and no claim about any live cluster. It is a set of
//! data models plus deterministic arithmetic that Hypercore can use to
//! *reason about* Solana's consensus inputs and outputs while keeping
//! execution research compatible with them. Anything that would decide
//! which fork is canonical belongs to Solana's own protocol
//! (Alpenglow/Votor on current mainnet; TowerBFT before it), never to
//! code in this file.
//!
//! # What is modelled
//!
//! * [`StakeSnapshot`] + [`LeaderSchedule`]: the stake-weighted leader
//!   schedule as data. Solana assigns windows of
//!   [`LEADER_WINDOW_SLOTS`] (4) consecutive slots per leader, chosen
//!   with probability proportional to stake, for an epoch (reference
//!   mainnet size [`REFERENCE_SLOTS_PER_EPOCH`] = 432,000 slots; always
//!   treat the epoch size as a cluster parameter, not a constant of
//!   nature). A schedule here carries explicit [`ScheduleProvenance`]:
//!   either imported canonical data (e.g. decoded from
//!   `getLeaderSchedule`, whose slot indices are relative to the epoch
//!   start) or a **seeded simulation** produced by
//!   [`simulate_leader_schedule`].
//! * [`simulate_leader_schedule`]: deterministic, seeded, stake-weighted
//!   selection simulation. **Simulation only**: the draw (SplitMix64 +
//!   modulo reduction over cumulative stake) is *not* Solana's canonical
//!   leader-schedule algorithm and its output must never be presented
//!   as the real schedule for any epoch. It exists so scheduler /
//!   handoff experiments can use realistic stake-proportional leader
//!   windows reproducibly. Every simulated schedule is labelled
//!   [`SIMULATION_LABEL`] via its provenance.
//! * [`aggregate_votes`] + [`evaluate_finality`]: the Alpenglow finality
//!   *threshold arithmetic* only. Per Solana's documentation, Alpenglow
//!   replaced TowerBFT on mainnet in epoch 1064 (21 Oct 2026); a block
//!   is final with votes from at least 80% of stake in one round, or at
//!   least 60% of stake in each of two rounds. This module checks those
//!   inequalities over a stake snapshot with exact integer arithmetic
//!   and duplicate-vote rejection. It does **not** verify BLS
//!   certificates, vote authenticity, skip votes, or round timing —
//!   a tally that passes here is not evidence any real block finalized.
//! * [`LegacyVoteTower`]: the pre-Alpenglow TowerBFT lockout arithmetic
//!   subset — confirmation counts doubling lockouts
//!   (`lockout = 2^confirmation_count` slots), at most
//!   [`LEGACY_TOWER_MAX_ACTIVE_VOTES`] (31) active votes, rooting when a
//!   vote's confirmation count reaches
//!   [`LEGACY_TOWER_ROOT_CONFIRMATION_COUNT`] (32). Only monotonic
//!   same-fork descendant votes are modelled. Rollback, fork switching
//!   / switch proofs, fork choice, and vote-transaction encoding are
//!   explicitly out of scope (see `docs/ARCHITECTURE.md`).
//!
//! This file is intentionally self-contained (std only, no `crate::`
//! imports) so it can be verified standalone with `rustc --test` before
//! it is wired into `lib.rs` by whoever owns that shared file.
//!
//! # Canonical-compatibility mapping (proven simulation vs missing)
//!
//! Closer-to-canonical data shapes modelled here, and exactly how far
//! the resemblance goes:
//!
//! | Canonical concept | Modelled here | Still missing (must-prove) |
//! |---|---|---|
//! | Vote account (`VoteState`: node pubkey, authorized voter/withdrawer, commission %, lockout tower, root slot, epoch credits, last timestamp) | [`VoteAccount`] field-for-field shape + structural validation + conversion to [`LegacyVoteTower`] | Borsh/account-layout decoding, authorized-voter epoch windows, vote credits/rewards, rent, program processing |
//! | Stake accounts delegating to a vote account | [`StakeDelegation`] + [`derive_stake_snapshot`], keyed by **node** pubkey (leader identity), not vote pubkey | Warmup/cooldown effective-stake ramps, stake history, slashing, rewards; activation is a labelled epoch-window simplification |
//! | `getLeaderSchedule` (identity -> epoch-relative slot indices) | [`import_leader_schedule`] converts that exact shape to 4-slot windows, rejecting gaps/duplicates/mid-window leader changes | differential harness vs fetched Devnet epoch 1242 `getLeaderSchedule` fixture (`fixtures/leader-schedule/`); exact match/divergence counts, fail-closed `canonical_exactness_proven: false` while ChaCha seam open |
//! | Leader-schedule derivation (epoch seed + stake ordering + `WeightedIndex` draw per window) | [`reference_leader_schedule_seed`], [`reference_order_stakes`], [`ReferenceLeaderSchedulePlan`] reproduce every step except the ChaCha stream itself, executing only over an externally supplied `u64` draw stream and never labelling the result canonical | The ChaCha stream: needs established `rand_chacha` 0.9 `ChaChaRng` (ChaCha20) `next_u64` draws, not present in this crate and not hand-rolled. Verified current Agave preserves rand <=0.8.5 instance-sample zone rejection via `agave-random::WeightedU64Index`, so the zone arithmetic here is current-canonical, while rand 0.9 `WeightedIndex` (Lemire) and `sample_single` zone must NOT be substituted; plus caller-supplied exact epoch keyed stakes (eligibility filtering is upstream) |
//! | TowerBFT lockouts / rooting | [`lockout_slots`], [`LegacyVoteTower`] (see above) | Rollback, switch proofs/threshold, vote-tx encoding |
//! | Alpenglow vote kinds (notarize / finalize / skip) | [`AlpenglowVote`] shape validation + [`alpenglow_equivocation`] model conflict rules | BLS certificates/aggregation, Rotor, certificate thresholds per kind, timing; conflict rules here are **model rules, not canonical slashing evidence** |
//! | Fork choice (heaviest subtree intuition) | [`ForkTree`] + [`score_fork_choice`]: latest non-stale vote per validator weights its ancestors; equivocating validators excluded; a finalized root constrains eligible leaves | Solana's actual fork-choice/switch rules in either era; this scoring must never decide a real fork |
//! | Finality thresholds (80% one round / 60% two rounds) | [`aggregate_votes`] + [`evaluate_finality`] exact-integer arithmetic, adversarially tested (double vote, insufficient stake, stale/future votes in the runtime) | Certificate verification; a passing tally proves arithmetic only |
//!
//! Proven by tests in this file: structural validation, deterministic
//! stake weighting, equivocation exclusion, stale/future vote handling,
//! and threshold boundaries. Not proven: any equivalence with Agave,
//! any live cluster, or any real validator's behaviour.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

/// Label attached to every simulated schedule this module produces.
pub const SIMULATION_LABEL: &str =
    "seeded leader-schedule simulation only: not Solana's canonical schedule, no consensus";

/// Consecutive slots assigned to one leader per window on Solana.
pub const LEADER_WINDOW_SLOTS: u64 = 4;

/// Reference mainnet epoch size in slots. A cluster parameter: callers
/// must pass the real `slots_per_epoch` for the cluster/epoch they model
/// instead of assuming this value.
pub const REFERENCE_SLOTS_PER_EPOCH: u64 = 432_000;

/// Epoch in which Alpenglow replaced TowerBFT on mainnet, per Solana's
/// finality documentation. Historical marker for labelling the legacy
/// Tower model; not used in any decision here.
pub const ALPENGLOW_MAINNET_ACTIVATION_EPOCH: u64 = 1064;

/// Alpenglow fast-finality threshold: percent of stake voting in one round.
pub const ALPENGLOW_FAST_FINALITY_PERCENT: u128 = 80;

/// Alpenglow two-round finality threshold: percent of stake required in
/// *each* of two rounds.
pub const ALPENGLOW_TWO_ROUND_FINALITY_PERCENT: u128 = 60;

/// Legacy TowerBFT: maximum votes held in the active tower.
pub const LEGACY_TOWER_MAX_ACTIVE_VOTES: usize = 31;

/// Legacy TowerBFT: confirmation count at which a vote roots
/// (lockout `2^32` slots) and leaves the active tower.
pub const LEGACY_TOWER_ROOT_CONFIRMATION_COUNT: u32 = 32;

/// Input caps: bounded construction/evaluation, always.
pub const MAX_STAKE_SNAPSHOT_ENTRIES: usize = 100_000;
pub const MAX_AGGREGATE_VOTES: usize = 200_000;
pub const MAX_FORK_BLOCKS: usize = 100_000;
pub const MAX_FORK_VOTES: usize = 100_000;
pub const MAX_EPOCH_CREDITS: usize = 100_000;
pub const MAX_LEADER_SCHEDULE_WINDOWS: usize = 1_080_000;
pub const MAX_TOWER_ANCESTRY_PROOF: usize = 4_096;

/// Validator identity / vote-account key as raw bytes. This module does
/// not interpret, authenticate, or derive keys.
pub type ValidatorId = [u8; 32];

/// Block identity as raw bytes (bank-hash-shaped). Not authenticated
/// or derived by this module.
pub type BlockRoot = [u8; 32];

/// Deterministic simulated validator id for tests and synthetic
/// snapshots. Not a key; carries no authorization.
pub fn sim_validator(n: u64) -> ValidatorId {
    let mut id = [0u8; 32];
    id[..8].copy_from_slice(&n.to_le_bytes());
    id[8] = 0xC0;
    id
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusModelError {
    EmptyStakeSnapshot,
    DuplicateValidator(ValidatorId),
    ZeroTotalStake,
    ZeroSlotsPerEpoch,
    SlotRangeOverflow,
    /// Windows do not contiguously cover exactly the epoch's slots.
    ScheduleCoverage {
        expected_end: u64,
        found_end: u64,
    },
    /// A window is not a full leader window (only the final window of
    /// an epoch may be partial, when slots do not divide by 4).
    InvalidWindowSize {
        start_slot: u64,
        slot_count: u64,
    },
    UnknownValidator(ValidatorId),
    DuplicateVote {
        validator: ValidatorId,
        round: u8,
    },
    InvalidVoteRound(u8),
    VoteStakeExceedsTotal,
    /// Legacy tower votes must be strictly increasing same-fork slots.
    NonMonotonicVoteSlot {
        last: u64,
        got: u64,
    },
    InvalidConfirmationCount(u32),
    /// Vote-account commission above 100 percent.
    InvalidCommissionPercent(u8),
    /// Vote account holds more than the active-tower maximum, or its
    /// lockouts/root/credits are structurally inconsistent.
    InvalidVoteAccount(&'static str),
    DuplicateVoteAccount(ValidatorId),
    /// Stake delegation points at a vote account that was not supplied.
    UnknownVoteAccount(ValidatorId),
    StakeOverflow,
    LeaderScheduleIndexOutOfRange {
        index: u64,
        slots_per_epoch: u64,
    },
    DuplicateLeaderSlot(u64),
    MissingLeaderSlot(u64),
    /// Leader changes inside a 4-slot window (canonical schedules
    /// assign whole windows; a mid-window change is malformed input).
    LeaderWindowMisaligned {
        slot: u64,
    },
    /// Alpenglow-shaped vote with inconsistent kind/root combination.
    InvalidAlpenglowVote(&'static str),
    DuplicateForkBlock(BlockRoot),
    UnknownForkParent(BlockRoot),
    UnknownForkBlock(BlockRoot),
    /// Parent slot is not strictly before the child slot.
    ForkParentNotEarlier {
        parent_slot: u64,
        child_slot: u64,
    },
    ForkVoteSlotMismatch {
        vote_slot: u64,
        block_slot: u64,
    },
    FutureVoteSlot {
        current_slot: u64,
        got_slot: u64,
    },
    /// Import guard: epoch far larger than any reference cluster, so
    /// the per-slot import table cannot be forced into huge allocation.
    SlotsPerEpochTooLarge(u64),
    /// An input list exceeds its hard cap.
    InputTooLarge(&'static str),
    /// Same stake account supplied twice in derivation.
    DuplicateStakeAccount(ValidatorId),
    /// Tower vote without proven same-fork ancestry.
    TowerAncestryUnproven(&'static str),
    /// Leader-window repeat (`repeat`) is zero; the reference
    /// derivation samples at `i % repeat == 0`, so zero is invalid
    /// input here rather than the reference's divide-by-zero panic.
    InvalidLeaderRepeat(u64),
    /// The externally supplied `u64` draw stream ended before
    /// every leader window was sampled. No partial schedule is
    /// returned (fail closed).
    LeaderScheduleDrawStreamExhausted,
    /// One window rejected more draws than the bounded-work
    /// cap. The reference loops unboundedly; rejection probability
    /// per draw is `< total / 2^64`, so hitting the cap means the
    /// stream is not a plausible uniform stream.
    LeaderScheduleDrawRejectionLimit,
}

impl fmt::Display for ConsensusModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConsensusModelError::EmptyStakeSnapshot => write!(f, "stake snapshot is empty"),
            ConsensusModelError::DuplicateValidator(_) => {
                write!(f, "duplicate validator in stake snapshot")
            }
            ConsensusModelError::ZeroTotalStake => write!(f, "total stake is zero"),
            ConsensusModelError::ZeroSlotsPerEpoch => write!(f, "slots_per_epoch is zero"),
            ConsensusModelError::SlotRangeOverflow => write!(f, "slot range overflows u64"),
            ConsensusModelError::ScheduleCoverage {
                expected_end,
                found_end,
            } => write!(
                f,
                "leader windows end at {found_end}, expected epoch end {expected_end}"
            ),
            ConsensusModelError::InvalidWindowSize {
                start_slot,
                slot_count,
            } => write!(
                f,
                "leader window at slot {start_slot} has invalid size {slot_count}"
            ),
            ConsensusModelError::UnknownValidator(_) => {
                write!(f, "vote from validator not in stake snapshot")
            }
            ConsensusModelError::DuplicateVote { round, .. } => {
                write!(f, "duplicate vote from same validator in round {round}")
            }
            ConsensusModelError::InvalidVoteRound(round) => {
                write!(f, "invalid vote round {round} (expected 1 or 2)")
            }
            ConsensusModelError::VoteStakeExceedsTotal => {
                write!(f, "voting stake exceeds total stake")
            }
            ConsensusModelError::NonMonotonicVoteSlot { last, got } => write!(
                f,
                "legacy tower vote slot {got} is not after last vote slot {last}"
            ),
            ConsensusModelError::InvalidConfirmationCount(count) => {
                write!(f, "invalid confirmation count {count} (expected 1..=32)")
            }
            ConsensusModelError::InvalidCommissionPercent(p) => {
                write!(f, "invalid commission percent {p} (expected 0..=100)")
            }
            ConsensusModelError::InvalidVoteAccount(why) => {
                write!(f, "invalid vote account: {why}")
            }
            ConsensusModelError::DuplicateVoteAccount(_) => {
                write!(f, "duplicate vote account")
            }
            ConsensusModelError::UnknownVoteAccount(_) => {
                write!(f, "stake delegation to unknown vote account")
            }
            ConsensusModelError::StakeOverflow => write!(f, "delegated stake overflows u64"),
            ConsensusModelError::LeaderScheduleIndexOutOfRange {
                index,
                slots_per_epoch,
            } => write!(
                f,
                "leader schedule index {index} outside epoch of {slots_per_epoch} slots"
            ),
            ConsensusModelError::DuplicateLeaderSlot(slot) => {
                write!(f, "slot {slot} assigned to more than one leader")
            }
            ConsensusModelError::MissingLeaderSlot(slot) => {
                write!(f, "slot {slot} has no leader in imported schedule")
            }
            ConsensusModelError::LeaderWindowMisaligned { slot } => write!(
                f,
                "leader changes inside the 4-slot window containing slot {slot}"
            ),
            ConsensusModelError::InvalidAlpenglowVote(why) => {
                write!(f, "invalid Alpenglow-shaped vote: {why}")
            }
            ConsensusModelError::DuplicateForkBlock(_) => write!(f, "duplicate fork block root"),
            ConsensusModelError::UnknownForkParent(_) => {
                write!(f, "fork block parent root not in tree")
            }
            ConsensusModelError::UnknownForkBlock(_) => write!(f, "vote for unknown fork block"),
            ConsensusModelError::ForkParentNotEarlier {
                parent_slot,
                child_slot,
            } => write!(
                f,
                "fork parent slot {parent_slot} is not before child slot {child_slot}"
            ),
            ConsensusModelError::ForkVoteSlotMismatch {
                vote_slot,
                block_slot,
            } => write!(f, "fork vote slot {vote_slot} != block slot {block_slot}"),
            ConsensusModelError::FutureVoteSlot {
                current_slot,
                got_slot,
            } => write!(
                f,
                "vote for future slot {got_slot}, current slot is {current_slot}"
            ),
            ConsensusModelError::SlotsPerEpochTooLarge(n) => {
                write!(f, "slots_per_epoch {n} exceeds import guard")
            }
            ConsensusModelError::InputTooLarge(what) => write!(f, "input too large: {what}"),
            ConsensusModelError::DuplicateStakeAccount(_) => {
                write!(f, "duplicate stake account in stake derivation")
            }
            ConsensusModelError::TowerAncestryUnproven(why) => {
                write!(f, "tower ancestry unproven: {why}")
            }
            ConsensusModelError::InvalidLeaderRepeat(repeat) => {
                write!(f, "invalid leader window repeat {repeat} (expected >= 1)")
            }
            ConsensusModelError::LeaderScheduleDrawStreamExhausted => {
                write!(f, "leader schedule draw stream exhausted before epoch end")
            }
            ConsensusModelError::LeaderScheduleDrawRejectionLimit => {
                write!(f, "leader schedule draw rejection limit exceeded")
            }
        }
    }
}

impl std::error::Error for ConsensusModelError {}

/// One validator's stake in a snapshot. `stake_lamports` is the weight;
/// zero-stake entries are kept as data but can never be selected as
/// leader and contribute no vote weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StakeEntry {
    pub validator: ValidatorId,
    pub stake_lamports: u64,
}

/// Stake distribution for one epoch, canonicalised on construction:
/// entries are sorted by validator id, so every derived computation
/// (simulation draws, tallies) is independent of input ordering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakeSnapshot {
    // Private; validated at construction, immutable after.
    epoch: u64,
    entries: Vec<StakeEntry>,
    total_stake: u128,
    derivation_label: Option<&'static str>,
}

impl StakeSnapshot {
    pub fn new(epoch: u64, mut entries: Vec<StakeEntry>) -> Result<Self, ConsensusModelError> {
        if entries.is_empty() {
            return Err(ConsensusModelError::EmptyStakeSnapshot);
        }
        if entries.len() > MAX_STAKE_SNAPSHOT_ENTRIES {
            return Err(ConsensusModelError::InputTooLarge("stake snapshot entries"));
        }
        entries.sort_by_key(|e| e.validator);
        for pair in entries.windows(2) {
            if pair[0].validator == pair[1].validator {
                return Err(ConsensusModelError::DuplicateValidator(pair[0].validator));
            }
        }
        let total_stake: u128 = entries.iter().map(|e| e.stake_lamports as u128).sum();
        if total_stake == 0 {
            return Err(ConsensusModelError::ZeroTotalStake);
        }
        Ok(Self {
            epoch,
            entries,
            total_stake,
            derivation_label: None,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Simplifications baked into this snapshot, when it was
    /// derived rather than supplied directly. `None` = caller-supplied
    /// entries, no derivation claim either way.
    pub fn derivation_label(&self) -> Option<&'static str> {
        self.derivation_label
    }

    pub fn entries(&self) -> &[StakeEntry] {
        &self.entries
    }

    pub fn total_stake(&self) -> u128 {
        self.total_stake
    }

    pub fn stake_of(&self, validator: &ValidatorId) -> Option<u64> {
        self.entries
            .binary_search_by_key(validator, |e| e.validator)
            .ok()
            .map(|i| self.entries[i].stake_lamports)
    }

    /// Stake share in basis points, floored. Exact integer arithmetic;
    /// `None` for a validator not in the snapshot.
    pub fn share_bps(&self, validator: &ValidatorId) -> Option<u64> {
        let stake = self.stake_of(validator)? as u128;
        Some((stake * 10_000 / self.total_stake) as u64)
    }
}

/// Where a [`LeaderSchedule`] came from. The distinction is load-bearing:
/// simulated schedules must never be confused with canonical ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleProvenance {
    /// Decoded from a canonical source (e.g. `getLeaderSchedule` for the
    /// epoch). This module validates shape only; it cannot verify the
    /// source was honest or current.
    ImportedCanonical,
    /// Produced by [`simulate_leader_schedule`] from this seed.
    /// Simulation only — see [`SIMULATION_LABEL`].
    SimulationSeeded { seed: u64 },
}

impl ScheduleProvenance {
    pub fn is_simulation(&self) -> bool {
        matches!(self, ScheduleProvenance::SimulationSeeded { .. })
    }

    pub fn label(&self) -> &'static str {
        match self {
            ScheduleProvenance::ImportedCanonical => {
                "imported leader schedule data (shape-validated only)"
            }
            ScheduleProvenance::SimulationSeeded { .. } => SIMULATION_LABEL,
        }
    }
}

/// One leader window: `slot_count` consecutive slots from `start_slot`
/// assigned to `leader`. Full windows are [`LEADER_WINDOW_SLOTS`] slots;
/// only an epoch's final window may be shorter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaderWindow {
    pub start_slot: u64,
    pub slot_count: u64,
    pub leader: ValidatorId,
}

impl LeaderWindow {
    pub fn end_slot_exclusive(&self) -> Option<u64> {
        self.start_slot.checked_add(self.slot_count)
    }

    pub fn contains(&self, slot: u64) -> bool {
        slot >= self.start_slot && self.end_slot_exclusive().is_some_and(|end| slot < end)
    }
}

/// A full epoch leader schedule as data: windows contiguously covering
/// `[first_slot, first_slot + slots_per_epoch)`, exactly one leader per
/// slot. Adjacent windows may share a leader (that is how a validator
/// leads 8, 12, ... consecutive slots); windows are not merged, so the
/// 4-slot assignment unit stays visible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderSchedule {
    // Private; provenance/epoch cannot be flipped after
    // validation (simulation can never be relabelled canonical).
    epoch: u64,
    first_slot: u64,
    slots_per_epoch: u64,
    provenance: ScheduleProvenance,
    windows: Vec<LeaderWindow>,
}

impl LeaderSchedule {
    /// Builds a schedule from windows, validating exact contiguous
    /// coverage of the epoch and window sizes.
    pub fn new(
        epoch: u64,
        first_slot: u64,
        slots_per_epoch: u64,
        provenance: ScheduleProvenance,
        windows: Vec<LeaderWindow>,
    ) -> Result<Self, ConsensusModelError> {
        if slots_per_epoch == 0 {
            return Err(ConsensusModelError::ZeroSlotsPerEpoch);
        }
        if slots_per_epoch > REFERENCE_SLOTS_PER_EPOCH * 10 {
            return Err(ConsensusModelError::SlotsPerEpochTooLarge(slots_per_epoch));
        }
        if windows.len() > MAX_LEADER_SCHEDULE_WINDOWS {
            return Err(ConsensusModelError::InputTooLarge(
                "leader schedule windows",
            ));
        }
        let epoch_end = first_slot
            .checked_add(slots_per_epoch)
            .ok_or(ConsensusModelError::SlotRangeOverflow)?;
        let mut cursor = first_slot;
        for (i, window) in windows.iter().enumerate() {
            let is_last = i + 1 == windows.len();
            let size_ok = window.slot_count == LEADER_WINDOW_SLOTS
                || (is_last
                    && window.slot_count > 0
                    && window.slot_count < LEADER_WINDOW_SLOTS
                    && !slots_per_epoch.is_multiple_of(LEADER_WINDOW_SLOTS));
            if !size_ok {
                return Err(ConsensusModelError::InvalidWindowSize {
                    start_slot: window.start_slot,
                    slot_count: window.slot_count,
                });
            }
            if window.start_slot != cursor {
                return Err(ConsensusModelError::ScheduleCoverage {
                    expected_end: cursor,
                    found_end: window.start_slot,
                });
            }
            cursor = window
                .end_slot_exclusive()
                .ok_or(ConsensusModelError::SlotRangeOverflow)?;
        }
        if cursor != epoch_end {
            return Err(ConsensusModelError::ScheduleCoverage {
                expected_end: epoch_end,
                found_end: cursor,
            });
        }
        Ok(Self {
            epoch,
            first_slot,
            slots_per_epoch,
            provenance,
            windows,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn first_slot(&self) -> u64 {
        self.first_slot
    }
    pub fn slots_per_epoch(&self) -> u64 {
        self.slots_per_epoch
    }
    pub fn provenance(&self) -> ScheduleProvenance {
        self.provenance
    }
    /// Checked last slot of the epoch.
    pub fn checked_last_slot(&self) -> Option<u64> {
        self.first_slot
            .checked_add(self.slots_per_epoch)
            .and_then(|end| end.checked_sub(1))
    }
    pub fn last_slot(&self) -> u64 {
        self.checked_last_slot()
            .expect("validated schedule has a last slot")
    }

    pub fn windows(&self) -> &[LeaderWindow] {
        &self.windows
    }

    pub fn label(&self) -> &'static str {
        self.provenance.label()
    }

    /// Leader assigned to `slot`, or `None` outside this epoch.
    pub fn leader_at(&self, slot: u64) -> Option<ValidatorId> {
        let idx = self
            .windows
            .partition_point(|w| w.start_slot <= slot)
            .checked_sub(1)?;
        let window = &self.windows[idx];
        window.contains(slot).then_some(window.leader)
    }

    /// The exact 4-slot (or final partial) window containing
    /// `slot`, or `None` outside this epoch. Adjacent windows are
    /// never merged, even when they share a leader.
    pub fn window_at(&self, slot: u64) -> Option<LeaderWindow> {
        let idx = self
            .windows
            .partition_point(|w| w.start_slot <= slot)
            .checked_sub(1)?;
        let window = self.windows[idx];
        window.contains(slot).then_some(window)
    }

    /// Total leader slots assigned to `validator` in this epoch.
    pub fn slot_count_for(&self, validator: &ValidatorId) -> u64 {
        self.windows
            .iter()
            .filter(|w| &w.leader == validator)
            .map(|w| w.slot_count)
            .sum()
    }

    /// Leader-slot counts per validator, sorted by validator id.
    pub fn slot_counts(&self) -> BTreeMap<ValidatorId, u64> {
        let mut counts = BTreeMap::new();
        for window in &self.windows {
            *counts.entry(window.leader).or_insert(0) += window.slot_count;
        }
        counts
    }
}

/// Deterministic seeded stake-weighted leader-selection **simulation**.
///
/// Each 4-slot window's leader is drawn with probability proportional
/// to stake from `snapshot` (zero-stake validators are never drawn),
/// using a SplitMix64 stream keyed by `(seed, epoch, first_slot)`, so
/// the same inputs always produce the same schedule and input entry
/// order does not matter (the snapshot is canonicalised).
///
/// This is deliberately *not* Solana's canonical schedule algorithm:
/// modulo reduction has a small bias for huge stake totals, and no
/// claim is made that any real epoch's schedule looks like this draw.
/// The result is labelled [`ScheduleProvenance::SimulationSeeded`].
pub fn simulate_leader_schedule(
    snapshot: &StakeSnapshot,
    first_slot: u64,
    slots_per_epoch: u64,
    seed: u64,
) -> Result<LeaderSchedule, ConsensusModelError> {
    if slots_per_epoch == 0 {
        return Err(ConsensusModelError::ZeroSlotsPerEpoch);
    }
    // Cap like import path; checked conversions below.
    if slots_per_epoch > REFERENCE_SLOTS_PER_EPOCH * 10 {
        return Err(ConsensusModelError::SlotsPerEpochTooLarge(slots_per_epoch));
    }
    first_slot
        .checked_add(slots_per_epoch)
        .ok_or(ConsensusModelError::SlotRangeOverflow)?;

    // Cumulative stake over positive-stake entries, in canonical order.
    let mut cumulative: Vec<(u128, ValidatorId)> = Vec::new();
    let mut running: u128 = 0;
    for entry in snapshot.entries() {
        if entry.stake_lamports == 0 {
            continue;
        }
        running += entry.stake_lamports as u128;
        cumulative.push((running, entry.validator));
    }
    debug_assert_eq!(running, snapshot.total_stake());

    let mut state = seed
        ^ snapshot.epoch().wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ first_slot.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let window_count = slots_per_epoch.div_ceil(LEADER_WINDOW_SLOTS);
    let mut windows = Vec::with_capacity(
        usize::try_from(window_count)
            .unwrap_or(usize::MAX)
            .min(1_080_000),
    );
    for i in 0..window_count {
        let start_slot = first_slot + i * LEADER_WINDOW_SLOTS;
        let slot_count = LEADER_WINDOW_SLOTS.min(first_slot + slots_per_epoch - start_slot);
        state = splitmix64(state);
        // Full u128 draw when total exceeds u64 range so
        // high cumulative ranges are reachable.
        let draw = if snapshot.total_stake() > u64::MAX as u128 {
            let hi = splitmix64(state ^ 0xa5a5_a5a5_a5a5_a5a5);
            (((hi as u128) << 64) | state as u128) % snapshot.total_stake()
        } else {
            (state as u128) % snapshot.total_stake()
        };
        let idx = cumulative.partition_point(|(cum, _)| *cum <= draw);
        let leader = cumulative[idx].1;
        windows.push(LeaderWindow {
            start_slot,
            slot_count,
            leader,
        });
    }
    LeaderSchedule::new(
        snapshot.epoch(),
        first_slot,
        slots_per_epoch,
        ScheduleProvenance::SimulationSeeded { seed },
        windows,
    )
}

/// One validator's vote as data. `round` is 1 or 2 (Alpenglow finality
/// rounds); `for_block` distinguishes a supporting vote from any other
/// vote kind, which this threshold model does not interpret further.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteEntry {
    pub validator: ValidatorId,
    pub round: u8,
    pub for_block: bool,
}

/// Stake-weighted vote totals for one block. Pure arithmetic input to
/// [`evaluate_finality`]; not a certificate and not proof of finality.
/// Fields are private; a tally can only be built by
/// [`aggregate_votes`] (or crate-internal incremental counting over a
/// validated snapshot), never hand-assembled with implausible totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteTally {
    total_stake: u128,
    round1_for_stake: u128,
    round2_for_stake: Option<u128>,
}

impl VoteTally {
    pub fn total_stake(&self) -> u128 {
        self.total_stake
    }
    pub fn round1_for_stake(&self) -> u128 {
        self.round1_for_stake
    }
    pub fn round2_for_stake(&self) -> Option<u128> {
        self.round2_for_stake
    }
    pub(crate) fn empty(total_stake: u128) -> Self {
        Self {
            total_stake,
            round1_for_stake: 0,
            round2_for_stake: None,
        }
    }
    pub(crate) fn record(&mut self, round: u8, stake: u128, for_block: bool) {
        // Fail closed on a malformed round: it must neither create
        // round-2 presence nor add stake to either round (a bad
        // round previously fell through to round 2 when present).
        // Saturating adds: legitimate totals are bounded by the
        // snapshot sum and cannot overflow; saturation only guards
        // against a panic on an internal misuse.
        match round {
            1 => {
                if for_block {
                    self.round1_for_stake = self.round1_for_stake.saturating_add(stake);
                }
            }
            2 => {
                let r2 = self.round2_for_stake.get_or_insert(0);
                if for_block {
                    *r2 = r2.saturating_add(stake);
                }
            }
            _ => {}
        }
    }
}

/// Result of [`aggregate_votes_detailed`]: tally plus quarantined
/// input count (one bad vote never disables the batch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AggregateVotesReport {
    pub tally: VoteTally,
    /// Unknown-validator / bad-round / duplicate votes excluded.
    pub invalid_votes_excluded: usize,
}

/// Aggregates votes against a stake snapshot, quarantining bad
/// votes per-validator instead of failing the batch:
/// unknown validators and bad rounds are excluded; exact duplicates
/// count once; a validator with conflicting stances in one round is
/// excluded for that round entirely, so its stake is never counted
/// on either side. Only an over-cap input list is an error.
pub fn aggregate_votes_detailed(
    snapshot: &StakeSnapshot,
    votes: &[VoteEntry],
) -> Result<AggregateVotesReport, ConsensusModelError> {
    if votes.len() > MAX_AGGREGATE_VOTES {
        return Err(ConsensusModelError::InputTooLarge("aggregate votes"));
    }
    let mut invalid = 0usize;
    // (validator, round) -> stance; None marks a stance conflict.
    let mut stance: BTreeMap<(ValidatorId, u8), Option<bool>> = BTreeMap::new();
    for vote in votes {
        if vote.round != 1 && vote.round != 2 {
            invalid += 1;
            continue;
        }
        if snapshot.stake_of(&vote.validator).is_none() {
            invalid += 1;
            continue;
        }
        match stance.entry((vote.validator, vote.round)) {
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(Some(vote.for_block));
            }
            std::collections::btree_map::Entry::Occupied(mut e) => {
                invalid += 1;
                if *e.get() != Some(vote.for_block) {
                    e.insert(None);
                }
            }
        }
    }
    let mut tally = VoteTally::empty(snapshot.total_stake());
    for ((validator, round), stance) in stance {
        if let Some(for_block) = stance {
            let stake = snapshot.stake_of(&validator).unwrap_or(0) as u128;
            tally.record(round, stake, for_block);
        }
    }
    Ok(AggregateVotesReport {
        tally,
        invalid_votes_excluded: invalid,
    })
}

pub fn aggregate_votes(
    snapshot: &StakeSnapshot,
    votes: &[VoteEntry],
) -> Result<VoteTally, ConsensusModelError> {
    Ok(aggregate_votes_detailed(snapshot, votes)?.tally)
}

/// Outcome of the Alpenglow finality threshold arithmetic. Naming is
/// deliberate: these describe a *tally*, not a verified finalized block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalityThresholdOutcome {
    /// >= 80% of stake in round 1.
    FastThresholdMet,
    /// >= 60% of stake in each of rounds 1 and 2.
    TwoRoundThresholdMet,
    /// Neither threshold met by this tally.
    ThresholdNotMet,
}

/// Exact-integer threshold check: `for_stake / total >= percent / 100`
/// via cross-multiplication, so boundary values (exactly 80%, exactly
/// 60%) are decided correctly with no floating point.
fn meets_percent(for_stake: u128, total_stake: u128, percent: u128) -> bool {
    // Exact, no saturation. required = ceil(total*percent/100)
    // decomposed so no product can overflow for percent <= 100
    // (every caller); percent > 100 needs for > total, handled by
    // the same decomposition capped at total+1.
    if total_stake == 0 {
        return false;
    }
    if percent > 100 {
        return for_stake > total_stake && meets_percent(for_stake, total_stake, 100);
    }
    let required = (total_stake / 100) * percent + ((total_stake % 100) * percent).div_ceil(100);
    for_stake >= required
}

pub fn evaluate_finality(
    tally: &VoteTally,
) -> Result<FinalityThresholdOutcome, ConsensusModelError> {
    if tally.total_stake == 0 {
        return Err(ConsensusModelError::ZeroTotalStake);
    }
    if tally.round1_for_stake > tally.total_stake
        || tally
            .round2_for_stake
            .is_some_and(|r2| r2 > tally.total_stake)
    {
        return Err(ConsensusModelError::VoteStakeExceedsTotal);
    }
    if meets_percent(
        tally.round1_for_stake,
        tally.total_stake,
        ALPENGLOW_FAST_FINALITY_PERCENT,
    ) {
        return Ok(FinalityThresholdOutcome::FastThresholdMet);
    }
    if let Some(round2) = tally.round2_for_stake
        && meets_percent(
            tally.round1_for_stake,
            tally.total_stake,
            ALPENGLOW_TWO_ROUND_FINALITY_PERCENT,
        )
        && meets_percent(
            round2,
            tally.total_stake,
            ALPENGLOW_TWO_ROUND_FINALITY_PERCENT,
        )
    {
        return Ok(FinalityThresholdOutcome::TwoRoundThresholdMet);
    }
    Ok(FinalityThresholdOutcome::ThresholdNotMet)
}

/// One legacy TowerBFT vote: slot, confirmation count, and
/// the block root it voted for plus that block's parent root.
/// `root` is `None` only for towers converted from a [`VoteAccount`]
/// shape, which carries slots without hashes; such a tower is
/// ancestry-unverified and refuses further pushes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyTowerVote {
    pub slot: u64,
    pub confirmation_count: u32,
    pub root: Option<BlockRoot>,
    pub parent_root: Option<BlockRoot>,
}

impl LegacyTowerVote {
    pub fn lockout_slots(&self) -> Option<u64> {
        lockout_slots(self.confirmation_count)
    }
    pub fn lockout_expiration_slot(&self) -> Option<u64> {
        self.lockout_slots()
            .map(|lockout| self.slot.saturating_add(lockout))
    }
}

/// Legacy Tower lockout arithmetic: `2^confirmation_count` slots for
/// counts `1..=32` (2, 4, 8, ..., 2^32), `None` otherwise.
pub fn lockout_slots(confirmation_count: u32) -> Option<u64> {
    if (1..=LEGACY_TOWER_ROOT_CONFIRMATION_COUNT).contains(&confirmation_count) {
        Some(1u64 << confirmation_count)
    } else {
        None
    }
}

/// Legacy (pre-Alpenglow) vote tower, arithmetic subset only.
///
/// Every pushed vote is bound to `(slot, root, parent_root)`
/// and confirmation counts only increment for a proven descendant of
/// the current tower tip (direct parent, or an explicit ancestor
/// chain containing the tip/root). A higher slot on a conflicting
/// fork can no longer root this tower. Roots are caller-asserted
/// hashes (observe-only model; nothing is authenticated), but fork
/// identity can no longer be silently dropped.
///
/// Not modelled: rollback, switch proofs, fork choice, credits,
/// vote-transaction encoding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyVoteTower {
    root_slot: Option<u64>,
    root: Option<BlockRoot>,
    votes: VecDeque<LegacyTowerVote>,
}

impl LegacyVoteTower {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn root_slot(&self) -> Option<u64> {
        self.root_slot
    }

    /// Root hash of the rooted vote, when ancestry was proven.
    pub fn root(&self) -> Option<BlockRoot> {
        self.root
    }

    pub fn votes(&self) -> &VecDeque<LegacyTowerVote> {
        &self.votes
    }

    /// True when every active vote carries a root (pushable tower).
    pub fn ancestry_verified(&self) -> bool {
        self.votes.iter().all(|v| v.root.is_some())
            && (self.root_slot.is_none() || self.root.is_some() || self.votes.is_empty())
    }

    /// Pushes a vote whose parent is exactly the tower tip (or the
    /// rooted block, or genesis for the first vote).
    pub fn push_vote(
        &mut self,
        slot: u64,
        root: BlockRoot,
        parent_root: Option<BlockRoot>,
    ) -> Result<Option<u64>, ConsensusModelError> {
        self.push_vote_descendant(slot, root, parent_root, &[])
    }

    /// Pushes a descendant vote with an explicit ancestor chain:
    /// `ancestor_roots` runs parent-first upward and must contain
    /// the tower tip root (or rooted root) when the tower is
    /// non-empty. Without that, the push is refused and no
    /// confirmation count moves.
    pub fn push_vote_descendant(
        &mut self,
        slot: u64,
        root: BlockRoot,
        parent_root: Option<BlockRoot>,
        ancestor_roots: &[BlockRoot],
    ) -> Result<Option<u64>, ConsensusModelError> {
        if ancestor_roots.len() > MAX_TOWER_ANCESTRY_PROOF {
            return Err(ConsensusModelError::InputTooLarge("tower ancestry proof"));
        }
        if parent_root == Some(root) || ancestor_roots.contains(&root) {
            return Err(ConsensusModelError::TowerAncestryUnproven(
                "vote root appears in its own ancestry",
            ));
        }
        if let Some(first) = ancestor_roots.first()
            && parent_root != Some(*first)
        {
            return Err(ConsensusModelError::TowerAncestryUnproven(
                "ancestor chain does not start at parent_root",
            ));
        }
        // Slot monotonicity (as before).
        if let Some(last) = self.votes.back() {
            if slot <= last.slot {
                return Err(ConsensusModelError::NonMonotonicVoteSlot {
                    last: last.slot,
                    got: slot,
                });
            }
        } else if let Some(rooted) = self.root_slot
            && slot <= rooted
        {
            return Err(ConsensusModelError::NonMonotonicVoteSlot {
                last: rooted,
                got: slot,
            });
        }
        // Fork identity: tip/root must be in the proven ancestry.
        let anchor = self.votes.back().map(|v| v.root).unwrap_or(self.root);
        match anchor {
            Some(anchor_root) => {
                if parent_root != Some(anchor_root) && !ancestor_roots.contains(&anchor_root) {
                    return Err(ConsensusModelError::TowerAncestryUnproven(
                        "parent/ancestry does not contain tower tip or root",
                    ));
                }
            }
            None => {
                if !self.votes.is_empty() || self.root_slot.is_some() {
                    return Err(ConsensusModelError::TowerAncestryUnproven(
                        "tower converted from slot-only shape; roots unknown",
                    ));
                }
            }
        }
        for vote in self.votes.iter_mut() {
            vote.confirmation_count += 1;
        }
        let mut newly_rooted = None;
        while let Some(front) = self.votes.front() {
            if front.confirmation_count >= LEGACY_TOWER_ROOT_CONFIRMATION_COUNT {
                newly_rooted = Some(front.slot);
                self.root_slot = Some(front.slot);
                self.root = front.root;
                self.votes.pop_front();
            } else {
                break;
            }
        }
        self.votes.push_back(LegacyTowerVote {
            slot,
            confirmation_count: 1,
            root: Some(root),
            parent_root,
        });
        debug_assert!(self.votes.len() <= LEGACY_TOWER_MAX_ACTIVE_VOTES);
        Ok(newly_rooted)
    }

    pub fn earliest_conflicting_slot(&self) -> Option<u64> {
        self.votes
            .iter()
            .filter_map(|v| v.lockout_expiration_slot())
            .max()
    }

    /// Lockout-expiry only; not fork choice. A vote at/below the
    /// rooted slot never conflicts-allowed (root is final in-model).
    pub fn conflicting_vote_allowed_at(&self, slot: u64) -> bool {
        if self.root_slot.is_some_and(|root| slot <= root) {
            return false;
        }
        self.earliest_conflicting_slot()
            .is_none_or(|earliest| slot >= earliest)
    }
}

/// Label for the simplified stake derivation below.
pub const STAKE_DERIVATION_LABEL: &str = "simplified epoch-window stake derivation only: no warmup/cooldown, rewards, slashing, or authorized-voter windows; deactivation<=activation never active";

/// One lockout entry in a vote account, mirroring canonical
/// `Lockout { slot, confirmation_count }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lockout {
    pub slot: u64,
    pub confirmation_count: u32,
}

/// Mirrors canonical epoch-credits entry `(epoch, credits, prev_credits)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochCredit {
    pub epoch: u64,
    pub credits: u64,
    pub prev_credits: u64,
}

/// Mirrors canonical vote-account last timestamp `(slot, timestamp)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteTimestamp {
    pub slot: u64,
    pub timestamp: i64,
}

/// Vote-account data model, field-for-field in the shape of canonical
/// `VoteState` (see module mapping table for what is *not* modelled:
/// account layout decoding, authorized-voter epoch windows, rewards).
///
/// Identity distinction that matters canonically and is preserved
/// here: stake delegates to `vote_pubkey`, while leader-schedule
/// identity is `node_pubkey`. [`derive_stake_snapshot`] keys stake by
/// node pubkey for exactly that reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteAccount {
    pub vote_pubkey: ValidatorId,
    pub node_pubkey: ValidatorId,
    pub authorized_voter: ValidatorId,
    pub authorized_withdrawer: ValidatorId,
    /// Commission as a whole percent, `0..=100` (canonical encoding).
    pub commission_percent: u8,
    /// Active lockout tower, oldest first, at most 31 entries.
    pub votes: Vec<Lockout>,
    pub root_slot: Option<u64>,
    pub epoch_credits: Vec<EpochCredit>,
    pub last_timestamp: Option<VoteTimestamp>,
}

impl VoteAccount {
    /// Structural validation only; authenticates nothing.
    pub fn validate(&self) -> Result<(), ConsensusModelError> {
        if self.commission_percent > 100 {
            return Err(ConsensusModelError::InvalidCommissionPercent(
                self.commission_percent,
            ));
        }
        if self.epoch_credits.len() > MAX_EPOCH_CREDITS {
            return Err(ConsensusModelError::InputTooLarge("epoch credits"));
        }
        if self.votes.len() > LEGACY_TOWER_MAX_ACTIVE_VOTES {
            return Err(ConsensusModelError::InvalidVoteAccount(
                "active tower exceeds 31 votes",
            ));
        }
        for pair in self.votes.windows(2) {
            if pair[1].slot <= pair[0].slot {
                return Err(ConsensusModelError::InvalidVoteAccount(
                    "lockout slots not strictly increasing",
                ));
            }
            // Older votes have been confirmed at least as many times
            // as newer ones; a rise toward the tip is malformed.
            if pair[1].confirmation_count > pair[0].confirmation_count {
                return Err(ConsensusModelError::InvalidVoteAccount(
                    "confirmation count rises toward tower tip",
                ));
            }
        }
        for vote in &self.votes {
            // Count 32 roots and leaves the tower, so an *active*
            // entry above 31 is inconsistent data.
            if vote.confirmation_count == 0
                || vote.confirmation_count >= LEGACY_TOWER_ROOT_CONFIRMATION_COUNT
            {
                return Err(ConsensusModelError::InvalidVoteAccount(
                    "active confirmation count outside 1..=31",
                ));
            }
        }
        if let (Some(root), Some(first)) = (self.root_slot, self.votes.first())
            && root >= first.slot
        {
            return Err(ConsensusModelError::InvalidVoteAccount(
                "root slot is not before first active vote",
            ));
        }
        for pair in self.epoch_credits.windows(2) {
            if pair[1].epoch <= pair[0].epoch {
                return Err(ConsensusModelError::InvalidVoteAccount(
                    "epoch credits epochs not strictly increasing",
                ));
            }
        }
        for credit in &self.epoch_credits {
            if credit.credits < credit.prev_credits {
                return Err(ConsensusModelError::InvalidVoteAccount(
                    "epoch credits below prev_credits",
                ));
            }
        }
        Ok(())
    }

    pub fn latest_vote_slot(&self) -> Option<u64> {
        self.votes.last().map(|v| v.slot)
    }

    /// Earliest slot at which every active lockout has expired
    /// (lockout arithmetic only, as in [`LegacyVoteTower`]).
    pub fn earliest_conflicting_slot(&self) -> Option<u64> {
        self.votes
            .iter()
            .filter_map(|v| lockout_slots(v.confirmation_count).map(|l| v.slot.saturating_add(l)))
            .max()
    }

    /// Converts the tower portion to the arithmetic tower model.
    pub fn to_legacy_tower(&self) -> Result<LegacyVoteTower, ConsensusModelError> {
        self.validate()?;
        Ok(LegacyVoteTower {
            root_slot: self.root_slot,
            // Slot-only shape: no root hashes, ancestry unverified,
            // further pushes refused.
            root: None,
            votes: self
                .votes
                .iter()
                .map(|v| LegacyTowerVote {
                    slot: v.slot,
                    confirmation_count: v.confirmation_count,
                    root: None,
                    parent_root: None,
                })
                .collect(),
        })
    }
}

/// One stake account's delegation to a vote account (shape only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StakeDelegation {
    pub stake_pubkey: ValidatorId,
    /// The vote account delegated to (not the node identity).
    pub voter_pubkey: ValidatorId,
    pub stake_lamports: u64,
    pub activation_epoch: u64,
    pub deactivation_epoch: Option<u64>,
}

impl StakeDelegation {
    /// Simplified epoch-window activity: active from
    /// `activation_epoch` until (not including) `deactivation_epoch`.
    /// Canonical effective stake ramps through warmup/cooldown; that
    /// ramp is explicitly not modelled ([`STAKE_DERIVATION_LABEL`]).
    pub fn is_active_in_epoch(&self, epoch: u64) -> bool {
        self.activation_epoch <= epoch && self.deactivation_epoch.is_none_or(|d| epoch < d)
    }
}

/// Derives a [`StakeSnapshot`] for `epoch` from vote accounts and
/// stake delegations, aggregating active delegated stake per **node**
/// pubkey. Every supplied vote account appears (zero-stake included,
/// so it can never be drawn as leader); delegations to unknown vote
/// accounts and duplicate vote/node identities are rejected.
pub fn derive_stake_snapshot(
    epoch: u64,
    vote_accounts: &[VoteAccount],
    delegations: &[StakeDelegation],
) -> Result<StakeSnapshot, ConsensusModelError> {
    // Bound inputs.
    if vote_accounts.len() > 100_000 || delegations.len() > 1_000_000 {
        return Err(ConsensusModelError::InvalidVoteAccount(
            "stake derivation input too large",
        ));
    }
    let mut node_by_vote: BTreeMap<ValidatorId, ValidatorId> = BTreeMap::new();
    let mut stake_by_node: BTreeMap<ValidatorId, u64> = BTreeMap::new();
    for account in vote_accounts {
        account.validate()?;
        if node_by_vote
            .insert(account.vote_pubkey, account.node_pubkey)
            .is_some()
            || stake_by_node.insert(account.node_pubkey, 0).is_some()
        {
            return Err(ConsensusModelError::DuplicateVoteAccount(
                account.vote_pubkey,
            ));
        }
    }
    let mut seen_stake_accounts: BTreeSet<ValidatorId> = BTreeSet::new();
    for delegation in delegations {
        // Duplicate stake account is an error, never
        // first-wins (an inactive first record must not suppress
        // the real active delegation).
        if !seen_stake_accounts.insert(delegation.stake_pubkey) {
            return Err(ConsensusModelError::DuplicateStakeAccount(
                delegation.stake_pubkey,
            ));
        }
        if !delegation.is_active_in_epoch(epoch)
            && !node_by_vote.contains_key(&delegation.voter_pubkey)
        {
            continue;
        }
        let node = node_by_vote.get(&delegation.voter_pubkey).ok_or(
            ConsensusModelError::UnknownVoteAccount(delegation.voter_pubkey),
        )?;
        if delegation.is_active_in_epoch(epoch) {
            let total = stake_by_node.get_mut(node).expect("node inserted above");
            *total = total
                .checked_add(delegation.stake_lamports)
                .ok_or(ConsensusModelError::StakeOverflow)?;
        }
    }
    let mut snapshot = StakeSnapshot::new(
        epoch,
        stake_by_node
            .into_iter()
            .map(|(validator, stake_lamports)| StakeEntry {
                validator,
                stake_lamports,
            })
            .collect(),
    )?;
    // Simplifications travel with the snapshot value itself.
    snapshot.derivation_label = Some(STAKE_DERIVATION_LABEL);
    Ok(snapshot)
}

/// Imports a leader schedule in the canonical `getLeaderSchedule`
/// shape: validator identity -> slot indices **relative to the epoch
/// start**. Converts to absolute 4-slot windows, rejecting
/// out-of-range indices, duplicate/missing slots, and any leader
/// change inside a window. Shape validation only: this cannot verify
/// the source was honest, current, or for this epoch.
pub fn import_leader_schedule(
    epoch: u64,
    first_slot: u64,
    slots_per_epoch: u64,
    relative_indices: &BTreeMap<ValidatorId, Vec<u64>>,
) -> Result<LeaderSchedule, ConsensusModelError> {
    if slots_per_epoch == 0 {
        return Err(ConsensusModelError::ZeroSlotsPerEpoch);
    }
    if slots_per_epoch > REFERENCE_SLOTS_PER_EPOCH * 10 {
        return Err(ConsensusModelError::SlotsPerEpochTooLarge(slots_per_epoch));
    }
    first_slot
        .checked_add(slots_per_epoch)
        .ok_or(ConsensusModelError::SlotRangeOverflow)?;
    // No vec![None; slots_per_epoch] allocation. Validate
    // ranges/count first, store only supplied indices in a map.
    let total_indices: usize = relative_indices.values().map(|v| v.len()).sum();
    let mut leader_by_offset: BTreeMap<u64, ValidatorId> = BTreeMap::new();
    for (validator, indices) in relative_indices {
        for &index in indices {
            if index >= slots_per_epoch {
                return Err(ConsensusModelError::LeaderScheduleIndexOutOfRange {
                    index,
                    slots_per_epoch,
                });
            }
            if leader_by_offset.insert(index, *validator).is_some() {
                return Err(ConsensusModelError::DuplicateLeaderSlot(first_slot + index));
            }
            // Distinct in-range indices cannot exceed slots_per_epoch;
            // duplicates error above, so the map stays bounded by the
            // epoch size and total_indices is never materialised.
            let _ = total_indices;
        }
    }
    let mut windows = Vec::new();
    let mut offset = 0u64;
    while offset < slots_per_epoch {
        let leader = leader_by_offset
            .get(&offset)
            .copied()
            .ok_or(ConsensusModelError::MissingLeaderSlot(first_slot + offset))?;
        let slot_count = LEADER_WINDOW_SLOTS.min(slots_per_epoch - offset);
        for i in 1..slot_count {
            match leader_by_offset.get(&(offset + i)) {
                None => {
                    return Err(ConsensusModelError::MissingLeaderSlot(
                        first_slot + offset + i,
                    ));
                }
                Some(other) if *other != leader => {
                    return Err(ConsensusModelError::LeaderWindowMisaligned {
                        slot: first_slot + offset + i,
                    });
                }
                Some(_) => {}
            }
        }
        windows.push(LeaderWindow {
            start_slot: first_slot + offset,
            slot_count,
            leader,
        });
        offset += slot_count;
    }
    LeaderSchedule::new(
        epoch,
        first_slot,
        slots_per_epoch,
        ScheduleProvenance::ImportedCanonical,
        windows,
    )
}

/// Alpenglow vote kinds as data labels (SIMD-0326): round 1 is
/// notarize-or-skip; round 2 is finalize, or the safe-to-notar /
/// safe-to-skip fallback votes. Certificate *threshold arithmetic*
/// per kind is modelled by [`evaluate_alpenglow_certificates`]; BLS
/// aggregation, vote authentication, timing, and Rotor are not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AlpenglowVoteKind {
    Notarize,
    Finalize,
    Skip,
    NotarizeFallback,
    SkipFallback,
}

impl AlpenglowVoteKind {
    /// Voting round per SIMD-0326 (1 = notarize/skip, 2 = finalize
    /// and fallbacks).
    pub fn round(&self) -> u8 {
        match self {
            AlpenglowVoteKind::Notarize | AlpenglowVoteKind::Skip => 1,
            AlpenglowVoteKind::Finalize
            | AlpenglowVoteKind::NotarizeFallback
            | AlpenglowVoteKind::SkipFallback => 2,
        }
    }

    /// Whether this kind votes for a specific block root.
    pub fn requires_root(&self) -> bool {
        matches!(
            self,
            AlpenglowVoteKind::Notarize
                | AlpenglowVoteKind::Finalize
                | AlpenglowVoteKind::NotarizeFallback
        )
    }
}

/// One Alpenglow-shaped vote. `root` is required for
/// notarize/finalize/notarize-fallback and must be absent for
/// skip/skip-fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlpenglowVote {
    pub validator: ValidatorId,
    pub slot: u64,
    pub kind: AlpenglowVoteKind,
    pub root: Option<BlockRoot>,
}

impl AlpenglowVote {
    pub fn validate(&self) -> Result<(), ConsensusModelError> {
        match (self.kind.requires_root(), self.root) {
            (false, Some(_)) => Err(ConsensusModelError::InvalidAlpenglowVote(
                "skip vote carries a root",
            )),
            (true, None) => Err(ConsensusModelError::InvalidAlpenglowVote(
                "notarize/finalize vote without a root",
            )),
            // All-zero root is a sentinel, never a block root.
            (true, Some(root)) if root == [0u8; 32] => {
                Err(ConsensusModelError::InvalidAlpenglowVote(
                    "root-bearing vote carries all-zero root sentinel",
                ))
            }
            _ => Ok(()),
        }
    }
}

/// Model conflict classification between two votes. **Model rules
/// only** — not canonical equivocation/slashing evidence, which needs
/// authenticated votes and the real protocol rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteConflictKind {
    /// Same validator and slot, root-bearing votes for different roots.
    ConflictingRoots,
    /// Same validator and slot, a root-bearing vote and a skip vote.
    RootVoteAndSkipSameSlot,
}

/// Classifies a vote pair: `None` for different validators/slots,
/// exact duplicates, notarize->finalize progression on one root, and
/// fallback transitions (skip -> notarize-fallback, notarize ->
/// skip-fallback), which SIMD-0326 defines as legitimate round-2
/// moves under its safe-to-notar/safe-to-skip conditions. Those
/// conditions themselves are not modelled, so `None` here means "not
/// a model conflict", never "canonically valid".
pub fn alpenglow_equivocation(a: &AlpenglowVote, b: &AlpenglowVote) -> Option<VoteConflictKind> {
    if a.validator != b.validator || a.slot != b.slot {
        return None;
    }
    let is_fallback = |k: AlpenglowVoteKind| {
        matches!(
            k,
            AlpenglowVoteKind::NotarizeFallback | AlpenglowVoteKind::SkipFallback
        )
    };
    match (a.root, b.root) {
        (Some(x), Some(y)) if x != y => Some(VoteConflictKind::ConflictingRoots),
        (Some(_), None) | (None, Some(_)) if !is_fallback(a.kind) && !is_fallback(b.kind) => {
            Some(VoteConflictKind::RootVoteAndSkipSameSlot)
        }
        _ => None,
    }
}

/// Label for fork-choice scoring output.
pub const FORK_CHOICE_MODEL_LABEL: &str =
    "heaviest-subtree-inspired fork-choice model only: not Solana fork choice, no custom consensus";

/// One block in a fork tree, as data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkBlock {
    pub slot: u64,
    pub root: BlockRoot,
    pub parent_root: Option<BlockRoot>,
}

/// Validated fork tree: unique roots, known parents, parent slot
/// strictly before child slot (which also makes cycles impossible).
/// Multiple roots per slot and multiple genesis blocks are allowed —
/// competing forks are the point of the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkTree {
    blocks: BTreeMap<BlockRoot, ForkBlock>,
    children: BTreeMap<BlockRoot, Vec<BlockRoot>>,
}

impl ForkTree {
    pub fn new(blocks: Vec<ForkBlock>) -> Result<Self, ConsensusModelError> {
        if blocks.len() > MAX_FORK_BLOCKS {
            return Err(ConsensusModelError::InputTooLarge("fork blocks"));
        }
        let mut by_root: BTreeMap<BlockRoot, ForkBlock> = BTreeMap::new();
        for block in blocks {
            if by_root.insert(block.root, block).is_some() {
                return Err(ConsensusModelError::DuplicateForkBlock(block.root));
            }
        }
        let mut children: BTreeMap<BlockRoot, Vec<BlockRoot>> = BTreeMap::new();
        for block in by_root.values() {
            if let Some(parent_root) = block.parent_root {
                let parent = by_root
                    .get(&parent_root)
                    .ok_or(ConsensusModelError::UnknownForkParent(parent_root))?;
                if parent.slot >= block.slot {
                    return Err(ConsensusModelError::ForkParentNotEarlier {
                        parent_slot: parent.slot,
                        child_slot: block.slot,
                    });
                }
                children.entry(parent_root).or_default().push(block.root);
            }
        }
        Ok(Self {
            blocks: by_root,
            children,
        })
    }

    pub fn block(&self, root: &BlockRoot) -> Option<&ForkBlock> {
        self.blocks.get(root)
    }

    pub fn blocks(&self) -> impl Iterator<Item = &ForkBlock> {
        self.blocks.values()
    }

    /// Blocks with no children, ordered by root bytes.
    pub fn leaves(&self) -> Vec<&ForkBlock> {
        self.blocks
            .values()
            .filter(|b| !self.children.contains_key(&b.root))
            .collect()
    }

    /// `root` and every ancestor, tip first. Empty for unknown root.
    pub fn ancestors_inclusive(&self, root: BlockRoot) -> Vec<BlockRoot> {
        let mut out = Vec::new();
        let mut cursor = Some(root);
        while let Some(current) = cursor {
            match self.blocks.get(&current) {
                Some(block) => {
                    out.push(current);
                    cursor = block.parent_root;
                }
                None => break,
            }
        }
        out
    }

    pub fn is_ancestor_or_self(&self, ancestor: BlockRoot, descendant: BlockRoot) -> bool {
        self.ancestors_inclusive(descendant).contains(&ancestor)
    }
}

/// One validator's fork vote as data (supporting votes only; stance
/// and rounds live in [`VoteEntry`] / the runtime simulation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkVote {
    pub validator: ValidatorId,
    pub slot: u64,
    pub root: BlockRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkScore {
    pub root: BlockRoot,
    pub slot: u64,
    /// Stake whose latest counted vote is in this block's subtree.
    pub subtree_stake: u128,
    pub is_leaf: bool,
    /// Eligible to be chosen (leaf, and descendant-or-self of the
    /// finalized root when one was supplied).
    pub eligible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkChoiceModelReport {
    /// Every block, best first: eligible leaves by subtree stake,
    /// then slot, then smallest root bytes; ineligible/non-leaf after.
    pub ranked: Vec<ForkScore>,
    /// `None` when no leaf is eligible (e.g. every leaf conflicts
    /// with the supplied finalized root): the model refuses to pick
    /// a conflicting fork rather than guessing.
    pub chosen_root: Option<BlockRoot>,
    /// Validators excluded for voting two roots in one slot.
    pub equivocating_validators: Vec<ValidatorId>,
    /// Votes excluded as stale (older than `max_vote_age_slots`).
    pub stale_votes_excluded: usize,
    /// Future/unknown/mismatched votes quarantined.
    pub invalid_votes_excluded: usize,
    pub label: &'static str,
}

/// Heaviest-subtree-inspired fork-choice **model** scoring.
///
/// Rules (documented model rules, not Solana's fork choice):
/// stale votes (`current_slot - vote.slot > max_vote_age_slots`) are
/// excluded and counted; future votes, unknown validators/blocks, and
/// slot mismatches are quarantined and counted; a validator voting
/// two roots in one slot is an equivocator and *all* its votes are
/// excluded, so a double vote can never swing the choice — conflict
/// evidence for a snapshot-known validator is recorded before
/// stale/invalid quarantine, so a second root that is unknown,
/// slot-mismatched, or future-dated still excludes the first vote
/// (same rule as the shared decision core); otherwise each
/// validator's latest vote contributes its stake once, to that block
/// and every ancestor. The chosen leaf is the eligible leaf with the
/// most subtree stake (ties: higher slot, then smallest root bytes).
pub fn score_fork_choice(
    snapshot: &StakeSnapshot,
    tree: &ForkTree,
    votes: &[ForkVote],
    finalized_root: Option<BlockRoot>,
    current_slot: u64,
    max_vote_age_slots: u64,
) -> Result<ForkChoiceModelReport, ConsensusModelError> {
    if votes.len() > MAX_FORK_VOTES {
        return Err(ConsensusModelError::InputTooLarge("fork votes"));
    }
    if let Some(root) = finalized_root
        && tree.block(&root).is_none()
    {
        return Err(ConsensusModelError::UnknownForkBlock(root));
    }
    let mut stale_votes_excluded = 0usize;
    let mut invalid_votes_excluded = 0usize;
    let mut roots_by_validator_slot: BTreeMap<(ValidatorId, u64), BTreeSet<BlockRoot>> =
        BTreeMap::new();
    let mut latest_by_validator: BTreeMap<ValidatorId, (u64, BlockRoot)> = BTreeMap::new();
    for vote in votes {
        // Equivocation detection BEFORE stale/invalid quarantine
        // Equivocating in an old slot then voting
        // fresh stays excluded, and a second root in one slot that
        // is unknown to the tree, slot-mismatched, or future-dated
        // still excludes the validator's counted vote — otherwise
        // the quarantined half of a double vote would let the
        // first half swing the choice. Only snapshot-known
        // validators are recorded: an unknown identity must not
        // manufacture an equivocator entry (its stake never counts
        // either way).
        if snapshot.stake_of(&vote.validator).is_some() {
            roots_by_validator_slot
                .entry((vote.validator, vote.slot))
                .or_default()
                .insert(vote.root);
        }
        // Quarantine bad votes; never fail the whole report.
        let block = tree.block(&vote.root);
        if vote.slot > current_slot
            || block.is_none_or(|b| b.slot != vote.slot)
            || snapshot.stake_of(&vote.validator).is_none()
        {
            invalid_votes_excluded += 1;
            continue;
        }
        if current_slot - vote.slot > max_vote_age_slots {
            stale_votes_excluded += 1;
            continue;
        }
        let latest = latest_by_validator
            .entry(vote.validator)
            .or_insert((vote.slot, vote.root));
        if vote.slot > latest.0 {
            *latest = (vote.slot, vote.root);
        }
    }
    let equivocating_validators: Vec<ValidatorId> = roots_by_validator_slot
        .iter()
        .filter(|(_, roots)| roots.len() > 1)
        .map(|((validator, _), _)| *validator)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let equivocating: BTreeSet<ValidatorId> = equivocating_validators.iter().copied().collect();

    // One post-order pass (slot-descending propagation to
    // parents) instead of per-validator ancestor walks.
    let mut subtree_stake: BTreeMap<BlockRoot, u128> =
        tree.blocks().map(|b| (b.root, 0u128)).collect();
    for (validator, (_, root)) in &latest_by_validator {
        if equivocating.contains(validator) {
            continue;
        }
        let stake = snapshot.stake_of(validator).unwrap_or(0) as u128;
        *subtree_stake.get_mut(root).expect("vote root in tree") += stake;
    }
    let mut by_slot_desc: Vec<&ForkBlock> = tree.blocks().collect();
    by_slot_desc.sort_by_key(|b| std::cmp::Reverse(b.slot));
    for block in by_slot_desc {
        if let Some(parent) = block.parent_root {
            let stake = subtree_stake[&block.root];
            *subtree_stake.get_mut(&parent).expect("parent in tree") += stake;
        }
    }
    // Eligible set: descendants-or-self of finalized root, one DFS.
    let eligible_set: Option<BTreeSet<BlockRoot>> = finalized_root.map(|fin| {
        let mut set = BTreeSet::new();
        let mut stack = vec![fin];
        while let Some(root) = stack.pop() {
            if set.insert(root)
                && let Some(children) = tree.children.get(&root)
            {
                stack.extend(children.iter().copied());
            }
        }
        set
    });
    let leaf_roots: BTreeSet<BlockRoot> = tree.leaves().iter().map(|b| b.root).collect();
    let mut ranked: Vec<ForkScore> = tree
        .blocks()
        .map(|block| {
            let is_leaf = leaf_roots.contains(&block.root);
            let eligible = is_leaf
                && eligible_set
                    .as_ref()
                    .is_none_or(|set| set.contains(&block.root));
            ForkScore {
                root: block.root,
                slot: block.slot,
                subtree_stake: subtree_stake[&block.root],
                is_leaf,
                eligible,
            }
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.eligible
            .cmp(&a.eligible)
            .then_with(|| b.subtree_stake.cmp(&a.subtree_stake))
            .then_with(|| b.slot.cmp(&a.slot))
            .then_with(|| a.root.cmp(&b.root))
    });
    // Chosen implies positive support.
    let chosen_root = ranked
        .iter()
        .find(|s| s.eligible && s.subtree_stake > 0)
        .map(|s| s.root);
    Ok(ForkChoiceModelReport {
        ranked,
        chosen_root,
        equivocating_validators,
        stale_votes_excluded,
        invalid_votes_excluded,
        label: FORK_CHOICE_MODEL_LABEL,
    })
}

/// SplitMix64: deterministic seeded draw source for the simulation.
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(stakes: &[u64]) -> StakeSnapshot {
        StakeSnapshot::new(
            7,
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

    #[test]
    fn snapshot_canonicalises_and_validates() {
        let a = StakeSnapshot::new(
            1,
            vec![
                StakeEntry {
                    validator: sim_validator(2),
                    stake_lamports: 30,
                },
                StakeEntry {
                    validator: sim_validator(1),
                    stake_lamports: 70,
                },
            ],
        )
        .unwrap();
        assert_eq!(a.entries()[0].validator, sim_validator(1));
        assert_eq!(a.total_stake(), 100);
        assert_eq!(a.share_bps(&sim_validator(1)), Some(7_000));
        assert_eq!(a.share_bps(&sim_validator(99)), None);
        assert_eq!(
            StakeSnapshot::new(1, vec![]).unwrap_err(),
            ConsensusModelError::EmptyStakeSnapshot
        );
        assert_eq!(
            StakeSnapshot::new(
                1,
                vec![
                    StakeEntry {
                        validator: sim_validator(1),
                        stake_lamports: 1
                    },
                    StakeEntry {
                        validator: sim_validator(1),
                        stake_lamports: 2
                    },
                ],
            )
            .unwrap_err(),
            ConsensusModelError::DuplicateValidator(sim_validator(1))
        );
        assert_eq!(
            StakeSnapshot::new(
                1,
                vec![StakeEntry {
                    validator: sim_validator(1),
                    stake_lamports: 0
                }],
            )
            .unwrap_err(),
            ConsensusModelError::ZeroTotalStake
        );
    }

    #[test]
    fn simulation_is_deterministic_and_labelled() {
        let snap = snapshot(&[50, 30, 20]);
        let s1 = simulate_leader_schedule(&snap, 1_000, 4_000, 42).unwrap();
        let s2 = simulate_leader_schedule(&snap, 1_000, 4_000, 42).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(
            s1.provenance,
            ScheduleProvenance::SimulationSeeded { seed: 42 }
        );
        assert!(s1.provenance.is_simulation());
        assert_eq!(s1.label(), SIMULATION_LABEL);
        // A different seed gives a different draw (fixed seeds: exact).
        let s3 = simulate_leader_schedule(&snap, 1_000, 4_000, 43).unwrap();
        assert_ne!(s1.windows(), s3.windows());
    }

    #[test]
    fn simulation_windows_cover_epoch_in_fours() {
        let snap = snapshot(&[1, 1]);
        let s = simulate_leader_schedule(&snap, 100, 402, 9).unwrap();
        assert_eq!(s.windows().len(), 101); // 100 full + 1 partial (2 slots)
        assert_eq!(s.windows()[100].slot_count, 2);
        for slot in 100..502 {
            assert!(s.leader_at(slot).is_some(), "slot {slot} uncovered");
        }
        assert_eq!(s.leader_at(99), None);
        assert_eq!(s.leader_at(502), None);
        let total: u64 = s.slot_counts().values().sum();
        assert_eq!(total, 402);
        // Every window leader leads its whole window.
        for w in s.windows() {
            for slot in w.start_slot..w.start_slot + w.slot_count {
                assert_eq!(s.leader_at(slot), Some(w.leader));
            }
        }
    }

    #[test]
    fn simulation_is_stake_proportional_and_zero_stake_never_leads() {
        // 90/10 split over 10,000 windows: deterministic draw must land
        // near 90% (tolerance is wide; the seed makes it exact).
        let snap = snapshot(&[90, 10, 0]);
        let s = simulate_leader_schedule(&snap, 0, 40_000, 1234).unwrap();
        let big = s.slot_count_for(&sim_validator(1));
        assert!(
            (34_000..=38_000).contains(&big),
            "90%-stake validator led {big}/40000 slots"
        );
        assert_eq!(s.slot_count_for(&sim_validator(3)), 0);
        assert!(!s.slot_counts().contains_key(&sim_validator(3)));
    }

    #[test]
    fn simulation_single_validator_leads_everything() {
        let snap = snapshot(&[5]);
        let s = simulate_leader_schedule(&snap, 8, 16, 0).unwrap();
        assert_eq!(s.slot_count_for(&sim_validator(1)), 16);
        assert!(s.windows().iter().all(|w| w.leader == sim_validator(1)));
    }

    #[test]
    fn imported_schedule_shape_validation() {
        let v = sim_validator(1);
        let ok = LeaderSchedule::new(
            3,
            0,
            8,
            ScheduleProvenance::ImportedCanonical,
            vec![
                LeaderWindow {
                    start_slot: 0,
                    slot_count: 4,
                    leader: v,
                },
                LeaderWindow {
                    start_slot: 4,
                    slot_count: 4,
                    leader: v,
                },
            ],
        )
        .unwrap();
        assert_eq!(ok.leader_at(7), Some(v));
        assert!(!ok.provenance.is_simulation());
        // Gap in coverage.
        assert!(matches!(
            LeaderSchedule::new(
                3,
                0,
                12,
                ScheduleProvenance::ImportedCanonical,
                vec![
                    LeaderWindow {
                        start_slot: 0,
                        slot_count: 4,
                        leader: v
                    },
                    LeaderWindow {
                        start_slot: 8,
                        slot_count: 4,
                        leader: v
                    },
                ],
            ),
            Err(ConsensusModelError::ScheduleCoverage { .. })
        ));
        // Non-final partial window.
        assert!(matches!(
            LeaderSchedule::new(
                3,
                0,
                8,
                ScheduleProvenance::ImportedCanonical,
                vec![
                    LeaderWindow {
                        start_slot: 0,
                        slot_count: 2,
                        leader: v
                    },
                    LeaderWindow {
                        start_slot: 2,
                        slot_count: 4,
                        leader: v
                    },
                ],
            ),
            Err(ConsensusModelError::InvalidWindowSize { .. })
        ));
        // Short coverage of the epoch.
        assert!(matches!(
            LeaderSchedule::new(
                3,
                0,
                12,
                ScheduleProvenance::ImportedCanonical,
                vec![LeaderWindow {
                    start_slot: 0,
                    slot_count: 4,
                    leader: v
                }],
            ),
            Err(ConsensusModelError::ScheduleCoverage { .. })
        ));
    }

    fn vote(v: u64, round: u8, for_block: bool) -> VoteEntry {
        VoteEntry {
            validator: sim_validator(v),
            round,
            for_block,
        }
    }

    #[test]
    fn finality_fast_threshold_boundary_is_exact() {
        // Exactly 80% meets the fast threshold; 79/100 does not, and
        // without round 2 it is not final by either path.
        let snap = snapshot(&[80, 20]);
        let tally = aggregate_votes(&snap, &[vote(1, 1, true)]).unwrap();
        assert_eq!(
            evaluate_finality(&tally).unwrap(),
            FinalityThresholdOutcome::FastThresholdMet
        );
        let snap = snapshot(&[79, 21]);
        let tally = aggregate_votes(&snap, &[vote(1, 1, true)]).unwrap();
        assert_eq!(
            evaluate_finality(&tally).unwrap(),
            FinalityThresholdOutcome::ThresholdNotMet
        );
    }

    #[test]
    fn finality_two_round_threshold_needs_both_rounds() {
        let snap = snapshot(&[60, 40]);
        // Exactly 60% in each round: met.
        let tally = aggregate_votes(&snap, &[vote(1, 1, true), vote(1, 2, true)]).unwrap();
        assert_eq!(
            evaluate_finality(&tally).unwrap(),
            FinalityThresholdOutcome::TwoRoundThresholdMet
        );
        // 60% then only 40% supporting in round 2: not met.
        let tally = aggregate_votes(
            &snap,
            &[vote(1, 1, true), vote(1, 2, false), vote(2, 2, true)],
        )
        .unwrap();
        assert_eq!(tally.round2_for_stake, Some(40));
        assert_eq!(
            evaluate_finality(&tally).unwrap(),
            FinalityThresholdOutcome::ThresholdNotMet
        );
        // Round 1 below 60% cannot be rescued by a strong round 2
        // short of the (round-1) fast path.
        let snap = snapshot(&[59, 41]);
        let tally = aggregate_votes(
            &snap,
            &[vote(1, 1, true), vote(1, 2, true), vote(2, 2, true)],
        )
        .unwrap();
        assert_eq!(
            evaluate_finality(&tally).unwrap(),
            FinalityThresholdOutcome::ThresholdNotMet
        );
    }

    #[test]
    fn vote_aggregation_rejects_double_counting_and_unknowns() {
        // Bad votes are quarantined, never double-counted
        // and never fail the whole batch.
        let snap = snapshot(&[50, 50]);
        let report = aggregate_votes_detailed(
            &snap,
            &[
                vote(1, 1, true),
                vote(1, 1, true),
                vote(9, 1, true),
                vote(1, 3, true),
            ],
        )
        .unwrap();
        assert_eq!(report.tally.round1_for_stake(), 50);
        assert_eq!(report.invalid_votes_excluded, 3);
        // Conflicting stances in one round exclude the validator.
        let report =
            aggregate_votes_detailed(&snap, &[vote(1, 1, true), vote(1, 1, false)]).unwrap();
        assert_eq!(report.tally.round1_for_stake(), 0);
        // Same validator in both rounds is legitimate.
        assert!(aggregate_votes(&snap, &[vote(1, 1, true), vote(1, 2, true)]).is_ok());
        // A hand-built tally claiming more stake than exists is rejected.
        assert_eq!(
            evaluate_finality(&VoteTally {
                total_stake: 100,
                round1_for_stake: 101,
                round2_for_stake: None,
            })
            .unwrap_err(),
            ConsensusModelError::VoteStakeExceedsTotal
        );
    }

    #[test]
    fn legacy_lockout_doubling_arithmetic() {
        assert_eq!(lockout_slots(0), None);
        assert_eq!(lockout_slots(1), Some(2));
        assert_eq!(lockout_slots(2), Some(4));
        assert_eq!(lockout_slots(3), Some(8));
        assert_eq!(lockout_slots(31), Some(1 << 31));
        assert_eq!(lockout_slots(32), Some(1 << 32));
        assert_eq!(lockout_slots(33), None);
        let v = LegacyTowerVote {
            slot: 100,
            confirmation_count: 1,
            root: None,
            parent_root: None,
        };
        assert_eq!(v.lockout_expiration_slot(), Some(102));
    }

    #[test]
    fn legacy_tower_confirmations_double_and_root_at_32() {
        let mut tower = LegacyVoteTower::new();
        let troot = |slot: u64| {
            let mut r = [0u8; 32];
            r[..8].copy_from_slice(&slot.to_le_bytes());
            r
        };
        for slot in 0..32u64 {
            let parent = (slot > 0).then(|| troot(slot - 1));
            let rooted = tower.push_vote(slot, troot(slot), parent).unwrap();
            if slot < 31 {
                assert_eq!(rooted, None);
            } else {
                // The 32nd descendant vote roots slot 0.
                assert_eq!(rooted, Some(0));
            }
            assert!(tower.votes().len() <= LEGACY_TOWER_MAX_ACTIVE_VOTES);
        }
        assert_eq!(tower.root_slot(), Some(0));
        assert_eq!(tower.votes().len(), 31);
        assert_eq!(tower.votes().front().unwrap().slot, 1);
        assert_eq!(tower.votes().front().unwrap().confirmation_count, 31);
        assert_eq!(tower.votes().back().unwrap().confirmation_count, 1);
        // Next vote roots slot 1; root only moves forward.
        assert_eq!(
            tower.push_vote(32, troot(32), Some(troot(31))).unwrap(),
            Some(1)
        );
        assert_eq!(tower.root_slot(), Some(1));
    }

    #[test]
    fn legacy_tower_lockout_expiry_and_monotonicity() {
        let mut tower = LegacyVoteTower::new();
        assert!(tower.conflicting_vote_allowed_at(0));
        let troot = |slot: u64| {
            let mut r = [0u8; 32];
            r[..8].copy_from_slice(&slot.to_le_bytes());
            r
        };
        tower.push_vote(10, troot(10), None).unwrap();
        // Fresh vote: lockout 2, expires at slot 12.
        assert_eq!(tower.earliest_conflicting_slot(), Some(12));
        assert!(!tower.conflicting_vote_allowed_at(11));
        assert!(tower.conflicting_vote_allowed_at(12));
        tower.push_vote(11, troot(11), Some(troot(10))).unwrap();
        // Slot-10 vote now has count 2 (lockout 4, expires 14);
        // slot-11 vote expires at 13. Tower bound is the max: 14.
        assert_eq!(tower.earliest_conflicting_slot(), Some(14));
        assert!(!tower.conflicting_vote_allowed_at(13));
        assert!(tower.conflicting_vote_allowed_at(14));
        // Non-monotonic votes are rejected, tower unchanged.
        assert_eq!(
            tower.push_vote(11, troot(11), Some(troot(10))).unwrap_err(),
            ConsensusModelError::NonMonotonicVoteSlot { last: 11, got: 11 }
        );
        assert_eq!(tower.votes().len(), 2);
    }
}

#[cfg(test)]
mod canonical_model_tests {
    use super::*;

    fn root(n: u64) -> BlockRoot {
        let mut r = [0u8; 32];
        r[..8].copy_from_slice(&n.to_le_bytes());
        r[8] = 0xE0;
        r
    }

    fn account(vote: u64, node: u64) -> VoteAccount {
        VoteAccount {
            vote_pubkey: sim_validator(vote),
            node_pubkey: sim_validator(node),
            authorized_voter: sim_validator(node),
            authorized_withdrawer: sim_validator(node),
            commission_percent: 5,
            votes: vec![
                Lockout {
                    slot: 10,
                    confirmation_count: 3,
                },
                Lockout {
                    slot: 11,
                    confirmation_count: 2,
                },
                Lockout {
                    slot: 12,
                    confirmation_count: 1,
                },
            ],
            root_slot: Some(9),
            epoch_credits: vec![EpochCredit {
                epoch: 6,
                credits: 100,
                prev_credits: 90,
            }],
            last_timestamp: Some(VoteTimestamp {
                slot: 12,
                timestamp: 1_700_000_000,
            }),
        }
    }

    #[test]
    fn vote_account_validation_and_tower_conversion() {
        let a = account(101, 1);
        a.validate().unwrap();
        assert_eq!(a.latest_vote_slot(), Some(12));
        // Expirations: 10+8, 11+4, 12+2 -> max 18.
        assert_eq!(a.earliest_conflicting_slot(), Some(18));
        let tower = a.to_legacy_tower().unwrap();
        assert_eq!(tower.root_slot(), Some(9));
        assert_eq!(tower.votes().len(), 3);
        assert_eq!(tower.earliest_conflicting_slot(), Some(18));

        let mut bad = account(101, 1);
        bad.commission_percent = 101;
        assert_eq!(
            bad.validate().unwrap_err(),
            ConsensusModelError::InvalidCommissionPercent(101)
        );
        let mut bad = account(101, 1);
        bad.votes[1].slot = 10;
        assert!(matches!(
            bad.validate(),
            Err(ConsensusModelError::InvalidVoteAccount(_))
        ));
        let mut bad = account(101, 1);
        bad.votes[2].confirmation_count = 9; // rises toward tip
        assert!(bad.validate().is_err());
        let mut bad = account(101, 1);
        bad.votes[0].confirmation_count = 32; // should have rooted/left
        assert!(bad.validate().is_err());
        let mut bad = account(101, 1);
        bad.root_slot = Some(10);
        assert!(bad.validate().is_err());
        let mut bad = account(101, 1);
        bad.epoch_credits[0].credits = 80; // below prev_credits
        assert!(bad.validate().is_err());
    }

    fn delegation(
        stake_acct: u64,
        voter: u64,
        stake: u64,
        act: u64,
        deact: Option<u64>,
    ) -> StakeDelegation {
        StakeDelegation {
            stake_pubkey: sim_validator(stake_acct),
            voter_pubkey: sim_validator(voter),
            stake_lamports: stake,
            activation_epoch: act,
            deactivation_epoch: deact,
        }
    }

    #[test]
    fn stake_snapshot_derived_by_node_identity() {
        // Vote keys 101/102, node identities 1/2: snapshot keys nodes.
        let accounts = vec![account(101, 1), account(102, 2)];
        let delegations = vec![
            delegation(201, 101, 60, 5, None),
            delegation(202, 101, 20, 7, None), // activates epoch 7
            delegation(203, 102, 20, 5, Some(7)), // deactivates epoch 7
            delegation(204, 102, 5, 5, None),
        ];
        let snap = derive_stake_snapshot(7, &accounts, &delegations).unwrap();
        assert_eq!(snap.stake_of(&sim_validator(1)), Some(80));
        assert_eq!(snap.stake_of(&sim_validator(2)), Some(5));
        assert_eq!(snap.stake_of(&sim_validator(101)), None);
        assert_eq!(snap.total_stake(), 85);
        // Unknown vote account and duplicate accounts rejected.
        assert!(matches!(
            derive_stake_snapshot(7, &accounts, &[delegation(9, 999, 1, 0, None)]),
            Err(ConsensusModelError::UnknownVoteAccount(_))
        ));
        assert!(matches!(
            derive_stake_snapshot(7, &[account(101, 1), account(101, 2)], &[]),
            Err(ConsensusModelError::DuplicateVoteAccount(_))
        ));
        assert!(STAKE_DERIVATION_LABEL.contains("no warmup/cooldown"));
    }

    #[test]
    fn import_get_leader_schedule_shape() {
        let mut rel: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
        rel.insert(sim_validator(1), vec![0, 1, 2, 3, 8, 9]);
        rel.insert(sim_validator(2), vec![4, 5, 6, 7]);
        let sched = import_leader_schedule(7, 1_000, 10, &rel).unwrap();
        assert_eq!(sched.provenance, ScheduleProvenance::ImportedCanonical);
        assert_eq!(sched.windows().len(), 3); // 4 + 4 + final partial 2
        assert_eq!(sched.leader_at(1_000), Some(sim_validator(1)));
        assert_eq!(sched.leader_at(1_005), Some(sim_validator(2)));
        assert_eq!(sched.leader_at(1_009), Some(sim_validator(1)));

        // Mid-window leader change is malformed canonical shape.
        let mut bad: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
        bad.insert(sim_validator(1), vec![0, 1]);
        bad.insert(sim_validator(2), vec![2, 3]);
        assert!(matches!(
            import_leader_schedule(7, 0, 4, &bad),
            Err(ConsensusModelError::LeaderWindowMisaligned { slot: 2 })
        ));
        // Duplicate, missing, out-of-range, absurd epoch.
        let mut dup: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
        dup.insert(sim_validator(1), vec![0, 1, 2, 3]);
        dup.insert(sim_validator(2), vec![3]);
        assert!(matches!(
            import_leader_schedule(7, 0, 4, &dup),
            Err(ConsensusModelError::DuplicateLeaderSlot(3))
        ));
        let mut missing: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
        missing.insert(sim_validator(1), vec![0, 1, 2]);
        assert!(matches!(
            import_leader_schedule(7, 0, 4, &missing),
            Err(ConsensusModelError::MissingLeaderSlot(3))
        ));
        let mut oor: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
        oor.insert(sim_validator(1), vec![0, 1, 2, 4]);
        assert!(matches!(
            import_leader_schedule(7, 0, 4, &oor),
            Err(ConsensusModelError::LeaderScheduleIndexOutOfRange { .. })
        ));
        assert!(matches!(
            import_leader_schedule(7, 0, u64::MAX, &oor),
            Err(ConsensusModelError::SlotsPerEpochTooLarge(_))
        ));
    }

    #[test]
    fn alpenglow_vote_shape_and_conflicts() {
        let v = |kind, r| AlpenglowVote {
            validator: sim_validator(1),
            slot: 50,
            kind,
            root: r,
        };
        v(AlpenglowVoteKind::Notarize, Some(root(1)))
            .validate()
            .unwrap();
        v(AlpenglowVoteKind::Skip, None).validate().unwrap();
        assert!(
            v(AlpenglowVoteKind::Skip, Some(root(1)))
                .validate()
                .is_err()
        );
        assert!(v(AlpenglowVoteKind::Finalize, None).validate().is_err());
        // Notarize -> finalize same root: progression, not conflict.
        assert_eq!(
            alpenglow_equivocation(
                &v(AlpenglowVoteKind::Notarize, Some(root(1))),
                &v(AlpenglowVoteKind::Finalize, Some(root(1)))
            ),
            None
        );
        // Double notarize different roots: conflict.
        assert_eq!(
            alpenglow_equivocation(
                &v(AlpenglowVoteKind::Notarize, Some(root(1))),
                &v(AlpenglowVoteKind::Notarize, Some(root(2)))
            ),
            Some(VoteConflictKind::ConflictingRoots)
        );
        assert_eq!(
            alpenglow_equivocation(
                &v(AlpenglowVoteKind::Finalize, Some(root(1))),
                &v(AlpenglowVoteKind::Skip, None)
            ),
            Some(VoteConflictKind::RootVoteAndSkipSameSlot)
        );
    }

    fn snap(stakes: &[u64]) -> StakeSnapshot {
        StakeSnapshot::new(
            7,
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

    /// genesis g@0 -> a@1 -> a2@2 ; g -> b@1 -> b2@2
    fn tree() -> ForkTree {
        ForkTree::new(vec![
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
                slot: 2,
                root: root(2),
                parent_root: Some(root(1)),
            },
            ForkBlock {
                slot: 1,
                root: root(3),
                parent_root: Some(root(0)),
            },
            ForkBlock {
                slot: 2,
                root: root(4),
                parent_root: Some(root(3)),
            },
        ])
        .unwrap()
    }

    fn fv(v: u64, slot: u64, r: u64) -> ForkVote {
        ForkVote {
            validator: sim_validator(v),
            slot,
            root: root(r),
        }
    }

    #[test]
    fn fork_choice_heaviest_subtree_and_ancestors() {
        let report = score_fork_choice(
            &snap(&[60, 40]),
            &tree(),
            &[fv(1, 2, 2), fv(2, 2, 4)],
            None,
            2,
            100,
        )
        .unwrap();
        assert_eq!(report.chosen_root, Some(root(2)));
        assert_eq!(report.label, FORK_CHOICE_MODEL_LABEL);
        let score = |r: u64| {
            report
                .ranked
                .iter()
                .find(|s| s.root == root(r))
                .unwrap()
                .subtree_stake
        };
        assert_eq!(score(2), 60);
        assert_eq!(score(1), 60); // ancestor inherits subtree stake
        assert_eq!(score(0), 100);
        assert_eq!(score(4), 40);
        // Latest vote only: v1 moving a@1 -> b2@2 moves all its stake.
        let report = score_fork_choice(
            &snap(&[60, 40]),
            &tree(),
            &[fv(1, 1, 1), fv(1, 2, 4), fv(2, 2, 2)],
            None,
            2,
            100,
        )
        .unwrap();
        assert_eq!(report.chosen_root, Some(root(4)));
    }

    #[test]
    fn fork_choice_adversarial_double_vote_stale_and_finalized() {
        // v1 (60) double-votes both roots at slot 2: excluded entirely,
        // so v2's 40 on b2 decides. Double vote cannot swing choice.
        let report = score_fork_choice(
            &snap(&[60, 40]),
            &tree(),
            &[fv(1, 2, 2), fv(1, 2, 4), fv(2, 2, 4)],
            None,
            2,
            100,
        )
        .unwrap();
        assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
        assert_eq!(report.chosen_root, Some(root(4)));
        // Stale vote excluded: v1's slot-2 vote at current 100, age cap 10.
        let report = score_fork_choice(
            &snap(&[60, 40]),
            &tree(),
            &[fv(1, 2, 2), fv(2, 2, 4)],
            None,
            100,
            10,
        )
        .unwrap();
        assert_eq!(report.stale_votes_excluded, 2);
        // Both leaves zero stake: nothing is chosen.
        assert_eq!(report.chosen_root, None);
        // Finalized on branch a: heavier b leaf is ineligible.
        let report = score_fork_choice(
            &snap(&[10, 90]),
            &tree(),
            &[fv(1, 2, 2), fv(2, 2, 4)],
            Some(root(1)),
            2,
            100,
        )
        .unwrap();
        assert_eq!(report.chosen_root, Some(root(2)));
        // Finalized root with no eligible leaf in tree subset: refuse.
        let only_b = ForkTree::new(vec![
            ForkBlock {
                slot: 0,
                root: root(0),
                parent_root: None,
            },
            ForkBlock {
                slot: 1,
                root: root(3),
                parent_root: Some(root(0)),
            },
        ])
        .unwrap();
        let report = score_fork_choice(
            &snap(&[100]),
            &only_b,
            &[fv(1, 1, 3)],
            Some(root(3)),
            1,
            100,
        )
        .unwrap();
        assert_eq!(report.chosen_root, Some(root(3)));
        // Future/mismatch/unknown votes are quarantined.
        for (votes, current) in [
            (vec![fv(1, 2, 2)], 1),
            (vec![fv(1, 1, 2)], 2),
            (vec![fv(9, 2, 2)], 2),
            (vec![fv(1, 2, 99)], 2),
        ] {
            let report =
                score_fork_choice(&snap(&[100]), &tree(), &votes, None, current, 100).unwrap();
            assert_eq!(report.invalid_votes_excluded, 1);
            assert_eq!(report.chosen_root, None);
        }
        // Tree validation: unknown parent, parent not earlier, duplicate.
        assert!(matches!(
            ForkTree::new(vec![ForkBlock {
                slot: 1,
                root: root(1),
                parent_root: Some(root(9))
            }]),
            Err(ConsensusModelError::UnknownForkParent(_))
        ));
        assert!(matches!(
            ForkTree::new(vec![
                ForkBlock {
                    slot: 2,
                    root: root(0),
                    parent_root: None
                },
                ForkBlock {
                    slot: 2,
                    root: root(1),
                    parent_root: Some(root(0))
                }
            ]),
            Err(ConsensusModelError::ForkParentNotEarlier { .. })
        ));
    }

    #[test]
    fn finality_adversarial_insufficient_stake() {
        // 79% round1 + 79% round2 meets two-round (60/60) but a lone
        // 79% round1, 59/59, and 100% round2-only all fail.
        let s = snap(&[79, 21]);
        let tally = aggregate_votes(
            &s,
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
        let s = snap(&[59, 41]);
        let tally = aggregate_votes(
            &s,
            &[
                VoteEntry {
                    validator: sim_validator(1),
                    round: 1,
                    for_block: true,
                },
                VoteEntry {
                    validator: sim_validator(1),
                    round: 2,
                    for_block: true,
                },
            ],
        )
        .unwrap();
        assert_eq!(
            evaluate_finality(&tally).unwrap(),
            FinalityThresholdOutcome::ThresholdNotMet
        );
        let s = snap(&[100]);
        let tally = aggregate_votes(
            &s,
            &[VoteEntry {
                validator: sim_validator(1),
                round: 2,
                for_block: true,
            }],
        )
        .unwrap();
        assert_eq!(
            evaluate_finality(&tally).unwrap(),
            FinalityThresholdOutcome::ThresholdNotMet
        );
        // Zero-stake validator voting adds nothing.
        let s = snap(&[100, 0]);
        let tally = aggregate_votes(
            &s,
            &[VoteEntry {
                validator: sim_validator(2),
                round: 1,
                for_block: true,
            }],
        )
        .unwrap();
        assert_eq!(tally.round1_for_stake, 0);
        assert_eq!(
            evaluate_finality(&tally).unwrap(),
            FinalityThresholdOutcome::ThresholdNotMet
        );
    }
}

// ---------------------------------------------------------------------
// Canonical-compatibility steps: Alpenglow certificate thresholds
// (SIMD-0326), leader-for-slot validation, indirect finalization
// shape, and the weighted-sampler arithmetic subset. Arithmetic and
// data shapes only: no BLS verification, no vote authentication, no
// timing/timeout logic, no fork choice, no custom consensus. See
// docs/ARCHITECTURE.md for sources and must-prove list.
// ---------------------------------------------------------------------

/// Label for certificate/leader/indirect-finality model output.
pub const ALPENGLOW_MODEL_LABEL: &str = "Alpenglow certificate-threshold model only (SIMD-0326 shapes): \
    unauthenticated votes, no BLS certificate verified, not finality evidence";

/// Bound on votes evaluated in one call (SIMD-0326 admits at most
/// 2,000 voting validators; headroom for duplicate/conflicting
/// inputs, still bounded against adversarial lists).
pub const MAX_ALPENGLOW_VOTES_PER_EVALUATION: usize = 8_192;

/// The five Alpenglow certificate types (SIMD-0326).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlpenglowCertificateKind {
    /// 60% notarize votes.
    Notarization,
    /// 60% skip or skip-fallback votes (per-validator union).
    Skip,
    /// 60% finalize votes.
    Finalization,
    /// 80% notarize votes: one-round finality.
    FastFinalization,
    /// 60% notarize or notarize-fallback votes (union).
    NotarFallback,
}

impl AlpenglowCertificateKind {
    pub fn threshold_percent(&self) -> u128 {
        match self {
            AlpenglowCertificateKind::FastFinalization => ALPENGLOW_FAST_FINALITY_PERCENT,
            _ => ALPENGLOW_TWO_ROUND_FINALITY_PERCENT,
        }
    }
}

/// How a slot's block stands under the threshold model. Naming is
/// deliberate: these describe tallies, not verified finality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlpenglowFinalityModel {
    /// Fast-finalization certificate threshold met (80% notarize).
    FastThresholdMet,
    /// Notarization + finalization thresholds met (60% + 60%).
    SlowThresholdMet,
    /// Skip certificate threshold met for the slot.
    SkipThresholdMet,
    /// No deciding threshold met.
    Undecided,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlpenglowCertificateReport {
    pub slot: u64,
    pub root: BlockRoot,
    pub total_stake: u128,
    /// Stake counted toward each certificate, per-validator union
    /// where SIMD-0326 combines vote kinds, so one validator's stake
    /// is never counted twice inside one certificate.
    pub notarize_stake: u128,
    pub notar_fallback_union_stake: u128,
    pub skip_union_stake: u128,
    pub finalize_stake: u128,
    /// Root-bearing stake for a *different* root in this slot
    /// (equivocation/competing-block signal, excluded from tallies).
    pub conflicting_root_stake: u128,
    /// Validators with a model conflict in this slot. Their
    /// stake is excluded from every certificate union above, so a
    /// met certificate never rests on equivocated stake.
    pub conflicting_validators: Vec<ValidatorId>,
    pub duplicate_votes_ignored: usize,
    /// Unknown/wrong-slot/malformed votes quarantined.
    pub invalid_votes_excluded: usize,
    pub certificates_met: Vec<AlpenglowCertificateKind>,
    pub outcome: AlpenglowFinalityModel,
    pub label: &'static str,
}

/// Evaluates SIMD-0326 certificate thresholds for one `(slot, root)`
/// over unauthenticated vote-shaped data.
///
/// Rules: every vote must be for `slot` and structurally valid;
/// unknown validators are an error; exact duplicates are ignored and
/// counted; per-certificate stake is a per-validator union of the
/// contributing kinds; root-bearing votes for other roots are
/// reported as conflicting stake, never tallied for `root`.
/// Thresholds use exact integer cross-multiplication. This proves
/// arithmetic over the input list only — a met threshold is not a
/// BLS certificate and not evidence a real block finalized.
pub fn evaluate_alpenglow_certificates(
    snapshot: &StakeSnapshot,
    slot: u64,
    root: BlockRoot,
    votes: &[AlpenglowVote],
) -> Result<AlpenglowCertificateReport, ConsensusModelError> {
    if votes.len() > MAX_ALPENGLOW_VOTES_PER_EVALUATION {
        return Err(ConsensusModelError::InvalidAlpenglowVote(
            "too many votes in one evaluation",
        ));
    }
    let mut seen: BTreeSet<(ValidatorId, AlpenglowVoteKind, Option<BlockRoot>)> = BTreeSet::new();
    let mut duplicate_votes_ignored = 0usize;
    let mut invalid_votes_excluded = 0usize;
    let mut votes_by_validator: BTreeMap<ValidatorId, Vec<AlpenglowVote>> = BTreeMap::new();
    for vote in votes {
        // Quarantine, never fail the whole evaluation.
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
        votes_by_validator
            .entry(vote.validator)
            .or_default()
            .push(*vote);
    }
    // Conflicting validators: model equivocation, plus any
    // root-bearing + skip-family combination, plus two distinct
    // round-2 kinds in one slot (e.g. finalize +
    // notarize-fallback on one root must not feed both the
    // finalization tally and the notar-fallback union). Fallback
    // transitions are only legitimate under safe-to-notar/
    // safe-to-skip preconditions this model cannot check, so such
    // a validator is counted in neither union rather than
    // double-counted in both. Same rule as
    // `vote_observe::vote_set_conflicts`.
    let mut conflicting_validators = Vec::new();
    for (validator, own) in &votes_by_validator {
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
    let mut notarize: BTreeSet<ValidatorId> = BTreeSet::new();
    let mut notar_union: BTreeSet<ValidatorId> = BTreeSet::new();
    let mut skip_union: BTreeSet<ValidatorId> = BTreeSet::new();
    let mut finalize: BTreeSet<ValidatorId> = BTreeSet::new();
    let mut conflicting_root_voters: BTreeSet<ValidatorId> = BTreeSet::new();
    for (validator, own) in &votes_by_validator {
        if conflicting.contains(validator) {
            continue; // Excluded from every union
        }
        for vote in own {
            match vote.kind {
                AlpenglowVoteKind::Notarize if vote.root == Some(root) => {
                    notarize.insert(*validator);
                    notar_union.insert(*validator);
                }
                AlpenglowVoteKind::NotarizeFallback if vote.root == Some(root) => {
                    notar_union.insert(*validator);
                }
                AlpenglowVoteKind::Finalize if vote.root == Some(root) => {
                    finalize.insert(*validator);
                }
                AlpenglowVoteKind::Skip | AlpenglowVoteKind::SkipFallback => {
                    skip_union.insert(*validator);
                }
                _ => {
                    conflicting_root_voters.insert(*validator);
                }
            }
        }
    }
    let stake_of_set = |set: &BTreeSet<ValidatorId>| -> u128 {
        set.iter()
            .map(|v| snapshot.stake_of(v).unwrap_or(0) as u128)
            .sum()
    };
    let total_stake = snapshot.total_stake();
    let notarize_stake = stake_of_set(&notarize);
    let notar_fallback_union_stake = stake_of_set(&notar_union);
    let skip_union_stake = stake_of_set(&skip_union);
    let finalize_stake = stake_of_set(&finalize);
    let mut certificates_met = Vec::new();
    let notarization_met = meets_percent(
        notarize_stake,
        total_stake,
        AlpenglowCertificateKind::Notarization.threshold_percent(),
    );
    if notarization_met {
        certificates_met.push(AlpenglowCertificateKind::Notarization);
    }
    if meets_percent(
        skip_union_stake,
        total_stake,
        AlpenglowCertificateKind::Skip.threshold_percent(),
    ) {
        certificates_met.push(AlpenglowCertificateKind::Skip);
    }
    // Finalization is gated on Notarization.
    if notarization_met
        && meets_percent(
            finalize_stake,
            total_stake,
            AlpenglowCertificateKind::Finalization.threshold_percent(),
        )
    {
        certificates_met.push(AlpenglowCertificateKind::Finalization);
    }
    if meets_percent(
        notarize_stake,
        total_stake,
        AlpenglowCertificateKind::FastFinalization.threshold_percent(),
    ) {
        certificates_met.push(AlpenglowCertificateKind::FastFinalization);
    }
    if meets_percent(
        notar_fallback_union_stake,
        total_stake,
        AlpenglowCertificateKind::NotarFallback.threshold_percent(),
    ) {
        certificates_met.push(AlpenglowCertificateKind::NotarFallback);
    }
    let has = |kind: AlpenglowCertificateKind| certificates_met.contains(&kind);
    // Skip and finalization thresholds simultaneously met (on
    // disjoint, non-equivocating stake) is still undecided: the
    // model does not pick a winner. certificates_met now only ever
    // lists certificates met on non-equivocated stake.
    let outcome = if has(AlpenglowCertificateKind::Skip)
        && (has(AlpenglowCertificateKind::FastFinalization)
            || (has(AlpenglowCertificateKind::Notarization)
                && has(AlpenglowCertificateKind::Finalization)))
    {
        AlpenglowFinalityModel::Undecided
    } else if has(AlpenglowCertificateKind::FastFinalization) {
        AlpenglowFinalityModel::FastThresholdMet
    } else if has(AlpenglowCertificateKind::Notarization)
        && has(AlpenglowCertificateKind::Finalization)
    {
        AlpenglowFinalityModel::SlowThresholdMet
    } else if has(AlpenglowCertificateKind::Skip) {
        AlpenglowFinalityModel::SkipThresholdMet
    } else {
        AlpenglowFinalityModel::Undecided
    };
    Ok(AlpenglowCertificateReport {
        slot,
        root,
        total_stake,
        notarize_stake,
        notar_fallback_union_stake,
        skip_union_stake,
        finalize_stake,
        conflicting_root_stake: stake_of_set(&conflicting_root_voters),
        conflicting_validators,
        duplicate_votes_ignored,
        invalid_votes_excluded,
        certificates_met,
        outcome,
        label: ALPENGLOW_MODEL_LABEL,
    })
}

/// Result of checking a claimed block producer against a schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaderValidation {
    /// Claimed leader is the scheduled leader for the slot.
    ScheduledLeader,
    /// Slot is in the schedule but assigned to another leader: a
    /// block/shred from the claimant is not the scheduled leader's.
    WrongLeader { expected: ValidatorId },
    /// Slot outside the schedule's epoch: no conclusion possible.
    OutsideSchedule,
}

/// Validates a claimed leader for `slot` against `schedule` data.
/// Shape/provenance of the schedule itself is the caller's burden:
/// a simulated schedule validates simulation leaders only.
pub fn validate_leader_for_slot(
    schedule: &LeaderSchedule,
    slot: u64,
    claimed_leader: &ValidatorId,
) -> LeaderValidation {
    match schedule.leader_at(slot) {
        None => LeaderValidation::OutsideSchedule,
        Some(expected) if &expected == claimed_leader => LeaderValidation::ScheduledLeader,
        Some(expected) => LeaderValidation::WrongLeader { expected },
    }
}

/// Indirect-decision shape from SIMD-0326: when a block is directly
/// finalized, its ancestors are finalized and omitted slots between
/// them are skipped. Model over [`ForkTree`] data only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndirectDecisionReport {
    pub finalized_root: BlockRoot,
    /// Ancestor roots including the finalized block, oldest first.
    pub finalized_ancestors_oldest_first: Vec<BlockRoot>,
    /// Slots strictly between the oldest ancestor and the finalized
    /// slot that hold no ancestor block: decided skipped.
    pub skipped_slots: Vec<u64>,
    pub label: &'static str,
}

/// Cap on the slot span one indirect-decision report will enumerate.
pub const MAX_INDIRECT_DECISION_SPAN: u64 = 1_000_000;

pub fn decide_indirectly(
    tree: &ForkTree,
    finalized_root: BlockRoot,
) -> Result<IndirectDecisionReport, ConsensusModelError> {
    let finalized = tree
        .block(&finalized_root)
        .ok_or(ConsensusModelError::UnknownForkBlock(finalized_root))?;
    let mut ancestors = tree.ancestors_inclusive(finalized_root);
    ancestors.reverse();
    let ancestor_slots: BTreeSet<u64> = ancestors
        .iter()
        .filter_map(|root| tree.block(root).map(|b| b.slot))
        .collect();
    let oldest_slot = *ancestor_slots.iter().next().unwrap_or(&finalized.slot);
    if finalized.slot - oldest_slot > MAX_INDIRECT_DECISION_SPAN {
        return Err(ConsensusModelError::InvalidAlpenglowVote(
            "indirect-decision span too large to enumerate",
        ));
    }
    let skipped_slots = (oldest_slot..=finalized.slot)
        .filter(|slot| !ancestor_slots.contains(slot))
        .collect();
    Ok(IndirectDecisionReport {
        finalized_root,
        finalized_ancestors_oldest_first: ancestors,
        skipped_slots,
        label: ALPENGLOW_MODEL_LABEL,
    })
}

/// Weighted-index sampler arithmetic subset: given stake `weights`
/// (canonical order is the caller's burden) and a stream of uniform
/// `u64` draws, selects an index with probability proportional to
/// weight using the multiply-shift rejection method
/// (`zone = 2^64-1 - ((2^64 - T) mod T)`, accept `lo <= zone`,
/// sample `hi`), avoiding modulo bias. Returns the index and draws
/// consumed, or `None` for empty/zero-total weights or an exhausted
/// stream.
///
/// This arithmetic is exactly the reference composition
/// `rand` 0.8 `WeightedIndex<u64>::sample` over
/// `UniformInt<u64>::sample` (`Uniform::new(0, total)`):
/// `ints_to_reject = (u64::MAX - total + 1) % total`,
/// `zone = u64::MAX - ints_to_reject`, one `next_u64` per attempt,
/// `(hi, lo) = widening_mul(draw, total)`, accept iff `lo <= zone`,
/// chosen weight `hi`, first cumulative weight `> hi` wins. It is
/// deliberately *not* the Lemire low-`lo` rejection of `rand` 0.9
/// `WeightedIndex`: for total 3, `lo == u64::MAX` is rejected and
/// `lo == 0` accepted. This remains the current canonical
/// arithmetic because Agave's `agave-random::WeightedU64Index`
/// explicitly reproduces rand <=0.8.5 `WeightedIndex` (instance
/// `UniformInt::sample`, `new_like_instance_sample`) over rand
/// 0.9 / rand_chacha 0.9; substituting rand 0.9 `WeightedIndex`
/// or the `sample_single` zone would diverge the schedule.
/// Stake ordering and seed are modelled by the reference
/// derivation below; the ChaCha stream producing the draws and the
/// epoch stake snapshot remain external seams, so output must never
/// be called the canonical schedule on this function alone.
pub fn sample_weighted_index_rejection(
    weights: &[u64],
    draws: &mut impl Iterator<Item = u64>,
) -> Option<(usize, usize)> {
    // Bound work regardless of caller input.
    if weights.len() > 100_000 {
        return None;
    }
    let total: u128 = weights.iter().map(|w| *w as u128).sum();
    if total == 0 || total > u64::MAX as u128 {
        return None;
    }
    let total = total as u64;
    // reject = (2^64 - T) mod T, computed without overflow:
    // (2^64 - T) mod T == ((2^64 mod T) - (T mod T)) mod T == 2^64 mod T
    // when T does not divide 2^64; u128 makes it exact regardless.
    let reject = ((1u128 << 64) - total as u128) % total as u128;
    let zone = u64::MAX as u128 - reject;
    let mut consumed = 0usize;
    loop {
        if consumed >= 10_000 {
            return None;
        }
        let r = draws.next()?;
        consumed += 1;
        let z = r as u128 * total as u128;
        let hi = (z >> 64) as u64;
        let lo = z as u64 as u128;
        if lo <= zone {
            let sample = hi as u128;
            let mut prefix: u128 = 0;
            for (i, weight) in weights.iter().enumerate() {
                prefix += *weight as u128;
                if prefix > sample {
                    return Some((i, consumed));
                }
            }
            return None; // sample < total guarantees a hit; defensive.
        }
    }
}

// ---------------------------------------------------------------------
// Exact leader-schedule derivation, up to the ChaCha seam.
//
// Reference semantics modelled (Agave `leader_schedule.rs`,
// `stake_weighted_slot_leaders` / `..._from_seed` / `sort_stakes`,
// with `agave-random::WeightedU64Index`, which reproduces
// rand <=0.8.5 `WeightedIndex`/`UniformInt<u64>` instance-sample
// semantics over current rand 0.9 / rand_chacha 0.9):
//
//   seed        = [0u8; 32], seed[0..8] = epoch.to_le_bytes()
//                 (no hash, no PoH input; the domain-separated
//                 variant writes a domain tag at seed[8..])
//   ordering    = sort by stake DESC, tie-break pubkey DESC,
//                 then dedup exact (pubkey, stake) pairs only
//   weights     = stakes in that order, zero-stake entries retained
//   cumulative  = prefix sums excluding the total (len n-1)
//   draw/window = at slot index i where i % repeat == 0 (repeat = 4
//                 canonically, `NUM_CONSECUTIVE_LEADER_SLOTS`):
//                 WeightedU64Index::sample(ChaChaRng::from_seed(seed))
//                 (ChaChaRng = ChaCha20Rng in rand_chacha 0.9;
//                 one next_u64 per attempt, incl. rejections)
//   sample      = chosen = UniformInt<u64> in [0, total) via the
//                 widening-multiply zone rejection documented on
//                 `sample_weighted_index_rejection`; index = first
//                 cumulative weight > chosen
//
// THE SEAM (decision, fail-closed): producing the draw stream needs
// `ChaChaRng::from_seed(seed)` + `next_u64`, i.e. an established
// `rand_chacha` 0.9 dependency. Do NOT close it with rand 0.9
// `WeightedIndex::sample` (Lemire low-`lo` rejection) or with
// `UniformInt::sample_single` (different zone): both consume the
// ChaCha stream differently from `agave-random`'s compatibility
// sampler and would produce a different schedule. This crate has
// no such dependency, adding one is outside this change's file
// scope, and hand-rolling ChaCha is forbidden here.
// So this section implements and tests everything *around* the
// stream — seed, ordering, cumulative weights, chosen-weight
// arithmetic, window layout, error cases — and executes only over
// an externally supplied `u64` iterator. The result type is
// deliberately NOT `LeaderSchedule` and carries
// `REFERENCE_LEADER_SCHEDULE_LABEL`: with an unverified stream it
// must never be presented as, or converted into, a canonical
// schedule. Closing the seam = add the pinned dependency, feed
// `ChaChaRng::from_seed(plan.seed())` `next_u64`s into
// `execute_from_draw_stream`, and differential-test against a real
// epoch's `getLeaderSchedule` plus the exact epoch keyed stakes
// (identity-keyed for leaders; eligibility/VAT filtering and the
// epoch-stakes snapshot are upstream of this derivation).
// ---------------------------------------------------------------------

/// Label on every derivation result. Load-bearing: the draw
/// stream is unverified until the ChaCha seam above is closed.
pub const REFERENCE_LEADER_SCHEDULE_LABEL: &str = "reference leader-schedule derivation over an unverified draw stream: not canonical until fed ChaChaRng::from_seed(seed) next_u64 draws via an established rand_chacha dependency";

/// Bounded rejection attempts per window (matches
/// [`sample_weighted_index_rejection`]'s cap).
pub const MAX_REFERENCE_DRAW_REJECTIONS_PER_WINDOW: usize = 10_000;

/// Exact reference seed for an epoch's leader schedule:
/// `[0u8; 32]` with `epoch.to_le_bytes()` in the first 8 bytes.
pub fn reference_leader_schedule_seed(epoch: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[0..8].copy_from_slice(&epoch.to_le_bytes());
    seed
}

/// Reference domain-separated seed variant (used upstream for
/// non-leader roles, e.g. proposer/relay schedules): epoch LE in
/// `seed[0..8]`, then `domain` copied into `seed[8..]`, truncated
/// to the 24 bytes available. Not the leader-schedule seed.
pub fn reference_domain_separated_seed(epoch: u64, domain: &[u8]) -> [u8; 32] {
    let mut seed = reference_leader_schedule_seed(epoch);
    let copy_len = (seed.len() - 8).min(domain.len());
    seed[8..8 + copy_len].copy_from_slice(&domain[..copy_len]);
    seed
}

/// Exact reference stake ordering (`sort_stakes`): stake descending,
/// pubkey descending on ties (byte-lexicographic, as `Pubkey` Ord),
/// then dedup of exact `(validator, stake)` pairs only. The same
/// validator at two different stakes is retained twice, exactly as
/// upstream; zero-stake entries are retained (sorted last).
/// Input order never affects the output.
pub fn reference_order_stakes(
    keyed_stakes: &[StakeEntry],
) -> Result<Vec<StakeEntry>, ConsensusModelError> {
    if keyed_stakes.len() > MAX_STAKE_SNAPSHOT_ENTRIES {
        return Err(ConsensusModelError::InputTooLarge("reference keyed stakes"));
    }
    let mut ordered = keyed_stakes.to_vec();
    ordered.sort_unstable_by(|l, r| {
        if r.stake_lamports == l.stake_lamports {
            r.validator.cmp(&l.validator)
        } else {
            r.stake_lamports.cmp(&l.stake_lamports)
        }
    });
    ordered.dedup();
    Ok(ordered)
}

/// Exact accept-zone for the compatibility weighted sampler:
/// `ints_to_reject = (u64::MAX - total + 1) % total`,
/// `zone = u64::MAX - ints_to_reject`; a draw is accepted iff the
/// low word of `draw * total` is `<= zone`. `None` iff
/// `total == 0` (upstream `WeightedU64Index::new` errors).
pub fn reference_weighted_index_zone(total_stake: u64) -> Option<u64> {
    if total_stake == 0 {
        return None;
    }
    let ints_to_reject = ((1u128 << 64) - total_stake as u128) % total_stake as u128;
    Some(u64::MAX - ints_to_reject as u64)
}

/// Outcome of feeding one `u64` draw to the compatibility sampler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceDrawOutcome {
    /// Accepted; `chosen` is uniform in `[0, total)`.
    Accepted { chosen: u64 },
    /// Rejected by the zone check; upstream consumes another draw.
    Rejected,
    /// `total == 0`: no sampler exists upstream.
    InvalidTotal,
}

/// One exact draw step of `agave-random::UniformU64Sampler`
/// (`new_like_instance_sample`) / rand <=0.8.5
/// `UniformInt<u64>::sample` for `[0, total)`.
pub fn reference_chosen_weight(total_stake: u64, draw: u64) -> ReferenceDrawOutcome {
    let Some(zone) = reference_weighted_index_zone(total_stake) else {
        return ReferenceDrawOutcome::InvalidTotal;
    };
    let product = draw as u128 * total_stake as u128;
    if product as u64 <= zone {
        ReferenceDrawOutcome::Accepted {
            chosen: (product >> 64) as u64,
        }
    } else {
        ReferenceDrawOutcome::Rejected
    }
}

/// Everything about an epoch's reference derivation that is known
/// before the ChaCha stream: seed, ordered stakes, cumulative
/// weights, total, and window layout. Constructing a plan performs
/// all validation the reference would panic on (empty/zero-total
/// stakes, total overflowing `u64` in `WeightedIndex::new`,
/// `repeat == 0`) as typed errors instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceLeaderSchedulePlan {
    epoch: u64,
    first_slot: u64,
    slots_per_epoch: u64,
    repeat: u64,
    seed: [u8; 32],
    ordered_stakes: Vec<StakeEntry>,
    /// Prefix sums excluding the total (`WeightedIndex` layout).
    cumulative_weights: Vec<u64>,
    total_stake: u64,
    /// Epoch of the stake snapshot the keyed stakes came from, when
    /// built via [`reference_leader_schedule_plan_from_snapshot`].
    /// Deliberately not asserted equal to `epoch`: canonical
    /// schedules are computed ahead from an earlier epoch's stakes
    /// (leader-schedule offset), and selecting the exact
    /// `epoch_stakes` entry is upstream of this derivation.
    stakes_epoch: Option<u64>,
}

impl ReferenceLeaderSchedulePlan {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn first_slot(&self) -> u64 {
        self.first_slot
    }
    pub fn slots_per_epoch(&self) -> u64 {
        self.slots_per_epoch
    }
    pub fn repeat(&self) -> u64 {
        self.repeat
    }
    /// Seed to hand to `ChaChaRng::from_seed` when the seam closes.
    pub fn seed(&self) -> [u8; 32] {
        self.seed
    }
    pub fn ordered_stakes(&self) -> &[StakeEntry] {
        &self.ordered_stakes
    }
    pub fn cumulative_weights(&self) -> &[u64] {
        &self.cumulative_weights
    }
    pub fn total_stake(&self) -> u64 {
        self.total_stake
    }
    /// Snapshot epoch the stakes came from, if known (see field).
    pub fn stakes_epoch(&self) -> Option<u64> {
        self.stakes_epoch
    }
    /// Exact accept-zone for this plan's total (see
    /// [`reference_weighted_index_zone`]).
    pub fn zone(&self) -> u64 {
        reference_weighted_index_zone(self.total_stake).expect("plan total is validated non-zero")
    }
    /// Draws rejected per `2^64` in expectation numerator:
    /// `u64::MAX - zone`.
    pub fn ints_to_reject(&self) -> u64 {
        u64::MAX - self.zone()
    }
    /// One draw per window; final window may be partial.
    pub fn window_count(&self) -> u64 {
        self.slots_per_epoch.div_ceil(self.repeat)
    }

    /// Executes the derivation over an externally supplied `u64`
    /// draw stream. For the canonical schedule this stream must be
    /// exactly `ChaChaRng::from_seed(self.seed())` `next_u64`
    /// output — which this crate cannot yet produce or verify (see
    /// seam note above), hence the unverified label on the result.
    /// Fail-closed: an exhausted stream or excess rejections return
    /// an error and no partial windows.
    pub fn execute_from_draw_stream(
        &self,
        draws: &mut impl Iterator<Item = u64>,
    ) -> Result<ReferenceLeaderScheduleDerivation, ConsensusModelError> {
        // Compatibility-sampler arithmetic, exactly (single
        // implementation shared with `reference_chosen_weight`).
        let mut windows = Vec::with_capacity(
            usize::try_from(self.window_count())
                .unwrap_or(usize::MAX)
                .min(MAX_LEADER_SCHEDULE_WINDOWS),
        );
        let mut draws_consumed = 0usize;
        for window_index in 0..self.window_count() {
            let mut rejections = 0usize;
            let chosen = loop {
                let draw = draws
                    .next()
                    .ok_or(ConsensusModelError::LeaderScheduleDrawStreamExhausted)?;
                draws_consumed += 1;
                if let ReferenceDrawOutcome::Accepted { chosen } =
                    reference_chosen_weight(self.total_stake, draw)
                {
                    break chosen;
                }
                rejections += 1;
                if rejections >= MAX_REFERENCE_DRAW_REJECTIONS_PER_WINDOW {
                    return Err(ConsensusModelError::LeaderScheduleDrawRejectionLimit);
                }
            };
            // WeightedIndex: first cumulative weight > chosen.
            // chosen < total guarantees the index is in range, and
            // zero-stake entries (repeated cumulative weights, or a
            // trailing zero) can never be selected.
            let index = self
                .cumulative_weights
                .partition_point(|cum| *cum <= chosen);
            let start_slot = self.first_slot + window_index * self.repeat;
            let slot_count = self
                .repeat
                .min(self.first_slot + self.slots_per_epoch - start_slot);
            windows.push(LeaderWindow {
                start_slot,
                slot_count,
                leader: self.ordered_stakes[index].validator,
            });
        }
        Ok(ReferenceLeaderScheduleDerivation {
            epoch: self.epoch,
            stakes_epoch: self.stakes_epoch,
            seed: self.seed,
            windows,
            draws_consumed,
            label: REFERENCE_LEADER_SCHEDULE_LABEL,
        })
    }
}

/// Builds a [`ReferenceLeaderSchedulePlan`] from raw keyed stakes,
/// mirroring the reference signature `(keyed_stakes, epoch, len,
/// repeat)`. `keyed_stakes` must already be the exact epoch keyed
/// stakes upstream would pass (identity-keyed for leaders);
/// eligibility filtering is not modelled here. `epoch` is the
/// schedule epoch (it alone determines the seed), independent of
/// which epoch the stakes were snapshotted in.
pub fn reference_leader_schedule_plan(
    epoch: u64,
    first_slot: u64,
    slots_per_epoch: u64,
    repeat: u64,
    keyed_stakes: &[StakeEntry],
) -> Result<ReferenceLeaderSchedulePlan, ConsensusModelError> {
    if slots_per_epoch == 0 {
        return Err(ConsensusModelError::ZeroSlotsPerEpoch);
    }
    if slots_per_epoch > REFERENCE_SLOTS_PER_EPOCH * 10 {
        return Err(ConsensusModelError::SlotsPerEpochTooLarge(slots_per_epoch));
    }
    if repeat == 0 {
        return Err(ConsensusModelError::InvalidLeaderRepeat(repeat));
    }
    first_slot
        .checked_add(slots_per_epoch)
        .ok_or(ConsensusModelError::SlotRangeOverflow)?;
    if keyed_stakes.is_empty() {
        return Err(ConsensusModelError::EmptyStakeSnapshot);
    }
    let ordered_stakes = reference_order_stakes(keyed_stakes)?;
    let mut cumulative_weights = Vec::with_capacity(ordered_stakes.len() - 1);
    let mut total: u128 = 0;
    for (i, entry) in ordered_stakes.iter().enumerate() {
        total += entry.stake_lamports as u128;
        if i + 1 < ordered_stakes.len() {
            // WeightedIndex stores prefix sums before adding the
            // next weight; a prefix above u64::MAX means the total
            // overflows too and is rejected below.
            cumulative_weights
                .push(u64::try_from(total).map_err(|_| ConsensusModelError::StakeOverflow)?);
        }
    }
    if total == 0 {
        return Err(ConsensusModelError::ZeroTotalStake);
    }
    let total_stake = u64::try_from(total).map_err(|_| ConsensusModelError::StakeOverflow)?;
    Ok(ReferenceLeaderSchedulePlan {
        epoch,
        first_slot,
        slots_per_epoch,
        repeat,
        seed: reference_leader_schedule_seed(epoch),
        ordered_stakes,
        cumulative_weights,
        total_stake,
        stakes_epoch: None,
    })
}

/// Keyed stakes exactly as a snapshot carries them: every entry,
/// zero-stake included, node-identity keyed. Ordering/dedup is
/// the plan's job ([`reference_order_stakes`]), so snapshot
/// canonicalisation (validator-id sort) cannot leak into the
/// derivation order.
pub fn reference_keyed_stakes_from_snapshot(snapshot: &StakeSnapshot) -> Vec<StakeEntry> {
    snapshot.entries().to_vec()
}

/// Builds a plan from an epoch stake snapshot, recording
/// `snapshot.epoch()` as the plan's `stakes_epoch` provenance.
/// No equality with `schedule_epoch` is asserted (see
/// `stakes_epoch` field): the caller must supply the exact
/// epoch-stakes snapshot canonical derivation would use for
/// `schedule_epoch`, including eligibility filtering and
/// warmup/cooldown effective stake, neither modelled here.
/// A snapshot whose total exceeds `u64` (possible in
/// [`StakeSnapshot`]'s `u128` accounting) is rejected with
/// [`ConsensusModelError::StakeOverflow`], as upstream
/// `WeightedU64Index::new` would overflow-error.
pub fn reference_leader_schedule_plan_from_snapshot(
    schedule_epoch: u64,
    first_slot: u64,
    slots_per_epoch: u64,
    repeat: u64,
    snapshot: &StakeSnapshot,
) -> Result<ReferenceLeaderSchedulePlan, ConsensusModelError> {
    let mut plan = reference_leader_schedule_plan(
        schedule_epoch,
        first_slot,
        slots_per_epoch,
        repeat,
        &reference_keyed_stakes_from_snapshot(snapshot),
    )?;
    plan.stakes_epoch = Some(snapshot.epoch());
    Ok(plan)
}

/// Result of executing a plan over a draw stream. Deliberately not
/// a [`LeaderSchedule`]: no provenance upgrade is possible until
/// the ChaCha seam is closed and differentially verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceLeaderScheduleDerivation {
    pub epoch: u64,
    /// Snapshot epoch provenance, when known (see plan field).
    pub stakes_epoch: Option<u64>,
    pub seed: [u8; 32],
    pub windows: Vec<LeaderWindow>,
    /// Draws consumed, including rejected draws.
    pub draws_consumed: usize,
    pub label: &'static str,
}

impl ReferenceLeaderScheduleDerivation {
    /// Leader this derivation assigns to `slot`, if covered.
    pub fn leader_at(&self, slot: u64) -> Option<ValidatorId> {
        let idx = self
            .windows
            .partition_point(|w| w.start_slot <= slot)
            .checked_sub(1)?;
        let window = &self.windows[idx];
        window.contains(slot).then_some(window.leader)
    }

    /// Differential check against an imported (`getLeaderSchedule`
    /// shape) schedule: `None` iff epoch and every window match
    /// exactly; otherwise the first mismatching window index with
    /// `(derived, imported)` leaders (`None` side = window absent
    /// on that side, e.g. different epoch length). This is the
    /// harness that closes the ChaCha seam once a real epoch's
    /// schedule + exact keyed stakes are supplied: a match over a
    /// full epoch with a ChaCha-fed stream proves the stream;
    /// a match over a hand-fed stream proves only arithmetic.
    pub fn first_mismatch(
        &self,
        imported: &LeaderSchedule,
    ) -> Option<(usize, Option<ValidatorId>, Option<ValidatorId>)> {
        if self.epoch != imported.epoch() {
            return Some((0, None, None));
        }
        let imported_windows = imported.windows();
        for i in 0..self.windows.len().max(imported_windows.len()) {
            let derived = self.windows.get(i);
            let other = imported_windows.get(i);
            match (derived, other) {
                (Some(d), Some(o)) if d == o => {}
                _ => {
                    return Some((i, derived.map(|w| w.leader), other.map(|w| w.leader)));
                }
            }
        }
        None
    }

    /// True iff [`Self::first_mismatch`] finds no mismatch.
    pub fn matches_imported(&self, imported: &LeaderSchedule) -> bool {
        self.first_mismatch(imported).is_none()
    }
}

// ---------------------------------------------------------------------
// Fail-closed differential harness vs a fetched reference
// schedule, plus snapshot-derivation -> plan composition.
//
// Seam state (checked 2026-12-25): no `rand_chacha` (any version) in
// this workspace's dependency tree (`Cargo.lock` / crate manifests);
// the only RNG-adjacent crate is `rand_core` 0.6.4 behind shc-oracle's
// optional `pq` feature, which provides no ChaCha stream. Per the
// seam decision the stream is not hand-rolled and rand 0.9
// `WeightedIndex` / `sample_single` must not be substituted. Until an
// established `rand_chacha` 0.9 `ChaChaRng::from_seed(seed)`
// `next_u64` stream is wired in AND differentially verified over a
// full epoch with the exact epoch keyed stakes, every differential
// report below carries `canonical_exactness_proven: false` — even
// when the windows happen to be identical, because an unverified
// stream matching proves arithmetic, not canonical exactness.
// ---------------------------------------------------------------------

/// Label on every differential report. Load-bearing.
pub const LEADER_SCHEDULE_DIFFERENTIAL_LABEL: &str = "PF14 leader-schedule differential vs imported reference: ChaCha seam open (no rand_chacha in dependency tree, stream not hand-rolled); divergence is flagged exactly and canonical exactness is never claimed from an unverified draw stream";

/// Verdict of a window-by-window differential. `WindowsIdentical`
/// deliberately does not say "canonical" or "exact": see seam note.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaderScheduleDifferentialVerdict {
    /// Every window (start, size, leader) identical, same epoch.
    WindowsIdentical,
    /// Same epoch, at least one window differs or is absent.
    Divergent,
    /// Epochs differ; window comparison is meaningless.
    EpochMismatch,
}

/// Exact differential report: derived (unverified-stream) windows vs
/// an imported reference schedule (e.g. fetched `getLeaderSchedule`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderScheduleDifferential {
    pub derived_epoch: u64,
    pub imported_epoch: u64,
    pub derived_windows: usize,
    pub imported_windows: usize,
    pub matching_windows: usize,
    pub mismatching_windows: usize,
    pub first_mismatch_window: Option<usize>,
    pub first_derived_leader: Option<ValidatorId>,
    pub first_imported_leader: Option<ValidatorId>,
    pub verdict: LeaderScheduleDifferentialVerdict,
    /// Always `false` in this crate while the ChaCha seam is open.
    /// Fail-closed: no caller input can upgrade this.
    pub canonical_exactness_proven: bool,
    pub label: &'static str,
}

impl ReferenceLeaderScheduleDerivation {
    /// Full differential against an imported reference schedule:
    /// exact matching/mismatching window counts and first mismatch.
    /// Never claims canonical exactness (see seam note).
    pub fn differential_vs_imported(
        &self,
        imported: &LeaderSchedule,
    ) -> LeaderScheduleDifferential {
        let imported_windows = imported.windows();
        if self.epoch != imported.epoch() {
            return LeaderScheduleDifferential {
                derived_epoch: self.epoch,
                imported_epoch: imported.epoch(),
                derived_windows: self.windows.len(),
                imported_windows: imported_windows.len(),
                matching_windows: 0,
                mismatching_windows: self.windows.len().max(imported_windows.len()),
                first_mismatch_window: Some(0),
                first_derived_leader: self.windows.first().map(|w| w.leader),
                first_imported_leader: imported_windows.first().map(|w| w.leader),
                verdict: LeaderScheduleDifferentialVerdict::EpochMismatch,
                canonical_exactness_proven: false,
                label: LEADER_SCHEDULE_DIFFERENTIAL_LABEL,
            };
        }
        let mut matching = 0usize;
        let mut first: Option<(usize, Option<ValidatorId>, Option<ValidatorId>)> = None;
        let total = self.windows.len().max(imported_windows.len());
        for i in 0..total {
            match (self.windows.get(i), imported_windows.get(i)) {
                (Some(d), Some(o)) if d == o => matching += 1,
                (d, o) => {
                    if first.is_none() {
                        first = Some((i, d.map(|w| w.leader), o.map(|w| w.leader)));
                    }
                }
            }
        }
        let mismatching = total - matching;
        LeaderScheduleDifferential {
            derived_epoch: self.epoch,
            imported_epoch: imported.epoch(),
            derived_windows: self.windows.len(),
            imported_windows: imported_windows.len(),
            matching_windows: matching,
            mismatching_windows: mismatching,
            first_mismatch_window: first.map(|(i, _, _)| i),
            first_derived_leader: first.and_then(|(_, d, _)| d),
            first_imported_leader: first.and_then(|(_, _, o)| o),
            verdict: if mismatching == 0 {
                LeaderScheduleDifferentialVerdict::WindowsIdentical
            } else {
                LeaderScheduleDifferentialVerdict::Divergent
            },
            canonical_exactness_proven: false,
            label: LEADER_SCHEDULE_DIFFERENTIAL_LABEL,
        }
    }
}

/// Epoch stake snapshot derivation composed into a reference plan:
/// [`derive_stake_snapshot`] for `stakes_epoch` (node-identity keyed,
/// labelled simplifications: no warmup/cooldown ramp, eligibility
/// filtering upstream), then [`reference_leader_schedule_plan_from_snapshot`]
/// for `schedule_epoch`. The two epochs are kept distinct because
/// canonical schedules are derived ahead from an earlier epoch's
/// stakes (leader-schedule offset); selecting the exact epoch-stakes
/// snapshot remains the caller's burden and is recorded as
/// `plan.stakes_epoch()` provenance, never asserted correct here.
#[allow(clippy::too_many_arguments)]
pub fn reference_leader_schedule_plan_from_vote_accounts(
    schedule_epoch: u64,
    stakes_epoch: u64,
    first_slot: u64,
    slots_per_epoch: u64,
    repeat: u64,
    vote_accounts: &[VoteAccount],
    delegations: &[StakeDelegation],
) -> Result<ReferenceLeaderSchedulePlan, ConsensusModelError> {
    let snapshot = derive_stake_snapshot(stakes_epoch, vote_accounts, delegations)?;
    reference_leader_schedule_plan_from_snapshot(
        schedule_epoch,
        first_slot,
        slots_per_epoch,
        repeat,
        &snapshot,
    )
}
