//! Votor safety twin: an executable, deterministic shadow of one
//! honest validator's Alpenglow/Votor voting logic plus its Pool.
//!
//! # What this is
//!
//! A *safety twin* runs the same decision logic as the real voter,
//! in lockstep with the same inputs, and is the only component
//! allowed to say "this vote may be cast". It never signs, never
//! sends, and never decides a real fork: it emits [`TwinAction`]
//! vote *intents* and alarms. A production voter would sign an
//! intent only if the twin produced it; any observed vote from our
//! own identity that the twin did not produce freezes the twin
//! (key misuse or a divergent voter), fail-closed.
//!
//! The logic modelled is the Alpenglow white paper v1.1
//! (Kniep/Sliwinski/Wattenhofer, Anza, 2025-07-22), which SIMD-0326
//! adopts: Algorithms 1-2 (Votor event loop and helpers),
//! Definition 12 (Pool vote storage), Definition 14
//! (finalization), Definition 15 (Pool events: `BlockNotarized`,
//! `ParentReady`), Definition 16 (fallback events `SafeToNotar` /
//! `SafeToSkip`), Definition 18 (per-slot state flags), and
//! Table 6 (certificate thresholds). This fills the gap
//! `consensus_model` explicitly left open: the safe-to-notar /
//! safe-to-skip conditions and the fallback transitions they gate.
//!
//! # Safety properties enforced by construction
//!
//! * At most one initial (notarize-or-skip) vote per slot, ever.
//! * A notarize vote only for a block whose parent is
//!   `ParentReady` (first slot of a leader window) or was itself
//!   notarize-voted by us in the previous slot (later slots).
//! * A finalize vote only if we notarize-voted that exact root, a
//!   notarization certificate for it is in Pool, and the slot is
//!   not `BadWindow` (no skip / skip-fallback / notar-fallback
//!   cast by us in that slot). After finalizing (`ItsOver`), no
//!   fallback vote in that slot.
//! * Notar-fallback only under `SafeToNotar` (Definition 16:
//!   `notar(b) >= 40%`, or `notar(b) >= 20%` and
//!   `notar(b) + skip(s) >= 60%`; we already voted in the slot but
//!   not to notarize `b`; for non-first window slots the parent's
//!   notar-fallback-or-stronger certificate must be in Pool).
//! * Skip-fallback only under `SafeToSkip` (Definition 16:
//!   `skip(s) + sum_b notar(b) - max_b notar(b) >= 40%`; we already
//!   voted in the slot but not to skip it).
//! * Finalized output is monotone and chain-consistent: a
//!   certificate that would finalize a conflicting root, a root in
//!   a skip-certified slot, or a root that provably does not
//!   descend from the finalized tip raises a safety violation and
//!   freezes the twin instead of finalizing. Under the 20+20
//!   model such certificates need at least 20% double-voting
//!   stake (see [`quorum_intersection_lower_bound`]); the twin
//!   treats their appearance as an alarm, never as a fork choice.
//!
//! # Honest limits (not modelled, not claimed)
//!
//! * Votes and blocks are unauthenticated input shapes
//!   ([`AlpenglowVote`]); no BLS certificate verification, no vote
//!   wire encoding, no Rotor/Turbine, no leader block production.
//!   A certificate "formed" here is threshold arithmetic over the
//!   votes fed to Pool, not finality evidence for a real cluster.
//! * Finalize votes here are bound to a root (stricter than the
//!   white paper's `FinalVote(s)`), matching `consensus_model`.
//! * Pool keeps the *first* initial vote per validator per slot
//!   (Definition 12); later conflicting initial votes are recorded
//!   as equivocation observations and never counted. This differs
//!   from `consensus_model::evaluate_alpenglow_certificates`,
//!   which conservatively excludes equivocating stake entirely.
//! * Timeout *scheduling* (Definition 17 delays) is the caller's
//!   clock: the twin emits `ArmTimeouts` on first `ParentReady`
//!   for a window and consumes `Timeout` events. No wall clock is
//!   read here, so replay is fully deterministic.
//! * Block validity (execution, parent bank hash, leader schedule)
//!   is the caller's burden: a `Block` event asserts "complete and
//!   valid", exactly as Blokstor's event does in the paper.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::consensus_model::{
    AlpenglowCertificateKind, AlpenglowVote, AlpenglowVoteKind, BlockRoot, StakeSnapshot,
    ValidatorId,
};

/// Label attached to every twin report.
pub const VOTOR_TWIN_LABEL: &str = "Votor safety twin (white paper v1.1 Algorithms 1-2, \
    Definitions 12/14/15/16/18): executable shadow model over unauthenticated inputs, \
    vote intents only, no BLS verified, not finality evidence, no custom consensus";

/// Definition 16, `SafeToNotar` strong branch: `notar(b) >= 40%`.
pub const SAFE_TO_NOTAR_STRONG_PERCENT: u128 = 40;
/// Definition 16, `SafeToNotar` weak branch floor: `notar(b) >= 20%`.
pub const SAFE_TO_NOTAR_WEAK_NOTAR_PERCENT: u128 = 20;
/// Definition 16, `SafeToNotar` weak branch: `notar(b)+skip(s) >= 60%`.
pub const SAFE_TO_NOTAR_WEAK_COMBINED_PERCENT: u128 = 60;
/// Definition 16, `SafeToSkip`: `skip + sum notar - max notar >= 40%`.
pub const SAFE_TO_SKIP_PERCENT: u128 = 40;

/// White paper Definition 12: at most 3 notar-fallback votes stored
/// per validator per slot.
pub const MAX_NOTAR_FALLBACK_PER_VALIDATOR: usize = 3;
/// Bounded construction/evaluation, always (same rule as).
pub const MAX_TWIN_SLOTS: usize = 8_192;
pub const MAX_TWIN_BLOCKS: usize = 65_536;
pub const MAX_TWIN_ROOTS_PER_SLOT: usize = 16;
pub const MAX_TWIN_REPLAY_EVENTS: usize = 200_000;
/// Cap on indirectly-skipped slots enumerated per finalization.
pub const MAX_TWIN_INDIRECT_SKIP_SPAN: u64 = 100_000;

/// Exact-integer percent check, no floating point, no overflow
/// for any `u128` inputs (the previous saturating
/// `stake * 100 >= percent * total` form returned true for
/// e.g. stake = total/2 at 60% once both products saturated;
/// these are public functions, so adversarial magnitudes must
/// not manufacture a threshold). Decomposed
/// `ceil(total * percent / 100)` like the certificate engines.
fn meets_percent(stake: u128, total: u128, percent: u128) -> bool {
    if total == 0 || percent > 100 {
        return false;
    }
    let required = (total / 100) * percent + ((total % 100) * percent).div_ceil(100);
    stake >= required
}

/// Definition 16 `SafeToNotar` stake condition (the "already voted,
/// but not to notarize b" precondition is state, checked by the
/// twin): `notar(b) >= 40%`, or `notar(b) >= 20%` and
/// `notar(b) + skip(s) >= 60%`. `skip_stake` counts initial skip
/// votes only, per the paper's `skip(s)` definition.
pub fn safe_to_notar_threshold(notar_stake: u128, skip_stake: u128, total_stake: u128) -> bool {
    meets_percent(notar_stake, total_stake, SAFE_TO_NOTAR_STRONG_PERCENT)
        || (meets_percent(notar_stake, total_stake, SAFE_TO_NOTAR_WEAK_NOTAR_PERCENT)
            && meets_percent(
                notar_stake.saturating_add(skip_stake),
                total_stake,
                SAFE_TO_NOTAR_WEAK_COMBINED_PERCENT,
            ))
}

/// Definition 16 `SafeToSkip` stake condition:
/// `skip(s) + sum_b notar(b) - max_b notar(b) >= 40%`, over initial
/// notarize votes per distinct root `b` in the slot. Intuition: at
/// least 40% of stake voted against every single candidate block,
/// so no block can still reach the 80% fast-finalization bar.
pub fn safe_to_skip_threshold(
    skip_stake: u128,
    notar_stakes_by_root: &[u128],
    total_stake: u128,
) -> bool {
    // Cap accumulation at the required stake. The exact
    // decision only needs `skip + (sum - max) >= required`, and
    // capping each addend at `required` preserves that decision
    // while making overflow (saturating sums of forged stakes)
    // unable to inflate or deflate the result. `sum - max` is
    // the sum of every root except one maximal root.
    if total_stake == 0 {
        return false;
    }
    let required = (total_stake / 100) * SAFE_TO_SKIP_PERCENT
        + ((total_stake % 100) * SAFE_TO_SKIP_PERCENT).div_ceil(100);
    let max = notar_stakes_by_root.iter().copied().max().unwrap_or(0);
    let mut skipped_max = false;
    let mut against: u128 = skip_stake.min(required);
    for stake in notar_stakes_by_root {
        if !skipped_max && *stake == max {
            skipped_max = true;
            continue;
        }
        against = against.saturating_add((*stake).min(required)).min(required);
        if against >= required {
            return true;
        }
    }
    against >= required
}

/// Minimum stake that must have voted for *both* sides if two
/// certificates with these counted stakes exist over one snapshot:
/// `max(0, a + b - total)`. This is the arithmetic heart of the
/// 20+20 model: two conflicting 60% certificates need >= 20%
/// double-voting stake; an 80% fast-finalization certificate and a
/// 60% skip certificate for the same slot need >= 40%.
pub fn quorum_intersection_lower_bound(a: u128, b: u128, total_stake: u128) -> u128 {
    // Exact even when `a + b` overflows u128 (the
    // saturating form returned 0 for a = b = total = u128::MAX,
    // whose true overlap is u128::MAX); capped at u128::MAX
    // only when the true value is unrepresentable.
    if a >= total_stake {
        (a - total_stake).saturating_add(b)
    } else if b >= total_stake {
        (b - total_stake).saturating_add(a)
    } else {
        // a, b < total: a + b - total < total, computed without
        // forming a + b (which can still overflow near MAX).
        a.saturating_sub(total_stake - b)
    }
}

/// Percent form of [`quorum_intersection_lower_bound`] for
/// certificate threshold percents (e.g. 60 and 60 -> 20).
pub fn conflicting_certificate_min_overlap_percent(a_percent: u128, b_percent: u128) -> u128 {
    a_percent.saturating_add(b_percent).saturating_sub(100)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VotorTwinConfig {
    /// Slots per leader window (canonical: 4).
    pub window_slots: u64,
    /// First slot of the epoch the windows are anchored to; window
    /// starts are `window_anchor_slot + k * window_slots`.
    pub window_anchor_slot: u64,
    /// When true (default), an observed vote from our own identity
    /// that the twin did not itself cast is a safety violation and
    /// freezes the twin. Disable only for pure Pool observation of
    /// a validator whose votes are produced elsewhere.
    pub enforce_self_vote_shadow: bool,
}

impl Default for VotorTwinConfig {
    fn default() -> Self {
        Self {
            window_slots: crate::consensus_model::LEADER_WINDOW_SLOTS,
            window_anchor_slot: 0,
            enforce_self_vote_shadow: true,
        }
    }
}

impl VotorTwinConfig {
    pub fn window_start(&self, slot: u64) -> Option<u64> {
        if self.window_slots == 0 || slot < self.window_anchor_slot {
            return None;
        }
        let offset = slot - self.window_anchor_slot;
        Some(self.window_anchor_slot + offset - offset % self.window_slots)
    }

    pub fn is_window_start(&self, slot: u64) -> bool {
        self.window_start(slot) == Some(slot)
    }

    pub fn window_slots_of(&self, slot: u64) -> Vec<u64> {
        match self.window_start(slot) {
            Some(start) => (0..self.window_slots)
                .filter_map(|i| start.checked_add(i))
                .collect(),
            None => Vec::new(),
        }
    }
}

/// One input to the twin. `Block` asserts a complete, valid block
/// (Blokstor's event in the paper); `ObserveVote` is one
/// unauthenticated vote-shaped message for Pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwinEvent {
    Block {
        slot: u64,
        root: BlockRoot,
        parent_root: BlockRoot,
    },
    Timeout {
        slot: u64,
    },
    ObserveVote(AlpenglowVote),
    /// External `ParentReady` (bootstrap / genesis parent, or a
    /// certificate the caller verified elsewhere). Derived
    /// `ParentReady` events are produced internally as well.
    ObserveParentReady {
        slot: u64,
        parent_root: BlockRoot,
    },
    /// Trust anchor: a block the caller already knows is finalized
    /// (e.g. genesis or a verified checkpoint). Later finalizations
    /// must descend from it when ancestry is known.
    SeedFinalized {
        slot: u64,
        root: BlockRoot,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalityPath {
    /// 80% notarize certificate (Definition 14, fast).
    Fast,
    /// Notarization + finalization certificates (Definition 14).
    Slow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyViolationKind {
    /// A certificate would finalize a different root in an already
    /// finalized slot.
    ConflictingFinalizedSameSlot,
    /// A certificate would finalize a block that provably does not
    /// descend from the finalized tip.
    FinalizedNotDescendantOfTip,
    /// A skip certificate formed for an already finalized slot.
    SkipCertificateForFinalizedSlot,
    /// A certificate would finalize a block in a skip-certified
    /// (or indirectly skipped) slot.
    FinalizedInSkippedSlot,
    /// An observed vote from our identity that the twin never cast.
    UnexpectedSelfVote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyViolation {
    pub kind: SafetyViolationKind,
    pub slot: u64,
    /// Root already finalized / cast by the twin, when applicable.
    pub existing_root: Option<BlockRoot>,
    /// Root the conflicting certificate / vote tried to introduce.
    pub attempted_root: Option<BlockRoot>,
}

/// One output of the twin. `CastVote` is an intent for the real
/// voter to sign and broadcast; the twin itself sends nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwinAction {
    CastVote(AlpenglowVote),
    /// First `ParentReady` for a window: arm Definition 17
    /// timeouts for these slots (caller's clock).
    ArmTimeouts {
        window_start: u64,
        slots: Vec<u64>,
    },
    ParentReady {
        slot: u64,
        parent_root: BlockRoot,
    },
    CertificateFormed {
        slot: u64,
        kind: AlpenglowCertificateKind,
        root: Option<BlockRoot>,
    },
    Finalized {
        slot: u64,
        root: BlockRoot,
        path: FinalityPath,
        /// False when the parent chain back to the previous
        /// finalized tip was not fully known, so descent could not
        /// be checked (accepted on certificate arithmetic alone).
        ancestry_verified: bool,
    },
    EquivocationObserved {
        validator: ValidatorId,
        slot: u64,
        first: AlpenglowVote,
        second: AlpenglowVote,
    },
    SafetyViolation(SafetyViolation),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VotorTwinError {
    InvalidConfig(&'static str),
    UnknownSelfValidator,
    ZeroSelfStake,
    InvalidBlock(&'static str),
    InvalidEvent(&'static str),
    InputTooLarge(&'static str),
    /// The twin froze after a safety violation; inspect state, do
    /// not cast further votes from it.
    Frozen,
}

impl fmt::Display for VotorTwinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VotorTwinError::InvalidConfig(why) => write!(f, "invalid twin config: {why}"),
            VotorTwinError::UnknownSelfValidator => {
                write!(f, "twin identity is not in the stake snapshot")
            }
            VotorTwinError::ZeroSelfStake => write!(f, "twin identity has zero stake"),
            VotorTwinError::InvalidBlock(why) => write!(f, "invalid block event: {why}"),
            VotorTwinError::InvalidEvent(why) => write!(f, "invalid twin event: {why}"),
            VotorTwinError::InputTooLarge(what) => write!(f, "input too large: {what}"),
            VotorTwinError::Frozen => {
                write!(f, "votor safety twin is frozen after a safety violation")
            }
        }
    }
}

impl std::error::Error for VotorTwinError {}

/// Public read-only view of Definition 18 per-slot state flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotFlags {
    pub parent_ready_roots: Vec<BlockRoot>,
    pub voted: bool,
    pub voted_notar: Option<BlockRoot>,
    pub voted_skip: bool,
    pub block_notarized_roots: Vec<BlockRoot>,
    pub its_over: bool,
    pub bad_window: bool,
    pub pending_root: Option<BlockRoot>,
}

/// Deterministic summary of a twin run / replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwinReport {
    pub label: &'static str,
    pub own_votes: Vec<AlpenglowVote>,
    /// `(slot, kind, root)` in formation order.
    pub certificates: Vec<(u64, AlpenglowCertificateKind, Option<BlockRoot>)>,
    /// `(slot, root)` finalized, slot order.
    pub finalized: Vec<(u64, BlockRoot)>,
    pub skip_certified_slots: Vec<u64>,
    pub equivocations_observed: usize,
    pub violations: Vec<SafetyViolation>,
    pub frozen: bool,
    pub duplicate_votes_ignored: usize,
    pub invalid_votes_excluded: usize,
    pub excess_fallback_votes_ignored: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockInfo {
    slot: u64,
    root: BlockRoot,
    parent_root: BlockRoot,
}

#[derive(Debug, Clone, Default)]
struct SlotState {
    parent_ready: BTreeSet<BlockRoot>,
    voted: bool,
    voted_notar: Option<BlockRoot>,
    voted_skip: bool,
    block_notarized: BTreeSet<BlockRoot>,
    its_over: bool,
    bad_window: bool,
    pending: Option<BlockInfo>,
    own_notar_fallback_roots: BTreeSet<BlockRoot>,
    own_skip_fallback: bool,
    safe_to_notar_handled: BTreeSet<BlockRoot>,
    safe_to_skip_handled: bool,
    timeouts_armed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitialVote {
    Notarize(BlockRoot),
    Skip,
}

/// Pool state for one slot (Definition 12 storage rules).
#[derive(Debug, Clone, Default)]
struct PoolSlot {
    /// First initial vote per validator; later conflicting initial
    /// votes are equivocation observations, never counted.
    initial: BTreeMap<ValidatorId, InitialVote>,
    notar_fallback: BTreeMap<ValidatorId, BTreeSet<BlockRoot>>,
    skip_fallback: BTreeSet<ValidatorId>,
    finalize: BTreeMap<ValidatorId, BlockRoot>,
    /// `(kind rank, root)` certificates already formed.
    certificates: BTreeSet<(u8, Option<BlockRoot>)>,
    roots_seen: BTreeSet<BlockRoot>,
}

fn certificate_rank(kind: AlpenglowCertificateKind) -> u8 {
    match kind {
        AlpenglowCertificateKind::FastFinalization => 0,
        AlpenglowCertificateKind::Notarization => 1,
        AlpenglowCertificateKind::Finalization => 2,
        AlpenglowCertificateKind::NotarFallback => 3,
        AlpenglowCertificateKind::Skip => 4,
    }
}

fn certificate_kind(rank: u8) -> AlpenglowCertificateKind {
    match rank {
        0 => AlpenglowCertificateKind::FastFinalization,
        1 => AlpenglowCertificateKind::Notarization,
        2 => AlpenglowCertificateKind::Finalization,
        3 => AlpenglowCertificateKind::NotarFallback,
        _ => AlpenglowCertificateKind::Skip,
    }
}

/// The safety twin. One instance shadows one validator identity
/// over one stake snapshot (one epoch). Deterministic: the same
/// event sequence always produces the same actions.
#[derive(Debug, Clone)]
pub struct VotorSafetyTwin {
    snapshot: StakeSnapshot,
    me: ValidatorId,
    config: VotorTwinConfig,
    slots: BTreeMap<u64, SlotState>,
    pool: BTreeMap<u64, PoolSlot>,
    blocks: BTreeMap<BlockRoot, BlockInfo>,
    finalized: BTreeMap<u64, BlockRoot>,
    finalized_tip: Option<(u64, BlockRoot)>,
    skip_certified: BTreeSet<u64>,
    indirectly_skipped: BTreeSet<u64>,
    own_votes: Vec<AlpenglowVote>,
    certificates_formed: Vec<(u64, AlpenglowCertificateKind, Option<BlockRoot>)>,
    equivocations: Vec<(ValidatorId, u64, AlpenglowVote, AlpenglowVote)>,
    violations: Vec<SafetyViolation>,
    frozen: bool,
    duplicate_votes_ignored: usize,
    invalid_votes_excluded: usize,
    excess_fallback_votes_ignored: usize,
}

impl VotorSafetyTwin {
    pub fn new(
        snapshot: StakeSnapshot,
        me: ValidatorId,
        config: VotorTwinConfig,
    ) -> Result<Self, VotorTwinError> {
        if config.window_slots == 0 || config.window_slots > 64 {
            return Err(VotorTwinError::InvalidConfig(
                "window_slots must be in 1..=64",
            ));
        }
        match snapshot.stake_of(&me) {
            None => return Err(VotorTwinError::UnknownSelfValidator),
            Some(0) => return Err(VotorTwinError::ZeroSelfStake),
            Some(_) => {}
        }
        Ok(Self {
            snapshot,
            me,
            config,
            slots: BTreeMap::new(),
            pool: BTreeMap::new(),
            blocks: BTreeMap::new(),
            finalized: BTreeMap::new(),
            finalized_tip: None,
            skip_certified: BTreeSet::new(),
            indirectly_skipped: BTreeSet::new(),
            own_votes: Vec::new(),
            certificates_formed: Vec::new(),
            equivocations: Vec::new(),
            violations: Vec::new(),
            frozen: false,
            duplicate_votes_ignored: 0,
            invalid_votes_excluded: 0,
            excess_fallback_votes_ignored: 0,
        })
    }

    pub fn label(&self) -> &'static str {
        VOTOR_TWIN_LABEL
    }

    pub fn me(&self) -> ValidatorId {
        self.me
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    pub fn own_votes(&self) -> &[AlpenglowVote] {
        &self.own_votes
    }

    pub fn finalized(&self) -> Vec<(u64, BlockRoot)> {
        self.finalized.iter().map(|(s, r)| (*s, *r)).collect()
    }

    pub fn finalized_tip(&self) -> Option<(u64, BlockRoot)> {
        self.finalized_tip
    }

    pub fn slot_flags(&self, slot: u64) -> Option<SlotFlags> {
        self.slots.get(&slot).map(|state| SlotFlags {
            parent_ready_roots: state.parent_ready.iter().copied().collect(),
            voted: state.voted,
            voted_notar: state.voted_notar,
            voted_skip: state.voted_skip,
            block_notarized_roots: state.block_notarized.iter().copied().collect(),
            its_over: state.its_over,
            bad_window: state.bad_window,
            pending_root: state.pending.map(|b| b.root),
        })
    }

    pub fn report(&self) -> TwinReport {
        TwinReport {
            label: VOTOR_TWIN_LABEL,
            own_votes: self.own_votes.clone(),
            certificates: self.certificates_formed.clone(),
            finalized: self.finalized(),
            skip_certified_slots: self.skip_certified.iter().copied().collect(),
            equivocations_observed: self.equivocations.len(),
            violations: self.violations.clone(),
            frozen: self.frozen,
            duplicate_votes_ignored: self.duplicate_votes_ignored,
            invalid_votes_excluded: self.invalid_votes_excluded,
            excess_fallback_votes_ignored: self.excess_fallback_votes_ignored,
        }
    }

    fn ensure_slot(&mut self, slot: u64) -> Result<(), VotorTwinError> {
        if !self.slots.contains_key(&slot) {
            if self.slots.len() >= MAX_TWIN_SLOTS {
                return Err(VotorTwinError::InputTooLarge("twin slots"));
            }
            self.slots.insert(slot, SlotState::default());
            self.pool.entry(slot).or_default();
        }
        Ok(())
    }

    fn stake(&self, validator: &ValidatorId) -> u128 {
        self.snapshot.stake_of(validator).unwrap_or(0) as u128
    }

    fn total_stake(&self) -> u128 {
        self.snapshot.total_stake()
    }

    /// Applies one event and returns every resulting action in
    /// deterministic order. Quarantined input (unknown validator,
    /// malformed vote) is counted, never fatal; a safety violation
    /// freezes the twin and later events return
    /// [`VotorTwinError::Frozen`].
    pub fn apply(&mut self, event: TwinEvent) -> Result<Vec<TwinAction>, VotorTwinError> {
        if self.frozen {
            return Err(VotorTwinError::Frozen);
        }
        let mut actions = Vec::new();
        match event {
            TwinEvent::Block {
                slot,
                root,
                parent_root,
            } => self.on_block(slot, root, parent_root, &mut actions)?,
            TwinEvent::Timeout { slot } => {
                // A timeout for a slot before the window
                // anchor names no leader window; refuse it
                // instead of silently creating state (a stale /
                // mis-anchored clock must not look like a handled
                // timeout). Repeated timeouts stay idempotent
                // via the `voted` check below.
                if self.config.window_start(slot).is_none() {
                    return Err(VotorTwinError::InvalidEvent(
                        "timeout slot is before the leader-window anchor",
                    ));
                }
                self.ensure_slot(slot)?;
                // Algorithm 1: upon Timeout(s), if not Voted, skip window.
                if !self.slots[&slot].voted {
                    self.try_skip_window(slot, &mut actions)?;
                }
            }
            TwinEvent::ObserveVote(vote) => self.on_observe_vote(vote, &mut actions)?,
            TwinEvent::ObserveParentReady { slot, parent_root } => {
                if parent_root == [0u8; 32] {
                    return Err(VotorTwinError::InvalidEvent(
                        "parent-ready carries all-zero root sentinel",
                    ));
                }
                if !self.config.is_window_start(slot) {
                    return Err(VotorTwinError::InvalidEvent(
                        "parent-ready slot is not a leader-window start",
                    ));
                }
                self.ensure_slot(slot)?;
                self.on_parent_ready(slot, parent_root, &mut actions)?;
            }
            TwinEvent::SeedFinalized { slot, root } => {
                if root == [0u8; 32] {
                    return Err(VotorTwinError::InvalidEvent(
                        "seed-finalized carries all-zero root sentinel",
                    ));
                }
                self.ensure_slot(slot)?;
                self.finalize_block(slot, root, FinalityPath::Slow, true, &mut actions);
            }
        }
        Ok(actions)
    }

    fn on_block(
        &mut self,
        slot: u64,
        root: BlockRoot,
        parent_root: BlockRoot,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        if root == [0u8; 32] || parent_root == [0u8; 32] {
            return Err(VotorTwinError::InvalidBlock(
                "block or parent root is the all-zero sentinel",
            ));
        }
        if root == parent_root {
            return Err(VotorTwinError::InvalidBlock("block is its own parent"));
        }
        self.ensure_slot(slot)?;
        let block = BlockInfo {
            slot,
            root,
            parent_root,
        };
        match self.blocks.get(&root) {
            Some(existing) if *existing != block => {
                return Err(VotorTwinError::InvalidBlock(
                    "same root announced with a different slot or parent",
                ));
            }
            Some(_) => {}
            None => {
                if self.blocks.len() >= MAX_TWIN_BLOCKS {
                    return Err(VotorTwinError::InputTooLarge("twin blocks"));
                }
                // A known parent must sit in an earlier slot.
                if let Some(parent) = self.blocks.get(&parent_root)
                    && parent.slot >= slot
                {
                    return Err(VotorTwinError::InvalidBlock(
                        "parent block slot is not before child slot",
                    ));
                }
                self.blocks.insert(root, block);
            }
        }
        // Algorithm 1: upon Block, tryNotar; on success
        // checkPendingBlocks; else if not Voted, keep as pending.
        if self.try_notar(block, actions)? {
            self.check_pending_blocks(actions)?;
        } else if !self.slots[&slot].voted {
            self.slots.get_mut(&slot).expect("slot ensured").pending = Some(block);
        }
        // Knowing this block's parent can unblock a deferred
        // SafeToNotar for this slot.
        self.evaluate_safe_events(slot, actions)?;
        Ok(())
    }

    fn on_observe_vote(
        &mut self,
        vote: AlpenglowVote,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        // Style quarantine: one bad vote never disables Pool.
        if vote.validate().is_err() || self.snapshot.stake_of(&vote.validator).is_none() {
            self.invalid_votes_excluded += 1;
            return Ok(());
        }
        if self.config.enforce_self_vote_shadow && vote.validator == self.me {
            if self.own_votes.contains(&vote) {
                self.duplicate_votes_ignored += 1;
                return Ok(());
            }
            // A vote under our identity that the twin never cast:
            // key misuse or a divergent voter. Freeze, fail-closed.
            self.raise_violation(
                SafetyViolation {
                    kind: SafetyViolationKind::UnexpectedSelfVote,
                    slot: vote.slot,
                    existing_root: None,
                    attempted_root: vote.root,
                },
                actions,
            );
            return Ok(());
        }
        self.ensure_slot(vote.slot)?;
        self.ingest_vote(vote, actions)
    }

    fn on_parent_ready(
        &mut self,
        slot: u64,
        parent_root: BlockRoot,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        let state = self.slots.get_mut(&slot).expect("slot ensured");
        if !state.parent_ready.insert(parent_root) {
            return Ok(());
        }
        let arm = !state.timeouts_armed;
        state.timeouts_armed = true;
        actions.push(TwinAction::ParentReady { slot, parent_root });
        if arm {
            actions.push(TwinAction::ArmTimeouts {
                window_start: slot,
                slots: self.config.window_slots_of(slot),
            });
        }
        // Algorithm 1: upon ParentReady, checkPendingBlocks.
        self.check_pending_blocks(actions)
    }

    /// Algorithm 2 `tryNotar`. Returns true iff a notarize vote
    /// was cast.
    fn try_notar(
        &mut self,
        block: BlockInfo,
        actions: &mut Vec<TwinAction>,
    ) -> Result<bool, VotorTwinError> {
        if self.frozen {
            return Ok(false);
        }
        self.ensure_slot(block.slot)?;
        if self.slots[&block.slot].voted {
            return Ok(false);
        }
        let parent_acceptable = if self.config.is_window_start(block.slot) {
            self.slots[&block.slot]
                .parent_ready
                .contains(&block.parent_root)
        } else {
            block.slot > 0
                && self
                    .slots
                    .get(&(block.slot - 1))
                    .is_some_and(|prev| prev.voted_notar == Some(block.parent_root))
        };
        if !parent_acceptable {
            return Ok(false);
        }
        {
            let state = self.slots.get_mut(&block.slot).expect("slot ensured");
            state.voted = true;
            state.voted_notar = Some(block.root);
            state.pending = None;
        }
        self.cast_own_vote(
            AlpenglowVote {
                validator: self.me,
                slot: block.slot,
                kind: AlpenglowVoteKind::Notarize,
                root: Some(block.root),
            },
            actions,
        )?;
        // Algorithm 2: tryFinal right after casting notarize (a
        // notarization certificate may already be in Pool).
        self.try_final(block.slot, block.root, actions)?;
        Ok(true)
    }

    /// Algorithm 2 `tryFinal`: finalize only our own notarized
    /// root, only with its notarization certificate in Pool, and
    /// never from a `BadWindow` slot.
    fn try_final(
        &mut self,
        slot: u64,
        root: BlockRoot,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        if self.frozen {
            return Ok(());
        }
        self.ensure_slot(slot)?;
        let state = &self.slots[&slot];
        if state.its_over
            || state.bad_window
            || state.voted_notar != Some(root)
            || !state.block_notarized.contains(&root)
        {
            return Ok(());
        }
        self.slots.get_mut(&slot).expect("slot ensured").its_over = true;
        self.cast_own_vote(
            AlpenglowVote {
                validator: self.me,
                slot,
                kind: AlpenglowVoteKind::Finalize,
                root: Some(root),
            },
            actions,
        )
    }

    /// Algorithm 2 `trySkipWindow`: skip every unvoted slot in the
    /// leader window containing `slot`.
    fn try_skip_window(
        &mut self,
        slot: u64,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        for k in self.config.window_slots_of(slot) {
            if self.frozen {
                return Ok(());
            }
            self.ensure_slot(k)?;
            if self.slots[&k].voted {
                continue;
            }
            // Stale-timeout guard: never cast a skip vote
            // for a slot already decided by certificate
            // (finalized, skip-certified, or indirectly
            // skipped) merely because this validator had not
            // voted in it; undecided window slots still skip.
            if self.finalized.contains_key(&k)
                || self.skip_certified.contains(&k)
                || self.indirectly_skipped.contains(&k)
            {
                continue;
            }
            {
                let state = self.slots.get_mut(&k).expect("slot ensured");
                state.voted = true;
                state.voted_skip = true;
                state.bad_window = true;
                state.pending = None;
            }
            self.cast_own_vote(
                AlpenglowVote {
                    validator: self.me,
                    slot: k,
                    kind: AlpenglowVoteKind::Skip,
                    root: None,
                },
                actions,
            )?;
        }
        Ok(())
    }

    /// Algorithm 2 `checkPendingBlocks`, increasing slot order.
    fn check_pending_blocks(
        &mut self,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        loop {
            if self.frozen {
                return Ok(());
            }
            let mut pending: Vec<BlockInfo> = self
                .slots
                .values()
                .filter_map(|state| state.pending)
                .collect();
            pending.sort_by_key(|block| block.slot);
            let mut progress = false;
            for block in pending {
                if self.try_notar(block, actions)? {
                    progress = true;
                }
                if self.frozen {
                    return Ok(());
                }
            }
            if !progress {
                return Ok(());
            }
        }
    }

    fn cast_own_vote(
        &mut self,
        vote: AlpenglowVote,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        debug_assert_eq!(vote.validator, self.me);
        debug_assert!(vote.validate().is_ok());
        self.own_votes.push(vote);
        actions.push(TwinAction::CastVote(vote));
        self.ensure_slot(vote.slot)?;
        self.ingest_vote(vote, actions)
    }

    /// Pool ingestion under Definition 12 storage rules, then all
    /// derived events (certificates, finalization, parent-ready,
    /// safe-to fallback handlers).
    fn ingest_vote(
        &mut self,
        vote: AlpenglowVote,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        let slot = vote.slot;
        // Bound distinct roots tracked per slot.
        if let Some(root) = vote.root {
            let pool = self.pool.get_mut(&slot).expect("slot ensured");
            if !pool.roots_seen.contains(&root) {
                if pool.roots_seen.len() >= MAX_TWIN_ROOTS_PER_SLOT {
                    self.invalid_votes_excluded += 1;
                    return Ok(());
                }
                pool.roots_seen.insert(root);
            }
        }
        let mut equivocation: Option<(AlpenglowVote, AlpenglowVote)> = None;
        let mut duplicate = false;
        let mut excess_fallback = false;
        {
            let pool = self.pool.get_mut(&slot).expect("slot ensured");
            match vote.kind {
                AlpenglowVoteKind::Notarize | AlpenglowVoteKind::Skip => {
                    let initial = match vote.kind {
                        AlpenglowVoteKind::Notarize => {
                            InitialVote::Notarize(vote.root.expect("validated root"))
                        }
                        _ => InitialVote::Skip,
                    };
                    match pool.initial.get(&vote.validator) {
                        None => {
                            pool.initial.insert(vote.validator, initial);
                        }
                        Some(existing) if *existing == initial => {
                            duplicate = true;
                        }
                        Some(existing) => {
                            // First initial vote wins (Definition
                            // 12); the conflicting one is evidence,
                            // never counted.
                            let first = AlpenglowVote {
                                validator: vote.validator,
                                slot,
                                kind: match existing {
                                    InitialVote::Notarize(_) => AlpenglowVoteKind::Notarize,
                                    InitialVote::Skip => AlpenglowVoteKind::Skip,
                                },
                                root: match existing {
                                    InitialVote::Notarize(root) => Some(*root),
                                    InitialVote::Skip => None,
                                },
                            };
                            equivocation = Some((first, vote));
                        }
                    }
                }
                AlpenglowVoteKind::NotarizeFallback => {
                    let root = vote.root.expect("validated root");
                    let roots = pool.notar_fallback.entry(vote.validator).or_default();
                    if roots.contains(&root) {
                        duplicate = true;
                    } else if roots.len() >= MAX_NOTAR_FALLBACK_PER_VALIDATOR {
                        excess_fallback = true;
                    } else {
                        roots.insert(root);
                    }
                }
                AlpenglowVoteKind::SkipFallback => {
                    if !pool.skip_fallback.insert(vote.validator) {
                        duplicate = true;
                    }
                }
                AlpenglowVoteKind::Finalize => {
                    let root = vote.root.expect("validated root");
                    // An honest validator finalizes only the root
                    // it notarized; a finalize vote contradicting
                    // its initial vote is equivocation evidence and
                    // is never counted.
                    let contradicts_initial = match pool.initial.get(&vote.validator) {
                        Some(InitialVote::Skip) => true,
                        Some(InitialVote::Notarize(initial_root)) => *initial_root != root,
                        None => false,
                    };
                    if contradicts_initial && !pool.finalize.contains_key(&vote.validator) {
                        let first = match pool.initial.get(&vote.validator) {
                            Some(InitialVote::Notarize(initial_root)) => AlpenglowVote {
                                validator: vote.validator,
                                slot,
                                kind: AlpenglowVoteKind::Notarize,
                                root: Some(*initial_root),
                            },
                            _ => AlpenglowVote {
                                validator: vote.validator,
                                slot,
                                kind: AlpenglowVoteKind::Skip,
                                root: None,
                            },
                        };
                        equivocation = Some((first, vote));
                    } else {
                        match pool.finalize.get(&vote.validator) {
                            None => {
                                pool.finalize.insert(vote.validator, root);
                            }
                            Some(existing) if *existing == root => {
                                duplicate = true;
                            }
                            Some(existing) => {
                                let first = AlpenglowVote {
                                    validator: vote.validator,
                                    slot,
                                    kind: AlpenglowVoteKind::Finalize,
                                    root: Some(*existing),
                                };
                                equivocation = Some((first, vote));
                            }
                        }
                    }
                }
            }
        }
        if duplicate {
            self.duplicate_votes_ignored += 1;
            return Ok(());
        }
        if excess_fallback {
            self.excess_fallback_votes_ignored += 1;
            return Ok(());
        }
        if let Some((first, second)) = equivocation {
            self.equivocations
                .push((vote.validator, slot, first, second));
            actions.push(TwinAction::EquivocationObserved {
                validator: vote.validator,
                slot,
                first,
                second,
            });
            return Ok(());
        }
        self.after_pool_change(slot, actions)
    }

    /// Stake tallies for one Pool slot: notarize stake per root,
    /// initial skip stake, and per-certificate unions. Every
    /// validator's stake counts at most once inside one union.
    fn pool_tallies(
        &self,
        slot: u64,
    ) -> (
        BTreeMap<BlockRoot, u128>,
        u128,
        BTreeMap<BlockRoot, u128>,
        u128,
        BTreeMap<BlockRoot, u128>,
    ) {
        let mut notar: BTreeMap<BlockRoot, u128> = BTreeMap::new();
        let mut skip_initial: u128 = 0;
        let mut notar_union_validators: BTreeMap<BlockRoot, BTreeSet<ValidatorId>> =
            BTreeMap::new();
        let mut skip_union_validators: BTreeSet<ValidatorId> = BTreeSet::new();
        let mut finalize: BTreeMap<BlockRoot, u128> = BTreeMap::new();
        if let Some(pool) = self.pool.get(&slot) {
            for (validator, initial) in &pool.initial {
                match initial {
                    InitialVote::Notarize(root) => {
                        *notar.entry(*root).or_insert(0) += self.stake(validator);
                        notar_union_validators
                            .entry(*root)
                            .or_default()
                            .insert(*validator);
                    }
                    InitialVote::Skip => {
                        skip_initial += self.stake(validator);
                        skip_union_validators.insert(*validator);
                    }
                }
            }
            for (validator, roots) in &pool.notar_fallback {
                for root in roots {
                    notar_union_validators
                        .entry(*root)
                        .or_default()
                        .insert(*validator);
                }
            }
            for validator in &pool.skip_fallback {
                skip_union_validators.insert(*validator);
            }
            for (validator, root) in &pool.finalize {
                *finalize.entry(*root).or_insert(0) += self.stake(validator);
            }
        }
        let notar_union = notar_union_validators
            .into_iter()
            .map(|(root, validators)| {
                (root, validators.iter().map(|v| self.stake(v)).sum::<u128>())
            })
            .collect();
        let skip_union = skip_union_validators
            .iter()
            .map(|v| self.stake(v))
            .sum::<u128>();
        (notar, skip_initial, notar_union, skip_union, finalize)
    }

    fn has_certificate(
        &self,
        slot: u64,
        kind: AlpenglowCertificateKind,
        root: Option<BlockRoot>,
    ) -> bool {
        self.pool
            .get(&slot)
            .is_some_and(|pool| pool.certificates.contains(&(certificate_rank(kind), root)))
    }

    /// True if Pool holds a notar-fallback-or-stronger certificate
    /// for `root` in any slot (Definition 15/16 parent condition).
    fn has_parent_certificate(&self, root: BlockRoot) -> bool {
        self.pool.values().any(|pool| {
            [
                AlpenglowCertificateKind::FastFinalization,
                AlpenglowCertificateKind::Notarization,
                AlpenglowCertificateKind::NotarFallback,
            ]
            .iter()
            .any(|kind| {
                pool.certificates
                    .contains(&(certificate_rank(*kind), Some(root)))
            })
        })
    }

    fn after_pool_change(
        &mut self,
        slot: u64,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        // Certificate formation can trigger votes (finalize, skip
        // window) that form further certificates in this slot;
        // iterate to a fixed point, bounded.
        for _ in 0..32 {
            if self.frozen {
                return Ok(());
            }
            let new_certificates = self.derive_certificates(slot);
            if new_certificates.is_empty() {
                break;
            }
            for (kind, root) in new_certificates {
                self.certificates_formed.push((slot, kind, root));
                actions.push(TwinAction::CertificateFormed { slot, kind, root });
                self.on_certificate(slot, kind, root, actions)?;
                if self.frozen {
                    return Ok(());
                }
            }
        }
        self.derive_parent_ready(actions)?;
        // A parent certificate in `slot` can unblock SafeToNotar
        // in `slot + 1`; evaluate both.
        self.evaluate_safe_events(slot, actions)?;
        if let Some(next) = slot.checked_add(1)
            && self.slots.contains_key(&next)
        {
            self.evaluate_safe_events(next, actions)?;
        }
        Ok(())
    }

    /// Table 6 thresholds over current Pool tallies; returns only
    /// certificates not formed before, strongest first.
    fn derive_certificates(
        &mut self,
        slot: u64,
    ) -> Vec<(AlpenglowCertificateKind, Option<BlockRoot>)> {
        let total = self.total_stake();
        let (notar, _skip_initial, notar_union, skip_union, finalize) = self.pool_tallies(slot);
        let mut candidates: Vec<(AlpenglowCertificateKind, Option<BlockRoot>)> = Vec::new();
        for (root, stake) in &notar {
            if meets_percent(
                *stake,
                total,
                AlpenglowCertificateKind::FastFinalization.threshold_percent(),
            ) {
                candidates.push((AlpenglowCertificateKind::FastFinalization, Some(*root)));
            }
            if meets_percent(
                *stake,
                total,
                AlpenglowCertificateKind::Notarization.threshold_percent(),
            ) {
                candidates.push((AlpenglowCertificateKind::Notarization, Some(*root)));
            }
        }
        for (root, stake) in &finalize {
            if meets_percent(
                *stake,
                total,
                AlpenglowCertificateKind::Finalization.threshold_percent(),
            ) {
                candidates.push((AlpenglowCertificateKind::Finalization, Some(*root)));
            }
        }
        for (root, stake) in &notar_union {
            if meets_percent(
                *stake,
                total,
                AlpenglowCertificateKind::NotarFallback.threshold_percent(),
            ) {
                candidates.push((AlpenglowCertificateKind::NotarFallback, Some(*root)));
            }
        }
        if meets_percent(
            skip_union,
            total,
            AlpenglowCertificateKind::Skip.threshold_percent(),
        ) {
            candidates.push((AlpenglowCertificateKind::Skip, None));
        }
        candidates.sort_by_key(|(kind, root)| (certificate_rank(*kind), *root));
        let pool = self.pool.get_mut(&slot).expect("slot ensured");
        candidates
            .into_iter()
            .filter(|(kind, root)| pool.certificates.insert((certificate_rank(*kind), *root)))
            .collect()
    }

    fn on_certificate(
        &mut self,
        slot: u64,
        kind: AlpenglowCertificateKind,
        root: Option<BlockRoot>,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        match (kind, root) {
            (AlpenglowCertificateKind::Notarization, Some(root)) => {
                // Definition 15 BlockNotarized -> Algorithm 1 handler.
                self.slots
                    .get_mut(&slot)
                    .expect("slot ensured")
                    .block_notarized
                    .insert(root);
                self.try_final(slot, root, actions)?;
                // A finalization certificate may already be in Pool.
                if self.has_certificate(slot, AlpenglowCertificateKind::Finalization, Some(root)) {
                    self.finalize_block(slot, root, FinalityPath::Slow, false, actions);
                }
            }
            (AlpenglowCertificateKind::FastFinalization, Some(root)) => {
                self.finalize_block(slot, root, FinalityPath::Fast, false, actions);
            }
            (AlpenglowCertificateKind::Finalization, Some(root)) => {
                // Definition 14 slow path needs the notarization
                // certificate too; otherwise hold until it forms.
                if self.has_certificate(slot, AlpenglowCertificateKind::Notarization, Some(root)) {
                    self.finalize_block(slot, root, FinalityPath::Slow, false, actions);
                }
            }
            (AlpenglowCertificateKind::Skip, None) => {
                self.skip_certified.insert(slot);
                if let Some(finalized_root) = self.finalized.get(&slot).copied() {
                    self.raise_violation(
                        SafetyViolation {
                            kind: SafetyViolationKind::SkipCertificateForFinalizedSlot,
                            slot,
                            existing_root: Some(finalized_root),
                            attempted_root: None,
                        },
                        actions,
                    );
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Definition 15 `ParentReady` derivation: for a window start
    /// `s`, Pool holds a notarization or notar-fallback
    /// certificate for a previous block `b` and skip certificates
    /// for every slot between `b` and `s`.
    fn derive_parent_ready(&mut self, actions: &mut Vec<TwinAction>) -> Result<(), VotorTwinError> {
        let mut candidates: Vec<(u64, BlockRoot)> = Vec::new();
        for (slot, pool) in &self.pool {
            for (rank, root) in &pool.certificates {
                let kind = certificate_kind(*rank);
                if !matches!(
                    kind,
                    AlpenglowCertificateKind::Notarization
                        | AlpenglowCertificateKind::NotarFallback
                        | AlpenglowCertificateKind::FastFinalization
                ) {
                    continue;
                }
                let Some(parent_root) = root else { continue };
                // First window start strictly after the parent slot,
                // then further windows while every slot in between
                // is skip-certified.
                let mut start = match self.config.window_start(*slot) {
                    Some(window_start) => {
                        match window_start.checked_add(self.config.window_slots) {
                            Some(next) => next,
                            None => continue,
                        }
                    }
                    None => continue,
                };
                for _ in 0..1_024 {
                    if start <= *slot {
                        break;
                    }
                    let between_clear =
                        (*slot + 1..start).all(|s| self.skip_certified.contains(&s));
                    if !between_clear {
                        break;
                    }
                    candidates.push((start, *parent_root));
                    match start.checked_add(self.config.window_slots) {
                        Some(next) => start = next,
                        None => break,
                    }
                }
            }
        }
        candidates.sort();
        candidates.dedup();
        for (slot, parent_root) in candidates {
            if self.frozen {
                return Ok(());
            }
            if self.ensure_slot(slot).is_err() {
                continue;
            }
            self.on_parent_ready(slot, parent_root, actions)?;
        }
        Ok(())
    }

    /// Definition 16 fallback handlers (Algorithm 1
    /// `SafeToNotar` / `SafeToSkip`): `trySkipWindow` first, then
    /// the fallback vote unless `ItsOver`.
    fn evaluate_safe_events(
        &mut self,
        slot: u64,
        actions: &mut Vec<TwinAction>,
    ) -> Result<(), VotorTwinError> {
        if self.frozen || !self.slots.contains_key(&slot) {
            return Ok(());
        }
        let total = self.total_stake();
        let (notar, skip_initial, _union, _skip_union, _finalize) = self.pool_tallies(slot);
        let state = &self.slots[&slot];
        if !state.voted {
            return Ok(());
        }
        // SafeToNotar candidates, deterministic root order.
        let mut notar_candidates: Vec<BlockRoot> = Vec::new();
        for (root, stake) in &notar {
            if state.voted_notar == Some(*root)
                || state.safe_to_notar_handled.contains(root)
                || !safe_to_notar_threshold(*stake, skip_initial, total)
            {
                continue;
            }
            // Definition 16 parent gate for non-first window slots:
            // the parent's notar-fallback certificate must be in
            // Pool. Unknown parent -> defer, do not mark handled.
            if !self.config.is_window_start(slot) {
                let parent_ready = self
                    .blocks
                    .get(root)
                    .is_some_and(|block| self.has_parent_certificate(block.parent_root));
                if !parent_ready {
                    continue;
                }
            }
            notar_candidates.push(*root);
        }
        for root in notar_candidates {
            if self.frozen {
                return Ok(());
            }
            self.slots
                .get_mut(&slot)
                .expect("slot ensured")
                .safe_to_notar_handled
                .insert(root);
            self.try_skip_window(slot, actions)?;
            let should_cast = {
                let state = self.slots.get_mut(&slot).expect("slot ensured");
                if !state.its_over && !state.own_notar_fallback_roots.contains(&root) {
                    state.bad_window = true;
                    state.own_notar_fallback_roots.insert(root);
                    true
                } else {
                    false
                }
            };
            if should_cast {
                self.cast_own_vote(
                    AlpenglowVote {
                        validator: self.me,
                        slot,
                        kind: AlpenglowVoteKind::NotarizeFallback,
                        root: Some(root),
                    },
                    actions,
                )?;
            }
        }
        // SafeToSkip.
        let state = &self.slots[&slot];
        if !state.voted_skip && !state.safe_to_skip_handled {
            let notar_stakes: Vec<u128> = notar.values().copied().collect();
            if safe_to_skip_threshold(skip_initial, &notar_stakes, total) {
                self.slots
                    .get_mut(&slot)
                    .expect("slot ensured")
                    .safe_to_skip_handled = true;
                self.try_skip_window(slot, actions)?;
                let should_cast = {
                    let state = self.slots.get_mut(&slot).expect("slot ensured");
                    if !state.its_over && !state.own_skip_fallback {
                        state.bad_window = true;
                        state.own_skip_fallback = true;
                        true
                    } else {
                        false
                    }
                };
                if should_cast {
                    self.cast_own_vote(
                        AlpenglowVote {
                            validator: self.me,
                            slot,
                            kind: AlpenglowVoteKind::SkipFallback,
                            root: None,
                        },
                        actions,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Known ancestry chain of `root`, tip first, following known
    /// parent links while slots strictly decrease. Second return
    /// value: chain reached a block whose parent is unknown
    /// (incomplete) vs. terminated at a known root block.
    fn ancestry_chain(&self, slot: u64, root: BlockRoot) -> (Vec<(u64, BlockRoot)>, bool) {
        let mut chain = vec![(slot, root)];
        let mut seen: BTreeSet<BlockRoot> = BTreeSet::from([root]);
        let mut cursor = root;
        let mut cursor_slot = slot;
        loop {
            let Some(block) = self.blocks.get(&cursor) else {
                return (chain, true);
            };
            if block.slot != cursor_slot {
                return (chain, true);
            }
            let parent = block.parent_root;
            if !seen.insert(parent) {
                return (chain, true);
            }
            match self.blocks.get(&parent) {
                Some(parent_block) if parent_block.slot < cursor_slot => {
                    chain.push((parent_block.slot, parent));
                    cursor = parent;
                    cursor_slot = parent_block.slot;
                }
                Some(_) => return (chain, true),
                None => return (chain, true),
            }
        }
    }

    fn raise_violation(&mut self, violation: SafetyViolation, actions: &mut Vec<TwinAction>) {
        self.violations.push(violation);
        self.frozen = true;
        actions.push(TwinAction::SafetyViolation(violation));
    }

    /// Definition 14 finalization with the twin's safety gate:
    /// conflicting or provably non-descending finalizations alarm
    /// and freeze instead of committing.
    fn finalize_block(
        &mut self,
        slot: u64,
        root: BlockRoot,
        path: FinalityPath,
        is_seed: bool,
        actions: &mut Vec<TwinAction>,
    ) {
        if self.frozen {
            return;
        }
        if self.finalized.get(&slot) == Some(&root) {
            return;
        }
        let (chain, incomplete) = self.ancestry_chain(slot, root);
        // Conflict checks over the whole known chain before commit.
        for (chain_slot, chain_root) in &chain {
            if let Some(existing) = self.finalized.get(chain_slot)
                && existing != chain_root
            {
                self.raise_violation(
                    SafetyViolation {
                        kind: SafetyViolationKind::ConflictingFinalizedSameSlot,
                        slot: *chain_slot,
                        existing_root: Some(*existing),
                        attempted_root: Some(*chain_root),
                    },
                    actions,
                );
                return;
            }
            if self.skip_certified.contains(chain_slot)
                || self.indirectly_skipped.contains(chain_slot)
            {
                self.raise_violation(
                    SafetyViolation {
                        kind: SafetyViolationKind::FinalizedInSkippedSlot,
                        slot: *chain_slot,
                        existing_root: None,
                        attempted_root: Some(*chain_root),
                    },
                    actions,
                );
                return;
            }
        }
        let mut ancestry_verified = !incomplete;
        if let Some((tip_slot, tip_root)) = self.finalized_tip {
            if slot > tip_slot {
                if chain.contains(&(tip_slot, tip_root)) {
                    ancestry_verified = true;
                } else if chain.iter().any(|(s, _)| *s <= tip_slot) {
                    // Known chain reaches the tip's height without
                    // passing through the tip: provable fork.
                    self.raise_violation(
                        SafetyViolation {
                            kind: SafetyViolationKind::FinalizedNotDescendantOfTip,
                            slot,
                            existing_root: Some(tip_root),
                            attempted_root: Some(root),
                        },
                        actions,
                    );
                    return;
                } else {
                    ancestry_verified = false;
                }
            } else if !chain.contains(&(tip_slot, tip_root))
                && self.finalized.get(&slot) != Some(&root)
            {
                // Finalizing at or below the tip something that is
                // not already finalized there: only acceptable if
                // it is a known ancestor of the tip (checked via
                // the tip's own chain).
                let (tip_chain, _) = self.ancestry_chain(tip_slot, tip_root);
                if !tip_chain.contains(&(slot, root)) {
                    self.raise_violation(
                        SafetyViolation {
                            kind: SafetyViolationKind::ConflictingFinalizedSameSlot,
                            slot,
                            existing_root: self.finalized.get(&slot).copied(),
                            attempted_root: Some(root),
                        },
                        actions,
                    );
                    return;
                }
                ancestry_verified = true;
            }
        }
        // Commit: block plus known ancestors (indirect
        // finalization), omitted slots between them indirectly
        // skipped (bounded enumeration).
        let mut oldest_first = chain.clone();
        oldest_first.reverse();
        for pair in oldest_first.windows(2) {
            let (low_slot, _) = pair[0];
            let (high_slot, _) = pair[1];
            if high_slot - low_slot <= MAX_TWIN_INDIRECT_SKIP_SPAN {
                for skipped in low_slot + 1..high_slot {
                    if !self.finalized.contains_key(&skipped) {
                        self.indirectly_skipped.insert(skipped);
                    }
                }
            }
        }
        for (chain_slot, chain_root) in &chain {
            self.finalized.insert(*chain_slot, *chain_root);
        }
        if self
            .finalized_tip
            .is_none_or(|(tip_slot, _)| slot > tip_slot)
        {
            self.finalized_tip = Some((slot, root));
        }
        if !is_seed {
            actions.push(TwinAction::Finalized {
                slot,
                root,
                path,
                ancestry_verified,
            });
        }
    }
}

/// Deterministic replay: builds a twin and applies `events` in
/// order, returning the twin and every action produced. The same
/// inputs always produce the same actions; this is the executable
/// specification a voter implementation can be diffed against.
pub fn replay_votor_twin(
    snapshot: StakeSnapshot,
    me: ValidatorId,
    config: VotorTwinConfig,
    events: &[TwinEvent],
) -> Result<(VotorSafetyTwin, Vec<TwinAction>), VotorTwinError> {
    if events.len() > MAX_TWIN_REPLAY_EVENTS {
        return Err(VotorTwinError::InputTooLarge("twin replay events"));
    }
    let mut twin = VotorSafetyTwin::new(snapshot, me, config)?;
    let mut actions = Vec::new();
    for event in events {
        actions.extend(twin.apply(*event)?);
    }
    Ok((twin, actions))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus_model::{StakeEntry, sim_validator};

    fn root(n: u8) -> BlockRoot {
        [n; 32]
    }

    /// 10 validators x 10 stake = 100 total; twin is validator 1.
    fn make_twin() -> VotorSafetyTwin {
        let snapshot = StakeSnapshot::new(
            7,
            (1..=10)
                .map(|n| StakeEntry {
                    validator: sim_validator(n),
                    stake_lamports: 10,
                })
                .collect(),
        )
        .unwrap();
        VotorSafetyTwin::new(snapshot, sim_validator(1), VotorTwinConfig::default()).unwrap()
    }

    fn vote(n: u64, slot: u64, kind: AlpenglowVoteKind, root: Option<BlockRoot>) -> TwinEvent {
        TwinEvent::ObserveVote(AlpenglowVote {
            validator: sim_validator(n),
            slot,
            kind,
            root,
        })
    }

    fn notarize_range(
        twin: &mut VotorSafetyTwin,
        range: std::ops::RangeInclusive<u64>,
        slot: u64,
        root: BlockRoot,
    ) -> Vec<TwinAction> {
        let mut actions = Vec::new();
        for n in range {
            actions.extend(
                twin.apply(vote(n, slot, AlpenglowVoteKind::Notarize, Some(root)))
                    .unwrap(),
            );
        }
        actions
    }

    fn own_kinds(twin: &VotorSafetyTwin) -> Vec<AlpenglowVoteKind> {
        twin.own_votes().iter().map(|v| v.kind).collect()
    }

    fn has_finalized(actions: &[TwinAction], slot: u64, path: FinalityPath) -> bool {
        actions.iter().any(|a| {
            matches!(
                a,
                TwinAction::Finalized { slot: s, path: p, .. } if *s == slot && *p == path
            )
        })
    }

    #[test]
    fn safe_threshold_boundaries_are_exact() {
        // Strong branch: 40 exactly, not 39.
        assert!(safe_to_notar_threshold(40, 0, 100));
        assert!(!safe_to_notar_threshold(39, 0, 100));
        // Weak branch: notar >= 20 and notar + skip >= 60.
        assert!(safe_to_notar_threshold(20, 40, 100));
        assert!(!safe_to_notar_threshold(20, 39, 100));
        assert!(!safe_to_notar_threshold(19, 41, 100));
        // Non-dividing total: 40% of 3 is 1.2, so 1 fails, 2 passes.
        assert!(!safe_to_notar_threshold(1, 0, 3));
        assert!(safe_to_notar_threshold(2, 0, 3));
        // SafeToSkip: skip + sum notar - max notar >= 40.
        assert!(safe_to_skip_threshold(10, &[50, 30], 100));
        assert!(!safe_to_skip_threshold(9, &[51, 30], 100));
        // One dominant block at 80 with 20 skip: only 20 against it.
        assert!(!safe_to_skip_threshold(20, &[80], 100));
        assert!(safe_to_skip_threshold(40, &[60], 100));
        assert!(!safe_to_skip_threshold(0, &[], 100));
        // Quorum intersection arithmetic (20+20 heart).
        assert_eq!(quorum_intersection_lower_bound(60, 60, 100), 20);
        assert_eq!(quorum_intersection_lower_bound(80, 60, 100), 40);
        assert_eq!(quorum_intersection_lower_bound(60, 40, 100), 0);
        assert_eq!(conflicting_certificate_min_overlap_percent(60, 60), 20);
        assert_eq!(conflicting_certificate_min_overlap_percent(80, 60), 40);
    }

    #[test]
    fn config_and_identity_validation() {
        let snapshot = StakeSnapshot::new(
            0,
            vec![StakeEntry {
                validator: sim_validator(1),
                stake_lamports: 10,
            }],
        )
        .unwrap();
        assert!(matches!(
            VotorSafetyTwin::new(
                snapshot.clone(),
                sim_validator(1),
                VotorTwinConfig {
                    window_slots: 0,
                    ..Default::default()
                }
            ),
            Err(VotorTwinError::InvalidConfig(_))
        ));
        assert!(matches!(
            VotorSafetyTwin::new(snapshot, sim_validator(9), VotorTwinConfig::default()),
            Err(VotorTwinError::UnknownSelfValidator)
        ));
        let zero = StakeSnapshot::new(
            0,
            vec![
                StakeEntry {
                    validator: sim_validator(1),
                    stake_lamports: 0,
                },
                StakeEntry {
                    validator: sim_validator(2),
                    stake_lamports: 10,
                },
            ],
        )
        .unwrap();
        assert!(matches!(
            VotorSafetyTwin::new(zero, sim_validator(1), VotorTwinConfig::default()),
            Err(VotorTwinError::ZeroSelfStake)
        ));
    }

    #[test]
    fn fast_path_finalizes_in_one_round() {
        let mut twin = make_twin();
        let genesis = root(200);
        let a = root(1);
        let actions = twin
            .apply(TwinEvent::ObserveParentReady {
                slot: 0,
                parent_root: genesis,
            })
            .unwrap();
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::ArmTimeouts { window_start: 0, slots } if slots == &vec![0, 1, 2, 3]
        )));
        twin.apply(TwinEvent::Block {
            slot: 0,
            root: a,
            parent_root: genesis,
        })
        .unwrap();
        // Others notarize 70; with our 10 that is the 80 fast bar.
        // At 60 the notarization certificate triggers our finalize.
        let actions = notarize_range(&mut twin, 2..=8, 0, a);
        assert!(has_finalized(&actions, 0, FinalityPath::Fast));
        assert_eq!(
            own_kinds(&twin),
            vec![AlpenglowVoteKind::Notarize, AlpenglowVoteKind::Finalize]
        );
        assert_eq!(twin.finalized(), vec![(0, a)]);
        let report = twin.report();
        assert!(report.certificates.contains(&(
            0,
            AlpenglowCertificateKind::FastFinalization,
            Some(a)
        )));
        assert!(report.certificates.contains(&(
            0,
            AlpenglowCertificateKind::Notarization,
            Some(a)
        )));
        assert_eq!(report.label, VOTOR_TWIN_LABEL);
    }

    #[test]
    fn slow_path_needs_both_sixty_percent_rounds() {
        let mut twin = make_twin();
        let genesis = root(200);
        let a = root(1);
        twin.apply(TwinEvent::ObserveParentReady {
            slot: 0,
            parent_root: genesis,
        })
        .unwrap();
        twin.apply(TwinEvent::Block {
            slot: 0,
            root: a,
            parent_root: genesis,
        })
        .unwrap();
        // 50 from others + our 10 = 60 notarization, no fast cert.
        let actions = notarize_range(&mut twin, 2..=6, 0, a);
        assert!(!has_finalized(&actions, 0, FinalityPath::Fast));
        assert!(!has_finalized(&actions, 0, FinalityPath::Slow));
        assert_eq!(
            own_kinds(&twin),
            vec![AlpenglowVoteKind::Notarize, AlpenglowVoteKind::Finalize]
        );
        // Finalize votes: ours 10 + 40 = 50, still short.
        let mut actions = Vec::new();
        for n in 2..=5 {
            actions.extend(
                twin.apply(vote(n, 0, AlpenglowVoteKind::Finalize, Some(a)))
                    .unwrap(),
            );
        }
        assert!(!has_finalized(&actions, 0, FinalityPath::Slow));
        let actions = twin
            .apply(vote(6, 0, AlpenglowVoteKind::Finalize, Some(a)))
            .unwrap();
        assert!(has_finalized(&actions, 0, FinalityPath::Slow));
        assert_eq!(twin.finalized(), vec![(0, a)]);
    }

    #[test]
    fn finalization_certificate_alone_does_not_finalize() {
        let mut twin = make_twin();
        let a = root(1);
        let mut actions = Vec::new();
        for n in 2..=7 {
            actions.extend(
                twin.apply(vote(n, 0, AlpenglowVoteKind::Finalize, Some(a)))
                    .unwrap(),
            );
        }
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::CertificateFormed {
                kind: AlpenglowCertificateKind::Finalization,
                ..
            }
        )));
        assert!(twin.finalized().is_empty());
        // Notarization certificate arriving later completes slow path.
        let actions = notarize_range(&mut twin, 2..=7, 0, a);
        assert!(has_finalized(&actions, 0, FinalityPath::Slow));
    }

    #[test]
    fn timeout_skips_whole_window_and_late_block_gets_no_vote() {
        let mut twin = make_twin();
        let genesis = root(200);
        twin.apply(TwinEvent::ObserveParentReady {
            slot: 0,
            parent_root: genesis,
        })
        .unwrap();
        twin.apply(TwinEvent::Timeout { slot: 0 }).unwrap();
        assert_eq!(
            twin.own_votes()
                .iter()
                .map(|v| (v.slot, v.kind))
                .collect::<Vec<_>>(),
            vec![
                (0, AlpenglowVoteKind::Skip),
                (1, AlpenglowVoteKind::Skip),
                (2, AlpenglowVoteKind::Skip),
                (3, AlpenglowVoteKind::Skip),
            ]
        );
        // Late block: already voted, never a second initial vote.
        twin.apply(TwinEvent::Block {
            slot: 0,
            root: root(1),
            parent_root: genesis,
        })
        .unwrap();
        assert_eq!(twin.own_votes().len(), 4);
        // Skip certificate at 60 (ours 10 + others 50).
        let mut actions = Vec::new();
        for n in 2..=6 {
            actions.extend(
                twin.apply(vote(n, 0, AlpenglowVoteKind::Skip, None))
                    .unwrap(),
            );
        }
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::CertificateFormed {
                slot: 0,
                kind: AlpenglowCertificateKind::Skip,
                root: None
            }
        )));
        assert_eq!(twin.report().skip_certified_slots, vec![0]);
    }

    #[test]
    fn notarize_requires_parent_ready_or_voted_parent() {
        let mut twin = make_twin();
        let genesis = root(200);
        let a = root(1);
        let b = root(2);
        // Later window slot first: parent not voted by us -> pending.
        twin.apply(TwinEvent::Block {
            slot: 1,
            root: b,
            parent_root: a,
        })
        .unwrap();
        assert!(twin.own_votes().is_empty());
        assert_eq!(twin.slot_flags(1).unwrap().pending_root, Some(b));
        // First slot with wrong parent vs ParentReady -> pending.
        twin.apply(TwinEvent::ObserveParentReady {
            slot: 0,
            parent_root: genesis,
        })
        .unwrap();
        twin.apply(TwinEvent::Block {
            slot: 0,
            root: root(9),
            parent_root: root(8),
        })
        .unwrap();
        assert!(twin.own_votes().is_empty());
        // Correct first block: notarize slot 0, then pending slot 1
        // becomes notarizable through checkPendingBlocks.
        twin.apply(TwinEvent::Block {
            slot: 0,
            root: a,
            parent_root: genesis,
        })
        .unwrap();
        assert_eq!(
            twin.own_votes()
                .iter()
                .map(|v| (v.slot, v.root))
                .collect::<Vec<_>>(),
            vec![(0, Some(a)), (1, Some(b))]
        );
    }

    #[test]
    fn safe_to_notar_strong_branch_casts_notar_fallback() {
        let mut twin = make_twin();
        let genesis = root(200);
        let a = root(1);
        twin.apply(TwinEvent::ObserveParentReady {
            slot: 0,
            parent_root: genesis,
        })
        .unwrap();
        twin.apply(TwinEvent::Timeout { slot: 0 }).unwrap();
        // 40% notarize A while we skipped: SafeToNotar strong branch.
        notarize_range(&mut twin, 2..=5, 0, a);
        assert!(twin.own_votes().iter().any(|v| {
            v.slot == 0 && v.kind == AlpenglowVoteKind::NotarizeFallback && v.root == Some(a)
        }));
        // Notar-fallback union: 40 notar + our 10 + 20 fallback = 70.
        let mut actions = Vec::new();
        for n in 6..=7 {
            actions.extend(
                twin.apply(vote(n, 0, AlpenglowVoteKind::NotarizeFallback, Some(a)))
                    .unwrap(),
            );
        }
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::CertificateFormed {
                kind: AlpenglowCertificateKind::NotarFallback,
                ..
            }
        )));
        // BadWindow: we skipped, so no finalize vote ever in slot 0.
        assert!(!own_kinds(&twin).contains(&AlpenglowVoteKind::Finalize));
        assert!(twin.slot_flags(0).unwrap().bad_window);
    }

    #[test]
    fn safe_to_notar_weak_branch_and_below_floor_negative() {
        // Weak branch: notar 20 + skip 40 (incl. ours) = 60.
        let mut twin = make_twin();
        twin.apply(TwinEvent::Timeout { slot: 0 }).unwrap();
        notarize_range(&mut twin, 2..=3, 0, root(1));
        assert!(
            !own_kinds(&twin).contains(&AlpenglowVoteKind::NotarizeFallback),
            "20 notar + 10 skip is below the weak branch"
        );
        for n in 4..=6 {
            twin.apply(vote(n, 0, AlpenglowVoteKind::Skip, None))
                .unwrap();
        }
        assert!(own_kinds(&twin).contains(&AlpenglowVoteKind::NotarizeFallback));

        // Below the 20 floor: notar 10 + skip 60 never triggers.
        let mut twin = make_twin();
        twin.apply(TwinEvent::Timeout { slot: 0 }).unwrap();
        notarize_range(&mut twin, 2..=2, 0, root(1));
        for n in 3..=8 {
            twin.apply(vote(n, 0, AlpenglowVoteKind::Skip, None))
                .unwrap();
        }
        assert!(!own_kinds(&twin).contains(&AlpenglowVoteKind::NotarizeFallback));
    }

    #[test]
    fn safe_to_notar_non_first_slot_waits_for_parent_certificate() {
        let mut twin = make_twin();
        let a = root(1);
        let b = root(2);
        // We skip the whole window; 40% notarize B in slot 1.
        twin.apply(TwinEvent::Timeout { slot: 0 }).unwrap();
        twin.apply(TwinEvent::Block {
            slot: 1,
            root: b,
            parent_root: a,
        })
        .unwrap();
        notarize_range(&mut twin, 2..=5, 1, b);
        // Definition 16 parent gate: no notar-fallback certificate
        // for parent A in Pool yet, so no fallback vote for B.
        assert!(
            !twin
                .own_votes()
                .iter()
                .any(|v| { v.slot == 1 && v.kind == AlpenglowVoteKind::NotarizeFallback })
        );
        // Parent certificate arrives (notarization cert for A in
        // slot 0): the deferred SafeToNotar(1, B) now fires.
        notarize_range(&mut twin, 2..=7, 0, a);
        assert!(twin.own_votes().iter().any(|v| {
            v.slot == 1 && v.kind == AlpenglowVoteKind::NotarizeFallback && v.root == Some(b)
        }));
    }

    #[test]
    fn safe_to_skip_casts_skip_fallback_and_blocks_finalize() {
        let mut twin = make_twin();
        let genesis = root(200);
        let a = root(1);
        twin.apply(TwinEvent::ObserveParentReady {
            slot: 0,
            parent_root: genesis,
        })
        .unwrap();
        twin.apply(TwinEvent::Block {
            slot: 0,
            root: a,
            parent_root: genesis,
        })
        .unwrap();
        // Skip stake 40: 40 + notar 10 - max notar 10 = 40.
        for n in 2..=5 {
            twin.apply(vote(n, 0, AlpenglowVoteKind::Skip, None))
                .unwrap();
        }
        // Algorithm 1 SafeToSkip handler: trySkipWindow first
        // (slots 1-3), then the skip-fallback vote for slot 0.
        assert_eq!(
            own_kinds(&twin),
            vec![
                AlpenglowVoteKind::Notarize,
                AlpenglowVoteKind::Skip,
                AlpenglowVoteKind::Skip,
                AlpenglowVoteKind::Skip,
                AlpenglowVoteKind::SkipFallback
            ]
        );
        // Notarization certificate forms later, but BadWindow bars
        // our finalize vote.
        notarize_range(&mut twin, 6..=10, 0, a);
        assert!(
            twin.slot_flags(0)
                .unwrap()
                .block_notarized_roots
                .contains(&a)
        );
        assert!(!own_kinds(&twin).contains(&AlpenglowVoteKind::Finalize));
    }

    #[test]
    fn its_over_blocks_fallback_but_skip_window_still_runs() {
        let mut twin = make_twin();
        let genesis = root(200);
        let a = root(1);
        let b = root(2);
        twin.apply(TwinEvent::ObserveParentReady {
            slot: 0,
            parent_root: genesis,
        })
        .unwrap();
        twin.apply(TwinEvent::Block {
            slot: 0,
            root: a,
            parent_root: genesis,
        })
        .unwrap();
        notarize_range(&mut twin, 2..=6, 0, a);
        assert!(twin.slot_flags(0).unwrap().its_over);
        // 40% notarize a competing block: SafeToNotar fires, the
        // handler skips unvoted window slots, but ItsOver bars our
        // notar-fallback vote in slot 0.
        notarize_range(&mut twin, 7..=10, 0, b);
        assert!(
            !twin
                .own_votes()
                .iter()
                .any(|v| v.kind == AlpenglowVoteKind::NotarizeFallback)
        );
        let skipped: Vec<u64> = twin
            .own_votes()
            .iter()
            .filter(|v| v.kind == AlpenglowVoteKind::Skip)
            .map(|v| v.slot)
            .collect();
        assert_eq!(skipped, vec![1, 2, 3]);
    }

    #[test]
    fn equivocating_initial_vote_is_evidence_never_counted() {
        let mut twin = make_twin();
        let a = root(1);
        let b = root(2);
        twin.apply(vote(2, 0, AlpenglowVoteKind::Notarize, Some(a)))
            .unwrap();
        let actions = twin
            .apply(vote(2, 0, AlpenglowVoteKind::Notarize, Some(b)))
            .unwrap();
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::EquivocationObserved { validator, slot: 0, .. }
                if *validator == sim_validator(2)
        )));
        // B reaches only 50 counted stake (validator 2's B vote is
        // not counted), so no B certificate.
        let actions = notarize_range(&mut twin, 3..=7, 0, b);
        assert!(!actions.iter().any(|x| matches!(
            x,
            TwinAction::CertificateFormed { root: Some(r), .. } if *r == b
        )));
        // Exact duplicate is ignored and counted.
        twin.apply(vote(3, 0, AlpenglowVoteKind::Notarize, Some(b)))
            .unwrap();
        assert_eq!(twin.report().duplicate_votes_ignored, 1);
        assert_eq!(twin.report().equivocations_observed, 1);
    }

    #[test]
    fn finalize_contradicting_initial_vote_is_not_counted() {
        let mut twin = make_twin();
        let a = root(1);
        let b = root(2);
        twin.apply(vote(2, 0, AlpenglowVoteKind::Notarize, Some(a)))
            .unwrap();
        let actions = twin
            .apply(vote(2, 0, AlpenglowVoteKind::Finalize, Some(b)))
            .unwrap();
        assert!(
            actions
                .iter()
                .any(|x| matches!(x, TwinAction::EquivocationObserved { .. }))
        );
        // B finalize tally is only the other 50 stake: no certificate.
        let mut actions = Vec::new();
        for n in 3..=7 {
            actions.extend(
                twin.apply(vote(n, 0, AlpenglowVoteKind::Finalize, Some(b)))
                    .unwrap(),
            );
        }
        assert!(!actions.iter().any(|x| matches!(
            x,
            TwinAction::CertificateFormed {
                kind: AlpenglowCertificateKind::Finalization,
                ..
            }
        )));
        assert!(twin.finalized().is_empty());
    }

    #[test]
    fn unexpected_self_vote_freezes_twin() {
        let mut twin = make_twin();
        let actions = twin
            .apply(vote(1, 0, AlpenglowVoteKind::Notarize, Some(root(1))))
            .unwrap();
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::SafetyViolation(SafetyViolation {
                kind: SafetyViolationKind::UnexpectedSelfVote,
                ..
            })
        )));
        assert!(twin.is_frozen());
        assert_eq!(
            twin.apply(TwinEvent::Timeout { slot: 4 }),
            Err(VotorTwinError::Frozen)
        );
    }

    #[test]
    fn own_vote_echo_is_duplicate_not_violation() {
        let mut twin = make_twin();
        twin.apply(TwinEvent::ObserveParentReady {
            slot: 0,
            parent_root: root(200),
        })
        .unwrap();
        twin.apply(TwinEvent::Block {
            slot: 0,
            root: root(1),
            parent_root: root(200),
        })
        .unwrap();
        let echo = *twin.own_votes().first().unwrap();
        twin.apply(TwinEvent::ObserveVote(echo)).unwrap();
        assert!(!twin.is_frozen());
        assert_eq!(twin.report().duplicate_votes_ignored, 1);
    }

    #[test]
    fn conflicting_fast_certificate_alarms_instead_of_finalizing() {
        let mut twin = make_twin();
        let a = root(1);
        let b = root(2);
        twin.apply(TwinEvent::SeedFinalized { slot: 0, root: a })
            .unwrap();
        let actions = notarize_range(&mut twin, 2..=9, 0, b);
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::SafetyViolation(SafetyViolation {
                kind: SafetyViolationKind::ConflictingFinalizedSameSlot,
                existing_root: Some(e),
                attempted_root: Some(t),
                ..
            }) if *e == a && *t == b
        )));
        assert!(twin.is_frozen());
        assert_eq!(twin.finalized(), vec![(0, a)]);
    }

    #[test]
    fn skip_certificate_for_finalized_slot_alarms() {
        let mut twin = make_twin();
        twin.apply(TwinEvent::SeedFinalized {
            slot: 0,
            root: root(1),
        })
        .unwrap();
        let mut actions = Vec::new();
        for n in 2..=7 {
            actions.extend(
                twin.apply(vote(n, 0, AlpenglowVoteKind::Skip, None))
                    .unwrap(),
            );
        }
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::SafetyViolation(SafetyViolation {
                kind: SafetyViolationKind::SkipCertificateForFinalizedSlot,
                ..
            })
        )));
        assert!(twin.is_frozen());
    }

    #[test]
    fn parent_ready_derived_from_certificates_and_skips() {
        let mut twin = make_twin();
        let a = root(1);
        // Notarization certificate in slot 0 (others, 60).
        notarize_range(&mut twin, 2..=7, 0, a);
        assert!(
            twin.slot_flags(4)
                .is_none_or(|f| f.parent_ready_roots.is_empty())
        );
        // Skip certificates for slots 1..=3 complete ParentReady(4, a).
        let mut actions = Vec::new();
        for slot in 1..=3 {
            for n in 2..=7 {
                actions.extend(
                    twin.apply(vote(n, slot, AlpenglowVoteKind::Skip, None))
                        .unwrap(),
                );
            }
        }
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::ParentReady { slot: 4, parent_root } if *parent_root == a
        )));
        // And the next window's first block is notarizable.
        twin.apply(TwinEvent::Block {
            slot: 4,
            root: root(5),
            parent_root: a,
        })
        .unwrap();
        assert!(
            twin.own_votes()
                .iter()
                .any(|v| v.slot == 4 && v.kind == AlpenglowVoteKind::Notarize)
        );
    }

    #[test]
    fn parent_ready_next_window_without_skips() {
        let mut twin = make_twin();
        let a = root(3);
        // Certificate in last slot of window -> ParentReady(4, a).
        let actions = notarize_range(&mut twin, 2..=7, 3, a);
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::ParentReady { slot: 4, parent_root } if *parent_root == a
        )));
    }

    #[test]
    fn provable_fork_off_finalized_tip_alarms() {
        let mut twin = make_twin();
        let g = root(200);
        twin.apply(TwinEvent::SeedFinalized { slot: 1, root: g })
            .unwrap();
        // Known chain C(3) -> D(0) jumps over the finalized tip
        // slot 1 without descending from G: provable fork.
        twin.apply(TwinEvent::Block {
            slot: 0,
            root: root(4),
            parent_root: root(201),
        })
        .unwrap();
        twin.apply(TwinEvent::Block {
            slot: 3,
            root: root(3),
            parent_root: root(4),
        })
        .unwrap();
        let actions = notarize_range(&mut twin, 2..=9, 3, root(3));
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::SafetyViolation(SafetyViolation {
                kind: SafetyViolationKind::FinalizedNotDescendantOfTip,
                ..
            })
        )));
        assert_eq!(twin.finalized(), vec![(1, g)]);
        assert!(twin.is_frozen());
    }

    #[test]
    fn indirect_finalization_finalizes_ancestors_skips_omitted() {
        let mut twin = make_twin();
        let a = root(1);
        let c = root(3);
        twin.apply(TwinEvent::Block {
            slot: 0,
            root: a,
            parent_root: root(200),
        })
        .unwrap();
        twin.apply(TwinEvent::Block {
            slot: 2,
            root: c,
            parent_root: a,
        })
        .unwrap();
        let actions = notarize_range(&mut twin, 2..=9, 2, c);
        assert!(has_finalized(&actions, 2, FinalityPath::Fast));
        assert_eq!(twin.finalized(), vec![(0, a), (2, c)]);
        // Slot 1 was indirectly skipped: finalizing there alarms.
        let actions = notarize_range(&mut twin, 2..=9, 1, root(2));
        assert!(actions.iter().any(|x| matches!(
            x,
            TwinAction::SafetyViolation(SafetyViolation {
                kind: SafetyViolationKind::FinalizedInSkippedSlot,
                slot: 1,
                ..
            })
        )));
    }

    #[test]
    fn pool_storage_caps_and_quarantine() {
        let mut twin = make_twin();
        // Unknown validator and malformed vote are quarantined.
        twin.apply(TwinEvent::ObserveVote(AlpenglowVote {
            validator: sim_validator(99),
            slot: 0,
            kind: AlpenglowVoteKind::Skip,
            root: None,
        }))
        .unwrap();
        twin.apply(vote(2, 0, AlpenglowVoteKind::Skip, Some(root(1))))
            .unwrap();
        assert_eq!(twin.report().invalid_votes_excluded, 2);
        // At most 3 notar-fallback roots stored per validator.
        for n in 1..=4u8 {
            twin.apply(vote(
                2,
                0,
                AlpenglowVoteKind::NotarizeFallback,
                Some(root(n)),
            ))
            .unwrap();
        }
        assert_eq!(twin.report().excess_fallback_votes_ignored, 1);
        assert!(!twin.is_frozen());
    }

    #[test]
    fn window_anchor_offsets_windows() {
        let snapshot = StakeSnapshot::new(
            0,
            (1..=10)
                .map(|n| StakeEntry {
                    validator: sim_validator(n),
                    stake_lamports: 10,
                })
                .collect(),
        )
        .unwrap();
        let mut twin = VotorSafetyTwin::new(
            snapshot,
            sim_validator(1),
            VotorTwinConfig {
                window_slots: 4,
                window_anchor_slot: 100,
                enforce_self_vote_shadow: true,
            },
        )
        .unwrap();
        assert!(matches!(
            twin.apply(TwinEvent::ObserveParentReady {
                slot: 101,
                parent_root: root(200),
            }),
            Err(VotorTwinError::InvalidEvent(_))
        ));
        twin.apply(TwinEvent::ObserveParentReady {
            slot: 100,
            parent_root: root(200),
        })
        .unwrap();
        twin.apply(TwinEvent::Block {
            slot: 100,
            root: root(1),
            parent_root: root(200),
        })
        .unwrap();
        assert_eq!(own_kinds(&twin), vec![AlpenglowVoteKind::Notarize]);
    }

    #[test]
    fn replay_is_deterministic() {
        let genesis = root(200);
        let a = root(1);
        let mut events = vec![
            TwinEvent::ObserveParentReady {
                slot: 0,
                parent_root: genesis,
            },
            TwinEvent::Block {
                slot: 0,
                root: a,
                parent_root: genesis,
            },
        ];
        for n in 2..=8 {
            events.push(vote(n, 0, AlpenglowVoteKind::Notarize, Some(a)));
        }
        let snapshot = || {
            StakeSnapshot::new(
                7,
                (1..=10)
                    .map(|n| StakeEntry {
                        validator: sim_validator(n),
                        stake_lamports: 10,
                    })
                    .collect(),
            )
            .unwrap()
        };
        let (twin1, actions1) = replay_votor_twin(
            snapshot(),
            sim_validator(1),
            VotorTwinConfig::default(),
            &events,
        )
        .unwrap();
        let (twin2, actions2) = replay_votor_twin(
            snapshot(),
            sim_validator(1),
            VotorTwinConfig::default(),
            &events,
        )
        .unwrap();
        assert_eq!(actions1, actions2);
        assert_eq!(twin1.report(), twin2.report());
    }
}
