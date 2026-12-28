//! Vote / consensus **observation** accounting: parse vote-shaped
//! inputs, tally what was observed, and report it with honest labels.
//!
//! # Observer only — read this first
//!
//! This module casts **no votes**, holds **no keys**, moves **no
//! funds**, runs **no consensus**, and decides **no fork**. It does not
//! talk to mainnet or any cluster. Every input is caller-supplied
//! bytes or data; every output is an accounting report over that
//! input, labelled [`OBSERVER_LABEL`]. Nothing here is canonical
//! finality evidence, and nothing here may be presented as voting or
//! finality compatibility with Agave: that requires a differential
//! test against a pinned Agave reference, which does not exist yet
//! (see [`OBSERVATION_BLOCKERS`]).
//!
//! # What is observed
//!
//! * **Vote instruction shape** ([`parse_vote_instruction_data`],
//!   [`observe_vote_instruction_shape`]): a bounded, panic-free parser
//!   for the simple-vote subset of the vote program's instruction
//!   data, source-pinned as described below. Non-vote instructions
//!   are classified by discriminant only; their payloads are not
//!   parsed. Account-shape anomalies (vote account not writable,
//!   authority not a signer, too few accounts) are reported, never
//!   "fixed".
//! * **Tower lockout accounting** ([`account_tower_observation`],
//!   [`diff_tower_observations`]): lockout arithmetic
//!   (`2^confirmation_count`) over an observed tower, plus structural
//!   anomalies (non-monotonic slots, counts that do not strictly
//!   decrease toward the tip, root not before the first lockout,
//!   oversized towers). Observing a lockout expire is arithmetic,
//!   not a fork-switch rule.
//! * **Fork-choice observation inputs**
//!   ([`account_fork_choice_observation`]): stake-weighted subtree
//!   tallies over observed fork tips and latest votes, with explicit
//!   deterministic tie rules. The ranking is a **labelled model**
//!   ([`FORK_CHOICE_OBSERVATION_LABEL`]); it is not Solana's fork
//!   choice in either the TowerBFT or the Alpenglow era and must
//!   never decide a real fork.
//! * **Alpenglow certificate observation accounting**
//!   ([`account_certificate_observations`]): SIMD-0326 certificate
//!   threshold arithmetic (60% / 80%) over unauthenticated
//!   vote-shaped observations, per root, with conflicting-certificate
//!   detection under documented model rules. A met threshold is
//!   arithmetic over the input list, not a BLS certificate and not
//!   finality.
//! * **Finality lag metrics** ([`finality_lag_metrics`]): slot-lag
//!   statistics (min / median / p95 / max / mean) over caller-supplied
//!   first-seen / notarized / finalized observation slots. These
//!   describe when the *observer* saw things, not when the cluster
//!   finalized anything.
//! * **Equivocation evidence records**
//!   ([`detect_alpenglow_equivocation_evidence`],
//!   [`detect_tower_equivocation_evidence`]): structured records of
//!   conflicting observed votes. They are **unauthenticated
//!   observations** ([`AuthenticationStatus::UnauthenticatedObservation`]),
//!   never slashing evidence: authentication needs signatures / BLS
//!   proofs this module does not verify.
//! * **Decision observation over authenticated-shaped inputs**
//!   ([`decide_fork_choice_observation`],
//!   [`decide_finality_observation`], [`decide_lockout_observation`],
//!   [`compare_observed_leader_schedules`]): fail-closed model
//!   fork-choice/lockout/finality decisions and hardened leader
//!   schedule comparison over inputs whose authentication the
//!   *caller* asserts ([`AuthShapeStatus::CallerAssertedVerified`]
//!   plus a proof digest). This module verifies nothing; merely
//!   proof-present inputs never count, equivocators lose all their
//!   stake in decisions, wrong-leader blocks taint descendants, and
//!   BLS verification is gated on an established library
//!   ([`require_bls_certificate_verification`] always fails closed
//!   today). Missing-versus-canonical items are listed in
//!   [`CONSENSUS_DECISION_BLOCKERS`].
//! * **Alpenglow Votor wire observation**
//!   ([`decode_votor_wire_message`], [`decode_signer_bitmap`],
//!   [`assess_votor_certificate_threshold`]): strict, bounded
//!   decoding of the real `VersionedWireConsensusMessage` V1
//!   grammar (vote tags 1..=6, certificate tags 7..=12, 192-byte
//!   BLS signature field, `solana-signer-store` base2/base3 rank
//!   bitmap, trailing shred version), pinned as described at
//!   [`VOTOR_WIRE_SOURCE_PIN`], plus exact threshold arithmetic
//!   over a caller-supplied rank map. Decoding is not
//!   verification: the BLS aggregate is never checked here (see
//!   [`BLS_DEPENDENCY_DECISION`]), so a threshold-met assessment
//!   is arithmetic over a forged-able bitmap, not finality.
//! * **Live cluster observation** ([`LiveClusterObserver`]):
//!   stateful, observe-only ingestion of caller-supplied
//!   RPC-shaped snapshots (commitment slots, leader schedule,
//!   vote accounts, blocks) from **one** pinned source. It pins
//!   finalized history and halts on finalized-root conflicts,
//!   rejects replayed/regressing snapshots without poisoning
//!   state, keeps the first schedule seen per epoch (later
//!   divergent schedules are flagged, never silently adopted),
//!   and reports model fork-choice / finality / skipped-slot
//!   accounting. RPC-shaped data is **unauthenticated**: it is
//!   never upgraded to caller-asserted-verified, so nothing here
//!   is finality evidence. See [`LIVE_OBSERVATION_BLOCKERS`].
//!
//! # Source pinning for the instruction parser
//!
//! Discriminants and payload field order are pinned to the
//! `VoteInstruction` enum as published in `solana-program` 2.1.2
//! (`src/vote/instruction.rs`, docs.rs source view, checked
//! 2026-12-16): bincode encoding, `u32` little-endian discriminant,
//! variants in declaration order `0..=15`:
//! `InitializeAccount, Authorize, Vote, Withdraw,
//! UpdateValidatorIdentity, UpdateCommission, VoteSwitch,
//! AuthorizeChecked, UpdateVoteState, UpdateVoteStateSwitch,
//! AuthorizeWithSeed, AuthorizeCheckedWithSeed,
//! CompactUpdateVoteState, CompactUpdateVoteStateSwitch, TowerSync,
//! TowerSyncSwitch`. Payload shapes: `Vote { slots: Vec<Slot>,
//! hash: Hash, timestamp: Option<UnixTimestamp> }`,
//! `VoteStateUpdate { lockouts: VecDeque<Lockout>, root:
//! Option<Slot>, hash, timestamp }`, `Lockout { slot,
//! confirmation_count: u32 }`, `TowerSync { lockouts, root, hash,
//! timestamp, block_id }` (field order per the same crate's vote
//! state types). The compact variants use the
//! `serde_compact_vote_state_update` grammar verified in
//! `solana-program` 1.18.4 source: `root: Slot` (`u64::MAX` means
//! none), short-vec of lockout offsets (unsigned LEB128 varint slot
//! offset from the previous lockout/root, then `u8` confirmation
//! count), `hash`, `timestamp`. The `TowerSync` compact grammar is
//! parsed as that same compact form plus a trailing `block_id`
//! hash, following the struct field order; that specific layout was
//! **not** verified against primary source or a reference client
//! and is listed as a blocker below, so `TowerSync` parses are
//! labelled shape observations, not wire-grammar proof.
//!
//! Alpenglow certificate kinds and thresholds are pinned to
//! SIMD-0326 (see `docs/ARCHITECTURE.md`): Notarization 60%
//! notarize, Skip 60% skip-or-skip-fallback, Finalization 60%
//! finalize, Fast-Finalization 80% notarize, Notar-fallback 60%
//! notarize-or-notarize-fallback.
//!
//! # Exact blockers (why nothing here is canonical)
//!
//! See [`OBSERVATION_BLOCKERS`]. In short: no BLS library in tree
//! (and writing our own BLS would break no-custom-crypto), no pinned
//! Agave differential vectors for vote/certificate wire grammar, no
//! authenticated vote/certificate source, no stake derivation, and
//! no canonical fork-choice / parent-selection rules. Until those
//! land, every report from this module is observation accounting
//! over unauthenticated input.
//!
//! This file is intentionally self-contained (std only, no `crate::`
//! imports) so it can be verified standalone before whoever owns
//! `lib.rs` wires it in. Checked arithmetic throughout; no `unsafe`,
//! no panicking paths on adversarial input.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Label attached to every report this module produces.
pub const OBSERVER_LABEL: &str = "vote/consensus observation accounting only: \
    unauthenticated inputs, no votes cast, no fork decided, not canonical \
    finality evidence, no Agave differential";

/// Label for fork-choice observation ranking output.
pub const FORK_CHOICE_OBSERVATION_LABEL: &str = "fork-choice observation model only: \
    stake-weighted subtree tally with deterministic model tie rules, \
    not Solana fork choice, must never decide a real fork";

/// Label for Alpenglow certificate observation output.
pub const CERTIFICATE_OBSERVATION_LABEL: &str = "Alpenglow certificate observation \
    accounting only (SIMD-0326 thresholds): unauthenticated votes, no BLS \
    certificate verified, not finality evidence";

/// Exact blockers between this observer and any canonical claim.
/// Each entry names the missing piece; none is waivable by relabelling.
pub const OBSERVATION_BLOCKERS: &[&str] = &[
    "BLS library: no BLS12-381 aggregate verification library in tree; \
     hand-rolling BLS would break no-custom-crypto. Certificate \
     thresholds here are arithmetic over unauthenticated votes only.",
    "Wire grammar differential: vote-instruction parsing is pinned to \
     published solana-program 2.1.2 / 1.18.4 source shapes, but no \
     pinned Agave reference vectors have been differentially tested; \
     newer vote-program variants beyond discriminant 15 are unknown \
     to this parser, and the TowerSync compact layout (compact form \
     plus trailing block_id) is inferred from struct field order, \
     not verified against primary source.",
    "Alpenglow vote/certificate wire grammar: the Votor V1 wire \
     grammar and signer-store bitmap are decoded under a source pin \
     (see VOTOR_WIRE_SOURCE_PIN) but no pinned Agave differential \
     vectors have been run against the decoder; rank-map derivation \
     from vote accounts, certificate gossip/pool semantics, timeout \
     rules, and safe-to-notar/safe-to-skip conditions are not \
     implemented.",
    "Authentication: no vote, tower, or certificate signature is \
     verified; equivocation records are unauthenticated observations, \
     not slashing evidence.",
    "Stake derivation: stake weights are caller-supplied; vote-account \
     layout decoding, authorized-voter windows, warmup/cooldown \
     effective stake, and epoch snapshot selection are absent.",
    "Fork choice: canonical Alpenglow parent selection and historical \
     Tower rollback/switch-threshold rules are not implemented; the \
     ranking here is a labelled observation model.",
    "Cluster evidence: no private multi-machine cluster following \
     canonical rules exists, so no consensus-compatibility or \
     finality claim can be made from these reports.",
];

/// Vote program id bytes (`Vote111111111111111111111111111111111111111`
/// base58-decoded). Used only to recognise vote-program instructions.
pub const VOTE_PROGRAM_ID: [u8; 32] = [
    7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209,
    16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
];

/// Hard bound on instruction data accepted by the parser (one Solana
/// packet is 1,232 bytes; vote instructions live inside one packet).
pub const MAX_VOTE_INSTRUCTION_DATA_BYTES: usize = 1_232;
/// Hard bound on slots in one observed `Vote` payload.
pub const MAX_OBSERVED_VOTE_SLOTS: usize = 128;
/// Hard bound on lockouts accepted by the parser. The canonical
/// active-tower maximum is [`CANONICAL_MAX_LOCKOUT_HISTORY`]; towers
/// between that and this bound parse but are flagged as anomalies.
pub const MAX_OBSERVED_LOCKOUTS: usize = 64;
/// Canonical `MAX_LOCKOUT_HISTORY`: at most 31 active lockouts.
pub const CANONICAL_MAX_LOCKOUT_HISTORY: usize = 31;
/// Confirmation count at which a vote roots (lockout `2^32`).
pub const ROOT_CONFIRMATION_COUNT: u32 = 32;
/// Bound on accounts in one observed instruction shape.
pub const MAX_OBSERVED_ACCOUNTS: usize = 16;
/// Bound on stake entries in one accounting call.
pub const MAX_STAKE_ENTRIES: usize = 4_096;
/// Bound on fork candidates in one accounting call.
pub const MAX_FORK_CANDIDATES: usize = 4_096;
/// Bound on observed votes in one accounting call.
pub const MAX_OBSERVED_VOTES: usize = 16_384;
/// Bound on finality observations in one metrics call.
pub const MAX_FINALITY_OBSERVATIONS: usize = 8_192;
/// Alpenglow 60% certificate threshold (SIMD-0326).
pub const CERTIFICATE_THRESHOLD_PERCENT: u128 = 60;
/// Alpenglow fast-finalization 80% threshold (SIMD-0326).
pub const FAST_FINALIZATION_THRESHOLD_PERCENT: u128 = 80;
/// Audit bound: conflicting-certificate pairs are counted
/// exactly (combinatorially, never enumerated) and at most this
/// many pair records are materialised as a sample. One validator
/// voting for thousands of roots previously produced O(met^2)
/// records from a bounded input.
pub const MAX_CONFLICTING_CERTIFICATE_SAMPLE: usize = 64;
/// Audit bound: equivocation evidence records materialised
/// per call. The exact total is counted combinatorially and
/// reported by the `*_bounded` detectors; the plain detectors
/// return this bounded sample (see their docs).
pub const MAX_EQUIVOCATION_EVIDENCE_RECORDS: usize = 1_024;

/// Validator / vote-account identity as raw bytes. Never interpreted,
/// authenticated, or derived by this module.
pub type ValidatorId = [u8; 32];
/// Block root / bank hash / block id as raw bytes. Not authenticated.
pub type Hash32 = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoteObserveError {
    /// Instruction data longer than one packet.
    InstructionDataTooLarge { len: usize, max: usize },
    /// Ran out of bytes mid-field.
    Truncated { needed: usize, remaining: usize },
    /// Discriminant outside the pinned `0..=15` enum. Newer
    /// vote-program variants land here; see blockers.
    UnknownDiscriminant(u32),
    /// `Option` tag byte other than 0 or 1 (bincode grammar).
    InvalidOptionTag(u8),
    /// Varint / short-vec used a non-shortest encoding.
    NonCanonicalVarint,
    /// Varint exceeds the target type's range.
    VarintOverflow,
    /// A length prefix exceeds this module's strict bound.
    LengthExceedsBound { len: u64, max: usize },
    /// Compact lockout offsets overflowed the slot range.
    LockoutOffsetOverflow,
    /// Program id is not the vote program.
    WrongProgramId,
    /// Too many accounts in the observed shape.
    TooManyAccounts { count: usize, max: usize },
    /// Stake list empty, duplicated, or over bound.
    InvalidStakeList(&'static str),
    /// Total stake is zero; percentages would be meaningless.
    ZeroTotalStake,
    /// Fork candidate list invalid (duplicate root, unknown parent,
    /// parent not earlier, over bound).
    InvalidForkCandidates(&'static str),
    /// Vote / observation list over its strict bound.
    TooManyObservations { count: usize, max: usize },
    /// Observed leader schedule shape invalid (coverage, overflow,
    /// bound, or provenance unfit to gate a decision).
    InvalidLeaderSchedule(&'static str),
    /// Decision input malformed (ancestry, timing, model
    /// parameters, or BLS certificate shape).
    InvalidDecisionInput(&'static str),
    /// Non-canonical tower shape in a vote payload.
    NonCanonicalTower(&'static str),
    /// BLS certificate verification is gated on an established
    /// library that is not in tree; always fail-closed today.
    BlsVerificationBlocked(&'static str),
}

impl fmt::Display for VoteObserveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VoteObserveError::InstructionDataTooLarge { len, max } => {
                write!(f, "instruction data {len} bytes exceeds bound {max}")
            }
            VoteObserveError::Truncated { needed, remaining } => {
                write!(f, "truncated input: need {needed} bytes, have {remaining}")
            }
            VoteObserveError::UnknownDiscriminant(d) => {
                write!(
                    f,
                    "unknown vote instruction discriminant {d} (pinned enum is 0..=15)"
                )
            }
            VoteObserveError::InvalidOptionTag(tag) => {
                write!(f, "invalid bincode option tag {tag}")
            }
            VoteObserveError::NonCanonicalVarint => {
                write!(f, "varint/short-vec is not in canonical shortest form")
            }
            VoteObserveError::VarintOverflow => write!(f, "varint overflows target type"),
            VoteObserveError::LengthExceedsBound { len, max } => {
                write!(f, "length {len} exceeds bound {max}")
            }
            VoteObserveError::LockoutOffsetOverflow => {
                write!(f, "compact lockout offset overflows slot range")
            }
            VoteObserveError::WrongProgramId => write!(f, "program id is not the vote program"),
            VoteObserveError::TooManyAccounts { count, max } => {
                write!(f, "{count} accounts exceeds bound {max}")
            }
            VoteObserveError::InvalidStakeList(why) => write!(f, "invalid stake list: {why}"),
            VoteObserveError::ZeroTotalStake => write!(f, "total stake is zero"),
            VoteObserveError::InvalidForkCandidates(why) => {
                write!(f, "invalid fork candidates: {why}")
            }
            VoteObserveError::TooManyObservations { count, max } => {
                write!(f, "{count} observations exceeds bound {max}")
            }
            VoteObserveError::InvalidLeaderSchedule(why) => {
                write!(f, "invalid leader schedule: {why}")
            }
            VoteObserveError::InvalidDecisionInput(why) => {
                write!(f, "invalid decision input: {why}")
            }
            VoteObserveError::NonCanonicalTower(why) => {
                write!(f, "non-canonical vote tower: {why}")
            }
            VoteObserveError::BlsVerificationBlocked(why) => {
                write!(f, "BLS verification blocked: {why}")
            }
        }
    }
}

impl std::error::Error for VoteObserveError {}

type ObserveResult<T> = Result<T, VoteObserveError>;

// ---------------------------------------------------------------------
// Vote instruction shape parsing (pinned subset; see module docs)
// ---------------------------------------------------------------------

/// Vote-program instruction kinds, discriminants pinned to the
/// `solana-program` 2.1.2 `VoteInstruction` declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VoteInstructionKind {
    InitializeAccount,
    Authorize,
    Vote,
    Withdraw,
    UpdateValidatorIdentity,
    UpdateCommission,
    VoteSwitch,
    AuthorizeChecked,
    UpdateVoteState,
    UpdateVoteStateSwitch,
    AuthorizeWithSeed,
    AuthorizeCheckedWithSeed,
    CompactUpdateVoteState,
    CompactUpdateVoteStateSwitch,
    TowerSync,
    TowerSyncSwitch,
}

impl VoteInstructionKind {
    pub fn from_discriminant(discriminant: u32) -> Option<Self> {
        Some(match discriminant {
            0 => VoteInstructionKind::InitializeAccount,
            1 => VoteInstructionKind::Authorize,
            2 => VoteInstructionKind::Vote,
            3 => VoteInstructionKind::Withdraw,
            4 => VoteInstructionKind::UpdateValidatorIdentity,
            5 => VoteInstructionKind::UpdateCommission,
            6 => VoteInstructionKind::VoteSwitch,
            7 => VoteInstructionKind::AuthorizeChecked,
            8 => VoteInstructionKind::UpdateVoteState,
            9 => VoteInstructionKind::UpdateVoteStateSwitch,
            10 => VoteInstructionKind::AuthorizeWithSeed,
            11 => VoteInstructionKind::AuthorizeCheckedWithSeed,
            12 => VoteInstructionKind::CompactUpdateVoteState,
            13 => VoteInstructionKind::CompactUpdateVoteStateSwitch,
            14 => VoteInstructionKind::TowerSync,
            15 => VoteInstructionKind::TowerSyncSwitch,
            _ => return None,
        })
    }

    pub fn discriminant(&self) -> u32 {
        *self as u32
    }

    /// The eight simple-vote variants (mirrors canonical
    /// `is_simple_vote`): these carry a vote payload this parser reads.
    pub fn is_simple_vote(&self) -> bool {
        matches!(
            self,
            VoteInstructionKind::Vote
                | VoteInstructionKind::VoteSwitch
                | VoteInstructionKind::UpdateVoteState
                | VoteInstructionKind::UpdateVoteStateSwitch
                | VoteInstructionKind::CompactUpdateVoteState
                | VoteInstructionKind::CompactUpdateVoteStateSwitch
                | VoteInstructionKind::TowerSync
                | VoteInstructionKind::TowerSyncSwitch
        )
    }

    /// Switch variants carry a trailing switch-proof hash.
    pub fn is_switch(&self) -> bool {
        matches!(
            self,
            VoteInstructionKind::VoteSwitch
                | VoteInstructionKind::UpdateVoteStateSwitch
                | VoteInstructionKind::CompactUpdateVoteStateSwitch
                | VoteInstructionKind::TowerSyncSwitch
        )
    }

    /// Index of the vote-authority account for simple votes:
    /// legacy `Vote`/`VoteSwitch` list slot-hashes and clock sysvars
    /// before the authority (index 3); state-update forms list it
    /// directly after the vote account (index 1). `None` for
    /// non-vote kinds, whose account layouts this observer does not
    /// interpret.
    pub fn vote_authority_account_index(&self) -> Option<usize> {
        match self {
            VoteInstructionKind::Vote | VoteInstructionKind::VoteSwitch => Some(3),
            VoteInstructionKind::UpdateVoteState
            | VoteInstructionKind::UpdateVoteStateSwitch
            | VoteInstructionKind::CompactUpdateVoteState
            | VoteInstructionKind::CompactUpdateVoteStateSwitch
            | VoteInstructionKind::TowerSync
            | VoteInstructionKind::TowerSyncSwitch => Some(1),
            _ => None,
        }
    }
}

/// One observed tower lockout: a voted slot and its confirmation count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedLockout {
    pub slot: u64,
    pub confirmation_count: u32,
}

/// A parsed vote instruction, shape only. Fields that a kind does not
/// carry stay empty/`None`; non-vote kinds are classified with their
/// payload left unparsed (`unparsed_payload_bytes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedVoteInstruction {
    pub kind: VoteInstructionKind,
    /// Slots from a legacy `Vote`/`VoteSwitch` payload, oldest first.
    pub vote_slots: Vec<u64>,
    /// Tower lockouts from a state-update payload, oldest first.
    pub lockouts: Vec<ObservedLockout>,
    /// Proposed root slot, when the payload carries one.
    pub root: Option<u64>,
    /// Bank hash of the last voted slot, when carried.
    pub hash: Option<Hash32>,
    /// Block id (`TowerSync` forms only; layout unverified, see docs).
    pub block_id: Option<Hash32>,
    /// Switch-proof hash (switch variants only). Recorded, never
    /// checked: switch-proof verification is canonical fork choice.
    pub switch_proof_hash: Option<Hash32>,
    pub timestamp: Option<i64>,
    /// Bytes after the parsed payload. Canonical vote parsing uses
    /// limited deserialization, which tolerates trailing bytes; the
    /// observer records the count instead of rejecting.
    pub trailing_bytes: usize,
    /// Payload bytes not parsed (non-vote kinds only).
    pub unparsed_payload_bytes: usize,
    /// True for TowerSync forms, whose block-id layout is
    /// inferred, not verified. Never treat `block_id` as fact.
    pub layout_inferred: bool,
}

impl ObservedVoteInstruction {
    /// Last voted slot in the payload, if any.
    pub fn last_voted_slot(&self) -> Option<u64> {
        self.lockouts
            .last()
            .map(|lockout| lockout.slot)
            .or_else(|| self.vote_slots.last().copied())
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn exact(&mut self, count: usize) -> ObserveResult<&'a [u8]> {
        if self.remaining() < count {
            return Err(VoteObserveError::Truncated {
                needed: count,
                remaining: self.remaining(),
            });
        }
        let slice =
            self.bytes
                .get(self.pos..self.pos + count)
                .ok_or(VoteObserveError::Truncated {
                    needed: count,
                    remaining: self.remaining(),
                })?;
        self.pos += count;
        Ok(slice)
    }

    fn u8(&mut self) -> ObserveResult<u8> {
        Ok(self.exact(1)?.first().copied().unwrap_or(0))
    }

    fn u32_le(&mut self) -> ObserveResult<u32> {
        let b = self.exact(4)?;
        let mut buf = [0u8; 4];
        buf.copy_from_slice(b);
        Ok(u32::from_le_bytes(buf))
    }

    fn u64_le(&mut self) -> ObserveResult<u64> {
        let b = self.exact(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(b);
        Ok(u64::from_le_bytes(buf))
    }

    fn i64_le(&mut self) -> ObserveResult<i64> {
        Ok(self.u64_le()? as i64)
    }

    fn hash32(&mut self) -> ObserveResult<Hash32> {
        let b = self.exact(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }

    /// Bincode `Option<T>`: one tag byte, 0 = none, 1 = some.
    fn option_tag(&mut self) -> ObserveResult<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            tag => Err(VoteObserveError::InvalidOptionTag(tag)),
        }
    }

    fn option_u64(&mut self) -> ObserveResult<Option<u64>> {
        if self.option_tag()? {
            Ok(Some(self.u64_le()?))
        } else {
            Ok(None)
        }
    }

    fn option_i64(&mut self) -> ObserveResult<Option<i64>> {
        if self.option_tag()? {
            Ok(Some(self.i64_le()?))
        } else {
            Ok(None)
        }
    }

    /// Unsigned LEB128 varint (`solana-serde-varint`), canonical
    /// shortest form only, bounded to `max_bytes` for the target type.
    fn varint(&mut self, max_bytes: usize) -> ObserveResult<u64> {
        let mut value: u64 = 0;
        for group in 0..max_bytes {
            let byte = self.u8()?;
            let low = u64::from(byte & 0x7f);
            if group == max_bytes - 1 && max_bytes < 10 {
                let allowed_bits = match max_bytes {
                    3 => 2, // u16: 7 + 7 + 2
                    5 => 4, // u32: 7*4 + 4
                    _ => 7,
                };
                if low >= (1u64 << allowed_bits) {
                    return Err(VoteObserveError::VarintOverflow);
                }
            }
            if group == 9 && low > 1 {
                return Err(VoteObserveError::VarintOverflow);
            }
            value |= low << (7 * group);
            if byte & 0x80 == 0 {
                if group > 0 && low == 0 {
                    return Err(VoteObserveError::NonCanonicalVarint);
                }
                return Ok(value);
            }
        }
        Err(VoteObserveError::VarintOverflow)
    }

    /// Compact-u16 short-vec length (`solana-short-vec`).
    fn short_vec_len(&mut self) -> ObserveResult<usize> {
        Ok(self.varint(3)? as usize)
    }

    /// Bincode sequence length (`u64`), checked against a strict bound
    /// before any allocation sized by it.
    fn bounded_len(&mut self, max: usize) -> ObserveResult<usize> {
        let len = self.u64_le()?;
        if len > max as u64 {
            return Err(VoteObserveError::LengthExceedsBound { len, max });
        }
        Ok(len as usize)
    }
}

fn parse_legacy_vote(
    reader: &mut Reader<'_>,
    out: &mut ObservedVoteInstruction,
) -> ObserveResult<()> {
    let count = reader.bounded_len(MAX_OBSERVED_VOTE_SLOTS)?;
    if count == 0 {
        return Err(VoteObserveError::NonCanonicalTower("empty vote slots"));
    }
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        let slot = reader.u64_le()?;
        // Strictly increasing, in the parser itself.
        if slots.last().is_some_and(|last| slot <= *last) {
            return Err(VoteObserveError::NonCanonicalTower(
                "vote slots not strictly increasing",
            ));
        }
        slots.push(slot);
    }
    out.vote_slots = slots;
    out.hash = Some(reader.hash32()?);
    out.timestamp = reader.option_i64()?;
    Ok(())
}

fn parse_plain_vote_state_update(
    reader: &mut Reader<'_>,
    out: &mut ObservedVoteInstruction,
) -> ObserveResult<()> {
    let count = reader.bounded_len(MAX_OBSERVED_LOCKOUTS)?;
    if count == 0 {
        return Err(VoteObserveError::NonCanonicalTower("empty lockouts"));
    }
    let mut lockouts: Vec<ObservedLockout> = Vec::with_capacity(count);
    for _ in 0..count {
        let slot = reader.u64_le()?;
        let confirmation_count = reader.u32_le()?;
        if !(1..=31).contains(&confirmation_count) {
            return Err(VoteObserveError::NonCanonicalTower(
                "confirmation count outside 1..=31",
            ));
        }
        if lockouts.last().is_some_and(|last| slot <= last.slot) {
            return Err(VoteObserveError::NonCanonicalTower(
                "lockout slots not strictly increasing",
            ));
        }
        lockouts.push(ObservedLockout {
            slot,
            confirmation_count,
        });
    }
    out.root = reader.option_u64()?;
    if let (Some(root), Some(first)) = (out.root, lockouts.first())
        && root >= first.slot
    {
        return Err(VoteObserveError::NonCanonicalTower(
            "root not before first lockout",
        ));
    }
    out.lockouts = lockouts;
    out.hash = Some(reader.hash32()?);
    out.timestamp = reader.option_i64()?;
    Ok(())
}

/// Compact grammar (`serde_compact_vote_state_update`, verified in
/// solana-program 1.18.4): root slot (`u64::MAX` = none), short-vec
/// of (varint offset from previous slot, `u8` confirmation count),
/// hash, timestamp. `TowerSync` appends `block_id` after the
/// timestamp in this parser; that layout is inferred, not verified
/// (see module docs and [`OBSERVATION_BLOCKERS`]).
fn parse_compact_update(
    reader: &mut Reader<'_>,
    out: &mut ObservedVoteInstruction,
    with_block_id: bool,
) -> ObserveResult<()> {
    let raw_root = reader.u64_le()?;
    let root = (raw_root != u64::MAX).then_some(raw_root);
    let count = reader.short_vec_len()?;
    if count > MAX_OBSERVED_LOCKOUTS {
        return Err(VoteObserveError::LengthExceedsBound {
            len: count as u64,
            max: MAX_OBSERVED_LOCKOUTS,
        });
    }
    if count == 0 {
        return Err(VoteObserveError::NonCanonicalTower("empty lockouts"));
    }
    let mut lockouts = Vec::with_capacity(count);
    let mut slot = root.unwrap_or(0);
    for _ in 0..count {
        let offset = reader.varint(10)?;
        // Zero offset = duplicate lockout slot (or slot 0
        // with no root); canonical towers never contain it.
        if offset == 0 {
            return Err(VoteObserveError::NonCanonicalTower(
                "zero compact lockout offset",
            ));
        }
        slot = slot
            .checked_add(offset)
            .ok_or(VoteObserveError::LockoutOffsetOverflow)?;
        let confirmation_count = u32::from(reader.u8()?);
        if !(1..=31).contains(&confirmation_count) {
            return Err(VoteObserveError::NonCanonicalTower(
                "confirmation count outside 1..=31",
            ));
        }
        lockouts.push(ObservedLockout {
            slot,
            confirmation_count,
        });
    }
    out.root = root;
    out.lockouts = lockouts;
    out.hash = Some(reader.hash32()?);
    out.timestamp = reader.option_i64()?;
    if with_block_id {
        out.block_id = Some(reader.hash32()?);
    }
    Ok(())
}

/// Parses vote-program instruction data (the `data` field of one
/// instruction) into its observed shape. Simple-vote payloads are
/// fully parsed under strict bounds; non-vote kinds are classified
/// by discriminant with the payload left unparsed. Trailing bytes
/// after a parsed payload are counted, not rejected (mirroring
/// canonical limited deserialization). Never panics on any input.
pub fn parse_vote_instruction_data(data: &[u8]) -> ObserveResult<ObservedVoteInstruction> {
    if data.len() > MAX_VOTE_INSTRUCTION_DATA_BYTES {
        return Err(VoteObserveError::InstructionDataTooLarge {
            len: data.len(),
            max: MAX_VOTE_INSTRUCTION_DATA_BYTES,
        });
    }
    let mut reader = Reader::new(data);
    let discriminant = reader.u32_le()?;
    let kind = VoteInstructionKind::from_discriminant(discriminant)
        .ok_or(VoteObserveError::UnknownDiscriminant(discriminant))?;
    let mut out = ObservedVoteInstruction {
        kind,
        vote_slots: Vec::new(),
        lockouts: Vec::new(),
        root: None,
        hash: None,
        block_id: None,
        switch_proof_hash: None,
        timestamp: None,
        trailing_bytes: 0,
        unparsed_payload_bytes: 0,
        layout_inferred: matches!(
            kind,
            VoteInstructionKind::TowerSync | VoteInstructionKind::TowerSyncSwitch
        ),
    };
    match kind {
        VoteInstructionKind::Vote | VoteInstructionKind::VoteSwitch => {
            parse_legacy_vote(&mut reader, &mut out)?;
        }
        VoteInstructionKind::UpdateVoteState | VoteInstructionKind::UpdateVoteStateSwitch => {
            parse_plain_vote_state_update(&mut reader, &mut out)?;
        }
        VoteInstructionKind::CompactUpdateVoteState
        | VoteInstructionKind::CompactUpdateVoteStateSwitch => {
            parse_compact_update(&mut reader, &mut out, false)?;
        }
        VoteInstructionKind::TowerSync | VoteInstructionKind::TowerSyncSwitch => {
            parse_compact_update(&mut reader, &mut out, true)?;
        }
        _ => {
            out.unparsed_payload_bytes = reader.remaining();
            return Ok(out);
        }
    }
    if kind.is_switch() {
        out.switch_proof_hash = Some(reader.hash32()?);
    }
    // Trailing bytes are rejected, not counted-and-kept, so
    // downstream accounting never inherits a non-canonical payload.
    out.trailing_bytes = reader.remaining();
    if out.trailing_bytes > 0 {
        return Err(VoteObserveError::NonCanonicalTower("trailing bytes"));
    }
    Ok(out)
}

/// One account reference in an observed instruction shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountShape {
    pub key: Hash32,
    pub is_signer: bool,
    pub is_writable: bool,
}

/// Structural anomalies in an observed vote instruction shape.
/// Anomalies are reported, never repaired, and never upgraded into
/// a validity claim about the real transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapeAnomaly {
    /// Fewer accounts than the kind's layout requires.
    TooFewAccounts {
        expected_at_least: usize,
        got: usize,
    },
    /// Vote account (index 0) is not marked writable.
    VoteAccountNotWritable,
    /// Vote authority account is not marked signer. The observer
    /// checks the flag only; it verifies no signature.
    VoteAuthorityNotSigner,
    /// Payload carries no voted slot at all.
    EmptyVotePayload,
    /// Vote slots / lockout slots are not strictly increasing.
    NonMonotonicVoteSlots,
    /// More lockouts than the canonical active-tower maximum (31).
    LockoutCountAboveCanonicalMax { count: usize },
    /// Bytes remained after the parsed payload.
    TrailingBytes { count: usize },
}

/// Observed shape of one vote-program instruction inside a
/// transaction: parsed payload plus account-role extraction and
/// anomalies. `vote_account` / `vote_authority` are the keys at the
/// layout's positions, unauthenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteInstructionShapeReport {
    pub instruction: ObservedVoteInstruction,
    pub vote_account: Option<Hash32>,
    pub vote_authority: Option<Hash32>,
    pub anomalies: Vec<ShapeAnomaly>,
    pub label: &'static str,
}

/// Observes one instruction's shape: checks the program id, parses
/// the data, and extracts vote-account / vote-authority positions
/// for simple votes. This is the vote-transaction shape subset: it
/// does not parse whole transactions, verify signatures, or check
/// that the authority is the vote account's authorized voter (that
/// needs vote-account state this observer does not read).
pub fn observe_vote_instruction_shape(
    program_id: &Hash32,
    accounts: &[AccountShape],
    data: &[u8],
) -> ObserveResult<VoteInstructionShapeReport> {
    if program_id != &VOTE_PROGRAM_ID {
        return Err(VoteObserveError::WrongProgramId);
    }
    if accounts.len() > MAX_OBSERVED_ACCOUNTS {
        return Err(VoteObserveError::TooManyAccounts {
            count: accounts.len(),
            max: MAX_OBSERVED_ACCOUNTS,
        });
    }
    let instruction = parse_vote_instruction_data(data)?;
    let mut anomalies = Vec::new();
    let mut vote_account = None;
    let mut vote_authority = None;
    if let Some(authority_index) = instruction.kind.vote_authority_account_index() {
        let expected_at_least = authority_index + 1;
        if accounts.len() < expected_at_least {
            anomalies.push(ShapeAnomaly::TooFewAccounts {
                expected_at_least,
                got: accounts.len(),
            });
        }
        if let Some(first) = accounts.first() {
            vote_account = Some(first.key);
            if !first.is_writable {
                anomalies.push(ShapeAnomaly::VoteAccountNotWritable);
            }
        }
        if let Some(authority) = accounts.get(authority_index) {
            vote_authority = Some(authority.key);
            if !authority.is_signer {
                anomalies.push(ShapeAnomaly::VoteAuthorityNotSigner);
            }
        }
        if instruction.last_voted_slot().is_none() {
            anomalies.push(ShapeAnomaly::EmptyVotePayload);
        }
        let slots: Vec<u64> = if instruction.lockouts.is_empty() {
            instruction.vote_slots.clone()
        } else {
            instruction.lockouts.iter().map(|l| l.slot).collect()
        };
        if slots.windows(2).any(|pair| pair[1] <= pair[0]) {
            anomalies.push(ShapeAnomaly::NonMonotonicVoteSlots);
        }
        if instruction.lockouts.len() > CANONICAL_MAX_LOCKOUT_HISTORY {
            anomalies.push(ShapeAnomaly::LockoutCountAboveCanonicalMax {
                count: instruction.lockouts.len(),
            });
        }
    }
    if instruction.trailing_bytes > 0 {
        anomalies.push(ShapeAnomaly::TrailingBytes {
            count: instruction.trailing_bytes,
        });
    }
    Ok(VoteInstructionShapeReport {
        instruction,
        vote_account,
        vote_authority,
        anomalies,
        label: OBSERVER_LABEL,
    })
}

// ---------------------------------------------------------------------
// Tower lockout observation accounting (legacy TowerBFT arithmetic)
// ---------------------------------------------------------------------

/// Lockout in slots for a confirmation count: `2^count` for counts
/// `1..=32`, `None` outside. At count 32 the vote roots.
pub fn observed_lockout_slots(confirmation_count: u32) -> Option<u64> {
    if (1..=ROOT_CONFIRMATION_COUNT).contains(&confirmation_count) {
        Some(1u64 << confirmation_count)
    } else {
        None
    }
}

/// Structural anomalies in one observed tower.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TowerAnomaly {
    EmptyTower,
    /// More lockouts than the canonical active maximum (31).
    TooManyLockouts {
        count: usize,
    },
    /// Lockout slots not strictly increasing (index of the offender).
    NonMonotonicSlot {
        index: usize,
    },
    /// Confirmation count 0 (a landed vote has count at least 1).
    ZeroConfirmationCount {
        slot: u64,
    },
    /// Confirmation count above 32 (such a vote would have rooted).
    ConfirmationCountAboveRoot {
        slot: u64,
        count: u32,
    },
    /// Counts do not strictly decrease toward the tip, which no
    /// same-fork descendant-voting tower produces.
    ConfirmationCountsNotDecreasing {
        index: usize,
    },
    /// Root is not strictly before the first lockout slot.
    RootNotBeforeFirstLockout {
        root: u64,
        first_slot: u64,
    },
    /// Last voted slot is ahead of the observer's current slot.
    LastVotedSlotInFuture {
        last_voted: u64,
        current_slot: u64,
    },
    /// `slot + lockout` saturated at `u64::MAX`.
    LockoutExpirySaturated {
        slot: u64,
    },
}

/// Per-lockout accounting line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutAccounting {
    pub slot: u64,
    pub confirmation_count: u32,
    /// `2^confirmation_count`, `None` for out-of-range counts.
    pub lockout_slots: Option<u64>,
    /// Last slot still locked out (`slot + lockout`, saturating;
    /// canonical `last_locked_out_slot` semantics).
    pub last_locked_out_slot: Option<u64>,
    /// Whether the lockout had expired by the observer's current
    /// slot (`current > last_locked_out_slot`), when both are known.
    /// Expiry arithmetic only: not a fork-switch permission.
    pub expired_at_current_slot: Option<bool>,
}

/// Accounting report over one observed tower.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TowerObservationReport {
    pub root: Option<u64>,
    pub entries: Vec<LockoutAccounting>,
    pub last_voted_slot: Option<u64>,
    pub deepest_confirmation_count: Option<u32>,
    /// Maximum `last_locked_out_slot` over the tower: the slot until
    /// which lockout arithmetic alone binds this tower to its fork.
    pub locked_until_slot: Option<u64>,
    /// Every lockout expired at the current slot, when known.
    pub all_lockouts_expired: Option<bool>,
    pub anomalies: Vec<TowerAnomaly>,
    pub label: &'static str,
}

/// Accounts one observed tower (root + lockouts, e.g. from a parsed
/// state-update instruction or a vote-account snapshot the caller
/// decoded). Pure arithmetic and structural checks; decides nothing.
pub fn account_tower_observation(
    root: Option<u64>,
    lockouts: &[ObservedLockout],
    current_slot: Option<u64>,
) -> TowerObservationReport {
    let mut anomalies = Vec::new();
    if lockouts.is_empty() {
        anomalies.push(TowerAnomaly::EmptyTower);
    }
    if lockouts.len() > CANONICAL_MAX_LOCKOUT_HISTORY {
        anomalies.push(TowerAnomaly::TooManyLockouts {
            count: lockouts.len(),
        });
    }
    if let (Some(root_slot), Some(first)) = (root, lockouts.first())
        && root_slot >= first.slot
    {
        anomalies.push(TowerAnomaly::RootNotBeforeFirstLockout {
            root: root_slot,
            first_slot: first.slot,
        });
    }
    // Bound processed entries; excess already anomaly.
    let lockouts = &lockouts[..lockouts.len().min(4_096)];
    let mut entries = Vec::with_capacity(lockouts.len());
    for (index, lockout) in lockouts.iter().enumerate() {
        if index > 0
            && let Some(previous) = lockouts.get(index - 1)
        {
            if lockout.slot <= previous.slot {
                anomalies.push(TowerAnomaly::NonMonotonicSlot { index });
            }
            if lockout.confirmation_count >= previous.confirmation_count {
                anomalies.push(TowerAnomaly::ConfirmationCountsNotDecreasing { index });
            }
        }
        if lockout.confirmation_count == 0 {
            anomalies.push(TowerAnomaly::ZeroConfirmationCount { slot: lockout.slot });
        }
        // Count >32 invalid (32 = rooted lockout, valid).
        if lockout.confirmation_count > ROOT_CONFIRMATION_COUNT {
            anomalies.push(TowerAnomaly::ConfirmationCountAboveRoot {
                slot: lockout.slot,
                count: lockout.confirmation_count,
            });
        }
        let lockout_slots = observed_lockout_slots(lockout.confirmation_count);
        let last_locked_out_slot = lockout_slots.map(|span| {
            let (sum, overflowed) = lockout.slot.overflowing_add(span);
            if overflowed {
                anomalies.push(TowerAnomaly::LockoutExpirySaturated { slot: lockout.slot });
                u64::MAX
            } else {
                sum
            }
        });
        let expired_at_current_slot = match (current_slot, last_locked_out_slot) {
            (Some(current), Some(last_locked)) => Some(current > last_locked),
            _ => None,
        };
        entries.push(LockoutAccounting {
            slot: lockout.slot,
            confirmation_count: lockout.confirmation_count,
            lockout_slots,
            last_locked_out_slot,
            expired_at_current_slot,
        });
    }
    let last_voted_slot = lockouts.last().map(|lockout| lockout.slot);
    if let (Some(last_voted), Some(current)) = (last_voted_slot, current_slot)
        && last_voted > current
    {
        anomalies.push(TowerAnomaly::LastVotedSlotInFuture {
            last_voted,
            current_slot: current,
        });
    }
    let locked_until_slot = entries
        .iter()
        .filter_map(|entry| entry.last_locked_out_slot)
        .max();
    let has_invalid = lockouts
        .iter()
        .any(|l| l.confirmation_count == 0 || l.confirmation_count > ROOT_CONFIRMATION_COUNT);
    let all_lockouts_expired = match (current_slot, locked_until_slot) {
        // Invalid entries block "all expired".
        (Some(_), _) if has_invalid => Some(false),
        (Some(current), Some(locked_until)) => Some(current > locked_until),
        _ => None,
    };
    TowerObservationReport {
        root,
        entries,
        last_voted_slot,
        deepest_confirmation_count: lockouts.iter().map(|l| l.confirmation_count).max(),
        locked_until_slot,
        all_lockouts_expired,
        anomalies,
        label: OBSERVER_LABEL,
    }
}

/// Anomalies between two successive observations of one tower.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TowerDiffAnomaly {
    /// Root moved backwards between observations.
    RootRegressed { previous: u64, next: u64 },
    /// A lockout slot vanished without the root advancing past it
    /// (rollback-shaped observation; not proof of a rollback).
    SlotDroppedWithoutRooting { slot: u64 },
    /// A surviving slot's confirmation count decreased.
    ConfirmationCountDecreased { slot: u64, previous: u32, next: u32 },
}

/// Diff between two successive tower observations of one validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TowerObservationDiff {
    pub previous_root: Option<u64>,
    pub next_root: Option<u64>,
    /// Slots present only in the later observation, ascending.
    pub new_slots: Vec<u64>,
    /// Slots present only in the earlier observation, ascending.
    pub dropped_slots: Vec<u64>,
    /// Surviving slots whose confirmation count increased.
    pub confirmation_increases: usize,
    pub anomalies: Vec<TowerDiffAnomaly>,
    pub label: &'static str,
}

/// Diffs two tower observations. Observation bookkeeping only: a
/// dropped slot is flagged, never interpreted as a proven rollback
/// or switch, which need authenticated state and canonical rules.
pub fn diff_tower_observations(
    previous_root: Option<u64>,
    previous: &[ObservedLockout],
    next_root: Option<u64>,
    next: &[ObservedLockout],
) -> TowerObservationDiff {
    let previous_by_slot: BTreeMap<u64, u32> = previous
        .iter()
        .map(|l| (l.slot, l.confirmation_count))
        .collect();
    let next_by_slot: BTreeMap<u64, u32> = next
        .iter()
        .map(|l| (l.slot, l.confirmation_count))
        .collect();
    let mut anomalies = Vec::new();
    if let (Some(prev_root), Some(new_root)) = (previous_root, next_root)
        && new_root < prev_root
    {
        anomalies.push(TowerDiffAnomaly::RootRegressed {
            previous: prev_root,
            next: new_root,
        });
    }
    let new_slots: Vec<u64> = next_by_slot
        .keys()
        .filter(|slot| !previous_by_slot.contains_key(*slot))
        .copied()
        .collect();
    let dropped_slots: Vec<u64> = previous_by_slot
        .keys()
        .filter(|slot| !next_by_slot.contains_key(*slot))
        .copied()
        .collect();
    for slot in &dropped_slots {
        let rooted_past = next_root.is_some_and(|root| root >= *slot);
        if !rooted_past {
            anomalies.push(TowerDiffAnomaly::SlotDroppedWithoutRooting { slot: *slot });
        }
    }
    let mut confirmation_increases = 0usize;
    for (slot, next_count) in &next_by_slot {
        if let Some(previous_count) = previous_by_slot.get(slot) {
            if next_count > previous_count {
                confirmation_increases += 1;
            } else if next_count < previous_count {
                anomalies.push(TowerDiffAnomaly::ConfirmationCountDecreased {
                    slot: *slot,
                    previous: *previous_count,
                    next: *next_count,
                });
            }
        }
    }
    TowerObservationDiff {
        previous_root,
        next_root,
        new_slots,
        dropped_slots,
        confirmation_increases,
        anomalies,
        label: OBSERVER_LABEL,
    }
}

// ---------------------------------------------------------------------
// Shared stake accounting (caller-supplied weights; no derivation)
// ---------------------------------------------------------------------

/// One validator's observed stake weight. Caller-supplied: this
/// module derives no stake from accounts (see blockers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StakeEntry {
    pub validator: ValidatorId,
    pub stake: u64,
}

fn validate_stakes(stakes: &[StakeEntry]) -> ObserveResult<BTreeMap<ValidatorId, u128>> {
    if stakes.is_empty() {
        return Err(VoteObserveError::InvalidStakeList("stake list is empty"));
    }
    if stakes.len() > MAX_STAKE_ENTRIES {
        return Err(VoteObserveError::InvalidStakeList(
            "stake list exceeds bound",
        ));
    }
    let mut map: BTreeMap<ValidatorId, u128> = BTreeMap::new();
    for entry in stakes {
        if map
            .insert(entry.validator, u128::from(entry.stake))
            .is_some()
        {
            return Err(VoteObserveError::InvalidStakeList(
                "duplicate validator in stake list",
            ));
        }
    }
    if map.values().sum::<u128>() == 0 {
        return Err(VoteObserveError::ZeroTotalStake);
    }
    Ok(map)
}

fn total_stake(map: &BTreeMap<ValidatorId, u128>) -> u128 {
    map.values().sum()
}

/// Exact threshold check `stake / total >= percent / 100`.
/// Decomposition, never saturating multiplication, so huge
/// totals cannot report 80% met at 50% support.
fn meets_percent(stake: u128, total: u128, percent: u128) -> bool {
    if total == 0 {
        return false;
    }
    if percent > 100 {
        return stake > total && meets_percent(stake, total, 100);
    }
    let required = (total / 100) * percent + ((total % 100) * percent).div_ceil(100);
    stake >= required
}

/// Additional stake needed to reach `percent` of `total`, exact.
pub fn stake_needed_for_percent(stake: u128, total: u128, percent: u128) -> u128 {
    if total == 0 {
        return if percent == 0 { 0 } else { u128::MAX };
    }
    // Percent > 100 needs more than total; never report
    // 0 (which reads as "already met"). Exact decomposition,
    // saturating only at u128::MAX.
    let required = match (
        (total / 100).checked_mul(percent),
        (total % 100).checked_mul(percent),
    ) {
        (Some(whole), Some(rem)) => whole.saturating_add(rem.div_ceil(100)),
        _ => u128::MAX,
    };
    required.saturating_sub(stake)
}

/// Basis points of `total` represented by `stake`, floored, exact
/// for all u128 inputs (binary search on the exact predicate).
fn basis_points(stake: u128, total: u128) -> u64 {
    if total == 0 {
        return 0;
    }
    let whole = stake / total;
    if whole >= 2 {
        return u64::MAX;
    }
    let rem = stake % total;
    // Largest bps in 0..=10000 with rem >= ceil(total*bps/10000).
    let (mut lo, mut hi) = (0u128, 10_000u128);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let required = (total / 10_000) * mid + ((total % 10_000) * mid).div_ceil(10_000);
        if rem >= required {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    u64::try_from(whole * 10_000 + lo).unwrap_or(u64::MAX)
}

// ---------------------------------------------------------------------
// Fork-choice observation inputs (labelled model ranking)
// ---------------------------------------------------------------------

/// One observed fork block/tip candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkCandidateInput {
    pub root: Hash32,
    pub slot: u64,
    pub parent_root: Option<Hash32>,
}

/// One observed fork vote: a validator's latest-known support for a
/// candidate root at that candidate's slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedForkVote {
    pub validator: ValidatorId,
    pub slot: u64,
    pub root: Hash32,
}

/// Per-candidate observation tally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkCandidateAccounting {
    pub root: Hash32,
    pub slot: u64,
    /// Stake whose latest counted vote is in this candidate's subtree.
    pub subtree_stake: u128,
    pub subtree_basis_points: u64,
    pub is_leaf: bool,
    /// Leaf and (when a finalized root was supplied) descendant-or-self
    /// of it. Eligibility is a model rule, not canonical parent choice.
    pub eligible: bool,
}

/// Fork-choice observation report. `observed_leader_root` is the
/// model ranking's top eligible leaf; it is **not** a chosen fork.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkChoiceObservationReport {
    /// Eligible leaves first (subtree stake desc, slot desc, root
    /// bytes asc — the deterministic model tie rules), then the rest
    /// under the same ordering.
    pub ranked: Vec<ForkCandidateAccounting>,
    pub observed_leader_root: Option<Hash32>,
    /// Leader subtree stake minus runner-up eligible leaf stake.
    pub leader_margin_stake: Option<u128>,
    pub total_stake: u128,
    /// Stake counted through latest votes (equivocators excluded).
    pub counted_stake: u128,
    pub counted_basis_points: u64,
    /// Validators observed voting two roots in one slot; all their
    /// votes were excluded from the tally.
    pub equivocating_validators: Vec<ValidatorId>,
    pub stale_votes_excluded: usize,
    pub future_votes_excluded: usize,
    pub unknown_votes_excluded: usize,
    pub slot_mismatch_votes_excluded: usize,
    pub label: &'static str,
}

/// Tallies fork-choice observation inputs.
///
/// Model rules (documented, deterministic, **not Solana's fork
/// choice**): votes older than `max_vote_age_slots` behind
/// `current_slot`, future votes, unknown-validator/root votes, and
/// slot-mismatched votes are excluded and counted; a validator
/// observed voting two roots in one slot is an equivocator and all
/// its votes are excluded; otherwise each validator's latest vote
/// contributes its stake once to that candidate and every ancestor.
/// Ranking ties break by higher slot, then smallest root bytes. The
/// leader is `None` when no leaf is eligible or the top eligible
/// leaf's own subtree stake is zero — the observer refuses to name
/// a leader from nothing.
pub fn account_fork_choice_observation(
    stakes: &[StakeEntry],
    candidates: &[ForkCandidateInput],
    votes: &[ObservedForkVote],
    finalized_root: Option<Hash32>,
    current_slot: u64,
    max_vote_age_slots: u64,
) -> ObserveResult<ForkChoiceObservationReport> {
    let stake_map = validate_stakes(stakes)?;
    if candidates.is_empty() || candidates.len() > MAX_FORK_CANDIDATES {
        return Err(VoteObserveError::InvalidForkCandidates(
            "candidate list empty or over bound",
        ));
    }
    if votes.len() > MAX_OBSERVED_VOTES {
        return Err(VoteObserveError::TooManyObservations {
            count: votes.len(),
            max: MAX_OBSERVED_VOTES,
        });
    }
    let mut by_root: BTreeMap<Hash32, ForkCandidateInput> = BTreeMap::new();
    for candidate in candidates {
        if by_root.insert(candidate.root, *candidate).is_some() {
            return Err(VoteObserveError::InvalidForkCandidates(
                "duplicate candidate root",
            ));
        }
    }
    let mut has_child: BTreeSet<Hash32> = BTreeSet::new();
    for candidate in candidates {
        if let Some(parent_root) = candidate.parent_root {
            let parent =
                by_root
                    .get(&parent_root)
                    .ok_or(VoteObserveError::InvalidForkCandidates(
                        "parent candidate not supplied",
                    ))?;
            if parent.slot >= candidate.slot {
                return Err(VoteObserveError::InvalidForkCandidates(
                    "parent slot is not strictly before child slot",
                ));
            }
            has_child.insert(parent_root);
        }
    }
    if let Some(root) = finalized_root
        && !by_root.contains_key(&root)
    {
        return Err(VoteObserveError::InvalidForkCandidates(
            "finalized root is not among candidates",
        ));
    }

    let mut stale_votes_excluded = 0usize;
    let mut future_votes_excluded = 0usize;
    let mut unknown_votes_excluded = 0usize;
    let mut slot_mismatch_votes_excluded = 0usize;
    let mut roots_by_validator_slot: BTreeMap<(ValidatorId, u64), BTreeSet<Hash32>> =
        BTreeMap::new();
    let mut latest_by_validator: BTreeMap<ValidatorId, (u64, Hash32)> = BTreeMap::new();
    for vote in votes {
        if vote.slot > current_slot {
            future_votes_excluded += 1;
            continue;
        }
        let Some(candidate) = by_root.get(&vote.root) else {
            unknown_votes_excluded += 1;
            continue;
        };
        if candidate.slot != vote.slot {
            slot_mismatch_votes_excluded += 1;
            continue;
        }
        if !stake_map.contains_key(&vote.validator) {
            unknown_votes_excluded += 1;
            continue;
        }
        if current_slot - vote.slot > max_vote_age_slots {
            stale_votes_excluded += 1;
            continue;
        }
        roots_by_validator_slot
            .entry((vote.validator, vote.slot))
            .or_default()
            .insert(vote.root);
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

    // Audit subtree stake by direct tally + one propagation
    // pass in descending slot order (parent slots strictly
    // decrease, validated above), O(candidates log candidates +
    // votes). The previous per-vote ancestor walk was
    // O(votes x candidates) within the input caps.
    let mut subtree_stake: BTreeMap<Hash32, u128> =
        by_root.keys().map(|root| (*root, 0u128)).collect();
    let mut counted_stake: u128 = 0;
    for (validator, (_, root)) in &latest_by_validator {
        if equivocating.contains(validator) {
            continue;
        }
        let stake = stake_map.get(validator).copied().unwrap_or(0);
        counted_stake += stake;
        if let Some(total) = subtree_stake.get_mut(root) {
            *total += stake;
        }
    }
    let mut descending: Vec<&ForkCandidateInput> = by_root.values().collect();
    descending.sort_by_key(|candidate| std::cmp::Reverse(candidate.slot));
    for candidate in descending {
        if let Some(parent_root) = candidate.parent_root {
            let stake = subtree_stake.get(&candidate.root).copied().unwrap_or(0);
            if let Some(parent_total) = subtree_stake.get_mut(&parent_root) {
                *parent_total += stake;
            }
        }
    }
    // Eligible = descendant-or-self of the finalized root: one
    // children-adjacency walk from that root, O(candidates).
    let descendant_of_finalized: BTreeSet<Hash32> = match finalized_root {
        None => BTreeSet::new(),
        Some(fin) => {
            let mut children: BTreeMap<Hash32, Vec<Hash32>> = BTreeMap::new();
            for candidate in by_root.values() {
                if let Some(parent_root) = candidate.parent_root {
                    children
                        .entry(parent_root)
                        .or_default()
                        .push(candidate.root);
                }
            }
            let mut seen = BTreeSet::new();
            let mut stack = vec![fin];
            while let Some(current) = stack.pop() {
                if seen.insert(current)
                    && let Some(kids) = children.get(&current)
                {
                    stack.extend(kids.iter().copied());
                }
            }
            seen
        }
    };

    let total = total_stake(&stake_map);
    let mut ranked: Vec<ForkCandidateAccounting> = by_root
        .values()
        .map(|candidate| {
            let is_leaf = !has_child.contains(&candidate.root);
            let eligible = is_leaf
                && (finalized_root.is_none() || descendant_of_finalized.contains(&candidate.root));
            let stake = subtree_stake.get(&candidate.root).copied().unwrap_or(0);
            ForkCandidateAccounting {
                root: candidate.root,
                slot: candidate.slot,
                subtree_stake: stake,
                subtree_basis_points: basis_points(stake, total),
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
    let eligible_leaves: Vec<&ForkCandidateAccounting> =
        ranked.iter().filter(|entry| entry.eligible).collect();
    // Audit the leader itself must carry subtree stake.
    // Stake counted only for ineligible/non-leaf candidates must
    // not name a zero-stake eligible leaf as leader.
    let (observed_leader_root, leader_margin_stake) = match eligible_leaves.first() {
        Some(leader) if leader.subtree_stake > 0 => {
            let runner_up = eligible_leaves
                .get(1)
                .map(|entry| entry.subtree_stake)
                .unwrap_or(0);
            (
                Some(leader.root),
                Some(leader.subtree_stake.saturating_sub(runner_up)),
            )
        }
        _ => (None, None),
    };
    Ok(ForkChoiceObservationReport {
        ranked,
        observed_leader_root,
        leader_margin_stake,
        total_stake: total,
        counted_stake,
        counted_basis_points: basis_points(counted_stake, total),
        equivocating_validators,
        stale_votes_excluded,
        future_votes_excluded,
        unknown_votes_excluded,
        slot_mismatch_votes_excluded,
        label: FORK_CHOICE_OBSERVATION_LABEL,
    })
}

// ---------------------------------------------------------------------
// Alpenglow certificate observation accounting (SIMD-0326 thresholds)
// ---------------------------------------------------------------------

/// Alpenglow vote kinds as observed labels (SIMD-0326).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObservedAlpenglowVoteKind {
    Notarize,
    Finalize,
    Skip,
    NotarizeFallback,
    SkipFallback,
}

impl ObservedAlpenglowVoteKind {
    /// Voting round per SIMD-0326.
    pub fn round(&self) -> u8 {
        match self {
            ObservedAlpenglowVoteKind::Notarize | ObservedAlpenglowVoteKind::Skip => 1,
            ObservedAlpenglowVoteKind::Finalize
            | ObservedAlpenglowVoteKind::NotarizeFallback
            | ObservedAlpenglowVoteKind::SkipFallback => 2,
        }
    }

    pub fn requires_root(&self) -> bool {
        matches!(
            self,
            ObservedAlpenglowVoteKind::Notarize
                | ObservedAlpenglowVoteKind::Finalize
                | ObservedAlpenglowVoteKind::NotarizeFallback
        )
    }

    pub fn is_fallback(&self) -> bool {
        matches!(
            self,
            ObservedAlpenglowVoteKind::NotarizeFallback | ObservedAlpenglowVoteKind::SkipFallback
        )
    }
}

/// One observed Alpenglow-shaped vote. Unauthenticated input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedAlpenglowVote {
    pub validator: ValidatorId,
    pub slot: u64,
    pub kind: ObservedAlpenglowVoteKind,
    /// Required for notarize/finalize/notarize-fallback, must be
    /// absent for skip/skip-fallback.
    pub root: Option<Hash32>,
    /// Slot at which the observer saw the vote, when recorded.
    pub observed_at_slot: Option<u64>,
}

impl ObservedAlpenglowVote {
    pub fn shape_is_valid(&self) -> bool {
        // An all-zero root is a sentinel, never a block root (the
        // same rule the BLS gate applies): a root-bearing vote
        // carrying it is malformed shape, not support for a block.
        self.kind.requires_root() == self.root.is_some() && self.root != Some([0u8; 32])
    }
}

/// The five SIMD-0326 certificate types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObservedCertificateKind {
    Notarization,
    Skip,
    Finalization,
    FastFinalization,
    NotarFallback,
}

impl ObservedCertificateKind {
    pub fn threshold_percent(&self) -> u128 {
        match self {
            ObservedCertificateKind::FastFinalization => FAST_FINALIZATION_THRESHOLD_PERCENT,
            _ => CERTIFICATE_THRESHOLD_PERCENT,
        }
    }
}

/// How one root stands under observed thresholds. Naming is
/// deliberate: these describe tallies, not verified finality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedRootOutcome {
    /// This root meets a threshold that conflicts with another
    /// met certificate in the same report. Carried in
    /// the outcome itself so a consumer branching on `outcome`
    /// alone can never read a clean fast/slow verdict from a
    /// conflicting tally.
    ConflictingThresholdsObserved,
    /// 80% notarize threshold observed.
    FastThresholdObserved,
    /// 60% notarize + 60% finalize thresholds observed.
    SlowThresholdObserved,
    /// Neither deciding threshold observed for this root.
    Undecided,
}

/// Per-root certificate accounting for one slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootCertificateAccounting {
    pub root: Hash32,
    pub notarize_stake: u128,
    pub notar_fallback_union_stake: u128,
    pub finalize_stake: u128,
    pub certificates_met: Vec<ObservedCertificateKind>,
    pub outcome: ObservedRootOutcome,
    /// Provenance of `outcome`: [`CERTIFICATE_OBSERVATION_LABEL`],
    /// carried per root so the verdict cannot be separated from
    /// its unauthenticated-observation label.
    pub label: &'static str,
    /// Stake still needed for the fast (80% notarize) threshold.
    pub stake_needed_for_fast: u128,
    /// Stake still needed for the notarization (60%) threshold.
    pub stake_needed_for_notarization: u128,
}

/// A pair of observed certificates that cannot both be honest under
/// the model rules documented on
/// [`account_certificate_observations`]. `minimum_overlap_stake` is
/// the exact lower bound `stake_a + stake_b - total_stake` on stake
/// that must have voted both ways for both thresholds to be met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictingCertificates {
    pub kind_a: ObservedCertificateKind,
    pub root_a: Option<Hash32>,
    pub kind_b: ObservedCertificateKind,
    pub root_b: Option<Hash32>,
    pub minimum_overlap_stake: u128,
}

/// Certificate observation report for one slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateObservationReport {
    pub slot: u64,
    pub total_stake: u128,
    /// Every root with at least one counted root-bearing vote,
    /// ordered by root bytes.
    pub roots: Vec<RootCertificateAccounting>,
    pub skip_union_stake: u128,
    pub skip_threshold_met: bool,
    pub stake_needed_for_skip: u128,
    /// Bounded sample (at most
    /// [`MAX_CONFLICTING_CERTIFICATE_SAMPLE`]) of conflicting
    /// certificate pairs; `conflicting_certificates_total` is the
    /// exact pair count, computed combinatorially without
    /// enumerating pairs.
    pub conflicting_certificates: Vec<ConflictingCertificates>,
    /// Exact number of conflicting certificate pairs.
    pub conflicting_certificates_total: u64,
    /// True when the sample above omits pairs.
    pub conflicting_certificates_truncated: bool,
    /// Validators with a model conflict in this slot. Their votes
    /// still tally (excluding them would be a policy), so a report
    /// with conflicts is never a clean tally.
    pub conflicting_validators: Vec<ValidatorId>,
    pub duplicate_votes_ignored: usize,
    pub unknown_validator_votes_excluded: usize,
    pub wrong_slot_votes_excluded: usize,
    pub invalid_shape_votes_excluded: usize,
    pub label: &'static str,
}

/// Model conflict classification between two observed votes.
/// Fallback transitions (skip -> notarize-fallback, notarize ->
/// skip-fallback) are legitimate SIMD-0326 round-2 moves and are
/// not conflicts; the safe-to-notar/safe-to-skip conditions behind
/// them are not modelled, so `None` means "not a model conflict",
/// never "canonically valid".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedVoteConflictKind {
    ConflictingRoots,
    RootVoteAndSkipSameSlot,
}

#[allow(dead_code)]
pub fn observed_vote_conflict(
    a: &ObservedAlpenglowVote,
    b: &ObservedAlpenglowVote,
) -> Option<ObservedVoteConflictKind> {
    if a.validator != b.validator || a.slot != b.slot {
        return None;
    }
    match (a.root, b.root) {
        (Some(x), Some(y)) if x != y => Some(ObservedVoteConflictKind::ConflictingRoots),
        (Some(_), None) | (None, Some(_)) if !a.kind.is_fallback() && !b.kind.is_fallback() => {
            Some(ObservedVoteConflictKind::RootVoteAndSkipSameSlot)
        }
        _ => None,
    }
}

/// Whether one validator's vote set for one slot must lose all its
/// stake in a decision tally (stricter than the evidence predicate
/// [`observed_vote_conflict`], matching the rule in
/// `consensus_model::evaluate_alpenglow_certificates`):
///
/// * root-bearing votes for two distinct roots;
/// * any root-bearing vote together with any skip-family vote
///   (skip or skip-fallback): fallback transitions are only
///   legitimate under safe-to-notar/safe-to-skip preconditions this
///   model cannot check, so the stake is counted in neither the
///   root unions nor the skip union instead of double-counted in
///   both opposing unions;
/// * two distinct round-2 kinds (finalize / notarize-fallback /
///   skip-fallback): one validator casts at most one round-2 vote
///   per slot in this model, so e.g. finalize + notarize-fallback
///   on one root must not feed both the finalization tally and
///   the notar-fallback union.
///
/// This is a tally-exclusion rule, not equivocation evidence:
/// fallback pairs remain non-evidence for
/// [`detect_alpenglow_equivocation_evidence_bounded`].
fn vote_set_conflicts(own: &[ObservedAlpenglowVote]) -> bool {
    let mut first_root: Option<Hash32> = None;
    let mut distinct_roots = false;
    let mut has_root = false;
    let mut has_skip_family = false;
    let mut round2_kinds: BTreeSet<u8> = BTreeSet::new();
    for vote in own {
        match vote.root {
            Some(root) => {
                has_root = true;
                match first_root {
                    None => first_root = Some(root),
                    Some(first) if first != root => distinct_roots = true,
                    _ => {}
                }
            }
            None => has_skip_family = true,
        }
        if vote.kind.round() == 2 {
            round2_kinds.insert(match vote.kind {
                ObservedAlpenglowVoteKind::Finalize => 0,
                ObservedAlpenglowVoteKind::NotarizeFallback => 1,
                ObservedAlpenglowVoteKind::SkipFallback => 2,
                _ => 3,
            });
        }
    }
    distinct_roots || (has_root && has_skip_family) || round2_kinds.len() > 1
}

/// Accounts SIMD-0326 certificate thresholds for one slot over
/// unauthenticated vote observations.
///
/// Rules: wrong-slot, invalid-shape, and unknown-validator votes
/// are excluded and counted; exact duplicates are ignored and
/// counted; per-certificate stake is a per-validator union of the
/// contributing kinds, so one validator never counts twice inside
/// one certificate. Conflicting-certificate detection (model
/// rules): two different roots both meeting any root-bearing
/// certificate threshold conflict, and a root meeting
/// Fast-Finalization or Finalization while the Skip threshold is
/// met for the slot conflicts. A met threshold is arithmetic over
/// the input list — not a BLS certificate, not finality.
pub fn account_certificate_observations(
    stakes: &[StakeEntry],
    slot: u64,
    votes: &[ObservedAlpenglowVote],
) -> ObserveResult<CertificateObservationReport> {
    let stake_map = validate_stakes(stakes)?;
    if votes.len() > MAX_OBSERVED_VOTES {
        return Err(VoteObserveError::TooManyObservations {
            count: votes.len(),
            max: MAX_OBSERVED_VOTES,
        });
    }
    let total = total_stake(&stake_map);
    let mut seen: BTreeSet<(ValidatorId, ObservedAlpenglowVoteKind, Option<Hash32>)> =
        BTreeSet::new();
    let mut duplicate_votes_ignored = 0usize;
    let mut unknown_validator_votes_excluded = 0usize;
    let mut wrong_slot_votes_excluded = 0usize;
    let mut invalid_shape_votes_excluded = 0usize;
    // root -> (notarize set, notar-union set, finalize set)
    type RootVoteSets = (
        BTreeSet<ValidatorId>,
        BTreeSet<ValidatorId>,
        BTreeSet<ValidatorId>,
    );
    let mut per_root: BTreeMap<Hash32, RootVoteSets> = BTreeMap::new();
    let mut skip_union: BTreeSet<ValidatorId> = BTreeSet::new();
    let mut votes_by_validator: BTreeMap<ValidatorId, Vec<ObservedAlpenglowVote>> = BTreeMap::new();
    for vote in votes {
        if vote.slot != slot {
            wrong_slot_votes_excluded += 1;
            continue;
        }
        if !vote.shape_is_valid() {
            invalid_shape_votes_excluded += 1;
            continue;
        }
        if !stake_map.contains_key(&vote.validator) {
            unknown_validator_votes_excluded += 1;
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
        match (vote.kind, vote.root) {
            (ObservedAlpenglowVoteKind::Notarize, Some(root)) => {
                let entry = per_root.entry(root).or_default();
                entry.0.insert(vote.validator);
                entry.1.insert(vote.validator);
            }
            (ObservedAlpenglowVoteKind::NotarizeFallback, Some(root)) => {
                per_root.entry(root).or_default().1.insert(vote.validator);
            }
            (ObservedAlpenglowVoteKind::Finalize, Some(root)) => {
                per_root.entry(root).or_default().2.insert(vote.validator);
            }
            (ObservedAlpenglowVoteKind::Skip, None)
            | (ObservedAlpenglowVoteKind::SkipFallback, None) => {
                skip_union.insert(vote.validator);
            }
            _ => {}
        }
    }
    let stake_of_set = |set: &BTreeSet<ValidatorId>| -> u128 {
        set.iter()
            .map(|v| stake_map.get(v).copied().unwrap_or(0))
            .sum()
    };
    let skip_union_stake = stake_of_set(&skip_union);
    let skip_threshold_met = meets_percent(
        skip_union_stake,
        total,
        ObservedCertificateKind::Skip.threshold_percent(),
    );

    let mut roots = Vec::with_capacity(per_root.len());
    // Met certificates grouped by root, aligned with `roots`.
    // Conflict pairs are counted from these counts, never
    // enumerated.
    let mut met_by_root: Vec<Vec<(ObservedCertificateKind, u128)>> =
        Vec::with_capacity(per_root.len());
    for (root, (notarize, notar_union, finalize)) in &per_root {
        let notarize_stake = stake_of_set(notarize);
        let notar_fallback_union_stake = stake_of_set(notar_union);
        let finalize_stake = stake_of_set(finalize);
        let mut certificates_met = Vec::new();
        let mut met_here: Vec<(ObservedCertificateKind, u128)> = Vec::new();
        let mut check = |kind: ObservedCertificateKind, stake: u128| {
            if meets_percent(stake, total, kind.threshold_percent()) {
                certificates_met.push(kind);
                met_here.push((kind, stake));
            }
        };
        let notarization_met = meets_percent(
            notarize_stake,
            total,
            ObservedCertificateKind::Notarization.threshold_percent(),
        );
        check(ObservedCertificateKind::Notarization, notarize_stake);
        // Alignment: a Finalization certificate is only
        // listed when Notarization is also met for this root;
        // finalize stake alone never reads as a met certificate.
        if notarization_met {
            check(ObservedCertificateKind::Finalization, finalize_stake);
        }
        check(ObservedCertificateKind::FastFinalization, notarize_stake);
        check(
            ObservedCertificateKind::NotarFallback,
            notar_fallback_union_stake,
        );
        let outcome = if certificates_met.contains(&ObservedCertificateKind::FastFinalization) {
            ObservedRootOutcome::FastThresholdObserved
        } else if certificates_met.contains(&ObservedCertificateKind::Notarization)
            && certificates_met.contains(&ObservedCertificateKind::Finalization)
        {
            ObservedRootOutcome::SlowThresholdObserved
        } else {
            ObservedRootOutcome::Undecided
        };
        met_by_root.push(met_here);
        roots.push(RootCertificateAccounting {
            root: *root,
            notarize_stake,
            notar_fallback_union_stake,
            finalize_stake,
            certificates_met,
            outcome,
            label: CERTIFICATE_OBSERVATION_LABEL,
            stake_needed_for_fast: stake_needed_for_percent(
                notarize_stake,
                total,
                FAST_FINALIZATION_THRESHOLD_PERCENT,
            ),
            stake_needed_for_notarization: stake_needed_for_percent(
                notarize_stake,
                total,
                CERTIFICATE_THRESHOLD_PERCENT,
            ),
        });
    }

    // Audit exact conflicting-pair count by counting,
    // bounded sample by construction. Root-vs-root pairs are all
    // pairs of met certificates on different roots:
    // (M^2 - sum(c_i^2)) / 2 for M met root certificates with
    // c_i per root. Finality-vs-skip pairs are the met
    // Fast/Finalization certificates when Skip is met. Neither
    // count enumerates pairs, so thousands of met roots cost
    // O(roots), not O(met^2) time or records.
    let met_total: u64 = met_by_root.iter().map(|m| m.len() as u64).sum();
    let same_root_pairs: u64 = met_by_root
        .iter()
        .map(|m| (m.len() as u64) * (m.len() as u64))
        .sum();
    let root_vs_root_total = (met_total * met_total - same_root_pairs) / 2;
    let finality_met: u64 = met_by_root
        .iter()
        .flat_map(|m| m.iter())
        .filter(|(kind, _)| {
            matches!(
                kind,
                ObservedCertificateKind::FastFinalization | ObservedCertificateKind::Finalization
            )
        })
        .count() as u64;
    let skip_conflict_total = if skip_threshold_met { finality_met } else { 0 };
    let conflicting_certificates_total = root_vs_root_total + skip_conflict_total;

    // Bounded sample. Skip conflicts first (linear scan, stops at
    // the cap), then root-vs-root pairs over met-bearing roots
    // only: every visited root pair yields at least one record,
    // so the scan stops within O(cap + roots) iterations.
    let mut conflicting_certificates: Vec<ConflictingCertificates> = Vec::new();
    if skip_threshold_met {
        'skip_sample: for (root, met_here) in roots.iter().zip(&met_by_root) {
            for (kind, stake) in met_here {
                if matches!(
                    kind,
                    ObservedCertificateKind::FastFinalization
                        | ObservedCertificateKind::Finalization
                ) {
                    if conflicting_certificates.len() >= MAX_CONFLICTING_CERTIFICATE_SAMPLE {
                        break 'skip_sample;
                    }
                    conflicting_certificates.push(ConflictingCertificates {
                        kind_a: ObservedCertificateKind::Skip,
                        root_a: None,
                        kind_b: *kind,
                        root_b: Some(root.root),
                        minimum_overlap_stake: skip_union_stake
                            .saturating_add(*stake)
                            .saturating_sub(total),
                    });
                }
            }
        }
    }
    let met_roots: Vec<usize> = met_by_root
        .iter()
        .enumerate()
        .filter(|(_, m)| !m.is_empty())
        .map(|(i, _)| i)
        .collect();
    'root_sample: for (pos_a, &idx_a) in met_roots.iter().enumerate() {
        for &idx_b in met_roots.iter().skip(pos_a + 1) {
            for (kind_a, stake_a) in &met_by_root[idx_a] {
                for (kind_b, stake_b) in &met_by_root[idx_b] {
                    if conflicting_certificates.len() >= MAX_CONFLICTING_CERTIFICATE_SAMPLE {
                        break 'root_sample;
                    }
                    conflicting_certificates.push(ConflictingCertificates {
                        kind_a: *kind_a,
                        root_a: Some(roots[idx_a].root),
                        kind_b: *kind_b,
                        root_b: Some(roots[idx_b].root),
                        minimum_overlap_stake: stake_a
                            .saturating_add(*stake_b)
                            .saturating_sub(total),
                    });
                }
            }
        }
    }
    let conflicting_certificates_truncated =
        conflicting_certificates_total > conflicting_certificates.len() as u64;

    // Audit a root whose met threshold conflicts with
    // another met certificate reports the conflict in its own
    // outcome, inseparably from the verdict.
    for (root, met_here) in roots.iter_mut().zip(&met_by_root) {
        let root_vs_root = met_roots.len() >= 2 && !met_here.is_empty();
        let finality_vs_skip = skip_threshold_met
            && met_here.iter().any(|(kind, _)| {
                matches!(
                    kind,
                    ObservedCertificateKind::FastFinalization
                        | ObservedCertificateKind::Finalization
                )
            });
        if root_vs_root || finality_vs_skip {
            root.outcome = ObservedRootOutcome::ConflictingThresholdsObserved;
        }
    }

    // Conflicting-validator detection under the shared
    // tally-conflict rule (`vote_set_conflicts`): distinct roots,
    // root + skip-family, or two distinct round-2 kinds. This
    // accounting layer still tallies and flags; the decision
    // layer excludes such validators entirely.
    let mut conflicting_validators = Vec::new();
    for (validator, own) in &votes_by_validator {
        if vote_set_conflicts(own) {
            conflicting_validators.push(*validator);
        }
    }

    Ok(CertificateObservationReport {
        slot,
        total_stake: total,
        roots,
        skip_union_stake,
        skip_threshold_met,
        stake_needed_for_skip: stake_needed_for_percent(
            skip_union_stake,
            total,
            CERTIFICATE_THRESHOLD_PERCENT,
        ),
        conflicting_certificates,
        conflicting_certificates_total,
        conflicting_certificates_truncated,
        conflicting_validators,
        duplicate_votes_ignored,
        unknown_validator_votes_excluded,
        wrong_slot_votes_excluded,
        invalid_shape_votes_excluded,
        label: CERTIFICATE_OBSERVATION_LABEL,
    })
}

// ---------------------------------------------------------------------
// Finality lag metrics (observer-side timing only)
// ---------------------------------------------------------------------

/// How a slot was observed to resolve, as labelled by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedResolutionKind {
    Fast,
    Slow,
    Skip,
    Unresolved,
}

/// One slot's observation timeline. All slots are observer-side:
/// when this observer first saw the block, saw a notarization
/// threshold, and saw a deciding threshold. They are not cluster
/// finality timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalityObservation {
    pub slot: u64,
    pub root: Option<Hash32>,
    pub first_seen_slot: Option<u64>,
    pub notarized_observed_slot: Option<u64>,
    pub resolved_observed_slot: Option<u64>,
    pub kind: ObservedResolutionKind,
}

/// Anomalies in finality observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalityObservationAnomaly {
    /// Resolution observed before the slot itself.
    ResolvedBeforeSlot { slot: u64, resolved_at: u64 },
    /// Notarization observed after resolution.
    NotarizedAfterResolved { slot: u64 },
    /// First-seen after resolution.
    FirstSeenAfterResolved { slot: u64 },
    /// Observation slot ahead of the observer's current slot.
    SlotInFuture { slot: u64, current_slot: u64 },
    /// Duplicate `(slot, root)` observation; counted once.
    DuplicateObservation { slot: u64 },
    /// Marked resolved (fast/slow/skip) with no resolution slot, or
    /// unresolved with one.
    ResolutionKindSlotMismatch { slot: u64 },
}

/// Lag statistics over resolved observations. Lags are
/// `resolved_observed_slot - slot` in slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LagStatistics {
    pub count: usize,
    pub min_slots: u64,
    pub median_slots: u64,
    pub p95_slots: u64,
    pub max_slots: u64,
    /// Floored mean lag in slots (exact integer division).
    pub mean_slots: u64,
}

fn lag_statistics(mut lags: Vec<u64>) -> Option<LagStatistics> {
    if lags.is_empty() {
        return None;
    }
    lags.sort_unstable();
    let count = lags.len();
    let sum: u128 = lags.iter().map(|lag| u128::from(*lag)).sum();
    let median = lags.get(count / 2).copied().unwrap_or(0);
    // Nearest-rank p95: index ceil(0.95 * count) - 1.
    let p95_index = (95 * count).div_ceil(100).saturating_sub(1).min(count - 1);
    Some(LagStatistics {
        count,
        min_slots: lags.first().copied().unwrap_or(0),
        median_slots: median,
        p95_slots: lags.get(p95_index).copied().unwrap_or(0),
        max_slots: lags.last().copied().unwrap_or(0),
        mean_slots: u64::try_from(sum / count as u128).unwrap_or(u64::MAX),
    })
}

/// Finality lag metrics report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalityLagReport {
    pub observations: usize,
    pub fast_count: usize,
    pub slow_count: usize,
    pub skip_count: usize,
    pub unresolved_count: usize,
    /// Lag stats over fast+slow resolutions.
    pub finality_lag: Option<LagStatistics>,
    pub fast_lag: Option<LagStatistics>,
    pub slow_lag: Option<LagStatistics>,
    pub skip_lag: Option<LagStatistics>,
    /// Notarized-to-resolved lag over observations carrying both.
    pub notarized_to_resolved_lag: Option<LagStatistics>,
    /// Age of the oldest unresolved observation at `current_slot`.
    pub oldest_unresolved_age_slots: Option<u64>,
    pub anomalies: Vec<FinalityObservationAnomaly>,
    pub label: &'static str,
}

/// Computes observer-side finality lag metrics. Anomalous
/// observations are flagged and excluded from the affected
/// statistics rather than silently averaged in.
pub fn finality_lag_metrics(
    observations: &[FinalityObservation],
    current_slot: u64,
) -> ObserveResult<FinalityLagReport> {
    if observations.len() > MAX_FINALITY_OBSERVATIONS {
        return Err(VoteObserveError::TooManyObservations {
            count: observations.len(),
            max: MAX_FINALITY_OBSERVATIONS,
        });
    }
    let mut anomalies = Vec::new();
    let mut seen: BTreeSet<(u64, Option<Hash32>)> = BTreeSet::new();
    let mut fast_count = 0usize;
    let mut slow_count = 0usize;
    let mut skip_count = 0usize;
    let mut unresolved_count = 0usize;
    let mut fast_lags = Vec::new();
    let mut slow_lags = Vec::new();
    let mut skip_lags = Vec::new();
    let mut notarized_lags = Vec::new();
    let mut oldest_unresolved_age: Option<u64> = None;
    let mut counted = 0usize;
    for observation in observations {
        if !seen.insert((observation.slot, observation.root)) {
            anomalies.push(FinalityObservationAnomaly::DuplicateObservation {
                slot: observation.slot,
            });
            continue;
        }
        counted += 1;
        if observation.slot > current_slot {
            anomalies.push(FinalityObservationAnomaly::SlotInFuture {
                slot: observation.slot,
                current_slot,
            });
        }
        let resolved = observation.resolved_observed_slot;
        let kind_resolved = observation.kind != ObservedResolutionKind::Unresolved;
        if kind_resolved != resolved.is_some() {
            anomalies.push(FinalityObservationAnomaly::ResolutionKindSlotMismatch {
                slot: observation.slot,
            });
        }
        match observation.kind {
            ObservedResolutionKind::Fast => fast_count += 1,
            ObservedResolutionKind::Slow => slow_count += 1,
            ObservedResolutionKind::Skip => skip_count += 1,
            ObservedResolutionKind::Unresolved => {
                unresolved_count += 1;
                if observation.slot <= current_slot {
                    let age = current_slot - observation.slot;
                    oldest_unresolved_age = Some(match oldest_unresolved_age {
                        Some(oldest) => oldest.max(age),
                        None => age,
                    });
                }
            }
        }
        let Some(resolved_at) = resolved else {
            continue;
        };
        if resolved_at < observation.slot {
            anomalies.push(FinalityObservationAnomaly::ResolvedBeforeSlot {
                slot: observation.slot,
                resolved_at,
            });
            continue;
        }
        if let Some(first_seen) = observation.first_seen_slot
            && first_seen > resolved_at
        {
            anomalies.push(FinalityObservationAnomaly::FirstSeenAfterResolved {
                slot: observation.slot,
            });
        }
        let lag = resolved_at - observation.slot;
        match observation.kind {
            ObservedResolutionKind::Fast => fast_lags.push(lag),
            ObservedResolutionKind::Slow => slow_lags.push(lag),
            ObservedResolutionKind::Skip => skip_lags.push(lag),
            ObservedResolutionKind::Unresolved => {}
        }
        if let Some(notarized_at) = observation.notarized_observed_slot {
            if notarized_at > resolved_at {
                anomalies.push(FinalityObservationAnomaly::NotarizedAfterResolved {
                    slot: observation.slot,
                });
            } else {
                notarized_lags.push(resolved_at - notarized_at);
            }
        }
    }
    let mut finality_lags = fast_lags.clone();
    finality_lags.extend_from_slice(&slow_lags);
    Ok(FinalityLagReport {
        observations: counted,
        fast_count,
        slow_count,
        skip_count,
        unresolved_count,
        finality_lag: lag_statistics(finality_lags),
        fast_lag: lag_statistics(fast_lags),
        slow_lag: lag_statistics(slow_lags),
        skip_lag: lag_statistics(skip_lags),
        notarized_to_resolved_lag: lag_statistics(notarized_lags),
        oldest_unresolved_age_slots: oldest_unresolved_age,
        anomalies,
        label: OBSERVER_LABEL,
    })
}

// ---------------------------------------------------------------------
// Equivocation evidence records (unauthenticated observations)
// ---------------------------------------------------------------------

/// Authentication status of an evidence record. This module never
/// verifies signatures or BLS proofs, so records are always
/// unauthenticated observations — never slashing evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationStatus {
    UnauthenticatedObservation,
}

/// Where one side of an equivocation record was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceSource {
    VoteInstruction,
    AlpenglowVoteObservation,
}

/// One side of an equivocation evidence record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteEvidenceRef {
    pub source: EvidenceSource,
    /// Alpenglow kind when observed as such; `None` for tower votes.
    pub alpenglow_kind: Option<ObservedAlpenglowVoteKind>,
    pub root: Option<Hash32>,
    pub observed_at_slot: Option<u64>,
}

/// A structured equivocation evidence record over observed votes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationEvidence {
    pub validator: ValidatorId,
    pub slot: u64,
    pub conflict: ObservedVoteConflictKind,
    pub first: VoteEvidenceRef,
    pub second: VoteEvidenceRef,
    /// Caller's stake weight for the validator, when supplied.
    pub stake: Option<u64>,
    pub authentication: AuthenticationStatus,
    pub label: &'static str,
}

/// Bounded equivocation-evidence result: a capped
/// sample of records plus the exact total, counted
/// combinatorially without enumerating vote pairs. Records are
/// unauthenticated observations; see [`EquivocationEvidence`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationEvidenceReport {
    /// At most [`MAX_EQUIVOCATION_EVIDENCE_RECORDS`] records,
    /// sorted deterministically.
    pub records: Vec<EquivocationEvidence>,
    /// Exact number of deduplicated evidence records the input
    /// contains, including any omitted from the sample.
    pub total_records: u64,
    /// True when `records` omits evidence.
    pub truncated: bool,
    pub label: &'static str,
}

fn finish_evidence_report(
    mut records: Vec<EquivocationEvidence>,
    total_records: u64,
) -> EquivocationEvidenceReport {
    records.sort_by(|a, b| {
        a.validator
            .cmp(&b.validator)
            .then_with(|| a.slot.cmp(&b.slot))
            .then_with(|| a.first.root.cmp(&b.first.root))
            .then_with(|| a.second.root.cmp(&b.second.root))
    });
    let truncated = total_records > records.len() as u64;
    EquivocationEvidenceReport {
        records,
        total_records,
        truncated,
        label: OBSERVER_LABEL,
    }
}

fn stake_lookup(stakes: &[StakeEntry]) -> ObserveResult<BTreeMap<ValidatorId, u64>> {
    // No silent truncation/overwrite.
    if stakes.len() > MAX_STAKE_ENTRIES {
        return Err(VoteObserveError::InvalidStakeList(
            "stake list exceeds bound",
        ));
    }
    let mut map = BTreeMap::new();
    for entry in stakes {
        if map.insert(entry.validator, entry.stake).is_some() {
            return Err(VoteObserveError::InvalidStakeList(
                "duplicate validator in stake list",
            ));
        }
    }
    Ok(map)
}

/// Detects equivocation evidence in observed Alpenglow votes,
/// across all slots in the input, with an exact total and a
/// bounded sample. Records are deduplicated per
/// (validator, slot, conflict, root pair); fallback transitions
/// are not evidence (see [`observed_vote_conflict`]).
///
/// Complexity: O(votes log votes + sample cap). The exact total
/// is counted per (validator, slot) group as C(distinct roots, 2)
/// conflicting-root records plus one root-vs-skip record per
/// distinct non-fallback root when a non-fallback skip exists —
/// pair enumeration over thousands of roots from one validator
/// previously produced O(n^2) records from a bounded input.
/// Sample records use each root's first observed vote, matching
/// the first conflicting pair for that root pair.
pub fn detect_alpenglow_equivocation_evidence_bounded(
    votes: &[ObservedAlpenglowVote],
    stakes: &[StakeEntry],
) -> ObserveResult<EquivocationEvidenceReport> {
    if votes.len() > MAX_OBSERVED_VOTES {
        return Err(VoteObserveError::TooManyObservations {
            count: votes.len(),
            max: MAX_OBSERVED_VOTES,
        });
    }
    let stake_map = stake_lookup(stakes)?;
    // Group representatives: first vote per root, first
    // non-fallback vote per root, first non-fallback skip.
    #[derive(Default)]
    struct Group {
        first_by_root: BTreeMap<Hash32, (usize, ObservedAlpenglowVote)>,
        first_nonfallback_by_root: BTreeMap<Hash32, (usize, ObservedAlpenglowVote)>,
        first_nonfallback_skip: Option<(usize, ObservedAlpenglowVote)>,
    }
    let mut groups: BTreeMap<(ValidatorId, u64), Group> = BTreeMap::new();
    for (index, vote) in votes.iter().enumerate() {
        if !vote.shape_is_valid() {
            continue;
        }
        let group = groups.entry((vote.validator, vote.slot)).or_default();
        match vote.root {
            Some(root) => {
                group.first_by_root.entry(root).or_insert((index, *vote));
                if !vote.kind.is_fallback() {
                    group
                        .first_nonfallback_by_root
                        .entry(root)
                        .or_insert((index, *vote));
                }
            }
            None => {
                if !vote.kind.is_fallback() && group.first_nonfallback_skip.is_none() {
                    group.first_nonfallback_skip = Some((index, *vote));
                }
            }
        }
    }
    let evidence_ref = |vote: &ObservedAlpenglowVote| VoteEvidenceRef {
        source: EvidenceSource::AlpenglowVoteObservation,
        alpenglow_kind: Some(vote.kind),
        root: vote.root,
        observed_at_slot: vote.observed_at_slot,
    };
    let mut total_records: u64 = 0;
    let mut records: Vec<EquivocationEvidence> = Vec::new();
    for ((validator, slot), group) in &groups {
        let distinct_roots = group.first_by_root.len() as u64;
        total_records += distinct_roots * distinct_roots.saturating_sub(1) / 2;
        if group.first_nonfallback_skip.is_some() {
            total_records += group.first_nonfallback_by_root.len() as u64;
        }
        if records.len() >= MAX_EQUIVOCATION_EVIDENCE_RECORDS {
            continue;
        }
        // Root-vs-skip records first: linear in distinct roots.
        if let Some((skip_index, skip_vote)) = group.first_nonfallback_skip {
            for (root_index, root_vote) in group.first_nonfallback_by_root.values() {
                if records.len() >= MAX_EQUIVOCATION_EVIDENCE_RECORDS {
                    break;
                }
                let (first, second) = if root_index < &skip_index {
                    (root_vote, &skip_vote)
                } else {
                    (&skip_vote, root_vote)
                };
                records.push(EquivocationEvidence {
                    validator: *validator,
                    slot: *slot,
                    conflict: ObservedVoteConflictKind::RootVoteAndSkipSameSlot,
                    first: evidence_ref(first),
                    second: evidence_ref(second),
                    stake: stake_map.get(validator).copied(),
                    authentication: AuthenticationStatus::UnauthenticatedObservation,
                    label: OBSERVER_LABEL,
                });
            }
        }
        // Conflicting-root pairs over representatives in first-
        // occurrence order; every visited pair yields a record,
        // so the scan stops within O(cap) pairs once capped.
        let mut representatives: Vec<&(usize, ObservedAlpenglowVote)> =
            group.first_by_root.values().collect();
        representatives.sort_by_key(|(index, _)| *index);
        'pairs: for (pos_a, (_, a)) in representatives.iter().enumerate() {
            for (_, b) in representatives.iter().skip(pos_a + 1) {
                if records.len() >= MAX_EQUIVOCATION_EVIDENCE_RECORDS {
                    break 'pairs;
                }
                records.push(EquivocationEvidence {
                    validator: *validator,
                    slot: *slot,
                    conflict: ObservedVoteConflictKind::ConflictingRoots,
                    first: evidence_ref(a),
                    second: evidence_ref(b),
                    stake: stake_map.get(validator).copied(),
                    authentication: AuthenticationStatus::UnauthenticatedObservation,
                    label: OBSERVER_LABEL,
                });
            }
        }
    }
    Ok(finish_evidence_report(records, total_records))
}

/// Bounded-sample form of
/// [`detect_alpenglow_equivocation_evidence_bounded`]: at most
/// [`MAX_EQUIVOCATION_EVIDENCE_RECORDS`] records. Callers who
/// need to know whether evidence was omitted must use the
/// bounded form and read `total_records`/`truncated`.
pub fn detect_alpenglow_equivocation_evidence(
    votes: &[ObservedAlpenglowVote],
    stakes: &[StakeEntry],
) -> ObserveResult<Vec<EquivocationEvidence>> {
    Ok(detect_alpenglow_equivocation_evidence_bounded(votes, stakes)?.records)
}

/// One observed tower vote, e.g. extracted from a parsed vote
/// instruction plus its vote account / authority identity as
/// labelled by the caller. Unauthenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TowerVoteObservation {
    pub validator: ValidatorId,
    /// Last voted slot in the observed instruction.
    pub slot: u64,
    /// Bank hash carried by the instruction.
    pub hash: Hash32,
    /// Block id when the instruction carried one (`TowerSync`).
    pub block_id: Option<Hash32>,
    pub observed_at_slot: Option<u64>,
}

/// Detects tower equivocation evidence with an exact total and
/// a bounded sample: the same validator observed
/// voting the same slot with two different bank hashes, or two
/// different block ids under one hash. Exact duplicates are not
/// evidence. Records are unauthenticated observations.
///
/// Complexity: O(observations log observations + sample cap).
/// Per (validator, slot) the exact total is C(distinct hashes, 2)
/// plus one record per hash carrying two distinct block ids —
/// never O(n^2) pair enumeration or records.
pub fn detect_tower_equivocation_evidence_bounded(
    observations: &[TowerVoteObservation],
    stakes: &[StakeEntry],
) -> ObserveResult<EquivocationEvidenceReport> {
    if observations.len() > MAX_OBSERVED_VOTES {
        return Err(VoteObserveError::TooManyObservations {
            count: observations.len(),
            max: MAX_OBSERVED_VOTES,
        });
    }
    let stake_map = stake_lookup(stakes)?;
    #[derive(Default)]
    struct Group {
        first_by_hash: BTreeMap<Hash32, (usize, TowerVoteObservation)>,
        // First two observations with distinct block ids, per hash.
        block_id_pair_by_hash: BTreeMap<Hash32, Vec<(usize, TowerVoteObservation)>>,
    }
    let mut groups: BTreeMap<(ValidatorId, u64), Group> = BTreeMap::new();
    for (index, observation) in observations.iter().enumerate() {
        let group = groups
            .entry((observation.validator, observation.slot))
            .or_default();
        group
            .first_by_hash
            .entry(observation.hash)
            .or_insert((index, *observation));
        if observation.block_id.is_some() {
            let pair = group
                .block_id_pair_by_hash
                .entry(observation.hash)
                .or_default();
            if pair.len() < 2
                && pair
                    .iter()
                    .all(|(_, seen)| seen.block_id != observation.block_id)
            {
                pair.push((index, *observation));
            }
        }
    }
    let evidence_ref = |observation: &TowerVoteObservation| VoteEvidenceRef {
        source: EvidenceSource::VoteInstruction,
        alpenglow_kind: None,
        root: Some(observation.block_id.unwrap_or(observation.hash)),
        observed_at_slot: observation.observed_at_slot,
    };
    let mut total_records: u64 = 0;
    let mut records: Vec<EquivocationEvidence> = Vec::new();
    for ((validator, slot), group) in &groups {
        let distinct_hashes = group.first_by_hash.len() as u64;
        total_records += distinct_hashes * distinct_hashes.saturating_sub(1) / 2;
        total_records += group
            .block_id_pair_by_hash
            .values()
            .filter(|pair| pair.len() == 2)
            .count() as u64;
        if records.len() >= MAX_EQUIVOCATION_EVIDENCE_RECORDS {
            continue;
        }
        // Same-hash block-id conflicts first: linear in hashes.
        for pair in group.block_id_pair_by_hash.values() {
            if pair.len() != 2 || records.len() >= MAX_EQUIVOCATION_EVIDENCE_RECORDS {
                continue;
            }
            records.push(EquivocationEvidence {
                validator: *validator,
                slot: *slot,
                conflict: ObservedVoteConflictKind::ConflictingRoots,
                first: evidence_ref(&pair[0].1),
                second: evidence_ref(&pair[1].1),
                stake: stake_map.get(validator).copied(),
                authentication: AuthenticationStatus::UnauthenticatedObservation,
                label: OBSERVER_LABEL,
            });
        }
        let mut representatives: Vec<&(usize, TowerVoteObservation)> =
            group.first_by_hash.values().collect();
        representatives.sort_by_key(|(index, _)| *index);
        'pairs: for (pos_a, (_, a)) in representatives.iter().enumerate() {
            for (_, b) in representatives.iter().skip(pos_a + 1) {
                if records.len() >= MAX_EQUIVOCATION_EVIDENCE_RECORDS {
                    break 'pairs;
                }
                records.push(EquivocationEvidence {
                    validator: *validator,
                    slot: *slot,
                    conflict: ObservedVoteConflictKind::ConflictingRoots,
                    first: evidence_ref(a),
                    second: evidence_ref(b),
                    stake: stake_map.get(validator).copied(),
                    authentication: AuthenticationStatus::UnauthenticatedObservation,
                    label: OBSERVER_LABEL,
                });
            }
        }
    }
    Ok(finish_evidence_report(records, total_records))
}

/// Bounded-sample form of
/// [`detect_tower_equivocation_evidence_bounded`]: at most
/// [`MAX_EQUIVOCATION_EVIDENCE_RECORDS`] records. Callers who
/// need to know whether evidence was omitted must use the
/// bounded form and read `total_records`/`truncated`.
pub fn detect_tower_equivocation_evidence(
    observations: &[TowerVoteObservation],
    stakes: &[StakeEntry],
) -> ObserveResult<Vec<EquivocationEvidence>> {
    Ok(detect_tower_equivocation_evidence_bounded(observations, stakes)?.records)
}

// ---------------------------------------------------------------------
// Validator decision observation over authenticated-shaped inputs
// ---------------------------------------------------------------------
//
// "Authenticated-shaped" means an input carries the fields an
// authenticated input would carry (identity, slot, root, kind, and a
// non-zero digest identifying proof bytes held by the caller) plus an
// explicit caller assertion that the caller verified the proof. This
// module verifies **no** signature and **no** BLS proof: a
// caller-asserted input is trusted exactly as far as that assertion,
// and every report says so. Inputs that are merely proof-present, or
// missing a proof digest, are excluded fail-closed; they never count
// toward a decision. Decisions below are observe-only model
// decisions: they cast no vote, sign nothing, send nothing, and are
// not canonical TowerBFT/Alpenglow/Votor fork choice or finality.
//
// Missing versus canonical Tower/Alpenglow/Votor (each item is a
// blocker for any canonical claim, not waivable by relabelling):
// see [`CONSENSUS_DECISION_BLOCKERS`].

/// Label attached to every decision-observation report below.
pub const DECISION_OBSERVATION_LABEL: &str = "validator decision observation only: \
    authenticated-shaped inputs are caller-asserted, no signature or BLS proof \
    verified here, no vote cast or signed, not canonical Tower/Alpenglow/Votor \
    fork choice or finality";

/// Exact blockers between this decision layer and canonical
/// TowerBFT / Alpenglow / Votor behaviour.
pub const CONSENSUS_DECISION_BLOCKERS: &[&str] = &[
    "BLS: no established BLS12-381 aggregate-verification library in tree; \
     certificates cannot be verified here and hand-rolling BLS would break \
     no-custom-crypto (see BLS_GATE_CRITERIA).",
    "Authentication source: inputs are authenticated-shaped and \
     caller-asserted only; no vote/block signature, authorized-voter \
     window, or vote-account ownership is verified here.",
    "Tower switch proof: canonical switch-proof verification and the \
     canonical switch-threshold stake accounting over vote accounts are \
     not implemented; the switch threshold here is a caller-supplied \
     model parameter, never a protocol constant.",
    "Stake derivation: epoch snapshot selection, warmup/cooldown \
     effective stake, delegation activation, and vote credits/rewards \
     are absent; stake weights are caller-supplied.",
    "Alpenglow/Votor timing: timeouts, safe-to-notar and safe-to-skip \
     conditions, parent-ready/block-time rules, vote pooling, and \
     certificate gossip/pool semantics are not implemented; fallback \
     transitions are classified, their preconditions are not checked.",
    "Data availability: Rotor/shred dissemination and block-data \
     availability are not observed here, so a notarized-shaped root is \
     not evidence the block data is available.",
    "Leader schedule derivation: schedules are compared, never derived; \
     canonical stake ordering, epoch stake snapshot, and ChaCha stream \
     layout are not proven here.",
    "Fork choice: canonical Alpenglow parent selection and historical \
     Tower heaviest-subtree-plus-lockout fork choice are not \
     implemented; ranking here is a labelled model with conservative \
     equivocator exclusion.",
    "Differential evidence: no pinned Agave reference vectors for vote, \
     certificate, tower, or schedule wire grammar have been \
     differentially tested, and no private multi-machine cluster \
     following canonical rules exists.",
];

/// Bound on windows in one observed leader schedule. A canonical
/// epoch has 432,000 slots in 4-slot windows (108,000 windows);
/// this bound admits merged-run representations with headroom while
/// keeping comparison work linear in a bounded input.
pub const MAX_LEADER_SCHEDULE_WINDOWS: usize = 262_144;
/// Bound on candidate-ancestor entries in one lockout decision.
pub const MAX_CANDIDATE_ANCESTORS: usize = 4_096;
/// Bound on aggregate-signature bytes in one BLS certificate shape.
/// A shape bound only; it asserts nothing about canonical encoding.
pub const MAX_BLS_AGGREGATE_SIGNATURE_BYTES: usize = 512;
/// Bound on signer-bitmap bytes in one BLS certificate shape.
pub const MAX_BLS_SIGNER_BITMAP_BYTES: usize = 1_024;

/// Authentication shape of one input. Only
/// [`AuthShapeStatus::CallerAssertedVerified`] with a non-zero proof
/// digest is decision-eligible, and that eligibility rests entirely
/// on the caller's assertion: this module verified nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthShapeStatus {
    /// No proof accompanies the input.
    MissingProof,
    /// Proof bytes exist somewhere, but nobody asserts verification.
    ProofPresentUnverified,
    /// Caller asserts it verified the proof identified by the
    /// accompanying digest. Not verified by this module.
    CallerAssertedVerified,
}

fn auth_shape_eligible(status: AuthShapeStatus, proof_digest: Option<Hash32>) -> bool {
    status == AuthShapeStatus::CallerAssertedVerified
        && proof_digest.is_some_and(|digest| digest != [0u8; 32])
}

/// One Alpenglow-shaped vote with its authentication shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedShapedVote {
    pub vote: ObservedAlpenglowVote,
    pub auth: AuthShapeStatus,
    /// Digest identifying proof bytes held by the caller. The proof
    /// itself is never passed to, or checked by, this module.
    pub proof_digest: Option<Hash32>,
}

impl AuthenticatedShapedVote {
    /// Decision-eligible shape: valid vote shape, caller-asserted
    /// verification, non-zero proof digest.
    pub fn is_decision_eligible(&self) -> bool {
        self.vote.shape_is_valid() && auth_shape_eligible(self.auth, self.proof_digest)
    }
}

/// One block proposal with its authentication shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedShapedBlock {
    pub root: Hash32,
    pub slot: u64,
    pub parent_root: Option<Hash32>,
    pub claimed_leader: ValidatorId,
    pub auth: AuthShapeStatus,
    pub proof_digest: Option<Hash32>,
}

impl AuthenticatedShapedBlock {
    pub fn is_decision_eligible(&self) -> bool {
        // All-zero root is a sentinel, never a block.
        self.root != [0u8; 32] && auth_shape_eligible(self.auth, self.proof_digest)
    }
}

// ---------------------------------------------------------------------
// BLS gate: honestly blocked on an established library
// ---------------------------------------------------------------------

/// Criteria an established BLS library integration must meet before
/// any certificate can be called verified. Until every criterion is
/// met in tree, [`require_bls_certificate_verification`] always
/// fails closed.
pub const BLS_GATE_CRITERIA: &[&str] = &[
    "established, maintained BLS12-381 library (no hand-rolled pairing, \
     hash-to-curve, or aggregate verification)",
    "subgroup checks on public keys and aggregate signatures",
    "rogue-key defence matching the canonical scheme (proof of \
     possession or the canonical signer-bitmap/rank-map construction)",
    "canonical domain separation and vote/certificate message encoding, \
     pinned to primary source",
    "differential test vectors against a pinned Agave reference, \
     including invalid-signature and wrong-bitmap cases",
    "dependency audit and exact version pinning in the workspace",
];

/// BLS verification gate status. There is deliberately no
/// "verified" variant reachable in this tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlsGateStatus {
    /// No established BLS library is integrated; verification is
    /// blocked and certificate thresholds remain arithmetic only.
    BlockedNoEstablishedLibrary,
}

/// Current BLS gate status: always blocked in this tree.
pub fn bls_gate_status() -> BlsGateStatus {
    BlsGateStatus::BlockedNoEstablishedLibrary
}

/// Shape of one BLS certificate as observed. Carrying these fields
/// proves nothing; see [`require_bls_certificate_verification`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlsCertificateShape {
    pub slot: u64,
    pub root: Option<Hash32>,
    pub kind: ObservedCertificateKind,
    pub signer_count: u32,
    pub signer_bitmap: Vec<u8>,
    pub aggregate_signature: Vec<u8>,
}

/// A verified BLS certificate. Fields are private and no constructor
/// exists in this tree: the only future constructor is an adapter
/// over an established library meeting [`BLS_GATE_CRITERIA`]. A value
/// of this type therefore cannot be forged by callers today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBlsCertificate {
    slot: u64,
    root: Option<Hash32>,
    kind: ObservedCertificateKind,
}

impl VerifiedBlsCertificate {
    pub fn slot(&self) -> u64 {
        self.slot
    }
    pub fn root(&self) -> Option<Hash32> {
        self.root
    }
    pub fn kind(&self) -> ObservedCertificateKind {
        self.kind
    }
}

/// Gate for BLS certificate verification. Shape errors (empty or
/// oversized bitmap/signature, zero signers, root presence not
/// matching the certificate kind) are reported distinctly; a
/// perfectly shaped certificate is still
/// [`VoteObserveError::BlsVerificationBlocked`], because no
/// established BLS library is integrated. This function never
/// returns `Ok` in this tree and must never be bypassed by treating
/// threshold arithmetic as verification.
pub fn require_bls_certificate_verification(
    certificate: &BlsCertificateShape,
) -> ObserveResult<VerifiedBlsCertificate> {
    if certificate.signer_count == 0 {
        return Err(VoteObserveError::InvalidDecisionInput(
            "BLS certificate shape has zero signers",
        ));
    }
    if certificate.signer_bitmap.is_empty()
        || certificate.signer_bitmap.len() > MAX_BLS_SIGNER_BITMAP_BYTES
    {
        return Err(VoteObserveError::InvalidDecisionInput(
            "BLS signer bitmap empty or over bound",
        ));
    }
    if certificate.aggregate_signature.is_empty()
        || certificate.aggregate_signature.len() > MAX_BLS_AGGREGATE_SIGNATURE_BYTES
        || certificate
            .aggregate_signature
            .iter()
            .all(|byte| *byte == 0)
        // Infinity flag (0x40 in the first serialization byte,
        // compressed or uncompressed) is never a real aggregate.
        || certificate.aggregate_signature[0] & 0x40 != 0
    {
        return Err(VoteObserveError::InvalidDecisionInput(
            "BLS aggregate signature empty, all-zero, or over bound",
        ));
    }
    // Shape consistency, identical to the consensus_runtime
    // wrapper so the direct gate is never weaker: the signer
    // bitmap's popcount must be the claimed signer count (bitmap
    // length is already bounded above, so this scan is bounded),
    // and an all-zero root is a sentinel, not a block root.
    let bitmap_signers: u32 = certificate
        .signer_bitmap
        .iter()
        .map(|byte| byte.count_ones())
        .sum();
    if bitmap_signers != certificate.signer_count {
        return Err(VoteObserveError::InvalidDecisionInput(
            "BLS signer_count does not match signer bitmap popcount",
        ));
    }
    if certificate.root == Some([0u8; 32]) {
        return Err(VoteObserveError::InvalidDecisionInput(
            "BLS certificate root is all-zero sentinel",
        ));
    }
    let root_required = !matches!(certificate.kind, ObservedCertificateKind::Skip);
    if root_required != certificate.root.is_some() {
        return Err(VoteObserveError::InvalidDecisionInput(
            "BLS certificate root presence does not match kind",
        ));
    }
    Err(VoteObserveError::BlsVerificationBlocked(
        "no established BLS12-381 library in tree; see BLS_GATE_CRITERIA",
    ))
}

// ---------------------------------------------------------------------
// Leader schedule comparison hardening
// ---------------------------------------------------------------------

/// Provenance of an observed leader schedule, as labelled by the
/// caller. Comparison never upgrades provenance: a simulation
/// schedule that matches an imported one slot-for-slot is still a
/// simulation schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleProvenanceObservation {
    /// Decoded from a canonical source, shape-validated only.
    ImportedCanonicalShape,
    /// Produced by a seeded simulation.
    SimulationSeeded { seed: u64 },
    /// Provenance not stated. Such a schedule must not gate leader
    /// validity in a decision.
    Unknown,
}

/// One leader window as observed. `slot_count` may be a merged run
/// (not only the canonical 4); non-canonical sizes are reported,
/// not silently normalised away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedLeaderWindow {
    pub start_slot: u64,
    pub slot_count: u64,
    pub leader: ValidatorId,
}

/// One epoch leader schedule as observed data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedLeaderSchedule {
    pub epoch: u64,
    pub first_slot: u64,
    pub slots_per_epoch: u64,
    pub provenance: ScheduleProvenanceObservation,
    pub windows: Vec<ObservedLeaderWindow>,
}

/// Structural validation result for one observed schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaderScheduleValidation {
    pub window_count: usize,
    /// Windows whose size is not the canonical 4 slots (a final
    /// partial window of 1..=3 slots when the epoch length is not a
    /// multiple of 4 counts as canonical).
    pub noncanonical_window_count: usize,
    pub distinct_leaders: usize,
    pub label: &'static str,
}

/// Validates one observed schedule's shape: bounded window count,
/// non-zero epoch, no slot-range overflow, windows exactly and
/// contiguously covering `[first_slot, first_slot+slots_per_epoch)`
/// with no gaps, overlaps, zero-size windows, or reordering.
/// Work is linear in the bounded window count; slot counts are
/// never iterated per slot, so a huge `slots_per_epoch` with few
/// windows cannot force per-slot work.
pub fn validate_observed_leader_schedule(
    schedule: &ObservedLeaderSchedule,
) -> ObserveResult<LeaderScheduleValidation> {
    if schedule.slots_per_epoch == 0 {
        return Err(VoteObserveError::InvalidLeaderSchedule(
            "slots_per_epoch is zero",
        ));
    }
    let epoch_end = schedule
        .first_slot
        .checked_add(schedule.slots_per_epoch)
        .ok_or(VoteObserveError::InvalidLeaderSchedule(
            "epoch slot range overflows u64",
        ))?;
    if schedule.windows.is_empty() || schedule.windows.len() > MAX_LEADER_SCHEDULE_WINDOWS {
        return Err(VoteObserveError::InvalidLeaderSchedule(
            "window list empty or over bound",
        ));
    }
    let mut cursor = schedule.first_slot;
    let mut noncanonical_window_count = 0usize;
    let mut leaders: BTreeSet<ValidatorId> = BTreeSet::new();
    for (index, window) in schedule.windows.iter().enumerate() {
        if window.slot_count == 0 {
            return Err(VoteObserveError::InvalidLeaderSchedule(
                "zero-size leader window",
            ));
        }
        if window.start_slot != cursor {
            return Err(VoteObserveError::InvalidLeaderSchedule(
                "leader windows do not contiguously cover the epoch (gap, overlap, or reordering)",
            ));
        }
        let is_last = index + 1 == schedule.windows.len();
        let canonical_size = window.slot_count == 4
            || (is_last && window.slot_count < 4 && !schedule.slots_per_epoch.is_multiple_of(4));
        if !canonical_size {
            noncanonical_window_count += 1;
        }
        leaders.insert(window.leader);
        cursor = window.start_slot.checked_add(window.slot_count).ok_or(
            VoteObserveError::InvalidLeaderSchedule("leader window end overflows u64"),
        )?;
        if cursor > epoch_end {
            return Err(VoteObserveError::InvalidLeaderSchedule(
                "leader windows extend past epoch end",
            ));
        }
    }
    if cursor != epoch_end {
        return Err(VoteObserveError::InvalidLeaderSchedule(
            "leader windows do not cover the full epoch",
        ));
    }
    Ok(LeaderScheduleValidation {
        window_count: schedule.windows.len(),
        noncanonical_window_count,
        distinct_leaders: leaders.len(),
        label: DECISION_OBSERVATION_LABEL,
    })
}

impl ObservedLeaderSchedule {
    /// Leader assigned to `slot`, or `None` outside the epoch.
    /// Assumes the schedule was validated; on an unvalidated
    /// schedule the result is shape-dependent data, not authority.
    pub fn leader_at(&self, slot: u64) -> Option<ValidatorId> {
        let index = self
            .windows
            .partition_point(|window| window.start_slot <= slot)
            .checked_sub(1)?;
        let window = self.windows.get(index)?;
        let end = window.start_slot.checked_add(window.slot_count)?;
        (slot < end).then_some(window.leader)
    }
}

/// First slot where two schedules assign different leaders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleDivergence {
    pub slot: u64,
    pub leader_a: ValidatorId,
    pub leader_b: ValidatorId,
    /// Length of this contiguous divergence run (same leader pair).
    pub run_slots: u64,
}

/// Verdict of a leader-schedule comparison. Precedence:
/// incomparable, then divergent, then provenance mismatch, then
/// non-canonical window shape, then equivalent. Detail fields in
/// [`LeaderScheduleComparison`] always carry the full picture, so a
/// divergent comparison still reports a provenance mismatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaderScheduleComparisonVerdict {
    Equivalent,
    EquivalentAssignmentNoncanonicalShape,
    EquivalentAssignmentProvenanceMismatch,
    Divergent,
    Incomparable,
}

/// Hardened comparison of two observed leader schedules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderScheduleComparison {
    pub verdict: LeaderScheduleComparisonVerdict,
    pub epoch_a: u64,
    pub epoch_b: u64,
    pub provenance_a: ScheduleProvenanceObservation,
    pub provenance_b: ScheduleProvenanceObservation,
    pub provenance_matches: bool,
    /// Why the schedules cannot be compared slot-for-slot, when
    /// `verdict` is `Incomparable`.
    pub incomparable_reason: Option<&'static str>,
    pub matching_slots: u64,
    pub mismatched_slots: u64,
    /// Contiguous mismatched runs with a constant leader pair.
    pub divergence_runs: u64,
    pub first_divergence: Option<ScheduleDivergence>,
    pub noncanonical_windows_a: usize,
    pub noncanonical_windows_b: usize,
    pub label: &'static str,
}

/// Compares two observed leader schedules slot-for-slot by an
/// interval sweep over windows: O(windows_a + windows_b), never
/// per-slot, so adversarial slot counts cannot force unbounded
/// work. Both schedules are shape-validated first; an invalid
/// schedule is an error, never a comparison. Different window
/// splits with the same per-slot leaders compare as equivalent
/// assignment (with non-canonical shape reported). Epoch, first
/// slot, or epoch length disagreement is `Incomparable`, not a
/// divergence count. Provenance is compared exactly: imported vs
/// simulation, or two simulations with different seeds, never
/// compare as cleanly equivalent.
pub fn compare_observed_leader_schedules(
    a: &ObservedLeaderSchedule,
    b: &ObservedLeaderSchedule,
) -> ObserveResult<LeaderScheduleComparison> {
    let validation_a = validate_observed_leader_schedule(a)?;
    let validation_b = validate_observed_leader_schedule(b)?;
    let provenance_matches = a.provenance == b.provenance;
    let base = LeaderScheduleComparison {
        verdict: LeaderScheduleComparisonVerdict::Incomparable,
        epoch_a: a.epoch,
        epoch_b: b.epoch,
        provenance_a: a.provenance,
        provenance_b: b.provenance,
        provenance_matches,
        incomparable_reason: None,
        matching_slots: 0,
        mismatched_slots: 0,
        divergence_runs: 0,
        first_divergence: None,
        noncanonical_windows_a: validation_a.noncanonical_window_count,
        noncanonical_windows_b: validation_b.noncanonical_window_count,
        label: DECISION_OBSERVATION_LABEL,
    };
    let incomparable_reason = if a.epoch != b.epoch {
        Some("epoch mismatch")
    } else if a.first_slot != b.first_slot {
        Some("first_slot mismatch")
    } else if a.slots_per_epoch != b.slots_per_epoch {
        Some("slots_per_epoch mismatch")
    } else {
        None
    };
    if let Some(reason) = incomparable_reason {
        return Ok(LeaderScheduleComparison {
            incomparable_reason: Some(reason),
            ..base
        });
    }

    // Interval sweep. Both schedules contiguously cover the same
    // range (validated), so cursors stay inside the epoch.
    let mut matching_slots: u64 = 0;
    let mut mismatched_slots: u64 = 0;
    let mut divergence_runs: u64 = 0;
    let mut first_divergence: Option<ScheduleDivergence> = None;
    let mut open_run: Option<(ValidatorId, ValidatorId)> = None;
    let (mut i, mut j) = (0usize, 0usize);
    let mut cursor = a.first_slot;
    while i < a.windows.len() && j < b.windows.len() {
        let window_a = a.windows[i];
        let window_b = b.windows[j];
        // Validated coverage keeps both ends inside the epoch and
        // above the cursor; saturating arithmetic is defensive.
        let end_a = window_a.start_slot.saturating_add(window_a.slot_count);
        let end_b = window_b.start_slot.saturating_add(window_b.slot_count);
        let segment_end = end_a.min(end_b);
        let segment_slots = segment_end.saturating_sub(cursor);
        if segment_slots > 0 {
            if window_a.leader == window_b.leader {
                matching_slots = matching_slots.saturating_add(segment_slots);
                open_run = None;
            } else {
                mismatched_slots = mismatched_slots.saturating_add(segment_slots);
                if open_run != Some((window_a.leader, window_b.leader)) {
                    divergence_runs = divergence_runs.saturating_add(1);
                    open_run = Some((window_a.leader, window_b.leader));
                }
                match first_divergence.as_mut() {
                    None => {
                        first_divergence = Some(ScheduleDivergence {
                            slot: cursor,
                            leader_a: window_a.leader,
                            leader_b: window_b.leader,
                            run_slots: segment_slots,
                        });
                    }
                    Some(first)
                        if first.leader_a == window_a.leader
                            && first.leader_b == window_b.leader
                            && first.slot.saturating_add(first.run_slots) == cursor =>
                    {
                        first.run_slots = first.run_slots.saturating_add(segment_slots);
                    }
                    Some(_) => {}
                }
            }
        }
        cursor = segment_end;
        if end_a <= segment_end {
            i += 1;
        }
        if end_b <= segment_end {
            j += 1;
        }
    }

    let verdict = if mismatched_slots > 0 {
        LeaderScheduleComparisonVerdict::Divergent
    } else if !provenance_matches {
        LeaderScheduleComparisonVerdict::EquivalentAssignmentProvenanceMismatch
    } else if validation_a.noncanonical_window_count > 0
        || validation_b.noncanonical_window_count > 0
    {
        LeaderScheduleComparisonVerdict::EquivalentAssignmentNoncanonicalShape
    } else {
        LeaderScheduleComparisonVerdict::Equivalent
    };
    Ok(LeaderScheduleComparison {
        verdict,
        matching_slots,
        mismatched_slots,
        divergence_runs,
        first_divergence,
        ..base
    })
}

/// Stake accounting over one observed schedule's leader assignments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderScheduleStakeAccounting {
    /// Slots assigned to leaders absent from the stake list.
    pub unknown_leader_slots: u64,
    /// Slots assigned to leaders present with zero stake.
    pub zero_stake_leader_slots: u64,
    /// Distinct unknown leaders, sorted.
    pub unknown_leaders: Vec<ValidatorId>,
    /// Leader slots per leader, sorted by leader id.
    pub slots_per_leader: Vec<(ValidatorId, u64)>,
    pub label: &'static str,
}

/// Accounts leader assignments against caller-supplied stake: a
/// schedule assigning slots to unknown or zero-stake leaders is
/// flagged with exact slot counts. Interval arithmetic only.
pub fn account_leader_schedule_stake(
    schedule: &ObservedLeaderSchedule,
    stakes: &[StakeEntry],
) -> ObserveResult<LeaderScheduleStakeAccounting> {
    validate_observed_leader_schedule(schedule)?;
    let stake_map = validate_stakes(stakes)?;
    let mut unknown_leader_slots: u64 = 0;
    let mut zero_stake_leader_slots: u64 = 0;
    let mut unknown_leaders: BTreeSet<ValidatorId> = BTreeSet::new();
    let mut slots_per_leader_map: BTreeMap<ValidatorId, u64> = BTreeMap::new();
    for window in &schedule.windows {
        let entry = slots_per_leader_map.entry(window.leader).or_insert(0);
        *entry = entry.saturating_add(window.slot_count);
        match stake_map.get(&window.leader) {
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
        label: DECISION_OBSERVATION_LABEL,
    })
}

// ---------------------------------------------------------------------
// Tower lockout decision over authenticated-shaped inputs
// ---------------------------------------------------------------------

/// One ancestor block of a candidate fork, oldest first in a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidateAncestor {
    pub slot: u64,
    pub root: Hash32,
}

/// One tower vote with root and authentication shape. Slot-only
/// lockouts cannot distinguish forks; the root is what makes a
/// lockout decision over competing forks meaningful.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedShapedTowerVote {
    pub slot: u64,
    pub root: Hash32,
    pub confirmation_count: u32,
    pub auth: AuthShapeStatus,
    pub proof_digest: Option<Hash32>,
}

impl AuthenticatedShapedTowerVote {
    pub fn is_decision_eligible(&self) -> bool {
        self.root != [0u8; 32] && auth_shape_eligible(self.auth, self.proof_digest)
    }
}

/// Caller-supplied switch-threshold model parameters. The percent
/// is a model parameter chosen by the caller, **not** a canonical
/// protocol constant, and meeting it is not a verified switch
/// proof (see [`CONSENSUS_DECISION_BLOCKERS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchThresholdModel {
    /// Stake observed supporting the candidate fork.
    pub candidate_support_stake: u128,
    pub total_stake: u128,
    /// Percent of total stake required, `1..=100`.
    pub threshold_percent: u128,
}

/// Model lockout decision for one candidate fork. Observe-only:
/// no variant authorises casting or signing a real vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockoutDecision {
    /// Tower carries no root and no lockouts: nothing binds.
    NoLockoutConflict,
    /// Candidate ancestry contains the root and every locked vote:
    /// it extends the locked fork.
    CandidateExtendsLockedFork,
    /// Candidate conflicts with locked votes, but every conflicting
    /// lockout had expired by the current slot.
    SwitchAllowedAfterLockoutExpiry,
    /// Candidate conflicts with locked votes and the caller-supplied
    /// switch-threshold model is met. Model only, not a switch proof.
    SwitchAllowedByThresholdModel,
    /// Candidate conflicts with an unexpired lockout.
    BlockedByLockout {
        /// Deepest (earliest) conflicting locked slot.
        blocking_slot: u64,
        last_locked_out_slot: u64,
        /// First slot at which expiry alone would allow a switch;
        /// `None` when that slot overflows `u64` (never, in range).
        earliest_switch_slot: Option<u64>,
    },
    /// Candidate ancestry does not contain the rooted block. Roots
    /// never expire; no threshold model overrides this.
    BlockedByRoot { root_slot: u64 },
    /// Tower is structurally invalid or not authenticated-shaped:
    /// fail closed, never treat as switchable.
    InvalidTower,
}

/// Lockout decision report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockoutDecisionReport {
    pub decision: LockoutDecision,
    pub candidate_slot: u64,
    pub current_slot: u64,
    /// Locked slots the candidate fork does not contain, ascending.
    pub conflicting_locked_slots: Vec<u64>,
    /// Maximum `last_locked_out_slot` over conflicting lockouts.
    pub locked_until_slot: Option<u64>,
    /// First slot at which every conflicting lockout has expired.
    pub earliest_switch_slot: Option<u64>,
    /// Structural anomalies found in the tower (empty tower is
    /// reported here but is not by itself invalid).
    pub anomalies: Vec<TowerAnomaly>,
    /// Tower votes excluded as not authenticated-shaped.
    pub unauthenticated_tower_votes: usize,
    pub label: &'static str,
}

fn tower_decision_anomalies(
    root: Option<CandidateAncestor>,
    votes: &[AuthenticatedShapedTowerVote],
    current_slot: u64,
) -> Vec<TowerAnomaly> {
    let lockouts: Vec<ObservedLockout> = votes
        .iter()
        .map(|vote| ObservedLockout {
            slot: vote.slot,
            confirmation_count: vote.confirmation_count,
        })
        .collect();
    account_tower_observation(root.map(|r| r.slot), &lockouts, Some(current_slot)).anomalies
}

fn lockout_decision_core(
    root: Option<CandidateAncestor>,
    votes: &[AuthenticatedShapedTowerVote],
    ancestry: &BTreeSet<(u64, Hash32)>,
    candidate_slot: u64,
    current_slot: u64,
    switch_threshold: Option<SwitchThresholdModel>,
) -> ObserveResult<LockoutDecisionReport> {
    if votes.len() > MAX_OBSERVED_LOCKOUTS {
        return Err(VoteObserveError::InvalidDecisionInput(
            "tower vote list over bound",
        ));
    }
    if let Some(model) = switch_threshold
        && (model.total_stake == 0
            || model.candidate_support_stake > model.total_stake
            || model.threshold_percent == 0
            || model.threshold_percent > 100)
    {
        return Err(VoteObserveError::InvalidDecisionInput(
            "invalid switch-threshold model parameters",
        ));
    }
    let anomalies = tower_decision_anomalies(root, votes, current_slot);
    let unauthenticated_tower_votes = votes
        .iter()
        .filter(|vote| !vote.is_decision_eligible())
        .count();
    // EmptyTower is not invalid, and a saturated lockout expiry is
    // handled below as never-expiring within u64 rather than as a
    // malformed tower; every other anomaly is invalid.
    let structurally_invalid = anomalies.iter().any(|anomaly| {
        !matches!(
            anomaly,
            TowerAnomaly::EmptyTower | TowerAnomaly::LockoutExpirySaturated { .. }
        )
    });
    let report = |decision: LockoutDecision,
                  conflicting_locked_slots: Vec<u64>,
                  locked_until_slot: Option<u64>,
                  earliest_switch_slot: Option<u64>| LockoutDecisionReport {
        decision,
        candidate_slot,
        current_slot,
        conflicting_locked_slots,
        locked_until_slot,
        earliest_switch_slot,
        anomalies: anomalies.clone(),
        unauthenticated_tower_votes,
        label: DECISION_OBSERVATION_LABEL,
    };
    if structurally_invalid || unauthenticated_tower_votes > 0 {
        return Ok(report(
            LockoutDecision::InvalidTower,
            Vec::new(),
            None,
            None,
        ));
    }
    if let Some(root_block) = root
        && !ancestry.contains(&(root_block.slot, root_block.root))
    {
        return Ok(report(
            LockoutDecision::BlockedByRoot {
                root_slot: root_block.slot,
            },
            Vec::new(),
            None,
            None,
        ));
    }
    let mut conflicting: Vec<&AuthenticatedShapedTowerVote> = votes
        .iter()
        .filter(|vote| !ancestry.contains(&(vote.slot, vote.root)))
        .collect();
    conflicting.sort_by_key(|vote| vote.slot);
    if conflicting.is_empty() {
        let decision = if root.is_none() && votes.is_empty() {
            LockoutDecision::NoLockoutConflict
        } else {
            LockoutDecision::CandidateExtendsLockedFork
        };
        return Ok(report(decision, Vec::new(), None, None));
    }
    let conflicting_locked_slots: Vec<u64> = conflicting.iter().map(|vote| vote.slot).collect();
    // Counts are validated 1..=32 above, so lockout spans exist.
    let mut locked_until_slot: u64 = 0;
    let mut expiry_overflow = false;
    for vote in &conflicting {
        let span = observed_lockout_slots(vote.confirmation_count).unwrap_or(u64::MAX);
        match vote.slot.checked_add(span) {
            Some(last_locked) => locked_until_slot = locked_until_slot.max(last_locked),
            None => {
                expiry_overflow = true;
                locked_until_slot = u64::MAX;
            }
        }
    }
    let earliest_switch_slot = if expiry_overflow {
        None
    } else {
        locked_until_slot.checked_add(1)
    };
    // Expiry semantics match the tower accounting above: a lockout
    // binds through `last_locked_out_slot` inclusive.
    if !expiry_overflow && current_slot > locked_until_slot {
        return Ok(report(
            LockoutDecision::SwitchAllowedAfterLockoutExpiry,
            conflicting_locked_slots,
            Some(locked_until_slot),
            earliest_switch_slot,
        ));
    }
    if let Some(model) = switch_threshold
        && meets_percent(
            model.candidate_support_stake,
            model.total_stake,
            model.threshold_percent,
        )
    {
        return Ok(report(
            LockoutDecision::SwitchAllowedByThresholdModel,
            conflicting_locked_slots,
            Some(locked_until_slot),
            earliest_switch_slot,
        ));
    }
    let blocking_slot = conflicting.first().map(|vote| vote.slot).unwrap_or(0);
    Ok(report(
        LockoutDecision::BlockedByLockout {
            blocking_slot,
            last_locked_out_slot: locked_until_slot,
            earliest_switch_slot,
        },
        conflicting_locked_slots,
        Some(locked_until_slot),
        earliest_switch_slot,
    ))
}

/// Decides, as a labelled model, whether a candidate fork conflicts
/// with an authenticated-shaped tower.
///
/// Rules (fail-closed): malformed candidate ancestry (empty, over
/// bound, non-increasing slots, duplicate roots, not ending at
/// `candidate_slot`) is an error; a structurally invalid or
/// unauthenticated-shaped tower yields
/// [`LockoutDecision::InvalidTower`], never a switch; a candidate
/// missing the rooted block is blocked forever; a candidate
/// containing every locked `(slot, root)` extends the locked fork;
/// otherwise every conflicting lockout must have expired
/// (`current_slot > slot + 2^confirmation_count`) or the
/// caller-supplied switch-threshold model must be met. Ancestry
/// slots alone never suffice: exact `(slot, root)` containment is
/// required, so a same-slot different-root fork conflicts.
pub fn decide_lockout_observation(
    root: Option<CandidateAncestor>,
    tower_votes: &[AuthenticatedShapedTowerVote],
    candidate_ancestors: &[CandidateAncestor],
    candidate_slot: u64,
    current_slot: u64,
    switch_threshold: Option<SwitchThresholdModel>,
) -> ObserveResult<LockoutDecisionReport> {
    if candidate_ancestors.is_empty() || candidate_ancestors.len() > MAX_CANDIDATE_ANCESTORS {
        return Err(VoteObserveError::InvalidDecisionInput(
            "candidate ancestry empty or over bound",
        ));
    }
    let mut ancestry: BTreeSet<(u64, Hash32)> = BTreeSet::new();
    let mut roots: BTreeSet<Hash32> = BTreeSet::new();
    let mut previous_slot: Option<u64> = None;
    if root.is_some_and(|root_block| root_block.root == [0u8; 32]) {
        return Err(VoteObserveError::InvalidDecisionInput(
            "rooted block root is all-zero sentinel",
        ));
    }
    for ancestor in candidate_ancestors {
        if ancestor.root == [0u8; 32] {
            return Err(VoteObserveError::InvalidDecisionInput(
                "candidate ancestry contains all-zero root sentinel",
            ));
        }
        if previous_slot.is_some_and(|previous| ancestor.slot <= previous) {
            return Err(VoteObserveError::InvalidDecisionInput(
                "candidate ancestry slots not strictly increasing",
            ));
        }
        if !roots.insert(ancestor.root) {
            return Err(VoteObserveError::InvalidDecisionInput(
                "candidate ancestry repeats a root",
            ));
        }
        ancestry.insert((ancestor.slot, ancestor.root));
        previous_slot = Some(ancestor.slot);
    }
    if candidate_ancestors.last().map(|a| a.slot) != Some(candidate_slot) {
        return Err(VoteObserveError::InvalidDecisionInput(
            "candidate ancestry does not end at candidate_slot",
        ));
    }
    if candidate_slot > current_slot {
        return Err(VoteObserveError::InvalidDecisionInput(
            "candidate slot is in the future",
        ));
    }
    lockout_decision_core(
        root,
        tower_votes,
        &ancestry,
        candidate_slot,
        current_slot,
        switch_threshold,
    )
}

// ---------------------------------------------------------------------
// Double-vote / equivocation classification
// ---------------------------------------------------------------------

/// Classification of one pair of authenticated-shaped votes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoubleVoteClassification {
    /// Different validators or different slots: no relation.
    DifferentValidatorOrSlot,
    /// Same validator, slot, kind, and root (proof digest may
    /// differ; content is one vote).
    ExactDuplicate,
    /// Notarize -> finalize (or notarize-fallback) on one root.
    LegitimateProgression,
    /// Skip -> skip-fallback, skip -> notarize-fallback, or
    /// notarize -> skip-fallback. The safe-to-notar/safe-to-skip
    /// preconditions are not modelled, so this means "not a model
    /// conflict", never "canonically valid".
    FallbackTransition,
    /// Root-bearing votes for two different roots in one slot.
    ConflictingRoots,
    /// A non-fallback root vote and a non-fallback skip in one slot.
    RootVoteAndSkipSameSlot,
    /// At least one side is not decision-eligible shape: no
    /// classification is trusted.
    UnauthenticatedShape,
}

impl DoubleVoteClassification {
    pub fn is_equivocation(&self) -> bool {
        matches!(
            self,
            DoubleVoteClassification::ConflictingRoots
                | DoubleVoteClassification::RootVoteAndSkipSameSlot
        )
    }
}

/// Classifies a vote pair. Unauthenticated-shaped inputs classify
/// as [`DoubleVoteClassification::UnauthenticatedShape`] before any
/// conflict logic, so forged inputs cannot manufacture evidence.
pub fn classify_authenticated_shaped_vote_pair(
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
    match observed_vote_conflict(a, b) {
        Some(ObservedVoteConflictKind::ConflictingRoots) => {
            DoubleVoteClassification::ConflictingRoots
        }
        Some(ObservedVoteConflictKind::RootVoteAndSkipSameSlot) => {
            DoubleVoteClassification::RootVoteAndSkipSameSlot
        }
        None => {
            if a.kind.is_fallback() || b.kind.is_fallback() {
                // Skip -> skip-fallback carries no root on either
                // side; root-bearing fallback on the same root is a
                // progression. Everything else fallback-shaped is a
                // transition whose preconditions are unmodelled.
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

/// Equivocation detection over authenticated-shaped votes only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedShapedEquivocationReport {
    /// Bounded evidence sample plus exact total (see
    /// [`detect_alpenglow_equivocation_evidence_bounded`]). Records
    /// remain unauthenticated observations in this module: caller
    /// assertion is not verification, so they are not slashing
    /// evidence.
    pub evidence: EquivocationEvidenceReport,
    /// Distinct validators whose slot vote set conflicts under
    /// the tally-exclusion rule (`vote_set_conflicts`), sorted.
    /// Broader than `evidence`: fallback/root+skip-family sets
    /// are listed here (their stake must not be tallied) without
    /// being equivocation evidence records.
    pub equivocating_validators: Vec<ValidatorId>,
    /// Inputs excluded as not decision-eligible shape.
    pub unauthenticated_votes_excluded: usize,
    pub label: &'static str,
}

/// Detects equivocation among decision-eligible votes only;
/// unauthenticated-shaped votes are excluded and counted, so they
/// can neither create nor mask evidence.
pub fn detect_authenticated_shaped_equivocation(
    votes: &[AuthenticatedShapedVote],
    stakes: &[StakeEntry],
) -> ObserveResult<AuthenticatedShapedEquivocationReport> {
    if votes.len() > MAX_OBSERVED_VOTES {
        return Err(VoteObserveError::TooManyObservations {
            count: votes.len(),
            max: MAX_OBSERVED_VOTES,
        });
    }
    let mut eligible: Vec<ObservedAlpenglowVote> = Vec::with_capacity(votes.len());
    let mut unauthenticated_votes_excluded = 0usize;
    for vote in votes {
        if vote.is_decision_eligible() {
            eligible.push(vote.vote);
        } else {
            unauthenticated_votes_excluded += 1;
        }
    }
    let evidence = detect_alpenglow_equivocation_evidence_bounded(&eligible, stakes)?;
    // Distinct equivocators, computed linearly per (validator, slot)
    // group with the same predicate as the evidence detector.
    let mut groups: BTreeMap<(ValidatorId, u64), Vec<ObservedAlpenglowVote>> = BTreeMap::new();
    for vote in &eligible {
        groups
            .entry((vote.validator, vote.slot))
            .or_default()
            .push(*vote);
    }
    let mut equivocating: BTreeSet<ValidatorId> = BTreeSet::new();
    for ((validator, _), own) in &groups {
        if vote_set_conflicts(own) {
            equivocating.insert(*validator);
        }
    }
    Ok(AuthenticatedShapedEquivocationReport {
        evidence,
        equivocating_validators: equivocating.into_iter().collect(),
        unauthenticated_votes_excluded,
        label: DECISION_OBSERVATION_LABEL,
    })
}

// ---------------------------------------------------------------------
// Finality decision over authenticated-shaped votes
// ---------------------------------------------------------------------

/// Model finality decision for one slot. Every variant is a model
/// decision over caller-asserted inputs, not canonical finality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalityDecision {
    /// 80% notarize threshold met for exactly this root, with no
    /// conflicting certificate.
    FastFinalizedModel {
        root: Hash32,
    },
    /// 60% notarize + 60% finalize met for exactly this root, with
    /// no conflicting certificate.
    SlowFinalizedModel {
        root: Hash32,
    },
    /// 60% skip union met, no finality threshold met.
    SkipDecidedModel,
    /// Exactly one root met notarization, nothing decided yet.
    NotarizedOnlyModel {
        root: Hash32,
    },
    /// Exactly one root met the notar-fallback union threshold
    /// without meeting notarization itself: a weaker, distinct
    /// outcome that must not be read as notarized.
    NotarFallbackOnlyModel {
        root: Hash32,
    },
    /// Conflicting certificates met (two roots, or finality plus
    /// skip): halt-shaped outcome, no root is decided.
    ConflictingCertificatesModel,
    Undecided,
}

/// Per-root decision tally (equivocators excluded; see
/// [`decide_finality_observation`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootFinalityDecision {
    pub root: Hash32,
    pub notarize_stake: u128,
    pub notar_fallback_union_stake: u128,
    pub finalize_stake: u128,
    pub certificates_met: Vec<ObservedCertificateKind>,
    pub stake_needed_for_fast: u128,
    pub stake_needed_for_notarization: u128,
    pub label: &'static str,
}

/// Finality decision report for one slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalityDecisionReport {
    pub slot: u64,
    pub decision: FinalityDecision,
    pub total_stake: u128,
    pub roots: Vec<RootFinalityDecision>,
    pub skip_union_stake: u128,
    pub skip_threshold_met: bool,
    /// Validators whose conflicting votes were all excluded.
    pub equivocating_validators: Vec<ValidatorId>,
    pub equivocating_stake_excluded: u128,
    pub duplicate_votes_ignored: usize,
    pub unauthenticated_votes_excluded: usize,
    pub unknown_validator_votes_excluded: usize,
    pub wrong_slot_votes_excluded: usize,
    pub invalid_timing_votes_excluded: usize,
    /// Always blocked in this tree; a met threshold is arithmetic
    /// over caller-asserted votes, not a verified BLS certificate.
    pub bls_gate: BlsGateStatus,
    pub label: &'static str,
}

/// Decides model finality for one slot over authenticated-shaped
/// votes, conservatively:
///
/// * unauthenticated-shaped, wrong-slot, unknown-validator, and
///   impossibly-timed votes (`observed_at_slot` before the vote
///   slot or after `current_slot`) are excluded and counted;
/// * exact duplicates are ignored, never double-counted;
/// * a validator whose slot vote set conflicts (distinct roots,
///   root-bearing + skip-family, or two distinct round-2 kinds;
///   see `vote_set_conflicts`) is an equivocator for tally
///   purposes and **all** its votes are excluded, so a double
///   vote can never manufacture or swing a decision or feed two
///   opposing unions (stricter than the accounting layer, which
///   tallies and flags);
/// * per-certificate stake is a per-validator union of contributing
///   kinds; thresholds are exact integer 60%/80% checks;
/// * conflicting met certificates (any two roots, or finality
///   plus skip) decide nothing:
///   [`FinalityDecision::ConflictingCertificatesModel`].
pub fn decide_finality_observation(
    stakes: &[StakeEntry],
    slot: u64,
    votes: &[AuthenticatedShapedVote],
    current_slot: u64,
) -> ObserveResult<FinalityDecisionReport> {
    let stake_map = validate_stakes(stakes)?;
    if votes.len() > MAX_OBSERVED_VOTES {
        return Err(VoteObserveError::TooManyObservations {
            count: votes.len(),
            max: MAX_OBSERVED_VOTES,
        });
    }
    if slot > current_slot {
        return Err(VoteObserveError::InvalidDecisionInput(
            "finality slot is in the future",
        ));
    }
    let total = total_stake(&stake_map);
    let mut unauthenticated_votes_excluded = 0usize;
    let mut unknown_validator_votes_excluded = 0usize;
    let mut wrong_slot_votes_excluded = 0usize;
    let mut invalid_timing_votes_excluded = 0usize;
    let mut eligible: Vec<ObservedAlpenglowVote> = Vec::new();
    for shaped in votes {
        if !shaped.is_decision_eligible() {
            unauthenticated_votes_excluded += 1;
            continue;
        }
        let vote = shaped.vote;
        if vote.slot != slot {
            wrong_slot_votes_excluded += 1;
            continue;
        }
        if !stake_map.contains_key(&vote.validator) {
            unknown_validator_votes_excluded += 1;
            continue;
        }
        if vote
            .observed_at_slot
            .is_some_and(|observed| observed < slot || observed > current_slot)
        {
            invalid_timing_votes_excluded += 1;
            continue;
        }
        eligible.push(vote);
    }
    // Equivocators first: their stake leaves every tally.
    let mut by_validator: BTreeMap<ValidatorId, Vec<ObservedAlpenglowVote>> = BTreeMap::new();
    for vote in &eligible {
        by_validator.entry(vote.validator).or_default().push(*vote);
    }
    let mut equivocating_validators: Vec<ValidatorId> = Vec::new();
    for (validator, own) in &by_validator {
        if vote_set_conflicts(own) {
            equivocating_validators.push(*validator);
        }
    }
    let equivocating: BTreeSet<ValidatorId> = equivocating_validators.iter().copied().collect();
    let equivocating_stake_excluded: u128 = equivocating
        .iter()
        .map(|validator| stake_map.get(validator).copied().unwrap_or(0))
        .sum();

    type RootVoteSets = (
        BTreeSet<ValidatorId>,
        BTreeSet<ValidatorId>,
        BTreeSet<ValidatorId>,
    );
    let mut per_root: BTreeMap<Hash32, RootVoteSets> = BTreeMap::new();
    let mut skip_union: BTreeSet<ValidatorId> = BTreeSet::new();
    let mut seen: BTreeSet<(ValidatorId, ObservedAlpenglowVoteKind, Option<Hash32>)> =
        BTreeSet::new();
    let mut duplicate_votes_ignored = 0usize;
    for vote in &eligible {
        if equivocating.contains(&vote.validator) {
            continue;
        }
        if !seen.insert((vote.validator, vote.kind, vote.root)) {
            duplicate_votes_ignored += 1;
            continue;
        }
        match (vote.kind, vote.root) {
            (ObservedAlpenglowVoteKind::Notarize, Some(root)) => {
                let entry = per_root.entry(root).or_default();
                entry.0.insert(vote.validator);
                entry.1.insert(vote.validator);
            }
            (ObservedAlpenglowVoteKind::NotarizeFallback, Some(root)) => {
                per_root.entry(root).or_default().1.insert(vote.validator);
            }
            (ObservedAlpenglowVoteKind::Finalize, Some(root)) => {
                per_root.entry(root).or_default().2.insert(vote.validator);
            }
            (ObservedAlpenglowVoteKind::Skip, None)
            | (ObservedAlpenglowVoteKind::SkipFallback, None) => {
                skip_union.insert(vote.validator);
            }
            _ => {}
        }
    }
    let stake_of_set = |set: &BTreeSet<ValidatorId>| -> u128 {
        set.iter()
            .map(|validator| stake_map.get(validator).copied().unwrap_or(0))
            .sum()
    };
    let skip_union_stake = stake_of_set(&skip_union);
    let skip_threshold_met = meets_percent(
        skip_union_stake,
        total,
        ObservedCertificateKind::Skip.threshold_percent(),
    );
    let mut roots: Vec<RootFinalityDecision> = Vec::with_capacity(per_root.len());
    for (root, (notarize, notar_union, finalize)) in &per_root {
        let notarize_stake = stake_of_set(notarize);
        let notar_fallback_union_stake = stake_of_set(notar_union);
        let finalize_stake = stake_of_set(finalize);
        let mut certificates_met = Vec::new();
        let mut check = |kind: ObservedCertificateKind, stake: u128| {
            if meets_percent(stake, total, kind.threshold_percent()) {
                certificates_met.push(kind);
            }
        };
        let notarization_met = meets_percent(
            notarize_stake,
            total,
            ObservedCertificateKind::Notarization.threshold_percent(),
        );
        check(ObservedCertificateKind::Notarization, notarize_stake);
        // Alignment: a Finalization certificate is only
        // listed when Notarization is also met for this root;
        // finalize stake alone never reads as a met certificate.
        if notarization_met {
            check(ObservedCertificateKind::Finalization, finalize_stake);
        }
        check(ObservedCertificateKind::FastFinalization, notarize_stake);
        check(
            ObservedCertificateKind::NotarFallback,
            notar_fallback_union_stake,
        );
        roots.push(RootFinalityDecision {
            root: *root,
            notarize_stake,
            notar_fallback_union_stake,
            finalize_stake,
            certificates_met,
            stake_needed_for_fast: stake_needed_for_percent(
                notarize_stake,
                total,
                FAST_FINALIZATION_THRESHOLD_PERCENT,
            ),
            stake_needed_for_notarization: stake_needed_for_percent(
                notarize_stake,
                total,
                CERTIFICATE_THRESHOLD_PERCENT,
            ),
            label: DECISION_OBSERVATION_LABEL,
        });
    }
    let has = |root: &RootFinalityDecision, kind: ObservedCertificateKind| {
        root.certificates_met.contains(&kind)
    };
    let cert_roots = roots
        .iter()
        .filter(|root| !root.certificates_met.is_empty())
        .count();
    let fast_root = roots
        .iter()
        .find(|root| has(root, ObservedCertificateKind::FastFinalization))
        .map(|root| root.root);
    let slow_root = roots
        .iter()
        .find(|root| {
            has(root, ObservedCertificateKind::Notarization)
                && has(root, ObservedCertificateKind::Finalization)
        })
        .map(|root| root.root);
    let notarized_root = roots
        .iter()
        .find(|root| has(root, ObservedCertificateKind::Notarization))
        .map(|root| root.root);
    let notar_fallback_root = roots
        .iter()
        .find(|root| has(root, ObservedCertificateKind::NotarFallback))
        .map(|root| root.root);
    let any_finality = fast_root.is_some() || slow_root.is_some();
    let decision = if cert_roots >= 2 || (any_finality && skip_threshold_met) {
        FinalityDecision::ConflictingCertificatesModel
    } else if let Some(root) = fast_root {
        FinalityDecision::FastFinalizedModel { root }
    } else if let Some(root) = slow_root {
        FinalityDecision::SlowFinalizedModel { root }
    } else if skip_threshold_met {
        FinalityDecision::SkipDecidedModel
    } else if let Some(root) = notarized_root {
        FinalityDecision::NotarizedOnlyModel { root }
    } else if let Some(root) = notar_fallback_root {
        FinalityDecision::NotarFallbackOnlyModel { root }
    } else {
        FinalityDecision::Undecided
    };
    Ok(FinalityDecisionReport {
        slot,
        decision,
        total_stake: total,
        roots,
        skip_union_stake,
        skip_threshold_met,
        equivocating_validators,
        equivocating_stake_excluded,
        duplicate_votes_ignored,
        unauthenticated_votes_excluded,
        unknown_validator_votes_excluded,
        wrong_slot_votes_excluded,
        invalid_timing_votes_excluded,
        bls_gate: bls_gate_status(),
        label: DECISION_OBSERVATION_LABEL,
    })
}

// ---------------------------------------------------------------------
// Fork-choice decision over authenticated-shaped inputs
// ---------------------------------------------------------------------

/// Why a fork candidate is ineligible in the model decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkIneligibilityReason {
    /// Block itself is not authenticated-shaped.
    UnauthenticatedBlock,
    /// An ancestor block is unauthenticated or wrong-leader: taint
    /// propagates to every descendant.
    TaintedAncestry,
    /// Claimed leader is not the scheduled leader for the slot.
    WrongLeader { expected: ValidatorId },
    /// Slot outside the supplied schedule's epoch.
    OutsideSchedule,
    /// Not a leaf: fork choice ranks leaves only.
    NotLeaf,
    /// Not a descendant-or-self of the supplied finalized root.
    ConflictsFinalizedRoot,
    /// Lockout decision blocks this candidate (see lockout report
    /// rules); includes invalid-tower fail-closed.
    BlockedByLockout,
    /// Candidate ancestry does not contain the rooted block.
    BlockedByRoot,
    /// Block slot is in the future.
    FutureBlock,
}

/// Per-candidate fork-choice decision accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkCandidateDecision {
    pub root: Hash32,
    pub slot: u64,
    pub subtree_stake: u128,
    pub is_leaf: bool,
    pub eligible: bool,
    pub ineligibility_reasons: Vec<ForkIneligibilityReason>,
}

/// Which model rule decided the fork choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkDecisionReason {
    OnlyEligibleCandidate,
    HigherSubtreeStake,
    HigherSlotTieBreak,
    LexicographicRootTieBreak,
    /// No eligible leaf exists: refuse to choose.
    NoEligibleCandidate,
    /// Eligible leaves exist but carry zero stake: refuse to name
    /// a leader from nothing.
    ZeroStakeRefusal,
}

/// Fork-choice decision report (model rules, observe-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkChoiceDecisionReport {
    pub chosen_root: Option<Hash32>,
    pub reason: ForkDecisionReason,
    /// Eligible leaves first (subtree stake desc, slot desc, root
    /// bytes asc), then ineligible candidates under the same order.
    pub ranked: Vec<ForkCandidateDecision>,
    pub leader_margin_stake: Option<u128>,
    pub total_stake: u128,
    pub counted_stake: u128,
    pub equivocating_validators: Vec<ValidatorId>,
    /// Blocks claimed by a non-scheduled leader: `(slot, root,
    /// claimed, expected)`, sorted by slot then root.
    pub wrong_leader_blocks: Vec<(u64, Hash32, ValidatorId, ValidatorId)>,
    pub unauthenticated_blocks_excluded: usize,
    pub unauthenticated_votes_excluded: usize,
    pub stale_votes_excluded: usize,
    pub future_votes_excluded: usize,
    pub unknown_votes_excluded: usize,
    pub slot_mismatch_votes_excluded: usize,
    pub non_supporting_votes_excluded: usize,
    /// True when the gating schedule is simulation-provenance: the
    /// decision then rehearses simulation leaders only.
    pub schedule_is_simulation: bool,
    pub bls_gate: BlsGateStatus,
    pub label: &'static str,
}

/// Tower state gating a fork-choice decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TowerDecisionState {
    pub root: Option<CandidateAncestor>,
    pub votes: Vec<AuthenticatedShapedTowerVote>,
}

/// Decides a model fork choice over authenticated-shaped blocks
/// and votes, gated by a leader schedule and optionally a tower.
///
/// Rules (fail-closed, deterministic, order-independent):
/// duplicate roots, unknown parents, and parent-not-earlier are
/// errors; an invalid schedule or unknown-provenance schedule is
/// an error (it must not gate leader validity); unauthenticated
/// or wrong-leader blocks are ineligible and taint descendants;
/// only notarize/finalize/notarize-fallback votes support a root,
/// with unauthenticated, stale, future, unknown, and
/// slot-mismatched votes excluded and counted; equivocators lose
/// all their votes; each remaining validator's latest vote
/// contributes its stake once to that block's subtree; eligible
/// candidates are untainted leaves descending from the finalized
/// root (when supplied) and not blocked by the tower lockout
/// decision (when supplied); ranking is subtree stake, then slot,
/// then smallest root bytes; a zero-stake leader is refused.
#[allow(clippy::too_many_arguments)]
pub fn decide_fork_choice_observation(
    stakes: &[StakeEntry],
    schedule: &ObservedLeaderSchedule,
    blocks: &[AuthenticatedShapedBlock],
    votes: &[AuthenticatedShapedVote],
    finalized_root: Option<Hash32>,
    tower: Option<&TowerDecisionState>,
    current_slot: u64,
    max_vote_age_slots: u64,
) -> ObserveResult<ForkChoiceDecisionReport> {
    let stake_map = validate_stakes(stakes)?;
    validate_observed_leader_schedule(schedule)?;
    if schedule.provenance == ScheduleProvenanceObservation::Unknown {
        return Err(VoteObserveError::InvalidLeaderSchedule(
            "unknown-provenance schedule must not gate leader validity",
        ));
    }
    if blocks.is_empty() || blocks.len() > MAX_FORK_CANDIDATES {
        return Err(VoteObserveError::InvalidForkCandidates(
            "block list empty or over bound",
        ));
    }
    if votes.len() > MAX_OBSERVED_VOTES {
        return Err(VoteObserveError::TooManyObservations {
            count: votes.len(),
            max: MAX_OBSERVED_VOTES,
        });
    }
    let mut by_root: BTreeMap<Hash32, AuthenticatedShapedBlock> = BTreeMap::new();
    for block in blocks {
        if by_root.insert(block.root, *block).is_some() {
            return Err(VoteObserveError::InvalidForkCandidates(
                "duplicate block root",
            ));
        }
    }
    let mut has_child: BTreeSet<Hash32> = BTreeSet::new();
    for block in blocks {
        if let Some(parent_root) = block.parent_root {
            let parent =
                by_root
                    .get(&parent_root)
                    .ok_or(VoteObserveError::InvalidForkCandidates(
                        "parent block not supplied",
                    ))?;
            if parent.slot >= block.slot {
                return Err(VoteObserveError::InvalidForkCandidates(
                    "parent slot is not strictly before child slot",
                ));
            }
            has_child.insert(parent_root);
        }
    }
    if let Some(root) = finalized_root
        && !by_root.contains_key(&root)
    {
        return Err(VoteObserveError::InvalidForkCandidates(
            "finalized root is not among blocks",
        ));
    }

    // Per-block own ineligibility, then taint propagation in
    // ascending slot order (parents strictly earlier).
    let mut own_reasons: BTreeMap<Hash32, Vec<ForkIneligibilityReason>> = BTreeMap::new();
    let mut wrong_leader_blocks: Vec<(u64, Hash32, ValidatorId, ValidatorId)> = Vec::new();
    let mut unauthenticated_blocks_excluded = 0usize;
    for block in blocks {
        let mut reasons = Vec::new();
        if !block.is_decision_eligible() {
            reasons.push(ForkIneligibilityReason::UnauthenticatedBlock);
            unauthenticated_blocks_excluded += 1;
        }
        if block.slot > current_slot {
            reasons.push(ForkIneligibilityReason::FutureBlock);
        }
        match schedule.leader_at(block.slot) {
            None => reasons.push(ForkIneligibilityReason::OutsideSchedule),
            Some(expected) if expected != block.claimed_leader => {
                reasons.push(ForkIneligibilityReason::WrongLeader { expected });
                wrong_leader_blocks.push((block.slot, block.root, block.claimed_leader, expected));
            }
            Some(_) => {}
        }
        own_reasons.insert(block.root, reasons);
    }
    wrong_leader_blocks.sort();
    let mut ascending: Vec<&AuthenticatedShapedBlock> = by_root.values().collect();
    ascending.sort_by_key(|block| block.slot);
    let mut tainted: BTreeSet<Hash32> = BTreeSet::new();
    for block in &ascending {
        let own_taint = own_reasons
            .get(&block.root)
            .is_some_and(|reasons| !reasons.is_empty());
        let parent_taint = block
            .parent_root
            .is_some_and(|parent| tainted.contains(&parent));
        if own_taint || parent_taint {
            tainted.insert(block.root);
        }
    }

    // Votes: filter, detect equivocators, latest vote per validator.
    let mut unauthenticated_votes_excluded = 0usize;
    let mut stale_votes_excluded = 0usize;
    let mut future_votes_excluded = 0usize;
    let mut unknown_votes_excluded = 0usize;
    let mut slot_mismatch_votes_excluded = 0usize;
    let mut non_supporting_votes_excluded = 0usize;
    // Per-(validator, slot) vote sets for the shared tally-conflict
    // rule (`vote_set_conflicts`): distinct roots, root + skip
    // family, or two distinct round-2 kinds all exclude the
    // validator from subtree weighting.
    let mut votes_by_validator_slot: BTreeMap<(ValidatorId, u64), Vec<ObservedAlpenglowVote>> =
        BTreeMap::new();
    let mut latest_by_validator: BTreeMap<ValidatorId, (u64, Hash32)> = BTreeMap::new();
    for shaped in votes {
        if !shaped.is_decision_eligible() {
            unauthenticated_votes_excluded += 1;
            continue;
        }
        let vote = shaped.vote;
        // Record conflict evidence before timing/unknown/
        // mismatch exclusion, for known validators.
        if stake_map.contains_key(&vote.validator) {
            votes_by_validator_slot
                .entry((vote.validator, vote.slot))
                .or_default()
                .push(vote);
        }
        if vote.slot > current_slot
            || vote
                .observed_at_slot
                .is_some_and(|observed| observed > current_slot || observed < vote.slot)
        {
            future_votes_excluded += 1;
            continue;
        }
        if !stake_map.contains_key(&vote.validator) {
            unknown_votes_excluded += 1;
            continue;
        }
        if current_slot - vote.slot > max_vote_age_slots {
            stale_votes_excluded += 1;
            continue;
        }
        match vote.root {
            None => {
                non_supporting_votes_excluded += 1;
            }
            Some(root) => {
                let Some(block) = by_root.get(&root) else {
                    unknown_votes_excluded += 1;
                    continue;
                };
                if block.slot != vote.slot {
                    slot_mismatch_votes_excluded += 1;
                    continue;
                }
                // Every root-bearing kind supports its root for
                // subtree weighting unless the validator's slot
                // vote set conflicts (see `vote_set_conflicts`).
                let latest = latest_by_validator
                    .entry(vote.validator)
                    .or_insert((vote.slot, root));
                if vote.slot > latest.0 {
                    *latest = (vote.slot, root);
                }
            }
        }
    }
    let mut equivocating: BTreeSet<ValidatorId> = BTreeSet::new();
    for ((validator, _slot), own) in &votes_by_validator_slot {
        if vote_set_conflicts(own) {
            equivocating.insert(*validator);
        }
    }
    let equivocating_validators: Vec<ValidatorId> = equivocating.iter().copied().collect();

    // Subtree stake: direct tally plus one descending-slot
    // propagation pass, O(blocks log blocks + votes).
    let mut subtree_stake: BTreeMap<Hash32, u128> =
        by_root.keys().map(|root| (*root, 0u128)).collect();
    let mut counted_stake: u128 = 0;
    for (validator, (_, root)) in &latest_by_validator {
        if equivocating.contains(validator) {
            continue;
        }
        let stake = stake_map.get(validator).copied().unwrap_or(0);
        counted_stake += stake;
        if let Some(total) = subtree_stake.get_mut(root) {
            *total += stake;
        }
    }
    let mut descending: Vec<&AuthenticatedShapedBlock> = by_root.values().collect();
    descending.sort_by_key(|block| std::cmp::Reverse(block.slot));
    for block in descending {
        if let Some(parent_root) = block.parent_root {
            let stake = subtree_stake.get(&block.root).copied().unwrap_or(0);
            if let Some(parent_total) = subtree_stake.get_mut(&parent_root) {
                *parent_total += stake;
            }
        }
    }

    // Descendants-or-self of the finalized root.
    let descendant_of_finalized: BTreeSet<Hash32> = match finalized_root {
        None => BTreeSet::new(),
        Some(fin) => {
            let mut children: BTreeMap<Hash32, Vec<Hash32>> = BTreeMap::new();
            for block in by_root.values() {
                if let Some(parent_root) = block.parent_root {
                    children.entry(parent_root).or_default().push(block.root);
                }
            }
            let mut seen = BTreeSet::new();
            let mut stack = vec![fin];
            while let Some(current) = stack.pop() {
                if seen.insert(current)
                    && let Some(kids) = children.get(&current)
                {
                    stack.extend(kids.iter().copied());
                }
            }
            seen
        }
    };

    let ancestry_set = |tip: Hash32| -> BTreeSet<(u64, Hash32)> {
        let mut set = BTreeSet::new();
        let mut cursor = Some(tip);
        while let Some(current) = cursor {
            match by_root.get(&current) {
                Some(block) => {
                    set.insert((block.slot, block.root));
                    cursor = block.parent_root;
                }
                None => break,
            }
        }
        set
    };

    let mut ranked: Vec<ForkCandidateDecision> = Vec::with_capacity(by_root.len());
    for block in by_root.values() {
        let is_leaf = !has_child.contains(&block.root);
        let mut reasons = own_reasons.get(&block.root).cloned().unwrap_or_default();
        if tainted.contains(&block.root)
            && !reasons.contains(&ForkIneligibilityReason::UnauthenticatedBlock)
            && !reasons
                .iter()
                .any(|reason| matches!(reason, ForkIneligibilityReason::WrongLeader { .. }))
            && !reasons.contains(&ForkIneligibilityReason::OutsideSchedule)
            && !reasons.contains(&ForkIneligibilityReason::FutureBlock)
        {
            reasons.push(ForkIneligibilityReason::TaintedAncestry);
        }
        if !is_leaf {
            reasons.push(ForkIneligibilityReason::NotLeaf);
        }
        if finalized_root.is_some() && !descendant_of_finalized.contains(&block.root) {
            reasons.push(ForkIneligibilityReason::ConflictsFinalizedRoot);
        }
        if let Some(tower_state) = tower
            && is_leaf
        {
            let ancestry = ancestry_set(block.root);
            let lockout = lockout_decision_core(
                tower_state.root,
                &tower_state.votes,
                &ancestry,
                block.slot,
                current_slot,
                None,
            )?;
            match lockout.decision {
                LockoutDecision::BlockedByRoot { .. } => {
                    reasons.push(ForkIneligibilityReason::BlockedByRoot);
                }
                LockoutDecision::BlockedByLockout { .. } | LockoutDecision::InvalidTower => {
                    reasons.push(ForkIneligibilityReason::BlockedByLockout);
                }
                _ => {}
            }
        }
        ranked.push(ForkCandidateDecision {
            root: block.root,
            slot: block.slot,
            subtree_stake: subtree_stake.get(&block.root).copied().unwrap_or(0),
            is_leaf,
            eligible: reasons.is_empty(),
            ineligibility_reasons: reasons,
        });
    }
    ranked.sort_by(|a, b| {
        b.eligible
            .cmp(&a.eligible)
            .then_with(|| b.subtree_stake.cmp(&a.subtree_stake))
            .then_with(|| b.slot.cmp(&a.slot))
            .then_with(|| a.root.cmp(&b.root))
    });
    let eligible: Vec<&ForkCandidateDecision> =
        ranked.iter().filter(|entry| entry.eligible).collect();
    let (chosen_root, reason, leader_margin_stake) = match eligible.first() {
        None => (None, ForkDecisionReason::NoEligibleCandidate, None),
        Some(leader) if leader.subtree_stake == 0 => {
            (None, ForkDecisionReason::ZeroStakeRefusal, None)
        }
        Some(leader) => {
            let runner_up = eligible.get(1);
            let margin = leader
                .subtree_stake
                .saturating_sub(runner_up.map(|entry| entry.subtree_stake).unwrap_or(0));
            let reason = match runner_up {
                None => ForkDecisionReason::OnlyEligibleCandidate,
                Some(runner) if leader.subtree_stake != runner.subtree_stake => {
                    ForkDecisionReason::HigherSubtreeStake
                }
                Some(runner) if leader.slot != runner.slot => {
                    ForkDecisionReason::HigherSlotTieBreak
                }
                Some(_) => ForkDecisionReason::LexicographicRootTieBreak,
            };
            (Some(leader.root), reason, Some(margin))
        }
    };
    Ok(ForkChoiceDecisionReport {
        chosen_root,
        reason,
        ranked,
        leader_margin_stake,
        total_stake: total_stake(&stake_map),
        counted_stake,
        equivocating_validators,
        wrong_leader_blocks,
        unauthenticated_blocks_excluded,
        unauthenticated_votes_excluded,
        stale_votes_excluded,
        future_votes_excluded,
        unknown_votes_excluded,
        slot_mismatch_votes_excluded,
        non_supporting_votes_excluded,
        schedule_is_simulation: matches!(
            schedule.provenance,
            ScheduleProvenanceObservation::SimulationSeeded { .. }
        ),
        bls_gate: bls_gate_status(),
        label: DECISION_OBSERVATION_LABEL,
    })
}

// ---------------------------------------------------------------------
// Live cluster observation (observe-only, unauthenticated RPC shape)
// ---------------------------------------------------------------------
//
// A stateful observer over caller-supplied snapshots shaped like
// public RPC responses (`getSlot` at three commitments,
// `getEpochInfo`, `getLeaderSchedule`, `getVoteAccounts`,
// `getBlock`). This module opens no socket: the caller fetches and
// decodes; the observer only checks consistency over time.
//
// Hardening rules (fail-closed, deterministic):
// * one pinned source tag and strictly increasing sequence numbers;
//   replayed, regressing, or foreign-source snapshots are rejected
//   with state untouched, so a lagging load-balancer replica cannot
//   poison the observer;
// * commitment order `finalized <= confirmed <= processed` and
//   monotonicity of each commitment across accepted snapshots;
// * finalized `(slot, root)` pins are append-only history. A later
//   finalized root that contradicts a pin (same slot, different
//   root, or a known complete ancestry that excludes a pin) halts
//   the observer permanently; it never silently re-pins. Recovery
//   is constructing a new observer, which makes the discontinuity
//   explicit to the operator;
// * the first valid schedule per epoch is pinned. A later schedule
//   for the same epoch that diverges (or changes provenance) is
//   flagged and not adopted; unknown-provenance schedules never
//   gate leader checks;
// * vote-account and block anomalies (future votes, root after
//   last vote, duplicate validators, wrong claimed leader, two
//   roots for one slot, root reuse across slots, incomplete
//   ancestry) exclude or taint the affected input and are counted,
//   never silently repaired;
// * fork-choice output is the labelled model ranking of
//   [`FORK_CHOICE_OBSERVATION_LABEL`] over unauthenticated data:
//   `observed_leader_root`, never a chosen fork. Support is
//   attributed by explicit root when supplied, otherwise by slot
//   only when exactly one observed block occupies that slot
//   (ambiguous slot attribution is excluded and counted);
// * finality accounting is stake arithmetic over observed vote
//   accounts (`root_slot` / `last_vote_slot` at or past a
//   commitment slot). `getVoteAccounts` carries no root hash, so
//   "rooted at or past finalized" does not prove the root matches
//   the finalized root; the report says so in its label.

/// Label attached to every live-observation report.
pub const LIVE_OBSERVATION_LABEL: &str = "live consensus observation only: \
    unauthenticated RPC-shaped snapshots from one pinned source, no votes cast, \
    no fork decided, rooted/last-vote stake is slot arithmetic without root-hash \
    proof, not canonical finality evidence";

/// Exact blockers between live observation and any canonical claim.
pub const LIVE_OBSERVATION_BLOCKERS: &[&str] = &[
    "Source trust: snapshots are unauthenticated RPC-shaped data; a lying or \
     lagging source can fabricate slots, schedules, vote accounts, and blocks. \
     Cross-source comparison detects disagreement, it does not establish truth.",
    "No shred/gossip ingestion: blocks and votes are only what the caller \
     supplies; skipped-slot accounting is valid only inside caller-asserted \
     complete block coverage and only through the finalized slot.",
    "Root-hash proof: getVoteAccounts-shaped input has root/last-vote slots \
     without root hashes, so rooted-stake accounting cannot prove agreement \
     with the pinned finalized root.",
    "Authentication/BLS: no vote, block, or certificate signature is verified \
     and no BLS library is in tree (see BLS_GATE_CRITERIA); live observations \
     are never upgraded to caller-asserted-verified decision inputs.",
    "Stake/schedule derivation: activated stake and leader schedules are \
     observed, never derived; warmup/cooldown, epoch snapshot selection, and \
     canonical schedule derivation are not proven here.",
    "Fork choice/finality: ranking and supermajority flags are labelled model \
     arithmetic, not TowerBFT/Alpenglow fork choice, optimistic confirmation, \
     or finality; no pinned Agave differential exists for these rules.",
];

/// Bound on blocks in one live snapshot.
pub const MAX_LIVE_BLOCKS_PER_SNAPSHOT: usize = 4_096;
/// Bound on vote accounts in one live snapshot.
pub const MAX_LIVE_VOTE_ACCOUNTS: usize = 4_096;
/// Bound on blocks retained by the observer (dead forks below the
/// finalized slot are pruned first; see [`LiveClusterObserver`]).
pub const MAX_LIVE_TRACKED_BLOCKS: usize = 16_384;
/// Bound on finalized pins retained (oldest pruned, latest kept).
pub const MAX_LIVE_FINALIZED_PINS: usize = 4_096;
/// Bound on per-epoch schedules retained (current/next epochs).
pub const MAX_LIVE_SCHEDULE_EPOCHS: usize = 4;
/// Bound on anomaly records materialised per ingest report; the
/// exact total is always counted.
pub const MAX_LIVE_ANOMALY_SAMPLE: usize = 256;
/// Bound on ranked leaves materialised in a live fork report; the
/// exact leaf count is always reported.
pub const MAX_LIVE_RANKED_LEAVES: usize = 256;
/// Bound on skipped-slot samples materialised; counts stay exact.
pub const MAX_LIVE_SKIPPED_SAMPLE: usize = 1_024;
/// Default model vote-age window for live support attribution.
/// A model parameter, not a protocol constant.
pub const DEFAULT_LIVE_MAX_VOTE_AGE_SLOTS: u64 = 512;
/// Default processed-slots-without-finalized-advance stall window.
/// A model parameter, not a protocol constant.
pub const DEFAULT_LIVE_STALL_THRESHOLD_SLOTS: u64 = 128;

/// Observer parameters. All values are model parameters chosen by
/// the caller, not protocol constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveObserverConfig {
    pub max_vote_age_slots: u64,
    /// Must be greater than zero.
    pub stall_threshold_slots: u64,
    /// Epoch jumps larger than this are rejected, not
    /// anomalized. Default 1 (next epoch only).
    pub max_epoch_jump: u64,
    /// Processed-slot advance per snapshot bound.
    pub max_processed_advance_slots: u64,
    /// Finalized-slot advance per snapshot bound.
    pub max_finalized_advance_slots: u64,
    /// Optional trusted anchor. When set, the first
    /// snapshot's epoch must equal it, and a supplied finalized
    /// pin is seeded before any snapshot is trusted.
    pub trusted_first_epoch: Option<u64>,
    pub trusted_finalized_pin: Option<(u64, Hash32)>,
    /// When true, construction fails without a trusted anchor:
    /// the first snapshot is never trusted absolutely.
    pub require_trusted_anchor: bool,
    /// Halt when finalized ancestry cannot be proven back
    /// to the previous pin / anchor. Default true.
    pub require_finalized_ancestry_proof: bool,
}

impl Default for LiveObserverConfig {
    fn default() -> Self {
        Self {
            max_vote_age_slots: DEFAULT_LIVE_MAX_VOTE_AGE_SLOTS,
            stall_threshold_slots: DEFAULT_LIVE_STALL_THRESHOLD_SLOTS,
            max_epoch_jump: 1,
            max_processed_advance_slots: 432_000,
            max_finalized_advance_slots: 432_000,
            trusted_first_epoch: None,
            trusted_finalized_pin: None,
            require_trusted_anchor: false,
            require_finalized_ancestry_proof: true,
        }
    }
}

/// One vote account as observed (`getVoteAccounts`-shaped, plus an
/// optional tower root/last-vote hash when the caller decoded the
/// vote account itself). Unauthenticated observation data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveVoteAccountObservation {
    /// Validator identity (node pubkey).
    pub validator: ValidatorId,
    /// Vote account pubkey. Kept distinct from `validator`: stake
    /// is keyed by validator identity, never by vote-account key.
    pub vote_account: ValidatorId,
    pub activated_stake: u64,
    pub root_slot: Option<u64>,
    pub last_vote_slot: Option<u64>,
    /// Hash of the last voted block when the caller has it (tower
    /// decode); `None` for plain `getVoteAccounts` shape, in which
    /// case support attribution falls back to unambiguous slot.
    pub last_vote_root: Option<Hash32>,
    pub delinquent: bool,
}

/// One block as observed (`getBlock`-shaped). `claimed_leader` is
/// `None` when the source does not state a producer (plain RPC);
/// the scheduled leader is then presumed, never "verified".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveBlockObservation {
    pub slot: u64,
    pub root: Hash32,
    pub parent_slot: Option<u64>,
    pub parent_root: Option<Hash32>,
    pub claimed_leader: Option<ValidatorId>,
}

/// One caller-supplied snapshot from one source. `sequence` is the
/// caller's per-source poll counter and must strictly increase.
/// Optional fields mean "not fetched in this poll", never zero:
/// absent commitments/vote accounts keep prior state and are
/// reported with their age instead of being silently refreshed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveClusterSnapshot {
    /// Caller-chosen tag identifying the RPC source (endpoint/node).
    /// The observer pins the first source it is constructed for.
    pub source_tag: u64,
    pub sequence: u64,
    pub epoch: u64,
    pub processed_slot: u64,
    pub confirmed_slot: Option<u64>,
    pub finalized_slot: Option<u64>,
    /// Blockhash/root at `finalized_slot` when the caller fetched
    /// it. Pinning requires both slot and root.
    pub finalized_root: Option<Hash32>,
    /// Schedule for `epoch` (or a future epoch, prefetched).
    pub schedule: Option<ObservedLeaderSchedule>,
    pub vote_accounts: Option<Vec<LiveVoteAccountObservation>>,
    pub blocks: Vec<LiveBlockObservation>,
    /// Caller assertion: `blocks` plus previously supplied blocks
    /// cover every produced block from this slot onward. Skipped
    /// slots are only computed inside this coverage, through the
    /// finalized slot. `None` means coverage is not asserted.
    pub block_coverage_from_slot: Option<u64>,
}

/// Why the observer halted. Halting is permanent for this observer
/// instance: finalized-history contradictions are safety-shaped
/// and must surface to an operator, not be auto-recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum LiveHaltReason {
    /// A finalized root contradicts an earlier finalized pin.
    FinalizedRootConflict {
        slot: u64,
        pinned_root: Hash32,
        observed_root: Hash32,
    },
    /// Known complete ancestry of the finalized root excludes an
    /// earlier finalized pin (the pin slot is jumped over or the
    /// chain anchors without containing it).
    FinalizedAncestryExcludesPin { pin_slot: u64, finalized_slot: u64 },
    /// Finalized ancestry could not be proven to the
    /// previous pin/anchor (missing blocks), proof required.
    FinalizedAncestryUnproven { slot: u64 },
    /// Pin capacity reached; refusing to evict conflict
    /// evidence. Rotate to a new observer with a trusted anchor.
    FinalizedPinCapacityExhausted { slot: u64 },
}

/// One anomaly found while ingesting or accounting. Rejection
/// anomalies leave state untouched; the rest exclude/taint only
/// the affected input. None is silently repaired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveAnomaly {
    /// Snapshot from a source other than the pinned source.
    ForeignSource {
        expected: u64,
        got: u64,
    },
    /// Sequence did not strictly increase (replay or reordering).
    SequenceNotIncreasing {
        last: u64,
        got: u64,
    },
    EpochRegression {
        last: u64,
        got: u64,
    },
    EpochJump {
        from: u64,
        to: u64,
    },
    /// `finalized <= confirmed <= processed` violated.
    CommitmentInversion,
    ProcessedRegression {
        last: u64,
        got: u64,
    },
    ConfirmedRegression {
        last: u64,
        got: u64,
    },
    FinalizedRegression {
        last: u64,
        got: u64,
    },
    /// Processed slot outside the pinned schedule's epoch range.
    EpochSlotMismatch {
        epoch: u64,
        processed_slot: u64,
    },
    /// No pinned schedule for the snapshot epoch: leader checks
    /// are unavailable, not assumed.
    ScheduleMissingForEpoch {
        epoch: u64,
    },
    /// Later schedule for a pinned epoch diverged; pinned kept.
    ScheduleDivergedFromPinned {
        epoch: u64,
        mismatched_slots: u64,
        provenance_matches: bool,
    },
    /// Unknown-provenance schedule refused as a leader gate.
    ScheduleUnknownProvenance {
        epoch: u64,
    },
    /// Schedule for an already-passed epoch; ignored.
    ScheduleForPastEpoch {
        epoch: u64,
        current_epoch: u64,
    },
    /// Schedule shape failed validation; ignored, never adopted.
    ScheduleInvalidShape {
        epoch: u64,
    },
    /// Schedule more than one epoch ahead; refused as a pin so a
    /// far-future schedule cannot poison leader checks.
    ScheduleTooFarFuture {
        epoch: u64,
        current_epoch: u64,
    },
    /// Finalized root supplied without its finalized slot.
    FinalizedRootWithoutSlot,
    /// Finalized block itself was never observed as a block.
    FinalizedBlockNotObserved {
        slot: u64,
    },
    /// Finalized ancestry cannot be checked yet (missing parents).
    FinalizedAncestryUnverified {
        slot: u64,
    },
    /// A block at the pinned finalized slot has a different root.
    BlockConflictsFinalizedPin {
        slot: u64,
        root: Hash32,
    },
    DuplicateValidatorVoteAccounts {
        validator: ValidatorId,
    },
    DuplicateVoteAccountKey {
        vote_account: ValidatorId,
    },
    VoteAccountFromFuture {
        validator: ValidatorId,
    },
    RootAfterLastVote {
        validator: ValidatorId,
    },
    LastVoteRegression {
        validator: ValidatorId,
    },
    RootSlotRegression {
        validator: ValidatorId,
    },
    StakeTotalChangedWithinEpoch {
        epoch: u64,
    },
    /// Claimed leader is not the scheduled leader for the slot.
    BlockWrongLeader {
        slot: u64,
        root: Hash32,
        claimed: ValidatorId,
        expected: ValidatorId,
    },
    /// Two distinct roots observed for one slot (fork or leader
    /// double-proposal shape; unauthenticated, not proof).
    ConflictingBlocksForSlot {
        slot: u64,
    },
    /// Same root re-observed with different slot/parent/leader.
    RootIdentityConflict {
        root: Hash32,
    },
    ParentSlotNotBeforeChild {
        slot: u64,
        root: Hash32,
    },
    BlockFromFuture {
        slot: u64,
        root: Hash32,
    },
    TrackedBlockCapReached,
    /// Observer already halted; snapshot not ingested.
    ObserverHalted,
    /// Processed/finalized jump beyond configured bound.
    SlotJumpTooLarge {
        from: u64,
        to: u64,
    },
    /// Finalized advance without a root; rejected.
    FinalizedAdvanceWithoutRoot {
        slot: u64,
    },
    /// First epoch does not match the trusted anchor.
    TrustedAnchorMismatch {
        expected: u64,
        got: u64,
    },
}

#[derive(Default)]
struct AnomalyCollector {
    sample: Vec<LiveAnomaly>,
    count: usize,
}

impl AnomalyCollector {
    fn push(&mut self, anomaly: LiveAnomaly) {
        self.count += 1;
        if self.sample.len() < MAX_LIVE_ANOMALY_SAMPLE {
            self.sample.push(anomaly);
        }
    }
}

/// Liveness of the observed commitments under the model stall
/// rule. A model observation, not a diagnosis of the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveLiveness {
    /// No finalized slot observed yet.
    UnknownNoFinalized,
    LiveModel,
    /// Processed advanced at least the threshold without finalized
    /// advancing.
    StalledModel,
    Halted,
}

/// Finality/commitment accounting over the current vote-account
/// state. Stake figures are slot arithmetic only (see label):
/// rooted-at-or-past-finalized does not prove root-hash agreement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveFinalityAccounting {
    pub processed_slot: u64,
    pub confirmed_slot: Option<u64>,
    pub finalized_slot: Option<u64>,
    pub confirmed_lag_slots: Option<u64>,
    pub finalized_lag_slots: Option<u64>,
    /// Processed slots advanced since finalized last advanced.
    pub slots_since_finalized_advance: u64,
    pub liveness: LiveLiveness,
    pub vote_account_count: usize,
    /// Slots since vote accounts were refreshed (`None` = never).
    pub vote_accounts_age_slots: Option<u64>,
    pub total_activated_stake: u128,
    pub delinquent_stake: u128,
    pub delinquent_count: usize,
    /// Stake with `root_slot >= finalized_slot` (slot arithmetic).
    pub stake_rooted_at_or_past_finalized: u128,
    pub rooted_basis_points: u64,
    /// Strict `> 2/3` of total activated stake rooted at/past
    /// finalized. Model flag only, not finality evidence.
    pub supermajority_rooted_model: bool,
    /// Stake with `last_vote_slot >= confirmed_slot`.
    pub stake_last_vote_at_or_past_confirmed: u128,
    pub last_vote_basis_points: u64,
    pub supermajority_last_vote_model: bool,
    pub label: &'static str,
}

/// Why a live fork leaf is ineligible in the model ranking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveForkIneligibility {
    WrongLeader,
    /// Ancestor is wrong-leader / slot-conflicting / pin-conflicting.
    TaintedAncestry,
    /// Parent chain has a gap: ancestry cannot be checked.
    IncompleteAncestry,
    /// Does not descend from the pinned finalized root.
    ConflictsFinalizedPin,
    /// Another root occupies the same slot and neither side is
    /// resolved by the finalized pin.
    SlotConflictUnresolved,
    FutureBlock,
}

/// One ranked live fork leaf (model ranking, observe-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveForkLeaf {
    pub root: Hash32,
    pub slot: u64,
    pub subtree_stake: u128,
    pub subtree_basis_points: u64,
    pub eligible: bool,
    pub ineligibility_reasons: Vec<LiveForkIneligibility>,
}

/// Which model rule produced the live fork ranking head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveForkReason {
    OnlyEligibleLeaf,
    HigherSubtreeStake,
    HigherSlotTieBreak,
    LexicographicRootTieBreak,
    NoEligibleLeaf,
    /// Eligible leaves exist but carry zero attributed stake:
    /// refuse to name a leader from nothing.
    ZeroStakeRefusal,
    /// No vote accounts observed yet: no stake to rank by.
    NoStakeObserved,
    Halted,
}

/// Live fork-choice model report. `observed_leader_root` is the
/// ranking head over unauthenticated observations, **not** a
/// chosen fork and never an instruction to build on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveForkChoiceReport {
    pub observed_leader_root: Option<Hash32>,
    pub reason: LiveForkReason,
    /// Eligible leaves first (subtree stake desc, slot desc, root
    /// asc), then ineligible leaves; bounded sample.
    pub ranked_leaves: Vec<LiveForkLeaf>,
    pub leaf_count: usize,
    pub leader_margin_stake: Option<u128>,
    pub total_activated_stake: u128,
    pub counted_stake: u128,
    pub root_attributed_validators: usize,
    pub slot_attributed_validators: usize,
    pub ambiguous_slot_attribution_excluded: usize,
    pub stale_support_excluded: usize,
    pub delinquent_support_excluded: usize,
    pub unknown_support_excluded: usize,
    pub slot_mismatch_support_excluded: usize,
    pub label: &'static str,
}

/// Skipped-slot accounting inside caller-asserted complete block
/// coverage, through the finalized slot only. A skipped slot
/// means no block was observed for a scheduled slot; it does not
/// prove the leader was offline (source/coverage can be wrong).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSkippedSlotsReport {
    pub coverage_from_slot: u64,
    pub through_finalized_slot: u64,
    pub scheduled_slots: u64,
    pub produced_slots: u64,
    pub skipped_slots: u64,
    /// Bounded sample of `(slot, scheduled leader)`, ascending.
    pub skipped_sample: Vec<(u64, ValidatorId)>,
    /// Exact skipped count per scheduled leader, leader-sorted.
    pub skipped_by_leader: Vec<(ValidatorId, u64)>,
    /// Slots in range with no pinned schedule (epoch gap): counted
    /// separately, never assumed produced or skipped.
    pub unscheduled_slots: u64,
    pub label: &'static str,
}

/// Result of ingesting one snapshot. `accepted == false` means
/// state was left untouched (except rejection counters / halt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveIngestReport {
    pub accepted: bool,
    pub halted: Option<LiveHaltReason>,
    pub anomalies: Vec<LiveAnomaly>,
    pub anomaly_count: usize,
    pub epoch: Option<u64>,
    pub processed_slot: Option<u64>,
    pub confirmed_slot: Option<u64>,
    pub finalized_slot: Option<u64>,
    pub finalized_root: Option<Hash32>,
    /// Scheduled leader at the processed slot, when a schedule for
    /// the epoch is pinned. Presumed producer, not verified.
    pub current_leader: Option<ValidatorId>,
    /// First slot after processed with a different scheduled
    /// leader, when known from the pinned schedule.
    pub next_leader_change_slot: Option<u64>,
    pub finality: Option<LiveFinalityAccounting>,
    pub fork_choice: Option<LiveForkChoiceReport>,
    pub skipped: Option<LiveSkippedSlotsReport>,
    pub accepted_snapshots: u64,
    pub rejected_snapshots: u64,
    pub label: &'static str,
}

/// Bound on produced slots retained for skipped-slot accounting
/// (one canonical epoch of slots; oldest pruned first).
pub const MAX_LIVE_PRODUCED_SLOTS: usize = 432_000;

/// Stateful live cluster observer. Observe-only: it casts no
/// votes, signs nothing, and its fork ranking must never decide a
/// real fork. See the section header for the hardening rules.
pub struct LiveClusterObserver {
    source_tag: u64,
    config: LiveObserverConfig,
    halted: Option<LiveHaltReason>,
    last_sequence: Option<u64>,
    epoch: Option<u64>,
    processed_slot: Option<u64>,
    confirmed_slot: Option<u64>,
    finalized_slot: Option<u64>,
    /// Append-only finalized pins by slot (bounded, latest kept).
    finalized_pins: BTreeMap<u64, Hash32>,
    /// First valid schedule per epoch, pinned (bounded epochs).
    schedules: BTreeMap<u64, ObservedLeaderSchedule>,
    vote_accounts: BTreeMap<ValidatorId, LiveVoteAccountObservation>,
    vote_accounts_at_processed: Option<u64>,
    vote_accounts_epoch: Option<u64>,
    /// Validators whose support is excluded (vote/root regression).
    /// Sticky until the high-water mark is re-attained.
    support_excluded: BTreeSet<ValidatorId>,
    /// Per-validator (root, last_vote) high-water marks.
    vote_high_water: BTreeMap<ValidatorId, (Option<u64>, Option<u64>)>,
    blocks: BTreeMap<Hash32, LiveBlockObservation>,
    produced_slots: BTreeSet<u64>,
    block_coverage_from_slot: Option<u64>,
    /// Processed slot when finalized last advanced (stall anchor).
    finalized_advance_anchor: Option<u64>,
    accepted_snapshots: u64,
    rejected_snapshots: u64,
}

impl LiveClusterObserver {
    /// Creates an observer pinned to one source tag. A zero stall
    /// threshold is rejected: it would report a permanent stall.
    pub fn new(source_tag: u64, config: LiveObserverConfig) -> ObserveResult<Self> {
        if config.stall_threshold_slots == 0 {
            return Err(VoteObserveError::InvalidDecisionInput(
                "live stall_threshold_slots must be greater than zero",
            ));
        }
        if config.require_trusted_anchor
            && config.trusted_first_epoch.is_none()
            && config.trusted_finalized_pin.is_none()
        {
            return Err(VoteObserveError::InvalidDecisionInput(
                "trusted anchor required but none configured",
            ));
        }
        let mut finalized_pins = BTreeMap::new();
        if let Some((slot, root)) = config.trusted_finalized_pin {
            finalized_pins.insert(slot, root);
        }
        Ok(Self {
            source_tag,
            config,
            halted: None,
            last_sequence: None,
            epoch: None,
            processed_slot: None,
            confirmed_slot: None,
            finalized_slot: None,
            finalized_pins,
            schedules: BTreeMap::new(),
            vote_accounts: BTreeMap::new(),
            vote_accounts_at_processed: None,
            vote_accounts_epoch: None,
            support_excluded: BTreeSet::new(),
            vote_high_water: BTreeMap::new(),
            blocks: BTreeMap::new(),
            produced_slots: BTreeSet::new(),
            block_coverage_from_slot: None,
            finalized_advance_anchor: None,
            accepted_snapshots: 0,
            rejected_snapshots: 0,
        })
    }

    pub fn source_tag(&self) -> u64 {
        self.source_tag
    }

    pub fn halted(&self) -> Option<LiveHaltReason> {
        self.halted
    }

    pub fn epoch(&self) -> Option<u64> {
        self.epoch
    }

    pub fn processed_slot(&self) -> Option<u64> {
        self.processed_slot
    }

    pub fn confirmed_slot(&self) -> Option<u64> {
        self.confirmed_slot
    }

    pub fn finalized_slot(&self) -> Option<u64> {
        self.finalized_slot
    }

    /// Latest pinned finalized `(slot, root)`, if any.
    pub fn finalized_pin(&self) -> Option<(u64, Hash32)> {
        self.finalized_pins
            .iter()
            .next_back()
            .map(|(slot, root)| (*slot, *root))
    }

    pub fn tracked_block_count(&self) -> usize {
        self.blocks.len()
    }

    pub fn vote_account_count(&self) -> usize {
        self.vote_accounts.len()
    }

    /// Pinned schedule for `epoch`, if one was adopted.
    pub fn pinned_schedule(&self, epoch: u64) -> Option<&ObservedLeaderSchedule> {
        self.schedules.get(&epoch)
    }

    /// Scheduled leader for `slot` from whichever pinned schedule
    /// covers it. Presumed producer, never verified.
    pub fn scheduled_leader_at(&self, slot: u64) -> Option<ValidatorId> {
        self.schedule_covering(slot)
            .and_then(|schedule| schedule.leader_at(slot))
    }

    fn schedule_covering(&self, slot: u64) -> Option<&ObservedLeaderSchedule> {
        self.schedules.values().find(|schedule| {
            slot >= schedule.first_slot
                && schedule
                    .first_slot
                    .checked_add(schedule.slots_per_epoch)
                    .is_some_and(|end| slot < end)
        })
    }

    fn make_report(
        &self,
        accepted: bool,
        anomalies: AnomalyCollector,
        include_accounting: bool,
    ) -> LiveIngestReport {
        let (current_leader, next_leader_change_slot) = match (self.epoch, self.processed_slot) {
            (Some(epoch), Some(processed)) => match self.schedules.get(&epoch) {
                Some(schedule) => {
                    let current = schedule.leader_at(processed);
                    let next_change = current.and_then(|leader| {
                        schedule
                            .windows
                            .iter()
                            .filter(|window| {
                                window.start_slot > processed && window.leader != leader
                            })
                            .map(|window| window.start_slot)
                            .min()
                    });
                    (current, next_change)
                }
                None => (None, None),
            },
            _ => (None, None),
        };
        LiveIngestReport {
            accepted,
            halted: self.halted,
            anomaly_count: anomalies.count,
            anomalies: anomalies.sample,
            epoch: self.epoch,
            processed_slot: self.processed_slot,
            confirmed_slot: self.confirmed_slot,
            finalized_slot: self.finalized_slot,
            finalized_root: self.finalized_pin().map(|(_, root)| root),
            current_leader,
            next_leader_change_slot,
            finality: include_accounting
                .then(|| self.finality_accounting())
                .flatten(),
            fork_choice: include_accounting.then(|| self.fork_choice()),
            skipped: include_accounting
                .then(|| {
                    self.block_coverage_from_slot
                        .and_then(|from| self.skipped_slots(from))
                })
                .flatten(),
            accepted_snapshots: self.accepted_snapshots,
            rejected_snapshots: self.rejected_snapshots,
            label: LIVE_OBSERVATION_LABEL,
        }
    }

    /// Ingests one snapshot. Bounds violations are errors;
    /// consistency anomalies are reported. A rejected snapshot
    /// (`accepted == false`) leaves state untouched and does not
    /// consume its sequence number, so a corrected retry with the
    /// same sequence can still be accepted.
    pub fn ingest(&mut self, snapshot: &LiveClusterSnapshot) -> ObserveResult<LiveIngestReport> {
        if snapshot.blocks.len() > MAX_LIVE_BLOCKS_PER_SNAPSHOT {
            return Err(VoteObserveError::TooManyObservations {
                count: snapshot.blocks.len(),
                max: MAX_LIVE_BLOCKS_PER_SNAPSHOT,
            });
        }
        if let Some(accounts) = &snapshot.vote_accounts
            && accounts.len() > MAX_LIVE_VOTE_ACCOUNTS
        {
            return Err(VoteObserveError::TooManyObservations {
                count: accounts.len(),
                max: MAX_LIVE_VOTE_ACCOUNTS,
            });
        }
        let mut anomalies = AnomalyCollector::default();
        if self.halted.is_some() {
            anomalies.push(LiveAnomaly::ObserverHalted);
            self.rejected_snapshots += 1;
            return Ok(self.make_report(false, anomalies, false));
        }

        // --- Rejection checks: state stays untouched. ---
        let mut reject = false;
        if snapshot.source_tag != self.source_tag {
            anomalies.push(LiveAnomaly::ForeignSource {
                expected: self.source_tag,
                got: snapshot.source_tag,
            });
            reject = true;
        }
        if let Some(last) = self.last_sequence
            && snapshot.sequence <= last
        {
            anomalies.push(LiveAnomaly::SequenceNotIncreasing {
                last,
                got: snapshot.sequence,
            });
            reject = true;
        }
        if let Some(last_epoch) = self.epoch
            && snapshot.epoch < last_epoch
        {
            anomalies.push(LiveAnomaly::EpochRegression {
                last: last_epoch,
                got: snapshot.epoch,
            });
            reject = true;
        }
        let confirmed = snapshot.confirmed_slot;
        let finalized = snapshot.finalized_slot;
        if confirmed.is_some_and(|slot| slot > snapshot.processed_slot)
            || finalized.is_some_and(|slot| slot > snapshot.processed_slot)
            || match (finalized, confirmed) {
                (Some(fin), Some(conf)) => fin > conf,
                _ => false,
            }
        {
            anomalies.push(LiveAnomaly::CommitmentInversion);
            reject = true;
        }
        if let Some(last) = self.processed_slot
            && snapshot.processed_slot < last
        {
            anomalies.push(LiveAnomaly::ProcessedRegression {
                last,
                got: snapshot.processed_slot,
            });
            reject = true;
        }
        if let (Some(last), Some(got)) = (self.confirmed_slot, confirmed)
            && got < last
        {
            anomalies.push(LiveAnomaly::ConfirmedRegression { last, got });
            reject = true;
        }
        if let (Some(last), Some(got)) = (self.finalized_slot, finalized)
            && got < last
        {
            anomalies.push(LiveAnomaly::FinalizedRegression { last, got });
            reject = true;
        }
        // Rejection bounds: jumps and rootless
        // finalized advances are refused, state untouched.
        if self.epoch.is_none()
            && let Some(expected) = self.config.trusted_first_epoch
            && snapshot.epoch != expected
        {
            anomalies.push(LiveAnomaly::TrustedAnchorMismatch {
                expected,
                got: snapshot.epoch,
            });
            reject = true;
        }
        if let Some(last_epoch) = self.epoch
            && snapshot.epoch > last_epoch.saturating_add(self.config.max_epoch_jump)
        {
            anomalies.push(LiveAnomaly::EpochJump {
                from: last_epoch,
                to: snapshot.epoch,
            });
            reject = true;
        }
        if let Some(last) = self.processed_slot
            && snapshot.processed_slot
                > last.saturating_add(self.config.max_processed_advance_slots)
        {
            anomalies.push(LiveAnomaly::SlotJumpTooLarge {
                from: last,
                to: snapshot.processed_slot,
            });
            reject = true;
        }
        if let (Some(last), Some(got)) = (self.finalized_slot, finalized)
            && got > last.saturating_add(self.config.max_finalized_advance_slots)
        {
            anomalies.push(LiveAnomaly::SlotJumpTooLarge {
                from: last,
                to: got,
            });
            reject = true;
        }
        // Any newly claimed finalized slot needs its root;
        // repeating the already-pinned slot needs none.
        if let Some(got) = finalized
            && snapshot.finalized_root.is_none()
            && self.finalized_slot != Some(got)
            && !self.finalized_pins.contains_key(&got)
        {
            anomalies.push(LiveAnomaly::FinalizedAdvanceWithoutRoot { slot: got });
            reject = true;
        }
        // Epoch/slot consistency against the schedule that would
        // gate this epoch (pinned, or the one supplied now).
        let gating_schedule = self.schedules.get(&snapshot.epoch).or_else(|| {
            snapshot
                .schedule
                .as_ref()
                .filter(|schedule| schedule.epoch == snapshot.epoch)
        });
        if let Some(schedule) = gating_schedule {
            let in_range = snapshot.processed_slot >= schedule.first_slot
                && schedule
                    .first_slot
                    .checked_add(schedule.slots_per_epoch)
                    .is_some_and(|end| snapshot.processed_slot < end);
            if !in_range {
                anomalies.push(LiveAnomaly::EpochSlotMismatch {
                    epoch: snapshot.epoch,
                    processed_slot: snapshot.processed_slot,
                });
                reject = true;
            }
        }
        if reject {
            self.rejected_snapshots += 1;
            return Ok(self.make_report(false, anomalies, false));
        }

        // --- Accepted from here: anomalies exclude/taint only. ---
        self.epoch = Some(snapshot.epoch);
        self.processed_slot = Some(snapshot.processed_slot);
        if confirmed.is_some() {
            self.confirmed_slot = confirmed;
        }
        let finalized_advanced = match (self.finalized_slot, finalized) {
            (None, Some(_)) => true,
            (Some(last), Some(got)) => got > last,
            _ => false,
        };
        if finalized.is_some() {
            self.finalized_slot = finalized;
        }
        if self.finalized_advance_anchor.is_none() || finalized_advanced {
            self.finalized_advance_anchor = Some(snapshot.processed_slot);
        }
        if let Some(coverage) = snapshot.block_coverage_from_slot {
            self.block_coverage_from_slot = Some(coverage);
        }

        // Schedule pinning: first valid schedule per epoch wins.
        if let Some(schedule) = &snapshot.schedule {
            self.ingest_schedule(schedule, snapshot.epoch, &mut anomalies);
        }
        // Prune schedules for passed epochs (keep current + next).
        self.schedules.retain(|epoch, _| *epoch >= snapshot.epoch);
        if !self.schedules.contains_key(&snapshot.epoch) {
            anomalies.push(LiveAnomaly::ScheduleMissingForEpoch {
                epoch: snapshot.epoch,
            });
        }

        // Finalized pin (append-only; contradiction halts below,
        // after blocks so ancestry evidence is complete).
        let mut new_pin: Option<(u64, Hash32)> = None;
        match (finalized, snapshot.finalized_root) {
            (Some(slot), Some(root)) => match self.finalized_pins.get(&slot) {
                Some(pinned) if *pinned != root => {
                    self.halted = Some(LiveHaltReason::FinalizedRootConflict {
                        slot,
                        pinned_root: *pinned,
                        observed_root: root,
                    });
                }
                Some(_) => {}
                None => {
                    // Never evict a pin (that erases conflict
                    // evidence). At capacity, halt fail-closed;
                    // rotate with a trusted anchor at the latest pin.
                    if self.finalized_pins.len() >= MAX_LIVE_FINALIZED_PINS {
                        self.halted = Some(LiveHaltReason::FinalizedPinCapacityExhausted { slot });
                    } else {
                        self.finalized_pins.insert(slot, root);
                        new_pin = Some((slot, root));
                    }
                }
            },
            (None, Some(_)) => {
                anomalies.push(LiveAnomaly::FinalizedRootWithoutSlot);
            }
            _ => {}
        }

        if let Some(accounts) = &snapshot.vote_accounts {
            self.ingest_vote_accounts(accounts, snapshot, &mut anomalies);
        }
        self.ingest_blocks(&snapshot.blocks, snapshot, &mut anomalies);

        // Finalized ancestry verification against all retained
        // pins, before pruning removes below-finalized ancestors
        // that the verification walk needs as evidence.
        if self.halted.is_none()
            && let Some((slot, root)) = new_pin
        {
            self.verify_finalized_ancestry(slot, root, &mut anomalies);
        }
        self.prune_blocks();

        self.last_sequence = Some(snapshot.sequence);
        self.accepted_snapshots += 1;
        Ok(self.make_report(true, anomalies, true))
    }

    fn ingest_schedule(
        &mut self,
        schedule: &ObservedLeaderSchedule,
        current_epoch: u64,
        anomalies: &mut AnomalyCollector,
    ) {
        if schedule.epoch < current_epoch {
            anomalies.push(LiveAnomaly::ScheduleForPastEpoch {
                epoch: schedule.epoch,
                current_epoch,
            });
            return;
        }
        if schedule.epoch > current_epoch.saturating_add(1) {
            anomalies.push(LiveAnomaly::ScheduleTooFarFuture {
                epoch: schedule.epoch,
                current_epoch,
            });
            return;
        }
        if schedule.provenance == ScheduleProvenanceObservation::Unknown {
            anomalies.push(LiveAnomaly::ScheduleUnknownProvenance {
                epoch: schedule.epoch,
            });
            return;
        }
        if validate_observed_leader_schedule(schedule).is_err() {
            anomalies.push(LiveAnomaly::ScheduleInvalidShape {
                epoch: schedule.epoch,
            });
            return;
        }
        match self.schedules.get(&schedule.epoch) {
            Some(pinned) => {
                // Both validated; comparison cannot fail on shape.
                if let Ok(comparison) = compare_observed_leader_schedules(pinned, schedule)
                    && (comparison.mismatched_slots > 0
                        || !comparison.provenance_matches
                        || comparison.verdict == LeaderScheduleComparisonVerdict::Incomparable)
                {
                    anomalies.push(LiveAnomaly::ScheduleDivergedFromPinned {
                        epoch: schedule.epoch,
                        mismatched_slots: comparison.mismatched_slots,
                        provenance_matches: comparison.provenance_matches,
                    });
                }
            }
            None => {
                if self.schedules.len() >= MAX_LIVE_SCHEDULE_EPOCHS {
                    // Evict the farthest-future epoch to make room
                    // for a nearer one; never evict current epoch.
                    let farthest = self
                        .schedules
                        .keys()
                        .next_back()
                        .copied()
                        .filter(|epoch| *epoch > schedule.epoch);
                    match farthest {
                        Some(epoch) => {
                            self.schedules.remove(&epoch);
                        }
                        None => return,
                    }
                }
                self.schedules.insert(schedule.epoch, schedule.clone());
            }
        }
    }

    fn ingest_vote_accounts(
        &mut self,
        accounts: &[LiveVoteAccountObservation],
        snapshot: &LiveClusterSnapshot,
        anomalies: &mut AnomalyCollector,
    ) {
        // Merge, never blindly replace. Within an epoch an
        // omitted validator keeps its previous record, a duplicated
        // validator/key keeps its previous record (one injected
        // duplicate cannot disenfranchise an honest validator), a
        // regressed record keeps the previous record and stays
        // support-excluded until its high-water mark is re-attained,
        // and a stake-total change rejects the whole update.
        let same_epoch = self.vote_accounts_epoch == Some(snapshot.epoch);
        let mut validator_counts: BTreeMap<ValidatorId, usize> = BTreeMap::new();
        let mut vote_key_counts: BTreeMap<ValidatorId, usize> = BTreeMap::new();
        for account in accounts {
            *validator_counts.entry(account.validator).or_insert(0) += 1;
            *vote_key_counts.entry(account.vote_account).or_insert(0) += 1;
        }
        // Start from previous map within an epoch (omission-proof);
        // across epochs the new set replaces it (stake may change).
        let mut next: BTreeMap<ValidatorId, LiveVoteAccountObservation> = if same_epoch {
            self.vote_accounts.clone()
        } else {
            BTreeMap::new()
        };
        let mut excluded = self.support_excluded.clone();
        let mut reported_dup_validators: BTreeSet<ValidatorId> = BTreeSet::new();
        let mut reported_dup_keys: BTreeSet<ValidatorId> = BTreeSet::new();
        for account in accounts {
            if validator_counts[&account.validator] > 1 {
                if reported_dup_validators.insert(account.validator) {
                    anomalies.push(LiveAnomaly::DuplicateValidatorVoteAccounts {
                        validator: account.validator,
                    });
                }
                if !same_epoch {
                    next.remove(&account.validator);
                }
                continue;
            }
            if vote_key_counts[&account.vote_account] > 1 {
                if reported_dup_keys.insert(account.vote_account) {
                    anomalies.push(LiveAnomaly::DuplicateVoteAccountKey {
                        vote_account: account.vote_account,
                    });
                }
                continue;
            }
            if account
                .root_slot
                .is_some_and(|slot| slot > snapshot.processed_slot)
                || account
                    .last_vote_slot
                    .is_some_and(|slot| slot > snapshot.processed_slot)
            {
                anomalies.push(LiveAnomaly::VoteAccountFromFuture {
                    validator: account.validator,
                });
                continue;
            }
            if let (Some(root), Some(last_vote)) = (account.root_slot, account.last_vote_slot)
                && root > last_vote
            {
                anomalies.push(LiveAnomaly::RootAfterLastVote {
                    validator: account.validator,
                });
                continue;
            }
            // High-water / regression handling.
            let (hw_root, hw_last) = self
                .vote_high_water
                .get(&account.validator)
                .copied()
                .unwrap_or((None, None));
            let regressed = (hw_last.is_some() && account.last_vote_slot < hw_last)
                || (hw_root.is_some() && account.root_slot < hw_root);
            if regressed {
                if hw_last.is_some() && account.last_vote_slot < hw_last {
                    anomalies.push(LiveAnomaly::LastVoteRegression {
                        validator: account.validator,
                    });
                }
                if hw_root.is_some() && account.root_slot < hw_root {
                    anomalies.push(LiveAnomaly::RootSlotRegression {
                        validator: account.validator,
                    });
                }
                excluded.insert(account.validator);
                // Keep previous record (already in `next` same-epoch;
                // cross-epoch keep it explicitly).
                if let Some(previous) = self.vote_accounts.get(&account.validator) {
                    next.insert(account.validator, *previous);
                }
                continue;
            }
            // Per-validator stake is fixed within an epoch.
            if same_epoch
                && let Some(previous) = self.vote_accounts.get(&account.validator)
                && previous.activated_stake != account.activated_stake
            {
                anomalies.push(LiveAnomaly::StakeTotalChangedWithinEpoch {
                    epoch: snapshot.epoch,
                });
                continue; // previous record already in `next`
            }
            // Re-attained high-water: clear sticky exclusion.
            excluded.remove(&account.validator);
            next.insert(account.validator, *account);
        }
        let previous_total: u128 = self
            .vote_accounts
            .values()
            .map(|account| u128::from(account.activated_stake))
            .sum();
        let next_total: u128 = next
            .values()
            .map(|account| u128::from(account.activated_stake))
            .sum();
        if same_epoch && !self.vote_accounts.is_empty() && previous_total != next_total {
            anomalies.push(LiveAnomaly::StakeTotalChangedWithinEpoch {
                epoch: snapshot.epoch,
            });
            // Reject the update entirely; previous state stands.
            return;
        }
        // Commit high-water marks from accepted records.
        for account in next.values() {
            let entry = self
                .vote_high_water
                .entry(account.validator)
                .or_insert((None, None));
            entry.0 = entry.0.max(account.root_slot);
            entry.1 = entry.1.max(account.last_vote_slot);
        }
        self.vote_accounts = next;
        self.support_excluded = excluded;
        self.vote_accounts_at_processed = Some(snapshot.processed_slot);
        self.vote_accounts_epoch = Some(snapshot.epoch);
    }

    fn ingest_blocks(
        &mut self,
        blocks: &[LiveBlockObservation],
        snapshot: &LiveClusterSnapshot,
        anomalies: &mut AnomalyCollector,
    ) {
        let mut touched_slots: BTreeSet<u64> = BTreeSet::new();
        for block in blocks {
            if block.slot > snapshot.processed_slot {
                anomalies.push(LiveAnomaly::BlockFromFuture {
                    slot: block.slot,
                    root: block.root,
                });
                continue;
            }
            if block.parent_root == Some(block.root)
                || block.parent_slot.is_some_and(|parent| parent >= block.slot)
            {
                anomalies.push(LiveAnomaly::ParentSlotNotBeforeChild {
                    slot: block.slot,
                    root: block.root,
                });
                continue;
            }
            if let Some(existing) = self.blocks.get(&block.root).copied() {
                let compatible = existing.slot == block.slot
                    && existing.parent_slot == block.parent_slot
                    && existing.parent_root == block.parent_root
                    && (existing.claimed_leader.is_none()
                        || block.claimed_leader.is_none()
                        || existing.claimed_leader == block.claimed_leader);
                if !compatible {
                    anomalies.push(LiveAnomaly::RootIdentityConflict { root: block.root });
                    continue;
                }
                if existing.claimed_leader.is_none() && block.claimed_leader.is_some() {
                    self.blocks.insert(block.root, *block);
                }
                continue;
            }
            if self.blocks.len() >= MAX_LIVE_TRACKED_BLOCKS {
                self.prune_blocks();
                if self.blocks.len() >= MAX_LIVE_TRACKED_BLOCKS {
                    anomalies.push(LiveAnomaly::TrackedBlockCapReached);
                    continue;
                }
            }
            self.blocks.insert(block.root, *block);
            self.produced_slots.insert(block.slot);
            while self.produced_slots.len() > MAX_LIVE_PRODUCED_SLOTS {
                let oldest = *self.produced_slots.iter().next().unwrap();
                self.produced_slots.remove(&oldest);
            }
            touched_slots.insert(block.slot);
            if let Some(claimed) = block.claimed_leader
                && let Some(expected) = self.scheduled_leader_at(block.slot)
                && claimed != expected
            {
                anomalies.push(LiveAnomaly::BlockWrongLeader {
                    slot: block.slot,
                    root: block.root,
                    claimed,
                    expected,
                });
            }
            if let Some(pinned) = self.finalized_pins.get(&block.slot)
                && *pinned != block.root
            {
                anomalies.push(LiveAnomaly::BlockConflictsFinalizedPin {
                    slot: block.slot,
                    root: block.root,
                });
            }
        }
        // Slot conflicts among touched slots (exact per slot).
        let mut roots_per_slot: BTreeMap<u64, usize> = BTreeMap::new();
        for block in self.blocks.values() {
            if touched_slots.contains(&block.slot) {
                *roots_per_slot.entry(block.slot).or_insert(0) += 1;
            }
        }
        for (slot, count) in roots_per_slot {
            if count > 1 {
                anomalies.push(LiveAnomaly::ConflictingBlocksForSlot { slot });
            }
        }
    }

    /// Prunes blocks below the finalized slot, retaining the
    /// ancestry chain of the latest pin down to the previous pin
    /// so conflict/ancestry evidence survives pruning.
    fn prune_blocks(&mut self) {
        let Some(finalized) = self.finalized_slot else {
            return;
        };
        let mut retain_roots: BTreeSet<Hash32> = BTreeSet::new();
        if let Some((pin_slot, pin_root)) = self.finalized_pin() {
            let previous_pin_slot = self
                .finalized_pins
                .keys()
                .rev()
                .nth(1)
                .copied()
                .unwrap_or(pin_slot);
            let mut cursor = self.blocks.get(&pin_root).copied();
            let mut guard = 0usize;
            while let Some(block) = cursor {
                guard += 1;
                if guard > MAX_LIVE_TRACKED_BLOCKS + 1 {
                    break;
                }
                retain_roots.insert(block.root);
                if block.slot <= previous_pin_slot {
                    break;
                }
                cursor = block
                    .parent_root
                    .and_then(|parent| self.blocks.get(&parent).copied());
            }
        }
        self.blocks
            .retain(|root, block| block.slot >= finalized || retain_roots.contains(root));
    }

    fn verify_finalized_ancestry(
        &mut self,
        slot: u64,
        root: Hash32,
        anomalies: &mut AnomalyCollector,
    ) {
        // Unproven ancestry halts when proof is required.
        let unproven = |this: &mut Self, anomalies: &mut AnomalyCollector| {
            if this.config.require_finalized_ancestry_proof {
                this.halted = Some(LiveHaltReason::FinalizedAncestryUnproven { slot });
            } else {
                anomalies.push(LiveAnomaly::FinalizedAncestryUnverified { slot });
            }
        };
        let Some(mut current) = self.blocks.get(&root).copied() else {
            anomalies.push(LiveAnomaly::FinalizedBlockNotObserved { slot });
            unproven(self, anomalies);
            return;
        };
        if current.slot != slot {
            self.halted = Some(LiveHaltReason::FinalizedRootConflict {
                slot,
                pinned_root: root,
                observed_root: current.root,
            });
            return;
        }
        let earlier_pins: Vec<(u64, Hash32)> = self
            .finalized_pins
            .iter()
            .filter(|(pin_slot, _)| **pin_slot < slot)
            .map(|(s, r)| (*s, *r))
            .collect();
        let mut guard = 0usize;
        loop {
            guard += 1;
            if guard > MAX_LIVE_TRACKED_BLOCKS + 1 {
                unproven(self, anomalies);
                return;
            }
            if let Some(pinned) = self.finalized_pins.get(&current.slot)
                && *pinned != current.root
            {
                self.halted = Some(LiveHaltReason::FinalizedRootConflict {
                    slot: current.slot,
                    pinned_root: *pinned,
                    observed_root: current.root,
                });
                return;
            }
            // Reached the nearest earlier pin: ancestry proven.
            if current.slot < slot
                && earlier_pins.last().is_some_and(|(pin_slot, pin_root)| {
                    *pin_slot == current.slot && *pin_root == current.root
                })
            {
                return;
            }
            match current.parent_root {
                None => {
                    if current.parent_slot.is_some() {
                        unproven(self, anomalies);
                        return;
                    }
                    if let Some(pin_slot) = self.first_pin_missed_by_chain(slot, root) {
                        self.halted = Some(LiveHaltReason::FinalizedAncestryExcludesPin {
                            pin_slot,
                            finalized_slot: slot,
                        });
                    }
                    return;
                }
                Some(parent_root) => {
                    if let Some(parent_slot) = current.parent_slot
                        && let Some(pin_slot) = self
                            .finalized_pins
                            .keys()
                            .find(|pin_slot| **pin_slot > parent_slot && **pin_slot < current.slot)
                            .copied()
                    {
                        self.halted = Some(LiveHaltReason::FinalizedAncestryExcludesPin {
                            pin_slot,
                            finalized_slot: slot,
                        });
                        return;
                    }
                    match self.blocks.get(&parent_root).copied() {
                        Some(parent) => {
                            if parent.slot >= current.slot {
                                unproven(self, anomalies);
                                return;
                            }
                            current = parent;
                        }
                        None => {
                            unproven(self, anomalies);
                            return;
                        }
                    }
                }
            }
        }
    }

    fn first_pin_missed_by_chain(&self, slot: u64, root: Hash32) -> Option<u64> {
        let mut visited: BTreeSet<u64> = BTreeSet::new();
        let mut current = self.blocks.get(&root).copied();
        while let Some(block) = current {
            visited.insert(block.slot);
            current = block
                .parent_root
                .and_then(|parent| self.blocks.get(&parent).copied());
        }
        self.finalized_pins
            .keys()
            .filter(|pin_slot| **pin_slot < slot)
            .find(|pin_slot| !visited.contains(pin_slot))
            .copied()
    }
}

impl LiveClusterObserver {
    /// Commitment/finality accounting over current state. `None`
    /// before the first accepted snapshot.
    pub fn finality_accounting(&self) -> Option<LiveFinalityAccounting> {
        let processed = self.processed_slot?;
        let total: u128 = self
            .vote_accounts
            .values()
            .map(|account| u128::from(account.activated_stake))
            .sum();
        let delinquent_stake: u128 = self
            .vote_accounts
            .values()
            .filter(|account| account.delinquent)
            .map(|account| u128::from(account.activated_stake))
            .sum();
        let rooted: u128 = match self.finalized_slot {
            Some(finalized) => self
                .vote_accounts
                .values()
                .filter(|account| account.root_slot.is_some_and(|root| root >= finalized))
                .map(|account| u128::from(account.activated_stake))
                .sum(),
            None => 0,
        };
        let last_vote: u128 = match self.confirmed_slot {
            Some(confirmed) => self
                .vote_accounts
                .values()
                .filter(|account| account.last_vote_slot.is_some_and(|slot| slot >= confirmed))
                .map(|account| u128::from(account.activated_stake))
                .sum(),
            None => 0,
        };
        let slots_since = self
            .finalized_advance_anchor
            .map(|anchor| processed.saturating_sub(anchor))
            .unwrap_or(0);
        let liveness = if self.halted.is_some() {
            LiveLiveness::Halted
        } else if self.finalized_slot.is_none() {
            LiveLiveness::UnknownNoFinalized
        } else if slots_since >= self.config.stall_threshold_slots {
            LiveLiveness::StalledModel
        } else {
            LiveLiveness::LiveModel
        };
        // Strict supermajority: stake * 3 > total * 2.
        let supermajority =
            |stake: u128| total > 0 && stake.saturating_mul(3) > total.saturating_mul(2);
        Some(LiveFinalityAccounting {
            processed_slot: processed,
            confirmed_slot: self.confirmed_slot,
            finalized_slot: self.finalized_slot,
            confirmed_lag_slots: self
                .confirmed_slot
                .map(|slot| processed.saturating_sub(slot)),
            finalized_lag_slots: self
                .finalized_slot
                .map(|slot| processed.saturating_sub(slot)),
            slots_since_finalized_advance: slots_since,
            liveness,
            vote_account_count: self.vote_accounts.len(),
            vote_accounts_age_slots: self
                .vote_accounts_at_processed
                .map(|at| processed.saturating_sub(at)),
            total_activated_stake: total,
            delinquent_stake,
            delinquent_count: self
                .vote_accounts
                .values()
                .filter(|account| account.delinquent)
                .count(),
            stake_rooted_at_or_past_finalized: rooted,
            rooted_basis_points: basis_points(rooted, total),
            supermajority_rooted_model: supermajority(rooted),
            stake_last_vote_at_or_past_confirmed: last_vote,
            last_vote_basis_points: basis_points(last_vote, total),
            supermajority_last_vote_model: supermajority(last_vote),
            label: LIVE_OBSERVATION_LABEL,
        })
    }

    /// Live fork-choice model ranking over tracked blocks and
    /// vote-account support. Observe-only; see
    /// [`LiveForkChoiceReport`].
    pub fn fork_choice(&self) -> LiveForkChoiceReport {
        let total: u128 = self
            .vote_accounts
            .values()
            .map(|account| u128::from(account.activated_stake))
            .sum();
        let empty = |reason: LiveForkReason| LiveForkChoiceReport {
            observed_leader_root: None,
            reason,
            ranked_leaves: Vec::new(),
            leaf_count: 0,
            leader_margin_stake: None,
            total_activated_stake: total,
            counted_stake: 0,
            root_attributed_validators: 0,
            slot_attributed_validators: 0,
            ambiguous_slot_attribution_excluded: 0,
            stale_support_excluded: 0,
            delinquent_support_excluded: 0,
            unknown_support_excluded: 0,
            slot_mismatch_support_excluded: 0,
            label: LIVE_OBSERVATION_LABEL,
        };
        if self.halted.is_some() {
            return empty(LiveForkReason::Halted);
        }
        if self.vote_accounts.is_empty() || total == 0 {
            return empty(LiveForkReason::NoStakeObserved);
        }
        let processed = self.processed_slot.unwrap_or(0);

        // Slot conflicts and pin ancestry.
        let mut roots_per_slot: BTreeMap<u64, usize> = BTreeMap::new();
        for block in self.blocks.values() {
            *roots_per_slot.entry(block.slot).or_insert(0) += 1;
        }
        let pin = self.finalized_pin();
        let mut pin_ancestors: BTreeSet<Hash32> = BTreeSet::new();
        if let Some((_, pin_root)) = pin {
            let mut cursor = Some(pin_root);
            let mut guard = 0usize;
            while let Some(root) = cursor {
                guard += 1;
                if guard > MAX_LIVE_TRACKED_BLOCKS + 1 || !pin_ancestors.insert(root) {
                    break;
                }
                cursor = self.blocks.get(&root).and_then(|block| block.parent_root);
            }
        }

        #[derive(Clone, Copy, Default)]
        struct Status {
            tainted: bool,
            incomplete: bool,
            reaches_pin: bool,
            anchored_without_pin: bool,
        }
        let own_tainted = |block: &LiveBlockObservation| -> bool {
            let wrong_leader = match block.claimed_leader {
                Some(claimed) => self
                    .scheduled_leader_at(block.slot)
                    .is_some_and(|expected| expected != claimed),
                None => false,
            };
            let slot_conflict = roots_per_slot
                .get(&block.slot)
                .is_some_and(|count| *count > 1)
                && !pin_ancestors.contains(&block.root);
            let pin_conflict = pin.is_some_and(|(pin_slot, pin_root)| {
                block.slot == pin_slot && block.root != pin_root
            });
            wrong_leader || slot_conflict || pin_conflict
        };
        // Memoised ancestry status, iterative with path folding.
        let mut status: BTreeMap<Hash32, Status> = BTreeMap::new();
        for root in self.blocks.keys().copied().collect::<Vec<_>>() {
            if status.contains_key(&root) {
                continue;
            }
            let mut path: Vec<LiveBlockObservation> = Vec::new();
            let mut cursor = Some(root);
            let mut base = Status::default();
            while let Some(current_root) = cursor {
                if let Some(known) = status.get(&current_root) {
                    base = *known;
                    break;
                }
                let Some(block) = self.blocks.get(&current_root).copied() else {
                    base = Status {
                        incomplete: true,
                        ..Status::default()
                    };
                    break;
                };
                if pin.is_some_and(|(_, pin_root)| pin_root == block.root) {
                    base = Status {
                        tainted: own_tainted(&block),
                        reaches_pin: true,
                        ..Status::default()
                    };
                    status.insert(block.root, base);
                    break;
                }
                if path.iter().any(|seen| seen.root == block.root)
                    || path.len() > MAX_LIVE_TRACKED_BLOCKS
                {
                    base = Status {
                        incomplete: true,
                        tainted: true,
                        ..Status::default()
                    };
                    break;
                }
                path.push(block);
                match block.parent_root {
                    None => {
                        base = Status {
                            anchored_without_pin: pin.is_some(),
                            incomplete: block.parent_slot.is_some(),
                            ..Status::default()
                        };
                        break;
                    }
                    Some(parent_root) => {
                        let parent_slot_ok = self
                            .blocks
                            .get(&parent_root)
                            .is_none_or(|parent| parent.slot < block.slot);
                        if !parent_slot_ok {
                            base = Status {
                                incomplete: true,
                                tainted: true,
                                ..Status::default()
                            };
                            break;
                        }
                        cursor = Some(parent_root);
                    }
                }
            }
            // Fold from the ancestor end back down to `root`.
            let mut acc = base;
            for block in path.iter().rev() {
                acc = Status {
                    tainted: acc.tainted || own_tainted(block),
                    incomplete: acc.incomplete,
                    reaches_pin: acc.reaches_pin,
                    anchored_without_pin: acc.anchored_without_pin,
                };
                status.insert(block.root, acc);
            }
        }

        // Support attribution.
        let mut direct_stake: BTreeMap<Hash32, u128> = BTreeMap::new();
        let mut counted_stake: u128 = 0;
        let mut root_attributed = 0usize;
        let mut slot_attributed = 0usize;
        let mut ambiguous = 0usize;
        let mut stale = 0usize;
        let mut delinquent_excluded = 0usize;
        let mut unknown = 0usize;
        let mut slot_mismatch = 0usize;
        let mut blocks_by_slot: BTreeMap<u64, Vec<Hash32>> = BTreeMap::new();
        for block in self.blocks.values() {
            blocks_by_slot
                .entry(block.slot)
                .or_default()
                .push(block.root);
        }
        for account in self.vote_accounts.values() {
            let Some(last_vote_slot) = account.last_vote_slot else {
                unknown += 1;
                continue;
            };
            if account.delinquent {
                delinquent_excluded += 1;
                continue;
            }
            if self.support_excluded.contains(&account.validator)
                || last_vote_slot > processed
                || processed - last_vote_slot > self.config.max_vote_age_slots
            {
                stale += 1;
                continue;
            }
            let target = match account.last_vote_root {
                Some(root) => match self.blocks.get(&root) {
                    Some(block) if block.slot == last_vote_slot => {
                        root_attributed += 1;
                        Some(root)
                    }
                    Some(_) => {
                        slot_mismatch += 1;
                        None
                    }
                    None => {
                        unknown += 1;
                        None
                    }
                },
                None => match blocks_by_slot.get(&last_vote_slot) {
                    Some(roots) if roots.len() == 1 => {
                        slot_attributed += 1;
                        Some(roots[0])
                    }
                    Some(_) => {
                        ambiguous += 1;
                        None
                    }
                    None => {
                        unknown += 1;
                        None
                    }
                },
            };
            if let Some(root) = target {
                let stake = u128::from(account.activated_stake);
                counted_stake += stake;
                *direct_stake.entry(root).or_insert(0) += stake;
            }
        }

        // Subtree propagation in descending slot order.
        let mut subtree: BTreeMap<Hash32, u128> = self
            .blocks
            .keys()
            .map(|root| (*root, direct_stake.get(root).copied().unwrap_or(0)))
            .collect();
        let mut descending: Vec<LiveBlockObservation> = self.blocks.values().copied().collect();
        descending.sort_by_key(|block| std::cmp::Reverse(block.slot));
        for block in &descending {
            if let Some(parent_root) = block.parent_root {
                let stake = subtree.get(&block.root).copied().unwrap_or(0);
                if let Some(parent_total) = subtree.get_mut(&parent_root) {
                    *parent_total += stake;
                }
            }
        }

        let has_child: BTreeSet<Hash32> = self
            .blocks
            .values()
            .filter_map(|block| block.parent_root)
            .collect();
        let mut leaves: Vec<LiveForkLeaf> = Vec::new();
        for block in self.blocks.values() {
            if has_child.contains(&block.root) {
                continue;
            }
            let block_status = status.get(&block.root).copied().unwrap_or_default();
            let mut reasons: Vec<LiveForkIneligibility> = Vec::new();
            if block.slot > processed {
                reasons.push(LiveForkIneligibility::FutureBlock);
            }
            let wrong_leader = match block.claimed_leader {
                Some(claimed) => self
                    .scheduled_leader_at(block.slot)
                    .is_some_and(|expected| expected != claimed),
                None => false,
            };
            if wrong_leader {
                reasons.push(LiveForkIneligibility::WrongLeader);
            } else if block_status.tainted {
                // Own slot-conflict is distinguished below; any
                // other taint (own pin conflict or ancestor taint)
                // reads as tainted ancestry for the leaf.
                let own_slot_conflict = roots_per_slot
                    .get(&block.slot)
                    .is_some_and(|count| *count > 1)
                    && !pin_ancestors.contains(&block.root);
                if own_slot_conflict {
                    reasons.push(LiveForkIneligibility::SlotConflictUnresolved);
                } else {
                    reasons.push(LiveForkIneligibility::TaintedAncestry);
                }
            }
            if block_status.incomplete {
                reasons.push(LiveForkIneligibility::IncompleteAncestry);
            }
            if pin.is_some() && !block_status.reaches_pin && block_status.anchored_without_pin {
                reasons.push(LiveForkIneligibility::ConflictsFinalizedPin);
            }
            let stake = subtree.get(&block.root).copied().unwrap_or(0);
            leaves.push(LiveForkLeaf {
                root: block.root,
                slot: block.slot,
                subtree_stake: stake,
                subtree_basis_points: basis_points(stake, total),
                eligible: reasons.is_empty(),
                ineligibility_reasons: reasons,
            });
        }
        leaves.sort_by(|a, b| {
            b.eligible
                .cmp(&a.eligible)
                .then_with(|| b.subtree_stake.cmp(&a.subtree_stake))
                .then_with(|| b.slot.cmp(&a.slot))
                .then_with(|| a.root.cmp(&b.root))
        });
        let leaf_count = leaves.len();
        let eligible: Vec<&LiveForkLeaf> = leaves.iter().filter(|leaf| leaf.eligible).collect();
        let (observed_leader_root, reason, leader_margin_stake) = match eligible.first() {
            None => (None, LiveForkReason::NoEligibleLeaf, None),
            Some(leader) if leader.subtree_stake == 0 => {
                (None, LiveForkReason::ZeroStakeRefusal, None)
            }
            Some(leader) => {
                let runner_up = eligible.get(1);
                let margin = leader
                    .subtree_stake
                    .saturating_sub(runner_up.map(|leaf| leaf.subtree_stake).unwrap_or(0));
                let reason = match runner_up {
                    None => LiveForkReason::OnlyEligibleLeaf,
                    Some(runner) if leader.subtree_stake != runner.subtree_stake => {
                        LiveForkReason::HigherSubtreeStake
                    }
                    Some(runner) if leader.slot != runner.slot => {
                        LiveForkReason::HigherSlotTieBreak
                    }
                    Some(_) => LiveForkReason::LexicographicRootTieBreak,
                };
                (Some(leader.root), reason, Some(margin))
            }
        };
        leaves.truncate(MAX_LIVE_RANKED_LEAVES);
        LiveForkChoiceReport {
            observed_leader_root,
            reason,
            ranked_leaves: leaves,
            leaf_count,
            leader_margin_stake,
            total_activated_stake: total,
            counted_stake,
            root_attributed_validators: root_attributed,
            slot_attributed_validators: slot_attributed,
            ambiguous_slot_attribution_excluded: ambiguous,
            stale_support_excluded: stale,
            delinquent_support_excluded: delinquent_excluded,
            unknown_support_excluded: unknown,
            slot_mismatch_support_excluded: slot_mismatch,
            label: LIVE_OBSERVATION_LABEL,
        }
    }

    /// Skipped-slot accounting from `coverage_from_slot` through
    /// the finalized slot. `None` when no finalized slot is known
    /// or coverage starts after it. Exact counts by interval
    /// arithmetic over pinned schedules; never per-slot over the
    /// whole range (the sample scan is bounded by sample size).
    pub fn skipped_slots(&self, coverage_from_slot: u64) -> Option<LiveSkippedSlotsReport> {
        let through = self.finalized_slot?;
        if coverage_from_slot > through {
            return None;
        }
        let range_start = coverage_from_slot;
        let range_end = through.checked_add(1)?; // exclusive
        let produced_in_range = self.produced_slots.range(range_start..range_end).count() as u64;
        let mut scheduled_slots: u64 = 0;
        let mut produced_scheduled: u64 = 0;
        let mut skipped_by_leader_map: BTreeMap<ValidatorId, u64> = BTreeMap::new();
        let mut skipped_sample: Vec<(u64, ValidatorId)> = Vec::new();
        // Segments from pinned schedules, clipped to the range and
        // to not-yet-accounted slots (first schedule wins overlaps).
        let mut accounted_until = range_start;
        let mut schedules: Vec<&ObservedLeaderSchedule> = self.schedules.values().collect();
        schedules.sort_by_key(|schedule| schedule.first_slot);
        for schedule in schedules {
            let seg_start = schedule.first_slot.max(range_start).max(accounted_until);
            let seg_end = schedule
                .first_slot
                .saturating_add(schedule.slots_per_epoch)
                .min(range_end);
            if seg_start >= seg_end {
                continue;
            }
            scheduled_slots += seg_end - seg_start;
            produced_scheduled += self.produced_slots.range(seg_start..seg_end).count() as u64;
            for window in &schedule.windows {
                let win_start = window.start_slot.max(seg_start);
                let win_end = window
                    .start_slot
                    .saturating_add(window.slot_count)
                    .min(seg_end);
                if win_start >= win_end {
                    continue;
                }
                let produced = self.produced_slots.range(win_start..win_end).count() as u64;
                let skipped = (win_end - win_start).saturating_sub(produced);
                if skipped > 0 {
                    *skipped_by_leader_map.entry(window.leader).or_insert(0) += skipped;
                }
            }
            // Bounded sample: walk gaps between produced slots.
            if skipped_sample.len() < MAX_LIVE_SKIPPED_SAMPLE {
                let mut cursor = seg_start;
                for produced in self.produced_slots.range(seg_start..seg_end) {
                    let mut slot = cursor;
                    while slot < *produced && skipped_sample.len() < MAX_LIVE_SKIPPED_SAMPLE {
                        if let Some(leader) = schedule.leader_at(slot) {
                            skipped_sample.push((slot, leader));
                        }
                        slot += 1;
                    }
                    cursor = produced.saturating_add(1);
                    if skipped_sample.len() >= MAX_LIVE_SKIPPED_SAMPLE {
                        break;
                    }
                }
                let mut slot = cursor;
                while slot < seg_end && skipped_sample.len() < MAX_LIVE_SKIPPED_SAMPLE {
                    if let Some(leader) = schedule.leader_at(slot) {
                        skipped_sample.push((slot, leader));
                    }
                    slot += 1;
                }
            }
            accounted_until = accounted_until.max(seg_end);
        }
        let range_len = range_end - range_start;
        Some(LiveSkippedSlotsReport {
            coverage_from_slot,
            through_finalized_slot: through,
            scheduled_slots,
            produced_slots: produced_in_range,
            skipped_slots: scheduled_slots.saturating_sub(produced_scheduled),
            skipped_sample,
            skipped_by_leader: skipped_by_leader_map.into_iter().collect(),
            unscheduled_slots: range_len.saturating_sub(scheduled_slots),
            label: LIVE_OBSERVATION_LABEL,
        })
    }
}

/// Verdict of a cross-source live snapshot comparison. Agreement
/// between two unauthenticated sources is not truth; disagreement
/// on finalized history is safety-shaped and must halt trust in
/// at least one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveSourceComparisonVerdict {
    /// Same epoch/commitments/finalized pin (processed may lag).
    Agree,
    /// Sources disagree on non-finalized observations.
    Divergent,
    /// Finalized slot/root conflict between sources.
    FinalizedConflict,
    /// Epochs differ: snapshots are not directly comparable.
    IncomparableEpoch,
}

/// Cross-source comparison of two live snapshots (pure function;
/// neither snapshot is ingested or trusted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSourceComparison {
    pub verdict: LiveSourceComparisonVerdict,
    pub epoch_a: u64,
    pub epoch_b: u64,
    /// `a.processed - b.processed` (signed lag of b behind a).
    pub processed_delta: i128,
    pub confirmed_delta: Option<i128>,
    pub finalized_delta: Option<i128>,
    pub finalized_root_conflict: bool,
    /// Schedule comparison when both snapshots carry one.
    pub schedule: Option<LeaderScheduleComparison>,
    pub vote_account_count_a: Option<usize>,
    pub vote_account_count_b: Option<usize>,
    pub total_activated_stake_a: Option<u128>,
    pub total_activated_stake_b: Option<u128>,
    pub label: &'static str,
}

fn live_stake_total(accounts: &Option<Vec<LiveVoteAccountObservation>>) -> Option<u128> {
    accounts.as_ref().map(|accounts| {
        accounts
            .iter()
            .map(|account| u128::from(account.activated_stake))
            .sum()
    })
}

/// Compares two snapshots from (presumably) different sources.
/// Finalized conflict is checked first and dominates: same
/// finalized slot with different roots, or a finalized root whose
/// slot is behind the other source's finalized slot with a
/// different root at that slot when both roots are known.
pub fn compare_live_snapshots(
    a: &LiveClusterSnapshot,
    b: &LiveClusterSnapshot,
) -> ObserveResult<LiveSourceComparison> {
    let schedule = match (&a.schedule, &b.schedule) {
        (Some(schedule_a), Some(schedule_b)) => {
            Some(compare_observed_leader_schedules(schedule_a, schedule_b)?)
        }
        _ => None,
    };
    let finalized_root_conflict = match (
        a.finalized_slot,
        a.finalized_root,
        b.finalized_slot,
        b.finalized_root,
    ) {
        (Some(slot_a), Some(root_a), Some(slot_b), Some(root_b)) => {
            slot_a == slot_b && root_a != root_b
        }
        _ => false,
    };
    let delta = |x: Option<u64>, y: Option<u64>| match (x, y) {
        (Some(x), Some(y)) => Some(i128::from(x) - i128::from(y)),
        _ => None,
    };
    let verdict = if finalized_root_conflict {
        LiveSourceComparisonVerdict::FinalizedConflict
    } else if a.epoch != b.epoch {
        LiveSourceComparisonVerdict::IncomparableEpoch
    } else if schedule.as_ref().is_some_and(|comparison| {
        comparison.mismatched_slots > 0
            || comparison.verdict == LeaderScheduleComparisonVerdict::Incomparable
    }) || delta(a.confirmed_slot, b.confirmed_slot).is_some_and(|d| d != 0)
        || delta(a.finalized_slot, b.finalized_slot).is_some_and(|d| d != 0)
    {
        LiveSourceComparisonVerdict::Divergent
    } else {
        LiveSourceComparisonVerdict::Agree
    };
    Ok(LiveSourceComparison {
        verdict,
        epoch_a: a.epoch,
        epoch_b: b.epoch,
        processed_delta: i128::from(a.processed_slot) - i128::from(b.processed_slot),
        confirmed_delta: delta(a.confirmed_slot, b.confirmed_slot),
        finalized_delta: delta(a.finalized_slot, b.finalized_slot),
        finalized_root_conflict,
        schedule,
        vote_account_count_a: a.vote_accounts.as_ref().map(Vec::len),
        vote_account_count_b: b.vote_accounts.as_ref().map(Vec::len),
        total_activated_stake_a: live_stake_total(&a.vote_accounts),
        total_activated_stake_b: live_stake_total(&b.vote_accounts),
        label: LIVE_OBSERVATION_LABEL,
    })
}

impl LiveClusterObserver {
    /// Upcoming leader windows from the processed slot, bounded
    /// by `max_windows` (clamped to 1,024). Windows are clipped to
    /// start at the processed slot. Empty when no schedule for the
    /// current epoch is pinned. Presumed producers, not verified.
    pub fn upcoming_leader_windows(&self, max_windows: usize) -> Vec<ObservedLeaderWindow> {
        let (Some(epoch), Some(processed)) = (self.epoch, self.processed_slot) else {
            return Vec::new();
        };
        let Some(schedule) = self.schedules.get(&epoch) else {
            return Vec::new();
        };
        let limit = max_windows.min(1_024);
        let mut out: Vec<ObservedLeaderWindow> = Vec::new();
        for window in &schedule.windows {
            if out.len() >= limit {
                break;
            }
            let end = window.start_slot.saturating_add(window.slot_count);
            if end <= processed {
                continue;
            }
            let start = window.start_slot.max(processed);
            out.push(ObservedLeaderWindow {
                start_slot: start,
                slot_count: end - start,
                leader: window.leader,
            });
        }
        out
    }
}

impl LiveClusterObserver {
    /// Seeds a pinned schedule before any snapshot (e.g. from a
    /// previously validated epoch schedule). Same rules as
    /// snapshot schedule pinning: unknown provenance and invalid
    /// shape are errors; an already-pinned epoch keeps its first
    /// schedule and returns `Ok(false)` when the seed diverges,
    /// `Ok(true)` when it matches or was adopted.
    pub fn seed_pinned_schedule(
        &mut self,
        schedule: ObservedLeaderSchedule,
    ) -> ObserveResult<bool> {
        if schedule.provenance == ScheduleProvenanceObservation::Unknown {
            return Err(VoteObserveError::InvalidLeaderSchedule(
                "unknown-provenance schedule must not gate leader validity",
            ));
        }
        validate_observed_leader_schedule(&schedule)?;
        match self.schedules.get(&schedule.epoch) {
            Some(pinned) => {
                let comparison = compare_observed_leader_schedules(pinned, &schedule)?;
                Ok(comparison.mismatched_slots == 0
                    && comparison.provenance_matches
                    && comparison.verdict != LeaderScheduleComparisonVerdict::Incomparable)
            }
            None => {
                if self.schedules.len() >= MAX_LIVE_SCHEDULE_EPOCHS {
                    return Ok(false);
                }
                self.schedules.insert(schedule.epoch, schedule);
                Ok(true)
            }
        }
    }
}

// ---------------------------------------------------------------------
// Vote-account admin workflow validation (preflight model)
// ---------------------------------------------------------------------
//
// In simple words: a vote account has three different keys. The node
// identity is the hot key on the validator machine. The authorized
// voter signs votes. The authorized withdrawer is the cold key that
// controls commission and can take lamports out. The dangerous
// mistakes are mixing these keys up: letting the hot voter key rotate
// the withdrawer, raising commission to 100% in one step, withdrawing
// below the rent-exempt floor, or rotating an authority to a key
// nobody proved they control (a typo there can lose the account).
//
// This section is a deterministic, offline *preflight* validator over
// caller-supplied state, accounts, and signer flags. It holds no
// keys, verifies no signatures, sends nothing, and moves no funds:
// `is_signer` flags are caller assertions, so a passing report proves
// the authorization *rule* was followed, not that anyone signed.
// Rules that are stricter than the canonical vote program (authority
// separation, checked withdrawer rotation, commission-increase caps)
// are operator safety *policy* in [`VoteWorkflowPolicy`], labelled as
// such; they are not claimed to be canonical program behaviour, and
// no Agave differential exists for this section. Seed-derived
// authorities fail closed: this module cannot derive the seeded
// address, so it refuses to bless a rotation it cannot check.
// Commission-bps / InitializeAccountV2 (discriminants 16+) remain
// unknown to this parser; see [`OBSERVATION_BLOCKERS`].

/// Label attached to every vote-workflow report.
pub const VOTE_WORKFLOW_LABEL: &str = "vote-account admin workflow preflight only: \
    caller-supplied state and signer flags, no keys held, no signatures verified, \
    no transaction sent, policy rules are operator safety policy not canonical \
    program behaviour, no Agave differential";

/// Canonical commission encoding bound: whole percent, `0..=100`.
pub const MAX_COMMISSION_PERCENT: u8 = 100;
/// Canonical seed length bound for seed-derived authorities.
pub const MAX_AUTHORITY_SEED_BYTES: usize = 32;

const ZERO_KEY: Hash32 = [0u8; 32];

/// Which vote-account authority a rotation targets. Discriminants
/// pinned to the nested `VoteAuthorize` enum (`0 = Voter`,
/// `1 = Withdrawer`) in the same published source as the instruction
/// discriminants above.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VoteAuthorityRole {
    Voter,
    Withdrawer,
}

impl VoteAuthorityRole {
    pub fn from_discriminant(discriminant: u32) -> Option<Self> {
        match discriminant {
            0 => Some(VoteAuthorityRole::Voter),
            1 => Some(VoteAuthorityRole::Withdrawer),
            _ => None,
        }
    }
}

/// One parsed vote-account admin (non-vote) instruction. Simple-vote
/// kinds parse to `None` via [`parse_vote_admin_instruction_data`];
/// use [`parse_vote_instruction_data`] for those.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoteAdminAction {
    InitializeAccount {
        node_identity: Hash32,
        authorized_voter: Hash32,
        authorized_withdrawer: Hash32,
        commission_percent: u8,
    },
    /// `checked` variants additionally require the *new* authority to
    /// sign, proving the destination key is controlled before the
    /// rotation lands.
    Authorize {
        role: VoteAuthorityRole,
        new_authority: Hash32,
        checked: bool,
    },
    AuthorizeWithSeed {
        role: VoteAuthorityRole,
        owner: Hash32,
        seed: String,
        /// `None` for the checked variant (new authority is an
        /// account, not instruction data).
        new_authority: Option<Hash32>,
        checked: bool,
    },
    Withdraw {
        lamports: u64,
    },
    /// New identity is an account, not instruction data.
    UpdateValidatorIdentity,
    UpdateCommission {
        commission_percent: u8,
    },
}

impl VoteAdminAction {
    pub fn kind(&self) -> VoteInstructionKind {
        match self {
            VoteAdminAction::InitializeAccount { .. } => VoteInstructionKind::InitializeAccount,
            VoteAdminAction::Authorize { checked: false, .. } => VoteInstructionKind::Authorize,
            VoteAdminAction::Authorize { checked: true, .. } => {
                VoteInstructionKind::AuthorizeChecked
            }
            VoteAdminAction::AuthorizeWithSeed { checked: false, .. } => {
                VoteInstructionKind::AuthorizeWithSeed
            }
            VoteAdminAction::AuthorizeWithSeed { checked: true, .. } => {
                VoteInstructionKind::AuthorizeCheckedWithSeed
            }
            VoteAdminAction::Withdraw { .. } => VoteInstructionKind::Withdraw,
            VoteAdminAction::UpdateValidatorIdentity => {
                VoteInstructionKind::UpdateValidatorIdentity
            }
            VoteAdminAction::UpdateCommission { .. } => VoteInstructionKind::UpdateCommission,
        }
    }

    /// Exact account count this preflight expects for the action.
    /// Extra accounts are rejected (strict preflight): an account
    /// nobody accounted for must not ride along on an admin action.
    pub fn expected_account_count(&self) -> usize {
        match self {
            // vote, rent sysvar, clock sysvar, node identity
            VoteAdminAction::InitializeAccount { .. } => 4,
            VoteAdminAction::Authorize { checked: false, .. } => 3, // vote, clock, authority
            VoteAdminAction::Authorize { checked: true, .. } => 4,  // + new authority
            VoteAdminAction::AuthorizeWithSeed { .. } => 3,         // vote, clock, authority
            VoteAdminAction::Withdraw { .. } => 3,                  // vote, recipient, withdrawer
            VoteAdminAction::UpdateValidatorIdentity => 3, // vote, new identity, withdrawer
            VoteAdminAction::UpdateCommission { .. } => 2, // vote, withdrawer
        }
    }
}

/// Errors from vote-account workflow parsing and validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoteWorkflowError {
    Parse(VoteObserveError),
    CommissionTooHigh {
        commission_percent: u8,
    },
    InvalidAuthorityType(u32),
    SeedTooLong {
        len: usize,
        max: usize,
    },
    SeedNotUtf8,
    ZeroKey(&'static str),
    /// A key was reused where the workflow forbids it (for example
    /// the vote account itself as its own withdrawer).
    KeyReuse(&'static str),
    AlreadyInitialized,
    NotInitialized,
    WrongAccountCount {
        expected: usize,
        got: usize,
    },
    VoteAccountMismatch,
    VoteAccountNotWritable,
    MissingSigner(&'static str),
    /// Signer is not the authority this action requires.
    Unauthorized {
        required: &'static str,
    },
    EpochRegression {
        last_epoch: u64,
        epoch: u64,
    },
    EpochOverflow,
    /// Caller-supplied balance disagrees with the state snapshot:
    /// the snapshot is stale and must be re-read before acting.
    StaleBalanceSnapshot {
        state_lamports: u64,
        context_lamports: u64,
    },
    BelowRentExemptFloor {
        balance_lamports: u64,
        floor_lamports: u64,
    },
    AmountZero(&'static str),
    WithdrawExceedsWithdrawable {
        requested: u64,
        withdrawable: u64,
    },
    /// Policy (not canonical) rejection; message names the policy.
    PolicyViolation(&'static str),
    NoOp(&'static str),
    /// Seed-derived authority cannot be verified here; fail closed.
    SeedAuthorityUnverifiable,
}

impl fmt::Display for VoteWorkflowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VoteWorkflowError::Parse(e) => write!(f, "vote admin parse: {e}"),
            VoteWorkflowError::CommissionTooHigh { commission_percent } => {
                write!(f, "commission {commission_percent}% exceeds 100%")
            }
            VoteWorkflowError::InvalidAuthorityType(v) => {
                write!(f, "invalid vote authorize type {v} (0=voter, 1=withdrawer)")
            }
            VoteWorkflowError::SeedTooLong { len, max } => {
                write!(f, "authority seed {len} bytes exceeds bound {max}")
            }
            VoteWorkflowError::SeedNotUtf8 => write!(f, "authority seed is not valid UTF-8"),
            VoteWorkflowError::ZeroKey(what) => write!(f, "zero key not allowed for {what}"),
            VoteWorkflowError::KeyReuse(what) => write!(f, "key reuse not allowed: {what}"),
            VoteWorkflowError::AlreadyInitialized => write!(f, "vote account already initialized"),
            VoteWorkflowError::NotInitialized => write!(f, "vote account not initialized"),
            VoteWorkflowError::WrongAccountCount { expected, got } => {
                write!(f, "expected exactly {expected} accounts, got {got}")
            }
            VoteWorkflowError::VoteAccountMismatch => {
                write!(f, "first account is not the expected vote account")
            }
            VoteWorkflowError::VoteAccountNotWritable => {
                write!(f, "vote account is not marked writable")
            }
            VoteWorkflowError::MissingSigner(what) => write!(f, "missing required signer: {what}"),
            VoteWorkflowError::Unauthorized { required } => {
                write!(f, "signer is not the required authority: {required}")
            }
            VoteWorkflowError::EpochRegression { last_epoch, epoch } => {
                write!(f, "epoch {epoch} is before last admin epoch {last_epoch}")
            }
            VoteWorkflowError::EpochOverflow => write!(f, "epoch overflow computing next epoch"),
            VoteWorkflowError::StaleBalanceSnapshot {
                state_lamports,
                context_lamports,
            } => write!(
                f,
                "stale snapshot: state balance {state_lamports} != context balance {context_lamports}"
            ),
            VoteWorkflowError::BelowRentExemptFloor {
                balance_lamports,
                floor_lamports,
            } => write!(
                f,
                "balance {balance_lamports} below rent-exempt floor {floor_lamports}"
            ),
            VoteWorkflowError::AmountZero(what) => write!(f, "amount must be non-zero: {what}"),
            VoteWorkflowError::WithdrawExceedsWithdrawable {
                requested,
                withdrawable,
            } => write!(
                f,
                "withdraw {requested} exceeds withdrawable {withdrawable} (rent floor stays)"
            ),
            VoteWorkflowError::PolicyViolation(what) => {
                write!(f, "operator safety policy violation: {what}")
            }
            VoteWorkflowError::NoOp(what) => write!(f, "no-op admin action rejected: {what}"),
            VoteWorkflowError::SeedAuthorityUnverifiable => write!(
                f,
                "seed-derived authority cannot be derived/verified here; fail closed"
            ),
        }
    }
}

impl std::error::Error for VoteWorkflowError {}

impl From<VoteObserveError> for VoteWorkflowError {
    fn from(error: VoteObserveError) -> Self {
        VoteWorkflowError::Parse(error)
    }
}

type WorkflowResult<T> = Result<T, VoteWorkflowError>;

/// Parses one vote-program admin instruction's data exactly: fixed
/// shapes must consume every byte (trailing bytes rejected), nested
/// authority types must be `0`/`1`, commission must be `<= 100`, and
/// seeds must be bounded UTF-8. Returns `Ok(None)` for simple-vote
/// kinds. Never panics on any input.
pub fn parse_vote_admin_instruction_data(data: &[u8]) -> WorkflowResult<Option<VoteAdminAction>> {
    if data.len() > MAX_VOTE_INSTRUCTION_DATA_BYTES {
        return Err(VoteObserveError::InstructionDataTooLarge {
            len: data.len(),
            max: MAX_VOTE_INSTRUCTION_DATA_BYTES,
        }
        .into());
    }
    let mut reader = Reader::new(data);
    let discriminant = reader.u32_le()?;
    let kind = VoteInstructionKind::from_discriminant(discriminant)
        .ok_or(VoteObserveError::UnknownDiscriminant(discriminant))?;
    if kind.is_simple_vote() {
        return Ok(None);
    }
    let action = match kind {
        VoteInstructionKind::InitializeAccount => {
            let node_identity = reader.hash32()?;
            let authorized_voter = reader.hash32()?;
            let authorized_withdrawer = reader.hash32()?;
            let commission_percent = reader.u8()?;
            if commission_percent > MAX_COMMISSION_PERCENT {
                return Err(VoteWorkflowError::CommissionTooHigh { commission_percent });
            }
            VoteAdminAction::InitializeAccount {
                node_identity,
                authorized_voter,
                authorized_withdrawer,
                commission_percent,
            }
        }
        VoteInstructionKind::Authorize => {
            let new_authority = reader.hash32()?;
            let role = parse_authority_role(&mut reader)?;
            VoteAdminAction::Authorize {
                role,
                new_authority,
                checked: false,
            }
        }
        VoteInstructionKind::AuthorizeChecked => {
            let role = parse_authority_role(&mut reader)?;
            // New authority is the fourth account; placeholder zero
            // key is replaced from accounts during validation and
            // must never be read as a real key before that.
            VoteAdminAction::Authorize {
                role,
                new_authority: ZERO_KEY,
                checked: true,
            }
        }
        VoteInstructionKind::Withdraw => VoteAdminAction::Withdraw {
            lamports: reader.u64_le()?,
        },
        VoteInstructionKind::UpdateValidatorIdentity => VoteAdminAction::UpdateValidatorIdentity,
        VoteInstructionKind::UpdateCommission => {
            let commission_percent = reader.u8()?;
            if commission_percent > MAX_COMMISSION_PERCENT {
                return Err(VoteWorkflowError::CommissionTooHigh { commission_percent });
            }
            VoteAdminAction::UpdateCommission { commission_percent }
        }
        VoteInstructionKind::AuthorizeWithSeed | VoteInstructionKind::AuthorizeCheckedWithSeed => {
            let checked = kind == VoteInstructionKind::AuthorizeCheckedWithSeed;
            let role = parse_authority_role(&mut reader)?;
            let owner = reader.hash32()?;
            let seed_len = reader.u64_le()?;
            if seed_len > MAX_AUTHORITY_SEED_BYTES as u64 {
                return Err(VoteWorkflowError::SeedTooLong {
                    len: seed_len.min(usize::MAX as u64) as usize,
                    max: MAX_AUTHORITY_SEED_BYTES,
                });
            }
            let seed_bytes = reader.exact(seed_len as usize)?;
            let seed = std::str::from_utf8(seed_bytes)
                .map_err(|_| VoteWorkflowError::SeedNotUtf8)?
                .to_string();
            let new_authority = if checked {
                None
            } else {
                Some(reader.hash32()?)
            };
            VoteAdminAction::AuthorizeWithSeed {
                role,
                owner,
                seed,
                new_authority,
                checked,
            }
        }
        // Simple votes returned above; this arm is unreachable but
        // keeps the match exhaustive without panicking.
        _ => return Ok(None),
    };
    if reader.remaining() > 0 {
        return Err(VoteObserveError::NonCanonicalTower("trailing bytes").into());
    }
    Ok(Some(action))
}

fn parse_authority_role(reader: &mut Reader<'_>) -> WorkflowResult<VoteAuthorityRole> {
    let value = reader.u32_le()?;
    VoteAuthorityRole::from_discriminant(value)
        .ok_or(VoteWorkflowError::InvalidAuthorityType(value))
}

/// A voter rotation that has been authorized but is not yet in
/// effect. Model rule: a new authorized voter takes effect from the
/// next epoch; until then the previous voter remains the voter of
/// record, so an operator must keep the old key alive for the rest
/// of the current epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingVoter {
    pub key: Hash32,
    pub effective_epoch: u64,
}

/// Caller-supplied vote-account workflow state. Public keys only;
/// safe to log. Balances are a snapshot the caller must re-read
/// before acting (see stale-snapshot rejection in validation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteAccountWorkflowState {
    pub vote_account: Hash32,
    pub node_identity: Hash32,
    pub authorized_voter: Hash32,
    pub pending_voter: Option<PendingVoter>,
    pub authorized_withdrawer: Hash32,
    pub commission_percent: u8,
    pub balance_lamports: u64,
    pub rent_exempt_minimum_lamports: u64,
    pub initialized_epoch: u64,
    pub last_admin_epoch: u64,
}

impl VoteAccountWorkflowState {
    /// Authorized voter of record at `epoch`, honouring the pending
    /// voter's effective epoch.
    pub fn authorized_voter_at(&self, epoch: u64) -> Hash32 {
        match self.pending_voter {
            Some(pending) if epoch >= pending.effective_epoch => pending.key,
            _ => self.authorized_voter,
        }
    }

    /// Lamports withdrawable without breaching the rent-exempt
    /// floor. The floor itself is never withdrawable in this model.
    pub fn withdrawable_lamports(&self) -> u64 {
        self.balance_lamports
            .saturating_sub(self.rent_exempt_minimum_lamports)
    }

    /// Structural + policy audit of an existing state. Hard
    /// structural problems are errors; policy concerns are returned
    /// as warnings so an operator can see them without the audit
    /// pretending the account does not exist.
    pub fn audit_safety(
        &self,
        policy: &VoteWorkflowPolicy,
        epoch: u64,
    ) -> WorkflowResult<Vec<VoteWorkflowWarning>> {
        policy.validate()?;
        check_key(&self.vote_account, "vote account")?;
        check_key(&self.node_identity, "node identity")?;
        check_key(&self.authorized_voter, "authorized voter")?;
        check_key(&self.authorized_withdrawer, "authorized withdrawer")?;
        // A pending voter is a future authority: it gets the same
        // hard zero-key / self-authority checks as current keys,
        // otherwise a corrupt snapshot promotes a zero key (which a
        // zero-key signer account would then match) next epoch.
        if let Some(pending) = self.pending_voter {
            check_key(&pending.key, "pending authorized voter")?;
            if pending.key == self.vote_account {
                return Err(VoteWorkflowError::KeyReuse(
                    "vote account itself cannot be the pending authorized voter",
                ));
            }
        }
        if self.node_identity == self.vote_account
            || self.authorized_voter == self.vote_account
            || self.authorized_withdrawer == self.vote_account
        {
            return Err(VoteWorkflowError::KeyReuse(
                "vote account itself cannot be identity, voter, or withdrawer",
            ));
        }
        if self.last_admin_epoch < self.initialized_epoch {
            return Err(VoteWorkflowError::EpochRegression {
                last_epoch: self.initialized_epoch,
                epoch: self.last_admin_epoch,
            });
        }
        if self.commission_percent > MAX_COMMISSION_PERCENT {
            return Err(VoteWorkflowError::CommissionTooHigh {
                commission_percent: self.commission_percent,
            });
        }
        if self.rent_exempt_minimum_lamports == 0 {
            return Err(VoteWorkflowError::AmountZero("rent-exempt minimum"));
        }
        if self.balance_lamports < self.rent_exempt_minimum_lamports {
            return Err(VoteWorkflowError::BelowRentExemptFloor {
                balance_lamports: self.balance_lamports,
                floor_lamports: self.rent_exempt_minimum_lamports,
            });
        }
        let mut warnings = Vec::new();
        if self.authorized_voter == self.authorized_withdrawer {
            warnings.push(VoteWorkflowWarning::VoterEqualsWithdrawer);
        }
        if self.authorized_withdrawer == self.node_identity {
            warnings.push(VoteWorkflowWarning::WithdrawerEqualsNodeIdentity);
        }
        if self.authorized_voter == self.node_identity {
            warnings.push(VoteWorkflowWarning::VoterEqualsNodeIdentity);
        }
        if self.commission_percent == MAX_COMMISSION_PERCENT {
            warnings.push(VoteWorkflowWarning::CommissionIs100Percent);
        } else if self.commission_percent > policy.max_commission_percent {
            warnings.push(VoteWorkflowWarning::CommissionAbovePolicyCeiling {
                commission_percent: self.commission_percent,
                ceiling_percent: policy.max_commission_percent,
            });
        }
        if let Some(pending) = self.pending_voter {
            if epoch >= pending.effective_epoch {
                warnings.push(VoteWorkflowWarning::PendingVoterDueForPromotion {
                    effective_epoch: pending.effective_epoch,
                });
            }
            if pending.key == self.authorized_withdrawer {
                warnings.push(VoteWorkflowWarning::VoterEqualsWithdrawer);
            }
            if pending.key == self.node_identity {
                warnings.push(VoteWorkflowWarning::VoterEqualsNodeIdentity);
            }
        }
        if self.withdrawable_lamports() == 0 {
            warnings.push(VoteWorkflowWarning::NoWithdrawableLamports);
        }
        // Current and pending voter can trip the same warning;
        // report each distinct finding once.
        let mut distinct: Vec<VoteWorkflowWarning> = Vec::new();
        for warning in warnings {
            if !distinct.contains(&warning) {
                distinct.push(warning);
            }
        }
        Ok(distinct)
    }
}

/// Operator safety policy for vote-account admin actions. Stricter
/// than canonical where noted; every rejection names the policy so
/// it is never mistaken for a program rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteWorkflowPolicy {
    /// Voter and withdrawer must be different keys, and the
    /// withdrawer must not be the node identity (hot key).
    pub require_authority_separation: bool,
    /// Voter rotation must be signed by the cold withdrawer, not
    /// only by the current (hot) voter.
    pub voter_rotation_requires_withdrawer: bool,
    /// Withdrawer rotation must use the checked variant (new
    /// withdrawer signs), so a typo cannot strand the account.
    pub require_checked_withdrawer_rotation: bool,
    /// Ceiling for commission after any change, `0..=100`.
    pub max_commission_percent: u8,
    /// Largest single-step commission *increase*, in percentage
    /// points. Decreases are never capped.
    pub max_commission_increase_points: u8,
    /// Allow commission of exactly 100% (delegators earn nothing).
    pub allow_commission_100: bool,
}

impl VoteWorkflowPolicy {
    /// Strict operator policy: separated cold withdrawer, checked
    /// rotations, commission capped at 10% with at most +5 points
    /// per change, 100% forbidden.
    pub fn strict() -> Self {
        VoteWorkflowPolicy {
            require_authority_separation: true,
            voter_rotation_requires_withdrawer: true,
            require_checked_withdrawer_rotation: true,
            max_commission_percent: 10,
            max_commission_increase_points: 5,
            allow_commission_100: false,
        }
    }

    /// Permissive policy: canonical bounds only (commission
    /// `<= 100`); risky shapes surface as warnings, not rejections.
    pub fn permissive() -> Self {
        VoteWorkflowPolicy {
            require_authority_separation: false,
            voter_rotation_requires_withdrawer: false,
            require_checked_withdrawer_rotation: false,
            max_commission_percent: MAX_COMMISSION_PERCENT,
            max_commission_increase_points: MAX_COMMISSION_PERCENT,
            allow_commission_100: true,
        }
    }

    pub fn validate(&self) -> WorkflowResult<()> {
        if self.max_commission_percent > MAX_COMMISSION_PERCENT
            || self.max_commission_increase_points > MAX_COMMISSION_PERCENT
        {
            return Err(VoteWorkflowError::PolicyViolation(
                "policy commission values must be within 0..=100",
            ));
        }
        if self.allow_commission_100 && self.max_commission_percent < MAX_COMMISSION_PERCENT {
            return Err(VoteWorkflowError::PolicyViolation(
                "allow_commission_100 contradicts a lower commission ceiling",
            ));
        }
        Ok(())
    }
}

/// Non-fatal safety findings attached to a validated transition or
/// audit. A warning never upgrades a rejection into a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteWorkflowWarning {
    VoterEqualsWithdrawer,
    WithdrawerEqualsNodeIdentity,
    VoterEqualsNodeIdentity,
    CommissionIs100Percent,
    CommissionAbovePolicyCeiling {
        commission_percent: u8,
        ceiling_percent: u8,
    },
    CommissionIncreased {
        from_percent: u8,
        to_percent: u8,
    },
    /// Voter rotated by the hot voter key alone (permissive policy).
    VoterRotatedByHotKeyOnly,
    /// Authority rotated without the new key signing (unchecked).
    UncheckedAuthorityRotation {
        role: VoteAuthorityRole,
    },
    /// A not-yet-effective pending voter was replaced.
    PendingVoterReplaced,
    PendingVoterDueForPromotion {
        effective_epoch: u64,
    },
    /// Withdrawal leaves exactly the rent-exempt floor.
    WithdrawDrainsToRentFloor,
    NoWithdrawableLamports,
}

/// Fresh caller-supplied context for one validation. Balance and
/// rent floor must match the state snapshot (except at initialize,
/// where they define it); a mismatch means the snapshot is stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteWorkflowContext {
    pub epoch: u64,
    pub balance_lamports: u64,
    pub rent_exempt_minimum_lamports: u64,
}

/// Result of a validated admin transition: the next state to store,
/// warnings to surface, and when the change takes effect in this
/// model (`epoch + 1` for voter rotation, `epoch` otherwise;
/// canonical reward-timing of commission changes is not modelled).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteWorkflowTransition {
    pub next_state: VoteAccountWorkflowState,
    pub warnings: Vec<VoteWorkflowWarning>,
    pub effective_epoch: u64,
    pub label: &'static str,
}

fn check_key(key: &Hash32, what: &'static str) -> WorkflowResult<()> {
    if *key == ZERO_KEY {
        Err(VoteWorkflowError::ZeroKey(what))
    } else {
        Ok(())
    }
}

fn check_separation(
    policy: &VoteWorkflowPolicy,
    vote_account: &Hash32,
    node_identity: &Hash32,
    voter: &Hash32,
    withdrawer: &Hash32,
    warnings: &mut Vec<VoteWorkflowWarning>,
) -> WorkflowResult<()> {
    if voter == vote_account || withdrawer == vote_account || node_identity == vote_account {
        return Err(VoteWorkflowError::KeyReuse(
            "vote account itself cannot be identity, voter, or withdrawer",
        ));
    }
    if voter == withdrawer {
        if policy.require_authority_separation {
            return Err(VoteWorkflowError::PolicyViolation(
                "authorized voter and withdrawer must differ (cold/hot separation)",
            ));
        }
        warnings.push(VoteWorkflowWarning::VoterEqualsWithdrawer);
    }
    if withdrawer == node_identity {
        if policy.require_authority_separation {
            return Err(VoteWorkflowError::PolicyViolation(
                "authorized withdrawer must not be the node identity (hot key)",
            ));
        }
        warnings.push(VoteWorkflowWarning::WithdrawerEqualsNodeIdentity);
    }
    if voter == node_identity {
        warnings.push(VoteWorkflowWarning::VoterEqualsNodeIdentity);
    }
    Ok(())
}

fn check_commission_policy(
    policy: &VoteWorkflowPolicy,
    commission_percent: u8,
) -> WorkflowResult<()> {
    if commission_percent > MAX_COMMISSION_PERCENT {
        return Err(VoteWorkflowError::CommissionTooHigh { commission_percent });
    }
    if commission_percent == MAX_COMMISSION_PERCENT && !policy.allow_commission_100 {
        return Err(VoteWorkflowError::PolicyViolation(
            "commission of 100% is forbidden by policy (delegators would earn nothing)",
        ));
    }
    if commission_percent > policy.max_commission_percent {
        return Err(VoteWorkflowError::PolicyViolation(
            "commission exceeds policy ceiling",
        ));
    }
    Ok(())
}

fn require_signer(account: Option<&AccountShape>, what: &'static str) -> WorkflowResult<Hash32> {
    let account = account.ok_or(VoteWorkflowError::MissingSigner(what))?;
    if !account.is_signer {
        return Err(VoteWorkflowError::MissingSigner(what));
    }
    Ok(account.key)
}

/// Hard structural checks on a caller-supplied current state before
/// any transition is blessed. Policy concerns (collapsed hot/cold
/// keys, commission above the policy ceiling) deliberately do NOT
/// block here: an operator must still be able to rotate *away* from
/// a collapsed state. What blocks is a snapshot that cannot be a
/// real initialized vote account in this model — zero authorities
/// (a zero-key signer account would match a zero withdrawer and
/// pass authorization), the vote account as its own authority,
/// commission above the canonical bound, balance under the rent
/// floor, or epoch bookkeeping that runs backwards. Fail closed:
/// re-read the account instead of acting on a corrupt snapshot.
fn validate_current_state_shape(state: &VoteAccountWorkflowState) -> WorkflowResult<()> {
    check_key(&state.vote_account, "vote account")?;
    check_key(&state.node_identity, "node identity")?;
    check_key(&state.authorized_voter, "authorized voter")?;
    check_key(&state.authorized_withdrawer, "authorized withdrawer")?;
    if let Some(pending) = state.pending_voter {
        check_key(&pending.key, "pending authorized voter")?;
        if pending.key == state.vote_account {
            return Err(VoteWorkflowError::KeyReuse(
                "vote account itself cannot be the pending authorized voter",
            ));
        }
    }
    if state.node_identity == state.vote_account
        || state.authorized_voter == state.vote_account
        || state.authorized_withdrawer == state.vote_account
    {
        return Err(VoteWorkflowError::KeyReuse(
            "vote account itself cannot be identity, voter, or withdrawer",
        ));
    }
    if state.commission_percent > MAX_COMMISSION_PERCENT {
        return Err(VoteWorkflowError::CommissionTooHigh {
            commission_percent: state.commission_percent,
        });
    }
    if state.rent_exempt_minimum_lamports == 0 {
        return Err(VoteWorkflowError::AmountZero("rent-exempt minimum"));
    }
    if state.balance_lamports < state.rent_exempt_minimum_lamports {
        return Err(VoteWorkflowError::BelowRentExemptFloor {
            balance_lamports: state.balance_lamports,
            floor_lamports: state.rent_exempt_minimum_lamports,
        });
    }
    if state.last_admin_epoch < state.initialized_epoch {
        return Err(VoteWorkflowError::EpochRegression {
            last_epoch: state.initialized_epoch,
            epoch: state.last_admin_epoch,
        });
    }
    Ok(())
}

/// Sysvar-position accounts (rent/clock) are not pinned to sysvar
/// keys in this module, but they must not alias a named account or
/// carry a signer flag: on chain, duplicate accounts merge
/// privileges, so an aliased "sysvar" would silently upgrade the
/// vote account or an authority. Reject the aliasing shape.
fn check_auxiliary_account(
    account: Option<&AccountShape>,
    named_keys: &[Hash32],
) -> WorkflowResult<Hash32> {
    let account = account.ok_or(VoteWorkflowError::PolicyViolation(
        "missing auxiliary (sysvar-position) account",
    ))?;
    check_key(&account.key, "auxiliary account")?;
    if account.is_signer {
        return Err(VoteWorkflowError::PolicyViolation(
            "auxiliary (sysvar-position) account must not be a signer",
        ));
    }
    if named_keys.contains(&account.key) {
        return Err(VoteWorkflowError::KeyReuse(
            "auxiliary (sysvar-position) account aliases a named account",
        ));
    }
    Ok(account.key)
}

/// Validates one vote-account admin transition as a preflight.
///
/// `current` is `None` only for `InitializeAccount`. `accounts` are
/// the instruction accounts in canonical order (see
/// [`VoteAdminAction::expected_account_count`]); sysvar account keys
/// are not checked (no sysvar constants are pinned in this module),
/// but count, vote-account position/writability, and every signer
/// role are. On `Err` nothing is mutated: the caller keeps `current`.
/// On `Ok` the caller stores `next_state` only after the real
/// transaction confirms; this function sends nothing.
pub fn validate_vote_admin_transition(
    current: Option<&VoteAccountWorkflowState>,
    vote_account: Hash32,
    action: &VoteAdminAction,
    accounts: &[AccountShape],
    context: VoteWorkflowContext,
    policy: &VoteWorkflowPolicy,
) -> WorkflowResult<VoteWorkflowTransition> {
    policy.validate()?;
    check_key(&vote_account, "vote account")?;
    if accounts.len() > MAX_OBSERVED_ACCOUNTS {
        return Err(VoteObserveError::TooManyAccounts {
            count: accounts.len(),
            max: MAX_OBSERVED_ACCOUNTS,
        }
        .into());
    }
    let expected = action.expected_account_count();
    if accounts.len() != expected {
        return Err(VoteWorkflowError::WrongAccountCount {
            expected,
            got: accounts.len(),
        });
    }
    let first = accounts
        .first()
        .ok_or(VoteWorkflowError::WrongAccountCount { expected, got: 0 })?;
    if first.key != vote_account {
        return Err(VoteWorkflowError::VoteAccountMismatch);
    }
    if !first.is_writable {
        return Err(VoteWorkflowError::VoteAccountNotWritable);
    }
    if context.rent_exempt_minimum_lamports == 0 {
        return Err(VoteWorkflowError::AmountZero("rent-exempt minimum"));
    }

    let mut warnings: Vec<VoteWorkflowWarning> = Vec::new();

    // --- Initialize -------------------------------------------------
    if let VoteAdminAction::InitializeAccount {
        node_identity,
        authorized_voter,
        authorized_withdrawer,
        commission_percent,
    } = action
    {
        if current.is_some() {
            return Err(VoteWorkflowError::AlreadyInitialized);
        }
        check_key(node_identity, "node identity")?;
        check_key(authorized_voter, "authorized voter")?;
        check_key(authorized_withdrawer, "authorized withdrawer")?;
        check_commission_policy(policy, *commission_percent)?;
        let rent_aux = check_auxiliary_account(
            accounts.get(1),
            &[
                vote_account,
                *node_identity,
                *authorized_voter,
                *authorized_withdrawer,
            ],
        )?;
        let clock_aux = check_auxiliary_account(
            accounts.get(2),
            &[
                vote_account,
                *node_identity,
                *authorized_voter,
                *authorized_withdrawer,
                rent_aux,
            ],
        )?;
        let _ = clock_aux;
        // Node identity must sign its own initialization, and the
        // signing account must be the identity in the payload.
        let node_signer = require_signer(accounts.get(3), "node identity")?;
        if node_signer != *node_identity {
            return Err(VoteWorkflowError::Unauthorized {
                required: "node identity in payload must sign initialize",
            });
        }
        if context.balance_lamports < context.rent_exempt_minimum_lamports {
            return Err(VoteWorkflowError::BelowRentExemptFloor {
                balance_lamports: context.balance_lamports,
                floor_lamports: context.rent_exempt_minimum_lamports,
            });
        }
        check_separation(
            policy,
            &vote_account,
            node_identity,
            authorized_voter,
            authorized_withdrawer,
            &mut warnings,
        )?;
        if *commission_percent == MAX_COMMISSION_PERCENT {
            warnings.push(VoteWorkflowWarning::CommissionIs100Percent);
        }
        return Ok(VoteWorkflowTransition {
            next_state: VoteAccountWorkflowState {
                vote_account,
                node_identity: *node_identity,
                authorized_voter: *authorized_voter,
                pending_voter: None,
                authorized_withdrawer: *authorized_withdrawer,
                commission_percent: *commission_percent,
                balance_lamports: context.balance_lamports,
                rent_exempt_minimum_lamports: context.rent_exempt_minimum_lamports,
                initialized_epoch: context.epoch,
                last_admin_epoch: context.epoch,
            },
            warnings,
            effective_epoch: context.epoch,
            label: VOTE_WORKFLOW_LABEL,
        });
    }

    // --- All other actions need an initialized state ----------------
    let state = current.ok_or(VoteWorkflowError::NotInitialized)?;
    if state.vote_account != vote_account {
        return Err(VoteWorkflowError::VoteAccountMismatch);
    }
    validate_current_state_shape(state)?;
    if context.epoch < state.initialized_epoch {
        return Err(VoteWorkflowError::EpochRegression {
            last_epoch: state.initialized_epoch,
            epoch: context.epoch,
        });
    }
    if context.epoch < state.last_admin_epoch {
        return Err(VoteWorkflowError::EpochRegression {
            last_epoch: state.last_admin_epoch,
            epoch: context.epoch,
        });
    }
    if context.balance_lamports != state.balance_lamports
        || context.rent_exempt_minimum_lamports != state.rent_exempt_minimum_lamports
    {
        return Err(VoteWorkflowError::StaleBalanceSnapshot {
            state_lamports: state.balance_lamports,
            context_lamports: context.balance_lamports,
        });
    }
    // Promote a due pending voter in the working copy so every rule
    // below sees the voter of record for this epoch.
    let mut next = state.clone();
    if let Some(pending) = next.pending_voter
        && context.epoch >= pending.effective_epoch
    {
        next.authorized_voter = pending.key;
        next.pending_voter = None;
    }
    let mut effective_epoch = context.epoch;

    match action {
        VoteAdminAction::InitializeAccount { .. } => {
            return Err(VoteWorkflowError::AlreadyInitialized);
        }
        VoteAdminAction::AuthorizeWithSeed { .. } => {
            // Fail closed: without address derivation this preflight
            // cannot prove the signing authority is the seeded one.
            return Err(VoteWorkflowError::SeedAuthorityUnverifiable);
        }
        VoteAdminAction::Authorize {
            role,
            new_authority,
            checked,
        } => {
            let signer = require_signer(accounts.get(2), "current authority")?;
            // Checked variant: new authority is account 3 and must
            // sign. Unchecked: new authority is in the payload. A
            // checked action whose payload also names a (different)
            // key is ambiguous about which key the operator meant;
            // the parser emits the zero placeholder, anything else
            // fails closed instead of silently using account 3.
            if *checked && *new_authority != ZERO_KEY {
                return Err(VoteWorkflowError::PolicyViolation(
                    "checked authorize payload must not name a new authority; it comes from the signing account",
                ));
            }
            let new_key = if *checked {
                require_signer(accounts.get(3), "new authority (checked)")?
            } else {
                *new_authority
            };
            check_key(&new_key, "new authority")?;
            check_auxiliary_account(accounts.get(1), &[vote_account, signer, new_key])?;
            match role {
                VoteAuthorityRole::Withdrawer => {
                    // The cold key controls itself: nobody else,
                    // especially not the hot voter, may rotate it.
                    if signer != next.authorized_withdrawer {
                        return Err(VoteWorkflowError::Unauthorized {
                            required: "current authorized withdrawer",
                        });
                    }
                    if new_key == next.authorized_withdrawer {
                        return Err(VoteWorkflowError::NoOp(
                            "new withdrawer equals current withdrawer",
                        ));
                    }
                    if !checked {
                        if policy.require_checked_withdrawer_rotation {
                            return Err(VoteWorkflowError::PolicyViolation(
                                "withdrawer rotation must be checked (new withdrawer signs)",
                            ));
                        }
                        warnings
                            .push(VoteWorkflowWarning::UncheckedAuthorityRotation { role: *role });
                    }
                    check_separation(
                        policy,
                        &vote_account,
                        &next.node_identity,
                        &next.authorized_voter_at(context.epoch),
                        &new_key,
                        &mut warnings,
                    )?;
                    // Separation must also hold against the pending
                    // voter: rotating the withdrawer onto the key
                    // that becomes voter next epoch collapses
                    // hot/cold separation one epoch later, even
                    // though today's voter differs.
                    if let Some(pending) = next.pending_voter
                        && pending.key == new_key
                    {
                        if policy.require_authority_separation {
                            return Err(VoteWorkflowError::PolicyViolation(
                                "new withdrawer equals the pending authorized voter (separation collapses next epoch)",
                            ));
                        }
                        warnings.push(VoteWorkflowWarning::VoterEqualsWithdrawer);
                    }
                    next.authorized_withdrawer = new_key;
                }
                VoteAuthorityRole::Voter => {
                    let current_voter = next.authorized_voter_at(context.epoch);
                    let by_withdrawer = signer == next.authorized_withdrawer;
                    let by_voter = signer == current_voter;
                    if !by_withdrawer && !by_voter {
                        return Err(VoteWorkflowError::Unauthorized {
                            required: "authorized withdrawer or current authorized voter",
                        });
                    }
                    if !by_withdrawer && policy.voter_rotation_requires_withdrawer {
                        return Err(VoteWorkflowError::PolicyViolation(
                            "voter rotation must be signed by the authorized withdrawer, not the hot voter key alone",
                        ));
                    }
                    if !by_withdrawer {
                        warnings.push(VoteWorkflowWarning::VoterRotatedByHotKeyOnly);
                    }
                    if new_key == current_voter {
                        return Err(VoteWorkflowError::NoOp(
                            "new voter equals current authorized voter",
                        ));
                    }
                    // Re-rotating to the already-pending voter is
                    // also a no-op in effect, except it would push
                    // the effective epoch one epoch later and keep
                    // the old hot key alive longer. Reject it.
                    if let Some(pending) = next.pending_voter
                        && pending.key == new_key
                    {
                        return Err(VoteWorkflowError::NoOp(
                            "new voter equals the pending authorized voter",
                        ));
                    }
                    if !checked {
                        warnings
                            .push(VoteWorkflowWarning::UncheckedAuthorityRotation { role: *role });
                    }
                    check_separation(
                        policy,
                        &vote_account,
                        &next.node_identity,
                        &new_key,
                        &next.authorized_withdrawer,
                        &mut warnings,
                    )?;
                    if next.pending_voter.is_some() {
                        warnings.push(VoteWorkflowWarning::PendingVoterReplaced);
                    }
                    effective_epoch = context
                        .epoch
                        .checked_add(1)
                        .ok_or(VoteWorkflowError::EpochOverflow)?;
                    next.pending_voter = Some(PendingVoter {
                        key: new_key,
                        effective_epoch,
                    });
                }
            }
        }
        VoteAdminAction::Withdraw { lamports } => {
            let recipient = accounts
                .get(1)
                .ok_or(VoteWorkflowError::WrongAccountCount {
                    expected,
                    got: accounts.len(),
                })?;
            check_key(&recipient.key, "withdraw recipient")?;
            if recipient.key == vote_account {
                return Err(VoteWorkflowError::KeyReuse(
                    "withdraw recipient cannot be the vote account itself",
                ));
            }
            if !recipient.is_writable {
                return Err(VoteWorkflowError::PolicyViolation(
                    "withdraw recipient must be writable",
                ));
            }
            let signer = require_signer(accounts.get(2), "authorized withdrawer")?;
            if signer != next.authorized_withdrawer {
                return Err(VoteWorkflowError::Unauthorized {
                    required: "authorized withdrawer",
                });
            }
            if *lamports == 0 {
                return Err(VoteWorkflowError::AmountZero("withdrawal"));
            }
            let withdrawable = next.withdrawable_lamports();
            if *lamports > withdrawable {
                return Err(VoteWorkflowError::WithdrawExceedsWithdrawable {
                    requested: *lamports,
                    withdrawable,
                });
            }
            next.balance_lamports -= lamports;
            if next.balance_lamports == next.rent_exempt_minimum_lamports {
                warnings.push(VoteWorkflowWarning::WithdrawDrainsToRentFloor);
            }
        }
        VoteAdminAction::UpdateValidatorIdentity => {
            let new_identity = require_signer(accounts.get(1), "new node identity")?;
            let signer = require_signer(accounts.get(2), "authorized withdrawer")?;
            if signer != next.authorized_withdrawer {
                return Err(VoteWorkflowError::Unauthorized {
                    required: "authorized withdrawer",
                });
            }
            check_key(&new_identity, "new node identity")?;
            if new_identity == next.node_identity {
                return Err(VoteWorkflowError::NoOp(
                    "new node identity equals current identity",
                ));
            }
            check_separation(
                policy,
                &vote_account,
                &new_identity,
                &next.authorized_voter_at(context.epoch),
                &next.authorized_withdrawer,
                &mut warnings,
            )?;
            // Same next-epoch view: identity landing on the pending
            // voter makes voter == identity when it takes effect.
            if let Some(pending) = next.pending_voter
                && pending.key == new_identity
                && !warnings.contains(&VoteWorkflowWarning::VoterEqualsNodeIdentity)
            {
                warnings.push(VoteWorkflowWarning::VoterEqualsNodeIdentity);
            }
            next.node_identity = new_identity;
        }
        VoteAdminAction::UpdateCommission { commission_percent } => {
            let signer = require_signer(accounts.get(1), "authorized withdrawer")?;
            if signer != next.authorized_withdrawer {
                return Err(VoteWorkflowError::Unauthorized {
                    required: "authorized withdrawer",
                });
            }
            check_commission_policy(policy, *commission_percent)?;
            if *commission_percent == next.commission_percent {
                return Err(VoteWorkflowError::NoOp(
                    "new commission equals current commission",
                ));
            }
            if *commission_percent > next.commission_percent {
                let increase = commission_percent - next.commission_percent;
                if increase > policy.max_commission_increase_points {
                    return Err(VoteWorkflowError::PolicyViolation(
                        "commission increase exceeds policy single-step cap",
                    ));
                }
                warnings.push(VoteWorkflowWarning::CommissionIncreased {
                    from_percent: next.commission_percent,
                    to_percent: *commission_percent,
                });
                if *commission_percent == MAX_COMMISSION_PERCENT {
                    warnings.push(VoteWorkflowWarning::CommissionIs100Percent);
                }
            }
            next.commission_percent = *commission_percent;
        }
    }

    next.last_admin_epoch = context.epoch;
    Ok(VoteWorkflowTransition {
        next_state: next,
        warnings,
        effective_epoch,
        label: VOTE_WORKFLOW_LABEL,
    })
}

// ---------------------------------------------------------------------
// Alpenglow Votor wire observation (real wire grammar, no BLS verify)
// ---------------------------------------------------------------------

/// Source pin for the Votor wire decoder below. Grammar, checked
/// 2026-12-24 against published `agave-votor-messages`
/// 4.3.0-beta.2 source (`wire.rs`, `certificate.rs`,
/// `migration.rs`, docs.rs source view):
///
/// * `VersionedWireConsensusMessage` is a wincode `u8` tag;
///   tag `1` is `WireConsensusMessageV1 { kind, shred_version }`,
///   so the shred version is a trailing `u16` little-endian.
/// * `WireConsensusMessageKind` is a wincode `u8` tag:
///   1 NotarVote, 2 FinalizeVote, 3 SkipVote,
///   4 NotarFallbackVote, 5 SkipFallbackVote, 6 GenesisVote,
///   7 FinalizeCert, 8 FastFinalizeCert, 9 NotarCert,
///   10 NotarFallbackCert, 11 SkipCert, 12 GenesisCert.
/// * Block-target messages carry `Block { slot: u64 LE,
///   block_id: [u8; 32] }`; slot-target messages carry
///   `slot: u64 LE`. Vote messages then carry the BLS signature;
///   certificate messages carry the aggregate BLS signature and
///   then `bitmap: Vec<u8>` (wincode: `u64` LE length + bytes).
/// * The BLS signature field is the 192-byte uncompressed G2
///   affine form (`solana_bls_signatures::Signature`).
/// * Certificate thresholds (`CertificateType::threshold`):
///   Finalize / Skip / Notarize / NotarizeFallback 60%,
///   FinalizeFast 80%, Genesis 82%
///   (`GENESIS_VOTE_THRESHOLD`).
/// * The bitmap is the `solana-signer-store` encoding: version
///   byte `0` = base2 (one bit per rank, LSB first), version
///   byte `1` = base3 (five ternary digits per byte, least
///   significant digit first; 0 absent, 1 primary vote,
///   2 fallback vote), each followed by a `u16` LE rank count
///   and exactly `ceil(ranks/8)` / `ceil(ranks/5)` payload
///   bytes. Base3 is only meaningful for the two certificates
///   that aggregate two vote kinds (NotarFallbackCert,
///   SkipCert); every other certificate is base2.
///
/// This is a source pin, not differential proof: no pinned
/// Agave reference vectors have been run against this decoder
/// (see [`OBSERVATION_BLOCKERS`]). The decoder is also
/// deliberately stricter than the grammar where a laxer reading
/// could only help a forger: padding bits/digits beyond the
/// rank count must be zero, base3 bytes must be `< 243`, a
/// certificate must name at least one signer, and all-zero /
/// infinity-shaped signature fields and all-zero block ids are
/// rejected. None of that authenticates anything: without BLS
/// verification a perfectly decoded certificate can still be
/// forged wholesale.
pub const VOTOR_WIRE_SOURCE_PIN: &str = "agave-votor-messages 4.3.0-beta.2 \
    wire.rs/certificate.rs/migration.rs + solana-signer-store bitmap \
    grammar, source-pinned 2026-12-24, no Agave differential vectors run";

/// Dependency decision for BLS aggregate verification, checked
/// 2026-12-24 against the workspace `Cargo.lock`: it pins **no**
/// BLS12-381 library (no `bls*`, `blst`, `ark-*`, `pairing`, or
/// `solana-bls-signatures`); the only signature library present
/// is `ed25519-dalek` 3.0.0, which cannot verify a BLS G2
/// aggregate. Adding a BLS dependency is therefore a separate,
/// audited decision (exact pin, subgroup/rogue-key handling,
/// canonical DST and signed-payload encoding, differential
/// vectors including invalid-signature and wrong-bitmap cases:
/// see [`BLS_GATE_CRITERIA`]), not something to smuggle into a
/// wire-decoding change, and hand-rolling pairing/hash-to-curve
/// would break the no-custom-crypto rule. Until that decision
/// lands, every BLS verification entry point here fails closed
/// and threshold arithmetic is never upgraded to verification.
pub const BLS_DEPENDENCY_DECISION: &str = "no BLS12-381 library pinned in \
    Cargo.lock (checked 2026-12-24; only ed25519-dalek 3.0.0, which \
    cannot verify BLS aggregates); do not add one without the audited \
    pin + differential vectors in BLS_GATE_CRITERIA, never hand-roll \
    BLS; verification stays fail-closed; candidate evaluation in \
    docs/SECURITY-MODEL.md (pf13)";

/// Label attached to Votor wire / certificate-threshold reports.
pub const VOTOR_WIRE_OBSERVATION_LABEL: &str = "Votor wire observation only: \
    decoded under a source pin with no Agave differential, BLS aggregate \
    NOT verified, bitmap and rank map unauthenticated, threshold result \
    is arithmetic only and not finality evidence";

/// The only `VersionedWireConsensusMessage` version decoded.
pub const VOTOR_WIRE_VERSION: u8 = 1;
/// Fixed BLS signature field size on the Votor wire (192-byte
/// uncompressed G2 affine form).
pub const BLS_SIGNATURE_WIRE_BYTES: usize = 192;
/// Defensive bound on one wire message. The largest grammar-
/// valid message (block certificate, 65,535-rank base3 bitmap)
/// is under 13.5 KiB; this admits it with headroom and nothing
/// unbounded.
pub const MAX_VOTOR_WIRE_BYTES: usize = 16_384;
/// Largest signer-store bitmap: 3-byte header plus
/// `ceil(65_535 / 5)` base3 payload bytes (base3 is wider per
/// rank than base2, so it sets the canonical maximum;
/// the previous base2-sized bound rejected grammar-valid
/// base3 certificates above ~40,960 ranks). Threshold
/// assessment still caps the rank map at
/// [`MAX_RANK_MAP_ENTRIES`], a separate model bound.
pub const MAX_SIGNER_BITMAP_WIRE_BYTES: usize = 3 + 13_107;
/// Genesis certificate threshold percent (migration handoff).
pub const GENESIS_CERTIFICATE_THRESHOLD_PERCENT: u128 = 82;
/// Bound on rank-map entries in one threshold assessment
/// (matches [`MAX_STAKE_ENTRIES`]).
pub const MAX_RANK_MAP_ENTRIES: usize = MAX_STAKE_ENTRIES;

/// One Votor wire message kind (tag pinned at
/// [`VOTOR_WIRE_SOURCE_PIN`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VotorWireKind {
    NotarVote,
    FinalizeVote,
    SkipVote,
    NotarFallbackVote,
    SkipFallbackVote,
    GenesisVote,
    FinalizeCert,
    FastFinalizeCert,
    NotarCert,
    NotarFallbackCert,
    SkipCert,
    GenesisCert,
}

impl VotorWireKind {
    pub fn from_tag(tag: u8) -> Option<Self> {
        Some(match tag {
            1 => VotorWireKind::NotarVote,
            2 => VotorWireKind::FinalizeVote,
            3 => VotorWireKind::SkipVote,
            4 => VotorWireKind::NotarFallbackVote,
            5 => VotorWireKind::SkipFallbackVote,
            6 => VotorWireKind::GenesisVote,
            7 => VotorWireKind::FinalizeCert,
            8 => VotorWireKind::FastFinalizeCert,
            9 => VotorWireKind::NotarCert,
            10 => VotorWireKind::NotarFallbackCert,
            11 => VotorWireKind::SkipCert,
            12 => VotorWireKind::GenesisCert,
            _ => return None,
        })
    }

    pub fn tag(&self) -> u8 {
        match self {
            VotorWireKind::NotarVote => 1,
            VotorWireKind::FinalizeVote => 2,
            VotorWireKind::SkipVote => 3,
            VotorWireKind::NotarFallbackVote => 4,
            VotorWireKind::SkipFallbackVote => 5,
            VotorWireKind::GenesisVote => 6,
            VotorWireKind::FinalizeCert => 7,
            VotorWireKind::FastFinalizeCert => 8,
            VotorWireKind::NotarCert => 9,
            VotorWireKind::NotarFallbackCert => 10,
            VotorWireKind::SkipCert => 11,
            VotorWireKind::GenesisCert => 12,
        }
    }

    pub fn is_certificate(&self) -> bool {
        self.tag() >= 7
    }

    /// Block-target kinds carry `slot + block_id`; the rest
    /// carry a bare slot (finalize/skip name no block, which is
    /// why slow finality needs a notarization certificate to
    /// say *which* block finalized).
    pub fn is_block_target(&self) -> bool {
        matches!(
            self,
            VotorWireKind::NotarVote
                | VotorWireKind::NotarFallbackVote
                | VotorWireKind::GenesisVote
                | VotorWireKind::FastFinalizeCert
                | VotorWireKind::NotarCert
                | VotorWireKind::NotarFallbackCert
                | VotorWireKind::GenesisCert
        )
    }

    /// Certificate threshold percent; `None` for votes.
    pub fn threshold_percent(&self) -> Option<u128> {
        match self {
            VotorWireKind::FinalizeCert
            | VotorWireKind::NotarCert
            | VotorWireKind::NotarFallbackCert
            | VotorWireKind::SkipCert => Some(CERTIFICATE_THRESHOLD_PERCENT),
            VotorWireKind::FastFinalizeCert => Some(FAST_FINALIZATION_THRESHOLD_PERCENT),
            VotorWireKind::GenesisCert => Some(GENESIS_CERTIFICATE_THRESHOLD_PERCENT),
            _ => None,
        }
    }

    /// Only the two certificates aggregating two vote kinds may
    /// carry a base3 bitmap (digit 1 = primary, 2 = fallback).
    pub fn allows_base3_bitmap(&self) -> bool {
        matches!(
            self,
            VotorWireKind::NotarFallbackCert | VotorWireKind::SkipCert
        )
    }
}

/// Signer-store bitmap encoding version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerBitmapEncoding {
    /// Version 0: one bit per rank, LSB first.
    Base2,
    /// Version 1: five ternary digits per byte, least
    /// significant digit first (1 = primary, 2 = fallback).
    Base3,
}

/// A strictly decoded signer bitmap. Ranks are positions in the
/// epoch rank map; this type does not know or authenticate
/// that map. Primary and fallback rank lists are disjoint by
/// construction (a base3 digit is 0, 1, or 2, never both), so
/// one rank can never be counted twice from one bitmap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSignerBitmap {
    pub encoding: SignerBitmapEncoding,
    /// Rank count declared in the bitmap header. A threshold
    /// assessment requires it to equal the rank map length
    /// exactly, so a bitmap from another epoch/rank map cannot
    /// be replayed against this one.
    pub rank_count: usize,
    /// Ranks that signed the primary vote kind, ascending.
    pub primary_ranks: Vec<u16>,
    /// Ranks that signed the fallback vote kind, ascending
    /// (base3 only; empty for base2).
    pub fallback_ranks: Vec<u16>,
}

impl DecodedSignerBitmap {
    pub fn signer_count(&self) -> usize {
        self.primary_ranks.len() + self.fallback_ranks.len()
    }

    /// Every signing rank, ascending, each exactly once.
    pub fn signer_ranks(&self) -> Vec<u16> {
        let mut ranks = Vec::with_capacity(self.signer_count());
        let (mut i, mut j) = (0usize, 0usize);
        while i < self.primary_ranks.len() && j < self.fallback_ranks.len() {
            if self.primary_ranks[i] < self.fallback_ranks[j] {
                ranks.push(self.primary_ranks[i]);
                i += 1;
            } else {
                ranks.push(self.fallback_ranks[j]);
                j += 1;
            }
        }
        ranks.extend_from_slice(&self.primary_ranks[i..]);
        ranks.extend_from_slice(&self.fallback_ranks[j..]);
        ranks
    }
}

fn invalid_wire(why: &'static str) -> VoteObserveError {
    VoteObserveError::InvalidDecisionInput(why)
}

/// Strictly decodes one `solana-signer-store` bitmap. Rejects
/// (fail-closed, where upstream decoding is laxer): unknown
/// version, zero rank count, payload length not exactly the
/// canonical size for the declared rank count, non-zero
/// padding bits/digits beyond the rank count, and base3 bytes
/// `>= 243` (not five ternary digits). A bitmap with zero
/// signers decodes here but is rejected as a certificate by
/// [`decode_votor_wire_message`].
pub fn decode_signer_bitmap(bytes: &[u8]) -> ObserveResult<DecodedSignerBitmap> {
    if bytes.len() > MAX_SIGNER_BITMAP_WIRE_BYTES {
        return Err(VoteObserveError::LengthExceedsBound {
            len: bytes.len() as u64,
            max: MAX_SIGNER_BITMAP_WIRE_BYTES,
        });
    }
    if bytes.len() < 3 {
        return Err(invalid_wire("signer bitmap shorter than 3-byte header"));
    }
    let encoding = match bytes[0] {
        0 => SignerBitmapEncoding::Base2,
        1 => SignerBitmapEncoding::Base3,
        _ => return Err(invalid_wire("signer bitmap version is not base2/base3")),
    };
    let rank_count = usize::from(u16::from_le_bytes([bytes[1], bytes[2]]));
    if rank_count == 0 {
        return Err(invalid_wire("signer bitmap declares zero ranks"));
    }
    let payload = &bytes[3..];
    let expected = match encoding {
        SignerBitmapEncoding::Base2 => rank_count.div_ceil(8),
        SignerBitmapEncoding::Base3 => rank_count.div_ceil(5),
    };
    if payload.len() != expected {
        return Err(invalid_wire(
            "signer bitmap payload length does not match declared rank count",
        ));
    }
    let mut primary_ranks = Vec::new();
    let mut fallback_ranks = Vec::new();
    match encoding {
        SignerBitmapEncoding::Base2 => {
            // Forged padding: bits at or beyond rank_count in
            // the final byte must be zero, never extra signers.
            let used_bits = rank_count % 8;
            if used_bits != 0 {
                let padding_mask = 0xFFu8 << used_bits;
                if payload[expected - 1] & padding_mask != 0 {
                    return Err(invalid_wire(
                        "signer bitmap has set padding bits beyond rank count",
                    ));
                }
            }
            for rank in 0..rank_count {
                if payload[rank / 8] >> (rank % 8) & 1 == 1 {
                    primary_ranks.push(rank as u16);
                }
            }
        }
        SignerBitmapEncoding::Base3 => {
            for (chunk, &byte) in payload.iter().enumerate() {
                if byte >= 243 {
                    return Err(invalid_wire(
                        "base3 signer bitmap byte is not five ternary digits",
                    ));
                }
                let digits_here = (rank_count - chunk * 5).min(5);
                // Forged padding: digits beyond rank_count in
                // the final chunk must be zero.
                if digits_here < 5 && u32::from(byte) >= 3u32.pow(digits_here as u32) {
                    return Err(invalid_wire(
                        "base3 signer bitmap has non-zero padding digits",
                    ));
                }
                let mut value = byte;
                for digit in 0..digits_here {
                    let rank = (chunk * 5 + digit) as u16;
                    match value % 3 {
                        1 => primary_ranks.push(rank),
                        2 => fallback_ranks.push(rank),
                        _ => {}
                    }
                    value /= 3;
                }
            }
        }
    }
    Ok(DecodedSignerBitmap {
        encoding,
        rank_count,
        primary_ranks,
        fallback_ranks,
    })
}

/// One decoded Votor wire message. The signature field is
/// carried as opaque bytes: it is **not** verified, and no
/// field of this struct is authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VotorWireMessage {
    pub kind: VotorWireKind,
    pub slot: u64,
    /// Present exactly for block-target kinds.
    pub block_id: Option<Hash32>,
    /// 192-byte BLS signature field, unverified.
    pub signature: [u8; BLS_SIGNATURE_WIRE_BYTES],
    /// Decoded signer bitmap (certificates only).
    pub bitmap: Option<DecodedSignerBitmap>,
    /// Raw bitmap bytes as received (certificates only), for
    /// handing to a future BLS gate without re-encoding.
    pub raw_bitmap: Option<Vec<u8>>,
    pub shred_version: u16,
    pub label: &'static str,
}

fn reject_degenerate_signature(signature: &[u8; BLS_SIGNATURE_WIRE_BYTES]) -> ObserveResult<()> {
    // Shape only: all-zero is not a point encoding, and the two
    // infinity encodings (uncompressed 0x40.., compressed
    // 0xc0.. in the 192-byte envelope) can never be a real
    // vote/aggregate signature. Point validity itself needs
    // the BLS library that is not in tree.
    let all_zero = signature.iter().all(|byte| *byte == 0);
    // The infinity flag (0x40) is set only by the point
    // at infinity in BLS12-381 serialization, whatever the
    // remaining bytes claim; a vote/aggregate signature is
    // never infinity, and flag-plus-nonzero-rest is malformed.
    let infinity_shaped = signature[0] & 0x40 != 0;
    if all_zero || infinity_shaped {
        return Err(invalid_wire(
            "BLS signature field is all-zero or infinity-shaped",
        ));
    }
    Ok(())
}

/// Strictly decodes one `VersionedWireConsensusMessage` V1
/// datagram. Exact-length only: truncated fields, a bitmap
/// length that does not land exactly on the shred-version
/// trailer, and trailing bytes are all rejected. When
/// `expected_shred_version` is given, a mismatch is rejected
/// (the canonical receiver filters on it before verification).
/// Certificates must name at least one signer and may carry a
/// base3 bitmap only for NotarFallback/Skip. Decoding never
/// verifies the BLS signature.
pub fn decode_votor_wire_message(
    bytes: &[u8],
    expected_shred_version: Option<u16>,
) -> ObserveResult<VotorWireMessage> {
    if bytes.len() > MAX_VOTOR_WIRE_BYTES {
        return Err(VoteObserveError::LengthExceedsBound {
            len: bytes.len() as u64,
            max: MAX_VOTOR_WIRE_BYTES,
        });
    }
    let mut reader = Reader::new(bytes);
    let version = reader.u8()?;
    if version != VOTOR_WIRE_VERSION {
        return Err(invalid_wire("Votor wire version is not V1"));
    }
    let tag = reader.u8()?;
    let kind =
        VotorWireKind::from_tag(tag).ok_or(invalid_wire("Votor wire kind tag outside 1..=12"))?;
    let slot = reader.u64_le()?;
    let block_id = if kind.is_block_target() {
        let block_id = reader.hash32()?;
        if block_id == [0u8; 32] {
            return Err(invalid_wire("Votor block id is the all-zero sentinel"));
        }
        Some(block_id)
    } else {
        None
    };
    let signature_bytes = reader.exact(BLS_SIGNATURE_WIRE_BYTES)?;
    let mut signature = [0u8; BLS_SIGNATURE_WIRE_BYTES];
    signature.copy_from_slice(signature_bytes);
    reject_degenerate_signature(&signature)?;
    let (bitmap, raw_bitmap) = if kind.is_certificate() {
        let bitmap_len = reader.u64_le()?;
        if bitmap_len > MAX_SIGNER_BITMAP_WIRE_BYTES as u64 {
            return Err(VoteObserveError::LengthExceedsBound {
                len: bitmap_len,
                max: MAX_SIGNER_BITMAP_WIRE_BYTES,
            });
        }
        let raw = reader.exact(bitmap_len as usize)?.to_vec();
        let decoded = decode_signer_bitmap(&raw)?;
        if decoded.encoding == SignerBitmapEncoding::Base3 && !kind.allows_base3_bitmap() {
            return Err(invalid_wire(
                "base3 signer bitmap on a certificate kind that aggregates one vote kind",
            ));
        }
        if decoded.signer_count() == 0 {
            return Err(invalid_wire("certificate bitmap names zero signers"));
        }
        (Some(decoded), Some(raw))
    } else {
        (None, None)
    };
    let shred_bytes = reader.exact(2)?;
    let shred_version = u16::from_le_bytes([shred_bytes[0], shred_bytes[1]]);
    if reader.remaining() != 0 {
        return Err(invalid_wire("trailing bytes after Votor wire message"));
    }
    if let Some(expected) = expected_shred_version
        && shred_version != expected
    {
        return Err(invalid_wire("Votor shred version mismatch"));
    }
    Ok(VotorWireMessage {
        kind,
        slot,
        block_id,
        signature,
        bitmap,
        raw_bitmap,
        shred_version,
        label: VOTOR_WIRE_OBSERVATION_LABEL,
    })
}

/// One entry of a caller-supplied epoch rank map: slice order
/// is rank order (entry `i` is rank `i`). The caller asserts
/// this is the consensus rank map for the certificate's epoch;
/// deriving it from vote accounts (BLS key registration,
/// invalid/duplicate-key filtering, stake snapshot selection)
/// is not implemented here. `bls_pubkey` is the 48-byte
/// compressed G1 key as registered; it is used only for
/// duplicate detection and rank-order validation, never for
/// verification (no BLS library, see
/// [`BLS_DEPENDENCY_DECISION`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RankedStakeEntry {
    pub validator: ValidatorId,
    pub bls_pubkey: [u8; 48],
    pub stake: u64,
}

fn validate_rank_map(rank_map: &[RankedStakeEntry]) -> ObserveResult<u128> {
    if rank_map.is_empty() {
        return Err(invalid_wire("rank map is empty"));
    }
    if rank_map.len() > MAX_RANK_MAP_ENTRIES {
        return Err(invalid_wire("rank map exceeds bound"));
    }
    let mut validators: BTreeSet<ValidatorId> = BTreeSet::new();
    let mut bls_pubkeys: BTreeSet<[u8; 48]> = BTreeSet::new();
    let mut total: u128 = 0;
    for (rank, entry) in rank_map.iter().enumerate() {
        if entry.stake == 0 {
            return Err(invalid_wire("rank map entry has zero stake"));
        }
        if entry.validator == [0u8; 32] {
            return Err(invalid_wire("rank map entry has all-zero validator id"));
        }
        if entry.bls_pubkey == [0u8; 48] || entry.bls_pubkey[0] & 0x40 != 0 {
            // All-zero, or infinity flag set: never a usable
            // registered G1 key (shape only; subgroup/PoP
            // checks still need the BLS library).
            return Err(invalid_wire(
                "rank map entry has all-zero or infinity-shaped BLS pubkey",
            ));
        }
        // Duplicate-signer defence: one validator (or one BLS
        // key) at two ranks would let one signature's stake be
        // counted twice from a single bitmap.
        if !validators.insert(entry.validator) {
            return Err(invalid_wire(
                "duplicate validator in rank map (duplicate signer)",
            ));
        }
        if !bls_pubkeys.insert(entry.bls_pubkey) {
            return Err(invalid_wire(
                "duplicate BLS pubkey in rank map (duplicate signer)",
            ));
        }
        // Rank order is stake descending, BLS pubkey ascending
        // on ties. An unsorted map would attribute bitmap
        // ranks to the wrong validators, so refuse it instead
        // of tallying against a forged ordering.
        if rank > 0 {
            let previous = &rank_map[rank - 1];
            let ordered = previous.stake > entry.stake
                || (previous.stake == entry.stake && previous.bls_pubkey < entry.bls_pubkey);
            if !ordered {
                return Err(invalid_wire(
                    "rank map is not in rank order (stake desc, BLS pubkey asc)",
                ));
            }
        }
        total += u128::from(entry.stake);
    }
    if total == 0 {
        return Err(VoteObserveError::ZeroTotalStake);
    }
    Ok(total)
}

/// Exact `ceil(total * percent / 100)` for `percent <= 100`,
/// decomposed so no intermediate can overflow.
fn required_stake_exact(total: u128, percent: u128) -> u128 {
    debug_assert!(percent <= 100);
    (total / 100) * percent + ((total % 100) * percent).div_ceil(100)
}

/// Threshold arithmetic for one decoded certificate against
/// one rank map. `threshold_met_arithmetic_only` is exactly
/// what the name says: the bitmap's claimed signers hold
/// enough stake *if* the bitmap and rank map are honest and
/// the aggregate signature verifies, none of which is checked
/// here. Never present this as a verified certificate or as
/// finality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateThresholdAssessment {
    pub kind: VotorWireKind,
    pub slot: u64,
    pub block_id: Option<Hash32>,
    pub shred_version: u16,
    pub signer_count: usize,
    pub primary_signer_count: usize,
    pub fallback_signer_count: usize,
    /// Every signing rank once, ascending.
    pub signer_ranks: Vec<u16>,
    pub signing_stake: u128,
    pub total_stake: u128,
    pub threshold_percent: u128,
    pub required_stake: u128,
    pub stake_needed: u128,
    pub threshold_met_arithmetic_only: bool,
    pub bls_gate: BlsGateStatus,
    pub label: &'static str,
}

/// Accounts one decoded certificate's claimed signing stake
/// against a caller-supplied rank map. Fail-closed on: a vote
/// (non-certificate) message, an invalid/duplicate/unsorted
/// rank map, and a bitmap whose declared rank count does not
/// equal the rank map length exactly (forged or cross-epoch
/// bitmap). Each signing rank's stake is counted exactly
/// once. Below-threshold is a normal `Ok` assessment with
/// `threshold_met_arithmetic_only == false`, not an error.
pub fn assess_votor_certificate_threshold(
    message: &VotorWireMessage,
    rank_map: &[RankedStakeEntry],
) -> ObserveResult<CertificateThresholdAssessment> {
    let threshold_percent = message
        .kind
        .threshold_percent()
        .ok_or(invalid_wire("threshold assessment needs a certificate"))?;
    let bitmap = message
        .bitmap
        .as_ref()
        .ok_or(invalid_wire("certificate message carries no bitmap"))?;
    // Forged-struct defence: `VotorWireMessage` and
    // `DecodedSignerBitmap` have public fields, so a caller can
    // hand-build one that never went through
    // `decode_votor_wire_message`. Re-validate every invariant
    // the decoder enforces before tallying, or a duplicated /
    // overlapping rank would be counted twice and a degenerate
    // signature or wrong-kind bitmap would be assessed as if
    // decoded. (Still arithmetic only; BLS stays blocked.)
    if message.label != VOTOR_WIRE_OBSERVATION_LABEL {
        return Err(invalid_wire(
            "certificate message label is not the Votor wire observation label",
        ));
    }
    reject_degenerate_signature(&message.signature)?;
    if message.kind.is_block_target() != message.block_id.is_some()
        || message.block_id == Some([0u8; 32])
    {
        return Err(invalid_wire(
            "certificate block id presence does not match its kind",
        ));
    }
    if bitmap.encoding == SignerBitmapEncoding::Base3 && !message.kind.allows_base3_bitmap() {
        return Err(invalid_wire(
            "base3 signer bitmap on a certificate kind that aggregates one vote kind",
        ));
    }
    if bitmap.encoding == SignerBitmapEncoding::Base2 && !bitmap.fallback_ranks.is_empty() {
        return Err(invalid_wire("base2 signer bitmap carries fallback ranks"));
    }
    if bitmap.signer_count() == 0 {
        return Err(invalid_wire("certificate bitmap names zero signers"));
    }
    // Forged-struct bounds: the wire header is a u16 rank
    // count and each rank signs at most once, so neither list
    // (nor their sum) can exceed it. Checked before the merge
    // in `signer_ranks` allocates on forged lengths.
    if bitmap.rank_count > usize::from(u16::MAX)
        || bitmap.primary_ranks.len() > bitmap.rank_count
        || bitmap.fallback_ranks.len() > bitmap.rank_count
        || bitmap.signer_count() > bitmap.rank_count
    {
        return Err(invalid_wire(
            "signer bitmap rank count or signer lists exceed wire bounds",
        ));
    }
    if let Some(raw) = &message.raw_bitmap
        && decode_signer_bitmap(raw)? != *bitmap
    {
        return Err(invalid_wire(
            "raw signer bitmap does not decode to the carried bitmap",
        ));
    }
    let total_stake = validate_rank_map(rank_map)?;
    if bitmap.rank_count != rank_map.len() {
        return Err(invalid_wire(
            "signer bitmap rank count does not match rank map length",
        ));
    }
    let signer_ranks = bitmap.signer_ranks();
    // Strictly ascending merged ranks prove each list is
    // sorted, duplicate-free, and disjoint from the other
    // (each list is a subsequence of the merge); every rank
    // must also lie inside the declared rank count.
    if signer_ranks.windows(2).any(|pair| pair[1] <= pair[0])
        || signer_ranks
            .iter()
            .any(|&rank| usize::from(rank) >= bitmap.rank_count)
    {
        return Err(invalid_wire(
            "signer ranks are duplicated, overlapping, unsorted, or outside rank count",
        ));
    }
    let mut signing_stake: u128 = 0;
    for &rank in &signer_ranks {
        // rank < rank_count == rank_map.len() by construction;
        // stay fail-closed rather than indexing blindly.
        let entry = rank_map
            .get(usize::from(rank))
            .ok_or(invalid_wire("signer rank outside rank map"))?;
        signing_stake += u128::from(entry.stake);
    }
    let required_stake = required_stake_exact(total_stake, threshold_percent);
    Ok(CertificateThresholdAssessment {
        kind: message.kind,
        slot: message.slot,
        block_id: message.block_id,
        shred_version: message.shred_version,
        signer_count: signer_ranks.len(),
        primary_signer_count: bitmap.primary_ranks.len(),
        fallback_signer_count: bitmap.fallback_ranks.len(),
        signer_ranks,
        signing_stake,
        total_stake,
        threshold_percent,
        required_stake,
        stake_needed: required_stake.saturating_sub(signing_stake),
        threshold_met_arithmetic_only: signing_stake >= required_stake,
        bls_gate: bls_gate_status(),
        label: VOTOR_WIRE_OBSERVATION_LABEL,
    })
}

/// The only path from a decoded Votor certificate toward a
/// [`VerifiedBlsCertificate`], and it never succeeds in this
/// tree: shape/threshold failures are reported first (a
/// below-threshold or forged-width bitmap is rejected on its
/// own terms), and a threshold-met certificate is still
/// [`VoteObserveError::BlsVerificationBlocked`], because no
/// established BLS library is pinned (see
/// [`BLS_DEPENDENCY_DECISION`]). Threshold arithmetic must
/// never be substituted for aggregate verification.
pub fn require_votor_certificate_bls_verification(
    message: &VotorWireMessage,
    rank_map: &[RankedStakeEntry],
) -> ObserveResult<VerifiedBlsCertificate> {
    let assessment = assess_votor_certificate_threshold(message, rank_map)?;
    if !assessment.threshold_met_arithmetic_only {
        return Err(invalid_wire(
            "certificate signing stake is below its threshold",
        ));
    }
    Err(VoteObserveError::BlsVerificationBlocked(
        "no established BLS12-381 library pinned in Cargo.lock; \
         see BLS_DEPENDENCY_DECISION and BLS_GATE_CRITERIA",
    ))
}
