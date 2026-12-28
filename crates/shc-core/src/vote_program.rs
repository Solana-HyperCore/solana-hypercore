//! Vote program exact covered subset: the instructions whose state
//! transition this core can execute exactly with the state it
//! actually has (account lamports/owner/data + signer/writable
//! flags + caller rent parameters), and no others.
//!
//! # In simple words
//!
//! Example: a validator rotates its withdraw authority, changes
//! commission, updates its node identity, or withdraws lamports
//! above the rent reserve. Those transitions are exact here: the
//! stored authorized withdrawer must sign, and only the withdrawer
//! bytes `[36, 68)`, the node bytes `[4, 36)`, the commission byte
//! `[68]`, or the lamport balances change. Casting a vote is
//! **not** exact here: the tower transition needs slot hashes, the
//! clock slot/epoch, the authorized-voter epoch window, and credit
//! accounting, none of which the pipeline or block replay carries.
//! Voting therefore stays uncovered rather than approximated.
//!
//! # Covered shapes (everything else is outside, named, never
//! approximated)
//!
//! - `Authorize` (1) / `AuthorizeChecked` (7), **withdrawer
//!   rotation only**: `[vote W, clock sysvar, authority S]` /
//!   `[vote W, clock sysvar, authority S, new authority S]`.
//!   Voter rotation is outside: it writes the epoch-keyed
//!   authorized-voters map and needs the Clock sysvar contents
//!   (current epoch), which neither caller carries.
//! - `AuthorizeWithSeed` (10) / `AuthorizeCheckedWithSeed` (11),
//!   withdrawer rotation only: `[vote W, clock sysvar, base S]` /
//!   `[vote W, clock sysvar, base S, new authority S]`. The
//!   current authority is derived exactly as
//!   `SHA256(base || seed || owner)` and must be the stored
//!   withdrawer.
//! - `Withdraw` (3): `[vote W, recipient W, authority S]`. The
//!   stored withdrawer signs; the vote account must retain the
//!   rent-exempt minimum for its data length under the caller's
//!   rent parameters (see limits below).
//! - `UpdateValidatorIdentity` (4):
//!   `[vote W, new node S, authority S]`; the stored withdrawer
//!   signs and the new node account is the new `node_pubkey`.
//! - `UpdateCommission` (5): `[vote W, authority S]`; the stored
//!   withdrawer signs and commission must be at most 100 (a value
//!   above 100 is a covered shape that execution-fails, exactly as
//!   a landed instruction error, not an admission rejection).
//!
//! Outside for named reasons: `InitializeAccount` /
//! `InitializeAccountV2` (clock epoch, target-version state
//! serialization, and for V2 BLS proof verification), voter
//! rotation in every `Authorize` form (epoch-keyed map vs Clock),
//! `Vote` / `VoteSwitch` / `UpdateVoteState[Switch]` /
//! `CompactUpdateVoteState[Switch]` / `TowerSync[Switch]` (tower
//! transition vs slot hashes, clock, voter epoch window, credits),
//! `UpdateCommissionCollector` / `UpdateCommissionBps` /
//! `DepositDelegatorRewards` (VoteStateV4 fields and feature
//! activation), unknown discriminants, malformed data, and account
//! lists outside the exact shapes above (extra accounts included:
//! canonical processing ignores some extras, this strict subset
//! refuses them, so a shape failure is not a canonical verdict).
//!
//! # State layout (pinned prefix, full structural validation)
//!
//! Account data is a bincode `VoteStateVersions` value. Variant
//! tags (declaration order, docs.rs `solana-vote-program` latest,
//! checked 2026-12-17): 0 `Uninitialized`, 1 `V1_14_11`, 2 `V3`,
//! 3 `V4`. Only tags 1 and 2 are covered: both serialize
//! `node_pubkey` at `[4, 36)`, `authorized_withdrawer` at
//! `[36, 68)`, `commission` at `[68]`, then the votes deque
//! (`u64` count, then 12-byte `Lockout` entries for V1_14_11 or
//! 13-byte `LandedVote` entries for V3), root-slot option,
//! authorized-voters map, prior-voters circular buffer
//! (32 entries + index), epoch-credits vector, and last
//! timestamp. Execution validates that whole structure (bounded
//! counts: at most 31 votes, 32 authorized voters, 64 epoch
//! credits; stored commission at most 100; active confirmation
//! counts in `1..=31`, never rising toward the tip; root before
//! the first vote; sorted map/credit epochs with credits at
//! least `prev_credits`; strictly increasing vote
//! slots; zero padding after the serialized end) before touching
//! the prefix, so a covered write is byte-exact against a
//! same-version canonical re-serialization of a well-formed
//! account. Tag 3 (`V4`, different prefix: collectors and
//! commission-bps replace the commission byte) execution-fails
//! with the version named, never approximated. The canonical
//! handler may convert an account to a feature-gated target
//! version on write; that conversion is **not modelled** (the
//! target version is cluster feature state neither caller
//! carries), so a covered write preserves the account's version
//! and tail bytes. That is a named divergence source against a
//! cluster whose target version differs, exactly as the pipeline
//! documents its other local divergences.
//!
//! # Rent, commission window, and other honest limits
//!
//! The withdraw reserve uses the caller's [`SystemContext`] rent
//! parameters (classic default); the live cluster rent rate is
//! not claimed, exactly as in [`crate::system_program`]. Invalid
//! (zero-component) rent parameters, or parameters whose
//! minimum-balance computation overflows, fail withdraw with
//! [`VoteError::InvalidRentParams`] rather than making the
//! reserve vacuous or a sentinel; instructions that do not
//! consult rent are unaffected.
//! `pending_delegator_rewards` is a V4-only field, so no such
//! reserve exists in the covered V1_14_11/V3 state. No
//! commission-update epoch window is enforced: SIMD-0249 (delay
//! commission updates) removes the first-half-of-epoch restriction
//! where activated; against a cluster or historical block where
//! the old window still applies, a second-half increase commits
//! here where the chain failed it, and replay comparison is what
//! would catch that divergence. There is no executable flag in
//! the account model, and a withdraw recipient is credited
//! regardless of owner (lamport credit only; no data is touched).
//!
//! # Compute units
//!
//! Vote metering is unmodelled (native builtin cost is not
//! claimed), so callers charge the
//! [`VOTE_COVERED_COMPUTE_UNIT_ALLOCATION`] bound per covered
//! instruction for limit checking, exactly as for covered Memo /
//! Ed25519 / loader-`Write` / Stake: an enforced limit below the
//! bound is outside the subset, and the bound is never reported
//! as consumption.

use std::fmt;

use crate::native_programs::{
    VOTE_PROGRAM_ID, VoteInstructionKind, VoteStrictModel, decode_vote_strict,
};
use crate::rent_sysvar::CLOCK_SYSVAR_ID;
use crate::system_program::{Account, AccountMap, AccountMeta, SystemContext};

/// Compute-unit allocation bound charged per covered Vote
/// instruction for limit checking. Bound, not consumption.
pub const VOTE_COVERED_COMPUTE_UNIT_ALLOCATION: u64 = 200_000;

/// Largest vote account data this subset will structurally
/// validate (the canonical maximum account data length). A local
/// safety bound on parse work, not a coverage rule.
pub const MAX_VOTE_ACCOUNT_DATA_BYTES: usize = 10 * 1024 * 1024;

/// True exactly for the Vote program id.
pub fn is_vote_program(program: &[u8; 32]) -> bool {
    *program == VOTE_PROGRAM_ID
}

/// One covered Vote instruction, strictly decoded with its exact
/// account shape already proven by [`vote_covered_shape`].
/// Checked variants take the new authority from the trailing
/// signer account at execution, so the same value executes
/// against either account-list form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoteCoveredInstruction {
    AuthorizeWithdrawer {
        new_withdrawer: [u8; 32],
    },
    AuthorizeCheckedWithdrawer,
    AuthorizeWithSeedWithdrawer {
        new_withdrawer: [u8; 32],
        seed: String,
        owner: [u8; 32],
    },
    AuthorizeCheckedWithSeedWithdrawer {
        seed: String,
        owner: [u8; 32],
    },
    Withdraw {
        lamports: u64,
    },
    UpdateValidatorIdentity,
    UpdateCommission {
        commission: u8,
    },
}

impl VoteCoveredInstruction {
    pub fn kind(&self) -> VoteInstructionKind {
        match self {
            VoteCoveredInstruction::AuthorizeWithdrawer { .. } => VoteInstructionKind::Authorize,
            VoteCoveredInstruction::AuthorizeCheckedWithdrawer => {
                VoteInstructionKind::AuthorizeChecked
            }
            VoteCoveredInstruction::AuthorizeWithSeedWithdrawer { .. } => {
                VoteInstructionKind::AuthorizeWithSeed
            }
            VoteCoveredInstruction::AuthorizeCheckedWithSeedWithdrawer { .. } => {
                VoteInstructionKind::AuthorizeCheckedWithSeed
            }
            VoteCoveredInstruction::Withdraw { .. } => VoteInstructionKind::Withdraw,
            VoteCoveredInstruction::UpdateValidatorIdentity => {
                VoteInstructionKind::UpdateValidatorIdentity
            }
            VoteCoveredInstruction::UpdateCommission { .. } => {
                VoteInstructionKind::UpdateCommission
            }
        }
    }

    /// Exact account count of the covered shape for this kind.
    pub fn account_count(&self) -> usize {
        match self.kind() {
            VoteInstructionKind::AuthorizeChecked
            | VoteInstructionKind::AuthorizeCheckedWithSeed => 4,
            VoteInstructionKind::UpdateCommission => 2,
            _ => 3,
        }
    }

    /// Stable label, e.g. `vote:withdraw`.
    pub fn label(&self) -> String {
        format!("vote:{}", self.kind().as_str())
    }
}

/// Why a Vote instruction is outside the covered subset. Outside
/// means admission rejection / uncovered with this reason named —
/// never executed under approximated semantics, and never a
/// canonical verdict (canonical processing accepts some shapes
/// this strict subset refuses, e.g. extra accounts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteShapeError {
    pub detail: String,
}

impl fmt::Display for VoteShapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for VoteShapeError {}

fn outside(detail: String) -> VoteShapeError {
    VoteShapeError { detail }
}

/// The named reason a non-covered kind stays outside.
fn unmodelled_reason(kind: VoteInstructionKind) -> &'static str {
    use VoteInstructionKind as K;
    match kind {
        K::InitializeAccount => {
            "initialization needs the clock epoch and target-version state serialization"
        }
        K::InitializeAccountV2 => {
            "V2 initialization needs BLS proof verification, the clock epoch, \
             and VoteStateV4 serialization"
        }
        K::Vote
        | K::VoteSwitch
        | K::UpdateVoteState
        | K::UpdateVoteStateSwitch
        | K::CompactUpdateVoteState
        | K::CompactUpdateVoteStateSwitch
        | K::TowerSync
        | K::TowerSyncSwitch => {
            "tower transition needs slot hashes, clock slot/epoch, the \
             authorized-voter epoch window, and credit accounting"
        }
        K::UpdateCommissionCollector | K::UpdateCommissionBps => {
            "commission collector/bps are VoteStateV4 fields behind feature activation"
        }
        K::DepositDelegatorRewards => {
            "pending delegator rewards are a VoteStateV4 field behind feature activation"
        }
        // Covered kinds never reach here; voter rotation is
        // rejected separately with its own reason.
        _ => "state transition not modelled",
    }
}

fn kind_from_discriminant(discriminant: u32) -> Option<VoteInstructionKind> {
    use VoteInstructionKind as K;
    Some(match discriminant {
        0 => K::InitializeAccount,
        1 => K::Authorize,
        2 => K::Vote,
        3 => K::Withdraw,
        4 => K::UpdateValidatorIdentity,
        5 => K::UpdateCommission,
        6 => K::VoteSwitch,
        7 => K::AuthorizeChecked,
        8 => K::UpdateVoteState,
        9 => K::UpdateVoteStateSwitch,
        10 => K::AuthorizeWithSeed,
        11 => K::AuthorizeCheckedWithSeed,
        12 => K::CompactUpdateVoteState,
        13 => K::CompactUpdateVoteStateSwitch,
        14 => K::TowerSync,
        15 => K::TowerSyncSwitch,
        16 => K::InitializeAccountV2,
        17 => K::UpdateCommissionCollector,
        18 => K::UpdateCommissionBps,
        19 => K::DepositDelegatorRewards,
        _ => return None,
    })
}

/// Decode instruction data into a covered instruction, without
/// account-shape checks. Data-only coverage decision for callers
/// (block replay classification) that prove the account list
/// separately; [`vote_covered_shape`] is the full check.
pub fn decode_vote_covered(data: &[u8]) -> Result<VoteCoveredInstruction, VoteShapeError> {
    let discriminant = data
        .get(0..4)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
        .ok_or_else(|| {
            outside(format!(
                "vote malformed shape (instruction data is {} bytes, below the \
                 4-byte discriminant); not executed",
                data.len()
            ))
        })?;
    let kind = kind_from_discriminant(discriminant).ok_or_else(|| {
        outside(format!(
            "vote:unknown-{discriminant} execution semantics not modelled \
             (unknown discriminant); not executed"
        ))
    })?;
    use VoteInstructionKind as K;
    // UpdateCommission is decoded manually: the strict decoder
    // rejects commission > 100 as a model rule, but canonically
    // that is a landed instruction error (fee charged), so the
    // shape is covered and execution fails. Exact length is
    // still required here.
    if kind == K::UpdateCommission {
        if data.len() != 5 {
            return Err(outside(format!(
                "vote:update-commission malformed shape (instruction data is \
                 {} bytes, expected exactly 5); not executed",
                data.len()
            )));
        }
        return Ok(VoteCoveredInstruction::UpdateCommission {
            commission: data[4],
        });
    }
    if !matches!(
        kind,
        K::Authorize
            | K::AuthorizeChecked
            | K::AuthorizeWithSeed
            | K::AuthorizeCheckedWithSeed
            | K::Withdraw
            | K::UpdateValidatorIdentity
    ) {
        return Err(outside(format!(
            "vote:{} execution semantics not modelled ({}); not executed",
            kind.as_str(),
            unmodelled_reason(kind)
        )));
    }
    let model = decode_vote_strict(data)
        .map_err(|error| outside(format!("vote malformed shape ({error}); not executed")))?;
    let covered = match model {
        VoteStrictModel::Authorize {
            new_authority,
            authorize_type,
        } => {
            if authorize_type != 1 {
                return Err(outside(
                    "vote:authorize voter rotation writes the epoch-keyed \
                     authorized-voters map and needs the clock epoch; only \
                     withdrawer rotation is covered; not executed"
                        .to_string(),
                ));
            }
            VoteCoveredInstruction::AuthorizeWithdrawer {
                new_withdrawer: new_authority,
            }
        }
        VoteStrictModel::AuthorizeChecked { authorize_type } => {
            if authorize_type != 1 {
                return Err(outside(
                    "vote:authorize-checked voter rotation writes the epoch-keyed \
                     authorized-voters map and needs the clock epoch; only \
                     withdrawer rotation is covered; not executed"
                        .to_string(),
                ));
            }
            VoteCoveredInstruction::AuthorizeCheckedWithdrawer
        }
        VoteStrictModel::AuthorizeWithSeed {
            authorize_type,
            owner,
            seed,
            new_authority,
        } => {
            if authorize_type != 1 {
                return Err(outside(
                    "vote authorize-with-seed voter rotation writes the \
                     epoch-keyed authorized-voters map and needs the clock \
                     epoch; only withdrawer rotation is covered; not executed"
                        .to_string(),
                ));
            }
            match new_authority {
                Some(new_withdrawer) => VoteCoveredInstruction::AuthorizeWithSeedWithdrawer {
                    new_withdrawer,
                    seed,
                    owner,
                },
                None => VoteCoveredInstruction::AuthorizeCheckedWithSeedWithdrawer { seed, owner },
            }
        }
        VoteStrictModel::Withdraw { lamports } => VoteCoveredInstruction::Withdraw { lamports },
        VoteStrictModel::UpdateValidatorIdentity => VoteCoveredInstruction::UpdateValidatorIdentity,
        _ => unreachable!("covered kinds decoded above"),
    };
    Ok(covered)
}

/// Per-pubkey flag consistency: privileges are per account key in
/// a resolved transaction, so the same pubkey cannot be signer at
/// one position and non-signer (or writable vs read-only) at
/// another in the same instruction.
fn check_flag_consistency(metas: &[AccountMeta]) -> Result<(), VoteShapeError> {
    for (i, a) in metas.iter().enumerate() {
        for b in &metas[i + 1..] {
            if a.id == b.id && (a.is_signer != b.is_signer || a.is_writable != b.is_writable) {
                return Err(outside(
                    "same account presented with inconsistent signer/writable flags".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn require_signer(meta: &AccountMeta, role: &str) -> Result<(), VoteShapeError> {
    if meta.is_signer {
        Ok(())
    } else {
        Err(outside(format!("{role} account is not a signer")))
    }
}

fn require_writable(meta: &AccountMeta, role: &str) -> Result<(), VoteShapeError> {
    if meta.is_writable {
        Ok(())
    } else {
        Err(outside(format!("{role} account is not writable")))
    }
}

/// Covered-shape check: strict data decode plus the exact
/// positional account list (pinned clock sysvar id, required
/// signer/writable flags, no extra accounts). Account *state*
/// (owner, version tag, stored withdrawer, balances) is an
/// execution outcome, not shape, exactly as for covered
/// Memo/loader-`Write`/Stake.
pub fn vote_covered_shape(
    data: &[u8],
    metas: &[AccountMeta],
) -> Result<VoteCoveredInstruction, VoteShapeError> {
    let covered = decode_vote_covered(data)?;
    check_flag_consistency(metas)?;
    let expected = covered.account_count();
    if metas.len() != expected {
        return Err(outside(format!(
            "{} with {} accounts is outside the covered shape (exactly \
             {expected}); not executed",
            covered.label(),
            metas.len()
        )));
    }
    require_writable(&metas[0], "vote")?;
    use VoteCoveredInstruction as C;
    match &covered {
        C::AuthorizeWithdrawer { .. }
        | C::AuthorizeCheckedWithdrawer
        | C::AuthorizeWithSeedWithdrawer { .. }
        | C::AuthorizeCheckedWithSeedWithdrawer { .. } => {
            let clock = &metas[1];
            if clock.id != CLOCK_SYSVAR_ID || clock.is_signer || clock.is_writable {
                return Err(outside(
                    "clock sysvar position does not hold the exact read-only \
                     non-signer sysvar account"
                        .to_string(),
                ));
            }
            require_signer(&metas[2], "authority")?;
            if metas.len() == 4 {
                require_signer(&metas[3], "new authority")?;
            }
        }
        C::Withdraw { .. } => {
            require_writable(&metas[1], "recipient")?;
            require_signer(&metas[2], "authority")?;
        }
        C::UpdateValidatorIdentity => {
            require_signer(&metas[1], "new validator identity")?;
            require_signer(&metas[2], "authority")?;
        }
        C::UpdateCommission { .. } => {
            require_signer(&metas[1], "authority")?;
        }
    }
    Ok(covered)
}

/// The stored withdrawer this covered instruction requires: the
/// authority signer account, or the seed-derived authority for
/// the with-seed forms. `None` outside the covered subset.
/// Callers must not invent a vote account around this value and
/// call the result source-chain evidence; block replay's
/// synthetic state invents no vote accounts.
pub fn vote_assumed_withdrawer(data: &[u8], metas: &[AccountMeta]) -> Option<[u8; 32]> {
    let covered = vote_covered_shape(data, metas).ok()?;
    Some(match &covered {
        VoteCoveredInstruction::AuthorizeWithSeedWithdrawer { seed, owner, .. }
        | VoteCoveredInstruction::AuthorizeCheckedWithSeedWithdrawer { seed, owner } => {
            derive_vote_authority(&metas[2].id, seed, owner)
        }
        VoteCoveredInstruction::UpdateCommission { .. } => metas[1].id,
        _ => metas[2].id,
    })
}

/// Withdraw amount of a covered `Withdraw` instruction.
/// `None` otherwise.
pub fn vote_withdraw_lamports(data: &[u8]) -> Option<u64> {
    match decode_vote_covered(data) {
        Ok(VoteCoveredInstruction::Withdraw { lamports }) => Some(lamports),
        _ => None,
    }
}

/// Canonical seed-derived authority:
/// `SHA256(base || seed_bytes || owner)`.
pub fn derive_vote_authority(base: &[u8; 32], seed: &str, owner: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(32 + seed.len() + 32);
    input.extend_from_slice(base);
    input.extend_from_slice(seed.as_bytes());
    input.extend_from_slice(owner);
    crate::hash::sha256(&input)
}

/// Serialized `VoteStateVersions::V3` account data with an empty
/// tower, no root, one authorized voter (`node` at epoch 0), no
/// epoch credits, and zero last timestamp, with no padding. For
/// tests and labelled caller-supplied pre-state; this is the exact
/// bincode layout [`apply_vote_covered`] validates, not a claim
/// about the canonical allocated account size.
pub fn vote_account_data_v3(
    node_pubkey: [u8; 32],
    authorized_withdrawer: [u8; 32],
    commission: u8,
) -> Vec<u8> {
    let mut data = Vec::with_capacity(1694);
    data.extend_from_slice(&2u32.to_le_bytes()); // V3 tag
    data.extend_from_slice(&node_pubkey);
    data.extend_from_slice(&authorized_withdrawer);
    data.push(commission);
    data.extend_from_slice(&0u64.to_le_bytes()); // votes: empty
    data.push(0); // root_slot: None
    data.extend_from_slice(&1u64.to_le_bytes()); // authorized_voters: 1 entry
    data.extend_from_slice(&0u64.to_le_bytes()); // epoch 0
    data.extend_from_slice(&node_pubkey);
    data.resize(data.len() + 32 * 48 + 8, 0); // prior_voters circ buf + idx
    data.extend_from_slice(&0u64.to_le_bytes()); // epoch_credits: empty
    data.resize(data.len() + 16, 0); // last_timestamp
    data
}

/// Why a covered Vote instruction fails at execution. Every
/// variant is a landed instruction error (fee charged, effects
/// rolled back by the caller), never an admission rejection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoteError {
    /// Vote account absent from state (absent = empty system
    /// account, so it cannot be vote-owned).
    AccountAbsent,
    NotVoteOwned,
    NotWritable,
    /// Version tag 0: uninitialized account.
    Uninitialized,
    /// Version tag outside the covered V1_14_11/V3 layouts
    /// (3 is VoteStateV4, whose prefix differs).
    UnsupportedStateVersion {
        tag: u32,
    },
    /// Account data is not a structurally valid covered-version
    /// vote state (truncated, oversized counts, unsorted map,
    /// non-zero padding, ...). The detail names the field.
    InvalidStateData {
        detail: &'static str,
    },
    /// Signing/derived authority is not the stored withdrawer, or
    /// a required signer flag is absent.
    MissingAuthoritySignature,
    /// Commission above 100 percent.
    CommissionTooHigh {
        commission: u8,
    },
    /// Withdraw amount above the vote account balance.
    InsufficientFunds {
        lamports: u64,
        amount: u64,
    },
    /// Withdraw would leave the vote account below the
    /// rent-exempt minimum for its data length.
    InsufficientRentReserve {
        remaining: u64,
        minimum: u64,
    },
    /// Recipient balance would overflow.
    RecipientOverflow,
    /// Metas do not match the shape proven at admission
    /// (defence in depth; direct callers only).
    ShapeMismatch,
    /// Caller rent parameters are invalid (a zero component) or
    /// their minimum-balance computation overflows, so no exact
    /// rent-exempt reserve exists to retain.
    InvalidRentParams,
}

impl fmt::Display for VoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VoteError::AccountAbsent => {
                write!(f, "vote account absent from state (not vote-owned)")
            }
            VoteError::NotVoteOwned => {
                write!(f, "vote account is not owned by the vote program")
            }
            VoteError::NotWritable => write!(f, "vote account is not writable"),
            VoteError::Uninitialized => write!(f, "vote account is uninitialized"),
            VoteError::UnsupportedStateVersion { tag } => write!(
                f,
                "vote account state version tag {tag} is outside the covered \
                 V1_14_11/V3 layouts"
            ),
            VoteError::InvalidStateData { detail } => {
                write!(
                    f,
                    "vote account data is not a valid covered vote state: {detail}"
                )
            }
            VoteError::MissingAuthoritySignature => write!(
                f,
                "signing authority is not the stored authorized withdrawer \
                 (missing required signature)"
            ),
            VoteError::CommissionTooHigh { commission } => {
                write!(f, "vote commission {commission} exceeds 100 percent")
            }
            VoteError::InsufficientFunds { lamports, amount } => write!(
                f,
                "vote account holds {lamports} lamports, withdraw amount is {amount}"
            ),
            VoteError::InsufficientRentReserve { remaining, minimum } => write!(
                f,
                "withdraw would leave {remaining} lamports, rent-exempt \
                 minimum for the vote account data is {minimum}"
            ),
            VoteError::RecipientOverflow => {
                write!(f, "withdraw recipient balance would overflow")
            }
            VoteError::ShapeMismatch => {
                write!(
                    f,
                    "vote instruction accounts do not match the covered shape"
                )
            }
            VoteError::InvalidRentParams => write!(
                f,
                "caller rent parameters are invalid or overflow the                  rent-exempt minimum computation"
            ),
        }
    }
}

impl std::error::Error for VoteError {}

struct VoteAccountPrefix {
    authorized_withdrawer: [u8; 32],
}

fn invalid(detail: &'static str) -> VoteError {
    VoteError::InvalidStateData { detail }
}

/// Structurally validate covered-version vote account data and
/// return the stored withdrawer. See module docs for the layout
/// and bounds; every offset is checked, nothing panics.
fn parse_vote_account(data: &[u8]) -> Result<VoteAccountPrefix, VoteError> {
    if data.len() > MAX_VOTE_ACCOUNT_DATA_BYTES {
        return Err(invalid("data exceeds the maximum account data length"));
    }
    if data.len() < 69 {
        return Err(invalid("data is shorter than the vote state prefix"));
    }
    let tag = u32::from_le_bytes(data[0..4].try_into().expect("4 bytes"));
    let vote_entry_bytes = match tag {
        0 => return Err(VoteError::Uninitialized),
        1 => 12, // Lockout { slot, confirmation_count }
        2 => 13, // LandedVote { lockout, latency }
        other => return Err(VoteError::UnsupportedStateVersion { tag: other }),
    };
    let authorized_withdrawer: [u8; 32] = data[36..68].try_into().expect("32 bytes");
    // Stored commission is a whole percent; no canonical vote
    // account holds more than 100 (same invariant as
    // `consensus_model::VoteAccount::validate`).
    if data[68] > 100 {
        return Err(invalid("stored commission exceeds 100 percent"));
    }
    let mut cursor = 69usize;
    let read_u64 = |data: &[u8], at: usize| -> Result<u64, VoteError> {
        data.get(at..at + 8)
            .map(|bytes| u64::from_le_bytes(bytes.try_into().expect("8 bytes")))
            .ok_or_else(|| invalid("data is truncated"))
    };
    let read_u32 = |data: &[u8], at: usize| -> Result<u32, VoteError> {
        data.get(at..at + 4)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
            .ok_or_else(|| invalid("data is truncated"))
    };
    // votes deque
    let votes = read_u64(data, cursor)?;
    cursor += 8;
    if votes > 31 {
        return Err(invalid("vote lockout count exceeds 31"));
    }
    let mut previous_slot: Option<u64> = None;
    let mut first_slot: Option<u64> = None;
    let mut previous_confirmation_count: Option<u32> = None;
    for _ in 0..votes {
        let slot = read_u64(data, cursor)?;
        if previous_slot.is_some_and(|previous| slot <= previous) {
            return Err(invalid("vote slots are not strictly increasing"));
        }
        previous_slot = Some(slot);
        first_slot.get_or_insert(slot);
        // Active lockout counts are 1..=31: 0 never landed, and
        // 32 roots and leaves the tower. Older votes have been
        // confirmed at least as often as newer ones, so counts
        // never rise toward the tip (equal neighbours are fine).
        let confirmation_count = read_u32(data, cursor + 8)?;
        if !(1..=31).contains(&confirmation_count) {
            return Err(invalid(
                "vote confirmation count is outside the active range 1..=31",
            ));
        }
        if previous_confirmation_count.is_some_and(|previous| confirmation_count > previous) {
            return Err(invalid(
                "vote confirmation count rises toward the tower tip",
            ));
        }
        previous_confirmation_count = Some(confirmation_count);
        cursor = cursor
            .checked_add(vote_entry_bytes)
            .ok_or_else(|| invalid("data is truncated"))?;
        if cursor > data.len() {
            return Err(invalid("data is truncated in the votes deque"));
        }
    }
    // root_slot option; a root is strictly before every active
    // vote, so not before the first lockout is malformed state.
    match data.get(cursor) {
        Some(0) => cursor += 1,
        Some(1) => {
            let root = read_u64(data, cursor + 1)?;
            if first_slot.is_some_and(|first| root >= first) {
                return Err(invalid("root slot is not before the first vote"));
            }
            cursor += 9;
        }
        _ => return Err(invalid("root slot option tag is not 0 or 1")),
    }
    // authorized_voters map (epoch -> pubkey, sorted by epoch)
    let voters = read_u64(data, cursor)?;
    cursor += 8;
    if voters > 32 {
        return Err(invalid("authorized voter count exceeds 32"));
    }
    let mut previous_epoch: Option<u64> = None;
    for _ in 0..voters {
        let epoch = read_u64(data, cursor)?;
        if previous_epoch.is_some_and(|previous| epoch <= previous) {
            return Err(invalid(
                "authorized voter epochs are not strictly increasing",
            ));
        }
        previous_epoch = Some(epoch);
        cursor = cursor
            .checked_add(40)
            .ok_or_else(|| invalid("data is truncated"))?;
        if cursor > data.len() {
            return Err(invalid("data is truncated in authorized voters"));
        }
    }
    // prior_voters circular buffer: 32 * (pubkey, epoch, epoch) + idx
    cursor = cursor
        .checked_add(32 * 48)
        .ok_or_else(|| invalid("data is truncated"))?;
    let prior_idx = read_u64(data, cursor)?;
    cursor += 8;
    if prior_idx >= 32 {
        return Err(invalid("prior voters index is outside the circular buffer"));
    }
    // epoch_credits vector ((epoch, credits, prev_credits), sorted)
    let credits = read_u64(data, cursor)?;
    cursor += 8;
    if credits > 64 {
        return Err(invalid("epoch credits count exceeds 64"));
    }
    let mut previous_epoch: Option<u64> = None;
    for _ in 0..credits {
        let epoch = read_u64(data, cursor)?;
        if previous_epoch.is_some_and(|previous| epoch <= previous) {
            return Err(invalid("epoch credit epochs are not strictly increasing"));
        }
        previous_epoch = Some(epoch);
        // Credits only accumulate within an epoch entry.
        let entry_credits = read_u64(data, cursor + 8)?;
        let prev_credits = read_u64(data, cursor + 16)?;
        if entry_credits < prev_credits {
            return Err(invalid("epoch credits are below prev_credits"));
        }
        cursor = cursor
            .checked_add(24)
            .ok_or_else(|| invalid("data is truncated"))?;
        if cursor > data.len() {
            return Err(invalid("data is truncated in epoch credits"));
        }
    }
    // last_timestamp (slot, timestamp)
    cursor = cursor
        .checked_add(16)
        .ok_or_else(|| invalid("data is truncated"))?;
    if cursor > data.len() {
        return Err(invalid("data is truncated at the last timestamp"));
    }
    if data[cursor..].iter().any(|byte| *byte != 0) {
        return Err(invalid("non-zero padding after the serialized vote state"));
    }
    Ok(VoteAccountPrefix {
        authorized_withdrawer,
    })
}

/// Execute one covered Vote instruction against `state`. `metas`
/// must be the account list [`vote_covered_shape`] proved;
/// positions are re-derived and re-checked here so a direct
/// caller cannot smuggle a different list past execution. On
/// error `state` is unchanged by this instruction (all checks
/// precede the single write / lamport move).
pub fn apply_vote_covered(
    state: &mut AccountMap,
    metas: &[AccountMeta],
    ix: &VoteCoveredInstruction,
    ctx: &SystemContext,
) -> Result<(), VoteError> {
    if metas.len() != ix.account_count() {
        return Err(VoteError::ShapeMismatch);
    }
    let vote_meta = metas[0];
    if !vote_meta.is_writable {
        return Err(VoteError::NotWritable);
    }
    // Re-prove the shape invariants a direct caller could
    // otherwise smuggle past execution (the pipeline and block
    // replay already proved them via `vote_covered_shape`):
    // privileges merge per pubkey in a resolved transaction, so
    // one key presented with inconsistent signer/writable flags
    // is not a backed signature, and the Authorize forms pin
    // the exact read-only non-signer clock sysvar at index 1.
    check_flag_consistency(metas).map_err(|_| VoteError::ShapeMismatch)?;
    if matches!(
        ix,
        VoteCoveredInstruction::AuthorizeWithdrawer { .. }
            | VoteCoveredInstruction::AuthorizeCheckedWithdrawer
            | VoteCoveredInstruction::AuthorizeWithSeedWithdrawer { .. }
            | VoteCoveredInstruction::AuthorizeCheckedWithSeedWithdrawer { .. }
    ) {
        let clock = &metas[1];
        if clock.id != CLOCK_SYSVAR_ID || clock.is_signer || clock.is_writable {
            return Err(VoteError::ShapeMismatch);
        }
    }
    // Resolve the current-authority evidence and the action from
    // the proven positions, re-checking signer flags.
    enum Action {
        SetWithdrawer([u8; 32]),
        SetNode([u8; 32]),
        SetCommission(u8),
        Withdraw {
            recipient: AccountMeta,
            lamports: u64,
        },
    }
    let (current_authority, action) = match ix {
        VoteCoveredInstruction::AuthorizeWithdrawer { new_withdrawer } => {
            if !metas[2].is_signer {
                return Err(VoteError::MissingAuthoritySignature);
            }
            (metas[2].id, Action::SetWithdrawer(*new_withdrawer))
        }
        VoteCoveredInstruction::AuthorizeCheckedWithdrawer => {
            if !metas[2].is_signer || !metas[3].is_signer {
                return Err(VoteError::MissingAuthoritySignature);
            }
            (metas[2].id, Action::SetWithdrawer(metas[3].id))
        }
        VoteCoveredInstruction::AuthorizeWithSeedWithdrawer {
            new_withdrawer,
            seed,
            owner,
        } => {
            if !metas[2].is_signer {
                return Err(VoteError::MissingAuthoritySignature);
            }
            (
                derive_vote_authority(&metas[2].id, seed, owner),
                Action::SetWithdrawer(*new_withdrawer),
            )
        }
        VoteCoveredInstruction::AuthorizeCheckedWithSeedWithdrawer { seed, owner } => {
            if !metas[2].is_signer || !metas[3].is_signer {
                return Err(VoteError::MissingAuthoritySignature);
            }
            (
                derive_vote_authority(&metas[2].id, seed, owner),
                Action::SetWithdrawer(metas[3].id),
            )
        }
        VoteCoveredInstruction::Withdraw { lamports } => {
            if !metas[1].is_writable {
                return Err(VoteError::ShapeMismatch);
            }
            if !metas[2].is_signer {
                return Err(VoteError::MissingAuthoritySignature);
            }
            (
                metas[2].id,
                Action::Withdraw {
                    recipient: metas[1],
                    lamports: *lamports,
                },
            )
        }
        VoteCoveredInstruction::UpdateValidatorIdentity => {
            if !metas[1].is_signer || !metas[2].is_signer {
                return Err(VoteError::MissingAuthoritySignature);
            }
            (metas[2].id, Action::SetNode(metas[1].id))
        }
        VoteCoveredInstruction::UpdateCommission { commission } => {
            if !metas[1].is_signer {
                return Err(VoteError::MissingAuthoritySignature);
            }
            (metas[1].id, Action::SetCommission(*commission))
        }
    };

    let (vote_lamports, vote_data_len, prefix) = {
        let account = state.get(&vote_meta.id).ok_or(VoteError::AccountAbsent)?;
        if account.owner != VOTE_PROGRAM_ID {
            return Err(VoteError::NotVoteOwned);
        }
        (
            account.lamports,
            account.data.len(),
            parse_vote_account(&account.data)?,
        )
    };
    if current_authority != prefix.authorized_withdrawer {
        return Err(VoteError::MissingAuthoritySignature);
    }

    match action {
        Action::SetWithdrawer(new_withdrawer) => {
            let account = state
                .get_mut(&vote_meta.id)
                .expect("vote account checked above");
            account.data[36..68].copy_from_slice(&new_withdrawer);
            Ok(())
        }
        Action::SetNode(new_node) => {
            let account = state
                .get_mut(&vote_meta.id)
                .expect("vote account checked above");
            account.data[4..36].copy_from_slice(&new_node);
            Ok(())
        }
        Action::SetCommission(commission) => {
            if commission > 100 {
                return Err(VoteError::CommissionTooHigh { commission });
            }
            let account = state
                .get_mut(&vote_meta.id)
                .expect("vote account checked above");
            account.data[68] = commission;
            Ok(())
        }
        Action::Withdraw {
            recipient,
            lamports,
        } => {
            if lamports > vote_lamports {
                return Err(VoteError::InsufficientFunds {
                    lamports: vote_lamports,
                    amount: lamports,
                });
            }
            let remaining = vote_lamports - lamports;
            if ctx.rent.validate().is_err() {
                return Err(VoteError::InvalidRentParams);
            }
            let minimum = ctx
                .rent
                .minimum_balance(vote_data_len as u64)
                .ok_or(VoteError::InvalidRentParams)?;
            if remaining < minimum {
                return Err(VoteError::InsufficientRentReserve { remaining, minimum });
            }
            if recipient.id == vote_meta.id {
                // Debit and credit cancel; the reserve check
                // above is the only observable rule.
                return Ok(());
            }
            if let Some(existing) = state.get(&recipient.id)
                && existing.lamports.checked_add(lamports).is_none()
            {
                return Err(VoteError::RecipientOverflow);
            }
            state
                .get_mut(&vote_meta.id)
                .expect("vote account checked above")
                .lamports = remaining;
            if lamports > 0 {
                match state.get_mut(&recipient.id) {
                    Some(existing) => existing.lamports += lamports,
                    None => {
                        state.insert(recipient.id, Account::system(lamports));
                    }
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system_program::AccountMeta;

    fn meta(id: [u8; 32], signer: bool, writable: bool) -> AccountMeta {
        AccountMeta {
            id,
            is_signer: signer,
            is_writable: writable,
        }
    }

    #[test]
    fn synthetic_v3_data_parses_with_stored_withdrawer() {
        let data = vote_account_data_v3([1; 32], [2; 32], 5);
        let prefix = parse_vote_account(&data).expect("synthetic data parses");
        assert_eq!(prefix.authorized_withdrawer, [2; 32]);
        assert_eq!(data[68], 5);
    }

    #[test]
    fn commission_above_100_is_covered_shape_execution_failure() {
        let metas = [meta([1; 32], false, true), meta([2; 32], true, false)];
        let mut data = 5u32.to_le_bytes().to_vec();
        data.push(101);
        let covered = vote_covered_shape(&data, &metas).expect("covered shape");
        assert_eq!(
            covered,
            VoteCoveredInstruction::UpdateCommission { commission: 101 }
        );
    }

    #[test]
    fn voter_rotation_and_tower_sync_are_outside_named() {
        let metas = [
            meta([1; 32], false, true),
            meta(CLOCK_SYSVAR_ID, false, false),
            meta([2; 32], true, false),
        ];
        let mut authorize_voter = 1u32.to_le_bytes().to_vec();
        authorize_voter.extend_from_slice(&[9; 32]);
        authorize_voter.extend_from_slice(&0u32.to_le_bytes());
        let error = vote_covered_shape(&authorize_voter, &metas).unwrap_err();
        assert!(error.detail.contains("voter rotation"), "{}", error.detail);
        let tower_sync = 14u32.to_le_bytes().to_vec();
        let error = vote_covered_shape(&tower_sync, &metas).unwrap_err();
        assert!(error.detail.contains("tower"), "{}", error.detail);
    }
}
