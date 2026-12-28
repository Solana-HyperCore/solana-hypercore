//! Stake program exact covered subset: the instructions whose
//! state transition this core can execute exactly with the state
//! it actually has (account lamports/owner/data + signer/writable
//! flags + caller rent parameters), and no others.
//!
//! # In simple words
//!
//! Example: a transaction creates a 200-byte stake account and
//! initializes it with a staker and a withdrawer. That transition
//! is exact here: check the account is stake-owned, uninitialized,
//! and rent-funded, then write the authorities and lockup into
//! bytes `[0, 124)`. Rotating the *staker* authority is also
//! exact: the current staker or withdrawer signs, and only bytes
//! `[12, 44)` change. Delegating is **not** exact here: it needs
//! the vote account's state, the current epoch, stake history,
//! and the cluster minimum delegation, none of which the pipeline
//! or block replay carries. Delegation therefore stays uncovered
//! rather than approximated.
//!
//! # Covered shapes (everything else is outside, named, never
//! approximated)
//!
//! - `Initialize` (0): `[stake W]` or `[stake W, rent sysvar]`.
//! - `InitializeChecked` (9): `[stake W, staker, withdrawer S]`
//!   or `[stake W, rent sysvar, staker, withdrawer S]`; lockup is
//!   the default (zero timestamp/epoch/custodian).
//! - `Authorize` (1) / `AuthorizeChecked` (10), **staker rotation
//!   only**: `[stake W, authority S]` / `[stake W, clock sysvar,
//!   authority S]`, checked form with a trailing new-authority
//!   signer. The signing authority must be the stored staker or
//!   the stored withdrawer (canonical `Authorized::authorize`
//!   staker rule). Withdrawer rotation is outside: an in-force
//!   lockup additionally requires the custodian, and whether a
//!   lockup is in force needs the Clock sysvar contents, which
//!   neither caller carries.
//! - `AuthorizeWithSeed` (8) / `AuthorizeCheckedWithSeed` (11),
//!   staker rotation only: `[stake W, base S]` /
//!   `[stake W, base S, clock sysvar]`, checked form with a
//!   trailing new-authority signer. The current authority is
//!   derived exactly as `SHA256(base || seed || owner)` and must
//!   be the stored staker or withdrawer.
//! - `GetMinimumDelegation` (13): exactly no accounts, no state
//!   effect. The return-data value (feature-gated: 1 lamport
//!   before the minimum-delegation gate, 1 SOL after it) is
//!   **not modelled**: neither the pipeline nor block replay has
//!   a return-data surface, so status/fee/state are exact and
//!   the returned value is a named gap, never invented.
//!
//! Outside for named reasons: `DelegateStake` (vote state, epoch,
//! stake history, minimum delegation), `Split` / `Merge` /
//! `MoveStake` / `MoveLamports` (activation state from stake
//! history + minimum-delegation rules), `Withdraw` (effective
//! stake from stake history + lockup vs Clock), `Deactivate` /
//! `DeactivateDelinquent` / `Redelegate` (current epoch / vote
//! epochs / feature activation), `SetLockup` /
//! `SetLockupChecked` (the guard depends on whether the stored
//! lockup is in force at the current Clock), withdrawer rotation
//! in every `Authorize` form (lockup vs Clock), unknown
//! discriminants, malformed data, and account lists outside the
//! exact shapes above (extra accounts included: canonical
//! processing ignores some extras, this strict subset refuses
//! them, so a shape failure is not a canonical verdict).
//!
//! # State layout and rent
//!
//! A stake account is exactly [`STAKE_ACCOUNT_BYTES`] bytes owned
//! by the Stake program. Tag `u32` at `[0, 4)` (0 uninitialized,
//! 1 initialized, 2 delegated, 3 rewards pool), legacy
//! rent-exempt reserve `u64` at `[4, 12)`, staker `[12, 44)`,
//! withdrawer `[44, 76)`, lockup timestamp/epoch/custodian at
//! `[76, 124)`, delegation/credits/flags at `[124, 197)`.
//! Initialize overwrites `[0, 124)` and preserves the remaining
//! capacity bytes; staker rotation overwrites only `[12, 44)`.
//! The stored reserve and the initialize rent check both use the
//! caller's [`SystemContext`] rent parameters (classic default:
//! 2,282,880 lamports for 200 bytes); the live cluster rent rate
//! is not claimed, exactly as in [`crate::system_program`].
//! Invalid (zero-component) rent parameters, or parameters whose
//! minimum-balance computation overflows, fail initialize with
//! [`StakeError::InvalidRentParams`] rather than making the rent
//! check vacuous or storing a sentinel reserve; instructions
//! that do not consult rent are unaffected.
//!
//! # Compute units
//!
//! Stake metering is unmodelled (native builtin historically,
//! Core BPF after migration; neither cost is claimed), so callers
//! charge the [`STAKE_COVERED_COMPUTE_UNIT_ALLOCATION`] bound per
//! covered instruction for limit checking, exactly as for covered
//! Memo / Ed25519 / loader-`Write`: an enforced limit below the
//! bound is outside the subset, and the bound is never reported
//! as consumption.

use std::fmt;

use crate::native_programs::{
    STAKE_PROGRAM_ID, StakeInstructionKind, StakeStrictModel, decode_stake_strict,
};
use crate::rent_sysvar::{CLOCK_SYSVAR_ID, RENT_SYSVAR_ID};
use crate::system_program::{AccountMap, AccountMeta, SystemContext};

/// Serialized stake account size (`StakeStateV2::size_of()`).
pub const STAKE_ACCOUNT_BYTES: usize = 200;
/// Compute-unit allocation bound charged per covered Stake
/// instruction for limit checking. Bound, not consumption.
pub const STAKE_COVERED_COMPUTE_UNIT_ALLOCATION: u64 = 200_000;

/// True exactly for the Stake program id.
pub fn is_stake_program(program: &[u8; 32]) -> bool {
    *program == STAKE_PROGRAM_ID
}

/// One covered Stake instruction, strictly decoded with its exact
/// account shape already proven by [`stake_covered_shape`].
/// Account positions are re-derived from the metas at execution,
/// so the same value executes against either account-list form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StakeCoveredInstruction {
    Initialize {
        staker: [u8; 32],
        withdrawer: [u8; 32],
        lockup_timestamp: i64,
        lockup_epoch: u64,
        lockup_custodian: [u8; 32],
    },
    InitializeChecked,
    AuthorizeStaker {
        new_staker: [u8; 32],
    },
    AuthorizeCheckedStaker,
    AuthorizeWithSeedStaker {
        new_staker: [u8; 32],
        seed: String,
        owner: [u8; 32],
    },
    AuthorizeCheckedWithSeedStaker {
        seed: String,
        owner: [u8; 32],
    },
    GetMinimumDelegation,
}

impl StakeCoveredInstruction {
    pub fn kind(&self) -> StakeInstructionKind {
        match self {
            StakeCoveredInstruction::Initialize { .. } => StakeInstructionKind::Initialize,
            StakeCoveredInstruction::InitializeChecked => StakeInstructionKind::InitializeChecked,
            StakeCoveredInstruction::AuthorizeStaker { .. } => StakeInstructionKind::Authorize,
            StakeCoveredInstruction::AuthorizeCheckedStaker => {
                StakeInstructionKind::AuthorizeChecked
            }
            StakeCoveredInstruction::AuthorizeWithSeedStaker { .. } => {
                StakeInstructionKind::AuthorizeWithSeed
            }
            StakeCoveredInstruction::AuthorizeCheckedWithSeedStaker { .. } => {
                StakeInstructionKind::AuthorizeCheckedWithSeed
            }
            StakeCoveredInstruction::GetMinimumDelegation => {
                StakeInstructionKind::GetMinimumDelegation
            }
        }
    }

    /// Stable label, e.g. `stake:initialize`.
    pub fn label(&self) -> String {
        format!("stake:{}", self.kind().as_str())
    }
}

/// Why a Stake instruction is outside the covered subset. Outside
/// means admission rejection / uncovered with this reason named —
/// never executed under approximated semantics, and never a
/// canonical verdict (canonical processing accepts some shapes
/// this strict subset refuses, e.g. extra accounts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakeShapeError {
    pub detail: String,
}

impl fmt::Display for StakeShapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for StakeShapeError {}

fn outside(detail: String) -> StakeShapeError {
    StakeShapeError { detail }
}

/// The named reason a non-covered kind stays outside. `None` for
/// the covered kinds (their shape is checked separately).
fn unmodelled_reason(kind: StakeInstructionKind) -> Option<&'static str> {
    use StakeInstructionKind as K;
    Some(match kind {
        K::Initialize
        | K::InitializeChecked
        | K::Authorize
        | K::AuthorizeChecked
        | K::AuthorizeWithSeed
        | K::AuthorizeCheckedWithSeed
        | K::GetMinimumDelegation => return None,
        K::DelegateStake => {
            "delegation needs vote-account state, current epoch, stake history, \
             and the cluster minimum delegation"
        }
        K::Split => "split needs activation state from stake history and minimum-delegation rules",
        K::Withdraw => "withdraw needs effective stake from stake history and lockup vs clock",
        K::Deactivate => "deactivation writes the current epoch from the clock sysvar",
        K::SetLockup | K::SetLockupChecked => {
            "set-lockup guard depends on whether the stored lockup is in force \
             at the current clock"
        }
        K::Merge => "merge needs activation state from stake history and delegation compatibility",
        K::DeactivateDelinquent => {
            "delinquent deactivation needs vote epochs and the current epoch"
        }
        K::Redelegate => "redelegate activation is not claimed and needs stake history",
        K::MoveStake | K::MoveLamports => {
            "move needs activation state from stake history, minimum-delegation \
             rules, and feature activation"
        }
    })
}

/// `SetLockupChecked` (12) carries `LockupCheckedArgs` —
/// `Option<i64>` timestamp and `Option<u64>` epoch only; the new
/// custodian is an account, not instruction data (unlike
/// `SetLockup`, whose args add an `Option<Pubkey>` custodian).
/// The shared strict decoder walks a third custodian option for
/// both kinds, so canonical checked data would be misreported as
/// malformed and trailing-option data misreported as a named
/// outside shape. Classify discriminant 12 here, exactly:
/// canonical data is outside for the named lockup-vs-clock
/// reason; anything else is malformed. `None` for other
/// discriminants (the strict decoder judges those).
fn set_lockup_checked_error(data: &[u8]) -> Option<StakeShapeError> {
    let discriminant = data
        .get(0..4)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().expect("4 bytes")))?;
    if discriminant != 12 {
        return None;
    }
    let mut at = 4usize;
    for _ in 0..2 {
        match data.get(at) {
            Some(0) => at += 1,
            Some(1) if at + 9 <= data.len() => at += 9,
            _ => {
                return Some(outside(
                    "stake malformed shape (set-lockup-checked args are not                      exactly an optional timestamp and an optional epoch);                      not executed"
                        .to_string(),
                ));
            }
        }
    }
    if at != data.len() {
        return Some(outside(
            "stake malformed shape (set-lockup-checked args carry trailing              bytes; the new custodian is an account, not instruction data);              not executed"
                .to_string(),
        ));
    }
    Some(outside(format!(
        "stake:set-lockup-checked execution semantics not modelled ({});          not executed",
        unmodelled_reason(StakeInstructionKind::SetLockupChecked)
            .expect("set-lockup-checked is unmodelled")
    )))
}

/// Data-only covered candidate check, for callers that classify
/// instructions before account resolution (block replay): the
/// instruction data is a covered kind (staker rotation only for
/// the authorize family). This proves nothing about the account
/// list; [`stake_covered_shape`] must still pass on the resolved
/// accounts before the instruction may execute or count covered.
pub fn stake_covered_data_shape(data: &[u8]) -> Result<StakeInstructionKind, StakeShapeError> {
    if let Some(error) = set_lockup_checked_error(data) {
        return Err(error);
    }
    let model = decode_stake_strict(data)
        .map_err(|error| outside(format!("stake malformed shape ({error}); not executed")))?;
    use StakeInstructionKind as K;
    let kind = match &model {
        StakeStrictModel::Initialize { .. } => K::Initialize,
        StakeStrictModel::Unit {
            kind: K::InitializeChecked,
        } => K::InitializeChecked,
        StakeStrictModel::Authorize { authorize_type, .. } => {
            if *authorize_type != 0 {
                return Err(outside(
                    "stake:authorize withdrawer rotation needs lockup vs clock; \
                     only staker rotation is covered"
                        .to_string(),
                ));
            }
            K::Authorize
        }
        StakeStrictModel::AuthorizeChecked { authorize_type } => {
            if *authorize_type != 0 {
                return Err(outside(
                    "stake:authorize-checked withdrawer rotation needs lockup vs clock; \
                     only staker rotation is covered"
                        .to_string(),
                ));
            }
            K::AuthorizeChecked
        }
        StakeStrictModel::AuthorizeWithSeed {
            new_authority,
            authorize_type,
            ..
        } => {
            if *authorize_type != 0 {
                return Err(outside(
                    "stake authorize-with-seed withdrawer rotation needs lockup vs clock; \
                     only staker rotation is covered"
                        .to_string(),
                ));
            }
            if new_authority.is_some() {
                K::AuthorizeWithSeed
            } else {
                K::AuthorizeCheckedWithSeed
            }
        }
        StakeStrictModel::Unit {
            kind: K::GetMinimumDelegation,
        } => K::GetMinimumDelegation,
        other => {
            let kind = match other {
                StakeStrictModel::Amount { kind, .. } => *kind,
                StakeStrictModel::SetLockup { kind, .. } => *kind,
                StakeStrictModel::Unit { kind } => *kind,
                _ => unreachable!("covered models handled above"),
            };
            let reason = unmodelled_reason(kind).unwrap_or("state transition not modelled");
            return Err(outside(format!(
                "stake:{} execution semantics not modelled ({reason}); not executed",
                kind.as_str()
            )));
        }
    };
    Ok(kind)
}

/// Per-pubkey flag consistency: privileges are per account key in
/// a resolved transaction, so the same pubkey cannot be signer at
/// one position and non-signer (or writable vs read-only) at
/// another in the same instruction.
fn check_flag_consistency(metas: &[AccountMeta]) -> Result<(), StakeShapeError> {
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

fn require_stake_writable(metas: &[AccountMeta]) -> Result<(), StakeShapeError> {
    match metas.first() {
        Some(meta) if meta.is_writable => Ok(()),
        Some(_) => Err(outside("stake account is not writable".to_string())),
        None => Err(outside("missing stake account".to_string())),
    }
}

fn require_pinned(
    meta: &AccountMeta,
    expected: [u8; 32],
    role: &str,
) -> Result<(), StakeShapeError> {
    if meta.id != expected || meta.is_signer || meta.is_writable {
        return Err(outside(format!(
            "{role} position does not hold the exact read-only non-signer sysvar account"
        )));
    }
    Ok(())
}

fn require_signer(meta: &AccountMeta, role: &str) -> Result<(), StakeShapeError> {
    if meta.is_signer {
        Ok(())
    } else {
        Err(outside(format!("{role} account is not a signer")))
    }
}

fn count_error(kind: StakeInstructionKind, expected: &str, len: usize) -> StakeShapeError {
    outside(format!(
        "stake:{} with {len} accounts is outside the covered shape (exactly {expected}); \
         not executed",
        kind.as_str()
    ))
}

/// Covered-shape check: strict data decode plus the exact
/// positional account list (ids for pinned sysvars, required
/// signer/writable flags, no extra accounts). Account *state*
/// (owner, tag, authorities, balances) is an execution outcome,
/// not shape, exactly as for covered Memo/loader-`Write`.
pub fn stake_covered_shape(
    data: &[u8],
    metas: &[AccountMeta],
) -> Result<StakeCoveredInstruction, StakeShapeError> {
    if let Some(error) = set_lockup_checked_error(data) {
        return Err(error);
    }
    let model = decode_stake_strict(data)
        .map_err(|error| outside(format!("stake malformed shape ({error}); not executed")))?;
    check_flag_consistency(metas)?;
    use StakeInstructionKind as K;
    let covered = match model {
        StakeStrictModel::Initialize {
            staker,
            withdrawer,
            lockup_timestamp,
            lockup_epoch,
            lockup_custodian,
        } => {
            require_stake_writable(metas)?;
            match metas.len() {
                1 => {}
                2 => require_pinned(&metas[1], RENT_SYSVAR_ID, "rent sysvar")?,
                len => {
                    return Err(count_error(
                        K::Initialize,
                        "[stake] or [stake, rent sysvar]",
                        len,
                    ));
                }
            }
            StakeCoveredInstruction::Initialize {
                staker,
                withdrawer,
                lockup_timestamp,
                lockup_epoch,
                lockup_custodian,
            }
        }
        StakeStrictModel::Unit {
            kind: K::InitializeChecked,
        } => {
            require_stake_writable(metas)?;
            // Legacy form carries the rent sysvar at position 1;
            // new form omits it and authorities shift up.
            let authority_at = match metas.len() {
                3 => 1,
                4 => {
                    require_pinned(&metas[1], RENT_SYSVAR_ID, "rent sysvar")?;
                    2
                }
                len => {
                    return Err(count_error(
                        K::InitializeChecked,
                        "[stake, staker, withdrawer signer] or \
                         [stake, rent sysvar, staker, withdrawer signer]",
                        len,
                    ));
                }
            };
            require_signer(&metas[authority_at + 1], "withdrawer")?;
            StakeCoveredInstruction::InitializeChecked
        }
        StakeStrictModel::Authorize {
            new_authority,
            authorize_type,
        } => {
            if authorize_type != 0 {
                return Err(outside(
                    "stake:authorize withdrawer rotation needs lockup vs clock; \
                     only staker rotation is covered"
                        .to_string(),
                ));
            }
            require_stake_writable(metas)?;
            let authority_at = match metas.len() {
                2 => 1,
                3 => {
                    require_pinned(&metas[1], CLOCK_SYSVAR_ID, "clock sysvar")?;
                    2
                }
                len => {
                    return Err(count_error(
                        K::Authorize,
                        "[stake, authority signer] or \
                         [stake, clock sysvar, authority signer]",
                        len,
                    ));
                }
            };
            require_signer(&metas[authority_at], "authority")?;
            StakeCoveredInstruction::AuthorizeStaker {
                new_staker: new_authority,
            }
        }
        StakeStrictModel::AuthorizeChecked { authorize_type } => {
            if authorize_type != 0 {
                return Err(outside(
                    "stake:authorize-checked withdrawer rotation needs lockup vs clock; \
                     only staker rotation is covered"
                        .to_string(),
                ));
            }
            require_stake_writable(metas)?;
            let authority_at = match metas.len() {
                3 => 1,
                4 => {
                    require_pinned(&metas[1], CLOCK_SYSVAR_ID, "clock sysvar")?;
                    2
                }
                len => {
                    return Err(count_error(
                        K::AuthorizeChecked,
                        "[stake, authority signer, new authority signer] or \
                         [stake, clock sysvar, authority signer, new authority signer]",
                        len,
                    ));
                }
            };
            require_signer(&metas[authority_at], "authority")?;
            require_signer(&metas[authority_at + 1], "new authority")?;
            StakeCoveredInstruction::AuthorizeCheckedStaker
        }
        StakeStrictModel::AuthorizeWithSeed {
            new_authority,
            authorize_type,
            seed,
            owner,
        } => {
            if authorize_type != 0 {
                return Err(outside(
                    "stake authorize-with-seed withdrawer rotation needs lockup vs clock; \
                     only staker rotation is covered"
                        .to_string(),
                ));
            }
            require_stake_writable(metas)?;
            // Checked form has no new-authority pubkey in data
            // (it is the trailing signer account); unchecked
            // carries it in data.
            let checked = new_authority.is_none();
            let kind = if checked {
                K::AuthorizeCheckedWithSeed
            } else {
                K::AuthorizeWithSeed
            };
            // [stake, base signer] (+ clock) (+ new signer).
            let mut at = 1;
            if metas.len() <= at {
                return Err(count_error(
                    kind,
                    if checked {
                        "[stake, base signer, new authority signer]"
                    } else {
                        "[stake, base signer]"
                    },
                    metas.len(),
                ));
            }
            require_signer(&metas[at], "base")?;
            at += 1;
            if metas.len() > at && metas[at].id == CLOCK_SYSVAR_ID {
                require_pinned(&metas[at], CLOCK_SYSVAR_ID, "clock sysvar")?;
                at += 1;
            }
            if checked {
                if metas.len() != at + 1 {
                    return Err(count_error(
                        kind,
                        "[stake, base signer, new authority signer] or \
                         [stake, base signer, clock sysvar, new authority signer]",
                        metas.len(),
                    ));
                }
                require_signer(&metas[at], "new authority")?;
                StakeCoveredInstruction::AuthorizeCheckedWithSeedStaker { seed, owner }
            } else {
                if metas.len() != at {
                    return Err(count_error(
                        kind,
                        "[stake, base signer] or [stake, base signer, clock sysvar]",
                        metas.len(),
                    ));
                }
                StakeCoveredInstruction::AuthorizeWithSeedStaker {
                    new_staker: new_authority.expect("unchecked carries new authority"),
                    seed,
                    owner,
                }
            }
        }
        StakeStrictModel::Unit {
            kind: K::GetMinimumDelegation,
        } => {
            if !metas.is_empty() {
                return Err(count_error(
                    K::GetMinimumDelegation,
                    "no accounts",
                    metas.len(),
                ));
            }
            StakeCoveredInstruction::GetMinimumDelegation
        }
        other => {
            let kind = match &other {
                StakeStrictModel::Amount { kind, .. } => *kind,
                StakeStrictModel::SetLockup { kind, .. } => *kind,
                StakeStrictModel::Unit { kind } => *kind,
                _ => unreachable!("covered models handled above"),
            };
            let reason = unmodelled_reason(kind).unwrap_or("state transition not modelled");
            return Err(outside(format!(
                "stake:{} execution semantics not modelled ({reason}); not executed",
                kind.as_str()
            )));
        }
    };
    Ok(covered)
}

/// Why a covered Stake instruction fails at execution. Every
/// variant is a landed instruction error (fee charged, effects
/// rolled back by the caller), never an admission rejection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StakeError {
    /// Stake account absent from state (absent = empty system
    /// account, so it cannot be stake-owned).
    AccountAbsent,
    NotStakeOwned,
    NotWritable,
    InvalidDataLength {
        len: usize,
    },
    /// Initialize against a tag other than uninitialized.
    AlreadyInitialized {
        tag: u32,
    },
    /// Authorize against a tag with no authorities
    /// (uninitialized / rewards pool / unknown).
    NoAuthorities {
        tag: u32,
    },
    InsufficientRent {
        lamports: u64,
        minimum: u64,
    },
    /// Signing/derived authority is neither stored staker nor
    /// stored withdrawer, or a required signer flag is absent.
    MissingAuthoritySignature,
    /// Metas do not match the shape proven at admission
    /// (defence in depth; direct callers only).
    ShapeMismatch,
    /// Caller rent parameters are invalid (a zero component) or
    /// their minimum-balance computation overflows, so no exact
    /// rent-exempt reserve exists to check or store.
    InvalidRentParams,
}

impl fmt::Display for StakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StakeError::AccountAbsent => {
                write!(f, "stake account absent from state (not stake-owned)")
            }
            StakeError::NotStakeOwned => {
                write!(f, "stake account is not owned by the stake program")
            }
            StakeError::NotWritable => write!(f, "stake account is not writable"),
            StakeError::InvalidDataLength { len } => write!(
                f,
                "stake account data is {len} bytes, expected {STAKE_ACCOUNT_BYTES}"
            ),
            StakeError::AlreadyInitialized { tag } => {
                write!(f, "stake account already initialized (state tag {tag})")
            }
            StakeError::NoAuthorities { tag } => {
                write!(f, "stake account has no authorities (state tag {tag})")
            }
            StakeError::InsufficientRent { lamports, minimum } => write!(
                f,
                "stake account holds {lamports} lamports, rent-exempt minimum \
                 for {STAKE_ACCOUNT_BYTES} bytes is {minimum}"
            ),
            StakeError::MissingAuthoritySignature => write!(
                f,
                "signing authority is neither the stored staker nor withdrawer \
                 (missing required signature)"
            ),
            StakeError::ShapeMismatch => {
                write!(
                    f,
                    "stake instruction accounts do not match the covered shape"
                )
            }
            StakeError::InvalidRentParams => write!(
                f,
                "caller rent parameters are invalid or overflow the                  rent-exempt minimum computation"
            ),
        }
    }
}

impl std::error::Error for StakeError {}

fn state_tag(data: &[u8]) -> u32 {
    u32::from_le_bytes(data[0..4].try_into().expect("200-byte stake data"))
}

fn pubkey_at(data: &[u8], at: usize) -> [u8; 32] {
    data[at..at + 32].try_into().expect("200-byte stake data")
}

/// Execute one covered Stake instruction against `state`.
/// `metas` must be the account list [`stake_covered_shape`]
/// proved; positions are re-derived and re-checked here so a
/// direct caller cannot smuggle a different list past execution.
/// Lamports never move. On error `state` is unchanged by this
/// instruction (all checks precede the single write).
pub fn apply_stake_covered(
    state: &mut AccountMap,
    metas: &[AccountMeta],
    ix: &StakeCoveredInstruction,
    ctx: &SystemContext,
) -> Result<(), StakeError> {
    if matches!(ix, StakeCoveredInstruction::GetMinimumDelegation) {
        // No accounts, no state effect; return data unmodelled
        // (see module docs).
        return if metas.is_empty() {
            Ok(())
        } else {
            Err(StakeError::ShapeMismatch)
        };
    }
    let stake_meta = metas.first().ok_or(StakeError::ShapeMismatch)?;
    if !stake_meta.is_writable {
        return Err(StakeError::NotWritable);
    }
    // Defence in depth for direct callers: the same per-pubkey
    // flag consistency the shape check proves, so one account
    // cannot be writable stake at position 0 and a read-only
    // non-signer authority (or vice versa) in the same list.
    if check_flag_consistency(metas).is_err() {
        return Err(StakeError::ShapeMismatch);
    }
    // Pinned sysvar positions must hold the exact read-only
    // non-signer sysvar meta, not merely the sysvar id with
    // smuggled signer/writable flags.
    let pinned_ok = |meta: &AccountMeta, expected: [u8; 32]| {
        meta.id == expected && !meta.is_signer && !meta.is_writable
    };
    // Resolve the new staker / initialize authorities and the
    // current-authority evidence from the proven positions.
    enum Action {
        Initialize {
            staker: [u8; 32],
            withdrawer: [u8; 32],
            lockup_timestamp: i64,
            lockup_epoch: u64,
            lockup_custodian: [u8; 32],
        },
        RotateStaker {
            /// Signing (or seed-derived) current authority.
            current: [u8; 32],
            new_staker: [u8; 32],
        },
    }
    let action = match ix {
        StakeCoveredInstruction::Initialize {
            staker,
            withdrawer,
            lockup_timestamp,
            lockup_epoch,
            lockup_custodian,
        } => {
            if metas.len() > 2 || (metas.len() == 2 && !pinned_ok(&metas[1], RENT_SYSVAR_ID)) {
                return Err(StakeError::ShapeMismatch);
            }
            Action::Initialize {
                staker: *staker,
                withdrawer: *withdrawer,
                lockup_timestamp: *lockup_timestamp,
                lockup_epoch: *lockup_epoch,
                lockup_custodian: *lockup_custodian,
            }
        }
        StakeCoveredInstruction::InitializeChecked => {
            let authority_at = match metas.len() {
                3 => 1,
                4 if pinned_ok(&metas[1], RENT_SYSVAR_ID) => 2,
                _ => return Err(StakeError::ShapeMismatch),
            };
            if !metas[authority_at + 1].is_signer {
                return Err(StakeError::MissingAuthoritySignature);
            }
            Action::Initialize {
                staker: metas[authority_at].id,
                withdrawer: metas[authority_at + 1].id,
                lockup_timestamp: 0,
                lockup_epoch: 0,
                lockup_custodian: [0; 32],
            }
        }
        StakeCoveredInstruction::AuthorizeStaker { new_staker } => {
            let authority_at = match metas.len() {
                2 => 1,
                3 if pinned_ok(&metas[1], CLOCK_SYSVAR_ID) => 2,
                _ => return Err(StakeError::ShapeMismatch),
            };
            if !metas[authority_at].is_signer {
                return Err(StakeError::MissingAuthoritySignature);
            }
            Action::RotateStaker {
                current: metas[authority_at].id,
                new_staker: *new_staker,
            }
        }
        StakeCoveredInstruction::AuthorizeCheckedStaker => {
            let authority_at = match metas.len() {
                3 => 1,
                4 if pinned_ok(&metas[1], CLOCK_SYSVAR_ID) => 2,
                _ => return Err(StakeError::ShapeMismatch),
            };
            if !metas[authority_at].is_signer || !metas[authority_at + 1].is_signer {
                return Err(StakeError::MissingAuthoritySignature);
            }
            Action::RotateStaker {
                current: metas[authority_at].id,
                new_staker: metas[authority_at + 1].id,
            }
        }
        StakeCoveredInstruction::AuthorizeWithSeedStaker {
            new_staker,
            seed,
            owner,
        } => {
            if metas.len() < 2
                || metas.len() > 3
                || (metas.len() == 3 && !pinned_ok(&metas[2], CLOCK_SYSVAR_ID))
            {
                return Err(StakeError::ShapeMismatch);
            }
            if !metas[1].is_signer {
                return Err(StakeError::MissingAuthoritySignature);
            }
            Action::RotateStaker {
                current: derive_authority(&metas[1].id, seed, owner),
                new_staker: *new_staker,
            }
        }
        StakeCoveredInstruction::AuthorizeCheckedWithSeedStaker { seed, owner } => {
            // [stake, base, new] or [stake, base, clock, new].
            let new_at = match metas.len() {
                3 => 2,
                4 if pinned_ok(&metas[2], CLOCK_SYSVAR_ID) => 3,
                _ => return Err(StakeError::ShapeMismatch),
            };
            if !metas[1].is_signer || !metas[new_at].is_signer {
                return Err(StakeError::MissingAuthoritySignature);
            }
            Action::RotateStaker {
                current: derive_authority(&metas[1].id, seed, owner),
                new_staker: metas[new_at].id,
            }
        }
        StakeCoveredInstruction::GetMinimumDelegation => unreachable!("handled above"),
    };

    let account = state
        .get_mut(&stake_meta.id)
        .ok_or(StakeError::AccountAbsent)?;
    if account.owner != STAKE_PROGRAM_ID {
        return Err(StakeError::NotStakeOwned);
    }
    if account.data.len() != STAKE_ACCOUNT_BYTES {
        return Err(StakeError::InvalidDataLength {
            len: account.data.len(),
        });
    }
    let tag = state_tag(&account.data);
    match action {
        Action::Initialize {
            staker,
            withdrawer,
            lockup_timestamp,
            lockup_epoch,
            lockup_custodian,
        } => {
            if tag != 0 {
                return Err(StakeError::AlreadyInitialized { tag });
            }
            if ctx.rent.validate().is_err() {
                return Err(StakeError::InvalidRentParams);
            }
            let minimum = ctx
                .rent
                .minimum_balance(STAKE_ACCOUNT_BYTES as u64)
                .ok_or(StakeError::InvalidRentParams)?;
            if account.lamports < minimum {
                return Err(StakeError::InsufficientRent {
                    lamports: account.lamports,
                    minimum,
                });
            }
            // Overwrite [0, 124); preserve capacity bytes after.
            account.data[0..4].copy_from_slice(&1u32.to_le_bytes());
            account.data[4..12].copy_from_slice(&minimum.to_le_bytes());
            account.data[12..44].copy_from_slice(&staker);
            account.data[44..76].copy_from_slice(&withdrawer);
            account.data[76..84].copy_from_slice(&lockup_timestamp.to_le_bytes());
            account.data[84..92].copy_from_slice(&lockup_epoch.to_le_bytes());
            account.data[92..124].copy_from_slice(&lockup_custodian);
            Ok(())
        }
        Action::RotateStaker {
            current,
            new_staker,
        } => {
            if tag != 1 && tag != 2 {
                return Err(StakeError::NoAuthorities { tag });
            }
            let stored_staker = pubkey_at(&account.data, 12);
            let stored_withdrawer = pubkey_at(&account.data, 44);
            if current != stored_staker && current != stored_withdrawer {
                return Err(StakeError::MissingAuthoritySignature);
            }
            account.data[12..44].copy_from_slice(&new_staker);
            Ok(())
        }
    }
}

/// Canonical seed-derived authority:
/// `SHA256(base || seed_bytes || owner)`.
pub fn derive_authority(base: &[u8; 32], seed: &str, owner: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(32 + seed.len() + 32);
    input.extend_from_slice(base);
    input.extend_from_slice(seed.as_bytes());
    input.extend_from_slice(owner);
    crate::hash::sha256(&input)
}
