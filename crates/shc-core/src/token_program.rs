//! SPL Token program execution: the classic Token program
//! (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`) state
//! transitions, wired into `pipeline` and block replay.
//!
//! # In simple words
//!
//! Example: Alice's token account holds 1,000 units of mint M,
//! Bob's holds 50. A `Transfer` of 400 signed by Alice's owner
//! key leaves Alice at 600 and Bob at 450 — but only if both
//! accounts are token-program-owned 165-byte accounts for the
//! same mint, neither is frozen, and the signer is the account
//! owner (or its delegate with at least 400 delegated). This
//! module executes exactly those checks and writes, for the
//! instruction subset below, against the same account map the
//! System Program transitions use. Decoding and the positional
//! account specs live in [`crate::native_programs`] (the
//! exact-shape layer); this module is the execution layer that
//! layer deliberately did not provide.
//!
//! # Executable subset (covered shape)
//!
//! Every classic instruction whose full state transition needs
//! only account state + rent parameters: `InitializeMint[/2]`,
//! `InitializeAccount[/2/3]`, `InitializeMultisig[/2]`,
//! `Transfer[/Checked]`, `Approve[/Checked]`, `Revoke`,
//! `SetAuthority`, `MintTo[/Checked]`, `Burn[/Checked]`,
//! `CloseAccount`, `FreezeAccount`, `ThawAccount`, and
//! `SyncNative`.
//! [`token_covered_shape`] proves the shape before execution:
//! exact instruction data (no trailing bytes), the canonical
//! positional accounts with required writable flags, the rent
//! sysvar pinned on `InitializeAccount`, and an authority that
//! either signs itself or is followed by 1..=11 distinct
//! trailing signer accounts (the multisig form; the m-of-n
//! threshold itself is state, checked at execution against the
//! 355-byte multisig account). Extra non-signer accounts, which
//! the canonical program ignores, are outside the covered shape
//! and refused, never silently dropped.
//!
//! Outside the subset, refused at admission/classification
//! rather than approximated: `GetAccountDataSize`,
//! `AmountToUiAmount`, `UiAmountToAmount`, and
//! `InitializeImmutableOwner` (return-data / formatting /
//! extension semantics this core does not model), every
//! Token-2022 instruction and the Token-2022 program itself,
//! and the Associated Token Account program (a separate
//! program; its create CPI is not modelled here).
//!
//! # Execution rules modelled (classic SPL Token semantics)
//!
//! - Token accounts are exactly 165 bytes, mints exactly 82,
//!   multisigs exactly 355, all owned by the Token program;
//!   COption tags must be 0 or 1; account state byte 1
//!   (initialized) or 2 (frozen), 0 is uninitialized and fails
//!   every instruction except `InitializeAccount`.
//! - Authority is the account owner, or the delegate for
//!   `Transfer`/`Burn` when the presented authority is the
//!   delegate (delegated amount is checked, decremented, and
//!   the delegate cleared when it reaches zero), the mint
//!   authority for `MintTo`, the freeze authority for
//!   freeze/thaw, and the close authority (or owner when none
//!   is set) for `CloseAccount`. A non-signing authority must
//!   be an initialized multisig account whose threshold is met
//!   by trailing signers named in the multisig (counted per
//!   named position, as canonical).
//! - Frozen accounts reject transfer (either side), approve,
//!   revoke, mint-to (destination), burn, and SetAuthority on
//!   the account; a frozen zero-balance account can still
//!   close. Freeze/thaw require a freeze authority on the
//!   mint, reject native (wrapped SOL) accounts and no-op
//!   toggles. Mint-to and burn reject native accounts
//!   (`NativeNotSupported`); a native-source transfer moves
//!   lamports with the token amount. A self-transfer is fully
//!   validated, then changes nothing — not even the delegate
//!   allowance. Token accounts recorded as owned by the system
//!   program or the incinerator burn without authority
//!   validation and close only into the incinerator.
//! - Checked variants require the presented mint account to be
//!   the accounts' mint and its decimals to match exactly.
//! - `CloseAccount` requires a zero token balance unless the
//!   account is native, moves every lamport to the destination
//!   (created as a system account when absent), zeroes the
//!   account data and lamports (the caller purges it), and
//!   rejects closing into itself.
//! - Initialization writes the canonical fields: mint supply
//!   starts at 0 on a zeroed account, multisig `m` must be
//!   `1..=n` with `n` the 1..=11 registered signer keys, and
//!   every initialize form requires rent exemption at the
//!   caller's rent parameters. Already-initialized accounts
//!   fail, and malformed COption tags fail before that check,
//!   as canonical `unpack_unchecked` does. `InitializeMint`
//!   preserves pre-existing supply bytes and
//!   `InitializeMultisig` signer slots at/after `n` (both zero
//!   on canonically created accounts); `InitializeAccount`
//!   against the native mint skips mint validation, against
//!   any other mint requires a valid initialized mint
//!   (`InvalidMint`). `SetAuthority` dispatches by data
//!   length (165-byte account vs 82-byte mint; the wrong
//!   pairing is `AuthorityTypeNotSupported`); clearing mint
//!   authority fixes supply, clearing freeze/close authority
//!   is allowed, account owner cannot be cleared, owner
//!   rotation clears the delegate (and a native account's
//!   close authority), and a mint with no freeze authority
//!   cannot gain one. The current authority (or its multisig
//!   threshold) must authorize, exactly as for transfers.
//! - `SyncNative` recomputes the reserve from current rent
//!   parameters, writes it back into `is_native`, and sets
//!   amount to `lamports - reserve`; non-native accounts
//!   fail. `InitializeAccount` requires an uninitialized
//!   token-owned 165-byte account, an initialized mint, and
//!   rent exemption at the caller's rent parameters; a native
//!   mint initializes `is_native` to the rent-exempt reserve
//!   and the amount to the lamports above it.
//! - Error precedence follows the canonical processor order
//!   per instruction, and [`TokenError::canonical_code`] gives
//!   the exact custom error code (or `None` for non-custom
//!   `ProgramError`s). All arithmetic is checked; overflow is
//!   an execution failure, never a wrap. A failed instruction
//!   mutates
//!   nothing (handlers validate before writing); the caller
//!   still rolls back the whole transaction and keeps the fee,
//!   exactly as for a System instruction failure.
//!
//! # Compute units (honest bound, must-prove)
//!
//! Token is a deployed SBF program, not a builtin: its real
//! consumption is not metered here. Like covered Memo, each
//! covered Token instruction is charged the 200,000-CU default
//! non-builtin allocation bound
//! ([`TOKEN_COVERED_COMPUTE_UNIT_ALLOCATION`]) for limit
//! checking, and callers must require an enforced CU limit to
//! cover that bound per Token instruction plus exact builtin
//! costs; below the bound the transaction is outside the
//! subset, never executed under approximated metering. The
//! bound is not a consumption claim.
//!
//! Not modelled: CPI (a Token instruction invoked from another
//! program), return data, Token-2022 extensions, rent sysvar
//! contents (the caller's rent parameters stand in, as for
//! System transitions), and any p-token reimplementation
//! divergence from classic semantics — where the deployed
//! program differs, replay comparison is what would catch it,
//! and no equivalence is claimed here.

use std::fmt;

use crate::native_programs::{
    SPL_TOKEN_ACCOUNT_BYTES, SPL_TOKEN_MAX_MULTISIG_SIGNERS, SPL_TOKEN_MINT_BYTES,
    SPL_TOKEN_PROGRAM_ID, SplTokenAccountState, SplTokenAuthorityType, SplTokenInstruction,
    SplTokenMintState, decode_spl_token_instruction, spl_token_account_specs,
};
use crate::rent_sysvar::RENT_SYSVAR_ID;
use crate::system_program::{Account, AccountMap, AccountMeta, RentParams, SYSTEM_PROGRAM_ID};

/// Compute-unit allocation bound charged per covered Token
/// instruction for limit checking: the default non-builtin
/// allocation, not measured consumption (see module docs).
pub const TOKEN_COVERED_COMPUTE_UNIT_ALLOCATION: u64 = 200_000;

/// Exact SPL Token multisig account data length:
/// `m` + `n` + `is_initialized` + 11 signer keys.
pub const SPL_TOKEN_MULTISIG_BYTES: usize = 355;

/// Native (wrapped SOL) mint id, base58 form as published.
pub const NATIVE_MINT_ID_BASE58: &str = "So11111111111111111111111111111111111111112";
/// Native mint id, raw bytes (base58 decoding of
/// [`NATIVE_MINT_ID_BASE58`]).
pub const NATIVE_MINT_ID: [u8; 32] = [
    6, 155, 136, 87, 254, 171, 129, 132, 251, 104, 127, 99, 70, 24, 192, 53, 218, 196, 57, 220, 26,
    235, 59, 85, 152, 160, 240, 0, 0, 0, 0, 1,
];

/// Incinerator address (`1nc1nerator11111111111111111111111111111111`),
/// raw bytes. A token account whose recorded owner is the system
/// program or the incinerator may be burned by anyone, and closed
/// (to the incinerator only) without authority validation —
/// canonical `is_owned_by_system_program_or_incinerator`.
pub const INCINERATOR_ID: [u8; 32] = [
    0, 51, 144, 114, 141, 52, 17, 96, 121, 189, 201, 17, 191, 255, 0, 219, 212, 77, 46, 205, 204,
    247, 156, 166, 225, 0, 56, 225, 0, 0, 0, 0,
];

/// True exactly for the classic SPL Token program id.
pub fn is_spl_token_program(program: &[u8; 32]) -> bool {
    *program == SPL_TOKEN_PROGRAM_ID
}

/// Minimum effective CU limit under which a transaction with
/// `token_count` covered Token instructions and `other_count`
/// exact-cost (150 CU) instructions cannot diverge on compute:
/// the allocation bound plus exact builtin costs.
pub fn token_minimum_compute_unit_limit(token_count: usize, other_count: usize) -> u64 {
    TOKEN_COVERED_COMPUTE_UNIT_ALLOCATION
        .saturating_mul(token_count as u64)
        .saturating_add(150u64.saturating_mul(other_count as u64))
}

/// True when this module executes the instruction's full state
/// transition. Decodable-but-unexecuted variants (return-data /
/// formatting / extension shapes) are outside the covered
/// subset; see module docs.
pub fn token_instruction_executable(instruction: &SplTokenInstruction) -> bool {
    !matches!(
        instruction,
        SplTokenInstruction::GetAccountDataSize
            | SplTokenInstruction::AmountToUiAmount { .. }
            | SplTokenInstruction::UiAmountToAmount { .. }
            | SplTokenInstruction::InitializeImmutableOwner
    )
}

/// Why a Token instruction is outside the covered subset.
/// Outside means admission rejection / uncovered with this
/// reason named — never executed under approximated semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenShapeError {
    /// Instruction data does not decode in the exact subset
    /// (unknown/outside discriminant, truncated, trailing).
    Decode(String),
    /// Decodable, but its transition is not modelled here.
    NotExecutable(&'static str),
    /// Account count outside the canonical positional shape
    /// (pinned accounts plus at most 11 multisig signers).
    AccountCount {
        instruction: &'static str,
        min: usize,
        max: usize,
        len: usize,
    },
    /// A positional account lacks a required flag, a pinned
    /// account id differs, duplicate keys carry conflicting
    /// flags, or a trailing multisig signer is malformed.
    AccountMismatch { role: &'static str },
}

impl fmt::Display for TokenShapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenShapeError::Decode(detail) => {
                write!(
                    f,
                    "spl token instruction data outside exact subset: {detail}"
                )
            }
            TokenShapeError::NotExecutable(kind) => {
                write!(f, "{kind} execution is not modelled in the covered subset")
            }
            TokenShapeError::AccountCount {
                instruction,
                min,
                max,
                len,
            } => write!(
                f,
                "{instruction} account count {len} outside covered shape {min}..={max}"
            ),
            TokenShapeError::AccountMismatch { role } => {
                write!(f, "spl token {role} account shape mismatch")
            }
        }
    }
}

impl std::error::Error for TokenShapeError {}

/// Covered-shape check (see module docs): exact decode,
/// executable variant, canonical positional accounts with
/// required writable flags, pinned rent sysvar, and an
/// authority that signs or carries trailing multisig signers.
/// Account *state* is an execution outcome, not shape: a
/// covered-shape instruction against wrong state
/// execution-fails with the fee, as on chain.
pub fn token_covered_shape(
    data: &[u8],
    accounts: &[AccountMeta],
) -> Result<SplTokenInstruction, TokenShapeError> {
    let instruction =
        decode_spl_token_instruction(data).map_err(|e| TokenShapeError::Decode(e.to_string()))?;
    if !token_instruction_executable(&instruction) {
        return Err(TokenShapeError::NotExecutable(instruction.as_str()));
    }
    let specs = spl_token_account_specs(&instruction);
    // Authority-bearing instructions end their pinned list with
    // the authority and may carry multisig trailing signers;
    // InitializeMultisig[/2] carries 1..=11 registered signer
    // keys; the rest take exactly their pinned list.
    let authority_bearing = instruction.allows_multisig_signers();
    let (min, max) = instruction.account_count_range();
    if accounts.len() < min || accounts.len() > max {
        return Err(TokenShapeError::AccountCount {
            instruction: instruction.as_str(),
            min,
            max,
            len: accounts.len(),
        });
    }
    for (account, spec) in accounts.iter().zip(specs.iter()) {
        let mismatch = match spec.expected_id {
            Some(expected) => account.id != expected || account.is_signer || account.is_writable,
            // Signer is not shape-required on the authority slot:
            // a multisig authority does not sign itself, its
            // trailing signers do (checked below and at
            // execution). Writable is required where the
            // transition writes.
            None => spec.writable && !account.is_writable,
        };
        if mismatch {
            return Err(TokenShapeError::AccountMismatch { role: spec.role });
        }
    }
    // One pubkey presented twice must carry identical flags
    // (privileges are per account key in a resolved
    // transaction); self-transfer source == destination with
    // identical flags stays covered.
    for (i, a) in accounts.iter().enumerate() {
        for b in accounts.iter().skip(i + 1) {
            if a.id == b.id && (a.is_signer != b.is_signer || a.is_writable != b.is_writable) {
                return Err(TokenShapeError::AccountMismatch {
                    role: "duplicate account",
                });
            }
        }
    }
    if authority_bearing {
        let authority = &accounts[specs.len() - 1];
        let trailing = &accounts[specs.len()..];
        for (i, signer) in trailing.iter().enumerate() {
            if !signer.is_signer || trailing[..i].iter().any(|other| other.id == signer.id) {
                return Err(TokenShapeError::AccountMismatch {
                    role: "multisig signer",
                });
            }
        }
        if !authority.is_signer && trailing.is_empty() {
            return Err(TokenShapeError::AccountMismatch { role: "authority" });
        }
    }
    if instruction.trailing_multisig_signer_keys() {
        let trailing = &accounts[specs.len()..];
        for (i, key) in trailing.iter().enumerate() {
            if key.id == accounts[0].id || trailing[..i].iter().any(|other| other.id == key.id) {
                return Err(TokenShapeError::AccountMismatch {
                    role: "multisig signer",
                });
            }
        }
    }
    Ok(instruction)
}

/// Why a covered Token instruction fails at execution. Every
/// variant is a landed-instruction failure (fee charged,
/// transaction effects rolled back by the caller), mirroring
/// the canonical TokenError names where one exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// Account absent, not owned by the Token program, or data
    /// length is not the exact state size.
    InvalidAccountData { role: &'static str },
    /// Account state is uninitialized (or mint not initialized).
    Uninitialized { role: &'static str },
    /// Token account is frozen.
    AccountFrozen { role: &'static str },
    /// Token accounts / presented mint do not share one mint.
    MintMismatch,
    /// Presented mint account is token-owned but is not a valid
    /// initialized mint (canonical `InvalidMint`, custom code 2;
    /// raised by InitializeAccount's mint check).
    InvalidMint,
    /// Checked decimals differ from the mint's decimals.
    DecimalsMismatch { expected: u8, actual: u8 },
    /// Authority key is not the expected owner/delegate/
    /// mint/freeze/close authority.
    OwnerMismatch,
    /// Authority did not sign and no multisig threshold proof
    /// was presented.
    MissingRequiredSignature,
    /// Token balance (or delegated amount) below the amount.
    InsufficientFunds { available: u64, amount: u64 },
    /// Checked arithmetic overflowed.
    Overflow,
    /// Non-native account with a balance cannot close.
    NonNativeHasBalance,
    /// SyncNative / freeze on a non-native / native account.
    InvalidState { detail: &'static str },
    /// Mint has no mint authority (fixed supply) or no freeze
    /// authority, for the instruction that needs one.
    AuthorityAbsent { detail: &'static str },
    /// InitializeAccount on an already-initialized account.
    AlreadyInUse,
    /// InitializeAccount below rent exemption.
    NotRentExempt { have: u64, need: u64 },
    /// A mutated account was not presented writable.
    NotWritable { role: &'static str },
    /// Close destination is the account being closed.
    CloseIntoSelf,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenError::InvalidAccountData { role } => {
                write!(f, "{role} is not a valid spl token account")
            }
            TokenError::Uninitialized { role } => write!(f, "{role} is uninitialized"),
            TokenError::AccountFrozen { role } => write!(f, "{role} is frozen"),
            TokenError::MintMismatch => {
                write!(f, "token accounts do not share the same mint")
            }
            TokenError::InvalidMint => write!(f, "invalid mint account"),
            TokenError::DecimalsMismatch { expected, actual } => write!(
                f,
                "checked decimals {expected} do not match mint decimals {actual}"
            ),
            TokenError::OwnerMismatch => write!(f, "authority does not match"),
            TokenError::MissingRequiredSignature => {
                write!(f, "authority did not sign (or multisig threshold unmet)")
            }
            TokenError::InsufficientFunds { available, amount } => {
                write!(
                    f,
                    "insufficient token funds: have {available}, need {amount}"
                )
            }
            TokenError::Overflow => write!(f, "token amount arithmetic overflow"),
            TokenError::NonNativeHasBalance => {
                write!(
                    f,
                    "non-native account can only be closed if its balance is zero"
                )
            }
            TokenError::InvalidState { detail } => write!(f, "invalid token state: {detail}"),
            TokenError::AuthorityAbsent { detail } => write!(f, "{detail}"),
            TokenError::AlreadyInUse => write!(f, "token account already initialized"),
            TokenError::NotRentExempt { have, need } => {
                write!(
                    f,
                    "token account holds {have} lamports, rent exemption needs {need}"
                )
            }
            TokenError::NotWritable { role } => write!(f, "{role} is not writable"),
            TokenError::CloseIntoSelf => {
                write!(f, "token account cannot be closed into itself")
            }
        }
    }
}

impl std::error::Error for TokenError {}

impl TokenError {
    /// Exact canonical SPL Token custom error code
    /// (`ProgramError::Custom(code)`, the `TokenError` enum
    /// index), or `None` when the canonical failure is a
    /// non-custom `ProgramError` (InvalidAccountData,
    /// MissingRequiredSignature, IncorrectProgramId,
    /// InvalidArgument) or a covered-subset refusal with no
    /// canonical error. Collapsed variants map by their detail:
    /// `AuthorityAbsent` is FixedSupply (5) for mint authority
    /// and MintCannotFreeze (16) for freeze authority;
    /// `InvalidState` carries NativeNotSupported (10),
    /// NonNativeNotSupported (19), InvalidInstruction (12),
    /// AuthorityTypeNotSupported (15), the multisig signer
    /// counts (7/8), or plain InvalidState (13).
    pub fn canonical_code(&self) -> Option<u32> {
        Some(match self {
            TokenError::NotRentExempt { .. } => 0,
            TokenError::InsufficientFunds { .. } => 1,
            TokenError::InvalidMint => 2,
            TokenError::MintMismatch => 3,
            TokenError::OwnerMismatch => 4,
            TokenError::AuthorityAbsent { detail } => {
                if detail.contains("freeze") {
                    16
                } else {
                    5
                }
            }
            TokenError::AlreadyInUse => 6,
            TokenError::Uninitialized { .. } => 9,
            TokenError::NonNativeHasBalance => 11,
            TokenError::Overflow => 14,
            TokenError::AccountFrozen { .. } => 17,
            TokenError::DecimalsMismatch { .. } => 18,
            TokenError::InvalidState { detail } => match *detail {
                "native token accounts cannot be frozen or thawed"
                | "mint to a native token account is not supported"
                | "burn of a native token account is not supported" => 10,
                "sync native on a non-native token account" => 19,
                "account owner authority cannot be cleared" => 12,
                "authority type not supported for this account" => 15,
                "multisig signer count outside 1..=11" => 7,
                "multisig threshold m outside 1..=n" => 8,
                "token account is already frozen" | "token account is not frozen" => 13,
                _ => return None,
            },
            TokenError::InvalidAccountData { .. }
            | TokenError::MissingRequiredSignature
            | TokenError::NotWritable { .. }
            | TokenError::CloseIntoSelf => return None,
        })
    }
}

// Field offsets in the 165-byte token account / 82-byte mint.
const OFF_AMOUNT: usize = 64;
const OFF_DELEGATE_TAG: usize = 72;
const OFF_STATE: usize = 108;
const OFF_IS_NATIVE_TAG: usize = 109;
const OFF_DELEGATED_AMOUNT: usize = 121;
const OFF_MINT_SUPPLY: usize = 36;

fn require_writable(meta: &AccountMeta, role: &'static str) -> Result<(), TokenError> {
    if meta.is_writable {
        Ok(())
    } else {
        Err(TokenError::NotWritable { role })
    }
}

/// Parse a token account from the map: present, Token-owned,
/// exact length, valid tags, initialized (frozen allowed;
/// callers decide). Returns the parsed state; the account
/// itself is re-borrowed for writing after validation.
fn token_account_state(
    map: &AccountMap,
    meta: &AccountMeta,
    role: &'static str,
) -> Result<SplTokenAccountState, TokenError> {
    let account = map
        .get(&meta.id)
        .ok_or(TokenError::InvalidAccountData { role })?;
    if account.owner != SPL_TOKEN_PROGRAM_ID || account.data.len() != SPL_TOKEN_ACCOUNT_BYTES {
        return Err(TokenError::InvalidAccountData { role });
    }
    let state = SplTokenAccountState::parse(role, &account.data)
        .map_err(|_| TokenError::InvalidAccountData { role })?;
    if state.state == 0 {
        return Err(TokenError::Uninitialized { role });
    }
    Ok(state)
}

fn mint_state(map: &AccountMap, meta: &AccountMeta) -> Result<SplTokenMintState, TokenError> {
    let account = map
        .get(&meta.id)
        .ok_or(TokenError::InvalidAccountData { role: "mint" })?;
    if account.owner != SPL_TOKEN_PROGRAM_ID || account.data.len() != SPL_TOKEN_MINT_BYTES {
        return Err(TokenError::InvalidAccountData { role: "mint" });
    }
    let state = SplTokenMintState::parse("mint", &account.data)
        .map_err(|_| TokenError::InvalidAccountData { role: "mint" })?;
    if !state.is_initialized {
        return Err(TokenError::Uninitialized { role: "mint" });
    }
    Ok(state)
}

fn require_not_frozen(state: &SplTokenAccountState, role: &'static str) -> Result<(), TokenError> {
    if state.state == 2 {
        Err(TokenError::AccountFrozen { role })
    } else {
        Ok(())
    }
}

/// Canonical `validate_owner`: the presented authority key must
/// be the expected authority, and either it signed itself or
/// it is an initialized multisig account whose m-of-n threshold
/// is met by distinct trailing signers named in the multisig.
fn validate_authority(
    map: &AccountMap,
    expected: &[u8; 32],
    authority: &AccountMeta,
    signers: &[AccountMeta],
) -> Result<(), TokenError> {
    if authority.id != *expected {
        return Err(TokenError::OwnerMismatch);
    }
    // Canonical validate_owner: a token-owned 355-byte authority
    // account is a multisig and takes the m-of-n path even if it
    // also signed itself; only a non-multisig authority may
    // authorize by its own signature.
    let multisig = map.get(&authority.id).filter(|account| {
        account.owner == SPL_TOKEN_PROGRAM_ID && account.data.len() == SPL_TOKEN_MULTISIG_BYTES
    });
    let Some(account) = multisig else {
        return if authority.is_signer {
            Ok(())
        } else {
            Err(TokenError::MissingRequiredSignature)
        };
    };
    let (m, n, initialized) = (account.data[0], account.data[1], account.data[2]);
    if initialized == 0 {
        return Err(TokenError::Uninitialized {
            role: "multisig account",
        });
    }
    // m == 0 / m > n / n > 11 cannot arise from a canonical
    // InitializeMultisig in the covered subset (canonical
    // validate_owner would pass m == 0 and abort on n > 11);
    // fail closed on such crafted state instead.
    if initialized != 1 || m == 0 || m > n || usize::from(n) > SPL_TOKEN_MAX_MULTISIG_SIGNERS {
        return Err(TokenError::MissingRequiredSignature);
    }
    // Per-position matching, as canonical: one presented signer
    // counts once per multisig position naming it (duplicate
    // registered keys each count), and a presented non-signer
    // naming a position fails immediately.
    let mut matched = [false; SPL_TOKEN_MAX_MULTISIG_SIGNERS];
    let mut counted = 0usize;
    for signer in signers {
        for i in 0..usize::from(n) {
            if !matched[i] && account.data[3 + i * 32..3 + (i + 1) * 32] == signer.id {
                if !signer.is_signer {
                    return Err(TokenError::MissingRequiredSignature);
                }
                matched[i] = true;
                counted += 1;
            }
        }
    }
    if counted >= usize::from(m) {
        Ok(())
    } else {
        Err(TokenError::MissingRequiredSignature)
    }
}

/// Owner-or-delegate authorization for Transfer/Burn. Returns
/// true when the delegate path was taken (delegated amount
/// already checked against `amount`).
fn authorize_owner_or_delegate(
    map: &AccountMap,
    state: &SplTokenAccountState,
    authority: &AccountMeta,
    signers: &[AccountMeta],
    amount: u64,
) -> Result<bool, TokenError> {
    if state.delegate == Some(authority.id) {
        validate_authority(map, &authority.id, authority, signers)?;
        if state.delegated_amount < amount {
            return Err(TokenError::InsufficientFunds {
                available: state.delegated_amount,
                amount,
            });
        }
        Ok(true)
    } else {
        validate_authority(map, &state.owner, authority, signers)?;
        Ok(false)
    }
}

fn write_u64(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// After a delegate transfer/burn: decrement the delegated
/// amount in the account data, clearing the delegate when it
/// reaches zero (canonical behaviour).
fn apply_delegate_decrement(data: &mut [u8], state: &SplTokenAccountState, amount: u64) {
    let remaining = state.delegated_amount - amount;
    write_u64(data, OFF_DELEGATED_AMOUNT, remaining);
    if remaining == 0 {
        data[OFF_DELEGATE_TAG..OFF_DELEGATE_TAG + 36].fill(0);
    }
}

fn checked_mint(
    map: &AccountMap,
    mint_meta: &AccountMeta,
    account_mint: &[u8; 32],
    decimals: u8,
) -> Result<SplTokenMintState, TokenError> {
    if mint_meta.id != *account_mint {
        return Err(TokenError::MintMismatch);
    }
    let mint = mint_state(map, mint_meta)?;
    if mint.decimals != decimals {
        return Err(TokenError::DecimalsMismatch {
            expected: decimals,
            actual: mint.decimals,
        });
    }
    Ok(mint)
}

/// Execute one covered Token instruction against the account
/// map. `metas` is the full instruction account list (pinned
/// accounts plus any multisig trailing signers), shape already
/// proven by [`token_covered_shape`] — re-checked here in
/// effect through writable/authority enforcement, so a direct
/// caller cannot mutate a read-only account. On `Err` nothing
/// was mutated. Rent parameters stand in for the rent sysvar
/// contents on `InitializeAccount`/`SyncNative` reserve math.
pub fn apply_token(
    map: &mut AccountMap,
    metas: &[AccountMeta],
    instruction: &SplTokenInstruction,
    rent: RentParams,
) -> Result<(), TokenError> {
    let specs_len = spl_token_account_specs(instruction).len();
    // Enforce the covered-shape account bound here too, not only
    // in `token_covered_shape`: a direct caller must not execute
    // outside the covered subset — in particular a multisig
    // threshold must not be met by a 12th trailing signer, and
    // non-authority instructions take exactly their pinned list.
    let (min_metas, max_metas) = instruction.account_count_range();
    if metas.len() < min_metas || metas.len() > max_metas {
        return Err(TokenError::InvalidAccountData {
            role: "instruction accounts",
        });
    }
    let signers = &metas[specs_len..];
    match *instruction {
        SplTokenInstruction::Transfer { amount } => {
            transfer(map, &metas[0], None, &metas[1], &metas[2], signers, amount)
        }
        SplTokenInstruction::TransferChecked { amount, decimals } => transfer(
            map,
            &metas[0],
            Some((&metas[1], decimals)),
            &metas[2],
            &metas[3],
            signers,
            amount,
        ),
        SplTokenInstruction::Approve { amount } => {
            approve(map, &metas[0], None, &metas[1], &metas[2], signers, amount)
        }
        SplTokenInstruction::ApproveChecked { amount, decimals } => approve(
            map,
            &metas[0],
            Some((&metas[1], decimals)),
            &metas[2],
            &metas[3],
            signers,
            amount,
        ),
        SplTokenInstruction::Revoke => {
            let (source, owner) = (&metas[0], &metas[1]);
            require_writable(source, "source token account")?;
            let state = token_account_state(map, source, "source token account")?;
            require_not_frozen(&state, "source token account")?;
            validate_authority(map, &state.owner, owner, signers)?;
            let data = &mut map.get_mut(&source.id).expect("state parsed above").data;
            data[OFF_DELEGATE_TAG..OFF_DELEGATE_TAG + 36].fill(0);
            write_u64(data, OFF_DELEGATED_AMOUNT, 0);
            Ok(())
        }
        SplTokenInstruction::MintTo { amount } => {
            mint_to(map, &metas[0], None, &metas[1], &metas[2], signers, amount)
        }
        SplTokenInstruction::MintToChecked { amount, decimals } => mint_to(
            map,
            &metas[0],
            Some(decimals),
            &metas[1],
            &metas[2],
            signers,
            amount,
        ),
        SplTokenInstruction::Burn { amount } => {
            burn(map, &metas[0], &metas[1], None, &metas[2], signers, amount)
        }
        SplTokenInstruction::BurnChecked { amount, decimals } => burn(
            map,
            &metas[0],
            &metas[1],
            Some(decimals),
            &metas[2],
            signers,
            amount,
        ),
        SplTokenInstruction::CloseAccount => {
            let (account_meta, destination, authority) = (&metas[0], &metas[1], &metas[2]);
            require_writable(account_meta, "token account to close")?;
            require_writable(destination, "destination account")?;
            if account_meta.id == destination.id {
                return Err(TokenError::CloseIntoSelf);
            }
            let state = token_account_state(map, account_meta, "token account to close")?;
            // Frozen zero-balance accounts may close; only a
            // non-native balance blocks.
            if state.is_native.is_none() && state.amount != 0 {
                return Err(TokenError::NonNativeHasBalance);
            }
            let expected = state.close_authority.unwrap_or(state.owner);
            if state.owner == SYSTEM_PROGRAM_ID || state.owner == INCINERATOR_ID {
                // Incinerator path: no authority validation, but
                // lamports may only go to the incinerator.
                if destination.id != INCINERATOR_ID {
                    return Err(TokenError::InvalidAccountData {
                        role: "destination account",
                    });
                }
            } else {
                validate_authority(map, &expected, authority, signers)?;
            }
            let lamports = map
                .get(&account_meta.id)
                .expect("state parsed above")
                .lamports;
            let destination_after = map
                .get(&destination.id)
                .map_or(0, |a| a.lamports)
                .checked_add(lamports)
                .ok_or(TokenError::Overflow)?;
            let account = map.get_mut(&account_meta.id).expect("checked above");
            account.lamports = 0;
            account.data.fill(0);
            map.entry(destination.id)
                .or_insert_with(|| Account::system(0))
                .lamports = destination_after;
            Ok(())
        }
        SplTokenInstruction::FreezeAccount | SplTokenInstruction::ThawAccount => {
            let freeze = matches!(instruction, SplTokenInstruction::FreezeAccount);
            let (account_meta, mint_meta, authority) = (&metas[0], &metas[1], &metas[2]);
            require_writable(account_meta, "token account")?;
            let state = token_account_state(map, account_meta, "token account")?;
            // Canonical order: toggle state, native, mint
            // mismatch, mint parse, freeze authority.
            if freeze && state.state == 2 {
                return Err(TokenError::InvalidState {
                    detail: "token account is already frozen",
                });
            }
            if !freeze && state.state == 1 {
                return Err(TokenError::InvalidState {
                    detail: "token account is not frozen",
                });
            }
            if state.is_native.is_some() {
                return Err(TokenError::InvalidState {
                    detail: "native token accounts cannot be frozen or thawed",
                });
            }
            if mint_meta.id != state.mint {
                return Err(TokenError::MintMismatch);
            }
            let mint = mint_state(map, mint_meta)?;
            let freeze_authority = mint.freeze_authority.ok_or(TokenError::AuthorityAbsent {
                detail: "mint has no freeze authority",
            })?;
            validate_authority(map, &freeze_authority, authority, signers)?;
            map.get_mut(&account_meta.id)
                .expect("state parsed above")
                .data[OFF_STATE] = if freeze { 2 } else { 1 };
            Ok(())
        }
        SplTokenInstruction::SyncNative => {
            let account_meta = &metas[0];
            require_writable(account_meta, "native token account")?;
            let state = token_account_state(map, account_meta, "native token account")?;
            if state.is_native.is_none() {
                return Err(TokenError::InvalidState {
                    detail: "sync native on a non-native token account",
                });
            }
            // Canonical: reserve is recomputed from current rent
            // parameters and written back into is_native.
            let reserve = rent
                .minimum_balance(SPL_TOKEN_ACCOUNT_BYTES as u64)
                .ok_or(TokenError::Overflow)?;
            let account = map.get_mut(&account_meta.id).expect("state parsed above");
            let amount = account
                .lamports
                .checked_sub(reserve)
                .ok_or(TokenError::Overflow)?;
            write_u64(&mut account.data, OFF_IS_NATIVE_TAG + 4, reserve);
            write_u64(&mut account.data, OFF_AMOUNT, amount);
            Ok(())
        }
        SplTokenInstruction::InitializeAccount => initialize_account(
            map,
            &metas[0],
            &metas[1],
            &metas[2].id,
            Some(&metas[3]),
            rent,
        ),
        SplTokenInstruction::InitializeAccount2 { owner } => {
            initialize_account(map, &metas[0], &metas[1], &owner, Some(&metas[2]), rent)
        }
        SplTokenInstruction::InitializeAccount3 { owner } => {
            initialize_account(map, &metas[0], &metas[1], &owner, None, rent)
        }
        SplTokenInstruction::InitializeMint {
            decimals,
            mint_authority,
            freeze_authority,
        } => initialize_mint(
            map,
            &metas[0],
            Some(&metas[1]),
            decimals,
            &mint_authority,
            freeze_authority.as_ref(),
            rent,
        ),
        SplTokenInstruction::InitializeMint2 {
            decimals,
            mint_authority,
            freeze_authority,
        } => initialize_mint(
            map,
            &metas[0],
            None,
            decimals,
            &mint_authority,
            freeze_authority.as_ref(),
            rent,
        ),
        SplTokenInstruction::InitializeMultisig { m } => {
            initialize_multisig(map, &metas[0], Some(&metas[1]), m, &metas[2..], rent)
        }
        SplTokenInstruction::InitializeMultisig2 { m } => {
            initialize_multisig(map, &metas[0], None, m, &metas[1..], rent)
        }
        SplTokenInstruction::SetAuthority {
            authority_type,
            new_authority,
        } => set_authority(
            map,
            &metas[0],
            &metas[1],
            signers,
            authority_type,
            new_authority.as_ref(),
        ),
        SplTokenInstruction::GetAccountDataSize
        | SplTokenInstruction::AmountToUiAmount { .. }
        | SplTokenInstruction::UiAmountToAmount { .. }
        | SplTokenInstruction::InitializeImmutableOwner => Err(TokenError::InvalidState {
            detail: "instruction is outside the covered executable subset",
        }),
    }
}

fn require_rent_sysvar(meta: Option<&AccountMeta>) -> Result<(), TokenError> {
    match meta {
        Some(meta) if meta.id != RENT_SYSVAR_ID => Err(TokenError::InvalidAccountData {
            role: "rent sysvar",
        }),
        _ => Ok(()),
    }
}

fn require_rent_exempt(
    lamports: u64,
    data_len: usize,
    rent: RentParams,
) -> Result<u64, TokenError> {
    let reserve = rent
        .minimum_balance(data_len as u64)
        .ok_or(TokenError::Overflow)?;
    if lamports < reserve {
        return Err(TokenError::NotRentExempt {
            have: lamports,
            need: reserve,
        });
    }
    Ok(reserve)
}

/// Uninitialized target for an initialize instruction: present,
/// Token-owned, exact length, not already initialized (the
/// initialized marker byte is `marker_offset`; values above 1
/// are malformed state, except token accounts where 2 = frozen
/// also means already in use).
fn uninitialized_account(
    map: &AccountMap,
    meta: &AccountMeta,
    role: &'static str,
    data_len: usize,
    marker_offset: usize,
    frozen_is_in_use: bool,
) -> Result<u64, TokenError> {
    require_writable(meta, role)?;
    let account = map
        .get(&meta.id)
        .ok_or(TokenError::InvalidAccountData { role })?;
    if account.owner != SPL_TOKEN_PROGRAM_ID || account.data.len() != data_len {
        return Err(TokenError::InvalidAccountData { role });
    }
    // Canonical unpack_unchecked parses every COption tag (and
    // the account state byte) before the already-in-use check:
    // a malformed tag is InvalidAccountData even on an
    // initialized account.
    let tag_offsets: &[usize] = match data_len {
        SPL_TOKEN_ACCOUNT_BYTES => &[OFF_DELEGATE_TAG, OFF_IS_NATIVE_TAG, 129],
        SPL_TOKEN_MINT_BYTES => &[0, 46],
        _ => &[],
    };
    for &offset in tag_offsets {
        if !matches!(
            u32::from_le_bytes(
                account.data[offset..offset + 4]
                    .try_into()
                    .expect("exact length checked")
            ),
            0 | 1
        ) {
            return Err(TokenError::InvalidAccountData { role });
        }
    }
    if data_len == SPL_TOKEN_ACCOUNT_BYTES && account.data[OFF_STATE] > 2 {
        return Err(TokenError::InvalidAccountData { role });
    }
    match account.data[marker_offset] {
        0 => Ok(account.lamports),
        1 => Err(TokenError::AlreadyInUse),
        2 if frozen_is_in_use => Err(TokenError::AlreadyInUse),
        _ => Err(TokenError::InvalidAccountData { role }),
    }
}

fn write_coption_key(data: &mut [u8], offset: usize, key: Option<&[u8; 32]>) {
    match key {
        Some(key) => {
            data[offset..offset + 4].copy_from_slice(&1u32.to_le_bytes());
            data[offset + 4..offset + 36].copy_from_slice(key);
        }
        None => data[offset..offset + 36].fill(0),
    }
}

fn initialize_account(
    map: &mut AccountMap,
    account_meta: &AccountMeta,
    mint_meta: &AccountMeta,
    owner: &[u8; 32],
    rent_meta: Option<&AccountMeta>,
    rent: RentParams,
) -> Result<(), TokenError> {
    require_rent_sysvar(rent_meta)?;
    let lamports = uninitialized_account(
        map,
        account_meta,
        "token account",
        SPL_TOKEN_ACCOUNT_BYTES,
        OFF_STATE,
        true,
    )?;
    // Rent check precedes mint validation (canonical order).
    let reserve = require_rent_exempt(lamports, SPL_TOKEN_ACCOUNT_BYTES, rent)?;
    let native = mint_meta.id == NATIVE_MINT_ID;
    if !native {
        // Non-native mint must be an initialized token-owned mint:
        // wrong owner is the InvalidAccountData class, uninitialized
        // or malformed token-owned mint is InvalidMint (2).
        let mint_account = map.get(&mint_meta.id);
        match mint_account {
            Some(account) if account.owner != SPL_TOKEN_PROGRAM_ID => {
                return Err(TokenError::InvalidAccountData { role: "mint" });
            }
            _ => {
                mint_state(map, mint_meta).map_err(|_| TokenError::InvalidMint)?;
            }
        }
    }
    let account = map.get_mut(&account_meta.id).expect("checked above");
    account.data.fill(0);
    account.data[0..32].copy_from_slice(&mint_meta.id);
    account.data[32..64].copy_from_slice(owner);
    if native {
        write_u64(&mut account.data, OFF_AMOUNT, lamports - reserve);
        account.data[OFF_IS_NATIVE_TAG..OFF_IS_NATIVE_TAG + 4].copy_from_slice(&1u32.to_le_bytes());
        write_u64(&mut account.data, OFF_IS_NATIVE_TAG + 4, reserve);
    }
    account.data[OFF_STATE] = 1;
    Ok(())
}

fn initialize_mint(
    map: &mut AccountMap,
    mint_meta: &AccountMeta,
    rent_meta: Option<&AccountMeta>,
    decimals: u8,
    mint_authority: &[u8; 32],
    freeze_authority: Option<&[u8; 32]>,
    rent: RentParams,
) -> Result<(), TokenError> {
    require_rent_sysvar(rent_meta)?;
    // is_initialized marker at byte 45.
    let lamports = uninitialized_account(map, mint_meta, "mint", SPL_TOKEN_MINT_BYTES, 45, false)?;
    require_rent_exempt(lamports, SPL_TOKEN_MINT_BYTES, rent)?;
    let account = map.get_mut(&mint_meta.id).expect("checked above");
    // Canonical InitializeMint preserves pre-existing supply bytes
    // at [36, 44); every other field is rewritten.
    let supply: [u8; 8] = account.data[36..44]
        .try_into()
        .expect("mint length checked");
    account.data.fill(0);
    account.data[36..44].copy_from_slice(&supply);
    write_coption_key(&mut account.data, 0, Some(mint_authority));
    account.data[44] = decimals;
    account.data[45] = 1;
    write_coption_key(&mut account.data, 46, freeze_authority);
    Ok(())
}

fn initialize_multisig(
    map: &mut AccountMap,
    multisig_meta: &AccountMeta,
    rent_meta: Option<&AccountMeta>,
    m: u8,
    signer_keys: &[AccountMeta],
    rent: RentParams,
) -> Result<(), TokenError> {
    require_rent_sysvar(rent_meta)?;
    if signer_keys.is_empty() || signer_keys.len() > SPL_TOKEN_MAX_MULTISIG_SIGNERS {
        return Err(TokenError::InvalidState {
            detail: "multisig signer count outside 1..=11",
        });
    }
    for (i, key) in signer_keys.iter().enumerate() {
        if key.id == multisig_meta.id || signer_keys[..i].iter().any(|other| other.id == key.id) {
            return Err(TokenError::InvalidState {
                detail: "duplicate multisig signer key",
            });
        }
    }
    if m == 0 || usize::from(m) > signer_keys.len() {
        return Err(TokenError::InvalidState {
            detail: "multisig threshold m outside 1..=n",
        });
    }
    // is_initialized marker at byte 2.
    let lamports = uninitialized_account(
        map,
        multisig_meta,
        "multisig account",
        SPL_TOKEN_MULTISIG_BYTES,
        2,
        false,
    )?;
    require_rent_exempt(lamports, SPL_TOKEN_MULTISIG_BYTES, rent)?;
    let account = map.get_mut(&multisig_meta.id).expect("checked above");
    // Canonical InitializeMultisig preserves signer slots >= n.
    let preserved: Vec<u8> = account.data[3 + signer_keys.len() * 32..].to_vec();
    account.data.fill(0);
    account.data[3 + signer_keys.len() * 32..].copy_from_slice(&preserved);
    account.data[0] = m;
    account.data[1] = signer_keys.len() as u8;
    account.data[2] = 1;
    for (i, key) in signer_keys.iter().enumerate() {
        account.data[3 + i * 32..3 + (i + 1) * 32].copy_from_slice(&key.id);
    }
    Ok(())
}

fn set_authority(
    map: &mut AccountMap,
    target: &AccountMeta,
    authority: &AccountMeta,
    signers: &[AccountMeta],
    authority_type: SplTokenAuthorityType,
    new_authority: Option<&[u8; 32]>,
) -> Result<(), TokenError> {
    require_writable(target, "mint or token account")?;
    // Canonical dispatch is by data length: 165 = token account,
    // 82 = mint; wrong pairing is AuthorityTypeNotSupported (15),
    // other lengths are the InvalidArgument class.
    let target_len = map
        .get(&target.id)
        .map(|account| account.data.len())
        .ok_or(TokenError::InvalidAccountData {
            role: "mint or token account",
        })?;
    let mint_type = matches!(
        authority_type,
        SplTokenAuthorityType::MintTokens | SplTokenAuthorityType::FreezeAccount
    );
    match (target_len, mint_type) {
        (SPL_TOKEN_ACCOUNT_BYTES, true) | (SPL_TOKEN_MINT_BYTES, false) => {
            return Err(TokenError::InvalidState {
                detail: "authority type not supported for this account",
            });
        }
        (SPL_TOKEN_ACCOUNT_BYTES, false) | (SPL_TOKEN_MINT_BYTES, true) => {}
        _ => {
            return Err(TokenError::InvalidAccountData {
                role: "mint or token account",
            });
        }
    }
    match authority_type {
        SplTokenAuthorityType::MintTokens => {
            let mint = mint_state(map, target)?;
            let current = mint.mint_authority.ok_or(TokenError::AuthorityAbsent {
                detail: "mint has no mint authority (fixed supply)",
            })?;
            validate_authority(map, &current, authority, signers)?;
            let data = &mut map.get_mut(&target.id).expect("state parsed above").data;
            write_coption_key(data, 0, new_authority);
        }
        SplTokenAuthorityType::FreezeAccount => {
            let mint = mint_state(map, target)?;
            let current = mint.freeze_authority.ok_or(TokenError::AuthorityAbsent {
                detail: "mint has no freeze authority",
            })?;
            validate_authority(map, &current, authority, signers)?;
            let data = &mut map.get_mut(&target.id).expect("state parsed above").data;
            write_coption_key(data, 46, new_authority);
        }
        SplTokenAuthorityType::AccountOwner => {
            let state = token_account_state(map, target, "token account")?;
            require_not_frozen(&state, "token account")?;
            validate_authority(map, &state.owner, authority, signers)?;
            let new_owner = new_authority.ok_or(TokenError::InvalidState {
                detail: "account owner authority cannot be cleared",
            })?;
            let data = &mut map.get_mut(&target.id).expect("state parsed above").data;
            data[32..64].copy_from_slice(new_owner);
            // Owner rotation clears delegate, delegated amount, and
            // (for native accounts) close authority.
            data[72..108].fill(0);
            data[121..129].fill(0);
            if state.is_native.is_some() {
                data[129..165].fill(0);
            }
        }
        SplTokenAuthorityType::CloseAccount => {
            let state = token_account_state(map, target, "token account")?;
            require_not_frozen(&state, "token account")?;
            let current = state.close_authority.unwrap_or(state.owner);
            validate_authority(map, &current, authority, signers)?;
            let data = &mut map.get_mut(&target.id).expect("state parsed above").data;
            write_coption_key(data, 129, new_authority);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn transfer(
    map: &mut AccountMap,
    source: &AccountMeta,
    checked: Option<(&AccountMeta, u8)>,
    destination: &AccountMeta,
    authority: &AccountMeta,
    signers: &[AccountMeta],
    amount: u64,
) -> Result<(), TokenError> {
    require_writable(source, "source token account")?;
    require_writable(destination, "destination token account")?;
    let source_state = token_account_state(map, source, "source token account")?;
    let destination_state = token_account_state(map, destination, "destination token account")?;
    // Canonical error order: frozen, balance, mint mismatch,
    // checked mint/decimals, authority/delegate allowance.
    require_not_frozen(&source_state, "source token account")?;
    require_not_frozen(&destination_state, "destination token account")?;
    if source_state.amount < amount {
        return Err(TokenError::InsufficientFunds {
            available: source_state.amount,
            amount,
        });
    }
    if source_state.mint != destination_state.mint {
        return Err(TokenError::MintMismatch);
    }
    if let Some((mint_meta, decimals)) = checked {
        checked_mint(map, mint_meta, &source_state.mint, decimals)?;
    }
    let via_delegate = authorize_owner_or_delegate(map, &source_state, authority, signers, amount)?;
    if source.id == destination.id {
        // Self-transfer is fully validated above, then returns
        // with no amount, lamport, or delegate-allowance change
        // (canonical early return).
        return Ok(());
    }
    let destination_after = destination_state
        .amount
        .checked_add(amount)
        .ok_or(TokenError::Overflow)?;
    // Native (wrapped SOL) source: lamports move with the token
    // amount, checked on both sides before any write.
    let native_lamports = if source_state.is_native.is_some() {
        let source_lamports = map.get(&source.id).expect("state parsed above").lamports;
        let destination_lamports = map
            .get(&destination.id)
            .expect("state parsed above")
            .lamports;
        Some((
            source_lamports
                .checked_sub(amount)
                .ok_or(TokenError::Overflow)?,
            destination_lamports
                .checked_add(amount)
                .ok_or(TokenError::Overflow)?,
        ))
    } else {
        None
    };
    {
        let account = map.get_mut(&source.id).expect("state parsed above");
        write_u64(&mut account.data, OFF_AMOUNT, source_state.amount - amount);
        if via_delegate {
            apply_delegate_decrement(&mut account.data, &source_state, amount);
        }
        if let Some((source_lamports, _)) = native_lamports {
            account.lamports = source_lamports;
        }
    }
    let account = map.get_mut(&destination.id).expect("state parsed above");
    write_u64(&mut account.data, OFF_AMOUNT, destination_after);
    if let Some((_, destination_lamports)) = native_lamports {
        account.lamports = destination_lamports;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn approve(
    map: &mut AccountMap,
    source: &AccountMeta,
    checked: Option<(&AccountMeta, u8)>,
    delegate: &AccountMeta,
    owner: &AccountMeta,
    signers: &[AccountMeta],
    amount: u64,
) -> Result<(), TokenError> {
    require_writable(source, "source token account")?;
    let state = token_account_state(map, source, "source token account")?;
    require_not_frozen(&state, "source token account")?;
    if let Some((mint_meta, decimals)) = checked {
        checked_mint(map, mint_meta, &state.mint, decimals)?;
    }
    validate_authority(map, &state.owner, owner, signers)?;
    let data = &mut map.get_mut(&source.id).expect("state parsed above").data;
    data[OFF_DELEGATE_TAG..OFF_DELEGATE_TAG + 4].copy_from_slice(&1u32.to_le_bytes());
    data[OFF_DELEGATE_TAG + 4..OFF_DELEGATE_TAG + 36].copy_from_slice(&delegate.id);
    write_u64(data, OFF_DELEGATED_AMOUNT, amount);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn mint_to(
    map: &mut AccountMap,
    mint_meta: &AccountMeta,
    checked_decimals: Option<u8>,
    destination: &AccountMeta,
    authority: &AccountMeta,
    signers: &[AccountMeta],
    amount: u64,
) -> Result<(), TokenError> {
    require_writable(mint_meta, "mint")?;
    require_writable(destination, "destination token account")?;
    // Canonical order: destination frozen/native/mint-key checks
    // before the mint itself is parsed.
    let destination_state = token_account_state(map, destination, "destination token account")?;
    require_not_frozen(&destination_state, "destination token account")?;
    if destination_state.is_native.is_some() {
        return Err(TokenError::InvalidState {
            detail: "mint to a native token account is not supported",
        });
    }
    if destination_state.mint != mint_meta.id {
        return Err(TokenError::MintMismatch);
    }
    let mint = mint_state(map, mint_meta)?;
    if let Some(decimals) = checked_decimals
        && mint.decimals != decimals
    {
        return Err(TokenError::DecimalsMismatch {
            expected: decimals,
            actual: mint.decimals,
        });
    }
    let mint_authority = mint.mint_authority.ok_or(TokenError::AuthorityAbsent {
        detail: "mint has no mint authority (fixed supply)",
    })?;
    validate_authority(map, &mint_authority, authority, signers)?;
    let destination_after = destination_state
        .amount
        .checked_add(amount)
        .ok_or(TokenError::Overflow)?;
    let supply_after = mint
        .supply
        .checked_add(amount)
        .ok_or(TokenError::Overflow)?;
    write_u64(
        &mut map
            .get_mut(&destination.id)
            .expect("state parsed above")
            .data,
        OFF_AMOUNT,
        destination_after,
    );
    write_u64(
        &mut map.get_mut(&mint_meta.id).expect("state parsed above").data,
        OFF_MINT_SUPPLY,
        supply_after,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn burn(
    map: &mut AccountMap,
    source: &AccountMeta,
    mint_meta: &AccountMeta,
    checked_decimals: Option<u8>,
    authority: &AccountMeta,
    signers: &[AccountMeta],
    amount: u64,
) -> Result<(), TokenError> {
    require_writable(source, "source token account")?;
    require_writable(mint_meta, "mint")?;
    let state = token_account_state(map, source, "source token account")?;
    let mint = mint_state(map, mint_meta)?;
    // Canonical order: frozen, native, balance, mint mismatch,
    // checked decimals, authority/delegate allowance.
    require_not_frozen(&state, "source token account")?;
    if state.is_native.is_some() {
        return Err(TokenError::InvalidState {
            detail: "burn of a native token account is not supported",
        });
    }
    if state.amount < amount {
        return Err(TokenError::InsufficientFunds {
            available: state.amount,
            amount,
        });
    }
    if state.mint != mint_meta.id {
        return Err(TokenError::MintMismatch);
    }
    if let Some(decimals) = checked_decimals
        && mint.decimals != decimals
    {
        return Err(TokenError::DecimalsMismatch {
            expected: decimals,
            actual: mint.decimals,
        });
    }
    // System-program/incinerator-owned token accounts burn
    // without authority validation (canonical incinerator path);
    // the delegate allowance is then not consulted either.
    let via_delegate = if state.owner == SYSTEM_PROGRAM_ID || state.owner == INCINERATOR_ID {
        false
    } else {
        authorize_owner_or_delegate(map, &state, authority, signers, amount)?
    };
    let supply_after = mint
        .supply
        .checked_sub(amount)
        .ok_or(TokenError::Overflow)?;
    {
        let data = &mut map.get_mut(&source.id).expect("state parsed above").data;
        write_u64(data, OFF_AMOUNT, state.amount - amount);
        if via_delegate {
            apply_delegate_decrement(data, &state, amount);
        }
    }
    write_u64(
        &mut map.get_mut(&mint_meta.id).expect("state parsed above").data,
        OFF_MINT_SUPPLY,
        supply_after,
    );
    Ok(())
}
