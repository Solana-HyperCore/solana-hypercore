//! System program instruction decode + state transitions (standalone).
//!
//! Std-only and self-contained (no crate imports) so it verifies with
//! `rustc --test system_program.rs`. The account model mirrors
//! `state.rs::AccountState` field-for-field (`lamports`, `owner`,
//! `data`, `nonce`, `version`) and `types.rs::AccountId = [u8; 32]`;
//! integration is a mechanical rename. Like `exec.rs`, the system
//! owner is `[0; 32]` (the System Program id `111...111`).
//!
//! # Wire format (verified against solana-program `SystemInstruction`)
//! Bincode-style: `u32` little-endian discriminant, then fixed fields
//! little-endian, pubkeys as 32 raw bytes. Enum order gives:
//! CreateAccount=0, Assign=1, Transfer=2, CreateAccountWithSeed=3,
//! AdvanceNonceAccount=4, WithdrawNonceAccount=5,
//! InitializeNonceAccount=6, AuthorizeNonceAccount=7, Allocate=8,
//! AllocateWithSeed=9, AssignWithSeed=10, TransferWithSeed=11,
//! UpgradeNonceAccount=12. Seed/upgrade variants decode as
//! [`SystemError::UnsupportedDiscriminant`] (they need seed/PDA
//! derivation this module deliberately does not fake).
//!
//! # Semantics / honesty notes
//! - Transitions are pure: [`transition`] clones the map, mutates the
//!   clone, and returns it only on success. [`apply`] swaps the clone
//!   in only on success, so an error never partially mutates state.
//! - Rent parameters are caller-supplied ([`RentParams`]); the classic
//!   default is `(data_len + 128) * 3480 * 2`, but the live rate is a
//!   cluster parameter that changes by feature activation, so nothing
//!   here claims the default is current mainnet truth.
//! - Rent-exemption is enforced where the instruction itself funds or
//!   drains an account (create, initialize-nonce, withdraw-nonce
//!   remainder). Allocate/assign/transfer can legitimately pass
//!   through a non-exempt intermediate state inside one transaction;
//!   the transaction-level rent check is the caller's job
//!   ([`is_rent_exempt_or_zero`] is provided for it; the pipeline
//!   enforces it for data-bearing accounts).
//! - Sysvar account positions *and identities* are verified
//!   (RecentBlockhashes/Rent ids); signature verification is
//!   upstream — `is_signer` flags are trusted inputs, as in `exec.rs`
//!   authorized mode. No `executable`/`rent_epoch` fields exist in the
//!   crate account model, so executable checks are out of scope.
//! - Decode is strict: trailing bytes are an error.
//! - Absent-account model: an absent account is exactly an
//!   empty system account (0 lamports, system owner, no data) in
//!   every instruction. It is materialized in the map only when an
//!   instruction actually mutates it (assign to a non-system owner,
//!   allocate non-zero space, credit a positive amount, create);
//!   zero-amount/no-op operations on absent accounts succeed without
//!   creating a zero-lamport entry, and nonce instructions on an
//!   absent account fail as invalid nonce state (empty data), not
//!   as a distinct not-found case.

use std::collections::BTreeMap;
use std::fmt;

/// Mirrors `types::AccountId`.
pub type AccountId = [u8; 32];

/// System Program id / system owner marker, as in `exec.rs`.
pub const SYSTEM_PROGRAM_ID: AccountId = [0; 32];

/// Maximum permitted account data length (10 MiB).
pub const MAX_PERMITTED_DATA_LENGTH: u64 = 10 * 1024 * 1024;

/// Serialized durable-nonce state size.
pub const NONCE_STATE_SIZE: usize = 80;

/// RecentBlockhashes sysvar account id (base58
/// `SysvarRecentB1ockHashes11111111111111111111`).
pub const RECENT_BLOCKHASHES_SYSVAR_ID: AccountId = [
    6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69,
    178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
];
/// Rent sysvar account id (base58
/// `SysvarRent111111111111111111111111111111111`).
pub const RENT_SYSVAR_ID: AccountId = [
    6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161,
    253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
];

/// Mirrors `state::AccountState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub lamports: u64,
    pub owner: AccountId,
    pub data: Vec<u8>,
    pub nonce: u64,
    pub version: u64,
}

impl Account {
    pub fn system(lamports: u64) -> Self {
        Self {
            lamports,
            owner: SYSTEM_PROGRAM_ID,
            data: Vec::new(),
            nonce: 0,
            version: 0,
        }
    }
    fn is_empty_system(&self) -> bool {
        self.lamports == 0 && self.owner == SYSTEM_PROGRAM_ID && self.data.is_empty()
    }
}

/// Simple account map model (sorted, deterministic iteration).
pub type AccountMap = BTreeMap<AccountId, Account>;

/// One instruction account reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountMeta {
    pub id: AccountId,
    pub is_signer: bool,
    pub is_writable: bool,
}

impl AccountMeta {
    pub fn writable_signer(id: AccountId) -> Self {
        Self {
            id,
            is_signer: true,
            is_writable: true,
        }
    }
    pub fn writable(id: AccountId) -> Self {
        Self {
            id,
            is_signer: false,
            is_writable: true,
        }
    }
    pub fn readonly(id: AccountId) -> Self {
        Self {
            id,
            is_signer: false,
            is_writable: false,
        }
    }
    pub fn readonly_signer(id: AccountId) -> Self {
        Self {
            id,
            is_signer: true,
            is_writable: false,
        }
    }
}

/// Caller-supplied rent parameters (cluster values, not constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RentParams {
    pub lamports_per_byte_year: u64,
    /// Integer exemption threshold in years (classic value: 2).
    pub exemption_years: u64,
    pub account_overhead_bytes: u64,
}

impl RentParams {
    /// Classic parameters: 3,480 lamports/byte-year, 2 years, 128 B.
    pub const CLASSIC: Self = Self {
        lamports_per_byte_year: 3_480,
        exemption_years: 2,
        account_overhead_bytes: 128,
    };

    /// Rent parameters must be usable: a zero rate, zero
    /// exemption years, or zero overhead would make every rent
    /// check vacuous.
    pub fn validate(&self) -> Result<(), SystemError> {
        if self.lamports_per_byte_year == 0
            || self.exemption_years == 0
            || self.account_overhead_bytes == 0
        {
            return Err(SystemError::InvalidContext);
        }
        Ok(())
    }

    /// `(data_len + overhead) * rate * years`, checked.
    pub fn minimum_balance(&self, data_len: u64) -> Option<u64> {
        data_len
            .checked_add(self.account_overhead_bytes)?
            .checked_mul(self.lamports_per_byte_year)?
            .checked_mul(self.exemption_years)
    }
}

pub fn is_rent_exempt_or_zero(account: &Account, rent: &RentParams) -> bool {
    account.lamports == 0
        || rent
            .minimum_balance(account.data.len() as u64)
            .is_some_and(|min| account.lamports >= min)
}

/// Execution context the runtime/sysvars would supply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemContext {
    pub rent: RentParams,
    /// Next durable nonce value (derived from a recent blockhash
    /// upstream; this module does not derive it).
    pub next_durable_nonce: [u8; 32],
    pub lamports_per_signature: u64,
}

impl Default for SystemContext {
    fn default() -> Self {
        Self {
            rent: RentParams::CLASSIC,
            next_durable_nonce: [0; 32],
            lamports_per_signature: 5_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemInstruction {
    CreateAccount {
        lamports: u64,
        space: u64,
        owner: AccountId,
    },
    Assign {
        owner: AccountId,
    },
    Transfer {
        lamports: u64,
    },
    AdvanceNonceAccount,
    WithdrawNonceAccount {
        lamports: u64,
    },
    InitializeNonceAccount {
        authority: AccountId,
    },
    AuthorizeNonceAccount {
        new_authority: AccountId,
    },
    Allocate {
        space: u64,
    },
}

impl SystemInstruction {
    pub fn discriminant(&self) -> u32 {
        match self {
            Self::CreateAccount { .. } => 0,
            Self::Assign { .. } => 1,
            Self::Transfer { .. } => 2,
            Self::AdvanceNonceAccount => 4,
            Self::WithdrawNonceAccount { .. } => 5,
            Self::InitializeNonceAccount { .. } => 6,
            Self::AuthorizeNonceAccount { .. } => 7,
            Self::Allocate { .. } => 8,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.discriminant().to_le_bytes().to_vec();
        match *self {
            Self::CreateAccount {
                lamports,
                space,
                owner,
            } => {
                out.extend_from_slice(&lamports.to_le_bytes());
                out.extend_from_slice(&space.to_le_bytes());
                out.extend_from_slice(&owner);
            }
            Self::Assign { owner } => out.extend_from_slice(&owner),
            Self::Transfer { lamports } | Self::WithdrawNonceAccount { lamports } => {
                out.extend_from_slice(&lamports.to_le_bytes())
            }
            Self::AdvanceNonceAccount => {}
            Self::InitializeNonceAccount { authority } => out.extend_from_slice(&authority),
            Self::AuthorizeNonceAccount { new_authority } => out.extend_from_slice(&new_authority),
            Self::Allocate { space } => out.extend_from_slice(&space.to_le_bytes()),
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, SystemError> {
        let disc = read_u32(data, 0)?;
        let ix = match disc {
            0 => Self::CreateAccount {
                lamports: read_u64(data, 4)?,
                space: read_u64(data, 12)?,
                owner: read_id(data, 20)?,
            },
            1 => Self::Assign {
                owner: read_id(data, 4)?,
            },
            2 => Self::Transfer {
                lamports: read_u64(data, 4)?,
            },
            4 => Self::AdvanceNonceAccount,
            5 => Self::WithdrawNonceAccount {
                lamports: read_u64(data, 4)?,
            },
            6 => Self::InitializeNonceAccount {
                authority: read_id(data, 4)?,
            },
            7 => Self::AuthorizeNonceAccount {
                new_authority: read_id(data, 4)?,
            },
            8 => Self::Allocate {
                space: read_u64(data, 4)?,
            },
            other => return Err(SystemError::UnsupportedDiscriminant(other)),
        };
        if data.len() != ix.encode().len() {
            return Err(SystemError::InvalidInstructionData);
        }
        Ok(ix)
    }
}

fn read_u32(data: &[u8], at: usize) -> Result<u32, SystemError> {
    let b = data
        .get(at..at + 4)
        .ok_or(SystemError::InvalidInstructionData)?;
    Ok(u32::from_le_bytes(b.try_into().unwrap()))
}
fn read_u64(data: &[u8], at: usize) -> Result<u64, SystemError> {
    let b = data
        .get(at..at + 8)
        .ok_or(SystemError::InvalidInstructionData)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}
fn read_id(data: &[u8], at: usize) -> Result<AccountId, SystemError> {
    let b = data
        .get(at..at + 32)
        .ok_or(SystemError::InvalidInstructionData)?;
    Ok(b.try_into().unwrap())
}

/// Deterministic errors; check order is documented per instruction in
/// [`transition`] and pinned by tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemError {
    InvalidInstructionData,
    UnsupportedDiscriminant(u32),
    NotEnoughAccounts {
        needed: usize,
        got: usize,
    },
    MissingSigner(AccountId),
    NotWritable(AccountId),
    AccountNotFound(AccountId),
    InvalidOwner {
        account: AccountId,
        owner: AccountId,
    },
    AccountAlreadyInUse(AccountId),
    InsufficientFunds {
        account: AccountId,
        have: u64,
        need: u64,
    },
    InsufficientFundsForRent {
        account: AccountId,
        have: u64,
        need: u64,
    },
    InvalidSpace(u64),
    DataNotZeroed(AccountId),
    Overflow,
    InvalidNonceState(AccountId),
    NonceAuthorityMismatch {
        expected: AccountId,
        got: AccountId,
    },
    NonceUnchanged,
    InvalidContext,
    /// A sysvar position holds the wrong account id.
    InvalidSysvarAccount {
        expected: AccountId,
        got: AccountId,
    },
    /// Zero (system-program-id) nonce authority: a weak key that can
    /// never sign, so accepting it would permanently brick the
    /// nonce account (stricter than canonical).
    ZeroNonceAuthority,
}

impl fmt::Display for SystemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for SystemError {}

/// Parsed durable-nonce state (exactly 80 data bytes, matching
/// `blockhash_nonce::DurableNonceAccount::decode`):
/// version u32 LE (0=Legacy, 1=Current), state u32 LE
/// (0=Uninitialized, 1=Initialized), authority[32], nonce[32],
/// lamports_per_signature u64 LE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceState {
    pub version: u32,
    pub initialized: bool,
    pub authority: AccountId,
    pub durable_nonce: [u8; 32],
    pub lamports_per_signature: u64,
}

pub fn parse_nonce_state(account: &AccountId, data: &[u8]) -> Result<NonceState, SystemError> {
    if data.len() != NONCE_STATE_SIZE {
        return Err(SystemError::InvalidNonceState(*account));
    }
    let version = read_u32(data, 0)?;
    let state = read_u32(data, 4)?;
    if version > 1 || state > 1 {
        return Err(SystemError::InvalidNonceState(*account));
    }
    Ok(NonceState {
        version,
        initialized: state == 1,
        authority: read_id(data, 8)?,
        durable_nonce: read_id(data, 40)?,
        lamports_per_signature: read_u64(data, 72)?,
    })
}

fn write_nonce_state(data: &mut [u8], authority: &AccountId, ctx: &SystemContext) {
    data[0..4].copy_from_slice(&1u32.to_le_bytes()); // Current
    data[4..8].copy_from_slice(&1u32.to_le_bytes()); // Initialized
    data[8..40].copy_from_slice(authority);
    data[40..72].copy_from_slice(&ctx.next_durable_nonce);
    data[72..80].copy_from_slice(&ctx.lamports_per_signature.to_le_bytes());
}

// ---- helpers -----------------------------------------------------------

fn meta(metas: &[AccountMeta], i: usize, needed: usize) -> Result<AccountMeta, SystemError> {
    metas.get(i).copied().ok_or(SystemError::NotEnoughAccounts {
        needed,
        got: metas.len(),
    })
}
fn signer_writable(m: AccountMeta) -> Result<AccountMeta, SystemError> {
    if !m.is_signer {
        return Err(SystemError::MissingSigner(m.id));
    }
    if !m.is_writable {
        return Err(SystemError::NotWritable(m.id));
    }
    Ok(m)
}
fn writable(m: AccountMeta) -> Result<AccountMeta, SystemError> {
    if !m.is_writable {
        return Err(SystemError::NotWritable(m.id));
    }
    Ok(m)
}
fn get<'a>(map: &'a AccountMap, id: &AccountId) -> Result<&'a Account, SystemError> {
    map.get(id).ok_or(SystemError::AccountNotFound(*id))
}
fn require_system_owner(map: &AccountMap, id: &AccountId) -> Result<(), SystemError> {
    // Absent == empty system account (absent model).
    let Some(a) = map.get(id) else {
        return Ok(());
    };
    if a.owner != SYSTEM_PROGRAM_ID {
        return Err(SystemError::InvalidOwner {
            account: *id,
            owner: a.owner,
        });
    }
    Ok(())
}
fn debit(map: &mut AccountMap, id: &AccountId, lamports: u64) -> Result<(), SystemError> {
    // Absent == empty system account: a zero debit is a no-op that
    // materializes nothing; a positive debit is insufficient funds
    // with have=0, exactly as for a present empty account.
    let Some(a) = map.get_mut(id) else {
        return if lamports == 0 {
            Ok(())
        } else {
            Err(SystemError::InsufficientFunds {
                account: *id,
                have: 0,
                need: lamports,
            })
        };
    };
    if a.lamports < lamports {
        return Err(SystemError::InsufficientFunds {
            account: *id,
            have: a.lamports,
            need: lamports,
        });
    }
    a.lamports -= lamports;
    Ok(())
}
fn credit(map: &mut AccountMap, id: &AccountId, lamports: u64) -> Result<(), SystemError> {
    // A zero credit must not create a zero-lamport account.
    if lamports == 0 && !map.contains_key(id) {
        return Ok(());
    }
    let a = map.entry(*id).or_insert_with(|| Account::system(0));
    a.lamports = a
        .lamports
        .checked_add(lamports)
        .ok_or(SystemError::Overflow)?;
    Ok(())
}
fn check_space(space: u64) -> Result<usize, SystemError> {
    if space > MAX_PERMITTED_DATA_LENGTH {
        return Err(SystemError::InvalidSpace(space));
    }
    Ok(space as usize)
}
fn check_rent(
    ctx: &SystemContext,
    account: AccountId,
    have: u64,
    data_len: u64,
) -> Result<(), SystemError> {
    let need = ctx
        .rent
        .minimum_balance(data_len)
        .ok_or(SystemError::Overflow)?;
    if have < need {
        return Err(SystemError::InsufficientFundsForRent {
            account,
            have,
            need,
        });
    }
    Ok(())
}

/// Load + validate an initialized, system-owned nonce account and its
/// authority signer meta.
fn nonce_authority(
    map: &AccountMap,
    nonce_id: &AccountId,
    authority_meta: AccountMeta,
) -> Result<NonceState, SystemError> {
    require_system_owner(map, nonce_id)?;
    // Absent nonce account has empty data: invalid nonce state,
    // same as a present empty account.
    let empty: &[u8] = &[];
    let data = map.get(nonce_id).map_or(empty, |a| a.data.as_slice());
    let state = parse_nonce_state(nonce_id, data)?;
    if !state.initialized {
        return Err(SystemError::InvalidNonceState(*nonce_id));
    }
    // Legacy-version nonces must be upgraded before use; advance /
    // authorize / withdraw must not silently upgrade them.
    if state.version != 1 {
        return Err(SystemError::InvalidNonceState(*nonce_id));
    }
    if !authority_meta.is_signer {
        return Err(SystemError::MissingSigner(authority_meta.id));
    }
    if authority_meta.id != state.authority {
        return Err(SystemError::NonceAuthorityMismatch {
            expected: state.authority,
            got: authority_meta.id,
        });
    }
    Ok(state)
}

// ---- transition --------------------------------------------------------

/// Pure transition: returns the post-state map; `map` is never mutated,
/// and on error no partial result exists. This necessarily clones the
/// whole map (the result is a new map); hot paths should use
/// [`apply`], which journals only touched accounts.
pub fn transition(
    map: &AccountMap,
    metas: &[AccountMeta],
    ix: &SystemInstruction,
    ctx: &SystemContext,
) -> Result<AccountMap, SystemError> {
    let mut next = map.clone();
    apply_inner(&mut next, metas, ix, ctx)?;
    Ok(next)
}

/// Account positions an instruction may mutate (for the undo journal).
fn mutable_positions(ix: &SystemInstruction) -> &'static [usize] {
    match ix {
        SystemInstruction::CreateAccount { .. }
        | SystemInstruction::Transfer { .. }
        | SystemInstruction::WithdrawNonceAccount { .. } => &[0, 1],
        SystemInstruction::Assign { .. }
        | SystemInstruction::Allocate { .. }
        | SystemInstruction::AdvanceNonceAccount
        | SystemInstruction::InitializeNonceAccount { .. }
        | SystemInstruction::AuthorizeNonceAccount { .. } => &[0],
    }
}

/// Atomic in-place apply: on error `map` is byte-for-byte unchanged.
///
/// Undo-journal implementation: only the accounts the
/// instruction may mutate are snapshotted, never the whole map, so a
/// large readonly/unreferenced account in the map costs nothing per
/// instruction. Scalar fields are always snapshotted; `data` is
/// snapshotted only when small (nonce-sized): the only instructions
/// that rewrite data require it empty (create/allocate) or exactly
/// nonce-sized (advance/initialize/authorize) to reach the write, and
/// transfer/withdraw/assign never touch data, so a large data buffer
/// is never copied and never needs restoring.
pub fn apply(
    map: &mut AccountMap,
    metas: &[AccountMeta],
    ix: &SystemInstruction,
    ctx: &SystemContext,
) -> Result<(), SystemError> {
    struct Snapshot {
        id: AccountId,
        prior: Option<(u64, AccountId, u64, u64, Option<Vec<u8>>)>,
    }
    let mut journal: Vec<Snapshot> = Vec::new();
    for &pos in mutable_positions(ix) {
        let Some(meta) = metas.get(pos) else { continue };
        if journal.iter().any(|snap| snap.id == meta.id) {
            continue;
        }
        let prior = map.get(&meta.id).map(|a| {
            let data = if a.data.len() <= NONCE_STATE_SIZE {
                Some(a.data.clone())
            } else {
                None
            };
            (a.lamports, a.owner, a.nonce, a.version, data)
        });
        journal.push(Snapshot { id: meta.id, prior });
    }
    match apply_inner(map, metas, ix, ctx) {
        Ok(()) => Ok(()),
        Err(error) => {
            for snap in journal {
                match snap.prior {
                    None => {
                        map.remove(&snap.id);
                    }
                    Some((lamports, owner, nonce, version, data)) => {
                        if let Some(account) = map.get_mut(&snap.id) {
                            account.lamports = lamports;
                            account.owner = owner;
                            account.nonce = nonce;
                            account.version = version;
                            if let Some(data) = data {
                                account.data = data;
                            }
                        }
                    }
                }
            }
            Err(error)
        }
    }
}

/// Decode instruction data, then [`apply`].
pub fn apply_data(
    map: &mut AccountMap,
    metas: &[AccountMeta],
    data: &[u8],
    ctx: &SystemContext,
) -> Result<SystemInstruction, SystemError> {
    let ix = SystemInstruction::decode(data)?;
    apply(map, metas, &ix, ctx)?;
    Ok(ix)
}

fn require_sysvar(meta: AccountMeta, expected: AccountId) -> Result<(), SystemError> {
    if meta.id != expected {
        return Err(SystemError::InvalidSysvarAccount {
            expected,
            got: meta.id,
        });
    }
    Ok(())
}

fn apply_inner(
    map: &mut AccountMap,
    metas: &[AccountMeta],
    ix: &SystemInstruction,
    ctx: &SystemContext,
) -> Result<(), SystemError> {
    ctx.rent.validate()?;
    match *ix {
        // Accounts: 0 funder [signer, writable], 1 new [signer, writable].
        // Target must be absent or empty system account (classic
        // CreateAccount; prefunded targets are rejected).
        SystemInstruction::CreateAccount {
            lamports,
            space,
            owner,
        } => {
            let funder = signer_writable(meta(metas, 0, 2)?)?;
            let new = signer_writable(meta(metas, 1, 2)?)?;
            let space = check_space(space)?;
            if let Some(existing) = map.get(&new.id)
                && (!existing.is_empty_system() || new.id == funder.id)
            {
                return Err(SystemError::AccountAlreadyInUse(new.id));
            }
            require_system_owner(map, &funder.id)?;
            check_rent(ctx, new.id, lamports, space as u64)?;
            // Recreating over an empty system account preserves its
            // local nonce/version: resetting them would break nonce
            // monotonicity and re-enable replay.
            let (prior_nonce, prior_version) =
                map.get(&new.id).map_or((0, 0), |a| (a.nonce, a.version));
            debit(map, &funder.id, lamports)?;
            map.insert(
                new.id,
                Account {
                    lamports,
                    owner,
                    data: vec![0; space],
                    nonce: prior_nonce,
                    version: prior_version,
                },
            );
            Ok(())
        }
        // Accounts: 0 assigned [signer, writable] (also for same-owner).
        // Only system-owned, zeroed-data accounts can be reassigned.
        SystemInstruction::Assign { owner } => {
            let m = meta(metas, 0, 1)?;
            // Signer/writable are required even for a same-owner
            // no-op assign.
            signer_writable(m)?;
            // Absent == empty system account: assigning it
            // to the system owner is a no-op that materializes
            // nothing; assigning to another owner materializes a
            // zero-lamport account under that owner, exactly as
            // allocate/credit materialize absent accounts.
            let current = map.get(&m.id).map_or(SYSTEM_PROGRAM_ID, |a| a.owner);
            if current == owner {
                return Ok(());
            }
            require_system_owner(map, &m.id)?;
            if map
                .get(&m.id)
                .is_some_and(|a| a.data.iter().any(|b| *b != 0))
            {
                return Err(SystemError::DataNotZeroed(m.id));
            }
            map.entry(m.id).or_insert_with(|| Account::system(0)).owner = owner;
            Ok(())
        }
        // Accounts: 0 from [signer, writable], 1 to [writable].
        // Zero amount and self-transfer are allowed (canonical system
        // behavior; unlike exec.rs synthetic transfers).
        SystemInstruction::Transfer { lamports } => {
            let from = signer_writable(meta(metas, 0, 2)?)?;
            let to = writable(meta(metas, 1, 2)?)?;
            require_system_owner(map, &from.id)?;
            if from.id == to.id {
                // Absent == empty system account (have = 0).
                let have = map.get(&from.id).map_or(0, |a| a.lamports);
                if have < lamports {
                    return Err(SystemError::InsufficientFunds {
                        account: from.id,
                        have,
                        need: lamports,
                    });
                }
                return Ok(());
            }
            // Check credit overflow before debiting (clone already
            // guarantees atomicity; this keeps error order stable).
            let to_balance = map.get(&to.id).map_or(0, |a| a.lamports);
            to_balance
                .checked_add(lamports)
                .ok_or(SystemError::Overflow)?;
            debit(map, &from.id, lamports)?;
            credit(map, &to.id, lamports)
        }
        // Accounts: 0 account [signer, writable]. Data must be empty.
        SystemInstruction::Allocate { space } => {
            let m = signer_writable(meta(metas, 0, 1)?)?;
            let space = check_space(space)?;
            if space == 0 && !map.contains_key(&m.id) {
                // Zero-space allocate on an absent account mutates
                // nothing; do not materialize a zero-lamport entry
                // (same rule as zero credit).
                return Ok(());
            }
            let entry = map.entry(m.id).or_insert_with(|| Account::system(0));
            if entry.owner != SYSTEM_PROGRAM_ID {
                return Err(SystemError::InvalidOwner {
                    account: m.id,
                    owner: entry.owner,
                });
            }
            if !entry.data.is_empty() {
                return Err(SystemError::AccountAlreadyInUse(m.id));
            }
            entry.data = vec![0; space];
            Ok(())
        }
        // Accounts: 0 nonce [writable], 1 RecentBlockhashes, 2 authority [signer].
        SystemInstruction::AdvanceNonceAccount => {
            let nonce = writable(meta(metas, 0, 3)?)?;
            require_sysvar(meta(metas, 1, 3)?, RECENT_BLOCKHASHES_SYSVAR_ID)?;
            let authority = meta(metas, 2, 3)?;
            if ctx.next_durable_nonce == [0; 32] {
                return Err(SystemError::InvalidContext);
            }
            let state = nonce_authority(map, &nonce.id, authority)?;
            if state.durable_nonce == ctx.next_durable_nonce {
                return Err(SystemError::NonceUnchanged);
            }
            let auth = state.authority;
            write_nonce_state(&mut map.get_mut(&nonce.id).unwrap().data, &auth, ctx);
            Ok(())
        }
        // Accounts: 0 nonce [writable], 1 recipient [writable],
        // 2 RecentBlockhashes, 3 Rent, 4 authority [signer].
        // Remainder must be zero or rent-exempt.
        SystemInstruction::WithdrawNonceAccount { lamports } => {
            let nonce = writable(meta(metas, 0, 5)?)?;
            let to = writable(meta(metas, 1, 5)?)?;
            require_sysvar(meta(metas, 2, 5)?, RECENT_BLOCKHASHES_SYSVAR_ID)?;
            require_sysvar(meta(metas, 3, 5)?, RENT_SYSVAR_ID)?;
            let authority = meta(metas, 4, 5)?;
            nonce_authority(map, &nonce.id, authority)?;
            let account = get(map, &nonce.id)?;
            if account.lamports < lamports {
                return Err(SystemError::InsufficientFunds {
                    account: nonce.id,
                    have: account.lamports,
                    need: lamports,
                });
            }
            let remaining = account.lamports - lamports;
            if remaining != 0 {
                check_rent(ctx, nonce.id, remaining, account.data.len() as u64)?;
            }
            if nonce.id == to.id {
                // Self-withdrawal: authority/balance/rent
                // checks above already ran. A partial self-withdraw
                // is a lamport no-op and the nonce stays initialized.
                // A full-balance self-withdraw clears the nonce
                // state exactly like a full withdrawal to another
                // account, so the account cannot stay initialized
                // and reusable after its whole balance was withdrawn
                // (lamports net to unchanged: debit and credit hit
                // the same account).
                if remaining == 0 {
                    let data = &mut map.get_mut(&nonce.id).unwrap().data;
                    data.fill(0);
                    data[0..4].copy_from_slice(&1u32.to_le_bytes());
                }
                return Ok(());
            }
            let to_balance = map.get(&to.id).map_or(0, |a| a.lamports);
            to_balance
                .checked_add(lamports)
                .ok_or(SystemError::Overflow)?;
            debit(map, &nonce.id, lamports)?;
            if remaining == 0 {
                // Fully withdrawn: clear the nonce state so the
                // drained account is not still initialized/usable
                // and dust re-funding cannot revive it.
                // Current-version uninitialized layout.
                let data = &mut map.get_mut(&nonce.id).unwrap().data;
                data.fill(0);
                data[0..4].copy_from_slice(&1u32.to_le_bytes());
            }
            credit(map, &to.id, lamports)
        }
        // Accounts: 0 nonce [writable], 1 RecentBlockhashes, 2 Rent.
        // No signer required. Account must be system-owned, exactly
        // 80 data bytes, uninitialized, and rent-exempt.
        SystemInstruction::InitializeNonceAccount { authority } => {
            if authority == SYSTEM_PROGRAM_ID {
                return Err(SystemError::ZeroNonceAuthority);
            }
            let nonce = writable(meta(metas, 0, 3)?)?;
            require_sysvar(meta(metas, 1, 3)?, RECENT_BLOCKHASHES_SYSVAR_ID)?;
            require_sysvar(meta(metas, 2, 3)?, RENT_SYSVAR_ID)?;
            if ctx.next_durable_nonce == [0; 32] {
                return Err(SystemError::InvalidContext);
            }
            require_system_owner(map, &nonce.id)?;
            // Absent == empty data: invalid nonce state.
            let empty_account = Account::system(0);
            let account = map.get(&nonce.id).unwrap_or(&empty_account);
            let state = parse_nonce_state(&nonce.id, &account.data)?;
            if state.initialized {
                return Err(SystemError::InvalidNonceState(nonce.id));
            }
            check_rent(ctx, nonce.id, account.lamports, account.data.len() as u64)?;
            write_nonce_state(&mut map.get_mut(&nonce.id).unwrap().data, &authority, ctx);
            Ok(())
        }
        // Accounts: 0 nonce [writable], 1 current authority [signer].
        SystemInstruction::AuthorizeNonceAccount { new_authority } => {
            if new_authority == SYSTEM_PROGRAM_ID {
                return Err(SystemError::ZeroNonceAuthority);
            }
            let nonce = writable(meta(metas, 0, 2)?)?;
            let authority = meta(metas, 1, 2)?;
            let state = nonce_authority(map, &nonce.id, authority)?;
            let data = &mut map.get_mut(&nonce.id).unwrap().data;
            data[8..40].copy_from_slice(&new_authority);
            let _ = state;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> AccountId {
        [n; 32]
    }
    fn ctx() -> SystemContext {
        SystemContext {
            next_durable_nonce: [9; 32],
            ..Default::default()
        }
    }
    fn rent_for(space: u64) -> u64 {
        RentParams::CLASSIC.minimum_balance(space).unwrap()
    }
    fn funded(entries: &[(u8, u64)]) -> AccountMap {
        entries
            .iter()
            .map(|(n, l)| (id(*n), Account::system(*l)))
            .collect()
    }
    fn nonce_account(authority: u8, lamports: u64) -> Account {
        let mut a = Account::system(lamports);
        a.data = vec![0; NONCE_STATE_SIZE];
        let c = SystemContext {
            next_durable_nonce: [7; 32],
            ..ctx()
        };
        write_nonce_state(&mut a.data, &id(authority), &c);
        a
    }
    fn sysvar() -> AccountMeta {
        AccountMeta::readonly(RECENT_BLOCKHASHES_SYSVAR_ID)
    }
    fn sysvar_rent() -> AccountMeta {
        AccountMeta::readonly(RENT_SYSVAR_ID)
    }

    #[test]
    fn decode_encode_roundtrip_all_variants() {
        let cases = [
            SystemInstruction::CreateAccount {
                lamports: 5,
                space: 80,
                owner: id(3),
            },
            SystemInstruction::Assign { owner: id(3) },
            SystemInstruction::Transfer { lamports: u64::MAX },
            SystemInstruction::AdvanceNonceAccount,
            SystemInstruction::WithdrawNonceAccount { lamports: 7 },
            SystemInstruction::InitializeNonceAccount { authority: id(4) },
            SystemInstruction::AuthorizeNonceAccount {
                new_authority: id(5),
            },
            SystemInstruction::Allocate { space: 1024 },
        ];
        for ix in cases {
            assert_eq!(SystemInstruction::decode(&ix.encode()), Ok(ix));
        }
        // Known vector: Transfer 10_000_000 = disc 2 + u64 LE.
        let bytes = [2, 0, 0, 0, 128, 150, 152, 0, 0, 0, 0, 0];
        assert_eq!(
            SystemInstruction::decode(&bytes),
            Ok(SystemInstruction::Transfer {
                lamports: 10_000_000
            })
        );
        assert_eq!(
            SystemInstruction::AdvanceNonceAccount.encode(),
            vec![4, 0, 0, 0]
        );
    }

    #[test]
    fn decode_rejects_short_trailing_and_unsupported() {
        assert_eq!(
            SystemInstruction::decode(&[]),
            Err(SystemError::InvalidInstructionData)
        );
        assert_eq!(
            SystemInstruction::decode(&[2, 0, 0]),
            Err(SystemError::InvalidInstructionData)
        );
        let mut trailing = SystemInstruction::Transfer { lamports: 1 }.encode();
        trailing.push(0);
        assert_eq!(
            SystemInstruction::decode(&trailing),
            Err(SystemError::InvalidInstructionData)
        );
        for disc in [3u32, 9, 10, 11, 12, 99] {
            assert_eq!(
                SystemInstruction::decode(&disc.to_le_bytes()),
                Err(SystemError::UnsupportedDiscriminant(disc))
            );
        }
    }

    #[test]
    fn rent_classic_values() {
        assert_eq!(rent_for(0), 890_880);
        assert_eq!(rent_for(80), 1_447_680);
        assert_eq!(rent_for(165), 2_039_280);
    }

    #[test]
    fn create_account_happy_and_atomic_failures() {
        let mut map = funded(&[(1, 10_000_000)]);
        let metas = [
            AccountMeta::writable_signer(id(1)),
            AccountMeta::writable_signer(id(2)),
        ];
        let ix = SystemInstruction::CreateAccount {
            lamports: rent_for(80),
            space: 80,
            owner: id(3),
        };
        apply(&mut map, &metas, &ix, &ctx()).unwrap();
        assert_eq!(map[&id(1)].lamports, 10_000_000 - rent_for(80));
        assert_eq!(map[&id(2)].owner, id(3));
        assert_eq!(map[&id(2)].data, vec![0; 80]);

        // Re-create, under-rent, missing signer, oversize: all atomic.
        let before = map.clone();
        assert_eq!(
            apply(&mut map, &metas, &ix, &ctx()),
            Err(SystemError::AccountAlreadyInUse(id(2)))
        );
        let poor = SystemInstruction::CreateAccount {
            lamports: 1,
            space: 80,
            owner: id(3),
        };
        let metas3 = [
            AccountMeta::writable_signer(id(1)),
            AccountMeta::writable_signer(id(4)),
        ];
        assert!(matches!(
            apply(&mut map, &metas3, &poor, &ctx()),
            Err(SystemError::InsufficientFundsForRent { .. })
        ));
        let nosign = [
            AccountMeta::writable(id(1)),
            AccountMeta::writable_signer(id(4)),
        ];
        assert_eq!(
            apply(&mut map, &nosign, &ix, &ctx()),
            Err(SystemError::MissingSigner(id(1)))
        );
        let big = SystemInstruction::CreateAccount {
            lamports: u64::MAX,
            space: MAX_PERMITTED_DATA_LENGTH + 1,
            owner: id(3),
        };
        assert_eq!(
            apply(&mut map, &metas3, &big, &ctx()),
            Err(SystemError::InvalidSpace(MAX_PERMITTED_DATA_LENGTH + 1))
        );
        assert_eq!(map, before, "no partial mutation on any error");
    }

    #[test]
    fn transfer_rules() {
        let mut map = funded(&[(1, 1000)]);
        let metas = [
            AccountMeta::writable_signer(id(1)),
            AccountMeta::writable(id(2)),
        ];
        apply(
            &mut map,
            &metas,
            &SystemInstruction::Transfer { lamports: 400 },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(1)].lamports, 600);
        assert_eq!(map[&id(2)].lamports, 400);
        // Zero + self allowed.
        apply(
            &mut map,
            &metas,
            &SystemInstruction::Transfer { lamports: 0 },
            &ctx(),
        )
        .unwrap();
        let self_metas = [
            AccountMeta::writable_signer(id(1)),
            AccountMeta::writable(id(1)),
        ];
        apply(
            &mut map,
            &self_metas,
            &SystemInstruction::Transfer { lamports: 600 },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(1)].lamports, 600);
        // Insufficient / non-system owner / overflow: atomic.
        let before = map.clone();
        assert!(matches!(
            apply(
                &mut map,
                &metas,
                &SystemInstruction::Transfer { lamports: 601 },
                &ctx()
            ),
            Err(SystemError::InsufficientFunds { .. })
        ));
        map.get_mut(&id(1)).unwrap().owner = id(9);
        assert!(matches!(
            apply(
                &mut map,
                &metas,
                &SystemInstruction::Transfer { lamports: 1 },
                &ctx()
            ),
            Err(SystemError::InvalidOwner { .. })
        ));
        map.get_mut(&id(1)).unwrap().owner = SYSTEM_PROGRAM_ID;
        map.insert(id(2), Account::system(u64::MAX));
        assert_eq!(
            apply(
                &mut map,
                &metas,
                &SystemInstruction::Transfer { lamports: 1 },
                &ctx()
            ),
            Err(SystemError::Overflow)
        );
        map.insert(id(2), Account::system(400));
        assert_eq!(map, before);
    }

    #[test]
    fn assign_and_allocate_rules() {
        let mut map = funded(&[(1, 1000)]);
        // Allocate then assign (zeroed data).
        apply(
            &mut map,
            &[AccountMeta::writable_signer(id(1))],
            &SystemInstruction::Allocate { space: 16 },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(1)].data.len(), 16);
        let before = map.clone();
        assert_eq!(
            apply(
                &mut map,
                &[AccountMeta::writable_signer(id(1))],
                &SystemInstruction::Allocate { space: 16 },
                &ctx()
            ),
            Err(SystemError::AccountAlreadyInUse(id(1)))
        );
        assert_eq!(map, before);
        apply(
            &mut map,
            &[AccountMeta::writable_signer(id(1))],
            &SystemInstruction::Assign { owner: id(7) },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(1)].owner, id(7));
        // Same-owner assign still requires signer/writable;
        // with them it is a no-op. Changing back from a non-system
        // owner is rejected.
        assert_eq!(
            apply(
                &mut map,
                &[AccountMeta::readonly(id(1))],
                &SystemInstruction::Assign { owner: id(7) },
                &ctx(),
            ),
            Err(SystemError::MissingSigner(id(1)))
        );
        apply(
            &mut map,
            &[AccountMeta::writable_signer(id(1))],
            &SystemInstruction::Assign { owner: id(7) },
            &ctx(),
        )
        .unwrap();
        assert!(matches!(
            apply(
                &mut map,
                &[AccountMeta::writable_signer(id(1))],
                &SystemInstruction::Assign {
                    owner: SYSTEM_PROGRAM_ID
                },
                &ctx()
            ),
            Err(SystemError::InvalidOwner { .. })
        ));
        // Non-zeroed data blocks assign.
        let mut map2 = funded(&[(1, 1000)]);
        map2.get_mut(&id(1)).unwrap().data = vec![1, 0];
        assert_eq!(
            apply(
                &mut map2,
                &[AccountMeta::writable_signer(id(1))],
                &SystemInstruction::Assign { owner: id(7) },
                &ctx()
            ),
            Err(SystemError::DataNotZeroed(id(1)))
        );
    }

    #[test]
    fn nonce_lifecycle() {
        let mut map = funded(&[]);
        let mut acct = Account::system(rent_for(80) + 5000);
        acct.data = vec![0; NONCE_STATE_SIZE];
        map.insert(id(1), acct);
        // Initialize (no signer needed).
        let metas = [AccountMeta::writable(id(1)), sysvar(), sysvar_rent()];
        apply(
            &mut map,
            &metas,
            &SystemInstruction::InitializeNonceAccount { authority: id(2) },
            &ctx(),
        )
        .unwrap();
        let state = parse_nonce_state(&id(1), &map[&id(1)].data).unwrap();
        assert!(state.initialized && state.version == 1);
        assert_eq!(state.authority, id(2));
        assert_eq!(state.durable_nonce, [9; 32]);
        // Double-initialize rejected, atomically.
        let before = map.clone();
        assert_eq!(
            apply(
                &mut map,
                &metas,
                &SystemInstruction::InitializeNonceAccount { authority: id(3) },
                &ctx()
            ),
            Err(SystemError::InvalidNonceState(id(1)))
        );
        assert_eq!(map, before);
        // Advance with wrong authority, then right authority.
        let adv = |auth: u8| {
            [
                AccountMeta::writable(id(1)),
                sysvar(),
                AccountMeta::readonly_signer(id(auth)),
            ]
        };
        let ctx2 = SystemContext {
            next_durable_nonce: [10; 32],
            ..ctx()
        };
        assert!(matches!(
            apply(
                &mut map,
                &adv(3),
                &SystemInstruction::AdvanceNonceAccount,
                &ctx2
            ),
            Err(SystemError::NonceAuthorityMismatch { .. })
        ));
        apply(
            &mut map,
            &adv(2),
            &SystemInstruction::AdvanceNonceAccount,
            &ctx2,
        )
        .unwrap();
        assert_eq!(
            parse_nonce_state(&id(1), &map[&id(1)].data)
                .unwrap()
                .durable_nonce,
            [10; 32]
        );
        // Advancing to the same value rejected.
        assert_eq!(
            apply(
                &mut map,
                &adv(2),
                &SystemInstruction::AdvanceNonceAccount,
                &ctx2
            ),
            Err(SystemError::NonceUnchanged)
        );
        // Authorize rotates authority; old authority then fails.
        apply(
            &mut map,
            &[
                AccountMeta::writable(id(1)),
                AccountMeta::readonly_signer(id(2)),
            ],
            &SystemInstruction::AuthorizeNonceAccount {
                new_authority: id(3),
            },
            &ctx(),
        )
        .unwrap();
        assert_eq!(
            parse_nonce_state(&id(1), &map[&id(1)].data)
                .unwrap()
                .authority,
            id(3)
        );
        // Withdraw leaving rent-exempt remainder, then drain to zero.
        let wd = [
            AccountMeta::writable(id(1)),
            AccountMeta::writable(id(4)),
            sysvar(),
            sysvar_rent(),
            AccountMeta::readonly_signer(id(3)),
        ];
        apply(
            &mut map,
            &wd,
            &SystemInstruction::WithdrawNonceAccount { lamports: 5000 },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(4)].lamports, 5000);
        let before = map.clone();
        assert!(matches!(
            apply(
                &mut map,
                &wd,
                &SystemInstruction::WithdrawNonceAccount { lamports: 1 },
                &ctx()
            ),
            Err(SystemError::InsufficientFundsForRent { .. })
        ));
        assert_eq!(map, before, "withdraw failure is atomic");
        apply(
            &mut map,
            &wd,
            &SystemInstruction::WithdrawNonceAccount {
                lamports: rent_for(80),
            },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(1)].lamports, 0);
    }

    #[test]
    fn nonce_rejects_uninitialized_and_short_data() {
        let mut map = funded(&[]);
        map.insert(id(1), nonce_account(2, rent_for(80)));
        map.get_mut(&id(1)).unwrap().data[4..8].copy_from_slice(&0u32.to_le_bytes());
        let adv = [
            AccountMeta::writable(id(1)),
            sysvar(),
            AccountMeta::readonly_signer(id(2)),
        ];
        assert_eq!(
            apply(
                &mut map,
                &adv,
                &SystemInstruction::AdvanceNonceAccount,
                &ctx()
            ),
            Err(SystemError::InvalidNonceState(id(1)))
        );
        map.get_mut(&id(1)).unwrap().data.truncate(40);
        assert_eq!(
            apply(
                &mut map,
                &adv,
                &SystemInstruction::AdvanceNonceAccount,
                &ctx()
            ),
            Err(SystemError::InvalidNonceState(id(1)))
        );
    }

    #[test]
    fn transition_is_pure_and_apply_data_decodes() {
        let map = funded(&[(1, 1000)]);
        let metas = [
            AccountMeta::writable_signer(id(1)),
            AccountMeta::writable(id(2)),
        ];
        let next = transition(
            &map,
            &metas,
            &SystemInstruction::Transfer { lamports: 10 },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(1)].lamports, 1000, "input untouched");
        assert_eq!(next[&id(2)].lamports, 10);
        let mut map2 = map.clone();
        let ix = apply_data(
            &mut map2,
            &metas,
            &[2, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0],
            &ctx(),
        )
        .unwrap();
        assert_eq!(ix, SystemInstruction::Transfer { lamports: 10 });
        assert_eq!(map2, next);
        // Not-enough-accounts is deterministic.
        assert_eq!(
            apply(
                &mut map2,
                &metas[..1],
                &SystemInstruction::Transfer { lamports: 1 },
                &ctx()
            ),
            Err(SystemError::NotEnoughAccounts { needed: 2, got: 1 })
        );
    }

    #[test]
    fn c4_18_self_withdraw_full_clears_nonce_partial_keeps_it() {
        let balance = rent_for(80) + 5000;
        let mut map = funded(&[]);
        map.insert(id(1), nonce_account(2, balance));
        let wd_self = [
            AccountMeta::writable(id(1)),
            AccountMeta::writable(id(1)),
            sysvar(),
            sysvar_rent(),
            AccountMeta::readonly_signer(id(2)),
        ];
        // Partial self-withdraw: lamports unchanged, still initialized.
        apply(
            &mut map,
            &wd_self,
            &SystemInstruction::WithdrawNonceAccount { lamports: 5000 },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(1)].lamports, balance);
        assert!(
            parse_nonce_state(&id(1), &map[&id(1)].data)
                .unwrap()
                .initialized
        );
        // Full self-withdraw: lamports net unchanged, nonce cleared
        // (not initialized/reusable), same as full non-self withdraw.
        apply(
            &mut map,
            &wd_self,
            &SystemInstruction::WithdrawNonceAccount { lamports: balance },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(1)].lamports, balance);
        let state = parse_nonce_state(&id(1), &map[&id(1)].data).unwrap();
        assert!(!state.initialized);
        assert_eq!(state.version, 1);
        // Unauthorized full self-withdraw is rejected, state intact.
        let mut map = funded(&[]);
        map.insert(id(1), nonce_account(2, balance));
        let before = map.clone();
        let wd_bad = [
            AccountMeta::writable(id(1)),
            AccountMeta::writable(id(1)),
            sysvar(),
            sysvar_rent(),
            AccountMeta::readonly_signer(id(9)),
        ];
        assert!(
            apply(
                &mut map,
                &wd_bad,
                &SystemInstruction::WithdrawNonceAccount { lamports: balance },
                &ctx(),
            )
            .is_err()
        );
        assert_eq!(map, before);
    }

    #[test]
    fn c4_18_absent_account_is_empty_system_account() {
        let mut map = funded(&[(1, 10_000_000)]);
        // Assign absent -> materializes under new owner; assign to
        // system owner is a no-op materializing nothing.
        apply(
            &mut map,
            &[AccountMeta::writable_signer(id(5))],
            &SystemInstruction::Assign { owner: id(3) },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(5)].owner, id(3));
        assert_eq!(map[&id(5)].lamports, 0);
        apply(
            &mut map,
            &[AccountMeta::writable_signer(id(6))],
            &SystemInstruction::Assign {
                owner: SYSTEM_PROGRAM_ID,
            },
            &ctx(),
        )
        .unwrap();
        assert!(!map.contains_key(&id(6)));
        // Transfer from absent: positive = insufficient (have 0),
        // zero = ok and materializes neither side.
        assert_eq!(
            apply(
                &mut map,
                &[
                    AccountMeta::writable_signer(id(7)),
                    AccountMeta::writable(id(8)),
                ],
                &SystemInstruction::Transfer { lamports: 1 },
                &ctx(),
            ),
            Err(SystemError::InsufficientFunds {
                account: id(7),
                have: 0,
                need: 1
            })
        );
        apply(
            &mut map,
            &[
                AccountMeta::writable_signer(id(7)),
                AccountMeta::writable(id(8)),
            ],
            &SystemInstruction::Transfer { lamports: 0 },
            &ctx(),
        )
        .unwrap();
        assert!(!map.contains_key(&id(7)) && !map.contains_key(&id(8)));
        // Self-transfer absent zero ok, positive insufficient.
        apply(
            &mut map,
            &[
                AccountMeta::writable_signer(id(7)),
                AccountMeta::writable(id(7)),
            ],
            &SystemInstruction::Transfer { lamports: 0 },
            &ctx(),
        )
        .unwrap();
        assert!(!map.contains_key(&id(7)));
        // Allocate zero absent materializes nothing; allocate
        // non-zero then assign-away sequence works on the entry.
        apply(
            &mut map,
            &[AccountMeta::writable_signer(id(7))],
            &SystemInstruction::Allocate { space: 0 },
            &ctx(),
        )
        .unwrap();
        assert!(!map.contains_key(&id(7)));
        apply(
            &mut map,
            &[AccountMeta::writable_signer(id(7))],
            &SystemInstruction::Allocate { space: 80 },
            &ctx(),
        )
        .unwrap();
        assert_eq!(map[&id(7)].data.len(), 80);
        // Nonce instructions on absent: invalid nonce state, and
        // the failed apply materializes nothing.
        assert_eq!(
            apply(
                &mut map,
                &[AccountMeta::writable(id(9)), sysvar(), sysvar_rent(),],
                &SystemInstruction::InitializeNonceAccount { authority: id(2) },
                &ctx(),
            ),
            Err(SystemError::InvalidNonceState(id(9)))
        );
        assert!(!map.contains_key(&id(9)));
        // CreateAccount with absent funder: insufficient, not
        // not-found; nothing materialized.
        assert!(matches!(
            apply(
                &mut map,
                &[
                    AccountMeta::writable_signer(id(9)),
                    AccountMeta::writable_signer(id(10)),
                ],
                &SystemInstruction::CreateAccount {
                    lamports: rent_for(0),
                    space: 0,
                    owner: id(3),
                },
                &ctx(),
            ),
            Err(SystemError::InsufficientFunds { have: 0, .. })
        ));
        assert!(!map.contains_key(&id(9)) && !map.contains_key(&id(10)));
    }
}
