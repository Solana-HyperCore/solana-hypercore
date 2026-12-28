//! Address Lookup Table (ALT) program: real account parsing and
//! state transitions, wired into `pipeline` and block replay.
//!
//! # In simple words
//!
//! A v0 transaction names a table account and 1-byte indices instead
//! of full addresses. Example: the table account holds
//! `[alice, bob]`; index 1 means bob. This module reads that table
//! account exactly as it is stored on chain (56-byte metadata, then
//! 32 bytes per address), decides which addresses are usable in a
//! given slot, and executes the five ALT instructions
//! (create / freeze / extend / deactivate / close) against an
//! account map. Before this module, lookup contents could only be
//! operator-declared lists and ALT instructions were unsupported.
//!
//! # Exact rules modelled
//!
//! - Account layout: state discriminant `u32` LE at 0 (`1` = lookup
//!   table; `0` uninitialized is an error here, anything else too),
//!   `deactivation_slot` u64 LE at 4 (`u64::MAX` = active),
//!   `last_extended_slot` u64 LE at 12,
//!   `last_extended_slot_start_index` u8 at 20, authority option tag
//!   u8 at 21 (`0` frozen / `1` present, key at 22), zero padding
//!   through byte 56, then at most 256 addresses. Length must be
//!   exactly `56 + 32*N`; non-zero reserved bytes are rejected
//!   (strict subset, same rule as the fetched-account decoder in
//!   `shc-oracle::devnet_accounts`).
//! - Usability in slot `s`: a table whose deactivation slot is set
//!   stays usable while that slot is `s` itself or is still in the
//!   SlotHashes set; once it leaves SlotHashes the table is
//!   deactivated and resolves nothing. Addresses extended in slot
//!   `s` are not usable in `s`: when `s <= last_extended_slot` only
//!   indices below `last_extended_slot_start_index` resolve;
//!   when `s > last_extended_slot` every stored address resolves.
//!   Without the SlotHashes set, a deactivating table's usability
//!   is *unknown* and is reported as such, never guessed.
//! - Create: table must be the PDA of seeds
//!   `[authority, recent_slot LE, bump]` under the ALT program
//!   (canonical derivation via [`crate::sbpf::create_program_address`],
//!   read-only use; that module is not edited here), `recent_slot`
//!   must be in SlotHashes, payer signs and funds rent exemption
//!   for 56 bytes (pre-funded lamports count), and an already
//!   ALT-owned, well-formed table account with the presented
//!   authority succeeds idempotently (the
//!   `relax_authority_signer_check_for_lookup_table_creation`
//!   behaviour the strict account-shape model already assumes:
//!   authority need not sign create; a closed/frozen/malformed
//!   ALT-owned account is refused, never a fake create). The
//!   recent slot must be a past slot, extend/deactivate refuse a
//!   slot before the last extension (no rewinding visibility),
//!   and a deactivation slot in the future is still cooling
//!   down, never closable. New metadata is
//!   deactivation `u64::MAX`, last-extended 0, start index 0,
//!   authority present.
//! - Freeze: ALT-owned, authority present, matching, and signing,
//!   table active and non-empty; authority becomes absent forever.
//! - Extend: ALT-owned, authority present/matching/signing, table
//!   active, at least one new address, total at most 256. The
//!   first extension in a slot records the old length as the start
//!   index; further extensions in the same slot keep it. Rent for
//!   the grown account is topped up by the optional payer (required
//!   exactly when more lamports are needed).
//! - Deactivate: authority present/matching/signing, table active;
//!   deactivation slot becomes the current slot.
//! - Close: authority present/matching/signing, recipient writable
//!   and distinct from the table, and the table fully deactivated
//!   (deactivation slot neither the current slot nor in
//!   SlotHashes). All lamports move to the recipient; table data
//!   and lamports become zero (owner stays the ALT program until
//!   the caller's zero-lamport purge).
//!
//! Instruction data and positional account shape are validated by
//! the existing strict model
//! ([`crate::native_programs::validate_lookup_table_accounts_strict`]):
//! exact account counts, signer/writable flags, pinned system
//! program, Extend funding pair together-or-neither, Close
//! table/recipient distinctness, no duplicate addresses inside one
//! extension. That strictness is a subset of canonical acceptance:
//! extra accounts canonical processing would ignore are refused
//! here, and a failure is not a canonical verdict.
//!
//! # Compute units
//!
//! ALT instructions are charged the same 200,000-CU allocation
//! bound as covered Memo / Ed25519 / loader-`Write` (not a
//! consumption claim). A transaction whose enforced CU limit is
//! below the bound is outside the covered subset rather than
//! executed under approximated metering.
//!
//! # Honest limits
//!
//! Slot context is caller-supplied ([`AltContext`]): this module
//! does not fetch Clock/SlotHashes sysvars, and create/close
//! refuse to run without the SlotHashes set. Rent parameters are
//! caller-supplied; invalid (zero-component) parameters, or
//! parameters whose minimum-balance computation overflows, fail
//! create/extend with [`AltError::InvalidRentParams`] rather
//! than making rent funding vacuous (an idempotent create over
//! an existing table consults no rent and is unaffected, exactly
//! as canonical processing returns before the rent check). No
//! `executable` flag exists in the account model. CPI invocation
//! of the ALT program from sBPF is not modelled here; only
//! top-level instructions execute.

use std::fmt;

use crate::native_programs::{
    ADDRESS_LOOKUP_TABLE_PROGRAM_ID, AddressLookupTableInstruction, LookupTableStrictModel,
    NativeAccountMeta, validate_lookup_table_accounts_strict,
};
use crate::system_program::{Account, AccountMap, AccountMeta, RentParams, SYSTEM_PROGRAM_ID};

/// The Address Lookup Table program id.
pub const ALT_PROGRAM_ID: [u8; 32] = ADDRESS_LOOKUP_TABLE_PROGRAM_ID;
/// Serialized lookup-table metadata size; addresses follow at this
/// offset, 32 bytes each.
pub const ALT_META_SIZE: usize = 56;
/// Most addresses one lookup table can hold (u8 index space).
pub const ALT_MAX_ADDRESSES: usize = 256;
/// Largest valid lookup-table account data.
pub const ALT_MAX_DATA_BYTES: usize = ALT_META_SIZE + ALT_MAX_ADDRESSES * 32;
/// Allocation bound charged per covered ALT instruction (see
/// module docs; not a consumption claim).
pub const ALT_COVERED_COMPUTE_UNIT_ALLOCATION: u64 = 200_000;

/// Slot context ALT rules are judged against. `slot_hashes` is the
/// set of slots present in the SlotHashes sysvar (most recent 512
/// slots, excluding the current slot); `None` means unknown, in
/// which case create/close and deactivating-table usability are
/// refused as unknown rather than guessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltContext {
    pub slot: u64,
    pub slot_hashes: Option<Vec<u64>>,
}

impl AltContext {
    pub fn new(slot: u64) -> Self {
        AltContext {
            slot,
            slot_hashes: None,
        }
    }

    pub fn with_slot_hashes(slot: u64, slot_hashes: Vec<u64>) -> Self {
        AltContext {
            slot,
            slot_hashes: Some(slot_hashes),
        }
    }

    fn slot_hashes_contains(&self, slot: u64) -> Option<bool> {
        self.slot_hashes
            .as_ref()
            .map(|hashes| hashes.contains(&slot))
    }
}

/// A decoded lookup-table account. `addresses` is in stored index
/// order; duplicates are preserved exactly as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltAccount {
    pub deactivation_slot: u64,
    pub last_extended_slot: u64,
    pub last_extended_slot_start_index: u8,
    /// `None` means frozen (no authority).
    pub authority: Option<[u8; 32]>,
    pub addresses: Vec<[u8; 32]>,
}

/// Lifecycle status of a table in a slot context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AltStatus {
    /// No deactivation slot set.
    Activated,
    /// Deactivation requested; still usable (cooldown running).
    Deactivating,
    /// Deactivation slot left SlotHashes; resolves nothing, may close.
    Deactivated,
    /// Deactivation slot set but SlotHashes unknown: usability
    /// cannot be decided honestly.
    UnknownDeactivation,
}

impl AltAccount {
    /// Structural validity of a (possibly hand-constructed)
    /// table value: at most [`ALT_MAX_ADDRESSES`] addresses and a
    /// last-extended start index within the stored addresses.
    /// [`parse_alt_account`] already guarantees both; resolution
    /// re-checks so a forged value cannot resolve addresses no
    /// stored account could hold.
    pub fn validate(&self) -> Result<(), AltError> {
        if self.addresses.len() > ALT_MAX_ADDRESSES {
            return Err(AltError::MalformedAccount(format!(
                "table holds {} addresses, over the {ALT_MAX_ADDRESSES} maximum",
                self.addresses.len()
            )));
        }
        if usize::from(self.last_extended_slot_start_index) > self.addresses.len() {
            return Err(AltError::MalformedAccount(format!(
                "last_extended_slot_start_index {} is past the {} stored addresses",
                self.last_extended_slot_start_index,
                self.addresses.len()
            )));
        }
        Ok(())
    }

    pub fn status(&self, ctx: &AltContext) -> AltStatus {
        if self.deactivation_slot == u64::MAX {
            AltStatus::Activated
        } else if self.deactivation_slot >= ctx.slot {
            // At (or, in a slot-regressed context, before) the
            // deactivation slot the cooldown has not finished:
            // the table still resolves and must not close. A
            // future deactivation slot is absent from SlotHashes
            // by construction, so judging it by set membership
            // would wrongly report fully deactivated/closable.
            AltStatus::Deactivating
        } else {
            match ctx.slot_hashes_contains(self.deactivation_slot) {
                Some(true) => AltStatus::Deactivating,
                Some(false) => AltStatus::Deactivated,
                None => AltStatus::UnknownDeactivation,
            }
        }
    }

    /// Addresses usable for v0 resolution in `ctx.slot`, exactly:
    /// deactivated (or unknown-deactivation) tables resolve
    /// nothing and error; addresses extended in or after the
    /// current slot are visible only below the start index.
    pub fn usable_addresses(&self, ctx: &AltContext) -> Result<&[[u8; 32]], AltError> {
        self.validate()?;
        match self.status(ctx) {
            AltStatus::Activated | AltStatus::Deactivating => {}
            AltStatus::Deactivated => {
                return Err(AltError::TableDeactivated {
                    deactivation_slot: self.deactivation_slot,
                });
            }
            AltStatus::UnknownDeactivation => {
                return Err(AltError::SlotHashesUnknown {
                    what: "deactivating lookup table usability",
                });
            }
        }
        let visible = if ctx.slot > self.last_extended_slot {
            self.addresses.len()
        } else {
            usize::from(self.last_extended_slot_start_index).min(self.addresses.len())
        };
        Ok(&self.addresses[..visible])
    }

    /// Canonical serialized form (56-byte metadata + addresses).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ALT_META_SIZE + self.addresses.len() * 32);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&self.deactivation_slot.to_le_bytes());
        out.extend_from_slice(&self.last_extended_slot.to_le_bytes());
        out.push(self.last_extended_slot_start_index);
        match self.authority {
            Some(authority) => {
                out.push(1);
                out.extend_from_slice(&authority);
            }
            None => out.resize(22, 0),
        }
        out.resize(ALT_META_SIZE, 0);
        for address in &self.addresses {
            out.extend_from_slice(address);
        }
        out
    }
}

/// Why an ALT account parse or instruction failed. Every variant
/// is an execution failure (fee charged by the caller) or a
/// resolution refusal; none is silently repaired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AltError {
    /// Account data is not a strict lookup-table account.
    MalformedAccount(String),
    /// Instruction data / account shape failed the strict model.
    MalformedInstruction(String),
    /// Table account absent from state.
    TableNotFound,
    /// Table account owned by another program.
    InvalidOwner { owner: [u8; 32] },
    /// Authority absent (frozen) where one is required.
    Frozen,
    /// Presented authority does not match the stored authority.
    IncorrectAuthority,
    /// Table already deactivating/deactivated for this instruction.
    AlreadyDeactivated { deactivation_slot: u64 },
    /// Table fully deactivated; resolves nothing.
    TableDeactivated { deactivation_slot: u64 },
    /// Close attempted before the cooldown finished.
    NotFullyDeactivated { deactivation_slot: u64 },
    /// Freeze attempted on an empty table.
    EmptyTableFreeze,
    /// Extension would exceed 256 addresses.
    TableFull { current: usize, adding: usize },
    /// Create: recent slot not in SlotHashes.
    RecentSlotNotInSlotHashes { recent_slot: u64 },
    /// Create: table address is not the derived PDA.
    TableAddressMismatch,
    /// Create: table account already allocated / not system-owned.
    AccountAlreadyInitialized,
    /// SlotHashes set required but not supplied.
    SlotHashesUnknown { what: &'static str },
    /// Extend needs rent top-up but no payer account was presented.
    MissingPayer { required_lamports: u64 },
    /// Payer cannot fund the required lamports.
    InsufficientPayerFunds { have: u64, need: u64 },
    /// Payer is not system-owned (system transfer source rule).
    PayerNotSystemOwned,
    /// Extend/deactivate judged at a slot before the table's
    /// last extension: writing the earlier slot would rewind
    /// `last_extended_slot` and make addresses extended in a
    /// later slot usable before they were extended.
    SlotRegression {
        current_slot: u64,
        last_extended_slot: u64,
    },
    /// Lamport arithmetic overflowed.
    Overflow,
    /// Caller rent parameters are invalid (a zero component) or
    /// their minimum-balance computation overflows, so no exact
    /// rent-exempt funding amount exists.
    InvalidRentParams,
    /// A v0 lookup index names no usable address: it is at or past
    /// the usable slice (stored addresses hidden by the same-slot
    /// extension rule count as unusable, exactly as canonical
    /// resolution rejects them).
    LookupIndexOutOfRange { index: u8, usable: usize },
}

impl fmt::Display for AltError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AltError::MalformedAccount(detail) => {
                write!(f, "malformed lookup table account: {detail}")
            }
            AltError::MalformedInstruction(detail) => {
                write!(f, "malformed lookup table instruction: {detail}")
            }
            AltError::TableNotFound => write!(f, "lookup table account not found"),
            AltError::InvalidOwner { owner } => write!(
                f,
                "lookup table account owned by {}, not the address lookup table program",
                crate::hash::to_hex(owner)
            ),
            AltError::Frozen => write!(f, "lookup table is frozen (no authority)"),
            AltError::IncorrectAuthority => write!(f, "incorrect lookup table authority"),
            AltError::AlreadyDeactivated { deactivation_slot } => write!(
                f,
                "lookup table already deactivated at slot {deactivation_slot}"
            ),
            AltError::TableDeactivated { deactivation_slot } => write!(
                f,
                "lookup table deactivated at slot {deactivation_slot} resolves nothing"
            ),
            AltError::NotFullyDeactivated { deactivation_slot } => write!(
                f,
                "lookup table deactivated at slot {deactivation_slot} is still in \
                 cooldown and cannot close yet"
            ),
            AltError::EmptyTableFreeze => write!(f, "empty lookup tables cannot be frozen"),
            AltError::TableFull { current, adding } => write!(
                f,
                "lookup table has {current} addresses; adding {adding} exceeds \
                 the {ALT_MAX_ADDRESSES} maximum"
            ),
            AltError::RecentSlotNotInSlotHashes { recent_slot } => {
                write!(f, "recent slot {recent_slot} is not in the slot hashes")
            }
            AltError::TableAddressMismatch => {
                write!(f, "table address does not match the derived PDA")
            }
            AltError::AccountAlreadyInitialized => {
                write!(f, "lookup table account is already allocated")
            }
            AltError::SlotHashesUnknown { what } => {
                write!(f, "slot hashes unknown; cannot decide {what}")
            }
            AltError::MissingPayer { required_lamports } => write!(
                f,
                "extend requires {required_lamports} more lamports for rent \
                 but no payer account was presented"
            ),
            AltError::InsufficientPayerFunds { have, need } => write!(
                f,
                "payer holds {have} lamports, needs {need} for lookup table rent"
            ),
            AltError::PayerNotSystemOwned => {
                write!(f, "payer account is not system-owned")
            }
            AltError::SlotRegression {
                current_slot,
                last_extended_slot,
            } => write!(
                f,
                "current slot {current_slot} is before the lookup table's \
                 last extended slot {last_extended_slot}; refusing to rewind it"
            ),
            AltError::Overflow => write!(f, "lamport arithmetic overflow"),
            AltError::InvalidRentParams => write!(
                f,
                "caller rent parameters are invalid or overflow the \
                 rent-exempt minimum computation"
            ),
            AltError::LookupIndexOutOfRange { index, usable } => write!(
                f,
                "lookup index {index} is out of range: {usable} usable \
                 addresses in this slot"
            ),
        }
    }
}

impl std::error::Error for AltError {}

/// Parse lookup-table account data strictly (layout in module
/// docs). Ownership is the caller's check; this judges bytes.
pub fn parse_alt_account(data: &[u8]) -> Result<AltAccount, AltError> {
    let malformed = |detail: String| AltError::MalformedAccount(detail);
    if data.len() < ALT_META_SIZE {
        return Err(malformed(format!(
            "data is {} bytes, under the {ALT_META_SIZE}-byte metadata size",
            data.len()
        )));
    }
    if data.len() > ALT_MAX_DATA_BYTES {
        return Err(malformed(format!(
            "data is {} bytes, over the maximum {ALT_MAX_DATA_BYTES}",
            data.len()
        )));
    }
    let address_bytes = data.len() - ALT_META_SIZE;
    if !address_bytes.is_multiple_of(32) {
        return Err(malformed(format!(
            "data length {} is not {ALT_META_SIZE} + 32*N",
            data.len()
        )));
    }
    let discriminant = u32::from_le_bytes(data[0..4].try_into().expect("4 bytes"));
    match discriminant {
        1 => {}
        0 => {
            return Err(malformed(
                "state is uninitialized (discriminant 0)".to_string(),
            ));
        }
        other => {
            return Err(malformed(format!(
                "state discriminant is {other}, expected 1"
            )));
        }
    }
    let deactivation_slot = u64::from_le_bytes(data[4..12].try_into().expect("8 bytes"));
    let last_extended_slot = u64::from_le_bytes(data[12..20].try_into().expect("8 bytes"));
    let last_extended_slot_start_index = data[20];
    let authority = match data[21] {
        0 => {
            if data[22..ALT_META_SIZE].iter().any(|&b| b != 0) {
                return Err(malformed(
                    "authority absent but reserved metadata bytes 22..56 are not zero".to_string(),
                ));
            }
            None
        }
        1 => {
            if data[54..ALT_META_SIZE].iter().any(|&b| b != 0) {
                return Err(malformed(
                    "metadata padding bytes 54..56 are not zero".to_string(),
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&data[22..54]);
            Some(key)
        }
        other => {
            return Err(malformed(format!(
                "authority option tag is {other}, expected 0 or 1"
            )));
        }
    };
    let address_count = address_bytes / 32;
    if usize::from(last_extended_slot_start_index) > address_count {
        return Err(malformed(format!(
            "last_extended_slot_start_index {last_extended_slot_start_index} is past \
             the {address_count} stored addresses"
        )));
    }
    let mut addresses = Vec::with_capacity(address_count);
    for index in 0..address_count {
        let offset = ALT_META_SIZE + index * 32;
        let mut key = [0u8; 32];
        key.copy_from_slice(&data[offset..offset + 32]);
        addresses.push(key);
    }
    Ok(AltAccount {
        deactivation_slot,
        last_extended_slot,
        last_extended_slot_start_index,
        authority,
        addresses,
    })
}

/// Usable contents of one account for v0 resolution: `Ok(None)`
/// when the account is not ALT-owned (not a table at all),
/// `Ok(Some(addresses))` with exactly the usable slice, and an
/// error when an ALT-owned account is malformed, deactivated, or
/// of unknown usability — never a silent empty table.
pub fn usable_contents_from_account(
    owner: &[u8; 32],
    data: &[u8],
    ctx: &AltContext,
) -> Result<Option<Vec<[u8; 32]>>, AltError> {
    if *owner != ALT_PROGRAM_ID {
        return Ok(None);
    }
    let table = parse_alt_account(data)?;
    Ok(Some(table.usable_addresses(ctx)?.to_vec()))
}

/// Derived table address for `(authority, recent_slot, bump)`.
pub fn derive_table_address(
    authority: &[u8; 32],
    recent_slot: u64,
    bump: u8,
) -> Result<[u8; 32], AltError> {
    crate::sbpf::create_program_address(
        &[authority, &recent_slot.to_le_bytes(), &[bump]],
        &ALT_PROGRAM_ID,
    )
    .map_err(|_| AltError::TableAddressMismatch)
}

/// Canonical table address and bump for `(authority, recent_slot)`.
pub fn find_table_address(
    authority: &[u8; 32],
    recent_slot: u64,
) -> Result<([u8; 32], u8), AltError> {
    crate::sbpf::find_program_address(&[authority, &recent_slot.to_le_bytes()], &ALT_PROGRAM_ID)
        .map_err(|_| AltError::TableAddressMismatch)
}

fn load_table(accounts: &AccountMap, table_id: &[u8; 32]) -> Result<AltAccount, AltError> {
    let account = accounts.get(table_id).ok_or(AltError::TableNotFound)?;
    if account.owner != ALT_PROGRAM_ID {
        return Err(AltError::InvalidOwner {
            owner: account.owner,
        });
    }
    parse_alt_account(&account.data)
}

fn check_authority(table: &AltAccount, presented: &[u8; 32]) -> Result<(), AltError> {
    match table.authority {
        None => Err(AltError::Frozen),
        Some(authority) if authority != *presented => Err(AltError::IncorrectAuthority),
        Some(_) => Ok(()),
    }
}

fn check_active(table: &AltAccount) -> Result<(), AltError> {
    if table.deactivation_slot != u64::MAX {
        return Err(AltError::AlreadyDeactivated {
            deactivation_slot: table.deactivation_slot,
        });
    }
    Ok(())
}

/// Check a presented payer can fund `amount` (system-owned,
/// sufficient, distinct from the table). Distinctness and
/// ownership are checked even when `amount` is zero (pre-funded
/// create / already rent-exempt extend): a presented payer that
/// is the table itself or a non-system account is not a valid
/// system-transfer source at any amount. An absent payer is the
/// empty system account. No mutation.
fn check_payer(
    accounts: &AccountMap,
    payer_id: &[u8; 32],
    table_id: &[u8; 32],
    amount: u64,
) -> Result<(), AltError> {
    if payer_id == table_id {
        return Err(AltError::MalformedInstruction(
            "payer must be distinct from the lookup table".to_string(),
        ));
    }
    let payer = accounts.get(payer_id);
    let have = payer.map_or(0, |account| account.lamports);
    if payer.is_some_and(|account| account.owner != SYSTEM_PROGRAM_ID) {
        return Err(AltError::PayerNotSystemOwned);
    }
    if have < amount {
        return Err(AltError::InsufficientPayerFunds { have, need: amount });
    }
    Ok(())
}

fn debit_payer(accounts: &mut AccountMap, payer_id: &[u8; 32], amount: u64) {
    if amount == 0 {
        return;
    }
    let payer = accounts
        .get_mut(payer_id)
        .expect("payer checked present and funded");
    payer.lamports -= amount;
}

/// Execute one ALT instruction against `accounts`. All checks run
/// before any mutation, so an error leaves the map unchanged.
/// `metas` are the resolved instruction accounts in order; data
/// and account shape go through the strict model first.
pub fn apply_alt_instruction(
    accounts: &mut AccountMap,
    metas: &[AccountMeta],
    data: &[u8],
    ctx: &AltContext,
    rent: RentParams,
) -> Result<AddressLookupTableInstruction, AltError> {
    let native_metas: Vec<NativeAccountMeta> = metas
        .iter()
        .map(|meta| NativeAccountMeta::new(meta.id, meta.is_signer, meta.is_writable))
        .collect();
    let model = validate_lookup_table_accounts_strict(data, &native_metas)
        .map_err(|error| AltError::MalformedInstruction(error.to_string()))?;
    let table_id = metas[0].id;
    match model {
        LookupTableStrictModel::Create {
            recent_slot,
            bump_seed,
        } => {
            let authority_id = metas[1].id;
            let payer_id = metas[2].id;
            // SlotHashes holds past slots only (it excludes the
            // current slot): a recent slot at/after the current
            // slot is invalid even if a caller-supplied set
            // wrongly lists it.
            if recent_slot >= ctx.slot {
                return Err(AltError::RecentSlotNotInSlotHashes { recent_slot });
            }
            match ctx.slot_hashes_contains(recent_slot) {
                Some(true) => {}
                Some(false) => {
                    return Err(AltError::RecentSlotNotInSlotHashes { recent_slot });
                }
                None => {
                    return Err(AltError::SlotHashesUnknown {
                        what: "create recent-slot check",
                    });
                }
            }
            if derive_table_address(&authority_id, recent_slot, bump_seed)? != table_id {
                return Err(AltError::TableAddressMismatch);
            }
            // Idempotent create over an ALT-owned account (see
            // module docs), after the recent-slot and PDA checks.
            // Strict subset: only a well-formed table whose stored
            // authority is the presented authority is an
            // idempotent success. A closed (empty), frozen, or
            // malformed ALT-owned account at this address must not
            // report a create that left no usable table behind.
            if let Some(account) = accounts.get(&table_id)
                && account.owner == ALT_PROGRAM_ID
            {
                return match parse_alt_account(&account.data) {
                    Ok(table) if table.authority == Some(authority_id) => {
                        Ok(AddressLookupTableInstruction::CreateLookupTable {
                            recent_slot,
                            bump_seed,
                        })
                    }
                    _ => Err(AltError::AccountAlreadyInitialized),
                };
            }
            let (existing_lamports, existing_nonce, existing_version) =
                match accounts.get(&table_id) {
                    Some(account) => {
                        if account.owner != SYSTEM_PROGRAM_ID || !account.data.is_empty() {
                            return Err(AltError::AccountAlreadyInitialized);
                        }
                        (account.lamports, account.nonce, account.version)
                    }
                    None => (0, 0, 0),
                };
            if rent.validate().is_err() {
                return Err(AltError::InvalidRentParams);
            }
            let required = rent
                .minimum_balance(ALT_META_SIZE as u64)
                .ok_or(AltError::InvalidRentParams)?
                .max(1)
                .saturating_sub(existing_lamports);
            check_payer(accounts, &payer_id, &table_id, required)?;
            debit_payer(accounts, &payer_id, required);
            let table = AltAccount {
                deactivation_slot: u64::MAX,
                last_extended_slot: 0,
                last_extended_slot_start_index: 0,
                authority: Some(authority_id),
                addresses: Vec::new(),
            };
            accounts.insert(
                table_id,
                Account {
                    lamports: existing_lamports + required,
                    owner: ALT_PROGRAM_ID,
                    data: table.encode(),
                    nonce: existing_nonce,
                    version: existing_version,
                },
            );
            Ok(AddressLookupTableInstruction::CreateLookupTable {
                recent_slot,
                bump_seed,
            })
        }
        LookupTableStrictModel::Extend { addresses } => {
            let authority_id = metas[1].id;
            let mut table = load_table(accounts, &table_id)?;
            check_authority(&table, &authority_id)?;
            check_active(&table)?;
            if ctx.slot < table.last_extended_slot {
                return Err(AltError::SlotRegression {
                    current_slot: ctx.slot,
                    last_extended_slot: table.last_extended_slot,
                });
            }
            if table.addresses.len() + addresses.len() > ALT_MAX_ADDRESSES {
                return Err(AltError::TableFull {
                    current: table.addresses.len(),
                    adding: addresses.len(),
                });
            }
            let new_len = ALT_META_SIZE + (table.addresses.len() + addresses.len()) * 32;
            let table_lamports = accounts
                .get(&table_id)
                .expect("table loaded above")
                .lamports;
            if rent.validate().is_err() {
                return Err(AltError::InvalidRentParams);
            }
            let required = rent
                .minimum_balance(new_len as u64)
                .ok_or(AltError::InvalidRentParams)?
                .max(1)
                .saturating_sub(table_lamports);
            // A presented payer is validated even when no top-up
            // is needed; an absent payer is only an error when
            // lamports are actually required.
            let payer_id = match metas.get(2) {
                Some(payer_meta) => {
                    check_payer(accounts, &payer_meta.id, &table_id, required)?;
                    Some(payer_meta.id)
                }
                None if required > 0 => {
                    return Err(AltError::MissingPayer {
                        required_lamports: required,
                    });
                }
                None => None,
            };
            if ctx.slot != table.last_extended_slot {
                table.last_extended_slot = ctx.slot;
                table.last_extended_slot_start_index =
                    u8::try_from(table.addresses.len()).map_err(|_| AltError::Overflow)?;
            }
            let added = addresses.len();
            table.addresses.extend(addresses);
            if let Some(payer_id) = payer_id {
                debit_payer(accounts, &payer_id, required);
            }
            let account = accounts.get_mut(&table_id).expect("table loaded above");
            account.lamports += required;
            account.data = table.encode();
            Ok(AddressLookupTableInstruction::ExtendLookupTable {
                new_address_count: added,
            })
        }
        LookupTableStrictModel::Unit { kind } => {
            let authority_id = metas[1].id;
            let mut table = load_table(accounts, &table_id)?;
            check_authority(&table, &authority_id)?;
            match kind {
                AddressLookupTableInstruction::FreezeLookupTable => {
                    check_active(&table)?;
                    if table.addresses.is_empty() {
                        return Err(AltError::EmptyTableFreeze);
                    }
                    table.authority = None;
                    accounts
                        .get_mut(&table_id)
                        .expect("table loaded above")
                        .data = table.encode();
                }
                AddressLookupTableInstruction::DeactivateLookupTable => {
                    check_active(&table)?;
                    if ctx.slot < table.last_extended_slot {
                        return Err(AltError::SlotRegression {
                            current_slot: ctx.slot,
                            last_extended_slot: table.last_extended_slot,
                        });
                    }
                    table.deactivation_slot = ctx.slot;
                    accounts
                        .get_mut(&table_id)
                        .expect("table loaded above")
                        .data = table.encode();
                }
                AddressLookupTableInstruction::CloseLookupTable => {
                    match table.status(ctx) {
                        AltStatus::Deactivated => {}
                        AltStatus::UnknownDeactivation => {
                            return Err(AltError::SlotHashesUnknown {
                                what: "close cooldown check",
                            });
                        }
                        AltStatus::Activated | AltStatus::Deactivating => {
                            return Err(AltError::NotFullyDeactivated {
                                deactivation_slot: table.deactivation_slot,
                            });
                        }
                    }
                    let recipient_id = metas[2].id;
                    let withdrawn = accounts
                        .get(&table_id)
                        .expect("table loaded above")
                        .lamports;
                    let recipient_lamports = accounts
                        .get(&recipient_id)
                        .map_or(0, |account| account.lamports);
                    let new_recipient = recipient_lamports
                        .checked_add(withdrawn)
                        .ok_or(AltError::Overflow)?;
                    // A zero-lamport close to an absent recipient
                    // creates no account entry (the caller's
                    // zero-lamport purge would remove it anyway);
                    // an existing recipient is always updated.
                    if withdrawn > 0 || accounts.contains_key(&recipient_id) {
                        let recipient = accounts
                            .entry(recipient_id)
                            .or_insert_with(|| Account::system(0));
                        recipient.lamports = new_recipient;
                    }
                    let account = accounts.get_mut(&table_id).expect("table loaded above");
                    account.lamports = 0;
                    account.data = Vec::new();
                }
                AddressLookupTableInstruction::CreateLookupTable { .. }
                | AddressLookupTableInstruction::ExtendLookupTable { .. } => {
                    unreachable!("create/extend decode to their own model variants")
                }
            }
            Ok(kind)
        }
    }
}

// ---------------------------------------------------------------------------
// Lookup resolution with contents
// ---------------------------------------------------------------------------
//
// `usable_contents_from_account` above answers "what does this
// table resolve to in this slot". A v0 message instead names
// 1-byte indices, split into writable and readonly lists, and
// canonical resolution maps each index into the usable slice or
// rejects the transaction (`lookup-index-out-of-range` in replay
// vocabulary; the table itself missing from state is the separate
// `lookup-table-missing` case, which no contents function can
// fix — the contents must be fetched). These helpers are that
// index step, with the same-slot extension truncation and
// deactivation rules applied through `usable_addresses`, never
// around them.

impl AltAccount {
    /// Resolve one v0 lookup index against the usable slice in
    /// `ctx.slot`.
    pub fn resolve_index(&self, ctx: &AltContext, index: u8) -> Result<[u8; 32], AltError> {
        let usable = self.usable_addresses(ctx)?;
        usable
            .get(usize::from(index))
            .copied()
            .ok_or(AltError::LookupIndexOutOfRange {
                index,
                usable: usable.len(),
            })
    }

    /// Resolve a list of v0 lookup indices, in order. The first
    /// out-of-range index fails the whole resolution; no partial
    /// result is returned.
    pub fn resolve_indices(
        &self,
        ctx: &AltContext,
        indices: &[u8],
    ) -> Result<Vec<[u8; 32]>, AltError> {
        let usable = self.usable_addresses(ctx)?;
        indices
            .iter()
            .map(|&index| {
                usable
                    .get(usize::from(index))
                    .copied()
                    .ok_or(AltError::LookupIndexOutOfRange {
                        index,
                        usable: usable.len(),
                    })
            })
            .collect()
    }
}

/// Resolve one v0 address-table lookup (writable indices, then
/// readonly indices, matching the canonical loaded-addresses
/// order) against a presented account. `Ok(None)` when the
/// account is not ALT-owned (not a table at all); an ALT-owned
/// account that is malformed, deactivated, of unknown usability,
/// or indexed out of its usable range is an error, never a silent
/// empty resolution.
pub fn resolve_lookup_from_account(
    owner: &[u8; 32],
    data: &[u8],
    ctx: &AltContext,
    writable_indices: &[u8],
    readonly_indices: &[u8],
) -> Result<Option<(Vec<[u8; 32]>, Vec<[u8; 32]>)>, AltError> {
    if *owner != ALT_PROGRAM_ID {
        return Ok(None);
    }
    let table = parse_alt_account(data)?;
    Ok(Some((
        table.resolve_indices(ctx, writable_indices)?,
        table.resolve_indices(ctx, readonly_indices)?,
    )))
}

impl AltError {
    /// Canonical Solana `ProgramError` name closest to this
    /// failure, for reporting in the chain's vocabulary. The ALT
    /// program surfaces most lifecycle refusals as
    /// `InvalidInstructionData` / `InvalidAccountData` /
    /// `InvalidArgument`; resolution failures are transaction
    /// sanitization errors, named as such rather than dressed as
    /// program errors.
    pub fn canonical_program_error(&self) -> &'static str {
        match self {
            AltError::MalformedAccount(_) | AltError::InvalidOwner { .. } => "InvalidAccountData",
            AltError::MalformedInstruction(_)
            | AltError::Frozen
            | AltError::IncorrectAuthority
            | AltError::AlreadyDeactivated { .. }
            | AltError::EmptyTableFreeze
            | AltError::TableFull { .. }
            | AltError::RecentSlotNotInSlotHashes { .. }
            | AltError::TableAddressMismatch
            | AltError::NotFullyDeactivated { .. }
            | AltError::MissingPayer { .. } => "InvalidInstructionData",
            AltError::AccountAlreadyInitialized => "AccountAlreadyInitialized",
            AltError::InsufficientPayerFunds { .. } => "InsufficientFunds",
            AltError::PayerNotSystemOwned | AltError::SlotRegression { .. } => "InvalidArgument",
            AltError::TableNotFound
            | AltError::TableDeactivated { .. }
            | AltError::SlotHashesUnknown { .. }
            | AltError::LookupIndexOutOfRange { .. } => "TransactionSanitizationError",
            AltError::Overflow | AltError::InvalidRentParams => "ArithmeticOverflow",
        }
    }
}
