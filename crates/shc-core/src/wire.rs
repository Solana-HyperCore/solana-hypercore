//! Canonical Solana transaction wire-format subset: parsing, sanitization,
//! account resolution, and builders.
//!
//! This module implements the legacy and v0 (address-lookup-table) Solana
//! transaction/message layouts as a deliberately stricter subset, suitable
//! for deterministic local execution research:
//!
//! * A whole transaction, and therefore also a standalone message, is at
//!   most [`MAX_TRANSACTION_BYTES`] bytes (Solana's packet-size limit).
//! * Static plus lookup-loaded accounts total at most
//!   [`MAX_ACCOUNT_LOCKS`]; static account keys are unique.
//! * At least one signature, one account key, and one instruction are
//!   required. The signature count must equal the header's required
//!   signature count, and the fee payer (first account key) must be a
//!   writable signer.
//! * A compiled instruction's program index must reference a static
//!   account key (programs cannot be loaded through a lookup table),
//!   while its account indices may reference static or loaded accounts.
//! * Lookup table keys are unique, and the indices inside one lookup
//!   (writable and readonly combined) are unique.
//! * Shortvec (compact-u16) lengths must use their canonical, shortest
//!   encoding, and parsing must consume the input exactly: no truncated
//!   fields and no trailing bytes.
//!
//! Sanitization is structural only. It does not verify signatures, check
//! that a blockhash is recent, or confirm that referenced accounts exist;
//! those belong to later pipeline stages.

use crate::types::{AccountId, TxId};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Maximum size of a serialized Solana transaction, in bytes.
pub const MAX_TRANSACTION_BYTES: usize = 1232;

/// Maximum number of accounts a transaction may lock (static + loaded).
pub const MAX_ACCOUNT_LOCKS: usize = 64;

/// The System Program id (32 zero bytes).
pub const SYSTEM_PROGRAM_ID: AccountId = [0; 32];

/// Base fee charged per signature, in lamports.
pub const BASE_FEE_PER_SIGNATURE: u64 = 5000;

/// Message format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageVersion {
    /// Legacy message: no version prefix, no address lookups.
    Legacy,
    /// Version 0 message: `0x80` prefix, address lookups allowed.
    V0,
}

/// The three-byte message header describing signer/writable layout of the
/// static account keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageHeader {
    /// Number of signatures required; the first this many account keys
    /// are signers.
    pub num_required_signatures: u8,
    /// Of the signer keys, how many (the trailing ones) are readonly.
    pub num_readonly_signed_accounts: u8,
    /// Of the unsigned keys, how many (the trailing ones) are readonly.
    pub num_readonly_unsigned_accounts: u8,
}

/// One compiled instruction referencing accounts by index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledInstruction {
    /// Index of the program account; must be a static account key.
    pub program_id_index: u8,
    /// Indices into static-plus-loaded accounts, in canonical loaded
    /// order (see [`resolve_accounts`]).
    pub account_indices: Vec<u8>,
    /// Opaque instruction data.
    pub data: Vec<u8>,
}

/// One v0 address lookup table reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressLookup {
    /// The lookup table account key.
    pub account_key: AccountId,
    /// Indices into the table loaded as writable accounts.
    pub writable_indices: Vec<u8>,
    /// Indices into the table loaded as readonly accounts.
    pub readonly_indices: Vec<u8>,
}

/// A message that passed [`sanitize_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedMessage {
    pub version: MessageVersion,
    pub header: MessageHeader,
    /// Static account keys, in wire order. Signers come first.
    pub account_keys: Vec<AccountId>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<CompiledInstruction>,
    /// Address lookups; always empty for legacy messages.
    pub address_lookups: Vec<AddressLookup>,
    /// The exact serialized message bytes this was parsed from.
    pub message_bytes: Vec<u8>,
}

impl SanitizedMessage {
    /// The fee payer: the first account key. Sanitization guarantees it
    /// exists and is a writable signer; for a manually constructed empty
    /// message this returns the zero id instead of panicking.
    pub fn fee_payer(&self) -> AccountId {
        self.account_keys.first().copied().unwrap_or([0; 32])
    }

    /// The signer account keys, in wire order.
    pub fn signer_keys(&self) -> &[AccountId] {
        let count = (self.header.num_required_signatures as usize).min(self.account_keys.len());
        &self.account_keys[..count]
    }

    /// Whether the static account at `index` must sign. Loaded accounts
    /// are never signers, so indices past the static keys return `false`.
    pub fn is_signer_index(&self, index: usize) -> bool {
        index < self.header.num_required_signatures as usize && index < self.account_keys.len()
    }

    /// Whether the static account at `index` is writable under the
    /// header layout. Indices past the static keys return `false`;
    /// writability of loaded accounts comes from their lookup list.
    pub fn is_writable_static_index(&self, index: usize) -> bool {
        let required = self.header.num_required_signatures as usize;
        let keys = self.account_keys.len();
        if index >= keys {
            return false;
        }
        if index < required {
            index < required.saturating_sub(self.header.num_readonly_signed_accounts as usize)
        } else {
            index < keys.saturating_sub(self.header.num_readonly_unsigned_accounts as usize)
        }
    }

    /// Number of accounts loaded through address lookups.
    pub fn loaded_account_count(&self) -> usize {
        self.address_lookups
            .iter()
            .map(|lookup| lookup.writable_indices.len() + lookup.readonly_indices.len())
            .sum()
    }

    /// Static plus loaded account count: the account-lock total.
    pub fn total_account_count(&self) -> usize {
        self.account_keys.len() + self.loaded_account_count()
    }
}

/// A transaction that passed [`sanitize_transaction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedTransaction {
    /// Signatures in signer-key order; length equals the header's
    /// required signature count.
    pub signatures: Vec<[u8; 64]>,
    pub message: SanitizedMessage,
    /// The exact serialized transaction bytes this was parsed from.
    pub wire_bytes: Vec<u8>,
}

impl SanitizedTransaction {
    /// Structured fields must be exactly the parse of
    /// `message.message_bytes` (the bytes signatures sign). Public
    /// fields mean a caller can mutate a sanitized value; this check
    /// (enforced by `auth::authorize`) makes such mutation or a
    /// signature transplant reject instead of authorizing different
    /// instructions.
    ///
    /// `wire_bytes` is bound too. It is the copy a caller
    /// forwards, persists, or replays, so an authorized value whose
    /// `wire_bytes` held a different (even validly signed)
    /// transaction would let the bytes that leave this process
    /// diverge from the bytes that were authorized and from
    /// [`Self::tx_id`]. The wire copy must be exactly the canonical
    /// encoding of `signatures` plus `message.message_bytes`:
    /// canonical shortvec count, signatures in order, then the
    /// message, with nothing truncated or trailing. Compared
    /// slice-by-slice, without allocating a re-encoding.
    pub fn is_consistent_with_signed_bytes(&self) -> bool {
        self.wire_bytes_match_parts() && self.message_matches_signed_bytes()
    }

    /// Structured message fields are exactly the parse of the
    /// signed message bytes (excludes the wire-bytes binding).
    pub(crate) fn message_matches_signed_bytes(&self) -> bool {
        sanitize_message(&self.message.message_bytes).is_ok_and(|parsed| parsed == self.message)
    }

    /// `wire_bytes` is exactly the canonical encoding of the
    /// signatures plus the signed message bytes.
    pub(crate) fn wire_bytes_match_signed_parts(&self) -> bool {
        self.wire_bytes_match_parts()
    }

    /// Whether `wire_bytes` is exactly
    /// `encode_transaction(&signatures, &message.message_bytes)`,
    /// checked without allocating. A signature count past
    /// compact-u16 has no canonical encoding and never matches.
    fn wire_bytes_match_parts(&self) -> bool {
        let Ok(count) = u16::try_from(self.signatures.len()) else {
            return false;
        };
        let prefix = encode_shortvec(count);
        let Some(signatures_len) = self.signatures.len().checked_mul(64) else {
            return false;
        };
        let Some(total) = prefix
            .len()
            .checked_add(signatures_len)
            .and_then(|len| len.checked_add(self.message.message_bytes.len()))
        else {
            return false;
        };
        if self.wire_bytes.len() != total || !self.wire_bytes.starts_with(&prefix) {
            return false;
        }
        let signatures_wire = &self.wire_bytes[prefix.len()..prefix.len() + signatures_len];
        if !signatures_wire
            .as_chunks::<64>()
            .0
            .iter()
            .zip(self.signatures.iter())
            .all(|(wire, signature)| wire == signature)
        {
            return false;
        }
        self.wire_bytes[prefix.len() + signatures_len..] == self.message.message_bytes
    }

    /// Deterministic transaction id derived from the first signature and
    /// the message bytes. Sanitization guarantees at least one signature;
    /// a manually constructed transaction without signatures hashes an
    /// empty first part instead of panicking.
    pub fn tx_id(&self) -> TxId {
        match self.signatures.first() {
            Some(first) => crate::hash::hash_domain(
                b"shc/wire-tx-id/v1",
                &[first, &self.message.message_bytes],
            ),
            None => {
                crate::hash::hash_domain(b"shc/wire-tx-id/v1", &[&[], &self.message.message_bytes])
            }
        }
    }
}

/// Accounts of a message resolved against lookup table contents, in
/// canonical order: static keys first, then every writable loaded
/// account (lookup by lookup), then every readonly loaded account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAccounts {
    pub keys: Vec<AccountId>,
    /// Per-account writability, parallel to `keys`.
    pub writable: Vec<bool>,
    /// Per-account signer flag, parallel to `keys`. Loaded accounts are
    /// never signers.
    pub signer: Vec<bool>,
}

/// Why a transaction or message failed sanitization, or why account
/// resolution failed. Variants are deterministic for a given input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanitizeError {
    /// Input was empty.
    Empty,
    /// Input exceeded [`MAX_TRANSACTION_BYTES`].
    Oversized { len: usize },
    /// Input ended in the middle of a field.
    Truncated,
    /// Extra bytes remained after the final field.
    TrailingBytes,
    /// A shortvec length used a longer-than-needed encoding.
    NonCanonicalShortVec,
    /// A shortvec length exceeded the compact-u16 range.
    ShortVecOverflow,
    /// Versioned message with an unsupported version number.
    UnsupportedVersion(u8),
    /// Signature count did not equal the required signature count.
    SignatureCountMismatch { signatures: usize, required: usize },
    /// Transaction carried no signatures.
    NoSignatures,
    /// Message carried no account keys.
    NoAccountKeys,
    /// Header fields were mutually inconsistent.
    InvalidHeader(&'static str),
    /// A static account key, or a resolved account key, appeared twice.
    DuplicateAccountKey,
    /// The same lookup table was referenced by two lookups.
    DuplicateLookupTable,
    /// An index appeared twice within one lookup's writable and
    /// readonly index lists combined.
    LookupIndexOverlap,
    /// Static plus loaded accounts exceeded [`MAX_ACCOUNT_LOCKS`].
    TooManyAccounts { count: usize, max: usize },
    /// Message carried no instructions.
    NoInstructions,
    /// An instruction's program index was not a static account key.
    ProgramIndexOutOfRange { index: u8, account_keys: usize },
    /// An instruction's account index was past the total account count.
    AccountIndexOutOfRange { index: u8, accounts: usize },
    /// An instruction's declared data length exceeded the transaction
    /// size limit.
    InstructionDataTooLarge { len: usize },
    /// No contents were supplied for a referenced lookup table.
    UnresolvedLookupTable,
    /// A lookup index was past the end of its table's contents.
    LookupIndexOutOfRange { index: u8, table_len: usize },
}

impl fmt::Display for SanitizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SanitizeError::Empty => write!(f, "empty input"),
            SanitizeError::Oversized { len } => write!(
                f,
                "input of {len} bytes exceeds maximum transaction size {MAX_TRANSACTION_BYTES}"
            ),
            SanitizeError::Truncated => write!(f, "input truncated"),
            SanitizeError::TrailingBytes => write!(f, "trailing bytes after final field"),
            SanitizeError::NonCanonicalShortVec => {
                write!(f, "shortvec length is not canonically encoded")
            }
            SanitizeError::ShortVecOverflow => {
                write!(f, "shortvec length exceeds compact-u16 range")
            }
            SanitizeError::UnsupportedVersion(version) => {
                write!(f, "unsupported message version {version}")
            }
            SanitizeError::SignatureCountMismatch {
                signatures,
                required,
            } => write!(
                f,
                "signature count {signatures} does not match required signatures {required}"
            ),
            SanitizeError::NoSignatures => write!(f, "transaction has no signatures"),
            SanitizeError::NoAccountKeys => write!(f, "message has no account keys"),
            SanitizeError::InvalidHeader(reason) => write!(f, "invalid message header: {reason}"),
            SanitizeError::DuplicateAccountKey => write!(f, "duplicate account key"),
            SanitizeError::DuplicateLookupTable => write!(f, "duplicate lookup table"),
            SanitizeError::LookupIndexOverlap => {
                write!(f, "lookup index repeated within one address lookup")
            }
            SanitizeError::TooManyAccounts { count, max } => {
                write!(f, "account count {count} exceeds maximum {max}")
            }
            SanitizeError::NoInstructions => write!(f, "message has no instructions"),
            SanitizeError::ProgramIndexOutOfRange {
                index,
                account_keys,
            } => write!(
                f,
                "program index {index} out of range for {account_keys} static account keys"
            ),
            SanitizeError::AccountIndexOutOfRange { index, accounts } => write!(
                f,
                "account index {index} out of range for {accounts} accounts"
            ),
            SanitizeError::InstructionDataTooLarge { len } => write!(
                f,
                "instruction data length {len} exceeds maximum transaction size \
                 {MAX_TRANSACTION_BYTES}"
            ),
            SanitizeError::UnresolvedLookupTable => {
                write!(f, "no contents supplied for a referenced lookup table")
            }
            SanitizeError::LookupIndexOutOfRange { index, table_len } => write!(
                f,
                "lookup index {index} out of range for table with {table_len} entries"
            ),
        }
    }
}

impl std::error::Error for SanitizeError {}

/// Byte cursor for wire parsing. Every read is bounds-checked and maps
/// short input to [`SanitizeError::Truncated`].
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn read_u8(&mut self) -> Result<u8, SanitizeError> {
        let byte = *self.bytes.get(self.pos).ok_or(SanitizeError::Truncated)?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], SanitizeError> {
        if self.remaining() < len {
            return Err(SanitizeError::Truncated);
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn read_array32(&mut self) -> Result<[u8; 32], SanitizeError> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.read_exact(32)?);
        Ok(out)
    }

    /// Read a canonical Solana shortvec (compact-u16): 1-3 bytes, seven
    /// payload bits per byte, little-endian groups. A multi-byte
    /// encoding whose final group is zero could have been shorter and
    /// is rejected as non-canonical; values above `u16::MAX` overflow.
    fn read_shortvec(&mut self) -> Result<u16, SanitizeError> {
        let mut value: u32 = 0;
        for group in 0..3 {
            let byte = self.read_u8()?;
            let low = byte & 0x7f;
            if group == 2 && (byte & 0x80 != 0 || low > 0x03) {
                return Err(SanitizeError::ShortVecOverflow);
            }
            value |= (low as u32) << (7 * group);
            if byte & 0x80 == 0 {
                if group > 0 && low == 0 {
                    return Err(SanitizeError::NonCanonicalShortVec);
                }
                return Ok(value as u16);
            }
        }
        Err(SanitizeError::ShortVecOverflow)
    }

    fn read_count(&mut self) -> Result<usize, SanitizeError> {
        Ok(self.read_shortvec()? as usize)
    }

    /// Read a shortvec-counted list of index bytes.
    fn read_indices(&mut self) -> Result<Vec<u8>, SanitizeError> {
        let count = self.read_count()?;
        if count > self.remaining() {
            return Err(SanitizeError::Truncated);
        }
        Ok(self.read_exact(count)?.to_vec())
    }
}

/// Parse and sanitize a serialized transaction: a shortvec signature
/// count, that many 64-byte signatures, then the message.
pub fn sanitize_transaction(bytes: &[u8]) -> Result<SanitizedTransaction, SanitizeError> {
    if bytes.is_empty() {
        return Err(SanitizeError::Empty);
    }
    if bytes.len() > MAX_TRANSACTION_BYTES {
        return Err(SanitizeError::Oversized { len: bytes.len() });
    }
    let mut reader = Reader::new(bytes);
    let signature_count = reader.read_count()?;
    if signature_count == 0 {
        return Err(SanitizeError::NoSignatures);
    }
    if signature_count.saturating_mul(64) > reader.remaining() {
        return Err(SanitizeError::Truncated);
    }
    let mut signatures = Vec::with_capacity(signature_count);
    for _ in 0..signature_count {
        let mut signature = [0u8; 64];
        signature.copy_from_slice(reader.read_exact(64)?);
        signatures.push(signature);
    }
    if reader.remaining() == 0 {
        return Err(SanitizeError::Truncated);
    }
    let message = sanitize_message(&bytes[reader.pos..])?;
    let required = message.header.num_required_signatures as usize;
    if signature_count != required {
        return Err(SanitizeError::SignatureCountMismatch {
            signatures: signature_count,
            required,
        });
    }
    Ok(SanitizedTransaction {
        signatures,
        message,
        wire_bytes: bytes.to_vec(),
    })
}

/// Parse and sanitize a serialized legacy or v0 message.
pub fn sanitize_message(bytes: &[u8]) -> Result<SanitizedMessage, SanitizeError> {
    if bytes.is_empty() {
        return Err(SanitizeError::Empty);
    }
    if bytes.len() > MAX_TRANSACTION_BYTES {
        return Err(SanitizeError::Oversized { len: bytes.len() });
    }
    let mut reader = Reader::new(bytes);

    // A first byte with the high bit set is a version prefix; 0x80 is
    // version 0. Otherwise the first byte is the header's first field.
    let first = reader.read_u8()?;
    let (version, num_required_signatures) = if first & 0x80 != 0 {
        if first != 0x80 {
            return Err(SanitizeError::UnsupportedVersion(first & 0x7f));
        }
        (MessageVersion::V0, reader.read_u8()?)
    } else {
        (MessageVersion::Legacy, first)
    };
    let header = MessageHeader {
        num_required_signatures,
        num_readonly_signed_accounts: reader.read_u8()?,
        num_readonly_unsigned_accounts: reader.read_u8()?,
    };

    let account_key_count = reader.read_count()?;
    if account_key_count == 0 {
        return Err(SanitizeError::NoAccountKeys);
    }
    if account_key_count > MAX_ACCOUNT_LOCKS {
        return Err(SanitizeError::TooManyAccounts {
            count: account_key_count,
            max: MAX_ACCOUNT_LOCKS,
        });
    }
    let mut account_keys = Vec::with_capacity(account_key_count);
    let mut seen_keys = BTreeSet::new();
    for _ in 0..account_key_count {
        let key = reader.read_array32()?;
        if !seen_keys.insert(key) {
            return Err(SanitizeError::DuplicateAccountKey);
        }
        account_keys.push(key);
    }
    validate_header(&header, account_keys.len())?;

    let recent_blockhash = reader.read_array32()?;

    let instruction_count = reader.read_count()?;
    if instruction_count == 0 {
        return Err(SanitizeError::NoInstructions);
    }
    let mut instructions = Vec::new();
    for _ in 0..instruction_count {
        let program_id_index = reader.read_u8()?;
        let account_indices = reader.read_indices()?;
        let data_len = reader.read_count()?;
        if data_len > MAX_TRANSACTION_BYTES {
            return Err(SanitizeError::InstructionDataTooLarge { len: data_len });
        }
        let data = reader.read_exact(data_len)?.to_vec();
        instructions.push(CompiledInstruction {
            program_id_index,
            account_indices,
            data,
        });
    }

    let mut address_lookups = Vec::new();
    if version == MessageVersion::V0 {
        let lookup_count = reader.read_count()?;
        let mut seen_tables = BTreeSet::new();
        for _ in 0..lookup_count {
            let account_key = reader.read_array32()?;
            if !seen_tables.insert(account_key) {
                return Err(SanitizeError::DuplicateLookupTable);
            }
            let writable_indices = reader.read_indices()?;
            let readonly_indices = reader.read_indices()?;
            let mut seen_indices = BTreeSet::new();
            for index in writable_indices.iter().chain(readonly_indices.iter()) {
                if !seen_indices.insert(*index) {
                    return Err(SanitizeError::LookupIndexOverlap);
                }
            }
            address_lookups.push(AddressLookup {
                account_key,
                writable_indices,
                readonly_indices,
            });
        }
    }

    if reader.remaining() != 0 {
        return Err(SanitizeError::TrailingBytes);
    }

    let message = SanitizedMessage {
        version,
        header,
        account_keys,
        recent_blockhash,
        instructions,
        address_lookups,
        message_bytes: bytes.to_vec(),
    };
    if message.total_account_count() > MAX_ACCOUNT_LOCKS {
        return Err(SanitizeError::TooManyAccounts {
            count: message.total_account_count(),
            max: MAX_ACCOUNT_LOCKS,
        });
    }
    let total = message.total_account_count();
    for instruction in &message.instructions {
        if instruction.program_id_index as usize >= message.account_keys.len() {
            return Err(SanitizeError::ProgramIndexOutOfRange {
                index: instruction.program_id_index,
                account_keys: message.account_keys.len(),
            });
        }
        for index in &instruction.account_indices {
            if *index as usize >= total {
                return Err(SanitizeError::AccountIndexOutOfRange {
                    index: *index,
                    accounts: total,
                });
            }
        }
    }
    Ok(message)
}

fn validate_header(header: &MessageHeader, account_key_count: usize) -> Result<(), SanitizeError> {
    let required = header.num_required_signatures as usize;
    if required == 0 {
        return Err(SanitizeError::InvalidHeader(
            "num_required_signatures must be at least 1",
        ));
    }
    if required > account_key_count {
        return Err(SanitizeError::InvalidHeader(
            "num_required_signatures exceeds account key count",
        ));
    }
    if header.num_readonly_signed_accounts as usize >= required {
        return Err(SanitizeError::InvalidHeader(
            "readonly signed accounts must leave the fee payer writable",
        ));
    }
    if header.num_readonly_unsigned_accounts as usize > account_key_count - required {
        return Err(SanitizeError::InvalidHeader(
            "num_readonly_unsigned_accounts exceeds unsigned account key count",
        ));
    }
    Ok(())
}

/// Resolve a message's accounts against lookup table contents.
///
/// Order is canonical Solana loaded order: static keys first, then all
/// writable loaded accounts across every lookup (in lookup order), then
/// all readonly loaded accounts. Instruction account indices refer to
/// positions in this order. Duplicate resolved keys, missing tables,
/// out-of-range lookup indices, and totals above
/// [`MAX_ACCOUNT_LOCKS`] are errors.
///
/// `SanitizedMessage` fields are public, so this re-checks the
/// structural shape sanitization guarantees (valid header with a
/// writable fee payer, no lookups on a legacy message, at least one
/// instruction, program/account indices in range) instead of
/// trusting a manually constructed or mutated value. It
/// does not bind the fields to `message_bytes`; that signed-bytes
/// binding is `auth::authorize`'s job, and callers must not treat a
/// successful resolution as authorization.
pub fn resolve_accounts(
    message: &SanitizedMessage,
    tables: &BTreeMap<AccountId, Vec<AccountId>>,
) -> Result<ResolvedAccounts, SanitizeError> {
    if message.account_keys.is_empty() {
        return Err(SanitizeError::NoAccountKeys);
    }
    validate_header(&message.header, message.account_keys.len())?;
    if message.version == MessageVersion::Legacy && !message.address_lookups.is_empty() {
        return Err(SanitizeError::InvalidHeader(
            "legacy message must not carry address lookups",
        ));
    }
    if message.instructions.is_empty() {
        return Err(SanitizeError::NoInstructions);
    }
    if message.total_account_count() > MAX_ACCOUNT_LOCKS {
        return Err(SanitizeError::TooManyAccounts {
            count: message.total_account_count(),
            max: MAX_ACCOUNT_LOCKS,
        });
    }
    let total = message.total_account_count();
    for instruction in &message.instructions {
        if instruction.program_id_index as usize >= message.account_keys.len() {
            return Err(SanitizeError::ProgramIndexOutOfRange {
                index: instruction.program_id_index,
                account_keys: message.account_keys.len(),
            });
        }
        for index in &instruction.account_indices {
            if *index as usize >= total {
                return Err(SanitizeError::AccountIndexOutOfRange {
                    index: *index,
                    accounts: total,
                });
            }
        }
    }
    let mut seen_tables = BTreeSet::new();
    for lookup in &message.address_lookups {
        if !seen_tables.insert(lookup.account_key) {
            return Err(SanitizeError::DuplicateLookupTable);
        }
        let mut seen_indices = BTreeSet::new();
        for index in lookup
            .writable_indices
            .iter()
            .chain(lookup.readonly_indices.iter())
        {
            if !seen_indices.insert(*index) {
                return Err(SanitizeError::LookupIndexOverlap);
            }
        }
    }

    let mut resolved = ResolvedAccounts {
        keys: Vec::with_capacity(message.total_account_count()),
        writable: Vec::with_capacity(message.total_account_count()),
        signer: Vec::with_capacity(message.total_account_count()),
    };
    let mut seen_keys = BTreeSet::new();
    for (index, key) in message.account_keys.iter().enumerate() {
        if !seen_keys.insert(*key) {
            return Err(SanitizeError::DuplicateAccountKey);
        }
        resolved.keys.push(*key);
        resolved
            .writable
            .push(message.is_writable_static_index(index));
        resolved.signer.push(message.is_signer_index(index));
    }
    // Canonical loaded order: writable from all lookups, then readonly
    // from all lookups.
    for writable_pass in [true, false] {
        for lookup in &message.address_lookups {
            // An empty lookup loads nothing; do not
            // require a dummy installed table for it.
            if lookup.writable_indices.is_empty() && lookup.readonly_indices.is_empty() {
                continue;
            }
            let table = tables
                .get(&lookup.account_key)
                .ok_or(SanitizeError::UnresolvedLookupTable)?;
            let indices = if writable_pass {
                &lookup.writable_indices
            } else {
                &lookup.readonly_indices
            };
            for index in indices {
                let key =
                    table
                        .get(*index as usize)
                        .ok_or(SanitizeError::LookupIndexOutOfRange {
                            index: *index,
                            table_len: table.len(),
                        })?;
                if !seen_keys.insert(*key) {
                    return Err(SanitizeError::DuplicateAccountKey);
                }
                resolved.keys.push(*key);
                resolved.writable.push(writable_pass);
                resolved.signer.push(false);
            }
        }
    }
    Ok(resolved)
}

/// Encode a value as a canonical Solana shortvec (compact-u16).
pub fn encode_shortvec(value: u16) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = value;
    loop {
        let low = (rest & 0x7f) as u8;
        rest >>= 7;
        if rest == 0 {
            out.push(low);
            return out;
        }
        out.push(low | 0x80);
    }
}

/// Checked shortvec length: builders panic on a count/length past
/// the compact-u16 range instead of silently truncating it into a
/// malformed, ambiguous encoding. This is a hard
/// precondition of the infallible builders; callers feeding them
/// untrusted lengths must use the `*_checked` builders, which
/// return [`SanitizeError::ShortVecOverflow`] instead of panicking
fn shortvec_len(len: usize, what: &str) -> u16 {
    u16::try_from(len).unwrap_or_else(|_| panic!("{what} length {len} exceeds compact-u16 range"))
}

fn shortvec_len_checked(len: usize) -> Result<u16, SanitizeError> {
    u16::try_from(len).map_err(|_| SanitizeError::ShortVecOverflow)
}

fn encode_message(
    version: MessageVersion,
    header: &MessageHeader,
    account_keys: &[AccountId],
    recent_blockhash: &[u8; 32],
    instructions: &[CompiledInstruction],
    address_lookups: &[AddressLookup],
) -> Vec<u8> {
    // Infallible builder: preserve the historic behaviour of
    // emitting oversized messages (sanitize rejects them); only
    // the compact-u16 precondition panics.
    encode_message_inner(
        version,
        header,
        account_keys,
        recent_blockhash,
        instructions,
        address_lookups,
        false,
    )
    .unwrap_or_else(|_| panic!("builder input exceeds compact-u16 range"))
}

fn encode_message_checked(
    version: MessageVersion,
    header: &MessageHeader,
    account_keys: &[AccountId],
    recent_blockhash: &[u8; 32],
    instructions: &[CompiledInstruction],
    address_lookups: &[AddressLookup],
) -> Result<Vec<u8>, SanitizeError> {
    encode_message_inner(
        version,
        header,
        account_keys,
        recent_blockhash,
        instructions,
        address_lookups,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_message_inner(
    version: MessageVersion,
    header: &MessageHeader,
    account_keys: &[AccountId],
    recent_blockhash: &[u8; 32],
    instructions: &[CompiledInstruction],
    address_lookups: &[AddressLookup],
    enforce_max_size: bool,
) -> Result<Vec<u8>, SanitizeError> {
    // Validate every shortvec length before allocating the output,
    // so oversized untrusted input fails without a large buffer.
    shortvec_len_checked(account_keys.len())?;
    shortvec_len_checked(instructions.len())?;
    for instruction in instructions {
        shortvec_len_checked(instruction.account_indices.len())?;
        shortvec_len_checked(instruction.data.len())?;
    }
    if version == MessageVersion::V0 {
        shortvec_len_checked(address_lookups.len())?;
        for lookup in address_lookups {
            shortvec_len_checked(lookup.writable_indices.len())?;
            shortvec_len_checked(lookup.readonly_indices.len())?;
        }
    }
    if enforce_max_size {
        // Exact total from lengths alone, before allocating
        // or copying any key/instruction/lookup bytes (mirrors the
        // v1 encoder's pre-check). Shortvec-overflow precedence
        // above is preserved; the reported length is the exact
        // encoded length the old post-copy check reported.
        let shortvec_bytes = |len: usize| encode_shortvec(len as u16).len();
        let mut total = usize::from(version == MessageVersion::V0)
            .saturating_add(3)
            .saturating_add(shortvec_bytes(account_keys.len()))
            .saturating_add(account_keys.len().saturating_mul(32))
            .saturating_add(32)
            .saturating_add(shortvec_bytes(instructions.len()));
        for instruction in instructions {
            total = total
                .saturating_add(1)
                .saturating_add(shortvec_bytes(instruction.account_indices.len()))
                .saturating_add(instruction.account_indices.len())
                .saturating_add(shortvec_bytes(instruction.data.len()))
                .saturating_add(instruction.data.len());
        }
        if version == MessageVersion::V0 {
            total = total.saturating_add(shortvec_bytes(address_lookups.len()));
            for lookup in address_lookups {
                total = total
                    .saturating_add(32)
                    .saturating_add(shortvec_bytes(lookup.writable_indices.len()))
                    .saturating_add(lookup.writable_indices.len())
                    .saturating_add(shortvec_bytes(lookup.readonly_indices.len()))
                    .saturating_add(lookup.readonly_indices.len());
            }
        }
        if total > MAX_TRANSACTION_BYTES {
            return Err(SanitizeError::Oversized { len: total });
        }
    }
    let mut out = Vec::new();
    if version == MessageVersion::V0 {
        out.push(0x80);
    }
    out.push(header.num_required_signatures);
    out.push(header.num_readonly_signed_accounts);
    out.push(header.num_readonly_unsigned_accounts);
    out.extend_from_slice(&encode_shortvec(shortvec_len(
        account_keys.len(),
        "account keys",
    )));
    for key in account_keys {
        out.extend_from_slice(key);
    }
    out.extend_from_slice(recent_blockhash);
    out.extend_from_slice(&encode_shortvec(shortvec_len(
        instructions.len(),
        "instructions",
    )));
    for instruction in instructions {
        out.push(instruction.program_id_index);
        out.extend_from_slice(&encode_shortvec(shortvec_len(
            instruction.account_indices.len(),
            "instruction accounts",
        )));
        out.extend_from_slice(&instruction.account_indices);
        out.extend_from_slice(&encode_shortvec(shortvec_len(
            instruction.data.len(),
            "instruction data",
        )));
        out.extend_from_slice(&instruction.data);
    }
    if version == MessageVersion::V0 {
        out.extend_from_slice(&encode_shortvec(shortvec_len(
            address_lookups.len(),
            "address lookups",
        )));
        for lookup in address_lookups {
            out.extend_from_slice(&lookup.account_key);
            out.extend_from_slice(&encode_shortvec(shortvec_len(
                lookup.writable_indices.len(),
                "lookup writable indices",
            )));
            out.extend_from_slice(&lookup.writable_indices);
            out.extend_from_slice(&encode_shortvec(shortvec_len(
                lookup.readonly_indices.len(),
                "lookup readonly indices",
            )));
            out.extend_from_slice(&lookup.readonly_indices);
        }
    }
    if enforce_max_size && out.len() > MAX_TRANSACTION_BYTES {
        return Err(SanitizeError::Oversized { len: out.len() });
    }
    Ok(out)
}

/// Build a serialized legacy message. Builders encode exactly what they
/// are given; run the result through [`sanitize_message`] to validate.
pub fn encode_legacy_message(
    header: &MessageHeader,
    account_keys: &[AccountId],
    recent_blockhash: &[u8; 32],
    instructions: &[CompiledInstruction],
) -> Vec<u8> {
    encode_message(
        MessageVersion::Legacy,
        header,
        account_keys,
        recent_blockhash,
        instructions,
        &[],
    )
}

/// Build a serialized v0 message with address lookups. Builders encode
/// exactly what they are given; run the result through
/// [`sanitize_message`] to validate.
pub fn encode_v0_message(
    header: &MessageHeader,
    account_keys: &[AccountId],
    recent_blockhash: &[u8; 32],
    instructions: &[CompiledInstruction],
    address_lookups: &[AddressLookup],
) -> Vec<u8> {
    encode_message(
        MessageVersion::V0,
        header,
        account_keys,
        recent_blockhash,
        instructions,
        address_lookups,
    )
}

/// Build a serialized transaction from signatures and message bytes.
/// Panics on a signature count past compact-u16 (builder
/// precondition); see [`encode_transaction_checked`].
pub fn encode_transaction(signatures: &[[u8; 64]], message_bytes: &[u8]) -> Vec<u8> {
    let mut out = encode_shortvec(shortvec_len(signatures.len(), "signatures"));
    for signature in signatures {
        out.extend_from_slice(signature);
    }
    out.extend_from_slice(message_bytes);
    out
}

/// Fallible [`encode_legacy_message`] for untrusted lengths
/// Errors instead of panicking on a count/length
/// past compact-u16, and on a message past
/// [`MAX_TRANSACTION_BYTES`].
pub fn encode_legacy_message_checked(
    header: &MessageHeader,
    account_keys: &[AccountId],
    recent_blockhash: &[u8; 32],
    instructions: &[CompiledInstruction],
) -> Result<Vec<u8>, SanitizeError> {
    encode_message_checked(
        MessageVersion::Legacy,
        header,
        account_keys,
        recent_blockhash,
        instructions,
        &[],
    )
}

/// Fallible [`encode_v0_message`]; see
/// [`encode_legacy_message_checked`].
pub fn encode_v0_message_checked(
    header: &MessageHeader,
    account_keys: &[AccountId],
    recent_blockhash: &[u8; 32],
    instructions: &[CompiledInstruction],
    address_lookups: &[AddressLookup],
) -> Result<Vec<u8>, SanitizeError> {
    encode_message_checked(
        MessageVersion::V0,
        header,
        account_keys,
        recent_blockhash,
        instructions,
        address_lookups,
    )
}

/// Fallible [`encode_transaction`] for untrusted lengths
/// Errors instead of panicking/emitting oversized
/// wire on a signature count past compact-u16 or a total past
/// [`MAX_TRANSACTION_BYTES`].
pub fn encode_transaction_checked(
    signatures: &[[u8; 64]],
    message_bytes: &[u8],
) -> Result<Vec<u8>, SanitizeError> {
    let count = shortvec_len_checked(signatures.len())?;
    let total = encode_shortvec(count)
        .len()
        .saturating_add(signatures.len().saturating_mul(64))
        .saturating_add(message_bytes.len());
    if total > MAX_TRANSACTION_BYTES {
        return Err(SanitizeError::Oversized { len: total });
    }
    Ok(encode_transaction(signatures, message_bytes))
}

/// System Program transfer instruction data: the `u32` little-endian
/// discriminant `2` followed by the lamport amount as `u64`
/// little-endian.
pub fn system_transfer_data(lamports: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&lamports.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> AccountId {
        [byte; 32]
    }

    fn header(required: u8, readonly_signed: u8, readonly_unsigned: u8) -> MessageHeader {
        MessageHeader {
            num_required_signatures: required,
            num_readonly_signed_accounts: readonly_signed,
            num_readonly_unsigned_accounts: readonly_unsigned,
        }
    }

    fn transfer_instruction() -> CompiledInstruction {
        CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(1_000),
        }
    }

    /// Payer (writable signer), recipient (writable), System Program
    /// (readonly unsigned).
    fn legacy_message_bytes() -> Vec<u8> {
        encode_legacy_message(
            &header(1, 0, 1),
            &[key(1), key(2), SYSTEM_PROGRAM_ID],
            &[9; 32],
            &[transfer_instruction()],
        )
    }

    fn legacy_transaction_bytes() -> Vec<u8> {
        encode_transaction(&[[7; 64]], &legacy_message_bytes())
    }

    #[test]
    fn legacy_roundtrip() {
        let wire = legacy_transaction_bytes();
        let tx = sanitize_transaction(&wire).unwrap();
        assert_eq!(tx.wire_bytes, wire);
        assert_eq!(tx.signatures, vec![[7; 64]]);
        assert_eq!(tx.message.version, MessageVersion::Legacy);
        assert_eq!(tx.message.message_bytes, legacy_message_bytes());
        assert_eq!(tx.message.fee_payer(), key(1));
        assert_eq!(tx.message.signer_keys(), &[key(1)]);
        assert!(tx.message.is_signer_index(0));
        assert!(!tx.message.is_signer_index(1));
        assert!(tx.message.is_writable_static_index(0));
        assert!(tx.message.is_writable_static_index(1));
        assert!(!tx.message.is_writable_static_index(2));
        assert!(!tx.message.is_writable_static_index(3));
        assert_eq!(tx.message.loaded_account_count(), 0);
        assert_eq!(tx.message.total_account_count(), 3);
        assert_eq!(tx.message.instructions, vec![transfer_instruction()]);
        assert!(tx.message.address_lookups.is_empty());

        let again = sanitize_transaction(&wire).unwrap();
        assert_eq!(tx.tx_id(), again.tx_id());
        let other =
            sanitize_transaction(&encode_transaction(&[[8; 64]], &legacy_message_bytes())).unwrap();
        assert_ne!(tx.tx_id(), other.tx_id());
    }

    #[test]
    fn static_writable_and_signer_layout() {
        // Two signers (second readonly), one writable unsigned, one
        // readonly unsigned.
        let bytes = encode_legacy_message(
            &header(2, 1, 1),
            &[key(1), key(2), key(3), key(4)],
            &[9; 32],
            &[CompiledInstruction {
                program_id_index: 3,
                account_indices: vec![0, 2],
                data: vec![1],
            }],
        );
        let message = sanitize_message(&bytes).unwrap();
        assert_eq!(message.signer_keys(), &[key(1), key(2)]);
        let writable: Vec<bool> = (0..4)
            .map(|index| message.is_writable_static_index(index))
            .collect();
        assert_eq!(writable, vec![true, false, true, false]);
        let signer: Vec<bool> = (0..4).map(|index| message.is_signer_index(index)).collect();
        assert_eq!(signer, vec![true, true, false, false]);
    }

    #[test]
    fn v0_lookup_roundtrip_and_resolve_order() {
        let lookups = vec![
            AddressLookup {
                account_key: key(10),
                writable_indices: vec![0],
                readonly_indices: vec![1],
            },
            AddressLookup {
                account_key: key(11),
                writable_indices: vec![0],
                readonly_indices: vec![1],
            },
        ];
        let bytes = encode_v0_message(
            &header(1, 0, 1),
            &[key(1), SYSTEM_PROGRAM_ID],
            &[9; 32],
            &[CompiledInstruction {
                program_id_index: 1,
                account_indices: vec![0, 2, 3, 4, 5],
                data: system_transfer_data(5),
            }],
            &lookups,
        );
        let tx = sanitize_transaction(&encode_transaction(&[[7; 64]], &bytes)).unwrap();
        assert_eq!(tx.message.version, MessageVersion::V0);
        assert_eq!(tx.message.address_lookups, lookups);
        assert_eq!(tx.message.loaded_account_count(), 4);
        assert_eq!(tx.message.total_account_count(), 6);

        let mut tables = BTreeMap::new();
        tables.insert(key(10), vec![key(20), key(21)]);
        tables.insert(key(11), vec![key(22), key(23)]);
        let resolved = resolve_accounts(&tx.message, &tables).unwrap();
        // Static, then writable loaded across lookups, then readonly
        // loaded across lookups.
        assert_eq!(
            resolved.keys,
            vec![
                key(1),
                SYSTEM_PROGRAM_ID,
                key(20),
                key(22),
                key(21),
                key(23)
            ]
        );
        assert_eq!(
            resolved.writable,
            vec![true, false, true, true, false, false]
        );
        assert_eq!(
            resolved.signer,
            vec![true, false, false, false, false, false]
        );
    }

    #[test]
    fn empty_and_oversized_inputs() {
        assert_eq!(sanitize_transaction(&[]), Err(SanitizeError::Empty));
        assert_eq!(sanitize_message(&[]), Err(SanitizeError::Empty));
        let oversized = vec![0u8; MAX_TRANSACTION_BYTES + 1];
        assert_eq!(
            sanitize_transaction(&oversized),
            Err(SanitizeError::Oversized {
                len: MAX_TRANSACTION_BYTES + 1
            })
        );
        assert_eq!(
            sanitize_message(&oversized),
            Err(SanitizeError::Oversized {
                len: MAX_TRANSACTION_BYTES + 1
            })
        );
    }

    #[test]
    fn truncated_inputs() {
        let wire = legacy_transaction_bytes();
        assert_eq!(
            sanitize_transaction(&wire[..wire.len() - 1]),
            Err(SanitizeError::Truncated)
        );
        // Signature count present, signature itself cut short.
        assert_eq!(
            sanitize_transaction(&wire[..10]),
            Err(SanitizeError::Truncated)
        );
        // Signature present, no message at all.
        assert_eq!(
            sanitize_transaction(&encode_transaction(&[[7; 64]], &[])),
            Err(SanitizeError::Truncated)
        );
        let message = legacy_message_bytes();
        assert_eq!(
            sanitize_message(&message[..20]),
            Err(SanitizeError::Truncated)
        );
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut message = legacy_message_bytes();
        message.push(0);
        assert_eq!(
            sanitize_message(&message),
            Err(SanitizeError::TrailingBytes)
        );
        let mut wire = legacy_transaction_bytes();
        wire.push(0);
        assert_eq!(
            sanitize_transaction(&wire),
            Err(SanitizeError::TrailingBytes)
        );
    }

    #[test]
    fn shortvec_encoding_and_canonicality() {
        assert_eq!(encode_shortvec(0), vec![0]);
        assert_eq!(encode_shortvec(127), vec![127]);
        assert_eq!(encode_shortvec(128), vec![0x80, 1]);
        assert_eq!(encode_shortvec(16_384), vec![0x80, 0x80, 1]);
        assert_eq!(encode_shortvec(u16::MAX), vec![0xff, 0xff, 3]);

        // Signature count 1 encoded in two bytes is non-canonical.
        let mut wire = vec![0x81, 0x00];
        wire.extend_from_slice(&legacy_transaction_bytes()[1..]);
        assert_eq!(
            sanitize_transaction(&wire),
            Err(SanitizeError::NonCanonicalShortVec)
        );
        // Value beyond compact-u16.
        assert_eq!(
            sanitize_transaction(&[0xff, 0xff, 0x7f]),
            Err(SanitizeError::ShortVecOverflow)
        );
        assert_eq!(
            sanitize_transaction(&[0x80, 0x80, 0x80, 0x01]),
            Err(SanitizeError::ShortVecOverflow)
        );
    }

    #[test]
    fn signature_count_rules() {
        // Two signatures for a one-signer message.
        let wire = encode_transaction(&[[7; 64], [8; 64]], &legacy_message_bytes());
        assert_eq!(
            sanitize_transaction(&wire),
            Err(SanitizeError::SignatureCountMismatch {
                signatures: 2,
                required: 1
            })
        );
        // One signature for a two-signer message.
        let two_signer = encode_legacy_message(
            &header(2, 0, 1),
            &[key(1), key(2), SYSTEM_PROGRAM_ID],
            &[9; 32],
            &[transfer_instruction()],
        );
        let wire = encode_transaction(&[[7; 64]], &two_signer);
        assert_eq!(
            sanitize_transaction(&wire),
            Err(SanitizeError::SignatureCountMismatch {
                signatures: 1,
                required: 2
            })
        );
        // No signatures at all.
        let wire = encode_transaction(&[], &legacy_message_bytes());
        assert_eq!(
            sanitize_transaction(&wire),
            Err(SanitizeError::NoSignatures)
        );
    }

    #[test]
    fn duplicate_account_key_rejected() {
        let bytes = encode_legacy_message(
            &header(1, 0, 1),
            &[key(1), key(1), SYSTEM_PROGRAM_ID],
            &[9; 32],
            &[transfer_instruction()],
        );
        assert_eq!(
            sanitize_message(&bytes),
            Err(SanitizeError::DuplicateAccountKey)
        );
    }

    #[test]
    fn bad_header_variants() {
        let keys = [key(1), key(2), SYSTEM_PROGRAM_ID];
        let cases = [
            header(0, 0, 1), // no required signatures
            header(1, 1, 1), // fee payer readonly
            header(2, 2, 1), // all signers readonly
            header(4, 0, 0), // required exceeds key count
            header(1, 0, 3), // readonly unsigned exceeds unsigned count
        ];
        for bad in cases {
            let bytes = encode_legacy_message(&bad, &keys, &[9; 32], &[transfer_instruction()]);
            assert!(
                matches!(
                    sanitize_message(&bytes),
                    Err(SanitizeError::InvalidHeader(_))
                ),
                "header {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn no_account_keys_and_no_instructions() {
        let bytes = encode_legacy_message(&header(1, 0, 0), &[], &[9; 32], &[]);
        assert_eq!(sanitize_message(&bytes), Err(SanitizeError::NoAccountKeys));
        let bytes = encode_legacy_message(
            &header(1, 0, 1),
            &[key(1), key(2), SYSTEM_PROGRAM_ID],
            &[9; 32],
            &[],
        );
        assert_eq!(sanitize_message(&bytes), Err(SanitizeError::NoInstructions));
    }

    #[test]
    fn program_and_account_index_out_of_range() {
        let keys = [key(1), key(2), SYSTEM_PROGRAM_ID];
        let bad_program = encode_legacy_message(
            &header(1, 0, 1),
            &keys,
            &[9; 32],
            &[CompiledInstruction {
                program_id_index: 3,
                account_indices: vec![0],
                data: vec![],
            }],
        );
        assert_eq!(
            sanitize_message(&bad_program),
            Err(SanitizeError::ProgramIndexOutOfRange {
                index: 3,
                account_keys: 3
            })
        );
        let bad_account = encode_legacy_message(
            &header(1, 0, 1),
            &keys,
            &[9; 32],
            &[CompiledInstruction {
                program_id_index: 2,
                account_indices: vec![0, 3],
                data: vec![],
            }],
        );
        assert_eq!(
            sanitize_message(&bad_account),
            Err(SanitizeError::AccountIndexOutOfRange {
                index: 3,
                accounts: 3
            })
        );
    }

    #[test]
    fn instruction_data_too_large() {
        // Declared data length above the transaction limit, with the
        // message itself still small: rejected on the declared length.
        let mut bytes = encode_legacy_message(
            &header(1, 0, 1),
            &[key(1), key(2), SYSTEM_PROGRAM_ID],
            &[9; 32],
            &[CompiledInstruction {
                program_id_index: 2,
                account_indices: vec![0, 1],
                data: vec![0; 4],
            }],
        );
        let data_len_pos = bytes.len() - 5;
        bytes.truncate(data_len_pos);
        bytes.extend_from_slice(&encode_shortvec(2000));
        assert_eq!(
            sanitize_message(&bytes),
            Err(SanitizeError::InstructionDataTooLarge { len: 2000 })
        );
    }

    #[test]
    fn unsupported_version_rejected() {
        let mut bytes = vec![0x81];
        bytes.extend_from_slice(&legacy_message_bytes());
        assert_eq!(
            sanitize_message(&bytes),
            Err(SanitizeError::UnsupportedVersion(1))
        );
    }

    fn v0_message_with_lookups(lookups: Vec<AddressLookup>) -> Vec<u8> {
        encode_v0_message(
            &header(1, 0, 1),
            &[key(1), SYSTEM_PROGRAM_ID],
            &[9; 32],
            &[CompiledInstruction {
                program_id_index: 1,
                account_indices: vec![0],
                data: vec![],
            }],
            &lookups,
        )
    }

    #[test]
    fn lookup_overlap_and_duplicate_table() {
        let overlap = v0_message_with_lookups(vec![AddressLookup {
            account_key: key(10),
            writable_indices: vec![0, 1],
            readonly_indices: vec![1],
        }]);
        assert_eq!(
            sanitize_message(&overlap),
            Err(SanitizeError::LookupIndexOverlap)
        );
        let repeated = v0_message_with_lookups(vec![AddressLookup {
            account_key: key(10),
            writable_indices: vec![0, 0],
            readonly_indices: vec![],
        }]);
        assert_eq!(
            sanitize_message(&repeated),
            Err(SanitizeError::LookupIndexOverlap)
        );
        let duplicate_table = v0_message_with_lookups(vec![
            AddressLookup {
                account_key: key(10),
                writable_indices: vec![0],
                readonly_indices: vec![],
            },
            AddressLookup {
                account_key: key(10),
                writable_indices: vec![1],
                readonly_indices: vec![],
            },
        ]);
        assert_eq!(
            sanitize_message(&duplicate_table),
            Err(SanitizeError::DuplicateLookupTable)
        );
    }

    #[test]
    fn too_many_accounts_via_lookups() {
        // 2 static + 63 loaded = 65 > 64.
        let bytes = v0_message_with_lookups(vec![AddressLookup {
            account_key: key(10),
            writable_indices: (0..63).collect(),
            readonly_indices: vec![],
        }]);
        assert_eq!(
            sanitize_message(&bytes),
            Err(SanitizeError::TooManyAccounts {
                count: 65,
                max: MAX_ACCOUNT_LOCKS
            })
        );
        // Exactly 64 total is accepted.
        let bytes = v0_message_with_lookups(vec![AddressLookup {
            account_key: key(10),
            writable_indices: (0..62).collect(),
            readonly_indices: vec![],
        }]);
        assert!(sanitize_message(&bytes).is_ok());
    }

    #[test]
    fn resolve_unresolved_and_index_out_of_range() {
        let bytes = v0_message_with_lookups(vec![AddressLookup {
            account_key: key(10),
            writable_indices: vec![5],
            readonly_indices: vec![],
        }]);
        let message = sanitize_message(&bytes).unwrap();
        assert_eq!(
            resolve_accounts(&message, &BTreeMap::new()),
            Err(SanitizeError::UnresolvedLookupTable)
        );
        let mut tables = BTreeMap::new();
        tables.insert(key(10), vec![key(20), key(21)]);
        assert_eq!(
            resolve_accounts(&message, &tables),
            Err(SanitizeError::LookupIndexOutOfRange {
                index: 5,
                table_len: 2
            })
        );
    }

    #[test]
    fn resolve_duplicate_loaded_keys() {
        // Loaded key duplicates a static key.
        let bytes = v0_message_with_lookups(vec![AddressLookup {
            account_key: key(10),
            writable_indices: vec![0],
            readonly_indices: vec![],
        }]);
        let message = sanitize_message(&bytes).unwrap();
        let mut tables = BTreeMap::new();
        tables.insert(key(10), vec![key(1)]);
        assert_eq!(
            resolve_accounts(&message, &tables),
            Err(SanitizeError::DuplicateAccountKey)
        );
        // Loaded keys duplicate across two tables.
        let bytes = v0_message_with_lookups(vec![
            AddressLookup {
                account_key: key(10),
                writable_indices: vec![0],
                readonly_indices: vec![],
            },
            AddressLookup {
                account_key: key(11),
                writable_indices: vec![],
                readonly_indices: vec![0],
            },
        ]);
        let message = sanitize_message(&bytes).unwrap();
        let mut tables = BTreeMap::new();
        tables.insert(key(10), vec![key(20)]);
        tables.insert(key(11), vec![key(20)]);
        assert_eq!(
            resolve_accounts(&message, &tables),
            Err(SanitizeError::DuplicateAccountKey)
        );
    }

    #[test]
    fn resolve_legacy_without_tables() {
        let message = sanitize_message(&legacy_message_bytes()).unwrap();
        let resolved = resolve_accounts(&message, &BTreeMap::new()).unwrap();
        assert_eq!(resolved.keys, vec![key(1), key(2), SYSTEM_PROGRAM_ID]);
        assert_eq!(resolved.writable, vec![true, true, false]);
        assert_eq!(resolved.signer, vec![true, false, false]);
    }

    #[test]
    fn system_transfer_data_layout() {
        let data = system_transfer_data(0x0102_0304_0506_0708);
        assert_eq!(data.len(), 12);
        assert_eq!(&data[..4], &2u32.to_le_bytes());
        assert_eq!(&data[4..], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(SYSTEM_PROGRAM_ID, [0; 32]);
        assert_eq!(BASE_FEE_PER_SIGNATURE, 5000);
    }

    #[test]
    fn manually_constructed_empty_transaction_tx_id_does_not_panic() {
        let tx = SanitizedTransaction {
            signatures: vec![],
            message: SanitizedMessage {
                version: MessageVersion::Legacy,
                header: header(0, 0, 0),
                account_keys: vec![],
                recent_blockhash: [0; 32],
                instructions: vec![],
                address_lookups: vec![],
                message_bytes: vec![],
            },
            wire_bytes: vec![],
        };
        assert_eq!(tx.tx_id(), tx.tx_id());
        assert_eq!(tx.message.fee_payer(), [0; 32]);
        assert!(tx.message.signer_keys().is_empty());
    }

    #[test]
    fn a4_21_checked_builders_error_instead_of_panicking() {
        // Instruction data past compact-u16.
        let big = CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: vec![0; 70_000],
        };
        assert_eq!(
            encode_legacy_message_checked(
                &header(1, 0, 1),
                &[key(1), key(2), SYSTEM_PROGRAM_ID],
                &[9; 32],
                &[big],
            ),
            Err(SanitizeError::ShortVecOverflow)
        );
        // Oversized total transaction.
        let message = legacy_message_bytes();
        let many_sigs = vec![[7u8; 64]; 30];
        assert!(matches!(
            encode_transaction_checked(&many_sigs, &message),
            Err(SanitizeError::Oversized { .. })
        ));
        // Valid input encodes identically to the infallible builder.
        assert_eq!(
            encode_transaction_checked(&[[7; 64]], &message).unwrap(),
            encode_transaction(&[[7; 64]], &message)
        );
        assert_eq!(
            encode_legacy_message_checked(
                &header(1, 0, 1),
                &[key(1), key(2), SYSTEM_PROGRAM_ID],
                &[9; 32],
                &[transfer_instruction()],
            )
            .unwrap(),
            message
        );
    }
}
