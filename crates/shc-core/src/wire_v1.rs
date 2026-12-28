//! Solana transaction v1 wire format (SIMD-0385): parsing, sanitization,
//! and encoding. The module itself is std-only (no `crate::`
//! imports); it is wired into `lib.rs` and used by `pipeline` for
//! v1 admission. It can still be reviewed standalone:
//! `rustc --edition 2024 --crate-type lib --test wire_v1.rs`.
//!
//! # Layout (SIMD-0385, status: Activated)
//!
//! Unlike legacy/v0, a v1 *transaction* starts with the version byte and
//! carries its signatures at the tail, with no signature-count prefix.
//! There are no address lookup tables and no compact-u16 lengths; every
//! count is a fixed-width integer. All multi-byte integers are
//! little-endian.
//!
//! ```text
//! VersionByte          u8        = 129 (0x81)
//! LegacyHeader         u8, u8, u8
//! TransactionConfigMask u32 LE   bits 0..=4 known, see below
//! LifetimeSpecifier    [u8; 32]  (the recent blockhash, renamed)
//! NumInstructions      u8
//! NumAddresses         u8
//! Addresses            [[u8; 32]]            x NumAddresses
//! ConfigValues         [[u8; 4]]             x popcount(mask)
//! InstructionHeaders   [(u8, u8, u16 LE)]    x NumInstructions
//! InstructionPayloads  per instruction: account-index bytes, then data
//! Signatures           [[u8; 64]]            x num_required_signatures
//! ```
//!
//! The *message* is everything before `Signatures`; signatures sign the
//! message bytes. Config values appear in ascending bit order:
//! bits [0, 1] priority fee (u64 LE total lamports, both bits or
//! neither), bit 2 compute-unit limit (u32 LE), bit 3 loaded-accounts
//! data size limit (u32 LE), bit 4 heap size (u32 LE).
//!
//! # Sanitization rules implemented
//!
//! From SIMD-0385: version byte 129; `num_readonly_signed_accounts <
//! num_required_signatures` (so at least one signature and a writable
//! fee payer); `num_addresses >= num_required_signatures +
//! num_readonly_unsigned_accounts`; no duplicate addresses; every
//! instruction account index `< num_addresses`; no trailing data after
//! the signatures; a set heap size is a multiple of 1 KiB within
//! [32 KiB, 256 KiB]; limits of 4096 transaction bytes, 12 signatures,
//! 64 addresses, 64 instructions, 255 accounts per instruction (the
//! last is implied by the `u8` field).
//!
//! Deterministic rejections beyond the SIMD text, matching this
//! project's stricter-than-canonical stance (see `docs/ARCHITECTURE.md`
//! and `docs/ARCHITECTURE.md`): unknown config-mask bits (5..=31) are
//! rejected rather than skipped, because config values are positional
//! and an unknown field's size cannot be known; an instruction's
//! program index must be `< num_addresses`; at least one instruction
//! is required. A transaction rejected only by these rules is outside
//! this subset, not claimed invalid on Solana.
//!
//! Sanitization is structural only. It does not verify signatures,
//! check lifetime/blockhash recency, or apply resource-limit semantics
//! (for example, an unset compute-unit limit means 0 at execution;
//! that is a runtime rule, not a parse failure). ComputeBudgetProgram
//! instructions inside a v1 transaction parse as ordinary instructions;
//! SIMD-0385 says the runtime ignores them for configuration.

use std::collections::BTreeSet;
use std::fmt;

/// The v1 version byte: high bit set, version 1. It is byte 0 of the
/// whole serialized transaction, not just of the message.
pub const V1_VERSION_BYTE: u8 = 0x81;

/// Maximum serialized v1 transaction size, signatures included.
pub const MAX_V1_TRANSACTION_BYTES: usize = 4096;

/// Maximum signatures per v1 transaction (SIMD-0385 constraint table).
pub const MAX_V1_SIGNATURES: usize = 12;

/// Maximum inline addresses per v1 transaction. A draft proposal
/// (SIMD-0596) would raise this to 96; it is not implemented here.
pub const MAX_V1_ADDRESSES: usize = 64;

/// Maximum instructions per v1 transaction.
pub const MAX_V1_INSTRUCTIONS: usize = 64;

/// Config-mask bits [0, 1]: priority fee, total lamports, u64 LE.
/// Both bits must be set together or neither.
pub const CONFIG_MASK_PRIORITY_FEE: u32 = 0b00011;
/// Config-mask bit 2: compute-unit limit, u32 LE.
pub const CONFIG_MASK_COMPUTE_UNIT_LIMIT: u32 = 0b00100;
/// Config-mask bit 3: loaded-accounts data size limit, u32 LE.
pub const CONFIG_MASK_LOADED_ACCOUNTS_DATA_SIZE: u32 = 0b01000;
/// Config-mask bit 4: requested heap size, u32 LE.
pub const CONFIG_MASK_HEAP_SIZE: u32 = 0b10000;
/// All config-mask bits this module understands (bits 0..=4).
pub const CONFIG_MASK_KNOWN_BITS: u32 = CONFIG_MASK_PRIORITY_FEE
    | CONFIG_MASK_COMPUTE_UNIT_LIMIT
    | CONFIG_MASK_LOADED_ACCOUNTS_DATA_SIZE
    | CONFIG_MASK_HEAP_SIZE;

/// Smallest valid requested heap size (32 KiB); also the value used
/// when the heap-size config field is absent.
pub const MIN_HEAP_SIZE_BYTES: u32 = 32 * 1024;
/// Largest valid requested heap size (256 KiB).
pub const MAX_HEAP_SIZE_BYTES: u32 = 256 * 1024;

/// Fixed-size prefix of a v1 message: version byte, header, config
/// mask, lifetime specifier, and the two count bytes.
pub const V1_FIXED_PREFIX_BYTES: usize = 1 + 3 + 4 + 32 + 1 + 1;

/// The three-byte legacy-style header, unchanged from prior formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeaderV1 {
    /// Number of signatures required; the first this many addresses
    /// are signers, and this many signatures trail the message.
    pub num_required_signatures: u8,
    /// Of the signer addresses, how many (the trailing ones) are
    /// readonly. Must be less than `num_required_signatures`.
    pub num_readonly_signed_accounts: u8,
    /// Of the unsigned addresses, how many (the trailing ones) are
    /// readonly.
    pub num_readonly_unsigned_accounts: u8,
}

/// Decoded transaction config. `None` means the field was absent from
/// the mask; see the `effective_*` methods for the SIMD-0385 values
/// used in that case. Absence is preserved because it is part of the
/// signed bytes and because unset resource limits are not the same
/// request as an explicit nonzero value.
///
/// The `effective_*` methods only substitute absent-field values;
/// they do not validate or clamp present values. A manually
/// constructed config can carry an out-of-range heap size or a
/// compute-unit limit above the legacy maximum — sanitization
/// (parse/encode) and pipeline admission are where those are
/// rejected, so only call `effective_*` on a sanitized config.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TransactionConfigV1 {
    /// Total priority fee in lamports (not a per-compute-unit price).
    pub priority_fee_lamports: Option<u64>,
    /// Requested compute-unit limit.
    pub compute_unit_limit: Option<u32>,
    /// Requested loaded-accounts data size limit, in bytes.
    pub loaded_accounts_data_size_limit: Option<u32>,
    /// Requested heap size, in bytes.
    pub heap_size: Option<u32>,
}

impl TransactionConfigV1 {
    /// The config mask encoding exactly the present fields.
    pub fn mask(&self) -> u32 {
        let mut mask = 0;
        if self.priority_fee_lamports.is_some() {
            mask |= CONFIG_MASK_PRIORITY_FEE;
        }
        if self.compute_unit_limit.is_some() {
            mask |= CONFIG_MASK_COMPUTE_UNIT_LIMIT;
        }
        if self.loaded_accounts_data_size_limit.is_some() {
            mask |= CONFIG_MASK_LOADED_ACCOUNTS_DATA_SIZE;
        }
        if self.heap_size.is_some() {
            mask |= CONFIG_MASK_HEAP_SIZE;
        }
        mask
    }

    /// Priority fee with the SIMD-0385 absent-field value (0).
    pub fn effective_priority_fee_lamports(&self) -> u64 {
        self.priority_fee_lamports.unwrap_or(0)
    }

    /// Compute-unit limit with the absent-field value (0; note this
    /// differs from legacy/v0 defaults and fails at execution).
    pub fn effective_compute_unit_limit(&self) -> u32 {
        self.compute_unit_limit.unwrap_or(0)
    }

    /// Loaded-accounts data size limit with the absent-field value
    /// (0; differs from the legacy/v0 64 MiB default).
    pub fn effective_loaded_accounts_data_size_limit(&self) -> u32 {
        self.loaded_accounts_data_size_limit.unwrap_or(0)
    }

    /// Heap size with the absent-field value (32 KiB).
    pub fn effective_heap_size(&self) -> u32 {
        self.heap_size.unwrap_or(MIN_HEAP_SIZE_BYTES)
    }
}

/// One compiled instruction: a program index plus account indices and
/// data, reassembled from the separated header and payload sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstructionV1 {
    /// Index into the message addresses of the program to invoke.
    pub program_account_index: u8,
    /// Indices into the message addresses passed to the program.
    pub account_indices: Vec<u8>,
    /// Opaque instruction data.
    pub data: Vec<u8>,
}

/// A v1 message that passed [`sanitize_v1_message`] (or the message
/// part of [`sanitize_v1_transaction`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageV1 {
    pub header: HeaderV1,
    /// The raw config mask as it appeared on the wire. Sanitization
    /// guarantees it equals `config.mask()`.
    pub config_mask: u32,
    pub config: TransactionConfigV1,
    /// The lifetime specifier: the recent blockhash under its v1 name.
    pub lifetime_specifier: [u8; 32],
    /// All referenced addresses, inline, in header layout order:
    /// writable signers (fee payer first), readonly signers, writable
    /// unsigned, readonly unsigned. No duplicates.
    pub addresses: Vec<[u8; 32]>,
    pub instructions: Vec<InstructionV1>,
    /// The exact serialized message bytes (what signatures sign).
    pub message_bytes: Vec<u8>,
}

impl MessageV1 {
    /// The fee payer: the first address. Sanitization guarantees it
    /// exists and is a writable signer; for a manually constructed
    /// empty message this returns the zero address instead of
    /// panicking.
    pub fn fee_payer(&self) -> [u8; 32] {
        self.addresses.first().copied().unwrap_or([0; 32])
    }

    /// The signer addresses, in wire order.
    pub fn signer_addresses(&self) -> &[[u8; 32]] {
        let count = (self.header.num_required_signatures as usize).min(self.addresses.len());
        &self.addresses[..count]
    }

    /// Whether the address at `index` must sign.
    pub fn is_signer_index(&self, index: usize) -> bool {
        index < self.header.num_required_signatures as usize && index < self.addresses.len()
    }

    /// Whether the address at `index` is writable under the header
    /// layout. Indices past the address list return `false`.
    pub fn is_writable_index(&self, index: usize) -> bool {
        let required = self.header.num_required_signatures as usize;
        let count = self.addresses.len();
        if index >= count {
            return false;
        }
        if index < required {
            index < required.saturating_sub(self.header.num_readonly_signed_accounts as usize)
        } else {
            index < count.saturating_sub(self.header.num_readonly_unsigned_accounts as usize)
        }
    }
}

/// A v1 transaction that passed [`sanitize_v1_transaction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionV1 {
    pub message: MessageV1,
    /// Signatures in signer-address order, from the tail of the wire
    /// bytes; length equals the header's required signature count.
    pub signatures: Vec<[u8; 64]>,
    /// The exact serialized transaction bytes this was parsed from.
    pub wire_bytes: Vec<u8>,
}

impl TransactionV1 {
    /// Structured fields must be exactly the parse of
    /// the signed `message.message_bytes`; see the legacy
    /// `SanitizedTransaction::is_consistent_with_signed_bytes`.
    ///
    /// `wire_bytes` is bound too, exactly as on the
    /// legacy path: it must be `message.message_bytes` followed by
    /// `signatures` in order, with nothing truncated or trailing,
    /// so the copy a caller forwards or persists cannot diverge
    /// from the transaction that was authorized. Compared
    /// slice-by-slice, without allocating a re-encoding.
    pub fn is_consistent_with_signed_bytes(&self) -> bool {
        self.wire_bytes_match_parts()
            && sanitize_v1_message(&self.message.message_bytes)
                .is_ok_and(|parsed| parsed == self.message)
    }

    /// Whether `wire_bytes` is exactly
    /// `encode_v1_transaction(&message.message_bytes, &signatures)`,
    /// checked without allocating.
    fn wire_bytes_match_parts(&self) -> bool {
        let Some(signatures_len) = self.signatures.len().checked_mul(64) else {
            return false;
        };
        let Some(total) = self.message.message_bytes.len().checked_add(signatures_len) else {
            return false;
        };
        if self.wire_bytes.len() != total
            || !self.wire_bytes.starts_with(&self.message.message_bytes)
        {
            return false;
        }
        self.wire_bytes[self.message.message_bytes.len()..]
            .as_chunks::<64>()
            .0
            .iter()
            .zip(self.signatures.iter())
            .all(|(wire, signature)| wire == signature)
    }
}

/// Transaction format detected from serialized transaction bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DetectedVersion {
    Legacy,
    V0,
    V1,
}

/// Why v1 parsing/sanitization (or encoding) failed. Variants are
/// deterministic for a given input; checks run in wire order after
/// the size and version checks, so the first violated rule in that
/// order is the one reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V1Error {
    /// Input was empty.
    Empty,
    /// Input exceeded [`MAX_V1_TRANSACTION_BYTES`].
    Oversized { len: usize },
    /// Input ended in the middle of a field.
    Truncated,
    /// Extra bytes remained after the final field (after the message
    /// for message parsing, after the signatures for transactions).
    TrailingBytes,
    /// First byte was not the v1 version byte and did not carry the
    /// versioned-format high bit (for example a legacy header byte).
    NotV1 { first_byte: u8 },
    /// Versioned format with an unsupported version number.
    UnsupportedVersion(u8),
    /// A legacy/v0 signature-count shortvec used a longer-than-needed
    /// encoding (version detection only).
    NonCanonicalShortVec,
    /// A legacy/v0 signature-count shortvec exceeded compact-u16
    /// range (version detection only).
    ShortVecOverflow,
    /// Header fields were mutually inconsistent.
    InvalidHeader(&'static str),
    /// Required signatures exceeded [`MAX_V1_SIGNATURES`].
    TooManySignatures { count: usize, max: usize },
    /// Address count exceeded [`MAX_V1_ADDRESSES`].
    TooManyAddresses { count: usize, max: usize },
    /// Instruction count exceeded [`MAX_V1_INSTRUCTIONS`].
    TooManyInstructions { count: usize, max: usize },
    /// Message carried no instructions (stricter local rule).
    NoInstructions,
    /// The same address appeared twice in the address list.
    DuplicateAddress,
    /// Config mask set bits outside the known bits 0..=4. Rejected
    /// deterministically: positional config values cannot be skipped
    /// without knowing the unknown field's size.
    UnknownConfigBits { mask: u32 },
    /// Exactly one of the two priority-fee mask bits was set.
    PartialPriorityFeeBits { mask: u32 },
    /// Requested heap size was not a multiple of 1 KiB within
    /// [32 KiB, 256 KiB].
    InvalidHeapSize { heap_size: u32 },
    /// An instruction's program index was not an address index.
    ProgramIndexOutOfRange { index: u8, addresses: usize },
    /// An instruction's account index was not an address index.
    AccountIndexOutOfRange { index: u8, addresses: usize },
    /// Encoding input did not fit a fixed-width wire field.
    EncodeFieldTooLarge(&'static str),
}

impl fmt::Display for V1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            V1Error::Empty => write!(f, "empty input"),
            V1Error::Oversized { len } => write!(
                f,
                "input of {len} bytes exceeds maximum v1 transaction size \
                 {MAX_V1_TRANSACTION_BYTES}"
            ),
            V1Error::Truncated => write!(f, "input truncated"),
            V1Error::TrailingBytes => write!(f, "trailing bytes after final field"),
            V1Error::NotV1 { first_byte } => {
                write!(
                    f,
                    "first byte {first_byte:#04x} is not the v1 version byte 0x81"
                )
            }
            V1Error::UnsupportedVersion(version) => {
                write!(f, "unsupported transaction version {version}")
            }
            V1Error::NonCanonicalShortVec => {
                write!(f, "shortvec length is not canonically encoded")
            }
            V1Error::ShortVecOverflow => write!(f, "shortvec length exceeds compact-u16 range"),
            V1Error::InvalidHeader(reason) => write!(f, "invalid v1 header: {reason}"),
            V1Error::TooManySignatures { count, max } => {
                write!(f, "signature count {count} exceeds maximum {max}")
            }
            V1Error::TooManyAddresses { count, max } => {
                write!(f, "address count {count} exceeds maximum {max}")
            }
            V1Error::TooManyInstructions { count, max } => {
                write!(f, "instruction count {count} exceeds maximum {max}")
            }
            V1Error::NoInstructions => write!(f, "v1 message has no instructions"),
            V1Error::DuplicateAddress => write!(f, "duplicate address in v1 address list"),
            V1Error::UnknownConfigBits { mask } => {
                write!(f, "unknown config-mask bits set in mask {mask:#010x}")
            }
            V1Error::PartialPriorityFeeBits { mask } => write!(
                f,
                "priority-fee config bits must be set together (mask {mask:#010x})"
            ),
            V1Error::InvalidHeapSize { heap_size } => write!(
                f,
                "heap size {heap_size} is not a multiple of 1024 within \
                 [{MIN_HEAP_SIZE_BYTES}, {MAX_HEAP_SIZE_BYTES}]"
            ),
            V1Error::ProgramIndexOutOfRange { index, addresses } => write!(
                f,
                "program index {index} out of range for {addresses} addresses"
            ),
            V1Error::AccountIndexOutOfRange { index, addresses } => write!(
                f,
                "account index {index} out of range for {addresses} addresses"
            ),
            V1Error::EncodeFieldTooLarge(field) => {
                write!(f, "{field} does not fit its v1 wire field")
            }
        }
    }
}

impl std::error::Error for V1Error {}

/// Whether serialized transaction bytes are v1, by the SIMD-0385
/// discriminator: byte 0 is 129. This is a format check only; it does
/// not sanitize the rest of the transaction.
pub fn is_v1_transaction(bytes: &[u8]) -> bool {
    bytes.first() == Some(&V1_VERSION_BYTE)
}

/// Detect the format of serialized transaction bytes.
///
/// Byte 0 equal to `0x81` is v1. Otherwise the legacy/v0 envelope is
/// assumed: a canonical compact-u16 signature count, that many 64-byte
/// signatures, then the message, whose first byte is a legacy header
/// byte (high bit clear) or `0x80` for v0. Any other versioned message
/// byte is [`V1Error::UnsupportedVersion`]. Detection is
/// prefix-only routing: it does not sanitize the message
/// body, enforce the size caps, or require a non-zero signature
/// count, so a detected format can still fail sanitization —
/// callers must always sanitize before trusting any field.
pub fn detect_transaction_version(bytes: &[u8]) -> Result<DetectedVersion, V1Error> {
    if bytes.is_empty() {
        return Err(V1Error::Empty);
    }
    if is_v1_transaction(bytes) {
        return Ok(DetectedVersion::V1);
    }
    let mut reader = Reader::new(bytes);
    let signature_count = reader.read_shortvec()? as usize;
    let signature_bytes = signature_count.saturating_mul(64);
    if reader.remaining() <= signature_bytes {
        // Need the signatures plus at least one message byte.
        return Err(V1Error::Truncated);
    }
    reader.skip(signature_bytes)?;
    let first_message_byte = reader.read_u8()?;
    if first_message_byte & 0x80 == 0 {
        Ok(DetectedVersion::Legacy)
    } else if first_message_byte == 0x80 {
        Ok(DetectedVersion::V0)
    } else {
        Err(V1Error::UnsupportedVersion(first_message_byte & 0x7f))
    }
}

/// Parse and sanitize a serialized v1 message (no signatures).
/// The input must be consumed exactly.
pub fn sanitize_v1_message(bytes: &[u8]) -> Result<MessageV1, V1Error> {
    check_size(bytes)?;
    let mut reader = Reader::new(bytes);
    let message = parse_message(&mut reader)?;
    if reader.remaining() != 0 {
        return Err(V1Error::TrailingBytes);
    }
    Ok(MessageV1 {
        message_bytes: bytes.to_vec(),
        ..message
    })
}

/// Parse and sanitize a serialized v1 transaction: the message, then
/// exactly `num_required_signatures` 64-byte signatures, then nothing.
pub fn sanitize_v1_transaction(bytes: &[u8]) -> Result<TransactionV1, V1Error> {
    check_size(bytes)?;
    let mut reader = Reader::new(bytes);
    let mut message = parse_message(&mut reader)?;
    message.message_bytes = bytes[..reader.pos].to_vec();
    let signature_count = message.header.num_required_signatures as usize;
    let mut signatures = Vec::with_capacity(signature_count);
    for _ in 0..signature_count {
        let mut signature = [0u8; 64];
        signature.copy_from_slice(reader.read_exact(64)?);
        signatures.push(signature);
    }
    if reader.remaining() != 0 {
        return Err(V1Error::TrailingBytes);
    }
    Ok(TransactionV1 {
        message,
        signatures,
        wire_bytes: bytes.to_vec(),
    })
}

fn check_size(bytes: &[u8]) -> Result<(), V1Error> {
    if bytes.is_empty() {
        return Err(V1Error::Empty);
    }
    if bytes.len() > MAX_V1_TRANSACTION_BYTES {
        return Err(V1Error::Oversized { len: bytes.len() });
    }
    Ok(())
}

/// Parse the message fields from `reader`, leaving it positioned at
/// the first signature byte (or at end of input for a bare message).
/// The returned message has empty `message_bytes`; callers fill it in.
fn parse_message(reader: &mut Reader<'_>) -> Result<MessageV1, V1Error> {
    let version_byte = reader.read_u8()?;
    if version_byte != V1_VERSION_BYTE {
        return Err(if version_byte & 0x80 != 0 {
            V1Error::UnsupportedVersion(version_byte & 0x7f)
        } else {
            V1Error::NotV1 {
                first_byte: version_byte,
            }
        });
    }
    let header = HeaderV1 {
        num_required_signatures: reader.read_u8()?,
        num_readonly_signed_accounts: reader.read_u8()?,
        num_readonly_unsigned_accounts: reader.read_u8()?,
    };
    let config_mask = reader.read_u32_le()?;
    let lifetime_specifier = reader.read_array32()?;
    let num_instructions = reader.read_u8()? as usize;
    let num_addresses = reader.read_u8()? as usize;

    // Header consistency and SIMD-0385 limits, before reading bodies
    // whose lengths these counts control.
    let required = header.num_required_signatures as usize;
    if header.num_readonly_signed_accounts as usize >= required {
        // Also covers required == 0: the fee payer would be readonly
        // or absent.
        return Err(V1Error::InvalidHeader(
            "num_readonly_signed_accounts must be less than num_required_signatures",
        ));
    }
    if required > MAX_V1_SIGNATURES {
        return Err(V1Error::TooManySignatures {
            count: required,
            max: MAX_V1_SIGNATURES,
        });
    }
    if num_addresses > MAX_V1_ADDRESSES {
        return Err(V1Error::TooManyAddresses {
            count: num_addresses,
            max: MAX_V1_ADDRESSES,
        });
    }
    if num_addresses < required + header.num_readonly_unsigned_accounts as usize {
        return Err(V1Error::InvalidHeader(
            "num_addresses is less than num_required_signatures + \
             num_readonly_unsigned_accounts",
        ));
    }
    if num_instructions > MAX_V1_INSTRUCTIONS {
        return Err(V1Error::TooManyInstructions {
            count: num_instructions,
            max: MAX_V1_INSTRUCTIONS,
        });
    }
    if num_instructions == 0 {
        return Err(V1Error::NoInstructions);
    }
    if config_mask & !CONFIG_MASK_KNOWN_BITS != 0 {
        return Err(V1Error::UnknownConfigBits { mask: config_mask });
    }
    let priority_bits = config_mask & CONFIG_MASK_PRIORITY_FEE;
    if priority_bits != 0 && priority_bits != CONFIG_MASK_PRIORITY_FEE {
        return Err(V1Error::PartialPriorityFeeBits { mask: config_mask });
    }

    let mut addresses = Vec::with_capacity(num_addresses);
    let mut seen_addresses = BTreeSet::new();
    for _ in 0..num_addresses {
        let address = reader.read_array32()?;
        if !seen_addresses.insert(address) {
            return Err(V1Error::DuplicateAddress);
        }
        addresses.push(address);
    }

    // Config values in ascending bit order; the priority fee occupies
    // the first two 4-byte slots as one u64.
    let mut config = TransactionConfigV1::default();
    if priority_bits == CONFIG_MASK_PRIORITY_FEE {
        config.priority_fee_lamports = Some(reader.read_u64_le()?);
    }
    if config_mask & CONFIG_MASK_COMPUTE_UNIT_LIMIT != 0 {
        config.compute_unit_limit = Some(reader.read_u32_le()?);
    }
    if config_mask & CONFIG_MASK_LOADED_ACCOUNTS_DATA_SIZE != 0 {
        config.loaded_accounts_data_size_limit = Some(reader.read_u32_le()?);
    }
    if config_mask & CONFIG_MASK_HEAP_SIZE != 0 {
        let heap_size = reader.read_u32_le()?;
        if !(MIN_HEAP_SIZE_BYTES..=MAX_HEAP_SIZE_BYTES).contains(&heap_size)
            || heap_size % 1024 != 0
        {
            return Err(V1Error::InvalidHeapSize { heap_size });
        }
        config.heap_size = Some(heap_size);
    }
    debug_assert_eq!(config.mask(), config_mask);

    // All instruction headers first, then all payloads.
    struct InstructionHeader {
        program_account_index: u8,
        num_accounts: usize,
        num_data_bytes: usize,
    }
    let mut instruction_headers = Vec::with_capacity(num_instructions);
    for _ in 0..num_instructions {
        let program_account_index = reader.read_u8()?;
        if program_account_index as usize >= num_addresses {
            return Err(V1Error::ProgramIndexOutOfRange {
                index: program_account_index,
                addresses: num_addresses,
            });
        }
        let num_accounts = reader.read_u8()? as usize;
        let num_data_bytes = reader.read_u16_le()? as usize;
        instruction_headers.push(InstructionHeader {
            program_account_index,
            num_accounts,
            num_data_bytes,
        });
    }
    let mut instructions = Vec::with_capacity(num_instructions);
    for instruction_header in instruction_headers {
        let account_indices = reader.read_exact(instruction_header.num_accounts)?.to_vec();
        for index in &account_indices {
            if *index as usize >= num_addresses {
                return Err(V1Error::AccountIndexOutOfRange {
                    index: *index,
                    addresses: num_addresses,
                });
            }
        }
        let data = reader
            .read_exact(instruction_header.num_data_bytes)?
            .to_vec();
        instructions.push(InstructionV1 {
            program_account_index: instruction_header.program_account_index,
            account_indices,
            data,
        });
    }

    Ok(MessageV1 {
        header,
        config_mask,
        config,
        lifetime_specifier,
        addresses,
        instructions,
        message_bytes: Vec::new(),
    })
}

/// Encode a v1 message from its parts. The result is run back through
/// [`sanitize_v1_message`], so an `Ok` result is always a sanitized
/// message and every rule above applies to the inputs (duplicate
/// addresses, header consistency, limits, heap size, index ranges).
pub fn encode_v1_message(
    header: &HeaderV1,
    config: &TransactionConfigV1,
    lifetime_specifier: &[u8; 32],
    addresses: &[[u8; 32]],
    instructions: &[InstructionV1],
) -> Result<Vec<u8>, V1Error> {
    let num_instructions = u8::try_from(instructions.len())
        .map_err(|_| V1Error::EncodeFieldTooLarge("instruction count"))?;
    let num_addresses =
        u8::try_from(addresses.len()).map_err(|_| V1Error::EncodeFieldTooLarge("address count"))?;
    // Field-width checks first (lengths only, no copying), so the
    // established EncodeFieldTooLarge precedence is preserved.
    for instruction in instructions {
        u8::try_from(instruction.account_indices.len())
            .map_err(|_| V1Error::EncodeFieldTooLarge("instruction account count"))?;
        u16::try_from(instruction.data.len())
            .map_err(|_| V1Error::EncodeFieldTooLarge("instruction data length"))?;
    }
    // Total-size pre-check before copying any address/instruction
    // data into the output: an attacker-sized part is
    // rejected from lengths alone, without allocating its copy.
    // Layout: fixed prefix, 32/address, config fields, 4-byte
    // instruction headers, then account indices + data.
    let config_bytes = usize::from(config.priority_fee_lamports.is_some()) * 8
        + usize::from(config.compute_unit_limit.is_some()) * 4
        + usize::from(config.loaded_accounts_data_size_limit.is_some()) * 4
        + usize::from(config.heap_size.is_some()) * 4;
    let mut total = V1_FIXED_PREFIX_BYTES
        .saturating_add(addresses.len().saturating_mul(32))
        .saturating_add(config_bytes)
        .saturating_add(instructions.len().saturating_mul(4));
    for instruction in instructions {
        total = total
            .saturating_add(instruction.account_indices.len())
            .saturating_add(instruction.data.len());
    }
    if total > MAX_V1_TRANSACTION_BYTES {
        return Err(V1Error::Oversized { len: total });
    }
    let mut out = vec![
        V1_VERSION_BYTE,
        header.num_required_signatures,
        header.num_readonly_signed_accounts,
        header.num_readonly_unsigned_accounts,
    ];
    out.extend_from_slice(&config.mask().to_le_bytes());
    out.extend_from_slice(lifetime_specifier);
    out.push(num_instructions);
    out.push(num_addresses);
    for address in addresses {
        out.extend_from_slice(address);
    }
    if let Some(priority_fee) = config.priority_fee_lamports {
        out.extend_from_slice(&priority_fee.to_le_bytes());
    }
    if let Some(limit) = config.compute_unit_limit {
        out.extend_from_slice(&limit.to_le_bytes());
    }
    if let Some(limit) = config.loaded_accounts_data_size_limit {
        out.extend_from_slice(&limit.to_le_bytes());
    }
    if let Some(heap_size) = config.heap_size {
        out.extend_from_slice(&heap_size.to_le_bytes());
    }
    for instruction in instructions {
        let num_accounts = u8::try_from(instruction.account_indices.len())
            .map_err(|_| V1Error::EncodeFieldTooLarge("instruction account count"))?;
        let num_data_bytes = u16::try_from(instruction.data.len())
            .map_err(|_| V1Error::EncodeFieldTooLarge("instruction data length"))?;
        out.push(instruction.program_account_index);
        out.push(num_accounts);
        out.extend_from_slice(&num_data_bytes.to_le_bytes());
    }
    for instruction in instructions {
        out.extend_from_slice(&instruction.account_indices);
        out.extend_from_slice(&instruction.data);
    }
    sanitize_v1_message(&out)?;
    Ok(out)
}

/// Build a serialized v1 transaction from message bytes and trailing
/// signatures. This only concatenates; validate the result with
/// [`sanitize_v1_transaction`] (signature count must match the header).
/// It does not check the 4,096-byte maximum; see
/// [`encode_v1_transaction_checked`].
pub fn encode_v1_transaction(message_bytes: &[u8], signatures: &[[u8; 64]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message_bytes.len() + signatures.len() * 64);
    out.extend_from_slice(message_bytes);
    for signature in signatures {
        out.extend_from_slice(signature);
    }
    out
}

/// Fallible [`encode_v1_transaction`]: errors
/// instead of emitting an oversized transaction sanitize would
/// reject, when message + signatures exceed
/// [`MAX_V1_TRANSACTION_BYTES`].
pub fn encode_v1_transaction_checked(
    message_bytes: &[u8],
    signatures: &[[u8; 64]],
) -> Result<Vec<u8>, V1Error> {
    let total = message_bytes
        .len()
        .saturating_add(signatures.len().saturating_mul(64));
    if total > MAX_V1_TRANSACTION_BYTES {
        return Err(V1Error::Oversized { len: total });
    }
    Ok(encode_v1_transaction(message_bytes, signatures))
}

/// Byte cursor for wire parsing. Every read is bounds-checked and maps
/// short input to [`V1Error::Truncated`].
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

    fn read_u8(&mut self) -> Result<u8, V1Error> {
        let byte = *self.bytes.get(self.pos).ok_or(V1Error::Truncated)?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], V1Error> {
        if self.remaining() < len {
            return Err(V1Error::Truncated);
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn skip(&mut self, len: usize) -> Result<(), V1Error> {
        self.read_exact(len)?;
        Ok(())
    }

    fn read_array32(&mut self) -> Result<[u8; 32], V1Error> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.read_exact(32)?);
        Ok(out)
    }

    fn read_u16_le(&mut self) -> Result<u16, V1Error> {
        let bytes = self.read_exact(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32_le(&mut self) -> Result<u32, V1Error> {
        let bytes = self.read_exact(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64_le(&mut self) -> Result<u64, V1Error> {
        let bytes = self.read_exact(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(array))
    }

    /// Read a canonical compact-u16 (shortvec), used only to locate
    /// the message inside a legacy/v0 envelope during detection.
    fn read_shortvec(&mut self) -> Result<u16, V1Error> {
        let mut value: u32 = 0;
        for group in 0..3 {
            let byte = self.read_u8()?;
            let low = byte & 0x7f;
            if group == 2 && (byte & 0x80 != 0 || low > 0x03) {
                return Err(V1Error::ShortVecOverflow);
            }
            value |= (low as u32) << (7 * group);
            if byte & 0x80 == 0 {
                if group > 0 && low == 0 {
                    return Err(V1Error::NonCanonicalShortVec);
                }
                return Ok(value as u16);
            }
        }
        Err(V1Error::ShortVecOverflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn header(required: u8, readonly_signed: u8, readonly_unsigned: u8) -> HeaderV1 {
        HeaderV1 {
            num_required_signatures: required,
            num_readonly_signed_accounts: readonly_signed,
            num_readonly_unsigned_accounts: readonly_unsigned,
        }
    }

    /// Payer (writable signer), recipient (writable), System Program
    /// (readonly unsigned); one transfer-shaped instruction.
    fn sample_addresses() -> Vec<[u8; 32]> {
        vec![key(1), key(2), [0; 32]]
    }

    fn sample_instruction() -> InstructionV1 {
        let mut data = 2u32.to_le_bytes().to_vec();
        data.extend_from_slice(&1_000u64.to_le_bytes());
        InstructionV1 {
            program_account_index: 2,
            account_indices: vec![0, 1],
            data,
        }
    }

    fn sample_config() -> TransactionConfigV1 {
        TransactionConfigV1 {
            priority_fee_lamports: None,
            compute_unit_limit: Some(10_000),
            loaded_accounts_data_size_limit: Some(65_536),
            heap_size: None,
        }
    }

    fn sample_message_bytes() -> Vec<u8> {
        encode_v1_message(
            &header(1, 0, 1),
            &sample_config(),
            &[9; 32],
            &sample_addresses(),
            &[sample_instruction()],
        )
        .unwrap()
    }

    #[test]
    fn golden_layout_bytes() {
        // Hand-built from the SIMD-0385 field order, independent of
        // the encoder: mask 0x0c (bits 2+3), config values after the
        // addresses, instruction header before its payload.
        let mut golden = vec![0x81, 1, 0, 1];
        golden.extend_from_slice(&0x0cu32.to_le_bytes());
        golden.extend_from_slice(&[9; 32]);
        golden.push(1); // NumInstructions
        golden.push(3); // NumAddresses
        golden.extend_from_slice(&key(1));
        golden.extend_from_slice(&key(2));
        golden.extend_from_slice(&[0; 32]);
        golden.extend_from_slice(&10_000u32.to_le_bytes());
        golden.extend_from_slice(&65_536u32.to_le_bytes());
        golden.extend_from_slice(&[2, 2, 12, 0]); // program, accounts, data len u16 LE
        golden.extend_from_slice(&[0, 1]); // account indices
        golden.extend_from_slice(&2u32.to_le_bytes());
        golden.extend_from_slice(&1_000u64.to_le_bytes());

        assert_eq!(golden.len(), 42 + 96 + 8 + 4 + 14);
        assert_eq!(sample_message_bytes(), golden);

        let message = sanitize_v1_message(&golden).unwrap();
        assert_eq!(message.header, header(1, 0, 1));
        assert_eq!(message.config_mask, 0x0c);
        assert_eq!(message.config, sample_config());
        assert_eq!(message.lifetime_specifier, [9; 32]);
        assert_eq!(message.addresses, sample_addresses());
        assert_eq!(message.instructions, vec![sample_instruction()]);
        assert_eq!(message.message_bytes, golden);
        assert_eq!(message.fee_payer(), key(1));
        assert_eq!(message.signer_addresses(), &[key(1)]);
    }

    #[test]
    fn transaction_signatures_at_tail() {
        let message_bytes = sample_message_bytes();
        let wire = encode_v1_transaction(&message_bytes, &[[7; 64]]);
        let tx = sanitize_v1_transaction(&wire).unwrap();
        assert_eq!(tx.wire_bytes, wire);
        assert_eq!(tx.signatures, vec![[7; 64]]);
        assert_eq!(tx.message.message_bytes, message_bytes);
        // No signature-count prefix: byte 0 is the version byte and
        // the final 64 bytes are the signature.
        assert_eq!(wire[0], 0x81);
        assert_eq!(&wire[wire.len() - 64..], &[7; 64]);

        // Missing signature bytes truncate; an extra signature is
        // trailing data (count comes from the header alone).
        assert_eq!(
            sanitize_v1_transaction(&message_bytes),
            Err(V1Error::Truncated)
        );
        let mut extra = wire.clone();
        extra.extend_from_slice(&[8; 64]);
        assert_eq!(sanitize_v1_transaction(&extra), Err(V1Error::TrailingBytes));
        let mut trailing = message_bytes.clone();
        trailing.push(0);
        assert_eq!(sanitize_v1_message(&trailing), Err(V1Error::TrailingBytes));
    }

    #[test]
    fn version_detection() {
        assert!(is_v1_transaction(&sample_message_bytes()));
        assert!(!is_v1_transaction(&[1, 0, 1]));
        assert!(!is_v1_transaction(&[]));
        assert_eq!(
            detect_transaction_version(&encode_v1_transaction(&sample_message_bytes(), &[[7; 64]])),
            Ok(DetectedVersion::V1)
        );

        // Legacy envelope: count, signature, header byte with the
        // high bit clear. V0 envelope: same, message starts 0x80.
        let mut legacy = vec![1];
        legacy.extend_from_slice(&[7; 64]);
        legacy.extend_from_slice(&[1, 0, 1]);
        assert_eq!(
            detect_transaction_version(&legacy),
            Ok(DetectedVersion::Legacy)
        );
        let mut v0 = vec![1];
        v0.extend_from_slice(&[7; 64]);
        v0.extend_from_slice(&[0x80, 1, 0, 1]);
        assert_eq!(detect_transaction_version(&v0), Ok(DetectedVersion::V0));

        // A versioned message byte for version 2 in the old envelope.
        let mut v2 = vec![1];
        v2.extend_from_slice(&[7; 64]);
        v2.push(0x82);
        assert_eq!(
            detect_transaction_version(&v2),
            Err(V1Error::UnsupportedVersion(2))
        );
        assert_eq!(detect_transaction_version(&[]), Err(V1Error::Empty));
        assert_eq!(
            detect_transaction_version(&[1, 7, 7]),
            Err(V1Error::Truncated)
        );
        assert_eq!(
            detect_transaction_version(&[0x81, 0x00]),
            Ok(DetectedVersion::V1),
            "byte 0 = 0x81 is the v1 discriminator, not a shortvec"
        );
    }

    #[test]
    fn wrong_version_byte_rejected() {
        for (byte, expected) in [
            (0x80, V1Error::UnsupportedVersion(0)),
            (0x82, V1Error::UnsupportedVersion(2)),
            (0x01, V1Error::NotV1 { first_byte: 0x01 }),
        ] {
            let mut bytes = sample_message_bytes();
            bytes[0] = byte;
            assert_eq!(sanitize_v1_message(&bytes), Err(expected));
        }
    }

    #[test]
    fn all_config_fields_and_absent_defaults() {
        let config = TransactionConfigV1 {
            priority_fee_lamports: Some(5_000),
            compute_unit_limit: Some(200_000),
            loaded_accounts_data_size_limit: Some(64 * 1024 * 1024),
            heap_size: Some(64 * 1024),
        };
        assert_eq!(config.mask(), 0b11111);
        let bytes = encode_v1_message(
            &header(1, 0, 1),
            &config,
            &[9; 32],
            &sample_addresses(),
            &[sample_instruction()],
        )
        .unwrap();
        let message = sanitize_v1_message(&bytes).unwrap();
        assert_eq!(message.config, config);
        assert_eq!(message.config_mask, 0b11111);
        // Priority fee is the first config value: 8-byte LE u64 right
        // after the addresses (offset 42 + 3*32 = 138).
        assert_eq!(&bytes[138..146], &5_000u64.to_le_bytes());

        let empty = TransactionConfigV1::default();
        assert_eq!(empty.mask(), 0);
        assert_eq!(empty.effective_priority_fee_lamports(), 0);
        assert_eq!(empty.effective_compute_unit_limit(), 0);
        assert_eq!(empty.effective_loaded_accounts_data_size_limit(), 0);
        assert_eq!(empty.effective_heap_size(), 32 * 1024);
        let bytes = encode_v1_message(
            &header(1, 0, 1),
            &empty,
            &[9; 32],
            &sample_addresses(),
            &[sample_instruction()],
        )
        .unwrap();
        assert_eq!(sanitize_v1_message(&bytes).unwrap().config, empty);
    }

    #[test]
    fn config_value_order_skips_absent_fields() {
        // Only priority fee and heap size: values are u64 then u32,
        // with no slots for the absent middle fields.
        let config = TransactionConfigV1 {
            priority_fee_lamports: Some(0x0102_0304_0506_0708),
            heap_size: Some(MAX_HEAP_SIZE_BYTES),
            ..Default::default()
        };
        assert_eq!(config.mask(), 0b10011);
        let bytes = encode_v1_message(
            &header(1, 0, 1),
            &config,
            &[9; 32],
            &sample_addresses(),
            &[sample_instruction()],
        )
        .unwrap();
        assert_eq!(&bytes[138..146], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&bytes[146..150], &MAX_HEAP_SIZE_BYTES.to_le_bytes());
        assert_eq!(sanitize_v1_message(&bytes).unwrap().config, config);
    }

    #[test]
    fn unknown_and_partial_config_bits_rejected() {
        for (mask, expected) in [
            (
                0b00001u32,
                V1Error::PartialPriorityFeeBits { mask: 0b00001 },
            ),
            (0b00010, V1Error::PartialPriorityFeeBits { mask: 0b00010 }),
            (0b100000, V1Error::UnknownConfigBits { mask: 0b100000 }),
            (
                0x8000_0000,
                V1Error::UnknownConfigBits { mask: 0x8000_0000 },
            ),
            // Unknown bits win over partial priority bits: the
            // positional values cannot be sized at all.
            (0b100001, V1Error::UnknownConfigBits { mask: 0b100001 }),
        ] {
            let mut bytes = sample_message_bytes();
            bytes[4..8].copy_from_slice(&mask.to_le_bytes());
            assert_eq!(sanitize_v1_message(&bytes), Err(expected), "mask {mask:#x}");
        }
    }

    #[test]
    fn heap_size_bounds() {
        for (heap_size, valid) in [
            (MIN_HEAP_SIZE_BYTES, true),
            (MAX_HEAP_SIZE_BYTES, true),
            (33 * 1024, true),
            (MIN_HEAP_SIZE_BYTES - 1024, false),
            (MAX_HEAP_SIZE_BYTES + 1024, false),
            (MIN_HEAP_SIZE_BYTES + 1, false),
            (0, false),
        ] {
            let config = TransactionConfigV1 {
                heap_size: Some(heap_size),
                ..Default::default()
            };
            let result = encode_v1_message(
                &header(1, 0, 1),
                &config,
                &[9; 32],
                &sample_addresses(),
                &[sample_instruction()],
            );
            if valid {
                assert!(result.is_ok(), "heap {heap_size} must be accepted");
            } else {
                assert_eq!(result, Err(V1Error::InvalidHeapSize { heap_size }));
            }
        }
    }

    #[test]
    fn header_consistency_rules() {
        let cases = [
            header(0, 0, 1), // no required signatures
            header(1, 1, 1), // fee payer readonly
            header(2, 2, 0), // all signers readonly
            header(1, 0, 3), // addresses < required + readonly unsigned
            header(3, 0, 1), // same, via required count
        ];
        for bad in cases {
            let result = encode_v1_message(
                &bad,
                &TransactionConfigV1::default(),
                &[9; 32],
                &sample_addresses(),
                &[sample_instruction()],
            );
            assert!(
                matches!(result, Err(V1Error::InvalidHeader(_))),
                "header {bad:?} must be rejected, got {result:?}"
            );
        }
    }

    #[test]
    fn signer_and_writable_layout() {
        // Two signers (second readonly), one writable unsigned, one
        // readonly unsigned.
        let bytes = encode_v1_message(
            &header(2, 1, 1),
            &TransactionConfigV1::default(),
            &[9; 32],
            &[key(1), key(2), key(3), key(4)],
            &[InstructionV1 {
                program_account_index: 3,
                account_indices: vec![0, 2],
                data: vec![1],
            }],
        )
        .unwrap();
        let message = sanitize_v1_message(&bytes).unwrap();
        assert_eq!(message.signer_addresses(), &[key(1), key(2)]);
        let writable: Vec<bool> = (0..4).map(|i| message.is_writable_index(i)).collect();
        assert_eq!(writable, vec![true, false, true, false]);
        let signer: Vec<bool> = (0..4).map(|i| message.is_signer_index(i)).collect();
        assert_eq!(signer, vec![true, true, false, false]);
        assert!(!message.is_writable_index(4));
        assert!(!message.is_signer_index(4));
    }

    #[test]
    fn duplicate_address_rejected() {
        let result = encode_v1_message(
            &header(1, 0, 1),
            &TransactionConfigV1::default(),
            &[9; 32],
            &[key(1), key(1), [0; 32]],
            &[sample_instruction()],
        );
        assert_eq!(result, Err(V1Error::DuplicateAddress));
    }

    #[test]
    fn instruction_index_ranges() {
        let bad_program = encode_v1_message(
            &header(1, 0, 1),
            &TransactionConfigV1::default(),
            &[9; 32],
            &sample_addresses(),
            &[InstructionV1 {
                program_account_index: 3,
                account_indices: vec![0],
                data: vec![],
            }],
        );
        assert_eq!(
            bad_program,
            Err(V1Error::ProgramIndexOutOfRange {
                index: 3,
                addresses: 3
            })
        );
        let bad_account = encode_v1_message(
            &header(1, 0, 1),
            &TransactionConfigV1::default(),
            &[9; 32],
            &sample_addresses(),
            &[InstructionV1 {
                program_account_index: 2,
                account_indices: vec![0, 3],
                data: vec![],
            }],
        );
        assert_eq!(
            bad_account,
            Err(V1Error::AccountIndexOutOfRange {
                index: 3,
                addresses: 3
            })
        );
    }

    #[test]
    fn multiple_instructions_headers_then_payloads() {
        let first = InstructionV1 {
            program_account_index: 2,
            account_indices: vec![0],
            data: vec![0xaa, 0xbb],
        };
        let second = InstructionV1 {
            program_account_index: 2,
            account_indices: vec![1, 0],
            data: vec![0xcc],
        };
        let bytes = encode_v1_message(
            &header(1, 0, 1),
            &TransactionConfigV1::default(),
            &[9; 32],
            &sample_addresses(),
            &[first.clone(), second.clone()],
        )
        .unwrap();
        // After prefix + addresses: both 4-byte headers, then both
        // payloads (indices then data, per instruction).
        let tail = &bytes[V1_FIXED_PREFIX_BYTES + 96..];
        assert_eq!(tail, &[2, 1, 2, 0, 2, 2, 1, 0, 0, 0xaa, 0xbb, 1, 0, 0xcc]);
        let message = sanitize_v1_message(&bytes).unwrap();
        assert_eq!(message.instructions, vec![first, second]);
    }

    #[test]
    fn limits_enforced() {
        // 13 required signatures (addresses enough to pass the
        // header-consistency check first).
        let many_keys: Vec<[u8; 32]> = (0..20).map(key).collect();
        let result = encode_v1_message(
            &header(13, 0, 1),
            &TransactionConfigV1::default(),
            &[9; 32],
            &many_keys,
            &[InstructionV1 {
                program_account_index: 19,
                account_indices: vec![0],
                data: vec![],
            }],
        );
        assert_eq!(
            result,
            Err(V1Error::TooManySignatures {
                count: 13,
                max: MAX_V1_SIGNATURES
            })
        );

        // 65 addresses; 64 is accepted.
        let keys_65: Vec<[u8; 32]> = (0..65).map(key).collect();
        let ix = InstructionV1 {
            program_account_index: 64,
            account_indices: vec![0],
            data: vec![],
        };
        assert_eq!(
            encode_v1_message(
                &header(1, 0, 1),
                &TransactionConfigV1::default(),
                &[9; 32],
                &keys_65,
                &[ix]
            ),
            Err(V1Error::TooManyAddresses {
                count: 65,
                max: MAX_V1_ADDRESSES
            })
        );
        let keys_64: Vec<[u8; 32]> = (0..64).map(key).collect();
        assert!(
            encode_v1_message(
                &header(1, 0, 1),
                &TransactionConfigV1::default(),
                &[9; 32],
                &keys_64,
                &[InstructionV1 {
                    program_account_index: 63,
                    account_indices: vec![0],
                    data: vec![],
                }]
            )
            .is_ok()
        );

        // 65 instructions; 64 is accepted; 0 is rejected locally.
        let one_ix = sample_instruction();
        assert_eq!(
            encode_v1_message(
                &header(1, 0, 1),
                &TransactionConfigV1::default(),
                &[9; 32],
                &sample_addresses(),
                &vec![one_ix.clone(); 65]
            ),
            Err(V1Error::TooManyInstructions {
                count: 65,
                max: MAX_V1_INSTRUCTIONS
            })
        );
        assert!(
            encode_v1_message(
                &header(1, 0, 1),
                &TransactionConfigV1::default(),
                &[9; 32],
                &sample_addresses(),
                &vec![one_ix; 64]
            )
            .is_ok()
        );
        assert_eq!(
            encode_v1_message(
                &header(1, 0, 1),
                &TransactionConfigV1::default(),
                &[9; 32],
                &sample_addresses(),
                &[]
            ),
            Err(V1Error::NoInstructions)
        );
    }

    #[test]
    fn size_limit_exact_boundary() {
        // Grow instruction data so the whole transaction (message +
        // one signature) is exactly 4096 bytes: accepted. One more
        // byte: oversized before any parsing.
        let build = |data_len: usize| {
            encode_v1_message(
                &header(1, 0, 1),
                &TransactionConfigV1::default(),
                &[9; 32],
                &sample_addresses(),
                &[InstructionV1 {
                    program_account_index: 2,
                    account_indices: vec![0, 1],
                    data: vec![0x5a; data_len],
                }],
            )
            .unwrap()
        };
        let base_len = build(0).len();
        let message = build(MAX_V1_TRANSACTION_BYTES - 64 - base_len);
        let wire = encode_v1_transaction(&message, &[[7; 64]]);
        assert_eq!(wire.len(), MAX_V1_TRANSACTION_BYTES);
        assert!(sanitize_v1_transaction(&wire).is_ok());

        let mut oversized = wire.clone();
        oversized.push(0);
        assert_eq!(
            sanitize_v1_transaction(&oversized),
            Err(V1Error::Oversized {
                len: MAX_V1_TRANSACTION_BYTES + 1
            })
        );
        assert_eq!(sanitize_v1_transaction(&[]), Err(V1Error::Empty));
        assert_eq!(sanitize_v1_message(&[]), Err(V1Error::Empty));
    }

    #[test]
    fn truncated_at_every_field_boundary() {
        let wire = encode_v1_transaction(&sample_message_bytes(), &[[7; 64]]);
        // Every proper prefix of a valid transaction is truncated
        // (never accepted, never a different error): counts and
        // lengths are all fixed-width, so no prefix can re-parse as
        // a shorter valid transaction.
        for len in 1..wire.len() {
            assert_eq!(
                sanitize_v1_transaction(&wire[..len]),
                Err(V1Error::Truncated),
                "prefix of {len} bytes"
            );
        }
    }

    #[test]
    fn encoder_field_widths() {
        // 256 account indices do not fit the u8 count field.
        let result = encode_v1_message(
            &header(1, 0, 1),
            &TransactionConfigV1::default(),
            &[9; 32],
            &sample_addresses(),
            &[InstructionV1 {
                program_account_index: 2,
                account_indices: vec![0; 256],
                data: vec![],
            }],
        );
        assert_eq!(
            result,
            Err(V1Error::EncodeFieldTooLarge("instruction account count"))
        );
        // Data longer than u16::MAX does not fit the header field.
        let result = encode_v1_message(
            &header(1, 0, 1),
            &TransactionConfigV1::default(),
            &[9; 32],
            &sample_addresses(),
            &[InstructionV1 {
                program_account_index: 2,
                account_indices: vec![0],
                data: vec![0; u16::MAX as usize + 1],
            }],
        );
        assert_eq!(
            result,
            Err(V1Error::EncodeFieldTooLarge("instruction data length"))
        );
    }

    #[test]
    fn manually_constructed_empty_message_fee_payer_does_not_panic() {
        let message = MessageV1 {
            header: header(0, 0, 0),
            config_mask: 0,
            config: TransactionConfigV1::default(),
            lifetime_specifier: [0; 32],
            addresses: vec![],
            instructions: vec![],
            message_bytes: vec![],
        };
        assert_eq!(message.fee_payer(), [0; 32]);
        assert!(message.signer_addresses().is_empty());
    }

    #[test]
    fn a4_21_checked_v1_transaction_rejects_oversized() {
        let message = vec![0x81u8; MAX_V1_TRANSACTION_BYTES];
        assert_eq!(
            encode_v1_transaction_checked(&message, &[[7; 64]]),
            Err(V1Error::Oversized {
                len: MAX_V1_TRANSACTION_BYTES + 64
            })
        );
        let small = vec![0x81u8; 100];
        assert_eq!(
            encode_v1_transaction_checked(&small, &[[7; 64]]).unwrap(),
            encode_v1_transaction(&small, &[[7; 64]])
        );
    }
}
