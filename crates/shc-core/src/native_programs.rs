//! Native / precompile program instruction shapes: parse and classify,
//! never execute.
//!
//! # In simple words
//!
//! Example from the measured devnet sample (`docs/ARCHITECTURE.md`,
//! 2026-12-16): 124 of 127 transactions were uncovered. 15 of those
//! transactions invoked the upgradeable BPF loader and 6 invoked the
//! Ed25519 signature-verification precompile. Before this module,
//! replay could only say "unsupported program" for both. Now it can
//! say exactly *what shape* each such instruction is — for example
//! "loader `Write` at offset 4096 with 900 bytes" or "Ed25519
//! precompile, 1 signature, self-contained, strict verification
//! passed". That is classification, not coverage: **no transaction
//! becomes covered or executed because of this module**, and a
//! transaction that also calls an application program stays uncovered
//! for that program. The accounting helpers at the bottom keep those
//! two counts in separate fields so they cannot be conflated.
//!
//! # What is modelled
//!
//! - **Ed25519 precompile** (`Ed25519SigVerify111…`): strict parsing
//!   of the count + 14-byte offset records, bounds-checked resolution
//!   of signature / public-key / message slices (including
//!   cross-instruction references), and signature verification with
//!   the established `ed25519-dalek` primitive already used by
//!   [`crate::auth`] (`verify_strict`). Strict verification is a
//!   *subset* of canonical acceptance: weak/small-order keys and
//!   malleable encodings are rejected here even where a canonical
//!   verifier might accept them, so a pass here is strong evidence
//!   and a failure is labelled strict-subset failure, not a canonical
//!   verdict.
//! - **Secp256k1 precompile** (`KeccakSecp256k1…`): strict parsing of
//!   the count + 11-byte offset records and bounds/shape checks only.
//!   No secp256k1/keccak primitive is a dependency of this crate, so
//!   **no signature verification is claimed** — parse + label only,
//!   rather than custom cryptography.
//! - **Upgradeable BPF loader (discriminants 0–9, incl. `Migrate`
//!   and `ExtendProgramChecked`), Vote (0–19), Stake (0–17),
//!   Address Lookup Table (0–4)**: instruction classification by
//!   exact bincode discriminant
//!   (little-endian `u32` variant index) with strict fixed-shape
//!   payload length checks where the payload layout is fixed.
//!   Variable payloads (votes, tower sync, seeds) are bounded and
//!   measured, not decoded. No state transition is modelled.
//! - **Config program**: it has no discriminant; its single implicit
//!   "store" instruction is a bincode `ConfigKeys` list
//!   (`u64` count, then `(pubkey, bool)` pairs) followed by arbitrary
//!   config data. That shape is parsed strictly; nothing is stored.
//!
//! # Sources for discriminants and layouts
//!
//! Variant order below is the declaration order of the canonical
//! instruction enums, which is what bincode serializes as the `u32`
//! discriminant: `UpgradeableLoaderInstruction`
//! (solana-loader-v3-interface), `VoteInstruction`
//! (solana-vote-program), `StakeInstruction` (solana-program stake
//! interface), `ProgramInstruction` (solana-address-lookup-table-
//! program), `Ed25519SignatureOffsets` (solana-ed25519-program:
//! 2-byte header, 14-byte records, `u16::MAX` = current instruction),
//! `SecpSignatureOffsets` (solana-secp256k1-program: 1-byte header,
//! 11-byte records, `u8::MAX` = current instruction, 65-byte
//! signature+recovery-id, 20-byte Ethereum address), and
//! `ConfigKeys` (solana-config-program). Newer variants that are
//! feature-gated on some cluster (for example Vote `TowerSync`,
//! Stake `MoveStake`) are classified by name; classification says
//! nothing about whether the variant is activated anywhere.
//! Unknown discriminants classify as unknown — never guessed.
//!
//! # Strict decode/validation layer (validator-ready models)
//!
//! (internal-12-16) noted that
//! variable-length Vote payloads were classified by discriminant +
//! minimum length only, so a malformed payload with enough bytes
//! got a named shape, and that zero-entry precompiles return
//! `Ok(0)`, which a careless `is_ok()` caller reads as "verified".
//! The `decode_*_strict` / `validate_*_strict` functions at the
//! bottom of this module close that gap for the shapes whose wire
//! layout is pinned above: exact consumption (trailing bytes
//! rejected), decoded fields retained, and model rules (monotonic
//! vote slots/lockouts, commission ≤ 100, non-zero stake amounts,
//! no duplicate config keys or lookup-table addresses, secp256k1
//! `r`/`s` scalar range, non-empty precompiles, referenced slices
//! not pointing into the precompile header/records). Rules marked
//! "model" are a strict subset of canonical acceptance, exactly
//! like Ed25519 `verify_strict`: a pass is strong evidence, a
//! failure is **not** a canonical verdict. Kinds whose layout is
//! not pinned here (for example Vote compact/seed variants) return
//! an explicitly shape-only model, never a decoded claim. Nothing
//! in this layer executes an instruction, checks accounts, or
//! makes a transaction covered; [`StrictNativeValidation::EXECUTED`]
//! is structurally `false`. The positional account-shape models at
//! the bottom (upgradeable loader, and Address Lookup
//! Table) check presented account ids/flags only — still no
//! account state, execution, or coverage.
//!
//! # Bounds
//!
//! Every parser is total: no panics, checked arithmetic, and input
//! over [`MAX_CLASSIFY_DATA_BYTES`] is refused before parsing. That
//! cap is a local classification bound, not a canonical limit.

use std::fmt;

use crate::auth::verify_signature;

/// Local bound on instruction data this module will parse. Real
/// transaction instruction data is far smaller; the cap exists so a
/// hostile or corrupt bundle cannot force unbounded work.
pub const MAX_CLASSIFY_DATA_BYTES: usize = 1_048_576;

// ---------------------------------------------------------------------------
// Program ids (base58 spelling and raw bytes, as in memo_program.rs)
// ---------------------------------------------------------------------------

/// Ed25519 signature-verification precompile id.
pub const ED25519_PROGRAM_ID_BASE58: &str = "Ed25519SigVerify111111111111111111111111111";
pub const ED25519_PROGRAM_ID: [u8; 32] = [
    3, 125, 70, 214, 124, 147, 251, 190, 18, 249, 66, 143, 131, 141, 64, 255, 5, 112, 116, 73, 39,
    244, 138, 100, 252, 202, 112, 68, 128, 0, 0, 0,
];

/// Secp256k1 (Keccak) signature-verification precompile id.
pub const SECP256K1_PROGRAM_ID_BASE58: &str = "KeccakSecp256k11111111111111111111111111111";
pub const SECP256K1_PROGRAM_ID: [u8; 32] = [
    4, 198, 252, 32, 240, 80, 204, 240, 85, 132, 215, 33, 28, 159, 140, 245, 158, 193, 71, 133,
    187, 22, 106, 30, 40, 48, 232, 18, 32, 0, 0, 0,
];

/// Upgradeable BPF loader (loader v3) id.
pub const BPF_LOADER_UPGRADEABLE_PROGRAM_ID_BASE58: &str =
    "BPFLoaderUpgradeab1e11111111111111111111111";
pub const BPF_LOADER_UPGRADEABLE_PROGRAM_ID: [u8; 32] = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
];

/// Vote program id.
pub const VOTE_PROGRAM_ID_BASE58: &str = "Vote111111111111111111111111111111111111111";
pub const VOTE_PROGRAM_ID: [u8; 32] = [
    7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209,
    16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
];

/// Stake program id.
pub const STAKE_PROGRAM_ID_BASE58: &str = "Stake11111111111111111111111111111111111111";
pub const STAKE_PROGRAM_ID: [u8; 32] = [
    6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138,
    120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
];

/// Config program id.
pub const CONFIG_PROGRAM_ID_BASE58: &str = "Config1111111111111111111111111111111111111";
pub const CONFIG_PROGRAM_ID: [u8; 32] = [
    3, 6, 74, 163, 0, 47, 116, 220, 200, 110, 67, 49, 15, 12, 5, 42, 248, 197, 218, 39, 246, 16,
    64, 25, 163, 35, 239, 160, 0, 0, 0, 0,
];

/// Address Lookup Table program id.
pub const ADDRESS_LOOKUP_TABLE_PROGRAM_ID_BASE58: &str =
    "AddressLookupTab1e1111111111111111111111111";
pub const ADDRESS_LOOKUP_TABLE_PROGRAM_ID: [u8; 32] = [
    2, 119, 166, 175, 151, 51, 155, 122, 200, 141, 24, 146, 201, 4, 70, 245, 0, 2, 48, 146, 102,
    246, 46, 83, 193, 24, 36, 73, 130, 0, 0, 0,
];

/// A native/precompile program this module can classify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NativeProgram {
    Ed25519Precompile,
    Secp256k1Precompile,
    BpfLoaderUpgradeable,
    Vote,
    Stake,
    Config,
    AddressLookupTable,
}

impl NativeProgram {
    /// All modelled programs, in declaration order.
    pub const ALL: [NativeProgram; 7] = [
        NativeProgram::Ed25519Precompile,
        NativeProgram::Secp256k1Precompile,
        NativeProgram::BpfLoaderUpgradeable,
        NativeProgram::Vote,
        NativeProgram::Stake,
        NativeProgram::Config,
        NativeProgram::AddressLookupTable,
    ];

    pub fn program_id(self) -> [u8; 32] {
        match self {
            NativeProgram::Ed25519Precompile => ED25519_PROGRAM_ID,
            NativeProgram::Secp256k1Precompile => SECP256K1_PROGRAM_ID,
            NativeProgram::BpfLoaderUpgradeable => BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
            NativeProgram::Vote => VOTE_PROGRAM_ID,
            NativeProgram::Stake => STAKE_PROGRAM_ID,
            NativeProgram::Config => CONFIG_PROGRAM_ID,
            NativeProgram::AddressLookupTable => ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
        }
    }

    pub fn base58(self) -> &'static str {
        match self {
            NativeProgram::Ed25519Precompile => ED25519_PROGRAM_ID_BASE58,
            NativeProgram::Secp256k1Precompile => SECP256K1_PROGRAM_ID_BASE58,
            NativeProgram::BpfLoaderUpgradeable => BPF_LOADER_UPGRADEABLE_PROGRAM_ID_BASE58,
            NativeProgram::Vote => VOTE_PROGRAM_ID_BASE58,
            NativeProgram::Stake => STAKE_PROGRAM_ID_BASE58,
            NativeProgram::Config => CONFIG_PROGRAM_ID_BASE58,
            NativeProgram::AddressLookupTable => ADDRESS_LOOKUP_TABLE_PROGRAM_ID_BASE58,
        }
    }

    /// Stable kebab-case label for reports.
    pub fn as_str(self) -> &'static str {
        match self {
            NativeProgram::Ed25519Precompile => "ed25519-precompile",
            NativeProgram::Secp256k1Precompile => "secp256k1-precompile",
            NativeProgram::BpfLoaderUpgradeable => "bpf-loader-upgradeable",
            NativeProgram::Vote => "vote",
            NativeProgram::Stake => "stake",
            NativeProgram::Config => "config",
            NativeProgram::AddressLookupTable => "address-lookup-table",
        }
    }

    /// The modelled program with this id, if any. Application
    /// programs return `None` and stay exactly as uncovered as before.
    pub fn from_program_id(program_id: &[u8; 32]) -> Option<NativeProgram> {
        NativeProgram::ALL
            .into_iter()
            .find(|program| program.program_id() == *program_id)
    }
}

impl fmt::Display for NativeProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why an instruction shape could not be parsed/classified. A parse
/// failure is reported, never repaired or guessed around.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeParseError {
    /// Instruction data over [`MAX_CLASSIFY_DATA_BYTES`].
    DataTooLarge { len: usize },
    /// Data shorter than the fixed header/discriminant requires.
    Truncated { needed: usize, len: usize },
    /// Fixed-shape payload with trailing or missing bytes.
    WrongLength { expected: usize, len: usize },
    /// Declared count needs more offset/key records than data holds.
    CountExceedsData { count: u64, len: usize },
    /// A referenced slice lies outside the instruction data it
    /// points into.
    SliceOutOfBounds {
        field: &'static str,
        offset: usize,
        size: usize,
        data_len: usize,
    },
    /// A precompile entry references an instruction index that was
    /// not supplied (or does not exist).
    InstructionIndexOutOfRange { field: &'static str, index: usize },
    /// Non-zero padding / reserved byte where the strict local
    /// subset requires zero. Stricter than canonical in this one
    /// place; labelled as such.
    NonZeroPadding,
    /// A bincode `bool`/`Option` tag byte other than 0 or 1.
    InvalidTag { field: &'static str, tag: u8 },
    /// A nested enum discriminant outside its known range.
    InvalidNestedDiscriminant { field: &'static str, value: u32 },
    /// Strict Ed25519 verification failed for entry `index`
    /// (subset semantics: see module docs).
    Ed25519VerificationFailed { index: usize },
    /// Secp256k1 recovery id outside 0..=3 (shape check only).
    InvalidRecoveryId { index: usize, recovery_id: u8 },
    /// Strict layer: precompile with zero entries. Canonical
    /// programs may accept this; the strict model refuses it so an
    /// `Ok` can never mean "verified nothing".
    EmptyPrecompile { program: &'static str },
    /// Strict layer: secp256k1 `r`/`s` scalar is zero or at/above
    /// the curve order. Integer range check only, not verification.
    InvalidSecp256k1Scalar { index: usize, field: &'static str },
    /// Strict layer: a referenced precompile slice points into the
    /// header/offset-record region of its own instruction.
    ReferencedHeaderBytes { field: &'static str },
    /// Strict layer: duplicate pubkey/address where the model
    /// requires distinct entries (config keys, table extension).
    DuplicateEntry { field: &'static str },
    /// Strict layer: zero amount/count where the model requires a
    /// positive value (stake amounts, loader write/extend, …).
    ZeroValue { field: &'static str },
    /// Strict layer: vote commission above 100 percent.
    CommissionTooHigh { commission: u8 },
    /// Strict layer: vote slots / lockout slots not strictly
    /// increasing.
    NonMonotonicSlots { field: &'static str },
    /// Strict layer: a value above a pinned model maximum.
    ValueTooLarge {
        field: &'static str,
        value: u64,
        max: u64,
    },
    /// Precompile references another instruction; strict
    /// validation needs the transaction's instruction datas.
    NeedsTransactionContext { field: &'static str },
    /// Modelled additional native program; use
    /// `validate_any_native_strict` for its strict validator.
    AdditionalNativeProgram { program: &'static str },
    /// Strict layer: referenced slices of one precompile
    /// entry overlap each other (signature/key/message aliasing).
    /// Canonical verifiers accept aliasing; the strict subset
    /// refuses it so one byte range cannot play two roles.
    OverlappingSlices { field: &'static str },
    /// Strict layer: loader account count outside the
    /// pinned positional account list for the instruction.
    /// Also used by the lookup-table account model.
    AccountCount {
        instruction: &'static str,
        min: usize,
        max: usize,
        len: usize,
    },
    /// Strict layer: loader account at a pinned position
    /// lacks a required signer/writable flag, carries a forbidden
    /// flag (sysvar/system positions), or is not the pinned
    /// sysvar/system account id for that position.
    /// Also used by the lookup-table account model,
    /// including one pubkey presented with inconsistent
    /// signer/writable flags at two positions (impossible for a
    /// resolved transaction, where privileges are per account key).
    AccountMismatch { role: &'static str },
    /// Strict layer: account-shape validation was asked
    /// for a program outside the supported subset. Rejected
    /// explicitly, never approximated with another program's
    /// account list.
    UnsupportedAccountProgram { expected: &'static str },
    /// Engineer-1 core-program layer: a known canonical program
    /// whose instruction discriminant is outside the exact subset
    /// modelled here (for example a Token-2022 extension).
    /// Named explicitly so it is never confused with an unknown
    /// discriminant or silently approximated.
    OutsideExactSubset {
        program: &'static str,
        discriminant: u32,
    },
    /// Engineer-1 core-program layer: a presented account is not
    /// the program-derived address its role requires (associated
    /// token account), or that derivation failed.
    PdaMismatch { role: &'static str },
}

impl fmt::Display for NativeParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NativeParseError::DataTooLarge { len } => write!(
                f,
                "instruction data of {len} bytes exceeds classify bound \
                 {MAX_CLASSIFY_DATA_BYTES}"
            ),
            NativeParseError::Truncated { needed, len } => {
                write!(
                    f,
                    "instruction data truncated: need {needed} bytes, have {len}"
                )
            }
            NativeParseError::WrongLength { expected, len } => write!(
                f,
                "fixed-shape instruction data must be {expected} bytes, have {len}"
            ),
            NativeParseError::CountExceedsData { count, len } => write!(
                f,
                "declared count {count} does not fit in {len} bytes of instruction data"
            ),
            NativeParseError::SliceOutOfBounds {
                field,
                offset,
                size,
                data_len,
            } => write!(
                f,
                "{field} slice at offset {offset} of size {size} is outside \
                 {data_len} bytes of instruction data"
            ),
            NativeParseError::InstructionIndexOutOfRange { field, index } => write!(
                f,
                "{field} references instruction {index}, which was not supplied"
            ),
            NativeParseError::NonZeroPadding => {
                write!(f, "non-zero padding byte (strict local subset)")
            }
            NativeParseError::InvalidTag { field, tag } => {
                write!(f, "{field} tag byte {tag} is not 0 or 1")
            }
            NativeParseError::InvalidNestedDiscriminant { field, value } => {
                write!(f, "{field} discriminant {value} is not a known variant")
            }
            NativeParseError::Ed25519VerificationFailed { index } => write!(
                f,
                "ed25519 strict verification failed for entry {index} \
                 (strict subset, not a canonical verdict)"
            ),
            NativeParseError::InvalidRecoveryId { index, recovery_id } => write!(
                f,
                "secp256k1 entry {index} recovery id {recovery_id} is outside 0..=3"
            ),
            NativeParseError::EmptyPrecompile { program } => write!(
                f,
                "{program} precompile has zero entries (strict model; \
                 an Ok must never mean verified nothing)"
            ),
            NativeParseError::InvalidSecp256k1Scalar { index, field } => write!(
                f,
                "secp256k1 entry {index} {field} scalar is zero or at/above \
                 the curve order (range check only, not verification)"
            ),
            NativeParseError::ReferencedHeaderBytes { field } => write!(
                f,
                "{field} slice points into the precompile header/record \
                 region (strict model)"
            ),
            NativeParseError::DuplicateEntry { field } => {
                write!(f, "duplicate entry in {field} (strict model)")
            }
            NativeParseError::ZeroValue { field } => {
                write!(f, "{field} is zero (strict model requires positive)")
            }
            NativeParseError::CommissionTooHigh { commission } => {
                write!(f, "vote commission {commission} exceeds 100 percent")
            }
            NativeParseError::NonMonotonicSlots { field } => {
                write!(f, "{field} slots are not strictly increasing")
            }
            NativeParseError::ValueTooLarge { field, value, max } => {
                write!(f, "{field} value {value} exceeds model maximum {max}")
            }
            NativeParseError::NeedsTransactionContext { field } => write!(
                f,
                "{field} references another instruction; strict validation needs transaction context"
            ),
            NativeParseError::AdditionalNativeProgram { program } => write!(
                f,
                "{program} is a modelled additional native program; use validate_any_native_strict"
            ),
            NativeParseError::OverlappingSlices { field } => write!(
                f,
                "{field} slice overlaps another referenced slice of the \
                 same precompile entry (strict model)"
            ),
            NativeParseError::AccountCount {
                instruction,
                min,
                max,
                len,
            } => write!(
                f,
                "native {instruction} takes {min}..={max} accounts, have {len} \
                 (strict positional model)"
            ),
            NativeParseError::AccountMismatch { role } => write!(
                f,
                "native account for role {role} has wrong id or \
                 signer/writable flags (strict positional model)"
            ),
            NativeParseError::UnsupportedAccountProgram { expected } => write!(
                f,
                "account-shape validation supports only {expected}; \
                 other programs are rejected, not approximated"
            ),
            NativeParseError::OutsideExactSubset {
                program,
                discriminant,
            } => write!(
                f,
                "{program} instruction discriminant {discriminant} is \
                 outside the exact subset modelled here; rejected, \
                 not approximated"
            ),
            NativeParseError::PdaMismatch { role } => write!(
                f,
                "account for role {role} is not the required \
                 program-derived address (exact PDA check)"
            ),
        }
    }
}

impl std::error::Error for NativeParseError {}

fn check_len(data: &[u8]) -> Result<(), NativeParseError> {
    if data.len() > MAX_CLASSIFY_DATA_BYTES {
        Err(NativeParseError::DataTooLarge { len: data.len() })
    } else {
        Ok(())
    }
}

fn read_u16(data: &[u8], at: usize) -> Result<u16, NativeParseError> {
    let bytes = data
        .get(at..at.saturating_add(2))
        .ok_or(NativeParseError::Truncated {
            needed: at.saturating_add(2),
            len: data.len(),
        })?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], at: usize) -> Result<u32, NativeParseError> {
    let bytes = data
        .get(at..at.saturating_add(4))
        .ok_or(NativeParseError::Truncated {
            needed: at.saturating_add(4),
            len: data.len(),
        })?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], at: usize) -> Result<u64, NativeParseError> {
    let bytes = data
        .get(at..at.saturating_add(8))
        .ok_or(NativeParseError::Truncated {
            needed: at.saturating_add(8),
            len: data.len(),
        })?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(buf))
}

/// Bounds-checked slice; the only way parsers below touch offsets.
fn slice<'a>(
    data: &'a [u8],
    field: &'static str,
    offset: usize,
    size: usize,
) -> Result<&'a [u8], NativeParseError> {
    let end = offset
        .checked_add(size)
        .ok_or(NativeParseError::SliceOutOfBounds {
            field,
            offset,
            size,
            data_len: data.len(),
        })?;
    data.get(offset..end)
        .ok_or(NativeParseError::SliceOutOfBounds {
            field,
            offset,
            size,
            data_len: data.len(),
        })
}

fn expect_exact(data: &[u8], expected: usize) -> Result<(), NativeParseError> {
    if data.len() == expected {
        Ok(())
    } else {
        Err(NativeParseError::WrongLength {
            expected,
            len: data.len(),
        })
    }
}

fn expect_at_least(data: &[u8], needed: usize) -> Result<(), NativeParseError> {
    if data.len() >= needed {
        Ok(())
    } else {
        Err(NativeParseError::Truncated {
            needed,
            len: data.len(),
        })
    }
}

// ---------------------------------------------------------------------------
// Ed25519 precompile
// ---------------------------------------------------------------------------

/// Header size: signature count byte + padding byte.
pub const ED25519_HEADER_BYTES: usize = 2;
/// One offset record: seven little-endian `u16` fields.
pub const ED25519_OFFSETS_BYTES: usize = 14;
/// `*_instruction_index` value meaning "this instruction".
pub const ED25519_CURRENT_INSTRUCTION: u16 = u16::MAX;

/// One Ed25519 offset record, fields in wire order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed25519Offsets {
    pub signature_offset: u16,
    pub signature_instruction_index: u16,
    pub public_key_offset: u16,
    pub public_key_instruction_index: u16,
    pub message_data_offset: u16,
    pub message_data_size: u16,
    pub message_instruction_index: u16,
}

impl Ed25519Offsets {
    /// True when every referenced slice lives in this instruction's
    /// own data (the common self-contained shape).
    pub fn is_self_contained(&self) -> bool {
        self.signature_instruction_index == ED25519_CURRENT_INSTRUCTION
            && self.public_key_instruction_index == ED25519_CURRENT_INSTRUCTION
            && self.message_instruction_index == ED25519_CURRENT_INSTRUCTION
    }
}

/// Parsed Ed25519 precompile instruction: the offset records only.
/// Referenced bytes are resolved (and bounds-checked) by
/// [`verify_ed25519_instruction`], not copied here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed25519Instruction {
    pub entries: Vec<Ed25519Offsets>,
}

impl Ed25519Instruction {
    pub fn all_self_contained(&self) -> bool {
        self.entries.iter().all(Ed25519Offsets::is_self_contained)
    }
}

/// Parse an Ed25519 precompile instruction strictly: count byte,
/// zero padding byte (strict local subset), then exactly `count`
/// 14-byte offset records must fit. Trailing bytes after the records
/// are the referenced signature/key/message area and are allowed.
/// Zero signatures is allowed only as the bare 2-byte header.
pub fn parse_ed25519_instruction(data: &[u8]) -> Result<Ed25519Instruction, NativeParseError> {
    check_len(data)?;
    expect_at_least(data, ED25519_HEADER_BYTES)?;
    let count = usize::from(data[0]);
    if data[1] != 0 {
        return Err(NativeParseError::NonZeroPadding);
    }
    if count == 0 {
        expect_exact(data, ED25519_HEADER_BYTES)?;
        return Ok(Ed25519Instruction {
            entries: Vec::new(),
        });
    }
    let records_end = ED25519_HEADER_BYTES
        .checked_add(count.saturating_mul(ED25519_OFFSETS_BYTES))
        .ok_or(NativeParseError::CountExceedsData {
            count: count as u64,
            len: data.len(),
        })?;
    if records_end > data.len() {
        return Err(NativeParseError::CountExceedsData {
            count: count as u64,
            len: data.len(),
        });
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let at = ED25519_HEADER_BYTES + i * ED25519_OFFSETS_BYTES;
        entries.push(Ed25519Offsets {
            signature_offset: read_u16(data, at)?,
            signature_instruction_index: read_u16(data, at + 2)?,
            public_key_offset: read_u16(data, at + 4)?,
            public_key_instruction_index: read_u16(data, at + 6)?,
            message_data_offset: read_u16(data, at + 8)?,
            message_data_size: read_u16(data, at + 10)?,
            message_instruction_index: read_u16(data, at + 12)?,
        });
    }
    Ok(Ed25519Instruction { entries })
}

fn resolve<'a>(
    field: &'static str,
    instruction_index: usize,
    current_index: usize,
    instruction_datas: &[&'a [u8]],
    offset: usize,
    size: usize,
) -> Result<&'a [u8], NativeParseError> {
    let index = if instruction_index == usize::MAX {
        current_index
    } else {
        instruction_index
    };
    let data = instruction_datas.get(index).copied().ok_or(
        NativeParseError::InstructionIndexOutOfRange {
            field,
            index: instruction_index,
        },
    )?;
    slice(data, field, offset, size)
}

/// Parse and strictly verify every entry of an Ed25519 precompile
/// instruction. `instruction_datas` is the transaction's instruction
/// data in order and `current_index` this instruction's position in
/// it, so cross-instruction references resolve exactly as the
/// precompile resolves them; `u16::MAX` means `current_index`.
/// Returns the number of entries verified. Verification is
/// `verify_strict` via [`crate::auth::verify_signature`] — a strict
/// subset of canonical acceptance (see module docs). This verifies
/// signatures only; it does not execute a transaction, charge fees,
/// or make any transaction covered.
pub fn verify_ed25519_instruction(
    data: &[u8],
    instruction_datas: &[&[u8]],
    current_index: usize,
) -> Result<usize, NativeParseError> {
    let parsed = parse_ed25519_instruction(data)?;
    // The supplied datas must include this instruction itself at
    // current_index with identical bytes; otherwise self-references
    // would silently resolve against different data.
    match instruction_datas.get(current_index) {
        Some(supplied) if *supplied == data => {}
        _ => {
            return Err(NativeParseError::InstructionIndexOutOfRange {
                field: "current instruction",
                index: current_index,
            });
        }
    }
    for (index, entry) in parsed.entries.iter().enumerate() {
        let to_index = |value: u16| {
            if value == ED25519_CURRENT_INSTRUCTION {
                usize::MAX
            } else {
                usize::from(value)
            }
        };
        let signature = resolve(
            "signature",
            to_index(entry.signature_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.signature_offset),
            64,
        )?;
        let public_key = resolve(
            "public key",
            to_index(entry.public_key_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.public_key_offset),
            32,
        )?;
        let message = resolve(
            "message",
            to_index(entry.message_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.message_data_offset),
            usize::from(entry.message_data_size),
        )?;
        let mut key = [0u8; 32];
        key.copy_from_slice(public_key);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(signature);
        if !verify_signature(&key, &sig, message) {
            return Err(NativeParseError::Ed25519VerificationFailed { index });
        }
    }
    Ok(parsed.entries.len())
}

/// Convenience wrapper for the self-contained shape: verify an
/// Ed25519 instruction whose entries all reference its own data.
pub fn verify_ed25519_self_contained(data: &[u8]) -> Result<usize, NativeParseError> {
    verify_ed25519_instruction(data, &[data], 0)
}

// ---------------------------------------------------------------------------
// Secp256k1 precompile (parse + label only; no verification claim)
// ---------------------------------------------------------------------------

/// Header size: signature count byte.
pub const SECP256K1_HEADER_BYTES: usize = 1;
/// One offset record, 11 bytes little-endian.
pub const SECP256K1_OFFSETS_BYTES: usize = 11;
/// `*_instruction_index` value meaning "this instruction".
pub const SECP256K1_CURRENT_INSTRUCTION: u8 = u8::MAX;

/// One Secp256k1 offset record, fields in wire order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Secp256k1Offsets {
    pub signature_offset: u16,
    pub signature_instruction_index: u8,
    pub eth_address_offset: u16,
    pub eth_address_instruction_index: u8,
    pub message_data_offset: u16,
    pub message_data_size: u16,
    pub message_instruction_index: u8,
}

impl Secp256k1Offsets {
    pub fn is_self_contained(&self) -> bool {
        self.signature_instruction_index == SECP256K1_CURRENT_INSTRUCTION
            && self.eth_address_instruction_index == SECP256K1_CURRENT_INSTRUCTION
            && self.message_instruction_index == SECP256K1_CURRENT_INSTRUCTION
    }
}

/// Parsed Secp256k1 precompile instruction. Shape only: nothing here
/// says any signature is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secp256k1Instruction {
    pub entries: Vec<Secp256k1Offsets>,
}

impl Secp256k1Instruction {
    pub fn all_self_contained(&self) -> bool {
        self.entries.iter().all(Secp256k1Offsets::is_self_contained)
    }
}

/// Parse a Secp256k1 precompile instruction strictly: count byte,
/// then exactly `count` 11-byte offset records must fit. Trailing
/// bytes are the referenced signature/address/message area.
pub fn parse_secp256k1_instruction(data: &[u8]) -> Result<Secp256k1Instruction, NativeParseError> {
    check_len(data)?;
    expect_at_least(data, SECP256K1_HEADER_BYTES)?;
    let count = usize::from(data[0]);
    if count == 0 {
        expect_exact(data, SECP256K1_HEADER_BYTES)?;
        return Ok(Secp256k1Instruction {
            entries: Vec::new(),
        });
    }
    let records_end = SECP256K1_HEADER_BYTES
        .checked_add(count.saturating_mul(SECP256K1_OFFSETS_BYTES))
        .ok_or(NativeParseError::CountExceedsData {
            count: count as u64,
            len: data.len(),
        })?;
    if records_end > data.len() {
        return Err(NativeParseError::CountExceedsData {
            count: count as u64,
            len: data.len(),
        });
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let at = SECP256K1_HEADER_BYTES + i * SECP256K1_OFFSETS_BYTES;
        entries.push(Secp256k1Offsets {
            signature_offset: read_u16(data, at)?,
            signature_instruction_index: data[at + 2],
            eth_address_offset: read_u16(data, at + 3)?,
            eth_address_instruction_index: data[at + 5],
            message_data_offset: read_u16(data, at + 6)?,
            message_data_size: read_u16(data, at + 8)?,
            message_instruction_index: data[at + 10],
        });
    }
    Ok(Secp256k1Instruction { entries })
}

/// Bounds/shape check for a Secp256k1 instruction against the
/// transaction's instruction datas: every referenced 65-byte
/// signature (64 bytes + recovery id in 0..=3), 20-byte Ethereum
/// address, and message slice must exist. **This is not signature
/// verification** — no secp256k1/keccak primitive is available to
/// this crate, and none is approximated. Returns the entry count
/// whose shape checked out.
pub fn check_secp256k1_shape(
    data: &[u8],
    instruction_datas: &[&[u8]],
    current_index: usize,
) -> Result<usize, NativeParseError> {
    let parsed = parse_secp256k1_instruction(data)?;
    match instruction_datas.get(current_index) {
        Some(supplied) if *supplied == data => {}
        _ => {
            return Err(NativeParseError::InstructionIndexOutOfRange {
                field: "current instruction",
                index: current_index,
            });
        }
    }
    for (index, entry) in parsed.entries.iter().enumerate() {
        let to_index = |value: u8| {
            if value == SECP256K1_CURRENT_INSTRUCTION {
                usize::MAX
            } else {
                usize::from(value)
            }
        };
        let signature = resolve(
            "signature",
            to_index(entry.signature_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.signature_offset),
            65,
        )?;
        let recovery_id = signature[64];
        if recovery_id > 3 {
            return Err(NativeParseError::InvalidRecoveryId { index, recovery_id });
        }
        resolve(
            "eth address",
            to_index(entry.eth_address_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.eth_address_offset),
            20,
        )?;
        resolve(
            "message",
            to_index(entry.message_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.message_data_offset),
            usize::from(entry.message_data_size),
        )?;
    }
    Ok(parsed.entries.len())
}

// ---------------------------------------------------------------------------
// Discriminant-classified programs (loader / vote / stake / lookup table)
// ---------------------------------------------------------------------------

/// Upgradeable loader instruction, by bincode discriminant.
/// Payload fields are the fixed-shape values worth naming in a
/// report; account lists and state are not modelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfLoaderInstruction {
    /// 0
    InitializeBuffer,
    /// 1: write `byte_count` program bytes at buffer `offset`.
    Write { offset: u32, byte_count: usize },
    /// 2
    DeployWithMaxDataLen { max_data_len: u64 },
    /// 3
    Upgrade,
    /// 4
    SetAuthority,
    /// 5
    Close,
    /// 6
    ExtendProgram { additional_bytes: u32 },
    /// 7
    SetAuthorityChecked,
    /// 8 (newer loader interface; activation not claimed)
    Migrate,
    /// 9 (newer loader interface; activation not claimed)
    ExtendProgramChecked { additional_bytes: u32 },
}

impl BpfLoaderInstruction {
    pub fn discriminant(self) -> u32 {
        match self {
            BpfLoaderInstruction::InitializeBuffer => 0,
            BpfLoaderInstruction::Write { .. } => 1,
            BpfLoaderInstruction::DeployWithMaxDataLen { .. } => 2,
            BpfLoaderInstruction::Upgrade => 3,
            BpfLoaderInstruction::SetAuthority => 4,
            BpfLoaderInstruction::Close => 5,
            BpfLoaderInstruction::ExtendProgram { .. } => 6,
            BpfLoaderInstruction::SetAuthorityChecked => 7,
            BpfLoaderInstruction::Migrate => 8,
            BpfLoaderInstruction::ExtendProgramChecked { .. } => 9,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            BpfLoaderInstruction::InitializeBuffer => "initialize-buffer",
            BpfLoaderInstruction::Write { .. } => "write",
            BpfLoaderInstruction::DeployWithMaxDataLen { .. } => "deploy-with-max-data-len",
            BpfLoaderInstruction::Upgrade => "upgrade",
            BpfLoaderInstruction::SetAuthority => "set-authority",
            BpfLoaderInstruction::Close => "close",
            BpfLoaderInstruction::ExtendProgram { .. } => "extend-program",
            BpfLoaderInstruction::SetAuthorityChecked => "set-authority-checked",
            BpfLoaderInstruction::Migrate => "migrate",
            BpfLoaderInstruction::ExtendProgramChecked { .. } => "extend-program-checked",
        }
    }
}

fn classify_bpf_loader(data: &[u8]) -> Result<Option<BpfLoaderInstruction>, NativeParseError> {
    let discriminant = read_u32(data, 0)?;
    let class = match discriminant {
        0 => {
            expect_exact(data, 4)?;
            BpfLoaderInstruction::InitializeBuffer
        }
        1 => {
            // offset u32, then Vec<u8>: u64 length + bytes, exact.
            expect_at_least(data, 16)?;
            let offset = read_u32(data, 4)?;
            let byte_count = read_u64(data, 8)?;
            let expected = 16usize
                .checked_add(usize::try_from(byte_count).unwrap_or(usize::MAX))
                .ok_or(NativeParseError::CountExceedsData {
                    count: byte_count,
                    len: data.len(),
                })?;
            expect_exact(data, expected)?;
            BpfLoaderInstruction::Write {
                offset,
                byte_count: byte_count as usize,
            }
        }
        2 => {
            expect_exact(data, 12)?;
            BpfLoaderInstruction::DeployWithMaxDataLen {
                max_data_len: read_u64(data, 4)?,
            }
        }
        3 => {
            expect_exact(data, 4)?;
            BpfLoaderInstruction::Upgrade
        }
        4 => {
            expect_exact(data, 4)?;
            BpfLoaderInstruction::SetAuthority
        }
        5 => {
            expect_exact(data, 4)?;
            BpfLoaderInstruction::Close
        }
        6 => {
            expect_exact(data, 8)?;
            BpfLoaderInstruction::ExtendProgram {
                additional_bytes: read_u32(data, 4)?,
            }
        }
        7 => {
            expect_exact(data, 4)?;
            BpfLoaderInstruction::SetAuthorityChecked
        }
        8 => {
            expect_exact(data, 4)?;
            BpfLoaderInstruction::Migrate
        }
        9 => {
            expect_exact(data, 8)?;
            BpfLoaderInstruction::ExtendProgramChecked {
                additional_bytes: read_u32(data, 4)?,
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(class))
}

/// Vote instruction kind, by bincode discriminant (declaration
/// order of `VoteInstruction`). Payloads are measured
/// (`payload_len` on the classification), not decoded, except
/// fixed shapes whose exact length is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteInstructionKind {
    InitializeAccount,            // 0
    Authorize,                    // 1
    Vote,                         // 2
    Withdraw,                     // 3
    UpdateValidatorIdentity,      // 4
    UpdateCommission,             // 5
    VoteSwitch,                   // 6
    AuthorizeChecked,             // 7
    UpdateVoteState,              // 8
    UpdateVoteStateSwitch,        // 9
    AuthorizeWithSeed,            // 10
    AuthorizeCheckedWithSeed,     // 11
    CompactUpdateVoteState,       // 12
    CompactUpdateVoteStateSwitch, // 13
    TowerSync,                    // 14
    TowerSyncSwitch,              // 15
    InitializeAccountV2,          // 16
    UpdateCommissionCollector,    // 17
    UpdateCommissionBps,          // 18
    DepositDelegatorRewards,      // 19
}

impl VoteInstructionKind {
    pub fn discriminant(self) -> u32 {
        match self {
            VoteInstructionKind::InitializeAccount => 0,
            VoteInstructionKind::Authorize => 1,
            VoteInstructionKind::Vote => 2,
            VoteInstructionKind::Withdraw => 3,
            VoteInstructionKind::UpdateValidatorIdentity => 4,
            VoteInstructionKind::UpdateCommission => 5,
            VoteInstructionKind::VoteSwitch => 6,
            VoteInstructionKind::AuthorizeChecked => 7,
            VoteInstructionKind::UpdateVoteState => 8,
            VoteInstructionKind::UpdateVoteStateSwitch => 9,
            VoteInstructionKind::AuthorizeWithSeed => 10,
            VoteInstructionKind::AuthorizeCheckedWithSeed => 11,
            VoteInstructionKind::CompactUpdateVoteState => 12,
            VoteInstructionKind::CompactUpdateVoteStateSwitch => 13,
            VoteInstructionKind::TowerSync => 14,
            VoteInstructionKind::TowerSyncSwitch => 15,
            VoteInstructionKind::InitializeAccountV2 => 16,
            VoteInstructionKind::UpdateCommissionCollector => 17,
            VoteInstructionKind::UpdateCommissionBps => 18,
            VoteInstructionKind::DepositDelegatorRewards => 19,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            VoteInstructionKind::InitializeAccount => "initialize-account",
            VoteInstructionKind::Authorize => "authorize",
            VoteInstructionKind::Vote => "vote",
            VoteInstructionKind::Withdraw => "withdraw",
            VoteInstructionKind::UpdateValidatorIdentity => "update-validator-identity",
            VoteInstructionKind::UpdateCommission => "update-commission",
            VoteInstructionKind::VoteSwitch => "vote-switch",
            VoteInstructionKind::AuthorizeChecked => "authorize-checked",
            VoteInstructionKind::UpdateVoteState => "update-vote-state",
            VoteInstructionKind::UpdateVoteStateSwitch => "update-vote-state-switch",
            VoteInstructionKind::AuthorizeWithSeed => "authorize-with-seed",
            VoteInstructionKind::AuthorizeCheckedWithSeed => "authorize-checked-with-seed",
            VoteInstructionKind::CompactUpdateVoteState => "compact-update-vote-state",
            VoteInstructionKind::CompactUpdateVoteStateSwitch => "compact-update-vote-state-switch",
            VoteInstructionKind::TowerSync => "tower-sync",
            VoteInstructionKind::TowerSyncSwitch => "tower-sync-switch",
            VoteInstructionKind::InitializeAccountV2 => "initialize-account-v2",
            VoteInstructionKind::UpdateCommissionCollector => "update-commission-collector",
            VoteInstructionKind::UpdateCommissionBps => "update-commission-bps",
            VoteInstructionKind::DepositDelegatorRewards => "deposit-delegator-rewards",
        }
    }
}

fn classify_vote(data: &[u8]) -> Result<Option<VoteInstructionKind>, NativeParseError> {
    use VoteInstructionKind as K;
    let discriminant = read_u32(data, 0)?;
    // Fixed shapes: exact total length. Variable shapes: a minimum
    // that the smallest valid payload must reach (discriminant plus
    // the fixed prefix); contents are not decoded.
    let (kind, exact, minimum): (K, Option<usize>, usize) = match discriminant {
        // VoteInit: 3 pubkeys + commission u8.
        0 => (K::InitializeAccount, Some(4 + 97), 0),
        // Pubkey + VoteAuthorize (u32 enum, validated below).
        1 => (K::Authorize, Some(4 + 36), 0),
        // Vote: Vec<u64> slots + hash + Option<i64> timestamp.
        2 => (K::Vote, None, 4 + 8 + 32 + 1),
        3 => (K::Withdraw, Some(4 + 8), 0),
        4 => (K::UpdateValidatorIdentity, Some(4), 0),
        5 => (K::UpdateCommission, Some(4 + 1), 0),
        // Vote + switch-proof hash.
        6 => (K::VoteSwitch, None, 4 + 8 + 32 + 1 + 32),
        7 => (K::AuthorizeChecked, Some(4 + 4), 0),
        // VoteStateUpdate / compact / tower payloads: variable.
        8 => (K::UpdateVoteState, None, 4 + 8),
        9 => (K::UpdateVoteStateSwitch, None, 4 + 8 + 32),
        // VoteAuthorizeWithSeedArgs: authorization_type u32, owner
        // pubkey, seed String, new_authority pubkey (checked variant
        // omits new_authority). Exact seed walk below.
        10 => (K::AuthorizeWithSeed, None, 4 + 4 + 32 + 8 + 32),
        11 => (K::AuthorizeCheckedWithSeed, None, 4 + 4 + 32 + 8),
        12 => (K::CompactUpdateVoteState, None, 4 + 8),
        13 => (K::CompactUpdateVoteStateSwitch, None, 4 + 8 + 32),
        14 => (K::TowerSync, None, 4 + 8),
        15 => (K::TowerSyncSwitch, None, 4 + 8 + 32),
        // VoteInitV2 fixed: node+voter (64) + BLS pubkey (48) +
        // BLS proof of possession (96) + withdrawer (32) + two
        // commission-bps u16 (4) = 244 payload bytes.
        16 => (K::InitializeAccountV2, Some(4 + 244), 0),
        // CommissionKind enum.
        17 => (K::UpdateCommissionCollector, Some(4 + 4), 0),
        // commission_bps u16 + CommissionKind.
        18 => (K::UpdateCommissionBps, Some(4 + 2 + 4), 0),
        19 => (K::DepositDelegatorRewards, Some(4 + 8), 0),
        _ => return Ok(None),
    };
    match exact {
        Some(expected) => expect_exact(data, expected)?,
        None => expect_at_least(data, minimum)?,
    }
    // VoteAuthorize nested discriminant: 0 = Voter, 1 = Withdrawer.
    let authorize_at = match kind {
        K::Authorize => Some(4 + 32),
        K::AuthorizeChecked => Some(4),
        _ => None,
    };
    if let Some(at) = authorize_at {
        let value = read_u32(data, at)?;
        if value > 1 {
            return Err(NativeParseError::InvalidNestedDiscriminant {
                field: "vote authorize",
                value,
            });
        }
    }
    // Seed variants: authorization_type, owner, exact seed string,
    // then (unchecked only) the new authority. A short/empty seed
    // is canonical; the previous minimums rejected it.
    if matches!(kind, K::AuthorizeWithSeed | K::AuthorizeCheckedWithSeed) {
        let value = read_u32(data, 4)?;
        if value > 1 {
            return Err(NativeParseError::InvalidNestedDiscriminant {
                field: "vote authorize",
                value,
            });
        }
        let at = skip_seed_string(data, 4 + 4 + 32)?;
        expect_exact(
            data,
            if kind == K::AuthorizeWithSeed {
                at + 32
            } else {
                at
            },
        )?;
    }
    // CommissionKind nested discriminant (bincode u32): 0 =
    // InflationRewards, 1 = BlockRevenue.
    let commission_kind_at = match kind {
        K::UpdateCommissionCollector => Some(4),
        K::UpdateCommissionBps => Some(4 + 2),
        _ => None,
    };
    if let Some(at) = commission_kind_at {
        let value = read_u32(data, at)?;
        if value > 1 {
            return Err(NativeParseError::InvalidNestedDiscriminant {
                field: "vote commission kind",
                value,
            });
        }
    }
    Ok(Some(kind))
}

/// Stake instruction kind, by bincode discriminant (declaration
/// order of `StakeInstruction`). Discriminants 16–17 are from the
/// newer stake interface; activation anywhere is not claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StakeInstructionKind {
    Initialize,               // 0
    Authorize,                // 1
    DelegateStake,            // 2
    Split,                    // 3
    Withdraw,                 // 4
    Deactivate,               // 5
    SetLockup,                // 6
    Merge,                    // 7
    AuthorizeWithSeed,        // 8
    InitializeChecked,        // 9
    AuthorizeChecked,         // 10
    AuthorizeCheckedWithSeed, // 11
    SetLockupChecked,         // 12
    GetMinimumDelegation,     // 13
    DeactivateDelinquent,     // 14
    Redelegate,               // 15
    MoveStake,                // 16
    MoveLamports,             // 17
}

impl StakeInstructionKind {
    pub fn discriminant(self) -> u32 {
        match self {
            StakeInstructionKind::Initialize => 0,
            StakeInstructionKind::Authorize => 1,
            StakeInstructionKind::DelegateStake => 2,
            StakeInstructionKind::Split => 3,
            StakeInstructionKind::Withdraw => 4,
            StakeInstructionKind::Deactivate => 5,
            StakeInstructionKind::SetLockup => 6,
            StakeInstructionKind::Merge => 7,
            StakeInstructionKind::AuthorizeWithSeed => 8,
            StakeInstructionKind::InitializeChecked => 9,
            StakeInstructionKind::AuthorizeChecked => 10,
            StakeInstructionKind::AuthorizeCheckedWithSeed => 11,
            StakeInstructionKind::SetLockupChecked => 12,
            StakeInstructionKind::GetMinimumDelegation => 13,
            StakeInstructionKind::DeactivateDelinquent => 14,
            StakeInstructionKind::Redelegate => 15,
            StakeInstructionKind::MoveStake => 16,
            StakeInstructionKind::MoveLamports => 17,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            StakeInstructionKind::Initialize => "initialize",
            StakeInstructionKind::Authorize => "authorize",
            StakeInstructionKind::DelegateStake => "delegate-stake",
            StakeInstructionKind::Split => "split",
            StakeInstructionKind::Withdraw => "withdraw",
            StakeInstructionKind::Deactivate => "deactivate",
            StakeInstructionKind::SetLockup => "set-lockup",
            StakeInstructionKind::Merge => "merge",
            StakeInstructionKind::AuthorizeWithSeed => "authorize-with-seed",
            StakeInstructionKind::InitializeChecked => "initialize-checked",
            StakeInstructionKind::AuthorizeChecked => "authorize-checked",
            StakeInstructionKind::AuthorizeCheckedWithSeed => "authorize-checked-with-seed",
            StakeInstructionKind::SetLockupChecked => "set-lockup-checked",
            StakeInstructionKind::GetMinimumDelegation => "get-minimum-delegation",
            StakeInstructionKind::DeactivateDelinquent => "deactivate-delinquent",
            StakeInstructionKind::Redelegate => "redelegate",
            StakeInstructionKind::MoveStake => "move-stake",
            StakeInstructionKind::MoveLamports => "move-lamports",
        }
    }
}

/// Validate a bincode `Option<T>` at `at`: tag 0/1, payload of
/// `payload` bytes when present. Returns the offset just past it.
fn skip_option(
    data: &[u8],
    at: usize,
    field: &'static str,
    payload: usize,
) -> Result<usize, NativeParseError> {
    let tag = *data.get(at).ok_or(NativeParseError::Truncated {
        needed: at + 1,
        len: data.len(),
    })?;
    match tag {
        0 => Ok(at + 1),
        1 => {
            let end = at + 1 + payload;
            expect_at_least(data, end)?;
            Ok(end)
        }
        _ => Err(NativeParseError::InvalidTag { field, tag }),
    }
}

/// Validate `LockupArgs`/`LockupCheckedArgs` shape starting at byte
/// 4: Option<i64>, Option<u64>, Option<Pubkey>, consuming exactly
/// the rest of the data.
fn check_lockup_args(data: &[u8]) -> Result<(), NativeParseError> {
    let at = skip_option(data, 4, "lockup unix timestamp", 8)?;
    let at = skip_option(data, at, "lockup epoch", 8)?;
    let at = skip_option(data, at, "lockup custodian", 32)?;
    expect_exact(data, at)
}

/// Validate a bincode seed string (`u64` length + bytes) at `at`,
/// returning the offset just past it. UTF-8 validity is checked
/// because bincode `String` deserialization would reject invalid
/// UTF-8; the seed text itself is not retained.
fn skip_seed_string(data: &[u8], at: usize) -> Result<usize, NativeParseError> {
    let len = read_u64(data, at)?;
    let len = usize::try_from(len).map_err(|_| NativeParseError::CountExceedsData {
        count: len,
        len: data.len(),
    })?;
    let bytes = slice(data, "authority seed", at + 8, len)?;
    if std::str::from_utf8(bytes).is_err() {
        return Err(NativeParseError::InvalidTag {
            field: "authority seed utf-8",
            tag: 0,
        });
    }
    Ok(at + 8 + len)
}

fn check_stake_authorize(data: &[u8], at: usize) -> Result<(), NativeParseError> {
    let value = read_u32(data, at)?;
    if value > 1 {
        return Err(NativeParseError::InvalidNestedDiscriminant {
            field: "stake authorize",
            value,
        });
    }
    Ok(())
}

fn classify_stake(data: &[u8]) -> Result<Option<StakeInstructionKind>, NativeParseError> {
    use StakeInstructionKind as K;
    let discriminant = read_u32(data, 0)?;
    let kind = match discriminant {
        0 => {
            // Authorized (2 pubkeys) + Lockup (i64 + u64 + pubkey).
            expect_exact(data, 4 + 64 + 48)?;
            K::Initialize
        }
        1 => {
            expect_exact(data, 4 + 32 + 4)?;
            check_stake_authorize(data, 4 + 32)?;
            K::Authorize
        }
        2 => {
            expect_exact(data, 4)?;
            K::DelegateStake
        }
        3 => {
            expect_exact(data, 4 + 8)?;
            K::Split
        }
        4 => {
            expect_exact(data, 4 + 8)?;
            K::Withdraw
        }
        5 => {
            expect_exact(data, 4)?;
            K::Deactivate
        }
        6 => {
            check_lockup_args(data)?;
            K::SetLockup
        }
        7 => {
            expect_exact(data, 4)?;
            K::Merge
        }
        8 => {
            // new pubkey, StakeAuthorize, seed string, owner pubkey.
            expect_at_least(data, 4 + 32 + 4 + 8 + 32)?;
            check_stake_authorize(data, 4 + 32)?;
            let at = skip_seed_string(data, 4 + 32 + 4)?;
            expect_exact(data, at + 32)?;
            K::AuthorizeWithSeed
        }
        9 => {
            expect_exact(data, 4)?;
            K::InitializeChecked
        }
        10 => {
            expect_exact(data, 4 + 4)?;
            check_stake_authorize(data, 4)?;
            K::AuthorizeChecked
        }
        11 => {
            // StakeAuthorize, seed string, owner pubkey.
            expect_at_least(data, 4 + 4 + 8 + 32)?;
            check_stake_authorize(data, 4)?;
            let at = skip_seed_string(data, 4 + 4)?;
            expect_exact(data, at + 32)?;
            K::AuthorizeCheckedWithSeed
        }
        12 => {
            check_lockup_args(data)?;
            K::SetLockupChecked
        }
        13 => {
            expect_exact(data, 4)?;
            K::GetMinimumDelegation
        }
        14 => {
            expect_exact(data, 4)?;
            K::DeactivateDelinquent
        }
        15 => {
            expect_exact(data, 4)?;
            K::Redelegate
        }
        16 => {
            expect_exact(data, 4 + 8)?;
            K::MoveStake
        }
        17 => {
            expect_exact(data, 4 + 8)?;
            K::MoveLamports
        }
        _ => return Ok(None),
    };
    Ok(Some(kind))
}

/// Address Lookup Table instruction, by bincode discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressLookupTableInstruction {
    /// 0
    CreateLookupTable { recent_slot: u64, bump_seed: u8 },
    /// 1
    FreezeLookupTable,
    /// 2
    ExtendLookupTable { new_address_count: usize },
    /// 3
    DeactivateLookupTable,
    /// 4
    CloseLookupTable,
}

impl AddressLookupTableInstruction {
    pub fn discriminant(self) -> u32 {
        match self {
            AddressLookupTableInstruction::CreateLookupTable { .. } => 0,
            AddressLookupTableInstruction::FreezeLookupTable => 1,
            AddressLookupTableInstruction::ExtendLookupTable { .. } => 2,
            AddressLookupTableInstruction::DeactivateLookupTable => 3,
            AddressLookupTableInstruction::CloseLookupTable => 4,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AddressLookupTableInstruction::CreateLookupTable { .. } => "create-lookup-table",
            AddressLookupTableInstruction::FreezeLookupTable => "freeze-lookup-table",
            AddressLookupTableInstruction::ExtendLookupTable { .. } => "extend-lookup-table",
            AddressLookupTableInstruction::DeactivateLookupTable => "deactivate-lookup-table",
            AddressLookupTableInstruction::CloseLookupTable => "close-lookup-table",
        }
    }
}

/// A lookup table holds at most 256 addresses; an extend naming
/// more than that in one instruction is outside the strict shape.
pub const LOOKUP_TABLE_MAX_ADDRESSES: usize = 256;

fn classify_lookup_table(
    data: &[u8],
) -> Result<Option<AddressLookupTableInstruction>, NativeParseError> {
    let discriminant = read_u32(data, 0)?;
    let class = match discriminant {
        0 => {
            expect_exact(data, 4 + 8 + 1)?;
            AddressLookupTableInstruction::CreateLookupTable {
                recent_slot: read_u64(data, 4)?,
                bump_seed: data[12],
            }
        }
        1 => {
            expect_exact(data, 4)?;
            AddressLookupTableInstruction::FreezeLookupTable
        }
        2 => {
            expect_at_least(data, 4 + 8)?;
            let count = read_u64(data, 4)?;
            if count > LOOKUP_TABLE_MAX_ADDRESSES as u64 {
                return Err(NativeParseError::CountExceedsData {
                    count,
                    len: data.len(),
                });
            }
            expect_exact(data, 12 + count as usize * 32)?;
            AddressLookupTableInstruction::ExtendLookupTable {
                new_address_count: count as usize,
            }
        }
        3 => {
            expect_exact(data, 4)?;
            AddressLookupTableInstruction::DeactivateLookupTable
        }
        4 => {
            expect_exact(data, 4)?;
            AddressLookupTableInstruction::CloseLookupTable
        }
        _ => return Ok(None),
    };
    Ok(Some(class))
}

// ---------------------------------------------------------------------------
// Config program (no discriminant: implicit store)
// ---------------------------------------------------------------------------

/// Parsed Config store shape: how many gate keys it names, how many
/// of them must sign, and how many bytes of config data follow.
/// The keys and data themselves are not retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigStoreShape {
    pub key_count: usize,
    pub signer_key_count: usize,
    pub config_data_len: usize,
}

/// Parse the Config program's implicit store instruction strictly:
/// bincode `ConfigKeys` (`u64` count, then `(pubkey, bool)` pairs
/// with bool tags 0/1) followed by arbitrary config data (possibly
/// empty). Nothing is stored; this is shape only.
pub fn parse_config_store(data: &[u8]) -> Result<ConfigStoreShape, NativeParseError> {
    check_len(data)?;
    let count = read_u64(data, 0)?;
    let count_usize = usize::try_from(count).map_err(|_| NativeParseError::CountExceedsData {
        count,
        len: data.len(),
    })?;
    let keys_end = 8usize.checked_add(count_usize.saturating_mul(33)).ok_or(
        NativeParseError::CountExceedsData {
            count,
            len: data.len(),
        },
    )?;
    if keys_end > data.len() {
        return Err(NativeParseError::CountExceedsData {
            count,
            len: data.len(),
        });
    }
    let mut signer_key_count = 0usize;
    for i in 0..count_usize {
        let tag = data[8 + i * 33 + 32];
        match tag {
            0 => {}
            1 => signer_key_count += 1,
            _ => {
                return Err(NativeParseError::InvalidTag {
                    field: "config key is-signer",
                    tag,
                });
            }
        }
    }
    Ok(ConfigStoreShape {
        key_count: count_usize,
        signer_key_count,
        config_data_len: data.len() - keys_end,
    })
}

// ---------------------------------------------------------------------------
// Unified classification
// ---------------------------------------------------------------------------

/// What one native/precompile instruction is. Classification only:
/// no variant here means the instruction was executed, its accounts
/// were checked, or its transaction is covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeInstructionClass {
    Ed25519 {
        signature_count: usize,
        all_self_contained: bool,
    },
    Secp256k1 {
        signature_count: usize,
        all_self_contained: bool,
    },
    BpfLoaderUpgradeable(BpfLoaderInstruction),
    Vote {
        kind: VoteInstructionKind,
        payload_len: usize,
    },
    Stake {
        kind: StakeInstructionKind,
        payload_len: usize,
    },
    ConfigStore(ConfigStoreShape),
    AddressLookupTable(AddressLookupTableInstruction),
    /// Known program, discriminant outside the source-pinned table.
    /// Labelled, never guessed into a named variant.
    UnknownDiscriminant {
        program: NativeProgram,
        discriminant: u32,
    },
}

impl NativeInstructionClass {
    pub fn program(&self) -> NativeProgram {
        match self {
            NativeInstructionClass::Ed25519 { .. } => NativeProgram::Ed25519Precompile,
            NativeInstructionClass::Secp256k1 { .. } => NativeProgram::Secp256k1Precompile,
            NativeInstructionClass::BpfLoaderUpgradeable(_) => NativeProgram::BpfLoaderUpgradeable,
            NativeInstructionClass::Vote { .. } => NativeProgram::Vote,
            NativeInstructionClass::Stake { .. } => NativeProgram::Stake,
            NativeInstructionClass::ConfigStore(_) => NativeProgram::Config,
            NativeInstructionClass::AddressLookupTable(_) => NativeProgram::AddressLookupTable,
            NativeInstructionClass::UnknownDiscriminant { program, .. } => *program,
        }
    }

    /// Stable label, e.g. `bpf-loader-upgradeable:write`,
    /// `vote:tower-sync`, `config:store`, `ed25519-precompile`.
    /// Unknown discriminants render as `vote:unknown-99` style via
    /// [`NativeInstructionClass::label`]; this returns the static
    /// part only for known shapes.
    pub fn label(&self) -> String {
        match self {
            NativeInstructionClass::Ed25519 { .. } => "ed25519-precompile".to_string(),
            NativeInstructionClass::Secp256k1 { .. } => "secp256k1-precompile".to_string(),
            NativeInstructionClass::BpfLoaderUpgradeable(ix) => {
                format!("bpf-loader-upgradeable:{}", ix.as_str())
            }
            NativeInstructionClass::Vote { kind, .. } => format!("vote:{}", kind.as_str()),
            NativeInstructionClass::Stake { kind, .. } => format!("stake:{}", kind.as_str()),
            NativeInstructionClass::ConfigStore(_) => "config:store".to_string(),
            NativeInstructionClass::AddressLookupTable(ix) => {
                format!("address-lookup-table:{}", ix.as_str())
            }
            NativeInstructionClass::UnknownDiscriminant {
                program,
                discriminant,
            } => format!("{}:unknown-{discriminant}", program.as_str()),
        }
    }

    /// True only for a fully named shape. Unknown discriminants are
    /// identified by program but not classified into a variant.
    pub fn is_named_shape(&self) -> bool {
        !matches!(self, NativeInstructionClass::UnknownDiscriminant { .. })
    }
}

/// Classify one instruction if it invokes a modelled native/
/// precompile program. `Ok(None)` means the program is not modelled
/// here (application programs, System, Compute Budget, Memo — those
/// have their own modules/coverage) and nothing was parsed.
/// `Err` means a modelled program with a malformed shape: reported
/// exactly, never approximated into a class.
pub fn classify_native_instruction(
    program_id: &[u8; 32],
    data: &[u8],
) -> Result<Option<NativeInstructionClass>, NativeParseError> {
    let Some(program) = NativeProgram::from_program_id(program_id) else {
        return Ok(None);
    };
    check_len(data)?;
    let class = match program {
        NativeProgram::Ed25519Precompile => {
            let parsed = parse_ed25519_instruction(data)?;
            NativeInstructionClass::Ed25519 {
                signature_count: parsed.entries.len(),
                all_self_contained: parsed.all_self_contained(),
            }
        }
        NativeProgram::Secp256k1Precompile => {
            let parsed = parse_secp256k1_instruction(data)?;
            NativeInstructionClass::Secp256k1 {
                signature_count: parsed.entries.len(),
                all_self_contained: parsed.all_self_contained(),
            }
        }
        NativeProgram::BpfLoaderUpgradeable => match classify_bpf_loader(data)? {
            Some(ix) => NativeInstructionClass::BpfLoaderUpgradeable(ix),
            None => NativeInstructionClass::UnknownDiscriminant {
                program,
                discriminant: read_u32(data, 0)?,
            },
        },
        NativeProgram::Vote => match classify_vote(data)? {
            Some(kind) => NativeInstructionClass::Vote {
                kind,
                payload_len: data.len() - 4,
            },
            None => NativeInstructionClass::UnknownDiscriminant {
                program,
                discriminant: read_u32(data, 0)?,
            },
        },
        NativeProgram::Stake => match classify_stake(data)? {
            Some(kind) => NativeInstructionClass::Stake {
                kind,
                payload_len: data.len() - 4,
            },
            None => NativeInstructionClass::UnknownDiscriminant {
                program,
                discriminant: read_u32(data, 0)?,
            },
        },
        NativeProgram::Config => NativeInstructionClass::ConfigStore(parse_config_store(data)?),
        NativeProgram::AddressLookupTable => match classify_lookup_table(data)? {
            Some(ix) => NativeInstructionClass::AddressLookupTable(ix),
            None => NativeInstructionClass::UnknownDiscriminant {
                program,
                discriminant: read_u32(data, 0)?,
            },
        },
    };
    Ok(Some(class))
}

// ---------------------------------------------------------------------------
// Coverage accounting: classified is not executed
// ---------------------------------------------------------------------------

/// Instruction-level accounting over a set of `(program_id, data)`
/// pairs. The executed/covered fields are structurally zero: this
/// module classifies shapes and (for Ed25519) verifies precompile
/// signatures, but it executes no instruction and covers no
/// transaction. They exist as named fields so a report cannot
/// silently upgrade a classified count into a covered count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NativeCoverageAccounting {
    pub total_instructions: usize,
    /// Instructions invoking a modelled program with a named shape.
    pub classified_named_shape: usize,
    /// Instructions invoking a modelled program whose discriminant
    /// is outside the source-pinned table.
    pub classified_unknown_discriminant: usize,
    /// Instructions invoking a modelled program with a malformed
    /// shape (parse error). Counted, never classified by guessing.
    pub malformed_native_shape: usize,
    /// Instructions invoking any other program (application,
    /// System, Compute Budget, Memo, …): untouched by this module.
    pub other_program_instructions: usize,
    /// Ed25519 entries strict-verified in self-contained shape.
    /// Signature evidence only; not execution.
    pub ed25519_entries_strict_verified: usize,
    /// Always 0 from this module. See type docs.
    pub instructions_executed: usize,
    /// Always 0 from this module. See type docs.
    pub transactions_made_covered: usize,
    /// A per-call cap (instructions, total bytes, or
    /// verified Ed25519 entries) was hit and the stream stopped;
    /// counts cover only instructions up to that point.
    pub truncated: bool,
}

/// Per-call caps for coverage accounting.
pub const MAX_NATIVE_COVERAGE_INSTRUCTIONS: usize = 100_000;
pub const MAX_NATIVE_COVERAGE_ED25519_ENTRIES: usize = 10_000;
/// Total instruction-data byte budget per coverage call.
pub const MAX_NATIVE_COVERAGE_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Account a stream of instructions. Ed25519 instructions are
/// additionally strict-verified when self-contained (cross-
/// instruction references need the whole transaction, which this
/// helper deliberately does not take; use
/// [`verify_ed25519_instruction`] for those).
pub fn account_native_coverage<'a>(
    instructions: impl Iterator<Item = (&'a [u8; 32], &'a [u8])>,
) -> NativeCoverageAccounting {
    let mut accounting = NativeCoverageAccounting::default();
    let mut total_bytes: usize = 0;
    for (program_id, data) in instructions {
        if accounting.total_instructions >= MAX_NATIVE_COVERAGE_INSTRUCTIONS {
            accounting.truncated = true;
            break;
        }
        // Total byte/work budget; the instruction that would
        // exceed it is not counted and the stream stops.
        total_bytes = total_bytes.saturating_add(data.len());
        if total_bytes > MAX_NATIVE_COVERAGE_TOTAL_BYTES {
            accounting.truncated = true;
            break;
        }
        accounting.total_instructions = accounting.total_instructions.saturating_add(1);
        match classify_native_instruction(program_id, data) {
            Ok(Some(class)) => {
                if class.is_named_shape() {
                    accounting.classified_named_shape =
                        accounting.classified_named_shape.saturating_add(1);
                } else {
                    accounting.classified_unknown_discriminant =
                        accounting.classified_unknown_discriminant.saturating_add(1);
                }
                if let NativeInstructionClass::Ed25519 {
                    all_self_contained: true,
                    signature_count,
                } = class
                {
                    if accounting
                        .ed25519_entries_strict_verified
                        .saturating_add(signature_count)
                        > MAX_NATIVE_COVERAGE_ED25519_ENTRIES
                    {
                        // Stop the stream; counts cover up to
                        // and including this instruction, its entries
                        // unverified, nothing later counted.
                        accounting.truncated = true;
                        break;
                    } else if let Ok(verified) = verify_ed25519_instruction_strict(data, &[data], 0)
                    {
                        accounting.ed25519_entries_strict_verified = accounting
                            .ed25519_entries_strict_verified
                            .saturating_add(verified);
                    }
                }
            }
            Ok(None) => {
                accounting.other_program_instructions =
                    accounting.other_program_instructions.saturating_add(1)
            }
            Err(_) => {
                accounting.malformed_native_shape =
                    accounting.malformed_native_shape.saturating_add(1)
            }
        }
    }
    accounting
}

/// The measured devnet sample from `docs/ARCHITECTURE.md` (2026-12-16,
/// slots 533729155–533729157): 127 transactions, 124 uncovered,
/// of which 15 invoked the upgradeable loader and 6 the Ed25519
/// precompile (per-program transaction counts; one transaction can
/// invoke both, and can also invoke application programs).
pub const DEVNET_SAMPLE_TOTAL_TXS: usize = 127;
pub const DEVNET_SAMPLE_UNCOVERED_TXS: usize = 124;
pub const DEVNET_SAMPLE_BPF_LOADER_UPGRADEABLE_TXS: usize = 15;
pub const DEVNET_SAMPLE_ED25519_TXS: usize = 6;

/// What this module does to the devnet sample's numbers, stated
/// without conflation. Classification names the loader/Ed25519
/// instruction shapes inside at most 21 and at least 15 distinct
/// uncovered transactions (the range is the unknown overlap
/// between the two per-program counts). It executes none of them
/// and makes none of them covered: every one of the 124 stays
/// uncovered for execution until a later module actually executes
/// the programs involved, including any application programs in
/// the same transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevnetSampleAccounting {
    pub uncovered_txs: usize,
    /// Distinct uncovered transactions invoking a program this
    /// module classifies: at least the larger per-program count.
    pub txs_with_classified_program_min: usize,
    /// At most the sum of the per-program counts.
    pub txs_with_classified_program_max: usize,
    /// Transactions this module executes: zero, by construction.
    pub txs_executed_by_this_module: usize,
    /// Transactions this module makes covered: zero. Classification
    /// is not coverage.
    pub txs_made_covered_by_this_module: usize,
    /// Uncovered transactions remaining after this module: all of
    /// them, because classification changes no execution outcome.
    pub uncovered_txs_remaining: usize,
}

/// Accounting for the measured devnet sample; see
/// [`DevnetSampleAccounting`].
pub fn devnet_sample_accounting() -> DevnetSampleAccounting {
    DevnetSampleAccounting {
        uncovered_txs: DEVNET_SAMPLE_UNCOVERED_TXS,
        txs_with_classified_program_min: DEVNET_SAMPLE_BPF_LOADER_UPGRADEABLE_TXS
            .max(DEVNET_SAMPLE_ED25519_TXS),
        txs_with_classified_program_max: DEVNET_SAMPLE_BPF_LOADER_UPGRADEABLE_TXS
            + DEVNET_SAMPLE_ED25519_TXS,
        txs_executed_by_this_module: 0,
        txs_made_covered_by_this_module: 0,
        uncovered_txs_remaining: DEVNET_SAMPLE_UNCOVERED_TXS,
    }
}

// ---------------------------------------------------------------------------
// Strict decode/validation layer. Model, not canonical
// execution: see module docs. Every decoder consumes its input
// exactly; trailing bytes are rejected.
// ---------------------------------------------------------------------------

/// How much a strict validation actually proved. Never execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeValidationLevel {
    /// Wire layout decoded field-by-field and model rules checked.
    StrictDecodedModel,
    /// Named shape with exact/fixed length only; payload contents
    /// not decoded (layout not pinned in this module) or, for
    /// precompiles, signatures not verified by this call.
    ShapeOnlyNotVerified,
    /// Program identified, payload layout not pinned here.
    IdentifiedOnly,
}

impl NativeValidationLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            NativeValidationLevel::StrictDecodedModel => "strict-decoded-model",
            NativeValidationLevel::ShapeOnlyNotVerified => "shape-only-not-verified",
            NativeValidationLevel::IdentifiedOnly => "identified-only",
        }
    }
}

/// Result of [`validate_native_strict`]. `EXECUTED` is structurally
/// false: this layer decodes/validates models, it does not run
/// native programs, check accounts, or cover transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictNativeValidation {
    pub program: NativeProgram,
    pub label: String,
    pub level: NativeValidationLevel,
    /// Entries/slots/lockouts/keys/addresses/bytes decoded, by kind.
    pub item_count: usize,
}

impl StrictNativeValidation {
    pub const EXECUTED: bool = false;
    pub const fn is_execution(&self) -> bool {
        Self::EXECUTED
    }
}

fn pubkey_at(data: &[u8], at: usize) -> Result<[u8; 32], NativeParseError> {
    let bytes = slice(data, "pubkey", at, 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(bytes);
    Ok(key)
}

fn option_i64(
    data: &[u8],
    at: usize,
    field: &'static str,
) -> Result<(Option<i64>, usize), NativeParseError> {
    let tag = *data.get(at).ok_or(NativeParseError::Truncated {
        needed: at + 1,
        len: data.len(),
    })?;
    match tag {
        0 => Ok((None, at + 1)),
        1 => Ok((Some(read_u64(data, at + 1)? as i64), at + 9)),
        _ => Err(NativeParseError::InvalidTag { field, tag }),
    }
}

fn option_u64(
    data: &[u8],
    at: usize,
    field: &'static str,
) -> Result<(Option<u64>, usize), NativeParseError> {
    let tag = *data.get(at).ok_or(NativeParseError::Truncated {
        needed: at + 1,
        len: data.len(),
    })?;
    match tag {
        0 => Ok((None, at + 1)),
        1 => Ok((Some(read_u64(data, at + 1)?), at + 9)),
        _ => Err(NativeParseError::InvalidTag { field, tag }),
    }
}

/// One decoded vote lockout: slot + confirmation count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteLockout {
    pub slot: u64,
    pub confirmation_count: u32,
}

/// Canonical tower depth cap (`MAX_LOCKOUT_HISTORY`); a lockout
/// list longer than this cannot be a live tower state.
pub const MAX_VOTE_LOCKOUTS: usize = 31;

/// Canonical derived-key seed cap (`MAX_SEED_LEN`); strict seed
/// decoders reject longer authority seeds.
pub const MAX_AUTHORITY_SEED_BYTES: usize = 32;

fn check_seed_len(seed: &str) -> Result<(), NativeParseError> {
    if seed.len() > MAX_AUTHORITY_SEED_BYTES {
        Err(NativeParseError::ValueTooLarge {
            field: "authority seed length",
            value: seed.len() as u64,
            max: MAX_AUTHORITY_SEED_BYTES as u64,
        })
    } else {
        Ok(())
    }
}

fn decode_lockouts(data: &[u8], at: usize) -> Result<(Vec<VoteLockout>, usize), NativeParseError> {
    let count = read_u64(data, at)?;
    if count == 0 {
        return Err(NativeParseError::ZeroValue {
            field: "vote lockouts",
        });
    }
    if count > MAX_VOTE_LOCKOUTS as u64 {
        return Err(NativeParseError::ValueTooLarge {
            field: "vote lockout count",
            value: count,
            max: MAX_VOTE_LOCKOUTS as u64,
        });
    }
    let mut lockouts = Vec::with_capacity(count as usize);
    let mut cursor = at + 8;
    for _ in 0..count {
        let slot = read_u64(data, cursor)?;
        let confirmation_count = read_u32(data, cursor + 8)?;
        if confirmation_count == 0 {
            return Err(NativeParseError::ZeroValue {
                field: "lockout confirmation count",
            });
        }
        if confirmation_count > MAX_VOTE_LOCKOUTS as u32 {
            return Err(NativeParseError::ValueTooLarge {
                field: "lockout confirmation count",
                value: u64::from(confirmation_count),
                max: MAX_VOTE_LOCKOUTS as u64,
            });
        }
        if lockouts.last().is_some_and(|prev: &VoteLockout| {
            slot <= prev.slot || confirmation_count > prev.confirmation_count
        }) {
            return Err(NativeParseError::NonMonotonicSlots { field: "lockout" });
        }
        lockouts.push(VoteLockout {
            slot,
            confirmation_count,
        });
        cursor += 12;
    }
    Ok((lockouts, cursor))
}

/// Decoded vote-state-update body shared by UpdateVoteState,
/// TowerSync and their switch variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteStateUpdateModel {
    pub lockouts: Vec<VoteLockout>,
    pub root: Option<u64>,
    pub hash: [u8; 32],
    pub timestamp: Option<i64>,
    /// TowerSync only: the block id the tower was synced against.
    pub block_id: Option<[u8; 32]>,
    /// Switch variants only: proof hash of the fork switched from.
    pub switch_proof_hash: Option<[u8; 32]>,
}

fn decode_vote_state_update(
    data: &[u8],
    at: usize,
    tower_sync: bool,
    switch: bool,
) -> Result<VoteStateUpdateModel, NativeParseError> {
    let (lockouts, cursor) = decode_lockouts(data, at)?;
    let (root, cursor) = option_u64(data, cursor, "vote root")?;
    if let Some(root) = root
        && lockouts.iter().any(|l| root >= l.slot)
    {
        return Err(NativeParseError::NonMonotonicSlots { field: "vote root" });
    }
    let hash = pubkey_at(data, cursor)?;
    if hash == [0u8; 32] {
        return Err(NativeParseError::ZeroValue { field: "vote hash" });
    }
    let (timestamp, mut cursor) = option_i64(data, cursor + 32, "vote timestamp")?;
    if timestamp.is_some_and(|t| t < 0) {
        return Err(NativeParseError::ZeroValue {
            field: "vote timestamp (negative)",
        });
    }
    let block_id = if tower_sync {
        let id = pubkey_at(data, cursor)?;
        cursor += 32;
        Some(id)
    } else {
        None
    };
    let switch_proof_hash = if switch {
        let proof = pubkey_at(data, cursor)?;
        cursor += 32;
        Some(proof)
    } else {
        None
    };
    expect_exact(data, cursor)?;
    Ok(VoteStateUpdateModel {
        lockouts,
        root,
        hash,
        timestamp,
        block_id,
        switch_proof_hash,
    })
}

/// Strictly decoded Vote instruction model. `ShapeOnly` kinds are
/// named with exact length enforced by classification but their
/// payload layout is not pinned here, so nothing is claimed about
/// their contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoteStrictModel {
    InitializeAccount {
        node_pubkey: [u8; 32],
        authorized_voter: [u8; 32],
        authorized_withdrawer: [u8; 32],
        commission: u8,
    },
    Authorize {
        new_authority: [u8; 32],
        authorize_type: u32,
    },
    Vote {
        slots: Vec<u64>,
        hash: [u8; 32],
        timestamp: Option<i64>,
        switch_proof_hash: Option<[u8; 32]>,
    },
    Withdraw {
        lamports: u64,
    },
    UpdateCommission {
        commission: u8,
    },
    AuthorizeChecked {
        authorize_type: u32,
    },
    StateUpdate {
        kind: VoteInstructionKind,
        update: VoteStateUpdateModel,
    },
    AuthorizeWithSeed {
        authorize_type: u32,
        owner: [u8; 32],
        seed: String,
        /// `None` for the checked variant (new authority is an
        /// account, not instruction data).
        new_authority: Option<[u8; 32]>,
    },
    InitializeAccountV2 {
        node_pubkey: [u8; 32],
        authorized_voter: [u8; 32],
        bls_pubkey: [u8; 48],
        bls_proof_of_possession: [u8; 96],
        authorized_withdrawer: [u8; 32],
        inflation_rewards_commission_bps: u16,
        block_revenue_commission_bps: u16,
    },
    UpdateCommissionCollector {
        commission_kind: u32,
    },
    UpdateCommissionBps {
        commission_bps: u16,
        commission_kind: u32,
    },
    DepositDelegatorRewards {
        lamports: u64,
    },
    UpdateValidatorIdentity,
    ShapeOnly {
        kind: VoteInstructionKind,
        payload_len: usize,
    },
}

impl VoteStrictModel {
    pub fn level(&self) -> NativeValidationLevel {
        match self {
            VoteStrictModel::ShapeOnly { .. } => NativeValidationLevel::ShapeOnlyNotVerified,
            _ => NativeValidationLevel::StrictDecodedModel,
        }
    }
    pub fn item_count(&self) -> usize {
        match self {
            VoteStrictModel::Vote { slots, .. } => slots.len(),
            VoteStrictModel::StateUpdate { update, .. } => update.lockouts.len(),
            _ => 1,
        }
    }
}

/// Strictly decode a Vote instruction. Variable payloads (Vote,
/// VoteSwitch, UpdateVoteState[/Switch], TowerSync[/Switch]) are
/// decoded field-by-field with exact consumption — closing the
/// "minimum length only" gap for those kinds. Compact, seed,
/// V2-init and commission-collector kinds stay `ShapeOnly`.
pub fn decode_vote_strict(data: &[u8]) -> Result<VoteStrictModel, NativeParseError> {
    check_len(data)?;
    // Classification first: unknown discriminant / wrong fixed
    // length / bad nested enum reject exactly as before.
    let kind = match classify_vote(data)? {
        Some(kind) => kind,
        None => {
            return Err(NativeParseError::InvalidNestedDiscriminant {
                field: "vote instruction",
                value: read_u32(data, 0)?,
            });
        }
    };
    use VoteInstructionKind as K;
    let model = match kind {
        K::InitializeAccount => {
            let commission = data[4 + 96];
            if commission > 100 {
                return Err(NativeParseError::CommissionTooHigh { commission });
            }
            VoteStrictModel::InitializeAccount {
                node_pubkey: pubkey_at(data, 4)?,
                authorized_voter: pubkey_at(data, 36)?,
                authorized_withdrawer: pubkey_at(data, 68)?,
                commission,
            }
        }
        K::Authorize => VoteStrictModel::Authorize {
            new_authority: pubkey_at(data, 4)?,
            authorize_type: read_u32(data, 36)?,
        },
        K::Vote | K::VoteSwitch => {
            let count = read_u64(data, 4)?;
            // Each slot is 8 bytes; count must fit the data exactly
            // (hash + timestamp option [+ switch hash] follow).
            let slots_end = 12usize
                .checked_add((count as usize).checked_mul(8).ok_or(
                    NativeParseError::CountExceedsData {
                        count,
                        len: data.len(),
                    },
                )?)
                .ok_or(NativeParseError::CountExceedsData {
                    count,
                    len: data.len(),
                })?;
            if slots_end > data.len() {
                return Err(NativeParseError::CountExceedsData {
                    count,
                    len: data.len(),
                });
            }
            if count == 0 {
                return Err(NativeParseError::ZeroValue {
                    field: "vote slots",
                });
            }
            if count > MAX_VOTE_LOCKOUTS as u64 {
                return Err(NativeParseError::ValueTooLarge {
                    field: "vote slots",
                    value: count,
                    max: MAX_VOTE_LOCKOUTS as u64,
                });
            }
            let mut slots = Vec::with_capacity(count as usize);
            for i in 0..count as usize {
                let slot = read_u64(data, 12 + i * 8)?;
                if slots.last().is_some_and(|prev: &u64| slot <= *prev) {
                    return Err(NativeParseError::NonMonotonicSlots { field: "vote" });
                }
                slots.push(slot);
            }
            let hash = pubkey_at(data, slots_end)?;
            if hash == [0u8; 32] {
                return Err(NativeParseError::ZeroValue { field: "vote hash" });
            }
            let (timestamp, mut cursor) = option_i64(data, slots_end + 32, "vote timestamp")?;
            if timestamp.is_some_and(|t| t < 0) {
                return Err(NativeParseError::ZeroValue {
                    field: "vote timestamp (negative)",
                });
            }
            let switch_proof_hash = if kind == K::VoteSwitch {
                let proof = pubkey_at(data, cursor)?;
                cursor += 32;
                Some(proof)
            } else {
                None
            };
            expect_exact(data, cursor)?;
            VoteStrictModel::Vote {
                slots,
                hash,
                timestamp,
                switch_proof_hash,
            }
        }
        K::Withdraw => VoteStrictModel::Withdraw {
            lamports: read_u64(data, 4)?,
        },
        K::UpdateCommission => {
            let commission = data[4];
            if commission > 100 {
                return Err(NativeParseError::CommissionTooHigh { commission });
            }
            VoteStrictModel::UpdateCommission { commission }
        }
        K::AuthorizeChecked => VoteStrictModel::AuthorizeChecked {
            authorize_type: read_u32(data, 4)?,
        },
        K::UpdateVoteState | K::UpdateVoteStateSwitch | K::TowerSync | K::TowerSyncSwitch => {
            let update = decode_vote_state_update(
                data,
                4,
                matches!(kind, K::TowerSync | K::TowerSyncSwitch),
                matches!(kind, K::UpdateVoteStateSwitch | K::TowerSyncSwitch),
            )?;
            VoteStrictModel::StateUpdate { kind, update }
        }
        K::UpdateValidatorIdentity => VoteStrictModel::UpdateValidatorIdentity,
        K::AuthorizeWithSeed | K::AuthorizeCheckedWithSeed => {
            // Layout pinned in classify_vote; re-walk to retain fields.
            let seed_len = read_u64(data, 40)? as usize;
            let seed = std::str::from_utf8(slice(data, "authority seed", 48, seed_len)?)
                .map_err(|_| NativeParseError::InvalidTag {
                    field: "authority seed utf-8",
                    tag: 0,
                })?
                .to_string();
            check_seed_len(&seed)?;
            VoteStrictModel::AuthorizeWithSeed {
                authorize_type: read_u32(data, 4)?,
                owner: pubkey_at(data, 8)?,
                new_authority: if kind == K::AuthorizeWithSeed {
                    Some(pubkey_at(data, 48 + seed_len)?)
                } else {
                    None
                },
                seed,
            }
        }
        K::InitializeAccountV2 => {
            // bps are stored as any u16 canonically (capped at
            // 10_000 only during commission calculation), so no
            // range rejection here. BLS bytes are retained, not
            // verified: no BLS primitive is a dependency.
            let mut bls_pubkey = [0u8; 48];
            bls_pubkey.copy_from_slice(slice(data, "bls pubkey", 68, 48)?);
            let mut bls_proof_of_possession = [0u8; 96];
            bls_proof_of_possession.copy_from_slice(slice(
                data,
                "bls proof of possession",
                116,
                96,
            )?);
            // All-zero BLS material can never be a valid
            // pubkey/proof; reject instead of StrictDecodedModel.
            // Non-zero material is still retained unverified (no
            // BLS primitive dependency) — labelled in model docs.
            if bls_pubkey.iter().all(|b| *b == 0) {
                return Err(NativeParseError::ZeroValue {
                    field: "vote bls pubkey",
                });
            }
            if bls_proof_of_possession.iter().all(|b| *b == 0) {
                return Err(NativeParseError::ZeroValue {
                    field: "vote bls proof of possession",
                });
            }
            VoteStrictModel::InitializeAccountV2 {
                node_pubkey: pubkey_at(data, 4)?,
                authorized_voter: pubkey_at(data, 36)?,
                bls_pubkey,
                bls_proof_of_possession,
                authorized_withdrawer: pubkey_at(data, 212)?,
                inflation_rewards_commission_bps: read_u16(data, 244)?,
                block_revenue_commission_bps: read_u16(data, 246)?,
            }
        }
        K::UpdateCommissionCollector => VoteStrictModel::UpdateCommissionCollector {
            commission_kind: read_u32(data, 4)?,
        },
        K::UpdateCommissionBps => VoteStrictModel::UpdateCommissionBps {
            commission_bps: read_u16(data, 4)?,
            commission_kind: read_u32(data, 6)?,
        },
        K::DepositDelegatorRewards => VoteStrictModel::DepositDelegatorRewards {
            lamports: read_u64(data, 4)?,
        },
        other => VoteStrictModel::ShapeOnly {
            kind: other,
            payload_len: data.len() - 4,
        },
    };
    Ok(model)
}

/// Strictly decoded Stake instruction model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StakeStrictModel {
    Initialize {
        staker: [u8; 32],
        withdrawer: [u8; 32],
        lockup_timestamp: i64,
        lockup_epoch: u64,
        lockup_custodian: [u8; 32],
    },
    Authorize {
        new_authority: [u8; 32],
        authorize_type: u32,
    },
    /// Split / Withdraw / MoveStake / MoveLamports (positive only).
    Amount {
        kind: StakeInstructionKind,
        lamports: u64,
    },
    SetLockup {
        kind: StakeInstructionKind,
        timestamp: Option<i64>,
        epoch: Option<u64>,
        custodian: Option<[u8; 32]>,
    },
    AuthorizeWithSeed {
        new_authority: Option<[u8; 32]>,
        authorize_type: u32,
        seed: String,
        owner: [u8; 32],
    },
    AuthorizeChecked {
        authorize_type: u32,
    },
    Unit {
        kind: StakeInstructionKind,
    },
}

impl StakeStrictModel {
    pub fn level(&self) -> NativeValidationLevel {
        NativeValidationLevel::StrictDecodedModel
    }
}

/// Strictly decode a Stake instruction (all kinds have pinned
/// layouts; seed strings are retained, amounts must be positive).
pub fn decode_stake_strict(data: &[u8]) -> Result<StakeStrictModel, NativeParseError> {
    check_len(data)?;
    let kind = match classify_stake(data)? {
        Some(kind) => kind,
        None => {
            return Err(NativeParseError::InvalidNestedDiscriminant {
                field: "stake instruction",
                value: read_u32(data, 0)?,
            });
        }
    };
    use StakeInstructionKind as K;
    let model = match kind {
        K::Initialize => StakeStrictModel::Initialize {
            staker: pubkey_at(data, 4)?,
            withdrawer: pubkey_at(data, 36)?,
            lockup_timestamp: read_u64(data, 68)? as i64,
            lockup_epoch: read_u64(data, 76)?,
            lockup_custodian: pubkey_at(data, 84)?,
        },
        K::Authorize => StakeStrictModel::Authorize {
            new_authority: pubkey_at(data, 4)?,
            authorize_type: read_u32(data, 36)?,
        },
        K::Split | K::Withdraw | K::MoveStake | K::MoveLamports => {
            let lamports = read_u64(data, 4)?;
            if lamports == 0 {
                return Err(NativeParseError::ZeroValue {
                    field: "stake amount",
                });
            }
            StakeStrictModel::Amount { kind, lamports }
        }
        K::SetLockup | K::SetLockupChecked => {
            let (timestamp, at) = option_i64(data, 4, "lockup unix timestamp")?;
            let (epoch, at) = option_u64(data, at, "lockup epoch")?;
            let tag = *data.get(at).ok_or(NativeParseError::Truncated {
                needed: at + 1,
                len: data.len(),
            })?;
            let custodian = match tag {
                0 => None,
                1 => Some(pubkey_at(data, at + 1)?),
                _ => {
                    return Err(NativeParseError::InvalidTag {
                        field: "lockup custodian",
                        tag,
                    });
                }
            };
            StakeStrictModel::SetLockup {
                kind,
                timestamp,
                epoch,
                custodian,
            }
        }
        K::AuthorizeWithSeed | K::AuthorizeCheckedWithSeed => {
            let (new_authority, type_at) = if kind == K::AuthorizeWithSeed {
                (Some(pubkey_at(data, 4)?), 36)
            } else {
                (None, 4)
            };
            let authorize_type = read_u32(data, type_at)?;
            let seed_len = read_u64(data, type_at + 4)? as usize;
            let seed_bytes = slice(data, "authority seed", type_at + 12, seed_len)?;
            let seed = std::str::from_utf8(seed_bytes)
                .map_err(|_| NativeParseError::InvalidTag {
                    field: "authority seed utf-8",
                    tag: 0,
                })?
                .to_string();
            check_seed_len(&seed)?;
            let owner = pubkey_at(data, type_at + 12 + seed_len)?;
            StakeStrictModel::AuthorizeWithSeed {
                new_authority,
                authorize_type,
                seed,
                owner,
            }
        }
        K::AuthorizeChecked => StakeStrictModel::AuthorizeChecked {
            authorize_type: read_u32(data, 4)?,
        },
        unit => StakeStrictModel::Unit { kind: unit },
    };
    Ok(model)
}

/// Strictly decoded Config store: keys retained, duplicates and
/// the empty key list rejected (model rules), config data measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigStrictModel {
    pub keys: Vec<([u8; 32], bool)>,
    pub config_data_len: usize,
}

pub fn decode_config_strict(data: &[u8]) -> Result<ConfigStrictModel, NativeParseError> {
    let shape = parse_config_store(data)?;
    if shape.key_count == 0 {
        return Err(NativeParseError::ZeroValue {
            field: "config keys",
        });
    }
    let mut keys = Vec::with_capacity(shape.key_count);
    for i in 0..shape.key_count {
        keys.push((pubkey_at(data, 8 + i * 33)?, data[8 + i * 33 + 32] == 1));
    }
    // Duplicate check on a sorted copy: key_count can reach ~31k
    // under MAX_CLASSIFY_DATA_BYTES, where a pairwise scan is a
    // quadratic-work hazard on hostile bundles.
    let mut sorted: Vec<[u8; 32]> = keys.iter().map(|(key, _)| *key).collect();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(NativeParseError::DuplicateEntry {
            field: "config keys",
        });
    }
    Ok(ConfigStrictModel {
        keys,
        config_data_len: shape.config_data_len,
    })
}

/// Strictly decoded Address Lookup Table instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupTableStrictModel {
    Create { recent_slot: u64, bump_seed: u8 },
    Extend { addresses: Vec<[u8; 32]> },
    Unit { kind: AddressLookupTableInstruction },
}

pub fn decode_lookup_table_strict(data: &[u8]) -> Result<LookupTableStrictModel, NativeParseError> {
    check_len(data)?;
    let class = match classify_lookup_table(data)? {
        Some(class) => class,
        None => {
            return Err(NativeParseError::InvalidNestedDiscriminant {
                field: "address lookup table instruction",
                value: read_u32(data, 0)?,
            });
        }
    };
    let model = match class {
        AddressLookupTableInstruction::CreateLookupTable {
            recent_slot,
            bump_seed,
        } => LookupTableStrictModel::Create {
            recent_slot,
            bump_seed,
        },
        AddressLookupTableInstruction::ExtendLookupTable { new_address_count } => {
            if new_address_count == 0 {
                return Err(NativeParseError::ZeroValue {
                    field: "lookup table extension",
                });
            }
            let mut addresses = Vec::with_capacity(new_address_count);
            for i in 0..new_address_count {
                let address = pubkey_at(data, 12 + i * 32)?;
                if addresses.contains(&address) {
                    return Err(NativeParseError::DuplicateEntry {
                        field: "lookup table extension",
                    });
                }
                addresses.push(address);
            }
            LookupTableStrictModel::Extend { addresses }
        }
        unit => LookupTableStrictModel::Unit { kind: unit },
    };
    Ok(model)
}

/// Canonical per-account data cap (`MAX_PERMITTED_DATA_LENGTH`).
pub const MAX_PROGRAM_DATA_LEN: u64 = 10_485_760;
/// Serialized Buffer account metadata prefix (discriminant +
/// optional authority): program bytes start at this offset.
pub const LOADER_BUFFER_METADATA_BYTES: u64 = 37;
/// Serialized ProgramData account metadata prefix (discriminant +
/// slot + optional upgrade authority).
pub const LOADER_PROGRAMDATA_METADATA_BYTES: u64 = 45;
/// Serialized Program account length (discriminant + programdata
/// address).
pub const LOADER_PROGRAM_ACCOUNT_BYTES: u64 = 36;

/// Strictly validate an upgradeable-loader instruction beyond
/// classification: non-empty writes with checked end offset,
/// deploy size within the account data cap, positive extension.
/// Account/state checks (buffer authority, program ownership, …)
/// are NOT modelled here and remain execution blockers.
pub fn validate_bpf_loader_strict(data: &[u8]) -> Result<BpfLoaderInstruction, NativeParseError> {
    check_len(data)?;
    let class = match classify_bpf_loader(data)? {
        Some(class) => class,
        None => {
            return Err(NativeParseError::InvalidNestedDiscriminant {
                field: "bpf loader instruction",
                value: read_u32(data, 0)?,
            });
        }
    };
    match class {
        BpfLoaderInstruction::Write { offset, byte_count } => {
            if byte_count == 0 {
                return Err(NativeParseError::ZeroValue {
                    field: "loader write bytes",
                });
            }
            // Buffer account = 37-byte metadata + ELF area.
            let end = 37u64 + u64::from(offset) + byte_count as u64;
            if end > MAX_PROGRAM_DATA_LEN {
                return Err(NativeParseError::ValueTooLarge {
                    field: "loader write end offset (incl. buffer header)",
                    value: end,
                    max: MAX_PROGRAM_DATA_LEN,
                });
            }
        }
        BpfLoaderInstruction::DeployWithMaxDataLen { max_data_len } => {
            if max_data_len < 45 {
                return Err(NativeParseError::ValueTooLarge {
                    field: "deploy max data len below programdata header (45)",
                    value: max_data_len,
                    max: MAX_PROGRAM_DATA_LEN,
                });
            }
            // Fix: `max_data_len` is program capacity, not
            // account length. The ProgramData account created is
            // metadata (45) + max_data_len, so approving
            // max_data_len == MAX_PROGRAM_DATA_LEN approved an
            // account 45 bytes over the per-account cap that the
            // canonical loader/system program must reject.
            if max_data_len > MAX_PROGRAM_DATA_LEN - LOADER_PROGRAMDATA_METADATA_BYTES {
                return Err(NativeParseError::ValueTooLarge {
                    field: "deploy max data len (excl. programdata header)",
                    value: max_data_len,
                    max: MAX_PROGRAM_DATA_LEN - LOADER_PROGRAMDATA_METADATA_BYTES,
                });
            }
        }
        BpfLoaderInstruction::ExtendProgram { additional_bytes }
        | BpfLoaderInstruction::ExtendProgramChecked { additional_bytes } => {
            if additional_bytes == 0 {
                return Err(NativeParseError::ZeroValue {
                    field: "extend program bytes",
                });
            }
            // Fix: the existing ProgramData account is at
            // least its 45-byte metadata, so an extension larger
            // than cap - 45 can never fit under the per-account
            // cap, whatever the current program length is.
            if u64::from(additional_bytes)
                > MAX_PROGRAM_DATA_LEN - LOADER_PROGRAMDATA_METADATA_BYTES
            {
                return Err(NativeParseError::ValueTooLarge {
                    field: "extend program bytes",
                    value: u64::from(additional_bytes),
                    max: MAX_PROGRAM_DATA_LEN - LOADER_PROGRAMDATA_METADATA_BYTES,
                });
            }
        }
        _ => {}
    }
    Ok(class)
}

// ---------------------------------------------------------------------------
// Precompile strict shape (still not signature verification for
// secp256k1/secp256r1: no such primitive is a dependency here)
// ---------------------------------------------------------------------------

/// secp256k1 curve order `n`; valid `r`/`s` are in `1..n`.
pub const SECP256K1_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
/// NIST P-256 (secp256r1) curve order `n`.
pub const SECP256R1_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
/// Half order; the secp256r1 precompile enforces low-S
/// (`s <= n/2`, SIMD-0075), unlike secp256k1 recovery.
pub const SECP256R1_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

fn scalar_in_range(scalar: &[u8], order: &[u8; 32]) -> bool {
    scalar.len() == 32 && scalar.iter().any(|byte| *byte != 0) && scalar < order.as_slice()
}

fn check_header_overlap(
    field: &'static str,
    self_contained: bool,
    offset: usize,
    len: usize,
    records_end: usize,
) -> Result<(), NativeParseError> {
    // Zero-length slices reference no header bytes.
    if self_contained && len > 0 && offset < records_end {
        Err(NativeParseError::ReferencedHeaderBytes { field })
    } else {
        Ok(())
    }
}

/// One strict-checked secp256k1 entry. Shape evidence only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Secp256k1StrictEntry {
    pub recovery_id: u8,
    pub eth_address: [u8; 20],
    pub message_len: usize,
}

/// Strict secp256k1 shape: non-empty, bounds, recovery id, `r`/`s`
/// in `1..n`, and self-references outside the header/records.
/// **Not signature verification** — recovery needs a secp256k1 +
/// Keccak primitive this crate does not depend on, and none is
/// approximated with custom cryptography.
pub fn validate_secp256k1_strict(
    data: &[u8],
    instruction_datas: &[&[u8]],
    current_index: usize,
) -> Result<Vec<Secp256k1StrictEntry>, NativeParseError> {
    let parsed = parse_secp256k1_instruction(data)?;
    if parsed.entries.is_empty() {
        return Err(NativeParseError::EmptyPrecompile {
            program: "secp256k1",
        });
    }
    // Reuse the bounds/recovery check, then add scalar/header rules.
    check_secp256k1_shape(data, instruction_datas, current_index)?;
    let records_end = SECP256K1_HEADER_BYTES + parsed.entries.len() * SECP256K1_OFFSETS_BYTES;
    let mut entries = Vec::with_capacity(parsed.entries.len());
    for (index, entry) in parsed.entries.iter().enumerate() {
        let self_ref = |value: u8| {
            value == SECP256K1_CURRENT_INSTRUCTION || usize::from(value) == current_index
        };
        check_header_overlap(
            "signature",
            self_ref(entry.signature_instruction_index),
            usize::from(entry.signature_offset),
            65,
            records_end,
        )?;
        check_header_overlap(
            "eth address",
            self_ref(entry.eth_address_instruction_index),
            usize::from(entry.eth_address_offset),
            20,
            records_end,
        )?;
        check_header_overlap(
            "message",
            self_ref(entry.message_instruction_index),
            usize::from(entry.message_data_offset),
            usize::from(entry.message_data_size),
            records_end,
        )?;
        let to_index = |value: u8| {
            if self_ref(value) {
                usize::MAX
            } else {
                usize::from(value)
            }
        };
        let signature = resolve(
            "signature",
            to_index(entry.signature_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.signature_offset),
            65,
        )?;
        if !scalar_in_range(&signature[0..32], &SECP256K1_ORDER) {
            return Err(NativeParseError::InvalidSecp256k1Scalar { index, field: "r" });
        }
        if !scalar_in_range(&signature[32..64], &SECP256K1_ORDER) {
            return Err(NativeParseError::InvalidSecp256k1Scalar { index, field: "s" });
        }
        let address = resolve(
            "eth address",
            to_index(entry.eth_address_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.eth_address_offset),
            20,
        )?;
        let mut eth_address = [0u8; 20];
        eth_address.copy_from_slice(address);
        entries.push(Secp256k1StrictEntry {
            recovery_id: signature[64],
            eth_address,
            message_len: usize::from(entry.message_data_size),
        });
    }
    Ok(entries)
}

/// Strict Ed25519 *shape* (non-empty, bounds, header overlap).
/// Signature evidence still comes only from
/// [`verify_ed25519_instruction`]; this exists so callers that
/// cannot verify yet cannot mistake `Ok(0)` for success.
pub fn validate_ed25519_shape_strict(
    data: &[u8],
    instruction_datas: &[&[u8]],
    current_index: usize,
) -> Result<usize, NativeParseError> {
    let parsed = parse_ed25519_instruction(data)?;
    if parsed.entries.is_empty() {
        return Err(NativeParseError::EmptyPrecompile { program: "ed25519" });
    }
    match instruction_datas.get(current_index) {
        Some(supplied) if *supplied == data => {}
        _ => {
            return Err(NativeParseError::InstructionIndexOutOfRange {
                field: "current instruction",
                index: current_index,
            });
        }
    }
    let records_end = ED25519_HEADER_BYTES + parsed.entries.len() * ED25519_OFFSETS_BYTES;
    for entry in &parsed.entries {
        let self_ref = |value: u16| {
            value == ED25519_CURRENT_INSTRUCTION || usize::from(value) == current_index
        };
        check_header_overlap(
            "signature",
            self_ref(entry.signature_instruction_index),
            usize::from(entry.signature_offset),
            64,
            records_end,
        )?;
        check_header_overlap(
            "public key",
            self_ref(entry.public_key_instruction_index),
            usize::from(entry.public_key_offset),
            32,
            records_end,
        )?;
        check_header_overlap(
            "message",
            self_ref(entry.message_instruction_index),
            usize::from(entry.message_data_offset),
            usize::from(entry.message_data_size),
            records_end,
        )?;
        let to_index = |value: u16| {
            if self_ref(value) {
                usize::MAX
            } else {
                usize::from(value)
            }
        };
        resolve(
            "signature",
            to_index(entry.signature_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.signature_offset),
            64,
        )?;
        resolve(
            "public key",
            to_index(entry.public_key_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.public_key_offset),
            32,
        )?;
        resolve(
            "message",
            to_index(entry.message_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.message_data_offset),
            usize::from(entry.message_data_size),
        )?;
    }
    Ok(parsed.entries.len())
}

// ---------------------------------------------------------------------------
// Canonical native programs missing from NativeProgram above.
// Kept as a separate registry so adding them cannot break the
// exhaustive NativeProgram match in replay code; wiring these into
// replay coverage accounting is a separate, explicit step.
// System / Compute Budget / Memo have their own modules
// (system_program.rs, compute_budget.rs, memo_program.rs).
// ---------------------------------------------------------------------------

/// Secp256r1 (SIMD-0075) precompile id.
pub const SECP256R1_PROGRAM_ID_BASE58: &str = "Secp256r1SigVerify1111111111111111111111111";
pub const SECP256R1_PROGRAM_ID: [u8; 32] = [
    6, 146, 13, 236, 47, 234, 113, 181, 183, 35, 129, 77, 116, 45, 169, 3, 28, 131, 231, 95, 219,
    121, 93, 86, 142, 117, 71, 128, 32, 0, 0, 0,
];
/// Legacy BPF loader v1 (deprecated) id.
pub const BPF_LOADER_V1_PROGRAM_ID_BASE58: &str = "BPFLoader1111111111111111111111111111111111";
pub const BPF_LOADER_V1_PROGRAM_ID: [u8; 32] = [
    2, 168, 246, 145, 78, 136, 161, 107, 189, 35, 149, 133, 95, 100, 4, 217, 180, 244, 86, 183,
    130, 27, 176, 20, 87, 73, 66, 140, 0, 0, 0, 0,
];
/// BPF loader v2 (non-upgradeable) id.
pub const BPF_LOADER_V2_PROGRAM_ID_BASE58: &str = "BPFLoader2111111111111111111111111111111111";
pub const BPF_LOADER_V2_PROGRAM_ID: [u8; 32] = [
    2, 168, 246, 145, 78, 136, 161, 110, 57, 90, 225, 40, 148, 143, 250, 105, 86, 147, 55, 104, 24,
    221, 71, 67, 82, 33, 243, 198, 0, 0, 0, 0,
];
/// BPF loader v4 id (feature-gated; layout not pinned here).
pub const BPF_LOADER_V4_PROGRAM_ID_BASE58: &str = "LoaderV41111111111111111111111111111111111";
pub const BPF_LOADER_V4_PROGRAM_ID: [u8; 32] = [
    0, 22, 100, 53, 67, 155, 229, 6, 135, 101, 178, 246, 43, 95, 9, 161, 6, 158, 63, 30, 175, 197,
    133, 29, 241, 236, 49, 124, 0, 0, 0, 0,
];
/// ZK ElGamal proof program id (proof layouts not pinned here).
pub const ZK_ELGAMAL_PROOF_PROGRAM_ID_BASE58: &str = "ZkE1Gama1Proof11111111111111111111111111111";
pub const ZK_ELGAMAL_PROOF_PROGRAM_ID: [u8; 32] = [
    8, 99, 117, 172, 226, 174, 234, 40, 26, 107, 55, 77, 104, 27, 167, 106, 83, 204, 246, 56, 192,
    116, 85, 147, 108, 5, 208, 101, 64, 0, 0, 0,
];
/// Native loader id: owner of native program accounts, not an
/// instruction-executing program in transactions.
pub const NATIVE_LOADER_PROGRAM_ID_BASE58: &str = "NativeLoader1111111111111111111111111111111";
pub const NATIVE_LOADER_PROGRAM_ID: [u8; 32] = [
    5, 135, 132, 191, 20, 139, 164, 40, 47, 176, 18, 87, 72, 136, 169, 241, 83, 160, 125, 173, 247,
    101, 192, 69, 92, 154, 151, 3, 128, 0, 0, 0,
];

/// A canonical native program not in [`NativeProgram`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdditionalNativeProgram {
    Secp256r1Precompile,
    BpfLoaderV1Deprecated,
    BpfLoaderV2,
    BpfLoaderV4,
    ZkElGamalProof,
    NativeLoader,
}

impl AdditionalNativeProgram {
    pub const ALL: [AdditionalNativeProgram; 6] = [
        AdditionalNativeProgram::Secp256r1Precompile,
        AdditionalNativeProgram::BpfLoaderV1Deprecated,
        AdditionalNativeProgram::BpfLoaderV2,
        AdditionalNativeProgram::BpfLoaderV4,
        AdditionalNativeProgram::ZkElGamalProof,
        AdditionalNativeProgram::NativeLoader,
    ];

    pub fn program_id(self) -> [u8; 32] {
        match self {
            AdditionalNativeProgram::Secp256r1Precompile => SECP256R1_PROGRAM_ID,
            AdditionalNativeProgram::BpfLoaderV1Deprecated => BPF_LOADER_V1_PROGRAM_ID,
            AdditionalNativeProgram::BpfLoaderV2 => BPF_LOADER_V2_PROGRAM_ID,
            AdditionalNativeProgram::BpfLoaderV4 => BPF_LOADER_V4_PROGRAM_ID,
            AdditionalNativeProgram::ZkElGamalProof => ZK_ELGAMAL_PROOF_PROGRAM_ID,
            AdditionalNativeProgram::NativeLoader => NATIVE_LOADER_PROGRAM_ID,
        }
    }

    pub fn base58(self) -> &'static str {
        match self {
            AdditionalNativeProgram::Secp256r1Precompile => SECP256R1_PROGRAM_ID_BASE58,
            AdditionalNativeProgram::BpfLoaderV1Deprecated => BPF_LOADER_V1_PROGRAM_ID_BASE58,
            AdditionalNativeProgram::BpfLoaderV2 => BPF_LOADER_V2_PROGRAM_ID_BASE58,
            AdditionalNativeProgram::BpfLoaderV4 => BPF_LOADER_V4_PROGRAM_ID_BASE58,
            AdditionalNativeProgram::ZkElGamalProof => ZK_ELGAMAL_PROOF_PROGRAM_ID_BASE58,
            AdditionalNativeProgram::NativeLoader => NATIVE_LOADER_PROGRAM_ID_BASE58,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AdditionalNativeProgram::Secp256r1Precompile => "secp256r1-precompile",
            AdditionalNativeProgram::BpfLoaderV1Deprecated => "bpf-loader-v1-deprecated",
            AdditionalNativeProgram::BpfLoaderV2 => "bpf-loader-v2",
            AdditionalNativeProgram::BpfLoaderV4 => "bpf-loader-v4",
            AdditionalNativeProgram::ZkElGamalProof => "zk-elgamal-proof",
            AdditionalNativeProgram::NativeLoader => "native-loader",
        }
    }

    /// Exact reason this program's instructions stay uncovered.
    pub fn uncovered_reason(self) -> &'static str {
        match self {
            AdditionalNativeProgram::Secp256r1Precompile => {
                "secp256r1 shape modelled; P-256 verification primitive not a dependency, not executed"
            }
            AdditionalNativeProgram::BpfLoaderV1Deprecated
            | AdditionalNativeProgram::BpfLoaderV2 => {
                "legacy loader write/finalize shape modelled; program-account state transition not modelled, not executed"
            }
            AdditionalNativeProgram::BpfLoaderV4 => {
                "loader v4 identified only; instruction layout/feature activation not pinned, not executed"
            }
            AdditionalNativeProgram::ZkElGamalProof => {
                "zk elgamal proof identified only; proof verification not modelled, not executed"
            }
            AdditionalNativeProgram::NativeLoader => {
                "native loader owns native program accounts; it does not execute transaction instructions"
            }
        }
    }

    pub fn from_program_id(program_id: &[u8; 32]) -> Option<AdditionalNativeProgram> {
        AdditionalNativeProgram::ALL
            .into_iter()
            .find(|program| program.program_id() == *program_id)
    }
}

/// Secp256r1 offset record: same 14-byte layout as Ed25519
/// (SIMD-0075), 64-byte signature, 33-byte compressed pubkey.
pub type Secp256r1Offsets = Ed25519Offsets;
/// Canonical cap: at most 8 signatures per instruction.
pub const SECP256R1_MAX_SIGNATURES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secp256r1Instruction {
    pub entries: Vec<Secp256r1Offsets>,
}

/// Parse a secp256r1 precompile instruction (count + padding +
/// 14-byte records, count ≤ 8). Shape only.
pub fn parse_secp256r1_instruction(data: &[u8]) -> Result<Secp256r1Instruction, NativeParseError> {
    let parsed = parse_ed25519_instruction(data)?;
    if parsed.entries.len() > SECP256R1_MAX_SIGNATURES {
        return Err(NativeParseError::ValueTooLarge {
            field: "secp256r1 signature count",
            value: parsed.entries.len() as u64,
            max: SECP256R1_MAX_SIGNATURES as u64,
        });
    }
    Ok(Secp256r1Instruction {
        entries: parsed.entries,
    })
}

// ---- point-validity arithmetic -------------------------
// Minimal 256-bit modular arithmetic for the Legendre-symbol
// on-curve check only. Inputs are public keys (no secrets), so no
// constant-time claim is made or needed. p = 2^256 - 2^224 + 2^192
// + 2^96 - 1; curve y^2 = x^3 - 3x + b (mod p).

type U256 = [u64; 4]; // little-endian limbs

const P256_P_LIMBS: U256 = [
    0xffffffffffffffff,
    0x00000000ffffffff,
    0x0000000000000000,
    0xffffffff00000001,
];
const P256_B_LIMBS: U256 = [
    0x3bce3c3e27d2604b,
    0x651d06b0cc53b0f6,
    0xb3ebbd55769886bc,
    0x5ac635d8aa3a93e7,
];

fn u256_from_be(bytes: &[u8]) -> U256 {
    let mut out = [0u64; 4];
    for (i, limb) in out.iter_mut().enumerate() {
        // Limb i (little-endian) is big-endian bytes [24-8i, 32-8i).
        let start = 24 - 8 * i;
        *limb = u64::from_be_bytes(bytes[start..start + 8].try_into().unwrap());
    }
    out
}

/// `(a - b) mod p` for a, b < p.
fn p256_sub(a: &U256, b: &U256) -> U256 {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (v, b1) = a[i].overflowing_sub(b[i]);
        let (v, b2) = v.overflowing_sub(u64::from(borrow));
        out[i] = v;
        borrow = b1 || b2;
    }
    if borrow {
        // Add p back.
        let mut carry = 0u128;
        for i in 0..4 {
            let v = out[i] as u128 + P256_P_LIMBS[i] as u128 + carry;
            out[i] = v as u64;
            carry = v >> 64;
        }
    }
    out
}

/// `(a + b) mod p` for a, b < p.
fn p256_add(a: &U256, b: &U256) -> U256 {
    let mut wide = [0u64; 5];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = a[i] as u128 + b[i] as u128 + carry;
        wide[i] = v as u64;
        carry = v >> 64;
    }
    wide[4] = carry as u64;
    // a + b < 2p, so one conditional subtraction of p suffices.
    let p_wide = [
        P256_P_LIMBS[0],
        P256_P_LIMBS[1],
        P256_P_LIMBS[2],
        P256_P_LIMBS[3],
        0,
    ];
    let ge = (0..5)
        .rev()
        .find_map(|i| match wide[i].cmp(&p_wide[i]) {
            core::cmp::Ordering::Equal => None,
            other => Some(other == core::cmp::Ordering::Greater),
        })
        .unwrap_or(true);
    if ge {
        let mut borrow = false;
        for i in 0..5 {
            let (v, b1) = wide[i].overflowing_sub(p_wide[i]);
            let (v, b2) = v.overflowing_sub(u64::from(borrow));
            wide[i] = v;
            borrow = b1 || b2;
        }
        debug_assert!(!borrow);
    }
    debug_assert_eq!(wide[4], 0);
    [wide[0], wide[1], wide[2], wide[3]]
}

/// `(a * b) mod p` for a, b < p: 512-bit schoolbook product, then
/// bit-serial reduction (validation path only; at most 8 entries).
fn p256_mul(a: &U256, b: &U256) -> U256 {
    let mut product = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = product[i + j] as u128 + a[i] as u128 * b[j] as u128 + carry;
            product[i + j] = v as u64;
            carry = v >> 64;
        }
        product[i + 4] = carry as u64;
    }
    // rem < p before each shift, so rem < 2p after: 5 limbs suffice.
    let mut rem = [0u64; 5];
    for bit in (0..512).rev() {
        let mut carry = (product[bit / 64] >> (bit % 64)) & 1;
        for limb in rem.iter_mut() {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        let p_wide = [
            P256_P_LIMBS[0],
            P256_P_LIMBS[1],
            P256_P_LIMBS[2],
            P256_P_LIMBS[3],
            0,
        ];
        let ge = (0..5)
            .rev()
            .find_map(|i| match rem[i].cmp(&p_wide[i]) {
                core::cmp::Ordering::Equal => None,
                other => Some(other == core::cmp::Ordering::Greater),
            })
            .unwrap_or(true);
        if ge {
            let mut borrow = false;
            for i in 0..5 {
                let (v, b1) = rem[i].overflowing_sub(p_wide[i]);
                let (v, b2) = v.overflowing_sub(u64::from(borrow));
                rem[i] = v;
                borrow = b1 || b2;
            }
            debug_assert!(!borrow);
        }
    }
    [rem[0], rem[1], rem[2], rem[3]]
}

/// `base^exp mod p`, exp as 32 big-endian bytes.
fn p256_pow(base: &U256, exp_be: &[u8; 32]) -> U256 {
    let mut result: U256 = [1, 0, 0, 0];
    for byte in exp_be {
        for shift in (0..8).rev() {
            result = p256_mul(&result, &result);
            if (byte >> shift) & 1 == 1 {
                result = p256_mul(&result, base);
            }
        }
    }
    result
}

/// True when the 33-byte compressed key (prefix already checked
/// 0x02/0x03, x already checked < p) is a curve point.
fn p256_compressed_point_on_curve(public_key: &[u8]) -> bool {
    debug_assert_eq!(public_key.len(), 33);
    let x = u256_from_be(&public_key[1..33]);
    let x2 = p256_mul(&x, &x);
    let x3 = p256_mul(&x2, &x);
    let three_x = p256_add(&p256_add(&x, &x), &x);
    let rhs = p256_add(&p256_sub(&x3, &three_x), &P256_B_LIMBS);
    if rhs == [0, 0, 0, 0] {
        // y = 0 is even; only the 0x02 prefix can name this point.
        return public_key[0] == 0x02;
    }
    // Legendre symbol rhs^((p-1)/2) == 1 iff rhs is a residue.
    const HALF_P_MINUS_1: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ];
    p256_pow(&rhs, &HALF_P_MINUS_1) == [1, 0, 0, 0]
}

/// Strict secp256r1 shape: non-empty, bounds, header overlap,
/// compressed-pubkey prefix 0x02/0x03, pubkey x < p and on the
/// Curve (`x^3 - 3x + b` is a quadratic residue mod
/// p, with matching y parity when y = 0), `r` in `1..n`, `s` in
/// `1..=n/2` (canonical low-S rule). Point validity only; this is
/// **not signature verification**.
pub fn validate_secp256r1_strict(
    data: &[u8],
    instruction_datas: &[&[u8]],
    current_index: usize,
) -> Result<usize, NativeParseError> {
    let parsed = parse_secp256r1_instruction(data)?;
    if parsed.entries.is_empty() {
        return Err(NativeParseError::EmptyPrecompile {
            program: "secp256r1",
        });
    }
    match instruction_datas.get(current_index) {
        Some(supplied) if *supplied == data => {}
        _ => {
            return Err(NativeParseError::InstructionIndexOutOfRange {
                field: "current instruction",
                index: current_index,
            });
        }
    }
    let records_end = ED25519_HEADER_BYTES + parsed.entries.len() * ED25519_OFFSETS_BYTES;
    for (index, entry) in parsed.entries.iter().enumerate() {
        let self_ref = |value: u16| {
            value == ED25519_CURRENT_INSTRUCTION || usize::from(value) == current_index
        };
        check_header_overlap(
            "signature",
            self_ref(entry.signature_instruction_index),
            usize::from(entry.signature_offset),
            64,
            records_end,
        )?;
        check_header_overlap(
            "public key",
            self_ref(entry.public_key_instruction_index),
            usize::from(entry.public_key_offset),
            33,
            records_end,
        )?;
        check_header_overlap(
            "message",
            self_ref(entry.message_instruction_index),
            usize::from(entry.message_data_offset),
            usize::from(entry.message_data_size),
            records_end,
        )?;
        let to_index = |value: u16| {
            if self_ref(value) {
                usize::MAX
            } else {
                usize::from(value)
            }
        };
        let signature = resolve(
            "signature",
            to_index(entry.signature_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.signature_offset),
            64,
        )?;
        if !scalar_in_range(&signature[0..32], &SECP256R1_ORDER) {
            return Err(NativeParseError::InvalidSecp256k1Scalar {
                index,
                field: "secp256r1 r",
            });
        }
        let s = &signature[32..64];
        if !scalar_in_range(s, &SECP256R1_ORDER) || s > SECP256R1_HALF_ORDER.as_slice() {
            return Err(NativeParseError::InvalidSecp256k1Scalar {
                index,
                field: "secp256r1 s (low-S)",
            });
        }
        let public_key = resolve(
            "public key",
            to_index(entry.public_key_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.public_key_offset),
            33,
        )?;
        if public_key[0] != 0x02 && public_key[0] != 0x03 {
            return Err(NativeParseError::InvalidTag {
                field: "secp256r1 compressed pubkey prefix",
                tag: public_key[0],
            });
        }
        // X coordinate must be < field prime p and
        // the compressed point must lie on the curve. Signature
        // verification itself is still not claimed here.
        const P256_P: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ];
        if public_key[1..33] >= P256_P[..] {
            return Err(NativeParseError::InvalidSecp256k1Scalar {
                index,
                field: "secp256r1 pubkey x >= p",
            });
        }
        if !p256_compressed_point_on_curve(public_key) {
            return Err(NativeParseError::InvalidSecp256k1Scalar {
                index,
                field: "secp256r1 pubkey not on curve",
            });
        }
        resolve(
            "message",
            to_index(entry.message_instruction_index),
            current_index,
            instruction_datas,
            usize::from(entry.message_data_offset),
            usize::from(entry.message_data_size),
        )?;
    }
    Ok(parsed.entries.len())
}

/// Legacy (v1/v2) loader instruction: bincode `LoaderInstruction`
/// — 0 = Write { offset: u32, bytes: Vec<u8> }, 1 = Finalize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyLoaderInstruction {
    Write { offset: u32, byte_count: usize },
    Finalize,
}

impl LegacyLoaderInstruction {
    pub fn as_str(self) -> &'static str {
        match self {
            LegacyLoaderInstruction::Write { .. } => "write",
            LegacyLoaderInstruction::Finalize => "finalize",
        }
    }
}

/// Strictly decode a legacy-loader instruction (exact consumption,
/// non-empty write within the account data cap).
pub fn decode_legacy_loader_strict(
    data: &[u8],
) -> Result<LegacyLoaderInstruction, NativeParseError> {
    check_len(data)?;
    match read_u32(data, 0)? {
        0 => {
            expect_at_least(data, 16)?;
            let offset = read_u32(data, 4)?;
            let byte_count = read_u64(data, 8)?;
            let expected = 16usize
                .checked_add(usize::try_from(byte_count).unwrap_or(usize::MAX))
                .ok_or(NativeParseError::CountExceedsData {
                    count: byte_count,
                    len: data.len(),
                })?;
            expect_exact(data, expected)?;
            if byte_count == 0 {
                return Err(NativeParseError::ZeroValue {
                    field: "legacy loader write bytes",
                });
            }
            let end = u64::from(offset) + byte_count;
            if end > MAX_PROGRAM_DATA_LEN {
                return Err(NativeParseError::ValueTooLarge {
                    field: "legacy loader write end offset",
                    value: end,
                    max: MAX_PROGRAM_DATA_LEN,
                });
            }
            Ok(LegacyLoaderInstruction::Write {
                offset,
                byte_count: byte_count as usize,
            })
        }
        1 => {
            expect_exact(data, 4)?;
            Ok(LegacyLoaderInstruction::Finalize)
        }
        value => Err(NativeParseError::InvalidNestedDiscriminant {
            field: "legacy loader instruction",
            value,
        }),
    }
}

/// Classification of an additional-native instruction. Identification
/// plus pinned-shape decoding where available; never execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdditionalNativeClass {
    Secp256r1 {
        signature_count: usize,
    },
    LegacyLoader {
        program: AdditionalNativeProgram,
        instruction: LegacyLoaderInstruction,
    },
    /// Identified program, layout deliberately not guessed.
    IdentifiedOnly {
        program: AdditionalNativeProgram,
        data_len: usize,
    },
}

impl AdditionalNativeClass {
    pub fn label(&self) -> String {
        match self {
            AdditionalNativeClass::Secp256r1 { .. } => "secp256r1-precompile".to_string(),
            AdditionalNativeClass::LegacyLoader {
                program,
                instruction,
            } => {
                format!("{}:{}", program.as_str(), instruction.as_str())
            }
            AdditionalNativeClass::IdentifiedOnly { program, .. } => {
                format!("{}:identified-only", program.as_str())
            }
        }
    }
}

pub fn classify_additional_native_instruction(
    program_id: &[u8; 32],
    data: &[u8],
) -> Result<Option<AdditionalNativeClass>, NativeParseError> {
    let Some(program) = AdditionalNativeProgram::from_program_id(program_id) else {
        return Ok(None);
    };
    check_len(data)?;
    let class = match program {
        AdditionalNativeProgram::Secp256r1Precompile => AdditionalNativeClass::Secp256r1 {
            signature_count: parse_secp256r1_instruction(data)?.entries.len(),
        },
        AdditionalNativeProgram::BpfLoaderV1Deprecated | AdditionalNativeProgram::BpfLoaderV2 => {
            AdditionalNativeClass::LegacyLoader {
                program,
                instruction: decode_legacy_loader_strict(data)?,
            }
        }
        identified => AdditionalNativeClass::IdentifiedOnly {
            program: identified,
            data_len: data.len(),
        },
    };
    Ok(Some(class))
}

/// Canonical native-program inventory vs this crate, for reports.
/// `modelled` = instruction shapes decoded/classified somewhere in
/// shc-core; execution coverage is a separate, narrower claim made
/// only by pipeline/replay code (Ed25519 strict verify,
/// loader-v3 Write, ALT, Stake covered subset).
pub const CANONICAL_NATIVE_INVENTORY: &[(&str, &str)] = &[
    ("system", "modelled in system_program.rs (subset)"),
    (
        "vote",
        "strict-decoded model here; state transition not modelled",
    ),
    (
        "stake",
        "strict-decoded model here; exact covered subset executed in pipeline/replay (stake_program.rs)",
    ),
    (
        "config",
        "strict-decoded model here; store transition not modelled",
    ),
    (
        "address-lookup-table",
        "strict-decoded model here; table state not modelled",
    ),
    ("compute-budget", "modelled in compute_budget.rs"),
    ("memo", "modelled in memo_program.rs"),
    ("ed25519-precompile", "strict verification (subset) here"),
    (
        "secp256k1-precompile",
        "strict shape here; verification primitive missing",
    ),
    (
        "secp256r1-precompile",
        "strict shape here; verification primitive missing",
    ),
    (
        "bpf-loader-v1-deprecated",
        "strict shape here; state transition not modelled",
    ),
    (
        "bpf-loader-v2",
        "strict shape here; state transition not modelled",
    ),
    (
        "bpf-loader-upgradeable",
        "strict shape here; only Write executed in replay",
    ),
    (
        "bpf-loader-v4",
        "identified only; layout/activation not pinned",
    ),
    (
        "zk-elgamal-proof",
        "identified only; proof verification not modelled",
    ),
    ("native-loader", "identified only; executes no instruction"),
];

/// Unified strict validation for [`NativeProgram`] instructions.
/// Precompiles are shape-checked self-contained here (cross-
/// instruction references need the `validate_*_strict` calls with
/// the transaction's datas; Ed25519 signature evidence needs
/// [`verify_ed25519_instruction`]). `Ok(None)` = not a modelled
/// native program. Never executes anything.
pub fn validate_native_strict(
    program_id: &[u8; 32],
    data: &[u8],
) -> Result<Option<StrictNativeValidation>, NativeParseError> {
    let Some(program) = NativeProgram::from_program_id(program_id) else {
        // Modelled additional programs are not `Ok(None)`;
        // a gating caller must not treat them as app programs.
        if let Some(additional) = AdditionalNativeProgram::from_program_id(program_id) {
            return Err(NativeParseError::AdditionalNativeProgram {
                program: additional.as_str(),
            });
        }
        return Ok(None);
    };
    // Cross-instruction precompile references need context.
    match program {
        NativeProgram::Ed25519Precompile => {
            for entry in parse_ed25519_instruction(data)?.entries {
                for (field, index) in [
                    ("signature", entry.signature_instruction_index),
                    ("public key", entry.public_key_instruction_index),
                    ("message", entry.message_instruction_index),
                ] {
                    if index != ED25519_CURRENT_INSTRUCTION {
                        return Err(NativeParseError::NeedsTransactionContext { field });
                    }
                }
            }
        }
        NativeProgram::Secp256k1Precompile => {
            for entry in parse_secp256k1_instruction(data)?.entries {
                for (field, index) in [
                    ("signature", entry.signature_instruction_index),
                    ("eth address", entry.eth_address_instruction_index),
                    ("message", entry.message_instruction_index),
                ] {
                    if index != SECP256K1_CURRENT_INSTRUCTION {
                        return Err(NativeParseError::NeedsTransactionContext { field });
                    }
                }
            }
        }
        _ => {}
    }
    let (label, level, item_count) = match program {
        NativeProgram::Ed25519Precompile => (
            "ed25519-precompile".to_string(),
            NativeValidationLevel::ShapeOnlyNotVerified,
            validate_ed25519_shape_strict(data, &[data], 0)?,
        ),
        NativeProgram::Secp256k1Precompile => (
            "secp256k1-precompile".to_string(),
            NativeValidationLevel::ShapeOnlyNotVerified,
            validate_secp256k1_strict(data, &[data], 0)?.len(),
        ),
        NativeProgram::BpfLoaderUpgradeable => {
            let ix = validate_bpf_loader_strict(data)?;
            let items = match ix {
                BpfLoaderInstruction::Write { byte_count, .. } => byte_count,
                _ => 1,
            };
            (
                format!("bpf-loader-upgradeable:{}", ix.as_str()),
                NativeValidationLevel::StrictDecodedModel,
                items,
            )
        }
        NativeProgram::Vote => {
            let model = decode_vote_strict(data)?;
            let kind = classify_vote(data)?
                .map(|kind| kind.as_str())
                .unwrap_or("unknown");
            (format!("vote:{kind}"), model.level(), model.item_count())
        }
        NativeProgram::Stake => {
            let kind = classify_stake(data)?
                .map(|kind| kind.as_str())
                .unwrap_or("unknown");
            decode_stake_strict(data)?;
            (
                format!("stake:{kind}"),
                NativeValidationLevel::StrictDecodedModel,
                1,
            )
        }
        NativeProgram::Config => {
            let model = decode_config_strict(data)?;
            (
                "config:store".to_string(),
                NativeValidationLevel::StrictDecodedModel,
                model.keys.len(),
            )
        }
        NativeProgram::AddressLookupTable => {
            let model = decode_lookup_table_strict(data)?;
            let (label, items) = match &model {
                LookupTableStrictModel::Create { .. } => {
                    ("address-lookup-table:create-lookup-table", 1)
                }
                LookupTableStrictModel::Extend { addresses } => {
                    ("address-lookup-table:extend-lookup-table", addresses.len())
                }
                LookupTableStrictModel::Unit { kind } => {
                    // Leak-free static labels for the three unit kinds.
                    let label = match kind {
                        AddressLookupTableInstruction::FreezeLookupTable => {
                            "address-lookup-table:freeze-lookup-table"
                        }
                        AddressLookupTableInstruction::DeactivateLookupTable => {
                            "address-lookup-table:deactivate-lookup-table"
                        }
                        _ => "address-lookup-table:close-lookup-table",
                    };
                    (label, 1)
                }
            };
            (
                label.to_string(),
                NativeValidationLevel::StrictDecodedModel,
                items,
            )
        }
    };
    Ok(Some(StrictNativeValidation {
        program,
        label,
        level,
        item_count,
    }))
}

/// Unified strict validation over every modelled native
/// program, including additional ones. `Ok(None)` only for
/// genuinely unknown programs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnyNativeValidation {
    pub program_id: [u8; 32],
    pub label: String,
    pub level: NativeValidationLevel,
    pub item_count: usize,
}

pub fn validate_any_native_strict(
    program_id: &[u8; 32],
    data: &[u8],
) -> Result<Option<AnyNativeValidation>, NativeParseError> {
    if NativeProgram::from_program_id(program_id).is_some() {
        return Ok(
            validate_native_strict(program_id, data)?.map(|v| AnyNativeValidation {
                program_id: *program_id,
                label: v.label,
                level: v.level,
                item_count: v.item_count,
            }),
        );
    }
    let Some(additional) = AdditionalNativeProgram::from_program_id(program_id) else {
        return Ok(None);
    };
    let (label, level, item_count) = match additional {
        AdditionalNativeProgram::Secp256r1Precompile => {
            for entry in parse_secp256r1_instruction(data)?.entries {
                for (field, index) in [
                    ("signature", entry.signature_instruction_index),
                    ("public key", entry.public_key_instruction_index),
                    ("message", entry.message_instruction_index),
                ] {
                    if index != ED25519_CURRENT_INSTRUCTION {
                        return Err(NativeParseError::NeedsTransactionContext { field });
                    }
                }
            }
            (
                "secp256r1-precompile".to_string(),
                NativeValidationLevel::ShapeOnlyNotVerified,
                validate_secp256r1_strict(data, &[data], 0)?,
            )
        }
        AdditionalNativeProgram::BpfLoaderV1Deprecated | AdditionalNativeProgram::BpfLoaderV2 => {
            let ix = decode_legacy_loader_strict(data)?;
            let items = match ix {
                LegacyLoaderInstruction::Write { byte_count, .. } => byte_count,
                _ => 1,
            };
            (
                format!("{}:{}", additional.as_str(), ix.as_str()),
                NativeValidationLevel::StrictDecodedModel,
                items,
            )
        }
        identified => {
            check_len(data)?;
            (
                format!("{}:identified-only", identified.as_str()),
                NativeValidationLevel::IdentifiedOnly,
                data.len(),
            )
        }
    };
    Ok(Some(AnyNativeValidation {
        program_id: *program_id,
        label,
        level,
        item_count,
    }))
}

/// CPI-context strict validation. Unlike
/// [`validate_any_native_strict`] (a reporting/classification
/// surface), this is a dispatch gate: there is no transaction
/// instruction list in CPI, so
///
/// * `ShapeOnlyNotVerified` and `IdentifiedOnly` results are
///   rejected unless `allow_shape_only` is set by explicit host
///   opt-in for this program (the adapter then owns verification
///   the shape gate did not do, e.g. precompile signatures or
///   compact vote payload decoding);
/// * any precompile entry whose instruction index is not the
///   `MAX` "this instruction" marker is rejected — index 0 does
///   not mean "this instruction" without a transaction context.
///
/// `Ok(None)` only for genuinely unknown programs.
pub fn validate_any_native_strict_cpi(
    program_id: &[u8; 32],
    data: &[u8],
    allow_shape_only: bool,
) -> Result<Option<AnyNativeValidation>, NativeParseError> {
    // Precompile index discipline first, before the shape checks
    // that assume a self-contained (current-index-0) layout.
    match NativeProgram::from_program_id(program_id) {
        Some(NativeProgram::Ed25519Precompile) => {
            for entry in parse_ed25519_instruction(data)?.entries {
                if !entry.is_self_contained() {
                    return Err(NativeParseError::NeedsTransactionContext {
                        field: "precompile instruction index",
                    });
                }
            }
        }
        Some(NativeProgram::Secp256k1Precompile) => {
            for entry in parse_secp256k1_instruction(data)?.entries {
                if !entry.is_self_contained() {
                    return Err(NativeParseError::NeedsTransactionContext {
                        field: "precompile instruction index",
                    });
                }
            }
        }
        _ => {}
    }
    if let Some(AdditionalNativeProgram::Secp256r1Precompile) =
        AdditionalNativeProgram::from_program_id(program_id)
    {
        for entry in parse_secp256r1_instruction(data)?.entries {
            if !entry.is_self_contained() {
                return Err(NativeParseError::NeedsTransactionContext {
                    field: "precompile instruction index",
                });
            }
        }
    }
    let validation = validate_any_native_strict(program_id, data)?;
    if let Some(validation) = &validation
        && validation.level != NativeValidationLevel::StrictDecodedModel
        && !allow_shape_only
    {
        return Err(NativeParseError::NeedsTransactionContext {
            field: "shape-only native validation requires explicit adapter opt-in",
        });
    }
    Ok(validation)
}

// ---------------------------------------------------------------------------
// Expansion: precompile slice-reference audit, unaliased
// strict verification, and upgradeable-loader account-shape model.
// Append-only: existing parsers/validators keep their semantics
// (including `Ok(0)` for zero-entry precompiles in the non-strict
// helpers, which existing callers/tests pin). Nothing here
// executes an instruction or checks account state; loader account
// validation is positional shape (count, required/forbidden
// flags, pinned sysvar/system ids, mutually exclusive state-role
// distinctness) and is a strict subset of canonical acceptance:
// canonical loaders ignore extra accounts, this model refuses
// them, so a pass is strong shape evidence and a failure is not a
// canonical verdict.
// ---------------------------------------------------------------------------

/// One referenced byte range of a precompile entry, with the
/// "current instruction" marker already resolved to
/// `current_index`. `field` is `"signature"`, `"public key"` /
/// `"eth address"`, or `"message"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecompileSliceRef {
    pub entry_index: usize,
    pub field: &'static str,
    pub instruction_index: usize,
    pub offset: usize,
    pub len: usize,
}

impl PrecompileSliceRef {
    /// Exclusive end offset; `None` on overflow (unreachable for
    /// `u16` wire fields, checked anyway).
    pub fn end(&self) -> Option<usize> {
        self.offset.checked_add(self.len)
    }

    /// True when both refs name overlapping non-empty ranges of
    /// the same instruction's data.
    pub fn overlaps(&self, other: &PrecompileSliceRef) -> bool {
        if self.instruction_index != other.instruction_index || self.len == 0 || other.len == 0 {
            return false;
        }
        match (self.end(), other.end()) {
            (Some(self_end), Some(other_end)) => self.offset < other_end && other.offset < self_end,
            _ => false,
        }
    }
}

fn ed25519_like_slice_refs(
    entries: &[Ed25519Offsets],
    current_index: usize,
    public_key_len: usize,
) -> Vec<PrecompileSliceRef> {
    let resolve_index = |value: u16| {
        if value == ED25519_CURRENT_INSTRUCTION {
            current_index
        } else {
            usize::from(value)
        }
    };
    let mut refs = Vec::with_capacity(entries.len() * 3);
    for (entry_index, entry) in entries.iter().enumerate() {
        refs.push(PrecompileSliceRef {
            entry_index,
            field: "signature",
            instruction_index: resolve_index(entry.signature_instruction_index),
            offset: usize::from(entry.signature_offset),
            len: 64,
        });
        refs.push(PrecompileSliceRef {
            entry_index,
            field: "public key",
            instruction_index: resolve_index(entry.public_key_instruction_index),
            offset: usize::from(entry.public_key_offset),
            len: public_key_len,
        });
        refs.push(PrecompileSliceRef {
            entry_index,
            field: "message",
            instruction_index: resolve_index(entry.message_instruction_index),
            offset: usize::from(entry.message_data_offset),
            len: usize::from(entry.message_data_size),
        });
    }
    refs
}

/// Resolved slice references of an Ed25519 instruction (64-byte
/// signature, 32-byte public key). Parse only: bounds against the
/// referenced instruction datas are checked by the verify/shape
/// functions, not here.
pub fn ed25519_slice_refs(
    data: &[u8],
    current_index: usize,
) -> Result<Vec<PrecompileSliceRef>, NativeParseError> {
    Ok(ed25519_like_slice_refs(
        &parse_ed25519_instruction(data)?.entries,
        current_index,
        32,
    ))
}

/// Resolved slice references of a secp256r1 instruction (64-byte
/// signature, 33-byte compressed public key). Parse only.
pub fn secp256r1_slice_refs(
    data: &[u8],
    current_index: usize,
) -> Result<Vec<PrecompileSliceRef>, NativeParseError> {
    Ok(ed25519_like_slice_refs(
        &parse_secp256r1_instruction(data)?.entries,
        current_index,
        33,
    ))
}

/// Resolved slice references of a secp256k1 instruction (65-byte
/// signature+recovery-id, 20-byte Ethereum address). Parse only.
pub fn secp256k1_slice_refs(
    data: &[u8],
    current_index: usize,
) -> Result<Vec<PrecompileSliceRef>, NativeParseError> {
    let parsed = parse_secp256k1_instruction(data)?;
    let resolve_index = |value: u8| {
        if value == SECP256K1_CURRENT_INSTRUCTION {
            current_index
        } else {
            usize::from(value)
        }
    };
    let mut refs = Vec::with_capacity(parsed.entries.len() * 3);
    for (entry_index, entry) in parsed.entries.iter().enumerate() {
        refs.push(PrecompileSliceRef {
            entry_index,
            field: "signature",
            instruction_index: resolve_index(entry.signature_instruction_index),
            offset: usize::from(entry.signature_offset),
            len: 65,
        });
        refs.push(PrecompileSliceRef {
            entry_index,
            field: "eth address",
            instruction_index: resolve_index(entry.eth_address_instruction_index),
            offset: usize::from(entry.eth_address_offset),
            len: 20,
        });
        refs.push(PrecompileSliceRef {
            entry_index,
            field: "message",
            instruction_index: resolve_index(entry.message_instruction_index),
            offset: usize::from(entry.message_data_offset),
            len: usize::from(entry.message_data_size),
        });
    }
    Ok(refs)
}

/// Reject intra-entry aliasing: within one entry, signature /
/// key-or-address / message must be pairwise disjoint ranges.
/// Sharing a message (or key) *across* entries stays allowed, as
/// does a zero-length message anywhere in bounds.
fn reject_intra_entry_aliasing(refs: &[PrecompileSliceRef]) -> Result<(), NativeParseError> {
    for (i, a) in refs.iter().enumerate() {
        for b in &refs[i + 1..] {
            if a.entry_index == b.entry_index && a.overlaps(b) {
                return Err(NativeParseError::OverlappingSlices { field: b.field });
            }
        }
    }
    Ok(())
}

/// Strict Ed25519 verification: non-empty, every referenced slice
/// in bounds and outside this instruction's header/records
/// ([`validate_ed25519_shape_strict`]), no intra-entry slice
/// aliasing, and `verify_strict` per entry. Unlike
/// [`verify_ed25519_instruction`], `Ok` here can never mean
/// "verified zero signatures" or "signature bytes were partly
/// the offset records". Still a strict subset of canonical
/// acceptance, and still not transaction execution/coverage.
pub fn verify_ed25519_instruction_strict(
    data: &[u8],
    instruction_datas: &[&[u8]],
    current_index: usize,
) -> Result<usize, NativeParseError> {
    validate_ed25519_shape_strict(data, instruction_datas, current_index)?;
    reject_intra_entry_aliasing(&ed25519_slice_refs(data, current_index)?)?;
    verify_ed25519_instruction(data, instruction_datas, current_index)
}

/// Self-contained convenience wrapper for
/// [`verify_ed25519_instruction_strict`].
pub fn verify_ed25519_self_contained_strict(data: &[u8]) -> Result<usize, NativeParseError> {
    verify_ed25519_instruction_strict(data, &[data], 0)
}

/// [`validate_secp256k1_strict`] plus intra-entry aliasing
/// rejection. Shape evidence only: **not signature
/// verification** (no secp256k1/Keccak primitive in this crate).
pub fn validate_secp256k1_strict_unaliased(
    data: &[u8],
    instruction_datas: &[&[u8]],
    current_index: usize,
) -> Result<Vec<Secp256k1StrictEntry>, NativeParseError> {
    let entries = validate_secp256k1_strict(data, instruction_datas, current_index)?;
    reject_intra_entry_aliasing(&secp256k1_slice_refs(data, current_index)?)?;
    Ok(entries)
}

/// [`validate_secp256r1_strict`] plus intra-entry aliasing
/// rejection. Shape evidence only: **not verification**.
pub fn validate_secp256r1_strict_unaliased(
    data: &[u8],
    instruction_datas: &[&[u8]],
    current_index: usize,
) -> Result<usize, NativeParseError> {
    let count = validate_secp256r1_strict(data, instruction_datas, current_index)?;
    reject_intra_entry_aliasing(&secp256r1_slice_refs(data, current_index)?)?;
    Ok(count)
}

// ---------------------------------------------------------------------------
// Upgradeable-loader positional account-shape model
// ---------------------------------------------------------------------------

/// System program id (all zero), pinned at loader positions that
/// must reference it.
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0; 32];

/// One account as presented to a loader instruction: id plus the
/// signer/writable flags the transaction grants it. State
/// (owner, data, lamports) is deliberately not modelled here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoaderAccountMeta {
    pub pubkey: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

impl LoaderAccountMeta {
    pub const fn new(pubkey: [u8; 32], is_signer: bool, is_writable: bool) -> Self {
        LoaderAccountMeta {
            pubkey,
            is_signer,
            is_writable,
        }
    }
}

/// Pinned positional account requirement for one loader
/// instruction account slot, from the canonical
/// `UpgradeableLoaderInstruction` account references
/// (solana-loader-v3-interface). Optional slots are always
/// trailing in this table. `expected_id` slots (rent/clock
/// sysvars, system program) must match exactly and must be
/// neither signer nor writable in the strict model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoaderAccountSpec {
    pub role: &'static str,
    pub writable: bool,
    pub signer: bool,
    pub optional: bool,
    pub expected_id: Option<[u8; 32]>,
}

const fn spec(role: &'static str, writable: bool, signer: bool) -> LoaderAccountSpec {
    LoaderAccountSpec {
        role,
        writable,
        signer,
        optional: false,
        expected_id: None,
    }
}

const fn opt_spec(role: &'static str, writable: bool, signer: bool) -> LoaderAccountSpec {
    LoaderAccountSpec {
        role,
        writable,
        signer,
        optional: true,
        expected_id: None,
    }
}

const fn pinned_spec(role: &'static str, expected_id: [u8; 32]) -> LoaderAccountSpec {
    LoaderAccountSpec {
        role,
        writable: false,
        signer: false,
        optional: false,
        expected_id: Some(expected_id),
    }
}

const fn opt_pinned_spec(role: &'static str, expected_id: [u8; 32]) -> LoaderAccountSpec {
    LoaderAccountSpec {
        role,
        writable: false,
        signer: false,
        optional: true,
        expected_id: Some(expected_id),
    }
}

static LOADER_SPECS_INITIALIZE_BUFFER: &[LoaderAccountSpec] = &[
    spec("buffer", true, false),
    opt_spec("buffer authority", false, false),
];
static LOADER_SPECS_WRITE: &[LoaderAccountSpec] = &[
    spec("buffer", true, false),
    spec("buffer authority", false, true),
];
static LOADER_SPECS_DEPLOY: &[LoaderAccountSpec] = &[
    spec("payer", true, true),
    spec("programdata", true, false),
    spec("program", true, false),
    spec("buffer", true, false),
    pinned_spec("rent sysvar", crate::rent_sysvar::RENT_SYSVAR_ID),
    pinned_spec("clock sysvar", crate::rent_sysvar::CLOCK_SYSVAR_ID),
    pinned_spec("system program", SYSTEM_PROGRAM_ID),
    spec("program authority", false, true),
];
static LOADER_SPECS_UPGRADE: &[LoaderAccountSpec] = &[
    spec("programdata", true, false),
    spec("program", true, false),
    spec("buffer", true, false),
    spec("spill", true, false),
    pinned_spec("rent sysvar", crate::rent_sysvar::RENT_SYSVAR_ID),
    pinned_spec("clock sysvar", crate::rent_sysvar::CLOCK_SYSVAR_ID),
    spec("program authority", false, true),
];
static LOADER_SPECS_SET_AUTHORITY: &[LoaderAccountSpec] = &[
    spec("buffer or programdata", true, false),
    spec("current authority", false, true),
    opt_spec("new authority", false, false),
];
static LOADER_SPECS_CLOSE: &[LoaderAccountSpec] = &[
    spec("account to close", true, false),
    spec("recipient", true, false),
    // Positional strict reading: a third account is the
    // authority, a fourth the associated program. Canonical
    // close disambiguates by account state; state is not
    // modelled here, so this subset requires the authority
    // signer whenever a third account is present.
    opt_spec("account authority", false, true),
    opt_spec("program", true, false),
];
static LOADER_SPECS_EXTEND: &[LoaderAccountSpec] = &[
    spec("programdata", true, false),
    spec("program", true, false),
    opt_pinned_spec("system program", SYSTEM_PROGRAM_ID),
    opt_spec("payer", true, true),
];
static LOADER_SPECS_SET_AUTHORITY_CHECKED: &[LoaderAccountSpec] = &[
    spec("buffer or programdata", true, false),
    spec("current authority", false, true),
    spec("new authority", false, true),
];
static LOADER_SPECS_MIGRATE: &[LoaderAccountSpec] = &[
    spec("programdata", true, false),
    spec("program", true, false),
    spec("current authority", false, true),
];
static LOADER_SPECS_EXTEND_CHECKED: &[LoaderAccountSpec] = &[
    spec("programdata", true, false),
    spec("program", true, false),
    spec("authority", false, true),
    opt_pinned_spec("system program", SYSTEM_PROGRAM_ID),
    // Canonical docs list the checked payer as `[signer]`
    // (writable in some builders); require signer only.
    opt_spec("payer", false, true),
];

/// Positional account specs for a loader instruction, in order.
pub fn bpf_loader_account_specs(instruction: BpfLoaderInstruction) -> &'static [LoaderAccountSpec] {
    match instruction {
        BpfLoaderInstruction::InitializeBuffer => LOADER_SPECS_INITIALIZE_BUFFER,
        BpfLoaderInstruction::Write { .. } => LOADER_SPECS_WRITE,
        BpfLoaderInstruction::DeployWithMaxDataLen { .. } => LOADER_SPECS_DEPLOY,
        BpfLoaderInstruction::Upgrade => LOADER_SPECS_UPGRADE,
        BpfLoaderInstruction::SetAuthority => LOADER_SPECS_SET_AUTHORITY,
        BpfLoaderInstruction::Close => LOADER_SPECS_CLOSE,
        BpfLoaderInstruction::ExtendProgram { .. } => LOADER_SPECS_EXTEND,
        BpfLoaderInstruction::SetAuthorityChecked => LOADER_SPECS_SET_AUTHORITY_CHECKED,
        BpfLoaderInstruction::Migrate => LOADER_SPECS_MIGRATE,
        BpfLoaderInstruction::ExtendProgramChecked { .. } => LOADER_SPECS_EXTEND_CHECKED,
    }
}

/// Strict loader validation including positional account shape:
/// instruction data via [`validate_bpf_loader_strict`], account
/// count within the pinned list (extra accounts refused, unlike
/// canonical), required signer/writable flags present, pinned
/// sysvar/system ids exact and read-only non-signer, and the
/// mutually exclusive state roles (`program` / `programdata` /
/// `buffer`) pairwise distinct where present — one account holds
/// exactly one loader state, so equality there is impossible
/// canonically. Extra signer/writable flags on non-pinned roles
/// are allowed (e.g. payer == authority). Account state,
/// ownership, PDA derivation, and authority matching are NOT
/// checked; this never executes the instruction.
pub fn validate_bpf_loader_accounts_strict(
    data: &[u8],
    accounts: &[LoaderAccountMeta],
) -> Result<BpfLoaderInstruction, NativeParseError> {
    let instruction = validate_bpf_loader_strict(data)?;
    let specs = bpf_loader_account_specs(instruction);
    let min = specs.iter().filter(|spec| !spec.optional).count();
    if accounts.len() < min || accounts.len() > specs.len() {
        return Err(NativeParseError::AccountCount {
            instruction: instruction.as_str(),
            min,
            max: specs.len(),
            len: accounts.len(),
        });
    }
    for (account, spec) in accounts.iter().zip(specs.iter()) {
        let mismatch = match spec.expected_id {
            Some(expected) => {
                account.pubkey != expected || account.is_signer || account.is_writable
            }
            None => (spec.writable && !account.is_writable) || (spec.signer && !account.is_signer),
        };
        if mismatch {
            return Err(NativeParseError::AccountMismatch { role: spec.role });
        }
    }
    // State-role distinctness among program/programdata/buffer,
    // and for Close between the account to close and the
    // associated program: one account holds exactly one loader
    // state, so a programdata being closed cannot also be the
    // Program account pointing at it (canonical close reads the
    // associated account as `Program` state, which the closed
    // programdata is not).
    let state_roles: Vec<&[u8; 32]> = accounts
        .iter()
        .zip(specs.iter())
        .filter(|(_, spec)| {
            matches!(
                spec.role,
                "program" | "programdata" | "buffer" | "account to close"
            )
        })
        .map(|(account, _)| &account.pubkey)
        .collect();
    for (i, a) in state_roles.iter().enumerate() {
        if state_roles[i + 1..].contains(a) {
            return Err(NativeParseError::DuplicateEntry {
                field: "loader program/programdata/buffer accounts",
            });
        }
    }
    Ok(instruction)
}

// ---------------------------------------------------------------------------
// Address Lookup Table positional account-shape model
// ---------------------------------------------------------------------------
//
// The loader model above was the only native program with exact
// account checks; Vote/Stake/Config/ALT were data-decode only.
// This section adds the same treatment for exactly one more
// program — Address Lookup Table, all five instructions — and
// rejects everything outside that subset: a non-ALT program id is
// `UnsupportedAccountProgram`, an unknown discriminant is
// `InvalidNestedDiscriminant` (via `decode_lookup_table_strict`),
// and malformed data (empty/duplicate/oversized extension,
// trailing bytes) rejects exactly as the strict decoder already
// did. Vote/Stake/Config account shapes remain unmodelled and are
// not approximated here.
//
// Account references are the canonical `ProgramInstruction`
// lists (solana-address-lookup-table-interface):
//   Create:     table [WRITE], authority [], payer [SIGNER, WRITE],
//               system program []
//   Freeze:     table [WRITE], authority [SIGNER]
//   Extend:     table [WRITE], authority [SIGNER],
//               payer [SIGNER, WRITE, OPTIONAL], system [OPTIONAL]
//   Deactivate: table [WRITE], authority [SIGNER]
//   Close:      table [WRITE], authority [SIGNER], recipient [WRITE]
//
// Two canonical subtleties are modelled exactly, not by the
// interface doc comments alone:
// - Create authority need not sign (the
//   `relax_authority_signer_check_for_lookup_table_creation`
//   feature is active on mainnet; the current builder takes an
//   `authority_is_signer` flag). Requiring the signature would
//   reject canonical instructions, so neither flag is required or
//   forbidden on that position.
// - Extend's payer/system pair is only needed when the extension
//   requires more rent lamports, which is account state this
//   model does not see. The strict subset therefore accepts the
//   pair together (4 accounts, the canonical builder shape) or
//   neither (2 accounts, pre-funded table) and rejects a lone
//   payer (3 accounts) as an incomplete funding pair.
//
// Further exactness, all strict-subset rules in the same sense as
// the loader model (a pass is strong shape evidence, a failure is
// not a canonical verdict; canonical programs ignore extra
// accounts, this model refuses them):
// - extra accounts beyond the pinned list are refused;
// - the pinned system-program position must be the system id,
//   read-only and non-signer;
// - one pubkey presented at two positions must carry identical
//   signer/writable flags both times: privileges in a resolved
//   transaction are per account key, so inconsistent flags cannot
//   arise canonically (this also refuses payer == system program,
//   authority == system program on signer-required instructions,
//   and table == system program, without special cases);
// - Close refuses table == recipient, which canonical processing
//   also refuses (the recipient must be distinct from the table).
//
// NOT checked (state/execution blockers, unchanged): table
// ownership and contents, authority matching the stored
// authority, PDA derivation of the table address from
// authority + recent slot + bump, recent-slot recency, rent
// balances, deactivation cooldown, and frozen/active state.
// Nothing here executes an instruction or covers a transaction.

/// Generic positional account meta for native account-shape
/// models. Alias of [`LoaderAccountMeta`] (the historical first
/// user); the shape — id plus granted signer/writable flags, no
/// account state — is identical for every modelled program.
pub type NativeAccountMeta = LoaderAccountMeta;

/// Generic positional account requirement. Alias of
/// [`LoaderAccountSpec`]; see [`NativeAccountMeta`].
pub type NativeAccountSpec = LoaderAccountSpec;

static LOOKUP_TABLE_SPECS_CREATE: &[LoaderAccountSpec] = &[
    spec("lookup table", true, false),
    // Authority: signer not required on Create (see section docs).
    spec("authority", false, false),
    spec("payer", true, true),
    pinned_spec("system program", SYSTEM_PROGRAM_ID),
];
static LOOKUP_TABLE_SPECS_FREEZE: &[LoaderAccountSpec] = &[
    spec("lookup table", true, false),
    spec("authority", false, true),
];
static LOOKUP_TABLE_SPECS_EXTEND: &[LoaderAccountSpec] = &[
    spec("lookup table", true, false),
    spec("authority", false, true),
    opt_spec("payer", true, true),
    opt_pinned_spec("system program", SYSTEM_PROGRAM_ID),
];
static LOOKUP_TABLE_SPECS_DEACTIVATE: &[LoaderAccountSpec] = &[
    spec("lookup table", true, false),
    spec("authority", false, true),
];
static LOOKUP_TABLE_SPECS_CLOSE: &[LoaderAccountSpec] = &[
    spec("lookup table", true, false),
    spec("authority", false, true),
    spec("recipient", true, false),
];

/// Positional account specs for a lookup-table instruction, in
/// order. Optional slots (Extend payer/system) are trailing and,
/// in the strict validator, accepted only as a pair.
pub fn lookup_table_account_specs(
    instruction: AddressLookupTableInstruction,
) -> &'static [NativeAccountSpec] {
    match instruction {
        AddressLookupTableInstruction::CreateLookupTable { .. } => LOOKUP_TABLE_SPECS_CREATE,
        AddressLookupTableInstruction::FreezeLookupTable => LOOKUP_TABLE_SPECS_FREEZE,
        AddressLookupTableInstruction::ExtendLookupTable { .. } => LOOKUP_TABLE_SPECS_EXTEND,
        AddressLookupTableInstruction::DeactivateLookupTable => LOOKUP_TABLE_SPECS_DEACTIVATE,
        AddressLookupTableInstruction::CloseLookupTable => LOOKUP_TABLE_SPECS_CLOSE,
    }
}

/// Strict lookup-table validation including positional account
/// shape: instruction data via [`decode_lookup_table_strict`]
/// (unknown discriminants and malformed payloads rejected, never
/// guessed), then exact account count, required signer/writable
/// flags, the pinned system-program id read-only/non-signer,
/// per-pubkey flag consistency, the Extend funding-pair rule, and
/// Close table/recipient distinctness. Extra signer/writable
/// flags on non-pinned roles are allowed (e.g. payer == authority
/// presented writable+signer at both positions). Account state,
/// ownership, PDA derivation, and authority matching are NOT
/// checked; this never executes the instruction.
pub fn validate_lookup_table_accounts_strict(
    data: &[u8],
    accounts: &[NativeAccountMeta],
) -> Result<LookupTableStrictModel, NativeParseError> {
    let model = decode_lookup_table_strict(data)?;
    let instruction = match &model {
        LookupTableStrictModel::Create {
            recent_slot,
            bump_seed,
        } => AddressLookupTableInstruction::CreateLookupTable {
            recent_slot: *recent_slot,
            bump_seed: *bump_seed,
        },
        LookupTableStrictModel::Extend { addresses } => {
            AddressLookupTableInstruction::ExtendLookupTable {
                new_address_count: addresses.len(),
            }
        }
        LookupTableStrictModel::Unit { kind } => *kind,
    };
    let specs = lookup_table_account_specs(instruction);
    let min = specs.iter().filter(|spec| !spec.optional).count();
    // Extend funding pair: 2 or 4 accounts, never a lone payer.
    let count_ok = if matches!(
        instruction,
        AddressLookupTableInstruction::ExtendLookupTable { .. }
    ) {
        accounts.len() == min || accounts.len() == specs.len()
    } else {
        accounts.len() >= min && accounts.len() <= specs.len()
    };
    if !count_ok {
        return Err(NativeParseError::AccountCount {
            instruction: instruction.as_str(),
            min,
            max: specs.len(),
            len: accounts.len(),
        });
    }
    for (account, spec) in accounts.iter().zip(specs.iter()) {
        let mismatch = match spec.expected_id {
            Some(expected) => {
                account.pubkey != expected || account.is_signer || account.is_writable
            }
            None => (spec.writable && !account.is_writable) || (spec.signer && !account.is_signer),
        };
        if mismatch {
            return Err(NativeParseError::AccountMismatch { role: spec.role });
        }
    }
    // Per-pubkey flag consistency: privileges are per account key
    // in a resolved transaction, so the same pubkey cannot be
    // signer at one position and non-signer (or writable at one
    // and read-only at another) in the same instruction.
    for (i, a) in accounts.iter().enumerate() {
        for (j, b) in accounts.iter().enumerate().skip(i + 1) {
            if a.pubkey == b.pubkey
                && (a.is_signer != b.is_signer || a.is_writable != b.is_writable)
            {
                return Err(NativeParseError::AccountMismatch {
                    role: specs[j].role,
                });
            }
        }
    }
    // Close: recipient must be distinct from the table account.
    if matches!(instruction, AddressLookupTableInstruction::CloseLookupTable)
        && accounts[0].pubkey == accounts[2].pubkey
    {
        return Err(NativeParseError::DuplicateEntry {
            field: "lookup table close recipient",
        });
    }
    Ok(model)
}

/// [`validate_lookup_table_accounts_strict`] gated on the program
/// id: anything other than the Address Lookup Table program —
/// Vote, Stake, Config, loader, precompiles, application
/// programs — is rejected as unsupported rather than validated
/// against the wrong account list.
pub fn validate_lookup_table_program_accounts_strict(
    program_id: &[u8; 32],
    data: &[u8],
    accounts: &[NativeAccountMeta],
) -> Result<LookupTableStrictModel, NativeParseError> {
    if *program_id != ADDRESS_LOOKUP_TABLE_PROGRAM_ID {
        return Err(NativeParseError::UnsupportedAccountProgram {
            expected: "address-lookup-table",
        });
    }
    validate_lookup_table_accounts_strict(data, accounts)
}

// ---------------------------------------------------------------------------
// Engineer-1: SPL Token + Associated Token Account exact checks
// ---------------------------------------------------------------------------
//
// Why these two programs, measured not guessed: the fresh devnet
// sample (`fixtures/devnet-2026-12-17`, slots 533907253-533907255)
// is 35 transactions, 8 covered, 27 uncovered. Of the 27 uncovered,
// SPL Token appears in 3 and the Associated Token Account (ATA)
// program in 4; exactly 1 uncovered transaction (slot 533907253,
// index 4, v1, ATA `CreateIdempotent` with a 200,000 CU limit)
// invokes no application program, and the other 26 all invoke at
// least one application program this core does not execute. The 3
// `unsupported-memo-shape` reasons in that sample are secondary:
// each such transaction also invokes Token, ATA, and an
// application program, so widening the Memo bound alone would
// cover none of them. Token/ATA are deployed SBF (core SPL)
// programs, not native builtins; they live in this module because
// this is the exact-shape / account-check layer, and the
// distinction is stated rather than blurred.
//
// What this section adds, exactly:
// - instruction decoding for every classic SPL Token
//   discriminant 0..=24 (InitializeMint[/2], InitializeAccount
//   [/2/3], InitializeMultisig[/2], Transfer[/Checked],
//   Approve[/Checked], Revoke, SetAuthority, MintTo[/Checked],
//   Burn[/Checked], CloseAccount, Freeze/ThawAccount, SyncNative,
//   InitializeImmutableOwner, GetAccountDataSize,
//   AmountToUiAmount, UiAmountToAmount). Instruction-data
//   `COption<Pubkey>` is a 1-byte tag (0 none, 1 + 32-byte key),
//   unlike the 4-byte tag in account state. Token-2022
//   extension discriminants (25+) and unknown values are
//   rejected as `OutsideExactSubset`, never guessed;
// - positional account specs for those instructions, including
//   the multisig trailing-signer form (extra accounts after the
//   pinned list are accepted only as additional signers, at most
//   11, and only on authority-bearing instructions);
// - ATA decoding (empty data is the legacy `Create`, 0/1/2 are
//   Create/CreateIdempotent/RecoverNested), positional specs with
//   the system and SPL Token program ids pinned, and the exact
//   PDA check: the associated account must equal
//   find_program_address([owner, token program, mint], ATA);
// - token-account (165-byte) and mint (82-byte) state parsing
//   with exact COption tags, an exact Transfer/TransferChecked
//   state check (ownership, initialized/frozen, mint and decimals
//   match, owner-or-delegate authority with signature,
//   delegated-amount and balance sufficiency, checked arithmetic,
//   self-transfer), and an ATA create/idempotent state check
//   (would-create vs already-exists-no-op vs wrong account).
//
// What this does NOT do: execute anything, integrate with replay
// or the pipeline, model CU metering, rent-exempt funding amounts,
// Token-2022, multisig account state (m-of-n membership is state
// this layer does not see; trailing signers are shape-checked
// only), or cover any transaction. Coverage stays 8/35 on the
// fresh sample until a replay integration executes these checks
// against real pre-state; even then, core-program execution alone
// can flip at most the 1 sole-ATA transaction, because the other
// 26 uncovered transactions need application-program execution.

/// Fresh devnet sample accounting (slots 533907253-533907255,
/// `fixtures/devnet-2026-12-17/devnet-replay-report.json`), pinned
/// so the gap this section addresses cannot be overstated.
pub const FRESH_DEVNET_TOTAL_TXS: usize = 35;
pub const FRESH_DEVNET_COVERED_TXS: usize = 8;
pub const FRESH_DEVNET_UNCOVERED_TXS: usize = 27;
/// Uncovered transactions invoking SPL Token / ATA respectively.
pub const FRESH_DEVNET_UNCOVERED_SPL_TOKEN_TXS: usize = 3;
pub const FRESH_DEVNET_UNCOVERED_ATA_TXS: usize = 4;
/// Uncovered transactions invoking no application program (the
/// sole ATA `CreateIdempotent`): the ceiling core-program
/// execution alone could flip on this sample.
pub const FRESH_DEVNET_UNCOVERED_SOLE_CORE_TXS: usize = 1;
/// Uncovered transactions invoking at least one application
/// program: not closable by native/core checks alone.
pub const FRESH_DEVNET_UNCOVERED_APP_PROGRAM_TXS: usize = 26;

/// SPL Token program id, base58 form as published.
pub const SPL_TOKEN_PROGRAM_ID_BASE58: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
/// SPL Token program id, raw bytes (matches the uncovered-program
/// hex in the fresh devnet report).
pub const SPL_TOKEN_PROGRAM_ID: [u8; 32] = [
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
];
/// Associated Token Account program id, base58 form as published.
pub const ASSOCIATED_TOKEN_PROGRAM_ID_BASE58: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
/// Associated Token Account program id, raw bytes (matches the
/// uncovered-program hex in the fresh devnet report).
pub const ASSOCIATED_TOKEN_PROGRAM_ID: [u8; 32] = [
    140, 151, 37, 143, 78, 36, 137, 241, 187, 61, 16, 41, 20, 142, 13, 131, 11, 90, 19, 153, 218,
    255, 16, 132, 4, 142, 123, 216, 219, 233, 248, 89,
];

/// Exact SPL Token account data length.
pub const SPL_TOKEN_ACCOUNT_BYTES: usize = 165;
/// Exact SPL Token mint data length.
pub const SPL_TOKEN_MINT_BYTES: usize = 82;
/// Maximum multisig signer accounts trailing an authority.
pub const SPL_TOKEN_MAX_MULTISIG_SIGNERS: usize = 11;

/// One decoded SPL Token instruction in the exact subset. Amounts
/// are raw token units (little-endian `u64` on the wire).
/// Classic SPL Token `AuthorityType` (SetAuthority payload byte).
/// Values 4+ are Token-2022 extension authorities and are outside
/// the classic exact subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplTokenAuthorityType {
    MintTokens,
    FreezeAccount,
    AccountOwner,
    CloseAccount,
}

impl SplTokenAuthorityType {
    pub fn as_u8(self) -> u8 {
        match self {
            SplTokenAuthorityType::MintTokens => 0,
            SplTokenAuthorityType::FreezeAccount => 1,
            SplTokenAuthorityType::AccountOwner => 2,
            SplTokenAuthorityType::CloseAccount => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplTokenInstruction {
    InitializeMint {
        decimals: u8,
        mint_authority: [u8; 32],
        freeze_authority: Option<[u8; 32]>,
    },
    InitializeMint2 {
        decimals: u8,
        mint_authority: [u8; 32],
        freeze_authority: Option<[u8; 32]>,
    },
    InitializeMultisig {
        m: u8,
    },
    InitializeMultisig2 {
        m: u8,
    },
    SetAuthority {
        authority_type: SplTokenAuthorityType,
        new_authority: Option<[u8; 32]>,
    },
    InitializeAccount2 {
        owner: [u8; 32],
    },
    InitializeAccount3 {
        owner: [u8; 32],
    },
    Transfer {
        amount: u64,
    },
    TransferChecked {
        amount: u64,
        decimals: u8,
    },
    Approve {
        amount: u64,
    },
    ApproveChecked {
        amount: u64,
        decimals: u8,
    },
    Revoke,
    MintTo {
        amount: u64,
    },
    MintToChecked {
        amount: u64,
        decimals: u8,
    },
    Burn {
        amount: u64,
    },
    BurnChecked {
        amount: u64,
        decimals: u8,
    },
    CloseAccount,
    FreezeAccount,
    ThawAccount,
    SyncNative,
    InitializeAccount,
    InitializeImmutableOwner,
    GetAccountDataSize,
    AmountToUiAmount {
        amount: u64,
    },
    UiAmountToAmount {
        ui_amount: Vec<u8>,
    },
}

impl SplTokenInstruction {
    pub fn discriminant(&self) -> u8 {
        match self {
            SplTokenInstruction::InitializeMint { .. } => 0,
            SplTokenInstruction::InitializeAccount => 1,
            SplTokenInstruction::InitializeMultisig { .. } => 2,
            SplTokenInstruction::Transfer { .. } => 3,
            SplTokenInstruction::Approve { .. } => 4,
            SplTokenInstruction::Revoke => 5,
            SplTokenInstruction::SetAuthority { .. } => 6,
            SplTokenInstruction::MintTo { .. } => 7,
            SplTokenInstruction::Burn { .. } => 8,
            SplTokenInstruction::CloseAccount => 9,
            SplTokenInstruction::FreezeAccount => 10,
            SplTokenInstruction::ThawAccount => 11,
            SplTokenInstruction::TransferChecked { .. } => 12,
            SplTokenInstruction::ApproveChecked { .. } => 13,
            SplTokenInstruction::MintToChecked { .. } => 14,
            SplTokenInstruction::BurnChecked { .. } => 15,
            SplTokenInstruction::InitializeAccount2 { .. } => 16,
            SplTokenInstruction::SyncNative => 17,
            SplTokenInstruction::InitializeAccount3 { .. } => 18,
            SplTokenInstruction::InitializeMultisig2 { .. } => 19,
            SplTokenInstruction::InitializeMint2 { .. } => 20,
            SplTokenInstruction::GetAccountDataSize => 21,
            SplTokenInstruction::InitializeImmutableOwner => 22,
            SplTokenInstruction::AmountToUiAmount { .. } => 23,
            SplTokenInstruction::UiAmountToAmount { .. } => 24,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            SplTokenInstruction::InitializeMint { .. } => "spl-token-initialize-mint",
            SplTokenInstruction::InitializeMint2 { .. } => "spl-token-initialize-mint2",
            SplTokenInstruction::InitializeMultisig { .. } => "spl-token-initialize-multisig",
            SplTokenInstruction::InitializeMultisig2 { .. } => "spl-token-initialize-multisig2",
            SplTokenInstruction::SetAuthority { .. } => "spl-token-set-authority",
            SplTokenInstruction::InitializeAccount2 { .. } => "spl-token-initialize-account2",
            SplTokenInstruction::InitializeAccount3 { .. } => "spl-token-initialize-account3",
            SplTokenInstruction::InitializeAccount => "spl-token-initialize-account",
            SplTokenInstruction::Transfer { .. } => "spl-token-transfer",
            SplTokenInstruction::Approve { .. } => "spl-token-approve",
            SplTokenInstruction::Revoke => "spl-token-revoke",
            SplTokenInstruction::MintTo { .. } => "spl-token-mint-to",
            SplTokenInstruction::Burn { .. } => "spl-token-burn",
            SplTokenInstruction::CloseAccount => "spl-token-close-account",
            SplTokenInstruction::FreezeAccount => "spl-token-freeze-account",
            SplTokenInstruction::ThawAccount => "spl-token-thaw-account",
            SplTokenInstruction::TransferChecked { .. } => "spl-token-transfer-checked",
            SplTokenInstruction::ApproveChecked { .. } => "spl-token-approve-checked",
            SplTokenInstruction::MintToChecked { .. } => "spl-token-mint-to-checked",
            SplTokenInstruction::BurnChecked { .. } => "spl-token-burn-checked",
            SplTokenInstruction::SyncNative => "spl-token-sync-native",
            SplTokenInstruction::GetAccountDataSize => "spl-token-get-account-data-size",
            SplTokenInstruction::InitializeImmutableOwner => "spl-token-initialize-immutable-owner",
            SplTokenInstruction::AmountToUiAmount { .. } => "spl-token-amount-to-ui-amount",
            SplTokenInstruction::UiAmountToAmount { .. } => "spl-token-ui-amount-to-amount",
        }
    }

    /// True when the pinned account list ends in an authority that
    /// may be a multisig, so trailing signer accounts are the
    /// canonical multisig form.
    pub fn allows_multisig_signers(&self) -> bool {
        !matches!(
            self,
            SplTokenInstruction::SyncNative
                | SplTokenInstruction::InitializeAccount
                | SplTokenInstruction::InitializeAccount2 { .. }
                | SplTokenInstruction::InitializeAccount3 { .. }
                | SplTokenInstruction::InitializeMint { .. }
                | SplTokenInstruction::InitializeMint2 { .. }
                | SplTokenInstruction::InitializeMultisig { .. }
                | SplTokenInstruction::InitializeMultisig2 { .. }
                | SplTokenInstruction::InitializeImmutableOwner
                | SplTokenInstruction::GetAccountDataSize
                | SplTokenInstruction::AmountToUiAmount { .. }
                | SplTokenInstruction::UiAmountToAmount { .. }
        )
    }

    /// True for InitializeMultisig[/2]: accounts after the pinned
    /// list are the 1..=11 signer *keys* being registered (they
    /// need not sign this instruction), not multisig proof signers.
    pub fn trailing_multisig_signer_keys(&self) -> bool {
        matches!(
            self,
            SplTokenInstruction::InitializeMultisig { .. }
                | SplTokenInstruction::InitializeMultisig2 { .. }
        )
    }

    /// Exact `(min, max)` account count: pinned specs, plus
    /// 1..=11 trailing accounts for multisig proof signers
    /// (authority-bearing) or registered signer keys
    /// (InitializeMultisig[/2]).
    pub fn account_count_range(&self) -> (usize, usize) {
        let specs = spl_token_account_specs(self).len();
        if self.trailing_multisig_signer_keys() {
            (specs + 1, specs + SPL_TOKEN_MAX_MULTISIG_SIGNERS)
        } else if self.allows_multisig_signers() {
            (specs, specs + SPL_TOKEN_MAX_MULTISIG_SIGNERS)
        } else {
            (specs, specs)
        }
    }
}

/// Decode one SPL Token instruction exactly: discriminant byte,
/// then the fixed payload, no trailing bytes. Discriminants
/// outside the exact subset are `OutsideExactSubset`.
pub fn decode_spl_token_instruction(data: &[u8]) -> Result<SplTokenInstruction, NativeParseError> {
    check_len(data)?;
    let Some((&discriminant, payload)) = data.split_first() else {
        return Err(NativeParseError::Truncated { needed: 1, len: 0 });
    };
    let amount = |payload: &[u8]| -> Result<u64, NativeParseError> {
        let bytes: [u8; 8] = payload
            .try_into()
            .map_err(|_| NativeParseError::WrongLength {
                expected: 9,
                len: data.len(),
            })?;
        Ok(u64::from_le_bytes(bytes))
    };
    let amount_decimals = |payload: &[u8]| -> Result<(u64, u8), NativeParseError> {
        if payload.len() != 9 {
            return Err(NativeParseError::WrongLength {
                expected: 10,
                len: data.len(),
            });
        }
        let bytes: [u8; 8] = payload[..8].try_into().expect("length checked");
        Ok((u64::from_le_bytes(bytes), payload[8]))
    };
    let unit = |payload: &[u8]| -> Result<(), NativeParseError> {
        if payload.is_empty() {
            Ok(())
        } else {
            Err(NativeParseError::WrongLength {
                expected: 1,
                len: data.len(),
            })
        }
    };
    // Instruction-data COption<Pubkey>: 1-byte tag, exact end.
    let coption_key = |payload: &[u8]| -> Result<Option<[u8; 32]>, NativeParseError> {
        match payload {
            [0] => Ok(None),
            [1, key @ ..] if key.len() == 32 => Ok(Some(key.try_into().expect("length checked"))),
            _ => Err(NativeParseError::WrongLength {
                expected: if payload.first() == Some(&1) { 33 } else { 1 },
                len: payload.len(),
            }),
        }
    };
    let initialize_mint =
        |payload: &[u8], mint2: bool| -> Result<SplTokenInstruction, NativeParseError> {
            if payload.len() < 34 {
                return Err(NativeParseError::WrongLength {
                    expected: 35,
                    len: data.len(),
                });
            }
            let decimals = payload[0];
            let mint_authority: [u8; 32] = payload[1..33].try_into().expect("length checked");
            let freeze_authority = coption_key(&payload[33..])?;
            Ok(if mint2 {
                SplTokenInstruction::InitializeMint2 {
                    decimals,
                    mint_authority,
                    freeze_authority,
                }
            } else {
                SplTokenInstruction::InitializeMint {
                    decimals,
                    mint_authority,
                    freeze_authority,
                }
            })
        };
    let owner_key = |payload: &[u8]| -> Result<[u8; 32], NativeParseError> {
        payload
            .try_into()
            .map_err(|_| NativeParseError::WrongLength {
                expected: 33,
                len: data.len(),
            })
    };
    match discriminant {
        0 => initialize_mint(payload, false),
        1 => unit(payload).map(|()| SplTokenInstruction::InitializeAccount),
        2 | 19 => {
            if payload.len() != 1 {
                return Err(NativeParseError::WrongLength {
                    expected: 2,
                    len: data.len(),
                });
            }
            Ok(if discriminant == 2 {
                SplTokenInstruction::InitializeMultisig { m: payload[0] }
            } else {
                SplTokenInstruction::InitializeMultisig2 { m: payload[0] }
            })
        }
        6 => {
            let Some((&authority_byte, rest)) = payload.split_first() else {
                return Err(NativeParseError::WrongLength {
                    expected: 3,
                    len: data.len(),
                });
            };
            let authority_type = match authority_byte {
                0 => SplTokenAuthorityType::MintTokens,
                1 => SplTokenAuthorityType::FreezeAccount,
                2 => SplTokenAuthorityType::AccountOwner,
                3 => SplTokenAuthorityType::CloseAccount,
                other => {
                    return Err(NativeParseError::OutsideExactSubset {
                        program: "spl-token-set-authority-type",
                        discriminant: u32::from(other),
                    });
                }
            };
            Ok(SplTokenInstruction::SetAuthority {
                authority_type,
                new_authority: coption_key(rest)?,
            })
        }
        16 => owner_key(payload).map(|owner| SplTokenInstruction::InitializeAccount2 { owner }),
        18 => owner_key(payload).map(|owner| SplTokenInstruction::InitializeAccount3 { owner }),
        20 => initialize_mint(payload, true),
        3 => amount(payload).map(|amount| SplTokenInstruction::Transfer { amount }),
        4 => amount(payload).map(|amount| SplTokenInstruction::Approve { amount }),
        5 => unit(payload).map(|()| SplTokenInstruction::Revoke),
        7 => amount(payload).map(|amount| SplTokenInstruction::MintTo { amount }),
        8 => amount(payload).map(|amount| SplTokenInstruction::Burn { amount }),
        9 => unit(payload).map(|()| SplTokenInstruction::CloseAccount),
        10 => unit(payload).map(|()| SplTokenInstruction::FreezeAccount),
        11 => unit(payload).map(|()| SplTokenInstruction::ThawAccount),
        12 => amount_decimals(payload)
            .map(|(amount, decimals)| SplTokenInstruction::TransferChecked { amount, decimals }),
        13 => amount_decimals(payload)
            .map(|(amount, decimals)| SplTokenInstruction::ApproveChecked { amount, decimals }),
        14 => amount_decimals(payload)
            .map(|(amount, decimals)| SplTokenInstruction::MintToChecked { amount, decimals }),
        15 => amount_decimals(payload)
            .map(|(amount, decimals)| SplTokenInstruction::BurnChecked { amount, decimals }),
        17 => unit(payload).map(|()| SplTokenInstruction::SyncNative),
        21 => unit(payload).map(|()| SplTokenInstruction::GetAccountDataSize),
        22 => unit(payload).map(|()| SplTokenInstruction::InitializeImmutableOwner),
        23 => amount(payload).map(|amount| SplTokenInstruction::AmountToUiAmount { amount }),
        24 => {
            // Payload is the UTF-8 ui-amount string itself.
            if payload.is_empty() || std::str::from_utf8(payload).is_err() {
                return Err(NativeParseError::OutsideExactSubset {
                    program: "spl-token-ui-amount-to-amount",
                    discriminant: u32::from(discriminant),
                });
            }
            Ok(SplTokenInstruction::UiAmountToAmount {
                ui_amount: payload.to_vec(),
            })
        }
        other => Err(NativeParseError::OutsideExactSubset {
            program: "spl-token",
            discriminant: u32::from(other),
        }),
    }
}

static SPL_TOKEN_SPECS_TRANSFER: &[LoaderAccountSpec] = &[
    spec("source token account", true, false),
    spec("destination token account", true, false),
    spec("authority", false, true),
];
static SPL_TOKEN_SPECS_TRANSFER_CHECKED: &[LoaderAccountSpec] = &[
    spec("source token account", true, false),
    spec("mint", false, false),
    spec("destination token account", true, false),
    spec("authority", false, true),
];
static SPL_TOKEN_SPECS_APPROVE: &[LoaderAccountSpec] = &[
    spec("source token account", true, false),
    spec("delegate", false, false),
    spec("owner", false, true),
];
static SPL_TOKEN_SPECS_APPROVE_CHECKED: &[LoaderAccountSpec] = &[
    spec("source token account", true, false),
    spec("mint", false, false),
    spec("delegate", false, false),
    spec("owner", false, true),
];
static SPL_TOKEN_SPECS_REVOKE: &[LoaderAccountSpec] = &[
    spec("source token account", true, false),
    spec("owner", false, true),
];
static SPL_TOKEN_SPECS_MINT_TO: &[LoaderAccountSpec] = &[
    spec("mint", true, false),
    spec("destination token account", true, false),
    spec("mint authority", false, true),
];
static SPL_TOKEN_SPECS_BURN: &[LoaderAccountSpec] = &[
    spec("source token account", true, false),
    spec("mint", true, false),
    spec("authority", false, true),
];
static SPL_TOKEN_SPECS_CLOSE: &[LoaderAccountSpec] = &[
    spec("token account to close", true, false),
    spec("destination account", true, false),
    spec("authority", false, true),
];
static SPL_TOKEN_SPECS_FREEZE_THAW: &[LoaderAccountSpec] = &[
    spec("token account", true, false),
    spec("mint", false, false),
    spec("freeze authority", false, true),
];
static SPL_TOKEN_SPECS_SYNC_NATIVE: &[LoaderAccountSpec] =
    &[spec("native token account", true, false)];
static SPL_TOKEN_SPECS_INITIALIZE_ACCOUNT: &[LoaderAccountSpec] = &[
    spec("token account", true, false),
    spec("mint", false, false),
    spec("owner", false, false),
    pinned_spec("rent sysvar", crate::rent_sysvar::RENT_SYSVAR_ID),
];
static SPL_TOKEN_SPECS_IMMUTABLE_OWNER: &[LoaderAccountSpec] =
    &[spec("token account", true, false)];
static SPL_TOKEN_SPECS_MINT_ONLY: &[LoaderAccountSpec] = &[spec("mint", false, false)];
static SPL_TOKEN_SPECS_INITIALIZE_MINT: &[LoaderAccountSpec] = &[
    spec("mint", true, false),
    pinned_spec("rent sysvar", crate::rent_sysvar::RENT_SYSVAR_ID),
];
static SPL_TOKEN_SPECS_INITIALIZE_MINT2: &[LoaderAccountSpec] = &[spec("mint", true, false)];
static SPL_TOKEN_SPECS_INITIALIZE_MULTISIG: &[LoaderAccountSpec] = &[
    spec("multisig account", true, false),
    pinned_spec("rent sysvar", crate::rent_sysvar::RENT_SYSVAR_ID),
];
static SPL_TOKEN_SPECS_INITIALIZE_MULTISIG2: &[LoaderAccountSpec] =
    &[spec("multisig account", true, false)];
static SPL_TOKEN_SPECS_SET_AUTHORITY: &[LoaderAccountSpec] = &[
    spec("mint or token account", true, false),
    spec("authority", false, true),
];
static SPL_TOKEN_SPECS_INITIALIZE_ACCOUNT2: &[LoaderAccountSpec] = &[
    spec("token account", true, false),
    spec("mint", false, false),
    pinned_spec("rent sysvar", crate::rent_sysvar::RENT_SYSVAR_ID),
];
static SPL_TOKEN_SPECS_INITIALIZE_ACCOUNT3: &[LoaderAccountSpec] = &[
    spec("token account", true, false),
    spec("mint", false, false),
];

/// Positional account specs for an exact-subset SPL Token
/// instruction, in canonical order. Multisig trailing signers are
/// not in this list; the validator accounts for them separately.
pub fn spl_token_account_specs(instruction: &SplTokenInstruction) -> &'static [NativeAccountSpec] {
    match instruction {
        SplTokenInstruction::Transfer { .. } => SPL_TOKEN_SPECS_TRANSFER,
        SplTokenInstruction::TransferChecked { .. } => SPL_TOKEN_SPECS_TRANSFER_CHECKED,
        SplTokenInstruction::Approve { .. } => SPL_TOKEN_SPECS_APPROVE,
        SplTokenInstruction::ApproveChecked { .. } => SPL_TOKEN_SPECS_APPROVE_CHECKED,
        SplTokenInstruction::Revoke => SPL_TOKEN_SPECS_REVOKE,
        SplTokenInstruction::MintTo { .. } | SplTokenInstruction::MintToChecked { .. } => {
            SPL_TOKEN_SPECS_MINT_TO
        }
        SplTokenInstruction::Burn { .. } | SplTokenInstruction::BurnChecked { .. } => {
            SPL_TOKEN_SPECS_BURN
        }
        SplTokenInstruction::CloseAccount => SPL_TOKEN_SPECS_CLOSE,
        SplTokenInstruction::FreezeAccount | SplTokenInstruction::ThawAccount => {
            SPL_TOKEN_SPECS_FREEZE_THAW
        }
        SplTokenInstruction::InitializeMint { .. } => SPL_TOKEN_SPECS_INITIALIZE_MINT,
        SplTokenInstruction::InitializeMint2 { .. } => SPL_TOKEN_SPECS_INITIALIZE_MINT2,
        SplTokenInstruction::InitializeMultisig { .. } => SPL_TOKEN_SPECS_INITIALIZE_MULTISIG,
        SplTokenInstruction::InitializeMultisig2 { .. } => SPL_TOKEN_SPECS_INITIALIZE_MULTISIG2,
        SplTokenInstruction::SetAuthority { .. } => SPL_TOKEN_SPECS_SET_AUTHORITY,
        SplTokenInstruction::InitializeAccount2 { .. } => SPL_TOKEN_SPECS_INITIALIZE_ACCOUNT2,
        SplTokenInstruction::InitializeAccount3 { .. } => SPL_TOKEN_SPECS_INITIALIZE_ACCOUNT3,
        SplTokenInstruction::SyncNative => SPL_TOKEN_SPECS_SYNC_NATIVE,
        SplTokenInstruction::InitializeAccount => SPL_TOKEN_SPECS_INITIALIZE_ACCOUNT,
        SplTokenInstruction::InitializeImmutableOwner => SPL_TOKEN_SPECS_IMMUTABLE_OWNER,
        SplTokenInstruction::GetAccountDataSize
        | SplTokenInstruction::AmountToUiAmount { .. }
        | SplTokenInstruction::UiAmountToAmount { .. } => SPL_TOKEN_SPECS_MINT_ONLY,
    }
}

/// Shared strict positional check: pinned ids exact and
/// read-only/non-signer, required flags present, and one pubkey
/// presented twice must carry identical flags (privileges are per
/// account key in a resolved transaction).
fn check_positional_accounts(
    specs: &[LoaderAccountSpec],
    accounts: &[NativeAccountMeta],
) -> Result<(), NativeParseError> {
    check_positional_accounts_relaxing_signer(specs, accounts, None)
}

/// As [`check_positional_accounts`], optionally relaxing the
/// signer requirement at one position. Used for the SPL Token
/// multisig form: the authority is a multisig account, which
/// cannot sign itself — its trailing signer accounts do (their
/// presence is required by the caller when this relaxation is
/// used, and the m-of-n threshold is state checked at execution).
fn check_positional_accounts_relaxing_signer(
    specs: &[LoaderAccountSpec],
    accounts: &[NativeAccountMeta],
    relax_signer_at: Option<usize>,
) -> Result<(), NativeParseError> {
    for (index, (account, spec)) in accounts.iter().zip(specs.iter()).enumerate() {
        let mismatch = match spec.expected_id {
            Some(expected) => {
                account.pubkey != expected || account.is_signer || account.is_writable
            }
            None => {
                (spec.writable && !account.is_writable)
                    || (spec.signer && !account.is_signer && relax_signer_at != Some(index))
            }
        };
        if mismatch {
            return Err(NativeParseError::AccountMismatch { role: spec.role });
        }
    }
    for (i, a) in accounts.iter().enumerate() {
        for (j, b) in accounts.iter().enumerate().skip(i + 1) {
            if a.pubkey == b.pubkey
                && (a.is_signer != b.is_signer || a.is_writable != b.is_writable)
            {
                let role = specs.get(j).map_or("multisig signer", |spec| spec.role);
                return Err(NativeParseError::AccountMismatch { role });
            }
        }
    }
    Ok(())
}

/// Strict SPL Token validation: exact decode plus positional
/// account shape. Extra accounts are accepted only as multisig
/// trailing signers (authority-bearing instructions, each a
/// signer, at most [`SPL_TOKEN_MAX_MULTISIG_SIGNERS`], distinct
/// from each other); canonical programs ignore other extra
/// accounts, this model refuses them. Account state is checked
/// separately ([`check_spl_token_transfer_strict`]); nothing here
/// executes.
pub fn validate_spl_token_accounts_strict(
    data: &[u8],
    accounts: &[NativeAccountMeta],
) -> Result<SplTokenInstruction, NativeParseError> {
    let instruction = decode_spl_token_instruction(data)?;
    let specs = spl_token_account_specs(&instruction);
    let (min, max) = instruction.account_count_range();
    if accounts.len() < min || accounts.len() > max {
        return Err(NativeParseError::AccountCount {
            instruction: instruction.as_str(),
            min,
            max,
            len: accounts.len(),
        });
    }
    // Canonical multisig form: the authority account itself does
    // not sign, 1..=11 distinct trailing signers do. Requiring
    // the authority signature unconditionally (as the positional
    // spec alone would) rejects every real multisig instruction,
    // so relax it exactly when trailing signers are present —
    // the same rule `token_program::token_covered_shape` applies.
    // A non-signing authority with no trailing signers still
    // rejects below.
    let authority_bearing = instruction.allows_multisig_signers();
    let trailing = &accounts[specs.len()..];
    let relax_signer_at = if authority_bearing && !trailing.is_empty() {
        Some(specs.len() - 1)
    } else {
        None
    };
    check_positional_accounts_relaxing_signer(specs, accounts, relax_signer_at)?;
    for (i, signer) in trailing.iter().enumerate() {
        // Authority-bearing: trailing accounts are proof signers
        // and must sign. InitializeMultisig[/2]: trailing
        // accounts are registered signer keys, need not sign,
        // but duplicates (or the multisig account itself) are
        // refused in this strict subset.
        let duplicate = trailing[..i]
            .iter()
            .any(|other| other.pubkey == signer.pubkey);
        let bad = if instruction.trailing_multisig_signer_keys() {
            duplicate || signer.pubkey == accounts[0].pubkey
        } else {
            !signer.is_signer || duplicate
        };
        if bad {
            return Err(NativeParseError::AccountMismatch {
                role: "multisig signer",
            });
        }
    }
    Ok(instruction)
}

/// [`validate_spl_token_accounts_strict`] gated on the program id.
pub fn validate_spl_token_program_accounts_strict(
    program_id: &[u8; 32],
    data: &[u8],
    accounts: &[NativeAccountMeta],
) -> Result<SplTokenInstruction, NativeParseError> {
    if *program_id != SPL_TOKEN_PROGRAM_ID {
        return Err(NativeParseError::UnsupportedAccountProgram {
            expected: "spl-token",
        });
    }
    validate_spl_token_accounts_strict(data, accounts)
}

/// One decoded Associated Token Account instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociatedTokenInstruction {
    Create,
    CreateIdempotent,
    RecoverNested,
}

impl AssociatedTokenInstruction {
    pub fn as_str(self) -> &'static str {
        match self {
            AssociatedTokenInstruction::Create => "associated-token-create",
            AssociatedTokenInstruction::CreateIdempotent => "associated-token-create-idempotent",
            AssociatedTokenInstruction::RecoverNested => "associated-token-recover-nested",
        }
    }
}

/// Decode one ATA instruction exactly: empty data is the legacy
/// `Create` (canonical backwards compatibility), otherwise one
/// discriminant byte 0/1/2 and no trailing bytes.
pub fn decode_associated_token_instruction(
    data: &[u8],
) -> Result<AssociatedTokenInstruction, NativeParseError> {
    check_len(data)?;
    match data {
        [] | [0] => Ok(AssociatedTokenInstruction::Create),
        [1] => Ok(AssociatedTokenInstruction::CreateIdempotent),
        [2] => Ok(AssociatedTokenInstruction::RecoverNested),
        [other] => Err(NativeParseError::OutsideExactSubset {
            program: "associated-token-account",
            discriminant: u32::from(*other),
        }),
        _ => Err(NativeParseError::WrongLength {
            expected: 1,
            len: data.len(),
        }),
    }
}

static ATA_SPECS_CREATE: &[LoaderAccountSpec] = &[
    spec("payer", true, true),
    spec("associated token account", true, false),
    spec("owner", false, false),
    spec("mint", false, false),
    pinned_spec("system program", SYSTEM_PROGRAM_ID),
    pinned_spec("spl token program", SPL_TOKEN_PROGRAM_ID),
    opt_pinned_spec("rent sysvar", crate::rent_sysvar::RENT_SYSVAR_ID),
];
static ATA_SPECS_RECOVER_NESTED: &[LoaderAccountSpec] = &[
    spec("nested associated token account", true, false),
    spec("nested mint", false, false),
    spec("destination associated token account", true, false),
    spec("owner associated token account", false, false),
    spec("owner mint", false, false),
    spec("wallet", false, true),
    pinned_spec("spl token program", SPL_TOKEN_PROGRAM_ID),
];

/// Positional account specs for an ATA instruction. The token
/// program position is pinned to SPL Token: a Token-2022
/// associated account is outside this exact subset and is
/// rejected, not approximated.
pub fn associated_token_account_specs(
    instruction: AssociatedTokenInstruction,
) -> &'static [NativeAccountSpec] {
    match instruction {
        AssociatedTokenInstruction::Create | AssociatedTokenInstruction::CreateIdempotent => {
            ATA_SPECS_CREATE
        }
        AssociatedTokenInstruction::RecoverNested => ATA_SPECS_RECOVER_NESTED,
    }
}

/// The exact associated token address for `(owner, mint)` under
/// SPL Token, with its bump: PDA seeds `[owner, token program,
/// mint]` under the ATA program (canonical derivation via
/// [`crate::sbpf::find_program_address`]).
pub fn associated_token_address(
    owner: &[u8; 32],
    mint: &[u8; 32],
) -> Result<([u8; 32], u8), NativeParseError> {
    crate::sbpf::find_program_address(
        &[owner, &SPL_TOKEN_PROGRAM_ID, mint],
        &ASSOCIATED_TOKEN_PROGRAM_ID,
    )
    .map_err(|_| NativeParseError::PdaMismatch {
        role: "associated token account",
    })
}

/// Strict ATA validation: exact decode, positional account shape,
/// and the PDA identity of every associated account in the
/// instruction (create: the account itself; recover-nested: the
/// nested, destination, and owner associated accounts). Account
/// state is checked separately
/// ([`check_associated_token_create_state`]); nothing executes.
pub fn validate_associated_token_accounts_strict(
    data: &[u8],
    accounts: &[NativeAccountMeta],
) -> Result<AssociatedTokenInstruction, NativeParseError> {
    let instruction = decode_associated_token_instruction(data)?;
    let specs = associated_token_account_specs(instruction);
    let min = specs.iter().filter(|spec| !spec.optional).count();
    if accounts.len() < min || accounts.len() > specs.len() {
        return Err(NativeParseError::AccountCount {
            instruction: instruction.as_str(),
            min,
            max: specs.len(),
            len: accounts.len(),
        });
    }
    check_positional_accounts(specs, accounts)?;
    let expect_pda = |role: &'static str,
                      presented: &[u8; 32],
                      owner: &[u8; 32],
                      mint: &[u8; 32]|
     -> Result<(), NativeParseError> {
        if associated_token_address(owner, mint)?.0 == *presented {
            Ok(())
        } else {
            Err(NativeParseError::PdaMismatch { role })
        }
    };
    match instruction {
        AssociatedTokenInstruction::Create | AssociatedTokenInstruction::CreateIdempotent => {
            expect_pda(
                "associated token account",
                &accounts[1].pubkey,
                &accounts[2].pubkey,
                &accounts[3].pubkey,
            )?;
        }
        AssociatedTokenInstruction::RecoverNested => {
            // Nested ATA is owned by the owner ATA; destination
            // and owner ATAs are owned by the wallet.
            expect_pda(
                "nested associated token account",
                &accounts[0].pubkey,
                &accounts[3].pubkey,
                &accounts[1].pubkey,
            )?;
            expect_pda(
                "destination associated token account",
                &accounts[2].pubkey,
                &accounts[5].pubkey,
                &accounts[1].pubkey,
            )?;
            expect_pda(
                "owner associated token account",
                &accounts[3].pubkey,
                &accounts[5].pubkey,
                &accounts[4].pubkey,
            )?;
        }
    }
    Ok(instruction)
}

/// [`validate_associated_token_accounts_strict`] gated on the
/// program id.
pub fn validate_associated_token_program_accounts_strict(
    program_id: &[u8; 32],
    data: &[u8],
    accounts: &[NativeAccountMeta],
) -> Result<AssociatedTokenInstruction, NativeParseError> {
    if *program_id != ASSOCIATED_TOKEN_PROGRAM_ID {
        return Err(NativeParseError::UnsupportedAccountProgram {
            expected: "associated-token-account",
        });
    }
    validate_associated_token_accounts_strict(data, accounts)
}

/// Why an exact SPL Token / ATA state check failed. These are
/// execution-failure reasons in canonical terms (fee charged),
/// modelled as values; this layer does not execute or charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplTokenStateError {
    WrongOwner {
        role: &'static str,
    },
    WrongDataLen {
        role: &'static str,
        expected: usize,
        len: usize,
    },
    InvalidTag {
        field: &'static str,
        tag: u32,
    },
    InvalidAccountState {
        role: &'static str,
        state: u8,
    },
    Uninitialized {
        role: &'static str,
    },
    Frozen {
        role: &'static str,
    },
    MintMismatch,
    DecimalsMismatch {
        expected: u8,
        actual: u8,
    },
    AuthorityMismatch,
    MissingSignature,
    InsufficientFunds {
        available: u64,
        amount: u64,
    },
    InsufficientDelegatedAmount {
        available: u64,
        amount: u64,
    },
    Overflow,
    AlreadyExists,
    WrongExistingAccount,
}

impl fmt::Display for SplTokenStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SplTokenStateError::WrongOwner { role } => {
                write!(f, "{role} is not owned by the SPL Token program")
            }
            SplTokenStateError::WrongDataLen {
                role,
                expected,
                len,
            } => write!(f, "{role} data must be {expected} bytes, have {len}"),
            SplTokenStateError::InvalidTag { field, tag } => {
                write!(f, "{field} COption tag {tag} is not 0 or 1")
            }
            SplTokenStateError::InvalidAccountState { role, state } => {
                write!(f, "{role} account state byte {state} is not 0, 1, or 2")
            }
            SplTokenStateError::Uninitialized { role } => {
                write!(f, "{role} is uninitialized")
            }
            SplTokenStateError::Frozen { role } => write!(f, "{role} is frozen"),
            SplTokenStateError::MintMismatch => {
                write!(f, "token accounts do not share the same mint")
            }
            SplTokenStateError::DecimalsMismatch { expected, actual } => write!(
                f,
                "checked decimals {expected} do not match mint decimals {actual}"
            ),
            SplTokenStateError::AuthorityMismatch => {
                write!(f, "authority is neither the account owner nor its delegate")
            }
            SplTokenStateError::MissingSignature => {
                write!(f, "authority did not sign (or multisig threshold unproven)")
            }
            SplTokenStateError::InsufficientFunds { available, amount } => write!(
                f,
                "insufficient token balance: have {available}, transfer {amount}"
            ),
            SplTokenStateError::InsufficientDelegatedAmount { available, amount } => write!(
                f,
                "insufficient delegated amount: have {available}, transfer {amount}"
            ),
            SplTokenStateError::Overflow => write!(f, "token amount arithmetic overflow"),
            SplTokenStateError::AlreadyExists => {
                write!(
                    f,
                    "associated token account already exists (non-idempotent create)"
                )
            }
            SplTokenStateError::WrongExistingAccount => write!(
                f,
                "existing account at the associated address is not the \
                 expected initialized token account"
            ),
        }
    }
}

impl std::error::Error for SplTokenStateError {}

fn read_coption_key(
    data: &[u8],
    tag_offset: usize,
    field: &'static str,
) -> Result<Option<[u8; 32]>, SplTokenStateError> {
    let tag = u32::from_le_bytes(
        data[tag_offset..tag_offset + 4]
            .try_into()
            .expect("caller checked data length"),
    );
    match tag {
        0 => Ok(None),
        1 => Ok(Some(
            data[tag_offset + 4..tag_offset + 36]
                .try_into()
                .expect("caller checked data length"),
        )),
        other => Err(SplTokenStateError::InvalidTag { field, tag: other }),
    }
}

/// Parsed SPL Token account state (exact 165-byte layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplTokenAccountState {
    pub mint: [u8; 32],
    pub owner: [u8; 32],
    pub amount: u64,
    pub delegate: Option<[u8; 32]>,
    /// 0 uninitialized, 1 initialized, 2 frozen.
    pub state: u8,
    pub is_native: Option<u64>,
    pub delegated_amount: u64,
    pub close_authority: Option<[u8; 32]>,
}

impl SplTokenAccountState {
    pub fn parse(role: &'static str, data: &[u8]) -> Result<Self, SplTokenStateError> {
        if data.len() != SPL_TOKEN_ACCOUNT_BYTES {
            return Err(SplTokenStateError::WrongDataLen {
                role,
                expected: SPL_TOKEN_ACCOUNT_BYTES,
                len: data.len(),
            });
        }
        let state = data[108];
        if state > 2 {
            return Err(SplTokenStateError::InvalidAccountState { role, state });
        }
        let is_native = match u32::from_le_bytes(data[109..113].try_into().expect("165 bytes")) {
            0 => None,
            1 => Some(u64::from_le_bytes(
                data[113..121].try_into().expect("165 bytes"),
            )),
            tag => {
                return Err(SplTokenStateError::InvalidTag {
                    field: "is_native",
                    tag,
                });
            }
        };
        Ok(SplTokenAccountState {
            mint: data[0..32].try_into().expect("165 bytes"),
            owner: data[32..64].try_into().expect("165 bytes"),
            amount: u64::from_le_bytes(data[64..72].try_into().expect("165 bytes")),
            delegate: read_coption_key(data, 72, "delegate")?,
            state,
            is_native,
            delegated_amount: u64::from_le_bytes(data[121..129].try_into().expect("165 bytes")),
            close_authority: read_coption_key(data, 129, "close_authority")?,
        })
    }
}

/// Parsed SPL Token mint state (exact 82-byte layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplTokenMintState {
    pub mint_authority: Option<[u8; 32]>,
    pub supply: u64,
    pub decimals: u8,
    pub is_initialized: bool,
    pub freeze_authority: Option<[u8; 32]>,
}

impl SplTokenMintState {
    pub fn parse(role: &'static str, data: &[u8]) -> Result<Self, SplTokenStateError> {
        if data.len() != SPL_TOKEN_MINT_BYTES {
            return Err(SplTokenStateError::WrongDataLen {
                role,
                expected: SPL_TOKEN_MINT_BYTES,
                len: data.len(),
            });
        }
        let is_initialized = match data[45] {
            0 => false,
            1 => true,
            tag => {
                return Err(SplTokenStateError::InvalidTag {
                    field: "mint is_initialized",
                    tag: u32::from(tag),
                });
            }
        };
        Ok(SplTokenMintState {
            mint_authority: read_coption_key(data, 0, "mint_authority")?,
            supply: u64::from_le_bytes(data[36..44].try_into().expect("82 bytes")),
            decimals: data[44],
            is_initialized,
            freeze_authority: read_coption_key(data, 46, "freeze_authority")?,
        })
    }
}

/// One account as presented to a state check: id, owning program,
/// and raw data. Lamports/rent are deliberately not modelled.
#[derive(Debug, Clone, Copy)]
pub struct SplTokenAccountView<'a> {
    pub pubkey: [u8; 32],
    pub owner_program: [u8; 32],
    pub data: &'a [u8],
}

/// Resulting amounts of a validated transfer. This is a checked
/// model of the state transition, not an execution: no account
/// was mutated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplTokenTransferEffect {
    pub source_amount_after: u64,
    pub destination_amount_after: u64,
    /// Delegated amount remaining when the authority acted as
    /// delegate; `None` when the owner acted directly.
    pub delegated_amount_after: Option<u64>,
}

/// Exact Transfer / TransferChecked state check against presented
/// account state. `authority_signed` means the authority signed,
/// or (multisig) the caller has proven the m-of-n threshold from
/// multisig account state this layer does not see; passing `true`
/// without that proof would overclaim, so the parameter is named
/// for the proof obligation. `checked` carries the mint account
/// view and the instruction decimals for TransferChecked; the
/// mint pubkey must equal both token accounts' mint.
pub fn check_spl_token_transfer_strict(
    source: SplTokenAccountView<'_>,
    destination: SplTokenAccountView<'_>,
    authority: &[u8; 32],
    authority_signed: bool,
    amount: u64,
    checked: Option<(SplTokenAccountView<'_>, u8)>,
) -> Result<SplTokenTransferEffect, SplTokenStateError> {
    if source.owner_program != SPL_TOKEN_PROGRAM_ID {
        return Err(SplTokenStateError::WrongOwner {
            role: "source token account",
        });
    }
    if destination.owner_program != SPL_TOKEN_PROGRAM_ID {
        return Err(SplTokenStateError::WrongOwner {
            role: "destination token account",
        });
    }
    let source_state = SplTokenAccountState::parse("source token account", source.data)?;
    let destination_state =
        SplTokenAccountState::parse("destination token account", destination.data)?;
    for (role, state) in [
        ("source token account", &source_state),
        ("destination token account", &destination_state),
    ] {
        if state.state == 0 {
            return Err(SplTokenStateError::Uninitialized { role });
        }
        if state.state == 2 {
            return Err(SplTokenStateError::Frozen { role });
        }
    }
    if source_state.mint != destination_state.mint {
        return Err(SplTokenStateError::MintMismatch);
    }
    if let Some((mint, decimals)) = checked {
        if mint.owner_program != SPL_TOKEN_PROGRAM_ID {
            return Err(SplTokenStateError::WrongOwner { role: "mint" });
        }
        if mint.pubkey != source_state.mint {
            return Err(SplTokenStateError::MintMismatch);
        }
        let mint_state = SplTokenMintState::parse("mint", mint.data)?;
        if !mint_state.is_initialized {
            return Err(SplTokenStateError::Uninitialized { role: "mint" });
        }
        if mint_state.decimals != decimals {
            return Err(SplTokenStateError::DecimalsMismatch {
                expected: decimals,
                actual: mint_state.decimals,
            });
        }
    }
    if !authority_signed {
        return Err(SplTokenStateError::MissingSignature);
    }
    // Delegate first, matching canonical SPL Token (and
    // `token_program` execution): when the owner has approved
    // itself as delegate, the authority acts as delegate, so
    // the delegated amount bounds the transfer and is
    // decremented/cleared — it does not silently fall back to
    // the unbounded owner path.
    let delegated_amount_after = if source_state.delegate == Some(*authority) {
        if source_state.delegated_amount < amount {
            return Err(SplTokenStateError::InsufficientDelegatedAmount {
                available: source_state.delegated_amount,
                amount,
            });
        }
        Some(source_state.delegated_amount - amount)
    } else if *authority == source_state.owner {
        None
    } else {
        return Err(SplTokenStateError::AuthorityMismatch);
    };
    if source_state.amount < amount {
        return Err(SplTokenStateError::InsufficientFunds {
            available: source_state.amount,
            amount,
        });
    }
    if source.pubkey == destination.pubkey {
        // Self-transfer: validated above, amounts unchanged.
        return Ok(SplTokenTransferEffect {
            source_amount_after: source_state.amount,
            destination_amount_after: destination_state.amount,
            delegated_amount_after,
        });
    }
    Ok(SplTokenTransferEffect {
        source_amount_after: source_state.amount - amount,
        destination_amount_after: destination_state
            .amount
            .checked_add(amount)
            .ok_or(SplTokenStateError::Overflow)?,
        delegated_amount_after,
    })
}

/// Outcome of the ATA create state check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociatedTokenCreateOutcome {
    /// No account exists at the associated address; creation
    /// would proceed (payer funding/rent not modelled here).
    WouldCreate,
    /// The expected initialized token account already exists;
    /// `CreateIdempotent` succeeds as a no-op.
    AlreadyExistsNoOp,
}

/// Exact ATA create/idempotent state check against the presented
/// account at the associated address. `existing` is `None` when
/// no account exists there. An existing account succeeds only
/// for `CreateIdempotent` and only when it is the initialized
/// SPL Token account for exactly this owner and mint; anything
/// else at that address is an error, never a no-op.
pub fn check_associated_token_create_state(
    instruction: AssociatedTokenInstruction,
    existing: Option<SplTokenAccountView<'_>>,
    expected_owner: &[u8; 32],
    expected_mint: &[u8; 32],
) -> Result<AssociatedTokenCreateOutcome, SplTokenStateError> {
    if instruction == AssociatedTokenInstruction::RecoverNested {
        return Err(SplTokenStateError::WrongExistingAccount);
    }
    let Some(existing) = existing else {
        return Ok(AssociatedTokenCreateOutcome::WouldCreate);
    };
    if existing.owner_program == SYSTEM_PROGRAM_ID && existing.data.is_empty() {
        return Ok(AssociatedTokenCreateOutcome::WouldCreate);
    }
    if existing.owner_program != SPL_TOKEN_PROGRAM_ID {
        return Err(SplTokenStateError::WrongExistingAccount);
    }
    let state = SplTokenAccountState::parse("associated token account", existing.data)
        .map_err(|_| SplTokenStateError::WrongExistingAccount)?;
    if state.state == 0 || state.owner != *expected_owner || state.mint != *expected_mint {
        return Err(SplTokenStateError::WrongExistingAccount);
    }
    match instruction {
        AssociatedTokenInstruction::CreateIdempotent => {
            Ok(AssociatedTokenCreateOutcome::AlreadyExistsNoOp)
        }
        _ => Err(SplTokenStateError::AlreadyExists),
    }
}

// ---------------------------------------------------------------------------
// Associated Token Account create execution semantics
// ---------------------------------------------------------------------------
//
// Why this shape, measured on the nine saved Devnet bundles
// (289 transactions, `fixtures/devnet*`): the Associated Token
// Account program is the most common native/core program shape
// with no execution semantics in this core. It appears in 16
// instructions across 15 transactions, every one of them
// `CreateIdempotent` (data `[1]`) with exactly the 6 canonical
// accounts `[payer, associated, owner, mint, system, token]`.
// Compute Budget (328 instructions) and Memo are already covered
// shapes, loader `Write` and Ed25519 are covered, SPL Token
// execution lives in `token_program`, and the samples contain
// zero Vote, Stake, Config, Address Lookup Table, Secp256k1, or
// Secp256r1 instructions. ATA had decoding, positional specs,
// the PDA check, and a create-state check above, but no state
// transition: nothing modelled who pays how many lamports, what
// bytes the created account holds, or which error surfaces
// first. Replay therefore still classifies every ATA instruction
// as an unsupported program.
//
// What this section adds, exactly: the canonical
// `Create` / `CreateIdempotent` transition as a pure function
// over presented account state
// ([`apply_associated_token_create_strict`]), in canonical
// processor order —
//   1. exact decode, positional accounts, and PDA identity
//      ([`validate_associated_token_accounts_strict`]; this
//      covered shape is stricter than canonical: the token
//      program slot is pinned to classic SPL Token, so a
//      Token-2022 associated account is refused, not modelled,
//      and extra accounts canonical would ignore are refused);
//   2. the existing-account check: a non-empty account at the
//      associated address succeeds only for `CreateIdempotent`
//      and only when it is the initialized SPL Token account
//      for exactly this owner and mint, and then as a pure
//      no-op — canonical returns before reading the rent
//      sysvar, the mint account state, or the payer, so a
//      no-op charges the payer nothing and succeeds even with
//      a broke or non-system payer and an absent mint account;
//   3. funding (`create_pda_account`): the target balance is
//      `max(rent_exempt_minimum(165), 1)` at the caller-supplied
//      lamports-per-byte rate (the rate is a cluster/feature
//      fact — SIMD-0437 steps it — never hard-coded here). An
//      absent account is created with the full target; a
//      pre-funded system-owned empty account is topped up by
//      exactly `target - lamports` (zero when already at or
//      above target, in which case the payer is not debited
//      and need not be system-owned or funded) and then
//      allocated/assigned. A payer that must fund must be
//      system-owned and hold at least the required lamports;
//   4. initialization (`InitializeAccount3` CPI): the mint must
//      be an initialized classic SPL Token mint. Funding is
//      modelled before this check because canonical performs
//      the funding CPI first, so payer-insufficiency surfaces
//      before a bad mint; either failure is atomic — the
//      caller rolls the transaction back and keeps only the
//      transaction fee, which the runtime charges even on
//      failure and which is therefore not part of the effect.
//      The program itself charges no fee beyond the rent
//      top-up reported in the effect.
// The created account is token-program-owned, exactly 165
// bytes: mint, owner, amount (zero, except a native/wrapped-SOL
// mint, where `is_native` holds the rent-exempt reserve and the
// amount is the lamports above that reserve, including any
// pre-funded excess), no delegate, state initialized, no close
// authority. Excess pre-funding above the target stays in the
// account; it is never refunded to the payer.
//
// What this does NOT do: wire ATA into the pipeline or block
// replay (those files are outside this track), so saved-sample
// coverage does not move — it stays 30/289, an honest 0-flip
// until a replay integration executes this transition against
// pre-state. Even then, of the 15 ATA transactions only 2
// invoke no application program (slot 533907253 tx4, v1, and
// slot 533944952 tx3, whose 12,669 CU limit is below the
// allocation bound below), so ATA execution alone can flip at
// most 1 of the 289. `RecoverNested` (absent from the samples)
// is shape-validated and then refused as not modelled, never
// approximated. Payer state beyond owner program and lamports
// (a nonce-account payer, executable flag) and CPI invocation
// of ATA from another program are not modelled. Presented
// state views must be the resolved state of the named accounts;
// aliased keys must present identical state.

/// ATA instructions in the nine saved Devnet bundles (289 txs),
/// all `CreateIdempotent` with 6 accounts, across 15
/// transactions. Pinned so the gap this section addresses
/// cannot be overstated.
pub const SAVED_SAMPLES_ATA_INSTRUCTIONS: usize = 16;
/// Saved-sample transactions invoking the ATA program.
pub const SAVED_SAMPLES_ATA_TXS: usize = 15;
/// Of those, transactions invoking no application program:
/// the ceiling ATA execution alone could flip before CU-limit
/// and pre-state gates (see section docs).
pub const SAVED_SAMPLES_ATA_SOLE_CORE_TXS: usize = 2;

/// Compute-unit allocation bound charged per covered ATA
/// instruction for limit checking: the default non-builtin
/// allocation, not measured consumption. ATA is a deployed SBF
/// program whose create path CPIs into System and SPL Token;
/// that metering is not modelled here, so a caller must treat
/// an enforced CU limit below this bound (plus exact costs of
/// other instructions) as outside the covered subset rather
/// than executing under approximated metering.
pub const ASSOCIATED_TOKEN_COVERED_COMPUTE_UNIT_ALLOCATION: u64 = 200_000;

/// Native (wrapped SOL) mint id, base58 form as published.
/// Duplicated from `token_program::NATIVE_MINT_ID` because that
/// module imports this one; a test pins the two equal.
pub const ASSOCIATED_TOKEN_NATIVE_MINT_ID_BASE58: &str =
    "So11111111111111111111111111111111111111112";
/// Native (wrapped SOL) mint id, raw bytes.
pub const ASSOCIATED_TOKEN_NATIVE_MINT_ID: [u8; 32] = [
    6, 155, 136, 87, 254, 171, 129, 132, 251, 104, 127, 99, 70, 24, 192, 53, 218, 196, 57, 220, 26,
    235, 59, 85, 152, 160, 240, 0, 0, 0, 0, 1,
];

/// One account's state as presented to
/// [`apply_associated_token_create_strict`]: owning program,
/// lamports, and raw data. An absent account is presented as
/// `None` for the associated account, or as a system-owned,
/// zero-lamport, empty view for payer/mint.
#[derive(Debug, Clone, Copy)]
pub struct NativeAccountStateView<'a> {
    pub owner_program: [u8; 32],
    pub lamports: u64,
    pub data: &'a [u8],
}

/// Outcome of a successful ATA create transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociatedTokenCreateApplied {
    /// The account was created (or topped up, allocated, and
    /// assigned) and initialized as a token account.
    Created,
    /// `CreateIdempotent` found the expected initialized token
    /// account already present; nothing changed and the payer
    /// was charged nothing.
    AlreadyExistsNoOp,
}

/// Resulting balances and account bytes of a validated ATA
/// create. This is a checked model of the state transition, not
/// an execution: no account was mutated, and the caller applies
/// it atomically or not at all. `lamports_charged_to_payer` is
/// the rent top-up only; the transaction fee is charged by the
/// runtime (including on failure) and is not modelled here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssociatedTokenCreateEffect {
    pub outcome: AssociatedTokenCreateApplied,
    /// PDA bump seed of the associated account.
    pub bump: u8,
    /// Rent-exempt minimum for 165 bytes at the supplied rate.
    /// `None` on the no-op path, where canonical returns before
    /// reading rent; the funding target on the create path is
    /// `max(minimum, 1)`.
    pub rent_exempt_minimum: Option<u64>,
    pub lamports_charged_to_payer: u64,
    pub payer_lamports_after: u64,
    pub associated_lamports_after: u64,
    /// Owning program of the associated account after: always
    /// the SPL Token program on success.
    pub associated_owner_program_after: [u8; 32],
    /// Exact 165 account bytes after: the canonical initialized
    /// layout on create, the untouched existing bytes on no-op.
    pub associated_data_after: [u8; SPL_TOKEN_ACCOUNT_BYTES],
}

/// Why an ATA create transition failed. Every variant is an
/// execution failure in canonical terms (transaction rolled
/// back, fee kept by the runtime), except
/// `RecoverNestedNotModelled`, which is an outside-the-subset
/// refusal the caller must classify as uncovered, never as a
/// canonical verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociatedTokenCreateError {
    /// Instruction data or positional accounts outside the
    /// exact covered shape, including PDA mismatch.
    Shape(NativeParseError),
    /// Existing-account or mint state failure (already exists,
    /// wrong existing account, wrong/uninitialized mint).
    State(SplTokenStateError),
    /// `RecoverNested` shape-validated, transition not modelled.
    RecoverNestedNotModelled,
    /// Payer is the associated account itself: a PDA cannot
    /// sign or fund its own creation.
    PayerIsAssociatedAccount,
    /// Funding is required but the payer is not system-owned,
    /// so the System transfer/create CPI would fail.
    PayerNotSystemOwned,
    /// Funding is required but the payer holds too few
    /// lamports for the exact top-up.
    PayerInsufficientLamports { available: u64, required: u64 },
    /// The supplied lamports-per-byte rate overflows the
    /// rent-exempt minimum for 165 bytes.
    RentOverflow { lamports_per_byte: u64 },
}

impl fmt::Display for AssociatedTokenCreateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssociatedTokenCreateError::Shape(error) => {
                write!(f, "associated token shape outside exact subset: {error}")
            }
            AssociatedTokenCreateError::State(error) => {
                write!(f, "associated token state failure: {error}")
            }
            AssociatedTokenCreateError::RecoverNestedNotModelled => write!(
                f,
                "associated-token-recover-nested execution is not modelled \
                 in the covered subset; not executed"
            ),
            AssociatedTokenCreateError::PayerIsAssociatedAccount => {
                write!(f, "payer is the associated token account itself")
            }
            AssociatedTokenCreateError::PayerNotSystemOwned => {
                write!(f, "payer is not owned by the system program")
            }
            AssociatedTokenCreateError::PayerInsufficientLamports {
                available,
                required,
            } => write!(
                f,
                "payer has {available} lamports, ATA creation requires {required}"
            ),
            AssociatedTokenCreateError::RentOverflow { lamports_per_byte } => write!(
                f,
                "rent-exempt minimum overflows at {lamports_per_byte} lamports per byte"
            ),
        }
    }
}

impl std::error::Error for AssociatedTokenCreateError {}

impl From<NativeParseError> for AssociatedTokenCreateError {
    fn from(error: NativeParseError) -> Self {
        AssociatedTokenCreateError::Shape(error)
    }
}

impl From<SplTokenStateError> for AssociatedTokenCreateError {
    fn from(error: SplTokenStateError) -> Self {
        AssociatedTokenCreateError::State(error)
    }
}

/// Exact `Create` / `CreateIdempotent` state transition against
/// presented account state, in canonical processor order (see
/// section docs). `accounts` is the positional account list
/// (6 canonical accounts, optional legacy rent sysvar seventh);
/// `payer`, `existing`, and `mint` are the resolved states of
/// accounts 0, 1, and 3. `lamports_per_byte` is the caller's
/// rent rate from the Rent sysvar, never assumed here.
pub fn apply_associated_token_create_strict(
    data: &[u8],
    accounts: &[NativeAccountMeta],
    payer: NativeAccountStateView<'_>,
    existing: Option<NativeAccountStateView<'_>>,
    mint: NativeAccountStateView<'_>,
    lamports_per_byte: u64,
) -> Result<AssociatedTokenCreateEffect, AssociatedTokenCreateError> {
    let instruction = validate_associated_token_accounts_strict(data, accounts)?;
    if instruction == AssociatedTokenInstruction::RecoverNested {
        return Err(AssociatedTokenCreateError::RecoverNestedNotModelled);
    }
    let owner = accounts[2].pubkey;
    let mint_key = accounts[3].pubkey;
    let (_, bump) = associated_token_address(&owner, &mint_key)?;
    let existing_view = existing.map(|view| SplTokenAccountView {
        pubkey: accounts[1].pubkey,
        owner_program: view.owner_program,
        data: view.data,
    });
    let outcome =
        check_associated_token_create_state(instruction, existing_view, &owner, &mint_key)?;
    if outcome == AssociatedTokenCreateOutcome::AlreadyExistsNoOp {
        // Canonical returns here: rent, mint state, and payer
        // are never read, and nothing is charged or changed.
        let existing = existing.expect("no-op outcome requires an existing account");
        let data_after: [u8; SPL_TOKEN_ACCOUNT_BYTES] = existing
            .data
            .try_into()
            .expect("no-op outcome requires the 165-byte token account");
        return Ok(AssociatedTokenCreateEffect {
            outcome: AssociatedTokenCreateApplied::AlreadyExistsNoOp,
            bump,
            rent_exempt_minimum: None,
            lamports_charged_to_payer: 0,
            payer_lamports_after: payer.lamports,
            associated_lamports_after: existing.lamports,
            associated_owner_program_after: SPL_TOKEN_PROGRAM_ID,
            associated_data_after: data_after,
        });
    }
    if accounts[0].pubkey == accounts[1].pubkey {
        return Err(AssociatedTokenCreateError::PayerIsAssociatedAccount);
    }
    let rent_exempt_minimum =
        crate::rent_sysvar::rent_exempt_minimum(lamports_per_byte, SPL_TOKEN_ACCOUNT_BYTES)
            .map_err(|_| AssociatedTokenCreateError::RentOverflow { lamports_per_byte })?;
    // `create_pda_account`: fund to `max(minimum, 1)`, topping
    // up a pre-funded account by exactly the shortfall.
    let target = rent_exempt_minimum.max(1);
    let existing_lamports = existing.map_or(0, |view| view.lamports);
    let required = target.saturating_sub(existing_lamports);
    if required > 0 {
        if payer.owner_program != SYSTEM_PROGRAM_ID {
            return Err(AssociatedTokenCreateError::PayerNotSystemOwned);
        }
        if payer.lamports < required {
            return Err(AssociatedTokenCreateError::PayerInsufficientLamports {
                available: payer.lamports,
                required,
            });
        }
    }
    // `InitializeAccount3` CPI, after funding in canonical
    // order; failure here rolls the funding back atomically.
    if mint.owner_program != SPL_TOKEN_PROGRAM_ID {
        return Err(SplTokenStateError::WrongOwner { role: "mint" }.into());
    }
    let mint_state = SplTokenMintState::parse("mint", mint.data)?;
    if !mint_state.is_initialized {
        return Err(SplTokenStateError::Uninitialized { role: "mint" }.into());
    }
    let associated_lamports_after = existing_lamports + required;
    let mut data_after = [0u8; SPL_TOKEN_ACCOUNT_BYTES];
    data_after[0..32].copy_from_slice(&mint_key);
    data_after[32..64].copy_from_slice(&owner);
    if mint_key == ASSOCIATED_TOKEN_NATIVE_MINT_ID {
        // Wrapped SOL: amount is the lamports above the
        // rent-exempt reserve, which `is_native` records.
        let amount = associated_lamports_after
            .checked_sub(rent_exempt_minimum)
            .expect("funded to at least the rent-exempt minimum");
        data_after[64..72].copy_from_slice(&amount.to_le_bytes());
        data_after[109..113].copy_from_slice(&1u32.to_le_bytes());
        data_after[113..121].copy_from_slice(&rent_exempt_minimum.to_le_bytes());
    }
    data_after[108] = 1; // AccountState::Initialized
    Ok(AssociatedTokenCreateEffect {
        outcome: AssociatedTokenCreateApplied::Created,
        bump,
        rent_exempt_minimum: Some(rent_exempt_minimum),
        lamports_charged_to_payer: required,
        payer_lamports_after: payer.lamports - required,
        associated_lamports_after,
        associated_owner_program_after: SPL_TOKEN_PROGRAM_ID,
        associated_data_after: data_after,
    })
}

// ---------------------------------------------------------------------------
// SPL Token secondary (return-data) shapes + core dispatch
// ---------------------------------------------------------------------------
//
// `token_program::token_instruction_executable` (outside this
// track's files) leaves four decoded variants unexecuted:
// `GetAccountDataSize`, `AmountToUiAmount`, `UiAmountToAmount`,
// and `InitializeImmutableOwner`. The first three are return-data
// instructions: they read the mint, change no state, and set
// return data. Their exact semantics are modelled here so a
// wiring track can execute them without re-deriving formatting or
// parsing rules; until that wiring lands they flip no saved
// transaction (the sampled secondary token shapes also invoke
// unsupported application programs). `InitializeImmutableOwner`
// state semantics (165- vs 166-byte account) are deliberately NOT
// modelled here rather than guessed.
//
// Also here: one dispatch over the core programs this module
// models (Memo v1/v2, SPL Token, ATA, ALT). The unified native
// validators above return `Ok(None)` for all of them — correct
// for "native builtin", but a caller gating on `Ok(None)` alone
// would treat a Memo/Token/ATA instruction as an unknown
// application program. `validate_core_program_strict` closes that
// dispatch gap without changing the pinned native validators.

/// Why a ui-amount conversion failed. Canonical SPL Token reports
/// these as `InvalidInstructionData` (execution failure, fee
/// charged); overflow of the raw amount is the same class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplTokenUiAmountError {
    /// Empty, signed, spaced, exponent, non-digit, or multi-dot
    /// input, or no digits at all.
    InvalidFormat,
    /// More fractional digits than the mint's decimals can
    /// represent exactly (rejected even when the excess digits
    /// are zeros: strict subset, never silently truncated).
    TooManyFractionalDigits { digits: usize, decimals: u8 },
    /// The raw amount does not fit in `u64`.
    Overflow,
}

impl fmt::Display for SplTokenUiAmountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SplTokenUiAmountError::InvalidFormat => {
                write!(f, "ui amount is not a plain unsigned decimal string")
            }
            SplTokenUiAmountError::TooManyFractionalDigits { digits, decimals } => write!(
                f,
                "ui amount has {digits} fractional digits, mint has {decimals} decimals"
            ),
            SplTokenUiAmountError::Overflow => {
                write!(f, "ui amount exceeds the u64 raw amount range")
            }
        }
    }
}

impl std::error::Error for SplTokenUiAmountError {}

/// Exact `AmountToUiAmount` formatting: raw units rendered with
/// `decimals` fractional places, trailing fractional zeros
/// trimmed, no decimal point when nothing fractional remains.
/// Examples: `(1_500_000, 6) -> "1.5"`, `(1_000_000, 6) -> "1"`,
/// `(1, 6) -> "0.000001"`, `(0, 6) -> "0"`, `(42, 0) -> "42"`.
pub fn spl_token_amount_to_ui_amount(amount: u64, decimals: u8) -> String {
    if decimals == 0 {
        return amount.to_string();
    }
    let decimals = usize::from(decimals);
    let digits = amount.to_string();
    let padded = format!("{digits:0>width$}", width = decimals + 1);
    let split = padded.len() - decimals;
    let (whole, fraction) = padded.split_at(split);
    let fraction = fraction.trim_end_matches('0');
    if fraction.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{fraction}")
    }
}

/// Exact `UiAmountToAmount` parsing, the inverse of
/// [`spl_token_amount_to_ui_amount`]: a plain unsigned decimal
/// string (`"12"`, `"12.34"`, `".5"`, `"5."`) scaled by
/// `10^decimals`. Signs, spaces, exponents, empty input, and
/// excess fractional digits are rejected (see
/// [`SplTokenUiAmountError`]); nothing is rounded or truncated.
pub fn spl_token_ui_amount_to_amount(
    ui_amount: &str,
    decimals: u8,
) -> Result<u64, SplTokenUiAmountError> {
    if ui_amount.is_empty()
        || !ui_amount.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || ui_amount.matches('.').count() > 1
        || !ui_amount.bytes().any(|b| b.is_ascii_digit())
    {
        return Err(SplTokenUiAmountError::InvalidFormat);
    }
    let (whole, fraction) = match ui_amount.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (ui_amount, ""),
    };
    if fraction.len() > usize::from(decimals) {
        return Err(SplTokenUiAmountError::TooManyFractionalDigits {
            digits: fraction.len(),
            decimals,
        });
    }
    // Scale in u128 with checked steps: decimals can name a scale
    // past u64, and a long whole part must overflow cleanly, never
    // wrap into a small raw amount.
    let mut raw: u128 = 0;
    for digit in whole.bytes().chain(fraction.bytes()) {
        raw = raw
            .checked_mul(10)
            .and_then(|value| value.checked_add(u128::from(digit - b'0')))
            .ok_or(SplTokenUiAmountError::Overflow)?;
    }
    for _ in fraction.len()..usize::from(decimals) {
        raw = raw.checked_mul(10).ok_or(SplTokenUiAmountError::Overflow)?;
    }
    u64::try_from(raw).map_err(|_| SplTokenUiAmountError::Overflow)
}

/// Shared mint gate for the return-data shapes: SPL-Token-owned,
/// exact 82-byte mint state, initialized. Canonical processing
/// unpacks the mint first, so a bad mint fails before any return
/// data is produced.
fn check_secondary_mint(
    mint: SplTokenAccountView<'_>,
) -> Result<SplTokenMintState, SplTokenStateError> {
    if mint.owner_program != SPL_TOKEN_PROGRAM_ID {
        return Err(SplTokenStateError::WrongOwner { role: "mint" });
    }
    let state = SplTokenMintState::parse("mint", mint.data)?;
    if !state.is_initialized {
        return Err(SplTokenStateError::Uninitialized { role: "mint" });
    }
    Ok(state)
}

/// `GetAccountDataSize` against presented mint state: the return
/// data value (classic token account size, 165) once the mint
/// gate passes.
pub fn spl_token_get_account_data_size(
    mint: SplTokenAccountView<'_>,
) -> Result<u64, SplTokenStateError> {
    check_secondary_mint(mint)?;
    Ok(SPL_TOKEN_ACCOUNT_BYTES as u64)
}

/// `AmountToUiAmount` against presented mint state: the return
/// data string for `amount` at the mint's decimals.
pub fn spl_token_amount_to_ui_amount_checked(
    mint: SplTokenAccountView<'_>,
    amount: u64,
) -> Result<String, SplTokenStateError> {
    let state = check_secondary_mint(mint)?;
    Ok(spl_token_amount_to_ui_amount(amount, state.decimals))
}

/// Failure of the checked `UiAmountToAmount` shape: mint gate or
/// ui-amount parse, kept distinct so callers do not conflate a
/// bad mint account with bad instruction data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplTokenSecondaryError {
    Mint(SplTokenStateError),
    UiAmount(SplTokenUiAmountError),
}

impl fmt::Display for SplTokenSecondaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SplTokenSecondaryError::Mint(error) => write!(f, "{error}"),
            SplTokenSecondaryError::UiAmount(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SplTokenSecondaryError {}

/// `UiAmountToAmount` against presented mint state: the return
/// data value (raw amount, returned little-endian on chain) for
/// `ui_amount` at the mint's decimals.
pub fn spl_token_ui_amount_to_amount_checked(
    mint: SplTokenAccountView<'_>,
    ui_amount: &str,
) -> Result<u64, SplTokenSecondaryError> {
    let state = check_secondary_mint(mint).map_err(SplTokenSecondaryError::Mint)?;
    spl_token_ui_amount_to_amount(ui_amount, state.decimals)
        .map_err(SplTokenSecondaryError::UiAmount)
}

/// True for the decoded SPL Token variants whose transition is a
/// return-data computation modelled above (not state-changing
/// execution). `InitializeImmutableOwner` is false: unmodelled.
pub fn spl_token_instruction_is_return_data(instruction: &SplTokenInstruction) -> bool {
    matches!(
        instruction,
        SplTokenInstruction::GetAccountDataSize
            | SplTokenInstruction::AmountToUiAmount { .. }
            | SplTokenInstruction::UiAmountToAmount { .. }
    )
}

/// A core (non-builtin, non-application) program this module
/// models exactly at the shape layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreProgramKind {
    MemoV1,
    MemoV2,
    SplToken,
    AssociatedToken,
    AddressLookupTable,
}

impl CoreProgramKind {
    pub fn from_program_id(program_id: &[u8; 32]) -> Option<Self> {
        use crate::memo_program::{MEMO_PROGRAM_ID, MEMO_V1_PROGRAM_ID};
        if *program_id == MEMO_V1_PROGRAM_ID {
            Some(CoreProgramKind::MemoV1)
        } else if *program_id == MEMO_PROGRAM_ID {
            Some(CoreProgramKind::MemoV2)
        } else if *program_id == SPL_TOKEN_PROGRAM_ID {
            Some(CoreProgramKind::SplToken)
        } else if *program_id == ASSOCIATED_TOKEN_PROGRAM_ID {
            Some(CoreProgramKind::AssociatedToken)
        } else if *program_id == ADDRESS_LOOKUP_TABLE_PROGRAM_ID {
            Some(CoreProgramKind::AddressLookupTable)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            CoreProgramKind::MemoV1 => "memo-v1",
            CoreProgramKind::MemoV2 => "memo-v2",
            CoreProgramKind::SplToken => "spl-token",
            CoreProgramKind::AssociatedToken => "associated-token-account",
            CoreProgramKind::AddressLookupTable => "address-lookup-table",
        }
    }
}

/// Result of [`validate_core_program_strict`]: which core program,
/// the exact instruction label, and a shape item count (memo data
/// bytes, ALT extension addresses, otherwise 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreProgramValidation {
    pub kind: CoreProgramKind,
    pub label: String,
    pub item_count: usize,
}

/// Unified strict shape dispatch over the modelled core programs.
/// `Ok(None)` only for a genuinely unknown program id — Memo,
/// Token, ATA, and ALT instructions are never reported unknown.
/// With `accounts`, the positional account shape (and ATA PDA /
/// ALT funding-pair rules) is checked exactly; without them, only
/// instruction data is decoded. Memo shape here is the canonical
/// shape (see `memo_program::memo_canonical_shape`), not the
/// narrower covered subset, and memo signer/UTF-8 verdicts remain
/// execution failures for the memo validators, not shape errors.
/// Nothing here executes or checks account state.
pub fn validate_core_program_strict(
    program_id: &[u8; 32],
    data: &[u8],
    accounts: Option<&[NativeAccountMeta]>,
) -> Result<Option<CoreProgramValidation>, NativeParseError> {
    let Some(kind) = CoreProgramKind::from_program_id(program_id) else {
        return Ok(None);
    };
    let validation = match kind {
        CoreProgramKind::MemoV1 | CoreProgramKind::MemoV2 => {
            let memo_accounts: Vec<([u8; 32], bool)> = accounts
                .unwrap_or(&[])
                .iter()
                .map(|account| (account.pubkey, account.is_writable))
                .collect();
            crate::memo_program::memo_canonical_shape(data, &memo_accounts).map_err(|error| {
                match error {
                    crate::memo_program::MemoShapeError::DataTooLong { len } => {
                        NativeParseError::WrongLength {
                            expected: crate::memo_program::MEMO_COVERED_MAX_DATA_BYTES,
                            len,
                        }
                    }
                    crate::memo_program::MemoShapeError::TooManyAccounts { count } => {
                        NativeParseError::AccountCount {
                            instruction: kind.as_str(),
                            min: 0,
                            max: crate::memo_program::MEMO_COVERED_MAX_ACCOUNTS,
                            len: count,
                        }
                    }
                    // Canonical shape never raises the covered-subset
                    // variants; map defensively, never panic.
                    _ => NativeParseError::OutsideExactSubset {
                        program: kind.as_str(),
                        discriminant: 0,
                    },
                }
            })?;
            CoreProgramValidation {
                kind,
                label: format!(
                    "{}:{}",
                    kind.as_str(),
                    if std::str::from_utf8(data).is_ok() {
                        "memo"
                    } else {
                        "memo-invalid-utf8"
                    }
                ),
                item_count: data.len(),
            }
        }
        CoreProgramKind::SplToken => {
            let instruction = match accounts {
                Some(accounts) => validate_spl_token_accounts_strict(data, accounts)?,
                None => decode_spl_token_instruction(data)?,
            };
            CoreProgramValidation {
                kind,
                label: instruction.as_str().to_string(),
                item_count: 1,
            }
        }
        CoreProgramKind::AssociatedToken => {
            let instruction = match accounts {
                Some(accounts) => validate_associated_token_accounts_strict(data, accounts)?,
                None => decode_associated_token_instruction(data)?,
            };
            CoreProgramValidation {
                kind,
                label: instruction.as_str().to_string(),
                item_count: 1,
            }
        }
        CoreProgramKind::AddressLookupTable => {
            let model = match accounts {
                Some(accounts) => validate_lookup_table_accounts_strict(data, accounts)?,
                None => decode_lookup_table_strict(data)?,
            };
            let (label, item_count) = match &model {
                LookupTableStrictModel::Create { .. } => ("create-lookup-table", 1),
                LookupTableStrictModel::Extend { addresses } => {
                    ("extend-lookup-table", addresses.len())
                }
                LookupTableStrictModel::Unit { kind } => (kind.as_str(), 1),
            };
            CoreProgramValidation {
                kind,
                label: format!("address-lookup-table:{label}"),
                item_count,
            }
        }
    };
    Ok(Some(validation))
}
