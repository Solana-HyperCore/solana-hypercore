//! Compute-budget instruction semantics for legacy and v0 transactions.
//!
//! Std-only with no crate imports, wired into `lib.rs` and used by
//! `pipeline` for legacy/v0 admission.
//! Callers pass `(program_id, instruction_data)` pairs in
//! transaction order, so it can also be verified standalone with
//! `rustc --test`.
//!
//! # Proven canonical facts (legacy/v0)
//!
//! Sources checked 2026-12-16:
//! - Solana developer docs, "Compute Budget":
//!   <https://solana.com/developers/docs/core/fees/compute-budget>
//! - Solana developer docs, "Fees" (prioritization-fee formula):
//!   <https://solana.com/developers/docs/core/fees>
//! - Agave `solana-compute-budget-instruction` 2.3.12 source
//!   (`compute_budget_instruction_details.rs`, via docs.rs), which shows
//!   the runtime's collect-then-sanitize order mirrored here.
//!
//! The Compute Budget program
//! (`ComputeBudget111111111111111111111111111111`) has four current
//! instructions, each a one-byte tag followed by a little-endian integer:
//!
//! | Tag | Variant | Payload |
//! |-----|---------|---------|
//! | 1 | `RequestHeapFrame` | `bytes: u32` |
//! | 2 | `SetComputeUnitLimit` | `units: u32` |
//! | 3 | `SetComputeUnitPrice` | `micro_lamports: u64` |
//! | 4 | `SetLoadedAccountsDataSizeLimit` | `bytes: u32` |
//!
//! Rules mirrored from those sources:
//! - At most one instruction of each variant per transaction; a second
//!   one is a `DuplicateInstruction` error at the duplicate's index,
//!   whether or not its value matches the first.
//! - `RequestHeapFrame` must be in `32 KiB..=256 KiB` and a multiple of
//!   1,024, else invalid instruction data. Default heap is 32 KiB.
//! - `SetComputeUnitLimit` accepts any `u32` (including 0); the
//!   effective limit is clamped to 1,400,000.
//! - `SetComputeUnitPrice` accepts any `u64`; default price is 0.
//! - `SetLoadedAccountsDataSizeLimit` must be non-zero; the effective
//!   limit is clamped to 64 MiB, which is also the default.
//! - With no explicit limit, the default is
//!   3,000 per non-migratable/not-yet-migrated builtin instruction plus
//!   200,000 per non-builtin/migrated builtin instruction,
//!   clamped to 1,400,000. Which programs fall in which bucket is
//!   feature-gated runtime knowledge this module does **not** claim:
//!   the caller supplies the counts (see [`DefaultInstructionCounts`]).
//!   Note the runtime's second pass classifies *every* instruction,
//!   including Compute Budget instructions themselves (builtins), so
//!   caller counts must include them to match canonical defaults.
//! - Prioritization fee (lamports) is
//!   `ceil(compute_unit_price_micro_lamports * compute_unit_limit / 1,000,000)`,
//!   charged on the *requested/effective limit*, not on CUs consumed.
//! - Consumption is distinct from the default allocation above: each
//!   top-level System Program instruction and each Compute Budget
//!   instruction consumes a fixed 150 CUs (the builtin entrypoints'
//!   `DEFAULT_COMPUTE_UNITS`; checked 2026-12-16 against the
//!   `solana-compute-budget-program` source on docs.rs and Solana's
//!   v1 transaction documentation, which states ignored v1 compute-
//!   budget instructions still burn 150 CUs each). So a v1 transfer
//!   with a config limit of exactly 150 commits, and a legacy
//!   limit+price+transfer transaction with a limit of exactly 450
//!   commits — both shapes occur in mainnet slot 482183926, where
//!   the previous local 1,000-per-System-instruction model diverged.
//!   See [`instruction_compute_units`].
//!
//! # Deliberate divergences and gaps
//!
//! - **Stricter parsing:** the runtime deserializes with borsh
//!   `try_from_slice_unchecked`, which tolerates trailing bytes. Like
//!   `wire.rs`, this module requires exact-length instruction data and
//!   rejects trailing bytes. That is a stricter local subset, not a
//!   claim about canonical acceptance.
//! - **Tag 0:** historically `RequestUnitsDeprecated { units: u32,
//!   additional_fee: u32 }`; current docs list only the four variants
//!   above and the runtime's match falls through to invalid instruction
//!   data. This module rejects tag 0 deterministically as
//!   [`ParseError::DeprecatedRequestUnits`] instead of resurrecting it.
//!   The exact feature-gate history is not modelled.
//! - **Priority-fee overflow:** docs prove the formula, not the
//!   overflow behaviour for extreme prices. Per task requirements this
//!   module uses checked arithmetic and returns
//!   [`ComputeBudgetError::PriorityFeeOverflow`] rather than saturating
//!   or wrapping; canonical saturation, if any, is an open gap.
//! - **Accounts:** Compute Budget instructions take no accounts, but
//!   the runtime collection pass does not check account lists, so this
//!   module does not either. Enforcing empty account lists would be a
//!   stricter local choice for the integrator to make explicitly.
//! - **v1 transactions:** Compute Budget instructions do not configure
//!   v1 transactions (limits live in the message config and default to
//!   zero). This module is legacy/v0 only and must not be applied to v1.
//! - The canonical CU schedule, execution meter, CPI/heap/syscall
//!   charges, SIMD-0186 loaded-size counting, and scheduler cost in
//!   the section below are exact arithmetic over caller-
//!   enumerated charges. They are **not yet wired** into the sBPF
//!   interpreter, native processors, or pipeline (other modules).
//!   A comparison against an 822-transaction reference
//!   sample (`fixtures/cu-reference/reference-cu.txt`, provenance in
//!   its header): the fixed-native subset below matched exactly
//!   (49/49), and top-level log consumption reconciled with the
//!   reference total for 753/811 logged transactions, the rest
//!   being failed transactions whose trailing native instructions
//!   never ran (44), heap provisioning (8), and truncated logs (6).
//!   That proves the fixed-native charges and the accounting
//!   identity, **not** sBPF execution parity: no local sBPF run was
//!   compared instruction-by-instruction. Builtin/program
//!   classification and feature-gate state remain caller-supplied.

use std::fmt;

/// Compute Budget program id, base58 form as published in Solana docs.
pub const COMPUTE_BUDGET_PROGRAM_ID_BASE58: &str = "ComputeBudget111111111111111111111111111111";

/// Compute Budget program id, raw bytes (base58 decoding of
/// [`COMPUTE_BUDGET_PROGRAM_ID_BASE58`]).
pub const COMPUTE_BUDGET_PROGRAM_ID: [u8; 32] = [
    3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187,
    197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0,
];

/// Maximum effective compute-unit limit per transaction.
pub const MAX_COMPUTE_UNIT_LIMIT: u32 = 1_400_000;
/// Default CUs allocated per non-builtin (and migrated builtin) instruction.
pub const DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT: u32 = 200_000;
/// Default CUs allocated per (not-yet-migrated) builtin instruction.
pub const MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT: u32 = 3_000;
/// Minimum/default heap frame size in bytes (32 KiB).
pub const MIN_HEAP_FRAME_BYTES: u32 = 32 * 1024;
/// Maximum heap frame size in bytes (256 KiB).
pub const MAX_HEAP_FRAME_BYTES: u32 = 256 * 1024;
/// Heap frame sizes must be a multiple of this many bytes.
pub const HEAP_FRAME_MULTIPLE_BYTES: u32 = 1024;
/// Maximum/default loaded-accounts data size in bytes (64 MiB).
pub const MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES: u32 = 64 * 1024 * 1024;
/// Micro-lamports per lamport; the priority-fee divisor.
pub const MICRO_LAMPORTS_PER_LAMPORT: u64 = 1_000_000;
/// Base fee per signature in lamports (matches `wire::BASE_FEE_PER_SIGNATURE`;
/// duplicated because this module is intentionally self-contained).
pub const BASE_FEE_PER_SIGNATURE: u64 = 5_000;

/// System Program id, raw bytes (duplicated because this module is
/// intentionally self-contained; matches `system_program`).
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0; 32];

/// Compute units consumed by one top-level System Program
/// instruction, regardless of variant. This is consumption, not the
/// 3,000-unit default allocation
/// ([`MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT`]).
pub const SYSTEM_INSTRUCTION_COMPUTE_UNITS: u64 = 150;
/// Compute units consumed by one Compute Budget instruction,
/// including an ignored no-op compute-budget instruction inside a
/// v1 transaction. Consumption, not allocation (see above).
pub const COMPUTE_BUDGET_INSTRUCTION_COMPUTE_UNITS: u64 = 150;

/// Fixed compute-unit consumption of one top-level instruction to a
/// covered builtin program: 150 for System, 150 for Compute Budget,
/// `None` for any other program (whose per-instruction metering is
/// not a fixed value — sBPF execution, CPI, and heap charges are
/// modelled by the schedule/meter below, never approximated
/// by this value). Callers charge this per instruction
/// in execution order and fail the instruction that would push the
/// running total above the effective limit; a total exactly equal
/// to the limit commits.
pub fn instruction_compute_units(program_id: &[u8; 32]) -> Option<u64> {
    if *program_id == SYSTEM_PROGRAM_ID {
        Some(SYSTEM_INSTRUCTION_COMPUTE_UNITS)
    } else if is_compute_budget_program(program_id) {
        Some(COMPUTE_BUDGET_INSTRUCTION_COMPUTE_UNITS)
    } else {
        None
    }
}

/// Ed25519 signature-verification precompile id, raw bytes
/// (duplicated because this module is intentionally self-contained;
/// matches `native_programs::ED25519_PROGRAM_ID`).
pub const ED25519_PRECOMPILE_PROGRAM_ID: [u8; 32] = [
    3, 125, 70, 214, 124, 147, 251, 190, 18, 249, 66, 143, 131, 141, 64, 255, 5, 112, 116, 73, 39,
    244, 138, 100, 252, 202, 112, 68, 128, 0, 0, 0,
];

/// Upgradeable BPF loader (loader v3) id, raw bytes (duplicated
/// because this module is intentionally self-contained; matches
/// `native_programs::BPF_LOADER_UPGRADEABLE_PROGRAM_ID`).
pub const BPF_LOADER_UPGRADEABLE_PROGRAM_ID: [u8; 32] = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
];

/// Fixed compute-unit consumption of one top-level instruction to a
/// native program whose charge is a constant, as proven against the
/// Reference sample (`fixtures/cu-reference/reference-cu.txt`,
/// 822 saved-sample transactions with recorded
/// `meta.computeUnitsConsumed`):
///
/// | Program | CU | Reference evidence |
/// |---------|----|--------------------|
/// | System | 150 | in the 49/49 exact fixed-native subset |
/// | Compute Budget | 150 | in the 49/49 exact fixed-native subset |
/// | BPF loader upgradeable | 2,370 | 23/23 single-instruction txs consumed exactly 2,370 |
/// | Ed25519 precompile | 0 | 11 txs reconcile exactly only with a 0 meter charge (its cost is scheduler-side, see [`SchedulerCostInputs`]) |
///
/// `None` for everything else, deliberately: Memo, SPL Token,
/// Token-2022, and Associated Token Account are sBPF-migrated and
/// their reference consumption varies per instruction (Memo
/// residuals 14,489..198,322; Token 76..120 in this sample), so no
/// fixed value may be claimed for them; Vote, Stake, Address Lookup
/// Table, the other loaders, and the secp256k1/secp256r1 precompiles
/// never occur in the sample, so their documented constants
/// ([`VOTE_INSTRUCTION_COMPUTE_UNITS`] etc.) stay unproven here
/// rather than being promoted on documentation alone.
///
/// This is separate from [`instruction_compute_units`], whose
/// existing admission/replay callers rely on `Some` meaning exactly
/// the 150-CU System/Compute-Budget set; widening that function
/// would silently change their accounting. Callers that need exact
/// modelled consumption for the wider fixed-native set use this
/// function (or [`modelled_fixed_native_tx_cu`]) instead.
pub fn fixed_native_instruction_compute_units(program_id: &[u8; 32]) -> Option<u64> {
    if *program_id == SYSTEM_PROGRAM_ID {
        Some(SYSTEM_INSTRUCTION_COMPUTE_UNITS)
    } else if is_compute_budget_program(program_id) {
        Some(COMPUTE_BUDGET_INSTRUCTION_COMPUTE_UNITS)
    } else if *program_id == BPF_LOADER_UPGRADEABLE_PROGRAM_ID {
        Some(BPF_LOADER_UPGRADEABLE_COMPUTE_UNITS)
    } else if *program_id == ED25519_PRECOMPILE_PROGRAM_ID {
        Some(PRECOMPILE_EXECUTION_COMPUTE_UNITS)
    } else {
        None
    }
}

/// Modelled CU consumed by a transaction whose every top-level
/// instruction is a fixed-native charge
/// ([`fixed_native_instruction_compute_units`]): the exact sum, or
/// `None` when any instruction is not fixed-native (unknown, never
/// estimated). Assumes every instruction ran: a transaction that
/// failed part-way consumed only up to its failure point — in the
/// reference sample, all 44 log-reconciliation shortfalls of
/// 150/300/450 CU were failed transactions whose trailing
/// System/Compute-Budget instructions never executed — so callers
/// must not compare this total against a failed transaction's
/// reference CU without truncating at the failure index.
pub fn modelled_fixed_native_tx_cu<'a>(
    program_ids: impl IntoIterator<Item = &'a [u8; 32]>,
) -> Option<u64> {
    let mut total: u64 = 0;
    for program_id in program_ids {
        total = total.checked_add(fixed_native_instruction_compute_units(program_id)?)?;
    }
    Some(total)
}

/// Instruction tags (one-byte discriminants).
pub mod tag {
    /// Historically `RequestUnitsDeprecated`; rejected by this module.
    pub const REQUEST_UNITS_DEPRECATED: u8 = 0;
    pub const REQUEST_HEAP_FRAME: u8 = 1;
    pub const SET_COMPUTE_UNIT_LIMIT: u8 = 2;
    pub const SET_COMPUTE_UNIT_PRICE: u8 = 3;
    pub const SET_LOADED_ACCOUNTS_DATA_SIZE_LIMIT: u8 = 4;
}

/// Whether `program_id` is the Compute Budget program.
pub fn is_compute_budget_program(program_id: &[u8; 32]) -> bool {
    *program_id == COMPUTE_BUDGET_PROGRAM_ID
}

/// Which Compute Budget variant an instruction is, for duplicate errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InstructionKind {
    RequestHeapFrame,
    SetComputeUnitLimit,
    SetComputeUnitPrice,
    SetLoadedAccountsDataSizeLimit,
}

impl InstructionKind {
    pub fn tag(self) -> u8 {
        match self {
            InstructionKind::RequestHeapFrame => tag::REQUEST_HEAP_FRAME,
            InstructionKind::SetComputeUnitLimit => tag::SET_COMPUTE_UNIT_LIMIT,
            InstructionKind::SetComputeUnitPrice => tag::SET_COMPUTE_UNIT_PRICE,
            InstructionKind::SetLoadedAccountsDataSizeLimit => {
                tag::SET_LOADED_ACCOUNTS_DATA_SIZE_LIMIT
            }
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            InstructionKind::RequestHeapFrame => "RequestHeapFrame",
            InstructionKind::SetComputeUnitLimit => "SetComputeUnitLimit",
            InstructionKind::SetComputeUnitPrice => "SetComputeUnitPrice",
            InstructionKind::SetLoadedAccountsDataSizeLimit => "SetLoadedAccountsDataSizeLimit",
        }
    }
}

impl fmt::Display for InstructionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// One parsed Compute Budget instruction. Values are the raw requested
/// values; clamping/validation happens in [`resolve`], mirroring the
/// runtime's collect-then-sanitize order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComputeBudgetInstruction {
    RequestHeapFrame { bytes: u32 },
    SetComputeUnitLimit { units: u32 },
    SetComputeUnitPrice { micro_lamports: u64 },
    SetLoadedAccountsDataSizeLimit { bytes: u32 },
}

impl ComputeBudgetInstruction {
    pub fn kind(&self) -> InstructionKind {
        match self {
            ComputeBudgetInstruction::RequestHeapFrame { .. } => InstructionKind::RequestHeapFrame,
            ComputeBudgetInstruction::SetComputeUnitLimit { .. } => {
                InstructionKind::SetComputeUnitLimit
            }
            ComputeBudgetInstruction::SetComputeUnitPrice { .. } => {
                InstructionKind::SetComputeUnitPrice
            }
            ComputeBudgetInstruction::SetLoadedAccountsDataSizeLimit { .. } => {
                InstructionKind::SetLoadedAccountsDataSizeLimit
            }
        }
    }

    /// Exact encoded length: 5 bytes for `u32` variants, 9 for price.
    pub fn encoded_len(&self) -> usize {
        match self {
            ComputeBudgetInstruction::SetComputeUnitPrice { .. } => 9,
            _ => 5,
        }
    }

    /// Append the canonical encoding (tag + little-endian payload).
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match *self {
            ComputeBudgetInstruction::RequestHeapFrame { bytes } => {
                out.extend_from_slice(&encode_request_heap_frame(bytes));
            }
            ComputeBudgetInstruction::SetComputeUnitLimit { units } => {
                out.extend_from_slice(&encode_set_compute_unit_limit(units));
            }
            ComputeBudgetInstruction::SetComputeUnitPrice { micro_lamports } => {
                out.extend_from_slice(&encode_set_compute_unit_price(micro_lamports));
            }
            ComputeBudgetInstruction::SetLoadedAccountsDataSizeLimit { bytes } => {
                out.extend_from_slice(&encode_set_loaded_accounts_data_size_limit(bytes));
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }
}

pub fn encode_request_heap_frame(bytes: u32) -> [u8; 5] {
    let mut out = [0u8; 5];
    out[0] = tag::REQUEST_HEAP_FRAME;
    out[1..].copy_from_slice(&bytes.to_le_bytes());
    out
}

pub fn encode_set_compute_unit_limit(units: u32) -> [u8; 5] {
    let mut out = [0u8; 5];
    out[0] = tag::SET_COMPUTE_UNIT_LIMIT;
    out[1..].copy_from_slice(&units.to_le_bytes());
    out
}

pub fn encode_set_compute_unit_price(micro_lamports: u64) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[0] = tag::SET_COMPUTE_UNIT_PRICE;
    out[1..].copy_from_slice(&micro_lamports.to_le_bytes());
    out
}

pub fn encode_set_loaded_accounts_data_size_limit(bytes: u32) -> [u8; 5] {
    let mut out = [0u8; 5];
    out[0] = tag::SET_LOADED_ACCOUNTS_DATA_SIZE_LIMIT;
    out[1..].copy_from_slice(&bytes.to_le_bytes());
    out
}

/// Why one Compute Budget instruction's data did not parse.
/// Deterministic for a given input; check order is: empty, then tag
/// (deprecated/unknown), then exact length (truncated before trailing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    /// Tag 0, the removed `RequestUnitsDeprecated` variant.
    DeprecatedRequestUnits,
    UnknownTag(u8),
    Truncated {
        tag: u8,
        expected: usize,
        actual: usize,
    },
    /// Stricter than the runtime's unchecked borsh (see module docs).
    TrailingBytes {
        tag: u8,
        expected: usize,
        actual: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, "empty compute budget instruction data"),
            ParseError::DeprecatedRequestUnits => {
                write!(
                    f,
                    "deprecated RequestUnitsDeprecated (tag 0) is not accepted"
                )
            }
            ParseError::UnknownTag(tag) => {
                write!(f, "unknown compute budget instruction tag {tag}")
            }
            ParseError::Truncated {
                tag,
                expected,
                actual,
            } => write!(
                f,
                "compute budget instruction tag {tag} truncated: expected {expected} bytes, got {actual}"
            ),
            ParseError::TrailingBytes {
                tag,
                expected,
                actual,
            } => write!(
                f,
                "compute budget instruction tag {tag} has trailing bytes: expected {expected} bytes, got {actual}"
            ),
        }
    }
}

impl std::error::Error for ParseError {}

fn expect_len(data: &[u8], expected: usize) -> Result<(), ParseError> {
    if data.len() < expected {
        Err(ParseError::Truncated {
            tag: data[0],
            expected,
            actual: data.len(),
        })
    } else if data.len() > expected {
        Err(ParseError::TrailingBytes {
            tag: data[0],
            expected,
            actual: data.len(),
        })
    } else {
        Ok(())
    }
}

fn payload_u32(data: &[u8]) -> u32 {
    u32::from_le_bytes(data[1..5].try_into().expect("length checked by expect_len"))
}

/// Parse one Compute Budget instruction's data exactly.
///
/// This validates shape only: an out-of-range heap size or a zero
/// loaded-accounts limit parses fine here and is rejected by
/// [`resolve`], matching the runtime's two-phase processing.
pub fn parse_instruction(data: &[u8]) -> Result<ComputeBudgetInstruction, ParseError> {
    let Some(&tag_byte) = data.first() else {
        return Err(ParseError::Empty);
    };
    match tag_byte {
        tag::REQUEST_UNITS_DEPRECATED => Err(ParseError::DeprecatedRequestUnits),
        tag::REQUEST_HEAP_FRAME => {
            expect_len(data, 5)?;
            Ok(ComputeBudgetInstruction::RequestHeapFrame {
                bytes: payload_u32(data),
            })
        }
        tag::SET_COMPUTE_UNIT_LIMIT => {
            expect_len(data, 5)?;
            Ok(ComputeBudgetInstruction::SetComputeUnitLimit {
                units: payload_u32(data),
            })
        }
        tag::SET_COMPUTE_UNIT_PRICE => {
            expect_len(data, 9)?;
            Ok(ComputeBudgetInstruction::SetComputeUnitPrice {
                micro_lamports: u64::from_le_bytes(
                    data[1..9].try_into().expect("length checked by expect_len"),
                ),
            })
        }
        tag::SET_LOADED_ACCOUNTS_DATA_SIZE_LIMIT => {
            expect_len(data, 5)?;
            Ok(ComputeBudgetInstruction::SetLoadedAccountsDataSizeLimit {
                bytes: payload_u32(data),
            })
        }
        other => Err(ParseError::UnknownTag(other)),
    }
}

/// Why collecting/resolving a transaction's compute budget failed.
/// Indices are instruction positions in the full transaction (including
/// non-Compute-Budget instructions), matching runtime error indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComputeBudgetError {
    /// A Compute Budget instruction did not parse. Canonical mapping:
    /// `InstructionError::InvalidInstructionData` at `index`.
    InvalidInstructionData { index: usize, reason: ParseError },
    /// Second instruction of the same variant. Canonical mapping:
    /// `TransactionError::DuplicateInstruction(index)`. Raised even if
    /// both values are identical; there is no last-one-wins.
    DuplicateInstruction { index: usize, kind: InstructionKind },
    /// Heap size outside `32 KiB..=256 KiB` or not a multiple of 1,024.
    /// Canonical mapping: `InvalidInstructionData` at `index`.
    InvalidHeapFrame { index: usize, bytes: u32 },
    /// Loaded-accounts limit of zero. Canonical mapping:
    /// `TransactionError::InvalidLoadedAccountsDataSizeLimit`.
    InvalidLoadedAccountsDataSizeLimit { index: usize, bytes: u32 },
    /// `ceil(price * limit / 1,000,000)` exceeded `u64::MAX` lamports.
    /// Checked-arithmetic local rule; see module-doc gap note.
    PriorityFeeOverflow {
        micro_lamports_per_cu: u64,
        compute_unit_limit: u32,
    },
    /// Base fee plus priority fee (or base fee alone) exceeded `u64::MAX`.
    TotalFeeOverflow,
    /// A manually constructed [`RequestedComputeBudget`] that
    /// [`collect`] could never produce: present-field count not
    /// equal to the Compute Budget instruction count, two fields
    /// claiming one instruction index, or an index past the
    /// total instruction count. Fail-closed instead of
    /// resolving forged counts that downstream metering could
    /// under-charge from.
    InconsistentRequested { reason: &'static str },
}

impl fmt::Display for ComputeBudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ComputeBudgetError::InvalidInstructionData { index, reason } => {
                write!(
                    f,
                    "invalid compute budget instruction at index {index}: {reason}"
                )
            }
            ComputeBudgetError::DuplicateInstruction { index, kind } => {
                write!(f, "duplicate {kind} instruction at index {index}")
            }
            ComputeBudgetError::InvalidHeapFrame { index, bytes } => write!(
                f,
                "invalid heap frame {bytes} bytes at index {index}: must be {MIN_HEAP_FRAME_BYTES}..={MAX_HEAP_FRAME_BYTES} and a multiple of {HEAP_FRAME_MULTIPLE_BYTES}"
            ),
            ComputeBudgetError::InvalidLoadedAccountsDataSizeLimit { index, bytes } => write!(
                f,
                "invalid loaded accounts data size limit {bytes} at index {index}: must be non-zero"
            ),
            ComputeBudgetError::PriorityFeeOverflow {
                micro_lamports_per_cu,
                compute_unit_limit,
            } => write!(
                f,
                "priority fee overflow: ceil({micro_lamports_per_cu} * {compute_unit_limit} / {MICRO_LAMPORTS_PER_LAMPORT}) exceeds u64::MAX lamports"
            ),
            ComputeBudgetError::TotalFeeOverflow => write!(f, "total fee overflow"),
            ComputeBudgetError::InconsistentRequested { reason } => {
                write!(f, "inconsistent requested compute budget: {reason}")
            }
        }
    }
}

impl std::error::Error for ComputeBudgetError {}

/// Raw requested values collected from a transaction, before
/// validation/clamping. Each field is `(instruction_index, value)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestedComputeBudget {
    pub compute_unit_limit: Option<(usize, u32)>,
    pub compute_unit_price_micro_lamports: Option<(usize, u64)>,
    pub heap_frame_bytes: Option<(usize, u32)>,
    pub loaded_accounts_data_size_limit: Option<(usize, u32)>,
    /// Instructions addressed to the Compute Budget program.
    pub compute_budget_instruction_count: usize,
    /// All other instructions.
    pub non_compute_budget_instruction_count: usize,
}

/// Collect Compute Budget instructions from `(program_id, data)` pairs
/// in transaction order, ignoring other programs.
///
/// Sequential and deterministic: the first failure in instruction order
/// wins. Within one instruction, parsing is checked before duplication
/// (an unparseable duplicate reports invalid data, as in the runtime).
/// Value validation (heap range, non-zero loaded limit) is deferred to
/// [`resolve`], so a duplicate later in the transaction is reported
/// before an invalid heap value earlier in it — again mirroring the
/// runtime's collect-then-sanitize order.
pub fn collect<'a, I>(instructions: I) -> Result<RequestedComputeBudget, ComputeBudgetError>
where
    I: IntoIterator<Item = (&'a [u8; 32], &'a [u8])>,
{
    let mut requested = RequestedComputeBudget::default();
    for (index, (program_id, data)) in instructions.into_iter().enumerate() {
        if !is_compute_budget_program(program_id) {
            requested.non_compute_budget_instruction_count += 1;
            continue;
        }
        requested.compute_budget_instruction_count += 1;
        let instruction = parse_instruction(data)
            .map_err(|reason| ComputeBudgetError::InvalidInstructionData { index, reason })?;
        let duplicate = |kind| ComputeBudgetError::DuplicateInstruction { index, kind };
        match instruction {
            ComputeBudgetInstruction::RequestHeapFrame { bytes } => {
                if requested.heap_frame_bytes.is_some() {
                    return Err(duplicate(InstructionKind::RequestHeapFrame));
                }
                requested.heap_frame_bytes = Some((index, bytes));
            }
            ComputeBudgetInstruction::SetComputeUnitLimit { units } => {
                if requested.compute_unit_limit.is_some() {
                    return Err(duplicate(InstructionKind::SetComputeUnitLimit));
                }
                requested.compute_unit_limit = Some((index, units));
            }
            ComputeBudgetInstruction::SetComputeUnitPrice { micro_lamports } => {
                if requested.compute_unit_price_micro_lamports.is_some() {
                    return Err(duplicate(InstructionKind::SetComputeUnitPrice));
                }
                requested.compute_unit_price_micro_lamports = Some((index, micro_lamports));
            }
            ComputeBudgetInstruction::SetLoadedAccountsDataSizeLimit { bytes } => {
                if requested.loaded_accounts_data_size_limit.is_some() {
                    return Err(duplicate(InstructionKind::SetLoadedAccountsDataSizeLimit));
                }
                requested.loaded_accounts_data_size_limit = Some((index, bytes));
            }
        }
    }
    Ok(requested)
}

/// Caller-supplied instruction classification for the default CU limit.
///
/// This module does not decide which programs are builtin or migrated;
/// that is feature-gated runtime state. Counts must cover every
/// instruction in the transaction, including Compute Budget
/// instructions themselves (builtins), to match canonical defaults.
/// Only consulted when no explicit `SetComputeUnitLimit` is present.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DefaultInstructionCounts {
    /// Builtins that never migrate: 3,000 CUs each.
    pub non_migratable_builtin: u32,
    /// Migrating builtins whose migration feature is inactive: 3,000 each.
    pub not_migrated_builtin: u32,
    /// User-deployed SBF programs: 200,000 CUs each.
    pub non_builtin: u32,
    /// Migrating builtins whose migration feature is active: 200,000 each.
    pub migrated_builtin: u32,
}

impl DefaultInstructionCounts {
    /// Convenience constructor when only the two allocation sizes matter.
    pub fn new(builtin_3000_instructions: u32, default_200k_instructions: u32) -> Self {
        Self {
            non_migratable_builtin: builtin_3000_instructions,
            not_migrated_builtin: 0,
            non_builtin: default_200k_instructions,
            migrated_builtin: 0,
        }
    }

    /// Unclamped default limit. Computed in `u64` with checked
    /// arithmetic; counts are `u32`, so the result cannot overflow
    /// `u64`, and clamping afterwards gives the same effective limit
    /// as the runtime's saturating `u32` arithmetic.
    pub fn unclamped_default_compute_unit_limit(&self) -> u64 {
        let builtin = u64::from(self.non_migratable_builtin) + u64::from(self.not_migrated_builtin);
        let default = u64::from(self.non_builtin) + u64::from(self.migrated_builtin);
        builtin * u64::from(MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT)
            + default * u64::from(DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT)
    }

    /// Default limit clamped to [`MAX_COMPUTE_UNIT_LIMIT`].
    pub fn default_compute_unit_limit(&self) -> u32 {
        self.unclamped_default_compute_unit_limit()
            .min(u64::from(MAX_COMPUTE_UNIT_LIMIT)) as u32
    }
}

/// Effective, validated compute budget for one transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedComputeBudget {
    /// Effective CU limit: explicit value or default, clamped to
    /// [`MAX_COMPUTE_UNIT_LIMIT`]. May be 0 if explicitly requested.
    pub compute_unit_limit: u32,
    /// True when the limit came from `SetComputeUnitLimit`.
    pub compute_unit_limit_explicit: bool,
    /// CU price in micro-lamports; 0 when unset.
    pub compute_unit_price_micro_lamports: u64,
    /// Effective heap frame bytes; [`MIN_HEAP_FRAME_BYTES`] when unset.
    pub heap_frame_bytes: u32,
    /// Effective loaded-accounts data limit, clamped to
    /// [`MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES`], which is also the default.
    pub loaded_accounts_data_size_limit: u32,
    /// The raw requests this was resolved from.
    pub requested: RequestedComputeBudget,
}

impl ResolvedComputeBudget {
    /// Prioritization fee in lamports for the effective limit/price.
    pub fn priority_fee_lamports(&self) -> Result<u64, ComputeBudgetError> {
        priority_fee_lamports(
            self.compute_unit_price_micro_lamports,
            self.compute_unit_limit,
        )
    }

    /// Base fee (`5,000 * signatures`) plus priority fee, checked.
    pub fn total_fee_lamports(&self, num_signatures: u64) -> Result<u64, ComputeBudgetError> {
        total_fee_lamports(
            num_signatures,
            self.compute_unit_price_micro_lamports,
            self.compute_unit_limit,
        )
    }
}

/// Validate and clamp collected requests into effective limits.
///
/// Sanitize order mirrors the runtime: heap frame first, then limit
/// and price, then loaded-accounts limit. `default_counts` is ignored
/// when an explicit limit was requested.
///
/// A manually constructed `requested` that [`collect`]
/// could never produce (present-field count != Compute Budget
/// instruction count, two fields at one index, or an index past
/// the total instruction count) is rejected first as
/// [`ComputeBudgetError::InconsistentRequested`], before value
/// validation. Every successful `collect` satisfies this by
/// construction: each Compute Budget instruction sets exactly one
/// field at its own index.
pub fn resolve(
    requested: RequestedComputeBudget,
    default_counts: DefaultInstructionCounts,
) -> Result<ResolvedComputeBudget, ComputeBudgetError> {
    let present_indices = [
        requested.compute_unit_limit.map(|(index, _)| index),
        requested
            .compute_unit_price_micro_lamports
            .map(|(index, _)| index),
        requested.heap_frame_bytes.map(|(index, _)| index),
        requested
            .loaded_accounts_data_size_limit
            .map(|(index, _)| index),
    ];
    let present_count = present_indices
        .iter()
        .filter(|index| index.is_some())
        .count();
    if present_count != requested.compute_budget_instruction_count {
        return Err(ComputeBudgetError::InconsistentRequested {
            reason: "present field count does not equal compute budget instruction count",
        });
    }
    let total_instructions = requested
        .compute_budget_instruction_count
        .saturating_add(requested.non_compute_budget_instruction_count);
    for (position, index) in present_indices.iter().enumerate() {
        let Some(index) = index else { continue };
        if *index >= total_instructions {
            return Err(ComputeBudgetError::InconsistentRequested {
                reason: "instruction index past total instruction count",
            });
        }
        if present_indices[..position].contains(&Some(*index)) {
            return Err(ComputeBudgetError::InconsistentRequested {
                reason: "two fields claim the same instruction index",
            });
        }
    }

    let heap_frame_bytes = match requested.heap_frame_bytes {
        Some((index, bytes)) => {
            if !(MIN_HEAP_FRAME_BYTES..=MAX_HEAP_FRAME_BYTES).contains(&bytes)
                || bytes % HEAP_FRAME_MULTIPLE_BYTES != 0
            {
                return Err(ComputeBudgetError::InvalidHeapFrame { index, bytes });
            }
            bytes.min(MAX_HEAP_FRAME_BYTES)
        }
        None => MIN_HEAP_FRAME_BYTES,
    };

    let (compute_unit_limit, compute_unit_limit_explicit) = match requested.compute_unit_limit {
        Some((_, units)) => (units.min(MAX_COMPUTE_UNIT_LIMIT), true),
        None => (default_counts.default_compute_unit_limit(), false),
    };

    let compute_unit_price_micro_lamports = requested
        .compute_unit_price_micro_lamports
        .map_or(0, |(_, price)| price);

    let loaded_accounts_data_size_limit = match requested.loaded_accounts_data_size_limit {
        Some((index, bytes)) => {
            if bytes == 0 {
                return Err(ComputeBudgetError::InvalidLoadedAccountsDataSizeLimit {
                    index,
                    bytes,
                });
            }
            bytes.min(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES)
        }
        None => MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
    };

    Ok(ResolvedComputeBudget {
        compute_unit_limit,
        compute_unit_limit_explicit,
        compute_unit_price_micro_lamports,
        heap_frame_bytes,
        loaded_accounts_data_size_limit,
        requested,
    })
}

/// Collect then resolve in one call. See [`collect`] and [`resolve`]
/// for ordering rules.
pub fn collect_and_resolve<'a, I>(
    instructions: I,
    default_counts: DefaultInstructionCounts,
) -> Result<ResolvedComputeBudget, ComputeBudgetError>
where
    I: IntoIterator<Item = (&'a [u8; 32], &'a [u8])>,
{
    resolve(collect(instructions)?, default_counts)
}

/// Prioritization fee: `ceil(price_micro_lamports * cu_limit / 1,000,000)`
/// lamports, with checked arithmetic.
///
/// The product is computed in `u128` (`u64 * u32` cannot overflow it),
/// rounded up, and rejected if it exceeds `u64::MAX` lamports. A zero
/// price or zero limit always yields exactly 0, never a rounded-up 1.
pub fn priority_fee_lamports(
    micro_lamports_per_cu: u64,
    compute_unit_limit: u32,
) -> Result<u64, ComputeBudgetError> {
    let product = u128::from(micro_lamports_per_cu) * u128::from(compute_unit_limit);
    let divisor = u128::from(MICRO_LAMPORTS_PER_LAMPORT);
    // Ceil division; product == 0 stays 0.
    let fee = product.div_ceil(divisor);
    u64::try_from(fee).map_err(|_| ComputeBudgetError::PriorityFeeOverflow {
        micro_lamports_per_cu,
        compute_unit_limit,
    })
}

/// Total transaction fee: `5,000 * num_signatures + priority fee`,
/// fully checked.
pub fn total_fee_lamports(
    num_signatures: u64,
    micro_lamports_per_cu: u64,
    compute_unit_limit: u32,
) -> Result<u64, ComputeBudgetError> {
    let base = BASE_FEE_PER_SIGNATURE
        .checked_mul(num_signatures)
        .ok_or(ComputeBudgetError::TotalFeeOverflow)?;
    let priority = priority_fee_lamports(micro_lamports_per_cu, compute_unit_limit)?;
    base.checked_add(priority)
        .ok_or(ComputeBudgetError::TotalFeeOverflow)
}

// ---------------------------------------------------------------------------
// Per-transaction CU recording (replay accounting)
// ---------------------------------------------------------------------------

/// Where a locally recorded per-transaction CU figure came from.
///
/// Honest labelling rule: a value produced by this crate is
/// **modelled**, never measured. The only *measured* CU in a replay
/// comparison is the reference value a cluster recorded for the
/// transaction (`meta.computeUnitsConsumed`, exported into a bundle
/// as `cu=`); see `cost_per_cu::CuParityReport`, which keeps the two
/// sides labelled separately and never blends them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CuProvenance {
    /// Every top-level instruction is a covered builtin (System or
    /// Compute Budget) charged the fixed 150 CU, so the modelled
    /// total is exact *under that model*. Matched it
    /// against all 26 such transactions in the 822-transaction
    /// reference sample (mainnet slots 482183926 and 482170918,
    /// nine devnet blocks, one fresh devnet block), 26/26 exact;
    /// that is subset evidence, not whole-block parity. The wider
    /// fixed-native set (adding loader-v3 at 2,370 and the ed25519
    /// precompile at 0) is [`modelled_fixed_native_tx_cu`], 49/49.
    ModelledExactBuiltin150,
    /// At least one instruction's program has no consumption model
    /// here (sBPF metering, CPI, other builtins' real costs), so no
    /// local consumed total is claimed — `None`, never an estimate
    /// dressed as a measurement. Carries the first such index.
    NotModelled { first_unmodelled_index: usize },
    /// Every instruction is either exact-150 or charged a caller-
    /// supplied allocation bound (e.g. 200,000 for a covered Memo):
    /// a bound is an admission ceiling, **not** consumption, so no
    /// consumed total is claimed. When the bound exceeds the
    /// transaction's limit the transaction is missed/uncovered even
    /// though it committed on chain — a quantified coverage cause,
    /// never a CU divergence. Carries the first bound index.
    AllocationBoundOnly { first_bound_index: usize },
}

/// Per-instruction CU charge class supplied by the caller, who owns
/// program classification (this module models only System/Compute
/// Budget exactly; see [`instruction_compute_units`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InstructionCuCharge {
    /// Exact modelled consumption (150 for covered builtins).
    Exact(u64),
    /// Allocation bound charged for admission, not consumption.
    AllocationBound(u64),
    /// No consumption model and no bound.
    Unmodelled,
}

impl CuProvenance {
    /// Stable label for logs/reports. `modelled-*` is deliberate:
    /// nothing local may be quoted as measured consumption.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ModelledExactBuiltin150 => "modelled-exact-builtin-150",
            Self::NotModelled { .. } => "not-modelled",
            Self::AllocationBoundOnly { .. } => "allocation-bound-only",
        }
    }
}

/// CU accounting recorded for one replayed transaction: what the
/// local model says was **consumed**, and what was **charged**.
///
/// Consumed vs charged are different quantities on Solana and must
/// not be conflated: consumption is the metered work, while the
/// prioritization fee (and block packing) charges the
/// requested/effective **limit**, not the consumed amount (see the
/// module docs). A transaction can therefore consume 450 CU while
/// being charged on a 200,000 CU limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxCuRecord {
    /// Top-level instructions in the transaction.
    pub instruction_count: usize,
    /// Instructions with an exact local consumption model
    /// ([`instruction_compute_units`] returned `Some`).
    pub covered_instruction_count: usize,
    /// Modelled CU consumed, exact under the 150-CU builtin model.
    /// `Some` only when every instruction is covered; `None` when
    /// any instruction is unmodelled (unknown, not zero).
    pub modelled_consumed_cu: Option<u64>,
    /// CU charged basis: the effective compute-unit limit the
    /// prioritization fee was charged on. Always recorded, even
    /// when consumption is not modelled.
    pub charged_cu_limit: u32,
    /// First instruction index at which cumulative modelled
    /// consumption exceeds `charged_cu_limit`, when that is
    /// decidable (all instructions up to it covered). Execution
    /// under the model fails there; a reference outcome of
    /// "committed" for such a transaction is a model divergence.
    /// `None` means either within limit or not decidable — use
    /// `provenance` to tell which.
    pub exceeds_limit_at: Option<usize>,
    /// Total allocation bound (exact charges plus bounds) when
    /// every instruction is exact or bound-charged and at least one
    /// bound is present. A ceiling, never consumption.
    pub allocation_bound_cu: Option<u64>,
    /// First index where cumulative bound exceeds the charged
    /// limit, when decidable. Committed on chain + this set =
    /// bound-caused miss, quantified by
    /// `allocation_bound_cu - charged_cu_limit`.
    pub bound_exceeds_limit_at: Option<usize>,
    /// Provenance label for `modelled_consumed_cu`.
    pub provenance: CuProvenance,
}

impl TxCuRecord {
    /// Unused headroom `charged_cu_limit - modelled_consumed_cu`
    /// when consumption is modelled and within the limit.
    pub fn unused_cu(&self) -> Option<u64> {
        let consumed = self.modelled_consumed_cu?;
        u64::from(self.charged_cu_limit).checked_sub(consumed)
    }
}

/// Record CU consumed (modelled) and charged (effective limit) for
/// one transaction from its top-level program ids, in execution
/// order. Pure accounting: this does not execute anything and does
/// not claim the transaction committed — the caller pairs the record
/// with the replay outcome.
pub fn record_tx_cu<'a>(
    program_ids: impl IntoIterator<Item = &'a [u8; 32]>,
    effective_compute_unit_limit: u32,
) -> TxCuRecord {
    record_tx_cu_charges(
        program_ids.into_iter().map(|program_id| {
            instruction_compute_units(program_id)
                .map_or(InstructionCuCharge::Unmodelled, InstructionCuCharge::Exact)
        }),
        effective_compute_unit_limit,
    )
}

/// Like [`record_tx_cu`], with caller-supplied per-instruction
/// charge classes, so allocation-bound programs (Memo/ALT/Stake/
/// Token/Vote at 200,000) are recorded as bounds — never as
/// consumed CU — and a bound above the limit is named as the miss
/// cause instead of silently diverging.
pub fn record_tx_cu_charges(
    charges: impl IntoIterator<Item = InstructionCuCharge>,
    effective_compute_unit_limit: u32,
) -> TxCuRecord {
    let mut instruction_count = 0usize;
    let mut covered_instruction_count = 0usize;
    let mut exact_total: u128 = 0;
    let mut bound_total: u128 = 0;
    let mut first_unmodelled_index: Option<usize> = None;
    let mut first_bound_index: Option<usize> = None;
    let mut exceeds_limit_at: Option<usize> = None;
    let mut bound_exceeds_limit_at: Option<usize> = None;
    for (index, charge) in charges.into_iter().enumerate() {
        instruction_count += 1;
        match charge {
            InstructionCuCharge::Exact(units) => {
                covered_instruction_count += 1;
                exact_total += u128::from(units);
                bound_total += u128::from(units);
            }
            InstructionCuCharge::AllocationBound(units) => {
                if first_bound_index.is_none() {
                    first_bound_index = Some(index);
                }
                bound_total += u128::from(units);
            }
            InstructionCuCharge::Unmodelled => {
                if first_unmodelled_index.is_none() {
                    first_unmodelled_index = Some(index);
                }
            }
        }
        // Crossing checks are decidable only while every instruction
        // so far is in the relevant class.
        if first_unmodelled_index.is_none()
            && first_bound_index.is_none()
            && exceeds_limit_at.is_none()
            && exact_total > u128::from(effective_compute_unit_limit)
        {
            exceeds_limit_at = Some(index);
        }
        if first_unmodelled_index.is_none()
            && bound_exceeds_limit_at.is_none()
            && bound_total > u128::from(effective_compute_unit_limit)
        {
            bound_exceeds_limit_at = Some(index);
        }
    }
    let (modelled_consumed_cu, allocation_bound_cu, provenance) =
        match (first_unmodelled_index, first_bound_index) {
            (Some(first), _) => (
                None,
                None,
                CuProvenance::NotModelled {
                    first_unmodelled_index: first,
                },
            ),
            (None, Some(first)) => (
                None,
                u64::try_from(bound_total).ok(),
                CuProvenance::AllocationBoundOnly {
                    first_bound_index: first,
                },
            ),
            (None, None) => (
                // 150 CU per instruction cannot overflow u64 for any
                // transaction that fits in memory; checked anyway.
                u64::try_from(exact_total).ok(),
                None,
                CuProvenance::ModelledExactBuiltin150,
            ),
        };
    if first_bound_index.is_none() {
        bound_exceeds_limit_at = None;
    }
    TxCuRecord {
        instruction_count,
        covered_instruction_count,
        modelled_consumed_cu,
        charged_cu_limit: effective_compute_unit_limit,
        exceeds_limit_at,
        allocation_bound_cu,
        bound_exceeds_limit_at,
        provenance,
    }
}

// ---------------------------------------------------------------------------
// Canonical CU cost schedule + execution meter
// ---------------------------------------------------------------------------
//
// Sources checked 2026-12-25:
// - Agave `program-runtime/src/execution_budget.rs` (master, crawled
//   2026-12-24): `SVMTransactionExecutionCost::default()` field values
//   below, `DEFAULT_INVOCATION_COST = 946`, `DEFAULT_HEAP_COST = 8`.
// - Solana developer docs, "Compute Budget" (crawled 2026-12-24):
//   scheduler cost constants (signature 720, secp256k1 6,690,
//   ed25519 2,280 / strict 2,400, secp256r1 4,800, write lock 300,
//   instruction data 4 bytes/CU), CPI 946 with SIMD-0339 active on
//   mainnet/devnet/testnet (1,000 before), heap 8 CU per 32 KiB page.
// - SIMD-0339: CPI account-info cost `floor(80*i/250)`, instruction
//   account-meta cost `floor(34*m/250)`, base 1,000 -> 946.
// - SIMD-0186: loaded size = sum over unique loaded accounts of
//   (pre-execution data length + 64), plus a flat 8,248 bytes per
//   address lookup table used (table bytes themselves not counted);
//   nonexistent accounts count 0. ProgramData accounts referenced by
//   loader-v3 programs are part of the unique loaded set (caller
//   supplies that set; this module does not resolve programs).
// - Native dispatch charges: System 150, Compute Budget 150,
//   Vote 2,100 (+34,500 per BLS proof-of-possession verification),
//   direct BPF loader 570, deprecated loader 1,140, upgradeable
//   loader 2,370, loader-v4 2,000. Precompile verification consumes
//   **zero** execution-meter CU; its signature count is charged in
//   the scheduler/block cost and the base fee, never the meter.
//
// Honest scope: this schedule and meter are exact arithmetic over
// the charges a caller enumerates. Compared an
// 822-transaction reference sample with recorded
// `computeUnitsConsumed` (`fixtures/cu-reference/`): fixed-native
// charges matched 49/49 and the top-level accounting identity
// (logged sBPF consumption + fixed-native charges + top-level heap
// provisioning) reconciled for every committed, untruncated logged
// transaction (677/677). That does not prove sBPF parity: the sBPF
// interpreter, native processors, and pipeline in other modules
// must still charge through this meter in canonical order and be
// compared run-for-run. Feature-gated branches (SIMD-0339, ed25519
// strict) are explicit caller inputs, never assumed from the wall
// clock.

/// CU per executed sBPF instruction.
pub const SBF_INSTRUCTION_CU: u64 = 1;
/// Native Vote-program instruction dispatch charge.
pub const VOTE_INSTRUCTION_COMPUTE_UNITS: u64 = 2_100;
/// Additional charge per Vote BLS proof-of-possession verification.
pub const VOTE_BLS_POP_VERIFY_COMPUTE_UNITS: u64 = 34_500;
/// Direct BPF-loader management instruction dispatch charge.
pub const BPF_LOADER_COMPUTE_UNITS: u64 = 570;
/// Direct deprecated-BPF-loader management dispatch charge.
pub const BPF_LOADER_DEPRECATED_COMPUTE_UNITS: u64 = 1_140;
/// Upgradeable-BPF-loader management instruction dispatch charge.
pub const BPF_LOADER_UPGRADEABLE_COMPUTE_UNITS: u64 = 2_370;
/// Loader-v4 instruction dispatch charge.
pub const LOADER_V4_COMPUTE_UNITS: u64 = 2_000;
/// Execution-meter charge of a precompile instruction: zero. The
/// signature count is charged via [`SchedulerCost`], not the meter.
pub const PRECOMPILE_EXECUTION_COMPUTE_UNITS: u64 = 0;
/// CPI entry charge before SIMD-0339.
pub const CPI_INVOKE_UNITS_PRE_SIMD_0339: u64 = 1_000;
/// CPI entry charge with SIMD-0339 active.
pub const CPI_INVOKE_UNITS_SIMD_0339: u64 = 946;
/// Heap charge per additional 32 KiB page above the default frame.
pub const HEAP_COST_PER_32KIB_PAGE: u64 = 8;
/// Heap page size for [`heap_provisioning_cost`].
pub const HEAP_PAGE_BYTES: u64 = 32 * 1024;
/// Loaded-accounts scheduler charge per 32 KiB page.
pub const LOADED_ACCOUNTS_COST_PER_32KIB_PAGE: u64 = 8;
/// SIMD-0186 per-loaded-account metadata bytes.
pub const LOADED_ACCOUNT_BASE_BYTES: u64 = 64;
/// SIMD-0186 flat bytes per address lookup table used.
pub const LOADED_ALT_BASE_BYTES: u64 = 8_248;
/// Scheduler cost per transaction signature.
pub const SCHEDULER_SIGNATURE_COST: u64 = 720;
/// Scheduler cost per secp256k1 precompile signature.
pub const SCHEDULER_SECP256K1_VERIFY_COST: u64 = 6_690;
/// Scheduler cost per ed25519 precompile signature (non-strict).
pub const SCHEDULER_ED25519_VERIFY_COST: u64 = 2_280;
/// Scheduler cost per ed25519 precompile signature (strict).
pub const SCHEDULER_ED25519_VERIFY_STRICT_COST: u64 = 2_400;
/// Scheduler cost per secp256r1 precompile signature.
pub const SCHEDULER_SECP256R1_VERIFY_COST: u64 = 4_800;
/// Scheduler cost per requested writable account lock.
pub const SCHEDULER_WRITE_LOCK_COST: u64 = 300;
/// Scheduler instruction-data divisor: 1 CU per 4 bytes, truncating.
pub const SCHEDULER_INSTRUCTION_DATA_BYTES_PER_CU: u64 = 4;

/// Canonical execution-cost schedule: Agave
/// `SVMTransactionExecutionCost::default()` values as checked
/// 2026-12-25, plus the SIMD-0339 CPI entry charge. Field names
/// mirror Agave so a diff against upstream is mechanical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalCuCosts {
    pub log_64_units: u64,
    pub create_program_address_units: u64,
    /// CPI entry charge; 946 (SIMD-0339) or 1,000 (pre-0339).
    pub invoke_units: u64,
    pub sha256_base_cost: u64,
    pub sha256_byte_cost: u64,
    pub log_pubkey_units: u64,
    pub cpi_bytes_per_unit: u64,
    pub sysvar_base_cost: u64,
    pub secp256k1_recover_cost: u64,
    pub syscall_base_cost: u64,
    pub curve25519_edwards_validate_point_cost: u64,
    pub curve25519_edwards_add_cost: u64,
    pub curve25519_edwards_subtract_cost: u64,
    pub curve25519_edwards_multiply_cost: u64,
    pub curve25519_edwards_msm_base_cost: u64,
    pub curve25519_edwards_msm_incremental_cost: u64,
    pub curve25519_ristretto_validate_point_cost: u64,
    pub curve25519_ristretto_add_cost: u64,
    pub curve25519_ristretto_subtract_cost: u64,
    pub curve25519_ristretto_multiply_cost: u64,
    pub curve25519_ristretto_msm_base_cost: u64,
    pub curve25519_ristretto_msm_incremental_cost: u64,
    pub heap_cost: u64,
    pub mem_op_base_cost: u64,
    pub alt_bn128_g1_addition_cost: u64,
    pub alt_bn128_g2_addition_cost: u64,
    pub alt_bn128_g1_multiplication_cost: u64,
    pub alt_bn128_g2_multiplication_cost: u64,
    pub alt_bn128_pairing_one_pair_cost_first: u64,
    pub alt_bn128_pairing_one_pair_cost_other: u64,
    pub big_modular_exponentiation_base_cost: u64,
    pub big_modular_exponentiation_cost_divisor: u64,
    pub poseidon_cost_coefficient_a: u64,
    pub poseidon_cost_coefficient_c: u64,
    pub get_remaining_compute_units_cost: u64,
    pub alt_bn128_g1_compress: u64,
    pub alt_bn128_g1_decompress: u64,
    pub alt_bn128_g2_compress: u64,
    pub alt_bn128_g2_decompress: u64,
    pub bls12_381_g1_add_cost: u64,
    pub bls12_381_g2_add_cost: u64,
    pub bls12_381_g1_subtract_cost: u64,
    pub bls12_381_g2_subtract_cost: u64,
    pub bls12_381_g1_multiply_cost: u64,
    pub bls12_381_g2_multiply_cost: u64,
    pub bls12_381_g1_decompress_cost: u64,
    pub bls12_381_g2_decompress_cost: u64,
    pub bls12_381_g1_validate_cost: u64,
    pub bls12_381_g2_validate_cost: u64,
    pub bls12_381_one_pair_cost: u64,
    pub bls12_381_additional_pair_cost: u64,
    pub secp256r1_add_cost: u64,
    pub secp256r1_subtract_cost: u64,
    pub secp256r1_multiply_cost: u64,
    pub secp256r1_msm_base_cost: u64,
    pub secp256r1_msm_incremental_cost: u64,
    pub secp256r1_validate_cost: u64,
    pub secp256r1_decompress_cost: u64,
}

impl CanonicalCuCosts {
    /// Schedule for the given SIMD-0339 activation state. Only the
    /// CPI entry charge differs; every other value is the checked
    /// Agave default.
    pub fn canonical(simd_0339_active: bool) -> Self {
        Self {
            log_64_units: 100,
            create_program_address_units: 1_500,
            invoke_units: if simd_0339_active {
                CPI_INVOKE_UNITS_SIMD_0339
            } else {
                CPI_INVOKE_UNITS_PRE_SIMD_0339
            },
            sha256_base_cost: 85,
            sha256_byte_cost: 1,
            log_pubkey_units: 100,
            cpi_bytes_per_unit: 250,
            sysvar_base_cost: 100,
            secp256k1_recover_cost: 25_000,
            syscall_base_cost: 100,
            curve25519_edwards_validate_point_cost: 159,
            curve25519_edwards_add_cost: 473,
            curve25519_edwards_subtract_cost: 475,
            curve25519_edwards_multiply_cost: 2_177,
            curve25519_edwards_msm_base_cost: 2_273,
            curve25519_edwards_msm_incremental_cost: 758,
            curve25519_ristretto_validate_point_cost: 169,
            curve25519_ristretto_add_cost: 521,
            curve25519_ristretto_subtract_cost: 519,
            curve25519_ristretto_multiply_cost: 2_208,
            curve25519_ristretto_msm_base_cost: 2_303,
            curve25519_ristretto_msm_incremental_cost: 788,
            heap_cost: HEAP_COST_PER_32KIB_PAGE,
            mem_op_base_cost: 10,
            alt_bn128_g1_addition_cost: 334,
            alt_bn128_g2_addition_cost: 535,
            alt_bn128_g1_multiplication_cost: 3_840,
            alt_bn128_g2_multiplication_cost: 15_670,
            alt_bn128_pairing_one_pair_cost_first: 36_364,
            alt_bn128_pairing_one_pair_cost_other: 12_121,
            big_modular_exponentiation_base_cost: 50,
            big_modular_exponentiation_cost_divisor: 4,
            poseidon_cost_coefficient_a: 61,
            poseidon_cost_coefficient_c: 542,
            get_remaining_compute_units_cost: 100,
            alt_bn128_g1_compress: 30,
            alt_bn128_g1_decompress: 398,
            alt_bn128_g2_compress: 86,
            alt_bn128_g2_decompress: 13_610,
            bls12_381_g1_add_cost: 128,
            bls12_381_g2_add_cost: 203,
            bls12_381_g1_subtract_cost: 129,
            bls12_381_g2_subtract_cost: 204,
            bls12_381_g1_multiply_cost: 4_627,
            bls12_381_g2_multiply_cost: 8_255,
            bls12_381_g1_decompress_cost: 2_100,
            bls12_381_g2_decompress_cost: 3_050,
            bls12_381_g1_validate_cost: 1_565,
            bls12_381_g2_validate_cost: 1_968,
            bls12_381_one_pair_cost: 25_445,
            bls12_381_additional_pair_cost: 13_023,
            secp256r1_add_cost: 520,
            secp256r1_subtract_cost: 520,
            secp256r1_multiply_cost: 9_000,
            secp256r1_msm_base_cost: 9_000,
            secp256r1_msm_incremental_cost: 3_800,
            secp256r1_validate_cost: 20,
            secp256r1_decompress_cost: 610,
        }
    }

    /// `sol_log_` of `len` bytes: `max(syscall_base, len)`.
    pub fn log_cost(&self, len: u64) -> u64 {
        self.syscall_base_cost.max(len)
    }

    /// `sol_log_data` staged charges in canonical order:
    /// base, `base * slices`, then total slice bytes. Charged in
    /// stages, so a failure mid-way keeps earlier stages consumed.
    pub fn log_data_stages(&self, slice_lens: &[u64]) -> [u64; 3] {
        [
            self.syscall_base_cost,
            self.syscall_base_cost
                .saturating_mul(slice_lens.len() as u64),
            slice_lens.iter().fold(0u64, |a, l| a.saturating_add(*l)),
        ]
    }

    /// Memory copy/move/set/compare of `len` bytes:
    /// `max(mem_op_base, floor(len / cpi_bytes_per_unit))`.
    pub fn mem_op_cost(&self, len: u64) -> u64 {
        self.mem_op_base_cost
            .max(len / self.cpi_bytes_per_unit.max(1))
    }

    /// Generic hash (SHA-256/Keccak-256/SHA-512 schedule) staged
    /// charges: base once, then per slice `max(10, floor(len/2))`.
    /// A slice count above 20,000 is rejected by the runtime
    /// *without* charge; that check is the caller's, before staging.
    pub fn hash_stages(&self, slice_lens: &[u64]) -> Vec<u64> {
        let mut stages = Vec::with_capacity(slice_lens.len() + 1);
        stages.push(self.sha256_base_cost);
        stages.extend(
            slice_lens
                .iter()
                .map(|len| self.mem_op_base_cost.max(len / 2)),
        );
        stages
    }

    /// Total generic-hash charge (sum of [`Self::hash_stages`]).
    pub fn hash_cost(&self, slice_lens: &[u64]) -> u64 {
        self.hash_stages(slice_lens)
            .iter()
            .fold(0u64, |a, c| a.saturating_add(*c))
    }

    /// Try-find program address: bumps tried 255 down to 1, each
    /// attempt 1,500. `Some(bump)` costs `1500 * (256 - bump)`;
    /// no successful bump costs `1500 * 256` (the failed bump-1
    /// attempt is charged before giving up).
    pub fn try_find_program_address_cost(&self, found_bump: Option<u8>) -> u64 {
        let attempts = match found_bump {
            Some(bump) => 256u64 - u64::from(bump),
            None => 256,
        };
        self.create_program_address_units.saturating_mul(attempts)
    }

    /// Set return data of `len` bytes: `100 + floor(len/250)`,
    /// charged before the 1,024-byte length rejection.
    pub fn set_return_data_cost(&self, len: u64) -> u64 {
        self.syscall_base_cost
            .saturating_add(len / self.cpi_bytes_per_unit.max(1))
    }

    /// Get return data copying `copied_len` bytes plus producer
    /// key: `100 + floor((len+32)/250)`; just 100 when len is 0.
    pub fn get_return_data_cost(&self, copied_len: u64) -> u64 {
        if copied_len == 0 {
            self.syscall_base_cost
        } else {
            self.syscall_base_cost
                .saturating_add(copied_len.saturating_add(32) / self.cpi_bytes_per_unit.max(1))
        }
    }

    /// Generic sysvar copy of `len` bytes:
    /// `100 + floor(32/250) + max(10, floor(len/250))`.
    pub fn generic_sysvar_cost(&self, len: u64) -> u64 {
        self.sysvar_base_cost
            .saturating_add(32 / self.cpi_bytes_per_unit.max(1))
            .saturating_add(self.mem_op_cost(len))
    }

    /// Poseidon hash of `n` inputs: `61*n^2 + 542`, checked.
    pub fn poseidon_cost(&self, inputs: u64) -> Option<u64> {
        self.poseidon_cost_coefficient_a
            .checked_mul(inputs.checked_pow(2)?)?
            .checked_add(self.poseidon_cost_coefficient_c)
    }

    /// Curve25519 MSM of length `n`: `base + max(n-1,0)*increment`;
    /// even an empty MSM pays the base.
    pub fn curve25519_msm_cost(&self, ristretto: bool, len: u64) -> u64 {
        let (base, increment) = if ristretto {
            (
                self.curve25519_ristretto_msm_base_cost,
                self.curve25519_ristretto_msm_incremental_cost,
            )
        } else {
            (
                self.curve25519_edwards_msm_base_cost,
                self.curve25519_edwards_msm_incremental_cost,
            )
        };
        base.saturating_add(len.saturating_sub(1).saturating_mul(increment))
    }

    /// BN254 pairing over `input_len` bytes:
    /// `36364 + 12121*max(n-1,0) + 85 + input_len + 32` with
    /// `n = floor(input_len/192)`, charged even for a malformed
    /// non-multiple length before failure.
    pub fn alt_bn128_pairing_cost(&self, input_len: u64) -> u64 {
        let pairs = input_len / 192;
        self.alt_bn128_pairing_one_pair_cost_first
            .saturating_add(
                pairs
                    .saturating_sub(1)
                    .saturating_mul(self.alt_bn128_pairing_one_pair_cost_other),
            )
            .saturating_add(self.sha256_base_cost)
            .saturating_add(input_len)
            .saturating_add(32)
    }

    /// BN254 compression syscall: syscall base plus the operation
    /// constant (G1 compress/decompress, G2 compress/decompress).
    pub fn alt_bn128_compression_cost(&self, g2: bool, decompress: bool) -> u64 {
        let op = match (g2, decompress) {
            (false, false) => self.alt_bn128_g1_compress,
            (false, true) => self.alt_bn128_g1_decompress,
            (true, false) => self.alt_bn128_g2_compress,
            (true, true) => self.alt_bn128_g2_decompress,
        };
        self.syscall_base_cost.saturating_add(op)
    }

    /// BLS12-381 pairing of `pairs` pairs:
    /// `25445 + 13023*max(pairs-1,0)`.
    pub fn bls12_381_pairing_cost(&self, pairs: u64) -> u64 {
        self.bls12_381_one_pair_cost.saturating_add(
            pairs
                .saturating_sub(1)
                .saturating_mul(self.bls12_381_additional_pair_cost),
        )
    }

    /// Secp256r1 MSM of length `n`: `9000 + max(n-1,0)*3800`;
    /// even an empty MSM pays the base.
    pub fn secp256r1_msm_cost(&self, len: u64) -> u64 {
        self.secp256r1_msm_base_cost.saturating_add(
            len.saturating_sub(1)
                .saturating_mul(self.secp256r1_msm_incremental_cost),
        )
    }

    /// Big modular exponentiation total charge (SIMD-0529):
    /// base 50 plus the operation cost. Operand complexity is
    /// `ceil(max(base_len, modulus_len)/8)^2 + 22`. An exponent of
    /// exactly 1 (little-endian, any encoded length) is priced as
    /// one modular reduction: complexity / 15, rounded up. Other
    /// exponents cost `complexity * (80 * (floor(adjusted_len/64)
    /// + 1) + 12) / 4`, rounded up, where `adjusted_len` is the
    /// exponent's highest set bit index (capped lookback of the
    /// most significant 32 bytes for longer encodings). Checked:
    /// `None` on overflow, never a wrapped small charge.
    pub fn big_mod_exp_cost(
        &self,
        base_len: u64,
        modulus_len: u64,
        exponent_le: &[u8],
    ) -> Option<u64> {
        fn highest_set_bit_index_le(bytes: &[u8]) -> Option<u64> {
            bytes.iter().enumerate().rev().find_map(|(index, byte)| {
                (*byte != 0).then(|| {
                    (index as u64).saturating_mul(8)
                        + u64::from(7u32.saturating_sub(byte.leading_zeros()))
                })
            })
        }
        let input_len = base_len.max(modulus_len);
        let operand_words = u128::from(input_len.div_ceil(8));
        let mult_complexity = operand_words.checked_mul(operand_words)?.checked_add(22)?;
        let is_one = matches!(
            exponent_le.split_first(),
            Some((1, rest)) if rest.iter().all(|byte| *byte == 0)
        );
        let (operation_complexity, divisor) = if is_one {
            (mult_complexity, 15u128)
        } else {
            let adjusted_len = if exponent_le.len() <= 32 {
                highest_set_bit_index_le(exponent_le).unwrap_or(0)
            } else {
                let (trailing, top) = exponent_le.split_at(exponent_le.len() - 32);
                (trailing.len() as u64).saturating_mul(8)
                    + highest_set_bit_index_le(top).unwrap_or(0)
            };
            let exponent_words = adjusted_len.checked_div(64)?.checked_add(1)?;
            let multiplications = 80u64.checked_mul(exponent_words)?.checked_add(12)?;
            (
                mult_complexity.checked_mul(u128::from(multiplications))?,
                u128::from(self.big_modular_exponentiation_cost_divisor),
            )
        };
        if divisor == 0 {
            return None;
        }
        let operation_cost = operation_complexity
            .checked_add(divisor - 1)?
            .checked_div(divisor)?;
        self.big_modular_exponentiation_base_cost
            .checked_add(u64::try_from(operation_cost).ok()?)
    }
}

/// Direct sysvar syscall total charges (base plus copy term):
/// Clock, EpochSchedule, Rent, LastRestartSlot, EpochRewards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectSysvar {
    Clock,
    EpochSchedule,
    Rent,
    LastRestartSlot,
    EpochRewards,
}

impl DirectSysvar {
    pub fn cost(self) -> u64 {
        match self {
            Self::Clock | Self::EpochSchedule => 140,
            Self::Rent => 124,
            Self::LastRestartSlot => 108,
            Self::EpochRewards => 196,
        }
    }
}

/// Heap provisioning charge for one sBPF VM heap of `heap_bytes`:
/// `8 * (ceil(heap_bytes / 32768) - 1)`. The default 32 KiB frame
/// costs 0; 32 KiB+1..=64 KiB costs 8; 256 KiB costs 56. Charged
/// per VM creation (each top-level sBPF instruction and each CPI
/// into an sBPF program), before program code runs.
pub fn heap_provisioning_cost(heap_bytes: u32) -> u64 {
    let pages = u64::from(heap_bytes).div_ceil(HEAP_PAGE_BYTES);
    pages
        .saturating_sub(1)
        .saturating_mul(HEAP_COST_PER_32KIB_PAGE)
}

/// Heap provisioning charged at top level: one
/// [`heap_provisioning_cost`] per top-level sBPF instruction, on
/// top of those instructions' own metered execution.
///
/// Reference evidence (sample): a program's
/// `consumed N of M compute units` log line excludes its own
/// frame's heap provisioning (nested CPI heap is inside the
/// caller's logged consumption), so a committed transaction's
/// reference total exceeds `sum(top-level logged consumption) +
/// fixed-native charges` by exactly this amount. Observed: seven
/// devnet transactions requesting a 128 KiB heap with two top-level
/// sBPF instructions each exceed by 48 = 2 x 24, and one mainnet
/// v1 transaction with `heapSize` 256 KiB and one top-level sBPF
/// instruction exceeds by 56 = 1 x 56. The default 32 KiB frame
/// (including an explicit v1 `heapSize` of 32,768, seen 18 times)
/// adds 0. Callers reconciling or pre-charging a transaction must
/// add this term; omitting it under-charges every enlarged-heap
/// transaction.
pub fn top_level_heap_provisioning_cost(heap_bytes: u32, top_level_sbpf_instructions: u64) -> u64 {
    heap_provisioning_cost(heap_bytes).saturating_mul(top_level_sbpf_instructions)
}

/// One CPI's charges, staged in canonical order. The callee's own
/// execution (native dispatch or sBPF instructions/syscalls/heap)
/// is charged additionally from the same meter and is not in here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpiCharge {
    /// Entry charge, consumed before argument translation.
    pub entry: u64,
    /// `floor(data_len/250) + floor(34*metas/250)` (meta term only
    /// with SIMD-0339).
    pub instruction_translation: u64,
    /// `floor(80*account_infos/250)` (SIMD-0339 only, else 0).
    pub account_info_translation: u64,
    /// `sum(floor(unique_account_data_len/250))` over unique
    /// instruction accounts; duplicates do not repeat the term.
    pub account_data_translation: u64,
}

impl CpiCharge {
    pub fn total(&self) -> u64 {
        self.entry
            .saturating_add(self.instruction_translation)
            .saturating_add(self.account_info_translation)
            .saturating_add(self.account_data_translation)
    }

    /// Stages in charge order for [`ComputeMeter::consume_staged`].
    pub fn stages(&self) -> [u64; 4] {
        [
            self.entry,
            self.instruction_translation,
            self.account_info_translation,
            self.account_data_translation,
        ]
    }
}

/// Compute one CPI charge. `unique_account_data_lens` must already
/// be deduplicated by account (the caller owns account identity);
/// passing a duplicate length twice overcharges by design of the
/// input, it is never silently deduplicated here.
pub fn cpi_charge(
    costs: &CanonicalCuCosts,
    simd_0339_active: bool,
    instruction_data_len: u64,
    account_metas: u64,
    account_infos: u64,
    unique_account_data_lens: &[u64],
) -> CpiCharge {
    let per = costs.cpi_bytes_per_unit.max(1);
    let meta_term = if simd_0339_active {
        34u64.saturating_mul(account_metas) / per
    } else {
        0
    };
    CpiCharge {
        entry: costs.invoke_units,
        instruction_translation: (instruction_data_len / per).saturating_add(meta_term),
        account_info_translation: if simd_0339_active {
            80u64.saturating_mul(account_infos) / per
        } else {
            0
        },
        account_data_translation: unique_account_data_lens
            .iter()
            .fold(0u64, |a, len| a.saturating_add(len / per)),
    }
}

/// Why a meter charge failed. Canonical mapping:
/// `InstructionError::ComputationalBudgetExceeded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputationalBudgetExceeded {
    /// Charge that could not be covered.
    pub requested: u64,
    /// Remaining units immediately before the failing charge.
    pub remaining_before: u64,
    /// Transaction compute-unit limit the meter started from.
    pub limit: u64,
}

impl fmt::Display for ComputationalBudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "computational budget exceeded: charge {} with {} of {} CU remaining",
            self.requested, self.remaining_before, self.limit
        )
    }
}

impl std::error::Error for ComputationalBudgetExceeded {}

/// The transaction execution compute meter.
///
/// Exact exhaustion semantics: a charge exactly equal to the
/// remaining units succeeds and leaves 0. A charge above the
/// remaining units fails with [`ComputationalBudgetExceeded`] and
/// saturates remaining to 0, so recorded consumed equals the limit
/// (matching canonical `consume_checked`: saturating subtract, then
/// error). Earlier staged charges stay consumed; there is no
/// refund on instruction failure. A zero charge always succeeds,
/// including at 0 remaining.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeMeter {
    limit: u64,
    remaining: u64,
}

impl ComputeMeter {
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            remaining: limit,
        }
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Consumed so far: `limit - remaining`. After a failed charge
    /// this is the full limit (saturation), never limit-plus.
    pub fn consumed(&self) -> u64 {
        self.limit - self.remaining
    }

    pub fn consume(&mut self, cost: u64) -> Result<(), ComputationalBudgetExceeded> {
        let exceeded = self.remaining < cost;
        let remaining_before = self.remaining;
        self.remaining = self.remaining.saturating_sub(cost);
        if exceeded {
            Err(ComputationalBudgetExceeded {
                requested: cost,
                remaining_before,
                limit: self.limit,
            })
        } else {
            Ok(())
        }
    }

    /// Consume staged charges in order, stopping at the first
    /// failure. Stages before the failure stay consumed.
    pub fn consume_staged(
        &mut self,
        stages: impl IntoIterator<Item = u64>,
    ) -> Result<(), ComputationalBudgetExceeded> {
        for stage in stages {
            self.consume(stage)?;
        }
        Ok(())
    }
}

/// SIMD-0186 loaded transaction data size in bytes: sum over the
/// unique loaded accounts of `data_len + 64`, plus 8,248 per
/// address lookup table used. `loaded_account_data_lens` is the
/// unique set (including loader-v3 ProgramData accounts) with
/// pre-execution lengths; nonexistent accounts are omitted by the
/// caller (they count 0, not 64). Saturating, never wrapping.
pub fn loaded_accounts_data_size(
    loaded_account_data_lens: &[u64],
    address_lookup_tables_used: u64,
) -> u64 {
    loaded_account_data_lens
        .iter()
        .fold(0u64, |a, len| {
            a.saturating_add(len.saturating_add(LOADED_ACCOUNT_BASE_BYTES))
        })
        .saturating_add(address_lookup_tables_used.saturating_mul(LOADED_ALT_BASE_BYTES))
}

/// True when the loaded size fits the effective limit. Equality
/// fits; one byte over is `MaxLoadedAccountsDataSizeExceeded`
/// (a fees-only/load failure, not a meter charge).
pub fn loaded_accounts_within_limit(loaded_bytes: u64, effective_limit: u32) -> bool {
    loaded_bytes <= u64::from(effective_limit)
}

/// Scheduler/block cost of loaded-accounts data: 8 CU per started
/// 32 KiB page. Pre-execution this is charged on the requested
/// limit (default 64 MiB = 2,048 pages = 16,384 CU); final block
/// accounting uses the actual loaded size. The two inputs give
/// different numbers and must not be conflated, so the caller
/// names which one it passes.
pub fn loaded_accounts_data_size_cost(bytes: u64) -> u64 {
    bytes
        .div_ceil(HEAP_PAGE_BYTES)
        .saturating_mul(LOADED_ACCOUNTS_COST_PER_32KIB_PAGE)
}

/// Scheduler/block cost components. This is **not** execution
/// consumption and not the fee: signature/precompile/write-lock/
/// data/loaded terms never debit the execution meter, and the
/// programs-execution term is the requested limit (pre-execution)
/// or actual consumed (final block accounting), as named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerCost {
    pub signature_cost: u64,
    pub write_lock_cost: u64,
    pub instruction_data_cost: u64,
    pub programs_execution_cost: u64,
    pub loaded_accounts_data_size_cost: u64,
}

impl SchedulerCost {
    pub fn total(&self) -> u64 {
        self.signature_cost
            .saturating_add(self.write_lock_cost)
            .saturating_add(self.instruction_data_cost)
            .saturating_add(self.programs_execution_cost)
            .saturating_add(self.loaded_accounts_data_size_cost)
    }
}

/// Inputs to [`scheduler_cost`]. Counts are declared counts:
/// precompile counts are the first instruction-data byte of each
/// top-level instruction to that precompile (empty data counts 0),
/// summed by the caller who owns program-id classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerCostInputs {
    pub transaction_signatures: u64,
    pub secp256k1_precompile_signatures: u64,
    pub ed25519_precompile_signatures: u64,
    /// Strict ed25519 verification pricing (2,400 vs 2,280).
    pub ed25519_strict: bool,
    pub secp256r1_precompile_signatures: u64,
    /// Message-requested writable accounts, before demotion.
    pub writable_accounts: u64,
    /// Total top-level instruction data bytes.
    pub instruction_data_bytes: u64,
    /// Requested CU limit (estimate) or actual consumed (final).
    pub programs_execution_cu: u64,
    /// Requested loaded limit (estimate) or actual loaded (final).
    pub loaded_accounts_bytes: u64,
}

pub fn scheduler_cost(inputs: &SchedulerCostInputs) -> SchedulerCost {
    let ed25519_per = if inputs.ed25519_strict {
        SCHEDULER_ED25519_VERIFY_STRICT_COST
    } else {
        SCHEDULER_ED25519_VERIFY_COST
    };
    SchedulerCost {
        signature_cost: SCHEDULER_SIGNATURE_COST
            .saturating_mul(inputs.transaction_signatures)
            .saturating_add(
                SCHEDULER_SECP256K1_VERIFY_COST
                    .saturating_mul(inputs.secp256k1_precompile_signatures),
            )
            .saturating_add(ed25519_per.saturating_mul(inputs.ed25519_precompile_signatures))
            .saturating_add(
                SCHEDULER_SECP256R1_VERIFY_COST
                    .saturating_mul(inputs.secp256r1_precompile_signatures),
            ),
        write_lock_cost: SCHEDULER_WRITE_LOCK_COST.saturating_mul(inputs.writable_accounts),
        instruction_data_cost: inputs.instruction_data_bytes
            / SCHEDULER_INSTRUCTION_DATA_BYTES_PER_CU,
        programs_execution_cost: inputs.programs_execution_cu,
        loaded_accounts_data_size_cost: loaded_accounts_data_size_cost(
            inputs.loaded_accounts_bytes,
        ),
    }
}

/// Consumed vs charged for one transaction, kept as three distinct
/// quantities that must never be blended:
///
/// - `consumed_cu`: execution-meter consumption (modelled here,
///   measured only by a reference cluster record).
/// - `charged_cu_limit`: effective limit the prioritization fee
///   was charged on, regardless of consumption.
/// - `scheduler_cost_cu`: block/scheduler cost total, which adds
///   signature/precompile/write-lock/data/loaded terms that are
///   not execution consumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsumedVsCharged {
    pub consumed_cu: u64,
    pub charged_cu_limit: u32,
    pub scheduler_cost_cu: u64,
    /// Priority fee in lamports, on the charged limit.
    pub priority_fee_lamports: u64,
}

impl ConsumedVsCharged {
    /// Build from a finished meter plus scheduler inputs whose
    /// execution/loaded terms the caller already set to estimate
    /// or final values. `consumed_cu` is taken from the meter, so
    /// a budget-exceeded transaction records the full limit.
    pub fn from_meter(
        meter: &ComputeMeter,
        charged_cu_limit: u32,
        compute_unit_price_micro_lamports: u64,
        scheduler: &SchedulerCost,
    ) -> Result<Self, ComputeBudgetError> {
        Ok(Self {
            consumed_cu: meter.consumed(),
            charged_cu_limit,
            scheduler_cost_cu: scheduler.total(),
            priority_fee_lamports: priority_fee_lamports(
                compute_unit_price_micro_lamports,
                charged_cu_limit,
            )?,
        })
    }

    /// Unused charged headroom; `None` if consumption somehow
    /// exceeds the charged limit (a model bug, surfaced not hidden).
    pub fn unused_charged_cu(&self) -> Option<u64> {
        u64::from(self.charged_cu_limit).checked_sub(self.consumed_cu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CB: [u8; 32] = COMPUTE_BUDGET_PROGRAM_ID;
    const OTHER: [u8; 32] = [7; 32];

    fn collect_of(datas: &[Vec<u8>]) -> Result<RequestedComputeBudget, ComputeBudgetError> {
        collect(datas.iter().map(|data| (&CB, data.as_slice())))
    }

    fn resolve_of(
        datas: &[Vec<u8>],
        counts: DefaultInstructionCounts,
    ) -> Result<ResolvedComputeBudget, ComputeBudgetError> {
        collect_and_resolve(datas.iter().map(|data| (&CB, data.as_slice())), counts)
    }

    #[test]
    fn program_id_and_constants() {
        assert_eq!(
            COMPUTE_BUDGET_PROGRAM_ID_BASE58,
            "ComputeBudget111111111111111111111111111111"
        );
        assert_eq!(CB[..4], [3, 6, 70, 111]);
        assert_eq!(CB[29..], [0, 0, 0]);
        assert!(is_compute_budget_program(&CB));
        assert!(!is_compute_budget_program(&OTHER));
        assert!(!is_compute_budget_program(&[0; 32])); // System Program
        assert_eq!(MAX_COMPUTE_UNIT_LIMIT, 1_400_000);
        assert_eq!(DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT, 200_000);
        assert_eq!(MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT, 3_000);
        assert_eq!(MIN_HEAP_FRAME_BYTES, 32_768);
        assert_eq!(MAX_HEAP_FRAME_BYTES, 262_144);
        assert_eq!(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES, 67_108_864);
    }

    #[test]
    fn encode_parse_roundtrip_exact_bytes() {
        // Little-endian payloads, one-byte tags 1..=4.
        assert_eq!(
            encode_request_heap_frame(40 * 1024),
            [1, 0x00, 0xa0, 0x00, 0x00]
        );
        assert_eq!(
            encode_set_compute_unit_limit(200_000),
            [2, 0x40, 0x0d, 0x03, 0x00]
        );
        assert_eq!(
            encode_set_compute_unit_price(1_000),
            [3, 0xe8, 0x03, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            encode_set_loaded_accounts_data_size_limit(1_024),
            [4, 0x00, 0x04, 0x00, 0x00]
        );

        for instruction in [
            ComputeBudgetInstruction::RequestHeapFrame { bytes: 262_144 },
            ComputeBudgetInstruction::SetComputeUnitLimit { units: 0 },
            ComputeBudgetInstruction::SetComputeUnitLimit { units: u32::MAX },
            ComputeBudgetInstruction::SetComputeUnitPrice { micro_lamports: 0 },
            ComputeBudgetInstruction::SetComputeUnitPrice {
                micro_lamports: u64::MAX,
            },
            ComputeBudgetInstruction::SetLoadedAccountsDataSizeLimit { bytes: u32::MAX },
        ] {
            let encoded = instruction.encode();
            assert_eq!(encoded.len(), instruction.encoded_len());
            assert_eq!(encoded[0], instruction.kind().tag());
            assert_eq!(parse_instruction(&encoded), Ok(instruction));
        }
    }

    #[test]
    fn parse_rejects_empty_deprecated_unknown_truncated_trailing() {
        assert_eq!(parse_instruction(&[]), Err(ParseError::Empty));
        // Tag 0 rejected regardless of payload shape.
        assert_eq!(
            parse_instruction(&[0]),
            Err(ParseError::DeprecatedRequestUnits)
        );
        assert_eq!(
            parse_instruction(&[0, 1, 0, 0, 0, 2, 0, 0, 0]),
            Err(ParseError::DeprecatedRequestUnits)
        );
        assert_eq!(
            parse_instruction(&[5, 0, 0, 0, 0]),
            Err(ParseError::UnknownTag(5))
        );
        assert_eq!(parse_instruction(&[255]), Err(ParseError::UnknownTag(255)));
        assert_eq!(
            parse_instruction(&[2, 1, 0, 0]),
            Err(ParseError::Truncated {
                tag: 2,
                expected: 5,
                actual: 4
            })
        );
        assert_eq!(
            parse_instruction(&[3, 1, 0, 0, 0, 0, 0, 0]),
            Err(ParseError::Truncated {
                tag: 3,
                expected: 9,
                actual: 8
            })
        );
        // Stricter than runtime unchecked borsh, by design.
        assert_eq!(
            parse_instruction(&[2, 1, 0, 0, 0, 0]),
            Err(ParseError::TrailingBytes {
                tag: 2,
                expected: 5,
                actual: 6
            })
        );
        assert_eq!(
            parse_instruction(&[3, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(ParseError::TrailingBytes {
                tag: 3,
                expected: 9,
                actual: 10
            })
        );
    }

    #[test]
    fn collect_ignores_other_programs_and_records_indices() {
        let limit = encode_set_compute_unit_limit(123_456).to_vec();
        let price = encode_set_compute_unit_price(777).to_vec();
        let junk = vec![0xde, 0xad];
        let requested = collect([
            (&OTHER, junk.as_slice()),
            (&CB, limit.as_slice()),
            (&OTHER, junk.as_slice()),
            (&CB, price.as_slice()),
        ])
        .unwrap();
        assert_eq!(requested.compute_unit_limit, Some((1, 123_456)));
        assert_eq!(requested.compute_unit_price_micro_lamports, Some((3, 777)));
        assert_eq!(requested.heap_frame_bytes, None);
        assert_eq!(requested.loaded_accounts_data_size_limit, None);
        assert_eq!(requested.compute_budget_instruction_count, 2);
        assert_eq!(requested.non_compute_budget_instruction_count, 2);
    }

    #[test]
    fn duplicate_of_each_kind_rejected_even_when_identical() {
        let cases: [(Vec<u8>, InstructionKind); 4] = [
            (
                encode_request_heap_frame(40 * 1024).to_vec(),
                InstructionKind::RequestHeapFrame,
            ),
            (
                encode_set_compute_unit_limit(200_000).to_vec(),
                InstructionKind::SetComputeUnitLimit,
            ),
            (
                encode_set_compute_unit_price(1_000).to_vec(),
                InstructionKind::SetComputeUnitPrice,
            ),
            (
                encode_set_loaded_accounts_data_size_limit(1_024).to_vec(),
                InstructionKind::SetLoadedAccountsDataSizeLimit,
            ),
        ];
        for (data, kind) in cases {
            // Identical duplicate: still an error, no last-one-wins.
            assert_eq!(
                collect_of(&[data.clone(), data.clone()]),
                Err(ComputeBudgetError::DuplicateInstruction { index: 1, kind })
            );
        }
        // Conflicting duplicate values: same error at duplicate index,
        // counting non-Compute-Budget instructions in the index.
        let first = encode_set_compute_unit_limit(100).to_vec();
        let second = encode_set_compute_unit_limit(200).to_vec();
        let junk = vec![1u8];
        assert_eq!(
            collect([
                (&CB, first.as_slice()),
                (&OTHER, junk.as_slice()),
                (&CB, second.as_slice()),
            ]),
            Err(ComputeBudgetError::DuplicateInstruction {
                index: 2,
                kind: InstructionKind::SetComputeUnitLimit,
            })
        );
        // Distinct kinds together are fine, in any order.
        assert!(
            collect_of(&[
                encode_set_compute_unit_price(5).to_vec(),
                encode_request_heap_frame(32 * 1024).to_vec(),
                encode_set_loaded_accounts_data_size_limit(5).to_vec(),
                encode_set_compute_unit_limit(5).to_vec(),
            ])
            .is_ok()
        );
    }

    #[test]
    fn collect_error_ordering_is_deterministic() {
        // Unparseable duplicate reports invalid data, not duplicate
        // (parse is checked first, as in the runtime).
        let good = encode_set_compute_unit_limit(100).to_vec();
        let bad = vec![2, 1, 0]; // truncated duplicate
        assert_eq!(
            collect_of(&[good.clone(), bad]),
            Err(ComputeBudgetError::InvalidInstructionData {
                index: 1,
                reason: ParseError::Truncated {
                    tag: 2,
                    expected: 5,
                    actual: 3
                },
            })
        );
        // First failure in order wins: duplicate at 1 beats garbage at 2.
        let garbage = vec![99];
        assert_eq!(
            collect_of(&[good.clone(), good, garbage]),
            Err(ComputeBudgetError::DuplicateInstruction {
                index: 1,
                kind: InstructionKind::SetComputeUnitLimit,
            })
        );
        // Value validation is deferred to resolve: an invalid heap at
        // index 0 does not mask a duplicate at index 2 during collect,
        // matching collect-then-sanitize.
        let bad_heap = encode_request_heap_frame(1).to_vec();
        let limit = encode_set_compute_unit_limit(100).to_vec();
        assert_eq!(
            collect_of(&[bad_heap.clone(), limit.clone(), limit.clone()]),
            Err(ComputeBudgetError::DuplicateInstruction {
                index: 2,
                kind: InstructionKind::SetComputeUnitLimit,
            })
        );
        // Without the duplicate, resolve reports the heap error.
        assert_eq!(
            resolve_of(&[bad_heap], DefaultInstructionCounts::default()),
            Err(ComputeBudgetError::InvalidHeapFrame { index: 0, bytes: 1 })
        );
    }

    #[test]
    fn defaults_when_nothing_requested() {
        // One non-builtin + one builtin (e.g. a Compute Budget price
        // instruction itself): 200,000 + 3,000.
        let resolved = resolve(
            RequestedComputeBudget::default(),
            DefaultInstructionCounts::new(1, 1),
        )
        .unwrap();
        assert_eq!(resolved.compute_unit_limit, 203_000);
        assert!(!resolved.compute_unit_limit_explicit);
        assert_eq!(resolved.compute_unit_price_micro_lamports, 0);
        assert_eq!(resolved.heap_frame_bytes, MIN_HEAP_FRAME_BYTES);
        assert_eq!(
            resolved.loaded_accounts_data_size_limit,
            MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES
        );
        assert_eq!(resolved.priority_fee_lamports(), Ok(0));

        // Zero counts resolve to a zero default limit (caller error
        // territory: real transactions always have instructions, and
        // Compute Budget instructions count as builtins).
        let resolved = resolve(
            RequestedComputeBudget::default(),
            DefaultInstructionCounts::default(),
        )
        .unwrap();
        assert_eq!(resolved.compute_unit_limit, 0);
    }

    #[test]
    fn default_formula_buckets_and_clamp() {
        let counts = DefaultInstructionCounts {
            non_migratable_builtin: 2,
            not_migrated_builtin: 1,
            non_builtin: 1,
            migrated_builtin: 1,
        };
        // 3 * 3,000 + 2 * 200,000
        assert_eq!(counts.unclamped_default_compute_unit_limit(), 409_000);
        assert_eq!(counts.default_compute_unit_limit(), 409_000);

        // 10 non-builtin instructions clamp to the 1.4M cap.
        let counts = DefaultInstructionCounts::new(0, 10);
        assert_eq!(counts.unclamped_default_compute_unit_limit(), 2_000_000);
        assert_eq!(counts.default_compute_unit_limit(), MAX_COMPUTE_UNIT_LIMIT);

        // Extreme counts cannot overflow or exceed the cap.
        let counts = DefaultInstructionCounts {
            non_migratable_builtin: u32::MAX,
            not_migrated_builtin: u32::MAX,
            non_builtin: u32::MAX,
            migrated_builtin: u32::MAX,
        };
        assert_eq!(counts.default_compute_unit_limit(), MAX_COMPUTE_UNIT_LIMIT);
    }

    #[test]
    fn explicit_limit_overrides_default_and_clamps() {
        // Explicit small limit wins over a large default.
        let resolved = resolve_of(
            &[encode_set_compute_unit_limit(50_000).to_vec()],
            DefaultInstructionCounts::new(0, 10),
        )
        .unwrap();
        assert_eq!(resolved.compute_unit_limit, 50_000);
        assert!(resolved.compute_unit_limit_explicit);

        // Any u32 accepted; effective value clamped, raw value kept.
        let resolved = resolve_of(
            &[encode_set_compute_unit_limit(u32::MAX).to_vec()],
            DefaultInstructionCounts::default(),
        )
        .unwrap();
        assert_eq!(resolved.compute_unit_limit, MAX_COMPUTE_UNIT_LIMIT);
        assert_eq!(resolved.requested.compute_unit_limit, Some((0, u32::MAX)));

        // Explicit zero is accepted and stays zero.
        let resolved = resolve_of(
            &[
                encode_set_compute_unit_limit(0).to_vec(),
                encode_set_compute_unit_price(u64::MAX).to_vec(),
            ],
            DefaultInstructionCounts::new(1, 1),
        )
        .unwrap();
        assert_eq!(resolved.compute_unit_limit, 0);
        assert_eq!(resolved.priority_fee_lamports(), Ok(0));
    }

    #[test]
    fn heap_frame_validation_boundaries() {
        for ok in [32 * 1024, 33 * 1024, 40 * 1024, 256 * 1024] {
            let resolved = resolve_of(
                &[encode_request_heap_frame(ok).to_vec()],
                DefaultInstructionCounts::default(),
            )
            .unwrap();
            assert_eq!(resolved.heap_frame_bytes, ok);
        }
        for bad in [
            0,
            31 * 1024,
            32 * 1024 - 1,
            32 * 1024 + 1,
            40_000,
            257 * 1024,
            u32::MAX,
        ] {
            assert_eq!(
                resolve_of(
                    &[encode_request_heap_frame(bad).to_vec()],
                    DefaultInstructionCounts::default()
                ),
                Err(ComputeBudgetError::InvalidHeapFrame {
                    index: 0,
                    bytes: bad
                }),
                "heap {bad} must be rejected"
            );
        }
    }

    #[test]
    fn loaded_accounts_limit_validation_and_clamp() {
        assert_eq!(
            resolve_of(
                &[encode_set_loaded_accounts_data_size_limit(0).to_vec()],
                DefaultInstructionCounts::default()
            ),
            Err(ComputeBudgetError::InvalidLoadedAccountsDataSizeLimit { index: 0, bytes: 0 })
        );
        for (requested, effective) in [
            (1, 1),
            (
                MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
                MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
            ),
            (
                MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES + 1,
                MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
            ),
            (u32::MAX, MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES),
        ] {
            let resolved = resolve_of(
                &[encode_set_loaded_accounts_data_size_limit(requested).to_vec()],
                DefaultInstructionCounts::default(),
            )
            .unwrap();
            assert_eq!(resolved.loaded_accounts_data_size_limit, effective);
        }
        // Heap sanitize runs before loaded-accounts sanitize.
        assert_eq!(
            resolve_of(
                &[
                    encode_set_loaded_accounts_data_size_limit(0).to_vec(),
                    encode_request_heap_frame(1).to_vec(),
                ],
                DefaultInstructionCounts::default()
            ),
            Err(ComputeBudgetError::InvalidHeapFrame { index: 1, bytes: 1 })
        );
    }

    #[test]
    fn priority_fee_ceil_formula() {
        // ceil(price * limit / 1,000,000)
        assert_eq!(priority_fee_lamports(0, 1_400_000), Ok(0));
        assert_eq!(priority_fee_lamports(1_000_000, 0), Ok(0));
        assert_eq!(priority_fee_lamports(1, 1), Ok(1)); // rounds up
        assert_eq!(priority_fee_lamports(1, 3_000), Ok(1)); // 0.003 -> 1
        assert_eq!(priority_fee_lamports(1_000_000, 1), Ok(1)); // exact
        assert_eq!(priority_fee_lamports(1_000_001, 1), Ok(2));
        assert_eq!(priority_fee_lamports(250_000, 20_000), Ok(5_000)); // exact
        assert_eq!(priority_fee_lamports(1_000, 200_000), Ok(200));
        assert_eq!(priority_fee_lamports(999, 200_000), Ok(200)); // 199.8 -> 200
        // Price extremes that still fit.
        assert_eq!(
            priority_fee_lamports(u64::MAX, 1),
            Ok(u64::MAX.div_ceil(MICRO_LAMPORTS_PER_LAMPORT))
        );
        assert_eq!(priority_fee_lamports(u64::MAX, 0), Ok(0));
    }

    #[test]
    fn priority_fee_overflow_is_checked_not_wrapped() {
        assert_eq!(
            priority_fee_lamports(u64::MAX, MAX_COMPUTE_UNIT_LIMIT),
            Err(ComputeBudgetError::PriorityFeeOverflow {
                micro_lamports_per_cu: u64::MAX,
                compute_unit_limit: MAX_COMPUTE_UNIT_LIMIT,
            })
        );
        // Boundary: largest price at max limit that still fits, and
        // one micro-lamport more that does not. fee = ceil(p*1.4M/1M)
        // fits iff p*1.4 <= u64::MAX (approximately); verify by the
        // checked function itself around the computed boundary.
        let limit = MAX_COMPUTE_UNIT_LIMIT;
        let boundary = (u128::from(u64::MAX) * 1_000_000 / u128::from(limit)) as u64;
        assert!(priority_fee_lamports(boundary, limit).is_ok());
        assert!(matches!(
            priority_fee_lamports(boundary + 1_000_000, limit),
            Err(ComputeBudgetError::PriorityFeeOverflow { .. })
        ));
    }

    #[test]
    fn total_fee_checked() {
        assert_eq!(total_fee_lamports(1, 0, 200_000), Ok(5_000));
        assert_eq!(total_fee_lamports(2, 1_000, 200_000), Ok(10_200));
        assert_eq!(total_fee_lamports(0, 0, 0), Ok(0));
        assert_eq!(
            total_fee_lamports(u64::MAX, 0, 0),
            Err(ComputeBudgetError::TotalFeeOverflow)
        );
        // Priority overflow propagates before total-fee addition.
        assert!(matches!(
            total_fee_lamports(1, u64::MAX, MAX_COMPUTE_UNIT_LIMIT),
            Err(ComputeBudgetError::PriorityFeeOverflow { .. })
        ));

        let resolved = resolve_of(
            &[
                encode_set_compute_unit_limit(200_000).to_vec(),
                encode_set_compute_unit_price(1_000).to_vec(),
            ],
            DefaultInstructionCounts::default(),
        )
        .unwrap();
        assert_eq!(resolved.priority_fee_lamports(), Ok(200));
        assert_eq!(resolved.total_fee_lamports(1), Ok(5_200));
    }

    #[test]
    fn full_transaction_shape_end_to_end() {
        // Price-only transaction: default limit counts the Compute
        // Budget instruction as a builtin (3,000) plus one non-builtin
        // program instruction (200,000); fee is on the default limit.
        let price = encode_set_compute_unit_price(10_000).to_vec();
        let other = vec![42u8];
        let resolved = collect_and_resolve(
            [(&CB, price.as_slice()), (&OTHER, other.as_slice())],
            DefaultInstructionCounts::new(1, 1),
        )
        .unwrap();
        assert_eq!(resolved.compute_unit_limit, 203_000);
        assert_eq!(resolved.priority_fee_lamports(), Ok(2_030));
        assert_eq!(resolved.total_fee_lamports(1), Ok(7_030));
    }

    #[test]
    fn builtin_consumption_is_150_not_the_3000_allocation() {
        // Consumption (150/instruction) vs default allocation
        // (3,000/builtin instruction): confusing the two is exactly
        // what diverged on mainnet slot 482183926.
        assert_eq!(SYSTEM_INSTRUCTION_COMPUTE_UNITS, 150);
        assert_eq!(COMPUTE_BUDGET_INSTRUCTION_COMPUTE_UNITS, 150);
        assert_eq!(instruction_compute_units(&SYSTEM_PROGRAM_ID), Some(150));
        assert_eq!(instruction_compute_units(&CB), Some(150));
        assert_eq!(instruction_compute_units(&OTHER), None);
        // Real-block shapes: v1 single transfer at limit 150, and
        // legacy limit+price+transfer at limit 450, both exactly fit.
        let legacy_total = instruction_compute_units(&CB).unwrap()
            + instruction_compute_units(&CB).unwrap()
            + instruction_compute_units(&SYSTEM_PROGRAM_ID).unwrap();
        assert_eq!(legacy_total, 450);
        assert!(legacy_total <= 450 && legacy_total > 449);
    }

    #[test]
    fn error_display_is_stable() {
        assert_eq!(
            ComputeBudgetError::DuplicateInstruction {
                index: 2,
                kind: InstructionKind::SetComputeUnitLimit,
            }
            .to_string(),
            "duplicate SetComputeUnitLimit instruction at index 2"
        );
        assert_eq!(
            ParseError::Empty.to_string(),
            "empty compute budget instruction data"
        );
    }
}
