//! SPL Memo program (v2) semantics: the next program shape after
//! System + Compute Budget, chosen from measured block shapes.
//!
//! # Why this program, in simple words
//!
//! Example from the saved census block (`fixtures/census-sample.json`,
//! slot 482170918, 246 transactions): 11 transactions invoke exactly
//! one program besides System/Compute Budget, and that program is
//! Memo — a System transfer plus a memo such as a UUID string. Memo
//! moves no lamports and writes no account data, so its exact
//! semantics fit this core without inventing state: validate the
//! memo, change nothing. The larger shapes in that block (associated
//! token account + SPL Token + a DEX program, and unnamed custom
//! programs) need token-account state, PDA derivation, or unknown
//! program logic, so they stay uncovered rather than approximated.
//!
//! # Exact semantics implemented
//!
//! Program `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` (Memo v2):
//!
//! - instruction data is the memo itself and must be valid UTF-8
//!   (empty data is the empty memo and is valid);
//! - every account passed to the instruction must be a signer of
//!   the transaction (zero accounts is allowed);
//! - on success the program only logs the memo and its signers: no
//!   lamport, owner, or data change to any account.
//!
//! Failure is an execution failure (fee charged, instruction
//! effects rolled back by the caller), matching a landed Memo
//! instruction error — it is not an admission rejection.
//!
//! # Covered subset and compute units (honest bound, must-prove)
//!
//! Memo is a deployed SBF program: its real consumption is not the
//! 150 CU builtin cost (the saved census block's transfer+memo
//! transactions consumed 14,639 CU total) and this core does not
//! meter SBF execution. Admitting every Memo shape would let a
//! transaction with a small explicit CU limit commit locally where
//! the chain execution-failed it, so only a bounded shape is
//! covered ([`memo_covered_shape`]): data at most
//! [`MEMO_COVERED_MAX_DATA_BYTES`] bytes (the documented maximum
//! single-byte memo supportable under the 200,000-CU default
//! non-builtin allocation), valid UTF-8 only when ASCII (invalid
//! UTF-8 is covered because it execution-fails during parsing),
//! and at most [`MEMO_COVERED_MAX_ACCOUNTS`] accounts. Callers must
//! additionally require the effective CU limit, when one is
//! enforced, to cover [`MEMO_COVERED_COMPUTE_UNIT_ALLOCATION`] per
//! Memo instruction plus the exact builtin costs; outside that
//! bound the transaction is outside the subset (admission
//! rejection / uncovered), never approximated. The allocation is a
//! bound charged for limit checking, not a consumption claim:
//! actual Memo consumption remains unmodelled and must-prove
//! against a metering implementation. The older Memo v1
//! program (`Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo`, no signer
//! check) is deliberately not admitted: only the measured v2 shape
//! is implemented, and v1 stays `unsupported-program` rather than
//! being folded into v2 semantics it does not have.

use std::fmt;

/// Memo v2 program id, base58 form as published in Solana docs.
pub const MEMO_PROGRAM_ID_BASE58: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";

/// Memo v2 program id, raw bytes (base58 decoding of
/// [`MEMO_PROGRAM_ID_BASE58`]).
pub const MEMO_PROGRAM_ID: [u8; 32] = [
    5, 74, 83, 90, 153, 41, 33, 6, 77, 36, 232, 113, 96, 218, 56, 124, 124, 53, 181, 221, 188, 146,
    187, 129, 228, 31, 168, 64, 65, 5, 68, 141,
];

/// Maximum Memo data bytes in the covered subset: the documented
/// largest single-byte (ASCII) memo supportable under the default
/// 200,000-CU non-builtin allocation.
pub const MEMO_COVERED_MAX_DATA_BYTES: usize = 566;
/// Maximum accounts on a covered Memo instruction (signer logging
/// costs compute; the measured shapes pass zero or one account).
pub const MEMO_COVERED_MAX_ACCOUNTS: usize = 4;
/// Compute-unit allocation bound charged per covered Memo
/// instruction for limit checking. This is the default non-builtin
/// allocation, not measured consumption.
pub const MEMO_COVERED_COMPUTE_UNIT_ALLOCATION: u64 = 200_000;

/// Why a Memo instruction is outside the covered subset. Outside
/// means admission rejection / uncovered with this reason named —
/// never executed under approximated metering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoShapeError {
    DataTooLong {
        len: usize,
    },
    NonAsciiMemo,
    TooManyAccounts {
        count: usize,
    },
    /// Duplicate account in covered shape.
    DuplicateAccount,
    /// Writable account in covered shape.
    WritableAccount,
    /// ASCII control byte (other than tab/newline/CR) that
    /// would reach logs verbatim.
    ControlCharacter {
        byte: u8,
    },
}

impl fmt::Display for MemoShapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoShapeError::DataTooLong { len } => write!(
                f,
                "memo data of {len} bytes exceeds covered maximum                  {MEMO_COVERED_MAX_DATA_BYTES}"
            ),
            MemoShapeError::NonAsciiMemo => write!(
                f,
                "non-ASCII memo is outside the covered subset                  (compute cost unmodelled)"
            ),
            MemoShapeError::TooManyAccounts { count } => write!(
                f,
                "memo instruction with {count} accounts exceeds covered                  maximum {MEMO_COVERED_MAX_ACCOUNTS}"
            ),
            MemoShapeError::DuplicateAccount => {
                write!(f, "memo covered shape rejects duplicate accounts")
            }
            MemoShapeError::WritableAccount => {
                write!(f, "memo covered shape rejects writable accounts")
            }
            MemoShapeError::ControlCharacter { byte } => write!(
                f,
                "memo data contains ASCII control byte {byte:#04x} outside covered shape"
            ),
        }
    }
}

impl std::error::Error for MemoShapeError {}

/// Covered-shape check (see module docs). Invalid UTF-8 passes:
/// it execution-fails in [`validate_memo_instruction`] exactly as
/// on chain, before any signer logging cost matters.
pub fn memo_covered_shape(data: &[u8], account_count: usize) -> Result<(), MemoShapeError> {
    if data.len() > MEMO_COVERED_MAX_DATA_BYTES {
        return Err(MemoShapeError::DataTooLong { len: data.len() });
    }
    if account_count > MEMO_COVERED_MAX_ACCOUNTS {
        return Err(MemoShapeError::TooManyAccounts {
            count: account_count,
        });
    }
    if std::str::from_utf8(data).is_ok() {
        if !data.is_ascii() {
            return Err(MemoShapeError::NonAsciiMemo);
        }
        if let Some(&byte) = data
            .iter()
            .find(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n' | b'\r'))
        {
            return Err(MemoShapeError::ControlCharacter { byte });
        }
    }
    Ok(())
}

/// Covered shape with account identities: duplicates and
/// writable accounts are outside the measured shape.
pub fn memo_covered_shape_accounts(
    data: &[u8],
    accounts: &[([u8; 32], bool)],
) -> Result<(), MemoShapeError> {
    memo_covered_shape(data, accounts.len())?;
    for (i, (key, writable)) in accounts.iter().enumerate() {
        if *writable {
            return Err(MemoShapeError::WritableAccount);
        }
        if accounts[..i].iter().any(|(k, _)| k == key) {
            return Err(MemoShapeError::DuplicateAccount);
        }
    }
    Ok(())
}

/// Minimum effective CU limit under which a transaction with
/// `memo_count` covered Memo instructions and `other_count` exact-
/// cost (150 CU) instructions cannot diverge on compute: the Memo
/// allocation bound plus exact builtin costs. `None` (no enforced
/// limit, legacy/v0 without compute-budget instructions) needs no
/// check because the canonical default allocation already grants
/// 200,000 per non-builtin instruction.
pub fn memo_minimum_compute_unit_limit(memo_count: usize, other_count: usize) -> u64 {
    memo_minimum_compute_unit_limit_checked(memo_count, other_count).unwrap_or(u64::MAX)
}

/// Checked form; `None` on overflow instead of a silently
/// saturated bound. Prefer this in new callers.
pub fn memo_minimum_compute_unit_limit_checked(
    memo_count: usize,
    other_count: usize,
) -> Option<u64> {
    MEMO_COVERED_COMPUTE_UNIT_ALLOCATION
        .checked_mul(u64::try_from(memo_count).ok()?)?
        .checked_add(150u64.checked_mul(u64::try_from(other_count).ok()?)?)
}

/// True exactly for the Memo v2 program id.
pub fn is_memo_program(program: &[u8; 32]) -> bool {
    *program == MEMO_PROGRAM_ID
}

/// Why a Memo instruction fails at execution. Both variants are
/// landed-instruction errors on chain (fee charged), never
/// admission rejections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoError {
    /// Instruction data is not valid UTF-8; `valid_up_to` is the
    /// byte offset of the first invalid sequence, as the program's
    /// own log reports it.
    InvalidUtf8 { valid_up_to: usize },
    /// The account at this position in the instruction's account
    /// list is not a signer of the transaction.
    MissingRequiredSignature { account_position: usize },
}

impl fmt::Display for MemoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoError::InvalidUtf8 { valid_up_to } => write!(
                f,
                "memo instruction data is not valid UTF-8 (invalid from byte {valid_up_to})"
            ),
            MemoError::MissingRequiredSignature { account_position } => write!(
                f,
                "memo account at position {account_position} is not a signer \
                 (missing required signature for instruction)"
            ),
        }
    }
}

impl std::error::Error for MemoError {}

/// Validate one Memo v2 instruction: UTF-8 data, and every passed
/// account a signer (`account_is_signer` in instruction-account
/// order). On `Ok` the instruction has no state effect; the caller
/// commits nothing for it. Signer checking follows the program's
/// order of observable failure for the common shapes; when both
/// failures apply, UTF-8 is reported first (the program parses the
/// memo before logging signers).
pub fn validate_memo_instruction(data: &[u8], account_is_signer: &[bool]) -> Result<(), MemoError> {
    if let Err(error) = std::str::from_utf8(data) {
        return Err(MemoError::InvalidUtf8 {
            valid_up_to: error.valid_up_to(),
        });
    }
    for (account_position, is_signer) in account_is_signer.iter().enumerate() {
        if !is_signer {
            return Err(MemoError::MissingRequiredSignature { account_position });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Memo v1 + canonical-shape dispatch
// ---------------------------------------------------------------------------
//
// The covered subset above deliberately admits only Memo v2.
// Canonical execution also has Memo v1
// (`Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo`): instruction data
// is the memo, must be valid UTF-8, and there is NO signer check on
// passed accounts (that check, and signer logging, is what v2
// added). Folding v1 into v2 semantics would execution-fail v1
// instructions the chain commits, so v1 gets its own exact
// validator and a version dispatch. Nothing here admits v1 into
// the covered subset by itself: pipeline/replay wiring (outside
// this track's files) still decides admission and CU bounds, so
// saved-sample coverage is unchanged until that wiring lands.

/// Memo v1 program id, base58 form as published in Solana docs.
pub const MEMO_V1_PROGRAM_ID_BASE58: &str = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo";

/// Memo v1 program id, raw bytes (base58 decoding of
/// [`MEMO_V1_PROGRAM_ID_BASE58`], cross-checked against the v2 id
/// decoding with the same decoder).
pub const MEMO_V1_PROGRAM_ID: [u8; 32] = [
    5, 74, 83, 80, 248, 93, 200, 130, 214, 20, 165, 86, 114, 120, 138, 41, 109, 223, 30, 171, 171,
    208, 166, 6, 120, 136, 73, 50, 244, 238, 246, 160,
];

/// Which Memo program an id names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoProgramVersion {
    V1,
    V2,
}

impl MemoProgramVersion {
    pub fn from_program_id(program: &[u8; 32]) -> Option<Self> {
        if *program == MEMO_PROGRAM_ID {
            Some(MemoProgramVersion::V2)
        } else if *program == MEMO_V1_PROGRAM_ID {
            Some(MemoProgramVersion::V1)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            MemoProgramVersion::V1 => "memo-v1",
            MemoProgramVersion::V2 => "memo-v2",
        }
    }

    /// Whether this version requires every passed account to sign.
    pub fn requires_signer_accounts(self) -> bool {
        matches!(self, MemoProgramVersion::V2)
    }
}

/// True exactly for the Memo v1 program id.
pub fn is_memo_v1_program(program: &[u8; 32]) -> bool {
    *program == MEMO_V1_PROGRAM_ID
}

/// True for either Memo program version.
pub fn is_any_memo_program(program: &[u8; 32]) -> bool {
    MemoProgramVersion::from_program_id(program).is_some()
}

/// Validate one Memo v1 instruction: UTF-8 data only. Passed
/// accounts are ignored by the v1 program (no signer check), so
/// this takes no signer flags; callers must not apply the v2
/// signer rule to a v1 instruction.
pub fn validate_memo_v1_instruction(data: &[u8]) -> Result<(), MemoError> {
    if let Err(error) = std::str::from_utf8(data) {
        return Err(MemoError::InvalidUtf8 {
            valid_up_to: error.valid_up_to(),
        });
    }
    Ok(())
}

/// Version dispatch: `None` when `program` is neither Memo
/// version (not a memo instruction at all — never guess), otherwise
/// the exact execution verdict for that version. `account_is_signer`
/// is consulted only for v2.
pub fn validate_memo_program_instruction(
    program: &[u8; 32],
    data: &[u8],
    account_is_signer: &[bool],
) -> Option<Result<(), MemoError>> {
    match MemoProgramVersion::from_program_id(program)? {
        MemoProgramVersion::V1 => Some(validate_memo_v1_instruction(data)),
        MemoProgramVersion::V2 => Some(validate_memo_instruction(data, account_is_signer)),
    }
}

/// Canonical execution shape, as distinct from the covered subset:
/// either Memo version executes (commits or execution-fails) for
/// any data up to the covered length bound and any account list up
/// to the covered account bound — including non-ASCII UTF-8,
/// ASCII control bytes, duplicate accounts, and writable accounts,
/// all of which the covered subset refuses for metering/log-safety
/// reasons, not canonical ones. A pass here is NOT admission into
/// the covered subset; it only separates "canonical shape the
/// covered bound excludes" from "shape no Memo program executes".
/// Invalid UTF-8 passes, as in [`memo_covered_shape`]: it
/// execution-fails exactly in the validators above.
pub fn memo_canonical_shape(
    data: &[u8],
    accounts: &[([u8; 32], bool)],
) -> Result<(), MemoShapeError> {
    if data.len() > MEMO_COVERED_MAX_DATA_BYTES {
        return Err(MemoShapeError::DataTooLong { len: data.len() });
    }
    if accounts.len() > MEMO_COVERED_MAX_ACCOUNTS {
        return Err(MemoShapeError::TooManyAccounts {
            count: accounts.len(),
        });
    }
    Ok(())
}

impl MemoError {
    /// Canonical Solana `ProgramError` name for this execution
    /// failure, for error reporting that must match the chain's
    /// vocabulary rather than this module's.
    pub fn canonical_program_error(&self) -> &'static str {
        match self {
            MemoError::InvalidUtf8 { .. } => "InvalidInstructionData",
            MemoError::MissingRequiredSignature { .. } => "MissingRequiredSignature",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_id_is_the_published_memo_v2_id() {
        // Pin the raw bytes against the base58 spelling by checking
        // the distinctive prefix/suffix bytes and total shape; the
        // integration tests exercise the id end to end.
        assert_eq!(MEMO_PROGRAM_ID.len(), 32);
        assert_eq!(&MEMO_PROGRAM_ID[..4], &[5, 74, 83, 90]);
        assert!(is_memo_program(&MEMO_PROGRAM_ID));
        assert!(!is_memo_program(&[0; 32]));
    }

    #[test]
    fn valid_memos_pass_with_zero_or_signer_accounts() {
        assert_eq!(validate_memo_instruction(b"", &[]), Ok(()));
        assert_eq!(
            validate_memo_instruction(b"8f0603f3-8e37-4509-b139-9b0bb5d48413", &[]),
            Ok(())
        );
        assert_eq!(
            validate_memo_instruction("héllo ✓".as_bytes(), &[true, true]),
            Ok(())
        );
    }

    #[test]
    fn covered_shape_bounds_are_exact() {
        assert_eq!(memo_covered_shape(b"uuid-memo", 0), Ok(()));
        assert_eq!(memo_covered_shape(b"memo", 1), Ok(()));
        assert_eq!(memo_covered_shape(&[b'a'; 566], 4), Ok(()));
        assert_eq!(
            memo_covered_shape(&[b'a'; 567], 0),
            Err(MemoShapeError::DataTooLong { len: 567 })
        );
        assert_eq!(
            memo_covered_shape(b"memo", 5),
            Err(MemoShapeError::TooManyAccounts { count: 5 })
        );
        assert_eq!(
            memo_covered_shape("héllo".as_bytes(), 0),
            Err(MemoShapeError::NonAsciiMemo)
        );
        // Invalid UTF-8 is covered: it execution-fails exactly.
        assert_eq!(memo_covered_shape(b"ok\xff", 0), Ok(()));
        assert_eq!(memo_minimum_compute_unit_limit(1, 1), 200_150);
        assert_eq!(memo_minimum_compute_unit_limit(0, 3), 450);
    }

    #[test]
    fn invalid_utf8_and_non_signer_fail_exactly() {
        assert_eq!(
            validate_memo_instruction(b"ok\xff", &[true]),
            Err(MemoError::InvalidUtf8 { valid_up_to: 2 })
        );
        assert_eq!(
            validate_memo_instruction(b"memo", &[true, false]),
            Err(MemoError::MissingRequiredSignature {
                account_position: 1
            })
        );
        // Both failures: UTF-8 reported first, deterministically.
        assert_eq!(
            validate_memo_instruction(b"\xff", &[false]),
            Err(MemoError::InvalidUtf8 { valid_up_to: 0 })
        );
    }
}
