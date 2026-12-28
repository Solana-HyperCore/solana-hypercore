//! Differential replay of an exported block bundle through Hypercore's
//! covered subset: classify, execute what is covered, compare what the
//! bundle recorded, and count the rest honestly.
//!
//! # In simple words
//!
//! A bundle is one block saved as a file (see `docs/ARCHITECTURE.md` and
//! [`crate::block_bundle`]). This module replays it locally. Example: a
//! block has 200 transactions, 3 use only the System Program, the
//! Compute Budget program, and/or the Memo v2 program, and 197 use
//! other programs. The report says
//! exactly that: 3 covered and executed, 197 uncovered with counted
//! reasons and **not executed**. If the 3 produced the recorded
//! outcomes, the verdict is "compared subset matched" — never "the
//! block matched", and never equivalence with Agave, Firedancer, Solana
//! mainnet, or any other client or chain. Nothing here establishes
//! mainnet equivalence, on any block, under any pre-state.
//!
//! # The covered subset (this module)
//!
//! A transaction is covered exactly when all of these hold:
//!
//! - legacy, v0, or v1 wire format, structurally valid under
//!   `shc_core::wire::sanitize_transaction` (legacy/v0) or
//!   `shc_core::wire_v1::sanitize_v1_transaction` (v1, inline
//!   addresses, no lookup tables);
//! - for v0, every referenced address lookup table resolves
//!   (`shc_core::wire::resolve_accounts`) from bundle-declared
//!   contents, caller-supplied fetched contents
//!   ([`ReplayOptions::alt_contents`], the `devnet_accounts`
//!   fetch shape, exact-filtered by deactivation / last-extended
//!   slot), or ALT-owned accounts in the supplied pre-state
//!   (parsed as real table accounts, usable slice only).
//!   Conflicting sources make the table invalid and referencing
//!   transactions uncovered; contents are never invented;
//! - every instruction invokes the System Program with data decodable
//!   by `shc_core::system_program::SystemInstruction::decode`
//!   (CreateAccount, Assign, Transfer, AdvanceNonceAccount,
//!   WithdrawNonceAccount, InitializeNonceAccount,
//!   AuthorizeNonceAccount, Allocate — seed/upgrade discriminants are
//!   uncovered), the Compute Budget program, or the Memo v2 program
//!   in its covered shape (`shc_core::memo_program`: ASCII or
//!   invalid-UTF-8 data at most 566 bytes, at most 4 accounts, and
//!   an enforced CU limit covering the 200,000 allocation bound per
//!   Memo instruction; invalid memo data/signers are covered and
//!   execution-fail with the fee, as on chain). Memo v1 and Memo
//!   shapes outside that bound are uncovered
//!   (`unsupported-memo-shape` / `unsupported-program`), never
//!   approximated under unmodelled SBF metering;
//! - or one of the native shapes whose execution semantics are
//!   modelled here (classification via
//!   `shc_core::native_programs`): the Ed25519 precompile with no
//!   accounts, at least one entry, and every entry strict-verified
//!   (`verify_ed25519_instruction`, cross-instruction references
//!   resolved against the whole transaction; a strict-subset
//!   failure is **uncovered**, not an execution failure, because
//!   strict rejection does not prove canonical rejection), or the
//!   upgradeable BPF loader `Write` instruction with exactly
//!   `[buffer, authority]` accounts (buffer owner/state/authority/
//!   signer/writable/bounds checks and the byte copy are executed
//!   against the replay state; see [`apply_loader_write`]).
//!   Every other native/precompile shape — Secp256k1 (no
//!   verification primitive in this crate; shape classification
//!   only), Config, loader instructions other than
//!   `Write`, unknown discriminants, and malformed native shapes
//!   — is uncovered. The Address Lookup Table program is covered
//!   in its strict shape (all five instructions, exact account
//!   lists, `shc_core::alt_program` state transitions at the
//!   bundle slot; create/close additionally need
//!   [`ReplayOptions::slot_hashes`], without which they are
//!   uncovered, and freeze needs no slot). A covered v0
//!   transaction referencing a table closed earlier in the block
//!   is rejected at execution with no fee (lookup-load failure).
//!   Synthetic state invents no table accounts: ALT instructions
//!   against absent tables execution-fail there. The Stake
//!   program is covered in its exact subset
//!   (`shc_core::stake_program`: initialize / initialize-checked,
//!   staker-authority rotation in every authorize form,
//!   get-minimum-delegation; exact data + positional account
//!   shape, transition executed against the replay state,
//!   get-minimum-delegation return data not modelled).
//!   Delegation, withdraw, split/merge/move, deactivate,
//!   set-lockup, and withdrawer rotation need epoch /
//!   stake-history / vote state this module does not carry and
//!   stay uncovered. Synthetic state invents no stake accounts:
//!   a standalone initialize against an absent account
//!   execution-fails there (create+initialize in one transaction
//!   executes against the invented payer funding). The classic
//!   SPL Token program is covered in its exact executable
//!   subset (`shc_core::token_program`: transfer/approve/
//!   revoke/mint/burn/close/freeze/thaw/sync-native,
//!   initialize mint/account/multisig (all forms),
//!   set-authority, and checked forms, exact data +
//!   positional account shape including the multisig
//!   trailing-signer form, transition executed against the
//!   replay state). Return-data variants, Token-2022, and the
//!   Associated Token Account
//!   program stay uncovered (`unsupported-token-shape` /
//!   `unsupported-program`). Synthetic state invents no token,
//!   mint, or multisig accounts: a covered Token instruction
//!   against absent state execution-fails there, never matched
//!   on invented balances. The Vote program is covered in its
//!   exact subset (`shc_core::vote_program`:
//!   withdrawer-authority rotation in every authorize form,
//!   withdraw, update-validator-identity, update-commission
//!   against V1_14_11/V3 vote account state; exact data +
//!   positional account shape, transition executed against the
//!   replay state). Voting/tower-sync, voter rotation,
//!   initialization, and V4 commission-collector/bps/
//!   delegator-rewards need slot hashes / clock epoch / BLS /
//!   feature state this module does not carry and stay
//!   uncovered. Synthetic state invents no vote accounts: a
//!   covered Vote instruction against absent state
//!   execution-fails there, never matched on an invented
//!   authority or balance.
//!   (`unsupported-native-shape`) with the classified shape named,
//!   never executed on classification alone. Covered Memo,
//!   Ed25519, loader-`Write`, ALT, Stake, SPL Token, and Vote
//!   instructions are each charged a
//!   200,000-CU allocation bound (not a consumption claim): an
//!   enforced CU limit below the bound plus exact 150-CU costs is
//!   uncovered, and a legacy/v0 priority price with no explicit
//!   CU limit in a transaction containing a covered native
//!   instruction is uncovered because the fee would depend on the
//!   unmodelled canonical default-limit classification of that
//!   instruction. Legacy/v0 compute-
//!   budget instructions must collect and resolve cleanly
//!   (`shc_core::compute_budget::collect_and_resolve`); in v1 they
//!   are ignored no-ops exactly as in `shc_core::pipeline`, with fee
//!   and limits taken from the v1 message config instead, and config
//!   values above the pipeline's local maxima are uncovered
//!   (`invalid-transaction-config`).
//!
//! This is the subset `shc_core::pipeline` executes today
//! (legacy/v0/v1, System + Compute Budget + covered Memo v2 +
//! covered ALT + covered Stake + covered SPL Token + covered
//! Vote) plus the
//! covered Ed25519 /
//! loader-`Write` shapes above, which the pipeline does not
//! execute. It is **wider** than
//! [`crate::block_bundle::classify_block`] (System transfers only),
//! so coverage counts here differ from `classify_block` counts on
//! the same bundle; the report carries both numbers, labelled, so
//! neither is mistaken for the other. Versions above v1 remain
//! uncovered (`unsupported-version`), and a v1 transaction invoking
//! another program is uncovered for that program — every applicable
//! reason is collected, so version never masks the real gap.
//!
//! # Execution model (local, sequential, stated plainly)
//!
//! Covered transactions execute in block order against one account map
//! (`shc_core::system_program::AccountMap`). Uncovered transactions are
//! skipped: their state effects are **absent**, so a covered
//! transaction after an uncovered one executes against incomplete
//! state. The report counts those (`covered_after_uncovered`) instead
//! of hiding the gap. Per covered transaction, in order:
//!
//! 1. Duplicate check: a repeated transaction id (first signature +
//!    message, as in the pipeline) fails execution with no fee.
//! 2. Signature verification for every signer
//!    (`shc_core::auth::verify_signature`); failure is `rejected`,
//!    no fee, no state change.
//! 3. Fee: `5_000 * signatures + priority fee`. Legacy/v0 priority
//!    fee is `ceil(price * cu_limit / 1_000_000)` from the resolved
//!    compute budget; when no explicit CU limit is requested, the
//!    default-limit instruction counts assume System/Compute-Budget
//!    instructions are 3,000-CU builtins and Memo / covered native
//!    instructions are 200,000-CU non-builtins for default-limit
//!    purposes (whether the System Program counts as
//!    migrated
//!    on a given cluster is feature-gated runtime knowledge this
//!    module does not claim). A priority fee priced against a
//!    default limit can therefore diverge from the source chain, and
//!    the comparison below is what would catch it. V1 priority fee
//!    is the total lamport amount in the message config.
//! 4. The fee payer must exist in the replay state and hold the fee;
//!    otherwise `execution-failed`, no fee charged (the pipeline's
//!    pre-check status; under a partial/synthetic pre-state this is
//!    a statement about that state, not the source chain).
//! 5. The fee is debited and instructions apply atomically
//!    (`system_program::apply` on a clone; Memo validates and
//!    changes no state; Ed25519 re-verifies every entry and
//!    changes no state; loader `Write` checks and copies bytes
//!    into the buffer account; ALT, Stake, Token, and Vote apply
//!    their exact covered transitions), each charged in
//!    execution order —
//!    fixed 150 CUs for System and Compute Budget alike, v1
//!    compute-budget no-ops included
//!    (`shc_core::compute_budget::instruction_compute_units`), and
//!    the 200,000-CU allocation bound (not a consumption claim) for
//!    covered Memo / Ed25519 / loader `Write` / ALT / Stake /
//!    Token / Vote —
//!    against the effective limit where the pipeline enforces one
//!    (legacy/v0 with compute-budget instructions, and always for
//!    v1, where an absent config limit means 0; legacy/v0 without
//!    compute-budget instructions need no enforcement because the
//!    3,000-CU default allocation per builtin instruction always
//!    covers the 150 consumed). A total exactly equal to the limit
//!    commits. The loaded-accounts limit is enforced as in the
//!    pipeline. A limit or instruction failure rolls back the
//!    instruction effects, keeps the fee debit, and reports
//!    `execution-failed` — mirroring the pipeline's fee behaviour.
//!
//! Not modelled, so each is a possible divergence source rather than a
//! silent approximation: blockhash age / durable-nonce transaction
//! lifetime, rent-exemption post-checks beyond what
//! `system_program` enforces inside instructions, reported CU
//! consumption outside the exact case below, sysvar contents beyond the
//! caller-supplied [`SystemContext`], loaded-accounts/heap enforcement
//! during execution, and fee distribution. Rent parameters come from
//! the caller's [`SystemContext`] (classic defaults unless supplied);
//! the live cluster values are not claimed.
//!
//! # Pre-state and expected balances
//!
//! Bundle format v1 carries no pre-block state and no expected
//! balances (see `docs/ARCHITECTURE.md`); it carries expected status,
//! fee, and CU per transaction. Callers who have a real pre-state (for
//! example from an exporter sidecar) pass it in
//! [`ReplayOptions::pre_state`] with a label saying where it came from,
//! and expected final balances in
//! [`ReplayOptions::expected_final_balances`]. With no pre-state, this
//! module seeds a **synthetic, labelled** state instead: every covered
//! transaction's fee payer and System-transfer source is funded with
//! [`SYNTHETIC_ACCOUNT_LAMPORTS`] if absent, and every covered
//! loader-`Write` buffer absent from that state is invented as a
//! loader-owned `Buffer` account whose metadata authority is the
//! instruction's authority account, sized exactly to the largest
//! write end in the bundle (capped, see `synthetic_state`) and
//! funded at the caller-context rent-exempt minimum. That buffer
//! invention is part of the synthetic label: it assumes the buffer
//! existence/authority/size a real pre-state would have to prove,
//! exactly as synthetic funding assumes balances. With a
//! caller-supplied pre-state nothing is invented: an absent,
//! wrong-owner, wrong-authority, or too-small buffer
//! execution-fails. Synthetic-state outcomes
//! prove only that the covered subset executes under that invented
//! state; a status/fee match under synthetic state is reported with
//! the synthetic label attached, never as source-chain evidence.
//!
//! # Comparison and verdicts
//!
//! Only covered transactions with a recorded expectation are compared
//! (status always, fee when recorded, and CU in the exact case: a
//! *committed* transaction whose instructions are all System /
//! Compute Budget is modelled at exactly 150 CU per instruction
//! (`exact-builtin-150`), so a recorded `cu=` compares and can
//! diverge. Every other shape — covered Memo / Ed25519 / loader
//! `Write` / ALT / Stake / Token / Vote (allocation bound, not
//! consumption),
//! any execution
//! failure (failure-point consumption unmodelled), rejection, or
//! duplicate — reports actual CU `None` with a named
//! [`CuNotModelledReason`], and a recorded `cu=` is then
//! not-compared, never matched. Per-transaction recording is
//! [`CuComparison`]; report counters partition recorded CU into
//! compared/matched/diverged/not-compared. Covered
//! without an expectation, and every uncovered transaction, are
//! not-compared: a reported outcome, never a pass. A compared
//! transaction with any differing field is diverged, with one message
//! per differing field. Expected final balances are compared against
//! the final replay state (absent account = `None`, distinct from a
//! present zero balance) and reported separately. With any uncovered
//! transaction, an over-cap pre-state refusal, or a synthetic
//! pre-state they are not-comparable — never matched, never
//! diverged — because a difference there is expected rather than
//! surprising, and an equality under invented funding proves nothing. The overall verdict has no
//! "block matched" variant; see [`BlockReplayVerdict`].
//!
//! Root parity: the report always computes the Hypercore-definition
//! state root (`shc_core::state::State::state_root`) of the final
//! replay account map, labelled by `state_source`. A bundle-pinned
//! `expected_root` compares only when every transaction is covered
//! and the pre-state is not synthetic; otherwise it is reported
//! not-comparable with the exact reason (uncovered count or
//! synthetic state), never matched and never silently ignored. A
//! comparable root mismatch is a structured divergence and forces
//! [`BlockReplayVerdict::DivergencesFound`]. This root is
//! Hypercore's commitment definition, not a Solana/Agave bank hash.
//!
//! Rendering is deterministic and std-only: [`fmt::Display`] for
//! humans, [`BlockReplayReport::to_json`] for machines, both with the
//! coverage counts, per-transaction entries in block order, and the
//! non-equivalence statement.
//!
//! No fetching, no network, no mainnet anything. The report also
//! breaks coverage down by wire version and counts, per unsupported
//! program id, how many uncovered transactions invoke it, so the
//! next coverage gap is named with numbers instead of guessed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use shc_core::alt_program::{
    ALT_COVERED_COMPUTE_UNIT_ALLOCATION, ALT_PROGRAM_ID, AltContext, apply_alt_instruction,
    usable_contents_from_account,
};
use shc_core::auth::verify_signature;
use shc_core::compute_budget::{
    self, DefaultInstructionCounts, is_compute_budget_program, parse_instruction,
};
use shc_core::hash::hash_domain;
use shc_core::memo_program::{
    MEMO_COVERED_COMPUTE_UNIT_ALLOCATION, is_memo_program, memo_covered_shape,
    memo_covered_shape_accounts, validate_memo_instruction,
};
use shc_core::native_programs::decode_spl_token_instruction;
use shc_core::native_programs::{
    AdditionalNativeProgram, AddressLookupTableInstruction, BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
    BpfLoaderInstruction, ED25519_PROGRAM_ID, LookupTableStrictModel, NativeAccountMeta,
    NativeInstructionClass, NativeProgram, STAKE_PROGRAM_ID, VOTE_PROGRAM_ID,
    classify_native_instruction, validate_lookup_table_accounts_strict, verify_ed25519_instruction,
};
use shc_core::stake_program::{
    STAKE_COVERED_COMPUTE_UNIT_ALLOCATION, apply_stake_covered, is_stake_program,
    stake_covered_data_shape, stake_covered_shape,
};
use shc_core::system_program::{
    Account, AccountMap, AccountMeta, SYSTEM_PROGRAM_ID, SystemContext, SystemInstruction, apply,
};
use shc_core::token_program::{
    TOKEN_COVERED_COMPUTE_UNIT_ALLOCATION, apply_token, is_spl_token_program, token_covered_shape,
    token_instruction_executable,
};
use shc_core::vote_program::{
    VOTE_COVERED_COMPUTE_UNIT_ALLOCATION, apply_vote_covered, decode_vote_covered, is_vote_program,
    vote_covered_shape,
};
use shc_core::wire::{MessageVersion, SanitizeError, resolve_accounts, sanitize_transaction};
use shc_core::wire_v1::{DetectedVersion, detect_transaction_version, sanitize_v1_transaction};

use crate::block_bundle::{
    BlockBundle, OutcomeStatus, TxOutcome, classify_block, decode_hex, encode_hex,
};
use crate::sbpf_pipeline::ProgramElfCache;

/// Lamports seeded per account in the synthetic pre-state (10 SOL).
/// Invented test funding, labelled as such in every report that uses
/// it; it is not a balance any chain reported.
pub const SYNTHETIC_ACCOUNT_LAMPORTS: u64 = 10_000_000_000;

/// Compute-unit allocation bound charged per covered Ed25519
/// precompile instruction for limit checking. This is the default
/// non-builtin allocation used as a bound, not measured
/// consumption: precompile metering is unmodelled, so an enforced
/// limit below this bound (plus exact costs) is uncovered rather
/// than approximated, exactly as for covered Memo.
pub const ED25519_COVERED_COMPUTE_UNIT_ALLOCATION: u64 = 200_000;

/// Covered Ed25519 caps: at most this many entries and this
/// many instruction-data bytes; the allocation bound scales per
/// entry, so limit sufficiency is proven per signature.
pub const MAX_COVERED_ED25519_ENTRIES: usize = 32;
pub const MAX_COVERED_ED25519_DATA_BYTES: usize = 16 * 1024;
/// Total CreateAccount/Allocate space materialized per replay.
pub const MAX_REPLAY_ALLOCATION_BYTES: u64 = 64 * 1024 * 1024;

/// Compute-unit allocation bound charged per covered upgradeable
/// loader `Write` instruction for limit checking. Bound, not
/// consumption, for the same reason as
/// [`ED25519_COVERED_COMPUTE_UNIT_ALLOCATION`]: native-program
/// metering is unmodelled in this crate.
pub const BPF_LOADER_WRITE_COVERED_COMPUTE_UNIT_ALLOCATION: u64 = 200_000;

/// Loader buffer metadata size: `u32` state discriminant + `u8`
/// authority `Option` tag + 32-byte authority key. Program bytes
/// in a buffer account start at this offset.
pub const LOADER_BUFFER_METADATA_BYTES: usize = 37;

/// Largest synthetic loader buffer this module will invent
/// (10 MiB, the canonical maximum account data length). A covered
/// `Write` ending past this is not seeded in synthetic state and
/// execution-fails there as an absent buffer; against a real
/// pre-state it fails the bounds check. Local safety bound on
/// invented allocation, not a coverage rule.
pub const MAX_SYNTHETIC_BUFFER_BYTES: usize = 10 * 1024 * 1024;

/// Total synthetic loader-buffer bytes invented per replay, across
/// all buffers. Buffers past the cap are not seeded (see
/// [`MAX_SYNTHETIC_BUFFER_BYTES`]).
pub const MAX_SYNTHETIC_BUFFER_TOTAL_BYTES: usize = 64 * 1024 * 1024;

// Classification

/// Why a transaction is outside this module's covered subset, as a
/// countable kind. One transaction can carry several reasons; summary
/// counts count each transaction once per distinct kind, so kind
/// counts can sum above the uncovered transaction count. Both numbers
/// are reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReplayUncoveredKind {
    /// Not a structurally valid legacy/v0 (or v1) transaction.
    MalformedWire,
    /// Versioned message above v1: the local pipeline executes
    /// legacy/v0/v1 only.
    UnsupportedVersion,
    /// An instruction invokes a program other than System / Compute
    /// Budget / Memo v2 / a modelled native program. The detail
    /// carries the program id hex. Modelled native programs
    /// outside the covered shapes are
    /// [`ReplayUncoveredKind::UnsupportedNativeShape`] instead.
    UnsupportedProgram,
    /// A Memo v2 instruction outside the covered shape (data over
    /// 566 bytes, valid non-ASCII memo, over 4 accounts, or an
    /// enforced CU limit below the allocation bound). Its SBF
    /// metering is unmodelled, so it is not executed.
    UnsupportedMemoShape,
    /// System Program instruction whose discriminant this subset does
    /// not decode (seed/upgrade variants, unknown discriminants, or
    /// malformed data for a known discriminant).
    UnsupportedSystemInstruction,
    /// Compute Budget instructions that do not parse, duplicate a
    /// variant, or fail resolution (invalid heap frame, zero
    /// loaded-accounts limit). The fee such a transaction would pay
    /// is not modelled, so it is not executed.
    InvalidComputeBudget,
    /// V1 message config above the pipeline's local maxima
    /// (compute-unit or loaded-accounts limit), or a v1 fee that
    /// overflows. The pipeline rejects these at admission; replay
    /// counts them uncovered rather than executing a fee/limit
    /// model the pipeline does not support.
    InvalidTransactionConfig,
    /// No declared contents for a referenced lookup table.
    LookupTableMissing,
    /// Lookup index past the declared table contents.
    LookupIndexOutOfRange,
    /// Resolved account keys contain a duplicate.
    DuplicateResolvedAccount,
    /// A native/precompile instruction outside the covered native
    /// shapes (Ed25519 strict-verified, loader `Write`, ALT,
    /// Stake): another
    /// native program or variant whose state transition is not
    /// modelled, a malformed native shape, an Ed25519 instruction
    /// that did not strict-verify (strict-subset failure, not a
    /// canonical verdict), a covered native shape under an
    /// enforced CU limit below its allocation bound, or a priced
    /// transaction whose fee would depend on the unmodelled
    /// default-limit classification of a covered native
    /// instruction. The detail names the classified shape.
    UnsupportedNativeShape,
    /// An SPL Token instruction outside the covered executable
    /// subset (`shc_core::token_program`): a variant whose
    /// transition is not modelled (return-data shapes,
    /// Token-2022 discriminants), malformed
    /// data, a positional account shape mismatch, or an enforced
    /// CU limit below the allocation bound. Its SBF metering is
    /// unmodelled, so it is not executed.
    UnsupportedTokenShape,
}

impl ReplayUncoveredKind {
    /// Stable kebab-case label for reports.
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayUncoveredKind::MalformedWire => "malformed-wire",
            ReplayUncoveredKind::UnsupportedVersion => "unsupported-version",
            ReplayUncoveredKind::UnsupportedProgram => "unsupported-program",
            ReplayUncoveredKind::UnsupportedMemoShape => "unsupported-memo-shape",
            ReplayUncoveredKind::UnsupportedSystemInstruction => "unsupported-system-instruction",
            ReplayUncoveredKind::InvalidComputeBudget => "invalid-compute-budget",
            ReplayUncoveredKind::InvalidTransactionConfig => "invalid-transaction-config",
            ReplayUncoveredKind::LookupTableMissing => "lookup-table-missing",
            ReplayUncoveredKind::LookupIndexOutOfRange => "lookup-index-out-of-range",
            ReplayUncoveredKind::DuplicateResolvedAccount => "duplicate-resolved-account",
            ReplayUncoveredKind::UnsupportedNativeShape => "unsupported-native-shape",
            ReplayUncoveredKind::UnsupportedTokenShape => "unsupported-token-shape",
        }
    }
}

impl fmt::Display for ReplayUncoveredKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One uncovered reason: a countable kind plus a deterministic detail
/// (instruction index, program id hex, decoder error, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayUncoveredReason {
    pub kind: ReplayUncoveredKind,
    pub detail: String,
}

/// What one instruction is, for classification reporting. `kind` is a
/// stable label (`system-transfer`, `compute-budget-set-compute-unit-
/// price`, `other-program`, ...); `program_id` is the invoked program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstructionSummary {
    pub index: usize,
    pub program_id: [u8; 32],
    pub kind: String,
    /// This instruction itself is inside the covered subset
    /// shape (even if its transaction is uncovered for another
    /// instruction).
    pub covered_shape: bool,
}

/// Wire format of one transaction, as detected before any coverage
/// decision. `Unknown` means the bytes were not readable enough to
/// name a version (malformed wire); it is never guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReplayTxVersion {
    Legacy,
    V0,
    V1,
    Unknown,
}

impl ReplayTxVersion {
    /// Stable label for reports.
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayTxVersion::Legacy => "legacy",
            ReplayTxVersion::V0 => "v0",
            ReplayTxVersion::V1 => "v1",
            ReplayTxVersion::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ReplayTxVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Coverage verdict for one transaction. Covered exactly when
/// `reasons` is empty. `instructions` summarizes every instruction the
/// wire format let us read (empty for malformed wire), covered or not,
/// so an uncovered verdict still names the programs involved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTxClassification {
    pub index: usize,
    pub version: ReplayTxVersion,
    pub reasons: Vec<ReplayUncoveredReason>,
    pub instructions: Vec<InstructionSummary>,
    /// Address lookup tables this transaction references (v0 only;
    /// empty for legacy/v1/malformed). Named even when contents are
    /// missing, so a fetch plan can be built from the report.
    pub lookup_tables_referenced: Vec<[u8; 32]>,
    /// Referenced tables with no declared contents in the bundle.
    pub lookup_tables_missing: Vec<[u8; 32]>,
}

impl ReplayTxClassification {
    pub fn covered(&self) -> bool {
        self.reasons.is_empty()
    }

    /// The first (most fundamental) uncovered reason kind, in the
    /// deterministic order reasons are collected (lookup resolution
    /// first). Report `primary_reason_counts` partitions uncovered
    /// transactions by this kind and sums exactly to `uncovered`,
    /// unlike `reason_counts`, which counts every distinct kind.
    pub fn primary_reason(&self) -> Option<ReplayUncoveredKind> {
        self.reasons.first().map(|r| r.kind)
    }
}

// Coverage cause report: why uncovered transactions are uncovered,
// partitioned by gating cause

/// Gating-cause category for one uncovered transaction: the first
/// gap that must close before the transaction can execute at all,
/// under the deterministic precedence in [`coverage_cause_report`].
///
/// This is deliberately not [`ReplayTxClassification::primary_reason`]
/// (first collected reason, lookup resolution first). Example: a v0
/// transaction referencing a missing lookup table *and* invoking an
/// unsupported sBPF program has primary reason
/// `lookup-table-missing`, but fetching the table alone still cannot
/// flip it — the unsupported program is the gating cause, and the
/// missing table is kept visible as a secondary incidence. Both
/// partitions sum exactly to the uncovered count; they answer
/// different questions and must not be mixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoverageCauseCategory {
    /// Invokes a program outside the covered subset
    /// (`unsupported-program`); the exact cause names the first
    /// such program id (hex) in instruction order. Closing this
    /// needs sBPF execution of that program, not a shape tweak.
    UnsupportedProgram,
    /// No unsupported program, but address lookup table resolution
    /// fails (`lookup-table-missing`, `lookup-index-out-of-range`,
    /// or `duplicate-resolved-account`).
    Alt,
    /// A syscall the sBPF runtime does not provide. Never assigned
    /// from classification: uncovered transactions are not executed,
    /// so no syscall is ever reached or observed. A zero count here
    /// means "not observable yet", never "not needed".
    MissingSyscall,
    /// A cross-program invocation the runtime does not support.
    /// Never assigned from classification, for the same reason as
    /// [`CoverageCauseCategory::MissingSyscall`]: CPI happens inside
    /// program execution, which uncovered transactions never reach.
    Cpi,
    /// Missing or incomplete pre-state. Never assigned to an
    /// uncovered transaction: pre-state decides whether a *covered*
    /// transaction's outcome is comparable (counted separately in
    /// [`CoverageCauseReport::covered_not_compared_incomplete_state`]),
    /// not whether an uncovered one is in the covered subset.
    Prestate,
    /// Everything else, with the exact reason kind and detail kept:
    /// unsupported Memo/Token/native/System shapes, invalid compute
    /// budget or v1 config, unsupported version, malformed wire.
    Other,
}

impl CoverageCauseCategory {
    /// Stable kebab-case label for reports.
    pub fn as_str(self) -> &'static str {
        match self {
            CoverageCauseCategory::UnsupportedProgram => "unsupported-program",
            CoverageCauseCategory::Alt => "alt",
            CoverageCauseCategory::MissingSyscall => "missing-syscall",
            CoverageCauseCategory::Cpi => "cpi",
            CoverageCauseCategory::Prestate => "prestate",
            CoverageCauseCategory::Other => "other",
        }
    }

    /// Every category, in report order. Reports carry all six keys
    /// (zeros included) so an unobserved category can never be
    /// mistaken for an unconsidered one.
    pub fn all() -> [CoverageCauseCategory; 6] {
        [
            CoverageCauseCategory::UnsupportedProgram,
            CoverageCauseCategory::Alt,
            CoverageCauseCategory::MissingSyscall,
            CoverageCauseCategory::Cpi,
            CoverageCauseCategory::Prestate,
            CoverageCauseCategory::Other,
        ]
    }
}

impl fmt::Display for CoverageCauseCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a [`CoverageCauseReport`]'s numbers came from. The two
/// sources are never blended into one report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageCauseSource {
    /// Recounted here from replay reports over saved bundles:
    /// every uncovered transaction was classified individually.
    ReplayReports,
    /// Derived from a previously recorded aggregate (total /
    /// covered / uncovered plus per-kind incidence counts) whose
    /// full bundle is not saved in the repo. Only derivable when
    /// every uncovered transaction carries `unsupported-program`,
    /// which makes the gating partition exact; per-program tables
    /// are then unavailable and reported as such, never invented.
    RecordedAggregate,
}

/// Deterministic coverage-cause accounting over one sample.
///
/// Invariants (checked by [`CoverageCauseReport::reconciles`]):
/// `covered + uncovered == total`; gating category counts sum
/// exactly to `uncovered`; exact gating counts, when available,
/// also sum exactly to `uncovered`. Secondary kind incidences and
/// program incidences count a transaction once per distinct kind /
/// program, so they can sum above `uncovered` — that overlap is
/// the point: it names the gaps still waiting behind the gating
/// cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageCauseReport {
    pub source: CoverageCauseSource,
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    /// Uncovered transactions partitioned by gating category; all
    /// six categories present, zeros included.
    pub gating_category_counts: BTreeMap<CoverageCauseCategory, usize>,
    /// Uncovered transactions partitioned by exact gating cause:
    /// `unsupported-program:<program-id-hex>` (first unsupported
    /// program in instruction order), `alt:<kind>:<detail>`, or
    /// `other:<kind>:<detail>`. Empty exactly when
    /// `exact_gating_available` is false.
    pub exact_gating_counts: BTreeMap<String, usize>,
    pub exact_gating_available: bool,
    /// Per-kind incidences over uncovered transactions (once per
    /// transaction per distinct kind), gating and secondary alike.
    pub secondary_kind_counts: BTreeMap<ReplayUncoveredKind, usize>,
    /// Per unsupported program id (hex), uncovered transactions
    /// invoking it (once per transaction per distinct program).
    /// Empty for a recorded aggregate, where only the distinct
    /// count and largest incidence were recorded.
    pub program_incidence_counts: BTreeMap<String, usize>,
    /// Recorded-aggregate only: distinct unsupported program ids.
    pub recorded_distinct_programs: Option<usize>,
    /// Recorded-aggregate only: transactions invoking the largest
    /// single unsupported program (its id was not recorded).
    pub recorded_largest_program_txs: Option<usize>,
    /// Covered transactions not compared because they executed
    /// after an uncovered one against incomplete state. This is
    /// the pre-state gap, reported beside — never inside — the
    /// uncovered partition.
    pub covered_not_compared_incomplete_state: usize,
    /// Uncovered transactions whose syscall / CPI / pre-state
    /// needs are downstream of execution and therefore unobserved:
    /// always `uncovered`. Zero missing-syscall / CPI / prestate
    /// gating counts must be read with this number attached.
    pub downstream_unobserved: usize,
}

impl CoverageCauseReport {
    /// True when every partition reconciles exactly. A report that
    /// does not reconcile must not be quoted.
    pub fn reconciles(&self) -> bool {
        self.covered + self.uncovered == self.total
            && self.gating_category_counts.len() == CoverageCauseCategory::all().len()
            && self.gating_category_counts.values().sum::<usize>() == self.uncovered
            && (!self.exact_gating_available
                || self.exact_gating_counts.values().sum::<usize>() == self.uncovered)
            && (self.exact_gating_available || self.exact_gating_counts.is_empty())
            && self.downstream_unobserved == self.uncovered
            && self
                .secondary_kind_counts
                .values()
                .all(|count| *count <= self.uncovered)
    }

    /// Gating categories ranked for coverage work: count
    /// descending, label ascending on ties. Zero categories are
    /// kept, so unobserved syscall/CPI/prestate stay visible.
    pub fn ranked_gating_categories(&self) -> Vec<(CoverageCauseCategory, usize)> {
        let mut ranked: Vec<(CoverageCauseCategory, usize)> = self
            .gating_category_counts
            .iter()
            .map(|(category, count)| (*category, *count))
            .collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.as_str().cmp(b.0.as_str())));
        ranked
    }

    /// Exact gating causes ranked: count descending, cause
    /// ascending on ties. Empty when exact causes are unavailable.
    pub fn ranked_exact_gating(&self) -> Vec<(String, usize)> {
        ranked_counts(&self.exact_gating_counts)
    }

    /// Unsupported programs ranked by uncovered transactions
    /// invoking them: count descending, program id ascending.
    /// Incidences overlap, so covering the top program does not by
    /// itself flip that many transactions.
    pub fn ranked_programs(&self) -> Vec<(String, usize)> {
        ranked_counts(&self.program_incidence_counts)
    }
}

fn ranked_counts(counts: &BTreeMap<String, usize>) -> Vec<(String, usize)> {
    let mut ranked: Vec<(String, usize)> = counts
        .iter()
        .map(|(key, count)| (key.clone(), *count))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked
}

/// The gating cause of one uncovered classification, as
/// (category, exact cause string), under the fixed precedence:
/// unsupported program first (nothing else can flip the
/// transaction until that program executes), then ALT resolution,
/// then the first remaining reason as `other`. Missing-syscall,
/// CPI, and prestate are never returned here: classification does
/// not execute the transaction, so none of them is observable.
fn gating_cause(classification: &ReplayTxClassification) -> (CoverageCauseCategory, String) {
    if let Some(reason) = classification
        .reasons
        .iter()
        .find(|r| r.kind == ReplayUncoveredKind::UnsupportedProgram)
    {
        // Detail shape: "instruction {i}: unsupported program {hex}".
        let program = reason
            .detail
            .rsplit(' ')
            .next()
            .filter(|token| token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or("unknown-program-id");
        return (
            CoverageCauseCategory::UnsupportedProgram,
            format!("unsupported-program:{program}"),
        );
    }
    if let Some(reason) = classification.reasons.iter().find(|r| {
        matches!(
            r.kind,
            ReplayUncoveredKind::LookupTableMissing
                | ReplayUncoveredKind::LookupIndexOutOfRange
                | ReplayUncoveredKind::DuplicateResolvedAccount
        )
    }) {
        return (
            CoverageCauseCategory::Alt,
            format!("alt:{}:{}", reason.kind.as_str(), reason.detail),
        );
    }
    match classification.reasons.first() {
        Some(reason) => (
            CoverageCauseCategory::Other,
            format!("other:{}:{}", reason.kind.as_str(), reason.detail),
        ),
        // Uncovered with no reason is a report inconsistency; keep
        // it in the partition, named, rather than dropping it.
        None => (
            CoverageCauseCategory::Other,
            "other:unclassified:no-reason-recorded".to_string(),
        ),
    }
}

/// Build the coverage-cause report over replay reports from one
/// sample (one or more bundles). Deterministic: BTreeMap counts,
/// instruction-order exact causes, ranked views with fixed
/// tie-breaks. Covered transactions contribute only to
/// `total`/`covered` and the incomplete-state count; every
/// uncovered transaction lands in exactly one gating category and
/// exactly one exact gating cause.
pub fn coverage_cause_report(reports: &[BlockReplayReport]) -> CoverageCauseReport {
    let mut report = CoverageCauseReport {
        source: CoverageCauseSource::ReplayReports,
        total: 0,
        covered: 0,
        uncovered: 0,
        gating_category_counts: CoverageCauseCategory::all()
            .into_iter()
            .map(|category| (category, 0))
            .collect(),
        exact_gating_counts: BTreeMap::new(),
        exact_gating_available: true,
        secondary_kind_counts: BTreeMap::new(),
        program_incidence_counts: BTreeMap::new(),
        recorded_distinct_programs: None,
        recorded_largest_program_txs: None,
        covered_not_compared_incomplete_state: 0,
        downstream_unobserved: 0,
    };
    for replay in reports {
        report.total += replay.total;
        report.covered += replay.covered;
        report.uncovered += replay.uncovered;
        report.covered_not_compared_incomplete_state += replay.not_compared_incomplete_state;
        for (program, count) in &replay.uncovered_program_counts {
            *report
                .program_incidence_counts
                .entry(program.clone())
                .or_insert(0) += count;
        }
        for entry in &replay.entries {
            let classification = &entry.classification;
            if classification.covered() {
                continue;
            }
            let (category, exact) = gating_cause(classification);
            *report.gating_category_counts.entry(category).or_insert(0) += 1;
            *report.exact_gating_counts.entry(exact).or_insert(0) += 1;
            let mut kinds: BTreeSet<ReplayUncoveredKind> = BTreeSet::new();
            for reason in &classification.reasons {
                kinds.insert(reason.kind);
            }
            for kind in kinds {
                *report.secondary_kind_counts.entry(kind).or_insert(0) += 1;
            }
        }
    }
    report.downstream_unobserved = report.uncovered;
    report
}

/// A previously recorded coverage aggregate for a sample whose
/// full bundle is not saved: headline counts plus per-kind
/// incidence counts, exactly as recorded when it was measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCoverageAggregate {
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    /// Per-kind incidences over uncovered transactions (once per
    /// transaction per distinct kind), as recorded.
    pub reason_kind_counts: BTreeMap<ReplayUncoveredKind, usize>,
    pub distinct_unsupported_programs: usize,
    pub largest_program_txs: usize,
    pub covered_not_compared_incomplete_state: usize,
}

/// Derive the coverage-cause report from a recorded aggregate, or
/// `None` when the gating partition is not derivable from it.
///
/// Derivable exactly when the aggregate reconciles
/// (`covered + uncovered == total`, every incidence count within
/// `uncovered`) and every uncovered transaction carries
/// `unsupported-program`: under the gating precedence the whole
/// uncovered set is then program-gated, with the other recorded
/// kinds kept as secondary incidences. Anything else would need
/// the per-transaction reasons, so it is refused rather than
/// estimated. Exact per-program causes stay unavailable.
pub fn coverage_cause_report_from_recorded(
    recorded: &RecordedCoverageAggregate,
) -> Option<CoverageCauseReport> {
    if recorded.covered + recorded.uncovered != recorded.total
        || recorded
            .reason_kind_counts
            .values()
            .any(|count| *count > recorded.uncovered)
        || recorded
            .reason_kind_counts
            .get(&ReplayUncoveredKind::UnsupportedProgram)
            .copied()
            .unwrap_or(0)
            != recorded.uncovered
        || recorded.largest_program_txs > recorded.uncovered
        || (recorded.uncovered > 0 && recorded.distinct_unsupported_programs == 0)
    {
        return None;
    }
    let mut gating_category_counts: BTreeMap<CoverageCauseCategory, usize> =
        CoverageCauseCategory::all()
            .into_iter()
            .map(|category| (category, 0))
            .collect();
    gating_category_counts.insert(
        CoverageCauseCategory::UnsupportedProgram,
        recorded.uncovered,
    );
    Some(CoverageCauseReport {
        source: CoverageCauseSource::RecordedAggregate,
        total: recorded.total,
        covered: recorded.covered,
        uncovered: recorded.uncovered,
        gating_category_counts,
        exact_gating_counts: BTreeMap::new(),
        exact_gating_available: false,
        secondary_kind_counts: recorded.reason_kind_counts.clone(),
        program_incidence_counts: BTreeMap::new(),
        recorded_distinct_programs: Some(recorded.distinct_unsupported_programs),
        recorded_largest_program_txs: Some(recorded.largest_program_txs),
        covered_not_compared_incomplete_state: recorded.covered_not_compared_incomplete_state,
        downstream_unobserved: recorded.uncovered,
    })
}

// sBPF route: custom-program transactions through
// sbpf_pipeline::execute_replay_tx, instruction-level for mixed txs

/// Why one uncovered transaction still does not flip to covered
/// after routing through `sbpf_pipeline::execute_replay_tx`.
/// `Committed`/`ProgramError` outcomes flip (covered); every seam
/// here stays uncovered with the exact blocker named.
/// Deterministic precedence: not-custom, accounts-unresolved,
/// invalid-signature/duplicate, program resolution
/// (program-unresolved / elf-unproven-for-slot, judged before
/// other reasons so the gating program stays the named cause),
/// other uncovered reasons, missing pre-state, fee payer, then
/// execution (execution-failed / native-execution-failed /
/// missing-prestate-account from the execution layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SbpfRouteSeam {
    NotCustomProgram,
    AccountsUnresolved,
    InvalidSignature,
    DuplicateTransaction,
    /// `ReplayUncovered::ProgramUnresolved`: no fetched
    /// program+programdata accounts and no slot-proven cached
    /// ELF. Detail names the program and the resolver error kind
    /// (e.g. `not-fetched`, `needs-program-data`).
    ProgramUnresolved,
    ElfUnprovenForSlot,
    OtherUncoveredReasons,
    /// No caller pre-state: synthetic funding is never used for
    /// custom programs.
    MissingPreState,
    MissingPreStateAccount,
    FeePayerUnavailable,
    /// `ReplayTxOutcome::ExecutionFailed` (guest error incl.
    /// CPI/unknown syscall, load/input rejection, diff
    /// violation): model gap, rolled back, not covered.
    ExecutionFailed,
    /// A covered-shape native/system instruction in a mixed
    /// transaction failed under `execute_covered`; whole
    /// transaction rolled back, not flipped.
    NativeExecutionFailed,
    ClusterMismatch,
    CacheRefused,
}

impl SbpfRouteSeam {
    pub fn as_str(self) -> &'static str {
        match self {
            SbpfRouteSeam::NotCustomProgram => "not-custom-program",
            SbpfRouteSeam::AccountsUnresolved => "accounts-unresolved",
            SbpfRouteSeam::InvalidSignature => "invalid-signature",
            SbpfRouteSeam::DuplicateTransaction => "duplicate-transaction",
            SbpfRouteSeam::ProgramUnresolved => "program-unresolved",
            SbpfRouteSeam::ElfUnprovenForSlot => "elf-unproven-for-slot",
            SbpfRouteSeam::OtherUncoveredReasons => "other-uncovered-reasons",
            SbpfRouteSeam::MissingPreState => "missing-prestate",
            SbpfRouteSeam::MissingPreStateAccount => "missing-prestate-account",
            SbpfRouteSeam::FeePayerUnavailable => "fee-payer-unavailable",
            SbpfRouteSeam::ExecutionFailed => "execution-failed",
            SbpfRouteSeam::NativeExecutionFailed => "native-execution-failed",
            SbpfRouteSeam::ClusterMismatch => "cluster-mismatch",
            SbpfRouteSeam::CacheRefused => "cache-refused",
        }
    }
}

impl fmt::Display for SbpfRouteSeam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One instruction actually executed during routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbpfRoutedInstruction {
    pub index: usize,
    pub program_id: String,
    /// `committed` / `program-error` / `execution-failed` /
    /// `uncovered:<kind>` for custom; `native-committed` /
    /// `native-execution-failed` for covered-shape native.
    pub outcome_kind: String,
    pub model_compute_used: Option<u64>,
}

/// Routing verdict for one originally-uncovered transaction.
/// `flipped` (now covered) exactly when `seam` is `None` and
/// `outcome_kind` is `committed` or `program-error`. A flipped
/// transaction is covered, never thereby matched: routing does
/// not compare against the recorded outcome, and a transaction
/// covered after an uncovered one stays not-compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbpfRoutedTx {
    pub index: usize,
    pub gating_program: Option<String>,
    pub outcome_kind: String,
    pub seam: Option<SbpfRouteSeam>,
    pub detail: String,
    pub executed: Vec<SbpfRoutedInstruction>,
    pub flipped: bool,
    /// True when an earlier transaction in the bundle stayed
    /// uncovered, so even a flipped outcome is not comparable
    /// against the recorded outcome (incomplete state).
    pub after_uncovered: bool,
    /// Actual outcome for a flipped transaction
    /// (`Committed` / `ExecutionFailed` for program-error);
    /// `None` when unflipped (nothing executed to compare).
    pub actual_status: Option<OutcomeStatus>,
    /// Fee actually charged for a flipped transaction
    /// (kept on program-error); `None` when unflipped.
    pub actual_fee_lamports: Option<u64>,
}

/// Exact accounting of one routing pass. Invariants:
/// `covered_after = covered_before + flipped_txs`;
/// `uncovered_after = uncovered_before - flipped_txs`;
/// seam/exact counts sum to `uncovered_after`; `matched_txs`
/// is always 0 (nothing is compared here). `fetch_plan` is
/// `sbpf_pipeline::fetch_plan_from_replay` over the pre-route
/// replay report: the exact program+programdata fetch gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbpfRouteReport {
    pub slot: u64,
    pub total: usize,
    pub covered_before: usize,
    pub uncovered_before: usize,
    pub custom_program_txs: usize,
    pub attempted_txs: usize,
    pub executed_instructions: usize,
    pub flipped_txs: usize,
    pub committed_txs: usize,
    pub program_error_txs: usize,
    pub covered_after: usize,
    pub uncovered_after: usize,
    pub matched_txs: usize,
    pub seam_counts: BTreeMap<SbpfRouteSeam, usize>,
    pub exact_seam_counts: BTreeMap<String, usize>,
    pub fetch_plan: crate::sbpf_pipeline::FetchPlan,
    pub entries: Vec<SbpfRoutedTx>,
    /// Sequential replay state after the routing pass
    /// (covered + flipped effects, fees debited; unflipped
    /// effects absent). Empty when no pre-state was supplied.
    /// This is the post-state the fixture comparison checks
    /// against a reference; it is comparable only when
    /// `uncovered_after == 0`.
    pub final_state: AccountMap,
}

impl SbpfRouteReport {
    pub fn reconciles(&self) -> bool {
        self.covered_before + self.uncovered_before == self.total
            && self.entries.len() == self.uncovered_before
            && self.covered_after == self.covered_before + self.flipped_txs
            && self.uncovered_after + self.flipped_txs == self.uncovered_before
            && self.committed_txs + self.program_error_txs == self.flipped_txs
            && self.seam_counts.values().sum::<usize>() == self.uncovered_after
            && self.exact_seam_counts.values().sum::<usize>() == self.uncovered_after
            && self.matched_txs == 0
            && self.entries.iter().filter(|e| e.flipped).count() == self.flipped_txs
            && self.entries.iter().all(|e| e.flipped == e.seam.is_none())
            && self.fetch_plan.invariant_holds()
    }

    pub fn ranked_exact_seams(&self) -> Vec<(String, usize)> {
        ranked_counts(&self.exact_seam_counts)
    }
}

/// Route every uncovered custom-program transaction in `bundle`
/// through `sbpf_pipeline::execute_replay_tx`, in block order,
/// against sequential state seeded from `options.pre_state`
/// (covered transactions execute through `execute_covered` into
/// the same state; without a pre-state nothing flips and the
/// seam says so — synthetic funding is never used here).
///
/// Mixed native+custom transactions route instruction by
/// instruction in order on a working copy: custom instructions
/// via `execute_replay_tx`, covered-shape native/system/memo/
/// token/etc. instructions via `execute_covered` as zero-fee
/// segments (the transaction fee is charged once by this layer,
/// kept on `program-error`, rolled back with everything else on
/// any uncovered/execution-failed outcome). All-or-nothing: a
/// seam anywhere discards the working copy.
///
/// Program resolution is fail-closed inside `execute_replay_tx`:
/// slot-proven cached ELF for `bundle.cluster` at `bundle.slot`,
/// else program+programdata extraction from `fetches`. Without
/// fetched accounts real transactions stop at
/// `program-unresolved:<program>:not-fetched`; `fetch_plan` in
/// the report names exactly which programs to fetch (then their
/// programdata as resolution names it). Lookup resolution uses
/// bundle-declared tables only.
///
/// Covered is not matched: no recorded outcome is compared, CU
/// is model units, and flipped-after-uncovered is flagged
/// `after_uncovered` (not-compared, incomplete state).
pub fn route_custom_programs_through_sbpf(
    bundle: &BlockBundle,
    options: &ReplayOptions,
    cache: &mut ProgramElfCache,
    fetches: &[&crate::devnet_accounts::AccountFetch],
) -> SbpfRouteReport {
    let base = replay_block(bundle, options);
    let fetch_plan = crate::sbpf_pipeline::fetch_plan_from_replay(&base, cache);
    let alt_context = AltContext {
        slot: bundle.slot,
        slot_hashes: options.slot_hashes.clone(),
    };
    let (tables, invalid_tables, _warnings) = build_lookup_map(&bundle.lookups, bundle.slot);
    let mut state: AccountMap = options
        .pre_state
        .as_ref()
        .map(|pre| pre.accounts.clone())
        .unwrap_or_default();
    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut seen_uncovered = false;
    let mut allocation_budget_used: u64 = 0;
    let closed_lookup_tables: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut report = SbpfRouteReport {
        slot: bundle.slot,
        total: base.total,
        covered_before: base.covered,
        uncovered_before: base.uncovered,
        custom_program_txs: 0,
        attempted_txs: 0,
        executed_instructions: 0,
        flipped_txs: 0,
        committed_txs: 0,
        program_error_txs: 0,
        covered_after: base.covered,
        uncovered_after: base.uncovered,
        matched_txs: 0,
        seam_counts: BTreeMap::new(),
        exact_seam_counts: BTreeMap::new(),
        fetch_plan,
        entries: Vec::new(),
        final_state: AccountMap::new(),
    };
    for (index, bundle_tx) in bundle.txs.iter().enumerate() {
        let prepared = prepare_tx(
            index,
            &bundle_tx.wire_bytes,
            &tables,
            &invalid_tables,
            Some(&alt_context),
        );
        if prepared.classification.covered() {
            if options.pre_state.is_some() {
                let _ = execute_covered(
                    prepared.exec.as_ref().expect("covered tx prepared"),
                    &mut state,
                    &mut seen,
                    &options.system_context,
                    &mut allocation_budget_used,
                    &closed_lookup_tables,
                    &prepared.classification.lookup_tables_referenced,
                );
            }
            continue;
        }
        let entry = route_one_uncovered(
            bundle,
            options,
            cache,
            fetches,
            &prepared,
            &mut state,
            &mut seen,
            seen_uncovered,
            &mut allocation_budget_used,
        );
        if entry.gating_program.is_some() {
            report.custom_program_txs += 1;
        }
        if !entry.executed.is_empty() {
            report.attempted_txs += 1;
        }
        report.executed_instructions += entry.executed.len();
        if entry.flipped {
            report.flipped_txs += 1;
            match entry.outcome_kind.as_str() {
                "committed" => report.committed_txs += 1,
                "program-error" => report.program_error_txs += 1,
                _ => {}
            }
        } else {
            seen_uncovered = true;
            let seam = entry.seam.expect("unflipped has a seam");
            *report.seam_counts.entry(seam).or_insert(0) += 1;
            *report
                .exact_seam_counts
                .entry(format!("{}:{}", seam.as_str(), entry.detail))
                .or_insert(0) += 1;
        }
        report.entries.push(entry);
    }
    report.covered_after = report.covered_before + report.flipped_txs;
    report.uncovered_after = report.uncovered_before - report.flipped_txs;
    report.final_state = state;
    report
}

#[allow(clippy::too_many_arguments)]
fn route_one_uncovered(
    bundle: &BlockBundle,
    options: &ReplayOptions,
    cache: &mut ProgramElfCache,
    fetches: &[&crate::devnet_accounts::AccountFetch],
    prepared: &PreparedTx,
    state: &mut AccountMap,
    seen: &mut BTreeSet<[u8; 32]>,
    after_uncovered: bool,
    allocation_budget_used: &mut u64,
) -> SbpfRoutedTx {
    use crate::sbpf_pipeline::{
        ReplayAccountMeta, ReplayInstruction, ReplayTx, ReplayTxOutcome, ReplayUncovered,
        execute_replay_tx,
    };
    let classification = &prepared.classification;
    let index = classification.index;
    let gating = classification
        .instructions
        .iter()
        .find(|ix| !ix.covered_shape && ix.kind == "other-program")
        .map(|ix| ix.program_id);
    let Some(gating_program) = gating else {
        if prepared.signatures_valid
            && let Some(tx_id) = prepared.tx_id
        {
            seen.insert(tx_id);
        }
        let detail = classification
            .reasons
            .first()
            .map(|r| format!("{}:{}", r.kind.as_str(), r.detail))
            .unwrap_or_else(|| "no-reason-recorded".to_string());
        return SbpfRoutedTx {
            index,
            gating_program: None,
            outcome_kind: "uncovered".to_string(),
            seam: Some(SbpfRouteSeam::NotCustomProgram),
            detail,
            executed: Vec::new(),
            flipped: false,
            after_uncovered,
            actual_status: None,
            actual_fee_lamports: None,
        };
    };
    let gating_hex = encode_hex(&gating_program);
    let blocked =
        |seam: SbpfRouteSeam, detail: String, executed: Vec<SbpfRoutedInstruction>| SbpfRoutedTx {
            index,
            gating_program: Some(gating_hex.clone()),
            outcome_kind: "uncovered".to_string(),
            seam: Some(seam),
            detail,
            executed,
            flipped: false,
            after_uncovered,
            actual_status: None,
            actual_fee_lamports: None,
        };
    let Some(route) = &prepared.route else {
        if prepared.signatures_valid
            && let Some(tx_id) = prepared.tx_id
        {
            seen.insert(tx_id);
        }
        return blocked(
            SbpfRouteSeam::AccountsUnresolved,
            gating_hex.clone(),
            Vec::new(),
        );
    };
    if !prepared.signatures_valid {
        return blocked(
            SbpfRouteSeam::InvalidSignature,
            gating_hex.clone(),
            Vec::new(),
        );
    }
    if let Some(tx_id) = prepared.tx_id
        && seen.contains(&tx_id)
    {
        return blocked(
            SbpfRouteSeam::DuplicateTransaction,
            gating_hex.clone(),
            Vec::new(),
        );
    }
    let custom_ixs: Vec<usize> = classification
        .instructions
        .iter()
        .filter(|ix| !ix.covered_shape && ix.kind == "other-program")
        .map(|ix| ix.index)
        .collect();
    // Program-resolution gate first (gating cause): every custom
    // program must be slot-proven cached for this cluster, or
    // resolvable from fetches (execute_replay_tx then decides
    // exactly). No fetches + not proven = named seam, no run.
    if fetches.is_empty() {
        for ix_index in &custom_ixs {
            let program = route.instructions[*ix_index].program;
            match cache.get_in_cluster(&bundle.cluster, &program) {
                None => {
                    return blocked(
                        SbpfRouteSeam::ProgramUnresolved,
                        format!("{}:not-fetched", encode_hex(&program)),
                        Vec::new(),
                    );
                }
                Some(cached) => {
                    let proof = cached.proof_for_slot(bundle.slot);
                    if !proof.is_proven() {
                        return blocked(
                            SbpfRouteSeam::ElfUnprovenForSlot,
                            format!("{}:{}", encode_hex(&program), proof.kind()),
                            Vec::new(),
                        );
                    }
                }
            }
        }
    }
    let other_kinds: BTreeSet<&'static str> = classification
        .reasons
        .iter()
        .map(|r| r.kind)
        .filter(|kind| *kind != ReplayUncoveredKind::UnsupportedProgram)
        .map(|kind| kind.as_str())
        .collect();
    if !other_kinds.is_empty() {
        return blocked(
            SbpfRouteSeam::OtherUncoveredReasons,
            other_kinds.into_iter().collect::<Vec<_>>().join(","),
            Vec::new(),
        );
    }
    if options.pre_state.is_none() {
        return blocked(
            SbpfRouteSeam::MissingPreState,
            gating_hex.clone(),
            Vec::new(),
        );
    }
    // Fee once, by this layer, on the working copy.
    let mut working = state.clone();
    match working.get_mut(&route.fee_payer) {
        Some(account) if account.owner == SYSTEM_PROGRAM_ID && account.lamports >= route.fee => {
            account.lamports -= route.fee;
        }
        _ => {
            return blocked(
                SbpfRouteSeam::FeePayerUnavailable,
                encode_hex(&route.fee_payer),
                Vec::new(),
            );
        }
    }
    let mut executed = Vec::new();
    for summary in &classification.instructions {
        let ix = &route.instructions[summary.index];
        if custom_ixs.contains(&summary.index) {
            let replay_tx = ReplayTx {
                instructions: vec![ReplayInstruction {
                    program_id: ix.program,
                    accounts: ix
                        .account_indices
                        .iter()
                        .map(|account_index| ReplayAccountMeta {
                            key: route.keys[*account_index],
                            is_signer: route.signer_flags[*account_index],
                            is_writable: route.writable[*account_index],
                        })
                        .collect(),
                    data: ix.data.clone(),
                }],
            };
            let run = execute_replay_tx(
                &mut working,
                cache,
                &bundle.cluster,
                Some(bundle.slot),
                fetches,
                &replay_tx,
            );
            executed.push(SbpfRoutedInstruction {
                index: summary.index,
                program_id: encode_hex(&ix.program),
                outcome_kind: run.outcome.kind().to_string(),
                model_compute_used: Some(run.model_compute_used),
            });
            match run.outcome {
                ReplayTxOutcome::Committed => {}
                ReplayTxOutcome::ProgramError { return_value, .. } => {
                    // Covered: fee kept, instruction effects
                    // rolled back (working copy discarded except
                    // the fee debit).
                    if let Some(account) = state.get_mut(&route.fee_payer) {
                        account.lamports = account.lamports.saturating_sub(route.fee);
                    }
                    if let Some(tx_id) = prepared.tx_id {
                        seen.insert(tx_id);
                    }
                    return SbpfRoutedTx {
                        index,
                        gating_program: Some(gating_hex.clone()),
                        outcome_kind: "program-error".to_string(),
                        seam: None,
                        detail: format!("{}:return-{return_value}", encode_hex(&ix.program)),
                        executed,
                        flipped: true,
                        after_uncovered,
                        actual_status: Some(OutcomeStatus::ExecutionFailed),
                        actual_fee_lamports: Some(route.fee),
                    };
                }
                ReplayTxOutcome::ExecutionFailed { kind, detail, .. } => {
                    return blocked(
                        SbpfRouteSeam::ExecutionFailed,
                        format!("{}:{kind}:{detail}", encode_hex(&ix.program)),
                        executed,
                    );
                }
                ReplayTxOutcome::Uncovered { reason, .. } => {
                    let (seam, detail) = match reason {
                        ReplayUncovered::ProgramUnresolved { program_id, error } => (
                            SbpfRouteSeam::ProgramUnresolved,
                            format!("{}:{}", encode_hex(&program_id), error.kind()),
                        ),
                        ReplayUncovered::ElfUnprovenForSlot {
                            program_id,
                            proof_kind,
                            ..
                        } => (
                            SbpfRouteSeam::ElfUnprovenForSlot,
                            format!("{}:{proof_kind}", encode_hex(&program_id)),
                        ),
                        ReplayUncovered::MissingPreState { key } => {
                            (SbpfRouteSeam::MissingPreStateAccount, encode_hex(&key))
                        }
                        ReplayUncovered::ClusterMismatch { program_id, .. } => {
                            (SbpfRouteSeam::ClusterMismatch, encode_hex(&program_id))
                        }
                        ReplayUncovered::CacheRefused { program_id, error } => (
                            SbpfRouteSeam::CacheRefused,
                            format!("{}:{}", encode_hex(&program_id), error.kind()),
                        ),
                        ReplayUncovered::EmptyTransaction => (
                            SbpfRouteSeam::ProgramUnresolved,
                            format!("{}:empty-transaction", encode_hex(&ix.program)),
                        ),
                    };
                    return blocked(seam, detail, executed);
                }
            }
        } else {
            // Covered-shape native/system/etc. segment, zero fee
            // (charged once above), fresh duplicate set.
            let segment = ExecTx {
                tx_id: [0; 32],
                fee_payer: route.fee_payer,
                signers: Vec::new(),
                message_bytes: Vec::new(),
                keys: route.keys.clone(),
                signer_flags: route.signer_flags.clone(),
                writable: route.writable.clone(),
                instructions: vec![ix.clone()],
                fee: 0,
                compute_unit_limit: None,
                loaded_accounts_data_size_limit: None,
                verified_ed25519: route.verified_ed25519.clone(),
                alt_context: Some(AltContext {
                    slot: bundle.slot,
                    slot_hashes: options.slot_hashes.clone(),
                }),
            };
            let mut segment_seen: BTreeSet<[u8; 32]> = BTreeSet::new();
            let closed: BTreeSet<[u8; 32]> = BTreeSet::new();
            let outcome = execute_covered(
                &segment,
                &mut working,
                &mut segment_seen,
                &options.system_context,
                allocation_budget_used,
                &closed,
                &classification.lookup_tables_referenced,
            );
            let committed = outcome.status == OutcomeStatus::Committed;
            executed.push(SbpfRoutedInstruction {
                index: summary.index,
                program_id: encode_hex(&ix.program),
                outcome_kind: if committed {
                    "native-committed".to_string()
                } else {
                    "native-execution-failed".to_string()
                },
                model_compute_used: None,
            });
            if !committed {
                return blocked(
                    SbpfRouteSeam::NativeExecutionFailed,
                    format!(
                        "{}:{}",
                        encode_hex(&ix.program),
                        outcome.error.unwrap_or_else(|| "unknown".to_string())
                    ),
                    executed,
                );
            }
        }
    }
    *state = working;
    if let Some(tx_id) = prepared.tx_id {
        seen.insert(tx_id);
    }
    SbpfRoutedTx {
        index,
        gating_program: Some(gating_hex),
        outcome_kind: "committed".to_string(),
        seam: None,
        detail: "committed".to_string(),
        executed,
        flipped: true,
        after_uncovered,
        actual_status: Some(OutcomeStatus::Committed),
        actual_fee_lamports: Some(route.fee),
    }
}

fn system_instruction_kind(ix: &SystemInstruction) -> &'static str {
    match ix {
        SystemInstruction::CreateAccount { .. } => "system-create-account",
        SystemInstruction::Assign { .. } => "system-assign",
        SystemInstruction::Transfer { .. } => "system-transfer",
        SystemInstruction::AdvanceNonceAccount => "system-advance-nonce-account",
        SystemInstruction::WithdrawNonceAccount { .. } => "system-withdraw-nonce-account",
        SystemInstruction::InitializeNonceAccount { .. } => "system-initialize-nonce-account",
        SystemInstruction::AuthorizeNonceAccount { .. } => "system-authorize-nonce-account",
        SystemInstruction::Allocate { .. } => "system-allocate",
    }
}

fn compute_budget_kind_label(kind: compute_budget::InstructionKind) -> &'static str {
    match kind {
        compute_budget::InstructionKind::RequestHeapFrame => "compute-budget-request-heap-frame",
        compute_budget::InstructionKind::SetComputeUnitLimit => {
            "compute-budget-set-compute-unit-limit"
        }
        compute_budget::InstructionKind::SetComputeUnitPrice => {
            "compute-budget-set-compute-unit-price"
        }
        compute_budget::InstructionKind::SetLoadedAccountsDataSizeLimit => {
            "compute-budget-set-loaded-accounts-data-size-limit"
        }
    }
}

/// One instruction normalized across wire formats for execution.
#[derive(Clone)]
struct ExecIx {
    program: [u8; 32],
    account_indices: Vec<usize>,
    data: Vec<u8>,
}

/// A covered transaction normalized across legacy/v0/v1 into exactly
/// what execution needs, with the fee and model limits already
/// resolved the way `shc_core::pipeline` resolves them. Uncovered
/// transactions never build one.
struct ExecTx {
    tx_id: [u8; 32],
    fee_payer: [u8; 32],
    /// (signer key, signature) in wire order.
    signers: Vec<([u8; 32], [u8; 64])>,
    message_bytes: Vec<u8>,
    keys: Vec<[u8; 32]>,
    signer_flags: Vec<bool>,
    writable: Vec<bool>,
    instructions: Vec<ExecIx>,
    fee: u64,
    /// Local model limits; `None` where the pipeline enforces none
    /// (legacy/v0 without compute-budget instructions).
    compute_unit_limit: Option<u32>,
    loaded_accounts_data_size_limit: Option<u32>,
    /// Instruction indices strict-verified at classification;
    /// execution reuses this instead of re-verifying (data is
    /// immutable between classification and execution).
    verified_ed25519: BTreeSet<usize>,
    /// Slot context for ALT execution (bundle slot + optional
    /// slot hashes); `None` only for freeze-only / no-ALT txs
    /// classified without a context.
    alt_context: Option<AltContext>,
}

/// A transaction prepared for replay: its classification plus, when
/// covered, the normalized execution form.
struct PreparedTx {
    classification: ReplayTxClassification,
    exec: Option<ExecTx>,
    /// Resolved keys/flags/instructions retained for an
    /// uncovered transaction so the sBPF route can build real
    /// invocations. `None` when account resolution failed (or the
    /// wire was malformed): indices then mean nothing.
    route: Option<RouteShape>,
    /// Duplicate tracking for uncovered txs too.
    tx_id: Option<[u8; 32]>,
    signatures_valid: bool,
}

/// Resolved shape of one transaction (see
/// [`route_custom_programs_through_sbpf`]).
#[derive(Clone)]
struct RouteShape {
    keys: Vec<[u8; 32]>,
    signer_flags: Vec<bool>,
    writable: Vec<bool>,
    instructions: Vec<ExecIx>,
    fee_payer: [u8; 32],
    fee: u64,
    verified_ed25519: BTreeSet<usize>,
}

fn uncovered(
    index: usize,
    version: ReplayTxVersion,
    reasons: Vec<ReplayUncoveredReason>,
    instructions: Vec<InstructionSummary>,
) -> PreparedTx {
    PreparedTx {
        classification: ReplayTxClassification {
            index,
            version,
            reasons,
            instructions,
            lookup_tables_referenced: Vec::new(),
            lookup_tables_missing: Vec::new(),
        },
        exec: None,
        route: None,
        tx_id: None,
        signatures_valid: false,
    }
}

fn reason(kind: ReplayUncoveredKind, detail: String) -> ReplayUncoveredReason {
    ReplayUncoveredReason { kind, detail }
}

/// Why a classified native shape is not executed, in one precise
/// phrase. Covered shapes (strict-verified Ed25519, loader
/// `Write`) never reach this.
fn native_unmodelled_phrase(program: NativeProgram) -> &'static str {
    match program {
        NativeProgram::Secp256k1Precompile => {
            "no secp256k1/keccak verification primitive in this crate; \
             shape classification only, signature not verified"
        }
        NativeProgram::Ed25519Precompile => "outside the covered strict-verified shape",
        NativeProgram::BpfLoaderUpgradeable => {
            "loader state transition not modelled (only Write is)"
        }
        NativeProgram::Vote => {
            "vote shape outside the covered subset (voting/tower-sync, \
             voter rotation, initialization, and V4 state not modelled)"
        }
        NativeProgram::Stake => {
            "stake shape outside the covered subset (epoch/stake-history/vote state not modelled)"
        }
        NativeProgram::Config => "config store state transition not modelled",
        NativeProgram::AddressLookupTable => "outside the covered strict ALT shape",
    }
}

/// Summarize instructions and collect the per-instruction coverage
/// reasons shared by every wire format: undecodable System data,
/// Memo instructions outside the covered shape, native/precompile
/// instructions outside the covered native shapes, and programs
/// outside System/Compute-Budget/Memo-v2/native. Also returns the
/// Memo and covered-native instruction counts charged the
/// 200,000-CU allocation bound, for the caller's limit/fee checks.
/// Compute-budget validity and the allocation-bound limit check
/// are format-specific (legacy/v0 collect-and-resolve, v1 config)
/// and handled by the caller. Memo validity (UTF-8, signer
/// accounts) and loader-`Write` account state are execution
/// outcomes, not coverage: an invalid covered-shape memo or a
/// `Write` against a wrong/absent buffer execution-fails with
/// the fee. Ed25519 is the exception: coverage requires strict
/// verification to pass at classification, because a strict
/// failure does not prove canonical failure (see module docs).
fn classify_instructions(
    instructions: &[([u8; 32], &[u8], usize)],
) -> (
    Vec<InstructionSummary>,
    Vec<ReplayUncoveredReason>,
    usize,
    usize,
    usize,
    usize,
    BTreeSet<usize>,
) {
    let all_datas: Vec<&[u8]> = instructions.iter().map(|(_, data, _)| *data).collect();
    let mut summaries = Vec::new();
    let mut reasons = Vec::new();
    let mut memo_bound_count = 0usize;
    let mut native_bound_count = 0usize;
    let mut native_bound_ixs = 0usize;
    let mut token_bound_count = 0usize;
    let mut verified_ed25519: BTreeSet<usize> = BTreeSet::new();
    for (ix_index, (program_id, data, account_count)) in instructions.iter().enumerate() {
        let (program_id, data, account_count) = (*program_id, *data, *account_count);
        if program_id == SYSTEM_PROGRAM_ID {
            let (kind, covered_shape) = match SystemInstruction::decode(data) {
                Ok(ix) => (system_instruction_kind(&ix).to_string(), true),
                Err(error) => {
                    reasons.push(reason(
                        ReplayUncoveredKind::UnsupportedSystemInstruction,
                        format!("instruction {ix_index}: {error}"),
                    ));
                    ("system-undecodable".to_string(), false)
                }
            };
            summaries.push(InstructionSummary {
                index: ix_index,
                program_id,
                kind,
                covered_shape,
            });
        } else if is_compute_budget_program(&program_id) {
            // Validity is format-specific handling in the caller.
            let (kind, covered_shape) = match parse_instruction(data) {
                Ok(ix) => (compute_budget_kind_label(ix.kind()).to_string(), true),
                Err(_) => ("compute-budget-undecodable".to_string(), false),
            };
            summaries.push(InstructionSummary {
                index: ix_index,
                program_id,
                kind,
                covered_shape,
            });
        } else if is_memo_program(&program_id) {
            let mut covered_shape = true;
            if memo_covered_shape(data, account_count).is_ok() {
                // Only a shape-covered Memo is charged the allocation
                // bound; an already-uncovered Memo must not also
                // collect a spurious below-bound reason.
                memo_bound_count += 1;
            }
            if let Err(error) = memo_covered_shape(data, account_count) {
                covered_shape = false;
                reasons.push(reason(
                    ReplayUncoveredKind::UnsupportedMemoShape,
                    format!("instruction {ix_index}: {error}"),
                ));
            }
            summaries.push(InstructionSummary {
                index: ix_index,
                program_id,
                kind: if std::str::from_utf8(data).is_ok() {
                    "memo".to_string()
                } else {
                    "memo-invalid-utf8".to_string()
                },
                covered_shape,
            });
        } else if is_spl_token_program(&program_id) {
            // Covered candidate by data only; the exact
            // positional account shape is checked by the caller
            // once resolved keys exist
            // (token_account_shape_reasons), which unmarks and
            // un-counts failures. Variants whose transition is
            // not modelled are uncovered here, named.
            let (kind, covered_shape) = match decode_spl_token_instruction(data) {
                Ok(ix) if token_instruction_executable(&ix) => {
                    token_bound_count += 1;
                    (ix.as_str().to_string(), true)
                }
                Ok(ix) => {
                    reasons.push(reason(
                        ReplayUncoveredKind::UnsupportedTokenShape,
                        format!(
                            "instruction {ix_index}: {} execution is not modelled \
                             in the covered subset; not executed",
                            ix.as_str()
                        ),
                    ));
                    (ix.as_str().to_string(), false)
                }
                Err(error) => {
                    reasons.push(reason(
                        ReplayUncoveredKind::UnsupportedTokenShape,
                        format!("instruction {ix_index}: {error}; not executed"),
                    ));
                    ("spl-token-malformed".to_string(), false)
                }
            };
            summaries.push(InstructionSummary {
                index: ix_index,
                program_id,
                kind,
                covered_shape,
            });
        } else if let Some(program) = NativeProgram::from_program_id(&program_id) {
            let reasons_before = reasons.len();
            let kind = match classify_native_instruction(&program_id, data) {
                Ok(Some(class)) => {
                    let label = class.label();
                    match class {
                        NativeInstructionClass::Ed25519 {
                            signature_count, ..
                        } => {
                            if account_count != 0 {
                                reasons.push(reason(
                                    ReplayUncoveredKind::UnsupportedNativeShape,
                                    format!(
                                        "instruction {ix_index}: {label} with \
                                         {account_count} accounts is outside the \
                                         covered shape (exactly 0 accounts); \
                                         not executed"
                                    ),
                                ));
                            } else if signature_count > MAX_COVERED_ED25519_ENTRIES
                                || data.len() > MAX_COVERED_ED25519_DATA_BYTES
                            {
                                reasons.push(reason(
                                    ReplayUncoveredKind::UnsupportedNativeShape,
                                    format!(
                                        "instruction {ix_index}: {label} with \
                                         {signature_count} entries / {} data bytes \
                                         exceeds covered Ed25519 caps \
                                         ({MAX_COVERED_ED25519_ENTRIES} entries, \
                                         {MAX_COVERED_ED25519_DATA_BYTES} bytes); \
                                         not executed",
                                        data.len()
                                    ),
                                ));
                            } else if signature_count == 0 {
                                reasons.push(reason(
                                    ReplayUncoveredKind::UnsupportedNativeShape,
                                    format!(
                                        "instruction {ix_index}: {label} with \
                                         zero entries is outside the covered \
                                         shape; not executed"
                                    ),
                                ));
                            } else {
                                match verify_ed25519_instruction(data, &all_datas, ix_index) {
                                    Ok(_) => {
                                        // Bound scales per entry.
                                        native_bound_count += signature_count;
                                        native_bound_ixs += 1;
                                        verified_ed25519.insert(ix_index);
                                    }
                                    Err(error) => reasons.push(reason(
                                        ReplayUncoveredKind::UnsupportedNativeShape,
                                        format!(
                                            "instruction {ix_index}: {label} did \
                                             not strict-verify ({error}); strict \
                                             rejection is not a canonical \
                                             verdict, so it is not executed"
                                        ),
                                    )),
                                }
                            }
                        }
                        NativeInstructionClass::BpfLoaderUpgradeable(
                            BpfLoaderInstruction::Write { .. },
                        ) => {
                            if account_count != 2 {
                                reasons.push(reason(
                                    ReplayUncoveredKind::UnsupportedNativeShape,
                                    format!(
                                        "instruction {ix_index}: {label} with \
                                         {account_count} accounts is outside the \
                                         covered shape (exactly [buffer, \
                                         authority]); not executed"
                                    ),
                                ));
                            } else {
                                native_bound_count += 1;
                                native_bound_ixs += 1;
                            }
                        }
                        NativeInstructionClass::Stake { .. } => {
                            // Covered candidate by data only; the
                            // exact positional account shape is
                            // checked by the caller once resolved
                            // keys exist (stake_account_shape_reasons),
                            // which unmarks and un-counts failures.
                            // Non-covered kinds (delegate, withdraw,
                            // withdrawer rotation, ...) are uncovered
                            // here with the named reason.
                            match stake_covered_data_shape(data) {
                                Ok(_) => {
                                    native_bound_count += 1;
                                    native_bound_ixs += 1;
                                }
                                Err(error) => reasons.push(reason(
                                    ReplayUncoveredKind::UnsupportedNativeShape,
                                    format!("instruction {ix_index}: {error}"),
                                )),
                            }
                        }
                        NativeInstructionClass::Vote { .. } => {
                            // Covered candidate by data only; the
                            // exact positional account shape is
                            // checked by the caller once resolved
                            // keys exist (vote_account_shape_reasons),
                            // which unmarks and un-counts failures.
                            // Non-covered kinds (voting/tower-sync,
                            // voter rotation, initialization, V4
                            // shapes, ...) are uncovered here with
                            // the named reason.
                            match decode_vote_covered(data) {
                                Ok(_) => {
                                    native_bound_count += 1;
                                    native_bound_ixs += 1;
                                }
                                Err(error) => reasons.push(reason(
                                    ReplayUncoveredKind::UnsupportedNativeShape,
                                    format!("instruction {ix_index}: {error}"),
                                )),
                            }
                        }
                        NativeInstructionClass::AddressLookupTable(_) => {
                            // Covered shape tentatively: exact
                            // account list + slot context are
                            // checked by the caller once resolved
                            // keys exist (alt_account_shape_reasons),
                            // which unmarks and un-counts failures.
                            native_bound_count += 1;
                            native_bound_ixs += 1;
                        }
                        other => {
                            reasons.push(reason(
                                ReplayUncoveredKind::UnsupportedNativeShape,
                                format!(
                                    "instruction {ix_index}: {label} execution \
                                     semantics not modelled ({}); not executed",
                                    native_unmodelled_phrase(other.program())
                                ),
                            ));
                        }
                    }
                    label
                }
                Ok(None) => unreachable!("program id matched a modelled native program"),
                Err(error) => {
                    reasons.push(reason(
                        ReplayUncoveredKind::UnsupportedNativeShape,
                        format!(
                            "instruction {ix_index}: {} malformed shape \
                             ({error}); not executed",
                            program.as_str()
                        ),
                    ));
                    format!("{}:malformed-shape", program.as_str())
                }
            };
            summaries.push(InstructionSummary {
                index: ix_index,
                program_id,
                kind,
                covered_shape: reasons.len() == reasons_before,
            });
        } else if let Some(additional) = AdditionalNativeProgram::from_program_id(&program_id) {
            // Known native, not an unknown app program.
            reasons.push(reason(
                ReplayUncoveredKind::UnsupportedNativeShape,
                format!(
                    "instruction {ix_index}: {} execution semantics not \
                     modelled ({}); not executed",
                    additional.as_str(),
                    additional.uncovered_reason()
                ),
            ));
            summaries.push(InstructionSummary {
                index: ix_index,
                program_id,
                kind: additional.as_str().to_string(),
                covered_shape: false,
            });
        } else {
            reasons.push(reason(
                ReplayUncoveredKind::UnsupportedProgram,
                format!(
                    "instruction {ix_index}: unsupported program {}",
                    encode_hex(&program_id)
                ),
            ));
            summaries.push(InstructionSummary {
                index: ix_index,
                program_id,
                kind: "other-program".to_string(),
                covered_shape: false,
            });
        }
    }
    (
        summaries,
        reasons,
        memo_bound_count,
        native_bound_count,
        native_bound_ixs,
        token_bound_count,
        verified_ed25519,
    )
}

/// Account-aware memo covered shape, checked once resolved
/// keys exist: duplicate memo accounts are uncovered. Writable
/// memo accounts stay covered deliberately: memo execution here is
/// validate-only (no state effect regardless of writable flag, the
/// canonical payer-signer shape is writable), and the allocation
/// bound already caps account count at the covered maximum.
/// Returns (reasons, instruction indices to unmark).
fn memo_account_shape_reasons(
    instructions: &[([u8; 32], &[u8], Vec<usize>)],
    keys: &[[u8; 32]],
    writable: &[bool],
) -> (Vec<ReplayUncoveredReason>, Vec<usize>) {
    let mut reasons = Vec::new();
    let mut bad = Vec::new();
    for (ix_index, (program_id, data, indices)) in instructions.iter().enumerate() {
        if !is_memo_program(program_id) {
            continue;
        }
        let accounts: Vec<([u8; 32], bool)> = indices
            .iter()
            .filter_map(|i| Some((*keys.get(*i)?, *writable.get(*i)?)))
            .collect();
        if accounts.len() != indices.len() {
            continue; // resolution failure already reported
        }
        // Duplicate check first: the helper reports writable
        // before duplicate, and writable alone stays covered.
        let has_duplicate = accounts
            .iter()
            .enumerate()
            .any(|(i, (key, _))| accounts[..i].iter().any(|(k, _)| k == key));
        if has_duplicate {
            reasons.push(reason(
                ReplayUncoveredKind::UnsupportedMemoShape,
                format!("instruction {ix_index}: memo covered shape rejects duplicate accounts"),
            ));
            bad.push(ix_index);
        } else if let Err(error) = memo_covered_shape_accounts(data, &accounts) {
            let text = error.to_string();
            if text.contains("duplicate") {
                reasons.push(reason(
                    ReplayUncoveredKind::UnsupportedMemoShape,
                    format!("instruction {ix_index}: {error}"),
                ));
                bad.push(ix_index);
            }
        }
    }
    (reasons, bad)
}

/// Account-aware ALT covered shape, checked once resolved keys
/// exist: strict data + positional accounts, slot context present
/// for every instruction except freeze, and SlotHashes present
/// for create/close. Failures are uncovered
/// (`unsupported-native-shape`), never executed on a guessed slot.
/// Returns (reasons, instruction indices to unmark/un-count).
fn alt_account_shape_reasons(
    instructions: &[([u8; 32], &[u8], Vec<usize>)],
    keys: &[[u8; 32]],
    signer_flags: &[bool],
    writable: &[bool],
    alt_context: Option<&AltContext>,
) -> (Vec<ReplayUncoveredReason>, Vec<usize>) {
    let mut reasons = Vec::new();
    let mut bad = Vec::new();
    for (ix_index, (program_id, data, indices)) in instructions.iter().enumerate() {
        if *program_id != ALT_PROGRAM_ID {
            continue;
        }
        let metas: Vec<NativeAccountMeta> = indices
            .iter()
            .filter_map(|i| {
                Some(NativeAccountMeta::new(
                    *keys.get(*i)?,
                    *signer_flags.get(*i)?,
                    *writable.get(*i)?,
                ))
            })
            .collect();
        if metas.len() != indices.len() {
            continue; // resolution failure already reported
        }
        let model = match validate_lookup_table_accounts_strict(data, &metas) {
            Ok(model) => model,
            Err(error) => {
                reasons.push(reason(
                    ReplayUncoveredKind::UnsupportedNativeShape,
                    format!(
                        "instruction {ix_index}: address lookup table shape \
                         outside the covered strict subset ({error}); not executed"
                    ),
                ));
                bad.push(ix_index);
                continue;
            }
        };
        let (needs_slot, needs_hashes) = match model {
            LookupTableStrictModel::Create { .. } => (true, true),
            LookupTableStrictModel::Extend { .. } => (true, false),
            LookupTableStrictModel::Unit { kind } => match kind {
                AddressLookupTableInstruction::FreezeLookupTable => (false, false),
                AddressLookupTableInstruction::DeactivateLookupTable => (true, false),
                AddressLookupTableInstruction::CloseLookupTable => (true, true),
                AddressLookupTableInstruction::CreateLookupTable { .. }
                | AddressLookupTableInstruction::ExtendLookupTable { .. } => {
                    unreachable!("create/extend decode to their own variants")
                }
            },
        };
        if needs_slot && alt_context.is_none() {
            reasons.push(reason(
                ReplayUncoveredKind::UnsupportedNativeShape,
                format!(
                    "instruction {ix_index}: address lookup table instruction \
                     needs a slot context, none supplied; not executed"
                ),
            ));
            bad.push(ix_index);
        } else if needs_hashes && alt_context.is_some_and(|ctx| ctx.slot_hashes.is_none()) {
            reasons.push(reason(
                ReplayUncoveredKind::UnsupportedNativeShape,
                format!(
                    "instruction {ix_index}: address lookup table create/close \
                     needs the slot hashes set, none supplied; not executed"
                ),
            ));
            bad.push(ix_index);
        }
    }
    (reasons, bad)
}

/// Account-aware Stake covered shape, checked once resolved keys
/// exist: exact positional accounts, pinned sysvars, required
/// signer/writable flags, no extra accounts. Only provisional
/// covered-shape Stake instructions are checked, so an already
/// uncovered Stake kind does not collect a second reason.
/// Returns (reasons, instruction indices to unmark/un-count).
fn stake_account_shape_reasons(
    instructions: &[([u8; 32], &[u8], Vec<usize>)],
    summaries: &[InstructionSummary],
    keys: &[[u8; 32]],
    signer_flags: &[bool],
    writable: &[bool],
) -> (Vec<ReplayUncoveredReason>, Vec<usize>) {
    let mut reasons = Vec::new();
    let mut bad = Vec::new();
    for (ix_index, (program_id, data, indices)) in instructions.iter().enumerate() {
        if !is_stake_program(program_id)
            || !summaries
                .get(ix_index)
                .is_some_and(|summary| summary.covered_shape)
        {
            continue;
        }
        let metas: Vec<AccountMeta> = indices
            .iter()
            .filter_map(|i| {
                Some(AccountMeta {
                    id: *keys.get(*i)?,
                    is_signer: *signer_flags.get(*i)?,
                    is_writable: *writable.get(*i)?,
                })
            })
            .collect();
        if metas.len() != indices.len() {
            continue; // resolution failure already reported
        }
        if let Err(error) = stake_covered_shape(data, &metas) {
            reasons.push(reason(
                ReplayUncoveredKind::UnsupportedNativeShape,
                format!("instruction {ix_index}: {error}"),
            ));
            bad.push(ix_index);
        }
    }
    (reasons, bad)
}

/// Account-aware Vote covered shape, checked once resolved keys
/// exist: exact positional accounts, pinned clock sysvar,
/// required signer/writable flags, no extra accounts. Only
/// provisional covered-shape Vote instructions are checked, so
/// an already uncovered Vote kind does not collect a second
/// reason. Returns (reasons, instruction indices to
/// unmark/un-count).
fn vote_account_shape_reasons(
    instructions: &[([u8; 32], &[u8], Vec<usize>)],
    summaries: &[InstructionSummary],
    keys: &[[u8; 32]],
    signer_flags: &[bool],
    writable: &[bool],
) -> (Vec<ReplayUncoveredReason>, Vec<usize>) {
    let mut reasons = Vec::new();
    let mut bad = Vec::new();
    for (ix_index, (program_id, data, indices)) in instructions.iter().enumerate() {
        if !is_vote_program(program_id)
            || !summaries
                .get(ix_index)
                .is_some_and(|summary| summary.covered_shape)
        {
            continue;
        }
        let metas: Vec<AccountMeta> = indices
            .iter()
            .filter_map(|i| {
                Some(AccountMeta {
                    id: *keys.get(*i)?,
                    is_signer: *signer_flags.get(*i)?,
                    is_writable: *writable.get(*i)?,
                })
            })
            .collect();
        if metas.len() != indices.len() {
            continue; // resolution failure already reported
        }
        if let Err(error) = vote_covered_shape(data, &metas) {
            reasons.push(reason(
                ReplayUncoveredKind::UnsupportedNativeShape,
                format!("instruction {ix_index}: {error}"),
            ));
            bad.push(ix_index);
        }
    }
    (reasons, bad)
}

/// Account-aware SPL Token covered shape, checked once resolved
/// keys exist: exact positional accounts, required writable
/// flags, pinned rent sysvar, authority signer-or-multisig form
/// (`shc_core::token_program::token_covered_shape`). Only
/// provisional covered-shape Token instructions are checked, so
/// an already uncovered Token variant does not collect a second
/// reason. Returns (reasons, instruction indices to
/// unmark/un-count).
fn token_account_shape_reasons(
    instructions: &[([u8; 32], &[u8], Vec<usize>)],
    summaries: &[InstructionSummary],
    keys: &[[u8; 32]],
    signer_flags: &[bool],
    writable: &[bool],
) -> (Vec<ReplayUncoveredReason>, Vec<usize>) {
    let mut reasons = Vec::new();
    let mut bad = Vec::new();
    for (ix_index, (program_id, data, indices)) in instructions.iter().enumerate() {
        if !is_spl_token_program(program_id)
            || !summaries
                .get(ix_index)
                .is_some_and(|summary| summary.covered_shape)
        {
            continue;
        }
        let metas: Vec<AccountMeta> = indices
            .iter()
            .filter_map(|i| {
                Some(AccountMeta {
                    id: *keys.get(*i)?,
                    is_signer: *signer_flags.get(*i)?,
                    is_writable: *writable.get(*i)?,
                })
            })
            .collect();
        if metas.len() != indices.len() {
            continue; // resolution failure already reported
        }
        if let Err(error) = token_covered_shape(data, &metas) {
            reasons.push(reason(
                ReplayUncoveredKind::UnsupportedTokenShape,
                format!("instruction {ix_index}: {error}"),
            ));
            bad.push(ix_index);
        }
    }
    (reasons, bad)
}

/// Allocation-bound limit reasons, when an enforced limit is below
/// the bound for the transaction's covered Memo / native
/// instructions plus exact 150-CU costs for the rest. `None`
/// limit (legacy/v0 without compute-budget instructions) needs no
/// check: no limit is enforced in execution either. One reason
/// per bound kind present, so Memo and native counts stay
/// separately visible.
fn allocation_limit_reasons(
    memo_bound_count: usize,
    native_bound_units: usize,
    native_bound_ixs: usize,
    token_bound_count: usize,
    total_instructions: usize,
    enforced_limit: Option<u32>,
) -> Vec<ReplayUncoveredReason> {
    // Bound units scale per Ed25519 entry; bound
    // instructions are what remains for exact-cost counting.
    let bound_units = memo_bound_count + native_bound_units + token_bound_count;
    let bound_ixs = memo_bound_count + native_bound_ixs + token_bound_count;
    if bound_units == 0 {
        return Vec::new();
    }
    let Some(limit) = enforced_limit else {
        return Vec::new();
    };
    let minimum = MEMO_COVERED_COMPUTE_UNIT_ALLOCATION
        .saturating_mul(bound_units as u64)
        .saturating_add(150u64.saturating_mul(total_instructions.saturating_sub(bound_ixs) as u64));
    if u64::from(limit) >= minimum {
        return Vec::new();
    }
    let mut reasons = Vec::new();
    if memo_bound_count > 0 {
        reasons.push(reason(
            ReplayUncoveredKind::UnsupportedMemoShape,
            format!(
                "compute unit limit {limit} is below the covered Memo \
                 allocation bound {minimum}; Memo metering is unmodelled"
            ),
        ));
    }
    if native_bound_units > 0 {
        reasons.push(reason(
            ReplayUncoveredKind::UnsupportedNativeShape,
            format!(
                "compute unit limit {limit} is below the covered native \
                 allocation bound {minimum}; native/precompile metering \
                 is unmodelled"
            ),
        ));
    }
    if token_bound_count > 0 {
        reasons.push(reason(
            ReplayUncoveredKind::UnsupportedTokenShape,
            format!(
                "compute unit limit {limit} is below the covered SPL Token \
                 allocation bound {minimum}; Token metering is unmodelled"
            ),
        ));
    }
    reasons
}

/// Unmark bound instructions whose allocation-limit (or priced
/// native default-limit) reason made the transaction uncovered, so
/// `covered_shape` and `uncovered_program_counts` name that gap
/// instead of presenting the instruction as covered in context.
fn unmark_bound_instructions(
    instructions: &mut [InstructionSummary],
    memo_gap: bool,
    native_gap: bool,
    token_gap: bool,
) {
    for ix in instructions.iter_mut() {
        if (token_gap && is_spl_token_program(&ix.program_id))
            || (memo_gap && is_memo_program(&ix.program_id))
            || (native_gap
                && (ix.program_id == ED25519_PROGRAM_ID
                    || ix.program_id == BPF_LOADER_UPGRADEABLE_PROGRAM_ID
                    || ix.program_id == ALT_PROGRAM_ID
                    || ix.program_id == STAKE_PROGRAM_ID
                    || ix.program_id == VOTE_PROGRAM_ID))
        {
            ix.covered_shape = false;
        }
    }
}

/// Classify (and, when covered, prepare) one v1 transaction. Mirrors
/// `shc_core::pipeline`'s v1 conversion: inline addresses, config
/// fee/limits with the same local maxima, compute-budget
/// instructions ignored as no-ops (not even parsed).
fn prepare_v1(index: usize, wire_bytes: &[u8], alt_context: Option<&AltContext>) -> PreparedTx {
    let tx = match sanitize_v1_transaction(wire_bytes) {
        Ok(tx) => tx,
        Err(error) => {
            return uncovered(
                index,
                ReplayTxVersion::V1,
                vec![reason(
                    ReplayUncoveredKind::MalformedWire,
                    format!("v1 transaction failed sanitization: {error}"),
                )],
                Vec::new(),
            );
        }
    };
    let message = &tx.message;
    let ix_infos: Vec<([u8; 32], &[u8], usize)> = message
        .instructions
        .iter()
        .map(|ix| {
            (
                message.addresses[ix.program_account_index as usize],
                ix.data.as_slice(),
                ix.account_indices.len(),
            )
        })
        .collect();
    let (
        mut instructions,
        mut reasons,
        mut memo_bound_count,
        mut native_bound_count,
        mut native_bound_ixs,
        mut token_bound_count,
        verified_ed25519,
    ) = classify_instructions(&ix_infos);
    // V1 compute-budget instructions are ignored no-ops (not even
    // parsed), so even undecodable data is a covered shape here.
    for ix in instructions.iter_mut() {
        if is_compute_budget_program(&ix.program_id) {
            ix.covered_shape = true;
        }
    }
    {
        let memo_ixs: Vec<([u8; 32], &[u8], Vec<usize>)> = message
            .instructions
            .iter()
            .map(|ix| {
                (
                    message.addresses[ix.program_account_index as usize],
                    ix.data.as_slice(),
                    ix.account_indices.iter().map(|i| *i as usize).collect(),
                )
            })
            .collect();
        let writable: Vec<bool> = (0..message.addresses.len())
            .map(|i| message.is_writable_index(i))
            .collect();
        let (memo_reasons, bad) =
            memo_account_shape_reasons(&memo_ixs, &message.addresses, &writable);
        reasons.extend(memo_reasons);
        for i in bad {
            if instructions[i].covered_shape {
                memo_bound_count = memo_bound_count.saturating_sub(1);
            }
            instructions[i].covered_shape = false;
        }
    }

    {
        let alt_ixs: Vec<([u8; 32], &[u8], Vec<usize>)> = message
            .instructions
            .iter()
            .map(|ix| {
                (
                    message.addresses[ix.program_account_index as usize],
                    ix.data.as_slice(),
                    ix.account_indices.iter().map(|i| *i as usize).collect(),
                )
            })
            .collect();
        let writable: Vec<bool> = (0..message.addresses.len())
            .map(|i| message.is_writable_index(i))
            .collect();
        let signer_flags: Vec<bool> = (0..message.addresses.len())
            .map(|i| message.is_signer_index(i))
            .collect();
        let (alt_reasons, bad) = alt_account_shape_reasons(
            &alt_ixs,
            &message.addresses,
            &signer_flags,
            &writable,
            alt_context,
        );
        reasons.extend(alt_reasons);
        for i in bad {
            if instructions[i].covered_shape {
                native_bound_count = native_bound_count.saturating_sub(1);
                native_bound_ixs = native_bound_ixs.saturating_sub(1);
            }
            instructions[i].covered_shape = false;
        }
    }

    {
        let stake_ixs: Vec<([u8; 32], &[u8], Vec<usize>)> = message
            .instructions
            .iter()
            .map(|ix| {
                (
                    message.addresses[ix.program_account_index as usize],
                    ix.data.as_slice(),
                    ix.account_indices.iter().map(|i| *i as usize).collect(),
                )
            })
            .collect();
        let writable: Vec<bool> = (0..message.addresses.len())
            .map(|i| message.is_writable_index(i))
            .collect();
        let signer_flags: Vec<bool> = (0..message.addresses.len())
            .map(|i| message.is_signer_index(i))
            .collect();
        let (stake_reasons, bad) = stake_account_shape_reasons(
            &stake_ixs,
            &instructions,
            &message.addresses,
            &signer_flags,
            &writable,
        );
        reasons.extend(stake_reasons);
        for i in bad {
            if instructions[i].covered_shape {
                native_bound_count = native_bound_count.saturating_sub(1);
                native_bound_ixs = native_bound_ixs.saturating_sub(1);
            }
            instructions[i].covered_shape = false;
        }
    }

    {
        let vote_ixs: Vec<([u8; 32], &[u8], Vec<usize>)> = message
            .instructions
            .iter()
            .map(|ix| {
                (
                    message.addresses[ix.program_account_index as usize],
                    ix.data.as_slice(),
                    ix.account_indices.iter().map(|i| *i as usize).collect(),
                )
            })
            .collect();
        let writable: Vec<bool> = (0..message.addresses.len())
            .map(|i| message.is_writable_index(i))
            .collect();
        let signer_flags: Vec<bool> = (0..message.addresses.len())
            .map(|i| message.is_signer_index(i))
            .collect();
        let (vote_reasons, bad) = vote_account_shape_reasons(
            &vote_ixs,
            &instructions,
            &message.addresses,
            &signer_flags,
            &writable,
        );
        reasons.extend(vote_reasons);
        for i in bad {
            if instructions[i].covered_shape {
                native_bound_count = native_bound_count.saturating_sub(1);
                native_bound_ixs = native_bound_ixs.saturating_sub(1);
            }
            instructions[i].covered_shape = false;
        }
    }

    {
        let token_ixs: Vec<([u8; 32], &[u8], Vec<usize>)> = message
            .instructions
            .iter()
            .map(|ix| {
                (
                    message.addresses[ix.program_account_index as usize],
                    ix.data.as_slice(),
                    ix.account_indices.iter().map(|i| *i as usize).collect(),
                )
            })
            .collect();
        let writable: Vec<bool> = (0..message.addresses.len())
            .map(|i| message.is_writable_index(i))
            .collect();
        let signer_flags: Vec<bool> = (0..message.addresses.len())
            .map(|i| message.is_signer_index(i))
            .collect();
        let (token_reasons, bad) = token_account_shape_reasons(
            &token_ixs,
            &instructions,
            &message.addresses,
            &signer_flags,
            &writable,
        );
        reasons.extend(token_reasons);
        for i in bad {
            if instructions[i].covered_shape {
                token_bound_count = token_bound_count.saturating_sub(1);
            }
            instructions[i].covered_shape = false;
        }
    }

    // Config bounds and fee, exactly the pipeline's local maxima.
    let config = message.config;
    if let Some(limit) = config.compute_unit_limit
        && limit > compute_budget::MAX_COMPUTE_UNIT_LIMIT
    {
        reasons.push(reason(
            ReplayUncoveredKind::InvalidTransactionConfig,
            format!(
                "v1 compute unit limit {limit} exceeds local maximum {}",
                compute_budget::MAX_COMPUTE_UNIT_LIMIT
            ),
        ));
    }
    if let Some(limit) = config.loaded_accounts_data_size_limit
        && limit > compute_budget::MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES
    {
        reasons.push(reason(
            ReplayUncoveredKind::InvalidTransactionConfig,
            format!(
                "v1 loaded accounts data size limit {limit} exceeds local maximum {}",
                compute_budget::MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES
            ),
        ));
    }
    let fee = compute_budget::BASE_FEE_PER_SIGNATURE
        .checked_mul(tx.signatures.len() as u64)
        .and_then(|base| base.checked_add(config.effective_priority_fee_lamports()));
    let fee = match fee {
        Some(fee) => fee,
        None => {
            reasons.push(reason(
                ReplayUncoveredKind::InvalidTransactionConfig,
                "v1 total fee overflows u64 lamports".to_string(),
            ));
            0
        }
    };

    let allocation_reasons = allocation_limit_reasons(
        memo_bound_count,
        native_bound_count,
        native_bound_ixs,
        token_bound_count,
        message.instructions.len(),
        Some(config.effective_compute_unit_limit()),
    );
    unmark_bound_instructions(
        &mut instructions,
        allocation_reasons
            .iter()
            .any(|r| r.kind == ReplayUncoveredKind::UnsupportedMemoShape),
        allocation_reasons
            .iter()
            .any(|r| r.kind == ReplayUncoveredKind::UnsupportedNativeShape),
        allocation_reasons
            .iter()
            .any(|r| r.kind == ReplayUncoveredKind::UnsupportedTokenShape),
    );
    reasons.extend(allocation_reasons);

    let classification = ReplayTxClassification {
        index,
        version: ReplayTxVersion::V1,
        reasons,
        instructions,
        lookup_tables_referenced: Vec::new(),
        lookup_tables_missing: Vec::new(),
    };
    // Same domain-separated id as the pipeline, so duplicate
    // detection agrees across formats and cannot alias legacy/v0.
    let tx_id = match tx.signatures.first() {
        Some(first) => hash_domain(b"shc/wire-v1-tx-id/v1", &[first, &message.message_bytes]),
        None => hash_domain(b"shc/wire-v1-tx-id/v1", &[&[], &message.message_bytes]),
    };
    let signatures_valid = message
        .signer_addresses()
        .iter()
        .zip(tx.signatures.iter())
        .all(|(key, sig)| verify_signature(key, sig, &message.message_bytes));
    let route = RouteShape {
        keys: message.addresses.clone(),
        signer_flags: (0..message.addresses.len())
            .map(|i| message.is_signer_index(i))
            .collect(),
        writable: (0..message.addresses.len())
            .map(|i| message.is_writable_index(i))
            .collect(),
        instructions: message
            .instructions
            .iter()
            .map(|ix| ExecIx {
                program: message.addresses[ix.program_account_index as usize],
                account_indices: ix.account_indices.iter().map(|i| *i as usize).collect(),
                data: ix.data.clone(),
            })
            .collect(),
        fee_payer: message.fee_payer(),
        fee,
        verified_ed25519: verified_ed25519.clone(),
    };
    if !classification.covered() {
        return PreparedTx {
            classification,
            exec: None,
            route: Some(route),
            tx_id: Some(tx_id),
            signatures_valid,
        };
    }
    let exec = ExecTx {
        tx_id,
        fee_payer: message.fee_payer(),
        signers: message
            .signer_addresses()
            .iter()
            .copied()
            .zip(tx.signatures.iter().copied())
            .collect(),
        message_bytes: message.message_bytes.clone(),
        keys: message.addresses.clone(),
        signer_flags: (0..message.addresses.len())
            .map(|i| message.is_signer_index(i))
            .collect(),
        writable: (0..message.addresses.len())
            .map(|i| message.is_writable_index(i))
            .collect(),
        instructions: message
            .instructions
            .iter()
            .map(|ix| ExecIx {
                program: message.addresses[ix.program_account_index as usize],
                account_indices: ix.account_indices.iter().map(|i| *i as usize).collect(),
                data: ix.data.clone(),
            })
            .collect(),
        fee,
        // Absent config limits mean 0 in v1 (pipeline semantics), so
        // both limits are always enforced for v1.
        compute_unit_limit: Some(config.effective_compute_unit_limit()),
        loaded_accounts_data_size_limit: Some(config.effective_loaded_accounts_data_size_limit()),
        verified_ed25519,
        alt_context: alt_context.cloned(),
    };
    PreparedTx {
        classification,
        exec: Some(exec),
        route: Some(route),
        tx_id: Some(tx_id),
        signatures_valid,
    }
}

/// Classify (and, when covered, prepare) one transaction against the
/// bundle's declared lookup tables. See the module docs for the exact
/// covered subset. Every applicable reason is collected in
/// deterministic order: lookup resolution first (it decides whether
/// account indices mean anything), then per-instruction reasons in
/// instruction order, then compute-budget/config resolution.
fn prepare_tx(
    index: usize,
    wire_bytes: &[u8],
    lookups: &BTreeMap<[u8; 32], Vec<[u8; 32]>>,
    invalid_tables: &BTreeSet<[u8; 32]>,
    alt_context: Option<&AltContext>,
) -> PreparedTx {
    // v1 first: its envelope differs (version byte first, signatures
    // last), so the legacy/v0 sanitizer would only call it malformed.
    match detect_transaction_version(wire_bytes) {
        Ok(DetectedVersion::V1) => return prepare_v1(index, wire_bytes, alt_context),
        Ok(_) => {}
        Err(error) => {
            return uncovered(
                index,
                ReplayTxVersion::Unknown,
                vec![reason(
                    ReplayUncoveredKind::MalformedWire,
                    format!("version detection failed: {error}"),
                )],
                Vec::new(),
            );
        }
    }

    let sanitized = match sanitize_transaction(wire_bytes) {
        Ok(tx) => tx,
        Err(error) => {
            let kind = match error {
                SanitizeError::UnsupportedVersion(_) => ReplayUncoveredKind::UnsupportedVersion,
                _ => ReplayUncoveredKind::MalformedWire,
            };
            let version = match error {
                SanitizeError::UnsupportedVersion(_) => ReplayTxVersion::Unknown,
                _ => ReplayTxVersion::Unknown,
            };
            return uncovered(
                index,
                version,
                vec![reason(kind, error.to_string())],
                Vec::new(),
            );
        }
    };
    let version = match sanitized.message.version {
        MessageVersion::Legacy => ReplayTxVersion::Legacy,
        MessageVersion::V0 => ReplayTxVersion::V0,
    };

    // Instruction summaries need only static keys (program indices are
    // static by sanitizer rule), so they exist even if lookup
    // resolution then fails.
    let ix_infos: Vec<([u8; 32], &[u8], usize)> = sanitized
        .message
        .instructions
        .iter()
        .map(|ix| {
            (
                sanitized.message.account_keys[ix.program_id_index as usize],
                ix.data.as_slice(),
                ix.account_indices.len(),
            )
        })
        .collect();
    let (
        mut instructions,
        mut reasons,
        mut memo_bound_count,
        mut native_bound_count,
        mut native_bound_ixs,
        mut token_bound_count,
        verified_ed25519,
    ) = classify_instructions(&ix_infos);

    // Compute-budget validity decides the fee and the model limits,
    // so it is part of coverage, checked over the whole transaction
    // exactly as the pipeline resolves it. Without compute-budget
    // instructions the pipeline enforces no model limit.
    let has_compute_budget = sanitized.message.instructions.iter().any(|ix| {
        is_compute_budget_program(&sanitized.message.account_keys[ix.program_id_index as usize])
    });
    let (fee, compute_unit_limit, loaded_limit) = if has_compute_budget {
        match compute_budget::collect_and_resolve(
            sanitized.message.instructions.iter().map(|ix| {
                (
                    &sanitized.message.account_keys[ix.program_id_index as usize],
                    ix.data.as_slice(),
                )
            }),
            {
                // Covered Memo/native instructions count at the
                // 200,000 default allocation; everything else at
                // the 3,000 builtin allocation. A priced
                // transaction with a covered native instruction
                // and no explicit limit is uncovered below, so
                // this default never prices a native instruction.
                let bound_count = memo_bound_count + native_bound_ixs + token_bound_count;
                DefaultInstructionCounts::new(
                    (sanitized.message.instructions.len() - bound_count) as u32,
                    bound_count as u32,
                )
            },
        ) {
            Ok(budget) => match budget.total_fee_lamports(sanitized.signatures.len() as u64) {
                Ok(fee) => {
                    if native_bound_count > 0
                        && budget.compute_unit_price_micro_lamports > 0
                        && !budget.compute_unit_limit_explicit
                    {
                        reasons.push(reason(
                            ReplayUncoveredKind::UnsupportedNativeShape,
                            "priority price with no explicit compute unit limit: the fee would depend on the unmodelled canonical default-limit classification of the covered native instruction; not executed"
                                .to_string(),
                        ));
                        unmark_bound_instructions(&mut instructions, false, true, false);
                    }
                    (
                        fee,
                        Some(budget.compute_unit_limit),
                        Some(budget.loaded_accounts_data_size_limit),
                    )
                }
                Err(error) => {
                    reasons.push(reason(
                        ReplayUncoveredKind::InvalidComputeBudget,
                        error.to_string(),
                    ));
                    (0, None, None)
                }
            },
            Err(error) => {
                reasons.push(reason(
                    ReplayUncoveredKind::InvalidComputeBudget,
                    error.to_string(),
                ));
                (0, None, None)
            }
        }
    } else {
        (
            compute_budget::BASE_FEE_PER_SIGNATURE * sanitized.signatures.len() as u64,
            None,
            None,
        )
    };

    // Allocation-bound reasons are added after the account-aware
    // Memo check below, so a duplicate-account Memo (already
    // uncovered) does not also collect a below-bound reason.

    // Name every referenced table and exactly which are missing /
    // out of range, with the indices requested, so the gap is a
    // fetchable list rather than a bare kind. Contents are never
    // invented here: missing stays missing.
    let lookup_tables_referenced: Vec<[u8; 32]> = sanitized
        .message
        .address_lookups
        .iter()
        .map(|lookup| lookup.account_key)
        .collect();
    let mut lookup_tables_missing: Vec<[u8; 32]> = Vec::new();
    let mut lookup_detail = String::new();
    for lookup in &sanitized.message.address_lookups {
        match lookups.get(&lookup.account_key) {
            None => {
                lookup_tables_missing.push(lookup.account_key);
                if invalid_tables.contains(&lookup.account_key) {
                    lookup_detail.push_str(&format!(
                        " table {} declared contents invalid or conflicting;                          refusing to resolve against them;",
                        encode_hex(&lookup.account_key)
                    ));
                } else {
                    lookup_detail.push_str(&format!(
                        " table {} missing (writable indices {:?}, readonly indices {:?});",
                        encode_hex(&lookup.account_key),
                        lookup.writable_indices,
                        lookup.readonly_indices
                    ));
                }
            }
            Some(contents) => {
                let bad: Vec<u8> = lookup
                    .writable_indices
                    .iter()
                    .chain(lookup.readonly_indices.iter())
                    .copied()
                    .filter(|i| usize::from(*i) >= contents.len())
                    .collect();
                if !bad.is_empty() {
                    lookup_detail.push_str(&format!(
                        " table {} has {} declared addresses, indices {bad:?} out of range;",
                        encode_hex(&lookup.account_key),
                        contents.len()
                    ));
                }
            }
        }
    }
    let resolved = match resolve_accounts(&sanitized.message, lookups) {
        Ok(resolved) => Some(resolved),
        Err(error) => {
            let kind = match error {
                SanitizeError::UnresolvedLookupTable => ReplayUncoveredKind::LookupTableMissing,
                SanitizeError::LookupIndexOutOfRange { .. } => {
                    ReplayUncoveredKind::LookupIndexOutOfRange
                }
                SanitizeError::DuplicateAccountKey => ReplayUncoveredKind::DuplicateResolvedAccount,
                _ => ReplayUncoveredKind::MalformedWire,
            };
            // Lookup reasons first: without resolution the account
            // indices behind the other reasons are still readable,
            // but resolution is the more fundamental gap.
            reasons.insert(0, reason(kind, format!("{error}:{lookup_detail}")));
            None
        }
    };

    if let Some(resolved) = &resolved {
        let memo_ixs: Vec<([u8; 32], &[u8], Vec<usize>)> = sanitized
            .message
            .instructions
            .iter()
            .map(|ix| {
                (
                    sanitized.message.account_keys[ix.program_id_index as usize],
                    ix.data.as_slice(),
                    ix.account_indices.iter().map(|i| *i as usize).collect(),
                )
            })
            .collect();
        let (memo_reasons, bad) =
            memo_account_shape_reasons(&memo_ixs, &resolved.keys, &resolved.writable);
        reasons.extend(memo_reasons);
        for i in bad {
            if instructions[i].covered_shape {
                memo_bound_count = memo_bound_count.saturating_sub(1);
            }
            instructions[i].covered_shape = false;
        }
        let (alt_reasons, bad) = alt_account_shape_reasons(
            &memo_ixs,
            &resolved.keys,
            &resolved.signer,
            &resolved.writable,
            alt_context,
        );
        reasons.extend(alt_reasons);
        for i in bad {
            if instructions[i].covered_shape {
                native_bound_count = native_bound_count.saturating_sub(1);
                native_bound_ixs = native_bound_ixs.saturating_sub(1);
            }
            instructions[i].covered_shape = false;
        }
        let (stake_reasons, bad) = stake_account_shape_reasons(
            &memo_ixs,
            &instructions,
            &resolved.keys,
            &resolved.signer,
            &resolved.writable,
        );
        reasons.extend(stake_reasons);
        for i in bad {
            if instructions[i].covered_shape {
                native_bound_count = native_bound_count.saturating_sub(1);
                native_bound_ixs = native_bound_ixs.saturating_sub(1);
            }
            instructions[i].covered_shape = false;
        }
        let (vote_reasons, bad) = vote_account_shape_reasons(
            &memo_ixs,
            &instructions,
            &resolved.keys,
            &resolved.signer,
            &resolved.writable,
        );
        reasons.extend(vote_reasons);
        for i in bad {
            if instructions[i].covered_shape {
                native_bound_count = native_bound_count.saturating_sub(1);
                native_bound_ixs = native_bound_ixs.saturating_sub(1);
            }
            instructions[i].covered_shape = false;
        }
        let (token_reasons, bad) = token_account_shape_reasons(
            &memo_ixs,
            &instructions,
            &resolved.keys,
            &resolved.signer,
            &resolved.writable,
        );
        reasons.extend(token_reasons);
        for i in bad {
            if instructions[i].covered_shape {
                token_bound_count = token_bound_count.saturating_sub(1);
            }
            instructions[i].covered_shape = false;
        }
    } else {
        // Without resolution the ALT/Stake/Token/Vote account shape
        // is unverified: unmark it so it is not presented as a
        // covered shape.
        for ix in instructions.iter_mut() {
            if ix.program_id == ALT_PROGRAM_ID
                || ix.program_id == STAKE_PROGRAM_ID
                || ix.program_id == VOTE_PROGRAM_ID
                || is_spl_token_program(&ix.program_id)
            {
                ix.covered_shape = false;
            }
        }
    }
    let allocation_reasons = allocation_limit_reasons(
        memo_bound_count,
        native_bound_count,
        native_bound_ixs,
        token_bound_count,
        sanitized.message.instructions.len(),
        compute_unit_limit,
    );
    unmark_bound_instructions(
        &mut instructions,
        allocation_reasons
            .iter()
            .any(|r| r.kind == ReplayUncoveredKind::UnsupportedMemoShape),
        allocation_reasons
            .iter()
            .any(|r| r.kind == ReplayUncoveredKind::UnsupportedNativeShape),
        allocation_reasons
            .iter()
            .any(|r| r.kind == ReplayUncoveredKind::UnsupportedTokenShape),
    );
    reasons.extend(allocation_reasons);
    let classification = ReplayTxClassification {
        index,
        version,
        reasons,
        instructions,
        lookup_tables_referenced,
        lookup_tables_missing,
    };
    let tx_id = sanitized.tx_id();
    let signatures_valid = sanitized
        .message
        .signer_keys()
        .iter()
        .zip(sanitized.signatures.iter())
        .all(|(key, sig)| verify_signature(key, sig, &sanitized.message.message_bytes));
    let route = resolved.as_ref().map(|resolved| RouteShape {
        keys: resolved.keys.clone(),
        signer_flags: resolved.signer.clone(),
        writable: resolved.writable.clone(),
        instructions: sanitized
            .message
            .instructions
            .iter()
            .map(|ix| ExecIx {
                program: sanitized.message.account_keys[ix.program_id_index as usize],
                account_indices: ix.account_indices.iter().map(|i| *i as usize).collect(),
                data: ix.data.clone(),
            })
            .collect(),
        fee_payer: sanitized.message.fee_payer(),
        fee,
        verified_ed25519: verified_ed25519.clone(),
    });
    if !classification.covered() {
        return PreparedTx {
            classification,
            exec: None,
            route,
            tx_id: Some(tx_id),
            signatures_valid,
        };
    }
    let resolved = resolved.expect("covered tx resolved its accounts");
    let exec = ExecTx {
        tx_id: sanitized.tx_id(),
        fee_payer: sanitized.message.fee_payer(),
        signers: sanitized
            .message
            .signer_keys()
            .iter()
            .copied()
            .zip(sanitized.signatures.iter().copied())
            .collect(),
        message_bytes: sanitized.message.message_bytes.clone(),
        keys: resolved.keys.clone(),
        signer_flags: resolved.signer.clone(),
        writable: resolved.writable.clone(),
        instructions: sanitized
            .message
            .instructions
            .iter()
            .map(|ix| ExecIx {
                program: sanitized.message.account_keys[ix.program_id_index as usize],
                account_indices: ix.account_indices.iter().map(|i| *i as usize).collect(),
                data: ix.data.clone(),
            })
            .collect(),
        fee,
        compute_unit_limit,
        loaded_accounts_data_size_limit: loaded_limit,
        verified_ed25519,
        alt_context: alt_context.cloned(),
    };
    PreparedTx {
        classification,
        exec: Some(exec),
        route,
        tx_id: Some(tx_id),
        signatures_valid,
    }
}

/// Build lookup map without silent last-wins: identical
/// duplicates warn, conflicting/oversized tables are invalid and
/// excluded so referencing transactions are uncovered.
fn build_lookup_map(
    lookups: &[([u8; 32], Vec<[u8; 32]>)],
    block_slot: u64,
) -> (
    BTreeMap<[u8; 32], Vec<[u8; 32]>>,
    BTreeSet<[u8; 32]>,
    Vec<String>,
) {
    let mut map: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
    let mut invalid: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut warnings = Vec::new();
    for (table, addresses) in lookups {
        match map.get(table) {
            Some(existing) if existing == addresses => warnings.push(format!(
                "lookup table {} declared more than once with identical contents",
                encode_hex(table)
            )),
            Some(_) => {
                invalid.insert(*table);
                map.remove(table);
                warnings.push(format!(
                    "lookup table {} declared with conflicting contents;                      referencing transactions are uncovered",
                    encode_hex(table)
                ));
            }
            None => {
                if invalid.contains(table) {
                    // stays invalid
                } else {
                    map.insert(*table, addresses.clone());
                }
            }
        }
    }
    let declared: Vec<AltContents> = map
        .iter()
        .map(|(table, addresses)| {
            AltContents::declared(*table, addresses.clone(), "bundle-declared")
        })
        .collect();
    for finding in validate_alt_contents(&declared, block_slot) {
        if finding.blocker {
            invalid.insert(finding.table);
            map.remove(&finding.table);
        }
        warnings.push(format!(
            "lookup table {} {}: {}",
            encode_hex(&finding.table),
            finding.kind,
            finding.detail
        ));
    }
    (map, invalid, warnings)
}

/// Classify one transaction against this module's covered subset,
/// resolving lookup tables against `lookups` (the bundle's declared
/// contents). Transaction signatures, balances, and execution
/// outcomes are decided by [`replay_block`], so a covered transaction
/// can still be rejected or fail there; Ed25519 precompile entries
/// are strict-verified here because coverage requires it (see
/// module docs).
pub fn classify_replay_tx(
    index: usize,
    wire_bytes: &[u8],
    lookups: &[([u8; 32], Vec<[u8; 32]>)],
) -> ReplayTxClassification {
    // No slot context: ALT instructions other than freeze are
    // uncovered here (see classify_replay_tx_with_alt_context).
    let (tables, invalid, _warnings) = build_lookup_map(lookups, 0);
    prepare_tx(index, wire_bytes, &tables, &invalid, None).classification
}

/// [`classify_replay_tx`] with an explicit ALT slot context
/// (current slot + optional SlotHashes set), as `replay_block`
/// supplies from the bundle slot and [`ReplayOptions::slot_hashes`].
pub fn classify_replay_tx_with_alt_context(
    index: usize,
    wire_bytes: &[u8],
    lookups: &[([u8; 32], Vec<[u8; 32]>)],
    alt_context: &AltContext,
) -> ReplayTxClassification {
    let (tables, invalid, _warnings) = build_lookup_map(lookups, alt_context.slot);
    prepare_tx(index, wire_bytes, &tables, &invalid, Some(alt_context)).classification
}

// Inputs: pre-state, options

/// Where a caller-supplied pre-state claims to come from. The label is
/// the caller's provenance statement (for example
/// `getblock-export-sidecar`); this module checks it is present, not
/// that it is true — exactly as bundle labels work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreStateSource {
    /// Carried with the bundle by its exporter (bundle format v1 has
    /// no state section, so today this means an exporter sidecar the
    /// caller paired with the bundle).
    BundleProvided,
    /// Supplied by the caller from some other documented source.
    CallerProvided,
}

impl PreStateSource {
    pub fn as_str(self) -> &'static str {
        match self {
            PreStateSource::BundleProvided => "bundle-provided",
            PreStateSource::CallerProvided => "caller-provided",
        }
    }
}

/// A pre-block account state with its provenance label. Accounts not
/// in the map are absent (not zero-balance); execution treats absence
/// exactly as `system_program` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreState {
    pub source: PreStateSource,
    /// Provenance label, e.g. `getblock-export-sidecar`. An empty
    /// label is reported as `unlabelled-pre-state` with a warning;
    /// state of unknown origin must not pass as documented state.
    pub label: String,
    pub accounts: AccountMap,
}

/// How the replay state was obtained, as reported. `SyntheticLabelled`
/// is the no-pre-state fallback: invented funding, labelled in every
/// rendering, never source-chain evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayStateSource {
    BundleProvided { label: String },
    CallerProvided { label: String },
    SyntheticLabelled,
}

impl ReplayStateSource {
    /// Stable label for reports, e.g. `synthetic-labelled` or
    /// `caller-provided:getblock-export-sidecar`.
    pub fn label(&self) -> String {
        match self {
            ReplayStateSource::BundleProvided { label } => {
                format!("bundle-provided:{label}")
            }
            ReplayStateSource::CallerProvided { label } => {
                format!("caller-provided:{label}")
            }
            ReplayStateSource::SyntheticLabelled => "synthetic-labelled".to_string(),
        }
    }

    pub fn is_synthetic(&self) -> bool {
        matches!(self, ReplayStateSource::SyntheticLabelled)
    }
}

/// Replay inputs beyond the bundle itself. `Default` is: no pre-state
/// (synthetic labelled fallback), no expected final balances, classic
/// rent parameters in the system context.
#[derive(Debug, Clone, Default)]
pub struct ReplayOptions {
    /// Real pre-block state, if the caller has one. `None` selects
    /// the synthetic labelled state (see module docs).
    pub pre_state: Option<PreState>,
    /// Expected final lamport balances by account, compared against
    /// the final replay state. Empty means no balance comparison.
    /// Bundle format v1 does not carry these; they come from the
    /// caller/exporter sidecar, like the pre-state.
    pub expected_final_balances: BTreeMap<[u8; 32], u64>,
    /// Rent parameters, durable-nonce context, and lamports-per-
    /// signature handed to `system_program` transitions.
    pub system_context: SystemContext,
    /// Fetched ALT contents (the `devnet_accounts` fetch shape:
    /// `AccountFetch::alt_contents`), exact-filtered against the
    /// bundle slot and merged with bundle-declared contents.
    /// Conflicts refuse the table; see module docs.
    pub alt_contents: Vec<AltContents>,
    /// SlotHashes set for the bundle slot, when the caller has
    /// it. Required to cover ALT create/close and to decide
    /// deactivating-table usability; `None` leaves those
    /// uncovered / invalid rather than guessed.
    pub slot_hashes: Option<Vec<u64>>,
}

// Execution

// CU comparison recording, structured divergences, ALT contents, root parity

/// Why actual CU consumption is not modelled for one covered
/// transaction. Named per transaction so a recorded `cu=` that was
/// not compared always says exactly which metering gap blocked it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CuNotModelledReason {
    /// A covered Memo / Ed25519 / loader-`Write` / ALT / Stake
    /// instruction is
    /// charged an allocation bound, not measured consumption.
    AllocationBoundOnly,
    /// Execution failed; consumption up to the failure point is
    /// not modelled.
    FailurePoint,
    /// Rejected before execution (signature failure): no on-chain
    /// CU record exists for such a transaction.
    RejectedBeforeExecution,
    /// Duplicate transaction id: not executed again.
    Duplicate,
    /// Fee payer absent / cannot pay: failed before any
    /// instruction ran; pre-execution consumption unmodelled.
    PreExecutionFailure,
    /// Uncovered: not executed at all.
    Uncovered,
    /// Executed after an uncovered transaction against
    /// incomplete state: not comparable.
    IncompleteState,
}

impl CuNotModelledReason {
    pub fn as_str(self) -> &'static str {
        match self {
            CuNotModelledReason::AllocationBoundOnly => "allocation-bound-only",
            CuNotModelledReason::FailurePoint => "failure-point",
            CuNotModelledReason::RejectedBeforeExecution => "rejected-before-execution",
            CuNotModelledReason::Duplicate => "duplicate",
            CuNotModelledReason::PreExecutionFailure => "pre-execution-failure",
            CuNotModelledReason::Uncovered => "uncovered",
            CuNotModelledReason::IncompleteState => "incomplete-state",
        }
    }
}

/// Outcome of recording one transaction's CU comparison. Exactly
/// one variant holds; `Matched` is only reachable in the exact
/// builtin case (see module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CuComparisonStatus {
    Matched,
    Diverged,
    /// Bundle recorded no `cu=`; nothing to compare.
    NotRecorded,
    /// Recorded, but actual consumption is not modelled.
    NotCompared(CuNotModelledReason),
    /// No expectation recorded for the transaction at all.
    MissingExpected,
}

impl CuComparisonStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CuComparisonStatus::Matched => "matched",
            CuComparisonStatus::Diverged => "diverged",
            CuComparisonStatus::NotRecorded => "not-recorded",
            CuComparisonStatus::NotCompared(_) => "not-compared",
            CuComparisonStatus::MissingExpected => "missing-expected",
        }
    }
}

/// Per-transaction CU recording: both values, the model that
/// produced the actual value, and the comparison status. `delta`
/// is `actual - expected` when both exist (signed, exact).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuComparison {
    pub expected: Option<u64>,
    pub actual: Option<u64>,
    /// `exact-builtin-150` when `actual` is modelled exactly,
    /// otherwise `not-modelled:<reason>`.
    pub model: String,
    pub status: CuComparisonStatus,
    pub delta: Option<i128>,
}

impl CuComparison {
    pub fn to_log_line(&self, tx_index: usize) -> String {
        format!(
            "cu tx={tx_index} status={} expected={} actual={} delta={} model={}",
            self.status.as_str(),
            self.expected
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            self.actual
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            self.delta
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            self.model
        )
    }
}

/// Which field diverged, for the structured divergence log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DivergenceField {
    Status,
    Fee,
    ComputeUnits,
    FinalBalance,
    StateRoot,
}

impl DivergenceField {
    pub fn as_str(self) -> &'static str {
        match self {
            DivergenceField::Status => "status",
            DivergenceField::Fee => "fee",
            DivergenceField::ComputeUnits => "compute-units",
            DivergenceField::FinalBalance => "final-balance",
            DivergenceField::StateRoot => "state-root",
        }
    }
}

/// One structured divergence-log entry. The string messages in
/// [`ReplayTxVerdict::Diverged`] are derived from these; this is
/// the machine-readable record (field, both values, tx index).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayDivergence {
    /// Transaction index, or `None` for final-balance / root entries.
    pub tx_index: Option<usize>,
    pub field: DivergenceField,
    pub expected: String,
    pub actual: String,
    pub detail: String,
}

impl ReplayDivergence {
    pub fn to_log_line(&self) -> String {
        format!(
            "divergence tx={} field={} expected={} actual={} detail={}",
            self.tx_index
                .map(|i| i.to_string())
                .unwrap_or_else(|| "-".into()),
            self.field.as_str(),
            self.expected,
            self.actual,
            self.detail
        )
    }
}

/// Contents of one address lookup table as supplied by a caller
/// (for example decoded from a fetched devnet account by
/// `devnet_accounts`), with the metadata that decides whether the
/// contents can be trusted for a given block slot. Addresses are
/// in stored index order; duplicates are preserved as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltContents {
    pub table: [u8; 32],
    pub addresses: Vec<[u8; 32]>,
    /// Provenance label (endpoint/slot/cache file). Empty is
    /// reported as unlabelled, never silently trusted.
    pub source_label: String,
    /// `u64::MAX` = not deactivating; `None` = unknown (contents
    /// declared without table metadata, e.g. bundle lookup lines).
    pub deactivation_slot: Option<u64>,
    pub last_extended_slot: Option<u64>,
    /// `Some(None)` = frozen (no authority); outer `None` = unknown.
    pub authority: Option<Option<[u8; 32]>>,
}

impl AltContents {
    /// Contents declared without metadata (bundle lookup lines).
    pub fn declared(table: [u8; 32], addresses: Vec<[u8; 32]>, source_label: &str) -> Self {
        AltContents {
            table,
            addresses,
            source_label: source_label.to_string(),
            deactivation_slot: None,
            last_extended_slot: None,
            authority: None,
        }
    }
}

/// One ALT validation finding. `blocker` findings refuse a merge;
/// warnings merge but stay on the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltFinding {
    pub table: [u8; 32],
    pub kind: &'static str,
    pub blocker: bool,
    pub detail: String,
}

/// Validate ALT contents against a block slot. Pure and offline:
/// structural checks (size, duplicates-in-table is a warning
/// because resolution itself rejects duplicate resolved keys),
/// plus slot-relative metadata checks. Deactivation usability
/// needs slot-hashes history, so a deactivating table is a
/// warning naming that gap, not a usability verdict. A table last
/// extended at or after the block slot is a warning: those
/// addresses may not have been usable in that block.
pub fn validate_alt_contents(contents: &[AltContents], block_slot: u64) -> Vec<AltFinding> {
    let mut findings = Vec::new();
    let mut seen_tables: BTreeSet<[u8; 32]> = BTreeSet::new();
    for alt in contents {
        let mut push = |kind: &'static str, blocker: bool, detail: String| {
            findings.push(AltFinding {
                table: alt.table,
                kind,
                blocker,
                detail,
            });
        };
        if !seen_tables.insert(alt.table) {
            push(
                "duplicate-table",
                true,
                "same table supplied more than once; refusing to pick one".into(),
            );
        }
        if alt.addresses.len() > 256 {
            push(
                "too-many-addresses",
                true,
                format!(
                    "{} addresses exceeds the 256 u8 index space",
                    alt.addresses.len()
                ),
            );
        }
        if alt.addresses.is_empty() {
            push(
                "empty-table",
                false,
                "empty table resolves no index; declaring it changes nothing".into(),
            );
        }
        let unique: BTreeSet<&[u8; 32]> = alt.addresses.iter().collect();
        if unique.len() != alt.addresses.len() {
            push(
                "duplicate-addresses",
                false,
                format!(
                    "{} stored addresses, {} unique; duplicates preserved, \
                          resolution rejects duplicate resolved keys",
                    alt.addresses.len(),
                    unique.len()
                ),
            );
        }
        if alt.source_label.trim().is_empty() {
            push(
                "unlabelled-source",
                false,
                "contents supplied with no provenance label".into(),
            );
        }
        match alt.deactivation_slot {
            None => push(
                "deactivation-unknown",
                false,
                "no table metadata: deactivation state unknown".into(),
            ),
            Some(u64::MAX) => {}
            Some(slot) => push(
                "deactivating",
                false,
                format!(
                    "deactivation requested at slot {slot}; usability at \
                                        block slot {block_slot} needs slot-hashes history, \
                                        not fetched here"
                ),
            ),
        }
        if let Some(extended) = alt.last_extended_slot
            && extended >= block_slot
        {
            push(
                "extended-at-or-after-block",
                false,
                format!(
                    "last extended at slot {extended}, block slot {block_slot}; \
                          newest addresses may not have been usable in this block"
                ),
            );
        }
    }
    findings
}

/// Merge caller-supplied ALT contents into a bundle's declared
/// lookups. Identical re-declaration is a no-op note; conflicting
/// contents for the same table, duplicate supplied tables, or
/// oversized tables are errors (all listed) and nothing merges.
/// Empty tables are skipped with a note (bundle format requires
/// at least one address per lookup line, and an empty table
/// resolves nothing). Returns the merged lookups plus findings.
/// Merged lookups plus findings, or all findings when a blocker
/// refused the merge.
pub type AltMergeResult =
    Result<(Vec<([u8; 32], Vec<[u8; 32]>)>, Vec<AltFinding>), Vec<AltFinding>>;

pub fn merge_alt_contents(
    declared: &[([u8; 32], Vec<[u8; 32]>)],
    supplied: &[AltContents],
    block_slot: u64,
) -> AltMergeResult {
    let mut findings = validate_alt_contents(supplied, block_slot);
    let mut merged: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
    for (table, addresses) in declared {
        match merged.get(table) {
            Some(existing) if existing == addresses => findings.push(AltFinding {
                table: *table,
                kind: "duplicate-declared-identical",
                blocker: false,
                detail: "declared table repeated with identical contents".into(),
            }),
            Some(_) => findings.push(AltFinding {
                table: *table,
                kind: "duplicate-declared-conflicting",
                blocker: true,
                detail: "declared table repeated with conflicting contents".into(),
            }),
            None => {
                merged.insert(*table, addresses.clone());
            }
        }
    }
    for alt in supplied {
        if alt.addresses.is_empty() {
            continue;
        }
        match merged.get(&alt.table) {
            Some(existing) if *existing == alt.addresses => findings.push(AltFinding {
                table: alt.table,
                kind: "already-declared-identical",
                blocker: false,
                detail: "supplied contents identical to declared contents".into(),
            }),
            Some(existing) => findings.push(AltFinding {
                table: alt.table,
                kind: "conflicting-contents",
                blocker: true,
                detail: format!(
                    "declared {} addresses, supplied {} different addresses; \
                                 refusing to overwrite",
                    existing.len(),
                    alt.addresses.len()
                ),
            }),
            None => {
                merged.insert(alt.table, alt.addresses.clone());
            }
        }
    }
    if findings.iter().any(|f| f.blocker) {
        return Err(findings);
    }
    Ok((merged.into_iter().collect(), findings))
}

// Full touched-account set, pre-state coverage, balance-compare accounting

/// One account a block's transactions touch, with every role it
/// plays anywhere in the block. Roles merge across transactions:
/// an account readonly in one transaction and writable in another
/// is `writable` here, with `writable_tx_count` saying in how many
/// transactions it was writable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchedAccount {
    pub pubkey: [u8; 32],
    /// Writable in at least one transaction.
    pub writable: bool,
    /// Signer in at least one transaction.
    pub signer: bool,
    /// Fee payer of at least one transaction.
    pub fee_payer: bool,
    /// Invoked as an instruction program in at least one transaction.
    pub program: bool,
    /// Referenced as an address lookup table account. The table
    /// account itself is loaded by the runtime even though it is
    /// not among the resolved message keys, so a full pre-state
    /// must carry it too.
    pub lookup_table: bool,
    /// Loaded through a lookup table in at least one transaction.
    pub loaded: bool,
    /// A static message key in at least one transaction.
    pub static_key: bool,
    /// Transactions touching this account (once per transaction).
    pub tx_count: usize,
    /// Transactions in which this account was writable.
    pub writable_tx_count: usize,
    pub first_tx_index: usize,
}

/// One lookup reference that could not be resolved to an account,
/// so the touched set is provably incomplete until the table
/// contents are supplied. Never guessed or dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedLookupRef {
    pub tx_index: usize,
    pub table: [u8; 32],
    pub index: u8,
    pub writable: bool,
    /// `missing-table-contents`, `conflicting-table-contents`, or
    /// `index-out-of-range`.
    pub reason: &'static str,
}

/// The full touched-account set of one bundle: every static key,
/// every lookup-loaded account, every invoked program, every fee
/// payer, and every referenced lookup table account, across all
/// transactions — covered and uncovered alike. This is the set a
/// real pre-state must account for (present or known-absent)
/// before a replay can claim it started from the block's real
/// state; a pre-state over a subset is partial, however exact
/// that subset is.
///
/// Honest limits: accounts only a program touches implicitly at
/// runtime (an upgradeable program's programdata account, sysvars
/// a program reads without listing them) are not derivable from
/// wire bytes alone and are not in this set; `warnings` says so.
/// A transaction that does not sanitize, or whose lookups do not
/// resolve, makes the set incomplete (`is_complete` false) and is
/// named in `incomplete_txs` / `blockers`; its static keys are
/// still listed, but no loaded account is invented for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchedAccounts {
    pub slot: u64,
    /// Sorted by pubkey, so key lists and hashes over them are
    /// deterministic.
    pub accounts: Vec<TouchedAccount>,
    pub total_txs: usize,
    /// Transactions whose full account set was derived.
    pub complete_txs: usize,
    /// Transactions that did not sanitize or did not fully
    /// resolve; the touched set may be missing their accounts.
    pub incomplete_txs: Vec<usize>,
    pub unresolved_lookups: Vec<UnresolvedLookupRef>,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
}

impl TouchedAccounts {
    /// True only when every transaction sanitized and every
    /// lookup resolved: the set is then the block's full
    /// wire-visible touched set (implicit runtime accounts aside,
    /// see the struct docs).
    pub fn is_complete(&self) -> bool {
        self.incomplete_txs.is_empty() && self.unresolved_lookups.is_empty()
    }

    /// All touched keys, sorted: the exact key list a full
    /// pre-state fetch must request.
    pub fn keys(&self) -> Vec<[u8; 32]> {
        self.accounts.iter().map(|a| a.pubkey).collect()
    }

    pub fn writable_keys(&self) -> Vec<[u8; 32]> {
        self.accounts
            .iter()
            .filter(|a| a.writable)
            .map(|a| a.pubkey)
            .collect()
    }

    pub fn readonly_keys(&self) -> Vec<[u8; 32]> {
        self.accounts
            .iter()
            .filter(|a| !a.writable)
            .map(|a| a.pubkey)
            .collect()
    }

    pub fn writable_count(&self) -> usize {
        self.accounts.iter().filter(|a| a.writable).count()
    }

    pub fn readonly_count(&self) -> usize {
        self.accounts.len() - self.writable_count()
    }

    pub fn signer_count(&self) -> usize {
        self.accounts.iter().filter(|a| a.signer).count()
    }

    pub fn fee_payer_count(&self) -> usize {
        self.accounts.iter().filter(|a| a.fee_payer).count()
    }

    pub fn program_count(&self) -> usize {
        self.accounts.iter().filter(|a| a.program).count()
    }

    pub fn lookup_table_count(&self) -> usize {
        self.accounts.iter().filter(|a| a.lookup_table).count()
    }

    pub fn loaded_count(&self) -> usize {
        self.accounts.iter().filter(|a| a.loaded).count()
    }

    pub fn get(&self, pubkey: &[u8; 32]) -> Option<&TouchedAccount> {
        self.accounts.iter().find(|a| &a.pubkey == pubkey)
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"slot\": {},\n", self.slot));
        out.push_str(&format!("  \"complete\": {},\n", self.is_complete()));
        out.push_str(&format!(
            "  \"total_txs\": {}, \"complete_txs\": {}, \"incomplete_txs\": [{}],\n",
            self.total_txs,
            self.complete_txs,
            self.incomplete_txs
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        out.push_str(&format!(
            "  \"touched\": {}, \"writable\": {}, \"readonly\": {}, \"signers\": {}, \
             \"fee_payers\": {}, \"programs\": {}, \"lookup_tables\": {}, \"loaded\": {},\n",
            self.accounts.len(),
            self.writable_count(),
            self.readonly_count(),
            self.signer_count(),
            self.fee_payer_count(),
            self.program_count(),
            self.lookup_table_count(),
            self.loaded_count()
        ));
        out.push_str(&format!(
            "  \"unresolved_lookups\": {},\n",
            self.unresolved_lookups.len()
        ));
        out.push_str("  \"accounts\": [");
        for (index, account) in self.accounts.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "\n    {{\"pubkey_hex\": \"{}\", \"writable\": {}, \"signer\": {}, \
                 \"fee_payer\": {}, \"program\": {}, \"lookup_table\": {}, \"loaded\": {}, \
                 \"static_key\": {}, \"tx_count\": {}, \"writable_tx_count\": {}, \
                 \"first_tx_index\": {}}}",
                encode_hex(&account.pubkey),
                account.writable,
                account.signer,
                account.fee_payer,
                account.program,
                account.lookup_table,
                account.loaded,
                account.static_key,
                account.tx_count,
                account.writable_tx_count,
                account.first_tx_index
            ));
        }
        if !self.accounts.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }
}

/// Derive the full touched-account set of `bundle`, resolving
/// lookups against the bundle's declared contents merged with
/// caller-supplied fetched contents (`alt_contents`, the
/// `devnet_accounts` fetch shape). Conflicting contents refuse
/// that table: references to it are unresolved, never resolved
/// against a picked winner. Pure and offline.
pub fn touched_accounts(bundle: &BlockBundle, alt_contents: &[AltContents]) -> TouchedAccounts {
    let mut blockers: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = vec![
        "implicit runtime accounts (upgradeable programdata, unlisted sysvars) are not \
         derivable from wire bytes and are not in the touched set; a pre-state over this \
         set alone does not prove those accounts"
            .to_string(),
    ];
    let (lookups, invalid_tables) =
        match merge_alt_contents(&bundle.lookups, alt_contents, bundle.slot) {
            Ok((merged, findings)) => {
                for finding in &findings {
                    warnings.push(format!(
                        "lookup table {} {}: {}",
                        encode_hex(&finding.table),
                        finding.kind,
                        finding.detail
                    ));
                }
                (
                    merged.into_iter().collect::<BTreeMap<_, _>>(),
                    BTreeSet::new(),
                )
            }
            Err(findings) => {
                let mut invalid: BTreeSet<[u8; 32]> = BTreeSet::new();
                for finding in &findings {
                    if finding.blocker {
                        invalid.insert(finding.table);
                        blockers.push(format!(
                            "lookup table {} {}: {}",
                            encode_hex(&finding.table),
                            finding.kind,
                            finding.detail
                        ));
                    } else {
                        warnings.push(format!(
                            "lookup table {} {}: {}",
                            encode_hex(&finding.table),
                            finding.kind,
                            finding.detail
                        ));
                    }
                }
                let (mut map, declared_invalid, declared_warnings) =
                    build_lookup_map(&bundle.lookups, bundle.slot);
                warnings.extend(declared_warnings);
                for table in declared_invalid {
                    invalid.insert(table);
                }
                for table in &invalid {
                    map.remove(table);
                }
                (map, invalid)
            }
        };

    // Per-account accumulator; BTreeMap keeps the output sorted.
    let mut by_key: BTreeMap<[u8; 32], TouchedAccount> = BTreeMap::new();
    let mut incomplete_txs: Vec<usize> = Vec::new();
    let mut unresolved_lookups: Vec<UnresolvedLookupRef> = Vec::new();
    let mut complete_txs = 0usize;

    for (index, tx) in bundle.txs.iter().enumerate() {
        // Roles within this one transaction, merged afterwards so
        // tx_count counts transactions, not mentions.
        let mut local: BTreeMap<[u8; 32], TouchedAccount> = BTreeMap::new();
        let touch = |local: &mut BTreeMap<[u8; 32], TouchedAccount>,
                     pubkey: [u8; 32],
                     writable: bool,
                     signer: bool,
                     fee_payer: bool,
                     program: bool,
                     lookup_table: bool,
                     loaded: bool,
                     static_key: bool| {
            let entry = local.entry(pubkey).or_insert(TouchedAccount {
                pubkey,
                writable: false,
                signer: false,
                fee_payer: false,
                program: false,
                lookup_table: false,
                loaded: false,
                static_key: false,
                tx_count: 0,
                writable_tx_count: 0,
                first_tx_index: index,
            });
            entry.writable |= writable;
            entry.signer |= signer;
            entry.fee_payer |= fee_payer;
            entry.program |= program;
            entry.lookup_table |= lookup_table;
            entry.loaded |= loaded;
            entry.static_key |= static_key;
        };
        let mut complete = true;

        match detect_transaction_version(&tx.wire_bytes) {
            Ok(DetectedVersion::V1) => match sanitize_v1_transaction(&tx.wire_bytes) {
                Ok(sanitized) => {
                    let message = &sanitized.message;
                    let programs: BTreeSet<[u8; 32]> = message
                        .instructions
                        .iter()
                        .map(|ix| message.addresses[ix.program_account_index as usize])
                        .collect();
                    for (i, key) in message.addresses.iter().enumerate() {
                        touch(
                            &mut local,
                            *key,
                            message.is_writable_index(i),
                            message.is_signer_index(i),
                            i == 0,
                            programs.contains(key),
                            false,
                            false,
                            true,
                        );
                    }
                }
                Err(error) => {
                    complete = false;
                    blockers.push(format!(
                        "tx {index} does not sanitize as v1 ({error}); its touched \
                         accounts are unknown, not empty"
                    ));
                }
            },
            Ok(_) => match sanitize_transaction(&tx.wire_bytes) {
                Ok(sanitized) => {
                    let message = &sanitized.message;
                    let required = message.header.num_required_signatures as usize;
                    let readonly_signed = message.header.num_readonly_signed_accounts as usize;
                    let readonly_unsigned = message.header.num_readonly_unsigned_accounts as usize;
                    let static_len = message.account_keys.len();
                    let programs: BTreeSet<[u8; 32]> = message
                        .instructions
                        .iter()
                        .map(|ix| message.account_keys[ix.program_id_index as usize])
                        .collect();
                    for (i, key) in message.account_keys.iter().enumerate() {
                        let signer = i < required;
                        let writable = if signer {
                            i < required.saturating_sub(readonly_signed)
                        } else {
                            i < static_len.saturating_sub(readonly_unsigned)
                        };
                        touch(
                            &mut local,
                            *key,
                            writable,
                            signer,
                            i == 0,
                            programs.contains(key),
                            false,
                            false,
                            true,
                        );
                    }
                    for lookup in &message.address_lookups {
                        // The table account itself is loaded.
                        touch(
                            &mut local,
                            lookup.account_key,
                            false,
                            false,
                            false,
                            false,
                            true,
                            false,
                            false,
                        );
                        for (indices, writable) in [
                            (&lookup.writable_indices, true),
                            (&lookup.readonly_indices, false),
                        ] {
                            for table_index in indices {
                                match lookups.get(&lookup.account_key) {
                                    Some(contents) => match contents.get(*table_index as usize) {
                                        Some(key) => touch(
                                            &mut local, *key, writable, false, false, false, false,
                                            true, false,
                                        ),
                                        None => {
                                            complete = false;
                                            unresolved_lookups.push(UnresolvedLookupRef {
                                                tx_index: index,
                                                table: lookup.account_key,
                                                index: *table_index,
                                                writable,
                                                reason: "index-out-of-range",
                                            });
                                        }
                                    },
                                    None => {
                                        complete = false;
                                        unresolved_lookups.push(UnresolvedLookupRef {
                                            tx_index: index,
                                            table: lookup.account_key,
                                            index: *table_index,
                                            writable,
                                            reason: if invalid_tables.contains(&lookup.account_key)
                                            {
                                                "conflicting-table-contents"
                                            } else {
                                                "missing-table-contents"
                                            },
                                        });
                                    }
                                }
                            }
                        }
                    }
                    // Resolution can still fail (duplicate resolved
                    // key) with every index individually readable;
                    // the accounts above are then real, but the
                    // transaction is not a clean touched set.
                    if complete && let Err(error) = resolve_accounts(message, &lookups) {
                        complete = false;
                        blockers.push(format!(
                            "tx {index} account resolution fails ({error}); touched \
                             accounts are listed but the transaction is incomplete"
                        ));
                    }
                }
                Err(error) => {
                    complete = false;
                    blockers.push(format!(
                        "tx {index} does not sanitize ({error}); its touched \
                         accounts are unknown, not empty"
                    ));
                }
            },
            Err(error) => {
                complete = false;
                blockers.push(format!(
                    "tx {index} version detection failed ({error}); its touched \
                     accounts are unknown, not empty"
                ));
            }
        }

        if complete {
            complete_txs += 1;
        } else {
            incomplete_txs.push(index);
        }
        for (key, account) in local {
            let entry = by_key.entry(key).or_insert(TouchedAccount {
                pubkey: key,
                writable: false,
                signer: false,
                fee_payer: false,
                program: false,
                lookup_table: false,
                loaded: false,
                static_key: false,
                tx_count: 0,
                writable_tx_count: 0,
                first_tx_index: index,
            });
            entry.writable |= account.writable;
            entry.signer |= account.signer;
            entry.fee_payer |= account.fee_payer;
            entry.program |= account.program;
            entry.lookup_table |= account.lookup_table;
            entry.loaded |= account.loaded;
            entry.static_key |= account.static_key;
            entry.tx_count += 1;
            if account.writable {
                entry.writable_tx_count += 1;
            }
            entry.first_tx_index = entry.first_tx_index.min(index);
        }
    }

    if !unresolved_lookups.is_empty() {
        let tables: BTreeSet<[u8; 32]> = unresolved_lookups.iter().map(|r| r.table).collect();
        blockers.push(format!(
            "{} lookup reference(s) across {} table(s) unresolved; the touched set is \
             incomplete until those table contents are supplied",
            unresolved_lookups.len(),
            tables.len()
        ));
    }

    TouchedAccounts {
        slot: bundle.slot,
        accounts: by_key.into_values().collect(),
        total_txs: bundle.txs.len(),
        complete_txs,
        incomplete_txs,
        unresolved_lookups,
        blockers,
        warnings,
    }
}

/// How a candidate pre-state accounts for the full touched set.
/// Every touched account lands in exactly one of `present`,
/// `known_absent`, or `unknown` (plus `contradictory`, counted in
/// neither present nor absent): an account the fetch never asked
/// about is `unknown`, never silently absent, because replay
/// treats absence and ignorance identically and only this
/// accounting keeps them apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreStateCoverage {
    pub touched_total: usize,
    pub touched_writable: usize,
    pub present: usize,
    pub present_writable: usize,
    /// Fetched and reported absent at the pre-state slot.
    pub known_absent: usize,
    pub known_absent_writable: usize,
    /// Neither present nor known-absent: not fetched, or fetched
    /// for a different requirement. The replay would treat these
    /// as absent without evidence.
    pub unknown: usize,
    pub unknown_writable: usize,
    pub unknown_keys: Vec<[u8; 32]>,
    pub unknown_writable_keys: Vec<[u8; 32]>,
    /// Present in the pre-state but not touched by the block.
    pub extra_present_keys: Vec<[u8; 32]>,
    /// Reported absent but not touched by the block.
    pub extra_known_absent_keys: Vec<[u8; 32]>,
    /// Claimed both present and known-absent: contradictory input.
    pub contradictory_keys: Vec<[u8; 32]>,
    pub touched_complete: bool,
    /// True only when the touched set is complete and every
    /// touched account is present or known-absent with no
    /// contradiction. Extra accounts do not block completeness;
    /// they are listed, not hidden.
    pub complete: bool,
}

impl PreStateCoverage {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"touched_total\": {}, \"touched_writable\": {}, \"present\": {}, \
             \"present_writable\": {}, \"known_absent\": {}, \"known_absent_writable\": {}, \
             \"unknown\": {}, \"unknown_writable\": {}, \"extra_present\": {}, \
             \"extra_known_absent\": {}, \"contradictory\": {}, \"touched_complete\": {}, \
             \"complete\": {}}}\n",
            self.touched_total,
            self.touched_writable,
            self.present,
            self.present_writable,
            self.known_absent,
            self.known_absent_writable,
            self.unknown,
            self.unknown_writable,
            self.extra_present_keys.len(),
            self.extra_known_absent_keys.len(),
            self.contradictory_keys.len(),
            self.touched_complete,
            self.complete
        )
    }
}

/// Partition the touched set against a pre-state's present
/// accounts and its known-absent keys (for example from
/// `devnet_accounts::pre_state_from_fetches`, which now carries
/// both). Pure and offline.
pub fn pre_state_coverage(
    touched: &TouchedAccounts,
    present: &AccountMap,
    known_absent: &BTreeSet<[u8; 32]>,
) -> PreStateCoverage {
    let mut coverage = PreStateCoverage {
        touched_total: touched.accounts.len(),
        touched_writable: touched.writable_count(),
        present: 0,
        present_writable: 0,
        known_absent: 0,
        known_absent_writable: 0,
        unknown: 0,
        unknown_writable: 0,
        unknown_keys: Vec::new(),
        unknown_writable_keys: Vec::new(),
        extra_present_keys: Vec::new(),
        extra_known_absent_keys: Vec::new(),
        contradictory_keys: Vec::new(),
        touched_complete: touched.is_complete(),
        complete: false,
    };
    let touched_keys: BTreeSet<[u8; 32]> = touched.keys().into_iter().collect();
    for account in &touched.accounts {
        let is_present = present.contains_key(&account.pubkey);
        let is_absent = known_absent.contains(&account.pubkey);
        match (is_present, is_absent) {
            (true, true) => coverage.contradictory_keys.push(account.pubkey),
            (true, false) => {
                coverage.present += 1;
                if account.writable {
                    coverage.present_writable += 1;
                }
            }
            (false, true) => {
                coverage.known_absent += 1;
                if account.writable {
                    coverage.known_absent_writable += 1;
                }
            }
            (false, false) => {
                coverage.unknown += 1;
                coverage.unknown_keys.push(account.pubkey);
                if account.writable {
                    coverage.unknown_writable += 1;
                    coverage.unknown_writable_keys.push(account.pubkey);
                }
            }
        }
    }
    coverage.extra_present_keys = present
        .keys()
        .copied()
        .filter(|key| !touched_keys.contains(key))
        .collect();
    coverage.extra_known_absent_keys = known_absent
        .iter()
        .copied()
        .filter(|key| !touched_keys.contains(key))
        .collect();
    coverage.complete = coverage.touched_complete
        && coverage.unknown == 0
        && coverage.contradictory_keys.is_empty();
    coverage
}

/// Per-account outcome of comparing final balances over the full
/// touched set. `Matched` is reachable only when the comparison
/// is comparable (see [`compare_touched_final_balances`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchedBalanceStatus {
    Matched,
    Diverged,
    /// No expected final balance supplied for this account.
    NotComparedMissingExpected,
    /// Expected supplied, but the replay state cannot be compared
    /// (synthetic, uncovered transactions, incomplete touched set,
    /// or slot mismatch): never matched, never diverged.
    NotComparable,
}

impl TouchedBalanceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            TouchedBalanceStatus::Matched => "matched",
            TouchedBalanceStatus::Diverged => "diverged",
            TouchedBalanceStatus::NotComparedMissingExpected => "not-compared-missing-expected",
            TouchedBalanceStatus::NotComparable => "not-comparable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchedBalanceCheck {
    pub account: [u8; 32],
    pub writable: bool,
    /// `None` = no expectation supplied; `Some(None)` = expected
    /// absent after the block; `Some(Some(n))` = expected present
    /// with `n` lamports (distinct from absent).
    pub expected: Option<Option<u64>>,
    /// Final replay balance; `None` = absent from the replay state.
    pub actual_lamports: Option<u64>,
    pub status: TouchedBalanceStatus,
}

/// Final-balance comparison accounting over every touched
/// account, not just the accounts a caller happened to supply
/// expectations for. Invariant:
/// `matched + diverged + not_compared_missing_expected +
/// not_comparable == touched_total`, and the same partition holds
/// for the writable subset. Expectations for accounts the block
/// never touched are listed in `unexpected_expected_keys` and
/// compared against nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchedBalanceComparison {
    pub checks: Vec<TouchedBalanceCheck>,
    pub touched_total: usize,
    pub touched_writable: usize,
    pub matched: usize,
    pub diverged: usize,
    pub not_compared_missing_expected: usize,
    pub not_comparable: usize,
    pub writable_matched: usize,
    pub writable_diverged: usize,
    pub writable_not_compared_missing_expected: usize,
    pub writable_not_comparable: usize,
    pub unexpected_expected_keys: Vec<[u8; 32]>,
    /// Whether any supplied expectation could be compared at all.
    pub comparable: bool,
    pub not_comparable_reasons: Vec<String>,
}

impl TouchedBalanceComparison {
    /// True only when the comparison was comparable, every
    /// touched account had a supplied expectation, and every one
    /// matched. Anything less is a partial result, stated by the
    /// counters.
    pub fn all_touched_matched(&self) -> bool {
        self.comparable && self.touched_total > 0 && self.matched == self.touched_total
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"touched_total\": {}, \"touched_writable\": {}, \"matched\": {}, \
             \"diverged\": {}, \"not_compared_missing_expected\": {}, \
             \"not_comparable\": {}, \"writable_matched\": {}, \"writable_diverged\": {}, \
             \"writable_not_compared_missing_expected\": {}, \
             \"writable_not_comparable\": {}, \"unexpected_expected\": {}, \
             \"comparable\": {}, \"all_touched_matched\": {}}}\n",
            self.touched_total,
            self.touched_writable,
            self.matched,
            self.diverged,
            self.not_compared_missing_expected,
            self.not_comparable,
            self.writable_matched,
            self.writable_diverged,
            self.writable_not_compared_missing_expected,
            self.writable_not_comparable,
            self.unexpected_expected_keys.len(),
            self.comparable,
            self.all_touched_matched()
        )
    }
}

/// Compare a replay's final balances against expected final
/// balances over the full touched set. Comparable only when the
/// replay ran on a non-synthetic pre-state, every transaction was
/// covered, the touched set is complete, and the touched set is
/// for the report's slot; otherwise every supplied expectation is
/// not-comparable (an equality under invented or partial state
/// proves nothing, and a difference there is expected).
pub fn compare_touched_final_balances(
    report: &BlockReplayReport,
    touched: &TouchedAccounts,
    expected: &BTreeMap<[u8; 32], Option<u64>>,
) -> TouchedBalanceComparison {
    let mut reasons: Vec<String> = Vec::new();
    if report.state_source.is_synthetic() {
        reasons.push(
            "synthetic labelled pre-state: final balances are invented-state artefacts".to_string(),
        );
    }
    if report.uncovered > 0 {
        reasons.push(format!(
            "{} uncovered transaction(s) were not executed; final state is missing \
             their effects",
            report.uncovered
        ));
    }
    if !touched.is_complete() {
        reasons.push(format!(
            "touched set incomplete ({} incomplete tx(s), {} unresolved lookup \
             reference(s)); accounts may be missing from the comparison",
            touched.incomplete_txs.len(),
            touched.unresolved_lookups.len()
        ));
    }
    if touched.slot != report.slot {
        reasons.push(format!(
            "touched set is for slot {} but the replay report is for slot {}",
            touched.slot, report.slot
        ));
    }
    if report
        .entries
        .iter()
        .any(|e| e.verdict == ReplayTxVerdict::NotCompared(ReplayNotCompared::PreStateOverCap))
    {
        reasons.push("pre-state over the replay cap: nothing was executed or compared".to_string());
    }
    let comparable = reasons.is_empty();

    let mut comparison = TouchedBalanceComparison {
        checks: Vec::new(),
        touched_total: touched.accounts.len(),
        touched_writable: touched.writable_count(),
        matched: 0,
        diverged: 0,
        not_compared_missing_expected: 0,
        not_comparable: 0,
        writable_matched: 0,
        writable_diverged: 0,
        writable_not_compared_missing_expected: 0,
        writable_not_comparable: 0,
        unexpected_expected_keys: Vec::new(),
        comparable,
        not_comparable_reasons: reasons,
    };
    let touched_keys: BTreeSet<[u8; 32]> = touched.keys().into_iter().collect();
    comparison.unexpected_expected_keys = expected
        .keys()
        .copied()
        .filter(|key| !touched_keys.contains(key))
        .collect();
    for account in &touched.accounts {
        let expectation = expected.get(&account.pubkey).copied();
        let actual = report.final_balances.get(&account.pubkey).copied();
        let status = match expectation {
            None => TouchedBalanceStatus::NotComparedMissingExpected,
            Some(_) if !comparable => TouchedBalanceStatus::NotComparable,
            Some(want) if want == actual => TouchedBalanceStatus::Matched,
            Some(_) => TouchedBalanceStatus::Diverged,
        };
        match status {
            TouchedBalanceStatus::Matched => {
                comparison.matched += 1;
                if account.writable {
                    comparison.writable_matched += 1;
                }
            }
            TouchedBalanceStatus::Diverged => {
                comparison.diverged += 1;
                if account.writable {
                    comparison.writable_diverged += 1;
                }
            }
            TouchedBalanceStatus::NotComparedMissingExpected => {
                comparison.not_compared_missing_expected += 1;
                if account.writable {
                    comparison.writable_not_compared_missing_expected += 1;
                }
            }
            TouchedBalanceStatus::NotComparable => {
                comparison.not_comparable += 1;
                if account.writable {
                    comparison.writable_not_comparable += 1;
                }
            }
        }
        comparison.checks.push(TouchedBalanceCheck {
            account: account.pubkey,
            writable: account.writable,
            expected: expectation,
            actual_lamports: actual,
            status,
        });
    }
    comparison
}

/// Root-parity outcome for one replay. See module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootComparison {
    /// Bundle pinned no expected root. Actual root still reported.
    NotPinned,
    Matched,
    Mismatched {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    NotComparableUncovered {
        uncovered: usize,
    },
    NotComparableSyntheticState,
    /// Over-cap pre-state hard refusal: nothing executed.
    NotComparablePreStateOverCap,
}

impl RootComparison {
    pub fn as_str(&self) -> &'static str {
        match self {
            RootComparison::NotPinned => "not-pinned",
            RootComparison::Matched => "matched",
            RootComparison::Mismatched { .. } => "mismatched",
            RootComparison::NotComparableUncovered { .. } => "not-comparable-uncovered",
            RootComparison::NotComparableSyntheticState => "not-comparable-synthetic-state",
            RootComparison::NotComparablePreStateOverCap => "not-comparable-pre-state-over-cap",
        }
    }
}

/// Hypercore-definition state root of a replay account map, using
/// exactly `shc_core::state::State::state_root`'s commitment over
/// (id, lamports, owner, nonce, version, data-hash). Replay
/// accounts carry their map nonce/version as-is; this is not a
/// Solana bank hash and proves nothing about Agave state.
pub fn replay_state_root(state: &AccountMap) -> [u8; 32] {
    let mut committed = shc_core::state::State::new();
    for (id, account) in state {
        committed.insert(
            *id,
            shc_core::state::AccountState {
                lamports: account.lamports,
                owner: account.owner,
                data: account.data.clone(),
                nonce: account.nonce,
                version: account.version,
            },
        );
    }
    committed.state_root()
}

/// What local replay actually did with one covered transaction.
/// `compute_units` is `Some` only in the exact case: committed,
/// every instruction System / Compute Budget, 150 CU each. In
/// every other case it is `None` and `cu_not_modelled` names why;
/// a partial number would fake a comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActualOutcome {
    pub status: OutcomeStatus,
    pub fee_charged: u64,
    pub compute_units: Option<u64>,
    /// Why `compute_units` is `None`; `None` exactly when it is
    /// `Some` (exact builtin model).
    pub cu_not_modelled: Option<CuNotModelledReason>,
    /// Deterministic rejection/failure detail; `None` when committed.
    pub error: Option<String>,
    /// Balances of the transaction's writable resolved accounts after
    /// this transaction, sorted by account id; `None` = account absent
    /// from the replay state. Lets callers check balances per
    /// transaction without trusting the final-state comparison alone.
    pub balances_after: Vec<([u8; 32], Option<u64>)>,
}

/// Why a transaction's outcome was not compared. Not compared is a
/// reported outcome, never a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayNotCompared {
    /// Outside the covered subset: not executed, so there is nothing
    /// to compare, whatever the bundle recorded.
    Uncovered,
    /// Covered and executed, but the bundle recorded no expectation.
    MissingExpected,
    /// Covered and executed after an uncovered transaction:
    /// state is missing the uncovered effects, so status/fee/CU
    /// are not comparable and never counted matched/diverged.
    IncompleteState,
    /// Pre-state over the replay cap: hard refusal, not
    /// executed at all.
    PreStateOverCap,
}

impl ReplayNotCompared {
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayNotCompared::Uncovered => "uncovered",
            ReplayNotCompared::MissingExpected => "missing-expected",
            ReplayNotCompared::IncompleteState => "incomplete-state",
            ReplayNotCompared::PreStateOverCap => "pre-state-over-cap",
        }
    }
}

/// Per-transaction comparison verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayTxVerdict {
    /// Every compared field matched (status; fee and exact-model
    /// CU when recorded). When CU was recorded but not modelled,
    /// `cu_not_compared`/`cu_comparison` on the entry say so, so
    /// `Matched` is never read as a CU match then.
    Matched,
    /// One message per differing compared field.
    Diverged(Vec<String>),
    NotCompared(ReplayNotCompared),
}

/// One transaction's replay entry, in block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReplayEntry {
    pub index: usize,
    pub classification: ReplayTxClassification,
    /// The bundle's recorded expectation, if any.
    pub expected: Option<TxOutcome>,
    /// Local execution outcome; `None` exactly when uncovered.
    pub actual: Option<ActualOutcome>,
    pub verdict: ReplayTxVerdict,
    /// True when the bundle recorded `cu=` but local replay does not
    /// report consumption, so CU was not compared. Stated per
    /// transaction so a `Matched` verdict is never read as a CU match.
    pub cu_not_compared: bool,
    /// Full CU recording for this transaction (see [`CuComparison`]).
    pub cu_comparison: CuComparison,
    /// True when this covered transaction executed after at least one
    /// uncovered transaction, i.e. against state missing the
    /// uncovered transactions' effects.
    pub executed_after_uncovered: bool,
}

/// One expected-final-balance check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BalanceCheck {
    pub account: [u8; 32],
    pub expected_lamports: u64,
    /// Final replay balance; `None` = account absent from the replay
    /// state (distinct from present with zero lamports).
    pub actual_lamports: Option<u64>,
    pub matched: bool,
    /// False when an uncovered transaction, an over-cap pre-state
    /// refusal, or synthetic (invented) state means the final
    /// state cannot be compared with recorded balances: the check
    /// is reported as not-comparable, never matched or diverged.
    pub comparable: bool,
}

/// Overall verdict. Deliberately has no "block matched" variant: the
/// strongest claim available is that the compared covered subset
/// matched, under the reported pre-state, with the reported gaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReplayVerdict {
    /// At least one compared field (transaction or balance) differed.
    DivergencesFound,
    /// Everything compared matched. `fully_covered` is true only when
    /// every transaction was covered and compared and every supplied
    /// balance matched; `synthetic_state` records that the match was
    /// under invented funding and is not source-chain evidence. Even
    /// `fully_covered` under a real pre-state is a subset result
    /// under this module's execution model, not client equivalence.
    ComparedSubsetMatched {
        fully_covered: bool,
        synthetic_state: bool,
    },
    /// No transaction and no balance was compared (for example an
    /// empty block, or every transaction uncovered / unrecorded).
    NothingCompared,
}

impl BlockReplayVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            BlockReplayVerdict::DivergencesFound => "divergences-found",
            BlockReplayVerdict::ComparedSubsetMatched { .. } => "compared-subset-matched",
            BlockReplayVerdict::NothingCompared => "nothing-compared",
        }
    }
}

/// Deterministic replay report over one bundle.
///
/// Counting invariants: `covered + uncovered == total`;
/// `compared + not_compared == total`;
/// `matched_txs + diverged_txs == compared`. `reason_counts` counts
/// each uncovered transaction once per distinct kind, so its values
/// can sum above `uncovered`; both are reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReplayReport {
    pub bundle_name: String,
    pub cluster: String,
    pub provenance: String,
    pub slot: u64,
    pub state_source: ReplayStateSource,
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    pub reason_counts: BTreeMap<ReplayUncoveredKind, usize>,
    /// Uncovered transactions partitioned by primary (first) reason
    /// kind; sums exactly to `uncovered`.
    pub primary_reason_counts: BTreeMap<ReplayUncoveredKind, usize>,
    /// Uncovered transactions per wire version; sums to `uncovered`.
    pub uncovered_by_version: BTreeMap<ReplayTxVersion, usize>,
    /// Distinct missing lookup tables (hex) -> uncovered
    /// transactions referencing each. The fetch list that would
    /// remove `lookup-table-missing` reasons.
    pub missing_lookup_table_counts: BTreeMap<String, usize>,
    /// Transactions per wire version (legacy/v0/v1/unknown);
    /// sums to `total`.
    pub version_counts: BTreeMap<ReplayTxVersion, usize>,
    /// Covered transactions per wire version; sums to `covered`.
    /// A version absent here had zero covered transactions.
    pub covered_by_version: BTreeMap<ReplayTxVersion, usize>,
    /// Per unsupported program id (lowercase hex), how many
    /// uncovered transactions invoke it in an instruction that is
    /// itself outside the covered subset (once per transaction per
    /// distinct program). Names the next coverage gaps with
    /// counts; System/Compute-Budget/Memo ids and covered-shape
    /// Ed25519 / loader-`Write` instructions never appear here,
    /// even inside a transaction uncovered for another program.
    pub uncovered_program_counts: BTreeMap<String, usize>,
    /// Covered count under the narrower transfer-only subset of
    /// [`crate::block_bundle::classify_block`], for cross-checking.
    /// This module's `covered` is wider (legacy/v0/v1, all decodable
    /// System instructions plus compute-budget, covered Memo, and
    /// the covered native shapes); the two numbers differing is
    /// expected.
    pub transfer_only_covered: usize,
    /// Covered transactions executed after at least one uncovered
    /// transaction, against state missing uncovered effects.
    pub covered_after_uncovered: usize,
    pub compared: usize,
    pub matched_txs: usize,
    pub diverged_txs: usize,
    pub not_compared: usize,
    pub not_compared_uncovered: usize,
    pub not_compared_missing_expected: usize,
    /// Covered txs not compared due to incomplete
    /// state or over-cap pre-state refusal.
    pub not_compared_incomplete_state: usize,
    /// Compared transactions whose recorded `cu=` could not be
    /// compared (consumption not modelled for that shape).
    pub cu_not_compared_txs: usize,
    /// CU recording partition over compared transactions with a
    /// recorded `cu=`: `cu_compared == cu_matched + cu_diverged`,
    /// and recorded = compared + `cu_not_compared_txs`.
    pub cu_compared_txs: usize,
    pub cu_matched_txs: usize,
    pub cu_diverged_txs: usize,
    /// Compared transactions with no recorded `cu=`.
    pub cu_not_recorded_txs: usize,
    /// Structured divergence log (tx fields, final balances, root).
    pub divergences: Vec<ReplayDivergence>,
    /// Hypercore-definition root of the final replay state,
    /// labelled by `state_source`; see [`replay_state_root`].
    pub actual_state_root: [u8; 32],
    pub root_comparison: RootComparison,
    pub balance_checks: Vec<BalanceCheck>,
    pub balance_divergences: usize,
    pub entries: Vec<BlockReplayEntry>,
    /// Final replay balances of every account in the replay state,
    /// sorted by account id. Under a synthetic or partial state this
    /// is a local artefact, labelled by `state_source`, not a claim
    /// about the source chain's post-block state.
    pub final_balances: BTreeMap<[u8; 32], u64>,
    pub warnings: Vec<String>,
    pub verdict: BlockReplayVerdict,
}

/// Parse a covered loader `Write` instruction's `(offset, bytes)`.
/// Classification already proved the exact shape (discriminant 1,
/// `u32` offset, `u64` length, exact payload); this re-checks
/// defensively and returns `None` for anything else.
fn loader_write_parts(data: &[u8]) -> Option<(usize, &[u8])> {
    if data.len() < 16 || data[0..4] != 1u32.to_le_bytes() {
        return None;
    }
    let offset = u32::from_le_bytes(data[4..8].try_into().ok()?) as usize;
    let byte_count = u64::from_le_bytes(data[8..16].try_into().ok()?) as usize;
    let bytes = data.get(16..16usize.checked_add(byte_count)?)?;
    if 16 + byte_count != data.len() {
        return None;
    }
    Some((offset, bytes))
}

/// Seed the synthetic labelled state: fund every covered
/// transaction's fee payer and System-transfer source that is
/// absent, and invent every covered loader-`Write` buffer (see
/// module docs for exactly what that invention assumes), so the
/// covered subset can execute. Destinations and other accounts
/// start absent, exactly as a fresh account would. A buffer
/// written under conflicting authorities, ending past
/// [`MAX_SYNTHETIC_BUFFER_BYTES`], or past the total invented-byte
/// cap is not seeded and execution-fails as absent, rather than
/// inventing an authority change or unbounded allocation.
/// Deterministic: BTreeMap state, block order.
fn synthetic_state(prepared: &[PreparedTx], ctx: &SystemContext) -> AccountMap {
    // Accounts synthetic funding would create, and buffer
    // requirements: buffer -> (largest write end, authority,
    // authority-consistent).
    let mut fund: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut buffers: BTreeMap<[u8; 32], (usize, [u8; 32], bool)> = BTreeMap::new();
    for tx in prepared {
        let Some(exec) = &tx.exec else {
            continue;
        };
        fund.insert(exec.fee_payer);
        for ix in &exec.instructions {
            if ix.program == SYSTEM_PROGRAM_ID
                && matches!(
                    SystemInstruction::decode(&ix.data),
                    Ok(SystemInstruction::Transfer { .. })
                )
                && let Some(&from_index) = ix.account_indices.first()
                && let Some(from) = exec.keys.get(from_index)
            {
                fund.insert(*from);
            }
            if ix.program == BPF_LOADER_UPGRADEABLE_PROGRAM_ID
                && let Some((offset, bytes)) = loader_write_parts(&ix.data)
                && let [buffer_index, authority_index] = ix.account_indices[..]
                && let (Some(buffer), Some(authority)) =
                    (exec.keys.get(buffer_index), exec.keys.get(authority_index))
            {
                let end = LOADER_BUFFER_METADATA_BYTES
                    .saturating_add(offset)
                    .saturating_add(bytes.len());
                let entry = buffers.entry(*buffer).or_insert((end, *authority, true));
                entry.0 = entry.0.max(end);
                if entry.1 != *authority {
                    entry.2 = false;
                }
            }
        }
    }

    let mut state = AccountMap::new();
    let mut invented_bytes = 0usize;
    for (buffer, (data_len, authority, consistent)) in buffers {
        // A buffer that is also fee payer/transfer source is
        // not invented as a loader buffer (role conflation).
        if fund.contains(&buffer) {
            continue;
        }
        if !consistent
            || data_len > MAX_SYNTHETIC_BUFFER_BYTES
            || invented_bytes.saturating_add(data_len) > MAX_SYNTHETIC_BUFFER_TOTAL_BYTES
        {
            continue;
        }
        let Some(rent_minimum) = ctx.rent.minimum_balance(data_len as u64) else {
            continue;
        };
        invented_bytes += data_len;
        let mut data = vec![0u8; data_len];
        // Buffer state: discriminant 1, authority Some(authority).
        data[0..4].copy_from_slice(&1u32.to_le_bytes());
        data[4] = 1;
        data[5..LOADER_BUFFER_METADATA_BYTES].copy_from_slice(&authority);
        let lamports = rent_minimum;
        state.insert(
            buffer,
            Account {
                lamports,
                owner: BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
                data,
                nonce: 0,
                version: 0,
            },
        );
    }
    for account in fund {
        state
            .entry(account)
            .or_insert_with(|| Account::system(SYNTHETIC_ACCOUNT_LAMPORTS));
    }
    state
}

/// Execute one covered upgradeable-loader `Write` against the
/// working state: `[buffer, authority]` accounts (classification
/// proved exactly two), buffer writable, present, loader-owned,
/// in `Buffer` state (discriminant 1, authority `Option` tag
/// 0/1), authority matching and signing when the buffer names
/// one, and the write range inside the buffer data past the
/// 37-byte metadata. On success the bytes are copied in; lamports
/// never move. Rent-exemption of the buffer is not checked (see
/// module docs: rent post-checks are not modelled). Every failure
/// is a deterministic execution-failure detail; the caller keeps
/// the fee and rolls back, as for any instruction failure.
fn apply_loader_write(working: &mut AccountMap, exec: &ExecTx, ix: &ExecIx) -> Result<(), String> {
    let (offset, bytes) = loader_write_parts(&ix.data)
        .ok_or_else(|| "loader write data is not the covered shape".to_string())?;
    let [buffer_index, authority_index] = ix.account_indices[..] else {
        return Err("loader write accounts are not [buffer, authority]".to_string());
    };
    let buffer_id = exec.keys[buffer_index];
    let authority_id = exec.keys[authority_index];
    if !exec.writable[buffer_index] {
        return Err(format!(
            "loader write buffer {} is not writable",
            encode_hex(&buffer_id)
        ));
    }
    let account = working.get_mut(&buffer_id).ok_or_else(|| {
        format!(
            "loader write buffer {} absent from replay state",
            encode_hex(&buffer_id)
        )
    })?;
    if account.owner != BPF_LOADER_UPGRADEABLE_PROGRAM_ID {
        return Err(format!(
            "loader write buffer {} is not owned by the upgradeable loader",
            encode_hex(&buffer_id)
        ));
    }
    if account.data.len() < LOADER_BUFFER_METADATA_BYTES {
        return Err(format!(
            "loader write buffer {} data is {} bytes, below the \
             {LOADER_BUFFER_METADATA_BYTES}-byte buffer metadata",
            encode_hex(&buffer_id),
            account.data.len()
        ));
    }
    let discriminant = u32::from_le_bytes(account.data[0..4].try_into().expect("4 bytes"));
    if discriminant != 1 {
        return Err(format!(
            "loader write buffer {} is not in Buffer state \
             (state discriminant {discriminant})",
            encode_hex(&buffer_id)
        ));
    }
    match account.data[4] {
        0 => {
            // Authority account must sign even when buffer
            // names no authority.
            if !exec.signer_flags[authority_index] {
                return Err("loader write authority is not a transaction signer \
                     (missing required signature)"
                    .to_string());
            }
        }
        1 => {
            let named: [u8; 32] = account.data[5..LOADER_BUFFER_METADATA_BYTES]
                .try_into()
                .expect("32 bytes");
            if named != authority_id {
                return Err(format!(
                    "loader write authority {} does not match buffer \
                     authority {}",
                    encode_hex(&authority_id),
                    encode_hex(&named)
                ));
            }
            if !exec.signer_flags[authority_index] {
                return Err("loader write authority is not a transaction signer \
                     (missing required signature)"
                    .to_string());
            }
        }
        tag => {
            return Err(format!(
                "loader write buffer {} authority option tag {tag} is not 0 or 1",
                encode_hex(&buffer_id)
            ));
        }
    }
    let start = LOADER_BUFFER_METADATA_BYTES
        .checked_add(offset)
        .ok_or_else(|| "loader write offset overflows".to_string())?;
    let end = start
        .checked_add(bytes.len())
        .ok_or_else(|| "loader write end overflows".to_string())?;
    if end > account.data.len() {
        return Err(format!(
            "loader write of {} bytes at offset {offset} ends at {end}, \
             past buffer data length {}",
            bytes.len(),
            account.data.len()
        ));
    }
    account.data[start..end].copy_from_slice(bytes);
    Ok(())
}

fn balances_after(state: &AccountMap, exec: &ExecTx) -> Vec<([u8; 32], Option<u64>)> {
    let mut accounts: Vec<[u8; 32]> = exec
        .keys
        .iter()
        .zip(exec.writable.iter())
        .filter(|(_, writable)| **writable)
        .map(|(key, _)| *key)
        .collect();
    accounts.sort();
    accounts.dedup();
    accounts
        .into_iter()
        .map(|account| (account, state.get(&account).map(|a| a.lamports)))
        .collect()
}

/// Sum of data lengths of the transaction's resolved accounts in
/// `state` (absent = 0), the pipeline's loaded-accounts model.
fn loaded_data_bytes(state: &AccountMap, exec: &ExecTx) -> u64 {
    exec.keys.iter().fold(0u64, |acc, key| {
        acc.saturating_add(state.get(key).map_or(0, |a| a.data.len() as u64))
    })
}

/// Execute one covered transaction against `state`, mutating it
/// exactly as the module docs describe. `seen` holds transaction ids
/// already executed in this replay (duplicate guard).
fn execute_covered(
    exec: &ExecTx,
    state: &mut AccountMap,
    seen: &mut BTreeSet<[u8; 32]>,
    ctx: &SystemContext,
    allocation_budget_used: &mut u64,
    closed_lookup_tables: &BTreeSet<[u8; 32]>,
    lookup_tables_referenced: &[[u8; 32]],
) -> ActualOutcome {
    let outcome = |status, fee_charged, error, cu_not_modelled, state: &AccountMap| ActualOutcome {
        status,
        fee_charged,
        compute_units: None,
        cu_not_modelled,
        error,
        balances_after: balances_after(state, exec),
    };

    // Signatures first; a rejected tx never enters `seen`, so
    // an identical second copy is also rejected, not duplicate.
    for (index, (key, signature)) in exec.signers.iter().enumerate() {
        if !verify_signature(key, signature, &exec.message_bytes) {
            return outcome(
                OutcomeStatus::Rejected,
                0,
                Some(format!("signature verification failed for signer {index}")),
                Some(CuNotModelledReason::RejectedBeforeExecution),
                state,
            );
        }
    }
    // Lookup-load failure: a table closed earlier in this block
    // no longer resolves. Rejected, no fee, id not consumed.
    if let Some(table) = lookup_tables_referenced
        .iter()
        .find(|table| closed_lookup_tables.contains(*table))
    {
        return outcome(
            OutcomeStatus::Rejected,
            0,
            Some(format!(
                "lookup table {} was closed earlier in this block; \
                 transaction cannot load its accounts",
                encode_hex(table)
            )),
            Some(CuNotModelledReason::RejectedBeforeExecution),
            state,
        );
    }
    if !seen.insert(exec.tx_id) {
        return outcome(
            OutcomeStatus::ExecutionFailed,
            0,
            Some("duplicate transaction id in replay".to_string()),
            Some(CuNotModelledReason::Duplicate),
            state,
        );
    }

    // Fee and model limits were resolved at classification, the way
    // the pipeline resolves them. Payer pre-check failures are
    // execution failures with no fee, as in the pipeline.
    let fee = exec.fee;
    let payer = exec.fee_payer;
    match state.get(&payer) {
        None => {
            return outcome(
                OutcomeStatus::ExecutionFailed,
                0,
                Some(format!(
                    "fee payer {} absent from replay state",
                    encode_hex(&payer)
                )),
                Some(CuNotModelledReason::PreExecutionFailure),
                state,
            );
        }
        Some(account) if account.lamports < fee => {
            return outcome(
                OutcomeStatus::ExecutionFailed,
                0,
                Some(format!(
                    "fee payer {} holds {} lamports, fee is {fee}",
                    encode_hex(&payer),
                    account.lamports
                )),
                Some(CuNotModelledReason::PreExecutionFailure),
                state,
            );
        }
        // Fee payer must be system-owned and rent-exempt
        // (or exactly drained) after the fee. No executable flag
        // exists in the account model; owner check is the proxy.
        Some(account) if account.owner != SYSTEM_PROGRAM_ID => {
            return outcome(
                OutcomeStatus::ExecutionFailed,
                0,
                Some(format!(
                    "fee payer {} is not owned by the system program",
                    encode_hex(&payer)
                )),
                Some(CuNotModelledReason::PreExecutionFailure),
                state,
            );
        }
        Some(account)
            if account.lamports - fee != 0
                && ctx
                    .rent
                    .minimum_balance(account.data.len() as u64)
                    .is_none_or(|minimum| account.lamports - fee < minimum) =>
        {
            return outcome(
                OutcomeStatus::ExecutionFailed,
                0,
                Some(format!(
                    "fee payer {} would not be rent-exempt after the fee",
                    encode_hex(&payer)
                )),
                Some(CuNotModelledReason::PreExecutionFailure),
                state,
            );
        }
        Some(_) => {}
    }

    // Loaded-data limit checked before any snapshot clone,
    // so the limit bounds clone work. Fee is still charged (and a
    // zeroed payer purged), matching the previous failure point.
    if let Some(limit) = exec.loaded_accounts_data_size_limit {
        let loaded = loaded_data_bytes(state, exec);
        if loaded > u64::from(limit) {
            state
                .get_mut(&payer)
                .expect("fee payer checked above")
                .lamports -= fee;
            if state.get(&payer).is_some_and(|a| a.lamports == 0) {
                state.remove(&payer);
            }
            return outcome(
                OutcomeStatus::ExecutionFailed,
                fee,
                Some(format!(
                    "loaded accounts data size limit exceeded: {loaded} bytes > limit {limit}"
                )),
                Some(CuNotModelledReason::FailurePoint),
                state,
            );
        }
    }
    // Total allocation budget across the replay: sum of
    // CreateAccount/Allocate space, checked before execution.
    let allocation_space: u64 = exec
        .instructions
        .iter()
        .filter(|ix| ix.program == SYSTEM_PROGRAM_ID)
        .filter_map(|ix| SystemInstruction::decode(&ix.data).ok())
        .map(|ix| match ix {
            SystemInstruction::CreateAccount { space, .. } => space,
            SystemInstruction::Allocate { space } => space,
            _ => 0,
        })
        .fold(0u64, u64::saturating_add);
    if allocation_budget_used.saturating_add(allocation_space) > MAX_REPLAY_ALLOCATION_BYTES {
        state
            .get_mut(&payer)
            .expect("fee payer checked above")
            .lamports -= fee;
        if state.get(&payer).is_some_and(|a| a.lamports == 0) {
            state.remove(&payer);
        }
        return outcome(
            OutcomeStatus::ExecutionFailed,
            fee,
            Some(format!(
                "replay allocation budget exceeded: {allocation_space} bytes \
                 would exceed {MAX_REPLAY_ALLOCATION_BYTES} total"
            )),
            Some(CuNotModelledReason::FailurePoint),
            state,
        );
    }
    *allocation_budget_used = allocation_budget_used.saturating_add(allocation_space);
    // Snapshot only writable touched accounts plus the
    // fee payer, not every resolved key (read-only 10 MiB accounts
    // are never cloned). Fee is debited first; failure restores
    // the post-fee snapshot, keeping the fee.
    let mut touched_ids: Vec<[u8; 32]> = exec
        .keys
        .iter()
        .zip(exec.writable.iter())
        .filter(|(_, writable)| **writable)
        .map(|(key, _)| *key)
        .collect();
    touched_ids.push(payer);
    touched_ids.sort();
    touched_ids.dedup();
    state
        .get_mut(&payer)
        .expect("fee payer checked above")
        .lamports -= fee;
    let snapshot: Vec<([u8; 32], Option<Account>)> = touched_ids
        .iter()
        .map(|id| (*id, state.get(id).cloned()))
        .collect();
    let restore = |state: &mut AccountMap| {
        for (id, prior) in &snapshot {
            match prior {
                Some(account) => {
                    state.insert(*id, account.clone());
                }
                None => {
                    state.remove(id);
                }
            }
        }
        // Purge zero-lamport touched accounts.
        for id in &touched_ids {
            if state.get(id).is_some_and(|a| a.lamports == 0) {
                state.remove(id);
            }
        }
    };
    macro_rules! fail_with_fee {
        ($state:expr, $error:expr $(,)?) => {{
            restore($state);
            return outcome(
                OutcomeStatus::ExecutionFailed,
                fee,
                Some($error),
                Some(CuNotModelledReason::FailurePoint),
                $state,
            );
        }};
    }

    // Loaded-accounts limit was checked pre-snapshot above;
    // the post-execution re-check below remains.
    let mut consumed_units: u64 = 0;
    for (ix_index, ix) in exec.instructions.iter().enumerate() {
        // Charge before running, compute-budget instructions (and
        // v1 no-ops) included: exact 150 CUs for System/Compute
        // Budget, the allocation bound for covered Memo / Ed25519 /
        // loader Write (whose enforced limit classification already
        // proved sufficient). Equal to the limit commits.
        consumed_units = consumed_units.saturating_add(if is_memo_program(&ix.program) {
            MEMO_COVERED_COMPUTE_UNIT_ALLOCATION
        } else if ix.program == ED25519_PROGRAM_ID {
            // Per-entry bound (count byte; classification capped it).
            ED25519_COVERED_COMPUTE_UNIT_ALLOCATION
                .saturating_mul(u64::from(ix.data.first().copied().unwrap_or(0)))
        } else if ix.program == BPF_LOADER_UPGRADEABLE_PROGRAM_ID {
            BPF_LOADER_WRITE_COVERED_COMPUTE_UNIT_ALLOCATION
        } else if ix.program == ALT_PROGRAM_ID {
            ALT_COVERED_COMPUTE_UNIT_ALLOCATION
        } else if is_stake_program(&ix.program) {
            STAKE_COVERED_COMPUTE_UNIT_ALLOCATION
        } else if is_spl_token_program(&ix.program) {
            TOKEN_COVERED_COMPUTE_UNIT_ALLOCATION
        } else if is_vote_program(&ix.program) {
            VOTE_COVERED_COMPUTE_UNIT_ALLOCATION
        } else {
            compute_budget::instruction_compute_units(&ix.program)
                .expect("classification proved System/Compute Budget only")
        });
        if let Some(limit) = exec.compute_unit_limit
            && consumed_units > u64::from(limit)
        {
            fail_with_fee!(
                state,
                format!(
                    "compute unit limit exceeded: instruction {ix_index} brings \
                         consumption to {consumed_units} units > limit {limit}"
                ),
            );
        }
        if is_compute_budget_program(&ix.program) {
            continue; // configuration only; v1: ignored no-op (still charged above)
        }
        if is_memo_program(&ix.program) {
            let signer_flags: Vec<bool> = ix
                .account_indices
                .iter()
                .map(|&i| exec.signer_flags[i])
                .collect();
            if let Err(error) = validate_memo_instruction(&ix.data, &signer_flags) {
                fail_with_fee!(state, format!("instruction {ix_index} failed: {error}"));
            }
            continue; // validated; no state effect
        }
        if ix.program == ED25519_PROGRAM_ID {
            // Classification strict-verified every entry and
            // cached the index; data is immutable since, so reuse
            // it. Uncached indices (defensive) still verify here.
            if !exec.verified_ed25519.contains(&ix_index) {
                let all_datas: Vec<&[u8]> = exec
                    .instructions
                    .iter()
                    .map(|other| other.data.as_slice())
                    .collect();
                if let Err(error) = verify_ed25519_instruction(&ix.data, &all_datas, ix_index) {
                    fail_with_fee!(
                        state,
                        format!("instruction {ix_index} failed: ed25519 precompile {error}"),
                    );
                }
            }
            continue;
        }
        if ix.program == BPF_LOADER_UPGRADEABLE_PROGRAM_ID {
            if let Err(error) = apply_loader_write(state, exec, ix) {
                fail_with_fee!(state, format!("instruction {ix_index} failed: {error}"));
            }
            continue;
        }
        if ix.program == ALT_PROGRAM_ID {
            let metas: Vec<AccountMeta> = ix
                .account_indices
                .iter()
                .map(|&i| AccountMeta {
                    id: exec.keys[i],
                    is_signer: exec.signer_flags[i],
                    is_writable: exec.writable[i],
                })
                .collect();
            let context = exec
                .alt_context
                .clone()
                .unwrap_or_else(|| AltContext::new(0));
            if let Err(error) = apply_alt_instruction(state, &metas, &ix.data, &context, ctx.rent) {
                fail_with_fee!(state, format!("instruction {ix_index} failed: {error}"));
            }
            continue;
        }
        if is_stake_program(&ix.program) {
            let metas: Vec<AccountMeta> = ix
                .account_indices
                .iter()
                .map(|&i| AccountMeta {
                    id: exec.keys[i],
                    is_signer: exec.signer_flags[i],
                    is_writable: exec.writable[i],
                })
                .collect();
            // Classification proved the exact covered shape;
            // re-derive the decoded instruction from the same
            // data + metas (deterministic, no stored form).
            match stake_covered_shape(&ix.data, &metas) {
                Ok(stake_ix) => {
                    if let Err(error) = apply_stake_covered(state, &metas, &stake_ix, ctx) {
                        fail_with_fee!(state, format!("instruction {ix_index} failed: {error}"));
                    }
                }
                Err(error) => {
                    fail_with_fee!(state, format!("instruction {ix_index} failed: {error}"));
                }
            }
            continue;
        }
        if is_vote_program(&ix.program) {
            let metas: Vec<AccountMeta> = ix
                .account_indices
                .iter()
                .map(|&i| AccountMeta {
                    id: exec.keys[i],
                    is_signer: exec.signer_flags[i],
                    is_writable: exec.writable[i],
                })
                .collect();
            // Classification proved the exact covered shape;
            // re-derive the decoded instruction from the same
            // data + metas (deterministic, no stored form).
            // Account state is the execution outcome: absent,
            // wrong-owner, wrong-version, or wrong-authority
            // vote accounts execution-fail with the fee;
            // synthetic state invents no vote accounts.
            match vote_covered_shape(&ix.data, &metas) {
                Ok(vote_ix) => {
                    if let Err(error) = apply_vote_covered(state, &metas, &vote_ix, ctx) {
                        fail_with_fee!(state, format!("instruction {ix_index} failed: {error}"));
                    }
                }
                Err(error) => {
                    fail_with_fee!(state, format!("instruction {ix_index} failed: {error}"));
                }
            }
            continue;
        }
        if is_spl_token_program(&ix.program) {
            let metas: Vec<AccountMeta> = ix
                .account_indices
                .iter()
                .map(|&i| AccountMeta {
                    id: exec.keys[i],
                    is_signer: exec.signer_flags[i],
                    is_writable: exec.writable[i],
                })
                .collect();
            // Classification proved the exact covered shape;
            // re-derive the decoded instruction from the same
            // data + metas (deterministic, no stored form).
            // Account state is the execution outcome: absent or
            // wrong token/mint accounts execution-fail with the
            // fee; synthetic state invents no token accounts.
            match token_covered_shape(&ix.data, &metas) {
                Ok(token_ix) => {
                    if let Err(error) = apply_token(state, &metas, &token_ix, ctx.rent) {
                        fail_with_fee!(state, format!("instruction {ix_index} failed: {error}"));
                    }
                }
                Err(error) => {
                    fail_with_fee!(state, format!("instruction {ix_index} failed: {error}"));
                }
            }
            continue;
        }
        debug_assert_eq!(ix.program, SYSTEM_PROGRAM_ID);
        let decoded = SystemInstruction::decode(&ix.data)
            .expect("classification proved system instruction decodes");
        let metas: Vec<AccountMeta> = ix
            .account_indices
            .iter()
            .map(|&i| AccountMeta {
                id: exec.keys[i],
                is_signer: exec.signer_flags[i],
                is_writable: exec.writable[i],
            })
            .collect();
        if let Err(error) = apply(state, &metas, &decoded, ctx) {
            fail_with_fee!(state, format!("instruction {ix_index} failed: {error}"));
        }
    }
    if let Some(limit) = exec.loaded_accounts_data_size_limit {
        let loaded = loaded_data_bytes(state, exec);
        if loaded > u64::from(limit) {
            fail_with_fee!(
                state,
                format!(
                    "loaded accounts data size limit exceeded after execution: \
                     {loaded} bytes > limit {limit}"
                ),
            );
        }
    }
    // Purge zero-lamport touched accounts at commit.
    for id in &touched_ids {
        if state.get(id).is_some_and(|a| a.lamports == 0) {
            state.remove(id);
        }
    }
    // Exact CU only when every instruction is System / Compute
    // Budget (150 each, the model's exact builtin cost). Any
    // covered Memo / Ed25519 / loader Write was charged an
    // allocation bound, which is not consumption.
    let all_builtin = exec
        .instructions
        .iter()
        .all(|ix| compute_budget::instruction_compute_units(&ix.program).is_some());
    if all_builtin {
        ActualOutcome {
            status: OutcomeStatus::Committed,
            fee_charged: fee,
            compute_units: Some(150 * exec.instructions.len() as u64),
            cu_not_modelled: None,
            error: None,
            balances_after: balances_after(state, exec),
        }
    } else {
        outcome(
            OutcomeStatus::Committed,
            fee,
            None,
            Some(CuNotModelledReason::AllocationBoundOnly),
            state,
        )
    }
}

/// Replay one bundle through the covered subset and compare against
/// its recorded expectations. See the module docs for the subset, the
/// execution model, and what the verdict does and does not claim.
pub fn replay_block(bundle: &BlockBundle, options: &ReplayOptions) -> BlockReplayReport {
    let alt_context = AltContext {
        slot: bundle.slot,
        slot_hashes: options.slot_hashes.clone(),
    };
    // Lookup sources, exact (module docs): bundle-declared, then
    // fetched contents exact-filtered and merged, then ALT-owned
    // pre-state accounts parsed as real tables. Any conflict or
    // unusable table is invalid; referencing txs are uncovered.
    let mut source_warnings: Vec<String> = Vec::new();
    let mut supplied: Vec<AltContents> = Vec::new();
    let mut invalid_supplied: BTreeSet<[u8; 32]> = BTreeSet::new();
    for contents in &options.alt_contents {
        let mut reject: Option<String> = None;
        if let Some(deactivation) = contents.deactivation_slot
            && deactivation != u64::MAX
            && deactivation != bundle.slot
        {
            match &options.slot_hashes {
                Some(hashes) if hashes.contains(&deactivation) => {}
                Some(_) => {
                    reject = Some(format!(
                        "deactivated at slot {deactivation}, no longer in slot hashes"
                    ));
                }
                None => {
                    reject = Some(format!(
                        "deactivating since slot {deactivation} but slot hashes                          unknown; usability cannot be decided"
                    ));
                }
            }
        }
        if reject.is_none()
            && let Some(extended) = contents.last_extended_slot
            && extended >= bundle.slot
        {
            reject = Some(format!(
                "last extended at slot {extended}, at/after block slot {};                  fetched shape carries no start index, so the usable slice                  cannot be decided exactly",
                bundle.slot
            ));
        }
        match reject {
            Some(reason) => {
                invalid_supplied.insert(contents.table);
                source_warnings.push(format!(
                    "lookup table {} supplied contents refused: {reason}",
                    encode_hex(&contents.table)
                ));
            }
            None => supplied.push(contents.clone()),
        }
    }
    let declared_lookups = match merge_alt_contents(&bundle.lookups, &supplied, bundle.slot) {
        Ok((merged, findings)) => {
            for finding in findings {
                source_warnings.push(format!(
                    "lookup table {} {}: {}",
                    encode_hex(&finding.table),
                    finding.kind,
                    finding.detail
                ));
            }
            merged
        }
        Err(findings) => {
            for finding in findings {
                if finding.blocker {
                    invalid_supplied.insert(finding.table);
                }
                source_warnings.push(format!(
                    "lookup table {} {}: {}",
                    encode_hex(&finding.table),
                    finding.kind,
                    finding.detail
                ));
            }
            bundle.lookups.clone()
        }
    };
    let (mut tables, mut invalid_tables, lookup_warnings) =
        build_lookup_map(&declared_lookups, bundle.slot);
    invalid_tables.extend(invalid_supplied);
    for table in &invalid_tables {
        tables.remove(table);
    }
    if let Some(pre_state) = &options.pre_state {
        for (table, account) in &pre_state.accounts {
            if account.owner != ALT_PROGRAM_ID {
                continue;
            }
            match usable_contents_from_account(&account.owner, &account.data, &alt_context) {
                Ok(Some(addresses)) => match tables.get(table) {
                    Some(existing) if *existing != addresses => {
                        tables.remove(table);
                        invalid_tables.insert(*table);
                        source_warnings.push(format!(
                            "lookup table {} declared/fetched contents conflict \
                             with the usable contents of the pre-state ALT \
                             account; refusing to pick one",
                            encode_hex(table)
                        ));
                    }
                    Some(_) => {}
                    None => {
                        if !invalid_tables.contains(table) {
                            tables.insert(*table, addresses);
                        }
                    }
                },
                Ok(None) => unreachable!("ALT-owned account"),
                Err(error) => {
                    tables.remove(table);
                    invalid_tables.insert(*table);
                    source_warnings.push(format!(
                        "lookup table {} pre-state ALT account unusable: {error}",
                        encode_hex(table)
                    ));
                }
            }
        }
    }
    let prepared: Vec<PreparedTx> = bundle
        .txs
        .iter()
        .enumerate()
        .map(|(index, tx)| {
            prepare_tx(
                index,
                &tx.wire_bytes,
                &tables,
                &invalid_tables,
                Some(&alt_context),
            )
        })
        .collect();

    let mut warnings = lookup_warnings;
    warnings.extend(source_warnings);
    let mut prestate_over_cap = false;
    let (mut state, state_source) = match &options.pre_state {
        Some(pre_state) => {
            let label = if pre_state.label.trim().is_empty() {
                warnings.push(
                    "pre-state supplied with an empty provenance label; \
                     reported as unlabelled-pre-state"
                        .to_string(),
                );
                "unlabelled-pre-state".to_string()
            } else {
                pre_state.label.clone()
            };
            let source = match pre_state.source {
                PreStateSource::BundleProvided => ReplayStateSource::BundleProvided { label },
                PreStateSource::CallerProvided => ReplayStateSource::CallerProvided { label },
            };
            // Pre-state size cap + zero purge.
            let total_data: usize = pre_state
                .accounts
                .values()
                .fold(0usize, |acc, a| acc.saturating_add(a.data.len()));
            if pre_state.accounts.len() > 100_000 || total_data > 64 * 1024 * 1024 {
                // Hard refusal: do not clone or execute
                // against over-cap state at all.
                prestate_over_cap = true;
                warnings.push(format!(
                    "pre-state exceeds replay cap ({} accounts, {total_data} data bytes); \
                     replay refused, nothing executed or compared",
                    pre_state.accounts.len()
                ));
                // Empty state; covered txs are not executed below.
                (AccountMap::new(), source)
            } else {
                let mut accounts = pre_state.accounts.clone();
                let zero_count = accounts.values().filter(|a| a.lamports == 0).count();
                if zero_count > 0 {
                    warnings.push(format!(
                        "{zero_count} zero-lamport pre-state account(s) purged"
                    ));
                    accounts.retain(|_, a| a.lamports > 0);
                }
                (accounts, source)
            }
        }
        None => {
            warnings.push(
                "no pre-state supplied: replay ran against synthetic labelled \
                 state (invented funding and loader buffers), not \
                 source-chain state"
                    .to_string(),
            );
            (
                synthetic_state(&prepared, &options.system_context),
                ReplayStateSource::SyntheticLabelled,
            )
        }
    };

    let total = prepared.len();
    let covered = prepared
        .iter()
        .filter(|tx| tx.classification.covered())
        .count();
    let mut reason_counts: BTreeMap<ReplayUncoveredKind, usize> = BTreeMap::new();
    for tx in &prepared {
        let kinds: BTreeSet<ReplayUncoveredKind> =
            tx.classification.reasons.iter().map(|r| r.kind).collect();
        for kind in kinds {
            *reason_counts.entry(kind).or_insert(0) += 1;
        }
    }

    let mut primary_reason_counts: BTreeMap<ReplayUncoveredKind, usize> = BTreeMap::new();
    let mut missing_lookup_table_counts: BTreeMap<String, usize> = BTreeMap::new();
    for tx in &prepared {
        if let Some(primary) = tx.classification.primary_reason() {
            *primary_reason_counts.entry(primary).or_insert(0) += 1;
        }
        for table in &tx.classification.lookup_tables_missing {
            *missing_lookup_table_counts
                .entry(encode_hex(table))
                .or_insert(0) += 1;
        }
    }
    let mut version_counts: BTreeMap<ReplayTxVersion, usize> = BTreeMap::new();
    let mut covered_by_version: BTreeMap<ReplayTxVersion, usize> = BTreeMap::new();
    let mut uncovered_by_version: BTreeMap<ReplayTxVersion, usize> = BTreeMap::new();
    let mut uncovered_program_counts: BTreeMap<String, usize> = BTreeMap::new();
    for tx in &prepared {
        *version_counts.entry(tx.classification.version).or_insert(0) += 1;
        if tx.classification.covered() {
            *covered_by_version
                .entry(tx.classification.version)
                .or_insert(0) += 1;
        } else {
            *uncovered_by_version
                .entry(tx.classification.version)
                .or_insert(0) += 1;
            let programs: BTreeSet<[u8; 32]> = tx
                .classification
                .instructions
                .iter()
                .filter(|ix| {
                    ix.program_id != SYSTEM_PROGRAM_ID
                        && !is_compute_budget_program(&ix.program_id)
                        && !is_memo_program(&ix.program_id)
                        // Covered-shape instructions are not a
                        // coverage gap, even in a transaction
                        // uncovered for another program.
                        && !ix.covered_shape
                })
                .map(|ix| ix.program_id)
                .collect();
            for program in programs {
                *uncovered_program_counts
                    .entry(encode_hex(&program))
                    .or_insert(0) += 1;
            }
        }
    }

    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut seen_uncovered = false;
    let mut covered_after_uncovered = 0usize;
    let mut compared = 0usize;
    let mut matched_txs = 0usize;
    let mut diverged_txs = 0usize;
    let mut not_compared_uncovered = 0usize;
    let mut not_compared_missing_expected = 0usize;
    let mut not_compared_incomplete_state = 0usize;
    let mut allocation_budget_used: u64 = 0;
    let mut closed_lookup_tables: BTreeSet<[u8; 32]> = BTreeSet::new();
    // Fully_covered evidence tracking.
    let mut all_fees_recorded = true;
    let mut all_modelled_cu_recorded = true;
    let mut cu_not_compared_txs = 0usize;
    let mut cu_compared_txs = 0usize;
    let mut cu_matched_txs = 0usize;
    let mut cu_diverged_txs = 0usize;
    let mut cu_not_recorded_txs = 0usize;
    let mut divergence_log: Vec<ReplayDivergence> = Vec::new();
    let mut entries = Vec::with_capacity(total);

    for (tx, bundle_tx) in prepared.into_iter().zip(bundle.txs.iter()) {
        let index = tx.classification.index;
        let expected = bundle_tx.expected;
        if !tx.classification.covered() {
            // Valid-signature uncovered txs enter duplicate set.
            if tx.signatures_valid
                && let Some(tx_id) = tx.tx_id
            {
                seen.insert(tx_id);
            }
            seen_uncovered = true;
            not_compared_uncovered += 1;
            entries.push(BlockReplayEntry {
                index,
                classification: tx.classification,
                expected,
                actual: None,
                verdict: ReplayTxVerdict::NotCompared(ReplayNotCompared::Uncovered),
                // Recorded CU was not compared; agree with cu_comparison.
                cu_not_compared: expected.is_some_and(|e| e.compute_units.is_some()),
                cu_comparison: CuComparison {
                    expected: expected.and_then(|e| e.compute_units),
                    actual: None,
                    model: "not-modelled:uncovered".to_string(),
                    status: if expected.is_some_and(|e| e.compute_units.is_some()) {
                        CuComparisonStatus::NotCompared(CuNotModelledReason::Uncovered)
                    } else if expected.is_some() {
                        CuComparisonStatus::NotRecorded
                    } else {
                        CuComparisonStatus::MissingExpected
                    },
                    delta: None,
                },
                executed_after_uncovered: false,
            });
            continue;
        }
        let executed_after_uncovered = seen_uncovered;
        if executed_after_uncovered {
            covered_after_uncovered += 1;
        }
        if prestate_over_cap {
            not_compared_incomplete_state += 1;
            entries.push(BlockReplayEntry {
                index,
                classification: tx.classification,
                expected,
                actual: None,
                verdict: ReplayTxVerdict::NotCompared(ReplayNotCompared::PreStateOverCap),
                cu_not_compared: expected.is_some_and(|e| e.compute_units.is_some()),
                cu_comparison: CuComparison {
                    expected: expected.and_then(|e| e.compute_units),
                    actual: None,
                    model: "not-modelled:pre-state-over-cap".to_string(),
                    status: if expected.is_some_and(|e| e.compute_units.is_some()) {
                        CuComparisonStatus::NotCompared(CuNotModelledReason::IncompleteState)
                    } else if expected.is_some() {
                        CuComparisonStatus::NotRecorded
                    } else {
                        CuComparisonStatus::MissingExpected
                    },
                    delta: None,
                },
                executed_after_uncovered: false,
            });
            continue;
        }
        let actual = execute_covered(
            tx.exec.as_ref().expect("covered tx is prepared"),
            &mut state,
            &mut seen,
            &options.system_context,
            &mut allocation_budget_used,
            &closed_lookup_tables,
            &tx.classification.lookup_tables_referenced,
        );
        if actual.status == OutcomeStatus::Committed
            && let Some(exec) = tx.exec.as_ref()
        {
            for ix in &exec.instructions {
                if ix.program == ALT_PROGRAM_ID
                    && ix.data.len() == 4
                    && u32::from_le_bytes(ix.data[0..4].try_into().expect("4 bytes")) == 4
                    && let Some(&table_index) = ix.account_indices.first()
                    && let Some(table) = exec.keys.get(table_index)
                {
                    closed_lookup_tables.insert(*table);
                }
            }
        }
        let cu_model = match actual.cu_not_modelled {
            None => "exact-builtin-150".to_string(),
            Some(why) => format!("not-modelled:{}", why.as_str()),
        };
        let (verdict, cu_not_compared, cu_comparison) = if executed_after_uncovered {
            // Executed against incomplete state; never
            // counted matched/diverged whatever was recorded.
            not_compared_incomplete_state += 1;
            (
                ReplayTxVerdict::NotCompared(ReplayNotCompared::IncompleteState),
                expected.is_some_and(|e| e.compute_units.is_some()),
                CuComparison {
                    expected: expected.and_then(|e| e.compute_units),
                    actual: actual.compute_units,
                    model: cu_model.clone(),
                    status: if expected.is_some_and(|e| e.compute_units.is_some()) {
                        CuComparisonStatus::NotCompared(CuNotModelledReason::IncompleteState)
                    } else if expected.is_some() {
                        CuComparisonStatus::NotRecorded
                    } else {
                        CuComparisonStatus::MissingExpected
                    },
                    delta: None,
                },
            )
        } else {
            match expected {
                None => {
                    not_compared_missing_expected += 1;
                    (
                        ReplayTxVerdict::NotCompared(ReplayNotCompared::MissingExpected),
                        false,
                        CuComparison {
                            expected: None,
                            actual: actual.compute_units,
                            model: cu_model.clone(),
                            status: CuComparisonStatus::MissingExpected,
                            delta: None,
                        },
                    )
                }
                Some(expected) => {
                    compared += 1;
                    if expected.fee_lamports.is_none() {
                        all_fees_recorded = false;
                    }
                    if actual.compute_units.is_some() && expected.compute_units.is_none() {
                        all_modelled_cu_recorded = false;
                    }
                    let mut divergences = Vec::new();
                    if actual.status != expected.status {
                        divergence_log.push(ReplayDivergence {
                            tx_index: Some(index),
                            field: DivergenceField::Status,
                            expected: expected.status.to_string(),
                            actual: actual.status.to_string(),
                            detail: format!("tx {index} status"),
                        });
                        divergences.push(format!(
                            "tx {index}: status expected {}, actual {}",
                            expected.status, actual.status
                        ));
                    }
                    if let Some(expected_fee) = expected.fee_lamports
                        && actual.fee_charged != expected_fee
                    {
                        divergence_log.push(ReplayDivergence {
                            tx_index: Some(index),
                            field: DivergenceField::Fee,
                            expected: expected_fee.to_string(),
                            actual: actual.fee_charged.to_string(),
                            detail: format!("tx {index} fee lamports"),
                        });
                        divergences.push(format!(
                            "tx {index}: fee expected {expected_fee} lamports, \
                         actual {} lamports",
                            actual.fee_charged
                        ));
                    }
                    // CU compares only in the exact builtin case;
                    // otherwise recorded CU is flagged with the named
                    // metering gap, never dropped or matched.
                    let (cu_status, cu_delta) = match (expected.compute_units, actual.compute_units)
                    {
                        (None, _) => {
                            cu_not_recorded_txs += 1;
                            (CuComparisonStatus::NotRecorded, None)
                        }
                        (Some(recorded), Some(modelled)) => {
                            cu_compared_txs += 1;
                            let delta = i128::from(modelled) - i128::from(recorded);
                            if modelled == recorded {
                                cu_matched_txs += 1;
                                (CuComparisonStatus::Matched, Some(delta))
                            } else {
                                cu_diverged_txs += 1;
                                divergence_log.push(ReplayDivergence {
                                    tx_index: Some(index),
                                    field: DivergenceField::ComputeUnits,
                                    expected: recorded.to_string(),
                                    actual: modelled.to_string(),
                                    detail: format!(
                                        "tx {index} compute units (exact-builtin-150 model)"
                                    ),
                                });
                                divergences.push(format!(
                                    "tx {index}: compute units expected {recorded}, \
                                 actual {modelled} (exact-builtin-150 model)"
                                ));
                                (CuComparisonStatus::Diverged, Some(delta))
                            }
                        }
                        (Some(_), None) => {
                            cu_not_compared_txs += 1;
                            (
                                CuComparisonStatus::NotCompared(
                                    actual
                                        .cu_not_modelled
                                        .unwrap_or(CuNotModelledReason::FailurePoint),
                                ),
                                None,
                            )
                        }
                    };
                    let cu_not_compared = matches!(cu_status, CuComparisonStatus::NotCompared(_));
                    let cu_comparison = CuComparison {
                        expected: expected.compute_units,
                        actual: actual.compute_units,
                        model: cu_model.clone(),
                        status: cu_status,
                        delta: cu_delta,
                    };
                    if divergences.is_empty() {
                        matched_txs += 1;
                        (ReplayTxVerdict::Matched, cu_not_compared, cu_comparison)
                    } else {
                        diverged_txs += 1;
                        (
                            ReplayTxVerdict::Diverged(divergences),
                            cu_not_compared,
                            cu_comparison,
                        )
                    }
                }
            }
        };
        entries.push(BlockReplayEntry {
            index,
            classification: tx.classification,
            expected,
            actual: Some(actual),
            verdict,
            cu_not_compared,
            cu_comparison,
            executed_after_uncovered,
        });
    }

    // Synthetic state is invented funding: recorded final balances
    // are not comparable against it (same rule as the state root),
    // so they can neither match nor diverge there.
    let balances_comparable =
        covered == total && !prestate_over_cap && !state_source.is_synthetic();
    let balance_checks: Vec<BalanceCheck> = options
        .expected_final_balances
        .iter()
        .map(|(account, expected)| {
            let actual = state.get(account).map(|a| a.lamports);
            BalanceCheck {
                account: *account,
                expected_lamports: *expected,
                actual_lamports: actual,
                matched: balances_comparable && actual == Some(*expected),
                comparable: balances_comparable,
            }
        })
        .collect();
    let balance_divergences = balance_checks
        .iter()
        .filter(|c| c.comparable && !c.matched)
        .count();
    for check in balance_checks.iter().filter(|c| c.comparable && !c.matched) {
        divergence_log.push(ReplayDivergence {
            tx_index: None,
            field: DivergenceField::FinalBalance,
            expected: check.expected_lamports.to_string(),
            actual: check
                .actual_lamports
                .map(|v| v.to_string())
                .unwrap_or_else(|| "absent".to_string()),
            detail: format!("final balance of {}", encode_hex(&check.account)),
        });
    }

    // Root parity: always compute, compare only when comparable.
    let actual_state_root = replay_state_root(&state);
    let uncovered = total - covered;
    let root_comparison = match bundle.expected_root {
        None => RootComparison::NotPinned,
        Some(_) if prestate_over_cap => RootComparison::NotComparablePreStateOverCap,
        Some(_) if uncovered > 0 => RootComparison::NotComparableUncovered { uncovered },
        Some(_) if state_source.is_synthetic() => RootComparison::NotComparableSyntheticState,
        Some(expected) if expected == actual_state_root => RootComparison::Matched,
        Some(expected) => {
            divergence_log.push(ReplayDivergence {
                tx_index: None,
                field: DivergenceField::StateRoot,
                expected: encode_hex(&expected),
                actual: encode_hex(&actual_state_root),
                detail: "final replay state root (Hypercore definition)".to_string(),
            });
            RootComparison::Mismatched {
                expected,
                actual: actual_state_root,
            }
        }
    };
    let root_mismatched = matches!(root_comparison, RootComparison::Mismatched { .. });
    let root_compared = matches!(
        root_comparison,
        RootComparison::Matched | RootComparison::Mismatched { .. }
    );

    let not_compared =
        not_compared_uncovered + not_compared_missing_expected + not_compared_incomplete_state;
    let verdict = if diverged_txs > 0 || balance_divergences > 0 || root_mismatched {
        BlockReplayVerdict::DivergencesFound
    } else if compared == 0 && balance_checks.iter().all(|c| !c.comparable) && !root_compared {
        BlockReplayVerdict::NothingCompared
    } else {
        BlockReplayVerdict::ComparedSubsetMatched {
            // Non-empty, all covered+compared, balances and
            // pinned root actually compared and matched.
            // Status-only comparison is not fully covered.
            // Requires recorded fees and CU actually compared for
            // every transaction (allocation-bound / failure-point
            // shapes can never reach this, recorded or not),
            // non-empty comparable balance checks, a pinned matched
            // root, and non-synthetic pre-state.
            fully_covered: total > 0
                && covered == total
                && compared == total
                && all_fees_recorded
                && all_modelled_cu_recorded
                && cu_not_compared_txs == 0
                && cu_compared_txs == total
                && !balance_checks.is_empty()
                && balance_divergences == 0
                && matches!(root_comparison, RootComparison::Matched)
                && !state_source.is_synthetic()
                && !prestate_over_cap,
            synthetic_state: state_source.is_synthetic(),
        }
    };

    BlockReplayReport {
        bundle_name: bundle.name.clone(),
        cluster: bundle.cluster.clone(),
        provenance: bundle.provenance.clone(),
        slot: bundle.slot,
        state_source,
        total,
        covered,
        uncovered: total - covered,
        reason_counts,
        primary_reason_counts,
        uncovered_by_version,
        missing_lookup_table_counts,
        version_counts,
        covered_by_version,
        uncovered_program_counts,
        transfer_only_covered: classify_block(bundle).covered,
        covered_after_uncovered,
        compared,
        matched_txs,
        diverged_txs,
        not_compared,
        not_compared_uncovered,
        not_compared_missing_expected,
        not_compared_incomplete_state,
        cu_not_compared_txs,
        cu_compared_txs,
        cu_matched_txs,
        cu_diverged_txs,
        cu_not_recorded_txs,
        divergences: divergence_log,
        actual_state_root,
        root_comparison,
        balance_checks,
        balance_divergences,
        entries,
        final_balances: state
            .iter()
            .map(|(account, a)| (*account, a.lamports))
            .collect(),
        warnings,
        verdict,
    }
}

// Rendering (deterministic, std-only)

/// The non-equivalence statement every rendering carries.
const NON_EQUIVALENCE: &str = "covered-subset replay only: uncovered transactions were not \
     executed or compared; this is not Agave/Firedancer/mainnet equivalence";

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn json_opt_u64(value: Option<u64>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "null".to_string(),
    }
}

impl BlockReplayReport {
    /// Deterministic JSON rendering: fixed key order, entries in
    /// block order, account ids as lowercase hex, `null` for absent
    /// values (never zero). Hand-rolled and std-only, like the rest
    /// of the oracle crate's renderings.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        let field = |out: &mut String, first: bool, text: String| {
            if !first {
                out.push_str(",\n");
            }
            out.push_str("  ");
            out.push_str(&text);
        };
        field(
            &mut out,
            true,
            format!("\"bundle\": {}", json_escape(&self.bundle_name)),
        );
        field(
            &mut out,
            false,
            format!("\"cluster\": {}", json_escape(&self.cluster)),
        );
        field(
            &mut out,
            false,
            format!("\"provenance\": {}", json_escape(&self.provenance)),
        );
        field(&mut out, false, format!("\"slot\": {}", self.slot));
        field(
            &mut out,
            false,
            format!(
                "\"state_source\": {}",
                json_escape(&self.state_source.label())
            ),
        );
        field(&mut out, false, format!("\"total\": {}", self.total));
        field(&mut out, false, format!("\"covered\": {}", self.covered));
        field(
            &mut out,
            false,
            format!("\"uncovered\": {}", self.uncovered),
        );
        let reasons: Vec<String> = self
            .reason_counts
            .iter()
            .map(|(kind, count)| format!("{}: {}", json_escape(kind.as_str()), count))
            .collect();
        field(
            &mut out,
            false,
            format!("\"uncovered_reason_counts\": {{{}}}", reasons.join(", ")),
        );
        let versions: Vec<String> = self
            .version_counts
            .iter()
            .map(|(version, count)| format!("{}: {}", json_escape(version.as_str()), count))
            .collect();
        field(
            &mut out,
            false,
            format!("\"version_counts\": {{{}}}", versions.join(", ")),
        );
        let covered_versions: Vec<String> = self
            .covered_by_version
            .iter()
            .map(|(version, count)| format!("{}: {}", json_escape(version.as_str()), count))
            .collect();
        field(
            &mut out,
            false,
            format!(
                "\"covered_by_version\": {{{}}}",
                covered_versions.join(", ")
            ),
        );
        let programs: Vec<String> = self
            .uncovered_program_counts
            .iter()
            .map(|(program, count)| format!("{}: {}", json_escape(program), count))
            .collect();
        field(
            &mut out,
            false,
            format!("\"uncovered_program_counts\": {{{}}}", programs.join(", ")),
        );
        field(
            &mut out,
            false,
            format!("\"transfer_only_covered\": {}", self.transfer_only_covered),
        );
        field(
            &mut out,
            false,
            format!(
                "\"covered_after_uncovered\": {}",
                self.covered_after_uncovered
            ),
        );
        field(&mut out, false, format!("\"compared\": {}", self.compared));
        field(
            &mut out,
            false,
            format!("\"matched_txs\": {}", self.matched_txs),
        );
        field(
            &mut out,
            false,
            format!("\"diverged_txs\": {}", self.diverged_txs),
        );
        field(
            &mut out,
            false,
            format!("\"not_compared\": {}", self.not_compared),
        );
        field(
            &mut out,
            false,
            format!(
                "\"not_compared_uncovered\": {}",
                self.not_compared_uncovered
            ),
        );
        field(
            &mut out,
            false,
            format!(
                "\"not_compared_missing_expected\": {}",
                self.not_compared_missing_expected
            ),
        );
        field(
            &mut out,
            false,
            format!(
                "\"not_compared_incomplete_state\": {}",
                self.not_compared_incomplete_state
            ),
        );
        field(
            &mut out,
            false,
            format!("\"cu_not_compared_txs\": {}", self.cu_not_compared_txs),
        );
        field(
            &mut out,
            false,
            format!("\"cu_compared_txs\": {}", self.cu_compared_txs),
        );
        field(
            &mut out,
            false,
            format!("\"cu_matched_txs\": {}", self.cu_matched_txs),
        );
        field(
            &mut out,
            false,
            format!("\"cu_diverged_txs\": {}", self.cu_diverged_txs),
        );
        field(
            &mut out,
            false,
            format!("\"cu_not_recorded_txs\": {}", self.cu_not_recorded_txs),
        );
        let primary: Vec<String> = self
            .primary_reason_counts
            .iter()
            .map(|(k, c)| format!("{}: {}", json_escape(k.as_str()), c))
            .collect();
        field(
            &mut out,
            false,
            format!("\"primary_reason_counts\": {{{}}}", primary.join(", ")),
        );
        let missing_tables: Vec<String> = self
            .missing_lookup_table_counts
            .iter()
            .map(|(t, c)| format!("{}: {}", json_escape(t), c))
            .collect();
        field(
            &mut out,
            false,
            format!(
                "\"missing_lookup_table_counts\": {{{}}}",
                missing_tables.join(", ")
            ),
        );
        field(
            &mut out,
            false,
            format!(
                "\"actual_state_root\": {}",
                json_escape(&encode_hex(&self.actual_state_root))
            ),
        );
        field(
            &mut out,
            false,
            format!(
                "\"root_comparison\": {}",
                json_escape(self.root_comparison.as_str())
            ),
        );
        let div_log: Vec<String> = self
            .divergences
            .iter()
            .map(|d| json_escape(&d.to_log_line()))
            .collect();
        field(
            &mut out,
            false,
            format!("\"divergence_log\": [{}]", div_log.join(", ")),
        );
        field(
            &mut out,
            false,
            format!("\"balance_divergences\": {}", self.balance_divergences),
        );
        let (fully_covered, synthetic_state) = match self.verdict {
            BlockReplayVerdict::ComparedSubsetMatched {
                fully_covered,
                synthetic_state,
            } => (fully_covered, synthetic_state),
            _ => (false, self.state_source.is_synthetic()),
        };
        field(
            &mut out,
            false,
            format!("\"verdict\": {}", json_escape(self.verdict.as_str())),
        );
        field(
            &mut out,
            false,
            format!("\"fully_covered\": {fully_covered}"),
        );
        field(
            &mut out,
            false,
            format!("\"synthetic_state\": {synthetic_state}"),
        );
        let warnings: Vec<String> = self.warnings.iter().map(|w| json_escape(w)).collect();
        field(
            &mut out,
            false,
            format!("\"warnings\": [{}]", warnings.join(", ")),
        );
        field(
            &mut out,
            false,
            format!("\"note\": {}", json_escape(NON_EQUIVALENCE)),
        );

        out.push_str(",\n  \"entries\": [");
        for (position, entry) in self.entries.iter().enumerate() {
            if position > 0 {
                out.push(',');
            }
            out.push_str("\n    {");
            out.push_str(&format!("\"index\": {}", entry.index));
            out.push_str(&format!(
                ", \"covered\": {}",
                entry.classification.covered()
            ));
            out.push_str(&format!(
                ", \"version\": {}",
                json_escape(entry.classification.version.as_str())
            ));
            let ixs: Vec<String> = entry
                .classification
                .instructions
                .iter()
                .map(|ix| {
                    format!(
                        "{{\"index\": {}, \"program\": {}, \"kind\": {}, \"covered_shape\": {}}}",
                        ix.index,
                        json_escape(&encode_hex(&ix.program_id)),
                        json_escape(&ix.kind),
                        ix.covered_shape
                    )
                })
                .collect();
            out.push_str(&format!(", \"instructions\": [{}]", ixs.join(", ")));
            let reasons: Vec<String> = entry
                .classification
                .reasons
                .iter()
                .map(|r| {
                    format!(
                        "{{\"kind\": {}, \"detail\": {}}}",
                        json_escape(r.kind.as_str()),
                        json_escape(&r.detail)
                    )
                })
                .collect();
            out.push_str(&format!(", \"reasons\": [{}]", reasons.join(", ")));
            match &entry.expected {
                Some(expected) => out.push_str(&format!(
                    ", \"expected\": {{\"status\": {}, \"fee_lamports\": {}, \
                     \"compute_units\": {}}}",
                    json_escape(expected.status.as_str()),
                    json_opt_u64(expected.fee_lamports),
                    json_opt_u64(expected.compute_units)
                )),
                None => out.push_str(", \"expected\": null"),
            }
            match &entry.actual {
                Some(actual) => {
                    let balances: Vec<String> = actual
                        .balances_after
                        .iter()
                        .map(|(account, balance)| {
                            format!(
                                "{{\"account\": {}, \"lamports\": {}}}",
                                json_escape(&encode_hex(account)),
                                json_opt_u64(*balance)
                            )
                        })
                        .collect();
                    out.push_str(&format!(
                        ", \"actual\": {{\"status\": {}, \"fee_charged\": {}, \
                         \"compute_units\": {}, \"error\": {}, \
                         \"balances_after\": [{}]}}",
                        json_escape(actual.status.as_str()),
                        actual.fee_charged,
                        json_opt_u64(actual.compute_units),
                        match &actual.error {
                            Some(error) => json_escape(error),
                            None => "null".to_string(),
                        },
                        balances.join(", ")
                    ));
                }
                None => out.push_str(", \"actual\": null"),
            }
            let (verdict, divergences) = match &entry.verdict {
                ReplayTxVerdict::Matched => ("matched".to_string(), Vec::new()),
                ReplayTxVerdict::Diverged(messages) => ("diverged".to_string(), messages.clone()),
                ReplayTxVerdict::NotCompared(why) => {
                    (format!("not-compared:{}", why.as_str()), Vec::new())
                }
            };
            out.push_str(&format!(", \"verdict\": {}", json_escape(&verdict)));
            let divergences: Vec<String> = divergences.iter().map(|d| json_escape(d)).collect();
            out.push_str(&format!(", \"divergences\": [{}]", divergences.join(", ")));
            out.push_str(&format!(", \"cu_not_compared\": {}", entry.cu_not_compared));
            out.push_str(&format!(
                ", \"cu_comparison\": {{\"expected\": {}, \"actual\": {}, \"status\": {}, \"model\": {}, \"delta\": {}}}",
                json_opt_u64(entry.cu_comparison.expected),
                json_opt_u64(entry.cu_comparison.actual),
                json_escape(entry.cu_comparison.status.as_str()),
                json_escape(&entry.cu_comparison.model),
                entry.cu_comparison.delta.map(|d| d.to_string()).unwrap_or_else(|| "null".into())
            ));
            out.push_str(&format!(
                ", \"executed_after_uncovered\": {}",
                entry.executed_after_uncovered
            ));
            out.push('}');
        }
        if !self.entries.is_empty() {
            out.push_str("\n  ");
        }
        out.push(']');

        out.push_str(",\n  \"balance_checks\": [");
        for (position, check) in self.balance_checks.iter().enumerate() {
            if position > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "\n    {{\"account\": {}, \"expected_lamports\": {}, \
                 \"actual_lamports\": {}, \"matched\": {}, \"comparable\": {}}}",
                json_escape(&encode_hex(&check.account)),
                check.expected_lamports,
                json_opt_u64(check.actual_lamports),
                check.matched,
                check.comparable
            ));
        }
        if !self.balance_checks.is_empty() {
            out.push_str("\n  ");
        }
        out.push(']');
        let finals: Vec<String> = self
            .final_balances
            .iter()
            .map(|(account, balance)| format!("{}: {}", json_escape(&encode_hex(account)), balance))
            .collect();
        out.push_str(&format!(
            ",\n  \"final_balances\": {{{}}}\n}}\n",
            finals.join(", ")
        ));
        out
    }
}

impl fmt::Display for BlockReplayReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "block replay: bundle={} cluster={} provenance={} slot={}",
            self.bundle_name, self.cluster, self.provenance, self.slot
        )?;
        writeln!(f, "state source: {}", self.state_source.label())?;
        writeln!(
            f,
            "transactions: total={} covered={} uncovered={} \
             (transfer-only subset covered={})",
            self.total, self.covered, self.uncovered, self.transfer_only_covered
        )?;
        for (kind, count) in &self.reason_counts {
            writeln!(f, "  uncovered {kind}: {count}")?;
        }
        for (kind, count) in &self.primary_reason_counts {
            writeln!(f, "  uncovered primary {kind}: {count}")?;
        }
        for (table, count) in &self.missing_lookup_table_counts {
            writeln!(f, "  missing lookup table {table}: {count} txs")?;
        }
        for (version, count) in &self.version_counts {
            writeln!(
                f,
                "  version {version}: total={count} covered={}",
                self.covered_by_version.get(version).copied().unwrap_or(0)
            )?;
        }
        // Top unsupported programs by uncovered-transaction count
        // (ties by program id); the JSON rendering carries all.
        let mut programs: Vec<(&String, &usize)> = self.uncovered_program_counts.iter().collect();
        programs.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (program, count) in programs.iter().take(10) {
            writeln!(f, "  uncovered program {program}: {count} txs")?;
        }
        if programs.len() > 10 {
            writeln!(
                f,
                "  uncovered programs: {} more in JSON rendering",
                programs.len() - 10
            )?;
        }
        writeln!(
            f,
            "comparison: compared={} matched={} diverged={} not-compared={} \
             (uncovered={}, missing-expected={}, incomplete-state={}) cu-not-compared={} \
             cu-compared={} cu-matched={} cu-diverged={} cu-not-recorded={}",
            self.compared,
            self.matched_txs,
            self.diverged_txs,
            self.not_compared,
            self.not_compared_uncovered,
            self.not_compared_missing_expected,
            self.not_compared_incomplete_state,
            self.cu_not_compared_txs,
            self.cu_compared_txs,
            self.cu_matched_txs,
            self.cu_diverged_txs,
            self.cu_not_recorded_txs
        )?;
        writeln!(
            f,
            "state root (Hypercore definition, {}): {} root-comparison={}",
            self.state_source.label(),
            encode_hex(&self.actual_state_root),
            self.root_comparison.as_str()
        )?;
        for divergence in &self.divergences {
            writeln!(f, "{}", divergence.to_log_line())?;
        }
        writeln!(
            f,
            "covered executed after an uncovered transaction \
             (incomplete state): {}",
            self.covered_after_uncovered
        )?;
        if !self.balance_checks.is_empty() {
            writeln!(
                f,
                "balance checks: {} supplied, {} diverged, {} not-comparable",
                self.balance_checks.len(),
                self.balance_divergences,
                self.balance_checks.iter().filter(|c| !c.comparable).count()
            )?;
            for check in &self.balance_checks {
                writeln!(
                    f,
                    "  balance {}: expected {} lamports, actual {} ({})",
                    encode_hex(&check.account),
                    check.expected_lamports,
                    match check.actual_lamports {
                        Some(balance) => balance.to_string(),
                        None => "absent".to_string(),
                    },
                    if !check.comparable {
                        "not-comparable"
                    } else if check.matched {
                        "matched"
                    } else {
                        "DIVERGED"
                    }
                )?;
            }
        }
        for warning in &self.warnings {
            writeln!(f, "warning: {warning}")?;
        }
        for entry in &self.entries {
            let kinds: Vec<&str> = entry
                .classification
                .instructions
                .iter()
                .map(|ix| ix.kind.as_str())
                .collect();
            write!(
                f,
                "tx {}: {} {} [{}]",
                entry.index,
                entry.classification.version,
                if entry.classification.covered() {
                    "covered"
                } else {
                    "uncovered"
                },
                kinds.join(", ")
            )?;
            for r in &entry.classification.reasons {
                write!(f, " {}: {};", r.kind, r.detail)?;
            }
            if let Some(actual) = &entry.actual {
                write!(f, " actual={} fee={}", actual.status, actual.fee_charged)?;
                if let Some(error) = &actual.error {
                    write!(f, " error={error:?}")?;
                }
            }
            match &entry.verdict {
                ReplayTxVerdict::Matched => write!(f, " verdict=matched")?,
                ReplayTxVerdict::Diverged(messages) => {
                    write!(f, " verdict=diverged")?;
                    for message in messages {
                        write!(f, " [{message}]")?;
                    }
                }
                ReplayTxVerdict::NotCompared(why) => {
                    write!(f, " verdict=not-compared:{}", why.as_str())?;
                }
            }
            if entry.cu_not_compared {
                write!(f, " cu-not-compared")?;
            }
            if entry.executed_after_uncovered {
                write!(f, " executed-after-uncovered")?;
            }
            writeln!(f)?;
        }
        match self.verdict {
            BlockReplayVerdict::ComparedSubsetMatched {
                fully_covered,
                synthetic_state,
            } => writeln!(
                f,
                "verdict: compared-subset-matched fully_covered={fully_covered} \
                 synthetic_state={synthetic_state}"
            )?,
            other => writeln!(f, "verdict: {}", other.as_str())?,
        }
        write!(f, "note: {NON_EQUIVALENCE}")
    }
}

// Tests: synthetic fixtures only. Every bundle below is hand-built,
// labelled cluster=synthetic / provenance=synthetic-example, with
// invented slot and locally generated keys. None of it is a real
// block or evidence about any chain.

// Program-cache + prestate-cache fixtures -> replay -> comparison
//
// In simple words: the fetchers collect two kinds of files — a program
// cache (program + programdata accounts) and a prestate cache
// (touched accounts at the parent slot) — and, when available, a
// poststate reference (touched accounts at the block slot). This
// section loads those files, refuses them loudly on any hash, slot,
// cluster, or synthetic/real mismatch, replays the bundle through
// the covered subset plus the sBPF route, and compares every
// compared transaction's status and fee and every referenced
// post-state account's presence, lamports, owner, and data against
// the reference. A difference is a `DIVERGENCE ...` line naming
// expected vs actual; nothing differing is ever counted matched.
//
// Two fixture spellings are accepted, both integrity-hashed:
// * `hypercore-devnet-accounts 1` — the existing account-cache
// format (`devnet_accounts::parse_account_cache`, devnet only,
// at most 32 accounts per file, so a real block needs several
// files; duplicates must agree exactly or the load is refused).
// * `hypercore-replay-cache 1` — the format below, which carries
// an explicit `synthetic true|false` flag so a hand-built
// fixture can never pass as a fetched one (and vice versa: a
// synthetic fixture only replays a synthetic-labelled bundle,
// a real fixture only a non-synthetic bundle, and mixing
// synthetic with real fixtures is refused).
//
// Slot rules, fail-closed: prestate slot must equal the bundle
// parent slot exactly (a later state is never relabelled
// pre-state); every program-cache file must share one observation
// slot at or after the block slot (program/programdata pairing and
// deploy-slot proof then decide inside `execute_replay_tx`);
// poststate slot must equal the block slot exactly. Post-state is
// compared only when every transaction covered or flipped
// (`uncovered_after == 0`); otherwise it is reported
// not-comparable with the uncovered count, never matched. The
// reference is a subset: final-state accounts it does not name are
// counted (`unreferenced_final_accounts`), not diverged. The
// executable flag has no replay-state counterpart and is counted
// not-compared, never silently matched. A present zero-lamport
// empty system account is normalised to absent on both sides
// (canonical purge) and counted.

/// Caps for one fixture file (local safety bounds).
pub const MAX_REPLAY_CACHE_ACCOUNTS: usize = 8_192;
pub const MAX_REPLAY_CACHE_TOTAL_DATA_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_REPLAY_CACHE_TEXT_BYTES: usize = 128 * 1024 * 1024;

/// One account as a fixture records it. `None` in the fixture map
/// is known-absent at the fixture slot, distinct from unfetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayCacheAccount {
    pub lamports: u64,
    pub owner: [u8; 32],
    pub executable: bool,
    pub data: Vec<u8>,
}

/// One parsed program-cache / prestate-cache / poststate-cache
/// file, with its provenance and content hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayCacheFixture {
    pub name: String,
    pub label: String,
    pub cluster: String,
    pub slot: Option<u64>,
    pub synthetic: bool,
    pub sha256: [u8; 32],
    pub accounts: BTreeMap<[u8; 32], Option<ReplayCacheAccount>>,
    /// The same accounts in fetch shape, for program resolution.
    pub fetch: crate::devnet_accounts::AccountFetch,
}

/// One fixture file handed to the loader, optionally pinned by
/// content hash. A pin mismatch is refused before parsing.
#[derive(Debug, Clone, Copy)]
pub struct FixtureText<'a> {
    pub name: &'a str,
    pub text: &'a str,
    pub expected_sha256: Option<[u8; 32]>,
}

/// The three fixture roles for one bundle. `poststate_caches` may
/// be empty: status/fee still compare, post-state is then
/// not-compared (named), never matched.
#[derive(Debug, Clone, Default)]
pub struct ReplayFixtureInputs<'a> {
    pub program_caches: Vec<FixtureText<'a>>,
    pub prestate_caches: Vec<FixtureText<'a>>,
    pub poststate_caches: Vec<FixtureText<'a>>,
}

fn pf04_err(message: impl fmt::Display) -> String {
    format!("pf04 fixture refused: {message}")
}

fn pf04_label_ok(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 128
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+'))
}

fn pf04_canonical_u64(text: &str) -> Option<u64> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse::<u64>().ok()
}

fn pf04_hex32(text: &str) -> Option<[u8; 32]> {
    decode_hex(text).ok()?.try_into().ok()
}

fn pf04_fetch(
    label: &str,
    cluster: &str,
    slot: Option<u64>,
    synthetic: bool,
    accounts: &BTreeMap<[u8; 32], Option<ReplayCacheAccount>>,
) -> crate::devnet_accounts::AccountFetch {
    use crate::devnet_accounts::{
        AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    };
    let slots: Vec<AccountSlot> = accounts
        .iter()
        .map(|(key, account)| AccountSlot {
            pubkey: *key,
            account: account.as_ref().map(|a| AccountSnapshot {
                lamports: a.lamports,
                owner: a.owner,
                executable: a.executable,
                rent_epoch: None,
                space: Some(a.data.len() as u64),
                data: a.data.clone(),
            }),
        })
        .collect();
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: if synthetic {
                "synthetic-labelled-fixture".to_string()
            } else {
                "fixture-file".to_string()
            },
            cluster: cluster.to_string(),
            fetched_at_label: label.to_string(),
            method: AccountRpcMethod::GetMultipleAccounts,
            context_slot: slot,
            api_version: None,
            requested_count: slots.len(),
            found_count: slots.iter().filter(|s| s.exists()).count(),
            missing_count: slots.iter().filter(|s| !s.exists()).count(),
            total_data_bytes: accounts
                .values()
                .filter_map(|a| a.as_ref())
                .map(|a| a.data.len())
                .sum(),
            notes: if synthetic {
                vec!["synthetic-labelled pf04 fixture; not fetched from any chain".to_string()]
            } else {
                Vec::new()
            },
        },
        accounts: slots,
    }
}

/// Serialize accounts in the `hypercore-replay-cache 1` format.
/// Refuses anything [`parse_replay_cache`] would refuse, so a
/// written fixture always loads back.
pub fn serialize_replay_cache(
    label: &str,
    cluster: &str,
    slot: u64,
    synthetic: bool,
    accounts: &[([u8; 32], Option<ReplayCacheAccount>)],
) -> Result<String, String> {
    if !pf04_label_ok(label) || !pf04_label_ok(cluster) {
        return Err(pf04_err(format!(
            "label/cluster must be 1-128 chars of [A-Za-z0-9_.:+-], got '{label}'/'{cluster}'"
        )));
    }
    if synthetic != label.to_ascii_lowercase().contains("synthetic") {
        return Err(pf04_err(format!(
            "synthetic={synthetic} disagrees with label '{label}': a synthetic \
             fixture's label must contain 'synthetic' and a real one's must not"
        )));
    }
    if accounts.is_empty() || accounts.len() > MAX_REPLAY_CACHE_ACCOUNTS {
        return Err(pf04_err(format!(
            "account count {} outside 1..={MAX_REPLAY_CACHE_ACCOUNTS}",
            accounts.len()
        )));
    }
    let mut sorted: Vec<_> = accounts.to_vec();
    sorted.sort_by_key(|(key, _)| *key);
    let mut total_data = 0usize;
    let mut out = format!(
        "hypercore-replay-cache 1\nlabel {label}\ncluster {cluster}\nslot {slot}\n\
         synthetic {synthetic}\n"
    );
    for (index, (key, account)) in sorted.iter().enumerate() {
        if index > 0 && sorted[index - 1].0 == *key {
            return Err(pf04_err(format!("duplicate account {}", encode_hex(key))));
        }
        match account {
            None => out.push_str(&format!("account {} missing\n", encode_hex(key))),
            Some(a) => {
                total_data = total_data.saturating_add(a.data.len());
                if total_data > MAX_REPLAY_CACHE_TOTAL_DATA_BYTES {
                    return Err(pf04_err("total account data over cap"));
                }
                let data_hex = if a.data.is_empty() {
                    "-".to_string()
                } else {
                    encode_hex(&a.data)
                };
                out.push_str(&format!(
                    "account {} present lamports={} owner={} executable={} \
                     data-sha256={} data-hex={}\n",
                    encode_hex(key),
                    a.lamports,
                    encode_hex(&a.owner),
                    a.executable,
                    encode_hex(&shc_core::hash::sha256(&a.data)),
                    data_hex
                ));
            }
        }
    }
    out.push_str("end\n");
    let integrity = encode_hex(&shc_core::hash::sha256(out.as_bytes()));
    out.push_str(&format!("integrity {integrity}\n"));
    Ok(out)
}

/// Parse one fixture file in either accepted spelling. Integrity
/// (and, for account lines, the per-account data hash) is verified
/// before any account is trusted; every refusal names the defect.
pub fn parse_replay_cache(name: &str, text: &str) -> Result<ReplayCacheFixture, String> {
    if text.len() > MAX_REPLAY_CACHE_TEXT_BYTES {
        return Err(pf04_err(format!(
            "{name}: {} bytes over the {MAX_REPLAY_CACHE_TEXT_BYTES} byte cap",
            text.len()
        )));
    }
    let sha256 = shc_core::hash::sha256(text.as_bytes());
    let first_line = text.lines().next().unwrap_or("");
    if first_line == "hypercore-devnet-accounts 1" {
        use crate::devnet_accounts::{
            DevnetAccountsConfig, HARD_MAX_ACCOUNT_DATA_BYTES, HARD_MAX_ACCOUNTS,
            HARD_MAX_RESPONSE_BYTES, HARD_MAX_TOTAL_DATA_BYTES, parse_account_cache,
        };
        let config = DevnetAccountsConfig {
            max_accounts: HARD_MAX_ACCOUNTS,
            max_account_data_bytes: HARD_MAX_ACCOUNT_DATA_BYTES,
            max_total_data_bytes: HARD_MAX_TOTAL_DATA_BYTES,
            max_response_bytes: HARD_MAX_RESPONSE_BYTES,
            ..DevnetAccountsConfig::new("pf04-loader")
        };
        let fetch =
            parse_account_cache(text, &config).map_err(|e| pf04_err(format!("{name}: {e}")))?;
        let synthetic = fetch
            .provenance
            .fetched_at_label
            .to_ascii_lowercase()
            .contains("synthetic")
            || fetch
                .provenance
                .notes
                .iter()
                .any(|n| n.to_ascii_lowercase().contains("synthetic"));
        let accounts = fetch
            .accounts
            .iter()
            .map(|slot| {
                (
                    slot.pubkey,
                    slot.account.as_ref().map(|a| ReplayCacheAccount {
                        lamports: a.lamports,
                        owner: a.owner,
                        executable: a.executable,
                        data: a.data.clone(),
                    }),
                )
            })
            .collect();
        return Ok(ReplayCacheFixture {
            name: name.to_string(),
            label: fetch.provenance.fetched_at_label.clone(),
            cluster: fetch.provenance.cluster.clone(),
            slot: fetch.provenance.context_slot,
            synthetic,
            sha256,
            accounts,
            fetch,
        });
    }
    if first_line.starts_with('{') && first_line.contains("\"context_slot\"") {
        // `hypercore-prestate-cache 1` accounts.jsonl shape:
        // current-context state at fetch time, explicitly NOT
        // exact parent-slot pre-state (its manifest records
        // 0/289 exact-parent complete). Consuming it as prestate
        // would relabel later state; refuse with the exact slot.
        let slot = first_line
            .split("\"context_slot\":")
            .nth(1)
            .and_then(|rest| {
                rest.trim_start()
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
            })
            .unwrap_or("unknown");
        return Err(pf04_err(format!(
            "{name}: hypercore-prestate-cache jsonl at context slot {slot} \
             is current-context state, not exact parent-slot pre-state; \
             refused (prospective parent-slot capture is the exact route)"
        )));
    }
    if first_line != "hypercore-replay-cache 1" {
        return Err(pf04_err(format!(
            "{name}: first line must be 'hypercore-replay-cache 1' or \
             'hypercore-devnet-accounts 1', got '{first_line}'"
        )));
    }
    if !text.ends_with('\n') || text.contains('\r') {
        return Err(pf04_err(format!(
            "{name}: LF line endings and a final newline are required"
        )));
    }
    let lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
    if lines.iter().any(|l| l.is_empty()) {
        return Err(pf04_err(format!("{name}: blank lines are not allowed")));
    }
    let (integrity_line, body) = lines
        .split_last()
        .ok_or_else(|| pf04_err(format!("{name}: empty fixture")))?;
    let claimed = integrity_line
        .strip_prefix("integrity ")
        .and_then(pf04_hex32)
        .ok_or_else(|| {
            pf04_err(format!(
                "{name}: last line must be 'integrity <64 lowercase hex>'"
            ))
        })?;
    let body_len = text.len() - integrity_line.len() - 1;
    let computed = shc_core::hash::sha256(&text.as_bytes()[..body_len]);
    if computed != claimed {
        return Err(pf04_err(format!(
            "{name}: integrity hash mismatch: file claims {}, computed {}; \
             the file was edited or corrupted",
            encode_hex(&claimed),
            encode_hex(&computed)
        )));
    }
    let field = |index: usize, key: &str| -> Result<String, String> {
        body.get(index)
            .and_then(|line| line.strip_prefix(key))
            .and_then(|rest| rest.strip_prefix(' '))
            .filter(|v| !v.is_empty() && !v.contains(' '))
            .map(str::to_string)
            .ok_or_else(|| {
                pf04_err(format!(
                    "{name}: line {} must be '{key} <value>'",
                    index + 1
                ))
            })
    };
    let label = field(1, "label")?;
    let cluster = field(2, "cluster")?;
    if !pf04_label_ok(&label) || !pf04_label_ok(&cluster) {
        return Err(pf04_err(format!(
            "{name}: label/cluster charset violation: '{label}'/'{cluster}'"
        )));
    }
    let slot = pf04_canonical_u64(&field(3, "slot")?)
        .ok_or_else(|| pf04_err(format!("{name}: slot must be a canonical u64")))?;
    let synthetic = match field(4, "synthetic")?.as_str() {
        "true" => true,
        "false" => false,
        other => {
            return Err(pf04_err(format!(
                "{name}: synthetic must be true or false, got '{other}'"
            )));
        }
    };
    if synthetic != label.to_ascii_lowercase().contains("synthetic") {
        return Err(pf04_err(format!(
            "{name}: synthetic={synthetic} disagrees with label '{label}'"
        )));
    }
    if body.last() != Some(&"end") || body.len() < 7 {
        return Err(pf04_err(format!(
            "{name}: account lines then 'end' are required before integrity"
        )));
    }
    let mut accounts: BTreeMap<[u8; 32], Option<ReplayCacheAccount>> = BTreeMap::new();
    let mut total_data = 0usize;
    for (offset, line) in body[5..body.len() - 1].iter().enumerate() {
        let line_no = offset + 6;
        let bad = |what: &str| pf04_err(format!("{name}: line {line_no}: {what}"));
        let tokens: Vec<&str> = line.split(' ').collect();
        if tokens.first() != Some(&"account") || tokens.len() < 3 {
            return Err(bad("expected 'account <hex64> missing|present ...'"));
        }
        let key = pf04_hex32(tokens[1]).ok_or_else(|| bad("account key is not 64 hex chars"))?;
        let account = match tokens[2] {
            "missing" if tokens.len() == 3 => None,
            "present" if tokens.len() == 8 => {
                let kv = |token: &str, key: &str| -> Result<String, String> {
                    token
                        .strip_prefix(key)
                        .and_then(|rest| rest.strip_prefix('='))
                        .filter(|v| !v.is_empty())
                        .map(str::to_string)
                        .ok_or_else(|| bad(&format!("expected {key}=<value>")))
                };
                let lamports = pf04_canonical_u64(&kv(tokens[3], "lamports")?)
                    .ok_or_else(|| bad("lamports must be a canonical u64"))?;
                let owner = pf04_hex32(&kv(tokens[4], "owner")?)
                    .ok_or_else(|| bad("owner is not 64 hex chars"))?;
                let executable = match kv(tokens[5], "executable")?.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(bad("executable must be true or false")),
                };
                let claimed_hash = pf04_hex32(&kv(tokens[6], "data-sha256")?)
                    .ok_or_else(|| bad("data-sha256 is not 64 hex chars"))?;
                let data_hex = kv(tokens[7], "data-hex")?;
                let data = if data_hex == "-" {
                    Vec::new()
                } else {
                    decode_hex(&data_hex).map_err(|e| bad(&format!("data-hex: {e}")))?
                };
                if data.len() > 10 * 1024 * 1024 {
                    return Err(bad("account data over the 10 MiB account cap"));
                }
                total_data = total_data.saturating_add(data.len());
                if total_data > MAX_REPLAY_CACHE_TOTAL_DATA_BYTES {
                    return Err(pf04_err(format!("{name}: total account data over cap")));
                }
                if shc_core::hash::sha256(&data) != claimed_hash {
                    return Err(bad(
                        "data-sha256 mismatch: account bytes were edited or corrupted",
                    ));
                }
                Some(ReplayCacheAccount {
                    lamports,
                    owner,
                    executable,
                    data,
                })
            }
            _ => return Err(bad("malformed account line")),
        };
        if accounts.insert(key, account).is_some() {
            return Err(bad("duplicate account key"));
        }
        if accounts.len() > MAX_REPLAY_CACHE_ACCOUNTS {
            return Err(pf04_err(format!(
                "{name}: over {MAX_REPLAY_CACHE_ACCOUNTS} accounts"
            )));
        }
    }
    let fetch = pf04_fetch(&label, &cluster, Some(slot), synthetic, &accounts);
    Ok(ReplayCacheFixture {
        name: name.to_string(),
        label,
        cluster,
        slot: Some(slot),
        synthetic,
        sha256,
        accounts,
        fetch,
    })
}

/// Per-transaction fixture comparison verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureTxComparison {
    pub index: usize,
    /// `matched` / `diverged` / `not-compared:<reason>`.
    pub verdict: String,
    pub detail: String,
}

/// Result: replay depth plus comparison, divergences loud.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureReplayReport {
    pub bundle_name: String,
    pub cluster: String,
    pub slot: u64,
    pub parent_slot: u64,
    /// True when every fixture (and the bundle) is
    /// synthetic-labelled: the path is proven, no chain claim.
    pub synthetic_labelled: bool,
    /// `role:name:sha256hex` per loaded fixture, load order.
    pub fixtures: Vec<String>,
    pub program_cache_accounts: usize,
    pub prestate_present: usize,
    pub prestate_known_absent: usize,
    pub total: usize,
    pub covered_before: usize,
    pub flipped_txs: usize,
    pub covered_after: usize,
    pub uncovered_after: usize,
    pub compared_txs: usize,
    pub matched_txs: usize,
    pub diverged_txs: usize,
    pub not_compared_txs: usize,
    pub fee_compared_txs: usize,
    pub fee_not_recorded_txs: usize,
    /// Recorded `cu=` on flipped txs: model units are never
    /// compared against canonical CU.
    pub cu_not_compared_flipped_txs: usize,
    /// `compared` / `not-comparable:<reason>`.
    pub poststate_status: String,
    pub poststate_compared_accounts: usize,
    pub poststate_matched_accounts: usize,
    pub poststate_diverged_accounts: usize,
    pub poststate_executable_not_compared: usize,
    pub poststate_zero_normalised: usize,
    pub unreferenced_final_accounts: usize,
    /// One loud line per differing field, tx then account order.
    pub divergences: Vec<String>,
    pub tx_comparisons: Vec<FixtureTxComparison>,
    pub route: SbpfRouteReport,
}

impl FixtureReplayReport {
    pub fn reconciles(&self) -> bool {
        self.covered_before + self.flipped_txs == self.covered_after
            && self.covered_after + self.uncovered_after == self.total
            && self.compared_txs + self.not_compared_txs == self.total
            && self.matched_txs + self.diverged_txs == self.compared_txs
            && self.tx_comparisons.len() == self.total
            && self.route.reconciles()
            && (self.poststate_status != "compared"
                || self.poststate_matched_accounts + self.poststate_diverged_accounts
                    == self.poststate_compared_accounts)
    }

    pub fn summary_line(&self) -> String {
        format!(
            "pf04 bundle={} cluster={} slot={} parent_slot={} synthetic_labelled={} \
             total={} covered_before={} flipped={} covered_after={} uncovered_after={} \
             compared={} matched={} diverged={} not_compared={} fee_compared={} \
             fee_not_recorded={} cu_not_compared_flipped={} poststate={} \
             poststate_compared={} poststate_matched={} poststate_diverged={} \
             divergences={}",
            self.bundle_name,
            self.cluster,
            self.slot,
            self.parent_slot,
            self.synthetic_labelled,
            self.total,
            self.covered_before,
            self.flipped_txs,
            self.covered_after,
            self.uncovered_after,
            self.compared_txs,
            self.matched_txs,
            self.diverged_txs,
            self.not_compared_txs,
            self.fee_compared_txs,
            self.fee_not_recorded_txs,
            self.cu_not_compared_flipped_txs,
            self.poststate_status,
            self.poststate_compared_accounts,
            self.poststate_matched_accounts,
            self.poststate_diverged_accounts,
            self.divergences.len(),
        )
    }
}

fn pf04_load_role(
    role: &str,
    inputs: &[FixtureText<'_>],
) -> Result<Vec<ReplayCacheFixture>, String> {
    let mut loaded = Vec::new();
    for input in inputs {
        if let Some(expected) = input.expected_sha256 {
            let actual = shc_core::hash::sha256(input.text.as_bytes());
            if actual != expected {
                return Err(pf04_err(format!(
                    "{role} {}: pinned sha256 mismatch: expected {}, computed {}",
                    input.name,
                    encode_hex(&expected),
                    encode_hex(&actual)
                )));
            }
        }
        loaded.push(parse_replay_cache(input.name, input.text)?);
    }
    Ok(loaded)
}

fn pf04_merge(
    role: &str,
    fixtures: &[ReplayCacheFixture],
) -> Result<BTreeMap<[u8; 32], Option<ReplayCacheAccount>>, String> {
    let mut merged: BTreeMap<[u8; 32], Option<ReplayCacheAccount>> = BTreeMap::new();
    for fixture in fixtures {
        for (key, account) in &fixture.accounts {
            match merged.get(key) {
                Some(existing) if existing != account => {
                    return Err(pf04_err(format!(
                        "{role}: conflicting records for account {} across \
                         fixture files; refusing to pick one",
                        encode_hex(key)
                    )));
                }
                Some(_) => {}
                None => {
                    merged.insert(*key, account.clone());
                }
            }
        }
    }
    Ok(merged)
}

/// Load fixtures, replay `bundle`, compare status/fee/post-state.
/// Any fixture defect (hash, slot, cluster, synthetic/real mix,
/// conflicting duplicate) refuses the whole replay with the exact
/// reason; a replay that runs always reports its full depth and
/// every divergence, matched only where fields actually compared.
pub fn replay_block_with_fixtures(
    bundle: &BlockBundle,
    inputs: &ReplayFixtureInputs<'_>,
) -> Result<FixtureReplayReport, String> {
    let parent_slot = bundle.parent_slot.ok_or_else(|| {
        pf04_err(format!(
            "bundle {} slot {} carries no parent_slot; prestate slot \
             cannot be bound exactly",
            bundle.name, bundle.slot
        ))
    })?;
    if inputs.program_caches.is_empty() {
        return Err(pf04_err(
            "no program-cache fixture supplied (pf01 gap); refusing to \
             replay custom programs without fetched program+programdata",
        ));
    }
    if inputs.prestate_caches.is_empty() {
        return Err(pf04_err(
            "no prestate-cache fixture supplied (pf03 gap); synthetic \
             funding is never substituted",
        ));
    }
    let program_fixtures = pf04_load_role("program-cache", &inputs.program_caches)?;
    let prestate_fixtures = pf04_load_role("prestate-cache", &inputs.prestate_caches)?;
    let poststate_fixtures = pf04_load_role("poststate-cache", &inputs.poststate_caches)?;
    let all: Vec<(&str, &ReplayCacheFixture)> = program_fixtures
        .iter()
        .map(|f| ("program-cache", f))
        .chain(prestate_fixtures.iter().map(|f| ("prestate-cache", f)))
        .chain(poststate_fixtures.iter().map(|f| ("poststate-cache", f)))
        .collect();
    let synthetic = all[0].1.synthetic;
    let bundle_synthetic = bundle.provenance.to_ascii_lowercase().contains("synthetic");
    for (role, fixture) in &all {
        if fixture.cluster != bundle.cluster {
            return Err(pf04_err(format!(
                "{role} {}: cluster '{}' != bundle cluster '{}'",
                fixture.name, fixture.cluster, bundle.cluster
            )));
        }
        if fixture.synthetic != synthetic {
            return Err(pf04_err(format!(
                "{role} {}: synthetic={} mixes with synthetic={synthetic} \
                 fixtures; refused",
                fixture.name, fixture.synthetic
            )));
        }
        if fixture.slot.is_none() {
            return Err(pf04_err(format!(
                "{role} {}: no context slot recorded; slot binding unproven",
                fixture.name
            )));
        }
    }
    if synthetic != bundle_synthetic {
        return Err(pf04_err(format!(
            "fixtures synthetic={synthetic} but bundle provenance '{}' \
             synthetic={bundle_synthetic}; refused",
            bundle.provenance
        )));
    }
    for fixture in &prestate_fixtures {
        if fixture.slot != Some(parent_slot) {
            return Err(pf04_err(format!(
                "prestate-cache {}: slot {:?} != bundle parent slot \
                 {parent_slot}; later/earlier state is never relabelled \
                 pre-state",
                fixture.name, fixture.slot
            )));
        }
    }
    // Each program-cache file is one observation batch:
    // batches pair program+programdata at one context slot per
    // batch and batches differ, so the rule is per file (at or
    // after the block slot); pairing/deploy proof is judged
    // inside program resolution, which refuses cross-slot pairs.
    for fixture in &program_fixtures {
        let observed = fixture.slot.expect("checked");
        if observed < bundle.slot {
            return Err(pf04_err(format!(
                "program-cache {}: observation slot {observed} is before \
                 bundle slot {}; an upgrade in between cannot be ruled out",
                fixture.name, bundle.slot
            )));
        }
    }
    for fixture in &poststate_fixtures {
        if fixture.slot != Some(bundle.slot) {
            return Err(pf04_err(format!(
                "poststate-cache {}: slot {:?} != bundle slot {}",
                fixture.name, fixture.slot, bundle.slot
            )));
        }
    }
    let program_accounts = pf04_merge("program-cache", &program_fixtures)?;
    let prestate_accounts = pf04_merge("prestate-cache", &prestate_fixtures)?;
    let poststate_accounts = pf04_merge("poststate-cache", &poststate_fixtures)?;

    let options = ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: format!(
                "pf04-{}prestate-cache parent-slot={parent_slot}",
                if synthetic { "synthetic-" } else { "" }
            ),
            accounts: prestate_accounts
                .iter()
                .filter_map(|(key, account)| {
                    account.as_ref().map(|a| {
                        (
                            *key,
                            Account {
                                lamports: a.lamports,
                                owner: a.owner,
                                data: a.data.clone(),
                                nonce: 0,
                                version: 0,
                            },
                        )
                    })
                })
                .collect(),
        }),
        ..ReplayOptions::default()
    };
    let base = replay_block(bundle, &options);
    let fetches: Vec<&crate::devnet_accounts::AccountFetch> =
        program_fixtures.iter().map(|f| &f.fetch).collect();
    let route = route_custom_programs_through_sbpf(
        bundle,
        &options,
        &mut ProgramElfCache::default(),
        &fetches,
    );

    let mut report = FixtureReplayReport {
        bundle_name: bundle.name.clone(),
        cluster: bundle.cluster.clone(),
        slot: bundle.slot,
        parent_slot,
        synthetic_labelled: synthetic,
        fixtures: all
            .iter()
            .map(|(role, f)| format!("{role}:{}:{}", f.name, encode_hex(&f.sha256)))
            .collect(),
        program_cache_accounts: program_accounts.len(),
        prestate_present: prestate_accounts.values().filter(|a| a.is_some()).count(),
        prestate_known_absent: prestate_accounts.values().filter(|a| a.is_none()).count(),
        total: base.total,
        covered_before: base.covered,
        flipped_txs: route.flipped_txs,
        covered_after: route.covered_after,
        uncovered_after: route.uncovered_after,
        compared_txs: 0,
        matched_txs: 0,
        diverged_txs: 0,
        not_compared_txs: 0,
        fee_compared_txs: 0,
        fee_not_recorded_txs: 0,
        cu_not_compared_flipped_txs: 0,
        poststate_status: String::new(),
        poststate_compared_accounts: 0,
        poststate_matched_accounts: 0,
        poststate_diverged_accounts: 0,
        poststate_executable_not_compared: 0,
        poststate_zero_normalised: 0,
        unreferenced_final_accounts: 0,
        divergences: Vec::new(),
        tx_comparisons: Vec::new(),
        route,
    };

    // Per-transaction status/fee comparison.
    for (index, bundle_tx) in bundle.txs.iter().enumerate() {
        let base_entry = &base.entries[index];
        let routed = report.route.entries.iter().find(|e| e.index == index);
        let (verdict, detail) = if base_entry.classification.covered() {
            match &base_entry.verdict {
                ReplayTxVerdict::Matched => ("matched".to_string(), "covered".to_string()),
                ReplayTxVerdict::Diverged(messages) => {
                    for message in messages {
                        report
                            .divergences
                            .push(format!("DIVERGENCE tx={index} {message}"));
                    }
                    ("diverged".to_string(), messages.join("; "))
                }
                ReplayTxVerdict::NotCompared(reason) => (
                    format!("not-compared:{}", reason.as_str()),
                    "covered".to_string(),
                ),
            }
        } else if let Some(entry) = routed.filter(|e| e.flipped) {
            if entry.after_uncovered {
                (
                    "not-compared:incomplete-state".to_string(),
                    "flipped after uncovered tx; state incomplete".to_string(),
                )
            } else if let Some(expected) = bundle_tx.expected {
                if expected.compute_units.is_some() {
                    report.cu_not_compared_flipped_txs += 1;
                }
                let mut diffs = Vec::new();
                if entry.actual_status != Some(expected.status) {
                    diffs.push(format!(
                        "DIVERGENCE tx={index} field=status expected={} actual={}",
                        expected.status.as_str(),
                        entry.actual_status.map(|s| s.as_str()).unwrap_or("none")
                    ));
                }
                if let Some(expected_fee) = expected.fee_lamports
                    && entry.actual_fee_lamports != Some(expected_fee)
                {
                    diffs.push(format!(
                        "DIVERGENCE tx={index} field=fee expected={expected_fee} \
                         actual={}",
                        entry
                            .actual_fee_lamports
                            .map(|f| f.to_string())
                            .unwrap_or_else(|| "none".to_string())
                    ));
                }
                if diffs.is_empty() {
                    ("matched".to_string(), "flipped".to_string())
                } else {
                    let detail = diffs.join("; ");
                    report.divergences.extend(diffs);
                    ("diverged".to_string(), detail)
                }
            } else {
                (
                    "not-compared:missing-expected".to_string(),
                    "flipped; bundle recorded no expectation".to_string(),
                )
            }
        } else {
            let seam = routed
                .and_then(|e| e.seam)
                .map(|s| s.as_str())
                .unwrap_or("unknown");
            let detail = routed.map(|e| e.detail.clone()).unwrap_or_default();
            (format!("not-compared:uncovered:{seam}"), detail)
        };
        match verdict.as_str() {
            "matched" => {
                report.compared_txs += 1;
                report.matched_txs += 1;
            }
            "diverged" => {
                report.compared_txs += 1;
                report.diverged_txs += 1;
            }
            _ => report.not_compared_txs += 1,
        }
        if matches!(verdict.as_str(), "matched" | "diverged") {
            match bundle_tx.expected.and_then(|e| e.fee_lamports) {
                Some(_) => report.fee_compared_txs += 1,
                None => report.fee_not_recorded_txs += 1,
            }
        }
        report.tx_comparisons.push(FixtureTxComparison {
            index,
            verdict,
            detail,
        });
    }

    // Post-state comparison against the reference, when comparable.
    if poststate_fixtures.is_empty() {
        report.poststate_status = "not-comparable:no-poststate-reference".to_string();
    } else if report.uncovered_after > 0 {
        report.poststate_status = format!(
            "not-comparable:uncovered-after={} (final state missing \
             uncovered effects)",
            report.uncovered_after
        );
    } else {
        report.poststate_status = "compared".to_string();
        let final_state = &report.route.final_state;
        for (key, expected) in &poststate_accounts {
            report.poststate_compared_accounts += 1;
            if expected.as_ref().is_some_and(|a| a.executable) {
                report.poststate_executable_not_compared += 1;
            }
            let expected_norm = expected.as_ref().filter(|a| {
                !(a.lamports == 0 && a.data.is_empty() && a.owner == SYSTEM_PROGRAM_ID)
            });
            let actual = final_state.get(key).filter(|a| {
                !(a.lamports == 0 && a.data.is_empty() && a.owner == SYSTEM_PROGRAM_ID)
            });
            if expected_norm.is_none() && expected.is_some()
                || actual.is_none() && final_state.contains_key(key)
            {
                report.poststate_zero_normalised += 1;
            }
            let mut diffs = Vec::new();
            match (expected_norm, actual) {
                (None, None) => {}
                (Some(_), None) => diffs.push(format!(
                    "DIVERGENCE account={} field=presence expected=present actual=absent",
                    encode_hex(key)
                )),
                (None, Some(_)) => diffs.push(format!(
                    "DIVERGENCE account={} field=presence expected=absent actual=present",
                    encode_hex(key)
                )),
                (Some(exp), Some(act)) => {
                    if exp.lamports != act.lamports {
                        diffs.push(format!(
                            "DIVERGENCE account={} field=lamports expected={} \
                             actual={} delta={}",
                            encode_hex(key),
                            exp.lamports,
                            act.lamports,
                            i128::from(act.lamports) - i128::from(exp.lamports)
                        ));
                    }
                    if exp.owner != act.owner {
                        diffs.push(format!(
                            "DIVERGENCE account={} field=owner expected={} actual={}",
                            encode_hex(key),
                            encode_hex(&exp.owner),
                            encode_hex(&act.owner)
                        ));
                    }
                    if exp.data != act.data {
                        let first_diff = exp
                            .data
                            .iter()
                            .zip(act.data.iter())
                            .position(|(a, b)| a != b)
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| "length".to_string());
                        diffs.push(format!(
                            "DIVERGENCE account={} field=data expected_len={} \
                             actual_len={} expected_sha256={} actual_sha256={} \
                             first_diff_byte={first_diff}",
                            encode_hex(key),
                            exp.data.len(),
                            act.data.len(),
                            encode_hex(&shc_core::hash::sha256(&exp.data)),
                            encode_hex(&shc_core::hash::sha256(&act.data))
                        ));
                    }
                }
            }
            if diffs.is_empty() {
                report.poststate_matched_accounts += 1;
            } else {
                report.poststate_diverged_accounts += 1;
                report.divergences.extend(diffs);
            }
        }
        report.unreferenced_final_accounts = final_state
            .keys()
            .filter(|key| !poststate_accounts.contains_key(*key))
            .count();
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_bundle::BlockTx;
    use shc_core::compute_budget::{
        COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit, encode_set_compute_unit_price,
    };
    use shc_core::wire::{
        CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
        system_transfer_data,
    };
    use shc_core::wire_v1::{
        HeaderV1, InstructionV1, TransactionConfigV1, encode_v1_message, encode_v1_transaction,
    };

    fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
        let secret = [seed; 32];
        (secret, shc_core::auth::sign_message(&secret, b"").1)
    }

    /// Signed legacy transaction from (program index, account indices,
    /// data) instructions over `account_keys` with the given header.
    fn build_signed(
        signers: &[([u8; 32], [u8; 32])],
        account_keys: Vec<[u8; 32]>,
        header: (u8, u8, u8),
        instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
    ) -> Vec<u8> {
        let header = MessageHeader {
            num_required_signatures: header.0,
            num_readonly_signed_accounts: header.1,
            num_readonly_unsigned_accounts: header.2,
        };
        let instructions: Vec<CompiledInstruction> = instructions
            .into_iter()
            .map(
                |(program_id_index, account_indices, data)| CompiledInstruction {
                    program_id_index,
                    account_indices,
                    data,
                },
            )
            .collect();
        let message = encode_legacy_message(&header, &account_keys, &[9; 32], &instructions);
        let signatures: Vec<[u8; 64]> = signers
            .iter()
            .map(|(secret, _)| shc_core::auth::sign_message(secret, &message).0)
            .collect();
        encode_transaction(&signatures, &message)
    }

    fn transfer_tx(payer: &([u8; 32], [u8; 32]), destination: [u8; 32], lamports: u64) -> Vec<u8> {
        build_signed(
            std::slice::from_ref(payer),
            vec![payer.1, destination, SYSTEM_PROGRAM_ID],
            (1, 0, 1),
            vec![(2, vec![0, 1], system_transfer_data(lamports))],
        )
    }

    fn synthetic_bundle(txs: Vec<BlockTx>) -> BlockBundle {
        BlockBundle {
            name: "synthetic-replay-test".to_string(),
            cluster: "synthetic".to_string(),
            provenance: "synthetic-example".to_string(),
            slot: 123_456,
            parent_slot: Some(123_455),
            blockhash: None,
            lookups: Vec::new(),
            txs,
            expected_root: None,
        }
    }

    fn tx(wire_bytes: Vec<u8>, expected: Option<TxOutcome>) -> BlockTx {
        BlockTx {
            wire_bytes,
            expected,
        }
    }

    fn expect(status: OutcomeStatus, fee: Option<u64>) -> Option<TxOutcome> {
        Some(TxOutcome {
            status,
            fee_lamports: fee,
            compute_units: None,
        })
    }

    fn funded(entries: &[([u8; 32], u64)]) -> ReplayOptions {
        ReplayOptions {
            pre_state: Some(PreState {
                source: PreStateSource::CallerProvided,
                label: "synthetic-test-pre-state".to_string(),
                accounts: entries
                    .iter()
                    .map(|(id, lamports)| (*id, Account::system(*lamports)))
                    .collect(),
            }),
            ..ReplayOptions::default()
        }
    }

    #[test]
    fn covered_transfer_matches_status_fee_and_balances() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let bundle = synthetic_bundle(vec![tx(
            transfer_tx(&payer, destination, 250_000),
            expect(OutcomeStatus::Committed, Some(5_000)),
        )]);
        let mut options = funded(&[(payer.1, 1_000_000)]);
        options
            .expected_final_balances
            .insert(payer.1, 1_000_000 - 5_000 - 250_000);
        options.expected_final_balances.insert(destination, 250_000);

        let report = replay_block(&bundle, &options);
        assert_eq!((report.total, report.covered, report.uncovered), (1, 1, 0));
        assert_eq!(report.transfer_only_covered, 1);
        assert_eq!(
            (report.compared, report.matched_txs, report.diverged_txs),
            (1, 1, 0)
        );
        assert_eq!(report.balance_divergences, 0);
        assert_eq!(
            report.verdict,
            BlockReplayVerdict::ComparedSubsetMatched {
                fully_covered: false, // no pinned root / CU evidence
                synthetic_state: false,
            }
        );
        let entry = &report.entries[0];
        assert_eq!(entry.classification.instructions[0].kind, "system-transfer");
        let actual = entry.actual.as_ref().unwrap();
        assert_eq!(actual.status, OutcomeStatus::Committed);
        assert_eq!(actual.fee_charged, 5_000);
        assert_eq!(actual.compute_units, Some(150)); // exact builtin model
        assert_eq!(report.final_balances[&destination], 250_000);
        // Rendering carries the counts and the non-equivalence note.
        let text = report.to_string();
        assert!(text.contains("covered=1"), "{text}");
        assert!(text.contains("not Agave/Firedancer/mainnet equivalence"));
        let json = report.to_json();
        assert!(
            json.contains("\"verdict\": \"compared-subset-matched\""),
            "{json}"
        );
        assert!(json.contains("\"fully_covered\": false"), "{json}");
    }

    #[test]
    fn uncovered_program_counted_and_never_compared() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let other_program = keypair(3).1;
        // Transfer-shaped instruction to a non-System program, with a
        // recorded expectation that must NOT be compared.
        let unsupported = build_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, destination, other_program],
            (1, 0, 1),
            vec![(2, vec![0, 1], system_transfer_data(100))],
        );
        let bundle = synthetic_bundle(vec![
            tx(unsupported, expect(OutcomeStatus::Committed, Some(5_000))),
            tx(
                transfer_tx(&payer, destination, 10_000),
                expect(OutcomeStatus::Committed, Some(5_000)),
            ),
            tx(vec![0xDE, 0xAD], None), // malformed wire
        ]);
        let report = replay_block(&bundle, &funded(&[(payer.1, 1_000_000)]));

        assert_eq!((report.total, report.covered, report.uncovered), (3, 1, 2));
        assert_eq!(
            report.reason_counts[&ReplayUncoveredKind::UnsupportedProgram],
            1
        );
        assert_eq!(report.reason_counts[&ReplayUncoveredKind::MalformedWire], 1);
        assert_eq!(report.not_compared_uncovered, 2);
        // Covered-after-uncovered is not compared.
        assert_eq!((report.compared, report.matched_txs), (0, 0));
        assert_eq!(report.not_compared_incomplete_state, 1);
        // The covered transfer ran after an uncovered tx: flagged,
        // because uncovered state effects are absent.
        assert_eq!(report.covered_after_uncovered, 1);
        assert!(report.entries[1].executed_after_uncovered);
        let uncovered_entry = &report.entries[0];
        assert!(uncovered_entry.actual.is_none());
        assert_eq!(
            uncovered_entry.classification.instructions[0].program_id,
            other_program
        );
        assert!(
            uncovered_entry.classification.reasons[0]
                .detail
                .contains(&encode_hex(&other_program))
        );
        assert_eq!(report.verdict, BlockReplayVerdict::NothingCompared);
    }

    #[test]
    fn divergence_detected_in_fee_status_and_balance() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        // Recorded fee is wrong (9_999, actual 5_000) and the recorded
        // final balance is wrong; both must surface as divergences.
        let bundle = synthetic_bundle(vec![tx(
            transfer_tx(&payer, destination, 100_000),
            expect(OutcomeStatus::Committed, Some(9_999)),
        )]);
        let mut options = funded(&[(payer.1, 1_000_000)]);
        options.expected_final_balances.insert(destination, 999_999);
        let report = replay_block(&bundle, &options);

        assert_eq!(report.diverged_txs, 1);
        assert_eq!(report.balance_divergences, 1);
        assert_eq!(report.verdict, BlockReplayVerdict::DivergencesFound);
        match &report.entries[0].verdict {
            ReplayTxVerdict::Diverged(messages) => {
                assert_eq!(messages.len(), 1);
                assert!(messages[0].contains("fee expected 9999"), "{messages:?}");
            }
            other => panic!("expected diverged, got {other:?}"),
        }
        assert!(!report.balance_checks[0].matched);
        assert_eq!(report.balance_checks[0].actual_lamports, Some(100_000));

        // Status divergence: recorded committed, replay rejects for a
        // bad signature (covered, but unauthorized).
        let mut bad_sig = transfer_tx(&payer, destination, 100_000);
        bad_sig[1] ^= 0xFF;
        let bundle = synthetic_bundle(vec![tx(
            bad_sig,
            expect(OutcomeStatus::Committed, Some(5_000)),
        )]);
        let report = replay_block(&bundle, &funded(&[(payer.1, 1_000_000)]));
        assert_eq!(report.covered, 1);
        assert_eq!(report.diverged_txs, 1);
        let actual = report.entries[0].actual.as_ref().unwrap();
        assert_eq!(actual.status, OutcomeStatus::Rejected);
        assert_eq!(actual.fee_charged, 0);
    }

    #[test]
    fn empty_block_compares_nothing() {
        let report = replay_block(&synthetic_bundle(Vec::new()), &ReplayOptions::default());
        assert_eq!((report.total, report.covered, report.uncovered), (0, 0, 0));
        assert_eq!(report.compared, 0);
        assert_eq!(report.verdict, BlockReplayVerdict::NothingCompared);
        assert!(report.state_source.is_synthetic());
        assert!(
            report
                .to_json()
                .contains("\"verdict\": \"nothing-compared\"")
        );
        assert!(report.to_string().contains("total=0"));
    }

    #[test]
    fn compute_budget_priority_fee_is_covered_and_charged() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        // CU limit 10_000, price 1_000 micro-lamports/CU:
        // priority fee = ceil(1_000 * 10_000 / 1_000_000) = 10.
        let wire = build_signed(
            std::slice::from_ref(&payer),
            vec![
                payer.1,
                destination,
                SYSTEM_PROGRAM_ID,
                COMPUTE_BUDGET_PROGRAM_ID,
            ],
            (1, 0, 2),
            vec![
                (3, vec![], encode_set_compute_unit_limit(10_000).to_vec()),
                (3, vec![], encode_set_compute_unit_price(1_000).to_vec()),
                (2, vec![0, 1], system_transfer_data(50_000)),
            ],
        );
        let bundle = synthetic_bundle(vec![tx(
            wire,
            Some(TxOutcome {
                status: OutcomeStatus::Committed,
                fee_lamports: Some(5_010),
                compute_units: Some(450), // 3 builtin instructions x 150, exact model
            }),
        )]);
        let report = replay_block(&bundle, &funded(&[(payer.1, 1_000_000)]));

        // Covered here, uncovered under the transfer-only classifier:
        // both numbers reported, labelled.
        assert_eq!(report.covered, 1);
        assert_eq!(report.transfer_only_covered, 0);
        assert_eq!(report.matched_txs, 1);
        assert_eq!(report.cu_not_compared_txs, 0);
        assert_eq!(
            (
                report.cu_compared_txs,
                report.cu_matched_txs,
                report.cu_diverged_txs
            ),
            (1, 1, 0)
        );
        assert!(!report.entries[0].cu_not_compared);
        assert_eq!(
            report.entries[0].cu_comparison.status,
            CuComparisonStatus::Matched
        );
        let kinds: Vec<&str> = report.entries[0]
            .classification
            .instructions
            .iter()
            .map(|ix| ix.kind.as_str())
            .collect();
        assert_eq!(
            kinds,
            vec![
                "compute-budget-set-compute-unit-limit",
                "compute-budget-set-compute-unit-price",
                "system-transfer",
            ]
        );
        assert_eq!(report.final_balances[&payer.1], 1_000_000 - 5_010 - 50_000);
    }

    #[test]
    fn synthetic_state_is_labelled_and_not_evidence() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let bundle = synthetic_bundle(vec![tx(
            transfer_tx(&payer, destination, 123_456),
            expect(OutcomeStatus::Committed, Some(5_000)),
        )]);
        // No pre-state: synthetic funding makes the transfer commit,
        // and the verdict must carry the synthetic label.
        let report = replay_block(&bundle, &ReplayOptions::default());
        assert_eq!(report.matched_txs, 1);
        assert_eq!(
            report.verdict,
            BlockReplayVerdict::ComparedSubsetMatched {
                fully_covered: false, // no pinned root / CU evidence
                synthetic_state: true,
            }
        );
        assert_eq!(report.state_source.label(), "synthetic-labelled");
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("synthetic labelled state"))
        );
        assert_eq!(
            report.final_balances[&payer.1],
            SYNTHETIC_ACCOUNT_LAMPORTS - 5_000 - 123_456
        );
    }

    #[test]
    fn execution_failure_keeps_fee_and_rolls_back() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        // Payer can cover the fee but not the transfer.
        let bundle = synthetic_bundle(vec![tx(
            transfer_tx(&payer, destination, 1_000_000),
            expect(OutcomeStatus::ExecutionFailed, Some(5_000)),
        )]);
        // Rent-exempt after fee, but cannot cover the transfer.
        let report = replay_block(&bundle, &funded(&[(payer.1, 900_000)]));
        assert_eq!(report.matched_txs, 1);
        let actual = report.entries[0].actual.as_ref().unwrap();
        assert_eq!(actual.status, OutcomeStatus::ExecutionFailed);
        assert_eq!(actual.fee_charged, 5_000);
        assert_eq!(report.final_balances[&payer.1], 895_000);
        assert!(!report.final_balances.contains_key(&destination));
    }

    #[test]
    fn v1_transfer_covered_absent_cu_limit_fails_model() {
        // Default v1 config: no CU limit configured means limit 0 in
        // pipeline semantics, so the covered transfer fails execution
        // with the fee charged — it is no longer uncovered by version.
        let payer = keypair(1);
        let destination = keypair(2).1;
        let header = HeaderV1 {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        };
        let message = encode_v1_message(
            &header,
            &TransactionConfigV1::default(),
            &[9; 32],
            &[payer.1, destination, SYSTEM_PROGRAM_ID],
            &[InstructionV1 {
                program_account_index: 2,
                account_indices: vec![0, 1],
                data: system_transfer_data(1_000),
            }],
        )
        .unwrap();
        let signature = shc_core::auth::sign_message(&payer.0, &message).0;
        let wire = encode_v1_transaction(&message, &[signature]);
        let bundle = synthetic_bundle(vec![tx(
            wire,
            expect(OutcomeStatus::ExecutionFailed, Some(5_000)),
        )]);
        let report = replay_block(&bundle, &funded(&[(payer.1, 1_000_000)]));
        assert_eq!((report.covered, report.uncovered), (1, 0));
        assert_eq!(report.version_counts[&ReplayTxVersion::V1], 1);
        assert_eq!(report.covered_by_version[&ReplayTxVersion::V1], 1);
        assert_eq!(report.matched_txs, 1);
        assert_eq!(
            report.entries[0].classification.instructions[0].kind,
            "system-transfer"
        );
        let actual = report.entries[0].actual.as_ref().unwrap();
        assert_eq!(actual.status, OutcomeStatus::ExecutionFailed);
        assert_eq!(actual.fee_charged, 5_000);
        assert!(
            actual
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("compute unit limit exceeded"),
            "{actual:?}"
        );
        assert!(!report.final_balances.contains_key(&destination));
    }

    #[test]
    fn covered_without_expectation_is_not_compared_not_passed() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let bundle = synthetic_bundle(vec![tx(transfer_tx(&payer, destination, 1_000), None)]);
        let report = replay_block(&bundle, &funded(&[(payer.1, 1_000_000)]));
        assert_eq!(report.covered, 1);
        assert_eq!(report.compared, 0);
        assert_eq!(report.not_compared_missing_expected, 1);
        assert_eq!(report.verdict, BlockReplayVerdict::NothingCompared);
        // It still executed.
        assert_eq!(report.final_balances[&destination], 1_000);
    }
}
