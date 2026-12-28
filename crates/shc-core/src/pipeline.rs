//! Admission pipeline: signed wire bytes in, committed state out.
//!
//! This module is the front door of the local validator core. It
//! integrates the legacy/v0 wire format ([`crate::wire`]), the v1 wire
//! format ([`crate::wire_v1`], SIMD-0385 layout as modelled there),
//! Ed25519 authorization ([`crate::auth`]), compute-budget semantics
//! ([`crate::compute_budget`]), blockhash/durable-nonce lifetime
//! ([`crate::blockhash_nonce`]), and the System Program instructions
//! the existing [`crate::system_program`] module supports (create
//! account, assign, transfer, advance/withdraw/initialize/authorize
//! nonce account, allocate), the SPL Memo v2 program
//! ([`crate::memo_program`]: UTF-8 data, every passed account a
//! signer, no state effect), and the Address Lookup Table program
//! ([`crate::alt_program`]: create/freeze/extend/deactivate/close
//! against real table accounts, charged the 200,000-CU allocation
//! bound like Memo; slot context required except for freeze, see
//! [`Pipeline::set_alt_context`]), and the Stake program covered
//! subset ([`crate::stake_program`]: initialize / initialize-
//! checked, staker-authority rotation in every authorize form,
//! and get-minimum-delegation, charged the 200,000-CU allocation
//! bound like Memo; delegation, withdraw, split/merge/move,
//! deactivate, set-lockup, and withdrawer rotation need epoch /
//! stake-history / vote state this pipeline does not carry and
//! stay unsupported), and the classic SPL Token program covered
//! subset ([`crate::token_program`]: transfer/approve/revoke/
//! mint/burn/close/freeze/thaw/sync-native, initialize
//! mint/account/multisig (all forms), set-authority, and
//! checked forms against real mint/token/multisig account
//! state, charged the 200,000-CU allocation bound like Memo;
//! return-data variants, Token-2022, and the Associated Token
//! Account program stay unsupported), and the Vote program
//! covered subset
//! ([`crate::vote_program`]: withdrawer-authority rotation in
//! every authorize form, withdraw, update-validator-identity,
//! and update-commission against V1_14_11/V3 vote account state,
//! charged the 200,000-CU allocation bound like Memo;
//! voting/tower-sync, voter rotation, initialization, and V4
//! commission-collector/bps/delegator-rewards need slot hashes /
//! clock epoch / BLS / feature state this pipeline does not
//! carry and stay unsupported). Seed and upgrade-nonce
//! discriminants, Memo v1, and every other program are unsupported
//! here: they are
//! refused at admission rather than executed wrong. There is no
//! sBPF execution; Memo is admitted only because its exact
//! semantics need no program execution or account state.
//! Unknown is not safe; anything outside this subset is rejected or
//! labelled a gap below, never silently approximated.
//!
//! # Stages
//!
//! 1. **Sanitize.** Byte 0 equal to `0x81` selects the v1 format
//!    (signatures at the tail, config in the message); anything else
//!    is the legacy/v0 envelope. Structural rejection means the bytes
//!    never became a transaction.
//! 2. **Authorize.** Every required signer must pass strict Ed25519
//!    verification over the exact message bytes. Legacy/v0 and v1
//!    batches both verify in parallel.
//!    An unauthorized transaction never executes and is never
//!    charged: there is no authenticated payer to charge.
//! 3. **Resolve + convert.** Legacy/v0 accounts resolve through the
//!    pipeline's address lookup tables: operator-installed contents
//!    plus, when a slot context is configured, the usable contents
//!    of ALT-owned accounts in state at batch start (exact slot
//!    rules in [`crate::alt_program`]; a state table that is
//!    malformed, deactivated, of unknown usability, or in conflict
//!    with operator contents rejects referencing transactions
//!    rather than resolving against a guess). Batch-start
//!    resolution is the canonical same-slot rule: addresses
//!    extended in this slot are not usable until the next, and a
//!    table closed earlier in the batch fails later referencing
//!    transactions at execution with no fee. V1 addresses are
//!    inline.
//!    Compute-budget instructions (legacy/v0) are collected and
//!    resolved; in v1 they are ignored for configuration and execute
//!    as no-ops, with limits and the priority fee taken from the
//!    message config instead. Every non-compute-budget instruction
//!    must be a decodable System Program instruction, a Memo v2
//!    instruction (validated at execution, so invalid UTF-8 or a
//!    non-signer memo account is an execution failure with the fee
//!    charged, as on chain, not an admission rejection), an ALT
//!    instruction, a covered Stake instruction, or a covered
//!    SPL Token instruction (exact data + account shape proven
//!    at convert; account state is an execution outcome with
//!    the fee charged).
//! 4. **Lifetime** (only when a blockhash queue is configured; see
//!    below). Recent-blockhash age or durable-nonce validity.
//! 5. **Execute + commit.** Accepted transactions execute in input
//!    order (`seq` assigned in input order). Without a configured
//!    blockhash queue, execution runs in conflict-free parallel
//!    waves; with one, lifetime is state-dependent, so execution is
//!    sequential in canonical order. Outcomes are reported in input
//!    order either way, and final state does not depend on the
//!    worker count.
//!
//! # Blockhash queue: opt-in, legacy behaviour by default
//!
//! By default no blockhash queue is configured and **no lifetime
//! check runs**: the recent blockhash / lifetime specifier is signed
//! over but never checked for freshness, exactly the pre-integration
//! legacy/v0 behaviour, so existing callers and persisted journals
//! replay unchanged. Configuring a queue
//! ([`Pipeline::set_blockhash_queue`], [`Pipeline::register_block`])
//! turns enforcement on for every subsequent batch:
//!
//! - an ordinary transaction's blockhash must be in the queue within
//!   processing age, else it is rejected with no fee and no state
//!   change (expired/unknown blockhash);
//! - a transaction whose **first** instruction is System
//!   `AdvanceNonceAccount` is judged only as a durable-nonce
//!   transaction (stored nonce value in the blockhash field,
//!   authority signed, marker well-formed) and never falls back to
//!   the recent-blockhash path. A compute-budget instruction before
//!   the advance therefore makes it an ordinary transaction, whose
//!   nonce value will normally fail the age check. Bad nonce means
//!   rejection: no fee, no rotation, no execution.
//! - the next nonce value is derived as
//!   `SHA256("DURABLE_NONCE" || last_blockhash)` from the queue's
//!   newest blockhash, using the crate hash. With an empty queue
//!   there is nothing to derive from and durable transactions are
//!   rejected. A durable transaction offered while no queue is
//!   configured is also rejected (lifetime cannot be validated
//!   honestly without one), never executed on trust.
//!
//! Non-first `AdvanceNonceAccount` and `InitializeNonceAccount`
//! instructions need a derived next nonce value: with a queue they
//! derive it from the newest blockhash, without one they fail
//! execution as invalid context (fee charged) rather than inventing
//! a value.
//!
//! The queue and the rent parameters are pipeline configuration, not
//! account state: snapshot persistence elsewhere does not save them,
//! so a restored pipeline has lifetime enforcement off until the
//! operator reconfigures it. That is a known integration gap, not a
//! silent guarantee.
//!
//! # Fees: local semantics, and where canonical may differ
//!
//! Total fee is `5,000 * signatures + priority fee`. The priority
//! fee is, for legacy/v0, `ceil(cu_price_micro_lamports *
//! effective_cu_limit / 1,000,000)` from the compute-budget
//! instructions (charged on the requested/effective limit, not on
//! units consumed), and for v1 the total lamport amount in the
//! message config. [`PipelineOutcome::priority_fee_charged`] and
//! [`AdmissionMetrics::total_priority_fees_charged`] report the
//! priority part actually charged; it is included in
//! `fee_charged`, not added on top of it. Fees leave the state;
//! they are not credited anywhere in this local core.
//!
//! - Rejection at sanitize, authorize, resolve/convert (unsupported
//!   program or instruction shape, malformed System instruction
//!   data), compute-budget validation (duplicate variant, invalid
//!   heap frame, zero loaded-accounts limit, fee overflow, v1
//!   config above the local maxima), or lifetime (expired blockhash,
//!   bad durable nonce): **never executed, no fee, no state change,
//!   no `seq` consumed**. For expired blockhash, bad nonce, and
//!   duplicate compute-budget instructions this matches the
//!   canonical sanitize-stage rejection (no fee). For malformed
//!   System instruction data the local rule is stricter than
//!   canonical, where a landed instruction error can still charge
//!   the fee; rejection here does not claim canonical invalidity.
//! - Execution pre-check failures (duplicate id, unknown fee payer,
//!   payer balance below the total fee, payer nonce/version
//!   overflow): executed in the sense of being presented to the
//!   engine, status [`PipelineStatus::ExecutionFailed`], **no fee**,
//!   no state change, and the id is **not** consumed:
//!   only a landed transaction (fee charged, diff
//!   committed) burns its id, so preplaying a signed transaction
//!   before the payer is funded cannot grief the legitimate later
//!   submission. A second copy in the same batch is still a
//!   duplicate even if the first failed transiently.
//! - Failures after the fee pre-checks (compute-unit or
//!   loaded-accounts model limit exceeded, any System instruction
//!   failing): the **total fee including priority is charged**, the
//!   payer's local account nonce is incremented, every instruction
//!   effect is rolled back atomically, and a durable-nonce rotation
//!   that already validated **persists**. This mirrors the canonical
//!   rule that a landed failed transaction still pays and a consumed
//!   durable nonce stays consumed.
//! - Success: total fee charged, all instruction effects commit
//!   atomically.
//!
//! One preserved legacy distinction: a legacy/v0 transaction made
//! only of System transfers (no compute-budget instruction) keeps
//! the exact pre-integration semantics of [`crate::exec`] authorized
//! mode, including admission rejection of a non-signer or
//! non-writable transfer account and execution failure for zero or
//! self transfers. Transactions using any new feature (v1,
//! compute budget, a non-transfer System instruction, durable
//! nonce) execute through [`crate::system_program`] semantics
//! instead, where zero/self transfers are allowed, a transfer
//! source must be System-owned, and signer/writable failures are
//! execution failures with the fee charged. Both behaviours are
//! deliberate and documented; neither is claimed to be a complete
//! canonical model.
//!
//! # Compute units and loaded-accounts limits
//!
//! There is no sBPF metering here. System/Compute-Budget consumption
//! is exact: every such top-level instruction — System
//! ([`SYSTEM_IX_COMPUTE_UNITS_MODEL`]) and Compute Budget
//! ([`COMPUTE_BUDGET_IX_COMPUTE_UNITS_MODEL`]) alike — consumes a
//! fixed 150 CUs, charged in execution order against the
//! effective limit (see
//! [`crate::compute_budget::instruction_compute_units`] for sources).
//! A running total exactly equal to the limit commits; the
//! instruction that would exceed it fails execution with the fee
//! charged and every instruction effect rolled back (a validated
//! durable-nonce rotation still persists). The effective limit is
//! the resolved compute-budget limit for legacy/v0 transactions that
//! carry compute-budget instructions, and the v1 config limit
//! (absent means 0, so a v1 transaction without a configured limit
//! fails execution with the fee charged, matching the v1 module's
//! documented absent-field semantics). Legacy/v0 transactions
//! without compute-budget instructions and without Memo report
//! `compute_unit_limit: None`: their canonical default allocation
//! is 3,000 CUs per builtin instruction (below), always above the
//! 150 consumed, so the outcome is the same as enforcing that
//! default. Memo (an SBF program) is the one exception, admitted
//! only in the bounded shape of
//! [`crate::memo_program::memo_covered_shape`] and only when the
//! enforced limit covers the 200,000-CU allocation bound per Memo
//! instruction plus exact builtin costs. For legacy/v0 Memo
//! without compute-budget instructions the enforced limit is the
//! canonical default allocation clamped to 1,400,000 CUs
//! More than seven Memo instructions exceed the
//! clamped default and are rejected at admission, exactly as an
//! explicit limit below the bound would be. Outside that bound a
//! Memo transaction is rejected at admission as outside the subset,
//! never executed under approximated metering; the allocation
//! charged locally is a bound, not a consumption claim, and real
//! Memo metering remains must-prove. Covered ALT and Stake
//! instructions are charged the same 200,000-CU allocation bound
//! under the same rule (their metering is likewise unmodelled).
//! Other sBPF/CPI metering and
//! heap-page charges remain must-prove; nothing here approximates
//! them. The default legacy/v0
//! limit, when a price is set without an explicit limit, counts
//! System/compute-budget instructions at the 3,000-unit builtin
//! allocation and Memo instructions (a deployed SBF program, not a
//! builtin) at the 200,000-unit non-builtin allocation; canonical
//! builtin/migration classification for System is
//! feature-gated runtime knowledge this module does not claim, so
//! that default, and any priority fee derived from it, is a labelled
//! local assumption. Compute-budget instructions inside a v1
//! transaction are configuration no-ops: they cannot rescue an
//! absent (0) v1 compute-unit limit, and each still consumes its
//! 150 CUs. Loaded-accounts enforcement
//! compares the sum of data lengths of the resolved accounts with
//! the effective limit (v1 absent means 0; legacy/v0 without a
//! loaded-accounts instruction use the 64 MiB default, including
//! on the legacy pure-transfer path) before
//! execution, before each
//! instruction that would grow account data (`CreateAccount` /
//! `Allocate` projected growth is checked before the data is
//! materialized, so an over-limit allocation is never allocated),
//! and after execution; account overhead bytes and sysvar loading
//! are not modelled. The effective heap size (v1 config, absent
//! means 32 KiB; legacy/v0 compute-budget heap frame, default
//! 32 KiB) is carried into execution, re-validated there
//! (32 KiB..=256 KiB, multiple of 1 KiB; an invalid value is an
//! execution failure with the fee charged, defence in depth behind
//! sanitize/compute-budget validation), and reported on the
//! outcome as `heap_size`. The heap is the sBPF program heap frame:
//! a valid heap size does not change System/Memo instruction
//! effects, fees, or the state root in this pipeline (covered Memo
//! shapes run under the default heap frame on chain; heap-cost
//! metering for sBPF programs remains must-prove until sBPF
//! execution is pipeline-integrated, and is not claimed here).
//!
//! # Other honest limits
//!
//! Rent uses caller-configurable parameters defaulting to the
//! classic values in [`crate::system_program`]; the live cluster
//! rate is not claimed. At transaction end every changed
//! data-bearing account must be rent-exempt or zero-lamport, else
//! execution fails with the fee charged and effects rolled back
//! zero-data dust balances remain allowed, a
//! documented divergence from canonical zero-or-exempt. The fee
//! payer and legacy transfer sources must be system-owned,
//! and zero credits never materialize a new account. Sysvar account positions required by nonce
//! instructions are checked for presence only; their ids are not
//! verified (the system-program module's documented gap). The fee
//! recorded into a rotated nonce account is the current base fee
//! per signature; whether a stored historical rate should price a
//! durable transaction is not modelled. Account `version` bumps
//! apply to accounts whose state actually changed (plus the fee
//! payer), a local optimistic-concurrency model, not a canonical
//! field. Finality is local only: `finalized == committed` because
//! this single engine has no fork choice or cluster vote, which is
//! not a Solana cluster-finality claim.
//!
//! # Metrics
//!
//! `offered` = wire transactions handed in; `accepted` = passed
//! sanitize + authorize + resolve/convert + compute-budget
//! validation; `executed` = presented to the engine (accepted
//! minus lifetime rejections, which are state-dependent and decided
//! in canonical order); `committed` = executed successfully;
//! `finalized` = `committed` (local finality). Counters reconcile:
//! `offered == committed + failed_execution + rejected_ingress +
//! rejected_sanitize + rejected_auth + rejected_unsupported +
//! rejected_compute_budget + rejected_lifetime`.
//!
//! # Batch ingress bound and admission control
//!
//! `process_batch` bounds the offered slice itself at 16x the
//! ingress count bound (excess transactions are
//! counted in `offered`/`rejected_ingress` with no outcome slot),
//! and rejects, before any sanitize/auth work, every
//! transaction past [`DEFAULT_MAX_BATCH_TXS`] admitted candidates or
//! past [`DEFAULT_MAX_BATCH_BYTES`] cumulative admitted bytes
//! (configurable via [`Pipeline::set_ingress_limits`]; replay/bench
//! callers with legitimately larger recorded batches must raise the
//! limits explicitly). Ingress rejections charge no fee, consume no
//! `seq`/id, and are counted in `rejected_ingress`. This bounds
//! unauthenticated parse/verify work per call; it is not a rate
//! limit. For rate limiting, install an
//! [`crate::admission_control::AdmissionController`] with
//! [`Pipeline::set_admission_controller`] and call
//! [`Pipeline::process_batch_admitted`] with a caller source id and
//! time: each transaction is charged before sanitize on its actual
//! wire byte length, its declared signature count (legacy shortvec
//! / v1 header byte, clamped), and a bounded CU estimate derived
//! from the declared instruction count at the 3,000-CU builtin
//! allocation, floored at any explicitly declared
//! compute-unit limit (v1 config value or legacy/v0
//! `SetComputeUnitLimit` instruction) so declaring the maximum
//! limit cannot be charged as a tiny transfer; malformed wire
//! that does not parse to an instruction count and limit is
//! charged the 1,400,000 maximum, as
//! `Unknown` class (no fee evidence exists pre-auth). The estimate
//! is an admission proxy for pre-auth work, not a CU guarantee:
//! execution CU limits and fees still apply after convert. Plain
//! `process_batch` never consults the controller — it is the
//! trusted/local path (see `process_batch_trusted`); network
//! ingress must call `process_batch_admitted`.
//!
//! Aggregate batch compute is bounded by
//! [`DEFAULT_MAX_BATCH_COMPUTE_UNITS`] model units per
//! `process_batch` call, configurable via
//! `Pipeline::set_batch_compute_budget`: transactions past the
//! budget in prepared order fail execution with no fee and no id
//! consumed, so one call cannot execute many blocks of work.
//! Callers packing blocks must still respect their block policy;
//! this is a local bound, not a canonical block limit claim.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::access::derive_sanitized_accesses;
use crate::admission_control::{
    AdmissionController, AdmissionDecision, AdmissionRequest, PriorityClass, SourceId,
};
use crate::alt_program::{
    ALT_COVERED_COMPUTE_UNIT_ALLOCATION, ALT_PROGRAM_ID, AltContext, apply_alt_instruction,
    usable_contents_from_account,
};
use crate::auth::{AuthError, AuthorizedTransaction, authorize_batch, has_duplicate_signer};
use crate::auth_batch::{SignerGroup, verify_signer_groups_strict};
use crate::blockhash_nonce::{
    AdvanceMarker, AdvanceNonceRequest, Blockhash, BlockhashQueue, DURABLE_NONCE_HASH_PREFIX,
    DurableNonceAccount, LifetimeError, RECENT_BLOCKHASHES_SYSVAR_ID, Slot, validate_lifetime,
};
use crate::compute_budget::{
    self, ComputeBudgetError, DefaultInstructionCounts, is_compute_budget_program,
};
use crate::exec::{Engine, MAX_WORKERS, SeenRecord};
use crate::memo_program::{
    MEMO_COVERED_COMPUTE_UNIT_ALLOCATION, is_memo_program, memo_covered_shape,
    memo_minimum_compute_unit_limit, validate_memo_instruction,
};
use crate::native_programs::SplTokenInstruction;
use crate::stake_program::{
    STAKE_COVERED_COMPUTE_UNIT_ALLOCATION, StakeCoveredInstruction, apply_stake_covered,
    is_stake_program, stake_covered_shape,
};
use crate::state::{AccountState, State, StateDiff};
use crate::system_program::{
    Account as SystemAccount, AccountMap, AccountMeta, RentParams, SystemContext, SystemInstruction,
};
use crate::token_program::{
    TOKEN_COVERED_COMPUTE_UNIT_ALLOCATION, apply_token, is_spl_token_program, token_covered_shape,
};
use crate::types::{AccountId, Transaction, Transfer, TxId, TxMetadata};
use crate::vote_program::{
    VOTE_COVERED_COMPUTE_UNIT_ALLOCATION, VoteCoveredInstruction, apply_vote_covered,
    is_vote_program, vote_covered_shape,
};
use crate::wire::{
    BASE_FEE_PER_SIGNATURE, ResolvedAccounts, SYSTEM_PROGRAM_ID, SanitizeError,
    SanitizedTransaction, resolve_accounts, sanitize_transaction,
};
use crate::wire_v1::{
    TransactionConfigV1, TransactionV1, V1Error, is_v1_transaction, sanitize_v1_transaction,
};

/// Compute units consumed by one top-level System Program
/// instruction (fixed builtin cost; see
/// [`crate::compute_budget::instruction_compute_units`]). The name
/// is kept from the earlier local model, whose 1,000-unit charge
/// diverged from real limits on mainnet slot 482183926.
pub const SYSTEM_IX_COMPUTE_UNITS_MODEL: u64 =
    crate::compute_budget::SYSTEM_INSTRUCTION_COMPUTE_UNITS;
/// Compute units consumed by one Compute Budget instruction,
/// including an ignored no-op inside a v1 transaction.
pub const COMPUTE_BUDGET_IX_COMPUTE_UNITS_MODEL: u64 =
    crate::compute_budget::COMPUTE_BUDGET_INSTRUCTION_COMPUTE_UNITS;

/// Compute units recorded on the core [`Transaction`] for a legacy
/// pure-transfer transaction. The pre-integration accounting
/// constant, preserved so scheduler totals for those transactions
/// do not change; it is not the enforcement model above.
const LEGACY_COMPUTE_UNITS_PER_INSTRUCTION: u64 = 10_000;

/// Why a wire transaction was rejected at admission, before
/// execution. Every variant means: never executed, no fee charged,
/// no state change from this transaction, no `seq` consumed.
#[derive(Debug)]
pub enum AdmissionError {
    /// Legacy/v0 wire bytes were not structurally valid.
    Sanitize(SanitizeError),
    /// V1 wire bytes were not structurally valid.
    SanitizeV1(V1Error),
    /// Signature authorization failed.
    Auth(AuthError),
    /// An instruction's program is none of the System Program, the
    /// Compute Budget program, the Memo v2 program, the Address
    /// Lookup Table program, the Stake program, the SPL Token
    /// program, or the Vote program, the only programs admitted.
    UnsupportedProgram(AccountId),
    /// An instruction outside the covered subset: undecodable or
    /// unsupported System data, a Memo/ALT/Stake/Token/Vote shape outside its
    /// exact covered shape (including an enforced CU limit below
    /// the allocation bound), or a legacy pure-transfer
    /// instruction without exactly two accounts.
    UnsupportedInstruction,
    /// Legacy pure-transfer source is not a signer (preserved
    /// pre-integration admission check).
    TransferSourceNotSigner,
    /// Legacy pure-transfer source or destination is not writable
    /// (preserved pre-integration admission check).
    TransferAccountNotWritable,
    /// Account resolution through lookup tables failed.
    Lookup(String),
    /// Compute-budget instructions were invalid (duplicate variant,
    /// invalid heap frame, zero loaded-accounts limit, fee
    /// overflow). No execution, no fee; see module docs for the
    /// canonical comparison.
    ComputeBudget(ComputeBudgetError),
    /// V1 message config exceeded the local maxima for the
    /// compute-unit or loaded-accounts limit. Whether canonical
    /// clamps or rejects there is not claimed; locally this is a
    /// deterministic admission rejection with no fee.
    InvalidTransactionConfig(String),
    /// Blockhash expired/unknown or durable nonce invalid. No
    /// execution, no fee, no rotation.
    Lifetime(LifetimeError),
    /// A durable-nonce transaction was offered while no blockhash
    /// queue is configured, so its lifetime cannot be validated.
    LifetimeNotConfigured,
    /// The durable nonce account named by the advance instruction
    /// does not exist in state.
    NonceAccountNotFound(AccountId),
    /// Rejected before sanitize by the batch ingress bound or by
    /// admission control (rate/queue/cost). No fee, no state change,
    /// no `seq`/id consumed. The string names the bound that bound.
    Ingress(String),
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdmissionError::Sanitize(error) => write!(f, "sanitize rejected: {error}"),
            AdmissionError::SanitizeV1(error) => write!(f, "v1 sanitize rejected: {error}"),
            AdmissionError::Auth(error) => write!(f, "authorization rejected: {error}"),
            AdmissionError::UnsupportedProgram(program) => {
                write!(f, "unsupported program {}", crate::hash::to_hex(program))
            }
            AdmissionError::UnsupportedInstruction => write!(
                f,
                "unsupported instruction: outside the covered subset \
                 (system/compute-budget/memo/alt/stake/token/vote exact shapes only)"
            ),
            AdmissionError::TransferSourceNotSigner => {
                write!(f, "transfer source is not a signer")
            }
            AdmissionError::TransferAccountNotWritable => {
                write!(f, "transfer source or destination is not writable")
            }
            AdmissionError::Lookup(message) => write!(f, "account lookup failed: {message}"),
            AdmissionError::ComputeBudget(error) => {
                write!(f, "compute budget rejected: {error}")
            }
            AdmissionError::InvalidTransactionConfig(message) => {
                write!(f, "invalid transaction config: {message}")
            }
            AdmissionError::Lifetime(error) => write!(f, "lifetime rejected: {error}"),
            AdmissionError::LifetimeNotConfigured => write!(
                f,
                "lifetime rejected: durable nonce transaction requires a \
                 configured blockhash queue"
            ),
            AdmissionError::NonceAccountNotFound(account) => write!(
                f,
                "lifetime rejected: nonce account {} not found",
                crate::hash::to_hex(account)
            ),
            AdmissionError::Ingress(message) => {
                write!(f, "ingress rejected before sanitize: {message}")
            }
        }
    }
}

impl std::error::Error for AdmissionError {}

/// What ultimately happened to one offered wire transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipelineStatus {
    /// Executed successfully and committed to state.
    Committed,
    /// Accepted and presented to the engine, but execution failed.
    /// The fee may still have been charged; see `fee_charged`.
    ExecutionFailed,
    /// Rejected at admission (sanitize, authorize, resolve/convert,
    /// compute-budget validation, or lifetime). Never executed, no
    /// fee, no state change.
    Rejected,
}

/// The per-transaction result, in input order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineOutcome {
    /// Position in the offered batch.
    pub index: usize,
    /// Transaction id, when one is known: `None` only for sanitize
    /// rejections, where the bytes never became a transaction. The
    /// id is a local domain-separated hash, not a canonical
    /// signature identifier.
    pub tx_id: Option<TxId>,
    pub status: PipelineStatus,
    /// Human-readable rejection/failure reason; `None` when committed.
    pub error: Option<String>,
    /// Total fee actually charged to the payer, priority fee
    /// included. Always 0 for rejections and for execution
    /// pre-check failures (duplicate, unknown payer, insufficient
    /// balance for the fee, overflow).
    pub fee_charged: u64,
    /// The priority-fee part of `fee_charged` actually charged.
    /// Zero whenever `fee_charged` is zero.
    pub priority_fee_charged: u64,
    /// Effective compute-unit limit, when one
    /// applies: the resolved compute-budget limit for legacy/v0
    /// transactions carrying compute-budget instructions, the v1
    /// config limit (0 when absent) for v1 transactions, the
    /// clamped canonical default for legacy/v0 Memo transactions
    /// without compute-budget instructions, and `None` for
    /// other legacy/v0 transactions without compute-budget
    /// instructions and for sanitize/auth/convert rejections.
    pub compute_unit_limit: Option<u32>,
    /// Effective heap size in bytes carried into execution: the v1
    /// config heap size (32 KiB when absent) or the legacy/v0
    /// compute-budget heap frame (32 KiB default). `Some` for every
    /// transaction that reached execution or lifetime validation,
    /// `None` for sanitize/auth/convert rejections. A valid heap
    /// size has no System-instruction effect in this pipeline (no
    /// sBPF heap consumer is admitted yet); see module docs.
    pub heap_size: Option<u32>,
}

/// Admission funnel counters for one batch. See the module
/// documentation for the definitions and the reconciliation rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdmissionMetrics {
    /// Wire transactions handed in.
    pub offered: usize,
    /// Passed sanitize + authorize + resolve/convert +
    /// compute-budget validation.
    pub accepted: usize,
    /// Presented to the engine (`accepted` minus lifetime
    /// rejections).
    pub executed: usize,
    /// Executed successfully.
    pub committed: usize,
    /// Finalized under local finality: equal to `committed`.
    pub finalized: usize,
    /// Rejected by sanitize (either wire format).
    pub rejected_sanitize: usize,
    /// Rejected by signature authorization.
    pub rejected_auth: usize,
    /// Rejected at resolve/convert: lookup failure, unsupported
    /// program or instruction, legacy pure-transfer signer/writable
    /// checks.
    pub rejected_unsupported: usize,
    /// Rejected by compute-budget validation or v1 config bounds.
    pub rejected_compute_budget: usize,
    /// Rejected by lifetime validation: expired/unknown blockhash,
    /// bad durable nonce, or durable nonce without a configured
    /// blockhash queue.
    pub rejected_lifetime: usize,
    /// Rejected before sanitize by the batch ingress bound or by
    /// admission control. Never executed, no fee.
    pub rejected_ingress: usize,
    /// Accepted and executed, but execution failed.
    pub failed_execution: usize,
    /// Sum of priority fees actually charged in this batch
    /// (saturating; the per-outcome values are exact).
    pub total_priority_fees_charged: u64,
}

/// The result of one [`Pipeline::process_batch`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineReport {
    /// One outcome per offered transaction, in input order.
    pub outcomes: Vec<PipelineOutcome>,
    pub metrics: AdmissionMetrics,
    /// State root after the batch.
    pub state_root: [u8; 32],
}

/// Default maximum transactions admitted past ingress per
/// `process_batch` call. A bound, not a tuned
/// production value: raise it explicitly for recorded-batch replay.
pub const DEFAULT_MAX_BATCH_TXS: usize = 16_384;
/// Default maximum cumulative wire bytes admitted past ingress per
/// `process_batch` call.
pub const DEFAULT_MAX_BATCH_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum lookup-table entries retained per table. Indices are
/// `u8`, so entries past 256 are unreachable; truncating them at
/// install is semantically identical and bounds table memory
/// (partial: table provenance/slot binding remains an
/// operator-trust gap, documented on
/// [`Pipeline::set_lookup_table`]).
pub const MAX_LOOKUP_TABLE_ENTRIES: usize = 256;
/// Maximum installed lookup tables: each table is
/// capped at [`MAX_LOOKUP_TABLE_ENTRIES`], and the table count is
/// capped too, bounding total resolution memory.
pub const MAX_LOOKUP_TABLES: usize = 1_024;
/// Default aggregate model compute-unit budget per batch
/// A local bound sized like a block budget, not a
/// canonical block-limit claim; see module docs.
pub const DEFAULT_MAX_BATCH_COMPUTE_UNITS: u64 = 48_000_000;

/// The admission pipeline: an execution engine, the next canonical
/// sequence number to assign, the address lookup tables account
/// resolution may use, and optional lifetime/rent configuration.
pub struct Pipeline {
    engine: Engine,
    next_seq: u64,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    alt_context: Option<AltContext>,
    blockhash_queue: Option<BlockhashQueue>,
    rent_params: RentParams,
    max_batch_txs: usize,
    max_batch_bytes: u64,
    max_batch_compute_units: Option<u64>,
    admission: Option<AdmissionController>,
}

impl Pipeline {
    /// A pipeline over `state` with no lookup tables and no
    /// blockhash queue (lifetime checks off, legacy behaviour);
    /// `seq` assignment starts at 0.
    pub fn new(state: State) -> Self {
        Self::with_lookup_tables(state, BTreeMap::new())
    }

    /// A pipeline over `state` resolving accounts through
    /// `lookup_tables` (table account -> ordered addresses).
    pub fn with_lookup_tables(
        state: State,
        lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    ) -> Self {
        Self {
            engine: Engine::new(state),
            next_seq: 0,
            lookup_tables: lookup_tables
                .into_iter()
                .take(MAX_LOOKUP_TABLES)
                .map(|(table, mut addresses)| {
                    addresses.truncate(MAX_LOOKUP_TABLE_ENTRIES);
                    (table, addresses)
                })
                .collect(),
            alt_context: None,
            blockhash_queue: None,
            rent_params: RentParams::CLASSIC,
            max_batch_txs: DEFAULT_MAX_BATCH_TXS,
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            max_batch_compute_units: Some(DEFAULT_MAX_BATCH_COMPUTE_UNITS),
            admission: None,
        }
    }

    /// Install or replace one address lookup table. Entries past
    /// [`MAX_LOOKUP_TABLE_ENTRIES`] are truncated (unreachable via
    /// `u8` indices). Provenance is NOT verified: the table account
    /// need not exist in state and contents are not slot/root bound,
    /// so this is operator-trusted input equivalent to state itself
    /// (remains open beyond the length bound; full ALT
    /// state binding is, partially mitigated by
    /// rejecting transactions that write an installed table
    /// account). Returns `false` without installing when a *new*
    /// table would exceed [`MAX_LOOKUP_TABLES`]; replacing
    /// an installed table always succeeds.
    pub fn set_lookup_table(&mut self, table: AccountId, mut addresses: Vec<AccountId>) -> bool {
        if !self.lookup_tables.contains_key(&table) && self.lookup_tables.len() >= MAX_LOOKUP_TABLES
        {
            return false;
        }
        addresses.truncate(MAX_LOOKUP_TABLE_ENTRIES);
        self.lookup_tables.insert(table, addresses);
        true
    }

    /// Remove an installed lookup table, returning whether one was
    /// installed. Required before a transaction may write the
    /// table account (see [`Pipeline::set_lookup_table`]).
    pub fn remove_lookup_table(&mut self, table: &AccountId) -> bool {
        self.lookup_tables.remove(table).is_some()
    }

    /// Configure (or clear) the slot context ALT rules are judged
    /// against: current slot plus the SlotHashes set. Required to
    /// resolve v0 lookups from ALT-owned state accounts and to
    /// execute ALT create/extend/deactivate/close (freeze needs no
    /// slot); without it those transactions are rejected at
    /// admission as outside the exact subset, never executed on a
    /// guessed slot. When no explicit context is set but a
    /// blockhash queue is configured, the context is derived from
    /// the queue (current slot + registered entry slots).
    pub fn set_alt_context(&mut self, alt_context: Option<AltContext>) {
        self.alt_context = alt_context;
    }

    /// The explicit ALT slot context, if set (see
    /// [`Pipeline::set_alt_context`]; a queue-derived context is
    /// not reported here).
    pub fn alt_context(&self) -> Option<&AltContext> {
        self.alt_context.as_ref()
    }

    fn effective_alt_context(&self) -> Option<AltContext> {
        if let Some(context) = &self.alt_context {
            return Some(context.clone());
        }
        self.blockhash_queue.as_ref().map(|queue| AltContext {
            slot: queue.current_slot(),
            // Canonical SlotHashes excludes the current slot.
            slot_hashes: Some(
                queue
                    .entries()
                    .map(|entry| entry.slot)
                    .filter(|slot| *slot < queue.current_slot())
                    .collect(),
            ),
        })
    }

    /// Set the aggregate model compute-unit budget per batch
    /// `None` disables it (trusted replay of batches
    /// recorded under a larger/no budget). Transactions past the
    /// budget fail execution with no fee and no id consumed.
    pub fn set_batch_compute_budget(&mut self, budget: Option<u64>) {
        self.max_batch_compute_units = budget;
    }

    /// The aggregate batch compute budget, if enabled.
    pub fn batch_compute_budget(&self) -> Option<u64> {
        self.max_batch_compute_units
    }

    /// Set the batch ingress bound: at most `max_batch_txs`
    /// transactions and `max_batch_bytes` cumulative wire bytes are
    /// admitted past ingress per batch; the rest are rejected before
    /// sanitize. Zero rejects everything. Recorded-batch replay of a
    /// batch recorded under larger limits must raise these first.
    pub fn set_ingress_limits(&mut self, max_batch_txs: usize, max_batch_bytes: u64) {
        self.max_batch_txs = max_batch_txs;
        self.max_batch_bytes = max_batch_bytes;
    }

    /// Current `(max_batch_txs, max_batch_bytes)` ingress bound.
    pub fn ingress_limits(&self) -> (usize, u64) {
        (self.max_batch_txs, self.max_batch_bytes)
    }

    /// Install (or clear) the admission controller consulted by
    /// [`Pipeline::process_batch_admitted`]. Plain
    /// [`Pipeline::process_batch`] ignores it.
    pub fn set_admission_controller(&mut self, admission: Option<AdmissionController>) {
        self.admission = admission;
    }

    /// The installed admission controller, if any.
    pub fn admission_controller(&self) -> Option<&AdmissionController> {
        self.admission.as_ref()
    }

    /// Configure (or clear, with `None`) the blockhash queue.
    /// Configuring one turns lifetime enforcement on for subsequent
    /// batches and makes execution sequential; clearing it restores
    /// the legacy no-lifetime-check behaviour. See module docs.
    pub fn set_blockhash_queue(&mut self, queue: Option<BlockhashQueue>) {
        self.blockhash_queue = queue;
    }

    /// The configured blockhash queue, if lifetime enforcement is on.
    pub fn blockhash_queue(&self) -> Option<&BlockhashQueue> {
        self.blockhash_queue.as_ref()
    }

    /// Register a produced block, creating the queue (and thereby
    /// enabling lifetime enforcement) if none is configured. The
    /// first registered block gets block height 0 in a fresh queue.
    pub fn register_block(
        &mut self,
        slot: Slot,
        blockhash: Blockhash,
    ) -> Result<(), LifetimeError> {
        let queue = self
            .blockhash_queue
            .get_or_insert_with(|| BlockhashQueue::new(slot, 0));
        queue.register_block(slot, blockhash).map(|_| ())
    }

    /// Rent parameters used by System Program transitions. Defaults
    /// to the classic values; the live cluster rate is the caller's
    /// responsibility to supply.
    /// Install rent parameters, rejecting degenerate values
    /// Zero rate/years/overhead would make rent
    /// checks vacuous, and parameters whose minimum balance for a
    /// maximum-size account overflows cannot price rent at all.
    /// Returns `false` and keeps the previous parameters on
    /// rejection.
    pub fn set_rent_params(&mut self, rent_params: RentParams) -> bool {
        if rent_params.validate().is_err()
            || rent_params
                .minimum_balance(crate::state::MAX_ACCOUNT_DATA_BYTES as u64)
                .is_none()
        {
            return false;
        }
        self.rent_params = rent_params;
        true
    }

    pub fn rent_params(&self) -> RentParams {
        self.rent_params
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn engine_mut(&mut self) -> &mut Engine {
        &mut self.engine
    }

    /// The `seq` the next executed transaction will be assigned.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Set the next assigned `seq`. This is the persistence/restore
    /// knob: a restarted pipeline must resume above every `seq`
    /// already committed, or canonical ordering across the restart
    /// is not preserved. Rewinding below the current value is
    /// rejected: seq reuse would break canonical
    /// ordering silently. Returns whether the value was accepted.
    pub fn set_next_seq(&mut self, seq: u64) -> bool {
        if seq < self.next_seq {
            return false;
        }
        self.next_seq = seq;
        true
    }

    /// Admit and execute one batch of wire transactions (legacy, v0,
    /// and v1 may be mixed).
    ///
    /// `workers` bounds parallel authorization/execution threads
    /// (`0` behaves as 1); outcomes and the final state root are
    /// identical for any worker count. With a blockhash queue
    /// configured, execution is sequential in input order because
    /// lifetime validation reads current state. Rejected
    /// transactions charge no fee, change no state, and consume no
    /// `seq`; executed transactions consume `seq` in input order
    /// whether they commit or fail, so a `seq` is never reused.
    pub fn process_batch(&mut self, wire_txs: &[Vec<u8>], workers: usize) -> PipelineReport {
        self.process_batch_inner(wire_txs, workers, None)
    }

    /// [`Pipeline::process_batch`] under its honest name.
    /// The trusted/local path. It applies only the ingress
    /// bound and never consults an installed admission controller,
    /// even if one is installed. Network ingress must use
    /// [`Pipeline::process_batch_admitted`] with a source and time;
    /// installing a controller alone does not rate-limit this path.
    pub fn process_batch_trusted(
        &mut self,
        wire_txs: &[Vec<u8>],
        workers: usize,
    ) -> PipelineReport {
        self.process_batch_inner(wire_txs, workers, None)
    }

    /// Like [`Pipeline::process_batch`], but each transaction is
    /// first charged to the installed admission controller (see
    /// [`Pipeline::set_admission_controller`]) for `source` at
    /// caller time `now_ms`, before any sanitize/auth work. With no
    /// controller installed this is exactly `process_batch` (ingress
    /// bound only) — installing one is the operator's explicit
    /// network-ingress decision, and the caller owns source identity
    /// and clock honesty. Admitted entries are dequeued immediately
    /// (synchronous processing), so the controller queue never grows
    /// from this call; the token buckets are the binding constraint.
    pub fn process_batch_admitted(
        &mut self,
        wire_txs: &[Vec<u8>],
        workers: usize,
        source: SourceId,
        now_ms: u64,
    ) -> PipelineReport {
        self.process_batch_inner(wire_txs, workers, Some((source, now_ms)))
    }

    fn process_batch_inner(
        &mut self,
        wire_txs: &[Vec<u8>],
        workers: usize,
        admission: Option<(SourceId, u64)>,
    ) -> PipelineReport {
        // Offered-length cap: outcomes are returned
        // per offered transaction, so work/allocation is inherently
        // O(offered); bound it explicitly at 16x the ingress count
        // bound (operators who raise the ingress bound for replay
        // raise this with it). Transactions past the cap are counted
        // in `offered` and `rejected_ingress` but get no outcome
        // slot, so a caller handing in an unbounded slice cannot
        // force unbounded allocation. Callers needing per-transaction
        // outcomes for larger batches must chunk their calls.
        let offered_total = wire_txs.len();
        let offered_cap = self
            .max_batch_txs
            .saturating_mul(16)
            .max(DEFAULT_MAX_BATCH_TXS);
        let wire_txs = &wire_txs[..offered_total.min(offered_cap)];
        let mut metrics = AdmissionMetrics {
            offered: offered_total,
            rejected_ingress: offered_total - wire_txs.len(),
            ..AdmissionMetrics::default()
        };
        let mut outcomes: Vec<Option<PipelineOutcome>> =
            (0..wire_txs.len()).map(|_| None).collect();

        // Stage 0: ingress bound + optional admission charging,
        // before sanitize/auth, so unauthenticated work per call is
        // bounded. In input order: a transaction past
        // the count bound, or one whose bytes would push cumulative
        // admitted bytes past the byte bound, is rejected and
        // consumes neither budget (later smaller transactions may
        // still fit the byte bound). Admission charges actual wire
        // bytes + declared signature count, Unknown class.
        let mut admitted_indices: Vec<usize> = Vec::new();
        let mut admitted_bytes: u64 = 0;
        for (index, wire_tx) in wire_txs.iter().enumerate() {
            let ingress_error = if admitted_indices.len() >= self.max_batch_txs {
                Some(format!(
                    "batch transaction count bound {} reached",
                    self.max_batch_txs
                ))
            } else if admitted_bytes.saturating_add(wire_tx.len() as u64) > self.max_batch_bytes {
                Some(format!(
                    "batch byte bound {} would be exceeded",
                    self.max_batch_bytes
                ))
            } else if let (Some((source, now_ms)), Some(controller)) =
                (admission, self.admission.as_mut())
            {
                let request = AdmissionRequest {
                    source,
                    class: PriorityClass::Unknown,
                    bytes: u32::try_from(wire_tx.len()).unwrap_or(u32::MAX),
                    signatures: declared_signature_count(wire_tx),
                    // Bounded estimate from the
                    // declared instruction count, not max CU for
                    // every transaction (which collapsed default
                    // admission throughput); malformed wire pays max.
                    cu_estimate: admission_cu_estimate(wire_tx),
                    payload_id: index as u64,
                };
                match controller.admit(request, now_ms) {
                    AdmissionDecision::Admitted { seq, .. } => {
                        // Synchronous processing: remove exactly the
                        // entry just admitted.
                        // `pop_next` would serve fee-paying entries
                        // first and could dequeue someone else's
                        // queued entry, leaving this one queued
                        // forever. The charge stands.
                        let _ = controller.cancel(seq);
                        None
                    }
                    AdmissionDecision::Rejected(reason) => {
                        Some(format!("admission control rejected: {reason:?}"))
                    }
                }
            } else {
                None
            };
            match ingress_error {
                Some(message) => {
                    metrics.rejected_ingress += 1;
                    outcomes[index] = Some(rejected(index, None, AdmissionError::Ingress(message)));
                }
                None => {
                    admitted_bytes += wire_tx.len() as u64;
                    admitted_indices.push(index);
                }
            }
        }

        // Stage 1: sanitize, dispatching on the v1 discriminator.
        // Sanitization is a pure function of each wire transaction,
        // so large batches sanitize in parallel chunks; results are
        // reassembled in input order and every counter/outcome below
        // is assembled sequentially, exactly as the sequential loop
        // did. The transaction id (a hash of signature + message) is
        // computed once here, in the same parallel pass, and carried
        // through authorize/convert instead of being rehashed at
        // each stage. Worker count never changes verdicts, ordering,
        // ids, or the state root.
        let sanitize_results = parallel_map(admitted_indices, workers, |index| {
            let wire_tx = &wire_txs[index];
            let result = if is_v1_transaction(wire_tx) {
                sanitize_v1_transaction(wire_tx)
                    .map(|tx| {
                        let id = v1_tx_id(&tx);
                        (Sanitized::V1(tx), id)
                    })
                    .map_err(AdmissionError::SanitizeV1)
            } else {
                sanitize_transaction(wire_tx)
                    .map(|tx| {
                        let id = tx.tx_id();
                        (Sanitized::Legacy(tx), id)
                    })
                    .map_err(AdmissionError::Sanitize)
            };
            (index, result)
        });
        let mut sanitized: Vec<(usize, Sanitized, TxId)> = Vec::new();
        for (index, result) in sanitize_results {
            match result {
                Ok((tx, id)) => sanitized.push((index, tx, id)),
                Err(error) => {
                    metrics.rejected_sanitize += 1;
                    outcomes[index] = Some(rejected(index, None, error));
                }
            }
        }

        // Stage 2: authorize. Legacy/v0 in parallel via auth; v1
        // sequentially with the same strict verification. Ids were
        // captured at sanitize because authorize_batch consumes its
        // input.
        let mut authenticated: Vec<Option<(usize, TxId, Authenticated)>> =
            (0..sanitized.len()).map(|_| None).collect();
        let mut legacy_txs: Vec<SanitizedTransaction> = Vec::new();
        let mut legacy_slots: Vec<usize> = Vec::new();
        let mut legacy_ids: Vec<TxId> = Vec::new();
        let mut v1_txs: Vec<(usize, usize, TxId, TransactionV1)> = Vec::new();
        for (slot, (index, tx, id)) in sanitized.into_iter().enumerate() {
            match tx {
                Sanitized::Legacy(tx) => {
                    legacy_slots.push(slot);
                    legacy_ids.push(id);
                    legacy_txs.push(tx);
                    // Placeholder; filled from legacy_slots below.
                    authenticated[slot] = Some((index, id, Authenticated::Pending));
                }
                Sanitized::V1(tx) => v1_txs.push((slot, index, id, tx)),
            }
        }
        // V1 authorization parallelizes like legacy:
        // the attacker chooses the wire format, so v1 signature
        // checks must not be single-threaded while legacy batches
        // spread over workers. Structural checks run
        // first (same order/variants as before), then every sound
        // transaction's signer checks go through the strict batch
        // engine legacy uses — signer rounds with sequential
        // early-exit parity, exact-duplicate elimination, dynamic
        // grains, per-worker parsed-key caches — instead of static
        // contiguous chunks of per-check `verify_signature` calls
        // that re-parsed every key and could not dedup. Verdicts,
        // error variants/indices, and order are unchanged: any
        // strict failure of signer `i` is still
        // `InvalidSignature { index: i }` for the first failing `i`.
        let mut v1_structural: Vec<Option<AuthError>> = v1_txs
            .iter()
            .map(|(_, _, _, tx)| authorize_v1_structural(tx).err())
            .collect();
        let sound: Vec<usize> = (0..v1_txs.len())
            .filter(|&position| v1_structural[position].is_none())
            .collect();
        let groups: Vec<SignerGroup<'_>> = sound
            .iter()
            .map(|&position| {
                let tx = &v1_txs[position].3;
                SignerGroup {
                    signers: tx.message.signer_addresses(),
                    signatures: &tx.signatures,
                    message: &tx.message.message_bytes,
                }
            })
            .collect();
        for (&position, failure) in sound.iter().zip(verify_signer_groups_strict(
            &groups,
            workers.clamp(1, MAX_WORKERS),
        )) {
            if let Some(index) = failure {
                v1_structural[position] = Some(AuthError::InvalidSignature { index });
            }
        }
        for ((slot, index, id, tx), error) in v1_txs.into_iter().zip(v1_structural) {
            match error {
                None => authenticated[slot] = Some((index, id, Authenticated::V1(tx))),
                Some(error) => {
                    metrics.rejected_auth += 1;
                    outcomes[index] = Some(rejected(index, Some(id), AdmissionError::Auth(error)));
                }
            }
        }
        for (position, result) in authorize_batch(legacy_txs, workers.clamp(1, MAX_WORKERS))
            .into_iter()
            .enumerate()
        {
            let slot = legacy_slots[position];
            let (index, id, _) = authenticated[slot].take().expect("legacy slot reserved");
            match result {
                Ok(tx) => authenticated[slot] = Some((index, id, Authenticated::Legacy(tx))),
                Err(error) => {
                    metrics.rejected_auth += 1;
                    outcomes[index] = Some(rejected(
                        index,
                        Some(legacy_ids[position]),
                        AdmissionError::Auth(error),
                    ));
                }
            }
        }

        // Stage 3: resolve + convert + compute-budget validation.
        // Conversion is a pure function of the authorized
        // transaction and the (read-only) lookup tables, so large
        // batches convert in parallel chunks; the converted results
        // are then assembled strictly in input order below, which is
        // where counters, outcomes, and the prepared sequence are
        // decided. Lifetime is not decided here (except the
        // state-independent durable marker shape and the
        // no-queue-configured durable rejection) because it reads
        // current state in canonical order.
        let lifetime_enforced = self.blockhash_queue.is_some();
        // ALT resolution sources, exact: operator-installed
        // contents plus usable contents of ALT-owned state
        // accounts at batch start (slot context required). A
        // state table that is malformed / deactivated / of
        // unknown usability, or whose usable contents conflict
        // with operator contents, is invalid: referencing
        // transactions reject with that reason, never resolve
        // against a silently picked source.
        let alt_context = self.effective_alt_context();
        let mut merged_lookup_tables: BTreeMap<AccountId, Vec<AccountId>> =
            self.lookup_tables.clone();
        let mut state_lookup_tables: BTreeSet<AccountId> = BTreeSet::new();
        let mut invalid_lookup_tables: BTreeMap<AccountId, String> = BTreeMap::new();
        for (table, account) in self.engine.state.iter() {
            if account.owner != ALT_PROGRAM_ID {
                continue;
            }
            let usable = match &alt_context {
                None => Err(
                    "lookup table is an ALT-owned state account but no slot                      context is configured; refusing to resolve without slot rules"
                        .to_string(),
                ),
                Some(context) => usable_contents_from_account(&account.owner, &account.data, context)
                    .map_err(|error| error.to_string())
                    .map(|contents| contents.expect("ALT-owned account")),
            };
            match usable {
                Ok(addresses) => match merged_lookup_tables.get(table) {
                    Some(existing) if *existing != addresses => {
                        merged_lookup_tables.remove(table);
                        invalid_lookup_tables.insert(
                            *table,
                            "operator-installed lookup contents conflict with the                              usable contents of the ALT-owned state account;                              refusing to pick one"
                                .to_string(),
                        );
                    }
                    Some(_) => {
                        state_lookup_tables.insert(*table);
                    }
                    None => {
                        merged_lookup_tables.insert(*table, addresses);
                        state_lookup_tables.insert(*table);
                    }
                },
                Err(reason) => {
                    merged_lookup_tables.remove(table);
                    invalid_lookup_tables.insert(*table, reason);
                }
            }
        }
        let lookup_tables = &merged_lookup_tables;
        let invalid_lookup_tables = &invalid_lookup_tables;
        let state_lookup_tables = &state_lookup_tables;
        let alt_context_ref = &alt_context;
        let converted_results = parallel_map(
            authenticated.into_iter().flatten().collect::<Vec<_>>(),
            workers,
            |(index, id, tx)| {
                // Consume the authorized transaction so conversion
                // moves its vectors instead of cloning them.
                let converted = match tx {
                    Authenticated::Legacy(authorized) => {
                        let referenced: Vec<AccountId> = authorized
                            .tx()
                            .message
                            .address_lookups
                            .iter()
                            .map(|lookup| lookup.account_key)
                            .collect();
                        if let Some((table, reason)) = referenced.iter().find_map(|table| {
                            invalid_lookup_tables
                                .get(table)
                                .map(|reason| (*table, reason.clone()))
                        }) {
                            Err(AdmissionError::Lookup(format!(
                                "lookup table {}: {reason}",
                                crate::hash::to_hex(&table)
                            )))
                        } else {
                            resolve_accounts(&authorized.tx().message, lookup_tables)
                                .map_err(|error| AdmissionError::Lookup(error.to_string()))
                                .and_then(|resolved| {
                                    convert_legacy(
                                        index,
                                        id,
                                        authorized,
                                        resolved,
                                        alt_context_ref.clone(),
                                    )
                                })
                                .map(|mut prepared| {
                                    prepared.state_lookup_tables = referenced
                                        .into_iter()
                                        .filter(|table| state_lookup_tables.contains(table))
                                        .collect();
                                    prepared
                                })
                        }
                    }
                    Authenticated::V1(tx) => convert_v1(index, id, tx, alt_context_ref.clone()),
                    Authenticated::Pending => unreachable!("legacy slots resolved above"),
                };
                (index, id, converted)
            },
        );
        let mut prepared: Vec<PreparedTx> = Vec::new();
        // Converted transactions rejected only by the no-queue
        // durable-lifetime rule still count as `accepted` (they
        // passed sanitize+auth+convert+compute-budget), keeping
        // `executed == accepted - lifetime rejections`.
        let mut accepted_lifetime_rejected = 0usize;
        for (index, id, converted) in converted_results {
            match converted {
                Ok(prepared_tx)
                    if prepared_tx.durable_nonce_account.is_some() && !lifetime_enforced =>
                {
                    accepted_lifetime_rejected += 1;
                    // Converted, so the effective limits are known
                    // and reported even though lifetime rejects it.
                    metrics.rejected_lifetime += 1;
                    let mut outcome =
                        rejected(index, Some(id), AdmissionError::LifetimeNotConfigured);
                    outcome.compute_unit_limit = prepared_tx.compute_unit_limit;
                    outcome.heap_size = Some(prepared_tx.heap_size);
                    outcomes[index] = Some(outcome);
                }
                Ok(prepared_tx)
                    if prepared_tx
                        .writes
                        .iter()
                        .any(|account| self.lookup_tables.contains_key(account)) =>
                {
                    // (partial): resolution used the
                    // installed table snapshot; a transaction that
                    // writes an installed table account would make
                    // that snapshot diverge from state for this and
                    // later batches. Reject it at admission (no
                    // fee, no id consumed) until the operator
                    // removes/reinstalls the table. Full ALT state
                    // binding remains open.
                    metrics.rejected_unsupported += 1;
                    outcomes[index] = Some(rejected(
                        index,
                        Some(id),
                        AdmissionError::Lookup(
                            "transaction writes an installed lookup table account; \
                             remove the table before writing it"
                                .to_string(),
                        ),
                    ));
                }
                Ok(mut prepared_tx) => {
                    // State-table reads: a v0 transaction that
                    // resolved through a state table conflicts
                    // with a transaction writing (e.g. closing)
                    // that table, so wave order matches canonical
                    // order and execution re-checks usability.
                    for table in &prepared_tx.state_lookup_tables {
                        if !prepared_tx.writes.contains(table) && !prepared_tx.reads.contains(table)
                        {
                            prepared_tx.reads.push(*table);
                        }
                    }
                    prepared_tx.reads.sort_unstable();
                    prepared.push(prepared_tx)
                }
                Err(error) => {
                    match error {
                        AdmissionError::ComputeBudget(_)
                        | AdmissionError::InvalidTransactionConfig(_) => {
                            metrics.rejected_compute_budget += 1
                        }
                        AdmissionError::Lifetime(_)
                        | AdmissionError::LifetimeNotConfigured
                        | AdmissionError::NonceAccountNotFound(_) => metrics.rejected_lifetime += 1,
                        _ => metrics.rejected_unsupported += 1,
                    }
                    outcomes[index] = Some(rejected(index, Some(id), error));
                }
            }
        }
        metrics.accepted = prepared.len() + accepted_lifetime_rejected;

        // Stages 4+5: lifetime (when configured) and execution.
        if self.blockhash_queue.is_some() {
            self.execute_sequential(prepared, &mut metrics, &mut outcomes);
        } else {
            self.execute_waves(prepared, workers, &mut metrics, &mut outcomes);
        }
        // Local finality: committed in this engine is final here.
        metrics.finalized = metrics.committed;

        PipelineReport {
            outcomes: outcomes
                .into_iter()
                .map(|outcome| outcome.expect("every offered transaction gets an outcome"))
                .collect(),
            metrics,
            state_root: self.engine.state.state_root(),
        }
    }

    /// Sequential execution with lifetime enforcement: duplicate
    /// check, then lifetime validation against current state, then
    /// execution and immediate commit, per transaction in input
    /// order. Lifetime rejections consume no `seq` and do not
    /// consume the transaction id.
    fn execute_sequential(
        &mut self,
        prepared: Vec<PreparedTx>,
        metrics: &mut AdmissionMetrics,
        outcomes: &mut [Option<PipelineOutcome>],
    ) {
        let queue = self
            .blockhash_queue
            .clone()
            .expect("sequential path requires a queue");
        let ctx = SystemContext {
            rent: self.rent_params,
            next_durable_nonce: derive_next_nonce(&queue).unwrap_or([0; 32]),
            lamports_per_signature: BASE_FEE_PER_SIGNATURE,
        };
        // Duplicate checks hit the engine's bounded seen set in
        // place: no per-batch clone/sort/rebuild of history
        if let Some(height) = queue.last_block_height() {
            self.engine.advance_seen_height(height);
        }
        // Intra-batch duplicate set + aggregate compute budget
        // as in the wave path.
        let mut batch_seen: std::collections::HashSet<TxId> =
            std::collections::HashSet::with_capacity(prepared.len());
        let mut batch_compute_used: u64 = 0;
        for mut tx in prepared {
            // Sequence space exhaustion fails closed:
            // `u64::MAX` is never assigned, so `next_seq == MAX`
            // means no seq remains and none is ever reused.
            if self.next_seq == u64::MAX {
                metrics.executed += 1;
                let result =
                    exec_failure_no_fee("sequence space exhausted: no seq remains".to_string());
                record_exec_outcome(metrics, outcomes, &tx, result);
                continue;
            }
            let duplicate = self.engine.contains_seen(&tx.id) || !batch_seen.insert(tx.id);
            let (rotation, last_valid) = if duplicate {
                (None, 0)
            } else {
                match validate_prepared_lifetime(&tx, &self.engine.state, &queue, self.rent_params)
                {
                    Ok(pair) => pair,
                    Err(error) => {
                        metrics.rejected_lifetime += 1;
                        let mut outcome = rejected(tx.index, Some(tx.id), error);
                        outcome.compute_unit_limit = tx.compute_unit_limit;
                        outcome.heap_size = Some(tx.heap_size);
                        outcomes[tx.index] = Some(outcome);
                        continue;
                    }
                }
            };
            tx.seq = self.next_seq;
            self.next_seq += 1; // checked < MAX above
            metrics.executed += 1;
            // Fail closed before executing if a landed id could not
            // be recorded (window full of unexpired ids), and past
            // the aggregate batch compute budget. Neither consumes
            // the id or charges a fee; the durable
            // rotation is not applied, so the transaction may be
            // resubmitted.
            let blocked = if duplicate {
                None
            } else if !self.engine.can_record_seen() {
                Some("duplicate-detection window full of unexpired ids")
            } else if self.max_batch_compute_units.is_some_and(|budget| {
                batch_compute_used.saturating_add(tx.compute_model_units) > budget
            }) {
                Some("batch compute budget exceeded")
            } else {
                batch_compute_used = batch_compute_used.saturating_add(tx.compute_model_units);
                None
            };
            let result = if let Some(reason) = blocked {
                exec_failure_no_fee(reason.to_string())
            } else {
                execute_prepared(&tx, &self.engine.state, duplicate, rotation, &ctx)
            };
            let (result, landed) = self.commit_or_failure(result);
            if landed {
                // Record only now that the fee/diff committed
                // retained until last-valid height.
                let recorded = self.engine.record_seen_until(tx.id, last_valid);
                debug_assert_eq!(recorded, SeenRecord::Recorded);
            }
            record_exec_outcome(metrics, outcomes, &tx, result);
        }
    }

    /// Parallel-wave execution without lifetime enforcement.
    /// Conflicting transactions (per derived read/write locks) land
    /// in different waves; diffs commit in canonical order, so the
    /// result equals sequential execution.
    fn execute_waves(
        &mut self,
        mut prepared: Vec<PreparedTx>,
        workers: usize,
        metrics: &mut AdmissionMetrics,
        outcomes: &mut [Option<PipelineOutcome>],
    ) {
        let ctx = SystemContext {
            rent: self.rent_params,
            // No queue: advance/initialize-nonce instructions that
            // need a derived next nonce fail as invalid context
            // rather than inventing one. Durable-first transactions
            // were already rejected at convert.
            next_durable_nonce: [0; 32],
            lamports_per_signature: BASE_FEE_PER_SIGNATURE,
        };
        // Sequence exhaustion fails closed: seqs are
        // `next_seq..u64::MAX` (MAX itself is never assigned); any
        // prepared transactions past the remaining space fail with
        // no fee and consume no seq/id instead of reusing one.
        let total_prepared = prepared.len();
        let capacity = usize::try_from(u64::MAX - self.next_seq)
            .unwrap_or(usize::MAX)
            .min(total_prepared);
        let excess: Vec<PreparedTx> = prepared.split_off(capacity);
        for (position, tx) in prepared.iter_mut().enumerate() {
            tx.seq = self.next_seq + position as u64;
        }
        self.next_seq += prepared.len() as u64;
        metrics.executed = total_prepared;

        // Duplicate flags from the engine's bounded seen set plus
        // an intra-batch set, in canonical order: no per-batch
        // clone/sort of history, and nothing
        // is recorded yet — a transient pre-check failure
        // does not burn the id beyond this batch. Recordable slots
        // and the aggregate compute budget are reserved in
        // canonical order; presentations past either fail closed
        // with no fee and no id consumed.
        let mut slots = self.engine.seen_recordable_slots();
        let mut batch_seen: std::collections::HashSet<TxId> =
            std::collections::HashSet::with_capacity(prepared.len());
        let mut batch_compute_used: u64 = 0;
        let mut duplicate_flags: Vec<bool> = Vec::with_capacity(prepared.len());
        let mut blocked_reasons: Vec<Option<&'static str>> = Vec::with_capacity(prepared.len());
        for tx in &prepared {
            let duplicate = self.engine.contains_seen(&tx.id) || !batch_seen.insert(tx.id);
            let blocked = if duplicate {
                None
            } else if slots == 0 {
                Some("duplicate-detection window full of unexpired ids")
            } else if self.max_batch_compute_units.is_some_and(|budget| {
                batch_compute_used.saturating_add(tx.compute_model_units) > budget
            }) {
                Some("batch compute budget exceeded")
            } else {
                slots -= 1;
                batch_compute_used = batch_compute_used.saturating_add(tx.compute_model_units);
                None
            };
            duplicate_flags.push(duplicate);
            blocked_reasons.push(blocked);
        }

        // Move (not clone) the access lists into scheduler metadata
        // and move them back after planning: execution still sees
        // the exact same reads/writes, with two fewer allocations
        // and copies per transaction.
        let mut meta: Vec<TxMetadata> = prepared
            .iter_mut()
            .enumerate()
            .map(|(tx_index, tx)| TxMetadata {
                tx_index,
                id: tx.id,
                seq: tx.seq,
                reads: std::mem::take(&mut tx.reads),
                writes: std::mem::take(&mut tx.writes),
                compute_units: tx.compute_model_units,
            })
            .collect();
        let plan = crate::scheduler::plan_implicit(&meta);
        for (tx, meta) in prepared.iter_mut().zip(meta.iter_mut()) {
            tx.reads = std::mem::take(&mut meta.reads);
            tx.writes = std::mem::take(&mut meta.writes);
        }
        drop(meta);
        let workers = workers.clamp(1, MAX_WORKERS);

        for wave in &plan.waves {
            // `plan_implicit` sorts each wave by (seq, index) and
            // seq was assigned monotonically in prepared order, so
            // wave positions are already ascending; chunk results
            // concatenated in chunk order are therefore already in
            // canonical commit order. No clone or re-sort needed.
            let positions: &[usize] = wave;
            debug_assert!(positions.is_sorted());
            let results: Vec<(usize, ExecResult)> = {
                let snapshot = &self.engine.state;
                let prepared_ref = &prepared;
                let flags_ref = &duplicate_flags;
                let blocked_ref = &blocked_reasons;
                let thread_count = if positions.len() < 64 {
                    1
                } else {
                    workers.min(positions.len())
                };
                if thread_count <= 1 {
                    positions
                        .iter()
                        .map(|&pos| {
                            let result = match blocked_ref[pos] {
                                Some(reason) => exec_failure_no_fee(reason.to_string()),
                                None => execute_prepared(
                                    &prepared_ref[pos],
                                    snapshot,
                                    flags_ref[pos],
                                    None,
                                    &ctx,
                                ),
                            };
                            (pos, result)
                        })
                        .collect()
                } else {
                    let chunk_size = positions.len().div_ceil(thread_count);
                    let chunks: Vec<&[usize]> = positions.chunks(chunk_size).collect();
                    let run_chunk = |chunk: &[usize]| {
                        chunk
                            .iter()
                            .map(|&pos| {
                                let result = match blocked_ref[pos] {
                                    Some(reason) => exec_failure_no_fee(reason.to_string()),
                                    None => execute_prepared(
                                        &prepared_ref[pos],
                                        snapshot,
                                        flags_ref[pos],
                                        None,
                                        &ctx,
                                    ),
                                };
                                (pos, result)
                            })
                            .collect::<Vec<_>>()
                    };
                    // Spawn failure/panic -> sequential chunk.
                    let mut slots: Vec<Option<Vec<_>>> = (0..chunks.len()).map(|_| None).collect();
                    std::thread::scope(|scope| {
                        let mut handles = Vec::new();
                        for (index, chunk) in chunks.iter().enumerate() {
                            let chunk: &[usize] = chunk;
                            let run_ref = &run_chunk;
                            if let Ok(h) = std::thread::Builder::new()
                                .spawn_scoped(scope, move || (index, run_ref(chunk)))
                            {
                                handles.push(h);
                            }
                        }
                        for h in handles {
                            if let Ok((index, done)) = h.join() {
                                slots[index] = Some(done);
                            }
                        }
                    });
                    let mut out = Vec::new();
                    for (index, slot) in slots.into_iter().enumerate() {
                        match slot {
                            Some(done) => out.extend(done),
                            None => out.extend(run_chunk(chunks[index])),
                        }
                    }
                    out
                }
            };
            debug_assert!(results.iter().map(|(pos, _)| *pos).is_sorted());
            for (pos, result) in results {
                let tx = &prepared[pos];
                // Commit directly: `commit_diff` validates fully
                // before mutating, so a stale diff (should not
                // happen for conflict-free waves) fails atomically
                // with state unchanged and is reconciled by
                // re-executing against current state, mirroring
                // the engine's safeguard. This replaces a separate
                // `validate_diff` pre-check that duplicated the
                // validation `commit_diff` then repeated; outcomes
                // are identical (a diff that cannot commit either
                // way re-executes once, and a re-executed diff
                // that still cannot commit is the same no-fee
                // failure, with the same message).
                let (result, landed) = match self.commit_result(result) {
                    Ok(pair) => pair,
                    Err(_) => {
                        let retry = execute_prepared(
                            tx,
                            &self.engine.state,
                            duplicate_flags[pos],
                            None,
                            &ctx,
                        );
                        self.commit_or_failure(retry)
                    }
                };
                if landed {
                    // Record only landed ids; the slot was
                    // reserved before the waves ran.
                    let recorded_duplicate = self.engine.record_seen(tx.id);
                    debug_assert!(!recorded_duplicate);
                }
                record_exec_outcome(metrics, outcomes, tx, result);
            }
        }
        for tx in &excess {
            let result =
                exec_failure_no_fee("sequence space exhausted: no seq remains".to_string());
            record_exec_outcome(metrics, outcomes, tx, result);
        }
    }

    /// Commit an execution diff, or report why it cannot commit.
    /// `commit_diff` validates fully before mutating, so `Err`
    /// guarantees state is unchanged. A result with no diff
    /// (duplicate / no-fee failure) commits trivially.
    fn commit_result(&mut self, mut result: ExecResult) -> Result<(ExecResult, bool), String> {
        // Move the diff into commit instead of cloning it; nothing
        // reads `result.diff` after commit (record_exec_outcome
        // uses only success/error/fees), so the returned result
        // carrying `diff: None` after a successful commit is not
        // observable outside this module. The bool is `landed`: a
        // diff committed, so the caller records the id.
        let Some(diff) = result.diff.take() else {
            return Ok((result, false));
        };
        self.engine
            .state
            .commit_diff_with_owner_writes(diff, &result.owner_writes)?;
        Ok((result, true))
    }

    /// Commit, converting a diff that cannot commit (an internal
    /// invariant break; execution pre-checks version overflow
    /// and waves are conflict-free) into an execution failure
    /// with no fee charged, because state did not change and
    /// reporting a fee would be false.
    fn commit_or_failure(&mut self, result: ExecResult) -> (ExecResult, bool) {
        match self.commit_result(result) {
            Ok(pair) => pair,
            Err(message) => (
                ExecResult {
                    diff: None,
                    success: false,
                    error: Some(format!("state diff commit failed: {message}")),
                    fee_charged: 0,
                    priority_fee_charged: 0,
                    owner_writes: Vec::new(),
                },
                false,
            ),
        }
    }
}

/// Batch size below which parallel sanitize/convert dispatch is
/// not worth thread-spawn cost and work stays on the calling
/// thread. Purely a scheduling threshold: results are identical
/// on both sides of it.
const PARALLEL_STAGE_THRESHOLD: usize = 256;

/// Read a canonical shortvec (compact-u16) at `pos`, returning
/// the value and the position past it. `None` on truncation or a
/// non-canonical/overflowing encoding — the same shapes sanitize
/// rejects, so admission charging can fall back to the maximum.
fn read_shortvec_at(bytes: &[u8], pos: usize) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    for group in 0..3 {
        let byte = *bytes.get(pos + group)?;
        let low = u64::from(byte & 0x7f);
        if group == 2 && (byte & 0x80 != 0 || low > 0x03) {
            return None;
        }
        value |= low << (7 * group);
        if byte & 0x80 == 0 {
            if group > 0 && low == 0 {
                return None;
            }
            return Some((value, pos + group + 1));
        }
    }
    None
}

/// Signature count declared by the wire bytes themselves, for
/// pre-sanitize admission charging: v1 header byte 1, legacy/v0
/// shortvec at byte 0 (full 3-byte decoding, a
/// count >= 16,384 must not be charged as its low groups).
/// Clamped to `1..=32` so a garbage declaration charges a bounded
/// amount and sanitize remains the authority on validity; a
/// malformed shortvec charges the clamp maximum. Under-declaring
/// is impossible without changing the signed bytes sanitize will
/// judge.
fn declared_signature_count(wire_tx: &[u8]) -> u32 {
    let declared = if is_v1_transaction(wire_tx) {
        u64::from(wire_tx.get(1).copied().unwrap_or(1))
    } else {
        match read_shortvec_at(wire_tx, 0) {
            Some((value, _)) => value,
            None => 32,
        }
    };
    u32::try_from(declared.clamp(1, 32)).unwrap_or(32)
}

/// Instruction count declared by the wire bytes, parsed at the
/// exact offsets sanitize will read (v1 count byte; legacy/v0:
/// signature shortvec + signatures, optional version byte, header,
/// account-key shortvec + keys, blockhash, instruction shortvec).
/// Allocation-free and bounds-checked; `None` for any shape
/// sanitize would reject before the count, so the caller charges
/// the maximum estimate for malformed wire. Under-declaring is
/// impossible without changing the bytes sanitize judges.
fn declared_instruction_count(wire_tx: &[u8]) -> Option<usize> {
    if is_v1_transaction(wire_tx) {
        // Version, header(3), config mask(4), lifetime(32), then
        // NumInstructions, NumAddresses.
        let count = usize::from(*wire_tx.get(40)?);
        return (count <= crate::wire_v1::MAX_V1_INSTRUCTIONS).then_some(count);
    }
    let (signatures, mut pos) = read_shortvec_at(wire_tx, 0)?;
    pos = pos.checked_add(usize::try_from(signatures).ok()?.checked_mul(64)?)?;
    let first = *wire_tx.get(pos)?;
    pos += 1;
    if first & 0x80 != 0 {
        if first != 0x80 {
            return None;
        }
        pos += 1; // v0 header starts after the version byte
    }
    pos = pos.checked_add(2)?; // remaining header bytes
    let (account_keys, next) = read_shortvec_at(wire_tx, pos)?;
    pos = next.checked_add(usize::try_from(account_keys).ok()?.checked_mul(32)?)?;
    pos = pos.checked_add(32)?; // recent blockhash
    let (instructions, _) = read_shortvec_at(wire_tx, pos)?;
    usize::try_from(instructions).ok()
}

/// Explicit compute-unit limit declared by the wire bytes
/// themselves, parsed at the exact offsets sanitize/convert will
/// read: the v1 config-mask value, or a legacy/v0 Compute Budget
/// `SetComputeUnitLimit` instruction (the program id must be a
/// static account key, so the scan below cannot miss one loaded
/// through a lookup table). Outer `None` means malformed or
/// unparseable wire (caller charges the maximum); inner `None`
/// means no explicit limit was declared. Duplicate
/// `SetComputeUnitLimit` instructions (rejected at convert) charge
/// the largest declared value. Allocation-free and bounds-checked;
/// the scan is refused for wire longer than the canonical v1
/// maximum, which sanitize would reject anyway, so a huge offered
/// transaction cannot force an unbounded pre-admission scan.
/// Under-declaring is impossible without changing the bytes
/// sanitize/convert will judge.
fn declared_compute_unit_limit(wire_tx: &[u8]) -> Option<Option<u32>> {
    if wire_tx.len() > crate::wire_v1::MAX_V1_TRANSACTION_BYTES {
        return None;
    }
    if is_v1_transaction(wire_tx) {
        let mask = u32::from_le_bytes(wire_tx.get(4..8)?.try_into().ok()?);
        if mask & !crate::wire_v1::CONFIG_MASK_KNOWN_BITS != 0 {
            return None;
        }
        let priority_bits = mask & crate::wire_v1::CONFIG_MASK_PRIORITY_FEE;
        if priority_bits != 0 && priority_bits != crate::wire_v1::CONFIG_MASK_PRIORITY_FEE {
            return None;
        }
        if mask & crate::wire_v1::CONFIG_MASK_COMPUTE_UNIT_LIMIT == 0 {
            return Some(None);
        }
        let num_instructions = usize::from(*wire_tx.get(40)?);
        let num_addresses = usize::from(*wire_tx.get(41)?);
        if num_instructions == 0
            || num_instructions > crate::wire_v1::MAX_V1_INSTRUCTIONS
            || num_addresses > crate::wire_v1::MAX_V1_ADDRESSES
        {
            return None;
        }
        // Config values follow the addresses, in mask-bit order;
        // the priority fee occupies the first 8 bytes when present.
        let mut pos = 42usize.checked_add(num_addresses.checked_mul(32)?)?;
        if priority_bits == crate::wire_v1::CONFIG_MASK_PRIORITY_FEE {
            pos = pos.checked_add(8)?;
        }
        let units = u32::from_le_bytes(wire_tx.get(pos..pos + 4)?.try_into().ok()?);
        return Some(Some(units));
    }
    let (signatures, mut pos) = read_shortvec_at(wire_tx, 0)?;
    pos = pos.checked_add(usize::try_from(signatures).ok()?.checked_mul(64)?)?;
    let first = *wire_tx.get(pos)?;
    pos += 1;
    if first & 0x80 != 0 {
        if first != 0x80 {
            return None;
        }
        pos += 1; // v0 header starts after the version byte
    }
    pos = pos.checked_add(2)?; // remaining header bytes
    let (account_keys, keys_start) = read_shortvec_at(wire_tx, pos)?;
    let account_keys = usize::try_from(account_keys).ok()?;
    let keys_end = keys_start.checked_add(account_keys.checked_mul(32)?)?;
    if keys_end > wire_tx.len() {
        return None;
    }
    // No Compute Budget key: no explicit limit can be declared.
    let compute_budget_index = (0..account_keys).find(|&index| {
        let start = keys_start + index * 32;
        wire_tx[start..start + 32] == compute_budget::COMPUTE_BUDGET_PROGRAM_ID
    });
    let Some(compute_budget_index) = compute_budget_index else {
        return Some(None);
    };
    pos = keys_end.checked_add(32)?; // recent blockhash
    let (instructions, mut pos) = read_shortvec_at(wire_tx, pos)?;
    let instructions = usize::try_from(instructions).ok()?;
    let mut declared: Option<u32> = None;
    for _ in 0..instructions {
        let program_index = usize::from(*wire_tx.get(pos)?);
        pos += 1;
        let (accounts, next) = read_shortvec_at(wire_tx, pos)?;
        pos = next.checked_add(usize::try_from(accounts).ok()?)?;
        let (data_len, next) = read_shortvec_at(wire_tx, pos)?;
        let data_len = usize::try_from(data_len).ok()?;
        let data = wire_tx.get(next..next.checked_add(data_len)?)?;
        pos = next + data_len;
        if program_index == compute_budget_index
            && data.first() == Some(&compute_budget::tag::SET_COMPUTE_UNIT_LIMIT)
        {
            // Exact 5-byte encoding only; a malformed limit
            // instruction pays the maximum, not a guessed value.
            if data.len() != 5 {
                return None;
            }
            let units = u32::from_le_bytes(data[1..5].try_into().ok()?);
            declared = Some(declared.map_or(units, |previous: u32| previous.max(units)));
        }
    }
    Some(declared)
}

/// Pre-sanitize admission CU estimate: the
/// declared instruction count at the 3,000-CU builtin allocation,
/// clamped to the per-transaction maximum — but never less than
/// an explicitly declared compute-unit limit (v1 config or a
/// legacy/v0 `SetComputeUnitLimit` instruction). Without that
/// floor, a one-instruction transaction declaring the 1,400,000
/// maximum was charged ~6,000 CU of admission budget for up to
/// 1,400,000 CU of authorized execution: a forged under-declaration
/// the instruction count alone cannot see. A tiny transfer with
/// no explicit limit is still charged ~3,000 CU, not 1,400,000,
/// so the default admission buckets admit legitimate batch
/// traffic; malformed wire with no parseable instruction count or
/// limit pays the maximum. This prices pre-auth work only — the
/// enforced execution limit is resolved after convert.
fn admission_cu_estimate(wire_tx: &[u8]) -> u64 {
    const BUILTIN_ALLOCATION_CU: u64 = 3_000;
    let maximum = u64::from(compute_budget::MAX_COMPUTE_UNIT_LIMIT);
    let base = match declared_instruction_count(wire_tx) {
        Some(count) => (count.max(1) as u64)
            .saturating_mul(BUILTIN_ALLOCATION_CU)
            .min(maximum),
        None => return maximum,
    };
    match declared_compute_unit_limit(wire_tx) {
        Some(Some(units)) => base.max(u64::from(units).min(maximum)),
        Some(None) => base,
        None => maximum,
    }
}

/// Order-preserving parallel map over owned items, used for the
/// pure per-transaction pipeline stages (sanitize, resolve/convert).
/// Items are split into at most `workers` contiguous chunks, each
/// processed by one scoped thread; chunk results are concatenated
/// in chunk order, so output index `i` is always the result for
/// input index `i`. Sequential below
/// [`PARALLEL_STAGE_THRESHOLD`] or when `workers <= 1`.
fn parallel_map<T, R, F>(items: Vec<T>, workers: usize, f: F) -> Vec<R>
where
    T: Send,
    R: Send,
    F: Fn(T) -> R + Sync,
{
    parallel_map_weighted(items, workers, |_| 1, f)
}

/// [`parallel_map`] with the sequential threshold applied to the
/// summed per-item weight instead of the item count.
/// V1 authorization weights each transaction by its
/// signature count, so 255 transactions x 12 signatures parallelize
/// instead of running 3,060 strict verifications on one thread.
fn parallel_map_weighted<T, R, W, F>(items: Vec<T>, workers: usize, weight: W, f: F) -> Vec<R>
where
    T: Send,
    R: Send,
    W: Fn(&T) -> usize,
    F: Fn(T) -> R + Sync,
{
    let total_weight: usize = items.iter().map(|item| weight(item).max(1)).sum();
    if workers <= 1 || total_weight < PARALLEL_STAGE_THRESHOLD {
        return items.into_iter().map(f).collect();
    }
    let workers = workers.min(items.len()).min(MAX_WORKERS);
    let chunk_size = items.len().div_ceil(workers);
    let mut chunks: Vec<Vec<T>> = Vec::with_capacity(workers);
    let mut rest = items;
    while rest.len() > chunk_size {
        let tail = rest.split_off(chunk_size);
        chunks.push(rest);
        rest = tail;
    }
    chunks.push(rest);
    // Chunks live in shared slots so a spawn failure
    // leaves the chunk for the calling thread instead of panicking.
    // (A panic inside `f` itself still propagates: items are owned
    // and cannot be recomputed generically.)
    let slots: std::sync::Mutex<Vec<Option<Vec<T>>>> =
        std::sync::Mutex::new(chunks.into_iter().map(Some).collect());
    let results: std::sync::Mutex<Vec<Option<Vec<R>>>> =
        std::sync::Mutex::new((0..slots.lock().unwrap().len()).map(|_| None).collect());
    let chunk_count = results.lock().unwrap().len();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for index in 0..chunk_count {
            let slots_ref = &slots;
            let results_ref = &results;
            let f_ref = &f;
            if let Ok(h) = std::thread::Builder::new().spawn_scoped(scope, move || {
                let chunk = slots_ref.lock().unwrap()[index].take();
                if let Some(chunk) = chunk {
                    let done: Vec<R> = chunk.into_iter().map(f_ref).collect();
                    results_ref.lock().unwrap()[index] = Some(done);
                }
            }) {
                handles.push(h);
            }
        }
        for h in handles {
            if let Err(payload) = h.join() {
                std::panic::resume_unwind(payload);
            }
        }
    });
    let mut out = Vec::new();
    let mut results = results.into_inner().unwrap();
    let mut slots = slots.into_inner().unwrap();
    for index in 0..chunk_count {
        if let Some(done) = results[index].take() {
            out.extend(done);
        } else if let Some(chunk) = slots[index].take() {
            out.extend(chunk.into_iter().map(&f));
        }
    }
    out
}

// ---- Internal representation ---------------------------------------

enum Sanitized {
    Legacy(SanitizedTransaction),
    V1(TransactionV1),
}

enum Authenticated {
    Legacy(AuthorizedTransaction),
    V1(TransactionV1),
    /// Slot reserved for a legacy transaction awaiting batch auth.
    Pending,
}

/// Local v1 transaction id: domain-separated hash of the first
/// signature and the message bytes, distinct from the legacy/v0 id
/// domain so the formats cannot alias. Not a canonical identifier.
fn v1_tx_id(tx: &TransactionV1) -> TxId {
    match tx.signatures.first() {
        Some(first) => {
            crate::hash::hash_domain(b"shc/wire-v1-tx-id/v1", &[first, &tx.message.message_bytes])
        }
        None => {
            crate::hash::hash_domain(b"shc/wire-v1-tx-id/v1", &[&[], &tx.message.message_bytes])
        }
    }
}

/// Structural half of strict Ed25519 authorization for a
/// sanitized v1 transaction: one signature per required signer,
/// fee payer first (guaranteed by sanitization, rechecked), no
/// duplicate signers (impossible after duplicate-address
/// rejection, rechecked), structured fields bound to the signed
/// bytes. Checks run in the same order with the same error
/// variants as the pre-track-17 per-transaction `authorize_v1`;
/// the cryptographic half (every signature strict-verified over
/// the exact message bytes, first failing signer reported as
/// `InvalidSignature`) runs batched in stage 2 via
/// `auth_batch::verify_signer_groups_strict`.
fn authorize_v1_structural(tx: &TransactionV1) -> Result<(), AuthError> {
    let signers = tx.message.signer_addresses();
    if tx.signatures.len() != signers.len() {
        return Err(AuthError::MissingSignature {
            index: tx.signatures.len().min(signers.len()),
        });
    }
    if signers.is_empty() || tx.message.fee_payer() != signers[0] {
        return Err(AuthError::FeePayerNotSigner);
    }
    // Allocation-free scan for the usual signer counts (hash set
    // only for implausibly many), replacing a `BTreeSet` built per
    // transaction; duplicate verdict identical.
    if has_duplicate_signer(signers) {
        return Err(AuthError::DuplicateSigner);
    }
    if !tx.is_consistent_with_signed_bytes() {
        return Err(AuthError::InconsistentSignedBytes);
    }
    Ok(())
}

/// One converted instruction.
struct PreparedIx {
    program: AccountId,
    /// Indices into the resolved key list.
    account_indices: Vec<usize>,
    /// Decoded System instruction; `None` for compute-budget and
    /// Memo instructions.
    system: Option<SystemInstruction>,
    is_compute_budget: bool,
    /// Memo instruction data when this is a Memo v2 instruction,
    /// validated at execution; `None` otherwise.
    memo_data: Option<Vec<u8>>,
    /// ALT instruction data when this is an Address Lookup Table
    /// instruction, executed via `alt_program`; `None` otherwise.
    alt_data: Option<Vec<u8>>,
    /// Decoded covered Stake instruction, executed via
    /// `stake_program`; `None` otherwise.
    stake: Option<StakeCoveredInstruction>,
    /// Decoded covered Vote instruction, executed via
    /// `vote_program`; `None` otherwise.
    vote: Option<VoteCoveredInstruction>,
    /// Decoded covered SPL Token instruction, executed via
    /// `token_program`; `None` otherwise.
    token: Option<SplTokenInstruction>,
}

/// A transaction that passed sanitize + authorize + convert +
/// compute-budget validation and is ready for lifetime/execution.
struct PreparedTx {
    index: usize,
    id: TxId,
    seq: u64,
    fee_payer: AccountId,
    signers: Vec<AccountId>,
    recent_blockhash: [u8; 32],
    keys: Vec<AccountId>,
    writable: Vec<bool>,
    signer_flags: Vec<bool>,
    instructions: Vec<PreparedIx>,
    reads: Vec<AccountId>,
    writes: Vec<AccountId>,
    /// Total fee (base + priority) to charge past the pre-checks.
    fee: u64,
    priority_fee: u64,
    compute_unit_limit: Option<u32>,
    loaded_accounts_data_size_limit: Option<u32>,
    /// Effective heap size carried into execution (see module docs).
    heap_size: u32,
    compute_model_units: u64,
    /// Legacy/v0, all System transfers, no compute-budget
    /// instruction: execute with exact pre-integration semantics.
    legacy_pure_transfer: bool,
    transfers: Vec<Transfer>,
    /// Nonce account when instruction 0 is a well-formed durable
    /// advance marker; lifetime validation decides the rest.
    durable_nonce_account: Option<AccountId>,
    /// Slot context for ALT execution / state-table re-checks.
    alt_context: Option<AltContext>,
    /// Referenced lookup tables resolved from ALT-owned state
    /// accounts (re-checked usable at execution; operator-only
    /// tables are trusted and not re-checked).
    state_lookup_tables: Vec<AccountId>,
}

/// Inputs common to both wire formats for conversion.
struct ConvertInput {
    index: usize,
    id: TxId,
    fee_payer: AccountId,
    signers: Vec<AccountId>,
    signature_count: u64,
    recent_blockhash: [u8; 32],
    keys: Vec<AccountId>,
    writable: Vec<bool>,
    signer_flags: Vec<bool>,
    /// (program, account indices into keys, data) per instruction.
    instructions: Vec<(AccountId, Vec<usize>, Vec<u8>)>,
    /// `Some` for v1 (config from the message), `None` for
    /// legacy/v0 (compute budget from instructions).
    v1_config: Option<TransactionConfigV1>,
    /// Access locks when the caller already derived them with the
    /// access module (legacy/v0); otherwise derived generically.
    access: Option<(Vec<AccountId>, Vec<AccountId>)>,
    alt_context: Option<AltContext>,
}

fn convert_legacy(
    index: usize,
    id: TxId,
    tx: AuthorizedTransaction,
    resolved: ResolvedAccounts,
    alt_context: Option<AltContext>,
) -> Result<PreparedTx, AdmissionError> {
    if resolved.signer.len() != resolved.keys.len()
        || resolved.writable.len() != resolved.keys.len()
    {
        return Err(AdmissionError::Lookup(format!(
            "resolved accounts inconsistent: {} keys, {} signer flags, {} writable flags",
            resolved.keys.len(),
            resolved.signer.len(),
            resolved.writable.len()
        )));
    }
    let (tx, signers) = tx.into_parts();
    let access = derive_sanitized_accesses(&tx, &resolved);
    let fee_payer = tx.message.fee_payer();
    let recent_blockhash = tx.message.recent_blockhash;
    let signature_count = tx.signatures.len() as u64;
    let mut instructions = Vec::with_capacity(tx.message.instructions.len());
    for instruction in tx.message.instructions {
        let program = resolved
            .keys
            .get(instruction.program_id_index as usize)
            .copied()
            .ok_or_else(|| {
                AdmissionError::Lookup(format!(
                    "program index {} out of range for {} resolved accounts",
                    instruction.program_id_index,
                    resolved.keys.len()
                ))
            })?;
        let mut account_indices = Vec::with_capacity(instruction.account_indices.len());
        for account_index in &instruction.account_indices {
            let account_index = *account_index as usize;
            if account_index >= resolved.keys.len() {
                return Err(AdmissionError::Lookup(format!(
                    "account index {account_index} out of range for {} resolved accounts",
                    resolved.keys.len()
                )));
            }
            account_indices.push(account_index);
        }
        // Move the instruction data; nothing reads the sanitized
        // transaction after conversion.
        instructions.push((program, account_indices, instruction.data));
    }
    convert(ConvertInput {
        index,
        id,
        fee_payer,
        signers,
        signature_count,
        recent_blockhash,
        keys: resolved.keys,
        writable: resolved.writable,
        signer_flags: resolved.signer,
        instructions,
        v1_config: None,
        access: Some((access.reads, access.writes)),
        alt_context,
    })
}

fn convert_v1(
    index: usize,
    id: TxId,
    tx: TransactionV1,
    alt_context: Option<AltContext>,
) -> Result<PreparedTx, AdmissionError> {
    let signature_count = tx.signatures.len() as u64;
    let message = tx.message;
    let fee_payer = message.fee_payer();
    let signers = message.signer_addresses().to_vec();
    let writable: Vec<bool> = (0..message.addresses.len())
        .map(|i| message.is_writable_index(i))
        .collect();
    let signer_flags: Vec<bool> = (0..message.addresses.len())
        .map(|i| message.is_signer_index(i))
        .collect();
    let keys = message.addresses;
    let mut instructions = Vec::with_capacity(message.instructions.len());
    for instruction in message.instructions {
        // Sanitization guarantees indices are in range.
        let program = keys[instruction.program_account_index as usize];
        let account_indices = instruction
            .account_indices
            .iter()
            .map(|i| *i as usize)
            .collect();
        instructions.push((program, account_indices, instruction.data));
    }
    convert(ConvertInput {
        index,
        id,
        fee_payer,
        signers,
        signature_count,
        recent_blockhash: message.lifetime_specifier,
        keys,
        writable,
        signer_flags,
        instructions,
        v1_config: Some(message.config),
        access: None,
        alt_context,
    })
}

/// Shared conversion: program support, compute-budget/config
/// resolution and fee, System instruction decoding, durable marker
/// shape, legacy pure-transfer admission checks, access locks.
fn convert(input: ConvertInput) -> Result<PreparedTx, AdmissionError> {
    let is_v1 = input.v1_config.is_some();

    // Program support first: System, Compute Budget, Memo v2,
    // Address Lookup Table, Stake, SPL Token, Vote only.
    for (program, _, _) in &input.instructions {
        if *program != SYSTEM_PROGRAM_ID
            && !is_compute_budget_program(program)
            && !is_memo_program(program)
            && *program != ALT_PROGRAM_ID
            && !is_stake_program(program)
            && !is_spl_token_program(program)
            && !is_vote_program(program)
        {
            return Err(AdmissionError::UnsupportedProgram(*program));
        }
    }
    let memo_count = input
        .instructions
        .iter()
        .filter(|(program, _, _)| is_memo_program(program))
        .count();
    let alt_count = input
        .instructions
        .iter()
        .filter(|(program, _, _)| *program == ALT_PROGRAM_ID)
        .count();
    let stake_count = input
        .instructions
        .iter()
        .filter(|(program, _, _)| is_stake_program(program))
        .count();
    let token_count = input
        .instructions
        .iter()
        .filter(|(program, _, _)| is_spl_token_program(program))
        .count();
    let vote_count = input
        .instructions
        .iter()
        .filter(|(program, _, _)| is_vote_program(program))
        .count();
    // Allocation-bound instructions (Memo + ALT + Stake + SPL
    // Token + Vote), each charged the 200,000-CU bound; see
    // module docs.
    let bound_count = memo_count + alt_count + stake_count + token_count + vote_count;
    let compute_budget_count = input
        .instructions
        .iter()
        .filter(|(program, _, _)| is_compute_budget_program(program))
        .count();

    // Fee and limits. Legacy/v0: compute-budget instructions
    // (validated even when they would only set a price). V1:
    // message config; compute-budget instructions are ignored for
    // configuration and not even parsed, per the v1 module docs.
    let (fee, priority_fee, compute_unit_limit, loaded_limit, heap_size) =
        if let Some(config) = input.v1_config {
            if let Some(limit) = config.compute_unit_limit
                && limit > compute_budget::MAX_COMPUTE_UNIT_LIMIT
            {
                return Err(AdmissionError::InvalidTransactionConfig(format!(
                    "compute unit limit {limit} exceeds local maximum {}",
                    compute_budget::MAX_COMPUTE_UNIT_LIMIT
                )));
            }
            if let Some(limit) = config.loaded_accounts_data_size_limit
                && limit > compute_budget::MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES
            {
                return Err(AdmissionError::InvalidTransactionConfig(format!(
                    "loaded accounts data size limit {limit} exceeds local maximum {}",
                    compute_budget::MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES
                )));
            }
            let priority = config.effective_priority_fee_lamports();
            let base = BASE_FEE_PER_SIGNATURE
                .checked_mul(input.signature_count)
                .ok_or(AdmissionError::ComputeBudget(
                    ComputeBudgetError::TotalFeeOverflow,
                ))?;
            let fee = base
                .checked_add(priority)
                .ok_or(AdmissionError::ComputeBudget(
                    ComputeBudgetError::TotalFeeOverflow,
                ))?;
            (
                fee,
                priority,
                Some(config.effective_compute_unit_limit()),
                Some(config.effective_loaded_accounts_data_size_limit()),
                config.effective_heap_size(),
            )
        } else if compute_budget_count > 0 {
            // Default-limit classification: System/compute-budget
            // at the 3,000-unit builtin allocation (canonical
            // classification is feature-gated and not claimed),
            // Memo as a non-builtin at 200,000 units.
            let counts = DefaultInstructionCounts::new(
                (input.instructions.len() - bound_count) as u32,
                bound_count as u32,
            );
            let resolved = compute_budget::collect_and_resolve(
                input
                    .instructions
                    .iter()
                    .map(|(program, _, data)| (program, data.as_slice())),
                counts,
            )
            .map_err(AdmissionError::ComputeBudget)?;
            let priority = resolved
                .priority_fee_lamports()
                .map_err(AdmissionError::ComputeBudget)?;
            let fee = resolved
                .total_fee_lamports(input.signature_count)
                .map_err(AdmissionError::ComputeBudget)?;
            (
                fee,
                priority,
                Some(resolved.compute_unit_limit),
                Some(resolved.loaded_accounts_data_size_limit),
                resolved.heap_frame_bytes,
            )
        } else {
            let fee = BASE_FEE_PER_SIGNATURE
                .checked_mul(input.signature_count)
                .ok_or(AdmissionError::ComputeBudget(
                    ComputeBudgetError::TotalFeeOverflow,
                ))?;
            // No compute-budget instruction: without Memo the
            // compute-unit model limit stays unenforced (`None`,
            // preserved legacy behaviour; the 3,000-CU builtin
            // default always covers the 150 consumed). With Memo,
            // the enforced limit is the canonical default
            // allocation clamped to 1,400,000, so
            // the memo bound below and execution metering apply
            // exactly as with an explicit limit. The
            // loaded-accounts default (64 MiB) and heap default
            // (32 KiB) apply either way.
            let default_limit = (bound_count > 0).then(|| {
                DefaultInstructionCounts::new(
                    (input.instructions.len() - bound_count) as u32,
                    bound_count as u32,
                )
                .default_compute_unit_limit()
            });
            (
                fee,
                0,
                default_limit,
                Some(compute_budget::MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES),
                compute_budget::MIN_HEAP_FRAME_BYTES,
            )
        };

    // Memo covered-shape and CU-limit bound (see module docs):
    // outside the bound is an admission rejection, never executed
    // under approximated SBF metering.
    if memo_count > 0 {
        for (program, account_indices, data) in &input.instructions {
            // Account-aware covered shape in pipeline too —
            // duplicate memo accounts (same resolved index) are
            // outside the covered shape, matching replay. Writable
            // memo accounts stay covered deliberately (validate-only
            // execution, canonical payer-signer is writable, the
            // allocation bound caps account count).
            let has_duplicate = account_indices
                .iter()
                .enumerate()
                .any(|(i, idx)| account_indices[..i].contains(idx));
            if is_memo_program(program)
                && (has_duplicate || memo_covered_shape(data, account_indices.len()).is_err())
            {
                return Err(AdmissionError::UnsupportedInstruction);
            }
        }
        if let Some(limit) = compute_unit_limit
            && u64::from(limit)
                < memo_minimum_compute_unit_limit(
                    bound_count,
                    input.instructions.len() - bound_count,
                )
        {
            return Err(AdmissionError::UnsupportedInstruction);
        }
    }
    // ALT covered shape: strict data + positional accounts, and
    // a slot context for every instruction except freeze (which
    // needs no slot). Outside that is an admission rejection,
    // never execution on a guessed slot or shape.
    if alt_count > 0 {
        if let Some(limit) = compute_unit_limit
            && u64::from(limit)
                < memo_minimum_compute_unit_limit(
                    bound_count,
                    input.instructions.len() - bound_count,
                )
        {
            return Err(AdmissionError::UnsupportedInstruction);
        }
        for (program, account_indices, data) in &input.instructions {
            if *program != ALT_PROGRAM_ID {
                continue;
            }
            let metas: Vec<crate::native_programs::NativeAccountMeta> = account_indices
                .iter()
                .map(|&i| {
                    crate::native_programs::NativeAccountMeta::new(
                        input.keys[i],
                        input.signer_flags[i],
                        input.writable[i],
                    )
                })
                .collect();
            let model = crate::native_programs::validate_lookup_table_accounts_strict(data, &metas)
                .map_err(|_| AdmissionError::UnsupportedInstruction)?;
            let needs_slot = !matches!(
                model,
                crate::native_programs::LookupTableStrictModel::Unit {
                    kind: crate::native_programs::AddressLookupTableInstruction::FreezeLookupTable
                }
            );
            if needs_slot && input.alt_context.is_none() {
                return Err(AdmissionError::UnsupportedInstruction);
            }
        }
    }

    // Stake covered shape: strict data + exact positional
    // accounts (see `stake_program`). Outside that — delegation,
    // withdrawer rotation, set-lockup, extra accounts, malformed
    // data — is an admission rejection, never execution under
    // approximated epoch/history semantics.
    if stake_count > 0 {
        if let Some(limit) = compute_unit_limit
            && u64::from(limit)
                < memo_minimum_compute_unit_limit(
                    bound_count,
                    input.instructions.len() - bound_count,
                )
        {
            return Err(AdmissionError::UnsupportedInstruction);
        }
        for (program, account_indices, data) in &input.instructions {
            if !is_stake_program(program) {
                continue;
            }
            let metas: Vec<AccountMeta> = account_indices
                .iter()
                .map(|&i| AccountMeta {
                    id: input.keys[i],
                    is_signer: input.signer_flags[i],
                    is_writable: input.writable[i],
                })
                .collect();
            stake_covered_shape(data, &metas)
                .map_err(|_| AdmissionError::UnsupportedInstruction)?;
        }
    }

    // Vote covered shape: strict data + exact positional
    // accounts (see `vote_program`). Outside that — voting /
    // tower-sync, voter rotation, initialization, V4 shapes,
    // extra accounts, malformed data — is an admission
    // rejection, never execution under approximated
    // slot-hash/epoch semantics.
    if vote_count > 0 {
        if let Some(limit) = compute_unit_limit
            && u64::from(limit)
                < memo_minimum_compute_unit_limit(
                    bound_count,
                    input.instructions.len() - bound_count,
                )
        {
            return Err(AdmissionError::UnsupportedInstruction);
        }
        for (program, account_indices, data) in &input.instructions {
            if !is_vote_program(program) {
                continue;
            }
            let metas: Vec<AccountMeta> = account_indices
                .iter()
                .map(|&i| AccountMeta {
                    id: input.keys[i],
                    is_signer: input.signer_flags[i],
                    is_writable: input.writable[i],
                })
                .collect();
            vote_covered_shape(data, &metas).map_err(|_| AdmissionError::UnsupportedInstruction)?;
        }
    }

    // SPL Token covered shape: exact data + canonical positional
    // accounts for the executable subset (see `token_program`).
    // Outside that — return-data variants, Token-2022 shapes,
    // extra non-signer accounts,
    // malformed data — is an admission rejection, never
    // execution under approximated token semantics.
    if token_count > 0 {
        if let Some(limit) = compute_unit_limit
            && u64::from(limit)
                < memo_minimum_compute_unit_limit(
                    bound_count,
                    input.instructions.len() - bound_count,
                )
        {
            return Err(AdmissionError::UnsupportedInstruction);
        }
        for (program, account_indices, data) in &input.instructions {
            if !is_spl_token_program(program) {
                continue;
            }
            let metas: Vec<AccountMeta> = account_indices
                .iter()
                .map(|&i| AccountMeta {
                    id: input.keys[i],
                    is_signer: input.signer_flags[i],
                    is_writable: input.writable[i],
                })
                .collect();
            token_covered_shape(data, &metas)
                .map_err(|_| AdmissionError::UnsupportedInstruction)?;
        }
    }

    // Decode System instructions. Malformed data and unsupported
    // discriminants (seed/upgrade variants) are admission
    // rejections with no fee; see module docs.
    let mut instructions: Vec<PreparedIx> = Vec::with_capacity(input.instructions.len());
    for (program, account_indices, data) in &input.instructions {
        if is_compute_budget_program(program) {
            instructions.push(PreparedIx {
                program: *program,
                account_indices: account_indices.clone(),
                system: None,
                is_compute_budget: true,
                memo_data: None,
                alt_data: None,
                stake: None,
                vote: None,
                token: None,
            });
        } else if is_memo_program(program) {
            instructions.push(PreparedIx {
                program: *program,
                account_indices: account_indices.clone(),
                system: None,
                is_compute_budget: false,
                memo_data: Some(data.clone()),
                alt_data: None,
                stake: None,
                vote: None,
                token: None,
            });
        } else if *program == ALT_PROGRAM_ID {
            instructions.push(PreparedIx {
                program: *program,
                account_indices: account_indices.clone(),
                system: None,
                is_compute_budget: false,
                memo_data: None,
                alt_data: Some(data.clone()),
                stake: None,
                vote: None,
                token: None,
            });
        } else if is_stake_program(program) {
            let metas: Vec<AccountMeta> = account_indices
                .iter()
                .map(|&i| AccountMeta {
                    id: input.keys[i],
                    is_signer: input.signer_flags[i],
                    is_writable: input.writable[i],
                })
                .collect();
            let stake = stake_covered_shape(data, &metas)
                .map_err(|_| AdmissionError::UnsupportedInstruction)?;
            instructions.push(PreparedIx {
                program: *program,
                account_indices: account_indices.clone(),
                system: None,
                is_compute_budget: false,
                memo_data: None,
                alt_data: None,
                stake: Some(stake),
                vote: None,
                token: None,
            });
        } else if is_vote_program(program) {
            let metas: Vec<AccountMeta> = account_indices
                .iter()
                .map(|&i| AccountMeta {
                    id: input.keys[i],
                    is_signer: input.signer_flags[i],
                    is_writable: input.writable[i],
                })
                .collect();
            let vote = vote_covered_shape(data, &metas)
                .map_err(|_| AdmissionError::UnsupportedInstruction)?;
            instructions.push(PreparedIx {
                program: *program,
                account_indices: account_indices.clone(),
                system: None,
                is_compute_budget: false,
                memo_data: None,
                alt_data: None,
                stake: None,
                vote: Some(vote),
                token: None,
            });
        } else if is_spl_token_program(program) {
            let metas: Vec<AccountMeta> = account_indices
                .iter()
                .map(|&i| AccountMeta {
                    id: input.keys[i],
                    is_signer: input.signer_flags[i],
                    is_writable: input.writable[i],
                })
                .collect();
            let token = token_covered_shape(data, &metas)
                .map_err(|_| AdmissionError::UnsupportedInstruction)?;
            instructions.push(PreparedIx {
                program: *program,
                account_indices: account_indices.clone(),
                system: None,
                is_compute_budget: false,
                memo_data: None,
                alt_data: None,
                stake: None,
                vote: None,
                token: Some(token),
            });
        } else {
            let system = SystemInstruction::decode(data)
                .map_err(|_| AdmissionError::UnsupportedInstruction)?;
            instructions.push(PreparedIx {
                program: *program,
                account_indices: account_indices.clone(),
                system: Some(system),
                is_compute_budget: false,
                memo_data: None,
                alt_data: None,
                stake: None,
                vote: None,
                token: None,
            });
        }
    }

    // Durable marker shape (state-independent part): instruction 0
    // is AdvanceNonceAccount naming a writable nonce account first,
    // with sysvar and authority positions present.
    let durable_nonce_account = match instructions.first() {
        Some(first)
            if first.program == SYSTEM_PROGRAM_ID
                && first.system == Some(SystemInstruction::AdvanceNonceAccount) =>
        {
            let nonce_index = first.account_indices.first().copied();
            match nonce_index {
                // Canonical shape exactly: nonce
                // writable first, RecentBlockhashes sysvar second,
                // authority third; no extra accounts.
                Some(nonce_index)
                    if first.account_indices.len() == 3
                        && input.writable[nonce_index]
                        && input.keys[first.account_indices[1]] == RECENT_BLOCKHASHES_SYSVAR_ID =>
                {
                    Some(input.keys[nonce_index])
                }
                _ => {
                    return Err(AdmissionError::Lifetime(
                        LifetimeError::InvalidAdvanceMarker,
                    ));
                }
            }
        }
        _ => None,
    };

    // Legacy pure-transfer fast path with preserved semantics.
    let legacy_pure_transfer = !is_v1
        && compute_budget_count == 0
        && instructions
            .iter()
            .all(|ix| matches!(ix.system, Some(SystemInstruction::Transfer { .. })));
    let mut transfers = Vec::new();
    if legacy_pure_transfer {
        for ix in &instructions {
            let Some(SystemInstruction::Transfer { lamports }) = ix.system else {
                unreachable!("pure transfer checked above");
            };
            let [from_index, to_index] = ix.account_indices.as_slice() else {
                return Err(AdmissionError::UnsupportedInstruction);
            };
            let (from_index, to_index) = (*from_index, *to_index);
            if !input.signer_flags[from_index] {
                return Err(AdmissionError::TransferSourceNotSigner);
            }
            if !input.writable[from_index] || !input.writable[to_index] {
                return Err(AdmissionError::TransferAccountNotWritable);
            }
            transfers.push(Transfer {
                from: input.keys[from_index],
                to: input.keys[to_index],
                lamports,
            });
        }
    }

    let (reads, writes) = match input.access {
        Some(access) => access,
        None => derive_access_generic(&input, &instructions),
    };
    // Covered-subset charge: exact 150 CUs per System/Compute-
    // Budget instruction; the 200,000-CU allocation bound (not a
    // consumption claim) per covered Memo instruction.
    let compute_model_units = instructions
        .iter()
        .map(|ix| instruction_charge_units(&ix.program))
        .sum();

    Ok(PreparedTx {
        index: input.index,
        id: input.id,
        seq: 0,
        fee_payer: input.fee_payer,
        signers: input.signers,
        recent_blockhash: input.recent_blockhash,
        keys: input.keys,
        writable: input.writable,
        signer_flags: input.signer_flags,
        instructions,
        reads,
        writes,
        fee,
        priority_fee,
        compute_unit_limit,
        loaded_accounts_data_size_limit: loaded_limit,
        heap_size,
        compute_model_units,
        legacy_pure_transfer,
        transfers,
        durable_nonce_account,
        alt_context: input.alt_context,
        state_lookup_tables: Vec::new(),
    })
}

/// Local CU charge per instruction: exact builtin cost for
/// System/Compute Budget, allocation bound for covered Memo /
/// ALT / Stake.
fn instruction_charge_units(program: &AccountId) -> u64 {
    if is_memo_program(program) {
        MEMO_COVERED_COMPUTE_UNIT_ALLOCATION
    } else if *program == ALT_PROGRAM_ID {
        ALT_COVERED_COMPUTE_UNIT_ALLOCATION
    } else if is_stake_program(program) {
        STAKE_COVERED_COMPUTE_UNIT_ALLOCATION
    } else if is_spl_token_program(program) {
        TOKEN_COVERED_COMPUTE_UNIT_ALLOCATION
    } else if is_vote_program(program) {
        VOTE_COVERED_COMPUTE_UNIT_ALLOCATION
    } else {
        crate::compute_budget::instruction_compute_units(program)
            .expect("only System/Compute Budget/Memo/ALT/Stake/Token/Vote admitted")
    }
}

/// Generic access derivation mirroring `crate::access` rules for
/// formats that module does not cover (v1): every resolved account
/// locked, fee payer always writable, program accounts downgraded
/// to read unless the write is owed to fee-payer / writable-signer
/// / writable-instruction-account roles, write wins, sorted output.
fn derive_access_generic(
    input: &ConvertInput,
    instructions: &[PreparedIx],
) -> (Vec<AccountId>, Vec<AccountId>) {
    #[derive(Default)]
    struct Roles {
        resolved_writable: bool,
        signer_writable: bool,
        writable_instruction_account: bool,
        is_program: bool,
        force_writable: bool,
    }
    let mut roles: BTreeMap<AccountId, Roles> = BTreeMap::new();
    for (index, key) in input.keys.iter().enumerate() {
        let entry = roles.entry(*key).or_default();
        entry.resolved_writable |= input.writable[index];
        entry.signer_writable |= input.signer_flags[index] && input.writable[index];
        entry.force_writable |= index == 0 || *key == input.fee_payer;
    }
    for ix in instructions {
        if let Some(entry) = roles.get_mut(&ix.program) {
            entry.is_program = true;
        }
        for &account_index in &ix.account_indices {
            if input.writable[account_index]
                && let Some(entry) = roles.get_mut(&input.keys[account_index])
            {
                entry.writable_instruction_account = true;
            }
        }
    }
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    for (account, role) in roles {
        let writable = role.force_writable
            || (role.resolved_writable
                && (!role.is_program || role.signer_writable || role.writable_instruction_account));
        if writable {
            writes.push(account);
        } else {
            reads.push(account);
        }
    }
    (reads, writes)
}

// ---- Lifetime ------------------------------------------------------

/// A validated durable-nonce rotation to apply before execution
/// and keep even if execution then fails.
struct Rotation {
    account: AccountId,
    data: [u8; crate::blockhash_nonce::NONCE_ACCOUNT_SIZE],
}

/// `SHA256("DURABLE_NONCE" || last_blockhash)` from the queue's
/// newest blockhash; `None` when the queue is empty.
fn derive_next_nonce(queue: &BlockhashQueue) -> Option<[u8; 32]> {
    queue.last_blockhash().map(|last| {
        let mut input = Vec::with_capacity(DURABLE_NONCE_HASH_PREFIX.len() + 32);
        input.extend_from_slice(DURABLE_NONCE_HASH_PREFIX);
        input.extend_from_slice(&last);
        crate::hash::sha256(&input)
    })
}

/// Validate lifetime against current state without mutating it.
/// Durable transactions are judged only on the durable path;
/// ordinary transactions on blockhash age. Any error is an
/// admission rejection: no fee, no rotation, no execution.
fn validate_prepared_lifetime(
    tx: &PreparedTx,
    state: &State,
    queue: &BlockhashQueue,
    rent: RentParams,
) -> Result<(Option<Rotation>, u64), AdmissionError> {
    let Some(nonce_account) = tx.durable_nonce_account else {
        let age = queue
            .validate_recent(&tx.recent_blockhash)
            .map_err(AdmissionError::Lifetime)?;
        return Ok((None, age.last_valid_block_height));
    };
    let account = state
        .get(&nonce_account)
        .ok_or(AdmissionError::NonceAccountNotFound(nonce_account))?;
    // The nonce account must hold rent-exempt
    // lamports for its 80 bytes, matching initialize/withdraw
    // rules; a seeded/underfunded nonce account must not rotate
    // and authorize durable transactions.
    let rent_minimum = rent
        .minimum_balance(crate::blockhash_nonce::NONCE_ACCOUNT_SIZE as u64)
        .unwrap_or(u64::MAX);
    if account.lamports < rent_minimum {
        return Err(AdmissionError::Lifetime(
            LifetimeError::NonceAccountUnderfunded {
                lamports: account.lamports,
                minimum: rent_minimum,
            },
        ));
    }
    let mut durable = DurableNonceAccount::decode(account.owner, &account.data)
        .map_err(AdmissionError::Lifetime)?;
    // The advance instruction's authority position (account 2) must
    // name the stored authority as a signer; the lifetime module
    // checks the signer set, this checks the instruction shape the
    // skipped advance instruction would have enforced.
    if let Some(data) = durable.data() {
        let authority_index = tx.instructions[0].account_indices[2];
        if !tx.signer_flags[authority_index] || tx.keys[authority_index] != data.authority {
            return Err(AdmissionError::Lifetime(
                LifetimeError::MissingNonceAuthoritySignature,
            ));
        }
    }
    let next_nonce = derive_next_nonce(queue)
        .ok_or(AdmissionError::Lifetime(LifetimeError::BlockhashNotFound))?;
    let request = AdvanceNonceRequest {
        marker: AdvanceMarker::canonical(),
        tx_recent_blockhash: tx.recent_blockhash,
        signers: &tx.signers,
        next_nonce,
        next_lamports_per_signature: BASE_FEE_PER_SIGNATURE,
    };
    validate_lifetime(queue, &tx.recent_blockhash, Some((&mut durable, &request)))
        .map_err(AdmissionError::Lifetime)?;
    // Durable replay is prevented by rotation after this height.
    let last_valid = queue.last_block_height().unwrap_or(0);
    Ok((
        Some(Rotation {
            account: nonce_account,
            data: durable.encode(),
        }),
        last_valid,
    ))
}

// ---- Execution -----------------------------------------------------

/// Execution result before commit.
#[derive(Clone)]
struct ExecResult {
    diff: Option<StateDiff>,
    success: bool,
    error: Option<String>,
    fee_charged: u64,
    priority_fee_charged: u64,
    /// Accounts a covered owner program (ALT / stake / vote /
    /// token) executed against, paired with that program: the
    /// only program-owned accounts the diff may rewrite/debit
    /// at commit (see `State::commit_diff_with_owner_writes`).
    owner_writes: Vec<(AccountId, AccountId)>,
}

fn exec_failure_no_fee(error: String) -> ExecResult {
    ExecResult {
        diff: None,
        success: false,
        error: Some(error),
        fee_charged: 0,
        priority_fee_charged: 0,
        owner_writes: Vec::new(),
    }
}

/// Execute one prepared transaction against a state snapshot,
/// returning the diff to commit. Pure: same inputs, same result,
/// which is what makes wave execution equal sequential execution.
fn execute_prepared(
    tx: &PreparedTx,
    state: &State,
    duplicate: bool,
    rotation: Option<Rotation>,
    ctx: &SystemContext,
) -> ExecResult {
    if duplicate {
        return exec_failure_no_fee("duplicate transaction".to_string());
    }
    // State-table usability re-check at execution: a table closed
    // (or otherwise made unusable) earlier in canonical order
    // fails later referencing transactions with no fee, as a
    // lookup-load failure would. Operator-only tables are
    // trusted and not re-checked.
    for table in &tx.state_lookup_tables {
        let usable = match (state.get(table), &tx.alt_context) {
            (Some(account), Some(context)) => {
                usable_contents_from_account(&account.owner, &account.data, context)
                    .map(|contents| contents.is_some())
                    .unwrap_or(false)
            }
            _ => false,
        };
        if !usable {
            return exec_failure_no_fee(format!(
                "lookup table {} is no longer usable at execution",
                crate::hash::to_hex(table)
            ));
        }
    }
    if tx.legacy_pure_transfer {
        return execute_legacy_pure(tx, state, ctx);
    }

    // Fee pre-checks: failure here charges nothing.
    let Some(payer) = state.get(&tx.fee_payer) else {
        return exec_failure_no_fee("unknown fee payer".to_string());
    };
    if payer.lamports < tx.fee {
        return exec_failure_no_fee(format!(
            "insufficient funds for fee: payer has {} lamports, fee is {}",
            payer.lamports, tx.fee
        ));
    }
    // The fee payer must be system-owned: a
    // program-owned account is controlled by its program, and its
    // keypair must not be able to spend it on fees.
    if payer.owner != SYSTEM_PROGRAM_ID {
        return exec_failure_no_fee("invalid fee payer: account is not system-owned".to_string());
    }
    if payer.nonce == u64::MAX || payer.version == u64::MAX {
        return exec_failure_no_fee("overflow: payer nonce or version cannot increment".into());
    }
    if let Some(rotation) = &rotation
        && let Some(nonce_account) = state.get(&rotation.account)
        && nonce_account.version == u64::MAX
    {
        return exec_failure_no_fee("overflow: nonce account version cannot increment".into());
    }

    // Writes that survive an execution failure: fee/nonce/rotation.
    // Computed from the payer (and rotation account) alone, before
    // any resolved account data is cloned into a working map, so
    // limit failures below never materialize account data they are
    // about to reject.
    let fee_writes = fee_only_writes(tx.fee_payer, tx.fee, rotation.as_ref(), state);
    let failure_with_fee = |error: String| ExecResult {
        diff: Some(StateDiff {
            tx_id: tx.id,
            seq: tx.seq,
            read_versions: read_versions(tx, state),
            writes: fee_writes.clone(),
            fee_charged: tx.fee,
            success: false,
        }),
        success: false,
        error: Some(error),
        fee_charged: tx.fee,
        priority_fee_charged: tx.priority_fee,
        owner_writes: Vec::new(),
    };

    // Execution-context limits, enforced here rather than trusted
    // from admission: heap frame shape and pre-execution
    // loaded-accounts size. Compute units are charged per
    // instruction in the execution loop below, in order. All are
    // failures after the fee pre-checks, so the total fee (priority
    // included) is charged and no instruction effect survives.
    if let Err(error) = validate_heap_size(tx.heap_size) {
        return failure_with_fee(error);
    }
    if let Some(limit) = tx.loaded_accounts_data_size_limit {
        let loaded = loaded_data_bytes(tx, state, None);
        if loaded > u64::from(limit) {
            return failure_with_fee(format!(
                "loaded accounts data size limit exceeded: {loaded} bytes > limit {limit}"
            ));
        }
    }

    // Working map, built lazily: only the fee payer,
    // the rotation account, and System instruction accounts present
    // in state. Readonly/unreferenced resolved accounts (however
    // large their data) are never cloned; absent destinations are
    // created by the transitions. Loaded-size accounting falls back
    // to the snapshot for accounts not in the working map.
    let mut working: AccountMap = BTreeMap::new();
    {
        let mut wanted: BTreeSet<AccountId> = BTreeSet::new();
        wanted.insert(tx.fee_payer);
        if let Some(rotation) = &rotation {
            wanted.insert(rotation.account);
        }
        for ix in &tx.instructions {
            if ix.system.is_some()
                || ix.alt_data.is_some()
                || ix.stake.is_some()
                || ix.vote.is_some()
                || ix.token.is_some()
            {
                for &account_index in &ix.account_indices {
                    wanted.insert(tx.keys[account_index]);
                }
            }
        }
        for key in wanted {
            if let Some(account) = state.get(&key) {
                working.insert(
                    key,
                    SystemAccount {
                        lamports: account.lamports,
                        owner: account.owner,
                        data: account.data.clone(),
                        nonce: account.nonce,
                        version: account.version,
                    },
                );
            }
        }
    }
    // Charge the total fee and increment the payer's local nonce.
    {
        let payer_entry = working
            .get_mut(&tx.fee_payer)
            .expect("fee payer checked present and is resolved");
        payer_entry.lamports -= tx.fee;
        payer_entry.nonce += 1;
    }
    // Apply the durable rotation before any instruction; it
    // persists even if execution then fails.
    if let Some(rotation) = &rotation {
        let entry = working
            .entry(rotation.account)
            .or_insert_with(|| SystemAccount::system(0));
        entry.data = rotation.data.to_vec();
    }
    debug_assert_eq!(
        fee_writes,
        changed_writes(tx, state, &working),
        "fee-only writes must match the working map before instructions"
    );

    // Instructions in order, atomically: any failure discards every
    // instruction effect (the working map is dropped) and keeps
    // only the fee/rotation writes. Each instruction is charged
    // before it runs — exact 150 CUs for System/Compute Budget
    // (v1 no-ops included), the allocation bound for covered Memo
    // — so an earlier instruction error is reported before a later
    // instruction's CU excess, exactly as sequential metering
    // orders them. Admission already proved an enforced limit
    // covers the Memo bound, so Memo never fails here on CU.
    let mut consumed_units: u64 = 0;
    let mut owner_writes: Vec<(AccountId, AccountId)> = Vec::new();
    for (index, ix) in tx.instructions.iter().enumerate() {
        consumed_units = consumed_units.saturating_add(instruction_charge_units(&ix.program));
        if let Some(limit) = tx.compute_unit_limit
            && consumed_units > u64::from(limit)
        {
            return failure_with_fee(format!(
                "compute unit limit exceeded: instruction {index} brings                      consumption to {consumed_units} units > limit {limit}"
            ));
        }
        if ix.is_compute_budget {
            continue; // configuration only; v1: ignored no-op (still charged above)
        }
        if rotation.is_some() && index == 0 {
            continue; // durable advance already applied as rotation
        }
        // Loaded-accounts growth preflight: an instruction that
        // would grow account data past the effective limit fails
        // here, before the System transition materializes (and
        // clones) that data. Status and fee are the same as the
        // post-execution loaded check; only the error precedence
        // versus other instruction errors changes, deliberately,
        // so over-limit allocations are never allocated.
        if let Some(limit) = tx.loaded_accounts_data_size_limit {
            let projected = loaded_data_bytes(tx, state, Some(&working))
                .saturating_add(ix_data_growth(&tx.keys, ix, &working));
            if projected > u64::from(limit) {
                return failure_with_fee(format!(
                    "loaded accounts data size limit exceeded at instruction {index}: \
                     projected {projected} bytes > limit {limit}"
                ));
            }
        }
        let metas: Vec<AccountMeta> = ix
            .account_indices
            .iter()
            .map(|&account_index| AccountMeta {
                id: tx.keys[account_index],
                is_signer: tx.signer_flags[account_index],
                is_writable: tx.writable[account_index],
            })
            .collect();
        if let Some(memo_data) = &ix.memo_data {
            // Memo v2: exact validation, no state effect. Failure
            // is a landed instruction error: fee kept, every
            // instruction effect rolled back.
            let signer_flags: Vec<bool> = ix
                .account_indices
                .iter()
                .map(|&account_index| tx.signer_flags[account_index])
                .collect();
            if let Err(error) = validate_memo_instruction(memo_data, &signer_flags) {
                return failure_with_fee(format!("instruction {index} failed: {error}"));
            }
            continue;
        }
        if let Some(alt_data) = &ix.alt_data {
            // ALT: exact state transition; freeze was admitted
            // without a slot context and ignores it.
            let context = tx.alt_context.clone().unwrap_or_else(|| AltContext::new(0));
            if let Err(error) =
                apply_alt_instruction(&mut working, &metas, alt_data, &context, ctx.rent)
            {
                return failure_with_fee(format!("instruction {index} failed: {error}"));
            }
            owner_writes.extend(
                metas
                    .iter()
                    .map(|meta| (meta.id, crate::alt_program::ALT_PROGRAM_ID)),
            );
            continue;
        }
        if let Some(stake_ix) = &ix.stake {
            // Stake covered subset: exact state transition;
            // failure is a landed instruction error (fee kept,
            // every instruction effect rolled back).
            if let Err(error) = apply_stake_covered(&mut working, &metas, stake_ix, ctx) {
                return failure_with_fee(format!("instruction {index} failed: {error}"));
            }
            owner_writes.extend(metas.iter().map(|meta| (meta.id, ix.program)));
            continue;
        }
        if let Some(vote_ix) = &ix.vote {
            // Vote covered subset: exact state transition;
            // failure is a landed instruction error (fee kept,
            // every instruction effect rolled back).
            if let Err(error) = apply_vote_covered(&mut working, &metas, vote_ix, ctx) {
                return failure_with_fee(format!("instruction {index} failed: {error}"));
            }
            owner_writes.extend(metas.iter().map(|meta| (meta.id, ix.program)));
            continue;
        }
        if let Some(token_ix) = &ix.token {
            // SPL Token covered subset: exact state transition;
            // failure is a landed instruction error (fee kept,
            // every instruction effect rolled back).
            if let Err(error) = apply_token(&mut working, &metas, token_ix, ctx.rent) {
                return failure_with_fee(format!("instruction {index} failed: {error}"));
            }
            owner_writes.extend(metas.iter().map(|meta| (meta.id, ix.program)));
            continue;
        }
        let system_ix = ix.system.expect("non-compute-budget ix decoded at convert");
        if let Err(error) = crate::system_program::apply(&mut working, &metas, &system_ix, ctx) {
            return failure_with_fee(format!("instruction {index} failed: {error}"));
        }
    }

    if let Some(limit) = tx.loaded_accounts_data_size_limit {
        let loaded = loaded_data_bytes(tx, state, Some(&working));
        if loaded > u64::from(limit) {
            return failure_with_fee(format!(
                "loaded accounts data size limit exceeded after execution: \
                 {loaded} bytes > limit {limit}"
            ));
        }
    }

    // Transaction-level rent check: every changed
    // data-bearing account must end rent-exempt or at zero
    // lamports. Without this, Allocate could create 10 MiB of
    // permanent state for one base fee. Intermediate non-exempt
    // states inside the transaction are fine (allocate-then-fund
    // in one transaction passes); only the final state is judged.
    // Zero-data dust balances remain allowed: that is a documented
    // local divergence from canonical zero-or-exempt, preserved
    // for existing fixture semantics, and bounds bloat to the
    // per-account overhead rather than attacker-chosen data size.
    for (id, account) in &working {
        if account.data.is_empty() || account.lamports == 0 {
            continue;
        }
        // Trigger only where this transaction creates/grows/reassigns
        // data-bearing state or drops an exempt account below
        // exemption; a pre-existing below-exempt data account that
        // merely receives lamports is not this transaction's bloat.
        let triggered = rent_check_triggered(
            state.get(id),
            account.lamports,
            &account.owner,
            account.data.len(),
            ctx.rent,
        );
        if !triggered {
            continue;
        }
        let need = ctx.rent.minimum_balance(account.data.len() as u64);
        if need.is_none_or(|need| account.lamports < need) {
            return failure_with_fee(format!(
                "insufficient funds for rent: account {} holds {} lamports                  for {} data bytes, minimum is {}",
                crate::hash::to_hex(id),
                account.lamports,
                account.data.len(),
                need.map_or_else(|| "overflow".to_string(), |n| n.to_string())
            ));
        }
    }

    let writes = changed_writes(tx, state, &working);
    // A written account whose version cannot bump would make the
    // diff uncommittable; fail with the fee instead (payer and
    // rotation accounts were pre-checked above).
    for (id, _) in &writes {
        if let Some(existing) = state.get(id)
            && existing.version == u64::MAX
        {
            return failure_with_fee(format!(
                "overflow: account {} version cannot increment",
                crate::hash::to_hex(id)
            ));
        }
    }
    ExecResult {
        diff: Some(StateDiff {
            tx_id: tx.id,
            seq: tx.seq,
            read_versions: read_versions(tx, state),
            writes,
            fee_charged: tx.fee,
            success: true,
        }),
        success: true,
        error: None,
        fee_charged: tx.fee,
        priority_fee_charged: tx.priority_fee,
        owner_writes,
    }
}

/// Whether the transaction-level rent check applies to a changed
/// data-bearing account: created,
/// grown, or reassigned data accounts; accounts falling from
/// rent-exempt to below exemption; and any *debit* of a
/// pre-existing below-exempt data account, which must end
/// rent-exempt or at zero instead of persisting imported bloat
/// forever. A pure credit toward exemption is not triggered.
fn rent_check_triggered(
    existing: Option<&AccountState>,
    lamports: u64,
    owner: &AccountId,
    data_len: usize,
    rent: RentParams,
) -> bool {
    match existing {
        None => true,
        Some(existing) => {
            data_len > existing.data.len()
                || *owner != existing.owner
                || lamports < existing.lamports
                || (rent
                    .minimum_balance(existing.data.len() as u64)
                    .is_some_and(|min| existing.lamports >= min)
                    && rent
                        .minimum_balance(data_len as u64)
                        .is_none_or(|min| lamports < min))
        }
    }
}

/// Legacy pure-transfer execution: exact pre-integration semantics
/// via [`crate::exec::execute_one`] in authorized mode. The core
/// transaction nonce is set to the payer's current account nonce so
/// the internal nonce check passes exactly as authorized mode
/// skipped it; duplicate handling is the caller's.
fn execute_legacy_pure(tx: &PreparedTx, state: &State, ctx: &SystemContext) -> ExecResult {
    // Ownership guards the legacy path previously lacked:
    // a program-owned fee payer cannot be fee-drained (no fee), and
    // a program-owned transfer source cannot be drained by its
    // keypair (fee charged, transfers rolled back). Sources created
    // earlier in the same transaction are system-owned by
    // construction, so only pre-existing sources need the check.
    if let Some(payer) = state.get(&tx.fee_payer)
        && payer.owner != SYSTEM_PROGRAM_ID
    {
        return exec_failure_no_fee("invalid fee payer: account is not system-owned".to_string());
    }
    let fee_only_failure = |error: String| -> ExecResult {
        let payer = state
            .get(&tx.fee_payer)
            .expect("payer checked by caller path");
        let mut payer_after = payer.clone();
        payer_after.lamports -= tx.fee;
        payer_after.nonce += 1;
        ExecResult {
            diff: Some(StateDiff {
                tx_id: tx.id,
                seq: tx.seq,
                read_versions: read_versions(tx, state),
                writes: vec![(tx.fee_payer, payer_after)],
                fee_charged: tx.fee,
                success: false,
            }),
            success: false,
            error: Some(error),
            fee_charged: tx.fee,
            priority_fee_charged: 0,
            owner_writes: Vec::new(),
        }
    };
    // Only pre-check when the fee itself is payable and the payer
    // nonce/version can increment; otherwise `execute_one`'s own
    // pre-check failures (no fee) take precedence, as before.
    let fee_payable = state.get(&tx.fee_payer).is_some_and(|payer| {
        payer.lamports >= tx.fee && payer.nonce != u64::MAX && payer.version != u64::MAX
    });
    if fee_payable {
        // The loaded-accounts data-size limit applies
        // on the pure-transfer path too, with the same fee-charged
        // failure as the non-pure path. Only once the fee is
        // payable: unknown/underfunded payer pre-check failures
        // (no fee) keep precedence, as in `execute_prepared`.
        if let Some(limit) = tx.loaded_accounts_data_size_limit {
            let loaded = loaded_data_bytes(tx, state, None);
            if loaded > u64::from(limit) {
                return fee_only_failure(format!(
                    "loaded accounts data size limit exceeded: {loaded} bytes > limit {limit}"
                ));
            }
        }
        for transfer in &tx.transfers {
            if let Some(source) = state.get(&transfer.from)
                && source.owner != SYSTEM_PROGRAM_ID
            {
                return fee_only_failure(format!(
                    "invalid transfer source {}: account is not system-owned",
                    crate::hash::to_hex(&transfer.from)
                ));
            }
        }
    }
    let core_tx = Transaction {
        id: tx.id,
        seq: tx.seq,
        fee_payer: tx.fee_payer,
        fee: tx.fee,
        nonce: state.get(&tx.fee_payer).map_or(0, |payer| payer.nonce),
        recent_blockhash: tx.recent_blockhash,
        transfers: tx.transfers.clone(),
        read_accounts: tx.reads.clone(),
        write_accounts: tx.writes.clone(),
        compute_units: LEGACY_COMPUTE_UNITS_PER_INSTRUCTION
            .saturating_mul(tx.instructions.len() as u64),
    };
    let (diff, outcome) = crate::exec::execute_one(&core_tx, state, false);
    // Same final rent rule as the system path: a transfer
    // must not leave a changed data-bearing account below rent
    // exemption (draining it to exactly zero is allowed).
    if outcome.success
        && let Some(diff_ref) = &diff
    {
        for (id, account) in &diff_ref.writes {
            if account.data.is_empty() || account.lamports == 0 {
                continue;
            }
            // Same trigger rule as the system path: only
            // created/grown/reassigned data accounts or accounts
            // falling from rent-exempt to below exemption.
            let triggered = rent_check_triggered(
                state.get(id),
                account.lamports,
                &account.owner,
                account.data.len(),
                ctx.rent,
            );
            if !triggered {
                continue;
            }
            let need = ctx.rent.minimum_balance(account.data.len() as u64);
            if need.is_none_or(|need| account.lamports < need) {
                return fee_only_failure(format!(
                    "insufficient funds for rent: account {} holds {} lamports                          for {} data bytes, minimum is {}",
                    crate::hash::to_hex(id),
                    account.lamports,
                    account.data.len(),
                    need.map_or_else(|| "overflow".to_string(), |n| n.to_string())
                ));
            }
        }
    }
    ExecResult {
        diff,
        success: outcome.success,
        error: outcome.error.map(|error| error.to_string()),
        fee_charged: outcome.fee_charged,
        priority_fee_charged: 0,
        owner_writes: Vec::new(),
    }
}

/// Versions of resolved accounts present in the snapshot, sorted:
/// the diff's optimistic-concurrency guard.
fn read_versions(tx: &PreparedTx, state: &State) -> Vec<(AccountId, u64)> {
    let mut versions: Vec<(AccountId, u64)> = tx
        .keys
        .iter()
        .filter_map(|key| state.get(key).map(|account| (*key, account.version)))
        .collect();
    versions.sort_unstable();
    versions.dedup();
    versions
}

/// Accounts in `working` whose state differs from the snapshot
/// (ignoring the version field, which commit bumps), as diff
/// writes in sorted account order.
fn changed_writes(
    _tx: &PreparedTx,
    state: &State,
    working: &AccountMap,
) -> Vec<(AccountId, AccountState)> {
    let mut writes = Vec::new();
    for (id, account) in working {
        // Zero-lamport purge: a brand-new zero-lamport
        // account never materializes, whatever data/owner it was
        // given in-transaction (allocate-then-drain leaves no
        // 10 MiB tombstone-with-data); an existing account drained
        // to zero emits an explicit tombstone write so commit
        // deletes it instead of retaining its data forever.
        if account.lamports == 0 {
            if let Some(existing) = state.get(id) {
                writes.push((
                    *id,
                    AccountState {
                        lamports: 0,
                        owner: existing.owner,
                        data: Vec::new(),
                        // Post-execution nonce: a
                        // fee-paying payer drained to zero keeps its
                        // increment in the tombstone instead of
                        // resetting on recreation.
                        nonce: account.nonce,
                        version: existing.version,
                    },
                ));
            }
            continue;
        }
        let changed = match state.get(id) {
            None => true,
            Some(existing) => {
                existing.lamports != account.lamports
                    || existing.owner != account.owner
                    || existing.data != account.data
                    || existing.nonce != account.nonce
            }
        };
        if changed {
            writes.push((
                *id,
                AccountState {
                    lamports: account.lamports,
                    owner: account.owner,
                    data: account.data.clone(),
                    nonce: account.nonce,
                    version: state.get(id).map_or(0, |existing| existing.version),
                },
            ));
        }
    }
    writes
}

/// Sum of data lengths of resolved accounts, from the snapshot or
/// from the post-execution working map when supplied. Absent
/// accounts count zero; per-account overhead is not modelled.
fn loaded_data_bytes(tx: &PreparedTx, state: &State, working: Option<&AccountMap>) -> u64 {
    tx.keys
        .iter()
        .map(|key| match working {
            // Lazy working map: accounts not materialized
            // there keep their snapshot data length.
            Some(map) => map.get(key).map_or_else(
                || state.get(key).map_or(0, |a| a.data.len() as u64),
                |account| account.data.len() as u64,
            ),
            None => state
                .get(key)
                .map_or(0, |account| account.data.len() as u64),
        })
        .sum()
}

/// Heap-frame shape enforced at execution: 32 KiB..=256 KiB and a
/// multiple of 1 KiB. Admission (v1 sanitize, legacy compute-budget
/// resolve) already rejects other values with no fee; this is the
/// execution layer refusing to run with an invalid context even if
/// a future admission path forgets to check. The error is an
/// execution failure (fee charged) because it is only reachable
/// past the fee pre-checks.
fn validate_heap_size(heap_size: u32) -> Result<(), String> {
    if !(compute_budget::MIN_HEAP_FRAME_BYTES..=compute_budget::MAX_HEAP_FRAME_BYTES)
        .contains(&heap_size)
        || !heap_size.is_multiple_of(compute_budget::HEAP_FRAME_MULTIPLE_BYTES)
    {
        return Err(format!(
            "invalid heap size {heap_size} bytes: must be {}..={} and a multiple of {}",
            compute_budget::MIN_HEAP_FRAME_BYTES,
            compute_budget::MAX_HEAP_FRAME_BYTES,
            compute_budget::HEAP_FRAME_MULTIPLE_BYTES
        ));
    }
    Ok(())
}

/// The writes that survive an execution failure: the fee payer
/// after the total fee and nonce increment, plus the durable-nonce
/// rotation account after rotation when one validated. Exactly the
/// changed writes of the pre-instruction working map, computed
/// without cloning every resolved account. Sorted by account id;
/// an account whose state would not change is omitted, matching
/// [`changed_writes`]. Callers must have run the fee pre-checks
/// (payer present, balance covers `fee`, nonce incrementable).
fn fee_only_writes(
    fee_payer: AccountId,
    fee: u64,
    rotation: Option<&Rotation>,
    state: &State,
) -> Vec<(AccountId, AccountState)> {
    let payer = state.get(&fee_payer).expect("fee payer pre-checked");
    let mut writes: BTreeMap<AccountId, AccountState> = BTreeMap::new();
    writes.insert(
        fee_payer,
        AccountState {
            lamports: payer.lamports - fee,
            owner: payer.owner,
            data: payer.data.clone(),
            nonce: payer.nonce + 1,
            version: payer.version,
        },
    );
    if let Some(rotation) = rotation {
        let entry =
            writes
                .entry(rotation.account)
                .or_insert_with(|| match state.get(&rotation.account) {
                    Some(existing) => existing.clone(),
                    None => AccountState {
                        lamports: 0,
                        owner: SYSTEM_PROGRAM_ID,
                        data: Vec::new(),
                        nonce: 0,
                        version: 0,
                    },
                });
        entry.data = rotation.data.to_vec();
    }
    writes
        .into_iter()
        .filter_map(|(id, account)| match state.get(&id) {
            // Brand-new zero-lamport writes never materialize.
            None if account.lamports == 0 => None,
            None => Some((id, account)),
            Some(existing) => {
                if account.lamports == 0 {
                    // Tombstone, identical to changed_writes.
                    Some((
                        id,
                        AccountState {
                            lamports: 0,
                            owner: existing.owner,
                            data: Vec::new(),
                            // Post-fee nonce, as in
                            // `changed_writes`.
                            nonce: account.nonce,
                            version: existing.version,
                        },
                    ))
                } else if existing.lamports != account.lamports
                    || existing.owner != account.owner
                    || existing.data != account.data
                    || existing.nonce != account.nonce
                {
                    Some((id, account))
                } else {
                    None
                }
            }
        })
        .collect()
}

/// Account-data growth one instruction would materialize, for the
/// loaded-accounts preflight: `CreateAccount` grows its target
/// (account 1) to `space`, `Allocate` grows its account (account
/// 0) to `space`; every other supported instruction keeps data
/// lengths unchanged. Growth is `space` minus the target's current
/// data length in `working` (absent counts 0), saturating at 0.
/// A missing target account position grows nothing here; the
/// instruction itself then fails with its own error.
fn ix_data_growth(keys: &[AccountId], ix: &PreparedIx, working: &AccountMap) -> u64 {
    if let Some(alt_data) = &ix.alt_data {
        // Conservative bound: create allocates the 56-byte
        // metadata; extend appends at most its address bytes.
        // The post-execution loaded check remains exact.
        return (alt_data.len() + crate::alt_program::ALT_META_SIZE) as u64;
    }
    let (space, target_position) = match ix.system {
        Some(SystemInstruction::CreateAccount { space, .. }) => (space, 1),
        Some(SystemInstruction::Allocate { space }) => (space, 0),
        _ => return 0,
    };
    let Some(&account_index) = ix.account_indices.get(target_position) else {
        return 0;
    };
    let Some(target) = keys.get(account_index) else {
        return 0;
    };
    let current = working
        .get(target)
        .map_or(0, |account| account.data.len() as u64);
    space.saturating_sub(current)
}

/// Record an executed transaction's outcome and metrics.
fn record_exec_outcome(
    metrics: &mut AdmissionMetrics,
    outcomes: &mut [Option<PipelineOutcome>],
    tx: &PreparedTx,
    result: ExecResult,
) {
    let status = if result.success {
        metrics.committed += 1;
        PipelineStatus::Committed
    } else {
        metrics.failed_execution += 1;
        PipelineStatus::ExecutionFailed
    };
    metrics.total_priority_fees_charged = metrics
        .total_priority_fees_charged
        .saturating_add(result.priority_fee_charged);
    outcomes[tx.index] = Some(PipelineOutcome {
        index: tx.index,
        tx_id: Some(tx.id),
        status,
        error: result.error,
        fee_charged: result.fee_charged,
        priority_fee_charged: result.priority_fee_charged,
        compute_unit_limit: tx.compute_unit_limit,
        heap_size: Some(tx.heap_size),
    });
}

/// A rejection outcome: no execution, no fee.
fn rejected(index: usize, tx_id: Option<TxId>, error: AdmissionError) -> PipelineOutcome {
    PipelineOutcome {
        index,
        tx_id,
        status: PipelineStatus::Rejected,
        error: Some(error.to_string()),
        fee_charged: 0,
        priority_fee_charged: 0,
        compute_unit_limit: None,
        heap_size: None,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AccountState;

    // ---- Signed wire transaction construction ---------------------
    //
    // Built with the wire builders and signed with
    // auth::sign_message. Account keys must be supplied in Solana
    // order: writable signers, read-only signers, writable
    // non-signers, read-only non-signers; `header` is
    // (num_required_signatures, num_readonly_signed_accounts,
    // num_readonly_unsigned_accounts).

    use crate::wire::{
        CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
        system_transfer_data,
    };

    fn keypair(seed: u8) -> ([u8; 32], AccountId) {
        let secret = [seed; 32];
        let public = crate::auth::sign_message(&secret, b"").1;
        (secret, public)
    }

    /// One instruction as (program index, account indices, data).
    type TestInstruction = (u8, Vec<u8>, Vec<u8>);

    fn build_signed(
        signers: &[([u8; 32], AccountId)],
        account_keys: Vec<AccountId>,
        header: (u8, u8, u8),
        recent_blockhash: [u8; 32],
        instructions: Vec<TestInstruction>,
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
        let message =
            encode_legacy_message(&header, &account_keys, &recent_blockhash, &instructions);
        let signatures: Vec<[u8; 64]> = signers
            .iter()
            .map(|(secret, _)| crate::auth::sign_message(secret, &message).0)
            .collect();
        encode_transaction(&signatures, &message)
    }

    fn transfer_data(lamports: u64) -> Vec<u8> {
        system_transfer_data(lamports)
    }

    /// A signed System Program transfer: payer (signer, writable) ->
    /// destination (writable), System Program read-only.
    fn system_transfer(
        payer: &([u8; 32], AccountId),
        destination: AccountId,
        lamports: u64,
        recent_blockhash: [u8; 32],
    ) -> Vec<u8> {
        build_signed(
            std::slice::from_ref(payer),
            vec![payer.1, destination, SYSTEM_PROGRAM_ID],
            (1, 0, 1),
            recent_blockhash,
            vec![(2, vec![0, 1], transfer_data(lamports))],
        )
    }

    fn funded_state(entries: &[(AccountId, u64)]) -> State {
        let mut state = State::new();
        for &(id, lamports) in entries {
            state.insert(
                id,
                AccountState {
                    lamports,
                    owner: SYSTEM_PROGRAM_ID,
                    data: Vec::new(),
                    // Non-zero on purpose: authorized mode must not
                    // depend on the account nonce matching anything.
                    nonce: 7,
                    version: 0,
                },
            );
        }
        state
    }

    fn balance(pipeline: &Pipeline, id: &AccountId) -> u64 {
        pipeline
            .engine()
            .state
            .get(id)
            .expect("account exists")
            .lamports
    }

    #[test]
    fn happy_path_commits_charges_fee_and_reports_metrics() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 1_000_000)]));
        let root_before = pipeline.engine().state.state_root();

        let wire = system_transfer(&payer, destination, 250_000, [9; 32]);
        let report = pipeline.process_batch(&[wire], 4);

        assert_eq!(report.outcomes.len(), 1);
        let outcome = &report.outcomes[0];
        assert_eq!(outcome.index, 0);
        assert!(outcome.tx_id.is_some());
        assert_eq!(outcome.status, PipelineStatus::Committed);
        assert_eq!(outcome.error, None);
        assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE);
        assert_eq!(
            balance(&pipeline, &payer.1),
            1_000_000 - BASE_FEE_PER_SIGNATURE - 250_000
        );
        assert_eq!(balance(&pipeline, &destination), 250_000);
        // Payer nonce incremented from its seeded 7 despite
        // authorized mode skipping the nonce check.
        assert_eq!(pipeline.engine().state.get(&payer.1).unwrap().nonce, 8);
        assert_ne!(report.state_root, root_before);
        assert_eq!(report.state_root, pipeline.engine().state.state_root());
        assert_eq!(pipeline.next_seq(), 1);
        assert_eq!(
            report.metrics,
            AdmissionMetrics {
                offered: 1,
                accepted: 1,
                executed: 1,
                committed: 1,
                finalized: 1,
                rejected_sanitize: 0,
                rejected_auth: 0,
                rejected_unsupported: 0,
                rejected_compute_budget: 0,
                rejected_lifetime: 0,
                rejected_ingress: 0,
                failed_execution: 0,
                total_priority_fees_charged: 0,
            }
        );
    }

    #[test]
    fn invalid_signature_rejected_without_fee_or_state_change() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 1_000_000)]));
        let root_before = pipeline.engine().state.state_root();

        let mut wire = system_transfer(&payer, destination, 100, [9; 32]);
        wire[1] ^= 0xFF; // corrupt the first signature byte
        let report = pipeline.process_batch(&[wire], 4);

        let outcome = &report.outcomes[0];
        assert_eq!(outcome.status, PipelineStatus::Rejected);
        assert_eq!(outcome.fee_charged, 0);
        assert!(outcome.error.as_deref().unwrap().contains("authorization"));
        assert_eq!(report.metrics.rejected_auth, 1);
        assert_eq!(report.metrics.accepted, 0);
        assert_eq!(report.metrics.executed, 0);
        assert_eq!(
            report.state_root, root_before,
            "unauthorized never executes"
        );
        assert_eq!(balance(&pipeline, &payer.1), 1_000_000);
        assert_eq!(pipeline.next_seq(), 0, "rejections consume no seq");
    }

    #[test]
    fn malformed_wire_rejected_at_sanitize() {
        let payer = keypair(1);
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 1_000_000)]));
        let root_before = pipeline.engine().state.state_root();

        let valid = system_transfer(&payer, keypair(2).1, 100, [9; 32]);
        let truncated = valid[..valid.len() / 2].to_vec();
        let report = pipeline.process_batch(&[vec![0xFF, 0x00, 0x13], truncated], 4);

        assert!(
            report
                .outcomes
                .iter()
                .all(|o| o.status == PipelineStatus::Rejected && o.fee_charged == 0)
        );
        assert!(report.outcomes.iter().all(|o| o.tx_id.is_none()));
        assert_eq!(report.metrics.offered, 2);
        assert_eq!(report.metrics.rejected_sanitize, 2);
        assert_eq!(report.metrics.accepted, 0);
        assert_eq!(report.state_root, root_before);
    }

    #[test]
    fn unsupported_program_rejected() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let other_program = keypair(3).1;
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 1_000_000)]));
        let root_before = pipeline.engine().state.state_root();

        // Transfer-shaped instruction, but the program is not the
        // System Program.
        let wire = build_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, destination, other_program],
            (1, 0, 1),
            [9; 32],
            vec![(2, vec![0, 1], transfer_data(100))],
        );
        let report = pipeline.process_batch(&[wire], 4);

        let outcome = &report.outcomes[0];
        assert_eq!(outcome.status, PipelineStatus::Rejected);
        assert_eq!(outcome.fee_charged, 0);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap()
                .contains("unsupported program")
        );
        assert_eq!(report.metrics.rejected_unsupported, 1);
        assert_eq!(report.metrics.accepted, 0);
        assert_eq!(report.state_root, root_before);
    }

    #[test]
    fn transfer_source_must_be_signer() {
        let payer = keypair(1);
        let source = keypair(2).1;
        let destination = keypair(3).1;
        let mut pipeline =
            Pipeline::new(funded_state(&[(payer.1, 1_000_000), (source, 1_000_000)]));
        let root_before = pipeline.engine().state.state_root();

        // Source is writable but did not sign.
        let wire = build_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, source, destination, SYSTEM_PROGRAM_ID],
            (1, 0, 1),
            [9; 32],
            vec![(3, vec![1, 2], transfer_data(100))],
        );
        let report = pipeline.process_batch(&[wire], 4);

        let outcome = &report.outcomes[0];
        assert_eq!(outcome.status, PipelineStatus::Rejected);
        assert_eq!(outcome.fee_charged, 0);
        assert!(outcome.error.as_deref().unwrap().contains("not a signer"));
        assert_eq!(report.metrics.rejected_unsupported, 1);
        assert_eq!(report.state_root, root_before);
    }

    #[test]
    fn readonly_destination_rejected() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 1_000_000)]));
        let root_before = pipeline.engine().state.state_root();

        // Destination and System Program are both read-only unsigned.
        let wire = build_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, destination, SYSTEM_PROGRAM_ID],
            (1, 0, 2),
            [9; 32],
            vec![(2, vec![0, 1], transfer_data(100))],
        );
        let report = pipeline.process_batch(&[wire], 4);

        let outcome = &report.outcomes[0];
        assert_eq!(outcome.status, PipelineStatus::Rejected);
        assert_eq!(outcome.fee_charged, 0);
        assert!(outcome.error.as_deref().unwrap().contains("not writable"));
        assert_eq!(report.metrics.rejected_unsupported, 1);
        assert_eq!(report.state_root, root_before);
    }

    #[test]
    fn duplicate_wire_transaction_fails_without_double_commit() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 1_000_000)]));

        let wire = system_transfer(&payer, destination, 100_000, [9; 32]);
        let report = pipeline.process_batch(&[wire.clone(), wire], 4);

        assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
        assert_eq!(report.outcomes[1].status, PipelineStatus::ExecutionFailed);
        assert!(
            report.outcomes[1]
                .error
                .as_deref()
                .unwrap()
                .contains("duplicate")
        );
        assert_eq!(report.outcomes[1].fee_charged, 0);
        assert_eq!(report.outcomes[0].tx_id, report.outcomes[1].tx_id);
        assert_eq!(balance(&pipeline, &destination), 100_000, "credited once");
        assert_eq!(
            balance(&pipeline, &payer.1),
            1_000_000 - BASE_FEE_PER_SIGNATURE - 100_000
        );
        assert_eq!(report.metrics.accepted, 2);
        assert_eq!(report.metrics.executed, 2);
        assert_eq!(report.metrics.committed, 1);
        assert_eq!(report.metrics.finalized, 1);
        assert_eq!(report.metrics.failed_execution, 1);
    }

    #[test]
    fn execution_failure_charges_fee_and_moves_nothing() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 100_000)]));

        // More than the payer holds after the fee.
        let wire = system_transfer(&payer, destination, 100_000, [9; 32]);
        let report = pipeline.process_batch(&[wire], 4);

        let outcome = &report.outcomes[0];
        assert_eq!(outcome.status, PipelineStatus::ExecutionFailed);
        assert_eq!(outcome.fee_charged, BASE_FEE_PER_SIGNATURE);
        assert_eq!(
            balance(&pipeline, &payer.1),
            100_000 - BASE_FEE_PER_SIGNATURE
        );
        assert!(pipeline.engine().state.get(&destination).is_none());
        assert_eq!(report.metrics.committed, 0);
        assert_eq!(report.metrics.finalized, 0);
        assert_eq!(report.metrics.failed_execution, 1);
    }

    #[test]
    fn all_rejected_batch_leaves_root_and_seq_unchanged() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 1_000_000)]));
        pipeline.set_next_seq(41);
        let root_before = pipeline.engine().state.state_root();

        let mut bad_sig = system_transfer(&payer, destination, 100, [9; 32]);
        bad_sig[1] ^= 0xFF;
        let unsupported = build_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, destination, keypair(3).1],
            (1, 0, 1),
            [9; 32],
            vec![(2, vec![0, 1], transfer_data(100))],
        );
        let report = pipeline.process_batch(&[vec![1, 2, 3], bad_sig, unsupported], 4);

        assert!(
            report
                .outcomes
                .iter()
                .all(|o| o.status == PipelineStatus::Rejected && o.fee_charged == 0)
        );
        assert_eq!(report.metrics.offered, 3);
        assert_eq!(report.metrics.accepted, 0);
        assert_eq!(report.metrics.executed, 0);
        assert_eq!(report.metrics.committed, 0);
        assert_eq!(report.metrics.finalized, 0);
        assert_eq!(report.state_root, root_before);
        assert_eq!(pipeline.next_seq(), 41);
        assert_eq!(balance(&pipeline, &payer.1), 1_000_000);
    }

    #[test]
    fn parallel_independent_and_hot_batches_match_sequential_root() {
        // Independent payers/destinations, plus a hot payer sending
        // to one hot destination: parallel waves must land on exactly
        // the sequential pipeline's state.
        let payers: Vec<([u8; 32], AccountId)> = (1..=8).map(keypair).collect();
        let hot_payer = keypair(50);
        let hot_destination = keypair(51).1;
        let mut entries: Vec<(AccountId, u64)> =
            payers.iter().map(|payer| (payer.1, 1_000_000)).collect();
        entries.push((hot_payer.1, 1_000_000));
        let state = funded_state(&entries);

        let mut batch: Vec<Vec<u8>> = payers
            .iter()
            .enumerate()
            .map(|(i, payer)| {
                system_transfer(payer, keypair(100 + i as u8).1, 1_000 + i as u64, [9; 32])
            })
            .collect();
        for i in 0..6u64 {
            batch.push(system_transfer(
                &hot_payer,
                hot_destination,
                500 + i,
                [9; 32],
            ));
        }

        let mut sequential = Pipeline::new(state.clone());
        let seq_report = sequential.process_batch(&batch, 1);
        assert!(
            seq_report
                .outcomes
                .iter()
                .all(|o| o.status == PipelineStatus::Committed)
        );
        assert_eq!(seq_report.metrics.committed, batch.len());

        for workers in [2usize, 4, 8] {
            let mut parallel = Pipeline::new(state.clone());
            let report = parallel.process_batch(&batch, workers);
            assert_eq!(report.outcomes, seq_report.outcomes, "workers={workers}");
            assert_eq!(report.metrics, seq_report.metrics, "workers={workers}");
            assert_eq!(
                report.state_root, seq_report.state_root,
                "workers={workers}"
            );
            assert_eq!(
                balance(&parallel, &hot_destination),
                balance(&sequential, &hot_destination)
            );
        }
        // Hot destination received every hot transfer exactly once.
        assert_eq!(
            balance(&sequential, &hot_destination),
            (0..6u64).map(|i| 500 + i).sum::<u64>()
        );
    }

    #[test]
    fn parallel_stages_large_mixed_batch_matches_sequential() {
        // Above PARALLEL_STAGE_THRESHOLD, sanitize and convert run
        // in parallel chunks. The full report (every outcome, all
        // metrics, state root) must be identical to sequential,
        // including for invalid, malleated, malformed, and
        // duplicate transactions interleaved with valid ones:
        // strict authorization verdicts do not depend on workers.
        let payers: Vec<([u8; 32], AccountId)> = (1..=16).map(keypair).collect();
        let entries: Vec<(AccountId, u64)> =
            payers.iter().map(|payer| (payer.1, 10_000_000)).collect();
        let state = funded_state(&entries);

        let mut batch: Vec<Vec<u8>> = Vec::new();
        for i in 0..320usize {
            let payer = &payers[i % payers.len()];
            let destination = keypair(100 + (i % 16) as u8).1;
            let mut blockhash = [0u8; 32];
            blockhash[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let mut wire = system_transfer(payer, destination, 100, blockhash);
            match i % 32 {
                // Corrupted signature byte: strict verify rejects.
                5 => wire[10] ^= 0xFF,
                // Malleated signature: s += L (group order) in the
                // signature's scalar half (bytes 33..65 of the wire
                // transaction: 1-byte count + 64-byte signature).
                // Non-canonical s must still be rejected.
                11 => {
                    const L_LE: [u8; 32] = [
                        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2,
                        0xDE, 0xF9, 0xDE, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
                    ];
                    let mut carry = 0u16;
                    for j in 0..32 {
                        let sum = wire[33 + j] as u16 + L_LE[j] as u16 + carry;
                        wire[33 + j] = sum as u8;
                        carry = sum >> 8;
                    }
                    assert_eq!(carry, 0);
                }
                // Malformed wire bytes: sanitize rejects.
                17 => wire.truncate(10),
                _ => {}
            }
            batch.push(wire);
        }
        // Exact duplicate of a valid transaction at the end.
        let duplicate = batch[0].clone();
        batch.push(duplicate);
        assert!(batch.len() > PARALLEL_STAGE_THRESHOLD);

        let mut sequential = Pipeline::new(state.clone());
        let seq_report = sequential.process_batch(&batch, 1);
        // 320 offered + 1 duplicate; per 32: 1 invalid sig, 1
        // malleated, 1 malformed (10 cycles) => 30 admission
        // rejections, 290 committed, duplicate fails execution.
        assert_eq!(seq_report.metrics.offered, 321);
        assert_eq!(seq_report.metrics.rejected_auth, 20);
        assert_eq!(seq_report.metrics.rejected_sanitize, 10);
        assert_eq!(seq_report.metrics.committed, 290);
        assert_eq!(seq_report.metrics.failed_execution, 1);

        for workers in [2usize, 4, 8] {
            let mut parallel = Pipeline::new(state.clone());
            let report = parallel.process_batch(&batch, workers);
            assert_eq!(report, seq_report, "workers={workers}");
        }
    }

    #[test]
    fn metrics_five_numbers_on_mixed_batch() {
        let payer = keypair(1);
        let other_payer = keypair(4);
        let destination = keypair(2).1;
        let mut pipeline = Pipeline::new(funded_state(&[
            (payer.1, 1_000_000),
            (other_payer.1, 1_000_000),
        ]));

        let valid = system_transfer(&payer, destination, 10_000, [9; 32]);
        let valid_other = system_transfer(&other_payer, destination, 20_000, [9; 32]);
        let mut bad_sig = system_transfer(&payer, destination, 30_000, [8; 32]);
        bad_sig[1] ^= 0xFF;
        let unsupported = build_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, destination, keypair(3).1],
            (1, 0, 1),
            [9; 32],
            vec![(2, vec![0, 1], transfer_data(40_000))],
        );
        let batch = vec![
            valid.clone(),
            vec![0xDE, 0xAD], // sanitize reject
            bad_sig,          // auth reject
            unsupported,      // unsupported reject
            valid_other,
            valid, // duplicate: accepted, execution fails
        ];
        let report = pipeline.process_batch(&batch, 4);

        // Outcomes stay in input order with their input indices.
        let statuses: Vec<PipelineStatus> = report.outcomes.iter().map(|o| o.status).collect();
        assert_eq!(
            statuses,
            vec![
                PipelineStatus::Committed,
                PipelineStatus::Rejected,
                PipelineStatus::Rejected,
                PipelineStatus::Rejected,
                PipelineStatus::Committed,
                PipelineStatus::ExecutionFailed,
            ]
        );
        assert!(
            report
                .outcomes
                .iter()
                .enumerate()
                .all(|(index, outcome)| outcome.index == index)
        );
        assert_eq!(
            report.metrics,
            AdmissionMetrics {
                offered: 6,
                accepted: 3,
                executed: 3,
                committed: 2,
                finalized: 2,
                rejected_sanitize: 1,
                rejected_auth: 1,
                rejected_unsupported: 1,
                rejected_compute_budget: 0,
                rejected_lifetime: 0,
                rejected_ingress: 0,
                failed_execution: 1,
                total_priority_fees_charged: 0,
            }
        );
        let m = report.metrics;
        assert_eq!(
            m.offered,
            m.committed
                + m.failed_execution
                + m.rejected_sanitize
                + m.rejected_auth
                + m.rejected_unsupported
        );
        assert_eq!(balance(&pipeline, &destination), 30_000);
        assert_eq!(pipeline.next_seq(), 3, "only accepted consume seq");
    }

    #[test]
    fn lookup_table_and_seq_accessors() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let table = keypair(9).1;
        let mut tables = BTreeMap::new();
        tables.insert(table, vec![destination]);
        let mut pipeline =
            Pipeline::with_lookup_tables(funded_state(&[(payer.1, 1_000_000)]), tables);
        // Replacing a table and setting seq are plain configuration;
        // a legacy transaction resolves without any table.
        pipeline.set_lookup_table(table, vec![destination, payer.1]);
        pipeline.set_next_seq(100);
        assert_eq!(pipeline.next_seq(), 100);

        let wire = system_transfer(&payer, destination, 5_000, [9; 32]);
        let report = pipeline.process_batch(&[wire], 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
        assert_eq!(pipeline.next_seq(), 101);
        assert_eq!(balance(&pipeline, &destination), 5_000);
        // engine_mut reaches the same engine the pipeline executes in.
        assert_eq!(pipeline.engine_mut().seen_count(), 1);
    }

    #[test]
    fn heap_size_execution_validation_boundaries() {
        for valid in [32 * 1024, 33 * 1024, 64 * 1024, 256 * 1024] {
            assert!(validate_heap_size(valid).is_ok(), "heap {valid}");
        }
        for invalid in [
            0,
            1024,
            31 * 1024,
            32 * 1024 + 1,
            256 * 1024 + 1024,
            u32::MAX,
        ] {
            let error = validate_heap_size(invalid).unwrap_err();
            assert!(error.contains("invalid heap size"), "{error}");
        }
    }

    #[test]
    fn fee_only_writes_cover_payer_rotation_and_aliasing() {
        let payer = keypair(1).1;
        let nonce_account = keypair(3).1;
        let mut state = funded_state(&[(payer, 100_000), (nonce_account, 50_000)]);
        // Give the nonce account data so rotation is a real change.
        let mut entry = state.get(&nonce_account).unwrap().clone();
        entry.data = vec![7; 80];
        state.insert(nonce_account, entry);

        // No rotation: only the payer, fee deducted, nonce bumped
        // (funded_state seeds nonce 7).
        let writes = fee_only_writes(payer, 5_700, None, &state);
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, payer);
        assert_eq!(writes[0].1.lamports, 100_000 - 5_700);
        assert_eq!(writes[0].1.nonce, 8);

        // Separate rotation account: both writes, sorted by id,
        // rotation data applied, balances otherwise untouched.
        let rotation = Rotation {
            account: nonce_account,
            data: [9; crate::blockhash_nonce::NONCE_ACCOUNT_SIZE],
        };
        let writes = fee_only_writes(payer, 5_700, Some(&rotation), &state);
        assert_eq!(writes.len(), 2);
        let mut ids: Vec<AccountId> = writes.iter().map(|(id, _)| *id).collect();
        ids.sort_unstable();
        assert_eq!(
            writes.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            ids,
            "writes sorted"
        );
        let rotated = writes.iter().find(|(id, _)| *id == nonce_account).unwrap();
        assert_eq!(rotated.1.data, vec![9; 80]);
        assert_eq!(rotated.1.lamports, 50_000);

        // Rotation aliasing the payer: one combined write carrying
        // fee, nonce, and rotated data.
        let alias = Rotation {
            account: payer,
            data: [4; crate::blockhash_nonce::NONCE_ACCOUNT_SIZE],
        };
        let writes = fee_only_writes(payer, 5_700, Some(&alias), &state);
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].1.lamports, 100_000 - 5_700);
        assert_eq!(writes[0].1.nonce, 8);
        assert_eq!(writes[0].1.data, vec![4; 80]);
    }

    #[test]
    fn ix_data_growth_only_for_create_and_allocate() {
        let payer = keypair(1).1;
        let target = keypair(2).1;
        let keys = vec![payer, target, SYSTEM_PROGRAM_ID];
        let mut working: AccountMap = BTreeMap::new();
        working.insert(
            target,
            SystemAccount {
                lamports: 0,
                owner: SYSTEM_PROGRAM_ID,
                data: vec![0; 30],
                nonce: 0,
                version: 0,
            },
        );
        let ix = |system: SystemInstruction, account_indices: Vec<usize>| PreparedIx {
            program: SYSTEM_PROGRAM_ID,
            account_indices,
            system: Some(system),
            is_compute_budget: false,
            memo_data: None,
            alt_data: None,
            stake: None,
            vote: None,
            token: None,
        };
        // Create grows target (position 1) from 30 to space.
        assert_eq!(
            ix_data_growth(
                &keys,
                &ix(
                    SystemInstruction::CreateAccount {
                        lamports: 0,
                        space: 80,
                        owner: SYSTEM_PROGRAM_ID,
                    },
                    vec![0, 1],
                ),
                &working,
            ),
            50
        );
        // Allocate grows its account (position 0); payer absent
        // from the working map counts as 0 current bytes.
        assert_eq!(
            ix_data_growth(
                &keys,
                &ix(SystemInstruction::Allocate { space: 16 }, vec![0]),
                &working,
            ),
            16
        );
        // Shrinking or equal space grows nothing; transfers grow
        // nothing; a missing target position grows nothing (the
        // instruction then fails on its own).
        assert_eq!(
            ix_data_growth(
                &keys,
                &ix(SystemInstruction::Allocate { space: 10 }, vec![1]),
                &working,
            ),
            0
        );
        assert_eq!(
            ix_data_growth(
                &keys,
                &ix(SystemInstruction::Transfer { lamports: 1 }, vec![0, 1]),
                &working,
            ),
            0
        );
        assert_eq!(
            ix_data_growth(
                &keys,
                &ix(
                    SystemInstruction::CreateAccount {
                        lamports: 0,
                        space: u64::MAX,
                        owner: SYSTEM_PROGRAM_ID,
                    },
                    vec![0],
                ),
                &working,
            ),
            0
        );
    }

    #[test]
    fn a4_02_preplay_before_funding_does_not_burn_id_wave_and_sequential() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        // Wave mode (no queue).
        let wire = system_transfer(&payer, destination, 100_000, [9; 32]);
        let mut pipeline = Pipeline::new(funded_state(&[]));
        let report = pipeline.process_batch(std::slice::from_ref(&wire), 4);
        assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
        assert_eq!(report.outcomes[0].fee_charged, 0);
        pipeline.engine_mut().state.insert(
            payer.1,
            funded_state(&[(payer.1, 1_000_000)])
                .get(&payer.1)
                .unwrap()
                .clone(),
        );
        let report = pipeline.process_batch(std::slice::from_ref(&wire), 4);
        assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
        assert_eq!(balance(&pipeline, &destination), 100_000);
        let report = pipeline.process_batch(&[wire], 4);
        assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
        assert!(
            report.outcomes[0]
                .error
                .as_deref()
                .unwrap()
                .contains("duplicate")
        );

        // Sequential lifetime mode.
        let blockhash = [0xBB; 32];
        let wire = system_transfer(&payer, destination, 50_000, blockhash);
        let mut pipeline = Pipeline::new(funded_state(&[]));
        pipeline.register_block(10, blockhash).unwrap();
        let report = pipeline.process_batch(std::slice::from_ref(&wire), 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
        assert_eq!(report.outcomes[0].fee_charged, 0);
        pipeline.engine_mut().state.insert(
            payer.1,
            funded_state(&[(payer.1, 1_000_000)])
                .get(&payer.1)
                .unwrap()
                .clone(),
        );
        let report = pipeline.process_batch(std::slice::from_ref(&wire), 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
        let report = pipeline.process_batch(&[wire], 1);
        assert!(
            report.outcomes[0]
                .error
                .as_deref()
                .unwrap()
                .contains("duplicate")
        );
    }

    #[test]
    fn a4_07_legacy_memo_without_compute_budget_clamped_at_1_4m() {
        let payer = keypair(1);
        let memo_program = crate::memo_program::MEMO_PROGRAM_ID;
        let memo_tx = |count: usize| {
            build_signed(
                std::slice::from_ref(&payer),
                vec![payer.1, memo_program],
                (1, 0, 1),
                [9; 32],
                (0..count).map(|_| (1, vec![0], b"hi".to_vec())).collect(),
            )
        };
        // 8 memo instructions: allocation bound 1.6M > clamped
        // default 1.4M, rejected at admission with no fee.
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 1_000_000)]));
        let report = pipeline.process_batch(&[memo_tx(8)], 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
        assert_eq!(report.outcomes[0].fee_charged, 0);
        // 7 memo instructions exactly fit the clamped default.
        let report = pipeline.process_batch(&[memo_tx(7)], 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
        assert_eq!(
            report.outcomes[0].compute_unit_limit,
            Some(compute_budget::MAX_COMPUTE_UNIT_LIMIT)
        );
    }

    #[test]
    fn a4_08_legacy_pure_transfer_loaded_accounts_limit() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let big = keypair(3).1;
        let mut state = funded_state(&[(payer.1, 1_000_000)]);
        state.insert(
            big,
            AccountState {
                lamports: 1,
                owner: SYSTEM_PROGRAM_ID,
                data: vec![0; 64 * 1024 * 1024 + 1],
                nonce: 0,
                version: 0,
            },
        );
        let mut pipeline = Pipeline::new(state);
        // Pure transfer referencing the oversized account read-only.
        let wire = build_signed(
            std::slice::from_ref(&payer),
            vec![payer.1, destination, big, SYSTEM_PROGRAM_ID],
            (1, 0, 2),
            [9; 32],
            vec![(3, vec![0, 1], transfer_data(100))],
        );
        let report = pipeline.process_batch(&[wire], 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
        assert_eq!(report.outcomes[0].fee_charged, BASE_FEE_PER_SIGNATURE);
        assert!(
            report.outcomes[0]
                .error
                .as_deref()
                .unwrap()
                .contains("loaded accounts data size limit")
        );
        assert!(pipeline.engine().state.get(&destination).is_none());
    }

    #[test]
    fn a4_09_a4_16_admission_estimate_and_declared_signatures() {
        let payer = keypair(1);
        let wire = system_transfer(&payer, keypair(2).1, 100, [9; 32]);
        assert_eq!(declared_instruction_count(&wire), Some(1));
        assert_eq!(admission_cu_estimate(&wire), 3_000);
        assert_eq!(
            admission_cu_estimate(&[0xFF, 0x00]),
            u64::from(compute_budget::MAX_COMPUTE_UNIT_LIMIT),
            "malformed wire pays max"
        );
        // 3-byte shortvec 0x81 0x80 0x01 = 16,385 signatures must
        // charge the clamp maximum, not 1.
        assert_eq!(declared_signature_count(&[0x81, 0x80, 0x01]), 32);
        assert_eq!(declared_signature_count(&wire), 1);
    }

    #[test]
    fn a4_10_writing_installed_lookup_table_rejected_until_removed() {
        let payer = keypair(1);
        let table = keypair(2).1;
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 1_000_000)]));
        assert!(pipeline.set_lookup_table(table, vec![keypair(3).1]));
        let wire = system_transfer(&payer, table, 100_000, [9; 32]);
        let report = pipeline.process_batch(std::slice::from_ref(&wire), 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
        assert_eq!(report.outcomes[0].fee_charged, 0);
        assert!(pipeline.engine().state.get(&table).is_none());
        // After removal the same wire lands (id was not consumed).
        assert!(pipeline.remove_lookup_table(&table));
        let report = pipeline.process_batch(&[wire], 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
        assert_eq!(balance(&pipeline, &table), 100_000);
    }

    #[test]
    fn a4_14_batch_compute_budget_bounds_aggregate_work() {
        let payer = keypair(1);
        let dest_a = keypair(2).1;
        let dest_b = keypair(3).1;
        let mut pipeline = Pipeline::new(funded_state(&[(payer.1, 1_000_000)]));
        pipeline.set_batch_compute_budget(Some(150)); // one transfer
        let wire_a = system_transfer(&payer, dest_a, 100, [9; 32]);
        let wire_b = system_transfer(&payer, dest_b, 100, [8; 32]);
        let report = pipeline.process_batch(&[wire_a, wire_b.clone()], 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
        assert_eq!(report.outcomes[1].status, PipelineStatus::ExecutionFailed);
        assert_eq!(report.outcomes[1].fee_charged, 0);
        assert!(
            report.outcomes[1]
                .error
                .as_deref()
                .unwrap()
                .contains("batch compute budget")
        );
        // Id not consumed: resubmission in a fresh batch commits.
        let report = pipeline.process_batch(&[wire_b], 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::Committed);
    }

    #[test]
    fn a4_12_v1_auth_threshold_weights_signatures() {
        // 10 items of weight 100: item count is below the 256
        // threshold but total weight is above it, so work spreads
        // over worker threads.
        let threads = std::sync::Mutex::new(std::collections::HashSet::new());
        let items: Vec<usize> = (0..10).collect();
        let out = parallel_map_weighted(
            items,
            4,
            |_| 100,
            |item| {
                threads.lock().unwrap().insert(std::thread::current().id());
                item * 2
            },
        );
        assert_eq!(out, (0..10).map(|i| i * 2).collect::<Vec<_>>());
        assert!(
            threads.lock().unwrap().len() >= 2,
            "weighted threshold must parallelize"
        );
    }

    #[test]
    fn a4_17_below_exempt_data_account_debit_must_zero_or_exempt() {
        let payer = keypair(1);
        let destination = keypair(2).1;
        let mut state = funded_state(&[]);
        state.insert(
            payer.1,
            AccountState {
                lamports: 100_000,
                owner: SYSTEM_PROGRAM_ID,
                data: vec![0; 100], // rent minimum ~1.58M: below exempt
                nonce: 0,
                version: 0,
            },
        );
        let mut pipeline = Pipeline::new(state);
        let wire = system_transfer(&payer, destination, 1_000, [9; 32]);
        let report = pipeline.process_batch(&[wire], 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
        assert_eq!(report.outcomes[0].fee_charged, BASE_FEE_PER_SIGNATURE);
        assert!(
            report.outcomes[0]
                .error
                .as_deref()
                .unwrap()
                .contains("rent")
        );
        assert!(pipeline.engine().state.get(&destination).is_none());
    }

    #[test]
    fn a4_18_underfunded_nonce_account_rejected_at_lifetime() {
        use crate::blockhash_nonce::{NonceData, NonceState, NonceVersion};
        let payer = keypair(1);
        let nonce_account = keypair(3).1;
        let destination = keypair(2).1;
        let nonce_value = [0xAA; 32];
        let durable = DurableNonceAccount {
            owner: SYSTEM_PROGRAM_ID,
            version: NonceVersion::Current,
            state: NonceState::Initialized(NonceData {
                authority: payer.1,
                durable_nonce: nonce_value,
                lamports_per_signature: BASE_FEE_PER_SIGNATURE,
            }),
        };
        let mut state = funded_state(&[(payer.1, 2_000_000)]);
        state.insert(
            nonce_account,
            AccountState {
                lamports: 1_000, // far below rent-exempt for 80 bytes
                owner: SYSTEM_PROGRAM_ID,
                data: durable.encode().to_vec(),
                nonce: 0,
                version: 0,
            },
        );
        let mut pipeline = Pipeline::new(state);
        pipeline.register_block(10, [0xBB; 32]).unwrap();
        let sysvar = crate::blockhash_nonce::RECENT_BLOCKHASHES_SYSVAR_ID;
        let wire = build_signed(
            std::slice::from_ref(&payer),
            vec![
                payer.1,
                nonce_account,
                destination,
                sysvar,
                SYSTEM_PROGRAM_ID,
            ],
            (1, 0, 2),
            nonce_value,
            vec![
                (
                    4,
                    vec![1, 3, 0],
                    SystemInstruction::AdvanceNonceAccount.encode(),
                ),
                (4, vec![0, 2], transfer_data(100_000)),
            ],
        );
        let report = pipeline.process_batch(&[wire], 1);
        assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
        assert_eq!(report.outcomes[0].fee_charged, 0);
        assert_eq!(report.metrics.rejected_lifetime, 1);
        assert!(
            report.outcomes[0]
                .error
                .as_deref()
                .unwrap()
                .contains("rent-exempt")
        );
    }

    #[test]
    fn a4_19_config_knobs_validated() {
        let mut pipeline = Pipeline::new(funded_state(&[]));
        assert!(!pipeline.set_rent_params(RentParams {
            lamports_per_byte_year: 0,
            exemption_years: 2,
            account_overhead_bytes: 128,
        }));
        assert_eq!(pipeline.rent_params(), RentParams::CLASSIC);
        assert!(pipeline.set_next_seq(41));
        assert!(!pipeline.set_next_seq(40), "rewind rejected");
        assert_eq!(pipeline.next_seq(), 41);
        for i in 0..MAX_LOOKUP_TABLES {
            let mut table = [0u8; 32];
            table[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert!(pipeline.set_lookup_table(table, vec![]));
        }
        assert!(!pipeline.set_lookup_table([0xFF; 32], vec![]), "table cap");
        assert!(
            pipeline.set_lookup_table([0; 32], vec![keypair(1).1]),
            "replace ok"
        );
    }
}
