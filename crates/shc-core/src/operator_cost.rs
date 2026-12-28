//! Operator-cost model: what hardware would a target TPS imply?
//!
//! In simple words: this module does arithmetic, not measurement. You
//! give it a target (for example 100,000 TPS) and rates that were
//! measured somewhere, and it divides. Example: if one core verifies
//! 12,816 signatures per second, then 100,000 signatures per second
//! need `ceil(100_000 / 12_816) = 8` cores **for verification alone,
//! if that rate holds at scale**. Whether it holds is not proven here.
//!
//! # Measured vs model (read before quoting any output)
//!
//! - **Measured inputs** are the constants in
//!   [`MEASURED_LOCAL_SYNTHETIC`]: local, synthetic, shared-VM numbers
//!   recorded in `docs/STATUS.md` section 6 (signed end-to-end
//!   12,923 committed TPS on 4 vCPUs; authorize 18,076 strict verifies/s
//!   across 4 workers; strict Ed25519 verify ~12,816/s on one core).
//!   They describe 100,000 synthetic signed system transfers with
//!   generation excluded (`docs/BENCHMARKS.md`). They are not mainnet,
//!   cluster, or validator-class-hardware numbers.
//! - **Model outputs** are everything computed here: core counts,
//!   bandwidth, state growth, memory. Every output is a linear
//!   extrapolation of its inputs. Linear scaling (no contention, no
//!   cache/NUMA/network/consensus cost, identical workload mix) is an
//!   assumption of the model, not a measured property.
//! - **Caller assumptions** (base transaction bytes, retained bytes per
//!   transaction, bytes per account, prices, headroom) have no defaults
//!   hidden in the arithmetic: they are explicit fields of
//!   [`OperatorInputs`] / [`MemoryInputs`], because this project has
//!   not measured them.
//!
//! # Three estimators that must not be summed
//!
//! The measured inputs give three different answers at 100,000 TPS,
//! and the disagreement is itself the finding:
//!
//! 1. Strict-verify-only rate (12,816/s/core) -> 8 verify cores.
//! 2. Pipeline authorize rate (18,076/s across 4 workers) -> 23
//!    authorize workers. Per worker this is ~4,519/s, about 2.8x
//!    slower than the isolated strict-verify rate; the supplied
//!    measurements do not explain the gap (different measurement
//!    setups), so this module reports both and blends neither.
//! 3. Signed end-to-end rate (12,923 TPS on 4 vCPUs) -> ~31
//!    vCPU-equivalents. This already includes authorize, execution,
//!    and commit, so adding estimator 1 or 2 to it double-counts.
//!
//! There is **no isolated execute-only measured rate** in the supplied
//! inputs, so execute cores cannot be derived from them.
//! [`execute_cores`] therefore requires the caller to supply a
//! measured execute rate and returns
//! [`OperatorCostError::MissingExecuteRate`] otherwise, rather than
//! inventing one from the end-to-end number.
//!
//! # Arithmetic
//!
//! All integer paths use checked arithmetic and return
//! [`OperatorCostError::Overflow`] instead of wrapping or panicking.
//! Ceilings are computed with integer ceiling division, so a reported
//! core count is exact given its inputs; the accompanying `f64`
//! "exact" fields are approximations for display (they can lose
//! precision for very large inputs). Units: MB/TB are decimal
//! (10^6 / 10^12 bytes), MiB/GiB/TiB are binary (2^20 / 2^30 / 2^40),
//! Mbit/s is 10^6 bits per second. Each function states its unit.
//!
//! # Hardware profiles (small / full / validator)
//!
//! [`assess_hardware`] turns a stated machine profile (cores, RAM,
//! NVMe capacity + sustained write, link bandwidth) into a
//! **model** predicted signed TPS: the minimum of the authorize,
//! strict-verify, signed-pipeline, bandwidth, and NVMe-write
//! ceilings. The authorize ceiling alone is *not* a signed-TPS
//! prediction: measured authorize (18,076/s on 4 workers) is about
//! 1.40x the measured signed end-to-end rate (12,923 TPS on
//! 4 vCPUs), because the signed pipeline also pays sanitize,
//! resolve, schedule, execute, and commit. Quoting the authorize
//! ceiling as signed TPS would overclaim by that factor before any
//! scaling assumption. See `docs/BENCHMARKS.md`.
//!
//! This file is std-only and self-contained (it also compiles
//! standalone under `rustc --test`); it is wired into `lib.rs` as
//! `pub mod operator_cost;`.

use std::fmt;

/// Seconds in one day, for per-day growth figures.
pub const SECONDS_PER_DAY: u64 = 86_400;

/// Model assumption (not a measurement): base transaction bytes used
/// by the existing PQ wire model (`pq_pipeline_costs(..., 150)` in
/// `shc-cli`), i.e. message bytes before one signature. With this
/// base, wire at 100,000 TPS reproduces the recorded model figures:
/// Ed25519 ~171, ML-DSA-44 ~2,056, Falcon-512 ~653 Mbit/s.
pub const MODEL_BASE_TX_BYTES: u64 = 150;

/// Encoded signature sizes in bytes (verified sizes, `docs/SECURITY-MODEL.md`).
/// PQ schemes are study-only and do not authorize transactions.
pub const ED25519_SIGNATURE_BYTES: u64 = 64;
/// ML-DSA-44 signature size in bytes (study only, not admission).
pub const ML_DSA_44_SIGNATURE_BYTES: u64 = 2_420;
/// Falcon-512 padded signature size in bytes (study only, not admission).
pub const FALCON_512_SIGNATURE_BYTES: u64 = 666;

/// Rates measured locally on synthetic workloads. See module docs for
/// exactly what each number is and is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasuredRates {
    /// Signed end-to-end committed TPS (sanitize + authorize + resolve
    /// + schedule + execute + commit), generation excluded.
    pub signed_committed_tps: u64,
    /// vCPUs the signed bench ran on (shared VM).
    pub signed_vcpus: u64,
    /// Pipeline authorize stage: strict verifies per second, total
    /// across `authorize_workers`.
    pub authorize_per_sec: u64,
    /// Workers the authorize stage ran across.
    pub authorize_workers: u64,
    /// Isolated strict Ed25519 verify rate, per core.
    pub strict_verify_per_sec_per_core: u64,
}

/// The recorded local synthetic measurements (`docs/STATUS.md`
/// section 6). Measured inputs; every figure derived from them by
/// this module is a model output.
pub const MEASURED_LOCAL_SYNTHETIC: MeasuredRates = MeasuredRates {
    signed_committed_tps: 12_923,
    signed_vcpus: 4,
    authorize_per_sec: 18_076,
    authorize_workers: 4,
    strict_verify_per_sec_per_core: 12_816,
};

/// Why a cost computation refused to produce a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorCostError {
    /// Target TPS was zero; a zero target needs no model.
    ZeroTarget,
    /// A rate (per-core, per-second, ...) was zero.
    ZeroRate,
    /// A worker/vCPU count was zero.
    ZeroWorkers,
    /// Checked arithmetic overflowed `u64`; the field name says where.
    Overflow(&'static str),
    /// Utilization headroom must be in `1..=1000` permille.
    InvalidUtilizationPermille(u64),
    /// No measured execute-only rate was supplied, so execute cores
    /// cannot be derived (see module docs).
    MissingExecuteRate,
    /// Scaling efficiency must be in `1..=1000` permille. Above 1000
    /// would claim superlinear scaling, which has not been measured.
    InvalidScalingEfficiencyPermille(u64),
    /// Signatures per transaction was zero; a signed transaction
    /// carries at least one signature in this model.
    ZeroSignaturesPerTx,
    /// Wire copies was zero; a validator receives each transaction
    /// at least once in this model.
    ZeroWireCopies,
    /// A predicted/assumed TPS used as a cost denominator was not a
    /// finite positive number.
    InvalidPredictedTps,
}

impl fmt::Display for OperatorCostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTarget => write!(f, "target TPS must be non-zero"),
            Self::ZeroRate => write!(f, "rate must be non-zero"),
            Self::ZeroWorkers => write!(f, "worker/vCPU count must be non-zero"),
            Self::Overflow(field) => write!(f, "checked arithmetic overflow in {field}"),
            Self::InvalidUtilizationPermille(v) => {
                write!(f, "utilization {v} permille is outside 1..=1000")
            }
            Self::MissingExecuteRate => write!(
                f,
                "no measured execute-only rate supplied; execute cores cannot be derived"
            ),
            Self::InvalidScalingEfficiencyPermille(v) => write!(
                f,
                "scaling efficiency {v} permille is outside 1..=1000 \
                 (superlinear scaling is not measured)"
            ),
            Self::ZeroSignaturesPerTx => {
                write!(f, "signatures per transaction must be non-zero")
            }
            Self::ZeroWireCopies => write!(f, "wire copies must be non-zero"),
            Self::InvalidPredictedTps => {
                write!(f, "predicted TPS must be finite and positive")
            }
        }
    }
}

impl std::error::Error for OperatorCostError {}

type Result<T> = std::result::Result<T, OperatorCostError>;

fn checked_mul(a: u64, b: u64, field: &'static str) -> Result<u64> {
    a.checked_mul(b).ok_or(OperatorCostError::Overflow(field))
}

fn checked_add(a: u64, b: u64, field: &'static str) -> Result<u64> {
    a.checked_add(b).ok_or(OperatorCostError::Overflow(field))
}

/// `ceil(numerator / denominator)` for non-zero `denominator`, without
/// the overflow risk of `(n + d - 1) / d`.
fn ceil_div(numerator: u64, denominator: u64) -> u64 {
    debug_assert!(denominator != 0);
    numerator / denominator + u64::from(!numerator.is_multiple_of(denominator))
}

/// A core/worker requirement: exact fractional need plus the whole
/// cores an operator would actually provision. Model output.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoreEstimate {
    /// Fractional cores needed (display approximation of the ratio).
    pub exact_cores: f64,
    /// `ceil(exact_cores)`, computed in exact integer arithmetic.
    pub provisioned_cores: u64,
}

/// Cores needed to sustain `demand_per_sec` units of work when one
/// core does `rate_per_core_per_sec`. Model: linear division.
///
/// Example: `cores_needed(100_000, 12_816)` is 7.80 exact, 8 provisioned.
pub fn cores_needed(demand_per_sec: u64, rate_per_core_per_sec: u64) -> Result<CoreEstimate> {
    if demand_per_sec == 0 {
        return Err(OperatorCostError::ZeroTarget);
    }
    if rate_per_core_per_sec == 0 {
        return Err(OperatorCostError::ZeroRate);
    }
    Ok(CoreEstimate {
        exact_cores: demand_per_sec as f64 / rate_per_core_per_sec as f64,
        provisioned_cores: ceil_div(demand_per_sec, rate_per_core_per_sec),
    })
}

/// Like [`cores_needed`], but provisioned so cores run at most
/// `max_utilization_permille / 1000` busy (headroom for bursts).
/// `1000` means no headroom and equals [`cores_needed`].
pub fn cores_needed_at_utilization(
    demand_per_sec: u64,
    rate_per_core_per_sec: u64,
    max_utilization_permille: u64,
) -> Result<CoreEstimate> {
    if !(1..=1000).contains(&max_utilization_permille) {
        return Err(OperatorCostError::InvalidUtilizationPermille(
            max_utilization_permille,
        ));
    }
    if demand_per_sec == 0 {
        return Err(OperatorCostError::ZeroTarget);
    }
    if rate_per_core_per_sec == 0 {
        return Err(OperatorCostError::ZeroRate);
    }
    // ceil(demand * 1000 / (rate * permille)), all checked.
    let numerator = checked_mul(demand_per_sec, 1000, "utilization numerator")?;
    let denominator = checked_mul(
        rate_per_core_per_sec,
        max_utilization_permille,
        "utilization denominator",
    )?;
    Ok(CoreEstimate {
        exact_cores: demand_per_sec as f64 * 1000.0
            / (rate_per_core_per_sec as f64 * max_utilization_permille as f64),
        provisioned_cores: ceil_div(numerator, denominator),
    })
}

/// Verify cores for `target_tps` with `signatures_per_tx` signatures
/// each, at a measured per-core verify rate. Model output; the rate
/// is the measured input. One signature per transaction is the shape
/// of the recorded signed bench, not a general traffic claim.
pub fn verify_cores(
    target_tps: u64,
    signatures_per_tx: u64,
    verify_per_sec_per_core: u64,
) -> Result<CoreEstimate> {
    let demand = checked_mul(target_tps, signatures_per_tx, "signatures per second")?;
    cores_needed(demand, verify_per_sec_per_core)
}

/// Workers needed if the pipeline authorize stage scales linearly
/// from its measured total: `ceil(target * workers / authorize_rate)`.
/// Kept separate from [`verify_cores`] because the two measured rates
/// disagree per worker (see module docs); neither is "corrected"
/// toward the other here.
pub fn authorize_workers_needed(
    target_tps: u64,
    authorize_per_sec: u64,
    authorize_workers: u64,
) -> Result<CoreEstimate> {
    if target_tps == 0 {
        return Err(OperatorCostError::ZeroTarget);
    }
    if authorize_per_sec == 0 {
        return Err(OperatorCostError::ZeroRate);
    }
    if authorize_workers == 0 {
        return Err(OperatorCostError::ZeroWorkers);
    }
    let numerator = checked_mul(target_tps, authorize_workers, "authorize worker numerator")?;
    Ok(CoreEstimate {
        exact_cores: target_tps as f64 * authorize_workers as f64 / authorize_per_sec as f64,
        provisioned_cores: ceil_div(numerator, authorize_per_sec),
    })
}

/// vCPU-equivalents if the signed end-to-end pipeline scales linearly
/// from its measured rate. This already includes authorize, execute,
/// and commit: do not add verify/authorize cores on top of it.
pub fn signed_pipeline_vcpu_equivalents(
    target_tps: u64,
    signed_committed_tps: u64,
    signed_vcpus: u64,
) -> Result<CoreEstimate> {
    // Same rational shape as authorize_workers_needed, different meaning.
    authorize_workers_needed(target_tps, signed_committed_tps, signed_vcpus)
}

/// Execute cores from a caller-supplied **measured** execute-only
/// rate. `None` is an error, not a guess: the supplied Hypercore
/// measurements contain no isolated execute rate.
pub fn execute_cores(
    target_tps: u64,
    measured_execute_tps_per_core: Option<u64>,
) -> Result<CoreEstimate> {
    match measured_execute_tps_per_core {
        None => Err(OperatorCostError::MissingExecuteRate),
        Some(rate) => cores_needed(target_tps, rate),
    }
}

/// CPU time per transaction implied by a measured rate, in
/// microseconds of one core/worker: `workers / rate * 1e6`.
/// Model division of measured inputs (e.g. signed bench:
/// `4 / 12_923 * 1e6 ~= 309.5` vCPU-microseconds per committed tx).
pub fn cpu_micros_per_tx(workers: u64, tx_per_sec: u64) -> Result<f64> {
    if workers == 0 {
        return Err(OperatorCostError::ZeroWorkers);
    }
    if tx_per_sec == 0 {
        return Err(OperatorCostError::ZeroRate);
    }
    Ok(workers as f64 / tx_per_sec as f64 * 1_000_000.0)
}

/// Wire bytes for one transaction:
/// `base + signatures * signature_bytes + public_key_bytes_per_tx`.
/// `public_key_bytes_per_tx` is explicit because key carriage is a
/// format choice (0 when the validator already knows the key, as in
/// the existing PQ wire model). All inputs are caller assumptions /
/// verified encoded sizes, not traffic measurements.
pub fn wire_bytes_per_tx(
    base_tx_bytes: u64,
    signatures_per_tx: u64,
    signature_bytes: u64,
    public_key_bytes_per_tx: u64,
) -> Result<u64> {
    let sig_total = checked_mul(signatures_per_tx, signature_bytes, "signature bytes per tx")?;
    let with_sig = checked_add(base_tx_bytes, sig_total, "wire bytes per tx")?;
    checked_add(with_sig, public_key_bytes_per_tx, "wire bytes per tx")
}

/// Bandwidth implied by a transaction rate. Model output.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bandwidth {
    /// Bytes per second, exact integer (`tps * bytes_per_tx * copies`).
    pub bytes_per_sec: u64,
    /// Decimal megabytes per second (`bytes_per_sec / 10^6`).
    pub mb_per_sec: f64,
    /// Megabits per second (`bytes_per_sec * 8 / 10^6`).
    pub mbit_per_sec: f64,
}

/// Bandwidth for `target_tps` transactions of `bytes_per_tx` bytes,
/// times `copies`. `copies = 1` is one validator receiving each
/// transaction once (ingress floor). Egress fanout, block
/// propagation, retransmission, votes/consensus, and RPC are extra
/// copies the caller must state; they are not measured here.
pub fn bandwidth(target_tps: u64, bytes_per_tx: u64, copies: u64) -> Result<Bandwidth> {
    if target_tps == 0 {
        return Err(OperatorCostError::ZeroTarget);
    }
    let per_copy = checked_mul(target_tps, bytes_per_tx, "bandwidth bytes per sec")?;
    let bytes_per_sec = checked_mul(per_copy, copies, "bandwidth bytes per sec")?;
    Ok(Bandwidth {
        bytes_per_sec,
        mb_per_sec: bytes_per_sec as f64 / 1_000_000.0,
        mbit_per_sec: bytes_per_sec as f64 * 8.0 / 1_000_000.0,
    })
}

/// State/ledger growth implied by retaining bytes per transaction.
/// Model output; `retained_bytes_per_tx` is a caller assumption
/// (this project has not measured state growth per transaction).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StateGrowth {
    /// Bytes retained per second, exact integer.
    pub bytes_per_sec: u64,
    /// Decimal MB/s (`bytes_per_sec / 10^6`).
    pub mb_per_sec: f64,
    /// Binary MiB/s (`bytes_per_sec / 2^20`).
    pub mib_per_sec: f64,
    /// Bytes retained per day, exact integer (`bytes_per_sec * 86_400`).
    pub bytes_per_day: u64,
    /// Decimal TB/day (`bytes_per_day / 10^12`).
    pub tb_per_day: f64,
    /// Binary TiB/day (`bytes_per_day / 2^40`).
    pub tib_per_day: f64,
}

/// Growth if every committed transaction retains
/// `retained_bytes_per_tx` bytes forever (no pruning, compaction, or
/// deduplication). Retention policy is the caller's to state; a
/// pruned node's growth is lower and is not modelled by default.
pub fn state_growth(target_tps: u64, retained_bytes_per_tx: u64) -> Result<StateGrowth> {
    if target_tps == 0 {
        return Err(OperatorCostError::ZeroTarget);
    }
    let bytes_per_sec = checked_mul(target_tps, retained_bytes_per_tx, "state bytes per sec")?;
    let bytes_per_day = checked_mul(bytes_per_sec, SECONDS_PER_DAY, "state bytes per day")?;
    Ok(StateGrowth {
        bytes_per_sec,
        mb_per_sec: bytes_per_sec as f64 / 1_000_000.0,
        mib_per_sec: bytes_per_sec as f64 / 1_048_576.0,
        bytes_per_day,
        tb_per_day: bytes_per_day as f64 / 1_000_000_000_000.0,
        tib_per_day: bytes_per_day as f64 / 1_099_511_627_776.0,
    })
}

/// New accounts per day if each transaction creates
/// `new_accounts_per_tx_milli / 1000` accounts on average (milli-units
/// keep fractional averages in exact integer arithmetic; result is
/// floored). Caller assumption, not a measurement.
pub fn new_accounts_per_day(target_tps: u64, new_accounts_per_tx_milli: u64) -> Result<u64> {
    if target_tps == 0 {
        return Err(OperatorCostError::ZeroTarget);
    }
    // u128 intermediate, then a checked narrowing back to u64.
    let total_milli = (target_tps as u128)
        .checked_mul(SECONDS_PER_DAY as u128)
        .and_then(|v| v.checked_mul(new_accounts_per_tx_milli as u128))
        .ok_or(OperatorCostError::Overflow("new accounts per day"))?;
    u64::try_from(total_milli / 1000)
        .map_err(|_| OperatorCostError::Overflow("new accounts per day"))
}

/// Explicit memory-model inputs. Every field is a caller assumption;
/// none is measured by this project yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryInputs {
    /// Accounts held in state.
    pub accounts: u64,
    /// Stored bytes per account (data + metadata).
    pub bytes_per_account: u64,
    /// Index bytes per account, on top of `bytes_per_account`.
    pub index_bytes_per_account: u64,
    /// Extra overhead as permille of account+index bytes
    /// (500 = +50% for allocator/fragmentation/caches).
    pub overhead_permille: u64,
    /// Transactions buffered/in flight at once.
    pub in_flight_txs: u64,
    /// Bytes held per in-flight transaction.
    pub bytes_per_in_flight_tx: u64,
}

/// Memory implied by [`MemoryInputs`]. Model output.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MemoryModel {
    /// `accounts * (bytes_per_account + index_bytes_per_account)`.
    pub account_state_bytes: u64,
    /// Account state plus overhead, ceiling-rounded.
    pub account_state_with_overhead_bytes: u64,
    /// `in_flight_txs * bytes_per_in_flight_tx`.
    pub in_flight_bytes: u64,
    /// Overhead-adjusted account state + in-flight bytes.
    pub total_bytes: u64,
    /// `total_bytes / 2^30`.
    pub total_gib: f64,
}

/// Memory model: account state (with index and overhead) plus
/// in-flight transaction buffers. Excludes program caches, snapshot
/// staging, OS page cache, and networking buffers unless the caller
/// folds them into `overhead_permille`.
pub fn memory_model(inputs: &MemoryInputs) -> Result<MemoryModel> {
    let per_account = checked_add(
        inputs.bytes_per_account,
        inputs.index_bytes_per_account,
        "bytes per account",
    )?;
    let account_state_bytes = checked_mul(inputs.accounts, per_account, "account state bytes")?;
    // ceil(state * (1000 + overhead) / 1000) via u128, checked narrow.
    let factor = 1000u128 + inputs.overhead_permille as u128;
    let scaled = (account_state_bytes as u128)
        .checked_mul(factor)
        .ok_or(OperatorCostError::Overflow("account state with overhead"))?;
    let with_overhead = u64::try_from(scaled.div_ceil(1000))
        .map_err(|_| OperatorCostError::Overflow("account state with overhead"))?;
    let in_flight_bytes = checked_mul(
        inputs.in_flight_txs,
        inputs.bytes_per_in_flight_tx,
        "in-flight bytes",
    )?;
    let total_bytes = checked_add(with_overhead, in_flight_bytes, "total memory bytes")?;
    Ok(MemoryModel {
        account_state_bytes,
        account_state_with_overhead_bytes: with_overhead,
        in_flight_bytes,
        total_bytes,
        total_gib: total_bytes as f64 / 1_073_741_824.0,
    })
}

/// Monthly cost in cents for `units` whole units (cores, Mbit/s,
/// retained TB, ...) at a caller-supplied price. No price is baked
/// in: this project has no measured or quoted operator prices, so
/// money figures exist only when the caller states a price.
pub fn monthly_unit_cost_cents(units: u64, cents_per_unit_month: u64) -> Result<u64> {
    checked_mul(units, cents_per_unit_month, "monthly cost cents")
}

/// Explicit inputs for one operator-cost estimate. Rates come from
/// [`MeasuredRates`]; everything here is a target or an assumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorInputs {
    /// Target committed transactions per second.
    pub target_tps: u64,
    /// Signatures per transaction (1 in the recorded signed bench).
    pub signatures_per_tx: u64,
    /// Base transaction bytes before signatures (model assumption;
    /// see [`MODEL_BASE_TX_BYTES`]).
    pub base_tx_bytes: u64,
    /// Encoded signature bytes (see the `*_SIGNATURE_BYTES` constants).
    pub signature_bytes: u64,
    /// Public-key bytes carried per transaction (0 if already known).
    pub public_key_bytes_per_tx: u64,
    /// Copies of each transaction on the wire (1 = receive once).
    pub wire_copies: u64,
    /// Bytes retained per committed transaction (caller assumption).
    pub retained_bytes_per_tx: u64,
    /// Average new accounts per transaction, in milli-accounts.
    pub new_accounts_per_tx_milli: u64,
    /// Memory-model assumptions.
    pub memory: MemoryInputs,
    /// Caller-measured execute-only rate, if one exists.
    pub measured_execute_tps_per_core: Option<u64>,
}

/// One estimate. `rates` echoes the measured inputs; every other
/// field is a model output under the stated assumptions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OperatorCostReport {
    /// Measured inputs used (echoed so a report cannot detach from them).
    pub rates: MeasuredRates,
    /// Inputs used (echoed for the same reason).
    pub inputs: OperatorInputs,
    /// Estimator 1: verify-only cores. Model output.
    pub verify_cores: CoreEstimate,
    /// Estimator 2: pipeline authorize workers. Model output.
    /// Do not add to `signed_pipeline_vcpu_equivalents`.
    pub authorize_workers: CoreEstimate,
    /// Estimator 3: whole signed-pipeline vCPU-equivalents (includes
    /// authorize + execute + commit). Model output.
    pub signed_pipeline_vcpu_equivalents: CoreEstimate,
    /// Execute cores, present only if a measured execute rate was
    /// supplied; `None` means "not derivable", not zero.
    pub execute_cores: Option<CoreEstimate>,
    /// Wire bytes per transaction under the stated format assumptions.
    pub wire_bytes_per_tx: u64,
    /// Bandwidth at target TPS and stated wire copies. Model output.
    pub bandwidth: Bandwidth,
    /// Retained-state growth at target TPS. Model output.
    pub state_growth: StateGrowth,
    /// New accounts per day under the stated assumption.
    pub new_accounts_per_day: u64,
    /// Memory under the stated assumptions. Model output.
    pub memory: MemoryModel,
}

/// Build an estimate from measured rates plus explicit inputs.
/// Fails (rather than guessing) on zero targets/rates and overflow.
pub fn estimate(rates: &MeasuredRates, inputs: &OperatorInputs) -> Result<OperatorCostReport> {
    let verify = verify_cores(
        inputs.target_tps,
        inputs.signatures_per_tx,
        rates.strict_verify_per_sec_per_core,
    )?;
    let authorize = authorize_workers_needed(
        inputs.target_tps,
        rates.authorize_per_sec,
        rates.authorize_workers,
    )?;
    let pipeline = signed_pipeline_vcpu_equivalents(
        inputs.target_tps,
        rates.signed_committed_tps,
        rates.signed_vcpus,
    )?;
    // Absent execute rate is reported as None in a full estimate;
    // the standalone execute_cores() errors so a direct caller
    // cannot mistake "unknown" for a number.
    let execute = match inputs.measured_execute_tps_per_core {
        Some(_) => Some(execute_cores(
            inputs.target_tps,
            inputs.measured_execute_tps_per_core,
        )?),
        None => None,
    };
    let wire = wire_bytes_per_tx(
        inputs.base_tx_bytes,
        inputs.signatures_per_tx,
        inputs.signature_bytes,
        inputs.public_key_bytes_per_tx,
    )?;
    Ok(OperatorCostReport {
        rates: *rates,
        inputs: *inputs,
        verify_cores: verify,
        authorize_workers: authorize,
        signed_pipeline_vcpu_equivalents: pipeline,
        execute_cores: execute,
        wire_bytes_per_tx: wire,
        bandwidth: bandwidth(inputs.target_tps, wire, inputs.wire_copies)?,
        state_growth: state_growth(inputs.target_tps, inputs.retained_bytes_per_tx)?,
        new_accounts_per_day: new_accounts_per_day(
            inputs.target_tps,
            inputs.new_accounts_per_tx_milli,
        )?,
        memory: memory_model(&inputs.memory)?,
    })
}

/// Seconds in a 30-day month, for cost-per-transaction figures.
/// A stated convention, not a billing claim.
pub const SECONDS_PER_30_DAY_MONTH: u64 = 30 * SECONDS_PER_DAY;

/// Cores needed for `target_tps` if a measured rate of
/// `measured_tps` on `measured_cores` scales at
/// `scaling_efficiency_permille / 1000` of perfect linear scaling.
/// Model formula:
/// `ceil(target * measured_cores * 1000 / (measured_tps * efficiency))`.
/// Efficiency 1000 is the perfect-linear assumption; anything lower
/// is a caller-stated haircut for contention/NUMA/consensus costs
/// that have not been measured. Above 1000 is refused: superlinear
/// scaling is not measured.
///
/// Example (model): 100,000 TPS from the measured signed rate
/// (12,923 TPS on 4 vCPUs) needs 31 vCPU-equivalents at efficiency
/// 1000 and 45 at efficiency 700.
pub fn scaled_cores_needed(
    target_tps: u64,
    measured_tps: u64,
    measured_cores: u64,
    scaling_efficiency_permille: u64,
) -> Result<CoreEstimate> {
    if !(1..=1000).contains(&scaling_efficiency_permille) {
        return Err(OperatorCostError::InvalidScalingEfficiencyPermille(
            scaling_efficiency_permille,
        ));
    }
    if target_tps == 0 {
        return Err(OperatorCostError::ZeroTarget);
    }
    if measured_tps == 0 {
        return Err(OperatorCostError::ZeroRate);
    }
    if measured_cores == 0 {
        return Err(OperatorCostError::ZeroWorkers);
    }
    // u128 intermediates, then a checked narrowing back to u64.
    let numerator = (target_tps as u128)
        .checked_mul(measured_cores as u128)
        .and_then(|v| v.checked_mul(1000))
        .ok_or(OperatorCostError::Overflow("scaled cores numerator"))?;
    let denominator = (measured_tps as u128)
        .checked_mul(scaling_efficiency_permille as u128)
        .ok_or(OperatorCostError::Overflow("scaled cores denominator"))?;
    let provisioned = u64::try_from(numerator.div_ceil(denominator))
        .map_err(|_| OperatorCostError::Overflow("scaled cores"))?;
    Ok(CoreEstimate {
        exact_cores: target_tps as f64 * measured_cores as f64 * 1000.0
            / (measured_tps as f64 * scaling_efficiency_permille as f64),
        provisioned_cores: provisioned,
    })
}

/// Hardware tier. Tier shapes are stated assumptions for planning
/// arithmetic, not measured machines and not a purchase
/// recommendation. `docs/BENCHMARKS.md` states the reasoning
/// and what measurement would replace each assumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareTier {
    /// Current shared-VM class in cores/RAM (the measured anchor).
    Small,
    /// Full-stream replay / full-node class: bottom of the
    /// validator-class range, no voting headroom assumed.
    Full,
    /// Validator class with headroom for leader windows, voting,
    /// and networking on top of the pipeline (those costs are
    /// unmeasured; headroom is the allowance for them).
    Validator,
}

impl HardwareTier {
    /// Stable lowercase label for reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Full => "full",
            Self::Validator => "validator",
        }
    }
}

/// One stated machine shape. Every field is an assumption the
/// caller can replace; none is a measured Hypercore requirement.
/// Units: RAM in GiB (2^30 bytes), NVMe capacity in decimal GB
/// (10^9 bytes), NVMe sustained write in decimal MB/s, link in
/// decimal Mbit/s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareProfile {
    /// Which tier this shape claims to represent.
    pub tier: HardwareTier,
    /// CPU cores (vCPU-equivalents; the measured anchor is vCPUs on
    /// a shared VM, so core-for-core equivalence with bare metal is
    /// itself an unmeasured assumption).
    pub cores: u64,
    /// RAM in GiB.
    pub ram_gib: u64,
    /// NVMe capacity in decimal GB.
    pub nvme_capacity_gb: u64,
    /// NVMe sustained write rate in decimal MB/s (assumption;
    /// burst/cache rates are not sustained rates).
    pub nvme_write_mb_per_sec: u64,
    /// Link bandwidth in decimal Mbit/s, one direction.
    pub bandwidth_mbit_per_sec: u64,
}

/// Small tier (model assumption): 4 cores / 8 GiB / 1 TB NVMe /
/// 100 Mbit/s. Cores and RAM match the class the measured rates
/// were recorded on and the 4-core tier in `docs/ARCHITECTURE.md`;
/// NVMe write 500 MB/s is a stated assumption, not measured.
pub const SMALL_PROFILE: HardwareProfile = HardwareProfile {
    tier: HardwareTier::Small,
    cores: 4,
    ram_gib: 8,
    nvme_capacity_gb: 1_000,
    nvme_write_mb_per_sec: 500,
    bandwidth_mbit_per_sec: 100,
};

/// Full tier (model assumption): 32 cores / 128 GiB / 4 TB NVMe /
/// 10 Gbit/s. This is the bottom of the 32-64 core, 10-25 Gbit/s
/// validator-class range recorded for a 100K proof attempt; the
/// model below shows it clears 100,000 signed TPS only at perfect
/// linear scaling with zero headroom.
pub const FULL_PROFILE: HardwareProfile = HardwareProfile {
    tier: HardwareTier::Full,
    cores: 32,
    ram_gib: 128,
    nvme_capacity_gb: 4_000,
    nvme_write_mb_per_sec: 3_000,
    bandwidth_mbit_per_sec: 10_000,
};

/// Validator tier (model assumption): 64 cores / 256 GiB / 8 TB
/// NVMe / 25 Gbit/s, the top of that recorded range. The extra
/// cores over [`FULL_PROFILE`] are headroom for the unmeasured
/// costs (consensus, networking, real programs), not a measured
/// requirement.
pub const VALIDATOR_PROFILE: HardwareProfile = HardwareProfile {
    tier: HardwareTier::Validator,
    cores: 64,
    ram_gib: 256,
    nvme_capacity_gb: 8_000,
    nvme_write_mb_per_sec: 6_000,
    bandwidth_mbit_per_sec: 25_000,
};

/// The three tiers, smallest first.
pub const HARDWARE_PROFILES: [HardwareProfile; 3] =
    [SMALL_PROFILE, FULL_PROFILE, VALIDATOR_PROFILE];

/// Explicit workload/scaling assumptions for one hardware
/// assessment. Rates come from [`MeasuredRates`]; everything here
/// is an assumption, because none of it has been measured on
/// validator-class hardware or realistic workload yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareModelInputs {
    /// Signatures per transaction (1 in the recorded signed bench).
    pub signatures_per_tx: u64,
    /// Base transaction bytes before signatures (model assumption;
    /// see [`MODEL_BASE_TX_BYTES`]).
    pub base_tx_bytes: u64,
    /// Encoded signature bytes (see the `*_SIGNATURE_BYTES` constants).
    pub signature_bytes: u64,
    /// Public-key bytes carried per transaction (0 if already known).
    pub public_key_bytes_per_tx: u64,
    /// Copies of each transaction on the wire (1 = receive once;
    /// propagation/egress fanout is extra and unmeasured).
    pub wire_copies: u64,
    /// Bytes retained on NVMe per committed transaction (caller
    /// assumption; not measured). 0 = retain nothing (full pruning).
    pub retained_bytes_per_tx: u64,
    /// CPU scaling efficiency in permille: 1000 = perfect linear
    /// scaling of the measured rates, lower = stated haircut.
    pub scaling_efficiency_permille: u64,
    /// Memory-model assumptions, for the RAM-fit check.
    pub memory: MemoryInputs,
}

impl HardwareModelInputs {
    /// The illustrative assumptions used in `docs/BENCHMARKS.md`
    /// and `docs/BENCHMARKS.md`: 1 Ed25519 signature/tx,
    /// 214 B wire, 1 wire copy, 214 B/tx retained, perfect linear
    /// scaling, and the 100M-account memory example. Named
    /// "illustrative" so no caller mistakes these for measurements;
    /// replace every field with measured values when they exist.
    pub fn illustrative() -> Self {
        Self {
            signatures_per_tx: 1,
            base_tx_bytes: MODEL_BASE_TX_BYTES,
            signature_bytes: ED25519_SIGNATURE_BYTES,
            public_key_bytes_per_tx: 0,
            wire_copies: 1,
            retained_bytes_per_tx: 214,
            scaling_efficiency_permille: 1000,
            memory: MemoryInputs {
                accounts: 100_000_000,
                bytes_per_account: 200,
                index_bytes_per_account: 64,
                overhead_permille: 500,
                in_flight_txs: 100_000,
                bytes_per_in_flight_tx: 2_048,
            },
        }
    }
}

/// Which model ceiling binds the predicted signed TPS. Naming the
/// binder is part of the output: a prediction without it invites
/// buying the wrong hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingConstraint {
    /// Whole signed pipeline CPU (the measured end-to-end rate,
    /// scaled). Includes authorize + execute + commit.
    SignedPipelineCpu,
    /// Pipeline authorize stage CPU (strict verifies in-pipeline).
    AuthorizeCpu,
    /// Isolated strict-verify CPU.
    VerifyCpu,
    /// Link bandwidth at the stated wire size and copy count.
    Bandwidth,
    /// NVMe sustained write at the stated retained bytes/tx.
    NvmeWrite,
}

impl BindingConstraint {
    /// Stable lowercase label for reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignedPipelineCpu => "signed-pipeline-cpu",
            Self::AuthorizeCpu => "authorize-cpu",
            Self::VerifyCpu => "verify-cpu",
            Self::Bandwidth => "bandwidth",
            Self::NvmeWrite => "nvme-write",
        }
    }
}

/// One hardware assessment. `rates`/`profile`/`inputs` echo every
/// input; every other field is a **model** output. Nothing here is
/// a measurement on the named tier.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HardwareAssessment {
    /// Measured inputs used (echoed so a report cannot detach from them).
    pub rates: MeasuredRates,
    /// Stated machine shape assessed.
    pub profile: HardwareProfile,
    /// Workload/scaling assumptions used.
    pub inputs: HardwareModelInputs,
    /// Model ceiling from the authorize stage alone:
    /// `cores * (authorize_per_sec / authorize_workers) * efficiency
    /// / signatures_per_tx`. An upper bound on signed TPS, never a
    /// signed-TPS prediction by itself (see module docs).
    pub authorize_ceiling_tps: f64,
    /// Model ceiling from isolated strict verify:
    /// `cores * strict_verify_per_sec_per_core * efficiency
    /// / signatures_per_tx`.
    pub verify_ceiling_tps: f64,
    /// Model ceiling from the whole signed pipeline:
    /// `cores * (signed_committed_tps / signed_vcpus) * efficiency`.
    /// Assumes the recorded workload mix (1 signature/tx synthetic
    /// transfers); other mixes are unmeasured.
    pub signed_pipeline_ceiling_tps: f64,
    /// Model ceiling from link bandwidth:
    /// `bandwidth_mbit_per_sec * 10^6 / (wire_bytes * 8 * copies)`.
    pub bandwidth_ceiling_tps: f64,
    /// Model ceiling from NVMe sustained write:
    /// `nvme_write_mb_per_sec * 10^6 / retained_bytes_per_tx`.
    /// `None` when nothing is retained (no write ceiling in-model).
    pub nvme_write_ceiling_tps: Option<f64>,
    /// Model predicted signed TPS: the minimum of the ceilings
    /// above. Still a model: perfect-linear CPU scaling at the
    /// stated efficiency, identical synthetic mix, no consensus /
    /// networking / real-program cost beyond the efficiency haircut.
    pub predicted_signed_tps: f64,
    /// `floor(predicted_signed_tps)`, for integer consumers.
    pub predicted_signed_tps_floor: u64,
    /// Which ceiling is the minimum.
    pub binding_constraint: BindingConstraint,
    /// Wire bytes per transaction under the stated format assumptions.
    pub wire_bytes_per_tx: u64,
    /// Bandwidth consumed at the predicted TPS (model).
    pub bandwidth_at_predicted: Bandwidth,
    /// Retained-state growth at the predicted TPS (model).
    pub state_growth_at_predicted: StateGrowth,
    /// Days until the stated NVMe capacity fills at the predicted
    /// TPS if everything retained is kept forever (model). `None`
    /// when nothing is retained. Pruning/compaction policy is the
    /// caller's; this number is why that policy cannot be "keep
    /// everything" at high TPS.
    pub nvme_days_to_fill_at_predicted: Option<f64>,
    /// Stated RAM in bytes (`ram_gib * 2^30`).
    pub ram_bytes: u64,
    /// Memory implied by the stated memory assumptions (model).
    pub memory: MemoryModel,
    /// Whether stated RAM holds the modelled memory. Reported
    /// separately from TPS: state could be smaller, sharded, or
    /// disk-backed (all unproven here), so a RAM shortfall flags a
    /// risk instead of silently capping TPS to zero.
    pub ram_fits_modelled_state: bool,
}

/// Assess one hardware profile against measured rates under stated
/// assumptions. All formulas are labelled model in
/// [`HardwareAssessment`]; the only measured numbers are `rates`.
pub fn assess_hardware(
    profile: &HardwareProfile,
    rates: &MeasuredRates,
    inputs: &HardwareModelInputs,
) -> Result<HardwareAssessment> {
    if profile.cores == 0 {
        return Err(OperatorCostError::ZeroWorkers);
    }
    if rates.signed_committed_tps == 0
        || rates.authorize_per_sec == 0
        || rates.strict_verify_per_sec_per_core == 0
    {
        return Err(OperatorCostError::ZeroRate);
    }
    if rates.signed_vcpus == 0 || rates.authorize_workers == 0 {
        return Err(OperatorCostError::ZeroWorkers);
    }
    if inputs.signatures_per_tx == 0 {
        return Err(OperatorCostError::ZeroSignaturesPerTx);
    }
    if inputs.wire_copies == 0 {
        return Err(OperatorCostError::ZeroWireCopies);
    }
    if !(1..=1000).contains(&inputs.scaling_efficiency_permille) {
        return Err(OperatorCostError::InvalidScalingEfficiencyPermille(
            inputs.scaling_efficiency_permille,
        ));
    }
    let wire = wire_bytes_per_tx(
        inputs.base_tx_bytes,
        inputs.signatures_per_tx,
        inputs.signature_bytes,
        inputs.public_key_bytes_per_tx,
    )?;
    if wire == 0 {
        return Err(OperatorCostError::ZeroRate);
    }
    let efficiency = inputs.scaling_efficiency_permille as f64 / 1000.0;
    let cores = profile.cores as f64;
    let signatures = inputs.signatures_per_tx as f64;
    // Model ceilings (formulas in HardwareAssessment field docs).
    let authorize_ceiling_tps =
        cores * (rates.authorize_per_sec as f64 / rates.authorize_workers as f64) * efficiency
            / signatures;
    let verify_ceiling_tps =
        cores * rates.strict_verify_per_sec_per_core as f64 * efficiency / signatures;
    let signed_pipeline_ceiling_tps =
        cores * (rates.signed_committed_tps as f64 / rates.signed_vcpus as f64) * efficiency;
    let bandwidth_ceiling_tps = profile.bandwidth_mbit_per_sec as f64 * 1_000_000.0
        / (wire as f64 * 8.0 * inputs.wire_copies as f64);
    let nvme_write_ceiling_tps = if inputs.retained_bytes_per_tx == 0 {
        None
    } else {
        Some(
            profile.nvme_write_mb_per_sec as f64 * 1_000_000.0
                / inputs.retained_bytes_per_tx as f64,
        )
    };
    // Predicted signed TPS = minimum ceiling; first minimum wins on
    // ties in pipeline -> authorize -> verify -> bandwidth -> NVMe
    // order, so the named binder is deterministic.
    let mut predicted_signed_tps = signed_pipeline_ceiling_tps;
    let mut binding_constraint = BindingConstraint::SignedPipelineCpu;
    for (ceiling, constraint) in [
        (authorize_ceiling_tps, BindingConstraint::AuthorizeCpu),
        (verify_ceiling_tps, BindingConstraint::VerifyCpu),
        (bandwidth_ceiling_tps, BindingConstraint::Bandwidth),
    ] {
        if ceiling < predicted_signed_tps {
            predicted_signed_tps = ceiling;
            binding_constraint = constraint;
        }
    }
    if let Some(ceiling) = nvme_write_ceiling_tps
        && ceiling < predicted_signed_tps
    {
        predicted_signed_tps = ceiling;
        binding_constraint = BindingConstraint::NvmeWrite;
    }
    let predicted_signed_tps_floor =
        if predicted_signed_tps.is_finite() && predicted_signed_tps > 0.0 {
            // Saturating cast: absurd inputs saturate instead of wrapping.
            predicted_signed_tps.floor() as u64
        } else {
            0
        };
    // Integer consumers need a non-zero TPS; a sub-1-TPS prediction
    // is reported as zero consumption rather than an error, because
    // the f64 prediction above already carries the honest value.
    let (bandwidth_at_predicted, state_growth_at_predicted) = if predicted_signed_tps_floor == 0 {
        (
            Bandwidth {
                bytes_per_sec: 0,
                mb_per_sec: 0.0,
                mbit_per_sec: 0.0,
            },
            StateGrowth {
                bytes_per_sec: 0,
                mb_per_sec: 0.0,
                mib_per_sec: 0.0,
                bytes_per_day: 0,
                tb_per_day: 0.0,
                tib_per_day: 0.0,
            },
        )
    } else {
        (
            bandwidth(predicted_signed_tps_floor, wire, inputs.wire_copies)?,
            state_growth(predicted_signed_tps_floor, inputs.retained_bytes_per_tx)?,
        )
    };
    let nvme_capacity_bytes = checked_mul(
        profile.nvme_capacity_gb,
        1_000_000_000,
        "nvme capacity bytes",
    )?;
    let nvme_days_to_fill_at_predicted = if state_growth_at_predicted.bytes_per_day == 0 {
        None
    } else {
        Some(nvme_capacity_bytes as f64 / state_growth_at_predicted.bytes_per_day as f64)
    };
    let ram_bytes = checked_mul(profile.ram_gib, 1_073_741_824, "ram bytes")?;
    let memory = memory_model(&inputs.memory)?;
    Ok(HardwareAssessment {
        rates: *rates,
        profile: *profile,
        inputs: *inputs,
        authorize_ceiling_tps,
        verify_ceiling_tps,
        signed_pipeline_ceiling_tps,
        bandwidth_ceiling_tps,
        nvme_write_ceiling_tps,
        predicted_signed_tps,
        predicted_signed_tps_floor,
        binding_constraint,
        wire_bytes_per_tx: wire,
        bandwidth_at_predicted,
        state_growth_at_predicted,
        nvme_days_to_fill_at_predicted,
        ram_bytes,
        memory,
        ram_fits_modelled_state: ram_bytes >= memory.total_bytes,
    })
}

/// Monthly cost per unit of predicted signed TPS, in cents:
/// `monthly_cost_cents / predicted_tps`. Model division of a
/// caller-stated price by a model prediction; no price is baked
/// in, because this project has no measured or quoted operator
/// prices. A figure from this function is only as honest as the
/// stated price, hardware class, region, and efficiency behind it.
pub fn cost_per_predicted_tps_cents(monthly_cost_cents: u64, predicted_tps: f64) -> Result<f64> {
    if !predicted_tps.is_finite() || predicted_tps <= 0.0 {
        return Err(OperatorCostError::InvalidPredictedTps);
    }
    Ok(monthly_cost_cents as f64 / predicted_tps)
}

/// Monthly cost per million committed transactions, in cents, if
/// `tps` is sustained for `seconds_per_month`:
/// `monthly_cost_cents * 10^6 / (tps * seconds_per_month)`.
/// Sustained-at-prediction is itself an assumption; at lower real
/// utilization the cost per transaction rises proportionally.
pub fn cost_per_million_txs_cents(
    monthly_cost_cents: u64,
    tps: f64,
    seconds_per_month: u64,
) -> Result<f64> {
    if !tps.is_finite() || tps <= 0.0 || seconds_per_month == 0 {
        return Err(OperatorCostError::InvalidPredictedTps);
    }
    Ok(monthly_cost_cents as f64 * 1_000_000.0 / (tps * seconds_per_month as f64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-9,
            "expected {expected}, got {actual}"
        );
    }

    fn sample_inputs(target_tps: u64) -> OperatorInputs {
        OperatorInputs {
            target_tps,
            signatures_per_tx: 1,
            base_tx_bytes: MODEL_BASE_TX_BYTES,
            signature_bytes: ED25519_SIGNATURE_BYTES,
            public_key_bytes_per_tx: 0,
            wire_copies: 1,
            retained_bytes_per_tx: 214,
            new_accounts_per_tx_milli: 0,
            memory: MemoryInputs {
                accounts: 100_000_000,
                bytes_per_account: 200,
                index_bytes_per_account: 64,
                overhead_permille: 500,
                in_flight_txs: 100_000,
                bytes_per_in_flight_tx: 2_048,
            },
            measured_execute_tps_per_core: None,
        }
    }

    #[test]
    fn measured_constants_match_recorded_inputs() {
        assert_eq!(MEASURED_LOCAL_SYNTHETIC.signed_committed_tps, 12_923);
        assert_eq!(MEASURED_LOCAL_SYNTHETIC.signed_vcpus, 4);
        assert_eq!(MEASURED_LOCAL_SYNTHETIC.authorize_per_sec, 18_076);
        assert_eq!(MEASURED_LOCAL_SYNTHETIC.authorize_workers, 4);
        assert_eq!(
            MEASURED_LOCAL_SYNTHETIC.strict_verify_per_sec_per_core,
            12_816
        );
    }

    #[test]
    fn verify_cores_at_targets() {
        // ceil(tps / 12_816): 10k -> 1, 50k -> 4, 100k -> 8, 1M -> 79.
        for (tps, provisioned) in [(10_000, 1), (50_000, 4), (100_000, 8), (1_000_000, 79)] {
            let est = verify_cores(tps, 1, 12_816).unwrap();
            assert_eq!(est.provisioned_cores, provisioned, "tps {tps}");
        }
        let est = verify_cores(100_000, 1, 12_816).unwrap();
        assert!((est.exact_cores - 7.802_746_566_791_511).abs() < 1e-12);
        // Two signatures per tx double the demand.
        assert_eq!(
            verify_cores(100_000, 2, 12_816).unwrap().provisioned_cores,
            16
        );
        // Exact division does not round up.
        assert_eq!(cores_needed(12_816, 12_816).unwrap().provisioned_cores, 1);
        assert_eq!(cores_needed(12_817, 12_816).unwrap().provisioned_cores, 2);
    }

    #[test]
    fn authorize_and_pipeline_estimators_disagree_and_are_kept_separate() {
        // ceil(tps * 4 / 18_076): 10k -> 3, 50k -> 12, 100k -> 23, 1M -> 222.
        for (tps, provisioned) in [(10_000, 3), (50_000, 12), (100_000, 23), (1_000_000, 222)] {
            assert_eq!(
                authorize_workers_needed(tps, 18_076, 4)
                    .unwrap()
                    .provisioned_cores,
                provisioned,
                "tps {tps}"
            );
        }
        // ceil(tps * 4 / 12_923): 10k -> 4, 50k -> 16, 100k -> 31, 1M -> 310.
        for (tps, provisioned) in [(10_000, 4), (50_000, 16), (100_000, 31), (1_000_000, 310)] {
            assert_eq!(
                signed_pipeline_vcpu_equivalents(tps, 12_923, 4)
                    .unwrap()
                    .provisioned_cores,
                provisioned,
                "tps {tps}"
            );
        }
        // The gap is real in the inputs: authorize per worker is
        // 18_076 / 4 = 4_519/s, far below 12_816/s isolated verify.
        approx(
            cpu_micros_per_tx(4, 18_076).unwrap(),
            221.287_895_552_113_33,
        );
        approx(cpu_micros_per_tx(1, 12_816).unwrap(), 78.027_465_667_915_11);
        approx(cpu_micros_per_tx(4, 12_923).unwrap(), 309.525_651_938_404_4);
    }

    #[test]
    fn utilization_headroom() {
        // 100k at 12_816/core, max 70% busy: ceil(100_000*1000/(12_816*700)) = 12.
        let est = cores_needed_at_utilization(100_000, 12_816, 700).unwrap();
        assert_eq!(est.provisioned_cores, 12);
        // 1000 permille = no headroom = cores_needed.
        assert_eq!(
            cores_needed_at_utilization(100_000, 12_816, 1000)
                .unwrap()
                .provisioned_cores,
            cores_needed(100_000, 12_816).unwrap().provisioned_cores
        );
        assert_eq!(
            cores_needed_at_utilization(100_000, 12_816, 0),
            Err(OperatorCostError::InvalidUtilizationPermille(0))
        );
        assert_eq!(
            cores_needed_at_utilization(100_000, 12_816, 1001),
            Err(OperatorCostError::InvalidUtilizationPermille(1001))
        );
    }

    #[test]
    fn execute_cores_requires_measured_rate() {
        assert_eq!(
            execute_cores(100_000, None),
            Err(OperatorCostError::MissingExecuteRate)
        );
        assert_eq!(
            execute_cores(100_000, Some(50_000))
                .unwrap()
                .provisioned_cores,
            2
        );
        assert_eq!(
            execute_cores(100_000, Some(0)),
            Err(OperatorCostError::ZeroRate)
        );
    }

    #[test]
    fn pq_wire_model_reproduces_recorded_mbit_per_sec() {
        // Base 150 B + one signature, 100k TPS, one copy:
        // Ed25519 214 B -> 171.2, ML-DSA-44 2570 B -> 2056.0,
        // Falcon-512 816 B -> 652.8 Mbit/s (recorded as ~171/2056/653).
        for (sig, wire, mbit) in [
            (ED25519_SIGNATURE_BYTES, 214, 171.2),
            (ML_DSA_44_SIGNATURE_BYTES, 2_570, 2_056.0),
            (FALCON_512_SIGNATURE_BYTES, 816, 652.8),
        ] {
            let bytes = wire_bytes_per_tx(MODEL_BASE_TX_BYTES, 1, sig, 0).unwrap();
            assert_eq!(bytes, wire);
            let bw = bandwidth(100_000, bytes, 1).unwrap();
            assert_eq!(bw.bytes_per_sec, 100_000 * wire);
            approx(bw.mbit_per_sec, mbit);
            approx(bw.mb_per_sec, mbit / 8.0);
        }
        // Copies multiply linearly (egress fanout is caller's input).
        approx(bandwidth(100_000, 214, 4).unwrap().mbit_per_sec, 684.8);
        // Public-key carriage is explicit, not assumed.
        assert_eq!(wire_bytes_per_tx(150, 1, 64, 32).unwrap(), 246);
    }

    #[test]
    fn state_growth_units() {
        // 214 B/tx retained at 100k TPS: 21.4 MB/s, 1.849 TB/day.
        let g = state_growth(100_000, 214).unwrap();
        assert_eq!(g.bytes_per_sec, 21_400_000);
        approx(g.mb_per_sec, 21.4);
        assert_eq!(g.bytes_per_day, 21_400_000 * 86_400);
        assert!((g.tb_per_day - 1.848_96).abs() < 1e-12);
        assert!((g.mib_per_sec - 21_400_000.0 / 1_048_576.0).abs() < 1e-12);
        assert!((g.tib_per_day - g.bytes_per_day as f64 / 1_099_511_627_776.0).abs() < 1e-12);
        // Scenario ladder at 100k TPS.
        for (retained, mb, tb) in [(100, 10.0, 0.864), (500, 50.0, 4.32), (1000, 100.0, 8.64)] {
            let g = state_growth(100_000, retained).unwrap();
            approx(g.mb_per_sec, mb);
            assert!((g.tb_per_day - tb).abs() < 1e-12);
        }
        // Zero retained bytes is a stated policy (full pruning), not an error.
        assert_eq!(state_growth(100_000, 0).unwrap().bytes_per_day, 0);
    }

    #[test]
    fn new_accounts_and_memory_model() {
        // 0.5 new accounts/tx at 100k TPS: 50_000/s * 86_400 = 4.32e9/day.
        assert_eq!(new_accounts_per_day(100_000, 500).unwrap(), 4_320_000_000);
        assert_eq!(new_accounts_per_day(100_000, 0).unwrap(), 0);

        // Illustrative assumptions only: 100M accounts * (200+64) B,
        // +50% overhead, 100k in-flight txs * 2048 B.
        let m = memory_model(&sample_inputs(100_000).memory).unwrap();
        assert_eq!(m.account_state_bytes, 26_400_000_000);
        assert_eq!(m.account_state_with_overhead_bytes, 39_600_000_000);
        assert_eq!(m.in_flight_bytes, 204_800_000);
        assert_eq!(m.total_bytes, 39_804_800_000);
        assert!((m.total_gib - 39_804_800_000.0 / 1_073_741_824.0).abs() < 1e-12);
        // Zero overhead is identity.
        let mut inputs = sample_inputs(100_000).memory;
        inputs.overhead_permille = 0;
        let m = memory_model(&inputs).unwrap();
        assert_eq!(m.account_state_with_overhead_bytes, m.account_state_bytes);
    }

    #[test]
    fn monthly_cost_needs_caller_price() {
        assert_eq!(monthly_unit_cost_cents(31, 10_000).unwrap(), 310_000);
        assert_eq!(monthly_unit_cost_cents(31, 0).unwrap(), 0);
    }

    #[test]
    fn estimate_aggregates_and_echoes_inputs() {
        let report = estimate(&MEASURED_LOCAL_SYNTHETIC, &sample_inputs(100_000)).unwrap();
        assert_eq!(report.verify_cores.provisioned_cores, 8);
        assert_eq!(report.authorize_workers.provisioned_cores, 23);
        assert_eq!(
            report.signed_pipeline_vcpu_equivalents.provisioned_cores,
            31
        );
        assert_eq!(report.execute_cores, None);
        assert_eq!(report.wire_bytes_per_tx, 214);
        approx(report.bandwidth.mbit_per_sec, 171.2);
        assert!((report.state_growth.tb_per_day - 1.848_96).abs() < 1e-12);
        assert_eq!(report.rates, MEASURED_LOCAL_SYNTHETIC);
        assert_eq!(report.inputs.target_tps, 100_000);

        let mut with_execute = sample_inputs(100_000);
        with_execute.measured_execute_tps_per_core = Some(25_000);
        let report = estimate(&MEASURED_LOCAL_SYNTHETIC, &with_execute).unwrap();
        assert_eq!(report.execute_cores.unwrap().provisioned_cores, 4);
    }

    #[test]
    fn zero_and_overflow_are_errors_not_panics() {
        assert_eq!(cores_needed(0, 12_816), Err(OperatorCostError::ZeroTarget));
        assert_eq!(cores_needed(100_000, 0), Err(OperatorCostError::ZeroRate));
        assert_eq!(
            authorize_workers_needed(100_000, 18_076, 0),
            Err(OperatorCostError::ZeroWorkers)
        );
        assert_eq!(bandwidth(0, 214, 1), Err(OperatorCostError::ZeroTarget));
        assert_eq!(state_growth(0, 214), Err(OperatorCostError::ZeroTarget));
        assert_eq!(
            cpu_micros_per_tx(0, 12_923),
            Err(OperatorCostError::ZeroWorkers)
        );
        assert_eq!(cpu_micros_per_tx(4, 0), Err(OperatorCostError::ZeroRate));

        // Checked arithmetic: huge inputs overflow as errors.
        assert!(matches!(
            verify_cores(u64::MAX, 2, 12_816),
            Err(OperatorCostError::Overflow(_))
        ));
        assert!(matches!(
            authorize_workers_needed(u64::MAX, 18_076, 4),
            Err(OperatorCostError::Overflow(_))
        ));
        assert!(matches!(
            cores_needed_at_utilization(u64::MAX, 12_816, 700),
            Err(OperatorCostError::Overflow(_))
        ));
        assert!(matches!(
            wire_bytes_per_tx(u64::MAX, 1, 64, 0),
            Err(OperatorCostError::Overflow(_))
        ));
        assert!(matches!(
            bandwidth(u64::MAX, 214, 1),
            Err(OperatorCostError::Overflow(_))
        ));
        assert!(matches!(
            state_growth(u64::MAX, 214),
            Err(OperatorCostError::Overflow(_))
        ));
        assert!(matches!(
            new_accounts_per_day(u64::MAX, u64::MAX),
            Err(OperatorCostError::Overflow(_))
        ));
        assert!(matches!(
            monthly_unit_cost_cents(u64::MAX, 2),
            Err(OperatorCostError::Overflow(_))
        ));
        let huge_memory = MemoryInputs {
            accounts: u64::MAX,
            bytes_per_account: 200,
            index_bytes_per_account: 64,
            overhead_permille: 500,
            in_flight_txs: 0,
            bytes_per_in_flight_tx: 0,
        };
        assert!(matches!(
            memory_model(&huge_memory),
            Err(OperatorCostError::Overflow(_))
        ));
        // Estimate propagates the first failure.
        assert!(estimate(&MEASURED_LOCAL_SYNTHETIC, &sample_inputs(0)).is_err());
    }

    #[test]
    fn hardware_tiers_are_ordered_stated_assumptions() {
        assert_eq!(SMALL_PROFILE.tier.as_str(), "small");
        assert_eq!(FULL_PROFILE.tier.as_str(), "full");
        assert_eq!(VALIDATOR_PROFILE.tier.as_str(), "validator");
        assert_eq!(
            HARDWARE_PROFILES,
            [SMALL_PROFILE, FULL_PROFILE, VALIDATOR_PROFILE]
        );
        // Every dimension grows with tier; small matches the measured
        // anchor class (4 cores / 8 GiB), validator tops the recorded
        // 32-64 core / 256 GiB / 10-25 Gbit/s range.
        assert_eq!((SMALL_PROFILE.cores, SMALL_PROFILE.ram_gib), (4, 8));
        assert_eq!((FULL_PROFILE.cores, FULL_PROFILE.ram_gib), (32, 128));
        assert_eq!(
            (VALIDATOR_PROFILE.cores, VALIDATOR_PROFILE.ram_gib),
            (64, 256)
        );
        for pair in HARDWARE_PROFILES.windows(2) {
            assert!(pair[0].cores < pair[1].cores);
            assert!(pair[0].ram_gib < pair[1].ram_gib);
            assert!(pair[0].nvme_capacity_gb < pair[1].nvme_capacity_gb);
            assert!(pair[0].nvme_write_mb_per_sec < pair[1].nvme_write_mb_per_sec);
            assert!(pair[0].bandwidth_mbit_per_sec < pair[1].bandwidth_mbit_per_sec);
        }
    }

    #[test]
    fn predicted_signed_tps_is_min_ceiling_not_authorize_ceiling() {
        let inputs = HardwareModelInputs::illustrative();
        // Small tier reproduces the measured anchor by construction:
        // signed ceiling 4 * 12_923/4 = 12_923 binds, below the
        // authorize ceiling 4 * 18_076/4 = 18_076. Quoting authorize
        // as signed TPS would overclaim by 18_076/12_923 ~= 1.40x.
        let small = assess_hardware(&SMALL_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &inputs).unwrap();
        approx(small.signed_pipeline_ceiling_tps, 12_923.0);
        approx(small.authorize_ceiling_tps, 18_076.0);
        approx(small.verify_ceiling_tps, 51_264.0);
        approx(small.predicted_signed_tps, 12_923.0);
        assert_eq!(small.predicted_signed_tps_floor, 12_923);
        assert_eq!(
            small.binding_constraint,
            BindingConstraint::SignedPipelineCpu
        );
        assert_eq!(small.binding_constraint.as_str(), "signed-pipeline-cpu");
        assert!(small.authorize_ceiling_tps / small.predicted_signed_tps > 1.39);
        assert_eq!(small.rates, MEASURED_LOCAL_SYNTHETIC);
        assert_eq!(small.wire_bytes_per_tx, 214);
        // Bandwidth at prediction: 12_923 * 214 B * 8 = 22.124 Mbit/s,
        // far under the stated 100 Mbit/s link (ingress floor only).
        approx(small.bandwidth_at_predicted.mbit_per_sec, 22.124_176);
        assert!(small.bandwidth_ceiling_tps > small.predicted_signed_tps);
        // NVMe: 500 MB/s write ceiling is far away, but capacity at
        // 214 B/tx retained fills in ~4.19 days if nothing is pruned.
        assert!(small.nvme_write_ceiling_tps.unwrap() > 2_000_000.0);
        let days = small.nvme_days_to_fill_at_predicted.unwrap();
        assert!((days - 4.185_131_802_992_012).abs() < 1e-9, "days {days}");
        // Illustrative state (~37.1 GiB) does not fit 8 GiB RAM.
        assert!(!small.ram_fits_modelled_state);
        assert_eq!(small.ram_bytes, 8 * 1_073_741_824);

        // Full (32 cores): model 103_384 signed TPS, just above 100k
        // at perfect scaling; authorize ceiling 144_608.
        let full = assess_hardware(&FULL_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &inputs).unwrap();
        approx(full.predicted_signed_tps, 103_384.0);
        approx(full.authorize_ceiling_tps, 144_608.0);
        assert_eq!(
            full.binding_constraint,
            BindingConstraint::SignedPipelineCpu
        );
        assert!(full.ram_fits_modelled_state);
        // Validator (64 cores): model 206_768 signed TPS.
        let validator =
            assess_hardware(&VALIDATOR_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &inputs).unwrap();
        approx(validator.predicted_signed_tps, 206_768.0);
        approx(validator.authorize_ceiling_tps, 289_216.0);
        approx(validator.verify_ceiling_tps, 820_224.0);
        assert!(validator.ram_fits_modelled_state);
        // Growth at validator prediction: ~3.823 TB/day retained,
        // 8 TB NVMe fills in ~2.09 days without pruning.
        assert!((validator.state_growth_at_predicted.tb_per_day - 3.823_057_612_8).abs() < 1e-9);
        let days = validator.nvme_days_to_fill_at_predicted.unwrap();
        assert!((days - 2.092_565_901_496_006).abs() < 1e-9, "days {days}");
    }

    #[test]
    fn efficiency_haircut_decides_the_100k_attempt() {
        // At 70% scaling efficiency the full tier falls below 100k
        // (72_368.8) while the validator tier stays above (144_737.6).
        let mut inputs = HardwareModelInputs::illustrative();
        inputs.scaling_efficiency_permille = 700;
        let full = assess_hardware(&FULL_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &inputs).unwrap();
        approx(full.predicted_signed_tps, 72_368.8);
        assert!(full.predicted_signed_tps < 100_000.0);
        let validator =
            assess_hardware(&VALIDATOR_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &inputs).unwrap();
        approx(validator.predicted_signed_tps, 144_737.6);
        assert!(validator.predicted_signed_tps > 100_000.0);
        // Inverse view: cores for 100k signed TPS = 31 at perfect
        // scaling, 45 at 70%; authorize workers = 23 / 32. The two
        // estimators still disagree and are not blended.
        assert_eq!(
            scaled_cores_needed(100_000, 12_923, 4, 1000)
                .unwrap()
                .provisioned_cores,
            31
        );
        assert_eq!(
            scaled_cores_needed(100_000, 12_923, 4, 700)
                .unwrap()
                .provisioned_cores,
            45
        );
        assert_eq!(
            scaled_cores_needed(100_000, 18_076, 4, 1000)
                .unwrap()
                .provisioned_cores,
            23
        );
        assert_eq!(
            scaled_cores_needed(100_000, 18_076, 4, 700)
                .unwrap()
                .provisioned_cores,
            32
        );
        // Efficiency 1000 agrees with the unscaled estimators.
        assert_eq!(
            scaled_cores_needed(100_000, 12_923, 4, 1000)
                .unwrap()
                .provisioned_cores,
            signed_pipeline_vcpu_equivalents(100_000, 12_923, 4)
                .unwrap()
                .provisioned_cores
        );
    }

    #[test]
    fn bandwidth_and_nvme_can_bind_instead_of_cpu() {
        // ML-DSA-44 wire (2_570 B) with 100 egress copies on the full
        // tier: bandwidth ceiling 10^10 / (2570*8*100) ~= 4_864 TPS.
        let mut inputs = HardwareModelInputs::illustrative();
        inputs.signature_bytes = ML_DSA_44_SIGNATURE_BYTES;
        inputs.wire_copies = 100;
        let full = assess_hardware(&FULL_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &inputs).unwrap();
        assert_eq!(full.binding_constraint, BindingConstraint::Bandwidth);
        assert_eq!(full.binding_constraint.as_str(), "bandwidth");
        approx(full.predicted_signed_tps, full.bandwidth_ceiling_tps);
        assert!(full.predicted_signed_tps < 5_000.0);

        // Heavy retention (100_000 B/tx) on the small tier:
        // NVMe write ceiling 500*10^6 / 100_000 = 5_000 TPS binds.
        let mut inputs = HardwareModelInputs::illustrative();
        inputs.retained_bytes_per_tx = 100_000;
        let small = assess_hardware(&SMALL_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &inputs).unwrap();
        assert_eq!(small.binding_constraint, BindingConstraint::NvmeWrite);
        approx(small.predicted_signed_tps, 5_000.0);
        // Retaining nothing removes the NVMe ceilings entirely.
        inputs.retained_bytes_per_tx = 0;
        let small = assess_hardware(&SMALL_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &inputs).unwrap();
        assert_eq!(small.nvme_write_ceiling_tps, None);
        assert_eq!(small.nvme_days_to_fill_at_predicted, None);
        approx(small.predicted_signed_tps, 12_923.0);

        // Many signatures per tx pull authorize/verify ceilings down
        // (signed ceiling assumes the recorded 1-sig mix, so the
        // authorize ceiling binds and the gap is visible, not hidden).
        let mut inputs = HardwareModelInputs::illustrative();
        inputs.signatures_per_tx = 4;
        let validator =
            assess_hardware(&VALIDATOR_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &inputs).unwrap();
        approx(validator.authorize_ceiling_tps, 72_304.0);
        assert_eq!(
            validator.binding_constraint,
            BindingConstraint::AuthorizeCpu
        );
        approx(validator.predicted_signed_tps, 72_304.0);
    }

    #[test]
    fn cost_per_tps_needs_caller_price_and_prediction() {
        // Worked example only (assumed price, not a quote): a
        // validator at $1_000/month = 100_000 cents.
        // Per predicted TPS-month: 100_000 / 206_768 ~= 0.4836 cents.
        let per_tps = cost_per_predicted_tps_cents(100_000, 206_768.0).unwrap();
        assert!((per_tps - 0.483_633_831_153_772_7).abs() < 1e-12);
        // Per million txs sustained at prediction for 30 days:
        // ~= 0.1866 cents. Sustained at exactly 100k TPS instead:
        // ~= 0.3858 cents (lower utilization, higher unit cost).
        let per_million =
            cost_per_million_txs_cents(100_000, 206_768.0, SECONDS_PER_30_DAY_MONTH).unwrap();
        assert!((per_million - 0.186_587_126_216_727_18).abs() < 1e-12);
        let per_million_100k =
            cost_per_million_txs_cents(100_000, 100_000.0, SECONDS_PER_30_DAY_MONTH).unwrap();
        assert!((per_million_100k - 0.385_802_469_135_802_46).abs() < 1e-12);
        assert_eq!(SECONDS_PER_30_DAY_MONTH, 2_592_000);
        // Zero price is a stated free machine, not an error; a
        // non-positive/non-finite prediction is refused.
        approx(cost_per_predicted_tps_cents(0, 100_000.0).unwrap(), 0.0);
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(
                cost_per_predicted_tps_cents(100_000, bad),
                Err(OperatorCostError::InvalidPredictedTps)
            );
            assert_eq!(
                cost_per_million_txs_cents(100_000, bad, SECONDS_PER_30_DAY_MONTH),
                Err(OperatorCostError::InvalidPredictedTps)
            );
        }
        assert_eq!(
            cost_per_million_txs_cents(100_000, 100_000.0, 0),
            Err(OperatorCostError::InvalidPredictedTps)
        );
    }

    #[test]
    fn hardware_model_refuses_unmeasured_or_invalid_inputs() {
        let inputs = HardwareModelInputs::illustrative();
        // Superlinear scaling (>1000 permille) is refused, not modelled.
        let mut bad = inputs;
        bad.scaling_efficiency_permille = 1001;
        assert_eq!(
            assess_hardware(&FULL_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &bad),
            Err(OperatorCostError::InvalidScalingEfficiencyPermille(1001))
        );
        assert_eq!(
            scaled_cores_needed(100_000, 12_923, 4, 1001),
            Err(OperatorCostError::InvalidScalingEfficiencyPermille(1001))
        );
        assert_eq!(
            scaled_cores_needed(100_000, 12_923, 4, 0),
            Err(OperatorCostError::InvalidScalingEfficiencyPermille(0))
        );
        let mut bad = inputs;
        bad.signatures_per_tx = 0;
        assert_eq!(
            assess_hardware(&FULL_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &bad),
            Err(OperatorCostError::ZeroSignaturesPerTx)
        );
        let mut bad = inputs;
        bad.wire_copies = 0;
        assert_eq!(
            assess_hardware(&FULL_PROFILE, &MEASURED_LOCAL_SYNTHETIC, &bad),
            Err(OperatorCostError::ZeroWireCopies)
        );
        let mut no_cores = FULL_PROFILE;
        no_cores.cores = 0;
        assert_eq!(
            assess_hardware(&no_cores, &MEASURED_LOCAL_SYNTHETIC, &inputs),
            Err(OperatorCostError::ZeroWorkers)
        );
        // Absurd RAM/NVMe overflow as errors, never wrap or panic.
        let mut huge = VALIDATOR_PROFILE;
        huge.ram_gib = u64::MAX;
        assert!(matches!(
            assess_hardware(&huge, &MEASURED_LOCAL_SYNTHETIC, &inputs),
            Err(OperatorCostError::Overflow(_))
        ));
        let mut huge = VALIDATOR_PROFILE;
        huge.nvme_capacity_gb = u64::MAX;
        assert!(matches!(
            assess_hardware(&huge, &MEASURED_LOCAL_SYNTHETIC, &inputs),
            Err(OperatorCostError::Overflow(_))
        ));
        assert!(matches!(
            scaled_cores_needed(u64::MAX, 12_923, u64::MAX, 1000),
            Err(OperatorCostError::Overflow(_))
        ));
    }
}
