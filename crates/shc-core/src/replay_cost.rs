//! Replay cost breakdown: where does replaying a batch of wire
//! transactions spend its time?
//!
//! [`measure_replay_cost`] answers that for one batch on this machine,
//! split into sanitize, authorize, resolve+access+schedule, and
//! execute+commit. It is a local measurement tool for comparing
//! workloads and spotting which stage dominates; it is not a
//! throughput claim about any cluster, and the workload is whatever
//! the caller hands in (synthetic unless the caller's `label` says
//! otherwise).
//!
//! # Method (read before quoting numbers)
//!
//! The stages are timed in **separate passes over the same input**,
//! in sequence, before the end-to-end run:
//!
//! 1. **Sanitize**: [`sanitize_transaction`] on every wire
//!    transaction. Failures are dropped, mirroring the pipeline
//!    funnel: later stages only see transactions that passed the
//!    earlier ones.
//! 2. **Authorize**: [`authorize_batch`] on clones of the sanitized
//!    transactions (cloning happens outside the timed region), with
//!    the same `workers` the pipeline run uses.
//! 3. **Access + schedule**: for each authorized transaction,
//!    [`resolve_accounts`] against the lookup tables,
//!    [`derive_sanitized_accesses`], building [`TxMetadata`]
//!    (compute units mirror the pipeline's flat per-instruction
//!    accounting), then one [`plan_implicit`] over the batch.
//!    Transactions whose accounts do not resolve are skipped, as the
//!    pipeline would reject them before execution.
//! 4. **Total**: one end-to-end [`Pipeline::process_batch`] over the
//!    original wire bytes, on the supplied state and lookup tables.
//!    This is the only run that mutates state, and its metrics and
//!    state root are what [`ReplayCost`] reports.
//!
//! **Execute+commit is not measured directly.** Converting authorized
//! transactions to executable form is pipeline-internal, so there is
//! no public stage boundary to time. Instead
//! `execute_commit_secs = max(total - sanitize - authorize -
//! access_schedule, 0)` — a **residual estimate**. It absorbs
//! everything the isolated passes did not cover (conversion, outcome
//! bookkeeping, state-root computation) plus measurement noise, and
//! it is biased by the method itself: the isolated passes run first
//! and warm caches, so the end-to-end total can be faster than a
//! cold run and the residual can clamp to zero. Stage shares are
//! therefore indicative — good for "authorization dominates" or
//! "scheduling is negligible", not for additive accounting. When the
//! residual clamps, stage percentages of total sum to more than
//! 100%, which is the visible symptom of that bias.
//!
//! No stage pass mutates the supplied state; only the pipeline run
//! does, exactly as a direct `process_batch` call would.
//!
//! # Measured-model layer (cheaper verified replay?)
//!
//! On top of the measurement sits a pure arithmetic model — no
//! clocks, no I/O, integer nanoseconds and basis points, so tests
//! pin every number exactly:
//!
//! - [`per_tx_breakdown`] turns a [`ReplayCost`] into
//!   sanitize / authorize / schedule / execute / commit nanoseconds
//!   per offered and per committed transaction. Schedule is the
//!   measured resolve+access+schedule bundle (labelled as such, not
//!   pure scheduling). Execute and commit are **unknown
//!   individually** unless the caller supplies an explicit split of
//!   the residual; a supplied split is labelled a model split of a
//!   residual estimate, never a measurement.
//! - [`sampled_replay_model`] prices sampled replay against full
//!   replay. Sampling is cheaper because it verifies less:
//!   coverage below 100% is never full verification, and
//!   [`assess_cheaper_verified_claim`] falsifies any claim that
//!   presents it as such.
//! - [`assess_optimization`] prices cache / precheck ideas against
//!   kill thresholds: a correctness precondition that is not met
//!   kills the idea regardless of modelled saving, an unknown hit
//!   rate is insufficient evidence (not a keep), and a net saving
//!   below [`MIN_OPT_NET_SAVING_BPS_OF_TOTAL`] of total replay cost
//!   is killed as not worth the complexity.
//! - [`compare_to_reference`] compares against a reference client
//!   (Agave / Firedancer). **No reference replay measurement exists
//!   in this repository, so the reference is unknown by default**
//!   and "cheaper than the reference" cannot be claimed from local
//!   numbers alone. A supplied reference is comparable only on the
//!   same workload, same hardware class, and same
//!   committed-set-and-root; anything else is `NotComparable`, and
//!   a margin under [`MIN_CHEAPER_MARGIN_BPS`] is `WithinMargin`,
//!   not cheaper.
//!
//! See `docs/BENCHMARKS.md` for the worked example and the
//! falsification list.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::access::derive_sanitized_accesses;
use crate::auth::authorize_batch;
use crate::hash::to_hex;
use crate::pipeline::Pipeline;
use crate::scheduler::plan_implicit;
use crate::state::State;
use crate::types::{AccountId, TxMetadata};
use crate::wire::{resolve_accounts, sanitize_transaction};

/// Flat compute units per instruction in the metadata built for the
/// access+schedule pass, mirroring the pipeline's own accounting
/// constant so the plan is built from comparable metadata. This is
/// local accounting, not a measurement of Solana compute.
const COMPUTE_UNITS_PER_INSTRUCTION: u64 = 10_000;

/// Cost breakdown of replaying one batch. See the module docs for
/// exactly how each number is produced; in particular
/// `execute_commit_secs` is a residual estimate, never a direct
/// measurement.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplayCost {
    /// Caller-supplied workload label (for example
    /// `"synthetic independent transfers"`). The label is the
    /// caller's honesty obligation: this module cannot know whether
    /// the input was synthetic or captured.
    pub label: String,
    /// Wire transactions offered.
    pub txs: usize,
    /// Worker count handed to authorize and to the pipeline, as
    /// supplied (`0` behaves as 1 downstream).
    pub workers: usize,
    /// Isolated sanitize pass, seconds.
    pub sanitize_secs: f64,
    /// Isolated authorize pass over sanitized clones, seconds.
    pub authorize_secs: f64,
    /// Isolated resolve + access derivation + metadata +
    /// `plan_implicit` pass, seconds.
    pub access_schedule_secs: f64,
    /// Residual estimate: `max(total - sanitize - authorize -
    /// access_schedule, 0)`. Not directly measured.
    pub execute_commit_secs: f64,
    /// End-to-end `Pipeline::process_batch`, seconds.
    pub total_secs: f64,
    /// Transactions committed by the pipeline run.
    pub committed: usize,
    /// Offered transactions that did not commit: sanitize, auth, and
    /// unsupported rejections plus execution failures
    /// (`txs - committed`).
    pub rejected: usize,
    /// Hex state root after the pipeline run.
    pub state_root: String,
}

/// Measure the replay cost breakdown of `wire_txs` against `state`.
///
/// Runs the isolated stage passes first, then one end-to-end pipeline
/// batch (see module docs). `state` and `lookup_tables` are consumed
/// by that pipeline run; the stage passes do not mutate state.
pub fn measure_replay_cost(
    label: &str,
    state: State,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    wire_txs: &[Vec<u8>],
    workers: usize,
) -> ReplayCost {
    // Pass 1: sanitize every offered wire transaction. Failures drop
    // out of later passes, mirroring the pipeline funnel.
    let start = Instant::now();
    let sanitized: Vec<_> = wire_txs
        .iter()
        .filter_map(|wire_tx| sanitize_transaction(wire_tx).ok())
        .collect();
    let sanitize_secs = start.elapsed().as_secs_f64();

    // Pass 2: authorize clones of the sanitized transactions, so the
    // timed region is signature verification only, not cloning.
    let clones = sanitized.clone();
    let start = Instant::now();
    let authorized = authorize_batch(clones, workers);
    let authorize_secs = start.elapsed().as_secs_f64();
    drop(sanitized);

    // Pass 3: resolve accounts, derive accesses, build metadata, and
    // plan. Only authorized transactions that resolve take part, as
    // in the pipeline.
    let start = Instant::now();
    let mut metadata: Vec<TxMetadata> = Vec::new();
    for result in &authorized {
        let Ok(tx) = result else { continue };
        let Ok(resolved) = resolve_accounts(&tx.tx.message, &lookup_tables) else {
            continue;
        };
        let access = derive_sanitized_accesses(&tx.tx, &resolved);
        metadata.push(TxMetadata {
            tx_index: metadata.len(),
            id: tx.tx.tx_id(),
            seq: metadata.len() as u64,
            reads: access.reads,
            writes: access.writes,
            compute_units: COMPUTE_UNITS_PER_INSTRUCTION
                .saturating_mul(tx.tx.message.instructions.len() as u64),
        });
    }
    let plan = plan_implicit(&metadata);
    std::hint::black_box(&plan);
    let access_schedule_secs = start.elapsed().as_secs_f64();
    drop(authorized);
    drop(metadata);

    // End-to-end: the only state-mutating run, and the source of the
    // committed/rejected counts and the state root.
    let mut pipeline = Pipeline::with_lookup_tables(state, lookup_tables);
    let start = Instant::now();
    let report = pipeline.process_batch(wire_txs, workers);
    let total_secs = start.elapsed().as_secs_f64();

    // Residual estimate, clamped at zero: the isolated passes warm
    // caches for the pipeline run, so their sum can exceed the total.
    let execute_commit_secs =
        (total_secs - sanitize_secs - authorize_secs - access_schedule_secs).max(0.0);

    ReplayCost {
        label: label.to_string(),
        txs: wire_txs.len(),
        workers,
        sanitize_secs,
        authorize_secs,
        access_schedule_secs,
        execute_commit_secs,
        total_secs,
        committed: report.metrics.committed,
        rejected: wire_txs.len() - report.metrics.committed,
        state_root: to_hex(&report.state_root),
    }
}

/// One stage line: seconds, share of total, and offered tx/s at that
/// stage's pace. A zero-second stage reports `n/a` rather than an
/// infinite rate.
fn stage_line(name: &str, secs: f64, cost: &ReplayCost) -> String {
    let pct = if cost.total_secs > 0.0 {
        secs / cost.total_secs * 100.0
    } else {
        0.0
    };
    let rate = if secs > 0.0 {
        format!("{:.0} tx/s", cost.txs as f64 / secs)
    } else {
        "n/a tx/s".to_string()
    };
    format!("  {name:<46} {secs:>10.6} s  {pct:>6.2}% of total  {rate}")
}

/// Human-readable breakdown. The execute+commit line is labelled as
/// the residual estimate it is, and the footer restates the method
/// caveat so the numbers cannot be quoted without it.
pub fn replay_cost_human(cost: &ReplayCost) -> String {
    let total_rate = if cost.total_secs > 0.0 {
        format!("{:.0} tx/s", cost.txs as f64 / cost.total_secs)
    } else {
        "n/a tx/s".to_string()
    };
    let mut out = String::new();
    out.push_str(&format!(
        "replay cost [{}] (local measurement; workload as labelled by caller)\n",
        cost.label
    ));
    out.push_str(&format!(
        "  txs={} workers={} committed={} rejected={}\n",
        cost.txs, cost.workers, cost.committed, cost.rejected
    ));
    out.push_str(&stage_line("sanitize", cost.sanitize_secs, cost));
    out.push('\n');
    out.push_str(&stage_line("authorize", cost.authorize_secs, cost));
    out.push('\n');
    out.push_str(&stage_line(
        "resolve+access+schedule",
        cost.access_schedule_secs,
        cost,
    ));
    out.push('\n');
    out.push_str(&stage_line(
        "execute+commit (residual estimate, not measured)",
        cost.execute_commit_secs,
        cost,
    ));
    out.push('\n');
    out.push_str(&format!(
        "  {:<46} {:>10.6} s  {:>6.2}% of total  {}\n",
        "total (pipeline end-to-end)", cost.total_secs, 100.0, total_rate
    ));
    out.push_str(&format!("  state_root={}\n", cost.state_root));
    out.push_str(
        "  note: stage times are separate passes over the same input; \
         execute+commit is the residual max(total - sanitize - authorize \
         - access/schedule, 0), so shares are indicative, not additive \
         accounting, and can sum above 100% when the residual clamps.\n",
    );
    out
}

// ---------------------------------------------------------------------
// Measured-model layer: pure arithmetic over a measured ReplayCost.
// Integer nanoseconds / basis points only, so tests pin exact values.
// ---------------------------------------------------------------------

/// Basis points in 100%.
pub const BPS: u64 = 10_000;
/// Kill threshold: an optimization whose modelled net saving is
/// below this share of total replay cost (2%) is killed as not
/// worth its complexity and correctness surface. Model policy, not
/// a measurement.
pub const MIN_OPT_NET_SAVING_BPS_OF_TOTAL: u64 = 200;
/// A replay is only called cheaper than a comparable reference if
/// it is at least this much cheaper per transaction (5%), so noise
/// and rounding cannot manufacture a win. Model policy.
pub const MIN_CHEAPER_MARGIN_BPS: u64 = 500;

/// Errors from the model layer. Invalid inputs are errors, never
/// silently clamped into a plausible-looking number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayCostModelError {
    /// A seconds field was negative or non-finite.
    InvalidSeconds { field: &'static str },
    /// A basis-points field exceeded 10_000.
    InvalidBps { field: &'static str, value: u64 },
    /// Sample size was zero or larger than the full batch.
    InvalidSample { full_txs: usize, sample_txs: usize },
    /// Sampled cost was below the stated fixed overhead, so the
    /// variable part would be negative.
    SampledBelowFixedOverhead,
    /// A stage cost needed by a wrapper is unknown (for example
    /// execute alone, without a supplied residual split).
    UnknownStageCost { stage: Stage },
}

impl std::fmt::Display for ReplayCostModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSeconds { field } => {
                write!(f, "{field} must be finite and non-negative")
            }
            Self::InvalidBps { field, value } => {
                write!(f, "{field}={value} exceeds {BPS} bps")
            }
            Self::InvalidSample {
                full_txs,
                sample_txs,
            } => write!(f, "sample {sample_txs} of full {full_txs} is invalid"),
            Self::SampledBelowFixedOverhead => {
                write!(f, "sampled cost is below fixed overhead")
            }
            Self::UnknownStageCost { stage } => {
                write!(f, "stage cost unknown: {}", stage.name())
            }
        }
    }
}

impl std::error::Error for ReplayCostModelError {}

fn check_bps(field: &'static str, value: u64) -> Result<(), ReplayCostModelError> {
    if value > BPS {
        Err(ReplayCostModelError::InvalidBps { field, value })
    } else {
        Ok(())
    }
}

fn secs_to_ns(field: &'static str, secs: f64) -> Result<u64, ReplayCostModelError> {
    if !secs.is_finite() || secs < 0.0 {
        return Err(ReplayCostModelError::InvalidSeconds { field });
    }
    // Saturating: an absurd input saturates instead of wrapping.
    Ok((secs * 1_000_000_000.0).round() as u64)
}

/// `floor(a * b / d)` in u128, saturating back to u64. `d` must be
/// non-zero; callers guard that.
fn mul_div_floor(a: u64, b: u64, d: u64) -> u64 {
    let v = (a as u128 * b as u128) / d as u128;
    u64::try_from(v).unwrap_or(u64::MAX)
}

/// Replay stages, in pipeline order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Sanitize,
    Authorize,
    /// Resolve + access derivation + scheduling, measured as one
    /// bundle; not pure scheduling.
    Schedule,
    Execute,
    Commit,
}

impl Stage {
    pub fn name(self) -> &'static str {
        match self {
            Stage::Sanitize => "sanitize",
            Stage::Authorize => "authorize",
            Stage::Schedule => "schedule (resolve+access+schedule bundle)",
            Stage::Execute => "execute",
            Stage::Commit => "commit",
        }
    }
}

/// How a stage number is known. The label travels with the number
/// so it cannot be quoted as more than it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// Timed in its own isolated pass.
    MeasuredIsolatedPass,
    /// Timed, but bundled with resolve + access derivation.
    MeasuredBundledResolveAccessSchedule,
    /// Residual estimate: `max(total - measured stages, 0)`.
    ResidualEstimate,
    /// Caller-supplied split of the residual estimate. A model
    /// assumption, not a measurement.
    ModelSplitOfResidual,
    /// Not measured and no split supplied. Unknown is not zero.
    UnknownNotMeasured,
}

/// One stage of a per-transaction breakdown. `None` means unknown,
/// never zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagePerTx {
    pub stage: Stage,
    pub evidence: Evidence,
    pub total_ns: Option<u64>,
    /// `floor(total_ns / txs)`; `None` if unknown or no txs.
    pub ns_per_offered_tx: Option<u64>,
    /// `floor(total_ns / committed)`; `None` if unknown or none
    /// committed. Rejected transactions still cost sanitize /
    /// authorize time, so this is higher than per-offered whenever
    /// anything was rejected.
    pub ns_per_committed_tx: Option<u64>,
    /// `floor(total_ns * 10_000 / total replay ns)`.
    pub share_of_total_bps: Option<u64>,
}

/// Per-transaction breakdown of one measured batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerTxBreakdown {
    pub txs: usize,
    pub committed: usize,
    pub total_ns: u64,
    /// Sanitize, authorize, schedule, execute, commit — in order.
    pub stages: [StagePerTx; 5],
    /// Execute+commit residual, always known as a combined figure
    /// even when the individual split is unknown.
    pub execute_commit_residual_ns: u64,
    /// True when the isolated passes sum above the end-to-end
    /// total, so the residual clamped to zero. Stage attribution
    /// is then unreliable (shares sum above 100%); the total is
    /// still the measured total.
    pub residual_clamped: bool,
    /// False when the supplied `execute_commit_secs` disagrees
    /// with the residual recomputed from the other fields.
    pub residual_consistent: bool,
}

impl PerTxBreakdown {
    pub fn stage(&self, stage: Stage) -> &StagePerTx {
        &self.stages[stage as usize]
    }
}

/// Turn a measured [`ReplayCost`] into per-transaction stage costs.
///
/// `execute_share_of_residual_bps`: `None` leaves execute and
/// commit individually unknown (combined residual still reported);
/// `Some(bps)` splits the residual with execute taking
/// `floor(residual * bps / 10_000)` and commit the remainder, so
/// the split always sums back to the residual exactly. The split
/// is the caller's assumption and is labelled
/// [`Evidence::ModelSplitOfResidual`].
pub fn per_tx_breakdown(
    cost: &ReplayCost,
    execute_share_of_residual_bps: Option<u64>,
) -> Result<PerTxBreakdown, ReplayCostModelError> {
    if let Some(bps) = execute_share_of_residual_bps {
        check_bps("execute_share_of_residual_bps", bps)?;
    }
    let sanitize_ns = secs_to_ns("sanitize_secs", cost.sanitize_secs)?;
    let authorize_ns = secs_to_ns("authorize_secs", cost.authorize_secs)?;
    let schedule_ns = secs_to_ns("access_schedule_secs", cost.access_schedule_secs)?;
    let supplied_residual_ns = secs_to_ns("execute_commit_secs", cost.execute_commit_secs)?;
    let total_ns = secs_to_ns("total_secs", cost.total_secs)?;

    let measured_sum = sanitize_ns
        .saturating_add(authorize_ns)
        .saturating_add(schedule_ns);
    let residual_clamped = measured_sum > total_ns;
    let residual_ns = total_ns.saturating_sub(measured_sum);
    let residual_consistent = supplied_residual_ns == residual_ns;

    let (execute_ns, commit_ns, split_evidence) = match execute_share_of_residual_bps {
        Some(bps) => {
            let execute = mul_div_floor(residual_ns, bps, BPS);
            (
                Some(execute),
                Some(residual_ns - execute),
                Evidence::ModelSplitOfResidual,
            )
        }
        None => (None, None, Evidence::UnknownNotMeasured),
    };

    let raw: [(Stage, Evidence, Option<u64>); 5] = [
        (
            Stage::Sanitize,
            Evidence::MeasuredIsolatedPass,
            Some(sanitize_ns),
        ),
        (
            Stage::Authorize,
            Evidence::MeasuredIsolatedPass,
            Some(authorize_ns),
        ),
        (
            Stage::Schedule,
            Evidence::MeasuredBundledResolveAccessSchedule,
            Some(schedule_ns),
        ),
        (Stage::Execute, split_evidence, execute_ns),
        (Stage::Commit, split_evidence, commit_ns),
    ];
    let stages = raw.map(|(stage, evidence, total)| StagePerTx {
        stage,
        evidence,
        total_ns: total,
        ns_per_offered_tx: match (total, cost.txs) {
            (Some(ns), txs) if txs > 0 => Some(ns / txs as u64),
            _ => None,
        },
        ns_per_committed_tx: match (total, cost.committed) {
            (Some(ns), committed) if committed > 0 => Some(ns / committed as u64),
            _ => None,
        },
        share_of_total_bps: match total {
            Some(ns) if total_ns > 0 => Some(mul_div_floor(ns, BPS, total_ns)),
            _ => None,
        },
    });

    Ok(PerTxBreakdown {
        txs: cost.txs,
        committed: cost.committed,
        total_ns,
        stages,
        execute_commit_residual_ns: residual_ns,
        residual_clamped,
        residual_consistent,
    })
}

/// Human-readable per-transaction breakdown. Unknown stages print
/// as `unknown`, and the execute+commit residual line is always
/// shown so the combined figure cannot be lost.
pub fn per_tx_breakdown_human(breakdown: &PerTxBreakdown) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "replay per-tx breakdown (txs={} committed={} total={} ns)\n",
        breakdown.txs, breakdown.committed, breakdown.total_ns
    ));
    for stage in &breakdown.stages {
        let per_tx = stage
            .ns_per_offered_tx
            .map(|ns| format!("{ns} ns/offered-tx"))
            .unwrap_or_else(|| "unknown ns/offered-tx".to_string());
        let share = stage
            .share_of_total_bps
            .map(|bps| format!("{bps} bps of total"))
            .unwrap_or_else(|| "unknown share".to_string());
        out.push_str(&format!(
            "  {:<46} {:>22}  {:>16}  [{:?}]\n",
            stage.stage.name(),
            per_tx,
            share,
            stage.evidence
        ));
    }
    out.push_str(&format!(
        "  execute+commit residual (combined, estimate): {} ns{}\n",
        breakdown.execute_commit_residual_ns,
        if breakdown.residual_clamped {
            " (clamped: isolated passes exceeded total; stage shares unreliable)"
        } else {
            ""
        }
    ));
    out
}

// ---------------------------------------------------------------------
// Sampled replay vs full replay.
// ---------------------------------------------------------------------

/// Model price of replaying a sample instead of the full batch.
/// Cheaper because it verifies less; see `verifies_all`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampledReplayModel {
    pub full_txs: usize,
    pub sample_txs: usize,
    /// `floor(sample * 10_000 / full)`.
    pub coverage_bps: u64,
    pub fixed_overhead_ns: u64,
    pub variable_ns_per_tx: u64,
    /// `fixed + sample * variable`.
    pub sampled_cost_ns: u64,
    /// `fixed + full * variable`.
    pub full_cost_ns: u64,
    pub saving_ns: u64,
    /// `floor(saving * 10_000 / full_cost)`; 0 if full cost is 0.
    pub saving_bps_of_full: u64,
    /// `floor(full_cost * 1000 / sampled_cost)` (8500 = 8.5x);
    /// `None` when sampled cost is 0.
    pub speedup_milli: Option<u64>,
    /// True only at 100% coverage. Sampled replay below that is
    /// partial verification, however large the saving.
    pub verifies_all: bool,
}

/// Price sampled vs full replay under a fixed + per-tx variable
/// cost model. Both inputs are caller assumptions unless taken
/// from a measured breakdown; this function only does arithmetic.
pub fn sampled_replay_model(
    full_txs: usize,
    sample_txs: usize,
    fixed_overhead_ns: u64,
    variable_ns_per_tx: u64,
) -> Result<SampledReplayModel, ReplayCostModelError> {
    if full_txs == 0 || sample_txs == 0 || sample_txs > full_txs {
        return Err(ReplayCostModelError::InvalidSample {
            full_txs,
            sample_txs,
        });
    }
    let sampled_cost_ns =
        fixed_overhead_ns.saturating_add((sample_txs as u64).saturating_mul(variable_ns_per_tx));
    let full_cost_ns =
        fixed_overhead_ns.saturating_add((full_txs as u64).saturating_mul(variable_ns_per_tx));
    let saving_ns = full_cost_ns - sampled_cost_ns;
    Ok(SampledReplayModel {
        full_txs,
        sample_txs,
        coverage_bps: mul_div_floor(sample_txs as u64, BPS, full_txs as u64),
        fixed_overhead_ns,
        variable_ns_per_tx,
        sampled_cost_ns,
        full_cost_ns,
        saving_ns,
        saving_bps_of_full: if full_cost_ns > 0 {
            mul_div_floor(saving_ns, BPS, full_cost_ns)
        } else {
            0
        },
        speedup_milli: if sampled_cost_ns > 0 {
            Some(mul_div_floor(full_cost_ns, 1_000, sampled_cost_ns))
        } else {
            None
        },
        verifies_all: sample_txs == full_txs,
    })
}

/// Deterministic evenly-spaced sample indices:
/// `floor(i * full / sample)` for `i in 0..sample`. Distinct and
/// increasing whenever `sample <= full`. Even spacing spreads the
/// sample across the batch; it is not random and an adversary who
/// knows the stride can place faults between sampled positions —
/// that limitation is part of the model, not a detail.
pub fn sample_indices(
    full_txs: usize,
    sample_txs: usize,
) -> Result<Vec<usize>, ReplayCostModelError> {
    if full_txs == 0 || sample_txs == 0 || sample_txs > full_txs {
        return Err(ReplayCostModelError::InvalidSample {
            full_txs,
            sample_txs,
        });
    }
    Ok((0..sample_txs)
        .map(|i| (i as u128 * full_txs as u128 / sample_txs as u128) as usize)
        .collect())
}

/// Approximate probability (bps, rounded) that a sample at
/// `coverage_bps` misses **all** of `faulty_txs` faulty
/// transactions: `(1 - coverage)^faulty`. This is the independent-
/// sampling approximation, not the exact hypergeometric value,
/// and it assumes faults are placed without knowledge of the
/// sample. Zero faulty transactions or full coverage give 0.
pub fn missed_fault_probability_bps(coverage_bps: u64, faulty_txs: u64) -> u64 {
    if faulty_txs == 0 || coverage_bps >= BPS {
        return 0;
    }
    let miss_one = 1.0 - coverage_bps as f64 / BPS as f64;
    (miss_one.powi(faulty_txs.min(i32::MAX as u64) as i32) * BPS as f64).round() as u64
}

/// Rule-of-three upper bound (bps) on the faulty fraction after
/// seeing zero faults in `sample_txs` sampled transactions:
/// roughly `3 / sample` at ~95% confidence. A statistical model
/// bound, not a guarantee; `None` for an empty sample, capped at
/// 10_000 bps.
pub fn zero_fault_upper_bound_bps(sample_txs: usize) -> Option<u64> {
    if sample_txs == 0 {
        return None;
    }
    Some((3 * BPS / sample_txs as u64).min(BPS))
}

/// Full-replay cost estimated from a measured sampled cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullEstimateFromSample {
    /// `fixed + (sampled - fixed) * full / sample` (floored).
    pub point_ns: u64,
    /// Interval bounds, present only when the caller supplies a
    /// per-transaction cost coefficient of variation. Without a
    /// measured variance the interval is unknown (`None`), not
    /// zero-width.
    pub low_ns: Option<u64>,
    pub high_ns: Option<u64>,
}

/// Extrapolate a sampled measurement to full replay.
/// `per_tx_cv_bps` is the coefficient of variation of per-tx cost
/// (5000 = 50%); the interval is point ± `1.96 * cv / sqrt(sample)`
/// relative, a normal approximation labelled as such.
pub fn estimate_full_from_sample(
    sampled_cost_ns: u64,
    fixed_overhead_ns: u64,
    full_txs: usize,
    sample_txs: usize,
    per_tx_cv_bps: Option<u64>,
) -> Result<FullEstimateFromSample, ReplayCostModelError> {
    if full_txs == 0 || sample_txs == 0 || sample_txs > full_txs {
        return Err(ReplayCostModelError::InvalidSample {
            full_txs,
            sample_txs,
        });
    }
    if sampled_cost_ns < fixed_overhead_ns {
        return Err(ReplayCostModelError::SampledBelowFixedOverhead);
    }
    let variable_sampled = sampled_cost_ns - fixed_overhead_ns;
    let point_ns = fixed_overhead_ns.saturating_add(mul_div_floor(
        variable_sampled,
        full_txs as u64,
        sample_txs as u64,
    ));
    let (low_ns, high_ns) = match per_tx_cv_bps {
        Some(cv_bps) => {
            let rel = 1.96 * (cv_bps as f64 / BPS as f64) / (sample_txs as f64).sqrt();
            // Rounded to the nearest ns: floor/ceil here would let
            // f64 representation error widen the interval by 1 ns.
            let low = (point_ns as f64 * (1.0 - rel)).round().max(0.0) as u64;
            let high = (point_ns as f64 * (1.0 + rel)).round() as u64;
            (Some(low), Some(high))
        }
        None => (None, None),
    };
    Ok(FullEstimateFromSample {
        point_ns,
        low_ns,
        high_ns,
    })
}

// ---------------------------------------------------------------------
// Cache / precheck optimization model with kill thresholds.
// ---------------------------------------------------------------------

/// Optimization families priced by [`assess_optimization`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptimizationKind {
    /// Cache signature-authorization results. Precondition: the
    /// key binds the exact signature and message (and every other
    /// input authorization depends on); a key that omits an input
    /// can authorize a transaction that was never verified.
    AuthResultCache,
    /// Cache account state for execution. Precondition: entries
    /// are version-checked against current state; a stale entry
    /// executes against the wrong balances/data.
    AccountStateCache,
    /// Cache schedule plans. Precondition: the key binds the full
    /// access set and compute budget; a plan reused for different
    /// accesses can order conflicting transactions together.
    SchedulePlanCache,
    /// Cheap check before authorize that rejects doomed
    /// transactions early. Precondition: proven to never reject a
    /// transaction the full pipeline would commit (no false
    /// rejects); otherwise it changes semantics, not just cost.
    EarlyPrecheck,
}

/// Caller-supplied model inputs for one optimization. Hit rates
/// and savings are assumptions until measured; `hit_bps: None`
/// means unknown and can never produce a keep verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptimizationModel {
    pub kind: OptimizationKind,
    pub txs: usize,
    pub total_replay_ns: u64,
    /// Share of offered transactions the optimization applies to.
    pub eligible_bps: u64,
    /// Share of eligible transactions that hit / are caught.
    /// `None` = unknown, not zero and not optimistic.
    pub hit_bps: Option<u64>,
    pub saving_ns_per_hit: u64,
    pub overhead_ns_per_offered_tx: u64,
    pub fixed_cost_ns: u64,
    /// The correctness precondition for `kind` (see its docs).
    /// False kills the optimization regardless of modelled saving.
    pub correctness_precondition_met: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptimizationVerdict {
    /// Modelled net saving clears every threshold. Still a model:
    /// it earns a measurement, not a claim.
    Keep,
    /// Killed by a threshold or an unmet precondition.
    Kill,
    /// A needed input is unknown; neither keep nor kill is honest.
    InsufficientEvidence,
}

/// Priced optimization. `None` money fields mean the hit rate is
/// unknown, so gross/net cannot be computed — not zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptimizationAssessment {
    pub kind: OptimizationKind,
    pub gross_saving_ns: Option<u64>,
    pub cost_ns: u64,
    pub net_saving_ns: Option<i128>,
    pub net_saving_bps_of_total: Option<i128>,
    /// Hit rate (bps, ceiling) at which net saving reaches zero.
    /// Above 10_000 means breakeven is impossible. `None` when no
    /// hit can save anything (zero eligible / zero saving).
    pub breakeven_hit_bps: Option<u64>,
    pub verdict: OptimizationVerdict,
    pub reasons: Vec<&'static str>,
}

/// Price one optimization and apply the kill thresholds, in order:
/// unmet correctness precondition → kill; unknown hit rate →
/// insufficient evidence; impossible breakeven or non-positive net
/// → kill; net below [`MIN_OPT_NET_SAVING_BPS_OF_TOTAL`] of total
/// → kill; otherwise keep (for measurement).
pub fn assess_optimization(
    model: &OptimizationModel,
) -> Result<OptimizationAssessment, ReplayCostModelError> {
    check_bps("eligible_bps", model.eligible_bps)?;
    if let Some(hit) = model.hit_bps {
        check_bps("hit_bps", hit)?;
    }
    let cost_ns = (model.txs as u64)
        .saturating_mul(model.overhead_ns_per_offered_tx)
        .saturating_add(model.fixed_cost_ns);

    // Gross at 100% hit, for breakeven: txs * eligible * saving.
    let gross_at_full_hit = (model.txs as u128)
        .saturating_mul(model.eligible_bps as u128)
        .saturating_mul(model.saving_ns_per_hit as u128)
        / BPS as u128;
    let breakeven_hit_bps = if gross_at_full_hit == 0 {
        None
    } else {
        // ceil(cost * BPS / gross_at_full_hit)
        let num = cost_ns as u128 * BPS as u128;
        let v = num.div_ceil(gross_at_full_hit);
        Some(u64::try_from(v).unwrap_or(u64::MAX))
    };

    let (gross_saving_ns, net_saving_ns, net_saving_bps_of_total) = match model.hit_bps {
        Some(hit) => {
            let hits = (model.txs as u128 * model.eligible_bps as u128 * hit as u128)
                / (BPS as u128 * BPS as u128);
            let gross = u64::try_from(hits * model.saving_ns_per_hit as u128).unwrap_or(u64::MAX);
            let net = gross as i128 - cost_ns as i128;
            let net_bps = if model.total_replay_ns > 0 {
                Some(net * BPS as i128 / model.total_replay_ns as i128)
            } else {
                None
            };
            (Some(gross), Some(net), net_bps)
        }
        None => (None, None, None),
    };

    let mut reasons = Vec::new();
    let verdict = if !model.correctness_precondition_met {
        reasons.push("correctness precondition not met: killed regardless of saving");
        OptimizationVerdict::Kill
    } else if model.hit_bps.is_none() {
        reasons.push("hit rate unknown: measure it before any keep decision");
        OptimizationVerdict::InsufficientEvidence
    } else if breakeven_hit_bps.is_none() {
        reasons.push("no hit can save anything (zero eligible or zero saving per hit)");
        OptimizationVerdict::Kill
    } else if breakeven_hit_bps.unwrap_or(u64::MAX) > BPS {
        reasons.push("breakeven hit rate above 100%: impossible");
        OptimizationVerdict::Kill
    } else if net_saving_ns.unwrap_or(0) <= 0 {
        reasons.push("modelled net saving is not positive at the stated hit rate");
        OptimizationVerdict::Kill
    } else if model.total_replay_ns == 0 {
        reasons.push("total replay cost is zero/unknown: saving share cannot be judged");
        OptimizationVerdict::InsufficientEvidence
    } else if net_saving_bps_of_total.unwrap_or(0) < MIN_OPT_NET_SAVING_BPS_OF_TOTAL as i128 {
        reasons.push("net saving below kill threshold share of total replay cost");
        OptimizationVerdict::Kill
    } else {
        reasons.push("modelled net saving clears thresholds: earns a measurement, not a claim");
        OptimizationVerdict::Keep
    };

    Ok(OptimizationAssessment {
        kind: model.kind,
        gross_saving_ns,
        cost_ns,
        net_saving_ns,
        net_saving_bps_of_total,
        breakeven_hit_bps,
        verdict,
        reasons,
    })
}

/// Auth-result cache priced from a measured breakdown: a hit saves
/// the authorize cost per offered transaction, every offered
/// transaction pays the lookup. `exact_key` is the correctness
/// precondition (key binds exact signature + message + all other
/// authorization inputs).
pub fn auth_cache_optimization(
    breakdown: &PerTxBreakdown,
    hit_bps: Option<u64>,
    lookup_ns_per_offered_tx: u64,
    fixed_cost_ns: u64,
    exact_key: bool,
) -> Result<OptimizationModel, ReplayCostModelError> {
    let saving = breakdown.stage(Stage::Authorize).ns_per_offered_tx.ok_or(
        ReplayCostModelError::UnknownStageCost {
            stage: Stage::Authorize,
        },
    )?;
    Ok(OptimizationModel {
        kind: OptimizationKind::AuthResultCache,
        txs: breakdown.txs,
        total_replay_ns: breakdown.total_ns,
        eligible_bps: BPS,
        hit_bps,
        saving_ns_per_hit: saving,
        overhead_ns_per_offered_tx: lookup_ns_per_offered_tx,
        fixed_cost_ns,
        correctness_precondition_met: exact_key,
    })
}

/// Early precheck priced from a measured breakdown: a caught
/// doomed transaction (after sanitize, before authorize) avoids
/// authorize + schedule + execute/commit residual per offered
/// transaction; every offered transaction pays the precheck.
/// `caught_doomed_bps` is the share of offered transactions caught,
/// `proven_no_false_rejects` is the correctness precondition.
pub fn early_precheck_optimization(
    breakdown: &PerTxBreakdown,
    caught_doomed_bps: Option<u64>,
    precheck_ns_per_offered_tx: u64,
    fixed_cost_ns: u64,
    proven_no_false_rejects: bool,
) -> Result<OptimizationModel, ReplayCostModelError> {
    let authorize = breakdown.stage(Stage::Authorize).ns_per_offered_tx.ok_or(
        ReplayCostModelError::UnknownStageCost {
            stage: Stage::Authorize,
        },
    )?;
    let schedule = breakdown.stage(Stage::Schedule).ns_per_offered_tx.ok_or(
        ReplayCostModelError::UnknownStageCost {
            stage: Stage::Schedule,
        },
    )?;
    let residual_per_tx = if breakdown.txs > 0 {
        breakdown.execute_commit_residual_ns / breakdown.txs as u64
    } else {
        return Err(ReplayCostModelError::UnknownStageCost {
            stage: Stage::Execute,
        });
    };
    Ok(OptimizationModel {
        kind: OptimizationKind::EarlyPrecheck,
        txs: breakdown.txs,
        total_replay_ns: breakdown.total_ns,
        eligible_bps: BPS,
        hit_bps: caught_doomed_bps,
        saving_ns_per_hit: authorize
            .saturating_add(schedule)
            .saturating_add(residual_per_tx),
        overhead_ns_per_offered_tx: precheck_ns_per_offered_tx,
        fixed_cost_ns,
        correctness_precondition_met: proven_no_false_rejects,
    })
}

// ---------------------------------------------------------------------
// Reference comparison and falsification. The reference is unknown
// unless a comparable measurement is supplied.
// ---------------------------------------------------------------------

/// A reference-client replay measurement (for example Agave or
/// Firedancer), supplied by the caller. This repository contains
/// no such measurement; constructing one from local synthetic
/// numbers would be fabrication, so comparability flags must be
/// set from an actual matched run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceReplay {
    pub label: String,
    pub total_ns: u64,
    pub txs: usize,
    pub committed: usize,
    pub same_workload: bool,
    pub same_hardware_class: bool,
    /// Same committed set and same resulting state root. Without
    /// this, the two runs did different work.
    pub same_committed_and_root: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceVerdict {
    /// No reference supplied. The reference cost is unknown.
    UnknownNoReference,
    /// A reference was supplied but is not comparable.
    NotComparable,
    /// At least [`MIN_CHEAPER_MARGIN_BPS`] cheaper per tx than a
    /// comparable reference.
    Cheaper,
    /// Cheaper by less than the margin: not proven cheaper.
    WithinMargin,
    /// Equal or more expensive per tx than the reference.
    NotCheaper,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceAssessment {
    pub verdict: ReferenceVerdict,
    pub ours_ns_per_offered_tx: Option<u64>,
    pub reference_ns_per_offered_tx: Option<u64>,
    /// Ours / reference per transaction, in bps (8333 = 0.8333x).
    /// `None` unless comparable.
    pub ratio_bps: Option<u64>,
    pub reasons: Vec<&'static str>,
}

/// Compare our measured replay total against a reference. `None`
/// reference is the honest default today: unknown, not zero and
/// not "assumed slower".
pub fn compare_to_reference(
    ours_total_ns: u64,
    ours_txs: usize,
    reference: Option<&ReferenceReplay>,
) -> ReferenceAssessment {
    let ours_per_tx = if ours_txs > 0 {
        Some(ours_total_ns / ours_txs as u64)
    } else {
        None
    };
    let Some(reference) = reference else {
        return ReferenceAssessment {
            verdict: ReferenceVerdict::UnknownNoReference,
            ours_ns_per_offered_tx: ours_per_tx,
            reference_ns_per_offered_tx: None,
            ratio_bps: None,
            reasons: vec![
                "reference replay cost unknown: no comparable reference measurement supplied",
            ],
        };
    };
    let reference_per_tx = if reference.txs > 0 {
        Some(reference.total_ns / reference.txs as u64)
    } else {
        None
    };
    let mut reasons = Vec::new();
    if !reference.same_workload {
        reasons.push("reference workload differs: not comparable");
    }
    if !reference.same_hardware_class {
        reasons.push("reference hardware class differs: not comparable");
    }
    if !reference.same_committed_and_root {
        reasons.push("committed set / state root not shown identical: different work");
    }
    if ours_txs == 0 || reference.txs == 0 || reference.total_ns == 0 {
        reasons.push("empty batch or zero reference total: not comparable");
    }
    if !reasons.is_empty() {
        return ReferenceAssessment {
            verdict: ReferenceVerdict::NotComparable,
            ours_ns_per_offered_tx: ours_per_tx,
            reference_ns_per_offered_tx: reference_per_tx,
            ratio_bps: None,
            reasons,
        };
    }
    // Cross-multiplied to avoid per-tx flooring distortion:
    // ratio = (ours_total / ours_txs) / (ref_total / ref_txs).
    let ratio_bps = {
        let num = ours_total_ns as u128 * reference.txs as u128 * BPS as u128;
        let den = reference.total_ns as u128 * ours_txs as u128;
        u64::try_from(num / den).unwrap_or(u64::MAX)
    };
    let verdict = if ratio_bps <= BPS - MIN_CHEAPER_MARGIN_BPS {
        reasons.push("cheaper than comparable reference by at least the margin");
        ReferenceVerdict::Cheaper
    } else if ratio_bps < BPS {
        reasons.push("cheaper by less than the margin: within noise, not proven cheaper");
        ReferenceVerdict::WithinMargin
    } else {
        reasons.push("equal or more expensive than comparable reference");
        ReferenceVerdict::NotCheaper
    };
    ReferenceAssessment {
        verdict,
        ours_ns_per_offered_tx: ours_per_tx,
        reference_ns_per_offered_tx: reference_per_tx,
        ratio_bps: Some(ratio_bps),
        reasons,
    }
}

/// Inputs to the "cheaper verified replay" claim check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheaperClaimInputs {
    /// Coverage of the replay behind the claim; `None` means the
    /// full batch was replayed.
    pub sampled_coverage_bps: Option<u64>,
    /// The claim presents the replay as full verification.
    pub claimed_full_verification: bool,
    /// State root matched the expected/reference root; `None` =
    /// not checked.
    pub root_matches: Option<bool>,
    pub reference_verdict: ReferenceVerdict,
    /// The claimed saving depends on an optimization that
    /// [`assess_optimization`] killed.
    pub relies_on_killed_optimization: bool,
    /// Stage attribution behind the claim came from a clamped
    /// residual (isolated passes exceeded the total).
    pub residual_clamped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimVerdict {
    Supported,
    Falsified,
    /// Not falsified, but a needed fact is unknown. Unknown is
    /// not support.
    Unknown,
}

/// Falsification check for "cheaper verified replay". Falsified
/// beats unknown beats supported: any falsifying fact decides,
/// otherwise any unknown fact blocks support.
pub fn assess_cheaper_verified_claim(
    inputs: &CheaperClaimInputs,
) -> (ClaimVerdict, Vec<&'static str>) {
    let mut falsified = Vec::new();
    let mut unknown = Vec::new();

    if inputs.claimed_full_verification && inputs.sampled_coverage_bps.is_some_and(|bps| bps < BPS)
    {
        falsified.push("sampled replay below 100% coverage presented as full verification");
    }
    if inputs.root_matches == Some(false) {
        falsified.push("state root mismatch: replay did not reproduce the expected state");
    }
    if inputs.reference_verdict == ReferenceVerdict::NotCheaper {
        falsified.push("comparable reference is equal or cheaper");
    }
    if inputs.relies_on_killed_optimization {
        falsified.push("claimed saving relies on a killed optimization");
    }

    if inputs.sampled_coverage_bps.is_some_and(|bps| bps < BPS) && !inputs.claimed_full_verification
    {
        unknown.push("partial coverage: cheaper claim covers the sampled subset only");
    }
    if inputs.root_matches.is_none() {
        unknown.push("state root not checked: verification outcome unknown");
    }
    match inputs.reference_verdict {
        ReferenceVerdict::UnknownNoReference => {
            unknown.push("reference replay cost unknown: cheaper-than-reference unproven")
        }
        ReferenceVerdict::NotComparable => {
            unknown.push("reference not comparable: cheaper-than-reference unproven")
        }
        ReferenceVerdict::WithinMargin => {
            unknown.push("within margin of reference: cheaper not proven")
        }
        ReferenceVerdict::Cheaper | ReferenceVerdict::NotCheaper => {}
    }
    if inputs.residual_clamped {
        unknown.push("residual clamped: stage-level attribution unreliable");
    }

    if !falsified.is_empty() {
        (ClaimVerdict::Falsified, falsified)
    } else if !unknown.is_empty() {
        (ClaimVerdict::Unknown, unknown)
    } else {
        (
            ClaimVerdict::Supported,
            vec!["full coverage, root matched, cheaper than comparable reference by margin"],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::sign_message;
    use crate::state::AccountState;
    use crate::types::account_id;
    use crate::wire::{
        CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
        encode_transaction, system_transfer_data,
    };

    /// `n` independent signed system transfers, each from its own
    /// funded payer to a fresh destination, plus the funded state.
    /// Distinct payer and blockhash per transaction, so no duplicate
    /// ids and no account conflicts.
    fn independent_transfers(n: u8) -> (State, Vec<Vec<u8>>) {
        let mut state = State::new();
        let mut wire_txs = Vec::new();
        for i in 0..n {
            let secret = [i + 1; 32];
            let payer = sign_message(&secret, b"").1;
            let destination = account_id(1_000 + i as u64);
            state.insert(
                payer,
                AccountState {
                    lamports: 1_000_000,
                    owner: SYSTEM_PROGRAM_ID,
                    data: Vec::new(),
                    nonce: 0,
                    version: 0,
                },
            );
            let header = MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            };
            let instructions = [CompiledInstruction {
                program_id_index: 2,
                account_indices: vec![0, 1],
                data: system_transfer_data(1_000),
            }];
            let message = encode_legacy_message(
                &header,
                &[payer, destination, SYSTEM_PROGRAM_ID],
                &[i + 1; 32],
                &instructions,
            );
            let signature = sign_message(&secret, &message).0;
            wire_txs.push(encode_transaction(&[signature], &message));
        }
        (state, wire_txs)
    }

    #[test]
    fn stages_nonnegative_and_all_commit() {
        let (state, wire_txs) = independent_transfers(8);
        let cost = measure_replay_cost(
            "synthetic independent transfers (test)",
            state,
            BTreeMap::new(),
            &wire_txs,
            2,
        );
        assert_eq!(cost.label, "synthetic independent transfers (test)");
        assert_eq!(cost.txs, 8);
        assert_eq!(cost.workers, 2);
        assert_eq!(cost.committed, 8);
        assert_eq!(cost.rejected, 0);
        for secs in [
            cost.sanitize_secs,
            cost.authorize_secs,
            cost.access_schedule_secs,
            cost.execute_commit_secs,
            cost.total_secs,
        ] {
            assert!(secs >= 0.0 && secs.is_finite(), "stage secs {secs}");
        }
        // Residual definition, including the clamp.
        let expected = (cost.total_secs
            - cost.sanitize_secs
            - cost.authorize_secs
            - cost.access_schedule_secs)
            .max(0.0);
        assert_eq!(cost.execute_commit_secs, expected);
        assert_eq!(cost.state_root.len(), 64);
    }

    #[test]
    fn root_and_counts_match_direct_pipeline() {
        let (state, wire_txs) = independent_transfers(6);
        let mut direct = Pipeline::with_lookup_tables(state.clone(), BTreeMap::new());
        let report = direct.process_batch(&wire_txs, 2);

        let cost = measure_replay_cost(
            "synthetic independent transfers (test)",
            state,
            BTreeMap::new(),
            &wire_txs,
            2,
        );
        assert_eq!(cost.state_root, to_hex(&report.state_root));
        assert_eq!(cost.committed, report.metrics.committed);
        assert_eq!(cost.committed + cost.rejected, cost.txs);
    }

    #[test]
    fn rejected_transactions_are_counted_not_committed() {
        let (state, mut wire_txs) = independent_transfers(2);
        wire_txs.push(vec![0xFF, 0x00, 0x13]); // malformed wire bytes
        let cost = measure_replay_cost(
            "synthetic with one malformed (test)",
            state,
            BTreeMap::new(),
            &wire_txs,
            1,
        );
        assert_eq!(cost.txs, 3);
        assert_eq!(cost.committed, 2);
        assert_eq!(cost.rejected, 1);
    }

    #[test]
    fn human_labels_residual_and_shows_shares() {
        let (state, wire_txs) = independent_transfers(4);
        let cost = measure_replay_cost(
            "synthetic independent transfers (test)",
            state,
            BTreeMap::new(),
            &wire_txs,
            2,
        );
        let human = replay_cost_human(&cost);
        assert!(human.contains("synthetic independent transfers (test)"));
        assert!(human.contains("residual estimate, not measured"));
        assert!(human.contains("% of total"));
        assert!(human.contains("tx/s"));
        assert!(human.contains(&cost.state_root));
        assert!(!human.contains("NaN") && !human.contains("inf"));
    }

    #[test]
    fn empty_batch_is_zeroed_and_root_unchanged() {
        let (state, _) = independent_transfers(1);
        let root_before = to_hex(&state.state_root());
        let cost = measure_replay_cost("synthetic empty (test)", state, BTreeMap::new(), &[], 2);
        assert_eq!(cost.txs, 0);
        assert_eq!(cost.committed, 0);
        assert_eq!(cost.rejected, 0);
        assert_eq!(cost.state_root, root_before);
        let human = replay_cost_human(&cost);
        assert!(human.contains("residual"));
        assert!(!human.contains("NaN") && !human.contains("inf"));
    }

    // ---- measured-model layer: arithmetic pinned exactly ----

    /// Clean synthetic measurement: 1,000 txs, all committed.
    /// sanitize 10ms, authorize 70ms, schedule bundle 5ms,
    /// residual 15ms, total 100ms.
    fn clean_cost() -> ReplayCost {
        ReplayCost {
            label: "synthetic model fixture".to_string(),
            txs: 1_000,
            workers: 4,
            sanitize_secs: 0.010,
            authorize_secs: 0.070,
            access_schedule_secs: 0.005,
            execute_commit_secs: 0.015,
            total_secs: 0.100,
            committed: 1_000,
            rejected: 0,
            state_root: "00".repeat(32),
        }
    }

    #[test]
    fn per_tx_breakdown_pins_arithmetic_and_unknown_split() {
        let breakdown = per_tx_breakdown(&clean_cost(), None).unwrap();
        assert_eq!(breakdown.total_ns, 100_000_000);
        assert_eq!(breakdown.execute_commit_residual_ns, 15_000_000);
        assert!(!breakdown.residual_clamped);
        assert!(breakdown.residual_consistent);
        let per_tx: Vec<_> = breakdown
            .stages
            .iter()
            .map(|s| s.ns_per_offered_tx)
            .collect();
        assert_eq!(
            per_tx,
            vec![Some(10_000), Some(70_000), Some(5_000), None, None]
        );
        let shares: Vec<_> = breakdown
            .stages
            .iter()
            .map(|s| s.share_of_total_bps)
            .collect();
        assert_eq!(
            shares,
            vec![Some(1_000), Some(7_000), Some(500), None, None]
        );
        assert_eq!(
            breakdown.stage(Stage::Execute).evidence,
            Evidence::UnknownNotMeasured
        );
        assert_eq!(
            breakdown.stage(Stage::Schedule).evidence,
            Evidence::MeasuredBundledResolveAccessSchedule
        );
        // All committed: per-committed equals per-offered.
        assert_eq!(
            breakdown.stage(Stage::Authorize).ns_per_committed_tx,
            Some(70_000)
        );
        let human = per_tx_breakdown_human(&breakdown);
        assert!(human.contains("unknown ns/offered-tx"));
        assert!(human.contains("execute+commit residual"));
    }

    #[test]
    fn per_tx_breakdown_model_split_sums_to_residual() {
        // Execute takes 60% of the 15ms residual, commit the rest.
        let breakdown = per_tx_breakdown(&clean_cost(), Some(6_000)).unwrap();
        assert_eq!(breakdown.stage(Stage::Execute).total_ns, Some(9_000_000));
        assert_eq!(breakdown.stage(Stage::Commit).total_ns, Some(6_000_000));
        assert_eq!(
            breakdown.stage(Stage::Execute).ns_per_offered_tx,
            Some(9_000)
        );
        assert_eq!(breakdown.stage(Stage::Commit).share_of_total_bps, Some(600));
        assert_eq!(
            breakdown.stage(Stage::Execute).evidence,
            Evidence::ModelSplitOfResidual
        );
        let stage_sum: u64 = breakdown.stages.iter().filter_map(|s| s.total_ns).sum();
        assert_eq!(stage_sum, breakdown.total_ns);
        // Odd residual: floor + remainder still sums exactly.
        let mut odd = clean_cost();
        odd.total_secs = 0.100_000_001; // residual 15,000,001 ns
        odd.execute_commit_secs = 0.015_000_001;
        let odd = per_tx_breakdown(&odd, Some(6_000)).unwrap();
        assert_eq!(odd.stage(Stage::Execute).total_ns, Some(9_000_000));
        assert_eq!(odd.stage(Stage::Commit).total_ns, Some(6_000_001));
        assert_eq!(
            odd.stage(Stage::Execute).total_ns.unwrap()
                + odd.stage(Stage::Commit).total_ns.unwrap(),
            odd.execute_commit_residual_ns
        );
    }

    #[test]
    fn per_tx_breakdown_clamped_and_inconsistent_are_flagged() {
        let mut cost = clean_cost();
        cost.total_secs = 0.080; // isolated passes sum to 85ms > total
        cost.execute_commit_secs = 0.0;
        let breakdown = per_tx_breakdown(&cost, None).unwrap();
        assert!(breakdown.residual_clamped);
        assert_eq!(breakdown.execute_commit_residual_ns, 0);
        assert!(breakdown.residual_consistent);
        // Shares sum above 100%: the visible symptom, pinned.
        let share_sum: u64 = breakdown
            .stages
            .iter()
            .filter_map(|s| s.share_of_total_bps)
            .sum();
        assert_eq!(share_sum, 1_250 + 8_750 + 625);

        let mut cost = clean_cost();
        cost.execute_commit_secs = 0.020; // disagrees with residual 15ms
        let breakdown = per_tx_breakdown(&cost, None).unwrap();
        assert!(!breakdown.residual_consistent);
        assert_eq!(breakdown.execute_commit_residual_ns, 15_000_000);
    }

    #[test]
    fn per_tx_breakdown_rejected_raise_per_committed_and_errors() {
        let mut cost = clean_cost();
        cost.committed = 500;
        cost.rejected = 500;
        let breakdown = per_tx_breakdown(&cost, None).unwrap();
        assert_eq!(
            breakdown.stage(Stage::Authorize).ns_per_offered_tx,
            Some(70_000)
        );
        assert_eq!(
            breakdown.stage(Stage::Authorize).ns_per_committed_tx,
            Some(140_000)
        );
        assert_eq!(
            per_tx_breakdown(&clean_cost(), Some(10_001)),
            Err(ReplayCostModelError::InvalidBps {
                field: "execute_share_of_residual_bps",
                value: 10_001
            })
        );
        let mut bad = clean_cost();
        bad.authorize_secs = f64::NAN;
        assert_eq!(
            per_tx_breakdown(&bad, None),
            Err(ReplayCostModelError::InvalidSeconds {
                field: "authorize_secs"
            })
        );
    }

    #[test]
    fn sampled_model_pins_arithmetic() {
        // fixed 2ms, variable 100us/tx, sample 100 of 1,000.
        let model = sampled_replay_model(1_000, 100, 2_000_000, 100_000).unwrap();
        assert_eq!(model.coverage_bps, 1_000);
        assert_eq!(model.sampled_cost_ns, 12_000_000);
        assert_eq!(model.full_cost_ns, 102_000_000);
        assert_eq!(model.saving_ns, 90_000_000);
        assert_eq!(model.saving_bps_of_full, 8_823);
        assert_eq!(model.speedup_milli, Some(8_500));
        assert!(!model.verifies_all);
        let full = sampled_replay_model(1_000, 1_000, 2_000_000, 100_000).unwrap();
        assert!(full.verifies_all);
        assert_eq!(full.saving_ns, 0);
        assert_eq!(
            sampled_replay_model(100, 101, 0, 1),
            Err(ReplayCostModelError::InvalidSample {
                full_txs: 100,
                sample_txs: 101
            })
        );
        assert!(sampled_replay_model(100, 0, 0, 1).is_err());
    }

    #[test]
    fn sample_indices_and_fault_math_pin() {
        assert_eq!(sample_indices(10, 3).unwrap(), vec![0, 3, 6]);
        assert_eq!(sample_indices(5, 5).unwrap(), vec![0, 1, 2, 3, 4]);
        let idx = sample_indices(20_000, 2_000).unwrap();
        assert_eq!(idx.len(), 2_000);
        assert!(idx.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(*idx.last().unwrap(), 19_990);
        // (1 - 0.10)^10 = 0.348678... -> 3487 bps rounded.
        assert_eq!(missed_fault_probability_bps(1_000, 10), 3_487);
        assert_eq!(missed_fault_probability_bps(10_000, 10), 0);
        assert_eq!(missed_fault_probability_bps(1_000, 0), 0);
        assert_eq!(zero_fault_upper_bound_bps(100), Some(300));
        assert_eq!(zero_fault_upper_bound_bps(2_000), Some(15));
        assert_eq!(zero_fault_upper_bound_bps(0), None);
        assert_eq!(zero_fault_upper_bound_bps(1), Some(10_000));
    }

    #[test]
    fn estimate_full_from_sample_pins_point_and_interval() {
        let est = estimate_full_from_sample(12_000_000, 2_000_000, 1_000, 100, None).unwrap();
        assert_eq!(est.point_ns, 102_000_000);
        assert_eq!(est.low_ns, None); // variance unknown: no interval
        assert_eq!(est.high_ns, None);
        // CV 50%, n=100: rel half-width 1.96*0.5/10 = 0.098.
        let est =
            estimate_full_from_sample(12_000_000, 2_000_000, 1_000, 100, Some(5_000)).unwrap();
        assert_eq!(est.low_ns, Some(92_004_000));
        assert_eq!(est.high_ns, Some(111_996_000));
        assert_eq!(
            estimate_full_from_sample(1_000_000, 2_000_000, 1_000, 100, None),
            Err(ReplayCostModelError::SampledBelowFixedOverhead)
        );
    }

    #[test]
    fn auth_cache_keep_and_kill_thresholds_pin() {
        let breakdown = per_tx_breakdown(&clean_cost(), None).unwrap();
        // Hit 50%, lookup 2us/tx: hits 500, gross 35ms, cost 2ms.
        let model = auth_cache_optimization(&breakdown, Some(5_000), 2_000, 0, true).unwrap();
        assert_eq!(model.saving_ns_per_hit, 70_000);
        let a = assess_optimization(&model).unwrap();
        assert_eq!(a.gross_saving_ns, Some(35_000_000));
        assert_eq!(a.cost_ns, 2_000_000);
        assert_eq!(a.net_saving_ns, Some(33_000_000));
        assert_eq!(a.net_saving_bps_of_total, Some(3_300));
        assert_eq!(a.breakeven_hit_bps, Some(286)); // ceil(285.71)
        assert_eq!(a.verdict, OptimizationVerdict::Keep);

        // Hit 1%: gross 0.7ms < cost 2ms -> kill.
        let model = auth_cache_optimization(&breakdown, Some(100), 2_000, 0, true).unwrap();
        let a = assess_optimization(&model).unwrap();
        assert_eq!(a.net_saving_ns, Some(-1_300_000));
        assert_eq!(a.verdict, OptimizationVerdict::Kill);

        // Hit 4%: net +0.8ms = 80 bps of total, below 200 -> kill.
        let model = auth_cache_optimization(&breakdown, Some(400), 2_000, 0, true).unwrap();
        let a = assess_optimization(&model).unwrap();
        assert_eq!(a.net_saving_ns, Some(800_000));
        assert_eq!(a.net_saving_bps_of_total, Some(80));
        assert_eq!(a.verdict, OptimizationVerdict::Kill);

        // Unknown hit rate: insufficient evidence, money unknown.
        let model = auth_cache_optimization(&breakdown, None, 2_000, 0, true).unwrap();
        let a = assess_optimization(&model).unwrap();
        assert_eq!(a.gross_saving_ns, None);
        assert_eq!(a.net_saving_ns, None);
        assert_eq!(a.verdict, OptimizationVerdict::InsufficientEvidence);

        // Inexact key kills even at a 100% hit rate.
        let model = auth_cache_optimization(&breakdown, Some(10_000), 2_000, 0, false).unwrap();
        let a = assess_optimization(&model).unwrap();
        assert_eq!(a.verdict, OptimizationVerdict::Kill);
    }

    #[test]
    fn precheck_and_impossible_breakeven_pin() {
        let breakdown = per_tx_breakdown(&clean_cost(), None).unwrap();
        // Caught 10%, precheck 3us/tx, saving/hit 70+5+15=90us:
        // hits 100, gross 9ms, cost 3ms, net 6ms = 600 bps.
        let model = early_precheck_optimization(&breakdown, Some(1_000), 3_000, 0, true).unwrap();
        assert_eq!(model.saving_ns_per_hit, 90_000);
        let a = assess_optimization(&model).unwrap();
        assert_eq!(a.net_saving_ns, Some(6_000_000));
        assert_eq!(a.net_saving_bps_of_total, Some(600));
        assert_eq!(a.verdict, OptimizationVerdict::Keep);
        // Unproven no-false-rejects kills it: semantics, not cost.
        let model = early_precheck_optimization(&breakdown, Some(1_000), 3_000, 0, false).unwrap();
        assert_eq!(
            assess_optimization(&model).unwrap().verdict,
            OptimizationVerdict::Kill
        );
        // Lookup cost above the saving: breakeven above 100%.
        let model = auth_cache_optimization(&breakdown, Some(10_000), 80_000, 0, true).unwrap();
        let a = assess_optimization(&model).unwrap();
        assert_eq!(a.breakeven_hit_bps, Some(11_429)); // ceil(80/70*10000)
        assert_eq!(a.verdict, OptimizationVerdict::Kill);
    }

    fn reference(total_ns: u64) -> ReferenceReplay {
        ReferenceReplay {
            label: "reference fixture".to_string(),
            total_ns,
            txs: 1_000,
            committed: 1_000,
            same_workload: true,
            same_hardware_class: true,
            same_committed_and_root: true,
        }
    }

    #[test]
    fn reference_unknown_by_default_and_margins_pin() {
        // Ours: 100ms / 1,000 txs. No reference: unknown.
        let a = compare_to_reference(100_000_000, 1_000, None);
        assert_eq!(a.verdict, ReferenceVerdict::UnknownNoReference);
        assert_eq!(a.ours_ns_per_offered_tx, Some(100_000));
        assert_eq!(a.reference_ns_per_offered_tx, None);
        assert_eq!(a.ratio_bps, None);
        // Reference 120ms: ratio 8333 bps, cheaper by margin.
        let a = compare_to_reference(100_000_000, 1_000, Some(&reference(120_000_000)));
        assert_eq!(a.ratio_bps, Some(8_333));
        assert_eq!(a.verdict, ReferenceVerdict::Cheaper);
        // Reference 102ms: ratio 9803, within the 5% margin.
        let a = compare_to_reference(100_000_000, 1_000, Some(&reference(102_000_000)));
        assert_eq!(a.ratio_bps, Some(9_803));
        assert_eq!(a.verdict, ReferenceVerdict::WithinMargin);
        // Reference 90ms: we are more expensive.
        let a = compare_to_reference(100_000_000, 1_000, Some(&reference(90_000_000)));
        assert_eq!(a.ratio_bps, Some(11_111));
        assert_eq!(a.verdict, ReferenceVerdict::NotCheaper);
        // Different workload: not comparable even if slower.
        let mut other = reference(200_000_000);
        other.same_workload = false;
        let a = compare_to_reference(100_000_000, 1_000, Some(&other));
        assert_eq!(a.verdict, ReferenceVerdict::NotComparable);
        assert_eq!(a.ratio_bps, None);
    }

    #[test]
    fn cheaper_claim_falsification_matrix() {
        let supported = CheaperClaimInputs {
            sampled_coverage_bps: None,
            claimed_full_verification: true,
            root_matches: Some(true),
            reference_verdict: ReferenceVerdict::Cheaper,
            relies_on_killed_optimization: false,
            residual_clamped: false,
        };
        assert_eq!(
            assess_cheaper_verified_claim(&supported).0,
            ClaimVerdict::Supported
        );
        // Sampled presented as full: falsified even if cheaper.
        let mut c = supported.clone();
        c.sampled_coverage_bps = Some(1_000);
        assert_eq!(assess_cheaper_verified_claim(&c).0, ClaimVerdict::Falsified);
        // Sampled honestly labelled partial: not falsified, but a
        // full-batch cheaper-verified claim is still unsupported.
        c.claimed_full_verification = false;
        assert_eq!(assess_cheaper_verified_claim(&c).0, ClaimVerdict::Unknown);
        // Root mismatch and killed-optimization reliance falsify.
        let mut c = supported.clone();
        c.root_matches = Some(false);
        assert_eq!(assess_cheaper_verified_claim(&c).0, ClaimVerdict::Falsified);
        let mut c = supported.clone();
        c.relies_on_killed_optimization = true;
        assert_eq!(assess_cheaper_verified_claim(&c).0, ClaimVerdict::Falsified);
        let mut c = supported.clone();
        c.reference_verdict = ReferenceVerdict::NotCheaper;
        assert_eq!(assess_cheaper_verified_claim(&c).0, ClaimVerdict::Falsified);
        // Unknowns block support without falsifying.
        for verdict in [
            ReferenceVerdict::UnknownNoReference,
            ReferenceVerdict::NotComparable,
            ReferenceVerdict::WithinMargin,
        ] {
            let mut c = supported.clone();
            c.reference_verdict = verdict;
            assert_eq!(assess_cheaper_verified_claim(&c).0, ClaimVerdict::Unknown);
        }
        let mut c = supported.clone();
        c.root_matches = None;
        assert_eq!(assess_cheaper_verified_claim(&c).0, ClaimVerdict::Unknown);
        let mut c = supported;
        c.residual_clamped = true;
        assert_eq!(assess_cheaper_verified_claim(&c).0, ClaimVerdict::Unknown);
    }
}
