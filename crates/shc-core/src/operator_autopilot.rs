//! Operator autopilot: recommend a role for a measured machine.
//!
//! In simple words: you tell this module what machine you actually
//! have (cores, RAM, usable disk, link bytes/sec) and the target TPS,
//! and it recommends the most useful role that fits **with safety
//! headroom**, plus the coverage in permille (1000 = the full stream,
//! 130 = 13%). Example: a 2-core / 4 GiB / 500 GB / 100 Mbit/s machine
//! at 100,000 TPS is recommended as a state-diff relay covering
//! 130 permille, because its link is the limit — it is never told it
//! can be a full validator. A 64-core / 256 GiB machine at the same
//! target can be recommended as a full-validator *candidate*, but only
//! conditionally (see unknown costs below).
//!
//! # Policy (stated, not hidden)
//!
//! Roles are tried in value order: full validator, replay verifier
//! (execution evidence), state-diff relay (data availability),
//! archive/index contributor, light-client watcher. A non-validator
//! role must reach `minimum_meaningful_coverage_permille` (default
//! 10 = 1%) to be chosen over a lower role; the light watcher is the
//! fallback at any non-zero coverage. This ordering is a policy
//! choice of this module, not a measurement: a relay covering 13% is
//! preferred over a light watcher covering 100% because relaying
//! helps other operators, while watching only helps the watcher.
//!
//! # Safety headroom factor
//!
//! `safety_headroom_factor_permille` (default 1500) means modelled
//! demand multiplied by 1.5 must fit inside measured capacity —
//! equivalently only 1000/1500 ≈ 66.7% of each budget may be used by
//! the model. It applies to CPU, RAM, bandwidth, and disk alike.
//! Example: 32 cores can just cover the modelled 30.95 exact cores
//! for full replay at 100,000 TPS with no headroom, but with the
//! default factor the CPU coverage ceiling is 689 permille, so the
//! autopilot recommends sampled replay, never a full validator.
//! A factor below 1000 (planning to oversubscribe the machine) is an
//! error, not a setting.
//!
//! # Hard rule: never a partial or under-budget validator
//!
//! [`Role::FullValidator`] is recommended only when coverage computes
//! to exactly 1000 permille: every known budget (pipeline CPU, state
//! RAM, ingress bandwidth, retention disk) fits with headroom. If any
//! known budget is insufficient, the validator is rejected with the
//! limiting reasons recorded, and a lesser role is recommended
//! instead. There is no "small validator" output. Non-validator
//! recommendations carry explicit not-an-equal-validator /
//! no-consensus-vote reasons.
//!
//! # Measured vs model vs unknown (read before quoting output)
//!
//! Measured inputs: the machine figures are caller-measured inventory
//! (this module cannot verify them), and the pipeline rate constants
//! below are the local synthetic measurements from
//! `operator_cost::MEASURED_LOCAL_SYNTHETIC` (12,923 signed committed
//! TPS on 4 vCPUs). Model: everything computed here — linear scaling
//! of that rate, plus the explicit [`AutopilotAssumptions`] (wire /
//! diff / retained bytes, egress copies, state and buffer RAM,
//! retention days per role, light evidence stream). Those defaults
//! mirror `small_operator::BudgetInputs::illustrative`; they are
//! assumptions to replace, not findings. Unknown: costs with no
//! measurement are listed in `unknown_costs` and are **never treated
//! as zero** — relay/archive/light CPU, archive index RAM, validator
//! egress and consensus/voting CPU, stake eligibility, per-core speed
//! of this machine versus the bench machine, disk write throughput
//! (only capacity is checked), and sustained link throughput. Because
//! every role has unknown costs, the strongest verdict is
//! [`Verdict::ConditionalOnUnknownCosts`]: "known budgets fit with
//! headroom", never "proven to run".
//!
//! Other stated simplifications: the link is treated as one shared
//! ingress+egress budget (conservative for full-duplex links); state
//! RAM does not shrink with sampled replay coverage (sharded state
//! for sampled replay is unproven, as in `small_operator.rs`); disk
//! is checked as retention capacity only.
//!
//! # Joining flow (`plan_join`, winning-path model)
//!
//! [`plan_join`] turns a hardware recommendation into a joining
//! plan: measure hardware -> select role -> set a coverage target
//! inside per-operator, challenge-count, and replication-gap caps
//! -> receive a deterministic receipt-challenge schedule -> publish
//! the status proof fields named in
//! [`REQUIRED_STATUS_PROOF_FIELDS`] (defined in
//! `operator_status.rs`). Caps can only lower coverage, never raise
//! it above the hardware ceiling, and a validator is never capped
//! into a partial validator: if a cap or the replication gap is
//! below full coverage, the plan falls through to a sampled role.
//! If the replication target is already met, the plan is standby
//! with zero coverage instead of duplicating work. This is a local
//! model: no sockets, no assignment authority, no token, no payout;
//! chunk assignment itself stays with the deterministic assignment
//! in `contribution.rs`, and credit (accounting only) still needs
//! receipts checked against canonical roots.
//!
//! This file is std-only and self-contained. Verify standalone:
//! `rustc --edition=2021 --test crates/shc-core/src/operator_autopilot.rs`

use std::fmt;

/// Coverage is expressed in permille: 1000 = the full stream.
pub const FULL_COVERAGE_PERMILLE: u64 = 1_000;
/// Default safety headroom: demand x 1.5 must fit in capacity.
pub const DEFAULT_HEADROOM_FACTOR_PERMILLE: u64 = 1_500;
/// Default minimum coverage for a sampled/sharded role to be
/// recommended over a lower role: 10 permille = 1%.
pub const DEFAULT_MINIMUM_MEANINGFUL_COVERAGE_PERMILLE: u64 = 10;
/// Seconds in one day, for retention-disk figures.
pub const SECONDS_PER_DAY: u64 = 86_400;

/// Measured signed end-to-end committed TPS (local synthetic; source
/// of truth is `operator_cost::MEASURED_LOCAL_SYNTHETIC`, duplicated
/// because this file is standalone).
pub const MEASURED_SIGNED_COMMITTED_TPS: u64 = 12_923;
/// vCPUs the signed bench ran on.
pub const MEASURED_SIGNED_VCPUS: u64 = 4;

/// Operator roles, mirroring `small_operator::Role`. Only
/// `FullValidator` is a validator; the rest cast no consensus vote
/// and are not equal validators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    FullValidator,
    ReplayVerifier,
    StateDiffRelay,
    ArchiveIndexContributor,
    LightClientWatcher,
}

impl Role {
    /// All roles in recommendation priority order.
    pub const PRIORITY: [Role; 5] = [
        Role::FullValidator,
        Role::ReplayVerifier,
        Role::StateDiffRelay,
        Role::ArchiveIndexContributor,
        Role::LightClientWatcher,
    ];
}

/// A machine as measured/inventoried by the caller. This module
/// trusts these figures; it cannot measure the machine itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasuredMachine {
    pub cores: u64,
    pub ram_bytes: u64,
    /// Usable free disk for this role's retention, not total disk.
    pub disk_usable_bytes: u64,
    /// Link capacity in bytes/sec, treated as one shared
    /// ingress+egress budget (see module docs).
    pub link_bytes_per_sec: u64,
}

/// Explicit model assumptions. Every field is a stated assumption or
/// policy, none is a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutopilotAssumptions {
    /// Wire bytes per transaction (214 = 150 B base + 64 B Ed25519
    /// signature in the existing wire model).
    pub wire_bytes_per_tx: u64,
    /// State-diff bytes per transaction. **Assumption**: not measured
    /// on realistic workload.
    pub diff_bytes_per_tx: u64,
    /// Bytes retained per transaction. **Assumption**, not measured
    /// state growth.
    pub retained_bytes_per_tx: u64,
    /// Egress copies per ingress byte for relay/archive serving.
    pub egress_copies: u64,
    /// Full-state RAM for validator/replay (illustrative state model
    /// from `operator_cost.rs`; actual state size unmeasured). Does
    /// not shrink with sampled coverage.
    pub state_ram_bytes: u64,
    /// Transient buffer RAM for relay/light roles.
    pub buffer_ram_bytes: u64,
    /// Light-client evidence stream at full coverage, bytes/sec.
    /// **Assumption**: not measured here.
    pub light_bytes_per_sec_at_full_coverage: u64,
    /// Retention/pruning window per role, days. Validator/replay
    /// prune quickly, relay is a short cache window, archive is
    /// long-retention, light keeps its small evidence stream.
    pub validator_retention_days: u64,
    pub replay_retention_days: u64,
    pub relay_retention_days: u64,
    pub archive_retention_days: u64,
    pub light_retention_days: u64,
    /// Safety headroom factor in permille: 1500 = demand x 1.5 must
    /// fit in capacity. Must be >= 1000.
    pub safety_headroom_factor_permille: u64,
    /// Minimum coverage (permille, 1..=1000) for a sampled/sharded
    /// role to be recommended over a lower role.
    pub minimum_meaningful_coverage_permille: u64,
}

impl AutopilotAssumptions {
    /// Illustrative assumptions only, mirroring
    /// `small_operator::BudgetInputs::illustrative`: diff 128 B/tx,
    /// retained 214 B/tx, fanout 4, state RAM 39.6 GB (100M accounts
    /// x (200+64) B, +50% overhead), buffer RAM 204.8 MB (100k txs x
    /// 2048 B), light stream 10 kB/s. Retention windows and the
    /// headroom/minimum-coverage policy are this module's stated
    /// defaults. Replace with measurements where they exist.
    pub fn illustrative() -> Self {
        Self {
            wire_bytes_per_tx: 214,
            diff_bytes_per_tx: 128,
            retained_bytes_per_tx: 214,
            egress_copies: 4,
            state_ram_bytes: 39_600_000_000,
            buffer_ram_bytes: 204_800_000,
            light_bytes_per_sec_at_full_coverage: 10_000,
            validator_retention_days: 2,
            replay_retention_days: 2,
            relay_retention_days: 1,
            archive_retention_days: 30,
            light_retention_days: 30,
            safety_headroom_factor_permille: DEFAULT_HEADROOM_FACTOR_PERMILLE,
            minimum_meaningful_coverage_permille: DEFAULT_MINIMUM_MEANINGFUL_COVERAGE_PERMILLE,
        }
    }

    pub fn with_headroom_factor_permille(mut self, factor_permille: u64) -> Self {
        self.safety_headroom_factor_permille = factor_permille;
        self
    }
}

/// Why a recommendation refused to be produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutopilotError {
    ZeroTarget,
    /// A measured machine field was zero; an unmeasured machine
    /// cannot be recommended a role.
    ZeroMachineField(&'static str),
    /// A byte-size assumption was zero, which would imply infinite
    /// coverage; state a real assumption instead.
    ZeroAssumption(&'static str),
    /// Headroom factor below 1000 would plan to oversubscribe.
    InvalidHeadroomFactorPermille(u64),
    InvalidMinimumCoveragePermille(u64),
    /// A joining-flow cap was zero or out of range; caps are policy
    /// limits, and a zero cap would silently mean "never join".
    InvalidJoinCap(&'static str),
    /// A network-need field was zero or inconsistent.
    InvalidNetworkNeed(&'static str),
    Overflow(&'static str),
}

impl fmt::Display for AutopilotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTarget => write!(f, "target TPS must be non-zero"),
            Self::ZeroMachineField(field) => {
                write!(f, "measured machine field {field} must be non-zero")
            }
            Self::ZeroAssumption(field) => {
                write!(f, "assumption {field} must be non-zero")
            }
            Self::InvalidHeadroomFactorPermille(v) => write!(
                f,
                "safety headroom factor {v} permille is below 1000; oversubscribing the machine is not a setting"
            ),
            Self::InvalidMinimumCoveragePermille(v) => {
                write!(
                    f,
                    "minimum meaningful coverage {v} permille is outside 1..=1000"
                )
            }
            Self::InvalidJoinCap(field) => write!(f, "invalid joining cap: {field}"),
            Self::InvalidNetworkNeed(field) => write!(f, "invalid network need: {field}"),
            Self::Overflow(field) => write!(f, "checked arithmetic overflow in {field}"),
        }
    }
}

impl std::error::Error for AutopilotError {}

type Result<T> = std::result::Result<T, AutopilotError>;

fn mul(a: u64, b: u64, field: &'static str) -> Result<u64> {
    a.checked_mul(b).ok_or(AutopilotError::Overflow(field))
}

/// Which known budget caps coverage for a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitingFactor {
    Cpu,
    Ram,
    Bandwidth,
    Disk,
}

/// Machine-readable reason codes for a recommendation or assessment.
/// Use [`Reason::code`] for stable strings in reports/logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    SafetyHeadroomApplied,
    FullValidatorKnownBudgetsFitWithHeadroom,
    FullValidatorRejectedKnownBudgetInsufficient,
    CpuLimitsCoverage,
    RamExceedsMachineWithHeadroom,
    BandwidthLimitsCoverage,
    DiskRetentionLimitsCoverage,
    HighestPriorityRoleMeetingMinimumCoverage,
    SampledRolesBelowMinimumMeaningfulCoverage,
    BelowMinimumCoverageFallback,
    NoRoleFitsKnownBudgets,
    CoverageLimitedByKnownBudget,
    NotAnEqualValidator,
    NoConsensusVoteClaim,
    UnknownCostsLabelledNotZero,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Self::SafetyHeadroomApplied => "safety_headroom_applied",
            Self::FullValidatorKnownBudgetsFitWithHeadroom => {
                "full_validator_known_budgets_fit_with_headroom"
            }
            Self::FullValidatorRejectedKnownBudgetInsufficient => {
                "full_validator_rejected_known_budget_insufficient"
            }
            Self::CpuLimitsCoverage => "cpu_limits_coverage",
            Self::RamExceedsMachineWithHeadroom => "ram_exceeds_machine_with_headroom",
            Self::BandwidthLimitsCoverage => "bandwidth_limits_coverage",
            Self::DiskRetentionLimitsCoverage => "disk_retention_limits_coverage",
            Self::HighestPriorityRoleMeetingMinimumCoverage => {
                "highest_priority_role_meeting_minimum_coverage"
            }
            Self::SampledRolesBelowMinimumMeaningfulCoverage => {
                "sampled_roles_below_minimum_meaningful_coverage"
            }
            Self::BelowMinimumCoverageFallback => "below_minimum_coverage_fallback",
            Self::NoRoleFitsKnownBudgets => "no_role_fits_known_budgets",
            Self::CoverageLimitedByKnownBudget => "coverage_limited_by_known_budget",
            Self::NotAnEqualValidator => "not_an_equal_validator",
            Self::NoConsensusVoteClaim => "no_consensus_vote_claim",
            Self::UnknownCostsLabelledNotZero => "unknown_costs_labelled_not_zero",
        }
    }
}

/// How strong a recommendation is. There is deliberately no
/// "proven fits" variant: every role has unmeasured costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Known budgets fit with headroom at the recommended coverage;
    /// listed unknown costs could still change the answer.
    ConditionalOnUnknownCosts,
    /// No role fits the known budgets even at minimal coverage.
    NoRoleFitsKnownBudgets,
}

/// Assessment of one role on this machine at this target. Demand
/// figures are at full coverage (1000 permille) unless stated.
#[derive(Debug, Clone, PartialEq)]
pub struct RoleAssessment {
    pub role: Role,
    /// Highest coverage whose known budgets fit with headroom,
    /// 0..=1000 permille. 0 means the role does not fit at all
    /// (e.g. fixed RAM exceeds the machine).
    pub max_coverage_permille: u64,
    /// Budget that caps coverage, or `None` at full coverage.
    pub limiting_factor: Option<LimitingFactor>,
    /// Modelled signed-pipeline cores at full coverage
    /// (validator/replay only). `None` = CPU unmeasured for this
    /// role, never zero.
    pub cpu_cores_exact_at_full_coverage: Option<f64>,
    /// Modelled RAM under stated assumptions. `None` = unmeasured
    /// (archive index RAM), never zero.
    pub ram_bytes: Option<u64>,
    /// Known bandwidth demand at full coverage, bytes/sec
    /// (ingress+egress where modelled; validator is ingress only,
    /// egress is an unknown cost).
    pub bandwidth_bytes_per_sec_at_full_coverage: u64,
    /// Disk bytes for the role's retention window at full coverage.
    pub disk_bytes_for_retention_at_full_coverage: u64,
    pub reasons: Vec<Reason>,
    /// Costs with no measurement for this role. Labelled, not zero.
    pub unknown_costs: Vec<&'static str>,
}

/// The autopilot output: one recommended role (or none), its
/// coverage, why, what is unknown, and every role's assessment so
/// the choice can be audited.
#[derive(Debug, Clone, PartialEq)]
pub struct Recommendation {
    /// `None` only when no role fits the known budgets.
    pub role: Option<Role>,
    /// Recommended coverage permille; 0 iff `role` is `None`.
    /// A recommended full validator always has exactly 1000.
    pub coverage_permille: u64,
    pub target_tps: u64,
    pub machine: MeasuredMachine,
    pub assumptions: AutopilotAssumptions,
    pub verdict: Verdict,
    pub reasons: Vec<Reason>,
    /// Unknown costs of the recommended role (all roles' if none).
    pub unknown_costs: Vec<&'static str>,
    pub assessments: Vec<RoleAssessment>,
}

impl Recommendation {
    pub fn assessment(&self, role: Role) -> &RoleAssessment {
        self.assessments
            .iter()
            .find(|a| a.role == role)
            .expect("assessments cover every role")
    }
}

/// Unknown (unmeasured) costs per role. These are reported, never
/// silently treated as zero or negligible.
fn unknown_costs(role: Role) -> Vec<&'static str> {
    let mut costs: Vec<&'static str> = match role {
        Role::FullValidator => vec![
            "validator_egress_unmodelled",
            "consensus_and_voting_cpu_unmeasured",
            "stake_eligibility_not_checked",
        ],
        Role::ReplayVerifier => vec![
            "state_input_bandwidth_unmodelled",
            "sharded_state_ram_unproven",
        ],
        Role::StateDiffRelay => vec!["relay_cpu_unmeasured"],
        Role::ArchiveIndexContributor => {
            vec!["archive_cpu_unmeasured", "archive_index_ram_unmeasured"]
        }
        Role::LightClientWatcher => vec!["light_client_cpu_unmeasured"],
    };
    // Common to every role: the bench machine is not this machine,
    // and capacity figures say nothing about sustained throughput.
    costs.push("per_core_speed_vs_bench_machine_unmeasured");
    costs.push("disk_write_throughput_unmeasured");
    costs.push("sustained_link_throughput_unproven");
    costs
}

fn validate(
    machine: &MeasuredMachine,
    target_tps: u64,
    assumptions: &AutopilotAssumptions,
) -> Result<()> {
    if target_tps == 0 {
        return Err(AutopilotError::ZeroTarget);
    }
    for (field, value) in [
        ("cores", machine.cores),
        ("ram_bytes", machine.ram_bytes),
        ("disk_usable_bytes", machine.disk_usable_bytes),
        ("link_bytes_per_sec", machine.link_bytes_per_sec),
    ] {
        if value == 0 {
            return Err(AutopilotError::ZeroMachineField(field));
        }
    }
    for (field, value) in [
        ("wire_bytes_per_tx", assumptions.wire_bytes_per_tx),
        ("diff_bytes_per_tx", assumptions.diff_bytes_per_tx),
        ("retained_bytes_per_tx", assumptions.retained_bytes_per_tx),
        ("state_ram_bytes", assumptions.state_ram_bytes),
        ("buffer_ram_bytes", assumptions.buffer_ram_bytes),
        (
            "light_bytes_per_sec_at_full_coverage",
            assumptions.light_bytes_per_sec_at_full_coverage,
        ),
    ] {
        if value == 0 {
            return Err(AutopilotError::ZeroAssumption(field));
        }
    }
    if assumptions.safety_headroom_factor_permille < FULL_COVERAGE_PERMILLE {
        return Err(AutopilotError::InvalidHeadroomFactorPermille(
            assumptions.safety_headroom_factor_permille,
        ));
    }
    if !(1..=FULL_COVERAGE_PERMILLE).contains(&assumptions.minimum_meaningful_coverage_permille) {
        return Err(AutopilotError::InvalidMinimumCoveragePermille(
            assumptions.minimum_meaningful_coverage_permille,
        ));
    }
    Ok(())
}

/// Coverage ceiling from one proportional budget:
/// `floor(capacity * 1_000_000 / (headroom_factor * full_demand))`,
/// capped at full coverage. A zero full demand (e.g. zero retention
/// days) imposes no ceiling.
fn proportional_coverage_ceiling(
    capacity: u64,
    full_demand: u64,
    headroom_factor_permille: u64,
) -> u64 {
    if full_demand == 0 {
        return FULL_COVERAGE_PERMILLE;
    }
    // Saturating denominator: with extreme (but individually valid)
    // u64 inputs the product can exceed u128, and a wrapped
    // denominator would inflate the ceiling — in release builds
    // that could manufacture a full-coverage validator out of
    // arithmetic overflow. Saturation only ever lowers the ceiling.
    let denominator = (headroom_factor_permille as u128).saturating_mul(full_demand as u128);
    let ceiling = (capacity as u128) * 1_000_000 / denominator;
    ceiling.min(FULL_COVERAGE_PERMILLE as u128) as u64
}

/// CPU coverage ceiling for validator/replay from the signed-pipeline
/// model: usable cores are `cores * 1000 / headroom_factor`, full
/// demand is `target_tps * MEASURED_SIGNED_VCPUS /
/// MEASURED_SIGNED_COMMITTED_TPS` exact cores.
fn cpu_coverage_ceiling(cores: u64, target_tps: u64, headroom_factor_permille: u64) -> u64 {
    // Saturating denominator for the same reason as
    // `proportional_coverage_ceiling`: `4 * target * headroom`
    // overflows u128 for extreme u64 inputs, and a wrapped
    // denominator would inflate CPU coverage towards a validator
    // recommendation the machine cannot support.
    let denominator = (MEASURED_SIGNED_VCPUS as u128)
        .saturating_mul(target_tps as u128)
        .saturating_mul(headroom_factor_permille as u128);
    let ceiling =
        (cores as u128) * (MEASURED_SIGNED_COMMITTED_TPS as u128) * 1_000_000 / denominator;
    ceiling.min(FULL_COVERAGE_PERMILLE as u128) as u64
}

/// Assess one role. RAM is a fixed cost: if it does not fit with
/// headroom, coverage is 0 however small the sampled fraction,
/// because state/buffer size does not shrink with coverage in this
/// model. Unknown RAM (archive) does not block, but is labelled.
fn assess_role(
    role: Role,
    machine: &MeasuredMachine,
    target_tps: u64,
    assumptions: &AutopilotAssumptions,
) -> Result<RoleAssessment> {
    let headroom = assumptions.safety_headroom_factor_permille;
    let egress_factor = assumptions
        .egress_copies
        .checked_add(1)
        .ok_or(AutopilotError::Overflow("egress factor"))?;

    let (cpu_exact, ram_bytes, bandwidth_full, disk_stream_bytes_per_sec, retention_days) =
        match role {
            Role::FullValidator => (
                Some(
                    target_tps as f64 * MEASURED_SIGNED_VCPUS as f64
                        / MEASURED_SIGNED_COMMITTED_TPS as f64,
                ),
                Some(assumptions.state_ram_bytes),
                // Ingress floor only; egress is an unknown cost.
                mul(
                    target_tps,
                    assumptions.wire_bytes_per_tx,
                    "validator ingress",
                )?,
                mul(
                    target_tps,
                    assumptions.retained_bytes_per_tx,
                    "validator disk stream",
                )?,
                assumptions.validator_retention_days,
            ),
            Role::ReplayVerifier => (
                Some(
                    target_tps as f64 * MEASURED_SIGNED_VCPUS as f64
                        / MEASURED_SIGNED_COMMITTED_TPS as f64,
                ),
                Some(assumptions.state_ram_bytes),
                mul(target_tps, assumptions.wire_bytes_per_tx, "replay ingress")?,
                mul(
                    target_tps,
                    assumptions.retained_bytes_per_tx,
                    "replay disk stream",
                )?,
                assumptions.replay_retention_days,
            ),
            Role::StateDiffRelay => {
                let ingress = mul(target_tps, assumptions.diff_bytes_per_tx, "relay ingress")?;
                (
                    None,
                    Some(assumptions.buffer_ram_bytes),
                    mul(ingress, egress_factor, "relay bandwidth")?,
                    ingress,
                    assumptions.relay_retention_days,
                )
            }
            Role::ArchiveIndexContributor => {
                let ingress = mul(
                    target_tps,
                    assumptions.retained_bytes_per_tx,
                    "archive ingress",
                )?;
                (
                    None,
                    None,
                    mul(ingress, egress_factor, "archive bandwidth")?,
                    ingress,
                    assumptions.archive_retention_days,
                )
            }
            Role::LightClientWatcher => (
                None,
                Some(assumptions.buffer_ram_bytes),
                assumptions.light_bytes_per_sec_at_full_coverage,
                assumptions.light_bytes_per_sec_at_full_coverage,
                assumptions.light_retention_days,
            ),
        };

    let disk_full = mul(
        mul(
            disk_stream_bytes_per_sec,
            SECONDS_PER_DAY,
            "disk bytes per day",
        )?,
        retention_days,
        "disk retention total",
    )?;

    let mut reasons = vec![Reason::SafetyHeadroomApplied];
    let mut ceilings: Vec<(LimitingFactor, u64)> = Vec::new();

    if cpu_exact.is_some() {
        let ceiling = cpu_coverage_ceiling(machine.cores, target_tps, headroom);
        if ceiling < FULL_COVERAGE_PERMILLE {
            reasons.push(Reason::CpuLimitsCoverage);
        }
        ceilings.push((LimitingFactor::Cpu, ceiling));
    }

    let ram_fits = match ram_bytes {
        Some(ram) => {
            // ram * headroom_factor <= machine_ram * 1000, in u128
            // with saturation so extreme inputs cannot wrap into a fit.
            let fits = (ram as u128).saturating_mul(headroom as u128)
                <= (machine.ram_bytes as u128) * 1_000;
            if !fits {
                reasons.push(Reason::RamExceedsMachineWithHeadroom);
            }
            fits
        }
        // Unknown RAM cannot block, but also cannot prove fit; it is
        // carried in unknown_costs and caps the verdict.
        None => true,
    };

    let bandwidth_ceiling =
        proportional_coverage_ceiling(machine.link_bytes_per_sec, bandwidth_full, headroom);
    if bandwidth_ceiling < FULL_COVERAGE_PERMILLE {
        reasons.push(Reason::BandwidthLimitsCoverage);
    }
    ceilings.push((LimitingFactor::Bandwidth, bandwidth_ceiling));

    let disk_ceiling =
        proportional_coverage_ceiling(machine.disk_usable_bytes, disk_full, headroom);
    if disk_ceiling < FULL_COVERAGE_PERMILLE {
        reasons.push(Reason::DiskRetentionLimitsCoverage);
    }
    ceilings.push((LimitingFactor::Disk, disk_ceiling));

    let (max_coverage_permille, limiting_factor) = if !ram_fits {
        (0, Some(LimitingFactor::Ram))
    } else {
        let (factor, ceiling) = ceilings
            .iter()
            .min_by_key(|(_, ceiling)| *ceiling)
            .copied()
            .expect("bandwidth and disk ceilings always exist");
        if ceiling >= FULL_COVERAGE_PERMILLE {
            (FULL_COVERAGE_PERMILLE, None)
        } else {
            (ceiling, Some(factor))
        }
    };

    reasons.push(Reason::UnknownCostsLabelledNotZero);
    Ok(RoleAssessment {
        role,
        max_coverage_permille,
        limiting_factor,
        cpu_cores_exact_at_full_coverage: cpu_exact,
        ram_bytes,
        bandwidth_bytes_per_sec_at_full_coverage: bandwidth_full,
        disk_bytes_for_retention_at_full_coverage: disk_full,
        reasons,
        unknown_costs: unknown_costs(role),
    })
}

/// Recommend a role and coverage for `machine` at `target_tps` under
/// explicit `assumptions`.
///
/// Full validator is returned only at exactly 1000 permille with all
/// known budgets fitting under the headroom factor; otherwise the
/// highest-priority lesser role meeting the minimum meaningful
/// coverage is returned (light watcher as fallback, then any
/// non-zero coverage, then no role). See module docs for the policy
/// and for what is measured, modelled, and unknown.
pub fn recommend(
    machine: &MeasuredMachine,
    target_tps: u64,
    assumptions: &AutopilotAssumptions,
) -> Result<Recommendation> {
    validate(machine, target_tps, assumptions)?;
    let assessments: Vec<RoleAssessment> = Role::PRIORITY
        .iter()
        .map(|role| assess_role(*role, machine, target_tps, assumptions))
        .collect::<Result<Vec<_>>>()?;
    let get = |role: Role| {
        assessments
            .iter()
            .find(|a| a.role == role)
            .expect("assessments cover every role")
    };
    let minimum = assumptions.minimum_meaningful_coverage_permille;

    let mut reasons = vec![Reason::SafetyHeadroomApplied];
    let validator = get(Role::FullValidator);
    let (role, coverage_permille) = if validator.max_coverage_permille >= FULL_COVERAGE_PERMILLE {
        reasons.push(Reason::FullValidatorKnownBudgetsFitWithHeadroom);
        (Some(Role::FullValidator), FULL_COVERAGE_PERMILLE)
    } else {
        // Hard rule: an under-budget validator is rejected outright,
        // with its limiting reasons recorded. No partial validator.
        reasons.push(Reason::FullValidatorRejectedKnownBudgetInsufficient);
        for reason in &validator.reasons {
            if matches!(
                reason,
                Reason::CpuLimitsCoverage
                    | Reason::RamExceedsMachineWithHeadroom
                    | Reason::BandwidthLimitsCoverage
                    | Reason::DiskRetentionLimitsCoverage
            ) && !reasons.contains(reason)
            {
                reasons.push(*reason);
            }
        }
        let sampled = [
            Role::ReplayVerifier,
            Role::StateDiffRelay,
            Role::ArchiveIndexContributor,
        ];
        if let Some(role) = sampled
            .iter()
            .copied()
            .find(|role| get(*role).max_coverage_permille >= minimum)
        {
            reasons.push(Reason::HighestPriorityRoleMeetingMinimumCoverage);
            (Some(role), get(role).max_coverage_permille)
        } else if get(Role::LightClientWatcher).max_coverage_permille >= 1 {
            reasons.push(Reason::SampledRolesBelowMinimumMeaningfulCoverage);
            (
                Some(Role::LightClientWatcher),
                get(Role::LightClientWatcher).max_coverage_permille,
            )
        } else if let Some(role) = sampled
            .iter()
            .copied()
            .find(|role| get(*role).max_coverage_permille >= 1)
        {
            reasons.push(Reason::BelowMinimumCoverageFallback);
            (Some(role), get(role).max_coverage_permille)
        } else {
            reasons.push(Reason::NoRoleFitsKnownBudgets);
            (None, 0)
        }
    };

    if let Some(role) = role {
        if coverage_permille < FULL_COVERAGE_PERMILLE {
            reasons.push(Reason::CoverageLimitedByKnownBudget);
        }
        if role != Role::FullValidator {
            reasons.push(Reason::NotAnEqualValidator);
            reasons.push(Reason::NoConsensusVoteClaim);
        }
    }
    reasons.push(Reason::UnknownCostsLabelledNotZero);

    let unknown_costs = match role {
        Some(role) => get(role).unknown_costs.clone(),
        None => {
            let mut all: Vec<&'static str> = Vec::new();
            for assessment in &assessments {
                for cost in &assessment.unknown_costs {
                    if !all.contains(cost) {
                        all.push(cost);
                    }
                }
            }
            all
        }
    };

    Ok(Recommendation {
        role,
        coverage_permille,
        target_tps,
        machine: *machine,
        assumptions: *assumptions,
        verdict: if role.is_some() {
            Verdict::ConditionalOnUnknownCosts
        } else {
            Verdict::NoRoleFitsKnownBudgets
        },
        reasons,
        unknown_costs,
        assessments,
    })
}

// ---------------------------------------------------------------------
// Joining flow: hardware -> role -> capped coverage -> challenge
// schedule -> status proof fields. Local model only; see module docs.
// ---------------------------------------------------------------------

/// Bound on scheduled challenges per epoch, so a plan cannot force
/// unbounded allocation. Stated policy bound, not a measurement.
pub const MAX_CHALLENGES_PER_EPOCH: u64 = 10_000;
/// Default replication target: each chunk covered 3 times.
pub const DEFAULT_DESIRED_REPLICATION: u64 = 3;
/// Default cap on credited copies per chunk (matches the
/// replication-cap idea in `contribution.rs`).
pub const DEFAULT_REPLICATION_CAP: u64 = 3;
/// Default anti-concentration cap: one operator covers at most
/// 250 permille (25%) of the stream in the joining plan, however
/// big its machine is. Policy, not a measurement.
pub const DEFAULT_MAX_COVERAGE_PER_OPERATOR_PERMILLE: u64 = 250;
/// Default stream split for challenge accounting: 1,000 chunks per
/// epoch, so 1 permille of coverage is exactly 1 chunk.
pub const DEFAULT_CHUNKS_PER_EPOCH: u64 = 1_000;
/// Default epoch length for the challenge schedule: one day.
pub const DEFAULT_EPOCH_SECS: u64 = SECONDS_PER_DAY;
/// Default challenge budget per epoch; with the default chunk
/// count this caps coverage at the same 250 permille as
/// [`DEFAULT_MAX_COVERAGE_PER_OPERATOR_PERMILLE`].
pub const DEFAULT_MAX_CHALLENGES_PER_EPOCH: u64 = 250;

/// Status proof fields a joining operator must publish each epoch.
/// The field definitions and validation live in
/// `operator_status::StatusProofFields`; names are duplicated here
/// because this file is standalone. Presence of fields is not
/// proof: credit still needs receipts checked against canonical
/// roots, and a present signature is not a verified signature.
pub const REQUIRED_STATUS_PROOF_FIELDS: &[&str] = &[
    "operator_id",
    "epoch",
    "role",
    "coverage_permille",
    "assignment_seed_commitment",
    "work_key_commitment",
    "challenged_receipts",
    "submitted_receipts",
    "checked_receipts",
    "state_root",
    "expected_root_at_height",
    "slot",
    "batches_applied",
    "evidence_grade",
    "signer_fingerprint",
    "signature_present",
];

/// Caps the autopilot must stay inside when choosing coverage and
/// replication. Every cap is caller policy, stated not hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinCaps {
    /// Anti-concentration cap on this operator's coverage,
    /// 1..=1000 permille.
    pub max_coverage_permille_per_operator: u64,
    /// Maximum credited copies of the same chunk; chosen
    /// replication never exceeds this.
    pub replication_cap: u64,
    /// Maximum receipt challenges this operator accepts per epoch,
    /// 1..=[`MAX_CHALLENGES_PER_EPOCH`]. This also caps coverage:
    /// `floor(max_challenges * 1000 / chunks_per_epoch)` permille.
    pub max_challenges_per_epoch: u64,
}

impl JoinCaps {
    pub fn illustrative_defaults() -> Self {
        Self {
            max_coverage_permille_per_operator: DEFAULT_MAX_COVERAGE_PER_OPERATOR_PERMILLE,
            replication_cap: DEFAULT_REPLICATION_CAP,
            max_challenges_per_epoch: DEFAULT_MAX_CHALLENGES_PER_EPOCH,
        }
    }
}

/// What the network still needs, as reported by the caller. This
/// module cannot measure the network; existing coverage is an
/// input, and a wrong input gives a wrong gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkNeed {
    /// Copies of each chunk the network wants (e.g. 3).
    pub desired_replication: u64,
    /// Sum of existing operators' coverage permille (replicated
    /// coverage: 3000 = the stream covered 3 times over, assuming
    /// assignments partition without overlap waste).
    pub existing_replicated_coverage_permille: u64,
    /// Stream split into this many chunks per epoch.
    pub chunks_per_epoch: u64,
    /// Epoch length in seconds; challenges are spread over it.
    pub epoch_secs: u64,
}

impl NetworkNeed {
    pub fn illustrative_defaults() -> Self {
        Self {
            desired_replication: DEFAULT_DESIRED_REPLICATION,
            existing_replicated_coverage_permille: 0,
            chunks_per_epoch: DEFAULT_CHUNKS_PER_EPOCH,
            epoch_secs: DEFAULT_EPOCH_SECS,
        }
    }
}

/// One joining request: measured hardware plus caps and need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinRequest {
    /// Operator-chosen seed for the deterministic challenge timing
    /// offset. Timing only; chunk assignment is not self-selected
    /// (see `contribution::assign_chunk_challenges`).
    pub operator_seed: u64,
    pub epoch: u64,
    pub target_tps: u64,
    pub machine: MeasuredMachine,
    pub assumptions: AutopilotAssumptions,
    pub caps: JoinCaps,
    pub network: NetworkNeed,
}

/// Steps of the joining flow, in order. A standby plan stops after
/// the replication-gap check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinStep {
    MeasureHardware,
    SelectRoleByHardware,
    CheckReplicationGap,
    SetCoverageTargetWithinCaps,
    ReceiveChallengeSchedule,
    PublishStatusProofFields,
    SubmitReceiptsForChecking,
    StandbyReplicationTargetMet,
}

impl JoinStep {
    pub fn code(self) -> &'static str {
        match self {
            Self::MeasureHardware => "measure_hardware",
            Self::SelectRoleByHardware => "select_role_by_hardware",
            Self::CheckReplicationGap => "check_replication_gap",
            Self::SetCoverageTargetWithinCaps => "set_coverage_target_within_caps",
            Self::ReceiveChallengeSchedule => "receive_challenge_schedule",
            Self::PublishStatusProofFields => "publish_status_proof_fields",
            Self::SubmitReceiptsForChecking => "submit_receipts_for_checking",
            Self::StandbyReplicationTargetMet => "standby_replication_target_met",
        }
    }
}

/// Machine-readable reasons for a joining plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinReason {
    HardwareRoleSelected,
    CoverageLimitedByHardwareCeiling,
    CoverageLimitedByPerOperatorCap,
    CoverageLimitedByChallengeCap,
    CoverageLimitedByReplicationGap,
    ChallengeCapBelowOnePermille,
    ReplicationCappedBelowDesired,
    ReplicationTargetAlreadyMet,
    ValidatorSkippedCapOrGapBelowFullCoverage,
    BelowMinimumMeaningfulCoverage,
    NoRoleFitsKnownBudgets,
    NotAnEqualValidator,
    NoConsensusVoteClaim,
    UnknownCostsLabelledNotZero,
    ReceiptsNeedCanonicalRootCheckForCredit,
}

impl JoinReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::HardwareRoleSelected => "hardware_role_selected",
            Self::CoverageLimitedByHardwareCeiling => "coverage_limited_by_hardware_ceiling",
            Self::CoverageLimitedByPerOperatorCap => "coverage_limited_by_per_operator_cap",
            Self::CoverageLimitedByChallengeCap => "coverage_limited_by_challenge_cap",
            Self::CoverageLimitedByReplicationGap => "coverage_limited_by_replication_gap",
            Self::ChallengeCapBelowOnePermille => "challenge_cap_below_one_permille",
            Self::ReplicationCappedBelowDesired => "replication_capped_below_desired",
            Self::ReplicationTargetAlreadyMet => "replication_target_already_met",
            Self::ValidatorSkippedCapOrGapBelowFullCoverage => {
                "validator_skipped_cap_or_gap_below_full_coverage"
            }
            Self::BelowMinimumMeaningfulCoverage => "below_minimum_meaningful_coverage",
            Self::NoRoleFitsKnownBudgets => "no_role_fits_known_budgets",
            Self::NotAnEqualValidator => "not_an_equal_validator",
            Self::NoConsensusVoteClaim => "no_consensus_vote_claim",
            Self::UnknownCostsLabelledNotZero => "unknown_costs_labelled_not_zero",
            Self::ReceiptsNeedCanonicalRootCheckForCredit => {
                "receipts_need_canonical_root_check_for_credit"
            }
        }
    }
}

/// How strong a joining plan is. There is no "proven" variant:
/// unknown costs and unchecked receipts remain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinVerdict {
    /// Join at the coverage target; known budgets fit with
    /// headroom, unknown costs are listed in the recommendation.
    ReadyConditionalOnUnknownCosts,
    /// Replication target already met; cover nothing this epoch
    /// rather than duplicating work beyond the cap.
    StandbyReplicationTargetMet,
    /// Caps squeeze coverage below the minimum meaningful level
    /// (or below 1 permille); joining now would be noise.
    BelowMinimumMeaningfulCoverage,
    /// No role fits the known budgets on this hardware.
    NoRoleFitsKnownBudgets,
}

/// One scheduled receipt challenge. Timing only: which chunk is
/// challenged comes from deterministic assignment, not from this
/// schedule and not from the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeSlot {
    pub index: u64,
    /// Seconds after epoch start when the challenge is issued.
    pub offset_secs: u64,
    /// Seconds the operator has to answer with a receipt.
    pub response_deadline_secs: u64,
    /// Evidence the receipt must carry for the chosen role.
    pub evidence: &'static str,
}

/// Deterministic challenge timing for one epoch: evenly spaced
/// slots with a seed-derived first offset, so operators do not all
/// answer at the same second. Deadline policy: one quarter of the
/// interval, at least 1 second (stated assumption).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeSchedule {
    pub epoch: u64,
    pub challenges_per_epoch: u64,
    pub interval_secs: u64,
    pub first_offset_secs: u64,
    pub response_deadline_secs: u64,
    pub slots: Vec<ChallengeSlot>,
}

/// The joining plan: role and coverage chosen inside every cap,
/// replication chosen inside its cap, the challenge schedule, and
/// the full hardware recommendation for audit.
#[derive(Debug, Clone, PartialEq)]
pub struct JoinPlan {
    pub verdict: JoinVerdict,
    /// `None` for standby / no-role / below-minimum plans: the
    /// operator covers nothing this epoch.
    pub role: Option<Role>,
    /// Hardware ceiling for the chosen role (or for the hardware
    /// recommendation when no role is chosen), permille.
    pub hardware_coverage_ceiling_permille: u64,
    /// Coverage to actually cover, permille. Never above the
    /// hardware ceiling, the per-operator cap, the challenge cap,
    /// or the replication gap. 0 unless verdict is Ready.
    pub coverage_target_permille: u64,
    /// Effective cap: min(per-operator cap, challenge cap).
    pub coverage_cap_permille: u64,
    pub desired_replication: u64,
    /// min(desired, replication cap).
    pub chosen_replication: u64,
    /// desired - chosen; non-zero means the cap, not the network,
    /// decided replication, and the shortfall is named.
    pub replication_shortfall: u64,
    pub existing_replicated_coverage_permille: u64,
    /// chosen_replication * 1000 - existing, floored at 0.
    pub replicated_coverage_gap_permille: u64,
    pub gap_after_joining_permille: u64,
    /// More operators like this one (same coverage target) needed
    /// to close the gap after this operator joins. `None` when
    /// this operator covers nothing and a gap remains.
    pub operators_still_needed_at_target: Option<u64>,
    pub schedule: Option<ChallengeSchedule>,
    pub steps: Vec<JoinStep>,
    pub reasons: Vec<JoinReason>,
    pub required_status_proof_fields: &'static [&'static str],
    pub recommendation: Recommendation,
}

fn evidence_for_role(role: Role) -> &'static str {
    match role {
        Role::FullValidator | Role::ReplayVerifier => {
            "re-executed chunk root checked against canonical root"
        }
        Role::StateDiffRelay => "relayed diff chunk bytes with producer root reference",
        Role::ArchiveIndexContributor => "archived shard chunk bytes with root reference",
        Role::LightClientWatcher => "observed root/finality evidence for watched accounts",
    }
}

/// SplitMix64 finalizer: deterministic timing offset only, not
/// cryptography and not assignment randomness.
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn validate_join(request: &JoinRequest) -> Result<()> {
    let caps = &request.caps;
    if !(1..=FULL_COVERAGE_PERMILLE).contains(&caps.max_coverage_permille_per_operator) {
        return Err(AutopilotError::InvalidJoinCap(
            "max_coverage_permille_per_operator outside 1..=1000",
        ));
    }
    if caps.replication_cap == 0 {
        return Err(AutopilotError::InvalidJoinCap(
            "replication_cap must be non-zero",
        ));
    }
    if caps.max_challenges_per_epoch == 0
        || caps.max_challenges_per_epoch > MAX_CHALLENGES_PER_EPOCH
    {
        return Err(AutopilotError::InvalidJoinCap(
            "max_challenges_per_epoch outside 1..=MAX_CHALLENGES_PER_EPOCH",
        ));
    }
    let network = &request.network;
    if network.desired_replication == 0 {
        return Err(AutopilotError::InvalidNetworkNeed(
            "desired_replication must be non-zero",
        ));
    }
    if network.chunks_per_epoch == 0 {
        return Err(AutopilotError::InvalidNetworkNeed(
            "chunks_per_epoch must be non-zero",
        ));
    }
    if network.epoch_secs == 0 {
        return Err(AutopilotError::InvalidNetworkNeed(
            "epoch_secs must be non-zero",
        ));
    }
    // At most one challenge per second, so every slot has a real
    // interval and deadline inside the epoch.
    if caps.max_challenges_per_epoch > network.epoch_secs {
        return Err(AutopilotError::InvalidJoinCap(
            "max_challenges_per_epoch exceeds epoch_secs (at most one challenge per second)",
        ));
    }
    Ok(())
}

/// Plan how a small operator joins: role by hardware, coverage
/// target inside caps, replication inside its cap, deterministic
/// receipt-challenge schedule, and the status proof fields to
/// publish. Example: a 2-core machine at 100,000 TPS has a relay
/// hardware ceiling of 130 permille; with default caps it joins as
/// a relay at 130 permille, 130 challenges in a 1-day epoch, and
/// 23 more operators like it close a 3x replication gap from zero.
/// With a 100 permille per-operator cap it joins at 100 permille
/// and 29 more are needed. Caps never create a partial validator
/// and never raise coverage above the hardware ceiling.
pub fn plan_join(request: &JoinRequest) -> Result<JoinPlan> {
    validate_join(request)?;
    let recommendation = recommend(&request.machine, request.target_tps, &request.assumptions)?;
    let caps = &request.caps;
    let network = &request.network;
    let minimum = request.assumptions.minimum_meaningful_coverage_permille;

    let chosen_replication = network.desired_replication.min(caps.replication_cap);
    let replication_shortfall = network.desired_replication - chosen_replication;
    let target_replicated = mul(
        chosen_replication,
        FULL_COVERAGE_PERMILLE,
        "replication target",
    )?;
    let gap = target_replicated.saturating_sub(network.existing_replicated_coverage_permille);

    // Challenge budget as a coverage cap: covering C permille of
    // `chunks` chunks needs ceil(chunks*C/1000) challenges, so the
    // largest C inside the budget is floor(max*1000/chunks).
    let challenge_cap = ((caps.max_challenges_per_epoch as u128 * 1_000)
        / network.chunks_per_epoch as u128)
        .min(FULL_COVERAGE_PERMILLE as u128) as u64;
    let coverage_cap = caps.max_coverage_permille_per_operator.min(challenge_cap);

    let mut reasons = vec![JoinReason::HardwareRoleSelected];
    if replication_shortfall > 0 {
        reasons.push(JoinReason::ReplicationCappedBelowDesired);
    }
    if challenge_cap == 0 {
        reasons.push(JoinReason::ChallengeCapBelowOnePermille);
    }

    let hardware_ceiling_of = |role: Role| recommendation.assessment(role).max_coverage_permille;
    let validator_ceiling = hardware_ceiling_of(Role::FullValidator);
    // A validator joins only at exactly full coverage: ceiling,
    // caps, and gap must all allow 1000 permille.
    let validator_can_join = validator_ceiling >= FULL_COVERAGE_PERMILLE
        && coverage_cap >= FULL_COVERAGE_PERMILLE
        && gap >= FULL_COVERAGE_PERMILLE;
    if validator_ceiling >= FULL_COVERAGE_PERMILLE && !validator_can_join && gap > 0 {
        reasons.push(JoinReason::ValidatorSkippedCapOrGapBelowFullCoverage);
    }

    // Candidate (role, target) in priority order. Sampled roles
    // must reach the minimum meaningful coverage to beat the light
    // watcher, mirroring `recommend`.
    let candidate = |role: Role| -> u64 { hardware_ceiling_of(role).min(coverage_cap).min(gap) };
    let sampled = [
        Role::ReplayVerifier,
        Role::StateDiffRelay,
        Role::ArchiveIndexContributor,
    ];
    let chosen: Option<(Role, u64)> = if gap == 0 {
        None
    } else if validator_can_join {
        Some((Role::FullValidator, FULL_COVERAGE_PERMILLE))
    } else if let Some(role) = sampled.iter().copied().find(|r| candidate(*r) >= minimum) {
        Some((role, candidate(role)))
    } else if candidate(Role::LightClientWatcher) >= 1 {
        Some((
            Role::LightClientWatcher,
            candidate(Role::LightClientWatcher),
        ))
    } else {
        None
    };

    let (verdict, role, coverage_target, hardware_ceiling) = match chosen {
        Some((role, target)) => (
            JoinVerdict::ReadyConditionalOnUnknownCosts,
            Some(role),
            target,
            hardware_ceiling_of(role),
        ),
        None if gap == 0 => {
            reasons.push(JoinReason::ReplicationTargetAlreadyMet);
            (
                JoinVerdict::StandbyReplicationTargetMet,
                None,
                0,
                recommendation.coverage_permille,
            )
        }
        None if recommendation.role.is_none() => {
            reasons.push(JoinReason::NoRoleFitsKnownBudgets);
            (
                JoinVerdict::NoRoleFitsKnownBudgets,
                None,
                0,
                recommendation.coverage_permille,
            )
        }
        None => {
            reasons.push(JoinReason::BelowMinimumMeaningfulCoverage);
            (
                JoinVerdict::BelowMinimumMeaningfulCoverage,
                None,
                0,
                recommendation.coverage_permille,
            )
        }
    };

    if let Some(role) = role {
        // Name every constraint that binds the target.
        if coverage_target == hardware_ceiling && coverage_target < FULL_COVERAGE_PERMILLE {
            reasons.push(JoinReason::CoverageLimitedByHardwareCeiling);
        }
        if coverage_target == caps.max_coverage_permille_per_operator
            && coverage_target < hardware_ceiling
        {
            reasons.push(JoinReason::CoverageLimitedByPerOperatorCap);
        }
        if coverage_target == challenge_cap && coverage_target < hardware_ceiling {
            reasons.push(JoinReason::CoverageLimitedByChallengeCap);
        }
        if coverage_target == gap && coverage_target < hardware_ceiling {
            reasons.push(JoinReason::CoverageLimitedByReplicationGap);
        }
        if role != Role::FullValidator {
            reasons.push(JoinReason::NotAnEqualValidator);
            reasons.push(JoinReason::NoConsensusVoteClaim);
        }
        reasons.push(JoinReason::ReceiptsNeedCanonicalRootCheckForCredit);
    }
    reasons.push(JoinReason::UnknownCostsLabelledNotZero);

    let gap_after = gap.saturating_sub(coverage_target);
    let operators_still_needed = if gap_after == 0 {
        Some(0)
    } else if coverage_target > 0 {
        Some(gap_after.div_ceil(coverage_target))
    } else {
        None
    };

    let schedule = match (verdict, role) {
        (JoinVerdict::ReadyConditionalOnUnknownCosts, Some(role)) => {
            // ceil(chunks * target / 1000), inside the challenge
            // budget by construction of `challenge_cap`. Checked
            // rather than asserted: a truncating cast here would
            // silently schedule a different number of challenges
            // than the coverage target requires.
            let challenges_wide =
                (network.chunks_per_epoch as u128 * coverage_target as u128).div_ceil(1_000);
            let challenges = u64::try_from(challenges_wide)
                .ok()
                .filter(|&n| (1..=caps.max_challenges_per_epoch).contains(&n))
                .ok_or(AutopilotError::Overflow("challenges per epoch"))?;
            let interval = network.epoch_secs / challenges;
            let deadline = (interval / 4).max(1);
            // First offset in `0..=interval - deadline`, so even the
            // last slot's response deadline ends inside the epoch:
            // last offset + deadline <= (n-1)*interval +
            // (interval - deadline) + deadline = n*interval <=
            // epoch_secs. (`interval >= 1` because challenges <=
            // max_challenges <= epoch_secs; deadline <= interval,
            // so the modulus is at least 1.)
            let first_offset =
                splitmix64(request.operator_seed ^ request.epoch.wrapping_mul(0x9e37_79b9))
                    % (interval - deadline + 1);
            let slots = (0..challenges)
                .map(|index| ChallengeSlot {
                    index,
                    offset_secs: first_offset + index * interval,
                    response_deadline_secs: deadline,
                    evidence: evidence_for_role(role),
                })
                .collect();
            Some(ChallengeSchedule {
                epoch: request.epoch,
                challenges_per_epoch: challenges,
                interval_secs: interval,
                first_offset_secs: first_offset,
                response_deadline_secs: deadline,
                slots,
            })
        }
        _ => None,
    };

    let steps = if verdict == JoinVerdict::StandbyReplicationTargetMet {
        vec![
            JoinStep::MeasureHardware,
            JoinStep::SelectRoleByHardware,
            JoinStep::CheckReplicationGap,
            JoinStep::StandbyReplicationTargetMet,
        ]
    } else if verdict == JoinVerdict::ReadyConditionalOnUnknownCosts {
        vec![
            JoinStep::MeasureHardware,
            JoinStep::SelectRoleByHardware,
            JoinStep::CheckReplicationGap,
            JoinStep::SetCoverageTargetWithinCaps,
            JoinStep::ReceiveChallengeSchedule,
            JoinStep::PublishStatusProofFields,
            JoinStep::SubmitReceiptsForChecking,
        ]
    } else {
        vec![
            JoinStep::MeasureHardware,
            JoinStep::SelectRoleByHardware,
            JoinStep::CheckReplicationGap,
            JoinStep::SetCoverageTargetWithinCaps,
        ]
    };

    Ok(JoinPlan {
        verdict,
        role,
        hardware_coverage_ceiling_permille: hardware_ceiling,
        coverage_target_permille: coverage_target,
        coverage_cap_permille: coverage_cap,
        desired_replication: network.desired_replication,
        chosen_replication,
        replication_shortfall,
        existing_replicated_coverage_permille: network.existing_replicated_coverage_permille,
        replicated_coverage_gap_permille: gap,
        gap_after_joining_permille: gap_after,
        operators_still_needed_at_target: operators_still_needed,
        schedule,
        steps,
        reasons,
        required_status_proof_fields: REQUIRED_STATUS_PROOF_FIELDS,
        recommendation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1_073_741_824;
    /// Mbit/s to bytes/sec (decimal Mbit, as in `operator_cost.rs`).
    fn mbit(mbit_per_sec: u64) -> u64 {
        mbit_per_sec * 1_000_000 / 8
    }

    fn two_core() -> MeasuredMachine {
        MeasuredMachine {
            cores: 2,
            ram_bytes: 4 * GIB,
            disk_usable_bytes: 500_000_000_000,
            link_bytes_per_sec: mbit(100),
        }
    }

    fn four_core() -> MeasuredMachine {
        MeasuredMachine {
            cores: 4,
            ram_bytes: 8 * GIB,
            disk_usable_bytes: 1_000_000_000_000,
            link_bytes_per_sec: mbit(100),
        }
    }

    fn big_machine() -> MeasuredMachine {
        MeasuredMachine {
            cores: 64,
            ram_bytes: 256 * GIB,
            disk_usable_bytes: 20_000_000_000_000,
            link_bytes_per_sec: mbit(10_000),
        }
    }

    #[test]
    fn two_core_at_100k_tps_relays_a_sample_never_validates() {
        let rec = recommend(&two_core(), 100_000, &AutopilotAssumptions::illustrative()).unwrap();
        // Link-limited relay: usable link 12.5 MB/s / 1.5 headroom
        // over 64 MB/s full relay demand = 130 permille.
        assert_eq!(rec.role, Some(Role::StateDiffRelay));
        assert_eq!(rec.coverage_permille, 130);
        assert_eq!(rec.verdict, Verdict::ConditionalOnUnknownCosts);
        assert!(
            rec.reasons
                .contains(&Reason::FullValidatorRejectedKnownBudgetInsufficient)
        );
        assert!(rec.reasons.contains(&Reason::NotAnEqualValidator));
        assert!(rec.reasons.contains(&Reason::NoConsensusVoteClaim));
        assert!(rec.reasons.contains(&Reason::SafetyHeadroomApplied));
        // Validator and replay are blocked by fixed state RAM
        // (39.6 GB x 1.5 headroom >> 4 GiB) at any coverage.
        for role in [Role::FullValidator, Role::ReplayVerifier] {
            let a = rec.assessment(role);
            assert_eq!(a.max_coverage_permille, 0, "{role:?}");
            assert_eq!(a.limiting_factor, Some(LimitingFactor::Ram));
            assert!(a.reasons.contains(&Reason::CpuLimitsCoverage));
        }
        let relay = rec.assessment(Role::StateDiffRelay);
        assert_eq!(relay.limiting_factor, Some(LimitingFactor::Bandwidth));
        // Relay CPU is unknown, labelled, not zero.
        assert_eq!(relay.cpu_cores_exact_at_full_coverage, None);
        assert!(rec.unknown_costs.contains(&"relay_cpu_unmeasured"));
        assert!(
            rec.unknown_costs
                .contains(&"per_core_speed_vs_bench_machine_unmeasured")
        );
    }

    #[test]
    fn four_core_at_10k_tps_relays_full_stream_never_validates() {
        let rec = recommend(&four_core(), 10_000, &AutopilotAssumptions::illustrative()).unwrap();
        // Full relay demand 6.4 MB/s fits the 100 Mbit/s link with
        // headroom; validator/replay still fail state RAM, and the
        // validator also fails CPU with headroom (3.10 exact cores
        // x 1.5 = 4.64 > 4 cores, ceiling 861 permille).
        assert_eq!(rec.role, Some(Role::StateDiffRelay));
        assert_eq!(rec.coverage_permille, FULL_COVERAGE_PERMILLE);
        let validator = rec.assessment(Role::FullValidator);
        assert_eq!(validator.max_coverage_permille, 0);
        assert!(validator.reasons.contains(&Reason::CpuLimitsCoverage));
        assert!(
            validator
                .reasons
                .contains(&Reason::RamExceedsMachineWithHeadroom)
        );
        assert!(
            rec.reasons
                .contains(&Reason::FullValidatorRejectedKnownBudgetInsufficient)
        );

        // Same machine at 100k TPS: still never a validator, and
        // relay coverage drops to the same link ceiling as 2-core.
        let rec = recommend(&four_core(), 100_000, &AutopilotAssumptions::illustrative()).unwrap();
        assert_eq!(rec.role, Some(Role::StateDiffRelay));
        assert_eq!(rec.coverage_permille, 130);
    }

    #[test]
    fn big_machine_at_100k_tps_is_conditional_validator_candidate() {
        let rec = recommend(
            &big_machine(),
            100_000,
            &AutopilotAssumptions::illustrative(),
        )
        .unwrap();
        assert_eq!(rec.role, Some(Role::FullValidator));
        assert_eq!(rec.coverage_permille, FULL_COVERAGE_PERMILLE);
        assert_eq!(rec.assessment(Role::FullValidator).limiting_factor, None);
        assert!(
            rec.reasons
                .contains(&Reason::FullValidatorKnownBudgetsFitWithHeadroom)
        );
        assert!(!rec.reasons.contains(&Reason::NotAnEqualValidator));
        // Still conditional: egress, consensus CPU, and stake are
        // unknown/unchecked, so this is not a proven validator.
        assert_eq!(rec.verdict, Verdict::ConditionalOnUnknownCosts);
        for cost in [
            "validator_egress_unmodelled",
            "consensus_and_voting_cpu_unmeasured",
            "stake_eligibility_not_checked",
        ] {
            assert!(rec.unknown_costs.contains(&cost), "{cost}");
        }

        // Same big machine on a tiny link: bandwidth alone rejects
        // the validator; CPU/RAM/disk sufficiency does not rescue it.
        let mut throttled = big_machine();
        throttled.link_bytes_per_sec = mbit(10);
        let rec = recommend(&throttled, 100_000, &AutopilotAssumptions::illustrative()).unwrap();
        assert_ne!(rec.role, Some(Role::FullValidator));
        assert!(
            rec.assessment(Role::FullValidator)
                .reasons
                .contains(&Reason::BandwidthLimitsCoverage)
        );
    }

    #[test]
    fn headroom_factor_alone_can_reject_the_validator() {
        // 32 cores / 256 GiB / 20 TB / 10 Gbit/s at 100k TPS: exact
        // pipeline demand is 30.95 cores, so it fits with no
        // headroom but not with the default 1.5x factor.
        let machine = MeasuredMachine {
            cores: 32,
            ..big_machine()
        };
        let rec = recommend(&machine, 100_000, &AutopilotAssumptions::illustrative()).unwrap();
        assert_eq!(rec.role, Some(Role::ReplayVerifier));
        // floor(32 x 12_923 x 10^6 / (4 x 100_000 x 1500)) = 689.
        assert_eq!(rec.coverage_permille, 689);
        assert_eq!(
            rec.assessment(Role::ReplayVerifier).limiting_factor,
            Some(LimitingFactor::Cpu)
        );
        assert!(
            rec.reasons
                .contains(&Reason::FullValidatorRejectedKnownBudgetInsufficient)
        );

        // Removing headroom (factor 1000, explicitly stated) flips
        // the same machine to a validator candidate: the factor is
        // what was protecting the recommendation.
        let rec = recommend(
            &machine,
            100_000,
            &AutopilotAssumptions::illustrative().with_headroom_factor_permille(1_000),
        )
        .unwrap();
        assert_eq!(rec.role, Some(Role::FullValidator));
        assert_eq!(rec.coverage_permille, FULL_COVERAGE_PERMILLE);
    }

    #[test]
    fn tiny_link_falls_back_to_light_client_watcher() {
        // 2-core machine on a 1 Mbit/s link at 100k TPS: relay
        // ceiling is 1 permille, below the 10 permille minimum, and
        // archive is 0; the 10 kB/s light evidence stream fits full
        // coverage with headroom.
        let mut machine = two_core();
        machine.link_bytes_per_sec = mbit(1);
        let rec = recommend(&machine, 100_000, &AutopilotAssumptions::illustrative()).unwrap();
        assert_eq!(rec.role, Some(Role::LightClientWatcher));
        assert_eq!(rec.coverage_permille, FULL_COVERAGE_PERMILLE);
        assert_eq!(
            rec.assessment(Role::StateDiffRelay).max_coverage_permille,
            1
        );
        assert_eq!(
            rec.assessment(Role::ArchiveIndexContributor)
                .max_coverage_permille,
            0
        );
        assert!(
            rec.reasons
                .contains(&Reason::SampledRolesBelowMinimumMeaningfulCoverage)
        );
        assert!(rec.reasons.contains(&Reason::NotAnEqualValidator));
        assert!(rec.unknown_costs.contains(&"light_client_cpu_unmeasured"));
        assert_eq!(rec.verdict, Verdict::ConditionalOnUnknownCosts);
    }

    #[test]
    fn no_role_and_invalid_inputs_are_honest_errors() {
        // Almost no RAM, disk, or link: buffer RAM blocks relay and
        // light, state RAM blocks validator/replay, bandwidth and
        // disk block archive. No role, coverage 0, unknowns kept.
        let machine = MeasuredMachine {
            cores: 1,
            ram_bytes: 1_000_000,
            disk_usable_bytes: 1_000_000,
            link_bytes_per_sec: 1_000,
        };
        let rec = recommend(&machine, 100_000, &AutopilotAssumptions::illustrative()).unwrap();
        assert_eq!(rec.role, None);
        assert_eq!(rec.coverage_permille, 0);
        assert_eq!(rec.verdict, Verdict::NoRoleFitsKnownBudgets);
        assert!(rec.reasons.contains(&Reason::NoRoleFitsKnownBudgets));
        assert!(!rec.unknown_costs.is_empty());
        assert_eq!(rec.assessments.len(), 5);

        let assumptions = AutopilotAssumptions::illustrative();
        assert_eq!(
            recommend(&two_core(), 0, &assumptions).unwrap_err(),
            AutopilotError::ZeroTarget
        );
        let mut zero_cores = two_core();
        zero_cores.cores = 0;
        assert_eq!(
            recommend(&zero_cores, 1_000, &assumptions).unwrap_err(),
            AutopilotError::ZeroMachineField("cores")
        );
        assert_eq!(
            recommend(
                &two_core(),
                1_000,
                &assumptions.with_headroom_factor_permille(999)
            )
            .unwrap_err(),
            AutopilotError::InvalidHeadroomFactorPermille(999)
        );
        let mut bad_minimum = assumptions;
        bad_minimum.minimum_meaningful_coverage_permille = 0;
        assert!(matches!(
            recommend(&two_core(), 1_000, &bad_minimum),
            Err(AutopilotError::InvalidMinimumCoveragePermille(0))
        ));
        // Overflow is an error, not a panic or a wrapped budget.
        assert!(matches!(
            recommend(&big_machine(), u64::MAX, &assumptions),
            Err(AutopilotError::Overflow(_))
        ));
    }
    fn join_request(machine: MeasuredMachine) -> JoinRequest {
        JoinRequest {
            operator_seed: 42,
            epoch: 7,
            target_tps: 100_000,
            machine,
            assumptions: AutopilotAssumptions::illustrative(),
            caps: JoinCaps::illustrative_defaults(),
            network: NetworkNeed::illustrative_defaults(),
        }
    }

    #[test]
    fn join_two_core_at_100k_relay_target_schedule_and_operators_needed() {
        // Hardware ceiling 130 permille (link-limited relay) is
        // inside default caps (250 permille / 250 challenges), so
        // the target is the ceiling. 3x replication from zero:
        // gap 3000, after joining 2870, ceil(2870/130) = 23 more
        // operators like this one (24 total).
        let plan = plan_join(&join_request(two_core())).unwrap();
        assert_eq!(plan.verdict, JoinVerdict::ReadyConditionalOnUnknownCosts);
        assert_eq!(plan.role, Some(Role::StateDiffRelay));
        assert_eq!(plan.hardware_coverage_ceiling_permille, 130);
        assert_eq!(plan.coverage_target_permille, 130);
        assert_eq!(plan.coverage_cap_permille, 250);
        assert_eq!(plan.chosen_replication, 3);
        assert_eq!(plan.replication_shortfall, 0);
        assert_eq!(plan.replicated_coverage_gap_permille, 3_000);
        assert_eq!(plan.gap_after_joining_permille, 2_870);
        assert_eq!(plan.operators_still_needed_at_target, Some(23));
        assert!(
            plan.reasons
                .contains(&JoinReason::CoverageLimitedByHardwareCeiling)
        );
        assert!(plan.reasons.contains(&JoinReason::NotAnEqualValidator));
        assert_eq!(plan.steps.len(), 7);
        assert_eq!(plan.required_status_proof_fields.len(), 16);
        let schedule = plan.schedule.unwrap();
        assert_eq!(schedule.challenges_per_epoch, 130);
        assert_eq!(schedule.interval_secs, 664); // 86_400 / 130
        assert_eq!(schedule.response_deadline_secs, 166); // interval / 4
        assert_eq!(schedule.slots.len(), 130);
        assert!(schedule.first_offset_secs < schedule.interval_secs);
        assert!(schedule.slots.iter().all(|slot| slot.offset_secs < 86_400
            && slot.response_deadline_secs == 166
            && slot.evidence.contains("relayed diff")));
    }

    #[test]
    fn join_caps_bind_coverage_and_challenge_count() {
        // Per-operator cap 100 binds below the 130 ceiling:
        // 100 challenges, interval 864 s, deadline 216 s,
        // ceil(2900/100) = 29 more operators (30 total for 3x).
        let mut request = join_request(two_core());
        request.caps.max_coverage_permille_per_operator = 100;
        let plan = plan_join(&request).unwrap();
        assert_eq!(plan.coverage_target_permille, 100);
        assert!(
            plan.reasons
                .contains(&JoinReason::CoverageLimitedByPerOperatorCap)
        );
        assert_eq!(plan.operators_still_needed_at_target, Some(29));
        let schedule = plan.schedule.unwrap();
        assert_eq!(schedule.challenges_per_epoch, 100);
        assert_eq!(schedule.interval_secs, 864);
        assert_eq!(schedule.response_deadline_secs, 216);

        // Challenge budget 50 over 1,000 chunks caps coverage at
        // 50 permille even though the operator cap allows 100:
        // ceil(2950/50) = 59 more operators.
        request.caps.max_challenges_per_epoch = 50;
        let plan = plan_join(&request).unwrap();
        assert_eq!(plan.coverage_cap_permille, 50);
        assert_eq!(plan.coverage_target_permille, 50);
        assert!(
            plan.reasons
                .contains(&JoinReason::CoverageLimitedByChallengeCap)
        );
        assert_eq!(plan.operators_still_needed_at_target, Some(59));
        let schedule = plan.schedule.unwrap();
        assert_eq!(schedule.challenges_per_epoch, 50);
        assert_eq!(schedule.interval_secs, 1_728);
        assert_eq!(schedule.response_deadline_secs, 432);
    }

    #[test]
    fn join_replication_cap_gap_and_standby() {
        // Desired 5x but cap 3x: chosen 3, shortfall named, and
        // with 2900 already covered the gap is 100 permille, so
        // the relay joins at 100 (gap-limited), closing it.
        let mut request = join_request(two_core());
        request.network.desired_replication = 5;
        request.network.existing_replicated_coverage_permille = 2_900;
        let plan = plan_join(&request).unwrap();
        assert_eq!(plan.chosen_replication, 3);
        assert_eq!(plan.replication_shortfall, 2);
        assert!(
            plan.reasons
                .contains(&JoinReason::ReplicationCappedBelowDesired)
        );
        assert_eq!(plan.replicated_coverage_gap_permille, 100);
        assert_eq!(plan.coverage_target_permille, 100);
        assert!(
            plan.reasons
                .contains(&JoinReason::CoverageLimitedByReplicationGap)
        );
        assert_eq!(plan.operators_still_needed_at_target, Some(0));

        // Target already met: standby, zero coverage, no schedule,
        // rather than duplicating work beyond the cap.
        request.network.existing_replicated_coverage_permille = 3_000;
        let plan = plan_join(&request).unwrap();
        assert_eq!(plan.verdict, JoinVerdict::StandbyReplicationTargetMet);
        assert_eq!(plan.role, None);
        assert_eq!(plan.coverage_target_permille, 0);
        assert!(plan.schedule.is_none());
        assert_eq!(plan.operators_still_needed_at_target, Some(0));
        assert_eq!(
            plan.steps.last(),
            Some(&JoinStep::StandbyReplicationTargetMet)
        );
    }

    #[test]
    fn join_never_caps_a_validator_into_a_partial_validator() {
        // Big machine could validate at 100k TPS, but the default
        // 250 permille cap must not make a 25% validator: it falls
        // through to sampled replay at the cap instead.
        let plan = plan_join(&join_request(big_machine())).unwrap();
        assert_eq!(plan.role, Some(Role::ReplayVerifier));
        assert_eq!(plan.coverage_target_permille, 250);
        assert!(
            plan.reasons
                .contains(&JoinReason::ValidatorSkippedCapOrGapBelowFullCoverage)
        );
        assert!(plan.reasons.contains(&JoinReason::NotAnEqualValidator));

        // Only with cap, challenge budget, and gap all allowing
        // full coverage does the validator join, at exactly 1000.
        let mut request = join_request(big_machine());
        request.caps.max_coverage_permille_per_operator = 1_000;
        request.caps.max_challenges_per_epoch = 1_000;
        let plan = plan_join(&request).unwrap();
        assert_eq!(plan.role, Some(Role::FullValidator));
        assert_eq!(plan.coverage_target_permille, FULL_COVERAGE_PERMILLE);
        let schedule = plan.schedule.unwrap();
        assert_eq!(schedule.challenges_per_epoch, 1_000);
        assert_eq!(schedule.interval_secs, 86);
        assert_eq!(schedule.response_deadline_secs, 21);
    }

    #[test]
    fn join_schedule_is_deterministic_and_inputs_are_validated() {
        let first = plan_join(&join_request(two_core())).unwrap();
        let second = plan_join(&join_request(two_core())).unwrap();
        assert_eq!(first.schedule, second.schedule);
        let schedule = first.schedule.unwrap();
        assert!(
            schedule
                .slots
                .windows(2)
                .all(|pair| pair[1].offset_secs - pair[0].offset_secs == schedule.interval_secs)
        );

        let mut bad = join_request(two_core());
        bad.caps.max_coverage_permille_per_operator = 0;
        assert!(matches!(
            plan_join(&bad),
            Err(AutopilotError::InvalidJoinCap(_))
        ));
        let mut bad = join_request(two_core());
        bad.caps.replication_cap = 0;
        assert!(matches!(
            plan_join(&bad),
            Err(AutopilotError::InvalidJoinCap(_))
        ));
        let mut bad = join_request(two_core());
        bad.network.desired_replication = 0;
        assert!(matches!(
            plan_join(&bad),
            Err(AutopilotError::InvalidNetworkNeed(_))
        ));
        let mut bad = join_request(two_core());
        bad.network.chunks_per_epoch = 0;
        assert!(matches!(
            plan_join(&bad),
            Err(AutopilotError::InvalidNetworkNeed(_))
        ));
        // More challenges than seconds in the epoch is refused.
        let mut bad = join_request(two_core());
        bad.network.epoch_secs = 100;
        assert!(matches!(
            plan_join(&bad),
            Err(AutopilotError::InvalidJoinCap(_))
        ));
    }

    #[test]
    fn join_no_role_and_challenge_cap_below_one_permille_are_honest() {
        let tiny = MeasuredMachine {
            cores: 1,
            ram_bytes: 1_000_000,
            disk_usable_bytes: 1_000_000,
            link_bytes_per_sec: 1_000,
        };
        let plan = plan_join(&join_request(tiny)).unwrap();
        assert_eq!(plan.verdict, JoinVerdict::NoRoleFitsKnownBudgets);
        assert_eq!(plan.role, None);
        assert_eq!(plan.coverage_target_permille, 0);
        assert!(plan.schedule.is_none());
        assert_eq!(plan.operators_still_needed_at_target, None);

        // 10 challenges over 100,000 chunks is below 1 permille of
        // coverage: below minimum, not a pretend join.
        let mut request = join_request(two_core());
        request.network.chunks_per_epoch = 100_000;
        request.caps.max_challenges_per_epoch = 10;
        let plan = plan_join(&request).unwrap();
        assert_eq!(plan.verdict, JoinVerdict::BelowMinimumMeaningfulCoverage);
        assert_eq!(plan.coverage_cap_permille, 0);
        assert_eq!(plan.coverage_target_permille, 0);
        assert!(
            plan.reasons
                .contains(&JoinReason::ChallengeCapBelowOnePermille)
        );
        assert!(plan.schedule.is_none());
    }

    #[test]
    fn extreme_headroom_and_target_cannot_wrap_into_a_validator() {
        // Individually valid u64 extremes whose ceiling denominators
        // overflow u128 if multiplied naively: a wrapped denominator
        // would inflate coverage to full and recommend a validator.
        // Saturation must instead drive coverage to zero / no role,
        // never panic (debug) or wrap (release).
        let mut assumptions = AutopilotAssumptions::illustrative();
        assumptions.wire_bytes_per_tx = 1;
        assumptions.diff_bytes_per_tx = 1;
        assumptions.retained_bytes_per_tx = 1;
        assumptions.egress_copies = 0;
        assumptions.validator_retention_days = 0;
        assumptions.replay_retention_days = 0;
        assumptions.relay_retention_days = 0;
        assumptions.archive_retention_days = 0;
        assumptions.light_retention_days = 0;
        assumptions.safety_headroom_factor_permille = u64::MAX;
        let machine = MeasuredMachine {
            cores: u64::MAX,
            ram_bytes: u64::MAX,
            disk_usable_bytes: u64::MAX,
            link_bytes_per_sec: u64::MAX,
        };
        // At u64::MAX TPS the checked demand arithmetic refuses
        // outright; at the largest TPS whose disk demand does not
        // overflow, saturating ceilings drive coverage to zero.
        // Neither path may produce a validator.
        assert!(matches!(
            recommend(&machine, u64::MAX, &assumptions),
            Err(AutopilotError::Overflow(_))
        ));
        let rec = recommend(&machine, u64::MAX / SECONDS_PER_DAY, &assumptions).unwrap();
        assert_ne!(rec.role, Some(Role::FullValidator));
        assert_eq!(rec.coverage_permille, 0);
        assert_eq!(rec.role, None);
        for assessment in &rec.assessments {
            assert_eq!(assessment.max_coverage_permille, 0, "{assessment:?}");
        }
    }

    #[test]
    fn join_schedule_deadlines_stay_inside_the_epoch() {
        // Sweep seeds/epochs/chunk counts: every slot offset plus
        // its response deadline must end within the epoch, offsets
        // strictly increase, and the challenge count never exceeds
        // the cap. Includes tight epochs (interval 1..=4 s) where
        // the deadline equals the whole interval.
        for epoch_secs in [250u64, 251, 500, 1_000, 86_400] {
            for seed in [0u64, 1, 42, u64::MAX] {
                for epoch in [0u64, 7, u64::MAX] {
                    let mut request = join_request(two_core());
                    request.operator_seed = seed;
                    request.epoch = epoch;
                    request.network.epoch_secs = epoch_secs;
                    request.caps.max_challenges_per_epoch = epoch_secs.min(250);
                    let plan = plan_join(&request).unwrap();
                    let Some(schedule) = plan.schedule else {
                        continue;
                    };
                    assert!(schedule.challenges_per_epoch >= 1);
                    assert!(schedule.challenges_per_epoch <= request.caps.max_challenges_per_epoch);
                    assert_eq!(schedule.slots.len() as u64, schedule.challenges_per_epoch);
                    for slot in &schedule.slots {
                        assert!(
                            slot.offset_secs + slot.response_deadline_secs <= epoch_secs,
                            "epoch_secs={epoch_secs} seed={seed} epoch={epoch} slot={slot:?}"
                        );
                    }
                    assert!(
                        schedule
                            .slots
                            .windows(2)
                            .all(|pair| pair[1].offset_secs > pair[0].offset_secs)
                    );
                }
            }
        }
    }

    #[test]
    fn join_extreme_network_inputs_are_errors_or_standby_not_panics() {
        // Desired replication so large the replicated target
        // overflows: a named error, not a wrapped small gap.
        let mut request = join_request(two_core());
        request.network.desired_replication = u64::MAX;
        request.caps.replication_cap = u64::MAX;
        assert!(matches!(
            plan_join(&request),
            Err(AutopilotError::Overflow(_))
        ));
        // Existing coverage beyond any target: standby, zero target.
        let mut request = join_request(two_core());
        request.network.existing_replicated_coverage_permille = u64::MAX;
        let plan = plan_join(&request).unwrap();
        assert_eq!(plan.verdict, JoinVerdict::StandbyReplicationTargetMet);
        assert_eq!(plan.coverage_target_permille, 0);
        assert_eq!(plan.operators_still_needed_at_target, Some(0));
        // Huge chunk count with a small challenge budget: coverage
        // cap floors to zero permille, below-minimum verdict.
        let mut request = join_request(two_core());
        request.network.chunks_per_epoch = u64::MAX;
        let plan = plan_join(&request).unwrap();
        assert_eq!(plan.coverage_cap_permille, 0);
        assert_eq!(plan.verdict, JoinVerdict::BelowMinimumMeaningfulCoverage);
        assert!(plan.schedule.is_none());
    }
}
