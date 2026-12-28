//! Operator CLI/dashboard status: one local, honest status snapshot.
//!
//! In simple words: this is the screen an operator looks at to answer
//! "what am I running, how much of the stream do I cover, where am I,
//! how much work went through, what should it cost, and am I healthy?"
//! Example: a replay verifier covering 50 permille (5.0%) of a
//! 100,000 TPS stream shows its role, its state root, slot/batch
//! counters, the five-number counters with per-second rates, model
//! resource costs, and health flags (root agreement, lag, divergence).
//!
//! # Honesty rules (read before quoting any output)
//!
//! * This module renders a snapshot it is handed; it opens no sockets,
//!   contacts no validator, and makes no mainnet claim. The sample
//!   status is a deterministic demo fixture, labelled as such in both
//!   renderers, and its root is a hash of a demo string — not a real
//!   state root from any live network.
//! * Resource costs come from the `small_operator` / `operator_cost`
//!   models and keep their evidence labels: `model` numbers are
//!   arithmetic on measured rates plus stated assumptions, `unknown`
//!   means no measurement exists (rendered as unknown, never zero),
//!   and the only `measured` figures shown are the recorded local
//!   synthetic rates in `operator_cost::MEASURED_LOCAL_SYNTHETIC`.
//! * Only `Role::FullValidator` is a validator. A partial-coverage
//!   status is a replay/relay/archive/light contribution and is never
//!   presented as an equal validator; partial validator coverage is a
//!   validation error, matching `small_operator::budget`.
//! * Five numbers follow the cluster/pipeline definitions:
//!   `offered >= accepted >= executed >= committed >= finalized`.
//!   A snapshot that breaks that ordering is invalid and says so in
//!   both renderers instead of being silently displayed as healthy.
//! * Root agreement is only claimed when an expected root at the same
//!   height was supplied and matches. No expected root means
//!   `unknown`, not agreement. A lagging operator whose root matches
//!   at its own height is lagging, not divergent (same rule as
//!   `cluster::NodeFlag::Divergent`).
//! * Status proof fields ([`StatusProofFields`]) are the joining
//!   flow's published evidence shape: identity, epoch, role,
//!   coverage, assignment/work-key commitments, challenged /
//!   submitted / checked receipt counts, roots, position, evidence
//!   grade, and signer fields. Presence is not proof: this module
//!   verifies no signature and checks no root itself, self-reported
//!   receipts are never creditworthy, and credit (accounting only,
//!   no token/payout) still needs receipts checked against
//!   canonical roots as in `contribution.rs`.
//!
//! This file is std-only with no new dependencies. It is not wired
//! into `lib.rs` / the CLI by this change; the coordinator adds
//! `pub mod operator_status;` and a CLI subcommand that prints
//! [`sample_status`]`().render_text()` (or `render_json()` for
//! `--json`) until a real local node feeds it live counters.

use std::fmt;

use crate::hash::{sha256, to_hex};
use crate::operator_cost::MEASURED_LOCAL_SYNTHETIC;
use crate::small_operator::{
    BudgetInputs, Evidence, FULL_COVERAGE_PERMILLE, Role, RoleBudget, budget, role_profile,
};

/// Label attached to every rendered status.
pub const STATUS_LABEL: &str =
    "local operator status only: no sockets, no consensus, no mainnet claim";

/// JSON schema identifier emitted by [`OperatorStatus::render_json`].
pub const STATUS_JSON_SCHEMA: &str = "shc-operator-status/v1";

/// Maximum operator-name length in bytes.
pub const MAX_OPERATOR_NAME_LEN: usize = 128;
/// Maximum source-label length in bytes.
pub const MAX_SOURCE_LABEL_LEN: usize = 256;

/// Why a status snapshot is not internally consistent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorStatusError {
    /// Coverage must be in `1..=1000` permille.
    InvalidCoveragePermille(u64),
    /// A full validator must cover the full stream; partial coverage
    /// is a different role, not a small validator.
    PartialValidatorCoverage(u64),
    /// Five-number ordering `offered >= accepted >= executed >=
    /// committed >= finalized` was broken; names the first bad pair.
    FiveNumberOrdering(&'static str),
    /// The counting window must be non-zero to derive TPS.
    ZeroWindow,
    /// Current slot/batch is ahead of the reported tip.
    AheadOfTip(&'static str),
    /// More peers agree on the root than peers were counted.
    PeerAgreementExceedsTotal { agreeing: u64, total: u64 },
    /// A CPU estimate was negative or non-finite.
    InvalidCpuEstimate,
    /// Operator name must not be empty (it is shown on the dashboard).
    EmptyOperatorName,
    /// A display label (operator name / source label) is empty,
    /// whitespace-only, or over its length bound. Labels are shown
    /// to operators and copied into reports, so they are bounded
    /// like every other input.
    InvalidLabel(&'static str),
    /// Resource-cost fields contradict each other or their evidence
    /// labels (e.g. a CPU figure labelled unknown, or a disk total
    /// that is not growth x retention).
    InvalidResourceCosts(&'static str),
    /// A status proof field is structurally inconsistent.
    InvalidProofField(&'static str),
    /// Proof fields disagree with the status snapshot they claim
    /// to describe (role, coverage, root, or position).
    ProofMismatch(&'static str),
}

impl fmt::Display for OperatorStatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCoveragePermille(v) => {
                write!(f, "coverage {v} permille is outside 1..=1000")
            }
            Self::PartialValidatorCoverage(v) => write!(
                f,
                "full validator coverage must be 1000 permille, got {v}; partial coverage is a replay/relay/archive/light role, not a validator"
            ),
            Self::FiveNumberOrdering(pair) => {
                write!(f, "five-number ordering broken: {pair}")
            }
            Self::ZeroWindow => write!(f, "counting window must be non-zero"),
            Self::AheadOfTip(what) => write!(f, "{what} is ahead of the reported tip"),
            Self::PeerAgreementExceedsTotal { agreeing, total } => write!(
                f,
                "peers agreeing on root ({agreeing}) exceeds peers counted ({total})"
            ),
            Self::InvalidCpuEstimate => {
                write!(f, "cpu estimate must be finite and non-negative")
            }
            Self::EmptyOperatorName => write!(f, "operator name must not be empty"),
            Self::InvalidLabel(field) => write!(f, "invalid display label: {field}"),
            Self::InvalidResourceCosts(field) => {
                write!(f, "inconsistent resource costs: {field}")
            }
            Self::InvalidProofField(field) => {
                write!(f, "invalid status proof field: {field}")
            }
            Self::ProofMismatch(field) => {
                write!(f, "status proof fields disagree with snapshot: {field}")
            }
        }
    }
}

impl std::error::Error for OperatorStatusError {}

type Result<T> = std::result::Result<T, OperatorStatusError>;

/// Machine-readable role name (JSON / CLI flags).
pub fn role_label(role: Role) -> &'static str {
    match role {
        Role::FullValidator => "full_validator",
        Role::ReplayVerifier => "replay_verifier",
        Role::StateDiffRelay => "state_diff_relay",
        Role::ArchiveIndexContributor => "archive_index_contributor",
        Role::LightClientWatcher => "light_client_watcher",
    }
}

/// Human-readable role name (dashboard heading).
pub fn role_display_name(role: Role) -> &'static str {
    match role {
        Role::FullValidator => "Full validator",
        Role::ReplayVerifier => "Replay verifier",
        Role::StateDiffRelay => "State-diff relay",
        Role::ArchiveIndexContributor => "Archive/index contributor",
        Role::LightClientWatcher => "Light client watcher",
    }
}

/// Evidence label as shown to operators: `measured`, `model`, or
/// `unknown`. Unknown is never rendered as zero.
pub fn evidence_label(evidence: Evidence) -> &'static str {
    match evidence {
        Evidence::Measured => "measured",
        Evidence::Model => "model",
        Evidence::Unknown => "unknown",
    }
}

/// Five-number counters over a stated counting window, plus the TPS
/// rates derived from them. Definitions match `cluster.rs` /
/// `pipeline.rs`: offered = handed in, accepted = admitted,
/// executed = processed, committed = succeeded, finalized = committed
/// under the applicable (local/simulation) finality definition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FiveNumberCounters {
    pub offered: u64,
    pub accepted: u64,
    pub executed: u64,
    pub committed: u64,
    pub finalized: u64,
    /// Length of the window the counters were collected over.
    pub window_ms: u64,
}

impl FiveNumberCounters {
    fn tps(&self, count: u64) -> f64 {
        if self.window_ms == 0 {
            return 0.0;
        }
        count as f64 * 1_000.0 / self.window_ms as f64
    }

    pub fn offered_tps(&self) -> f64 {
        self.tps(self.offered)
    }
    pub fn accepted_tps(&self) -> f64 {
        self.tps(self.accepted)
    }
    pub fn executed_tps(&self) -> f64 {
        self.tps(self.executed)
    }
    pub fn committed_tps(&self) -> f64 {
        self.tps(self.committed)
    }
    pub fn finalized_tps(&self) -> f64 {
        self.tps(self.finalized)
    }

    /// The five `(name, count, tps)` rows in funnel order.
    pub fn rows(&self) -> [(&'static str, u64, f64); 5] {
        [
            ("offered", self.offered, self.offered_tps()),
            ("accepted", self.accepted, self.accepted_tps()),
            ("executed", self.executed, self.executed_tps()),
            ("committed", self.committed, self.committed_tps()),
            ("finalized", self.finalized, self.finalized_tps()),
        ]
    }

    pub fn validate(&self) -> Result<()> {
        if self.window_ms == 0 {
            return Err(OperatorStatusError::ZeroWindow);
        }
        for (pair, higher, lower) in [
            ("offered < accepted", self.offered, self.accepted),
            ("accepted < executed", self.accepted, self.executed),
            ("executed < committed", self.executed, self.committed),
            ("committed < finalized", self.committed, self.finalized),
        ] {
            if higher < lower {
                return Err(OperatorStatusError::FiveNumberOrdering(pair));
            }
        }
        Ok(())
    }
}

/// Resource costs for the status, each with its evidence label.
/// Built from a `small_operator::RoleBudget` via
/// [`ResourceCosts::from_role_budget`]; `None` always means unknown /
/// unmodelled, never zero.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResourceCosts {
    /// Stream rate the budget was computed at (target, not measured).
    pub target_tps: u64,
    /// Days of retained data the disk total covers.
    pub retention_days: u64,
    /// Signed-pipeline vCPU-equivalents for the covered fraction.
    /// `None` for relay/archive/light: no measured CPU rate exists.
    pub cpu_cores_exact: Option<f64>,
    pub cpu_cores_provisioned: Option<u64>,
    pub cpu_evidence: Evidence,
    /// RAM under stated assumptions; `None` = unknown (archive index).
    pub ram_bytes: Option<u64>,
    pub ram_evidence: Evidence,
    /// Disk growth before pruning/compaction. Model.
    pub disk_growth_bytes_per_day: u64,
    /// `disk_growth_bytes_per_day * retention_days`. Model.
    pub disk_total_for_retention_bytes: u64,
    pub disk_evidence: Evidence,
    pub bandwidth_ingress_bytes_per_sec: u64,
    /// `None` when egress is unmodelled (validator propagation/votes).
    pub bandwidth_egress_bytes_per_sec: Option<u64>,
    pub bandwidth_evidence: Evidence,
}

impl ResourceCosts {
    /// Convert a small-operator role budget, preserving its evidence
    /// labels. Disk/bandwidth in `RoleBudget` are model outputs (the
    /// budget type carries no evidence field for them), so they are
    /// labelled `Model` here; a `None` egress stays unknown.
    pub fn from_role_budget(budget: &RoleBudget, retention_days: u64) -> Self {
        Self {
            target_tps: budget.target_tps,
            retention_days,
            cpu_cores_exact: budget.cpu_pipeline_cores.map(|c| c.exact_cores),
            cpu_cores_provisioned: budget.cpu_pipeline_cores.map(|c| c.provisioned_cores),
            cpu_evidence: budget.cpu_evidence,
            ram_bytes: budget.ram_bytes,
            ram_evidence: budget.ram_evidence,
            disk_growth_bytes_per_day: budget.disk_growth_bytes_per_day,
            disk_total_for_retention_bytes: budget.disk_total_for_retention_bytes,
            disk_evidence: Evidence::Model,
            bandwidth_ingress_bytes_per_sec: budget.bandwidth_ingress_bytes_per_sec,
            bandwidth_egress_bytes_per_sec: budget.bandwidth_egress_bytes_per_sec,
            bandwidth_evidence: Evidence::Model,
        }
    }

    pub fn ingress_mbit_per_sec(&self) -> f64 {
        self.bandwidth_ingress_bytes_per_sec as f64 * 8.0 / 1_000_000.0
    }

    pub fn egress_mbit_per_sec(&self) -> Option<f64> {
        self.bandwidth_egress_bytes_per_sec
            .map(|b| b as f64 * 8.0 / 1_000_000.0)
    }

    /// Internal consistency of the cost figures and their evidence
    /// labels. A number labelled `unknown`, an unknown labelled
    /// `model`, a half-present CPU estimate, or a disk total that
    /// is not growth x retention would each let the dashboard
    /// state something its own inputs contradict.
    pub fn validate(&self) -> Result<()> {
        let invalid = OperatorStatusError::InvalidResourceCosts;
        if self.target_tps == 0 {
            return Err(invalid("target_tps must be non-zero"));
        }
        match (self.cpu_cores_exact, self.cpu_cores_provisioned) {
            (Some(exact), Some(_)) => {
                if !exact.is_finite() || exact < 0.0 {
                    return Err(OperatorStatusError::InvalidCpuEstimate);
                }
                if self.cpu_evidence == Evidence::Unknown {
                    return Err(invalid("cpu figure present but cpu_evidence is unknown"));
                }
            }
            (None, None) => {
                if self.cpu_evidence != Evidence::Unknown {
                    return Err(invalid("cpu unknown but cpu_evidence is not unknown"));
                }
            }
            _ => {
                return Err(invalid(
                    "cpu_cores_exact and cpu_cores_provisioned must both be present or both unknown",
                ));
            }
        }
        match self.ram_bytes {
            Some(0) => return Err(invalid("ram_bytes is zero")),
            Some(_) if self.ram_evidence == Evidence::Unknown => {
                return Err(invalid("ram figure present but ram_evidence is unknown"));
            }
            None if self.ram_evidence != Evidence::Unknown => {
                return Err(invalid("ram unknown but ram_evidence is not unknown"));
            }
            _ => {}
        }
        match self
            .disk_growth_bytes_per_day
            .checked_mul(self.retention_days)
        {
            Some(total) if total == self.disk_total_for_retention_bytes => {}
            _ => {
                return Err(invalid(
                    "disk_total_for_retention_bytes != disk_growth_bytes_per_day * retention_days",
                ));
            }
        }
        Ok(())
    }
}

/// Whether the operator's root agrees with the expected root at the
/// same height. `Unknown` means no expected root was supplied; it is
/// not agreement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootAgreement {
    Agrees,
    Disagrees,
    Unknown,
}

impl RootAgreement {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Agrees => "agrees",
            Self::Disagrees => "disagrees",
            Self::Unknown => "unknown",
        }
    }
}

/// Overall health, worst applicable level. `Divergent` outranks
/// `Lagging`; `Unknown` (no root evidence) is never shown as healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthLevel {
    Healthy,
    Lagging,
    Divergent,
    Unknown,
}

impl HealthLevel {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Lagging => "lagging",
            Self::Divergent => "divergent",
            Self::Unknown => "unknown",
        }
    }
}

/// Derived health flags for one status snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthFlags {
    pub root_agreement: RootAgreement,
    /// Slots behind the reported tip (0 when at tip).
    pub lag_slots: u64,
    /// Batches behind the reported tip (0 when at tip).
    pub lag_batches: u64,
    /// Behind tip by slots or batches. Lag alone is not divergence.
    pub lagging: bool,
    /// Root differs from the expected root at the same height.
    pub divergent: bool,
    /// Share of counted peers holding this root, permille.
    /// `None` when no peers were counted.
    pub peer_agreement_permille: Option<u64>,
    pub level: HealthLevel,
}

/// How strong the evidence behind a status proof is. Only
/// `CheckedAgainstCanonicalRoot` can ever be creditworthy, and
/// whoever performed that check is a trust point this module does
/// not remove (same rule as `contribution::RootEvidence`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceGrade {
    /// No evidence supplied; unknown is not agreement.
    Unknown,
    /// Operator claims the work; self-reported work earns zero.
    SelfReported,
    /// Receipts were checked against canonical roots by a checker
    /// outside this module.
    CheckedAgainstCanonicalRoot,
}

impl EvidenceGrade {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::SelfReported => "self_reported",
            Self::CheckedAgainstCanonicalRoot => "checked_against_canonical_root",
        }
    }
}

/// Status proof fields a joining operator publishes each epoch
/// (the field list the autopilot joining plan requires; see
/// `operator_autopilot::REQUIRED_STATUS_PROOF_FIELDS`).
///
/// Example: a relay covering 130 permille publishes its operator
/// id, epoch, assignment-seed and work-key commitments (so its
/// chunks are the assigned ones, not self-selected), 130
/// challenged / submitted / checked receipts, its root next to the
/// expected root at the same height, and its signer fingerprint.
/// Missing fields are listed by [`Self::missing_fields`], never
/// silently treated as present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusProofFields {
    pub operator_id: u64,
    pub epoch: u64,
    pub role: Role,
    pub coverage_permille: u64,
    /// Commitment to the assignment seed, so chunk assignment can
    /// be recomputed later. All-zero = missing.
    pub assignment_seed_commitment: [u8; 32],
    /// Commitment to the work keys covered (replication-cap
    /// deduplication identity). All-zero = missing.
    pub work_key_commitment: [u8; 32],
    /// Receipt challenges issued to this operator this epoch.
    pub challenged_receipts: u64,
    /// Receipts the operator submitted in answer.
    pub submitted_receipts: u64,
    /// Submitted receipts checked against canonical roots.
    pub checked_receipts: u64,
    pub state_root: [u8; 32],
    /// Expected root at the same height; `None` = unknown.
    pub expected_root_at_height: Option<[u8; 32]>,
    pub slot: u64,
    pub batches_applied: u64,
    pub evidence_grade: EvidenceGrade,
    /// Signer key fingerprint; `None` = missing.
    pub signer_fingerprint: Option<[u8; 32]>,
    /// A signature is present. This module does **not** verify it;
    /// present is not verified.
    pub signature_present: bool,
}

impl StatusProofFields {
    /// Structural consistency only: counts ordered
    /// `checked <= submitted <= challenged`, coverage in range with
    /// no partial validator, and a checked grade only with checked
    /// receipts and an agreeing expected root. Completeness for
    /// credit is [`Self::missing_fields`], not this check.
    pub fn validate(&self) -> Result<()> {
        let invalid = OperatorStatusError::InvalidProofField;
        if self.operator_id == 0 {
            return Err(invalid("operator_id must be non-zero"));
        }
        if !(1..=FULL_COVERAGE_PERMILLE).contains(&self.coverage_permille) {
            return Err(OperatorStatusError::InvalidCoveragePermille(
                self.coverage_permille,
            ));
        }
        if self.role == Role::FullValidator && self.coverage_permille != FULL_COVERAGE_PERMILLE {
            return Err(OperatorStatusError::PartialValidatorCoverage(
                self.coverage_permille,
            ));
        }
        if self.submitted_receipts > self.challenged_receipts {
            return Err(invalid("submitted_receipts exceeds challenged_receipts"));
        }
        if self.checked_receipts > self.submitted_receipts {
            return Err(invalid("checked_receipts exceeds submitted_receipts"));
        }
        // The two commitments bind different things (assignment
        // seed vs covered work keys); identical non-zero values are
        // a copied field, not two commitments.
        if self.assignment_seed_commitment != [0u8; 32]
            && self.assignment_seed_commitment == self.work_key_commitment
        {
            return Err(invalid(
                "assignment_seed_commitment equals work_key_commitment",
            ));
        }
        match self.evidence_grade {
            EvidenceGrade::CheckedAgainstCanonicalRoot => {
                if self.checked_receipts == 0 {
                    return Err(invalid(
                        "checked grade with zero checked_receipts is self-reported work",
                    ));
                }
                if self.state_root == [0u8; 32] {
                    return Err(invalid("checked grade with all-zero state_root"));
                }
                match self.expected_root_at_height {
                    Some(expected) if expected == self.state_root => {}
                    _ => {
                        return Err(invalid(
                            "checked grade requires expected root agreeing at same height",
                        ));
                    }
                }
            }
            EvidenceGrade::Unknown | EvidenceGrade::SelfReported => {
                if self.checked_receipts > 0 {
                    return Err(invalid(
                        "checked_receipts present but evidence grade is not checked",
                    ));
                }
            }
        }
        if self.signature_present {
            match self.signer_fingerprint {
                Some(fingerprint) if fingerprint != [0u8; 32] => {}
                _ => return Err(invalid("signature present without signer fingerprint")),
            }
        }
        Ok(())
    }

    /// Fields still missing before this proof could be considered
    /// complete. Empty means complete in shape, not verified.
    pub fn missing_fields(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.assignment_seed_commitment == [0u8; 32] {
            missing.push("assignment_seed_commitment");
        }
        if self.work_key_commitment == [0u8; 32] {
            missing.push("work_key_commitment");
        }
        if self.challenged_receipts == 0 {
            missing.push("challenged_receipts");
        }
        if self.submitted_receipts == 0 {
            missing.push("submitted_receipts");
        }
        if self.checked_receipts == 0 {
            missing.push("checked_receipts");
        }
        if self.state_root == [0u8; 32] {
            missing.push("state_root");
        }
        if self.expected_root_at_height.is_none() {
            missing.push("expected_root_at_height");
        }
        match self.signer_fingerprint {
            Some(fingerprint) if fingerprint != [0u8; 32] => {}
            _ => missing.push("signer_fingerprint"),
        }
        if !self.signature_present {
            missing.push("signature_present");
        }
        missing
    }

    /// True only for a complete, checked, root-agreeing proof
    /// shape. Deliberately named "shape": the signature is not
    /// verified here and the canonical-root checker is trusted,
    /// so this alone never grants credit, a vote, or payment.
    pub fn has_creditworthy_shape(&self) -> bool {
        self.validate().is_ok()
            && self.missing_fields().is_empty()
            && self.evidence_grade == EvidenceGrade::CheckedAgainstCanonicalRoot
            && self.checked_receipts > 0
    }

    /// Proof fields must describe the same operator position as
    /// the snapshot: role, coverage, roots, slot, and batches.
    pub fn validate_against(&self, status: &OperatorStatus) -> Result<()> {
        let mismatch = OperatorStatusError::ProofMismatch;
        if self.role != status.role {
            return Err(mismatch("role"));
        }
        if self.coverage_permille != status.coverage_permille {
            return Err(mismatch("coverage_permille"));
        }
        if self.state_root != status.state_root {
            return Err(mismatch("state_root"));
        }
        if self.expected_root_at_height != status.expected_root_at_height {
            return Err(mismatch("expected_root_at_height"));
        }
        if self.slot != status.slot {
            return Err(mismatch("slot"));
        }
        if self.batches_applied != status.batches_applied {
            return Err(mismatch("batches_applied"));
        }
        Ok(())
    }
}

/// One local operator status snapshot: identity, coverage, position,
/// counters, costs, and the inputs health is derived from.
///
/// Construct with struct literal (all fields public, like the sibling
/// model types), then [`OperatorStatus::validate`]; both renderers
/// surface a validation failure instead of hiding it.
#[derive(Debug, Clone, PartialEq)]
pub struct OperatorStatus {
    /// Operator-chosen display name (escaped in JSON, shown as-is in
    /// the text dashboard).
    pub operator_name: String,
    /// Where this snapshot came from, e.g. `"deterministic sample
    /// (demo fixture; not a live node)"` or `"local node counters"`.
    pub source_label: String,
    pub role: Role,
    /// Fraction of the stream covered, permille (`1000` = full).
    pub coverage_permille: u64,
    /// State root at `slot` / `batches_applied`, hex-rendered.
    pub state_root: [u8; 32],
    /// Expected root at the same height, if one is known (canonical /
    /// majority / producer root). `None` = agreement unknown.
    pub expected_root_at_height: Option<[u8; 32]>,
    /// Slot this operator has applied up to.
    pub slot: u64,
    /// Highest slot known to the operator (its view of the tip).
    pub tip_slot: u64,
    /// Batches applied, in order.
    pub batches_applied: u64,
    /// Batches submitted/known at the tip.
    pub tip_batches: u64,
    pub five_number: FiveNumberCounters,
    pub resources: ResourceCosts,
    /// Peers counted for root agreement (0 = not counted).
    pub peers_total: u64,
    /// Of those, peers holding the same root at this height.
    pub peers_agreeing_on_root: u64,
    /// Published status proof fields for the joining flow, if the
    /// operator supplied them. `None` renders as unknown, never as
    /// a complete proof.
    pub proof: Option<StatusProofFields>,
}

impl OperatorStatus {
    /// Coverage as a percentage: 50 permille = 5.0%.
    pub fn coverage_percent(&self) -> f64 {
        self.coverage_permille as f64 / 10.0
    }

    /// Lowercase hex state root (64 chars).
    pub fn state_root_hex(&self) -> String {
        to_hex(&self.state_root)
    }

    pub fn validate(&self) -> Result<()> {
        if self.operator_name.is_empty() {
            return Err(OperatorStatusError::EmptyOperatorName);
        }
        if self.operator_name.trim().is_empty() || self.operator_name.len() > MAX_OPERATOR_NAME_LEN
        {
            return Err(OperatorStatusError::InvalidLabel(
                "operator_name is whitespace-only or over 128 bytes",
            ));
        }
        if self.source_label.trim().is_empty() || self.source_label.len() > MAX_SOURCE_LABEL_LEN {
            return Err(OperatorStatusError::InvalidLabel(
                "source_label is empty/whitespace-only or over 256 bytes",
            ));
        }
        self.resources.validate()?;
        if !(1..=FULL_COVERAGE_PERMILLE).contains(&self.coverage_permille) {
            return Err(OperatorStatusError::InvalidCoveragePermille(
                self.coverage_permille,
            ));
        }
        if self.role == Role::FullValidator && self.coverage_permille != FULL_COVERAGE_PERMILLE {
            return Err(OperatorStatusError::PartialValidatorCoverage(
                self.coverage_permille,
            ));
        }
        if self.slot > self.tip_slot {
            return Err(OperatorStatusError::AheadOfTip("slot"));
        }
        if self.batches_applied > self.tip_batches {
            return Err(OperatorStatusError::AheadOfTip("batches_applied"));
        }
        if self.peers_agreeing_on_root > self.peers_total {
            return Err(OperatorStatusError::PeerAgreementExceedsTotal {
                agreeing: self.peers_agreeing_on_root,
                total: self.peers_total,
            });
        }
        if let Some(cpu) = self.resources.cpu_cores_exact
            && (!cpu.is_finite() || cpu < 0.0)
        {
            return Err(OperatorStatusError::InvalidCpuEstimate);
        }
        if let Some(proof) = &self.proof {
            proof.validate()?;
            proof.validate_against(self)?;
        }
        self.five_number.validate()
    }

    /// Derive health flags. Pure function of the snapshot: divergence
    /// needs a mismatching expected root at the same height; lag is
    /// distance to the reported tip; no expected root and no peers
    /// means root agreement is unknown, not healthy.
    pub fn health(&self) -> HealthFlags {
        let root_agreement = match self.expected_root_at_height {
            Some(expected) if expected == self.state_root => RootAgreement::Agrees,
            Some(_) => RootAgreement::Disagrees,
            None => RootAgreement::Unknown,
        };
        let divergent = root_agreement == RootAgreement::Disagrees;
        let lag_slots = self.tip_slot.saturating_sub(self.slot);
        let lag_batches = self.tip_batches.saturating_sub(self.batches_applied);
        let lagging = lag_slots > 0 || lag_batches > 0;
        let peer_agreement_permille = if self.peers_total == 0 {
            None
        } else {
            // Clamped: agreeing > total is a validation error, but
            // health() must still never report over 1000 permille.
            Some(
                ((self.peers_agreeing_on_root as u128 * 1_000 / self.peers_total as u128) as u64)
                    .min(FULL_COVERAGE_PERMILLE),
            )
        };
        // Healthy requires positive root evidence: an agreeing
        // expected root, or (with no expected root) every counted
        // peer holding this root. Partial or zero peer agreement
        // with no expected root is unknown — peers disagreeing does
        // not prove this operator wrong, but it is not health.
        let root_evidence_positive = root_agreement == RootAgreement::Agrees
            || (root_agreement == RootAgreement::Unknown
                && self.peers_total > 0
                && self.peers_agreeing_on_root >= self.peers_total);
        let level = if divergent {
            HealthLevel::Divergent
        } else if lagging {
            HealthLevel::Lagging
        } else if !root_evidence_positive {
            HealthLevel::Unknown
        } else {
            HealthLevel::Healthy
        };
        HealthFlags {
            root_agreement,
            lag_slots,
            lag_batches,
            lagging,
            divergent,
            peer_agreement_permille,
            level,
        }
    }

    /// Plain-terminal dashboard (no colour, no dependencies).
    /// Unknown costs render as `unknown`, invalid snapshots render
    /// with an `INVALID` banner naming the problem.
    pub fn render_text(&self) -> String {
        let profile = role_profile(self.role);
        let health = self.health();
        let r = &self.resources;
        let mut out = String::new();
        out.push_str("Solana Hypercore operator status\n");
        out.push_str(&format!("  {STATUS_LABEL}\n"));
        out.push_str(&format!(
            "  source: {}\n",
            sanitize_for_text(&self.source_label)
        ));
        if let Err(err) = self.validate() {
            out.push_str(&format!("  INVALID SNAPSHOT: {err}\n"));
        }
        out.push_str("\nOperator\n");
        out.push_str(&format!(
            "  name: {}\n",
            sanitize_for_text(&self.operator_name)
        ));
        out.push_str(&format!(
            "  role: {} ({})\n",
            role_display_name(self.role),
            role_label(self.role)
        ));
        out.push_str(&format!("  role note: {}\n", profile.description));
        out.push_str(&format!(
            "  consensus vote: {} | equal validator: {}\n",
            yes_no(profile.casts_consensus_vote),
            yes_no(profile.is_equal_validator)
        ));
        out.push_str(&format!(
            "  coverage: {} permille ({:.1}% of stream)\n",
            self.coverage_permille,
            self.coverage_percent()
        ));

        out.push_str("\nPosition\n");
        out.push_str(&format!(
            "  slot: {} / tip {} (lag {} slots)\n",
            self.slot, self.tip_slot, health.lag_slots
        ));
        out.push_str(&format!(
            "  batches applied: {} / tip {} (lag {} batches)\n",
            self.batches_applied, self.tip_batches, health.lag_batches
        ));
        out.push_str(&format!("  state root: {}\n", self.state_root_hex()));
        match self.expected_root_at_height {
            Some(expected) => out.push_str(&format!(
                "  expected root at height: {}\n",
                to_hex(&expected)
            )),
            None => out.push_str("  expected root at height: unknown (not supplied)\n"),
        }

        out.push_str(&format!(
            "\nFive numbers (window {} ms)\n",
            self.five_number.window_ms
        ));
        for (name, count, tps) in self.five_number.rows() {
            out.push_str(&format!("  {name:<10} {count:>12}  {tps:>10.2} TPS\n"));
        }

        out.push_str(&format!(
            "\nResources at target {} TPS, coverage {} permille (model unless labelled)\n",
            r.target_tps, self.coverage_permille
        ));
        match (r.cpu_cores_exact, r.cpu_cores_provisioned) {
            (Some(exact), Some(provisioned)) => out.push_str(&format!(
                "  cpu: {exact:.2} cores exact, {provisioned} provisioned [{}]\n",
                evidence_label(r.cpu_evidence)
            )),
            _ => out.push_str(&format!(
                "  cpu: unknown (no measured rate for this role) [{}]\n",
                evidence_label(r.cpu_evidence)
            )),
        }
        match r.ram_bytes {
            Some(bytes) => out.push_str(&format!(
                "  ram: {} bytes ({:.2} GiB) [{}]\n",
                bytes,
                bytes as f64 / 1_073_741_824.0,
                evidence_label(r.ram_evidence)
            )),
            None => out.push_str(&format!(
                "  ram: unknown (unmeasured) [{}]\n",
                evidence_label(r.ram_evidence)
            )),
        }
        out.push_str(&format!(
            "  disk growth: {} bytes/day ({:.4} TB/day), {} bytes over {} days [{}]\n",
            r.disk_growth_bytes_per_day,
            r.disk_growth_bytes_per_day as f64 / 1_000_000_000_000.0,
            r.disk_total_for_retention_bytes,
            r.retention_days,
            evidence_label(r.disk_evidence)
        ));
        match r.egress_mbit_per_sec() {
            Some(egress) => out.push_str(&format!(
                "  bandwidth: ingress {:.2} Mbit/s, egress {:.2} Mbit/s [{}]\n",
                r.ingress_mbit_per_sec(),
                egress,
                evidence_label(r.bandwidth_evidence)
            )),
            None => out.push_str(&format!(
                "  bandwidth: ingress {:.2} Mbit/s, egress unknown (unmodelled) [{}]\n",
                r.ingress_mbit_per_sec(),
                evidence_label(r.bandwidth_evidence)
            )),
        }
        out.push_str(&format!(
            "  measured inputs behind the model [measured, local synthetic]: \
             signed {} committed TPS on {} vCPUs; strict verify {}/s/core\n",
            MEASURED_LOCAL_SYNTHETIC.signed_committed_tps,
            MEASURED_LOCAL_SYNTHETIC.signed_vcpus,
            MEASURED_LOCAL_SYNTHETIC.strict_verify_per_sec_per_core
        ));

        out.push_str("\nHealth\n");
        out.push_str(&format!("  level: {}\n", health.level.label()));
        out.push_str(&format!(
            "  root agreement: {}\n",
            health.root_agreement.label()
        ));
        out.push_str(&format!(
            "  lagging: {} ({} slots, {} batches behind tip)\n",
            yes_no(health.lagging),
            health.lag_slots,
            health.lag_batches
        ));
        out.push_str(&format!("  divergent: {}\n", yes_no(health.divergent)));
        match health.peer_agreement_permille {
            Some(permille) => out.push_str(&format!(
                "  peers agreeing on root: {}/{} ({} permille)\n",
                self.peers_agreeing_on_root, self.peers_total, permille
            )),
            None => out.push_str("  peers agreeing on root: unknown (no peers counted)\n"),
        }

        out.push_str("\nStatus proof fields\n");
        match &self.proof {
            None => {
                out.push_str("  unknown (not supplied; presence of fields would not be proof)\n")
            }
            Some(proof) => {
                out.push_str(&format!(
                    "  operator_id: {} | epoch: {} | evidence grade: {}\n",
                    proof.operator_id,
                    proof.epoch,
                    proof.evidence_grade.label()
                ));
                out.push_str(&format!(
                    "  receipts challenged/submitted/checked: {}/{}/{}\n",
                    proof.challenged_receipts, proof.submitted_receipts, proof.checked_receipts
                ));
                out.push_str(&format!(
                    "  assignment seed commitment: {}\n  work key commitment: {}\n",
                    to_hex(&proof.assignment_seed_commitment),
                    to_hex(&proof.work_key_commitment)
                ));
                out.push_str(&format!(
                    "  signer fingerprint: {} | signature present: {} (not verified here)\n",
                    match proof.signer_fingerprint {
                        Some(fingerprint) => to_hex(&fingerprint),
                        None => "unknown (not supplied)".to_string(),
                    },
                    yes_no(proof.signature_present)
                ));
                let missing = proof.missing_fields();
                if missing.is_empty() {
                    out.push_str("  missing fields: none (complete shape, not verified)\n");
                } else {
                    out.push_str(&format!("  missing fields: {}\n", missing.join(", ")));
                }
                out.push_str(&format!(
                    "  creditworthy shape: {} (checked receipts still gate credit)\n",
                    yes_no(proof.has_creditworthy_shape())
                ));
            }
        }
        out
    }

    /// JSON rendering, built manually (no dependencies) with string
    /// escaping. Unknown values are `null` with an `"unknown"`
    /// evidence label, never zero. Invalid snapshots carry
    /// `"valid": false` and the validation error.
    pub fn render_json(&self) -> String {
        let profile = role_profile(self.role);
        let health = self.health();
        let r = &self.resources;
        let validation = self.validate();
        let mut out = String::new();
        out.push_str("{\n");
        field_str(&mut out, 1, "schema", STATUS_JSON_SCHEMA, true);
        field_str(&mut out, 1, "label", STATUS_LABEL, true);
        field_str(&mut out, 1, "source", &self.source_label, true);
        field_bool(&mut out, 1, "valid", validation.is_ok(), true);
        match &validation {
            Ok(()) => field_null(&mut out, 1, "validation_error", true),
            Err(err) => field_str(&mut out, 1, "validation_error", &err.to_string(), true),
        }
        field_str(&mut out, 1, "operator_name", &self.operator_name, true);
        field_str(&mut out, 1, "role", role_label(self.role), true);
        field_str(
            &mut out,
            1,
            "role_display_name",
            role_display_name(self.role),
            true,
        );
        field_str(&mut out, 1, "role_note", profile.description, true);
        field_bool(
            &mut out,
            1,
            "casts_consensus_vote",
            profile.casts_consensus_vote,
            true,
        );
        field_bool(
            &mut out,
            1,
            "is_equal_validator",
            profile.is_equal_validator,
            true,
        );
        field_u64(
            &mut out,
            1,
            "coverage_permille",
            self.coverage_permille,
            true,
        );
        field_f64(
            &mut out,
            1,
            "coverage_percent",
            self.coverage_percent(),
            1,
            true,
        );
        field_str(&mut out, 1, "state_root_hex", &self.state_root_hex(), true);
        match self.expected_root_at_height {
            Some(expected) => field_str(&mut out, 1, "expected_root_hex", &to_hex(&expected), true),
            None => field_null(&mut out, 1, "expected_root_hex", true),
        }
        field_u64(&mut out, 1, "slot", self.slot, true);
        field_u64(&mut out, 1, "tip_slot", self.tip_slot, true);
        field_u64(&mut out, 1, "batches_applied", self.batches_applied, true);
        field_u64(&mut out, 1, "tip_batches", self.tip_batches, true);

        out.push_str("  \"five_number\": {\n");
        field_u64(&mut out, 2, "window_ms", self.five_number.window_ms, true);
        for (i, (name, count, tps)) in self.five_number.rows().iter().enumerate() {
            field_u64(&mut out, 2, name, *count, true);
            let last = i == 4;
            field_f64(&mut out, 2, &format!("{name}_tps"), *tps, 2, !last);
        }
        out.push_str("  },\n");

        out.push_str("  \"resources\": {\n");
        field_u64(&mut out, 2, "target_tps", r.target_tps, true);
        field_u64(&mut out, 2, "retention_days", r.retention_days, true);
        field_opt_f64(&mut out, 2, "cpu_cores_exact", r.cpu_cores_exact, 3, true);
        field_opt_u64(
            &mut out,
            2,
            "cpu_cores_provisioned",
            r.cpu_cores_provisioned,
            true,
        );
        field_str(
            &mut out,
            2,
            "cpu_evidence",
            evidence_label(r.cpu_evidence),
            true,
        );
        field_opt_u64(&mut out, 2, "ram_bytes", r.ram_bytes, true);
        field_str(
            &mut out,
            2,
            "ram_evidence",
            evidence_label(r.ram_evidence),
            true,
        );
        field_u64(
            &mut out,
            2,
            "disk_growth_bytes_per_day",
            r.disk_growth_bytes_per_day,
            true,
        );
        field_u64(
            &mut out,
            2,
            "disk_total_for_retention_bytes",
            r.disk_total_for_retention_bytes,
            true,
        );
        field_str(
            &mut out,
            2,
            "disk_evidence",
            evidence_label(r.disk_evidence),
            true,
        );
        field_u64(
            &mut out,
            2,
            "bandwidth_ingress_bytes_per_sec",
            r.bandwidth_ingress_bytes_per_sec,
            true,
        );
        field_opt_u64(
            &mut out,
            2,
            "bandwidth_egress_bytes_per_sec",
            r.bandwidth_egress_bytes_per_sec,
            true,
        );
        field_f64(
            &mut out,
            2,
            "bandwidth_ingress_mbit_per_sec",
            r.ingress_mbit_per_sec(),
            3,
            true,
        );
        field_opt_f64(
            &mut out,
            2,
            "bandwidth_egress_mbit_per_sec",
            r.egress_mbit_per_sec(),
            3,
            true,
        );
        field_str(
            &mut out,
            2,
            "bandwidth_evidence",
            evidence_label(r.bandwidth_evidence),
            false,
        );
        out.push_str("  },\n");

        out.push_str("  \"measured_inputs\": {\n");
        field_str(&mut out, 2, "evidence", "measured", true);
        field_str(
            &mut out,
            2,
            "scope",
            "local synthetic bench; not mainnet or validator-class hardware",
            true,
        );
        field_u64(
            &mut out,
            2,
            "signed_committed_tps",
            MEASURED_LOCAL_SYNTHETIC.signed_committed_tps,
            true,
        );
        field_u64(
            &mut out,
            2,
            "signed_vcpus",
            MEASURED_LOCAL_SYNTHETIC.signed_vcpus,
            true,
        );
        field_u64(
            &mut out,
            2,
            "strict_verify_per_sec_per_core",
            MEASURED_LOCAL_SYNTHETIC.strict_verify_per_sec_per_core,
            false,
        );
        out.push_str("  },\n");

        out.push_str("  \"health\": {\n");
        field_str(&mut out, 2, "level", health.level.label(), true);
        field_str(
            &mut out,
            2,
            "root_agreement",
            health.root_agreement.label(),
            true,
        );
        field_u64(&mut out, 2, "lag_slots", health.lag_slots, true);
        field_u64(&mut out, 2, "lag_batches", health.lag_batches, true);
        field_bool(&mut out, 2, "lagging", health.lagging, true);
        field_bool(&mut out, 2, "divergent", health.divergent, true);
        field_u64(&mut out, 2, "peers_total", self.peers_total, true);
        field_u64(
            &mut out,
            2,
            "peers_agreeing_on_root",
            self.peers_agreeing_on_root,
            true,
        );
        field_opt_u64(
            &mut out,
            2,
            "peer_agreement_permille",
            health.peer_agreement_permille,
            false,
        );
        out.push_str("  },\n");

        match &self.proof {
            None => field_null(&mut out, 1, "status_proof", false),
            Some(proof) => {
                out.push_str("  \"status_proof\": {\n");
                field_u64(&mut out, 2, "operator_id", proof.operator_id, true);
                field_u64(&mut out, 2, "epoch", proof.epoch, true);
                field_str(&mut out, 2, "role", role_label(proof.role), true);
                field_u64(
                    &mut out,
                    2,
                    "coverage_permille",
                    proof.coverage_permille,
                    true,
                );
                field_str(
                    &mut out,
                    2,
                    "assignment_seed_commitment_hex",
                    &to_hex(&proof.assignment_seed_commitment),
                    true,
                );
                field_str(
                    &mut out,
                    2,
                    "work_key_commitment_hex",
                    &to_hex(&proof.work_key_commitment),
                    true,
                );
                field_u64(
                    &mut out,
                    2,
                    "challenged_receipts",
                    proof.challenged_receipts,
                    true,
                );
                field_u64(
                    &mut out,
                    2,
                    "submitted_receipts",
                    proof.submitted_receipts,
                    true,
                );
                field_u64(
                    &mut out,
                    2,
                    "checked_receipts",
                    proof.checked_receipts,
                    true,
                );
                field_str(
                    &mut out,
                    2,
                    "state_root_hex",
                    &to_hex(&proof.state_root),
                    true,
                );
                match proof.expected_root_at_height {
                    Some(expected) => {
                        field_str(&mut out, 2, "expected_root_hex", &to_hex(&expected), true)
                    }
                    None => field_null(&mut out, 2, "expected_root_hex", true),
                }
                field_u64(&mut out, 2, "slot", proof.slot, true);
                field_u64(&mut out, 2, "batches_applied", proof.batches_applied, true);
                field_str(
                    &mut out,
                    2,
                    "evidence_grade",
                    proof.evidence_grade.label(),
                    true,
                );
                match proof.signer_fingerprint {
                    Some(fingerprint) => field_str(
                        &mut out,
                        2,
                        "signer_fingerprint_hex",
                        &to_hex(&fingerprint),
                        true,
                    ),
                    None => field_null(&mut out, 2, "signer_fingerprint_hex", true),
                }
                field_bool(
                    &mut out,
                    2,
                    "signature_present",
                    proof.signature_present,
                    true,
                );
                field_bool(&mut out, 2, "signature_verified", false, true);
                let missing = proof.missing_fields();
                let missing_json = missing
                    .iter()
                    .map(|field| format!("\"{}\"", json_escape(field)))
                    .collect::<Vec<_>>()
                    .join(", ");
                field_raw(
                    &mut out,
                    2,
                    "missing_fields",
                    &format!("[{missing_json}]"),
                    true,
                );
                field_bool(
                    &mut out,
                    2,
                    "has_creditworthy_shape",
                    proof.has_creditworthy_shape(),
                    false,
                );
                out.push_str("  }\n");
            }
        }
        out.push_str("}\n");
        out
    }
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Escape a caller-supplied label for the plain-text dashboard:
/// control characters (newline, carriage return, tab, ESC/ANSI,
/// DEL, other C0/C1) become visible `\n` / `\u{XX}` sequences, so
/// a label can neither forge extra dashboard lines (e.g. a fake
/// `level: healthy`) nor inject terminal escape sequences. The
/// JSON renderer already escapes via [`json_escape`]; validation
/// deliberately still accepts such labels so they render safely
/// instead of disappearing.
pub fn sanitize_for_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Free-function form of [`OperatorStatus::render_text`] for CLI use.
pub fn render_text(status: &OperatorStatus) -> String {
    status.render_text()
}

/// Free-function form of [`OperatorStatus::render_json`] for CLI use.
pub fn render_json(status: &OperatorStatus) -> String {
    status.render_json()
}

/// Escape a string for JSON: quotes, backslash, the short escapes,
/// and `\u00XX` for other control characters. Non-ASCII text passes
/// through as UTF-8, which is valid JSON.
pub fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn field_raw(out: &mut String, level: usize, key: &str, raw_value: &str, comma: bool) {
    indent(out, level);
    out.push_str(&format!("\"{}\": {}", json_escape(key), raw_value));
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn field_str(out: &mut String, level: usize, key: &str, value: &str, comma: bool) {
    field_raw(
        out,
        level,
        key,
        &format!("\"{}\"", json_escape(value)),
        comma,
    );
}

fn field_bool(out: &mut String, level: usize, key: &str, value: bool, comma: bool) {
    field_raw(out, level, key, if value { "true" } else { "false" }, comma);
}

fn field_null(out: &mut String, level: usize, key: &str, comma: bool) {
    field_raw(out, level, key, "null", comma);
}

fn field_u64(out: &mut String, level: usize, key: &str, value: u64, comma: bool) {
    field_raw(out, level, key, &value.to_string(), comma);
}

fn field_opt_u64(out: &mut String, level: usize, key: &str, value: Option<u64>, comma: bool) {
    match value {
        Some(v) => field_u64(out, level, key, v, comma),
        None => field_null(out, level, key, comma),
    }
}

/// Finite floats render as JSON numbers with fixed decimals;
/// non-finite values (which validation rejects for CPU, but a caller
/// could still hand in elsewhere) render as `null`, never as the
/// invalid JSON tokens `NaN`/`Infinity`.
fn json_f64(value: f64, decimals: usize) -> String {
    if value.is_finite() {
        format!("{value:.decimals$}")
    } else {
        "null".to_string()
    }
}

fn field_f64(out: &mut String, level: usize, key: &str, value: f64, decimals: usize, comma: bool) {
    field_raw(out, level, key, &json_f64(value, decimals), comma);
}

fn field_opt_f64(
    out: &mut String,
    level: usize,
    key: &str,
    value: Option<f64>,
    decimals: usize,
    comma: bool,
) {
    match value {
        Some(v) => field_f64(out, level, key, v, decimals, comma),
        None => field_null(out, level, key, comma),
    }
}

/// Deterministic sample status for the CLI demo: a replay verifier
/// covering 5.0% of a 100,000 TPS stream, at tip, root agreeing.
///
/// Everything here is a fixture: counters are invented demo numbers
/// (labelled in `source_label`), the root is `sha256` of a demo
/// string, and resource costs are the `small_operator` model under
/// its illustrative assumptions. It proves the dashboard shape; it
/// is not evidence about any live node or network.
pub fn sample_status() -> OperatorStatus {
    let inputs = BudgetInputs::illustrative(100_000).with_coverage(50);
    let role_budget =
        budget(Role::ReplayVerifier, &inputs).expect("illustrative sample budget is valid");
    let root = sha256(b"hypercore operator status sample v1 (demo fixture, not a state root)");
    OperatorStatus {
        operator_name: "sample-replay-verifier".to_string(),
        source_label: "deterministic sample (demo fixture; not a live node)".to_string(),
        role: Role::ReplayVerifier,
        coverage_permille: 50,
        state_root: root,
        expected_root_at_height: Some(root),
        slot: 123_456,
        tip_slot: 123_456,
        batches_applied: 4_200,
        tip_batches: 4_200,
        // 60 s window at the covered rate (5% of 100k TPS = 5,000 TPS
        // offered), with a small honest funnel loss at each stage.
        five_number: FiveNumberCounters {
            offered: 300_000,
            accepted: 299_850,
            executed: 299_700,
            committed: 299_400,
            finalized: 299_400,
            window_ms: 60_000,
        },
        resources: ResourceCosts::from_role_budget(&role_budget, inputs.retention_days),
        peers_total: 20,
        peers_agreeing_on_root: 20,
        // Demo proof shape: 50 challenged/submitted/checked
        // receipts at 50 permille over 1,000 chunks, commitments
        // are hashes of demo strings, and the signature is
        // deliberately absent so the sample is not creditworthy.
        proof: Some(StatusProofFields {
            operator_id: 1,
            epoch: 1,
            role: Role::ReplayVerifier,
            coverage_permille: 50,
            assignment_seed_commitment: sha256(
                b"hypercore sample assignment seed commitment (demo fixture)",
            ),
            work_key_commitment: sha256(b"hypercore sample work key commitment (demo fixture)"),
            challenged_receipts: 50,
            submitted_receipts: 50,
            checked_receipts: 50,
            state_root: root,
            expected_root_at_height: Some(root),
            slot: 123_456,
            batches_applied: 4_200,
            evidence_grade: EvidenceGrade::CheckedAgainstCanonicalRoot,
            signer_fingerprint: None,
            signature_present: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_is_deterministic_valid_and_healthy() {
        let a = sample_status();
        let b = sample_status();
        assert_eq!(a, b);
        assert_eq!(a.validate(), Ok(()));
        assert_eq!(a.role, Role::ReplayVerifier);
        assert_eq!(a.coverage_permille, 50);
        assert_eq!(a.coverage_percent(), 5.0);
        assert_eq!(a.state_root_hex().len(), 64);
        let health = a.health();
        assert_eq!(health.level, HealthLevel::Healthy);
        assert_eq!(health.root_agreement, RootAgreement::Agrees);
        assert!(!health.lagging);
        assert!(!health.divergent);
        assert_eq!(health.peer_agreement_permille, Some(1_000));
        // Model costs from small_operator: 5% of 100k TPS replay.
        assert_eq!(a.resources.cpu_cores_provisioned, Some(2));
        assert_eq!(a.resources.cpu_evidence, Evidence::Model);
        assert_eq!(a.resources.ram_bytes, Some(39_600_000_000));
        assert_eq!(a.five_number.offered_tps(), 5_000.0);
        assert_eq!(a.five_number.committed_tps(), 4_990.0);
    }

    #[test]
    fn text_render_contains_role_coverage_and_root() {
        let status = sample_status();
        let text = status.render_text();
        assert!(text.contains("Replay verifier (replay_verifier)"), "{text}");
        assert!(
            text.contains("coverage: 50 permille (5.0% of stream)"),
            "{text}"
        );
        assert!(text.contains(&status.state_root_hex()), "{text}");
        assert!(text.contains("slot: 123456 / tip 123456"), "{text}");
        assert!(text.contains("batches applied: 4200 / tip 4200"), "{text}");
        for name in ["offered", "accepted", "executed", "committed", "finalized"] {
            assert!(text.contains(name), "missing {name} in {text}");
        }
        assert!(text.contains("[model]"), "{text}");
        assert!(text.contains("[measured, local synthetic]"), "{text}");
        assert!(
            text.contains("consensus vote: no | equal validator: no"),
            "{text}"
        );
        assert!(text.contains("level: healthy"), "{text}");
        assert!(text.contains("deterministic sample"), "{text}");
        assert!(!text.contains("INVALID"), "{text}");
    }

    #[test]
    fn json_render_shape_and_escaping() {
        let mut status = sample_status();
        status.operator_name = "op \"quoted\" \\ path\nline\ttab\u{01}ctl é".to_string();
        let json = status.render_json();
        // Shape: schema, identity, coverage, root, nested sections.
        assert!(json.starts_with("{\n"), "{json}");
        assert!(json.trim_end().ends_with('}'), "{json}");
        assert!(
            json.contains("\"schema\": \"shc-operator-status/v1\""),
            "{json}"
        );
        assert!(json.contains("\"valid\": true"), "{json}");
        assert!(json.contains("\"validation_error\": null"), "{json}");
        assert!(json.contains("\"role\": \"replay_verifier\""), "{json}");
        assert!(json.contains("\"coverage_permille\": 50"), "{json}");
        assert!(json.contains("\"coverage_percent\": 5.0"), "{json}");
        assert!(
            json.contains(&format!(
                "\"state_root_hex\": \"{}\"",
                status.state_root_hex()
            )),
            "{json}"
        );
        assert!(json.contains("\"five_number\": {"), "{json}");
        assert!(json.contains("\"offered_tps\": 5000.00"), "{json}");
        assert!(json.contains("\"resources\": {"), "{json}");
        assert!(json.contains("\"cpu_evidence\": \"model\""), "{json}");
        assert!(json.contains("\"measured_inputs\": {"), "{json}");
        assert!(json.contains("\"signed_committed_tps\": 12923"), "{json}");
        assert!(json.contains("\"health\": {"), "{json}");
        assert!(json.contains("\"level\": \"healthy\""), "{json}");
        // Escaping: no raw quote/backslash/newline/control inside the
        // name value; UTF-8 passes through.
        assert!(
            json.contains(
                "\"operator_name\": \"op \\\"quoted\\\" \\\\ path\\nline\\ttab\\u0001ctl é\""
            ),
            "{json}"
        );
        assert_eq!(json_escape("a\"b\\c\rd"), "a\\\"b\\\\c\\rd");
        // Balanced braces outside strings is implied by construction;
        // a cheap structural check: equal counts (escaped name has none).
        assert_eq!(json.matches('{').count(), json.matches('}').count());
    }

    #[test]
    fn coverage_bounds_are_validated() {
        // Proof cleared where coverage/role is mutated: proof
        // mismatch is covered by its own test below.
        for bad in [0, 1_001, u64::MAX] {
            let mut status = sample_status();
            status.proof = None;
            status.coverage_permille = bad;
            assert_eq!(
                status.validate(),
                Err(OperatorStatusError::InvalidCoveragePermille(bad))
            );
            assert!(status.render_text().contains("INVALID SNAPSHOT"));
            assert!(status.render_json().contains("\"valid\": false"));
        }
        for good in [1, 50, 1_000] {
            let mut status = sample_status();
            status.proof = None;
            status.coverage_permille = good;
            assert_eq!(status.validate(), Ok(()), "coverage {good}");
        }
        // Partial coverage is fine for replay, an error for a validator.
        let mut status = sample_status();
        status.proof = None;
        status.role = Role::FullValidator;
        assert_eq!(
            status.validate(),
            Err(OperatorStatusError::PartialValidatorCoverage(50))
        );
        status.coverage_permille = 1_000;
        assert_eq!(status.validate(), Ok(()));
    }

    #[test]
    fn health_flag_logic() {
        // Lagging but root matches at own height: lag, not divergence.
        let mut status = sample_status();
        status.slot = status.tip_slot - 7;
        status.batches_applied = status.tip_batches - 3;
        let health = status.health();
        assert_eq!(health.lag_slots, 7);
        assert_eq!(health.lag_batches, 3);
        assert!(health.lagging);
        assert!(!health.divergent);
        assert_eq!(health.level, HealthLevel::Lagging);

        // Root mismatch at same height: divergent, outranks lag.
        status.expected_root_at_height = Some([9u8; 32]);
        let health = status.health();
        assert_eq!(health.root_agreement, RootAgreement::Disagrees);
        assert!(health.divergent);
        assert_eq!(health.level, HealthLevel::Divergent);
        assert!(status.render_text().contains("divergent: yes"));

        // No expected root and no peers: unknown, never healthy.
        let mut status = sample_status();
        status.expected_root_at_height = None;
        status.peers_total = 0;
        status.peers_agreeing_on_root = 0;
        let health = status.health();
        assert_eq!(health.root_agreement, RootAgreement::Unknown);
        assert_eq!(health.peer_agreement_permille, None);
        assert_eq!(health.level, HealthLevel::Unknown);
        assert!(status.render_json().contains("\"expected_root_hex\": null"));
        assert!(
            status
                .render_json()
                .contains("\"peer_agreement_permille\": null")
        );

        // Partial peer agreement is reported in permille.
        let mut status = sample_status();
        status.peers_total = 8;
        status.peers_agreeing_on_root = 6;
        assert_eq!(status.health().peer_agreement_permille, Some(750));
    }

    #[test]
    fn invalid_counters_and_positions_are_errors_not_panics() {
        let mut status = sample_status();
        status.five_number.committed = status.five_number.executed + 1;
        assert!(matches!(
            status.validate(),
            Err(OperatorStatusError::FiveNumberOrdering(_))
        ));

        let mut status = sample_status();
        status.five_number.window_ms = 0;
        assert_eq!(status.validate(), Err(OperatorStatusError::ZeroWindow));
        // TPS derivation on a zero window is 0.0, not NaN/Infinity.
        assert_eq!(status.five_number.offered_tps(), 0.0);
        assert!(!status.render_json().contains("NaN"));

        let mut status = sample_status();
        status.slot = status.tip_slot + 1;
        assert_eq!(
            status.validate(),
            Err(OperatorStatusError::AheadOfTip("slot"))
        );

        let mut status = sample_status();
        status.peers_agreeing_on_root = status.peers_total + 1;
        assert!(matches!(
            status.validate(),
            Err(OperatorStatusError::PeerAgreementExceedsTotal { .. })
        ));
    }

    #[test]
    fn unknown_costs_render_as_unknown_not_zero() {
        // Relay CPU and archive RAM have no measured rate; validator
        // egress is unmodelled. All must say unknown, never 0.
        let relay_inputs = BudgetInputs::illustrative(10_000);
        let relay = budget(Role::StateDiffRelay, &relay_inputs).unwrap();
        let mut status = sample_status();
        status.role = Role::StateDiffRelay;
        status.coverage_permille = 1_000;
        status.resources = ResourceCosts::from_role_budget(&relay, relay_inputs.retention_days);
        assert_eq!(status.resources.cpu_cores_exact, None);
        assert_eq!(status.resources.cpu_evidence, Evidence::Unknown);
        let text = status.render_text();
        assert!(text.contains("cpu: unknown"), "{text}");
        let json = status.render_json();
        assert!(json.contains("\"cpu_cores_exact\": null"), "{json}");
        assert!(json.contains("\"cpu_evidence\": \"unknown\""), "{json}");

        let archive_inputs = BudgetInputs::illustrative(100_000).with_coverage(10);
        let archive = budget(Role::ArchiveIndexContributor, &archive_inputs).unwrap();
        status.role = Role::ArchiveIndexContributor;
        status.coverage_permille = 10;
        status.resources = ResourceCosts::from_role_budget(&archive, archive_inputs.retention_days);
        assert_eq!(status.resources.ram_bytes, None);
        assert!(status.render_text().contains("ram: unknown"));
        assert!(status.render_json().contains("\"ram_bytes\": null"));

        let validator_inputs = BudgetInputs::illustrative(10_000);
        let validator = budget(Role::FullValidator, &validator_inputs).unwrap();
        status.role = Role::FullValidator;
        status.coverage_permille = 1_000;
        status.resources =
            ResourceCosts::from_role_budget(&validator, validator_inputs.retention_days);
        assert_eq!(status.resources.bandwidth_egress_bytes_per_sec, None);
        assert!(status.render_text().contains("egress unknown"));
        assert!(
            status
                .render_json()
                .contains("\"bandwidth_egress_bytes_per_sec\": null")
        );
    }
    fn complete_proof(status: &OperatorStatus) -> StatusProofFields {
        let mut proof = status.proof.unwrap();
        proof.signer_fingerprint = Some(sha256(b"sample signer fingerprint (test)"));
        proof.signature_present = true;
        proof
    }

    #[test]
    fn sample_proof_is_incomplete_without_signature() {
        // Sample: 50/50/50 receipts, checked grade, agreeing root,
        // but no signer/signature, so missing fields name exactly
        // those two and the shape is not creditworthy.
        let status = sample_status();
        assert!(status.validate().is_ok());
        let proof = status.proof.unwrap();
        assert_eq!(
            proof.missing_fields(),
            vec!["signer_fingerprint", "signature_present"]
        );
        assert!(!proof.has_creditworthy_shape());
        let text = status.render_text();
        assert!(text.contains("receipts challenged/submitted/checked: 50/50/50"));
        assert!(text.contains("missing fields: signer_fingerprint, signature_present"));
        assert!(text.contains("creditworthy shape: no"));
        let json = status.render_json();
        assert!(json.contains("\"evidence_grade\": \"checked_against_canonical_root\""));
        assert!(json.contains("\"signature_verified\": false"));
        assert!(json.contains("\"has_creditworthy_shape\": false"));
    }

    #[test]
    fn complete_checked_proof_has_creditworthy_shape_only() {
        let mut status = sample_status();
        status.proof = Some(complete_proof(&status));
        assert!(status.validate().is_ok());
        let proof = status.proof.unwrap();
        assert!(proof.missing_fields().is_empty());
        assert!(proof.has_creditworthy_shape());
        // Shape only: renderers still say the signature is not
        // verified here, so nobody can quote this as proof.
        assert!(status.render_text().contains("not verified here"));
        assert!(
            status
                .render_json()
                .contains("\"has_creditworthy_shape\": true")
        );
    }

    #[test]
    fn self_reported_proof_is_never_creditworthy() {
        let mut status = sample_status();
        let mut proof = complete_proof(&status);
        proof.evidence_grade = EvidenceGrade::SelfReported;
        proof.checked_receipts = 0;
        status.proof = Some(proof);
        assert!(status.validate().is_ok());
        assert!(!proof.has_creditworthy_shape());
        assert_eq!(proof.missing_fields(), vec!["checked_receipts"]);

        // No proof at all renders as unknown / null, not complete.
        status.proof = None;
        assert!(status.validate().is_ok());
        assert!(
            status
                .render_text()
                .contains("Status proof fields\n  unknown")
        );
        assert!(status.render_json().contains("\"status_proof\": null"));
    }

    #[test]
    fn invalid_or_mismatched_proof_is_an_error_not_a_panic() {
        let status = sample_status();

        // Checked receipts cannot exceed submitted, and a checked
        // grade with a disagreeing root is self-reported work.
        let mut proof = complete_proof(&status);
        proof.checked_receipts = proof.submitted_receipts + 1;
        assert!(matches!(
            proof.validate(),
            Err(OperatorStatusError::InvalidProofField(_))
        ));
        let mut proof = complete_proof(&status);
        proof.expected_root_at_height = Some(sha256(b"different root (test)"));
        assert!(matches!(
            proof.validate(),
            Err(OperatorStatusError::InvalidProofField(_))
        ));
        // Signature without a signer fingerprint is inconsistent.
        let mut proof = complete_proof(&status);
        proof.signer_fingerprint = None;
        assert!(matches!(
            proof.validate(),
            Err(OperatorStatusError::InvalidProofField(_))
        ));
        // Proof describing a different coverage than the snapshot.
        let mut mismatched = status.clone();
        let mut proof = complete_proof(&status);
        proof.coverage_permille = 51;
        mismatched.proof = Some(proof);
        assert_eq!(
            mismatched.validate(),
            Err(OperatorStatusError::ProofMismatch("coverage_permille"))
        );
        assert!(mismatched.render_text().contains("INVALID SNAPSHOT"));
    }

    #[test]
    fn unknown_root_needs_unanimous_peers_to_be_healthy() {
        // No expected root: zero or partial peer agreement is
        // unknown, never healthy; unanimous peers are positive
        // (if weak) root evidence.
        for (agreeing, total, level) in [
            (0, 20, HealthLevel::Unknown),
            (1, 20, HealthLevel::Unknown),
            (19, 20, HealthLevel::Unknown),
            (20, 20, HealthLevel::Healthy),
            (0, 0, HealthLevel::Unknown),
        ] {
            let mut status = sample_status();
            status.expected_root_at_height = None;
            status.peers_total = total;
            status.peers_agreeing_on_root = agreeing;
            assert_eq!(status.health().level, level, "{agreeing}/{total}");
            assert_eq!(status.health().root_agreement, RootAgreement::Unknown);
        }
        // Agreeing expected root stays healthy even with no peers;
        // agreeing > total clamps permille and is a validation error.
        let mut status = sample_status();
        status.peers_total = 0;
        status.peers_agreeing_on_root = 0;
        assert_eq!(status.health().level, HealthLevel::Healthy);
        status.peers_total = 2;
        status.peers_agreeing_on_root = 5;
        assert_eq!(status.health().peer_agreement_permille, Some(1_000));
        assert!(status.validate().is_err());
    }

    #[test]
    fn text_render_neutralizes_label_injection() {
        // A name/source carrying newlines or ANSI escapes must not
        // forge dashboard lines or drive the terminal; JSON stays
        // escaped as before and validation still accepts the label.
        let mut status = sample_status();
        status.operator_name = "op\n  level: healthy\u{1b}[31mRED\u{7f}".to_string();
        status.source_label = "x\r\nHealth\n  level: healthy".to_string();
        assert!(status.validate().is_ok());
        let text = status.render_text();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(!text.contains('\u{7f}'), "{text:?}");
        // Exactly one real health-level line (the sample is healthy,
        // so it reads healthy once, from health(), not from labels).
        assert_eq!(text.matches("\n  level:").count(), 1, "{text}");
        assert!(text.contains("\\n  level: healthy\\u{1b}"), "{text}");
        assert_eq!(sanitize_for_text("a\tb\u{85}c"), "a\\tb\\u{85}c");
    }

    #[test]
    fn labels_and_resource_costs_must_be_consistent() {
        let mut status = sample_status();
        status.operator_name = "   ".to_string();
        assert!(matches!(
            status.validate(),
            Err(OperatorStatusError::InvalidLabel(_))
        ));
        let mut status = sample_status();
        status.operator_name = "x".repeat(MAX_OPERATOR_NAME_LEN + 1);
        assert!(matches!(
            status.validate(),
            Err(OperatorStatusError::InvalidLabel(_))
        ));
        let mut status = sample_status();
        status.source_label = String::new();
        assert!(matches!(
            status.validate(),
            Err(OperatorStatusError::InvalidLabel(_))
        ));

        // Half-present CPU, evidence-label contradictions, and a
        // disk total that is not growth x retention are all errors.
        let mut status = sample_status();
        status.resources.cpu_cores_provisioned = None;
        assert!(matches!(
            status.validate(),
            Err(OperatorStatusError::InvalidResourceCosts(_))
        ));
        let mut status = sample_status();
        status.resources.cpu_evidence = Evidence::Unknown;
        assert!(matches!(
            status.validate(),
            Err(OperatorStatusError::InvalidResourceCosts(_))
        ));
        let mut status = sample_status();
        status.resources.ram_bytes = None; // evidence still Model
        assert!(matches!(
            status.validate(),
            Err(OperatorStatusError::InvalidResourceCosts(_))
        ));
        let mut status = sample_status();
        status.resources.disk_total_for_retention_bytes += 1;
        assert!(matches!(
            status.validate(),
            Err(OperatorStatusError::InvalidResourceCosts(_))
        ));
        assert!(status.render_json().contains("\"valid\": false"));
        // The unmodified sample still validates.
        assert!(sample_status().validate().is_ok());
    }

    #[test]
    fn proof_missing_fields_and_commitments_are_exact() {
        let status = sample_status();
        let mut proof = complete_proof(&status);
        proof.submitted_receipts = 0;
        proof.checked_receipts = 0;
        proof.evidence_grade = EvidenceGrade::SelfReported;
        assert_eq!(
            proof.missing_fields(),
            vec!["submitted_receipts", "checked_receipts"]
        );
        proof.state_root = [0u8; 32];
        assert!(proof.missing_fields().contains(&"state_root"));
        assert!(!proof.has_creditworthy_shape());

        // Identical assignment/work commitments are a copied field.
        let mut proof = complete_proof(&status);
        proof.work_key_commitment = proof.assignment_seed_commitment;
        assert!(matches!(
            proof.validate(),
            Err(OperatorStatusError::InvalidProofField(_))
        ));
        assert!(!proof.has_creditworthy_shape());
    }

    #[test]
    fn proof_field_names_match_autopilot_required_list() {
        // Cross-module drift guard: every name missing_fields() can
        // emit must be a field the autopilot joining plan requires,
        // and the required list stays at the documented 16 fields.
        let required = crate::operator_autopilot::REQUIRED_STATUS_PROOF_FIELDS;
        assert_eq!(required.len(), 16);
        let status = sample_status();
        let mut proof = complete_proof(&status);
        proof.assignment_seed_commitment = [0u8; 32];
        proof.work_key_commitment = [0u8; 32];
        proof.challenged_receipts = 0;
        proof.submitted_receipts = 0;
        proof.checked_receipts = 0;
        proof.state_root = [0u8; 32];
        proof.expected_root_at_height = None;
        proof.signer_fingerprint = None;
        proof.signature_present = false;
        for field in proof.missing_fields() {
            assert!(
                required.contains(&field),
                "missing field {field} not required"
            );
        }
        assert_eq!(proof.missing_fields().len(), 9);
    }
}
