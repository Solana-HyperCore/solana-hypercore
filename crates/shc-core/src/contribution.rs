//! Small-operator contribution accounting: measured work receipts in,
//! proportional accounting credit out. Nothing else.
//!
//! In simple words: a small machine that re-executes a 5% sample,
//! relays diffs, or stores a 1% archive shard (see
//! `docs/ARCHITECTURE.md`) can present a *receipt* saying what it
//! did. This module checks the receipt's shape, throws out work with
//! no checked evidence, caps how many copies of the same work earn
//! credit, and splits a fixed epoch credit pool in proportion to
//! weighted measured work. Example: if operator A verified 2,000 txs
//! with checked root evidence and operator B verified 1,000, A gets
//! twice B's credit from that epoch's pool — exactly, in integer
//! arithmetic, with a documented rounding rule.
//!
//! # What credit is, and is not
//!
//! Credit here is an **accounting unit only**. It is not a token, not
//! redeemable, not stake, not a consensus vote or vote weight, and
//! not a claim on any payment. This module creates no token, no
//! payout, and no promise that anyone will ever pay for this work.
//! The only money-shaped field is an optional *external* payment pool
//! supplied by the caller, labelled
//! [`EXTERNAL_PAYMENT_LABEL`] ("only if protocol/customer pays; no
//! promise"): if some protocol or customer independently decides to
//! pay a stated amount for an epoch, the same proportional split can
//! divide that amount. Whether such a payer exists is outside this
//! module and is not asserted anywhere in it.
//!
//! # Anti-Sybil / fake-work limits (read before trusting a number)
//!
//! These limits are enforced in code where code can enforce them, and
//! stated plainly where it cannot:
//!
//! * **Self-reported work earns zero.** A receipt with no root
//!   evidence, an all-zero evidence hash, or evidence that was not
//!   checked against a canonical root (`checked_against_canonical_root
//!   == false`) scores exactly zero. A hash the operator merely
//!   *claims* proves nothing; whoever sets that flag is a trust point
//!   this module does not remove. There is no challenge-response,
//!   availability sampling, or proof-of-work here.
//! * **Duplicate/invalid receipts cannot grief the checked path.**
//!   [`aggregate_epoch_checked`] skips and counts them
//!   (`receipts_skipped_invalid`) instead of rejecting the whole
//!   epoch (pattern); duplicate-id resolution
//!   is canonical content order. Plain [`aggregate_epoch`] remains
//!   the strict batch API (any invalid/duplicate receipt is an
//!   error) and must not be fed untrusted submissions directly.
//! * **Duplicate work is capped by replication.** Receipts carry a
//!   `work_key` identifying the unit of work (epoch + shard/sample +
//!   role, hashed by the caller). At most `replication_cap` receipts
//!   per `work_key` earn credit, chosen deterministically (lowest
//!   operator id, then lowest receipt id), and at most one per
//!   operator per `work_key`. Copying the same work under many
//!   identities therefore cannot multiply credit beyond the cap —
//!   but a Sybil *can* still occupy the capped slots ahead of honest
//!   operators, and can invent distinct `work_key`s for work nobody
//!   asked for. Assignment of work to operators (so coverage is the
//!   assigned sample, not self-selected easy parts) is **not** solved
//!   here; see `docs/ARCHITECTURE.md`.
//! * **The pool is fixed, so splitting an identity does not create
//!   credit.** Credit is a proportional split of a fixed epoch pool;
//!   one actor running 100 copies splits the same pool more ways, it
//!   does not enlarge it (subject to the replication cap above).
//!   Per-operator score caps, if configured, *are* Sybil-bypassable
//!   by splitting identity and are only a sanity bound.
//! * **Plausibility bounds, not proof.** Coverage must be
//!   `1..=1000` permille (a full validator must be exactly 1000 —
//!   partial coverage is a replay/relay/archive role, never a small
//!   validator); role capability is checked against
//!   `small_operator::role_profile` (a relay claiming verified txs is
//!   rejected, relay/archive/light can never claim execution
//!   correctness); verified/archived counts cannot exceed the covered
//!   fraction of the epoch's tx total when that total is supplied;
//!   verified rate cannot exceed a stated maximum. Passing these
//!   bounds means "not obviously impossible", not "proven done".
//! * **Identity, stake, and honesty are out of scope.** Without
//!   stake or identity, the *weight* of sampled-verification
//!   evidence is undefined, exactly as `docs/ARCHITECTURE.md`
//!   states. This module accounts; it does not decentralize.
//! * **Copied roots and self-reported counts.**
//!   [`aggregate_epoch_checked`] compares evidence hashes against
//!   caller-supplied canonical roots in-module instead of trusting
//!   the `checked_against_canonical_root` flag, but a copied
//!   canonical root still earns inside the replication cap
//!   ([`COPIED_ROOT_LIMIT_LABEL`]: execution is not proven), and
//!   counts (`txs_verified`, bytes, relayed/archived) remain
//!   self-reported within plausibility bounds
//!   ([`SELF_REPORTED_COUNTS_LABEL`]). Invented `work_key`s for
//!   unassigned work also remain possible in this API; assignment
//!   enforcement lives in the work-proof ledger path.
//!
//! # Rounding (deterministic, documented)
//!
//! All arithmetic is integer fixed-point; there are no floats.
//! Receipt score is a weighted sum (see [`WorkWeights`]); byte and
//! watch-time terms floor to whole KiB / whole hours, and the light
//! watch term floors after coverage scaling, so sub-unit remainders
//! earn nothing. The epoch pool is split by the **largest-remainder
//! (Hamilton) method**: each operator gets
//! `floor(pool * score / total_score)`, then the leftover units
//! (always fewer than the operator count) go one each to the largest
//! fractional remainders, ties broken by lowest operator id. The
//! split therefore sums to the pool exactly whenever total score is
//! non-zero, and is independent of receipt input order.
//!
//! This file is not wired into `lib.rs` by this change. It reuses the
//! public `crate::small_operator` role model, so verify standalone
//! with a two-module harness:
//!
//! ```sh
//! cat > /tmp/contribution_harness.rs <<'EOF'
//! #[path = "/home/hatch/workspace/solana-hypercore/crates/shc-core/src/small_operator.rs"]
//! pub mod small_operator;
//! #[path = "/home/hatch/workspace/solana-hypercore/crates/shc-core/src/contribution.rs"]
//! pub mod contribution;
//! fn main() {}
//! EOF
//! rustc --edition=2021 --test /tmp/contribution_harness.rs -o /tmp/contribution_test
//! /tmp/contribution_test
//! ```

use crate::hash::hash_domain;
use crate::small_operator::{FULL_COVERAGE_PERMILLE, Role, role_profile};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Label that must accompany any external-payment figure derived
/// here. There is no token and no payout promise in this design.
pub const EXTERNAL_PAYMENT_LABEL: &str = "only if protocol/customer pays; no promise";

/// What one credit unit means: accounting only.
pub const CREDIT_UNIT_LABEL: &str =
    "accounting unit only; not a token, not redeemable, no payout promise";

/// Exact Critical blocker: credit here does
/// not prove execution; a copied canonical root earns inside the
/// replication cap. Only copies beyond the cap earn zero.
pub const COPIED_ROOT_LIMIT_LABEL: &str = "copied canonical root earns inside the replication cap: execution is NOT proven; \
     only duplicate-beyond-cap, fake-root, and unassigned receipts earn zero";

/// Exact limit: work counts are operator-claimed, bounded for
/// plausibility only, never tied to evidence in this module.
pub const SELF_REPORTED_COUNTS_LABEL: &str = "tx/byte/relay/archive counts are self-reported within plausibility bounds; \
     root evidence does not verify the counts";

/// Sanity bound on one receipt's duration (7 days). Configurable per
/// epoch via [`EpochConfig::max_duration_secs`]; an assumption about
/// epoch length, not a measurement.
pub const DEFAULT_MAX_DURATION_SECS: u64 = 7 * 86_400;
/// Sanity bound on any single tx count in one receipt.
pub const DEFAULT_MAX_TXS_PER_RECEIPT: u64 = 1_000_000_000_000_000;
/// Sanity bound on bytes served in one receipt.
pub const DEFAULT_MAX_BYTES_PER_RECEIPT: u64 = 1_000_000_000_000_000_000;
/// Plausibility bound on re-execution rate (verified txs/sec).
/// Stated assumption, far above the measured local signed pipeline
/// (~12,923 TPS on 4 vCPUs, `docs/ARCHITECTURE.md`); replace with a
/// measured per-operator ceiling before relying on it.
pub const DEFAULT_MAX_VERIFIED_TXS_PER_SEC: u64 = 1_000_000;
/// Default cap on relayed copies of the covered stream, used only
/// for the epoch-total plausibility bound on relayed counts.
pub const DEFAULT_MAX_RELAY_COPIES: u64 = 16;
/// Bytes-served rate bound (10 GB/s plausibility ceiling).
pub const DEFAULT_MAX_BYTES_PER_SEC: u64 = 10_000_000_000;
/// Unsigned aggregation is simulation/accounting only.
pub const UNSIGNED_AGGREGATION_LABEL: &str = "UNSIGNED simulation only: receipts name operators without signatures; impersonation possible, never credit-bearing — use aggregate_epoch_bound_signed";
/// Bound on receipts one aggregation / ingest ledger will
/// process or retain, aligned with the bound-aggregation and
/// simulation submission caps. The plain/checked aggregators and
/// [`ContributionLedger`] previously accepted and retained
/// unbounded receipt counts, so adversarial submissions could
/// force unbounded sorting/state growth in exactly the layers
/// every other ledger in this area caps fail-closed.
pub const MAX_AGGREGATE_RECEIPTS: usize = 1_000_000;

/// Root evidence attached to a receipt.
///
/// `hash` is the operator's claimed state-root / evidence hash for
/// the covered work. It earns credit only when
/// `checked_against_canonical_root` is true, meaning some checker
/// (outside this module) compared it against the canonical root for
/// that work. An unchecked hash is self-reported work and scores
/// zero, however plausible it looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootEvidence {
    pub hash: [u8; 32],
    pub checked_against_canonical_root: bool,
}

impl RootEvidence {
    /// True only for a non-zero hash that was actually checked.
    pub fn is_creditworthy(&self) -> bool {
        self.checked_against_canonical_root && self.hash != [0u8; 32]
    }
}

/// One measured-work receipt for one epoch.
///
/// Counts are measured work claimed by the operator and gated by the
/// evidence/bounds rules in the module docs. `work_key` identifies
/// the unit of work (caller hashes epoch + shard/sample assignment +
/// role); it is what the replication cap deduplicates on, so two
/// receipts for the same assigned sample must share a `work_key` and
/// different samples must not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkReceipt {
    pub receipt_id: u64,
    pub operator_id: u64,
    pub epoch: u64,
    pub role: Role,
    /// Fraction of the stream covered, permille: `1..=1000`.
    /// `FullValidator` must be exactly 1000.
    pub coverage_permille: u64,
    /// Txs re-executed and root-checked. Only roles that re-execute
    /// (validator, replay verifier) may claim these.
    pub txs_verified: u64,
    /// Txs/batches distributed. Only data-distributing roles
    /// (validator, relay, archive) may claim these.
    pub txs_relayed: u64,
    /// Txs stored in an archive shard. Only the archive role may
    /// claim these (per `role_profile`, it is the only role that
    /// stores history).
    pub txs_archived: u64,
    /// Bytes served to peers/consumers.
    pub bytes_served: u64,
    /// Wall-clock seconds the work spanned. Bounds plausibility for
    /// every role; scored only for light watching (paying other
    /// roles for elapsed time would reward idling).
    pub duration_secs: u64,
    /// Unit-of-work identity for the replication cap. All-zero is
    /// invalid: unidentified work cannot be deduplicated.
    pub work_key: [u8; 32],
    /// Root evidence; `None`, all-zero, or unchecked scores zero.
    pub root_evidence: Option<RootEvidence>,
}

/// Score weights: accounting assumptions chosen by the caller, not
/// prices and not measurements. A verified tx is weighted above a
/// relayed one in the illustrative defaults because re-execution is
/// the expensive, evidence-producing work in the small-operator
/// model; any real deployment must justify its own weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkWeights {
    pub per_verified_tx: u64,
    pub per_relayed_tx: u64,
    pub per_archived_tx: u64,
    /// Per whole KiB served (sub-KiB remainder earns nothing).
    pub per_kib_served: u64,
    /// Per whole hour of light watching at full (1000 permille)
    /// coverage, scaled by coverage and floored.
    pub per_watch_hour_at_full_coverage: u64,
}

impl WorkWeights {
    /// Illustrative only; see struct docs.
    pub fn illustrative() -> Self {
        Self {
            per_verified_tx: 100,
            per_relayed_tx: 10,
            per_archived_tx: 20,
            per_kib_served: 1,
            per_watch_hour_at_full_coverage: 1_000,
        }
    }
}

/// An external payment pool supplied by the caller. This module does
/// not assert that such a payer exists; see [`EXTERNAL_PAYMENT_LABEL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalPaymentPool {
    /// Amount in the currency's minor units (e.g. cents), if paid.
    pub amount_minor_units: u64,
    /// Caller-supplied currency label, e.g. `"USD"`.
    pub currency_label: &'static str,
}

impl ExternalPaymentPool {
    /// The mandatory honesty label for figures from this pool.
    pub fn label(&self) -> &'static str {
        EXTERNAL_PAYMENT_LABEL
    }
}

/// Epoch accounting configuration. Every bound is a stated
/// assumption; none is a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochConfig {
    pub epoch: u64,
    /// Fixed credit pool split proportionally this epoch. May be
    /// zero (scores still computed; nobody gets credit units).
    pub total_credit_units: u64,
    /// Max credit-earning receipts per `work_key` (replication cap).
    /// Must be non-zero.
    pub replication_cap: u64,
    pub weights: WorkWeights,
    /// Total txs in the epoch's stream, if known. When supplied,
    /// verified/archived counts are bounded by the covered fraction
    /// and relayed counts by that fraction times `max_relay_copies`.
    pub epoch_total_txs: Option<u64>,
    pub max_duration_secs: u64,
    pub max_txs_per_receipt: u64,
    pub max_bytes_per_receipt: u64,
    pub max_verified_txs_per_sec: u64,
    pub max_relay_copies: u64,
    pub max_bytes_per_sec: u64,
    /// Optional per-operator raw-score cap. Sanity bound only;
    /// Sybil-bypassable by splitting identity (module docs).
    pub max_score_per_operator: Option<u128>,
    /// Optional external payment pool, split like credit if present.
    /// Only if protocol/customer pays; no promise.
    pub external_payment: Option<ExternalPaymentPool>,
}

impl EpochConfig {
    pub fn new(epoch: u64, total_credit_units: u64, replication_cap: u64) -> Self {
        Self {
            epoch,
            total_credit_units,
            replication_cap,
            weights: WorkWeights::illustrative(),
            epoch_total_txs: None,
            max_duration_secs: DEFAULT_MAX_DURATION_SECS,
            max_txs_per_receipt: DEFAULT_MAX_TXS_PER_RECEIPT,
            max_bytes_per_receipt: DEFAULT_MAX_BYTES_PER_RECEIPT,
            max_verified_txs_per_sec: DEFAULT_MAX_VERIFIED_TXS_PER_SEC,
            max_relay_copies: DEFAULT_MAX_RELAY_COPIES,
            max_bytes_per_sec: DEFAULT_MAX_BYTES_PER_SEC,
            max_score_per_operator: None,
            external_payment: None,
        }
    }
}

/// Why a receipt or epoch was refused. Note the deliberate split:
/// structurally invalid or impossible receipts are errors, while
/// merely unproven work (no/unchecked evidence, beyond the
/// replication cap) is recorded with zero credit instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContributionError {
    InvalidConfig(&'static str),
    EpochMismatch {
        receipt_epoch: u64,
        config_epoch: u64,
    },
    DuplicateReceiptId(u64),
    ZeroOperatorId,
    ZeroWorkKey,
    /// Coverage outside `1..=1000` permille.
    InvalidCoveragePermille(u64),
    /// A full validator cannot cover a fraction of the stream.
    PartialValidatorCoverage(u64),
    /// Role claimed work its `role_profile` does not allow.
    RoleCapability {
        role: Role,
        claim: &'static str,
    },
    /// No measured work at all (all counts/bytes zero; for a light
    /// watcher, zero duration).
    NoMeasuredWork,
    BoundExceeded {
        field: &'static str,
        value: u64,
        max: u64,
    },
    /// Verified/archived/relayed count exceeds what the covered
    /// fraction of the epoch stream could contain.
    ExceedsCoveredStream {
        field: &'static str,
        value: u64,
        max: u64,
    },
    Overflow(&'static str),
}

impl fmt::Display for ContributionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(what) => write!(f, "invalid epoch config: {what}"),
            Self::EpochMismatch {
                receipt_epoch,
                config_epoch,
            } => write!(
                f,
                "receipt epoch {receipt_epoch} does not match config epoch {config_epoch}"
            ),
            Self::DuplicateReceiptId(id) => write!(f, "duplicate receipt id {id} rejected"),
            Self::ZeroOperatorId => write!(f, "operator id must be non-zero"),
            Self::ZeroWorkKey => {
                write!(
                    f,
                    "work_key must be non-zero so duplicate work can be capped"
                )
            }
            Self::InvalidCoveragePermille(v) => {
                write!(f, "coverage {v} permille is outside 1..=1000")
            }
            Self::PartialValidatorCoverage(v) => write!(
                f,
                "full validator coverage must be 1000 permille, got {v}; partial coverage is a replay/relay/archive role, not a validator"
            ),
            Self::RoleCapability { role, claim } => {
                write!(f, "role {role:?} may not claim {claim}")
            }
            Self::NoMeasuredWork => write!(f, "receipt contains no measured work"),
            Self::BoundExceeded { field, value, max } => {
                write!(f, "{field} {value} exceeds bound {max}")
            }
            Self::ExceedsCoveredStream { field, value, max } => write!(
                f,
                "{field} {value} exceeds covered stream maximum {max} for its coverage"
            ),
            Self::Overflow(field) => write!(f, "checked arithmetic overflow in {field}"),
        }
    }
}

impl std::error::Error for ContributionError {}

type Result<T> = std::result::Result<T, ContributionError>;

fn validate_config(config: &EpochConfig) -> Result<()> {
    if config.replication_cap == 0 {
        return Err(ContributionError::InvalidConfig(
            "replication_cap must be non-zero",
        ));
    }
    if config.max_duration_secs == 0
        || config.max_txs_per_receipt == 0
        || config.max_bytes_per_receipt == 0
        || config.max_verified_txs_per_sec == 0
        || config.max_relay_copies == 0
        || config.max_bytes_per_sec == 0
    {
        return Err(ContributionError::InvalidConfig(
            "all max bounds must be non-zero",
        ));
    }
    if config.epoch_total_txs == Some(0) {
        return Err(ContributionError::InvalidConfig(
            "epoch_total_txs must be non-zero when supplied",
        ));
    }
    Ok(())
}

fn bound(field: &'static str, value: u64, max: u64) -> Result<()> {
    if value > max {
        return Err(ContributionError::BoundExceeded { field, value, max });
    }
    Ok(())
}

/// Structural + capability + plausibility validation of one receipt
/// against an epoch config. Evidence quality is *not* checked here:
/// unproven work is valid input that scores zero (module docs).
pub fn validate_receipt(config: &EpochConfig, receipt: &WorkReceipt) -> Result<()> {
    validate_config(config)?;
    if receipt.epoch != config.epoch {
        return Err(ContributionError::EpochMismatch {
            receipt_epoch: receipt.epoch,
            config_epoch: config.epoch,
        });
    }
    if receipt.operator_id == 0 {
        return Err(ContributionError::ZeroOperatorId);
    }
    if receipt.work_key == [0u8; 32] {
        return Err(ContributionError::ZeroWorkKey);
    }
    if !(1..=FULL_COVERAGE_PERMILLE).contains(&receipt.coverage_permille) {
        return Err(ContributionError::InvalidCoveragePermille(
            receipt.coverage_permille,
        ));
    }
    if receipt.role == Role::FullValidator && receipt.coverage_permille != FULL_COVERAGE_PERMILLE {
        return Err(ContributionError::PartialValidatorCoverage(
            receipt.coverage_permille,
        ));
    }

    // Role capability, reusing the small-operator role model: relay,
    // archive, and light roles never re-execute or claim execution
    // correctness; only the archive role stores history.
    let profile = role_profile(receipt.role);
    if receipt.txs_verified > 0 && !profile.reexecutes {
        return Err(ContributionError::RoleCapability {
            role: receipt.role,
            claim: "txs_verified (role does not re-execute)",
        });
    }
    if receipt.txs_relayed > 0 && !profile.distributes_data {
        return Err(ContributionError::RoleCapability {
            role: receipt.role,
            claim: "txs_relayed (role does not distribute data)",
        });
    }
    if receipt.txs_archived > 0 && !profile.stores_history {
        return Err(ContributionError::RoleCapability {
            role: receipt.role,
            claim: "txs_archived (role does not store history)",
        });
    }
    if receipt.bytes_served > 0 && !profile.distributes_data {
        return Err(ContributionError::RoleCapability {
            role: receipt.role,
            claim: "bytes_served (role does not distribute data)",
        });
    }

    let has_work = receipt.txs_verified > 0
        || receipt.txs_relayed > 0
        || receipt.txs_archived > 0
        || receipt.bytes_served > 0
        || (receipt.role == Role::LightClientWatcher && receipt.duration_secs > 0);
    if !has_work {
        return Err(ContributionError::NoMeasuredWork);
    }

    bound(
        "duration_secs",
        receipt.duration_secs,
        config.max_duration_secs,
    )?;
    if receipt.duration_secs == 0 {
        return Err(ContributionError::BoundExceeded {
            field: "duration_secs",
            value: 0,
            max: config.max_duration_secs,
        });
    }
    bound(
        "txs_verified",
        receipt.txs_verified,
        config.max_txs_per_receipt,
    )?;
    bound(
        "txs_relayed",
        receipt.txs_relayed,
        config.max_txs_per_receipt,
    )?;
    bound(
        "txs_archived",
        receipt.txs_archived,
        config.max_txs_per_receipt,
    )?;
    bound(
        "bytes_served",
        receipt.bytes_served,
        config.max_bytes_per_receipt,
    )?;

    // Re-execution rate plausibility: verified txs cannot exceed a
    // stated per-second ceiling times the claimed duration.
    let max_verified = (config.max_verified_txs_per_sec as u128)
        .checked_mul(receipt.duration_secs as u128)
        .ok_or(ContributionError::Overflow("verified rate bound"))?;
    let max_bytes = (config.max_bytes_per_sec as u128)
        .checked_mul(receipt.duration_secs as u128)
        .ok_or(ContributionError::Overflow("bytes rate bound"))?;
    if receipt.bytes_served as u128 > max_bytes {
        return Err(ContributionError::BoundExceeded {
            field: "bytes_served (rate)",
            value: receipt.bytes_served,
            max: u64::try_from(max_bytes).unwrap_or(u64::MAX),
        });
    }
    if receipt.txs_verified as u128 > max_verified {
        return Err(ContributionError::BoundExceeded {
            field: "txs_verified (rate)",
            value: receipt.txs_verified,
            max: u64::try_from(max_verified).unwrap_or(u64::MAX),
        });
    }

    // Covered-stream plausibility when the epoch total is known:
    // you cannot verify/archive more txs than your covered fraction
    // contains (ceil, so small coverages are not rounded to zero),
    // nor relay more than that fraction times the copy bound.
    if let Some(total) = config.epoch_total_txs {
        let covered = ((total as u128) * (receipt.coverage_permille as u128))
            .div_ceil(FULL_COVERAGE_PERMILLE as u128);
        let covered_u64 = u64::try_from(covered).unwrap_or(u64::MAX);
        for (field, value) in [
            ("txs_verified", receipt.txs_verified),
            ("txs_archived", receipt.txs_archived),
        ] {
            if value as u128 > covered {
                return Err(ContributionError::ExceedsCoveredStream {
                    field,
                    value,
                    max: covered_u64,
                });
            }
        }
        let relay_max = covered
            .checked_mul(config.max_relay_copies as u128)
            .ok_or(ContributionError::Overflow("relay covered bound"))?;
        if receipt.txs_relayed as u128 > relay_max {
            return Err(ContributionError::ExceedsCoveredStream {
                field: "txs_relayed",
                value: receipt.txs_relayed,
                max: u64::try_from(relay_max).unwrap_or(u64::MAX),
            });
        }
    }
    Ok(())
}

/// Raw score of one receipt, before replication capping. Zero when
/// evidence is missing, all-zero, or unchecked — self-reported work
/// earns nothing. A creditworthy-evidence receipt is fully validated
/// first ([`validate_receipt`]): checked-but-invalid work (wrong
/// epoch, role-capability violation, implausible counts) is an error,
/// never a positive score a standalone caller could credit without
/// going through [`aggregate_epoch`]. Checked `u128`
/// arithmetic throughout.
pub fn receipt_score(config: &EpochConfig, receipt: &WorkReceipt) -> Result<u128> {
    match receipt.root_evidence {
        Some(evidence) if evidence.is_creditworthy() => {}
        _ => return Ok(0),
    }
    validate_receipt(config, receipt)?;
    let w = &config.weights;
    let term = |count: u64, weight: u64, field: &'static str| -> Result<u128> {
        (count as u128)
            .checked_mul(weight as u128)
            .ok_or(ContributionError::Overflow(field))
    };
    // Non-overlapping terms — tx work and bytes served are the
    // same underlying work for relay/archive/validator, so score is
    // max(tx_terms, bytes_term), never their sum.
    let tx_terms = term(receipt.txs_verified, w.per_verified_tx, "verified score")?
        .checked_add(term(
            receipt.txs_relayed,
            w.per_relayed_tx,
            "relayed score",
        )?)
        .ok_or(ContributionError::Overflow("score"))?
        .checked_add(term(
            receipt.txs_archived,
            w.per_archived_tx,
            "archived score",
        )?)
        .ok_or(ContributionError::Overflow("score"))?;
    let bytes_term = term(
        receipt.bytes_served / 1_024,
        w.per_kib_served,
        "bytes score",
    )?;
    let mut score: u128 = tx_terms.max(bytes_term);
    let mut add = |value: u128, field: &'static str| -> Result<()> {
        score = score
            .checked_add(value)
            .ok_or(ContributionError::Overflow(field))?;
        Ok(())
    };
    if receipt.role == Role::LightClientWatcher {
        // Whole hours, scaled by coverage, floored (module docs).
        let watch = (receipt.duration_secs / 3_600) as u128;
        let scaled = watch
            .checked_mul(w.per_watch_hour_at_full_coverage as u128)
            .and_then(|v| v.checked_mul(receipt.coverage_permille as u128))
            .ok_or(ContributionError::Overflow("watch score"))?
            / (FULL_COVERAGE_PERMILLE as u128);
        add(scaled, "score")?;
    }
    Ok(score)
}

/// Per-operator epoch result. Credit is an accounting unit only
/// ([`CREDIT_UNIT_LABEL`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OperatorEpochCredit {
    pub operator_id: u64,
    /// Weighted measured-work score after evidence gating,
    /// replication capping, and any per-operator score cap.
    pub raw_score: u128,
    /// Share of the epoch credit pool (largest-remainder split).
    pub credit_units: u64,
    /// `floor(1000 * raw_score / total_score)`; display only, the
    /// credit split itself is exact and does not use this.
    pub share_permille_floor: u64,
    pub receipts_accepted: u64,
    /// Accepted receipts that scored zero for missing/unchecked
    /// evidence.
    pub receipts_zero_credit_no_evidence: u64,
    /// Accepted receipts that scored zero because the replication
    /// cap for their `work_key` (or their own duplicate of it) was
    /// already filled.
    pub receipts_zero_credit_replication_cap: u64,
    /// Credited receipts only: zero-credit receipts are in
    /// the `uncredited_*` fields, never inflating verified totals.
    pub txs_verified: u64,
    pub txs_relayed: u64,
    pub txs_archived: u64,
    pub bytes_served: u64,
    pub uncredited_txs_verified: u64,
    pub uncredited_txs_relayed: u64,
    pub uncredited_txs_archived: u64,
    pub uncredited_bytes_served: u64,
    /// Share of the optional external payment pool, in minor units.
    /// `Some` only when the caller supplied a pool. Only if
    /// protocol/customer pays; no promise.
    pub external_payment_if_paid_minor_units: Option<u64>,
}

/// Whole-epoch aggregation result, operators sorted by id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochAggregation {
    pub epoch: u64,
    pub total_credit_units: u64,
    /// Credit actually allocated: equals the pool when total score
    /// is non-zero, else zero (pool undistributed, not invented).
    pub allocated_credit_units: u64,
    pub total_raw_score: u128,
    /// Receipts skipped as invalid or duplicate-id instead of
    /// rejecting the whole epoch (pattern).
    pub receipts_skipped_invalid: u64,
    /// True unless produced by signed bound aggregation.
    pub unsigned_simulation_only: bool,
    pub operators: Vec<OperatorEpochCredit>,
    /// Echo of the caller's external pool, if any, so figures are
    /// never separated from their label. Only if protocol/customer
    /// pays; no promise.
    pub external_payment: Option<ExternalPaymentPool>,
}

/// Largest-remainder split of `pool` over `(operator_id, score)`
/// pairs sorted by operator id. Sums to `pool` exactly when total
/// score is non-zero; all zeros when it is zero. Ties on remainder
/// go to the lowest operator id. See module docs.
fn allocate(pool: u64, scores: &[(u64, u128)], total_score: u128) -> Result<BTreeMap<u64, u64>> {
    let mut out: BTreeMap<u64, u64> = scores.iter().map(|(id, _)| (*id, 0)).collect();
    if pool == 0 || total_score == 0 {
        return Ok(out);
    }
    let mut remainders: Vec<(u128, u64)> = Vec::with_capacity(scores.len());
    let mut allocated: u128 = 0;
    for (id, score) in scores {
        let numerator = (pool as u128)
            .checked_mul(*score)
            .ok_or(ContributionError::Overflow("pool allocation"))?;
        let floor_share = numerator / total_score;
        allocated = allocated
            .checked_add(floor_share)
            .ok_or(ContributionError::Overflow("pool allocation"))?;
        out.insert(
            *id,
            u64::try_from(floor_share).map_err(|_| ContributionError::Overflow("share"))?,
        );
        remainders.push((numerator % total_score, *id));
    }
    // Leftover is < operator count by construction of floor shares.
    let leftover = (pool as u128) - allocated;
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    for (_, id) in remainders.iter().take(leftover as usize) {
        let entry = out.get_mut(id).expect("operator from scores");
        *entry = entry
            .checked_add(1)
            .ok_or(ContributionError::Overflow("share remainder"))?;
    }
    Ok(out)
}

/// Aggregate one epoch's receipts into per-operator credit.
///
/// **Strict batch API**: invalid config, any invalid receipt, or
/// duplicate receipt ids reject the whole epoch, and the
/// `checked_against_canonical_root` flag is trusted. Do not feed
/// untrusted submissions here (one bad record would zero every
/// honest operator, pattern); use
/// [`aggregate_epoch_checked`], which skips/counts bad records and
/// compares roots in-module. Records with zero credit:
/// missing/unchecked evidence, work beyond the replication cap.
/// Input order does not affect the result. Copied-root and
/// self-reported-count limits apply either way
/// ([`COPIED_ROOT_LIMIT_LABEL`], [`SELF_REPORTED_COUNTS_LABEL`]).
pub fn aggregate_epoch(config: &EpochConfig, receipts: &[WorkReceipt]) -> Result<EpochAggregation> {
    validate_config(config)?;
    if receipts.len() > MAX_AGGREGATE_RECEIPTS {
        return Err(ContributionError::InvalidConfig(
            "receipts exceed MAX_AGGREGATE_RECEIPTS",
        ));
    }

    let mut seen_ids: BTreeSet<u64> = BTreeSet::new();
    for receipt in receipts {
        validate_receipt(config, receipt)?;
        if !seen_ids.insert(receipt.receipt_id) {
            return Err(ContributionError::DuplicateReceiptId(receipt.receipt_id));
        }
    }
    let receipts_skipped_invalid = 0u64;
    let accepted: Vec<&WorkReceipt> = receipts.iter().collect();
    let receipts = &accepted[..];

    // Replication cap selection, deterministic regardless of input
    // order: within each work_key, lowest (operator_id, receipt_id)
    // first; at most one credit-earning receipt per operator per
    // work_key; at most replication_cap per work_key in total.
    // Only evidence-creditworthy receipts compete for cap slots, so
    // fake receipts cannot block honest ones from earning.
    let mut eligible: Vec<&WorkReceipt> = receipts
        .iter()
        .copied()
        .filter(|r| {
            r.root_evidence
                .map(|e| e.is_creditworthy())
                .unwrap_or(false)
        })
        .collect();
    // Seed/work-key-bound hash rank, not lowest operator id,
    // so low-id grinding confers no replication-cap advantage.
    eligible.sort_by_key(|r| {
        (
            r.work_key,
            hash_domain(
                b"shc/contribution/replication-rank/v1",
                &[
                    &r.work_key,
                    &r.operator_id.to_be_bytes(),
                    &r.epoch.to_be_bytes(),
                ],
            ),
            r.receipt_id,
        )
    });
    let mut cap_used: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let mut operator_work_seen: BTreeSet<(u64, [u8; 32])> = BTreeSet::new();
    let mut capped_ids: BTreeSet<u64> = BTreeSet::new();
    for receipt in eligible {
        let used = cap_used.entry(receipt.work_key).or_insert(0);
        if *used >= config.replication_cap
            || !operator_work_seen.insert((receipt.operator_id, receipt.work_key))
        {
            capped_ids.insert(receipt.receipt_id);
        } else {
            *used += 1;
        }
    }

    let mut per_operator: BTreeMap<u64, OperatorEpochCredit> = BTreeMap::new();
    for receipt in receipts {
        let entry =
            per_operator
                .entry(receipt.operator_id)
                .or_insert_with(|| OperatorEpochCredit {
                    operator_id: receipt.operator_id,
                    ..Default::default()
                });
        entry.receipts_accepted += 1;
        let creditworthy = receipt
            .root_evidence
            .map(|e| e.is_creditworthy())
            .unwrap_or(false);
        let credited = creditworthy && !capped_ids.contains(&receipt.receipt_id);
        let add_count = |slot: &mut u64, value: u64, field: &'static str| -> Result<()> {
            *slot = slot
                .checked_add(value)
                .ok_or(ContributionError::Overflow(field))?;
            Ok(())
        };
        if credited {
            add_count(
                &mut entry.txs_verified,
                receipt.txs_verified,
                "txs_verified total",
            )?;
            add_count(
                &mut entry.txs_relayed,
                receipt.txs_relayed,
                "txs_relayed total",
            )?;
            add_count(
                &mut entry.txs_archived,
                receipt.txs_archived,
                "txs_archived total",
            )?;
            add_count(&mut entry.bytes_served, receipt.bytes_served, "bytes total")?;
        } else {
            add_count(
                &mut entry.uncredited_txs_verified,
                receipt.txs_verified,
                "uncredited txs_verified total",
            )?;
            add_count(
                &mut entry.uncredited_txs_relayed,
                receipt.txs_relayed,
                "uncredited txs_relayed total",
            )?;
            add_count(
                &mut entry.uncredited_txs_archived,
                receipt.txs_archived,
                "uncredited txs_archived total",
            )?;
            add_count(
                &mut entry.uncredited_bytes_served,
                receipt.bytes_served,
                "uncredited bytes total",
            )?;
        }
        if !creditworthy {
            entry.receipts_zero_credit_no_evidence += 1;
        } else if capped_ids.contains(&receipt.receipt_id) {
            entry.receipts_zero_credit_replication_cap += 1;
        } else {
            entry.raw_score = entry
                .raw_score
                .checked_add(receipt_score(config, receipt)?)
                .ok_or(ContributionError::Overflow("operator score"))?;
        }
    }

    if let Some(cap) = config.max_score_per_operator {
        for entry in per_operator.values_mut() {
            entry.raw_score = entry.raw_score.min(cap);
        }
    }

    let scores: Vec<(u64, u128)> = per_operator
        .values()
        .map(|e| (e.operator_id, e.raw_score))
        .collect();
    let mut total_raw_score: u128 = 0;
    for (_, score) in &scores {
        total_raw_score = total_raw_score
            .checked_add(*score)
            .ok_or(ContributionError::Overflow("total score"))?;
    }

    let credit = allocate(config.total_credit_units, &scores, total_raw_score)?;
    let external = match config.external_payment {
        Some(pool) => Some(allocate(pool.amount_minor_units, &scores, total_raw_score)?),
        None => None,
    };

    let mut allocated_credit_units: u64 = 0;
    for entry in per_operator.values_mut() {
        entry.credit_units = credit[&entry.operator_id];
        allocated_credit_units = allocated_credit_units
            .checked_add(entry.credit_units)
            .ok_or(ContributionError::Overflow("allocated credit"))?;
        entry.share_permille_floor = match entry
            .raw_score
            .checked_mul(FULL_COVERAGE_PERMILLE as u128)
            .and_then(|scaled| scaled.checked_div(total_raw_score))
        {
            Some(permille) => u64::try_from(permille)
                .map_err(|_| ContributionError::Overflow("share permille"))?,
            None if total_raw_score == 0 => 0,
            None => return Err(ContributionError::Overflow("share permille")),
        };
        entry.external_payment_if_paid_minor_units =
            external.as_ref().map(|m| m[&entry.operator_id]);
    }

    Ok(EpochAggregation {
        epoch: config.epoch,
        total_credit_units: config.total_credit_units,
        allocated_credit_units,
        total_raw_score,
        receipts_skipped_invalid,
        unsigned_simulation_only: true,
        operators: per_operator.into_values().collect(),
        external_payment: config.external_payment,
    })
}

/// Aggregate untrusted receipts with root evidence checked
/// **in-module** against
/// caller-supplied canonical roots keyed by `work_key` (
/// finding 4): the receipt's `checked_against_canonical_root`
/// flag is recomputed as `evidence.hash == canonical_roots[work_key]`
/// and the supplied flag is ignored, so setting the flag on a
/// fake/invented root earns zero. Work keys with no canonical
/// root earn zero. Exact remaining limits: a copied canonical
/// root still earns inside the replication cap
/// ([`COPIED_ROOT_LIMIT_LABEL`]), counts stay self-reported
/// ([`SELF_REPORTED_COUNTS_LABEL`]), and the canonical roots
/// themselves are a caller trust point. Invalid/duplicate
/// receipts are skipped and counted in
/// `receipts_skipped_invalid`, never rejecting the whole epoch.
pub fn aggregate_epoch_checked(
    config: &EpochConfig,
    receipts: &[WorkReceipt],
    canonical_roots: &BTreeMap<[u8; 32], [u8; 32]>,
) -> Result<EpochAggregation> {
    validate_config(config)?;
    if receipts.len() > MAX_AGGREGATE_RECEIPTS {
        return Err(ContributionError::InvalidConfig(
            "receipts exceed MAX_AGGREGATE_RECEIPTS",
        ));
    }
    let checked: Vec<WorkReceipt> = receipts
        .iter()
        .map(|receipt| {
            let mut receipt = *receipt;
            receipt.root_evidence = receipt.root_evidence.map(|evidence| RootEvidence {
                hash: evidence.hash,
                checked_against_canonical_root: canonical_roots
                    .get(&receipt.work_key)
                    .is_some_and(|root| *root == evidence.hash),
            });
            receipt
        })
        .collect();
    // Skip-and-count invalid/duplicate records in canonical
    // content order (only valid receipts compete for a receipt
    // id), so one bad record cannot grief the epoch and input
    // order cannot change the outcome.
    // Receipt-id uniqueness is scoped per operator, so
    // an attacker reusing a victim's receipt_id cannot zero the
    // victim. Same-operator duplicates are all skipped. Accepted
    // ids are remapped to a unique sequence (canonical order) for
    // the strict aggregator; ids are not part of the output.
    let mut id_counts: BTreeMap<(u64, u64), usize> = BTreeMap::new();
    for receipt in &checked {
        if validate_receipt(config, receipt).is_ok() {
            *id_counts
                .entry((receipt.operator_id, receipt.receipt_id))
                .or_insert(0) += 1;
        }
    }
    let mut accepted: Vec<WorkReceipt> = Vec::with_capacity(checked.len());
    let mut skipped = 0u64;
    for receipt in &checked {
        if validate_receipt(config, receipt).is_err()
            || id_counts
                .get(&(receipt.operator_id, receipt.receipt_id))
                .copied()
                .unwrap_or(0)
                > 1
        {
            skipped += 1;
            continue;
        }
        accepted.push(*receipt);
    }
    accepted.sort_by_key(|r| (r.operator_id, r.receipt_id, r.work_key));
    for (i, receipt) in accepted.iter_mut().enumerate() {
        receipt.receipt_id = i as u64 + 1;
    }
    let mut aggregation = aggregate_epoch(config, &accepted)?;
    aggregation.receipts_skipped_invalid = skipped;
    Ok(aggregation)
}

/// Stateful ingest for one epoch: rejects duplicate receipt ids as
/// they arrive instead of only at aggregation time. (Batch
/// [`aggregate_epoch`] skips duplicates instead; ingest is the
/// strict per-receipt API where the submitter gets the error.)
#[derive(Debug, Clone)]
pub struct ContributionLedger {
    config: EpochConfig,
    seen_receipt_ids: BTreeSet<u64>,
    receipts: Vec<WorkReceipt>,
}

impl ContributionLedger {
    pub fn new(config: EpochConfig) -> Result<Self> {
        validate_config(&config)?;
        Ok(Self {
            config,
            seen_receipt_ids: BTreeSet::new(),
            receipts: Vec::new(),
        })
    }

    /// Validate and record one receipt. Duplicate ids are rejected
    /// and not recorded; unproven work is recorded and scores zero
    /// at aggregation.
    pub fn ingest(&mut self, receipt: WorkReceipt) -> Result<()> {
        validate_receipt(&self.config, &receipt)?;
        // Retained state is capped fail-closed, like every
        // other ledger here; refusing beats forgetting seen ids
        // (which would reopen duplicate credit).
        if self.receipts.len() >= MAX_AGGREGATE_RECEIPTS {
            return Err(ContributionError::InvalidConfig(
                "ingest ledger exceeds MAX_AGGREGATE_RECEIPTS",
            ));
        }
        if !self.seen_receipt_ids.insert(receipt.receipt_id) {
            return Err(ContributionError::DuplicateReceiptId(receipt.receipt_id));
        }
        self.receipts.push(receipt);
        Ok(())
    }

    pub fn receipts(&self) -> &[WorkReceipt] {
        &self.receipts
    }

    pub fn aggregate(&self) -> Result<EpochAggregation> {
        aggregate_epoch(&self.config, &self.receipts)
    }
}

// ---------------------------------------------------------------------
// Receipt verification network simulation (local, deterministic)
// ---------------------------------------------------------------------
//
// Simple example: an epoch stream is split into 100 chunks. Each
// chunk is assigned to exactly 3 operators by a deterministic hash
// ranking (nobody picks their own easy chunk). Operators submit
// receipts claiming a chunk root. A receipt earns credit only if
// (1) the operator was assigned that chunk, (2) the claimed root
// equals the canonical root, (3) the tx count is exactly the chunk
// size, and (4) it is within the replication cap for that chunk.
// Credit is then the existing proportional split of a fixed pool
// over verified unique work only. Copies of the same chunk under
// many identities are detected as one duplicate-work group and earn
// nothing beyond the cap; fake roots and unassigned work earn zero.
//
// Honest limits: this is a local simulation with caller-supplied
// canonical roots and a caller-supplied seed. It is not a network,
// not identity, and not Sybil resistance: an actor who registers
// many operator ids *before* assignment receives assignments in
// proportion to ids registered (a test below measures exactly
// that), because nothing here makes an identity costly. What is
// proven is narrower: after assignment, duplicate/fake/unassigned
// receipts cannot multiply credit, coverage counts unique chunks
// once, and the fixed pool cannot be enlarged by splitting.
// No token, no payout promise; credit is accounting only
// ([`CREDIT_UNIT_LABEL`]).

/// Bounds for the simulation so adversarial configs cannot force
/// unbounded allocation or ranking work. Stated assumptions.
pub const MAX_SIM_CHUNKS: u64 = 100_000;
/// See [`MAX_SIM_CHUNKS`].
pub const MAX_SIM_OPERATORS: usize = 10_000;
/// See [`MAX_SIM_CHUNKS`].
pub const MAX_SIM_SUBMISSIONS: usize = 1_000_000;
/// Ranking work bound: `num_chunks * operators` must not exceed this.
pub const MAX_SIM_ASSIGNMENT_WORK: u128 = 20_000_000;
/// Per-chunk tx bound (keeps receipt duration/rate plausible).
pub const MAX_SIM_TXS_PER_CHUNK: u64 = 1_000_000_000;

const ASSIGN_DOMAIN: &[u8] = b"shc.receipt-network.assign.v1";
const WORK_KEY_DOMAIN: &[u8] = b"shc.receipt-network.work-key.v1";
const CANONICAL_ROOT_DOMAIN: &[u8] = b"shc.receipt-network.canonical-root.v1";

/// Simulation configuration. All values are caller assumptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptNetworkConfig {
    pub epoch: u64,
    /// Assignment seed; must be unpredictable before assignment in a
    /// real network, a deterministic input in this simulation.
    pub seed: [u8; 32],
    /// Stream split into this many equal chunks (units of work).
    pub num_chunks: u64,
    /// Txs per chunk; a receipt must claim exactly this many.
    pub txs_per_chunk: u64,
    /// Operators assigned per chunk = replication cap for credit.
    pub replication: u64,
    /// Fixed accounting-credit pool, split proportionally to
    /// verified unique work. Not a token; no payout promise.
    pub credit_pool_units: u64,
}

/// Why a simulation was refused before it ran (config/resource
/// bounds only). Adversarial *submissions* are not errors; they
/// are classified in the report. Duplicate/zero operator ids are
/// sanitized away, not errors (variants retained for API
/// compatibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptNetworkError {
    InvalidConfig(&'static str),
    DuplicateOperatorId(u64),
    ZeroOperatorId,
    Contribution(ContributionError),
}

impl fmt::Display for ReceiptNetworkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(what) => write!(f, "invalid receipt-network config: {what}"),
            Self::DuplicateOperatorId(id) => write!(f, "duplicate operator id {id}"),
            Self::ZeroOperatorId => write!(f, "operator id must be non-zero"),
            Self::Contribution(e) => write!(f, "contribution accounting failed: {e}"),
        }
    }
}

impl std::error::Error for ReceiptNetworkError {}

type SimResult<T> = std::result::Result<T, ReceiptNetworkError>;

/// Deterministic assignment of one chunk to its operators, in
/// hash-rank order (rank 0 first). Recomputable by anyone from the
/// config and operator list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkAssignment {
    pub chunk_id: u64,
    pub operator_ids: Vec<u64>,
}

/// One submitted receipt claim. Untrusted input: every field is
/// checked against assignment and canonical roots before credit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptSubmission {
    pub receipt_id: u64,
    pub operator_id: u64,
    pub chunk_id: u64,
    /// Claimed root for the chunk; must equal the canonical root.
    pub claimed_root: [u8; 32],
    /// Claimed verified txs; must equal `txs_per_chunk` exactly
    /// (inflated or partial claims earn nothing for the chunk).
    pub txs_verified: u64,
}

/// Per-operator simulation outcome. Credit only for verified,
/// assigned, in-cap unique chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OperatorNetworkResult {
    pub operator_id: u64,
    pub assigned_chunks: u64,
    pub submitted: u64,
    /// Credited receipts (assigned + canonical root + exact txs + in cap).
    pub verified_receipts: u64,
    /// Distinct chunks credited to this operator.
    pub verified_unique_chunks: u64,
    pub verified_unique_txs: u64,
    /// Valid-looking copies beyond the cap / own duplicate chunk.
    pub duplicate_submissions: u64,
    pub fake_root_rejected: u64,
    pub unassigned_rejected: u64,
    pub wrong_tx_count_rejected: u64,
    /// Proportional share of the fixed pool (accounting only).
    pub credit_units: u64,
    pub share_permille_floor: u64,
}

/// Same chunk claimed by many identities / many times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateChunkGroup {
    pub chunk_id: u64,
    /// Work identity shared by every copy of this chunk.
    pub work_key: [u8; 32],
    /// Distinct operator ids that submitted this chunk, sorted.
    pub distinct_operator_ids: Vec<u64>,
    /// Total submissions for this chunk (classified ones included).
    pub submissions: u64,
    /// Operators actually credited for this chunk, sorted.
    pub credited_operator_ids: Vec<u64>,
    /// Submissions that earned nothing for this chunk.
    pub excess_submissions: u64,
}

/// Whole-simulation report. Coverage counts each chunk once no
/// matter how many copies were submitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptNetworkReport {
    pub epoch: u64,
    pub num_chunks: u64,
    pub total_txs: u64,
    /// `num_chunks * replication` assigned slots.
    pub assigned_slots: u64,
    pub submitted: u64,
    /// Receipts credited (<= assigned slots, <= cap per chunk).
    pub verified_receipts: u64,
    /// Distinct chunks with at least one credited receipt.
    pub verified_unique_chunks: u64,
    /// `floor(verified_unique_chunks * 1000 / num_chunks)`.
    pub coverage_permille: u64,
    /// `(credited copies per chunk, chunk count)`, sorted by copies.
    pub replication_histogram: Vec<(u64, u64)>,
    pub duplicate_submissions: u64,
    pub fake_root_rejected: u64,
    pub unassigned_rejected: u64,
    pub wrong_tx_count_rejected: u64,
    pub unknown_operator_rejected: u64,
    pub chunk_out_of_range_rejected: u64,
    pub duplicate_receipt_id_rejected: u64,
    /// Equals the pool iff any verified work exists, else zero.
    pub allocated_credit_units: u64,
    /// Sorted by operator id; registered operators only (Sybil ids
    /// that never registered appear only in duplicate groups).
    pub operators: Vec<OperatorNetworkResult>,
    /// Chunks with excess copies, sorted by chunk id.
    pub duplicate_groups: Vec<DuplicateChunkGroup>,
}

/// Work identity for a chunk: every copy of the same chunk in the
/// same epoch shares it, whatever identity submits it.
pub fn work_key_for_chunk(epoch: u64, chunk_id: u64) -> [u8; 32] {
    hash_domain(
        WORK_KEY_DOMAIN,
        &[&epoch.to_be_bytes(), &chunk_id.to_be_bytes()],
    )
}

/// Deterministic stand-in canonical root for simulation ground
/// truth. This is not a real state root; real roots must come from
/// canonical replay, which this simulation does not perform.
pub fn simulation_canonical_root(seed: [u8; 32], epoch: u64, chunk_id: u64) -> [u8; 32] {
    hash_domain(
        CANONICAL_ROOT_DOMAIN,
        &[&seed, &epoch.to_be_bytes(), &chunk_id.to_be_bytes()],
    )
}

/// Deduplicate operator ids and drop zero ids instead of
/// rejecting the whole operator set (pattern):
/// one duplicate/zero record must not zero every honest operator.
fn sanitize_operator_ids(operator_ids: &[u64]) -> Vec<u64> {
    operator_ids
        .iter()
        .copied()
        .filter(|&id| id != 0)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn validate_sim_config(config: &ReceiptNetworkConfig, operator_ids: &[u64]) -> SimResult<()> {
    let invalid = ReceiptNetworkError::InvalidConfig;
    // A zero seed is known before registration closes, so
    // operator ids can be ground against the assignment ranking —
    // the same refusal weighted identity assignment and the
    // work-proof seed lifecycle already make.
    if config.seed == [0u8; 32] {
        return Err(invalid("assignment seed must be non-zero"));
    }
    if config.num_chunks == 0 || config.num_chunks > MAX_SIM_CHUNKS {
        return Err(invalid("num_chunks outside 1..=MAX_SIM_CHUNKS"));
    }
    if config.txs_per_chunk == 0 || config.txs_per_chunk > MAX_SIM_TXS_PER_CHUNK {
        return Err(invalid("txs_per_chunk outside 1..=MAX_SIM_TXS_PER_CHUNK"));
    }
    if operator_ids.is_empty() || operator_ids.len() > MAX_SIM_OPERATORS {
        return Err(invalid("operator count outside 1..=MAX_SIM_OPERATORS"));
    }
    if config.replication == 0 || config.replication > operator_ids.len() as u64 {
        return Err(invalid("replication outside 1..=operator count"));
    }
    if (config.num_chunks as u128) * (operator_ids.len() as u128) > MAX_SIM_ASSIGNMENT_WORK {
        return Err(invalid(
            "num_chunks * operators exceeds assignment work bound",
        ));
    }
    // operator_ids must already be sanitized (deduplicated,
    // non-zero) by sanitize_operator_ids.
    debug_assert!(operator_ids.iter().all(|&id| id != 0));
    Ok(())
}

/// Deterministic sampled challenge assignment: each chunk goes to
/// the `replication` operators with the lowest
/// `hash(seed, epoch, chunk, operator)` ranks (operator id breaks
/// ties). Input operator order does not affect the result, and no
/// operator can self-select an easier chunk.
pub fn assign_chunk_challenges(
    config: &ReceiptNetworkConfig,
    operator_ids: &[u64],
) -> SimResult<Vec<ChunkAssignment>> {
    let operator_ids = &sanitize_operator_ids(operator_ids)[..];
    validate_sim_config(config, operator_ids)?;
    let mut assignments = Vec::with_capacity(config.num_chunks as usize);
    for chunk_id in 0..config.num_chunks {
        let mut ranked: Vec<([u8; 32], u64)> = operator_ids
            .iter()
            .map(|&operator_id| {
                (
                    hash_domain(
                        ASSIGN_DOMAIN,
                        &[
                            &config.seed,
                            &config.epoch.to_be_bytes(),
                            &chunk_id.to_be_bytes(),
                            &operator_id.to_be_bytes(),
                        ],
                    ),
                    operator_id,
                )
            })
            .collect();
        ranked.sort();
        assignments.push(ChunkAssignment {
            chunk_id,
            operator_ids: ranked
                .into_iter()
                .take(config.replication as usize)
                .map(|(_, id)| id)
                .collect(),
        });
    }
    Ok(assignments)
}

/// Honest receipts for every assigned slot, for simulation setup.
/// Receipt ids are sequential from `first_receipt_id` (saturating at
/// `u64::MAX`). Assignments whose chunk has no canonical root are
/// skipped rather than panicking on the index; with
/// assignments from [`assign_chunk_challenges`] and a root per chunk
/// nothing is skipped.
pub fn honest_submissions(
    config: &ReceiptNetworkConfig,
    assignments: &[ChunkAssignment],
    canonical_roots: &[[u8; 32]],
    first_receipt_id: u64,
) -> Vec<ReceiptSubmission> {
    let mut out = Vec::new();
    let mut receipt_id = first_receipt_id;
    for assignment in assignments {
        let Some(claimed_root) = usize::try_from(assignment.chunk_id)
            .ok()
            .and_then(|chunk| canonical_roots.get(chunk))
            .copied()
        else {
            continue;
        };
        for &operator_id in &assignment.operator_ids {
            out.push(ReceiptSubmission {
                receipt_id,
                operator_id,
                chunk_id: assignment.chunk_id,
                claimed_root,
                txs_verified: config.txs_per_chunk,
            });
            receipt_id = receipt_id.saturating_add(1);
        }
    }
    out
}

/// Run the receipt verification simulation. Deterministic and
/// independent of submission input order: duplicate receipt ids are
/// resolved by sorted content, credit selection by
/// `(chunk, operator, receipt)` order. Adversarial submissions are
/// counted by rejection reason and earn exactly zero.
pub fn simulate_receipt_network(
    config: &ReceiptNetworkConfig,
    operator_ids: &[u64],
    canonical_roots: &[[u8; 32]],
    submissions: &[ReceiptSubmission],
) -> SimResult<ReceiptNetworkReport> {
    let sanitized = sanitize_operator_ids(operator_ids);
    let operator_ids = &sanitized[..];
    validate_sim_config(config, operator_ids)?;
    if canonical_roots.len() as u64 != config.num_chunks {
        return Err(ReceiptNetworkError::InvalidConfig(
            "canonical_roots length must equal num_chunks",
        ));
    }
    if canonical_roots.contains(&[0u8; 32]) {
        return Err(ReceiptNetworkError::InvalidConfig(
            "canonical roots must be non-zero (zero root is indistinguishable from no evidence)",
        ));
    }
    if submissions.len() > MAX_SIM_SUBMISSIONS {
        return Err(ReceiptNetworkError::InvalidConfig(
            "submissions exceed MAX_SIM_SUBMISSIONS",
        ));
    }
    let assignments = assign_chunk_challenges(config, operator_ids)?;
    let assigned: BTreeMap<u64, BTreeSet<u64>> = assignments
        .iter()
        .map(|a| (a.chunk_id, a.operator_ids.iter().copied().collect()))
        .collect();
    let registered: BTreeSet<u64> = operator_ids.iter().copied().collect();

    let mut per_operator: BTreeMap<u64, OperatorNetworkResult> = operator_ids
        .iter()
        .map(|&id| {
            (
                id,
                OperatorNetworkResult {
                    operator_id: id,
                    ..Default::default()
                },
            )
        })
        .collect();
    for assignment in &assignments {
        for id in &assignment.operator_ids {
            per_operator
                .get_mut(id)
                .expect("assigned is registered")
                .assigned_chunks += 1;
        }
    }

    let mut report = ReceiptNetworkReport {
        epoch: config.epoch,
        num_chunks: config.num_chunks,
        total_txs: config
            .num_chunks
            .checked_mul(config.txs_per_chunk)
            .ok_or(ReceiptNetworkError::InvalidConfig("total txs overflow"))?,
        assigned_slots: config.num_chunks * config.replication,
        submitted: submissions.len() as u64,
        verified_receipts: 0,
        verified_unique_chunks: 0,
        coverage_permille: 0,
        replication_histogram: Vec::new(),
        duplicate_submissions: 0,
        fake_root_rejected: 0,
        unassigned_rejected: 0,
        wrong_tx_count_rejected: 0,
        unknown_operator_rejected: 0,
        chunk_out_of_range_rejected: 0,
        duplicate_receipt_id_rejected: 0,
        allocated_credit_units: 0,
        operators: Vec::new(),
        duplicate_groups: Vec::new(),
    };

    // Duplicate receipt ids: sorted-content order decides the one
    // candidate; the rest are rejected copies, whatever they claim.
    let mut ordered: Vec<ReceiptSubmission> = submissions.to_vec();
    ordered.sort_by_key(|s| {
        (
            s.receipt_id,
            s.operator_id,
            s.chunk_id,
            s.claimed_root,
            s.txs_verified,
        )
    });
    let mut seen_receipt_ids = BTreeSet::new();
    let mut candidates: Vec<ReceiptSubmission> = Vec::new();
    for sub in ordered {
        if seen_receipt_ids.insert(sub.receipt_id) {
            candidates.push(sub);
        } else {
            report.duplicate_receipt_id_rejected += 1;
        }
    }
    // Credit selection order is content order, not arrival order.
    candidates.sort_by_key(|s| (s.chunk_id, s.operator_id, s.receipt_id));

    // Per-chunk bookkeeping for coverage + duplicate/Sybil groups.
    let mut chunk_submitters: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut chunk_submissions: BTreeMap<u64, u64> = BTreeMap::new();
    let mut chunk_credited: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut credited: Vec<ReceiptSubmission> = Vec::new();

    for sub in candidates {
        if sub.chunk_id >= config.num_chunks {
            report.chunk_out_of_range_rejected += 1;
            continue;
        }
        chunk_submitters
            .entry(sub.chunk_id)
            .or_default()
            .insert(sub.operator_id);
        *chunk_submissions.entry(sub.chunk_id).or_insert(0) += 1;
        if !registered.contains(&sub.operator_id) {
            // Unregistered identity: counts toward the duplicate
            // group (Sybil copies are visible) but can never earn.
            // Assigned-work check below would also reject it; the
            // distinct counter keeps "never registered" visible.
            report.unknown_operator_rejected += 1;
            report.unassigned_rejected += 1;
            continue;
        }
        let entry = per_operator.get_mut(&sub.operator_id).expect("registered");
        entry.submitted += 1;
        if !assigned[&sub.chunk_id].contains(&sub.operator_id) {
            entry.unassigned_rejected += 1;
            report.unassigned_rejected += 1;
            continue;
        }
        if sub.claimed_root != canonical_roots[sub.chunk_id as usize] {
            entry.fake_root_rejected += 1;
            report.fake_root_rejected += 1;
            continue;
        }
        if sub.txs_verified != config.txs_per_chunk {
            entry.wrong_tx_count_rejected += 1;
            report.wrong_tx_count_rejected += 1;
            continue;
        }
        let credited_ops = chunk_credited.entry(sub.chunk_id).or_default();
        if credited_ops.contains(&sub.operator_id)
            || credited_ops.len() as u64 >= config.replication
        {
            // Same work again: own duplicate, or beyond the
            // replication cap. Detected, counted, zero credit.
            entry.duplicate_submissions += 1;
            report.duplicate_submissions += 1;
            continue;
        }
        credited_ops.insert(sub.operator_id);
        credited.push(sub);
    }

    // Proportional credit over verified unique work only, via the
    // epoch accounting above (fixed pool, largest-remainder split,
    // replication cap re-checked there as defense in depth).
    let coverage_permille = FULL_COVERAGE_PERMILLE
        .div_ceil(config.num_chunks)
        .clamp(1, FULL_COVERAGE_PERMILLE);
    let duration_secs = (config.txs_per_chunk / DEFAULT_MAX_VERIFIED_TXS_PER_SEC) + 1;
    let receipts: Vec<WorkReceipt> = credited
        .iter()
        .map(|sub| WorkReceipt {
            receipt_id: sub.receipt_id,
            operator_id: sub.operator_id,
            epoch: config.epoch,
            role: Role::ReplayVerifier,
            coverage_permille,
            txs_verified: sub.txs_verified,
            txs_relayed: 0,
            txs_archived: 0,
            bytes_served: 0,
            duration_secs,
            work_key: work_key_for_chunk(config.epoch, sub.chunk_id),
            root_evidence: Some(RootEvidence {
                hash: canonical_roots[sub.chunk_id as usize],
                checked_against_canonical_root: true,
            }),
        })
        .collect();
    let mut epoch_config =
        EpochConfig::new(config.epoch, config.credit_pool_units, config.replication);
    epoch_config.epoch_total_txs = Some(report.total_txs);
    let aggregation =
        aggregate_epoch(&epoch_config, &receipts).map_err(ReceiptNetworkError::Contribution)?;
    report.allocated_credit_units = aggregation.allocated_credit_units;
    for op in &aggregation.operators {
        let entry = per_operator.get_mut(&op.operator_id).expect("registered");
        entry.credit_units = op.credit_units;
        entry.share_permille_floor = op.share_permille_floor;
    }
    for sub in &credited {
        let entry = per_operator.get_mut(&sub.operator_id).expect("registered");
        entry.verified_receipts += 1;
        entry.verified_unique_chunks += 1;
        entry.verified_unique_txs += sub.txs_verified;
    }
    report.verified_receipts = credited.len() as u64;
    report.verified_unique_chunks = chunk_credited
        .values()
        .filter(|ops| !ops.is_empty())
        .count() as u64;
    report.coverage_permille =
        report.verified_unique_chunks * FULL_COVERAGE_PERMILLE / config.num_chunks;
    let mut histogram: BTreeMap<u64, u64> = BTreeMap::new();
    for chunk_id in 0..config.num_chunks {
        let copies = chunk_credited
            .get(&chunk_id)
            .map(|ops| ops.len() as u64)
            .unwrap_or(0);
        *histogram.entry(copies).or_insert(0) += 1;
    }
    report.replication_histogram = histogram.into_iter().collect();
    for (chunk_id, total) in &chunk_submissions {
        let credited_ops: Vec<u64> = chunk_credited
            .get(chunk_id)
            .map(|ops| ops.iter().copied().collect())
            .unwrap_or_default();
        let excess = total - credited_ops.len() as u64;
        if excess > 0 {
            report.duplicate_groups.push(DuplicateChunkGroup {
                chunk_id: *chunk_id,
                work_key: work_key_for_chunk(config.epoch, *chunk_id),
                distinct_operator_ids: chunk_submitters[chunk_id].iter().copied().collect(),
                submissions: *total,
                credited_operator_ids: credited_ops,
                excess_submissions: excess,
            });
        }
    }
    report.operators = per_operator.into_values().collect();
    Ok(report)
}

// ---------------------------------------------------------------------
// Bound aggregation: assigned work only,
// identity-capped credit. This is the only aggregation path that
// may feed credit for untrusted operators; `aggregate_epoch` /
// `aggregate_epoch_checked` remain accounting models in which an
// invented `work_key` or a copied canonical root inside the
// replication cap can still earn.
// ---------------------------------------------------------------------

/// Resource bounds for bound aggregation inputs (mirrors the
/// work-proof/identity caps): adversarial batches cannot force
/// unbounded signature verification or set construction.
pub const MAX_BOUND_SIGNED_RECEIPTS: usize = 1_000_000;
/// See [`MAX_BOUND_SIGNED_RECEIPTS`].
pub const MAX_BOUND_ASSIGNMENTS: usize = 1_000_000;
/// See [`MAX_BOUND_SIGNED_RECEIPTS`] (identity-set scale).
pub const MAX_BOUND_OPERATORS: usize = 10_000;

/// Work key for a bound-credit chunk: domain-separated digest of
/// `(epoch, chunk_id, challenge_id)`, so a contribution assignment
/// is tied to the exact challenged work the bound work-proof layer
/// credited — not an invented key, and not replayable into another
/// epoch or challenge. Derive assignments only for pairs in
/// `BoundCreditLedger::final_credited_pairs`.
pub fn bound_work_key(epoch: u64, chunk_id: u64, challenge_id: &[u8; 32]) -> [u8; 32] {
    hash_domain(
        b"shc/contribution/bound-work-key/v1",
        &[&epoch.to_be_bytes(), &chunk_id.to_be_bytes(), challenge_id],
    )
}

/// Label for bound-aggregation figures.
pub const BOUND_AGGREGATION_LABEL: &str = "bound aggregation only: receipts earn only for assigned (operator, work_key) pairs \
     with the assigned root, under per-operator identity credit caps; unassigned, invented-work, \
     copied-by-unassigned, and uncapped-operator receipts earn zero; execution proof and identity \
     custody come from the work-proof/identity layers, accounting only, no token or payout promise";

/// Bound aggregation outcome: the capped epoch aggregation plus
/// exact zero-credit accounting for what the bound layer removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundEpochAggregation {
    pub aggregation: EpochAggregation,
    /// Receipts excluded before aggregation because the
    /// (operator, work_key) pair was not assigned, the assignment
    /// was ambiguous, or the evidence root was not the assigned
    /// root. These earn exactly zero and do not occupy
    /// replication-cap slots.
    pub receipts_zero_credit_unassigned: u64,
    /// Credit units removed by per-operator identity caps
    /// (leftover stays undistributed, never reallocated past a cap).
    pub credit_capped_units: u64,
}

/// Aggregate only assigned, root-matching receipts under
/// per-operator credit caps.
///
/// * `assigned` entries are `(operator_id, work_key,
///   assigned_root)` from the assignment layer (weighted identity
///   assignment + bound work-proof credit). A receipt whose pair
///   is absent, whose assignment entries conflict, or whose
///   evidence hash differs from the assigned root earns zero and
///   is excluded before replication-cap selection, so copies and
///   invented work cannot block honest operators. The
///   `checked_against_canonical_root` flag is recomputed here
///   against the assigned root; the supplied flag is ignored.
/// * `credit_caps` entries are `(operator_id, cap_units)` from
///   the verified-identity layer. An operator with no cap entry
///   is capped at zero (fail closed); duplicate entries take the
///   minimum, so repeating an operator cannot raise its cap.
///   Capped credit (and any external-payment share, scaled by the
///   same fraction) stays undistributed.
/// * Invalid/duplicate receipts are skipped and counted, never
///   rejecting the epoch.
///
/// Exact limits: an *assigned* operator copying the assigned root
/// still passes this layer — copy resistance is the bound
/// work-proof layer's private-input commit-reveal, and identity
/// cost is the verified-identity layer; neither custody nor a
/// proof system exists in this crate ([`BOUND_AGGREGATION_LABEL`]).
/// Counts remain self-reported within plausibility bounds
/// ([`SELF_REPORTED_COUNTS_LABEL`]). No token, no payout promise.
pub fn aggregate_epoch_bound(
    config: &EpochConfig,
    receipts: &[WorkReceipt],
    assigned: &[(u64, [u8; 32], [u8; 32])],
    credit_caps: &[(u64, u64)],
) -> Result<BoundEpochAggregation> {
    validate_config(config)?;
    if receipts.len() > MAX_BOUND_SIGNED_RECEIPTS
        || assigned.len() > MAX_BOUND_ASSIGNMENTS
        || credit_caps.len() > MAX_BOUND_OPERATORS
    {
        return Err(ContributionError::InvalidConfig(
            "bound aggregation input exceeds resource bound",
        ));
    }
    let mut assigned_root: BTreeMap<(u64, [u8; 32]), [u8; 32]> = BTreeMap::new();
    let mut ambiguous: BTreeSet<(u64, [u8; 32])> = BTreeSet::new();
    for &(operator_id, work_key, root) in assigned {
        if operator_id == 0 || work_key == [0u8; 32] || root == [0u8; 32] {
            continue;
        }
        match assigned_root.get(&(operator_id, work_key)) {
            Some(existing) if *existing != root => {
                ambiguous.insert((operator_id, work_key));
            }
            Some(_) => {}
            None => {
                assigned_root.insert((operator_id, work_key), root);
            }
        }
    }

    let mut bound_receipts: Vec<WorkReceipt> = Vec::with_capacity(receipts.len());
    let mut receipts_zero_credit_unassigned = 0u64;
    for receipt in receipts {
        let pair = (receipt.operator_id, receipt.work_key);
        let root_matches = !ambiguous.contains(&pair)
            && assigned_root.get(&pair).is_some_and(|root| {
                receipt
                    .root_evidence
                    .is_some_and(|evidence| evidence.hash == *root)
            });
        if !root_matches {
            receipts_zero_credit_unassigned += 1;
            continue;
        }
        let mut receipt = *receipt;
        receipt.root_evidence = receipt.root_evidence.map(|evidence| RootEvidence {
            hash: evidence.hash,
            // Recomputed against the assigned root above.
            checked_against_canonical_root: true,
        });
        bound_receipts.push(receipt);
    }

    // Skip-and-count invalid/duplicate records in canonical
    // content order (same rule as aggregate_epoch_checked).
    // Per-operator receipt-id scope (see checked path).
    let mut id_counts: BTreeMap<(u64, u64), usize> = BTreeMap::new();
    for receipt in &bound_receipts {
        if validate_receipt(config, receipt).is_ok() {
            *id_counts
                .entry((receipt.operator_id, receipt.receipt_id))
                .or_insert(0) += 1;
        }
    }
    let mut accepted: Vec<WorkReceipt> = Vec::with_capacity(bound_receipts.len());
    let mut skipped = 0u64;
    for receipt in &bound_receipts {
        if validate_receipt(config, receipt).is_err()
            || id_counts
                .get(&(receipt.operator_id, receipt.receipt_id))
                .copied()
                .unwrap_or(0)
                > 1
        {
            skipped += 1;
            continue;
        }
        accepted.push(*receipt);
    }
    accepted.sort_by_key(|r| (r.operator_id, r.receipt_id, r.work_key));
    for (i, receipt) in accepted.iter_mut().enumerate() {
        receipt.receipt_id = i as u64 + 1;
    }
    let mut aggregation = aggregate_epoch(config, &accepted)?;
    aggregation.receipts_skipped_invalid = skipped;

    // Identity caps, fail closed: absent operator => cap 0,
    // duplicate entries => minimum cap.
    let mut cap_of: BTreeMap<u64, u64> = BTreeMap::new();
    for &(operator_id, cap) in credit_caps {
        let entry = cap_of.entry(operator_id).or_insert(cap);
        *entry = (*entry).min(cap);
    }
    let mut credit_capped_units = 0u64;
    let mut allocated = 0u64;
    for operator in &mut aggregation.operators {
        let cap = cap_of.get(&operator.operator_id).copied().unwrap_or(0);
        if cap == 0 {
            // Cap zero must zero the external-payment
            // share too. Scaling only when credit_units > cap left
            // the full external share in place whenever credit
            // rounded to 0 (small credit pool, large external pool,
            // or a zero credit pool): an uncapped/unbonded identity
            // earned payment while earning zero credit.
            credit_capped_units += operator.credit_units;
            operator.credit_units = 0;
            if operator.external_payment_if_paid_minor_units.is_some() {
                operator.external_payment_if_paid_minor_units = Some(0);
            }
        } else if operator.credit_units > cap {
            credit_capped_units += operator.credit_units - cap;
            if let Some(external) = operator.external_payment_if_paid_minor_units {
                operator.external_payment_if_paid_minor_units = Some(
                    ((external as u128) * (cap as u128) / (operator.credit_units as u128)) as u64,
                );
            }
            operator.credit_units = cap;
        }
        // Implied external cap. The credit cap is a weight
        // share of the credit pool, so the same share of any
        // external pool is `floor(external_pool * cap / pool)`.
        // Scaling only when credit exceeded the cap left two holes:
        // a zero credit pool with a caller-supplied non-zero cap
        // paid the full external share for zero credit, and credit
        // rounding down to the cap let the external share exceed
        // its weight share by up to `external_pool / pool`. Cap the
        // external share directly; excess stays undistributed.
        if let (Some(external), Some(pool)) = (
            operator.external_payment_if_paid_minor_units,
            config.external_payment,
        ) {
            let implied_cap = if config.total_credit_units == 0 {
                0
            } else {
                ((pool.amount_minor_units as u128) * (cap as u128)
                    / (config.total_credit_units as u128))
                    .min(pool.amount_minor_units as u128) as u64
            };
            operator.external_payment_if_paid_minor_units = Some(external.min(implied_cap));
        }
        allocated = allocated
            .checked_add(operator.credit_units)
            .ok_or(ContributionError::Overflow("bound allocated credit"))?;
    }
    aggregation.allocated_credit_units = allocated;

    Ok(BoundEpochAggregation {
        aggregation,
        receipts_zero_credit_unassigned,
        credit_capped_units,
    })
}

/// Canonical signing bytes for a work receipt: every field
/// bound, domain-separated, length-prefixed.
impl WorkReceipt {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let role_rank: u8 = match self.role {
            Role::FullValidator => 0,
            Role::ReplayVerifier => 1,
            Role::StateDiffRelay => 2,
            Role::ArchiveIndexContributor => 3,
            Role::LightClientWatcher => 4,
        };
        let mut out = Vec::with_capacity(256);
        let mut field = |bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(bytes);
        };
        field(b"shc/contribution/work-receipt/v1");
        field(&self.receipt_id.to_be_bytes());
        field(&self.operator_id.to_be_bytes());
        field(&self.epoch.to_be_bytes());
        field(&[role_rank]);
        field(&self.coverage_permille.to_be_bytes());
        field(&self.txs_verified.to_be_bytes());
        field(&self.txs_relayed.to_be_bytes());
        field(&self.txs_archived.to_be_bytes());
        field(&self.bytes_served.to_be_bytes());
        field(&self.duration_secs.to_be_bytes());
        field(&self.work_key);
        match &self.root_evidence {
            Some(evidence) => {
                field(&[1]);
                field(&evidence.hash);
                // Bind the checked flag inside the signature.
                // It was the one receipt field outside the signed
                // bytes, so a receipt signed as unchecked evidence
                // could be flipped to checked after signing and
                // still verify — credit-relevant tampering with a
                // valid signature. (Bound paths recompute the flag
                // and never trusted it, but a signed receipt must
                // be tamper-evident as a whole.) Signatures made
                // over the old encoding fail closed.
                field(&[u8::from(evidence.checked_against_canonical_root)]);
            }
            None => field(&[0]),
        }
        out
    }
}

/// A work receipt signed by the operator's registered work key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedWorkReceipt {
    pub receipt: WorkReceipt,
    pub signature: [u8; 64],
}

/// Assignment with role and per-role count bounds: a receipt
/// earns only in its assigned role and within these exact maxima,
/// not merely broad plausibility bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundAssignment {
    pub operator_id: u64,
    pub work_key: [u8; 32],
    pub assigned_root: [u8; 32],
    pub role: Role,
    pub max_coverage_permille: u64,
    pub max_txs_verified: u64,
    pub max_txs_relayed: u64,
    pub max_txs_archived: u64,
    pub max_bytes_served: u64,
    pub max_duration_secs: u64,
}

/// Signed bound aggregation: the credit-bearing bound path.
/// Unlike legacy [`aggregate_epoch_bound`] (unsigned, self-reported
/// counts/role — retained as an accounting model only), every
/// receipt here must verify under the operator's registered work
/// pubkey (`operator_pubkeys`, ambiguous duplicates fail closed),
/// match its assignment's role/root, and stay within the
/// assignment's exact count bounds. Forged, role-swapped, or
/// count-inflated receipts earn zero and are counted unassigned.
#[allow(clippy::too_many_arguments)]
pub fn aggregate_epoch_bound_signed(
    config: &EpochConfig,
    signed: &[SignedWorkReceipt],
    assignments: &[BoundAssignment],
    credit_caps: &[(u64, u64)],
    operator_pubkeys: &[(u64, [u8; 32])],
    verify_signature: &dyn Fn(&[u8; 32], &[u8; 64], &[u8]) -> bool,
) -> Result<BoundEpochAggregation> {
    validate_config(config)?;
    if signed.len() > MAX_BOUND_SIGNED_RECEIPTS
        || assignments.len() > MAX_BOUND_ASSIGNMENTS
        || credit_caps.len() > MAX_BOUND_OPERATORS
        || operator_pubkeys.len() > MAX_BOUND_OPERATORS
    {
        return Err(ContributionError::InvalidConfig(
            "bound signed aggregation input exceeds resource bound",
        ));
    }
    let mut pubkey_of: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    let mut ambiguous_pubkey: BTreeSet<u64> = BTreeSet::new();
    for &(operator_id, pubkey) in operator_pubkeys {
        if operator_id == 0 || pubkey == [0u8; 32] {
            continue;
        }
        match pubkey_of.get(&operator_id) {
            Some(existing) if *existing != pubkey => {
                ambiguous_pubkey.insert(operator_id);
            }
            Some(_) => {}
            None => {
                pubkey_of.insert(operator_id, pubkey);
            }
        }
    }
    // One work pubkey bound to >1 operator fails closed
    // for every such operator (one key must not sign for many ids).
    {
        let mut owners: BTreeMap<[u8; 32], BTreeSet<u64>> = BTreeMap::new();
        for &(operator_id, pubkey) in operator_pubkeys {
            if operator_id != 0 && pubkey != [0u8; 32] {
                owners.entry(pubkey).or_default().insert(operator_id);
            }
        }
        for operators in owners.values() {
            if operators.len() > 1 {
                ambiguous_pubkey.extend(operators.iter().copied());
            }
        }
    }
    let mut assignment_of: BTreeMap<(u64, [u8; 32]), BoundAssignment> = BTreeMap::new();
    let mut ambiguous_assignment: BTreeSet<(u64, [u8; 32])> = BTreeSet::new();
    for assignment in assignments {
        // Degenerate assignments fail closed: a zero operator/key/
        // root or an impossible coverage/duration bound can never
        // match a creditable receipt (a zero assigned root would
        // otherwise "match" zero evidence).
        if assignment.operator_id == 0
            || assignment.work_key == [0u8; 32]
            || assignment.assigned_root == [0u8; 32]
            || assignment.max_coverage_permille == 0
            || assignment.max_coverage_permille > FULL_COVERAGE_PERMILLE
            || assignment.max_duration_secs == 0
        {
            continue;
        }
        let pair = (assignment.operator_id, assignment.work_key);
        match assignment_of.get(&pair) {
            Some(existing) if existing != assignment => {
                ambiguous_assignment.insert(pair);
            }
            Some(_) => {}
            None => {
                assignment_of.insert(pair, *assignment);
            }
        }
    }
    let mut receipts: Vec<WorkReceipt> = Vec::new();
    let mut excluded = 0u64;
    // Dedupe exact signed receipts before any verification.
    let mut seen_signed: BTreeSet<[u8; 32]> = BTreeSet::new();
    for entry in signed {
        let dedup_key = hash_domain(
            b"shc/contribution/signed-receipt-dedup/v1",
            &[&entry.receipt.signing_bytes(), &entry.signature],
        );
        if !seen_signed.insert(dedup_key) {
            excluded += 1;
            continue;
        }
        let receipt = &entry.receipt;
        let pair = (receipt.operator_id, receipt.work_key);
        // Assignment/bounds (cheap) before signature verification
        // (expensive): unauthenticated receipts cannot force verify
        // work for unassigned pairs.
        let ok = !ambiguous_pubkey.contains(&receipt.operator_id)
            && !ambiguous_assignment.contains(&pair)
            && assignment_of.get(&pair).is_some_and(|a| {
                receipt.role == a.role
                    && receipt.coverage_permille <= a.max_coverage_permille
                    && receipt.txs_verified <= a.max_txs_verified
                    && receipt.txs_relayed <= a.max_txs_relayed
                    && receipt.txs_archived <= a.max_txs_archived
                    && receipt.bytes_served <= a.max_bytes_served
                    && receipt.duration_secs <= a.max_duration_secs
                    && receipt
                        .root_evidence
                        .is_some_and(|evidence| evidence.hash == a.assigned_root)
            })
            && pubkey_of.get(&receipt.operator_id).is_some_and(|pubkey| {
                entry.signature != [0u8; 64]
                    && verify_signature(pubkey, &entry.signature, &receipt.signing_bytes())
            });
        if ok {
            receipts.push(*receipt);
        } else {
            excluded += 1;
        }
    }
    let assigned: Vec<(u64, [u8; 32], [u8; 32])> = assignment_of
        .values()
        .map(|a| (a.operator_id, a.work_key, a.assigned_root))
        .collect();
    let mut bound = aggregate_epoch_bound(config, &receipts, &assigned, credit_caps)?;
    bound.aggregation.unsigned_simulation_only = false;
    bound.receipts_zero_credit_unassigned += excluded;
    Ok(bound)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence() -> Option<RootEvidence> {
        Some(RootEvidence {
            hash: [7u8; 32],
            checked_against_canonical_root: true,
        })
    }

    fn replay(receipt_id: u64, operator_id: u64, txs_verified: u64, work: u8) -> WorkReceipt {
        WorkReceipt {
            receipt_id,
            operator_id,
            epoch: 1,
            role: Role::ReplayVerifier,
            coverage_permille: 50,
            txs_verified,
            txs_relayed: 0,
            txs_archived: 0,
            bytes_served: 0,
            duration_secs: 3_600,
            work_key: [work; 32],
            root_evidence: evidence(),
        }
    }

    fn credit_of(agg: &EpochAggregation, operator_id: u64) -> u64 {
        agg.operators
            .iter()
            .find(|o| o.operator_id == operator_id)
            .unwrap()
            .credit_units
    }

    #[test]
    fn proportional_split_is_exact() {
        // 2,000 vs 1,000 verified txs, pool 90: exactly 60 / 30.
        let config = EpochConfig::new(1, 90, 3);
        let agg =
            aggregate_epoch(&config, &[replay(1, 10, 2_000, 1), replay(2, 20, 1_000, 2)]).unwrap();
        assert_eq!(credit_of(&agg, 10), 60);
        assert_eq!(credit_of(&agg, 20), 30);
        assert_eq!(agg.allocated_credit_units, 90);

        // Equal thirds of 100: largest remainder, tie to lowest
        // operator id -> 34 / 33 / 33, summing to the pool exactly,
        // independent of input order.
        let config = EpochConfig::new(1, 100, 3);
        let receipts = [
            replay(3, 30, 1_000, 3),
            replay(1, 10, 1_000, 1),
            replay(2, 20, 1_000, 2),
        ];
        let agg = aggregate_epoch(&config, &receipts).unwrap();
        assert_eq!(credit_of(&agg, 10), 34);
        assert_eq!(credit_of(&agg, 20), 33);
        assert_eq!(credit_of(&agg, 30), 33);
        assert_eq!(agg.allocated_credit_units, 100);
    }

    #[test]
    fn duplicate_receipt_id_strict_batch_checked_path_skips() {
        let config = EpochConfig::new(1, 100, 3);
        // Strict batch API: duplicate receipt ids reject.
        let dup = [replay(1, 10, 1_000, 1), replay(1, 20, 1_000, 2)];
        assert_eq!(
            aggregate_epoch(&config, &dup).unwrap_err(),
            ContributionError::DuplicateReceiptId(1)
        );
        // Checked untrusted path: receipt-id scope is
        // per operator, so op 20 reusing op 10's id cannot zero
        // op 10; both earn, input order cannot change the outcome.
        // Same-operator duplicates are still all skipped.
        let canonical: BTreeMap<[u8; 32], [u8; 32]> =
            [([1u8; 32], [7u8; 32]), ([2u8; 32], [7u8; 32])]
                .into_iter()
                .collect();
        let agg = aggregate_epoch_checked(&config, &dup, &canonical).unwrap();
        assert_eq!(agg.receipts_skipped_invalid, 0);
        assert_eq!(agg.allocated_credit_units, 100);
        let same_op = [replay(1, 10, 1_000, 1), replay(1, 10, 1_000, 2)];
        let agg = aggregate_epoch_checked(&config, &same_op, &canonical).unwrap();
        assert_eq!(agg.receipts_skipped_invalid, 2);
        assert_eq!(agg.allocated_credit_units, 0);
        let mut reversed = dup;
        reversed.reverse();
        assert_eq!(
            aggregate_epoch_checked(&config, &reversed, &canonical)
                .unwrap()
                .allocated_credit_units,
            100
        );
        // Strict per-receipt ingest also errors on duplicates and
        // does not store the duplicate.
        let mut ledger = ContributionLedger::new(config).unwrap();
        ledger.ingest(replay(1, 10, 1_000, 1)).unwrap();
        assert_eq!(
            ledger.ingest(replay(1, 10, 1_000, 1)).unwrap_err(),
            ContributionError::DuplicateReceiptId(1)
        );
        assert_eq!(ledger.receipts().len(), 1);
    }

    #[test]
    fn fake_or_missing_evidence_scores_zero() {
        let config = EpochConfig::new(1, 100, 3);
        let mut no_evidence = replay(2, 20, 9_000, 2);
        no_evidence.root_evidence = None;
        let mut unchecked = replay(3, 30, 9_000, 3);
        unchecked.root_evidence = Some(RootEvidence {
            hash: [9u8; 32],
            checked_against_canonical_root: false,
        });
        let mut zero_hash = replay(4, 40, 9_000, 4);
        zero_hash.root_evidence = Some(RootEvidence {
            hash: [0u8; 32],
            checked_against_canonical_root: true,
        });
        let agg = aggregate_epoch(
            &config,
            &[replay(1, 10, 1_000, 1), no_evidence, unchecked, zero_hash],
        )
        .unwrap();
        // The one checked receipt takes the whole pool despite
        // claiming 9x less work than each fake.
        assert_eq!(credit_of(&agg, 10), 100);
        for fake in [20, 30, 40] {
            assert_eq!(credit_of(&agg, fake), 0);
            let entry = agg
                .operators
                .iter()
                .find(|o| o.operator_id == fake)
                .unwrap();
            assert_eq!(entry.raw_score, 0);
            assert_eq!(entry.receipts_zero_credit_no_evidence, 1);
        }
        // All-fake epoch: pool stays undistributed, not invented.
        let agg = aggregate_epoch(&config, &[no_evidence]).unwrap();
        assert_eq!(agg.allocated_credit_units, 0);
        assert_eq!(agg.total_raw_score, 0);
    }

    #[test]
    fn replication_cap_limits_duplicate_work() {
        // Cap 2: three operators claim the same work_key; exactly
        // two earn (hash-rank selection, not lowest ids), the
        // third scores zero — even in reverse input order.
        let config = EpochConfig::new(1, 100, 2);
        let receipts = [
            replay(3, 30, 1_000, 1),
            replay(2, 20, 1_000, 1),
            replay(1, 10, 1_000, 1),
        ];
        let agg = aggregate_epoch(&config, &receipts).unwrap();
        assert_eq!(agg.allocated_credit_units, 100);
        assert_eq!(
            agg.operators
                .iter()
                .filter(|o| o.credit_units == 50)
                .count(),
            2
        );
        assert_eq!(
            agg.operators
                .iter()
                .map(|o| o.receipts_zero_credit_replication_cap)
                .sum::<u64>(),
            1
        );
        let mut reversed = receipts;
        reversed.reverse();
        assert_eq!(aggregate_epoch(&config, &reversed).unwrap(), agg);

        // Same operator, same work_key twice: second copy earns
        // nothing even under the cap.
        let config = EpochConfig::new(1, 100, 3);
        let agg =
            aggregate_epoch(&config, &[replay(1, 10, 1_000, 1), replay(2, 10, 1_000, 1)]).unwrap();
        let entry = &agg.operators[0];
        assert_eq!(entry.raw_score, 1_000 * 100);
        assert_eq!(entry.receipts_zero_credit_replication_cap, 1);

        // Distinct work is not capped.
        let agg =
            aggregate_epoch(&config, &[replay(1, 10, 1_000, 1), replay(2, 10, 1_000, 2)]).unwrap();
        assert_eq!(agg.operators[0].raw_score, 2_000 * 100);
    }

    #[test]
    fn role_capability_and_coverage_are_enforced() {
        let config = EpochConfig::new(1, 100, 3);
        // Relay claiming verified txs: rejected (no execution claim).
        let mut relay = replay(1, 10, 1_000, 1);
        relay.role = Role::StateDiffRelay;
        assert!(matches!(
            validate_receipt(&config, &relay),
            Err(ContributionError::RoleCapability { .. })
        ));
        // Light watcher claiming archived txs: rejected.
        let mut light = replay(1, 10, 0, 1);
        light.role = Role::LightClientWatcher;
        light.txs_archived = 10;
        assert!(matches!(
            validate_receipt(&config, &light),
            Err(ContributionError::RoleCapability { .. })
        ));
        // Coverage above 100% and partial-validator coverage.
        let mut over = replay(1, 10, 1_000, 1);
        over.coverage_permille = 1_001;
        assert_eq!(
            validate_receipt(&config, &over).unwrap_err(),
            ContributionError::InvalidCoveragePermille(1_001)
        );
        let mut validator = replay(1, 10, 1_000, 1);
        validator.role = Role::FullValidator;
        assert_eq!(
            validate_receipt(&config, &validator).unwrap_err(),
            ContributionError::PartialValidatorCoverage(50)
        );
        // Covered-stream bound: 5% of a 10,000-tx epoch is 500 txs.
        let mut bounded = EpochConfig::new(1, 100, 3);
        bounded.epoch_total_txs = Some(10_000);
        assert!(matches!(
            validate_receipt(&bounded, &replay(1, 10, 501, 1)),
            Err(ContributionError::ExceedsCoveredStream { .. })
        ));
        assert!(validate_receipt(&bounded, &replay(1, 10, 500, 1)).is_ok());
    }

    #[test]
    fn external_payment_is_optional_and_labelled() {
        // No pool supplied: no money figure exists at all.
        let config = EpochConfig::new(1, 90, 3);
        let agg =
            aggregate_epoch(&config, &[replay(1, 10, 2_000, 1), replay(2, 20, 1_000, 2)]).unwrap();
        assert_eq!(agg.external_payment, None);
        assert!(
            agg.operators
                .iter()
                .all(|o| o.external_payment_if_paid_minor_units.is_none())
        );

        // Pool supplied by caller: same proportional split, always
        // carrying the no-promise label.
        let mut config = EpochConfig::new(1, 90, 3);
        config.external_payment = Some(ExternalPaymentPool {
            amount_minor_units: 9_000,
            currency_label: "USD",
        });
        let agg =
            aggregate_epoch(&config, &[replay(1, 10, 2_000, 1), replay(2, 20, 1_000, 2)]).unwrap();
        assert_eq!(
            agg.external_payment.unwrap().label(),
            EXTERNAL_PAYMENT_LABEL
        );
        let paid: Vec<Option<u64>> = agg
            .operators
            .iter()
            .map(|o| o.external_payment_if_paid_minor_units)
            .collect();
        assert_eq!(paid, vec![Some(6_000), Some(3_000)]);
    }

    #[test]
    fn overflow_is_an_error_not_a_panic_or_wrap() {
        // Absurd weights overflow checked score arithmetic.
        let mut config = EpochConfig::new(1, 100, 3);
        config.weights.per_verified_tx = u64::MAX;
        let mut receipt = replay(1, 10, u64::MAX, 1);
        receipt.duration_secs = DEFAULT_MAX_DURATION_SECS;
        config.max_txs_per_receipt = u64::MAX;
        config.max_verified_txs_per_sec = u64::MAX;
        assert!(matches!(
            aggregate_epoch(&config, &[receipt]),
            Err(ContributionError::Overflow(_))
        ));
        // Pool allocation overflow: huge score times huge pool.
        let mut config = EpochConfig::new(1, u64::MAX, 3);
        config.weights.per_verified_tx = u64::MAX;
        config.max_verified_txs_per_sec = u64::MAX;
        assert!(matches!(
            aggregate_epoch(&config, &[replay(1, 10, 1_000_000, 1), replay(2, 20, 1, 2)]),
            Err(ContributionError::Overflow(_))
        ));
    }

    fn sim_config() -> ReceiptNetworkConfig {
        ReceiptNetworkConfig {
            epoch: 1,
            seed: [9u8; 32],
            num_chunks: 100,
            txs_per_chunk: 1_000,
            replication: 3,
            credit_pool_units: 60_000,
        }
    }

    fn sim_roots(config: &ReceiptNetworkConfig) -> Vec<[u8; 32]> {
        (0..config.num_chunks)
            .map(|c| simulation_canonical_root(config.seed, config.epoch, c))
            .collect()
    }

    #[test]
    fn receipt_network_honest_full_coverage_proportional_credit() {
        let config = sim_config();
        let operators: Vec<u64> = (1..=20).collect();
        let assignments = assign_chunk_challenges(&config, &operators).unwrap();
        // Deterministic and operator-order independent; exactly
        // `replication` distinct operators per chunk.
        let mut shuffled = operators.clone();
        shuffled.reverse();
        assert_eq!(
            assignments,
            assign_chunk_challenges(&config, &shuffled).unwrap()
        );
        assert!(assignments.iter().all(|a| a.operator_ids.len() == 3));
        let roots = sim_roots(&config);
        let subs = honest_submissions(&config, &assignments, &roots, 1);
        let report = simulate_receipt_network(&config, &operators, &roots, &subs).unwrap();
        assert_eq!(report.assigned_slots, 300);
        assert_eq!(report.verified_receipts, 300);
        assert_eq!(report.verified_unique_chunks, 100);
        assert_eq!(report.coverage_permille, 1000);
        assert_eq!(report.replication_histogram, vec![(3, 100)]);
        assert_eq!(report.allocated_credit_units, 60_000);
        assert!(report.duplicate_groups.is_empty());
        // Proportional exactly: 60,000 pool / 300 verified chunks
        // = 200 credit per verified unique chunk, whoever did it.
        for op in &report.operators {
            assert_eq!(op.credit_units, 200 * op.verified_unique_chunks);
            assert_eq!(op.verified_unique_txs, 1_000 * op.verified_unique_chunks);
        }
        // Submission order does not change the result.
        let mut reversed = subs.clone();
        reversed.reverse();
        assert_eq!(
            report,
            simulate_receipt_network(&config, &operators, &roots, &reversed).unwrap()
        );
    }

    #[test]
    fn receipt_network_sybil_copies_and_fakes_earn_zero() {
        let mut config = sim_config();
        config.replication = 1;
        config.credit_pool_units = 10_000;
        let operators: Vec<u64> = (1..=20).collect();
        let assignments = assign_chunk_challenges(&config, &operators).unwrap();
        let roots = sim_roots(&config);
        let mut subs = honest_submissions(&config, &assignments, &roots, 1);
        let chunk0_operator = assignments[0].operator_ids[0];
        // 99 unregistered Sybil identities copy chunk 0 with the
        // correct root; the assigned operator also resubmits 50 times.
        for i in 0..99u64 {
            subs.push(ReceiptSubmission {
                receipt_id: 10_000 + i,
                operator_id: 1_000 + i,
                chunk_id: 0,
                claimed_root: roots[0],
                txs_verified: 1_000,
            });
        }
        for i in 0..50u64 {
            subs.push(ReceiptSubmission {
                receipt_id: 20_000 + i,
                operator_id: chunk0_operator,
                chunk_id: 0,
                claimed_root: roots[0],
                txs_verified: 1_000,
            });
        }
        // Fake roots and inflated tx counts from assigned operators.
        for (i, a) in assignments.iter().take(10).enumerate() {
            subs.push(ReceiptSubmission {
                receipt_id: 30_000 + i as u64,
                operator_id: a.operator_ids[0],
                chunk_id: a.chunk_id,
                claimed_root: [0xEE; 32],
                txs_verified: 1_000,
            });
        }
        let report = simulate_receipt_network(&config, &operators, &roots, &subs).unwrap();
        // Coverage and pool unchanged by 149 copies + 10 fakes.
        assert_eq!(report.verified_unique_chunks, 100);
        assert_eq!(report.verified_receipts, 100);
        assert_eq!(report.coverage_permille, 1000);
        assert_eq!(report.allocated_credit_units, 10_000);
        assert_eq!(report.unknown_operator_rejected, 99);
        assert_eq!(report.unassigned_rejected, 99);
        assert_eq!(report.duplicate_submissions, 50);
        assert_eq!(report.fake_root_rejected, 10);
        // Chunk 0 group: 100 distinct identities, 1 credited.
        let group = report
            .duplicate_groups
            .iter()
            .find(|g| g.chunk_id == 0)
            .unwrap();
        assert_eq!(group.distinct_operator_ids.len(), 100);
        assert_eq!(group.credited_operator_ids, vec![chunk0_operator]);
        // 1 honest + 99 Sybil + 50 resubmits + 1 fake-root copy.
        assert_eq!(group.submissions, 151);
        assert_eq!(group.excess_submissions, 150);
        // No Sybil id appears among credited operators; credit is
        // 100 per verified unique chunk for registered operators.
        assert!(report.operators.iter().all(|o| o.operator_id <= 20));
        for op in &report.operators {
            assert_eq!(op.credit_units, 100 * op.verified_unique_chunks);
        }
    }

    #[test]
    fn receipt_network_all_fake_or_offline_means_no_credit() {
        let config = sim_config();
        let operators: Vec<u64> = (1..=20).collect();
        let assignments = assign_chunk_challenges(&config, &operators).unwrap();
        let roots = sim_roots(&config);
        // Everyone submits, every root invented: zero coverage,
        // pool undistributed, not invented.
        let fakes: Vec<ReceiptSubmission> = honest_submissions(&config, &assignments, &roots, 1)
            .into_iter()
            .map(|mut s| {
                s.claimed_root = [0xAB; 32];
                s
            })
            .collect();
        let report = simulate_receipt_network(&config, &operators, &roots, &fakes).unwrap();
        assert_eq!(report.fake_root_rejected, 300);
        assert_eq!(report.verified_unique_chunks, 0);
        assert_eq!(report.coverage_permille, 0);
        assert_eq!(report.replication_histogram, vec![(0, 100)]);
        assert_eq!(report.allocated_credit_units, 0);
        assert!(report.operators.iter().all(|o| o.credit_units == 0));
        // Half the operators offline: coverage is exactly the union
        // of chunks the online half was assigned to (replication
        // absorbs some absence), credit only to online operators.
        let online: BTreeSet<u64> = (1..=10).collect();
        let subs: Vec<ReceiptSubmission> = honest_submissions(&config, &assignments, &roots, 1)
            .into_iter()
            .filter(|s| online.contains(&s.operator_id))
            .collect();
        let expected_unique: BTreeSet<u64> = subs.iter().map(|s| s.chunk_id).collect();
        let report = simulate_receipt_network(&config, &operators, &roots, &subs).unwrap();
        assert_eq!(report.verified_unique_chunks, expected_unique.len() as u64);
        assert!(report.coverage_permille < 1000);
        assert_eq!(report.allocated_credit_units, 60_000);
        for op in &report.operators {
            if op.operator_id > 10 {
                assert_eq!(op.credit_units, 0);
                assert_eq!(op.verified_receipts, 0);
            }
        }
    }

    #[test]
    fn receipt_network_adversarial_inputs_classified_not_fatal() {
        let config = sim_config();
        let operators: Vec<u64> = (1..=20).collect();
        let assignments = assign_chunk_challenges(&config, &operators).unwrap();
        let roots = sim_roots(&config);
        let honest = honest_submissions(&config, &assignments, &roots, 1);
        let mut subs = honest.clone();
        subs.push(honest[0]); // duplicate receipt id
        subs.push(ReceiptSubmission {
            receipt_id: 90_001,
            operator_id: 1,
            chunk_id: 100, // out of range
            claimed_root: roots[0],
            txs_verified: 1_000,
        });
        subs.push(ReceiptSubmission {
            receipt_id: 90_002,
            operator_id: assignments[0].operator_ids[0],
            chunk_id: 0,
            claimed_root: roots[0],
            txs_verified: 999_999, // inflated claim for the chunk
        });
        // Registered but unassigned operator with the correct root:
        // self-selected work earns zero.
        let unassigned_op = (1..=20u64)
            .find(|id| !assignments[0].operator_ids.contains(id))
            .unwrap();
        subs.push(ReceiptSubmission {
            receipt_id: 90_003,
            operator_id: unassigned_op,
            chunk_id: 0,
            claimed_root: roots[0],
            txs_verified: 1_000,
        });
        let report = simulate_receipt_network(&config, &operators, &roots, &subs).unwrap();
        assert_eq!(report.duplicate_receipt_id_rejected, 1);
        assert_eq!(report.chunk_out_of_range_rejected, 1);
        assert_eq!(report.wrong_tx_count_rejected, 1);
        assert_eq!(report.unassigned_rejected, 1);
        assert_eq!(report.verified_receipts, 300);
        assert_eq!(report.allocated_credit_units, 60_000);
        // Duplicate/zero operator ids are sanitized away, not
        // whole-set rejections (pattern);
        // replication 3 over the 2 surviving ids is then a config
        // error, while replication 2 assigns normally.
        assert!(assign_chunk_challenges(&config, &[1, 1, 2]).is_err());
        let mut cfg2 = config;
        cfg2.replication = 2;
        let deduped = assign_chunk_challenges(&cfg2, &[0, 1, 1, 2]).unwrap();
        assert!(
            deduped
                .iter()
                .all(|a| a.operator_ids.len() == 2 && !a.operator_ids.contains(&0))
        );
        // Config-level attacks are refused before running.
        let mut bad = config;
        bad.replication = 21;
        assert!(assign_chunk_challenges(&bad, &operators).is_err());
        bad = config;
        bad.num_chunks = MAX_SIM_CHUNKS + 1;
        assert!(assign_chunk_challenges(&bad, &operators).is_err());
        assert!(simulate_receipt_network(&config, &operators, &roots[..99], &[]).is_err());
        let mut zero_roots = roots.clone();
        zero_roots[0] = [0u8; 32];
        assert!(simulate_receipt_network(&config, &operators, &zero_roots, &[]).is_err());
    }

    #[test]
    fn receipt_network_registered_sybil_limit_is_measured_not_hidden() {
        // Honest limit: identities registered BEFORE assignment get
        // assignments in proportion to count. 1 honest id vs 99 Sybil
        // ids, replication 1: Sybils win most chunks. Duplicate
        // detection cannot fix this; identity cost/stake would have
        // to. The fixed pool still cannot be enlarged.
        let mut config = sim_config();
        config.replication = 1;
        let mut operators = vec![1u64];
        operators.extend(1_000..1_099u64);
        let assignments = assign_chunk_challenges(&config, &operators).unwrap();
        let honest_slots = assignments
            .iter()
            .filter(|a| a.operator_ids == vec![1])
            .count();
        assert!(
            honest_slots <= 10,
            "honest id won {honest_slots}/100 chunks against 99 Sybil ids"
        );
        let roots = sim_roots(&config);
        let subs = honest_submissions(&config, &assignments, &roots, 1);
        let report = simulate_receipt_network(&config, &operators, &roots, &subs).unwrap();
        assert_eq!(report.coverage_permille, 1000);
        assert_eq!(report.allocated_credit_units, config.credit_pool_units);
    }
}
