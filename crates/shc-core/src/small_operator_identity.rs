//! Small-operator identity cost / anti-Sybil model.
//!
//! In simple words: before this module, registering 99 extra
//! operator ids cost nothing, so the 99 fake ids won about 99% of
//! chunk assignments (measured in `tests/receipt_network.rs`).
//! Example of the fix modelled here: every identity must lock a
//! bond and burn a per-identity work proof each epoch, and its
//! assignment/credit weight is proportional to the bond locked.
//! Splitting one 10,000-unit bond into ten 1,000-unit identities
//! gives the same total weight (100), a slightly *lower* total
//! credit cap and slot quota (integer floors), and ten times the
//! burned work proof. Splitting into twenty 500-unit identities
//! gives weight zero, because each is below the 1,000-unit minimum
//! bond. Creating identities is therefore never free and never
//! multiplies weight; an actor's share is bounded by what it pays.
//!
//! # What this is and is not
//!
//! This is an accounting/assignment **model** in abstract cost
//! units. It is not a token (no unit is issued, minted, or promised
//! value), not a payout promise (credit remains accounting only,
//! paid only if a protocol/customer separately pays), not
//! consensus, and not equal-validator status: weight buys a
//! proportional share of small-operator assignment/credit caps,
//! never a vote. Roles stay separated exactly as in
//! [`super::role_profile`].
//!
//! Exact limits, stated plainly:
//!
//! * Cost makes Sybil share **linear in money/work spent**, not
//!   impossible. A rich actor can buy a large share; the guarantee
//!   is only that splitting a fixed budget cannot exceed the honest
//!   single-identity bound for that budget.
//! * Units are abstract. Denominating the bond (existing SOL stake?
//!   a refundable deposit? something else), custody, slashing
//!   enforcement, and price volatility are protocol decisions this
//!   module does not make and has not proven.
//! * Work-proof *units and digests are model inputs*. No proof
//!   system is verified here; a real one must be bound to
//!   identity+epoch, non-copyable, and cheap to check.
//! * The assignment rank hash is a deterministic simulation mixer,
//!   not a VRF. A real network needs registration to close before
//!   an unpredictable seed exists, or identities can be ground.
//! * The hard guarantee is the **cap** (credit/slot quota floors
//!   are subadditive under splitting). A single epoch's random
//!   assignment realization can still vary around its expectation;
//!   the cap is what cannot be exceeded, whatever the seed.
//! * A minimum bond excludes operators who cannot post it. Lowering
//!   it lowers Sybil cost by the same factor. That tradeoff is a
//!   policy parameter here, not a solved problem.
//!
//! # Fixes and the exact Critical blocker
//!
//! Bad registrations no longer reject the whole set (finding 8):
//! zero/duplicate operator, bond, or work-proof digest, unverified
//! claims, and registrations that would exceed the total-weight
//! cap are classified with zero weight while honest registrations
//! keep theirs. Collision resolution is first-come in input order,
//! which the caller must supply as *authenticated* registration
//! order; without that authentication an attacker recorded first
//! can still displace a victim.
//!
//! The Critical (finding 1) is **not** fixed here and is labelled
//! [`IDENTITY_CLAIMS_LABEL`]: registrations are self-declared
//! claims. [`evaluate_registrations`] is the claims-only model;
//! [`evaluate_verified_registrations`] is the gated path requiring
//! a [`RegistrationVerifier`], but no custody/proof implementation
//! of that trait exists in this crate — until one verifies the
//! cold-key-signed bond ↔ operator ↔ work-key binding against real
//! custody and a named work-proof system bound to identity+epoch,
//! every anti-Sybil number is "in the model, assuming verified
//! bonds", and replication counts identities, not independent
//! actors (finding 5).

use std::collections::BTreeSet;
use std::fmt;

/// Bounds so adversarial configs cannot force unbounded work.
/// Stated assumptions, mirroring the receipt-network simulation.
pub const MAX_IDENTITY_CHUNKS: u64 = 100_000;
/// See [`MAX_IDENTITY_CHUNKS`].
pub const MAX_IDENTITIES: usize = 10_000;
/// `num_chunks * eligible_identities` (assignment work) bound.
pub const MAX_WEIGHTED_ASSIGNMENT_WORK: u128 = 20_000_000;

/// Exact Critical blocker label: identity
/// cost is unverified claims until custody/proof verification
/// exists. Quote anti-Sybil numbers only with this qualifier.
pub const IDENTITY_CLAIMS_LABEL: &str = "self-declared claims: bond/work/registry unverified and unbound; weight is model-only \
     assuming verified bonds until custody binds bond <-> operator <-> work key and a named \
     proof system verifies work bound to identity+epoch";

/// Warning label for [`eligible_operator_ids`]: gating then using
/// equal-weight assignment still multiplies a funded split
/// Use weighted assignment + capped credit.
pub const EQUAL_WEIGHT_GATE_WARNING_LABEL: &str = "eligible ids alone do NOT bound a funded split under equal-weight assignment/credit; \
     use assign_weighted_chunks quotas and allocate_capped_credit caps";

/// Identity-cost parameters. All values are stated policy/model
/// assumptions in abstract units; none is measured, and no unit is
/// a token or has a promised price.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityCostParams {
    /// Minimum bond per identity. Below this, weight is zero.
    /// This is the per-identity fixed cost that makes splitting a
    /// fixed budget lose weight once pieces fall below it.
    pub min_bond_units: u64,
    /// Bond units per unit of assignment/credit weight:
    /// `weight = floor(bond / bond_unit_units)` when eligible.
    /// Linear in bond, so splitting cannot create weight; floors
    /// only ever destroy it.
    pub bond_unit_units: u64,
    /// Non-refundable work (compute/storage proof) each identity
    /// must burn per epoch. Splitting into k identities burns k
    /// times this. Must be non-zero for the anti-Sybil claim.
    pub work_proof_units_per_identity_epoch: u64,
    /// Epochs the bond must stay locked, covering assignment and
    /// dispute. Prevents one bond backing identities sequentially
    /// inside an epoch or being withdrawn after seeing the seed.
    pub bond_lock_epochs: u64,
    /// Fraction of bond slashable for a proven fake receipt, bps.
    /// Model parameter only; no custody/slashing is implemented.
    pub slash_bps_on_fake: u64,
    /// Opportunity cost of locked bond per epoch, bps, used only
    /// for epoch-cost accounting (bond itself is refundable if
    /// honest, so it is not counted as burned).
    pub capital_cost_bps_per_epoch: u64,
    /// Rate limit: maximum credited receipts per weight unit per
    /// epoch. Tied to weight (cost), never to identity count, so
    /// splitting does not raise the total rate limit.
    pub credited_receipts_per_weight_unit_epoch: u64,
    /// Cap on summed weight admitted to one assignment (work bound,
    /// not a per-identity cap: per-identity caps are exactly what
    /// splitting defeats, so there is deliberately none).
    pub max_total_weight: u64,
}

impl IdentityCostParams {
    /// Illustrative parameters for docs/tests: 1,000-unit minimum
    /// bond, 100 units per weight (minimum weight 10), 50 burned
    /// work units per identity per epoch, 2-epoch lock, 10%
    /// slashable on proven fake, 0.1%/epoch capital cost.
    pub fn illustrative() -> Self {
        Self {
            min_bond_units: 1_000,
            bond_unit_units: 100,
            work_proof_units_per_identity_epoch: 50,
            bond_lock_epochs: 2,
            slash_bps_on_fake: 1_000,
            capital_cost_bps_per_epoch: 10,
            credited_receipts_per_weight_unit_epoch: 2,
            max_total_weight: 100_000,
        }
    }

    fn validate(&self) -> Result<()> {
        let invalid = IdentityError::InvalidParams;
        if self.min_bond_units == 0 {
            return Err(invalid("min_bond_units must be non-zero"));
        }
        if self.bond_unit_units == 0 {
            return Err(invalid("bond_unit_units must be non-zero"));
        }
        if self.work_proof_units_per_identity_epoch == 0 {
            return Err(invalid(
                "work proof per identity must be non-zero, or identities are free to multiply",
            ));
        }
        if self.bond_lock_epochs == 0 {
            return Err(invalid("bond_lock_epochs must be non-zero"));
        }
        if self.slash_bps_on_fake > 10_000 {
            return Err(invalid("slash_bps_on_fake exceeds 10000"));
        }
        if self.capital_cost_bps_per_epoch > 10_000 {
            return Err(invalid("capital_cost_bps_per_epoch exceeds 10000"));
        }
        if self.credited_receipts_per_weight_unit_epoch == 0 {
            return Err(invalid("credited receipts rate limit must be non-zero"));
        }
        if self.max_total_weight == 0 {
            return Err(invalid("max_total_weight must be non-zero"));
        }
        Ok(())
    }
}

/// One registered identity claim. Untrusted input: bond/work are
/// claims until a real custody/proof system verifies them, which
/// this model does not implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityRegistration {
    pub operator_id: u64,
    /// Commitment id of the locked bond. The same bond must never
    /// back two identities; a duplicate claim gets zero weight
    /// (first-come), honest registrations are unaffected.
    pub bond_id: u64,
    pub bond_units: u64,
    /// Work proof burned for this identity+epoch (model units).
    pub work_proof_units: u64,
    /// Digest binding the work proof to this identity+epoch.
    /// A copied proof (same digest, another identity) gets zero
    /// weight (first-come). Verification of the proof itself is
    /// not modelled ([`IDENTITY_CLAIMS_LABEL`]).
    pub work_proof_digest: [u8; 32],
    /// Epoch the identity+bond were committed. Must be before the
    /// assignment epoch, so registration closes before the seed.
    pub registered_epoch: u64,
    /// Epoch through which the bond stays locked (inclusive).
    pub lock_until_epoch: u64,
}

/// Why an identity has zero weight. Ineligibility is classified,
/// not an error: unfunded Sybil ids simply get nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ineligibility {
    BondBelowMinimum {
        bond_units: u64,
        min_bond_units: u64,
    },
    WorkProofBelowRequired {
        work_units: u64,
        required_units: u64,
    },
    RegisteredTooLate {
        registered_epoch: u64,
        assignment_epoch: u64,
    },
    LockExpiresTooEarly {
        lock_until_epoch: u64,
        required_until_epoch: u64,
    },
    /// Zero bond id: skipped with zero weight, set unaffected.
    ZeroBondId,
    /// Zero work-proof digest: skipped, set unaffected.
    ZeroWorkProofDigest,
    /// Bond already claimed by an earlier identity: double-counted
    /// stake gets zero weight, honest identities unaffected.
    DuplicateBondId,
    /// Work-proof digest already claimed: copied proof, zero weight.
    DuplicateWorkProofDigest,
    /// [`RegistrationVerifier`] did not verify this claim against
    /// custody/proof state (gated path only).
    UnverifiedClaim,
    /// Admitting this weight would exceed `max_total_weight`;
    /// this registration gets zero instead of rejecting the set.
    TotalWeightCapExceeded,
    ZeroWeight,
}

/// Evaluated identity: weight is zero iff `reasons` is non-empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedIdentity {
    pub operator_id: u64,
    pub bond_units: u64,
    pub weight: u64,
    pub reasons: Vec<Ineligibility>,
    /// Burned work + capital cost of the bond for one epoch.
    /// The refundable bond principal is not counted as cost.
    pub epoch_cost_units: u128,
    /// Bond amount at risk if a fake receipt is proven.
    pub slashable_units: u64,
}

impl EvaluatedIdentity {
    pub fn eligible(&self) -> bool {
        self.weight > 0 && self.reasons.is_empty()
    }
}

/// Why an identity set or assignment was refused outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    InvalidParams(&'static str),
    InvalidConfig(&'static str),
    DuplicateOperatorId(u64),
    /// Same bond claimed by two identities: double-counted stake.
    DuplicateBondId(u64),
    /// Same work-proof digest claimed twice: copied proof.
    DuplicateWorkProofDigest,
    ZeroOperatorId,
    ZeroBondId,
    ZeroWorkProofDigest,
    Overflow(&'static str),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(w) => write!(f, "invalid identity-cost params: {w}"),
            Self::InvalidConfig(w) => write!(f, "invalid identity assignment config: {w}"),
            Self::DuplicateOperatorId(id) => write!(f, "duplicate operator id {id}"),
            Self::DuplicateBondId(id) => {
                write!(
                    f,
                    "bond {id} claimed by two identities (double-counted bond)"
                )
            }
            Self::DuplicateWorkProofDigest => {
                write!(f, "work-proof digest claimed twice (copied proof)")
            }
            Self::ZeroOperatorId => write!(f, "operator id must be non-zero"),
            Self::ZeroBondId => write!(f, "bond id must be non-zero"),
            Self::ZeroWorkProofDigest => write!(f, "work-proof digest must be non-zero"),
            Self::Overflow(field) => write!(f, "checked arithmetic overflow in {field}"),
        }
    }
}

impl std::error::Error for IdentityError {}

type Result<T> = std::result::Result<T, IdentityError>;

/// Weight of an eligible bond: linear, floored. For any split of a
/// budget `B` into pieces, `sum(weight(piece)) <= weight(B)`:
/// pieces below the minimum contribute 0, and floors are
/// subadditive. This is the core anti-Sybil inequality.
pub fn bond_weight(params: &IdentityCostParams, bond_units: u64) -> u64 {
    // Zero-valued params are invalid (see `validate`); fail closed
    // with zero weight instead of dividing by zero.
    if params.bond_unit_units == 0 || bond_units < params.min_bond_units {
        0
    } else {
        bond_units / params.bond_unit_units
    }
}

/// Epoch cost of one identity: burned work proof plus capital
/// cost of the locked bond. Splitting multiplies the work term.
pub fn epoch_cost_units(params: &IdentityCostParams, bond_units: u64) -> u128 {
    params.work_proof_units_per_identity_epoch as u128
        + (bond_units as u128) * (params.capital_cost_bps_per_epoch as u128) / 10_000
}

/// Maximum identities a bond budget can fund at the minimum bond.
/// Example: 10,000 units at a 1,000 minimum funds at most 10
/// identities, never 99.
pub fn max_identities_for_bond_budget(params: &IdentityCostParams, bond_budget: u64) -> u64 {
    if params.min_bond_units == 0 {
        return 0;
    }
    bond_budget / params.min_bond_units
}

/// Bond needed for a target weight (at least the minimum bond).
pub fn bond_needed_for_weight(params: &IdentityCostParams, weight: u64) -> Result<u64> {
    params.validate()?;
    let by_weight = weight
        .checked_mul(params.bond_unit_units)
        .ok_or(IdentityError::Overflow("bond needed for weight"))?;
    Ok(by_weight.max(params.min_bond_units))
}

/// Weight needed to reach at least `share_permille` of total
/// weight against `other_weight` honest weight. Example: against
/// 190 honest weight, 500 permille (half) needs weight 190, i.e.
/// a 19,000-unit bond at illustrative parameters — share is bought
/// linearly, it cannot be minted by registering ids.
pub fn weight_needed_for_share_permille(share_permille: u64, other_weight: u64) -> Result<u64> {
    if share_permille >= 1_000 {
        return Err(IdentityError::InvalidConfig(
            "share_permille must be below 1000 (100% against other weight is unreachable)",
        ));
    }
    if share_permille == 0 || other_weight == 0 {
        return Ok(0);
    }
    // w / (w + other) >= s/1000  <=>  w >= s*other/(1000-s), ceil.
    let numerator = (share_permille as u128) * (other_weight as u128);
    let denominator = (1_000 - share_permille) as u128;
    u64::try_from(numerator.div_ceil(denominator))
        .map_err(|_| IdentityError::Overflow("weight needed for share"))
}

/// External verification a registration claim must pass before
/// weight exists on the gated path. A real implementation must
/// verify the cold-key-signed binding bond ↔ operator_id ↔ work
/// pubkey against actual custody state and verify the work proof
/// with a named proof system bound to identity+epoch. **No such
/// implementation exists in this crate** ([`IDENTITY_CLAIMS_LABEL`]
/// is the exact blocker); a closure returning `true` in tests is a
/// labelled stand-in, not verification.
pub trait RegistrationVerifier {
    fn verify_registration(
        &self,
        registration: &IdentityRegistration,
        assignment_epoch: u64,
    ) -> bool;
}

impl<F> RegistrationVerifier for F
where
    F: Fn(&IdentityRegistration, u64) -> bool,
{
    fn verify_registration(
        &self,
        registration: &IdentityRegistration,
        assignment_epoch: u64,
    ) -> bool {
        self(registration, assignment_epoch)
    }
}

/// Evaluate registrations for `assignment_epoch`, **claims-only
/// model** ([`IDENTITY_CLAIMS_LABEL`]): bond/work amounts are
/// taken at face value. Prefer
/// [`evaluate_verified_registrations`] for any credit-bearing use.
///
/// Bad registrations never reject the whole set (
/// finding 8): zero/duplicate operator, bond, or work-proof
/// digest, under-bonded, under-worked, late, short-locked, and
/// total-weight-cap-exceeding registrations are classified with
/// zero weight while honest registrations keep theirs. Collision
/// and cap resolution are first-come in input order, which the
/// caller must supply as authenticated registration order; absent
/// that authentication, an attacker recorded first can still
/// displace a victim (identity-binding blocker). Output sorted by
/// operator id, one entry per operator id.
pub fn evaluate_registrations(
    params: &IdentityCostParams,
    registrations: &[IdentityRegistration],
    assignment_epoch: u64,
) -> Result<Vec<EvaluatedIdentity>> {
    evaluate_registrations_inner(params, registrations, assignment_epoch, None)
}

/// Gated evaluation: like [`evaluate_registrations`], but a
/// registration the `verifier` does not verify gets zero weight
/// ([`Ineligibility::UnverifiedClaim`]) instead of weight from
/// claims. This is the interface requires; the
/// custody/proof implementation behind it remains to be built.
pub fn evaluate_verified_registrations(
    params: &IdentityCostParams,
    registrations: &[IdentityRegistration],
    assignment_epoch: u64,
    verifier: &dyn RegistrationVerifier,
) -> Result<Vec<EvaluatedIdentity>> {
    evaluate_registrations_inner(params, registrations, assignment_epoch, Some(verifier))
}

fn evaluate_registrations_inner(
    params: &IdentityCostParams,
    registrations: &[IdentityRegistration],
    assignment_epoch: u64,
    verifier: Option<&dyn RegistrationVerifier>,
) -> Result<Vec<EvaluatedIdentity>> {
    params.validate()?;
    if registrations.len() > MAX_IDENTITIES {
        return Err(IdentityError::InvalidConfig(
            "identity count exceeds MAX_IDENTITIES",
        ));
    }
    let required_until = assignment_epoch
        .checked_add(params.bond_lock_epochs - 1)
        .ok_or(IdentityError::Overflow("required lock epoch"))?;

    // Two-pass evaluation: eligibility (amounts, timing, lock,
    // verifier, non-zero ids) is decided first; bond-id/digest
    // claims are taken only by otherwise-eligible records, so an
    // ineligible front-runner cannot burn a victim's bond/digest.
    // Per operator, the first otherwise-eligible record wins over
    // an earlier ineligible duplicate.
    struct Candidate<'a> {
        reg: &'a IdentityRegistration,
        reasons: Vec<Ineligibility>,
        index: usize,
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    for (index, reg) in registrations.iter().enumerate() {
        if reg.operator_id == 0 {
            continue;
        }
        let mut reasons = Vec::new();
        if reg.bond_id == 0 {
            reasons.push(Ineligibility::ZeroBondId);
        }
        if reg.work_proof_digest == [0u8; 32] {
            reasons.push(Ineligibility::ZeroWorkProofDigest);
        }
        if reg.bond_units < params.min_bond_units {
            reasons.push(Ineligibility::BondBelowMinimum {
                bond_units: reg.bond_units,
                min_bond_units: params.min_bond_units,
            });
        }
        if reg.work_proof_units < params.work_proof_units_per_identity_epoch {
            reasons.push(Ineligibility::WorkProofBelowRequired {
                work_units: reg.work_proof_units,
                required_units: params.work_proof_units_per_identity_epoch,
            });
        }
        if reg.registered_epoch >= assignment_epoch {
            reasons.push(Ineligibility::RegisteredTooLate {
                registered_epoch: reg.registered_epoch,
                assignment_epoch,
            });
        }
        if reg.lock_until_epoch < required_until {
            reasons.push(Ineligibility::LockExpiresTooEarly {
                lock_until_epoch: reg.lock_until_epoch,
                required_until_epoch: required_until,
            });
        }
        // Expensive verifier only after cheap checks pass.
        if reasons.is_empty()
            && let Some(verifier) = verifier
            && !verifier.verify_registration(reg, assignment_epoch)
        {
            reasons.push(Ineligibility::UnverifiedClaim);
        }
        candidates.push(Candidate {
            reg,
            reasons,
            index,
        });
    }
    // One record per operator: first eligible, else first overall.
    let mut chosen: Vec<Candidate> = Vec::new();
    let mut chosen_ops = BTreeSet::new();
    for cand in candidates.iter().filter(|c| c.reasons.is_empty()) {
        if chosen_ops.insert(cand.reg.operator_id) {
            chosen.push(Candidate {
                reg: cand.reg,
                reasons: Vec::new(),
                index: cand.index,
            });
        }
    }
    for cand in candidates {
        if chosen_ops.insert(cand.reg.operator_id) {
            chosen.push(cand);
        }
    }
    chosen.sort_by_key(|c| c.index);
    // Claims taken only by records that actually get
    // weight (non-zero, within total cap), both-or-neither, so a
    // duplicate/zero-weight/cap-excluded record burns neither id.
    let mut bond_ids = BTreeSet::new();
    let mut digests = BTreeSet::new();
    let mut total_weight: u128 = 0;
    let mut out = Vec::with_capacity(chosen.len());
    for cand in chosen {
        let reg = cand.reg;
        let mut reasons = cand.reasons;
        let mut weight = 0u64;
        if reasons.is_empty() {
            let w = bond_weight(params, reg.bond_units);
            if w == 0 {
                reasons.push(Ineligibility::ZeroWeight);
            } else if bond_ids.contains(&reg.bond_id) {
                reasons.push(Ineligibility::DuplicateBondId);
            } else if digests.contains(&reg.work_proof_digest) {
                reasons.push(Ineligibility::DuplicateWorkProofDigest);
            } else if total_weight + w as u128 > params.max_total_weight as u128 {
                reasons.push(Ineligibility::TotalWeightCapExceeded);
            } else {
                bond_ids.insert(reg.bond_id);
                digests.insert(reg.work_proof_digest);
                weight = w;
                total_weight += w as u128;
            }
        }
        out.push(EvaluatedIdentity {
            operator_id: reg.operator_id,
            bond_units: reg.bond_units,
            weight,
            reasons,
            epoch_cost_units: epoch_cost_units(params, reg.bond_units),
            slashable_units: ((reg.bond_units as u128) * (params.slash_bps_on_fake as u128)
                / 10_000) as u64,
        });
    }
    out.sort_by_key(|e| e.operator_id);
    Ok(out)
}

/// Operator ids with non-zero weight, sorted and deduplicated.
/// Unfunded Sybil ids never enter the list, so they win exactly
/// zero slots. **Warning** ([`EQUAL_WEIGHT_GATE_WARNING_LABEL`],
/// Gating with this list and then using
/// equal-weight assignment/credit still multiplies a *funded*
/// split roughly by its identity count. The bounded path is
/// [`assign_weighted_chunks`] quotas plus
/// [`allocate_capped_credit`] caps; this list alone is not it.
pub fn eligible_operator_ids(evaluated: &[EvaluatedIdentity]) -> Vec<u64> {
    evaluated
        .iter()
        .filter(|e| e.eligible())
        .map(|e| e.operator_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub fn total_weight(evaluated: &[EvaluatedIdentity]) -> u64 {
    // Saturating: hand-built weights near u64::MAX must not overflow.
    // Eligible entries only. An inconsistent hand-built
    // entry (weight > 0 with ineligibility reasons) previously
    // inflated the denominator, shrinking every honest cap/quota;
    // evaluated output never has that shape, and fail-closed means
    // ineligible weight counts for nothing anywhere.
    evaluated
        .iter()
        .filter(|e| e.eligible())
        .fold(0u64, |acc, e| acc.saturating_add(e.weight))
}

/// Hard credit cap for one identity: `floor(pool * weight /
/// total_weight)`. Floors are subadditive, so the summed caps of
/// any split of one budget never exceed the single-identity cap —
/// regardless of assignment luck, seed grinding, or copies.
pub fn credit_cap_units(pool_units: u64, weight: u64, total_weight: u64) -> u64 {
    if total_weight == 0 || weight == 0 {
        return 0;
    }
    // Clamp inconsistent weight > total_weight: a cap must never
    // exceed the pool it caps.
    let weight = weight.min(total_weight);
    (((pool_units as u128) * (weight as u128) / (total_weight as u128)) as u64).min(pool_units)
}

/// Hard credited-slot quota for one identity:
/// `floor(total_slots * weight / total_weight)`, additionally
/// bounded by the per-weight rate limit. Same subadditivity:
/// splitting cannot raise the summed quota.
pub fn slot_quota(
    params: &IdentityCostParams,
    total_slots: u64,
    weight: u64,
    total_weight: u64,
) -> u64 {
    if total_weight == 0 || weight == 0 {
        return 0;
    }
    let weight = weight.min(total_weight);
    let proportional = ((total_slots as u128) * (weight as u128) / (total_weight as u128)) as u64;
    let rate_limit = weight.saturating_mul(params.credited_receipts_per_weight_unit_epoch);
    proportional.min(rate_limit)
}

/// Carry-over so a small weight that floors to zero slots in one
/// epoch still earns its proportional share over time, instead of
/// a per-identity minimum (which splitting would multiply).
/// Valid only while `total_weight` is constant across epochs;
/// changing total weight needs a re-based remainder (must-prove
/// for a live network).
// Deliberately NOT Clone/Copy. A cloned carry duplicates
// the accrued remainder and the epoch guard, so both copies pay
// out next epoch and mint slots no weight funded. One carry per
// operator, moved, never duplicated.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct QuotaCarry {
    remainder_numerator: u128,
    /// Last epoch `advance_for_epoch` paid out for; replaying the
    /// same (or an older) epoch mints nothing.
    last_epoch: Option<u64>,
    /// Parameters the remainder was accrued under. Changing
    /// weight/total_weight resets the remainder instead of letting
    /// it mint slots under new parameters.
    bound_weight: u64,
    bound_total_weight: u64,
}

impl QuotaCarry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Slots this epoch: `floor((remainder + total_slots*weight)
    /// / total_weight)`, keeping the new remainder. Never returns
    /// more than `total_slots`; a parameter change resets carry.
    /// Epoch-bound [`Self::advance`]: at most one payout per epoch,
    /// epochs must strictly increase. Calling plain `advance` in a
    /// loop for one epoch would mint that epoch's quota repeatedly;
    /// credit-bearing callers must use this variant.
    ///
    /// Warning: this is the *proportional* share only. It
    /// does not apply the per-weight credited-receipt rate limit
    /// ([`slot_quota`] does), so with a large `total_slots` it can
    /// return far more slots than the identity's rate limit
    /// funds. Credit-bearing callers must use
    /// [`Self::advance_for_epoch_capped`], never this raw share
    /// as a credited-slot quota.
    pub fn advance_for_epoch(
        &mut self,
        epoch: u64,
        total_slots: u64,
        weight: u64,
        total_weight: u64,
    ) -> u64 {
        if self.last_epoch.is_some_and(|last| epoch <= last) {
            return 0;
        }
        if total_weight == 0 || weight == 0 || total_slots == 0 {
            return 0; // do not consume epoch on invalid call
        }
        self.last_epoch = Some(epoch);
        self.advance(total_slots, weight, total_weight)
    }

    /// Rate-capped carry payout — the proportional carry
    /// share, additionally bounded by
    /// `weight * credited_receipts_per_weight_unit_epoch`, exactly
    /// the rate limit [`slot_quota`] applies. Without this cap a
    /// small-weight identity in a large-slot epoch could be
    /// credited many times its per-weight rate limit through the
    /// carry path alone, and splitting could then multiply
    /// credited slots past the single-identity rate bound.
    /// Excess proportional share above the cap is discarded, not
    /// banked (the sub-slot remainder still carries). Invalid
    /// params / zero rate return 0 without consuming the epoch.
    pub fn advance_for_epoch_capped(
        &mut self,
        params: &IdentityCostParams,
        epoch: u64,
        total_slots: u64,
        weight: u64,
        total_weight: u64,
    ) -> u64 {
        if params.validate().is_err() || total_weight == 0 || weight == 0 {
            return 0;
        }
        let effective_weight = weight.min(total_weight);
        let rate_cap =
            effective_weight.saturating_mul(params.credited_receipts_per_weight_unit_epoch);
        if rate_cap == 0 {
            return 0;
        }
        self.advance_for_epoch(epoch, total_slots, weight, total_weight)
            .min(rate_cap)
    }

    fn advance(&mut self, total_slots: u64, weight: u64, total_weight: u64) -> u64 {
        if total_weight == 0 || weight == 0 {
            return 0;
        }
        let weight = weight.min(total_weight);
        if self.bound_weight != weight || self.bound_total_weight != total_weight {
            self.remainder_numerator = 0;
            self.bound_weight = weight;
            self.bound_total_weight = total_weight;
        }
        let accrued = self
            .remainder_numerator
            .saturating_add((total_slots as u128).saturating_mul(weight as u128));
        let slots = accrued / (total_weight as u128);
        self.remainder_numerator = accrued % (total_weight as u128);
        slots.min(total_slots as u128) as u64
    }
}

/// Deterministic simulation rank mixer (splitmix64-style). NOT
/// cryptographic and NOT a VRF: it only makes the local simulation
/// reproducible. A live network must replace seed+rank with an
/// unpredictable-after-registration-close source.
fn tiebreak_rank(seed: &[u8; 32], epoch: u64, chunk_id: u64, operator_id: u64, ticket: u64) -> u64 {
    fn mix(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    let mut state = u64::from_be_bytes(seed[0..8].try_into().expect("8 bytes"))
        ^ u64::from_be_bytes(seed[8..16].try_into().expect("8 bytes")).rotate_left(17)
        ^ u64::from_be_bytes(seed[16..24].try_into().expect("8 bytes")).rotate_left(34)
        ^ u64::from_be_bytes(seed[24..32].try_into().expect("8 bytes")).rotate_left(51);
    for value in [epoch, chunk_id, operator_id, ticket] {
        state = mix(state ^ value.wrapping_add(0x9E37_79B9_7F4A_7C15));
    }
    mix(state)
}

/// Weighted assignment configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WeightedAssignmentConfig {
    pub epoch: u64,
    /// Must be unpredictable before registration closes in a real
    /// network; deterministic input in this simulation.
    pub seed: [u8; 32],
    pub num_chunks: u64,
    /// Distinct identities per chunk (replication target).
    pub replication: u64,
}

/// One chunk's assigned identities, in rank order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightedChunkAssignment {
    pub chunk_id: u64,
    pub operator_ids: Vec<u64>,
}

/// Weighted assignment outcome. `unfilled_slots` is reported, not
/// hidden: if weight is concentrated in few identities, quotas and
/// the distinct-identity rule leave replication slots empty.
/// Replication counts bonded *identities*, never independent
/// actors: a funded split into >= replication identities can fill
/// every slot of a chunk while being one actor (
/// finding 5), so never quote replication as independence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightedAssignmentReport {
    pub assignments: Vec<WeightedChunkAssignment>,
    pub identities: Vec<EvaluatedIdentity>,
    pub total_weight: u64,
    /// `(operator_id, assigned slots, slot quota)`, sorted by id.
    pub slots: Vec<(u64, u64, u64)>,
    pub assigned_slots: u64,
    pub unfilled_slots: u64,
}

/// Assign chunks by bond weight with hard per-identity slot
/// quotas, deficit-balanced: for each chunk, identities with the
/// lowest `(assigned + 1) / weight` ratio go first (seed hash
/// breaks ties), skipping any identity at its quota. Deficit
/// balancing is deliberate: pure hash-rank assignment with quota
/// skipping let a 10-way split realize 100 slots where the single
/// identity realized 83 in simulation, even though both were
/// under their caps. With deficit balancing the realized counts
/// track weight share closely, and the quota bound still holds
/// exactly: an identity fills at most one slot per chunk and at
/// most its quota per epoch, so a split actor's summed assigned
/// slots never exceed its summed quotas, which never exceed the
/// single-identity quota for the same budget. Tradeoff: deficit
/// assignment is largely predictable once weights are known; the
/// seed only breaks ties. Whether chunk assignment must be
/// unpredictable (and a VRF design that keeps both properties)
/// is must-prove for a live network.
pub fn assign_weighted_chunks(
    params: &IdentityCostParams,
    registrations: &[IdentityRegistration],
    config: &WeightedAssignmentConfig,
) -> Result<WeightedAssignmentReport> {
    let identities = evaluate_registrations(params, registrations, config.epoch)?;
    assign_weighted_chunks_evaluated(params, identities, config)
}

/// Assignment through the verified-identity gate: registrations
/// the custody/proof verifier does not verify get zero weight and
/// zero assigned slots. This is the only assignment path that may
/// feed bound credit; the claims-only [`assign_weighted_chunks`]
/// remains a model.
pub fn assign_weighted_chunks_verified(
    params: &IdentityCostParams,
    registrations: &[IdentityRegistration],
    config: &WeightedAssignmentConfig,
    verifier: &dyn RegistrationVerifier,
) -> Result<WeightedAssignmentReport> {
    let set = verify_identity_set(params, registrations, config.epoch, verifier)?;
    assign_weighted_chunks_evaluated(params, set.identities, config)
}

fn assign_weighted_chunks_evaluated(
    params: &IdentityCostParams,
    identities: Vec<EvaluatedIdentity>,
    config: &WeightedAssignmentConfig,
) -> Result<WeightedAssignmentReport> {
    let eligible: Vec<&EvaluatedIdentity> = identities.iter().filter(|e| e.eligible()).collect();
    let total = total_weight(&identities);
    let invalid = IdentityError::InvalidConfig;
    if config.seed == [0u8; 32] {
        // A zero seed is known before registration closes, so
        // operator ids could be ground against the tiebreak rank.
        return Err(invalid("assignment seed must be non-zero"));
    }
    if config.num_chunks == 0 || config.num_chunks > MAX_IDENTITY_CHUNKS {
        return Err(invalid("num_chunks outside 1..=MAX_IDENTITY_CHUNKS"));
    }
    if config.replication == 0 || config.replication > eligible.len() as u64 {
        return Err(invalid("replication outside 1..=eligible identity count"));
    }
    let log_factor = (usize::BITS - eligible.len().leading_zeros()) as u128 + 2;
    if (config.num_chunks as u128) * (eligible.len() as u128) * log_factor
        > MAX_WEIGHTED_ASSIGNMENT_WORK
    {
        return Err(invalid(
            "num_chunks * eligible identities exceeds assignment work bound",
        ));
    }
    let total_slots = config
        .num_chunks
        .checked_mul(config.replication)
        .ok_or(IdentityError::Overflow("total slots"))?;

    let quotas: Vec<u64> = eligible
        .iter()
        .map(|e| slot_quota(params, total_slots, e.weight, total))
        .collect();
    let mut assigned_counts = vec![0u64; eligible.len()];
    let mut assignments = Vec::with_capacity(config.num_chunks as usize);
    let mut assigned_slots = 0u64;

    for chunk_id in 0..config.num_chunks {
        // Deficit order: lowest (assigned+1)/weight first, exact
        // rational comparison, seed hash then operator id break ties.
        // Ranks computed once per identity, not per comparison.
        let ranks: Vec<u64> = eligible
            .iter()
            .map(|e| tiebreak_rank(&config.seed, config.epoch, chunk_id, e.operator_id, 0))
            .collect();
        let mut order: Vec<usize> = (0..eligible.len()).collect();
        order.sort_by(|&a, &b| {
            let left = (assigned_counts[a] as u128 + 1) * (eligible[b].weight as u128);
            let right = (assigned_counts[b] as u128 + 1) * (eligible[a].weight as u128);
            left.cmp(&right)
                .then_with(|| ranks[a].cmp(&ranks[b]))
                .then_with(|| eligible[a].operator_id.cmp(&eligible[b].operator_id))
        });
        let mut operator_ids = Vec::new();
        for idx in order {
            if operator_ids.len() as u64 >= config.replication {
                break;
            }
            if assigned_counts[idx] >= quotas[idx] {
                continue;
            }
            assigned_counts[idx] += 1;
            assigned_slots += 1;
            operator_ids.push(eligible[idx].operator_id);
        }
        assignments.push(WeightedChunkAssignment {
            chunk_id,
            operator_ids,
        });
    }

    let slots = eligible
        .iter()
        .enumerate()
        .map(|(idx, e)| (e.operator_id, assigned_counts[idx], quotas[idx]))
        .collect();
    Ok(WeightedAssignmentReport {
        assignments,
        identities,
        total_weight: total,
        slots,
        assigned_slots,
        unfilled_slots: total_slots - assigned_slots,
    })
}

/// Credit allocation for one identity under the weight cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditAllocation {
    pub operator_id: u64,
    pub verified_unique_chunks: u64,
    /// Proportional-to-verified-work share before the cap.
    pub uncapped_units: u64,
    pub cap_units: u64,
    /// `min(uncapped, cap)`. Accounting only; no payout promise.
    pub credit_units: u64,
}

/// Allocate a fixed credit pool proportionally to verified unique
/// work, capped per identity by weight share. Verified counts are
/// inputs from receipt checking (self-reported work must already
/// be zero there); this layer adds the identity-cost bound.
/// Leftover pool from caps is undistributed, never reallocated
/// past a cap. Unknown/ineligible operators get exactly zero.
pub fn allocate_capped_credit(
    pool_units: u64,
    evaluated: &[EvaluatedIdentity],
    verified_unique_chunks: &[(u64, u64)],
) -> Vec<CreditAllocation> {
    let total = total_weight(evaluated);
    // Max eligible weight per operator: duplicate-id entries
    // (one eligible, later collisions zero-weight) must not let a
    // colliding record shadow the honest entry (finding 8).
    let weight_of = |operator_id: u64| {
        evaluated
            .iter()
            .filter(|e| e.operator_id == operator_id && e.eligible())
            .map(|e| e.weight)
            .max()
            .unwrap_or(0)
    };
    // Aggregate repeated operator entries first: one allocation (and
    // one cap) per operator, so repeating an operator in the input
    // cannot multiply its cap.
    let mut chunks_by_operator: std::collections::BTreeMap<u64, u64> =
        std::collections::BTreeMap::new();
    for &(operator_id, chunks) in verified_unique_chunks {
        let entry = chunks_by_operator.entry(operator_id).or_insert(0);
        *entry = entry.saturating_add(chunks);
    }
    let total_verified: u128 = chunks_by_operator
        .iter()
        .filter(|(id, _)| weight_of(**id) > 0)
        .map(|(_, chunks)| *chunks as u128)
        .sum();
    let mut out: Vec<CreditAllocation> = chunks_by_operator
        .iter()
        .map(|(&operator_id, &chunks)| {
            let weight = weight_of(operator_id);
            let uncapped = if total_verified == 0 || weight == 0 {
                0
            } else {
                ((pool_units as u128) * (chunks as u128) / total_verified) as u64
            };
            let cap = credit_cap_units(pool_units, weight, total);
            CreditAllocation {
                operator_id,
                verified_unique_chunks: chunks,
                uncapped_units: uncapped,
                cap_units: cap,
                credit_units: uncapped.min(cap),
            }
        })
        .collect();
    out.sort_by_key(|a| a.operator_id);
    out
}

/// One Sybil-split scenario: a fixed bond budget spread over
/// `identities` identities against fixed other (honest) weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitScenario {
    pub identities: u64,
    pub bond_per_identity: u64,
    pub total_bond_locked: u64,
    pub total_work_burned_per_epoch: u128,
    pub total_epoch_cost_units: u128,
    pub total_weight: u64,
    /// Summed credit caps of the split identities.
    pub total_credit_cap_units: u64,
    /// Summed slot quotas of the split identities.
    pub total_slot_quota: u64,
}

/// Simulate splitting `bond_budget` evenly over `identities`
/// identities (remainder stays unbonded), each paying the full
/// per-identity work proof, against `other_weight` honest weight.
/// Compare `identities = 1` with any larger split: total weight,
/// credit cap, and slot quota never increase, while burned work
/// and epoch cost strictly increase.
pub fn split_scenario(
    params: &IdentityCostParams,
    bond_budget: u64,
    identities: u64,
    other_weight: u64,
    pool_units: u64,
    total_slots: u64,
) -> Result<SplitScenario> {
    params.validate()?;
    if identities == 0 {
        return Err(IdentityError::InvalidConfig("identities must be non-zero"));
    }
    let bond_per_identity = bond_budget / identities;
    let weight_each = bond_weight(params, bond_per_identity);
    let total_weight_actor = weight_each
        .checked_mul(identities)
        .ok_or(IdentityError::Overflow("split total weight"))?;
    let total = total_weight_actor
        .checked_add(other_weight)
        .ok_or(IdentityError::Overflow("split total weight"))?;
    let cap_each = credit_cap_units(pool_units, weight_each, total);
    let quota_each = slot_quota(params, total_slots, weight_each, total);
    let checked_total = |each: u64| {
        each.checked_mul(identities)
            .ok_or(IdentityError::Overflow("split scenario total"))
    };
    Ok(SplitScenario {
        identities,
        bond_per_identity,
        total_bond_locked: checked_total(bond_per_identity)?,
        total_work_burned_per_epoch: (params.work_proof_units_per_identity_epoch as u128)
            .checked_mul(identities as u128)
            .ok_or(IdentityError::Overflow("split work burned"))?,
        total_epoch_cost_units: epoch_cost_units(params, bond_per_identity)
            .checked_mul(identities as u128)
            .ok_or(IdentityError::Overflow("split epoch cost"))?,
        total_weight: total_weight_actor,
        total_credit_cap_units: checked_total(cap_each)?,
        total_slot_quota: checked_total(quota_each)?,
    })
}

// ---------------------------------------------------------------------
// Verified-identity gate (identity cost).
// Claims-only evaluation can never reach bound credit: the only
// constructor of [`VerifiedIdentitySet`] requires a
// [`RegistrationVerifier`], and [`allocate_bound_credit`] /
// [`assign_weighted_chunks_verified`] accept only that set (or a
// verifier). Sybil-cost parameters are enforced fail-closed here:
// zero minimum bond, zero per-identity work burn, zero slashable
// fraction, or a bond lock shorter than assignment+dispute
// (2 epochs) refuse the whole set instead of silently pricing
// identities at zero. What this does NOT do: implement custody.
// No verifier implementation exists in this crate, so until one
// checks the cold-key-signed bond <-> operator <-> work-key
// binding against real locked funds and a named work-proof system
// bound to identity+epoch, the gate is an interface with an exact
// blocker ([`IDENTITY_CLAIMS_LABEL`]), not verified Sybil cost.
// ---------------------------------------------------------------------

/// Label for bound-identity figures: cost is enforced in-model
/// and gated on external verification; custody is the blocker.
pub const VERIFIED_IDENTITY_GATE_LABEL: &str = "verified-identity gate: unverified claims get zero weight/quota/credit and \
     split identities cannot exceed the single-identity cap for the same budget, assuming the \
     external verifier really checks locked bond <-> operator <-> work key and identity-bound work; \
     no custody/proof implementation exists in this crate, accounting only, no token or payout promise";

/// An identity set that passed the verifier gate. Opaque on
/// purpose: claims-only [`evaluate_registrations`] output cannot
/// be turned into this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentitySet {
    params: IdentityCostParams,
    epoch: u64,
    identities: Vec<EvaluatedIdentity>,
}

impl VerifiedIdentitySet {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn identities(&self) -> &[EvaluatedIdentity] {
        &self.identities
    }

    pub fn total_weight(&self) -> u64 {
        total_weight(&self.identities)
    }

    /// Eligible weight of one operator (0 if unknown/ineligible).
    pub fn weight_of(&self, operator_id: u64) -> u64 {
        self.identities
            .iter()
            .filter(|e| e.operator_id == operator_id && e.eligible())
            .map(|e| e.weight)
            .max()
            .unwrap_or(0)
    }

    /// Epoch-checked quota; `None` on epoch mismatch so a
    /// stale verified set cannot grant caps in a later epoch.
    #[allow(deprecated)]
    pub fn slot_quota_for_epoch(
        &self,
        current_epoch: u64,
        operator_id: u64,
        total_slots: u64,
    ) -> Option<u64> {
        if current_epoch != self.epoch {
            return None;
        }
        Some(self.slot_quota_for(operator_id, total_slots))
    }

    #[allow(deprecated)]
    pub fn credit_cap_for_epoch(
        &self,
        current_epoch: u64,
        operator_id: u64,
        pool_units: u64,
    ) -> Option<u64> {
        if current_epoch != self.epoch {
            return None;
        }
        Some(self.credit_cap_for(operator_id, pool_units))
    }

    pub fn credit_caps_epoch(
        &self,
        current_epoch: u64,
        pool_units: u64,
    ) -> Option<Vec<(u64, u64)>> {
        if current_epoch != self.epoch {
            return None;
        }
        Some(self.credit_caps(pool_units))
    }

    /// `(operator_id, slot_quota)` for every eligible operator,
    /// sorted — the per-operator quota input for bound work-proof
    /// credit (`work_proof::verify_bound_credit_with_operator_quotas`).
    /// A uniform quota would let a minimum-bond identity occupy as
    /// many credited slots as a large-bond one; these quotas are
    /// weight-derived and subadditive under splitting. `None` on
    /// epoch mismatch (stale set grants nothing).
    #[allow(deprecated)]
    pub fn operator_quotas_epoch(
        &self,
        current_epoch: u64,
        total_slots: u64,
    ) -> Option<Vec<(u64, u64)>> {
        if current_epoch != self.epoch {
            return None;
        }
        let mut quotas: Vec<(u64, u64)> = self
            .identities
            .iter()
            .filter(|e| e.eligible())
            .map(|e| {
                (
                    e.operator_id,
                    self.slot_quota_for(e.operator_id, total_slots),
                )
            })
            .collect();
        quotas.sort_unstable();
        // Duplicate operator entries (should not exist): keep the
        // smallest quota, never the largest.
        quotas.dedup_by(|next, kept| {
            if next.0 == kept.0 {
                kept.1 = kept.1.min(next.1);
                true
            } else {
                false
            }
        });
        Some(quotas)
    }

    /// Hard credited-slot quota for one operator this epoch.
    /// Prefer [`Self::slot_quota_for_epoch`].
    #[deprecated(note = "epoch-free legacy; use *_for_epoch (D4-63)")]
    pub fn slot_quota_for(&self, operator_id: u64, total_slots: u64) -> u64 {
        slot_quota(
            &self.params,
            total_slots,
            self.weight_of(operator_id),
            self.total_weight(),
        )
    }

    /// Hard credit cap for one operator from `pool_units`.
    #[deprecated(note = "epoch-free legacy; use *_for_epoch (D4-63)")]
    pub fn credit_cap_for(&self, operator_id: u64, pool_units: u64) -> u64 {
        credit_cap_units(pool_units, self.weight_of(operator_id), self.total_weight())
    }

    /// `(operator_id, credit_cap_units)` for every eligible
    /// operator, sorted — the cap input for bound contribution
    /// aggregation. Ineligible/unknown operators are absent and
    /// therefore capped at zero there (fail closed).
    #[allow(deprecated)]
    pub fn credit_caps(&self, pool_units: u64) -> Vec<(u64, u64)> {
        let mut caps: Vec<(u64, u64)> = self
            .identities
            .iter()
            .filter(|e| e.eligible())
            .map(|e| {
                (
                    e.operator_id,
                    self.credit_cap_for(e.operator_id, pool_units),
                )
            })
            .collect();
        caps.sort_unstable();
        caps.dedup_by_key(|entry| entry.0);
        caps
    }
}

/// Build a [`VerifiedIdentitySet`]: enforce non-zero Sybil-cost
/// parameters, then evaluate with the verifier gate. Any
/// registration the verifier rejects, that is under-bonded,
/// under-worked, late, short-locked, or colliding gets zero
/// weight while honest registrations keep theirs.
pub fn verify_identity_set(
    params: &IdentityCostParams,
    registrations: &[IdentityRegistration],
    assignment_epoch: u64,
    verifier: &dyn RegistrationVerifier,
) -> Result<VerifiedIdentitySet> {
    params.validate()?;
    if params.slash_bps_on_fake == 0 {
        return Err(IdentityError::InvalidParams(
            "slash_bps_on_fake must be non-zero, or a proven fake receipt costs no bond",
        ));
    }
    // Non-zero bps is not enough — slashable units floor,
    // so e.g. 1 bp of a 1,000-unit minimum bond slashes exactly 0
    // units and a minimum-bond Sybil identity's proven fake costs
    // no bond at all. Require at least one slashable unit at the
    // minimum bond, the cheapest identity the gate admits.
    if (params.min_bond_units as u128) * (params.slash_bps_on_fake as u128) / 10_000 == 0 {
        return Err(IdentityError::InvalidParams(
            "slash_bps_on_fake floors to zero slashable units at the minimum bond, \
             so a proven fake receipt would cost a minimum-bond identity no bond",
        ));
    }
    if params.bond_lock_epochs < 2 {
        return Err(IdentityError::InvalidParams(
            "bond_lock_epochs must cover assignment and dispute (>= 2)",
        ));
    }
    let identities =
        evaluate_verified_registrations(params, registrations, assignment_epoch, verifier)?;
    Ok(VerifiedIdentitySet {
        params: *params,
        epoch: assignment_epoch,
        identities,
    })
}

/// Bound credit allocation: verified identities only, verified
/// chunk counts first capped at each operator's weight-derived
/// slot quota (rate limit tied to bond weight, never identity
/// count), then split proportionally under the subadditive credit
/// cap. Splitting one budget into k identities therefore cannot
/// raise summed quota, summed cap, or summed credit above the
/// single-identity bound for that budget, and unverified or
/// unknown operators get exactly zero. Accounting only
/// ([`VERIFIED_IDENTITY_GATE_LABEL`]); no token, no payout promise.
#[allow(deprecated)]
#[deprecated(note = "epoch-free legacy; use allocate_bound_credit_at_epoch (D4-63)")]
pub fn allocate_bound_credit(
    pool_units: u64,
    total_slots: u64,
    set: &VerifiedIdentitySet,
    verified_unique_chunks: &[(u64, u64)],
) -> Vec<CreditAllocation> {
    // Aggregate repeats first, then quota-cap the count itself so
    // inflated verified counts cannot buy share past the quota.
    let mut by_operator: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    for &(operator_id, chunks) in verified_unique_chunks {
        let entry = by_operator.entry(operator_id).or_insert(0);
        *entry = entry.saturating_add(chunks);
    }
    let capped: Vec<(u64, u64)> = by_operator
        .into_iter()
        .map(|(operator_id, chunks)| {
            (
                operator_id,
                chunks.min(set.slot_quota_for(operator_id, total_slots)),
            )
        })
        .collect();
    allocate_capped_credit(pool_units, &set.identities, &capped)
}

/// Epoch-checked [`allocate_bound_credit`]: empty allocation
/// when `current_epoch` is not the set's verified epoch.
#[allow(deprecated)]
pub fn allocate_bound_credit_at_epoch(
    current_epoch: u64,
    pool_units: u64,
    total_slots: u64,
    set: &VerifiedIdentitySet,
    verified_unique_chunks: &[(u64, u64)],
) -> Vec<CreditAllocation> {
    if current_epoch != set.epoch() {
        return Vec::new();
    }
    allocate_bound_credit(pool_units, total_slots, set, verified_unique_chunks)
}

/// Bound credit from credited `(operator_id, chunk_id)` pairs
/// (e.g. `BoundCreditLedger::final_credited_pairs`) instead of
/// caller-supplied counts: pairs are deduplicated, unique chunks
/// per operator are counted here, and a stale-epoch set allocates
/// nothing. A caller therefore cannot inflate an operator's count
/// past the pairs the work-proof layer actually credited, and
/// replaying the same pair list cannot multiply credit.
#[allow(deprecated)]
pub fn allocate_bound_credit_for_pairs_at_epoch(
    current_epoch: u64,
    pool_units: u64,
    total_slots: u64,
    set: &VerifiedIdentitySet,
    credited_pairs: &[(u64, u64)],
) -> Vec<CreditAllocation> {
    if current_epoch != set.epoch() {
        return Vec::new();
    }
    let unique: BTreeSet<(u64, u64)> = credited_pairs
        .iter()
        .copied()
        .filter(|&(operator_id, _)| operator_id != 0)
        .collect();
    let mut chunks_by_operator: std::collections::BTreeMap<u64, u64> =
        std::collections::BTreeMap::new();
    for (operator_id, _) in unique {
        *chunks_by_operator.entry(operator_id).or_insert(0) += 1;
    }
    let counts: Vec<(u64, u64)> = chunks_by_operator.into_iter().collect();
    allocate_bound_credit(pool_units, total_slots, set, &counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> IdentityCostParams {
        IdentityCostParams::illustrative()
    }

    fn reg(operator_id: u64, bond_units: u64) -> IdentityRegistration {
        let mut digest = [0u8; 32];
        digest[24..].copy_from_slice(&operator_id.to_be_bytes());
        IdentityRegistration {
            operator_id,
            bond_id: 10_000 + operator_id,
            bond_units,
            work_proof_units: 50,
            work_proof_digest: digest,
            registered_epoch: 0,
            lock_until_epoch: 10,
        }
    }

    #[test]
    fn weight_is_subadditive_under_every_small_split() {
        let p = params();
        // Exhaustive: every split of budgets up to 5,000 into
        // 2..=5 pieces (coarse grid) never beats the single weight.
        for budget in (0..=5_000u64).step_by(250) {
            let single = bond_weight(&p, budget);
            for k in 2..=5u64 {
                let piece = budget / k;
                assert!(
                    k * bond_weight(&p, piece) <= single,
                    "budget {budget} split {k}"
                );
            }
        }
        assert_eq!(bond_weight(&p, 999), 0);
        assert_eq!(bond_weight(&p, 1_000), 10);
        assert_eq!(bond_weight(&p, 10_000), 100);
        assert_eq!(max_identities_for_bond_budget(&p, 10_000), 10);
        assert_eq!(max_identities_for_bond_budget(&p, 99_000), 99);
    }

    #[test]
    fn split_scenarios_exact_numbers() {
        // Actor budget 10,000 against 19 honest min-bond operators
        // (other weight 190), pool 60,000, 300 slots.
        let p = params();
        let one = split_scenario(&p, 10_000, 1, 190, 60_000, 300).unwrap();
        assert_eq!(
            (
                one.total_weight,
                one.total_credit_cap_units,
                one.total_slot_quota
            ),
            (100, 20_689, 103)
        );
        assert_eq!(one.total_work_burned_per_epoch, 50);
        assert_eq!(one.total_epoch_cost_units, 60);

        let two = split_scenario(&p, 10_000, 2, 190, 60_000, 300).unwrap();
        assert_eq!(
            (
                two.total_weight,
                two.total_credit_cap_units,
                two.total_slot_quota
            ),
            (100, 20_688, 102)
        );
        assert_eq!(two.total_epoch_cost_units, 110);

        let ten = split_scenario(&p, 10_000, 10, 190, 60_000, 300).unwrap();
        assert_eq!(
            (
                ten.total_weight,
                ten.total_credit_cap_units,
                ten.total_slot_quota
            ),
            (100, 20_680, 100)
        );
        assert_eq!(ten.total_work_burned_per_epoch, 500);
        assert_eq!(ten.total_epoch_cost_units, 510);

        // Below minimum bond per piece: weight, cap, quota all zero,
        // however much work is burned.
        for k in [11u64, 20, 99] {
            let s = split_scenario(&p, 10_000, k, 190, 60_000, 300).unwrap();
            assert_eq!(
                (s.total_weight, s.total_credit_cap_units, s.total_slot_quota),
                (0, 0, 0),
                "split {k}"
            );
        }
        // Every split is dominated by the single identity.
        for k in 1..=99u64 {
            let s = split_scenario(&p, 10_000, k, 190, 60_000, 300).unwrap();
            assert!(s.total_weight <= one.total_weight, "k {k}");
            assert!(
                s.total_credit_cap_units <= one.total_credit_cap_units,
                "k {k}"
            );
            assert!(s.total_slot_quota <= one.total_slot_quota, "k {k}");
            if k > 1 {
                assert!(
                    s.total_epoch_cost_units > one.total_epoch_cost_units,
                    "k {k}"
                );
            }
        }
        // Share must be bought: half the weight against 190 honest
        // needs weight 190 = 19,000 bond; 99% needs 18,810 weight.
        assert_eq!(weight_needed_for_share_permille(500, 190).unwrap(), 190);
        assert_eq!(bond_needed_for_weight(&p, 190).unwrap(), 19_000);
        assert_eq!(weight_needed_for_share_permille(990, 190).unwrap(), 18_810);
        assert!(weight_needed_for_share_permille(1_000, 190).is_err());
    }

    #[test]
    fn unfunded_sybils_are_ineligible_and_excluded() {
        let p = params();
        let mut regs = vec![reg(1, 1_000)];
        // 99 pre-registered Sybil ids, no bond, no work proof.
        for id in 1_000..1_099u64 {
            let mut r = reg(id, 0);
            r.work_proof_units = 0;
            regs.push(r);
        }
        let evaluated = evaluate_registrations(&p, &regs, 1).unwrap();
        assert_eq!(eligible_operator_ids(&evaluated), vec![1]);
        assert_eq!(total_weight(&evaluated), 10);
        let sybil = evaluated.iter().find(|e| e.operator_id == 1_000).unwrap();
        assert_eq!(sybil.weight, 0);
        assert_eq!(sybil.reasons.len(), 2);
    }

    #[test]
    fn duplicate_bond_or_proof_skips_only_the_collider() {
        let p = params();
        // Same bond backing two identities:
        // first-come honest registration keeps weight, the
        // colliding latecomer gets zero — no whole-set rejection.
        let a = reg(1, 5_000);
        let mut b = reg(2, 5_000);
        b.bond_id = a.bond_id;
        let evaluated = evaluate_registrations(&p, &[a, b], 1).unwrap();
        assert_eq!(evaluated[0].weight, 50);
        assert_eq!(evaluated[1].weight, 0);
        assert_eq!(evaluated[1].reasons, vec![Ineligibility::DuplicateBondId]);
        // Copied work proof: same skip-only-the-collider rule.
        let mut b = reg(2, 5_000);
        b.work_proof_digest = a.work_proof_digest;
        let evaluated = evaluate_registrations(&p, &[a, b], 1).unwrap();
        assert_eq!(evaluated[0].weight, 50);
        assert_eq!(
            evaluated[1].reasons,
            vec![Ineligibility::DuplicateWorkProofDigest]
        );
        // Late registration and short lock: zero weight, classified.
        let mut a = reg(1, 5_000);
        a.registered_epoch = 1;
        a.lock_until_epoch = 1; // assignment epoch 1 + lock 2 needs >= 2
        let evaluated = evaluate_registrations(&p, &[a], 1).unwrap();
        assert_eq!(evaluated[0].weight, 0);
        assert_eq!(evaluated[0].reasons.len(), 2);
        // Free identities are a parameter error, not a mode.
        let mut free = params();
        free.work_proof_units_per_identity_epoch = 0;
        assert!(evaluate_registrations(&free, &[reg(1, 1_000)], 1).is_err());
        let mut free = params();
        free.min_bond_units = 0;
        assert!(evaluate_registrations(&free, &[reg(1, 1_000)], 1).is_err());
    }

    #[test]
    fn weighted_assignment_honest_and_split() {
        let p = params();
        let cfg = WeightedAssignmentConfig {
            epoch: 1,
            seed: [9u8; 32],
            num_chunks: 100,
            replication: 3,
        };
        // 20 honest min-bond operators: quota 15 each, all 300
        // slots filled, nobody above quota.
        let regs: Vec<_> = (1..=20u64).map(|id| reg(id, 1_000)).collect();
        let report = assign_weighted_chunks(&p, &regs, &cfg).unwrap();
        println!(
            "weighted honest: total_weight={} assigned={} unfilled={} slots={:?}",
            report.total_weight,
            report.assigned_slots,
            report.unfilled_slots,
            report.slots.iter().map(|s| s.1).collect::<Vec<_>>()
        );
        assert_eq!(report.total_weight, 200);
        assert!(
            report
                .slots
                .iter()
                .all(|&(_, assigned, quota)| assigned == 15 && quota == 15)
        );
        assert_eq!((report.assigned_slots, report.unfilled_slots), (300, 0));

        // Actor with 10,000 bond as ONE identity + 19 honest:
        // quota 103 but distinct-identity rule caps it at 100.
        let mut regs: Vec<_> = (1..=19u64).map(|id| reg(id, 1_000)).collect();
        regs.push(reg(100, 10_000));
        let single = assign_weighted_chunks(&p, &regs, &cfg).unwrap();
        let single_actor = single.slots.iter().find(|s| s.0 == 100).unwrap();
        println!(
            "weighted single-actor: assigned={} quota={} unfilled={}",
            single_actor.1, single_actor.2, single.unfilled_slots
        );
        assert_eq!((single_actor.1, single_actor.2), (100, 103));
        // Floor quotas sum to 293 of 300 slots; the 10 unfilled
        // slots (actor distinct-capped at 100, honest quotas 190)
        // are reported, not filled by copies.
        assert_eq!(single.unfilled_slots, 10);

        // Same budget split into 10 identities: summed quota 100,
        // summed assigned never above it, i.e. never above the
        // single identity's quota bound.
        let mut regs: Vec<_> = (1..=19u64).map(|id| reg(id, 1_000)).collect();
        regs.extend((100..110u64).map(|id| reg(id, 1_000)));
        let split = assign_weighted_chunks(&p, &regs, &cfg).unwrap();
        let split_assigned: u64 = split.slots.iter().filter(|s| s.0 >= 100).map(|s| s.1).sum();
        let split_quota: u64 = split.slots.iter().filter(|s| s.0 >= 100).map(|s| s.2).sum();
        println!(
            "weighted split-actor: assigned={split_assigned} quota={split_quota} unfilled={}",
            split.unfilled_slots
        );
        assert_eq!((split_assigned, split_quota), (100, 100));
        // Realized assignment, not just the cap: split equals the
        // single identity, and unfilled slots are identical.
        assert_eq!(split_assigned, single_actor.1);
        assert_eq!(split.unfilled_slots, single.unfilled_slots);

        // Deterministic and input-order independent.
        let mut shuffled = regs.clone();
        shuffled.reverse();
        let again = assign_weighted_chunks(&p, &shuffled, &cfg).unwrap();
        assert_eq!(again.assignments, split.assignments);
    }

    #[test]
    fn capped_credit_split_never_beats_single() {
        let p = params();
        // 19 honest (weight 10 each) + actor. Actor verifies an
        // implausibly large share of chunks (copies/assignment luck);
        // the cap, not the claim, decides.
        let mut regs: Vec<_> = (1..=19u64).map(|id| reg(id, 1_000)).collect();
        regs.push(reg(100, 10_000));
        let evaluated = evaluate_registrations(&p, &regs, 1).unwrap();
        let mut verified: Vec<(u64, u64)> = (1..=19u64).map(|id| (id, 10)).collect();
        verified.push((100, 10_000));
        let alloc = allocate_capped_credit(60_000, &evaluated, &verified);
        let actor = alloc.iter().find(|a| a.operator_id == 100).unwrap();
        assert_eq!(actor.cap_units, 20_689);
        assert_eq!(actor.credit_units, 20_689);
        assert!(actor.uncapped_units > actor.credit_units);

        // Split actor, same total verified claim spread over 10 ids.
        let mut regs: Vec<_> = (1..=19u64).map(|id| reg(id, 1_000)).collect();
        regs.extend((100..110u64).map(|id| reg(id, 1_000)));
        let evaluated = evaluate_registrations(&p, &regs, 1).unwrap();
        let mut verified: Vec<(u64, u64)> = (1..=19u64).map(|id| (id, 10)).collect();
        verified.extend((100..110u64).map(|id| (id, 1_000)));
        let alloc = allocate_capped_credit(60_000, &evaluated, &verified);
        let split_credit: u64 = alloc
            .iter()
            .filter(|a| a.operator_id >= 100)
            .map(|a| a.credit_units)
            .sum();
        println!(
            "capped credit: single={} split10={split_credit}",
            actor.credit_units
        );
        assert_eq!(split_credit, 20_680);
        assert!(split_credit <= actor.credit_units);
        // Unknown operator earns exactly zero.
        let alloc = allocate_capped_credit(60_000, &evaluated, &[(999, 10_000)]);
        assert_eq!(alloc[0].credit_units, 0);
    }

    #[test]
    fn quota_carry_gives_small_weight_its_share_over_time() {
        // Weight 1 of 1,000 total, 100 slots/epoch: floor quota is
        // 0 every epoch, but carry-over yields exactly 1 slot per
        // 10 epochs (10 per 100), the proportional share.
        let mut carry = QuotaCarry::new();
        let mut total = 0;
        for _ in 0..100 {
            total += carry.advance(100, 1, 1_000);
        }
        assert_eq!(total, 10);
        // Splitting weight 10 into ten weight-1 carries yields the
        // same total over 100 epochs, never more.
        let mut single = QuotaCarry::new();
        let single_total: u64 = (0..100).map(|_| single.advance(100, 10, 1_000)).sum();
        let split_total: u64 = (0..10)
            .map(|_| {
                let mut c = QuotaCarry::new();
                (0..100).map(|_| c.advance(100, 1, 1_000)).sum::<u64>()
            })
            .sum();
        assert_eq!(single_total, 100);
        assert_eq!(split_total, 100);
    }
}
