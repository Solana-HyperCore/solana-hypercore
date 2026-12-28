//! Small-operator profile: what a small machine can honestly contribute.
//!
//! In simple words: a home machine cannot be an equal validator at high
//! TPS, and this module never says it can. Example: re-executing every
//! transaction at 100,000 TPS needs about 31 vCPU-equivalents in the
//! signed-pipeline model (see below), so a 2-core machine cannot do
//! full replay at that rate. But that same machine can re-execute a
//! 5% sample/shard (about 1.55 cores in the model), relay state diffs
//! to a few peers, store a 1% shard of history, or watch roots. Many
//! small operators, each covering a stated fraction with stated
//! replication, can together cover the whole stream — as verification
//! evidence, data availability help, and archive capacity. That
//! aggregate is **not** consensus, not finality, and not a set of
//! equal validators. No token, no custom consensus, no vote is
//! created by this module.
//!
//! # Roles (honestly separated)
//!
//! * [`Role::FullValidator`] — stake-weighted consensus participant
//!   under canonical Solana rules (leader schedule, voting, finality
//!   thresholds as modelled in `consensus_model.rs`). The only role
//!   that casts a consensus vote, and only because stake/protocol
//!   rules allow it, never because this module grants it. It must
//!   process the full stream: partial coverage is an error here.
//! * [`Role::ReplayVerifier`] — re-executes transactions and checks
//!   state roots. Full coverage is validator-class CPU work. Sampled,
//!   sharded (by time window / account set / program), or delayed
//!   coverage is small-machine work, but its output is evidence about
//!   the covered fraction only. It casts no consensus vote unless the
//!   operator separately is a staked validator under protocol rules.
//! * [`Role::StateDiffRelay`] — distributes batches/state diffs
//!   (the `StateDiffMessage` shape in `cluster.rs`) and helps data
//!   availability. It does not execute and makes no execution-
//!   correctness claim; a relayed diff is only as trustworthy as its
//!   producer authentication and the receiver's own checks, neither
//!   of which exists in the current simulation.
//! * [`Role::ArchiveIndexContributor`] — stores and serves a shard of
//!   history (by epoch/slot range) and/or indexes. Serving bytes is
//!   not verifying them; integrity needs roots/proofs checked by the
//!   consumer or a replay verifier.
//! * [`Role::LightClientWatcher`] — follows headers/roots/finality
//!   evidence for accounts it cares about and alerts on divergence.
//!   It trusts the evidence format and its sources; it does not
//!   re-execute the stream.
//!
//! # Measured vs model (read before quoting any output)
//!
//! Measured inputs (local, synthetic, shared 4-vCPU VM; recorded in
//! `docs/STATUS.md` section 6 and `docs/BENCHMARKS.md`):
//! signed end-to-end 12,923 committed TPS on 4 vCPUs, authorize
//! 18,076 strict verifies/s across 4 workers, strict Ed25519 verify
//! ~12,816/s per core. Everything computed here is a **model**:
//! linear division of those rates, plus explicit caller assumptions
//! (wire/diff/retained bytes, state size, coverage, fanout,
//! retention). Relay/archive/light CPU and archive index RAM have
//! **no measured rate**, so they are reported as `None` (unknown),
//! never as zero or "negligible". State RAM uses the illustrative
//! account assumptions from `operator_cost.rs`; actual state size
//! and disk-backed/sharded-state behaviour are unmeasured, so RAM
//! verdicts are conditional on those stated assumptions.
//!
//! This file is std-only and self-contained. Verify standalone:
//! `rustc --edition=2021 --test crates/shc-core/src/small_operator.rs`
//!
//! Identity cost / anti-Sybil weighting for these roles lives in
//! [`identity`]: bond + per-identity work proof, weight linear in
//! bond, credit/slot caps subadditive under identity splitting.
//! It grants no vote and no equal-validator status to any role.
//! Signed work-proof receipts and the deterministic (non-VRF)
//! challenge-derivation model live in [`work_proof`]; custody is
//! design-only (`docs/ARCHITECTURE.md`).
//!
//! Credit-bearing path: only the bound
//! layers may feed credit — verified-identity gate
//! (`identity::verify_identity_set` / `allocate_bound_credit`),
//! private-input commit-reveal work proof
//! (`work_proof::verify_bound_credit` via `BoundCreditLedger`),
//! and assigned-only capped aggregation
//! (`crate::contribution::aggregate_epoch_bound`). Claims-only
//! evaluation, plain receipt verification, and unbound aggregation
//! are labelled models: copied public roots and unassigned work
//! earn zero only on the bound path. No token, no payout promise.
//! Epoch totals over a verified set go through the
//! accounting layer below ([`identity_cost_accounting`],
//! [`coverage_accounting`], [`proportional_credit_accounting`],
//! [`audit_split_accounting`]): distinct coverage never counts
//! overlap/duplicates, summed credit/caps never exceed the pool,
//! undistributed pool is explicit and never reallocated past a
//! cap, and a stale-epoch set is an error, not a silent zero.

use std::fmt;

/// Identity-cost / anti-Sybil model (see module docs there).
#[path = "small_operator_identity.rs"]
pub mod identity;

/// Signed work-proof receipts + deterministic challenge derivation
/// model (not a VRF; see module docs there). Std-only logic over
/// injected established crypto (SHA-256 / strict Ed25519).
#[path = "small_operator_work_proof.rs"]
pub mod work_proof;

/// Composition guard tying the verified-identity gate to the
/// work-proof registry: every registered work key must belong to
/// an operator with eligible (verified, bonded) weight in `set`
/// for exactly `epoch`, with no duplicate operator id or work
/// pubkey. Returns the eligible registered operator ids, sorted.
///
/// Why: the identity layer prices operator ids and the work-proof
/// layer authenticates work keys, but neither alone binds the two
/// lists — a registry containing an unbonded operator id would
/// otherwise let that id earn bound credit under a uniform quota.
/// This check is operator-level only; custody binding
/// bond <-> operator <-> work key remains the named blocker
/// (`identity::IDENTITY_CLAIMS_LABEL`), and per-operator quotas
/// (`identity::VerifiedIdentitySet::operator_quotas_epoch`) must
/// still be passed to the bound-credit verifier.
pub fn check_bound_registry(
    set: &identity::VerifiedIdentitySet,
    epoch: u64,
    registry: &[work_proof::WorkKeyRegistration],
) -> std::result::Result<Vec<u64>, &'static str> {
    if set.epoch() != epoch {
        return Err("verified identity set epoch does not match credit epoch");
    }
    if registry.len() > identity::MAX_IDENTITIES {
        return Err("registry exceeds MAX_IDENTITIES");
    }
    // Weight map once (not linear scan per entry).
    // Build it fail-closed. `collect()` would silently keep
    // the last of duplicate eligible entries (possibly the larger
    // weight), and an empty eligible set would return Ok(empty),
    // letting a bound-credit call proceed with nobody bonded.
    // The verified-set constructor emits one entry per operator,
    // so any duplicate / zero id / inconsistent weight shape here
    // means the set is not what it claims to be: refuse whole.
    let mut seen_operators = std::collections::BTreeSet::new();
    let mut weights: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    for entry in set.identities() {
        if entry.operator_id == 0 || !seen_operators.insert(entry.operator_id) {
            return Err("verified identity set has a zero or duplicate operator id");
        }
        if (entry.weight > 0) != entry.reasons.is_empty() {
            return Err("verified identity set has an inconsistent weight/reasons entry");
        }
        if entry.eligible() && weights.insert(entry.operator_id, entry.weight).is_some() {
            return Err("verified identity set has a duplicate eligible operator id");
        }
    }
    if weights.is_empty() {
        return Err("verified identity set has no eligible bonded operator");
    }
    let mut operators = std::collections::BTreeSet::new();
    let mut pubkeys = std::collections::BTreeSet::new();
    for entry in registry {
        if entry.operator_id == 0 || entry.work_pubkey == [0u8; 32] {
            return Err("registry contains a zero operator id or work pubkey");
        }
        if !operators.insert(entry.operator_id) {
            return Err("registry contains a duplicate operator id");
        }
        if !pubkeys.insert(entry.work_pubkey) {
            return Err("registry contains a duplicate work pubkey");
        }
        if entry.registered_epoch >= epoch
            || entry.revoked_epoch.is_some_and(|revoked| epoch >= revoked)
        {
            return Err("registry key is not valid for the credit epoch");
        }
        if weights.get(&entry.operator_id).copied().unwrap_or(0) == 0 {
            return Err("registry operator has no verified bonded weight");
        }
    }
    // Exact coverage: subset registry is an error, not silent.
    if operators.len() != weights.len() {
        return Err("registry does not cover every eligible operator");
    }
    Ok(operators.into_iter().collect())
}

/// Composed verified-identity bound credit: the one
/// entry point that cannot forget a composition step. It checks
/// the registry exactly against the verified bonded set
/// ([`check_bound_registry`]), derives per-operator credited-slot
/// quotas from verified weight over the assignment slot budget
/// `total_slots` (never the uniform policy quota, under which a
/// funded split into k minimum-bond identities multiplies credited
/// slots by k), and verifies through the cross-batch
/// [`work_proof::BoundCreditLedger`]. Finalize credit only from
/// `ledger.final_credited_pairs()` after the epoch evidence
/// window, then allocate under the identity caps
/// (`identity::allocate_bound_credit_for_pairs_at_epoch`).
///
/// `total_slots` is the assignment slot budget for the epoch
/// (e.g. `num_chunks * replication_target` from weighted
/// assignment); it must be non-zero and no larger than
/// `num_chunks * replication_cap`, the most slots this policy can
/// ever credit, so an inflated budget cannot distort quotas past
/// the per-weight rate limit. Exact limits unchanged: custody
/// binding bond <-> operator <-> work key remains the named
/// blocker ([`identity::IDENTITY_CLAIMS_LABEL`]), private-input
/// generation / expected-response computation / timestamped
/// commitment log are caller/must-prove
/// ([`work_proof::BOUND_CREDIT_LABEL`]), and credit is accounting
/// only: no token, no payout promise, no vote.
#[allow(clippy::too_many_arguments)]
pub fn verify_bound_credit_verified_identity(
    hash: &work_proof::DigestFn,
    verify_signature: &work_proof::SignatureVerifierFn,
    context: &work_proof::VerifyContext,
    policy: &work_proof::BoundChallengePolicy,
    registry: &[work_proof::WorkKeyRegistration],
    commitments: &[work_proof::RootCommitmentSubmission],
    reveals: &[work_proof::BoundReveal],
    set: &identity::VerifiedIdentitySet,
    total_slots: u64,
    ledger: &mut work_proof::BoundCreditLedger,
) -> std::result::Result<work_proof::BoundCreditReport, work_proof::WorkProofError> {
    let invalid = work_proof::WorkProofError::InvalidConfig;
    check_bound_registry(set, context.epoch, registry).map_err(invalid)?;
    if total_slots == 0
        || (total_slots as u128)
            > (context.num_chunks as u128) * (policy.assignment.replication_cap as u128)
    {
        return Err(invalid(
            "total_slots outside 1..=num_chunks*replication_cap assignment budget",
        ));
    }
    let quotas = set
        .operator_quotas_epoch(context.epoch, total_slots)
        .ok_or(invalid("verified identity set epoch mismatch"))?;
    // Invariant audit before any credit is verified: one
    // quota per registered eligible operator, no quota above the
    // slot budget, and summed quotas within the budget (floored
    // weight shares are subadditive, so a violation means the
    // quota derivation or the set is inconsistent — fail closed
    // rather than credit past the assignment budget).
    if quotas.len() != registry.len() {
        return Err(invalid("operator quota count does not match registry"));
    }
    let mut quota_sum: u128 = 0;
    let mut quota_operators = std::collections::BTreeSet::new();
    for &(operator_id, quota) in &quotas {
        if operator_id == 0 || !quota_operators.insert(operator_id) || quota > total_slots {
            return Err(invalid(
                "operator quotas are duplicated or exceed total_slots",
            ));
        }
        quota_sum += quota as u128;
    }
    if quota_sum > total_slots as u128 {
        return Err(invalid("summed operator quotas exceed total_slots"));
    }
    ledger.verify_batch_with_operator_quotas(
        hash,
        verify_signature,
        context,
        policy,
        registry,
        commitments,
        reveals,
        &quotas,
    )
}

// ---------------------------------------------------------------------
// Accounting layer: proportional credit, identity cost, and
// distinct-coverage accounting over a verified identity set.
//
// Why this layer exists: the identity module prices identities and
// caps credit, and the work-proof module credits bound pairs, but
// callers still had to assemble (and could mis-assemble) the epoch
// totals themselves — summing caps past the pool, counting
// overlapping/duplicate pairs as distinct coverage, quoting
// replication as independence, or silently allocating against a
// stale-epoch set (the epoch-checked allocator returns empty,
// which reads the same as "nobody earned anything"). These
// functions assemble the totals once, audit the invariants, and
// fail closed with an error instead of a plausible-looking zero.
// ---------------------------------------------------------------------

/// Label every accounting report carries. Credit here is
/// accounting only: it is not a token, not a payout promise, not
/// a vote, and replication counts bonded identities, never
/// independent actors (one funded actor can fill every slot).
pub const ACCOUNTING_LABEL: &str = "proportional credit/coverage accounting only: no token, no payout promise, \
     no vote, not equal validators; replication counts bonded identities, not independent actors; \
     custody binding bond <-> operator <-> work key remains the named blocker";

/// Bound on credited pairs one accounting call will process,
/// aligned with `work_proof::MAX_CHALLENGED_PAIRS`.
pub const MAX_ACCOUNTING_PAIRS: usize = 1_000_000;
/// Bound on chunks one coverage-accounting call will denominator
/// against, aligned with `identity::MAX_IDENTITY_CHUNKS`.
pub const MAX_ACCOUNTING_CHUNKS: u64 = identity::MAX_IDENTITY_CHUNKS;

/// Identity-cost totals for one verified set at one epoch.
/// Eligible entries only contribute bond/weight/cost; ineligible
/// entries are counted, never summed in. All amounts are model
/// units under the set's stated parameters, not money.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityCostAccounting {
    pub epoch: u64,
    pub eligible_operators: u64,
    pub ineligible_operators: u64,
    pub total_weight: u64,
    /// Bond locked by eligible identities (refundable principal,
    /// not burned cost).
    pub total_bond_units_eligible: u128,
    /// Burned work + capital cost of eligible identities, one epoch.
    pub total_epoch_cost_units: u128,
    /// Bond at risk for eligible identities on a proven fake.
    pub total_slashable_units: u128,
    /// Cheapest eligible identity's bond; `None` if none eligible.
    pub min_eligible_bond_units: Option<u64>,
    /// Largest eligible weight share, permille, floored. A share
    /// near 1000 means one identity dominates weight regardless
    /// of how many identities exist.
    pub max_operator_weight_share_permille: u64,
    pub label: &'static str,
}

/// Audit a verified set's shape and total its identity cost.
/// Errors (never a silent zero report) on epoch mismatch, a zero
/// or duplicate operator id, or an inconsistent entry
/// (`weight > 0` with ineligibility reasons, or `weight == 0`
/// with none, or an eligible entry with zero bond): the verified
/// constructor never emits those shapes, so seeing one means the
/// set must not be trusted for accounting.
pub fn identity_cost_accounting(
    set: &identity::VerifiedIdentitySet,
    epoch: u64,
) -> std::result::Result<IdentityCostAccounting, &'static str> {
    if set.epoch() != epoch {
        return Err("verified identity set epoch does not match accounting epoch");
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = IdentityCostAccounting {
        epoch,
        eligible_operators: 0,
        ineligible_operators: 0,
        total_weight: 0,
        total_bond_units_eligible: 0,
        total_epoch_cost_units: 0,
        total_slashable_units: 0,
        min_eligible_bond_units: None,
        max_operator_weight_share_permille: 0,
        label: ACCOUNTING_LABEL,
    };
    let mut max_weight: u64 = 0;
    for entry in set.identities() {
        if entry.operator_id == 0 || !seen.insert(entry.operator_id) {
            return Err("verified identity set has a zero or duplicate operator id");
        }
        if (entry.weight > 0) != entry.reasons.is_empty() {
            return Err("verified identity set has an inconsistent weight/reasons entry");
        }
        if entry.eligible() {
            if entry.bond_units == 0 {
                return Err("eligible identity has zero bond");
            }
            out.eligible_operators += 1;
            out.total_weight = out
                .total_weight
                .checked_add(entry.weight)
                .ok_or("total eligible weight overflows u64")?;
            out.total_bond_units_eligible += entry.bond_units as u128;
            out.total_epoch_cost_units += entry.epoch_cost_units;
            out.total_slashable_units += entry.slashable_units as u128;
            out.min_eligible_bond_units = Some(
                out.min_eligible_bond_units
                    .map_or(entry.bond_units, |m| m.min(entry.bond_units)),
            );
            max_weight = max_weight.max(entry.weight);
        } else {
            out.ineligible_operators += 1;
        }
    }
    if out.total_weight > 0 {
        out.max_operator_weight_share_permille =
            ((max_weight as u128) * 1_000 / (out.total_weight as u128)) as u64;
    }
    Ok(out)
}

/// Distinct-coverage totals from credited `(operator_id,
/// chunk_id)` pairs. Overlap and duplicates never inflate
/// distinct coverage; unknown/ineligible/zero operators are
/// rejected pairs earning zero coverage, counted explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageAccounting {
    pub epoch: u64,
    pub num_chunks: u64,
    pub replication_target: u64,
    pub eligible_operators: u64,
    /// Eligible operators with at least one credited pair.
    pub contributing_operators: u64,
    /// Deduplicated eligible pairs (identity-slots, not actors).
    pub credited_slots: u64,
    /// Eligible pairs already seen; counted, never double-credited.
    pub duplicate_pairs: u64,
    /// Pairs from zero/unknown/ineligible operators; zero coverage.
    pub rejected_pairs: u64,
    pub distinct_chunks_covered: u64,
    pub uncovered_chunks: u64,
    /// `floor(distinct * 1000 / num_chunks)`.
    pub distinct_coverage_permille: u64,
    /// Chunks covered by at least `replication_target` distinct
    /// eligible identities.
    pub chunks_at_replication_target: u64,
    /// `floor(chunks_at_target * 1000 / num_chunks)`.
    pub coverage_at_target_permille: u64,
    /// Replication of the least-covered chunk (0 if any uncovered).
    pub min_replication: u64,
    pub max_replication: u64,
    /// Mean replication x1000, floored (1000 = 1.0x average).
    pub mean_replication_permille: u64,
    /// Largest single operator's credited slots and their share of
    /// all credited slots, permille floored: concentration is
    /// reported, so a split filling every slot is visible as
    /// identity concentration even though actor identity is not.
    pub top_operator_slots: u64,
    pub top_operator_slot_share_permille: u64,
    pub label: &'static str,
}

/// Coverage accounting for `credited_pairs` against `num_chunks`.
/// Errors on epoch mismatch, an inconsistent set (see
/// [`identity_cost_accounting`]), `num_chunks` outside
/// `1..=MAX_ACCOUNTING_CHUNKS`, `replication_target == 0`, more
/// than [`MAX_ACCOUNTING_PAIRS`] pairs, or a `chunk_id` outside
/// the denominator (a denominator mismatch is an error, not a
/// silently dropped pair). Replication is identity replication:
/// see [`ACCOUNTING_LABEL`].
pub fn coverage_accounting(
    set: &identity::VerifiedIdentitySet,
    epoch: u64,
    num_chunks: u64,
    replication_target: u64,
    credited_pairs: &[(u64, u64)],
) -> std::result::Result<CoverageAccounting, &'static str> {
    let cost = identity_cost_accounting(set, epoch)?;
    if num_chunks == 0 || num_chunks > MAX_ACCOUNTING_CHUNKS {
        return Err("num_chunks outside 1..=MAX_ACCOUNTING_CHUNKS");
    }
    if replication_target == 0 {
        return Err("replication_target must be non-zero");
    }
    if credited_pairs.len() > MAX_ACCOUNTING_PAIRS {
        return Err("credited pairs exceed MAX_ACCOUNTING_PAIRS");
    }
    let eligible: std::collections::BTreeSet<u64> = set
        .identities()
        .iter()
        .filter(|e| e.eligible())
        .map(|e| e.operator_id)
        .collect();
    let mut seen_pairs = std::collections::BTreeSet::new();
    let mut per_chunk: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut per_operator: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut duplicate_pairs: u64 = 0;
    let mut rejected_pairs: u64 = 0;
    for &(operator_id, chunk_id) in credited_pairs {
        if chunk_id >= num_chunks {
            return Err("credited pair chunk_id outside num_chunks denominator");
        }
        if !eligible.contains(&operator_id) {
            rejected_pairs += 1;
            continue;
        }
        if !seen_pairs.insert((operator_id, chunk_id)) {
            duplicate_pairs += 1;
            continue;
        }
        *per_chunk.entry(chunk_id).or_insert(0) += 1;
        *per_operator.entry(operator_id).or_insert(0) += 1;
    }
    let credited_slots = seen_pairs.len() as u64;
    let distinct = per_chunk.len() as u64;
    let at_target = per_chunk
        .values()
        .filter(|&&count| count >= replication_target)
        .count() as u64;
    let top_operator_slots = per_operator.values().copied().max().unwrap_or(0);
    Ok(CoverageAccounting {
        epoch,
        num_chunks,
        replication_target,
        eligible_operators: cost.eligible_operators,
        contributing_operators: per_operator.len() as u64,
        credited_slots,
        duplicate_pairs,
        rejected_pairs,
        distinct_chunks_covered: distinct,
        uncovered_chunks: num_chunks - distinct,
        distinct_coverage_permille: ((distinct as u128) * 1_000 / (num_chunks as u128)) as u64,
        chunks_at_replication_target: at_target,
        coverage_at_target_permille: ((at_target as u128) * 1_000 / (num_chunks as u128)) as u64,
        min_replication: if distinct < num_chunks {
            0
        } else {
            per_chunk.values().copied().min().unwrap_or(0)
        },
        max_replication: per_chunk.values().copied().max().unwrap_or(0),
        mean_replication_permille: ((credited_slots as u128) * 1_000 / (num_chunks as u128)) as u64,
        top_operator_slots,
        top_operator_slot_share_permille: if credited_slots == 0 {
            0
        } else {
            ((top_operator_slots as u128) * 1_000 / (credited_slots as u128)) as u64
        },
        label: ACCOUNTING_LABEL,
    })
}

/// One operator's proportional-credit row. Unknown/ineligible
/// operators appear with weight/quota/cap/credit exactly zero, so
/// rejected work is visible instead of silently absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProportionalCreditRow {
    pub operator_id: u64,
    pub weight: u64,
    /// `floor(weight * 1000 / total_weight)`, 0 if no weight.
    pub weight_share_permille: u64,
    /// Distinct credited chunks before the quota cap.
    pub unique_credited_chunks: u64,
    /// Weight-derived credited-slot quota for `total_slots`.
    pub slot_quota: u64,
    /// `min(unique_credited_chunks, slot_quota)`: the count that
    /// actually enters the proportional split.
    pub quota_capped_chunks: u64,
    /// Proportional share before the weight cap.
    pub uncapped_units: u64,
    /// Hard cap `floor(pool * weight / total_weight)`.
    pub cap_units: u64,
    /// `min(uncapped, cap)`. Accounting only; no payout promise.
    pub credit_units: u64,
}

/// Epoch proportional-credit totals. `undistributed_units` is
/// explicit: pool left over by caps/floors is never reallocated
/// past a cap and never promised to anyone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProportionalCreditAccounting {
    pub epoch: u64,
    pub pool_units: u64,
    pub total_slots: u64,
    pub total_weight: u64,
    pub eligible_operators: u64,
    /// Rows sorted by operator id, one per operator in the pairs.
    pub rows: Vec<ProportionalCreditRow>,
    pub allocated_units: u64,
    pub undistributed_units: u64,
    pub label: &'static str,
}

/// Proportional credit accounting from credited pairs: dedupe,
/// quota-cap each operator's count at its weight-derived quota,
/// split the pool proportionally to capped work, cap each share
/// at its weight share of the pool (subadditive under splitting),
/// then audit every invariant before returning. Errors on epoch
/// mismatch (a stale set is an error here, not an empty
/// allocation that reads as "nobody earned"), an inconsistent
/// set, too many pairs, or any invariant violation: summed
/// credit or summed caps above the pool, a row above its cap or
/// quota, duplicate rows, or credit to a zero-weight operator.
pub fn proportional_credit_accounting(
    set: &identity::VerifiedIdentitySet,
    epoch: u64,
    pool_units: u64,
    total_slots: u64,
    credited_pairs: &[(u64, u64)],
) -> std::result::Result<ProportionalCreditAccounting, &'static str> {
    let cost = identity_cost_accounting(set, epoch)?;
    if credited_pairs.len() > MAX_ACCOUNTING_PAIRS {
        return Err("credited pairs exceed MAX_ACCOUNTING_PAIRS");
    }
    // Raw unique counts (pre-quota) for transparency; the bound
    // allocator re-derives its own deduped, quota-capped counts.
    let unique_pairs: std::collections::BTreeSet<(u64, u64)> =
        credited_pairs.iter().copied().collect();
    let mut unique_by_operator: std::collections::BTreeMap<u64, u64> =
        std::collections::BTreeMap::new();
    for &(operator_id, _) in &unique_pairs {
        *unique_by_operator.entry(operator_id).or_insert(0) += 1;
    }
    // Audit quotas fail-closed instead of `collect()`
    // silently keeping the last duplicate: one quota per eligible
    // operator, none above the slot budget, summed quotas within
    // it (floored weight shares are subadditive).
    let quota_list = set
        .operator_quotas_epoch(epoch, total_slots)
        .ok_or("verified identity set epoch does not match accounting epoch")?;
    if quota_list.len() as u64 != cost.eligible_operators {
        return Err("operator quota count does not match eligible operators");
    }
    let mut quotas: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut quota_sum: u128 = 0;
    for (operator_id, quota) in quota_list {
        if operator_id == 0 || quota > total_slots || quotas.insert(operator_id, quota).is_some() {
            return Err("operator quotas are duplicated or exceed total_slots");
        }
        quota_sum += quota as u128;
    }
    if quota_sum > total_slots as u128 {
        return Err("summed operator quotas exceed total_slots");
    }
    let allocations = identity::allocate_bound_credit_for_pairs_at_epoch(
        epoch,
        pool_units,
        total_slots,
        set,
        credited_pairs,
    );
    let mut rows = Vec::with_capacity(allocations.len());
    let mut allocated: u128 = 0;
    let mut caps_sum: u128 = 0;
    let mut seen_rows = std::collections::BTreeSet::new();
    for alloc in allocations {
        if !seen_rows.insert(alloc.operator_id) {
            return Err("credit allocation has a duplicate operator row");
        }
        let weight = set.weight_of(alloc.operator_id);
        let slot_quota = quotas.get(&alloc.operator_id).copied().unwrap_or(0);
        // Recompute the cap from weight; an allocator row
        // carrying any other cap (even one under the pool) would
        // let one identity exceed its bond share.
        let expected_cap = identity::credit_cap_units(pool_units, weight, cost.total_weight);
        if alloc.credit_units > alloc.cap_units
            || alloc.cap_units != expected_cap
            || alloc.verified_unique_chunks > slot_quota
            || (alloc.credit_units > 0 && weight == 0)
        {
            return Err("credit allocation violates cap/quota/weight invariant");
        }
        allocated += alloc.credit_units as u128;
        caps_sum += alloc.cap_units as u128;
        rows.push(ProportionalCreditRow {
            operator_id: alloc.operator_id,
            weight,
            weight_share_permille: if cost.total_weight == 0 {
                0
            } else {
                ((weight as u128) * 1_000 / (cost.total_weight as u128)) as u64
            },
            unique_credited_chunks: unique_by_operator
                .get(&alloc.operator_id)
                .copied()
                .unwrap_or(0),
            slot_quota,
            quota_capped_chunks: alloc.verified_unique_chunks,
            uncapped_units: alloc.uncapped_units,
            cap_units: alloc.cap_units,
            credit_units: alloc.credit_units,
        });
    }
    // The bound allocator drops operator 0 pairs entirely; surface
    // them as an explicit zero row so rejected work is visible.
    if let Some(&unique) = unique_by_operator.get(&0)
        && !seen_rows.contains(&0)
    {
        rows.push(ProportionalCreditRow {
            operator_id: 0,
            weight: 0,
            weight_share_permille: 0,
            unique_credited_chunks: unique,
            slot_quota: 0,
            quota_capped_chunks: 0,
            uncapped_units: 0,
            cap_units: 0,
            credit_units: 0,
        });
        rows.sort_by_key(|row| row.operator_id);
    }
    if allocated > pool_units as u128 || caps_sum > pool_units as u128 {
        return Err("summed credit or caps exceed the pool");
    }
    let allocated_units = allocated as u64;
    Ok(ProportionalCreditAccounting {
        epoch,
        pool_units,
        total_slots,
        total_weight: cost.total_weight,
        eligible_operators: cost.eligible_operators,
        rows,
        allocated_units,
        undistributed_units: pool_units - allocated_units,
        label: ACCOUNTING_LABEL,
    })
}

/// Sybil-split audit: one identity vs the same bond budget split
/// evenly over `identities`, against fixed other weight. Deltas
/// are `split - single`; weight/cap/quota deltas must never be
/// positive and burned-work delta never negative, or this errors
/// instead of reporting a split that beats the single identity.
/// Epoch-cost delta is reported signed without an invariant:
/// capital-cost floors can offset part of the multiplied work
/// burn, and that is stated, not hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitAccountingAudit {
    pub single: identity::SplitScenario,
    pub split: identity::SplitScenario,
    pub weight_delta: i128,
    pub credit_cap_delta: i128,
    pub slot_quota_delta: i128,
    pub work_burned_delta: i128,
    pub epoch_cost_delta: i128,
    pub label: &'static str,
}

/// Run [`identity::split_scenario`] for 1 vs `identities` and
/// audit the anti-Sybil inequalities. Identity-cost parameters
/// are validated by the scenario itself (zero minimum bond or
/// zero per-identity work burn refuse the whole audit).
pub fn audit_split_accounting(
    params: &identity::IdentityCostParams,
    bond_budget: u64,
    identities: u64,
    other_weight: u64,
    pool_units: u64,
    total_slots: u64,
) -> std::result::Result<SplitAccountingAudit, identity::IdentityError> {
    let single = identity::split_scenario(
        params,
        bond_budget,
        1,
        other_weight,
        pool_units,
        total_slots,
    )?;
    let split = identity::split_scenario(
        params,
        bond_budget,
        identities,
        other_weight,
        pool_units,
        total_slots,
    )?;
    let audit = SplitAccountingAudit {
        single,
        split,
        weight_delta: split.total_weight as i128 - single.total_weight as i128,
        credit_cap_delta: split.total_credit_cap_units as i128
            - single.total_credit_cap_units as i128,
        slot_quota_delta: split.total_slot_quota as i128 - single.total_slot_quota as i128,
        work_burned_delta: split.total_work_burned_per_epoch as i128
            - single.total_work_burned_per_epoch as i128,
        epoch_cost_delta: split.total_epoch_cost_units as i128
            - single.total_epoch_cost_units as i128,
        label: ACCOUNTING_LABEL,
    };
    if audit.weight_delta > 0
        || audit.credit_cap_delta > 0
        || audit.slot_quota_delta > 0
        || audit.work_burned_delta < 0
        || split.total_bond_locked > bond_budget
    {
        return Err(identity::IdentityError::InvalidConfig(
            "split scenario violates anti-Sybil accounting invariant",
        ));
    }
    Ok(audit)
}

/// Seconds in one day, for per-day growth figures.
pub const SECONDS_PER_DAY: u64 = 86_400;
/// Coverage is expressed in permille: 1000 = the full stream.
pub const FULL_COVERAGE_PERMILLE: u64 = 1_000;
/// TPS profiles this profile is evaluated at.
pub const TPS_PROFILES: [u64; 4] = [1_000, 10_000, 50_000, 100_000];

/// Measured rates (local synthetic; see module docs). Duplicated as
/// constants because this file is standalone; source of truth is
/// `operator_cost::MEASURED_LOCAL_SYNTHETIC`.
pub const MEASURED_SIGNED_COMMITTED_TPS: u64 = 12_923;
/// vCPUs the signed bench ran on.
pub const MEASURED_SIGNED_VCPUS: u64 = 4;
/// Pipeline authorize stage total across 4 workers.
pub const MEASURED_AUTHORIZE_PER_SEC: u64 = 18_076;
/// Isolated strict Ed25519 verify rate per core.
pub const MEASURED_STRICT_VERIFY_PER_SEC_PER_CORE: u64 = 12_816;

/// Whether a number was measured, modelled, or is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// Directly measured (only the rate constants above).
    Measured,
    /// Arithmetic on measured rates + stated assumptions.
    Model,
    /// No measurement exists; reported as `None`, not zero.
    Unknown,
}

/// The five operator roles. Only `FullValidator` is a validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    FullValidator,
    ReplayVerifier,
    StateDiffRelay,
    ArchiveIndexContributor,
    LightClientWatcher,
}

/// What a role is and is not allowed to claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleProfile {
    pub role: Role,
    /// Needs stake under canonical protocol rules for its function.
    pub requires_stake_for_consensus: bool,
    /// Casts a consensus vote (validator only, via protocol rules).
    pub casts_consensus_vote: bool,
    /// Re-executes transactions (full or covered fraction).
    pub reexecutes: bool,
    /// May claim execution correctness for what it re-executed and
    /// root-checked. Relay/archive/light may never claim this.
    pub may_claim_execution_correctness: bool,
    /// Distributes batches/diffs or serves stored history.
    pub distributes_data: bool,
    /// Stores history beyond a transient buffer/window.
    pub stores_history: bool,
    /// True only for the full validator. Small roles are not equal
    /// validators and must not be marketed as such.
    pub is_equal_validator: bool,
    /// One-line honest description.
    pub description: &'static str,
}

/// The honest profile of a role.
pub fn role_profile(role: Role) -> RoleProfile {
    match role {
        Role::FullValidator => RoleProfile {
            role,
            requires_stake_for_consensus: true,
            casts_consensus_vote: true,
            reexecutes: true,
            may_claim_execution_correctness: true,
            distributes_data: true,
            stores_history: false,
            is_equal_validator: true,
            description: "staked consensus participant under canonical rules; full stream, no partial coverage",
        },
        Role::ReplayVerifier => RoleProfile {
            role,
            requires_stake_for_consensus: false,
            casts_consensus_vote: false,
            reexecutes: true,
            may_claim_execution_correctness: true,
            distributes_data: false,
            stores_history: false,
            is_equal_validator: false,
            description: "re-executes covered fraction and checks roots; evidence only, no consensus vote",
        },
        Role::StateDiffRelay => RoleProfile {
            role,
            requires_stake_for_consensus: false,
            casts_consensus_vote: false,
            reexecutes: false,
            may_claim_execution_correctness: false,
            distributes_data: true,
            stores_history: false,
            is_equal_validator: false,
            description: "distributes batches/diffs, helps data availability; no execution claim",
        },
        Role::ArchiveIndexContributor => RoleProfile {
            role,
            requires_stake_for_consensus: false,
            casts_consensus_vote: false,
            reexecutes: false,
            may_claim_execution_correctness: false,
            distributes_data: true,
            stores_history: true,
            is_equal_validator: false,
            description: "stores/serves a history shard or index; serving bytes is not verifying them",
        },
        Role::LightClientWatcher => RoleProfile {
            role,
            requires_stake_for_consensus: false,
            casts_consensus_vote: false,
            reexecutes: false,
            may_claim_execution_correctness: false,
            distributes_data: false,
            stores_history: false,
            is_equal_validator: false,
            description: "follows roots/finality evidence for watched accounts; does not re-execute",
        },
    }
}

/// Why a budget computation refused to produce a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmallOperatorError {
    ZeroTarget,
    ZeroRate,
    ZeroCores,
    /// Coverage must be in `1..=1000` permille.
    InvalidCoveragePermille(u64),
    /// A full validator cannot cover a fraction of the stream in
    /// this model; partial duty would be a different (unproven)
    /// protocol, not a small validator.
    PartialValidatorCoverage(u64),
    InvalidReplication(u64),
    Overflow(&'static str),
}

impl fmt::Display for SmallOperatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTarget => write!(f, "target TPS must be non-zero"),
            Self::ZeroRate => write!(f, "rate must be non-zero"),
            Self::ZeroCores => write!(f, "core count must be non-zero"),
            Self::InvalidCoveragePermille(v) => {
                write!(f, "coverage {v} permille is outside 1..=1000")
            }
            Self::PartialValidatorCoverage(v) => write!(
                f,
                "full validator coverage must be 1000 permille, got {v}; partial coverage is a replay/relay/archive role, not a validator"
            ),
            Self::InvalidReplication(v) => write!(f, "replication factor {v} must be non-zero"),
            Self::Overflow(field) => write!(f, "checked arithmetic overflow in {field}"),
        }
    }
}

impl std::error::Error for SmallOperatorError {}

type Result<T> = std::result::Result<T, SmallOperatorError>;

fn narrow(v: u128, field: &'static str) -> Result<u64> {
    u64::try_from(v).map_err(|_| SmallOperatorError::Overflow(field))
}

/// `ceil(a * b * c / d)` in exact integer arithmetic (u128
/// intermediate, checked narrowing). All model scaling goes through
/// here so coverage fractions never silently truncate to zero.
fn ceil_mul_div(a: u64, b: u64, c: u64, d: u64, field: &'static str) -> Result<u64> {
    debug_assert!(d != 0);
    let numerator = (a as u128)
        .checked_mul(b as u128)
        .and_then(|v| v.checked_mul(c as u128))
        .ok_or(SmallOperatorError::Overflow(field))?;
    narrow(numerator.div_ceil(d as u128), field)
}

fn mul(a: u64, b: u64, field: &'static str) -> Result<u64> {
    a.checked_mul(b).ok_or(SmallOperatorError::Overflow(field))
}

/// A core requirement: exact fractional need plus whole cores to
/// provision. Model output.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoreEstimate {
    pub exact_cores: f64,
    pub provisioned_cores: u64,
}

/// Explicit inputs for one role budget. Every field is a target or a
/// stated assumption; none is a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetInputs {
    pub target_tps: u64,
    pub signatures_per_tx: u64,
    /// Wire bytes per transaction (214 = 150 B base + 64 B Ed25519
    /// signature in the existing wire model).
    pub wire_bytes_per_tx: u64,
    /// State-diff bytes per transaction. **Assumption**: diff size
    /// per transaction has not been measured on realistic workload.
    pub diff_bytes_per_tx: u64,
    /// Bytes retained per transaction under the stated retention
    /// policy. **Assumption**, not measured state growth.
    pub retained_bytes_per_tx: u64,
    /// Fraction of the stream this operator covers, permille.
    /// Validator: must be 1000. Replay: sampled/sharded fraction.
    /// Relay/archive: shard fraction. Light: watched fraction.
    pub coverage_permille: u64,
    /// Egress copies per ingress byte for relay/archive serving
    /// (fanout). Caller-stated topology, not measured.
    pub egress_copies: u64,
    /// Days of data retained (archive shard, relay window, or
    /// validator/replay retained data before pruning).
    pub retention_days: u64,
    /// State-size assumptions for validator/replay RAM (illustrative
    /// values from `operator_cost.rs`; actual state unmeasured).
    pub state_accounts: u64,
    pub bytes_per_account: u64,
    pub index_bytes_per_account: u64,
    pub state_overhead_permille: u64,
    /// Transient buffer assumptions for relay/light RAM.
    pub buffer_txs: u64,
    pub bytes_per_buffer_tx: u64,
    /// Light-client evidence stream at full coverage, bytes/sec.
    /// **Assumption**: header/root/vote-evidence size per second
    /// depends on slot rate and format; not measured here.
    pub light_bytes_per_sec_at_full_coverage: u64,
}

impl BudgetInputs {
    /// Illustrative assumptions only, for the doc tables. Diff bytes
    /// (128 B/tx), retained bytes (214 B/tx), state (100M accounts),
    /// fanout (4), retention (30 days), and light stream (10 kB/s)
    /// are assumptions to replace with measurements, not findings.
    pub fn illustrative(target_tps: u64) -> Self {
        Self {
            target_tps,
            signatures_per_tx: 1,
            wire_bytes_per_tx: 214,
            diff_bytes_per_tx: 128,
            retained_bytes_per_tx: 214,
            coverage_permille: FULL_COVERAGE_PERMILLE,
            egress_copies: 4,
            retention_days: 30,
            state_accounts: 100_000_000,
            bytes_per_account: 200,
            index_bytes_per_account: 64,
            state_overhead_permille: 500,
            buffer_txs: 100_000,
            bytes_per_buffer_tx: 2_048,
            light_bytes_per_sec_at_full_coverage: 10_000,
        }
    }

    pub fn with_coverage(mut self, coverage_permille: u64) -> Self {
        self.coverage_permille = coverage_permille;
        self
    }
}

/// Resource budget for one role at one TPS profile. `None` means
/// unknown/unmeasured, never zero.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RoleBudget {
    pub profile: RoleProfile,
    pub target_tps: u64,
    pub coverage_permille: u64,
    /// Signed-pipeline vCPU-equivalents for the covered fraction
    /// (validator/replay only; includes authorize+execute+commit in
    /// the measured bench shape). Model.
    pub cpu_pipeline_cores: Option<CoreEstimate>,
    /// Verify-only cores for the covered fraction: a lower bound
    /// component, **not** additive with the pipeline estimate.
    pub cpu_verify_only_cores: Option<CoreEstimate>,
    pub cpu_evidence: Evidence,
    /// RAM under stated assumptions. Archive index RAM is unknown
    /// (`None`); validator/replay RAM is the full-state model even
    /// at partial replay coverage, because account-sharded state
    /// for sampled replay is unproven.
    pub ram_bytes: Option<u64>,
    pub ram_evidence: Evidence,
    pub bandwidth_ingress_bytes_per_sec: u64,
    /// `None` for validator (propagation/vote egress unmodelled).
    pub bandwidth_egress_bytes_per_sec: Option<u64>,
    /// Bytes/day written before pruning/compaction under the stated
    /// retention policy. Model.
    pub disk_growth_bytes_per_day: u64,
    /// `disk_growth_bytes_per_day * retention_days`. Model.
    pub disk_total_for_retention_bytes: u64,
}

impl RoleBudget {
    pub fn ingress_mbit_per_sec(&self) -> f64 {
        self.bandwidth_ingress_bytes_per_sec as f64 * 8.0 / 1_000_000.0
    }
    pub fn egress_mbit_per_sec(&self) -> Option<f64> {
        self.bandwidth_egress_bytes_per_sec
            .map(|b| b as f64 * 8.0 / 1_000_000.0)
    }
    pub fn disk_tb_per_day(&self) -> f64 {
        self.disk_growth_bytes_per_day as f64 / 1_000_000_000_000.0
    }
}

fn validate(role: Role, inputs: &BudgetInputs) -> Result<()> {
    // Implausible/zero model inputs are errors, not free roles.
    if inputs.wire_bytes_per_tx == 0
        || inputs.signatures_per_tx == 0
        || inputs.egress_copies == 0
        || inputs.retention_days == 0
        || inputs.diff_bytes_per_tx == 0
        || inputs.retained_bytes_per_tx == 0
        || inputs.state_accounts == 0
        || inputs.bytes_per_account == 0
        || inputs.index_bytes_per_account == 0
        || inputs.buffer_txs == 0
        || inputs.bytes_per_buffer_tx == 0
        || inputs.light_bytes_per_sec_at_full_coverage == 0
        || inputs.target_tps > 10_000_000
        || inputs.signatures_per_tx > 64
        || inputs.egress_copies > 1_000
        // Cap the remaining assumption fields too. Generous
        // plausibility bounds (16 MiB/tx, 100 years retention,
        // 100x state overhead): beyond them the model output is
        // arithmetic noise, not a budget, so refuse it the same
        // way the TPS/signature/fanout caps already do.
        || inputs.wire_bytes_per_tx > 16_777_216
        || inputs.diff_bytes_per_tx > 16_777_216
        || inputs.retained_bytes_per_tx > 16_777_216
        || inputs.bytes_per_buffer_tx > 16_777_216
        || inputs.buffer_txs > 100_000_000
        || inputs.retention_days > 36_500
        || inputs.state_accounts > 100_000_000_000
        || inputs.bytes_per_account > 1_048_576
        || inputs.index_bytes_per_account > 1_048_576
        || inputs.state_overhead_permille > 100_000
        || inputs.light_bytes_per_sec_at_full_coverage > 1_000_000_000
    {
        return Err(SmallOperatorError::ZeroTarget);
    }
    if inputs.target_tps == 0 {
        return Err(SmallOperatorError::ZeroTarget);
    }
    if !(1..=FULL_COVERAGE_PERMILLE).contains(&inputs.coverage_permille) {
        return Err(SmallOperatorError::InvalidCoveragePermille(
            inputs.coverage_permille,
        ));
    }
    if role == Role::FullValidator && inputs.coverage_permille != FULL_COVERAGE_PERMILLE {
        return Err(SmallOperatorError::PartialValidatorCoverage(
            inputs.coverage_permille,
        ));
    }
    Ok(())
}

/// Covered transactions per second, exact rational kept as
/// `target_tps * coverage_permille / 1000` at each use site.
fn stream_bytes_per_sec(
    target_tps: u64,
    coverage_permille: u64,
    bytes_per_tx: u64,
    field: &'static str,
) -> Result<u64> {
    ceil_mul_div(target_tps, coverage_permille, bytes_per_tx, 1_000, field)
}

fn pipeline_cores(inputs: &BudgetInputs) -> Result<CoreEstimate> {
    // ceil(tps * coverage * vcpus / (1000 * signed_tps))
    let provisioned = ceil_mul_div(
        mul(
            inputs.target_tps,
            inputs.coverage_permille,
            "pipeline demand",
        )?,
        MEASURED_SIGNED_VCPUS,
        1,
        mul(1_000, MEASURED_SIGNED_COMMITTED_TPS, "pipeline rate")?,
        "pipeline cores",
    )?;
    Ok(CoreEstimate {
        exact_cores: inputs.target_tps as f64 * inputs.coverage_permille as f64 / 1_000.0
            * MEASURED_SIGNED_VCPUS as f64
            / MEASURED_SIGNED_COMMITTED_TPS as f64,
        provisioned_cores: provisioned,
    })
}

fn verify_only_cores(inputs: &BudgetInputs) -> Result<CoreEstimate> {
    let demand = mul(
        mul(inputs.target_tps, inputs.coverage_permille, "verify demand")?,
        inputs.signatures_per_tx,
        "verify demand",
    )?;
    let provisioned = ceil_mul_div(
        demand,
        1,
        1,
        mul(
            1_000,
            MEASURED_STRICT_VERIFY_PER_SEC_PER_CORE,
            "verify rate",
        )?,
        "verify cores",
    )?;
    Ok(CoreEstimate {
        exact_cores: inputs.target_tps as f64 * inputs.coverage_permille as f64 / 1_000.0
            * inputs.signatures_per_tx as f64
            / MEASURED_STRICT_VERIFY_PER_SEC_PER_CORE as f64,
        provisioned_cores: provisioned,
    })
}

fn state_ram_bytes(inputs: &BudgetInputs) -> Result<u64> {
    let per_account = inputs
        .bytes_per_account
        .checked_add(inputs.index_bytes_per_account)
        .ok_or(SmallOperatorError::Overflow("bytes per account"))?;
    let state = mul(inputs.state_accounts, per_account, "account state bytes")?;
    let factor = 1_000u128 + inputs.state_overhead_permille as u128;
    let scaled = (state as u128)
        .checked_mul(factor)
        .ok_or(SmallOperatorError::Overflow("state ram"))?;
    narrow(scaled.div_ceil(1_000), "state ram")
}

/// Budget for `role` under explicit `inputs`. Model output; see
/// module docs for what is measured, assumed, and unknown.
pub fn budget(role: Role, inputs: &BudgetInputs) -> Result<RoleBudget> {
    validate(role, inputs)?;
    let cov = inputs.coverage_permille;
    let tps = inputs.target_tps;

    let (cpu_pipeline, cpu_verify, cpu_evidence) = match role {
        Role::FullValidator | Role::ReplayVerifier => (
            Some(pipeline_cores(inputs)?),
            Some(verify_only_cores(inputs)?),
            Evidence::Model,
        ),
        // No measured relay/archive/light CPU rate exists. Unknown,
        // not zero: hashing, indexing, and serving all cost CPU.
        _ => (None, None, Evidence::Unknown),
    };

    let (ram_bytes, ram_evidence) = match role {
        Role::FullValidator | Role::ReplayVerifier => {
            (Some(state_ram_bytes(inputs)?), Evidence::Model)
        }
        Role::StateDiffRelay | Role::LightClientWatcher => (
            Some(mul(
                inputs.buffer_txs,
                inputs.bytes_per_buffer_tx,
                "buffer ram",
            )?),
            Evidence::Model,
        ),
        // Index RAM per stored transaction/account is unmeasured.
        Role::ArchiveIndexContributor => (None, Evidence::Unknown),
    };

    let (ingress, egress): (u64, Option<u64>) = match role {
        // One copy received: ingress floor. Propagation, votes, RPC
        // egress are extra and unmodelled here.
        Role::FullValidator => (
            stream_bytes_per_sec(tps, cov, inputs.wire_bytes_per_tx, "validator ingress")?,
            None,
        ),
        // Replay needs the transactions themselves (a diff alone
        // cannot be re-executed), plus state inputs not modelled.
        Role::ReplayVerifier => (
            stream_bytes_per_sec(tps, cov, inputs.wire_bytes_per_tx, "replay ingress")?,
            None, // egress unmodelled, not zero
        ),
        Role::StateDiffRelay => {
            let ingress =
                stream_bytes_per_sec(tps, cov, inputs.diff_bytes_per_tx, "relay ingress")?;
            (
                ingress,
                Some(mul(ingress, inputs.egress_copies, "relay egress")?),
            )
        }
        Role::ArchiveIndexContributor => {
            let ingress =
                stream_bytes_per_sec(tps, cov, inputs.retained_bytes_per_tx, "archive ingress")?;
            (
                ingress,
                Some(mul(ingress, inputs.egress_copies, "archive egress")?),
            )
        }
        Role::LightClientWatcher => (
            ceil_mul_div(
                inputs.light_bytes_per_sec_at_full_coverage,
                cov,
                1,
                1_000,
                "light ingress",
            )?,
            None,
        ),
    };

    let disk_bytes_per_sec = match role {
        Role::FullValidator | Role::ReplayVerifier | Role::ArchiveIndexContributor => {
            stream_bytes_per_sec(tps, cov, inputs.retained_bytes_per_tx, "disk growth")?
        }
        // Relay cache window: diffs held for `retention_days`, then
        // pruned. Growth rate is the diff stream; total is capped
        // by the retention window in the total below.
        Role::StateDiffRelay => {
            stream_bytes_per_sec(tps, cov, inputs.diff_bytes_per_tx, "relay cache growth")?
        }
        Role::LightClientWatcher => ingress,
    };
    let disk_growth_bytes_per_day = mul(disk_bytes_per_sec, SECONDS_PER_DAY, "disk per day")?;
    let disk_total = mul(
        disk_growth_bytes_per_day,
        inputs.retention_days,
        "disk retention total",
    )?;

    Ok(RoleBudget {
        profile: role_profile(role),
        target_tps: tps,
        coverage_permille: cov,
        cpu_pipeline_cores: cpu_pipeline,
        cpu_verify_only_cores: cpu_verify,
        cpu_evidence,
        ram_bytes,
        ram_evidence,
        bandwidth_ingress_bytes_per_sec: ingress,
        bandwidth_egress_bytes_per_sec: egress,
        disk_growth_bytes_per_day,
        disk_total_for_retention_bytes: disk_total,
    })
}

/// Maximum full-coverage TPS a replay/validator pipeline sustains on
/// `cores` in the signed-pipeline model: `cores * 12_923 / 4`,
/// floored. Model; consensus/network/state costs are extra for a
/// validator, so this is an upper bound, not a validator promise.
pub fn max_full_pipeline_tps(cores: u64) -> Result<u64> {
    if cores == 0 {
        return Err(SmallOperatorError::ZeroCores);
    }
    narrow(
        (cores as u128) * (MEASURED_SIGNED_COMMITTED_TPS as u128) / (MEASURED_SIGNED_VCPUS as u128),
        "max pipeline tps",
    )
}

/// Maximum replay coverage (permille of `target_tps`) whose pipeline
/// CPU fits `cores`, capped at full coverage. Model. Example: 2
/// cores at 100,000 TPS -> 64 permille (6.4%) before RAM/bandwidth.
pub fn max_replay_coverage_permille(cores: u64, target_tps: u64) -> Result<u64> {
    if cores == 0 {
        return Err(SmallOperatorError::ZeroCores);
    }
    if target_tps == 0 {
        return Err(SmallOperatorError::ZeroTarget);
    }
    let permille = (cores as u128) * (MEASURED_SIGNED_COMMITTED_TPS as u128) * 1_000
        / ((MEASURED_SIGNED_VCPUS as u128) * (target_tps as u128));
    Ok(narrow(permille, "max replay coverage")?.min(FULL_COVERAGE_PERMILLE))
}

/// Operators needed so every part of the stream is covered
/// `replication` times, if each covers `coverage_permille` and
/// assignments partition perfectly without overlap waste:
/// `ceil(1000 * replication / coverage)`. Model of counting only —
/// assignment, Sybil resistance, availability, and honesty of the
/// operators are separate, unproven problems. This counts
/// operator *identities*, not independent actors/machines or
/// independent execution: a funded split can fill every
/// replication slot and a copied root still verifies (
/// findings 2 and 5), so never quote this as decentralization or
/// independent-checker coverage.
pub fn collective_operators_needed(coverage_permille_each: u64, replication: u64) -> Result<u64> {
    if !(1..=FULL_COVERAGE_PERMILLE).contains(&coverage_permille_each) {
        return Err(SmallOperatorError::InvalidCoveragePermille(
            coverage_permille_each,
        ));
    }
    if replication == 0 {
        return Err(SmallOperatorError::InvalidReplication(replication));
    }
    ceil_mul_div(
        FULL_COVERAGE_PERMILLE,
        replication,
        1,
        coverage_permille_each,
        "collective operators",
    )
}

/// Distinct-stream coverage (permille, capped at 1000) from
/// `operators` each covering `coverage_permille_each` with the
/// stated replication, assuming perfect partitioning. Model.
pub fn aggregate_coverage_permille(
    operators: u64,
    coverage_permille_each: u64,
    replication: u64,
) -> Result<u64> {
    if !(1..=FULL_COVERAGE_PERMILLE).contains(&coverage_permille_each) {
        return Err(SmallOperatorError::InvalidCoveragePermille(
            coverage_permille_each,
        ));
    }
    if replication == 0 {
        return Err(SmallOperatorError::InvalidReplication(replication));
    }
    // Cap before narrowing. A huge operator count is full
    // coverage (1000), not an overflow error: the cap is the
    // semantics of this function, so apply it in u128 first.
    let total = (operators as u128) * (coverage_permille_each as u128) / (replication as u128);
    Ok(total.min(FULL_COVERAGE_PERMILLE as u128) as u64)
}

/// A small-machine tier. Disk and link are stated tier assumptions,
/// not measured properties of any specific machine; the 4-core/8 GB
/// tier matches the current shared-VM class in cores/RAM only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachineTier {
    pub name: &'static str,
    pub cores: u64,
    pub ram_bytes: u64,
    pub disk_bytes: u64,
    pub link_mbit_per_sec: u64,
}

/// 2 cores / 4 GiB, 500 GB disk, 100 Mbit/s link (assumptions).
pub const TIER_2_CORE_4_GB: MachineTier = MachineTier {
    name: "2-core/4GB small machine (500GB disk, 100Mbit/s assumed)",
    cores: 2,
    ram_bytes: 4 * 1_073_741_824,
    disk_bytes: 500_000_000_000,
    link_mbit_per_sec: 100,
};

/// 4 cores / 8 GiB (current VM class in cores/RAM), 1 TB disk,
/// 100 Mbit/s link (disk/link assumed, not VM-measured).
pub const TIER_4_CORE_8_GB: MachineTier = MachineTier {
    name: "4-core/8GB current-VM class (1TB disk, 100Mbit/s assumed)",
    cores: 4,
    ram_bytes: 8 * 1_073_741_824,
    disk_bytes: 1_000_000_000_000,
    link_mbit_per_sec: 100,
};

/// Tier verdict. `WithinKnownButUnproven` is the strongest verdict
/// available when CPU/RAM/egress is unmeasured for the role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierVerdict {
    /// A known budget (CPU/RAM/bandwidth/disk) exceeds the tier.
    ExceedsKnownBudget,
    /// Known budgets fit, but some cost is unmeasured, so "fits"
    /// is not proven.
    WithinKnownButUnproven,
    /// All modelled budgets fit the tier. Still a model verdict,
    /// conditional on every stated assumption.
    WithinModel,
}

/// Assessment of one role budget against one machine tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierAssessment {
    pub tier: MachineTier,
    pub verdict: TierVerdict,
    /// Machine-readable reason codes, e.g. `"cpu_exceeds_tier"`,
    /// `"ram_exceeds_tier_under_stated_state_assumptions"`,
    /// `"cpu_unmeasured"`, `"low_headroom"`.
    pub reasons: Vec<&'static str>,
}

/// Assess `budget` against `tier`. CPU fits iff exact modelled
/// cores <= tier cores; `low_headroom` is flagged above 70% busy
/// because bursts/consensus/networking are not in the model.
pub fn assess_tier(tier: MachineTier, budget: &RoleBudget) -> TierAssessment {
    let mut reasons: Vec<&'static str> = Vec::new();
    let mut exceeds = false;
    let mut unproven = false;

    // NaN/inf/negative CPU or zero tier never "fits".
    // Zero disk is an invalid tier too, and a hand-built
    // budget outside the model's own domain (zero target, coverage
    // outside 1..=1000, partial validator coverage) never "fits"
    // either — `budget()` refuses those inputs, so a RoleBudget
    // carrying them was fabricated, not computed.
    if tier.cores == 0 || tier.ram_bytes == 0 || tier.disk_bytes == 0 || tier.link_mbit_per_sec == 0
    {
        exceeds = true;
        reasons.push("tier_invalid");
    }
    if budget.target_tps == 0
        || !(1..=FULL_COVERAGE_PERMILLE).contains(&budget.coverage_permille)
        || (budget.profile.role == Role::FullValidator
            && budget.coverage_permille != FULL_COVERAGE_PERMILLE)
        || budget.profile != role_profile(budget.profile.role)
    {
        exceeds = true;
        reasons.push("budget_invalid");
    }
    // The verify-only component is checked for validity
    // even though it is not additive with the pipeline estimate;
    // a NaN/inconsistent component means the budget is fabricated.
    if let Some(verify) = budget.cpu_verify_only_cores
        && (!verify.exact_cores.is_finite()
            || verify.exact_cores <= 0.0
            || verify.provisioned_cores == 0
            || (verify.provisioned_cores as f64) + 1e-9 < verify.exact_cores)
    {
        exceeds = true;
        reasons.push("cpu_estimate_invalid");
    }
    match budget.cpu_pipeline_cores {
        Some(cpu) => {
            if !cpu.exact_cores.is_finite()
                || cpu.exact_cores <= 0.0
                || cpu.provisioned_cores == 0
                || (cpu.provisioned_cores as f64) + 1e-9 < cpu.exact_cores
            {
                exceeds = true;
                reasons.push("cpu_estimate_invalid");
            } else if cpu.exact_cores > tier.cores as f64 {
                exceeds = true;
                reasons.push("cpu_exceeds_tier");
            } else if cpu.exact_cores > 0.7 * tier.cores as f64 {
                reasons.push("low_headroom");
            }
        }
        None => {
            unproven = true;
            reasons.push("cpu_unmeasured");
        }
    }
    match budget.ram_bytes {
        Some(ram) => {
            if ram > tier.ram_bytes {
                exceeds = true;
                reasons.push("ram_exceeds_tier_under_stated_state_assumptions");
            }
        }
        None => {
            unproven = true;
            reasons.push("ram_unmeasured");
        }
    }
    let link_bytes_per_sec = tier.link_mbit_per_sec as f64 * 1_000_000.0 / 8.0;
    match budget.bandwidth_egress_bytes_per_sec {
        Some(egress) => {
            if budget
                .bandwidth_ingress_bytes_per_sec
                .checked_add(egress)
                .is_none_or(|total| total as f64 > link_bytes_per_sec)
            {
                exceeds = true;
                reasons.push("bandwidth_exceeds_tier_link");
            }
        }
        None => {
            unproven = true;
            reasons.push("egress_unmodelled");
            if budget.bandwidth_ingress_bytes_per_sec as f64 > link_bytes_per_sec {
                exceeds = true;
                reasons.push("bandwidth_ingress_exceeds_tier_link");
            }
        }
    }
    if budget.disk_total_for_retention_bytes > tier.disk_bytes {
        exceeds = true;
        reasons.push("disk_retention_exceeds_tier");
    }

    let verdict = if exceeds {
        TierVerdict::ExceedsKnownBudget
    } else if unproven {
        TierVerdict::WithinKnownButUnproven
    } else {
        TierVerdict::WithinModel
    };
    TierAssessment {
        tier,
        verdict,
        reasons,
    }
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

    #[test]
    fn only_validator_votes_or_is_equal_validator() {
        for role in [
            Role::FullValidator,
            Role::ReplayVerifier,
            Role::StateDiffRelay,
            Role::ArchiveIndexContributor,
            Role::LightClientWatcher,
        ] {
            let p = role_profile(role);
            let is_validator = role == Role::FullValidator;
            assert_eq!(p.casts_consensus_vote, is_validator, "{role:?}");
            assert_eq!(p.requires_stake_for_consensus, is_validator, "{role:?}");
            assert_eq!(p.is_equal_validator, is_validator, "{role:?}");
        }
        // Relay/archive/light never claim execution correctness.
        for role in [
            Role::StateDiffRelay,
            Role::ArchiveIndexContributor,
            Role::LightClientWatcher,
        ] {
            assert!(!role_profile(role).may_claim_execution_correctness);
            assert!(!role_profile(role).reexecutes);
        }
        assert!(role_profile(Role::ReplayVerifier).reexecutes);
        assert!(role_profile(Role::ReplayVerifier).may_claim_execution_correctness);
    }

    #[test]
    fn full_replay_cpu_at_tps_profiles() {
        // Signed-pipeline model: ceil(tps*4/12_923).
        for (tps, provisioned) in [(1_000, 1), (10_000, 4), (50_000, 16), (100_000, 31)] {
            let b = budget(Role::ReplayVerifier, &BudgetInputs::illustrative(tps)).unwrap();
            assert_eq!(
                b.cpu_pipeline_cores.unwrap().provisioned_cores,
                provisioned,
                "tps {tps}"
            );
            assert_eq!(b.cpu_evidence, Evidence::Model);
        }
        let b = budget(Role::FullValidator, &BudgetInputs::illustrative(100_000)).unwrap();
        approx(
            b.cpu_pipeline_cores.unwrap().exact_cores,
            30.952_565_193_840_44,
        );
        // Verify-only is a smaller component, not additive.
        assert_eq!(b.cpu_verify_only_cores.unwrap().provisioned_cores, 8);
        approx(b.ingress_mbit_per_sec(), 171.2);
        assert_eq!(b.bandwidth_egress_bytes_per_sec, None);
    }

    #[test]
    fn validator_partial_coverage_is_an_error_not_a_small_validator() {
        let inputs = BudgetInputs::illustrative(10_000).with_coverage(100);
        assert_eq!(
            budget(Role::FullValidator, &inputs).unwrap_err(),
            SmallOperatorError::PartialValidatorCoverage(100)
        );
        // The same coverage is legitimate replay work.
        assert!(budget(Role::ReplayVerifier, &inputs).is_ok());
    }

    #[test]
    fn sampled_replay_scales_cpu_with_coverage() {
        // 5% of 100k TPS = 5k effective: 1.55 exact -> 2 cores.
        let inputs = BudgetInputs::illustrative(100_000).with_coverage(50);
        let b = budget(Role::ReplayVerifier, &inputs).unwrap();
        approx(
            b.cpu_pipeline_cores.unwrap().exact_cores,
            1.547_628_259_692_022,
        );
        assert_eq!(b.cpu_pipeline_cores.unwrap().provisioned_cores, 2);
        approx(b.ingress_mbit_per_sec(), 8.56);
        // RAM does not scale down: full-state model until sharded
        // state for sampled replay is proven.
        assert_eq!(b.ram_bytes, Some(39_600_000_000));
        // Coverage ceilings from CPU alone.
        assert_eq!(max_replay_coverage_permille(2, 100_000).unwrap(), 64);
        assert_eq!(max_replay_coverage_permille(4, 100_000).unwrap(), 129);
        assert_eq!(max_replay_coverage_permille(4, 10_000).unwrap(), 1_000);
        assert_eq!(max_full_pipeline_tps(2).unwrap(), 6_461);
        assert_eq!(max_full_pipeline_tps(4).unwrap(), 12_923);
    }

    #[test]
    fn relay_and_archive_and_light_budgets() {
        // Relay full stream at 10k TPS, 128 B/tx diff assumption,
        // 4 egress copies: in 10.24, out 40.96 Mbit/s. CPU unknown.
        let relay = budget(Role::StateDiffRelay, &BudgetInputs::illustrative(10_000)).unwrap();
        approx(relay.ingress_mbit_per_sec(), 10.24);
        approx(relay.egress_mbit_per_sec().unwrap(), 40.96);
        assert_eq!(relay.cpu_pipeline_cores, None);
        assert_eq!(relay.cpu_evidence, Evidence::Unknown);
        assert!(!relay.profile.may_claim_execution_correctness);

        // Archive 1% shard at 100k TPS, 214 B/tx retained, 30 days:
        // 0.01849 TB/day, ~0.555 TB total. Index RAM unknown.
        let archive = budget(
            Role::ArchiveIndexContributor,
            &BudgetInputs::illustrative(100_000).with_coverage(10),
        )
        .unwrap();
        approx(archive.disk_tb_per_day(), 0.018_489_6);
        assert_eq!(
            archive.disk_total_for_retention_bytes,
            214_000 * SECONDS_PER_DAY * 30
        );
        assert_eq!(archive.ram_bytes, None);
        assert_eq!(archive.ram_evidence, Evidence::Unknown);

        // Light watcher: stated 10 kB/s evidence stream.
        let light = budget(
            Role::LightClientWatcher,
            &BudgetInputs::illustrative(100_000),
        )
        .unwrap();
        assert_eq!(light.bandwidth_ingress_bytes_per_sec, 10_000);
        approx(light.ingress_mbit_per_sec(), 0.08);
        assert_eq!(light.cpu_pipeline_cores, None);
    }

    #[test]
    fn small_tier_verdicts_are_honest() {
        // 4-core tier, full validator at 10k TPS: CPU fits the model
        // (3.10 exact, low headroom) but illustrative state RAM
        // (39.6 GB) exceeds 8 GiB and egress is unmodelled.
        let b = budget(Role::FullValidator, &BudgetInputs::illustrative(10_000)).unwrap();
        let a = assess_tier(TIER_4_CORE_8_GB, &b);
        assert_eq!(a.verdict, TierVerdict::ExceedsKnownBudget);
        assert!(a.reasons.contains(&"low_headroom"));
        assert!(
            a.reasons
                .contains(&"ram_exceeds_tier_under_stated_state_assumptions")
        );
        assert!(a.reasons.contains(&"egress_unmodelled"));
        assert!(!a.reasons.contains(&"cpu_exceeds_tier"));

        // 2-core tier cannot full-replay 10k TPS (3.10 > 2 cores),
        // and cannot full-replay/validate 100k TPS on either tier.
        let replay10k = budget(Role::ReplayVerifier, &BudgetInputs::illustrative(10_000)).unwrap();
        assert_eq!(
            assess_tier(TIER_2_CORE_4_GB, &replay10k).verdict,
            TierVerdict::ExceedsKnownBudget
        );
        let replay100k =
            budget(Role::ReplayVerifier, &BudgetInputs::illustrative(100_000)).unwrap();
        for tier in [TIER_2_CORE_4_GB, TIER_4_CORE_8_GB] {
            let a = assess_tier(tier, &replay100k);
            assert_eq!(a.verdict, TierVerdict::ExceedsKnownBudget);
            assert!(a.reasons.contains(&"cpu_exceeds_tier"));
        }

        // Relay at 10k TPS with a 1-day cache window fits known
        // budgets on 2-core tier, but CPU is unmeasured so the
        // verdict stays unproven. (A 30-day relay window would be
        // ~3.3 TB of diffs and bust the disk: relays are short-
        // window, archives are long-retention.)
        let mut relay_inputs = BudgetInputs::illustrative(10_000);
        relay_inputs.retention_days = 1;
        let relay = budget(Role::StateDiffRelay, &relay_inputs).unwrap();
        let a = assess_tier(TIER_2_CORE_4_GB, &relay);
        assert_eq!(a.verdict, TierVerdict::WithinKnownButUnproven);
        assert!(a.reasons.contains(&"cpu_unmeasured"));

        // Relay full stream at 100k TPS with 4 egress copies busts
        // a 100 Mbit/s link (102.4 in + 409.6 out Mbit/s).
        let relay100k = budget(Role::StateDiffRelay, &BudgetInputs::illustrative(100_000)).unwrap();
        let a = assess_tier(TIER_4_CORE_8_GB, &relay100k);
        assert_eq!(a.verdict, TierVerdict::ExceedsKnownBudget);
        assert!(a.reasons.contains(&"bandwidth_exceeds_tier_link"));
    }

    #[test]
    fn collective_coverage_counting() {
        // 5% each: 20 operators cover once, 60 cover 3x.
        assert_eq!(collective_operators_needed(50, 1).unwrap(), 20);
        assert_eq!(collective_operators_needed(50, 3).unwrap(), 60);
        // 1% archive shards: 100 once, 300 at 3x replication.
        assert_eq!(collective_operators_needed(10, 1).unwrap(), 100);
        assert_eq!(collective_operators_needed(10, 3).unwrap(), 300);
        assert_eq!(aggregate_coverage_permille(20, 50, 1).unwrap(), 1_000);
        assert_eq!(aggregate_coverage_permille(20, 50, 3).unwrap(), 333);
        assert_eq!(aggregate_coverage_permille(1_000, 50, 1).unwrap(), 1_000);
        assert!(collective_operators_needed(0, 1).is_err());
        assert!(collective_operators_needed(50, 0).is_err());
    }

    #[test]
    fn zero_and_overflow_are_errors_not_panics() {
        assert_eq!(
            budget(Role::ReplayVerifier, &BudgetInputs::illustrative(0)).unwrap_err(),
            SmallOperatorError::ZeroTarget
        );
        assert_eq!(
            budget(
                Role::ReplayVerifier,
                &BudgetInputs::illustrative(1_000).with_coverage(0)
            )
            .unwrap_err(),
            SmallOperatorError::InvalidCoveragePermille(0)
        );
        assert!(
            budget(
                Role::ReplayVerifier,
                &BudgetInputs::illustrative(1_000).with_coverage(1_001)
            )
            .is_err()
        );
        // Implausible TPS is refused by the cap, not overflow.
        let mut huge = BudgetInputs::illustrative(u64::MAX);
        huge.retention_days = u64::MAX;
        assert_eq!(
            budget(Role::ArchiveIndexContributor, &huge).unwrap_err(),
            SmallOperatorError::ZeroTarget
        );
        // Absurd retention is refused by the plausibility
        // cap; within every cap, extreme-but-allowed assumptions
        // still overflow checked arithmetic instead of
        // panicking/wrapping.
        let mut huge = BudgetInputs::illustrative(100_000);
        huge.retention_days = u64::MAX;
        assert_eq!(
            budget(Role::ArchiveIndexContributor, &huge).unwrap_err(),
            SmallOperatorError::ZeroTarget
        );
        let mut huge = BudgetInputs::illustrative(10_000_000);
        huge.retained_bytes_per_tx = 16_777_216;
        huge.retention_days = 36_500;
        assert!(matches!(
            budget(Role::ArchiveIndexContributor, &huge),
            Err(SmallOperatorError::Overflow(_))
        ));
        assert_eq!(max_full_pipeline_tps(0), Err(SmallOperatorError::ZeroCores));
        assert_eq!(
            max_replay_coverage_permille(2, 0),
            Err(SmallOperatorError::ZeroTarget)
        );
    }
}
