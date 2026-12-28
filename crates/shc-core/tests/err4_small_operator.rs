//! Small-operator accounting: proportional credit, Sybil /
//! identity-cost, and distinct-coverage accounting over a verified
//! identity set, plus fail-closed composition/counting fixes in
//! `small_operator.rs`.
//!
//! Simple example: two operators bond 10,000 each (weight 100
//! each). Operator 1 does 50 credited chunks, operator 2 does 10,
//! pool is 10,000. Operator 1's proportional share would be 8,333
//! but its weight cap is 5,000, so it gets 5,000; operator 2 gets
//! 1,666; the remaining 3,334 stays undistributed — it is never
//! reallocated past a cap and never promised to anyone. Splitting
//! one 20,000 bond into two 10,000 identities likewise cannot
//! raise summed quota, cap, or credit above the single identity.
//!
//! The verifier closure returning `true` is a labelled stand-in:
//! no custody/proof implementation exists in this crate, so these
//! numbers assume external verification really binds bond <->
//! operator <-> work key. Accounting only: no token, no payout
//! promise, no vote, no equal-validator status.

use shc_core::small_operator::identity::{
    IdentityCostParams, IdentityRegistration, VerifiedIdentitySet, verify_identity_set,
};
use shc_core::small_operator::work_proof::WorkKeyRegistration;
use shc_core::small_operator::{
    ACCOUNTING_LABEL, BudgetInputs, MAX_ACCOUNTING_CHUNKS, MAX_ACCOUNTING_PAIRS, Role,
    TIER_4_CORE_8_GB, TierVerdict, aggregate_coverage_permille, assess_tier,
    audit_split_accounting, budget, check_bound_registry, collective_operators_needed,
    coverage_accounting, identity_cost_accounting, proportional_credit_accounting,
};

const EPOCH: u64 = 5;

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

/// Illustrative params: min bond 1,000, 100 units/weight, 50 work
/// burned per identity-epoch, 10% slashable, 0.1%/epoch capital
/// cost, 2 credited receipts per weight unit.
fn set(bonds: &[(u64, u64)]) -> VerifiedIdentitySet {
    let params = IdentityCostParams::illustrative();
    let regs: Vec<IdentityRegistration> = bonds.iter().map(|&(id, bond)| reg(id, bond)).collect();
    // Labelled stand-in verifier (see module docs).
    let verifier = |_: &IdentityRegistration, _: u64| true;
    verify_identity_set(&params, &regs, EPOCH, &verifier).unwrap()
}

#[test]
fn identity_cost_accounting_exact_and_epoch_bound() {
    // op1 bond 10,000 -> weight 100; op2 bond 1,000 -> weight 10;
    // op3 bond 500 -> ineligible, counted but never summed in.
    let s = set(&[(1, 10_000), (2, 1_000), (3, 500)]);
    let a = identity_cost_accounting(&s, EPOCH).unwrap();
    assert_eq!(a.eligible_operators, 2);
    assert_eq!(a.ineligible_operators, 1);
    assert_eq!(a.total_weight, 110);
    assert_eq!(a.total_bond_units_eligible, 11_000);
    // Epoch cost: (50 + 10) + (50 + 1) = 111. Slashable: 1,000 + 100.
    assert_eq!(a.total_epoch_cost_units, 111);
    assert_eq!(a.total_slashable_units, 1_100);
    assert_eq!(a.min_eligible_bond_units, Some(1_000));
    // Largest share: floor(100 * 1000 / 110) = 909 permille.
    assert_eq!(a.max_operator_weight_share_permille, 909);
    assert!(a.label.contains("no payout promise"));
    assert!(a.label.contains("not independent actors"));

    // Stale epoch is an error, not a silent zero report.
    assert!(identity_cost_accounting(&s, EPOCH + 1).is_err());
    assert!(coverage_accounting(&s, EPOCH + 1, 10, 1, &[]).is_err());
    assert!(proportional_credit_accounting(&s, EPOCH + 1, 10_000, 100, &[]).is_err());

    // Nobody eligible: honest zero accounting, no min bond, no share.
    let empty = set(&[(3, 500)]);
    let a = identity_cost_accounting(&empty, EPOCH).unwrap();
    assert_eq!(
        (
            a.eligible_operators,
            a.total_weight,
            a.total_bond_units_eligible
        ),
        (0, 0, 0)
    );
    assert_eq!(a.min_eligible_bond_units, None);
    assert_eq!(a.max_operator_weight_share_permille, 0);
}

#[test]
fn coverage_accounting_counts_distinct_not_overlap_or_duplicates() {
    let s = set(&[(1, 10_000), (2, 1_000), (3, 500)]);
    // Chunks 0,1 covered twice; 2,3 once; one duplicate pair;
    // ineligible op3, unknown op99, and zero operator rejected.
    let pairs = [
        (1, 0),
        (1, 1),
        (1, 2),
        (2, 0),
        (2, 1),
        (2, 3),
        (1, 0),
        (3, 4),
        (99, 5),
        (0, 6),
    ];
    let c = coverage_accounting(&s, EPOCH, 10, 2, &pairs).unwrap();
    assert_eq!(c.eligible_operators, 2);
    assert_eq!(c.contributing_operators, 2);
    assert_eq!(c.credited_slots, 6);
    assert_eq!(c.duplicate_pairs, 1);
    assert_eq!(c.rejected_pairs, 3);
    assert_eq!(c.distinct_chunks_covered, 4);
    assert_eq!(c.uncovered_chunks, 6);
    assert_eq!(c.distinct_coverage_permille, 400);
    assert_eq!(c.chunks_at_replication_target, 2);
    assert_eq!(c.coverage_at_target_permille, 200);
    assert_eq!(c.min_replication, 0);
    assert_eq!(c.max_replication, 2);
    assert_eq!(c.mean_replication_permille, 600);
    assert_eq!(c.top_operator_slots, 3);
    assert_eq!(c.top_operator_slot_share_permille, 500);
    assert_eq!(c.label, ACCOUNTING_LABEL);

    // Full distinct coverage at target 1: min replication is real.
    let full: Vec<(u64, u64)> = (0..10).map(|chunk| (1, chunk)).collect();
    let c = coverage_accounting(&s, EPOCH, 10, 1, &full).unwrap();
    assert_eq!(c.distinct_coverage_permille, 1_000);
    assert_eq!(c.min_replication, 1);
    assert_eq!(c.top_operator_slot_share_permille, 1_000);

    // Denominator/config errors fail closed.
    assert!(coverage_accounting(&s, EPOCH, 0, 1, &[]).is_err());
    assert!(coverage_accounting(&s, EPOCH, MAX_ACCOUNTING_CHUNKS + 1, 1, &[]).is_err());
    assert!(coverage_accounting(&s, EPOCH, 10, 0, &[]).is_err());
    assert!(coverage_accounting(&s, EPOCH, 10, 1, &[(1, 10)]).is_err());
    let too_many = vec![(1, 0); MAX_ACCOUNTING_PAIRS + 1];
    assert!(coverage_accounting(&s, EPOCH, 10, 1, &too_many).is_err());
    assert!(proportional_credit_accounting(&s, EPOCH, 10_000, 100, &too_many).is_err());
}

#[test]
fn proportional_credit_caps_and_leaves_undistributed_explicit() {
    // Equal weights (100 each), pool 10,000, 100 slots: quota 50
    // and cap 5,000 per operator.
    let s = set(&[(1, 10_000), (2, 10_000)]);
    let mut pairs: Vec<(u64, u64)> = (0..50).map(|chunk| (1, chunk)).collect();
    pairs.extend((0..10).map(|chunk| (2, chunk)));
    pairs.push((1, 0)); // duplicate: never double-credited
    pairs.push((99, 0)); // unknown: visible zero row
    pairs.push((0, 1)); // zero operator: visible zero row
    let a = proportional_credit_accounting(&s, EPOCH, 10_000, 100, &pairs).unwrap();
    assert_eq!(a.total_weight, 200);
    assert_eq!(a.eligible_operators, 2);
    assert_eq!(a.allocated_units, 6_666);
    assert_eq!(a.undistributed_units, 3_334);
    assert_eq!(
        a.rows.iter().map(|r| r.operator_id).collect::<Vec<_>>(),
        vec![0, 1, 2, 99]
    );
    let row = |id: u64| a.rows.iter().find(|r| r.operator_id == id).unwrap();
    // op1: uncapped floor(10,000*50/60)=8,333, capped at 5,000.
    assert_eq!(
        (
            row(1).weight,
            row(1).weight_share_permille,
            row(1).slot_quota
        ),
        (100, 500, 50)
    );
    assert_eq!(
        (row(1).unique_credited_chunks, row(1).quota_capped_chunks),
        (50, 50)
    );
    assert_eq!(
        (row(1).uncapped_units, row(1).cap_units, row(1).credit_units),
        (8_333, 5_000, 5_000)
    );
    // op2: floor(10,000*10/60)=1,666 under its cap.
    assert_eq!(
        (row(2).uncapped_units, row(2).cap_units, row(2).credit_units),
        (1_666, 5_000, 1_666)
    );
    for id in [0, 99] {
        assert_eq!(
            (
                row(id).weight,
                row(id).slot_quota,
                row(id).cap_units,
                row(id).credit_units
            ),
            (0, 0, 0, 0),
            "operator {id}"
        );
        assert_eq!(row(id).unique_credited_chunks, 1);
    }

    // Work past the quota buys nothing: 100 unique chunks still
    // enter as 50, and the pool remainder stays undistributed.
    let greedy: Vec<(u64, u64)> = (0..100).map(|chunk| (1, chunk)).collect();
    let a = proportional_credit_accounting(&s, EPOCH, 10_000, 100, &greedy).unwrap();
    assert_eq!(a.rows.len(), 1);
    assert_eq!(
        (
            a.rows[0].unique_credited_chunks,
            a.rows[0].quota_capped_chunks
        ),
        (100, 50)
    );
    assert_eq!(a.allocated_units, 5_000);
    assert_eq!(a.undistributed_units, 5_000);

    // Zero pool / zero slots allocate exactly zero, pool intact.
    let a = proportional_credit_accounting(&s, EPOCH, 0, 100, &pairs).unwrap();
    assert_eq!((a.allocated_units, a.undistributed_units), (0, 0));
    let a = proportional_credit_accounting(&s, EPOCH, 10_000, 0, &pairs).unwrap();
    assert_eq!((a.allocated_units, a.undistributed_units), (0, 10_000));
}

#[test]
fn split_identities_never_beat_single_identity_credit() {
    // Single: actor op1 bonds 20,000 (weight 200), honest op2
    // bonds 20,000. Pool 10,000, 100 slots, 50 chunks each.
    let single = set(&[(1, 20_000), (2, 20_000)]);
    let mut pairs: Vec<(u64, u64)> = (0..50).map(|chunk| (1, chunk)).collect();
    pairs.extend((0..50).map(|chunk| (2, chunk)));
    let a = proportional_credit_accounting(&single, EPOCH, 10_000, 100, &pairs).unwrap();
    let actor_single = a.rows.iter().find(|r| r.operator_id == 1).unwrap();
    assert_eq!(
        (
            actor_single.slot_quota,
            actor_single.cap_units,
            actor_single.credit_units
        ),
        (50, 5_000, 5_000)
    );

    // Split: same 20,000 as op1+op3 at 10,000 each, each claiming
    // 50 chunks (100 claimed vs the single identity's 50). Quotas
    // cap each at 25, caps at 2,500: summed credit equals, never
    // exceeds, the single identity's 5,000.
    let split = set(&[(1, 10_000), (3, 10_000), (2, 20_000)]);
    let mut pairs: Vec<(u64, u64)> = (0..50).map(|chunk| (1, chunk)).collect();
    pairs.extend((0..50).map(|chunk| (3, chunk)));
    pairs.extend((0..50).map(|chunk| (2, chunk)));
    let a = proportional_credit_accounting(&split, EPOCH, 10_000, 100, &pairs).unwrap();
    let actor_split: u64 = a
        .rows
        .iter()
        .filter(|r| r.operator_id == 1 || r.operator_id == 3)
        .map(|r| r.credit_units)
        .sum();
    let actor_quota: u64 = a
        .rows
        .iter()
        .filter(|r| r.operator_id == 1 || r.operator_id == 3)
        .map(|r| r.slot_quota)
        .sum();
    assert_eq!(actor_split, 5_000);
    assert_eq!(actor_quota, 50);
    assert_eq!(a.allocated_units, 10_000);
    assert_eq!(a.undistributed_units, 0);
}

#[test]
fn split_audit_exact_deltas_and_invalid_params_refused() {
    let params = IdentityCostParams::illustrative();
    // Budget 10,000 vs other weight 190, pool 60,000, 300 slots.
    let audit = audit_split_accounting(&params, 10_000, 10, 190, 60_000, 300).unwrap();
    assert_eq!(audit.single.total_weight, 100);
    assert_eq!(audit.split.total_weight, 100);
    assert_eq!(audit.weight_delta, 0);
    // Caps: single floor(60,000*100/290)=20,689; split 10 x 2,068.
    assert_eq!(audit.credit_cap_delta, -9);
    // Quotas: single 103; split 10 x 10 = 100.
    assert_eq!(audit.slot_quota_delta, -3);
    // Work burn multiplies: 50 -> 500. Epoch cost 60 -> 510.
    assert_eq!(audit.work_burned_delta, 450);
    assert_eq!(audit.epoch_cost_delta, 450);

    // Splitting below the minimum bond destroys all weight.
    let audit = audit_split_accounting(&params, 10_000, 100, 190, 60_000, 300).unwrap();
    assert_eq!(audit.split.total_weight, 0);
    assert_eq!(audit.split.total_credit_cap_units, 0);
    assert_eq!(audit.split.total_slot_quota, 0);
    assert!(audit.work_burned_delta > 0);

    // Free identities are refused whole: zero work burn or zero
    // minimum bond cannot price a Sybil identity.
    let mut free = params;
    free.work_proof_units_per_identity_epoch = 0;
    assert!(audit_split_accounting(&free, 10_000, 10, 190, 60_000, 300).is_err());
    let mut free = params;
    free.min_bond_units = 0;
    assert!(audit_split_accounting(&free, 10_000, 10, 190, 60_000, 300).is_err());
    assert!(audit_split_accounting(&params, 10_000, 0, 190, 60_000, 300).is_err());
}

#[test]
fn bound_registry_requires_an_eligible_operator() {
    let key = |operator_id: u64| WorkKeyRegistration {
        operator_id,
        work_pubkey: [operator_id as u8; 32],
        registered_epoch: 0,
        revoked_epoch: None,
    };
    // Exact coverage of the eligible set passes.
    let s = set(&[(1, 10_000), (2, 1_000), (3, 500)]);
    assert_eq!(
        check_bound_registry(&s, EPOCH, &[key(1), key(2)]).unwrap(),
        vec![1, 2]
    );
    // Subset registry and ineligible registrant fail.
    assert!(check_bound_registry(&s, EPOCH, &[key(1)]).is_err());
    assert!(check_bound_registry(&s, EPOCH, &[key(1), key(2), key(3)]).is_err());

    // Nobody eligible: Ok(empty) would let bound credit proceed
    // with nobody bonded, so it is an error now.
    let empty = set(&[(3, 500)]);
    assert!(check_bound_registry(&empty, EPOCH, &[]).is_err());
}

#[test]
fn counting_caps_before_overflow_and_tier_rejects_fabricated_budgets() {
    // Huge operator counts cap at full coverage, not overflow.
    assert_eq!(
        aggregate_coverage_permille(u64::MAX, 1_000, 1).unwrap(),
        1_000
    );
    assert_eq!(
        aggregate_coverage_permille(u64::MAX, 1, u64::MAX).unwrap(),
        1
    );
    assert_eq!(collective_operators_needed(1_000, 3).unwrap(), 3);
    assert!(collective_operators_needed(1, u64::MAX).is_err());

    let good = budget(Role::ReplayVerifier, &BudgetInputs::illustrative(1_000)).unwrap();

    // Zero-disk tier never fits.
    let mut tier = TIER_4_CORE_8_GB;
    tier.disk_bytes = 0;
    let a = assess_tier(tier, &good);
    assert_eq!(a.verdict, TierVerdict::ExceedsKnownBudget);
    assert!(a.reasons.contains(&"tier_invalid"));

    // Fabricated budgets: coverage outside the model domain, a
    // tampered role profile (replay claiming a consensus vote),
    // and NaN CPU all refuse to fit.
    let mut bad = good;
    bad.coverage_permille = 0;
    let a = assess_tier(TIER_4_CORE_8_GB, &bad);
    assert_eq!(a.verdict, TierVerdict::ExceedsKnownBudget);
    assert!(a.reasons.contains(&"budget_invalid"));

    let mut bad = good;
    bad.profile.casts_consensus_vote = true;
    let a = assess_tier(TIER_4_CORE_8_GB, &bad);
    assert!(a.reasons.contains(&"budget_invalid"));

    let mut bad = good;
    bad.cpu_pipeline_cores.as_mut().unwrap().exact_cores = f64::NAN;
    let a = assess_tier(TIER_4_CORE_8_GB, &bad);
    assert!(a.reasons.contains(&"cpu_estimate_invalid"));

    let mut bad = good;
    bad.cpu_verify_only_cores.as_mut().unwrap().exact_cores = f64::INFINITY;
    let a = assess_tier(TIER_4_CORE_8_GB, &bad);
    assert!(a.reasons.contains(&"cpu_estimate_invalid"));

    // Implausible assumption fields are refused like TPS already was.
    let mut inputs = BudgetInputs::illustrative(1_000);
    inputs.wire_bytes_per_tx = 16_777_217;
    assert!(budget(Role::ReplayVerifier, &inputs).is_err());
    let mut inputs = BudgetInputs::illustrative(1_000);
    inputs.retention_days = 36_501;
    assert!(budget(Role::ArchiveIndexContributor, &inputs).is_err());
    let mut inputs = BudgetInputs::illustrative(1_000);
    inputs.state_overhead_permille = 100_001;
    assert!(budget(Role::ReplayVerifier, &inputs).is_err());
    // At the retention cap the model still computes.
    let mut inputs = BudgetInputs::illustrative(1_000);
    inputs.retention_days = 36_500;
    assert!(budget(Role::ArchiveIndexContributor, &inputs).is_ok());
}
