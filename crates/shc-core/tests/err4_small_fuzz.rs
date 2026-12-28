//! Seeded adversarial-economics fuzz for the
//! small-operator identity / credit / receipt layers.
//!
//! Simple words: a fixed-seed mutator throws copied bonds, copied
//! work-proof digests, duplicate/unknown/zero operators, inflated
//! counts, transplanted receipts, forged signatures, late/early
//! commitments, Sybil splits, and `u64::MAX`-scale numbers at the
//! credit path. Every time, the same money rules must hold:
//! weight comes only from eligible unique claims, no row beats its
//! bond-share cap or slot quota, allocated + undistributed equals
//! the pool, a split never beats the single-identity cap/quota,
//! copied or mutated receipts earn exactly zero while the honest
//! operator is unchanged, and overflow/invalid parameters fail
//! closed (error or zero) instead of wrapping or panicking.
//!
//! Deterministic: the PRNG is splitmix64 with fixed seeds and every
//! assertion message carries the seed/iteration/mutation, so any
//! failure reproduces exactly. The identity verifier closure is a
//! labelled stand-in (no custody/proof system exists in this
//! crate); assignments, expected private responses, canonical
//! roots, and caps are checker-supplied inputs, never attacker
//! inputs. Credit is accounting only: no token, no payout promise,
//! no vote, not equal validators.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::contribution::{
    BoundAssignment, EpochConfig, ExternalPaymentPool, RootEvidence, SignedWorkReceipt,
    WorkReceipt, aggregate_epoch_bound_signed, receipt_score,
};
use shc_core::hash::hash_domain;
use shc_core::small_operator::identity::{
    EvaluatedIdentity, IdentityCostParams, IdentityRegistration, Ineligibility, QuotaCarry,
    VerifiedIdentitySet, allocate_capped_credit, bond_needed_for_weight, bond_weight,
    credit_cap_units, evaluate_registrations, max_identities_for_bond_budget, slot_quota,
    split_scenario, verify_identity_set, weight_needed_for_share_permille,
};
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundCreditLedger, BoundRejection, BoundReveal,
    IdentityCostClaim, IdentityCostGate, ReceiptSubmission, RevealedSeed, RootCommitment,
    RootCommitmentSubmission, SeedCommitment, VerifyContext, WORK_PROOF_RECEIPT_VERSION,
    WorkKeyRegistration, WorkProofReceipt, bound_reveal_signing_bytes, derive_challenge_id,
    identity_cost_quotas, root_commitment_digest, seed_commitment_digest,
    verify_bound_credit_with_operator_quotas, verify_seed_reveal,
};
use shc_core::small_operator::{
    Role, audit_split_accounting, coverage_accounting, proportional_credit_accounting,
};
use std::collections::BTreeSet;

const EPOCH: u64 = 5;
const SEED: [u8; 32] = [7u8; 32];
const NUM_CHUNKS: u64 = 10;

/// splitmix64: tiny deterministic PRNG, seeded per test so a
/// failure names the exact stream that produced it.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    /// Inclusive range; callers keep `hi - lo` small.
    fn between(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo + 1)
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
    fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }
    fn shuffle<T>(&mut self, xs: &mut [T]) {
        for i in (1..xs.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            xs.swap(i, j);
        }
    }
}

// ---------------------------------------------------------------------
// Shared identity helpers
// ---------------------------------------------------------------------

fn digest_for(tag: u8, operator_id: u64) -> [u8; 32] {
    let mut digest = [0u8; 32];
    digest[0] = tag;
    digest[24..].copy_from_slice(&operator_id.to_be_bytes());
    digest
}

fn registration(operator_id: u64, bond_units: u64) -> IdentityRegistration {
    IdentityRegistration {
        operator_id,
        bond_id: 10_000 + operator_id,
        bond_units,
        work_proof_units: 50,
        work_proof_digest: digest_for(0xB0, operator_id),
        registered_epoch: EPOCH - 1,
        lock_until_epoch: 20,
    }
}

/// Labelled stand-in verifier: custody binding is the named blocker.
fn verified_set(bonds: &[(u64, u64)]) -> VerifiedIdentitySet {
    let regs: Vec<_> = bonds
        .iter()
        .map(|&(op, bond)| registration(op, bond))
        .collect();
    let verifier = |_: &IdentityRegistration, _: u64| true;
    verify_identity_set(&IdentityCostParams::illustrative(), &regs, EPOCH, &verifier).unwrap()
}

fn key_seed(op: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[24..].copy_from_slice(&op.to_be_bytes());
    s[0] = 0xA5;
    s
}
fn pubkey(op: u64) -> [u8; 32] {
    // Cached: deriving a pubkey is a signing operation, and the
    // seeded loops ask for the same few operators thousands of times.
    static CACHE: std::sync::OnceLock<[[u8; 32]; 8]> = std::sync::OnceLock::new();
    if op < 8 {
        CACHE.get_or_init(|| {
            let mut keys = [[0u8; 32]; 8];
            for (i, key) in keys.iter_mut().enumerate() {
                *key = sign_message(&key_seed(i as u64), b"pubkey probe").1;
            }
            keys
        })[op as usize]
    } else {
        sign_message(&key_seed(op), b"pubkey probe").1
    }
}
fn registry(ops: &[u64]) -> Vec<WorkKeyRegistration> {
    ops.iter()
        .map(|&op| WorkKeyRegistration {
            operator_id: op,
            work_pubkey: pubkey(op),
            registered_epoch: EPOCH - 1,
            revoked_epoch: None,
        })
        .collect()
}

// ---------------------------------------------------------------------
// 1. Seeded identity mutations: weight only from eligible unique claims
// ---------------------------------------------------------------------

#[test]
fn seeded_identity_mutations_never_create_weight_or_break_caps() {
    const SEED0: u64 = 0xE44_1601;
    let params = IdentityCostParams::illustrative();
    let bonds = [0u64, 1, 999, 1_000, 1_099, 10_000, 10_000_000, u64::MAX];
    let pools = [0u64, 1, 7, 10_000, 1_000_000, u64::MAX];
    let slot_budgets = [0u64, 1, 3, 100, 100_000, u64::MAX];

    for iter in 0..512u64 {
        let mut rng = Rng::new(SEED0.wrapping_add(iter));
        let ctx = format!("seed={SEED0:#x} iter={iter}");
        // Mutated registrations: colliding operator/bond/digest
        // pools, zero ids, under-bonded, under-worked, late,
        // short-locked, and a verifier that rejects a seeded subset.
        let count = rng.between(1, 12);
        let mut regs = Vec::new();
        for _ in 0..count {
            let operator_id = rng.between(0, 6);
            regs.push(IdentityRegistration {
                operator_id,
                bond_id: *rng.pick(&[0u64, 1, 2, 3, 10_000, 10_001]),
                bond_units: *rng.pick(&bonds),
                work_proof_units: *rng.pick(&[0u64, 49, 50, 51, u64::MAX]),
                work_proof_digest: *rng.pick(&[
                    [0u8; 32],
                    digest_for(0xB0, 1),
                    digest_for(0xB0, 2),
                    digest_for(0xC0, operator_id),
                ]),
                registered_epoch: rng.between(0, 7),
                lock_until_epoch: rng.between(0, 12),
            });
        }
        let reject_mask = rng.next();
        let verifier =
            |reg: &IdentityRegistration, _: u64| (reject_mask >> (reg.operator_id % 8)) & 1 == 0;
        let set = verify_identity_set(&params, &regs, EPOCH, &verifier)
            .unwrap_or_else(|e| panic!("{ctx}: valid params refused: {e}"));

        // Shape: sorted, unique, non-zero; weight iff eligible, and
        // eligible weight is exactly floor(bond/100) at/above the
        // minimum bond. Total weight never exceeds the cap.
        let mut seen = BTreeSet::new();
        let mut previous = 0u64;
        for entry in set.identities() {
            assert!(entry.operator_id != 0, "{ctx}: zero operator kept");
            assert!(seen.insert(entry.operator_id), "{ctx}: duplicate row");
            assert!(entry.operator_id > previous, "{ctx}: rows not sorted");
            previous = entry.operator_id;
            assert_eq!(
                entry.eligible(),
                entry.weight > 0 && entry.reasons.is_empty(),
                "{ctx}: inconsistent eligibility {entry:?}"
            );
            if entry.eligible() {
                assert!(entry.bond_units >= params.min_bond_units, "{ctx}");
                assert_eq!(entry.weight, entry.bond_units / 100, "{ctx}");
            } else {
                assert_eq!(entry.weight, 0, "{ctx}: ineligible weight {entry:?}");
                assert!(!entry.reasons.is_empty(), "{ctx}: silent zero {entry:?}");
            }
        }
        assert!(
            set.total_weight() <= params.max_total_weight,
            "{ctx}: total weight {} over cap",
            set.total_weight()
        );

        // Caps and quotas: summed caps never exceed the pool and
        // summed quotas never exceed the slot budget, at any scale.
        let pool = *rng.pick(&pools);
        let total_slots = *rng.pick(&slot_budgets);
        let caps = set.credit_caps_epoch(EPOCH, pool).unwrap();
        let caps_sum: u128 = caps.iter().map(|&(_, cap)| cap as u128).sum();
        assert!(
            caps_sum <= pool as u128,
            "{ctx}: caps {caps_sum} > pool {pool}"
        );
        for &(op, cap) in &caps {
            assert!(set.weight_of(op) > 0, "{ctx}: cap for weightless op {op}");
            assert!(cap <= pool, "{ctx}: cap over pool");
        }
        assert!(
            set.credit_caps_epoch(EPOCH + 1, pool).is_none(),
            "{ctx}: stale caps"
        );
        let quotas = set.operator_quotas_epoch(EPOCH, total_slots).unwrap();
        let quota_sum: u128 = quotas.iter().map(|&(_, q)| q as u128).sum();
        assert!(
            quota_sum <= total_slots as u128,
            "{ctx}: quotas {quota_sum} > slots {total_slots}"
        );
        assert!(
            set.operator_quotas_epoch(EPOCH + 1, total_slots).is_none(),
            "{ctx}"
        );

        // Random credited pairs (duplicates, unknown, zero,
        // ineligible, huge chunk ids) through proportional credit.
        let pair_count = rng.between(0, 40);
        let pairs: Vec<(u64, u64)> = (0..pair_count)
            .map(|_| (rng.between(0, 8), *rng.pick(&[0u64, 1, 2, 3, 19, u64::MAX])))
            .collect();
        let accounting =
            proportional_credit_accounting(&set, EPOCH, pool, total_slots, &pairs).unwrap();
        assert_eq!(
            accounting.allocated_units as u128 + accounting.undistributed_units as u128,
            pool as u128,
            "{ctx}: allocated + undistributed != pool"
        );
        let row_caps: u128 = accounting.rows.iter().map(|r| r.cap_units as u128).sum();
        assert!(row_caps <= pool as u128, "{ctx}: row caps over pool");
        assert_eq!(
            accounting
                .rows
                .iter()
                .map(|r| r.credit_units as u128)
                .sum::<u128>(),
            accounting.allocated_units as u128,
            "{ctx}: rows do not sum to allocated"
        );
        for row in &accounting.rows {
            assert!(
                row.credit_units <= row.cap_units,
                "{ctx}: row over cap {row:?}"
            );
            assert_eq!(
                row.credit_units,
                row.uncapped_units.min(row.cap_units),
                "{ctx}: credit != min(uncapped, cap) {row:?}"
            );
            assert!(
                row.quota_capped_chunks <= row.slot_quota,
                "{ctx}: row over quota {row:?}"
            );
            if row.weight == 0 {
                assert_eq!(
                    (row.slot_quota, row.cap_units, row.credit_units),
                    (0, 0, 0),
                    "{ctx}: weightless row paid {row:?}"
                );
            }
        }

        // Replay and reordering are exact no-ops: duplicating every
        // pair or shuffling them cannot mint credit.
        let mut replayed = pairs.clone();
        replayed.extend(pairs.iter().rev().copied());
        assert_eq!(
            proportional_credit_accounting(&set, EPOCH, pool, total_slots, &replayed).unwrap(),
            accounting,
            "{ctx}: pair replay changed accounting"
        );
        let mut shuffled = pairs.clone();
        rng.shuffle(&mut shuffled);
        assert_eq!(
            proportional_credit_accounting(&set, EPOCH, pool, total_slots, &shuffled).unwrap(),
            accounting,
            "{ctx}: pair order changed accounting"
        );
        // Stale epoch fails closed, never a plausible zero report.
        assert!(
            proportional_credit_accounting(&set, EPOCH + 1, pool, total_slots, &pairs).is_err(),
            "{ctx}: stale epoch accepted"
        );
    }
}

// ---------------------------------------------------------------------
// 2. Sybil copy: copied bond/digest/key claims earn zero in aggregate
// ---------------------------------------------------------------------

#[test]
fn seeded_copy_identity_never_doubles_weight_quota_or_cap() {
    const SEED0: u64 = 0xE44_1602;
    let params = IdentityCostParams::illustrative();
    let gate = IdentityCostGate {
        min_bond_units: 1_000,
        bond_units_per_credit_slot: 500,
        required_lock_until_epoch: EPOCH + 2,
    };
    let claim = |op: u64, bond_id: u64, bond_units: u64| IdentityCostClaim {
        operator_id: op,
        bond_id,
        bond_units,
        work_pubkey: pubkey(op),
        registered_epoch: EPOCH - 1,
        lock_until_epoch: EPOCH + 2,
    };

    for iter in 0..128u64 {
        let mut rng = Rng::new(SEED0.wrapping_add(iter));
        let ctx = format!("seed={SEED0:#x} iter={iter}");
        let bond = *rng.pick(&[2_000u64, 2_500, 10_000]);
        let single_quota = bond / 500;
        let pool = *rng.pick(&[1u64, 10_000, u64::MAX]);

        // Identity-set copy: sibling copies bond id, work digest,
        // or both, in either registration order. Exactly one of the
        // pair may hold weight; total is the single identity's.
        let copy_kind = rng.below(3);
        let honest = registration(1, bond);
        let mut sibling = registration(2, bond);
        if copy_kind != 1 {
            sibling.bond_id = honest.bond_id;
        }
        if copy_kind != 0 {
            sibling.work_proof_digest = honest.work_proof_digest;
        }
        let mut regs = vec![honest, sibling];
        if rng.coin() {
            regs.reverse();
        }
        let verifier = |_: &IdentityRegistration, _: u64| true;
        let set = verify_identity_set(&params, &regs, EPOCH, &verifier).unwrap();
        let eligible: Vec<u64> = set
            .identities()
            .iter()
            .filter(|e| e.eligible())
            .map(|e| e.operator_id)
            .collect();
        assert_eq!(
            eligible.len(),
            1,
            "{ctx} copy_kind={copy_kind}: {eligible:?}"
        );
        assert_eq!(set.total_weight(), bond / 100, "{ctx}: copy created weight");
        let caps_sum: u128 = set
            .credit_caps_epoch(EPOCH, pool)
            .unwrap()
            .iter()
            .map(|&(_, cap)| cap as u128)
            .sum();
        assert_eq!(caps_sum, pool as u128, "{ctx}: sole eligible cap != pool");
        let quota_sum: u64 = set
            .operator_quotas_epoch(EPOCH, 100)
            .unwrap()
            .iter()
            .map(|&(_, q)| q)
            .sum();
        assert!(quota_sum <= 100, "{ctx}: copy raised quota");

        // Identity-cost claim copy/transplant variants.
        let reg = registry(&[1, 2]);
        let kind = rng.below(8);
        let quotas = match kind {
            // Copied bond id, either order: one quota total.
            0 => {
                let mut claims = vec![claim(1, 100, bond), claim(2, 100, bond)];
                if rng.coin() {
                    claims.reverse();
                }
                identity_cost_quotas(&gate, EPOCH, &reg, &claims).unwrap()
            }
            // Transplanted work pubkey: sibling claim names op1's key.
            1 => {
                let mut copied = claim(2, 200, bond);
                copied.work_pubkey = pubkey(1);
                identity_cost_quotas(&gate, EPOCH, &reg, &[claim(1, 100, bond), copied]).unwrap()
            }
            // Exact claim copied, only the operator id changed.
            2 => {
                let mut copied = claim(1, 100, bond);
                copied.operator_id = 2;
                identity_cost_quotas(&gate, EPOCH, &reg, &[claim(1, 100, bond), copied]).unwrap()
            }
            // Second claim for the same operator, inflated to MAX:
            // the first valid claim stands, quota does not grow.
            3 => identity_cost_quotas(
                &gate,
                EPOCH,
                &reg,
                &[claim(1, 100, bond), claim(1, 101, u64::MAX)],
            )
            .unwrap(),
            // Ineligible front-runners copying the bond id must not
            // burn it: under-minimum, short lock, late registration.
            4..=6 => {
                let mut front = claim(2, 100, bond);
                match kind {
                    4 => front.bond_units = 999,
                    5 => front.lock_until_epoch = EPOCH,
                    _ => front.registered_epoch = EPOCH,
                }
                identity_cost_quotas(&gate, EPOCH, &reg, &[front, claim(1, 100, bond)]).unwrap()
            }
            // Revoked sibling key: its claim funds nothing.
            _ => {
                let mut reg = registry(&[1, 2]);
                reg[1].revoked_epoch = Some(EPOCH);
                identity_cost_quotas(
                    &gate,
                    EPOCH,
                    &reg,
                    &[claim(1, 100, bond), claim(2, 200, bond)],
                )
                .unwrap()
            }
        };
        let quota_total: u64 = quotas.iter().map(|&(_, q)| q).sum();
        assert!(
            quota_total <= single_quota,
            "{ctx} kind={kind}: summed quota {quota_total} > single {single_quota} {quotas:?}"
        );
        assert!(
            quotas.len() <= 1,
            "{ctx} kind={kind}: copy paid twice {quotas:?}"
        );
        if kind >= 3 {
            assert_eq!(
                quotas,
                vec![(1, single_quota)],
                "{ctx} kind={kind}: honest quota disturbed"
            );
        }
    }
}

// ---------------------------------------------------------------------
// 3. Seeded proportional-credit mutations: caps, pool, quota, replay
// ---------------------------------------------------------------------

#[test]
fn seeded_proportional_credit_mutations_respect_caps_pool_and_quota() {
    const SEED0: u64 = 0xE44_1603;
    for iter in 0..256u64 {
        let mut rng = Rng::new(SEED0.wrapping_add(iter));
        let ctx = format!("seed={SEED0:#x} iter={iter}");
        let n = rng.between(2, 7);
        let bonds: Vec<(u64, u64)> = (1..=n)
            .map(|op| {
                (
                    op,
                    *rng.pick(&[500u64, 999, 1_000, 1_500, 10_000, 33_333, 100_000]),
                )
            })
            .collect();
        let set = verified_set(&bonds);
        let pool = *rng.pick(&[0u64, 1, 3, 10_000, 999_983, u64::MAX]);
        let total_slots = *rng.pick(&[0u64, 1, 3, 17, 100, 1_000, u64::MAX]);
        let pairs: Vec<(u64, u64)> = (0..rng.between(0, 60))
            .map(|_| (rng.between(0, n + 2), rng.between(0, 50)))
            .collect();
        let a = proportional_credit_accounting(&set, EPOCH, pool, total_slots, &pairs).unwrap();

        assert_eq!(
            a.allocated_units as u128 + a.undistributed_units as u128,
            pool as u128,
            "{ctx}: pool not conserved"
        );
        for row in &a.rows {
            assert!(
                row.credit_units <= row.cap_units && row.cap_units <= pool,
                "{ctx} {row:?}"
            );
            assert!(row.quota_capped_chunks <= row.slot_quota, "{ctx} {row:?}");
            assert!(
                row.quota_capped_chunks <= row.unique_credited_chunks,
                "{ctx} {row:?}"
            );
            if row.weight == 0 {
                assert_eq!(row.credit_units, 0, "{ctx}: weightless paid {row:?}");
            }
        }

        // Unknown / zero / ineligible pair injection never moves an
        // eligible row or the allocated total.
        let mut injected = pairs.clone();
        for _ in 0..20 {
            injected.push((
                *rng.pick(&[0u64, n + 1, n + 2, u64::MAX]),
                rng.between(0, 50),
            ));
        }
        let b = proportional_credit_accounting(&set, EPOCH, pool, total_slots, &injected).unwrap();
        assert_eq!(
            b.allocated_units, a.allocated_units,
            "{ctx}: injection minted credit"
        );
        for row in a.rows.iter().filter(|r| r.weight > 0) {
            let other = b
                .rows
                .iter()
                .find(|r| r.operator_id == row.operator_id)
                .unwrap();
            assert_eq!(
                other.credit_units, row.credit_units,
                "{ctx}: eligible row moved"
            );
        }

        // Doubling the pool never lowers any cap or credit.
        let pool2 = pool.saturating_mul(2);
        let c = proportional_credit_accounting(&set, EPOCH, pool2, total_slots, &pairs).unwrap();
        for row in &a.rows {
            let other = c
                .rows
                .iter()
                .find(|r| r.operator_id == row.operator_id)
                .unwrap();
            assert!(
                other.cap_units >= row.cap_units,
                "{ctx}: cap fell as pool grew"
            );
            assert!(
                other.credit_units >= row.credit_units,
                "{ctx}: credit fell as pool grew"
            );
        }

        // Work past the quota buys nothing: saturate every eligible
        // operator, then inflate one with fresh chunks; credit,
        // caps, quota-capped counts, and allocated are unchanged
        // (only the transparent unique count grows).
        let slots2 = rng.between(0, 200);
        let mut saturated: Vec<(u64, u64)> = Vec::new();
        for entry in set.identities().iter().filter(|e| e.eligible()) {
            saturated.extend((0..220).map(|chunk| (entry.operator_id, chunk)));
        }
        if saturated.is_empty() {
            continue;
        }
        let base = proportional_credit_accounting(&set, EPOCH, pool, slots2, &saturated).unwrap();
        let inflated_op = saturated[rng.below(saturated.len() as u64) as usize].0;
        let mut inflated = saturated.clone();
        inflated.extend((1_000..1_100).map(|chunk| (inflated_op, chunk)));
        let after = proportional_credit_accounting(&set, EPOCH, pool, slots2, &inflated).unwrap();
        assert_eq!(
            after.allocated_units, base.allocated_units,
            "{ctx}: past-quota work paid"
        );
        for row in &base.rows {
            let other = after
                .rows
                .iter()
                .find(|r| r.operator_id == row.operator_id)
                .unwrap();
            assert_eq!(
                (
                    other.credit_units,
                    other.cap_units,
                    other.quota_capped_chunks
                ),
                (row.credit_units, row.cap_units, row.quota_capped_chunks),
                "{ctx}: past-quota inflation moved a row"
            );
        }
    }
}

// ---------------------------------------------------------------------
// 4. Seeded uneven Sybil splits + split audit: never beat the single cap
// ---------------------------------------------------------------------

#[test]
fn seeded_uneven_split_never_beats_single_cap_quota_or_weight() {
    const SEED0: u64 = 0xE44_1604;
    let params = IdentityCostParams::illustrative();
    for iter in 0..128u64 {
        let mut rng = Rng::new(SEED0.wrapping_add(iter));
        let ctx = format!("seed={SEED0:#x} iter={iter}");
        let budget = rng.between(0, 200_000);
        let honest_bond = *rng.pick(&[1_000u64, 10_000, 50_000]);
        let k = rng.between(2, 12);
        // Uneven partition of the budget (floors leave a remainder
        // unbonded, which only helps the single identity).
        let weights: Vec<u64> = (0..k).map(|_| rng.between(1, 100)).collect();
        let weight_sum: u64 = weights.iter().sum();
        let pieces: Vec<u64> = weights
            .iter()
            .map(|&w| ((budget as u128 * w as u128) / weight_sum as u128) as u64)
            .collect();
        assert!(
            pieces.iter().sum::<u64>() <= budget,
            "{ctx}: partition over budget"
        );

        let pool = *rng.pick(&[1u64, 10_000, 999_983, u64::MAX]);
        let total_slots = rng.between(0, 200);
        let saturate = |ops: &[u64]| -> Vec<(u64, u64)> {
            ops.iter()
                .flat_map(|&op| (0..220).map(move |chunk| (op, chunk)))
                .collect()
        };

        let single_set = verified_set(&[(1, budget), (99, honest_bond)]);
        let single = proportional_credit_accounting(
            &single_set,
            EPOCH,
            pool,
            total_slots,
            &saturate(&[1, 99]),
        )
        .unwrap();
        let single_row = single.rows.iter().find(|r| r.operator_id == 1).unwrap();

        let mut split_bonds: Vec<(u64, u64)> = pieces
            .iter()
            .enumerate()
            .map(|(i, &b)| (i as u64 + 1, b))
            .collect();
        split_bonds.push((99, honest_bond));
        let split_set = verified_set(&split_bonds);
        let split_ops: Vec<u64> = split_bonds.iter().map(|&(op, _)| op).collect();
        let split = proportional_credit_accounting(
            &split_set,
            EPOCH,
            pool,
            total_slots,
            &saturate(&split_ops),
        )
        .unwrap();
        let actor_rows: Vec<_> = split.rows.iter().filter(|r| r.operator_id != 99).collect();
        let sum = |f: &dyn Fn(&shc_core::small_operator::ProportionalCreditRow) -> u64| -> u128 {
            actor_rows.iter().map(|r| f(r) as u128).sum()
        };
        assert!(
            sum(&|r| r.weight) <= single_row.weight as u128,
            "{ctx}: split weight beat single (budget={budget} pieces={pieces:?})"
        );
        assert!(
            sum(&|r| r.slot_quota) <= single_row.slot_quota as u128,
            "{ctx}: split quota beat single"
        );
        assert!(
            sum(&|r| r.cap_units) <= single_row.cap_units as u128,
            "{ctx}: split caps beat single cap"
        );
        // Summed split credit is bounded by the single-identity
        // cap (the theorem); it is not compared to single credit,
        // which quota floors can push below its own cap.
        assert!(
            sum(&|r| r.credit_units) <= single_row.cap_units as u128,
            "{ctx}: split credit beat single cap"
        );
        assert!(
            split.allocated_units <= pool && single.allocated_units <= pool,
            "{ctx}"
        );

        // Split audit at seeded scales, including extremes.
        let audit_budget = *rng.pick(&[0u64, 999, 10_000, 1_000_000, u64::MAX]);
        let identities = *rng.pick(&[1u64, 2, 3, 10, 1_000, u64::MAX]);
        let other = *rng.pick(&[0u64, 1, 190, 100_000]);
        let audit =
            audit_split_accounting(&params, audit_budget, identities, other, pool, total_slots)
                .unwrap_or_else(|e| panic!("{ctx}: audit refused: {e}"));
        assert!(audit.weight_delta <= 0, "{ctx}: {audit:?}");
        assert!(audit.credit_cap_delta <= 0, "{ctx}: {audit:?}");
        assert!(audit.slot_quota_delta <= 0, "{ctx}: {audit:?}");
        assert!(audit.work_burned_delta >= 0, "{ctx}: {audit:?}");
        assert!(
            audit.split.total_bond_locked <= audit_budget,
            "{ctx}: {audit:?}"
        );
    }
}

// ---------------------------------------------------------------------
// 5. Seeded bound-receipt mutations: Sybil copy earns zero, honest fixed
// ---------------------------------------------------------------------

fn revealed() -> &'static RevealedSeed {
    Box::leak(Box::new(
        verify_seed_reveal(
            &hash_domain,
            &SeedCommitment {
                epoch: EPOCH,
                commitment: seed_commitment_digest(&hash_domain, EPOCH, &SEED),
                committed_slot: 10,
                registration_close_slot: 20,
            },
            EPOCH,
            SEED,
            21,
        )
        .unwrap(),
    ))
}
fn canonical_roots() -> Vec<[u8; 32]> {
    (0..NUM_CHUNKS)
        .map(|c| hash_domain(b"err4 fuzz canonical root", &[&c.to_be_bytes()]))
        .collect()
}
fn response(op: u64, chunk: u64) -> [u8; 32] {
    hash_domain(
        b"err4 fuzz private response",
        &[&op.to_be_bytes(), &chunk.to_be_bytes()],
    )
}
fn salt(op: u64, chunk: u64) -> [u8; 32] {
    hash_domain(
        b"err4 fuzz salt",
        &[&op.to_be_bytes(), &chunk.to_be_bytes()],
    )
}
fn proof_receipt(op: u64, chunk: u64) -> WorkProofReceipt {
    let mut r = WorkProofReceipt {
        version: WORK_PROOF_RECEIPT_VERSION,
        operator_id: op,
        epoch: EPOCH,
        chunk_id: chunk,
        challenge_id: derive_challenge_id(&hash_domain, &SEED, EPOCH, op, chunk),
        claimed_root: canonical_roots()[chunk as usize],
        txs_verified: 1_000,
        nonce: chunk + 1,
        signature: [0u8; 64],
    };
    resign_receipt(&mut r);
    r
}
fn resign_receipt(r: &mut WorkProofReceipt) {
    r.signature = sign_message(&key_seed(r.operator_id), &r.signing_bytes()).0;
}
fn commitment_sub(
    op: u64,
    chunk: u64,
    resp: [u8; 32],
    salt: [u8; 32],
    observed_slot: u64,
) -> RootCommitmentSubmission {
    let challenge_id = derive_challenge_id(&hash_domain, &SEED, EPOCH, op, chunk);
    let mut c = RootCommitment {
        operator_id: op,
        epoch: EPOCH,
        chunk_id: chunk,
        challenge_id,
        commitment: root_commitment_digest(
            &hash_domain,
            op,
            EPOCH,
            chunk,
            &challenge_id,
            130,
            160,
            &resp,
            &salt,
        ),
        signature: [0u8; 64],
    };
    c.signature = sign_message(&key_seed(op), &c.signing_bytes()).0;
    RootCommitmentSubmission {
        commitment: c,
        observed_slot,
    }
}
fn reveal_with(
    op: u64,
    chunk: u64,
    resp: [u8; 32],
    salt: [u8; 32],
    receipt: WorkProofReceipt,
    observed_slot: u64,
) -> BoundReveal {
    let bytes = bound_reveal_signing_bytes(
        op,
        EPOCH,
        chunk,
        &receipt.challenge_id,
        130,
        160,
        &resp,
        &salt,
        &receipt.digest(&hash_domain),
    );
    BoundReveal {
        submission: ReceiptSubmission {
            receipt,
            observed_slot,
        },
        response_root: resp,
        salt,
        signature: sign_message(&key_seed(op), &bytes).0,
    }
}
fn honest_pair(op: u64, chunk: u64) -> (RootCommitmentSubmission, BoundReveal) {
    (
        commitment_sub(op, chunk, response(op, chunk), salt(op, chunk), 120),
        reveal_with(
            op,
            chunk,
            response(op, chunk),
            salt(op, chunk),
            proof_receipt(op, chunk),
            170,
        ),
    )
}
fn run_bound(
    chunk: u64,
    commitments: &[RootCommitmentSubmission],
    reveals: &[BoundReveal],
    registry: &[WorkKeyRegistration],
    quotas: Option<&[(u64, u64)]>,
) -> shc_core::small_operator::work_proof::BoundCreditReport {
    let roots = canonical_roots();
    let context = VerifyContext {
        epoch: EPOCH,
        revealed: revealed(),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: 100,
        deadline_slot: 200,
        canonical_roots: &roots,
    };
    let challenged = [(1, chunk), (2, chunk)];
    let expected = [
        (1, chunk, response(1, chunk)),
        (2, chunk, response(2, chunk)),
    ];
    let policy = BoundChallengePolicy {
        assignment: AssignmentPolicy {
            challenged: &challenged,
            max_verified_per_operator: 4,
            replication_cap: 10,
        },
        commit_deadline_slot: 130,
        root_disclosure_slot: 160,
        expected_responses: &expected,
    };
    match quotas {
        Some(quotas) => verify_bound_credit_with_operator_quotas(
            &hash_domain,
            &verify_signature,
            &context,
            &policy,
            registry,
            commitments,
            reveals,
            quotas,
        ),
        None => shc_core::small_operator::work_proof::verify_bound_credit(
            &hash_domain,
            &verify_signature,
            &context,
            &policy,
            registry,
            commitments,
            reveals,
        ),
    }
    .unwrap()
}

#[test]
fn seeded_bound_receipt_mutations_sybil_copy_zero_honest_unchanged() {
    const SEED0: u64 = 0xE44_1605;
    // Control: both honest identities credit.
    let (c1, r1) = honest_pair(1, 3);
    let (c2, r2) = honest_pair(2, 3);
    let control = run_bound(3, &[c1, c2], &[r1, r2], &registry(&[1, 2]), None);
    assert_eq!(
        control.credited_pairs(),
        vec![(1, 3), (2, 3)],
        "{control:?}"
    );

    // 66 iterations = every mutation kind twice, seeded chunk/values.
    for iter in 0..66u64 {
        let mut rng = Rng::new(SEED0.wrapping_add(iter));
        let chunk = rng.below(NUM_CHUNKS);
        let kind = iter % 33;
        let ctx = format!("seed={SEED0:#x} iter={iter} kind={kind} chunk={chunk}");
        let (hc, hr) = honest_pair(1, chunk);
        let (ac, ar) = honest_pair(2, chunk);
        let resp1 = response(1, chunk);
        let resp2 = response(2, chunk);
        let salt1 = salt(1, chunk);
        let salt2 = salt(2, chunk);
        let mut commitments = vec![hc, ac];
        let mut reveals = vec![hr, ar];
        let mut reg = registry(&[1, 2]);
        let mut quotas: Option<Vec<(u64, u64)>> = None;

        match kind {
            // Copy the honest response (reveal only / with salt /
            // committed as own): never the attacker's expected value.
            0 => reveals[1] = reveal_with(2, chunk, resp1, salt2, proof_receipt(2, chunk), 170),
            1 => reveals[1] = reveal_with(2, chunk, resp1, salt1, proof_receipt(2, chunk), 170),
            2 => {
                commitments[1] = commitment_sub(2, chunk, resp1, salt2, 120);
                reveals[1] = reveal_with(2, chunk, resp1, salt2, proof_receipt(2, chunk), 170);
            }
            // Public/guessable values committed as the response:
            // canonical root, own challenge id, revealed seed,
            // honest salt. Copying public data is not work.
            3..=6 => {
                let public = match kind {
                    3 => canonical_roots()[chunk as usize],
                    4 => derive_challenge_id(&hash_domain, &SEED, EPOCH, 2, chunk),
                    5 => SEED,
                    _ => salt1,
                };
                commitments[1] = commitment_sub(2, chunk, public, salt2, 120);
                reveals[1] = reveal_with(2, chunk, public, salt2, proof_receipt(2, chunk), 170);
            }
            // Batch-public / predictable / zero salt hides nothing.
            // (Salt reuse across pairs is not itself rejected by
            // design: the commit-before-disclosure schedule governs
            // it and quota/cap bound the economics. A salt equal to
            // a value public before the deadline — work pubkey,
            // canonical root, commitment digest — is refused.)
            7..=9 => {
                let bad_salt = match kind {
                    7 => *rng.pick(&[
                        pubkey(1),
                        pubkey(2),
                        canonical_roots()[chunk as usize],
                        hc.commitment.commitment,
                    ]),
                    8 => {
                        let start = rng.below(256) as u8;
                        let step = rng.between(1, 255) as u8;
                        let mut s = [0u8; 32];
                        for (i, b) in s.iter_mut().enumerate() {
                            *b = start.wrapping_add((i as u8).wrapping_mul(step));
                        }
                        s
                    }
                    _ => [0u8; 32],
                };
                commitments[1] = commitment_sub(2, chunk, resp2, bad_salt, 120);
                reveals[1] = reveal_with(2, chunk, resp2, bad_salt, proof_receipt(2, chunk), 170);
            }
            10 => {
                commitments[1] = commitment_sub(2, chunk, [0u8; 32], salt2, 120);
                reveals[1] = reveal_with(2, chunk, [0u8; 32], salt2, proof_receipt(2, chunk), 170);
            }
            // Forged signatures: reveal, receipt, commitment.
            11 => reveals[1].signature[rng.below(64) as usize] ^= 1,
            12 => reveals[1].submission.receipt.signature[rng.below(64) as usize] ^= 1,
            13 => commitments[1].commitment.signature[rng.below(64) as usize] ^= 1,
            // Transplant honest commitment / reveal wholesale.
            14 => commitments[1] = hc,
            15 => reveals[1] = hr,
            // Rename the attacker receipt to the honest operator
            // without re-signing (identity transplant).
            16 => reveals[1].submission.receipt.operator_id = 1,
            // Semantically wrong but correctly re-signed receipts:
            // unassigned chunk, wrong epoch, inflated txs, flipped
            // root, copied/flipped challenge, bad version.
            17..=21 | 28 => {
                let mut receipt = proof_receipt(2, chunk);
                match kind {
                    17 => {
                        receipt.chunk_id = (chunk + 5) % NUM_CHUNKS;
                        receipt.challenge_id =
                            derive_challenge_id(&hash_domain, &SEED, EPOCH, 2, receipt.chunk_id);
                        receipt.claimed_root = canonical_roots()[receipt.chunk_id as usize];
                    }
                    18 => receipt.epoch = *rng.pick(&[EPOCH - 1, EPOCH + 1, u64::MAX]),
                    19 => receipt.txs_verified = *rng.pick(&[0u64, 999, 1_001, u64::MAX]),
                    20 => receipt.claimed_root[0] ^= 1,
                    21 => {
                        receipt.challenge_id = if rng.coin() {
                            derive_challenge_id(&hash_domain, &SEED, EPOCH, 1, chunk)
                        } else {
                            let mut c = receipt.challenge_id;
                            c[0] ^= 1;
                            c
                        }
                    }
                    _ => receipt.version = *rng.pick(&[0u16, 2, u16::MAX]),
                }
                resign_receipt(&mut receipt);
                reveals[1] = reveal_with(2, chunk, resp2, salt2, receipt, 170);
            }
            // Timing mutations: late/early commitment, early/late reveal.
            22 => commitments[1].observed_slot = *rng.pick(&[131u64, 160, u64::MAX]),
            23 => commitments[1].observed_slot = *rng.pick(&[0u64, 100]),
            24 => reveals[1].submission.observed_slot = *rng.pick(&[0u64, 159]),
            25 => reveals[1].submission.observed_slot = *rng.pick(&[201u64, u64::MAX]),
            // Commitment digest flipped but re-signed: opening fails.
            26 => {
                commitments[1].commitment.commitment[0] ^= 1;
                let c = &mut commitments[1].commitment;
                c.signature = sign_message(&key_seed(2), &c.signing_bytes()).0;
            }
            // Commitment renamed to the honest operator, not re-signed.
            27 => commitments[1].commitment.operator_id = 1,
            // Equivocation: a second, different signed timely
            // commitment for the same pair zeroes the attacker.
            29 => commitments.push(commitment_sub(2, chunk, resp2, salt(9, chunk), 121)),
            // Missing commitment entirely.
            30 => commitments.truncate(1),
            // Copied work pubkey in the registry: sibling key is
            // skipped, its receipts cannot verify as operator 2.
            31 => reg[1].work_pubkey = pubkey(1),
            // Weight-derived quota zero / absent for the attacker.
            _ => {
                quotas = Some(if rng.coin() {
                    vec![(1, 4), (2, 0)]
                } else {
                    vec![(1, 4)]
                });
            }
        }

        let report = run_bound(chunk, &commitments, &reveals, &reg, quotas.as_deref());
        assert_eq!(
            report.credited_pairs(),
            vec![(1, chunk)],
            "{ctx}: mutated Sybil copy earned credit or honest was griefed: {report:?}"
        );
        assert_eq!(report.credited, 1, "{ctx}: {report:?}");
    }

    // Ledger replay: the exact honest batch earns zero the second
    // time, and final pairs are exactly the first batch's.
    let roots = canonical_roots();
    let context = VerifyContext {
        epoch: EPOCH,
        revealed: revealed(),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: 100,
        deadline_slot: 200,
        canonical_roots: &roots,
    };
    let challenged = [(1, 3), (2, 3)];
    let expected = [(1, 3, response(1, 3)), (2, 3, response(2, 3))];
    let policy = BoundChallengePolicy {
        assignment: AssignmentPolicy {
            challenged: &challenged,
            max_verified_per_operator: 4,
            replication_cap: 10,
        },
        commit_deadline_slot: 130,
        root_disclosure_slot: 160,
        expected_responses: &expected,
    };
    let (c1, r1) = honest_pair(1, 3);
    let (c2, r2) = honest_pair(2, 3);
    let mut ledger = BoundCreditLedger::new(EPOCH);
    let first = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &context,
            &policy,
            &registry(&[1, 2]),
            &[c1, c2],
            &[r1, r2],
        )
        .unwrap();
    assert_eq!(first.credited, 2, "{first:?}");
    let replay = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &context,
            &policy,
            &registry(&[1, 2]),
            &[c1, c2],
            &[r1, r2],
        )
        .unwrap();
    assert_eq!(replay.credited, 0, "replay minted credit: {replay:?}");
    assert_eq!(replay.rejected(BoundRejection::AlreadyCredited), 2);
    assert_eq!(ledger.final_credited_pairs(), vec![(1, 3), (2, 3)]);
}

// ---------------------------------------------------------------------
// 6. Seeded signed contribution-receipt mutations under identity caps
// ---------------------------------------------------------------------

fn work_key(op: u64) -> [u8; 32] {
    hash_domain(b"err4 fuzz work key", &[&op.to_be_bytes()])
}
fn assigned_root(op: u64) -> [u8; 32] {
    hash_domain(b"err4 fuzz assigned root", &[&op.to_be_bytes()])
}
fn assignment(op: u64) -> BoundAssignment {
    BoundAssignment {
        operator_id: op,
        work_key: work_key(op),
        assigned_root: assigned_root(op),
        role: Role::ReplayVerifier,
        max_coverage_permille: 50,
        max_txs_verified: 1_000,
        max_txs_relayed: 0,
        max_txs_archived: 0,
        max_bytes_served: 0,
        max_duration_secs: 3_600,
    }
}
fn contribution_receipt(op: u64) -> WorkReceipt {
    WorkReceipt {
        receipt_id: op,
        operator_id: op,
        epoch: EPOCH,
        role: Role::ReplayVerifier,
        coverage_permille: 50,
        txs_verified: 1_000,
        txs_relayed: 0,
        txs_archived: 0,
        bytes_served: 0,
        duration_secs: 3_600,
        work_key: work_key(op),
        root_evidence: Some(RootEvidence {
            hash: assigned_root(op),
            checked_against_canonical_root: true,
        }),
    }
}
fn signed_by(signer_op: u64, receipt: WorkReceipt) -> SignedWorkReceipt {
    SignedWorkReceipt {
        signature: sign_message(&key_seed(signer_op), &receipt.signing_bytes()).0,
        receipt,
    }
}

#[test]
fn seeded_signed_contribution_mutations_zero_and_caps_hold() {
    const SEED0: u64 = 0xE44_1606;
    // Pool 1,000, caps 400 each, external pool 10,000: honest
    // credit is 400 and its external share 4,000 whether the
    // attacker is excluded before aggregation or capped to zero.
    let mut config = EpochConfig::new(EPOCH, 1_000, 3);
    config.external_payment = Some(ExternalPaymentPool {
        amount_minor_units: 10_000,
        currency_label: "USD",
    });
    let credit_of = |agg: &shc_core::contribution::BoundEpochAggregation, op: u64| {
        agg.aggregation
            .operators
            .iter()
            .find(|o| o.operator_id == op)
            .map_or(0, |o| o.credit_units)
    };
    let external_of = |agg: &shc_core::contribution::BoundEpochAggregation, op: u64| {
        agg.aggregation
            .operators
            .iter()
            .find(|o| o.operator_id == op)
            .and_then(|o| o.external_payment_if_paid_minor_units)
            .unwrap_or(0)
    };

    // Control: both honest, both capped at 400.
    let control = aggregate_epoch_bound_signed(
        &config,
        &[
            signed_by(1, contribution_receipt(1)),
            signed_by(2, contribution_receipt(2)),
        ],
        &[assignment(1), assignment(2)],
        &[(1, 400), (2, 400)],
        &[(1, pubkey(1)), (2, pubkey(2))],
        &verify_signature,
    )
    .unwrap();
    assert_eq!((credit_of(&control, 1), credit_of(&control, 2)), (400, 400));
    assert_eq!(control.aggregation.allocated_credit_units, 800);

    for iter in 0..100u64 {
        let mut rng = Rng::new(SEED0.wrapping_add(iter));
        let kind = iter % 25;
        let ctx = format!("seed={SEED0:#x} iter={iter} kind={kind}");
        let honest = signed_by(1, contribution_receipt(1));
        let mut attacker_receipt = contribution_receipt(2);
        let mut assignments = vec![assignment(1), assignment(2)];
        let mut caps = vec![(1u64, 400u64), (2, 400)];
        let mut pubkeys = vec![(1u64, pubkey(1)), (2, pubkey(2))];
        let mut extra: Vec<SignedWorkReceipt> = Vec::new();
        // Default: attacker re-signs its mutated receipt, so the
        // semantic bound (not just the signature) must stop it.
        let mut signer = 2u64;
        let mut resign = true;

        match kind {
            // Copy honest receipt, rename operator only.
            0 => {
                attacker_receipt = contribution_receipt(1);
                attacker_receipt.operator_id = 2;
                resign = false;
            }
            // Copy honest work key + root under own assignment-less pair.
            1 => {
                attacker_receipt.work_key = work_key(1);
                attacker_receipt.root_evidence = Some(RootEvidence {
                    hash: assigned_root(1),
                    checked_against_canonical_root: true,
                });
            }
            // Inflated / impossible counts past assignment maxima.
            2 => attacker_receipt.txs_verified = *rng.pick(&[1_001u64, u64::MAX]),
            3 => attacker_receipt.txs_relayed = *rng.pick(&[1u64, u64::MAX]),
            4 => attacker_receipt.txs_archived = *rng.pick(&[1u64, u64::MAX]),
            5 => attacker_receipt.bytes_served = *rng.pick(&[1u64, u64::MAX]),
            // Role swap, coverage, duration, epoch mutations.
            6 => {
                attacker_receipt.role = *rng.pick(&[
                    Role::FullValidator,
                    Role::StateDiffRelay,
                    Role::ArchiveIndexContributor,
                    Role::LightClientWatcher,
                ])
            }
            7 => attacker_receipt.coverage_permille = *rng.pick(&[0u64, 51, 1_000, u64::MAX]),
            8 => attacker_receipt.duration_secs = *rng.pick(&[0u64, 3_601, u64::MAX]),
            9 => attacker_receipt.epoch = *rng.pick(&[EPOCH - 1, EPOCH + 1, u64::MAX]),
            // Root mutations: flipped, copied honest root, missing, zero.
            10 => {
                let mut root = assigned_root(2);
                root[0] ^= 1;
                attacker_receipt.root_evidence = Some(RootEvidence {
                    hash: root,
                    checked_against_canonical_root: true,
                });
            }
            11 => {
                attacker_receipt.root_evidence = Some(RootEvidence {
                    hash: assigned_root(1),
                    checked_against_canonical_root: true,
                })
            }
            12 => attacker_receipt.root_evidence = None,
            13 => {
                attacker_receipt.root_evidence = Some(RootEvidence {
                    hash: [0u8; 32],
                    checked_against_canonical_root: true,
                })
            }
            // Work-key mutations: flipped or zero.
            14 => attacker_receipt.work_key[0] ^= 1,
            15 => attacker_receipt.work_key = [0u8; 32],
            // Signed by the honest key but naming the attacker.
            16 => signer = 1,
            // Duplicate cap entry: minimum wins, so cap is zero.
            17 => caps.push((2, 0)),
            // Absent cap: fail closed at zero.
            18 => caps.retain(|&(op, _)| op != 2),
            // Ambiguous pubkey: second key for attacker, or the
            // attacker's key also bound to a third operator.
            19 => {
                if rng.coin() {
                    pubkeys.push((2, pubkey(3)));
                } else {
                    pubkeys.push((3, pubkey(2)));
                }
            }
            // Ambiguous assignment: conflicting root for the pair.
            20 => {
                let mut conflicting = assignment(2);
                conflicting.assigned_root = assigned_root(3);
                assignments.push(conflicting);
            }
            // Same-operator duplicate receipt id over two assigned
            // work keys: both copies are skipped.
            21 => {
                let mut second_assignment = assignment(2);
                second_assignment.work_key = work_key(3);
                second_assignment.assigned_root = assigned_root(3);
                assignments.push(second_assignment);
                let mut second = contribution_receipt(2);
                second.work_key = work_key(3);
                second.root_evidence = Some(RootEvidence {
                    hash: assigned_root(3),
                    checked_against_canonical_root: true,
                });
                extra.push(signed_by(2, second));
            }
            // Zero operator / receipt-id transplant onto honest id
            // with attacker content (per-operator id scope: the
            // honest receipt must survive; attacker pair is
            // unassigned because its work key is the honest one).
            22 => attacker_receipt.operator_id = 0,
            23 => {
                attacker_receipt.receipt_id = 1;
                attacker_receipt.work_key = work_key(1);
                attacker_receipt.root_evidence = Some(RootEvidence {
                    hash: assigned_root(1),
                    checked_against_canonical_root: true,
                });
            }
            // Exact honest replay flood plus a forged attacker
            // signature: replay mints nothing.
            _ => {
                extra.extend(std::iter::repeat_n(honest, 5));
                resign = false;
            }
        }

        let mut attacker = if resign {
            signed_by(signer, attacker_receipt)
        } else {
            // Keep the original honest signature over other content.
            SignedWorkReceipt {
                receipt: attacker_receipt,
                signature: honest.signature,
            }
        };
        if kind == 24 {
            attacker.signature[rng.below(64) as usize] ^= 1;
        }
        let mut signed = vec![honest, attacker];
        signed.extend(extra);
        if rng.coin() {
            signed.reverse();
        }
        let agg = aggregate_epoch_bound_signed(
            &config,
            &signed,
            &assignments,
            &caps,
            &pubkeys,
            &verify_signature,
        )
        .unwrap_or_else(|e| panic!("{ctx}: aggregation refused whole epoch: {e}"));
        assert_eq!(
            credit_of(&agg, 2),
            0,
            "{ctx}: mutated attacker paid: {agg:?}"
        );
        assert_eq!(
            external_of(&agg, 2),
            0,
            "{ctx}: mutated attacker paid externally"
        );
        assert_eq!(
            credit_of(&agg, 1),
            400,
            "{ctx}: honest credit moved: {agg:?}"
        );
        assert_eq!(
            external_of(&agg, 1),
            4_000,
            "{ctx}: honest external share moved"
        );
        assert_eq!(
            agg.aggregation.allocated_credit_units, 400,
            "{ctx}: allocated != honest"
        );
        assert!(!agg.aggregation.unsigned_simulation_only, "{ctx}");
    }
}

// ---------------------------------------------------------------------
// 7. Overflow and invalid parameters fail closed
// ---------------------------------------------------------------------

#[test]
fn overflow_and_invalid_params_fail_closed_seeded_extremes() {
    const SEED0: u64 = 0xE44_1607;
    let params = IdentityCostParams::illustrative();
    let verifier = |_: &IdentityRegistration, _: u64| true;

    // Seeded parameter mutations: every free-identity / impossible
    // parameter set is refused whole by the verified gate.
    for iter in 0..64u64 {
        let mut rng = Rng::new(SEED0.wrapping_add(iter));
        let mut mutated = params;
        match rng.below(10) {
            0 => mutated.min_bond_units = 0,
            1 => mutated.bond_unit_units = 0,
            2 => mutated.work_proof_units_per_identity_epoch = 0,
            3 => mutated.bond_lock_epochs = *rng.pick(&[0u64, 1]),
            4 => mutated.slash_bps_on_fake = *rng.pick(&[0u64, 1, 10_001, u64::MAX]),
            5 => mutated.capital_cost_bps_per_epoch = *rng.pick(&[10_001u64, u64::MAX]),
            6 => mutated.credited_receipts_per_weight_unit_epoch = 0,
            7 => mutated.max_total_weight = 0,
            // Slashable fraction that floors to zero at minimum bond.
            8 => {
                mutated.min_bond_units = 100;
                mutated.slash_bps_on_fake = 99;
            }
            _ => mutated.bond_lock_epochs = 1,
        }
        assert!(
            verify_identity_set(&mutated, &[registration(1, 10_000)], EPOCH, &verifier).is_err(),
            "seed={SEED0:#x} iter={iter}: invalid params accepted: {mutated:?}"
        );
    }
    // Claims-only evaluation also refuses structurally invalid
    // params (zero bond unit would divide by zero).
    let mut zero_unit = params;
    zero_unit.bond_unit_units = 0;
    assert!(evaluate_registrations(&zero_unit, &[registration(1, 10_000)], EPOCH).is_err());
    assert_eq!(bond_weight(&zero_unit, u64::MAX), 0);
    assert_eq!(bond_weight(&params, u64::MAX), u64::MAX / 100);
    let mut zero_min = params;
    zero_min.min_bond_units = 0;
    assert_eq!(max_identities_for_bond_budget(&zero_min, u64::MAX), 0);

    // Checked arithmetic: overflow is an error, never a wrap.
    assert!(bond_needed_for_weight(&params, u64::MAX).is_err());
    assert_eq!(
        bond_needed_for_weight(&params, 0).unwrap(),
        params.min_bond_units
    );
    assert!(weight_needed_for_share_permille(1_000, 190).is_err());
    assert!(weight_needed_for_share_permille(999, u64::MAX).is_err());
    assert_eq!(weight_needed_for_share_permille(0, u64::MAX).unwrap(), 0);
    assert!(split_scenario(&params, u64::MAX, 1, u64::MAX, u64::MAX, u64::MAX).is_err());
    assert!(split_scenario(&params, 10_000, 0, 190, 10_000, 100).is_err());
    assert!(audit_split_accounting(&params, 10_000, 0, 190, 10_000, 100).is_err());

    // Cap/quota clamping at extremes: inconsistent weight above
    // the total can never cap above the pool or quota above slots.
    assert_eq!(credit_cap_units(u64::MAX, u64::MAX, 1), u64::MAX);
    assert_eq!(credit_cap_units(u64::MAX, 1, u64::MAX), 1);
    assert_eq!(credit_cap_units(u64::MAX, 0, u64::MAX), 0);
    assert_eq!(credit_cap_units(u64::MAX, u64::MAX, 0), 0);
    let mut fast = params;
    fast.credited_receipts_per_weight_unit_epoch = u64::MAX;
    assert_eq!(slot_quota(&fast, u64::MAX, u64::MAX, 1), u64::MAX);
    assert_eq!(slot_quota(&fast, u64::MAX, 0, 1), 0);
    assert_eq!(slot_quota(&fast, u64::MAX, 1, 0), 0);

    // Proportional accounting at pool/slot extremes is exact:
    // two equal weights, pool MAX, quota rate-capped at 200 each.
    let set = verified_set(&[(1, 10_000), (2, 10_000)]);
    let pairs: Vec<(u64, u64)> = [1u64, 2]
        .iter()
        .flat_map(|&op| (0..300).map(move |chunk| (op, chunk)))
        .collect();
    let a = proportional_credit_accounting(&set, EPOCH, u64::MAX, u64::MAX, &pairs).unwrap();
    assert_eq!(a.allocated_units, u64::MAX - 1);
    assert_eq!(a.undistributed_units, 1);
    for row in &a.rows {
        assert_eq!(row.quota_capped_chunks, 200);
        assert_eq!(row.credit_units, u64::MAX / 2);
    }

    // Coverage denominator/config errors fail closed.
    assert!(coverage_accounting(&set, EPOCH, 0, 1, &[]).is_err());
    assert!(coverage_accounting(&set, EPOCH, 100_001, 1, &[]).is_err());
    assert!(coverage_accounting(&set, EPOCH, 10, 0, &[]).is_err());
    assert!(coverage_accounting(&set, EPOCH, 10, 1, &[(1, 10)]).is_err());
    assert!(coverage_accounting(&set, EPOCH + 1, 10, 1, &[]).is_err());

    // Identity-cost gate: invalid gate refused; epoch-MAX lock
    // arithmetic saturates instead of wrapping.
    let reg = registry(&[1]);
    for gate in [
        IdentityCostGate {
            min_bond_units: 0,
            bond_units_per_credit_slot: 500,
            required_lock_until_epoch: EPOCH + 2,
        },
        IdentityCostGate {
            min_bond_units: 1_000,
            bond_units_per_credit_slot: 0,
            required_lock_until_epoch: EPOCH + 2,
        },
    ] {
        assert!(
            identity_cost_quotas(&gate, EPOCH, &reg, &[]).is_err(),
            "{gate:?}"
        );
    }
    let gate = IdentityCostGate {
        min_bond_units: 1_000,
        bond_units_per_credit_slot: 500,
        required_lock_until_epoch: u64::MAX,
    };
    let claim = IdentityCostClaim {
        operator_id: 1,
        bond_id: 100,
        bond_units: u64::MAX,
        work_pubkey: pubkey(1),
        registered_epoch: u64::MAX - 1,
        lock_until_epoch: u64::MAX,
    };
    // Registry key registered at EPOCH-1 is valid before MAX epoch.
    assert_eq!(
        identity_cost_quotas(&gate, u64::MAX, &reg, &[claim]).unwrap(),
        vec![(1, u64::MAX / 500)]
    );

    // Hand-built evaluated entries through capped credit: repeated
    // operator entries aggregate to one row, unknown/zero-weight
    // earn zero, and summed credit never exceeds the pool even
    // with MAX weights and saturating chunk counts.
    let evaluated = vec![
        EvaluatedIdentity {
            operator_id: 1,
            bond_units: u64::MAX,
            weight: u64::MAX,
            reasons: Vec::new(),
            epoch_cost_units: 0,
            slashable_units: 0,
        },
        EvaluatedIdentity {
            operator_id: 2,
            bond_units: u64::MAX,
            weight: u64::MAX,
            reasons: vec![Ineligibility::UnverifiedClaim],
            epoch_cost_units: 0,
            slashable_units: 0,
        },
    ];
    let allocations = allocate_capped_credit(
        u64::MAX,
        &evaluated,
        &[(1, u64::MAX), (1, u64::MAX), (2, u64::MAX), (99, u64::MAX)],
    );
    assert_eq!(allocations.len(), 3);
    let allocated: u128 = allocations.iter().map(|a| a.credit_units as u128).sum();
    assert!(
        allocated <= u64::MAX as u128,
        "capped credit over pool: {allocations:?}"
    );
    for alloc in &allocations {
        assert!(alloc.credit_units <= alloc.cap_units);
        if alloc.operator_id != 1 {
            assert_eq!(alloc.credit_units, 0, "ineligible/unknown paid: {alloc:?}");
        }
    }

    // Receipt score overflow is an error; unchecked evidence
    // scores zero without validating (never a positive score).
    // One u64*u64 term always fits u128, so overflow needs two
    // MAX-scale terms summed (validator verified + relayed).
    let mut config = EpochConfig::new(EPOCH, 100, 3);
    config.weights.per_verified_tx = u64::MAX;
    config.weights.per_relayed_tx = u64::MAX;
    config.max_txs_per_receipt = u64::MAX;
    config.max_verified_txs_per_sec = u64::MAX;
    let mut receipt = contribution_receipt(1);
    receipt.role = Role::FullValidator;
    receipt.coverage_permille = 1_000;
    receipt.txs_verified = u64::MAX;
    receipt.txs_relayed = u64::MAX;
    receipt.duration_secs = config.max_duration_secs;
    assert!(receipt_score(&config, &receipt).is_err());
    receipt.root_evidence = Some(RootEvidence {
        hash: assigned_root(1),
        checked_against_canonical_root: false,
    });
    assert_eq!(receipt_score(&config, &receipt).unwrap(), 0);

    // Quota carry: exact cumulative proportional share over
    // epochs, replay/older epoch mints nothing, and a parameter
    // change resets the remainder instead of minting under it.
    let mut rng = Rng::new(SEED0);
    for _ in 0..64 {
        let weight = rng.between(1, 50);
        let total = weight + rng.between(0, 200);
        let slots = rng.between(1, 100);
        let epochs = rng.between(1, 40);
        let mut carry = QuotaCarry::new();
        let mut paid: u128 = 0;
        for epoch in 1..=epochs {
            paid += carry.advance_for_epoch(epoch, slots, weight, total) as u128;
            assert_eq!(
                carry.advance_for_epoch(epoch, slots, weight, total),
                0,
                "same-epoch carry replay minted slots"
            );
        }
        assert_eq!(
            paid,
            (epochs as u128 * slots as u128 * weight as u128) / total as u128,
            "carry cumulative share inexact"
        );
        assert_eq!(carry.advance_for_epoch(1, slots, weight, total), 0);
    }
    let mut carry = QuotaCarry::new();
    assert_eq!(carry.advance_for_epoch(1, 3, 1, 10), 0);
    assert_eq!(carry.advance_for_epoch(2, 3, 1, 10), 0);
    // Remainder is 6; under doubled weight it would pay 1 if kept.
    assert_eq!(carry.advance_for_epoch(3, 3, 2, 10), 0);
    assert_eq!(carry.advance_for_epoch(3, 3, 1, 10), 0);
}
