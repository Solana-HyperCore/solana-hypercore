#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Devnet-operator credit hardening, end to end on deterministic
//! local fixtures (this is NOT a live devnet run and claims no
//! validator execution): verified-identity gate -> registry
//! composition check -> per-operator weight quotas -> bound
//! commit-reveal credit ledger -> finalization after equivocation
//! -> pair-based credit allocation -> signed bound contribution
//! aggregation. Real established crypto only (SHA-256
//! `hash_domain`, strict Ed25519 via `auth`). Accounting only:
//! no token, no payout promise, no vote, no equal-validator status.
//!
//! Simple example: operator 1 bonds 10,000 units, operator 2 bonds
//! the 1,000 minimum, operator 3 bonds nothing. Operator 3's work
//! key must not even enter the registry, operator 2 must not occupy
//! as many credited slots as operator 1, and a copied/shared/public
//! answer must earn exactly zero for everyone.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::contribution::{
    BoundAssignment, EpochConfig, RootEvidence, SignedWorkReceipt, WorkReceipt,
    aggregate_epoch_bound_signed, bound_work_key,
};
use shc_core::hash::hash_domain;
use shc_core::small_operator::Role;
use shc_core::small_operator::check_bound_registry;
use shc_core::small_operator::identity::{
    IdentityCostParams, IdentityRegistration, QuotaCarry, allocate_bound_credit_for_pairs_at_epoch,
    verify_identity_set,
};
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundCreditLedger, BoundRejection, BoundReveal,
    ReceiptLedger, ReceiptRejection, ReceiptSubmission, RevealedSeed, RootCommitment,
    RootCommitmentSubmission, SeedCommitment, VerifyContext, WORK_PROOF_RECEIPT_VERSION,
    WorkKeyRegistration, WorkProofReceipt, bound_reveal_signing_bytes, derive_challenge_id,
    root_commitment_digest, seed_commitment_digest, verify_bound_credit, verify_seed_reveal,
};

const EPOCH: u64 = 5;
const SEED: [u8; 32] = [7u8; 32];

fn revealed_seed() -> RevealedSeed {
    let commitment = SeedCommitment {
        epoch: EPOCH,
        commitment: seed_commitment_digest(&hash_domain, EPOCH, &SEED),
        committed_slot: 10,
        registration_close_slot: 20,
    };
    verify_seed_reveal(&hash_domain, &commitment, EPOCH, SEED, 21).unwrap()
}
const NUM_CHUNKS: u64 = 10;
const ISSUED: u64 = 100;
const COMMIT_DEADLINE: u64 = 130;
const DISCLOSURE: u64 = 160;
const DEADLINE: u64 = 200;
const SALT: [u8; 32] = *b"salt-fixture-0123456789abcdef012";

fn key_seed(operator_id: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[24..].copy_from_slice(&operator_id.to_be_bytes());
    seed[0] = 0xA5;
    seed
}

fn pubkey(operator_id: u64) -> [u8; 32] {
    sign_message(&key_seed(operator_id), b"pubkey probe").1
}

fn registry(operators: &[u64]) -> Vec<WorkKeyRegistration> {
    operators
        .iter()
        .map(|&operator_id| WorkKeyRegistration {
            operator_id,
            work_pubkey: pubkey(operator_id),
            registered_epoch: EPOCH - 1,
            revoked_epoch: None,
        })
        .collect()
}

fn roots() -> Vec<[u8; 32]> {
    (0..NUM_CHUNKS)
        .map(|chunk| hash_domain(b"test canonical root", &[&chunk.to_be_bytes()]))
        .collect()
}

fn response(operator_id: u64, chunk_id: u64) -> [u8; 32] {
    hash_domain(
        b"test private response",
        &[&operator_id.to_be_bytes(), &chunk_id.to_be_bytes()],
    )
}

fn receipt(operator_id: u64, chunk_id: u64, nonce: u64) -> WorkProofReceipt {
    let mut receipt = WorkProofReceipt {
        version: WORK_PROOF_RECEIPT_VERSION,
        operator_id,
        epoch: EPOCH,
        chunk_id,
        challenge_id: derive_challenge_id(&hash_domain, &SEED, EPOCH, operator_id, chunk_id),
        claimed_root: roots()[chunk_id as usize],
        txs_verified: 1_000,
        nonce,
        signature: [0u8; 64],
    };
    receipt.signature = sign_message(&key_seed(operator_id), &receipt.signing_bytes()).0;
    receipt
}

fn commitment(
    operator_id: u64,
    chunk_id: u64,
    response_root: [u8; 32],
    salt: [u8; 32],
) -> RootCommitmentSubmission {
    let challenge_id = derive_challenge_id(&hash_domain, &SEED, EPOCH, operator_id, chunk_id);
    let mut commitment = RootCommitment {
        operator_id,
        epoch: EPOCH,
        chunk_id,
        challenge_id,
        commitment: root_commitment_digest(
            &hash_domain,
            operator_id,
            EPOCH,
            chunk_id,
            &challenge_id,
            COMMIT_DEADLINE,
            DISCLOSURE,
            &response_root,
            &salt,
        ),
        signature: [0u8; 64],
    };
    commitment.signature = sign_message(&key_seed(operator_id), &commitment.signing_bytes()).0;
    RootCommitmentSubmission {
        commitment,
        observed_slot: 120,
    }
}

fn reveal(
    operator_id: u64,
    chunk_id: u64,
    nonce: u64,
    response_root: [u8; 32],
    salt: [u8; 32],
) -> BoundReveal {
    let receipt = receipt(operator_id, chunk_id, nonce);
    let bytes = bound_reveal_signing_bytes(
        operator_id,
        EPOCH,
        chunk_id,
        &receipt.challenge_id,
        COMMIT_DEADLINE,
        DISCLOSURE,
        &response_root,
        &salt,
        &receipt.digest(&hash_domain),
    );
    BoundReveal {
        submission: ReceiptSubmission {
            receipt,
            observed_slot: 170,
        },
        response_root,
        salt,
        signature: sign_message(&key_seed(operator_id), &bytes).0,
    }
}

fn honest(operator_id: u64, chunk_id: u64, nonce: u64) -> (RootCommitmentSubmission, BoundReveal) {
    (
        commitment(operator_id, chunk_id, response(operator_id, chunk_id), SALT),
        reveal(
            operator_id,
            chunk_id,
            nonce,
            response(operator_id, chunk_id),
            SALT,
        ),
    )
}

fn registration(operator_id: u64, bond_units: u64) -> IdentityRegistration {
    let mut digest = [0u8; 32];
    digest[24..].copy_from_slice(&operator_id.to_be_bytes());
    digest[0] = 0xB0;
    IdentityRegistration {
        operator_id,
        bond_id: 10_000 + operator_id,
        bond_units,
        work_proof_units: 50,
        work_proof_digest: digest,
        registered_epoch: EPOCH - 1,
        lock_until_epoch: EPOCH + 1,
    }
}

/// Operator 1: weight 100. Operator 2: weight 10 (minimum bond).
/// Operator 3: registered claim, verifier rejects it (unbonded).
fn identity_set() -> shc_core::small_operator::identity::VerifiedIdentitySet {
    let params = IdentityCostParams::illustrative();
    let regs = [
        registration(1, 10_000),
        registration(2, 1_000),
        registration(3, 10_000),
    ];
    let verifier = |reg: &IdentityRegistration, _epoch: u64| reg.operator_id != 3;
    verify_identity_set(&params, &regs, EPOCH, &verifier).unwrap()
}

fn context<'a>(roots: &'a [[u8; 32]]) -> VerifyContext<'a> {
    VerifyContext {
        epoch: EPOCH,
        revealed: Box::leak(Box::new(revealed_seed())),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: ISSUED,
        deadline_slot: DEADLINE,
        canonical_roots: roots,
    }
}

fn policy<'a>(
    challenged: &'a [(u64, u64)],
    expected: &'a [(u64, u64, [u8; 32])],
) -> BoundChallengePolicy<'a> {
    BoundChallengePolicy {
        assignment: AssignmentPolicy {
            challenged,
            // Uniform policy quota is deliberately generous: the
            // per-operator weight quotas must be what binds.
            max_verified_per_operator: 10,
            replication_cap: 10,
        },
        commit_deadline_slot: COMMIT_DEADLINE,
        root_disclosure_slot: DISCLOSURE,
        expected_responses: expected,
    }
}

#[test]
fn registry_must_match_verified_bonded_identities() {
    let set = identity_set();
    assert_eq!(set.weight_of(1), 100);
    assert_eq!(set.weight_of(2), 10);
    assert_eq!(set.weight_of(3), 0);
    assert_eq!(
        check_bound_registry(&set, EPOCH, &registry(&[1, 2])).unwrap(),
        vec![1, 2]
    );
    // Unbonded operator 3's key cannot enter bound credit at all.
    assert!(check_bound_registry(&set, EPOCH, &registry(&[1, 2, 3])).is_err());
    // Stale identity set grants nothing in another epoch.
    assert!(check_bound_registry(&set, EPOCH + 1, &registry(&[1, 2])).is_err());
    // One work key serving two operator ids is refused.
    let mut dup_key = registry(&[1, 2]);
    dup_key[1].work_pubkey = pubkey(1);
    assert!(check_bound_registry(&set, EPOCH, &dup_key).is_err());
    // Revoked-for-this-epoch key is refused.
    let mut revoked = registry(&[1, 2]);
    revoked[1].revoked_epoch = Some(EPOCH);
    assert!(check_bound_registry(&set, EPOCH, &revoked).is_err());
}

#[test]
fn per_operator_weight_quota_binds_bound_credit() {
    let set = identity_set();
    // 11 total slots: operator 1 quota 10, operator 2 quota 1,
    // operator 3 absent (quota zero, fail closed).
    let quotas = set.operator_quotas_epoch(EPOCH, 11).unwrap();
    assert_eq!(quotas, vec![(1, 10), (2, 1)]);
    assert!(set.operator_quotas_epoch(EPOCH + 1, 11).is_none());

    let challenged = [(1, 3), (2, 0), (2, 1), (2, 2), (3, 4)];
    let expected: Vec<(u64, u64, [u8; 32])> = challenged
        .iter()
        .map(|&(op, chunk)| (op, chunk, response(op, chunk)))
        .collect();
    let mut commitments = Vec::new();
    let mut reveals = Vec::new();
    for (i, &(op, chunk)) in challenged.iter().enumerate() {
        let (c, r) = honest(op, chunk, i as u64 + 1);
        commitments.push(c);
        reveals.push(r);
    }
    let roots = roots();
    let mut ledger = BoundCreditLedger::new(EPOCH);
    let report = ledger
        .verify_batch_with_operator_quotas(
            &hash_domain,
            &verify_signature,
            &context(&roots),
            &policy(&challenged, &expected),
            &registry(&[1, 2, 3]),
            &commitments,
            &reveals,
            &quotas,
        )
        .unwrap();
    // Operator 1 credits 1, minimum-bond operator 2 credits only
    // its weight quota of 1 despite 3 honest reveals, unbonded
    // operator 3 credits 0.
    assert_eq!(report.credited, 2, "{report:?}");
    assert_eq!(
        report.rejected(BoundRejection::Receipt(ReceiptRejection::QuotaExceeded)),
        3
    );
    let final_pairs = ledger.final_credited_pairs();
    assert_eq!(final_pairs.len(), 2);
    assert!(final_pairs.contains(&(1, 3)));
    assert_eq!(final_pairs.iter().filter(|&&(op, _)| op == 2).count(), 1);

    // Changing quotas mid-epoch is a binding change: refused.
    let changed = ledger.verify_batch_with_operator_quotas(
        &hash_domain,
        &verify_signature,
        &context(&roots),
        &policy(&challenged, &expected),
        &registry(&[1, 2, 3]),
        &[],
        &[],
        &[(1, 10), (2, 10)],
    );
    assert!(changed.is_err());
}

#[test]
fn degenerate_expected_responses_and_predictable_salt_earn_zero() {
    let roots = roots();
    let run = |challenged: &[(u64, u64)],
               expected: &[(u64, u64, [u8; 32])],
               commitments: &[RootCommitmentSubmission],
               reveals: &[BoundReveal]| {
        verify_bound_credit(
            &hash_domain,
            &verify_signature,
            &context(&roots),
            &policy(challenged, expected),
            &registry(&[1, 2]),
            commitments,
            reveals,
        )
        .unwrap()
    };

    // Same expected response provisioned across different chunks:
    // one execution/leak satisfies both pairs, both earn zero.
    let shared = response(1, 0);
    let report = run(
        &[(1, 0), (2, 1)],
        &[(1, 0, shared), (2, 1, shared)],
        &[
            commitment(1, 0, shared, SALT),
            commitment(2, 1, shared, SALT),
        ],
        &[reveal(1, 0, 1, shared, SALT), reveal(2, 1, 1, shared, SALT)],
    );
    assert_eq!(report.credited, 0);
    assert_eq!(report.rejected(BoundRejection::SharedExpectedResponse), 2);

    // Another chunk's public canonical root as the "private" answer.
    let report = run(
        &[(1, 0)],
        &[(1, 0, roots[1])],
        &[commitment(1, 0, roots[1], SALT)],
        &[reveal(1, 0, 1, roots[1], SALT)],
    );
    assert_eq!(report.credited, 0);
    assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);

    // The revealed seed, and the derivable challenge id, likewise.
    for public in [SEED, derive_challenge_id(&hash_domain, &SEED, EPOCH, 1, 0)] {
        let report = run(
            &[(1, 0)],
            &[(1, 0, public)],
            &[commitment(1, 0, public, SALT)],
            &[reveal(1, 0, 1, public, SALT)],
        );
        assert_eq!(report.credited, 0);
        assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);
    }

    // Salt equal to the response: commitment hides nothing.
    let resp = response(1, 0);
    let report = run(
        &[(1, 0)],
        &[(1, 0, resp)],
        &[commitment(1, 0, resp, resp)],
        &[reveal(1, 0, 1, resp, resp)],
    );
    assert_eq!(report.credited, 0);
    assert_eq!(report.rejected(BoundRejection::PredictableSalt), 1);
    assert!(BoundRejection::PredictableSalt.is_attributable());
}

#[test]
fn later_equivocation_removes_final_credit() {
    let roots = roots();
    let challenged = [(1, 3)];
    let expected = [(1, 3, response(1, 3))];
    let (c, r) = honest(1, 3, 1);
    let mut ledger = BoundCreditLedger::new(EPOCH);
    let first = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &context(&roots),
            &policy(&challenged, &expected),
            &registry(&[1]),
            &[c],
            &[r],
        )
        .unwrap();
    assert_eq!(first.credited, 1);
    assert_eq!(ledger.final_credited_pairs(), vec![(1, 3)]);

    // A second, different signed commitment for the same pair
    // arrives later (no reveal): final credit is removed even
    // though the earlier batch reported it credited.
    let equivocating = commitment(1, 3, response(1, 3), [0x44; 32]);
    let second = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &context(&roots),
            &policy(&challenged, &expected),
            &registry(&[1]),
            &[equivocating],
            &[],
        )
        .unwrap();
    assert_eq!(second.credited, 0);
    assert!(ledger.is_equivocated_pair(1, 3));
    assert_eq!(ledger.credited_pairs(), 1, "raw count is not final credit");
    assert!(ledger.final_credited_pairs().is_empty());

    // Same finalization rule on the plain receipt ledger:
    // nonce-reuse equivocation in a later batch removes the
    // operator's earlier credited work from the final set.
    let mut receipts = ReceiptLedger::new(EPOCH);
    let assignment = AssignmentPolicy {
        challenged: &[(1, 3), (1, 4)],
        max_verified_per_operator: 10,
        replication_cap: 10,
    };
    let sub = |chunk: u64| ReceiptSubmission {
        receipt: receipt(1, chunk, 1),
        observed_slot: 150,
    };
    let first = receipts
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &context(&roots),
            &assignment,
            &registry(&[1]),
            &[sub(3)],
        )
        .unwrap();
    assert_eq!(first.verified, 1);
    assert_eq!(receipts.final_credited_work(), vec![(1, 3)]);
    let second = receipts
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &context(&roots),
            &assignment,
            &registry(&[1]),
            &[sub(4)],
        )
        .unwrap();
    assert_eq!(second.verified, 0);
    assert!(receipts.is_equivocated(1));
    assert!(receipts.final_credited_work().is_empty());
}

#[test]
fn pair_based_allocation_dedups_and_epoch_checks() {
    let set = identity_set();
    let pairs = [(1, 0), (1, 0), (1, 1), (2, 0), (3, 0)];
    let alloc = allocate_bound_credit_for_pairs_at_epoch(EPOCH, 11_000, 110, &set, &pairs);
    let credit = |op: u64| {
        alloc
            .iter()
            .find(|a| a.operator_id == op)
            .unwrap()
            .credit_units
    };
    // Unique chunks counted here (operator 1: 2, not 3); caps bind
    // operator 2; unbonded operator 3 gets exactly zero.
    assert_eq!(credit(1), 7_333);
    assert_eq!(credit(2), 1_000);
    assert_eq!(credit(3), 0);
    // Replaying the pair list cannot multiply credit.
    let mut replayed = pairs.to_vec();
    replayed.extend_from_slice(&pairs);
    assert_eq!(
        allocate_bound_credit_for_pairs_at_epoch(EPOCH, 11_000, 110, &set, &replayed),
        alloc
    );
    // Stale epoch allocates nothing.
    assert!(
        allocate_bound_credit_for_pairs_at_epoch(EPOCH + 1, 11_000, 110, &set, &pairs).is_empty()
    );

    // Split quotas never exceed the single-identity quota.
    let params = IdentityCostParams::illustrative();
    let all = |_: &IdentityRegistration, _: u64| true;
    let single = verify_identity_set(
        &params,
        &[registration(100, 10_000), registration(200, 10_000)],
        EPOCH,
        &all,
    )
    .unwrap();
    let mut split_regs: Vec<IdentityRegistration> =
        (0..10).map(|i| registration(100 + i, 1_000)).collect();
    split_regs.push(registration(200, 10_000));
    let split = verify_identity_set(&params, &split_regs, EPOCH, &all).unwrap();
    let single_quota: u64 = single
        .operator_quotas_epoch(EPOCH, 100)
        .unwrap()
        .iter()
        .filter(|&&(op, _)| op == 100)
        .map(|&(_, q)| q)
        .sum();
    let split_quota: u64 = split
        .operator_quotas_epoch(EPOCH, 100)
        .unwrap()
        .iter()
        .filter(|&&(op, _)| (100..110).contains(&op))
        .map(|&(_, q)| q)
        .sum();
    assert!(
        split_quota <= single_quota,
        "{split_quota} <= {single_quota}"
    );
}

#[test]
fn quota_carry_pays_once_per_epoch() {
    // Weight 1 of 1,000, 100 slots/epoch: exactly 1 slot per 10
    // epochs, and replaying an epoch mints nothing.
    let mut carry = QuotaCarry::new();
    let mut total = 0;
    for epoch in 1..=10u64 {
        total += carry.advance_for_epoch(epoch, 100, 1, 1_000);
        assert_eq!(carry.advance_for_epoch(epoch, 100, 1, 1_000), 0);
    }
    assert_eq!(total, 1);
    assert_eq!(carry.advance_for_epoch(5, 100, 1, 1_000), 0);
}

#[test]
fn signed_bound_contribution_ties_to_credited_challenge() {
    let set = identity_set();
    let roots = roots();
    let challenge = derive_challenge_id(&hash_domain, &SEED, EPOCH, 1, 3);
    let work_key = bound_work_key(EPOCH, 3, &challenge);
    // Work key is bound to epoch + chunk + challenge.
    assert_eq!(work_key, bound_work_key(EPOCH, 3, &challenge));
    assert_ne!(work_key, bound_work_key(EPOCH + 1, 3, &challenge));
    assert_ne!(work_key, bound_work_key(EPOCH, 4, &challenge));
    assert_ne!(work_key, bound_work_key(EPOCH, 3, &[9u8; 32]));

    let assignment = |operator_id: u64, key: [u8; 32], root: [u8; 32]| BoundAssignment {
        operator_id,
        work_key: key,
        assigned_root: root,
        role: Role::ReplayVerifier,
        max_coverage_permille: 1_000,
        max_txs_verified: 1_000,
        max_txs_relayed: 0,
        max_txs_archived: 0,
        max_bytes_served: 0,
        max_duration_secs: 3_600,
    };
    let mk = |id: u64, op: u64, key: [u8; 32], txs: u64, evidence: [u8; 32]| {
        let receipt = WorkReceipt {
            receipt_id: id,
            operator_id: op,
            epoch: EPOCH,
            role: Role::ReplayVerifier,
            coverage_permille: 100,
            txs_verified: txs,
            txs_relayed: 0,
            txs_archived: 0,
            bytes_served: 0,
            duration_secs: 60,
            work_key: key,
            root_evidence: Some(RootEvidence {
                hash: evidence,
                checked_against_canonical_root: false,
            }),
        };
        SignedWorkReceipt {
            signature: sign_message(&key_seed(op), &receipt.signing_bytes()).0,
            receipt,
        }
    };
    let config = EpochConfig::new(EPOCH, 1_000, 10);
    let caps = set.credit_caps_epoch(EPOCH, 1_000).unwrap();
    assert_eq!(caps, vec![(1, 909), (2, 90)]);
    let report = aggregate_epoch_bound_signed(
        &config,
        &[
            mk(1, 1, work_key, 1_000, roots[3]),    // honest credited work
            mk(2, 1, [0xEE; 32], 1_000, roots[3]),  // invented work key
            mk(3, 2, [0xDD; 32], 1_000, [0u8; 32]), // zero-root assignment
            mk(4, 1, work_key, 1_001, roots[3]),    // inflated past assignment
        ],
        &[
            assignment(1, work_key, roots[3]),
            assignment(2, [0xDD; 32], [0u8; 32]),
        ],
        &caps,
        &[(1, pubkey(1)), (2, pubkey(2))],
        &verify_signature,
    )
    .unwrap();
    assert_eq!(report.receipts_zero_credit_unassigned, 3);
    // Sole honest score takes the pool, then the identity cap binds:
    // 909 allocated, 91 capped and undistributed.
    assert_eq!(report.aggregation.allocated_credit_units, 909);
    assert_eq!(report.credit_capped_units, 91);

    // Adversarial input size is refused, not processed unbounded.
    let huge_caps: Vec<(u64, u64)> = (0..10_001u64).map(|i| (i + 1, 1)).collect();
    assert!(
        aggregate_epoch_bound_signed(&config, &[], &[], &huge_caps, &[], &verify_signature)
            .is_err()
    );
}
