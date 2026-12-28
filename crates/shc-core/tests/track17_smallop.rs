//! Small-operator copy-the-root / Sybil / identity-cost.
//! Credit only for proven work: bound private-input response,
//! committed before disclosure, under weight-derived quotas.
//! Accounting only: no token, no payout promise.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::hash::hash_domain;
use shc_core::small_operator::identity::{
    EvaluatedIdentity, IdentityCostParams, IdentityRegistration, Ineligibility, QuotaCarry,
    WeightedAssignmentConfig, assign_weighted_chunks, total_weight,
};
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundRejection, BoundReveal, ReceiptLedger,
    ReceiptSubmission, RevealedSeed, RootCommitment, RootCommitmentSubmission, SeedCommitment,
    VerifyContext, WORK_PROOF_RECEIPT_VERSION, WorkKeyRegistration, WorkProofReceipt,
    bound_reveal_signing_bytes, derive_challenge_id, root_commitment_digest,
    seed_commitment_digest, verify_bound_credit, verify_bound_credit_with_operator_quotas,
    verify_seed_reveal,
};

const EPOCH: u64 = 5;
const SEED: [u8; 32] = [7u8; 32];
const NUM_CHUNKS: u64 = 10;
const SALT: [u8; 32] = *b"salt-fixture-9f3k7q2wz8x4v6n1p3q";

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
fn key_seed(op: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[24..].copy_from_slice(&op.to_be_bytes());
    s[0] = 0xA5;
    s
}
fn registry(ops: &[u64]) -> Vec<WorkKeyRegistration> {
    ops.iter()
        .map(|&op| WorkKeyRegistration {
            operator_id: op,
            work_pubkey: sign_message(&key_seed(op), b"pubkey probe").1,
            registered_epoch: EPOCH - 1,
            revoked_epoch: None,
        })
        .collect()
}
fn roots() -> Vec<[u8; 32]> {
    (0..NUM_CHUNKS)
        .map(|c| hash_domain(b"test canonical root", &[&c.to_be_bytes()]))
        .collect()
}
fn response(op: u64, chunk: u64) -> [u8; 32] {
    hash_domain(
        b"test private response",
        &[&op.to_be_bytes(), &chunk.to_be_bytes()],
    )
}
fn receipt(op: u64, chunk: u64, nonce: u64) -> WorkProofReceipt {
    let mut r = WorkProofReceipt {
        version: WORK_PROOF_RECEIPT_VERSION,
        operator_id: op,
        epoch: EPOCH,
        chunk_id: chunk,
        challenge_id: derive_challenge_id(&hash_domain, &SEED, EPOCH, op, chunk),
        claimed_root: roots()[chunk as usize],
        txs_verified: 1_000,
        nonce,
        signature: [0u8; 64],
    };
    r.signature = sign_message(&key_seed(op), &r.signing_bytes()).0;
    r
}
fn commitment(op: u64, chunk: u64, resp: [u8; 32], salt: [u8; 32]) -> RootCommitmentSubmission {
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
        observed_slot: 120,
    }
}
fn reveal(op: u64, chunk: u64, resp: [u8; 32], salt: [u8; 32]) -> BoundReveal {
    let receipt = receipt(op, chunk, chunk + 1);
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
            observed_slot: 170,
        },
        response_root: resp,
        salt,
        signature: sign_message(&key_seed(op), &bytes).0,
    }
}
fn context(roots: &[[u8; 32]]) -> VerifyContext<'_> {
    VerifyContext {
        epoch: EPOCH,
        revealed: revealed(),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: 100,
        deadline_slot: 200,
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
            max_verified_per_operator: 2,
            replication_cap: 10,
        },
        commit_deadline_slot: 130,
        root_disclosure_slot: 160,
        expected_responses: expected,
    }
}

#[test]
fn ledger_binding_duplicate_pair_and_order_substitution_refused() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = registry(&[1, 2]);
    let sub = [ReceiptSubmission {
        receipt: receipt(1, 0, 1),
        observed_slot: 150,
    }];
    // Duplicate challenged pair credited once.
    let mut ledger = ReceiptLedger::new(EPOCH);
    let challenged = [(1, 0), (1, 0)];
    let pol = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 2,
        replication_cap: 10,
    };
    let report = ledger
        .verify_batch(&hash_domain, &verify_signature, &ctx, &pol, &reg, &sub)
        .unwrap();
    assert_eq!(report.verified, 1);
    // XOR binding bound [(2,0),(2,0)] identically (pairs cancel);
    // substituting the assignment between batches must be refused.
    let swapped = [(2, 0), (2, 0)];
    let pol2 = AssignmentPolicy {
        challenged: &swapped,
        ..pol
    };
    assert!(
        ledger
            .verify_batch(&hash_domain, &verify_signature, &ctx, &pol2, &reg, &[])
            .is_err()
    );
    // Canonical roots are per-chunk: swapping two roots is a
    // different policy, not the same multiset.
    let mut roots2 = roots.clone();
    roots2.swap(0, 1);
    let ctx2 = context(&roots2);
    assert!(
        ledger
            .verify_batch(&hash_domain, &verify_signature, &ctx2, &pol, &reg, &[])
            .is_err()
    );
    // Registry order decides first-wins collisions: reordering is
    // a different registry.
    let reg2 = registry(&[2, 1]);
    assert!(
        ledger
            .verify_batch(&hash_domain, &verify_signature, &ctx, &pol, &reg2, &[])
            .is_err()
    );
    // Challenged order alone is not semantic: same multiset passes.
    let mut ledger = ReceiptLedger::new(EPOCH);
    let c1 = [(1, 0), (2, 0)];
    let c2 = [(2, 0), (1, 0)];
    for challenged in [&c1, &c2] {
        let pol = AssignmentPolicy {
            challenged,
            max_verified_per_operator: 2,
            replication_cap: 10,
        };
        ledger
            .verify_batch(&hash_domain, &verify_signature, &ctx, &pol, &reg, &[])
            .unwrap();
    }
}

#[test]
fn public_derivable_expected_response_and_salt_earn_zero() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = registry(&[1, 2]);
    let challenged = [(1, 3), (2, 3)];
    // Expected response for (1,3) is operator 2's challenge id:
    // publicly derivable from the revealed seed, copyable with no
    // execution. Timely commit + reveal of it must earn zero.
    let public = derive_challenge_id(&hash_domain, &SEED, EPOCH, 2, 3);
    let expected = [(1, 3, public), (2, 3, response(2, 3))];
    let report = verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected),
        &reg,
        &[commitment(1, 3, public, SALT)],
        &[reveal(1, 3, public, SALT)],
    )
    .unwrap();
    assert_eq!(report.credited, 0);
    assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);

    // Same for the seed-commitment digest as expected response.
    let public = seed_commitment_digest(&hash_domain, EPOCH, &SEED);
    let expected = [(1, 3, public), (2, 3, response(2, 3))];
    let report = verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected),
        &reg,
        &[commitment(1, 3, public, SALT)],
        &[reveal(1, 3, public, SALT)],
    )
    .unwrap();
    assert_eq!(report.credited, 0);
    assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);

    // Salt equal to another pair's public challenge id hides
    // nothing against a dictionary search: zero.
    let salt = derive_challenge_id(&hash_domain, &SEED, EPOCH, 2, 3);
    let expected = [(1, 3, response(1, 3)), (2, 3, response(2, 3))];
    let report = verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected),
        &reg,
        &[commitment(1, 3, response(1, 3), salt)],
        &[reveal(1, 3, response(1, 3), salt)],
    )
    .unwrap();
    assert_eq!(report.credited, 0);
    assert_eq!(report.rejected(BoundRejection::PredictableSalt), 1);
}

#[test]
fn weight_quotas_bound_funded_split_and_unlisted_identity() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = registry(&[1, 2, 3]);
    // Actor split into identities 2+3, each challenged on 2 chunks;
    // weight quotas 1+1 cap the split at the single-identity quota
    // 2 despite the uniform policy quota also being 2 per identity
    // (which alone would credit 4). Identity 1 is absent from the
    // quota list (unverified/unbonded): quota zero.
    let challenged = [(1, 0), (2, 0), (2, 1), (3, 0), (3, 1)];
    let expected: Vec<(u64, u64, [u8; 32])> = challenged
        .iter()
        .map(|&(op, chunk)| (op, chunk, response(op, chunk)))
        .collect();
    let commitments: Vec<_> = challenged
        .iter()
        .map(|&(op, chunk)| commitment(op, chunk, response(op, chunk), SALT))
        .collect();
    let reveals: Vec<_> = challenged
        .iter()
        .map(|&(op, chunk)| reveal(op, chunk, response(op, chunk), SALT))
        .collect();
    let report = verify_bound_credit_with_operator_quotas(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected),
        &reg,
        &commitments,
        &reveals,
        &[(2, 1), (3, 1)],
    )
    .unwrap();
    assert_eq!(report.credited, 2, "{report:?}");
    assert!(report.credited_pairs().iter().all(|&(op, _)| op != 1));
}

#[test]
fn identity_zero_seed_ineligible_weight_and_carry_replay() {
    let params = IdentityCostParams::illustrative();
    let reg = |op: u64| {
        let mut digest = [0u8; 32];
        digest[24..].copy_from_slice(&op.to_be_bytes());
        IdentityRegistration {
            operator_id: op,
            bond_id: 10_000 + op,
            bond_units: 1_000,
            work_proof_units: 50,
            work_proof_digest: digest,
            registered_epoch: 0,
            lock_until_epoch: 10,
        }
    };
    // Zero assignment seed is known before registration closes:
    // ids could be ground against it. Refused.
    let cfg = WeightedAssignmentConfig {
        epoch: 1,
        seed: [0u8; 32],
        num_chunks: 10,
        replication: 1,
    };
    assert!(assign_weighted_chunks(&params, &[reg(1)], &cfg).is_err());

    // Inconsistent hand-built ineligible weight counts for nothing
    // in the denominator (honest caps are not shrunk by it).
    let evaluated = vec![
        EvaluatedIdentity {
            operator_id: 1,
            bond_units: 1_000,
            weight: 10,
            reasons: Vec::new(),
            epoch_cost_units: 0,
            slashable_units: 0,
        },
        EvaluatedIdentity {
            operator_id: 2,
            bond_units: 0,
            weight: u64::MAX,
            reasons: vec![Ineligibility::ZeroBondId],
            epoch_cost_units: 0,
            slashable_units: 0,
        },
    ];
    assert_eq!(total_weight(&evaluated), 10);

    // Carry pays at most once per epoch; replay/older epoch mints
    // nothing. (QuotaCarry is also no longer Clone/Copy, so the
    // accrued remainder cannot be duplicated into a second carry.)
    let mut carry = QuotaCarry::new();
    assert_eq!(carry.advance_for_epoch(1, 100, 1, 1_000), 0);
    assert_eq!(carry.advance_for_epoch(1, 100, 1, 1_000), 0);
    let mut total = 0;
    for epoch in 2..=101 {
        total += carry.advance_for_epoch(epoch, 100, 1, 1_000);
    }
    assert_eq!(total, 10);
}
