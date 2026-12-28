//! Remaining small-operator copy/Sybil/identity-cost
//! credit holes, end to end with real SHA-256 / strict Ed25519.
//!
//! Simple words: an identity with no bonded cap must earn zero
//! credit AND zero external payment; a bond that exits at the end
//! of the credit epoch must fund no quota; a publicly derivable
//! answer must never earn credit, even at a scale where checking
//! every public derivation is expensive; and the composed
//! verified-identity entry point must not let a funded split
//! multiply credited slots. Credit is accounting only: no token,
//! no payout promise, no vote.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::contribution::{
    EpochConfig, ExternalPaymentPool, RootEvidence, WorkReceipt, aggregate_epoch_bound,
};
use shc_core::hash::hash_domain;
use shc_core::small_operator::Role;
use shc_core::small_operator::identity::{
    IdentityCostParams, IdentityRegistration, verify_identity_set,
};
use shc_core::small_operator::verify_bound_credit_verified_identity;
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundCreditLedger, BoundReveal, IdentityCostClaim,
    IdentityCostGate, ReceiptSubmission, RevealedSeed, RootCommitment, RootCommitmentSubmission,
    SeedCommitment, VerifyContext, WORK_PROOF_RECEIPT_VERSION, WorkKeyRegistration,
    WorkProofReceipt, bound_reveal_signing_bytes, derive_challenge_id, identity_cost_quotas,
    root_commitment_digest, seed_commitment_digest, verify_bound_credit, verify_seed_reveal,
};

const EPOCH: u64 = 5;
const SEED: [u8; 32] = [7u8; 32];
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

fn pubkey(op: u64) -> [u8; 32] {
    sign_message(&key_seed(op), b"pubkey probe").1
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

fn roots_n(n: u64) -> Vec<[u8; 32]> {
    (0..n)
        .map(|c| hash_domain(b"test canonical root", &[&c.to_be_bytes()]))
        .collect()
}

fn response(op: u64, chunk: u64) -> [u8; 32] {
    hash_domain(
        b"test private response",
        &[&op.to_be_bytes(), &chunk.to_be_bytes()],
    )
}

fn receipt(op: u64, chunk: u64, root: [u8; 32]) -> WorkProofReceipt {
    let mut r = WorkProofReceipt {
        version: WORK_PROOF_RECEIPT_VERSION,
        operator_id: op,
        epoch: EPOCH,
        chunk_id: chunk,
        challenge_id: derive_challenge_id(&hash_domain, &SEED, EPOCH, op, chunk),
        claimed_root: root,
        txs_verified: 1_000,
        nonce: chunk + 1,
        signature: [0u8; 64],
    };
    r.signature = sign_message(&key_seed(op), &r.signing_bytes()).0;
    r
}

fn commitment(op: u64, chunk: u64, resp: [u8; 32]) -> RootCommitmentSubmission {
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
            &SALT,
        ),
        signature: [0u8; 64],
    };
    c.signature = sign_message(&key_seed(op), &c.signing_bytes()).0;
    RootCommitmentSubmission {
        commitment: c,
        observed_slot: 120,
    }
}

fn reveal(op: u64, chunk: u64, resp: [u8; 32], root: [u8; 32]) -> BoundReveal {
    let receipt = receipt(op, chunk, root);
    let bytes = bound_reveal_signing_bytes(
        op,
        EPOCH,
        chunk,
        &receipt.challenge_id,
        130,
        160,
        &resp,
        &SALT,
        &receipt.digest(&hash_domain),
    );
    BoundReveal {
        submission: ReceiptSubmission {
            receipt,
            observed_slot: 170,
        },
        response_root: resp,
        salt: SALT,
        signature: sign_message(&key_seed(op), &bytes).0,
    }
}

fn context<'a>(roots: &'a [[u8; 32]], num_chunks: u64) -> VerifyContext<'a> {
    VerifyContext {
        epoch: EPOCH,
        revealed: revealed(),
        num_chunks,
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
            // Deliberately generous uniform quota: only the
            // identity-cost / verified-identity layer may bind.
            max_verified_per_operator: 100,
            replication_cap: 20,
        },
        commit_deadline_slot: 130,
        root_disclosure_slot: 160,
        expected_responses: expected,
    }
}

/// Hole A: identity cap 0 (no cap entry) zeroed credit but left the
/// external-payment share untouched whenever the operator's credit
/// rounded to 0 (small credit pool, large external pool), because
/// scaling only ran when `credit_units > cap` (0 > 0 is false).
#[test]
fn zero_identity_cap_zeroes_external_payment_too() {
    let mut config = EpochConfig::new(1, 10, 3);
    config.external_payment = Some(ExternalPaymentPool {
        amount_minor_units: 1_000_000,
        currency_label: "USD",
    });
    let root = [0xAA; 32];
    let work = |receipt_id: u64, operator_id: u64, txs: u64, key: u8| WorkReceipt {
        receipt_id,
        operator_id,
        epoch: 1,
        role: Role::ReplayVerifier,
        coverage_permille: 50,
        txs_verified: txs,
        txs_relayed: 0,
        txs_archived: 0,
        bytes_served: 0,
        duration_secs: 3_600,
        work_key: [key; 32],
        root_evidence: Some(RootEvidence {
            hash: root,
            checked_against_canonical_root: false,
        }),
    };
    // Operator 1: tiny score, assigned, but NO identity cap entry.
    // Operator 2: large score, cap covers the whole credit pool.
    let receipts = [work(1, 1, 1, 1), work(2, 2, 100_000, 2)];
    let assigned = [(1, [1u8; 32], root), (2, [2u8; 32], root)];
    let bound = aggregate_epoch_bound(&config, &receipts, &assigned, &[(2, 10)]).unwrap();
    let of = |op: u64| {
        bound
            .aggregation
            .operators
            .iter()
            .find(|o| o.operator_id == op)
            .copied()
            .unwrap()
    };
    assert_eq!(of(1).credit_units, 0, "no cap entry: zero credit");
    assert_eq!(
        of(1).external_payment_if_paid_minor_units,
        Some(0),
        "no cap entry must also mean zero external payment"
    );
    assert!(of(2).credit_units > 0);
    assert!(of(2).external_payment_if_paid_minor_units.unwrap() > 0);

    // Same hole with a zero credit pool: nobody earns credit units,
    // so the cap comparison never fires; external must still obey
    // the identity cap.
    let mut zero_pool = EpochConfig::new(1, 0, 3);
    zero_pool.external_payment = config.external_payment;
    let bound = aggregate_epoch_bound(&zero_pool, &receipts, &assigned, &[(2, 10)]).unwrap();
    let of = |op: u64| {
        bound
            .aggregation
            .operators
            .iter()
            .find(|o| o.operator_id == op)
            .copied()
            .unwrap()
    };
    assert_eq!(of(1).external_payment_if_paid_minor_units, Some(0));
}

/// Hole B: the identity-cost gate accepted a bond locked only
/// through the credit epoch itself when the caller's
/// `required_lock_until_epoch` was low, so the bond could exit
/// before equivocation evidence lands. The verified-identity layer
/// already requires assignment+dispute (>= epoch+1); the gate must
/// enforce the same floor regardless of caller parameters.
#[test]
fn identity_cost_bond_must_cover_dispute_epoch() {
    let gate = IdentityCostGate {
        min_bond_units: 1_000,
        bond_units_per_credit_slot: 500,
        // Caller asks for no dispute cover at all.
        required_lock_until_epoch: 0,
    };
    let claim = |op: u64, lock_until_epoch: u64| IdentityCostClaim {
        operator_id: op,
        bond_id: 100 + op,
        bond_units: 2_000,
        work_pubkey: pubkey(op),
        registered_epoch: EPOCH - 1,
        lock_until_epoch,
    };
    let claims = [
        claim(1, EPOCH),     // exits at credit-epoch end: zero quota
        claim(2, EPOCH + 1), // covers dispute epoch: quota 4
    ];
    let quotas = identity_cost_quotas(&gate, EPOCH, &registry(&[1, 2]), &claims).unwrap();
    assert_eq!(quotas, vec![(2, 4)]);
}

/// Hole C: the public-derivation guard enumerated
/// challenge-id/rank derivations only while
/// `known_operators * num_chunks <= 1_000_000` and silently skipped
/// the expansion beyond that, so at larger scale an expected
/// response equal to a publicly derivable challenge id for an
/// unchallenged pair earned credit for copying a public value.
/// The credit path must fail closed instead of skipping.
#[test]
fn public_derivation_guard_fails_closed_beyond_enumeration_cap() {
    // 11 known operators x 100_000 chunks = 1.1M > enumeration cap.
    let num_chunks = 100_000u64;
    let roots = roots_n(num_chunks);
    let ops: Vec<u64> = (1..=11).collect();
    // Expected "private" response for (1, 3) is in fact the public
    // challenge id of the unchallenged pair (2, 99_999), computable
    // by anyone from the revealed seed before the commit deadline.
    let public = derive_challenge_id(&hash_domain, &SEED, EPOCH, 2, 99_999);
    let challenged = [(1, 3)];
    let expected = [(1, 3, public)];
    let result = verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &context(&roots, num_chunks),
        &policy(&challenged, &expected),
        &registry(&ops),
        &[commitment(1, 3, public)],
        &[reveal(1, 3, public, roots[3])],
    );
    assert!(
        result.is_err(),
        "copyable public derivation must not earn credit at scale: {result:?}"
    );
}

fn registration(op: u64, bond_units: u64) -> IdentityRegistration {
    let mut digest = [0u8; 32];
    digest[24..].copy_from_slice(&op.to_be_bytes());
    digest[0] = 0xB0;
    IdentityRegistration {
        operator_id: op,
        bond_id: 10_000 + op,
        bond_units,
        work_proof_units: 50,
        work_proof_digest: digest,
        registered_epoch: EPOCH - 1,
        lock_until_epoch: EPOCH + 1,
    }
}

/// Hole D (composition): bound credit required the caller to wire
/// verified-identity set + exact registry match + weight quotas +
/// ledger by hand; forgetting the quotas silently fell back to the
/// uniform quota, under which a funded split multiplies credited
/// slots. The composed entry point derives the quotas itself from
/// the verified set and the assignment slot budget, so there is no
/// quota step to forget. Exact bound: with a fixed slot budget, a
/// split actor's summed credited slots never exceed the
/// single-identity quota for the same bond budget.
#[test]
fn composed_verified_identity_bound_credit_bounds_funded_split() {
    let num_chunks = 100u64;
    let roots = roots_n(num_chunks);
    let total_slots = 110u64; // fixed assignment slot budget, both worlds
    let params = IdentityCostParams::illustrative();
    let verifier = |_: &IdentityRegistration, _: u64| true;

    let run = |regs: &[IdentityRegistration], ops: &[u64]| {
        let set = verify_identity_set(&params, regs, EPOCH, &verifier).unwrap();
        // Every identity challenged on every chunk: assignment is
        // deliberately over-supplied so only the identity quota can
        // bind (uniform policy quota is 100 per identity).
        let challenged: Vec<(u64, u64)> = ops
            .iter()
            .flat_map(|&op| (0..num_chunks).map(move |chunk| (op, chunk)))
            .collect();
        let expected: Vec<(u64, u64, [u8; 32])> = challenged
            .iter()
            .map(|&(op, chunk)| (op, chunk, response(op, chunk)))
            .collect();
        let commitments: Vec<_> = challenged
            .iter()
            .map(|&(op, chunk)| commitment(op, chunk, response(op, chunk)))
            .collect();
        let reveals: Vec<_> = challenged
            .iter()
            .map(|&(op, chunk)| reveal(op, chunk, response(op, chunk), roots[chunk as usize]))
            .collect();
        let mut ledger = BoundCreditLedger::new(EPOCH);
        let report = verify_bound_credit_verified_identity(
            &hash_domain,
            &verify_signature,
            &context(&roots, num_chunks),
            &policy(&challenged, &expected),
            &registry(ops),
            &commitments,
            &reveals,
            &set,
            total_slots,
            &mut ledger,
        )
        .unwrap();
        (report, ledger.final_credited_pairs())
    };

    // Single identity: actor op1 bond 10_000 (weight 100), honest
    // op2 bond 1_000 (weight 10). Quotas: op1 floor(110*100/110)=100,
    // op2 floor(110*10/110)=10.
    let (report, final_pairs) = run(&[registration(1, 10_000), registration(2, 1_000)], &[1, 2]);
    assert_eq!(report.credited, 110);
    assert_eq!(final_pairs.iter().filter(|&&(op, _)| op == 1).count(), 100);
    assert_eq!(final_pairs.iter().filter(|&&(op, _)| op == 2).count(), 10);

    // Split: same actor budget as ten minimum-bond identities
    // (ops 11..=20, weight 10 each) + honest op2. Each quota is
    // floor(110*10/110)=10, so the actor sums to exactly the
    // single-identity bound (100), never the uniform-quota 1_000.
    let mut regs: Vec<IdentityRegistration> =
        (11..=20u64).map(|op| registration(op, 1_000)).collect();
    regs.push(registration(2, 1_000));
    let ops: Vec<u64> = (11..=20u64).chain([2]).collect();
    let (report, final_pairs) = run(&regs, &ops);
    assert_eq!(report.credited, 110);
    assert_eq!(
        final_pairs
            .iter()
            .filter(|&&(op, _)| (11..=20).contains(&op))
            .count(),
        100,
        "funded split must not exceed the single-identity bound"
    );
    assert_eq!(final_pairs.iter().filter(|&&(op, _)| op == 2).count(), 10);

    // Registry containing an operator with no verified bonded
    // weight is refused outright, not silently quota-zeroed into a
    // uniform-quota fallback. An inflated slot budget (more slots
    // than num_chunks * replication_cap can ever credit) is also
    // refused.
    let set = verify_identity_set(&params, &regs, EPOCH, &verifier).unwrap();
    let challenged = [(11, 0)];
    let expected = [(11, 0, response(11, 0))];
    let commitments = [commitment(11, 0, response(11, 0))];
    let reveals = [reveal(11, 0, response(11, 0), roots[0])];
    let mut bad_ops = ops.clone();
    bad_ops.push(99);
    let mut ledger = BoundCreditLedger::new(EPOCH);
    assert!(
        verify_bound_credit_verified_identity(
            &hash_domain,
            &verify_signature,
            &context(&roots, num_chunks),
            &policy(&challenged, &expected),
            &registry(&bad_ops),
            &commitments,
            &reveals,
            &set,
            total_slots,
            &mut ledger,
        )
        .is_err()
    );
    let mut ledger = BoundCreditLedger::new(EPOCH);
    assert!(
        verify_bound_credit_verified_identity(
            &hash_domain,
            &verify_signature,
            &context(&roots, num_chunks),
            &policy(&challenged, &expected),
            &registry(&ops),
            &commitments,
            &reveals,
            &set,
            num_chunks * 20 + 1,
            &mut ledger,
        )
        .is_err()
    );
}
