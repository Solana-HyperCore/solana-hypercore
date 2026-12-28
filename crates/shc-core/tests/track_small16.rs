//! Small-operator copy/Sybil credit zero
//! + identity cost, end to end with real SHA-256 / strict Ed25519.
//!
//! Simple words: copying the public root, copying another
//! operator's answer/commitment, or splitting one bond budget into
//! many identities must earn exactly zero extra credit. Credit is
//! accounting only: no token, no payout promise, no vote.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::hash::hash_domain;
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundCreditLedger, BoundRejection, BoundReveal,
    IdentityCostClaim, IdentityCostGate, ReceiptSubmission, RevealedSeed, RootCommitment,
    RootCommitmentSubmission, SeedCommitment, VerifyContext, WORK_PROOF_RECEIPT_VERSION,
    WorkKeyRegistration, WorkProofReceipt, bound_reveal_signing_bytes, derive_challenge_id,
    identity_cost_quotas, root_commitment_digest, seed_commitment_digest,
    verify_bound_credit_with_identity_cost, verify_seed_reveal,
};

const EPOCH: u64 = 5;
const SEED: [u8; 32] = [7u8; 32];
const NUM_CHUNKS: u64 = 10;
const SALT: [u8; 32] = *b"salt-fixture-9f3k7q2wz8x4v6n1p3q";
// Min bond 1,000; 500 units fund one credited slot; lock through
// epoch 7 (credit epoch + evidence window).
const GATE: IdentityCostGate = IdentityCostGate {
    min_bond_units: 1_000,
    bond_units_per_credit_slot: 500,
    required_lock_until_epoch: EPOCH + 2,
};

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
fn claim(op: u64, bond_id: u64, bond_units: u64) -> IdentityCostClaim {
    IdentityCostClaim {
        operator_id: op,
        bond_id,
        bond_units,
        work_pubkey: pubkey(op),
        registered_epoch: EPOCH - 1,
        lock_until_epoch: EPOCH + 2,
    }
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
fn receipt(op: u64, chunk: u64) -> WorkProofReceipt {
    let mut r = WorkProofReceipt {
        version: WORK_PROOF_RECEIPT_VERSION,
        operator_id: op,
        epoch: EPOCH,
        chunk_id: chunk,
        challenge_id: derive_challenge_id(&hash_domain, &SEED, EPOCH, op, chunk),
        claimed_root: roots()[chunk as usize],
        txs_verified: 1_000,
        nonce: chunk + 1,
        signature: [0u8; 64],
    };
    r.signature = sign_message(&key_seed(op), &r.signing_bytes()).0;
    r
}
fn commitment_at(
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
fn commitment(op: u64, chunk: u64, resp: [u8; 32]) -> RootCommitmentSubmission {
    commitment_at(op, chunk, resp, SALT, 120)
}
fn reveal(op: u64, chunk: u64, resp: [u8; 32], salt: [u8; 32]) -> BoundReveal {
    let receipt = receipt(op, chunk);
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
fn honest(op: u64, chunk: u64) -> (RootCommitmentSubmission, BoundReveal) {
    (
        commitment(op, chunk, response(op, chunk)),
        reveal(op, chunk, response(op, chunk), SALT),
    )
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
            // Uniform policy quota is deliberately generous (4 per
            // identity): only the identity-cost gate may bound the
            // split in these tests.
            max_verified_per_operator: 4,
            replication_cap: 10,
        },
        commit_deadline_slot: 130,
        root_disclosure_slot: 160,
        expected_responses: expected,
    }
}

#[test]
fn identity_cost_quota_arithmetic_copy_and_transplant_zero() {
    let reg = registry(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let mut transplanted = claim(6, 600, 5_000);
    transplanted.work_pubkey = pubkey(1); // funded claim, wrong key
    let mut short_lock = claim(7, 700, 5_000);
    short_lock.lock_until_epoch = EPOCH + 1; // exits before evidence window ends
    let mut late = claim(8, 800, 5_000);
    late.registered_epoch = EPOCH; // registration must close before epoch
    let claims = vec![
        claim(1, 100, 2_000),   // quota 4
        claim(1, 101, 100_000), // second claim for op 1: ignored, no raise
        claim(2, 200, 1_000),   // split piece: quota 2
        claim(3, 300, 1_000),   // split piece: quota 2 (2 + 2 = 4, never more)
        claim(4, 400, 999),     // below minimum bond: zero
        claim(5, 100, 2_000),   // copied bond id of op 1: zero
        transplanted,           // zero
        short_lock,             // zero
        late,                   // zero
        claim(9, 900, 10),      // ineligible front-runner must not burn bond 900
        claim(10, 900, 1_000),  // honest claim on bond 900 still earns quota 2
        claim(0, 0, 100_000),   // zero ids: zero
    ];
    let quotas = identity_cost_quotas(&GATE, EPOCH, &reg, &claims).unwrap();
    assert_eq!(quotas, vec![(1, 4), (2, 2), (3, 2), (10, 2)]);

    // Subadditivity over splits of one budget, including pieces
    // that fall below the minimum bond.
    for pieces in [
        &[2_000u64][..],
        &[1_000, 1_000][..],
        &[500, 500, 500, 500][..],
        &[1_999, 1][..],
    ] {
        let ops: Vec<u64> = (1..=pieces.len() as u64).collect();
        let claims: Vec<_> = pieces
            .iter()
            .enumerate()
            .map(|(i, &units)| claim(i as u64 + 1, 1_000 + i as u64, units))
            .collect();
        let total: u64 = identity_cost_quotas(&GATE, EPOCH, &registry(&ops), &claims)
            .unwrap()
            .iter()
            .map(|&(_, q)| q)
            .sum();
        assert!(total <= 4, "split {pieces:?} minted quota {total} > 4");
    }

    // Free identities are a config error, not a silent zero gate.
    let free = IdentityCostGate {
        min_bond_units: 0,
        ..GATE
    };
    assert!(identity_cost_quotas(&free, EPOCH, &reg, &claims).is_err());
    let free = IdentityCostGate {
        bond_units_per_credit_slot: 0,
        ..GATE
    };
    assert!(identity_cost_quotas(&free, EPOCH, &reg, &claims).is_err());
}

#[test]
fn sybil_split_and_underbonded_identity_earn_no_extra_credit() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = registry(&[1, 2, 3, 4]);
    // Op 1: one 2,000-unit identity. Ops 2+3: same budget split.
    // Op 4: challenged and does the work, but bond is below minimum.
    let mut challenged: Vec<(u64, u64)> = Vec::new();
    for op in [1, 2, 3] {
        for chunk in 0..4 {
            challenged.push((op, chunk));
        }
    }
    challenged.push((4, 0));
    let expected: Vec<_> = challenged
        .iter()
        .map(|&(op, chunk)| (op, chunk, response(op, chunk)))
        .collect();
    let (mut commitments, mut reveals) = (Vec::new(), Vec::new());
    for &(op, chunk) in &challenged {
        let (c, r) = honest(op, chunk);
        commitments.push(c);
        reveals.push(r);
    }
    let claims = vec![
        claim(1, 100, 2_000),
        claim(2, 200, 1_000),
        claim(3, 300, 1_000),
        claim(4, 400, 999),
    ];
    let report = verify_bound_credit_with_identity_cost(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected),
        &reg,
        &commitments,
        &reveals,
        &GATE,
        &claims,
    )
    .unwrap();
    let credited_for = |op: u64| {
        report
            .credited_pairs()
            .iter()
            .filter(|&&(o, _)| o == op)
            .count()
    };
    assert_eq!(credited_for(1), 4, "{report:?}");
    // The split earns exactly the unsplit total, not double.
    assert_eq!(credited_for(2) + credited_for(3), 4, "{report:?}");
    assert_eq!(credited_for(4), 0, "under-minimum identity must earn zero");
    assert_eq!(report.credited, 8);
}

#[test]
fn copied_root_answer_commitment_and_late_copy_earn_zero() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = registry(&[1, 2, 3, 4, 5]);
    let challenged = [(1, 3), (2, 3), (3, 3), (4, 3), (5, 3)];
    let expected: Vec<_> = challenged
        .iter()
        .map(|&(op, chunk)| (op, chunk, response(op, chunk)))
        .collect();
    let claims: Vec<_> = (1..=5u64).map(|op| claim(op, op * 100, 1_000)).collect();

    let (c1, r1) = honest(1, 3);
    // Op 2 copies the public canonical root as its "response".
    let public_root = roots[3];
    let c2 = commitment(2, 3, public_root);
    let r2 = reveal(2, 3, public_root, SALT);
    // Op 3 copies op 1's private answer + salt (leaked/copied).
    let c3 = commitment(3, 3, response(1, 3));
    let r3 = reveal(3, 3, response(1, 3), SALT);
    // Op 4 copies op 1's commitment digest verbatim, signs it as
    // its own, then reveals op 1's opening.
    let mut c4 = c1;
    c4.commitment.operator_id = 4;
    c4.commitment.challenge_id = derive_challenge_id(&hash_domain, &SEED, EPOCH, 4, 3);
    c4.commitment.signature = sign_message(&key_seed(4), &c4.commitment.signing_bytes()).0;
    let r4 = reveal(4, 3, response(1, 3), SALT);
    // Op 5 does the work but commits only after disclosure.
    let c5 = commitment_at(5, 3, response(5, 3), SALT, 165);
    let r5 = reveal(5, 3, response(5, 3), SALT);

    let report = verify_bound_credit_with_identity_cost(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected),
        &reg,
        &[c1, c2, c3, c4, c5],
        &[r1, r2, r3, r4, r5],
        &GATE,
        &claims,
    )
    .unwrap();
    assert_eq!(report.credited, 1, "{report:?}");
    assert_eq!(report.credited_pairs(), vec![(1, 3)]);
    assert_eq!(report.rejected(BoundRejection::ResponseMismatch), 3);
    assert_eq!(report.rejected(BoundRejection::LateCommitment), 1);
}

#[test]
fn public_derivation_and_commitment_digest_as_response_earn_zero() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = registry(&[1, 2]);
    let claims = vec![claim(1, 100, 1_000), claim(2, 200, 1_000)];

    // Expected response is the challenge id of a registered
    // operator on an *unchallenged* chunk: computable by anyone
    // from the revealed seed before the commit deadline, so
    // committing/revealing it is a pure copy.
    let public = derive_challenge_id(&hash_domain, &SEED, EPOCH, 2, 7);
    let challenged = [(1, 3)];
    let expected = [(1, 3, public)];
    let report = verify_bound_credit_with_identity_cost(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected),
        &reg,
        &[commitment(1, 3, public)],
        &[reveal(1, 3, public, SALT)],
        &GATE,
        &claims,
    )
    .unwrap();
    assert_eq!(report.credited, 0, "{report:?}");
    assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);

    // Expected response equals a commitment digest submitted in
    // the commit window: public the moment it was observed.
    let digest = hash_domain(b"someones commitment", &[&3u64.to_be_bytes()]);
    let mut other = commitment(2, 3, response(2, 3));
    other.commitment.commitment = digest;
    other.commitment.signature = sign_message(&key_seed(2), &other.commitment.signing_bytes()).0;
    let expected = [(1, 3, digest)];
    let report = verify_bound_credit_with_identity_cost(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected),
        &reg,
        &[commitment(1, 3, digest), other],
        &[reveal(1, 3, digest, SALT)],
        &GATE,
        &claims,
    )
    .unwrap();
    assert_eq!(report.credited, 0, "{report:?}");
    assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);
}

#[test]
fn ledger_identity_cost_bounds_credit_across_batches() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = registry(&[1]);
    // 1,000 units / 500 per slot = quota 2 across the whole epoch.
    let claims = vec![claim(1, 100, 1_000)];
    let challenged = [(1, 0), (1, 1), (1, 2)];
    let expected: Vec<_> = challenged
        .iter()
        .map(|&(op, chunk)| (op, chunk, response(op, chunk)))
        .collect();
    let pol = policy(&challenged, &expected);
    let mut ledger = BoundCreditLedger::new(EPOCH);

    let (c, r) = honest(1, 0);
    let report = ledger
        .verify_batch_with_identity_cost(
            &hash_domain,
            &verify_signature,
            &ctx,
            &pol,
            &reg,
            &[c],
            &[r],
            &GATE,
            &claims,
        )
        .unwrap();
    assert_eq!(report.credited, 1);

    // Replay of the same reveal in a later batch: zero.
    let report = ledger
        .verify_batch_with_identity_cost(
            &hash_domain,
            &verify_signature,
            &ctx,
            &pol,
            &reg,
            &[c],
            &[r],
            &GATE,
            &claims,
        )
        .unwrap();
    assert_eq!(report.credited, 0, "{report:?}");
    assert_eq!(report.rejected(BoundRejection::AlreadyCredited), 1);

    // Second distinct chunk fills the quota; third earns zero even
    // in a fresh batch (splitting batches does not split quota).
    let (c, r) = honest(1, 1);
    let report = ledger
        .verify_batch_with_identity_cost(
            &hash_domain,
            &verify_signature,
            &ctx,
            &pol,
            &reg,
            &[c],
            &[r],
            &GATE,
            &claims,
        )
        .unwrap();
    assert_eq!(report.credited, 1);
    let (c, r) = honest(1, 2);
    let report = ledger
        .verify_batch_with_identity_cost(
            &hash_domain,
            &verify_signature,
            &ctx,
            &pol,
            &reg,
            &[c],
            &[r],
            &GATE,
            &claims,
        )
        .unwrap();
    assert_eq!(report.credited, 0, "{report:?}");
    assert_eq!(ledger.final_credited_pairs(), vec![(1, 0), (1, 1)]);

    // Inflating the bond claim between batches changes the derived
    // quota and breaks the ledger binding: refused whole.
    let inflated = vec![claim(1, 100, 100_000)];
    assert!(
        ledger
            .verify_batch_with_identity_cost(
                &hash_domain,
                &verify_signature,
                &ctx,
                &pol,
                &reg,
                &[],
                &[],
                &GATE,
                &inflated,
            )
            .is_err()
    );
}
