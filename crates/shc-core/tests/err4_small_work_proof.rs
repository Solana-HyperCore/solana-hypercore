//! Small-operator work-proof anti-copy /
//! replay / Sybil receipt binding, real SHA-256 + strict Ed25519.
//!
//! Simple words: a Sybil sibling must not earn credit by answering
//! with a value it already knew from its other identity (salt,
//! reveal signature), last/next epoch's public challenge must not
//! become this epoch's "private" answer, guessable-shaped salts
//! and answers earn zero, and replaying a credited batch through
//! the ledger earns zero again. A copied fake reveal must not
//! grief the honest operator either. Credit is accounting only.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::hash::hash_domain;
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundCreditLedger, BoundRejection, BoundReveal,
    IdentityCostClaim, IdentityCostGate, ReceiptSubmission, RevealedSeed, RootCommitment,
    RootCommitmentSubmission, SeedCommitment, VerifyContext, WORK_PROOF_RECEIPT_VERSION,
    WorkKeyRegistration, WorkProofReceipt, bound_reveal_signing_bytes, derive_challenge_id,
    identity_cost_quotas, root_commitment_digest, seed_commitment_digest, verify_bound_credit,
    verify_seed_reveal,
};

const EPOCH: u64 = 5;
const SEED: [u8; 32] = [7u8; 32];
const NUM_CHUNKS: u64 = 10;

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
fn roots() -> Vec<[u8; 32]> {
    (0..NUM_CHUNKS)
        .map(|c| hash_domain(b"test canonical root", &[&c.to_be_bytes()]))
        .collect()
}
fn response(op: u64, chunk: u64) -> [u8; 32] {
    hash_domain(
        b"err4 private response",
        &[&op.to_be_bytes(), &chunk.to_be_bytes()],
    )
}
fn salt(op: u64, chunk: u64) -> [u8; 32] {
    hash_domain(b"err4 salt", &[&op.to_be_bytes(), &chunk.to_be_bytes()])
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
        commitment(op, chunk, response(op, chunk), salt(op, chunk)),
        reveal(op, chunk, response(op, chunk), salt(op, chunk)),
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
            max_verified_per_operator: 4,
            replication_cap: 10,
        },
        commit_deadline_slot: 130,
        root_disclosure_slot: 160,
        expected_responses: expected,
    }
}
fn run(
    challenged: &[(u64, u64)],
    expected: &[(u64, u64, [u8; 32])],
    commitments: &[RootCommitmentSubmission],
    reveals: &[BoundReveal],
) -> shc_core::small_operator::work_proof::BoundCreditReport {
    let roots = roots();
    verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &context(&roots),
        &policy(challenged, expected),
        &registry(&[1, 2, 3]),
        commitments,
        reveals,
    )
    .unwrap()
}

#[test]
fn honest_pair_credits_control() {
    let (c1, r1) = honest(1, 3);
    let (c2, r2) = honest(2, 3);
    let report = run(
        &[(1, 3), (2, 3)],
        &[(1, 3, response(1, 3)), (2, 3, response(2, 3))],
        &[c1, c2],
        &[r1, r2],
    );
    assert_eq!(report.credited, 2, "{report:?}");
    assert_eq!(report.credited_pairs(), vec![(1, 3), (2, 3)]);
}

#[test]
fn sybil_sibling_salt_or_reveal_signature_as_expected_earns_zero() {
    // Operator 1 is honest. Operator 2 (same actor) is provisioned
    // an "expected private response" equal to a value it already
    // knew from identity 1 before the commit deadline: identity
    // 1's salt, then identity 1's reveal-signature half. Copying
    // either into its own timely commitment must earn zero, while
    // the honest identity still credits.
    let (c1, r1) = honest(1, 3);
    let mut sig_half = [0u8; 32];
    sig_half.copy_from_slice(&r1.signature[..32]);
    for copied in [salt(1, 3), sig_half] {
        let report = run(
            &[(1, 3), (2, 3)],
            &[(1, 3, response(1, 3)), (2, 3, copied)],
            &[c1, commitment(2, 3, copied, salt(2, 3))],
            &[r1, reveal(2, 3, copied, salt(2, 3))],
        );
        assert_eq!(report.credited, 1, "{report:?}");
        assert_eq!(report.credited_pairs(), vec![(1, 3)]);
        assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);
    }
}

#[test]
fn copied_fake_reveal_cannot_grief_honest_operator() {
    // After disclosure the attacker echoes operator 1's response
    // as its own reveal salt. Its commitment does not open to
    // that salt, so it is not a bound-eligible source and must
    // not zero operator 1.
    let (c1, r1) = honest(1, 3);
    let report = run(
        &[(1, 3), (2, 3)],
        &[(1, 3, response(1, 3)), (2, 3, response(2, 3))],
        &[c1, commitment(2, 3, response(2, 3), salt(2, 3))],
        &[r1, reveal(2, 3, response(2, 3), response(1, 3))],
    );
    assert_eq!(report.credited, 1, "{report:?}");
    assert_eq!(report.credited_pairs(), vec![(1, 3)]);
    assert_eq!(report.rejected(BoundRejection::CommitmentMismatch), 1);
}

#[test]
fn adjacent_epoch_public_derivations_as_expected_earn_zero() {
    // Last epoch's challenge id / seed-commitment digest and next
    // epoch's challenge id are computable from the revealed seed
    // before the commit deadline: replay/precomputation, not work.
    for public in [
        derive_challenge_id(&hash_domain, &SEED, EPOCH - 1, 1, 3),
        derive_challenge_id(&hash_domain, &SEED, EPOCH + 1, 1, 3),
        seed_commitment_digest(&hash_domain, EPOCH - 1, &SEED),
        seed_commitment_digest(&hash_domain, EPOCH + 1, &SEED),
    ] {
        let report = run(
            &[(1, 3)],
            &[(1, 3, public)],
            &[commitment(1, 3, public, salt(1, 3))],
            &[reveal(1, 3, public, salt(1, 3))],
        );
        assert_eq!(report.credited, 0, "{report:?}");
        assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);
    }
}

#[test]
fn doubled_half_and_constant_step_shapes_earn_zero() {
    // Period-16 (doubled half) and constant-difference step-7
    // values slipped past the old predictable-shape refusal.
    let mut doubled = [0u8; 32];
    doubled[..16].copy_from_slice(&salt(9, 9)[..16]);
    doubled[16..].copy_from_slice(&salt(9, 9)[..16]);
    let mut stepped = [0u8; 32];
    for (i, b) in stepped.iter_mut().enumerate() {
        *b = 11u8.wrapping_add((i as u8).wrapping_mul(7));
    }
    for guessable in [doubled, stepped] {
        // As a salt: commitment hides nothing against guessing.
        let report = run(
            &[(1, 3)],
            &[(1, 3, response(1, 3))],
            &[commitment(1, 3, response(1, 3), guessable)],
            &[reveal(1, 3, response(1, 3), guessable)],
        );
        assert_eq!(report.credited, 0, "{report:?}");
        assert_eq!(report.rejected(BoundRejection::PredictableSalt), 1);
        // As the expected response: commit the pattern, no work.
        let report = run(
            &[(1, 3)],
            &[(1, 3, guessable)],
            &[commitment(1, 3, guessable, salt(1, 3))],
            &[reveal(1, 3, guessable, salt(1, 3))],
        );
        assert_eq!(report.credited, 0, "{report:?}");
        assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);
    }
}

#[test]
fn identity_cost_split_never_multiplies_and_ledger_replay_earns_zero() {
    // Sybil arithmetic: one 2,000-unit identity has quota 4; two
    // 1,000-unit siblings have 2 + 2 = 4, never more; a copied
    // bond id earns zero.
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
    let reg = registry(&[1, 2, 3]);
    assert_eq!(
        identity_cost_quotas(&gate, EPOCH, &reg, &[claim(1, 100, 2_000)]).unwrap(),
        vec![(1, 4)]
    );
    assert_eq!(
        identity_cost_quotas(
            &gate,
            EPOCH,
            &reg,
            &[
                claim(2, 200, 1_000),
                claim(3, 300, 1_000),
                claim(1, 200, 2_000)
            ],
        )
        .unwrap(),
        vec![(2, 2), (3, 2)]
    );

    // Replay: honest identity 1 plus sibling-salt copy identity 2
    // through the identity-cost ledger; the exact same batch
    // replayed earns zero the second time.
    let roots = roots();
    let challenged = [(1, 3), (2, 3)];
    let expected = [(1, 3, response(1, 3)), (2, 3, salt(1, 3))];
    let (c1, r1) = honest(1, 3);
    let commitments = [c1, commitment(2, 3, salt(1, 3), salt(2, 3))];
    let reveals = [r1, reveal(2, 3, salt(1, 3), salt(2, 3))];
    let claims = [claim(1, 100, 2_000), claim(2, 200, 2_000)];
    let mut ledger = BoundCreditLedger::new(EPOCH);
    let first = ledger
        .verify_batch_with_identity_cost(
            &hash_domain,
            &verify_signature,
            &context(&roots),
            &policy(&challenged, &expected),
            &reg,
            &commitments,
            &reveals,
            &gate,
            &claims,
        )
        .unwrap();
    assert_eq!(first.credited, 1, "{first:?}");
    assert_eq!(first.credited_pairs(), vec![(1, 3)]);
    let replay = ledger
        .verify_batch_with_identity_cost(
            &hash_domain,
            &verify_signature,
            &context(&roots),
            &policy(&challenged, &expected),
            &reg,
            &commitments,
            &reveals,
            &gate,
            &claims,
        )
        .unwrap();
    assert_eq!(replay.credited, 0, "{replay:?}");
    assert_eq!(replay.rejected(BoundRejection::AlreadyCredited), 1);
    assert_eq!(ledger.final_credited_pairs(), vec![(1, 3)]);
}

#[test]
fn early_commitment_is_attributable_like_late() {
    assert!(BoundRejection::EarlyCommitment.is_attributable());
    assert!(BoundRejection::LateCommitment.is_attributable());
    assert!(!BoundRejection::MissingCommitment.is_attributable());
}
