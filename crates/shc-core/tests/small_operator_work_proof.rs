#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Work-proof receipts + challenge selection with the real
//! established primitives wired in: SHA-256 domain-separated
//! digests (`shc_core::hash::hash_domain`) and strict Ed25519
//! (`shc_core::auth::{sign_message, verify_signature}`, via
//! `ed25519-dalek`). No custom crypto anywhere in this path.
//!
//! Local model only: canonical roots and the seed are deterministic
//! stand-ins, the registry snapshot is caller-supplied (custody is
//! design-only), challenge derivation is a deterministic model and
//! explicitly not a VRF, and a verified receipt is an attributable
//! claim — not proof the work was executed (one test below proves
//! that limit on purpose). No token, no payout promise.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::hash::hash_domain;
use shc_core::small_operator::work_proof::{
    ChallengeParams, ReceiptRejection, ReceiptSubmission, RevealedSeed, SeedCommitment,
    VerifyContext, WORK_PROOF_RECEIPT_VERSION, WorkKeyRegistration, WorkProofReceipt,
    derive_challenge_id, seed_commitment_digest, select_challenged_chunks, verify_receipts,
    verify_seed_reveal,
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
const NUM_CHUNKS: u64 = 100;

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

fn signed_receipt(operator_id: u64, chunk_id: u64, nonce: u64, root: [u8; 32]) -> WorkProofReceipt {
    let mut receipt = WorkProofReceipt {
        version: WORK_PROOF_RECEIPT_VERSION,
        operator_id,
        epoch: EPOCH,
        chunk_id,
        challenge_id: derive_challenge_id(&hash_domain, &SEED, EPOCH, operator_id, chunk_id),
        claimed_root: root,
        txs_verified: 1_000,
        nonce,
        signature: [0u8; 64],
    };
    receipt.signature = sign_message(&key_seed(operator_id), &receipt.signing_bytes()).0;
    receipt
}

fn sub(receipt: WorkProofReceipt) -> ReceiptSubmission {
    ReceiptSubmission {
        receipt,
        observed_slot: 150,
    }
}

fn verify(
    registry: &[WorkKeyRegistration],
    submissions: &[ReceiptSubmission],
) -> shc_core::small_operator::work_proof::ReceiptReport {
    let roots = roots();
    let context = VerifyContext {
        epoch: EPOCH,
        revealed: Box::leak(Box::new(revealed_seed())),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: 100,
        deadline_slot: 200,
        canonical_roots: &roots,
    };
    verify_receipts(
        &hash_domain,
        &verify_signature,
        &context,
        registry,
        submissions,
    )
    .unwrap()
}

#[test]
fn seed_lifecycle_and_challenge_selection_real_hash() {
    let commitment = SeedCommitment {
        epoch: EPOCH,
        commitment: seed_commitment_digest(&hash_domain, EPOCH, &SEED),
        committed_slot: 10,
        registration_close_slot: 20,
    };
    let revealed = verify_seed_reveal(&hash_domain, &commitment, EPOCH, SEED, 21).unwrap();
    let params = ChallengeParams {
        epoch: EPOCH,
        num_chunks: NUM_CHUNKS,
        challenges_per_operator: 10,
        issued_slot: 100,
        response_window_slots: 100,
    };
    let challenges = select_challenged_chunks(&hash_domain, &revealed, &params, 1).unwrap();
    assert_eq!(challenges.len(), 10);
    assert!(challenges.iter().all(|c| c.deadline_slot == 200));

    // Distribution sanity over 200 operators: chunk 0 should be
    // challenged for roughly 10% of them (deterministic fixture,
    // wide bounds — this checks the derivation is not degenerate,
    // it is not a statistical proof).
    let challenged_for_chunk0 = (1..=200u64)
        .filter(|&id| {
            select_challenged_chunks(&hash_domain, &revealed, &params, id)
                .unwrap()
                .iter()
                .any(|c| c.chunk_id == 0)
        })
        .count();
    println!("operators challenged for chunk 0: {challenged_for_chunk0}/200 (expect ~20)");
    assert!((5..=40).contains(&challenged_for_chunk0));
}

#[test]
fn signed_receipts_verify_and_attacks_fail_real_ed25519() {
    let operators = [1u64, 2, 3];
    let reg = registry(&operators);
    let roots = roots();
    let honest = signed_receipt(1, 3, 1, roots[3]);

    // Copy naming operator 2; tamper root after signing; forge with
    // operator 1's key over operator 2's receipt; fake root signed
    // by the real key (attributable, still rejected); late copy.
    let mut copied = honest;
    copied.operator_id = 2;
    let mut tampered = honest;
    tampered.claimed_root = roots[4];
    let mut forged = signed_receipt(2, 3, 1, roots[3]);
    forged.signature = sign_message(&key_seed(1), &forged.signing_bytes()).0;
    let fake_root = signed_receipt(3, 3, 1, roots[9]);
    let late = ReceiptSubmission {
        receipt: signed_receipt(2, 5, 1, roots[5]),
        observed_slot: 201,
    };

    let report = verify(
        &reg,
        &[
            sub(honest),
            sub(copied),
            sub(tampered),
            sub(forged),
            sub(fake_root),
            late,
        ],
    );
    println!(
        "submitted={} verified={} unique_chunks={}",
        report.submitted, report.verified, report.verified_unique_chunks
    );
    assert_eq!(report.verified, 1);
    assert_eq!(report.rejected(ReceiptRejection::ChallengeMismatch), 1);
    assert_eq!(report.rejected(ReceiptRejection::RootMismatch), 1); // audit fix: signature checked before root
    assert_eq!(report.rejected(ReceiptRejection::InvalidSignature), 2); // forged + tampered
    assert_eq!(report.rejected(ReceiptRejection::OutsideResponseWindow), 1);
}

#[test]
fn equivocation_is_attributable_evidence_real_ed25519() {
    let reg = registry(&[1, 2]);
    let roots = roots();
    // Operator 1 signs two different receipts under one nonce.
    let a = signed_receipt(1, 3, 7, roots[3]);
    let b = signed_receipt(1, 4, 7, roots[4]);
    let honest = signed_receipt(2, 3, 1, roots[3]);
    let report = verify(&reg, &[sub(a), sub(b), sub(honest)]);
    assert_eq!(report.verified, 1);
    assert_eq!(report.rejected(ReceiptRejection::Equivocation), 2);
    assert_eq!(report.equivocations.len(), 1);
    assert_eq!(report.equivocations[0].operator_id, 1);
    assert_eq!(report.equivocations[0].chunk_ids, vec![3, 4]);
    assert_eq!(report.equivocations[0].receipt_digests.len(), 2);
    // The evidence is checkable by a third party: both signatures
    // verify under operator 1's registered key over their bytes.
    for receipt in [a, b] {
        assert!(verify_signature(
            &pubkey(1),
            &receipt.signature,
            &receipt.signing_bytes()
        ));
    }
}

#[test]
fn copied_root_without_work_still_verifies_named_limit() {
    // Honest limit, proven on purpose: operator 2 never replays
    // anything; it copies the canonical root (learned from a peer)
    // and signs it inside the window. The receipt verifies. A
    // signature makes the claim attributable, not true — proof of
    // re-execution remains must-prove and credit must not be read
    // as proof of work until it exists.
    let reg = registry(&[2]);
    let roots = roots();
    let copied_root_receipt = signed_receipt(2, 3, 1, roots[3]);
    let report = verify(&reg, &[sub(copied_root_receipt)]);
    assert_eq!(report.verified, 1);
}
