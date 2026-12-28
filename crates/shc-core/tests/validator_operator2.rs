#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Adversarial tests for the bound small-operator credit path
//! (copy-the-root credit + identity cost).
//!
//! Simple example: operator 1 replays its assigned chunk and
//! commits to the private-input response before disclosure, then
//! reveals after. Operator 2 copies the public canonical root.
//! On the plain receipt path both look verified; on the bound
//! path operator 2 earns exactly zero. Same for late/copied
//! commitments, unassigned work, unverified identities, and
//! split-identity credit multiplication. Real established crypto
//! only (SHA-256 `hash_domain`, strict Ed25519 via
//! `auth::{sign_message, verify_signature}`). Accounting only:
//! no token, no payout promise.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::contribution::{EpochConfig, RootEvidence, WorkReceipt, aggregate_epoch_bound};
use shc_core::hash::hash_domain;
use shc_core::small_operator::Role as ContributionRole;
use shc_core::small_operator::identity::{
    IdentityCostParams, IdentityRegistration, WeightedAssignmentConfig,
    allocate_bound_credit_at_epoch, assign_weighted_chunks_verified, verify_identity_set,
};
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundCreditLedger, BoundRejection, BoundReveal,
    ReceiptRejection, ReceiptSubmission, RevealedSeed, RootCommitment, RootCommitmentSubmission,
    SeedCommitment, VerifyContext, WORK_PROOF_RECEIPT_VERSION, WorkKeyRegistration,
    WorkProofReceipt, bound_reveal_signing_bytes, derive_challenge_id, root_commitment_digest,
    seed_commitment_digest, verify_bound_credit, verify_receipts_with_assignment,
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
const NUM_CHUNKS: u64 = 10;
const ISSUED: u64 = 100;
const COMMIT_DEADLINE: u64 = 130;
const DISCLOSURE: u64 = 160;
const DEADLINE: u64 = 200;
const SALT: [u8; 32] = *b"salt-fixture-9f3k7q2wz8x4v6n1p3q";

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

/// Private-input response: operator+chunk specific, never the
/// public root, never shared. In production the checker computes
/// this from a private-input challenge; here it is a fixture.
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
    observed_slot: u64,
    signer: u64,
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
    commitment.signature = sign_message(&key_seed(signer), &commitment.signing_bytes()).0;
    RootCommitmentSubmission {
        commitment,
        observed_slot,
    }
}

fn reveal(
    operator_id: u64,
    chunk_id: u64,
    nonce: u64,
    response_root: [u8; 32],
    salt: [u8; 32],
    observed_slot: u64,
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
            observed_slot,
        },
        response_root,
        salt,
        signature: sign_message(&key_seed(operator_id), &bytes).0,
    }
}

fn honest_commitment(operator_id: u64, chunk_id: u64) -> RootCommitmentSubmission {
    commitment(
        operator_id,
        chunk_id,
        response(operator_id, chunk_id),
        SALT,
        120,
        operator_id,
    )
}

fn honest_reveal(operator_id: u64, chunk_id: u64, nonce: u64) -> BoundReveal {
    reveal(
        operator_id,
        chunk_id,
        nonce,
        response(operator_id, chunk_id),
        SALT,
        170,
    )
}

fn bound(
    challenged: &[(u64, u64)],
    expected: &[(u64, u64, [u8; 32])],
    quota: u64,
    cap: u64,
    commitments: &[RootCommitmentSubmission],
    reveals: &[BoundReveal],
) -> shc_core::small_operator::work_proof::BoundCreditReport {
    let roots = roots();
    let context = VerifyContext {
        epoch: EPOCH,
        revealed: Box::leak(Box::new(revealed_seed())),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: ISSUED,
        deadline_slot: DEADLINE,
        canonical_roots: &roots,
    };
    let policy = BoundChallengePolicy {
        assignment: AssignmentPolicy {
            challenged,
            max_verified_per_operator: quota,
            replication_cap: cap,
        },
        commit_deadline_slot: COMMIT_DEADLINE,
        root_disclosure_slot: DISCLOSURE,
        expected_responses: expected,
    };
    verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &context,
        &policy,
        &registry(&[1, 2, 3, 4]),
        commitments,
        reveals,
    )
    .unwrap()
}

#[test]
fn honest_bound_credit_and_copied_public_root_earns_zero() {
    let challenged = [(1, 3), (2, 3)];
    let expected = [(1, 3, response(1, 3)), (2, 3, response(2, 3))];
    // Operator 2 copies the public canonical root as its response
    // and even commits to it on time. Plain receipt checking
    // verifies its receipt; bound credit must not.
    let copier_commitment = commitment(2, 3, roots()[3], SALT, 120, 2);
    let copier_reveal = reveal(2, 3, 1, roots()[3], SALT, 170);

    let roots_vec = roots();
    let context = VerifyContext {
        epoch: EPOCH,
        revealed: Box::leak(Box::new(revealed_seed())),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: ISSUED,
        deadline_slot: DEADLINE,
        canonical_roots: &roots_vec,
    };
    let plain = verify_receipts_with_assignment(
        &hash_domain,
        &verify_signature,
        &context,
        &AssignmentPolicy {
            challenged: &challenged,
            max_verified_per_operator: 10,
            replication_cap: 10,
        },
        &registry(&[1, 2]),
        &[copier_reveal.submission],
    )
    .unwrap();
    assert_eq!(plain.verified, 1, "plain path cannot tell copy from work");

    let report = bound(
        &challenged,
        &expected,
        10,
        10,
        &[honest_commitment(1, 3), copier_commitment],
        &[honest_reveal(1, 3, 1), copier_reveal],
    );
    assert_eq!(report.credited, 1);
    assert_eq!(report.credited_pairs(), vec![(1, 3)]);
    assert_eq!(report.rejected(BoundRejection::ResponseMismatch), 1);
    assert_eq!(report.receipt_report.verified, 1);
}

#[test]
fn late_missing_copied_and_mismatched_commitments_earn_zero() {
    let challenged = [(1, 3), (2, 3), (3, 3), (4, 3)];
    let expected: Vec<(u64, u64, [u8; 32])> = (1..=4).map(|op| (op, 3, response(op, 3))).collect();
    // 1: commits after disclosure, copying the revealed response.
    let late = commitment(1, 3, response(1, 3), SALT, DISCLOSURE + 5, 1);
    // 2: no commitment at all.
    // 3: timely commitment to a different salt than revealed.
    let wrong_salt = commitment(3, 3, response(3, 3), [0x11; 32], 120, 3);
    // 4: copies another operator/chunk's commitment record
    // wholesale; it counts for nobody here.
    let copied = honest_commitment(1, 4);
    let report = bound(
        &challenged,
        &expected,
        10,
        10,
        &[late, wrong_salt, copied],
        &[
            honest_reveal(1, 3, 1),
            honest_reveal(2, 3, 1),
            honest_reveal(3, 3, 1),
            honest_reveal(4, 3, 1),
        ],
    );
    assert_eq!(report.credited, 0);
    assert_eq!(report.rejected(BoundRejection::LateCommitment), 1);
    assert_eq!(report.rejected(BoundRejection::MissingCommitment), 2);
    assert_eq!(report.rejected(BoundRejection::CommitmentMismatch), 1);
}

#[test]
fn unassigned_public_shared_and_early_reveal_earn_zero() {
    // Operator 3 is not assigned chunk 3; operator 1's expected
    // response is (wrongly) the public root; operators 2 and 4
    // share one expected response; operator 4 also reveals early
    // in a second scenario below.
    let challenged = [(1, 3), (2, 3), (4, 3)];
    let shared_response = response(2, 3);
    let expected = [
        (1, 3, roots()[3]),
        (2, 3, shared_response),
        (4, 3, shared_response),
        (3, 3, response(3, 3)),
    ];
    let report = bound(
        &challenged,
        &expected,
        10,
        10,
        &[
            commitment(1, 3, roots()[3], SALT, 120, 1),
            commitment(2, 3, shared_response, SALT, 120, 2),
            honest_commitment(3, 3),
            commitment(4, 3, shared_response, SALT, 120, 4),
        ],
        &[
            reveal(1, 3, 1, roots()[3], SALT, 170),
            reveal(2, 3, 1, shared_response, SALT, 170),
            honest_reveal(3, 3, 1),
            reveal(4, 3, 1, shared_response, SALT, 170),
        ],
    );
    assert_eq!(report.credited, 0);
    assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);
    assert_eq!(report.rejected(BoundRejection::SharedExpectedResponse), 2);
    assert_eq!(
        report.rejected(BoundRejection::Receipt(ReceiptRejection::UnchallengedChunk)),
        1
    );

    // Early reveal (before disclosure) and missing expected entry.
    let report = bound(
        &[(1, 3), (2, 3)],
        &[(1, 3, response(1, 3))],
        10,
        10,
        &[honest_commitment(1, 3), honest_commitment(2, 3)],
        &[
            reveal(1, 3, 1, response(1, 3), SALT, DISCLOSURE - 1),
            honest_reveal(2, 3, 1),
        ],
    );
    assert_eq!(report.credited, 0);
    assert_eq!(report.rejected(BoundRejection::RevealTooEarly), 1);
    assert_eq!(report.rejected(BoundRejection::NoExpectedResponse), 1);
}

#[test]
fn commitment_equivocation_zero_and_forgery_cannot_frame_victim() {
    let challenged = [(1, 3), (2, 3)];
    let expected = [(1, 3, response(1, 3)), (2, 3, response(2, 3))];
    // Operator 1 equivocates: two different timely commitments.
    // Operator 2 is victim of a forged commitment (signed by
    // operator 1's key, naming operator 2): ignored, honest
    // operator 2 still credits.
    let forged_for_victim = commitment(2, 3, response(2, 3), [0x22; 32], 121, 1);
    let report = bound(
        &challenged,
        &expected,
        10,
        10,
        &[
            honest_commitment(1, 3),
            commitment(1, 3, response(1, 3), [0x33; 32], 122, 1),
            honest_commitment(2, 3),
            forged_for_victim,
        ],
        &[honest_reveal(1, 3, 1), honest_reveal(2, 3, 1)],
    );
    assert_eq!(report.credited, 1);
    assert_eq!(report.credited_pairs(), vec![(2, 3)]);
    assert_eq!(report.rejected(BoundRejection::CommitmentEquivocation), 1);
    assert!(report.commitments_ignored >= 1);
}

#[test]
fn copier_does_not_occupy_replication_cap_slot() {
    // Replication cap 1 for chunk 3, copier submitted first.
    let challenged = [(1, 3), (2, 3)];
    let expected = [(1, 3, response(1, 3)), (2, 3, response(2, 3))];
    let report = bound(
        &challenged,
        &expected,
        10,
        1,
        &[
            commitment(1, 3, roots()[3], SALT, 120, 1),
            honest_commitment(2, 3),
        ],
        &[
            reveal(1, 3, 1, roots()[3], SALT, 170),
            honest_reveal(2, 3, 1),
        ],
    );
    assert_eq!(report.credited, 1);
    assert_eq!(report.credited_pairs(), vec![(2, 3)]);
}

#[test]
fn ledger_replay_and_cross_batch_equivocation_earn_zero() {
    let roots_vec = roots();
    let context = VerifyContext {
        epoch: EPOCH,
        revealed: Box::leak(Box::new(revealed_seed())),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: ISSUED,
        deadline_slot: DEADLINE,
        canonical_roots: &roots_vec,
    };
    let challenged = [(1, 3)];
    let expected = [(1, 3, response(1, 3))];
    let policy = BoundChallengePolicy {
        assignment: AssignmentPolicy {
            challenged: &challenged,
            max_verified_per_operator: 10,
            replication_cap: 10,
        },
        commit_deadline_slot: COMMIT_DEADLINE,
        root_disclosure_slot: DISCLOSURE,
        expected_responses: &expected,
    };
    let reg = registry(&[1]);
    let mut ledger = BoundCreditLedger::new(EPOCH);
    let first = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &context,
            &policy,
            &reg,
            &[honest_commitment(1, 3)],
            &[honest_reveal(1, 3, 1)],
        )
        .unwrap();
    assert_eq!(first.credited, 1);
    let replay = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &context,
            &policy,
            &reg,
            &[honest_commitment(1, 3)],
            &[honest_reveal(1, 3, 1)],
        )
        .unwrap();
    assert_eq!(replay.credited, 0);
    assert_eq!(replay.rejected(BoundRejection::AlreadyCredited), 1);

    // Commitment in batch 1, different commitment + its reveal in
    // batch 2: cross-batch equivocation earns zero.
    let mut ledger = BoundCreditLedger::new(EPOCH);
    let _ = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &context,
            &policy,
            &reg,
            &[honest_commitment(1, 3)],
            &[],
        )
        .unwrap();
    let other_salt = *b"other-salt-fixture-7k2wz8x4v6n1p";
    let second = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &context,
            &policy,
            &reg,
            &[commitment(1, 3, response(1, 3), other_salt, 120, 1)],
            &[reveal(1, 3, 1, response(1, 3), other_salt, 170)],
        )
        .unwrap();
    assert_eq!(second.credited, 0);
    assert_eq!(second.rejected(BoundRejection::CommitmentEquivocation), 1);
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

#[test]
fn verified_identity_gate_and_split_cannot_multiply_credit() {
    let params = IdentityCostParams::illustrative();
    // Unverified claim gets zero weight/quota/credit.
    let regs = [registration(1, 10_000), registration(2, 10_000)];
    let verifier = |reg: &IdentityRegistration, _epoch: u64| reg.operator_id == 1;
    let set = verify_identity_set(&params, &regs, EPOCH, &verifier).unwrap();
    assert!(set.weight_of(1) > 0);
    assert_eq!(set.weight_of(2), 0);
    assert_eq!(set.slot_quota_for_epoch(EPOCH, 2, 100), Some(0));
    let alloc = allocate_bound_credit_at_epoch(EPOCH, 60_000, 100, &set, &[(1, 1_000), (2, 1_000)]);
    assert_eq!(
        alloc
            .iter()
            .find(|a| a.operator_id == 2)
            .unwrap()
            .credit_units,
        0
    );

    // Zero-cost parameters refuse the gate entirely.
    let mut free = params;
    free.work_proof_units_per_identity_epoch = 0;
    assert!(verify_identity_set(&free, &regs, EPOCH, &verifier).is_err());
    let mut no_slash = params;
    no_slash.slash_bps_on_fake = 0;
    assert!(verify_identity_set(&no_slash, &regs, EPOCH, &verifier).is_err());
    let mut short_lock = params;
    short_lock.bond_lock_epochs = 1;
    assert!(verify_identity_set(&short_lock, &regs, EPOCH, &verifier).is_err());

    // Split: one 10,000 bond vs ten 1,000 bonds, same honest
    // other weight, inflated verified counts. Summed split credit
    // and quota never exceed the single-identity bound.
    let all = |_: &IdentityRegistration, _: u64| true;
    let single_regs = [registration(100, 10_000), registration(200, 10_000)];
    let single = verify_identity_set(&params, &single_regs, EPOCH, &all).unwrap();
    let single_credit =
        allocate_bound_credit_at_epoch(EPOCH, 60_000, 100, &single, &[(100, 1_000), (200, 1_000)])
            .iter()
            .find(|a| a.operator_id == 100)
            .unwrap()
            .credit_units;
    let mut split_regs: Vec<IdentityRegistration> =
        (0..10).map(|i| registration(100 + i, 1_000)).collect();
    split_regs.push(registration(200, 10_000));
    let split = verify_identity_set(&params, &split_regs, EPOCH, &all).unwrap();
    let split_counts: Vec<(u64, u64)> = (0..10).map(|i| (100 + i, 1_000)).collect();
    let mut counts = split_counts.clone();
    counts.push((200, 1_000));
    let split_credit: u64 = allocate_bound_credit_at_epoch(EPOCH, 60_000, 100, &split, &counts)
        .iter()
        .filter(|a| (100..110).contains(&a.operator_id))
        .map(|a| a.credit_units)
        .sum();
    assert!(
        split_credit <= single_credit,
        "split {split_credit} must not exceed single {single_credit}"
    );
    let split_quota: u64 = (0..10)
        .map(|i| split.slot_quota_for_epoch(EPOCH, 100 + i, 100).unwrap())
        .sum();
    assert!(split_quota <= single.slot_quota_for_epoch(EPOCH, 100, 100).unwrap());

    // Verified assignment: unverified identity wins zero slots.
    let config = WeightedAssignmentConfig {
        epoch: EPOCH,
        seed: SEED,
        num_chunks: 20,
        replication: 1,
    };
    let report = assign_weighted_chunks_verified(&params, &regs, &config, &verifier).unwrap();
    assert!(
        report
            .assignments
            .iter()
            .all(|a| !a.operator_ids.contains(&2))
    );
}

fn work_receipt(
    receipt_id: u64,
    operator_id: u64,
    work: u8,
    evidence_hash: [u8; 32],
) -> WorkReceipt {
    WorkReceipt {
        receipt_id,
        operator_id,
        epoch: 1,
        role: ContributionRole::ReplayVerifier,
        coverage_permille: 50,
        txs_verified: 1_000,
        txs_relayed: 0,
        txs_archived: 0,
        bytes_served: 0,
        duration_secs: 3_600,
        work_key: [work; 32],
        root_evidence: Some(RootEvidence {
            hash: evidence_hash,
            // Supplied flag is ignored/recomputed by bound path.
            checked_against_canonical_root: false,
        }),
    }
}

#[test]
fn bound_aggregation_unassigned_copy_and_uncapped_earn_zero() {
    let config = EpochConfig::new(1, 100, 3);
    let root_a = [0xAA; 32];
    let root_b = [0xBB; 32];
    let assigned = [(1, [1u8; 32], root_a), (2, [2u8; 32], root_b)];
    let receipts = [
        work_receipt(1, 1, 1, root_a), // honest assigned
        work_receipt(2, 3, 1, root_a), // copied root, unassigned operator
        work_receipt(3, 1, 9, root_a), // invented work_key
        work_receipt(4, 2, 2, root_b), // assigned but no identity cap
        work_receipt(5, 1, 1, root_b), // assigned pair, wrong root
    ];
    let bound = aggregate_epoch_bound(&config, &receipts, &assigned, &[(1, 10)]).unwrap();
    assert_eq!(bound.receipts_zero_credit_unassigned, 3);
    let credit_of = |operator_id: u64| {
        bound
            .aggregation
            .operators
            .iter()
            .find(|o| o.operator_id == operator_id)
            .map(|o| o.credit_units)
            .unwrap_or(0)
    };
    assert_eq!(credit_of(1), 10, "identity cap enforced");
    assert_eq!(credit_of(2), 0, "no cap entry means zero, fail closed");
    assert_eq!(credit_of(3), 0, "unassigned copy earns zero");
    assert!(bound.credit_capped_units > 0);
    assert_eq!(
        bound.aggregation.allocated_credit_units,
        bound
            .aggregation
            .operators
            .iter()
            .map(|o| o.credit_units)
            .sum::<u64>()
    );
}
