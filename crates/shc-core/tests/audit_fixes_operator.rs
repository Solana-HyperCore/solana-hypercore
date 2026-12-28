#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Regression tests for internal (small operator),
//! 2026-12-16. Real established primitives only: SHA-256
//! domain-separated digests and strict Ed25519 via `ed25519-dalek`.
//!
//! Fixed here: challenged-set/quota/replication enforcement,
//! cross-batch duplicate/equivocation state (`ReceiptLedger`),
//! whole-set griefing (skip bad registration/registry/receipt
//! records), and fake-root vs forgery ordering (signature first,
//! full signed evidence records).
//!
//! Exact Critical blockers pinned, not hidden: copying the
//! canonical root still verifies (execution is NOT proven), and
//! identity/registry claims are unverified until custody binds
//! bond <-> operator <-> work key and a named proof system
//! verifies work bound to identity+epoch. Replication counts
//! identities, not independent actors.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::contribution::{
    COPIED_ROOT_LIMIT_LABEL, EpochConfig, RootEvidence, WorkReceipt, aggregate_epoch_checked,
};
use shc_core::hash::hash_domain;
use shc_core::small_operator::Role;
use shc_core::small_operator::identity::{
    IDENTITY_CLAIMS_LABEL, IdentityCostParams, IdentityRegistration, Ineligibility,
    eligible_operator_ids, evaluate_registrations, evaluate_verified_registrations,
};
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, COPY_ROOT_LIMIT_LABEL, IDENTITY_BINDING_BLOCKER_LABEL, ReceiptLedger,
    ReceiptRejection, ReceiptSubmission, RevealedSeed, SeedCommitment, VerifyContext,
    WORK_PROOF_RECEIPT_VERSION, WorkKeyRegistration, WorkProofReceipt, derive_challenge_id,
    seed_commitment_digest, verify_receipts, verify_receipts_with_assignment, verify_seed_reveal,
};
use std::collections::BTreeMap;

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

fn signed_receipt(operator_id: u64, chunk_id: u64, nonce: u64) -> WorkProofReceipt {
    signed_receipt_root(operator_id, chunk_id, nonce, roots()[chunk_id as usize])
}

fn signed_receipt_root(
    operator_id: u64,
    chunk_id: u64,
    nonce: u64,
    root: [u8; 32],
) -> WorkProofReceipt {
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

fn context(roots: &[[u8; 32]]) -> VerifyContext<'_> {
    VerifyContext {
        epoch: EPOCH,
        revealed: Box::leak(Box::new(revealed_seed())),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: 100,
        deadline_slot: 200,
        canonical_roots: roots,
    }
}

#[test]
fn unchallenged_quota_and_replication_are_enforced() {
    let roots = roots();
    let reg = registry(&[1, 2, 3]);
    let ctx = context(&roots);

    // Unchallenged: correctly signed canonical receipt for a chunk
    // the operator was not challenged on earns nothing. The plain
    // unenforced classifier verifies it and says so.
    let challenged = [(1, 0), (1, 1)];
    let policy = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 10,
        replication_cap: 10,
    };
    let subs = [sub(signed_receipt(1, 0, 1)), sub(signed_receipt(1, 5, 2))];
    let report = verify_receipts_with_assignment(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy,
        &reg,
        &subs,
    )
    .unwrap();
    assert!(report.assignment_enforced);
    assert_eq!(report.verified, 1);
    assert_eq!(report.rejected(ReceiptRejection::UnchallengedChunk), 1);
    let unenforced = verify_receipts(&hash_domain, &verify_signature, &ctx, &reg, &subs).unwrap();
    assert!(!unenforced.assignment_enforced);
    assert_eq!(unenforced.verified, 2);

    // Quota: 3 challenged chunks, quota 2 -> exactly 2 verify.
    let challenged = [(1, 0), (1, 1), (1, 2)];
    let policy = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 2,
        replication_cap: 10,
    };
    let subs = [
        sub(signed_receipt(1, 0, 1)),
        sub(signed_receipt(1, 1, 2)),
        sub(signed_receipt(1, 2, 3)),
    ];
    let report = verify_receipts_with_assignment(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy,
        &reg,
        &subs,
    )
    .unwrap();
    assert_eq!(report.verified, 2);
    assert_eq!(report.rejected(ReceiptRejection::QuotaExceeded), 1);

    // Replication: 3 operators challenged on chunk 0, cap 2 ->
    // exactly 2 verify, input order cannot change the count.
    let challenged = [(1, 0), (2, 0), (3, 0)];
    let policy = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 10,
        replication_cap: 2,
    };
    let subs = [
        sub(signed_receipt(3, 0, 1)),
        sub(signed_receipt(1, 0, 1)),
        sub(signed_receipt(2, 0, 1)),
    ];
    let report = verify_receipts_with_assignment(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy,
        &reg,
        &subs,
    )
    .unwrap();
    assert_eq!(report.verified, 2);
    assert_eq!(report.rejected(ReceiptRejection::ReplicationCapExceeded), 1);
}

#[test]
fn ledger_blocks_cross_batch_replay_equivocation_quota_replication() {
    let roots = roots();
    let reg = registry(&[1, 2]);
    let ctx = context(&roots);
    let challenged: Vec<(u64, u64)> = (1..=2u64)
        .flat_map(|op| (0..4u64).map(move |chunk| (op, chunk)))
        .collect();

    // Duplicate receipt and duplicate work across batches.
    let policy = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 10,
        replication_cap: 10,
    };
    let mut ledger = ReceiptLedger::new(EPOCH);
    let honest = signed_receipt(1, 0, 1);
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(honest)],
        )
        .unwrap();
    assert_eq!(report.verified, 1);
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(honest), sub(signed_receipt(1, 0, 2))],
        )
        .unwrap();
    assert_eq!(report.verified, 0);
    assert_eq!(report.rejected(ReceiptRejection::DuplicateReceipt), 1);
    assert_eq!(report.rejected(ReceiptRejection::DuplicateWork), 1);
    assert_eq!(ledger.credited_receipts(), 1);

    // Equivocation split across batches: same nonce, different
    // signed content. Evidence carries both full receipts, the
    // operator is marked, and later receipts earn nothing.
    let mut ledger = ReceiptLedger::new(EPOCH);
    let a = signed_receipt(1, 0, 7);
    let b = signed_receipt(1, 1, 7);
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(a)],
        )
        .unwrap();
    assert_eq!(report.verified, 1);
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(b)],
        )
        .unwrap();
    assert_eq!(report.verified, 0);
    assert_eq!(report.rejected(ReceiptRejection::Equivocation), 1);
    assert_eq!(report.equivocations.len(), 1);
    assert_eq!(report.equivocations[0].receipts.len(), 2);
    assert!(ledger.is_equivocated(1));
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(signed_receipt(1, 2, 8))],
        )
        .unwrap();
    assert_eq!(report.verified, 0);
    assert_eq!(report.rejected(ReceiptRejection::Equivocation), 1);

    // Quota across batches: quota 1, second batch earns nothing.
    let policy = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 1,
        replication_cap: 10,
    };
    let mut ledger = ReceiptLedger::new(EPOCH);
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(signed_receipt(1, 0, 1))],
        )
        .unwrap();
    assert_eq!(report.verified, 1);
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(signed_receipt(1, 1, 2))],
        )
        .unwrap();
    assert_eq!(report.verified, 0);
    assert_eq!(report.rejected(ReceiptRejection::QuotaExceeded), 1);

    // Replication cap across batches: cap 1 on chunk 0.
    let policy = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 10,
        replication_cap: 1,
    };
    let mut ledger = ReceiptLedger::new(EPOCH);
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(signed_receipt(1, 0, 1))],
        )
        .unwrap();
    assert_eq!(report.verified, 1);
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(signed_receipt(2, 0, 1))],
        )
        .unwrap();
    assert_eq!(report.verified, 0);
    assert_eq!(report.rejected(ReceiptRejection::ReplicationCapExceeded), 1);

    // A forgery naming a victim never poisons the victim's nonce:
    // forged nonce 9 first, honest nonce 9 still verifies.
    let policy = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 10,
        replication_cap: 10,
    };
    let mut ledger = ReceiptLedger::new(EPOCH);
    let mut forged = signed_receipt(1, 0, 9);
    forged.signature = sign_message(&key_seed(2), &forged.signing_bytes()).0;
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(forged)],
        )
        .unwrap();
    assert_eq!(report.rejected(ReceiptRejection::InvalidSignature), 1);
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(signed_receipt(1, 0, 9))],
        )
        .unwrap();
    assert_eq!(report.verified, 1);
}

#[test]
fn signed_fake_root_is_evidence_forgery_is_not() {
    let roots = roots();
    let reg = registry(&[1, 3]);
    let ctx = context(&roots);
    // Genuinely signed fake root (attributable).
    let fake_root = signed_receipt_root(3, 3, 1, roots[9]);
    // Forged fake root naming operator 3, signed by operator 1:
    // must be InvalidSignature, never framing evidence.
    let mut forged_fake = signed_receipt_root(3, 4, 1, roots[9]);
    forged_fake.signature = sign_message(&key_seed(1), &forged_fake.signing_bytes()).0;
    // Tampered after signing.
    let mut tampered = signed_receipt(1, 3, 1);
    tampered.claimed_root = roots[4];

    let report = verify_receipts(
        &hash_domain,
        &verify_signature,
        &ctx,
        &reg,
        &[sub(fake_root), sub(forged_fake), sub(tampered)],
    )
    .unwrap();
    assert_eq!(report.verified, 0);
    assert_eq!(report.rejected(ReceiptRejection::RootMismatch), 1);
    assert_eq!(report.rejected(ReceiptRejection::InvalidSignature), 2);
    assert_eq!(report.signed_root_mismatches.len(), 1);
    let evidence = &report.signed_root_mismatches[0];
    assert_eq!(evidence.operator_id, 3);
    assert_eq!(evidence.receipt, fake_root);
    assert_eq!(evidence.canonical_root, roots[3]);
    // Self-checking: signature verifies, root differs.
    assert!(verify_signature(
        &pubkey(3),
        &evidence.receipt.signature,
        &evidence.receipt.signing_bytes()
    ));
    assert_ne!(evidence.receipt.claimed_root, evidence.canonical_root);
    assert!(ReceiptRejection::RootMismatch.is_attributable_evidence());
    assert!(!ReceiptRejection::InvalidSignature.is_attributable_evidence());
    assert!(!ReceiptRejection::InvalidSignature.signature_was_verified());
}

#[test]
fn registry_griefing_skips_bad_entries_honest_still_verify() {
    let roots = roots();
    let ctx = context(&roots);
    let mut reg = registry(&[1, 2]);
    // Attacker appends colliding/malformed entries: duplicate
    // operator 1 with a different key, operator 3 reusing
    // operator 1's key, zero operator, zero pubkey.
    reg.push(WorkKeyRegistration {
        operator_id: 1,
        work_pubkey: pubkey(99),
        registered_epoch: EPOCH - 1,
        revoked_epoch: None,
    });
    reg.push(WorkKeyRegistration {
        operator_id: 3,
        work_pubkey: pubkey(1),
        registered_epoch: EPOCH - 1,
        revoked_epoch: None,
    });
    reg.push(WorkKeyRegistration {
        operator_id: 0,
        work_pubkey: pubkey(98),
        registered_epoch: EPOCH - 1,
        revoked_epoch: None,
    });
    reg.push(WorkKeyRegistration {
        operator_id: 4,
        work_pubkey: [0u8; 32],
        registered_epoch: EPOCH - 1,
        revoked_epoch: None,
    });
    let report = verify_receipts(
        &hash_domain,
        &verify_signature,
        &ctx,
        &reg,
        &[sub(signed_receipt(1, 0, 1)), sub(signed_receipt(2, 0, 1))],
    )
    .unwrap();
    assert_eq!(report.verified, 2);
    assert_eq!(report.registry_entries_skipped, 4);
}

fn identity_reg(operator_id: u64, bond_units: u64) -> IdentityRegistration {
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

#[test]
fn identity_griefing_skips_colliders_and_verified_gate() {
    let params = IdentityCostParams::illustrative();
    let honest1 = identity_reg(1, 5_000);
    let honest2 = identity_reg(2, 5_000);
    // Attacker records colliding with honest claims.
    let mut dup_bond = identity_reg(99, 5_000);
    dup_bond.bond_id = honest1.bond_id;
    let mut dup_digest = identity_reg(98, 5_000);
    dup_digest.work_proof_digest = honest2.work_proof_digest;
    let dup_operator = identity_reg(1, 5_000);
    let mut zero_bond = identity_reg(97, 5_000);
    zero_bond.bond_id = 0;

    let evaluated = evaluate_registrations(
        &params,
        &[
            honest1,
            honest2,
            dup_bond,
            dup_digest,
            dup_operator,
            zero_bond,
        ],
        1,
    )
    .unwrap();
    assert_eq!(eligible_operator_ids(&evaluated), vec![1, 2]);
    for id in [1u64, 2] {
        let entry = evaluated
            .iter()
            .find(|e| e.operator_id == id && e.eligible())
            .unwrap();
        assert_eq!(entry.weight, 50);
    }
    for id in [97u64, 98, 99] {
        let entry = evaluated.iter().find(|e| e.operator_id == id).unwrap();
        assert_eq!(entry.weight, 0);
        assert!(!entry.reasons.is_empty());
    }
    assert!(
        evaluated
            .iter()
            .any(|e| e.reasons.contains(&Ineligibility::DuplicateBondId))
    );
    assert!(
        evaluated
            .iter()
            .any(|e| e.reasons.contains(&Ineligibility::DuplicateWorkProofDigest))
    );

    // Total-weight cap: cap-exceeding registration gets zero,
    // earlier honest registration keeps weight (no set rejection).
    let mut capped = params;
    capped.max_total_weight = 15;
    let evaluated = evaluate_registrations(
        &capped,
        &[identity_reg(1, 1_000), identity_reg(2, 1_000)],
        1,
    )
    .unwrap();
    assert_eq!(evaluated[0].weight, 10);
    assert_eq!(evaluated[1].weight, 0);
    assert_eq!(
        evaluated[1].reasons,
        vec![Ineligibility::TotalWeightCapExceeded]
    );

    // Gated path: unverified claims get zero weight. The closure
    // is a labelled stand-in; no custody verifier exists yet.
    let verifier = |reg: &IdentityRegistration, _epoch: u64| reg.operator_id == 1;
    let evaluated = evaluate_verified_registrations(
        &params,
        &[identity_reg(1, 5_000), identity_reg(2, 5_000)],
        1,
        &verifier,
    )
    .unwrap();
    assert_eq!(evaluated[0].weight, 50);
    assert_eq!(evaluated[1].weight, 0);
    assert_eq!(evaluated[1].reasons, vec![Ineligibility::UnverifiedClaim]);
    assert!(IDENTITY_CLAIMS_LABEL.contains("self-declared"));
    assert!(IDENTITY_BINDING_BLOCKER_LABEL.contains("self-declared"));
}

fn contribution_receipt(
    receipt_id: u64,
    operator_id: u64,
    work: u8,
    evidence_hash: [u8; 32],
    flag: bool,
) -> WorkReceipt {
    WorkReceipt {
        receipt_id,
        operator_id,
        epoch: 1,
        role: Role::ReplayVerifier,
        coverage_permille: 50,
        txs_verified: 1_000,
        txs_relayed: 0,
        txs_archived: 0,
        bytes_served: 0,
        duration_secs: 3_600,
        work_key: [work; 32],
        root_evidence: Some(RootEvidence {
            hash: evidence_hash,
            checked_against_canonical_root: flag,
        }),
    }
}

#[test]
fn contribution_checked_roots_and_skip_invalid() {
    let config = EpochConfig::new(1, 100, 3);
    let root_a = [0xAA; 32];
    let root_b = [0xBB; 32];
    let canonical: BTreeMap<[u8; 32], [u8; 32]> = [([1u8; 32], root_a), ([2u8; 32], root_b)]
        .into_iter()
        .collect();
    // Honest: correct root, flag false (flag must be ignored).
    let honest = contribution_receipt(1, 10, 1, root_a, false);
    // Fake: invented root, flag true (flag must not earn).
    let fake = contribution_receipt(2, 20, 2, [9u8; 32], true);
    // Invalid: zero coverage; skipped, epoch not rejected.
    let mut invalid = contribution_receipt(3, 30, 1, root_a, true);
    invalid.coverage_permille = 0;
    // Duplicate receipt id of the honest receipt.
    let duplicate = contribution_receipt(1, 40, 2, root_b, true);

    let agg =
        aggregate_epoch_checked(&config, &[honest, fake, invalid, duplicate], &canonical).unwrap();
    // Receipt-id scope is per operator, so op 40 reusing
    // op 10's id cannot zero op 10; only the invalid receipt skips.
    assert_eq!(agg.receipts_skipped_invalid, 1);
    let credit = |id: u64| {
        agg.operators
            .iter()
            .find(|o| o.operator_id == id)
            .map(|o| o.credit_units)
            .unwrap_or(0)
    };
    assert_eq!(credit(10), 50);
    assert_eq!(credit(20), 0);
    assert_eq!(credit(30), 0);
    assert_eq!(credit(40), 50);
    assert!(COPIED_ROOT_LIMIT_LABEL.contains("NOT proven"));
}

#[test]
fn copied_root_still_verifies_named_critical_limit() {
    // Honest limit, pinned on purpose: operator 2 copies the
    // canonical root from a peer, signs it in-window for its
    // challenged chunk, and verifies through the enforced ledger
    // path. Execution is not proven; credit must not be read as
    // proof of work until proof-of-re-execution exists.
    let roots = roots();
    let reg = registry(&[2]);
    let ctx = context(&roots);
    let challenged = [(2, 3)];
    let policy = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 1,
        replication_cap: 1,
    };
    let mut ledger = ReceiptLedger::new(EPOCH);
    let copied = signed_receipt(2, 3, 1);
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(copied)],
        )
        .unwrap();
    assert_eq!(report.verified, 1);
    assert!(COPY_ROOT_LIMIT_LABEL.contains("NOT proven"));
}
