//! Small-operator copy/Sybil credit fixes.
//! Batch-public values (work pubkey, receipt digest/signature) as
//! the expected private response or as salt earn zero, low-entropy
//! salts earn zero, and BoundCreditLedger cross-batch quota/cap
//! selection is seed-rank ordered, never input-ordered.
//! Accounting only: no token, no payout promise.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::hash::hash_domain;
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundCreditLedger, BoundRejection, BoundReveal,
    ReceiptRejection, ReceiptSubmission, RevealedSeed, RootCommitment, RootCommitmentSubmission,
    SeedCommitment, VerifyContext, WORK_PROOF_RECEIPT_VERSION, WorkKeyRegistration,
    WorkProofReceipt, bound_reveal_signing_bytes, derive_challenge_id, root_commitment_digest,
    seed_commitment_digest, verify_bound_credit, verify_seed_reveal,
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
    replication_cap: u64,
) -> BoundChallengePolicy<'a> {
    BoundChallengePolicy {
        assignment: AssignmentPolicy {
            challenged,
            max_verified_per_operator: 2,
            replication_cap,
        },
        commit_deadline_slot: 130,
        root_disclosure_slot: 160,
        expected_responses: expected,
    }
}

#[test]
fn batch_public_values_as_response_or_salt_earn_zero() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = registry(&[1, 2]);
    let challenged = [(1, 3), (2, 3)];

    // Honest control: private response + CSPRNG-shaped salt credits.
    let expected = [(1, 3, response(1, 3)), (2, 3, response(2, 3))];
    let report = verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected, 10),
        &reg,
        &[commitment(1, 3, response(1, 3), SALT)],
        &[reveal(1, 3, response(1, 3), SALT)],
    )
    .unwrap();
    assert_eq!(report.credited, 1, "{report:?}");

    // Expected response equal to a value the operator knows before
    // the commit deadline with no execution: own work pubkey,
    // another operator's work pubkey, own receipt digest (receipt
    // fields are public/self-chosen), own receipt signature half.
    // Timely commit + reveal of the copied value must earn zero.
    let own_receipt = receipt(1, 3, 4);
    let mut sig_half = [0u8; 32];
    sig_half.copy_from_slice(&own_receipt.signature[..32]);
    for public in [
        pubkey(1),
        pubkey(2),
        own_receipt.digest(&hash_domain),
        sig_half,
    ] {
        let expected = [(1, 3, public), (2, 3, response(2, 3))];
        let report = verify_bound_credit(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy(&challenged, &expected, 10),
            &reg,
            &[commitment(1, 3, public, SALT)],
            &[reveal(1, 3, public, SALT)],
        )
        .unwrap();
        assert_eq!(report.credited, 0, "public value credited: {report:?}");
        assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);
    }

    // Expected response equal to a submitted commitment's
    // signature half (known to its signer before committing the
    // credited pair): zero.
    let dummy = commitment(2, 3, response(2, 3), SALT);
    let mut commit_sig_half = [0u8; 32];
    commit_sig_half.copy_from_slice(&dummy.commitment.signature[32..]);
    let expected = [(1, 3, commit_sig_half), (2, 3, response(2, 3))];
    let report = verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected, 10),
        &reg,
        &[dummy, commitment(1, 3, commit_sig_half, SALT)],
        &[reveal(1, 3, commit_sig_half, SALT)],
    )
    .unwrap();
    assert_eq!(report.credited, 0, "{report:?}");
    assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);

    // Salt equal to the (public) work pubkey hides nothing: zero.
    let expected = [(1, 3, response(1, 3)), (2, 3, response(2, 3))];
    let report = verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy(&challenged, &expected, 10),
        &reg,
        &[commitment(1, 3, response(1, 3), pubkey(1))],
        &[reveal(1, 3, response(1, 3), pubkey(1))],
    )
    .unwrap();
    assert_eq!(report.credited, 0, "{report:?}");
    assert_eq!(report.rejected(BoundRejection::PredictableSalt), 1);
}

#[test]
fn low_entropy_salt_earns_zero() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = registry(&[1, 2]);
    let challenged = [(1, 3), (2, 3)];
    let expected = [(1, 3, response(1, 3)), (2, 3, response(2, 3))];

    // Guessable salts let a copier dictionary-search the timely
    // commitment, recover the response, and commit it under its
    // own identity before the deadline.
    let mut small_int = [0u8; 32];
    small_int[31] = 1;
    let mut padded = [0u8; 32];
    padded[..7].copy_from_slice(b"hunter2");
    let mut period4 = [0u8; 32];
    for (i, b) in period4.iter_mut().enumerate() {
        *b = b"abcd"[i % 4];
    }
    // Four distinct byte values, all non-zero, no short period.
    let distinct4: [u8; 32] = [
        10, 40, 20, 30, 40, 10, 30, 20, 30, 20, 40, 10, 20, 30, 10, 40, 40, 30, 10, 20, 10, 40, 20,
        30, 20, 10, 40, 30, 30, 40, 20, 10,
    ];
    for salt in [small_int, padded, period4, distinct4] {
        let report = verify_bound_credit(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy(&challenged, &expected, 10),
            &reg,
            &[commitment(1, 3, response(1, 3), salt)],
            &[reveal(1, 3, response(1, 3), salt)],
        )
        .unwrap();
        assert_eq!(report.credited, 0, "low-entropy salt credited: {report:?}");
        assert_eq!(report.rejected(BoundRejection::PredictableSalt), 1);
    }
}

#[test]
fn bound_ledger_cross_batch_slot_is_seed_rank_not_input_order() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = registry(&[1, 2, 3]);
    let challenged = [(1, 3), (2, 3), (3, 3)];
    let expected: Vec<(u64, u64, [u8; 32])> = challenged
        .iter()
        .map(|&(op, chunk)| (op, chunk, response(op, chunk)))
        .collect();
    // Replication cap 2: batch 1 credits operator 1, leaving one
    // cross-batch slot that operators 2 and 3 contend for in
    // batch 2. The winner must be seed-rank determined: listing a
    // copier/Sybil first must not front-run the slot.
    let run = |order: [u64; 2]| -> Vec<(u64, u64)> {
        let mut ledger = BoundCreditLedger::new(EPOCH);
        let pol = policy(&challenged, &expected, 2);
        let first = ledger
            .verify_batch(
                &hash_domain,
                &verify_signature,
                &ctx,
                &pol,
                &reg,
                &[commitment(1, 3, response(1, 3), SALT)],
                &[reveal(1, 3, response(1, 3), SALT)],
            )
            .unwrap();
        assert_eq!(first.credited, 1, "{first:?}");
        let commitments: Vec<_> = order
            .iter()
            .map(|&op| commitment(op, 3, response(op, 3), SALT))
            .collect();
        let reveals: Vec<_> = order
            .iter()
            .map(|&op| reveal(op, 3, response(op, 3), SALT))
            .collect();
        let second = ledger
            .verify_batch(
                &hash_domain,
                &verify_signature,
                &ctx,
                &pol,
                &reg,
                &commitments,
                &reveals,
            )
            .unwrap();
        assert_eq!(second.credited, 1, "{second:?}");
        assert_eq!(
            second.rejected(BoundRejection::Receipt(
                ReceiptRejection::ReplicationCapExceeded
            )),
            1,
            "{second:?}"
        );
        ledger.final_credited_pairs()
    };
    let forward = run([2, 3]);
    let reversed = run([3, 2]);
    assert_eq!(forward, reversed, "input order changed who got credit");
    assert_eq!(forward.len(), 2);
    assert!(forward.contains(&(1, 3)));
}
