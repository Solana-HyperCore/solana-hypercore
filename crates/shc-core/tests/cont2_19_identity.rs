//! (identity/small-operator): predictable expected
//! responses earn zero, slash bps that floors to zero slashable
//! units at the minimum bond refuses the verified-identity gate,
//! the small-operator work key has its own signer purpose (so
//! purpose separation can refuse validator-key reuse as work key),
//! and terminal identity workflows take no new checklist
//! attestations. Accounting only: no token, no payout promise.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::hash::hash_domain;
use shc_core::identity_workflow::{
    ChecklistItem, Cluster, Economics, IdentityWorkflow, KeySet, Phase, WorkflowError,
};
use shc_core::key_isolation::{
    GuardConfig, GuardedSigner, InProcessTestSigner, KeyMetadata, KeyPurpose, SignError, Signer,
    validate_purpose_separation, verify_purpose_signature,
};
use shc_core::small_operator::identity::{
    IdentityCostParams, IdentityRegistration, verify_identity_set,
};
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundRejection, BoundReveal, ReceiptSubmission,
    RevealedSeed, RootCommitment, RootCommitmentSubmission, SeedCommitment, VerifyContext,
    WORK_PROOF_RECEIPT_VERSION, WorkKeyRegistration, WorkProofReceipt, bound_reveal_signing_bytes,
    derive_challenge_id, root_commitment_digest, seed_commitment_digest, verify_bound_credit,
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
fn pubkey(op: u64) -> [u8; 32] {
    sign_message(&key_seed(op), b"pubkey probe").1
}
fn registry() -> Vec<WorkKeyRegistration> {
    [1u64, 2]
        .iter()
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
fn reveal(op: u64, chunk: u64, resp: [u8; 32]) -> BoundReveal {
    let receipt = receipt(op, chunk);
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

#[test]
fn predictable_expected_response_earns_zero() {
    let roots = roots();
    let ctx = VerifyContext {
        epoch: EPOCH,
        revealed: revealed(),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: 100,
        deadline_slot: 200,
        canonical_roots: &roots,
    };
    let reg = registry();
    let challenged = [(1, 3), (2, 3)];
    let run = |expected: &[(u64, u64, [u8; 32])], resp: [u8; 32]| {
        let policy = BoundChallengePolicy {
            assignment: AssignmentPolicy {
                challenged: &challenged,
                max_verified_per_operator: 2,
                replication_cap: 10,
            },
            commit_deadline_slot: 130,
            root_disclosure_slot: 160,
            expected_responses: expected,
        };
        verify_bound_credit(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[commitment(1, 3, resp)],
            &[reveal(1, 3, resp)],
        )
        .unwrap()
    };

    // Honest control: digest-shaped private response credits.
    let expected = [(1, 3, response(1, 3)), (2, 3, response(2, 3))];
    assert_eq!(run(&expected, response(1, 3)).credited, 1);

    // Guessable expected responses need no execution: a copier
    // commits the patterned value itself before the deadline.
    // Repeated byte, small integer, +/-1 sequence, short period.
    let mut small_int = [0u8; 32];
    small_int[31] = 1;
    let mut seq = [0u8; 32];
    for (i, b) in seq.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut period = [0u8; 32];
    for (i, b) in period.iter_mut().enumerate() {
        *b = b"wxyz"[i % 4];
    }
    for predictable in [[42u8; 32], small_int, seq, period] {
        let expected = [(1, 3, predictable), (2, 3, response(2, 3))];
        let report = run(&expected, predictable);
        assert_eq!(
            report.credited, 0,
            "predictable response credited: {report:?}"
        );
        assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);
    }
}

fn registration(operator_id: u64, bond_units: u64) -> IdentityRegistration {
    let mut digest = [0u8; 32];
    digest[24..].copy_from_slice(&operator_id.to_be_bytes());
    digest[0] = 0x5A;
    IdentityRegistration {
        operator_id,
        bond_id: operator_id,
        bond_units,
        work_proof_units: 50,
        work_proof_digest: digest,
        registered_epoch: EPOCH - 1,
        lock_until_epoch: EPOCH + 1,
    }
}

#[test]
fn slash_bps_flooring_to_zero_at_min_bond_refuses_gate() {
    let verifier = |_: &IdentityRegistration, _: u64| true;
    let regs = [registration(1, 1_000)];

    // 1 bp of the 1,000-unit minimum bond floors to 0 slashable
    // units: a minimum-bond identity's proven fake would cost no
    // bond, so the gate refuses the parameters outright.
    let mut params = IdentityCostParams::illustrative();
    params.slash_bps_on_fake = 1;
    assert!(verify_identity_set(&params, &regs, EPOCH, &verifier).is_err());

    // 10 bps slashes exactly 1 unit at the minimum bond: admitted,
    // and the evaluated identity really carries that 1 unit.
    params.slash_bps_on_fake = 10;
    let set = verify_identity_set(&params, &regs, EPOCH, &verifier).unwrap();
    assert_eq!(set.identities()[0].slashable_units, 1);
    assert!(set.identities()[0].eligible());
}

#[test]
fn work_key_has_own_purpose_and_cannot_reuse_validator_key() {
    let mut work = InProcessTestSigner::new([0x31u8; 32], KeyPurpose::Work);
    let digest = [9u8; 32];
    let sig = work.sign_digest(KeyPurpose::Work, &digest).unwrap();
    assert!(verify_purpose_signature(
        &work.metadata().public_key,
        KeyPurpose::Work,
        &digest,
        &sig
    ));
    // A work signature is not a vote/identity signature, and the
    // work key refuses to sign as one.
    for purpose in [KeyPurpose::Vote, KeyPurpose::Identity, KeyPurpose::Withdraw] {
        assert!(!verify_purpose_signature(
            &work.metadata().public_key,
            purpose,
            &digest,
            &sig
        ));
        assert!(matches!(
            work.sign_digest(purpose, &digest),
            Err(SignError::PurposeMismatch { .. })
        ));
    }
    assert_eq!(KeyPurpose::Work.to_string(), "work");

    // Purpose separation now sees the work key: reusing the vote
    // key as the work key is refused; a distinct work key passes.
    let vote = InProcessTestSigner::new([0x32u8; 32], KeyPurpose::Vote);
    let reused = KeyMetadata {
        purpose: KeyPurpose::Work,
        ..*vote.metadata()
    };
    assert!(matches!(
        validate_purpose_separation(&[*vote.metadata(), reused]),
        Err(SignError::KeyReusedAcrossPurposes { .. })
    ));
    assert_eq!(
        validate_purpose_separation(&[*vote.metadata(), *work.metadata()]),
        Ok(())
    );

    // Through the guard, a vote request to the work key is a
    // purpose mismatch and consumes no quota.
    let mut guarded = GuardedSigner::new(
        InProcessTestSigner::new([0x33u8; 32], KeyPurpose::Work),
        GuardConfig {
            max_signatures_per_window: 3,
            window_ms: 1_000,
            max_total_signatures: None,
            audit_capacity: 16,
            allow_unbound_signing: true,
            authorized_validator: None,
        },
    )
    .unwrap();
    assert!(matches!(
        guarded.sign_digest_at(KeyPurpose::Vote, &digest, 0),
        Err(SignError::PurposeMismatch { .. })
    ));
    guarded
        .sign_digest_at(KeyPurpose::Work, &digest, 0)
        .unwrap();
    assert_eq!(guarded.counts().approved, 1);
}

fn workflow() -> IdentityWorkflow {
    let keys = KeySet {
        identity: [1u8; 32],
        vote_account: [2u8; 32],
        authorized_voter: [3u8; 32],
        withdraw_authority: [4u8; 32],
        stake_account: [5u8; 32],
        stake_staker: [6u8; 32],
        stake_withdrawer: [7u8; 32],
        voter_equals_identity_acknowledged: false,
    };
    let economics = Economics {
        vote_account_rent_lamports: 2_000_000,
        stake_account_rent_lamports: 2_300_000,
        min_delegation_lamports: 1_000_000_000,
        identity_fee_buffer_lamports: 500_000_000,
        commission_percent: 5,
        identity_balance_lamports: 600_000_000,
        delegation_lamports: 2_000_000_000,
        stake_funding_balance_lamports: 3_000_000_000,
    };
    IdentityWorkflow::new(Cluster::Devnet, keys, economics).unwrap()
}

#[test]
fn aborted_workflow_takes_no_new_attestations() {
    let mut wf = workflow();
    wf.record_checklist_attestation(ChecklistItem::LevelAPeerObserver)
        .unwrap();
    wf.abort("operator stop");
    assert_eq!(wf.phase(), Phase::Aborted);
    // The checklist cannot be completed after the abort; the
    // recorded state stays exactly what was gated before it.
    assert_eq!(
        wf.record_checklist_attestation(ChecklistItem::PrivateMixedClientCluster),
        Err(WorkflowError::Aborted)
    );
    assert!(wf.checklist().is_passed(ChecklistItem::LevelAPeerObserver));
    assert!(
        !wf.checklist()
            .is_passed(ChecklistItem::PrivateMixedClientCluster)
    );
    assert!(!wf.checklist().is_complete());
}
