#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Core regression tests.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::contribution::{
    BoundAssignment, EpochConfig, SignedWorkReceipt, WorkReceipt, aggregate_epoch_bound_signed,
    aggregate_epoch_checked,
};
use shc_core::hash::{Sha256, hash_domain, sha256};
use shc_core::key_isolation::{IsolatedSignerStub, KeyPurpose};
use shc_core::persist::{
    Checkpoint, GENESIS_HASH, Journal, PinnedSigner, RestartState, Sha256DomainHasher, Snapshot,
    check_checkpoint_not_rolled_back, checkpoint_of_restart, decode_snapshot, encode_snapshot,
    save_snapshot, sign_checkpoint, verify_restart_against_checkpoint_pinned,
};
use shc_core::persist_compact::{
    AnchorProof, CompactPaths, decode_anchor, encode_anchor, verify_anchor_binding,
};
use shc_core::small_operator::Role;
use shc_core::small_operator::identity::{
    IdentityCostParams, IdentityRegistration, evaluate_registrations,
};
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundRejection, BoundReveal, ReceiptLedger,
    ReceiptSubmission, RevealedSeed, RootCommitment, RootCommitmentSubmission, SeedCommitment,
    VerifyContext, WORK_PROOF_RECEIPT_VERSION, WorkKeyRegistration, WorkProofReceipt,
    bound_reveal_signing_bytes, derive_challenge_id, root_commitment_digest,
    seed_commitment_digest, verify_bound_credit, verify_seed_reveal,
};
use shc_core::snapshot_bootstrap::{
    BootstrapManifest, ChunkLedger, ChunkOffer, MANIFEST_VERSION, SnapshotKind, derive_chunk_hash,
};
use shc_core::state::State;
use shc_core::system_program::RentParams;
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

fn key_seed(id: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[24..].copy_from_slice(&id.to_be_bytes());
    seed[0] = 0xA5;
    seed
}
fn pubkey(id: u64) -> [u8; 32] {
    sign_message(&key_seed(id), b"probe").1
}
fn roots() -> Vec<[u8; 32]> {
    (0..10u64)
        .map(|c| hash_domain(b"root", &[&c.to_be_bytes()]))
        .collect()
}
fn receipt(op: u64, chunk: u64, nonce: u64, root: [u8; 32]) -> WorkProofReceipt {
    let mut r = WorkProofReceipt {
        version: WORK_PROOF_RECEIPT_VERSION,
        operator_id: op,
        epoch: EPOCH,
        chunk_id: chunk,
        challenge_id: derive_challenge_id(&hash_domain, &SEED, EPOCH, op, chunk),
        claimed_root: root,
        txs_verified: 1000,
        nonce,
        signature: [0; 64],
    };
    r.signature = sign_message(&key_seed(op), &r.signing_bytes()).0;
    r
}
fn registry(ops: &[u64]) -> Vec<WorkKeyRegistration> {
    ops.iter()
        .map(|&operator_id| WorkKeyRegistration {
            operator_id,
            work_pubkey: pubkey(operator_id),
            registered_epoch: EPOCH - 1,
            revoked_epoch: None,
        })
        .collect()
}
fn context<'a>(roots: &'a [[u8; 32]]) -> VerifyContext<'a> {
    VerifyContext {
        epoch: EPOCH,
        revealed: Box::leak(Box::new(revealed_seed())),
        num_chunks: 10,
        txs_per_chunk: 1000,
        issued_slot: 100,
        deadline_slot: 200,
        canonical_roots: roots,
    }
}

// Ineligible front-runner cannot burn bond id / digest.
#[test]
fn d02_ineligible_claim_does_not_burn_bond_or_digest() {
    let params = IdentityCostParams::illustrative();
    let digest = [9u8; 32];
    let bad = IdentityRegistration {
        operator_id: 1,
        bond_id: 42,
        bond_units: 0, // ineligible
        work_proof_units: params.work_proof_units_per_identity_epoch,
        work_proof_digest: digest,
        registered_epoch: EPOCH - 1,
        lock_until_epoch: EPOCH + 10,
    };
    let good = IdentityRegistration {
        operator_id: 2,
        bond_id: 42,
        bond_units: params.min_bond_units,
        work_proof_units: params.work_proof_units_per_identity_epoch,
        work_proof_digest: digest,
        registered_epoch: EPOCH - 1,
        lock_until_epoch: EPOCH + 10,
    };
    let evaluated = evaluate_registrations(&params, &[bad, good], EPOCH).unwrap();
    let good = evaluated.iter().find(|e| e.operator_id == 2).unwrap();
    assert!(good.weight > 0, "victim must keep weight: {good:?}");
}

// Cross-batch different-nonce root conflict marks
// equivocation; binding change refused.
#[test]
fn d08_cross_batch_root_conflict_and_d17_binding() {
    let roots = roots();
    let reg = registry(&[1]);
    let ctx = context(&roots);
    let challenged = [(1, 0)];
    let policy = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 10,
        replication_cap: 10,
    };
    let mut ledger = ReceiptLedger::new(EPOCH);
    let sub = |r| ReceiptSubmission {
        receipt: r,
        observed_slot: 150,
    };
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(receipt(1, 0, 1, roots[0]))],
        )
        .unwrap();
    assert_eq!(report.verified, 1);
    // Same operator+chunk, different nonce, different signed root.
    let report = ledger
        .verify_batch(
            &hash_domain,
            &verify_signature,
            &ctx,
            &policy,
            &reg,
            &[sub(receipt(1, 0, 2, [3u8; 32]))],
        )
        .unwrap();
    assert_eq!(report.verified, 0);
    assert!(ledger.is_equivocated(1), "must be marked equivocated");
    // Binding change: different policy in a later batch refused.
    let policy2 = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 1,
        replication_cap: 10,
    };
    assert!(
        ledger
            .verify_batch(&hash_domain, &verify_signature, &ctx, &policy2, &reg, &[])
            .is_err()
    );
}

// Revoked first registry entry does not block rotated key.
#[test]
fn d16_rotated_key_wins_over_revoked_first_entry() {
    let roots = roots();
    let ctx = context(&roots);
    let reg = vec![
        WorkKeyRegistration {
            operator_id: 1,
            work_pubkey: pubkey(99),
            registered_epoch: EPOCH - 2,
            revoked_epoch: Some(EPOCH - 1),
        },
        WorkKeyRegistration {
            operator_id: 1,
            work_pubkey: pubkey(1),
            registered_epoch: EPOCH - 1,
            revoked_epoch: None,
        },
    ];
    let challenged = [(1, 0)];
    let policy = AssignmentPolicy {
        challenged: &challenged,
        max_verified_per_operator: 10,
        replication_cap: 10,
    };
    let report = shc_core::small_operator::work_proof::verify_receipts_with_assignment(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy,
        &reg,
        &[ReceiptSubmission {
            receipt: receipt(1, 0, 1, roots[0]),
            observed_slot: 150,
        }],
    )
    .unwrap();
    assert_eq!(report.verified, 1);
}

// Forged reveal is not attributable evidence.
#[test]
fn d03_forged_reveal_not_attributable() {
    let roots = roots();
    let ctx = context(&roots);
    let response = hash_domain(b"resp", &[&1u64.to_be_bytes()]);
    let salt = [0x5Au8; 32];
    let challenge_id = derive_challenge_id(&hash_domain, &SEED, EPOCH, 1, 0);
    let mut commitment = RootCommitment {
        operator_id: 1,
        epoch: EPOCH,
        chunk_id: 0,
        challenge_id,
        commitment: root_commitment_digest(
            &hash_domain,
            1,
            EPOCH,
            0,
            &challenge_id,
            130,
            160,
            &response,
            &salt,
        ),
        signature: [0; 64],
    };
    commitment.signature = sign_message(&key_seed(1), &commitment.signing_bytes()).0;
    // Reveal signed by attacker key 2, with zero salt (attributable
    // class if checked before signature).
    let r = receipt(1, 0, 1, roots[0]);
    let bytes = bound_reveal_signing_bytes(
        1,
        EPOCH,
        0,
        &challenge_id,
        130,
        160,
        &response,
        &[0; 32],
        &r.digest(&hash_domain),
    );
    let reveal = BoundReveal {
        submission: ReceiptSubmission {
            receipt: r,
            observed_slot: 170,
        },
        response_root: response,
        salt: [0; 32],
        signature: sign_message(&key_seed(2), &bytes).0,
    };
    let challenged = [(1, 0)];
    let expected = [(1, 0, response)];
    let policy = BoundChallengePolicy {
        assignment: AssignmentPolicy {
            challenged: &challenged,
            max_verified_per_operator: 10,
            replication_cap: 10,
        },
        commit_deadline_slot: 130,
        root_disclosure_slot: 160,
        expected_responses: &expected,
    };
    let report = verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &ctx,
        &policy,
        &registry(&[1]),
        &[RootCommitmentSubmission {
            commitment,
            observed_slot: 120,
        }],
        &[reveal],
    )
    .unwrap();
    assert_eq!(report.credited, 0);
    for verdict in &report.verdicts {
        if let Some(reason) = verdict.rejection {
            assert!(
                !reason.is_attributable(),
                "forged reveal framed as {reason:?}"
            );
            assert_eq!(reason, BoundRejection::InvalidRevealSignature);
        }
    }
}

// Signed bound receipts; duplicate ids both rejected;
// zero-credit work counted as uncredited.
#[test]
fn d05_signed_bound_and_d19_duplicate_ids() {
    let config = EpochConfig::new(EPOCH, 1000, 10);
    let work_key = [4u8; 32];
    let mk = |id: u64, op: u64, txs: u64| WorkReceipt {
        receipt_id: id,
        operator_id: op,
        epoch: EPOCH,
        role: Role::ReplayVerifier,
        coverage_permille: 1000,
        txs_verified: txs,
        txs_relayed: 0,
        txs_archived: 0,
        bytes_served: 0,
        duration_secs: 60,
        work_key,
        root_evidence: Some(shc_core::contribution::RootEvidence {
            hash: [6; 32],
            checked_against_canonical_root: true,
        }),
    };
    let sign = |r: WorkReceipt, signer: u64| SignedWorkReceipt {
        signature: sign_message(&key_seed(signer), &r.signing_bytes()).0,
        receipt: r,
    };
    let assignments = vec![BoundAssignment {
        operator_id: 1,
        work_key,
        assigned_root: [6; 32],
        role: Role::ReplayVerifier,
        max_coverage_permille: 1000,
        max_txs_verified: 1000,
        max_txs_relayed: 0,
        max_txs_archived: 0,
        max_bytes_served: 0,
        max_duration_secs: 3600,
    }];
    let caps: Vec<(u64, u64)> = vec![(1, 1000)];
    let keys: Vec<(u64, [u8; 32])> = vec![(1, pubkey(1))];
    // Honest earns; forged (signed by 2) and inflated earn zero.
    let report = aggregate_epoch_bound_signed(
        &config,
        &[
            sign(mk(1, 1, 500), 1),
            sign(mk(2, 1, 500), 2),
            sign(mk(3, 1, 999_999), 1),
        ],
        &assignments,
        &caps,
        &keys,
        &verify_signature,
    )
    .unwrap();
    let op1 = report
        .aggregation
        .operators
        .iter()
        .find(|o| o.operator_id == 1);
    assert!(op1.is_some_and(|o| o.credit_units > 0), "{report:?}");
    assert_eq!(report.receipts_zero_credit_unassigned, 2);

    // Receipt-id scope is per operator — same-operator
    // duplicates are both rejected, but another operator reusing
    // the id cannot grief (not skipped; zero here only because no
    // canonical root was supplied).
    let report =
        aggregate_epoch_checked(&config, &[mk(7, 1, 500), mk(7, 1, 500)], &BTreeMap::new())
            .unwrap();
    assert_eq!(report.allocated_credit_units, 0);
    assert_eq!(report.receipts_skipped_invalid, 2);
    let report =
        aggregate_epoch_checked(&config, &[mk(7, 1, 500), mk(7, 2, 500)], &BTreeMap::new())
            .unwrap();
    assert_eq!(report.receipts_skipped_invalid, 0);
}

// Anchor binds seen set; emptied seen fails; legacy unbound fails.
#[test]
fn d04_anchor_binds_seen_set() {
    let snapshot = Snapshot {
        state: State::new(),
        seen: vec![[1u8; 32], [2u8; 32]],
        next_seq: 10,
    };
    let anchor = AnchorProof::genesis(&snapshot);
    verify_anchor_binding(&snapshot, &anchor, &[]).unwrap();
    let emptied = Snapshot {
        seen: vec![],
        ..snapshot.clone()
    };
    assert!(verify_anchor_binding(&emptied, &anchor, &[]).is_err());
    let legacy = AnchorProof::new(0, [0; 32], snapshot.state_root(), 10);
    assert!(verify_anchor_binding(&snapshot, &legacy, &[]).is_err());
    let decoded = decode_anchor(&encode_anchor(&anchor)).unwrap();
    assert_eq!(decoded, anchor);
}

// Pinned genesis + equal-progress fork.
#[test]
fn d06_pinned_checkpoint_and_fork() {
    let genesis = [8u8; 32];
    let restart = RestartState {
        snapshot: Snapshot {
            state: State::new(),
            seen: vec![[1; 32]],
            next_seq: 50,
        },
        lookup_tables: BTreeMap::new(),
        blockhash_queue: None,
        rent_params: RentParams {
            lamports_per_byte_year: 6960,
            exemption_years: 1,
            account_overhead_bytes: 128,
        },
        slot: 100,
        journal_head: GENESIS_HASH,
        journal_records: 0,
    };
    let checkpoint = checkpoint_of_restart(&restart, genesis, GENESIS_HASH);
    let signed = sign_checkpoint(&key_seed(1), checkpoint).unwrap();
    let anchor = PinnedSigner::new(signed.signer).unwrap();
    // Correct pin verifies; wrong pinned genesis refused.
    verify_restart_against_checkpoint_pinned(&anchor, &signed, &restart, genesis, None, None)
        .unwrap();
    assert!(
        verify_restart_against_checkpoint_pinned(&anchor, &signed, &restart, [9; 32], None, None)
            .is_err()
    );
    // Equal next_seq, different seen hash = fork even at higher slot.
    let mut fork: Checkpoint = checkpoint;
    fork.slot = 101;
    fork.seen_hash = [5; 32];
    assert!(check_checkpoint_not_rolled_back(&checkpoint, &fork).is_err());
}

// Journal seq continuity, path aliasing, snapshot
// integrity-first + monotonic save.
#[test]
fn d20_d21_d22_persist_guards() {
    let dir = std::env::temp_dir().join(format!("shc-audit2d-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Journal: seq discontinuity refused.
    let journal_path = dir.join("journal.bin");
    std::fs::write(&journal_path, b"").unwrap();
    let mut journal = Journal::open(&journal_path).unwrap();
    journal.append_batch(0, &[vec![1]], [1; 32]).unwrap();
    assert!(journal.append_batch(99, &[vec![2]], [2; 32]).is_err());

    // Path aliasing refused.
    let paths = CompactPaths {
        snapshot: dir.join("same.bin"),
        journal: dir.join("same.bin"),
        anchor: dir.join("anchor.bin"),
    };
    assert!(paths.validate().is_err());

    // Snapshot decode: corrupt payload fails integrity.
    let snapshot = Snapshot {
        state: State::new(),
        seen: vec![[1; 32]],
        next_seq: 20,
    };
    let mut bytes = encode_snapshot(&snapshot);
    bytes[20] ^= 0xff;
    assert!(decode_snapshot(&bytes).is_err());

    // Monotonic save: older over newer refused.
    let snap_path = dir.join("snapshot.bin");
    save_snapshot(&snap_path, &snapshot).unwrap();
    let older = Snapshot {
        next_seq: 10,
        ..snapshot.clone()
    };
    assert!(save_snapshot(&snap_path, &older).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

// Hash-only offers do not complete; content hash binds root.
#[test]
fn d23_hash_only_not_complete_d24_content_binds_root() {
    let payload = [7u8; 100];
    let mut manifest = BootstrapManifest {
        version: MANIFEST_VERSION,
        genesis_hash: [1; 32],
        slot: 10,
        epoch: 0,
        slots_per_epoch: 100,
        kind: SnapshotKind::Full,
        total_len: 100,
        chunk_size: 50,
        chunk_hashes: vec![[1; 32], [3; 32]],
        content_hash: [2; 32],
        state_root: [3; 32],
        account_count: 1,
    };
    let hasher = Sha256DomainHasher;
    for i in 0..2u32 {
        manifest.chunk_hashes[i as usize] = derive_chunk_hash(
            &hasher,
            &manifest,
            i,
            &payload[i as usize * 50..(i as usize + 1) * 50],
        )
        .unwrap();
    }
    manifest.finalize_content_hash(&hasher).unwrap();
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    for i in 0..2u32 {
        ledger
            .accept(ChunkOffer {
                identity: manifest.identity(),
                index: i,
                observed_len: 50,
                observed_hash: manifest.chunk_hashes[i as usize],
            })
            .unwrap();
    }
    assert!(ledger.is_hash_complete());
    assert!(
        !ledger.is_content_complete(),
        "hash-only must not content-complete (D-23)"
    );
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    for i in 0..2u32 {
        ledger
            .accept_bytes(i, &payload[i as usize * 50..(i as usize + 1) * 50], &hasher)
            .unwrap();
    }
    assert!(ledger.is_content_complete());

    // Same chunks, different state root -> different content hash.
    let mut other = manifest.clone();
    other.state_root = [4; 32];
    other.finalize_content_hash(&hasher).unwrap();
    assert_ne!(other.content_hash, manifest.content_hash);
}

// Stub metadata, streaming hash, epoch accessors via
// identity set are covered in-module; here stub + hash.
#[test]
fn d30_stub_not_production_d32_streaming() {
    let stub = IsolatedSignerStub::without_channel(pubkey(1), KeyPurpose::Vote);
    assert!(shc_core::key_isolation::Signer::metadata(&stub).is_insecure_for_production());
    let mut hasher = Sha256::new();
    hasher.update(b"ab");
    hasher.update(b"c");
    assert_eq!(hasher.finalize(), sha256(b"abc"));
    let data = vec![0xabu8; 100_000];
    let mut hasher = Sha256::new();
    for chunk in data.chunks(999) {
        hasher.update(chunk);
    }
    assert_eq!(hasher.finalize(), sha256(&data));
}
