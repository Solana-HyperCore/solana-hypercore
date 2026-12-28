#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Persistence hardening, round 2: crash recovery, compaction, and
//! the authenticated compaction manifest.
//!
//! Covers the gaps the first persistence pass left open:
//!
//! * Journal/retained appends after a batch containing *rejected*
//!   transactions (only accepted transactions consume sequence
//!   numbers, so the next `seq_start` is not `seq_start + tx_count`).
//! * Monotonic/fork/seen-prune save guards for snapshots, restart
//!   state, and anchors; previous-generation fallback that does not
//!   mask IO/oversize failures as corruption.
//! * [`SignedCompactionManifest`]: a pinned operator signer binds
//!   genesis + anchor + retained head/count + final root/next_seq,
//!   so a forged self-consistent set, a wrong signer, a tampered
//!   manifest, and rollback to an older signed manifest all fail.
//! * Recovery generation ordering: a stale `.next`/`.prev` behind
//!   the live set's hash-verified progress never overwrites newer
//!   live history, an interrupted compaction whose live set still
//!   verifies is finished by recovery, and `compact_files` refuses
//!   to stage over a verified interrupted-compaction generation.
//! * Bounded fingerprinting: an oversize sparse journal is refused
//!   from metadata, not read whole.
//!
//! Exact limits (not claimed): authentication means nothing unless
//! startup pins the signer/genesis/high-water manifest outside the
//! data directory; key custody/rotation is the caller's; unsigned
//! sets remain tamper-evident only.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::auth::sign_message;
use shc_core::persist::{
    GENESIS_HASH, Journal, PinnedSigner, RestartState, Snapshot, load_restart_state_or_previous,
    load_snapshot, previous_generation_path, read_journal, replay, save_restart_state,
    save_snapshot, snapshot_of,
};
use shc_core::persist_compact::{
    AnchorProof, CompactPaths, RecoveryAction, RetentionPolicy, append_retained_batch,
    append_retained_batch_with_next_seq, check_compaction_manifest_not_rolled_back, compact_files,
    compaction_manifest_of, load_anchor, load_compacted, load_signed_compaction_manifest,
    recover_compacted_files, save_anchor, save_signed_compaction_manifest,
    sign_compaction_manifest, verify_compacted_against_manifest, verify_compaction_manifest_chain,
    verify_files, verify_signed_compaction_manifest,
};
use shc_core::pipeline::Pipeline;
use shc_core::state::{AccountState, State};
use shc_core::system_program::RentParams;
use shc_core::types::{AccountId, account_id, tx_id};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
    encode_transaction, system_transfer_data,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "shc-persist2-{}-{unique}-{tag}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn paths(&self) -> CompactPaths {
        CompactPaths {
            snapshot: self.0.join("snapshot.bin"),
            journal: self.0.join("journal.bin"),
            anchor: self.0.join("anchor.bin"),
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn signed_transfer(
    seed: [u8; 32],
    to: AccountId,
    lamports: u64,
    blockhash: [u8; 32],
) -> (AccountId, Vec<u8>) {
    let payer = sign_message(&seed, b"").1;
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let message = encode_legacy_message(
        &header,
        &[payer, to, SYSTEM_PROGRAM_ID],
        &blockhash,
        &[CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(lamports),
        }],
    );
    let signature = sign_message(&seed, &message).0;
    (payer, encode_transaction(&[signature], &message))
}

fn funded_pipeline(recipient: AccountId) -> (Pipeline, [u8; 32]) {
    let seed = [7u8; 32];
    let (payer, _) = signed_transfer(seed, recipient, 1, [0u8; 32]);
    let mut state = State::new();
    state.insert(
        payer,
        AccountState {
            lamports: 10_000_000,
            owner: [0; 32],
            data: Vec::new(),
            nonce: 0,
            version: 1,
        },
    );
    state.insert(
        recipient,
        AccountState {
            lamports: 1_000,
            owner: [0; 32],
            data: Vec::new(),
            nonce: 0,
            version: 1,
        },
    );
    (Pipeline::new(state), seed)
}

/// Plain set: snapshot + four malformed-only batches (seq stays 0;
/// empty batches are refused).
fn plain_set(tag: &str) -> (TempDir, CompactPaths, [u8; 32]) {
    let dir = TempDir::new(tag);
    let paths = dir.paths();
    let mut state = State::new();
    state.insert(
        account_id(1),
        AccountState {
            lamports: 1_000,
            owner: [0; 32],
            data: vec![1, 2, 3],
            nonce: 0,
            version: 1,
        },
    );
    let snapshot = Snapshot {
        state,
        seen: Vec::new(),
        next_seq: 0,
    };
    let root = snapshot.state_root();
    save_snapshot(&paths.snapshot, &snapshot).expect("save snapshot");
    let mut journal = Journal::open(&paths.journal).expect("open journal");
    for _ in 0..4 {
        journal
            .append_batch_with_next_seq(0, 0, &[vec![0xde, 0xad]], root)
            .expect("malformed-only batch");
    }
    drop(journal);
    (dir, paths, root)
}

#[test]
fn journal_append_after_rejected_batch_keeps_sequence() {
    let dir = TempDir::new("rejected-seq");
    let recipient = account_id(555);
    let (mut pipeline, seed) = funded_pipeline(recipient);
    let snapshot_before = snapshot_of(&pipeline);
    let journal_path = dir.0.join("journal.bin");
    let mut journal = Journal::open(&journal_path).expect("open journal");

    // Batch 1: one valid transfer + one malformed transaction.
    // Only the valid one consumes a sequence number.
    let batch1 = vec![
        signed_transfer(seed, recipient, 100_000, [1u8; 32]).1,
        vec![0xde, 0xad, 0xbe, 0xef],
    ];
    let seq1 = pipeline.next_seq();
    let report1 = pipeline.process_batch(&batch1, 1);
    assert_eq!(report1.metrics.committed, 1);
    assert_eq!(pipeline.next_seq(), seq1 + 1, "rejection consumes no seq");
    journal
        .append_batch_with_next_seq(seq1, pipeline.next_seq(), &batch1, report1.state_root)
        .expect("journal batch with rejection");

    // A next_seq_after outside the accepted-count range is refused
    // before writing and does not poison the handle.
    let batch2 = vec![signed_transfer(seed, recipient, 25_000, [2u8; 32]).1];
    let seq2 = pipeline.next_seq();
    assert_eq!(seq2, seq1 + 1);
    assert!(
        journal
            .append_batch_with_next_seq(seq2, seq2 + 5, &batch2, [0; 32])
            .is_err(),
        "impossible next_seq_after refused"
    );
    assert!(!journal.is_poisoned());

    let report2 = pipeline.process_batch(&batch2, 1);
    assert_eq!(report2.metrics.committed, 1);
    // The exact seq the pipeline reports is accepted even though
    // batch 1 offered 2 transactions and consumed only 1 seq.
    journal
        .append_batch_with_next_seq(seq2, pipeline.next_seq(), &batch2, report2.state_root)
        .expect("journal second batch");
    drop(journal);

    // Replay reproduces the original root and sequence exactly.
    let records = read_journal(&journal_path).expect("read journal");
    assert_eq!(records.len(), 2);
    let (replayed, report) = replay(snapshot_before, &records, BTreeMap::new(), 1).expect("replay");
    assert_eq!(report.final_root, pipeline.engine().state.state_root());
    assert_eq!(replayed.next_seq(), pipeline.next_seq());

    // After a reopen the accepted count of the last batch is not in
    // the file, so the handle accepts the provable range and replay
    // remains the exact check: a wildly discontinuous seq is still
    // refused, the true next seq is accepted.
    let mut journal = Journal::open(&journal_path).expect("reopen");
    assert!(
        journal
            .append_batch_with_next_seq(99, 99, &[vec![0xde, 0xad]], report.final_root)
            .is_err()
    );
    journal
        .append_batch_with_next_seq(
            pipeline.next_seq(),
            pipeline.next_seq(),
            &[vec![0xde, 0xad]],
            report.final_root,
        )
        .expect("append at true next seq after reopen");
    drop(journal);
    assert_eq!(read_journal(&journal_path).expect("read").len(), 3);
}

#[test]
fn retained_append_sequence_from_anchor_and_rejections() {
    let (_dir, paths, root) = plain_set("retained-seq");
    compact_files(&paths, &RetentionPolicy::fold_all(), BTreeMap::new(), 1).expect("compact");
    let anchor = load_anchor(&paths.anchor).expect("anchor");
    assert_eq!(anchor.next_seq, 0);

    // Empty retained journal must continue at exactly anchor.next_seq.
    let err = append_retained_batch(&paths.journal, &anchor, 7, &[vec![0xde, 0xad]], root)
        .expect_err("wrong starting seq refused");
    assert!(err.contains("sequence discontinuity"), "unexpected: {err}");

    // A batch of one malformed transaction consumes no seq; the
    // following batch starts at the same seq.
    let malformed = vec![vec![0xaa, 0xbb]];
    append_retained_batch_with_next_seq(&paths.journal, &anchor, 0, 0, &malformed, root)
        .expect("append rejected-only batch");
    append_retained_batch_with_next_seq(&paths.journal, &anchor, 0, 0, &malformed, root)
        .expect("append malformed-only batch at same seq");
    let verify = verify_files(&paths, BTreeMap::new(), 1).expect("verify retained");
    assert_eq!(verify.retained_records, 2);
    assert_eq!(verify.final_root, root);
    assert_eq!(verify.final_next_seq, 0);
    assert_eq!(verify.total_records(), 6);
}

#[test]
fn save_guards_refuse_fork_seen_prune_and_rollback() {
    let dir = TempDir::new("save-guards");
    let mut state = State::new();
    state.insert(
        account_id(1),
        AccountState {
            lamports: 100,
            owner: [0; 32],
            data: Vec::new(),
            nonce: 0,
            version: 1,
        },
    );
    let v1 = Snapshot {
        state: state.clone(),
        seen: vec![tx_id(1), tx_id(2)],
        next_seq: 10,
    };
    let snap_path = dir.0.join("snapshot.bin");
    save_snapshot(&snap_path, &v1).expect("save v1");

    // Equal next_seq, different state: fork.
    let mut fork_state = state.clone();
    fork_state.insert(
        account_id(2),
        AccountState {
            lamports: 5,
            owner: [0; 32],
            data: Vec::new(),
            nonce: 0,
            version: 1,
        },
    );
    let fork = Snapshot {
        state: fork_state,
        seen: v1.seen.clone(),
        next_seq: 10,
    };
    let err = save_snapshot(&snap_path, &fork).expect_err("fork refused");
    assert!(err.to_string().contains("fork"), "unexpected: {err}");

    // Advancing next_seq while pruning the seen-set: refused.
    let pruned = Snapshot {
        state: state.clone(),
        seen: vec![tx_id(1)],
        next_seq: 11,
    };
    let err = save_snapshot(&snap_path, &pruned).expect_err("seen prune refused");
    assert!(err.to_string().contains("seen-set"), "unexpected: {err}");
    assert_eq!(load_snapshot(&snap_path).expect("live intact").next_seq, 10);

    // Restart state: rollback and equal-progress fork refused;
    // missing primary is an IO failure, not corruption, so the
    // previous generation must not silently roll back.
    let restart = |slot: u64, next_seq: u64, lamports: u64| {
        let mut state = State::new();
        state.insert(
            account_id(1),
            AccountState {
                lamports,
                owner: [0; 32],
                data: Vec::new(),
                nonce: 0,
                version: 1,
            },
        );
        RestartState {
            snapshot: Snapshot {
                state,
                seen: vec![tx_id(1)],
                next_seq,
            },
            lookup_tables: BTreeMap::new(),
            blockhash_queue: None,
            rent_params: RentParams::CLASSIC,
            slot,
            journal_head: GENESIS_HASH,
            journal_records: 0,
        }
    };
    let restart_path = dir.0.join("restart.bin");
    save_restart_state(&restart_path, &restart(100, 10, 100)).expect("save restart");
    save_restart_state(&restart_path, &restart(101, 11, 100)).expect("save restart v2");
    assert!(
        save_restart_state(&restart_path, &restart(100, 10, 100)).is_err(),
        "restart rollback refused"
    );
    assert!(
        save_restart_state(&restart_path, &restart(101, 11, 999)).is_err(),
        "restart fork refused"
    );

    std::fs::remove_file(&restart_path).expect("remove primary");
    assert!(previous_generation_path(&restart_path).exists());
    let err = load_restart_state_or_previous(&restart_path)
        .expect_err("missing primary must not fall back");
    assert!(err.contains("not falling back"), "unexpected error: {err}");

    // Anchor: older pruned_count over newer refused.
    let (_dir2, paths, _root) = plain_set("anchor-guard");
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");
    let anchor = load_anchor(&paths.anchor).expect("anchor");
    assert_eq!(anchor.pruned_count, 3);
    let (snapshot, _, _) = load_compacted(&paths).expect("load compacted");
    let older = AnchorProof::bound_to(1, [9u8; 32], &snapshot);
    let err = save_anchor(&paths.anchor, &older).expect_err("anchor rollback refused");
    assert!(err.contains("rollback"), "unexpected: {err}");
    assert_eq!(load_anchor(&paths.anchor).expect("anchor intact"), anchor);
}

#[test]
fn signed_compaction_manifest_authenticates_set_and_refuses_forgery() {
    let (_dir, paths, _root) = plain_set("manifest");
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");
    let (snapshot, anchor, retained) = load_compacted(&paths).expect("load compacted");

    let operator_seed = *b"operator-seed-fixture-0123456789";
    let operator_pubkey = sign_message(&operator_seed, b"").1;
    let trust = PinnedSigner::new(operator_pubkey).expect("pin signer");
    let genesis = [9u8; 32];

    let manifest = compaction_manifest_of(
        &snapshot,
        &anchor,
        &retained,
        genesis,
        GENESIS_HASH,
        BTreeMap::new(),
        1,
    )
    .expect("manifest of verified set");
    assert_eq!(manifest.total_records(), 4);
    assert_eq!(manifest.retained_records, 1);
    let signed = sign_compaction_manifest(&operator_seed, manifest).expect("sign manifest");

    // Envelope roundtrip is exact; truncation/trailing bytes fail.
    let encoded = signed.encode();
    assert_eq!(
        shc_core::persist_compact::SignedCompactionManifest::decode(&encoded).expect("decode"),
        signed
    );
    assert!(
        shc_core::persist_compact::SignedCompactionManifest::decode(&encoded[..encoded.len() - 1])
            .is_err()
    );
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(shc_core::persist_compact::SignedCompactionManifest::decode(&trailing).is_err());

    // The genuine set verifies against the manifest.
    let verify = verify_compacted_against_manifest(
        &trust,
        &signed,
        &snapshot,
        &anchor,
        &retained,
        genesis,
        Some(GENESIS_HASH),
        None,
        BTreeMap::new(),
        1,
    )
    .expect("genuine set authenticates");
    assert_eq!(verify.total_records(), 4);

    // Wrong genesis pin and wrong ancestry pin fail even though the
    // signature itself is valid.
    assert!(
        verify_compacted_against_manifest(
            &trust,
            &signed,
            &snapshot,
            &anchor,
            &retained,
            [8u8; 32],
            None,
            None,
            BTreeMap::new(),
            1,
        )
        .is_err()
    );
    assert!(
        verify_compacted_against_manifest(
            &trust,
            &signed,
            &snapshot,
            &anchor,
            &retained,
            genesis,
            Some([8u8; 32]),
            None,
            BTreeMap::new(),
            1,
        )
        .is_err()
    );

    // A valid signature from a different key is not the pinned signer.
    let attacker_signed = sign_compaction_manifest(b"attacker-seed-fixture-9876543210", manifest)
        .expect("attacker signs same manifest");
    assert!(verify_signed_compaction_manifest(&trust, &attacker_signed).is_err());

    // Tampering with a bound field breaks the signature.
    let mut tampered = signed;
    tampered.manifest.final_root[0] ^= 0xff;
    assert!(verify_signed_compaction_manifest(&trust, &tampered).is_err());

    // Forged self-consistent set: different snapshot/journal/anchor
    // whose unkeyed hashes all verify, but it is not the set the
    // operator signed.
    let (_dir2, forged_paths, _forged_root) = plain_set("manifest-forged");
    // Make the forged history genuinely different: extra empty batch
    // folded away, so pruned count and head differ.
    {
        let forged_snapshot = load_snapshot(&forged_paths.snapshot).expect("forged snapshot");
        let mut journal = Journal::open(&forged_paths.journal).expect("forged journal");
        journal
            .append_batch_with_next_seq(0, 0, &[vec![0xde, 0xad]], forged_snapshot.state_root())
            .expect("forged extra batch");
    }
    compact_files(
        &forged_paths,
        &RetentionPolicy::keep_last(1),
        BTreeMap::new(),
        1,
    )
    .expect("compact forged set");
    verify_files(&forged_paths, BTreeMap::new(), 1).expect("forged set is self-consistent");
    let (forged_snapshot, forged_anchor, forged_retained) =
        load_compacted(&forged_paths).expect("load forged");
    let err = verify_compacted_against_manifest(
        &trust,
        &signed,
        &forged_snapshot,
        &forged_anchor,
        &forged_retained,
        genesis,
        None,
        None,
        BTreeMap::new(),
        1,
    )
    .expect_err("forged set must not authenticate");
    assert!(
        err.contains("does not match signed compaction manifest"),
        "unexpected: {err}"
    );
}

#[test]
fn compaction_manifest_chain_and_rollback_gate() {
    let (_dir, paths, root) = plain_set("manifest-chain");
    let operator_seed = *b"operator-seed-fixture-0123456789";
    let trust = PinnedSigner::new(sign_message(&operator_seed, b"").1).expect("pin signer");
    let genesis = [9u8; 32];

    // Manifest 1: keep last 2 (pruned 2, retained 2, total 4).
    compact_files(&paths, &RetentionPolicy::keep_last(2), BTreeMap::new(), 1).expect("compact 1");
    let (snapshot, anchor, retained) = load_compacted(&paths).expect("load 1");
    let manifest1 = compaction_manifest_of(
        &snapshot,
        &anchor,
        &retained,
        genesis,
        GENESIS_HASH,
        BTreeMap::new(),
        1,
    )
    .expect("manifest 1");
    let signed1 = sign_compaction_manifest(&operator_seed, manifest1).expect("sign 1");

    // Manifest 2: fold all (pruned 4, retained 0, same total/root).
    // Equal progress, direct compaction successor: allowed.
    compact_files(&paths, &RetentionPolicy::fold_all(), BTreeMap::new(), 1).expect("compact 2");
    let (snapshot, anchor, retained) = load_compacted(&paths).expect("load 2");
    let manifest2 = compaction_manifest_of(
        &snapshot,
        &anchor,
        &retained,
        genesis,
        manifest1.manifest_hash(),
        BTreeMap::new(),
        1,
    )
    .expect("manifest 2");
    assert_eq!(manifest2.total_records(), manifest1.total_records());
    assert_eq!(manifest2.final_root, root);
    let signed2 = sign_compaction_manifest(&operator_seed, manifest2).expect("sign 2");
    check_compaction_manifest_not_rolled_back(&manifest1, &manifest2)
        .expect("direct compaction successor is not rollback");

    // Manifest 3: append one retained batch (total 5).
    append_retained_batch_with_next_seq(&paths.journal, &anchor, 0, 0, &[vec![0xde, 0xad]], root)
        .expect("append retained");
    let (snapshot, anchor, retained) = load_compacted(&paths).expect("load 3");
    let manifest3 = compaction_manifest_of(
        &snapshot,
        &anchor,
        &retained,
        genesis,
        manifest2.manifest_hash(),
        BTreeMap::new(),
        1,
    )
    .expect("manifest 3");
    assert_eq!(manifest3.total_records(), 5);
    let signed3 = sign_compaction_manifest(&operator_seed, manifest3).expect("sign 3");

    // Full chain verifies; dropping/reordering breaks it.
    let tip = verify_compaction_manifest_chain(&trust, &[signed1, signed2, signed3])
        .expect("chain verifies");
    assert_eq!(tip, manifest3);
    assert!(verify_compaction_manifest_chain(&trust, &[signed1, signed3]).is_err());
    assert!(verify_compaction_manifest_chain(&trust, &[signed2, signed1, signed3]).is_err());
    assert!(verify_compaction_manifest_chain(&trust, &[]).is_err());

    // Rollback to an older signed manifest is refused against the
    // high-water mark, in the gate and in set verification.
    assert!(check_compaction_manifest_not_rolled_back(&manifest3, &manifest1).is_err());
    assert!(
        verify_compacted_against_manifest(
            &trust,
            &signed1,
            &snapshot,
            &anchor,
            &retained,
            genesis,
            None,
            Some(&manifest3),
            BTreeMap::new(),
            1,
        )
        .is_err()
    );

    // Manifest file save: newer saves, older is refused, previous
    // generation preserved.
    let manifest_path = _dir.0.join("manifest.bin");
    save_signed_compaction_manifest(&manifest_path, &trust, &signed2).expect("save manifest 2");
    save_signed_compaction_manifest(&manifest_path, &trust, &signed3).expect("save manifest 3");
    assert_eq!(
        load_signed_compaction_manifest(&manifest_path).expect("load manifest"),
        signed3
    );
    assert_eq!(
        load_signed_compaction_manifest(&previous_generation_path(&manifest_path))
            .expect("load previous manifest"),
        signed2
    );
    assert!(
        save_signed_compaction_manifest(&manifest_path, &trust, &signed1).is_err(),
        "saving an older manifest over a newer one is rollback"
    );
    assert_eq!(
        load_signed_compaction_manifest(&manifest_path).expect("manifest intact"),
        signed3
    );
}

#[test]
fn recovery_finishes_interrupted_compaction_and_compact_refuses_to_overwrite_it() {
    let (_dir, paths, root) = plain_set("interrupted");
    // Simulate a crash after staging `.next` but before any live
    // file was replaced: live is the old plain set, `.next` is its
    // exact compaction.
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");
    let next = paths.next_paths();
    let previous = paths.previous_paths();
    std::fs::copy(&paths.snapshot, &next.snapshot).expect("stage next snapshot");
    std::fs::copy(&paths.journal, &next.journal).expect("stage next journal");
    std::fs::copy(&paths.anchor, &next.anchor).expect("stage next anchor");
    std::fs::copy(&previous.snapshot, &paths.snapshot).expect("live back to plain snapshot");
    std::fs::copy(&previous.journal, &paths.journal).expect("live back to plain journal");
    std::fs::remove_file(&paths.anchor).expect("live anchor absent (plain set)");
    verify_files(&next, BTreeMap::new(), 1).expect("next verifies");

    // Compaction must not stage over the interrupted generation.
    let err = compact_files(&paths, &RetentionPolicy::fold_all(), BTreeMap::new(), 1)
        .expect_err("compact over interrupted generation refused");
    assert!(err.contains("recover_compacted_files"), "unexpected: {err}");
    assert!(next.anchor.exists(), "next generation preserved");

    // Recovery finishes the interrupted compaction even though the
    // live plain set verifies on its own.
    let recovery = recover_compacted_files(&paths, BTreeMap::new(), 1).expect("recover");
    assert_eq!(recovery.action, RecoveryAction::CompletedNextGeneration);
    assert_eq!(recovery.verify.pruned_count, 3);
    assert_eq!(recovery.verify.final_root, root);
    assert!(!next.anchor.exists(), "next cleaned after completion");
    verify_files(&paths, BTreeMap::new(), 1).expect("live verifies");
}

#[test]
fn recovery_refuses_stale_generations_behind_live_progress() {
    let (_dir, paths, root) = plain_set("stale-gen");
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");
    // Stage a copy of the current set as `.next` (as a crash after
    // commit but before cleanup would leave), then advance the live
    // set with another retained batch: live progress is now 5,
    // both generations account for 4.
    let next = paths.next_paths();
    std::fs::copy(&paths.snapshot, &next.snapshot).expect("copy next snapshot");
    std::fs::copy(&paths.journal, &next.journal).expect("copy next journal");
    std::fs::copy(&paths.anchor, &next.anchor).expect("copy next anchor");
    let anchor = load_anchor(&paths.anchor).expect("anchor");
    append_retained_batch_with_next_seq(&paths.journal, &anchor, 0, 0, &[vec![0xde, 0xad]], root)
        .expect("append retained");
    let live_journal_before = std::fs::read(&paths.journal).expect("live journal bytes");

    // Corrupt the live snapshot. The journal's verified prefix
    // still proves progress 5, so neither stale generation may be
    // installed over it.
    let mut snapshot_bytes = std::fs::read(&paths.snapshot).expect("snapshot bytes");
    let last = snapshot_bytes.len() - 1;
    snapshot_bytes[last] ^= 0xff;
    std::fs::write(&paths.snapshot, &snapshot_bytes).expect("corrupt snapshot");

    let err = recover_compacted_files(&paths, BTreeMap::new(), 1)
        .expect_err("stale generations must not roll back live history");
    assert!(err.contains("stale"), "unexpected: {err}");
    assert_eq!(
        std::fs::read(&paths.journal).expect("live journal untouched"),
        live_journal_before,
        "recovery left newer live journal as found"
    );
}

#[test]
fn compact_files_refuses_oversize_journal_from_metadata() {
    let dir = TempDir::new("oversize");
    let paths = dir.paths();
    let (_keep, plain_paths, _root) = plain_set("oversize-plain");
    std::fs::copy(&plain_paths.snapshot, &paths.snapshot).expect("copy snapshot");
    // Sparse journal past the cap: refused from metadata by the
    // bounded fingerprint/loaders, never read whole.
    std::fs::File::create(&paths.journal)
        .expect("create journal")
        .set_len(shc_core::persist::MAX_JOURNAL_FILE_BYTES + 1)
        .expect("sparse journal");
    let err = compact_files(&paths, &RetentionPolicy::fold_all(), BTreeMap::new(), 1)
        .expect_err("oversize journal refused");
    assert!(err.contains("exceeds max"), "unexpected: {err}");
}
