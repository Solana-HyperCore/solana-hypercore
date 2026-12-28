#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Regression tests for internal audit findings
//! (persistence/snapshot), 2026-12-16.
//!
//! Fixed here: generation-based compaction commit (`.next` staged and
//! verified from disk, `.prev` preserved, anchor last) with explicit
//! `recover_compacted_files`; torn-journal salvage/truncation with a
//! `.torn` backup (plain and retained); journal handle poisoning and
//! external-change detection; `save_snapshot`/`save_anchor` refusing
//! to overwrite the last loadable file, with one previous generation
//! kept; size-capped file reads; replay sequence/chain checks;
//! snapshot-sync total-length cap, exact proof depth, saturating
//! counters, duplicate partial indices reported.
//!
//! Exact blocker, not fixed: authentication. Every hash is
//! unkeyed, so a writer can forge or roll back a self-consistent
//! snapshot + journal + anchor and all checks pass. Closing it needs
//! a trust anchor outside the data directory — an operator key
//! signing/MACing the artifacts, or an externally pinned expected
//! root + journal head hash checked at startup. No key management,
//! signature scheme, or pinning store exists in these modules, and
//! the manifest in `snapshot_sync` likewise has no slot/genesis/
//! state-root identity until its format changes. (snapshot
//! not capturing lookup tables/blockhash queue/rent params) also
//! remains: it needs a snapshot format change plus pipeline wiring
//! outside this track's files.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::persist::{
    Journal, MAX_ACCOUNT_DATA, MAX_JOURNAL_FILE_BYTES, MAX_SNAPSHOT_FILE_BYTES, Snapshot,
    load_snapshot, load_snapshot_or_previous, load_snapshot_with_limit, previous_generation_path,
    read_journal, read_journal_with_limit, replay, salvage_journal, save_snapshot,
    truncate_journal_to_valid,
};
use shc_core::persist_compact::{
    CompactPaths, RecoveryAction, RetentionPolicy, compact_files, load_anchor,
    read_retained_journal_with_limit, recover_compacted_files, salvage_retained_journal,
    save_anchor, truncate_retained_journal_to_valid, verify_files,
};
use shc_core::snapshot_sync::{MAX_TOTAL_LEN, SnapshotManifest, SnapshotReceiver, SnapshotSource};
use shc_core::state::{AccountState, State};
use shc_core::types::account_id;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "shc-audit-persist-{}-{unique}-{tag}",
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

fn snapshot_with(next_seq: u64, lamports: u64) -> Snapshot {
    let mut state = State::new();
    state.insert(
        account_id(1),
        AccountState {
            lamports,
            owner: [0; 32],
            data: vec![1, 2, 3],
            nonce: 0,
            version: 1,
        },
    );
    Snapshot {
        state,
        seen: Vec::new(),
        next_seq,
    }
}

/// Plain set: snapshot + journal of four malformed-only batches
/// (rejected txs consume no sequence numbers, so every
/// `seq_start`/`next_seq` stays 0; empty batches are refused).
fn plain_set(tag: &str) -> (TempDir, CompactPaths, [u8; 32]) {
    let dir = TempDir::new(tag);
    let paths = dir.paths();
    let snapshot = snapshot_with(0, 1_000);
    let root = snapshot.state_root();
    save_snapshot(&paths.snapshot, &snapshot).expect("save snapshot");
    let mut journal = Journal::open(&paths.journal).expect("open journal");
    for _ in 0..4 {
        journal
            .append_batch_with_next_seq(0, 0, &[vec![0xde, 0xad]], root)
            .expect("append malformed-only batch");
    }
    drop(journal);
    (dir, paths, root)
}

#[test]
fn compaction_keeps_previous_generation_and_removes_next() {
    let (_dir, paths, root) = plain_set("compact-gen");
    let report =
        compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");
    assert_eq!(report.folded, 3);
    assert_eq!(report.root_after, root);

    // Live set verifies; next generation cleaned up.
    let verify = verify_files(&paths, BTreeMap::new(), 1).expect("verify live");
    assert_eq!(verify.final_root, root);
    let next = paths.next_paths();
    assert!(!next.snapshot.exists() && !next.journal.exists() && !next.anchor.exists());

    // Previous generation is the pre-compaction plain set: snapshot +
    // full genesis journal, and no anchor (absence is identity).
    let previous = paths.previous_paths();
    assert!(previous.snapshot.exists() && previous.journal.exists());
    assert!(!previous.anchor.exists(), "plain set had no anchor");
    assert_eq!(
        read_journal(&previous.journal).expect("prev journal").len(),
        4
    );
    assert_eq!(
        load_snapshot(&previous.snapshot)
            .expect("prev snapshot")
            .state_root(),
        root
    );

    // Recovery on a healthy live set changes nothing.
    let recovery = recover_compacted_files(&paths, BTreeMap::new(), 1).expect("recover healthy");
    assert_eq!(recovery.action, RecoveryAction::LiveValid);
    assert_eq!(recovery.verify.final_root, root);
}

#[test]
fn interrupted_commit_is_finished_from_next_generation() {
    let (_dir, paths, root) = plain_set("finish-next");
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");

    // Simulate a crash mid-commit of a later compaction: a complete
    // verified .next generation exists, but the live snapshot was
    // already replaced while journal/anchor are still the old set.
    // Here the "new" generation is the current compacted set and the
    // live snapshot is rolled back to the previous plain snapshot,
    // which no longer binds the live anchor.
    let next = paths.next_paths();
    std::fs::copy(&paths.snapshot, &next.snapshot).expect("stage next snapshot");
    std::fs::copy(&paths.journal, &next.journal).expect("stage next journal");
    std::fs::copy(&paths.anchor, &next.anchor).expect("stage next anchor");
    let previous = paths.previous_paths();
    // Make the live set mixed: old journal (4 genesis records) with
    // the new anchor/snapshot.
    std::fs::copy(&previous.journal, &paths.journal).expect("mix live journal");
    assert!(
        verify_files(&paths, BTreeMap::new(), 1).is_err(),
        "mixed live set"
    );

    // Compaction refuses to overwrite recovery material.
    let err = compact_files(&paths, &RetentionPolicy::fold_all(), BTreeMap::new(), 1)
        .expect_err("compact mixed set");
    assert!(err.contains("recover_compacted_files"), "unexpected: {err}");
    assert!(next.anchor.exists(), "next generation preserved");

    let recovery = recover_compacted_files(&paths, BTreeMap::new(), 1).expect("recover");
    assert_eq!(recovery.action, RecoveryAction::CompletedNextGeneration);
    assert_eq!(recovery.verify.final_root, root);
    assert_eq!(recovery.verify.pruned_count, 3);
    assert!(!next.snapshot.exists(), "next cleaned after completion");
    verify_files(&paths, BTreeMap::new(), 1).expect("live verifies after recovery");
}

#[test]
fn corrupted_live_without_next_restores_previous_generation() {
    let (_dir, paths, root) = plain_set("restore-prev");
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");

    // Corrupt the live retained journal; no .next generation exists.
    let mut journal_bytes = std::fs::read(&paths.journal).expect("read journal");
    journal_bytes[8] ^= 0xff;
    std::fs::write(&paths.journal, &journal_bytes).expect("corrupt journal");
    assert!(verify_files(&paths, BTreeMap::new(), 1).is_err());

    let recovery = recover_compacted_files(&paths, BTreeMap::new(), 1).expect("recover");
    assert_eq!(recovery.action, RecoveryAction::RestoredPreviousGeneration);
    assert_eq!(recovery.verify.final_root, root);
    assert_eq!(recovery.verify.pruned_count, 0, "rolled back to plain set");
    // Live set is the plain pre-compaction set again, anchor removed.
    assert!(!paths.anchor.exists());
    assert_eq!(
        read_journal(&paths.journal)
            .expect("restored journal")
            .len(),
        4
    );
    // Previous generation is copied, not moved: recovery is retryable.
    assert!(paths.previous_paths().journal.exists());
}

#[test]
fn recovery_without_any_valid_generation_leaves_live_untouched() {
    let (_dir, paths, _root) = plain_set("no-gen");
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");
    let previous = paths.previous_paths();
    std::fs::remove_file(&previous.snapshot).expect("remove prev snapshot");
    std::fs::remove_file(&previous.journal).expect("remove prev journal");

    let mut journal_bytes = std::fs::read(&paths.journal).expect("read journal");
    journal_bytes[8] ^= 0xff;
    std::fs::write(&paths.journal, &journal_bytes).expect("corrupt journal");
    let live_before = std::fs::read(&paths.journal).expect("live bytes");

    let err = recover_compacted_files(&paths, BTreeMap::new(), 1).expect_err("no generation");
    assert!(err.contains("live set invalid"), "unexpected: {err}");
    assert!(
        err.contains("previous generation unusable"),
        "unexpected: {err}"
    );
    assert_eq!(
        std::fs::read(&paths.journal).expect("live after"),
        live_before
    );
}

#[test]
fn torn_journal_tail_salvages_and_truncates_with_backup() {
    let dir = TempDir::new("torn");
    let path = dir.0.join("journal.bin");
    let root = [7u8; 32];
    let mut journal = Journal::open(&path).expect("open");
    journal
        .append_batch(0, &[vec![1, 2, 3]], root)
        .expect("append 1");
    journal
        .append_batch(1, &[vec![4, 5]], root)
        .expect("append 2");
    journal.append_batch(2, &[vec![6]], root).expect("append 3");
    drop(journal);

    // Crash mid-append of record 3: keep only part of it.
    let full = std::fs::read(&path).expect("read journal");
    let torn = &full[..full.len() - 10];
    std::fs::write(&path, torn).expect("write torn");
    assert!(read_journal(&path).is_err(), "torn tail rejected normally");

    // Salvage is read-only and reports the verified prefix exactly.
    let salvage = salvage_journal(&path).expect("salvage");
    assert_eq!(salvage.records.len(), 2);
    assert!(salvage.dropped_bytes > 0);
    assert!(salvage.reason.is_some());
    assert_eq!(
        salvage.valid_bytes + salvage.dropped_bytes,
        torn.len() as u64
    );
    assert_eq!(std::fs::read(&path).expect("unchanged"), torn);

    // Truncation preserves the dropped tail, then the journal reads
    // and appends continue the chain from record 2.
    let dropped = torn[salvage.valid_bytes as usize..].to_vec();
    let truncation = truncate_journal_to_valid(&path).expect("truncate");
    assert_eq!(truncation.kept_records, 2);
    assert_eq!(truncation.dropped_bytes, dropped.len() as u64);
    let backup = truncation.backup_path.expect("backup path");
    assert_eq!(std::fs::read(&backup).expect("backup bytes"), dropped);
    assert_eq!(read_journal(&path).expect("reads after truncate").len(), 2);

    let mut journal = Journal::open(&path).expect("reopen");
    journal
        .append_batch(2, &[vec![9]], root)
        .expect("append after salvage");
    drop(journal);
    assert_eq!(read_journal(&path).expect("chain continues").len(), 3);

    // Truncating a valid journal is a byte-identical no-op.
    let before = std::fs::read(&path).expect("bytes before");
    let truncation = truncate_journal_to_valid(&path).expect("truncate valid");
    assert_eq!(truncation.dropped_bytes, 0);
    assert!(truncation.backup_path.is_none());
    assert_eq!(std::fs::read(&path).expect("bytes after"), before);
}

#[test]
fn corrupt_middle_record_ends_salvage_prefix_there() {
    let dir = TempDir::new("corrupt-middle");
    let path = dir.0.join("journal.bin");
    let mut journal = Journal::open(&path).expect("open");
    journal
        .append_batch(0, &[vec![1]], [1u8; 32])
        .expect("append 1");
    journal
        .append_batch(1, &[vec![2]], [2u8; 32])
        .expect("append 2");
    drop(journal);
    let mut bytes = std::fs::read(&path).expect("read");
    bytes[8] ^= 0xff; // first record payload
    std::fs::write(&path, &bytes).expect("write corrupt");

    let salvage = salvage_journal(&path).expect("salvage");
    assert_eq!(
        salvage.records.len(),
        0,
        "later records chain through corrupt one"
    );
    assert_eq!(salvage.dropped_bytes, bytes.len() as u64);
}

#[test]
fn journal_handle_poisons_on_external_change() {
    let dir = TempDir::new("poison");
    let path = dir.0.join("journal.bin");
    let mut journal = Journal::open(&path).expect("open");
    journal
        .append_batch(0, &[vec![1]], [1u8; 32])
        .expect("append 1");
    assert!(!journal.is_poisoned());

    // Another writer appends behind this handle's back.
    let mut bytes = std::fs::read(&path).expect("read");
    bytes.extend_from_slice(&[0xaa; 16]);
    std::fs::write(&path, &bytes).expect("external append");
    let len_after_external = bytes.len();

    let err = journal
        .append_batch(1, &[vec![2]], [2u8; 32])
        .expect_err("external change refused");
    assert!(err.contains("changed externally"), "unexpected: {err}");
    assert!(journal.is_poisoned());
    // A retry cannot append after the unverified tail.
    assert!(journal.append_batch(1, &[vec![2]], [2u8; 32]).is_err());
    assert_eq!(
        std::fs::metadata(&path).expect("metadata").len(),
        len_after_external as u64,
        "poisoned handle wrote nothing"
    );

    // Operator path: salvage the tail, reopen, continue.
    drop(journal);
    let truncation = truncate_journal_to_valid(&path).expect("truncate external tail");
    assert_eq!(truncation.kept_records, 1);
    let mut journal = Journal::open(&path).expect("reopen");
    journal
        .append_batch(1, &[vec![2]], [2u8; 32])
        .expect("append after recovery");
    assert_eq!(read_journal(&path).expect("reads").len(), 2);
}

#[test]
fn save_snapshot_refuses_unloadable_and_keeps_previous() {
    let dir = TempDir::new("snap-overwrite");
    let path = dir.0.join("snapshot.bin");
    let v1 = snapshot_with(10, 100);
    let v2 = snapshot_with(20, 200);
    save_snapshot(&path, &v1).expect("save v1");
    save_snapshot(&path, &v2).expect("save v2");
    let previous = previous_generation_path(&path);
    assert_eq!(load_snapshot(&previous).expect("prev").next_seq, 10);
    assert_eq!(load_snapshot(&path).expect("live").next_seq, 20);

    // Over-bound snapshot (one account's data past the decode cap)
    // must not replace the last loadable snapshot or its previous.
    let mut oversize = snapshot_with(30, 300);
    oversize.state.insert(
        account_id(2),
        AccountState {
            lamports: 0,
            owner: [0; 32],
            data: vec![0u8; (MAX_ACCOUNT_DATA + 1) as usize],
            nonce: 0,
            version: 1,
        },
    );
    let err = save_snapshot(&path, &oversize).expect_err("oversize refused");
    assert!(
        err.to_string().contains("would not load"),
        "unexpected: {err}"
    );
    assert_eq!(load_snapshot(&path).expect("live intact").next_seq, 20);
    assert_eq!(load_snapshot(&previous).expect("prev intact").next_seq, 10);

    // Corrupt live: explicit fallback reports the rollback.
    let mut bytes = std::fs::read(&path).expect("read live");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&path, &bytes).expect("corrupt live");
    let loaded = load_snapshot_or_previous(&path).expect("fallback loads");
    assert!(loaded.used_previous);
    assert!(loaded.primary_error.is_some());
    assert_eq!(loaded.snapshot.next_seq, 10);

    // Saving over a corrupt live file fails closed: it must
    // not copy corrupt bytes over the good previous generation, and
    // the operator must move the corrupt primary aside explicitly.
    let v3 = snapshot_with(30, 300);
    let err = save_snapshot(&path, &v3).expect_err("save over corrupt refused");
    assert!(
        err.to_string().contains("does not decode"),
        "unexpected: {err}"
    );
    assert_eq!(
        load_snapshot(&previous).expect("prev still v1").next_seq,
        10
    );
    std::fs::remove_file(&path).expect("move corrupt primary aside");
    save_snapshot(&path, &v3).expect("save v3 after moving corrupt aside");
    assert_eq!(load_snapshot(&path).expect("live v3").next_seq, 30);
    assert_eq!(
        load_snapshot(&previous).expect("prev still v1").next_seq,
        10
    );
}

#[test]
fn bounded_file_reads_reject_oversize_before_reading() {
    let dir = TempDir::new("bounded");
    let paths = dir.paths();
    let (_keep, plain_paths, _root) = plain_set("bounded-plain");
    let _ = &paths;

    // Caller-chosen caps.
    let err = load_snapshot_with_limit(&plain_paths.snapshot, 16).expect_err("snapshot cap");
    assert!(err.contains("exceeds max 16"), "unexpected: {err}");
    let err = read_journal_with_limit(&plain_paths.journal, 16).expect_err("journal cap");
    assert!(err.contains("exceeds max 16"), "unexpected: {err}");

    // Default caps via sparse files: metadata alone must reject,
    // without reading gigabytes.
    let big_snapshot = dir.0.join("big-snapshot.bin");
    std::fs::File::create(&big_snapshot)
        .expect("create")
        .set_len(MAX_SNAPSHOT_FILE_BYTES + 1)
        .expect("sparse");
    let err = load_snapshot(&big_snapshot).expect_err("default snapshot cap");
    assert!(err.contains("exceeds max"), "unexpected: {err}");

    let big_journal = dir.0.join("big-journal.bin");
    std::fs::File::create(&big_journal)
        .expect("create")
        .set_len(MAX_JOURNAL_FILE_BYTES + 1)
        .expect("sparse");
    let err = read_journal(&big_journal).expect_err("default journal cap");
    assert!(err.contains("exceeds max"), "unexpected: {err}");

    // Anchor v2 is exactly 184 bytes; 185 is rejected before reading.
    compact_files(
        &plain_paths,
        &RetentionPolicy::keep_last(1),
        BTreeMap::new(),
        1,
    )
    .expect("compact");
    let anchor = load_anchor(&plain_paths.anchor).expect("anchor loads");
    let err = read_retained_journal_with_limit(&plain_paths.journal, &anchor, 16)
        .expect_err("retained cap");
    assert!(err.contains("exceeds max 16"), "unexpected: {err}");
    let big_anchor = dir.0.join("big-anchor.bin");
    std::fs::write(&big_anchor, vec![0u8; 185]).expect("write big anchor");
    let err = load_anchor(&big_anchor).expect_err("anchor cap");
    assert!(err.contains("exceeds max 184"), "unexpected: {err}");
}

#[test]
fn retained_journal_torn_tail_salvages_against_anchor() {
    let (_dir, paths, root) = plain_set("retained-torn");
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");
    let anchor = load_anchor(&paths.anchor).expect("anchor");

    // Torn append to the retained journal.
    let mut bytes = std::fs::read(&paths.journal).expect("read retained");
    bytes.extend_from_slice(&[0x55; 20]);
    std::fs::write(&paths.journal, &bytes).expect("torn retained");
    assert!(verify_files(&paths, BTreeMap::new(), 1).is_err());

    let salvage = salvage_retained_journal(&paths.journal, &anchor).expect("salvage retained");
    assert_eq!(salvage.records.len(), 1);
    assert_eq!(salvage.dropped_bytes, 20);

    let truncation =
        truncate_retained_journal_to_valid(&paths.journal, &anchor).expect("truncate retained");
    assert_eq!(truncation.kept_records, 1);
    assert!(truncation.backup_path.is_some());
    let verify = verify_files(&paths, BTreeMap::new(), 1).expect("verify after salvage");
    assert_eq!(verify.final_root, root);
}

#[test]
fn save_anchor_refuses_invalid_and_keeps_previous() {
    let (_dir, paths, _root) = plain_set("anchor-save");
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");
    let anchor = load_anchor(&paths.anchor).expect("anchor");
    let before = std::fs::read(&paths.anchor).expect("anchor bytes");

    let mut invalid = anchor;
    invalid.proof_hash[0] ^= 0xff;
    assert!(save_anchor(&paths.anchor, &invalid).is_err());
    assert_eq!(std::fs::read(&paths.anchor).expect("unchanged"), before);

    // Valid save preserves the replaced anchor as previous generation.
    save_anchor(&paths.anchor, &anchor).expect("save same anchor");
    let previous = previous_generation_path(&paths.anchor);
    assert_eq!(load_anchor(&previous).expect("prev anchor"), anchor);
}

#[test]
fn replay_checks_sequence_continuity_and_record_hash() {
    let (_dir, paths, _root) = plain_set("replay-checks");
    let snapshot = load_snapshot(&paths.snapshot).expect("snapshot");
    let records = read_journal(&paths.journal).expect("records");
    replay(snapshot.clone(), &records, BTreeMap::new(), 1).expect("clean replay");

    // Snapshot/journal mismatch: next_seq does not continue records.
    let mut wrong = snapshot.clone();
    wrong.next_seq = 99;
    let err = match replay(wrong, &records, BTreeMap::new(), 1) {
        Ok(_) => panic!("sequence discontinuity must fail"),
        Err(e) => e,
    };
    assert!(err.contains("sequence discontinuity"), "unexpected: {err}");

    // Tampered record fields without recomputing the hash.
    let mut tampered = records.clone();
    tampered[1].expected_root[0] ^= 0xff;
    let err = match replay(snapshot, &tampered, BTreeMap::new(), 1) {
        Ok(_) => panic!("record hash mismatch must fail"),
        Err(e) => e,
    };
    assert!(err.contains("record hash mismatch"), "unexpected: {err}");
}

#[test]
fn snapshot_sync_manifest_total_len_capped_and_proof_depth_exact() {
    // A manifest claiming more than the snapshot cap is rejected
    // before a receiver allocates anything sized by it.
    let manifest = SnapshotManifest {
        root_hash: [1u8; 32],
        content_hash: [2u8; 32],
        total_len: MAX_TOTAL_LEN + 1024,
        chunk_size: 1024,
        chunk_count: ((MAX_TOTAL_LEN + 1024) / 1024) as u32,
    };
    assert!(manifest.validate().is_err());
    assert!(SnapshotReceiver::new(manifest).is_err());

    // Exact proof depth: a truncated proof is corrupt, not accepted.
    let bytes: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    let source = SnapshotSource::new(bytes, 1024).expect("source");
    let manifest = source.manifest();
    assert_eq!(manifest.chunk_count, 3);
    let mut receiver = SnapshotReceiver::new(manifest).expect("receiver");
    let mut chunk = source.chunk(0).expect("chunk 0");
    assert_eq!(chunk.proof.len(), 2, "depth for 3 chunks");
    chunk.proof.pop();
    assert!(receiver.accept(chunk).is_err(), "short proof rejected");
    let chunk = source.chunk(0).expect("chunk 0 again");
    receiver.accept(chunk).expect("exact proof accepted");
}

#[test]
fn snapshot_sync_resume_reports_duplicates_and_discards_forged_counters() {
    let bytes: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    let source = SnapshotSource::new(bytes, 1024).expect("source");
    let manifest = source.manifest();
    let mut receiver = SnapshotReceiver::new(manifest).expect("receiver");
    receiver
        .accept(source.chunk(0).expect("chunk 0"))
        .expect("accept 0");

    let mut partial = receiver.export_partial();
    // Duplicate the stored chunk in local state, and forge a counter
    // at the maximum: resume must report the duplicate and discard
    // caller accounting (forgeable) rather than trust it.
    let duplicate = partial.chunks[0].clone();
    partial.chunks.push(duplicate);
    partial.accounting.foreign_rejected = u64::MAX;
    let (mut resumed, report) = SnapshotReceiver::resume(partial).expect("resume");
    assert_eq!(report.restored_chunks, 1);
    assert_eq!(report.rejected_indices, vec![0], "duplicate reported");

    let mut foreign = source.chunk(1).expect("chunk 1");
    foreign.root_hash = [0xee; 32];
    assert_eq!(resumed.accounting().foreign_rejected, 0);
    assert!(resumed.accept(foreign).is_err());
    assert_eq!(resumed.accounting().foreign_rejected, 1);
}
