//! Persistence auth/tamper/crash
//! recovery/journal compaction safety regressions.
//!
//! Fixed here: idempotent re-saves destroying the previous
//! generation; lock paths following planted symlinks / blocking
//! on FIFOs; journal files created world-readable and atomic
//! writes preserving unloadable owner modes; `Journal::open`
//! blessing an externally appended tail via a post-read stat;
//! append/truncate/compact/recover races between cooperating
//! writers; content-bound corruption misclassified as an I/O
//! error so previous-generation fallback was refused; compaction
//! loading from re-opened files instead of the fingerprinted
//! bytes and predictable staging paths aliasing live files;
//! unbounded hand-built records in `verify_chain`; checkpoint /
//! compaction-manifest validation caps; weak-pattern signing
//! seeds; signed checkpoints authenticating invalid restart
//! state; manifest save missing the save lock.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::hash::hash_domain;
use shc_core::persist::{
    Checkpoint, GENESIS_HASH, Journal, MAX_ACCOUNTS, MAX_JOURNAL_RECORDS, PinnedSigner,
    RestartState, Snapshot, checkpoint_of_restart, encode_snapshot, load_snapshot_or_previous,
    previous_generation_path, read_journal, save_restart_state, save_snapshot, sign_checkpoint,
    truncate_journal_to_valid, verify_restart_against_checkpoint,
};
use shc_core::persist_compact::{
    AnchorProof, CompactPaths, CompactionManifest, RetainedJournal, RetentionPolicy, compact_files,
    compaction_manifest_of, load_compacted, read_retained_journal, recover_compacted_files,
    save_anchor, save_signed_compaction_manifest, sign_compaction_manifest, verify_chain,
    verify_files,
};
use shc_core::state::{AccountState, State};
use shc_core::system_program::RentParams;
use shc_core::types::{account_id, tx_id};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("shc-track19-{}-{unique}-{tag}", std::process::id()));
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

fn snapshot_with(next_seq: u64, lamports: u64, seen: Vec<[u8; 32]>) -> Snapshot {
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
        seen,
        next_seq,
    }
}

/// Snapshot + journal of malformed-only batches (rejected txs
/// consume no sequence numbers, root never changes).
fn plain_set(tag: &str, batches: usize) -> (TempDir, CompactPaths, [u8; 32]) {
    let dir = TempDir::new(tag);
    let paths = dir.paths();
    let snapshot = snapshot_with(0, 1_000, Vec::new());
    let root = snapshot.state_root();
    save_snapshot(&paths.snapshot, &snapshot).expect("save snapshot");
    let mut journal = Journal::open(&paths.journal).expect("open journal");
    for _ in 0..batches {
        journal
            .append_batch_with_next_seq(0, 0, &[vec![0xde, 0xad]], root)
            .expect("append malformed-only batch");
    }
    drop(journal);
    (dir, paths, root)
}

fn operator_seed() -> [u8; 32] {
    hash_domain(b"track19 operator seed fixture", &[b"not a real key"])
}

#[test]
fn idempotent_resave_preserves_previous_generation() {
    let dir = TempDir::new("idem-snap");
    let path = dir.0.join("snapshot.bin");
    let v1 = snapshot_with(1, 100, vec![tx_id(1)]);
    let v2 = snapshot_with(2, 200, vec![tx_id(1), tx_id(2)]);
    save_snapshot(&path, &v1).expect("save v1");
    save_snapshot(&path, &v2).expect("save v2");
    let prev = previous_generation_path(&path);
    assert_eq!(std::fs::read(&prev).unwrap(), encode_snapshot(&v1));
    // Retry of the same save must not copy v2 over the v1 rollback.
    save_snapshot(&path, &v2).expect("re-save v2");
    assert_eq!(std::fs::read(&prev).unwrap(), encode_snapshot(&v1));
    assert_eq!(std::fs::read(&path).unwrap(), encode_snapshot(&v2));
}

#[test]
fn idempotent_restart_and_anchor_resave_preserve_previous() {
    let dir = TempDir::new("idem-restart");
    let path = dir.0.join("restart.bin");
    let restart = |slot: u64, next_seq: u64| RestartState {
        snapshot: snapshot_with(next_seq, 100 + slot, vec![tx_id(1)]),
        lookup_tables: BTreeMap::new(),
        blockhash_queue: None,
        rent_params: RentParams::CLASSIC,
        slot,
        journal_head: GENESIS_HASH,
        journal_records: 0,
    };
    save_restart_state(&path, &restart(1, 1)).expect("save restart v1");
    save_restart_state(&path, &restart(2, 2)).expect("save restart v2");
    let prev_bytes = std::fs::read(previous_generation_path(&path)).unwrap();
    save_restart_state(&path, &restart(2, 2)).expect("re-save restart v2");
    assert_eq!(
        std::fs::read(previous_generation_path(&path)).unwrap(),
        prev_bytes
    );

    let anchor_path = dir.0.join("anchor.bin");
    let snap = snapshot_with(0, 100, Vec::new());
    let a1 = AnchorProof::genesis(&snap);
    let a2 = AnchorProof::bound_to(1, [9; 32], &snapshot_with(1, 101, Vec::new()));
    save_anchor(&anchor_path, &a1).expect("save anchor 1");
    save_anchor(&anchor_path, &a2).expect("save anchor 2");
    let prev_bytes = std::fs::read(previous_generation_path(&anchor_path)).unwrap();
    save_anchor(&anchor_path, &a2).expect("re-save anchor 2");
    assert_eq!(
        std::fs::read(previous_generation_path(&anchor_path)).unwrap(),
        prev_bytes
    );
}

#[test]
fn idempotent_manifest_resave_preserves_previous_and_rollback_refused() {
    let (dir, paths, _root) = plain_set("idem-manifest", 4);
    let seed = operator_seed();
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact 1");
    let (snap, anchor, retained) = load_compacted(&paths).expect("load 1");
    let manifest1 = compaction_manifest_of(
        &snap,
        &anchor,
        &retained,
        [9; 32],
        GENESIS_HASH,
        BTreeMap::new(),
        1,
    )
    .expect("manifest 1");
    let signed1 = sign_compaction_manifest(&seed, manifest1).expect("sign 1");
    let trust = PinnedSigner::new(signed1.signer).expect("pin signer");

    compact_files(&paths, &RetentionPolicy::fold_all(), BTreeMap::new(), 1).expect("compact 2");
    let (snap, anchor, retained) = load_compacted(&paths).expect("load 2");
    let manifest2 = compaction_manifest_of(
        &snap,
        &anchor,
        &retained,
        [9; 32],
        manifest1.manifest_hash(),
        BTreeMap::new(),
        1,
    )
    .expect("manifest 2");
    let signed2 = sign_compaction_manifest(&seed, manifest2).expect("sign 2");

    let manifest_path = dir.0.join("manifest.bin");
    save_signed_compaction_manifest(&manifest_path, &trust, &signed1).expect("save manifest 1");
    save_signed_compaction_manifest(&manifest_path, &trust, &signed2).expect("save manifest 2");
    let prev_bytes = std::fs::read(previous_generation_path(&manifest_path)).unwrap();
    assert_eq!(prev_bytes, signed1.encode());
    save_signed_compaction_manifest(&manifest_path, &trust, &signed2).expect("re-save manifest 2");
    assert_eq!(
        std::fs::read(previous_generation_path(&manifest_path)).unwrap(),
        prev_bytes,
        "idempotent re-save must not destroy the previous manifest"
    );
    assert!(
        save_signed_compaction_manifest(&manifest_path, &trust, &signed1).is_err(),
        "rolling back to manifest 1 must be refused"
    );
}

#[cfg(unix)]
#[test]
fn planted_lock_symlink_and_fifo_are_refused_without_touching_target() {
    let dir = TempDir::new("lock-planted");
    let path = dir.0.join("snapshot.bin");
    let victim = dir.0.join("victim.bin");
    std::fs::write(&victim, b"victim contents").unwrap();
    std::os::unix::fs::symlink(&victim, dir.0.join("snapshot.bin.lock")).unwrap();
    let snapshot = snapshot_with(1, 100, Vec::new());
    assert!(
        save_snapshot(&path, &snapshot).is_err(),
        "symlinked lock path must be refused"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"victim contents");
    assert!(!path.exists(), "snapshot must not be installed");

    // FIFO lock path: must error, not block forever opening it.
    let dir2 = TempDir::new("lock-fifo");
    let fifo = dir2.0.join("snapshot.bin.lock");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(status.success());
    assert!(
        save_snapshot(&dir2.0.join("snapshot.bin"), &snapshot).is_err(),
        "FIFO lock path must be refused"
    );
}

#[cfg(unix)]
#[test]
fn journal_and_snapshot_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("modes");
    let journal_path = dir.0.join("journal.bin");
    let journal = Journal::open(&journal_path).expect("create journal");
    drop(journal);
    let mode = std::fs::metadata(&journal_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "new journal must be owner-only");

    // Saving over a world-readable or read-only snapshot installs
    // an owner read/write file, never a world-readable or
    // unloadable one.
    let path = dir.0.join("snapshot.bin");
    save_snapshot(&path, &snapshot_with(1, 100, Vec::new())).expect("save v1");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    save_snapshot(&path, &snapshot_with(2, 200, Vec::new())).expect("save v2 over 0644");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    save_snapshot(&path, &snapshot_with(3, 300, Vec::new())).expect("save v3 over 0400");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "installed snapshot must stay loadable");
}

#[test]
fn content_bound_corruption_falls_back_but_oversize_does_not() {
    let dir = TempDir::new("fallback-class");
    let path = dir.0.join("snapshot.bin");
    let v1 = snapshot_with(1, 100, vec![tx_id(1)]);
    let v2 = snapshot_with(2, 200, vec![tx_id(1), tx_id(2)]);
    save_snapshot(&path, &v1).expect("save v1");
    save_snapshot(&path, &v2).expect("save v2");

    // Forge a primary whose account_count exceeds the decode cap
    // but whose integrity trailer is recomputed (unkeyed hash):
    // content corruption, so the previous generation must load.
    let mut bytes = encode_snapshot(&v2);
    let payload_len = bytes.len() - 64;
    bytes[8..16].copy_from_slice(&(MAX_ACCOUNTS + 1).to_le_bytes());
    let integrity = hash_domain(b"shc/snapshot/v1", &[&bytes[..payload_len]]);
    bytes[payload_len + 32..].copy_from_slice(&integrity);
    std::fs::write(&path, &bytes).unwrap();
    let loaded = load_snapshot_or_previous(&path).expect("fallback must load previous");
    assert!(loaded.used_previous);
    assert_eq!(loaded.snapshot.next_seq, 1);

    // An oversize primary is not corruption: no silent rollback.
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(shc_core::persist::MAX_SNAPSHOT_FILE_BYTES + 1)
        .unwrap();
    drop(file);
    assert!(
        load_snapshot_or_previous(&path).is_err(),
        "oversize primary must not fall back"
    );
}

#[test]
fn concurrent_journal_handles_never_corrupt_the_chain() {
    for round in 0..20 {
        let dir = TempDir::new(&format!("journal-race-{round}"));
        let path = dir.0.join("journal.bin");
        let root = snapshot_with(0, 100, Vec::new()).state_root();
        let mut handles = Vec::new();
        for _ in 0..2 {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                let mut journal = Journal::open(&path).expect("open journal");
                journal.append_batch_with_next_seq(0, 0, &[vec![0xde, 0xad]], root)
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(results.iter().any(|r| r.is_ok()), "one append must land");
        let records = read_journal(&path).expect("journal must always parse as a valid chain");
        assert!((1..=2).contains(&records.len()));
    }
}

#[test]
fn concurrent_retained_handles_never_corrupt_the_chain() {
    let (_dir, paths, root) = plain_set("retained-race", 2);
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).expect("compact");
    let (_snap, anchor, _retained) = load_compacted(&paths).expect("load compacted");
    let mut handles = Vec::new();
    for _ in 0..2 {
        let journal_path = paths.journal.clone();
        handles.push(std::thread::spawn(move || {
            let mut journal = RetainedJournal::open(&journal_path, &anchor).expect("open retained");
            journal.append_batch_with_next_seq(0, 0, &[vec![0xbe, 0xef]], root)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(results.iter().any(|r| r.is_ok()));
    let records = read_retained_journal(&paths.journal, &anchor).expect("retained chain valid");
    assert!((2..=3).contains(&records.len()));
}

#[test]
fn concurrent_compact_and_recover_leave_a_valid_set() {
    for round in 0..5 {
        let (_dir, paths, root) = plain_set(&format!("compact-recover-{round}"), 4);
        let compact_paths = paths.clone();
        let compactor = std::thread::spawn(move || {
            compact_files(
                &compact_paths,
                &RetentionPolicy::keep_last(1),
                BTreeMap::new(),
                1,
            )
        });
        let recover_paths = paths.clone();
        let recoverer =
            std::thread::spawn(move || recover_compacted_files(&recover_paths, BTreeMap::new(), 1));
        let _ = compactor.join().unwrap();
        let _ = recoverer.join().unwrap();
        // Whichever order they ran in, the live set verifies and
        // still reaches the same root: no interleaved generations.
        let verify = verify_files(&paths, BTreeMap::new(), 1)
            .or_else(|_| {
                recover_compacted_files(&paths, BTreeMap::new(), 1)?;
                verify_files(&paths, BTreeMap::new(), 1)
            })
            .expect("live set must verify after compact/recover race");
        assert_eq!(verify.final_root, root);
    }
}

#[test]
fn torn_tail_truncation_versions_forensic_backups() {
    let dir = TempDir::new("torn-version");
    let path = dir.0.join("journal.bin");
    let root = snapshot_with(0, 100, Vec::new()).state_root();
    let mut journal = Journal::open(&path).expect("open");
    journal
        .append_batch_with_next_seq(0, 0, &[vec![1]], root)
        .expect("append");
    drop(journal);

    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"torn-tail-one");
    std::fs::write(&path, &bytes).unwrap();
    let first = truncate_journal_to_valid(&path).expect("truncate 1");
    assert_eq!(first.dropped_bytes, 13);
    let backup1 = first.backup_path.clone().expect("backup 1");
    assert_eq!(std::fs::read(&backup1).unwrap(), b"torn-tail-one");

    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"torn-tail-two!!");
    std::fs::write(&path, &bytes).unwrap();
    let second = truncate_journal_to_valid(&path).expect("truncate 2");
    let backup2 = second.backup_path.expect("backup 2");
    assert_ne!(backup1, backup2, "second tail must not overwrite the first");
    assert_eq!(std::fs::read(&backup1).unwrap(), b"torn-tail-one");
    assert_eq!(std::fs::read(&backup2).unwrap(), b"torn-tail-two!!");
    assert_eq!(read_journal(&path).unwrap().len(), 1);
}

#[test]
fn verify_chain_enforces_record_bounds_before_hashing() {
    let record = shc_core::persist::JournalRecord {
        seq_start: 0,
        wire_txs: vec![vec![0u8; (shc_core::persist::MAX_JOURNAL_TX + 1) as usize]],
        expected_root: [1; 32],
        prev_hash: GENESIS_HASH,
        record_hash: [2; 32],
    };
    let err = verify_chain(&[record], GENESIS_HASH).expect_err("oversize tx refused");
    assert!(err.contains("exceeds max"), "unexpected: {err}");
}

#[test]
fn manifest_and_checkpoint_validation_caps() {
    let snap = snapshot_with(0, 100, Vec::new());
    let anchor = AnchorProof::genesis(&snap);
    let mut manifest = CompactionManifest {
        genesis_hash: [9; 32],
        anchor,
        retained_records: 1,
        retained_head: [7; 32],
        final_root: snap.state_root(),
        final_next_seq: 0,
        prev_manifest_hash: GENESIS_HASH,
    };
    manifest.validate().expect("baseline manifest valid");
    manifest.retained_records = MAX_JOURNAL_RECORDS as u64 + 1;
    assert!(manifest.validate().is_err(), "retained cap");
    manifest.retained_records = 1;
    manifest.retained_head = [0; 32];
    assert!(manifest.validate().is_err(), "zero retained head");
    manifest.retained_head = [7; 32];
    manifest.final_root = [0; 32];
    assert!(manifest.validate().is_err(), "zero final root");

    let checkpoint = Checkpoint {
        genesis_hash: [1; 32],
        slot: 1,
        state_root: [2; 32],
        snapshot_hash: [3; 32],
        config_hash: [4; 32],
        seen_hash: [5; 32],
        next_seq: 0,
        journal_head: [6; 32],
        journal_records: MAX_JOURNAL_RECORDS as u64 + 1,
        prev_checkpoint_hash: GENESIS_HASH,
    };
    assert!(
        sign_checkpoint(&operator_seed(), checkpoint).is_err(),
        "checkpoint journal cap"
    );
}

#[test]
fn weak_pattern_signing_seeds_are_refused() {
    let checkpoint = Checkpoint {
        genesis_hash: [1; 32],
        slot: 1,
        state_root: [2; 32],
        snapshot_hash: [3; 32],
        config_hash: [4; 32],
        seen_hash: [5; 32],
        next_seq: 0,
        journal_head: GENESIS_HASH,
        journal_records: 0,
        prev_checkpoint_hash: GENESIS_HASH,
    };
    let periodic: [u8; 32] = std::array::from_fn(|i| [1u8, 2, 3, 4][i % 4]);
    assert!(
        sign_checkpoint(&periodic, checkpoint).is_err(),
        "period-4 seed"
    );
    let arithmetic: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7));
    assert!(
        sign_checkpoint(&arithmetic, checkpoint).is_err(),
        "arithmetic-progression seed"
    );
    assert!(sign_checkpoint(&operator_seed(), checkpoint).is_ok());
}

#[test]
fn signed_checkpoint_does_not_authenticate_invalid_restart_state() {
    let restart = RestartState {
        snapshot: snapshot_with(0, 100, Vec::new()),
        lookup_tables: BTreeMap::new(),
        blockhash_queue: None,
        // Zero rent rate: internally invalid restart state.
        rent_params: RentParams {
            lamports_per_byte_year: 0,
            exemption_years: 2,
            account_overhead_bytes: 128,
        },
        slot: 1,
        journal_head: GENESIS_HASH,
        journal_records: 0,
    };
    let checkpoint = checkpoint_of_restart(&restart, [9; 32], GENESIS_HASH);
    let signed = sign_checkpoint(&operator_seed(), checkpoint).expect("sign");
    let trust = PinnedSigner::new(signed.signer).expect("pin");
    assert!(
        verify_restart_against_checkpoint(&trust, &signed, &restart).is_err(),
        "matching but invalid restart state must not authenticate"
    );
}

#[test]
fn seen_superset_check_handles_unsorted_candidate_and_refuses_pruning() {
    let dir = TempDir::new("seen-superset");
    let path = dir.0.join("snapshot.bin");
    save_snapshot(&path, &snapshot_with(1, 100, vec![tx_id(1), tx_id(2)])).expect("save v1");
    save_snapshot(
        &path,
        &snapshot_with(2, 200, vec![tx_id(3), tx_id(2), tx_id(1), tx_id(1)]),
    )
    .expect("unsorted superset saves");
    assert!(
        save_snapshot(&path, &snapshot_with(3, 300, vec![tx_id(3), tx_id(2)])).is_err(),
        "pruning a seen id must be refused"
    );
}

#[cfg(unix)]
#[test]
fn journal_open_refuses_symlinks() {
    let dir = TempDir::new("journal-symlink");
    let real = dir.0.join("real.bin");
    let journal = Journal::open(&real).expect("create real journal");
    drop(journal);
    let link = dir.0.join("link.bin");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(Journal::open(&link).is_err(), "symlink to journal refused");
    let dangling = dir.0.join("dangling.bin");
    std::os::unix::fs::symlink(dir.0.join("missing.bin"), &dangling).unwrap();
    assert!(
        Journal::open(&dangling).is_err(),
        "dangling symlink refused"
    );
    assert!(
        !dir.0.join("missing.bin").exists(),
        "dangling symlink target must not be created"
    );
}
