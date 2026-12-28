//! Persistence/journal/snapshot auth, TOCTOU,
//! and lock regressions.
//!
//! Fixed here: saving past a swapped primary/previous pair
//! copied the older primary over the newer `.prev` before
//! installing the candidate (crash window = rollback past the
//! previous generation) in snapshot, restart, anchor, and
//! signed-manifest saves; anchor/manifest saves had no
//! previous-generation floor, treated non-NotFound stat errors
//! as absence, and renamed without unchanged re-checks;
//! checkpoint rollback gate ignored config swaps at equal
//! `next_seq`; pinned checkpoint/manifest verification accepted
//! higher-progress fork branches that do not descend from the
//! high-water mark when no ancestry pin was supplied; retained
//! journal open/append lacked the plain journal's handle-bound
//! identity, owner-only tightening/hard-link refusal, and
//! tail-hash check, and verified the tail through a second
//! path lookup instead of the append handle; the save lock
//! re-verifies inode aliasing/mode after flock, not only before
//! queueing on it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::hash::hash_domain;
use shc_core::persist::{
    Checkpoint, GENESIS_HASH, Journal, PinnedSigner, RestartState, Snapshot,
    check_checkpoint_not_rolled_back, checkpoint_of_restart, encode_snapshot, load_restart_state,
    load_snapshot, previous_generation_path, save_restart_state, save_snapshot, sign_checkpoint,
    verify_restart_against_checkpoint_pinned,
};
use shc_core::persist_compact::{
    AnchorProof, CompactPaths, CompactionManifest, RetainedJournal, RetentionPolicy,
    append_retained_batch_with_next_seq, compact_files, compaction_manifest_of, load_anchor,
    load_compacted, load_signed_compaction_manifest, read_retained_journal, save_anchor,
    save_signed_compaction_manifest, sign_compaction_manifest, verify_compacted_against_manifest,
};
use shc_core::state::{AccountState, State};
use shc_core::system_program::RentParams;
use shc_core::types::tx_id;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("shc-eng10-{}-{unique}-{tag}", std::process::id()));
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
        shc_core::types::account_id(1),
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

fn swap_primary_and_previous(path: &std::path::Path) {
    let prev = previous_generation_path(path);
    let tmp = path.with_extension("swap-tmp");
    std::fs::rename(path, &tmp).unwrap();
    std::fs::rename(&prev, path).unwrap();
    std::fs::rename(&tmp, &prev).unwrap();
}

fn operator_seed() -> [u8; 32] {
    hash_domain(b"eng10 operator seed fixture", &[b"not a real key"])
}

#[test]
fn swapped_snapshot_pair_save_preserves_newer_previous() {
    let dir = TempDir::new("swap-snap");
    let path = dir.0.join("snapshot.bin");
    let v1 = snapshot_with(1, 100, vec![tx_id(1)]);
    let v2 = snapshot_with(2, 200, vec![tx_id(1), tx_id(2)]);
    let v3 = snapshot_with(3, 300, vec![tx_id(1), tx_id(2), tx_id(3)]);
    save_snapshot(&path, &v1).unwrap();
    save_snapshot(&path, &v2).unwrap();
    swap_primary_and_previous(&path);
    assert_eq!(load_snapshot(&path).unwrap().next_seq, 1);
    assert_eq!(
        load_snapshot(&previous_generation_path(&path))
            .unwrap()
            .next_seq,
        2
    );
    save_snapshot(&path, &v3).expect("progress past swapped pair");
    assert_eq!(std::fs::read(&path).unwrap(), encode_snapshot(&v3));
    // The newer old generation survives as .prev; it must not
    // have been overwritten by the older swapped primary.
    assert_eq!(
        std::fs::read(previous_generation_path(&path)).unwrap(),
        encode_snapshot(&v2),
        "newer previous generation preserved"
    );
}

#[test]
fn swapped_restart_pair_save_preserves_newer_previous() {
    let dir = TempDir::new("swap-restart");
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
    save_restart_state(&path, &restart(1, 1)).unwrap();
    save_restart_state(&path, &restart(2, 2)).unwrap();
    swap_primary_and_previous(&path);
    save_restart_state(&path, &restart(3, 3)).expect("progress past swapped pair");
    assert_eq!(load_restart_state(&path).unwrap().slot, 3);
    assert_eq!(
        load_restart_state(&previous_generation_path(&path))
            .unwrap()
            .slot,
        2,
        "newer previous restart generation preserved"
    );
}

#[test]
fn anchor_deleted_primary_and_swapped_pair_cannot_roll_back() {
    let dir = TempDir::new("anchor-floor");
    let path = dir.0.join("anchor.bin");
    let a1 = AnchorProof::genesis(&snapshot_with(0, 100, Vec::new()));
    let a2 = AnchorProof::bound_to(1, [9; 32], &snapshot_with(1, 101, Vec::new()));
    let a3 = AnchorProof::bound_to(2, [8; 32], &snapshot_with(2, 102, Vec::new()));
    save_anchor(&path, &a1).unwrap();
    save_anchor(&path, &a2).unwrap();

    // Deleted primary: .prev (a1) is the floor.
    std::fs::remove_file(&path).unwrap();
    let fork_of_prev = AnchorProof::bound_to(0, GENESIS_HASH, &snapshot_with(0, 999, Vec::new()));
    assert!(
        save_anchor(&path, &fork_of_prev).is_err(),
        "fork of previous anchor refused"
    );
    assert!(!path.exists(), "refused save installs nothing");
    save_anchor(&path, &a2).expect("restore/progress past previous");

    // Swapped pair: primary=a1, .prev=a2. Saving a3 must not
    // overwrite the newer .prev with the older primary.
    swap_primary_and_previous(&path);
    assert_eq!(load_anchor(&path).unwrap(), a1);
    assert_eq!(load_anchor(&previous_generation_path(&path)).unwrap(), a2);
    assert!(
        save_anchor(&path, &a1).is_err(),
        "rollback past newer previous refused"
    );
    save_anchor(&path, &a3).expect("progress past swapped pair");
    assert_eq!(load_anchor(&path).unwrap(), a3);
    assert_eq!(
        load_anchor(&previous_generation_path(&path)).unwrap(),
        a2,
        "newer previous anchor preserved"
    );
}

fn manual_manifest(pruned: u64, prev_manifest_hash: [u8; 32]) -> CompactionManifest {
    let anchor = AnchorProof::bound_to(
        pruned,
        [pruned as u8 + 1; 32],
        &snapshot_with(pruned, 100 + pruned, Vec::new()),
    );
    CompactionManifest {
        genesis_hash: [9; 32],
        retained_records: 0,
        retained_head: anchor.last_pruned_hash,
        final_root: anchor.folded_root,
        final_next_seq: pruned,
        anchor,
        prev_manifest_hash,
    }
}

#[test]
fn manifest_deleted_primary_and_swapped_pair_cannot_roll_back() {
    let dir = TempDir::new("manifest-floor");
    let path = dir.0.join("manifest.bin");
    let seed = operator_seed();
    let m1 = manual_manifest(1, GENESIS_HASH);
    let m2 = manual_manifest(2, m1.manifest_hash());
    let m3 = manual_manifest(3, m2.manifest_hash());
    let signed1 = sign_compaction_manifest(&seed, m1).unwrap();
    let signed2 = sign_compaction_manifest(&seed, m2).unwrap();
    let signed3 = sign_compaction_manifest(&seed, m3).unwrap();
    let trust = PinnedSigner::new(signed1.signer).unwrap();

    save_signed_compaction_manifest(&path, &trust, &signed1).unwrap();
    save_signed_compaction_manifest(&path, &trust, &signed2).unwrap();

    // Deleted primary: authenticated .prev (m1) is the floor.
    std::fs::remove_file(&path).unwrap();
    assert!(
        save_signed_compaction_manifest(&path, &trust, &signed1).is_ok(),
        "re-saving the previous generation itself is recovery"
    );
    // Now primary=m1, .prev=m1; restore m2 then swap so the
    // newer manifest lives only in .prev.
    save_signed_compaction_manifest(&path, &trust, &signed2).unwrap();
    swap_primary_and_previous(&path);
    assert_eq!(load_signed_compaction_manifest(&path).unwrap(), signed1);
    assert_eq!(
        load_signed_compaction_manifest(&previous_generation_path(&path)).unwrap(),
        signed2
    );
    assert!(
        save_signed_compaction_manifest(&path, &trust, &signed1).is_err(),
        "rollback past newer authenticated previous refused"
    );
    save_signed_compaction_manifest(&path, &trust, &signed3).expect("progress past swapped pair");
    assert_eq!(load_signed_compaction_manifest(&path).unwrap(), signed3);
    assert_eq!(
        load_signed_compaction_manifest(&previous_generation_path(&path)).unwrap(),
        signed2,
        "newer previous manifest preserved"
    );
}

#[test]
fn checkpoint_config_swap_at_equal_next_seq_is_a_fork() {
    let high = Checkpoint {
        genesis_hash: [9; 32],
        slot: 10,
        state_root: [1; 32],
        snapshot_hash: [2; 32],
        config_hash: [3; 32],
        seen_hash: [4; 32],
        next_seq: 10,
        journal_head: GENESIS_HASH,
        journal_records: 0,
        prev_checkpoint_hash: GENESIS_HASH,
    };
    // Higher slot, same next_seq/root/snapshot/seen, swapped config.
    let candidate = Checkpoint {
        slot: 11,
        config_hash: [5; 32],
        prev_checkpoint_hash: high.checkpoint_hash(),
        ..high
    };
    let err = check_checkpoint_not_rolled_back(&high, &candidate)
        .expect_err("config swap with no sequence progress is a fork");
    assert!(err.contains("config"), "unexpected: {err}");
}

#[test]
fn pinned_checkpoint_requires_high_water_ancestry() {
    let seed = operator_seed();
    let genesis = [9; 32];
    let restart = RestartState {
        snapshot: snapshot_with(5, 500, vec![tx_id(1)]),
        lookup_tables: BTreeMap::new(),
        blockhash_queue: None,
        rent_params: RentParams::CLASSIC,
        slot: 5,
        journal_head: GENESIS_HASH,
        journal_records: 0,
    };
    // Candidate is a first checkpoint (prev = genesis): it does
    // not descend from the high-water checkpoint below, even
    // though its progress is higher.
    let signed = sign_checkpoint(
        &seed,
        checkpoint_of_restart(&restart, genesis, GENESIS_HASH),
    )
    .unwrap();
    let trust = PinnedSigner::new(signed.signer).unwrap();
    let high_water = Checkpoint {
        genesis_hash: genesis,
        slot: 4,
        state_root: [1; 32],
        snapshot_hash: [2; 32],
        config_hash: [3; 32],
        seen_hash: [4; 32],
        next_seq: 4,
        journal_head: GENESIS_HASH,
        journal_records: 0,
        prev_checkpoint_hash: GENESIS_HASH,
    };
    let err = verify_restart_against_checkpoint_pinned(
        &trust,
        &signed,
        &restart,
        genesis,
        None,
        Some(&high_water),
    )
    .expect_err("fork branch not descending from high-water refused");
    assert!(err.contains("does not descend"), "unexpected: {err}");
    // The operator explicitly pinning the ancestry is the
    // multi-step proof and is accepted.
    verify_restart_against_checkpoint_pinned(
        &trust,
        &signed,
        &restart,
        genesis,
        Some(GENESIS_HASH),
        Some(&high_water),
    )
    .expect("operator-pinned ancestry accepted");
}

fn plain_set(tag: &str, batches: usize) -> (TempDir, CompactPaths, [u8; 32]) {
    let dir = TempDir::new(tag);
    let paths = dir.paths();
    let snapshot = snapshot_with(0, 1_000, Vec::new());
    let root = snapshot.state_root();
    save_snapshot(&paths.snapshot, &snapshot).unwrap();
    let mut journal = Journal::open(&paths.journal).unwrap();
    for _ in 0..batches {
        journal
            .append_batch_with_next_seq(0, 0, &[vec![0xde, 0xad]], root)
            .unwrap();
    }
    drop(journal);
    (dir, paths, root)
}

#[test]
fn pinned_manifest_requires_high_water_ancestry() {
    let (_dir, paths, _root) = plain_set("manifest-ancestry", 4);
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).unwrap();
    let (snap, anchor, retained) = load_compacted(&paths).unwrap();
    let genesis = [9; 32];
    let manifest = compaction_manifest_of(
        &snap,
        &anchor,
        &retained,
        genesis,
        GENESIS_HASH,
        BTreeMap::new(),
        1,
    )
    .unwrap();
    let seed = operator_seed();
    let signed = sign_compaction_manifest(&seed, manifest).unwrap();
    let trust = PinnedSigner::new(signed.signer).unwrap();
    // Lower-progress high-water with the same final root (so the
    // progress gate passes) but a hash the candidate does not
    // descend from.
    let high_anchor = AnchorProof::bound_to(1, [7; 32], &snapshot_with(0, 1_000, Vec::new()));
    let high_water = CompactionManifest {
        genesis_hash: genesis,
        retained_records: 0,
        retained_head: high_anchor.last_pruned_hash,
        final_root: manifest.final_root,
        final_next_seq: 0,
        anchor: high_anchor,
        prev_manifest_hash: GENESIS_HASH,
    };
    let err = verify_compacted_against_manifest(
        &trust,
        &signed,
        &snap,
        &anchor,
        &retained,
        genesis,
        None,
        Some(&high_water),
        BTreeMap::new(),
        1,
    )
    .expect_err("fork branch not descending from high-water refused");
    assert!(err.contains("does not descend"), "unexpected: {err}");
    verify_compacted_against_manifest(
        &trust,
        &signed,
        &snap,
        &anchor,
        &retained,
        genesis,
        Some(GENESIS_HASH),
        Some(&high_water),
        BTreeMap::new(),
        1,
    )
    .expect("operator-pinned ancestry accepted");
}

#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn retained_journal_tail_tamper_poisons_handle() {
    let (_dir, paths, root) = plain_set("retained-tail", 2);
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).unwrap();
    let (_snap, anchor, _retained) = load_compacted(&paths).unwrap();
    let mut journal = RetainedJournal::open(&paths.journal, &anchor).unwrap();
    // Same-length, same-inode in-place tail replacement.
    let mut bytes = std::fs::read(&paths.journal).unwrap();
    let len_before = bytes.len();
    *bytes.last_mut().unwrap() ^= 0xff;
    std::fs::write(&paths.journal, &bytes).unwrap();
    assert!(
        journal
            .append_batch_with_next_seq(0, 0, &[vec![0xbe, 0xef]], root)
            .is_err(),
        "append onto a tampered tail refused"
    );
    assert!(journal.is_poisoned());
    assert_eq!(
        std::fs::metadata(&paths.journal).unwrap().len(),
        len_before as u64,
        "nothing appended onto tampered history"
    );
}

#[cfg(unix)]
#[test]
fn retained_journal_open_tightens_mode_and_refuses_hardlink() {
    let (dir, paths, root) = plain_set("retained-mode", 2);
    compact_files(&paths, &RetentionPolicy::keep_last(1), BTreeMap::new(), 1).unwrap();
    let (_snap, anchor, _retained) = load_compacted(&paths).unwrap();

    set_mode(&paths.journal, 0o666);
    let mut journal = RetainedJournal::open(&paths.journal, &anchor).unwrap();
    assert_eq!(mode_of(&paths.journal), 0o600, "open tightens owner-only");
    journal
        .append_batch_with_next_seq(0, 0, &[vec![0xbe, 0xef]], root)
        .unwrap();
    assert_eq!(mode_of(&paths.journal), 0o600);
    drop(journal);
    assert_eq!(
        read_retained_journal(&paths.journal, &anchor)
            .unwrap()
            .len(),
        2
    );

    // Free-function append also tightens.
    set_mode(&paths.journal, 0o666);
    append_retained_batch_with_next_seq(&paths.journal, &anchor, 0, 0, &[vec![1]], root).unwrap();
    assert_eq!(mode_of(&paths.journal), 0o600);

    // A hard-linked alias is refused at open.
    let alias = dir.0.join("journal-alias.bin");
    std::fs::hard_link(&paths.journal, &alias).unwrap();
    assert!(
        RetainedJournal::open(&paths.journal, &anchor).is_err(),
        "hard-linked retained journal refused"
    );
}

#[cfg(unix)]
#[test]
fn hardlinked_lock_file_is_refused_without_touching_victim() {
    let dir = TempDir::new("lock-hardlink");
    let path = dir.0.join("snapshot.bin");
    let victim = dir.0.join("victim.bin");
    std::fs::write(&victim, b"victim contents").unwrap();
    set_mode(&victim, 0o644);
    std::fs::hard_link(&victim, dir.0.join("snapshot.bin.lock")).unwrap();
    assert!(
        save_snapshot(&path, &snapshot_with(1, 100, Vec::new())).is_err(),
        "hard-linked lock path refused"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"victim contents");
    assert_eq!(mode_of(&victim), 0o644, "victim mode untouched");
    assert!(!path.exists());
}
