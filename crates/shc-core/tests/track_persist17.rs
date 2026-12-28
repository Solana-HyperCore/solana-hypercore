//! Persistence lock identity,
//! permissions/umask, TOCTOU, and crash-recovery regressions.
//!
//! Fixed here: flock exclusion split across two inodes when the
//! lock path is unlinked/recreated while a saver waits; create
//! modes masked by umask installing owner-unloadable (0000/0400)
//! snapshots, journals, and lock files; pre-existing permissive
//! (0666) lock/journal files never tightened; hard-linked
//! lock/journal aliases reaching a victim inode; paths naming
//! no file (`""`, `"/"`) creating lock/temp files in the cwd or
//! root; non-NotFound stat errors treated as "no primary" and
//! overwritten; delete-primary and swapped primary/`.prev`
//! rollbacks past the previous generation; primary/`.prev`
//! replaced during the check-copy window being overwritten
//! unvalidated; `Journal::open` binding identity from a path
//! stat after the verified read instead of the read handle, and
//! not syncing the parent directory for an existing journal;
//! torn-tail truncation allocating a second whole-journal copy,
//! scanning `.torn.N` backups without bound, leaving the
//! recovered journal permissive, and ignoring directory-sync
//! failure; journal appends written as three fragments and not
//! re-tightening permissions.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::persist::{
    GENESIS_HASH, Journal, RestartState, Snapshot, encode_snapshot, load_snapshot,
    previous_generation_path, read_journal, save_restart_state, save_snapshot,
    truncate_journal_to_valid,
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
            std::env::temp_dir().join(format!("shc-track17-{}-{unique}-{tag}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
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

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Child-process half of the umask test: re-exec'd under
/// `umask 0777`, where every create mode is masked to 0000.
#[cfg(unix)]
#[test]
fn umask_child() {
    let Ok(dir) = std::env::var("SHC_TRACK17_UMASK_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let snapshot_path = dir.join("snapshot.bin");
    save_snapshot(&snapshot_path, &snapshot_with(1, 100, vec![tx_id(1)]))
        .expect("save v1 under umask 0777");
    // Second save must reopen the lock file created under the
    // same umask (previously left 0000, bricking every save).
    save_snapshot(
        &snapshot_path,
        &snapshot_with(2, 200, vec![tx_id(1), tx_id(2)]),
    )
    .expect("save v2 under umask 0777");
    let journal_path = dir.join("journal.bin");
    let root = snapshot_with(0, 100, Vec::new()).state_root();
    let mut journal = Journal::open(&journal_path).expect("create journal under umask 0777");
    journal
        .append_batch_with_next_seq(0, 0, &[vec![0xde, 0xad]], root)
        .expect("append under umask 0777");
    drop(journal);
    // Torn-tail recovery under the same umask.
    let mut bytes = std::fs::read(&journal_path).unwrap();
    bytes.extend_from_slice(b"torn");
    std::fs::write(&journal_path, &bytes).unwrap();
    truncate_journal_to_valid(&journal_path).expect("truncate under umask 0777");
}

#[cfg(unix)]
#[test]
fn restrictive_umask_never_installs_unloadable_or_permissive_files() {
    let dir = TempDir::new("umask");
    let exe = std::env::current_exe().expect("test exe");
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg("umask 0777; exec \"$@\"")
        .arg("sh")
        .arg(&exe)
        .arg("--exact")
        .arg("umask_child")
        .arg("--nocapture")
        .env("SHC_TRACK17_UMASK_DIR", &dir.0)
        .status()
        .expect("spawn umask child");
    assert!(status.success(), "umask child failed");
    for name in [
        "snapshot.bin",
        "snapshot.bin.prev",
        "snapshot.bin.lock",
        "journal.bin",
        "journal.bin.lock",
        "journal.bin.torn",
    ] {
        assert_eq!(
            mode_of(&dir.0.join(name)),
            0o600,
            "{name} must be exactly owner read/write despite umask 0777"
        );
    }
    assert_eq!(
        load_snapshot(&dir.0.join("snapshot.bin")).unwrap().next_seq,
        2
    );
    assert_eq!(read_journal(&dir.0.join("journal.bin")).unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn preexisting_permissive_lock_and_journal_are_tightened() {
    let dir = TempDir::new("tighten");
    let path = dir.0.join("snapshot.bin");
    // Planted/legacy world-writable lock file.
    let lock = dir.0.join("snapshot.bin.lock");
    std::fs::write(&lock, b"").unwrap();
    set_mode(&lock, 0o666);
    save_snapshot(&path, &snapshot_with(1, 100, Vec::new())).expect("save");
    assert_eq!(mode_of(&lock), 0o600, "lock file tightened");
    // A read-only legacy lock file (old umask artifact) is
    // repaired instead of bricking the save.
    set_mode(&lock, 0o400);
    save_snapshot(&path, &snapshot_with(2, 200, Vec::new())).expect("save over 0400 lock");
    assert_eq!(mode_of(&lock), 0o600);

    let journal_path = dir.0.join("journal.bin");
    let root = snapshot_with(0, 100, Vec::new()).state_root();
    let mut journal = Journal::open(&journal_path).expect("create journal");
    journal
        .append_batch_with_next_seq(0, 0, &[vec![1]], root)
        .expect("append 1");
    drop(journal);
    set_mode(&journal_path, 0o666);
    let mut journal = Journal::open(&journal_path).expect("reopen permissive journal");
    assert_eq!(mode_of(&journal_path), 0o600, "journal tightened on open");
    // External chmod between open and append is re-tightened.
    set_mode(&journal_path, 0o644);
    journal
        .append_batch_with_next_seq(0, 0, &[vec![2]], root)
        .expect("append 2");
    assert_eq!(
        mode_of(&journal_path),
        0o600,
        "journal re-tightened on append"
    );
    drop(journal);
    // Read-only journal becomes owner-writable on open.
    set_mode(&journal_path, 0o400);
    let journal = Journal::open(&journal_path).expect("reopen read-only journal");
    assert_eq!(mode_of(&journal_path), 0o600);
    drop(journal);
}

#[cfg(unix)]
#[test]
fn hardlinked_lock_and_journal_aliases_are_refused() {
    let dir = TempDir::new("hardlink");
    let victim = dir.0.join("victim.bin");
    std::fs::write(&victim, b"victim contents").unwrap();
    set_mode(&victim, 0o644);
    std::fs::hard_link(&victim, dir.0.join("snapshot.bin.lock")).unwrap();
    assert!(
        save_snapshot(
            &dir.0.join("snapshot.bin"),
            &snapshot_with(1, 100, Vec::new())
        )
        .is_err(),
        "hard-linked lock path refused"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"victim contents");
    assert_eq!(mode_of(&victim), 0o644, "victim mode untouched");
    assert!(!dir.0.join("snapshot.bin").exists());

    let journal_path = dir.0.join("journal.bin");
    let journal = Journal::open(&journal_path).expect("create journal");
    drop(journal);
    std::fs::hard_link(&journal_path, dir.0.join("journal-alias.bin")).unwrap();
    assert!(
        Journal::open(&journal_path).is_err(),
        "hard-linked journal refused on open"
    );
}

#[test]
fn paths_naming_no_file_are_refused() {
    let snapshot = snapshot_with(1, 100, Vec::new());
    for bad in ["", "/", "..", "."] {
        assert!(
            save_snapshot(Path::new(bad), &snapshot).is_err(),
            "save_snapshot({bad:?}) refused"
        );
        assert!(
            Journal::open(Path::new(bad)).is_err(),
            "Journal::open({bad:?}) refused"
        );
        assert!(
            truncate_journal_to_valid(Path::new(bad)).is_err(),
            "truncate({bad:?}) refused"
        );
    }
}

#[cfg(unix)]
#[test]
fn lock_path_replaced_while_waiting_does_not_split_exclusion() {
    let dir = TempDir::new("lock-replace");
    let path = dir.0.join("snapshot.bin");
    let v1 = snapshot_with(1, 100, vec![tx_id(1)]);
    let v2 = snapshot_with(2, 200, vec![tx_id(1), tx_id(2)]);
    let v3 = snapshot_with(3, 300, vec![tx_id(1), tx_id(2), tx_id(3)]);
    save_snapshot(&path, &v1).expect("save v1");

    // Hold the current lock inode from this process.
    let lock_path = dir.0.join("snapshot.bin.lock");
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    holder.lock().expect("hold lock");

    // Saver A blocks waiting on the held inode.
    let a_path = path.clone();
    let a_snapshot = v2.clone();
    let saver_a = std::thread::spawn(move || save_snapshot(&a_path, &a_snapshot));
    std::thread::sleep(std::time::Duration::from_millis(300));

    // Attacker/operator unlinks and recreates the lock path;
    // saver B locks the new inode and installs v3.
    std::fs::remove_file(&lock_path).unwrap();
    save_snapshot(&path, &v3).expect("saver B installs v3 on the new lock inode");
    assert_eq!(std::fs::read(&path).unwrap(), encode_snapshot(&v3));

    // Releasing the old inode lets A acquire its (now orphaned)
    // lock. It must notice the path names a different inode,
    // retry on the live lock, see v3, and refuse its rollback
    // instead of overwriting v3 with v2.
    drop(holder);
    let a_result = saver_a.join().unwrap();
    assert!(
        a_result.is_err(),
        "saver A rollback must be refused: {a_result:?}"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        encode_snapshot(&v3),
        "v3 must survive saver A"
    );
}

#[test]
fn deleted_primary_cannot_roll_back_past_previous_generation() {
    let dir = TempDir::new("delete-primary");
    let path = dir.0.join("snapshot.bin");
    let v1 = snapshot_with(1, 100, vec![tx_id(1)]);
    let v2 = snapshot_with(2, 200, vec![tx_id(1), tx_id(2)]);
    save_snapshot(&path, &v1).expect("save v1");
    save_snapshot(&path, &v2).expect("save v2");
    // Primary deleted; `.prev` still proves v1 existed and the
    // candidate must not go behind it or fork its sequence.
    std::fs::remove_file(&path).unwrap();
    let older = snapshot_with(0, 50, Vec::new());
    assert!(
        save_snapshot(&path, &older).is_err(),
        "rollback past .prev refused"
    );
    let fork = snapshot_with(1, 999, vec![tx_id(1)]);
    assert!(
        save_snapshot(&path, &fork).is_err(),
        "fork of .prev refused"
    );
    let pruned = snapshot_with(2, 200, vec![tx_id(2)]);
    assert!(
        save_snapshot(&path, &pruned).is_err(),
        "seen pruning vs .prev refused"
    );
    assert!(!path.exists(), "refused saves install nothing");
    // Re-saving the previous generation itself, or progressing
    // past it, is legitimate recovery.
    save_snapshot(&path, &v1).expect("restore previous generation");
    save_snapshot(&path, &v2).expect("progress again");
    assert_eq!(load_snapshot(&path).unwrap().next_seq, 2);
}

#[test]
fn swapped_primary_and_previous_cannot_fork_newer_state() {
    let dir = TempDir::new("swap-prev");
    let path = dir.0.join("snapshot.bin");
    let v1 = snapshot_with(1, 100, vec![tx_id(1)]);
    let v2 = snapshot_with(2, 200, vec![tx_id(1), tx_id(2)]);
    save_snapshot(&path, &v1).expect("save v1");
    save_snapshot(&path, &v2).expect("save v2");
    // Swap names: primary=v1, .prev=v2 (the newer state now
    // lives only in the previous generation).
    let prev = previous_generation_path(&path);
    let tmp = dir.0.join("swap.tmp");
    std::fs::rename(&path, &tmp).unwrap();
    std::fs::rename(&prev, &path).unwrap();
    std::fs::rename(&tmp, &prev).unwrap();
    assert_eq!(load_snapshot(&path).unwrap().next_seq, 1);
    assert_eq!(load_snapshot(&prev).unwrap().next_seq, 2);
    let fork = snapshot_with(2, 999, vec![tx_id(1), tx_id(2)]);
    assert!(
        save_snapshot(&path, &fork).is_err(),
        "fork of the newer previous generation refused"
    );
    assert_eq!(
        std::fs::read(&prev).unwrap(),
        encode_snapshot(&v2),
        "newer previous generation preserved"
    );
    // Progressing past both is fine.
    let v3 = snapshot_with(3, 300, vec![tx_id(1), tx_id(2), tx_id(3)]);
    save_snapshot(&path, &v3).expect("save v3 past swapped pair");
}

#[test]
fn restart_deleted_primary_cannot_roll_back() {
    let dir = TempDir::new("restart-delete");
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
    std::fs::remove_file(&path).unwrap();
    assert!(
        save_restart_state(&path, &restart(0, 0)).is_err(),
        "restart rollback past .prev refused"
    );
    assert!(!path.exists());
    save_restart_state(&path, &restart(1, 1)).expect("restore previous restart");
}

#[cfg(unix)]
#[test]
fn torn_tail_recovery_tightens_journal_and_backup() {
    let dir = TempDir::new("torn-tighten");
    let path = dir.0.join("journal.bin");
    let root = snapshot_with(0, 100, Vec::new()).state_root();
    let mut journal = Journal::open(&path).expect("open");
    journal
        .append_batch_with_next_seq(0, 0, &[vec![1]], root)
        .expect("append");
    drop(journal);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"torn-tail");
    std::fs::write(&path, &bytes).unwrap();
    set_mode(&path, 0o666);
    let truncation = truncate_journal_to_valid(&path).expect("truncate");
    assert_eq!(truncation.dropped_bytes, 9);
    assert_eq!(mode_of(&path), 0o600, "recovered journal owner-only");
    let backup = truncation.backup_path.expect("backup");
    assert_eq!(mode_of(&backup), 0o600, "forensic backup owner-only");
    assert_eq!(read_journal(&path).unwrap().len(), 1);
    // Journal is appendable again after recovery.
    let mut journal = Journal::open(&path).expect("reopen recovered");
    journal
        .append_batch_with_next_seq(0, 0, &[vec![2]], root)
        .expect("append after recovery");
    assert_eq!(read_journal(&path).unwrap().len(), 2);
}

#[test]
fn concurrent_saves_never_install_a_rollback() {
    let dir = TempDir::new("concurrent-saves");
    let path = dir.0.join("snapshot.bin");
    save_snapshot(&path, &snapshot_with(1, 100, vec![tx_id(1)])).expect("save v1");
    let mut handles = Vec::new();
    for seq in 2..=6u64 {
        let path = path.clone();
        handles.push(std::thread::spawn(move || {
            let seen: Vec<_> = (1..=seq).map(tx_id).collect();
            save_snapshot(&path, &snapshot_with(seq, seq * 100, seen))
        }));
    }
    for handle in handles {
        // Out-of-order savers may be refused as rollbacks; none
        // may corrupt the pair.
        let _ = handle.join().unwrap();
    }
    let loaded = load_snapshot(&path).expect("primary loadable");
    let prev = load_snapshot(&previous_generation_path(&path)).expect("previous loadable");
    assert!(
        prev.next_seq < loaded.next_seq,
        "prev strictly older than primary"
    );
    // The highest sequence must have won eventually: retrying it
    // is either idempotent or progress, never a rollback error.
    let seen: Vec<_> = (1..=6u64).map(tx_id).collect();
    save_snapshot(&path, &snapshot_with(6, 600, seen)).expect("seq 6 installs");
    assert_eq!(load_snapshot(&path).unwrap().next_seq, 6);
}
