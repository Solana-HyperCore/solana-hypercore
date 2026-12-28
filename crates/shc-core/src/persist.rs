//! Local-file persistence: snapshots and an append-only batch journal.
//!
//! Two artifacts, both plain local files (no database, no network):
//!
//! * A **snapshot** captures the full restart state of a
//!   [`Pipeline`]: every account, the set of already-seen transaction
//!   ids (so duplicates stay duplicates across a restart), and the next
//!   sequence number to assign. It is a single canonical binary blob
//!   with a state-root trailer and a domain-separated integrity hash.
//! * A **journal** is an append-only sequence of batch records. Each
//!   record stores the raw wire transactions of one batch, the sequence
//!   number the batch started at, and the state root the batch produced,
//!   hash-chained to the previous record. Replaying the journal on top
//!   of a snapshot must reproduce every recorded root exactly; that is
//!   the recovery check.
//!
//! # Snapshot format (all integers little-endian)
//!
//! ```text
//! magic:        b"SHCSNAP1" (8 bytes)
//! account_count: u64, <= MAX_ACCOUNTS
//! per account, in strictly increasing AccountId order:
//!   id: 32 bytes, lamports: u64, owner: 32 bytes, nonce: u64,
//!   version: u64, data_len: u64 (<= MAX_ACCOUNT_DATA), data: bytes
//! seen_count:   u64, <= MAX_SEEN
//! seen ids:     32 bytes each, strictly increasing (sorted, deduped)
//! next_seq:     u64
//! trailer:      state_root (32 bytes) || integrity (32 bytes)
//! ```
//!
//! Everything before the trailer is the *payload*;
//! `integrity = hash_domain(b"shc/snapshot/v1", &[payload])`.
//! Decoding verifies the magic, every bound, exact consumption of the
//! payload (no truncation, no trailing bytes), the integrity hash, and
//! that the recomputed state root equals the trailer root. Canonical
//! form is enforced: account ids and seen ids must be strictly
//! increasing, so one logical snapshot has exactly one valid encoding.
//!
//! # Journal format (all integers little-endian)
//!
//! The file is a concatenation of records; an empty file is an empty
//! journal. Each record is:
//!
//! ```text
//! payload_len:  u64, <= MAX_RECORD_PAYLOAD
//! payload:      seq_start: u64, prev_hash: 32 bytes,
//!               expected_root: 32 bytes, tx_count: u64
//!               (<= MAX_JOURNAL_TXS), then per tx:
//!               len: u64 (<= MAX_JOURNAL_TX), bytes
//! record_hash:  32 bytes = hash_domain(b"shc/journal-record/v1",
//!               &[payload])
//! ```
//!
//! The first record's `prev_hash` is the genesis value `[0; 32]`; every
//! later record's `prev_hash` is the previous record's `record_hash`.
//! Reading verifies lengths, bounds, every record hash, the chain, and
//! sequence continuity (each `seq_start` within the previous record's
//! `seq_start..=seq_start + tx_count`, since only accepted transactions
//! consume sequence numbers; the first record's `seq_start` is bound by
//! snapshot/anchor pairing, not here), so truncation, tampering,
//! reordering, a spliced record, or a sequence gap/overlap is an
//! error rather than silently accepted history. Note the hashes are
//! integrity checks, not signatures: they detect corruption and casual
//! tampering, they do not authenticate who wrote the file.
//!
//! # Durability notes
//!
//! [`save_snapshot`] first proves the encoded bytes decode (so an
//! over-bound snapshot can never replace the last loadable one), keeps
//! the previous loadable snapshot at `<path>.prev`, then writes a temp
//! file in the same directory, syncs it, and renames over the
//! destination, so a crash leaves either the old snapshot or the new
//! one, never a half-written destination. [`load_snapshot_or_previous`]
//! is the explicit, reported fallback to that previous generation; it
//! is never used silently, because the previous generation is older
//! state (a rollback the operator must choose).
//! [`Journal::append_batch`] appends, flushes, and `sync_all`s before
//! reporting success, and poisons its handle after a write error so a
//! retry cannot append after a torn tail. Installs, appends, and
//! truncations additionally re-prove after writing that the path
//! still names the inode they wrote, so a path swap during the
//! operation is a reported error, never silent success for state
//! absent at the path. A crash mid-append can still
//! leave a torn final record; [`read_journal`] and [`Journal::open`]
//! report that as an error instead of guessing. Salvage is explicit:
//! [`salvage_journal`] reports the hash-verified prefix read-only, and
//! [`truncate_journal_to_valid`] preserves the dropped tail in a
//! `.torn` backup file before truncating to that prefix. All file
//! reads are size-capped before allocation
//! ([`MAX_SNAPSHOT_FILE_BYTES`], [`MAX_JOURNAL_FILE_BYTES`]).
//!
//! # Bank snapshot bundles
//!
//! [`save_bank_snapshot`] persists a frozen/rooted bank as one
//! file: the `crate::bank_accounts` snapshot manifest plus the
//! account data it commits to by hash, in manifest-row order,
//! under a domain-separated integrity trailer. Before this, the
//! manifest and its data were separate values the caller had to
//! store itself — exactly where a torn write, a manifest/data
//! mismatch, or a slot rollback would be hand-rolled in. The
//! bundle save uses the same discipline as [`save_snapshot`]
//! (decode-proven before touching the destination, previous
//! generation preserved, temp + sync + rename, save lock,
//! fail-closed on an unvalidatable primary) and additionally
//! refuses slot rollback, an equal-slot fork, a consensus-config
//! change, and a candidate whose parent predates the stored root
//! (a fork branched before it). Exact limit: a manifest proves
//! only its immediate parent, so a fork branched *after* the
//! stored slot cannot be detected from the bundle alone;
//! [`restore_bank_snapshot_pinned`] therefore still requires the
//! consensus-trusted bank hash and the pinned manifest hash, and
//! loading a bundle alone never trusts it.
//!
//! # Authentication: signed checkpoints + complete restart state
//!
//! The snapshot/journal hashes above are unkeyed (tamper-evidence
//! only). Authentication is layered on top, opt-in and explicit:
//!
//! * [`RestartState`] is the *complete* restart envelope (audit
//!   Snapshot (accounts + seen-set + `next_seq`), address
//!   lookup tables, blockhash queue, rent parameters, slot, and the
//!   journal head hash + record count it pairs with, bound by a
//!   config hash and an integrity trailer. Restoring it re-enables
//!   lifetime checks with the recorded queue instead of silently
//!   running with them off. Two capture limits are exact:
//!   `Pipeline` exposes no lookup-table getter, so the caller must
//!   supply the tables it installed (they are hash-bound from
//!   capture onward, so later substitution is detected), and an
//!   empty blockhash queue's first block height is not observable,
//!   so a restored empty queue restarts heights at 0.
//! * [`SignedCheckpoint`] is an Ed25519 signature (strict
//!   verification via `crate::auth`) by an operator key over a
//!   hash-chained checkpoint binding genesis, slot, state root,
//!   snapshot hash, config hash, seen-set hash, `next_seq`, and
//!   journal head/count. [`PinnedSigner`] is the trust anchor: only
//!   the pinned key verifies, however valid another signature is.
//!   [`verify_checkpoint_chain`] refuses broken links, forks, and
//!   non-monotonic progress; [`verify_checkpoint_chain_pinned`]
//!   additionally binds the chain to the operator-pinned genesis
//!   (the form startup code must use, as with
//!   [`verify_restart_against_checkpoint_pinned`]);
//!   [`check_checkpoint_not_rolled_back`]
//!   compares against a high-water checkpoint the operator keeps
//!   outside the data directory. Restart saves likewise refuse a
//!   journal-pairing fork (same record count, foreign head, or
//!   grown count with the same head) against either generation,
//!   even when the slot advanced.
//!
//! Exact remaining blockers: key custody/rotation is the caller's
//! (the signing seed must never live in the data directory; this
//! module neither stores nor zeroizes it), the journal does not
//! record per-batch slot/blockhash-queue advancement so replay
//! applies the snapshot-time queue to every batch, locking is
//! advisory only (a `<path>.lock` flock serializes cooperating
//! saves/appends/truncations/compactions; a non-cooperating
//! writer is detected by length/identity/tail checks, not
//! excluded, and one logical writer must still own sequence
//! assignment; the lock inode identity is re-verified after
//! locking so an unlinked/recreated lock path cannot split
//! exclusion across two inodes, installed files are forced
//! owner-only 0600 on the handle regardless of umask or a
//! pre-existing permissive mode, hard-linked lock/journal
//! aliases are refused, and a loadable previous generation
//! bounds saves monotonically so deleting or swapping the
//! primary cannot roll state back), and there is no
//! accounts-db/bank/blockstore
//! here — this is a local snapshot+journal store, not Agave's
//! snapshot archive or accounts-db. Unsigned artifacts remain
//! tamper-evident only and must not be trusted from an untrusted
//! writer or peer.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::auth::{sign_message, verify_signature};
use crate::bank_accounts::{
    BankConfig, BankForks, BankHasher, MAX_RESTORABLE_VERSION, SnapshotManifest as BankManifest,
    account_data_hash,
};
use crate::blockhash_nonce::{BlockhashQueue, MAX_RECENT_BLOCKHASHES};
use crate::hash::{hash_domain, to_hex};
use crate::pipeline::Pipeline;
use crate::snapshot_bootstrap::{ManifestTrustAnchor, SnapshotHasher};
use crate::state::{AccountState, State};
use crate::system_program::RentParams;
use crate::types::{AccountId, TxId};

/// Snapshot magic + version tag.
const SNAPSHOT_MAGIC: &[u8; 8] = b"SHCSNAP1";
/// Domain separator for the snapshot integrity hash.
const SNAPSHOT_DOMAIN: &[u8] = b"shc/snapshot/v1";
/// Domain separator for journal record hashes.
const JOURNAL_DOMAIN: &[u8] = b"shc/journal-record/v1";

/// Maximum accounts accepted in a snapshot.
pub const MAX_ACCOUNTS: u64 = 1_000_000;
/// Maximum data bytes for one account in a snapshot (10 MiB).
pub const MAX_ACCOUNT_DATA: u64 = 10 * 1024 * 1024;
/// Maximum seen transaction ids accepted in a snapshot.
pub const MAX_SEEN: u64 = 10_000_000;
/// Maximum journal record payload (64 MiB).
pub const MAX_RECORD_PAYLOAD: u64 = 64 * 1024 * 1024;
/// Maximum wire transactions in one journal record. A journal record may
/// contain rejected/malformed transactions, so this is a count bound,
/// not a validity claim.
pub const MAX_JOURNAL_TXS: u64 = 1_000_000;
/// Maximum bytes for one journaled wire transaction (1 MiB). Well above
/// any valid wire transaction, so malformed submissions can still be
/// journaled and replayed to the same rejection.
pub const MAX_JOURNAL_TX: u64 = 1024 * 1024;

/// `prev_hash` of the first journal record.
pub const GENESIS_HASH: [u8; 32] = [0; 32];
/// Maximum snapshot file size accepted by [`load_snapshot`] (1 GiB),
/// checked from file metadata before reading, and again while reading
/// so a file growing during the read cannot exceed it either. A
/// snapshot encoding larger than this is refused by [`save_snapshot`]
/// before it can replace the previous snapshot.
pub const MAX_SNAPSHOT_FILE_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum journal file size accepted by [`read_journal`] (1 GiB),
/// enforced the same way as [`MAX_SNAPSHOT_FILE_BYTES`]. Compact
/// before a journal approaches this; it is a memory bound, not a
/// target size.
pub const MAX_JOURNAL_FILE_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum records accepted in one journal file.
pub const MAX_JOURNAL_RECORDS: usize = 1_000_000;
/// Cap checkpoint/manifest chain verification work.
pub const MAX_CHECKPOINT_CHAIN: usize = 100_000;

/// Open without following symlinks and without
/// blocking on FIFOs (Linux flags; identity re-checked on handle).
/// `O_NOFOLLOW | O_NONBLOCK` for the target Unix. Values differ
/// between Linux and the BSD/macOS family; on other platforms the
/// symlink/FIFO pre-checks in [`read_file_bounded`] are the only
/// guard, so persistence there is best-effort, not equivalent.
#[cfg(unix)]
pub(crate) fn no_follow_nonblock_flags() -> i32 {
    #[cfg(target_os = "linux")]
    {
        0o400000 | 0o4000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100 | 0x0004
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

pub(crate) fn open_no_follow(path: &Path, write: bool, append: bool) -> io::Result<std::fs::File> {
    open_no_follow_access(path, true, write, append)
}
pub(crate) fn open_no_follow_access(
    path: &Path,
    read: bool,
    write: bool,
    append: bool,
) -> io::Result<std::fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(read).write(write).append(append);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(no_follow_nonblock_flags());
    }
    opts.open(path)
}
pub(crate) fn file_identity(meta: &std::fs::Metadata) -> (u64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        (0, 0)
    }
}

/// A persistence path must name a file. Without this,
/// `""`/`".."`/`"/"` fell back to a synthetic `snapshot` name and
/// created lock/temp files in the current or root directory --
/// outside whatever data directory the operator intended.
pub(crate) fn require_file_name(path: &Path, what: &str) -> io::Result<std::ffi::OsString> {
    path.file_name().map(|n| n.to_os_string()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{what} path {} does not name a file", path.display()),
        )
    })
}

/// Force exactly owner read/write (0600) on an already
/// opened regular file, defeating both a restrictive umask (the
/// create mode is masked: umask 0777 turned a 0600 create into an
/// unloadable 0000 install, umask 0277 into a 0400 lock file the
/// next save could not reopen) and a pre-existing group/other
/// accessible file (create mode never applies to existing files).
/// Refuses hard-linked files: tightening or locking through one
/// name would silently change/flock the inode behind another
/// name, which is how a planted lock/journal alias reaches a
/// victim file. `set_permissions` on the handle (fchmod) cannot
/// be redirected by a path swap after the open.
pub(crate) fn tighten_owner_only(file: &std::fs::File, path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not a regular file", path.display()),
            ));
        }
        if meta.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} has {} hard links (aliased file refused)",
                    path.display(),
                    meta.nlink()
                ),
            ));
        }
        if meta.mode() & 0o7777 != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, path);
    }
    Ok(())
}

/// Sync the directory containing `path` so a created/renamed name
/// itself survives a crash (Unix; no-op elsewhere).
pub(crate) fn sync_parent_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        let dir: &Path = dir.unwrap_or_else(|| Path::new("."));
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Require `path` to still name the exact regular file
/// (identity, and length when given) an operation verified or
/// wrote through a handle. Handle-bound checks alone cannot see
/// the path being swapped to a different inode afterwards: an
/// append/truncate/rename would then report success for state
/// that is not at the path the operator will reopen (silent
/// loss, the crash-equivalent of a torn write). This cannot
/// close the final instant before return -- a swap after this
/// check is still possible for a non-cooperating writer with
/// directory write access -- but it converts every swap during
/// the operation itself from silent success into a reported
/// error. On non-Unix the identity is `(0, 0)` and only the
/// regular-file/length checks bind.
pub(crate) fn ensure_path_names_identity(
    path: &Path,
    identity: (u64, u64),
    expected_len: Option<u64>,
    what: &str,
) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{what} {} vanished or became unreadable during the operation ({e}); refusing to report success for state not proven at that path",
                path.display()
            ),
        )
    })?;
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || file_identity(&meta) != identity
        || expected_len.is_some_and(|len| meta.len() != len)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{what} {} was replaced during the operation (path no longer names the verified/written file); refusing to report success",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Exclusive advisory lock across check-copy-rename saves.
pub(crate) struct SaveLock {
    _file: std::fs::File,
}
pub(crate) fn acquire_save_lock(path: &Path) -> io::Result<SaveLock> {
    let mut name = require_file_name(path, "persistence")?;
    name.push(".lock");
    let lock_path = path.with_file_name(name);
    // The lock path is attacker-plantable in the data
    // directory. Never follow a symlink planted there (the lock
    // open must not touch a victim file), never block opening a
    // FIFO, create owner-only, and refuse anything that is not a
    // regular file. Read+write so a FIFO opens non-blocking and
    // is then rejected by the metadata check instead of hanging.
    // Flock alone does not prove exclusion if the lock
    // path was unlinked and recreated while we waited -- two
    // waiters then hold locks on two different inodes and both
    // believe they are exclusive. After locking, re-stat the
    // path and require it to still name the locked inode; on
    // mismatch drop the lock and retry on the current file.
    // A pre-existing lock file left read-only/write-only by an
    // old restrictive-umask create is repaired through a
    // one-sided open + fchmod instead of bricking every save.
    for _ in 0..16 {
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(no_follow_nonblock_flags());
        }
        let file = match opts.open(&lock_path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                let repair = open_no_follow_access(&lock_path, true, false, false)
                    .or_else(|_| open_no_follow_access(&lock_path, false, true, false))?;
                tighten_owner_only(&repair, &lock_path)?;
                drop(repair);
                continue;
            }
            Err(e) => return Err(e),
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "lock path {} is not a regular file (symlink/FIFO/device refused)",
                    lock_path.display()
                ),
            ));
        }
        tighten_owner_only(&file, &lock_path)?;
        let identity = file_identity(&file.metadata()?);
        file.lock()?;
        match std::fs::symlink_metadata(&lock_path) {
            Ok(meta)
                if meta.is_file()
                    && !meta.file_type().is_symlink()
                    && file_identity(&meta) == identity =>
            {
                // Re-tighten *after* locking. The pre-lock
                // check cannot see a hard link planted (or a mode
                // loosened) while this waiter was queued on flock;
                // without this, exclusion would be held on an
                // inode aliased behind another name. Dropping
                // `file` on error releases the lock.
                tighten_owner_only(&file, &lock_path)?;
                if file_identity(&file.metadata()?) != identity {
                    continue;
                }
                // Final path re-check after tightening.
                // The check above ran before `tighten_owner_only`;
                // a swap in between would return a lock on an
                // orphan inode while the next saver locks the
                // file now at the path -- exclusion split across
                // two inodes, both believing they are exclusive.
                if ensure_path_names_identity(&lock_path, identity, None, "lock").is_err() {
                    continue;
                }
                return Ok(SaveLock { _file: file });
            }
            // Path was replaced/unlinked while we waited on the
            // old inode: this lock excludes nobody who opens the
            // current path. Release and retry on the live file.
            _ => continue,
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "lock path {} kept changing identity while locking (refusing unlocked save)",
            lock_path.display()
        ),
    ))
}

/// Read a whole file with a hard size cap: metadata is checked before
/// allocation, and the read itself is limited to `max_bytes + 1` so a
/// file that grows (or lies about its size) after the metadata check
/// is still rejected instead of exhausting memory.
pub(crate) fn read_file_bounded(
    path: &Path,
    max_bytes: u64,
    what: &str,
) -> Result<Vec<u8>, String> {
    Ok(read_file_bounded_handle(path, max_bytes, what)?.0)
}

/// [`read_file_bounded`] plus the opened handle and its identity,
/// so callers that must bind later checks (journal open) to the
/// exact inode whose bytes were verified do not re-stat the path
/// and risk blessing a same-length replacement swapped in
/// between the read and the stat.
pub(crate) fn read_file_bounded_handle(
    path: &Path,
    max_bytes: u64,
    what: &str,
) -> Result<(Vec<u8>, std::fs::File, (u64, u64)), String> {
    // Refuse symlinks and non-regular files (FIFO would
    // block open forever; /dev/zero symlink would read to the cap).
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {what} {}: {e}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "cannot read {what} {}: not a regular file (symlink/FIFO/device refused)",
            path.display()
        ));
    }
    if metadata.len() > max_bytes {
        return Err(format!(
            "{what} {} is {} bytes, exceeds max {max_bytes} (refusing unbounded read)",
            path.display(),
            metadata.len()
        ));
    }
    let file = open_no_follow(path, false, false)
        .map_err(|e| format!("cannot read {what} {}: {e}", path.display()))?;
    // Identity check: opened handle must be the statted regular file.
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot stat {what} {}: {e}", path.display()))?;
    if !opened.is_file() || opened.len() > max_bytes {
        return Err(format!(
            "cannot read {what} {}: opened handle is not a bounded regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return Err(format!(
                "cannot read {what} {}: file identity changed between stat and open",
                path.display()
            ));
        }
    }
    // Cap the upfront allocation: a sparse in-cap file (up to
    // 1 GiB) must not force a 1 GiB allocation before a byte is
    // read; `read_to_end` grows as real bytes arrive.
    let identity = file_identity(&opened);
    let mut bytes = Vec::with_capacity(
        usize::try_from(metadata.len())
            .unwrap_or(usize::MAX)
            .min(1024 * 1024),
    );
    (&file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {what} {}: {e}", path.display()))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "{what} {} grew past max {max_bytes} bytes while reading (refusing unbounded read)",
            path.display()
        ));
    }
    Ok((bytes, file, identity))
}

/// Re-check used immediately before a rename installs a
/// new generation: the primary (or previous generation) must
/// still be exactly what the monotonic/fork checks validated --
/// same bytes, or still absent. The save lock excludes
/// cooperating writers; this catches a non-cooperating writer
/// that replaced the file during the check-copy window instead
/// of silently overwriting its newer state. It narrows, and
/// cannot fully close, the window before `rename` itself.
pub(crate) fn file_fingerprint(bytes: &[u8]) -> ([u8; 32], u64) {
    (
        hash_domain(b"shc/persist-file/v1", &[bytes]),
        bytes.len() as u64,
    )
}

pub(crate) fn ensure_file_unchanged(
    path: &Path,
    expected: Option<&[u8]>,
    max_bytes: u64,
    what: &str,
) -> io::Result<()> {
    ensure_file_unchanged_fingerprint(path, expected.map(file_fingerprint), max_bytes, what)
}

pub(crate) fn ensure_file_unchanged_fingerprint(
    path: &Path,
    expected: Option<([u8; 32], u64)>,
    max_bytes: u64,
    what: &str,
) -> io::Result<()> {
    match (expected, std::fs::symlink_metadata(path)) {
        (None, Err(e)) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        (None, Ok(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{what} {} appeared during save; refusing to overwrite unvalidated state",
                path.display()
            ),
        )),
        (None, Err(e)) => Err(e),
        (Some(_), Err(e)) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{what} {} vanished during save ({e}); refusing to install over a changed directory",
                path.display()
            ),
        )),
        (Some(expected), Ok(_)) => {
            let current = read_file_bounded(path, max_bytes, what).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{what} {} changed during save ({e})", path.display()),
                )
            })?;
            if file_fingerprint(&current) == expected {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{what} {} changed during save; refusing to overwrite unvalidated state",
                        path.display()
                    ),
                ))
            }
        }
    }
}

/// Path of the previous-generation copy kept beside `path`
/// (`<file_name>.prev` in the same directory).
pub fn previous_generation_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "snapshot".into());
    name.push(".prev");
    path.with_file_name(name)
}

/// Write `bytes` to a fresh synced temp file beside `path`, then
/// rename over `path` and sync the directory (Unix). On error before
/// the rename the temp file is removed and any previous file at
/// `path` is left untouched; a directory-sync error after the rename
/// is reported as an error even though the new file is installed,
/// because its durability across a power loss is not proven.
pub(crate) fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir: &Path = dir.unwrap_or_else(|| Path::new("."));
    let file_name = require_file_name(path, "atomic write")?
        .to_string_lossy()
        .into_owned();
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    // Always exactly owner read/write. Never
    // group/other (a pre-existing 0644 destination must not make
    // the replacement world-readable), and never preserve a
    // write-only/read-only/no-access owner mode either: installing
    // a 0200/0000 snapshot would make the just-saved state
    // unloadable by its owner, destroying the last loadable copy
    // in effect while reporting success.
    #[cfg(unix)]
    let mode: u32 = 0o600;
    // Retry fresh temp names instead of failing on predicted names.
    let mut last_err: Option<io::Error> = None;
    for _ in 0..32 {
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp_path = dir.join(format!(
            ".{file_name}.tmp-{}-{nanos}-{unique}",
            std::process::id()
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut file = match opts.open(&temp_path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        // Capture the temp inode identity so the install
        // can be proven to still be at `path` after the rename
        // and directory sync. Without this, a non-cooperating
        // writer swapping the destination in that window made
        // the save report success for bytes no longer installed
        // (and the next monotonic check would then judge the
        // swapped file as if this save had produced it).
        let temp_identity = match file.metadata() {
            Ok(meta) => file_identity(&meta),
            Err(e) => {
                let _ = std::fs::remove_file(&temp_path);
                return Err(e);
            }
        };
        let write_result = (|| -> io::Result<()> {
            // Create mode is masked by umask; force
            // 0600 on the handle before any bytes land so the
            // renamed install is never world-readable and never
            // owner-unloadable, whatever the process umask is.
            tighten_owner_only(&file, &temp_path)?;
            file.write_all(bytes)?;
            file.flush()?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temp_path, path)
        })();
        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&temp_path);
            return Err(e);
        }
        sync_parent_dir(path)?;
        ensure_path_names_identity(
            path,
            temp_identity,
            Some(bytes.len() as u64),
            "installed file",
        )?;
        return Ok(());
    }
    Err(last_err
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "temp name collision")))
}

/// Full restart state of a pipeline: accounts, seen transaction ids,
/// and the next sequence number to assign.
///
/// `seen` is kept sorted and deduplicated by [`snapshot_of`] and
/// [`decode_snapshot`]; [`encode_snapshot`] also sorts/dedupes before
/// writing, so a hand-built snapshot with unsorted `seen` still encodes
/// canonically (and decodes back sorted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub state: State,
    pub seen: Vec<TxId>,
    pub next_seq: u64,
}

impl Snapshot {
    /// State root of the snapshot's accounts.
    pub fn state_root(&self) -> [u8; 32] {
        self.state.state_root()
    }
}

/// Capture the current restart state of `pipeline`.
pub fn snapshot_of(pipeline: &Pipeline) -> Snapshot {
    Snapshot {
        state: pipeline.engine().state.clone(),
        seen: pipeline.engine().seen_ids(),
        next_seq: pipeline.next_seq(),
    }
}

/// Rebuild a pipeline from a snapshot, restoring the seen set and the
/// next sequence number so duplicate detection and sequence assignment
/// continue where the snapshotted pipeline left off.
pub fn pipeline_from_snapshot(
    snapshot: Snapshot,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
) -> Pipeline {
    let mut pipeline = Pipeline::with_lookup_tables(snapshot.state, lookup_tables);
    pipeline.engine_mut().restore_seen(snapshot.seen);
    pipeline.set_next_seq(snapshot.next_seq);
    pipeline
}

/// Encode a snapshot in the canonical binary format described in the
/// module docs. Infallible: a snapshot exceeding the decode bounds
/// (`MAX_ACCOUNTS`, `MAX_ACCOUNT_DATA`, `MAX_SEEN`) still encodes, but
/// [`decode_snapshot`] will reject it.
pub fn encode_snapshot(snapshot: &Snapshot) -> Vec<u8> {
    let mut seen = snapshot.seen.clone();
    seen.sort_unstable();
    seen.dedup();

    let mut payload = Vec::new();
    payload.extend_from_slice(SNAPSHOT_MAGIC);
    payload.extend_from_slice(&(snapshot.state.len() as u64).to_le_bytes());
    // State::iter is sorted by AccountId, as the format requires.
    for (id, account) in snapshot.state.iter() {
        payload.extend_from_slice(id);
        payload.extend_from_slice(&account.lamports.to_le_bytes());
        payload.extend_from_slice(&account.owner);
        payload.extend_from_slice(&account.nonce.to_le_bytes());
        payload.extend_from_slice(&account.version.to_le_bytes());
        payload.extend_from_slice(&(account.data.len() as u64).to_le_bytes());
        payload.extend_from_slice(&account.data);
    }
    payload.extend_from_slice(&(seen.len() as u64).to_le_bytes());
    for id in &seen {
        payload.extend_from_slice(id);
    }
    payload.extend_from_slice(&snapshot.next_seq.to_le_bytes());

    let integrity = hash_domain(SNAPSHOT_DOMAIN, &[&payload]);
    payload.extend_from_slice(&snapshot.state_root());
    payload.extend_from_slice(&integrity);
    payload
}

/// Decode and fully verify a snapshot: magic, bounds, canonical order,
/// exact consumption, integrity hash, and trailer state root.
pub fn decode_snapshot(bytes: &[u8]) -> Result<Snapshot, String> {
    // Trailer is root || integrity; everything before it is payload.
    if bytes.len() < 64 {
        return Err(format!(
            "truncated snapshot: {} bytes, need at least the 64-byte trailer",
            bytes.len()
        ));
    }
    let (payload, trailer) = bytes.split_at(bytes.len() - 64);
    let trailer_root: [u8; 32] = trailer[..32].try_into().expect("32-byte slice");
    let trailer_integrity: [u8; 32] = trailer[32..].try_into().expect("32-byte slice");
    // Verify trailer integrity BEFORE parsing/allocating
    // accounts and seen ids from unauthenticated input.
    let integrity = hash_domain(SNAPSHOT_DOMAIN, &[payload]);
    if integrity != trailer_integrity {
        return Err(format!(
            "snapshot integrity check failed: trailer {}, computed {}",
            to_hex(&trailer_integrity),
            to_hex(&integrity)
        ));
    }

    let mut reader = Reader::new(payload, "snapshot");
    let magic = reader.take(8, "magic")?;
    if magic != SNAPSHOT_MAGIC {
        return Err("bad snapshot magic: not a SHCSNAP1 snapshot".to_string());
    }

    let account_count = reader.u64("account_count")?;
    if account_count > MAX_ACCOUNTS {
        return Err(format!(
            "snapshot account_count {account_count} exceeds max {MAX_ACCOUNTS}"
        ));
    }
    // Each account needs at least 96 bytes; reject counts the payload
    // cannot possibly hold before allocating anything sized by them.
    if account_count > (reader.remaining() / 96) as u64 {
        return Err(format!(
            "truncated snapshot: account_count {account_count} cannot fit in {} remaining bytes",
            reader.remaining()
        ));
    }
    let mut state = State::new();
    let mut prev_id: Option<AccountId> = None;
    for i in 0..account_count {
        let id = reader.array32("account.id")?;
        if let Some(prev) = prev_id
            && id <= prev
        {
            return Err(format!(
                "non-canonical snapshot: account {i} id not strictly increasing"
            ));
        }
        prev_id = Some(id);
        let lamports = reader.u64("account.lamports")?;
        let owner = reader.array32("account.owner")?;
        let nonce = reader.u64("account.nonce")?;
        let version = reader.u64("account.version")?;
        let data_len = reader.u64("account.data_len")?;
        if data_len > MAX_ACCOUNT_DATA {
            return Err(format!(
                "snapshot account {i} data_len {data_len} exceeds max {MAX_ACCOUNT_DATA}"
            ));
        }
        let data = reader.take(data_len as usize, "account.data")?.to_vec();
        state.insert(
            id,
            AccountState {
                lamports,
                owner,
                data,
                nonce,
                version,
            },
        );
    }

    let seen_count = reader.u64("seen_count")?;
    if seen_count > MAX_SEEN {
        return Err(format!(
            "snapshot seen_count {seen_count} exceeds max {MAX_SEEN}"
        ));
    }
    if seen_count > (reader.remaining() / 32) as u64 {
        return Err(format!(
            "truncated snapshot: seen_count {seen_count} cannot fit in {} remaining bytes",
            reader.remaining()
        ));
    }
    let mut seen = Vec::with_capacity(seen_count as usize);
    let mut prev_seen: Option<TxId> = None;
    for i in 0..seen_count {
        let id = reader.array32("seen id")?;
        if let Some(prev) = prev_seen
            && id <= prev
        {
            return Err(format!(
                "non-canonical snapshot: seen id {i} not strictly increasing"
            ));
        }
        prev_seen = Some(id);
        seen.push(id);
    }

    let next_seq = reader.u64("next_seq")?;
    if reader.remaining() != 0 {
        return Err(format!(
            "trailing bytes in snapshot payload: {} extra",
            reader.remaining()
        ));
    }

    let root = state.state_root();
    if root != trailer_root {
        return Err(format!(
            "snapshot state root mismatch: trailer {}, recomputed {}",
            to_hex(&trailer_root),
            to_hex(&root)
        ));
    }

    Ok(Snapshot {
        state,
        seen,
        next_seq,
    })
}

/// Save a snapshot without ever destroying the last loadable one:
///
/// 1. The encoded bytes must fit [`MAX_SNAPSHOT_FILE_BYTES`] and must
///    decode back successfully; an over-bound snapshot (accounts,
///    account data, or seen ids past the decode caps) is refused
///    *before* the destination is touched.
/// 2. If a loadable snapshot already exists at `path`, its exact
///    bytes are first preserved at [`previous_generation_path`]
///    (temp + sync + rename). A corrupt existing file is *not* copied
///    over a good previous generation.
/// 3. The new snapshot is written to a synced temp file in the same
///    directory and renamed over `path`.
///
/// A crash therefore leaves the old snapshot, the new snapshot, or a
/// valid previous generation beside either — never only an unloadable
/// file. Note this keeps exactly one previous generation; it is a
/// crash/corruption fallback, not a backup history, and restoring it
/// is a rollback (see module docs on authentication).
/// True when every id in `existing` is still present in `candidate`
/// (both treated as sets). The seen-set is duplicate-detection state:
/// pruning it would let already-executed transactions be accepted
/// again after a restart, so saves refuse to shrink it.
pub(crate) fn seen_is_superset(candidate: &[TxId], existing: &[TxId]) -> bool {
    // Sorted-merge instead of a BTreeSet of references: at the
    // MAX_SEEN cap the set form allocates a tree node per id on
    // every save. Either side may be a hand-built
    // unsorted/duplicated vec, so sort copies of references (flat
    // allocations) and merge; both sides are treated as sets.
    if existing.is_empty() {
        return true;
    }
    let mut sorted: Vec<&TxId> = candidate.iter().collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut existing_sorted: Vec<&TxId> = existing.iter().collect();
    existing_sorted.sort_unstable();
    existing_sorted.dedup();
    let mut iter = sorted.iter().peekable();
    for id in existing_sorted {
        loop {
            match iter.peek().map(|candidate_id| (*candidate_id).cmp(&id)) {
                Some(std::cmp::Ordering::Less) => {
                    iter.next();
                }
                Some(std::cmp::Ordering::Equal) => break,
                _ => return false,
            }
        }
    }
    true
}

/// Two journal pairings fork when they claim the same
/// record count with different heads, or different counts with
/// the same non-genesis head (a hash chain's head changes with
/// every record, so neither can be the other's continuation).
/// Restart saves compared only the count, so a candidate with a
/// higher slot, the same `journal_records`, and a foreign
/// `journal_head` installed over the existing state -- silently
/// re-pairing the snapshot with a forked journal, exactly what
/// the checkpoint chain rule already refuses. Growth with a
/// new head, and an unchanged pairing, are not forks.
pub(crate) fn journal_pairing_forks(
    a_records: u64,
    a_head: &[u8; 32],
    b_records: u64,
    b_head: &[u8; 32],
) -> bool {
    (a_records == b_records && a_head != b_head)
        || (a_records != b_records && a_head == b_head && *a_head != GENESIS_HASH)
}

/// True when a load failure is an I/O / oversize / planted-file
/// problem rather than corrupt contents. Falling back to the
/// previous generation for these would silently roll back (or
/// reward deleting/replacing the primary), so
/// `load_*_or_previous` refuses instead. Matched on the exact
/// phrases [`read_file_bounded`] produces: a bare "exceeds max"
/// also appears in *content* bound errors (account/seen counts),
/// which are corruption and must fall back.
pub(crate) fn is_non_corruption_load_error(error: &str) -> bool {
    error.contains("cannot stat")
        || error.contains("cannot read")
        || error.contains("refusing unbounded read")
        || error.contains("grew past max")
        || error.contains("not a regular file")
        || error.contains("file identity changed")
        || error.contains("opened handle is not")
}

pub fn save_snapshot(path: &Path, snapshot: &Snapshot) -> io::Result<()> {
    // Encode + decode-validate before taking the lock.
    // That work is pure CPU over up to 1 GiB; holding the save
    // lock through it needlessly blocks every cooperating
    // appender/saver and widens the lock-contention window.
    let bytes = encode_snapshot(snapshot);
    if bytes.len() as u64 > MAX_SNAPSHOT_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save snapshot {}: encoded {} bytes exceeds max {MAX_SNAPSHOT_FILE_BYTES}; previous snapshot left untouched",
                path.display(),
                bytes.len()
            ),
        ));
    }
    decode_snapshot(&bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save snapshot {}: encoded snapshot would not load ({e}); previous snapshot left untouched",
                path.display()
            ),
        )
    })?;
    let _lock = acquire_save_lock(path)?;
    // The previous generation is also a monotonic
    // floor. Checking only the primary let two rollbacks
    // through: delete the primary and save an older snapshot
    // beside a newer `.prev`, or swap primary/`.prev` names and
    // save a fork at the previous generation's sequence,
    // overwriting the only copy of the newer state. A loadable
    // `.prev` therefore bounds the candidate exactly like the
    // primary does; an unloadable `.prev` carries no evidence
    // and is repaired/overwritten as before.
    let previous = previous_generation_path(path);
    enum PrevState {
        Absent,
        Fingerprint(([u8; 32], u64), Box<Option<Snapshot>>),
        Unreadable,
    }
    let prev_state = match std::fs::symlink_metadata(&previous) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => PrevState::Absent,
        Err(_) => PrevState::Unreadable,
        Ok(_) => match read_file_bounded(&previous, MAX_SNAPSHOT_FILE_BYTES, "snapshot") {
            Ok(prev_bytes) => PrevState::Fingerprint(
                file_fingerprint(&prev_bytes),
                Box::new(decode_snapshot(&prev_bytes).ok()),
            ),
            Err(_) => PrevState::Unreadable,
        },
    };
    if let PrevState::Fingerprint(prev_fingerprint, prev_snapshot_box) = &prev_state
        && let Some(prev_snapshot) = prev_snapshot_box.as_ref()
        && (snapshot.next_seq < prev_snapshot.next_seq
            || (snapshot.next_seq == prev_snapshot.next_seq
                && file_fingerprint(&bytes) != *prev_fingerprint)
            || !seen_is_superset(&snapshot.seen, &prev_snapshot.seen))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save snapshot {}: candidate (next_seq {}) rolls back or forks the previous generation (next_seq {}); move the previous generation aside explicitly to force",
                path.display(),
                snapshot.next_seq,
                prev_snapshot.next_seq
            ),
        ));
    }
    let ensure_prev_unchanged = |prev_state: &PrevState| -> io::Result<()> {
        match prev_state {
            PrevState::Absent => ensure_file_unchanged_fingerprint(
                &previous,
                None,
                MAX_SNAPSHOT_FILE_BYTES,
                "previous snapshot",
            ),
            PrevState::Fingerprint(fingerprint, _) => ensure_file_unchanged_fingerprint(
                &previous,
                Some(*fingerprint),
                MAX_SNAPSHOT_FILE_BYTES,
                "previous snapshot",
            ),
            // Was unloadable; if it became loadable during the
            // save it is unvalidated newer evidence -- do not
            // overwrite it.
            PrevState::Unreadable => {
                let now_loadable =
                    read_file_bounded(&previous, MAX_SNAPSHOT_FILE_BYTES, "snapshot")
                        .is_ok_and(|b| decode_snapshot(&b).is_ok());
                if now_loadable {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "previous snapshot {} became loadable during save; refusing to overwrite it",
                            previous.display()
                        ),
                    ))
                } else {
                    Ok(())
                }
            }
        }
    };
    // Existing primary that cannot be validated fails
    // closed. Only NotFound means "no primary"; any
    // other stat error (permission, loop, I/O) previously fell
    // through to the rename and overwrote an unvalidated file.
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            ensure_prev_unchanged(&prev_state)?;
            ensure_file_unchanged(path, None, MAX_SNAPSHOT_FILE_BYTES, "snapshot")?;
            atomic_write_bytes(path, &bytes)
        }
        Err(e) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save snapshot {}: cannot stat existing primary ({e}); move it aside explicitly to force",
                path.display()
            ),
        )),
        Ok(_) => {
            let existing = read_file_bounded(path, MAX_SNAPSHOT_FILE_BYTES, "snapshot").map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("refusing to save snapshot {}: existing primary cannot be validated ({e}); move it aside explicitly to force", path.display())))?;
            let existing_snapshot = decode_snapshot(&existing).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("refusing to save snapshot {}: existing primary does not decode ({e}); move it aside explicitly to force", path.display())))?;
            if bytes == existing {
                // Idempotent re-save (e.g. retry after a
                // directory-sync error reported for an
                // already-installed snapshot): never copy
                // primary over an older loadable previous
                // generation. Only create/repair .prev when it
                // is missing or unloadable.
                let previous_loadable =
                    matches!(&prev_state, PrevState::Fingerprint(_, b) if b.is_some());
                if !previous_loadable {
                    ensure_prev_unchanged(&prev_state)?;
                    ensure_file_unchanged(
                        path,
                        Some(&existing),
                        MAX_SNAPSHOT_FILE_BYTES,
                        "snapshot",
                    )?;
                    atomic_write_bytes(&previous, &existing)?;
                }
                return Ok(());
            }
            // Refuse non-monotonic saves (older snapshot
            // over newer) instead of silently rolling back.
            // Equal next_seq with different canonical bytes is
            // a fork, not progress; a seen-set that lost ids
            // is a duplicate-detection rollback at any next_seq.
            if snapshot.next_seq < existing_snapshot.next_seq {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to save snapshot {}: next_seq {} is behind existing {} (non-monotonic save / rollback)",
                        path.display(),
                        snapshot.next_seq,
                        existing_snapshot.next_seq
                    ),
                ));
            }
            if snapshot.next_seq == existing_snapshot.next_seq && bytes != existing {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to save snapshot {}: same next_seq {} as existing snapshot but different state/seen (fork)",
                        path.display(),
                        snapshot.next_seq
                    ),
                ));
            }
            if !seen_is_superset(&snapshot.seen, &existing_snapshot.seen) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to save snapshot {}: seen-set prunes ids present in the existing snapshot (duplicates would be re-accepted after restart)",
                        path.display()
                    ),
                ));
            }
            // Only copy the primary over `.prev` when the
            // primary actually dominates it. In the swapped-pair
            // state (primary older/forked, `.prev` the only copy
            // of newer state) the old copy destroyed that newer
            // generation before the candidate was installed, so
            // a crash in between rolled state back past `.prev`.
            // Preserving `.prev` leaves correct generations:
            // previous = newer old state, primary = candidate.
            let primary_dominates_prev = match &prev_state {
                PrevState::Fingerprint(prev_fingerprint, prev_box) => match prev_box.as_ref() {
                    Some(prev_snapshot) => {
                        (existing_snapshot.next_seq > prev_snapshot.next_seq
                            && seen_is_superset(&existing_snapshot.seen, &prev_snapshot.seen))
                            || file_fingerprint(&existing) == *prev_fingerprint
                    }
                    None => true,
                },
                PrevState::Absent | PrevState::Unreadable => true,
            };
            ensure_prev_unchanged(&prev_state)?;
            ensure_file_unchanged(path, Some(&existing), MAX_SNAPSHOT_FILE_BYTES, "snapshot")?;
            if primary_dominates_prev {
                atomic_write_bytes(&previous, &existing)?;
                ensure_file_unchanged(path, Some(&existing), MAX_SNAPSHOT_FILE_BYTES, "snapshot")?;
            }
            atomic_write_bytes(path, &bytes)
        }
    }
}

/// Load and verify a snapshot saved by [`save_snapshot`], with the
/// file size capped at [`MAX_SNAPSHOT_FILE_BYTES`] before reading.
pub fn load_snapshot(path: &Path) -> Result<Snapshot, String> {
    load_snapshot_with_limit(path, MAX_SNAPSHOT_FILE_BYTES)
}

/// [`load_snapshot`] with a caller-chosen file-size cap (must be
/// non-zero to ever succeed). The cap is enforced before allocation.
pub fn load_snapshot_with_limit(path: &Path, max_bytes: u64) -> Result<Snapshot, String> {
    let bytes = read_file_bounded(path, max_bytes, "snapshot")?;
    decode_snapshot(&bytes)
}

/// Result of [`load_snapshot_or_previous`]: which generation loaded,
/// and why the primary did not, when the fallback was used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSnapshot {
    pub snapshot: Snapshot,
    /// True when `snapshot` came from the previous generation
    /// because the primary file failed to load. That is older state:
    /// callers must surface it, not treat it as current.
    pub used_previous: bool,
    /// Primary load error when `used_previous` is true.
    pub primary_error: Option<String>,
}

/// Load the snapshot at `path`, falling back to the previous
/// generation ([`previous_generation_path`]) only when the primary
/// fails, and reporting that it did. Explicit operator recovery, not
/// a silent default: the previous generation may be behind the
/// journal, so replay/verification against the journal and any
/// externally pinned root is still the caller's job.
pub fn load_snapshot_or_previous(path: &Path) -> Result<LoadedSnapshot, String> {
    match load_snapshot(path) {
        Ok(snapshot) => Ok(LoadedSnapshot {
            snapshot,
            used_previous: false,
            primary_error: None,
        }),
        Err(primary_error) if is_non_corruption_load_error(&primary_error) => {
            // IO/oversize failures are not corruption; falling
            // back would silently roll back. Fail loudly.
            Err(format!(
                "snapshot {} failed to load ({primary_error}); not falling back to previous generation for non-corruption errors",
                path.display()
            ))
        }
        Err(primary_error) => {
            let previous = previous_generation_path(path);
            let snapshot = load_snapshot(&previous).map_err(|e| {
                format!(
                    "snapshot {} failed to load ({primary_error}) and previous generation {} also failed ({e})",
                    path.display(),
                    previous.display()
                )
            })?;
            Ok(LoadedSnapshot {
                snapshot,
                used_previous: true,
                primary_error: Some(primary_error),
            })
        }
    }
}

/// One journaled batch: the raw wire transactions as submitted, the
/// sequence number assigned to the first of them, the state root after
/// the batch, and the hash chain links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRecord {
    pub seq_start: u64,
    pub wire_txs: Vec<Vec<u8>>,
    pub expected_root: [u8; 32],
    pub prev_hash: [u8; 32],
    pub record_hash: [u8; 32],
}

/// Encode one record's payload (everything the record hash covers).
fn encode_record_payload(
    seq_start: u64,
    prev_hash: &[u8; 32],
    expected_root: &[u8; 32],
    wire_txs: &[Vec<u8>],
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&seq_start.to_le_bytes());
    payload.extend_from_slice(prev_hash);
    payload.extend_from_slice(expected_root);
    payload.extend_from_slice(&(wire_txs.len() as u64).to_le_bytes());
    for tx in wire_txs {
        payload.extend_from_slice(&(tx.len() as u64).to_le_bytes());
        payload.extend_from_slice(tx);
    }
    payload
}

/// Encoded file size of one journal record (length prefix +
/// payload + record hash).
pub(crate) fn journal_record_encoded_len(record: &JournalRecord) -> u64 {
    let mut len: u64 = 8 + 80 + 32;
    for tx in &record.wire_txs {
        len = len.saturating_add(8).saturating_add(tx.len() as u64);
    }
    len
}

/// Validate batch bounds before journaling; returns the payload length.
fn check_batch_bounds(wire_txs: &[Vec<u8>]) -> Result<u64, String> {
    check_batch_bounds_inner(wire_txs, false)
}
fn check_batch_bounds_inner(wire_txs: &[Vec<u8>], allow_legacy_empty: bool) -> Result<u64, String> {
    if wire_txs.is_empty() && !allow_legacy_empty {
        return Err(
            "journal batch is empty; empty batches consume records without progress".to_string(),
        );
    }
    if wire_txs.len() as u64 > MAX_JOURNAL_TXS {
        return Err(format!(
            "journal batch has {} txs, exceeds max {MAX_JOURNAL_TXS}",
            wire_txs.len()
        ));
    }
    let mut payload_len: u64 = 8 + 32 + 32 + 8;
    for (i, tx) in wire_txs.iter().enumerate() {
        if tx.len() as u64 > MAX_JOURNAL_TX {
            return Err(format!(
                "journal tx {i} is {} bytes, exceeds max {MAX_JOURNAL_TX}",
                tx.len()
            ));
        }
        payload_len += 8 + tx.len() as u64;
    }
    if payload_len > MAX_RECORD_PAYLOAD {
        return Err(format!(
            "journal record payload {payload_len} bytes exceeds max {MAX_RECORD_PAYLOAD}"
        ));
    }
    Ok(payload_len)
}

/// Read and fully verify a journal file: record lengths and bounds,
/// every record hash, and the `prev_hash` chain from genesis. An empty
/// file reads as zero records. File size is capped at
/// [`MAX_JOURNAL_FILE_BYTES`] before reading.
pub fn read_journal(path: &Path) -> Result<Vec<JournalRecord>, String> {
    read_journal_with_limit(path, MAX_JOURNAL_FILE_BYTES)
}

/// [`read_journal`] with a caller-chosen file-size cap, enforced
/// before allocation.
pub fn read_journal_with_limit(path: &Path, max_bytes: u64) -> Result<Vec<JournalRecord>, String> {
    let bytes = read_file_bounded(path, max_bytes, "journal")?;
    parse_journal(&bytes)
}

/// Outcome of inspecting a journal for its hash-verified prefix.
/// `dropped_bytes == 0` (and `reason == None`) means the whole file
/// verified. Otherwise the valid prefix is exactly the records before
/// the first incomplete/corrupt record — typically a torn tail from a
/// crash mid-append — and everything from `valid_bytes` onward is
/// unverified and must not be replayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalSalvage {
    /// Hash-chain-verified records in the valid prefix.
    pub records: Vec<JournalRecord>,
    /// Byte length of the valid prefix.
    pub valid_bytes: u64,
    /// Bytes after the valid prefix (torn/corrupt tail).
    pub dropped_bytes: u64,
    /// Why the prefix ends where it does, when it is not the whole file.
    pub reason: Option<String>,
}

/// Read-only salvage inspection: report the verified prefix of the
/// journal at `path` without modifying the file. Unlike
/// [`read_journal`] this does not fail on a torn tail; it fails only
/// when the file cannot be read within the size cap. A corrupt record
/// in the middle ends the prefix there — later records, even if
/// individually well-formed, chain through the corrupt one and are
/// reported as dropped, never silently kept.
pub fn salvage_journal(path: &Path) -> Result<JournalSalvage, String> {
    let bytes = read_file_bounded(path, MAX_JOURNAL_FILE_BYTES, "journal")?;
    Ok(salvage_journal_bytes(&bytes, GENESIS_HASH))
}

pub(crate) fn salvage_journal_bytes(bytes: &[u8], first_prev: [u8; 32]) -> JournalSalvage {
    let prefix = parse_journal_prefix(bytes, first_prev);
    JournalSalvage {
        valid_bytes: prefix.valid_bytes as u64,
        dropped_bytes: (bytes.len() - prefix.valid_bytes) as u64,
        records: prefix.records,
        reason: prefix.error,
    }
}

/// Result of [`truncate_journal_to_valid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalTruncation {
    /// Verified records kept.
    pub kept_records: usize,
    /// Byte length the journal was truncated to (its valid prefix).
    pub valid_bytes: u64,
    /// Tail bytes removed (0 when the journal already verified).
    pub dropped_bytes: u64,
    /// Where the removed tail bytes were preserved before truncation
    /// (`<path>.torn`, replaced on each truncation), or `None` when
    /// nothing was dropped.
    pub backup_path: Option<PathBuf>,
    /// Why the tail was unverified, when anything was dropped.
    pub reason: Option<String>,
}

/// Explicit operator recovery for a torn/corrupt journal tail:
/// preserve the unverified tail bytes at `<path>.torn` (synced), then
/// truncate the journal to its hash-verified prefix and sync it.
/// A journal that already verifies is left byte-identical. This is a
/// rollback to the last verified record — batches in the dropped tail
/// are lost and must be re-driven by the operator; the backup keeps
/// the exact dropped bytes for forensics. Nothing calls this
/// automatically.
pub fn truncate_journal_to_valid(path: &Path) -> Result<JournalTruncation, String> {
    truncate_journal_to_valid_from(path, GENESIS_HASH)
}

pub(crate) fn truncate_journal_to_valid_from(
    path: &Path,
    first_prev: [u8; 32],
) -> Result<JournalTruncation, String> {
    // Serialize against cooperating appenders/truncators for the
    // whole read-backup-truncate sequence: without it an append
    // landing between the content re-check and `set_len` would be
    // silently truncated away, and two truncators could pick the
    // same `.torn` backup name and overwrite each other's
    // forensic tail. (A non-cooperating writer is still only
    // detected, by the identity/content re-check below.)
    let _lock = acquire_save_lock(path)
        .map_err(|e| format!("cannot lock journal {} for truncation: {e}", path.display()))?;
    let bytes = read_file_bounded(path, MAX_JOURNAL_FILE_BYTES, "journal")?;
    let salvage = salvage_journal_bytes(&bytes, first_prev);
    if salvage
        .reason
        .as_deref()
        .is_some_and(|r| r.contains("record count exceeds"))
    {
        // Over-cap is not a corrupt tail; truncating would
        // silently drop valid records. Compact instead.
        return Err(format!(
            "journal {} exceeds record cap; refusing to truncate valid records (compact instead)",
            path.display()
        ));
    }
    if salvage.dropped_bytes == 0 {
        return Ok(JournalTruncation {
            kept_records: salvage.records.len(),
            valid_bytes: salvage.valid_bytes,
            dropped_bytes: 0,
            backup_path: None,
            reason: None,
        });
    }
    let mut backup_name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "journal".into());
    backup_name.push(".torn");
    // Version the forensic backup, never overwrite a prior tail.
    let mut backup_path = path.with_file_name(&backup_name);
    let mut version = 1u32;
    // Bound the version scan; a directory planted with
    // endless `.torn.N` names must not hang recovery forever.
    while backup_path.exists() {
        if version > 10_000 {
            return Err(format!(
                "journal {} has over 10000 torn-tail backups; refusing to scan further (archive them explicitly)",
                path.display()
            ));
        }
        let mut name = backup_name.clone();
        name.push(format!(".{version}"));
        backup_path = path.with_file_name(name);
        version += 1;
    }
    atomic_write_bytes(&backup_path, &bytes[salvage.valid_bytes as usize..]).map_err(|e| {
        format!(
            "cannot preserve torn journal tail to {}: {e} (journal left untouched)",
            backup_path.display()
        )
    })?;
    // Open once (no-follow), verify handle identity/length and
    // exact content through that handle, truncate only that handle.
    let mut file = open_no_follow(path, true, false)
        .map_err(|e| format!("cannot open journal {} to truncate: {e}", path.display()))?;
    {
        use std::io::{Read as _, Seek, SeekFrom};
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat journal {}: {e}", path.display()))?;
        if !meta.is_file() || meta.len() != bytes.len() as u64 {
            return Err(format!(
                "journal {} changed during truncation recovery; refusing to truncate (tail preserved at {})",
                path.display(),
                backup_path.display()
            ));
        }
        // Compare in chunks against the verified bytes
        // instead of allocating a second whole-journal copy (up
        // to 1 GiB) during crash recovery.
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("cannot re-read journal {}: {e}", path.display()))?;
        let mut offset = 0usize;
        let mut chunk = [0u8; 64 * 1024];
        let mut identical = true;
        loop {
            let read = file
                .read(&mut chunk)
                .map_err(|e| format!("cannot re-read journal {}: {e}", path.display()))?;
            if read == 0 {
                break;
            }
            if offset + read > bytes.len() || bytes[offset..offset + read] != chunk[..read] {
                identical = false;
                break;
            }
            offset += read;
        }
        if !identical || offset != bytes.len() {
            return Err(format!(
                "journal {} changed during truncation recovery; refusing to truncate (tail preserved at {})",
                path.display(),
                backup_path.display()
            ));
        }
        // Re-validate identity immediately before set_len.
        let meta2 = file
            .metadata()
            .map_err(|e| format!("cannot stat journal {}: {e}", path.display()))?;
        if file_identity(&meta2) != file_identity(&meta) || meta2.len() != bytes.len() as u64 {
            return Err(format!(
                "journal {} identity changed; refusing to truncate",
                path.display()
            ));
        }
    }
    // The truncated journal and its forensic backup
    // are validator state; force owner-only on the handle (a
    // pre-existing 0666 journal stayed world-writable through
    // recovery) and refuse a hard-linked alias.
    tighten_owner_only(&file, path)
        .map_err(|e| format!("cannot secure journal {} permissions: {e}", path.display()))?;
    // The handle checks above prove the *inode*, not
    // that the path still names it. A swap during recovery
    // would truncate an orphan inode and report the journal at
    // `path` recovered while its torn tail remained. Prove the
    // path binding immediately before `set_len` and again after
    // the sync/directory sync; on mismatch the tail backup is
    // the forensic record and recovery must be re-run.
    let journal_identity = file_identity(
        &file
            .metadata()
            .map_err(|e| format!("cannot stat journal {}: {e}", path.display()))?,
    );
    ensure_path_names_identity(path, journal_identity, Some(bytes.len() as u64), "journal")
        .map_err(|e| {
            format!(
                "{e}; refusing to truncate (tail preserved at {})",
                backup_path.display()
            )
        })?;
    file.set_len(salvage.valid_bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot truncate journal {}: {e}", path.display()))?;
    drop(file);
    sync_parent_dir(path).map_err(|e| {
        format!(
            "journal {} truncated but directory sync failed ({e}); durability of the recovery is not proven",
            path.display()
        )
    })?;
    ensure_path_names_identity(path, journal_identity, Some(salvage.valid_bytes), "journal")
        .map_err(|e| {
            format!(
                "{e}; truncation not proven at the journal path (tail preserved at {}), re-run recovery",
                backup_path.display()
            )
        })?;
    Ok(JournalTruncation {
        kept_records: salvage.records.len(),
        valid_bytes: salvage.valid_bytes,
        dropped_bytes: salvage.dropped_bytes,
        backup_path: Some(backup_path),
        reason: salvage.reason,
    })
}

fn parse_journal(bytes: &[u8]) -> Result<Vec<JournalRecord>, String> {
    let prefix = parse_journal_prefix(bytes, GENESIS_HASH);
    match prefix.error {
        None => Ok(prefix.records),
        Some(error) => Err(error),
    }
}

pub(crate) struct JournalPrefix {
    pub records: Vec<JournalRecord>,
    pub valid_bytes: usize,
    pub error: Option<String>,
}

/// Parse records until the first invalid/incomplete one, returning
/// the verified prefix plus the error that ended it. Shared with
/// `persist_compact` (retained journals chain from the anchor hash
/// instead of genesis) so the framing lives in exactly one place.
pub(crate) fn parse_journal_prefix(bytes: &[u8], first_prev: [u8; 32]) -> JournalPrefix {
    let mut records = Vec::new();
    let mut pos = 0usize;
    let mut expected_prev = first_prev;
    // Sequence continuity is part of journal validity,
    // not only of replay. Only accepted transactions consume
    // sequence numbers and the format does not record how many
    // of a batch were accepted, so each record's `seq_start`
    // must lie in the previous record's
    // `seq_start..=seq_start + wire_txs.len()`. The first
    // record's `seq_start` is unconstrained here (snapshot/anchor
    // pairing binds it). Previously a hash-valid but
    // discontinuous journal (gap, overlap, or backwards seq --
    // e.g. spliced from two writers, each record hash recomputed)
    // read and opened cleanly, and appends extended it from the
    // last record, bricking replay permanently instead of
    // refusing at open / ending the salvage prefix at the break.
    let mut next_seq_range: Option<(u64, u64)> = None;
    let error = loop {
        if pos >= bytes.len() {
            break None;
        }
        let index = records.len();
        if index >= MAX_JOURNAL_RECORDS {
            break Some(format!(
                "journal record count exceeds max {MAX_JOURNAL_RECORDS}"
            ));
        }
        match parse_one_record(bytes, pos, index, expected_prev) {
            Ok((record, next_pos)) => {
                if let Some((low, high)) = next_seq_range
                    && (record.seq_start < low || record.seq_start > high)
                {
                    break Some(format!(
                        "journal record {index} sequence discontinuity: seq_start {}, expected {low}..={high} from the previous record",
                        record.seq_start
                    ));
                }
                let Some(seq_end) = record.seq_start.checked_add(record.wire_txs.len() as u64)
                else {
                    break Some(format!(
                        "journal record {index} seq_start {} plus {} txs overflows the sequence space",
                        record.seq_start,
                        record.wire_txs.len()
                    ));
                };
                next_seq_range = Some((record.seq_start, seq_end));
                expected_prev = record.record_hash;
                records.push(record);
                pos = next_pos;
            }
            Err(error) => break Some(error),
        }
    };
    JournalPrefix {
        records,
        valid_bytes: pos,
        error,
    }
}

fn parse_one_record(
    bytes: &[u8],
    pos: usize,
    index: usize,
    expected_prev: [u8; 32],
) -> Result<(JournalRecord, usize), String> {
    let remaining = bytes.len() - pos;
    if remaining < 8 {
        return Err(format!(
            "truncated journal: record {index} has {remaining} bytes, need 8 for payload_len"
        ));
    }
    let payload_len = u64::from_le_bytes(bytes[pos..pos + 8].try_into().expect("8-byte slice"));
    if payload_len > MAX_RECORD_PAYLOAD {
        return Err(format!(
            "journal record {index} payload_len {payload_len} exceeds max {MAX_RECORD_PAYLOAD}"
        ));
    }
    let payload_len = payload_len as usize;
    if remaining < 8 + payload_len + 32 {
        return Err(format!(
            "truncated journal: record {index} needs {} bytes, {remaining} remain",
            8 + payload_len + 32
        ));
    }
    let payload = &bytes[pos + 8..pos + 8 + payload_len];
    let record_hash: [u8; 32] = bytes[pos + 8 + payload_len..pos + 8 + payload_len + 32]
        .try_into()
        .expect("32-byte slice");
    let computed = hash_domain(JOURNAL_DOMAIN, &[payload]);
    if computed != record_hash {
        return Err(format!(
            "journal record {index} hash mismatch: stored {}, computed {} (corruption or tampering)",
            to_hex(&record_hash),
            to_hex(&computed)
        ));
    }
    let mut reader = Reader::new(payload, "journal record");
    let seq_start = reader
        .u64("seq_start")
        .map_err(|e| format!("journal record {index}: {e}"))?;
    let prev_hash = reader
        .array32("prev_hash")
        .map_err(|e| format!("journal record {index}: {e}"))?;
    if prev_hash != expected_prev {
        return Err(format!(
            "journal record {index} chain break: prev_hash {}, expected {}",
            to_hex(&prev_hash),
            to_hex(&expected_prev)
        ));
    }
    let expected_root = reader
        .array32("expected_root")
        .map_err(|e| format!("journal record {index}: {e}"))?;
    let tx_count = reader
        .u64("tx_count")
        .map_err(|e| format!("journal record {index}: {e}"))?;
    if tx_count > MAX_JOURNAL_TXS {
        return Err(format!(
            "journal record {index} tx_count {tx_count} exceeds max {MAX_JOURNAL_TXS}"
        ));
    }
    if tx_count > (reader.remaining() / 8) as u64 {
        return Err(format!(
            "truncated journal record {index}: tx_count {tx_count} cannot fit in {} remaining payload bytes",
            reader.remaining()
        ));
    }
    let mut wire_txs = Vec::with_capacity(tx_count as usize);
    for i in 0..tx_count {
        let len = reader
            .u64("tx len")
            .map_err(|e| format!("journal record {index}: {e}"))?;
        if len > MAX_JOURNAL_TX {
            return Err(format!(
                "journal record {index} tx {i} len {len} exceeds max {MAX_JOURNAL_TX}"
            ));
        }
        let tx = reader
            .take(len as usize, "tx bytes")
            .map_err(|e| format!("journal record {index}: {e}"))?
            .to_vec();
        wire_txs.push(tx);
    }
    if reader.remaining() != 0 {
        return Err(format!(
            "journal record {index} has {} trailing payload bytes",
            reader.remaining()
        ));
    }
    Ok((
        JournalRecord {
            seq_start,
            wire_txs,
            expected_root,
            prev_hash,
            record_hash,
        },
        pos + 8 + payload_len + 32,
    ))
}

/// An open journal file, positioned to append hash-chained records.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    last_hash: [u8; 32],
    records: usize,
    /// File length this handle has verified/written. An append that
    /// finds a different length means another writer (or truncation)
    /// touched the file; the handle poisons instead of chaining onto
    /// history it never verified. This detects, but does not lock
    /// out, concurrent writers — single-writer operation is still
    /// required.
    expected_len: u64,
    /// (device, inode) on Unix, (0,0) elsewhere: same-length
    /// replacement by rename changes identity.
    expected_identity: (u64, u64),
    /// Inclusive range the next record's `seq_start` must fall in,
    /// once a previous record exists. Only *accepted* transactions
    /// consume sequence numbers, and the journal format does not
    /// record how many of the last batch were accepted, so after a
    /// reopen the exact next seq is unknowable from the file alone:
    /// it lies in `seq_start..=seq_start + wire_txs.len()`. Appends
    /// through [`Journal::append_batch_with_next_seq`] narrow this
    /// to the exact value the executing pipeline reported.
    next_seq_range: Option<(u64, u64)>,
    /// Last verified/appended record, for exact-duplicate retry
    /// detection (journal idempotence): re-appending the
    /// identical batch returns its hash without a second record.
    last_record: Option<JournalRecord>,
    /// Set after a write error or an external change: further appends
    /// are refused so a retry can never append after a torn tail.
    /// Reopen (after [`truncate_journal_to_valid`] if needed) to
    /// continue.
    poisoned: bool,
}

impl Journal {
    /// Open the journal at `path`, creating an empty file if it does not
    /// exist. An existing file is read and its hash chain fully
    /// verified before any append is allowed, so appending never extends
    /// corrupt history.
    pub fn open(path: &Path) -> Result<Journal, String> {
        // Serialize create+verify against cooperating appenders:
        // opening while another handle is mid-append would
        // otherwise read a torn record and fail (or, worse, race
        // the create). The lock is released before returning;
        // appends re-acquire it per batch.
        let _lock = acquire_save_lock(path)
            .map_err(|e| format!("cannot lock journal {} for open: {e}", path.display()))?;
        if std::fs::symlink_metadata(path).is_err() {
            // Create + sync file and directory so the journal's
            // existence itself survives a crash; create_new refuses
            // to truncate a file another writer just created, and
            // the loser of that create race falls through to the
            // verified read below instead of failing. Owner-only:
            // the journal is validator state, not world-readable.
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(path) {
                Ok(file) => {
                    // Create mode is umask-masked; force
                    // 0600 before syncing so a restrictive umask
                    // cannot leave an owner-unloadable journal.
                    tighten_owner_only(&file, path).map_err(|e| {
                        format!(
                            "cannot secure new journal {} permissions: {e}",
                            path.display()
                        )
                    })?;
                    file.sync_all()
                        .map_err(|e| format!("cannot sync new journal {}: {e}", path.display()))?;
                    drop(file);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(format!("cannot create journal {}: {e}", path.display()));
                }
            }
        }
        // Sync the parent directory even for an
        // existing journal. If the file was created outside
        // Journal::open and its directory entry was never
        // synced, a crash could lose the name entirely despite
        // every append having sync_all'd the file contents.
        sync_parent_dir(path)
            .map_err(|e| format!("cannot sync journal directory for {}: {e}", path.display()))?;
        // Verify through one handle and bind identity
        // to that handle. Reading by path and then stat'ing by
        // path blessed a same-length replacement swapped in
        // between as the verified file.
        let (journal_bytes, journal_file, verified_identity) =
            read_file_bounded_handle(path, MAX_JOURNAL_FILE_BYTES, "journal")?;
        // A pre-existing group/other-accessible journal is
        // tightened on the verified handle (fchmod cannot be
        // redirected by a path swap); hard-linked aliases are
        // refused. A read-only journal becomes owner-writable
        // here instead of failing its first append.
        tighten_owner_only(&journal_file, path)
            .map_err(|e| format!("cannot secure journal {} permissions: {e}", path.display()))?;
        drop(journal_file);
        let records = parse_journal(&journal_bytes)?;
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|e| format!("cannot stat journal {}: {e}", path.display()))?;
        if file_identity(&metadata) != verified_identity {
            return Err(format!(
                "journal {} changed during open (identity replaced); reopen to re-verify",
                path.display()
            ));
        }
        // The expected length must come from the verified records,
        // not from a stat after the read: a record appended by
        // another writer between read and stat would otherwise be
        // blessed as expected, and this handle would chain its
        // next record onto history it never verified (for an
        // initially empty journal there is not even a tail-hash
        // check to catch it).
        let expected_len: u64 = records.iter().map(journal_record_encoded_len).sum();
        if !metadata.is_file() || metadata.len() != expected_len {
            return Err(format!(
                "journal {} changed during open (verified {expected_len} bytes, found {}); reopen to re-verify",
                path.display(),
                metadata.len()
            ));
        }
        let expected_identity = verified_identity;
        let next_seq_range = records.last().map(|r| {
            (
                r.seq_start,
                r.seq_start.saturating_add(r.wire_txs.len() as u64),
            )
        });
        Ok(Journal {
            path: path.to_path_buf(),
            last_hash: records
                .last()
                .map(|r| r.record_hash)
                .unwrap_or(GENESIS_HASH),
            records: records.len(),
            expected_len,
            expected_identity,
            next_seq_range,
            last_record: records.into_iter().last(),
            poisoned: false,
        })
    }

    /// Path of the journal file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Hash of the last record, or [`GENESIS_HASH`] when empty. The next
    /// appended record chains to this.
    pub fn last_hash(&self) -> [u8; 32] {
        self.last_hash
    }

    /// Number of records currently in the journal.
    pub fn record_count(&self) -> usize {
        self.records
    }

    /// True after a write error or detected external change. A
    /// poisoned handle refuses every further append; reopen the
    /// journal (salvaging a torn tail first if needed) to continue.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Append one batch record, flush, and sync before returning the new
    /// record's hash. Bounds are checked before anything is written, so
    /// a rejected batch leaves the file unchanged and the handle
    /// usable. An I/O failure mid-write may leave a torn tail record
    /// and poisons this handle, so a retry cannot append after the
    /// torn bytes; recover with [`truncate_journal_to_valid`] and
    /// reopen. If the file's length changed since this handle last
    /// verified/wrote it (concurrent writer, external truncation),
    /// the append is refused and the handle poisons instead of
    /// chaining onto unverified history.
    ///
    /// This form assumes every transaction in the batch was accepted
    /// (consumed a sequence number). A batch containing rejected
    /// transactions must use [`Journal::append_batch_with_next_seq`]
    /// with the executing pipeline's actual next seq, or the following
    /// batch's `seq_start` will be refused as discontinuous.
    pub fn append_batch(
        &mut self,
        seq_start: u64,
        wire_txs: &[Vec<u8>],
        expected_root: [u8; 32],
    ) -> Result<[u8; 32], String> {
        let next_seq_after = seq_start
            .checked_add(wire_txs.len() as u64)
            .ok_or_else(|| "journal seq_start overflow".to_string())?;
        self.append_batch_with_next_seq(seq_start, next_seq_after, wire_txs, expected_root)
    }

    /// [`Journal::append_batch`] with the exact sequence number the
    /// pipeline will assign next (`pipeline.next_seq()` after executing
    /// the batch). Only accepted transactions consume sequence numbers,
    /// so `next_seq_after` must lie in
    /// `seq_start..=seq_start + wire_txs.len()`; anything else is a
    /// caller bug and is refused before writing. Recording it narrows
    /// this handle's expectation for the next batch to exactly that
    /// value, so a batch with rejections no longer bricks the journal
    /// for the batch after it.
    pub fn append_batch_with_next_seq(
        &mut self,
        seq_start: u64,
        next_seq_after: u64,
        wire_txs: &[Vec<u8>],
        expected_root: [u8; 32],
    ) -> Result<[u8; 32], String> {
        if self.poisoned {
            return Err(format!(
                "journal {} handle is poisoned after a write error or external change; salvage/reopen before appending",
                self.path.display()
            ));
        }
        check_batch_bounds(wire_txs)?;
        // Reader caps + sequence continuity enforced on append
        // so appends cannot brick the journal.
        if self.records >= MAX_JOURNAL_RECORDS {
            return Err(format!(
                "journal {} at record cap {MAX_JOURNAL_RECORDS}; compact before appending",
                self.path.display()
            ));
        }
        // Refuse a batch whose sequence range overflows
        // even when every transaction was rejected
        // (`next_seq_after == seq_start == u64::MAX` previously
        // passed the saturating range check): the record would
        // be one `parse_journal_prefix` must refuse, so appending
        // it would brick the journal it just reported success on.
        let Some(seq_end) = seq_start.checked_add(wire_txs.len() as u64) else {
            return Err(format!(
                "journal {} seq_start {seq_start} plus {} txs overflows the sequence space",
                self.path.display(),
                wire_txs.len()
            ));
        };
        if next_seq_after < seq_start || next_seq_after > seq_end {
            return Err(format!(
                "journal {} next_seq_after {next_seq_after} outside seq_start {seq_start}..={seq_end} (only accepted transactions consume sequence numbers)",
                self.path.display()
            ));
        }
        // Exact-duplicate retries are exempt from the sequence
        // check (their seq_start is behind next_seq by design);
        // they return the existing hash after the lock +
        // external-change proof below.
        // Only when the batch consumed sequence numbers
        // (next_seq_after > seq_start) is an exact repeat
        // unambiguously a retry: an all-rejected batch leaves
        // next_seq == seq_start, and legitimately repeating it
        // (e.g. malformed-only batches) must append a new record.
        let is_exact_duplicate = next_seq_after > seq_start
            && self.last_record.as_ref().is_some_and(|last| {
                last.seq_start == seq_start
                    && last.wire_txs == wire_txs
                    && last.expected_root == expected_root
            });
        if !is_exact_duplicate
            && let Some((low, high)) = self.next_seq_range
            && (seq_start < low || seq_start > high)
        {
            return Err(format!(
                "journal {} sequence discontinuity: seq_start {seq_start}, expected {low}..={high}",
                self.path.display()
            ));
        }
        // Serialize cooperating appenders/truncators across the
        // external-change check and the write: two handles that
        // both passed the length check could otherwise both
        // append, the second chaining onto a tail it never
        // verified and corrupting the chain. A lock failure is
        // treated as an external change (poison), never ignored.
        let _lock = match acquire_save_lock(&self.path) {
            Ok(lock) => lock,
            Err(e) => {
                self.poisoned = true;
                return Err(format!(
                    "cannot lock journal {} for append: {e}; handle poisoned",
                    self.path.display()
                ));
            }
        };
        match std::fs::symlink_metadata(&self.path) {
            Ok(metadata)
                if metadata.len() == self.expected_len && {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        (metadata.dev(), metadata.ino()) == self.expected_identity
                    }
                    #[cfg(not(unix))]
                    {
                        true
                    }
                } => {}
            Ok(metadata) => {
                self.poisoned = true;
                return Err(format!(
                    "journal {} changed externally: expected {} bytes, found {} (concurrent writer or truncation); handle poisoned, reopen to re-verify",
                    self.path.display(),
                    self.expected_len,
                    metadata.len()
                ));
            }
            Err(e) => {
                self.poisoned = true;
                return Err(format!(
                    "cannot stat journal {} before append: {e}; handle poisoned",
                    self.path.display()
                ));
            }
        }
        // Idempotence: an exact retry of the last record
        // (same seq_start, wire txs, and expected root) returns
        // the existing hash and writes nothing, instead of
        // refusing on sequence or -- worse, on the stateless
        // retained path -- appending a duplicate that replay must
        // then refuse. The lock + external-change check above
        // prove the record is still at the journal path. A batch
        // that merely reuses seq_start with different contents is
        // not a duplicate and falls through to the sequence check
        // below (already passed) and the append path.
        if is_exact_duplicate {
            return Ok(self.last_hash);
        }
        let payload = encode_record_payload(seq_start, &self.last_hash, &expected_root, wire_txs);
        if self.expected_len + 8 + payload.len() as u64 + 32 > MAX_JOURNAL_FILE_BYTES {
            return Err(format!(
                "journal {} would exceed max file bytes {MAX_JOURNAL_FILE_BYTES}; compact before appending",
                self.path.display()
            ));
        }
        let record_hash = hash_domain(JOURNAL_DOMAIN, &[&payload]);

        // One read+append handle for identity, permission,
        // and tail checks and the write itself. The previous
        // tail-check open and append open were two path lookups:
        // a swap between them could have the tail verified on
        // one inode and the record appended to another (the
        // identity check narrowed but did not bind the tail
        // bytes to the appended inode). O_APPEND still forces
        // the write to the current end regardless of the seek
        // used for the tail read.
        let mut file = open_no_follow_access(&self.path, true, true, true).map_err(|e| {
            self.poisoned = true;
            format!(
                "cannot open journal {} for append: {e}; handle poisoned",
                self.path.display()
            )
        })?;
        // Verify opened handle is the verified file before writing.
        match file.metadata() {
            Ok(m)
                if m.is_file()
                    && m.len() == self.expected_len
                    && file_identity(&m) == self.expected_identity => {}
            _ => {
                self.poisoned = true;
                return Err(format!(
                    "journal {} identity/length changed between check and open; handle poisoned",
                    self.path.display()
                ));
            }
        }
        // Re-tighten on the append handle (an external
        // chmod between open and append must not leave the
        // journal group/other-accessible after we write state
        // into it) and refuse hard-linked aliases.
        if let Err(e) = tighten_owner_only(&file, &self.path) {
            self.poisoned = true;
            return Err(format!(
                "cannot secure journal {} permissions: {e}; handle poisoned",
                self.path.display()
            ));
        }
        // Tail check through the append handle: last 32
        // bytes must be our last record hash (catches
        // same-length in-place replacement of the tail).
        if self.records > 0 {
            use std::io::{Read as _, Seek, SeekFrom};
            let tail_ok = (|| -> io::Result<bool> {
                file.seek(SeekFrom::End(-32))?;
                let mut tail = [0u8; 32];
                file.read_exact(&mut tail)?;
                // Length/identity must not have moved while reading.
                let m = file.metadata()?;
                Ok(tail == self.last_hash
                    && m.len() == self.expected_len
                    && file_identity(&m) == self.expected_identity)
            })();
            if !matches!(tail_ok, Ok(true)) {
                self.poisoned = true;
                return Err(format!(
                    "journal {} tail changed externally (same-length replacement?); handle poisoned, reopen to re-verify",
                    self.path.display()
                ));
            }
        }
        // The path must still name the verified inode
        // immediately before the write, and again after the sync
        // (below). Handle checks alone let a path swap during
        // the append send the synced record to an orphan inode
        // while this handle reported success and advanced its
        // chain state -- the record silently absent from the
        // journal at the path on reopen.
        if let Err(e) = ensure_path_names_identity(
            &self.path,
            self.expected_identity,
            Some(self.expected_len),
            "journal",
        ) {
            self.poisoned = true;
            return Err(format!("{e}; handle poisoned, reopen to re-verify"));
        }
        // One assembled write instead of three: a crash or a
        // non-cooperating writer can still tear the tail, but
        // the record is handed to the kernel as a single unit
        // rather than length/payload/hash fragments.
        let mut record_bytes = Vec::with_capacity(8 + payload.len() + 32);
        record_bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        record_bytes.extend_from_slice(&payload);
        record_bytes.extend_from_slice(&record_hash);
        let write = (|| -> io::Result<()> {
            file.write_all(&record_bytes)?;
            file.flush()?;
            file.sync_all()
        })();
        if let Err(e) = write {
            self.poisoned = true;
            return Err(format!(
                "cannot append to journal {}: {e}; handle poisoned (a torn tail may exist; see truncate_journal_to_valid)",
                self.path.display()
            ));
        }

        // Post-write path proof (see pre-write check):
        // only advance this handle's chain state once the synced
        // record is proven to be at the journal path. On
        // mismatch the record may exist on an orphan inode; the
        // handle poisons and the caller must reopen/re-verify
        // rather than trust the append.
        let new_len = self.expected_len + 8 + payload.len() as u64 + 32;
        if let Err(e) =
            ensure_path_names_identity(&self.path, self.expected_identity, Some(new_len), "journal")
        {
            self.poisoned = true;
            return Err(format!(
                "{e}; append not proven at the journal path, handle poisoned, reopen to re-verify"
            ));
        }
        self.expected_len = new_len;
        self.last_hash = record_hash;
        self.records += 1;
        self.next_seq_range = Some((next_seq_after, next_seq_after));
        self.last_record = Some(JournalRecord {
            seq_start,
            wire_txs: wire_txs.to_vec(),
            expected_root,
            prev_hash: self
                .last_record
                .as_ref()
                .map(|r| r.record_hash)
                .unwrap_or(GENESIS_HASH),
            record_hash,
        });
        Ok(record_hash)
    }
}

/// Summary of a successful journal replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayReport {
    /// Batches replayed.
    pub batches: usize,
    /// State root after the last batch (the snapshot root when the
    /// journal is empty).
    pub final_root: [u8; 32],
    /// Total wire transactions processed across all batches (one
    /// outcome per submitted transaction, accepted or rejected).
    pub outcomes: usize,
}

/// Replay journal `records` on top of `snapshot`, verifying the state
/// root after every batch against the record's `expected_root`.
///
/// Each record must continue the snapshot exactly: its `seq_start`
/// must equal the pipeline's next sequence number (the snapshot's
/// `next_seq` for the first record, then wherever the previous batch
/// left it — only accepted transactions consume sequence numbers), its
/// `prev_hash` must link to the previous record, and its
/// `record_hash` must recompute from its fields. The first record's
/// `prev_hash` is not checked here (genesis for a plain journal, the
/// anchor hash for a retained suffix — that binding is the caller's,
/// via [`read_journal`] or `persist_compact`). A root mismatch is an
/// error naming the batch; the partially replayed pipeline is dropped
/// rather than returned, so callers cannot accidentally continue from
/// unverified state.
pub fn replay(
    snapshot: Snapshot,
    records: &[JournalRecord],
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    workers: usize,
) -> Result<(Pipeline, ReplayReport), String> {
    replay_with_config(
        snapshot,
        records,
        lookup_tables,
        None,
        RentParams::CLASSIC,
        workers,
    )
}

/// [`replay`] under a recorded restart configuration: the blockhash
/// queue (lifetime enforcement) and rent parameters captured in a
/// [`RestartState`] are installed *before* any batch executes, so
/// replay proves the records reproduce their roots under the
/// recorded configuration, not under whatever defaults the caller
/// happened to have. Exact limit: the journal does not
/// record per-batch queue advancement, so the snapshot-time queue
/// applies to every batch; a transaction whose blockhash was valid
/// when first executed but has since been evicted from the
/// snapshot-time queue will lifetime-reject on replay and surface
/// as a root mismatch, never as silent acceptance.
pub fn replay_with_config(
    snapshot: Snapshot,
    records: &[JournalRecord],
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    blockhash_queue: Option<BlockhashQueue>,
    rent_params: RentParams,
    workers: usize,
) -> Result<(Pipeline, ReplayReport), String> {
    let mut pipeline = pipeline_from_snapshot(snapshot, lookup_tables);
    pipeline.set_blockhash_queue(blockhash_queue);
    pipeline.set_rent_params(rent_params);
    if records.len() > MAX_JOURNAL_RECORDS {
        return Err(format!(
            "replay record count {} exceeds max {MAX_JOURNAL_RECORDS}",
            records.len()
        ));
    }
    let mut outcomes = 0usize;
    let mut prev_record_hash: Option<[u8; 32]> = None;
    for (index, record) in records.iter().enumerate() {
        if let Some(prev) = prev_record_hash
            && record.prev_hash != prev
        {
            return Err(format!(
                "replay chain break at batch {index}: prev_hash {}, expected {}",
                to_hex(&record.prev_hash),
                to_hex(&prev)
            ));
        }
        check_batch_bounds_inner(&record.wire_txs, true)
            .map_err(|e| format!("replay batch {index}: {e}"))?;
        let payload = encode_record_payload(
            record.seq_start,
            &record.prev_hash,
            &record.expected_root,
            &record.wire_txs,
        );
        let computed = hash_domain(JOURNAL_DOMAIN, &[&payload]);
        if computed != record.record_hash {
            return Err(format!(
                "replay record hash mismatch at batch {index}: stored {}, computed {}",
                to_hex(&record.record_hash),
                to_hex(&computed)
            ));
        }
        if record.seq_start != pipeline.next_seq() {
            return Err(format!(
                "replay sequence discontinuity at batch {index}: record seq_start {}, pipeline next_seq {} (snapshot/journal mismatch or missing batch)",
                record.seq_start,
                pipeline.next_seq()
            ));
        }
        prev_record_hash = Some(record.record_hash);
        let report = pipeline.process_batch(&record.wire_txs, workers);
        outcomes += report.outcomes.len();
        let root = report.state_root;
        if root != record.expected_root {
            return Err(format!(
                "replay root mismatch at batch {index} (seq_start {}): expected {}, got {}",
                record.seq_start,
                to_hex(&record.expected_root),
                to_hex(&root)
            ));
        }
    }
    let report = ReplayReport {
        batches: records.len(),
        final_root: pipeline.engine().state.state_root(),
        outcomes,
    };
    Ok((pipeline, report))
}

/// Bounds-checked little-endian cursor over a byte slice.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    what: &'static str,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], what: &'static str) -> Self {
        Self {
            bytes,
            pos: 0,
            what,
        }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, n: usize, field: &str) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| format!("truncated {}: {field} overflows input length", self.what))?;
        if end > self.bytes.len() {
            return Err(format!(
                "truncated {}: {field} needs {n} bytes, {} remain",
                self.what,
                self.remaining()
            ));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self, field: &str) -> Result<u8, String> {
        Ok(self.take(1, field)?[0])
    }

    fn u16(&mut self, field: &str) -> Result<u16, String> {
        let bytes = self.take(2, field)?;
        Ok(u16::from_le_bytes(bytes.try_into().expect("2-byte slice")))
    }

    fn u64(&mut self, field: &str) -> Result<u64, String> {
        let bytes = self.take(8, field)?;
        Ok(u64::from_le_bytes(bytes.try_into().expect("8-byte slice")))
    }

    fn array32(&mut self, field: &str) -> Result<[u8; 32], String> {
        let bytes = self.take(32, field)?;
        Ok(bytes.try_into().expect("32-byte slice"))
    }
}

// ---------------------------------------------------------------------------
// Complete restart state + authenticated checkpoints
// ---------------------------------------------------------------------------

/// Restart-envelope magic + version tag.
const RESTART_MAGIC: &[u8; 8] = b"SHCREST1";
/// Checkpoint canonical-encoding magic + version tag.
const CHECKPOINT_MAGIC: &[u8; 8] = b"SHCCHK1\0";
/// Signed-checkpoint envelope magic + version tag.
const SIGNED_CHECKPOINT_MAGIC: &[u8; 8] = b"SHCSIGC1";
/// Maximum lookup tables in a restart envelope.
pub const MAX_LOOKUP_TABLES: u64 = 100_000;
/// Maximum total lookup-table addresses in a restart envelope.
pub const MAX_LOOKUP_ADDRESSES: u64 = 1_000_000;

/// In-tree [`SnapshotHasher`]: SHA-256 domain hashing from
/// `crate::hash` (FIPS 180-4, length-prefixed domain and parts).
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha256DomainHasher;

impl SnapshotHasher for Sha256DomainHasher {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        hash_domain(domain, parts)
    }
}

/// The same in-tree hasher as a [`BankHasher`]: before this adapter
/// existed, `crate::bank_accounts` had no production hasher at all
/// (only test hashers), so a bank snapshot manifest could not be
/// produced or verified outside tests.
impl BankHasher for Sha256DomainHasher {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        hash_domain(domain, parts)
    }
}

/// The operator trust anchor: exactly one pinned Ed25519 signer
/// public key. Verification is strict (`auth::verify_signature`,
/// i.e. `verify_strict`): zero/weak/malleable signatures and keys
/// never verify, and a valid signature from any *other* key is
/// refused by signer comparison before signature checking. The
/// corresponding seed must be held outside the data directory;
/// this type holds only the public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedSigner {
    pubkey: [u8; 32],
}

impl PinnedSigner {
    /// Pin `pubkey` as the only accepted signer. The zero key is
    /// refused outright.
    pub fn new(pubkey: [u8; 32]) -> Result<Self, String> {
        if pubkey == [0; 32] {
            return Err("pinned signer public key is zero".to_string());
        }
        // Strict-verifiable point only (reject weak/small-order
        // and non-decompressible pins at configuration time).
        match ed25519_dalek::VerifyingKey::from_bytes(&pubkey) {
            Ok(key) if !key.is_weak() => {}
            _ => {
                return Err(
                    "pinned signer public key is weak or not a valid Ed25519 point".to_string(),
                );
            }
        }
        Ok(Self { pubkey })
    }

    pub fn pubkey(&self) -> [u8; 32] {
        self.pubkey
    }
}

impl ManifestTrustAnchor for PinnedSigner {
    fn pinned_signer(&self) -> [u8; 32] {
        self.pubkey
    }

    fn verify_signature(&self, signer: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> bool {
        signer == &self.pubkey && verify_signature(signer, signature, message)
    }
}

/// Complete restart state: everything a restarted pipeline needs
/// to behave as the snapshotted one did, plus the journal pairing
/// it belongs to. See module docs for the two exact capture limits
/// (caller-supplied lookup tables; empty-queue first height).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartState {
    pub snapshot: Snapshot,
    pub lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    pub blockhash_queue: Option<BlockhashQueue>,
    pub rent_params: RentParams,
    /// Slot this state is at (caller-asserted at capture;
    /// authenticated when bound into a signed checkpoint).
    pub slot: u64,
    /// Head hash of the journal this state pairs with
    /// ([`GENESIS_HASH`] for an empty journal).
    pub journal_head: [u8; 32],
    /// Record count of that journal.
    pub journal_records: u64,
}

impl RestartState {
    pub fn state_root(&self) -> [u8; 32] {
        self.snapshot.state_root()
    }

    /// Hash of the canonical snapshot encoding: binds accounts,
    /// seen-set, and `next_seq` together.
    pub fn snapshot_hash(&self) -> [u8; 32] {
        hash_domain(b"shc/snapshot-hash/v1", &[&encode_snapshot(&self.snapshot)])
    }

    /// Hash of the sorted seen-set alone, so a checkpoint can prove
    /// the duplicate-detection set was not pruned or emptied even
    /// when accounts and `next_seq` are unchanged.
    pub fn seen_hash(&self) -> [u8; 32] {
        let mut seen = self.snapshot.seen.clone();
        seen.sort_unstable();
        seen.dedup();
        let mut bytes = Vec::with_capacity(seen.len() * 32);
        for id in &seen {
            bytes.extend_from_slice(id);
        }
        hash_domain(
            b"shc/seen-set/v1",
            &[&(seen.len() as u64).to_le_bytes(), &bytes],
        )
    }

    /// Hash of the restart configuration (lookup tables, blockhash
    /// queue, rent parameters) in canonical encoding. Restoring
    /// under a different configuration produces a different hash
    /// and fails checkpoint verification.
    pub fn config_hash(&self) -> [u8; 32] {
        hash_domain(
            b"shc/restart-config/v1",
            &[&encode_restart_config(
                &self.lookup_tables,
                &self.blockhash_queue,
                &self.rent_params,
            )],
        )
    }
}

/// Canonical restart-config encoding, shared by the config hash
/// and the envelope so they can never diverge.
fn encode_restart_config(
    lookup_tables: &BTreeMap<AccountId, Vec<AccountId>>,
    blockhash_queue: &Option<BlockhashQueue>,
    rent_params: &RentParams,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(lookup_tables.len() as u64).to_le_bytes());
    for (table, addresses) in lookup_tables {
        out.extend_from_slice(table);
        out.extend_from_slice(&(addresses.len() as u64).to_le_bytes());
        for address in addresses {
            out.extend_from_slice(address);
        }
    }
    match blockhash_queue {
        None => out.push(0),
        Some(queue) => {
            out.push(1);
            out.extend_from_slice(&queue.current_slot().to_le_bytes());
            out.extend_from_slice(&(queue.len() as u64).to_le_bytes());
            for entry in queue.entries() {
                out.extend_from_slice(&entry.slot.to_le_bytes());
                out.extend_from_slice(&entry.block_height.to_le_bytes());
                out.extend_from_slice(&entry.blockhash);
            }
        }
    }
    out.extend_from_slice(&rent_params.lamports_per_byte_year.to_le_bytes());
    out.extend_from_slice(&rent_params.exemption_years.to_le_bytes());
    out.extend_from_slice(&rent_params.account_overhead_bytes.to_le_bytes());
    out
}

/// Bounds and internal consistency of a restart state. A state
/// failing this is never encoded, saved, or restored: in
/// particular a lookup table past the pipeline's 256-entry cap is
/// refused instead of being silently truncated on restore.
pub fn validate_restart_state(restart: &RestartState) -> Result<(), String> {
    // Rent params, queue slot, journal record cap.
    let rent = &restart.rent_params;
    if rent.lamports_per_byte_year == 0
        || rent.exemption_years == 0
        || rent.account_overhead_bytes == 0
        || rent.lamports_per_byte_year > 1_000_000_000
        || rent.exemption_years > 100
        || rent.account_overhead_bytes > 1_000_000
    {
        return Err("restart rent parameters out of sane bounds".to_string());
    }
    if restart.journal_records > MAX_JOURNAL_RECORDS as u64 {
        return Err(format!(
            "restart journal_records {} exceeds journal cap {MAX_JOURNAL_RECORDS}",
            restart.journal_records
        ));
    }
    if let Some(queue) = &restart.blockhash_queue
        && queue.current_slot() > restart.slot
    {
        return Err(format!(
            "restart blockhash queue slot {} ahead of restart slot {}",
            queue.current_slot(),
            restart.slot
        ));
    }
    if restart.lookup_tables.len() as u64 > MAX_LOOKUP_TABLES {
        return Err(format!(
            "restart lookup table count {} exceeds max {MAX_LOOKUP_TABLES}",
            restart.lookup_tables.len()
        ));
    }
    let mut total_addresses: u64 = 0;
    for (table, addresses) in &restart.lookup_tables {
        if *table == [0u8; 32] {
            return Err("restart lookup table id is zero".to_string());
        }
        let mut seen_addr = std::collections::BTreeSet::new();
        for address in addresses {
            // The all-zero address is the System Program
            // id, a legitimate lookup-table entry (v0 messages
            // routinely resolve it through a table). Refusing it
            // made any restart state capturing such a table
            // unencodable/unrestorable -- a crash-recovery
            // failure for valid state. The table *id* stays
            // non-zero above (no address lookup table account is
            // the System Program), and duplicate entries --
            // including a second zero -- are still refused.
            if !seen_addr.insert(address) {
                return Err("restart lookup table has duplicate addresses".to_string());
            }
        }
        if addresses.len() > crate::pipeline::MAX_LOOKUP_TABLE_ENTRIES {
            return Err(format!(
                "restart lookup table {} has {} entries, exceeds pipeline cap {} (refusing silent truncation)",
                to_hex(table),
                addresses.len(),
                crate::pipeline::MAX_LOOKUP_TABLE_ENTRIES
            ));
        }
        total_addresses = total_addresses
            .checked_add(addresses.len() as u64)
            .ok_or("restart lookup address count overflow")?;
    }
    if total_addresses > MAX_LOOKUP_ADDRESSES {
        return Err(format!(
            "restart lookup addresses {total_addresses} exceed max {MAX_LOOKUP_ADDRESSES}"
        ));
    }
    if let Some(queue) = &restart.blockhash_queue {
        if queue.len() > MAX_RECENT_BLOCKHASHES {
            return Err(format!(
                "restart blockhash queue has {} entries, exceeds max {MAX_RECENT_BLOCKHASHES}",
                queue.len()
            ));
        }
        // Reconstruction must reproduce the queue exactly; this
        // rejects non-monotonic slots and duplicate blockhashes.
        let entries: Vec<_> = queue.entries().copied().collect();
        let rebuilt = BlockhashQueue::from_entries(queue.current_slot(), entries)
            .map_err(|e| format!("restart blockhash queue invalid: {e}"))?;
        if let Some(oldest) = queue.entries().next()
            && restart.slot.saturating_sub(oldest.slot) > MAX_RECENT_BLOCKHASHES as u64 * 4
        {
            return Err("restart blockhash queue is far older than restart slot".to_string());
        }
        if rebuilt.current_slot() != queue.current_slot()
            || rebuilt.entries().collect::<Vec<_>>() != queue.entries().collect::<Vec<_>>()
        {
            return Err("restart blockhash queue does not reconstruct exactly".to_string());
        }
    }
    if (restart.journal_records == 0) != (restart.journal_head == GENESIS_HASH) {
        return Err(
            "restart journal pairing inconsistent: empty journal must have genesis head, non-empty must not"
                .to_string(),
        );
    }
    // The snapshot must round-trip through its own codec bounds.
    decode_snapshot(&encode_snapshot(&restart.snapshot))
        .map_err(|e| format!("restart snapshot would not load: {e}"))?;
    Ok(())
}

/// Capture complete restart state from a live pipeline. Lookup
/// tables are caller-supplied because `Pipeline` exposes no getter
/// (exact blocker, see module docs): pass the tables installed in
/// the pipeline; they are hash-bound from here on.
pub fn restart_state_of(
    pipeline: &Pipeline,
    lookup_tables: BTreeMap<AccountId, Vec<AccountId>>,
    slot: u64,
    journal_head: [u8; 32],
    journal_records: u64,
) -> RestartState {
    RestartState {
        snapshot: snapshot_of(pipeline),
        lookup_tables,
        blockhash_queue: pipeline.blockhash_queue().cloned(),
        rent_params: pipeline.rent_params(),
        slot,
        journal_head,
        journal_records,
    }
}

/// Rebuild a pipeline from complete restart state: accounts,
/// seen-set, `next_seq`, lookup tables, blockhash queue (lifetime
/// enforcement back on, exactly as recorded), and rent parameters.
/// Validates first; an invalid restart state is an
/// error, never a silently weakened pipeline.
pub fn pipeline_from_restart(restart: RestartState) -> Result<Pipeline, String> {
    validate_restart_state(&restart)?;
    let mut pipeline = pipeline_from_snapshot(restart.snapshot, restart.lookup_tables);
    pipeline.set_blockhash_queue(restart.blockhash_queue);
    pipeline.set_rent_params(restart.rent_params);
    Ok(pipeline)
}

/// Refuse unless `records` is exactly the journal this restart
/// state pairs with: count and head hash, every record hash
/// recomputing, the hash chain linking record to record, sequence
/// continuity between records, and the first record continuing
/// the snapshot's `next_seq` exactly (the same conditions
/// [`replay`] enforces, minus executing the batches). This binds
/// snapshot to journal: pairing a snapshot with a truncated,
/// extended, spliced, sequence-discontinuous, or corrupt journal
/// is an error, not older-but-valid state. The first record's
/// `prev_hash` is not checked here (genesis for a plain journal,
/// the anchor hash for a retained suffix), exactly as in
/// [`replay`]; that binding is the caller's.
///
/// This compared only count and head, so a journal
/// whose count/head were copied onto spliced, discontinuous, or
/// hash-corrupt records "paired" with the restart state until
/// replay happened to run -- and a caller that trusted the
/// binding alone (e.g. to accept the journal as the restart
/// state's history) accepted corrupt history.
pub fn verify_restart_journal_binding(
    restart: &RestartState,
    records: &[JournalRecord],
) -> Result<(), String> {
    if records.len() as u64 != restart.journal_records {
        return Err(format!(
            "journal pairing mismatch: restart state pairs with {} records, journal has {}",
            restart.journal_records,
            records.len()
        ));
    }
    let head = records
        .last()
        .map(|r| r.record_hash)
        .unwrap_or(GENESIS_HASH);
    if head != restart.journal_head {
        return Err(format!(
            "journal pairing mismatch: restart journal head {}, journal head {}",
            to_hex(&restart.journal_head),
            to_hex(&head)
        ));
    }
    let mut prev_record_hash: Option<[u8; 32]> = None;
    let mut next_seq_range: Option<(u64, u64)> = None;
    for (index, record) in records.iter().enumerate() {
        if let Some(prev) = prev_record_hash
            && record.prev_hash != prev
        {
            return Err(format!(
                "journal pairing mismatch: record {index} chain break: prev_hash {}, expected {}",
                to_hex(&record.prev_hash),
                to_hex(&prev)
            ));
        }
        check_batch_bounds_inner(&record.wire_txs, true)
            .map_err(|e| format!("journal pairing mismatch: record {index}: {e}"))?;
        let payload = encode_record_payload(
            record.seq_start,
            &record.prev_hash,
            &record.expected_root,
            &record.wire_txs,
        );
        let computed = hash_domain(JOURNAL_DOMAIN, &[&payload]);
        if computed != record.record_hash {
            return Err(format!(
                "journal pairing mismatch: record {index} hash mismatch: stored {}, computed {} (corruption or tampering)",
                to_hex(&record.record_hash),
                to_hex(&computed)
            ));
        }
        match next_seq_range {
            None => {
                if record.seq_start != restart.snapshot.next_seq {
                    return Err(format!(
                        "journal pairing mismatch: first record seq_start {}, snapshot next_seq {} (snapshot/journal mismatch or missing batch)",
                        record.seq_start, restart.snapshot.next_seq
                    ));
                }
            }
            Some((low, high)) if record.seq_start < low || record.seq_start > high => {
                return Err(format!(
                    "journal pairing mismatch: record {index} sequence discontinuity: seq_start {}, expected {low}..={high} from the previous record",
                    record.seq_start
                ));
            }
            Some(_) => {}
        }
        let Some(seq_end) = record.seq_start.checked_add(record.wire_txs.len() as u64) else {
            return Err(format!(
                "journal pairing mismatch: record {index} seq_start {} plus {} txs overflows the sequence space",
                record.seq_start,
                record.wire_txs.len()
            ));
        };
        next_seq_range = Some((record.seq_start, seq_end));
        prev_record_hash = Some(record.record_hash);
    }
    Ok(())
}

/// Crash-recovery entry point: verify the journal pairing, then
/// replay the journal on the restart snapshot under the recorded
/// configuration, checking every batch root. The returned pipeline
/// carries the recorded queue/rent/tables, so recovery does not
/// silently weaken lifetime checks.
pub fn restore_and_replay(
    restart: RestartState,
    records: &[JournalRecord],
    workers: usize,
) -> Result<(Pipeline, ReplayReport), String> {
    verify_restart_journal_binding(&restart, records)?;
    validate_restart_state(&restart)?;
    replay_with_config(
        restart.snapshot,
        records,
        restart.lookup_tables,
        restart.blockhash_queue,
        restart.rent_params,
        workers,
    )
}

/// Encode a restart envelope: header, snapshot bytes, config
/// bytes, trailer (`state_root || config_hash || integrity`).
/// Validates first; an invalid state has no encoding.
pub fn encode_restart_state(restart: &RestartState) -> Result<Vec<u8>, String> {
    validate_restart_state(restart)?;
    let snapshot_bytes = encode_snapshot(&restart.snapshot);
    let config_bytes = encode_restart_config(
        &restart.lookup_tables,
        &restart.blockhash_queue,
        &restart.rent_params,
    );
    let mut out = Vec::with_capacity(
        8 + 2 + 8 + 8 + 32 + 8 + snapshot_bytes.len() + 8 + config_bytes.len() + 96,
    );
    out.extend_from_slice(RESTART_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&restart.slot.to_le_bytes());
    out.extend_from_slice(&restart.journal_records.to_le_bytes());
    out.extend_from_slice(&restart.journal_head);
    out.extend_from_slice(&(snapshot_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&snapshot_bytes);
    out.extend_from_slice(&(config_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&config_bytes);
    let integrity = hash_domain(b"shc/restart-state/v1", &[&out]);
    out.extend_from_slice(&restart.state_root());
    out.extend_from_slice(&restart.config_hash());
    out.extend_from_slice(&integrity);
    Ok(out)
}

/// Decode and fully verify a restart envelope: size bound,
/// integrity trailer (checked before parsing), exact consumption,
/// snapshot codec verification (including its root), config
/// bounds, config-hash and state-root trailer match. Corrupt or
/// truncated bytes are refused whole; nothing partial is restored.
pub fn decode_restart_state(bytes: &[u8]) -> Result<RestartState, String> {
    if bytes.len() as u64 > MAX_SNAPSHOT_FILE_BYTES {
        return Err(format!(
            "restart state {} bytes exceeds max {MAX_SNAPSHOT_FILE_BYTES}",
            bytes.len()
        ));
    }
    if bytes.len() < 96 {
        return Err(format!(
            "truncated restart state: {} bytes, need at least the 96-byte trailer",
            bytes.len()
        ));
    }
    let (body, trailer) = bytes.split_at(bytes.len() - 96);
    let trailer_root: [u8; 32] = trailer[..32].try_into().expect("32-byte slice");
    let trailer_config: [u8; 32] = trailer[32..64].try_into().expect("32-byte slice");
    let trailer_integrity: [u8; 32] = trailer[64..].try_into().expect("32-byte slice");
    let integrity = hash_domain(b"shc/restart-state/v1", &[body]);
    if integrity != trailer_integrity {
        return Err(format!(
            "restart state integrity check failed: trailer {}, computed {}",
            to_hex(&trailer_integrity),
            to_hex(&integrity)
        ));
    }
    let mut reader = Reader::new(body, "restart state");
    if reader.take(8, "magic")? != RESTART_MAGIC {
        return Err("bad restart state magic: not a SHCREST1 envelope".to_string());
    }
    if reader.u16("version")? != 1 {
        return Err("unsupported restart state version".to_string());
    }
    let slot = reader.u64("slot")?;
    let journal_records = reader.u64("journal_records")?;
    let journal_head = reader.array32("journal_head")?;
    let snapshot_len = reader.u64("snapshot_len")?;
    if snapshot_len > reader.remaining() as u64 {
        return Err("truncated restart state: snapshot_len exceeds remaining bytes".to_string());
    }
    let snapshot = decode_snapshot(reader.take(snapshot_len as usize, "snapshot")?)?;
    let config_len = reader.u64("config_len")?;
    if config_len != reader.remaining() as u64 {
        return Err(format!(
            "restart state config_len {config_len} does not match remaining {} bytes (truncation or trailing bytes)",
            reader.remaining()
        ));
    }
    let config_bytes = reader.take(config_len as usize, "config")?;
    let (lookup_tables, blockhash_queue, rent_params) = decode_restart_config(config_bytes)?;
    let restart = RestartState {
        snapshot,
        lookup_tables,
        blockhash_queue,
        rent_params,
        slot,
        journal_head,
        journal_records,
    };
    validate_restart_state(&restart)?;
    if restart.state_root() != trailer_root {
        return Err(format!(
            "restart state root mismatch: trailer {}, recomputed {}",
            to_hex(&trailer_root),
            to_hex(&restart.state_root())
        ));
    }
    if restart.config_hash() != trailer_config {
        return Err(format!(
            "restart config hash mismatch: trailer {}, recomputed {}",
            to_hex(&trailer_config),
            to_hex(&restart.config_hash())
        ));
    }
    Ok(restart)
}

fn decode_restart_config(
    bytes: &[u8],
) -> Result<
    (
        BTreeMap<AccountId, Vec<AccountId>>,
        Option<BlockhashQueue>,
        RentParams,
    ),
    String,
> {
    let mut reader = Reader::new(bytes, "restart config");
    let table_count = reader.u64("lookup_table_count")?;
    if table_count > MAX_LOOKUP_TABLES {
        return Err(format!(
            "restart lookup table count {table_count} exceeds max {MAX_LOOKUP_TABLES}"
        ));
    }
    // Each table needs at least 40 bytes; bound before allocating.
    if table_count > (reader.remaining() / 40) as u64 {
        return Err("truncated restart config: lookup tables cannot fit".to_string());
    }
    let mut lookup_tables = BTreeMap::new();
    let mut prev_table: Option<AccountId> = None;
    let mut total_addresses: u64 = 0;
    for _ in 0..table_count {
        let table = reader.array32("lookup table id")?;
        if let Some(prev) = prev_table
            && table <= prev
        {
            return Err("non-canonical restart config: lookup tables not increasing".to_string());
        }
        prev_table = Some(table);
        let address_count = reader.u64("lookup address_count")?;
        if address_count > crate::pipeline::MAX_LOOKUP_TABLE_ENTRIES as u64 {
            return Err(format!(
                "restart lookup table has {address_count} entries, exceeds cap {}",
                crate::pipeline::MAX_LOOKUP_TABLE_ENTRIES
            ));
        }
        if address_count > (reader.remaining() / 32) as u64 {
            return Err("truncated restart config: lookup addresses cannot fit".to_string());
        }
        total_addresses = total_addresses
            .checked_add(address_count)
            .ok_or("restart lookup address count overflow")?;
        if total_addresses > MAX_LOOKUP_ADDRESSES {
            return Err(format!(
                "restart lookup addresses exceed max {MAX_LOOKUP_ADDRESSES}"
            ));
        }
        let mut addresses = Vec::with_capacity(address_count as usize);
        for _ in 0..address_count {
            addresses.push(reader.array32("lookup address")?);
        }
        lookup_tables.insert(table, addresses);
    }
    let queue_flag = reader.u8("blockhash_queue flag")?;
    let blockhash_queue = match queue_flag {
        0 => None,
        1 => {
            let current_slot = reader.u64("queue current_slot")?;
            let entry_count = reader.u64("queue entry_count")?;
            if entry_count > MAX_RECENT_BLOCKHASHES as u64 {
                return Err(format!(
                    "restart blockhash queue entry_count {entry_count} exceeds max {MAX_RECENT_BLOCKHASHES}"
                ));
            }
            if entry_count > (reader.remaining() / 48) as u64 {
                return Err("truncated restart config: queue entries cannot fit".to_string());
            }
            let mut entries = Vec::with_capacity(entry_count as usize);
            for _ in 0..entry_count {
                entries.push(crate::blockhash_nonce::BlockhashEntry {
                    slot: reader.u64("queue entry slot")?,
                    block_height: reader.u64("queue entry block_height")?,
                    blockhash: reader.array32("queue entry blockhash")?,
                });
            }
            let mut queue = BlockhashQueue::from_entries(current_slot, entries)
                .map_err(|e| format!("restart blockhash queue invalid: {e}"))?;
            queue
                .advance_clock_to(current_slot)
                .map_err(|e| format!("restart blockhash queue invalid: {e}"))?;
            Some(queue)
        }
        other => return Err(format!("invalid restart blockhash queue flag {other}")),
    };
    let rent_params = RentParams {
        lamports_per_byte_year: reader.u64("rent lamports_per_byte_year")?,
        exemption_years: reader.u64("rent exemption_years")?,
        account_overhead_bytes: reader.u64("rent account_overhead_bytes")?,
    };
    if reader.remaining() != 0 {
        return Err(format!(
            "trailing bytes in restart config: {} extra",
            reader.remaining()
        ));
    }
    Ok((lookup_tables, blockhash_queue, rent_params))
}

/// Save a restart envelope with the same crash discipline as
/// [`save_snapshot`]: encode + decode-check before touching the
/// destination, preserve the previous loadable generation at
/// `<path>.prev`, temp-file + sync + rename.
pub fn save_restart_state(path: &Path, restart: &RestartState) -> io::Result<()> {
    // Encode/validate before the lock, previous
    // generation as a monotonic floor, NotFound-only absence,
    // and unchanged re-checks before each rename -- the same
    // discipline as save_snapshot, across every progress
    // dimension the envelope carries.
    let bytes = encode_restart_state(restart).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save restart state {}: {e}; previous state left untouched",
                path.display()
            ),
        )
    })?;
    if bytes.len() as u64 > MAX_SNAPSHOT_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save restart state {}: encoded {} bytes exceeds max {MAX_SNAPSHOT_FILE_BYTES}; previous state left untouched",
                path.display(),
                bytes.len()
            ),
        ));
    }
    decode_restart_state(&bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save restart state {}: encoded state would not load ({e}); previous state left untouched",
                path.display()
            ),
        )
    })?;
    let _lock = acquire_save_lock(path)?;
    let progress = |r: &RestartState| (r.slot, r.snapshot.next_seq, r.journal_records);
    let behind = |a: &RestartState, b: &RestartState| {
        a.slot < b.slot
            || a.snapshot.next_seq < b.snapshot.next_seq
            || a.journal_records < b.journal_records
    };
    // Same `next_seq` must carry the identical
    // snapshot (accounts + seen-set), exactly as `save_snapshot`
    // and the checkpoint chain already require. The progress
    // tuple alone let a slot-only (or journal-count-only) bump
    // install a different snapshot at the same `next_seq` --
    // a fork laundered as progress, over the primary and, after
    // deleting the primary, beside the previous generation.
    // Slot/journal progress with the identical snapshot (empty
    // slots, rejected batches) and config/queue advancement
    // remain legitimate and install.
    let same_seq_snapshot_fork = |a: &RestartState, b: &RestartState| {
        a.snapshot.next_seq == b.snapshot.next_seq && a.snapshot_hash() != b.snapshot_hash()
    };
    let previous = previous_generation_path(path);
    enum PrevState {
        Absent,
        Fingerprint(([u8; 32], u64), Box<Option<RestartState>>),
        Unreadable,
    }
    let prev_state = match std::fs::symlink_metadata(&previous) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => PrevState::Absent,
        Err(_) => PrevState::Unreadable,
        Ok(_) => match read_file_bounded(&previous, MAX_SNAPSHOT_FILE_BYTES, "restart state") {
            Ok(prev_bytes) => PrevState::Fingerprint(
                file_fingerprint(&prev_bytes),
                Box::new(decode_restart_state(&prev_bytes).ok()),
            ),
            Err(_) => PrevState::Unreadable,
        },
    };
    if let PrevState::Fingerprint(prev_fingerprint, prev_restart_box) = &prev_state
        && let Some(prev_restart) = prev_restart_box.as_ref()
        && (behind(restart, prev_restart)
            || (progress(restart) == progress(prev_restart)
                && file_fingerprint(&bytes) != *prev_fingerprint)
            // Journal pairing fork vs the previous
            // generation (same count, foreign head -- or grown
            // count, same head), even at a higher slot.
            || journal_pairing_forks(
                restart.journal_records,
                &restart.journal_head,
                prev_restart.journal_records,
                &prev_restart.journal_head,
            )
            // Slot/journal bump cannot launder a
            // same-`next_seq` snapshot fork of `.prev` either.
            || same_seq_snapshot_fork(restart, prev_restart)
            || !seen_is_superset(&restart.snapshot.seen, &prev_restart.snapshot.seen))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save restart state {}: candidate rolls back or forks the previous generation; move the previous generation aside explicitly to force",
                path.display()
            ),
        ));
    }
    let ensure_prev_unchanged = |prev_state: &PrevState| -> io::Result<()> {
        match prev_state {
            PrevState::Absent => ensure_file_unchanged_fingerprint(
                &previous,
                None,
                MAX_SNAPSHOT_FILE_BYTES,
                "previous restart state",
            ),
            PrevState::Fingerprint(fingerprint, _) => ensure_file_unchanged_fingerprint(
                &previous,
                Some(*fingerprint),
                MAX_SNAPSHOT_FILE_BYTES,
                "previous restart state",
            ),
            PrevState::Unreadable => {
                let now_loadable =
                    read_file_bounded(&previous, MAX_SNAPSHOT_FILE_BYTES, "restart state")
                        .is_ok_and(|b| decode_restart_state(&b).is_ok());
                if now_loadable {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "previous restart state {} became loadable during save; refusing to overwrite it",
                            previous.display()
                        ),
                    ))
                } else {
                    Ok(())
                }
            }
        }
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            ensure_prev_unchanged(&prev_state)?;
            ensure_file_unchanged(path, None, MAX_SNAPSHOT_FILE_BYTES, "restart state")?;
            atomic_write_bytes(path, &bytes)
        }
        Err(e) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save restart state {}: cannot stat existing primary ({e})",
                path.display()
            ),
        )),
        Ok(_) => {
            let existing = read_file_bounded(path, MAX_SNAPSHOT_FILE_BYTES, "restart state").map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("refusing to save restart state {}: existing primary cannot be validated ({e})", path.display())))?;
            let existing_restart = decode_restart_state(&existing).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to save restart state {}: existing primary does not decode ({e})",
                        path.display()
                    ),
                )
            })?;
            if bytes == existing {
                let previous_loadable =
                    matches!(&prev_state, PrevState::Fingerprint(_, b) if b.is_some());
                if !previous_loadable {
                    ensure_prev_unchanged(&prev_state)?;
                    ensure_file_unchanged(
                        path,
                        Some(&existing),
                        MAX_SNAPSHOT_FILE_BYTES,
                        "restart state",
                    )?;
                    atomic_write_bytes(&previous, &existing)?;
                }
                return Ok(());
            }
            if behind(restart, &existing_restart) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to save restart state {}: progress (slot {}, next_seq {}, journal_records {}) is behind existing (slot {}, next_seq {}, journal_records {}) (rollback)",
                        path.display(),
                        restart.slot,
                        restart.snapshot.next_seq,
                        restart.journal_records,
                        existing_restart.slot,
                        existing_restart.snapshot.next_seq,
                        existing_restart.journal_records
                    ),
                ));
            }
            if progress(restart) == progress(&existing_restart) && bytes != existing {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to save restart state {}: same slot/next_seq/journal_records as existing state but different contents (fork)",
                        path.display()
                    ),
                ));
            }
            // A slot-only or journal-count-only bump
            // is not sequence progress, so it cannot carry a
            // different snapshot at the same `next_seq`.
            if same_seq_snapshot_fork(restart, &existing_restart) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to save restart state {}: same next_seq {} as existing state but different snapshot/seen (fork; slot/journal progress does not launder it)",
                        path.display(),
                        restart.snapshot.next_seq
                    ),
                ));
            }
            // Journal pairing fork vs the existing
            // primary, even when another progress dimension
            // (slot/next_seq) advanced -- re-pairing this
            // snapshot with a forked journal is not progress.
            if journal_pairing_forks(
                restart.journal_records,
                &restart.journal_head,
                existing_restart.journal_records,
                &existing_restart.journal_head,
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to save restart state {}: journal pairing forks the existing state (candidate {} records/head {}, existing {} records/head {}); move the existing state aside explicitly to force",
                        path.display(),
                        restart.journal_records,
                        to_hex(&restart.journal_head),
                        existing_restart.journal_records,
                        to_hex(&existing_restart.journal_head)
                    ),
                ));
            }
            if !seen_is_superset(&restart.snapshot.seen, &existing_restart.snapshot.seen) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to save restart state {}: seen-set prunes ids present in the existing state",
                        path.display()
                    ),
                ));
            }
            // As in save_snapshot, never copy an older or
            // forked primary over a newer loadable `.prev` (the
            // swapped-pair crash window rolled state back).
            let primary_dominates_prev = match &prev_state {
                PrevState::Fingerprint(prev_fingerprint, prev_box) => match prev_box.as_ref() {
                    Some(prev_restart) => {
                        (!behind(&existing_restart, prev_restart)
                            && progress(&existing_restart) != progress(prev_restart)
                            // A primary whose journal
                            // pairing forks `.prev` does not
                            // dominate it; copying it over would
                            // destroy the only generation paired
                            // with the unforked journal.
                            && !journal_pairing_forks(
                                existing_restart.journal_records,
                                &existing_restart.journal_head,
                                prev_restart.journal_records,
                                &prev_restart.journal_head,
                            )
                            // A primary forked from
                            // `.prev` at the same `next_seq`
                            // (slot/journal bumped) does not
                            // dominate it; copying it over would
                            // destroy the unforked generation.
                            && !same_seq_snapshot_fork(&existing_restart, prev_restart)
                            && seen_is_superset(
                                &existing_restart.snapshot.seen,
                                &prev_restart.snapshot.seen,
                            ))
                            || file_fingerprint(&existing) == *prev_fingerprint
                    }
                    None => true,
                },
                PrevState::Absent | PrevState::Unreadable => true,
            };
            ensure_prev_unchanged(&prev_state)?;
            ensure_file_unchanged(
                path,
                Some(&existing),
                MAX_SNAPSHOT_FILE_BYTES,
                "restart state",
            )?;
            if primary_dominates_prev {
                atomic_write_bytes(&previous, &existing)?;
                ensure_file_unchanged(
                    path,
                    Some(&existing),
                    MAX_SNAPSHOT_FILE_BYTES,
                    "restart state",
                )?;
            }
            atomic_write_bytes(path, &bytes)
        }
    }
}

/// Load and verify a restart envelope, size-capped before reading.
pub fn load_restart_state(path: &Path) -> Result<RestartState, String> {
    let bytes = read_file_bounded(path, MAX_SNAPSHOT_FILE_BYTES, "restart state")?;
    decode_restart_state(&bytes)
}

/// Result of [`load_restart_state_or_previous`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedRestartState {
    pub restart: RestartState,
    /// True when the previous generation was used because the
    /// primary failed: older state, a rollback the operator must
    /// explicitly accept (check it against the signed checkpoint
    /// high-water mark before trusting it).
    pub used_previous: bool,
    pub primary_error: Option<String>,
}

/// Explicit crash/corruption fallback to the previous restart
/// generation, reported, never silent.
pub fn load_restart_state_or_previous(path: &Path) -> Result<LoadedRestartState, String> {
    match load_restart_state(path) {
        Ok(restart) => Ok(LoadedRestartState {
            restart,
            used_previous: false,
            primary_error: None,
        }),
        Err(primary_error) if is_non_corruption_load_error(&primary_error) => {
            // IO/oversize failures are not corruption; falling back
            // would silently roll back (same rule as snapshots).
            Err(format!(
                "restart state {} failed to load ({primary_error}); not falling back to previous generation for non-corruption errors",
                path.display()
            ))
        }
        Err(primary_error) => {
            let previous = previous_generation_path(path);
            let restart = load_restart_state(&previous).map_err(|e| {
                format!(
                    "restart state {} failed to load ({primary_error}) and previous generation {} also failed ({e})",
                    path.display(),
                    previous.display()
                )
            })?;
            Ok(LoadedRestartState {
                restart,
                used_previous: true,
                primary_error: Some(primary_error),
            })
        }
    }
}

/// One authenticated checkpoint: the operator signer's attestation
/// binding a restart state to a genesis and to the previous
/// checkpoint (hash chain). All hashes are domain-separated
/// SHA-256; authentication comes from the signature over
/// [`Checkpoint::canonical_bytes`], never from the hashes alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub genesis_hash: [u8; 32],
    pub slot: u64,
    pub state_root: [u8; 32],
    pub snapshot_hash: [u8; 32],
    pub config_hash: [u8; 32],
    pub seen_hash: [u8; 32],
    pub next_seq: u64,
    pub journal_head: [u8; 32],
    pub journal_records: u64,
    /// Hash of the previous checkpoint in the chain
    /// ([`GENESIS_HASH`] for the first).
    pub prev_checkpoint_hash: [u8; 32],
}

impl Checkpoint {
    pub fn validate(&self) -> Result<(), String> {
        if self.genesis_hash == [0; 32]
            || self.state_root == [0; 32]
            || self.snapshot_hash == [0; 32]
            || self.config_hash == [0; 32]
            || self.seen_hash == [0; 32]
        {
            return Err("checkpoint has a zero genesis/root/snapshot/config/seen hash".to_string());
        }
        if (self.journal_records == 0) != (self.journal_head == GENESIS_HASH) {
            return Err(
                "checkpoint journal pairing inconsistent: empty journal must have genesis head"
                    .to_string(),
            );
        }
        if self.journal_records > MAX_JOURNAL_RECORDS as u64 {
            return Err(format!(
                "checkpoint journal_records {} exceeds journal cap {MAX_JOURNAL_RECORDS}",
                self.journal_records
            ));
        }
        Ok(())
    }

    /// Canonical fixed-layout bytes the signer signs. Every field
    /// is bound; changing any field changes these bytes and breaks
    /// the signature.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 32 * 7 + 8 * 3);
        out.extend_from_slice(CHECKPOINT_MAGIC);
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.snapshot_hash);
        out.extend_from_slice(&self.config_hash);
        out.extend_from_slice(&self.seen_hash);
        out.extend_from_slice(&self.next_seq.to_le_bytes());
        out.extend_from_slice(&self.journal_head);
        out.extend_from_slice(&self.journal_records.to_le_bytes());
        out.extend_from_slice(&self.prev_checkpoint_hash);
        out
    }

    /// Chain identity of this checkpoint: the next checkpoint's
    /// `prev_checkpoint_hash` must equal this.
    pub fn checkpoint_hash(&self) -> [u8; 32] {
        hash_domain(b"shc/checkpoint-hash/v1", &[&self.canonical_bytes()])
    }
}

/// Build the checkpoint binding `restart` to `genesis_hash` and to
/// the previous checkpoint hash.
pub fn checkpoint_of_restart(
    restart: &RestartState,
    genesis_hash: [u8; 32],
    prev_checkpoint_hash: [u8; 32],
) -> Checkpoint {
    Checkpoint {
        genesis_hash,
        slot: restart.slot,
        state_root: restart.state_root(),
        snapshot_hash: restart.snapshot_hash(),
        config_hash: restart.config_hash(),
        seen_hash: restart.seen_hash(),
        next_seq: restart.snapshot.next_seq,
        journal_head: restart.journal_head,
        journal_records: restart.journal_records,
        prev_checkpoint_hash,
    }
}

/// A checkpoint plus its signer and Ed25519 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedCheckpoint {
    pub checkpoint: Checkpoint,
    pub signer: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedCheckpoint {
    /// Fixed-size canonical envelope encoding.
    pub fn encode(&self) -> Vec<u8> {
        let canonical = self.checkpoint.canonical_bytes();
        let mut out = Vec::with_capacity(8 + canonical.len() + 32 + 64);
        out.extend_from_slice(SIGNED_CHECKPOINT_MAGIC);
        out.extend_from_slice(&canonical);
        out.extend_from_slice(&self.signer);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parse exactly one envelope; truncation/trailing bytes and
    /// invalid checkpoint fields are refused. Parsing never
    /// implies trust: verify against a [`PinnedSigner`] next.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let canonical_len = 8 + 32 * 7 + 8 * 3;
        let expected = 8 + canonical_len + 32 + 64;
        if bytes.len() != expected {
            return Err(format!(
                "signed checkpoint must be exactly {expected} bytes, got {} (truncated or trailing bytes)",
                bytes.len()
            ));
        }
        let mut reader = Reader::new(bytes, "signed checkpoint");
        if reader.take(8, "magic")? != SIGNED_CHECKPOINT_MAGIC {
            return Err("bad signed checkpoint magic".to_string());
        }
        if reader.take(8, "checkpoint magic")? != CHECKPOINT_MAGIC {
            return Err("bad checkpoint magic".to_string());
        }
        let checkpoint = Checkpoint {
            genesis_hash: reader.array32("genesis_hash")?,
            slot: reader.u64("slot")?,
            state_root: reader.array32("state_root")?,
            snapshot_hash: reader.array32("snapshot_hash")?,
            config_hash: reader.array32("config_hash")?,
            seen_hash: reader.array32("seen_hash")?,
            next_seq: reader.u64("next_seq")?,
            journal_head: reader.array32("journal_head")?,
            journal_records: reader.u64("journal_records")?,
            prev_checkpoint_hash: reader.array32("prev_checkpoint_hash")?,
        };
        checkpoint.validate()?;
        let signer = reader.array32("signer")?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(reader.take(64, "signature")?);
        Ok(Self {
            checkpoint,
            signer,
            signature,
        })
    }
}

/// Sign a checkpoint with the operator seed. The seed is secret
/// material held outside the data directory; handling, storing,
/// and zeroizing it is entirely the caller's responsibility.
pub(crate) fn is_weak_seed(seed: &[u8; 32]) -> bool {
    // Publicly-known-pattern seeds only: constant, any constant
    // arithmetic progression (step 0 is the constant case), or a
    // short period repeated. This cannot measure real entropy --
    // a dictionary passphrase still passes -- it only refuses
    // seeds an attacker tries first. Key custody/entropy remains
    // the caller's responsibility.
    let step = seed[1].wrapping_sub(seed[0]);
    if seed.windows(2).all(|w| w[1].wrapping_sub(w[0]) == step) {
        return true;
    }
    (1..=8).any(|period| seed.iter().enumerate().all(|(i, b)| *b == seed[i % period]))
}
pub fn sign_checkpoint(
    seed: &[u8; 32],
    checkpoint: Checkpoint,
) -> Result<SignedCheckpoint, String> {
    checkpoint.validate()?;
    if is_weak_seed(seed) {
        return Err(
            "refusing to sign checkpoint with a weak/publicly-known-pattern seed".to_string(),
        );
    }
    let (signature, signer) = sign_message(seed, &checkpoint.canonical_bytes());
    Ok(SignedCheckpoint {
        checkpoint,
        signer,
        signature,
    })
}

/// Authenticate one signed checkpoint against the pinned signer:
/// signer must be the pinned key exactly, then the signature must
/// strictly verify over the canonical bytes.
pub fn verify_signed_checkpoint(
    anchor: &PinnedSigner,
    signed: &SignedCheckpoint,
) -> Result<Checkpoint, String> {
    signed.checkpoint.validate()?;
    if signed.signer != anchor.pubkey() {
        return Err(format!(
            "checkpoint signer {} is not the pinned signer {}",
            to_hex(&signed.signer),
            to_hex(&anchor.pubkey())
        ));
    }
    if !verify_signature(
        &signed.signer,
        &signed.signature,
        &signed.checkpoint.canonical_bytes(),
    ) {
        return Err("checkpoint signature does not verify under pinned signer".to_string());
    }
    Ok(signed.checkpoint)
}

/// Verify a checkpoint hash chain and return its tip: every
/// checkpoint authenticated by the pinned signer, one genesis,
/// first prev is genesis, each later prev links to the previous
/// checkpoint hash, and slot/`next_seq`/journal progress never go
/// backwards (equal progress with a different root or journal
/// head is a fork and is refused). Dropping, reordering, or
/// splicing checkpoints breaks a link.
pub fn verify_checkpoint_chain(
    anchor: &PinnedSigner,
    chain: &[SignedCheckpoint],
) -> Result<Checkpoint, String> {
    if chain.is_empty() {
        return Err("checkpoint chain is empty".to_string());
    }
    if chain.len() > MAX_CHECKPOINT_CHAIN {
        return Err(format!(
            "checkpoint chain length {} exceeds max {MAX_CHECKPOINT_CHAIN}",
            chain.len()
        ));
    }
    let mut previous: Option<Checkpoint> = None;
    for (index, signed) in chain.iter().enumerate() {
        let checkpoint = verify_signed_checkpoint(anchor, signed)
            .map_err(|e| format!("checkpoint {index}: {e}"))?;
        match previous {
            None => {
                if checkpoint.prev_checkpoint_hash != GENESIS_HASH {
                    return Err(
                        "first checkpoint prev hash is not genesis (truncated chain?)".to_string(),
                    );
                }
            }
            Some(prev) => {
                if checkpoint.genesis_hash != prev.genesis_hash {
                    return Err(format!("checkpoint {index}: genesis changed mid-chain"));
                }
                if checkpoint.prev_checkpoint_hash != prev.checkpoint_hash() {
                    return Err(format!(
                        "checkpoint {index}: hash-chain link broken (dropped, reordered, or spliced checkpoint)"
                    ));
                }
                if checkpoint.slot < prev.slot
                    || checkpoint.next_seq < prev.next_seq
                    || checkpoint.journal_records < prev.journal_records
                {
                    return Err(format!(
                        "checkpoint {index}: progress went backwards (slot {}->{}, next_seq {}->{}, journal_records {}->{})",
                        prev.slot,
                        checkpoint.slot,
                        prev.next_seq,
                        checkpoint.next_seq,
                        prev.journal_records,
                        checkpoint.journal_records
                    ));
                }
                if checkpoint.slot == prev.slot && checkpoint.state_root != prev.state_root {
                    return Err(format!(
                        "checkpoint {index}: fork at slot {} (same slot, different root)",
                        checkpoint.slot
                    ));
                }
                if checkpoint.journal_records == prev.journal_records
                    && checkpoint.journal_head != prev.journal_head
                {
                    return Err(format!(
                        "checkpoint {index}: forked journal head at {} records",
                        checkpoint.journal_records
                    ));
                }
                if checkpoint.next_seq == prev.next_seq && checkpoint.state_root != prev.state_root
                {
                    return Err(format!(
                        "checkpoint {index}: same next_seq {} with different root (fork)",
                        checkpoint.next_seq
                    ));
                }
                // Same next_seq => identical snapshot/seen
                // (no seen-set pruning/config swap at slot+1); same
                // slot => identical config. Standalone chain rule,
                // not dependent on a high-water mark.
                if checkpoint.next_seq == prev.next_seq
                    && (checkpoint.snapshot_hash != prev.snapshot_hash
                        || checkpoint.seen_hash != prev.seen_hash
                        || checkpoint.config_hash != prev.config_hash)
                {
                    return Err(format!(
                        "checkpoint {index}: same next_seq {} with different snapshot/config/seen hash (fork/prune)",
                        checkpoint.next_seq
                    ));
                }
                if checkpoint.slot == prev.slot && checkpoint.config_hash != prev.config_hash {
                    return Err(format!(
                        "checkpoint {index}: same slot {} with different config hash (fork)",
                        checkpoint.slot
                    ));
                }
            }
        }
        previous = Some(checkpoint);
    }
    Ok(previous.expect("non-empty chain"))
}

/// [`verify_checkpoint_chain`] with the genesis pinned by the
/// operator. The unpinned form proves the chain is
/// internally consistent under the pinned signer, but a chain
/// for a *different* genesis (another cluster/restart lineage
/// the same operator key also signs for) verifies just as well;
/// a caller that forgets to compare the tip's genesis would
/// authenticate foreign state. Startup code must use this form
/// (or bind the tip to a high-water checkpoint, which carries
/// the genesis comparison with it).
pub fn verify_checkpoint_chain_pinned(
    anchor: &PinnedSigner,
    chain: &[SignedCheckpoint],
    expected_genesis_hash: [u8; 32],
) -> Result<Checkpoint, String> {
    if expected_genesis_hash == [0; 32] {
        return Err("expected genesis hash must be non-zero (operator pin)".to_string());
    }
    let tip = verify_checkpoint_chain(anchor, chain)?;
    if tip.genesis_hash != expected_genesis_hash {
        return Err(format!(
            "checkpoint chain genesis {} does not match operator-pinned genesis {}",
            to_hex(&tip.genesis_hash),
            to_hex(&expected_genesis_hash)
        ));
    }
    Ok(tip)
}

/// Restore-to-root authentication: the signed checkpoint must
/// verify under the pinned signer *and* every bound field must
/// match this exact restart state (root, snapshot, config,
/// seen-set, `next_seq`, slot, journal pairing). A forged or
/// substituted snapshot/config/seen-set fails here even though
/// its unkeyed hashes are self-consistent.
pub fn verify_restart_against_checkpoint(
    anchor: &PinnedSigner,
    signed: &SignedCheckpoint,
    restart: &RestartState,
) -> Result<Checkpoint, String> {
    let checkpoint = verify_signed_checkpoint(anchor, signed)?;
    // A checkpoint matching an internally invalid restart state
    // (bad rent/queue/lookup bounds) must not authenticate it:
    // restore would refuse it later, after trust was granted.
    validate_restart_state(restart)?;
    let expected = checkpoint_of_restart(
        restart,
        checkpoint.genesis_hash,
        checkpoint.prev_checkpoint_hash,
    );
    if expected != checkpoint {
        let mut differing = Vec::new();
        if expected.slot != checkpoint.slot {
            differing.push("slot");
        }
        if expected.state_root != checkpoint.state_root {
            differing.push("state_root");
        }
        if expected.snapshot_hash != checkpoint.snapshot_hash {
            differing.push("snapshot_hash");
        }
        if expected.config_hash != checkpoint.config_hash {
            differing.push("config_hash");
        }
        if expected.seen_hash != checkpoint.seen_hash {
            differing.push("seen_hash");
        }
        if expected.next_seq != checkpoint.next_seq {
            differing.push("next_seq");
        }
        if expected.journal_head != checkpoint.journal_head {
            differing.push("journal_head");
        }
        if expected.journal_records != checkpoint.journal_records {
            differing.push("journal_records");
        }
        return Err(format!(
            "restart state does not match signed checkpoint (differing: {})",
            differing.join(", ")
        ));
    }
    Ok(checkpoint)
}

/// Rollback gate: `candidate` must not be older than the
/// operator's high-water checkpoint (kept outside the data
/// directory), and equal progress must be identical state, not a
/// fork. Signing proves who produced a checkpoint; only this
/// comparison proves it is not an older signed checkpoint being
/// replayed.
pub fn check_checkpoint_not_rolled_back(
    high_water: &Checkpoint,
    candidate: &Checkpoint,
) -> Result<(), String> {
    high_water.validate()?;
    candidate.validate()?;
    if candidate.genesis_hash != high_water.genesis_hash {
        return Err("candidate checkpoint genesis does not match high-water genesis".to_string());
    }
    if candidate.slot < high_water.slot
        || candidate.next_seq < high_water.next_seq
        || candidate.journal_records < high_water.journal_records
    {
        return Err(format!(
            "checkpoint rollback refused: candidate (slot {}, next_seq {}, journal_records {}) is behind high-water (slot {}, next_seq {}, journal_records {})",
            candidate.slot,
            candidate.next_seq,
            candidate.journal_records,
            high_water.slot,
            high_water.next_seq,
            high_water.journal_records
        ));
    }
    if candidate.slot == high_water.slot && candidate.state_root != high_water.state_root {
        return Err(format!(
            "checkpoint fork refused: same slot {} as high-water, different root",
            candidate.slot
        ));
    }
    if candidate.journal_records == high_water.journal_records
        && candidate.journal_head != high_water.journal_head
    {
        return Err(
            "checkpoint fork refused: same journal record count as high-water, different head"
                .to_string(),
        );
    }
    // Equal next_seq/slot with different bound state is a fork
    // even when another dimension (slot) is higher. Config
    // is part of that bound state (the chain rule already requires
    // identical config at equal next_seq); omitting it let a
    // higher-slot checkpoint swap lookup tables/blockhash queue/
    // rent with no sequence progress and pass the rollback gate.
    if candidate.next_seq == high_water.next_seq
        && (candidate.state_root != high_water.state_root
            || candidate.snapshot_hash != high_water.snapshot_hash
            || candidate.seen_hash != high_water.seen_hash
            || candidate.config_hash != high_water.config_hash)
    {
        return Err(
            "checkpoint fork refused: same next_seq as high-water, different root/snapshot/seen/config"
                .to_string(),
        );
    }
    if candidate.slot == high_water.slot
        && (candidate.snapshot_hash != high_water.snapshot_hash
            || candidate.config_hash != high_water.config_hash
            || candidate.seen_hash != high_water.seen_hash)
    {
        return Err(
            "checkpoint fork refused: same slot as high-water, different snapshot/config/seen"
                .to_string(),
        );
    }
    Ok(())
}

/// Pinned checkpoint verification: like
/// [`verify_restart_against_checkpoint`], but genesis and previous
/// checkpoint hash come from the operator's pin, never from the
/// checkpoint itself, and an optional high-water checkpoint must
/// not be rolled back. This is the form startup code must use; the
/// legacy form cannot distinguish a checkpoint from another
/// genesis/chain.
pub fn verify_restart_against_checkpoint_pinned(
    anchor: &PinnedSigner,
    signed: &SignedCheckpoint,
    restart: &RestartState,
    expected_genesis_hash: [u8; 32],
    expected_prev_checkpoint_hash: Option<[u8; 32]>,
    high_water: Option<&Checkpoint>,
) -> Result<Checkpoint, String> {
    if expected_genesis_hash == [0; 32] {
        return Err("expected genesis hash must be non-zero (operator pin)".to_string());
    }
    let checkpoint = verify_signed_checkpoint(anchor, signed)?;
    if checkpoint.genesis_hash != expected_genesis_hash {
        return Err(format!(
            "checkpoint genesis {} does not match operator-pinned genesis {}",
            to_hex(&checkpoint.genesis_hash),
            to_hex(&expected_genesis_hash)
        ));
    }
    if let Some(expected_prev) = expected_prev_checkpoint_hash
        && checkpoint.prev_checkpoint_hash != expected_prev
    {
        return Err("checkpoint prev hash does not match operator-pinned ancestry".to_string());
    }
    if let Some(high_water) = high_water {
        check_checkpoint_not_rolled_back(high_water, &checkpoint)?;
        // Progress comparison alone accepts a higher-slot
        // fork branch that never descends from the high-water
        // checkpoint. Without an operator-pinned prev hash (the
        // multi-step ancestry proof), require the candidate to
        // be the high-water itself or its direct successor, as
        // check_signed_checkpoint_not_rolled_back already does;
        // multi-step descent must supply the pin or the chain.
        if expected_prev_checkpoint_hash.is_none()
            && checkpoint != *high_water
            && checkpoint.prev_checkpoint_hash != high_water.checkpoint_hash()
        {
            return Err(
                "checkpoint does not descend from high-water (prev hash link missing); pin the expected prev hash or supply the full chain"
                    .to_string(),
            );
        }
    }
    verify_restart_against_checkpoint(anchor, signed, restart)
}

/// Signed rollback gate with ancestry: both checkpoints must
/// verify under the pinned signer, and the candidate must be the
/// high-water itself, its direct successor, or proven descendant
/// via [`check_checkpoint_chain_not_rolled_back`]. A higher-slot
/// fork branch that does not descend from high-water is refused
/// here (use the chain form for multi-step descent).
pub fn check_signed_checkpoint_not_rolled_back(
    anchor: &PinnedSigner,
    high_water: &SignedCheckpoint,
    candidate: &SignedCheckpoint,
) -> Result<Checkpoint, String> {
    let high = verify_signed_checkpoint(anchor, high_water)?;
    let cand = verify_signed_checkpoint(anchor, candidate)?;
    check_checkpoint_not_rolled_back(&high, &cand)?;
    if cand != high && cand.prev_checkpoint_hash != high.checkpoint_hash() {
        return Err(
            "candidate checkpoint does not descend from high-water (prev hash link missing); supply the full chain"
                .to_string(),
        );
    }
    Ok(cand)
}

/// Chain rollback gate: the full signed chain must verify,
/// contain the high-water checkpoint, and its tip must not roll
/// back from it.
pub fn check_checkpoint_chain_not_rolled_back(
    anchor: &PinnedSigner,
    high_water: &Checkpoint,
    chain: &[SignedCheckpoint],
) -> Result<Checkpoint, String> {
    let tip = verify_checkpoint_chain(anchor, chain)?;
    if !chain
        .iter()
        .any(|signed| signed.checkpoint.checkpoint_hash() == high_water.checkpoint_hash())
    {
        return Err("checkpoint chain does not contain the high-water checkpoint".to_string());
    }
    check_checkpoint_not_rolled_back(high_water, &tip)?;
    Ok(tip)
}

// ---------------------------------------------------------------------------
// Bank snapshot bundles: manifest + committed account data, one file
// ---------------------------------------------------------------------------

/// Bank-snapshot bundle magic + version tag.
const BANK_SNAPSHOT_MAGIC: &[u8; 8] = b"SHCBKSN1";
/// Domain separator for the bundle integrity hash.
const BANK_SNAPSHOT_DOMAIN: &[u8] = b"shc/bank-snapshot/v1";
/// Maximum bank-snapshot bundle file size accepted by
/// [`load_bank_snapshot`] (1 GiB, same bound as snapshots),
/// enforced from metadata before reading and again while reading.
/// A bundle encoding larger than this is refused by
/// [`save_bank_snapshot`] before it can replace the previous one.
pub const MAX_BANK_SNAPSHOT_FILE_BYTES: u64 = MAX_SNAPSHOT_FILE_BYTES;

/// A frozen/rooted bank snapshot ready to persist: the manifest
/// plus exactly the account data it commits to. Construct via
/// [`bank_snapshot_of`], or hand-build and let
/// [`encode_bank_snapshot`] refuse any manifest/data mismatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BankSnapshot {
    pub manifest: BankManifest,
    /// One `(id, data)` entry per manifest row. Encoding writes
    /// them in manifest-row order regardless of this order.
    pub account_data: Vec<(AccountId, Vec<u8>)>,
}

impl BankSnapshot {
    /// Slot of the snapshotted bank.
    pub fn slot(&self) -> u64 {
        self.manifest.slot
    }
}

/// Capture a frozen/rooted bank as a persistable bundle. An open
/// bank is refused by the manifest export itself; the live
/// account set is then required to match the manifest rows
/// exactly, so the bundle can never pair a manifest with data
/// from a different state.
pub fn bank_snapshot_of(
    forks: &BankForks,
    bank_slot: u64,
    hasher: &dyn BankHasher,
) -> Result<BankSnapshot, String> {
    let manifest = forks
        .snapshot_manifest(bank_slot, hasher)
        .map_err(|e| format!("bank snapshot export failed: {e}"))?;
    let live = forks
        .live_accounts(bank_slot)
        .map_err(|e| format!("bank snapshot export failed: {e}"))?;
    if live.len() != manifest.accounts.len()
        || live
            .iter()
            .zip(&manifest.accounts)
            .any(|((id, version, account), row)| {
                *id != row.id
                    || *version != row.version
                    || account.lamports != row.lamports
                    || account.data.len() as u64 != row.data_len
                    || account_data_hash(hasher, &account.data) != row.data_hash
            })
    {
        return Err(
            "bank snapshot export failed: live accounts do not match the manifest".to_string(),
        );
    }
    Ok(BankSnapshot {
        account_data: live
            .into_iter()
            .map(|(id, _, account)| (id, account.data.clone()))
            .collect(),
        manifest,
    })
}

/// Encode a bank snapshot bundle canonically:
///
/// ```text
/// magic: b"SHCBKSN1", manifest_len: u64, manifest bytes,
/// data_count: u64, per manifest row: id, data_len: u64, data,
/// trailer: integrity (32 bytes) over everything before it
/// ```
///
/// Refuses (rather than encoding) a manifest that fails internal
/// consistency, a row version above [`MAX_RESTORABLE_VERSION`]
/// (it could never restore), and account data that is missing,
/// duplicated, unknown, the wrong length, or hash-mismatched —
/// so every encoded bundle is loadable and restorable in
/// principle, and one logical bundle has exactly one encoding.
pub fn encode_bank_snapshot(
    snapshot: &BankSnapshot,
    hasher: &dyn BankHasher,
) -> Result<Vec<u8>, String> {
    let manifest = &snapshot.manifest;
    manifest
        .verify_internal_consistency(hasher)
        .map_err(|e| format!("bank snapshot manifest invalid: {e}"))?;
    let mut data_by_id: BTreeMap<AccountId, &Vec<u8>> = BTreeMap::new();
    for (id, data) in &snapshot.account_data {
        if data_by_id.insert(*id, data).is_some() {
            return Err("bank snapshot has duplicate account data entry".to_string());
        }
    }
    if data_by_id.len() != manifest.accounts.len() {
        return Err("bank snapshot account data count does not match manifest".to_string());
    }
    let manifest_bytes = manifest.encode();
    let mut payload = Vec::with_capacity(
        8 + 8
            + manifest_bytes.len()
            + 8
            + manifest
                .accounts
                .iter()
                .map(|row| 40usize.saturating_add(row.data_len as usize))
                .fold(0usize, usize::saturating_add)
                .min(64 * 1024 * 1024),
    );
    payload.extend_from_slice(BANK_SNAPSHOT_MAGIC);
    payload.extend_from_slice(&(manifest_bytes.len() as u64).to_le_bytes());
    payload.extend_from_slice(&manifest_bytes);
    payload.extend_from_slice(&(manifest.accounts.len() as u64).to_le_bytes());
    for row in &manifest.accounts {
        if row.version > MAX_RESTORABLE_VERSION {
            return Err(format!(
                "bank snapshot row version {} exceeds restorable max {MAX_RESTORABLE_VERSION}",
                row.version
            ));
        }
        let data = data_by_id
            .remove(&row.id)
            .ok_or_else(|| "bank snapshot missing account data".to_string())?;
        if data.len() as u64 != row.data_len {
            return Err("bank snapshot account data length mismatch".to_string());
        }
        if account_data_hash(hasher, data) != row.data_hash {
            return Err("bank snapshot account data hash mismatch".to_string());
        }
        payload.extend_from_slice(&row.id);
        payload.extend_from_slice(&(data.len() as u64).to_le_bytes());
        payload.extend_from_slice(data);
    }
    debug_assert!(data_by_id.is_empty());
    let integrity = hash_domain(BANK_SNAPSHOT_DOMAIN, &[&payload]);
    payload.extend_from_slice(&integrity);
    Ok(payload)
}

/// Decode and fully verify a bank snapshot bundle: integrity
/// trailer *before* parsing, magic, manifest decode + internal
/// consistency, data entries exactly matching the manifest rows
/// in order (id, length, and data hash), restorable row
/// versions, and exact consumption. This proves the bundle
/// agrees with itself, NOT that it is authentic — restore via
/// [`restore_bank_snapshot_pinned`] with trusted hashes.
pub fn decode_bank_snapshot(bytes: &[u8], hasher: &dyn BankHasher) -> Result<BankSnapshot, String> {
    if bytes.len() < 32 {
        return Err(format!(
            "truncated bank snapshot: {} bytes, need at least the 32-byte trailer",
            bytes.len()
        ));
    }
    let (payload, trailer) = bytes.split_at(bytes.len() - 32);
    let trailer_integrity: [u8; 32] = trailer.try_into().expect("32-byte slice");
    // Verify integrity BEFORE parsing/allocating from
    // unauthenticated input (same rule as decode_snapshot).
    let integrity = hash_domain(BANK_SNAPSHOT_DOMAIN, &[payload]);
    if integrity != trailer_integrity {
        return Err(format!(
            "bank snapshot integrity check failed: trailer {}, computed {}",
            to_hex(&trailer_integrity),
            to_hex(&integrity)
        ));
    }
    let mut reader = Reader::new(payload, "bank snapshot");
    if reader.take(8, "magic")? != BANK_SNAPSHOT_MAGIC {
        return Err("bad bank snapshot magic: not a SHCBKSN1 bundle".to_string());
    }
    let manifest_len = reader.u64("manifest_len")?;
    if manifest_len > reader.remaining() as u64 {
        return Err(format!(
            "truncated bank snapshot: manifest_len {manifest_len} exceeds {} remaining bytes",
            reader.remaining()
        ));
    }
    let manifest_bytes = reader.take(manifest_len as usize, "manifest")?;
    let manifest = BankManifest::decode(manifest_bytes)
        .map_err(|e| format!("bank snapshot manifest invalid: {e}"))?;
    // Canonical form: the embedded manifest must be exactly its
    // own re-encoding, so no alternate byte form of one bundle
    // exists for a pin or fingerprint to disagree over.
    if manifest.encode() != manifest_bytes {
        return Err("non-canonical bank snapshot: manifest encoding is not canonical".to_string());
    }
    manifest
        .verify_internal_consistency(hasher)
        .map_err(|e| format!("bank snapshot manifest invalid: {e}"))?;
    let data_count = reader.u64("data_count")?;
    if data_count != manifest.account_count {
        return Err(format!(
            "bank snapshot data_count {data_count} does not match manifest account_count {}",
            manifest.account_count
        ));
    }
    // Each entry needs at least 40 bytes; reject counts the
    // payload cannot hold before allocating anything sized by
    // them. (data_count already equals the manifest count, whose
    // rows were length-checked by the manifest decoder.)
    if data_count > (reader.remaining() / 40) as u64 {
        return Err("truncated bank snapshot: data entries cannot fit".to_string());
    }
    let mut account_data = Vec::with_capacity(manifest.accounts.len().min(1_000_000));
    for row in &manifest.accounts {
        if row.version > MAX_RESTORABLE_VERSION {
            return Err(format!(
                "bank snapshot row version {} exceeds restorable max {MAX_RESTORABLE_VERSION}",
                row.version
            ));
        }
        let id = reader.array32("account.id")?;
        if id != row.id {
            return Err(
                "non-canonical bank snapshot: account data not in manifest row order".to_string(),
            );
        }
        let data_len = reader.u64("account.data_len")?;
        if data_len != row.data_len {
            return Err("bank snapshot account data length mismatch".to_string());
        }
        let data = reader.take(data_len as usize, "account.data")?.to_vec();
        if account_data_hash(hasher, &data) != row.data_hash {
            return Err("bank snapshot account data hash mismatch".to_string());
        }
        account_data.push((id, data));
    }
    if reader.remaining() != 0 {
        return Err(format!(
            "trailing bytes in bank snapshot payload: {} extra",
            reader.remaining()
        ));
    }
    Ok(BankSnapshot {
        manifest,
        account_data,
    })
}

/// True when `candidate` may replace `existing` as the stored
/// bank snapshot: strictly later slot, same consensus config,
/// and not branched before the stored root. Equal slot is only
/// ever the identical bundle (handled by the caller as an
/// idempotent re-save); a different bundle at the same slot is
/// a fork. When the candidate's parent *is* the stored slot,
/// its parent hash must match the stored bank hash.
fn bank_snapshot_advances(candidate: &BankManifest, existing: &BankManifest) -> Result<(), String> {
    if candidate.config_digest != existing.config_digest
        || candidate.slots_per_epoch != existing.slots_per_epoch
    {
        return Err(
            "consensus config changed (config digest / slots_per_epoch); move the stored bank snapshot aside explicitly to force"
                .to_string(),
        );
    }
    if candidate.slot < existing.slot {
        return Err(format!(
            "slot {} is behind existing {} (non-monotonic save / rollback)",
            candidate.slot, existing.slot
        ));
    }
    if candidate.slot == existing.slot {
        return Err(format!(
            "same slot {} as existing bank snapshot but different contents (fork)",
            candidate.slot
        ));
    }
    match candidate.parent_slot {
        None => Err(
            "candidate has no parent bank, so it cannot prove descent from the stored root"
                .to_string(),
        ),
        Some(parent) if parent < existing.slot => Err(format!(
            "candidate parent slot {parent} predates existing root {} (fork branched before the stored root)",
            existing.slot
        )),
        Some(parent) if parent == existing.slot && candidate.parent_bank_hash != existing.bank_hash => {
            Err(
                "candidate parent hash does not match the stored bank hash (fork at the stored root)"
                    .to_string(),
            )
        }
        Some(_) => Ok(()),
    }
}

/// Save a bank snapshot bundle without ever destroying the last
/// loadable one, with the same discipline as [`save_snapshot`]:
/// encode + decode-prove before touching the destination,
/// previous loadable generation preserved at
/// [`previous_generation_path`], temp + sync + rename under the
/// save lock, fail-closed on an unvalidatable primary, and the
/// previous generation as a monotonic floor. Additionally
/// refuses slot rollback, equal-slot forks, consensus-config
/// changes, and candidates branched before the stored root
/// (see [`bank_snapshot_advances`]).
pub fn save_bank_snapshot(
    path: &Path,
    snapshot: &BankSnapshot,
    hasher: &dyn BankHasher,
) -> io::Result<()> {
    // Encode/validate before the lock (pure CPU; see save_snapshot).
    let bytes = encode_bank_snapshot(snapshot, hasher).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save bank snapshot {}: {e}; previous bank snapshot left untouched",
                path.display()
            ),
        )
    })?;
    if bytes.len() as u64 > MAX_BANK_SNAPSHOT_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save bank snapshot {}: encoded {} bytes exceeds max {MAX_BANK_SNAPSHOT_FILE_BYTES}; previous bank snapshot left untouched",
                path.display(),
                bytes.len()
            ),
        ));
    }
    decode_bank_snapshot(&bytes, hasher).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save bank snapshot {}: encoded bundle would not load ({e}); previous bank snapshot left untouched",
                path.display()
            ),
        )
    })?;
    let _lock = acquire_save_lock(path)?;
    let previous = previous_generation_path(path);
    enum PrevState {
        Absent,
        Fingerprint(([u8; 32], u64), Box<Option<BankSnapshot>>),
        Unreadable,
    }
    let prev_state = match std::fs::symlink_metadata(&previous) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => PrevState::Absent,
        Err(_) => PrevState::Unreadable,
        Ok(_) => {
            match read_file_bounded(&previous, MAX_BANK_SNAPSHOT_FILE_BYTES, "bank snapshot") {
                Ok(prev_bytes) => PrevState::Fingerprint(
                    file_fingerprint(&prev_bytes),
                    Box::new(decode_bank_snapshot(&prev_bytes, hasher).ok()),
                ),
                Err(_) => PrevState::Unreadable,
            }
        }
    };
    // The previous generation is a monotonic floor exactly like
    // the primary: deleting/swapping the primary must not let an
    // older or forked bundle install beside (and then over) the
    // only copy of newer rooted state.
    if let PrevState::Fingerprint(prev_fingerprint, prev_box) = &prev_state
        && let Some(prev_snapshot) = prev_box.as_ref()
        && file_fingerprint(&bytes) != *prev_fingerprint
        && let Err(reason) = bank_snapshot_advances(&snapshot.manifest, &prev_snapshot.manifest)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save bank snapshot {}: candidate rolls back or forks the previous generation ({reason}); move the previous generation aside explicitly to force",
                path.display()
            ),
        ));
    }
    let ensure_prev_unchanged = |prev_state: &PrevState| -> io::Result<()> {
        match prev_state {
            PrevState::Absent => ensure_file_unchanged_fingerprint(
                &previous,
                None,
                MAX_BANK_SNAPSHOT_FILE_BYTES,
                "previous bank snapshot",
            ),
            PrevState::Fingerprint(fingerprint, _) => ensure_file_unchanged_fingerprint(
                &previous,
                Some(*fingerprint),
                MAX_BANK_SNAPSHOT_FILE_BYTES,
                "previous bank snapshot",
            ),
            PrevState::Unreadable => {
                let now_loadable =
                    read_file_bounded(&previous, MAX_BANK_SNAPSHOT_FILE_BYTES, "bank snapshot")
                        .is_ok_and(|b| decode_bank_snapshot(&b, hasher).is_ok());
                if now_loadable {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "previous bank snapshot {} became loadable during save; refusing to overwrite it",
                            previous.display()
                        ),
                    ))
                } else {
                    Ok(())
                }
            }
        }
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            ensure_prev_unchanged(&prev_state)?;
            ensure_file_unchanged(path, None, MAX_BANK_SNAPSHOT_FILE_BYTES, "bank snapshot")?;
            atomic_write_bytes(path, &bytes)
        }
        Err(e) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to save bank snapshot {}: cannot stat existing primary ({e}); move it aside explicitly to force",
                path.display()
            ),
        )),
        Ok(_) => {
            let existing = read_file_bounded(path, MAX_BANK_SNAPSHOT_FILE_BYTES, "bank snapshot")
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "refusing to save bank snapshot {}: existing primary cannot be validated ({e}); move it aside explicitly to force",
                            path.display()
                        ),
                    )
                })?;
            let existing_snapshot = decode_bank_snapshot(&existing, hasher).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to save bank snapshot {}: existing primary does not decode ({e}); move it aside explicitly to force",
                        path.display()
                    ),
                )
            })?;
            if bytes == existing {
                // Idempotent re-save: only create/repair `.prev`
                // when it is missing or unloadable; never copy
                // the primary over an older loadable generation.
                let previous_loadable =
                    matches!(&prev_state, PrevState::Fingerprint(_, b) if b.is_some());
                if !previous_loadable {
                    ensure_prev_unchanged(&prev_state)?;
                    ensure_file_unchanged(
                        path,
                        Some(&existing),
                        MAX_BANK_SNAPSHOT_FILE_BYTES,
                        "bank snapshot",
                    )?;
                    atomic_write_bytes(&previous, &existing)?;
                }
                return Ok(());
            }
            bank_snapshot_advances(&snapshot.manifest, &existing_snapshot.manifest).map_err(
                |reason| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "refusing to save bank snapshot {}: {reason}",
                            path.display()
                        ),
                    )
                },
            )?;
            // Only copy the primary over `.prev` when the primary
            // actually dominates it; in a swapped/forked pair the
            // previous generation may be the only copy of newer
            // rooted state and must survive the install.
            let primary_dominates_prev = match &prev_state {
                PrevState::Fingerprint(prev_fingerprint, prev_box) => match prev_box.as_ref() {
                    Some(prev_snapshot) => {
                        bank_snapshot_advances(&existing_snapshot.manifest, &prev_snapshot.manifest)
                            .is_ok()
                            || file_fingerprint(&existing) == *prev_fingerprint
                    }
                    None => true,
                },
                PrevState::Absent | PrevState::Unreadable => true,
            };
            ensure_prev_unchanged(&prev_state)?;
            ensure_file_unchanged(
                path,
                Some(&existing),
                MAX_BANK_SNAPSHOT_FILE_BYTES,
                "bank snapshot",
            )?;
            if primary_dominates_prev {
                atomic_write_bytes(&previous, &existing)?;
                ensure_file_unchanged(
                    path,
                    Some(&existing),
                    MAX_BANK_SNAPSHOT_FILE_BYTES,
                    "bank snapshot",
                )?;
            }
            atomic_write_bytes(path, &bytes)
        }
    }
}

/// Load and verify a bank snapshot bundle, size-capped before
/// reading. Internal consistency only — see
/// [`decode_bank_snapshot`]; authenticity requires the pinned
/// restore below.
pub fn load_bank_snapshot(path: &Path, hasher: &dyn BankHasher) -> Result<BankSnapshot, String> {
    let bytes = read_file_bounded(path, MAX_BANK_SNAPSHOT_FILE_BYTES, "bank snapshot")?;
    decode_bank_snapshot(&bytes, hasher)
}

/// Result of [`load_bank_snapshot_or_previous`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedBankSnapshot {
    pub snapshot: BankSnapshot,
    /// True when the previous generation was used because the
    /// primary failed: older rooted state, a rollback the
    /// operator must explicitly accept and re-pin.
    pub used_previous: bool,
    pub primary_error: Option<String>,
}

/// Explicit crash/corruption fallback to the previous bank
/// snapshot generation, reported, never silent. I/O, oversize,
/// and planted-file failures do not fall back (same rule as
/// snapshots): they would silently roll rooted state back.
pub fn load_bank_snapshot_or_previous(
    path: &Path,
    hasher: &dyn BankHasher,
) -> Result<LoadedBankSnapshot, String> {
    match load_bank_snapshot(path, hasher) {
        Ok(snapshot) => Ok(LoadedBankSnapshot {
            snapshot,
            used_previous: false,
            primary_error: None,
        }),
        Err(primary_error) if is_non_corruption_load_error(&primary_error) => Err(format!(
            "bank snapshot {} failed to load ({primary_error}); not falling back to previous generation for non-corruption errors",
            path.display()
        )),
        Err(primary_error) => {
            let previous = previous_generation_path(path);
            let snapshot = load_bank_snapshot(&previous, hasher).map_err(|e| {
                format!(
                    "bank snapshot {} failed to load ({primary_error}) and previous generation {} also failed ({e})",
                    path.display(),
                    previous.display()
                )
            })?;
            Ok(LoadedBankSnapshot {
                snapshot,
                used_previous: true,
                primary_error: Some(primary_error),
            })
        }
    }
}

/// Result of [`restore_bank_snapshot_or_previous_pinned`].
#[derive(Debug)]
pub struct RestoredBankSnapshot {
    pub forks: BankForks,
    /// Slot of the restored rooted bank.
    pub slot: u64,
    /// True when the previous generation was restored because
    /// the primary failed to load.
    pub used_previous: bool,
    pub primary_error: Option<String>,
}

/// Load a bank snapshot bundle and restore the rooted bank,
/// requiring BOTH the consensus-trusted bank hash and the
/// pinned manifest hash (which also binds the row-version
/// tokens the bank hash excludes). A bundle file alone is never
/// trusted: anyone can fabricate a self-consistent one.
pub fn restore_bank_snapshot_pinned(
    path: &Path,
    config: BankConfig,
    trusted_bank_hash: &[u8; 32],
    trusted_manifest_hash: &[u8; 32],
    hasher: &dyn BankHasher,
) -> Result<BankForks, String> {
    let snapshot = load_bank_snapshot(path, hasher)?;
    restore_loaded_bank_snapshot(
        snapshot,
        config,
        trusted_bank_hash,
        trusted_manifest_hash,
        hasher,
    )
}

/// [`restore_bank_snapshot_pinned`] with the explicit,
/// reported previous-generation fallback on primary corruption.
/// The pins apply to whichever generation loads: recovering the
/// previous generation requires pinning *its* hashes, so a
/// corrupt primary can never silently substitute older state
/// under the current generation's pin.
pub fn restore_bank_snapshot_or_previous_pinned(
    path: &Path,
    config: BankConfig,
    trusted_bank_hash: &[u8; 32],
    trusted_manifest_hash: &[u8; 32],
    hasher: &dyn BankHasher,
) -> Result<RestoredBankSnapshot, String> {
    let loaded = load_bank_snapshot_or_previous(path, hasher)?;
    let slot = loaded.snapshot.slot();
    let forks = restore_loaded_bank_snapshot(
        loaded.snapshot,
        config,
        trusted_bank_hash,
        trusted_manifest_hash,
        hasher,
    )?;
    Ok(RestoredBankSnapshot {
        forks,
        slot,
        used_previous: loaded.used_previous,
        primary_error: loaded.primary_error,
    })
}

fn restore_loaded_bank_snapshot(
    snapshot: BankSnapshot,
    config: BankConfig,
    trusted_bank_hash: &[u8; 32],
    trusted_manifest_hash: &[u8; 32],
    hasher: &dyn BankHasher,
) -> Result<BankForks, String> {
    BankForks::restore_from_snapshot_pinned(
        config,
        &snapshot.manifest,
        snapshot.account_data,
        trusted_bank_hash,
        trusted_manifest_hash,
        hasher,
    )
    .map_err(|e| format!("bank snapshot restore refused: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{account_id, tx_id};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_path(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "shc-persist-test-{}-{unique}-{tag}",
            std::process::id()
        ))
    }

    fn account(lamports: u64, nonce: u64, version: u64, data: Vec<u8>) -> AccountState {
        AccountState {
            lamports,
            owner: account_id(99),
            data,
            nonce,
            version,
        }
    }

    fn sample_snapshot() -> Snapshot {
        let mut state = State::new();
        // Insert out of order; encoding must sort.
        state.insert(account_id(3), account(300, 3, 9, vec![9, 8, 7]));
        state.insert(account_id(1), account(1_000_000, 5, 12, Vec::new()));
        state.insert(account_id(2), account(0, 0, 1, vec![42; 100]));
        Snapshot {
            state,
            // Deliberately unsorted with a duplicate; encode canonicalizes.
            seen: vec![tx_id(30), tx_id(10), tx_id(30), tx_id(20)],
            next_seq: 123_456,
        }
    }

    #[test]
    fn snapshot_roundtrip_preserves_accounts_seen_next_seq_and_root() {
        let snapshot = sample_snapshot();
        let bytes = encode_snapshot(&snapshot);
        assert_eq!(&bytes[..8], SNAPSHOT_MAGIC);

        let decoded = decode_snapshot(&bytes).expect("roundtrip decodes");
        assert_eq!(decoded.state_root(), snapshot.state_root());
        assert_eq!(decoded.next_seq, 123_456);
        let accounts: Vec<_> = decoded
            .state
            .iter()
            .map(|(id, a)| (*id, a.clone()))
            .collect();
        let expected: Vec<_> = snapshot
            .state
            .iter()
            .map(|(id, a)| (*id, a.clone()))
            .collect();
        assert_eq!(accounts, expected);
        // Sorted by id.
        assert!(accounts.windows(2).all(|w| w[0].0 < w[1].0));

        let mut expected_seen = vec![tx_id(10), tx_id(20), tx_id(30)];
        expected_seen.sort_unstable();
        assert_eq!(decoded.seen, expected_seen);

        // Re-encoding the decoded snapshot is byte-identical (canonical).
        assert_eq!(encode_snapshot(&decoded), bytes);
    }

    #[test]
    fn cont16_path_identity_and_journal_pairing_helpers() {
        // Path-swap detection: the helper binds a path to the
        // inode/length an operation verified or wrote.
        let path = temp_path("cont16-identity.bin");
        std::fs::write(&path, b"verified").expect("write");
        let identity = file_identity(&std::fs::symlink_metadata(&path).expect("stat"));
        ensure_path_names_identity(&path, identity, Some(8), "test").expect("same file");
        assert!(
            ensure_path_names_identity(&path, identity, Some(9), "test").is_err(),
            "length mismatch refused"
        );
        // Swap a different file in at the same path (rename over).
        let replacement = temp_path("cont16-identity-replacement.bin");
        std::fs::write(&replacement, b"verified").expect("write replacement");
        std::fs::rename(&replacement, &path).expect("swap in");
        #[cfg(unix)]
        assert!(
            ensure_path_names_identity(&path, identity, Some(8), "test").is_err(),
            "swapped inode refused even at the same length/content"
        );
        std::fs::remove_file(&path).expect("cleanup");
        assert!(
            ensure_path_names_identity(&path, identity, None, "test").is_err(),
            "vanished path refused"
        );

        // Journal pairing forks: same count/different head and
        // grown count/same head fork; growth with a new head and
        // an unchanged pairing do not.
        assert!(journal_pairing_forks(1, &[9; 32], 1, &[8; 32]));
        assert!(journal_pairing_forks(2, &[9; 32], 1, &[9; 32]));
        assert!(!journal_pairing_forks(2, &[7; 32], 1, &[9; 32]));
        assert!(!journal_pairing_forks(1, &[9; 32], 1, &[9; 32]));
        assert!(!journal_pairing_forks(0, &GENESIS_HASH, 0, &GENESIS_HASH));
    }

    #[test]
    fn empty_snapshot_roundtrips() {
        let snapshot = Snapshot {
            state: State::new(),
            seen: Vec::new(),
            next_seq: 0,
        };
        let decoded = decode_snapshot(&encode_snapshot(&snapshot)).expect("empty decodes");
        assert!(decoded.state.is_empty());
        assert!(decoded.seen.is_empty());
        assert_eq!(decoded.next_seq, 0);
        assert_eq!(decoded.state_root(), State::new().state_root());
    }

    #[test]
    fn snapshot_corruption_is_detected() {
        let bytes = encode_snapshot(&sample_snapshot());

        // Flip a payload byte (first account's lamports: magic 8 +
        // count 8 + id 32 = offset 48). Structure still parses, so this
        // must be caught by integrity/root verification.
        let mut corrupted = bytes.clone();
        corrupted[48] ^= 0xff;
        assert!(decode_snapshot(&corrupted).is_err(), "payload flip");

        // Flip a byte in the trailer state root.
        let mut corrupted = bytes.clone();
        let root_offset = corrupted.len() - 64;
        corrupted[root_offset] ^= 0xff;
        let err = decode_snapshot(&corrupted).expect_err("root flip");
        assert!(err.contains("root"), "unexpected error: {err}");

        // Flip a byte in the trailer integrity hash.
        let mut corrupted = bytes.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xff;
        let err = decode_snapshot(&corrupted).expect_err("integrity flip");
        assert!(err.contains("integrity"), "unexpected error: {err}");

        // Bad magic.
        let mut corrupted = bytes;
        corrupted[0] = b'X';
        assert!(decode_snapshot(&corrupted).is_err(), "magic flip");
    }

    #[test]
    fn snapshot_truncation_and_trailing_bytes_are_detected() {
        let bytes = encode_snapshot(&sample_snapshot());
        assert!(decode_snapshot(&[]).is_err());
        assert!(decode_snapshot(&bytes[..bytes.len() / 2]).is_err());
        assert!(decode_snapshot(&bytes[..bytes.len() - 1]).is_err());
        assert!(decode_snapshot(&bytes[..63]).is_err());

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_snapshot(&trailing).is_err(), "one trailing byte");
        let mut trailing = bytes;
        trailing.extend_from_slice(&[0u8; 64]);
        assert!(decode_snapshot(&trailing).is_err(), "64 trailing bytes");
    }

    #[test]
    fn snapshot_bounds_are_enforced() {
        // Integrity is verified before parsing, so a patched count
        // must carry a recomputed trailer integrity to reach the
        // bounds checks (a self-consistent forgery is still bounded).
        fn fix_integrity(bytes: &mut [u8]) {
            let payload_len = bytes.len() - 64;
            let integrity = hash_domain(SNAPSHOT_DOMAIN, &[&bytes[..payload_len]]);
            bytes[payload_len + 32..].copy_from_slice(&integrity);
        }

        // Patch account_count above the cap.
        let mut bytes = encode_snapshot(&sample_snapshot());
        bytes[8..16].copy_from_slice(&(MAX_ACCOUNTS + 1).to_le_bytes());
        fix_integrity(&mut bytes);
        let err = decode_snapshot(&bytes).expect_err("account count over cap");
        assert!(err.contains("account_count"), "unexpected error: {err}");

        // Empty snapshot: magic(8) account_count(8) seen_count(8)
        // next_seq(8) trailer(64). Patch seen_count above the cap.
        let empty = Snapshot {
            state: State::new(),
            seen: Vec::new(),
            next_seq: 0,
        };
        let mut bytes = encode_snapshot(&empty);
        bytes[16..24].copy_from_slice(&(MAX_SEEN + 1).to_le_bytes());
        fix_integrity(&mut bytes);
        let err = decode_snapshot(&bytes).expect_err("seen count over cap");
        assert!(err.contains("seen_count"), "unexpected error: {err}");
    }

    #[test]
    fn save_and_load_snapshot_via_temp_file() {
        let path = temp_path("snapshot.bin");
        let snapshot = sample_snapshot();

        save_snapshot(&path, &snapshot).expect("save");
        let loaded = load_snapshot(&path).expect("load");
        assert_eq!(loaded.state_root(), snapshot.state_root());
        assert_eq!(loaded.next_seq, snapshot.next_seq);
        assert_eq!(loaded.state.len(), 3);

        // Saving again replaces atomically with the new contents.
        // (next_seq must not go backwards: monotonic-save guard.)
        let mut second = sample_snapshot();
        second.next_seq = 123_457;
        second
            .state
            .insert(account_id(4), account(5, 0, 1, Vec::new()));
        save_snapshot(&path, &second).expect("save over");
        let loaded = load_snapshot(&path).expect("load second");
        assert_eq!(loaded.next_seq, 123_457);
        assert_eq!(loaded.state.len(), 4);
        assert_eq!(loaded.state_root(), second.state_root());

        std::fs::remove_file(&path).expect("cleanup");
        assert!(load_snapshot(&path).is_err(), "missing file errors");
    }

    #[test]
    fn journal_append_read_chain_and_reopen() {
        let path = temp_path("journal.bin");
        let root_a = [1u8; 32];
        let root_b = [2u8; 32];
        let root_c = [3u8; 32];

        let mut journal = Journal::open(&path).expect("open creates");
        assert_eq!(journal.record_count(), 0);
        assert_eq!(journal.last_hash(), GENESIS_HASH);
        assert_eq!(read_journal(&path).expect("empty reads"), Vec::new());

        let batch_a = vec![vec![1, 2, 3], vec![4, 5]];
        let batch_b = vec![vec![6]];
        let hash_a = journal.append_batch(0, &batch_a, root_a).expect("append a");
        let hash_b = journal.append_batch(2, &batch_b, root_b).expect("append b");
        assert_ne!(hash_a, hash_b);
        assert_eq!(journal.record_count(), 2);
        assert_eq!(journal.last_hash(), hash_b);
        drop(journal);

        let records = read_journal(&path).expect("read back");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].seq_start, 0);
        assert_eq!(records[0].wire_txs, batch_a);
        assert_eq!(records[0].expected_root, root_a);
        assert_eq!(records[0].prev_hash, GENESIS_HASH);
        assert_eq!(records[0].record_hash, hash_a);
        assert_eq!(records[1].seq_start, 2);
        assert_eq!(records[1].wire_txs, batch_b);
        assert_eq!(records[1].expected_root, root_b);
        assert_eq!(records[1].prev_hash, hash_a);
        assert_eq!(records[1].record_hash, hash_b);

        // Reopening verifies the chain and continues it.
        let mut journal = Journal::open(&path).expect("reopen");
        assert_eq!(journal.record_count(), 2);
        assert_eq!(journal.last_hash(), hash_b);
        let hash_c = journal
            .append_batch(3, &[vec![7]], root_c)
            .expect("append c");
        drop(journal);
        let records = read_journal(&path).expect("read three");
        assert_eq!(records.len(), 3);
        assert_eq!(records[2].prev_hash, hash_b);
        assert_eq!(records[2].record_hash, hash_c);
        assert_eq!(records[2].wire_txs, vec![vec![7]]);

        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn journal_tamper_and_truncation_are_detected() {
        let path = temp_path("journal-tamper.bin");
        let mut journal = Journal::open(&path).expect("open");
        journal
            .append_batch(0, &[vec![10, 20, 30]], [7u8; 32])
            .expect("append a");
        journal
            .append_batch(1, &[vec![40, 50]], [8u8; 32])
            .expect("append b");
        drop(journal);
        let original = std::fs::read(&path).expect("read raw");

        // Flip a payload byte in the first record (payload starts at
        // offset 8; seq_start is its first field).
        let mut tampered = original.clone();
        tampered[8] ^= 0xff;
        std::fs::write(&path, &tampered).expect("write tampered");
        assert!(read_journal(&path).is_err(), "tampered payload");
        assert!(
            Journal::open(&path).is_err(),
            "open refuses corrupt journal"
        );

        // Truncations: mid-record, last byte, and inside the length prefix.
        for cut in [original.len() - 1, original.len() / 2, 4] {
            std::fs::write(&path, &original[..cut]).expect("write truncated");
            assert!(read_journal(&path).is_err(), "truncated to {cut}");
        }

        // Trailing garbage after the last record.
        let mut trailing = original.clone();
        trailing.push(0);
        std::fs::write(&path, &trailing).expect("write trailing");
        assert!(read_journal(&path).is_err(), "trailing byte");

        // The untouched original still verifies.
        std::fs::write(&path, &original).expect("restore");
        assert_eq!(read_journal(&path).expect("restored reads").len(), 2);

        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn journal_append_bounds_leave_file_unchanged() {
        let path = temp_path("journal-bounds.bin");
        let mut journal = Journal::open(&path).expect("open");
        let oversize = vec![0u8; (MAX_JOURNAL_TX + 1) as usize];
        assert!(journal.append_batch(0, &[oversize], [0u8; 32]).is_err());
        assert_eq!(journal.record_count(), 0);
        assert_eq!(journal.last_hash(), GENESIS_HASH);
        drop(journal);
        assert_eq!(read_journal(&path).expect("still empty"), Vec::new());
        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn pipeline_snapshot_restore_roundtrip() {
        let snapshot = sample_snapshot();
        let root = snapshot.state_root();
        let pipeline = pipeline_from_snapshot(snapshot, BTreeMap::new());
        assert_eq!(pipeline.next_seq(), 123_456);
        assert_eq!(pipeline.engine().state.state_root(), root);

        let captured = snapshot_of(&pipeline);
        assert_eq!(captured.state_root(), root);
        assert_eq!(captured.next_seq, 123_456);
        let mut expected_seen = vec![tx_id(10), tx_id(20), tx_id(30)];
        expected_seen.sort_unstable();
        assert_eq!(captured.seen, expected_seen);
        assert_eq!(captured.state.len(), 3);
    }

    #[test]
    fn replay_empty_journal_returns_snapshot_state() {
        let snapshot = sample_snapshot();
        let root = snapshot.state_root();
        let (pipeline, report) = replay(snapshot, &[], BTreeMap::new(), 2).expect("empty replay");
        assert_eq!(report.batches, 0);
        assert_eq!(report.outcomes, 0);
        assert_eq!(report.final_root, root);
        assert_eq!(pipeline.engine().state.state_root(), root);
        assert_eq!(pipeline.next_seq(), 123_456);
    }

    #[test]
    fn replay_root_mismatch_names_the_batch() {
        let snapshot = sample_snapshot();
        let payload = encode_record_payload(123_456, &GENESIS_HASH, &[0xee; 32], &[]);
        let record = JournalRecord {
            seq_start: 123_456,
            wire_txs: Vec::new(),
            expected_root: [0xee; 32],
            prev_hash: GENESIS_HASH,
            record_hash: hash_domain(JOURNAL_DOMAIN, &[&payload]),
        };
        let err = match replay(snapshot, &[record], BTreeMap::new(), 1) {
            Ok(_) => panic!("wrong expected root must fail"),
            Err(err) => err,
        };
        assert!(err.contains("batch 0"), "unexpected error: {err}");
        assert!(err.contains("root mismatch"), "unexpected error: {err}");
    }

    /// Build a signed legacy System Program transfer wire transaction
    /// from the Ed25519 key derived from `seed`, returning
    /// `(payer, wire_bytes)`. Distinct `blockhash` values make distinct
    /// transactions (distinct ids and signatures).
    fn signed_transfer(
        seed: [u8; 32],
        to: AccountId,
        lamports: u64,
        blockhash: [u8; 32],
    ) -> (AccountId, Vec<u8>) {
        use crate::auth::sign_message;
        use crate::wire::{
            CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
            encode_transaction, system_transfer_data,
        };
        let payer = sign_message(&seed, b"").1;
        let header = MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1, // the System Program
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

    #[test]
    fn replay_journal_reproduces_original_root_and_balances() {
        use crate::pipeline::PipelineStatus;

        let seed = [7u8; 32];
        let recipient = account_id(555);
        let recipient2 = account_id(556);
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
        state.insert(recipient, account(1_000, 0, 1, Vec::new()));

        // Original run: snapshot first, then two journaled batches.
        let mut original = Pipeline::new(state);
        let snapshot_before = snapshot_of(&original);
        let journal_path = temp_path("replay-journal.bin");
        let snapshot_path = temp_path("replay-snapshot.bin");
        save_snapshot(&snapshot_path, &snapshot_before).expect("save snapshot");
        let mut journal = Journal::open(&journal_path).expect("open journal");

        let batch1 = vec![
            signed_transfer(seed, recipient, 100_000, [1u8; 32]).1,
            signed_transfer(seed, recipient2, 50_000, [2u8; 32]).1,
        ];
        let seq_start1 = original.next_seq();
        let report1 = original.process_batch(&batch1, 2);
        assert!(
            report1
                .outcomes
                .iter()
                .all(|o| o.status == PipelineStatus::Committed),
            "batch1 must commit: {:?}",
            report1.outcomes
        );
        journal
            .append_batch(seq_start1, &batch1, report1.state_root)
            .expect("journal batch1");

        let batch2 = vec![signed_transfer(seed, recipient, 25_000, [3u8; 32]).1];
        let seq_start2 = original.next_seq();
        assert_eq!(seq_start2, seq_start1 + 2);
        let report2 = original.process_batch(&batch2, 2);
        assert_eq!(report2.metrics.committed, 1);
        journal
            .append_batch(seq_start2, &batch2, report2.state_root)
            .expect("journal batch2");
        drop(journal);

        let original_root = original.engine().state.state_root();
        assert_ne!(original_root, snapshot_before.state_root());
        // 1_000 starting + 100_000 + 25_000 received.
        assert_eq!(
            original.engine().state.get(&recipient).unwrap().lamports,
            126_000
        );

        // Restart path: load snapshot from disk, read journal, replay.
        let loaded = load_snapshot(&snapshot_path).expect("load snapshot");
        let records = read_journal(&journal_path).expect("read journal");
        assert_eq!(records.len(), 2);
        let (replayed, report) =
            replay(loaded, &records, BTreeMap::new(), 2).expect("replay succeeds");
        assert_eq!(report.batches, 2);
        assert_eq!(report.outcomes, 3);
        assert_eq!(report.final_root, original_root);
        assert_eq!(replayed.engine().state.state_root(), original_root);
        assert_eq!(
            replayed.engine().state.get(&recipient).unwrap().lamports,
            126_000
        );
        assert_eq!(
            replayed.engine().state.get(&recipient2).unwrap().lamports,
            50_000
        );
        assert_eq!(replayed.next_seq(), original.next_seq());
        assert_eq!(snapshot_of(&replayed).seen, snapshot_of(&original).seen);
        assert_eq!(snapshot_of(&replayed).seen.len(), 3);

        std::fs::remove_file(&journal_path).expect("cleanup journal");
        std::fs::remove_file(&snapshot_path).expect("cleanup snapshot");
    }
}
