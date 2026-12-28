//! Track: snapshot bank persist safety.
//!
//! Before this track a bank snapshot manifest and the account
//! data it commits to were separate values with no file format,
//! no atomic save, no monotonic/fork protection, and no
//! production `BankHasher` (only test hashers existed), so any
//! operator persistence would be hand-rolled exactly where torn
//! writes, manifest/data mismatch, and rooted-state rollback
//! happen. These tests pin the bundle discipline in
//! `shc_core::persist`: canonical encode/decode proving
//! manifest+data agreement, crash-safe monotonic saves with a
//! previous-generation floor, corruption-only reported
//! fallback, and restore only under trusted+pinned hashes.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::bank_accounts::{
    Account, BankConfig, BankForks, MAX_RESTORABLE_VERSION, RentConfig, SnapshotManifest,
};
use shc_core::hash::hash_domain;
use shc_core::persist::{
    BankSnapshot, Sha256DomainHasher, bank_snapshot_of, decode_bank_snapshot, encode_bank_snapshot,
    load_bank_snapshot, load_bank_snapshot_or_previous, previous_generation_path,
    restore_bank_snapshot_or_previous_pinned, restore_bank_snapshot_pinned, save_bank_snapshot,
};

/// The production hasher adapter (not a test hasher): bank
/// manifests must be producible outside tests.
const H: Sha256DomainHasher = Sha256DomainHasher;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "shc-bank-persist-{}-{unique}-{tag}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn id(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn config() -> BankConfig {
    BankConfig {
        max_banks: 64,
        max_root_distance_slots: 1_000,
        max_accounts: 1_000,
        max_total_data_bytes: 1_000_000,
        slots_per_epoch: 10,
        rent: RentConfig::default(),
    }
}

/// Genesis 0 -> bank 10 (adds acct3 with data) -> bank 20
/// (changes acct1), both frozen. `acct1_lamports` lets a second
/// fixture fork the state at the same slots.
fn forks_through_20(acct1_lamports: u64) -> BankForks {
    let mut forks = BankForks::genesis(
        config(),
        0,
        vec![
            (id(1), Account::system(acct1_lamports)),
            (id(2), Account::system(500_000)),
        ],
        &H,
    )
    .unwrap();
    forks.new_bank(10, 0).unwrap();
    let mut acct3 = Account::system(100_000);
    acct3.data = vec![7u8; 64];
    forks.write_account(10, id(3), Some(acct3), None).unwrap();
    forks.freeze_bank(10, &H).unwrap();
    forks.new_bank(20, 10).unwrap();
    let version = forks.account_version(20, &id(1)).unwrap();
    forks
        .write_account(
            20,
            id(1),
            Some(Account::system(acct1_lamports + 1)),
            version,
        )
        .unwrap();
    forks.freeze_bank(20, &H).unwrap();
    forks
}

fn snapshot_at(forks: &BankForks, slot: u64) -> BankSnapshot {
    bank_snapshot_of(forks, slot, &H).unwrap()
}

fn pins(snapshot: &BankSnapshot) -> ([u8; 32], [u8; 32]) {
    (
        snapshot.manifest.bank_hash,
        snapshot.manifest.manifest_hash(&H),
    )
}

/// Hand-craft a bundle with a *valid* integrity trailer over
/// arbitrary contents, the way a tamperer who knows the format
/// (but not the pins) would.
fn craft_bundle(manifest: &SnapshotManifest, entries: &[([u8; 32], Vec<u8>)]) -> Vec<u8> {
    let manifest_bytes = manifest.encode();
    let mut payload = Vec::new();
    payload.extend_from_slice(b"SHCBKSN1");
    payload.extend_from_slice(&(manifest_bytes.len() as u64).to_le_bytes());
    payload.extend_from_slice(&manifest_bytes);
    payload.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (entry_id, data) in entries {
        payload.extend_from_slice(entry_id);
        payload.extend_from_slice(&(data.len() as u64).to_le_bytes());
        payload.extend_from_slice(data);
    }
    let integrity = hash_domain(b"shc/bank-snapshot/v1", &[&payload]);
    payload.extend_from_slice(&integrity);
    payload
}

#[test]
fn save_load_restore_roundtrip_and_previous_generation() {
    let dir = TempDir::new("roundtrip");
    let path = dir.file("bank.snapshot");
    let forks = forks_through_20(2_000_000);
    let snap10 = snapshot_at(&forks, 10);
    let snap20 = snapshot_at(&forks, 20);

    save_bank_snapshot(&path, &snap10, &H).unwrap();
    save_bank_snapshot(&path, &snap20, &H).unwrap();

    // Primary is slot 20, previous generation is slot 10.
    assert_eq!(load_bank_snapshot(&path, &H).unwrap(), snap20);
    assert_eq!(
        load_bank_snapshot(&previous_generation_path(&path), &H).unwrap(),
        snap10
    );
    let loaded = load_bank_snapshot_or_previous(&path, &H).unwrap();
    assert!(!loaded.used_previous);
    assert_eq!(loaded.snapshot, snap20);

    // Pinned restore rebuilds the rooted bank losslessly and a
    // child bank continues from it.
    let (bank_hash, manifest_hash) = pins(&snap20);
    let mut restored =
        restore_bank_snapshot_pinned(&path, config(), &bank_hash, &manifest_hash, &H).unwrap();
    assert_eq!(restored.root_slot(), 20);
    assert_eq!(restored.snapshot_manifest(20, &H).unwrap(), snap20.manifest);
    assert_eq!(
        restored.get_account(20, &id(3)).unwrap().unwrap().1.data,
        vec![7u8; 64]
    );
    restored.new_bank(21, 20).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "installed bundle must be owner-only");
    }
}

#[test]
fn encode_is_canonical_and_refuses_manifest_data_mismatch() {
    let forks = forks_through_20(2_000_000);
    let snap = snapshot_at(&forks, 20);
    let canonical = encode_bank_snapshot(&snap, &H).unwrap();
    assert_eq!(decode_bank_snapshot(&canonical, &H).unwrap(), snap);

    // Data order in the struct does not change the encoding.
    let mut shuffled = snap.clone();
    shuffled.account_data.reverse();
    assert_eq!(encode_bank_snapshot(&shuffled, &H).unwrap(), canonical);

    // Missing, duplicate, unknown, wrong-length, and
    // hash-mismatched data are refused at encode, never written.
    let mut missing = snap.clone();
    missing.account_data.pop();
    assert!(encode_bank_snapshot(&missing, &H).is_err());
    let mut duplicate = snap.clone();
    duplicate
        .account_data
        .push(duplicate.account_data[0].clone());
    assert!(encode_bank_snapshot(&duplicate, &H).is_err());
    let mut unknown = snap.clone();
    unknown.account_data[0].0 = id(99);
    assert!(encode_bank_snapshot(&unknown, &H).is_err());
    let mut wrong_len = snap.clone();
    wrong_len.account_data[2].1.push(1);
    assert!(encode_bank_snapshot(&wrong_len, &H).is_err());
    let mut wrong_data = snap.clone();
    wrong_data.account_data[2].1[0] ^= 0xff;
    assert!(encode_bank_snapshot(&wrong_data, &H).is_err());

    // A row version above the restorable cap passes manifest
    // internal consistency (versions are excluded from the bank
    // hash) but must never encode into a bundle that bricks
    // every future write after restore.
    let mut exhausted = snap.clone();
    exhausted.manifest.accounts[0].version = MAX_RESTORABLE_VERSION + 1;
    assert!(exhausted.manifest.verify_internal_consistency(&H).is_ok());
    assert!(encode_bank_snapshot(&exhausted, &H).is_err());
    // And a hand-crafted bundle carrying it is refused at decode.
    let crafted = craft_bundle(&exhausted.manifest, &exhausted.account_data);
    assert!(decode_bank_snapshot(&crafted, &H).is_err());
}

#[test]
fn decode_refuses_tampering_even_with_recomputed_integrity() {
    let forks = forks_through_20(2_000_000);
    let snap = snapshot_at(&forks, 20);
    let bytes = encode_bank_snapshot(&snap, &H).unwrap();

    // Plain corruption: integrity trailer catches it.
    let mut flipped = bytes.clone();
    flipped[20] ^= 1;
    assert!(decode_bank_snapshot(&flipped, &H).is_err());
    assert!(decode_bank_snapshot(&bytes[..bytes.len() - 1], &H).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_bank_snapshot(&trailing, &H).is_err());

    // Tamperer recomputes the (unkeyed) integrity hash: data
    // hash, row order, and count checks still refuse.
    let mut bad_data = snap.account_data.clone();
    bad_data[2].1[0] ^= 0xff;
    assert!(decode_bank_snapshot(&craft_bundle(&snap.manifest, &bad_data), &H).is_err());
    let mut reordered = snap.account_data.clone();
    reordered.reverse();
    assert!(decode_bank_snapshot(&craft_bundle(&snap.manifest, &reordered), &H).is_err());
    let short = &snap.account_data[..2];
    assert!(decode_bank_snapshot(&craft_bundle(&snap.manifest, short), &H).is_err());
}

#[test]
fn save_refuses_rollback_fork_and_pre_root_branch() {
    let dir = TempDir::new("monotonic");
    let path = dir.file("bank.snapshot");
    let forks = forks_through_20(2_000_000);
    let snap10 = snapshot_at(&forks, 10);
    let snap20 = snapshot_at(&forks, 20);
    save_bank_snapshot(&path, &snap20, &H).unwrap();
    let installed = std::fs::read(&path).unwrap();

    // Rollback to slot 10.
    let err = save_bank_snapshot(&path, &snap10, &H).unwrap_err();
    assert!(err.to_string().contains("behind existing"), "{err}");
    // Equal-slot fork: different state at slot 20.
    let fork20 = snapshot_at(&forks_through_20(3_000_000), 20);
    let err = save_bank_snapshot(&path, &fork20, &H).unwrap_err();
    assert!(err.to_string().contains("fork"), "{err}");
    // Higher slot branched before the stored root (parent 10).
    let mut branched = forks_through_20(2_000_000);
    branched.new_bank(30, 10).unwrap();
    branched.freeze_bank(30, &H).unwrap();
    let err = save_bank_snapshot(&path, &snapshot_at(&branched, 30), &H).unwrap_err();
    assert!(err.to_string().contains("predates existing root"), "{err}");
    // Higher slot whose parent is the stored slot but with a
    // foreign parent hash (fork at the root itself).
    let mut foreign = forks_through_20(3_000_000);
    foreign.new_bank(30, 20).unwrap();
    foreign.freeze_bank(30, &H).unwrap();
    let err = save_bank_snapshot(&path, &snapshot_at(&foreign, 30), &H).unwrap_err();
    assert!(err.to_string().contains("parent hash"), "{err}");
    // Consensus-config change under the same path.
    let mut other_config = config();
    other_config.rent.burn_percent = 100;
    let mut foreign_cfg = BankForks::genesis(
        other_config,
        0,
        vec![(id(1), Account::system(2_000_000))],
        &H,
    )
    .unwrap();
    foreign_cfg.new_bank(20, 0).unwrap();
    foreign_cfg.freeze_bank(20, &H).unwrap();
    foreign_cfg.new_bank(30, 20).unwrap();
    foreign_cfg.freeze_bank(30, &H).unwrap();
    let err = save_bank_snapshot(&path, &snapshot_at(&foreign_cfg, 30), &H).unwrap_err();
    assert!(err.to_string().contains("consensus config"), "{err}");

    // Nothing was installed over the stored root.
    assert_eq!(std::fs::read(&path).unwrap(), installed);
    assert_eq!(load_bank_snapshot(&path, &H).unwrap(), snap20);
}

#[test]
fn previous_generation_is_a_monotonic_floor() {
    let dir = TempDir::new("prev-floor");
    let path = dir.file("bank.snapshot");
    let previous = previous_generation_path(&path);
    let forks = forks_through_20(2_000_000);
    let snap10 = snapshot_at(&forks, 10);
    let snap20 = snapshot_at(&forks, 20);
    save_bank_snapshot(&path, &snap10, &H).unwrap();
    save_bank_snapshot(&path, &snap20, &H).unwrap();

    // Deleting the primary does not open a rollback/fork window
    // beside the previous generation.
    std::fs::remove_file(&path).unwrap();
    let fork10 = snapshot_at(&forks_through_20(3_000_000), 10);
    assert!(save_bank_snapshot(&path, &fork10, &H).is_err());
    assert!(save_bank_snapshot(&path, &snapshot_at(&forks, 0), &H).is_err());
    assert!(!path.exists());
    // Re-installing the newer generation works and leaves the
    // previous generation untouched.
    save_bank_snapshot(&path, &snap20, &H).unwrap();
    assert_eq!(load_bank_snapshot(&previous, &H).unwrap(), snap10);
}

#[test]
fn swapped_generations_never_destroy_the_newer_copy() {
    let dir = TempDir::new("swapped");
    let path = dir.file("bank.snapshot");
    let previous = previous_generation_path(&path);
    let mut forks = forks_through_20(2_000_000);
    save_bank_snapshot(&path, &snapshot_at(&forks, 10), &H).unwrap();
    save_bank_snapshot(&path, &snapshot_at(&forks, 20), &H).unwrap();
    // Swap primary/previous: primary now holds slot 10, the
    // only slot-20 copy is `.prev`.
    let primary_bytes = std::fs::read(&path).unwrap();
    let previous_bytes = std::fs::read(&previous).unwrap();
    std::fs::write(&path, &previous_bytes).unwrap();
    std::fs::write(&previous, &primary_bytes).unwrap();

    forks.new_bank(30, 20).unwrap();
    forks.freeze_bank(30, &H).unwrap();
    save_bank_snapshot(&path, &snapshot_at(&forks, 30), &H).unwrap();
    // The slot-20 generation survived; it was not overwritten
    // by copying the older primary over it.
    assert_eq!(load_bank_snapshot(&previous, &H).unwrap().slot(), 20);
    assert_eq!(load_bank_snapshot(&path, &H).unwrap().slot(), 30);
}

#[test]
fn corrupt_primary_fails_closed_and_fallback_is_explicit() {
    let dir = TempDir::new("corrupt");
    let path = dir.file("bank.snapshot");
    let mut forks = forks_through_20(2_000_000);
    let snap10 = snapshot_at(&forks, 10);
    let snap20 = snapshot_at(&forks, 20);
    save_bank_snapshot(&path, &snap10, &H).unwrap();
    save_bank_snapshot(&path, &snap20, &H).unwrap();

    let mut corrupted = std::fs::read(&path).unwrap();
    corrupted[30] ^= 1;
    std::fs::write(&path, &corrupted).unwrap();

    // A save over an unvalidatable primary refuses instead of
    // destroying the evidence / last known generation pairing.
    forks.new_bank(30, 20).unwrap();
    forks.freeze_bank(30, &H).unwrap();
    assert!(save_bank_snapshot(&path, &snapshot_at(&forks, 30), &H).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), corrupted);

    // Fallback is explicit and reported.
    let loaded = load_bank_snapshot_or_previous(&path, &H).unwrap();
    assert!(loaded.used_previous);
    assert!(loaded.primary_error.is_some());
    assert_eq!(loaded.snapshot, snap10);

    // The slot-20 pin does not authorize restoring slot 10;
    // recovering the previous generation requires its own pin.
    let (bank20, manifest20) = pins(&snap20);
    assert!(
        restore_bank_snapshot_or_previous_pinned(&path, config(), &bank20, &manifest20, &H)
            .is_err()
    );
    let (bank10, manifest10) = pins(&snap10);
    let restored =
        restore_bank_snapshot_or_previous_pinned(&path, config(), &bank10, &manifest10, &H)
            .unwrap();
    assert!(restored.used_previous);
    assert_eq!(restored.slot, 10);
    assert_eq!(restored.forks.root_slot(), 10);
}

#[test]
fn idempotent_resave_preserves_and_repairs_previous() {
    let dir = TempDir::new("idempotent");
    let path = dir.file("bank.snapshot");
    let previous = previous_generation_path(&path);
    let forks = forks_through_20(2_000_000);
    let snap10 = snapshot_at(&forks, 10);
    let snap20 = snapshot_at(&forks, 20);
    save_bank_snapshot(&path, &snap10, &H).unwrap();
    save_bank_snapshot(&path, &snap20, &H).unwrap();
    // Re-saving the installed bundle must not copy it over the
    // older previous generation.
    save_bank_snapshot(&path, &snap20, &H).unwrap();
    assert_eq!(load_bank_snapshot(&previous, &H).unwrap(), snap10);
    // With `.prev` missing, the same re-save repairs it.
    std::fs::remove_file(&previous).unwrap();
    save_bank_snapshot(&path, &snap20, &H).unwrap();
    assert_eq!(load_bank_snapshot(&previous, &H).unwrap(), snap20);
}

#[test]
fn restore_requires_both_pins() {
    let dir = TempDir::new("pins");
    let path = dir.file("bank.snapshot");
    let forks = forks_through_20(2_000_000);
    let snap20 = snapshot_at(&forks, 20);
    save_bank_snapshot(&path, &snap20, &H).unwrap();
    let (bank_hash, manifest_hash) = pins(&snap20);

    assert!(restore_bank_snapshot_pinned(&path, config(), &[9; 32], &manifest_hash, &H).is_err());
    assert!(restore_bank_snapshot_pinned(&path, config(), &bank_hash, &[9; 32], &H).is_err());
    // A zero pin never silently degrades to unpinned restore.
    assert!(restore_bank_snapshot_pinned(&path, config(), &bank_hash, &[0; 32], &H).is_err());

    // Row-version tampering passes the bank hash (versions are
    // excluded from it) and bundle decode, so the manifest pin
    // is the gate that must refuse it.
    let mut tampered = snap20.clone();
    tampered.manifest.accounts.swap(0, 1);
    // Restore row order; swap only the version tokens.
    tampered.manifest.accounts.swap(0, 1);
    let v0 = tampered.manifest.accounts[0].version;
    tampered.manifest.accounts[0].version = tampered.manifest.accounts[1].version;
    tampered.manifest.accounts[1].version = v0;
    assert_ne!(tampered.manifest.manifest_hash(&H), manifest_hash);
    let tampered_path = dir.file("tampered.snapshot");
    std::fs::write(&tampered_path, encode_bank_snapshot(&tampered, &H).unwrap()).unwrap();
    assert!(load_bank_snapshot(&tampered_path, &H).is_ok());
    assert!(
        restore_bank_snapshot_pinned(&tampered_path, config(), &bank_hash, &manifest_hash, &H)
            .is_err()
    );
}

#[test]
fn open_bank_and_empty_genesis() {
    let mut forks = forks_through_20(2_000_000);
    forks.new_bank(21, 20).unwrap();
    assert!(bank_snapshot_of(&forks, 21, &H).is_err(), "open bank");

    let dir = TempDir::new("empty");
    let path = dir.file("bank.snapshot");
    let empty = BankForks::genesis(config(), 0, vec![], &H).unwrap();
    let snap = snapshot_at(&empty, 0);
    save_bank_snapshot(&path, &snap, &H).unwrap();
    assert_eq!(load_bank_snapshot(&path, &H).unwrap(), snap);
    let (bank_hash, manifest_hash) = pins(&snap);
    let restored =
        restore_bank_snapshot_pinned(&path, config(), &bank_hash, &manifest_hash, &H).unwrap();
    assert_eq!(restored.root_slot(), 0);
}

#[cfg(unix)]
#[test]
fn planted_symlink_primary_is_refused_without_fallback() {
    let dir = TempDir::new("symlink");
    let path = dir.file("bank.snapshot");
    let previous = previous_generation_path(&path);
    let mut forks = forks_through_20(2_000_000);
    save_bank_snapshot(&path, &snapshot_at(&forks, 10), &H).unwrap();
    save_bank_snapshot(&path, &snapshot_at(&forks, 20), &H).unwrap();

    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&previous, &path).unwrap();

    // Planted-file failure is not corruption: no silent
    // rollback to the previous generation, and no save through
    // the link.
    let err = load_bank_snapshot_or_previous(&path, &H).unwrap_err();
    assert!(err.contains("not falling back"), "{err}");
    forks.new_bank(30, 20).unwrap();
    forks.freeze_bank(30, &H).unwrap();
    assert!(save_bank_snapshot(&path, &snapshot_at(&forks, 30), &H).is_err());
    assert_eq!(load_bank_snapshot(&previous, &H).unwrap().slot(), 10);
}
