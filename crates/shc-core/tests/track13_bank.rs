//! Bank/AccountsDB persistence, versioning, root/commit
//! atomicity, and lamport conservation.
//!
//! Test hasher is deterministic FNV-1a expansion binding domain and
//! every part (length-prefixed); not cryptographic.

use shc_core::bank_accounts::{
    Account, BankConfig, BankError, BankForks, BankHasher, BankStatus, Hash32,
    RENT_EXEMPT_RENT_EPOCH, RentConfig, SnapshotManifest,
};

struct TestHasher;
impl BankHasher for TestHasher {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> Hash32 {
        let mut out = [0u8; 32];
        for lane in 0..4u64 {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325 ^ lane.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut mix = |bytes: &[u8]| {
                for &byte in bytes {
                    hash ^= byte as u64;
                    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                }
            };
            mix(&(domain.len() as u64).to_le_bytes());
            mix(domain);
            for part in parts {
                mix(&(part.len() as u64).to_le_bytes());
                mix(part);
            }
            out[lane as usize * 8..lane as usize * 8 + 8].copy_from_slice(&hash.to_le_bytes());
        }
        out
    }
}
const H: TestHasher = TestHasher;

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
        rent: RentConfig {
            collection_enabled: true,
            ..RentConfig::default()
        },
    }
}

/// Genesis (slot 0) -> bank 10 (epoch 1): create acct3 with data,
/// collect rent, record txs, freeze. Returns forks + manifest +
/// the account data a snapshot store would persist alongside it.
type FrozenFixture = (BankForks, SnapshotManifest, Vec<([u8; 32], Vec<u8>)>);
fn frozen_with_manifest() -> FrozenFixture {
    let mut forks = BankForks::genesis(
        config(),
        0,
        vec![
            (id(1), Account::system(2_000_000)),
            (id(2), Account::system(500_000)),
        ],
        &H,
    )
    .unwrap();
    forks.new_bank(10, 0).unwrap();
    let mut acct3 = Account::system(100_000);
    acct3.data = vec![7u8; 64];
    forks.write_account(10, id(3), Some(acct3), None).unwrap();
    let rent = forks.collect_rent(10).unwrap();
    assert_eq!(rent.lamports_collected, 2_448); // only acct2 owes
    forks.record_transactions(10, 5).unwrap();
    forks.freeze_bank(10, &H).unwrap();
    let manifest = forks.snapshot_manifest(10, &H).unwrap();
    let data: Vec<([u8; 32], Vec<u8>)> = forks
        .live_accounts(10)
        .unwrap()
        .into_iter()
        .map(|(account_id, _, account)| (account_id, account.data.clone()))
        .collect();
    (forks, manifest, data)
}

#[test]
fn restore_roundtrips_rooted_state_versions_and_lamports() {
    let (forks, manifest, mut data) = frozen_with_manifest();
    // Persisted form: encode/decode the manifest, data in any order.
    let decoded = SnapshotManifest::decode(&manifest.encode()).unwrap();
    assert_eq!(decoded, manifest);
    data.reverse();
    let trusted = manifest.bank_hash;
    let mut restored =
        BankForks::restore_from_snapshot(config(), &decoded, data, &trusted, &H).unwrap();

    assert_eq!(restored.root_slot(), 10);
    let bank = restored.bank(10).unwrap();
    assert_eq!(bank.status, BankStatus::Rooted);
    assert_eq!(bank.capitalization, manifest.total_lamports);
    assert_eq!(bank.capitalization, 2_600_000 - 2_448);
    assert_eq!(bank.live_accounts, 3);
    assert_eq!(bank.tx_count, 5);
    assert_eq!(bank.rent_collected, 2_448);
    assert_eq!(bank.rent_burned + bank.rent_distributable, 2_448);
    // Exact re-export: persistence is lossless.
    assert_eq!(restored.snapshot_manifest(10, &H).unwrap(), manifest);
    // Balances, data, and version tokens preserved per account.
    for row in &manifest.accounts {
        let (version, account) = restored.get_account(10, &row.id).unwrap().unwrap();
        assert_eq!(version, row.version);
        assert_eq!(account.lamports, row.lamports);
        assert_eq!(account.data.len() as u64, row.data_len);
        assert_eq!(
            version,
            forks.account_version(10, &row.id).unwrap().unwrap()
        );
    }
    // Child bank continues from restored root; a write presenting
    // the restored token succeeds and gets a strictly greater
    // version than every restored token (no token reuse).
    restored.new_bank(11, 10).unwrap();
    let max_restored = manifest.accounts.iter().map(|r| r.version).max().unwrap();
    let token = restored.account_version(11, &id(2)).unwrap();
    let new_version = restored
        .write_account(11, id(2), Some(Account::system(400_000)), token)
        .unwrap();
    assert!(new_version > max_restored);
    // Lamport conservation in the child: only the explicit write
    // delta moved capitalization.
    assert_eq!(
        restored.bank(11).unwrap().capitalization,
        manifest.total_lamports - (500_000 - 2_448) + 400_000
    );
    // Rooted restored bank cannot be rolled back or re-rooted.
    assert!(matches!(
        restored.rollback_to_parent(10),
        Err(BankError::RollbackOfRooted { slot: 10 })
    ));
    assert!(matches!(
        restored.set_root(10),
        Err(BankError::RootNotAdvancing { .. })
    ));
}

#[test]
fn restore_rejects_untrusted_or_incomplete_snapshot_atomically() {
    let (_forks, manifest, data) = frozen_with_manifest();
    let trusted = manifest.bank_hash;

    // Wrong trusted hash: self-consistent is not authentic.
    assert!(matches!(
        BankForks::restore_from_snapshot(config(), &manifest, data.clone(), &[9; 32], &H),
        Err(BankError::ManifestInvalid(_))
    ));
    // Missing data entry.
    assert!(matches!(
        BankForks::restore_from_snapshot(config(), &manifest, data[..2].to_vec(), &trusted, &H),
        Err(BankError::ManifestInvalid(_))
    ));
    // Duplicate data entry (and therefore a missing one).
    let mut dup = data.clone();
    dup[0] = dup[1].clone();
    assert!(matches!(
        BankForks::restore_from_snapshot(config(), &manifest, dup, &trusted, &H),
        Err(BankError::ManifestInvalid(_))
    ));
    // Unknown id replacing a real one.
    let mut unknown = data.clone();
    unknown[0].0 = id(99);
    assert!(matches!(
        BankForks::restore_from_snapshot(config(), &manifest, unknown, &trusted, &H),
        Err(BankError::ManifestInvalid(_))
    ));
    // Corrupted data bytes: hash mismatch.
    let mut corrupted = data.clone();
    corrupted[2].1[0] ^= 0xff;
    assert!(matches!(
        BankForks::restore_from_snapshot(config(), &manifest, corrupted, &trusted, &H),
        Err(BankError::ManifestInvalid("account data hash mismatch"))
    ));
    // Truncated data: length mismatch.
    let mut truncated = data.clone();
    truncated[2].1.pop();
    assert!(matches!(
        BankForks::restore_from_snapshot(config(), &manifest, truncated, &trusted, &H),
        Err(BankError::ManifestInvalid("account data length mismatch"))
    ));
    // Local consensus config mismatch.
    let mut other_cfg = config();
    other_cfg.slots_per_epoch = 20;
    assert!(matches!(
        BankForks::restore_from_snapshot(other_cfg, &manifest, data.clone(), &trusted, &H),
        Err(BankError::ManifestInvalid(_))
    ));
    // Local bounds smaller than the snapshot.
    let mut small_cfg = config();
    small_cfg.max_accounts = 2;
    assert!(matches!(
        BankForks::restore_from_snapshot(small_cfg, &manifest, data.clone(), &trusted, &H),
        Err(BankError::BoundExceeded {
            bound: "max_accounts",
            ..
        })
    ));
    let mut small_cfg = config();
    small_cfg.max_total_data_bytes = 63;
    assert!(matches!(
        BankForks::restore_from_snapshot(small_cfg, &manifest, data, &trusted, &H),
        Err(BankError::BoundExceeded {
            bound: "max_total_data_bytes",
            ..
        })
    ));
}

#[test]
fn restore_rejects_version_max_and_empty_snapshot_restores() {
    let (_forks, manifest, data) = frozen_with_manifest();
    // Version is a local token excluded from root/hash, so this
    // tampered manifest still verifies against the trusted hash;
    // restore must still reject u64::MAX (never assignable, no
    // next version exists above it).
    let mut tampered = manifest.clone();
    tampered.accounts[0].version = u64::MAX;
    tampered
        .verify_against_trusted(&H, &manifest.bank_hash, &config())
        .unwrap();
    assert_eq!(
        BankForks::restore_from_snapshot(config(), &tampered, data, &manifest.bank_hash, &H)
            .unwrap_err(),
        BankError::Overflow
    );

    // Empty genesis snapshot restores and continues.
    let empty = BankForks::genesis(config(), 0, vec![], &H).unwrap();
    let manifest = empty.snapshot_manifest(0, &H).unwrap();
    let mut restored =
        BankForks::restore_from_snapshot(config(), &manifest, vec![], &manifest.bank_hash, &H)
            .unwrap();
    assert_eq!(restored.bank(0).unwrap().capitalization, 0);
    restored.new_bank(1, 0).unwrap();
    let version = restored
        .write_account(1, id(1), Some(Account::system(10)), None)
        .unwrap();
    assert_eq!(version, 1);
}

#[test]
fn genesis_and_manifest_reject_invalid_account_fields() {
    // Future rent_epoch at genesis.
    let mut bad = Account::system(1_000_000);
    bad.rent_epoch = 1; // genesis slot 0 is epoch 0
    assert!(matches!(
        BankForks::genesis(config(), 0, vec![(id(1), bad)], &H),
        Err(BankError::InvalidAccount("rent_epoch in the future"))
    ));
    // Executable system-owned at genesis.
    let mut bad = Account::system(1_000_000);
    bad.executable = true;
    assert!(matches!(
        BankForks::genesis(config(), 0, vec![(id(1), bad)], &H),
        Err(BankError::InvalidAccount(_))
    ));
    // Legacy rent-exempt marker below the minimum is preserved.
    let mut marked = Account::system(10);
    marked.rent_epoch = RENT_EXEMPT_RENT_EPOCH;
    assert!(BankForks::genesis(config(), 0, vec![(id(1), marked)], &H).is_ok());

    // Manifest rows with those fields are rejected by name, before
    // root/hash checks would mask the reason.
    let (_forks, manifest, _data) = frozen_with_manifest();
    let mut tampered = manifest.clone();
    tampered.accounts[0].rent_epoch = manifest.epoch + 1;
    assert_eq!(
        tampered.verify_internal_consistency(&H).unwrap_err(),
        BankError::ManifestInvalid("rent_epoch in the future")
    );
    let mut tampered = manifest.clone();
    tampered.accounts[0].executable = true; // owner is system [0;32]
    assert_eq!(
        tampered.verify_internal_consistency(&H).unwrap_err(),
        BankError::ManifestInvalid("executable account owned by system program")
    );
}

#[test]
fn rent_config_zero_divisors_error_instead_of_panicking() {
    let rent = RentConfig {
        epochs_per_year: 0,
        ..Default::default()
    };
    assert_eq!(rent.rent_due_per_epoch(0), Err(BankError::InvalidConfig));
    let rent = RentConfig {
        exemption_years: 0,
        ..Default::default()
    };
    assert_eq!(rent.rent_exempt_minimum(0), Err(BankError::InvalidConfig));
    assert_eq!(rent.is_exempt(u64::MAX, 0), Err(BankError::InvalidConfig));
}

#[test]
fn root_prunes_losing_fork_and_conserves_lamports() {
    let mut forks = BankForks::genesis(
        config(),
        0,
        vec![
            (id(1), Account::system(1_000_000)),
            (id(2), Account::system(500_000)),
        ],
        &H,
    )
    .unwrap();
    // Fork A (slot 1): move 100k from acct1 to acct2 (conserving).
    forks.new_bank(1, 0).unwrap();
    let v = forks.account_version(1, &id(1)).unwrap();
    forks
        .write_account(1, id(1), Some(Account::system(900_000)), v)
        .unwrap();
    let v = forks.account_version(1, &id(2)).unwrap();
    forks
        .write_account(1, id(2), Some(Account::system(600_000)), v)
        .unwrap();
    forks.freeze_bank(1, &H).unwrap();
    // Fork B (slot 2, on genesis): divergent write, invisible to A.
    forks.new_bank(2, 0).unwrap();
    let v = forks.account_version(2, &id(1)).unwrap();
    forks
        .write_account(2, id(1), Some(Account::system(1)), v)
        .unwrap();
    forks.freeze_bank(2, &H).unwrap();
    assert_eq!(
        forks.get_account(1, &id(1)).unwrap().unwrap().1.lamports,
        900_000
    );
    // Descendant of A survives rooting A.
    forks.new_bank(3, 1).unwrap();
    forks.freeze_bank(3, &H).unwrap();

    let prune = forks.set_root(1).unwrap();
    assert_eq!(prune.old_root, 0);
    assert_eq!(prune.new_root, 1);
    assert_eq!(prune.live_at_root, 2);
    assert_eq!(forks.bank_slots(), vec![1, 3]); // genesis + fork B gone
    assert_eq!(forks.index().entry_count(), 2); // one rooted entry each
    let root = forks.bank(1).unwrap();
    assert_eq!(root.status, BankStatus::Rooted);
    assert_eq!(root.capitalization, 1_500_000); // transfer conserved
    assert_eq!(
        forks.get_account(3, &id(2)).unwrap().unwrap().1.lamports,
        600_000
    );
    // Re-rooting / rolling back the root fails and mutates nothing.
    let entries = forks.index().entry_count();
    assert!(forks.set_root(1).is_err());
    assert!(forks.rollback_to_parent(1).is_err());
    assert_eq!(forks.index().entry_count(), entries);
    assert_eq!(forks.bank_slots(), vec![1, 3]);
}

#[test]
fn rollback_restores_parent_state_exactly() {
    let mut forks =
        BankForks::genesis(config(), 0, vec![(id(1), Account::system(1_000_000))], &H).unwrap();
    let genesis_root = forks.state_root(0, &H).unwrap();
    forks.new_bank(1, 0).unwrap();
    let v = forks.account_version(1, &id(1)).unwrap();
    forks
        .write_account(1, id(1), Some(Account::system(5)), v)
        .unwrap();
    forks
        .write_account(1, id(2), Some(Account::system(7)), None)
        .unwrap();
    forks.freeze_bank(1, &H).unwrap();
    forks.new_bank(2, 1).unwrap();

    let report = forks.rollback_to_parent(1).unwrap();
    assert_eq!(report.target_slot, 0);
    assert_eq!(report.banks_removed, 2); // slot 1 and descendant 2
    assert_eq!(report.entries_removed, 2);
    assert_eq!(forks.bank_slots(), vec![0]);
    assert_eq!(forks.state_root(0, &H).unwrap(), genesis_root);
    assert_eq!(forks.bank(0).unwrap().capitalization, 1_000_000);
    assert_eq!(forks.get_account(0, &id(2)).unwrap(), None);
    // A fresh bank at the same slot sees only genesis state, and
    // its writes get versions above the rolled-back ones (the
    // sequence never rewinds, so stale tokens stay stale).
    forks.new_bank(1, 0).unwrap();
    assert_eq!(
        forks.get_account(1, &id(1)).unwrap().unwrap().1.lamports,
        1_000_000
    );
    let v = forks.account_version(1, &id(1)).unwrap();
    let new_version = forks
        .write_account(1, id(1), Some(Account::system(999_999)), v)
        .unwrap();
    assert!(new_version > 3);
}

#[test]
fn stale_version_write_is_atomic_and_versions_are_monotonic() {
    let mut forks =
        BankForks::genesis(config(), 0, vec![(id(1), Account::system(1_000_000))], &H).unwrap();
    forks.new_bank(1, 0).unwrap();
    let v1 = forks.account_version(1, &id(1)).unwrap();
    let v2 = forks
        .write_account(1, id(1), Some(Account::system(900_000)), v1)
        .unwrap();
    assert!(v2 > v1.unwrap());
    let entries = forks.index().entry_count();
    let root_before = forks.state_root(1, &H).unwrap();
    // Stale token: rejected, nothing changes.
    assert!(matches!(
        forks.write_account(1, id(1), Some(Account::system(1)), v1),
        Err(BankError::StaleVersion { .. })
    ));
    assert_eq!(forks.index().entry_count(), entries);
    assert_eq!(forks.state_root(1, &H).unwrap(), root_before);
    assert_eq!(forks.bank(1).unwrap().capitalization, 900_000);
    assert_eq!(forks.account_version(1, &id(1)).unwrap(), Some(v2));
    // Delete then recreate in the same bank: version keeps rising.
    let v3 = forks.write_account(1, id(1), None, Some(v2)).unwrap();
    assert!(v3 > v2);
    assert_eq!(forks.get_account(1, &id(1)).unwrap(), None);
    assert_eq!(forks.bank(1).unwrap().capitalization, 0);
    assert_eq!(forks.bank(1).unwrap().live_accounts, 0);
    let v4 = forks
        .write_account(1, id(1), Some(Account::system(42)), None)
        .unwrap();
    assert!(v4 > v3);
    assert_eq!(forks.bank(1).unwrap().capitalization, 42);
    // Frozen bank rejects writes and re-freeze without mutation.
    forks.freeze_bank(1, &H).unwrap();
    let hash = forks.bank(1).unwrap().bank_hash;
    assert!(forks.write_account(1, id(1), None, Some(v4)).is_err());
    assert!(forks.freeze_bank(1, &H).is_err());
    assert_eq!(forks.bank(1).unwrap().bank_hash, hash);
    assert_eq!(forks.bank(1).unwrap().capitalization, 42);
}

#[test]
fn rent_conservation_cumulative_across_epochs_with_purge() {
    let mut forks = BankForks::genesis(
        config(),
        0,
        vec![
            (id(1), Account::system(2_000_000)), // exempt
            (id(2), Account::system(500_000)),   // owes 2_448/epoch
            (id(3), Account::system(100)),       // purged in epoch 1
        ],
        &H,
    )
    .unwrap();
    let genesis_capitalization = forks.bank(0).unwrap().capitalization;
    let mut cumulative_collected = 0u64;
    let mut parent = 0;
    for slot in [10, 20, 30] {
        forks.new_bank(slot, parent).unwrap();
        let report = forks.collect_rent(slot).unwrap();
        assert_eq!(
            report.lamports_collected,
            report.burned + report.distributable
        );
        cumulative_collected += report.lamports_collected;
        let bank = forks.bank(slot).unwrap();
        // Per-bank cumulative accounting conserves exactly, and
        // capitalization fell by exactly what rent took.
        assert_eq!(bank.rent_collected, report.lamports_collected);
        assert_eq!(
            bank.rent_burned + bank.rent_distributable,
            bank.rent_collected
        );
        let capitalization = bank.capitalization;
        assert_eq!(
            capitalization,
            genesis_capitalization - cumulative_collected as u128
        );
        // Idempotent within the epoch.
        let again = forks.collect_rent(slot).unwrap();
        assert_eq!(again.lamports_collected, 0);
        assert_eq!(forks.bank(slot).unwrap().capitalization, capitalization);
        forks.freeze_bank(slot, &H).unwrap();
        parent = slot;
    }
    // acct3 purged, acct2 charged 3 epochs, acct1 untouched.
    assert_eq!(forks.get_account(30, &id(3)).unwrap(), None);
    assert_eq!(
        forks.get_account(30, &id(2)).unwrap().unwrap().1.lamports,
        500_000 - 3 * 2_448
    );
    assert_eq!(
        forks.get_account(30, &id(1)).unwrap().unwrap().1.lamports,
        2_000_000
    );
    assert_eq!(cumulative_collected, 100 + 3 * 2_448);
}
