//! Track bank11: AccountsDB persistence/root/conservation fixes.
//!
//! 1. Persistence: manifest row `version` is a local token excluded
//!    from the bank hash, so the trusted-hash check does not
//!    authenticate it. A tampered version near `u64::MAX` must not
//!    restore into a bank where every future write overflows.
//! 2. Conservation/bounds: deleting an absent account must not
//!    create a tombstone entry (unbounded index growth past the
//!    configured live-account bound) nor return a version token
//!    that `account_version` will never present back.
//! 3. Root regression: rooting with an open descendant and a losing
//!    fork conserves lamports and visibility exactly, and the
//!    rooted state survives snapshot/restore/re-root.
//!
//! Test hasher is deterministic FNV-1a expansion binding domain and
//! every part (length-prefixed); not cryptographic.

use shc_core::bank_accounts::{
    Account, BankConfig, BankError, BankForks, BankHasher, BankStatus, Hash32,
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
        ..BankConfig::default()
    }
}

#[test]
fn restore_rejects_tampered_version_that_would_brick_future_writes() {
    let forks =
        BankForks::genesis(config(), 0, vec![(id(1), Account::system(1_000_000))], &H).unwrap();
    let manifest = forks.snapshot_manifest(0, &H).unwrap();
    let data = vec![(id(1), Vec::new())];

    // Version is excluded from the bank hash (local token), so a
    // tampered near-MAX version still passes trusted verification.
    // Restoring it would set next_version = u64::MAX and every
    // future write would fail Overflow: a bricked bank from a
    // manifest that verified. Restore must reject it instead.
    for tampered_version in [u64::MAX - 1, u64::MAX / 2 + 1] {
        let mut tampered = manifest.clone();
        tampered.accounts[0].version = tampered_version;
        tampered
            .verify_against_trusted(&H, &manifest.bank_hash, &config())
            .unwrap();
        assert_eq!(
            BankForks::restore_from_snapshot(
                config(),
                &tampered,
                data.clone(),
                &manifest.bank_hash,
                &H
            )
            .unwrap_err(),
            BankError::Overflow,
            "version {tampered_version} must not restore"
        );
    }

    // Boundary: half the sequence still restores, preserves the
    // token, and future writes keep working above it.
    let mut boundary = manifest.clone();
    boundary.accounts[0].version = u64::MAX / 2;
    let mut restored =
        BankForks::restore_from_snapshot(config(), &boundary, data, &manifest.bank_hash, &H)
            .unwrap();
    assert_eq!(
        restored.account_version(0, &id(1)).unwrap(),
        Some(u64::MAX / 2)
    );
    restored.new_bank(1, 0).unwrap();
    let version = restored
        .write_account(1, id(1), Some(Account::system(999_999)), Some(u64::MAX / 2))
        .unwrap();
    assert_eq!(version, u64::MAX / 2 + 1);
    assert_eq!(restored.bank(1).unwrap().capitalization, 999_999);
}

#[test]
fn deleting_absent_account_creates_no_tombstone_and_conserves() {
    let mut cfg = config();
    cfg.max_accounts = 2; // live bound the tombstones would bypass
    let mut forks =
        BankForks::genesis(cfg, 0, vec![(id(1), Account::system(1_000_000))], &H).unwrap();
    forks.new_bank(1, 0).unwrap();
    let root_before = forks.state_root(1, &H).unwrap();
    let entries_before = forks.index().entry_count();
    let ids_before = forks.index().account_id_count();

    // 256 distinct absent deletes (None and zero-lamport forms):
    // no entry, no account id, no version consumed, no lamport or
    // root movement. Return 0 = the never-assigned "none" version.
    for seed in 2..=255u8 {
        assert_eq!(forks.write_account(1, id(seed), None, None).unwrap(), 0);
    }
    assert_eq!(
        forks
            .write_account(1, id(200), Some(Account::system(0)), None)
            .unwrap(),
        0
    );
    assert_eq!(forks.index().entry_count(), entries_before);
    assert_eq!(forks.index().account_id_count(), ids_before);
    assert_eq!(forks.state_root(1, &H).unwrap(), root_before);
    assert_eq!(forks.bank(1).unwrap().capitalization, 1_000_000);
    assert_eq!(forks.bank(1).unwrap().live_accounts, 1);

    // The no-ops consumed no version: the next real write gets the
    // sequence number right after genesis (version 1).
    let version = forks
        .write_account(1, id(2), Some(Account::system(5)), None)
        .unwrap();
    assert_eq!(version, 2);

    // Deleting a live account still tombstones (it must shadow the
    // ancestor entry) and returns the tombstone version; deleting
    // it again in a child bank is then an absent no-op.
    let tombstone = forks.write_account(1, id(2), None, Some(version)).unwrap();
    assert!(tombstone > version);
    assert_eq!(forks.get_account(1, &id(2)).unwrap(), None);
    forks.freeze_bank(1, &H).unwrap();
    forks.new_bank(2, 1).unwrap();
    let entries = forks.index().entry_count();
    assert_eq!(forks.write_account(2, id(2), None, None).unwrap(), 0);
    assert_eq!(forks.index().entry_count(), entries);
    assert_eq!(forks.bank(2).unwrap().capitalization, 1_000_000);
}

#[test]
fn root_with_open_descendant_and_losing_fork_conserves_and_restores() {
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
    // Bank 1: conserving transfer 100k id1 -> id2.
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
    // Open descendant bank 2: move id2's 600k into new id3.
    forks.new_bank(2, 1).unwrap();
    let v = forks.account_version(2, &id(2)).unwrap();
    forks.write_account(2, id(2), None, v).unwrap();
    forks
        .write_account(2, id(3), Some(Account::system(600_000)), None)
        .unwrap();
    // Losing fork bank 3 on genesis: divergent write.
    forks.new_bank(3, 0).unwrap();
    let v = forks.account_version(3, &id(1)).unwrap();
    forks
        .write_account(3, id(1), Some(Account::system(1)), v)
        .unwrap();
    forks.freeze_bank(3, &H).unwrap();

    let prune = forks.set_root(1).unwrap();
    assert_eq!(prune.live_at_root, 2);
    assert_eq!(forks.bank_slots(), vec![1, 2]); // genesis + losing fork gone
    // Rooted entries (id1, id2) + descendant entries (id2 tombstone, id3).
    assert_eq!(forks.index().entry_count(), 4);
    assert_eq!(forks.bank(1).unwrap().status, BankStatus::Rooted);
    assert_eq!(forks.bank(1).unwrap().capitalization, 1_500_000);
    // Open descendant visibility and totals untouched by pruning.
    assert_eq!(
        forks.get_account(2, &id(1)).unwrap().unwrap().1.lamports,
        900_000
    );
    assert_eq!(forks.get_account(2, &id(2)).unwrap(), None);
    assert_eq!(
        forks.get_account(2, &id(3)).unwrap().unwrap().1.lamports,
        600_000
    );
    assert_eq!(forks.bank(2).unwrap().capitalization, 1_500_000);
    assert_eq!(forks.bank(2).unwrap().live_accounts, 2);

    // Snapshot the root, restore it, replay the descendant move,
    // freeze and re-root: lamports conserve through persistence.
    let manifest = forks.snapshot_manifest(1, &H).unwrap();
    assert_eq!(manifest.total_lamports, 1_500_000);
    let data: Vec<([u8; 32], Vec<u8>)> = forks
        .live_accounts(1)
        .unwrap()
        .into_iter()
        .map(|(account_id, _, account)| (account_id, account.data.clone()))
        .collect();
    let decoded = shc_core::bank_accounts::SnapshotManifest::decode(&manifest.encode()).unwrap();
    let mut restored =
        BankForks::restore_from_snapshot(config(), &decoded, data, &manifest.bank_hash, &H)
            .unwrap();
    assert_eq!(restored.snapshot_manifest(1, &H).unwrap(), manifest);
    restored.new_bank(2, 1).unwrap();
    let v = restored.account_version(2, &id(2)).unwrap();
    restored.write_account(2, id(2), None, v).unwrap();
    restored
        .write_account(2, id(3), Some(Account::system(600_000)), None)
        .unwrap();
    restored.freeze_bank(2, &H).unwrap();
    let prune = restored.set_root(2).unwrap();
    assert_eq!(prune.live_at_root, 2);
    assert_eq!(restored.bank_slots(), vec![2]);
    assert_eq!(restored.index().entry_count(), 2);
    assert_eq!(restored.bank(2).unwrap().capitalization, 1_500_000);
    assert_eq!(
        restored.snapshot_manifest(2, &H).unwrap().total_lamports,
        1_500_000
    );
}
