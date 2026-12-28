//! AccountsDB index-growth bound bypass.
//!
//! Deleting an *absent* account already creates no tombstone, but
//! create/delete cycles over distinct ids in one open bank still
//! left one tombstone entry (and one account id) per cycle: live
//! accounts and data bytes return to their starting values every
//! cycle, so `max_accounts` / `max_total_data_bytes` never trigger
//! while the index grows without bound and every scan
//! (`live_accounts`, state root, rent) gets slower. A tombstone is
//! only needed to shadow a live ancestor entry; with none, the
//! same-slot entry must be removed outright. These tests pin that
//! fix plus the cases where a tombstone must be retained.
//!
//! Test hasher is deterministic FNV-1a expansion binding domain and
//! every part (length-prefixed); not cryptographic.

use shc_core::bank_accounts::{
    Account, AccountId, BankConfig, BankForks, BankHasher, BankStatus, Hash32, RentConfig,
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

fn id(seed: u8) -> AccountId {
    [seed; 32]
}

fn distinct_id(n: u32) -> AccountId {
    let mut out = [0u8; 32];
    out[..4].copy_from_slice(&n.to_le_bytes());
    out[31] = 0xC9;
    out
}

fn config() -> BankConfig {
    BankConfig {
        max_banks: 64,
        max_root_distance_slots: 1_000,
        max_accounts: 2, // genesis seed + at most one transient account
        max_total_data_bytes: 1_000_000,
        slots_per_epoch: 10,
        ..BankConfig::default()
    }
}

#[test]
fn create_delete_cycles_in_one_bank_do_not_grow_index() {
    let mut forks =
        BankForks::genesis(config(), 0, vec![(id(1), Account::system(1_000_000))], &H).unwrap();
    forks.new_bank(1, 0).unwrap();
    let root_before = forks.state_root(1, &H).unwrap();
    let entries_before = forks.index().entry_count();
    let ids_before = forks.index().account_id_count();

    // 512 distinct ids, each created (hitting the max_accounts=2
    // bound exactly) and deleted again in the same bank, alternating
    // the `None` and zero-lamport delete forms. Before the fix each
    // cycle retained a tombstone entry + account id.
    let mut last_version = 1; // genesis write
    for n in 0..512u32 {
        let account_id = distinct_id(n);
        let created = forks
            .write_account(1, account_id, Some(Account::system(7)), None)
            .unwrap();
        assert!(created > last_version, "versions strictly increase");
        let deleted = if n % 2 == 0 {
            forks
                .write_account(1, account_id, None, Some(created))
                .unwrap()
        } else {
            forks
                .write_account(1, account_id, Some(Account::system(0)), Some(created))
                .unwrap()
        };
        assert!(deleted > created, "delete token above create token");
        last_version = deleted;
        assert_eq!(forks.get_account(1, &account_id).unwrap(), None);
        assert!(forks.index().entries_for(&account_id).is_empty());
    }

    // Nothing retained, nothing moved: index size, totals, and the
    // state root are exactly as before the cycles.
    assert_eq!(forks.index().entry_count(), entries_before);
    assert_eq!(forks.index().account_id_count(), ids_before);
    assert_eq!(forks.state_root(1, &H).unwrap(), root_before);
    let bank = forks.bank(1).unwrap();
    assert_eq!(bank.live_accounts, 1);
    assert_eq!(bank.capitalization, 1_000_000);
    assert_eq!(bank.total_data_bytes, 0);

    // The bank still freezes, roots, and snapshots exactly.
    forks.freeze_bank(1, &H).unwrap();
    let manifest = forks.snapshot_manifest(1, &H).unwrap();
    assert_eq!(manifest.account_count, 1);
    assert_eq!(manifest.total_lamports, 1_000_000);
    let prune = forks.set_root(1).unwrap();
    assert_eq!(prune.live_at_root, 1);
    assert_eq!(forks.index().entry_count(), 1);
}

#[test]
fn tombstone_retained_only_to_shadow_live_ancestor() {
    let mut forks =
        BankForks::genesis(config(), 0, vec![(id(1), Account::system(1_000_000))], &H).unwrap();

    // Delete the genesis account in bank 1: the tombstone must stay
    // to shadow the live genesis entry for bank 1 and descendants,
    // while genesis itself still sees the account.
    forks.new_bank(1, 0).unwrap();
    let v = forks.account_version(1, &id(1)).unwrap();
    forks.write_account(1, id(1), None, v).unwrap();
    let entries = forks.index().entries_for(&id(1));
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].slot, 1);
    assert_eq!(entries[1].account, None);
    assert_eq!(forks.get_account(1, &id(1)).unwrap(), None);
    assert_eq!(
        forks.get_account(0, &id(1)).unwrap().unwrap().1.lamports,
        1_000_000
    );
    forks.freeze_bank(1, &H).unwrap();

    // Recreate and re-delete in child bank 2: the ancestor-visible
    // entry is the bank-1 tombstone, so the bank-2 entry is removed
    // outright and the account stays absent via the tombstone.
    forks.new_bank(2, 1).unwrap();
    let created = forks
        .write_account(2, id(1), Some(Account::system(5)), None)
        .unwrap();
    assert_eq!(forks.index().entries_for(&id(1)).len(), 3);
    let deleted = forks.write_account(2, id(1), None, Some(created)).unwrap();
    assert!(deleted > created);
    assert_eq!(forks.index().entries_for(&id(1)).len(), 2);
    assert_eq!(forks.get_account(2, &id(1)).unwrap(), None);
    assert_eq!(forks.bank(2).unwrap().live_accounts, 0);
    assert_eq!(forks.bank(2).unwrap().capitalization, 0);

    // Rooting bank 2 collapses to zero live accounts and no entries.
    forks.freeze_bank(2, &H).unwrap();
    let prune = forks.set_root(2).unwrap();
    assert_eq!(prune.live_at_root, 0);
    assert_eq!(forks.index().entry_count(), 0);
    assert_eq!(forks.index().account_id_count(), 0);
    assert_eq!(forks.bank(2).unwrap().status, BankStatus::Rooted);
}

#[test]
fn same_bank_create_delete_is_invisible_to_forks_and_children() {
    let mut forks =
        BankForks::genesis(config(), 0, vec![(id(1), Account::system(1_000_000))], &H).unwrap();
    // Sibling fork on genesis, opened before bank 1 writes.
    forks.new_bank(2, 0).unwrap();
    forks.new_bank(1, 0).unwrap();
    let created = forks
        .write_account(1, id(9), Some(Account::system(42)), None)
        .unwrap();
    forks.write_account(1, id(9), None, Some(created)).unwrap();
    assert!(forks.index().entries_for(&id(9)).is_empty());
    assert_eq!(forks.get_account(2, &id(9)).unwrap(), None);
    assert_eq!(forks.bank(2).unwrap().capitalization, 1_000_000);

    // After freezing bank 1, a child can create the same id fresh;
    // no stale tombstone or version token interferes.
    forks.freeze_bank(1, &H).unwrap();
    forks.new_bank(3, 1).unwrap();
    let recreated = forks
        .write_account(3, id(9), Some(Account::system(43)), None)
        .unwrap();
    assert!(recreated > created);
    assert_eq!(
        forks.get_account(3, &id(9)).unwrap().unwrap().1.lamports,
        43
    );
    assert_eq!(forks.bank(3).unwrap().capitalization, 1_000_043);
}

#[test]
fn rent_purge_of_same_bank_account_retains_no_tombstone() {
    let cfg = BankConfig {
        rent: RentConfig {
            collection_enabled: true,
            ..RentConfig::default()
        },
        ..config()
    };
    let mut forks =
        BankForks::genesis(cfg, 0, vec![(id(1), Account::system(1_000_000))], &H).unwrap();
    // Bank at slot 50 = epoch 5 (10 slots/epoch). Create a small
    // non-exempt account whose rent clock started in epoch 1, so
    // arrears (4 epochs) exceed its balance and collection purges it.
    forks.new_bank(50, 0).unwrap();
    let mut doomed = Account::system(1_000);
    doomed.rent_epoch = 1;
    forks.write_account(50, id(7), Some(doomed), None).unwrap();
    assert_eq!(forks.index().entry_count(), 2);
    assert_eq!(forks.bank(50).unwrap().capitalization, 1_001_000);

    let report = forks.collect_rent(50).unwrap();
    assert_eq!(report.purged_accounts, 1);
    assert_eq!(report.lamports_collected, 1_000);
    assert_eq!(report.burned + report.distributable, 1_000);

    // The purged same-bank account leaves no tombstone and no
    // account id; only the genesis seed remains (its balance-exempt
    // rent-clock advance adds the second entry).
    assert!(forks.index().entries_for(&id(7)).is_empty());
    assert_eq!(forks.index().account_id_count(), 1);
    assert_eq!(forks.get_account(50, &id(7)).unwrap(), None);
    let bank = forks.bank(50).unwrap();
    assert_eq!(bank.live_accounts, 1);
    assert_eq!(bank.capitalization, 1_000_000);
    assert_eq!(bank.rent_collected, 1_000);

    // Idempotent in the same epoch and the bank still freezes.
    let again = forks.collect_rent(50).unwrap();
    assert_eq!(again.lamports_collected, 0);
    assert_eq!(again.purged_accounts, 0);
    forks.freeze_bank(50, &H).unwrap();
    assert_eq!(
        forks.snapshot_manifest(50, &H).unwrap().total_lamports,
        1_000_000
    );
}
