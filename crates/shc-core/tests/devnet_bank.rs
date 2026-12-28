#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Deterministic tests for the standalone bank/AccountsDB model.
//! The module is not wired into `lib.rs` by this track, so it is
//! included by path exactly as a future `pub mod` would expose it.
//!
//! The test hasher is a deterministic FNV-1a expansion: it binds
//! domain and every part (length-prefixed) so commitment logic is
//! exercised exactly, but it is **not** cryptographic. Production
//! wiring must supply `crate::hash::hash_domain` via [`BankHasher`].

#[path = "../src/bank_accounts.rs"]
#[allow(dead_code)]
mod bank_accounts;

use bank_accounts::*;

/// Test-only deterministic hasher (not cryptographic).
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

fn acct(lamports: u64) -> Account {
    Account::system(lamports)
}

fn acct_data(lamports: u64, data_len: usize) -> Account {
    Account {
        data: vec![7u8; data_len],
        ..Account::system(lamports)
    }
}

/// Small deterministic config: 10 slots per epoch so rent epochs
/// are reachable in a few banks.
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

fn genesis(accounts: Vec<(AccountId, Account)>) -> BankForks {
    BankForks::genesis(config(), 0, accounts, &H).expect("genesis")
}

/// Genesis with account 1 holding 1_000_000 and account 2 holding
/// 500_000 (both rent-exempt at zero data length: minimum is
/// 128 * 6_960 = 890_880; account 2 is deliberately below it).
fn seeded() -> BankForks {
    genesis(vec![(id(1), acct(1_000_000)), (id(2), acct(500_000))])
}

#[test]
fn genesis_is_rooted_frozen_and_seeded_deterministically() {
    let a = seeded();
    // Caller order must not change versions, root, or hash.
    let b = genesis(vec![(id(2), acct(500_000)), (id(1), acct(1_000_000))]);
    assert_eq!(a.root_slot(), 0);
    let bank = a.bank(0).expect("genesis bank");
    assert_eq!(bank.status, BankStatus::Rooted);
    assert_eq!(bank.parent_slot, None);
    assert_eq!(bank.live_accounts, 2);
    assert_eq!(bank.capitalization, 1_500_000);
    assert_eq!(bank.bank_hash, b.bank(0).unwrap().bank_hash);
    assert_eq!(bank.state_root, b.bank(0).unwrap().state_root);
    assert_ne!(bank.bank_hash.unwrap(), ZERO_HASH);
    assert_eq!(a.account_version(0, &id(1)).unwrap(), Some(1));
    assert_eq!(a.account_version(0, &id(2)).unwrap(), Some(2));
    assert_eq!(a.account_version(0, &id(9)).unwrap(), None);
}

#[test]
fn genesis_rejects_duplicates_zero_lamports_and_oversize() {
    assert_eq!(
        BankForks::genesis(config(), 0, vec![(id(1), acct(1)), (id(1), acct(2))], &H).unwrap_err(),
        BankError::DuplicateGenesisAccount { id: id(1) }
    );
    assert_eq!(
        BankForks::genesis(config(), 0, vec![(id(1), acct(0))], &H).unwrap_err(),
        BankError::ZeroLamportGenesisAccount { id: id(1) }
    );
    let mut cfg = config();
    cfg.max_accounts = 1;
    assert!(matches!(
        BankForks::genesis(cfg, 0, vec![(id(1), acct(1)), (id(2), acct(1))], &H),
        Err(BankError::BoundExceeded {
            bound: "max_accounts",
            ..
        })
    ));
    let mut cfg = config();
    cfg.slots_per_epoch = 0;
    assert_eq!(
        BankForks::genesis(cfg, 0, vec![], &H).unwrap_err(),
        BankError::InvalidConfig
    );
}

#[test]
fn bank_lifecycle_open_frozen_rooted_is_one_way() {
    let mut forks = seeded();
    forks.new_bank(1, 0).unwrap();
    assert_eq!(forks.bank(1).unwrap().status, BankStatus::Open);
    assert_eq!(forks.bank(1).unwrap().parent_slot, Some(0));
    assert_eq!(
        forks.bank(1).unwrap().parent_bank_hash,
        forks.bank(0).unwrap().bank_hash.unwrap()
    );
    // Inherited counters.
    assert_eq!(forks.bank(1).unwrap().live_accounts, 2);
    assert_eq!(forks.bank(1).unwrap().capitalization, 1_500_000);

    // Child of an open bank, duplicate slot, slot not after
    // parent, unknown parent: all rejected, nothing created.
    assert_eq!(
        forks.new_bank(2, 1).unwrap_err(),
        BankError::ParentNotFrozen { parent_slot: 1 }
    );
    assert_eq!(
        forks.new_bank(1, 0).unwrap_err(),
        BankError::DuplicateBank { slot: 1 }
    );
    assert_eq!(
        forks.new_bank(0, 0).unwrap_err(),
        BankError::DuplicateBank { slot: 0 }
    );
    assert_eq!(
        forks.new_bank(5, 99).unwrap_err(),
        BankError::UnknownBank { slot: 99 }
    );
    assert_eq!(forks.bank_slots(), vec![0, 1]);

    let hash = forks.freeze_bank(1, &H).unwrap();
    assert_eq!(forks.bank(1).unwrap().status, BankStatus::Frozen);
    assert_eq!(forks.bank(1).unwrap().bank_hash, Some(hash));
    // Freeze twice and write-after-freeze are errors, not no-ops.
    assert_eq!(
        forks.freeze_bank(1, &H).unwrap_err(),
        BankError::BankAlreadyFrozen { slot: 1 }
    );
    assert!(matches!(
        forks.write_account(1, id(3), Some(acct(10)), None),
        Err(BankError::BankNotOpen { slot: 1, .. })
    ));
    assert!(matches!(
        forks.record_transactions(1, 1),
        Err(BankError::BankNotOpen { slot: 1, .. })
    ));

    // Rooting an open bank and non-advancing roots are rejected.
    forks.new_bank(2, 1).unwrap();
    assert_eq!(
        forks.set_root(2).unwrap_err(),
        BankError::BankNotFrozen { slot: 2 }
    );
    assert_eq!(
        forks.set_root(0).unwrap_err(),
        BankError::RootNotAdvancing {
            slot: 0,
            root_slot: 0
        }
    );
    forks.freeze_bank(2, &H).unwrap();
    forks.set_root(1).unwrap();
    assert_eq!(forks.bank(1).unwrap().status, BankStatus::Rooted);
    assert_eq!(forks.root_slot(), 1);
    // Genesis bank pruned by rooting; rooted bank cannot roll back.
    assert_eq!(forks.bank_slots(), vec![1, 2]);
    assert_eq!(
        forks.rollback_to_parent(1).unwrap_err(),
        BankError::RollbackOfRooted { slot: 1 }
    );
}

#[test]
fn versioned_writes_enforce_expected_version_atomically() {
    let mut forks = seeded();
    forks.new_bank(1, 0).unwrap();
    // Create: expected absent.
    let v = forks
        .write_account(1, id(3), Some(acct(100)), None)
        .unwrap();
    assert_eq!(v, 3);
    // Creating again with expected absent is stale; no mutation.
    assert_eq!(
        forks
            .write_account(1, id(3), Some(acct(999)), None)
            .unwrap_err(),
        BankError::StaleVersion {
            id: id(3),
            expected: None,
            actual: Some(3)
        }
    );
    assert_eq!(
        forks.get_account(1, &id(3)).unwrap().unwrap().1.lamports,
        100
    );
    // Update with the read version; wrong version rejected.
    assert!(matches!(
        forks.write_account(1, id(3), Some(acct(90)), Some(2)),
        Err(BankError::StaleVersion { .. })
    ));
    let v = forks
        .write_account(1, id(3), Some(acct(90)), Some(3))
        .unwrap();
    assert_eq!(v, 4);
    // Same-slot overwrite replaces the single index entry.
    let entries = forks.index().entries_for(&id(3));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].slot, 1);
    assert_eq!(entries[0].version, 4);
    // Parent bank still sees the account as absent.
    assert_eq!(forks.get_account(0, &id(3)).unwrap(), None);
    // Counters track exactly: +90 lamports, +1 live account.
    assert_eq!(forks.bank(1).unwrap().live_accounts, 3);
    assert_eq!(forks.bank(1).unwrap().capitalization, 1_500_090);
}

#[test]
fn delete_tombstones_and_zero_lamport_write_purges() {
    let mut forks = seeded();
    forks.new_bank(1, 0).unwrap();
    // Delete account 2 explicitly.
    let v2 = forks.account_version(1, &id(2)).unwrap();
    forks.write_account(1, id(2), None, v2).unwrap();
    assert_eq!(forks.get_account(1, &id(2)).unwrap(), None);
    // Genesis still sees it.
    assert_eq!(
        forks.get_account(0, &id(2)).unwrap().unwrap().1.lamports,
        500_000
    );
    // Recreate after delete requires expected absent.
    forks.write_account(1, id(2), Some(acct(7)), None).unwrap();
    assert_eq!(forks.get_account(1, &id(2)).unwrap().unwrap().1.lamports, 7);
    // Zero-lamport write purges (tombstone), like canonical state.
    let v = forks.account_version(1, &id(2)).unwrap();
    forks.write_account(1, id(2), Some(acct(0)), v).unwrap();
    assert_eq!(forks.get_account(1, &id(2)).unwrap(), None);
    assert_eq!(forks.bank(1).unwrap().live_accounts, 1);
    assert_eq!(forks.bank(1).unwrap().capitalization, 1_000_000);
}

#[test]
fn divergent_forks_cannot_see_each_other() {
    let mut forks = seeded();
    forks.new_bank(1, 0).unwrap();
    forks
        .write_account(1, id(1), Some(acct(111)), Some(1))
        .unwrap();
    forks.freeze_bank(1, &H).unwrap();
    // Fork A: slot 2 on bank 1. Fork B: slot 3 on genesis.
    forks.new_bank(2, 1).unwrap();
    forks.new_bank(3, 0).unwrap();
    let va = forks.account_version(2, &id(1)).unwrap();
    forks.write_account(2, id(1), Some(acct(222)), va).unwrap();
    // Fork B sees genesis value, not fork A's writes at slots 1/2.
    assert_eq!(
        forks.get_account(3, &id(1)).unwrap().unwrap().1.lamports,
        1_000_000
    );
    assert_eq!(forks.account_version(3, &id(1)).unwrap(), Some(1));
    let vb = forks.account_version(3, &id(1)).unwrap();
    forks.write_account(3, id(1), Some(acct(333)), vb).unwrap();
    // Each fork keeps its own value; versions are unique globally.
    assert_eq!(
        forks.get_account(2, &id(1)).unwrap().unwrap().1.lamports,
        222
    );
    assert_eq!(
        forks.get_account(3, &id(1)).unwrap().unwrap().1.lamports,
        333
    );
    assert_ne!(
        forks.account_version(2, &id(1)).unwrap(),
        forks.account_version(3, &id(1)).unwrap()
    );
    // Rooting fork A prunes fork B and its entries entirely.
    forks.freeze_bank(2, &H).unwrap();
    let report = forks.set_root(2).unwrap();
    assert_eq!(forks.bank_slots(), vec![2]);
    assert_eq!(report.banks_removed, 3); // genesis, bank 1, fork B
    assert_eq!(
        forks.get_account(2, &id(1)).unwrap().unwrap().1.lamports,
        222
    );
    assert_eq!(
        forks.get_account(2, &id(2)).unwrap().unwrap().1.lamports,
        500_000
    );
    // Exactly one rooted entry per live account remains.
    assert_eq!(forks.index().entry_count(), 2);
    assert_eq!(report.live_at_root, 2);
}

#[test]
fn freeze_hash_binds_state_parent_and_tx_count() {
    let build = |lamports: u64, txs: u64| {
        let mut forks = seeded();
        forks.new_bank(1, 0).unwrap();
        forks
            .write_account(1, id(1), Some(acct(lamports)), Some(1))
            .unwrap();
        forks.record_transactions(1, txs).unwrap();
        forks.freeze_bank(1, &H).unwrap()
    };
    // Deterministic: identical history, identical hash.
    assert_eq!(build(999_999, 5), build(999_999, 5));
    // Any state or tx-count change changes the hash.
    assert_ne!(build(999_999, 5), build(999_998, 5));
    assert_ne!(build(999_999, 5), build(999_999, 6));
    // Frozen root recomputes identically from the index.
    let mut forks = seeded();
    forks.new_bank(1, 0).unwrap();
    forks.freeze_bank(1, &H).unwrap();
    assert_eq!(
        forks.state_root(1, &H).unwrap(),
        forks.bank(1).unwrap().state_root.unwrap()
    );
    // Parent hash chain: child records the parent's frozen hash.
    forks.new_bank(2, 1).unwrap();
    assert_eq!(
        forks.bank(2).unwrap().parent_bank_hash,
        forks.bank(1).unwrap().bank_hash.unwrap()
    );
}

#[test]
fn rollback_to_parent_discards_bank_descendants_and_writes() {
    let mut forks = seeded();
    forks.new_bank(1, 0).unwrap();
    forks.write_account(1, id(3), Some(acct(50)), None).unwrap();
    forks.freeze_bank(1, &H).unwrap();
    forks.new_bank(2, 1).unwrap();
    forks.write_account(2, id(4), Some(acct(60)), None).unwrap();
    forks.freeze_bank(2, &H).unwrap();
    forks.new_bank(3, 2).unwrap();
    // Sibling fork off bank 1 must survive rollback of bank 2.
    forks.new_bank(4, 1).unwrap();

    let report = forks.rollback_to_parent(2).unwrap();
    assert_eq!(report.target_slot, 1);
    assert_eq!(report.banks_removed, 2); // banks 2 and 3
    assert_eq!(report.entries_removed, 1); // account 4's write
    assert_eq!(forks.bank_slots(), vec![0, 1, 4]);
    assert_eq!(forks.get_account(1, &id(4)).unwrap(), None);
    assert_eq!(
        forks.get_account(1, &id(3)).unwrap().unwrap().1.lamports,
        50
    );
    // A fresh bank can reuse the rolled-back slot on the parent.
    forks.new_bank(2, 1).unwrap();
    assert_eq!(forks.get_account(2, &id(4)).unwrap(), None);
}

#[test]
fn rollback_to_discards_all_forks_above_target() {
    let mut forks = seeded();
    forks.new_bank(1, 0).unwrap();
    forks.freeze_bank(1, &H).unwrap();
    forks.new_bank(2, 1).unwrap();
    forks.write_account(2, id(3), Some(acct(1)), None).unwrap();
    forks.new_bank(3, 1).unwrap();
    forks.write_account(3, id(4), Some(acct(1)), None).unwrap();
    // Open target and below-root target are invalid.
    assert_eq!(
        forks.rollback_to(2).unwrap_err(),
        BankError::InvalidRollbackTarget { slot: 2 }
    );
    let report = forks.rollback_to(1).unwrap();
    assert_eq!(report.banks_removed, 2);
    assert_eq!(report.entries_removed, 2);
    assert_eq!(forks.bank_slots(), vec![0, 1]);
    forks.set_root(1).unwrap();
    assert_eq!(
        forks.rollback_to(0).unwrap_err(),
        BankError::InvalidRollbackTarget { slot: 0 }
    );
}

#[test]
fn rooted_pruning_bounds_history_exactly() {
    let mut forks = seeded();
    // Ten banks, each rewriting account 1; root the tenth.
    let mut parent = 0;
    for slot in 1..=10u64 {
        forks.new_bank(slot, parent).unwrap();
        let v = forks.account_version(slot, &id(1)).unwrap();
        forks
            .write_account(slot, id(1), Some(acct(1_000_000 + slot)), v)
            .unwrap();
        forks.freeze_bank(slot, &H).unwrap();
        parent = slot;
    }
    // 2 genesis entries + 10 rewrites.
    assert_eq!(forks.index().entry_count(), 12);
    let report = forks.set_root(10).unwrap();
    assert_eq!(report.old_root, 0);
    assert_eq!(report.new_root, 10);
    assert_eq!(report.banks_removed, 10);
    assert_eq!(report.live_at_root, 2);
    assert_eq!(report.entries_removed, 10);
    // Bound: entries at/below root == live_at_root exactly.
    assert_eq!(forks.index().entry_count(), 2);
    assert_eq!(forks.bank_slots(), vec![10]);
    // Rooted state intact and still buildable.
    assert_eq!(
        forks.get_account(10, &id(1)).unwrap().unwrap().1.lamports,
        1_000_010
    );
    forks.new_bank(11, 10).unwrap();
    assert_eq!(
        forks.get_account(11, &id(1)).unwrap().unwrap().1.lamports,
        1_000_010
    );
    assert_eq!(
        forks.get_account(11, &id(2)).unwrap().unwrap().1.lamports,
        500_000
    );
    let bounds = forks.bounds_report();
    assert_eq!(bounds.root_slot, 10);
    assert_eq!(bounds.banks, 2);
    assert_eq!(bounds.max_root_distance, 1);
}

#[test]
fn pruning_drops_tombstoned_accounts_and_keeps_versions_unique() {
    let mut forks = seeded();
    forks.new_bank(1, 0).unwrap();
    let v = forks.account_version(1, &id(2)).unwrap();
    let tombstone_version = forks.write_account(1, id(2), None, v).unwrap();
    forks.freeze_bank(1, &H).unwrap();
    let report = forks.set_root(1).unwrap();
    assert_eq!(report.live_at_root, 1);
    assert_eq!(report.account_ids_removed, 1);
    assert_eq!(forks.index().account_id_count(), 1);
    // Recreating the pruned account gets a fresh, larger version:
    // pruning never causes version reuse.
    forks.new_bank(2, 1).unwrap();
    let recreated = forks.write_account(2, id(2), Some(acct(5)), None).unwrap();
    assert!(recreated > tombstone_version);
}

#[test]
fn bounds_max_banks_root_distance_accounts_and_data() {
    let mut cfg = config();
    cfg.max_banks = 2;
    cfg.max_root_distance_slots = 5;
    let mut forks = BankForks::genesis(cfg, 0, vec![(id(1), acct(10))], &H).unwrap();
    // Root distance bound: slot 6 is 6 from root 0.
    assert!(matches!(
        forks.new_bank(6, 0),
        Err(BankError::BoundExceeded {
            bound: "max_root_distance_slots",
            ..
        })
    ));
    forks.new_bank(1, 0).unwrap();
    // Bank count bound (genesis + bank 1 = 2 = max).
    forks.freeze_bank(1, &H).unwrap();
    assert!(matches!(
        forks.new_bank(2, 1),
        Err(BankError::BoundExceeded {
            bound: "max_banks",
            ..
        })
    ));
    // Rooting frees bank slots again.
    forks.set_root(1).unwrap();
    forks.new_bank(2, 1).unwrap();

    let mut cfg = config();
    cfg.max_accounts = 1;
    cfg.max_total_data_bytes = 10;
    let mut forks = BankForks::genesis(cfg, 0, vec![(id(1), acct(10))], &H).unwrap();
    forks.new_bank(1, 0).unwrap();
    assert!(matches!(
        forks.write_account(1, id(2), Some(acct(1)), None),
        Err(BankError::BoundExceeded {
            bound: "max_accounts",
            ..
        })
    ));
    assert!(matches!(
        forks.write_account(1, id(1), Some(acct_data(10, 11)), Some(1)),
        Err(BankError::BoundExceeded {
            bound: "max_total_data_bytes",
            ..
        })
    ));
    // Failed bound writes mutated nothing.
    assert_eq!(forks.get_account(1, &id(2)).unwrap(), None);
    assert_eq!(forks.bank(1).unwrap().total_data_bytes, 0);
    // Oversize account data is rejected outright.
    let huge = acct_data(10, MAX_ACCOUNT_DATA_BYTES + 1);
    assert!(matches!(
        forks.write_account(1, id(1), Some(huge), Some(1)),
        Err(BankError::AccountDataTooLarge { .. })
    ));
}

#[test]
fn rent_exempt_minimum_matches_legacy_parameters() {
    let rent = RentConfig::default();
    // (128 + 0) * 3_480 * 2 = 128 * 6_960: the post-SIMD-0194
    // default rate, so both formulations agree.
    assert_eq!(rent.rent_exempt_minimum(0).unwrap(), 890_880);
    assert_eq!(rent.rent_exempt_minimum(100).unwrap(), 228 * 6_960);
    assert!(rent.is_exempt(890_880, 0).unwrap());
    assert!(!rent.is_exempt(890_879, 0).unwrap());
    // Per-epoch due: ceil(128 * 3_480 / 182) = ceil(2447.47..).
    assert_eq!(rent.rent_due_per_epoch(0).unwrap(), 2_448);
    assert!(matches!(
        rent.rent_exempt_minimum(MAX_ACCOUNT_DATA_BYTES + 1),
        Err(BankError::AccountDataTooLarge { .. })
    ));
    // Overflow is an error, never a wrap or panic.
    let extreme = RentConfig {
        lamports_per_byte_year: u64::MAX,
        ..RentConfig::default()
    };
    assert_eq!(
        extreme.rent_exempt_minimum(0).unwrap_err(),
        BankError::Overflow
    );
}

#[test]
fn rent_collection_disabled_assesses_without_mutating() {
    let mut forks = seeded(); // acct1 exempt, acct2 below minimum
    // Slot 10 is epoch 1: genesis accounts (rent_epoch 0) first
    // owe rent when the epoch advances past their rent_epoch.
    forks.new_bank(10, 0).unwrap();
    let before_root = forks.state_root(10, &H).unwrap();
    let report = forks.collect_rent(10).unwrap();
    assert!(!report.collection_enabled);
    assert_eq!(report.assessed, 2);
    assert_eq!(report.exempt, 1);
    assert_eq!(report.charged_accounts, 1);
    assert_eq!(report.would_collect, 2_448);
    assert_eq!(report.lamports_collected, 0);
    assert_eq!(report.burned, 0);
    assert_eq!(report.distributable, 0);
    // Nothing moved: balances, versions, root, counters identical.
    assert_eq!(
        forks.get_account(10, &id(2)).unwrap().unwrap().1.lamports,
        500_000
    );
    assert_eq!(forks.account_version(10, &id(2)).unwrap(), Some(2));
    assert_eq!(forks.state_root(10, &H).unwrap(), before_root);
    assert_eq!(forks.bank(10).unwrap().rent_collected, 0);
}

#[test]
fn rent_collection_enabled_charges_burns_purges_and_is_idempotent() {
    let mut cfg = config();
    cfg.rent.collection_enabled = true;
    // acct1 exempt; acct2 owes 2_448; acct3 owes more than it has
    // (due 2_448 > 100) and is purged.
    let mut forks = BankForks::genesis(
        cfg,
        0,
        vec![
            (id(1), acct(1_000_000)),
            (id(2), acct(500_000)),
            (id(3), acct(100)),
        ],
        &H,
    )
    .unwrap();
    forks.new_bank(10, 0).unwrap(); // epoch 1
    let report = forks.collect_rent(10).unwrap();
    assert!(report.collection_enabled);
    assert_eq!(report.assessed, 3);
    assert_eq!(report.exempt, 1);
    assert_eq!(report.charged_accounts, 2);
    assert_eq!(report.purged_accounts, 1);
    assert_eq!(report.lamports_collected, 2_448 + 100);
    assert_eq!(report.would_collect, report.lamports_collected);
    // Conservation: collected == burned + distributable (50% burn,
    // floor).
    assert_eq!(report.burned, (2_548 * 50) / 100);
    assert_eq!(
        report.lamports_collected,
        report.burned + report.distributable
    );
    assert_eq!(
        forks.get_account(10, &id(2)).unwrap().unwrap().1.lamports,
        500_000 - 2_448
    );
    assert_eq!(forks.get_account(10, &id(3)).unwrap(), None);
    assert_eq!(forks.bank(10).unwrap().live_accounts, 2);
    assert_eq!(forks.bank(10).unwrap().capitalization, 1_500_100 - 2_548);
    assert_eq!(forks.bank(10).unwrap().rent_collected, 2_548);
    assert_eq!(forks.bank(10).unwrap().rent_burned, report.burned);
    assert_eq!(
        forks.bank(10).unwrap().rent_distributable,
        report.distributable
    );

    // Second collection in the same epoch charges nothing more.
    let again = forks.collect_rent(10).unwrap();
    assert_eq!(again.lamports_collected, 0);
    assert_eq!(again.charged_accounts, 0);
    assert_eq!(again.already_collected, 1); // acct2; acct3 purged
    assert_eq!(
        forks.get_account(10, &id(2)).unwrap().unwrap().1.lamports,
        500_000 - 2_448
    );

    // Next epoch (slot 20 with 10 slots/epoch) charges again.
    forks.freeze_bank(10, &H).unwrap();
    forks.new_bank(20, 10).unwrap();
    assert_eq!(forks.bank(20).unwrap().epoch, 2);
    let next = forks.collect_rent(20).unwrap();
    assert_eq!(next.epoch, 2);
    assert_eq!(next.lamports_collected, 2_448);
    assert_eq!(
        forks.get_account(20, &id(2)).unwrap().unwrap().1.lamports,
        500_000 - 2 * 2_448
    );
}

#[test]
fn rent_exempt_marker_and_frozen_bank_rules() {
    let mut cfg = config();
    cfg.rent.collection_enabled = true;
    let mut marked = acct(10); // far below exempt minimum
    marked.rent_epoch = RENT_EXEMPT_RENT_EPOCH;
    let mut forks = BankForks::genesis(cfg, 0, vec![(id(1), marked)], &H).unwrap();
    forks.new_bank(1, 0).unwrap();
    let report = forks.collect_rent(1).unwrap();
    assert_eq!(report.exempt, 1);
    assert_eq!(report.lamports_collected, 0);
    assert_eq!(
        forks.get_account(1, &id(1)).unwrap().unwrap().1.lamports,
        10
    );
    // Rent collection in a frozen bank is rejected.
    forks.freeze_bank(1, &H).unwrap();
    assert!(matches!(
        forks.collect_rent(1),
        Err(BankError::BankNotOpen { slot: 1, .. })
    ));
}

#[test]
fn snapshot_manifest_from_frozen_bank_roundtrips_and_verifies() {
    let mut forks = seeded();
    forks.new_bank(1, 0).unwrap();
    // Open bank cannot be snapshotted.
    assert_eq!(
        forks.snapshot_manifest(1, &H).unwrap_err(),
        BankError::BankNotFrozen { slot: 1 }
    );
    forks
        .write_account(1, id(3), Some(acct_data(42_000, 64)), None)
        .unwrap();
    forks.record_transactions(1, 7).unwrap();
    forks.freeze_bank(1, &H).unwrap();

    let manifest = forks.snapshot_manifest(1, &H).unwrap();
    assert_eq!(manifest.slot, 1);
    assert_eq!(manifest.parent_slot, Some(0));
    assert_eq!(manifest.account_count, 3);
    assert_eq!(manifest.total_lamports, 1_542_000);
    assert_eq!(manifest.total_data_bytes, 64);
    assert_eq!(
        manifest.state_root,
        forks.bank(1).unwrap().state_root.unwrap()
    );
    assert_eq!(
        manifest.bank_hash,
        forks.bank(1).unwrap().bank_hash.unwrap()
    );
    // Rows sorted by id, carrying versions and data hashes.
    let ids: Vec<AccountId> = manifest.accounts.iter().map(|row| row.id).collect();
    assert_eq!(ids, vec![id(1), id(2), id(3)]);
    assert_eq!(manifest.accounts[2].data_len, 64);
    manifest.verify_internal_consistency(&H).unwrap();
    assert_eq!(manifest.recomputed_state_root(&H), manifest.state_root);

    // Canonical encode/decode roundtrip; hash is stable.
    let encoded = manifest.encode();
    let decoded = SnapshotManifest::decode(&encoded).unwrap();
    assert_eq!(decoded, manifest);
    decoded.verify_internal_consistency(&H).unwrap();
    assert_eq!(decoded.manifest_hash(&H), manifest.manifest_hash(&H));
    assert_eq!(manifest.encode(), encoded);

    // Genesis manifest: no parent, rooted bank snapshots fine.
    let genesis_manifest = forks.snapshot_manifest(0, &H).unwrap();
    assert_eq!(genesis_manifest.parent_slot, None);
    assert_eq!(
        SnapshotManifest::decode(&genesis_manifest.encode()).unwrap(),
        genesis_manifest
    );
}

#[test]
fn snapshot_manifest_rejects_tampering_and_malformed_bytes() {
    let mut forks = seeded();
    forks.freeze_bank(0, &H).unwrap_err(); // genesis already frozen
    let manifest = forks.snapshot_manifest(0, &H).unwrap();
    let encoded = manifest.encode();

    // Truncation, trailing bytes, bad magic.
    assert!(SnapshotManifest::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(SnapshotManifest::decode(&trailing).is_err());
    let mut bad_magic = encoded.clone();
    bad_magic[0] ^= 0xff;
    assert!(SnapshotManifest::decode(&bad_magic).is_err());

    // Tampered balance: decodes, but verification catches it.
    let mut tampered = manifest.clone();
    tampered.accounts[0].lamports += 1;
    assert!(tampered.verify_internal_consistency(&H).is_err());
    // Tampered total only.
    let mut tampered = manifest.clone();
    tampered.total_lamports += 1;
    assert!(tampered.verify_internal_consistency(&H).is_err());
    // Reordered rows.
    let mut tampered = manifest.clone();
    tampered.accounts.swap(0, 1);
    assert!(tampered.verify_internal_consistency(&H).is_err());
    // Wrong state root.
    let mut tampered = manifest.clone();
    tampered.state_root = [9; 32];
    assert!(tampered.verify_internal_consistency(&H).is_err());
    // Byte flip inside a row's lamports: decode succeeds,
    // verify fails (root/total no longer match).
    let mut flipped = encoded.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01; // inside last row's data hash
    let decoded = SnapshotManifest::decode(&flipped).unwrap();
    assert!(decoded.verify_internal_consistency(&H).is_err());
}

#[test]
fn full_devnet_style_flow_genesis_to_rooted_snapshot() {
    // Genesis -> bank -> writes + rent -> freeze -> root -> prune
    // -> snapshot -> child bank continues from rooted state.
    let mut cfg = config();
    cfg.rent.collection_enabled = true;
    let mut forks = BankForks::genesis(
        cfg,
        0,
        vec![(id(1), acct(2_000_000)), (id(2), acct(500_000))],
        &H,
    )
    .unwrap();
    forks.new_bank(10, 0).unwrap(); // epoch 1
    let v1 = forks.account_version(10, &id(1)).unwrap();
    forks
        .write_account(10, id(1), Some(acct(1_900_000)), v1)
        .unwrap();
    forks
        .write_account(10, id(3), Some(acct(100_000)), None)
        .unwrap();
    // Creation-epoch normalization: acct3's rent clock starts now.
    assert_eq!(
        forks.get_account(10, &id(3)).unwrap().unwrap().1.rent_epoch,
        1
    );
    let rent = forks.collect_rent(10).unwrap();
    // Only acct2 (genesis, rent_epoch 0) owes 2_448 this epoch;
    // acct3 was created this epoch and is not charged yet.
    assert_eq!(rent.lamports_collected, 2_448);
    assert_eq!(rent.already_collected, 1);
    forks.record_transactions(10, 2).unwrap();
    let hash = forks.freeze_bank(10, &H).unwrap();
    let prune = forks.set_root(10).unwrap();
    assert_eq!(prune.live_at_root, 3);
    assert_eq!(forks.index().entry_count(), 3);

    let manifest = forks.snapshot_manifest(10, &H).unwrap();
    assert_eq!(manifest.bank_hash, hash);
    assert_eq!(manifest.account_count, 3);
    assert_eq!(
        manifest.total_lamports,
        1_900_000 + (500_000 - 2_448) + 100_000
    );
    manifest.verify_internal_consistency(&H).unwrap();

    forks.new_bank(11, 10).unwrap();
    assert_eq!(
        forks.get_account(11, &id(3)).unwrap().unwrap().1.lamports,
        100_000
    );
    assert_eq!(forks.bank(11).unwrap().parent_bank_hash, hash);
}
