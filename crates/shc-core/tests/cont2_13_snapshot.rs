//! Snapshot/bank: root, rollback, and corruption
//! gates in `bank_accounts`.
//!
//! Gaps pinned here:
//!
//! 1. Rollback was the one irreversible transition with no
//!    corruption gate at all: `set_root` proved the target's
//!    totals against the index and `set_root_verified` proved its
//!    stored state root/bank hash, but `rollback_to` /
//!    `rollback_to_parent` discarded descendant/fork history
//!    checking nothing about the bank being returned to. Plain
//!    rollback now proves the target/parent totals before
//!    discarding, and `rollback_to_verified` /
//!    `rollback_to_parent_verified` prove the stored root/bank
//!    hash first (mirroring `set_root_verified`), so a
//!    totals-preserving corruption — simulated here by a hasher
//!    that is not the one the bank froze under, which makes the
//!    recomputed root disagree with the stored commitment —
//!    fails with nothing removed instead of discarding good
//!    history and landing on an inconsistent bank.
//! 2. Snapshot-manifest row `version` tokens are bound by
//!    neither the state root (excluded by design) nor
//!    the bank hash, so a manifest with permuted or
//!    inflated-but-capped versions passed trusted-bank-hash
//!    verification and restored with corrupted
//!    optimistic-concurrency tokens. `restore_from_snapshot_pinned`
//!    additionally requires the caller-pinned `manifest_hash`
//!    (which binds the full canonical encoding, versions
//!    included) and refuses such tampering before construction;
//!    the honest manifest restores with versions exact.
//!
//! Test hasher is deterministic FNV-1a expansion binding domain,
//! every part (length-prefixed), and a seed byte selecting the
//! commitment scheme; not cryptographic. `H1` is the scheme banks
//! freeze under, `H2` a different scheme whose recomputed roots
//! must never match `H1` commitments.

use shc_core::bank_accounts::{
    Account, BankConfig, BankError, BankForks, BankHasher, BankStatus, Hash32, SnapshotManifest,
};

struct SeededHasher(u8);
impl BankHasher for SeededHasher {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> Hash32 {
        let mut out = [0u8; 32];
        for lane in 0..4u64 {
            let mut hash: u64 =
                0xcbf2_9ce4_8422_2325 ^ lane.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ self.0 as u64;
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
const H1: SeededHasher = SeededHasher(1);
const H2: SeededHasher = SeededHasher(2);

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
fn acct(lamports: u64, data_len: usize, fill: u8) -> Account {
    let mut account = Account::system(lamports);
    account.data = vec![fill; data_len];
    account
}

/// Genesis 0 (two accounts) -> frozen bank 1 (acct1 rewritten) ->
/// open descendant bank 2 (acct1 rewritten again) plus frozen fork
/// bank 3 on genesis. Root is still 0.
fn forked() -> BankForks {
    let mut forks = BankForks::genesis(
        config(),
        0,
        vec![(id(1), acct(2_000_000, 4, 7)), (id(2), acct(500_000, 0, 0))],
        &H1,
    )
    .unwrap();
    forks.new_bank(1, 0).unwrap();
    let version = forks.account_version(1, &id(1)).unwrap();
    forks
        .write_account(1, id(1), Some(acct(1_500_000, 4, 7)), version)
        .unwrap();
    forks.freeze_bank(1, &H1).unwrap();
    forks.new_bank(2, 1).unwrap();
    let version = forks.account_version(2, &id(1)).unwrap();
    forks
        .write_account(2, id(1), Some(acct(1_000_000, 4, 9)), version)
        .unwrap();
    forks.new_bank(3, 0).unwrap();
    forks.freeze_bank(3, &H1).unwrap();
    forks
}

#[test]
fn rollback_verified_refuses_root_mismatch_and_discards_nothing() {
    let mut forks = forked();
    let entries_before = forks.index().entry_count();
    assert_eq!(forks.bank_slots(), vec![0, 1, 2, 3]);

    // Wrong commitment scheme: the target's recomputed root cannot
    // match its stored root, so rollback must refuse and keep
    // every bank/entry it would have discarded.
    assert_eq!(
        forks.rollback_to_verified(1, &H2),
        Err(BankError::InconsistentState { slot: 1 })
    );
    assert_eq!(forks.bank_slots(), vec![0, 1, 2, 3]);
    assert_eq!(forks.index().entry_count(), entries_before);
    assert_eq!(forks.root_slot(), 0);
    // Descendant state is still exactly there.
    assert_eq!(
        forks.get_account(2, &id(1)).unwrap().unwrap().1.lamports,
        1_000_000
    );

    // Same for the parent-gated form (parent of bank 2 is bank 1).
    assert_eq!(
        forks.rollback_to_parent_verified(2, &H2),
        Err(BankError::InconsistentState { slot: 1 })
    );
    assert_eq!(forks.bank_slots(), vec![0, 1, 2, 3]);
    assert_eq!(forks.index().entry_count(), entries_before);

    // Error semantics are preserved ahead of the root proof: an
    // open target is InvalidRollbackTarget even under H2, and the
    // rooted bank cannot be rolled back to its parent.
    assert_eq!(
        forks.rollback_to_verified(2, &H2),
        Err(BankError::InvalidRollbackTarget { slot: 2 })
    );
    assert_eq!(
        forks.rollback_to_parent_verified(0, &H1),
        Err(BankError::RollbackOfRooted { slot: 0 })
    );
    assert_eq!(forks.bank_slots(), vec![0, 1, 2, 3]);

    // Correct scheme: rollback_to_verified discards everything
    // above the target (descendant 2 and fork 3), target exact.
    let report = forks.rollback_to_verified(1, &H1).unwrap();
    assert_eq!(report.target_slot, 1);
    assert_eq!(report.banks_removed, 2);
    assert_eq!(forks.bank_slots(), vec![0, 1]);
    assert_eq!(
        forks.get_account(1, &id(1)).unwrap().unwrap().1.lamports,
        1_500_000
    );
    assert_eq!(forks.root_slot(), 0);
}

#[test]
fn rollback_to_parent_verified_then_plain_rollback_still_work() {
    let mut forks = forked();
    // Verified parent rollback removes only bank 2's subtree; the
    // fork bank 3 is untouched.
    let report = forks.rollback_to_parent_verified(2, &H1).unwrap();
    assert_eq!(report.target_slot, 1);
    assert_eq!(report.banks_removed, 1);
    assert_eq!(forks.bank_slots(), vec![0, 1, 3]);
    assert_eq!(
        forks.get_account(1, &id(1)).unwrap().unwrap().1.lamports,
        1_500_000
    );

    // Plain rollback (now totals-gated) still rolls the fork back
    // to genesis exactly.
    let report = forks.rollback_to_parent(3).unwrap();
    assert_eq!(report.target_slot, 0);
    assert_eq!(forks.bank_slots(), vec![0, 1]);
    assert_eq!(
        forks.get_account(0, &id(1)).unwrap().unwrap().1.lamports,
        2_000_000
    );
}

#[test]
fn set_root_verified_refuses_root_mismatch_and_prunes_nothing() {
    let mut forks = forked();
    let entries_before = forks.index().entry_count();
    assert_eq!(
        forks.set_root_verified(1, &H2),
        Err(BankError::InconsistentState { slot: 1 })
    );
    // Nothing pruned, root unmoved, fork/descendant retained.
    assert_eq!(forks.root_slot(), 0);
    assert_eq!(forks.bank_slots(), vec![0, 1, 2, 3]);
    assert_eq!(forks.index().entry_count(), entries_before);

    // Correct scheme roots and prunes the losing fork; the open
    // descendant survives and still sees the rooted state.
    let report = forks.set_root_verified(1, &H1).unwrap();
    assert_eq!(report.old_root, 0);
    assert_eq!(report.new_root, 1);
    assert_eq!(forks.bank_slots(), vec![1, 2]);
    assert_eq!(forks.bank(1).unwrap().status, BankStatus::Rooted);
    assert_eq!(
        forks.get_account(2, &id(1)).unwrap().unwrap().1.lamports,
        1_000_000
    );
}

/// Frozen bank 1 manifest + the account data a snapshot store
/// would persist alongside it.
type ManifestAndData = (SnapshotManifest, Vec<([u8; 32], Vec<u8>)>);
fn manifest_and_data() -> ManifestAndData {
    let forks = forked();
    let manifest = forks.snapshot_manifest(1, &H1).unwrap();
    let data = forks
        .live_accounts(1)
        .unwrap()
        .into_iter()
        .map(|(account_id, _, account)| (account_id, account.data.clone()))
        .collect();
    (manifest, data)
}

#[test]
fn pinned_restore_refuses_version_tamper_that_bank_hash_cannot_see() {
    let (manifest, data) = manifest_and_data();
    let trusted_bank_hash = manifest.bank_hash;
    let pinned_manifest_hash = manifest.manifest_hash(&H1);
    assert_eq!(manifest.accounts.len(), 2);
    assert_ne!(manifest.accounts[0].version, manifest.accounts[1].version);

    // Permuted version tokens: totals, state root, and bank hash
    // are all unchanged, so trusted-bank-hash verification alone
    // cannot see this corruption...
    let mut permuted = manifest.clone();
    let (first, second) = (permuted.accounts[0].version, permuted.accounts[1].version);
    permuted.accounts[0].version = second;
    permuted.accounts[1].version = first;
    assert_ne!(permuted.accounts[0].version, manifest.accounts[0].version);
    permuted
        .verify_against_trusted_bank_hash(&H1, &trusted_bank_hash)
        .unwrap();
    // ...but the pinned manifest hash refuses it.
    assert_eq!(
        BankForks::restore_from_snapshot_pinned(
            config(),
            &permuted,
            data.clone(),
            &trusted_bank_hash,
            &pinned_manifest_hash,
            &H1,
        )
        .unwrap_err(),
        BankError::ManifestInvalid("manifest hash does not match pinned manifest hash")
    );

    // Inflated-but-capped version: same story.
    let mut inflated = manifest.clone();
    inflated.accounts[0].version += 1_000;
    inflated
        .verify_against_trusted_bank_hash(&H1, &trusted_bank_hash)
        .unwrap();
    assert!(
        BankForks::restore_from_snapshot_pinned(
            config(),
            &inflated,
            data.clone(),
            &trusted_bank_hash,
            &pinned_manifest_hash,
            &H1,
        )
        .is_err()
    );

    // A zero pin is never a genuine pin and must not degrade the
    // gate to the unpinned restore.
    assert!(
        BankForks::restore_from_snapshot_pinned(
            config(),
            &manifest,
            data.clone(),
            &trusted_bank_hash,
            &[0; 32],
            &H1,
        )
        .is_err()
    );

    // Honest manifest under its pin restores rooted, versions and
    // lamports exact, and re-exports byte-for-byte.
    let restored = BankForks::restore_from_snapshot_pinned(
        config(),
        &manifest,
        data,
        &trusted_bank_hash,
        &pinned_manifest_hash,
        &H1,
    )
    .unwrap();
    assert_eq!(restored.root_slot(), 1);
    assert_eq!(restored.bank(1).unwrap().status, BankStatus::Rooted);
    for row in &manifest.accounts {
        assert_eq!(
            restored.account_version(1, &row.id).unwrap(),
            Some(row.version)
        );
    }
    assert_eq!(restored.snapshot_manifest(1, &H1).unwrap(), manifest);
}
