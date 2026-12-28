//! Transaction account-access metadata derivation.
//!
//! This module turns a [`Transaction`] into the canonical set of accounts it
//! touches, split into reads and writes. It is pure and deterministic: the
//! same transaction always yields the same output, regardless of the order
//! or repetition of accounts inside the transaction.
//!
//! Rules (see `CONTRACT.md`):
//!
//! - The fee payer is always writable (it is charged the fee and its nonce
//!   advances), even when the transaction has no transfers and declares no
//!   other accounts.
//! - Both parties of every transfer (`from` and `to`) are writable.
//! - Every account in `write_accounts` is writable.
//! - Every account in `read_accounts` is read-only, unless it is also
//!   writable for one of the reasons above.
//! - Duplicates collapse to a single entry; writable wins over read-only.
//! - Output is sorted by account id bytes, so it never depends on input
//!   ordering or hash iteration order.
//!
//! Derivation performs no validation: amounts, balances, nonces, duplicate
//! transaction ids, self-transfers, and unknown accounts are execution
//! concerns, not metadata concerns. A self-transfer, for example, simply
//! contributes its single account as writable.

use std::collections::BTreeMap;

use crate::types::{AccountAccess, AccountId, Transaction, TxMetadata};

/// Record `account` in `accesses`, keeping writable if it was already
/// recorded as writable. This is what makes writable win over read-only
/// regardless of the order accounts are visited in.
fn mark(accesses: &mut BTreeMap<AccountId, bool>, account: AccountId, writable: bool) {
    let entry = accesses.entry(account).or_insert(false);
    *entry = *entry || writable;
}

/// Derive the canonical, deduplicated account accesses for `tx`.
///
/// The fee payer, both parties of every transfer, and every account in
/// `write_accounts` are writable. Accounts in `read_accounts` are read-only
/// unless also writable for one of those reasons. The result contains each
/// touched account exactly once, sorted ascending by account id bytes.
pub fn derive_accesses(tx: &Transaction) -> Vec<AccountAccess> {
    // BTreeMap iteration is in sorted key order, so collecting from it
    // gives deterministic sorted output with duplicates already collapsed.
    let mut accesses: BTreeMap<AccountId, bool> = BTreeMap::new();

    mark(&mut accesses, tx.fee_payer, true);

    for transfer in &tx.transfers {
        mark(&mut accesses, transfer.from, true);
        mark(&mut accesses, transfer.to, true);
    }

    for account in &tx.write_accounts {
        mark(&mut accesses, *account, true);
    }

    for account in &tx.read_accounts {
        mark(&mut accesses, *account, false);
    }

    accesses
        .into_iter()
        .map(|(account, writable)| AccountAccess { account, writable })
        .collect()
}

/// Derive [`TxMetadata`] for each transaction in `txs`.
///
/// Metadata is produced in slice order: `tx_index` is the transaction's
/// position in `txs`, and `id`, `seq`, and `compute_units` are preserved
/// from the transaction. `reads` and `writes` partition the transaction's
/// accesses (see [`derive_accesses`]): each is sorted ascending by account
/// id bytes with duplicates removed, an account that is both read and
/// written appears only in `writes`, and no account appears in both lists.
/// An empty input slice yields an empty vector.
pub fn derive_metadata(txs: &[Transaction]) -> Vec<TxMetadata> {
    txs.iter()
        .enumerate()
        .map(|(tx_index, tx)| {
            let mut reads = Vec::new();
            let mut writes = Vec::new();
            // derive_accesses is already sorted and deduplicated, so both
            // partitions inherit sorted, deduplicated order.
            for access in derive_accesses(tx) {
                if access.writable {
                    writes.push(access.account);
                } else {
                    reads.push(access.account);
                }
            }
            TxMetadata {
                tx_index,
                id: tx.id,
                seq: tx.seq,
                reads,
                writes,
                compute_units: tx.compute_units,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Transfer;

    /// Distinct test account id from a single seed byte. Byte order of the
    /// seed matches sorted order of the ids, which keeps expectations easy
    /// to read: `acct(1) < acct(2) < ...`.
    fn acct(seed: u8) -> AccountId {
        [seed; 32]
    }

    fn transfer(from: u8, to: u8) -> Transfer {
        Transfer {
            from: acct(from),
            to: acct(to),
            lamports: 1,
        }
    }

    /// Transaction with the given fee payer and otherwise empty fields.
    /// Tests fill in only the fields they exercise.
    fn tx(fee_payer: u8) -> Transaction {
        Transaction {
            id: acct(0xAA),
            seq: 0,
            fee_payer: acct(fee_payer),
            fee: 0,
            nonce: 0,
            recent_blockhash: [0; 32],
            transfers: Vec::new(),
            read_accounts: Vec::new(),
            write_accounts: Vec::new(),
            compute_units: 0,
        }
    }

    /// Accesses as plain `(account, writable)` pairs for comparison.
    fn pairs(accesses: &[AccountAccess]) -> Vec<(AccountId, bool)> {
        accesses.iter().map(|a| (a.account, a.writable)).collect()
    }

    #[test]
    fn empty_tx_has_only_writable_fee_payer() {
        // No transfers, no declared read/write accounts: the fee payer is
        // still touched, and writable, because the fee and nonce apply.
        let accesses = derive_accesses(&tx(7));
        assert_eq!(pairs(&accesses), vec![(acct(7), true)]);
    }

    #[test]
    fn fee_payer_is_writable_even_if_also_read() {
        let mut t = tx(3);
        t.read_accounts = vec![acct(3)];
        assert_eq!(pairs(&derive_accesses(&t)), vec![(acct(3), true)]);
    }

    #[test]
    fn transfer_parties_are_writable() {
        let mut t = tx(1);
        t.transfers = vec![transfer(2, 3)];
        assert_eq!(
            pairs(&derive_accesses(&t)),
            vec![(acct(1), true), (acct(2), true), (acct(3), true)]
        );
    }

    #[test]
    fn transfer_parties_writable_even_if_also_read() {
        let mut t = tx(1);
        t.transfers = vec![transfer(2, 3)];
        t.read_accounts = vec![acct(2), acct(3)];
        assert_eq!(
            pairs(&derive_accesses(&t)),
            vec![(acct(1), true), (acct(2), true), (acct(3), true)]
        );
    }

    #[test]
    fn fee_payer_as_transfer_party_appears_once() {
        let mut as_sender = tx(1);
        as_sender.transfers = vec![transfer(1, 2)];
        assert_eq!(
            pairs(&derive_accesses(&as_sender)),
            vec![(acct(1), true), (acct(2), true)]
        );

        let mut as_recipient = tx(1);
        as_recipient.transfers = vec![transfer(2, 1)];
        assert_eq!(
            pairs(&derive_accesses(&as_recipient)),
            vec![(acct(1), true), (acct(2), true)]
        );
    }

    #[test]
    fn self_transfer_contributes_one_writable_account() {
        // Metadata does not validate; a self-transfer is one writable entry.
        let mut t = tx(1);
        t.transfers = vec![transfer(5, 5)];
        assert_eq!(
            pairs(&derive_accesses(&t)),
            vec![(acct(1), true), (acct(5), true)]
        );
    }

    #[test]
    fn read_accounts_are_read_only() {
        let mut t = tx(1);
        t.read_accounts = vec![acct(2), acct(3)];
        assert_eq!(
            pairs(&derive_accesses(&t)),
            vec![(acct(1), true), (acct(2), false), (acct(3), false)]
        );
    }

    #[test]
    fn write_accounts_are_writable() {
        let mut t = tx(1);
        t.write_accounts = vec![acct(2), acct(3)];
        assert_eq!(
            pairs(&derive_accesses(&t)),
            vec![(acct(1), true), (acct(2), true), (acct(3), true)]
        );
    }

    #[test]
    fn read_write_overlap_writable_wins() {
        let mut t = tx(1);
        t.read_accounts = vec![acct(2), acct(4)];
        t.write_accounts = vec![acct(2), acct(3)];
        assert_eq!(
            pairs(&derive_accesses(&t)),
            vec![
                (acct(1), true),
                (acct(2), true),
                (acct(3), true),
                (acct(4), false),
            ]
        );
    }

    #[test]
    fn duplicates_collapse_everywhere() {
        let mut t = tx(1);
        // Repeated transfer, shared parties across transfers, and repeated
        // declared accounts, including the fee payer in both lists.
        t.transfers = vec![transfer(2, 3), transfer(2, 3), transfer(3, 2)];
        t.read_accounts = vec![acct(4), acct(4), acct(1), acct(2)];
        t.write_accounts = vec![acct(5), acct(5), acct(1)];
        assert_eq!(
            pairs(&derive_accesses(&t)),
            vec![
                (acct(1), true),
                (acct(2), true),
                (acct(3), true),
                (acct(4), false),
                (acct(5), true),
            ]
        );
    }

    #[test]
    fn output_sorted_regardless_of_input_order() {
        let mut t = tx(9);
        t.transfers = vec![transfer(8, 2)];
        t.read_accounts = vec![acct(7), acct(3), acct(5)];
        t.write_accounts = vec![acct(6), acct(4)];
        let accesses = derive_accesses(&t);
        assert_eq!(
            pairs(&accesses),
            vec![
                (acct(2), true),
                (acct(3), false),
                (acct(4), true),
                (acct(5), false),
                (acct(6), true),
                (acct(7), false),
                (acct(8), true),
                (acct(9), true),
            ]
        );
        // Explicitly: strictly ascending, so sorted with no duplicates.
        assert!(accesses.windows(2).all(|w| w[0].account < w[1].account));
    }

    #[test]
    fn sorted_by_full_account_bytes_not_just_first_byte() {
        // Accounts sharing a prefix must order by the later bytes.
        let mut low = [7u8; 32];
        low[31] = 1;
        let mut high = [7u8; 32];
        high[31] = 2;
        let mut t = tx(1);
        t.read_accounts = vec![high, low];
        assert_eq!(
            pairs(&derive_accesses(&t)),
            vec![(acct(1), true), (low, false), (high, false)]
        );
    }

    #[test]
    fn deterministic_across_input_permutations_and_repeated_calls() {
        let mut a = tx(1);
        a.transfers = vec![transfer(2, 3), transfer(4, 5)];
        a.read_accounts = vec![acct(6), acct(7), acct(2)];
        a.write_accounts = vec![acct(8), acct(6)];

        // Same accounts, every list in a different order, extra duplicates.
        let mut b = tx(1);
        b.transfers = vec![transfer(4, 5), transfer(2, 3), transfer(2, 3)];
        b.read_accounts = vec![acct(2), acct(7), acct(6), acct(6)];
        b.write_accounts = vec![acct(6), acct(8), acct(8)];

        let first = pairs(&derive_accesses(&a));
        assert_eq!(first, pairs(&derive_accesses(&a)));
        assert_eq!(first, pairs(&derive_accesses(&b)));
    }

    #[test]
    fn metadata_of_empty_slice_is_empty() {
        assert!(derive_metadata(&[]).is_empty());
    }

    #[test]
    fn metadata_of_empty_tx_writes_fee_payer_only() {
        let meta = derive_metadata(&[tx(7)]);
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].tx_index, 0);
        assert!(meta[0].reads.is_empty());
        assert_eq!(meta[0].writes, vec![acct(7)]);
    }

    #[test]
    fn metadata_partitions_reads_and_writes_with_write_winning() {
        let mut t = tx(1);
        t.transfers = vec![transfer(2, 3)];
        t.read_accounts = vec![acct(3), acct(4), acct(6)];
        t.write_accounts = vec![acct(5), acct(6)];
        let meta = derive_metadata(&[t]);
        // acct(3): transfer recipient, also read -> write only.
        // acct(6): read and written -> write only.
        assert_eq!(meta[0].reads, vec![acct(4)]);
        assert_eq!(
            meta[0].writes,
            vec![acct(1), acct(2), acct(3), acct(5), acct(6)]
        );
        // Disjointness: no account in both lists.
        assert!(meta[0].reads.iter().all(|r| !meta[0].writes.contains(r)));
    }

    #[test]
    fn metadata_reads_and_writes_sorted_and_deduped() {
        let mut t = tx(10);
        t.read_accounts = vec![acct(9), acct(2), acct(9), acct(4)];
        t.write_accounts = vec![acct(8), acct(3), acct(8)];
        let meta = derive_metadata(&[t]);
        assert_eq!(meta[0].reads, vec![acct(2), acct(4), acct(9)]);
        assert_eq!(meta[0].writes, vec![acct(3), acct(8), acct(10)]);
    }

    #[test]
    fn metadata_preserves_index_id_seq_and_compute_units_in_slice_order() {
        // Slice order is preserved as given; seq is copied, not re-sorted.
        let mut first = tx(1);
        first.id = acct(0xB1);
        first.seq = 42;
        first.compute_units = 200_000;
        let mut second = tx(2);
        second.id = acct(0xB2);
        second.seq = 7;
        second.compute_units = 0;
        let mut third = tx(3);
        third.id = acct(0xB3);
        third.seq = 42;
        third.compute_units = u64::MAX;

        let meta = derive_metadata(&[first, second, third]);
        assert_eq!(meta.len(), 3);

        assert_eq!(meta[0].tx_index, 0);
        assert_eq!(meta[0].id, acct(0xB1));
        assert_eq!(meta[0].seq, 42);
        assert_eq!(meta[0].compute_units, 200_000);

        assert_eq!(meta[1].tx_index, 1);
        assert_eq!(meta[1].id, acct(0xB2));
        assert_eq!(meta[1].seq, 7);
        assert_eq!(meta[1].compute_units, 0);

        assert_eq!(meta[2].tx_index, 2);
        assert_eq!(meta[2].id, acct(0xB3));
        assert_eq!(meta[2].seq, 42);
        assert_eq!(meta[2].compute_units, u64::MAX);
    }

    #[test]
    fn metadata_is_per_transaction_independent() {
        // The same account can be read-only in one transaction and writable
        // in another; derivation of one must not leak into the other.
        let mut reader = tx(1);
        reader.read_accounts = vec![acct(9)];
        let mut writer = tx(2);
        writer.write_accounts = vec![acct(9)];

        let meta = derive_metadata(&[reader, writer]);
        assert_eq!(meta[0].reads, vec![acct(9)]);
        assert_eq!(meta[0].writes, vec![acct(1)]);
        assert!(meta[1].reads.is_empty());
        assert_eq!(meta[1].writes, vec![acct(2), acct(9)]);
    }

    #[test]
    fn metadata_union_matches_derive_accesses() {
        let mut t = tx(1);
        t.transfers = vec![transfer(2, 3), transfer(3, 4)];
        t.read_accounts = vec![acct(4), acct(5)];
        t.write_accounts = vec![acct(6), acct(5)];

        let accesses = pairs(&derive_accesses(&t));
        let meta = derive_metadata(&[t]);
        let mut union: Vec<(AccountId, bool)> = meta[0]
            .reads
            .iter()
            .map(|a| (*a, false))
            .chain(meta[0].writes.iter().map(|a| (*a, true)))
            .collect();
        union.sort();
        assert_eq!(union, accesses);
    }
}
