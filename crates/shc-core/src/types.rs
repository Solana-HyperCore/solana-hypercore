//! Core data types shared by every shc-core module.
//!
//! Identifiers are fixed 32-byte arrays. [`account_id`] and [`tx_id`] are
//! deterministic, domain-separated derivations for tests and synthetic
//! workloads only: they are not keys, carry no authorization, and must
//! never be treated as proof of ownership.

use crate::hash::hash_domain;
use std::fmt;

/// A 32-byte account identifier.
pub type AccountId = [u8; 32];

/// A 32-byte transaction identifier.
pub type TxId = [u8; 32];

/// One account access declared or derived for a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountAccess {
    pub account: AccountId,
    pub writable: bool,
}

/// A single lamport transfer inside a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Transfer {
    pub from: AccountId,
    pub to: AccountId,
    pub lamports: u64,
}

/// A transaction in canonical form. Internal,
/// signature-free representation — trusted input only (see
/// `exec::TrustedTransaction`); construction proves no authorization.
///
/// `seq` is the canonical ordering key: execution semantics are defined
/// by ascending `seq`, regardless of the order transactions are handed
/// to the engine. `transfers`, `read_accounts`, and `write_accounts`
/// keep their given order; derivation of accesses/metadata (sorting and
/// deduplication) lives in the metadata module, not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub id: TxId,
    pub seq: u64,
    pub fee_payer: AccountId,
    pub fee: u64,
    pub nonce: u64,
    pub recent_blockhash: [u8; 32],
    pub transfers: Vec<Transfer>,
    pub read_accounts: Vec<AccountId>,
    pub write_accounts: Vec<AccountId>,
    pub compute_units: u64,
}

/// Scheduling metadata derived from a transaction: the deduplicated,
/// sorted read/write account sets plus its position and ordering key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxMetadata {
    pub tx_index: usize,
    pub id: TxId,
    pub seq: u64,
    pub reads: Vec<AccountId>,
    pub writes: Vec<AccountId>,
    pub compute_units: u64,
}

/// Why a transaction failed. The variants are exhaustive for the simple
/// execution semantics in this crate; see the exec module for exactly
/// when each one is produced and whether a fee is charged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxError {
    /// The transaction id was already seen.
    Duplicate,
    /// The fee payer account does not exist.
    UnknownFeePayer,
    /// The transaction nonce does not match the fee payer's nonce.
    InvalidNonce { expected: u64, got: u64 },
    /// The fee payer cannot cover the fee.
    InsufficientForFee,
    /// A transfer source cannot cover the transfer amount.
    InsufficientFunds,
    /// A checked arithmetic operation overflowed.
    Overflow,
    /// A referenced account does not exist.
    UnknownAccount,
    /// A transfer amount was zero.
    ZeroAmount,
    /// A transfer's source and destination are the same account.
    SelfTransfer,
    /// Fee payer or transfer source is not system-owned; synthetic
    /// transfers may only debit system-owned accounts.
    InvalidOwner,
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxError::Duplicate => write!(f, "duplicate transaction"),
            TxError::UnknownFeePayer => write!(f, "unknown fee payer"),
            TxError::InvalidNonce { expected, got } => {
                write!(f, "invalid nonce: expected {expected}, got {got}")
            }
            TxError::InsufficientForFee => write!(f, "insufficient lamports for fee"),
            TxError::InsufficientFunds => write!(f, "insufficient funds for transfer"),
            TxError::Overflow => write!(f, "arithmetic overflow"),
            TxError::UnknownAccount => write!(f, "unknown account"),
            TxError::ZeroAmount => write!(f, "zero transfer amount"),
            TxError::SelfTransfer => write!(f, "self transfer"),
            TxError::InvalidOwner => write!(f, "account is not system-owned"),
        }
    }
}

impl std::error::Error for TxError {}

/// The recorded result of executing one transaction.
///
/// `success` is true exactly when `error` is `None`. `fee_charged` is
/// what was actually taken from the fee payer, which may be zero on
/// early failures even when the transaction declared a fee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOutcome {
    pub id: TxId,
    pub seq: u64,
    pub success: bool,
    pub error: Option<TxError>,
    pub fee_charged: u64,
    pub compute_units: u64,
}

/// Deterministic account id for a seed, for tests and synthetic
/// workloads. Domain-separated from [`tx_id`] via SHA-256; the same
/// seed always yields the same id, and account/tx ids for the same seed
/// differ. Not a key and not authorization material.
pub fn account_id(seed: u64) -> AccountId {
    hash_domain(b"shc/account-id/v1", &[&seed.to_be_bytes()])
}

/// Deterministic transaction id for a seed, for tests and synthetic
/// workloads. Domain-separated from [`account_id`] via SHA-256; the same
/// seed always yields the same id, and account/tx ids for the same seed
/// differ. Not a signature and not authorization material.
pub fn tx_id(seed: u64) -> TxId {
    hash_domain(b"shc/tx-id/v1", &[&seed.to_be_bytes()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_deterministic() {
        assert_eq!(account_id(42), account_id(42));
        assert_eq!(tx_id(42), tx_id(42));
        assert_eq!(account_id(0), account_id(0));
        assert_eq!(tx_id(u64::MAX), tx_id(u64::MAX));
    }

    #[test]
    fn ids_differ_across_seeds() {
        let accounts: HashSet<AccountId> = (0..1000).map(account_id).collect();
        assert_eq!(accounts.len(), 1000);
        let txs: HashSet<TxId> = (0..1000).map(tx_id).collect();
        assert_eq!(txs.len(), 1000);
        assert_ne!(account_id(1), account_id(2));
        assert_ne!(tx_id(1), tx_id(2));
    }

    #[test]
    fn account_and_tx_ids_are_domain_separated() {
        for seed in [0u64, 1, 42, u64::MAX] {
            assert_ne!(account_id(seed), tx_id(seed), "seed {seed}");
        }
    }

    #[test]
    fn derived_ids_are_not_zero() {
        // [0; 32] is used elsewhere as the system/zero owner marker, so
        // derived ids must not collide with it for ordinary seeds.
        for seed in 0..100u64 {
            assert_ne!(account_id(seed), [0u8; 32]);
            assert_ne!(tx_id(seed), [0u8; 32]);
        }
    }

    #[test]
    fn tx_error_display_is_descriptive() {
        let cases = [
            (TxError::Duplicate, "duplicate transaction"),
            (TxError::UnknownFeePayer, "unknown fee payer"),
            (
                TxError::InvalidNonce {
                    expected: 3,
                    got: 5,
                },
                "invalid nonce: expected 3, got 5",
            ),
            (TxError::InsufficientForFee, "insufficient lamports for fee"),
            (
                TxError::InsufficientFunds,
                "insufficient funds for transfer",
            ),
            (TxError::Overflow, "arithmetic overflow"),
            (TxError::UnknownAccount, "unknown account"),
            (TxError::ZeroAmount, "zero transfer amount"),
            (TxError::SelfTransfer, "self transfer"),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn tx_error_implements_std_error() {
        let error: Box<dyn std::error::Error> = Box::new(TxError::Duplicate);
        assert_eq!(error.to_string(), "duplicate transaction");
    }

    #[test]
    fn structs_clone_and_compare_by_value() {
        let tx = Transaction {
            id: tx_id(1),
            seq: 7,
            fee_payer: account_id(1),
            fee: 5000,
            nonce: 2,
            recent_blockhash: [9u8; 32],
            transfers: vec![Transfer {
                from: account_id(1),
                to: account_id(2),
                lamports: 100,
            }],
            read_accounts: vec![account_id(3)],
            write_accounts: vec![account_id(4)],
            compute_units: 200_000,
        };
        assert_eq!(tx.clone(), tx);
        let mut changed = tx.clone();
        changed.fee += 1;
        assert_ne!(changed, tx);

        let outcome = TxOutcome {
            id: tx.id,
            seq: tx.seq,
            success: false,
            error: Some(TxError::InsufficientFunds),
            fee_charged: tx.fee,
            compute_units: tx.compute_units,
        };
        assert_eq!(outcome.clone(), outcome);
    }
}
