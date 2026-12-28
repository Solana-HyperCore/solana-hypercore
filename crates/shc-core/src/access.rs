//! Account-access metadata derivation from a sanitized transaction.
//!
//! This module turns a [`SanitizedTransaction`] plus its
//! [`ResolvedAccounts`] (static keys first, then writable loaded accounts,
//! then readonly loaded accounts; see [`crate::wire::resolve_accounts`])
//! into the canonical read/write lock set the scheduler consumes. It is
//! pure and deterministic: the same inputs always yield the same output,
//! regardless of instruction order or repetition.
//!
//! Rules:
//!
//! - Every resolved account is locked, even one no instruction references:
//!   the resolved set is the transaction's declared account-lock set.
//! - Writability comes from `resolved.writable`, position by position.
//!   Signer flags are taken as resolved: a readonly signer stays a read,
//!   a writable signer stays a write. Loaded accounts are never signers
//!   and keep the writable/readonly split they were loaded with.
//! - The fee payer (first static account key, hence `resolved.keys[0]`
//!   for a sanitized and resolved transaction) is always writable, even
//!   if its resolved flag says readonly: it is debited the fee.
//! - Program accounts are downgraded to read. A program id index refers
//!   to a static key, so the program account is
//!   `resolved.keys[program_id_index]`; merely executing a program's code
//!   does not mutate the program account, so the program role alone never
//!   grants a write lock, even if the resolved layout marked that key
//!   writable. Two exceptions keep the write, because the write is then
//!   owed to a role other than "program":
//!   - the program account is the fee payer, or a writable signer; or
//!   - the same account also appears as a writable instruction account
//!     (an entry in some instruction's `account_indices`, which refer to
//!     resolved order, whose resolved flag is writable) in any
//!     instruction, including its own. Write wins in that case, because
//!     that instruction may mutate the account.
//!     A program account that only ever appears as a readonly instruction
//!     account stays read. The downgrade is to a read lock, not to no lock:
//!     the program account still conflicts with a writer of that account in
//!     another transaction.
//! - Duplicates collapse to a single entry and write wins over read.
//!   `accesses` is sorted by account, and `reads`/`writes` are its sorted,
//!   disjoint partition, ready for [`TxMetadata`] and
//!   [`crate::scheduler::plan_implicit`]. `programs` is deduplicated and
//!   sorted; `signers` keeps resolved order (first occurrence wins if a
//!   manually built resolved set repeats a signer key).
//!
//! Inputs are expected to be sanitized and resolved, which guarantees the
//! parallel `keys`/`writable`/`signer` vectors have equal length, keys are
//! unique, the fee payer is first, and every instruction index is in
//! range. Derivation is nevertheless defensive about manually constructed
//! values and never panics: out-of-range program or account indices are
//! ignored (they create no access and no program entry), missing
//! `writable`/`signer` flags count as `false`, surplus flags are ignored,
//! and duplicate keys merge with write winning. Exactly the resolved set
//! is locked; no account is invented. For an empty resolved set the
//! accesses are empty and `fee_payer` still reports the message fee payer
//! (the zero id for an empty message, matching
//! [`SanitizedMessage::fee_payer`]). If a manually built resolved set
//! disagrees with the message about which key is first, both that first
//! resolved key and the message fee payer (when present in the resolved
//! set) are forced writable: over-approximating a write lock is the safe
//! direction for scheduling, and the two coincide for sanitized input.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::types::{AccountAccess, AccountId, TxMetadata};
use crate::wire::{ResolvedAccounts, SanitizedMessage, SanitizedTransaction};

/// The derived account-access metadata for one sanitized transaction.
///
/// `accesses` holds each locked account exactly once, sorted ascending by
/// account id bytes. `reads` and `writes` partition `accesses` (each
/// sorted, no account in both). `signers` lists signer keys in resolved
/// order. `programs` lists the distinct program accounts invoked by the
/// transaction's instructions, sorted. `fee_payer` is the message fee
/// payer; for sanitized and resolved input it is present in `writes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedAccess {
    pub accesses: Vec<AccountAccess>,
    pub reads: Vec<AccountId>,
    pub writes: Vec<AccountId>,
    pub signers: Vec<AccountId>,
    pub programs: Vec<AccountId>,
    pub fee_payer: AccountId,
}

/// Per-account facts gathered before the final writable decision.
///
/// Keeping the roles separate (instead of collapsing to one bool as
/// accounts are visited) is what lets the program downgrade apply only
/// when the program role is the sole reason for a write, regardless of
/// the order instructions are visited in.
#[derive(Default)]
struct AccountRoles {
    /// Some resolved entry for this key was flagged writable.
    resolved_writable: bool,
    /// Some resolved entry for this key was a writable signer.
    signer_writable: bool,
    /// The key appears in some instruction's account indices at a
    /// position whose resolved flag is writable.
    writable_instruction_account: bool,
    /// The key is invoked as a program by some instruction.
    is_program: bool,
    /// Fee payer, or first resolved key: write is forced.
    force_writable: bool,
}

impl AccountRoles {
    fn writable(&self) -> bool {
        if self.force_writable {
            return true;
        }
        if self.is_program && !self.signer_writable && !self.writable_instruction_account {
            // Program role alone never grants a write lock.
            return false;
        }
        self.resolved_writable
    }
}

/// Derive the canonical account accesses for `tx` over `resolved`.
///
/// See the module documentation for the full rule set: every resolved
/// account locked, writability and signer flags as resolved, fee payer
/// always writable, program accounts downgraded to read unless the write
/// is owed to the fee-payer, writable-signer, or writable-instruction-
/// account role, duplicates collapsed with write winning, and sorted
/// deterministic output. Out-of-range instruction indices in manually
/// constructed input are ignored rather than panicking.
pub fn derive_sanitized_accesses(
    tx: &SanitizedTransaction,
    resolved: &ResolvedAccounts,
) -> DerivedAccess {
    let message: &SanitizedMessage = &tx.message;
    // The message fee payer is authoritative for the reported field; the
    // first resolved key is the same account for sanitized input and is
    // the fallback when the message carries no static keys.
    let fee_payer = if message.account_keys.is_empty() {
        resolved.keys.first().copied().unwrap_or([0; 32])
    } else {
        message.fee_payer()
    };

    // BTreeMap iteration is in sorted key order, so collecting from it
    // gives deterministic sorted output with duplicates already collapsed.
    let mut roles: BTreeMap<AccountId, AccountRoles> = BTreeMap::new();
    let mut signers: Vec<AccountId> = Vec::new();
    // Hash-set dedup: linear `signers.contains` was O(keys^2) on
    // manually constructed resolved sets. Output
    // order (first occurrence) is unchanged.
    let mut signer_set: HashSet<AccountId> = HashSet::new();

    for (index, key) in resolved.keys.iter().enumerate() {
        // Missing flags in a manually built parallel vector count as
        // false; surplus flags past the keys are never read.
        let writable = resolved.writable.get(index).copied().unwrap_or(false);
        let signer = resolved.signer.get(index).copied().unwrap_or(false);

        let entry = roles.entry(*key).or_default();
        entry.resolved_writable |= writable;
        entry.signer_writable |= signer && writable;
        entry.force_writable |= index == 0 || *key == fee_payer;

        if signer && signer_set.insert(*key) {
            signers.push(*key);
        }
    }

    let mut programs: BTreeSet<AccountId> = BTreeSet::new();
    for instruction in &message.instructions {
        // Program indices refer to static keys, which are the prefix of
        // the resolved order, so this is the program account. An
        // out-of-range index in manually built input is skipped.
        if let Some(program) = resolved.keys.get(instruction.program_id_index as usize) {
            programs.insert(*program);
            if let Some(entry) = roles.get_mut(program) {
                entry.is_program = true;
            }
        }
        // Instruction account indices refer to resolved order (static
        // plus loaded). They add no new locks (every resolved account is
        // already locked); a writable one only records that the write is
        // owed to an instruction-account role, which defeats the program
        // downgrade. Out-of-range indices are skipped.
        for account_index in &instruction.account_indices {
            let index = *account_index as usize;
            if let Some(key) = resolved.keys.get(index)
                && resolved.writable.get(index).copied().unwrap_or(false)
                && let Some(entry) = roles.get_mut(key)
            {
                entry.writable_instruction_account = true;
            }
        }
    }

    let mut accesses = Vec::with_capacity(roles.len());
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    for (account, account_roles) in roles {
        let writable = account_roles.writable();
        accesses.push(AccountAccess { account, writable });
        if writable {
            writes.push(account);
        } else {
            reads.push(account);
        }
    }

    DerivedAccess {
        accesses,
        reads,
        writes,
        signers,
        programs: programs.into_iter().collect(),
        fee_payer,
    }
}

/// Derive [`TxMetadata`] for `tx` over `resolved`, for scheduling.
///
/// `tx_index` and `seq` are the caller's canonical position and ordering
/// key, `id` is [`SanitizedTransaction::tx_id`], `compute_units` is the
/// caller's compute budget or estimate for the transaction, and
/// `reads`/`writes` are the sorted, disjoint partition from
/// [`derive_sanitized_accesses`]. The caller is responsible for handing
/// the scheduler metadata in canonical order with `seq` increasing along
/// the slice, as [`crate::scheduler::plan_implicit`] requires.
pub fn metadata_for_sanitized(
    tx_index: usize,
    seq: u64,
    tx: &SanitizedTransaction,
    resolved: &ResolvedAccounts,
    compute_units: u64,
) -> TxMetadata {
    let derived = derive_sanitized_accesses(tx, resolved);
    TxMetadata {
        tx_index,
        id: tx.tx_id(),
        seq,
        reads: derived.reads,
        writes: derived.writes,
        compute_units,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::{dependencies, plan_implicit};
    use crate::wire::{CompiledInstruction, MessageHeader, MessageVersion, SYSTEM_PROGRAM_ID};

    /// Distinct test account id from a single seed byte. Byte order of the
    /// seed matches sorted order of the ids, which keeps expectations easy
    /// to read: `acct(1) < acct(2) < ...`. Note `acct(0)` is the system
    /// program id.
    fn acct(seed: u8) -> AccountId {
        [seed; 32]
    }

    fn ix(program_id_index: u8, account_indices: &[u8]) -> CompiledInstruction {
        CompiledInstruction {
            program_id_index,
            account_indices: account_indices.to_vec(),
            data: Vec::new(),
        }
    }

    /// Manually constructed transaction whose static keys are `keys` and
    /// whose instructions are `instructions`. `seed` makes the signature
    /// and message bytes distinct so `tx_id()` differs between
    /// transactions. Header counts are plausible but derivation reads the
    /// resolved flags, not the header.
    fn tx(seed: u8, keys: &[u8], instructions: Vec<CompiledInstruction>) -> SanitizedTransaction {
        SanitizedTransaction {
            signatures: vec![[seed; 64]],
            message: SanitizedMessage {
                version: MessageVersion::Legacy,
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 0,
                },
                account_keys: keys.iter().map(|&k| acct(k)).collect(),
                recent_blockhash: [9; 32],
                instructions,
                address_lookups: Vec::new(),
                message_bytes: vec![seed],
            },
            wire_bytes: Vec::new(),
        }
    }

    /// Resolved set from parallel seed/flag slices, in resolved order.
    fn resolved(keys: &[u8], writable: &[bool], signer: &[bool]) -> ResolvedAccounts {
        ResolvedAccounts {
            keys: keys.iter().map(|&k| acct(k)).collect(),
            writable: writable.to_vec(),
            signer: signer.to_vec(),
        }
    }

    /// Accesses as plain `(account, writable)` pairs for comparison.
    fn pairs(derived: &DerivedAccess) -> Vec<(AccountId, bool)> {
        derived
            .accesses
            .iter()
            .map(|a| (a.account, a.writable))
            .collect()
    }

    #[test]
    fn fee_payer_is_writable_even_if_resolved_readonly() {
        // Payer resolved readonly (manually built; sanitization would
        // reject it), system program readonly. The fee debit still forces
        // the payer write.
        let t = tx(1, &[1, 0], vec![ix(1, &[0])]);
        let r = resolved(&[1, 0], &[false, false], &[true, false]);
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(derived.fee_payer, acct(1));
        assert_eq!(pairs(&derived), vec![(acct(0), false), (acct(1), true)]);
        assert_eq!(derived.writes, vec![acct(1)]);
        assert_eq!(derived.reads, vec![SYSTEM_PROGRAM_ID]);
        assert_eq!(derived.signers, vec![acct(1)]);
        assert_eq!(derived.programs, vec![SYSTEM_PROGRAM_ID]);
    }

    #[test]
    fn readonly_signer_stays_read_and_signers_keep_resolved_order() {
        // Resolved order: payer 5 (writable signer), 9 (readonly signer),
        // 3 (writable signer), 0 (system program). Signers come back in
        // resolved order, not sorted; accesses are sorted.
        let t = tx(1, &[5, 9, 3, 0], vec![ix(3, &[0, 1, 2])]);
        let r = resolved(
            &[5, 9, 3, 0],
            &[true, false, true, false],
            &[true, true, true, false],
        );
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(derived.signers, vec![acct(5), acct(9), acct(3)]);
        assert_eq!(
            pairs(&derived),
            vec![
                (acct(0), false),
                (acct(3), true),
                (acct(5), true),
                (acct(9), false),
            ]
        );
        assert_eq!(derived.reads, vec![acct(0), acct(9)]);
        assert_eq!(derived.writes, vec![acct(3), acct(5)]);
    }

    #[test]
    fn writable_and_readonly_unsigned_keep_resolved_flags() {
        // Unsigned writable 7 and unsigned readonly 8 are locked with
        // their resolved flags even though no instruction references 8:
        // every resolved account is locked.
        let t = tx(1, &[1, 7, 8, 0], vec![ix(3, &[0, 1])]);
        let r = resolved(
            &[1, 7, 8, 0],
            &[true, true, false, false],
            &[true, false, false, false],
        );
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(
            pairs(&derived),
            vec![
                (acct(0), false),
                (acct(1), true),
                (acct(7), true),
                (acct(8), false),
            ]
        );
        assert_eq!(derived.signers, vec![acct(1)]);
    }

    #[test]
    fn program_only_account_is_downgraded_to_read() {
        // Program 7 sits in the writable unsigned section but appears
        // only as a program, never as an instruction account: the program
        // role alone does not grant a write.
        let t = tx(1, &[1, 7], vec![ix(1, &[0])]);
        let r = resolved(&[1, 7], &[true, true], &[true, false]);
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(derived.programs, vec![acct(7)]);
        assert_eq!(pairs(&derived), vec![(acct(1), true), (acct(7), false)]);
        assert_eq!(derived.reads, vec![acct(7)]);
        assert_eq!(derived.writes, vec![acct(1)]);
    }

    #[test]
    fn program_also_writable_instruction_account_write_wins() {
        // Program 7 of the first instruction is passed as a writable
        // account to the second (system program) instruction, so it may
        // be mutated there: write wins over the program downgrade.
        let t = tx(1, &[1, 7, 0], vec![ix(1, &[0]), ix(2, &[1])]);
        let r = resolved(&[1, 7, 0], &[true, true, false], &[true, false, false]);
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(derived.programs, vec![acct(0), acct(7)]);
        assert_eq!(
            pairs(&derived),
            vec![(acct(0), false), (acct(1), true), (acct(7), true)]
        );
    }

    #[test]
    fn program_as_readonly_instruction_account_stays_read() {
        // Program 7 also appears as an instruction account, but at a
        // readonly resolved position: no writable role, stays read.
        let t = tx(1, &[1, 7, 0], vec![ix(1, &[0]), ix(2, &[1])]);
        let r = resolved(&[1, 7, 0], &[true, false, false], &[true, false, false]);
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(
            pairs(&derived),
            vec![(acct(0), false), (acct(1), true), (acct(7), false)]
        );
    }

    #[test]
    fn signer_writable_and_fee_payer_programs_keep_write() {
        // Writable signer 3 invoked as a program: the write is owed to
        // the signer role, not downgraded.
        let t = tx(1, &[1, 3], vec![ix(1, &[0])]);
        let r = resolved(&[1, 3], &[true, true], &[true, true]);
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(pairs(&derived), vec![(acct(1), true), (acct(3), true)]);

        // Fee payer invoked as its own program: still writable.
        let t = tx(2, &[1, 8], vec![ix(0, &[1])]);
        let r = resolved(&[1, 8], &[false, false], &[true, false]);
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(derived.programs, vec![acct(1)]);
        assert_eq!(pairs(&derived), vec![(acct(1), true), (acct(8), false)]);
    }

    #[test]
    fn loaded_writable_and_readonly_accounts_keep_loaded_split() {
        // Resolved order: static payer 1 and system program 0, then
        // loaded writable 20, then loaded readonly 21. Instruction
        // account indices 2 and 3 refer to the loaded positions; loaded
        // accounts are never signers.
        let t = tx(1, &[1, 0], vec![ix(1, &[0, 2, 3])]);
        let r = resolved(
            &[1, 0, 20, 21],
            &[true, false, true, false],
            &[true, false, false, false],
        );
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(
            pairs(&derived),
            vec![
                (acct(0), false),
                (acct(1), true),
                (acct(20), true),
                (acct(21), false),
            ]
        );
        assert_eq!(derived.signers, vec![acct(1)]);
        assert_eq!(derived.programs, vec![SYSTEM_PROGRAM_ID]);
    }

    #[test]
    fn duplicates_collapse_sorted_with_write_winning() {
        // Manually built resolved set repeats key 4 (readonly, then
        // writable) and signer 1; instructions repeat program 0 and
        // account indices. Output is deduplicated and sorted, write wins,
        // programs deduplicated and sorted, signers deduplicated in
        // resolved order, reads/writes a disjoint partition.
        let t = tx(1, &[1, 4, 0, 6], vec![ix(2, &[0, 1, 1]), ix(3, &[0])]);
        let r = resolved(
            &[1, 4, 0, 6, 4, 1],
            &[true, false, false, true, true, false],
            &[true, false, false, false, false, true],
        );
        let derived = derive_sanitized_accesses(&t, &r);
        // 6 is a program-only writable unsigned account: downgraded.
        // 4 merges readonly + writable entries: write wins.
        assert_eq!(
            pairs(&derived),
            vec![
                (acct(0), false),
                (acct(1), true),
                (acct(4), true),
                (acct(6), false),
            ]
        );
        assert!(
            derived
                .accesses
                .windows(2)
                .all(|w| w[0].account < w[1].account)
        );
        assert_eq!(derived.reads, vec![acct(0), acct(6)]);
        assert_eq!(derived.writes, vec![acct(1), acct(4)]);
        assert!(derived.reads.iter().all(|a| !derived.writes.contains(a)));
        assert_eq!(derived.programs, vec![acct(0), acct(6)]);
        assert_eq!(derived.signers, vec![acct(1)]);
    }

    #[test]
    fn out_of_range_indices_are_ignored_without_panicking() {
        // Program index 99 and account index 98 do not exist in the
        // resolved set: skipped, creating no access and no program entry.
        // The valid system program instruction still registers.
        let t = tx(1, &[1, 0], vec![ix(99, &[98, 0]), ix(1, &[0])]);
        let r = resolved(&[1, 0], &[true, false], &[true, false]);
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(pairs(&derived), vec![(acct(0), false), (acct(1), true)]);
        assert_eq!(derived.programs, vec![SYSTEM_PROGRAM_ID]);
    }

    #[test]
    fn mismatched_parallel_flag_lengths_are_defensive() {
        // writable/signer shorter than keys: missing flags are false, so
        // 7 and 8 are readonly non-signers; the payer write is still
        // forced. Surplus flags past the keys are ignored.
        let t = tx(1, &[1, 7, 8], vec![ix(0, &[0])]);
        let short = resolved(&[1, 7, 8], &[false], &[true]);
        let derived = derive_sanitized_accesses(&t, &short);
        assert_eq!(
            pairs(&derived),
            vec![(acct(1), true), (acct(7), false), (acct(8), false)]
        );
        assert_eq!(derived.signers, vec![acct(1)]);

        let long = resolved(&[1], &[true, true], &[true, true]);
        let derived = derive_sanitized_accesses(&t, &long);
        assert_eq!(pairs(&derived), vec![(acct(1), true)]);
        assert_eq!(derived.signers, vec![acct(1)]);
    }

    #[test]
    fn empty_resolved_set_locks_nothing_but_reports_fee_payer() {
        let t = tx(1, &[1], vec![ix(0, &[0])]);
        let r = resolved(&[], &[], &[]);
        let derived = derive_sanitized_accesses(&t, &r);
        assert!(derived.accesses.is_empty());
        assert!(derived.reads.is_empty());
        assert!(derived.writes.is_empty());
        assert!(derived.signers.is_empty());
        assert!(derived.programs.is_empty());
        assert_eq!(derived.fee_payer, acct(1));
    }

    #[test]
    fn metadata_for_sanitized_carries_identity_and_partition() {
        let t = tx(7, &[1, 7, 8, 0], vec![ix(3, &[0, 1, 2])]);
        let r = resolved(
            &[1, 7, 8, 0],
            &[true, true, false, false],
            &[true, false, false, false],
        );
        let meta = metadata_for_sanitized(4, 42, &t, &r, 200_000);
        assert_eq!(meta.tx_index, 4);
        assert_eq!(meta.seq, 42);
        assert_eq!(meta.id, t.tx_id());
        assert_eq!(meta.compute_units, 200_000);
        let derived = derive_sanitized_accesses(&t, &r);
        assert_eq!(meta.reads, derived.reads);
        assert_eq!(meta.writes, derived.writes);
        assert_eq!(meta.reads, vec![acct(0), acct(8)]);
        assert_eq!(meta.writes, vec![acct(1), acct(7)]);
    }

    /// Transaction for scheduler tests: distinct payer per transaction,
    /// shared account 10 locked writable or readonly as requested, system
    /// program invoked (a read lock shared by every transaction).
    fn scheduler_meta(seed: u8, payer: u8, shared_writable: bool) -> TxMetadata {
        let t = tx(seed, &[payer, 10, 0], vec![ix(2, &[0, 1])]);
        let r = resolved(
            &[payer, 10, 0],
            &[true, shared_writable, false],
            &[true, false, false],
        );
        metadata_for_sanitized(seed as usize, seed as u64, &t, &r, 1_000)
    }

    #[test]
    fn scheduler_serializes_writers_of_same_account() {
        // Both transactions write shared account 10 (distinct payers, so
        // only the shared write conflicts): different waves, canonical
        // order preserved.
        let metas = vec![scheduler_meta(0, 1, true), scheduler_meta(1, 2, true)];
        assert!(metas.iter().all(|m| m.writes.contains(&acct(10))));
        assert_eq!(dependencies(&metas), vec![vec![], vec![0]]);
        let plan = plan_implicit(&metas);
        assert_eq!(plan.waves, vec![vec![0], vec![1]]);
        assert_eq!(plan.order, vec![0, 1]);
    }

    #[test]
    fn scheduler_runs_independent_transactions_in_one_wave() {
        // Disjoint payers and disjoint writable accounts; the only shared
        // lock is the system program, read by both, which is no conflict.
        let first = {
            let t = tx(0, &[1, 10, 0], vec![ix(2, &[0, 1])]);
            let r = resolved(&[1, 10, 0], &[true, true, false], &[true, false, false]);
            metadata_for_sanitized(0, 0, &t, &r, 1_000)
        };
        let second = {
            let t = tx(1, &[2, 11, 0], vec![ix(2, &[0, 1])]);
            let r = resolved(&[2, 11, 0], &[true, true, false], &[true, false, false]);
            metadata_for_sanitized(1, 1, &t, &r, 1_000)
        };
        let metas = vec![first, second];
        assert!(metas.iter().all(|m| m.reads.contains(&SYSTEM_PROGRAM_ID)));
        assert_eq!(dependencies(&metas), vec![vec![], vec![]]);
        let plan = plan_implicit(&metas);
        assert_eq!(plan.waves, vec![vec![0, 1]]);
    }

    #[test]
    fn scheduler_orders_read_write_and_write_read_conflicts() {
        // Read 10, then write 10, then read 10: the writer waits for the
        // first reader, the second reader waits for the writer. Each in
        // its own wave, in canonical order.
        let metas = vec![
            scheduler_meta(0, 1, false),
            scheduler_meta(1, 2, true),
            scheduler_meta(2, 3, false),
        ];
        assert!(metas[0].reads.contains(&acct(10)));
        assert!(metas[1].writes.contains(&acct(10)));
        assert!(metas[2].reads.contains(&acct(10)));
        assert_eq!(dependencies(&metas), vec![vec![], vec![0], vec![1]]);
        let plan = plan_implicit(&metas);
        assert_eq!(plan.waves, vec![vec![0], vec![1], vec![2]]);
        assert_eq!(plan.order, vec![0, 1, 2]);
    }
}
