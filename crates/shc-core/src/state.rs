//! Versioned account state with atomic, stale-checked diff commits.
//!
//! Storage is a [`BTreeMap`], so iteration is always in sorted
//! [`AccountId`] order and every derived value (notably
//! [`State::state_root`]) is deterministic regardless of insertion order.
//!
//! Version rule: each account carries a `version`. Committing a
//! [`StateDiff`] bumps the version of every written account by exactly 1
//! relative to its pre-commit version; an account created by a diff starts
//! at version 1, or at tombstone version + 1 when recreating a purged
//! account. The `version` field inside a diff's written
//! [`AccountState`] is ignored on commit and overwritten by this rule.
//! A diff whose `read_versions` no longer match current versions is stale
//! and is rejected without mutating state. Absence is guarded for
//! *writes* without an API change: a write to an account that exists at
//! commit time but is not covered by `read_versions` is rejected, so a
//! creation diff built while the account was absent cannot overwrite an
//! account created in the meantime. Absence of a
//! purely *read* account is still not versioned: recording that needs
//! an `absent_reads`/`Option<u64>` field on [`StateDiff`], which breaks
//! every struct literal constructing one.
//!
//! Zero-lamport purge: a diff write with zero lamports
//! deletes a system-owned account — canonical state retains no
//! zero-lamport accounts, so data-bearing dust cannot bloat state
//! forever. A zero write to a *program-owned* account is a debit to
//! zero and is rejected like any other program-owned debit
//! A diff alone cannot prove the owner program
//! authorized closing the account. Purging retains a tombstone
//! (last version + nonce): a recreated account
//! continues at `tombstone_version + 1` with the tombstone nonce, so
//! delete-and-recreate cannot reset the version/nonce to the values
//! a stale diff was built against. Tombstones are in-memory
//! concurrency state, not logical state: they are excluded from the
//! state root and are not persisted by snapshot code that only
//! saves live accounts, so the ABA guard does not survive a restore
//! that drops them. The state root is a function of logical
//! state only: the local `version` concurrency token is excluded
//! from the preimage, so write order/history cannot
//! change the commitment for identical state. Lamport conservation is also
//! validated: write deltas must sum to exactly `-fee_charged`, so a
//! forged diff cannot mint (defence in depth; this
//! is not an authorization boundary — see `exec` module docs).

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::hash::hash_domain;
use crate::types::{AccountId, TxId};

/// Domain separator for the state-root commitment.
const STATE_ROOT_DOMAIN: &[u8] = b"shc-state-root-v2";
/// Domain separator for per-account data hashes inside the state root.
const STATE_DATA_DOMAIN: &[u8] = b"shc-state-data-v1";

/// Maximum account data length a diff may write (10 MiB, canonical
/// `MAX_PERMITTED_DATA_LENGTH`).
pub const MAX_ACCOUNT_DATA_BYTES: usize = 10 * 1024 * 1024;

/// State of a single account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountState {
    pub lamports: u64,
    pub owner: AccountId,
    pub data: Vec<u8>,
    pub nonce: u64,
    pub version: u64,
}

/// The writes produced by executing one transaction, together with the
/// account versions the execution read.
///
/// `read_versions` is the optimistic-concurrency guard: the diff may only
/// commit while every listed account is still at the listed version.
/// `writes` holds the full post-execution state of each written account;
/// the `version` field of each written account is ignored on commit (see
/// the module-level version rule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDiff {
    pub tx_id: TxId,
    pub seq: u64,
    pub read_versions: Vec<(AccountId, u64)>,
    pub writes: Vec<(AccountId, AccountState)>,
    pub fee_charged: u64,
    pub success: bool,
}

/// Exact retained-size accounting for [`State`] (growth
/// measurement). Tombstones are counted separately because
/// they are pure concurrency state: a create/delete cycle over
/// distinct ids leaves one tombstone per id even though live
/// state returns to empty, and nothing in this module prunes
/// them — dropping one would reopen the delete/recreate ABA
/// hole, so safe pruning needs an external
/// watermark proving no stale diff from before the purge can
/// still arrive. Until then this number is the honest bound
/// to watch. Container overhead is not measured or invented.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StateGrowthStats {
    pub live_accounts: usize,
    pub tombstones: usize,
    /// Sum of `data.len()` over live accounts (exact).
    pub live_data_bytes: u128,
    pub total_lamports: u128,
}

/// Versioned account storage, keyed by account id in sorted order.
///
/// `root_cache` memoizes [`State::state_root`]: it is
/// invalidated by every mutation through this API (`insert` /
/// `commit_diff`; the account map itself is private and only lent
/// immutably), ignored by equality, and behind a `Mutex` so `State`
/// stays `Sync` for parallel wave execution over a shared snapshot.
/// Concurrency state retained for a purged account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tombstone {
    version: u64,
    nonce: u64,
}

#[derive(Debug, Default)]
pub struct State {
    accounts: BTreeMap<AccountId, AccountState>,
    tombstones: BTreeMap<AccountId, Tombstone>,
    root_cache: Mutex<Option<[u8; 32]>>,
}

impl Clone for State {
    fn clone(&self) -> Self {
        Self {
            accounts: self.accounts.clone(),
            tombstones: self.tombstones.clone(),
            root_cache: Mutex::new(*self.root_cache.lock().unwrap_or_else(|e| e.into_inner())),
        }
    }
}

impl PartialEq for State {
    fn eq(&self, other: &Self) -> bool {
        // Tombstones decide which future diffs validate, so they are
        // part of equality even though they are not logical state
        // and stay out of the state root.
        self.accounts == other.accounts && self.tombstones == other.tombstones
    }
}
impl Eq for State {}

impl State {
    pub fn new() -> Self {
        Self::default()
    }

    fn invalidate_root(&self) {
        *self.root_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Insert (or replace) an account exactly as supplied, including its
    /// `version`. This is the trusted seeding path; transaction
    /// execution goes through [`State::commit_diff`], which applies
    /// the version rule. Seeding bypasses the purge invariant: a
    /// zero-lamport or over-cap-data account is retained exactly as
    /// supplied, so restore code that does not fully
    /// trust its snapshot must use [`State::insert_checked`] instead.
    /// Seeding an id clears any tombstone for it: the supplied
    /// incarnation is explicit operator state.
    pub fn insert(&mut self, id: AccountId, account: AccountState) {
        self.tombstones.remove(&id);
        self.accounts.insert(id, account);
        self.invalidate_root();
    }

    /// Checked seeding for restore paths: rejects the
    /// accounts execution itself would never retain — zero lamports
    /// (canonical state purges them) and data over
    /// [`MAX_ACCOUNT_DATA_BYTES`] — instead of silently importing
    /// them. On rejection the state is unchanged.
    pub fn insert_checked(&mut self, id: AccountId, account: AccountState) -> Result<(), String> {
        if account.lamports == 0 {
            return Err(format!(
                "seeded account {} has zero lamports (would be purged)",
                crate::hash::to_hex(&id)
            ));
        }
        if account.data.len() > MAX_ACCOUNT_DATA_BYTES {
            return Err(format!(
                "seeded account {} data length {} exceeds maximum {}",
                crate::hash::to_hex(&id),
                account.data.len(),
                MAX_ACCOUNT_DATA_BYTES
            ));
        }
        self.insert(id, account);
        Ok(())
    }

    pub fn get(&self, id: &AccountId) -> Option<&AccountState> {
        self.accounts.get(id)
    }

    pub fn contains(&self, id: &AccountId) -> bool {
        self.accounts.contains_key(id)
    }

    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    /// Iterate `(account_id, account_state)` pairs in sorted
    /// [`AccountId`] order (the underlying [`BTreeMap`] order). This is
    /// the canonical order used by the state root and by snapshot
    /// persistence.
    pub fn iter(&self) -> impl Iterator<Item = (&AccountId, &AccountState)> {
        self.accounts.iter()
    }

    /// Borrow the underlying sorted account map.
    pub fn accounts(&self) -> &BTreeMap<AccountId, AccountState> {
        &self.accounts
    }

    pub fn version_of(&self, id: &AccountId) -> Option<u64> {
        self.accounts.get(id).map(|account| account.version)
    }

    /// Number of retained purge tombstones; see
    /// [`StateGrowthStats`] for why they are never pruned here.
    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }

    /// Exact retained-size accounting; see [`StateGrowthStats`].
    pub fn growth_stats(&self) -> StateGrowthStats {
        StateGrowthStats {
            live_accounts: self.accounts.len(),
            tombstones: self.tombstones.len(),
            live_data_bytes: self
                .accounts
                .values()
                .map(|account| account.data.len() as u128)
                .sum(),
            total_lamports: self.total_lamports(),
        }
    }

    /// Check that `diff` may commit against the current state, without
    /// mutating anything.
    ///
    /// Every entry in `read_versions` must name an existing account whose
    /// current version equals the listed version; a missing account or a
    /// version mismatch means the diff is stale. Writes must be
    /// well-formed: no account may be written twice in one diff, the
    /// version bump of an existing written account must not overflow,
    /// every write to an account that already exists must be covered by
    /// `read_versions` (an uncovered existing write is either a stale
    /// creation diff — the account was absent when the diff was built
    /// and has since been created — or a blind/forged write; both are
    /// rejected), and lamport deltas across writes must sum to exactly
    /// `-fee_charged` (no minting or burning beyond the fee). A write
    /// creating a still-absent account needs no coverage.
    pub fn validate_diff(&self, diff: &StateDiff) -> Result<(), String> {
        self.validate_diff_inner(diff, &[])
    }

    /// [`State::validate_diff`] plus the accounts whose owner
    /// program actually executed in this transaction
    /// (`owner_writes`: account id + authorizing owner program).
    /// Only those accounts may change data or be debited while
    /// program-owned, and only while the written owner still
    /// equals the existing owner. Callers must pass exactly the
    /// accounts their owner-program execution produced writes
    /// for; the plain [`State::validate_diff`] forged-diff rules
    /// are unchanged for everyone else.
    fn validate_diff_inner(
        &self,
        diff: &StateDiff,
        owner_writes: &[(AccountId, AccountId)],
    ) -> Result<(), String> {
        for (id, expected_version) in &diff.read_versions {
            match self.accounts.get(id) {
                None => {
                    return Err(format!(
                        "stale diff: read account {} no longer exists",
                        crate::hash::to_hex(id)
                    ));
                }
                Some(account) if account.version != *expected_version => {
                    return Err(format!(
                        "stale diff: account {} at version {}, diff read version {}",
                        crate::hash::to_hex(id),
                        account.version,
                        expected_version
                    ));
                }
                Some(_) => {}
            }
        }

        // BTreeMap iteration order is sorted, but `writes` is a Vec in
        // caller order; detect duplicates with a sorted copy of the ids.
        let mut write_ids: Vec<&AccountId> = diff.writes.iter().map(|(id, _)| id).collect();
        write_ids.sort_unstable();
        for pair in write_ids.windows(2) {
            if pair[0] == pair[1] {
                return Err(format!(
                    "malformed diff: account {} written more than once",
                    crate::hash::to_hex(pair[0])
                ));
            }
        }
        let read_ids: std::collections::BTreeSet<&AccountId> =
            diff.read_versions.iter().map(|(id, _)| id).collect();
        let mut lamport_delta: i128 = 0;
        for (id, written) in &diff.writes {
            // Defence in depth against forged diffs: written
            // data is capped at the canonical maximum, a
            // program-owned account's owner cannot be rewritten
            // (only system-owned accounts can be assigned/created
            // into a new owner), and the local nonce never moves
            // backwards. This is still not an authorization
            // boundary: a caller that can forge a diff within these
            // rules can move lamports between system accounts it
            // names, subject to conservation above.
            if written.data.len() > MAX_ACCOUNT_DATA_BYTES {
                return Err(format!(
                    "malformed diff: account {} data length {} exceeds maximum {}",
                    crate::hash::to_hex(id),
                    written.data.len(),
                    MAX_ACCOUNT_DATA_BYTES
                ));
            }
            if let Some(existing) = self.accounts.get(id) {
                // A write to a program-owned account may only credit
                // it: debiting it, rewriting its data,
                // or changing its owner requires its owner program,
                // which a diff alone cannot prove. A zero-lamport
                // purge write is a debit to zero, not an exception
                // Zeroing a funded program-owned
                // account and crediting the balance elsewhere is
                // exactly the forged diff this check exists to stop,
                // and lamport conservation does not save it. The
                // only zero write allowed against a program-owned
                // account is purging one already seeded at zero
                // lamports, which moves no lamports.
                let seeded_zero_purge = written.lamports == 0 && existing.lamports == 0;
                // Owner-program execution (e.g. ALT freeze/close,
                // token transfer) may rewrite/debit its own
                // accounts; owner reassignment stays forbidden.
                let owner_authorized = owner_writes
                    .iter()
                    .any(|(account, program)| account == id && *program == existing.owner);
                if !seeded_zero_purge && existing.owner != [0; 32] && !owner_authorized {
                    if written.owner != existing.owner {
                        return Err(format!(
                            "malformed diff: account {} owner cannot change from a non-system owner",
                            crate::hash::to_hex(id)
                        ));
                    }
                    if written.data != existing.data {
                        return Err(format!(
                            "malformed diff: account {} data cannot change on a program-owned account",
                            crate::hash::to_hex(id)
                        ));
                    }
                    if written.lamports < existing.lamports {
                        return Err(format!(
                            "malformed diff: account {} cannot be debited while program-owned",
                            crate::hash::to_hex(id)
                        ));
                    }
                }
                if owner_authorized && existing.owner != [0; 32] && written.owner != existing.owner
                {
                    return Err(format!(
                        "malformed diff: account {} owner cannot change from a non-system owner",
                        crate::hash::to_hex(id)
                    ));
                }
                if written.nonce != existing.nonce
                    && existing.nonce.checked_add(1) != Some(written.nonce)
                {
                    return Err(format!(
                        "malformed diff: account {} nonce must stay or advance by one ({} -> {})",
                        crate::hash::to_hex(id),
                        existing.nonce,
                        written.nonce
                    ));
                }
            } else if written.lamports > 0 {
                // A brand-new account starts at nonce 0; a forged
                // diff cannot create one mid-sequence. A
                // recreated account continues at its tombstone
                // nonce, which execution may either carry
                // explicitly or leave at 0 for commit to restore.
                let tombstone = self.tombstones.get(id);
                if let Some(tombstone) = tombstone
                    && tombstone.version == u64::MAX
                {
                    return Err(format!(
                        "malformed diff: version of recreated account {} cannot be bumped",
                        crate::hash::to_hex(id)
                    ));
                }
                let allowed_nonce = tombstone.map_or(0, |t| t.nonce);
                if written.nonce != 0 && written.nonce != allowed_nonce {
                    return Err(format!(
                        "malformed diff: new account {} must start at nonce {allowed_nonce}",
                        crate::hash::to_hex(id)
                    ));
                }
            }
            let existing_lamports = match self.accounts.get(id) {
                Some(existing) => {
                    if existing.version == u64::MAX {
                        return Err(format!(
                            "malformed diff: version of account {} cannot be bumped",
                            crate::hash::to_hex(id)
                        ));
                    }
                    if !read_ids.contains(id) {
                        return Err(format!(
                            "stale diff: write to existing account {} is not covered \
                             by read_versions (stale creation or blind write)",
                            crate::hash::to_hex(id)
                        ));
                    }
                    existing.lamports
                }
                None => 0,
            };
            lamport_delta = lamport_delta
                .checked_add(i128::from(written.lamports) - i128::from(existing_lamports))
                .ok_or_else(|| "malformed diff: lamport delta overflow".to_string())?;
        }
        if lamport_delta != -i128::from(diff.fee_charged) {
            return Err(format!(
                "malformed diff: lamport delta {lamport_delta} does not equal \
                 -fee_charged ({})",
                diff.fee_charged
            ));
        }

        Ok(())
    }

    /// Validate `diff` fully, then apply it atomically.
    ///
    /// Validation ([`State::validate_diff`]) completes before any
    /// mutation, so a rejected diff leaves the state byte-for-byte
    /// unchanged. On success every written account is stored with its
    /// version bumped by exactly 1 relative to its pre-commit version;
    /// an account that did not exist before the commit starts at
    /// version 1. The `version` fields inside the diff's writes are
    /// ignored.
    pub fn commit_diff(&mut self, diff: StateDiff) -> Result<(), String> {
        self.commit_diff_with_owner_writes(diff, &[])
    }

    /// [`State::commit_diff`] for a transaction whose owner
    /// programs executed: `owner_writes` names the accounts each
    /// owner program may rewrite/debit (see
    /// `validate_diff_inner`). Everything else validates exactly
    /// as the plain commit.
    pub fn commit_diff_with_owner_writes(
        &mut self,
        diff: StateDiff,
        owner_writes: &[(AccountId, AccountId)],
    ) -> Result<(), String> {
        self.validate_diff_inner(&diff, owner_writes)?;

        // Validation passed and duplicate writes are excluded, so applying
        // the writes in order cannot fail or interfere with itself: each
        // bump reads the pre-commit version of a distinct account.
        for (id, mut account) in diff.writes {
            // Zero-lamport purge: never retain the account,
            // whatever data/owner the write carried. Retain a
            // tombstone so recreation continues the
            // version/nonce sequence instead of resetting it; the
            // write's nonce is the post-execution nonce (validation
            // bounded it to stay-or-advance-by-one).
            if account.lamports == 0 {
                if let Some(existing) = self.accounts.remove(&id) {
                    self.tombstones.insert(
                        id,
                        Tombstone {
                            version: existing.version,
                            nonce: account.nonce,
                        },
                    );
                }
                continue;
            }
            match self.accounts.get(&id) {
                Some(existing) => account.version = existing.version + 1,
                None => match self.tombstones.remove(&id) {
                    // Recreated incarnation: version and nonce
                    // continue from the tombstone, never reset.
                    Some(tombstone) => {
                        account.version = tombstone.version + 1;
                        account.nonce = tombstone.nonce;
                    }
                    None => account.version = 1,
                },
            }
            self.accounts.insert(id, account);
        }
        self.invalidate_root();
        Ok(())
    }

    /// Deterministic commitment to the whole state.
    ///
    /// Accounts are hashed in sorted id order (the [`BTreeMap`] order),
    /// each contributing its id, lamports, owner, nonce, and a
    /// domain-separated hash of its data, preceded by the account count.
    /// The local `version` token is deliberately excluded:
    /// identical logical state must commit identically regardless
    /// of the write history that produced it.
    /// All parts are length-prefixed by [`hash_domain`], so distinct
    /// states cannot alias through part-boundary shifts. The empty state
    /// has a stable root (the hash of a zero account count).
    pub fn state_root(&self) -> [u8; 32] {
        if let Some(root) = *self.root_cache.lock().unwrap_or_else(|e| e.into_inner()) {
            return root;
        }
        // Streaming construction of exactly the `hash_domain`
        // preimage (length-prefixed domain, then length-prefixed
        // parts in the documented order) into one buffer: no
        // per-account part allocations. The root
        // value is byte-identical to the previous construction.
        fn push_part(preimage: &mut Vec<u8>, part: &[u8]) {
            preimage.extend_from_slice(&(part.len() as u64).to_be_bytes());
            preimage.extend_from_slice(part);
        }
        // Per account: 5 parts, each 8-byte length + (32|8|32|8|32).
        let mut preimage =
            Vec::with_capacity(8 + STATE_ROOT_DOMAIN.len() + 16 + self.accounts.len() * 152);
        push_part(&mut preimage, STATE_ROOT_DOMAIN);
        push_part(&mut preimage, &(self.accounts.len() as u64).to_le_bytes());
        for (id, account) in &self.accounts {
            let data_hash = hash_domain(STATE_DATA_DOMAIN, &[&account.data]);
            push_part(&mut preimage, id);
            push_part(&mut preimage, &account.lamports.to_le_bytes());
            push_part(&mut preimage, &account.owner);
            push_part(&mut preimage, &account.nonce.to_le_bytes());
            push_part(&mut preimage, &data_hash);
        }
        let root = crate::hash::sha256(&preimage);
        *self.root_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(root);
        root
    }

    /// Sum of all account lamports. `u128` so the total cannot overflow
    /// for any representable set of `u64` balances.
    pub fn total_lamports(&self) -> u128 {
        self.accounts
            .values()
            .map(|account| account.lamports as u128)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(seed: u8) -> AccountId {
        [seed; 32]
    }

    fn account(lamports: u64, nonce: u64, version: u64) -> AccountState {
        AccountState {
            lamports,
            owner: id(0),
            data: Vec::new(),
            nonce,
            version,
        }
    }

    fn diff(
        read_versions: Vec<(AccountId, u64)>,
        writes: Vec<(AccountId, AccountState)>,
    ) -> StateDiff {
        StateDiff {
            tx_id: id(0xaa),
            seq: 1,
            read_versions,
            writes,
            fee_charged: 0,
            success: true,
        }
    }

    #[test]
    fn insert_and_get() {
        let mut state = State::new();
        assert!(state.is_empty());
        assert_eq!(state.len(), 0);
        assert_eq!(state.get(&id(1)), None);
        assert!(!state.contains(&id(1)));
        assert_eq!(state.version_of(&id(1)), None);
        assert_eq!(state.total_lamports(), 0);

        state.insert(id(1), account(100, 3, 7));
        state.insert(id(2), account(250, 0, 1));

        assert!(!state.is_empty());
        assert_eq!(state.len(), 2);
        assert!(state.contains(&id(1)));
        assert_eq!(state.get(&id(1)), Some(&account(100, 3, 7)));
        assert_eq!(state.version_of(&id(1)), Some(7));
        assert_eq!(state.version_of(&id(2)), Some(1));
        assert_eq!(state.total_lamports(), 350);

        // Insert replaces exactly as supplied, version included.
        state.insert(id(1), account(90, 4, 9));
        assert_eq!(state.get(&id(1)), Some(&account(90, 4, 9)));
        assert_eq!(state.total_lamports(), 340);
    }

    #[test]
    fn commit_bumps_version_by_exactly_one() {
        let mut state = State::new();
        state.insert(id(1), account(100, 0, 7));
        state.insert(id(2), account(50, 0, 3));

        // The version fields inside the writes (999, 0) must be ignored.
        let d = diff(
            vec![(id(1), 7), (id(2), 3)],
            vec![(id(1), account(80, 1, 999)), (id(2), account(70, 0, 0))],
        );
        assert_eq!(state.validate_diff(&d), Ok(()));
        state.commit_diff(d).expect("valid diff commits");

        assert_eq!(state.get(&id(1)), Some(&account(80, 1, 8)));
        assert_eq!(state.get(&id(2)), Some(&account(70, 0, 4)));
        assert_eq!(state.total_lamports(), 150);
    }

    #[test]
    fn stale_diff_rejected_and_state_unchanged() {
        let mut state = State::new();
        state.insert(id(1), account(100, 0, 2));
        state.insert(id(2), account(50, 0, 1));
        let before = state.clone();
        let root_before = state.state_root();

        // Read version 1 for id(1), but it is at version 2: stale.
        let stale = diff(vec![(id(1), 1)], vec![(id(1), account(0, 1, 0))]);
        assert!(state.validate_diff(&stale).is_err());
        assert!(state.commit_diff(stale).is_err());
        assert_eq!(state, before);
        assert_eq!(state.state_root(), root_before);

        // A read of a missing account is stale too, and also atomic even
        // when an earlier write in the same diff would have been fine.
        let missing = diff(
            vec![(id(2), 1), (id(9), 1)],
            vec![(id(2), account(0, 0, 0)), (id(9), account(5, 0, 0))],
        );
        assert!(state.commit_diff(missing).is_err());
        assert_eq!(state, before);
        assert_eq!(state.state_root(), root_before);
    }

    #[test]
    fn duplicate_write_rejected_and_state_unchanged() {
        let mut state = State::new();
        state.insert(id(1), account(100, 0, 1));
        let before = state.clone();

        let dup = diff(
            vec![(id(1), 1)],
            vec![(id(1), account(90, 1, 0)), (id(1), account(80, 1, 0))],
        );
        assert!(state.validate_diff(&dup).is_err());
        assert!(state.commit_diff(dup).is_err());
        assert_eq!(state, before);
    }

    #[test]
    fn new_account_created_via_diff_starts_at_version_one() {
        let mut state = State::new();
        state.insert(id(1), account(100, 0, 5));

        // Supplied version 42 for the new account must be overwritten to 1.
        let d = diff(
            vec![(id(1), 5)],
            vec![(id(1), account(60, 1, 0)), (id(2), account(40, 0, 42))],
        );
        state.commit_diff(d).expect("creation diff commits");

        assert_eq!(state.get(&id(1)), Some(&account(60, 1, 6)));
        assert_eq!(state.get(&id(2)), Some(&account(40, 0, 1)));
        assert_eq!(state.len(), 2);
        assert_eq!(state.total_lamports(), 100);
    }

    #[test]
    fn root_deterministic_regardless_of_insertion_order() {
        let mut a = State::new();
        a.insert(id(3), account(30, 1, 2));
        a.insert(id(1), account(10, 0, 1));
        a.insert(id(2), account(20, 5, 9));

        let mut b = State::new();
        b.insert(id(1), account(10, 0, 1));
        b.insert(id(2), account(20, 5, 9));
        b.insert(id(3), account(30, 1, 2));

        assert_eq!(a, b);
        assert_eq!(a.state_root(), b.state_root());
        // Repeated calls are stable.
        assert_eq!(a.state_root(), a.state_root());
    }

    #[test]
    fn root_changes_on_balance_nonce_and_data_change() {
        let mut base = State::new();
        let mut acct = account(100, 1, 3);
        acct.data = vec![1, 2, 3];
        base.insert(id(1), acct.clone());
        let root = base.state_root();

        let mut by_balance = base.clone();
        let mut changed = acct.clone();
        changed.lamports = 101;
        by_balance.insert(id(1), changed);
        assert_ne!(by_balance.state_root(), root);

        let mut by_nonce = base.clone();
        let mut changed = acct.clone();
        changed.nonce = 2;
        by_nonce.insert(id(1), changed);
        assert_ne!(by_nonce.state_root(), root);

        let mut by_data = base.clone();
        let mut changed = acct.clone();
        changed.data = vec![1, 2, 4];
        by_data.insert(id(1), changed);
        assert_ne!(by_data.state_root(), root);

        let mut by_version = base.clone();
        let mut changed = acct.clone();
        changed.version = 4;
        by_version.insert(id(1), changed);
        // Version is a local concurrency token, not state:
        // identical logical state commits identically.
        assert_eq!(by_version.state_root(), root);

        let mut by_owner = base.clone();
        let mut changed = acct;
        changed.owner = id(7);
        by_owner.insert(id(1), changed);
        assert_ne!(by_owner.state_root(), root);
    }

    #[test]
    fn empty_root_is_stable() {
        let a = State::new();
        let b = State::default();
        assert_eq!(a.state_root(), b.state_root());
        assert_eq!(a.state_root(), a.state_root());

        let mut nonempty = State::new();
        nonempty.insert(id(1), account(0, 0, 1));
        assert_ne!(nonempty.state_root(), a.state_root());
    }

    #[test]
    fn total_lamports_uses_u128() {
        let mut state = State::new();
        state.insert(id(1), account(u64::MAX, 0, 1));
        state.insert(id(2), account(u64::MAX, 0, 1));
        assert_eq!(state.total_lamports(), 2 * u64::MAX as u128);
    }

    #[test]
    fn a4_01_program_owned_zero_purge_cannot_fund_attacker() {
        // Forged diff: zero a program-owned vault, credit the same
        // balance to an attacker. Conservation holds (delta 0,
        // fee 0) and both accounts are read-covered, so only the
        // program-owned debit check can stop it — including at
        // exactly zero lamports.
        let mut state = State::new();
        let mut vault = account(1_000, 3, 7);
        vault.owner = id(9);
        vault.data = vec![1, 2, 3];
        state.insert(id(1), vault.clone());
        state.insert(id(2), account(50, 0, 1));
        let before = state.clone();

        let mut zeroed = vault.clone();
        zeroed.lamports = 0;
        zeroed.data = Vec::new();
        let forged = diff(
            vec![(id(1), 7), (id(2), 1)],
            vec![(id(1), zeroed), (id(2), account(1_050, 0, 0))],
        );
        assert!(state.validate_diff(&forged).is_err());
        assert!(state.commit_diff(forged).is_err());
        assert_eq!(state, before);

        // Same-owner/same-data tombstone shape is still a debit.
        let mut tombstone = vault;
        tombstone.lamports = 0;
        let forged = diff(
            vec![(id(1), 7), (id(2), 1)],
            vec![(id(1), tombstone), (id(2), account(1_050, 0, 0))],
        );
        assert!(state.commit_diff(forged).is_err());
        assert_eq!(state, before);

        // Purging a program-owned account seeded at zero moves no
        // lamports and stays allowed (seeded-state cleanup).
        let mut seeded = State::new();
        let mut dust = account(0, 0, 1);
        dust.owner = id(9);
        dust.data = vec![7];
        seeded.insert(id(1), dust);
        let purge = diff(vec![(id(1), 1)], vec![(id(1), account(0, 0, 0))]);
        seeded
            .commit_diff(purge)
            .expect("zero-seeded purge commits");
        assert!(!seeded.contains(&id(1)));
    }

    #[test]
    fn a4_05_a4_24_delete_recreate_continues_version_and_nonce() {
        let mut state = State::new();
        state.insert(id(1), account(100, 5, 1));
        state.insert(id(2), account(100, 0, 1));
        // Drain id(1) to zero (nonce advances to 6 in the write, as
        // a fee-paying purge carries), crediting id(2).
        let drain = diff(
            vec![(id(1), 1), (id(2), 1)],
            vec![(id(1), account(0, 6, 0)), (id(2), account(200, 0, 0))],
        );
        state.commit_diff(drain).expect("drain commits");
        assert!(!state.contains(&id(1)));

        // Recreate id(1): version/nonce continue from the tombstone
        // instead of resetting to 1/0, so a diff built against the
        // old incarnation at version 1 is stale against the new one.
        let recreate = diff(
            vec![(id(2), 2)],
            vec![(id(2), account(150, 0, 0)), (id(1), account(50, 0, 0))],
        );
        state.commit_diff(recreate).expect("recreate commits");
        assert_eq!(state.get(&id(1)), Some(&account(50, 6, 2)));

        let stale = diff(vec![(id(1), 1)], vec![(id(1), account(50, 6, 0))]);
        assert!(state.validate_diff(&stale).is_err());
    }

    #[test]
    fn a4_24_insert_checked_rejects_zero_and_oversize() {
        let mut state = State::new();
        assert!(state.insert_checked(id(1), account(0, 0, 1)).is_err());
        assert!(!state.contains(&id(1)));
        let mut big = account(10, 0, 1);
        big.data = vec![0; MAX_ACCOUNT_DATA_BYTES + 1];
        assert!(state.insert_checked(id(1), big).is_err());
        assert!(!state.contains(&id(1)));
        state
            .insert_checked(id(1), account(10, 0, 1))
            .expect("valid seed inserts");
        assert!(state.contains(&id(1)));
    }
}
