//! Bank slot lifecycle + versioned AccountsDB index model (standalone).
//!
//! In simple words: a *bank* is the state of the chain at one slot.
//! A bank is born from a frozen parent bank, accepts account writes
//! while it is open, then freezes (its hash is fixed forever), and
//! later may become the *root*: the slot everyone agrees can never be
//! rolled back. Example: genesis slot 0 is rooted, bank 1 opens on
//! top of it, writes land in bank 1, bank 1 freezes, bank 2 opens on
//! bank 1, and when consensus roots slot 1, every fork that does not
//! contain slot 1 and all account history below slot 1 are pruned.
//! Rolling back means throwing away a bank (and its descendants) and
//! returning to its parent, exactly as if those slots never happened.
//!
//! # What this module is
//!
//! * [`BankForks`]: the bank manager. Banks keyed by slot, each with
//!   a parent pointer, an ancestor set, and a lifecycle
//!   `Open -> Frozen -> Rooted` (rooted implies frozen; there is no
//!   reopening and no un-rooting).
//! * [`AccountsIndex`]: the versioned account store underneath.
//!   Every write appends (or replaces, within the same slot) an
//!   entry `(slot, version, Option<Account>)`; `None` is a tombstone
//!   (deleted / purged account). Reads for a bank only see entries
//!   whose slot is that bank or one of its ancestors, so divergent
//!   forks cannot see each other's writes even though they share one
//!   index. This is the ancestor-set model canonical AccountsDB
//!   uses, reduced to deterministic `BTreeMap` storage.
//! * Versioned writes: [`BankForks::write_account`] takes the
//!   version the caller read (`None` = "account must be absent") and
//!   rejects the write if the bank-visible version has moved. A
//!   rejected write mutates nothing.
//! * Rent collection model: [`BankForks::collect_rent`] assesses
//!   every bank-visible account in sorted order, charges
//!   non-exempt accounts at most once per epoch, burns the
//!   configured percentage, tracks the distributable remainder, and
//!   purges accounts charged to zero. Collection is **disabled by
//!   default**, matching current clusters where the rent-exempt
//!   minimum is a refundable storage deposit and ongoing collection
//!   does not run; a disabled collection still reports the exact
//!   assessment and deducts nothing.
//! * Snapshot manifest: [`BankForks::snapshot_manifest`] exports a
//!   frozen/rooted bank as a canonical, bounded binary manifest
//!   (per-account hashes, no account data) that can be encoded,
//!   decoded, and verified against its own state root;
//!   [`BankForks::restore_from_snapshot`] is the persistence
//!   counterpart, rebuilding the rooted bank from a manifest plus
//!   hash-verified account data under a consensus-trusted bank
//!   hash, preserving versions and lamport totals exactly.
//! * Rollback and rooted pruning with explicit bounds:
//!   [`BankForks::rollback_to_parent`], [`BankForks::rollback_to`],
//!   and [`BankForks::set_root`] all return exact removal reports,
//!   and [`BankConfig`] caps banks, root distance, live accounts,
//!   and total data bytes so memory growth is bounded by
//!   configuration, not by peer behaviour.
//!
//! # Hashing: caller-supplied, never custom crypto
//!
//! State roots, bank hashes, and manifest hashes go through the
//! [`BankHasher`] trait. The hasher must bind the domain and every
//! part unambiguously (the in-tree implementation,
//! `crate::hash::hash_domain`, length-prefixes each part). This
//! module deliberately contains no hash implementation of its own,
//! so it can be path-included and verified standalone before the
//! coordinator wires it into `lib.rs` with a `hash_domain` adapter.
//! A hash here is a state commitment, not authorization: it proves
//! nothing about who produced a bank.
//!
//! # Honest limits (integration notes)
//!
//! * This is a deterministic in-memory model, not a storage engine:
//!   no append-vecs, no mmap, no background cleaning, no
//!   persistence. Reads scan an account's entry list; writes and
//!   rent collection are `O(visible accounts)` in the worst case.
//!   It proves lifecycle/visibility/pruning semantics, not
//!   AccountsDB performance.
//! * Account `version` is a global write sequence number (unique,
//!   strictly increasing per write), not the per-account counter
//!   `state::State` maintains. It is a local optimistic-concurrency
//!   token only and is excluded from every commitment (state root,
//!   bank hash), so identical logical state commits identically
//!   regardless of write order/history.
//! * The state-root preimage includes `executable` and `rent_epoch`
//!   and excludes the local `nonce` field `state::AccountState`
//!   carries, so roots here do not equal `state::State::state_root`
//!   for the same accounts. One canonical root definition must win
//!   at integration time; nothing here claims devnet root equality.
//! * Rent parameters are caller-supplied cluster facts. The
//!   defaults are the legacy parameters (see [`RentConfig`]); the
//!   live `lamports_per_byte` step (SIMD-0437) must be read from
//!   the Rent sysvar and converted by the caller, never assumed.
//! * Fork choice, voting, and finality are not modelled: `set_root`
//!   records a root decision made elsewhere (consensus), it does
//!   not make one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A slot number.
pub type Slot = u64;
/// A 32-byte account identifier (matches `types::AccountId`).
pub type AccountId = [u8; 32];
/// A 32-byte hash/commitment value.
pub type Hash32 = [u8; 32];
/// The all-zero hash, used for "no parent bank hash".
pub const ZERO_HASH: Hash32 = [0; 32];

/// Maximum permitted account data length (10 MiB, canonical
/// `MAX_PERMITTED_DATA_LENGTH`).
pub const MAX_ACCOUNT_DATA_BYTES: usize = 10 * 1024 * 1024;
/// Fixed per-account metadata bytes charged in the rent calculation.
pub const ACCOUNT_STORAGE_OVERHEAD: u64 = 128;
/// `rent_epoch` value marking an account exempt from collection.
pub const RENT_EXEMPT_RENT_EPOCH: u64 = u64::MAX;
/// Snapshot manifest format version.
pub const MANIFEST_VERSION: u32 = 2;
/// Hard cap on manifest account entries accepted by the decoder,
/// checked before any allocation sized by the count.
pub const MAX_MANIFEST_ACCOUNTS: u64 = 100_000_000;
/// Magic prefix of an encoded snapshot manifest.
pub const MANIFEST_MAGIC: &[u8; 8] = b"SHCBANK1";
/// Largest manifest row version [`BankForks::restore_from_snapshot`]
/// accepts. Row versions are local optimistic-concurrency tokens,
/// deliberately excluded from the state root and bank hash
/// so the trusted-bank-hash check does **not**
/// authenticate them: a tampered manifest could otherwise carry a
/// version near `u64::MAX`, pass trusted verification, and restore
/// into a bank whose version sequence is exhausted, bricking every
/// future write. No real bank can assign half the `u64` sequence
/// (one increment per write), and every accepted snapshot keeps at
/// least `2^63` writes of headroom.
pub const MAX_RESTORABLE_VERSION: u64 = u64::MAX / 2;

const STATE_ROOT_DOMAIN: &[u8] = b"shc-bank-state-root-v3";
const CONFIG_DOMAIN: &[u8] = b"shc-bank-config-v1";
const ACCOUNT_DATA_DOMAIN: &[u8] = b"shc-bank-account-data-v1";

/// The one account-data hash preimage, shared by freeze, snapshot
/// export, restore, and the persisted bank-snapshot bundle in
/// `crate::persist`, so a bundle can prove every data blob matches
/// its manifest row before any restore is attempted.
pub(crate) fn account_data_hash(hasher: &dyn BankHasher, data: &[u8]) -> Hash32 {
    hasher.hash_domain(ACCOUNT_DATA_DOMAIN, &[data])
}
const BANK_HASH_DOMAIN: &[u8] = b"shc-bank-hash-v2";
const MANIFEST_HASH_DOMAIN: &[u8] = b"shc-bank-manifest-v1";

/// Caller-supplied domain-separated hasher. See the module docs:
/// in-tree this is `crate::hash::hash_domain`; a hasher that ignores
/// the domain or any part would silently break every commitment
/// below.
pub trait BankHasher {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> Hash32;
}

/// One account, canonical field set. The local `nonce`/`version`
/// fields of `state::AccountState` are not duplicated here: the
/// version lives on the index entry, and a system account's nonce
/// is part of its data in canonical state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub lamports: u64,
    pub owner: AccountId,
    pub data: Vec<u8>,
    pub executable: bool,
    pub rent_epoch: u64,
}

impl Account {
    /// A plain system-owned account with no data.
    pub fn system(lamports: u64) -> Self {
        Self {
            lamports,
            owner: [0; 32],
            data: Vec::new(),
            executable: false,
            rent_epoch: 0,
        }
    }
}

/// One versioned index entry. `account: None` is a tombstone: the
/// account was deleted or purged at `slot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountVersion {
    pub slot: Slot,
    /// Global write sequence number; unique across the index and
    /// strictly increasing in write order, so pruning can never
    /// cause a version to be reused.
    pub version: u64,
    pub account: Option<Account>,
}

/// The versioned account store: per account, entries sorted by
/// strictly increasing slot (at most one entry per slot; a second
/// write in the same slot replaces the first and bumps the
/// version). Iteration is always in sorted [`AccountId`] order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountsIndex {
    entries: BTreeMap<AccountId, Vec<AccountVersion>>,
    /// Next global write sequence number to assign (starts at 1;
    /// version 0 is never assigned, so it can mean "none").
    next_version: u64,
}

/// Exact retained-size accounting over every index entry,
/// live, historical, fork, and tombstone alike (growth
/// measurement). `retained_data_bytes` sums the account-data
/// payload of every retained entry; it deliberately excludes
/// in-memory container overhead (BTree nodes, `Vec` capacity),
/// which this model does not measure and must not invent.
/// Compare against a bank's live totals to get write/state
/// amplification; see `state_fabric::measure_growth`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IndexStats {
    /// Total retained entries across all account ids.
    pub entries: usize,
    /// Distinct account ids with at least one retained entry.
    pub account_ids: usize,
    /// Retained entries that are tombstones (`account: None`).
    pub tombstone_entries: usize,
    /// Retained entries carrying a live account version.
    pub account_entries: usize,
    /// Sum of `data.len()` over every retained account entry.
    /// `u128` so the sum is exact for any representable index.
    pub retained_data_bytes: u128,
    /// Next global write-sequence version to assign. Rejected
    /// (stale) writes never advance it; see
    /// [`BankForks::write_account`].
    pub next_version: u64,
}

impl AccountsIndex {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            next_version: 1,
        }
    }

    /// Exact retained-size accounting; see [`IndexStats`].
    /// O(entries): a measurement call, not a hot-path accessor.
    pub fn stats(&self) -> IndexStats {
        let mut stats = IndexStats {
            account_ids: self.entries.len(),
            next_version: self.next_version,
            ..IndexStats::default()
        };
        for list in self.entries.values() {
            for entry in list {
                stats.entries += 1;
                match &entry.account {
                    Some(account) => {
                        stats.account_entries += 1;
                        stats.retained_data_bytes += account.data.len() as u128;
                    }
                    None => stats.tombstone_entries += 1,
                }
            }
        }
        stats
    }

    /// Total index entries across all accounts (live + tombstone +
    /// historical). This is the number rooted pruning bounds.
    pub fn entry_count(&self) -> usize {
        self.entries.values().map(Vec::len).sum()
    }

    /// Distinct account ids with at least one entry.
    pub fn account_id_count(&self) -> usize {
        self.entries.len()
    }

    /// All entries for one account, oldest slot first.
    pub fn entries_for(&self, id: &AccountId) -> &[AccountVersion] {
        self.entries.get(id).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The entry visible to a bank whose visible slot set is
    /// `visible` (the bank's slot plus its ancestors): the entry
    /// with the greatest slot in that set, if any. Entries from
    /// divergent forks are invisible by construction.
    pub fn visible_entry<'a>(
        &'a self,
        id: &AccountId,
        visible: &BTreeSet<Slot>,
    ) -> Option<&'a AccountVersion> {
        self.entries_for(id)
            .iter()
            .rev()
            .find(|entry| visible.contains(&entry.slot))
    }

    /// As [`AccountsIndex::visible_entry`] for a bank's slot +
    /// ancestor set, without cloning the set per call.
    fn visible_entry_for_bank<'a>(
        &'a self,
        id: &AccountId,
        bank_slot: Slot,
        ancestors: &BTreeSet<Slot>,
    ) -> Option<&'a AccountVersion> {
        self.entries_for(id)
            .iter()
            .rev()
            .find(|entry| entry.slot == bank_slot || ancestors.contains(&entry.slot))
    }

    /// Write `account` (or a tombstone when `None`, or when the
    /// account holds zero lamports: canonical state purges
    /// zero-lamport accounts, so they are stored as tombstones)
    /// at `slot`. Returns the assigned version.
    ///
    /// This is the raw index write; lifecycle, expected-version,
    /// and bound checks live in [`BankForks::write_account`].
    fn write(
        &mut self,
        slot: Slot,
        id: AccountId,
        account: Option<Account>,
    ) -> Result<u64, BankError> {
        let account = match account {
            Some(account) if account.lamports == 0 => None,
            other => other,
        };
        if let Some(account) = &account
            && account.data.len() > MAX_ACCOUNT_DATA_BYTES
        {
            return Err(BankError::AccountDataTooLarge {
                len: account.data.len(),
                max: MAX_ACCOUNT_DATA_BYTES,
            });
        }
        let version = self.next_version;
        self.next_version = version.checked_add(1).ok_or(BankError::Overflow)?;
        let list = self.entries.entry(id).or_default();
        match list.binary_search_by_key(&slot, |entry| entry.slot) {
            Ok(pos) => {
                list[pos] = AccountVersion {
                    slot,
                    version,
                    account,
                };
            }
            Err(pos) => list.insert(
                pos,
                AccountVersion {
                    slot,
                    version,
                    account,
                },
            ),
        }
        Ok(version)
    }

    /// Remove the entry at `slot` for `id` (dropping the account
    /// id if its list empties) and return a freshly allocated
    /// version. Used when a delete needs no tombstone: the account
    /// has no live ancestor entry to shadow, so retaining a
    /// tombstone would be pure index growth — create/delete cycles
    /// over distinct ids in one bank could otherwise grow the
    /// index without bound while live-account/data bounds never
    /// trigger. The version sequence still advances (checked
    /// before any mutation), so the returned delete token is
    /// strictly greater than the deleted entry's version and no
    /// version is ever reused.
    fn remove_entry_allocating_version(
        &mut self,
        slot: Slot,
        id: &AccountId,
    ) -> Result<u64, BankError> {
        let version = self.next_version;
        let next_version = version.checked_add(1).ok_or(BankError::Overflow)?;
        if let Some(list) = self.entries.get_mut(id) {
            list.retain(|entry| entry.slot != slot);
            if list.is_empty() {
                self.entries.remove(id);
            }
        }
        self.next_version = next_version;
        Ok(version)
    }

    /// Drop every entry whose slot is in `slots`; drop account ids
    /// left with no entries. Returns `(entries_removed,
    /// account_ids_removed)`.
    fn remove_slots(&mut self, slots: &BTreeSet<Slot>) -> (usize, usize) {
        let mut entries_removed = 0usize;
        let mut ids_removed = 0usize;
        self.entries.retain(|_, list| {
            let before = list.len();
            list.retain(|entry| !slots.contains(&entry.slot));
            entries_removed += before - list.len();
            if list.is_empty() {
                ids_removed += 1;
                false
            } else {
                true
            }
        });
        (entries_removed, ids_removed)
    }
}

/// Bank lifecycle state. Transitions are one-way:
/// `Open -> Frozen -> Rooted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BankStatus {
    /// Accepting writes and rent collection.
    Open,
    /// Hash fixed; children may be built on it; no more writes.
    Frozen,
    /// Frozen and rooted: can never be rolled back or pruned away.
    Rooted,
}

/// Rent collection parameters. All values are caller-supplied
/// cluster facts; the defaults are the legacy parameters
/// (`lamports_per_byte_year = 3_480`, exemption at two years of
/// rent, 50% burn) with collection disabled, which is the current
/// cluster behaviour. With the defaults the exempt minimum is
/// `(128 + data_len) * 6_960`, matching the post-SIMD-0194 default
/// `lamports_per_byte`. A cluster on a later SIMD-0437 step must
/// pass its actual rate (converted to a per-year figure) in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RentConfig {
    pub lamports_per_byte_year: u64,
    /// Years of rent an account must hold to be exempt (legacy: 2).
    pub exemption_years: u64,
    /// Epochs per year, used to pro-rate the per-epoch due.
    pub epochs_per_year: u64,
    /// Percentage of collected rent that is burned (0..=100).
    pub burn_percent: u8,
    /// Whether collection actually deducts. Disabled by default.
    pub collection_enabled: bool,
}

impl Default for RentConfig {
    fn default() -> Self {
        Self {
            lamports_per_byte_year: 3_480,
            exemption_years: 2,
            epochs_per_year: 182,
            burn_percent: 50,
            collection_enabled: false,
        }
    }
}

impl RentConfig {
    fn validate(&self) -> Result<(), BankError> {
        if self.exemption_years == 0 || self.epochs_per_year == 0 || self.burn_percent > 100 {
            return Err(BankError::InvalidConfig);
        }
        Ok(())
    }

    /// Lamports an account with `data_len` bytes must hold to be
    /// rent-exempt: `(128 + data_len) * rate * exemption_years`,
    /// checked. Rejects data above the canonical maximum even at a
    /// zero rate.
    pub fn rent_exempt_minimum(&self, data_len: usize) -> Result<u64, BankError> {
        // Standalone callers can construct any field values; never
        // silently treat a zero exemption period as "everything is
        // exempt" (validate() rejects it as a config).
        if self.exemption_years == 0 {
            return Err(BankError::InvalidConfig);
        }
        if data_len > MAX_ACCOUNT_DATA_BYTES {
            return Err(BankError::AccountDataTooLarge {
                len: data_len,
                max: MAX_ACCOUNT_DATA_BYTES,
            });
        }
        (ACCOUNT_STORAGE_OVERHEAD + data_len as u64)
            .checked_mul(self.lamports_per_byte_year)
            .and_then(|yearly| yearly.checked_mul(self.exemption_years))
            .ok_or(BankError::Overflow)
    }

    /// Rent due for one epoch for a non-exempt account:
    /// `ceil((128 + data_len) * rate / epochs_per_year)`, checked.
    /// The caller caps this at the account balance.
    pub fn rent_due_per_epoch(&self, data_len: usize) -> Result<u64, BankError> {
        // div_ceil(0) would panic; a zero epochs-per-year is an
        // invalid config, reported explicitly like everywhere else.
        if self.epochs_per_year == 0 {
            return Err(BankError::InvalidConfig);
        }
        if data_len > MAX_ACCOUNT_DATA_BYTES {
            return Err(BankError::AccountDataTooLarge {
                len: data_len,
                max: MAX_ACCOUNT_DATA_BYTES,
            });
        }
        let yearly = (ACCOUNT_STORAGE_OVERHEAD + data_len as u64)
            .checked_mul(self.lamports_per_byte_year)
            .ok_or(BankError::Overflow)?;
        Ok(yearly.div_ceil(self.epochs_per_year))
    }

    /// Whether an account holding `lamports` with `data_len` bytes
    /// is rent-exempt by balance.
    pub fn is_exempt(&self, lamports: u64, data_len: usize) -> Result<bool, BankError> {
        Ok(lamports >= self.rent_exempt_minimum(data_len)?)
    }
}

/// Bounds and cluster parameters for a [`BankForks`]. Every bound
/// is enforced with an explicit error; nothing grows past them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BankConfig {
    /// Maximum banks retained at once (root + forks + tips).
    pub max_banks: usize,
    /// Maximum `slot - root_slot` for a new bank. Forces rooting
    /// (and therefore pruning) instead of unbounded unrooted
    /// history.
    pub max_root_distance_slots: u64,
    /// Maximum live accounts visible to any one bank.
    pub max_accounts: usize,
    /// Maximum summed account data bytes visible to any one bank.
    pub max_total_data_bytes: u64,
    /// Slots per epoch; epoch is `slot / slots_per_epoch`.
    pub slots_per_epoch: u64,
    pub rent: RentConfig,
}

impl Default for BankConfig {
    fn default() -> Self {
        Self {
            max_banks: 1_024,
            max_root_distance_slots: 4_096,
            max_accounts: 10_000_000,
            max_total_data_bytes: 64 * 1024 * 1024 * 1024,
            slots_per_epoch: 432_000,
            rent: RentConfig::default(),
        }
    }
}

impl BankConfig {
    fn validate(&self) -> Result<(), BankError> {
        if self.max_banks == 0 || self.slots_per_epoch == 0 {
            return Err(BankError::InvalidConfig);
        }
        self.rent.validate()
    }
}

/// One bank: state at one slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bank {
    pub slot: Slot,
    pub parent_slot: Option<Slot>,
    pub status: BankStatus,
    /// Ancestor slots (parent chain up to and including the root
    /// at creation time). Visible slots are `ancestors ∪ {slot}`.
    /// Pruned to `>= root` when the root advances, so its size is
    /// bounded by `max_root_distance_slots`.
    pub ancestors: BTreeSet<Slot>,
    pub epoch: u64,
    pub tx_count: u64,
    /// Live accounts visible to this bank (maintained exactly on
    /// every write; inherited from the parent at creation).
    pub live_accounts: usize,
    /// Summed data bytes of live visible accounts.
    pub total_data_bytes: u64,
    /// Summed lamports of live visible accounts.
    pub capitalization: u128,
    /// Rent actually deducted in this bank (0 while collection is
    /// disabled).
    pub rent_collected: u64,
    /// Portion of `rent_collected` burned.
    pub rent_burned: u64,
    /// Portion of `rent_collected` distributable to validators.
    /// Accounting only: distribution itself is a consensus/rewards
    /// concern outside this model.
    pub rent_distributable: u64,
    /// State root, fixed at freeze time.
    pub state_root: Option<Hash32>,
    /// Bank hash, fixed at freeze time; binds slot, parent
    /// slot/hash, state root, epoch, tx count, capitalization,
    /// live accounts, total data bytes, rent accounting, and the
    /// consensus-config digest.
    pub bank_hash: Option<Hash32>,
    /// Parent bank hash recorded at creation (`ZERO_HASH` for
    /// genesis).
    pub parent_bank_hash: Hash32,
}

impl Bank {
    /// Slots whose index entries this bank can see.
    pub fn visible_slots(&self) -> BTreeSet<Slot> {
        let mut visible = self.ancestors.clone();
        visible.insert(self.slot);
        visible
    }

    pub fn is_frozen(&self) -> bool {
        matches!(self.status, BankStatus::Frozen | BankStatus::Rooted)
    }
}

/// Exact result of a rent collection pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RentReport {
    pub slot: Slot,
    pub epoch: u64,
    /// Whether collection deducted (config) or only assessed.
    pub collection_enabled: bool,
    /// Live accounts examined.
    pub assessed: usize,
    /// Accounts exempt by balance or `rent_epoch == u64::MAX`.
    pub exempt: usize,
    /// Non-exempt accounts already charged this epoch (skipped, so
    /// collection is idempotent within an epoch).
    pub already_collected: usize,
    /// Accounts that owed rent this epoch.
    pub charged_accounts: usize,
    /// Accounts charged down to zero and purged (tombstoned).
    pub purged_accounts: usize,
    /// Total lamports deducted (0 when collection is disabled;
    /// see `would_collect`).
    pub lamports_collected: u64,
    /// Lamports that would be collected if enabled. Equals
    /// `lamports_collected` when enabled.
    pub would_collect: u64,
    /// `floor(collected * burn_percent / 100)`.
    pub burned: u64,
    /// `collected - burned`. Conservation:
    /// `lamports_collected == burned + distributable` always.
    pub distributable: u64,
}

/// Exact result of a rollback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RollbackReport {
    /// Slot rolled back to (the surviving parent / target).
    pub target_slot: Slot,
    pub banks_removed: usize,
    pub entries_removed: usize,
    pub account_ids_removed: usize,
}

/// Exact result of advancing the root (rooted pruning).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub old_root: Slot,
    pub new_root: Slot,
    /// Banks discarded: ancestors of the new root and every fork
    /// not containing it.
    pub banks_removed: usize,
    /// Index entries discarded: fork history plus all history at
    /// or below the new root except the one rooted entry kept per
    /// live-at-root account.
    pub entries_removed: usize,
    /// Account ids left with no entries at all.
    pub account_ids_removed: usize,
    /// Live accounts at the new root; after pruning, entries at or
    /// below the root number exactly this many.
    pub live_at_root: usize,
}

/// Current size against the configured bounds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BoundsReport {
    pub root_slot: Slot,
    pub banks: usize,
    pub max_banks: usize,
    pub index_entries: usize,
    pub index_account_ids: usize,
    /// Largest `slot - root_slot` among retained banks.
    pub max_root_distance: u64,
    pub max_root_distance_slots: u64,
}

/// One account row in a snapshot manifest: everything needed to
/// verify the state root without carrying account data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestAccount {
    pub id: AccountId,
    pub lamports: u64,
    pub owner: AccountId,
    pub executable: bool,
    pub rent_epoch: u64,
    pub version: u64,
    pub data_len: u64,
    pub data_hash: Hash32,
}

/// Snapshot manifest exported from a frozen/rooted bank. Accounts
/// are in strictly increasing id order. The manifest carries data
/// hashes, not data: restoring state additionally requires the
/// account data itself, verified against `data_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub version: u32,
    pub slot: Slot,
    pub parent_slot: Option<Slot>,
    pub epoch: u64,
    pub bank_hash: Hash32,
    pub state_root: Hash32,
    pub account_count: u64,
    pub total_lamports: u128,
    pub total_data_bytes: u64,
    /// Header bindings so `bank_hash` can be recomputed from the
    /// manifest alone: parent hash, tx count,
    /// rent accounting, epoch length, and consensus-config digest.
    pub parent_bank_hash: Hash32,
    pub tx_count: u64,
    pub rent_collected: u64,
    pub rent_burned: u64,
    pub rent_distributable: u64,
    pub slots_per_epoch: u64,
    pub config_digest: Hash32,
    pub accounts: Vec<ManifestAccount>,
}

/// Digest of the consensus-relevant configuration (epoch length +
/// rent parameters). Local resource bounds (`max_banks` etc.) are
/// deliberately excluded: validators with different local bounds
/// must still agree on the bank hash.
pub fn config_digest(hasher: &dyn BankHasher, config: &BankConfig) -> Hash32 {
    hasher.hash_domain(
        CONFIG_DOMAIN,
        &[
            &config.slots_per_epoch.to_le_bytes(),
            &config.rent.lamports_per_byte_year.to_le_bytes(),
            &config.rent.exemption_years.to_le_bytes(),
            &config.rent.epochs_per_year.to_le_bytes(),
            &[config.rent.burn_percent],
            &[config.rent.collection_enabled as u8],
        ],
    )
}

/// The one bank-hash preimage, shared by freeze and manifest
/// verification so they cannot drift. Binds slot,
/// parent slot/hash, state root, epoch, tx count, capitalization,
/// live-account count, total data bytes, rent accounting, and the
/// consensus-config digest.
#[allow(clippy::too_many_arguments)]
fn compute_bank_hash(
    hasher: &dyn BankHasher,
    slot: Slot,
    parent_slot: Option<Slot>,
    parent_bank_hash: &Hash32,
    state_root: &Hash32,
    epoch: u64,
    tx_count: u64,
    capitalization: u128,
    live_accounts: u64,
    total_data_bytes: u64,
    rent_collected: u64,
    rent_burned: u64,
    rent_distributable: u64,
    cfg_digest: &Hash32,
) -> Hash32 {
    hasher.hash_domain(
        BANK_HASH_DOMAIN,
        &[
            &slot.to_le_bytes(),
            &[parent_slot.is_some() as u8],
            &parent_slot.unwrap_or(0).to_le_bytes(),
            parent_bank_hash,
            state_root,
            &epoch.to_le_bytes(),
            &tx_count.to_le_bytes(),
            &capitalization.to_le_bytes(),
            &live_accounts.to_le_bytes(),
            &total_data_bytes.to_le_bytes(),
            &rent_collected.to_le_bytes(),
            &rent_burned.to_le_bytes(),
            &rent_distributable.to_le_bytes(),
            cfg_digest,
        ],
    )
}

/// Fixed encoded size of one manifest account row.
const MANIFEST_ACCOUNT_LEN: usize = 32 + 8 + 32 + 1 + 8 + 8 + 8 + 32;
/// Fixed encoded manifest header size (everything before rows).
const MANIFEST_HEADER_LEN: usize =
    8 + 4 + 8 + 1 + 8 + 8 + 32 + 32 + 8 + 16 + 8 + 32 + 8 + 24 + 8 + 32;

impl SnapshotManifest {
    /// State root recomputed from the manifest rows alone, using
    /// the same preimage as [`BankForks::state_root`].
    pub fn recomputed_state_root(&self, hasher: &dyn BankHasher) -> Hash32 {
        state_root_from_rows(
            hasher,
            self.accounts.iter().map(|row| {
                (
                    &row.id,
                    row.lamports,
                    &row.owner,
                    row.executable,
                    row.rent_epoch,
                    row.data_len,
                    &row.data_hash,
                )
            }),
            self.accounts.len() as u64,
        )
    }

    /// Verify internal consistency ONLY: sorted unique ids,
    /// count/totals, header bindings (parent slot, epoch, rent
    /// conservation, version uniqueness), state root, and bank
    /// hash recomputed from the header. This proves the manifest
    /// agrees with itself, NOT that it is authentic — anyone can
    /// fabricate a self-consistent manifest. Bootstrap must use
    /// [`SnapshotManifest::verify_against_trusted_bank_hash`]
    /// with a consensus-trusted hash.
    pub fn verify_internal_consistency(&self, hasher: &dyn BankHasher) -> Result<(), BankError> {
        if self.version != MANIFEST_VERSION {
            return Err(BankError::ManifestInvalid("unsupported version"));
        }
        if self.account_count != self.accounts.len() as u64
            || self.account_count > MAX_MANIFEST_ACCOUNTS
        {
            return Err(BankError::ManifestInvalid("account count mismatch"));
        }
        if let Some(parent) = self.parent_slot
            && parent >= self.slot
        {
            return Err(BankError::ManifestInvalid("parent slot not before slot"));
        }
        if self.parent_slot.is_none() && self.parent_bank_hash != ZERO_HASH {
            return Err(BankError::ManifestInvalid(
                "genesis manifest with non-zero parent hash",
            ));
        }
        if self.slots_per_epoch == 0 || self.epoch != self.slot / self.slots_per_epoch {
            return Err(BankError::ManifestInvalid("epoch inconsistent with slot"));
        }
        if self.rent_burned.checked_add(self.rent_distributable) != Some(self.rent_collected) {
            return Err(BankError::ManifestInvalid(
                "rent accounting does not conserve",
            ));
        }
        let max_data = self
            .account_count
            .checked_mul(MAX_ACCOUNT_DATA_BYTES as u64)
            .ok_or(BankError::Overflow)?;
        if self.total_data_bytes > max_data {
            return Err(BankError::ManifestInvalid("total data bytes above bound"));
        }
        let mut total_lamports: u128 = 0;
        let mut total_data_bytes: u64 = 0;
        let mut versions = BTreeSet::new();
        for pair in self.accounts.windows(2) {
            if pair[0].id >= pair[1].id {
                return Err(BankError::ManifestInvalid("accounts not strictly sorted"));
            }
        }
        for row in &self.accounts {
            if row.lamports == 0 {
                return Err(BankError::ManifestInvalid("zero-lamport account row"));
            }
            if row.data_len > MAX_ACCOUNT_DATA_BYTES as u64 {
                return Err(BankError::ManifestInvalid("account data too large"));
            }
            if row.version == 0 || !versions.insert(row.version) {
                return Err(BankError::ManifestInvalid("row version zero or duplicated"));
            }
            // Same field invariants write_account/genesis enforce, so
            // a restored bank can never start from state the write
            // path would have rejected. The rent-exempt marker is
            // exempt from the future-epoch check (and may sit below
            // the exempt minimum in legacy/genesis state).
            if row.rent_epoch != RENT_EXEMPT_RENT_EPOCH && row.rent_epoch > self.epoch {
                return Err(BankError::ManifestInvalid("rent_epoch in the future"));
            }
            if row.executable && row.owner == [0; 32] {
                return Err(BankError::ManifestInvalid(
                    "executable account owned by system program",
                ));
            }
            total_lamports = total_lamports
                .checked_add(row.lamports as u128)
                .ok_or(BankError::Overflow)?;
            total_data_bytes = total_data_bytes
                .checked_add(row.data_len)
                .ok_or(BankError::Overflow)?;
        }
        if total_lamports != self.total_lamports {
            return Err(BankError::ManifestInvalid("total lamports mismatch"));
        }
        if total_data_bytes != self.total_data_bytes {
            return Err(BankError::ManifestInvalid("total data bytes mismatch"));
        }
        if self.recomputed_state_root(hasher) != self.state_root {
            return Err(BankError::ManifestInvalid("state root mismatch"));
        }
        let recomputed_bank_hash = compute_bank_hash(
            hasher,
            self.slot,
            self.parent_slot,
            &self.parent_bank_hash,
            &self.state_root,
            self.epoch,
            self.tx_count,
            self.total_lamports,
            self.account_count,
            self.total_data_bytes,
            self.rent_collected,
            self.rent_burned,
            self.rent_distributable,
            &self.config_digest,
        );
        if recomputed_bank_hash != self.bank_hash {
            return Err(BankError::ManifestInvalid("bank hash mismatch"));
        }
        Ok(())
    }

    /// Authenticity check for bootstrap: internal consistency
    /// plus equality with a bank hash obtained from a trusted
    /// consensus source. Without the trusted comparison a manifest
    /// proves nothing about who produced it.
    pub fn verify_against_trusted_bank_hash(
        &self,
        hasher: &dyn BankHasher,
        trusted_bank_hash: &Hash32,
    ) -> Result<(), BankError> {
        self.verify_internal_consistency(hasher)?;
        if &self.bank_hash != trusted_bank_hash {
            return Err(BankError::ManifestInvalid(
                "bank hash does not match trusted consensus hash",
            ));
        }
        Ok(())
    }

    /// As above, additionally requiring the manifest's consensus
    /// configuration to match the local one.
    pub fn verify_against_trusted(
        &self,
        hasher: &dyn BankHasher,
        trusted_bank_hash: &Hash32,
        config: &BankConfig,
    ) -> Result<(), BankError> {
        self.verify_against_trusted_bank_hash(hasher, trusted_bank_hash)?;
        if self.slots_per_epoch != config.slots_per_epoch
            || self.config_digest != config_digest(hasher, config)
        {
            return Err(BankError::ManifestInvalid(
                "manifest config does not match local consensus config",
            ));
        }
        Ok(())
    }

    /// Canonical binary encoding: fixed header, then fixed-size
    /// rows in id order, all little-endian. Deterministic for a
    /// given manifest.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            MANIFEST_HEADER_LEN
                .saturating_add(self.accounts.len().saturating_mul(MANIFEST_ACCOUNT_LEN)),
        );
        out.extend_from_slice(MANIFEST_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.slot.to_le_bytes());
        match self.parent_slot {
            Some(parent) => {
                out.push(1);
                out.extend_from_slice(&parent.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u64.to_le_bytes());
            }
        }
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.bank_hash);
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.account_count.to_le_bytes());
        out.extend_from_slice(&self.total_lamports.to_le_bytes());
        out.extend_from_slice(&self.total_data_bytes.to_le_bytes());
        out.extend_from_slice(&self.parent_bank_hash);
        out.extend_from_slice(&self.tx_count.to_le_bytes());
        out.extend_from_slice(&self.rent_collected.to_le_bytes());
        out.extend_from_slice(&self.rent_burned.to_le_bytes());
        out.extend_from_slice(&self.rent_distributable.to_le_bytes());
        out.extend_from_slice(&self.slots_per_epoch.to_le_bytes());
        out.extend_from_slice(&self.config_digest);
        for row in &self.accounts {
            out.extend_from_slice(&row.id);
            out.extend_from_slice(&row.lamports.to_le_bytes());
            out.extend_from_slice(&row.owner);
            out.push(row.executable as u8);
            out.extend_from_slice(&row.rent_epoch.to_le_bytes());
            out.extend_from_slice(&row.version.to_le_bytes());
            out.extend_from_slice(&row.data_len.to_le_bytes());
            out.extend_from_slice(&row.data_hash);
        }
        out
    }

    /// Decode a manifest, rejecting truncation, trailing bytes,
    /// bad magic/version, non-canonical parent tags, and counts
    /// above [`MAX_MANIFEST_ACCOUNTS`] before allocating anything
    /// sized by them. Call
    /// [`SnapshotManifest::verify_against_trusted_bank_hash`]
    /// after decoding; decode alone checks neither root nor
    /// authenticity.
    pub fn decode(bytes: &[u8]) -> Result<Self, BankError> {
        fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Result<&'a [u8], BankError> {
            if bytes.len() < len {
                return Err(BankError::ManifestInvalid("truncated"));
            }
            let (head, tail) = bytes.split_at(len);
            *bytes = tail;
            Ok(head)
        }
        fn u64_le(bytes: &mut &[u8]) -> Result<u64, BankError> {
            Ok(u64::from_le_bytes(
                take(bytes, 8)?.try_into().expect("8 bytes"),
            ))
        }
        fn hash32(bytes: &mut &[u8]) -> Result<Hash32, BankError> {
            Ok(take(bytes, 32)?.try_into().expect("32 bytes"))
        }

        let mut rest = bytes;
        if take(&mut rest, 8)? != MANIFEST_MAGIC {
            return Err(BankError::ManifestInvalid("bad magic"));
        }
        let version = u32::from_le_bytes(take(&mut rest, 4)?.try_into().expect("4 bytes"));
        if version != MANIFEST_VERSION {
            return Err(BankError::ManifestInvalid("unsupported version"));
        }
        let slot = u64_le(&mut rest)?;
        let parent_tag = take(&mut rest, 1)?[0];
        let parent_raw = u64_le(&mut rest)?;
        let parent_slot = match parent_tag {
            0 if parent_raw == 0 => None,
            1 => Some(parent_raw),
            _ => return Err(BankError::ManifestInvalid("bad parent tag")),
        };
        let epoch = u64_le(&mut rest)?;
        let bank_hash = hash32(&mut rest)?;
        let state_root = hash32(&mut rest)?;
        let account_count = u64_le(&mut rest)?;
        if account_count > MAX_MANIFEST_ACCOUNTS {
            return Err(BankError::ManifestInvalid("account count above bound"));
        }
        let total_lamports =
            u128::from_le_bytes(take(&mut rest, 16)?.try_into().expect("16 bytes"));
        let total_data_bytes = u64_le(&mut rest)?;
        let parent_bank_hash = hash32(&mut rest)?;
        let tx_count = u64_le(&mut rest)?;
        let rent_collected = u64_le(&mut rest)?;
        let rent_burned = u64_le(&mut rest)?;
        let rent_distributable = u64_le(&mut rest)?;
        let slots_per_epoch = u64_le(&mut rest)?;
        let cfg_digest = hash32(&mut rest)?;

        // Exact length check before allocating the row vector.
        let rows_len = (account_count as usize)
            .checked_mul(MANIFEST_ACCOUNT_LEN)
            .ok_or(BankError::Overflow)?;
        if rest.len() != rows_len {
            return Err(BankError::ManifestInvalid(
                "length does not match account count",
            ));
        }
        let mut accounts = Vec::with_capacity(account_count as usize);
        for _ in 0..account_count {
            let id = hash32(&mut rest)?;
            let lamports = u64_le(&mut rest)?;
            let owner = hash32(&mut rest)?;
            let executable = match take(&mut rest, 1)?[0] {
                0 => false,
                1 => true,
                _ => return Err(BankError::ManifestInvalid("bad executable tag")),
            };
            let rent_epoch = u64_le(&mut rest)?;
            let row_version = u64_le(&mut rest)?;
            let data_len = u64_le(&mut rest)?;
            let data_hash = hash32(&mut rest)?;
            accounts.push(ManifestAccount {
                id,
                lamports,
                owner,
                executable,
                rent_epoch,
                version: row_version,
                data_len,
                data_hash,
            });
        }
        debug_assert!(rest.is_empty());
        Ok(Self {
            version,
            slot,
            parent_slot,
            epoch,
            bank_hash,
            state_root,
            account_count,
            total_lamports,
            total_data_bytes,
            parent_bank_hash,
            tx_count,
            rent_collected,
            rent_burned,
            rent_distributable,
            slots_per_epoch,
            config_digest: cfg_digest,
            accounts,
        })
    }

    /// Commitment to the canonical encoding.
    pub fn manifest_hash(&self, hasher: &dyn BankHasher) -> Hash32 {
        hasher.hash_domain(MANIFEST_HASH_DOMAIN, &[&self.encode()])
    }
}

/// Shared state-root preimage: domain, account count, then per
/// account in sorted id order: id, lamports, owner, executable,
/// rent_epoch, data_len, data hash. The local write-sequence
/// `version` is deliberately excluded. Used
/// identically by live banks and manifest verification so the two
/// can never drift.
///
/// `data_len` is bound per row (domain v3). Before this, a
/// manifest with two rows' `data_len` values swapped kept the same
/// total, state root, and bank hash, so it passed
/// `verify_against_trusted_bank_hash` yet could never restore
/// (genuine data fails the per-row length check) and misstates
/// per-account rent/storage. Trusted verification must imply the
/// row lengths are the committed ones.
fn state_root_from_rows<'a>(
    hasher: &dyn BankHasher,
    rows: impl Iterator<
        Item = (
            &'a AccountId,
            u64,
            &'a AccountId,
            bool,
            u64,
            u64,
            &'a Hash32,
        ),
    >,
    count: u64,
) -> Hash32 {
    // Bounded allocations (rows + scalar buffer + refs,
    // none per-account).
    let rows: Vec<_> = rows.collect();
    let mut scalars: Vec<u8> = Vec::with_capacity(8 + rows.len() * 25);
    scalars.extend_from_slice(&count.to_le_bytes());
    for (_, lamports, _, executable, rent_epoch, data_len, _) in &rows {
        scalars.extend_from_slice(&lamports.to_le_bytes());
        scalars.push(*executable as u8);
        scalars.extend_from_slice(&rent_epoch.to_le_bytes());
        scalars.extend_from_slice(&data_len.to_le_bytes());
    }
    let mut refs: Vec<&[u8]> = Vec::with_capacity(1 + rows.len() * 7);
    refs.push(&scalars[0..8]);
    for (i, (id, _, owner, _, _, _, data_hash)) in rows.iter().enumerate() {
        let base = 8 + i * 25;
        refs.push(id.as_slice());
        refs.push(&scalars[base..base + 8]);
        refs.push(owner.as_slice());
        refs.push(&scalars[base + 8..base + 9]);
        refs.push(&scalars[base + 9..base + 17]);
        refs.push(&scalars[base + 17..base + 25]);
        refs.push(data_hash.as_slice());
    }
    hasher.hash_domain(STATE_ROOT_DOMAIN, &refs)
}

/// Why a bank/accounts operation failed. Every failure is explicit;
/// no operation in this module panics, wraps, or saturates, and a
/// failed operation mutates nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BankError {
    InvalidConfig,
    Overflow,
    UnknownBank {
        slot: Slot,
    },
    DuplicateBank {
        slot: Slot,
    },
    /// Child slot must exceed its parent slot.
    SlotNotAfterParent {
        slot: Slot,
        parent_slot: Slot,
    },
    /// Children may only be built on a frozen/rooted parent.
    ParentNotFrozen {
        parent_slot: Slot,
    },
    BankNotOpen {
        slot: Slot,
        status: BankStatus,
    },
    BankAlreadyFrozen {
        slot: Slot,
    },
    /// Root/snapshot requires a frozen bank.
    BankNotFrozen {
        slot: Slot,
    },
    /// Root must strictly advance.
    RootNotAdvancing {
        slot: Slot,
        root_slot: Slot,
    },
    /// Rollback target must be a frozen/rooted bank at or above
    /// the root.
    InvalidRollbackTarget {
        slot: Slot,
    },
    /// The rooted bank (or an ancestor of the root) cannot be
    /// rolled back.
    RollbackOfRooted {
        slot: Slot,
    },
    /// Versioned-write guard failed: the bank-visible version is
    /// not what the caller read. `expected: None` means the caller
    /// required the account to be absent; `actual: None` means it
    /// is absent.
    StaleVersion {
        id: AccountId,
        expected: Option<u64>,
        actual: Option<u64>,
    },
    AccountDataTooLarge {
        len: usize,
        max: usize,
    },
    /// A configured bound would be exceeded.
    BoundExceeded {
        bound: &'static str,
        limit: u64,
    },
    DuplicateGenesisAccount {
        id: AccountId,
    },
    ZeroLamportGenesisAccount {
        id: AccountId,
    },
    ManifestInvalid(&'static str),
    /// Account field invariants rejected at write.
    InvalidAccount(&'static str),
    /// Stored freeze-time commitment does not match recomputation;
    /// the index and bank disagree and neither may be trusted.
    InconsistentState {
        slot: Slot,
    },
}

impl fmt::Display for BankError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BankError::InvalidConfig => write!(f, "invalid bank configuration"),
            BankError::Overflow => write!(f, "checked arithmetic overflow"),
            BankError::UnknownBank { slot } => write!(f, "unknown bank at slot {slot}"),
            BankError::DuplicateBank { slot } => {
                write!(f, "bank already exists at slot {slot}")
            }
            BankError::SlotNotAfterParent { slot, parent_slot } => {
                write!(f, "slot {slot} is not after parent slot {parent_slot}")
            }
            BankError::ParentNotFrozen { parent_slot } => {
                write!(f, "parent bank {parent_slot} is not frozen")
            }
            BankError::BankNotOpen { slot, status } => {
                write!(f, "bank {slot} is not open (status {status:?})")
            }
            BankError::BankAlreadyFrozen { slot } => {
                write!(f, "bank {slot} is already frozen")
            }
            BankError::BankNotFrozen { slot } => write!(f, "bank {slot} is not frozen"),
            BankError::RootNotAdvancing { slot, root_slot } => {
                write!(f, "root cannot move from {root_slot} to {slot}")
            }
            BankError::InvalidRollbackTarget { slot } => {
                write!(f, "invalid rollback target slot {slot}")
            }
            BankError::RollbackOfRooted { slot } => {
                write!(f, "bank {slot} is rooted and cannot be rolled back")
            }
            BankError::StaleVersion {
                expected, actual, ..
            } => write!(f, "stale version: expected {expected:?}, actual {actual:?}"),
            BankError::AccountDataTooLarge { len, max } => {
                write!(f, "account data length {len} exceeds maximum {max}")
            }
            BankError::BoundExceeded { bound, limit } => {
                write!(f, "bound {bound} would exceed limit {limit}")
            }
            BankError::DuplicateGenesisAccount { .. } => {
                write!(f, "duplicate genesis account")
            }
            BankError::ZeroLamportGenesisAccount { .. } => {
                write!(f, "zero-lamport genesis account")
            }
            BankError::ManifestInvalid(reason) => {
                write!(f, "invalid snapshot manifest: {reason}")
            }
            BankError::InvalidAccount(reason) => {
                write!(f, "invalid account: {reason}")
            }
            BankError::InconsistentState { slot } => {
                write!(f, "bank {slot} state does not match its frozen root")
            }
        }
    }
}

impl std::error::Error for BankError {}

/// The bank manager: banks by slot over one shared versioned
/// accounts index, with a rooted slot that only advances.
#[derive(Debug, Clone)]
pub struct BankForks {
    config: BankConfig,
    banks: BTreeMap<Slot, Bank>,
    index: AccountsIndex,
    root_slot: Slot,
}

impl BankForks {
    /// Create the genesis bank at `slot`, seeded with `accounts`,
    /// frozen and rooted immediately (genesis is the initial root;
    /// it can never be rolled back). Duplicate ids and
    /// zero-lamport accounts are rejected, as is any seed that
    /// exceeds the configured bounds.
    pub fn genesis(
        config: BankConfig,
        slot: Slot,
        accounts: Vec<(AccountId, Account)>,
        hasher: &dyn BankHasher,
    ) -> Result<Self, BankError> {
        config.validate()?;
        let mut seen = BTreeSet::new();
        let mut live_accounts = 0usize;
        let mut total_data_bytes: u64 = 0;
        let mut capitalization: u128 = 0;
        for (id, account) in &accounts {
            if !seen.insert(*id) {
                return Err(BankError::DuplicateGenesisAccount { id: *id });
            }
            if account.lamports == 0 {
                return Err(BankError::ZeroLamportGenesisAccount { id: *id });
            }
            if account.data.len() > MAX_ACCOUNT_DATA_BYTES {
                return Err(BankError::AccountDataTooLarge {
                    len: account.data.len(),
                    max: MAX_ACCOUNT_DATA_BYTES,
                });
            }
            // Same field invariants as write_account, except the
            // rent-exempt marker may sit below the exempt minimum
            // in genesis/legacy state and is preserved as given.
            if account.rent_epoch != RENT_EXEMPT_RENT_EPOCH
                && account.rent_epoch > slot / config.slots_per_epoch
            {
                return Err(BankError::InvalidAccount("rent_epoch in the future"));
            }
            if account.executable && account.owner == [0; 32] {
                return Err(BankError::InvalidAccount(
                    "executable account owned by system program",
                ));
            }
            live_accounts += 1;
            total_data_bytes = total_data_bytes
                .checked_add(account.data.len() as u64)
                .ok_or(BankError::Overflow)?;
            capitalization = capitalization
                .checked_add(account.lamports as u128)
                .ok_or(BankError::Overflow)?;
        }
        if live_accounts > config.max_accounts {
            return Err(BankError::BoundExceeded {
                bound: "max_accounts",
                limit: config.max_accounts as u64,
            });
        }
        if total_data_bytes > config.max_total_data_bytes {
            return Err(BankError::BoundExceeded {
                bound: "max_total_data_bytes",
                limit: config.max_total_data_bytes,
            });
        }

        let mut index = AccountsIndex::new();
        // Sorted seeding so version assignment is deterministic
        // regardless of caller order.
        let mut accounts = accounts;
        accounts.sort_by_key(|(id, _)| *id);
        for (id, account) in accounts {
            index.write(slot, id, Some(account))?;
        }

        let mut forks = Self {
            config,
            banks: BTreeMap::new(),
            index,
            root_slot: slot,
        };
        forks.banks.insert(
            slot,
            Bank {
                slot,
                parent_slot: None,
                status: BankStatus::Open,
                ancestors: BTreeSet::new(),
                epoch: slot / config.slots_per_epoch,
                tx_count: 0,
                live_accounts,
                total_data_bytes,
                capitalization,
                rent_collected: 0,
                rent_burned: 0,
                rent_distributable: 0,
                state_root: None,
                bank_hash: None,
                parent_bank_hash: ZERO_HASH,
            },
        );
        forks.freeze_bank(slot, hasher)?;
        let bank = forks.banks.get_mut(&slot).expect("genesis bank exists");
        bank.status = BankStatus::Rooted;
        Ok(forks)
    }

    pub fn config(&self) -> &BankConfig {
        &self.config
    }

    pub fn root_slot(&self) -> Slot {
        self.root_slot
    }

    pub fn bank(&self, slot: Slot) -> Option<&Bank> {
        self.banks.get(&slot)
    }

    /// All retained bank slots, ascending.
    pub fn bank_slots(&self) -> Vec<Slot> {
        self.banks.keys().copied().collect()
    }

    pub fn index(&self) -> &AccountsIndex {
        &self.index
    }

    pub fn bounds_report(&self) -> BoundsReport {
        BoundsReport {
            root_slot: self.root_slot,
            banks: self.banks.len(),
            max_banks: self.config.max_banks,
            index_entries: self.index.entry_count(),
            index_account_ids: self.index.account_id_count(),
            max_root_distance: self
                .banks
                .keys()
                .map(|slot| slot.saturating_sub(self.root_slot))
                .max()
                .unwrap_or(0),
            max_root_distance_slots: self.config.max_root_distance_slots,
        }
    }

    fn bank_ref(&self, slot: Slot) -> Result<&Bank, BankError> {
        self.banks.get(&slot).ok_or(BankError::UnknownBank { slot })
    }

    /// Open a new bank at `slot` on frozen/rooted parent
    /// `parent_slot`. The child inherits the parent's live-account
    /// count, data bytes, and capitalization exactly; its ancestor
    /// set is the parent's plus the parent.
    pub fn new_bank(&mut self, slot: Slot, parent_slot: Slot) -> Result<(), BankError> {
        if self.banks.contains_key(&slot) {
            return Err(BankError::DuplicateBank { slot });
        }
        let parent = self.bank_ref(parent_slot)?;
        if slot <= parent_slot {
            return Err(BankError::SlotNotAfterParent { slot, parent_slot });
        }
        if !parent.is_frozen() {
            return Err(BankError::ParentNotFrozen { parent_slot });
        }
        if self.banks.len() >= self.config.max_banks {
            return Err(BankError::BoundExceeded {
                bound: "max_banks",
                limit: self.config.max_banks as u64,
            });
        }
        if slot - self.root_slot > self.config.max_root_distance_slots {
            return Err(BankError::BoundExceeded {
                bound: "max_root_distance_slots",
                limit: self.config.max_root_distance_slots,
            });
        }
        let mut ancestors = parent.ancestors.clone();
        ancestors.insert(parent_slot);
        let bank = Bank {
            slot,
            parent_slot: Some(parent_slot),
            status: BankStatus::Open,
            ancestors,
            epoch: slot / self.config.slots_per_epoch,
            tx_count: 0,
            live_accounts: parent.live_accounts,
            total_data_bytes: parent.total_data_bytes,
            capitalization: parent.capitalization,
            rent_collected: 0,
            rent_burned: 0,
            rent_distributable: 0,
            state_root: None,
            bank_hash: None,
            parent_bank_hash: parent
                .bank_hash
                .ok_or(BankError::InconsistentState { slot: parent_slot })?,
        };
        self.banks.insert(slot, bank);
        Ok(())
    }

    /// Account visible to `bank_slot`, with its version. `None`
    /// when the account is absent or tombstoned in that bank's
    /// ancestry.
    pub fn get_account(
        &self,
        bank_slot: Slot,
        id: &AccountId,
    ) -> Result<Option<(u64, &Account)>, BankError> {
        let bank = self.bank_ref(bank_slot)?;
        Ok(
            match self
                .index
                .visible_entry_for_bank(id, bank_slot, &bank.ancestors)
            {
                Some(entry) => entry
                    .account
                    .as_ref()
                    .map(|account| (entry.version, account)),
                None => None,
            },
        )
    }

    /// Version visible to `bank_slot`, `None` when absent. This is
    /// the value a versioned write must present as `expected`.
    pub fn account_version(
        &self,
        bank_slot: Slot,
        id: &AccountId,
    ) -> Result<Option<u64>, BankError> {
        Ok(self.get_account(bank_slot, id)?.map(|(version, _)| version))
    }

    /// All live accounts visible to `bank_slot`, in sorted id
    /// order, with versions.
    pub fn live_accounts(
        &self,
        bank_slot: Slot,
    ) -> Result<Vec<(AccountId, u64, &Account)>, BankError> {
        let bank = self.bank_ref(bank_slot)?;
        let mut out = Vec::with_capacity(bank.live_accounts);
        for id in self.index.entries.keys() {
            if let Some(entry) = self
                .index
                .visible_entry_for_bank(id, bank_slot, &bank.ancestors)
                && let Some(account) = &entry.account
            {
                out.push((*id, entry.version, account));
            }
        }
        Ok(out)
    }

    /// Apply a write to an open bank without expected-version or
    /// bound checks (callers validate first), maintaining the
    /// bank's live count / data bytes / capitalization exactly.
    /// Returns the assigned version.
    fn apply_write(
        &mut self,
        bank_slot: Slot,
        id: AccountId,
        account: Option<Account>,
    ) -> Result<u64, BankError> {
        let ancestors = &self.bank_ref(bank_slot)?.ancestors;
        let previous = self
            .index
            .visible_entry_for_bank(&id, bank_slot, ancestors)
            .and_then(|entry| entry.account.as_ref())
            .map(|account| (account.lamports, account.data.len() as u64));
        let stored = match &account {
            Some(account) if account.lamports > 0 => {
                Some((account.lamports, account.data.len() as u64))
            }
            _ => None,
        };
        // A delete only needs a tombstone when a live ancestor
        // entry must be shadowed for this bank and its
        // descendants. With no live ancestor entry (account created
        // in this bank, or already tombstoned/absent above), the
        // same-slot entry is removed outright instead: visibility
        // is absent either way, and retaining the tombstone would
        // let create/delete cycles over distinct ids grow the
        // index past every configured bound (live accounts and
        // data bytes return to their starting values each cycle).
        let redundant_tombstone = stored.is_none()
            && self
                .index
                .entries_for(&id)
                .iter()
                .rev()
                .find(|entry| ancestors.contains(&entry.slot))
                .is_none_or(|entry| entry.account.is_none());
        // Precompute the post-write totals with checked arithmetic
        // BEFORE mutating the index, so an overflow/underflow (or a
        // totals drift) fails atomically with nothing changed —
        // never a half-applied write with index and bank disagreeing
        // on lamport conservation.
        let bank = self.bank_ref(bank_slot)?;
        let (new_live, new_data_bytes, new_capitalization) = match (previous, stored) {
            (None, Some((lamports, data_len))) => (
                bank.live_accounts
                    .checked_add(1)
                    .ok_or(BankError::Overflow)?,
                bank.total_data_bytes
                    .checked_add(data_len)
                    .ok_or(BankError::Overflow)?,
                bank.capitalization
                    .checked_add(lamports as u128)
                    .ok_or(BankError::Overflow)?,
            ),
            (Some((lamports, data_len)), None) => (
                bank.live_accounts
                    .checked_sub(1)
                    .ok_or(BankError::InconsistentState { slot: bank_slot })?,
                bank.total_data_bytes
                    .checked_sub(data_len)
                    .ok_or(BankError::InconsistentState { slot: bank_slot })?,
                bank.capitalization
                    .checked_sub(lamports as u128)
                    .ok_or(BankError::InconsistentState { slot: bank_slot })?,
            ),
            (Some((old_lamports, old_len)), Some((new_lamports, new_len))) => (
                bank.live_accounts,
                bank.total_data_bytes
                    .checked_sub(old_len)
                    .and_then(|bytes| bytes.checked_add(new_len))
                    .ok_or(BankError::Overflow)?,
                bank.capitalization
                    .checked_sub(old_lamports as u128)
                    .and_then(|cap| cap.checked_add(new_lamports as u128))
                    .ok_or(BankError::Overflow)?,
            ),
            (None, None) => (
                bank.live_accounts,
                bank.total_data_bytes,
                bank.capitalization,
            ),
        };
        let version = if redundant_tombstone {
            self.index.remove_entry_allocating_version(bank_slot, &id)?
        } else {
            self.index.write(bank_slot, id, account)?
        };
        let bank = self.banks.get_mut(&bank_slot).expect("bank exists");
        bank.live_accounts = new_live;
        bank.total_data_bytes = new_data_bytes;
        bank.capitalization = new_capitalization;
        Ok(version)
    }

    /// Versioned write into an open bank. `expected` is the
    /// version the caller read from this bank (`None` = account
    /// must be absent); a mismatch is [`BankError::StaleVersion`]
    /// and mutates nothing. Writing `None`, or an account with
    /// zero lamports, deletes (tombstones) the account; deleting
    /// an account that is already absent in this bank is a no-op
    /// returning version `0` (the never-assigned "none" version):
    /// it creates no tombstone entry, consumes no version, and
    /// moves no lamports, so repeated absent deletes cannot grow
    /// the index past the configured bounds. Deleting an account
    /// created in this same bank (no live ancestor entry to
    /// shadow) likewise retains no tombstone: the same-slot entry
    /// is removed and a fresh version returned, so create/delete
    /// cycles over distinct ids cannot grow the index either. A
    /// tombstone is retained only when it shadows a live ancestor
    /// entry. A second
    /// write to the same account in the same bank replaces the
    /// first and bumps the version again. Creating an account
    /// with the default `rent_epoch == 0` starts its rent clock
    /// in the bank's epoch (canonical creation semantics; an
    /// explicit rent-exempt marker is preserved). Returns the new
    /// version.
    pub fn write_account(
        &mut self,
        bank_slot: Slot,
        id: AccountId,
        account: Option<Account>,
        expected: Option<u64>,
    ) -> Result<u64, BankError> {
        let bank = self.bank_ref(bank_slot)?;
        if bank.status != BankStatus::Open {
            return Err(BankError::BankNotOpen {
                slot: bank_slot,
                status: bank.status,
            });
        }
        let actual = self.account_version(bank_slot, &id)?;
        if actual != expected {
            return Err(BankError::StaleVersion {
                id,
                expected,
                actual,
            });
        }
        if let Some(account) = &account
            && account.data.len() > MAX_ACCOUNT_DATA_BYTES
        {
            return Err(BankError::AccountDataTooLarge {
                len: account.data.len(),
                max: MAX_ACCOUNT_DATA_BYTES,
            });
        }
        // Field invariants rent/root rely on. Zero-lamport
        // writes are tombstones and carry no stored fields.
        if let Some(account) = &account
            && account.lamports > 0
        {
            let bank_epoch = self.bank_ref(bank_slot)?.epoch;
            if account.rent_epoch == RENT_EXEMPT_RENT_EPOCH {
                if !self
                    .config
                    .rent
                    .is_exempt(account.lamports, account.data.len())?
                {
                    return Err(BankError::InvalidAccount(
                        "rent-exempt marker without exempt balance",
                    ));
                }
            } else if account.rent_epoch > bank_epoch {
                return Err(BankError::InvalidAccount("rent_epoch in the future"));
            }
            if account.executable && account.owner == [0; 32] {
                return Err(BankError::InvalidAccount(
                    "executable account owned by system program",
                ));
            }
        }
        // Bound checks against the post-write bank totals, computed
        // before mutating anything.
        let previous = self
            .get_account(bank_slot, &id)?
            .map(|(_, account)| (account.lamports, account.data.len() as u64));
        let stored = match &account {
            Some(account) if account.lamports > 0 => {
                Some((account.lamports, account.data.len() as u64))
            }
            _ => None,
        };
        let bank = self.bank_ref(bank_slot)?;
        let new_live = match (previous, stored) {
            (None, Some(_)) => bank
                .live_accounts
                .checked_add(1)
                .ok_or(BankError::Overflow)?,
            (Some(_), None) => bank
                .live_accounts
                .checked_sub(1)
                .ok_or(BankError::InconsistentState { slot: bank_slot })?,
            _ => bank.live_accounts,
        };
        if new_live > self.config.max_accounts {
            return Err(BankError::BoundExceeded {
                bound: "max_accounts",
                limit: self.config.max_accounts as u64,
            });
        }
        // u128 intermediate: total - old + new must not wrap u64
        // when max_total_data_bytes is configured near u64::MAX.
        let new_data_bytes = bank.total_data_bytes as u128
            + stored.map(|(_, len)| len).unwrap_or(0) as u128
            - previous.map(|(_, len)| len).unwrap_or(0) as u128;
        if new_data_bytes > self.config.max_total_data_bytes as u128 {
            return Err(BankError::BoundExceeded {
                bound: "max_total_data_bytes",
                limit: self.config.max_total_data_bytes,
            });
        }
        // Absent -> absent is a no-op (see the doc comment): there
        // is no ancestor entry to shadow, so a tombstone would be
        // pure index growth with a version token `account_version`
        // never presents back. Totals and root are unchanged.
        if previous.is_none() && stored.is_none() {
            return Ok(0);
        }
        // Canonical creation semantics: a newly created account's
        // rent clock starts in the creation epoch, so it is not
        // charged rent for the epoch it was created in. Only the
        // default `rent_epoch == 0` is normalized; an explicit
        // marker (e.g. `RENT_EXEMPT_RENT_EPOCH`) is preserved.
        let mut account = account;
        if previous.is_none()
            && let Some(account) = &mut account
            && account.rent_epoch == 0
        {
            account.rent_epoch = self.bank_ref(bank_slot)?.epoch;
        }
        self.apply_write(bank_slot, id, account)
    }

    /// Record executed transactions in an open bank (bound into
    /// the bank hash at freeze).
    pub fn record_transactions(&mut self, bank_slot: Slot, count: u64) -> Result<(), BankError> {
        let bank = self
            .banks
            .get_mut(&bank_slot)
            .ok_or(BankError::UnknownBank { slot: bank_slot })?;
        if bank.status != BankStatus::Open {
            return Err(BankError::BankNotOpen {
                slot: bank_slot,
                status: bank.status,
            });
        }
        bank.tx_count = bank
            .tx_count
            .checked_add(count)
            .ok_or(BankError::Overflow)?;
        Ok(())
    }

    /// State root over the live accounts visible to `bank_slot`,
    /// recomputed from the index. For a frozen bank this must
    /// equal the stored freeze-time root.
    pub fn state_root(
        &self,
        bank_slot: Slot,
        hasher: &dyn BankHasher,
    ) -> Result<Hash32, BankError> {
        let live = self.live_accounts(bank_slot)?;
        let data_hashes: Vec<Hash32> = live
            .iter()
            .map(|(_, _, account)| account_data_hash(hasher, &account.data))
            .collect();
        Ok(state_root_from_rows(
            hasher,
            live.iter()
                .zip(&data_hashes)
                .map(|((id, _version, account), data_hash)| {
                    (
                        id,
                        account.lamports,
                        &account.owner,
                        account.executable,
                        account.rent_epoch,
                        account.data.len() as u64,
                        data_hash,
                    )
                }),
            live.len() as u64,
        ))
    }

    /// Recompute a bank's live-account count, data bytes, and
    /// capitalization from the index and require exact agreement
    /// with the maintained totals, plus rent conservation
    /// (`burned + distributable == collected`) and epoch/slot
    /// consistency. Commit points (freeze, root, snapshot, rent)
    /// call this BEFORE mutating anything, so a totals drift can
    /// never be baked into a bank hash, rooted irreversibly, or
    /// exported in a manifest: the operation fails atomically with
    /// [`BankError::InconsistentState`] instead.
    fn verify_bank_totals(&self, bank_slot: Slot) -> Result<(), BankError> {
        let bank = self.bank_ref(bank_slot)?;
        if bank.epoch != bank_slot / self.config.slots_per_epoch
            || bank.rent_burned.checked_add(bank.rent_distributable) != Some(bank.rent_collected)
        {
            return Err(BankError::InconsistentState { slot: bank_slot });
        }
        let live = self.live_accounts(bank_slot)?;
        let mut total_data_bytes: u64 = 0;
        let mut capitalization: u128 = 0;
        for (_, _, account) in &live {
            total_data_bytes = total_data_bytes
                .checked_add(account.data.len() as u64)
                .ok_or(BankError::Overflow)?;
            capitalization = capitalization
                .checked_add(account.lamports as u128)
                .ok_or(BankError::Overflow)?;
        }
        if live.len() != bank.live_accounts
            || total_data_bytes != bank.total_data_bytes
            || capitalization != bank.capitalization
        {
            return Err(BankError::InconsistentState { slot: bank_slot });
        }
        Ok(())
    }

    /// Freeze an open bank: fix its state root and bank hash
    /// forever. Returns the bank hash. Freezing twice is an error,
    /// not a no-op, so a double-freeze bug cannot pass silently.
    pub fn freeze_bank(
        &mut self,
        bank_slot: Slot,
        hasher: &dyn BankHasher,
    ) -> Result<Hash32, BankError> {
        let bank = self.bank_ref(bank_slot)?;
        if bank.status != BankStatus::Open {
            return Err(BankError::BankAlreadyFrozen { slot: bank_slot });
        }
        // Never commit a hash binding totals the index disagrees
        // with; on mismatch the bank stays open and untouched.
        self.verify_bank_totals(bank_slot)?;
        let state_root = self.state_root(bank_slot, hasher)?;
        let bank = self.bank_ref(bank_slot)?;
        let cfg_digest = config_digest(hasher, &self.config);
        let bank_hash = compute_bank_hash(
            hasher,
            bank.slot,
            bank.parent_slot,
            &bank.parent_bank_hash,
            &state_root,
            bank.epoch,
            bank.tx_count,
            bank.capitalization,
            bank.live_accounts as u64,
            bank.total_data_bytes,
            bank.rent_collected,
            bank.rent_burned,
            bank.rent_distributable,
            &cfg_digest,
        );
        let bank = self.banks.get_mut(&bank_slot).expect("bank exists");
        bank.state_root = Some(state_root);
        bank.bank_hash = Some(bank_hash);
        bank.status = BankStatus::Frozen;
        Ok(bank_hash)
    }

    /// Apply one precomputed rent charge: set the visible
    /// account's lamports to `remaining` (0 purges) and advance
    /// its rent epoch, maintaining bank totals. When the visible
    /// entry already sits in this bank it is mutated in place —
    /// account data is not cloned. Caller pre-proved
    /// version headroom, so this cannot fail partway through a
    /// collection pass.
    fn apply_rent_charge(
        &mut self,
        bank_slot: Slot,
        id: AccountId,
        remaining: u64,
        epoch: u64,
    ) -> Result<(), BankError> {
        let in_place = self
            .index
            .entries_for(&id)
            .iter()
            .any(|entry| entry.slot == bank_slot && entry.account.is_some());
        if remaining > 0 && in_place {
            let old_lamports = self
                .index
                .entries_for(&id)
                .iter()
                .find(|entry| entry.slot == bank_slot)
                .and_then(|entry| entry.account.as_ref())
                .expect("live entry checked")
                .lamports;
            // Checked before any mutation: a drifted capitalization
            // fails here instead of wrapping mid-collection, and
            // the version sequence is not advanced on the error.
            let new_capitalization = self
                .bank_ref(bank_slot)?
                .capitalization
                .checked_sub(old_lamports as u128)
                .and_then(|cap| cap.checked_add(remaining as u128))
                .ok_or(BankError::InconsistentState { slot: bank_slot })?;
            let version = self.index.next_version;
            self.index.next_version = version.checked_add(1).ok_or(BankError::Overflow)?;
            let list = self.index.entries.get_mut(&id).expect("entry checked");
            let entry = list
                .iter_mut()
                .find(|entry| entry.slot == bank_slot)
                .expect("entry checked");
            let account = entry.account.as_mut().expect("live entry checked");
            account.lamports = remaining;
            account.rent_epoch = epoch;
            entry.version = version;
            let bank = self.banks.get_mut(&bank_slot).expect("bank exists");
            bank.capitalization = new_capitalization;
            return Ok(());
        }
        // Purge, or first write in this bank: materialize from the
        // visible account (data clone only on this path).
        let account = if remaining == 0 {
            None
        } else {
            let mut charged = self
                .get_account(bank_slot, &id)?
                .map(|(_, account)| account.clone())
                .ok_or(BankError::InconsistentState { slot: bank_slot })?;
            charged.lamports = remaining;
            charged.rent_epoch = epoch;
            Some(charged)
        };
        self.apply_write(bank_slot, id, account).map(|_| ())
    }

    /// Assess (and, if enabled, collect) rent in an open bank.
    /// Deterministic sorted order; an account owes for every epoch
    /// elapsed since its `rent_epoch` (arrears are charged, capped
    /// at its balance — skipped epochs are never forgiven,
    /// And a charged account's `rent_epoch` advances
    /// to the bank epoch, so a second call in the same epoch
    /// charges nothing more. An account first owes rent when the
    /// bank epoch advances past its `rent_epoch`, so genesis
    /// accounts with `rent_epoch == 0` are first charged in
    /// epoch 1. Balance-exempt accounts have `rent_epoch`
    /// advanced to the bank epoch when collection is enabled
    /// (no retroactive arrears); marker-exempt accounts
    /// are left unwritten. Accounts charged to zero are
    /// purged. The whole pass — including version-sequence
    /// headroom for every charge write — is precomputed with
    /// checked arithmetic before any write, so a failure mutates
    /// nothing.
    pub fn collect_rent(&mut self, bank_slot: Slot) -> Result<RentReport, BankError> {
        let bank = self.bank_ref(bank_slot)?;
        if bank.status != BankStatus::Open {
            return Err(BankError::BankNotOpen {
                slot: bank_slot,
                status: bank.status,
            });
        }
        // Refuse to compound a totals drift; nothing is mutated.
        self.verify_bank_totals(bank_slot)?;
        let bank = self.bank_ref(bank_slot)?;
        let epoch = bank.epoch;
        let rent = self.config.rent;
        let mut report = RentReport {
            slot: bank_slot,
            epoch,
            collection_enabled: rent.collection_enabled,
            ..RentReport::default()
        };
        // (id, lamports before, remaining lamports; 0 = purge).
        // Account data is never cloned into the charge list.
        // The before-balance is kept so the whole pass can be
        // re-validated against the index before the first write.
        let mut charges: Vec<(AccountId, u64, u64)> = Vec::new();
        // Balance-exempt accounts whose rent clock is stale;
        // advancing it (collection enabled only) prevents retroactive
        // arrears for exempt epochs if the balance later drops.
        let mut exempt_advances: Vec<(AccountId, u64)> = Vec::new();
        let mut would_collect: u64 = 0;
        for (id, _version, account) in self.live_accounts(bank_slot)? {
            report.assessed += 1;
            if account.rent_epoch == RENT_EXEMPT_RENT_EPOCH
                || rent.is_exempt(account.lamports, account.data.len())?
            {
                report.exempt += 1;
                if account.rent_epoch != RENT_EXEMPT_RENT_EPOCH && account.rent_epoch < epoch {
                    exempt_advances.push((id, account.lamports));
                }
                continue;
            }
            if account.rent_epoch >= epoch {
                report.already_collected += 1;
                continue;
            }
            // Arrears: due per epoch x epochs elapsed, capped at
            // the balance (u128 so the product cannot wrap).
            let epochs_elapsed = epoch - account.rent_epoch;
            let due = (rent.rent_due_per_epoch(account.data.len())? as u128
                * epochs_elapsed as u128)
                .min(account.lamports as u128) as u64;
            if due == 0 {
                // Zero rate: nothing owed; count as exempt so the
                // report still partitions the assessed set.
                report.exempt += 1;
                exempt_advances.push((id, account.lamports));
                continue;
            }
            would_collect = would_collect.checked_add(due).ok_or(BankError::Overflow)?;
            report.charged_accounts += 1;
            let remaining = account.lamports - due;
            if remaining == 0 {
                report.purged_accounts += 1;
            }
            charges.push((id, account.lamports, remaining));
        }
        report.would_collect = would_collect;
        if !rent.collection_enabled {
            // Assessment only: exact numbers, zero mutation. The
            // charged/purged counts describe what enabling
            // collection would do.
            return Ok(report);
        }
        report.lamports_collected = would_collect;
        report.burned = (would_collect as u128 * rent.burn_percent as u128 / 100) as u64;
        report.distributable = would_collect - report.burned;
        let bank = self.bank_ref(bank_slot)?;
        let new_collected = bank
            .rent_collected
            .checked_add(report.lamports_collected)
            .ok_or(BankError::Overflow)?;
        let new_burned = bank
            .rent_burned
            .checked_add(report.burned)
            .ok_or(BankError::Overflow)?;
        let new_distributable = bank
            .rent_distributable
            .checked_add(report.distributable)
            .ok_or(BankError::Overflow)?;
        // Atomicity: every charge write consumes one
        // version-sequence number; prove headroom for all of them
        // before the first write, so the pass cannot half-apply.
        if self.index.next_version as u128 + charges.len() as u128 + exempt_advances.len() as u128
            > u64::MAX as u128
        {
            return Err(BankError::Overflow);
        }
        // Atomicity: re-validate every planned write against the
        // current index and prove lamport conservation for the
        // pass (collected <= capitalization, each remaining <=
        // before) before applying any of them, so a failure can
        // never leave a half-charged bank.
        if report.lamports_collected as u128 > bank.capitalization {
            return Err(BankError::InconsistentState { slot: bank_slot });
        }
        for (id, before, remaining) in &charges {
            if remaining > before
                || self.get_account(bank_slot, id)?.map(|(_, a)| a.lamports) != Some(*before)
            {
                return Err(BankError::InconsistentState { slot: bank_slot });
            }
        }
        for (id, lamports) in &exempt_advances {
            if self.get_account(bank_slot, id)?.map(|(_, a)| a.lamports) != Some(*lamports) {
                return Err(BankError::InconsistentState { slot: bank_slot });
            }
        }
        for (id, _before, remaining) in charges {
            self.apply_rent_charge(bank_slot, id, remaining, epoch)?;
        }
        for (id, lamports) in exempt_advances {
            self.apply_rent_charge(bank_slot, id, lamports, epoch)?;
        }
        let bank = self.banks.get_mut(&bank_slot).expect("bank exists");
        bank.rent_collected = new_collected;
        bank.rent_burned = new_burned;
        bank.rent_distributable = new_distributable;
        Ok(report)
    }

    /// Advance the root to frozen bank `slot`, pruning everything
    /// the root makes unreachable:
    ///
    /// * banks that are neither the new root nor its descendants
    ///   (ancestors of the root and all forks not containing it)
    ///   are discarded;
    /// * index entries at or below the root collapse to exactly
    ///   one rooted entry per live-at-root account, rebased to the
    ///   root slot; tombstones and fork history below the root are
    ///   discarded;
    /// * surviving banks' ancestor sets are pruned below the root.
    ///
    /// After pruning, entries at or below the root number exactly
    /// `live_at_root`, and total entries are bounded by
    /// `live_at_root + writes in unrooted slots`. The root only
    /// advances; this records a consensus decision, it does not
    /// make one.
    /// Root only after proving the bank's stored state root
    /// and bank hash still match the AccountsDB index exactly
    /// (via [`Self::snapshot_manifest`], which recomputes the root
    /// from live accounts and re-verifies the manifest internally).
    /// Rooting prunes irreversibly; plain [`Self::set_root`] checks
    /// totals only, so consensus callers with a hasher should use
    /// this gate. Any mismatch/open bank/non-advancing slot fails
    /// before any pruning.
    pub fn set_root_verified(
        &mut self,
        slot: Slot,
        hasher: &dyn BankHasher,
    ) -> Result<PruneReport, BankError> {
        if slot <= self.root_slot {
            return Err(BankError::RootNotAdvancing {
                slot,
                root_slot: self.root_slot,
            });
        }
        self.verify_stored_root(slot, hasher)?;
        self.set_root(slot)
    }

    /// Prove a frozen/rooted bank's stored state root and bank
    /// hash still match the index exactly, via
    /// [`Self::snapshot_manifest`] (which recomputes the root from
    /// live accounts and re-verifies the manifest internally).
    /// Shared by every irreversible transition — rooting (prunes
    /// history) and rollback (discards descendants) — so neither
    /// can land on, or discard history in favour of, a bank whose
    /// commitment no longer matches its accounts (totals-preserving
    /// corruption, or a hasher that is not the one the bank froze
    /// under). Fails before any mutation.
    fn verify_stored_root(&self, slot: Slot, hasher: &dyn BankHasher) -> Result<(), BankError> {
        let manifest = self.snapshot_manifest(slot, hasher)?;
        let bank = self.bank_ref(slot)?;
        if Some(manifest.state_root) != bank.state_root
            || Some(manifest.bank_hash) != bank.bank_hash
        {
            return Err(BankError::InconsistentState { slot });
        }
        Ok(())
    }

    pub fn set_root(&mut self, slot: Slot) -> Result<PruneReport, BankError> {
        if slot <= self.root_slot {
            return Err(BankError::RootNotAdvancing {
                slot,
                root_slot: self.root_slot,
            });
        }
        let bank = self.bank_ref(slot)?;
        if !bank.is_frozen() {
            return Err(BankError::BankNotFrozen { slot });
        }
        if bank.state_root.is_none() || bank.bank_hash.is_none() {
            return Err(BankError::InconsistentState { slot });
        }
        // Rooting prunes irreversibly: prove the bank's totals
        // match the index before discarding any history.
        self.verify_bank_totals(slot)?;
        let old_root = self.root_slot;
        let visible_at_root = bank.visible_slots();
        // Banks that survive rooting: the new root and its
        // descendants. Entries above the root survive only if a
        // surviving bank wrote them; fork entries above the root
        // are pruned with their banks, never leaked.
        let surviving: BTreeSet<Slot> = self
            .banks
            .values()
            .filter(|bank| bank.slot == slot || bank.ancestors.contains(&slot))
            .map(|bank| bank.slot)
            .collect();

        // Collapse history at/below the root to the rooted entry
        // per live-at-root account, rebased to the root slot so
        // descendants (whose ancestors include the root) keep
        // seeing it.
        let mut entries_removed = 0usize;
        let mut account_ids_removed = 0usize;
        let mut live_at_root = 0usize;
        self.index.entries.retain(|_id, list| {
            let rooted = list
                .iter()
                .rev()
                .find(|entry| visible_at_root.contains(&entry.slot))
                .filter(|entry| entry.account.is_some())
                .cloned();
            let before = list.len();
            list.retain(|entry| entry.slot > slot && surviving.contains(&entry.slot));
            if let Some(mut entry) = rooted {
                live_at_root += 1;
                entry.slot = slot;
                list.insert(0, entry);
            }
            entries_removed += before - list.len();
            if list.is_empty() {
                account_ids_removed += 1;
                false
            } else {
                true
            }
        });

        // Keep only the new root and its descendants.
        let banks_before = self.banks.len();
        self.banks
            .retain(|bank_slot, bank| *bank_slot == slot || bank.ancestors.contains(&slot));
        let banks_removed = banks_before - self.banks.len();
        for bank in self.banks.values_mut() {
            bank.ancestors.retain(|ancestor| *ancestor >= slot);
            if bank.slot == slot {
                bank.ancestors.clear();
                bank.status = BankStatus::Rooted;
            }
        }
        self.root_slot = slot;
        Ok(PruneReport {
            old_root,
            new_root: slot,
            banks_removed,
            entries_removed,
            account_ids_removed,
            live_at_root,
        })
    }

    /// [`Self::rollback_to_parent`] gated on the parent bank's
    /// stored state root/bank hash still matching the index
    /// exactly (mirroring [`Self::set_root_verified`]).
    /// Rollback discards the removed banks' history irreversibly;
    /// plain [`Self::rollback_to_parent`] checks the parent's
    /// totals only, so a totals-preserving corruption of the
    /// parent (or a wrong hasher) would discard good descendant
    /// history and land on a bank whose commitment no longer
    /// matches its accounts. Any mismatch fails before anything
    /// is removed.
    pub fn rollback_to_parent_verified(
        &mut self,
        slot: Slot,
        hasher: &dyn BankHasher,
    ) -> Result<RollbackReport, BankError> {
        let bank = self.bank_ref(slot)?;
        if bank.status == BankStatus::Rooted || slot <= self.root_slot {
            return Err(BankError::RollbackOfRooted { slot });
        }
        let parent_slot = bank
            .parent_slot
            .ok_or(BankError::RollbackOfRooted { slot })?;
        self.verify_stored_root(parent_slot, hasher)?;
        self.rollback_to_parent(slot)
    }

    /// Roll back bank `slot` and all its descendants, returning to
    /// its parent. Other forks are untouched. The rooted bank
    /// cannot be rolled back. Index entries written by the removed
    /// banks are discarded, so the parent bank sees exactly the
    /// state it froze with. The parent's totals are proved against
    /// the index before anything is discarded (rollback
    /// previously discarded first and checked nothing, unlike
    /// [`Self::set_root`]); callers with a hasher should prefer
    /// [`Self::rollback_to_parent_verified`], which also proves
    /// the parent's stored root/bank hash.
    pub fn rollback_to_parent(&mut self, slot: Slot) -> Result<RollbackReport, BankError> {
        let bank = self.bank_ref(slot)?;
        if bank.status == BankStatus::Rooted || slot <= self.root_slot {
            return Err(BankError::RollbackOfRooted { slot });
        }
        let parent_slot = bank
            .parent_slot
            .ok_or(BankError::RollbackOfRooted { slot })?;
        // Discarding is irreversible: the bank being returned to
        // must exist and its totals must match the index first.
        self.verify_bank_totals(parent_slot)?;
        let removed: BTreeSet<Slot> = self
            .banks
            .values()
            .filter(|bank| bank.slot == slot || bank.ancestors.contains(&slot))
            .map(|bank| bank.slot)
            .collect();
        for removed_slot in &removed {
            self.banks.remove(removed_slot);
        }
        let (entries_removed, account_ids_removed) = self.index.remove_slots(&removed);
        Ok(RollbackReport {
            target_slot: parent_slot,
            banks_removed: removed.len(),
            entries_removed,
            account_ids_removed,
        })
    }

    /// [`Self::rollback_to`] gated on the target bank's stored
    /// state root/bank hash still matching the index exactly
    /// (mirroring [`Self::set_root_verified`]). See
    /// [`Self::rollback_to_parent_verified`] for why discarding
    /// every fork above a target must not happen on totals alone.
    /// Error semantics match [`Self::rollback_to`]: a below-root
    /// or open target is `InvalidRollbackTarget`, checked before
    /// the root proof, and nothing is removed on any failure.
    pub fn rollback_to_verified(
        &mut self,
        target_slot: Slot,
        hasher: &dyn BankHasher,
    ) -> Result<RollbackReport, BankError> {
        if target_slot < self.root_slot {
            return Err(BankError::InvalidRollbackTarget { slot: target_slot });
        }
        let target = self.bank_ref(target_slot)?;
        if !target.is_frozen() {
            return Err(BankError::InvalidRollbackTarget { slot: target_slot });
        }
        self.verify_stored_root(target_slot, hasher)?;
        self.rollback_to(target_slot)
    }

    /// Roll back every bank above frozen/rooted `target_slot`
    /// (all forks), discarding every index entry above it. The
    /// target and everything at or below it is untouched. The
    /// target's totals are proved against the index before
    /// anything is discarded; callers with a hasher
    /// should prefer [`Self::rollback_to_verified`], which also
    /// proves the target's stored root/bank hash.
    pub fn rollback_to(&mut self, target_slot: Slot) -> Result<RollbackReport, BankError> {
        if target_slot < self.root_slot {
            return Err(BankError::InvalidRollbackTarget { slot: target_slot });
        }
        let target = self.bank_ref(target_slot)?;
        if !target.is_frozen() {
            return Err(BankError::InvalidRollbackTarget { slot: target_slot });
        }
        self.verify_bank_totals(target_slot)?;
        let removed: BTreeSet<Slot> = self
            .banks
            .keys()
            .copied()
            .filter(|slot| *slot > target_slot)
            .collect();
        for removed_slot in &removed {
            self.banks.remove(removed_slot);
        }
        let (entries_removed, account_ids_removed) = self.index.remove_slots(&removed);
        Ok(RollbackReport {
            target_slot,
            banks_removed: removed.len(),
            entries_removed,
            account_ids_removed,
        })
    }

    /// Export a snapshot manifest from a frozen/rooted bank.
    /// Snapshotting an open bank is rejected: its state can still
    /// change, so a manifest from it would commit to nothing.
    /// The recomputed root must match the freeze-time root, or the
    /// index and bank disagree and no manifest is produced.
    pub fn snapshot_manifest(
        &self,
        bank_slot: Slot,
        hasher: &dyn BankHasher,
    ) -> Result<SnapshotManifest, BankError> {
        let bank = self.bank_ref(bank_slot)?;
        if !bank.is_frozen() {
            return Err(BankError::BankNotFrozen { slot: bank_slot });
        }
        self.verify_bank_totals(bank_slot)?;
        let stored_root = bank
            .state_root
            .ok_or(BankError::InconsistentState { slot: bank_slot })?;
        let recomputed = self.state_root(bank_slot, hasher)?;
        if recomputed != stored_root {
            return Err(BankError::InconsistentState { slot: bank_slot });
        }
        let live = self.live_accounts(bank_slot)?;
        let mut total_lamports: u128 = 0;
        let mut total_data_bytes: u64 = 0;
        let mut accounts = Vec::with_capacity(live.len());
        for (id, version, account) in live {
            total_lamports = total_lamports
                .checked_add(account.lamports as u128)
                .ok_or(BankError::Overflow)?;
            total_data_bytes = total_data_bytes
                .checked_add(account.data.len() as u64)
                .ok_or(BankError::Overflow)?;
            accounts.push(ManifestAccount {
                id,
                lamports: account.lamports,
                owner: account.owner,
                executable: account.executable,
                rent_epoch: account.rent_epoch,
                version,
                data_len: account.data.len() as u64,
                data_hash: account_data_hash(hasher, &account.data),
            });
        }
        let manifest = SnapshotManifest {
            version: MANIFEST_VERSION,
            slot: bank.slot,
            parent_slot: bank.parent_slot,
            epoch: bank.epoch,
            bank_hash: bank
                .bank_hash
                .ok_or(BankError::InconsistentState { slot: bank_slot })?,
            state_root: stored_root,
            account_count: accounts.len() as u64,
            total_lamports,
            total_data_bytes,
            parent_bank_hash: bank.parent_bank_hash,
            tx_count: bank.tx_count,
            rent_collected: bank.rent_collected,
            rent_burned: bank.rent_burned,
            rent_distributable: bank.rent_distributable,
            slots_per_epoch: self.config.slots_per_epoch,
            config_digest: config_digest(hasher, &self.config),
            accounts,
        };
        manifest.verify_internal_consistency(hasher)?;
        Ok(manifest)
    }

    /// Restore a rooted bank from a snapshot manifest plus the
    /// account data the manifest commits to by hash. This is the
    /// persistence counterpart of [`BankForks::snapshot_manifest`]:
    /// a node bootstrapping from a snapshot gets back exactly the
    /// rooted state the manifest describes, and can build child
    /// banks on it.
    ///
    /// Trust and atomicity rules, all checked before the restored
    /// value exists (any failure returns an error and constructs
    /// nothing):
    ///
    /// * the manifest must verify against a consensus-trusted bank
    ///   hash AND the local consensus config
    ///   ([`SnapshotManifest::verify_against_trusted`]) — internal
    ///   consistency alone proves nothing about authenticity;
    /// * `account_data` must supply exactly one entry per manifest
    ///   row (no missing, duplicate, or unknown ids), each with
    ///   length `data_len` and hash `data_hash`;
    /// * the manifest must fit the local bounds
    ///   (`max_accounts`, `max_total_data_bytes`);
    /// * row versions are preserved as optimistic-concurrency
    ///   tokens and the version sequence resumes strictly above
    ///   the maximum restored version, so a restored token can
    ///   never collide with a future write. A row version above
    ///   [`MAX_RESTORABLE_VERSION`] is rejected: versions are not
    ///   bound by the trusted bank hash, so without this bound a
    ///   tampered manifest could restore a bank whose version
    ///   sequence is exhausted and every future write overflows.
    ///
    /// The restored bank is `Rooted` at the manifest slot with
    /// the manifest's parent linkage, epoch, tx count, rent
    /// accounting, state root, and bank hash; capitalization is
    /// exactly `manifest.total_lamports`. As a final commit check
    /// the restored bank re-exports its manifest and requires
    /// byte-for-byte equality with the input manifest.
    ///
    /// Note the one field class the trusted bank hash does **not**
    /// bind: row `version` tokens (excluded from the state root
    /// by design, and capped by
    /// [`MAX_RESTORABLE_VERSION`] against exhaustion). A manifest
    /// with permuted or inflated-but-capped versions passes this
    /// restore and re-exports byte-for-byte, so restored
    /// optimistic-concurrency tokens are only as trustworthy as
    /// the manifest bytes themselves. Callers that pinned
    /// [`SnapshotManifest::manifest_hash`] out of band — which
    /// binds the full canonical encoding, versions included —
    /// should use [`Self::restore_from_snapshot_pinned`].
    pub fn restore_from_snapshot(
        config: BankConfig,
        manifest: &SnapshotManifest,
        account_data: Vec<(AccountId, Vec<u8>)>,
        trusted_bank_hash: &Hash32,
        hasher: &dyn BankHasher,
    ) -> Result<Self, BankError> {
        Self::restore_inner(
            config,
            manifest,
            account_data,
            trusted_bank_hash,
            None,
            hasher,
        )
    }

    /// [`Self::restore_from_snapshot`] additionally requiring the
    /// manifest's [`SnapshotManifest::manifest_hash`] to equal a
    /// caller-pinned value. The manifest hash commits
    /// to the canonical encoding, so this closes the row-version
    /// gap above: any tampering with version tokens — permuted
    /// between accounts, or inflated within the restorable cap —
    /// is refused before construction, even though the tampered
    /// manifest still verifies against the trusted bank hash.
    /// A zero pinned hash is refused outright: it is never a
    /// genuine pin, and accepting it would silently degrade this
    /// gate to the unpinned restore.
    pub fn restore_from_snapshot_pinned(
        config: BankConfig,
        manifest: &SnapshotManifest,
        account_data: Vec<(AccountId, Vec<u8>)>,
        trusted_bank_hash: &Hash32,
        trusted_manifest_hash: &Hash32,
        hasher: &dyn BankHasher,
    ) -> Result<Self, BankError> {
        Self::restore_inner(
            config,
            manifest,
            account_data,
            trusted_bank_hash,
            Some(trusted_manifest_hash),
            hasher,
        )
    }

    fn restore_inner(
        config: BankConfig,
        manifest: &SnapshotManifest,
        account_data: Vec<(AccountId, Vec<u8>)>,
        trusted_bank_hash: &Hash32,
        trusted_manifest_hash: Option<&Hash32>,
        hasher: &dyn BankHasher,
    ) -> Result<Self, BankError> {
        config.validate()?;
        manifest.verify_against_trusted(hasher, trusted_bank_hash, &config)?;
        if let Some(pinned) = trusted_manifest_hash
            && (*pinned == ZERO_HASH || manifest.manifest_hash(hasher) != *pinned)
        {
            return Err(BankError::ManifestInvalid(
                "manifest hash does not match pinned manifest hash",
            ));
        }
        if manifest.account_count > config.max_accounts as u64 {
            return Err(BankError::BoundExceeded {
                bound: "max_accounts",
                limit: config.max_accounts as u64,
            });
        }
        if manifest.total_data_bytes > config.max_total_data_bytes {
            return Err(BankError::BoundExceeded {
                bound: "max_total_data_bytes",
                limit: config.max_total_data_bytes,
            });
        }
        // Exactly one data entry per row: duplicates, unknown ids,
        // and missing rows are all rejected before construction.
        let mut data_by_id: BTreeMap<AccountId, Vec<u8>> = BTreeMap::new();
        for (id, data) in account_data {
            if data_by_id.insert(id, data).is_some() {
                return Err(BankError::ManifestInvalid("duplicate account data entry"));
            }
        }
        if data_by_id.len() != manifest.accounts.len() {
            return Err(BankError::ManifestInvalid(
                "account data count does not match manifest",
            ));
        }
        let mut index = AccountsIndex::new();
        let mut max_version: u64 = 0;
        for row in &manifest.accounts {
            let data = data_by_id
                .remove(&row.id)
                .ok_or(BankError::ManifestInvalid("missing account data"))?;
            if data.len() as u64 != row.data_len {
                return Err(BankError::ManifestInvalid("account data length mismatch"));
            }
            if account_data_hash(hasher, &data) != row.data_hash {
                return Err(BankError::ManifestInvalid("account data hash mismatch"));
            }
            if row.version > MAX_RESTORABLE_VERSION {
                return Err(BankError::Overflow);
            }
            max_version = max_version.max(row.version);
            index.entries.insert(
                row.id,
                vec![AccountVersion {
                    slot: manifest.slot,
                    version: row.version,
                    account: Some(Account {
                        lamports: row.lamports,
                        owner: row.owner,
                        data,
                        executable: row.executable,
                        rent_epoch: row.rent_epoch,
                    }),
                }],
            );
        }
        // Resume strictly above every restored token (1 when the
        // snapshot is empty, matching a fresh index).
        index.next_version = max_version.checked_add(1).ok_or(BankError::Overflow)?;
        let mut banks = BTreeMap::new();
        banks.insert(
            manifest.slot,
            Bank {
                slot: manifest.slot,
                parent_slot: manifest.parent_slot,
                status: BankStatus::Rooted,
                ancestors: BTreeSet::new(),
                epoch: manifest.epoch,
                tx_count: manifest.tx_count,
                live_accounts: manifest.accounts.len(),
                total_data_bytes: manifest.total_data_bytes,
                capitalization: manifest.total_lamports,
                rent_collected: manifest.rent_collected,
                rent_burned: manifest.rent_burned,
                rent_distributable: manifest.rent_distributable,
                state_root: Some(manifest.state_root),
                bank_hash: Some(manifest.bank_hash),
                parent_bank_hash: manifest.parent_bank_hash,
            },
        );
        let forks = Self {
            config,
            banks,
            index,
            root_slot: manifest.slot,
        };
        // Commit check: the restored state must re-export the
        // exact manifest it was restored from.
        if forks.snapshot_manifest(manifest.slot, hasher)? != *manifest {
            return Err(BankError::InconsistentState {
                slot: manifest.slot,
            });
        }
        Ok(forks)
    }
}
