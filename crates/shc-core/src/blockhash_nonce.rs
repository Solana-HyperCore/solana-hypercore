//! Transaction lifetime: recent-blockhash age and durable nonces.
//!
//! This is a deterministic, std-only model. It reads no wall clock, no
//! network, and no chain state: every input (slot, blockhash queue,
//! nonce account bytes, signer set, next nonce value) is supplied by
//! the caller, so the same inputs always produce the same verdict.
//! It is wired into `lib.rs` and the admission pipeline (doc
//! correction). Almost everything is deterministic and
//! self-contained; the one crate dependency is `crate::hash::sha256`
//! in [`validate_lifetime`], so the module no longer compiles
//! standalone with `rustc --test`.
//!
//! # Canonical rules modelled
//!
//! Recent blockhash (Solana developer docs, "Transaction Confirmation
//! & Expiration"; `solana-clock` constants):
//!
//! - The blockhash queue retains at most
//!   [`MAX_RECENT_BLOCKHASHES`] = 300 blockhashes, one per produced
//!   block (non-skipped slot).
//! - A transaction is processable while its `recent_blockhash` is in
//!   the queue with 0-indexed age at most [`MAX_PROCESSING_AGE`] =
//!   150, i.e. 151 distinct blockhashes are valid at any moment.
//! - Age is counted in blocks, not slots and not seconds: skipped
//!   slots produce no blockhash and do not age the queue. (The task
//!   shorthand "150-slot validity" is this 150-block age; wall-clock
//!   expiry depends on slot time and is never computed here.)
//! - A blockhash older than age 150 but still retained (age
//!   151..=299) is [`LifetimeError::BlockhashTooOld`]; one evicted
//!   from the 300-entry queue or never registered is
//!   [`LifetimeError::BlockhashNotFound`]. Both reject; neither
//!   charges a fee or changes state (admission-stage rejection).
//!
//! Durable nonce (Solana developer docs, "Durable & Offline
//! Transaction Signing using Nonces"; Agave `solana-nonce` state):
//!
//! - A nonce account is System-Program-owned with exactly
//!   [`NONCE_ACCOUNT_SIZE`] = 80 data bytes: version `u32` LE
//!   (0 = Legacy, 1 = Current), state `u32` LE (0 = Uninitialized,
//!   1 = Initialized), authority pubkey (32), durable nonce value
//!   (32), `lamports_per_signature` `u64` LE.
//! - A durable-nonce transaction puts the stored nonce value in the
//!   message `recent_blockhash` field and its **first** instruction
//!   is the System Program `AdvanceNonceAccount` instruction
//!   (discriminant [`ADVANCE_NONCE_DISCRIMINANT`] = 4) naming the
//!   nonce account writable, signed by the nonce authority.
//! - Advancing rotates the stored value to a new one derived from
//!   the latest blockhash, `SHA256("DURABLE_NONCE" || blockhash)`
//!   (domain-separated from ordinary blockhashes in the Current
//!   version), and records the current `lamports_per_signature`.
//!   After rotation the old value no longer matches, so the same
//!   signed transaction cannot be replayed; it also cannot advance
//!   twice against the same derived next value (same block), which
//!   is the `next == current` rejection below.
//! - Legacy-version accounts decode but cannot authorize a durable
//!   transaction until upgraded; uninitialized accounts cannot
//!   advance. The authority can be rotated (`AuthorizeNonceAccount`
//!   semantics) only with the current authority's signature, and
//!   rotation preserves the nonce value and fee rate.
//!
//! # Deliberate stricter-than-canonical choices (documented, not hidden)
//!
//! - If an advance-nonce marker is present (first instruction is
//!   System `AdvanceNonceAccount`), [`validate_lifetime`] judges the
//!   transaction **only** as a durable-nonce transaction and never
//!   falls back to the recent-blockhash path, even if the field
//!   happens to also be a recent blockhash. A transaction that
//!   declares durable intent must consume the nonce; silently
//!   processing it as a normal transaction without advancing is the
//!   double-processing failure class behind the 2022-06-01 outage.
//! - Duplicate blockhash registration and non-monotonic slots are
//!   errors rather than being silently absorbed.
//! - Uninitialized nonce data with a non-zero tail is malformed.
//!
//! # What the caller must still supply / gaps
//!
//! - The next nonce value: the caller passes its derivation in, but
//!   [`validate_lifetime`] does not trust it — it recomputes
//!   `SHA256(DURABLE_NONCE_HASH_PREFIX || last_blockhash)` with the
//!   crate's established hash and rejects a mismatch or a wrong fee
//!   rate. The lower-level
//!   [`DurableNonceAccount::advance`] alone only validates rotation
//!   shape (must differ from the current value, non-zero); callers
//!   using it directly own the derivation check.
//! - Signature verification: `signers` here is the already-verified
//!   signer set (the pipeline's `auth` stage). This module checks
//!   authority membership only; it verifies no signatures.
//! - Rent exemption, account existence/lamports, withdraw, and
//!   nonce-account creation transactions are not modelled; only the
//!   account state, initialize/advance/authorize transitions.
//! - Fee charging on a *failed* durable transaction (canonical:
//!   nonce still advances and fee is still paid once lifetime
//!   validation passes) is pipeline/exec policy; this module returns
//!   the rotated state so the caller can commit it before executing
//!   the remaining instructions, which is the required order.

use std::collections::VecDeque;
use std::fmt;

/// A slot number. Slots may be skipped; skipped slots add no blockhash.
pub type Slot = u64;

/// A 32-byte blockhash.
pub type Blockhash = [u8; 32];

/// A 32-byte durable nonce value (carried in `recent_blockhash`).
pub type NonceValue = [u8; 32];

/// A 32-byte account / authority identifier.
pub type Pubkey = [u8; 32];

/// Maximum blockhashes retained in the recent-blockhash queue.
pub const MAX_RECENT_BLOCKHASHES: usize = 300;

/// Maximum 0-indexed age (in blocks) at which a blockhash is still
/// processable. `MAX_RECENT_BLOCKHASHES / 2`; 151 hashes are valid.
pub const MAX_PROCESSING_AGE: usize = MAX_RECENT_BLOCKHASHES / 2;

/// Serialized size of a durable nonce account's data.
pub const NONCE_ACCOUNT_SIZE: usize = 80;

/// System Program id (all-zero pubkey); owner of nonce accounts and
/// program of the advance instruction.
pub const SYSTEM_PROGRAM_ID: Pubkey = [0u8; 32];

/// System Program instruction discriminant for `AdvanceNonceAccount`
/// (u32 little-endian instruction data prefix `04 00 00 00`).
pub const ADVANCE_NONCE_DISCRIMINANT: u32 = 4;

/// Domain-separation prefix for deriving a durable nonce from a
/// blockhash: `SHA256(prefix || blockhash)`. The caller performs the
/// hash with an established implementation; see module docs.
pub const DURABLE_NONCE_HASH_PREFIX: &[u8] = b"DURABLE_NONCE";

/// RecentBlockhashes sysvar id
/// (`SysvarRecentB1ockHashes11111111111111111111`, base58-decoded;
/// Canonical advance instruction account 1).
pub const RECENT_BLOCKHASHES_SYSVAR_ID: Pubkey = [
    6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69,
    178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
];

/// Fee rate `validate_lifetime` requires on rotation (
/// matches the pipeline base fee per signature).
pub const EXPECTED_LAMPORTS_PER_SIGNATURE: u64 = 5_000;

/// Why lifetime validation failed. Every variant is an admission
/// rejection: no fee charged, no state change, unless the caller has
/// already committed a successful advance (see module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LifetimeError {
    /// Blockhash is not in the retained queue (never registered or
    /// already evicted past [`MAX_RECENT_BLOCKHASHES`]).
    BlockhashNotFound,
    /// Blockhash is retained but its age exceeds
    /// [`MAX_PROCESSING_AGE`].
    BlockhashTooOld { age: usize },
    /// A block was registered at a slot not after the previous one,
    /// or the clock was moved backwards.
    NonMonotonicSlot { current: Slot, got: Slot },
    /// The same blockhash was registered twice.
    DuplicateBlockhash,
    /// Restored entries whose block heights do not strictly
    /// increase.
    NonMonotonicBlockHeight { current: u64, got: u64 },
    /// Zero (system-program-id) nonce authority, which can never
    /// sign and would brick the account.
    ZeroNonceAuthority,
    /// Zero durable-nonce value in an initialized account.
    ZeroDurableNonce,
    /// Next nonce is not the canonical derivation from the latest
    /// blockhash, or fee rate is not the expected rate.
    InvalidNextNonce,
    /// Nonce account data is not exactly [`NONCE_ACCOUNT_SIZE`] bytes.
    InvalidNonceAccountSize { got: usize },
    /// Nonce account is not owned by the System Program.
    InvalidNonceAccountOwner,
    /// Unknown nonce version discriminator.
    UnsupportedNonceVersion { version: u32 },
    /// Unknown nonce state discriminator, or non-zero padding in an
    /// uninitialized account.
    MalformedNonceState { state: u32 },
    /// Legacy-version nonce: must be upgraded before it can
    /// authorize a durable transaction.
    LegacyNonceNotUpgraded,
    /// Nonce account exists but is uninitialized.
    NonceUninitialized,
    /// Initialize was attempted on an already-initialized account.
    NonceAlreadyInitialized,
    /// First instruction is not System `AdvanceNonceAccount`, or the
    /// nonce account is not writable in it: not a durable marker.
    InvalidAdvanceMarker,
    /// The stored nonce value does not equal the transaction's
    /// `recent_blockhash` field (stale, already consumed, or wrong
    /// nonce account).
    NonceValueMismatch,
    /// The nonce authority did not sign.
    MissingNonceAuthoritySignature,
    /// Next nonce equals the current value: the nonce was already
    /// advanced against this blockhash and cannot advance again
    /// until a new blockhash exists.
    NonceAlreadyAdvanced,
    /// Nonce account holds fewer lamports than the rent-exempt
    /// minimum for its data.
    NonceAccountUnderfunded { lamports: u64, minimum: u64 },
}

impl fmt::Display for LifetimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LifetimeError::BlockhashNotFound => write!(f, "blockhash not found in recent queue"),
            LifetimeError::BlockhashTooOld { age } => {
                write!(
                    f,
                    "blockhash too old: age {age} exceeds {MAX_PROCESSING_AGE}"
                )
            }
            LifetimeError::NonMonotonicSlot { current, got } => {
                write!(f, "non-monotonic slot: current {current}, got {got}")
            }
            LifetimeError::DuplicateBlockhash => write!(f, "duplicate blockhash registration"),
            LifetimeError::NonMonotonicBlockHeight { current, got } => write!(
                f,
                "non-monotonic block height: last height {current}, got {got}"
            ),
            LifetimeError::ZeroNonceAuthority => {
                write!(f, "zero nonce authority can never sign")
            }
            LifetimeError::ZeroDurableNonce => write!(f, "zero durable nonce value"),
            LifetimeError::InvalidNextNonce => {
                write!(f, "next nonce is not the canonical derivation")
            }
            LifetimeError::InvalidNonceAccountSize { got } => {
                write!(
                    f,
                    "nonce account data must be {NONCE_ACCOUNT_SIZE} bytes, got {got}"
                )
            }
            LifetimeError::InvalidNonceAccountOwner => {
                write!(f, "nonce account is not owned by the system program")
            }
            LifetimeError::UnsupportedNonceVersion { version } => {
                write!(f, "unsupported nonce version {version}")
            }
            LifetimeError::MalformedNonceState { state } => {
                write!(f, "malformed nonce state discriminator {state}")
            }
            LifetimeError::LegacyNonceNotUpgraded => {
                write!(f, "legacy nonce account must be upgraded before use")
            }
            LifetimeError::NonceUninitialized => write!(f, "nonce account is uninitialized"),
            LifetimeError::NonceAlreadyInitialized => {
                write!(f, "nonce account is already initialized")
            }
            LifetimeError::InvalidAdvanceMarker => write!(
                f,
                "first instruction is not a writable system advance-nonce instruction"
            ),
            LifetimeError::NonceValueMismatch => {
                write!(
                    f,
                    "transaction blockhash does not match stored durable nonce"
                )
            }
            LifetimeError::MissingNonceAuthoritySignature => {
                write!(f, "nonce authority signature is missing")
            }
            LifetimeError::NonceAlreadyAdvanced => {
                write!(f, "durable nonce already advanced for this blockhash")
            }
            LifetimeError::NonceAccountUnderfunded { lamports, minimum } => {
                write!(
                    f,
                    "nonce account holds {lamports} lamports, below rent-exempt minimum {minimum}"
                )
            }
        }
    }
}

impl std::error::Error for LifetimeError {}

/// One registered block in the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockhashEntry {
    pub slot: Slot,
    /// Sequential block height (increments by 1 per registered
    /// block, independent of skipped slots).
    pub block_height: u64,
    pub blockhash: Blockhash,
}

/// A validated recent blockhash: where it sits in the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockhashAge {
    /// 0-indexed age in blocks (0 = latest block).
    pub age: usize,
    pub slot: Slot,
    pub block_height: u64,
    /// Last block height at which this blockhash is still valid:
    /// `block_height + MAX_PROCESSING_AGE`.
    pub last_valid_block_height: u64,
}

/// The deterministic recent-blockhash queue: at most
/// [`MAX_RECENT_BLOCKHASHES`] entries, oldest evicted first, plus the
/// current slot (which may run ahead of the last block when slots
/// are skipped; that does not age entries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockhashQueue {
    entries: VecDeque<BlockhashEntry>,
    current_slot: Slot,
    next_block_height: u64,
}

impl BlockhashQueue {
    /// An empty queue at `current_slot`; the first registered block
    /// gets `first_block_height`.
    pub fn new(current_slot: Slot, first_block_height: u64) -> Self {
        Self {
            entries: VecDeque::new(),
            current_slot,
            next_block_height: first_block_height,
        }
    }

    /// Build from existing entries (oldest first), keeping only the
    /// newest [`MAX_RECENT_BLOCKHASHES`]. Slots and block heights
    /// must strictly increase across *all* supplied entries (not
    /// just the retained window). Blockhash uniqueness is checked
    /// only within the retained window (allocation
    /// bound): a duplicate whose older copy
    /// falls in the evicted prefix is accepted, and age/validity
    /// are judged by the retained copy — exactly as if the older
    /// copy had been evicted by normal registration.
    pub fn from_entries(
        current_slot: Slot,
        entries: Vec<BlockhashEntry>,
    ) -> Result<Self, LifetimeError> {
        // No allocation/hash proportional to full
        // input for a 300-entry result. Monotonicity is checked in
        // one allocation-free pass; duplicate hashing covers only
        // the retained suffix.
        let mut prev: Option<BlockhashEntry> = None;
        for entry in &entries {
            if let Some(last) = prev {
                if entry.slot <= last.slot {
                    return Err(LifetimeError::NonMonotonicSlot {
                        current: last.slot,
                        got: entry.slot,
                    });
                }
                if entry.block_height <= last.block_height {
                    return Err(LifetimeError::NonMonotonicBlockHeight {
                        current: last.block_height,
                        got: entry.block_height,
                    });
                }
            }
            prev = Some(*entry);
        }
        let retained_start = entries.len().saturating_sub(MAX_RECENT_BLOCKHASHES);
        let mut queue = Self::new(current_slot, 0);
        let mut seen: std::collections::HashSet<Blockhash> =
            std::collections::HashSet::with_capacity(entries.len() - retained_start);
        for entry in entries.into_iter().skip(retained_start) {
            if !seen.insert(entry.blockhash) {
                return Err(LifetimeError::DuplicateBlockhash);
            }
            queue.next_block_height = entry.block_height.saturating_add(1);
            queue.push(entry);
        }
        if let Some(last) = prev {
            queue.next_block_height = last.block_height.saturating_add(1);
        }
        if current_slot < queue.last_slot().unwrap_or(0) {
            return Err(LifetimeError::NonMonotonicSlot {
                current: queue.last_slot().unwrap_or(0),
                got: current_slot,
            });
        }
        Ok(queue)
    }

    /// Block height of the newest registered block, if any.
    pub fn last_block_height(&self) -> Option<u64> {
        self.entries.back().map(|e| e.block_height)
    }

    fn push(&mut self, entry: BlockhashEntry) {
        self.entries.push_back(entry);
        while self.entries.len() > MAX_RECENT_BLOCKHASHES {
            self.entries.pop_front();
        }
    }

    /// Register the block produced at `slot`. The slot must be after
    /// any previous block and not before the current slot: a
    /// backfilled old-slot block must not enter as the newest,
    /// freshest entry. Registering at exactly the
    /// current slot is allowed (the first block of a queue created
    /// at that slot, or a block landing on the clock's slot);
    /// registering also moves the current slot to `slot`.
    pub fn register_block(
        &mut self,
        slot: Slot,
        blockhash: Blockhash,
    ) -> Result<BlockhashEntry, LifetimeError> {
        if slot < self.current_slot {
            return Err(LifetimeError::NonMonotonicSlot {
                current: self.current_slot,
                got: slot,
            });
        }
        if let Some(last) = self.entries.back() {
            if slot <= last.slot {
                return Err(LifetimeError::NonMonotonicSlot {
                    current: last.slot,
                    got: slot,
                });
            }
            if last.block_height == u64::MAX {
                return Err(LifetimeError::NonMonotonicBlockHeight {
                    current: u64::MAX,
                    got: u64::MAX,
                });
            }
        }
        if self.entries.iter().any(|e| e.blockhash == blockhash) {
            return Err(LifetimeError::DuplicateBlockhash);
        }
        let entry = BlockhashEntry {
            slot,
            block_height: self.next_block_height,
            blockhash,
        };
        self.next_block_height = self.next_block_height.saturating_add(1);
        self.current_slot = self.current_slot.max(slot);
        self.push(entry);
        Ok(entry)
    }

    /// Advance the deterministic clock to `slot` without producing a
    /// block (skipped slots). This never ages or evicts entries.
    pub fn advance_clock_to(&mut self, slot: Slot) -> Result<(), LifetimeError> {
        if slot < self.current_slot {
            return Err(LifetimeError::NonMonotonicSlot {
                current: self.current_slot,
                got: slot,
            });
        }
        self.current_slot = slot;
        Ok(())
    }

    pub fn current_slot(&self) -> Slot {
        self.current_slot
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Slot of the newest registered block, if any.
    pub fn last_slot(&self) -> Option<Slot> {
        self.entries.back().map(|e| e.slot)
    }

    /// The newest registered blockhash (the one a new transaction
    /// would normally reference, and the input to next-nonce
    /// derivation), if any.
    pub fn last_blockhash(&self) -> Option<Blockhash> {
        self.entries.back().map(|e| e.blockhash)
    }

    /// Entries oldest-first.
    pub fn entries(&self) -> impl Iterator<Item = &BlockhashEntry> {
        self.entries.iter()
    }

    /// 0-indexed age of `blockhash` if retained, else `None`.
    ///
    /// Age is the block-height difference to the newest entry, not
    /// the deque position: a restored queue may have
    /// height gaps (`from_entries` requires only strictly
    /// increasing heights), and position-based age would report a
    /// blockhash 10,000 heights old as age 1, accepting it while
    /// its `last_valid_block_height` says otherwise.
    pub fn age_of(&self, blockhash: &Blockhash) -> Option<BlockhashAge> {
        let newest_height = self.entries.back()?.block_height;
        self.entries
            .iter()
            .rev()
            .find(|e| &e.blockhash == blockhash)
            .map(|entry| BlockhashAge {
                age: usize::try_from(newest_height.saturating_sub(entry.block_height))
                    .unwrap_or(usize::MAX),
                slot: entry.slot,
                block_height: entry.block_height,
                last_valid_block_height: entry
                    .block_height
                    .saturating_add(MAX_PROCESSING_AGE as u64),
            })
    }

    /// Validate a transaction's `recent_blockhash` against the
    /// queue: retained and age at most [`MAX_PROCESSING_AGE`].
    pub fn validate_recent(&self, blockhash: &Blockhash) -> Result<BlockhashAge, LifetimeError> {
        match self.age_of(blockhash) {
            None => Err(LifetimeError::BlockhashNotFound),
            Some(age) if age.age > MAX_PROCESSING_AGE => {
                Err(LifetimeError::BlockhashTooOld { age: age.age })
            }
            Some(age) => Ok(age),
        }
    }
}

/// Nonce account format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NonceVersion {
    /// Legacy (0): nonce value shared the blockhash domain; cannot
    /// authorize a durable transaction until upgraded.
    Legacy,
    /// Current (1): nonce values are domain-separated derivations.
    Current,
}

impl NonceVersion {
    fn discriminant(self) -> u32 {
        match self {
            NonceVersion::Legacy => 0,
            NonceVersion::Current => 1,
        }
    }
}

/// Initialized durable nonce data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NonceData {
    /// Pubkey whose signature authorizes advance/authorize/withdraw.
    pub authority: Pubkey,
    /// Current stored value; a durable transaction carries this in
    /// its `recent_blockhash` field.
    pub durable_nonce: NonceValue,
    /// Fee rate recorded when the nonce was initialized/last
    /// advanced. Historical fee metadata; whether it prices the
    /// consuming transaction is fee-policy, outside this module.
    pub lamports_per_signature: u64,
}

/// Durable nonce account state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NonceState {
    Uninitialized,
    Initialized(NonceData),
}

/// A durable nonce account: owner plus versioned state. Construct
/// via [`DurableNonceAccount::decode`] from raw account data, or
/// [`DurableNonceAccount::uninitialized`] for a fresh account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DurableNonceAccount {
    pub owner: Pubkey,
    pub version: NonceVersion,
    pub state: NonceState,
}

impl DurableNonceAccount {
    /// A fresh, uninitialized, Current-version, system-owned account.
    pub fn uninitialized() -> Self {
        Self {
            owner: SYSTEM_PROGRAM_ID,
            version: NonceVersion::Current,
            state: NonceState::Uninitialized,
        }
    }

    /// Decode raw account data. Owner must be the System Program and
    /// data exactly [`NONCE_ACCOUNT_SIZE`] bytes (layout in module
    /// docs). Legacy accounts decode successfully; rejecting them
    /// for use happens in advance/authorize validation.
    pub fn decode(owner: Pubkey, data: &[u8]) -> Result<Self, LifetimeError> {
        if owner != SYSTEM_PROGRAM_ID {
            return Err(LifetimeError::InvalidNonceAccountOwner);
        }
        if data.len() != NONCE_ACCOUNT_SIZE {
            return Err(LifetimeError::InvalidNonceAccountSize { got: data.len() });
        }
        let version = match u32::from_le_bytes(data[0..4].try_into().expect("4 bytes")) {
            0 => NonceVersion::Legacy,
            1 => NonceVersion::Current,
            version => return Err(LifetimeError::UnsupportedNonceVersion { version }),
        };
        let state = match u32::from_le_bytes(data[4..8].try_into().expect("4 bytes")) {
            0 => {
                if data[8..].iter().any(|&b| b != 0) {
                    return Err(LifetimeError::MalformedNonceState { state: 0 });
                }
                NonceState::Uninitialized
            }
            1 => {
                let mut authority = [0u8; 32];
                authority.copy_from_slice(&data[8..40]);
                let mut durable_nonce = [0u8; 32];
                durable_nonce.copy_from_slice(&data[40..72]);
                let lamports_per_signature =
                    u64::from_le_bytes(data[72..80].try_into().expect("8 bytes"));
                // Decode path must reject zero
                // authority / zero nonce like initialize does.
                if authority == SYSTEM_PROGRAM_ID {
                    return Err(LifetimeError::ZeroNonceAuthority);
                }
                if durable_nonce == [0u8; 32] {
                    return Err(LifetimeError::ZeroDurableNonce);
                }
                NonceState::Initialized(NonceData {
                    authority,
                    durable_nonce,
                    lamports_per_signature,
                })
            }
            state => return Err(LifetimeError::MalformedNonceState { state }),
        };
        Ok(Self {
            owner,
            version,
            state,
        })
    }

    /// Encode to the canonical 80-byte layout. `decode(encode(x))`
    /// is `x` for every account this module produces.
    pub fn encode(&self) -> [u8; NONCE_ACCOUNT_SIZE] {
        let mut data = [0u8; NONCE_ACCOUNT_SIZE];
        data[0..4].copy_from_slice(&self.version.discriminant().to_le_bytes());
        if let NonceState::Initialized(nonce) = self.state {
            data[4..8].copy_from_slice(&1u32.to_le_bytes());
            data[8..40].copy_from_slice(&nonce.authority);
            data[40..72].copy_from_slice(&nonce.durable_nonce);
            data[72..80].copy_from_slice(&nonce.lamports_per_signature.to_le_bytes());
        }
        data
    }

    /// The initialized data, if usable shape (any version).
    pub fn data(&self) -> Option<&NonceData> {
        match &self.state {
            NonceState::Initialized(data) => Some(data),
            NonceState::Uninitialized => None,
        }
    }

    /// Shared gate for advance/authorize: system-owned, Current
    /// version, initialized. Returns the current data.
    fn usable_data(&self) -> Result<NonceData, LifetimeError> {
        if self.owner != SYSTEM_PROGRAM_ID {
            return Err(LifetimeError::InvalidNonceAccountOwner);
        }
        if self.version == NonceVersion::Legacy {
            return Err(LifetimeError::LegacyNonceNotUpgraded);
        }
        match self.state {
            NonceState::Initialized(data) => {
                if data.authority == SYSTEM_PROGRAM_ID {
                    return Err(LifetimeError::ZeroNonceAuthority);
                }
                if data.durable_nonce == [0u8; 32] {
                    return Err(LifetimeError::ZeroDurableNonce);
                }
                Ok(data)
            }
            NonceState::Uninitialized => Err(LifetimeError::NonceUninitialized),
        }
    }

    /// Initialize an uninitialized account (`InitializeNonceAccount`
    /// semantics): sets authority, initial nonce value (caller
    /// derives it from the latest blockhash), and fee rate. A legacy
    /// uninitialized account initializes as Current.
    pub fn initialize(
        &mut self,
        authority: Pubkey,
        initial_nonce: NonceValue,
        lamports_per_signature: u64,
    ) -> Result<(), LifetimeError> {
        if authority == SYSTEM_PROGRAM_ID {
            return Err(LifetimeError::ZeroNonceAuthority);
        }
        if initial_nonce == [0u8; 32] {
            return Err(LifetimeError::ZeroDurableNonce);
        }
        if self.owner != SYSTEM_PROGRAM_ID {
            return Err(LifetimeError::InvalidNonceAccountOwner);
        }
        if matches!(self.state, NonceState::Initialized(_)) {
            return Err(LifetimeError::NonceAlreadyInitialized);
        }
        self.version = NonceVersion::Current;
        self.state = NonceState::Initialized(NonceData {
            authority,
            durable_nonce: initial_nonce,
            lamports_per_signature,
        });
        Ok(())
    }

    /// Rotate the authority (`AuthorizeNonceAccount` semantics).
    /// Requires the current authority in the verified `signers` set;
    /// nonce value and fee rate are preserved, so pre-signed durable
    /// transactions remain valid across the rotation (but now need
    /// the new authority's advance signature to land).
    pub fn authorize_new_authority(
        &mut self,
        signers: &[Pubkey],
        new_authority: Pubkey,
    ) -> Result<(), LifetimeError> {
        if new_authority == SYSTEM_PROGRAM_ID {
            return Err(LifetimeError::ZeroNonceAuthority);
        }
        let mut data = self.usable_data()?;
        if !signers.contains(&data.authority) {
            return Err(LifetimeError::MissingNonceAuthoritySignature);
        }
        data.authority = new_authority;
        self.state = NonceState::Initialized(data);
        Ok(())
    }

    /// Validate an advance without mutating; returns the data the
    /// account would hold after rotation.
    pub fn validate_advance(
        &self,
        request: &AdvanceNonceRequest<'_>,
    ) -> Result<NonceData, LifetimeError> {
        if !request.marker.is_valid() {
            return Err(LifetimeError::InvalidAdvanceMarker);
        }
        let data = self.usable_data()?;
        if request.tx_recent_blockhash != data.durable_nonce {
            return Err(LifetimeError::NonceValueMismatch);
        }
        if !request.signers.contains(&data.authority) {
            return Err(LifetimeError::MissingNonceAuthoritySignature);
        }
        if request.next_nonce == [0u8; 32] {
            return Err(LifetimeError::ZeroDurableNonce);
        }
        if request.next_nonce == data.durable_nonce {
            return Err(LifetimeError::NonceAlreadyAdvanced);
        }
        Ok(NonceData {
            authority: data.authority,
            durable_nonce: request.next_nonce,
            lamports_per_signature: request.next_lamports_per_signature,
        })
    }

    /// Validate and apply an advance, rotating the stored value.
    /// On error the account is unchanged. The caller must commit
    /// this rotation before executing the transaction's remaining
    /// instructions, and keep it even if they later fail.
    pub fn advance(
        &mut self,
        request: &AdvanceNonceRequest<'_>,
    ) -> Result<AdvanceReceipt, LifetimeError> {
        let previous = self.data().map(|d| d.durable_nonce);
        let next = self.validate_advance(request)?;
        self.state = NonceState::Initialized(next);
        Ok(AdvanceReceipt {
            previous_nonce: previous.expect("validate_advance requires initialized"),
            new_nonce: next.durable_nonce,
            authority: next.authority,
            lamports_per_signature: next.lamports_per_signature,
        })
    }
}

/// The first-instruction marker that makes a transaction a durable
/// nonce transaction. All fields are caller-extracted facts about
/// instruction 0; [`AdvanceMarker::is_valid`] is the canonical test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdvanceMarker {
    /// Instruction 0's program id.
    pub program_id: Pubkey,
    /// Instruction 0's data discriminant (u32 LE prefix), if the
    /// data was at least 4 bytes.
    pub discriminant: Option<u32>,
    /// The nonce account is instruction 0's first account and is
    /// writable there.
    pub nonce_account_writable_first: bool,
}

impl AdvanceMarker {
    /// A well-formed marker: System Program, discriminant 4, nonce
    /// account writable and first.
    pub fn canonical() -> Self {
        Self {
            program_id: SYSTEM_PROGRAM_ID,
            discriminant: Some(ADVANCE_NONCE_DISCRIMINANT),
            nonce_account_writable_first: true,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.program_id == SYSTEM_PROGRAM_ID
            && self.discriminant == Some(ADVANCE_NONCE_DISCRIMINANT)
            && self.nonce_account_writable_first
    }
}

/// Everything needed to validate one durable-nonce advance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvanceNonceRequest<'a> {
    /// First-instruction marker facts.
    pub marker: AdvanceMarker,
    /// The transaction message's `recent_blockhash` field, which
    /// must equal the stored nonce value.
    pub tx_recent_blockhash: Blockhash,
    /// Already-verified signer pubkeys of the transaction.
    pub signers: &'a [Pubkey],
    /// Next nonce value, caller-derived as
    /// `SHA256(DURABLE_NONCE_HASH_PREFIX || last_blockhash)`.
    pub next_nonce: NonceValue,
    /// Current fee rate to record on rotation.
    pub next_lamports_per_signature: u64,
}

/// Proof of a committed rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdvanceReceipt {
    pub previous_nonce: NonceValue,
    pub new_nonce: NonceValue,
    pub authority: Pubkey,
    pub lamports_per_signature: u64,
}

/// How a transaction's lifetime was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxLifetime {
    /// Ordinary transaction: blockhash within processing age.
    RecentBlockhash(BlockhashAge),
    /// Durable transaction: nonce validated and rotated; the
    /// receipt's rotation must be committed before execution.
    DurableNonce(AdvanceReceipt),
}

/// Validate one transaction's lifetime.
///
/// `advance` is `Some((account, request))` exactly when instruction
/// 0 carries an advance-nonce marker (valid or not — pass the marker
/// facts through so malformed markers reject as
/// [`LifetimeError::InvalidAdvanceMarker`] instead of silently
/// becoming ordinary transactions). When present, the durable path
/// is the only path (see module docs for why there is no fallback);
/// the account is rotated in place on success and unchanged on
/// error. When absent, the recent-blockhash age check decides.
pub fn validate_lifetime(
    queue: &BlockhashQueue,
    tx_recent_blockhash: &Blockhash,
    advance: Option<(&mut DurableNonceAccount, &AdvanceNonceRequest<'_>)>,
) -> Result<TxLifetime, LifetimeError> {
    match advance {
        Some((account, request)) => {
            if &request.tx_recent_blockhash != tx_recent_blockhash {
                return Err(LifetimeError::NonceValueMismatch);
            }
            // Marker/value/authority errors take precedence.
            account.validate_advance(request)?;
            // Derive expected next nonce here from the
            // latest blockhash; do not trust caller-supplied value.
            let last = queue
                .last_blockhash()
                .ok_or(LifetimeError::BlockhashNotFound)?;
            let mut input = Vec::with_capacity(DURABLE_NONCE_HASH_PREFIX.len() + 32);
            input.extend_from_slice(DURABLE_NONCE_HASH_PREFIX);
            input.extend_from_slice(&last);
            let expected = crate::hash::sha256(&input);
            if request.next_nonce != expected
                || request.next_lamports_per_signature != EXPECTED_LAMPORTS_PER_SIGNATURE
            {
                return Err(LifetimeError::InvalidNextNonce);
            }
            account.advance(request).map(TxLifetime::DurableNonce)
        }
        None => queue
            .validate_recent(tx_recent_blockhash)
            .map(TxLifetime::RecentBlockhash),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(seed: u8) -> Blockhash {
        [seed; 32]
    }

    fn hash_n(n: u64) -> Blockhash {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&n.to_le_bytes());
        h[8] = 0xAB;
        h
    }

    /// Queue with `blocks` consecutive blocks starting at slot
    /// `start_slot`, blockhashes `hash_n(0..blocks)`.
    fn queue_with(blocks: u64, start_slot: Slot) -> BlockhashQueue {
        let mut queue = BlockhashQueue::new(start_slot, 1_000);
        for i in 0..blocks {
            queue.register_block(start_slot + i, hash_n(i)).unwrap();
        }
        queue
    }

    fn authority() -> Pubkey {
        [7u8; 32]
    }

    fn initialized_account() -> DurableNonceAccount {
        let mut account = DurableNonceAccount::uninitialized();
        account.initialize(authority(), hash(0x11), 5_000).unwrap();
        account
    }

    fn advance_request<'a>(signers: &'a [Pubkey]) -> AdvanceNonceRequest<'a> {
        AdvanceNonceRequest {
            marker: AdvanceMarker::canonical(),
            tx_recent_blockhash: hash(0x11),
            signers,
            next_nonce: hash(0x22),
            next_lamports_per_signature: 5_000,
        }
    }

    #[test]
    fn age_boundary_150_valid_151_too_old() {
        // 152 blocks: oldest has age 151, second-oldest age 150.
        let queue = queue_with(152, 500);
        let at_limit = queue.validate_recent(&hash_n(1)).unwrap();
        assert_eq!(at_limit.age, MAX_PROCESSING_AGE);
        assert_eq!(at_limit.slot, 501);
        assert_eq!(at_limit.block_height, 1_001);
        assert_eq!(at_limit.last_valid_block_height, 1_001 + 150);
        assert_eq!(
            queue.validate_recent(&hash_n(0)),
            Err(LifetimeError::BlockhashTooOld { age: 151 })
        );
        // Latest block is age 0; exactly 151 hashes are valid.
        assert_eq!(queue.validate_recent(&hash_n(151)).unwrap().age, 0);
        let valid = (0..152)
            .filter(|&i| queue.validate_recent(&hash_n(i)).is_ok())
            .count();
        assert_eq!(valid, 151);
    }

    #[test]
    fn queue_retains_300_then_evicts_to_not_found() {
        let mut queue = queue_with(300, 0);
        assert_eq!(queue.len(), MAX_RECENT_BLOCKHASHES);
        // Oldest retained: age 299, too old but still known.
        assert_eq!(
            queue.validate_recent(&hash_n(0)),
            Err(LifetimeError::BlockhashTooOld { age: 299 })
        );
        queue.register_block(300, hash_n(300)).unwrap();
        assert_eq!(queue.len(), 300);
        // Evicted: now indistinguishable from never seen.
        assert_eq!(
            queue.validate_recent(&hash_n(0)),
            Err(LifetimeError::BlockhashNotFound)
        );
        assert_eq!(
            queue.validate_recent(&hash(0xEE)),
            Err(LifetimeError::BlockhashNotFound)
        );
    }

    #[test]
    fn skipped_slots_do_not_age_blockhash() {
        let mut queue = BlockhashQueue::new(100, 0);
        queue.register_block(100, hash(1)).unwrap();
        // 10,000 skipped slots: clock moves, age does not.
        queue.advance_clock_to(10_100).unwrap();
        assert_eq!(queue.current_slot(), 10_100);
        assert_eq!(queue.validate_recent(&hash(1)).unwrap().age, 0);
        // Next block lands far later; previous hash ages by one block.
        queue.register_block(10_101, hash(2)).unwrap();
        assert_eq!(queue.validate_recent(&hash(1)).unwrap().age, 1);
        assert_eq!(queue.last_blockhash(), Some(hash(2)));
        assert_eq!(queue.last_slot(), Some(10_101));
    }

    #[test]
    fn queue_rejects_non_monotonic_and_duplicate() {
        let mut queue = queue_with(3, 10);
        assert_eq!(
            queue.register_block(12, hash(9)),
            Err(LifetimeError::NonMonotonicSlot {
                current: 12,
                got: 12
            })
        );
        assert_eq!(
            queue.register_block(20, hash_n(1)),
            Err(LifetimeError::DuplicateBlockhash)
        );
        assert_eq!(
            queue.advance_clock_to(5),
            Err(LifetimeError::NonMonotonicSlot {
                current: 12,
                got: 5
            })
        );
        // Failed registrations changed nothing.
        assert_eq!(queue.len(), 3);
        assert_eq!(queue.last_blockhash(), Some(hash_n(2)));
    }

    #[test]
    fn from_entries_validates_and_truncates() {
        let entries: Vec<BlockhashEntry> = (0..350u64)
            .map(|i| BlockhashEntry {
                slot: i * 2,
                block_height: i,
                blockhash: hash_n(i),
            })
            .collect();
        let queue = BlockhashQueue::from_entries(700, entries).unwrap();
        assert_eq!(queue.len(), 300);
        assert_eq!(queue.age_of(&hash_n(349)).unwrap().age, 0);
        assert_eq!(queue.age_of(&hash_n(49)), None, "evicted on load");
        assert_eq!(queue.current_slot(), 700);

        let bad = vec![
            BlockhashEntry {
                slot: 5,
                block_height: 0,
                blockhash: hash(1),
            },
            BlockhashEntry {
                slot: 5,
                block_height: 1,
                blockhash: hash(2),
            },
        ];
        assert!(matches!(
            BlockhashQueue::from_entries(5, bad),
            Err(LifetimeError::NonMonotonicSlot { .. })
        ));
    }

    #[test]
    fn a4_04_gapped_restore_ages_by_height_not_position() {
        // Restored queue with a 10,000-height gap: the old entry is
        // 10,000 blocks old, not age 1, and must not validate.
        let queue = BlockhashQueue::from_entries(
            20_000,
            vec![
                BlockhashEntry {
                    slot: 0,
                    block_height: 0,
                    blockhash: hash(1),
                },
                BlockhashEntry {
                    slot: 20_000,
                    block_height: 10_000,
                    blockhash: hash(2),
                },
            ],
        )
        .unwrap();
        assert_eq!(queue.age_of(&hash(1)).unwrap().age, 10_000);
        assert_eq!(queue.age_of(&hash(1)).unwrap().last_valid_block_height, 150);
        assert_eq!(
            queue.validate_recent(&hash(1)),
            Err(LifetimeError::BlockhashTooOld { age: 10_000 })
        );
        assert_eq!(queue.validate_recent(&hash(2)).unwrap().age, 0);
    }

    #[test]
    fn nonce_encode_decode_roundtrip() {
        let account = initialized_account();
        let bytes = account.encode();
        assert_eq!(bytes.len(), NONCE_ACCOUNT_SIZE);
        assert_eq!(&bytes[0..4], &1u32.to_le_bytes(), "Current version");
        assert_eq!(&bytes[4..8], &1u32.to_le_bytes(), "Initialized state");
        assert_eq!(&bytes[8..40], &authority());
        assert_eq!(&bytes[40..72], &hash(0x11));
        assert_eq!(&bytes[72..80], &5_000u64.to_le_bytes());
        assert_eq!(
            DurableNonceAccount::decode(SYSTEM_PROGRAM_ID, &bytes).unwrap(),
            account
        );
        let fresh = DurableNonceAccount::uninitialized();
        assert_eq!(
            DurableNonceAccount::decode(SYSTEM_PROGRAM_ID, &fresh.encode()).unwrap(),
            fresh
        );
    }

    #[test]
    fn nonce_decode_rejects_owner_size_version_state() {
        let bytes = initialized_account().encode();
        assert_eq!(
            DurableNonceAccount::decode([1u8; 32], &bytes),
            Err(LifetimeError::InvalidNonceAccountOwner)
        );
        assert_eq!(
            DurableNonceAccount::decode(SYSTEM_PROGRAM_ID, &bytes[..79]),
            Err(LifetimeError::InvalidNonceAccountSize { got: 79 })
        );
        let mut bad_version = bytes;
        bad_version[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            DurableNonceAccount::decode(SYSTEM_PROGRAM_ID, &bad_version),
            Err(LifetimeError::UnsupportedNonceVersion { version: 2 })
        );
        let mut bad_state = bytes;
        bad_state[4..8].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(
            DurableNonceAccount::decode(SYSTEM_PROGRAM_ID, &bad_state),
            Err(LifetimeError::MalformedNonceState { state: 9 })
        );
        // Uninitialized with a non-zero tail is malformed.
        let mut dirty = DurableNonceAccount::uninitialized().encode();
        dirty[40] = 1;
        assert_eq!(
            DurableNonceAccount::decode(SYSTEM_PROGRAM_ID, &dirty),
            Err(LifetimeError::MalformedNonceState { state: 0 })
        );
    }

    #[test]
    fn advance_rotates_value_and_blocks_replay() {
        let mut account = initialized_account();
        let signers = [authority(), [8u8; 32]];
        let receipt = account.advance(&advance_request(&signers)).unwrap();
        assert_eq!(receipt.previous_nonce, hash(0x11));
        assert_eq!(receipt.new_nonce, hash(0x22));
        assert_eq!(receipt.authority, authority());
        assert_eq!(account.data().unwrap().durable_nonce, hash(0x22));
        // Replaying the same signed transaction now mismatches.
        assert_eq!(
            account.advance(&advance_request(&signers)),
            Err(LifetimeError::NonceValueMismatch)
        );
        // A transaction signed against the new value advances again.
        let mut next = advance_request(&signers);
        next.tx_recent_blockhash = hash(0x22);
        next.next_nonce = hash(0x33);
        next.next_lamports_per_signature = 6_000;
        let receipt = account.advance(&next).unwrap();
        assert_eq!(receipt.new_nonce, hash(0x33));
        assert_eq!(account.data().unwrap().lamports_per_signature, 6_000);
    }

    #[test]
    fn advance_requires_authority_signature() {
        let mut account = initialized_account();
        let wrong = [[8u8; 32]];
        assert_eq!(
            account.advance(&advance_request(&wrong)),
            Err(LifetimeError::MissingNonceAuthoritySignature)
        );
        assert_eq!(
            account.advance(&advance_request(&[])),
            Err(LifetimeError::MissingNonceAuthoritySignature)
        );
        // Unchanged on failure.
        assert_eq!(account.data().unwrap().durable_nonce, hash(0x11));
    }

    #[test]
    fn advance_requires_canonical_marker() {
        let signers = [authority()];
        for marker in [
            AdvanceMarker {
                program_id: [9u8; 32],
                ..AdvanceMarker::canonical()
            },
            AdvanceMarker {
                discriminant: Some(3),
                ..AdvanceMarker::canonical()
            },
            AdvanceMarker {
                discriminant: None,
                ..AdvanceMarker::canonical()
            },
            AdvanceMarker {
                nonce_account_writable_first: false,
                ..AdvanceMarker::canonical()
            },
        ] {
            let mut account = initialized_account();
            let mut request = advance_request(&signers);
            request.marker = marker;
            assert_eq!(
                account.advance(&request),
                Err(LifetimeError::InvalidAdvanceMarker),
                "{marker:?}"
            );
            assert_eq!(account.data().unwrap().durable_nonce, hash(0x11));
        }
    }

    #[test]
    fn advance_rejects_same_value_rotation() {
        // Next derived from the same blockhash as the current value:
        // already advanced for this block, cannot advance again.
        let mut account = initialized_account();
        let signers = [authority()];
        let mut request = advance_request(&signers);
        request.next_nonce = hash(0x11);
        assert_eq!(
            account.advance(&request),
            Err(LifetimeError::NonceAlreadyAdvanced)
        );
        assert_eq!(account.data().unwrap().durable_nonce, hash(0x11));
    }

    #[test]
    fn legacy_and_uninitialized_cannot_advance() {
        let signers = [authority()];
        let mut legacy_bytes = initialized_account().encode();
        legacy_bytes[0..4].copy_from_slice(&0u32.to_le_bytes());
        let mut legacy = DurableNonceAccount::decode(SYSTEM_PROGRAM_ID, &legacy_bytes).unwrap();
        assert_eq!(legacy.version, NonceVersion::Legacy);
        assert_eq!(
            legacy.advance(&advance_request(&signers)),
            Err(LifetimeError::LegacyNonceNotUpgraded)
        );

        let mut fresh = DurableNonceAccount::uninitialized();
        assert_eq!(
            fresh.advance(&advance_request(&signers)),
            Err(LifetimeError::NonceUninitialized)
        );
        // Initialize once, then it advances; second initialize fails.
        fresh.initialize(authority(), hash(0x11), 5_000).unwrap();
        assert_eq!(
            fresh.initialize(authority(), hash(0x44), 5_000),
            Err(LifetimeError::NonceAlreadyInitialized)
        );
        assert!(fresh.advance(&advance_request(&signers)).is_ok());
    }

    #[test]
    fn authorize_rotates_authority_preserving_nonce() {
        let mut account = initialized_account();
        let new_authority = [9u8; 32];
        assert_eq!(
            account.authorize_new_authority(&[new_authority], new_authority),
            Err(LifetimeError::MissingNonceAuthoritySignature)
        );
        account
            .authorize_new_authority(&[authority()], new_authority)
            .unwrap();
        let data = account.data().unwrap();
        assert_eq!(data.authority, new_authority);
        assert_eq!(data.durable_nonce, hash(0x11), "value preserved");
        assert_eq!(data.lamports_per_signature, 5_000);
        // Old authority can no longer advance; new one can.
        assert_eq!(
            account.advance(&advance_request(&[authority()])),
            Err(LifetimeError::MissingNonceAuthoritySignature)
        );
        assert!(account.advance(&advance_request(&[new_authority])).is_ok());
    }

    #[test]
    fn lifetime_recent_path() {
        let queue = queue_with(10, 0);
        match validate_lifetime(&queue, &hash_n(9), None).unwrap() {
            TxLifetime::RecentBlockhash(age) => assert_eq!(age.age, 0),
            other => panic!("expected recent, got {other:?}"),
        }
        assert_eq!(
            validate_lifetime(&queue, &hash(0xEE), None),
            Err(LifetimeError::BlockhashNotFound)
        );
        let old_queue = queue_with(200, 0);
        assert_eq!(
            validate_lifetime(&old_queue, &hash_n(0), None),
            Err(LifetimeError::BlockhashTooOld { age: 199 })
        );
    }

    #[test]
    fn lifetime_durable_bypasses_blockhash_age() {
        // Nonce value is not in the queue at all and the queue has
        // long moved on: durable lifetime has no expiry.
        let queue = queue_with(400, 0);
        let mut account = initialized_account();
        let signers = [authority()];
        // Arbitrary next nonce is rejected; derived succeeds.
        let bad = advance_request(&signers);
        assert_eq!(
            validate_lifetime(&queue, &hash(0x11), Some((&mut account, &bad))),
            Err(LifetimeError::InvalidNextNonce)
        );
        let mut input = DURABLE_NONCE_HASH_PREFIX.to_vec();
        input.extend_from_slice(&queue.last_blockhash().unwrap());
        let derived = crate::hash::sha256(&input);
        let mut request = advance_request(&signers);
        request.next_nonce = derived;
        match validate_lifetime(&queue, &hash(0x11), Some((&mut account, &request))).unwrap() {
            TxLifetime::DurableNonce(receipt) => {
                assert_eq!(receipt.new_nonce, derived);
            }
            other => panic!("expected durable, got {other:?}"),
        }
        assert_eq!(account.data().unwrap().durable_nonce, derived);
    }

    #[test]
    fn lifetime_marker_never_falls_back_to_recent() {
        // The tx field IS a recent blockhash, but a marker is present
        // and the nonce does not match: reject, do not process as an
        // ordinary transaction without advancing.
        let queue = queue_with(10, 0);
        let mut account = initialized_account();
        let signers = [authority()];
        let mut request = advance_request(&signers);
        request.tx_recent_blockhash = hash_n(9);
        assert_eq!(
            validate_lifetime(&queue, &hash_n(9), Some((&mut account, &request))),
            Err(LifetimeError::NonceValueMismatch)
        );
        assert_eq!(account.data().unwrap().durable_nonce, hash(0x11));
        // Request describing a different transaction also rejects.
        let request = advance_request(&signers);
        assert_eq!(
            validate_lifetime(&queue, &hash_n(9), Some((&mut account, &request))),
            Err(LifetimeError::NonceValueMismatch)
        );
    }

    #[test]
    fn errors_display_and_are_std_errors() {
        let cases = [
            LifetimeError::BlockhashNotFound,
            LifetimeError::BlockhashTooOld { age: 151 },
            LifetimeError::NonceValueMismatch,
            LifetimeError::MissingNonceAuthoritySignature,
            LifetimeError::NonceAlreadyAdvanced,
        ];
        for error in cases {
            assert!(!error.to_string().is_empty());
            let boxed: Box<dyn std::error::Error> = Box::new(error);
            assert_eq!(boxed.to_string(), error.to_string());
        }
        assert!(
            LifetimeError::BlockhashTooOld { age: 151 }
                .to_string()
                .contains("151")
        );
    }
}
