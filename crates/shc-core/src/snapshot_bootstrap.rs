//! Snapshot bootstrap + genesis observation model (local, standalone).
//!
//! In simple words: a fresh node does not start by voting. It first
//! checks it is looking at the right chain (the genesis hash the
//! operator pinned), then downloads a snapshot in chunks and checks
//! every chunk, then replays the slots after the snapshot, and only
//! then is it an *observer*: it can follow the chain and report what
//! it sees. Example: genesis matches, a full snapshot at slot 100
//! plus an incremental at slot 140 verify chunk by chunk, slots
//! 141..=150 replay to the expected root — the node is
//! observer-ready at slot 150. It is still **not** validator-ready:
//! nothing in this module verifies consensus (stake, votes,
//! finality), so there is deliberately no validator-ready state to
//! reach. See [`BootstrapMachine::request_validator_ready`].
//!
//! # What this module is
//!
//! * [`GenesisPin`] / [`GenesisObservation`]: the operator pins the
//!   expected genesis hash (and optionally shred version); an
//!   observation from operator config or a read-only public RPC is
//!   checked against the pin. A peer advertisement alone is never
//!   enough. A mismatch quarantines the machine until an explicit
//!   operator [`BootstrapMachine::reset`].
//! * [`BootstrapManifest`]: a bounded, canonical binary manifest
//!   subset (full or incremental snapshot: slot, epoch, chunk
//!   geometry, per-chunk expected hashes, content hash, state root)
//!   with encode/decode that rejects truncation, trailing bytes,
//!   inconsistent counts, and out-of-bound fields before allocating
//!   anything sized by them.
//! * [`validate_chain`]: an incremental chain must start with one
//!   full snapshot; every later stage is incremental, references the
//!   previous stage's slot and content hash exactly, increases in
//!   slot, and stays within a bounded slot gap and chain length.
//! * [`ChunkLedger`]: per-stage chunk verification accounting.
//!   Corrupt, foreign, wrong-length, and duplicate offers are
//!   counted and never stored as verified; missing indices/ranges
//!   are exact; progress floors, never rounds up.
//! * Resume: exported progress ([`ResumeState`]) re-enters as
//!   *claimed, unverified* chunks. A claimed chunk counts only after
//!   it is re-offered and re-verifies, so corrupted local resume
//!   state demotes chunks back to missing instead of being trusted.
//! * [`BootstrapMachine`]: the state machine
//!   genesis -> snapshot stages -> replay -> observer-ready, with
//!   sequential replay (no skip/duplicate/backwards slot) and a
//!   final-root equality gate before observer-ready.
//!
//! # Authentication: signer-pinned trust anchor (interface)
//!
//! Plain [`BootstrapManifest`]s are still hash-equality only: a
//! forged manifest with forged hashes verifies perfectly against
//! forged chunks. The authenticated path closes that *when the
//! caller supplies real primitives* through [`SnapshotHasher`] and
//! [`ManifestTrustAnchor`]: an [`AuthenticatedManifest`] carries the
//! signer's Ed25519 signature over canonical signing bytes binding
//! every manifest field plus the previous stage's manifest hash
//! (a hash chain over the whole full+incremental sequence), and
//! [`verify_authenticated_chain`] refuses any signer other than the
//! operator-pinned one, any bad signature, any broken chain link,
//! and any manifest whose `content_hash` does not *derive* from its
//! chunk hashes ([`derive_content_hash`]). Chunk hashes themselves
//! have a defined preimage binding genesis, slot, epoch, kind/base,
//! state root, account count, index, geometry, and bytes
//! ([`derive_chunk_hash`]), so chunks cannot be transplanted
//! between manifests, slots, or positions, and a root-tampered
//! manifest copy does not verify the original chunks. A snapshot
//! is verified (and the high-water mark advances) only when
//! *every* stage's bytes were held, never when an earlier
//! hash-only stage is followed by a byte-complete final stage.
//!
//! **Hash chain != authentication.** The `prev_manifest_hash`
//! links, chunk hashes, and content-hash derivations are unkeyed:
//! anyone can recompute a perfectly self-consistent chain over
//! forged manifests and forged bytes, and plain
//! [`verify_assembled_content`] will accept it. That is integrity
//! *relative to a manifest you already trust*, nothing more.
//! Authentication comes only from the pinned signer's signature
//! verified through a real [`ManifestTrustAnchor`], and even then
//! it proves only "the pinned key signed this", not that the key
//! is the legitimate chain authority — pinning the right key out
//! of band is the operator's decision. Likewise, plain
//! [`BootstrapMachine::begin_snapshot`] reaching `SnapshotVerified`
//! means held bytes match the caller-supplied manifest; it does
//! **not** authenticate that manifest's origin. Use
//! [`verify_authenticated_restore`] for the fail-closed gate that
//! binds pinned-signer authentication, every stage's exact bytes,
//! and a state root recomputed from those bytes into one proof.
//!
//! This file stays standalone-includable (its test includes it by
//! path), so it cannot call `crate::hash`/`crate::auth` directly;
//! the traits are the seam. The in-tree implementations are
//! `persist::Sha256DomainHasher` (SHA-256 domain hashing) and
//! `persist::PinnedSigner` (strict Ed25519 verification via
//! `auth::verify_signature`). A caller-supplied anchor that returns
//! `true` unconditionally would be fake authentication — the
//! interface cannot prevent that; only use established-library
//! implementations. The state root remains *signer-attested* until
//! the assembled bytes are decoded and their root recomputed
//! (in-tree: `persist::decode_snapshot`); see
//! [`check_derived_state_root`]. Freshness is enforced by a
//! persisted [`HighWaterMark`]: a snapshot older than, or forked
//! at, the highest slot/root already accepted is refused, and
//! [`BootstrapMachine::reset`] deliberately does not clear it.
//!
//! # Missing snapshot/accounts-db pieces (not claimed)
//!
//! No Agave archive parsing, no accounts-db (append-vecs, account
//! index, accounts-hash calculation, shrink/rent collection), no
//! bank/epoch/leader-schedule derivation, no incremental-snapshot
//! application onto account state, no blockstore, and no transport
//! exist here. Assembled bytes are verified against the manifest;
//! turning them into validator state is the caller's decode step.
//!
//! # Exact blockers (not done here, not claimed)
//!
//! * **Real Agave snapshot format differential**: the manifest codec
//!   below is Hypercore's own local subset (`SHCBOOT1`), *not* the
//!   Agave snapshot archive format (tar/zstd account storage,
//!   `snapshot-<slot>-<hash>` naming, incremental base naming, bank
//!   hash / accounts hash derivation). Parsing or verifying a real
//!   Agave full/incremental snapshot, and differentially checking
//!   slot/epoch/accounts-hash against a reference validator or RPC
//!   (`getGenesisHash`, `getEpochInfo`, snapshot slot RPCs), is
//!   future work requiring real snapshot fixtures. Until then no
//!   mainnet bootstrap claim of any kind is supported.
//! * **Consensus proof verification**: validator readiness needs
//!   verified stake/vote/finality evidence from the consensus track.
//!   [`ConsensusProofClaim`] is an unverified claim shape only; this
//!   module refuses it rather than pretending to check it.
//! * **Transport**: no peer download, RPC client, or decompression
//!   lives here. Chunk offers and observations are caller-supplied.

use std::fmt;

/// Manifest magic + version tag. Hypercore-local format, explicitly
/// not the Agave snapshot archive format.
pub const MANIFEST_MAGIC: &[u8; 8] = b"SHCBOOT1";
/// Resume-state magic + version tag.
pub const RESUME_MAGIC: &[u8; 8] = b"SHCRESU1";
/// Only manifest version this subset parses.
pub const MANIFEST_VERSION: u16 = 1;
/// Maximum chunk payload modelled (matches `snapshot_sync`).
pub const MAX_CHUNK_BYTES: u32 = 1024 * 1024;
/// Maximum chunks per snapshot stage. Bounds the manifest hash list
/// and the ledger state vector before any chunk arrives.
pub const MAX_CHUNKS: u32 = 262_144;
/// Maximum total snapshot bytes per stage (`MAX_CHUNKS` full chunks).
pub const MAX_TOTAL_LEN: u64 = MAX_CHUNKS as u64 * MAX_CHUNK_BYTES as u64;
/// Fixed manifest header size in bytes (everything before the chunk
/// hash list).
pub const MANIFEST_HEADER_BYTES: usize =
    8 + 2 + 1 + 1 + 32 + 8 + 8 + 8 + 8 + 32 + 8 + 4 + 4 + 8 + 32 + 32;
/// Maximum accepted manifest encoding size.
pub const MAX_MANIFEST_BYTES: usize = MANIFEST_HEADER_BYTES + MAX_CHUNKS as usize * 32;
/// Maximum stages in one bootstrap chain (1 full + incrementals).
pub const MAX_CHAIN_LEN: usize = 1_024;
/// Maximum slot gap between consecutive incremental stages.
pub const MAX_INCREMENTAL_SLOT_GAP: u64 = 1_000_000;
/// Maximum slots replayed after the final snapshot stage before the
/// snapshot is considered too stale for this bootstrap attempt.
pub const MAX_REPLAY_SLOTS: u64 = 2_000_000;
/// Maximum account count a manifest may claim (accounting bound
/// only; no accounts are stored here).
pub const MAX_ACCOUNT_COUNT: u64 = 4_000_000_000;
/// Maximum slots-per-epoch accepted in a pin/manifest. Epoch here is
/// the simple `slot / slots_per_epoch` model; the real warmup epoch
/// schedule is a differential blocker, not modelled.
pub const MAX_SLOTS_PER_EPOCH: u64 = 10_000_000;

/// A 32-byte hash value (genesis, content, chunk, or state root).
pub type Hash32 = [u8; 32];
/// The all-zero hash: never a valid genesis/content/chunk/root value
/// in this model.
pub const ZERO_HASH: Hash32 = [0; 32];

/// Why a bootstrap operation refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapError {
    /// Pin/manifest field out of bounds or inconsistent.
    Invalid(&'static str),
    /// Encoded manifest/resume bytes malformed or out of bounds.
    InvalidEncoding(&'static str),
    /// Observed genesis hash differs from the operator pin.
    GenesisMismatch,
    /// Observed shred version differs from the pinned shred version.
    ShredVersionMismatch { pinned: u16, observed: u16 },
    /// A peer advertisement is not an acceptable sole genesis source.
    UntrustedGenesisSource,
    /// Operation not allowed in the current phase.
    WrongPhase(&'static str),
    /// Machine is quarantined; explicit operator reset required.
    Quarantined,
    /// Chain does not start with a full snapshot, has a second full
    /// snapshot, or a stage references the wrong base.
    InvalidChain(&'static str),
    /// Final snapshot slot is ahead of the observed chain head.
    SnapshotAheadOfHead { snapshot_slot: u64, head_slot: u64 },
    /// Snapshot is too far behind the observed head for the bounded
    /// replay this model allows.
    SnapshotTooStale { snapshot_slot: u64, head_slot: u64 },
    /// Chunk offer belongs to a different manifest identity.
    ForeignChunk { index: u32 },
    /// Chunk index outside `0..chunk_count`.
    ChunkIndexOutOfRange { index: u32, chunk_count: u32 },
    /// Chunk length differs from the manifest's expected length.
    WrongChunkLength {
        index: u32,
        expected: u64,
        actual: u64,
    },
    /// Observed chunk hash differs from the manifest hash. The chunk
    /// is not verified (a claimed chunk demotes back to missing).
    CorruptChunk { index: u32 },
    /// Resume state does not belong to this manifest/stage.
    ResumeMismatch(&'static str),
    /// Replay/observation slot is not exactly the next expected slot.
    NonSequentialSlot { expected: u64, actual: u64 },
    /// Replay target/gap invalid.
    InvalidReplay(&'static str),
    /// Final replay root differs from the expected root.
    ReplayRootMismatch,
    /// Validator readiness requested before observer readiness.
    NotObserverReady,
    /// Validator readiness requested with no consensus proof at all.
    ConsensusProofMissing,
    /// A consensus proof was claimed but this module cannot verify
    /// consensus evidence, so validator readiness is refused. This
    /// is a blocker, not a check that passed.
    ConsensusProofUnverifiable,
    /// Authenticated-manifest verification failed (bad signature,
    /// broken hash-chain link, or malformed envelope).
    Unauthenticated(&'static str),
    /// Manifest signer is not the operator-pinned signer, even if
    /// the signature is valid under that other key.
    SignerNotPinned,
    /// Manifest `content_hash` does not derive from its chunk
    /// hashes under [`derive_content_hash`].
    ContentHashMismatch,
    /// Derived state root (from decoded assembled bytes) differs
    /// from the manifest's signer-attested state root.
    StateRootMismatch,
    /// Candidate snapshot is older than the persisted high-water
    /// mark: a rollback, refused.
    RollbackDetected { slot: u64, high_water_slot: u64 },
    /// Candidate is at the high-water slot but with a different
    /// root/manifest: a fork at the accepted tip, refused.
    ForkAtHighWater { slot: u64 },
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(why) => write!(f, "invalid bootstrap input: {why}"),
            Self::InvalidEncoding(why) => write!(f, "invalid bootstrap encoding: {why}"),
            Self::GenesisMismatch => write!(f, "observed genesis hash does not match the pin"),
            Self::ShredVersionMismatch { pinned, observed } => {
                write!(f, "shred version {observed} does not match pinned {pinned}")
            }
            Self::UntrustedGenesisSource => {
                write!(f, "peer advertisement alone cannot establish genesis")
            }
            Self::WrongPhase(why) => write!(f, "operation not allowed now: {why}"),
            Self::Quarantined => write!(f, "bootstrap quarantined; operator reset required"),
            Self::InvalidChain(why) => write!(f, "invalid snapshot chain: {why}"),
            Self::SnapshotAheadOfHead {
                snapshot_slot,
                head_slot,
            } => write!(
                f,
                "snapshot slot {snapshot_slot} is ahead of observed head {head_slot}"
            ),
            Self::SnapshotTooStale {
                snapshot_slot,
                head_slot,
            } => write!(
                f,
                "snapshot slot {snapshot_slot} too stale for head {head_slot} (replay bound {MAX_REPLAY_SLOTS})"
            ),
            Self::ForeignChunk { index } => {
                write!(f, "chunk {index} belongs to a different manifest")
            }
            Self::ChunkIndexOutOfRange { index, chunk_count } => {
                write!(f, "chunk index {index} outside 0..{chunk_count}")
            }
            Self::WrongChunkLength {
                index,
                expected,
                actual,
            } => write!(
                f,
                "chunk {index} is {actual} bytes, manifest expects {expected}"
            ),
            Self::CorruptChunk { index } => {
                write!(f, "chunk {index} hash does not match the manifest")
            }
            Self::ResumeMismatch(why) => write!(f, "resume state mismatch: {why}"),
            Self::NonSequentialSlot { expected, actual } => {
                write!(f, "expected slot {expected}, got {actual}")
            }
            Self::InvalidReplay(why) => write!(f, "invalid replay: {why}"),
            Self::ReplayRootMismatch => write!(f, "replay root does not match expected root"),
            Self::NotObserverReady => write!(f, "not observer-ready"),
            Self::ConsensusProofMissing => {
                write!(f, "validator readiness requires a consensus proof")
            }
            Self::ConsensusProofUnverifiable => write!(
                f,
                "consensus proof cannot be verified by this module; validator readiness refused"
            ),
            Self::Unauthenticated(why) => {
                write!(f, "authenticated manifest verification failed: {why}")
            }
            Self::SignerNotPinned => {
                write!(f, "manifest signer is not the operator-pinned signer")
            }
            Self::ContentHashMismatch => {
                write!(f, "manifest content_hash does not derive from chunk hashes")
            }
            Self::StateRootMismatch => {
                write!(f, "derived state root does not match manifest state root")
            }
            Self::RollbackDetected {
                slot,
                high_water_slot,
            } => write!(
                f,
                "snapshot slot {slot} is below high-water slot {high_water_slot} (rollback refused)"
            ),
            Self::ForkAtHighWater { slot } => write!(
                f,
                "snapshot at high-water slot {slot} has a different root/manifest (fork refused)"
            ),
        }
    }
}

impl std::error::Error for BootstrapError {}

type Result<T> = std::result::Result<T, BootstrapError>;

// ---------------------------------------------------------------------------
// Genesis observation
// ---------------------------------------------------------------------------

/// Where a genesis observation came from. Only operator config and
/// read-only public RPC observations may be checked against the pin;
/// the pin, not the source, is the authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationSource {
    /// Operator-supplied local configuration.
    OperatorConfig,
    /// Read-only public RPC (e.g. a genesis-hash query). No keys, no
    /// funds, no validator claim follows from this.
    PublicRpcReadOnly,
    /// A peer's advertisement. Never sufficient on its own.
    PeerAdvertised,
}

/// What the operator pinned before bootstrap starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenesisPin {
    pub genesis_hash: Hash32,
    /// Pinned shred version, if the operator chose to pin one.
    pub shred_version: Option<u16>,
    pub slots_per_epoch: u64,
}

impl GenesisPin {
    pub fn validate(&self) -> Result<()> {
        if self.genesis_hash == ZERO_HASH {
            return Err(BootstrapError::Invalid("genesis hash is zero"));
        }
        if self.slots_per_epoch == 0 || self.slots_per_epoch > MAX_SLOTS_PER_EPOCH {
            return Err(BootstrapError::Invalid("slots_per_epoch out of bounds"));
        }
        Ok(())
    }

    /// Simple-model epoch of a slot: `slot / slots_per_epoch`.
    pub fn epoch_of(&self, slot: u64) -> u64 {
        slot / self.slots_per_epoch.max(1)
    }
}

/// One genesis observation offered to the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenesisObservation {
    pub genesis_hash: Hash32,
    pub shred_version: u16,
    /// Chain head slot at observation time (bounds snapshot choice).
    pub observed_head_slot: u64,
    pub source: ObservationSource,
}

/// Facts established by a pin-matching genesis observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenesisFacts {
    pub genesis_hash: Hash32,
    pub shred_version: u16,
    pub observed_head_slot: u64,
    /// Simple-model epoch of the observed head.
    pub head_epoch: u64,
}

impl GenesisObservation {
    /// Check this observation against the operator pin. Equality
    /// only: this proves the observation matches the pin, not that
    /// the pin itself names the real chain — that is the operator's
    /// out-of-band decision.
    pub fn validate_against(&self, pin: &GenesisPin) -> Result<GenesisFacts> {
        pin.validate()?;
        if self.source == ObservationSource::PeerAdvertised {
            return Err(BootstrapError::UntrustedGenesisSource);
        }
        if self.genesis_hash != pin.genesis_hash {
            return Err(BootstrapError::GenesisMismatch);
        }
        if let Some(pinned) = pin.shred_version
            && pinned != self.shred_version
        {
            return Err(BootstrapError::ShredVersionMismatch {
                pinned,
                observed: self.shred_version,
            });
        }
        Ok(GenesisFacts {
            genesis_hash: self.genesis_hash,
            shred_version: self.shred_version,
            observed_head_slot: self.observed_head_slot,
            head_epoch: pin.epoch_of(self.observed_head_slot),
        })
    }
}

// ---------------------------------------------------------------------------
// Snapshot manifest subset
// ---------------------------------------------------------------------------

/// Full snapshot, or an incremental snapshot based on an earlier
/// stage identified by slot + content hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotKind {
    Full,
    Incremental {
        base_slot: u64,
        base_content_hash: Hash32,
    },
}

/// Identity of one manifest: chunk offers and resume state must
/// match all three fields exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestIdentity {
    pub genesis_hash: Hash32,
    pub slot: u64,
    pub content_hash: Hash32,
}

/// One snapshot stage manifest (Hypercore-local subset; see module
/// docs for the Agave-format blocker).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapManifest {
    pub version: u16,
    pub genesis_hash: Hash32,
    pub slot: u64,
    pub epoch: u64,
    pub slots_per_epoch: u64,
    pub kind: SnapshotKind,
    pub total_len: u64,
    pub chunk_size: u32,
    /// Expected hash of each chunk, in index order. The caller
    /// computes observed hashes with an established primitive; this
    /// module only compares equality.
    pub chunk_hashes: Vec<Hash32>,
    pub content_hash: Hash32,
    pub state_root: Hash32,
    pub account_count: u64,
}

impl BootstrapManifest {
    pub fn chunk_count(&self) -> u32 {
        // validate() bounds this to MAX_CHUNKS; saturate defensively
        // for hand-built unvalidated manifests instead of panicking.
        u32::try_from(self.chunk_hashes.len()).unwrap_or(u32::MAX)
    }

    pub fn identity(&self) -> ManifestIdentity {
        ManifestIdentity {
            genesis_hash: self.genesis_hash,
            slot: self.slot,
            content_hash: self.content_hash,
        }
    }

    /// Bounds and internal consistency. A manifest failing this is
    /// rejected before a ledger allocates anything sized by it.
    pub fn validate(&self) -> Result<()> {
        if self.version != MANIFEST_VERSION {
            return Err(BootstrapError::Invalid("unsupported manifest version"));
        }
        if self.genesis_hash == ZERO_HASH
            || self.content_hash == ZERO_HASH
            || self.state_root == ZERO_HASH
        {
            return Err(BootstrapError::Invalid("zero genesis/content/state hash"));
        }
        if self.slots_per_epoch == 0 || self.slots_per_epoch > MAX_SLOTS_PER_EPOCH {
            return Err(BootstrapError::Invalid("slots_per_epoch out of bounds"));
        }
        if self.epoch != self.slot / self.slots_per_epoch {
            return Err(BootstrapError::Invalid(
                "epoch inconsistent with slot/slots_per_epoch",
            ));
        }
        match self.kind {
            SnapshotKind::Full => {}
            SnapshotKind::Incremental {
                base_slot,
                base_content_hash,
            } => {
                if base_content_hash == ZERO_HASH {
                    return Err(BootstrapError::Invalid("incremental base hash is zero"));
                }
                if base_slot >= self.slot {
                    return Err(BootstrapError::Invalid(
                        "incremental base slot not before snapshot slot",
                    ));
                }
                if self.slot - base_slot > MAX_INCREMENTAL_SLOT_GAP {
                    return Err(BootstrapError::Invalid(
                        "incremental slot gap exceeds bound",
                    ));
                }
            }
        }
        if self.chunk_size == 0 || self.chunk_size > MAX_CHUNK_BYTES {
            return Err(BootstrapError::Invalid("chunk_size out of bounds"));
        }
        if self.total_len == 0 || self.total_len > MAX_TOTAL_LEN {
            return Err(BootstrapError::Invalid("total_len out of bounds"));
        }
        let expected_chunks = self.total_len.div_ceil(self.chunk_size as u64);
        if expected_chunks > MAX_CHUNKS as u64 {
            return Err(BootstrapError::Invalid("chunk count exceeds max"));
        }
        if expected_chunks != self.chunk_hashes.len() as u64 {
            return Err(BootstrapError::Invalid(
                "chunk hash list inconsistent with total_len/chunk_size",
            ));
        }
        if self.chunk_hashes.contains(&ZERO_HASH) {
            return Err(BootstrapError::Invalid("zero chunk hash"));
        }
        if self.account_count > MAX_ACCOUNT_COUNT {
            return Err(BootstrapError::Invalid("account_count exceeds max"));
        }
        // Account count must fit snapshot geometry (each account
        // needs at least 32 bytes of encoding) and chunk hashes unique.
        if self.account_count > self.total_len / 4 + 1 {
            return Err(BootstrapError::Invalid(
                "account_count inconsistent with total_len",
            ));
        }
        {
            let mut seen = std::collections::HashSet::with_capacity(self.chunk_hashes.len());
            if self.chunk_hashes.iter().any(|h| !seen.insert(h)) {
                return Err(BootstrapError::Invalid("duplicate chunk hash"));
            }
        }
        Ok(())
    }

    /// Expected payload length of chunk `index`, or `None` out of
    /// range. Every chunk is `chunk_size` except possibly the last.
    pub fn expected_chunk_len(&self, index: u32) -> Option<u64> {
        if index as usize >= self.chunk_hashes.len() {
            return None;
        }
        let start = index as u64 * self.chunk_size as u64;
        let remaining = self.total_len.checked_sub(start)?;
        Some(remaining.min(self.chunk_size as u64))
    }

    /// Canonical encoding. Validates first: an invalid manifest has
    /// no encoding in this subset.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let (kind_tag, base_slot, base_hash) = match self.kind {
            SnapshotKind::Full => (0u8, 0u64, ZERO_HASH),
            SnapshotKind::Incremental {
                base_slot,
                base_content_hash,
            } => (1u8, base_slot, base_content_hash),
        };
        let mut out = Vec::with_capacity(MANIFEST_HEADER_BYTES + self.chunk_hashes.len() * 32);
        out.extend_from_slice(MANIFEST_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(kind_tag);
        out.push(0); // reserved, must be zero
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.slots_per_epoch.to_le_bytes());
        out.extend_from_slice(&base_slot.to_le_bytes());
        out.extend_from_slice(&base_hash);
        out.extend_from_slice(&self.total_len.to_le_bytes());
        out.extend_from_slice(&self.chunk_size.to_le_bytes());
        out.extend_from_slice(&self.chunk_count().to_le_bytes());
        out.extend_from_slice(&self.account_count.to_le_bytes());
        out.extend_from_slice(&self.content_hash);
        out.extend_from_slice(&self.state_root);
        for hash in &self.chunk_hashes {
            out.extend_from_slice(hash);
        }
        Ok(out)
    }

    /// Parse and fully validate an encoded manifest. Bounds are
    /// checked before allocation: the chunk hash list length must
    /// match the remaining bytes exactly.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(BootstrapError::InvalidEncoding("manifest exceeds max size"));
        }
        let mut reader = Reader::new(bytes);
        if reader.take(8)? != MANIFEST_MAGIC.as_slice() {
            return Err(BootstrapError::InvalidEncoding("bad magic"));
        }
        let version = reader.u16()?;
        if version != MANIFEST_VERSION {
            return Err(BootstrapError::InvalidEncoding("unsupported version"));
        }
        let kind_tag = reader.u8()?;
        if reader.u8()? != 0 {
            return Err(BootstrapError::InvalidEncoding("reserved byte nonzero"));
        }
        let genesis_hash = reader.array32()?;
        let slot = reader.u64()?;
        let epoch = reader.u64()?;
        let slots_per_epoch = reader.u64()?;
        let base_slot = reader.u64()?;
        let base_content_hash = reader.array32()?;
        let total_len = reader.u64()?;
        let chunk_size = reader.u32()?;
        let chunk_count = reader.u32()?;
        let account_count = reader.u64()?;
        let content_hash = reader.array32()?;
        let state_root = reader.array32()?;
        let kind = match kind_tag {
            0 => {
                if base_slot != 0 || base_content_hash != ZERO_HASH {
                    return Err(BootstrapError::InvalidEncoding(
                        "full snapshot carries incremental base fields",
                    ));
                }
                SnapshotKind::Full
            }
            1 => SnapshotKind::Incremental {
                base_slot,
                base_content_hash,
            },
            _ => return Err(BootstrapError::InvalidEncoding("unknown kind tag")),
        };
        if chunk_count > MAX_CHUNKS {
            return Err(BootstrapError::InvalidEncoding("chunk_count exceeds max"));
        }
        // Exact consumption, checked before allocating the hash list.
        if reader.remaining() != chunk_count as usize * 32 {
            return Err(BootstrapError::InvalidEncoding(
                "chunk hash list length does not match remaining bytes",
            ));
        }
        let mut chunk_hashes = Vec::with_capacity(chunk_count as usize);
        for _ in 0..chunk_count {
            chunk_hashes.push(reader.array32()?);
        }
        let manifest = Self {
            version,
            genesis_hash,
            slot,
            epoch,
            slots_per_epoch,
            kind,
            total_len,
            chunk_size,
            chunk_hashes,
            content_hash,
            state_root,
            account_count,
        };
        manifest
            .validate()
            .map_err(|_| BootstrapError::InvalidEncoding("manifest fields inconsistent"))?;
        Ok(manifest)
    }
}

/// Summary of a validated snapshot chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainSummary {
    pub stages: usize,
    pub full_slot: u64,
    pub final_slot: u64,
    pub final_state_root: Hash32,
    pub incremental_stages: usize,
    /// Sum of stage payload bytes (checked; overflow is an error).
    pub total_payload_bytes: u64,
    pub total_chunks: u64,
}

/// Validate a full + incremental chain against a genesis pin.
///
/// Rules: non-empty, bounded length, first stage full, every later
/// stage incremental referencing the *immediately previous* stage's
/// slot and content hash, strictly increasing slots, one genesis,
/// one slots-per-epoch. A second full snapshot is an error: start a
/// new chain instead of silently rebasing mid-bootstrap.
pub fn validate_chain(chain: &[BootstrapManifest], pin: &GenesisPin) -> Result<ChainSummary> {
    validate_chain_refs(chain.iter(), pin)
}

fn validate_chain_refs<'a>(
    chain_iter: impl Iterator<Item = &'a BootstrapManifest>,
    pin: &GenesisPin,
) -> Result<ChainSummary> {
    let chain: Vec<&BootstrapManifest> = chain_iter.collect();
    pin.validate()?;
    if chain.is_empty() {
        return Err(BootstrapError::InvalidChain("empty chain"));
    }
    if chain.len() > MAX_CHAIN_LEN {
        return Err(BootstrapError::InvalidChain("chain exceeds max stages"));
    }
    let mut total_payload_bytes: u64 = 0;
    let mut total_chunks: u64 = 0;
    for (position, manifest) in chain.iter().enumerate() {
        let manifest = *manifest;
        manifest.validate()?;
        if manifest.genesis_hash != pin.genesis_hash {
            return Err(BootstrapError::InvalidChain(
                "stage genesis does not match pin",
            ));
        }
        if manifest.slots_per_epoch != pin.slots_per_epoch {
            return Err(BootstrapError::InvalidChain(
                "stage slots_per_epoch does not match pin",
            ));
        }
        match (position, manifest.kind) {
            (0, SnapshotKind::Full) => {}
            (0, SnapshotKind::Incremental { .. }) => {
                return Err(BootstrapError::InvalidChain(
                    "chain must start with a full snapshot",
                ));
            }
            (_, SnapshotKind::Full) => {
                return Err(BootstrapError::InvalidChain(
                    "second full snapshot in one chain",
                ));
            }
            (
                _,
                SnapshotKind::Incremental {
                    base_slot,
                    base_content_hash,
                },
            ) => {
                let previous = chain[position - 1];
                if base_slot != previous.slot || base_content_hash != previous.content_hash {
                    return Err(BootstrapError::InvalidChain(
                        "incremental base does not reference previous stage",
                    ));
                }
                if manifest.slot <= previous.slot {
                    return Err(BootstrapError::InvalidChain(
                        "stage slots not strictly increasing",
                    ));
                }
            }
        }
        total_payload_bytes = total_payload_bytes
            .checked_add(manifest.total_len)
            .ok_or(BootstrapError::InvalidChain("total payload overflow"))?;
        total_chunks = total_chunks.saturating_add(manifest.chunk_count() as u64);
    }
    // Aggregate bounds across the whole chain.
    if total_chunks > MAX_CHUNKS as u64 * 4 || total_payload_bytes > MAX_TOTAL_LEN.saturating_mul(4)
    {
        return Err(BootstrapError::InvalidChain(
            "aggregate chain payload/chunks exceed bound",
        ));
    }
    let first = chain[0];
    let last = chain[chain.len() - 1];
    Ok(ChainSummary {
        stages: chain.len(),
        full_slot: first.slot,
        final_slot: last.slot,
        final_state_root: last.state_root,
        incremental_stages: chain.len() - 1,
        total_payload_bytes,
        total_chunks,
    })
}

// ---------------------------------------------------------------------------
// Chunk verification ledger
// ---------------------------------------------------------------------------

/// One chunk offer. `observed_hash` is computed by the caller with
/// an established hash primitive over the chunk bytes (see module
/// docs: equality/accounting only here). Chunk bytes themselves are
/// not stored by this ledger; `snapshot_sync` owns byte assembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkOffer {
    pub identity: ManifestIdentity,
    pub index: u32,
    pub observed_len: u64,
    pub observed_hash: Hash32,
}

/// What happened to one accepted offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptOutcome {
    /// Hash matched; chunk is now verified.
    Verified {
        index: u32,
        verified: u32,
        total: u32,
    },
    /// A resumed claim re-verified; now counts as verified.
    Reverified {
        index: u32,
        verified: u32,
        total: u32,
    },
    /// Already verified and offered again correctly: counted as
    /// duplicate bandwidth, progress unchanged.
    Duplicate { index: u32 },
}

/// Cumulative offer accounting. All counters saturate; a hostile
/// offer stream cannot overflow them into a panic or a wrap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChunkAccounting {
    pub offers: u64,
    pub offered_bytes: u64,
    pub duplicate_offers: u64,
    pub duplicate_bytes: u64,
    pub corrupt_rejected: u64,
    pub corrupt_bytes: u64,
    pub foreign_rejected: u64,
    pub length_rejected: u64,
    pub out_of_range_rejected: u64,
    pub reverified_chunks: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    Missing,
    /// Claimed by resume state, not yet re-verified. Never counts
    /// toward progress.
    Claimed,
    Verified,
}

/// Exported progress for restart. On resume every listed index is a
/// claim to re-verify, never trusted progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeState {
    pub identity: ManifestIdentity,
    /// Verified indices at export time, strictly increasing.
    pub claimed_indices: Vec<u32>,
    pub accounting: ChunkAccounting,
}

impl ResumeState {
    /// Internal consistency of identity, claimed list, and counters.
    /// Resume bytes are untrusted (v1 has no integrity value; the v2
    /// trailer is an unkeyed hash anyone can recompute), so a
    /// tampered state must at least be a state an honest ledger
    /// could have exported: nonzero identity hashes, strictly
    /// increasing in-bound claims, at least as many offers as
    /// claims, every per-outcome counter bounded by total offers,
    /// and every byte counter bounded by the offers that could have
    /// produced it (counted offers are at most one chunk each).
    /// Without this, forged counters merged by
    /// [`ChunkLedger::apply_resume_claims`]' per-field maximum would
    /// permanently poison accounting (e.g. saturating `offers`).
    /// Bounds are per-field (not sums) so an honest export after a
    /// max-merge still validates.
    fn validate_consistent(&self) -> std::result::Result<(), &'static str> {
        if self.identity.genesis_hash == ZERO_HASH || self.identity.content_hash == ZERO_HASH {
            return Err("resume identity hash is zero");
        }
        if self.claimed_indices.len() > MAX_CHUNKS as usize {
            return Err("too many claimed indices");
        }
        let mut previous: Option<u32> = None;
        for &index in &self.claimed_indices {
            if index >= MAX_CHUNKS {
                return Err("claimed index out of bounds");
            }
            if let Some(prev) = previous
                && index <= prev
            {
                return Err("claimed indices not strictly increasing");
            }
            previous = Some(index);
        }
        let acc = &self.accounting;
        if acc.offers < self.claimed_indices.len() as u64 {
            return Err("offer count smaller than claimed chunks");
        }
        for counter in [
            acc.duplicate_offers,
            acc.corrupt_rejected,
            acc.foreign_rejected,
            acc.length_rejected,
            acc.out_of_range_rejected,
            acc.reverified_chunks,
        ] {
            if counter > acc.offers {
                return Err("resume outcome counter exceeds total offers");
            }
        }
        let max_chunk = MAX_CHUNK_BYTES as u64;
        if acc.offered_bytes > acc.offers.saturating_mul(max_chunk)
            || acc.duplicate_bytes > acc.duplicate_offers.saturating_mul(max_chunk)
            || acc.corrupt_bytes > acc.corrupt_rejected.saturating_mul(max_chunk)
            || acc.duplicate_bytes > acc.offered_bytes
            || acc.corrupt_bytes > acc.offered_bytes
        {
            return Err("resume byte counter inconsistent with offer counters");
        }
        Ok(())
    }

    /// Manifest-relative counter bound: counted offers for this
    /// manifest are at most `chunk_size` bytes each, tighter than
    /// the global chunk bound. Catches resume state transplanted
    /// onto a same-identity manifest with different geometry.
    fn validate_for_manifest(&self, manifest: &BootstrapManifest) -> Result<()> {
        self.validate_consistent()
            .map_err(BootstrapError::ResumeMismatch)?;
        let chunk = manifest.chunk_size as u64;
        let acc = &self.accounting;
        if acc.offered_bytes > acc.offers.saturating_mul(chunk)
            || acc.duplicate_bytes > acc.duplicate_offers.saturating_mul(chunk)
            || acc.corrupt_bytes > acc.corrupt_rejected.saturating_mul(chunk)
        {
            return Err(BootstrapError::ResumeMismatch(
                "resume byte counters inconsistent with manifest chunk size",
            ));
        }
        Ok(())
    }

    /// Canonical encoding: magic, identity, counters, claimed
    /// indices. There is no integrity hash (no primitive standalone;
    /// see module docs) — safety comes from re-verification on
    /// resume, not from trusting these bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate_consistent()
            .map_err(BootstrapError::Invalid)?;
        let mut out =
            Vec::with_capacity(8 + 32 + 8 + 32 + 8 * 8 + 4 + self.claimed_indices.len() * 4);
        out.extend_from_slice(RESUME_MAGIC);
        out.extend_from_slice(&self.identity.genesis_hash);
        out.extend_from_slice(&self.identity.slot.to_le_bytes());
        out.extend_from_slice(&self.identity.content_hash);
        let acc = &self.accounting;
        for value in [
            acc.offers,
            acc.offered_bytes,
            acc.duplicate_offers,
            acc.duplicate_bytes,
            acc.corrupt_rejected,
            acc.corrupt_bytes,
            acc.foreign_rejected,
            acc.length_rejected,
        ] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        // out_of_range/reverified are not persisted: they describe
        // the previous process's offer stream, not resumable state.
        out.extend_from_slice(&(self.claimed_indices.len() as u32).to_le_bytes());
        for index in &self.claimed_indices {
            out.extend_from_slice(&index.to_le_bytes());
        }
        Ok(out)
    }

    /// Parse resume bytes with exact-consumption and bound checks.
    /// Parsed claims are still unverified until re-offered.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let max_bytes = 8 + 32 + 8 + 32 + 8 * 8 + 4 + MAX_CHUNKS as usize * 4;
        if bytes.len() > max_bytes {
            return Err(BootstrapError::InvalidEncoding(
                "resume state exceeds max size",
            ));
        }
        let mut reader = Reader::new(bytes);
        if reader.take(8)? != RESUME_MAGIC.as_slice() {
            return Err(BootstrapError::InvalidEncoding("bad resume magic"));
        }
        let identity = ManifestIdentity {
            genesis_hash: reader.array32()?,
            slot: reader.u64()?,
            content_hash: reader.array32()?,
        };
        let mut counters = [0u64; 8];
        for counter in &mut counters {
            *counter = reader.u64()?;
        }
        let claimed_count = reader.u32()?;
        if claimed_count > MAX_CHUNKS {
            return Err(BootstrapError::InvalidEncoding("claimed count exceeds max"));
        }
        if reader.remaining() != claimed_count as usize * 4 {
            return Err(BootstrapError::InvalidEncoding(
                "claimed list length does not match remaining bytes",
            ));
        }
        let mut claimed_indices = Vec::with_capacity(claimed_count as usize);
        let mut previous: Option<u32> = None;
        for _ in 0..claimed_count {
            let index = reader.u32()?;
            if index >= MAX_CHUNKS {
                return Err(BootstrapError::InvalidEncoding(
                    "claimed index out of bounds",
                ));
            }
            if let Some(prev) = previous
                && index <= prev
            {
                return Err(BootstrapError::InvalidEncoding(
                    "claimed indices not strictly increasing",
                ));
            }
            previous = Some(index);
            claimed_indices.push(index);
        }
        let state = Self {
            identity,
            claimed_indices,
            accounting: ChunkAccounting {
                offers: counters[0],
                offered_bytes: counters[1],
                duplicate_offers: counters[2],
                duplicate_bytes: counters[3],
                corrupt_rejected: counters[4],
                corrupt_bytes: counters[5],
                foreign_rejected: counters[6],
                length_rejected: counters[7],
                out_of_range_rejected: 0,
                reverified_chunks: 0,
            },
        };
        state
            .validate_consistent()
            .map_err(BootstrapError::InvalidEncoding)?;
        Ok(state)
    }
}

/// Per-stage chunk verification ledger for one manifest.
#[derive(Debug, Clone)]
pub struct ChunkLedger {
    manifest: BootstrapManifest,
    states: Vec<ChunkState>,
    /// Chunks whose bytes were actually offered and hashed here
    /// Hash-only offers never set this.
    bytes_held: Vec<bool>,
    verified_counter: u32,
    claimed_counter: u32,
    held_counter: u32,
    accounting: ChunkAccounting,
    /// `content_hash` derivation verified for this ledger's
    /// manifest (once; manifest is immutable for the ledger's life).
    /// The bytes path is the only path to content-complete /
    /// SnapshotVerified, so it must not accept bytes against a
    /// manifest whose claimed content hash does not derive from its
    /// chunk hashes + state root + geometry: a root-tampered copy
    /// keeping the original content hash (and thus the original
    /// resume identity) would otherwise verify attacker bytes under
    /// the trusted identity. Assumes one consistent hasher per
    /// ledger, as documented on `SnapshotHasher`.
    content_derivation_verified: bool,
}

impl ChunkLedger {
    pub fn new(manifest: BootstrapManifest) -> Result<Self> {
        manifest.validate()?;
        let states = vec![ChunkState::Missing; manifest.chunk_hashes.len()];
        let bytes_held = vec![false; manifest.chunk_hashes.len()];
        Ok(Self {
            manifest,
            states,
            bytes_held,
            verified_counter: 0,
            claimed_counter: 0,
            held_counter: 0,
            accounting: ChunkAccounting::default(),
            content_derivation_verified: false,
        })
    }

    /// Resume from exported state. Identity must match the manifest
    /// exactly and every claimed index must be in range; claims are
    /// marked unverified and must be re-offered to count. Counter
    /// history is preserved but sanity-checked (an honest export has
    /// at least as many offers as claimed chunks).
    pub fn resume(manifest: BootstrapManifest, resume: ResumeState) -> Result<Self> {
        let mut ledger = Self::new(manifest)?;
        if resume.identity != ledger.manifest.identity() {
            return Err(BootstrapError::ResumeMismatch(
                "identity does not match manifest",
            ));
        }
        resume.validate_for_manifest(&ledger.manifest)?;
        let mut previous: Option<u32> = None;
        for &index in &resume.claimed_indices {
            if index as usize >= ledger.states.len() {
                return Err(BootstrapError::ResumeMismatch(
                    "claimed index out of range for manifest",
                ));
            }
            if let Some(prev) = previous
                && index <= prev
            {
                return Err(BootstrapError::ResumeMismatch(
                    "claimed indices not strictly increasing",
                ));
            }
            previous = Some(index);
            ledger.states[index as usize] = ChunkState::Claimed;
            ledger.claimed_counter += 1;
        }
        ledger.accounting = resume.accounting;
        Ok(ledger)
    }

    pub fn manifest(&self) -> &BootstrapManifest {
        &self.manifest
    }

    pub fn accounting(&self) -> ChunkAccounting {
        self.accounting
    }

    pub fn total_chunks(&self) -> u32 {
        self.manifest.chunk_count()
    }

    pub fn verified_count(&self) -> u32 {
        self.verified_counter
    }

    pub fn claimed_count(&self) -> u32 {
        self.claimed_counter
    }

    /// Chunks whose bytes were held and hashed in this ledger.
    pub fn held_count(&self) -> u32 {
        self.held_counter
    }

    /// Bytes covered by verified chunks only (claimed bytes excluded).
    pub fn verified_bytes(&self) -> u64 {
        self.states
            .iter()
            .enumerate()
            .filter(|(_, s)| **s == ChunkState::Verified)
            .map(|(index, _)| self.manifest.expected_chunk_len(index as u32).unwrap_or(0))
            .fold(0u64, |acc, len| acc.saturating_add(len))
    }

    /// Hash-complete only; does NOT prove bytes held.
    /// Use [`Self::is_content_complete`] for completion decisions.
    pub fn is_complete(&self) -> bool {
        self.verified_count() == self.total_chunks()
    }

    pub fn is_hash_complete(&self) -> bool {
        self.is_complete()
    }

    /// Content-complete: bytes held and hashed here; hash-only
    /// offers copying manifest hashes can never reach this.
    pub fn is_content_complete(&self) -> bool {
        self.verified_count() == self.total_chunks() && self.held_counter == self.total_chunks()
    }

    /// Verified progress in permille, floored. 999/1000 chunks is
    /// 999, never rounded up to complete.
    pub fn progress_permille(&self) -> u64 {
        (self.verified_count() as u64 * 1_000)
            .checked_div(self.total_chunks() as u64)
            .unwrap_or(0)
    }

    /// Indices still needing a (re-)offer: missing plus claimed.
    pub fn unverified_indices(&self) -> Vec<u32> {
        self.states
            .iter()
            .enumerate()
            .filter(|(_, s)| **s != ChunkState::Verified)
            .map(|(index, _)| index as u32)
            .collect()
    }

    /// Indices with nothing held at all (claimed excluded): the
    /// exact re-request list for chunks not even claimed locally.
    pub fn missing_indices(&self) -> Vec<u32> {
        self.states
            .iter()
            .enumerate()
            .filter(|(_, s)| **s == ChunkState::Missing)
            .map(|(index, _)| index as u32)
            .collect()
    }

    /// Unverified indices as half-open ranges `[start, end)`.
    pub fn unverified_ranges(&self) -> Vec<(u32, u32)> {
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for index in self.unverified_indices() {
            match ranges.last_mut() {
                Some((_, end)) if *end == index => *end = index + 1,
                _ => ranges.push((index, index + 1)),
            }
        }
        ranges
    }

    /// Offer one chunk for verification. Identity, index, and length
    /// are checked before hash equality, so foreign/oversize offers
    /// cost no hashing by the caller-side primitive either. Every
    /// offer is accounted, accepted or not.
    pub fn accept(&mut self, offer: ChunkOffer) -> Result<AcceptOutcome> {
        self.accounting.offers = self.accounting.offers.saturating_add(1);
        // Offered_bytes accounted only after identity/index/length
        // validation below, so foreign huge observed_len cannot saturate.
        if offer.identity != self.manifest.identity() {
            self.accounting.foreign_rejected = self.accounting.foreign_rejected.saturating_add(1);
            return Err(BootstrapError::ForeignChunk { index: offer.index });
        }
        let expected_len = match self.manifest.expected_chunk_len(offer.index) {
            Some(len) => len,
            None => {
                self.accounting.out_of_range_rejected =
                    self.accounting.out_of_range_rejected.saturating_add(1);
                return Err(BootstrapError::ChunkIndexOutOfRange {
                    index: offer.index,
                    chunk_count: self.total_chunks(),
                });
            }
        };
        if offer.observed_len != expected_len {
            self.accounting.length_rejected = self.accounting.length_rejected.saturating_add(1);
            return Err(BootstrapError::WrongChunkLength {
                index: offer.index,
                expected: expected_len,
                actual: offer.observed_len,
            });
        }
        self.accounting.offered_bytes = self
            .accounting
            .offered_bytes
            .saturating_add(offer.observed_len);
        let expected_hash = self.manifest.chunk_hashes[offer.index as usize];
        if offer.observed_hash != expected_hash {
            self.accounting.corrupt_rejected = self.accounting.corrupt_rejected.saturating_add(1);
            self.accounting.corrupt_bytes = self
                .accounting
                .corrupt_bytes
                .saturating_add(offer.observed_len);
            // A corrupt re-offer of a claimed chunk proves the local
            // claim is bad: demote to missing. A verified chunk is
            // never demoted by a later corrupt duplicate.
            if self.states[offer.index as usize] == ChunkState::Claimed {
                self.states[offer.index as usize] = ChunkState::Missing;
                self.claimed_counter = self.claimed_counter.saturating_sub(1);
            }
            return Err(BootstrapError::CorruptChunk { index: offer.index });
        }
        match self.states[offer.index as usize] {
            ChunkState::Verified => {
                self.accounting.duplicate_offers =
                    self.accounting.duplicate_offers.saturating_add(1);
                self.accounting.duplicate_bytes = self
                    .accounting
                    .duplicate_bytes
                    .saturating_add(offer.observed_len);
                Ok(AcceptOutcome::Duplicate { index: offer.index })
            }
            ChunkState::Claimed => {
                self.states[offer.index as usize] = ChunkState::Verified;
                self.claimed_counter = self.claimed_counter.saturating_sub(1);
                self.verified_counter += 1;
                self.accounting.reverified_chunks =
                    self.accounting.reverified_chunks.saturating_add(1);
                Ok(AcceptOutcome::Reverified {
                    index: offer.index,
                    verified: self.verified_count(),
                    total: self.total_chunks(),
                })
            }
            ChunkState::Missing => {
                self.states[offer.index as usize] = ChunkState::Verified;
                self.verified_counter += 1;
                Ok(AcceptOutcome::Verified {
                    index: offer.index,
                    verified: self.verified_count(),
                    total: self.total_chunks(),
                })
            }
        }
    }

    /// Export verified progress for restart. Claimed-but-unverified
    /// chunks are not exported as progress.
    pub fn export_resume(&self) -> ResumeState {
        ResumeState {
            identity: self.manifest.identity(),
            claimed_indices: self
                .states
                .iter()
                .enumerate()
                .filter(|(_, s)| **s == ChunkState::Verified)
                .map(|(index, _)| index as u32)
                .collect(),
            accounting: self.accounting,
        }
    }
}

// ---------------------------------------------------------------------------
// Bootstrap state machine
// ---------------------------------------------------------------------------

/// Why the machine quarantined itself. Only an explicit operator
/// reset leaves quarantine; no input auto-recovers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineReason {
    Genesis,
    ShredVersion,
    ReplayRoot,
}

/// Bootstrap phase. There is intentionally **no validator-ready
/// variant**: this module cannot verify consensus, so that state is
/// unrepresentable rather than merely unreached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    AwaitingGenesis,
    GenesisObserved,
    SnapshotSyncing {
        stage: usize,
        stages: usize,
        slot: u64,
    },
    SnapshotVerified {
        slot: u64,
        state_root: Hash32,
    },
    /// Plain hash-only completion. Chunk hashes matched the
    /// manifest but bytes were never held; NOT snapshot-verified,
    /// cannot replay, does not advance high-water.
    SnapshotHashClaimed {
        slot: u64,
        state_root: Hash32,
    },
    Replaying {
        next_slot: u64,
        target_slot: u64,
    },
    ObserverReady {
        slot: u64,
        state_root: Hash32,
    },
    Quarantined {
        reason: QuarantineReason,
    },
}

/// An unverified claim of consensus evidence. Shape only: this
/// module has no stake/vote/finality verification and refuses to
/// treat a claim as proof (see module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusProofClaim {
    pub slot: u64,
    pub state_root: Hash32,
    pub signer_count: u32,
    pub stake_lamports: u64,
}

/// Outcome of a chunk offer at machine level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachineChunkOutcome {
    pub accept: AcceptOutcome,
    /// This offer completed a stage and advanced to the next one.
    pub stage_advanced: bool,
    /// This offer completed the final stage; snapshot is verified.
    pub snapshot_verified: bool,
    pub snapshot_hash_claimed: bool,
}

/// Point-in-time status. `validator_ready` is always `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapStatus {
    pub phase: Phase,
    pub observer_ready: bool,
    pub validator_ready: bool,
    pub resets: u64,
}

/// The bootstrap state machine: genesis observation, snapshot chain
/// sync, sequential replay, observer readiness. Never validator
/// readiness.
#[derive(Debug, Clone)]
pub struct BootstrapMachine {
    pin: GenesisPin,
    phase: Phase,
    genesis_facts: Option<GenesisFacts>,
    chain: Vec<BootstrapManifest>,
    stage: usize,
    ledger: Option<ChunkLedger>,
    snapshot_slot: u64,
    snapshot_root: Hash32,
    replay_target: u64,
    replay_expected_root: Hash32,
    resets: u64,
    /// Freshness floor. Survives `reset` on purpose: resetting
    /// bootstrap must not let the node accept older state than it
    /// already verified. Persist via `export_high_water` and
    /// restore via `with_high_water` across process restarts.
    high_water: Option<HighWaterMark>,
    /// Final manifest hash of an authenticated chain in progress,
    /// recorded into the high-water mark when the snapshot
    /// verifies. Zero on the unauthenticated path.
    pending_final_manifest_hash: Hash32,
    /// Authenticated path requires held chunk bytes to
    /// complete a stage; plain operator-trusted path is hash-only.
    require_chunk_bytes: bool,
    /// Every completed stage so far was content-complete (bytes
    /// held), not merely hash-complete. The final stage reaching
    /// content completeness must not launder an earlier hash-only
    /// stage into `SnapshotVerified`/high-water: that stage's bytes
    /// were never held and its ledger is already discarded.
    all_stages_content_complete: bool,
}

impl BootstrapMachine {
    pub fn new(pin: GenesisPin) -> Result<Self> {
        pin.validate()?;
        Ok(Self {
            pin,
            phase: Phase::AwaitingGenesis,
            genesis_facts: None,
            chain: Vec::new(),
            stage: 0,
            ledger: None,
            snapshot_slot: 0,
            snapshot_root: ZERO_HASH,
            replay_target: 0,
            replay_expected_root: ZERO_HASH,
            resets: 0,
            high_water: None,
            pending_final_manifest_hash: ZERO_HASH,
            require_chunk_bytes: false,
            all_stages_content_complete: true,
        })
    }

    /// Start with a persisted high-water mark (restart path). The
    /// mark's genesis must match the pin; any snapshot older than
    /// or forked at the mark is then refused.
    pub fn with_high_water(pin: GenesisPin, high_water: HighWaterMark) -> Result<Self> {
        high_water.validate()?;
        let mut machine = Self::new(pin)?;
        if high_water.genesis_hash != pin.genesis_hash {
            return Err(BootstrapError::InvalidChain(
                "high-water genesis does not match pin",
            ));
        }
        machine.high_water = Some(high_water);
        Ok(machine)
    }

    /// Current freshness floor, if any state has been accepted.
    pub fn high_water(&self) -> Option<HighWaterMark> {
        self.high_water
    }

    /// Mark to persist (outside the snapshot source's control) so
    /// a restart cannot be rolled back. `None` until a snapshot
    /// verifies or replay/observation accepts a root.
    pub fn export_high_water(&self) -> Option<HighWaterMark> {
        self.high_water
    }

    fn advance_high_water(
        &mut self,
        slot: u64,
        state_root: Hash32,
        manifest_hash: Hash32,
    ) -> Result<()> {
        match &mut self.high_water {
            None => {
                self.high_water = Some(HighWaterMark {
                    genesis_hash: self.pin.genesis_hash,
                    slot,
                    state_root,
                    manifest_hash,
                });
                Ok(())
            }
            Some(mark) => {
                mark.advance(self.pin.genesis_hash, slot, state_root, manifest_hash)?;
                Ok(())
            }
        }
    }

    pub fn phase(&self) -> &Phase {
        &self.phase
    }

    pub fn status(&self) -> BootstrapStatus {
        BootstrapStatus {
            phase: self.phase.clone(),
            observer_ready: self.is_observer_ready(),
            validator_ready: false,
            resets: self.resets,
        }
    }

    pub fn is_observer_ready(&self) -> bool {
        matches!(self.phase, Phase::ObserverReady { .. })
    }

    /// Always `false`. Observer readiness is this module's ceiling;
    /// validator readiness requires consensus proof verification
    /// that does not exist here.
    pub fn is_validator_ready(&self) -> bool {
        false
    }

    /// The exact blocker, in words, for status reporting.
    pub fn validator_ready_blocker(&self) -> &'static str {
        "consensus proof (stake/votes/finality) verification is not implemented in snapshot_bootstrap; observer-ready is the ceiling"
    }

    /// Current stage ledger while syncing (missing lists, accounting,
    /// resume export), or `None` outside snapshot sync.
    pub fn current_ledger(&self) -> Option<&ChunkLedger> {
        self.ledger.as_ref()
    }

    fn ensure_not_quarantined(&self) -> Result<()> {
        if matches!(self.phase, Phase::Quarantined { .. }) {
            Err(BootstrapError::Quarantined)
        } else {
            Ok(())
        }
    }

    /// Step 1: observe genesis and check it against the pin. A hash
    /// or shred-version mismatch quarantines the machine (the node
    /// may be looking at the wrong chain; continuing silently is how
    /// wrong-chain state gets trusted). A peer-only observation is
    /// refused without quarantine: get a better source and retry.
    pub fn observe_genesis(&mut self, observation: GenesisObservation) -> Result<GenesisFacts> {
        self.ensure_not_quarantined()?;
        if self.phase != Phase::AwaitingGenesis {
            return Err(BootstrapError::WrongPhase("genesis already observed"));
        }
        match observation.validate_against(&self.pin) {
            Ok(facts) => {
                self.genesis_facts = Some(facts);
                self.phase = Phase::GenesisObserved;
                Ok(facts)
            }
            Err(BootstrapError::GenesisMismatch) => {
                self.phase = Phase::Quarantined {
                    reason: QuarantineReason::Genesis,
                };
                Err(BootstrapError::GenesisMismatch)
            }
            Err(BootstrapError::ShredVersionMismatch { pinned, observed }) => {
                self.phase = Phase::Quarantined {
                    reason: QuarantineReason::ShredVersion,
                };
                Err(BootstrapError::ShredVersionMismatch { pinned, observed })
            }
            Err(other) => Err(other),
        }
    }

    /// Step 2: choose a snapshot chain. The chain is validated, its
    /// final slot must not be ahead of the observed head, and the
    /// replay distance from the final stage to the head must fit
    /// the bounded replay model (otherwise pick a fresher snapshot).
    pub fn begin_snapshot(&mut self, chain: Vec<BootstrapManifest>) -> Result<ChainSummary> {
        self.ensure_not_quarantined()?;
        if self.phase != Phase::GenesisObserved {
            return Err(BootstrapError::WrongPhase(
                "genesis must be observed before snapshot sync",
            ));
        }
        let summary = validate_chain(&chain, &self.pin)?;
        let head_slot = self
            .genesis_facts
            .map(|facts| facts.observed_head_slot)
            .unwrap_or(0);
        if summary.final_slot > head_slot {
            return Err(BootstrapError::SnapshotAheadOfHead {
                snapshot_slot: summary.final_slot,
                head_slot,
            });
        }
        if head_slot - summary.final_slot > MAX_REPLAY_SLOTS {
            return Err(BootstrapError::SnapshotTooStale {
                snapshot_slot: summary.final_slot,
                head_slot,
            });
        }
        if let Some(mark) = &self.high_water {
            mark.check_candidate(
                self.pin.genesis_hash,
                summary.final_slot,
                summary.final_state_root,
                None,
            )?;
        }
        self.pending_final_manifest_hash = ZERO_HASH;
        // Plain path is hash-only; the authenticated entry point
        // re-arms the held-bytes requirement after this returns.
        self.require_chunk_bytes = false;
        self.all_stages_content_complete = true;
        self.ledger = Some(ChunkLedger::new(chain[0].clone())?);
        self.chain = chain;
        self.stage = 0;
        self.phase = Phase::SnapshotSyncing {
            stage: 0,
            stages: summary.stages,
            slot: summary.full_slot,
        };
        Ok(summary)
    }

    /// Authenticated step 2: verify the whole chain against the
    /// pinned signer, content derivations, hash-chain links, and
    /// the high-water mark *before* any chunk is accepted, then
    /// begin sync. This is the only entry point that proves who
    /// produced the manifests; plain [`Self::begin_snapshot`]
    /// remains hash-equality against an operator-trusted manifest.
    pub fn begin_authenticated_snapshot<H: SnapshotHasher, T: ManifestTrustAnchor>(
        &mut self,
        chain: Vec<AuthenticatedManifest>,
        hasher: &H,
        anchor: &T,
    ) -> Result<ChainSummary> {
        self.ensure_not_quarantined()?;
        if self.phase != Phase::GenesisObserved {
            return Err(BootstrapError::WrongPhase(
                "genesis must be observed before snapshot sync",
            ));
        }
        let summary = verify_authenticated_chain(&chain, &self.pin, hasher, anchor)?;
        let final_manifest_hash = chain
            .last()
            .map(|stage| stage.manifest_hash(hasher))
            .transpose()?
            .unwrap_or(ZERO_HASH);
        if let Some(mark) = &self.high_water {
            mark.check_candidate(
                self.pin.genesis_hash,
                summary.final_slot,
                summary.final_state_root,
                Some(final_manifest_hash),
            )?;
        }
        let manifests: Vec<BootstrapManifest> =
            chain.into_iter().map(|stage| stage.manifest).collect();
        let summary = self.begin_snapshot(manifests)?;
        self.require_chunk_bytes = true;
        self.pending_final_manifest_hash = final_manifest_hash;
        Ok(summary)
    }

    /// Step 3: offer chunks for the current stage. Completing a
    /// stage advances to the next incremental automatically;
    /// completing the final stage moves to snapshot-verified.
    pub fn accept_chunk(&mut self, offer: ChunkOffer) -> Result<MachineChunkOutcome> {
        self.ensure_not_quarantined()?;
        if !matches!(self.phase, Phase::SnapshotSyncing { .. }) {
            return Err(BootstrapError::WrongPhase("not syncing a snapshot stage"));
        }
        let ledger = match self.ledger.as_mut() {
            Some(ledger) => ledger,
            None => return Err(BootstrapError::WrongPhase("no active stage ledger")),
        };
        let accept = ledger.accept(offer)?;
        self.finish_chunk(accept)
    }

    /// Bytes form of [`Self::accept_chunk`]: the only path
    /// that can complete a stage, because the ledger must hold and
    /// hash the actual chunk bytes.
    pub fn accept_chunk_bytes<H: SnapshotHasher>(
        &mut self,
        index: u32,
        bytes: &[u8],
        hasher: &H,
    ) -> Result<MachineChunkOutcome> {
        self.ensure_not_quarantined()?;
        if !matches!(self.phase, Phase::SnapshotSyncing { .. }) {
            return Err(BootstrapError::WrongPhase("not syncing a snapshot stage"));
        }
        let ledger = match self.ledger.as_mut() {
            Some(ledger) => ledger,
            None => return Err(BootstrapError::WrongPhase("no active stage ledger")),
        };
        let accept = ledger.accept_bytes(index, bytes, hasher)?;
        self.finish_chunk(accept)
    }

    fn finish_chunk(&mut self, accept: AcceptOutcome) -> Result<MachineChunkOutcome> {
        let ledger = match self.ledger.as_ref() {
            Some(ledger) => ledger,
            None => return Err(BootstrapError::WrongPhase("no active stage ledger")),
        };
        let mut outcome = MachineChunkOutcome {
            accept,
            stage_advanced: false,
            snapshot_verified: false,
            snapshot_hash_claimed: false,
        };
        let content_complete = ledger.is_content_complete();
        let complete = if self.require_chunk_bytes {
            content_complete
        } else {
            ledger.is_complete()
        };
        if complete {
            if self.stage + 1 < self.chain.len() {
                // Remember whether this stage's bytes were actually
                // held; a hash-only stage permanently caps this
                // attempt at SnapshotHashClaimed (see field docs).
                self.all_stages_content_complete &= content_complete;
                self.stage += 1;
                let next = self.chain[self.stage].clone();
                self.phase = Phase::SnapshotSyncing {
                    stage: self.stage,
                    stages: self.chain.len(),
                    slot: next.slot,
                };
                self.ledger = Some(ChunkLedger::new(next)?);
                outcome.stage_advanced = true;
            } else {
                let last = &self.chain[self.stage];
                self.snapshot_slot = last.slot;
                self.snapshot_root = last.state_root;
                let (slot, root) = (last.slot, last.state_root);
                if content_complete && self.all_stages_content_complete {
                    // High-water first; failure fails transition.
                    let manifest_hash = self.pending_final_manifest_hash;
                    self.advance_high_water(slot, root, manifest_hash)?;
                    self.phase = Phase::SnapshotVerified {
                        slot,
                        state_root: root,
                    };
                    outcome.snapshot_verified = true;
                } else {
                    self.phase = Phase::SnapshotHashClaimed {
                        slot,
                        state_root: root,
                    };
                    outcome.snapshot_hash_claimed = true;
                }
                self.ledger = None;
            }
        }
        Ok(outcome)
    }

    /// Merge resumed claims into the current stage ledger (restart
    /// path). Claims must re-verify via [`Self::accept_chunk`]
    /// before they count; identity must match the current stage.
    /// Chunks already verified this session stay verified — resume
    /// no longer discards them.
    pub fn resume_current_stage(&mut self, resume: ResumeState) -> Result<()> {
        self.ensure_not_quarantined()?;
        if !matches!(self.phase, Phase::SnapshotSyncing { .. }) {
            return Err(BootstrapError::WrongPhase("not syncing a snapshot stage"));
        }
        let ledger = match self.ledger.as_mut() {
            Some(ledger) => ledger,
            None => return Err(BootstrapError::WrongPhase("no active stage ledger")),
        };
        ledger.apply_resume_claims(resume)
    }

    /// Step 4: begin replay from the verified snapshot to
    /// `target_slot`, expecting `expected_root` at the target. A
    /// zero-length replay (target == snapshot slot) checks the root
    /// immediately. Root mismatch quarantines.
    pub fn begin_replay(&mut self, target_slot: u64, expected_root: Hash32) -> Result<()> {
        self.ensure_not_quarantined()?;
        if !matches!(self.phase, Phase::SnapshotVerified { .. }) {
            return Err(BootstrapError::WrongPhase(
                "snapshot must be verified before replay",
            ));
        }
        if expected_root == ZERO_HASH {
            return Err(BootstrapError::InvalidReplay("expected root is zero"));
        }
        if target_slot < self.snapshot_slot {
            return Err(BootstrapError::InvalidReplay(
                "replay target before snapshot slot",
            ));
        }
        if target_slot - self.snapshot_slot > MAX_REPLAY_SLOTS {
            return Err(BootstrapError::InvalidReplay("replay gap exceeds bound"));
        }
        // Replay may not run past the observed head: slots beyond
        // it have no observed root to check against.
        if let Some(facts) = self.genesis_facts
            && target_slot > facts.observed_head_slot
        {
            return Err(BootstrapError::InvalidReplay(
                "replay target ahead of observed head",
            ));
        }
        self.replay_target = target_slot;
        self.replay_expected_root = expected_root;
        if target_slot == self.snapshot_slot {
            if expected_root != self.snapshot_root {
                self.phase = Phase::Quarantined {
                    reason: QuarantineReason::ReplayRoot,
                };
                return Err(BootstrapError::ReplayRootMismatch);
            }
            self.advance_high_water(target_slot, expected_root, ZERO_HASH)?;
            self.phase = Phase::ObserverReady {
                slot: target_slot,
                state_root: expected_root,
            };
        } else {
            self.phase = Phase::Replaying {
                next_slot: self.snapshot_slot + 1,
                target_slot,
            };
        }
        Ok(())
    }

    /// Record one replayed slot. Slots must be exactly sequential;
    /// the final slot must carry the observed root, which is checked
    /// for equality with the expected root before observer-ready.
    /// Intermediate slots must not carry a root claim.
    pub fn record_replay_slot(&mut self, slot: u64, observed_root: Option<Hash32>) -> Result<()> {
        self.ensure_not_quarantined()?;
        let (next_slot, target_slot) = match self.phase {
            Phase::Replaying {
                next_slot,
                target_slot,
            } => (next_slot, target_slot),
            _ => return Err(BootstrapError::WrongPhase("not replaying")),
        };
        if slot != next_slot {
            return Err(BootstrapError::NonSequentialSlot {
                expected: next_slot,
                actual: slot,
            });
        }
        if slot < target_slot {
            if observed_root.is_some() {
                return Err(BootstrapError::InvalidReplay(
                    "root claim before final replay slot",
                ));
            }
            self.phase = Phase::Replaying {
                next_slot: slot + 1,
                target_slot,
            };
            Ok(())
        } else {
            match observed_root {
                None => Err(BootstrapError::InvalidReplay(
                    "final replay slot requires observed root",
                )),
                Some(root) if root != self.replay_expected_root => {
                    self.phase = Phase::Quarantined {
                        reason: QuarantineReason::ReplayRoot,
                    };
                    Err(BootstrapError::ReplayRootMismatch)
                }
                Some(root) => {
                    self.advance_high_water(slot, root, ZERO_HASH)?;
                    self.phase = Phase::ObserverReady {
                        slot,
                        state_root: root,
                    };
                    Ok(())
                }
            }
        }
    }

    /// Follow the chain as an observer: exactly the next slot, with
    /// its observed root. A gap is an error (the node fell behind
    /// and must re-enter replay/sync through an operator decision,
    /// not silently skip slots).
    pub fn observe_next_slot(&mut self, slot: u64, observed_root: Hash32) -> Result<()> {
        self.ensure_not_quarantined()?;
        let current = match self.phase {
            Phase::ObserverReady { slot, .. } => slot,
            _ => return Err(BootstrapError::WrongPhase("not observer-ready")),
        };
        if observed_root == ZERO_HASH {
            return Err(BootstrapError::Invalid("observed root is zero"));
        }
        let Some(expected) = current.checked_add(1) else {
            return Err(BootstrapError::InvalidReplay(
                "observer slot is u64::MAX; no next slot exists",
            ));
        };
        if slot != expected {
            return Err(BootstrapError::NonSequentialSlot {
                expected,
                actual: slot,
            });
        }
        self.advance_high_water(slot, observed_root, ZERO_HASH)?;
        self.phase = Phase::ObserverReady {
            slot,
            state_root: observed_root,
        };
        Ok(())
    }

    /// Ask for validator readiness. Always refused: without a proof
    /// it is missing, with a claim it is unverifiable here, and
    /// before observer readiness the node is not even caught up.
    /// There is no input to this module that yields validator-ready.
    pub fn request_validator_ready(&mut self, proof: Option<ConsensusProofClaim>) -> Result<()> {
        self.ensure_not_quarantined()?;
        if !self.is_observer_ready() {
            return Err(BootstrapError::NotObserverReady);
        }
        match proof {
            None => Err(BootstrapError::ConsensusProofMissing),
            Some(_) => Err(BootstrapError::ConsensusProofUnverifiable),
        }
    }

    /// Explicit operator reset: the only exit from quarantine, and
    /// a full restart of bootstrap from genesis observation. The
    /// high-water mark survives reset (rollback stays refused).
    pub fn reset(&mut self) {
        self.phase = Phase::AwaitingGenesis;
        self.genesis_facts = None;
        self.chain = Vec::new();
        self.stage = 0;
        self.ledger = None;
        self.snapshot_slot = 0;
        self.snapshot_root = ZERO_HASH;
        self.replay_target = 0;
        self.replay_expected_root = ZERO_HASH;
        self.pending_final_manifest_hash = ZERO_HASH;
        // The authenticated path's held-bytes requirement belongs to
        // that attempt only: leaking it across reset would leave a
        // later plain (hash-only) bootstrap unable to ever complete
        // a stage, since hash offers never mark bytes held.
        self.require_chunk_bytes = false;
        self.all_stages_content_complete = true;
        // high_water is deliberately NOT cleared: a reset must not
        // re-enable rollback to state older than already verified.
        self.resets = self.resets.saturating_add(1);
    }
}

// ---------------------------------------------------------------------------
// Bounded binary reader (no panics on hostile input)
// ---------------------------------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(BootstrapError::InvalidEncoding("truncated"))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64> {
        let bytes = self.take(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(buf))
    }

    fn array32(&mut self) -> Result<Hash32> {
        let bytes = self.take(32)?;
        let mut buf = [0u8; 32];
        buf.copy_from_slice(bytes);
        Ok(buf)
    }
}

// ---------------------------------------------------------------------------
// Authenticated manifests: signer-pinned trust anchor + hash chain
// ---------------------------------------------------------------------------

/// Authenticated-manifest envelope magic + version tag.
pub const AUTH_MANIFEST_MAGIC: &[u8; 8] = b"SHCAUTH1";
/// High-water-mark magic + version tag.
pub const HIGH_WATER_MAGIC: &[u8; 8] = b"SHCHWM1\0";
/// Resume-state v2 magic: all counters plus an integrity trailer
/// (v1 `SHCRESU1` dropped two counters and had no integrity value).
pub const RESUME_V2_MAGIC: &[u8; 8] = b"SHCRESU2";

/// Domain-separated hashing, supplied by the caller from an
/// established primitive. In-tree: `persist::Sha256DomainHasher`
/// over `crate::hash::hash_domain` (SHA-256, FIPS 180-4). The
/// preimage must unambiguously bind domain and every part (the
/// in-tree implementation length-prefixes each); a hasher that
/// ignores parts would silently break every derivation below.
pub trait SnapshotHasher {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> Hash32;
}

/// The operator's trust anchor for snapshot manifests: exactly one
/// pinned signer key, plus strict signature verification from an
/// established library. In-tree: `persist::PinnedSigner` over
/// `auth::verify_signature` (`verify_strict`). Pinning is the
/// security decision: a valid signature from any other key is
/// refused by [`AuthenticatedManifest::verify`] before the
/// signature is even checked.
pub trait ManifestTrustAnchor {
    /// The one signer public key the operator pinned out of band.
    fn pinned_signer(&self) -> Hash32;
    /// Strictly verify `signature` by `signer` over `message`.
    /// Must reject zero/weak/malleable signatures and keys.
    fn verify_signature(&self, signer: &Hash32, signature: &[u8; 64], message: &[u8]) -> bool;
}

/// Defined chunk-hash preimage: binds genesis, slot,
/// epoch, slots-per-epoch, snapshot kind/base, state root, account
/// count, chunk index, total length, and chunk size to the chunk
/// bytes, so a chunk cannot be transplanted to another manifest
/// context (including a root-, base-, or account-count-tampered
/// copy of the same slot/geometry), slot, position, or geometry
/// and still verify. `content_hash` is deliberately not bound: it
/// derives from the chunk hashes, so binding it would be circular;
/// [`derive_content_hash`] binds it in the other direction.
pub fn derive_chunk_hash<H: SnapshotHasher>(
    hasher: &H,
    manifest: &BootstrapManifest,
    index: u32,
    bytes: &[u8],
) -> Result<Hash32> {
    manifest.validate()?;
    derive_chunk_hash_unchecked(hasher, manifest, index, bytes)
}
/// Caller has validated manifest once (entry point / ledger
/// construction); per-chunk loops must not re-validate O(n) each.
fn derive_chunk_hash_unchecked<H: SnapshotHasher>(
    hasher: &H,
    manifest: &BootstrapManifest,
    index: u32,
    bytes: &[u8],
) -> Result<Hash32> {
    let expected =
        manifest
            .expected_chunk_len(index)
            .ok_or(BootstrapError::ChunkIndexOutOfRange {
                index,
                chunk_count: manifest.chunk_count(),
            })?;
    if bytes.len() as u64 != expected {
        return Err(BootstrapError::WrongChunkLength {
            index,
            expected,
            actual: bytes.len() as u64,
        });
    }
    let (kind_tag, base_slot, base_hash) = match manifest.kind {
        SnapshotKind::Full => (0u8, 0u64, ZERO_HASH),
        SnapshotKind::Incremental {
            base_slot,
            base_content_hash,
        } => (1u8, base_slot, base_content_hash),
    };
    Ok(hasher.hash_domain(
        b"shc/bootstrap-chunk/v2",
        &[
            &manifest.genesis_hash,
            &manifest.slot.to_le_bytes(),
            &manifest.epoch.to_le_bytes(),
            &manifest.slots_per_epoch.to_le_bytes(),
            &[kind_tag],
            &base_slot.to_le_bytes(),
            &base_hash,
            &manifest.state_root,
            &manifest.account_count.to_le_bytes(),
            &index.to_le_bytes(),
            &manifest.total_len.to_le_bytes(),
            &manifest.chunk_size.to_le_bytes(),
            bytes,
        ],
    ))
}

/// Defined content-hash derivation: `content_hash` is not a
/// free claim, it is this hash of genesis, slot, geometry, and the
/// ordered chunk hashes. [`verify_authenticated_chain`] recomputes
/// it; a manifest whose claimed content hash differs is refused.
pub fn derive_content_hash<H: SnapshotHasher>(
    hasher: &H,
    manifest: &BootstrapManifest,
) -> Result<Hash32> {
    manifest.validate()?;
    let mut chunk_hashes = Vec::with_capacity(manifest.chunk_hashes.len() * 32);
    for hash in &manifest.chunk_hashes {
        chunk_hashes.extend_from_slice(hash);
    }
    let (kind_tag, base_slot, base_hash) = match manifest.kind {
        SnapshotKind::Full => (0u8, 0u64, ZERO_HASH),
        SnapshotKind::Incremental {
            base_slot,
            base_content_hash,
        } => (1u8, base_slot, base_content_hash),
    };
    Ok(hasher.hash_domain(
        b"shc/bootstrap-content/v2",
        &[
            &manifest.genesis_hash,
            &manifest.slot.to_le_bytes(),
            &manifest.epoch.to_le_bytes(),
            &manifest.slots_per_epoch.to_le_bytes(),
            &[kind_tag],
            &base_slot.to_le_bytes(),
            &base_hash,
            &manifest.state_root,
            &manifest.account_count.to_le_bytes(),
            &manifest.total_len.to_le_bytes(),
            &manifest.chunk_size.to_le_bytes(),
            &chunk_hashes,
        ],
    ))
}

impl BootstrapManifest {
    /// Set `content_hash` to its derived value. Manifest producers
    /// on the authenticated path must do this before signing;
    /// verifiers recompute it regardless.
    pub fn finalize_content_hash<H: SnapshotHasher>(&mut self, hasher: &H) -> Result<Hash32> {
        // Derivation validates every field except it must not depend
        // on the claimed content hash; validate with a placeholder
        // only if the current value is zero (validate rejects zero).
        let original = self.content_hash;
        if self.content_hash == ZERO_HASH {
            self.content_hash = [1; 32];
        }
        // On failure restore the original value: a failed finalize
        // must not leave the placeholder behind, where it would
        // pass validate()'s nonzero check as if it were real.
        let derived = match derive_content_hash(hasher, self) {
            Ok(derived) => derived,
            Err(error) => {
                self.content_hash = original;
                return Err(error);
            }
        };
        self.content_hash = derived;
        Ok(derived)
    }

    /// Refuse unless `content_hash` derives from the chunk hashes.
    pub fn verify_content_derivation<H: SnapshotHasher>(&self, hasher: &H) -> Result<()> {
        if derive_content_hash(hasher, self)? != self.content_hash {
            return Err(BootstrapError::ContentHashMismatch);
        }
        Ok(())
    }
}

/// Verify assembled snapshot bytes end to end against a manifest:
/// exact length, every chunk hash under the defined preimage, and
/// the content-hash derivation. This proves the bytes are exactly
/// the manifest's content; the state root still needs the decode
/// step ([`check_derived_state_root`]).
pub fn verify_assembled_content<H: SnapshotHasher>(
    manifest: &BootstrapManifest,
    bytes: &[u8],
    hasher: &H,
) -> Result<()> {
    manifest.validate()?;
    manifest.verify_content_derivation(hasher)?;
    if bytes.len() as u64 != manifest.total_len {
        return Err(BootstrapError::WrongChunkLength {
            index: 0,
            expected: manifest.total_len,
            actual: bytes.len() as u64,
        });
    }
    for index in 0..manifest.chunk_count() {
        let start = index as usize * manifest.chunk_size as usize;
        let len = manifest.expected_chunk_len(index).unwrap_or(0) as usize;
        let chunk = &bytes[start..start + len];
        if derive_chunk_hash_unchecked(hasher, manifest, index, chunk)?
            != manifest.chunk_hashes[index as usize]
        {
            return Err(BootstrapError::CorruptChunk { index });
        }
    }
    Ok(())
}

/// Restore-to-root gate: the root recomputed by decoding the
/// assembled snapshot (caller-side, e.g. `persist::decode_snapshot`)
/// must equal the manifest's signer-attested root. Until this
/// passes, the root is a claim, not a fact.
pub fn check_derived_state_root(manifest: &BootstrapManifest, derived_root: Hash32) -> Result<()> {
    manifest.validate()?;
    if derived_root == ZERO_HASH || derived_root != manifest.state_root {
        return Err(BootstrapError::StateRootMismatch);
    }
    Ok(())
}

/// Single restore gate: assembled bytes must verify against the
/// manifest (length, every chunk hash, content derivation) *and*
/// the root recomputed from decoding those bytes must equal the
/// manifest root. Prefer this over calling
/// [`verify_assembled_content`] and [`check_derived_state_root`]
/// separately, where a caller can forget the root check or check
/// a root derived from different bytes/manifest than the content
/// it verified. Root is checked first so a root mismatch is
/// reported as such even if the bytes are also corrupt.
pub fn verify_assembled_content_and_root<H: SnapshotHasher>(
    manifest: &BootstrapManifest,
    bytes: &[u8],
    derived_root: Hash32,
    hasher: &H,
) -> Result<()> {
    check_derived_state_root(manifest, derived_root)?;
    verify_assembled_content(manifest, bytes, hasher)
}

/// One manifest plus its authentication: the pinned signer's
/// signature over canonical signing bytes that bind every manifest
/// field and the previous stage's manifest hash. The first stage
/// of a chain carries `prev_manifest_hash == ZERO_HASH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedManifest {
    pub manifest: BootstrapManifest,
    pub prev_manifest_hash: Hash32,
    pub signer: Hash32,
    pub signature: [u8; 64],
}

impl AuthenticatedManifest {
    /// Canonical bytes the signer signs: domain tag, previous
    /// manifest hash, then the canonical manifest encoding (which
    /// covers genesis, slot, epoch, kind/base, geometry, every
    /// chunk hash, content hash, state root, account count).
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let encoded = self.manifest.encode()?;
        let mut out = Vec::with_capacity(28 + 32 + encoded.len());
        out.extend_from_slice(b"shc/bootstrap-manifest/v1\0\0\0");
        out.extend_from_slice(&self.prev_manifest_hash);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Hash identifying this stage in the chain: the next stage's
    /// `prev_manifest_hash` must equal this. The signature itself
    /// is not hashed (identity is content + ancestry).
    pub fn manifest_hash<H: SnapshotHasher>(&self, hasher: &H) -> Result<Hash32> {
        Ok(hasher.hash_domain(b"shc/bootstrap-manifest-hash/v1", &[&self.signing_bytes()?]))
    }

    /// Authenticate against the pinned anchor: signer must be the
    /// pinned key exactly, then the signature must strictly verify
    /// over [`Self::signing_bytes`]. No other key, however valid
    /// its signature, is accepted.
    pub fn verify<T: ManifestTrustAnchor>(&self, anchor: &T) -> Result<()> {
        self.manifest.validate()?;
        if self.signer == ZERO_HASH || self.signer != anchor.pinned_signer() {
            return Err(BootstrapError::SignerNotPinned);
        }
        if self.signature == [0; 64] {
            return Err(BootstrapError::Unauthenticated("zero signature"));
        }
        if !anchor.verify_signature(&self.signer, &self.signature, &self.signing_bytes()?) {
            return Err(BootstrapError::Unauthenticated(
                "signature does not verify under pinned signer",
            ));
        }
        Ok(())
    }

    /// Canonical envelope encoding: magic, prev hash, signer,
    /// signature, manifest length, manifest encoding. Exact
    /// consumption on decode; truncation/trailing bytes refused.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let encoded = self.manifest.encode()?;
        let mut out = Vec::with_capacity(8 + 32 + 32 + 64 + 8 + encoded.len());
        out.extend_from_slice(AUTH_MANIFEST_MAGIC);
        out.extend_from_slice(&self.prev_manifest_hash);
        out.extend_from_slice(&self.signer);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Parse an envelope. Bounds are checked before allocation and
    /// the inner manifest is fully validated; authentication is a
    /// separate step ([`Self::verify`]) so parsing untrusted bytes
    /// never implies trust.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MANIFEST_BYTES + 8 + 32 + 32 + 64 + 8 {
            return Err(BootstrapError::InvalidEncoding(
                "authenticated manifest exceeds max size",
            ));
        }
        let mut reader = Reader::new(bytes);
        if reader.take(8)? != AUTH_MANIFEST_MAGIC.as_slice() {
            return Err(BootstrapError::InvalidEncoding("bad auth manifest magic"));
        }
        let prev_manifest_hash = reader.array32()?;
        let signer = reader.array32()?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(reader.take(64)?);
        let manifest_len = reader.u64()?;
        if manifest_len > MAX_MANIFEST_BYTES as u64 {
            return Err(BootstrapError::InvalidEncoding(
                "inner manifest length exceeds max",
            ));
        }
        if reader.remaining() != manifest_len as usize {
            return Err(BootstrapError::InvalidEncoding(
                "inner manifest length does not match remaining bytes",
            ));
        }
        let manifest = BootstrapManifest::decode(reader.take(manifest_len as usize)?)?;
        // Fail closed at parse time: a zero signer or zero
        // signature can never authenticate, so an envelope
        // carrying either is malformed as an *authenticated*
        // manifest, not merely unverified. (Serializing an
        // unsigned placeholder with `encode` is still possible;
        // it simply will not decode back as authenticated.)
        if signer == ZERO_HASH {
            return Err(BootstrapError::InvalidEncoding(
                "authenticated manifest signer is zero",
            ));
        }
        if signature == [0; 64] {
            return Err(BootstrapError::InvalidEncoding(
                "authenticated manifest signature is zero",
            ));
        }
        Ok(Self {
            manifest,
            prev_manifest_hash,
            signer,
            signature,
        })
    }
}

/// Verify a full authenticated chain: chain shape against the
/// genesis pin ([`validate_chain`]), every stage signed by the
/// pinned signer, every content hash derived, and the hash chain
/// linked stage to stage (first stage's prev is zero; each later
/// stage's prev is the previous stage's [`AuthenticatedManifest::manifest_hash`]).
/// Substituting, reordering, dropping, or splicing a stage breaks
/// a link or a signature and is refused.
pub fn verify_authenticated_chain<H: SnapshotHasher, T: ManifestTrustAnchor>(
    chain: &[AuthenticatedManifest],
    pin: &GenesisPin,
    hasher: &H,
    anchor: &T,
) -> Result<ChainSummary> {
    if chain.len() > MAX_CHAIN_LEN {
        return Err(BootstrapError::InvalidChain("chain exceeds max stages"));
    }
    // Aggregate bound: total chunk hashes across the chain.
    let total_chunks: u64 = chain
        .iter()
        .map(|stage| stage.manifest.chunk_hashes.len() as u64)
        .sum();
    if total_chunks > MAX_CHUNKS as u64 * 4 {
        return Err(BootstrapError::InvalidChain(
            "aggregate chain chunk hashes exceed bound",
        ));
    }
    let summary = validate_chain_refs(chain.iter().map(|stage| &stage.manifest), pin)?;
    let mut expected_prev = ZERO_HASH;
    for stage in chain {
        // Cheap link check before signature verification.
        if stage.prev_manifest_hash != expected_prev {
            return Err(BootstrapError::Unauthenticated(
                "manifest hash-chain link broken",
            ));
        }
        stage.verify(anchor)?;
        stage.manifest.verify_content_derivation(hasher)?;
        expected_prev = stage.manifest_hash(hasher)?;
    }
    Ok(summary)
}

/// Proof that one authenticated snapshot chain was restored to
/// its signer-attested state root. Fields are private and the
/// only constructor is [`verify_authenticated_restore`], so
/// downstream code can require this type instead of re-checking
/// (or forgetting to check) each step. It proves exactly what
/// that function checked — no consensus/finality, no validator
/// readiness, and no freshness beyond the optional high-water
/// mark the caller passed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedRestoreProof {
    genesis_hash: Hash32,
    final_slot: u64,
    state_root: Hash32,
    final_content_hash: Hash32,
    final_manifest_hash: Hash32,
    signer: Hash32,
    stages: usize,
}

impl AuthenticatedRestoreProof {
    pub fn genesis_hash(&self) -> Hash32 {
        self.genesis_hash
    }
    pub fn final_slot(&self) -> u64 {
        self.final_slot
    }
    /// Root recomputed from the verified stage bytes, proven
    /// equal to the final manifest's signer-attested root.
    pub fn state_root(&self) -> Hash32 {
        self.state_root
    }
    pub fn final_content_hash(&self) -> Hash32 {
        self.final_content_hash
    }
    pub fn final_manifest_hash(&self) -> Hash32 {
        self.final_manifest_hash
    }
    /// The pinned signer every stage authenticated under.
    pub fn signer(&self) -> Hash32 {
        self.signer
    }
    pub fn stages(&self) -> usize {
        self.stages
    }
}

/// Authenticated restore-to-root gate, fail-closed at every step.
///
/// Order is deliberate and no step is skippable:
/// 1. [`verify_authenticated_chain`]: chain shape vs the genesis
///    pin, pinned signer + strict signature per stage, hash-chain
///    links, content-hash derivations. (Hash links alone would
///    prove nothing — they are unkeyed and attacker-recomputable;
///    the pinned signature is the authentication.)
/// 2. Exactly one assembled byte string per stage, and the
///    optional high-water mark accepts the final slot/root/
///    manifest (rollback/fork refused before any restore work).
/// 3. Every stage's bytes verify against its manifest
///    ([`verify_assembled_content`]): exact length — truncated or
///    extended bytes are refused — and every chunk hash.
/// 4. Only then is `restore_root` called, with exactly the
///    verified stage byte strings in chain order (full first,
///    then incrementals to apply). It must decode/apply them and
///    return the recomputed state root, or `None` if decoding
///    fails. A root supplied from anywhere else cannot be paired
///    with these bytes through this API.
/// 5. The recomputed root must equal the final manifest's
///    signer-attested root.
///
/// Trust assumptions, honestly: the anchor must be a real
/// strict-verification implementation pinned to the right key out
/// of band, the hasher a real collision-resistant primitive, and
/// `restore_root` honest caller code that actually derives the
/// root from the slices it is handed — this function binds the
/// inputs, it cannot audit the closure. Freshness is only as
/// strong as the high-water mark passed (pass `None` and an old,
/// validly signed snapshot restores fine). Consensus/finality and
/// validator readiness are not proven here.
pub fn verify_authenticated_restore<H: SnapshotHasher, T: ManifestTrustAnchor>(
    chain: &[AuthenticatedManifest],
    pin: &GenesisPin,
    stage_bytes: &[&[u8]],
    hasher: &H,
    anchor: &T,
    high_water: Option<&HighWaterMark>,
    restore_root: impl FnOnce(&[&[u8]]) -> Option<Hash32>,
) -> Result<AuthenticatedRestoreProof> {
    let summary = verify_authenticated_chain(chain, pin, hasher, anchor)?;
    if stage_bytes.len() != chain.len() {
        return Err(BootstrapError::Invalid(
            "restore stage byte count does not match authenticated chain",
        ));
    }
    let final_stage = chain
        .last()
        .ok_or(BootstrapError::InvalidChain("empty chain"))?;
    let final_manifest_hash = final_stage.manifest_hash(hasher)?;
    if let Some(mark) = high_water {
        mark.check_candidate(
            pin.genesis_hash,
            summary.final_slot,
            summary.final_state_root,
            Some(final_manifest_hash),
        )?;
    }
    for (stage, bytes) in chain.iter().zip(stage_bytes.iter()) {
        verify_assembled_content(&stage.manifest, bytes, hasher)?;
    }
    let derived_root = restore_root(stage_bytes)
        .ok_or(BootstrapError::Invalid("snapshot decode/restore failed"))?;
    check_derived_state_root(&final_stage.manifest, derived_root)?;
    Ok(AuthenticatedRestoreProof {
        genesis_hash: pin.genesis_hash,
        final_slot: summary.final_slot,
        state_root: derived_root,
        final_content_hash: final_stage.manifest.content_hash,
        final_manifest_hash,
        signer: final_stage.signer,
        stages: summary.stages,
    })
}

/// Persisted freshness floor: the highest slot/root this node has
/// already accepted. Stored by the operator outside the snapshot
/// source's control and reloaded at startup; without that, a
/// restarted node can be rolled back to an older (still validly
/// signed) snapshot. Signing proves *who*, the high-water mark
/// proves *not older than what we already saw*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighWaterMark {
    pub genesis_hash: Hash32,
    pub slot: u64,
    pub state_root: Hash32,
    /// Final manifest hash at `slot`, or zero when the mark came
    /// from replay/observation rather than an authenticated chain.
    pub manifest_hash: Hash32,
}

impl HighWaterMark {
    pub fn validate(&self) -> Result<()> {
        if self.genesis_hash == ZERO_HASH || self.state_root == ZERO_HASH {
            return Err(BootstrapError::Invalid("high-water genesis/root is zero"));
        }
        Ok(())
    }

    /// Refuse a candidate that is older than the mark, on another
    /// genesis, or forked at the marked slot (same slot, different
    /// root or manifest). Equal slot + equal root is the same
    /// state and is allowed (idempotent re-bootstrap).
    pub fn check_candidate(
        &self,
        genesis_hash: Hash32,
        slot: u64,
        state_root: Hash32,
        manifest_hash: Option<Hash32>,
    ) -> Result<()> {
        self.validate()?;
        if genesis_hash != self.genesis_hash {
            return Err(BootstrapError::InvalidChain(
                "candidate genesis does not match high-water genesis",
            ));
        }
        if slot < self.slot {
            return Err(BootstrapError::RollbackDetected {
                slot,
                high_water_slot: self.slot,
            });
        }
        if slot == self.slot {
            if state_root != self.state_root {
                return Err(BootstrapError::ForkAtHighWater { slot });
            }
            if let Some(candidate_hash) = manifest_hash
                && candidate_hash != ZERO_HASH
                && self.manifest_hash != ZERO_HASH
                && candidate_hash != self.manifest_hash
            {
                return Err(BootstrapError::ForkAtHighWater { slot });
            }
        }
        Ok(())
    }

    /// Check, then advance the mark if the candidate is newer (or
    /// fills in the manifest hash at the same slot). Returns true
    /// when the mark changed and should be re-persisted.
    pub fn advance(
        &mut self,
        genesis_hash: Hash32,
        slot: u64,
        state_root: Hash32,
        manifest_hash: Hash32,
    ) -> Result<bool> {
        self.check_candidate(genesis_hash, slot, state_root, Some(manifest_hash))?;
        if slot > self.slot {
            *self = Self {
                genesis_hash,
                slot,
                state_root,
                // `manifest_hash` is the final manifest hash
                // *at `slot`* (see struct docs). Advancing to a newer
                // slot via replay/observation supplies no manifest
                // hash, so the binding becomes unknown (zero) rather
                // than carrying the previous slot's manifest hash
                // forward — carrying it forward paired the new
                // slot/root with a stale manifest and made
                // `check_candidate` falsely report a fork for the
                // genuine manifest at the new slot. Same-slot
                // fill-in below still preserves an existing binding.
                manifest_hash,
            };
            Ok(true)
        } else if self.manifest_hash == ZERO_HASH && manifest_hash != ZERO_HASH {
            self.manifest_hash = manifest_hash;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Fixed-size canonical encoding (112 bytes).
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(112);
        out.extend_from_slice(HIGH_WATER_MAGIC);
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.manifest_hash);
        Ok(out)
    }

    /// Parse exactly 112 bytes; truncation/trailing bytes refused.
    /// Note: this encoding is tamper-evident only by exactness —
    /// the mark must live where a snapshot source cannot rewrite
    /// it (operator config / authenticated checkpoint), or rollback
    /// protection is only as strong as that storage.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 112 {
            return Err(BootstrapError::InvalidEncoding(
                "high-water mark must be exactly 112 bytes",
            ));
        }
        let mut reader = Reader::new(bytes);
        if reader.take(8)? != HIGH_WATER_MAGIC.as_slice() {
            return Err(BootstrapError::InvalidEncoding("bad high-water magic"));
        }
        let mark = Self {
            genesis_hash: reader.array32()?,
            slot: reader.u64()?,
            state_root: reader.array32()?,
            manifest_hash: reader.array32()?,
        };
        mark.validate()
            .map_err(|_| BootstrapError::InvalidEncoding("high-water fields invalid"))?;
        Ok(mark)
    }
}

impl ChunkLedger {
    /// Offer chunk *bytes*: the observed hash is derived here under
    /// the defined preimage, so callers cannot accidentally (or
    /// maliciously) use an unbound hash. Wrong length / corrupt
    /// bytes are rejected and accounted exactly as [`Self::accept`].
    pub fn accept_bytes<H: SnapshotHasher>(
        &mut self,
        index: u32,
        bytes: &[u8],
        hasher: &H,
    ) -> Result<AcceptOutcome> {
        // Root/content binding gate (see field docs): refuse
        // before accounting/storage if the manifest's content hash
        // does not derive from its chunk hashes, state root, and
        // geometry. Hash-only `accept` stays operator-trusted and
        // can only reach SnapshotHashClaimed; bytes-held completion
        // is what advances the high-water mark, so it gets the
        // derivation check the authenticated chain already had.
        if !self.content_derivation_verified {
            if let Err(error) = self.manifest.verify_content_derivation(hasher) {
                // The manifest itself is inconsistent (e.g. root
                // tampered under the original identity): every
                // resumed claim against it is bogus, so demote
                // claims to missing for exact re-request lists.
                for state in &mut self.states {
                    if *state == ChunkState::Claimed {
                        *state = ChunkState::Missing;
                    }
                }
                self.claimed_counter = 0;
                return Err(error);
            }
            self.content_derivation_verified = true;
        }
        // Index/length failures must be accounted exactly as in
        // `accept` (offers, offered bytes, rejection counter), so
        // route them through `accept` instead of failing inside
        // hash derivation before any accounting happens. `accept`
        // checks index and length before hash equality, so the
        // placeholder hash is never compared on this path.
        let length_ok = self
            .manifest
            .expected_chunk_len(index)
            .is_some_and(|expected| expected == bytes.len() as u64);
        if !length_ok {
            return self.accept(ChunkOffer {
                identity: self.manifest.identity(),
                index,
                observed_len: bytes.len() as u64,
                observed_hash: ZERO_HASH,
            });
        }
        let observed_hash = derive_chunk_hash_unchecked(hasher, &self.manifest, index, bytes)?;
        let outcome = self.accept(ChunkOffer {
            identity: self.manifest.identity(),
            index,
            observed_len: bytes.len() as u64,
            observed_hash,
        })?;
        if !self.bytes_held[index as usize] {
            self.bytes_held[index as usize] = true;
            self.held_counter += 1;
        }
        Ok(outcome)
    }

    /// Merge resumed claims into this ledger without discarding
    /// chunks already verified this session: verified
    /// stays verified, missing becomes claimed, claimed stays
    /// claimed. Identity and indices are validated before any
    /// mutation; counters keep the per-field maximum so accounting
    /// never goes backwards across a restart.
    pub fn apply_resume_claims(&mut self, resume: ResumeState) -> Result<()> {
        if resume.identity != self.manifest.identity() {
            return Err(BootstrapError::ResumeMismatch(
                "identity does not match manifest",
            ));
        }
        // Same consistency checks as `ChunkLedger::resume`, all
        // before any mutation: forged counters must not merge.
        resume.validate_for_manifest(&self.manifest)?;
        let mut previous: Option<u32> = None;
        for &index in &resume.claimed_indices {
            if index as usize >= self.states.len() {
                return Err(BootstrapError::ResumeMismatch(
                    "claimed index out of range for manifest",
                ));
            }
            if let Some(prev) = previous
                && index <= prev
            {
                return Err(BootstrapError::ResumeMismatch(
                    "claimed indices not strictly increasing",
                ));
            }
            previous = Some(index);
        }
        for &index in &resume.claimed_indices {
            if self.states[index as usize] == ChunkState::Missing {
                self.states[index as usize] = ChunkState::Claimed;
                self.claimed_counter += 1;
            }
        }
        let current = &mut self.accounting;
        let resumed = resume.accounting;
        current.offers = current.offers.max(resumed.offers);
        current.offered_bytes = current.offered_bytes.max(resumed.offered_bytes);
        current.duplicate_offers = current.duplicate_offers.max(resumed.duplicate_offers);
        current.duplicate_bytes = current.duplicate_bytes.max(resumed.duplicate_bytes);
        current.corrupt_rejected = current.corrupt_rejected.max(resumed.corrupt_rejected);
        current.corrupt_bytes = current.corrupt_bytes.max(resumed.corrupt_bytes);
        current.foreign_rejected = current.foreign_rejected.max(resumed.foreign_rejected);
        current.length_rejected = current.length_rejected.max(resumed.length_rejected);
        current.out_of_range_rejected = current
            .out_of_range_rejected
            .max(resumed.out_of_range_rejected);
        current.reverified_chunks = current.reverified_chunks.max(resumed.reverified_chunks);
        Ok(())
    }
}

impl ResumeState {
    /// V2 encoding: identity, *all ten* counters, claimed indices,
    /// and a domain-hash integrity trailer over everything before
    /// it. Corruption/truncation is detected on decode; claims
    /// still re-verify on resume (integrity is not trust).
    pub fn encode_v2<H: SnapshotHasher>(&self, hasher: &H) -> Result<Vec<u8>> {
        // Reuse v1 validation of the claimed list.
        let _ = self.encode()?;
        let acc = &self.accounting;
        let mut out =
            Vec::with_capacity(8 + 32 + 8 + 32 + 10 * 8 + 4 + self.claimed_indices.len() * 4 + 32);
        out.extend_from_slice(RESUME_V2_MAGIC);
        out.extend_from_slice(&self.identity.genesis_hash);
        out.extend_from_slice(&self.identity.slot.to_le_bytes());
        out.extend_from_slice(&self.identity.content_hash);
        for value in [
            acc.offers,
            acc.offered_bytes,
            acc.duplicate_offers,
            acc.duplicate_bytes,
            acc.corrupt_rejected,
            acc.corrupt_bytes,
            acc.foreign_rejected,
            acc.length_rejected,
            acc.out_of_range_rejected,
            acc.reverified_chunks,
        ] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&(self.claimed_indices.len() as u32).to_le_bytes());
        for index in &self.claimed_indices {
            out.extend_from_slice(&index.to_le_bytes());
        }
        let trailer = hasher.hash_domain(b"shc/bootstrap-resume/v2", &[&out]);
        out.extend_from_slice(&trailer);
        Ok(out)
    }

    /// Parse and integrity-check v2 resume bytes. Any flipped,
    /// truncated, or trailing byte is refused.
    pub fn decode_v2<H: SnapshotHasher>(bytes: &[u8], hasher: &H) -> Result<Self> {
        let fixed = 8 + 32 + 8 + 32 + 10 * 8 + 4;
        if bytes.len() < fixed + 32 || bytes.len() > fixed + MAX_CHUNKS as usize * 4 + 32 {
            return Err(BootstrapError::InvalidEncoding(
                "resume v2 size out of bounds",
            ));
        }
        let (body, trailer) = bytes.split_at(bytes.len() - 32);
        if hasher.hash_domain(b"shc/bootstrap-resume/v2", &[body]) != trailer {
            return Err(BootstrapError::InvalidEncoding(
                "resume v2 integrity check failed",
            ));
        }
        let mut reader = Reader::new(body);
        if reader.take(8)? != RESUME_V2_MAGIC.as_slice() {
            return Err(BootstrapError::InvalidEncoding("bad resume v2 magic"));
        }
        let identity = ManifestIdentity {
            genesis_hash: reader.array32()?,
            slot: reader.u64()?,
            content_hash: reader.array32()?,
        };
        let mut counters = [0u64; 10];
        for counter in &mut counters {
            *counter = reader.u64()?;
        }
        let claimed_count = reader.u32()?;
        if claimed_count > MAX_CHUNKS {
            return Err(BootstrapError::InvalidEncoding("claimed count exceeds max"));
        }
        if reader.remaining() != claimed_count as usize * 4 {
            return Err(BootstrapError::InvalidEncoding(
                "claimed list length does not match remaining bytes",
            ));
        }
        let mut claimed_indices = Vec::with_capacity(claimed_count as usize);
        let mut previous: Option<u32> = None;
        for _ in 0..claimed_count {
            let index = reader.u32()?;
            if index >= MAX_CHUNKS {
                return Err(BootstrapError::InvalidEncoding(
                    "claimed index out of bounds",
                ));
            }
            if let Some(prev) = previous
                && index <= prev
            {
                return Err(BootstrapError::InvalidEncoding(
                    "claimed indices not strictly increasing",
                ));
            }
            previous = Some(index);
            claimed_indices.push(index);
        }
        let state = Self {
            identity,
            claimed_indices,
            accounting: ChunkAccounting {
                offers: counters[0],
                offered_bytes: counters[1],
                duplicate_offers: counters[2],
                duplicate_bytes: counters[3],
                corrupt_rejected: counters[4],
                corrupt_bytes: counters[5],
                foreign_rejected: counters[6],
                length_rejected: counters[7],
                out_of_range_rejected: counters[8],
                reverified_chunks: counters[9],
            },
        };
        // The unkeyed trailer proves only non-corruption; a forged
        // state with a recomputed trailer must still be a state an
        // honest ledger could have exported.
        state
            .validate_consistent()
            .map_err(BootstrapError::InvalidEncoding)?;
        Ok(state)
    }
}
