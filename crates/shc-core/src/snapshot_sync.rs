//! Chunked snapshot transfer model for small operators.
//!
//! In simple words: a snapshot (the bytes `persist::encode_snapshot`
//! produces) can be large, and a small machine on a home link may not
//! download it in one go. Example: split a 640 KiB snapshot into ten
//! 64 KiB chunks. The receiver can take them in any order, ask again
//! for exactly the chunks it is missing, stop halfway, restart later
//! from its partial state, and reject a corrupted chunk the moment it
//! arrives instead of after the whole download. Or it can request
//! only its assigned shard — say 1 of 4 interleaved shards, exactly
//! 25 of 100 chunks — store/serve that fraction, and honestly report
//! 25% coverage. A shard is **not** the snapshot: it cannot assemble
//! state, cast a vote, or claim full verification (see
//! `docs/ARCHITECTURE.md`).
//!
//! # Model
//!
//! * [`SnapshotSource`] splits snapshot bytes into bounded chunks
//!   (`1..=MAX_CHUNK_BYTES` each, at most [`MAX_CHUNKS`] chunks) and
//!   publishes a [`SnapshotManifest`]: total length, chunk size/count,
//!   a whole-content hash, and a Merkle `root_hash` over chunk leaves.
//!   Each leaf binds its index, the chunk count, total length, chunk
//!   size, and the chunk bytes, so a chunk cannot be transplanted to
//!   a different position or a different snapshot shape.
//! * Each [`SnapshotChunk`] carries its index, total chunk count, the
//!   root hash, its own chunk hash, and a Merkle proof. The receiver
//!   verifies length, chunk hash, and proof against the manifest root
//!   **before storing**, so corruption is rejected per chunk.
//! * [`SnapshotReceiver`] reassembles out of order, treats a valid
//!   re-delivery as a duplicate (counted in bandwidth, not stored
//!   twice), lists [`SnapshotReceiver::missing`] indices/ranges for
//!   re-request, and exports/resumes partial state
//!   ([`PartialState`], with a bounded binary codec for restart).
//! * [`ShardAssignment`] is a deterministic interleaved partition:
//!   chunk `i` belongs to shard `(i + offset) % shard_count`, where
//!   `offset` derives from the root hash. All shards together cover
//!   every chunk exactly once; counts differ by at most one chunk.
//!   Coverage is reported as an exact chunk/byte fraction, never
//!   rounded up into a full-sync claim.
//! * [`ChunkTransport`] is the seam for a future network track.
//!   [`InMemoryTransport`] is the only implementation here: no
//!   sockets, no peers, no mainnet. Bandwidth accounting counts
//!   payload and modelled wire bytes (fixed header + proof bytes),
//!   including duplicates and rejected chunks, because a small
//!   operator pays for those bytes too.
//!
//! # Trust limits (read before quoting)
//!
//! Hashes here are integrity checks, not authentication: they prove
//! chunks match the manifest root, not who produced the manifest.
//! **Merkle root / hash chain != authentication.** The receiver must
//! obtain the manifest (especially `root_hash` and
//! `content_hash`) from a source it trusts; a forged manifest with a
//! forged root verifies perfectly against forged chunks, and a
//! receiver built from that forged manifest will happily assemble
//! the forged snapshot. Authentication of the manifest itself
//! (e.g. the pinned-signer chain in `snapshot_bootstrap`) must
//! happen before the manifest is pinned here; then use
//! [`SnapshotReceiver::resume_with_expected`],
//! [`SnapshotReceiver::assemble_with_pinned_manifest`], and
//! transport-manifest equality so a swapped manifest is refused
//! instead of silently redefining what "verified" means. The partial
//! codec's trailing hash detects accidental corruption of local
//! state, it is not a MAC: anyone can recompute it over forged
//! state, which is why resume re-verifies every chunk and pinned
//! resume refuses a manifest swap. Nothing here signs snapshots, discovers
//! peers, encrypts traffic, or measures a real link — wire bytes are
//! a stated model (see [`SnapshotChunk::wire_len`]), and actual
//! snapshot size / sync time on small hardware is unmeasured.
//!
//! Hashing uses `crate::hash` (SHA-256 / `hash_domain`), so roots
//! stay compatible with the rest of the core.
//!
//! # Bounds and identity limits
//!
//! A manifest's `total_len` is capped at [`MAX_TOTAL_LEN`] (aligned
//! with the `persist` snapshot file cap) and rejected in
//! [`SnapshotManifest::validate`] before a receiver allocates
//! anything sized by it; chunk count, chunk size, proof length
//! (exact Merkle depth for the chunk count), and partial-state input
//! size are likewise bounded, and bandwidth counters saturate instead
//! of overflowing. The manifest still carries **no identity**: no
//! slot, genesis hash, state root, or `next_seq`, so a stale or
//! foreign-chain snapshot is indistinguishable at this layer and an
//! empty manifest assembles to empty bytes. Adding identity fields
//! changes the manifest format and every constructor; until that is
//! done, callers must pin the expected root/content hash (and, after
//! assembly, decode and check the snapshot's root/`next_seq` against
//! a trusted expectation) out of band. That pinning source is the
//! same unresolved trust anchor as in `persist`: an operator key or
//! externally pinned checkpoint, neither of which exists yet.

use std::fmt;

/// Default chunk size: 64 KiB, small enough for a home link to
/// re-request one chunk cheaply, large enough that proof overhead
/// stays a small fraction.
pub const DEFAULT_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum chunk payload accepted anywhere in this module.
pub const MAX_CHUNK_BYTES: usize = 1024 * 1024;
/// Maximum chunks per snapshot. Bounds receiver allocation
/// (`Vec<Option<..>>` of this length) before any chunk arrives.
pub const MAX_CHUNKS: u32 = 1_000_000;
/// Maximum total snapshot length a manifest may claim (1 GiB,
/// aligned with `persist::MAX_SNAPSHOT_FILE_BYTES`: a larger
/// snapshot could not be loaded from disk anyway). Without this, a
/// manifest could claim ~1 TiB (MAX_CHUNKS x MAX_CHUNK_BYTES) and a
/// receiver would commit to assembling it.
pub const MAX_TOTAL_LEN: u64 = 1024 * 1024 * 1024;
/// Maximum encoded partial-state size accepted by [`decode_partial`]:
/// the snapshot cap plus per-chunk proof/framing overhead at the
/// maximum chunk count. Checked before any parsing allocation.
pub const MAX_PARTIAL_BYTES: usize =
    (MAX_TOTAL_LEN as usize) + (MAX_CHUNKS as usize) * (12 + MAX_PROOF_STEPS * 33) + 4096;
/// Maximum Merkle proof steps accepted (depth for [`MAX_CHUNKS`]
/// leaves is 20; 32 leaves headroom without unbounded proofs).
pub const MAX_PROOF_STEPS: usize = 32;
/// Modelled fixed wire header per chunk: index(4) + total(4) +
/// root(32) + chunk hash(32) + data length(4). Proof steps add
/// 33 bytes each (sibling hash + side byte). Model, not a measured
/// protocol encoding.
pub const CHUNK_WIRE_HEADER_BYTES: u64 = 4 + 4 + 32 + 32 + 4;
/// Modelled wire bytes per Merkle proof step.
pub const PROOF_STEP_WIRE_BYTES: u64 = 33;

const CHUNK_LEAF_DOMAIN: &[u8] = b"shc/snapshot-sync/chunk/v1";
const MERKLE_NODE_DOMAIN: &[u8] = b"shc/snapshot-sync/node/v1";
const CONTENT_DOMAIN: &[u8] = b"shc/snapshot-sync/content/v1";
const EMPTY_ROOT_DOMAIN: &[u8] = b"shc/snapshot-sync/empty/v1";
const PARTIAL_DOMAIN: &[u8] = b"shc/snapshot-sync/partial/v1";
const PARTIAL_MAGIC: &[u8; 8] = b"SHCSYNC1";

/// Why a sync operation refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// Chunk size outside `1..=MAX_CHUNK_BYTES`.
    InvalidChunkSize(usize),
    /// Snapshot would need more than [`MAX_CHUNKS`] chunks.
    TooManyChunks(u64),
    /// Manifest fields are mutually inconsistent or out of bounds.
    InvalidManifest(&'static str),
    /// Shard index/count invalid (`count == 0` or `index >= count`).
    InvalidShard { shard_index: u32, shard_count: u32 },
    /// Chunk root/total do not match this receiver's manifest: it
    /// belongs to a different snapshot (or a forged one).
    ForeignChunk { index: u32 },
    /// Chunk index outside `0..total_chunks`.
    IndexOutOfRange { index: u32, total_chunks: u32 },
    /// Chunk payload length differs from the manifest's expected
    /// length for that index (also the bound check: an oversize
    /// chunk is rejected before any hashing of its payload).
    WrongChunkLength {
        index: u32,
        expected: usize,
        actual: usize,
    },
    /// Chunk hash or Merkle proof does not verify against the
    /// manifest root. The chunk is not stored.
    CorruptChunk { index: u32 },
    /// Shard-mode receiver was offered a chunk outside its assigned
    /// shard. Not stored; coverage claims stay exact.
    NotAssigned { index: u32 },
    /// Assembly requested before all required chunks arrived.
    Incomplete { missing: Vec<u32> },
    /// Full assembly requested from a shard receiver. A shard is a
    /// fraction of the snapshot, never the snapshot itself.
    PartialShard { assigned: u32, total: u32 },
    /// Assembled bytes do not match the manifest content hash/root.
    /// Reachable when the manifest itself is internally
    /// inconsistent (root commits to bytes its content hash does
    /// not); such a receiver never reports complete.
    /// Kept as a final integrity gate, not a silent pass.
    RootMismatch,
    /// Transport was asked for a chunk index the source does not have.
    UnknownChunk { index: u32 },
    /// Partial-state codec input is malformed or out of bounds.
    InvalidPartialState(&'static str),
    /// Transport returned more chunks than requested.
    TransportOversized { requested: usize, fetched: usize },
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChunkSize(n) => {
                write!(f, "chunk size {n} outside 1..={MAX_CHUNK_BYTES}")
            }
            Self::TooManyChunks(n) => write!(f, "snapshot needs {n} chunks, max {MAX_CHUNKS}"),
            Self::InvalidManifest(why) => write!(f, "invalid snapshot manifest: {why}"),
            Self::InvalidShard {
                shard_index,
                shard_count,
            } => write!(f, "invalid shard {shard_index} of {shard_count}"),
            Self::ForeignChunk { index } => {
                write!(f, "chunk {index} belongs to a different snapshot root")
            }
            Self::IndexOutOfRange {
                index,
                total_chunks,
            } => write!(f, "chunk index {index} outside 0..{total_chunks}"),
            Self::WrongChunkLength {
                index,
                expected,
                actual,
            } => write!(
                f,
                "chunk {index} is {actual} bytes, manifest expects {expected}"
            ),
            Self::CorruptChunk { index } => {
                write!(f, "chunk {index} failed hash/proof verification")
            }
            Self::NotAssigned { index } => {
                write!(f, "chunk {index} is outside this operator's assigned shard")
            }
            Self::Incomplete { missing } => {
                write!(f, "snapshot incomplete: {} chunks missing", missing.len())
            }
            Self::PartialShard { assigned, total } => write!(
                f,
                "shard holds {assigned} of {total} chunks; it cannot assemble the full snapshot"
            ),
            Self::RootMismatch => write!(f, "assembled snapshot does not match manifest root"),
            Self::UnknownChunk { index } => write!(f, "source has no chunk {index}"),
            Self::InvalidPartialState(why) => write!(f, "invalid partial state: {why}"),
            Self::TransportOversized { requested, fetched } => write!(
                f,
                "transport returned {fetched} chunks for {requested} requested"
            ),
        }
    }
}

impl std::error::Error for SyncError {}

type Result<T> = std::result::Result<T, SyncError>;

/// Bandwidth accounting, from one side's point of view: for a
/// receiver, "transferred" means received (including duplicates and
/// rejected chunks — the link carried them); for a transport/source,
/// it means sent. Payload bytes exclude the modelled header/proof;
/// wire bytes include them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BandwidthAccounting {
    pub chunks_transferred: u64,
    pub payload_bytes_transferred: u64,
    pub wire_bytes_transferred: u64,
    /// Valid chunks stored (receiver) — the useful fraction.
    pub chunks_stored: u64,
    pub payload_bytes_stored: u64,
    pub duplicate_chunks: u64,
    pub duplicate_wire_bytes: u64,
    pub corrupt_rejected: u64,
    pub foreign_rejected: u64,
    pub not_assigned_rejected: u64,
}

impl BandwidthAccounting {
    fn record_transfer(&mut self, chunk: &SnapshotChunk) {
        // Saturating: counters are accounting, and a hostile chunk
        // stream must not panic (debug) or wrap (release) them.
        self.chunks_transferred = self.chunks_transferred.saturating_add(1);
        self.payload_bytes_transferred = self
            .payload_bytes_transferred
            .saturating_add(chunk.data.len() as u64);
        self.wire_bytes_transferred = self.wire_bytes_transferred.saturating_add(chunk.wire_len());
    }

    /// Useful payload stored per wire byte transferred, permille
    /// (1000 = no overhead/waste). `None` before any transfer:
    /// unknown, not zero and not perfect.
    pub fn efficiency_permille(&self) -> Option<u64> {
        if self.wire_bytes_transferred == 0 {
            None
        } else {
            // Saturate, never truncate: hand-built counters
            // (public fields) could otherwise wrap the permille.
            Some(
                ((self.payload_bytes_stored as u128 * 1_000 / self.wire_bytes_transferred as u128)
                    .min(u64::MAX as u128)) as u64,
            )
        }
    }
}

/// What a receiver needs before any chunk arrives. Obtain it from a
/// trusted source: the root/content hashes are only as trustworthy
/// as whoever handed you this manifest (see module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotManifest {
    /// Merkle root over chunk leaves (empty-snapshot root when
    /// `chunk_count == 0`).
    pub root_hash: [u8; 32],
    /// Domain-separated hash of the whole snapshot byte string.
    pub content_hash: [u8; 32],
    pub total_len: u64,
    pub chunk_size: u32,
    pub chunk_count: u32,
}

impl SnapshotManifest {
    /// Bounds and internal consistency. A manifest failing this is
    /// rejected before the receiver allocates anything sized by it.
    pub fn validate(&self) -> Result<()> {
        // Zero root/content are never produced by SnapshotSource
        // (even the empty snapshot hashes to a real root), and an
        // empty zero-hash manifest would otherwise report itself
        // complete with nothing verified.
        if self.root_hash == [0; 32] || self.content_hash == [0; 32] {
            return Err(SyncError::InvalidManifest("zero root/content hash"));
        }
        if self.chunk_size == 0 || self.chunk_size as usize > MAX_CHUNK_BYTES {
            return Err(SyncError::InvalidManifest("chunk_size out of bounds"));
        }
        if self.chunk_count > MAX_CHUNKS {
            return Err(SyncError::InvalidManifest("chunk_count exceeds max"));
        }
        if self.total_len > MAX_TOTAL_LEN {
            return Err(SyncError::InvalidManifest("total_len exceeds max"));
        }
        let expected_count = if self.total_len == 0 {
            0
        } else {
            self.total_len.div_ceil(self.chunk_size as u64)
        };
        if expected_count != self.chunk_count as u64 {
            return Err(SyncError::InvalidManifest(
                "chunk_count inconsistent with total_len/chunk_size",
            ));
        }
        // An empty manifest is fully derivable, so require
        // exact derivation. Before this, a forged empty manifest
        // (arbitrary nonzero root/content) created a receiver that
        // reported complete / snapshot_complete with nothing
        // verified; only assemble() caught it. Now it is refused
        // before any receiver exists.
        if self.chunk_count == 0
            && (self.root_hash != empty_root(self)
                || self.content_hash != hash_domain(CONTENT_DOMAIN, &[&[] as &[u8]]))
        {
            return Err(SyncError::InvalidManifest(
                "empty manifest root/content do not derive",
            ));
        }
        Ok(())
    }

    /// Expected payload length of chunk `index`, or `None` if the
    /// index is out of range. Every chunk is `chunk_size` except
    /// possibly the last.
    pub fn expected_chunk_len(&self, index: u32) -> Option<usize> {
        if index >= self.chunk_count {
            return None;
        }
        let start = index as u64 * self.chunk_size as u64;
        // checked: a hand-built unvalidated manifest may claim a
        // chunk_count its total_len cannot cover.
        let remaining = self.total_len.checked_sub(start)?;
        Some(remaining.min(self.chunk_size as u64) as usize)
    }

    /// Modelled wire bytes of the manifest itself: root(32) +
    /// content hash(32) + total_len(8) + chunk_size(4) + count(4).
    pub fn wire_len(&self) -> u64 {
        32 + 32 + 8 + 4 + 4
    }
}

/// One Merkle proof step: the sibling hash and which side it sits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofStep {
    pub sibling: [u8; 32],
    pub sibling_is_left: bool,
}

/// One chunk in flight: index/total/root identify where it belongs,
/// `chunk_hash` + `proof` let the receiver verify it on arrival.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotChunk {
    pub index: u32,
    pub total_chunks: u32,
    pub root_hash: [u8; 32],
    pub chunk_hash: [u8; 32],
    pub proof: Vec<ProofStep>,
    pub data: Vec<u8>,
}

impl SnapshotChunk {
    /// Modelled wire bytes: fixed header + proof steps + payload.
    pub fn wire_len(&self) -> u64 {
        CHUNK_WIRE_HEADER_BYTES
            + self.proof.len() as u64 * PROOF_STEP_WIRE_BYTES
            + self.data.len() as u64
    }
}

/// Deterministic interleaved shard assignment. Chunk `i` belongs to
/// shard `(i + offset) % shard_count` with `offset` derived from the
/// snapshot root, so every operator computing over the same manifest
/// agrees on the partition, shards are disjoint, and together they
/// cover every chunk exactly once. Interleaving (not contiguous
/// ranges) spreads one operator going offline as small gaps across
/// the snapshot instead of one large missing range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShardAssignment {
    pub shard_index: u32,
    pub shard_count: u32,
}

impl ShardAssignment {
    pub fn new(shard_index: u32, shard_count: u32) -> Result<Self> {
        if shard_count == 0 || shard_index >= shard_count {
            return Err(SyncError::InvalidShard {
                shard_index,
                shard_count,
            });
        }
        Ok(Self {
            shard_index,
            shard_count,
        })
    }

    fn is_valid(&self) -> bool {
        self.shard_count > 0 && self.shard_index < self.shard_count
    }

    fn offset(&self, manifest: &SnapshotManifest) -> u64 {
        if self.shard_count == 0 {
            return 0;
        }
        u64::from_le_bytes(manifest.root_hash[..8].try_into().expect("8-byte slice"))
            % self.shard_count as u64
    }

    /// Is `index` in this shard of the snapshot `manifest` describes?
    /// A hand-built invalid assignment (public fields bypassing
    /// [`Self::new`]) contains nothing instead of panicking.
    pub fn contains(&self, manifest: &SnapshotManifest, index: u32) -> bool {
        self.is_valid()
            && (index as u64 + self.offset(manifest)) % self.shard_count as u64
                == self.shard_index as u64
    }

    /// All assigned indices, ascending. Exact: for `total` chunks
    /// split `shard_count` ways, each shard holds either
    /// `floor(total / shard_count)` or `ceil(...)` chunks.
    pub fn assigned_indices(&self, manifest: &SnapshotManifest) -> Vec<u32> {
        (0..manifest.chunk_count)
            .filter(|&i| self.contains(manifest, i))
            .collect()
    }

    pub fn assigned_count(&self, manifest: &SnapshotManifest) -> u32 {
        if !self.is_valid() {
            return 0;
        }
        // Exact arithmetic, no scan: indices i with
        // (i + offset) % count == shard_index over 0..total.
        let total = manifest.chunk_count as u64;
        let count = self.shard_count as u64;
        let first = (self.shard_index as u64 + count - self.offset(manifest)) % count;
        if first >= total {
            0
        } else {
            (1 + (total - 1 - first) / count) as u32
        }
    }
}

/// Exact coverage of a receiver, as fractions that are never rounded
/// up. `coverage_permille` floors; the exact fraction is
/// `received_chunks / total_chunks` (and likewise for bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageReport {
    pub total_chunks: u32,
    /// Chunks this receiver is responsible for (all, or its shard).
    pub assigned_chunks: u32,
    pub received_chunks: u32,
    pub total_bytes: u64,
    pub assigned_bytes: u64,
    pub received_bytes: u64,
    /// `received_chunks * 1000 / total_chunks`, floored. A complete
    /// 1-of-4 shard reports 250, not 1000.
    pub coverage_permille: u64,
    /// True when every assigned chunk is present. For a shard this
    /// means the shard is complete, not the snapshot.
    pub assigned_complete: bool,
    /// True only for a full (non-shard) receiver holding every
    /// chunk *and* whose assembled bytes match the manifest
    /// content hash (root-valid chunks under a manifest
    /// whose content hash commits to different bytes are present,
    /// `assigned_complete`, but never snapshot-complete).
    pub snapshot_complete: bool,
}

/// The sending side: snapshot bytes split into provable chunks.
#[derive(Debug, Clone)]
pub struct SnapshotSource {
    manifest: SnapshotManifest,
    bytes: Vec<u8>,
    leaves: Vec<[u8; 32]>,
    /// Merkle levels, leaves first, root level last. Odd levels are
    /// padded by duplicating the last node (leaves bind their index,
    /// so a duplicated node cannot alias a different chunk).
    levels: Vec<Vec<[u8; 32]>>,
}

impl SnapshotSource {
    pub fn new(bytes: Vec<u8>, chunk_size: usize) -> Result<Self> {
        if chunk_size == 0 || chunk_size > MAX_CHUNK_BYTES {
            return Err(SyncError::InvalidChunkSize(chunk_size));
        }
        let total_len = bytes.len() as u64;
        if total_len > MAX_TOTAL_LEN {
            return Err(SyncError::InvalidManifest("total_len exceeds max"));
        }
        let chunk_count = if total_len == 0 {
            0
        } else {
            total_len.div_ceil(chunk_size as u64)
        };
        if chunk_count > MAX_CHUNKS as u64 {
            return Err(SyncError::TooManyChunks(chunk_count));
        }
        let chunk_count = chunk_count as u32;
        let manifest_shape = SnapshotManifest {
            root_hash: [0; 32],
            content_hash: [0; 32],
            total_len,
            chunk_size: chunk_size as u32,
            chunk_count,
        };
        let leaves: Vec<[u8; 32]> = (0..chunk_count)
            .map(|index| {
                let len = manifest_shape
                    .expected_chunk_len(index)
                    .expect("index in range");
                let start = index as usize * chunk_size;
                chunk_leaf(&manifest_shape, index, &bytes[start..start + len])
            })
            .collect();
        let levels = build_levels(&leaves);
        let root_hash = match levels.last() {
            Some(top) => top[0],
            None => empty_root(&manifest_shape),
        };
        let manifest = SnapshotManifest {
            root_hash,
            content_hash: hash_domain(CONTENT_DOMAIN, &[&bytes]),
            ..manifest_shape
        };
        Ok(Self {
            manifest,
            bytes,
            leaves,
            levels,
        })
    }

    pub fn manifest(&self) -> SnapshotManifest {
        self.manifest
    }

    /// Build chunk `index` with its proof, or `None` out of range.
    pub fn chunk(&self, index: u32) -> Option<SnapshotChunk> {
        let len = self.manifest.expected_chunk_len(index)?;
        let start = index as usize * self.manifest.chunk_size as usize;
        let data = self.bytes[start..start + len].to_vec();
        let mut proof = Vec::new();
        let mut pos = index as usize;
        for level in &self.levels[..self.levels.len().saturating_sub(1)] {
            let sibling_pos = if pos.is_multiple_of(2) {
                pos + 1
            } else {
                pos - 1
            };
            // Odd level: last node is duplicated as its own sibling.
            let sibling = level.get(sibling_pos).copied().unwrap_or(level[pos]);
            proof.push(ProofStep {
                sibling,
                sibling_is_left: pos % 2 == 1,
            });
            pos /= 2;
        }
        Some(SnapshotChunk {
            index,
            total_chunks: self.manifest.chunk_count,
            root_hash: self.manifest.root_hash,
            chunk_hash: self.leaves[index as usize],
            proof,
            data,
        })
    }

    /// Chunks for exactly the requested indices (the re-request
    /// path). Unknown index is an error, never a silent skip.
    pub fn chunks_for(&self, indices: &[u32]) -> Result<Vec<SnapshotChunk>> {
        // Cap + dedupe so one request cannot amplify into
        // unbounded repeated chunk copies.
        if indices.len() > self.manifest.chunk_count as usize {
            return Err(SyncError::InvalidPartialState(
                "chunk request exceeds chunk count",
            ));
        }
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(indices.len());
        for &index in indices {
            if !seen.insert(index) {
                continue;
            }
            out.push(self.chunk(index).ok_or(SyncError::UnknownChunk { index })?);
        }
        Ok(out)
    }

    /// Every chunk of one shard, ascending — what a small operator
    /// requests for sampled/sharded sync.
    pub fn chunks_for_shard(&self, assignment: ShardAssignment) -> Vec<SnapshotChunk> {
        assignment
            .assigned_indices(&self.manifest)
            .into_iter()
            .map(|index| self.chunk(index).expect("assigned index in range"))
            .collect()
    }
}

/// What happened to one offered chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptOutcome {
    /// Verified and stored. `received`/`assigned` track progress.
    Stored { received: u32, assigned: u32 },
    /// Valid chunk already held: counted in bandwidth, not stored
    /// twice, progress unchanged.
    Duplicate { index: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredChunk {
    data: Vec<u8>,
    proof: Vec<ProofStep>,
    /// Verified leaf hash, kept so the exact-duplicate fast path
    /// can authenticate the offered `chunk_hash` field too
    /// (data+proof equality alone let a re-delivery with a
    /// tampered `chunk_hash` pass as a valid Duplicate).
    chunk_hash: [u8; 32],
}

/// One chunk of exported partial state, proof included so resume can
/// re-verify it against the manifest root instead of trusting local
/// storage blindly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialChunk {
    pub index: u32,
    pub proof: Vec<ProofStep>,
    pub data: Vec<u8>,
}

/// Everything needed to resume a sync after a restart: manifest,
/// assignment, verified-so-far chunks, and bandwidth accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialState {
    pub manifest: SnapshotManifest,
    pub assignment: Option<ShardAssignment>,
    pub chunks: Vec<PartialChunk>,
    pub accounting: BandwidthAccounting,
}

/// Result of resuming: how many stored chunks re-verified, and which
/// were rejected (corrupt local state) and are missing again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeReport {
    pub restored_chunks: u32,
    pub rejected_indices: Vec<u32>,
}

/// The receiving side: full sync, or one assigned shard.
#[derive(Debug, Clone)]
pub struct SnapshotReceiver {
    manifest: SnapshotManifest,
    assignment: Option<ShardAssignment>,
    chunks: Vec<Option<StoredChunk>>,
    received: u32,
    accounting: BandwidthAccounting,
    /// Full receivers only: set when the final chunk lands and the
    /// assembled bytes match `manifest.content_hash`.
    /// Chunk proofs verify against `root_hash` alone, so without
    /// this a manifest whose content hash commits to different
    /// bytes would report complete until `assemble()`. The empty
    /// manifest starts verified: `validate` requires its root and
    /// content hash to derive exactly. Shard receivers cannot
    /// verify content and never claim snapshot completeness.
    content_verified: bool,
}

impl SnapshotReceiver {
    /// Full-sync receiver: responsible for every chunk.
    pub fn new(manifest: SnapshotManifest) -> Result<Self> {
        Self::with_assignment(manifest, None)
    }

    /// Shard receiver: responsible only for its assigned fraction.
    pub fn for_shard(manifest: SnapshotManifest, assignment: ShardAssignment) -> Result<Self> {
        Self::with_assignment(manifest, Some(assignment))
    }

    fn with_assignment(
        manifest: SnapshotManifest,
        assignment: Option<ShardAssignment>,
    ) -> Result<Self> {
        manifest.validate()?;
        if let Some(a) = assignment {
            ShardAssignment::new(a.shard_index, a.shard_count)?;
        }
        Ok(Self {
            chunks: vec![None; manifest.chunk_count as usize],
            content_verified: manifest.chunk_count == 0,
            manifest,
            assignment,
            received: 0,
            accounting: BandwidthAccounting::default(),
        })
    }

    pub fn manifest(&self) -> SnapshotManifest {
        self.manifest
    }

    pub fn assignment(&self) -> Option<ShardAssignment> {
        self.assignment
    }

    pub fn accounting(&self) -> BandwidthAccounting {
        self.accounting
    }

    pub fn received_count(&self) -> u32 {
        self.received
    }

    /// Chunks this receiver is responsible for.
    pub fn assigned_count(&self) -> u32 {
        match self.assignment {
            None => self.manifest.chunk_count,
            Some(a) => a.assigned_count(&self.manifest),
        }
    }

    fn is_assigned(&self, index: u32) -> bool {
        match self.assignment {
            None => index < self.manifest.chunk_count,
            Some(a) => a.contains(&self.manifest, index),
        }
    }

    /// Every assigned chunk present — and, for a full receiver,
    /// the assembled bytes verified against the manifest content
    /// hash. For a shard receiver this is shard-complete,
    /// not snapshot-complete; see [`Self::coverage`]. A full
    /// receiver holding every root-valid chunk under a
    /// content-mismatched manifest is *not* complete:
    /// `missing()` is empty, `coverage().assigned_complete` is
    /// true, and `assemble()` returns `RootMismatch`.
    pub fn is_complete(&self) -> bool {
        self.received == self.assigned_count()
            && (self.assignment.is_some() || self.content_verified)
    }

    /// Incremental `hash_domain(CONTENT_DOMAIN, &[assembled])`
    /// over held chunks in index order, without allocating the
    /// assembled snapshot. Framing must mirror `crate::hash::
    /// hash_domain` exactly: domain length (BE u64), domain, then
    /// the single part's length (BE u64) and its bytes — here the
    /// part is the whole snapshot, fed chunk by chunk. Callers
    /// must hold every chunk; missing slots contribute nothing
    /// and the total-length prefix then simply will not match a
    /// genuine content hash.
    fn content_hash_matches(&self) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(&(CONTENT_DOMAIN.len() as u64).to_be_bytes());
        hasher.update(CONTENT_DOMAIN);
        hasher.update(&self.manifest.total_len.to_be_bytes());
        for stored in self.chunks.iter().flatten() {
            hasher.update(&stored.data);
        }
        hasher.finalize() == self.manifest.content_hash
    }

    /// Assigned indices not yet received, ascending: the exact
    /// re-request list for the next sync round.
    pub fn missing(&self) -> Vec<u32> {
        (0..self.manifest.chunk_count)
            .filter(|&i| self.is_assigned(i) && self.chunks[i as usize].is_none())
            .collect()
    }

    /// Missing indices as half-open ranges `[start, end)`, for a
    /// compact re-request when gaps are contiguous.
    pub fn missing_ranges(&self) -> Vec<(u32, u32)> {
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for index in self.missing() {
            match ranges.last_mut() {
                Some((_, end)) if *end == index => *end = index + 1,
                _ => ranges.push((index, index + 1)),
            }
        }
        ranges
    }

    /// Offer one chunk. Verification order is deliberate: identity
    /// (root/total/index/assignment/length) before hashing, so a
    /// foreign or oversize chunk costs no payload hashing; then
    /// chunk hash and Merkle proof; only then storage. Bandwidth is
    /// recorded for every offer, accepted or not.
    pub fn accept(&mut self, chunk: SnapshotChunk) -> Result<AcceptOutcome> {
        self.accept_inner(chunk, true)
    }

    fn accept_inner(
        &mut self,
        chunk: SnapshotChunk,
        count_bandwidth: bool,
    ) -> Result<AcceptOutcome> {
        // `count_bandwidth == false` is the resume path —
        // local re-verification, not a transfer. It must not touch
        // transfer, duplicate, or rejection counters: rejected
        // local chunks are reported via `ResumeReport`, and letting
        // them inflate the resumed receiver's counters would
        // reintroduce forgeable accounting (rejections with zero
        // chunks transferred) that resume discards. Only the
        // stored counters are recomputed there.
        if count_bandwidth {
            self.accounting.record_transfer(&chunk);
        }
        if chunk.root_hash != self.manifest.root_hash
            || chunk.total_chunks != self.manifest.chunk_count
        {
            if count_bandwidth {
                self.accounting.foreign_rejected =
                    self.accounting.foreign_rejected.saturating_add(1);
            }
            return Err(SyncError::ForeignChunk { index: chunk.index });
        }
        let expected_len = match self.manifest.expected_chunk_len(chunk.index) {
            Some(len) => len,
            None => {
                return Err(SyncError::IndexOutOfRange {
                    index: chunk.index,
                    total_chunks: self.manifest.chunk_count,
                });
            }
        };
        if !self.is_assigned(chunk.index) {
            if count_bandwidth {
                self.accounting.not_assigned_rejected =
                    self.accounting.not_assigned_rejected.saturating_add(1);
            }
            return Err(SyncError::NotAssigned { index: chunk.index });
        }
        if chunk.data.len() != expected_len
            || chunk.proof.len() > MAX_PROOF_STEPS
            || chunk.proof.len() != expected_proof_depth(self.manifest.chunk_count)
        {
            if chunk.data.len() != expected_len {
                return Err(SyncError::WrongChunkLength {
                    index: chunk.index,
                    expected: expected_len,
                    actual: chunk.data.len(),
                });
            }
            if count_bandwidth {
                self.accounting.corrupt_rejected =
                    self.accounting.corrupt_rejected.saturating_add(1);
            }
            return Err(SyncError::CorruptChunk { index: chunk.index });
        }
        // Exact re-delivery (same bytes+proof as stored) is a
        // duplicate without rehashing/proof verification. Different
        // bytes still go through full verification below, so corrupt
        // re-delivery is classified corrupt, not duplicate.
        if let Some(stored) = &self.chunks[chunk.index as usize]
            && stored.data == chunk.data
            && stored.proof == chunk.proof
            && stored.chunk_hash == chunk.chunk_hash
        {
            if count_bandwidth {
                self.accounting.duplicate_chunks =
                    self.accounting.duplicate_chunks.saturating_add(1);
                self.accounting.duplicate_wire_bytes = self
                    .accounting
                    .duplicate_wire_bytes
                    .saturating_add(chunk.wire_len());
            }
            return Ok(AcceptOutcome::Duplicate { index: chunk.index });
        }
        // Verify before the duplicate check: only a *valid*
        // re-delivery is a duplicate. A corrupt re-delivery of a
        // held chunk is corrupt (counted and refused as such), not
        // a successful Duplicate — otherwise corruption accounting
        // and sync-round rejected counts silently under-report.
        let leaf = chunk_leaf(&self.manifest, chunk.index, &chunk.data);
        if leaf != chunk.chunk_hash
            || !verify_proof(leaf, chunk.index, &chunk.proof, &self.manifest.root_hash)
        {
            if count_bandwidth {
                self.accounting.corrupt_rejected =
                    self.accounting.corrupt_rejected.saturating_add(1);
            }
            return Err(SyncError::CorruptChunk { index: chunk.index });
        }
        if self.chunks[chunk.index as usize].is_some() {
            if count_bandwidth {
                self.accounting.duplicate_chunks =
                    self.accounting.duplicate_chunks.saturating_add(1);
                self.accounting.duplicate_wire_bytes = self
                    .accounting
                    .duplicate_wire_bytes
                    .saturating_add(chunk.wire_len());
            }
            return Ok(AcceptOutcome::Duplicate { index: chunk.index });
        }
        self.accounting.chunks_stored = self.accounting.chunks_stored.saturating_add(1);
        self.accounting.payload_bytes_stored = self
            .accounting
            .payload_bytes_stored
            .saturating_add(chunk.data.len() as u64);
        self.chunks[chunk.index as usize] = Some(StoredChunk {
            data: chunk.data,
            proof: chunk.proof,
            chunk_hash: leaf,
        });
        self.received += 1;
        // The chunk that completes a full receiver also
        // settles content verification, exactly once (stored
        // chunks never change afterwards, so the verdict cannot
        // flip and re-deliveries take the duplicate path without
        // rehashing the snapshot). A mismatch keeps the root-valid
        // chunk stored but the receiver never reports complete.
        if self.assignment.is_none() && self.received == self.assigned_count() {
            self.content_verified = self.content_hash_matches();
        }
        Ok(AcceptOutcome::Stored {
            received: self.received,
            assigned: self.assigned_count(),
        })
    }

    /// Exact coverage, chunk and byte fractions. See
    /// [`CoverageReport`].
    pub fn coverage(&self) -> CoverageReport {
        let assigned_bytes: u64 = (0..self.manifest.chunk_count)
            .filter(|&i| self.is_assigned(i))
            .map(|i| self.manifest.expected_chunk_len(i).unwrap_or(0) as u64)
            .sum();
        // Exact from held chunks, never from accounting
        // counters (which are reporting state, not proof of holding).
        let received_bytes: u64 = self
            .chunks
            .iter()
            .flatten()
            .map(|stored| stored.data.len() as u64)
            .sum();
        CoverageReport {
            total_chunks: self.manifest.chunk_count,
            assigned_chunks: self.assigned_count(),
            received_chunks: self.received,
            total_bytes: self.manifest.total_len,
            assigned_bytes,
            received_bytes,
            coverage_permille: if self.manifest.chunk_count == 0 {
                1_000
            } else {
                self.received as u64 * 1_000 / self.manifest.chunk_count as u64
            },
            // Literal presence, even when a full receiver's content
            // hash mismatches; snapshot_complete additionally
            // requires content verification via is_complete().
            assigned_complete: self.received == self.assigned_count(),
            snapshot_complete: self.assignment.is_none() && self.is_complete(),
        }
    }

    /// Assemble the full snapshot bytes. Full receivers only, and
    /// only when complete; the result is checked against the
    /// manifest content hash and Merkle root before returning.
    pub fn assemble(&self) -> Result<Vec<u8>> {
        if let Some(a) = self.assignment {
            return Err(SyncError::PartialShard {
                assigned: a.assigned_count(&self.manifest),
                total: self.manifest.chunk_count,
            });
        }
        let missing = self.missing();
        if !missing.is_empty() {
            return Err(SyncError::Incomplete { missing });
        }
        let mut bytes = Vec::with_capacity(self.manifest.total_len as usize);
        for stored in self.chunks.iter().flatten() {
            bytes.extend_from_slice(&stored.data);
        }
        if hash_domain(CONTENT_DOMAIN, &[&bytes]) != self.manifest.content_hash {
            return Err(SyncError::RootMismatch);
        }
        // Recompute the root from the assembled bytes as a final
        // gate (chunk proofs already imply it; this catches any
        // internal inconsistency rather than passing silently).
        let source = SnapshotSource::new(bytes.clone(), self.manifest.chunk_size as usize)?;
        if source.manifest.root_hash != self.manifest.root_hash {
            return Err(SyncError::RootMismatch);
        }
        Ok(bytes)
    }

    /// Assemble only if this receiver's manifest is exactly the
    /// caller-pinned manifest. A receiver built (or resumed) from
    /// a forged manifest assembles forged bytes perfectly well
    /// through [`Self::assemble`] — integrity relative to that
    /// manifest, not authentication. Pinning here makes the
    /// trust step unskippable at the point bytes are handed out:
    /// root, content hash, and geometry must all match the pin.
    pub fn assemble_with_pinned_manifest(&self, pinned: &SnapshotManifest) -> Result<Vec<u8>> {
        pinned.validate()?;
        if self.manifest != *pinned {
            return Err(SyncError::InvalidManifest(
                "receiver manifest does not match pinned manifest",
            ));
        }
        self.assemble()
    }

    /// The held chunks, ascending by index — the shard payload a
    /// small operator stores/serves. Errors while assigned chunks
    /// are still missing, so a partial shard is never mistaken for
    /// a complete one.
    pub fn assemble_shard(&self) -> Result<Vec<(u32, Vec<u8>)>> {
        let missing = self.missing();
        if !missing.is_empty() {
            return Err(SyncError::Incomplete { missing });
        }
        // Re-verify every held chunk against the manifest
        // root before handing shard bytes out, mirroring
        // assemble()'s final gate. Stored chunks verified on
        // accept/resume; this keeps the shard path from ever
        // returning bytes that do not root-match the manifest.
        let mut out = Vec::with_capacity(self.received as usize);
        for (i, stored) in self.chunks.iter().enumerate() {
            if let Some(stored) = stored {
                let leaf = chunk_leaf(&self.manifest, i as u32, &stored.data);
                if leaf != stored.chunk_hash
                    || stored.proof.len() != expected_proof_depth(self.manifest.chunk_count)
                    || !verify_proof(leaf, i as u32, &stored.proof, &self.manifest.root_hash)
                {
                    return Err(SyncError::RootMismatch);
                }
                out.push((i as u32, stored.data.clone()));
            }
        }
        Ok(out)
    }

    /// Export partial state for restart/resume.
    pub fn export_partial(&self) -> PartialState {
        PartialState {
            manifest: self.manifest,
            assignment: self.assignment,
            chunks: self
                .chunks
                .iter()
                .enumerate()
                .filter_map(|(i, stored)| {
                    stored.as_ref().map(|s| PartialChunk {
                        index: i as u32,
                        proof: s.proof.clone(),
                        data: s.data.clone(),
                    })
                })
                .collect(),
            accounting: self.accounting,
        }
    }

    /// Resume from exported partial state. Every stored chunk is
    /// re-verified against the manifest root; corrupt local chunks
    /// are dropped and reported (they reappear in `missing()`),
    /// never trusted. Restored chunks do not count as new
    /// bandwidth, and rejected local chunks do not inflate the
    /// resumed receiver's rejection counters: its
    /// accounting starts fresh, with only stored counters
    /// recomputed from what re-verified.
    pub fn resume(partial: PartialState) -> Result<(Self, ResumeReport)> {
        // Same bounds as decode path; caller accounting discarded
        // (forgeable), stored counters recomputed from re-verification.
        if partial.chunks.len() > partial.manifest.chunk_count as usize {
            return Err(SyncError::InvalidPartialState("too many partial chunks"));
        }
        let mut receiver = Self::with_assignment(partial.manifest, partial.assignment)?;
        receiver.accounting = BandwidthAccounting::default();
        let mut report = ResumeReport {
            restored_chunks: 0,
            rejected_indices: Vec::new(),
        };
        let mut seen_indices = std::collections::BTreeSet::new();
        for chunk in partial.chunks {
            let index = chunk.index;
            if !seen_indices.insert(index) {
                report.rejected_indices.push(index);
                continue;
            }
            if chunk.proof.len() > MAX_PROOF_STEPS {
                report.rejected_indices.push(index);
                continue;
            }
            // Length/index check before hashing local data.
            match partial.manifest.expected_chunk_len(index) {
                Some(expected) if chunk.data.len() == expected => {}
                _ => {
                    report.rejected_indices.push(index);
                    continue;
                }
            }
            let offered = SnapshotChunk {
                index,
                total_chunks: partial.manifest.chunk_count,
                root_hash: partial.manifest.root_hash,
                chunk_hash: chunk_leaf(&partial.manifest, index, &chunk.data),
                proof: chunk.proof,
                data: chunk.data,
            };
            match receiver.accept_inner(offered, false) {
                Ok(AcceptOutcome::Stored { .. }) => report.restored_chunks += 1,
                // A duplicate index in local partial state is corrupt
                // accounting, not a silent no-op: report it rejected
                // (the first copy, if valid, stays stored).
                Ok(AcceptOutcome::Duplicate { .. }) => report.rejected_indices.push(index),
                Err(_) => report.rejected_indices.push(index),
            }
        }
        Ok((receiver, report))
    }

    /// Resume, refusing partial state whose manifest is not exactly
    /// the caller-pinned `expected` manifest.
    ///
    /// [`Self::resume`] alone trusts the manifest embedded in the
    /// partial state: the codec integrity hash is unkeyed, so a
    /// tampered local file can carry a forged manifest plus chunks
    /// that verify perfectly against that forged root, and resume
    /// would restore them as a complete snapshot. Callers that
    /// pinned the root/content hash out of band (the module docs'
    /// required trust step) should resume through here so a swapped
    /// manifest is refused before any chunk is re-verified/restored.
    pub fn resume_with_expected_manifest(
        partial: PartialState,
        expected: SnapshotManifest,
    ) -> Result<(Self, ResumeReport)> {
        expected.validate()?;
        if partial.manifest != expected {
            return Err(SyncError::InvalidPartialState(
                "partial manifest does not match pinned manifest",
            ));
        }
        Self::resume(partial)
    }

    /// Pinned resume including the shard assignment.
    /// [`Self::resume_with_expected_manifest`] pins the manifest
    /// but trusts the assignment embedded in (unkeyed-integrity)
    /// partial state: a tampered file could resume a full-sync
    /// partial as a shard (or a different shard) and report
    /// shard-complete for an assignment the operator never took.
    /// Callers that know their assignment should resume through
    /// here; mismatch is refused before any chunk is restored.
    pub fn resume_with_expected(
        partial: PartialState,
        expected: SnapshotManifest,
        expected_assignment: Option<ShardAssignment>,
    ) -> Result<(Self, ResumeReport)> {
        expected.validate()?;
        if let Some(a) = expected_assignment {
            ShardAssignment::new(a.shard_index, a.shard_count)?;
        }
        if partial.manifest != expected {
            return Err(SyncError::InvalidPartialState(
                "partial manifest does not match pinned manifest",
            ));
        }
        if partial.assignment != expected_assignment {
            return Err(SyncError::InvalidPartialState(
                "partial assignment does not match pinned assignment",
            ));
        }
        Self::resume(partial)
    }
}

/// Transport seam for the future network track. Implementations
/// fetch exactly the requested chunk indices; how (sockets, peers,
/// retries) is that track's problem, not this model's.
pub trait ChunkTransport {
    fn manifest(&self) -> SnapshotManifest;
    fn fetch(&mut self, indices: &[u32]) -> Result<Vec<SnapshotChunk>>;
    fn accounting(&self) -> BandwidthAccounting;
}

/// In-memory transport over a [`SnapshotSource`]. No network.
#[derive(Debug, Clone)]
pub struct InMemoryTransport {
    source: SnapshotSource,
    accounting: BandwidthAccounting,
}

impl InMemoryTransport {
    pub fn new(source: SnapshotSource) -> Self {
        Self {
            source,
            accounting: BandwidthAccounting::default(),
        }
    }
}

impl ChunkTransport for InMemoryTransport {
    fn manifest(&self) -> SnapshotManifest {
        self.source.manifest()
    }

    fn fetch(&mut self, indices: &[u32]) -> Result<Vec<SnapshotChunk>> {
        let chunks = self.source.chunks_for(indices)?;
        for chunk in &chunks {
            self.accounting.record_transfer(chunk);
        }
        Ok(chunks)
    }

    fn accounting(&self) -> BandwidthAccounting {
        self.accounting
    }
}

/// Outcome of one request/accept round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRoundReport {
    pub requested: usize,
    pub fetched: usize,
    pub stored: u32,
    pub duplicates: u32,
    pub rejected: u32,
    /// Bounded summary, never the full missing list per round.
    pub missing_count: usize,
    pub missing_ranges: Vec<(u32, u32)>,
    pub missing_ranges_truncated: bool,
    pub complete: bool,
}
pub const MAX_REPORT_MISSING_RANGES: usize = 1_024;

/// One sync round: request exactly the receiver's missing chunks,
/// accept whatever the transport returns (order/duplicates/
/// corruption handled by the receiver).
pub fn sync_round<T: ChunkTransport>(
    receiver: &mut SnapshotReceiver,
    transport: &mut T,
) -> Result<SyncRoundReport> {
    // Refuse a transport serving a different snapshot
    // before fetching anything. Chunk-level root checks would
    // reject its chunks one by one, but only after paying the
    // bandwidth; the manifest pin is known up front, so a wrong
    // source (stale/foreign snapshot) fails the round outright and
    // no chunk is accepted or counted.
    if transport.manifest() != receiver.manifest() {
        return Err(SyncError::InvalidManifest(
            "transport manifest does not match receiver manifest",
        ));
    }
    let requested = receiver.missing();
    let fetched = transport.fetch(&requested)?;
    if fetched.len() > requested.len() {
        return Err(SyncError::TransportOversized {
            requested: requested.len(),
            fetched: fetched.len(),
        });
    }
    let mut report = SyncRoundReport {
        requested: requested.len(),
        fetched: fetched.len(),
        stored: 0,
        duplicates: 0,
        rejected: 0,
        missing_count: 0,
        missing_ranges: Vec::new(),
        missing_ranges_truncated: false,
        complete: false,
    };
    for chunk in fetched {
        match receiver.accept(chunk) {
            Ok(AcceptOutcome::Stored { .. }) => report.stored += 1,
            Ok(AcceptOutcome::Duplicate { .. }) => report.duplicates += 1,
            Err(_) => report.rejected += 1,
        }
    }
    let ranges = receiver.missing_ranges();
    report.missing_count = ranges.iter().map(|(a, b)| (b - a) as usize).sum();
    report.missing_ranges_truncated = ranges.len() > MAX_REPORT_MISSING_RANGES;
    report.missing_ranges = ranges.into_iter().take(MAX_REPORT_MISSING_RANGES).collect();
    report.complete = receiver.is_complete();
    Ok(report)
}

/// Sync rounds until complete or `max_rounds` exhausted. Returns
/// every round's report (bounded missing summary per round);
/// incompleteness is visible in the last report's `missing_count`.
pub fn sync_until_complete<T: ChunkTransport>(
    receiver: &mut SnapshotReceiver,
    transport: &mut T,
    max_rounds: usize,
) -> Result<Vec<SyncRoundReport>> {
    let mut reports = Vec::new();
    for _ in 0..max_rounds.min(10_000) {
        if receiver.is_complete() {
            break;
        }
        let report = sync_round(receiver, transport)?;
        let progressed = report.stored > 0;
        reports.push(report);
        if !progressed {
            break; // No-progress round cannot loop forever
        }
    }
    Ok(reports)
}

// ---------------------------------------------------------------------------
// Partial-state codec (bounded, integrity-hashed; not authenticated)
// ---------------------------------------------------------------------------

/// Encode partial state for local storage across a restart. Format
/// (little-endian): magic, manifest, assignment flag/index/count,
/// accounting counters, stored chunks (index, proof, data), then a
/// domain-separated integrity hash over everything before it.
/// Checked encode: refuses states that would truncate
/// u32 length fields or exceed the partial-state cap.
/// Wire-carried accounting must be a state an honest receiver
/// could have exported. The partial codec's integrity hash is
/// unkeyed (anyone can recompute it), so without this a forged
/// partial state could carry impossible counters — e.g. more
/// duplicates/rejections than chunks ever transferred, or payload
/// bytes exceeding wire bytes — and decode would bless them.
/// Stored counters are not wire-carried (decode derives them from
/// the chunk list, and a resumed receiver legitimately exports
/// stored chunks with zero transfers), so only transfer/rejection
/// counters are checked. All inequalities are saturation-safe:
/// honest counters saturate independently but each wire increment
/// is at least the payload/duplicate increment it accompanies.
fn validate_wire_accounting(acc: &BandwidthAccounting) -> Result<()> {
    let transferred = acc.chunks_transferred;
    if acc.duplicate_chunks > transferred
        || acc.corrupt_rejected > transferred
        || acc.foreign_rejected > transferred
        || acc.not_assigned_rejected > transferred
        || acc.payload_bytes_transferred > acc.wire_bytes_transferred
        || acc.duplicate_wire_bytes > acc.wire_bytes_transferred
        || acc.wire_bytes_transferred < transferred.saturating_mul(CHUNK_WIRE_HEADER_BYTES)
        || acc.duplicate_wire_bytes < acc.duplicate_chunks.saturating_mul(CHUNK_WIRE_HEADER_BYTES)
    {
        return Err(SyncError::InvalidPartialState(
            "partial accounting counters inconsistent",
        ));
    }
    Ok(())
}

pub fn try_encode_partial(partial: &PartialState) -> Result<Vec<u8>> {
    partial.manifest.validate()?;
    validate_wire_accounting(&partial.accounting)?;
    // Refuse states decode_partial would reject, so a checked
    // encode always round-trips: invalid shard assignment and
    // duplicate chunk indices included.
    if let Some(a) = partial.assignment {
        ShardAssignment::new(a.shard_index, a.shard_count)
            .map_err(|_| SyncError::InvalidPartialState("invalid shard assignment"))?;
    }
    if partial.chunks.len() > partial.manifest.chunk_count as usize {
        return Err(SyncError::InvalidPartialState("too many partial chunks"));
    }
    let mut seen_indices = std::collections::BTreeSet::new();
    for chunk in &partial.chunks {
        if !seen_indices.insert(chunk.index) {
            return Err(SyncError::InvalidPartialState("duplicate chunk index"));
        }
    }
    for chunk in &partial.chunks {
        if chunk.data.len() > u32::MAX as usize
            || chunk.proof.len() > MAX_PROOF_STEPS
            || partial.manifest.expected_chunk_len(chunk.index) != Some(chunk.data.len())
        {
            return Err(SyncError::InvalidPartialState(
                "partial chunk length/index invalid",
            ));
        }
    }
    let encoded = encode_partial_unchecked(partial);
    if encoded.len() > MAX_PARTIAL_BYTES {
        return Err(SyncError::InvalidPartialState(
            "partial state exceeds max size",
        ));
    }
    Ok(encoded)
}

/// Legacy encoder: refuses (empty output) states that would
/// truncate length fields or exceed caps; prefer [`try_encode_partial`].
#[deprecated(note = "use try_encode_partial; legacy form returns empty on invalid state")]
pub fn encode_partial(partial: &PartialState) -> Vec<u8> {
    if partial.chunks.len() > MAX_CHUNKS as usize
        || partial
            .chunks
            .iter()
            .any(|c| c.data.len() > u32::MAX as usize || c.proof.len() > MAX_PROOF_STEPS)
    {
        return Vec::new();
    }
    let encoded = encode_partial_unchecked(partial);
    if encoded.len() > MAX_PARTIAL_BYTES {
        return Vec::new();
    }
    encoded
}
fn encode_partial_unchecked(partial: &PartialState) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PARTIAL_MAGIC);
    out.extend_from_slice(&partial.manifest.root_hash);
    out.extend_from_slice(&partial.manifest.content_hash);
    out.extend_from_slice(&partial.manifest.total_len.to_le_bytes());
    out.extend_from_slice(&partial.manifest.chunk_size.to_le_bytes());
    out.extend_from_slice(&partial.manifest.chunk_count.to_le_bytes());
    match partial.assignment {
        None => out.push(0),
        Some(a) => {
            out.push(1);
            out.extend_from_slice(&a.shard_index.to_le_bytes());
            out.extend_from_slice(&a.shard_count.to_le_bytes());
        }
    }
    let acc = &partial.accounting;
    for value in [
        acc.chunks_transferred,
        acc.payload_bytes_transferred,
        acc.wire_bytes_transferred,
        acc.duplicate_chunks,
        acc.duplicate_wire_bytes,
        acc.corrupt_rejected,
        acc.foreign_rejected,
        acc.not_assigned_rejected,
    ] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&(partial.chunks.len() as u32).to_le_bytes());
    for chunk in &partial.chunks {
        out.extend_from_slice(&chunk.index.to_le_bytes());
        out.extend_from_slice(&(chunk.proof.len() as u32).to_le_bytes());
        for step in &chunk.proof {
            out.push(step.sibling_is_left as u8);
            out.extend_from_slice(&step.sibling);
        }
        out.extend_from_slice(&(chunk.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&chunk.data);
    }
    let integrity = hash_domain(PARTIAL_DOMAIN, &[&out]);
    out.extend_from_slice(&integrity);
    out
}

/// Decode partial state, verifying magic, bounds, exact consumption,
/// and the integrity hash. Chunk contents are **not** trusted here;
/// [`SnapshotReceiver::resume`] re-verifies each against the root.
pub fn decode_partial(bytes: &[u8]) -> Result<PartialState> {
    if bytes.len() > MAX_PARTIAL_BYTES {
        return Err(SyncError::InvalidPartialState(
            "partial state exceeds max size",
        ));
    }
    if bytes.len() < 32 {
        return Err(SyncError::InvalidPartialState(
            "shorter than integrity hash",
        ));
    }
    let (payload, trailer) = bytes.split_at(bytes.len() - 32);
    if hash_domain(PARTIAL_DOMAIN, &[payload]) != trailer {
        return Err(SyncError::InvalidPartialState("integrity hash mismatch"));
    }
    let mut reader = Reader::new(payload);
    if reader.take(8)? != PARTIAL_MAGIC {
        return Err(SyncError::InvalidPartialState("bad magic"));
    }
    let manifest = SnapshotManifest {
        root_hash: reader.array32()?,
        content_hash: reader.array32()?,
        total_len: reader.u64()?,
        chunk_size: reader.u32()?,
        chunk_count: reader.u32()?,
    };
    manifest
        .validate()
        .map_err(|_| SyncError::InvalidPartialState("manifest out of bounds"))?;
    let assignment = match reader.u8()? {
        0 => None,
        1 => Some(
            ShardAssignment::new(reader.u32()?, reader.u32()?)
                .map_err(|_| SyncError::InvalidPartialState("invalid shard"))?,
        ),
        _ => return Err(SyncError::InvalidPartialState("bad assignment flag")),
    };
    let mut counters = [0u64; 8];
    for counter in &mut counters {
        *counter = reader.u64()?;
    }
    // The wire format carries only the eight transfer /
    // rejection counters. Stored counters are derived below from
    // the decoded chunk list instead of silently zeroed, so an
    // exported partial state round-trips exactly. Like every
    // counter here they remain untrusted until resume
    // re-verifies the chunks (and resume discards them anyway).
    let mut accounting = BandwidthAccounting {
        chunks_transferred: counters[0],
        payload_bytes_transferred: counters[1],
        wire_bytes_transferred: counters[2],
        chunks_stored: 0,
        payload_bytes_stored: 0,
        duplicate_chunks: counters[3],
        duplicate_wire_bytes: counters[4],
        corrupt_rejected: counters[5],
        foreign_rejected: counters[6],
        not_assigned_rejected: counters[7],
    };
    // Same consistency gate as try_encode_partial: a recomputed
    // (unkeyed) integrity trailer must not bless impossible
    // counters.
    validate_wire_accounting(&accounting)?;
    let stored = reader.u32()?;
    if stored > manifest.chunk_count {
        return Err(SyncError::InvalidPartialState(
            "stored chunks exceed manifest chunk_count",
        ));
    }
    let mut chunks = Vec::with_capacity(stored as usize);
    let mut seen_indices = std::collections::BTreeSet::new();
    for _ in 0..stored {
        let index = reader.u32()?;
        if index >= manifest.chunk_count {
            return Err(SyncError::InvalidPartialState("chunk index out of range"));
        }
        if !seen_indices.insert(index) {
            return Err(SyncError::InvalidPartialState("duplicate chunk index"));
        }
        let proof_len = reader.u32()? as usize;
        // Exact proof depth is enforced at accept/resume time, where
        // the proof is verified against the root; decode only bounds
        // it, so stored partial state stays inspectable.
        if proof_len > MAX_PROOF_STEPS {
            return Err(SyncError::InvalidPartialState("proof too long"));
        }
        let mut proof = Vec::with_capacity(proof_len);
        for _ in 0..proof_len {
            let side = reader.u8()?;
            if side > 1 {
                return Err(SyncError::InvalidPartialState("bad proof side byte"));
            }
            proof.push(ProofStep {
                sibling: reader.array32()?,
                sibling_is_left: side == 1,
            });
        }
        let data_len = reader.u32()? as usize;
        if Some(data_len) != manifest.expected_chunk_len(index) {
            return Err(SyncError::InvalidPartialState(
                "chunk length inconsistent with manifest",
            ));
        }
        let data = reader.take(data_len)?.to_vec();
        chunks.push(PartialChunk { index, proof, data });
    }
    if reader.remaining() != 0 {
        return Err(SyncError::InvalidPartialState("trailing bytes"));
    }
    accounting.chunks_stored = chunks.len() as u64;
    accounting.payload_bytes_stored = chunks.iter().map(|c| c.data.len() as u64).sum();
    Ok(PartialState {
        manifest,
        assignment,
        chunks,
        accounting,
    })
}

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
            .ok_or(SyncError::InvalidPartialState("truncated"))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4-byte slice"),
        ))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8-byte slice"),
        ))
    }
    fn array32(&mut self) -> Result<[u8; 32]> {
        Ok(self.take(32)?.try_into().expect("32-byte slice"))
    }
}

// ---------------------------------------------------------------------------
// Merkle tree over chunk leaves
// ---------------------------------------------------------------------------

fn chunk_leaf(manifest: &SnapshotManifest, index: u32, data: &[u8]) -> [u8; 32] {
    hash_domain(
        CHUNK_LEAF_DOMAIN,
        &[
            &index.to_le_bytes(),
            &manifest.chunk_count.to_le_bytes(),
            &manifest.total_len.to_le_bytes(),
            &manifest.chunk_size.to_le_bytes(),
            data,
        ],
    )
}

fn empty_root(manifest: &SnapshotManifest) -> [u8; 32] {
    hash_domain(
        EMPTY_ROOT_DOMAIN,
        &[
            &manifest.total_len.to_le_bytes(),
            &manifest.chunk_size.to_le_bytes(),
        ],
    )
}

fn build_levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    if leaves.is_empty() {
        return Vec::new();
    }
    let mut levels = vec![leaves.to_vec()];
    while levels.last().expect("non-empty").len() > 1 {
        let level = levels.last().expect("non-empty");
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(hash_domain(MERKLE_NODE_DOMAIN, &[&left, &right]));
        }
        levels.push(next);
    }
    levels
}

/// Exact Merkle proof depth for `chunk_count` leaves under the
/// duplicate-last-node padding in [`build_levels`]: 0 for a single
/// chunk, otherwise `ceil(log2(chunk_count))`.
fn expected_proof_depth(chunk_count: u32) -> usize {
    if chunk_count <= 1 {
        0
    } else {
        (32 - (chunk_count - 1).leading_zeros()) as usize
    }
}

/// Fold `leaf` up to `root`, binding each step's side to the
/// chunk's position: at level `l` the sibling is on the
/// left exactly when bit `l` of `index` is set. Without this, a
/// self-duplicated step (odd level, last node paired with itself)
/// accepted a flipped side bit — `H(x, x)` is side-insensitive —
/// so a malleated proof verified, stored, exported, and resumed.
/// The leaf already binds the index, so this was proof
/// malleability rather than a transplant; canonical proofs now
/// have exactly one accepted form per chunk.
fn verify_proof(leaf: [u8; 32], index: u32, proof: &[ProofStep], root: &[u8; 32]) -> bool {
    let mut node = leaf;
    for (level, step) in proof.iter().enumerate() {
        if level >= 32 || step.sibling_is_left != ((index >> level) & 1 == 1) {
            return false;
        }
        node = if step.sibling_is_left {
            hash_domain(MERKLE_NODE_DOMAIN, &[&step.sibling, &node])
        } else {
            hash_domain(MERKLE_NODE_DOMAIN, &[&node, &step.sibling])
        };
    }
    &node == root
}

use crate::hash::{Sha256, hash_domain};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;
    use std::collections::BTreeSet;

    fn sample_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + 7) % 251) as u8).collect()
    }

    #[test]
    fn sha256_matches_nist_abc_vector() {
        // Pins crate::hash to FIPS 180-4.
        let digest = sha256(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn full_sync_root_and_content_match() {
        let bytes = sample_bytes(10_000);
        let source = SnapshotSource::new(bytes.clone(), 1_024).unwrap();
        let manifest = source.manifest();
        assert_eq!(manifest.chunk_count, 10); // 9 full + 784-byte tail
        assert_eq!(manifest.expected_chunk_len(9), Some(784));

        let mut transport = InMemoryTransport::new(source);
        let mut receiver = SnapshotReceiver::new(manifest).unwrap();
        let reports = sync_until_complete(&mut receiver, &mut transport, 4).unwrap();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].complete);
        assert_eq!(reports[0].stored, 10);
        assert!(receiver.missing().is_empty());

        let assembled = receiver.assemble().unwrap();
        assert_eq!(assembled, bytes);
        assert_eq!(
            hash_domain(CONTENT_DOMAIN, &[&assembled]),
            manifest.content_hash
        );
        let coverage = receiver.coverage();
        assert_eq!(coverage.coverage_permille, 1_000);
        assert!(coverage.snapshot_complete);

        // Bandwidth: payload exact, wire = payload + header/proof.
        let acc = receiver.accounting();
        assert_eq!(acc.chunks_transferred, 10);
        assert_eq!(acc.payload_bytes_transferred, 10_000);
        assert_eq!(acc.payload_bytes_stored, 10_000);
        assert!(acc.wire_bytes_transferred > 10_000);
        assert_eq!(acc.duplicate_chunks, 0);
        assert_eq!(transport.accounting().chunks_transferred, 10);
        assert_eq!(
            transport.accounting().wire_bytes_transferred,
            acc.wire_bytes_transferred
        );
        let efficiency = acc.efficiency_permille().unwrap();
        assert!(efficiency < 1_000 && efficiency > 800, "{efficiency}");
    }

    #[test]
    fn out_of_order_and_duplicate_chunks() {
        let bytes = sample_bytes(5_000);
        let source = SnapshotSource::new(bytes.clone(), 1_000).unwrap();
        let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();

        // Reverse order, with chunk 2 delivered twice.
        for (step, index) in [4u32, 3, 2, 2, 1, 0].into_iter().enumerate() {
            let outcome = receiver.accept(source.chunk(index).unwrap()).unwrap();
            if step == 3 {
                // Second delivery of 2: duplicate, progress unchanged.
                assert_eq!(outcome, AcceptOutcome::Duplicate { index: 2 });
                assert_eq!(receiver.received_count(), 3);
            }
        }
        assert!(receiver.is_complete());
        assert_eq!(receiver.assemble().unwrap(), bytes);

        let acc = receiver.accounting();
        assert_eq!(acc.chunks_transferred, 6);
        assert_eq!(acc.chunks_stored, 5);
        assert_eq!(acc.payload_bytes_stored, 5_000);
        assert_eq!(acc.payload_bytes_transferred, 6_000);
        assert_eq!(acc.duplicate_chunks, 1);
        assert_eq!(
            acc.duplicate_wire_bytes,
            source.chunk(2).unwrap().wire_len()
        );
    }

    #[test]
    fn missing_list_then_resume_from_partial_state() {
        let bytes = sample_bytes(8_000);
        let source = SnapshotSource::new(bytes.clone(), 1_000).unwrap();
        let manifest = source.manifest();
        let mut receiver = SnapshotReceiver::new(manifest).unwrap();
        for index in [0u32, 1, 4, 7] {
            receiver.accept(source.chunk(index).unwrap()).unwrap();
        }
        assert_eq!(receiver.missing(), vec![2, 3, 5, 6]);
        assert_eq!(receiver.missing_ranges(), vec![(2, 4), (5, 7)]);
        assert_eq!(
            receiver.assemble().unwrap_err(),
            SyncError::Incomplete {
                missing: vec![2, 3, 5, 6]
            }
        );

        // Restart path: encode partial state, decode, resume. The
        // resumed receiver asks for exactly the same missing chunks.
        let encoded = try_encode_partial(&receiver.export_partial()).unwrap();
        let decoded = decode_partial(&encoded).unwrap();
        let (mut resumed, report) = SnapshotReceiver::resume(decoded).unwrap();
        assert_eq!(report.restored_chunks, 4);
        assert!(report.rejected_indices.is_empty());
        assert_eq!(resumed.missing(), vec![2, 3, 5, 6]);
        // Caller accounting is discarded on resume (forgeable);
        // stored counters are recomputed.
        assert_eq!(resumed.accounting().chunks_transferred, 0);
        assert_eq!(resumed.accounting().payload_bytes_stored, 4_000);

        let mut transport = InMemoryTransport::new(source);
        let reports = sync_until_complete(&mut resumed, &mut transport, 4).unwrap();
        assert_eq!(reports[0].requested, 4);
        assert!(reports[0].complete);
        assert_eq!(resumed.assemble().unwrap(), bytes);
    }

    #[test]
    fn corrupted_chunk_rejected_and_not_stored() {
        let bytes = sample_bytes(4_000);
        let source = SnapshotSource::new(bytes.clone(), 1_000).unwrap();
        let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();

        // Flip a payload byte: chunk hash no longer matches.
        let mut corrupt = source.chunk(1).unwrap();
        corrupt.data[0] ^= 0xff;
        assert_eq!(
            receiver.accept(corrupt).unwrap_err(),
            SyncError::CorruptChunk { index: 1 }
        );

        // Flip a byte AND recompute the chunk hash: the Merkle
        // proof against the manifest root still rejects it.
        let mut forged = source.chunk(2).unwrap();
        forged.data[0] ^= 0xff;
        forged.chunk_hash = chunk_leaf(&source.manifest(), 2, &forged.data);
        assert_eq!(
            receiver.accept(forged).unwrap_err(),
            SyncError::CorruptChunk { index: 2 }
        );

        // Tampered proof step.
        let mut bad_proof = source.chunk(3).unwrap();
        bad_proof.proof[0].sibling[0] ^= 0xff;
        assert_eq!(
            receiver.accept(bad_proof).unwrap_err(),
            SyncError::CorruptChunk { index: 3 }
        );

        assert_eq!(receiver.received_count(), 0);
        assert_eq!(receiver.missing(), vec![0, 1, 2, 3]);
        assert_eq!(receiver.accounting().corrupt_rejected, 3);
        assert_eq!(receiver.accounting().payload_bytes_stored, 0);

        // Clean re-request heals everything.
        let mut transport = InMemoryTransport::new(source);
        sync_until_complete(&mut receiver, &mut transport, 2).unwrap();
        assert_eq!(receiver.assemble().unwrap(), bytes);
    }

    #[test]
    fn shard_coverage_fraction_is_exact() {
        // 100 chunks of 100 bytes; 4 shards => exactly 25 each.
        let bytes = sample_bytes(10_000);
        let source = SnapshotSource::new(bytes.clone(), 100).unwrap();
        let manifest = source.manifest();
        assert_eq!(manifest.chunk_count, 100);

        // Partition is disjoint and complete.
        let mut union = BTreeSet::new();
        for shard in 0..4 {
            let assignment = ShardAssignment::new(shard, 4).unwrap();
            assert_eq!(assignment.assigned_count(&manifest), 25);
            let indices = assignment.assigned_indices(&manifest);
            assert_eq!(indices.len(), 25);
            for index in indices {
                assert!(union.insert(index), "chunk {index} in two shards");
            }
        }
        assert_eq!(union.len(), 100);

        // One operator syncs only its shard.
        let assignment = ShardAssignment::new(1, 4).unwrap();
        let mut receiver = SnapshotReceiver::for_shard(manifest, assignment).unwrap();
        let mut transport = InMemoryTransport::new(source.clone());
        let reports = sync_until_complete(&mut receiver, &mut transport, 2).unwrap();
        assert_eq!(reports[0].requested, 25);
        assert!(reports[0].complete);

        let coverage = receiver.coverage();
        assert_eq!(coverage.assigned_chunks, 25);
        assert_eq!(coverage.received_chunks, 25);
        assert_eq!(coverage.total_chunks, 100);
        assert_eq!(coverage.coverage_permille, 250); // exactly 1/4
        assert_eq!(coverage.received_bytes, 2_500);
        assert_eq!(coverage.assigned_bytes, 2_500);
        assert_eq!(coverage.total_bytes, 10_000);
        assert!(coverage.assigned_complete);
        assert!(!coverage.snapshot_complete);

        // Shard payload is exactly the assigned slices, ascending.
        let shard = receiver.assemble_shard().unwrap();
        assert_eq!(shard.len(), 25);
        for (index, data) in &shard {
            assert!(assignment.contains(&manifest, *index));
            let start = *index as usize * 100;
            assert_eq!(data, &bytes[start..start + 100]);
        }
        // But a shard never assembles the snapshot.
        assert_eq!(
            receiver.assemble().unwrap_err(),
            SyncError::PartialShard {
                assigned: 25,
                total: 100
            }
        );

        // A chunk outside the shard is refused, not stored.
        let foreign_index = (0..100)
            .find(|&i| !assignment.contains(&manifest, i))
            .unwrap();
        assert_eq!(
            receiver
                .accept(source.chunk(foreign_index).unwrap())
                .unwrap_err(),
            SyncError::NotAssigned {
                index: foreign_index
            }
        );
        assert_eq!(receiver.accounting().not_assigned_rejected, 1);
        assert_eq!(receiver.coverage().coverage_permille, 250);
    }

    #[test]
    fn uneven_shard_counts_differ_by_at_most_one() {
        // 10 chunks, 3 shards => counts are 4/3/3 in some rotation.
        let source = SnapshotSource::new(sample_bytes(1_000), 100).unwrap();
        let manifest = source.manifest();
        let mut counts: Vec<u32> = (0..3)
            .map(|s| {
                ShardAssignment::new(s, 3)
                    .unwrap()
                    .assigned_count(&manifest)
            })
            .collect();
        counts.sort_unstable();
        assert_eq!(counts, vec![3, 3, 4]);
        assert_eq!(counts.iter().sum::<u32>(), 10);
        // assigned_count agrees with the enumerated indices.
        for s in 0..3 {
            let a = ShardAssignment::new(s, 3).unwrap();
            assert_eq!(
                a.assigned_count(&manifest) as usize,
                a.assigned_indices(&manifest).len()
            );
        }
    }

    #[test]
    fn foreign_oversize_and_bounds_are_rejected() {
        let source_a = SnapshotSource::new(sample_bytes(2_000), 1_000).unwrap();
        let source_b = SnapshotSource::new(sample_bytes(3_000), 1_000).unwrap();
        let mut receiver = SnapshotReceiver::new(source_a.manifest()).unwrap();

        // Chunk from a different snapshot.
        assert_eq!(
            receiver.accept(source_b.chunk(0).unwrap()).unwrap_err(),
            SyncError::ForeignChunk { index: 0 }
        );
        assert_eq!(receiver.accounting().foreign_rejected, 1);

        // Oversize payload for the index: rejected on length,
        // before hashing.
        let mut oversize = source_a.chunk(0).unwrap();
        oversize.data.push(0);
        assert_eq!(
            receiver.accept(oversize).unwrap_err(),
            SyncError::WrongChunkLength {
                index: 0,
                expected: 1_000,
                actual: 1_001
            }
        );

        // Construction bounds.
        assert_eq!(
            SnapshotSource::new(vec![1], 0).unwrap_err(),
            SyncError::InvalidChunkSize(0)
        );
        assert!(matches!(
            SnapshotSource::new(vec![1], MAX_CHUNK_BYTES + 1),
            Err(SyncError::InvalidChunkSize(_))
        ));
        assert!(ShardAssignment::new(0, 0).is_err());
        assert!(ShardAssignment::new(4, 4).is_err());

        // Inconsistent manifest rejected before allocation.
        let mut bad = source_a.manifest();
        bad.chunk_count = 99;
        assert!(matches!(
            SnapshotReceiver::new(bad),
            Err(SyncError::InvalidManifest(_))
        ));
        let mut bad = source_a.manifest();
        bad.chunk_size = 0;
        assert!(SnapshotReceiver::new(bad).is_err());
    }

    #[test]
    fn empty_snapshot_syncs_with_zero_chunks() {
        let source = SnapshotSource::new(Vec::new(), DEFAULT_CHUNK_BYTES).unwrap();
        let manifest = source.manifest();
        assert_eq!(manifest.chunk_count, 0);
        let receiver = SnapshotReceiver::new(manifest).unwrap();
        assert!(receiver.is_complete());
        assert!(receiver.missing().is_empty());
        assert_eq!(receiver.assemble().unwrap(), Vec::<u8>::new());
        assert_eq!(receiver.coverage().coverage_permille, 1_000);
        assert_eq!(receiver.accounting().efficiency_permille(), None);
    }

    #[test]
    fn resume_drops_corrupt_local_chunks() {
        let bytes = sample_bytes(3_000);
        let source = SnapshotSource::new(bytes, 1_000).unwrap();
        let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();
        for index in 0..3 {
            receiver.accept(source.chunk(index).unwrap()).unwrap();
        }
        // Corrupt one chunk in local storage, then resume: it is
        // dropped and missing again, the rest restore.
        let mut partial = receiver.export_partial();
        partial.chunks[1].data[0] ^= 0xff;
        let (resumed, report) = SnapshotReceiver::resume(partial).unwrap();
        assert_eq!(report.restored_chunks, 2);
        assert_eq!(report.rejected_indices, vec![1]);
        assert_eq!(resumed.missing(), vec![1]);

        // Tampered partial codec bytes fail the integrity hash.
        let mut encoded = try_encode_partial(&receiver.export_partial()).unwrap();
        encoded[20] ^= 0xff;
        assert!(matches!(
            decode_partial(&encoded),
            Err(SyncError::InvalidPartialState(_))
        ));
        assert!(decode_partial(&[]).is_err());
        assert!(decode_partial(&encoded[..encoded.len() / 2]).is_err());
    }

    #[test]
    fn shard_partial_state_roundtrips() {
        let bytes = sample_bytes(10_000);
        let source = SnapshotSource::new(bytes, 100).unwrap();
        let assignment = ShardAssignment::new(2, 5).unwrap();
        let mut receiver = SnapshotReceiver::for_shard(source.manifest(), assignment).unwrap();
        for chunk in source.chunks_for_shard(assignment).into_iter().take(7) {
            receiver.accept(chunk).unwrap();
        }
        assert_eq!(receiver.assigned_count(), 20);
        assert_eq!(receiver.missing().len(), 13);

        let decoded =
            decode_partial(&try_encode_partial(&receiver.export_partial()).unwrap()).unwrap();
        let (mut resumed, report) = SnapshotReceiver::resume(decoded).unwrap();
        assert_eq!(report.restored_chunks, 7);
        assert_eq!(resumed.assignment(), Some(assignment));
        assert_eq!(resumed.missing(), receiver.missing());

        let mut transport = InMemoryTransport::new(source);
        sync_until_complete(&mut resumed, &mut transport, 2).unwrap();
        assert_eq!(resumed.coverage().coverage_permille, 200); // 20/100
        assert_eq!(resumed.assemble_shard().unwrap().len(), 20);
    }
}
