//! Devnet repair *service state machine*: request tracking, peer
//! selection, throttling, and orphan resolution (local model).
//!
//! Scope, exactly: a bounded, deterministic, in-memory model of the
//! client side of Solana repair a validator drives between "shreds
//! are missing" and "repair requests leave", plus a small inbound
//! serve gate. Concretely:
//!
//! * a peer registry (identity, stake, repair endpoint, shred
//!   version, liveness) with per-peer success/latency statistics;
//! * a want set for the four signed-header repair kinds
//!   (`WindowIndex` 8, `HighestWindowIndex` 9, `Orphan` 10,
//!   `AncestorHashes` 11 — discriminants mirror `canonical_net`;
//!   encoding and signing a request is that module's job);
//! * single-flight outstanding tracking keyed by nonce, with
//!   deadlines, timeout expiry, bounded attempts, and deterministic
//!   exponential backoff with hash jitter;
//! * (Verified Turbine, repair side): FEC-aware deficit
//!   planning ([`plan_fec_repair`] /
//!   [`RepairService::apply_fec_observation`]: a 32+32 set with
//!   >= 32 verified leaves is recoverable locally and its wants
//!   > are cancelled, otherwise only the deficit is wanted and
//!   > surplus wants are cancelled), opt-in hedged repair
//!   > (`hedge_fanout` > 1: a High/Critical `WindowIndex` want
//!   > still unanswered after `hedge_after_ms` is re-asked of a
//!   > *distinct* peer, bucket-charged like any dispatch, same
//!   > attempt number, first verified answer wins and cancels
//!   > the losers), and a verified-response gate
//!   > ([`RepairService::on_verified_shred_response`]: leader
//!   > signature + Merkle proof + chained root + shred version +
//!   > FEC-set binding must all check out, and a coding shred
//!   > never fulfils a data want);
//! * peer selection by an integer score (success EWMA, stake
//!   bucket, latency EWMA, outstanding load, rendezvous tie-break),
//!   excluding cooling-down, stale, version-mismatched, endpointless,
//!   or saturated peers, and avoiding the previous peer on a retry
//!   when any alternative exists;
//! * throttling by a global token bucket *and* a per-peer token
//!   bucket (both must pass before either is charged), plus global
//!   and per-peer outstanding caps;
//! * orphan resolution: parent links learned from shred headers or
//!   orphan responses are chained toward the root, connected orphan
//!   wants resolve, and the remaining gap is automatically wanted;
//! * ancestor-hash recording with atomic conflict detection (a peer
//!   contradicting a recorded hash is penalised, never overwritten);
//! * an inbound serve gate (global + per-peer rate limit, duplicate
//!   suppression window) so serving repair cannot be used to
//!   amplify traffic;
//! * Bounds: slot horizon vs root/observed tip, burst/rate
//!   ratio cap, per-request invalid-response budget (expected peer
//!   only), optional secret-mixed non-sequential nonces with a
//!   replay tombstone window, size-weighted serve costs, and a
//!   shared bucket for unauthenticated serve requests (see
//!   `check_serve_authenticated`);
//! * Bounds: `tick` and orphan resolution do not rescan
//!   every peer/want when no dispatch/resolution is possible, a
//!   repeat provisional extent report backs off instead of
//!   ping-ponging, unauthenticated serve is capped to a quarter
//!   of the global serve budget so it cannot starve authenticated
//!   peers, a not-have probe from a new peer pins no serve-table
//!   entry, and extent-state eviction retains near-root slots;
//! * Bounds: a not-have probe pins no stalest-heap entry
//!   either (rotating ids cannot grow the heap unboundedly), a
//!   tick that cannot dispatch counts outcomes without sorting
//!   every want, and peer selection scans only the tick's
//!   eligible census, not every registered peer per dispatch;
//! * Local blockstore model ([`LocalBlockstore`]): bounded
//!   in-memory ground truth for slot parents, block hashes,
//!   held shred indices, and known slot extents. Wants are
//!   derived from it ([`RepairService::sync_wants_from_blockstore`]:
//!   missing indices, unknown parent, unknown extent; held or
//!   rooted data is never wanted and stale wants for held data
//!   are cancelled), the serve gate's `have` is read from it
//!   ([`RepairService::check_serve_from_blockstore`]), and the
//!   checked response entry points
//!   ([`RepairService::on_orphan_response_checked`],
//!   [`RepairService::on_ancestor_hashes_response_checked`],
//!   [`RepairService::on_shred_response_checked`]) reject a
//!   response contradicting local ground truth instead of
//!   letting the first writer poison recorded ancestry. Where
//!   the blockstore knows nothing, the unchecked semantics
//!   still apply: a first orphan/ancestor writer is recorded
//!   and only later contradictions are caught, so local truth
//!   must be seeded from replay/snapshot, never from repair
//!   responses themselves.
//! * Bounds: an orphan chain whose head link cannot be
//!   retained under parent-table capacity pressure is reported
//!   as an un-wanted gap instead of auto-re-wanting itself with
//!   a fresh attempt budget (fulfil/credit/re-want loop), and
//!   blockstore sync batch intake evicts through a pre-sorted
//!   victim queue instead of rescanning the want set per
//!   missing index (O(missing x wants) CPU in one call).
//!
//! What this is **not**: no socket, no UDP/QUIC transport, no peer
//! contact, no request signing, no shred validation, no keys, no
//! funds, no mainnet. Peer selection here is a deterministic scoring
//! model, **not** Agave's repair peer selection; byte-exact
//! compatibility needs differential proof against a pinned reference
//! client (see `docs/ARCHITECTURE.md`). A fulfilled want
//! means "a response matching (peer, nonce, key) was presented by
//! the caller"; whether the shred bytes are valid is the caller's
//! job (`net_runtime::parse_canonical_shred` + leader-signature
//! verification), so fulfilment here is never finality and never
//! (the verified entry points take that verification as
//! explicit evidence and refuse to fulfil without it, but the
//! evidence flags are still caller-asserted: this module holds
//! no keys and verifies no signature itself), never
//! proof that replayable block bytes exist. The coordinator owns
//! transport: [`RepairService::tick`] hands back dispatches to send,
//! and response methods take what transport received.
//!
//! Time is a caller-supplied logical millisecond clock, clamped to
//! be monotonic; regressions are counted, never trusted. Every
//! collection is capped by [`RepairConfig`] hard caps, every counter
//! saturates, and no input can panic this module. This file is
//! std-only and self-contained so it compiles via `#[path]`
//! inclusion until the coordinator registers it in `lib.rs`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Honest scope label for anything built on this module.
pub const REPAIR_SERVICE_LABEL: &str = "repair service state-machine model only: \
    want tracking, peer-selection scoring, token-bucket throttling, orphan/ancestor \
    resolution, inbound serve gate, local blockstore model; no socket, no peer contacted, \
    nothing sent or served, peer selection is a model not Agave behaviour, fulfilment is \
    caller-asserted response matching not shred validity or finality, no keys, no funds, \
    no mainnet";

/// What remains unproven after this module's local tests.
/// Nothing here is live proof: no Devnet peer has been contacted
/// through this code, no repair request has been sent or answered
/// over UDP/QUIC, the blockstore model holds no shred bytes and
/// is not a real (RocksDB) blockstore, and peer selection has no
/// differential proof against Agave/Firedancer. Join/vote/block
/// production remain separate, unproven steps.
pub const REPAIR_LIVE_PROOF_REMAINDER: &str = "live-proof remainder: no live Devnet peer \
    contacted, no UDP/QUIC repair request sent or response received, no real blockstore \
    or shred bytes stored/served, no Agave/Firedancer differential proof of peer selection \
    or wire behaviour, no Devnet join/vote/block-production proof; local model tests only";

/// Peer identity (validator identity public key bytes; never a
/// secret — this module holds no keys).
pub type PeerId = [u8; 32];

/// SIMD-0504 proposal constant (mirrors `net_runtime` /
/// `shred_ingest`; duplicated so this module stays self-contained).
pub const MAX_SHREDS_PER_SLOT: u32 = 32_768;
/// Orphan repair response cap (`MAX_ORPHAN_REPAIR_RESPONSES` in
/// `canonical_net`).
pub const MAX_ORPHAN_RESPONSES: usize = 10;
/// Ancestor-hashes response cap (`MAX_ANCESTOR_RESPONSES` in
/// `canonical_net`).
pub const MAX_ANCESTOR_RESPONSES: usize = 30;

// Hard caps: config values above these are rejected, so memory use
// is bounded no matter what a caller (or adversary driving a
// caller) asks for.
pub const HARD_MAX_PEERS: usize = 4_096;
pub const HARD_MAX_WANTS: usize = 65_536;
pub const HARD_MAX_OUTSTANDING: usize = 65_536;
pub const HARD_MAX_KNOWN_PARENTS: usize = 262_144;
pub const HARD_MAX_ANCESTOR_HASHES: usize = 262_144;
pub const HARD_MAX_ATTEMPTS: u32 = 32;
pub const HARD_MAX_DISPATCH_PER_TICK: usize = 8_192;
/// Hard cap on the parent-chain walk when resolving orphans.
pub const HARD_MAX_CHAIN_WALK: usize = 262_144;
pub const HARD_MAX_HIGHEST_KNOWN: usize = 65_536;
pub const HARD_MAX_RATE_PER_SEC: u32 = 100_000;
pub const HARD_MAX_TIMEOUT_MS: u64 = 600_000;
/// Malformed/mismatched responses tolerated per
/// outstanding request before it is terminated and requeued
/// with backoff. Only responses from the *expected* peer count:
/// wrong-peer/unknown-nonce spam is unattributable (spoofable)
/// and must not let an attacker kill a victim's request.
pub const MAX_INVALID_RESPONSES_PER_REQUEST: u32 = 8;
/// Recently issued nonces remembered so a nonce is
/// never reissued inside this window (replay of an old response
/// cannot match a later request by nonce reuse).
pub const HARD_MAX_RECENT_NONCES: usize = 65_536;
/// Hard cap on per-peer serve dedup entries.
pub const HARD_MAX_SERVE_DEDUP: usize = 8_192;
/// Absolute slot sanity bound (2^48 slots is ~3.5M
/// years at 400 ms/slot); anything beyond is not a real slot.
pub const MAX_REPAIR_SLOT: u64 = 1 << 48;
/// Once a root/tip is known, wants/serve/parent notes
/// more than this many slots ahead of it are rejected
/// (~77 days at 400 ms/slot: generous catch-up, no u64::MAX).
pub const MAX_SLOT_AHEAD: u64 = 16_777_216;
/// Serve cost classes (tokens), proportional to the
/// largest response each kind can trigger: one shred = 1,
/// orphan chain (<=10 pairs) = 4, ancestor hashes (<=30) = 8.
/// A bucket whose burst is below a class cost can never serve
/// that class (fail-closed); size bursts >= 8 to serve all.
/// Fixed 32+32 FEC set shape (mirrors `net_runtime`
/// `FEC_DATA_SHREDS` / `FEC_CODING_SHREDS`, SIMD-0317/0504).
/// Any 32 distinct verified leaves of the 64 recover the set,
/// so repair only ever needs the deficit below 32.
pub const FEC_DATA_SHREDS: u32 = 32;
pub const FEC_CODING_SHREDS: u32 = 32;
pub const FEC_SET_LEAVES: u32 = FEC_DATA_SHREDS + FEC_CODING_SHREDS;
/// Hard cap on parallel (hedged) requests for one want.
/// Hedging trades bandwidth for tail latency; the cap plus the
/// bucket charges are the anti-amplification bound.
pub const HARD_MAX_HEDGE_FANOUT: u32 = 4;
pub const SERVE_COST_SHRED: u64 = 1;
pub const SERVE_COST_ORPHAN: u64 = 4;
pub const SERVE_COST_ANCESTOR: u64 = 8;

/// Token cost of serving `key` (anti-amplification weighting).
/// The same weighting charges outbound dispatch buckets, so
/// requesting an orphan/ancestor response (the large replies)
/// cannot be bought at single-shred price in either direction.
pub fn serve_cost(key: &RepairKey) -> u64 {
    match key {
        RepairKey::AncestorHashes { .. } => SERVE_COST_ANCESTOR,
        RepairKey::Orphan { .. } => SERVE_COST_ORPHAN,
        _ => SERVE_COST_SHRED,
    }
}

/// Outbound dispatch token cost of `key`; identical weighting to
/// [`serve_cost`] (response-size proportional).
pub fn request_cost(key: &RepairKey) -> u64 {
    serve_cost(key)
}

/// Bounded service configuration. [`RepairService::new`] rejects
/// zero or over-hard-cap values instead of silently clamping, so a
/// misconfiguration is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairConfig {
    /// Max registered repair peers.
    pub max_peers: usize,
    /// Max wants tracked at once.
    pub max_wants: usize,
    /// Max repair requests outstanding at once, all peers.
    pub max_outstanding: usize,
    /// Max repair requests outstanding to one peer.
    pub max_outstanding_per_peer: usize,
    /// Max parent links retained for orphan resolution.
    pub max_known_parents: usize,
    /// Max ancestor hashes retained.
    pub max_ancestor_hashes: usize,
    /// Max dispatches one `tick` may emit.
    pub max_dispatch_per_tick: usize,
    /// Global outbound repair rate limit (requests/second).
    pub global_requests_per_sec: u32,
    /// Global outbound token-bucket burst capacity.
    pub global_burst: u32,
    /// Per-peer outbound repair rate limit (requests/second).
    pub per_peer_requests_per_sec: u32,
    /// Per-peer outbound token-bucket burst capacity.
    pub per_peer_burst: u32,
    /// Milliseconds before an unanswered request times out.
    pub request_timeout_ms: u64,
    /// Dispatch attempts per want before it is abandoned.
    pub max_attempts: u32,
    /// First retry backoff; doubles per attempt up to the cap,
    /// plus deterministic jitter of up to a quarter.
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    /// Consecutive timeouts that put a peer into cooldown.
    pub cooldown_after_timeouts: u32,
    /// First cooldown length; doubles per consecutive cooldown
    /// episode up to `max_cooldown_ms`. A fulfilment resets it.
    pub base_cooldown_ms: u64,
    pub max_cooldown_ms: u64,
    /// Peers not seen for this long are ineligible for selection
    /// (0 disables the staleness check).
    pub peer_stale_ms: u64,
    /// Our shred version. Peers advertising a different non-zero
    /// version are ineligible; 0 means "accept any version".
    pub shred_version: u16,
    /// If true, zero-stake peers are ineligible for selection.
    pub require_stake: bool,
    /// Root slot at construction (wants at/below it are refused).
    pub root_slot: u64,
    /// Inbound serve gate: global serve rate (responses/second).
    pub serve_global_per_sec: u32,
    pub serve_global_burst: u32,
    /// Inbound serve gate: per-peer serve rate.
    pub serve_per_peer_per_sec: u32,
    pub serve_per_peer_burst: u32,
    /// Inbound duplicate-suppression window: the same (peer, key)
    /// served again within this window is denied (0 disables).
    pub serve_dedup_ms: u64,
    /// Max distinct inbound peers tracked by the serve gate.
    pub max_serve_peers: usize,
    /// Max per-slot extent hints retained.
    pub max_highest_known: usize,
    /// Allow loopback/private peer endpoints (local clusters
    /// only). Default false: gossip-advertised private
    /// endpoints must not steer repair dispatches inward.
    pub allow_non_public_endpoints: bool,
    /// Parallel requests allowed for one High/Critical
    /// `WindowIndex` want. 1 (default) is the historical
    /// single-flight behaviour; > 1 enables hedged repair to
    /// distinct peers, capped by [`HARD_MAX_HEDGE_FANOUT`].
    /// Orphan/ancestor wants are never hedged (their responses
    /// are the large ones; hedging them is amplification).
    pub hedge_fanout: u32,
    /// Age of the earliest outstanding request for a want
    /// before a hedge may be dispatched. Must be non-zero and
    /// below `request_timeout_ms` when `hedge_fanout > 1`.
    pub hedge_after_ms: u64,
}

impl Default for RepairConfig {
    fn default() -> Self {
        Self {
            max_peers: 256,
            max_wants: 8_192,
            max_outstanding: 1_024,
            max_outstanding_per_peer: 32,
            max_known_parents: 16_384,
            max_ancestor_hashes: 8_192,
            max_dispatch_per_tick: 256,
            global_requests_per_sec: 200,
            global_burst: 400,
            per_peer_requests_per_sec: 20,
            per_peer_burst: 40,
            request_timeout_ms: 2_000,
            max_attempts: 8,
            base_backoff_ms: 500,
            max_backoff_ms: 30_000,
            cooldown_after_timeouts: 3,
            base_cooldown_ms: 10_000,
            max_cooldown_ms: 300_000,
            peer_stale_ms: 120_000,
            shred_version: 0,
            require_stake: false,
            root_slot: 0,
            serve_global_per_sec: 200,
            serve_global_burst: 400,
            serve_per_peer_per_sec: 20,
            serve_per_peer_burst: 40,
            serve_dedup_ms: 1_000,
            max_serve_peers: 1_024,
            max_highest_known: 8_192,
            allow_non_public_endpoints: false,
            hedge_fanout: 1,
            hedge_after_ms: 250,
        }
    }
}

/// Why a [`RepairConfig`] was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairConfigError {
    Zero(&'static str),
    OverHardCap {
        field: &'static str,
        value: usize,
        cap: usize,
    },
    Inconsistent(&'static str),
}

impl fmt::Display for RepairConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Zero(field) => write!(f, "repair config field {field} must be non-zero"),
            Self::OverHardCap { field, value, cap } => {
                write!(
                    f,
                    "repair config field {field}={value} exceeds hard cap {cap}"
                )
            }
            Self::Inconsistent(why) => write!(f, "repair config inconsistent: {why}"),
        }
    }
}

impl std::error::Error for RepairConfigError {}

impl RepairConfig {
    pub fn validate(&self) -> Result<(), RepairConfigError> {
        use RepairConfigError::{Inconsistent, OverHardCap, Zero};
        let caps: [(&'static str, usize, usize); 9] = [
            ("max_peers", self.max_peers, HARD_MAX_PEERS),
            ("max_wants", self.max_wants, HARD_MAX_WANTS),
            (
                "max_outstanding",
                self.max_outstanding,
                HARD_MAX_OUTSTANDING,
            ),
            (
                "max_outstanding_per_peer",
                self.max_outstanding_per_peer,
                HARD_MAX_OUTSTANDING,
            ),
            (
                "max_known_parents",
                self.max_known_parents,
                HARD_MAX_KNOWN_PARENTS,
            ),
            (
                "max_ancestor_hashes",
                self.max_ancestor_hashes,
                HARD_MAX_ANCESTOR_HASHES,
            ),
            (
                "max_dispatch_per_tick",
                self.max_dispatch_per_tick,
                HARD_MAX_DISPATCH_PER_TICK,
            ),
            ("max_serve_peers", self.max_serve_peers, HARD_MAX_PEERS),
            (
                "max_highest_known",
                self.max_highest_known,
                HARD_MAX_HIGHEST_KNOWN,
            ),
        ];
        for (field, value, cap) in caps {
            if value == 0 {
                return Err(Zero(field));
            }
            if value > cap {
                return Err(OverHardCap { field, value, cap });
            }
        }
        if self.root_slot >= MAX_REPAIR_SLOT {
            return Err(Inconsistent("root_slot beyond repair slot bound"));
        }
        if self.max_outstanding_per_peer > self.max_outstanding {
            return Err(Inconsistent("max_outstanding_per_peer > max_outstanding"));
        }
        if self.global_requests_per_sec == 0 || self.global_burst == 0 {
            return Err(Zero("global rate/burst"));
        }
        if self.per_peer_requests_per_sec == 0 || self.per_peer_burst == 0 {
            return Err(Zero("per-peer rate/burst"));
        }
        if self.serve_global_per_sec == 0 || self.serve_global_burst == 0 {
            return Err(Zero("serve global rate/burst"));
        }
        if self.serve_per_peer_per_sec == 0 || self.serve_per_peer_burst == 0 {
            return Err(Zero("serve per-peer rate/burst"));
        }
        if self.request_timeout_ms == 0 {
            return Err(Zero("request_timeout_ms"));
        }
        if self.max_attempts == 0 {
            return Err(Zero("max_attempts"));
        }
        if self.max_attempts > HARD_MAX_ATTEMPTS {
            return Err(OverHardCap {
                field: "max_attempts",
                value: self.max_attempts as usize,
                cap: HARD_MAX_ATTEMPTS as usize,
            });
        }
        if self.base_backoff_ms == 0 {
            return Err(Zero("base_backoff_ms"));
        }
        if self.max_backoff_ms < self.base_backoff_ms {
            return Err(Inconsistent("max_backoff_ms < base_backoff_ms"));
        }
        if self.cooldown_after_timeouts == 0 {
            return Err(Zero("cooldown_after_timeouts"));
        }
        if self.base_cooldown_ms == 0 {
            return Err(Zero("base_cooldown_ms"));
        }
        if self.max_cooldown_ms < self.base_cooldown_ms {
            return Err(Inconsistent("max_cooldown_ms < base_cooldown_ms"));
        }
        // Rates/bursts/timeouts cannot disable throttling
        // or strand wants in near-infinite backoff/cooldown.
        for (field, value) in [
            ("global_requests_per_sec", self.global_requests_per_sec),
            ("global_burst", self.global_burst),
            ("per_peer_requests_per_sec", self.per_peer_requests_per_sec),
            ("per_peer_burst", self.per_peer_burst),
            ("serve_global_per_sec", self.serve_global_per_sec),
            ("serve_global_burst", self.serve_global_burst),
            ("serve_per_peer_per_sec", self.serve_per_peer_per_sec),
            ("serve_per_peer_burst", self.serve_per_peer_burst),
        ] {
            if value > HARD_MAX_RATE_PER_SEC {
                return Err(OverHardCap {
                    field,
                    value: value as usize,
                    cap: HARD_MAX_RATE_PER_SEC as usize,
                });
            }
        }
        // Burst may not dwarf the sustained rate, or a
        // 1/s limit with a 100k burst is an amplification window.
        for (field, rate, burst) in [
            (
                "global_burst",
                self.global_requests_per_sec,
                self.global_burst,
            ),
            (
                "per_peer_burst",
                self.per_peer_requests_per_sec,
                self.per_peer_burst,
            ),
            (
                "serve_global_burst",
                self.serve_global_per_sec,
                self.serve_global_burst,
            ),
            (
                "serve_per_peer_burst",
                self.serve_per_peer_per_sec,
                self.serve_per_peer_burst,
            ),
        ] {
            if burst > rate.saturating_mul(60).max(64) {
                return Err(Inconsistent(
                    "burst exceeds 60x sustained rate (min allowance 64)",
                ));
            }
            let _ = field;
        }
        if self.hedge_fanout == 0 {
            return Err(Zero("hedge_fanout"));
        }
        if self.hedge_fanout > HARD_MAX_HEDGE_FANOUT {
            return Err(OverHardCap {
                field: "hedge_fanout",
                value: self.hedge_fanout as usize,
                cap: HARD_MAX_HEDGE_FANOUT as usize,
            });
        }
        if self.hedge_fanout > 1
            && (self.hedge_after_ms == 0 || self.hedge_after_ms >= self.request_timeout_ms)
        {
            return Err(Inconsistent(
                "hedge_after_ms must be non-zero and below request_timeout_ms when hedging",
            ));
        }
        for (field, value) in [
            ("hedge_after_ms", self.hedge_after_ms),
            ("request_timeout_ms", self.request_timeout_ms),
            ("base_backoff_ms", self.base_backoff_ms),
            ("max_backoff_ms", self.max_backoff_ms),
            ("base_cooldown_ms", self.base_cooldown_ms),
            ("max_cooldown_ms", self.max_cooldown_ms),
            ("serve_dedup_ms", self.serve_dedup_ms),
        ] {
            if value > HARD_MAX_TIMEOUT_MS {
                return Err(OverHardCap {
                    field,
                    value: usize::try_from(value).unwrap_or(usize::MAX),
                    cap: HARD_MAX_TIMEOUT_MS as usize,
                });
            }
        }
        Ok(())
    }
}

/// One repair request identity. Mirrors the signed-header repair
/// kinds in `canonical_net` (WindowIndex 8, HighestWindowIndex 9,
/// Orphan 10, AncestorHashes 11); encoding/signing is that module's
/// job, tracking/selection/throttling is this one's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RepairKey {
    /// One specific shred: slot + shred index.
    WindowIndex { slot: u64, index: u32 },
    /// The highest shred index the peer holds for a slot (extent
    /// discovery before per-index repair).
    HighestWindowIndex { slot: u64 },
    /// Ancestor chain for an orphan slot (parent unknown).
    Orphan { slot: u64 },
    /// Ancestor slot hashes for fork/ancestry comparison.
    AncestorHashes { slot: u64 },
}

impl RepairKey {
    pub fn slot(&self) -> u64 {
        match *self {
            Self::WindowIndex { slot, .. }
            | Self::HighestWindowIndex { slot }
            | Self::Orphan { slot }
            | Self::AncestorHashes { slot } => slot,
        }
    }

    /// Canonical repair discriminant (see `canonical_net`).
    pub fn discriminant(&self) -> u32 {
        match self {
            Self::WindowIndex { .. } => 8,
            Self::HighestWindowIndex { .. } => 9,
            Self::Orphan { .. } => 10,
            Self::AncestorHashes { .. } => 11,
        }
    }

    fn is_valid(&self) -> bool {
        match *self {
            Self::WindowIndex { index, .. } => index < MAX_SHREDS_PER_SLOT,
            _ => true,
        }
    }
}

/// Scheduling priority of a want. Higher dispatches first; ties
/// break by slot ascending, then enqueue time, then key, so the
/// dispatch order is fully deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    Low = 0,
    Normal = 1,
    High = 2,
    Critical = 3,
}

/// Caller's verified-leaf census of one FEC set. Bit
/// `leaf` of `verified_leaf_mask` is set only for a leaf the
/// caller has verified (leader signature + Merkle proof):
/// leaves 0..32 are data shreds `fec_set_index + leaf`, leaves
/// 32..64 are coding shreds at position `leaf - 32`. Unverified
/// leaves must not be counted: counting them would declare a
/// set recoverable on an attacker's word and cancel real repair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecSetObservation {
    pub slot: u64,
    /// First data index of the set; must be a multiple of 32.
    pub fec_set_index: u32,
    pub verified_leaf_mask: u64,
}

/// Pure FEC repair plan for one observed set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FecRepairPlan {
    /// `fec_set_index` unaligned or the set runs past
    /// [`MAX_SHREDS_PER_SLOT`].
    Invalid { reason: &'static str },
    /// >= 32 verified leaves: recover locally, request nothing.
    Recoverable { verified_leaves: u32 },
    /// Request exactly `deficit` more shreds (the lowest missing
    /// data indices); with the verified leaves that reaches 32
    /// and the rest of the set is recovered, not repaired.
    Deficit {
        verified_leaves: u32,
        deficit: u32,
        request_indices: Vec<u32>,
    },
}

/// Plan repair for one FEC set from its verified leaves.
/// Deterministic and allocation-bounded (at most 32 indices).
/// The caller must only observe sets known to have started
/// (extent/padding is the caller's knowledge); slot horizon and
/// root checks live in
/// [`RepairService::apply_fec_observation`].
pub fn plan_fec_repair(observation: &FecSetObservation) -> FecRepairPlan {
    let fec = observation.fec_set_index;
    if !fec.is_multiple_of(FEC_DATA_SHREDS) {
        return FecRepairPlan::Invalid {
            reason: "fec_set_index not a multiple of 32",
        };
    }
    if fec.saturating_add(FEC_DATA_SHREDS) > MAX_SHREDS_PER_SLOT {
        return FecRepairPlan::Invalid {
            reason: "fec set runs past max shreds per slot",
        };
    }
    let verified_leaves = observation.verified_leaf_mask.count_ones();
    if verified_leaves >= FEC_DATA_SHREDS {
        return FecRepairPlan::Recoverable { verified_leaves };
    }
    let deficit = FEC_DATA_SHREDS - verified_leaves;
    // deficit <= missing data count always: verified =
    // data_present + coding_present, so deficit =
    // (32 - data_present) - coding_present <= missing data.
    let request_indices: Vec<u32> = (0..FEC_DATA_SHREDS)
        .filter(|leaf| observation.verified_leaf_mask & (1u64 << leaf) == 0)
        .take(deficit as usize)
        .map(|leaf| fec + leaf)
        .collect();
    debug_assert_eq!(request_indices.len(), deficit as usize);
    FecRepairPlan::Deficit {
        verified_leaves,
        deficit,
        request_indices,
    }
}

/// Outcome of applying an FEC observation to the want set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FecWantOutcome {
    Invalid {
        reason: &'static str,
    },
    RejectedRooted {
        root_slot: u64,
    },
    /// Set recoverable locally; `cancelled_wants` data wants in
    /// the set (and their outstanding/hedged requests) were
    /// cancelled instead of repaired.
    Recoverable {
        verified_leaves: u32,
        cancelled_wants: usize,
    },
    /// Only the deficit is wanted; surplus data wants in the
    /// set were cancelled. If a planned want is later abandoned,
    /// re-observe the set to plan again.
    Deficit {
        verified_leaves: u32,
        deficit: u32,
        request_indices: Vec<u32>,
        cancelled_surplus: usize,
        /// Planned indices the want set could not take
        /// (capacity); the caller should re-observe later.
        rejected_capacity: usize,
    },
}

/// Shred kind as verified by the caller. A coding shred
/// shares its data index range with the set, so (slot, index)
/// alone cannot tell it from the data shred a `WindowIndex`
/// want asked for; the kind must be explicit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedShredKind {
    Data,
    Coding,
}

/// Caller-verified evidence for one received shred. The
/// flags assert the caller actually ran leader-signature and
/// Merkle-proof verification (e.g. `net_runtime` canonical
/// checks); this module enforces that fulfilment never happens
/// without them, but cannot re-verify cryptography itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedShredEvidence {
    pub slot: u64,
    pub index: u32,
    pub fec_set_index: u32,
    pub kind: VerifiedShredKind,
    pub shred_version: u16,
    pub leader_signature_verified: bool,
    pub merkle_proof_verified: bool,
    /// Chained-Merkle root the proof verified against; zero is
    /// not evidence.
    pub chained_root: [u8; 32],
    /// Verified last-in-slot flag (extent evidence for
    /// `HighestWindowIndex`; ignored for `WindowIndex`).
    pub last_in_slot: bool,
}

impl VerifiedShredEvidence {
    /// Structural/verification failure reason, if any. Kind is
    /// checked by the caller of this helper: a coding leaf is
    /// useful FEC progress, just not a data fulfilment.
    fn verification_error(&self, config_shred_version: u16) -> Option<&'static str> {
        if !self.fec_set_index.is_multiple_of(FEC_DATA_SHREDS) {
            return Some("fec_set_index not a multiple of 32");
        }
        if self.index < self.fec_set_index
            || self.index >= self.fec_set_index.saturating_add(FEC_DATA_SHREDS)
            || self.index >= MAX_SHREDS_PER_SLOT
        {
            return Some("index outside its fec set");
        }
        if !self.leader_signature_verified {
            return Some("leader signature not verified");
        }
        if !self.merkle_proof_verified {
            return Some("merkle proof not verified");
        }
        if self.chained_root == [0u8; 32] {
            return Some("zero chained root");
        }
        if self.shred_version == 0 {
            return Some("zero shred version");
        }
        if config_shred_version != 0 && self.shred_version != config_shred_version {
            return Some("shred version mismatch");
        }
        None
    }
}

/// Verdict of the verified-response gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedShredVerdict {
    Fulfilled {
        key: RepairKey,
        attempt: u32,
        latency_ms: u64,
    },
    /// Highest-index report still needs corroboration.
    Provisional {
        key: RepairKey,
        reported_index: u32,
        reporters: usize,
    },
    /// A verified coding leaf: record it in the FEC census
    /// (leaf 32..64) and re-observe the set; it does not fulfil
    /// the data want, which stays outstanding.
    CodingLeaf {
        key: RepairKey,
        leaf_index: u32,
    },
    /// Evidence failed the gate; want stays outstanding, peer
    /// debited under the invalid-response budget.
    Unverified {
        key: RepairKey,
        reason: &'static str,
    },
    UnknownNonce,
    WrongPeer {
        key: RepairKey,
        expected_peer: PeerId,
    },
    KeyMismatch {
        key: RepairKey,
    },
    Expired {
        key: RepairKey,
    },
}

/// A peer as the caller learned it (gossip contact info + stake).
/// `endpoint` is the peer's repair socket; `None` peers are tracked
/// but never selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: PeerId,
    pub stake: u64,
    pub endpoint: Option<SocketAddr>,
    pub shred_version: u16,
}

/// Public per-peer repair counters and selection inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerStats {
    pub id: PeerId,
    pub stake: u64,
    pub endpoint: Option<SocketAddr>,
    pub shred_version: u16,
    pub last_seen_ms: u64,
    pub outstanding: usize,
    pub sent: u64,
    pub fulfilled: u64,
    pub timeouts: u64,
    pub empty_responses: u64,
    pub conflicts: u64,
    pub consecutive_timeouts: u32,
    /// Success EWMA in permille (0..=1000), seeded at 250 (pessimistic).
    pub success_permille: u32,
    /// Latency EWMA in ms; `None` until the first fulfilment.
    pub latency_ewma_ms: Option<u64>,
    pub cooldown_until_ms: u64,
}

/// Outcome of registering/updating a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerUpsert {
    Registered,
    /// Existing peer: stake/endpoint/version/liveness refreshed,
    /// statistics preserved.
    Updated,
    /// Registry full and this is a new peer.
    RejectedCapacity,
}

/// Outcome of adding a want.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WantOutcome {
    Added,
    /// Already wanted; priority raised to the max of old/new.
    AlreadyWanted {
        priority: Priority,
    },
    /// Want set full; a strictly-lower-priority, non-outstanding
    /// want was evicted to make room.
    AddedEvicting {
        evicted: RepairKey,
    },
    /// Slot is at/below the root; repair is pointless.
    RejectedRooted {
        root_slot: u64,
    },
    /// Shred index beyond the per-slot cap.
    RejectedInvalid,
    /// Want set full of equal/higher priority (or outstanding)
    /// wants; nothing evicted.
    RejectedCapacity,
}

/// A repair request the caller should now send. The caller owns
/// transport and signing; `nonce` matches the eventual response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairDispatch {
    pub key: RepairKey,
    pub peer: PeerId,
    pub endpoint: SocketAddr,
    pub priority: Priority,
    /// 1-based attempt number for this key.
    pub attempt: u32,
    pub nonce: u32,
    pub sent_ms: u64,
    pub deadline_ms: u64,
    /// True for a hedged parallel request (same want and
    /// attempt as the original, distinct peer). The first
    /// fulfilling response cancels the other parallel requests.
    pub hedge: bool,
}

/// One outstanding (dispatched, unanswered, unexpired) request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutstandingRequest {
    pub key: RepairKey,
    pub peer: PeerId,
    pub attempt: u32,
    pub nonce: u32,
    pub sent_ms: u64,
    pub deadline_ms: u64,
    /// See [`RepairDispatch::hedge`].
    pub hedge: bool,
}

/// A want that exhausted its attempts and was dropped. The caller
/// decides whether to re-want it later (e.g. after root progress);
/// the service never retries forever on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbandonedWant {
    pub key: RepairKey,
    pub attempts: u32,
    pub last_peer: Option<PeerId>,
}

/// Result of one [`RepairService::tick`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickOutcome {
    /// Requests to send now, in deterministic dispatch order.
    pub dispatches: Vec<RepairDispatch>,
    /// Wants abandoned by timeout expiry during this tick.
    pub abandoned: Vec<AbandonedWant>,
    /// Outstanding requests that timed out during this tick.
    pub timed_out: usize,
    /// Eligible wants not dispatched because a token bucket (global
    /// or every candidate peer's) was empty.
    pub throttled: usize,
    /// Eligible wants not dispatched because no peer was eligible
    /// (none registered, all cooling down / stale / saturated /
    /// endpointless / version-mismatched).
    pub no_peer: usize,
    /// Wants still in retry backoff.
    pub in_backoff: usize,
    /// Wants already outstanding (single-flight, or hedged
    /// parallel requests when hedging is enabled).
    pub already_outstanding: usize,
    /// Hedged parallel dispatches emitted by this tick
    /// (a subset of `dispatches`).
    pub hedges: usize,
}

/// Verdict for a shred response presented by (peer, nonce). Only
/// `Fulfilled` credits the peer; every other verdict leaves the
/// want tracked (except `Expired`, which runs timeout handling).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShredResponseVerdict {
    Fulfilled {
        key: RepairKey,
        attempt: u32,
        latency_ms: u64,
    },
    /// A HighestWindowIndex report from one peer is
    /// provisional until a second distinct peer corroborates
    /// an extent at least this high (or authenticated
    /// last-in-slot evidence arrives). The want is requeued.
    Provisional {
        key: RepairKey,
        reported_index: u32,
        reporters: usize,
    },
    UnknownNonce,
    WrongPeer {
        key: RepairKey,
        expected_peer: PeerId,
    },
    /// Response does not match the outstanding key (wrong slot or
    /// index). The request stays outstanding: a peer cannot fulfil
    /// a request with a different shred.
    KeyMismatch {
        key: RepairKey,
    },
    /// Deadline had passed; timeout handling ran instead of
    /// crediting the late response.
    Expired {
        key: RepairKey,
    },
}

/// Verdict for an orphan-chain response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrphanResponseVerdict {
    /// Chain accepted and recorded. `resolved` lists orphan wants
    /// that became connected to the root; `gap` is the highest
    /// ancestor still missing a parent link (automatically wanted
    /// when `gap_wanted` is true), or `None` when connected.
    Accepted {
        resolved: Vec<u64>,
        gap: Option<u64>,
        gap_wanted: bool,
    },
    /// Empty chain: no progress. The want stays, retry is
    /// scheduled with backoff, the peer is not credited.
    Empty {
        retry_at_ms: u64,
    },
    UnknownNonce,
    WrongPeer {
        key: RepairKey,
        expected_peer: PeerId,
    },
    /// Outstanding request was not an orphan request for the
    /// claimed slot.
    KeyMismatch {
        key: RepairKey,
    },
    Expired {
        key: RepairKey,
    },
    /// Chain shape invalid: over the response cap, first slot not
    /// the requested slot, a parent not below its slot, or a
    /// discontinuity between consecutive pairs. Nothing recorded,
    /// the want stays outstanding until its deadline.
    Malformed {
        reason: &'static str,
    },
}

/// Verdict for an ancestor-hashes response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AncestorHashesVerdict {
    Accepted {
        recorded: usize,
        /// Pairs that matched an already-recorded hash.
        already_known: usize,
    },
    Empty {
        retry_at_ms: u64,
    },
    UnknownNonce,
    WrongPeer {
        key: RepairKey,
        expected_peer: PeerId,
    },
    KeyMismatch {
        key: RepairKey,
    },
    Expired {
        key: RepairKey,
    },
    /// A pair contradicts a recorded hash for its slot. Nothing
    /// from this response is recorded, the peer is penalised, and
    /// the want stays outstanding. Which hash is canonical is a
    /// consensus question this module does not decide.
    Conflict {
        slot: u64,
    },
    Malformed {
        reason: &'static str,
    },
}

/// Result of learning a parent link outside an orphan response
/// (e.g. from a shred header's parent slot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentNote {
    Recorded {
        /// Orphan wants that became connected to the root.
        resolved: Vec<u64>,
        /// Highest ancestor still missing a parent link, if the
        /// noted slot is not yet connected.
        gap: Option<u64>,
        gap_wanted: bool,
    },
    AlreadyKnown {
        existing_parent: u64,
    },
    /// A different parent was already recorded. The existing link
    /// is kept; fork choice is not this module's decision.
    Conflict {
        existing_parent: u64,
    },
    /// Parent not below slot.
    Invalid,
    /// Slot at/below root; link not needed.
    Rooted,
}

/// Inbound serve-gate decision for one repair request from a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeDecision {
    /// Serve it. Rate budget has been charged.
    Serve,
    /// We do not hold the requested data. Rate budget was still
    /// charged, so probing for what we hold is throttled too.
    DenyNotHave,
    /// Same (peer, key) served inside the dedup window.
    DenyDuplicate,
    /// Global or per-peer serve bucket empty.
    DenyRateLimited,
    /// Serve-peer table full of recently-active peers.
    DenyCapacity,
    /// Key structurally invalid (index beyond per-slot cap).
    DenyInvalid,
}

/// Counters. All saturate; none wraps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RepairMetrics {
    pub peers_registered: u64,
    pub peers_rejected_capacity: u64,
    pub peers_removed: u64,
    pub peers_evicted_stale: u64,
    pub wants_added: u64,
    pub wants_duplicate: u64,
    pub wants_evicted: u64,
    pub wants_rejected_rooted: u64,
    pub wants_rejected_invalid: u64,
    pub wants_rejected_capacity: u64,
    pub dispatches: u64,
    pub throttled: u64,
    pub no_peer: u64,
    pub fulfilled: u64,
    pub fulfilled_unsolicited: u64,
    pub timeouts: u64,
    pub abandoned: u64,
    pub responses_rejected: u64,
    pub empty_responses: u64,
    pub orphan_responses_accepted: u64,
    pub orphans_resolved: u64,
    pub ancestor_hashes_recorded: u64,
    pub ancestor_hash_conflicts: u64,
    pub parent_conflicts: u64,
    pub parents_evicted: u64,
    pub hashes_evicted: u64,
    pub cooldowns_started: u64,
    pub rooted_pruned_wants: u64,
    pub clock_regressions: u64,
    pub serve_allowed: u64,
    pub serve_denied_not_have: u64,
    pub serve_denied_duplicate: u64,
    pub serve_denied_rate_limited: u64,
    pub serve_denied_capacity: u64,
    pub serve_denied_invalid: u64,
    /// Malformed/mismatched responses from the expected
    /// peer for an outstanding request.
    pub invalid_responses: u64,
    /// Requests terminated for exhausting the invalid
    /// response budget.
    pub response_budget_exhausted: u64,
    /// Hedged parallel dispatches emitted.
    pub hedges_dispatched: u64,
    /// Wants cancelled because their FEC set was already
    /// recoverable from verified leaves.
    pub fec_recoverable_wants_cancelled: u64,
    /// Surplus wants cancelled because only the FEC
    /// deficit needs repair.
    pub fec_surplus_wants_cancelled: u64,
    /// Deficit shred wants planned by FEC observations.
    pub fec_deficit_wants_planned: u64,
    /// Responses refused by the verified-response gate
    /// (unverified evidence, wrong kind, bad FEC binding).
    pub verified_responses_rejected: u64,
    /// Coding shreds presented against a data want.
    pub coding_leaf_responses: u64,
}

/// Metrics plus current gauges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairSnapshot {
    /// [`REPAIR_SERVICE_LABEL`].
    pub label: &'static str,
    pub metrics: RepairMetrics,
    pub peers: usize,
    pub wants: usize,
    pub orphan_wants: usize,
    pub outstanding: usize,
    pub known_parents: usize,
    pub ancestor_hashes: usize,
    pub root_slot: u64,
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// Token bucket in milli-tokens (1 token = 1000). Refill rate is
/// tokens/second, which is exactly milli-tokens per millisecond.
#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    tokens_milli: u64,
    last_ms: u64,
    started: bool,
}

impl TokenBucket {
    fn new() -> Self {
        Self {
            tokens_milli: 0,
            last_ms: 0,
            started: false,
        }
    }

    fn refill(&mut self, rate_per_sec: u32, burst: u32, now_ms: u64) {
        let cap = u64::from(burst).saturating_mul(1_000);
        if !self.started {
            // Buckets start full: a freshly started validator may
            // burst its initial catch-up, then the rate applies.
            self.tokens_milli = cap;
            self.last_ms = now_ms;
            self.started = true;
            return;
        }
        let elapsed = now_ms.saturating_sub(self.last_ms);
        self.last_ms = now_ms;
        self.tokens_milli = self
            .tokens_milli
            .saturating_add(elapsed.saturating_mul(u64::from(rate_per_sec)))
            .min(cap);
    }

    fn has_token(&self) -> bool {
        self.has_tokens(1)
    }
    fn has_tokens(&self, n: u64) -> bool {
        self.tokens_milli >= n.saturating_mul(1_000)
    }
    fn charge(&mut self) {
        self.charge_n(1);
    }
    fn charge_n(&mut self, n: u64) {
        self.tokens_milli = self.tokens_milli.saturating_sub(n.saturating_mul(1_000));
    }
}

#[derive(Debug, Clone)]
struct PeerState {
    info: PeerInfo,
    last_seen_ms: u64,
    outstanding: usize,
    sent: u64,
    fulfilled: u64,
    timeouts: u64,
    empty_responses: u64,
    conflicts: u64,
    consecutive_timeouts: u32,
    cooldown_episodes: u32,
    cooldown_until_ms: u64,
    success_permille: u32,
    latency_ewma_ms: Option<u64>,
    bucket: TokenBucket,
}

impl PeerState {
    fn stats(&self) -> PeerStats {
        PeerStats {
            id: self.info.id,
            stake: self.info.stake,
            endpoint: self.info.endpoint,
            shred_version: self.info.shred_version,
            last_seen_ms: self.last_seen_ms,
            outstanding: self.outstanding,
            sent: self.sent,
            fulfilled: self.fulfilled,
            timeouts: self.timeouts,
            empty_responses: self.empty_responses,
            conflicts: self.conflicts,
            consecutive_timeouts: self.consecutive_timeouts,
            success_permille: self.success_permille,
            latency_ewma_ms: self.latency_ewma_ms,
            cooldown_until_ms: self.cooldown_until_ms,
        }
    }

    fn credit_success(&mut self, latency_ms: u64) {
        self.fulfilled = self.fulfilled.saturating_add(1);
        self.consecutive_timeouts = 0;
        self.cooldown_episodes = 0;
        self.success_permille = (self.success_permille * 7 + 3_000) / 10;
        self.latency_ewma_ms = Some(match self.latency_ewma_ms {
            None => latency_ms,
            Some(prev) => (prev.saturating_mul(7) + latency_ms.saturating_mul(3)) / 10,
        });
    }

    fn debit_failure(&mut self) {
        self.success_permille = self.success_permille * 7 / 10;
    }
}

/// Quota/cooldown state retained after a peer leaves the
/// registry, so remove + re-register cannot reset its per-peer
/// token bucket, cooldown, or debited success score. Bounded by
/// `max_peers` entries, expiring after `max_cooldown_ms`.
#[derive(Debug, Clone, Copy)]
struct PeerTombstone {
    bucket: TokenBucket,
    success_permille: u32,
    consecutive_timeouts: u32,
    cooldown_episodes: u32,
    cooldown_until_ms: u64,
    expires_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct WantState {
    priority: Priority,
    enqueued_ms: u64,
    attempts: u32,
    next_eligible_ms: u64,
    last_peer: Option<PeerId>,
    /// Hedges already spent on the current attempt. The
    /// fanout cap counts these, not just currently-outstanding
    /// parallels, so a timed-out parallel request is never
    /// silently replaced inside the same attempt (that would
    /// bypass backoff and the attempt budget).
    hedges_used: u32,
    /// When the current attempt's first request was sent;
    /// hedge k is due at start + k * `hedge_after_ms`.
    attempt_started_ms: u64,
}

#[derive(Debug, Clone)]
struct ServePeerState {
    bucket: TokenBucket,
    last_seen_ms: u64,
    /// Expiry queue + O(log n) lookup (a linear dedup
    /// scan made uncharged duplicate spam O(entries) per hit).
    recent: VecDeque<(RepairKey, u64)>,
    recent_map: BTreeMap<RepairKey, u64>,
}

/// Deterministic non-cryptographic mixing (splitmix64 finaliser
/// over FNV-1a). Used only for rendezvous tie-breaks and backoff
/// jitter — never for security decisions.
fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn key_hash(key: &RepairKey, salt: u64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ salt;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    feed(&key.discriminant().to_le_bytes());
    feed(&key.slot().to_le_bytes());
    if let RepairKey::WindowIndex { index, .. } = key {
        feed(&index.to_le_bytes());
    }
    mix64(h)
}

fn peer_key_hash(peer: &PeerId, key: &RepairKey) -> u64 {
    let mut h = key_hash(key, 0x7265_7061_6972); // "repair"
    for chunk in peer.as_chunks::<8>().0 {
        h = mix64(h ^ u64::from_le_bytes(*chunk));
    }
    h
}

fn is_public_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    !(o[0] == 0 // 0.0.0.0/8 "this host"
        || v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_documentation()
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 protocol assignments
        || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 192.88.99.0/24 6to4 relay (deprecated)
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18.0.0/15
        || o[0] >= 240) // reserved 240.0.0.0/4 (incl. broadcast)
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            let s = v6.segments();
            // Only 2000::/3 is allocated global unicast.
            if s[0] & 0xe000 != 0x2000 {
                return false;
            }
            // Special-use ranges inside 2000::/3.
            let special = s[0] == 0x2001
                && (s[1] == 0x0000 // Teredo 2001::/32
                    || s[1] == 0x0002 // benchmarking 2001:2::/48
                    || s[1] == 0x0db8 // documentation 2001:db8::/32
                    || (s[1] & 0xfff0) == 0x0010 // ORCHID 2001:10::/28
                    || (s[1] & 0xfff0) == 0x0020) // ORCHIDv2 2001:20::/28
                || s[0] == 0x2002 // 6to4 2002::/16
                || s[0] == 0x3fff && (s[1] & 0xf000) == 0; // documentation 3fff::/20
            !special && !v6.is_multicast()
        }
    }
}

/// The repair service state machine. See module docs for scope.
#[derive(Debug)]
pub struct RepairService {
    config: RepairConfig,
    peers: BTreeMap<PeerId, PeerState>,
    peer_tombstones: BTreeMap<PeerId, PeerTombstone>,
    wants: BTreeMap<RepairKey, WantState>,
    outstanding: BTreeMap<u32, OutstandingRequest>,
    /// Nonces outstanding per want; more than one only
    /// for hedged parallel requests to distinct peers.
    outstanding_by_key: BTreeMap<RepairKey, BTreeSet<u32>>,
    known_parents: BTreeMap<u64, u64>,
    ancestor_hashes: BTreeMap<u64, [u8; 32]>,
    /// Highest shred index a peer reported per slot (extent hints
    /// from `HighestWindowIndex` fulfilments), pruned by root.
    highest_known: BTreeMap<u64, u32>,
    /// Distinct-peer HighestWindowIndex reports per
    /// slot; `highest_known` holds only the corroborated
    /// extent (second-highest distinct-peer report, or an
    /// authenticated last-in-slot extent).
    highest_reports: BTreeMap<u64, BTreeMap<PeerId, u32>>,
    global_bucket: TokenBucket,
    serve_bucket: TokenBucket,
    /// One shared bucket for *unauthenticated* serve
    /// requests, so rotating peer ids cannot mint fresh
    /// per-peer buckets or fill the serve table.
    unauth_serve_bucket: TokenBucket,
    serve_peers: BTreeMap<PeerId, ServePeerState>,
    /// Lazy min-heap of (last_seen, peer) for O(log n) stalest
    /// eviction; compacted when it outgrows the table.
    serve_stalest: BinaryHeap<Reverse<(u64, PeerId)>>,
    next_nonce: u32,
    nonce_secret: Option<[u8; 32]>,
    nonce_counter: u64,
    recent_nonces: VecDeque<u32>,
    recent_nonce_set: BTreeSet<u32>,
    invalid_by_nonce: BTreeMap<u32, u32>,
    /// An orphan want was added for an already-connected
    /// slot, so the next parent note / orphan response must run
    /// the resolve scan even if its own slot stays unconnected.
    /// Cleared by every resolve scan; keeps the scan skip exact.
    orphan_resolve_dirty: bool,
    observed_tip: u64,
    root_slot: u64,
    last_now_ms: u64,
    metrics: RepairMetrics,
}

impl RepairService {
    pub fn new(config: RepairConfig) -> Result<Self, RepairConfigError> {
        config.validate()?;
        Ok(Self {
            root_slot: config.root_slot,
            config,
            peers: BTreeMap::new(),
            peer_tombstones: BTreeMap::new(),
            wants: BTreeMap::new(),
            outstanding: BTreeMap::new(),
            outstanding_by_key: BTreeMap::new(),
            known_parents: BTreeMap::new(),
            ancestor_hashes: BTreeMap::new(),
            highest_known: BTreeMap::new(),
            highest_reports: BTreeMap::new(),
            global_bucket: TokenBucket::new(),
            serve_bucket: TokenBucket::new(),
            unauth_serve_bucket: TokenBucket::new(),
            serve_peers: BTreeMap::new(),
            serve_stalest: BinaryHeap::new(),
            next_nonce: 1,
            nonce_secret: None,
            nonce_counter: 0,
            recent_nonces: VecDeque::new(),
            recent_nonce_set: BTreeSet::new(),
            invalid_by_nonce: BTreeMap::new(),
            orphan_resolve_dirty: false,
            observed_tip: 0,
            last_now_ms: 0,
            metrics: RepairMetrics::default(),
        })
    }

    pub fn config(&self) -> &RepairConfig {
        &self.config
    }

    pub fn root_slot(&self) -> u64 {
        self.root_slot
    }

    /// Set the secret mixed into nonce derivation so
    /// issued nonces are not sequential/guessable from public
    /// data. Returns false for an all-zero secret. Honest limit:
    /// the 32-bit protocol nonce is correlation, **not**
    /// authentication (derivation here is a non-cryptographic
    /// mixer, not a MAC); the caller must still verify the
    /// signed repair header / leader-signed shred. Without a
    /// secret, nonces are sequential (deterministic model mode).
    /// Rotating the secret does not invalidate outstanding
    /// requests (their nonces are stored).
    pub fn set_nonce_secret(&mut self, secret: [u8; 32]) -> bool {
        if secret == [0u8; 32] {
            return false;
        }
        self.nonce_secret = Some(secret);
        true
    }

    pub fn nonce_secret_set(&self) -> bool {
        self.nonce_secret.is_some()
    }

    /// Record the highest slot observed from a trusted
    /// local source (replay/turbine). Monotonic; absurd slots
    /// are ignored. Together with the root it anchors the
    /// [`MAX_SLOT_AHEAD`] horizon for wants/serve/parent notes.
    pub fn note_observed_tip(&mut self, slot: u64) {
        if slot < MAX_REPAIR_SLOT && slot > self.observed_tip {
            self.observed_tip = slot;
        }
    }

    pub fn observed_tip(&self) -> u64 {
        self.observed_tip
    }

    fn slot_in_horizon(&self, slot: u64) -> bool {
        if slot >= MAX_REPAIR_SLOT {
            return false;
        }
        let base = self.root_slot.max(self.observed_tip);
        base == 0 || slot <= base.saturating_add(MAX_SLOT_AHEAD)
    }

    fn clamp_now(&mut self, now_ms: u64) -> u64 {
        if now_ms < self.last_now_ms {
            self.metrics.clock_regressions = self.metrics.clock_regressions.saturating_add(1);
            self.last_now_ms
        } else {
            self.last_now_ms = now_ms;
            now_ms
        }
    }

    // -----------------------------------------------------------------
    // Peer registry
    // -----------------------------------------------------------------

    fn save_peer_tombstone(&mut self, peer: PeerState, now: u64) {
        let expires_ms = now.saturating_add(self.config.max_cooldown_ms);
        // Prune expired, then cap by earliest expiry.
        self.peer_tombstones.retain(|_, t| t.expires_ms > now);
        while self.peer_tombstones.len() >= self.config.max_peers
            && !self.peer_tombstones.contains_key(&peer.info.id)
        {
            match self
                .peer_tombstones
                .iter()
                .min_by_key(|(_, t)| t.expires_ms)
                .map(|(id, _)| *id)
            {
                Some(victim) => {
                    self.peer_tombstones.remove(&victim);
                }
                None => break,
            }
        }
        self.peer_tombstones.insert(
            peer.info.id,
            PeerTombstone {
                bucket: peer.bucket,
                success_permille: peer.success_permille,
                consecutive_timeouts: peer.consecutive_timeouts,
                cooldown_episodes: peer.cooldown_episodes,
                cooldown_until_ms: peer.cooldown_until_ms,
                expires_ms,
            },
        );
    }

    pub fn upsert_peer(&mut self, info: PeerInfo, now_ms: u64) -> PeerUpsert {
        let now = self.clamp_now(now_ms);
        if let Some(peer) = self.peers.get_mut(&info.id) {
            peer.info = info;
            peer.last_seen_ms = now;
            return PeerUpsert::Updated;
        }
        if self.peers.len() >= self.config.max_peers {
            // Evict a stale peer (no outstanding) before
            // rejecting, so first-come Sybils cannot pin registry.
            let stale_limit = if self.config.peer_stale_ms == 0 {
                600_000
            } else {
                self.config.peer_stale_ms
            };
            let victim = self
                .peers
                .values()
                .filter(|peer| {
                    peer.outstanding == 0 && now.saturating_sub(peer.last_seen_ms) > stale_limit
                })
                .min_by_key(|peer| peer.last_seen_ms)
                .map(|peer| peer.info.id);
            match victim {
                Some(victim) => {
                    if let Some(evicted) = self.peers.remove(&victim) {
                        self.save_peer_tombstone(evicted, now);
                    }
                    self.metrics.peers_evicted_stale =
                        self.metrics.peers_evicted_stale.saturating_add(1);
                }
                None => {
                    self.metrics.peers_rejected_capacity =
                        self.metrics.peers_rejected_capacity.saturating_add(1);
                    return PeerUpsert::RejectedCapacity;
                }
            }
        }
        // Restore unexpired quota/cooldown state; a fresh
        // registration must not launder a debited peer.
        let tombstone = self
            .peer_tombstones
            .remove(&info.id)
            .filter(|t| t.expires_ms > now);
        self.peers.insert(
            info.id,
            PeerState {
                info,
                last_seen_ms: now,
                outstanding: 0,
                sent: 0,
                fulfilled: 0,
                timeouts: 0,
                empty_responses: 0,
                conflicts: 0,
                consecutive_timeouts: tombstone.map_or(0, |t| t.consecutive_timeouts),
                cooldown_episodes: tombstone.map_or(0, |t| t.cooldown_episodes),
                cooldown_until_ms: tombstone.map_or(0, |t| t.cooldown_until_ms),
                success_permille: tombstone.map_or(250, |t| t.success_permille),
                latency_ewma_ms: None,
                bucket: tombstone.map_or_else(TokenBucket::new, |t| t.bucket),
            },
        );
        self.metrics.peers_registered = self.metrics.peers_registered.saturating_add(1);
        PeerUpsert::Registered
    }

    /// Mark a peer as seen (gossip liveness) without changing its
    /// registered info. Unknown peers are ignored.
    pub fn note_peer_seen(&mut self, peer: &PeerId, now_ms: u64) {
        let now = self.clamp_now(now_ms);
        if let Some(state) = self.peers.get_mut(peer) {
            state.last_seen_ms = now;
        }
    }

    /// Remove a peer. Its outstanding requests are requeued
    /// immediately (no timeout penalty — the peer is gone, not
    /// slow) unless their attempts are exhausted, in which case
    /// they are abandoned and returned.
    pub fn remove_peer(&mut self, peer: &PeerId, now_ms: u64) -> Vec<AbandonedWant> {
        let now = self.clamp_now(now_ms);
        let Some(removed) = self.peers.remove(peer) else {
            return Vec::new();
        };
        self.save_peer_tombstone(removed, now);
        self.metrics.peers_removed = self.metrics.peers_removed.saturating_add(1);
        let nonces: Vec<u32> = self
            .outstanding
            .values()
            .filter(|req| &req.peer == peer)
            .map(|req| req.nonce)
            .collect();
        let mut abandoned = Vec::new();
        for nonce in nonces {
            if let Some(req) = self.take_outstanding(nonce)
                && let Some(done) = self.requeue_or_abandon(req.key, now, true)
            {
                abandoned.push(done);
            }
        }
        abandoned
    }

    /// Evict peers not seen within `peer_stale_ms` (no-op when the
    /// staleness check is disabled). Outstanding requests to
    /// evicted peers are requeued as in [`Self::remove_peer`].
    pub fn evict_stale_peers(&mut self, now_ms: u64) -> (usize, Vec<AbandonedWant>) {
        let now = self.clamp_now(now_ms);
        if self.config.peer_stale_ms == 0 {
            return (0, Vec::new());
        }
        let stale: Vec<PeerId> = self
            .peers
            .values()
            .filter(|peer| now.saturating_sub(peer.last_seen_ms) > self.config.peer_stale_ms)
            .map(|peer| peer.info.id)
            .collect();
        let mut abandoned = Vec::new();
        for id in &stale {
            abandoned.extend(self.remove_peer(id, now));
        }
        self.metrics.peers_evicted_stale = self
            .metrics
            .peers_evicted_stale
            .saturating_add(stale.len() as u64);
        (stale.len(), abandoned)
    }

    pub fn peer_stats(&self, peer: &PeerId) -> Option<PeerStats> {
        self.peers.get(peer).map(PeerState::stats)
    }

    /// All peer stats, ordered by peer id (deterministic).
    pub fn peers(&self) -> Vec<PeerStats> {
        self.peers.values().map(PeerState::stats).collect()
    }

    // -----------------------------------------------------------------
    // Want intake
    // -----------------------------------------------------------------

    pub fn want(&mut self, key: RepairKey, priority: Priority, now_ms: u64) -> WantOutcome {
        let now = self.clamp_now(now_ms);
        self.want_inner(key, priority, now, true)
    }

    /// `allow_evict=false` for service-generated wants (orphan
    /// gaps): peer-supplied ancestry must never evict a want the
    /// caller explicitly asked for (quota fairness).
    fn want_inner(
        &mut self,
        key: RepairKey,
        priority: Priority,
        now: u64,
        allow_evict: bool,
    ) -> WantOutcome {
        self.want_inner_with_victims(key, priority, now, allow_evict, None)
    }

    /// `victims` is a pre-sorted eviction queue for batch
    /// intake (`sync_wants_from_blockstore` wanting up to
    /// [`MAX_SHREDS_PER_SLOT`] missing indices at once). Without
    /// it every batch item that evicts or is capacity-rejected
    /// rescans the whole want set: O(missing x wants) CPU from
    /// one sync call. The queue holds the wants eligible for
    /// eviction by a `priority` newcomer at batch start, in
    /// exactly the order repeated rescans would pick them
    /// (priority ascending, enqueue descending, key ascending);
    /// each pop re-checks eligibility, because a batch item may
    /// have raised a queued want's priority (already-wanted
    /// merge) since the queue was built. Additions during the
    /// batch are at `priority`, never strictly below it, so
    /// they are never victims and need no queue entry. Outcomes
    /// are identical to the rescan form.
    fn want_inner_with_victims(
        &mut self,
        key: RepairKey,
        priority: Priority,
        now: u64,
        allow_evict: bool,
        victims: Option<&mut VecDeque<RepairKey>>,
    ) -> WantOutcome {
        if !key.is_valid() || !self.slot_in_horizon(key.slot()) {
            self.metrics.wants_rejected_invalid =
                self.metrics.wants_rejected_invalid.saturating_add(1);
            return WantOutcome::RejectedInvalid;
        }
        if key.slot() <= self.root_slot {
            self.metrics.wants_rejected_rooted =
                self.metrics.wants_rejected_rooted.saturating_add(1);
            return WantOutcome::RejectedRooted {
                root_slot: self.root_slot,
            };
        }
        if let Some(existing) = self.wants.get_mut(&key) {
            existing.priority = existing.priority.max(priority);
            self.metrics.wants_duplicate = self.metrics.wants_duplicate.saturating_add(1);
            return WantOutcome::AlreadyWanted {
                priority: existing.priority,
            };
        }
        let mut evicted = None;
        if allow_evict && self.wants.len() >= self.config.max_wants {
            // Evict the lowest-priority, most-recently-enqueued,
            // non-outstanding want, but only for a strictly higher
            // priority newcomer: equal priority never displaces.
            let victim = match victims {
                Some(queue) => loop {
                    match queue.pop_front() {
                        Some(candidate)
                            if self
                                .wants
                                .get(&candidate)
                                .is_some_and(|w| w.priority < priority)
                                && !self.outstanding_by_key.contains_key(&candidate) =>
                        {
                            break Some(candidate);
                        }
                        Some(_) => continue,
                        None => break None,
                    }
                },
                None => self
                    .wants
                    .iter()
                    .filter(|(k, w)| {
                        w.priority < priority && !self.outstanding_by_key.contains_key(k)
                    })
                    .min_by(|(ka, wa), (kb, wb)| {
                        wa.priority
                            .cmp(&wb.priority)
                            .then_with(|| wb.enqueued_ms.cmp(&wa.enqueued_ms))
                            .then_with(|| ka.cmp(kb))
                    })
                    .map(|(k, _)| *k),
            };
            match victim {
                Some(victim) => {
                    self.wants.remove(&victim);
                    self.metrics.wants_evicted = self.metrics.wants_evicted.saturating_add(1);
                    evicted = Some(victim);
                }
                None => {
                    self.metrics.wants_rejected_capacity =
                        self.metrics.wants_rejected_capacity.saturating_add(1);
                    return WantOutcome::RejectedCapacity;
                }
            }
        }
        if self.wants.len() >= self.config.max_wants {
            self.metrics.wants_rejected_capacity =
                self.metrics.wants_rejected_capacity.saturating_add(1);
            return WantOutcome::RejectedCapacity;
        }
        self.wants.insert(
            key,
            WantState {
                priority,
                enqueued_ms: now,
                attempts: 0,
                next_eligible_ms: now,
                last_peer: None,
                hedges_used: 0,
                attempt_started_ms: 0,
            },
        );
        // Service-generated gap wants are unconnected by
        // construction; a caller orphan want for an
        // already-connected slot needs a resolve scan.
        if allow_evict && matches!(key, RepairKey::Orphan { .. }) && self.is_connected(key.slot()) {
            self.orphan_resolve_dirty = true;
        }
        self.metrics.wants_added = self.metrics.wants_added.saturating_add(1);
        match evicted {
            Some(evicted) => WantOutcome::AddedEvicting { evicted },
            None => WantOutcome::Added,
        }
    }

    /// Want one missing shred (normal priority).
    pub fn want_shred(&mut self, slot: u64, index: u32, now_ms: u64) -> WantOutcome {
        self.want(
            RepairKey::WindowIndex { slot, index },
            Priority::Normal,
            now_ms,
        )
    }

    /// Want extent discovery for a slot (high priority: per-index
    /// repair cannot be planned until the extent is known).
    pub fn want_highest(&mut self, slot: u64, now_ms: u64) -> WantOutcome {
        self.want(
            RepairKey::HighestWindowIndex { slot },
            Priority::High,
            now_ms,
        )
    }

    /// Want the ancestor chain of an orphan slot (high priority:
    /// replay is blocked behind ancestry).
    pub fn want_orphan(&mut self, slot: u64, now_ms: u64) -> WantOutcome {
        self.want(RepairKey::Orphan { slot }, Priority::High, now_ms)
    }

    /// Want ancestor hashes for a slot (normal priority).
    pub fn want_ancestor_hashes(&mut self, slot: u64, now_ms: u64) -> WantOutcome {
        self.want(RepairKey::AncestorHashes { slot }, Priority::Normal, now_ms)
    }

    /// Apply a verified-leaf FEC census to the want set.
    /// Recoverable sets cancel every data want in the set;
    /// deficit sets want only the deficit indices and cancel
    /// surplus data wants in the set (they will be recovered,
    /// not repaired — requesting them anyway is the
    /// amplification this exists to stop). Cancelling a want
    /// also cancels its outstanding/hedged requests with no
    /// peer penalty. Wants outside the set are untouched.
    pub fn apply_fec_observation(
        &mut self,
        observation: &FecSetObservation,
        priority: Priority,
        now_ms: u64,
    ) -> FecWantOutcome {
        let now = self.clamp_now(now_ms);
        if !self.slot_in_horizon(observation.slot) {
            return FecWantOutcome::Invalid {
                reason: "slot outside repair horizon",
            };
        }
        if observation.slot <= self.root_slot {
            return FecWantOutcome::RejectedRooted {
                root_slot: self.root_slot,
            };
        }
        let (verified_leaves, request_indices) = match plan_fec_repair(observation) {
            FecRepairPlan::Invalid { reason } => return FecWantOutcome::Invalid { reason },
            FecRepairPlan::Recoverable { verified_leaves } => (verified_leaves, Vec::new()),
            FecRepairPlan::Deficit {
                verified_leaves,
                request_indices,
                ..
            } => (verified_leaves, request_indices),
        };
        let fec = observation.fec_set_index;
        let surplus: Vec<RepairKey> = self
            .wants
            .keys()
            .filter(|key| match key {
                RepairKey::WindowIndex { slot, index } => {
                    *slot == observation.slot
                        && *index >= fec
                        && *index < fec + FEC_DATA_SHREDS
                        && !request_indices.contains(index)
                }
                _ => false,
            })
            .copied()
            .collect();
        let cancelled = surplus.len();
        for key in surplus {
            self.cancel_want(&key);
        }
        if request_indices.is_empty() {
            self.metrics.fec_recoverable_wants_cancelled = self
                .metrics
                .fec_recoverable_wants_cancelled
                .saturating_add(cancelled as u64);
            return FecWantOutcome::Recoverable {
                verified_leaves,
                cancelled_wants: cancelled,
            };
        }
        self.metrics.fec_surplus_wants_cancelled = self
            .metrics
            .fec_surplus_wants_cancelled
            .saturating_add(cancelled as u64);
        self.metrics.fec_deficit_wants_planned = self
            .metrics
            .fec_deficit_wants_planned
            .saturating_add(request_indices.len() as u64);
        let mut rejected_capacity = 0usize;
        for &index in &request_indices {
            let outcome = self.want_inner(
                RepairKey::WindowIndex {
                    slot: observation.slot,
                    index,
                },
                priority,
                now,
                true,
            );
            if outcome == WantOutcome::RejectedCapacity {
                rejected_capacity += 1;
            }
        }
        FecWantOutcome::Deficit {
            verified_leaves,
            deficit: request_indices.len() as u32,
            request_indices,
            cancelled_surplus: cancelled,
            rejected_capacity,
        }
    }

    /// Cancel a want (e.g. the slot completed via Turbine).
    /// Cancels any outstanding request without penalising the
    /// peer. Returns true if a want was present.
    pub fn cancel_want(&mut self, key: &RepairKey) -> bool {
        if self.wants.remove(key).is_none() {
            return false;
        }
        let nonces: Vec<u32> = self
            .outstanding_by_key
            .get(key)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        for nonce in nonces {
            self.take_outstanding(nonce);
        }
        true
    }

    pub fn is_wanted(&self, key: &RepairKey) -> bool {
        self.wants.contains_key(key)
    }

    pub fn outstanding(&self) -> Vec<OutstandingRequest> {
        self.outstanding.values().copied().collect()
    }

    /// Highest shred index reported for a slot, if any.
    /// Corroborated extent only: second-highest
    /// distinct-peer report or authenticated last-in-slot.
    pub fn highest_known(&self, slot: u64) -> Option<u32> {
        self.highest_known.get(&slot).copied()
    }

    /// Distinct peers that reported an extent for `slot`.
    pub fn highest_reporters(&self, slot: u64) -> usize {
        self.highest_reports.get(&slot).map_or(0, |r| r.len())
    }

    // -----------------------------------------------------------------
    // Peer selection + dispatch
    // -----------------------------------------------------------------

    fn peer_eligible(&self, peer: &PeerState, now: u64) -> bool {
        let Some(endpoint) = peer.info.endpoint else {
            return false;
        };
        // Screen non-public endpoints; version 0 does not
        // bypass a configured shred-version gate.
        if endpoint.port() == 0
            || (!self.config.allow_non_public_endpoints && !is_public_ip(endpoint.ip()))
        {
            return false;
        }
        if self.config.shred_version != 0 && peer.info.shred_version != self.config.shred_version {
            return false;
        }
        if self.config.require_stake && peer.info.stake == 0 {
            return false;
        }
        if peer.cooldown_until_ms > now {
            return false;
        }
        if self.config.peer_stale_ms != 0
            && now.saturating_sub(peer.last_seen_ms) > self.config.peer_stale_ms
        {
            return false;
        }
        true
    }

    /// Eligible and below the per-peer outstanding cap. A peer
    /// failing only this check (or only its token bucket) makes
    /// the outcome *throttled*, not *no peer*: peers exist, they
    /// are just saturated.
    fn peer_selectable(&self, peer: &PeerState, now: u64) -> bool {
        self.peer_eligible(peer, now) && peer.outstanding < self.config.max_outstanding_per_peer
    }

    /// Integer selection score; higher is better. Success EWMA
    /// dominates, stake is a coarse bucket (log2), latency and
    /// outstanding load subtract, and a rendezvous hash spreads
    /// otherwise-equal peers deterministically per key.
    fn peer_score(peer: &PeerState, key: &RepairKey) -> i64 {
        let stake_bucket = 64 - peer.info.stake.leading_zeros() as i64; // 0..=64
        let latency_penalty = peer
            .latency_ewma_ms
            .map(|ms| (ms.min(5_000) / 10) as i64)
            .unwrap_or(0);
        i64::from(peer.success_permille) + stake_bucket * 10
            - latency_penalty
            - peer.outstanding as i64 * 75
            + (peer_key_hash(&peer.info.id, key) % 16) as i64
    }

    /// Pick a peer for `key`. Returns `Err(true)` when peers were
    /// eligible but every one's token bucket was empty (throttled),
    /// `Err(false)` when no peer was eligible at all.
    /// `any_eligible` / `any_candidate` are the caller's per-tick
    /// census: eligibility cannot change mid-tick, and
    /// when no peer is selectable with tokens for this cost class
    /// the scan below cannot succeed, so it is skipped instead of
    /// rescanning every peer for every want (wants x peers CPU
    /// when all peers are stale/cooling/saturated).
    #[allow(clippy::too_many_arguments)]
    /// `hard_exclude` peers are never picked (peers already
    /// holding a parallel request for this want); `avoid` is the
    /// soft previous-peer preference with sole-option fallback.
    fn select_peer(
        &mut self,
        key: &RepairKey,
        hard_exclude: &[PeerId],
        avoid: Option<PeerId>,
        now: u64,
        any_eligible: bool,
        any_candidate: bool,
        eligible_ids: &[PeerId],
    ) -> Result<PeerId, bool> {
        if !any_candidate {
            return Err(any_eligible);
        }
        let cost = request_cost(key);
        // Per-peer buckets are refilled once per tick by the
        // caller (refilling all peers per dispatch was
        // O(dispatches x peers) CPU).
        let pick = |service: &Self, exclude: Option<PeerId>| -> Option<PeerId> {
            let mut best: Option<(i64, PeerId)> = None;
            // Scan only the tick's eligible census, not
            // every registered peer per dispatch (ineligible
            // Sybil/stale entries cannot be picked anyway).
            for peer in eligible_ids.iter().filter_map(|id| service.peers.get(id)) {
                if Some(peer.info.id) == exclude || hard_exclude.contains(&peer.info.id) {
                    continue;
                }
                if !service.peer_selectable(peer, now) || !peer.bucket.has_tokens(cost) {
                    continue;
                }
                let score = Self::peer_score(peer, key);
                // Strictly-greater replacement over id-ordered
                // iteration makes ties resolve to the lowest id.
                if best.map(|(s, _)| score > s).unwrap_or(true) {
                    best = Some((score, peer.info.id));
                }
            }
            best.map(|(_, id)| id)
        };
        // First try avoiding the previous peer; fall back to it
        // only when it is the sole option.
        if let Some(id) = pick(self, avoid) {
            return Ok(id);
        }
        if avoid.is_some()
            && let Some(id) = pick(self, None)
        {
            return Ok(id);
        }
        // Distinguish throttled (eligible peers exist, no tokens)
        // from no-peer, using the caller's census.
        Err(any_eligible)
    }

    /// Per-cost-class candidate census contribution of
    /// one peer, `[cost 1, cost 4, cost 8]`: selectable (eligible
    /// and below the outstanding cap) with enough bucket tokens.
    fn candidate_contrib(&self, peer: &PeerId, now: u64) -> [bool; 3] {
        match self.peers.get(peer) {
            Some(state) if self.peer_selectable(state, now) => [
                state.bucket.has_tokens(SERVE_COST_SHRED),
                state.bucket.has_tokens(SERVE_COST_ORPHAN),
                state.bucket.has_tokens(SERVE_COST_ANCESTOR),
            ],
            _ => [false; 3],
        }
    }

    fn alloc_nonce(&mut self, key: &RepairKey, peer: &PeerId) -> u32 {
        // Bounded derivation attempts, then linear probing.
        // Occupied nonces (outstanding + tombstones) are at most
        // ~131k of 2^32, so probing terminates quickly; an
        // unbounded retry loop is never reachable.
        for attempt in 0..1_024u32 {
            let _ = attempt;
            let nonce = match self.nonce_secret {
                Some(secret) => {
                    self.nonce_counter = self.nonce_counter.wrapping_add(1);
                    // Multi-round ARX-style mixing (still not a
                    // MAC; see set_nonce_secret honest limit).
                    let mut h = mix64(
                        self.nonce_counter.rotate_left(23)
                            ^ key_hash(key, 0x006e_6f6e_6365)
                            ^ self.nonce_counter.wrapping_mul(0x9E37_79B9_7F4A_7C15),
                    );
                    for chunk in secret.as_chunks::<8>().0 {
                        h = mix64(h.rotate_left(17) ^ u64::from_le_bytes(*chunk));
                        h ^= h >> 29;
                    }
                    for chunk in peer.as_chunks::<8>().0 {
                        h = mix64(h.rotate_left(31) ^ u64::from_le_bytes(*chunk));
                    }
                    h = mix64(h ^ self.nonce_counter);
                    (h >> 32) as u32 ^ h as u32
                }
                None => {
                    let nonce = self.next_nonce;
                    self.next_nonce = self.next_nonce.wrapping_add(1);
                    if self.next_nonce == 0 {
                        self.next_nonce = 1;
                    }
                    nonce
                }
            };
            if nonce != 0
                && !self.outstanding.contains_key(&nonce)
                && !self.recent_nonce_set.contains(&nonce)
            {
                // Tombstone: never reissue inside the window.
                self.recent_nonces.push_back(nonce);
                self.recent_nonce_set.insert(nonce);
                while self.recent_nonces.len() > HARD_MAX_RECENT_NONCES {
                    if let Some(old) = self.recent_nonces.pop_front() {
                        self.recent_nonce_set.remove(&old);
                    }
                }
                return nonce;
            }
        }
        // Probing fallback from the sequential cursor.
        loop {
            let nonce = self.next_nonce;
            self.next_nonce = self.next_nonce.wrapping_add(1);
            if self.next_nonce == 0 {
                self.next_nonce = 1;
            }
            if nonce != 0
                && !self.outstanding.contains_key(&nonce)
                && !self.recent_nonce_set.contains(&nonce)
            {
                self.recent_nonces.push_back(nonce);
                self.recent_nonce_set.insert(nonce);
                while self.recent_nonces.len() > HARD_MAX_RECENT_NONCES {
                    if let Some(old) = self.recent_nonces.pop_front() {
                        self.recent_nonce_set.remove(&old);
                    }
                }
                return nonce;
            }
        }
    }

    fn backoff_ms(&self, key: &RepairKey, attempts: u32) -> u64 {
        let shift = attempts.saturating_sub(1).min(20);
        let base = self
            .config
            .base_backoff_ms
            .checked_shl(shift)
            .unwrap_or(u64::MAX)
            .min(self.config.max_backoff_ms);
        let jitter_span = base / 4 + 1;
        base.saturating_add(key_hash(key, u64::from(attempts)) % jitter_span)
    }

    fn take_outstanding(&mut self, nonce: u32) -> Option<OutstandingRequest> {
        let req = self.outstanding.remove(&nonce)?;
        self.invalid_by_nonce.remove(&nonce);
        if let Some(set) = self.outstanding_by_key.get_mut(&req.key) {
            set.remove(&nonce);
            if set.is_empty() {
                self.outstanding_by_key.remove(&req.key);
            }
        }
        if let Some(peer) = self.peers.get_mut(&req.peer) {
            peer.outstanding = peer.outstanding.saturating_sub(1);
        }
        Some(req)
    }

    /// After a failed/empty/removed attempt: schedule the retry or
    /// abandon the want when attempts are exhausted. `immediate`
    /// skips backoff (peer removed, not at fault).
    fn requeue_or_abandon(
        &mut self,
        key: RepairKey,
        now: u64,
        immediate: bool,
    ) -> Option<AbandonedWant> {
        // A hedged parallel request is still outstanding
        // for this want; its outcome decides retry/abandon, so
        // one loser's failure neither requeues nor abandons.
        if self.outstanding_by_key.contains_key(&key) {
            return None;
        }
        let want = self.wants.get(&key).copied()?;
        if want.attempts >= self.config.max_attempts {
            self.wants.remove(&key);
            self.metrics.abandoned = self.metrics.abandoned.saturating_add(1);
            return Some(AbandonedWant {
                key,
                attempts: want.attempts,
                last_peer: want.last_peer,
            });
        }
        let retry_at = if immediate {
            now
        } else {
            now.saturating_add(self.backoff_ms(&key, want.attempts.max(1)))
        };
        if let Some(want) = self.wants.get_mut(&key) {
            want.next_eligible_ms = retry_at;
        }
        None
    }

    /// Expire every outstanding request past its deadline, applying
    /// timeout penalties and cooldowns. Returns (timed out count,
    /// abandoned wants).
    fn expire_timeouts(&mut self, now: u64) -> (usize, Vec<AbandonedWant>) {
        let expired: Vec<u32> = self
            .outstanding
            .values()
            .filter(|req| now > req.deadline_ms)
            .map(|req| req.nonce)
            .collect();
        let mut abandoned = Vec::new();
        for nonce in &expired {
            if let Some(req) = self.take_outstanding(*nonce) {
                self.apply_timeout(&req, now);
                if let Some(done) = self.requeue_or_abandon(req.key, now, false) {
                    abandoned.push(done);
                }
            }
        }
        (expired.len(), abandoned)
    }

    fn apply_timeout(&mut self, req: &OutstandingRequest, now: u64) {
        self.metrics.timeouts = self.metrics.timeouts.saturating_add(1);
        let config = self.config;
        if let Some(peer) = self.peers.get_mut(&req.peer) {
            peer.timeouts = peer.timeouts.saturating_add(1);
            peer.consecutive_timeouts = peer.consecutive_timeouts.saturating_add(1);
            peer.debit_failure();
            if peer.consecutive_timeouts >= config.cooldown_after_timeouts {
                let shift = peer.cooldown_episodes.min(20);
                let cooldown = config
                    .base_cooldown_ms
                    .checked_shl(shift)
                    .unwrap_or(u64::MAX)
                    .min(config.max_cooldown_ms);
                peer.cooldown_until_ms = now.saturating_add(cooldown);
                peer.cooldown_episodes = peer.cooldown_episodes.saturating_add(1);
                peer.consecutive_timeouts = 0;
                self.metrics.cooldowns_started = self.metrics.cooldowns_started.saturating_add(1);
            }
        }
    }

    /// Charge both buckets (both already checked by the caller),
    /// register the outstanding request, and build the dispatch.
    /// A hedge (`hedge: true`) shares the want's current attempt
    /// number and does not advance it.
    #[allow(clippy::too_many_arguments)]
    fn dispatch_to(
        &mut self,
        key: RepairKey,
        peer_id: PeerId,
        priority: Priority,
        attempt: u32,
        hedge: bool,
        now: u64,
        candidates: &mut [usize; 3],
    ) -> RepairDispatch {
        let cost = request_cost(&key);
        let contrib_before = self.candidate_contrib(&peer_id, now);
        self.global_bucket.charge_n(cost);
        let nonce = self.alloc_nonce(&key, &peer_id);
        let deadline = now.saturating_add(self.config.request_timeout_ms);
        let endpoint = {
            let peer = self
                .peers
                .get_mut(&peer_id)
                .expect("selected peer is registered");
            peer.bucket.charge_n(cost);
            peer.outstanding += 1;
            peer.sent = peer.sent.saturating_add(1);
            peer.info.endpoint.expect("eligible peer has endpoint")
        };
        // The dispatch drained this peer's bucket and raised its
        // outstanding count; refresh only its census contribution.
        let contrib_after = self.candidate_contrib(&peer_id, now);
        for ((count, before), after) in candidates.iter_mut().zip(contrib_before).zip(contrib_after)
        {
            *count = count
                .saturating_sub(usize::from(before))
                .saturating_add(usize::from(after));
        }
        self.outstanding.insert(
            nonce,
            OutstandingRequest {
                key,
                peer: peer_id,
                attempt,
                nonce,
                sent_ms: now,
                deadline_ms: deadline,
                hedge,
            },
        );
        self.outstanding_by_key
            .entry(key)
            .or_default()
            .insert(nonce);
        if let Some(state) = self.wants.get_mut(&key) {
            state.attempts = attempt;
            state.last_peer = Some(peer_id);
            if hedge {
                state.hedges_used = state.hedges_used.saturating_add(1);
            } else {
                state.hedges_used = 0;
                state.attempt_started_ms = now;
            }
        }
        self.metrics.dispatches = self.metrics.dispatches.saturating_add(1);
        if hedge {
            self.metrics.hedges_dispatched = self.metrics.hedges_dispatched.saturating_add(1);
        }
        RepairDispatch {
            key,
            peer: peer_id,
            endpoint,
            priority,
            attempt,
            nonce,
            sent_ms: now,
            deadline_ms: deadline,
            hedge,
        }
    }

    /// Advance the service: expire timeouts, then dispatch
    /// eligible wants in deterministic priority order subject to
    /// outstanding caps and both token buckets. With
    /// `hedge_fanout > 1` it also emits hedged parallel
    /// dispatches (see the hedge phase in the body).
    pub fn tick(&mut self, now_ms: u64) -> TickOutcome {
        let now = self.clamp_now(now_ms);
        let (timed_out, abandoned) = self.expire_timeouts(now);
        self.global_bucket.refill(
            self.config.global_requests_per_sec,
            self.config.global_burst,
            now,
        );
        let (rate, burst) = (
            self.config.per_peer_requests_per_sec,
            self.config.per_peer_burst,
        );
        for peer in self.peers.values_mut() {
            peer.bucket.refill(rate, burst, now);
        }
        // Census: eligibility is static during a tick
        // (cooldown/staleness/endpoint/version/stake do not move;
        // only bucket tokens and outstanding counts do, and both
        // are accounted per dispatch below). Lets `select_peer`
        // skip its full peer scan for wants no peer could take.
        let eligible_ids: Vec<PeerId> = self
            .peers
            .values()
            .filter(|p| self.peer_eligible(p, now))
            .map(|p| p.info.id)
            .collect();
        let any_eligible = !eligible_ids.is_empty();
        let mut candidates = [0usize; 3];
        for id in &eligible_ids {
            let contrib = self.candidate_contrib(id, now);
            for (count, yes) in candidates.iter_mut().zip(contrib) {
                *count += usize::from(yes);
            }
        }
        // When no dispatch is possible at all
        // (outstanding cap full, global bucket below the cheapest
        // cost class, or no candidate peer for any class), count
        // the outcome in one unsorted pass instead of sorting
        // every want per tick. Counts are identical to the main
        // loop's: it would visit every want (zero dispatches, so
        // the per-tick dispatch cap never truncates counting)
        // and classify each exactly as below.
        let outstanding_full = self.outstanding.len() >= self.config.max_outstanding;
        let global_empty = !self.global_bucket.has_tokens(SERVE_COST_SHRED);
        if outstanding_full || global_empty || candidates.iter().all(|&c| c == 0) {
            let mut outcome = TickOutcome {
                dispatches: Vec::new(),
                abandoned,
                timed_out,
                throttled: 0,
                no_peer: 0,
                in_backoff: 0,
                already_outstanding: 0,
                hedges: 0,
            };
            for (key, want) in &self.wants {
                if self.outstanding_by_key.contains_key(key) {
                    outcome.already_outstanding += 1;
                } else if want.next_eligible_ms > now {
                    outcome.in_backoff += 1;
                } else if outstanding_full || global_empty || any_eligible {
                    outcome.throttled += 1;
                } else {
                    outcome.no_peer += 1;
                }
            }
            self.metrics.throttled = self
                .metrics
                .throttled
                .saturating_add(outcome.throttled as u64);
            self.metrics.no_peer = self.metrics.no_peer.saturating_add(outcome.no_peer as u64);
            return outcome;
        }

        let mut ordered: Vec<(RepairKey, WantState)> =
            self.wants.iter().map(|(k, w)| (*k, *w)).collect();
        ordered.sort_by(|(ka, wa), (kb, wb)| {
            wb.priority
                .cmp(&wa.priority)
                .then_with(|| ka.slot().cmp(&kb.slot()))
                .then_with(|| wa.enqueued_ms.cmp(&wb.enqueued_ms))
                .then_with(|| ka.cmp(kb))
        });

        let mut outcome = TickOutcome {
            dispatches: Vec::new(),
            abandoned,
            timed_out,
            throttled: 0,
            no_peer: 0,
            in_backoff: 0,
            already_outstanding: 0,
            hedges: 0,
        };

        for (key, want) in &ordered {
            let (key, want) = (*key, *want);
            if outcome.dispatches.len() >= self.config.max_dispatch_per_tick {
                break;
            }
            // The want may have been resolved/pruned mid-tick by
            // expiry handling; re-check presence.
            if !self.wants.contains_key(&key) {
                continue;
            }
            if self.outstanding_by_key.contains_key(&key) {
                outcome.already_outstanding += 1;
                continue;
            }
            if want.next_eligible_ms > now {
                outcome.in_backoff += 1;
                continue;
            }
            if self.outstanding.len() >= self.config.max_outstanding {
                outcome.throttled += 1;
                continue;
            }
            let cost = request_cost(&key);
            if !self.global_bucket.has_tokens(cost) {
                outcome.throttled += 1;
                continue;
            }
            let cost_class = match cost {
                SERVE_COST_SHRED => 0,
                SERVE_COST_ORPHAN => 1,
                _ => 2,
            };
            match self.select_peer(
                &key,
                &[],
                want.last_peer,
                now,
                any_eligible,
                candidates[cost_class] > 0,
                &eligible_ids,
            ) {
                Ok(peer_id) => {
                    let attempt = want.attempts.saturating_add(1);
                    let dispatch = self.dispatch_to(
                        key,
                        peer_id,
                        want.priority,
                        attempt,
                        false,
                        now,
                        &mut candidates,
                    );
                    outcome.dispatches.push(dispatch);
                }
                Err(true) => outcome.throttled += 1,
                Err(false) => outcome.no_peer += 1,
            }
        }
        // Hedged repair: a High/Critical WindowIndex want
        // whose earliest parallel request has aged past
        // `hedge_after_ms` is re-asked of a distinct peer. Every
        // anti-amplification bound still applies: fanout cap,
        // global/per-peer outstanding caps, both token buckets
        // charged at full request cost, per-tick dispatch cap,
        // and no hedging of the large-response kinds or of
        // Low/Normal wants. A hedge shares the attempt number,
        // so it cannot burn the want's attempt budget.
        if self.config.hedge_fanout > 1 {
            for (key, _) in &ordered {
                if outcome.dispatches.len() >= self.config.max_dispatch_per_tick {
                    break;
                }
                let key = *key;
                // Re-read: the snapshot predates this tick's own
                // dispatches, whose attempts must not hedge yet.
                let Some(want) = self.wants.get(&key).copied() else {
                    continue;
                };
                if want.priority < Priority::High || !matches!(key, RepairKey::WindowIndex { .. }) {
                    continue;
                }
                let Some(nonces) = self.outstanding_by_key.get(&key) else {
                    continue;
                };
                if nonces.len() >= self.config.hedge_fanout as usize
                    || want.hedges_used >= self.config.hedge_fanout - 1
                {
                    continue;
                }
                let hedge_due_ms = want.attempt_started_ms.saturating_add(
                    self.config
                        .hedge_after_ms
                        .saturating_mul(u64::from(want.hedges_used) + 1),
                );
                if now < hedge_due_ms {
                    continue;
                }
                let parallel: Vec<OutstandingRequest> = nonces
                    .iter()
                    .filter_map(|nonce| self.outstanding.get(nonce).copied())
                    .collect();
                if self.outstanding.len() >= self.config.max_outstanding {
                    outcome.throttled += 1;
                    continue;
                }
                let cost = request_cost(&key);
                if !self.global_bucket.has_tokens(cost) {
                    outcome.throttled += 1;
                    continue;
                }
                let hard_exclude: Vec<PeerId> = parallel.iter().map(|req| req.peer).collect();
                match self.select_peer(
                    &key,
                    &hard_exclude,
                    None,
                    now,
                    any_eligible,
                    candidates[0] > 0,
                    &eligible_ids,
                ) {
                    Ok(peer_id) => {
                        let dispatch = self.dispatch_to(
                            key,
                            peer_id,
                            want.priority,
                            want.attempts.max(1),
                            true,
                            now,
                            &mut candidates,
                        );
                        outcome.hedges += 1;
                        outcome.dispatches.push(dispatch);
                    }
                    Err(true) => outcome.throttled += 1,
                    Err(false) => outcome.no_peer += 1,
                }
            }
        }
        self.metrics.throttled = self
            .metrics
            .throttled
            .saturating_add(outcome.throttled as u64);
        self.metrics.no_peer = self.metrics.no_peer.saturating_add(outcome.no_peer as u64);
        outcome
    }

    // -----------------------------------------------------------------
    // Responses
    // -----------------------------------------------------------------

    /// Shared response gate: resolve (peer, nonce) to the
    /// outstanding request, expiring it first if past deadline.
    /// `Err` carries the rejection reason as a discriminant the
    /// callers map onto their verdict enums.
    fn gate_response(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        now: u64,
    ) -> Result<OutstandingRequest, ResponseGate> {
        let req = match self.outstanding.get(&nonce).copied() {
            Some(req) => req,
            None => {
                self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
                return Err(ResponseGate::UnknownNonce);
            }
        };
        if &req.peer != peer {
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            return Err(ResponseGate::WrongPeer {
                key: req.key,
                expected_peer: req.peer,
            });
        }
        if now > req.deadline_ms {
            self.take_outstanding(nonce);
            self.apply_timeout(&req, now);
            self.requeue_or_abandon(req.key, now, false);
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            return Err(ResponseGate::Expired { key: req.key });
        }
        Ok(req)
    }

    fn fulfil(&mut self, req: &OutstandingRequest, now: u64) {
        self.take_outstanding(req.nonce);
        // First answer wins; hedged parallel requests for
        // the same want are cancelled with no credit or penalty,
        // and a late loser response is then an unknown nonce.
        let losers: Vec<u32> = self
            .outstanding_by_key
            .get(&req.key)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        for nonce in losers {
            self.take_outstanding(nonce);
        }
        self.wants.remove(&req.key);
        if let Some(peer) = self.peers.get_mut(&req.peer) {
            peer.credit_success(now.saturating_sub(req.sent_ms));
            peer.last_seen_ms = now;
        }
        self.metrics.fulfilled = self.metrics.fulfilled.saturating_add(1);
    }

    /// Account one malformed/mismatched response from
    /// the expected peer. Debits the peer; on exhausting
    /// [`MAX_INVALID_RESPONSES_PER_REQUEST`] the request is
    /// terminated and the want requeued with backoff, so a peer
    /// cannot spam junk for the whole deadline (and beyond, via
    /// retries) at no cost. Wrong-peer/unknown-nonce responses
    /// never reach here: they are spoofable and unattributable.
    fn note_invalid_response(&mut self, req: &OutstandingRequest, now: u64) {
        self.metrics.invalid_responses = self.metrics.invalid_responses.saturating_add(1);
        if let Some(peer) = self.peers.get_mut(&req.peer) {
            peer.debit_failure();
        }
        let count = {
            let entry = self.invalid_by_nonce.entry(req.nonce).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        if count >= MAX_INVALID_RESPONSES_PER_REQUEST {
            self.metrics.response_budget_exhausted =
                self.metrics.response_budget_exhausted.saturating_add(1);
            self.take_outstanding(req.nonce);
            self.requeue_or_abandon(req.key, now, false);
        }
    }

    /// A shred arrived in answer to a repair request. Fulfils a
    /// `WindowIndex` want only on exact (slot, index) match, and a
    /// `HighestWindowIndex` want on slot match (recording the
    /// reported extent). Shred validity is the caller's job; see
    /// module docs.
    pub fn on_shred_response(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        slot: u64,
        index: u32,
        now_ms: u64,
    ) -> ShredResponseVerdict {
        self.on_shred_response_with_evidence(peer, nonce, slot, index, now_ms, false)
    }

    /// Like `on_shred_response`, but
    /// `authenticated_last_in_slot` asserts the caller verified
    /// a leader-signed last-in-slot shred at `index`; only then
    /// may one response set (or correct down) the extent.
    pub fn on_shred_response_with_evidence(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        slot: u64,
        index: u32,
        now_ms: u64,
        authenticated_last_in_slot: bool,
    ) -> ShredResponseVerdict {
        self.on_shred_response_inner(
            peer,
            nonce,
            slot,
            index,
            now_ms,
            authenticated_last_in_slot,
            None,
        )
    }

    /// Shred response cross-checked against local
    /// blockstore ground truth. A `WindowIndex` answer beyond
    /// the locally known slot extent, or a `HighestWindowIndex`
    /// report contradicting the known extent, is a forgery
    /// against local truth: `KeyMismatch`, the expected peer is
    /// debited under the invalid-response budget, nothing is
    /// recorded (in particular no provisional extent report),
    /// and the want stays outstanding. The check runs only
    /// after the (peer, nonce, deadline) gate, so wrong-peer or
    /// unknown-nonce spam stays unattributable. Where the
    /// blockstore knows no extent this is exactly
    /// [`Self::on_shred_response`]; shred-byte validity remains
    /// the caller's job either way.
    pub fn on_shred_response_checked(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        slot: u64,
        index: u32,
        store: &LocalBlockstore,
        now_ms: u64,
    ) -> ShredResponseVerdict {
        self.on_shred_response_inner(peer, nonce, slot, index, now_ms, false, Some(store))
    }

    #[allow(clippy::too_many_arguments)]
    fn on_shred_response_inner(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        slot: u64,
        index: u32,
        now_ms: u64,
        authenticated_last_in_slot: bool,
        store: Option<&LocalBlockstore>,
    ) -> ShredResponseVerdict {
        let now = self.clamp_now(now_ms);
        let req = match self.gate_response(peer, nonce, now) {
            Ok(req) => req,
            Err(ResponseGate::UnknownNonce) => return ShredResponseVerdict::UnknownNonce,
            Err(ResponseGate::WrongPeer { key, expected_peer }) => {
                return ShredResponseVerdict::WrongPeer { key, expected_peer };
            }
            Err(ResponseGate::Expired { key }) => return ShredResponseVerdict::Expired { key },
        };
        let matches = match req.key {
            RepairKey::WindowIndex { slot: s, index: i } => s == slot && i == index,
            RepairKey::HighestWindowIndex { slot: s } => s == slot && index < MAX_SHREDS_PER_SLOT,
            _ => false,
        };
        if !matches {
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.note_invalid_response(&req, now);
            return ShredResponseVerdict::KeyMismatch { key: req.key };
        }
        // Local ground truth beats the answering peer. A
        // shred index past the known extent cannot exist, and a
        // highest-index report unequal to the known extent is
        // false in either direction (inflating it would plan
        // repair for shreds that do not exist; deflating it
        // would hide missing shreds).
        if let Some(store) = store
            && let Some(extent) = store.known_extent(slot)
            && match req.key {
                RepairKey::WindowIndex { .. } => index > extent,
                RepairKey::HighestWindowIndex { .. } => index != extent,
                _ => false,
            }
        {
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.note_invalid_response(&req, now);
            if let Some(state) = self.peers.get_mut(peer) {
                state.conflicts = state.conflicts.saturating_add(1);
            }
            return ShredResponseVerdict::KeyMismatch { key: req.key };
        }
        if matches!(req.key, RepairKey::HighestWindowIndex { .. }) && slot > self.root_slot {
            // One peer's word never sets the extent.
            // A far-future report must not evict nearer-root
            // extent state from a full table (same flaw as
            // parents/hashes): it is answered but not retained,
            // so neither table grows past its cap nor sheds the
            // near-root entries. `recorded_new` stays false, so
            // the want backs off instead of ping-ponging.
            let extent_retained = self.highest_reports.contains_key(&slot)
                || self.highest_reports.len() < self.config.max_highest_known
                || self
                    .highest_reports
                    .keys()
                    .next_back()
                    .is_some_and(|&farthest| slot < farthest);
            if extent_retained && !self.highest_reports.contains_key(&slot) {
                while self.highest_reports.len() >= self.config.max_highest_known {
                    // Evict farthest-future, retain
                    // near-root (same policy as parents/hashes);
                    // evicting the smallest slot let far-future
                    // extent state force re-requests near the root.
                    match self.highest_reports.keys().next_back().copied() {
                        Some(farthest) => {
                            self.highest_reports.remove(&farthest);
                            self.highest_known.remove(&farthest);
                        }
                        None => break,
                    }
                }
            }
            let (recorded_new, reporters, corroborated) = if extent_retained {
                let reports = self.highest_reports.entry(slot).or_default();
                // Keep each peer's highest report; cap reporters.
                // A report that records no new information
                // (this peer already reported at least this extent,
                // or the reporter cap dropped it) is no-progress.
                let recorded_new = (reports.len() < 64 || reports.contains_key(peer))
                    && reports.get(peer).is_none_or(|&prior| index > prior);
                if reports.len() < 64 || reports.contains_key(peer) {
                    let entry = reports.entry(*peer).or_insert(index);
                    *entry = (*entry).max(index);
                }
                let reporters = reports.len();
                let mut extents: Vec<u32> = reports.values().copied().collect();
                extents.sort_unstable_by(|a, b| b.cmp(a));
                (recorded_new, reporters, extents.get(1).copied())
            } else {
                (false, 1, None)
            };
            // A report equal to the locally known extent
            // is corroborated by ground truth, so it fulfils
            // without waiting for a second peer (a contradicting
            // report was already rejected above).
            let locally_corroborated =
                store.is_some_and(|store| store.known_extent(slot) == Some(index));
            if authenticated_last_in_slot || locally_corroborated {
                // Authenticated evidence sets/corrects the extent
                // (retained only under the cap rule above;
                // the want still fulfils on the evidence).
                if extent_retained {
                    self.highest_known.insert(slot, index);
                }
            } else if let Some(corroborated) = corroborated {
                let entry = self.highest_known.entry(slot).or_insert(corroborated);
                *entry = (*entry).max(corroborated);
                if corroborated < index {
                    self.take_outstanding(req.nonce);
                    // Immediate re-dispatch only seeks
                    // corroboration of *new* information. A repeat
                    // report backs off, so a sole/repeat peer
                    // cannot ping-pong dispatch/response at bucket
                    // rate and burn the want's attempts with zero
                    // progress. No debit: the peer may be honest.
                    self.requeue_or_abandon(req.key, now, recorded_new);
                    return ShredResponseVerdict::Provisional {
                        key: req.key,
                        reported_index: index,
                        reporters,
                    };
                }
            } else {
                self.take_outstanding(req.nonce);
                self.requeue_or_abandon(req.key, now, recorded_new);
                return ShredResponseVerdict::Provisional {
                    key: req.key,
                    reported_index: index,
                    reporters,
                };
            }
        }
        let latency_ms = now.saturating_sub(req.sent_ms);
        self.fulfil(&req, now);
        ShredResponseVerdict::Fulfilled {
            key: req.key,
            attempt: req.attempt,
            latency_ms,
        }
    }

    /// A shred arrived without a repair request (Turbine). Cancels
    /// a matching want/outstanding request without crediting or
    /// penalising any peer. Returns true if a want was satisfied.
    pub fn on_shred_unsolicited(&mut self, slot: u64, index: u32) -> bool {
        let key = RepairKey::WindowIndex { slot, index };
        if self.cancel_want(&key) {
            self.metrics.fulfilled = self.metrics.fulfilled.saturating_add(1);
            self.metrics.fulfilled_unsolicited =
                self.metrics.fulfilled_unsolicited.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// A shred response with caller-verified evidence.
    /// Unlike [`Self::on_shred_response`] (caller-asserted
    /// slot/index), fulfilment here requires leader-signature
    /// and Merkle-proof verification, a non-zero chained root,
    /// a matching shred version, and exact FEC-set binding;
    /// a coding shred is reported as FEC progress
    /// ([`VerifiedShredVerdict::CodingLeaf`]) and never fulfils
    /// a data want. Failed evidence keeps the want outstanding
    /// and debits the expected peer under the invalid-response
    /// budget; wrong-peer/unknown-nonce spam stays
    /// unattributable and debits nobody.
    pub fn on_verified_shred_response(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        evidence: &VerifiedShredEvidence,
        now_ms: u64,
    ) -> VerifiedShredVerdict {
        let now = self.clamp_now(now_ms);
        let req = match self.gate_response(peer, nonce, now) {
            Ok(req) => req,
            Err(ResponseGate::UnknownNonce) => return VerifiedShredVerdict::UnknownNonce,
            Err(ResponseGate::WrongPeer { key, expected_peer }) => {
                return VerifiedShredVerdict::WrongPeer { key, expected_peer };
            }
            Err(ResponseGate::Expired { key }) => {
                return VerifiedShredVerdict::Expired { key };
            }
        };
        let matches = match req.key {
            RepairKey::WindowIndex { slot, index } => {
                evidence.slot == slot && evidence.index == index
            }
            RepairKey::HighestWindowIndex { slot } => {
                evidence.slot == slot && evidence.index < MAX_SHREDS_PER_SLOT
            }
            _ => false,
        };
        if !matches {
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.note_invalid_response(&req, now);
            return VerifiedShredVerdict::KeyMismatch { key: req.key };
        }
        if let Some(reason) = evidence.verification_error(self.config.shred_version) {
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.metrics.verified_responses_rejected =
                self.metrics.verified_responses_rejected.saturating_add(1);
            self.note_invalid_response(&req, now);
            return VerifiedShredVerdict::Unverified {
                key: req.key,
                reason,
            };
        }
        if evidence.kind == VerifiedShredKind::Coding {
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.metrics.verified_responses_rejected =
                self.metrics.verified_responses_rejected.saturating_add(1);
            self.metrics.coding_leaf_responses =
                self.metrics.coding_leaf_responses.saturating_add(1);
            self.note_invalid_response(&req, now);
            return VerifiedShredVerdict::CodingLeaf {
                key: req.key,
                leaf_index: FEC_DATA_SHREDS + (evidence.index - evidence.fec_set_index),
            };
        }
        // Evidence passed; reuse the exact fulfilment/provisional
        // logic. `last_in_slot` counts as authenticated extent
        // evidence only because signature+proof verified above.
        match self.on_shred_response_with_evidence(
            peer,
            nonce,
            evidence.slot,
            evidence.index,
            now,
            evidence.last_in_slot,
        ) {
            ShredResponseVerdict::Fulfilled {
                key,
                attempt,
                latency_ms,
            } => VerifiedShredVerdict::Fulfilled {
                key,
                attempt,
                latency_ms,
            },
            ShredResponseVerdict::Provisional {
                key,
                reported_index,
                reporters,
            } => VerifiedShredVerdict::Provisional {
                key,
                reported_index,
                reporters,
            },
            ShredResponseVerdict::UnknownNonce => VerifiedShredVerdict::UnknownNonce,
            ShredResponseVerdict::WrongPeer { key, expected_peer } => {
                VerifiedShredVerdict::WrongPeer { key, expected_peer }
            }
            ShredResponseVerdict::KeyMismatch { key } => VerifiedShredVerdict::KeyMismatch { key },
            ShredResponseVerdict::Expired { key } => VerifiedShredVerdict::Expired { key },
        }
    }

    /// An unsolicited (Turbine) shred with verified
    /// evidence. Only a verified *data* shred cancels a want;
    /// unverified or coding shreds cancel nothing (record a
    /// coding leaf in the FEC census instead). Returns true if
    /// a want was satisfied.
    pub fn on_verified_shred_unsolicited(&mut self, evidence: &VerifiedShredEvidence) -> bool {
        if evidence.kind != VerifiedShredKind::Data
            || evidence
                .verification_error(self.config.shred_version)
                .is_some()
        {
            self.metrics.verified_responses_rejected =
                self.metrics.verified_responses_rejected.saturating_add(1);
            if evidence.kind == VerifiedShredKind::Coding {
                self.metrics.coding_leaf_responses =
                    self.metrics.coding_leaf_responses.saturating_add(1);
            }
            return false;
        }
        self.on_shred_unsolicited(evidence.slot, evidence.index)
    }

    /// An orphan-chain response: `(slot, parent)` pairs starting
    /// at the requested slot, each next slot equal to the previous
    /// parent, strictly descending, at most
    /// [`MAX_ORPHAN_RESPONSES`] pairs.
    pub fn on_orphan_response(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        chain: &[(u64, u64)],
        now_ms: u64,
    ) -> OrphanResponseVerdict {
        self.on_orphan_response_inner(peer, nonce, chain, now_ms, None)
    }

    /// Orphan response cross-checked against local
    /// blockstore ground truth. Any pair whose parent
    /// contradicts a locally known parent poisons the whole
    /// response: nothing is recorded, the expected peer is
    /// debited (invalid-response budget + conflict count), and
    /// the want stays outstanding. Without this check the
    /// first writer wins and a forged chain becomes the
    /// recorded ancestry every later honest chain conflicts
    /// with. Pairs for slots the blockstore does not know are
    /// recorded as in [`Self::on_orphan_response`].
    pub fn on_orphan_response_checked(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        chain: &[(u64, u64)],
        store: &LocalBlockstore,
        now_ms: u64,
    ) -> OrphanResponseVerdict {
        self.on_orphan_response_inner(peer, nonce, chain, now_ms, Some(store))
    }

    fn on_orphan_response_inner(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        chain: &[(u64, u64)],
        now_ms: u64,
        store: Option<&LocalBlockstore>,
    ) -> OrphanResponseVerdict {
        let now = self.clamp_now(now_ms);
        let req = match self.gate_response(peer, nonce, now) {
            Ok(req) => req,
            Err(ResponseGate::UnknownNonce) => return OrphanResponseVerdict::UnknownNonce,
            Err(ResponseGate::WrongPeer { key, expected_peer }) => {
                return OrphanResponseVerdict::WrongPeer { key, expected_peer };
            }
            Err(ResponseGate::Expired { key }) => return OrphanResponseVerdict::Expired { key },
        };
        let requested = match req.key {
            RepairKey::Orphan { slot } => slot,
            key => {
                self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
                self.note_invalid_response(&req, now);
                return OrphanResponseVerdict::KeyMismatch { key };
            }
        };
        if chain.is_empty() {
            let retry_at_ms = self.empty_response(&req, now);
            return OrphanResponseVerdict::Empty { retry_at_ms };
        }
        if let Some(reason) = validate_orphan_chain(requested, chain) {
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.note_invalid_response(&req, now);
            return OrphanResponseVerdict::Malformed { reason };
        }
        // A pair contradicting local blockstore ground
        // truth poisons the whole response the same way, and is
        // checked first: local truth outranks repair-recorded
        // links, which a previous forged response may have set.
        if let Some(store) = store
            && store.orphan_chain_conflict(chain).is_some()
        {
            self.metrics.parent_conflicts = self.metrics.parent_conflicts.saturating_add(1);
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.note_invalid_response(&req, now);
            if let Some(state) = self.peers.get_mut(peer) {
                state.conflicts = state.conflicts.saturating_add(1);
            }
            return OrphanResponseVerdict::Malformed {
                reason: "parent conflicts with local blockstore",
            };
        }
        // A pair contradicting a recorded parent poisons the whole
        // response: record nothing, penalise the peer, keep the
        // want outstanding (fork choice is not decided here).
        for &(slot, parent) in chain {
            if let Some(&existing) = self.known_parents.get(&slot)
                && existing != parent
            {
                self.metrics.parent_conflicts = self.metrics.parent_conflicts.saturating_add(1);
                self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
                self.note_invalid_response(&req, now);
                if let Some(state) = self.peers.get_mut(peer) {
                    state.conflicts = state.conflicts.saturating_add(1);
                }
                return OrphanResponseVerdict::Malformed {
                    reason: "parent conflicts with recorded link",
                };
            }
        }
        for &(slot, parent) in chain {
            self.insert_parent(slot, parent);
        }
        self.fulfil(&req, now);
        self.metrics.orphan_responses_accepted =
            self.metrics.orphan_responses_accepted.saturating_add(1);
        let gap = self.orphan_gap(requested);
        // If the requested slot is still unconnected, no
        // orphan want can have become connected through this
        // chain (every path through a chain slot continues to the
        // same gap), so skip the all-orphan-wants resolve scan.
        let resolved = if gap.is_none() || self.orphan_resolve_dirty {
            self.resolve_connected_orphans()
        } else {
            Vec::new()
        };
        // `gap == requested` means the chain head link
        // itself was not retained (parent-table capacity: the
        // descending inserts evicted each other, farthest
        // first). Auto-re-wanting it would restart the want
        // with a fresh attempt budget, so the same chain would
        // fulfil, credit the peer, and re-want forever at
        // bucket rate without ever abandoning. Report the gap
        // with `gap_wanted: false` instead (as
        // `note_slot_parent` does for `gap == slot`); the
        // caller may re-want once root advancement prunes the
        // parent table.
        let gap_wanted = match gap {
            Some(gap_slot) if gap_slot != requested => matches!(
                self.want_inner(
                    RepairKey::Orphan { slot: gap_slot },
                    Priority::High,
                    now,
                    false
                ),
                WantOutcome::Added | WantOutcome::AddedEvicting { .. }
            ),
            _ => false,
        };
        OrphanResponseVerdict::Accepted {
            resolved,
            gap,
            gap_wanted,
        }
    }

    /// An ancestor-hashes response: `(slot, hash)` pairs starting
    /// at the requested slot, strictly descending, at most
    /// [`MAX_ANCESTOR_RESPONSES`] pairs. Atomic: any conflict with
    /// a recorded hash rejects the whole response.
    pub fn on_ancestor_hashes_response(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        pairs: &[(u64, [u8; 32])],
        now_ms: u64,
    ) -> AncestorHashesVerdict {
        self.on_ancestor_hashes_response_inner(peer, nonce, pairs, now_ms, None)
    }

    /// Ancestor-hashes response cross-checked against
    /// local blockstore ground truth. Any pair whose hash
    /// contradicts a locally known block hash rejects the
    /// whole response atomically (`Conflict`), even if every
    /// other pair is honest and previously unrecorded: a
    /// forged hash must not ride in behind honest pairs, and
    /// the first writer must not poison a slot the local
    /// store already knows. The expected peer is debited
    /// under the invalid-response budget; the want stays
    /// outstanding.
    pub fn on_ancestor_hashes_response_checked(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        pairs: &[(u64, [u8; 32])],
        store: &LocalBlockstore,
        now_ms: u64,
    ) -> AncestorHashesVerdict {
        self.on_ancestor_hashes_response_inner(peer, nonce, pairs, now_ms, Some(store))
    }

    fn on_ancestor_hashes_response_inner(
        &mut self,
        peer: &PeerId,
        nonce: u32,
        pairs: &[(u64, [u8; 32])],
        now_ms: u64,
        store: Option<&LocalBlockstore>,
    ) -> AncestorHashesVerdict {
        let now = self.clamp_now(now_ms);
        let req = match self.gate_response(peer, nonce, now) {
            Ok(req) => req,
            Err(ResponseGate::UnknownNonce) => return AncestorHashesVerdict::UnknownNonce,
            Err(ResponseGate::WrongPeer { key, expected_peer }) => {
                return AncestorHashesVerdict::WrongPeer { key, expected_peer };
            }
            Err(ResponseGate::Expired { key }) => {
                return AncestorHashesVerdict::Expired { key };
            }
        };
        let requested = match req.key {
            RepairKey::AncestorHashes { slot } => slot,
            key => {
                self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
                self.note_invalid_response(&req, now);
                return AncestorHashesVerdict::KeyMismatch { key };
            }
        };
        if pairs.is_empty() {
            let retry_at_ms = self.empty_response(&req, now);
            return AncestorHashesVerdict::Empty { retry_at_ms };
        }
        if pairs.len() > MAX_ANCESTOR_RESPONSES {
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.note_invalid_response(&req, now);
            return AncestorHashesVerdict::Malformed {
                reason: "over ancestor response cap",
            };
        }
        if pairs[0].0 != requested {
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.note_invalid_response(&req, now);
            return AncestorHashesVerdict::Malformed {
                reason: "first pair is not the requested slot",
            };
        }
        for window in pairs.windows(2) {
            if window[1].0 >= window[0].0 {
                self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
                self.note_invalid_response(&req, now);
                return AncestorHashesVerdict::Malformed {
                    reason: "slots not strictly descending",
                };
            }
            // Implausible gaps are not ancestry evidence.
            if window[0].0 - window[1].0 > 4_096 {
                self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
                self.note_invalid_response(&req, now);
                return AncestorHashesVerdict::Malformed {
                    reason: "ancestor slot gap too large",
                };
            }
        }
        if pairs.iter().any(|(_, hash)| *hash == [0u8; 32]) {
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.note_invalid_response(&req, now);
            return AncestorHashesVerdict::Malformed {
                reason: "zero ancestor hash",
            };
        }
        // Local blockstore ground truth first (see
        // `on_ancestor_hashes_response_checked`); atomic, so an
        // honest prefix is not recorded either.
        if let Some(store) = store
            && let Some(slot) = store.ancestor_hash_conflict(pairs)
        {
            self.metrics.ancestor_hash_conflicts =
                self.metrics.ancestor_hash_conflicts.saturating_add(1);
            self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
            self.note_invalid_response(&req, now);
            if let Some(state) = self.peers.get_mut(peer) {
                state.conflicts = state.conflicts.saturating_add(1);
            }
            return AncestorHashesVerdict::Conflict { slot };
        }
        for &(slot, hash) in pairs {
            if let Some(existing) = self.ancestor_hashes.get(&slot)
                && *existing != hash
            {
                self.metrics.ancestor_hash_conflicts =
                    self.metrics.ancestor_hash_conflicts.saturating_add(1);
                self.metrics.responses_rejected = self.metrics.responses_rejected.saturating_add(1);
                self.note_invalid_response(&req, now);
                if let Some(state) = self.peers.get_mut(peer) {
                    state.conflicts = state.conflicts.saturating_add(1);
                }
                return AncestorHashesVerdict::Conflict { slot };
            }
        }
        let mut recorded = 0usize;
        let mut already_known = 0usize;
        for &(slot, hash) in pairs {
            if slot <= self.root_slot {
                // Rooted hashes are never needed and
                // recording them evicts useful unrooted ones.
                continue;
            }
            if self.ancestor_hashes.contains_key(&slot) {
                already_known += 1;
            } else if self.ancestor_hashes.len() >= self.config.max_ancestor_hashes
                && self
                    .ancestor_hashes
                    .keys()
                    .next_back()
                    .is_some_and(|&farthest| slot >= farthest)
            {
                // As in `insert_parent`, a far-future hash
                // does not evict a nearer-root one from a full
                // table; it is simply not recorded (and not
                // counted as recorded).
                continue;
            } else {
                while self.ancestor_hashes.len() >= self.config.max_ancestor_hashes {
                    // Evict farthest-future, retain near-root.
                    match self.ancestor_hashes.keys().next_back().copied() {
                        Some(oldest) => {
                            self.ancestor_hashes.remove(&oldest);
                            self.metrics.hashes_evicted =
                                self.metrics.hashes_evicted.saturating_add(1);
                        }
                        None => break,
                    }
                }
                self.ancestor_hashes.insert(slot, hash);
                recorded += 1;
            }
        }
        self.metrics.ancestor_hashes_recorded = self
            .metrics
            .ancestor_hashes_recorded
            .saturating_add(recorded as u64);
        self.fulfil(&req, now);
        AncestorHashesVerdict::Accepted {
            recorded,
            already_known,
        }
    }

    /// Empty (no-progress) response: outstanding cleared, peer not
    /// credited, want requeued with backoff or abandoned.
    fn empty_response(&mut self, req: &OutstandingRequest, now: u64) -> u64 {
        self.take_outstanding(req.nonce);
        self.metrics.empty_responses = self.metrics.empty_responses.saturating_add(1);
        if let Some(peer) = self.peers.get_mut(&req.peer) {
            peer.empty_responses = peer.empty_responses.saturating_add(1);
            peer.debit_failure();
            // No liveness refresh for empty responses.
        }
        let retry_at = now.saturating_add(self.backoff_ms(&req.key, req.attempt.max(1)));
        self.requeue_or_abandon(req.key, now, false);
        retry_at
    }
}

enum ResponseGate {
    UnknownNonce,
    WrongPeer {
        key: RepairKey,
        expected_peer: PeerId,
    },
    Expired {
        key: RepairKey,
    },
}

fn validate_orphan_chain(requested: u64, chain: &[(u64, u64)]) -> Option<&'static str> {
    if chain.len() > MAX_ORPHAN_RESPONSES {
        return Some("over orphan response cap");
    }
    if chain[0].0 != requested {
        return Some("first pair is not the requested slot");
    }
    for &(slot, parent) in chain {
        if parent >= slot {
            return Some("parent not below slot");
        }
        if slot - parent > 4_096 {
            return Some("parent gap too large");
        }
    }
    for window in chain.windows(2) {
        if window[1].0 != window[0].1 {
            return Some("chain discontinuity");
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Orphan resolution, root advancement, serve gate, snapshot
// ---------------------------------------------------------------------------

impl RepairService {
    fn insert_parent(&mut self, slot: u64, parent: u64) {
        if slot <= self.root_slot {
            return; // Rooted links only evict useful ones.
        }
        if self.known_parents.contains_key(&slot) {
            return;
        }
        // A far-future link must not evict a nearer-root
        // one. Evicting the current maximum to insert a slot
        // beyond it kept the farthest entries and shed the
        // useful near-root ancestry a forged far-ahead orphan
        // chain aimed at; when full, only a slot nearer than
        // the current maximum displaces it.
        if self.known_parents.len() >= self.config.max_known_parents
            && self
                .known_parents
                .keys()
                .next_back()
                .is_some_and(|&farthest| slot >= farthest)
        {
            return;
        }
        while self.known_parents.len() >= self.config.max_known_parents {
            match self.known_parents.keys().next_back().copied() {
                Some(oldest) => {
                    self.known_parents.remove(&oldest);
                    self.metrics.parents_evicted = self.metrics.parents_evicted.saturating_add(1);
                }
                None => break,
            }
        }
        self.known_parents.insert(slot, parent);
    }

    /// Walk parent links from `slot` toward the root. Returns
    /// `None` when connected (reached a slot at/below root), else
    /// the highest slot whose parent link is missing — the gap
    /// repair must fill. Parent-below-slot is enforced at insert,
    /// so the walk strictly descends and cannot cycle; the depth
    /// cap is a defensive bound.
    fn orphan_gap(&self, slot: u64) -> Option<u64> {
        let mut current = slot;
        for _ in 0..=self.known_parents.len() {
            // strictly descending: <= table size steps
            if current <= self.root_slot {
                return None;
            }
            match self.known_parents.get(&current) {
                Some(&parent) => current = parent,
                None => return Some(current),
            }
        }
        Some(current)
    }

    /// True when `slot`'s ancestry is connected to the root.
    pub fn is_connected(&self, slot: u64) -> bool {
        self.orphan_gap(slot).is_none()
    }

    pub fn known_parent(&self, slot: u64) -> Option<u64> {
        self.known_parents.get(&slot).copied()
    }

    pub fn ancestor_hash(&self, slot: u64) -> Option<[u8; 32]> {
        self.ancestor_hashes.get(&slot).copied()
    }

    /// Remove orphan wants that became connected; returns their
    /// slots ascending. Outstanding orphan requests for resolved
    /// slots are cancelled without penalising the peer.
    fn resolve_connected_orphans(&mut self) -> Vec<u64> {
        self.orphan_resolve_dirty = false;
        // Memoized connectivity. The naive form walked
        // the full parent chain per orphan want
        // (O(wants x chain) CPU on every parent note/response).
        let mut cache: BTreeMap<u64, bool> = BTreeMap::new();
        let orphan_slots: Vec<u64> = self
            .wants
            .keys()
            .filter_map(|key| match key {
                RepairKey::Orphan { slot } => Some(*slot),
                _ => None,
            })
            .collect();
        let mut resolved: Vec<u64> = Vec::new();
        for slot in orphan_slots {
            let mut path: Vec<u64> = Vec::new();
            let mut current = slot;
            let connected = loop {
                if current <= self.root_slot {
                    break true;
                }
                if let Some(&known) = cache.get(&current) {
                    break known;
                }
                match self.known_parents.get(&current) {
                    Some(&parent) => {
                        path.push(current);
                        current = parent;
                    }
                    None => break false,
                }
                if path.len() > self.known_parents.len() {
                    break false; // defensive; links strictly descend
                }
            };
            for visited in path {
                cache.insert(visited, connected);
            }
            cache.insert(slot, connected);
            if connected {
                resolved.push(slot);
            }
        }
        for slot in &resolved {
            self.cancel_want(&RepairKey::Orphan { slot: *slot });
        }
        self.metrics.orphans_resolved = self
            .metrics
            .orphans_resolved
            .saturating_add(resolved.len() as u64);
        resolved
    }

    /// Learn a parent link outside an orphan response (shred
    /// header parent, replay, snapshot manifest). Connected orphan
    /// wants resolve; a remaining gap is automatically wanted.
    pub fn note_slot_parent(&mut self, slot: u64, parent: u64, now_ms: u64) -> ParentNote {
        let now = self.clamp_now(now_ms);
        if parent >= slot || slot - parent > 4_096 || !self.slot_in_horizon(slot) {
            return ParentNote::Invalid;
        }
        if slot <= self.root_slot {
            return ParentNote::Rooted;
        }
        if let Some(&existing) = self.known_parents.get(&slot) {
            if existing == parent {
                return ParentNote::AlreadyKnown {
                    existing_parent: existing,
                };
            }
            self.metrics.parent_conflicts = self.metrics.parent_conflicts.saturating_add(1);
            return ParentNote::Conflict {
                existing_parent: existing,
            };
        }
        self.insert_parent(slot, parent);
        let gap = self.orphan_gap(slot);
        // Same skip as the orphan-response path — an
        // unconnected noted slot connects no orphan want, so do
        // not scan them all per parent note.
        let resolved = if gap.is_none() || self.orphan_resolve_dirty {
            self.resolve_connected_orphans()
        } else {
            Vec::new()
        };
        let gap_wanted = match gap {
            Some(gap_slot) if gap_slot != slot => matches!(
                self.want_inner(
                    RepairKey::Orphan { slot: gap_slot },
                    Priority::High,
                    now,
                    false
                ),
                WantOutcome::Added | WantOutcome::AddedEvicting { .. }
            ),
            _ => false,
        };
        ParentNote::Recorded {
            resolved,
            gap,
            gap_wanted,
        }
    }

    /// Advance the root. Monotonic: a lower/equal root is ignored.
    /// Wants and outstanding requests at/below the new root are
    /// pruned (peers not penalised), parent/hash/extent records
    /// at/below it are dropped, and orphan wants that become
    /// connected resolve. Returns the number of wants pruned.
    pub fn set_root(&mut self, root_slot: u64) -> usize {
        // An absurd root would prune everything and, root
        // being monotonic, brick repair permanently.
        if root_slot >= MAX_REPAIR_SLOT || root_slot <= self.root_slot {
            return 0;
        }
        self.root_slot = root_slot;
        let pruned_keys: Vec<RepairKey> = self
            .wants
            .keys()
            .filter(|key| key.slot() <= root_slot)
            .copied()
            .collect();
        let pruned = pruned_keys.len();
        for key in pruned_keys {
            self.cancel_want(&key);
        }
        self.metrics.rooted_pruned_wants = self
            .metrics
            .rooted_pruned_wants
            .saturating_add(pruned as u64);
        self.known_parents.retain(|slot, _| *slot > root_slot);
        self.ancestor_hashes.retain(|slot, _| *slot > root_slot);
        self.highest_known.retain(|slot, _| *slot > root_slot);
        self.highest_reports.retain(|slot, _| *slot > root_slot);
        self.resolve_connected_orphans();
        pruned
    }

    // -----------------------------------------------------------------
    // Inbound serve gate
    // -----------------------------------------------------------------

    /// Decide whether to serve one inbound repair request.
    /// **Precondition: the caller has authenticated
    /// the request** — verified the signed repair header and its
    /// timestamp/nonce replay window (see `canonical_net`) — so
    /// `peer` is the signer's identity, not a claimed one. Use
    /// [`Self::check_serve_authenticated`] with
    /// `authenticated: false` otherwise. `have` is the caller's
    /// statement that it holds the data. Order: structural
    /// validity/horizon, duplicate suppression, then rate limits
    /// (global + per-peer, both charged together, weighted by
    /// [`serve_cost`]), then the have check — so probing is
    /// throttled but exact replays inside the dedup window cost
    /// the requester nothing and gain it nothing. The uncharged
    /// denials (invalid, duplicate, capacity) are O(1)/O(log n)
    /// and allocate no table entry.
    pub fn check_serve(
        &mut self,
        peer: &PeerId,
        key: RepairKey,
        have: bool,
        now_ms: u64,
    ) -> ServeDecision {
        self.check_serve_authenticated(peer, key, have, now_ms, true)
    }

    /// Serve gate with explicit authentication state.
    /// Unauthenticated requests share **one** bucket (per-peer
    /// rate/burst) plus the global bucket, are never admitted to
    /// the serve table, and never record dedup state — so
    /// rotating claimed peer ids cannot mint fresh buckets, fill
    /// the table, burn a victim's bucket, or dedup-poison a
    /// victim's key. That shared bucket is additionally
    /// capped at a quarter of the global rate/burst, so when the
    /// per-peer budget meets or exceeds the global budget an
    /// unauthenticated flood still cannot drain the global bucket
    /// and starve authenticated peers (at least three quarters
    /// of the global budget is reserved for them; a global
    /// burst/rate below 4 therefore serves nothing
    /// unauthenticated — fail-closed). Authenticated requests get
    /// the per-peer bucket + dedup treatment of
    /// [`Self::check_serve`].
    pub fn check_serve_authenticated(
        &mut self,
        peer: &PeerId,
        key: RepairKey,
        have: bool,
        now_ms: u64,
        authenticated: bool,
    ) -> ServeDecision {
        let now = self.clamp_now(now_ms);
        if !key.is_valid() || !self.slot_in_horizon(key.slot()) {
            self.metrics.serve_denied_invalid = self.metrics.serve_denied_invalid.saturating_add(1);
            return ServeDecision::DenyInvalid;
        }
        let cost = serve_cost(&key);
        self.serve_bucket.refill(
            self.config.serve_global_per_sec,
            self.config.serve_global_burst,
            now,
        );
        if !authenticated {
            self.unauth_serve_bucket.refill(
                self.config
                    .serve_per_peer_per_sec
                    .min(self.config.serve_global_per_sec / 4),
                self.config
                    .serve_per_peer_burst
                    .min(self.config.serve_global_burst / 4),
                now,
            );
            if !self.serve_bucket.has_tokens(cost) || !self.unauth_serve_bucket.has_tokens(cost) {
                self.metrics.serve_denied_rate_limited =
                    self.metrics.serve_denied_rate_limited.saturating_add(1);
                return ServeDecision::DenyRateLimited;
            }
            self.serve_bucket.charge_n(cost);
            self.unauth_serve_bucket.charge_n(cost);
            if !have {
                self.metrics.serve_denied_not_have =
                    self.metrics.serve_denied_not_have.saturating_add(1);
                return ServeDecision::DenyNotHave;
            }
            self.metrics.serve_allowed = self.metrics.serve_allowed.saturating_add(1);
            return ServeDecision::Serve;
        }
        // Admit the peer to the serve table, evicting the stalest
        // entry only when it has been idle beyond the staleness
        // window (or a default 10 minutes when disabled).
        // Stalest lookup via lazy min-heap, not a full
        // table scan per new-peer request.
        let mut newly_admitted = false;
        if !self.serve_peers.contains_key(peer) {
            // Never allocate a serve-table entry for a
            // request that cannot be served anyway (global bucket
            // empty, or this class costs more than a fresh
            // per-peer burst can ever hold). Otherwise rotating
            // authenticated ids fill the table during exhaustion
            // and lock out legitimate peers until idle eviction.
            if !self.serve_bucket.has_tokens(cost)
                || u64::from(self.config.serve_per_peer_burst) < cost
            {
                self.metrics.serve_denied_rate_limited =
                    self.metrics.serve_denied_rate_limited.saturating_add(1);
                return ServeDecision::DenyRateLimited;
            }
            if self.serve_peers.len() >= self.config.max_serve_peers {
                let idle_limit = if self.config.peer_stale_ms == 0 {
                    600_000
                } else {
                    self.config.peer_stale_ms
                };
                let stalest = loop {
                    match self.serve_stalest.peek() {
                        Some(Reverse((last_seen, id))) => {
                            let (last_seen, id) = (*last_seen, *id);
                            match self.serve_peers.get(&id) {
                                Some(state) if state.last_seen_ms == last_seen => {
                                    break Some((id, last_seen));
                                }
                                _ => {
                                    self.serve_stalest.pop();
                                }
                            }
                        }
                        None => break None,
                    }
                };
                match stalest {
                    Some((id, last_seen))
                        if now.saturating_sub(last_seen) > idle_limit
                            // Evicting a peer whose dedup
                            // entries are still inside the window
                            // would let it re-register and replay
                            // the same keys immediately.
                            && self.serve_peers.get(&id).is_some_and(|state| {
                                self.config.serve_dedup_ms == 0
                                    || state
                                        .recent
                                        .back()
                                        .is_none_or(|&(_, served_ms)| {
                                            now.saturating_sub(served_ms)
                                                >= self.config.serve_dedup_ms
                                        })
                            }) =>
                    {
                        self.serve_stalest.pop();
                        self.serve_peers.remove(&id);
                    }
                    _ => {
                        self.metrics.serve_denied_capacity =
                            self.metrics.serve_denied_capacity.saturating_add(1);
                        return ServeDecision::DenyCapacity;
                    }
                }
            }
            self.serve_peers.insert(
                *peer,
                ServePeerState {
                    bucket: TokenBucket::new(),
                    last_seen_ms: now,
                    recent: VecDeque::new(),
                    recent_map: BTreeMap::new(),
                },
            );
            newly_admitted = true;
            // No stalest-heap entry on admission. The
            // heap is pushed only on an actual Serve (below, with
            // the refreshed last_seen); pushing here leaked one
            // heap entry per not-have probe from a rotating id
            // (the table entry is removed for such probes, the
            // heap entry was not, and compaction only runs on
            // Serve) — unbounded heap growth at serve rate.
        }
        let (rate, burst, dedup_ms) = (
            self.config.serve_per_peer_per_sec,
            self.config.serve_per_peer_burst,
            self.config.serve_dedup_ms,
        );
        {
            let state = self
                .serve_peers
                .get_mut(peer)
                .expect("serve peer just admitted");
            // Denied requests must not refresh liveness.
            state.bucket.refill(rate, burst, now);
            while let Some(&(old_key, served_ms)) = state.recent.front() {
                if dedup_ms == 0 || now.saturating_sub(served_ms) >= dedup_ms {
                    state.recent.pop_front();
                    if state.recent_map.get(&old_key) == Some(&served_ms) {
                        state.recent_map.remove(&old_key);
                    }
                } else {
                    break;
                }
            }
            if dedup_ms != 0 && state.recent_map.contains_key(&key) {
                self.metrics.serve_denied_duplicate =
                    self.metrics.serve_denied_duplicate.saturating_add(1);
                return ServeDecision::DenyDuplicate;
            }
        }
        let peer_has_token = self
            .serve_peers
            .get(peer)
            .map(|state| state.bucket.has_tokens(cost))
            .unwrap_or(false);
        if !self.serve_bucket.has_tokens(cost) || !peer_has_token {
            self.metrics.serve_denied_rate_limited =
                self.metrics.serve_denied_rate_limited.saturating_add(1);
            return ServeDecision::DenyRateLimited;
        }
        self.serve_bucket.charge_n(cost);
        if let Some(state) = self.serve_peers.get_mut(peer) {
            state.bucket.charge_n(cost);
        }
        if !have {
            // A not-have probe from a brand-new peer pins
            // no serve-table entry (extending the rule for
            // unservable requests). Rotating ids probing for data
            // we do not hold could otherwise fill the table and
            // lock out legitimate peers until idle eviction; the
            // probe is still charged to the global bucket above,
            // so probing stays throttled. An established peer
            // keeps its entry and per-peer charge.
            if newly_admitted {
                self.serve_peers.remove(peer);
            }
            self.metrics.serve_denied_not_have =
                self.metrics.serve_denied_not_have.saturating_add(1);
            return ServeDecision::DenyNotHave;
        }
        if dedup_ms != 0
            && let Some(state) = self.serve_peers.get_mut(peer)
        {
            // Time-bounded and pruned above; hard-capped
            // so a huge window cannot grow it.
            // Retain every serve the bucket can emit inside
            // the window (burst + rate x window), so distinct-key
            // flooding cannot evict a dedup entry early and then
            // replay it. Only configs whose window volume exceeds
            // the hard cap still evict (documented bound).
            let window_secs = (dedup_ms / 1_000).saturating_add(1) as usize;
            let cap = (self.config.serve_per_peer_burst as usize)
                .saturating_add(
                    (self.config.serve_per_peer_per_sec as usize).saturating_mul(window_secs),
                )
                .clamp(1, HARD_MAX_SERVE_DEDUP);
            while state.recent.len() >= cap {
                if let Some((old_key, served_ms)) = state.recent.pop_front()
                    && state.recent_map.get(&old_key) == Some(&served_ms)
                {
                    state.recent_map.remove(&old_key);
                }
            }
            state.recent.push_back((key, now));
            state.recent_map.insert(key, now);
        }
        if let Some(state) = self.serve_peers.get_mut(peer) {
            state.last_seen_ms = now;
        }
        self.serve_stalest.push(Reverse((now, *peer)));
        if self.serve_stalest.len() > self.serve_peers.len().saturating_mul(4) + 64 {
            self.serve_stalest = self
                .serve_peers
                .iter()
                .map(|(id, state)| Reverse((state.last_seen_ms, *id)))
                .collect();
        }
        self.metrics.serve_allowed = self.metrics.serve_allowed.saturating_add(1);
        ServeDecision::Serve
    }

    // -----------------------------------------------------------------
    // Snapshot
    // -----------------------------------------------------------------

    pub fn snapshot(&self) -> RepairSnapshot {
        RepairSnapshot {
            label: REPAIR_SERVICE_LABEL,
            metrics: self.metrics,
            peers: self.peers.len(),
            wants: self.wants.len(),
            orphan_wants: self
                .wants
                .keys()
                .filter(|key| matches!(key, RepairKey::Orphan { .. }))
                .count(),
            outstanding: self.outstanding.len(),
            known_parents: self.known_parents.len(),
            ancestor_hashes: self.ancestor_hashes.len(),
            root_slot: self.root_slot,
        }
    }
}

// ---------------------------------------------------------------------------
// Local blockstore model + repair integration
// ---------------------------------------------------------------------------

/// Hard cap on slots retained by [`LocalBlockstore`].
pub const HARD_MAX_BLOCKSTORE_SLOTS: usize = 65_536;
/// Hard cap on held-shred index entries retained across
/// all slots, so recording shred presence cannot grow memory
/// without bound (32 slots' worth at the per-slot cap).
pub const HARD_MAX_BLOCKSTORE_SHREDS: usize = 1_048_576;

/// Outcome of recording local ground truth in [`LocalBlockstore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockstoreNote {
    /// New information recorded.
    Recorded,
    /// Everything presented was already known, identically.
    AlreadyKnown,
    /// Presented parent/hash/extent contradicts local ground
    /// truth. Nothing was overwritten and no partial update was
    /// applied: local truth is never silently replaced.
    Conflict,
    /// Structurally invalid (slot bound, parent not below slot,
    /// parent gap too large, zero hash, index past per-slot cap).
    Invalid { reason: &'static str },
    /// Slot below the blockstore root; only the root slot itself
    /// is retained, as the ancestry anchor.
    Rooted { root_slot: u64 },
    /// Slot/shred capacity full. Fail-closed: ground truth is
    /// never evicted to make room, because evicting a known
    /// parent/hash would reopen the forgery window it closes.
    /// Advance the root to prune instead.
    RejectedCapacity,
}

#[derive(Debug, Clone, Default)]
struct LocalSlotState {
    parent: Option<u64>,
    block_hash: Option<[u8; 32]>,
    shreds: BTreeSet<u32>,
    /// Last shred index, known only from a last-in-slot shred.
    /// `None` means extent unknown — never "extent zero".
    extent: Option<u32>,
}

/// Bounded in-memory model of the local blockstore facts
/// repair decisions need: per-slot parent, block hash, held
/// shred indices, and known extent. It holds no shred bytes and
/// is not a real blockstore (see
/// [`REPAIR_LIVE_PROOF_REMAINDER`]).
///
/// Trust rule: seed this only from local replay/snapshot state,
/// never from repair responses. Its whole value is being ground
/// truth a peer response can be checked against; feeding it
/// peer claims would make the checked entry points circular.
/// Recording is conflict-atomic (a contradicting parent, hash,
/// or extent changes nothing) and capacity fail-closed (no
/// eviction of ground truth; [`Self::set_root`] prunes).
#[derive(Debug)]
pub struct LocalBlockstore {
    root_slot: u64,
    max_slots: usize,
    slots: BTreeMap<u64, LocalSlotState>,
    total_shreds: usize,
}

impl LocalBlockstore {
    pub fn new(root_slot: u64, max_slots: usize) -> Result<Self, RepairConfigError> {
        if max_slots == 0 {
            return Err(RepairConfigError::Zero("max_blockstore_slots"));
        }
        if max_slots > HARD_MAX_BLOCKSTORE_SLOTS {
            return Err(RepairConfigError::OverHardCap {
                field: "max_blockstore_slots",
                value: max_slots,
                cap: HARD_MAX_BLOCKSTORE_SLOTS,
            });
        }
        if root_slot >= MAX_REPAIR_SLOT {
            return Err(RepairConfigError::Inconsistent(
                "blockstore root_slot beyond repair slot bound",
            ));
        }
        Ok(Self {
            root_slot,
            max_slots,
            slots: BTreeMap::new(),
            total_shreds: 0,
        })
    }

    pub fn root_slot(&self) -> u64 {
        self.root_slot
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn total_shreds(&self) -> usize {
        self.total_shreds
    }

    /// Advance the root (monotonic; absurd roots ignored).
    /// Slots below the new root are pruned; the root slot
    /// itself is kept as the ancestry anchor a repair chain
    /// terminates at. Returns slots pruned.
    pub fn set_root(&mut self, root_slot: u64) -> usize {
        if root_slot >= MAX_REPAIR_SLOT || root_slot <= self.root_slot {
            return 0;
        }
        self.root_slot = root_slot;
        let pruned: Vec<u64> = self
            .slots
            .keys()
            .filter(|slot| **slot < root_slot)
            .copied()
            .collect();
        for slot in &pruned {
            if let Some(state) = self.slots.remove(slot) {
                self.total_shreds = self.total_shreds.saturating_sub(state.shreds.len());
            }
        }
        pruned.len()
    }

    /// Record a slot's parent and/or block hash from local
    /// replay/snapshot. Either may be `None` (unknown yet);
    /// known fields merge, contradicting fields reject the
    /// whole note atomically.
    pub fn note_slot(
        &mut self,
        slot: u64,
        parent: Option<u64>,
        block_hash: Option<[u8; 32]>,
    ) -> BlockstoreNote {
        if slot >= MAX_REPAIR_SLOT {
            return BlockstoreNote::Invalid {
                reason: "slot beyond repair slot bound",
            };
        }
        if slot < self.root_slot {
            return BlockstoreNote::Rooted {
                root_slot: self.root_slot,
            };
        }
        if let Some(parent) = parent
            && (parent >= slot || slot - parent > 4_096)
        {
            return BlockstoreNote::Invalid {
                reason: "parent not below slot or gap too large",
            };
        }
        if block_hash == Some([0u8; 32]) {
            return BlockstoreNote::Invalid {
                reason: "zero block hash",
            };
        }
        if let Some(state) = self.slots.get(&slot) {
            let parent_conflict =
                matches!((state.parent, parent), (Some(known), Some(new)) if known != new);
            let hash_conflict =
                matches!((state.block_hash, block_hash), (Some(known), Some(new)) if known != new);
            if parent_conflict || hash_conflict {
                return BlockstoreNote::Conflict;
            }
            let new_info = (state.parent.is_none() && parent.is_some())
                || (state.block_hash.is_none() && block_hash.is_some());
            if !new_info {
                return BlockstoreNote::AlreadyKnown;
            }
        } else if self.slots.len() >= self.max_slots {
            return BlockstoreNote::RejectedCapacity;
        }
        let state = self.slots.entry(slot).or_default();
        if state.parent.is_none() {
            state.parent = parent;
        }
        if state.block_hash.is_none() {
            state.block_hash = block_hash;
        }
        BlockstoreNote::Recorded
    }

    /// Record one locally held (and locally verified — validity
    /// is the caller's job, as everywhere in this module) data
    /// shred. `last_in_slot` fixes the slot extent; an index
    /// past a known extent, or a last-in-slot flag contradicting
    /// the known extent or a held higher index, is a conflict
    /// and records nothing.
    pub fn record_shred(&mut self, slot: u64, index: u32, last_in_slot: bool) -> BlockstoreNote {
        if slot >= MAX_REPAIR_SLOT {
            return BlockstoreNote::Invalid {
                reason: "slot beyond repair slot bound",
            };
        }
        if index >= MAX_SHREDS_PER_SLOT {
            return BlockstoreNote::Invalid {
                reason: "shred index beyond per-slot cap",
            };
        }
        if slot < self.root_slot {
            return BlockstoreNote::Rooted {
                root_slot: self.root_slot,
            };
        }
        let existing = self.slots.get(&slot);
        if let Some(state) = existing {
            if let Some(extent) = state.extent
                && (index > extent || (last_in_slot && index != extent))
            {
                return BlockstoreNote::Conflict;
            }
            if last_in_slot
                && state
                    .shreds
                    .iter()
                    .next_back()
                    .is_some_and(|&highest| highest > index)
            {
                return BlockstoreNote::Conflict;
            }
        }
        let new_shred = existing.is_none_or(|state| !state.shreds.contains(&index));
        let new_extent = last_in_slot && existing.is_none_or(|state| state.extent.is_none());
        if !new_shred && !new_extent {
            return BlockstoreNote::AlreadyKnown;
        }
        if existing.is_none() && self.slots.len() >= self.max_slots {
            return BlockstoreNote::RejectedCapacity;
        }
        if new_shred && self.total_shreds >= HARD_MAX_BLOCKSTORE_SHREDS {
            return BlockstoreNote::RejectedCapacity;
        }
        let state = self.slots.entry(slot).or_default();
        if new_shred {
            state.shreds.insert(index);
            self.total_shreds += 1;
        }
        if new_extent {
            state.extent = Some(index);
        }
        BlockstoreNote::Recorded
    }

    pub fn parent(&self, slot: u64) -> Option<u64> {
        self.slots.get(&slot).and_then(|state| state.parent)
    }

    pub fn block_hash(&self, slot: u64) -> Option<[u8; 32]> {
        self.slots.get(&slot).and_then(|state| state.block_hash)
    }

    /// Known last shred index, or `None` when the extent is
    /// unknown (which must never be read as an empty slot).
    pub fn known_extent(&self, slot: u64) -> Option<u32> {
        self.slots.get(&slot).and_then(|state| state.extent)
    }

    pub fn has_shred(&self, slot: u64, index: u32) -> bool {
        self.slots
            .get(&slot)
            .is_some_and(|state| state.shreds.contains(&index))
    }

    /// Extent known and every index `0..=extent` held. Held
    /// indices are always `<= extent` once an extent is known
    /// (enforced by [`Self::record_shred`]), so the count
    /// check is exact.
    pub fn is_complete(&self, slot: u64) -> bool {
        match self.slots.get(&slot) {
            Some(state) => state
                .extent
                .is_some_and(|extent| state.shreds.len() == extent as usize + 1),
            None => false,
        }
    }

    /// Missing indices up to the known extent, ascending, at
    /// most `limit`. `None` when the extent is unknown: repair
    /// cannot be planned per-index until extent discovery
    /// (`HighestWindowIndex`) answers.
    pub fn missing_indices(&self, slot: u64, limit: usize) -> Option<Vec<u32>> {
        let state = self.slots.get(&slot)?;
        let extent = state.extent?;
        Some(
            (0..=extent)
                .filter(|index| !state.shreds.contains(index))
                .take(limit)
                .collect(),
        )
    }

    /// Whether local ground truth can answer `key` — the serve
    /// gate's `have`, derived instead of caller-asserted.
    /// Orphan: parent link known. AncestorHashes: block hash
    /// known. HighestWindowIndex: extent known.
    pub fn has(&self, key: &RepairKey) -> bool {
        match *key {
            RepairKey::WindowIndex { slot, index } => self.has_shred(slot, index),
            RepairKey::HighestWindowIndex { slot } => self.known_extent(slot).is_some(),
            RepairKey::Orphan { slot } => self.parent(slot).is_some(),
            RepairKey::AncestorHashes { slot } => self.block_hash(slot).is_some(),
        }
    }

    /// Orphan chain this store could serve for `slot`: parent
    /// pairs descending until the root, an unknown parent, or
    /// [`MAX_ORPHAN_RESPONSES`] pairs. `None` when the slot's
    /// own parent is unknown (nothing truthful to serve).
    pub fn orphan_chain(&self, slot: u64) -> Option<Vec<(u64, u64)>> {
        let mut chain = Vec::new();
        let mut current = slot;
        while chain.len() < MAX_ORPHAN_RESPONSES {
            let parent = self.parent(current)?;
            if chain.is_empty() || parent < current {
                chain.push((current, parent));
            } else {
                break;
            }
            if parent <= self.root_slot {
                break;
            }
            current = parent;
            if self.parent(current).is_none() {
                break;
            }
        }
        if chain.is_empty() { None } else { Some(chain) }
    }

    /// Ancestor hashes this store could serve starting at
    /// `slot`, walking parent links while both link and hash
    /// are known, at most [`MAX_ANCESTOR_RESPONSES`] pairs.
    /// Stops (never skips) at the first unknown hash or link,
    /// so the served sequence is a true ancestry prefix.
    /// `None` when the slot's own hash is unknown.
    pub fn ancestor_hashes(&self, slot: u64) -> Option<Vec<(u64, [u8; 32])>> {
        let mut pairs = Vec::new();
        let mut current = slot;
        while pairs.len() < MAX_ANCESTOR_RESPONSES {
            let hash = self.block_hash(current)?;
            pairs.push((current, hash));
            match self.parent(current) {
                Some(parent) if parent < current && self.block_hash(parent).is_some() => {
                    current = parent;
                }
                _ => break,
            }
        }
        if pairs.is_empty() { None } else { Some(pairs) }
    }

    /// First chain slot whose claimed parent contradicts local
    /// ground truth, if any. Unknown slots do not conflict.
    pub fn orphan_chain_conflict(&self, chain: &[(u64, u64)]) -> Option<u64> {
        chain
            .iter()
            .find(|&&(slot, parent)| self.parent(slot).is_some_and(|known| known != parent))
            .map(|&(slot, _)| slot)
    }

    /// First pair slot whose claimed hash contradicts local
    /// ground truth, if any. Unknown slots do not conflict.
    pub fn ancestor_hash_conflict(&self, pairs: &[(u64, [u8; 32])]) -> Option<u64> {
        pairs
            .iter()
            .find(|&&(slot, hash)| self.block_hash(slot).is_some_and(|known| known != hash))
            .map(|&(slot, _)| slot)
    }
}

/// What one [`RepairService::sync_wants_from_blockstore`]
/// changed. Counts are exact for that call; `rooted`/`invalid`
/// mean nothing was wanted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockstoreSyncOutcome {
    /// Missing-index wants newly added.
    pub missing_wanted: usize,
    /// Missing indices already wanted (priority raised).
    pub missing_already_wanted: usize,
    /// Wants cancelled because local truth already holds the
    /// data (held shred, known extent/parent/hash, rooted slot).
    pub stale_wants_cancelled: usize,
    /// An orphan want was newly added (parent unknown).
    pub orphan_wanted: bool,
    /// A highest-index want was newly added (extent unknown).
    pub highest_wanted: bool,
    /// An ancestor-hashes want was newly added.
    pub ancestor_hashes_wanted: bool,
    /// Wants the want set could not take (capacity).
    pub rejected_capacity: usize,
    pub rooted: bool,
    pub invalid: bool,
}

impl RepairService {
    /// Derive repair wants for `slot` from local
    /// blockstore ground truth, and cancel wants local truth
    /// makes pointless:
    ///
    /// * parent known locally: the link is recorded over any
    ///   repair-recorded link (local truth outranks a possibly
    ///   forged earlier chain), the slot's orphan want is
    ///   cancelled, connected orphans resolve, and a remaining
    ///   ancestry gap is wanted. Parent unknown: an orphan want
    ///   is added unless repair already knows a parent.
    /// * extent known: every missing index is wanted at
    ///   `priority`, held-index and highest-index wants are
    ///   cancelled. Extent unknown: a highest-index want is
    ///   added (per-index repair cannot be planned yet).
    /// * `want_ancestor_hashes`: an ancestor-hashes want is
    ///   added only when neither the store nor repair already
    ///   knows the slot hash; a locally known hash cancels any
    ///   such want. Off by default in spirit — fork-choice
    ///   hash collection is the caller's policy, not implied
    ///   by missing shreds.
    ///
    /// Orphan/highest wants dispatch at at least
    /// [`Priority::High`]. Rooted or out-of-horizon slots want
    /// nothing. This only edits the want set; dispatch still
    /// goes through [`Self::tick`] peer selection and
    /// throttling, and no peer is contacted here.
    pub fn sync_wants_from_blockstore(
        &mut self,
        store: &LocalBlockstore,
        slot: u64,
        priority: Priority,
        want_ancestor_hashes: bool,
        now_ms: u64,
    ) -> BlockstoreSyncOutcome {
        let now = self.clamp_now(now_ms);
        let mut outcome = BlockstoreSyncOutcome::default();
        if slot >= MAX_REPAIR_SLOT || !self.slot_in_horizon(slot) {
            outcome.invalid = true;
            return outcome;
        }
        if slot <= self.root_slot {
            outcome.rooted = true;
            let stale: Vec<RepairKey> = self
                .wants
                .keys()
                .filter(|key| key.slot() == slot)
                .copied()
                .collect();
            for key in stale {
                if self.cancel_want(&key) {
                    outcome.stale_wants_cancelled += 1;
                }
            }
            return outcome;
        }

        // Ancestry: local parent wins over repair-recorded links.
        match store.parent(slot).or_else(|| self.known_parent(slot)) {
            Some(parent) => {
                let parent_changed = self.known_parent(slot) != Some(parent);
                if parent_changed {
                    // Overwrite in place if recorded; a new link
                    // goes through the capped insert (which needs
                    // `&mut self`, hence the two-step).
                    let mut needs_insert = false;
                    match self.known_parents.entry(slot) {
                        std::collections::btree_map::Entry::Occupied(mut entry) => {
                            entry.insert(parent);
                        }
                        std::collections::btree_map::Entry::Vacant(_) => needs_insert = true,
                    }
                    if needs_insert {
                        self.insert_parent(slot, parent);
                    }
                }
                if self.cancel_want(&RepairKey::Orphan { slot }) {
                    outcome.stale_wants_cancelled += 1;
                }
                match self.orphan_gap(slot) {
                    None => {
                        // A newly recorded/corrected link can
                        // connect descendant orphan wants, not
                        // just this slot's.
                        if parent_changed || self.orphan_resolve_dirty {
                            self.resolve_connected_orphans();
                        }
                    }
                    Some(gap) if gap != slot => {
                        let added = self.want_inner(
                            RepairKey::Orphan { slot: gap },
                            Priority::High.max(priority),
                            now,
                            false,
                        );
                        if added == WantOutcome::RejectedCapacity {
                            outcome.rejected_capacity += 1;
                        }
                    }
                    Some(_) => {}
                }
            }
            None => {
                match self.want_inner(
                    RepairKey::Orphan { slot },
                    Priority::High.max(priority),
                    now,
                    true,
                ) {
                    WantOutcome::Added | WantOutcome::AddedEvicting { .. } => {
                        outcome.orphan_wanted = true;
                    }
                    WantOutcome::RejectedCapacity => outcome.rejected_capacity += 1,
                    _ => {}
                }
            }
        }

        // Shreds: held data is never wanted; missing data is.
        let held_wants: Vec<RepairKey> = self
            .wants
            .keys()
            .filter(|key| match key {
                RepairKey::WindowIndex { slot: s, index } => {
                    *s == slot && store.has_shred(slot, *index)
                }
                _ => false,
            })
            .copied()
            .collect();
        for key in held_wants {
            if self.cancel_want(&key) {
                outcome.stale_wants_cancelled += 1;
            }
        }
        match store.missing_indices(slot, usize::MAX) {
            Some(missing) => {
                if self.cancel_want(&RepairKey::HighestWindowIndex { slot }) {
                    outcome.stale_wants_cancelled += 1;
                }
                // Build the eviction queue only when the
                // batch can actually fill the want set; below
                // that no item evicts or is rejected and the
                // queue would be pure overhead. See
                // `want_inner_with_victims` for exactness.
                let mut victims: Option<VecDeque<RepairKey>> =
                    if missing.len() > self.config.max_wants.saturating_sub(self.wants.len()) {
                        let mut queue: Vec<(RepairKey, WantState)> = self
                            .wants
                            .iter()
                            .filter(|(k, w)| {
                                w.priority < priority && !self.outstanding_by_key.contains_key(k)
                            })
                            .map(|(k, w)| (*k, *w))
                            .collect();
                        queue.sort_by(|(ka, wa), (kb, wb)| {
                            wa.priority
                                .cmp(&wb.priority)
                                .then_with(|| wb.enqueued_ms.cmp(&wa.enqueued_ms))
                                .then_with(|| ka.cmp(kb))
                        });
                        Some(queue.into_iter().map(|(k, _)| k).collect())
                    } else {
                        None
                    };
                for index in missing {
                    match self.want_inner_with_victims(
                        RepairKey::WindowIndex { slot, index },
                        priority,
                        now,
                        true,
                        victims.as_mut(),
                    ) {
                        WantOutcome::Added | WantOutcome::AddedEvicting { .. } => {
                            outcome.missing_wanted += 1;
                        }
                        WantOutcome::AlreadyWanted { .. } => {
                            outcome.missing_already_wanted += 1;
                        }
                        WantOutcome::RejectedCapacity => outcome.rejected_capacity += 1,
                        _ => {}
                    }
                }
            }
            None => match self.want_inner(
                RepairKey::HighestWindowIndex { slot },
                Priority::High.max(priority),
                now,
                true,
            ) {
                WantOutcome::Added | WantOutcome::AddedEvicting { .. } => {
                    outcome.highest_wanted = true;
                }
                WantOutcome::RejectedCapacity => outcome.rejected_capacity += 1,
                _ => {}
            },
        }

        // Ancestor hashes: only on caller policy, only if unknown.
        if store.block_hash(slot).is_some() {
            if self.cancel_want(&RepairKey::AncestorHashes { slot }) {
                outcome.stale_wants_cancelled += 1;
            }
        } else if want_ancestor_hashes && self.ancestor_hash(slot).is_none() {
            match self.want_inner(RepairKey::AncestorHashes { slot }, priority, now, true) {
                WantOutcome::Added | WantOutcome::AddedEvicting { .. } => {
                    outcome.ancestor_hashes_wanted = true;
                }
                WantOutcome::RejectedCapacity => outcome.rejected_capacity += 1,
                _ => {}
            }
        }
        outcome
    }

    /// Serve gate with `have` read from local blockstore
    /// ground truth ([`LocalBlockstore::has`]) instead of a
    /// caller-asserted boolean, so the gate cannot be told to
    /// serve data the store does not hold (or deny data it
    /// does). All throttling/dedup/authentication semantics are
    /// [`Self::check_serve_authenticated`]'s; constructing the
    /// actual response bytes remains the caller's job — this
    /// model holds none.
    pub fn check_serve_from_blockstore(
        &mut self,
        peer: &PeerId,
        key: RepairKey,
        store: &LocalBlockstore,
        now_ms: u64,
        authenticated: bool,
    ) -> ServeDecision {
        let have = store.has(&key);
        self.check_serve_authenticated(peer, key, have, now_ms, authenticated)
    }
}
