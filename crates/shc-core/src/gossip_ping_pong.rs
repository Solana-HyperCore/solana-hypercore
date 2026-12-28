//! Canonical gossip Ping/Pong authentication + feasible UDP proof.
//!
//! In simple words: before a validator trusts a gossip peer's
//! address, it pings that address. The peer must answer with a
//! pong signed by its identity key over a hash of the ping
//! token. That proves the identity key holder is reachable at
//! that socket. This module implements exactly that check, a
//! bounded cache of pending/verified peers, and a real UDP
//! loopback exchange of one ping and one pong. It does not
//! contact any devnet peer and does not prove live-cluster
//! compatibility.
//!
//! # Provenance, exactly (checked 2026-12-17)
//!
//! Layouts and signable bytes are derived from published Agave
//! crate source text on docs.rs, not from a running client:
//!
//! * `solana-gossip` 2.2.7 `ping_pong.rs`
//!   <https://docs.rs/solana-gossip/2.2.7/src/solana_gossip/ping_pong.rs.html>:
//!   `Ping { from, token: [u8; 32], signature }` where the
//!   signature covers the raw 32-byte token; `Pong { from, hash,
//!   signature }` where `hash = SHA256("SOLANA_PING_PONG" ||
//!   token)` and the signature covers the raw 32-byte hash.
//!   Canonical token generation is a keyed SipHasher24 over
//!   `(pubkey, socket)`, first 8 bytes little-endian, remaining
//!   24 bytes zero, with two hashers rotated every 60 s; the
//!   cache rate-limits pings per `(pubkey, socket)`, expires
//!   verified pongs after a caller TTL, and re-pings once a
//!   verified pong is older than `ttl / 8`.
//! * `solana-gossip` 2.2.1 `protocol.rs`: `Protocol` order
//!   PingMessage = 4, PongMessage = 5, token size 32; each
//!   datagram is `u32` LE discriminant + 32 + 32 + 64 = 132
//!   bytes (see `net_runtime::GOSSIP_PING_PONG_BYTES`).
//!
//! # What is feasible here, and the exact live blocker
//!
//! Feasible and implemented: exact parse/encode, signature
//! verification of both messages, pong-to-token binding, a
//! bounded pending/verified cache, and the loopback UDP proof
//! ([`run_localhost_ping_pong_proof`]) over host-supplied
//! pre-signed datagrams (this module holds no keys, matching
//! the `gossip_crds` harness pattern).
//!
//! Not feasible in this tree, exactly ([`LIVE_GOSSIP_UDP_BLOCKER`]):
//! byte-identical canonical token generation needs the
//! `siphasher` SipHasher24 keyed hashers plus a crypto RNG for
//! 60 s key rotation — neither crate is in this tree (the only
//! dependency is `ed25519-dalek`) and hand-rolling them is out
//! of bounds, so tokens here are host-supplied; live (non-
//! loopback) gossip additionally needs entrypoint discovery and
//! a dial policy wired to real peers, stake-weighted active-set
//! peer selection, the still-rejected Vote CRDS variant and
//! Flate2 EpochSlots inflation a live peer would send, and
//! differential proof against a running reference client.
//! [`open_live_gossip_udp`] therefore always refuses; there is
//! no fallback that speaks loopback and calls it live gossip.
//!
//! Local policy, labelled as such (stricter than canonical, not
//! protocol law): a pending ping is single-use (a replayed pong
//! does not refresh verification), pending pings expire after
//! the cache TTL, the peer cap fails closed instead of LRU-
//! evicting an honest peer, and an expired verified pong reads
//! unverified immediately. Inbound pongs are matched
//! against the outstanding pending ping (identity, source
//! socket, token hash, expiry) *before* any Ed25519 work, so
//! unsolicited/forged pong floods cost a map lookup, not a
//! verification; correct-hash forgeries against a real
//! pending ping are capped per pending ping
//! ([`MAX_PONG_VERIFY_ATTEMPTS_PER_PENDING`]), after which
//! the pending entry is dropped and the peer must be
//! re-pinged under the rate limit — verification work is
//! therefore bounded by pings actually sent. Cache expiry
//! purges are guarded by the earliest retained expiry
//! instead of rescanning every peer on each recorded ping,
//! and unusable peer sockets (zero port, unspecified, or
//! multicast) are refused at record time. Canonical `PingCache::add` accepts a
//! matching pong for as long as either hasher generation
//! derives its token, and canonical `check` can report verified
//! on the same call that expires the entry; neither behaviour
//! is reproduced.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;

use crate::auth::verify_signature;
use crate::gossip_crds::{ContactInfoView, LOCALHOST_RECV_TIMEOUT_MS};
use crate::hash::Sha256;
use crate::net_runtime::{GOSSIP_PING_PONG_BYTES, MAX_UDP_DATAGRAM_BYTES};

/// Label for every result from this module.
pub const GOSSIP_PING_PONG_LABEL: &str = "canonical-shaped gossip ping/pong authentication only: \
    layouts and signable bytes per cited Agave crate source text, host-supplied tokens and \
    pre-signed datagrams, loopback UDP proof only, no devnet peer contacted, not proven against \
    a running reference client, not live-cluster proof";

/// Gossip `Protocol` discriminant for PingMessage.
pub const GOSSIP_PING_DISCRIMINANT: u32 = 4;
/// Gossip `Protocol` discriminant for PongMessage.
pub const GOSSIP_PONG_DISCRIMINANT: u32 = 5;
/// Ping token size (`GOSSIP_PING_TOKEN_SIZE`).
pub const GOSSIP_PING_TOKEN_BYTES: usize = 32;
/// Domain prefix hashed with the token to form the pong hash
/// (`PING_PONG_HASH_PREFIX`).
pub const PING_PONG_HASH_PREFIX: &[u8] = b"SOLANA_PING_PONG";
/// Canonical ping-cache hasher key rotation cadence. Documented
/// for the blocker; not implemented (no SipHasher/RNG in tree).
pub const PING_CACHE_KEY_REFRESH_MS: u64 = 60_000;
/// Hard cap on peers tracked by [`GossipPingCache`] (local policy).
pub const HARD_MAX_PING_CACHE_PEERS: usize = 16_384;
/// Hard cap on the cache TTL (local policy): one hour.
pub const HARD_MAX_PING_CACHE_TTL_MS: u64 = 3_600_000;
/// Signature verifications one pending ping may force.
/// A correct-hash forged pong does not consume the pending
/// entry on the first attempts (an honest answer can still
/// land), but after this many failures the pending entry is
/// dropped: unbounded correct-hash forgeries must not turn
/// one sent ping into unbounded Ed25519 work.
pub const MAX_PONG_VERIFY_ATTEMPTS_PER_PENDING: usize = 4;

/// The live-gossip blocker, stated exactly (see module docs).
pub const LIVE_GOSSIP_UDP_BLOCKER: &str = "live gossip UDP is not available in this tree: \
    canonical ping tokens are keyed SipHasher24 derivations over (pubkey, socket) with crypto-RNG \
    hashers rotated every 60s, and neither siphasher nor a crypto RNG crate is in tree (only \
    ed25519-dalek) so tokens are host-supplied, not byte-identical to Agave derivation; \
    non-loopback gossip also needs entrypoint discovery and a dial policy for real peers, \
    stake-weighted active-set peer selection, Vote CRDS and Flate2 EpochSlots handling a live \
    peer would send, and differential proof against a running reference client on a private \
    cluster; in this VM non-loopback UDP egress is also blocked (PermissionError observed \
    2026-12-17), so a correct dial would not reach a peer from here; loopback ping/pong proof \
    is not a substitute";

/// Exact requirements that would unblock live gossip UDP. Until
/// every one is met, [`open_live_gossip_udp`] refuses.
pub const LIVE_GOSSIP_UDP_UNBLOCK_REQUIREMENTS: &[&str] = &[
    "pinned siphasher (SipHasher24) and crypto-RNG dependencies by deliberate dependency decision, for canonical token derivation and 60s key rotation (no hand-rolled keyed hash or RNG)",
    "entrypoint discovery and an operator-authorized non-loopback dial/bind policy for real gossip sockets",
    "stake-weighted active-set peer selection wired to epoch stake, so ping verification gates an eclipse-resistant peer set",
    "Vote CRDS variant grammar and bounded Flate2 EpochSlots inflation, which a live peer's push/pull traffic carries",
    "differential proof against a pinned reference client on a private test cluster before any devnet peer contact",
    "a host with non-loopback UDP egress and ingress allowed by firewall (this VM blocks UDP egress with PermissionError)",
];

/// Live-gossip availability verdict. `available` is always
/// `false` in this tree; callers branch on the explicit gate
/// instead of assuming live transport exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveGossipGateStatus {
    pub available: bool,
    pub blocker: &'static str,
    pub requirements: &'static [&'static str],
}

/// The current live-gossip gate status: unavailable, with the
/// exact blocker and unblock requirements.
pub fn live_gossip_udp_gate_status() -> LiveGossipGateStatus {
    LiveGossipGateStatus {
        available: false,
        blocker: LIVE_GOSSIP_UDP_BLOCKER,
        requirements: LIVE_GOSSIP_UDP_UNBLOCK_REQUIREMENTS,
    }
}

/// Refusal returned by [`open_live_gossip_udp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveGossipGatedError {
    pub blocker: &'static str,
    pub requirements: &'static [&'static str],
}

impl fmt::Display for LiveGossipGatedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "live gossip UDP gated: {}", self.blocker)
    }
}

impl std::error::Error for LiveGossipGatedError {}

/// Attempt to open live (non-loopback) gossip UDP. Always
/// refused in this tree — see [`LIVE_GOSSIP_UDP_BLOCKER`]. The
/// gate is executable and testable so no caller can mistake
/// the loopback proof for live gossip transport.
pub fn open_live_gossip_udp() -> std::result::Result<(), LiveGossipGatedError> {
    Err(LiveGossipGatedError {
        blocker: LIVE_GOSSIP_UDP_BLOCKER,
        requirements: LIVE_GOSSIP_UDP_UNBLOCK_REQUIREMENTS,
    })
}

/// Ping/pong parse, verification, cache, and loopback errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GossipPingPongError {
    /// Datagram is not exactly [`GOSSIP_PING_PONG_BYTES`].
    WrongLength { expected: usize, got: usize },
    /// Discriminant was not the expected message kind.
    WrongMessageKind { expected: u32, got: u32 },
    /// Signature does not verify under `from` over the exact
    /// signable bytes (token for ping, hash for pong).
    SignatureInvalid,
    /// Pong `from`/`hash` does not match the outstanding ping
    /// token and expected responder.
    PongMismatch(&'static str),
    /// Local policy bound exceeded (cache config, zero identity).
    BoundExceeded(&'static str),
    /// Loopback proof transport failure. Loopback-only; this
    /// never wraps a peer error.
    LocalhostTransport(&'static str),
}

impl fmt::Display for GossipPingPongError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength { expected, got } => {
                write!(f, "ping/pong datagram of {got} bytes, expected {expected}")
            }
            Self::WrongMessageKind { expected, got } => {
                write!(f, "expected gossip message kind {expected}, got {got}")
            }
            Self::SignatureInvalid => write!(f, "ping/pong signature invalid"),
            Self::PongMismatch(why) => write!(f, "pong does not match ping: {why}"),
            Self::BoundExceeded(why) => write!(f, "local bound exceeded: {why}"),
            Self::LocalhostTransport(why) => write!(f, "loopback transport failed: {why}"),
        }
    }
}

impl std::error::Error for GossipPingPongError {}

type Result<T> = std::result::Result<T, GossipPingPongError>;

/// One parsed gossip Ping: `from`, raw token, and the signature
/// over the raw token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPing {
    pub from: [u8; 32],
    pub token: [u8; GOSSIP_PING_TOKEN_BYTES],
    pub signature: [u8; 64],
}

/// One parsed gossip Pong: `from`, token hash
/// ([`hash_ping_token`]), and the signature over the raw hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPong {
    pub from: [u8; 32],
    pub hash: [u8; 32],
    pub signature: [u8; 64],
}

/// The pong hash for one ping token:
/// `SHA256("SOLANA_PING_PONG" || token)`, exactly as canonical
/// `hash_ping_token`. This is also the byte string the pong
/// signature covers, so a host signing a pong signs this hash.
pub fn hash_ping_token(token: &[u8; GOSSIP_PING_TOKEN_BYTES]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PING_PONG_HASH_PREFIX);
    hasher.update(token);
    hasher.finalize()
}

fn parse_ping_pong(datagram: &[u8], expected: u32) -> Result<([u8; 32], [u8; 32], [u8; 64])> {
    if datagram.len() != GOSSIP_PING_PONG_BYTES {
        return Err(GossipPingPongError::WrongLength {
            expected: GOSSIP_PING_PONG_BYTES,
            got: datagram.len(),
        });
    }
    let got = u32::from_le_bytes(datagram[..4].try_into().expect("4 bytes"));
    if got != expected {
        return Err(GossipPingPongError::WrongMessageKind { expected, got });
    }
    let from: [u8; 32] = datagram[4..36].try_into().expect("32 bytes");
    let middle: [u8; 32] = datagram[36..68].try_into().expect("32 bytes");
    let signature: [u8; 64] = datagram[68..132].try_into().expect("64 bytes");
    Ok((from, middle, signature))
}

/// Parse one Ping datagram's framing only. The signature is
/// returned unexamined; use [`verify_ping_datagram`] before
/// answering, or any sender can harvest a pong.
pub fn parse_ping_datagram(datagram: &[u8]) -> Result<ParsedPing> {
    let (from, token, signature) = parse_ping_pong(datagram, GOSSIP_PING_DISCRIMINANT)?;
    Ok(ParsedPing {
        from,
        token,
        signature,
    })
}

/// Parse one Pong datagram's framing only; see
/// [`verify_pong_datagram`] / [`verify_pong_for_token`].
pub fn parse_pong_datagram(datagram: &[u8]) -> Result<ParsedPong> {
    let (from, hash, signature) = parse_ping_pong(datagram, GOSSIP_PONG_DISCRIMINANT)?;
    Ok(ParsedPong {
        from,
        hash,
        signature,
    })
}

/// Parse and authenticate one Ping: exact framing, non-zero
/// sender, and the signature verifies under `from` over the
/// raw token. Only then may a pong be built for it.
pub fn verify_ping_datagram(datagram: &[u8]) -> Result<ParsedPing> {
    let ping = parse_ping_datagram(datagram)?;
    if ping.from == [0u8; 32] || !verify_signature(&ping.from, &ping.signature, &ping.token) {
        return Err(GossipPingPongError::SignatureInvalid);
    }
    Ok(ping)
}

/// Parse and authenticate one Pong on its own: exact framing,
/// non-zero sender, signature over the raw hash. A bare pong
/// is replayable; prefer [`verify_pong_for_token`] bound to
/// the outstanding ping, or [`GossipPingCache::add_pong`].
pub fn verify_pong_datagram(datagram: &[u8]) -> Result<ParsedPong> {
    let pong = parse_pong_datagram(datagram)?;
    if pong.from == [0u8; 32] || !verify_signature(&pong.from, &pong.signature, &pong.hash) {
        return Err(GossipPingPongError::SignatureInvalid);
    }
    Ok(pong)
}

/// Authenticate one Pong as the answer to a specific ping:
/// the responder must be `expected_from`, the hash must equal
/// [`hash_ping_token`] of `token`, and the signature must
/// verify over that hash. Wrong responder, wrong token, and
/// forged signature are distinct failures.
pub fn verify_pong_for_token(
    datagram: &[u8],
    expected_from: &[u8; 32],
    token: &[u8; GOSSIP_PING_TOKEN_BYTES],
) -> Result<ParsedPong> {
    if *expected_from == [0u8; 32] {
        return Err(GossipPingPongError::BoundExceeded(
            "zero expected pong identity",
        ));
    }
    let pong = parse_pong_datagram(datagram)?;
    if pong.from != *expected_from {
        return Err(GossipPingPongError::PongMismatch("responder identity"));
    }
    if pong.hash != hash_ping_token(token) {
        return Err(GossipPingPongError::PongMismatch("token hash"));
    }
    if !verify_signature(&pong.from, &pong.signature, &pong.hash) {
        return Err(GossipPingPongError::SignatureInvalid);
    }
    Ok(pong)
}

fn encode_ping_pong(
    discriminant: u32,
    from: &[u8; 32],
    middle: &[u8; 32],
    signature: &[u8; 64],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(GOSSIP_PING_PONG_BYTES);
    out.extend_from_slice(&discriminant.to_le_bytes());
    out.extend_from_slice(from);
    out.extend_from_slice(middle);
    out.extend_from_slice(signature);
    debug_assert_eq!(out.len(), GOSSIP_PING_PONG_BYTES);
    debug_assert!(out.len() <= MAX_UDP_DATAGRAM_BYTES);
    out
}

/// Encode one Ping datagram. Fail-closed: the signature must
/// verify under `from` over the raw token, so an unsigned or
/// mis-signed ping is never produced. Signing is the host's
/// job; this module holds no keys.
pub fn encode_ping_datagram(ping: &ParsedPing) -> Result<Vec<u8>> {
    if ping.from == [0u8; 32] || !verify_signature(&ping.from, &ping.signature, &ping.token) {
        return Err(GossipPingPongError::SignatureInvalid);
    }
    Ok(encode_ping_pong(
        GOSSIP_PING_DISCRIMINANT,
        &ping.from,
        &ping.token,
        &ping.signature,
    ))
}

/// Encode one Pong datagram. Fail-closed as
/// [`encode_ping_datagram`]: the signature must verify under
/// `from` over the raw hash. To answer a verified ping, the
/// host signs [`hash_ping_token`] of the ping token.
pub fn encode_pong_datagram(pong: &ParsedPong) -> Result<Vec<u8>> {
    if pong.from == [0u8; 32] || !verify_signature(&pong.from, &pong.signature, &pong.hash) {
        return Err(GossipPingPongError::SignatureInvalid);
    }
    Ok(encode_ping_pong(
        GOSSIP_PONG_DISCRIMINANT,
        &pong.from,
        &pong.hash,
        &pong.signature,
    ))
}

/// Bounds for [`GossipPingCache`]. `rate_limit_ms <= ttl_ms / 2`
/// mirrors the canonical cache assertion; every field is
/// validated, never silently widened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingCacheConfig {
    /// How long a verified pong stays fresh, and (local policy)
    /// how long a pending ping waits for its pong.
    pub ttl_ms: u64,
    /// Minimum interval between pings to one `(pubkey, socket)`.
    pub rate_limit_ms: u64,
    /// Maximum peers tracked; at cap, new peers fail closed.
    pub max_peers: usize,
}

impl PingCacheConfig {
    pub fn validate(&self) -> Result<()> {
        if self.ttl_ms == 0 || self.ttl_ms > HARD_MAX_PING_CACHE_TTL_MS {
            return Err(GossipPingPongError::BoundExceeded(
                "ping cache ttl outside local bounds",
            ));
        }
        if self.rate_limit_ms > self.ttl_ms / 2 {
            return Err(GossipPingPongError::BoundExceeded(
                "ping cache rate limit above ttl/2",
            ));
        }
        if self.max_peers == 0 || self.max_peers > HARD_MAX_PING_CACHE_PEERS {
            return Err(GossipPingPongError::BoundExceeded(
                "ping cache peer cap outside local bounds",
            ));
        }
        Ok(())
    }
}

/// Outcome of recording one sent ping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PingRecordOutcome {
    Recorded,
    /// Pinged too recently; nothing was recorded or replaced.
    RateLimited {
        retry_after_ms: u64,
    },
    /// Peer cap reached with no expired peer to purge.
    AtCapacity,
}

/// Outcome of presenting one authenticated pong to the cache.
/// Framing/signature failures are `Err`, not outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PongAddOutcome {
    /// Matched the outstanding ping for `(from, source)`; the
    /// peer is verified and the pending ping is consumed.
    Verified,
    /// No outstanding ping for `(from, source)`: never pinged,
    /// wrong source socket, or a replay of a consumed pong.
    /// Any real pending ping is left untouched.
    UnknownPending,
    /// The outstanding ping aged past the TTL before this pong
    /// arrived; the pending entry is dropped, not verified.
    ExpiredPending,
    /// Outstanding ping exists but this pong answers a
    /// different token; the pending entry is left untouched so
    /// a forged/stale pong cannot consume it.
    HashMismatch,
}

#[derive(Debug, Clone, Copy)]
struct PingCacheEntry {
    pending_hash: Option<[u8; 32]>,
    ping_sent_ms: u64,
    verified_ms: Option<u64>,
    /// Failed signature verifications against the
    /// current pending ping (reset when a new ping records).
    verify_attempts: usize,
}

impl PingCacheEntry {
    /// Last millisecond at which this entry can still be
    /// fresh (pending or verified), for the purge guard.
    fn expiry_ms(&self, ttl_ms: u64) -> u64 {
        let pending = self.pending_hash.map(|_| self.ping_sent_ms);
        let latest = pending.into_iter().chain(self.verified_ms).max();
        latest.map_or(0, |at| at.saturating_add(ttl_ms))
    }
}

/// Bounded pending/verified ping cache, keyed by
/// `(pubkey, socket)` exactly as canonical `PingCache`. Time
/// is caller-supplied logical milliseconds; a clock rollback
/// reads as age zero (entries stay fresh and rate-limited),
/// never as expiry. See module docs for the labelled local
/// policy differences from canonical.
#[derive(Debug)]
pub struct GossipPingCache {
    config: PingCacheConfig,
    entries: BTreeMap<([u8; 32], SocketAddr), PingCacheEntry>,
    /// Earliest entry expiry retained. `purge_expired`
    /// is O(1) while nothing can have expired instead of an
    /// O(peers) retain scan on every recorded ping; a scan
    /// that runs recomputes this exactly.
    earliest_expiry_ms: Option<u64>,
}

impl GossipPingCache {
    pub fn new(config: PingCacheConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            entries: BTreeMap::new(),
            earliest_expiry_ms: None,
        })
    }

    pub fn config(&self) -> PingCacheConfig {
        self.config
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn age_ms(now_ms: u64, then_ms: u64) -> u64 {
        now_ms.saturating_sub(then_ms)
    }

    /// Drop peers whose pending ping and verified pong are both
    /// expired. Rate-limit state needs no separate retention:
    /// `rate_limit_ms <= ttl_ms / 2`, so by the time an entry
    /// purges, its rate limit has already elapsed.
    pub fn purge_expired(&mut self, now_ms: u64) {
        // Nothing can be expired before the earliest
        // retained expiry; skip the full scan. Clock rollback
        // (`now_ms` before every expiry) also lands here and
        // keeps entries fresh, as before.
        if self
            .earliest_expiry_ms
            .is_none_or(|earliest| now_ms <= earliest)
        {
            return;
        }
        let ttl = self.config.ttl_ms;
        self.entries.retain(|_, entry| {
            let pending_fresh =
                entry.pending_hash.is_some() && Self::age_ms(now_ms, entry.ping_sent_ms) <= ttl;
            let verified_fresh = entry
                .verified_ms
                .is_some_and(|at| Self::age_ms(now_ms, at) <= ttl);
            pending_fresh || verified_fresh
        });
        self.earliest_expiry_ms = self
            .entries
            .values()
            .map(|entry| entry.expiry_ms(ttl))
            .min();
    }

    fn note_entry_expiry(&mut self, entry: &PingCacheEntry) {
        let expiry = entry.expiry_ms(self.config.ttl_ms);
        self.earliest_expiry_ms = Some(
            self.earliest_expiry_ms
                .map_or(expiry, |earliest| earliest.min(expiry)),
        );
    }

    /// Record that a ping carrying `token` was sent to
    /// `(peer, addr)`. Rate-limited re-pings record nothing and
    /// keep the earlier pending token answerable.
    pub fn record_ping_sent(
        &mut self,
        peer: [u8; 32],
        addr: SocketAddr,
        token: &[u8; GOSSIP_PING_TOKEN_BYTES],
        now_ms: u64,
    ) -> Result<PingRecordOutcome> {
        if peer == [0u8; 32] {
            return Err(GossipPingPongError::BoundExceeded(
                "zero ping peer identity",
            ));
        }
        // Never a real peer socket; recording one only
        // parks cache state no pong can legitimately answer.
        // Private/loopback stays allowed (local cluster and
        // the loopback proof); public-only dial policy is
        // the contact-info view's job, not the cache's.
        if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
            return Err(GossipPingPongError::BoundExceeded(
                "unusable ping peer socket",
            ));
        }
        self.purge_expired(now_ms);
        let key = (peer, addr);
        if let Some(entry) = self.entries.get(&key) {
            let since_ping = Self::age_ms(now_ms, entry.ping_sent_ms);
            if since_ping < self.config.rate_limit_ms {
                return Ok(PingRecordOutcome::RateLimited {
                    retry_after_ms: self.config.rate_limit_ms - since_ping,
                });
            }
        } else if self.entries.len() >= self.config.max_peers {
            return Ok(PingRecordOutcome::AtCapacity);
        }
        let verified_ms = self.entries.get(&key).and_then(|entry| entry.verified_ms);
        let entry = PingCacheEntry {
            pending_hash: Some(hash_ping_token(token)),
            ping_sent_ms: now_ms,
            verified_ms,
            verify_attempts: 0,
        };
        self.note_entry_expiry(&entry);
        self.entries.insert(key, entry);
        Ok(PingRecordOutcome::Recorded)
    }

    /// Authenticate one pong datagram from `source` and match
    /// it against the outstanding ping for `(pong.from,
    /// source)`. Order: framing, pending lookup, expiry,
    /// and token-hash match all precede signature
    /// verification, so an unsolicited, misaddressed, stale,
    /// or wrong-token pong costs no Ed25519 work and mutates
    /// nothing. Only a pong answering the exact outstanding
    /// token reaches verification, and failed verifications
    /// against one pending ping are capped
    /// ([`MAX_PONG_VERIFY_ATTEMPTS_PER_PENDING`]): at the cap
    /// the pending entry is dropped (the peer is re-pinged
    /// under the rate limit), bounding verification work by
    /// pings actually sent. A forged pong below the cap
    /// still cannot consume the pending entry.
    pub fn add_pong(
        &mut self,
        datagram: &[u8],
        source: SocketAddr,
        now_ms: u64,
    ) -> Result<PongAddOutcome> {
        let pong = parse_pong_datagram(datagram)?;
        if pong.from == [0u8; 32] {
            return Err(GossipPingPongError::SignatureInvalid);
        }
        let key = (pong.from, source);
        let Some(entry) = self.entries.get_mut(&key) else {
            return Ok(PongAddOutcome::UnknownPending);
        };
        let Some(pending_hash) = entry.pending_hash else {
            return Ok(PongAddOutcome::UnknownPending);
        };
        if Self::age_ms(now_ms, entry.ping_sent_ms) > self.config.ttl_ms {
            entry.pending_hash = None;
            entry.verify_attempts = 0;
            return Ok(PongAddOutcome::ExpiredPending);
        }
        if pong.hash != pending_hash {
            return Ok(PongAddOutcome::HashMismatch);
        }
        if !verify_signature(&pong.from, &pong.signature, &pong.hash) {
            entry.verify_attempts = entry.verify_attempts.saturating_add(1);
            if entry.verify_attempts >= MAX_PONG_VERIFY_ATTEMPTS_PER_PENDING {
                entry.pending_hash = None;
                entry.verify_attempts = 0;
            }
            return Err(GossipPingPongError::SignatureInvalid);
        }
        entry.pending_hash = None;
        entry.verify_attempts = 0;
        entry.verified_ms = Some(now_ms);
        let entry = *entry;
        self.note_entry_expiry(&entry);
        Ok(PongAddOutcome::Verified)
    }

    /// Whether `(peer, addr)` returned a valid pong within the
    /// TTL. Expired verification reads false immediately.
    pub fn is_verified(&self, peer: &[u8; 32], addr: SocketAddr, now_ms: u64) -> bool {
        self.entries
            .get(&(*peer, addr))
            .and_then(|entry| entry.verified_ms)
            .is_some_and(|at| Self::age_ms(now_ms, at) <= self.config.ttl_ms)
    }

    /// Whether a ping should be (re)sent to `(peer, addr)`:
    /// unverified or verified older than `ttl / 8` (canonical
    /// refresh rule), and the per-peer rate limit has elapsed.
    pub fn should_ping(&self, peer: &[u8; 32], addr: SocketAddr, now_ms: u64) -> bool {
        let Some(entry) = self.entries.get(&(*peer, addr)) else {
            return true;
        };
        if Self::age_ms(now_ms, entry.ping_sent_ms) < self.config.rate_limit_ms {
            return false;
        }
        match entry.verified_ms {
            None => true,
            Some(at) => Self::age_ms(now_ms, at) > self.config.ttl_ms / 8,
        }
    }
}

/// Exact tallies of one loopback ping/pong proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalhostPingPongProofReport {
    pub label: &'static str,
    pub initiator_addr: SocketAddr,
    pub responder_addr: SocketAddr,
    pub ping_bytes: usize,
    pub pong_bytes: usize,
    /// Pong matched the ping token, the expected responder, and
    /// the cache recorded `(responder, responder_addr)` verified.
    pub verified: bool,
}

fn bind_loopback() -> Result<(std::net::UdpSocket, SocketAddr)> {
    let socket = std::net::UdpSocket::bind(("127.0.0.1", 0))
        .map_err(|_| GossipPingPongError::LocalhostTransport("loopback bind failed"))?;
    let addr = socket
        .local_addr()
        .map_err(|_| GossipPingPongError::LocalhostTransport("loopback local_addr failed"))?;
    if !addr.ip().is_loopback() {
        return Err(GossipPingPongError::LocalhostTransport(
            "bound address is not loopback",
        ));
    }
    let timeout = std::time::Duration::from_millis(LOCALHOST_RECV_TIMEOUT_MS);
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|_| GossipPingPongError::LocalhostTransport("set_read_timeout failed"))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|_| GossipPingPongError::LocalhostTransport("set_write_timeout failed"))?;
    Ok((socket, addr))
}

fn send_exact(socket: &std::net::UdpSocket, datagram: &[u8]) -> Result<()> {
    let sent = socket
        .send(datagram)
        .map_err(|_| GossipPingPongError::LocalhostTransport("loopback send failed"))?;
    if sent != datagram.len() {
        return Err(GossipPingPongError::LocalhostTransport(
            "loopback send was partial",
        ));
    }
    Ok(())
}

fn recv_exact(socket: &std::net::UdpSocket, expected: &[u8]) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES + 1];
    let len = socket.recv(&mut buf).map_err(|_| {
        GossipPingPongError::LocalhostTransport("loopback recv failed or timed out")
    })?;
    if len > MAX_UDP_DATAGRAM_BYTES {
        return Err(GossipPingPongError::WrongLength {
            expected: MAX_UDP_DATAGRAM_BYTES,
            got: len,
        });
    }
    buf.truncate(len);
    if buf != expected {
        return Err(GossipPingPongError::LocalhostTransport(
            "received datagram differs from sent datagram",
        ));
    }
    Ok(buf)
}

/// Run the feasible UDP proof: one host-supplied pre-signed
/// Ping and its pre-signed Pong answer exchanged as real UDP
/// datagrams over 127.0.0.1 ephemeral ports. Both datagrams
/// are authenticated before any socket opens (ping signature,
/// pong responder/token-hash/signature, distinct identities);
/// sockets are `connect`ed to each other's exact loopback
/// address so the kernel filters sources; received bytes must
/// equal sent bytes; the pong must verify through
/// [`GossipPingCache`] for `(responder, responder_addr)`.
/// See [`GOSSIP_PING_PONG_LABEL`] for what this does not prove.
pub fn run_localhost_ping_pong_proof(
    ping_datagram: &[u8],
    pong_datagram: &[u8],
    now_ms: u64,
) -> Result<LocalhostPingPongProofReport> {
    let ping = verify_ping_datagram(ping_datagram)?;
    let pong = parse_pong_datagram(pong_datagram)?;
    if pong.from == ping.from {
        return Err(GossipPingPongError::PongMismatch(
            "responder is the ping sender",
        ));
    }
    verify_pong_for_token(pong_datagram, &pong.from, &ping.token)?;

    let (initiator_socket, initiator_addr) = bind_loopback()?;
    let (responder_socket, responder_addr) = bind_loopback()?;
    if initiator_addr == responder_addr {
        return Err(GossipPingPongError::LocalhostTransport(
            "loopback sockets share one address",
        ));
    }
    initiator_socket
        .connect(responder_addr)
        .map_err(|_| GossipPingPongError::LocalhostTransport("loopback connect failed"))?;
    responder_socket
        .connect(initiator_addr)
        .map_err(|_| GossipPingPongError::LocalhostTransport("loopback connect failed"))?;

    let mut cache = GossipPingCache::new(PingCacheConfig {
        ttl_ms: PING_CACHE_KEY_REFRESH_MS,
        rate_limit_ms: 0,
        max_peers: 1,
    })?;
    match cache.record_ping_sent(pong.from, responder_addr, &ping.token, now_ms)? {
        PingRecordOutcome::Recorded => {}
        _ => {
            return Err(GossipPingPongError::LocalhostTransport(
                "ping cache refused the proof ping",
            ));
        }
    }

    send_exact(&initiator_socket, ping_datagram)?;
    let received_ping = recv_exact(&responder_socket, ping_datagram)?;
    // The responder side re-authenticates what actually arrived
    // over the wire before the pong is sent.
    let wire_ping = verify_ping_datagram(&received_ping)?;
    if wire_ping != ping {
        return Err(GossipPingPongError::LocalhostTransport(
            "wire ping differs from supplied ping",
        ));
    }

    send_exact(&responder_socket, pong_datagram)?;
    let received_pong = recv_exact(&initiator_socket, pong_datagram)?;
    let outcome = cache.add_pong(&received_pong, responder_addr, now_ms)?;
    let verified = outcome == PongAddOutcome::Verified
        && cache.is_verified(&pong.from, responder_addr, now_ms);
    if !verified {
        return Err(GossipPingPongError::PongMismatch(
            "pong did not verify through the ping cache",
        ));
    }
    Ok(LocalhostPingPongProofReport {
        label: GOSSIP_PING_PONG_LABEL,
        initiator_addr,
        responder_addr,
        ping_bytes: ping_datagram.len(),
        pong_bytes: pong_datagram.len(),
        verified,
    })
}

/// Identities from `views` whose exact advertised
/// gossip socket is ping-verified in `cache` at `now_ms`.
/// This is the verified set
/// `CrdsTableModel::select_stake_weighted_peers` gates on:
/// verification binds (identity, socket), so a contact info
/// that moves to a new socket is unverified until that
/// socket answers a ping — a signed contact info alone
/// never makes a peer selectable. Views without a usable
/// socket are never verified. Local model only; live
/// verification needs non-loopback UDP (see
/// [`LIVE_GOSSIP_UDP_BLOCKER`]).
pub fn ping_verified_identities(
    cache: &GossipPingCache,
    views: &[ContactInfoView],
    now_ms: u64,
) -> BTreeSet<[u8; 32]> {
    views
        .iter()
        .filter_map(|view| {
            // A directly constructed view with a zero
            // identity or unusable socket is never verified,
            // whatever the cache holds.
            if view.owner == [0u8; 32] {
                return None;
            }
            let socket = view.gossip_socket?;
            if socket.port() == 0 || socket.ip().is_unspecified() || socket.ip().is_multicast() {
                return None;
            }
            cache
                .is_verified(&view.owner, socket, now_ms)
                .then_some(view.owner)
        })
        .collect()
}
