//! Canonical framing bounds + byte-exact anti-amplification gate
//! for Turbine / QUIC / repair / deshred (local model).
//!
//! In simple words: one small packet must not make this validator
//! send a flood. A 152-byte repair request can legitimately be
//! answered with up to ~13 KB of orphan shreds, one received
//! Turbine shred is retransmitted to up to 200 children, and a
//! QUIC server that has not yet validated the client's address
//! may send at most 3x the bytes it received (RFC 9000 s8.1).
//! The existing modules prove the *grammar* of those packets
//! (`canonical_net`, `net_runtime`) and throttle repair by coarse
//! token classes (`repair_service::serve_cost` = 1/4/8). This
//! module adds the missing byte accounting on top of that
//! grammar, exactly:
//!
//! * exact modelled maximum response bytes / datagrams /
//!   amplification ratio for every signed-header repair variant;
//! * a byte token-bucket gate (global + per-authenticated-peer +
//!   one shared unauthenticated bucket) charged by *response
//!   bytes*, all-or-nothing, so rotating claimed identities
//!   cannot mint fresh budget and an orphan answer is charged
//!   for the bytes it actually emits;
//! * the QUIC pre-address-validation 3x ledger, the 1,200-byte
//!   client Initial datagram floor (RFC 9000 s14.1) and the
//!   at-least-8-byte client Initial destination connection ID
//!   (RFC 9000 s7.2), composed atomically with the byte gate;
//! * a Turbine retransmit authoriser: leader-signature-verified
//!   (caller-asserted), non-duplicate, <= fanout children, charged
//!   `children * shred_bytes`;
//! * deshred component *byte* ranges over a `DeshreddedRun`
//!   (the gap `entry_decode` documents: component ends were
//!   shred indices only), cross-checked against the run so a
//!   mismatched header set fails closed.
//!
//! What this is **not**: no socket, no QUIC handshake/TLS/token
//! verification, no signature verification, no peer, no cluster,
//! no mainnet. "Authenticated" / "address validated" /
//! "leader verified" are caller-asserted states whose proof
//! lives in `canonical_net` (repair signature + replay cache),
//! `net_runtime` (leader signature over the Merkle root) and a
//! real QUIC stack respectively; this gate only refuses to spend
//! bytes when the caller cannot assert them. Response maxima are
//! modelled bounds from the cited layouts, not measurements of a
//! running Agave peer; byte-identity with Agave remains
//! must-prove against a pinned reference client
//! (`docs/ARCHITECTURE.md`).

use std::collections::BTreeMap;
use std::fmt;

use crate::canonical_net::{
    CanonicalRepairRequest, DeshreddedRun, MAX_ANCESTOR_RESPONSES, MAX_ORPHAN_REPAIR_RESPONSES,
    QuicLongPacketType, QuicPacketHeader, TurbineQuicError, deshred_canonical_data_shreds,
    parse_quic_packet_header,
};
use crate::net_runtime::{
    CODING_SHRED_BYTES, CanonicalShredHeader, CanonicalShredKind, DATA_SHRED_BYTES,
    DATA_SHRED_HEADER_BYTES, MAX_UDP_DATAGRAM_BYTES, TURBINE_DATA_PLANE_FANOUT,
};

/// Label for every result from this module.
pub const CANONICAL_FRAMING_LABEL: &str = "canonical framing bounds + byte-exact anti-amplification model only: \
    exact modelled response maxima, byte token buckets, QUIC 3x pre-validation ledger, \
    Turbine retransmit byte charging, deshred component byte ranges; authentication and \
    address validation are caller-asserted, no socket, peer, handshake, or live cluster, \
    not proven byte-identical to an Agave sender";

/// Trailing nonce on a repair data response (`SIZE_OF_NONCE`).
pub const REPAIR_RESPONSE_NONCE_BYTES: usize = 4;
/// One repair data response datagram carrying one data shred.
pub const REPAIR_SHRED_RESPONSE_BYTES: usize = DATA_SHRED_BYTES + REPAIR_RESPONSE_NONCE_BYTES;
/// Repair ping challenge / pong datagram size (discriminant +
/// 32 + 32 + 64). This is the largest response an unauthenticated
/// request may ever trigger under the local policy below: it is
/// smaller than every signed-header request (152/160 bytes), so
/// the unauthenticated amplification ratio is below 1x.
pub const REPAIR_PING_BYTES: usize = 132;
/// Ancestor-hashes response maximum: discriminant 4 + count 8 +
/// 30 * (slot 8 + hash 32) + nonce 4 = 1,216 bytes, one datagram.
pub const REPAIR_ANCESTOR_RESPONSE_MAX_BYTES: usize =
    4 + 8 + MAX_ANCESTOR_RESPONSES * (8 + 32) + REPAIR_RESPONSE_NONCE_BYTES;
/// Orphan responses are budgeted at cap + 1 shreds: Agave's
/// expected-response count is `MAX_ORPHAN_REPAIR_RESPONSES + 1`
/// (see `canonical_net`), so an anti-amplification bound that
/// used only the cap would under-charge the worst case.
pub const REPAIR_ORPHAN_RESPONSE_MAX_DATAGRAMS: usize = MAX_ORPHAN_REPAIR_RESPONSES + 1;
/// RFC 9000 s14.1: a client Initial must ride a UDP datagram of
/// at least 1,200 bytes (padding included); a server may drop
/// smaller Initials. This is what makes the 3x rule usable.
pub const QUIC_MIN_INITIAL_DATAGRAM_BYTES: usize = 1_200;
/// RFC 9000 s7.2: the destination connection ID a client chooses
/// for its first Initial is at least 8 bytes.
pub const QUIC_MIN_CLIENT_INITIAL_DCID_BYTES: usize = 8;
/// RFC 9000 s8.1: before address validation a server must not
/// send more than 3x the bytes it has received from that address.
pub const QUIC_PRE_VALIDATION_AMPLIFICATION_FACTOR: u64 = 3;
/// Hard cap on authenticated peers tracked by the byte gate.
pub const HARD_MAX_BUDGET_PEERS: usize = 4_096;
/// Hard cap on any configured byte rate / burst (1 GiB/s class
/// ceiling: configuration above it is a bug, not a policy).
pub const HARD_MAX_BYTE_RATE: u64 = 1 << 30;

/// Errors from this module. Every variant is a fail-closed
/// refusal: no bytes are authorised and no budget is charged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalFramingError {
    /// Config value zero or above its hard cap.
    InvalidConfig(&'static str),
    /// Planned response exceeds the exact modelled maximum for
    /// the request variant (or is zero where a response was
    /// claimed).
    ResponseTooLarge { planned: usize, max: usize },
    /// Unauthenticated request planned a response above the
    /// ping-only ceiling (never shred/ancestor data).
    UnauthenticatedResponseTooLarge { planned: usize, max: usize },
    /// Byte budget exhausted (global, per-peer, or shared
    /// unauthenticated bucket). Nothing was charged.
    ByteBudgetExhausted { needed: u64 },
    /// Authenticated-peer table full; refused rather than
    /// evicting a peer whose bucket is not full (eviction would
    /// mint a fresh burst on re-registration).
    BudgetPeerCapacity(usize),
    /// QUIC send would exceed 3x received bytes before address
    /// validation.
    QuicAmplificationLimit {
        received: u64,
        sent: u64,
        planned: u64,
    },
    /// Client Initial datagram below the 1,200-byte floor, or
    /// client Initial DCID below 8 bytes, or not an Initial.
    InvalidInitialDatagram(&'static str),
    /// QUIC packet-header grammar rejection (from canonical_net).
    QuicHeader(TurbineQuicError),
    /// Turbine retransmit refused: unverified leader signature,
    /// duplicate shred, children above fanout, or a shred length
    /// that is neither canonical shred size.
    RetransmitRefused(&'static str),
    /// Deshred inputs disagree with the deshredded run (slot,
    /// indices, component ends, or byte length), or the run
    /// itself was rejected by `canonical_net`.
    DeshredMismatch(&'static str),
    /// Checked arithmetic overflowed; refused, never wrapped.
    Overflow(&'static str),
}

impl fmt::Display for CanonicalFramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CanonicalFramingError {}

impl From<TurbineQuicError> for CanonicalFramingError {
    fn from(err: TurbineQuicError) -> Self {
        Self::QuicHeader(err)
    }
}

// ---------------------------------------------------------------------
// Exact framing bounds (drift-checked against source constants)
// ---------------------------------------------------------------------

/// Every exact bound this module relies on, in one place. Tests
/// pin each field to a literal and to its source constant, so a
/// layout change in `net_runtime`/`canonical_net` fails here
/// instead of silently changing the anti-amplification math.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramingBounds {
    pub data_shred_bytes: usize,
    pub coding_shred_bytes: usize,
    pub max_udp_datagram_bytes: usize,
    /// DATAGRAM frame (0x31 + 2-byte length varint) + data shred.
    pub quic_datagram_frame_data_bytes: usize,
    /// DATAGRAM frame + coding shred: 1,231, one byte under the
    /// 1,232 datagram ceiling.
    pub quic_datagram_frame_coding_bytes: usize,
    pub turbine_fanout: usize,
    /// Worst-case Turbine retransmit bytes for one shred:
    /// fanout * coding shred = 245,600 (200x the received shred).
    pub turbine_retransmit_max_bytes: usize,
    pub repair_shred_response_bytes: usize,
    pub repair_ancestor_response_max_bytes: usize,
    pub repair_orphan_response_max_bytes: usize,
    pub quic_min_initial_datagram_bytes: usize,
    pub quic_pre_validation_factor: u64,
}

pub fn framing_bounds() -> FramingBounds {
    FramingBounds {
        data_shred_bytes: DATA_SHRED_BYTES,
        coding_shred_bytes: CODING_SHRED_BYTES,
        max_udp_datagram_bytes: MAX_UDP_DATAGRAM_BYTES,
        quic_datagram_frame_data_bytes: 1
            + quic_varint_len(DATA_SHRED_BYTES as u64)
            + DATA_SHRED_BYTES,
        quic_datagram_frame_coding_bytes: 1
            + quic_varint_len(CODING_SHRED_BYTES as u64)
            + CODING_SHRED_BYTES,
        turbine_fanout: TURBINE_DATA_PLANE_FANOUT,
        turbine_retransmit_max_bytes: TURBINE_DATA_PLANE_FANOUT * CODING_SHRED_BYTES,
        repair_shred_response_bytes: REPAIR_SHRED_RESPONSE_BYTES,
        repair_ancestor_response_max_bytes: REPAIR_ANCESTOR_RESPONSE_MAX_BYTES,
        repair_orphan_response_max_bytes: REPAIR_ORPHAN_RESPONSE_MAX_DATAGRAMS
            * REPAIR_SHRED_RESPONSE_BYTES,
        quic_min_initial_datagram_bytes: QUIC_MIN_INITIAL_DATAGRAM_BYTES,
        quic_pre_validation_factor: QUIC_PRE_VALIDATION_AMPLIFICATION_FACTOR,
    }
}

/// Encoded length of a QUIC variable-length integer (RFC 9000
/// s16), or 0 above the 62-bit maximum (never a valid length).
pub fn quic_varint_len(value: u64) -> usize {
    if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else if value <= crate::canonical_net::QUIC_VARINT_MAX {
        8
    } else {
        0
    }
}

/// Exact STREAM-frame overhead (type byte + stream-ID varint +
/// offset varint iff offset > 0 + length varint) for one chunk.
/// `None` if any field is outside the varint space or the chunk
/// ends beyond one shred, mirroring `canonical_net`'s encoder.
pub fn quic_stream_frame_overhead_bytes(
    stream_id: u64,
    offset: u64,
    payload_len: usize,
) -> Option<usize> {
    let end = offset.checked_add(payload_len as u64)?;
    if end > CODING_SHRED_BYTES as u64 {
        return None;
    }
    let id_len = quic_varint_len(stream_id);
    let len_len = quic_varint_len(payload_len as u64);
    if id_len == 0 || len_len == 0 {
        return None;
    }
    let offset_len = if offset == 0 {
        0
    } else {
        quic_varint_len(offset)
    };
    if offset > 0 && offset_len == 0 {
        return None;
    }
    Some(1 + id_len + offset_len + len_len)
}

// ---------------------------------------------------------------------
// Repair response budget (exact per variant)
// ---------------------------------------------------------------------

/// Exact modelled maximum a repair variant may be answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairResponseBudget {
    pub discriminant: u32,
    pub request_bytes: usize,
    pub max_response_bytes: usize,
    pub max_response_datagrams: usize,
    /// `max_response_bytes * 1000 / request_bytes`, floored:
    /// the worst-case amplification in milli-x (7,543 = 7.543x).
    pub amplification_milli: u64,
}

pub fn repair_response_budget(request: &CanonicalRepairRequest) -> RepairResponseBudget {
    let (max_response_bytes, max_response_datagrams) = match request {
        // A Pong answers a ping; it is never itself answered.
        CanonicalRepairRequest::Pong { .. } => (0, 0),
        CanonicalRepairRequest::WindowIndex { .. }
        | CanonicalRepairRequest::HighestWindowIndex { .. } => (REPAIR_SHRED_RESPONSE_BYTES, 1),
        CanonicalRepairRequest::Orphan { .. } => (
            REPAIR_ORPHAN_RESPONSE_MAX_DATAGRAMS * REPAIR_SHRED_RESPONSE_BYTES,
            REPAIR_ORPHAN_RESPONSE_MAX_DATAGRAMS,
        ),
        // Hashes (1,216) or a ping challenge (132), one datagram.
        CanonicalRepairRequest::AncestorHashes { .. } => (REPAIR_ANCESTOR_RESPONSE_MAX_BYTES, 1),
    };
    let request_bytes = request.serialized_len();
    RepairResponseBudget {
        discriminant: request.discriminant(),
        request_bytes,
        max_response_bytes,
        max_response_datagrams,
        amplification_milli: (max_response_bytes as u64 * 1_000) / request_bytes as u64,
    }
}

// ---------------------------------------------------------------------
// Byte token-bucket gate
// ---------------------------------------------------------------------

/// Caller-asserted authentication state. `Authenticated` means
/// the caller verified the signed repair header + replay window
/// (`canonical_net::RepairReplayCache`) or the QUIC handshake /
/// address validation; this gate cannot check that proof and
/// says so. Anything else is `Unauthenticated` and shares one
/// bucket regardless of claimed identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAuth {
    Unauthenticated,
    Authenticated,
}

/// Bounded byte-gate configuration. Rates and bursts are in
/// response bytes; a burst below the largest single response
/// simply means that response class can never be authorised
/// (fail-closed, visible in tests, not silently clamped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteBudgetConfig {
    pub global_bytes_per_sec: u64,
    pub global_burst_bytes: u64,
    pub per_peer_bytes_per_sec: u64,
    pub per_peer_burst_bytes: u64,
    /// Shared by *all* unauthenticated senders combined.
    pub unauth_bytes_per_sec: u64,
    pub unauth_burst_bytes: u64,
    pub max_peers: usize,
}

impl Default for ByteBudgetConfig {
    fn default() -> Self {
        // Defaults are a local policy example, not an Agave
        // constant: ~64 MiB/s global serve, ~8 MiB/s per peer,
        // ping-only unauthenticated trickle.
        Self {
            global_bytes_per_sec: 64 << 20,
            global_burst_bytes: 64 << 20,
            per_peer_bytes_per_sec: 8 << 20,
            per_peer_burst_bytes: 8 << 20,
            unauth_bytes_per_sec: 64 << 10,
            unauth_burst_bytes: 64 << 10,
            max_peers: 512,
        }
    }
}

impl ByteBudgetConfig {
    pub fn validate(&self) -> Result<(), CanonicalFramingError> {
        for (name, value) in [
            ("global_bytes_per_sec", self.global_bytes_per_sec),
            ("global_burst_bytes", self.global_burst_bytes),
            ("per_peer_bytes_per_sec", self.per_peer_bytes_per_sec),
            ("per_peer_burst_bytes", self.per_peer_burst_bytes),
            ("unauth_bytes_per_sec", self.unauth_bytes_per_sec),
            ("unauth_burst_bytes", self.unauth_burst_bytes),
        ] {
            if value == 0 || value > HARD_MAX_BYTE_RATE {
                return Err(CanonicalFramingError::InvalidConfig(name));
            }
        }
        if self.max_peers == 0 || self.max_peers > HARD_MAX_BUDGET_PEERS {
            return Err(CanonicalFramingError::InvalidConfig("max_peers"));
        }
        if self.per_peer_burst_bytes > self.global_burst_bytes
            || self.unauth_burst_bytes > self.global_burst_bytes
        {
            return Err(CanonicalFramingError::InvalidConfig(
                "peer/unauth burst above global burst",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct ByteBucket {
    tokens: u64,
    last_ms: u64,
    /// Sub-byte refill remainder (numerator over 1,000 ms), so
    /// slow rates are exact over time instead of flooring to 0.
    carry: u64,
    started: bool,
}

impl ByteBucket {
    fn new() -> Self {
        Self {
            tokens: 0,
            last_ms: 0,
            carry: 0,
            started: false,
        }
    }

    fn refill(&mut self, rate_per_sec: u64, burst: u64, now_ms: u64) {
        if !self.started {
            // A fresh bucket starts full: burst is the explicit
            // allowance for exactly this.
            self.tokens = burst;
            self.last_ms = now_ms;
            self.started = true;
            return;
        }
        let elapsed = now_ms.saturating_sub(self.last_ms);
        if elapsed == 0 {
            return;
        }
        self.last_ms = now_ms;
        let numerator = u128::from(self.carry) + u128::from(elapsed) * u128::from(rate_per_sec);
        let add = numerator / 1_000;
        self.carry = (numerator % 1_000) as u64;
        let topped = u128::from(self.tokens) + add;
        if topped >= u128::from(burst) {
            self.tokens = burst;
            // Discard carry at the cap: idle time must not bank
            // more than one burst.
            self.carry = 0;
        } else {
            self.tokens = topped as u64;
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PeerBudget {
    bucket: ByteBucket,
    last_seen_ms: u64,
}

/// Byte-exact anti-amplification gate. Time is a caller-supplied
/// logical millisecond clock, clamped monotonic. Every charge is
/// all-or-nothing across the global bucket and the peer/shared
/// bucket: a denial charges nothing, so probing cannot drain a
/// victim's budget. Unauthenticated senders never allocate a
/// table entry. Authenticated peers are never evicted to make
/// room (see [`Self::prune_idle_full_peers`]).
#[derive(Debug)]
pub struct ByteBudgetGate {
    config: ByteBudgetConfig,
    global: ByteBucket,
    unauth: ByteBucket,
    peers: BTreeMap<[u8; 32], PeerBudget>,
    last_now_ms: u64,
    pub authorised_bytes: u64,
    pub denied_charges: u64,
}

impl ByteBudgetGate {
    pub fn new(config: ByteBudgetConfig) -> Result<Self, CanonicalFramingError> {
        config.validate()?;
        Ok(Self {
            config,
            global: ByteBucket::new(),
            unauth: ByteBucket::new(),
            peers: BTreeMap::new(),
            last_now_ms: 0,
            authorised_bytes: 0,
            denied_charges: 0,
        })
    }

    fn clamp_now(&mut self, now_ms: u64) -> u64 {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        self.last_now_ms
    }

    pub fn tracked_peers(&self) -> usize {
        self.peers.len()
    }

    /// Charges `bytes` of planned response traffic. Zero bytes
    /// is always authorised and charges nothing (a Pong answer
    /// of "send nothing" must not need budget).
    pub fn charge(
        &mut self,
        peer: &[u8; 32],
        auth: PeerAuth,
        bytes: u64,
        now_ms: u64,
    ) -> Result<(), CanonicalFramingError> {
        if bytes == 0 {
            return Ok(());
        }
        let now = self.clamp_now(now_ms);
        let (g_rate, g_burst) = (
            self.config.global_bytes_per_sec,
            self.config.global_burst_bytes,
        );
        self.global.refill(g_rate, g_burst, now);
        let result = match auth {
            PeerAuth::Unauthenticated => {
                let (rate, burst) = (
                    self.config.unauth_bytes_per_sec,
                    self.config.unauth_burst_bytes,
                );
                self.unauth.refill(rate, burst, now);
                if self.global.tokens < bytes || self.unauth.tokens < bytes {
                    Err(CanonicalFramingError::ByteBudgetExhausted { needed: bytes })
                } else {
                    self.global.tokens -= bytes;
                    self.unauth.tokens -= bytes;
                    Ok(())
                }
            }
            PeerAuth::Authenticated => {
                if !self.peers.contains_key(peer) {
                    // Never allocate for a charge that cannot be
                    // served anyway (global empty, or larger than
                    // a fresh per-peer burst): rotating identities
                    // must not fill the table during exhaustion.
                    if self.global.tokens < bytes || self.config.per_peer_burst_bytes < bytes {
                        Err(CanonicalFramingError::ByteBudgetExhausted { needed: bytes })
                    } else if self.peers.len() >= self.config.max_peers {
                        Err(CanonicalFramingError::BudgetPeerCapacity(self.peers.len()))
                    } else {
                        self.peers.insert(
                            *peer,
                            PeerBudget {
                                bucket: ByteBucket::new(),
                                last_seen_ms: now,
                            },
                        );
                        self.charge_authenticated(peer, bytes, now)
                    }
                } else {
                    self.charge_authenticated(peer, bytes, now)
                }
            }
        };
        match result {
            Ok(()) => {
                self.authorised_bytes = self.authorised_bytes.saturating_add(bytes);
                Ok(())
            }
            Err(err) => {
                self.denied_charges = self.denied_charges.saturating_add(1);
                Err(err)
            }
        }
    }

    fn charge_authenticated(
        &mut self,
        peer: &[u8; 32],
        bytes: u64,
        now: u64,
    ) -> Result<(), CanonicalFramingError> {
        let (rate, burst) = (
            self.config.per_peer_bytes_per_sec,
            self.config.per_peer_burst_bytes,
        );
        let state = self.peers.get_mut(peer).expect("peer admitted");
        state.bucket.refill(rate, burst, now);
        if self.global.tokens < bytes || state.bucket.tokens < bytes {
            return Err(CanonicalFramingError::ByteBudgetExhausted { needed: bytes });
        }
        self.global.tokens -= bytes;
        state.bucket.tokens -= bytes;
        state.last_seen_ms = now;
        Ok(())
    }

    /// Removes authenticated peers idle for at least `idle_ms`
    /// whose bucket has refilled to full. A non-full peer is
    /// never pruned: re-registering it would mint a fresh burst
    /// and erase the debt the bucket exists to enforce.
    /// Returns how many peers were pruned.
    pub fn prune_idle_full_peers(&mut self, now_ms: u64, idle_ms: u64) -> usize {
        let now = self.clamp_now(now_ms);
        let (rate, burst) = (
            self.config.per_peer_bytes_per_sec,
            self.config.per_peer_burst_bytes,
        );
        let before = self.peers.len();
        self.peers.retain(|_, state| {
            if now.saturating_sub(state.last_seen_ms) < idle_ms {
                return true;
            }
            state.bucket.refill(rate, burst, now);
            state.bucket.tokens < burst
        });
        before - self.peers.len()
    }
}

// ---------------------------------------------------------------------
// Repair / Turbine authorisation on top of the byte gate
// ---------------------------------------------------------------------

/// Authorises one planned repair response. Exact rules:
/// planned bytes must fit the variant's modelled maximum;
/// unauthenticated requests may trigger at most a ping-sized
/// response (132 bytes, below every request size, so < 1x) and
/// never shred/ancestor data; the byte gate is then charged the
/// planned bytes. Returns the budget the decision was made
/// against. Whether the planned bytes are a ping or a drop is
/// the caller's policy; this function never invents a response.
pub fn authorise_repair_response(
    gate: &mut ByteBudgetGate,
    peer: &[u8; 32],
    auth: PeerAuth,
    request: &CanonicalRepairRequest,
    planned_response_bytes: usize,
    now_ms: u64,
) -> Result<RepairResponseBudget, CanonicalFramingError> {
    let budget = repair_response_budget(request);
    if planned_response_bytes > budget.max_response_bytes {
        return Err(CanonicalFramingError::ResponseTooLarge {
            planned: planned_response_bytes,
            max: budget.max_response_bytes,
        });
    }
    if auth == PeerAuth::Unauthenticated {
        let max = REPAIR_PING_BYTES.min(budget.request_bytes);
        if planned_response_bytes > max {
            return Err(CanonicalFramingError::UnauthenticatedResponseTooLarge {
                planned: planned_response_bytes,
                max,
            });
        }
    }
    gate.charge(peer, auth, planned_response_bytes as u64, now_ms)?;
    Ok(budget)
}

/// Authorises retransmitting one Turbine shred to `children`
/// peers, charging `children * shred_bytes` to the leader's
/// authenticated byte budget. Refuses, charging nothing, when
/// the leader signature was not verified by the caller, the
/// shred is a duplicate (retransmitting duplicates is pure
/// amplification), children exceed the fanout, or the shred
/// length is not a canonical shred size. Returns bytes charged.
pub fn authorise_turbine_retransmit(
    gate: &mut ByteBudgetGate,
    leader: &[u8; 32],
    leader_signature_verified: bool,
    already_seen: bool,
    shred_bytes: usize,
    children: usize,
    now_ms: u64,
) -> Result<u64, CanonicalFramingError> {
    if !leader_signature_verified {
        return Err(CanonicalFramingError::RetransmitRefused(
            "leader signature not verified: unverified shreds are never retransmitted",
        ));
    }
    if already_seen {
        return Err(CanonicalFramingError::RetransmitRefused(
            "duplicate shred: retransmission would be pure amplification",
        ));
    }
    if children > TURBINE_DATA_PLANE_FANOUT {
        return Err(CanonicalFramingError::RetransmitRefused(
            "children above Turbine fanout",
        ));
    }
    if shred_bytes != DATA_SHRED_BYTES && shred_bytes != CODING_SHRED_BYTES {
        return Err(CanonicalFramingError::RetransmitRefused(
            "shred length is not a canonical shred size",
        ));
    }
    let bytes = (children as u64)
        .checked_mul(shred_bytes as u64)
        .ok_or(CanonicalFramingError::Overflow("retransmit bytes"))?;
    gate.charge(leader, PeerAuth::Authenticated, bytes, now_ms)?;
    Ok(bytes)
}

// ---------------------------------------------------------------------
// QUIC address-validation anti-amplification (RFC 9000 s8.1/s14.1)
// ---------------------------------------------------------------------

/// How the caller proved the peer's address. Recorded for audit;
/// the proof itself (Retry token / handshake keys) belongs to a
/// real QUIC stack and is not verified here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicAddressProof {
    RetryToken,
    HandshakeComplete,
}

/// Per-address QUIC anti-amplification ledger: before address
/// validation, cumulative sent bytes must stay within 3x
/// cumulative received bytes. Receiving more raises the ceiling;
/// validation lifts it. Counters are checked, never wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicAntiAmplification {
    received_bytes: u64,
    sent_bytes: u64,
    proof: Option<QuicAddressProof>,
}

impl Default for QuicAntiAmplification {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicAntiAmplification {
    pub fn new() -> Self {
        Self {
            received_bytes: 0,
            sent_bytes: 0,
            proof: None,
        }
    }

    pub fn received_bytes(&self) -> u64 {
        self.received_bytes
    }
    pub fn sent_bytes(&self) -> u64 {
        self.sent_bytes
    }
    pub fn address_validated(&self) -> bool {
        self.proof.is_some()
    }
    pub fn proof(&self) -> Option<QuicAddressProof> {
        self.proof
    }

    /// Bytes that may still be sent before validation
    /// (`3 * received - sent`, floored at 0); `u64::MAX` once
    /// validated (the byte gate still applies separately).
    pub fn send_allowance(&self) -> u64 {
        if self.address_validated() {
            return u64::MAX;
        }
        self.received_bytes
            .saturating_mul(QUIC_PRE_VALIDATION_AMPLIFICATION_FACTOR)
            .saturating_sub(self.sent_bytes)
    }

    pub fn record_received(&mut self, bytes: u64) -> Result<(), CanonicalFramingError> {
        self.received_bytes = self
            .received_bytes
            .checked_add(bytes)
            .ok_or(CanonicalFramingError::Overflow("quic received bytes"))?;
        Ok(())
    }

    pub fn can_send(&self, bytes: u64) -> bool {
        // Overflow is a refusal here, not in `record_sent` after a
        // caller (e.g. `authorise_quic_send`) has already charged
        // the byte gate: a validated ledger at `u64::MAX` sent has
        // allowance `u64::MAX`, but no further byte can be recorded.
        bytes <= self.send_allowance() && self.sent_bytes.checked_add(bytes).is_some()
    }

    /// Records a send, refusing (and recording nothing) past the
    /// 3x ceiling.
    pub fn record_sent(&mut self, bytes: u64) -> Result<(), CanonicalFramingError> {
        if !self.can_send(bytes) {
            return Err(CanonicalFramingError::QuicAmplificationLimit {
                received: self.received_bytes,
                sent: self.sent_bytes,
                planned: bytes,
            });
        }
        self.sent_bytes = self
            .sent_bytes
            .checked_add(bytes)
            .ok_or(CanonicalFramingError::Overflow("quic sent bytes"))?;
        Ok(())
    }

    /// Marks the address validated on caller-asserted proof.
    /// Idempotent: the first proof is kept for audit.
    pub fn mark_address_validated(&mut self, proof: QuicAddressProof) {
        if self.proof.is_none() {
            self.proof = Some(proof);
        }
    }
}

/// Validates one client Initial *datagram*: header grammar via
/// `canonical_net`, packet type Initial, datagram at least
/// 1,200 bytes (RFC 9000 s14.1), destination connection ID at
/// least 8 bytes (RFC 9000 s7.2). A smaller Initial is exactly
/// the spoofed-source amplification shape the 3x rule exists
/// for, so it is refused before any response is authorised.
/// Note the modelled datagram ceiling is 1,232 bytes, so a valid
/// client Initial here is 1,200..=1,232 bytes.
pub fn validate_quic_client_initial_datagram(
    datagram: &[u8],
) -> Result<QuicPacketHeader, CanonicalFramingError> {
    if datagram.len() < QUIC_MIN_INITIAL_DATAGRAM_BYTES {
        return Err(CanonicalFramingError::InvalidInitialDatagram(
            "client Initial datagram below 1200 bytes",
        ));
    }
    // Type check before full grammar: a Handshake/Retry/short
    // packet is "not an Initial" even though its bytes would
    // also fail Initial grammar (e.g. it has no token field).
    let first = datagram[0];
    if first & 0x80 == 0 || (first >> 4) & 0x03 != 0 {
        return Err(CanonicalFramingError::InvalidInitialDatagram(
            "datagram does not start with an Initial packet",
        ));
    }
    let header = parse_quic_packet_header(datagram, None)?;
    match &header {
        QuicPacketHeader::Long {
            packet_type: QuicLongPacketType::Initial,
            destination_connection_id,
            ..
        } => {
            if destination_connection_id.len() < QUIC_MIN_CLIENT_INITIAL_DCID_BYTES {
                return Err(CanonicalFramingError::InvalidInitialDatagram(
                    "client Initial destination connection id below 8 bytes",
                ));
            }
            Ok(header)
        }
        _ => Err(CanonicalFramingError::InvalidInitialDatagram(
            "datagram does not start with an Initial packet",
        )),
    }
}

/// Authorises one QUIC send against *both* the 3x
/// pre-validation ledger and the byte gate, atomically: if
/// either refuses, neither is charged. Pre-validation sends use
/// the shared unauthenticated bucket (claimed identity proves
/// nothing yet); validated sends use the peer's bucket.
pub fn authorise_quic_send(
    gate: &mut ByteBudgetGate,
    ledger: &mut QuicAntiAmplification,
    peer: &[u8; 32],
    bytes: u64,
    now_ms: u64,
) -> Result<(), CanonicalFramingError> {
    if !ledger.can_send(bytes) {
        return Err(CanonicalFramingError::QuicAmplificationLimit {
            received: ledger.received_bytes(),
            sent: ledger.sent_bytes(),
            planned: bytes,
        });
    }
    let auth = if ledger.address_validated() {
        PeerAuth::Authenticated
    } else {
        PeerAuth::Unauthenticated
    };
    gate.charge(peer, auth, bytes, now_ms)?;
    // Cannot fail: can_send was just checked and nothing changed
    // the ledger in between. Propagate anyway, never unwrap.
    ledger.record_sent(bytes)
}

// ---------------------------------------------------------------------
// Deshred component byte ranges
// ---------------------------------------------------------------------

/// One data-complete component of a deshredded run, with exact
/// byte range into `DeshreddedRun::bytes`. The final component
/// has `complete == false` when the run ends without a
/// data-complete flag: its bytes are present but entry decoding
/// must not treat it as a finished component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeshredComponentRange {
    pub first_index: u32,
    pub last_index: u32,
    pub byte_start: usize,
    pub byte_end: usize,
    pub complete: bool,
}

/// Deshreds a consecutive data-shred run (via `canonical_net`)
/// and returns it with per-component byte ranges, cross-checked
/// three ways: component ends equal the run's, ranges tile
/// `bytes` exactly with no gap or overlap, and each shred
/// contributes exactly `data_size - 88` ledger bytes. Any
/// disagreement fails closed instead of returning ranges a
/// caller might slice entries from.
pub fn deshred_with_component_ranges(
    shreds: &[(&CanonicalShredHeader, &[u8])],
) -> Result<(DeshreddedRun, Vec<DeshredComponentRange>), CanonicalFramingError> {
    let run = deshred_canonical_data_shreds(shreds)
        .map_err(|_| CanonicalFramingError::DeshredMismatch("deshred run rejected"))?;

    // Unique indices ascending, mirroring the run's dedup: exact
    // duplicates already passed, conflicting ones already failed.
    let mut by_index: BTreeMap<u32, &CanonicalShredHeader> = BTreeMap::new();
    for &(header, _) in shreds {
        if header.kind != CanonicalShredKind::Data {
            return Err(CanonicalFramingError::DeshredMismatch(
                "coding shred in data run",
            ));
        }
        by_index.entry(header.index).or_insert(header);
    }
    if by_index.len() != (run.last_index - run.first_index + 1) as usize
        || by_index.keys().next() != Some(&run.first_index)
        || by_index.keys().next_back() != Some(&run.last_index)
    {
        return Err(CanonicalFramingError::DeshredMismatch(
            "index set disagrees with deshredded run",
        ));
    }

    let mut ranges = Vec::new();
    let mut byte_pos = 0usize;
    let mut component_first = run.first_index;
    let mut component_start = 0usize;
    for (&index, header) in &by_index {
        if header.slot != run.slot || header.shred_version != run.shred_version {
            return Err(CanonicalFramingError::DeshredMismatch(
                "slot/version disagrees with deshredded run",
            ));
        }
        let ledger_len = usize::from(header.data_size.ok_or(
            CanonicalFramingError::DeshredMismatch("data shred without size"),
        )?)
        .checked_sub(DATA_SHRED_HEADER_BYTES)
        .ok_or(CanonicalFramingError::DeshredMismatch(
            "data size below header",
        ))?;
        byte_pos = byte_pos
            .checked_add(ledger_len)
            .ok_or(CanonicalFramingError::Overflow("deshred byte length"))?;
        if header.is_data_complete() {
            ranges.push(DeshredComponentRange {
                first_index: component_first,
                last_index: index,
                byte_start: component_start,
                byte_end: byte_pos,
                complete: true,
            });
            component_first = index + 1;
            component_start = byte_pos;
        }
    }
    if component_first <= run.last_index {
        ranges.push(DeshredComponentRange {
            first_index: component_first,
            last_index: run.last_index,
            byte_start: component_start,
            byte_end: byte_pos,
            complete: false,
        });
    }
    if byte_pos != run.bytes.len() {
        return Err(CanonicalFramingError::DeshredMismatch(
            "component bytes do not tile deshredded bytes exactly",
        ));
    }
    let complete_ends: Vec<u32> = ranges
        .iter()
        .filter(|range| range.complete)
        .map(|range| range.last_index)
        .collect();
    if complete_ends != run.component_ends {
        return Err(CanonicalFramingError::DeshredMismatch(
            "component ends disagree with deshredded run",
        ));
    }
    Ok((run, ranges))
}
