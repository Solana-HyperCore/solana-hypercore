//! UDP Turbine/gossip-shaped datagram ingestion runtime (localhost only).
//!
//! Scope, exactly: one `std::net::UdpSocket` bound to a loopback
//! address on an ephemeral port (default `127.0.0.1:0`; non-loopback
//! binds and fixed ports are refused before any bind attempt), a
//! bounded receive loop with idle/deadline timeouts, structural
//! classification of each datagram as shred-shaped or gossip-shaped
//! via the existing parsers in [`crate::net_runtime`]
//! (`parse_canonical_shred`, `classify_gossip_datagram`), content
//! dedup in a bounded FIFO window, global + per-source token-bucket
//! rate limits, and saturating metrics with a checked accounting
//! invariant. Oversized, truncated, empty, duplicate, rate-limited,
//! and non-loopback-source datagrams are each counted and dropped,
//! never panicked on and never trusted.
//!
//! What this is **not**: no external peer contact (the socket is
//! loopback-bound, sources must be loopback, and this module never
//! sends), no keys and no signature verification (classification is
//! structural only: a "shred" here has not been proven to come from
//! the scheduled leader and a "gossip" datagram's CRDS payload and
//! signatures are unexamined), no Turbine retransmit sending
//! (only a loopback send-*plan* model, [`plan_udp_retransmit`],
//! which sends nothing), no gossip
//! push/pull/prune state machine, no repair, no consensus, no
//! mainnet. Canonical gossip and Turbine run on separate known UDP
//! ports; this single-socket model classifies shred-first and counts
//! datagrams that parse as both (`ambiguous_both`) instead of hiding
//! the ambiguity. Any local process can send to a loopback socket,
//! so loopback is a reachability boundary, not authentication.
//!
//! QUIC blocker, exact: TPU/TVU/serve-repair QUIC (the `*_quic`
//! endpoints modelled in `canonical_net`) cannot be implemented in
//! this tree today. `std` has no QUIC, and the workspace's only
//! dependency is `ed25519-dalek` (see `crates/shc-core/Cargo.toml`):
//! there is no QUIC library, no TLS 1.3 stack, and no async runtime
//! in tree, and hand-rolling QUIC/TLS crypto is out of bounds.
//! Unblocking requires adding a pinned, audited QUIC+TLS 1.3
//! dependency (a deliberate dependency decision, with stake-weighted
//! QoS/admission and congestion behaviour specified), then
//! differential proof against a pinned reference client. Until then
//! this module is UDP datagram ingestion only and must not be
//! described as QUIC, TPU, or TVU transport.
//!
//! Time for rate limiting is a caller-supplied logical millisecond
//! clock in [`UdpIngestReceiver::process_datagram`] (clamped
//! monotonic); the socket loop supplies elapsed real time. Every
//! collection is capped by [`UdpIngestConfig`] hard caps, every
//! counter saturates, and no input can panic this module.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::hash::sha256;
use crate::net_runtime::{
    CanonicalShredError, CanonicalShredKind, GossipMessageKind, MAX_UDP_DATAGRAM_BYTES,
    canonical_shred_merkle_root, classify_gossip_datagram, parse_canonical_shred,
    verify_canonical_shred_leader_signature,
};

/// Honest scope label for anything built on this module.
pub const UDP_INGEST_LABEL: &str = "localhost UDP ingestion runtime only: loopback-bound \
    ephemeral socket, structural shred/gossip classification, dedup and rate limits; \
    no peer contacted, no signatures verified, no Turbine retransmit, no QUIC, no mainnet";

/// The QUIC blocker, stated exactly (see module docs for detail).
pub const QUIC_BLOCKER: &str = "no QUIC library in tree: std has no QUIC and the only \
    workspace dependency is ed25519-dalek, so there is no QUIC/TLS 1.3 stack or async \
    runtime available and hand-rolling QUIC/TLS crypto is out of bounds; TPU/TVU/\
    serve-repair QUIC needs a pinned audited QUIC+TLS 1.3 dependency decision plus \
    differential proof against a pinned reference client";

/// Provenance of [`authenticate_shred_datagram`] verdicts. The
/// leader key is caller-supplied schedule data; chain consistency
/// across shreds (pinned leader, FEC anchors, chained-root
/// linkage) is `shred_ingest::ShredIngest::ingest_authenticated`,
/// not this stateless boundary check.
pub const SHRED_AUTH_LABEL: &str = "stateless shred authentication only: SIMD-0504-shaped parse, Merkle root \
     reconstruction, leader signature under caller-supplied scheduled-leader key; \
     schedule canonicity and cross-shred chain consistency unverified here, \
     no peer contacted, not finality";

/// Exact requirements that would unblock QUIC. Until every one is
/// met, [`open_quic_endpoint`] refuses; there is no fallback that
/// silently speaks UDP and calls it QUIC.
pub const QUIC_UNBLOCK_REQUIREMENTS: &[&str] = &[
    "pinned, audited QUIC + TLS 1.3 dependency added by deliberate dependency decision (no hand-rolled QUIC/TLS crypto)",
    "async runtime decision compatible with that dependency",
    "stake-weighted QoS/admission and congestion behaviour specified for TPU/TVU/serve-repair endpoints",
    "differential proof against a pinned reference client on a private test cluster before any peer contact",
];

/// QUIC availability verdict. `available` is always `false` in
/// this tree; the type exists so callers branch on an explicit
/// gate instead of assuming transport exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicGateStatus {
    pub available: bool,
    pub blocker: &'static str,
    pub requirements: &'static [&'static str],
}

/// The current QUIC gate status: unavailable, with the exact
/// blocker and unblock requirements.
pub fn quic_gate_status() -> QuicGateStatus {
    QuicGateStatus {
        available: false,
        blocker: QUIC_BLOCKER,
        requirements: QUIC_UNBLOCK_REQUIREMENTS,
    }
}

/// Refusal returned by [`open_quic_endpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicGatedError {
    pub blocker: &'static str,
    pub requirements: &'static [&'static str],
}

impl fmt::Display for QuicGatedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QUIC transport gated: {}", self.blocker)
    }
}

impl std::error::Error for QuicGatedError {}

/// Attempt to open a QUIC endpoint (TPU/TVU/serve-repair). Always
/// refused in this tree — see [`QUIC_BLOCKER`]. This function
/// exists so the gate is executable and testable, and so no caller
/// can mistake the UDP receiver for QUIC transport.
pub fn open_quic_endpoint() -> Result<(), QuicGatedError> {
    Err(QuicGatedError {
        blocker: QUIC_BLOCKER,
        requirements: QUIC_UNBLOCK_REQUIREMENTS,
    })
}

/// Stateless authenticated-shred verdict for one datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShredAuthVerdict {
    Authenticated {
        kind: CanonicalShredKind,
        slot: u64,
        index: u32,
        fec_set_index: u32,
        resigned: bool,
        merkle_root: [u8; 32],
        chained_root: [u8; 32],
        label: &'static str,
    },
    /// Structural parse or root reconstruction failed (includes
    /// gossip-shaped and truncated datagrams: not shreds).
    ParseFailed(CanonicalShredError),
    /// Parsed, but the header signature does not verify under the
    /// supplied scheduled-leader key over the Merkle root.
    BadLeaderSignature {
        slot: u64,
        index: u32,
        fec_set_index: u32,
    },
}

/// Authenticate one datagram as a leader-signed shred: parse,
/// reconstruct the FEC Merkle root, verify the header signature
/// under `scheduled_leader`. Pure and stateless — no socket, no
/// peer, no key material held. See [`SHRED_AUTH_LABEL`].
pub fn authenticate_shred_datagram(
    datagram: &[u8],
    scheduled_leader: &[u8; 32],
    expected_shred_version: Option<u16>,
) -> ShredAuthVerdict {
    let header = match parse_canonical_shred(datagram, expected_shred_version) {
        Ok(header) => header,
        Err(err) => return ShredAuthVerdict::ParseFailed(err),
    };
    let merkle_root = match canonical_shred_merkle_root(&header, datagram) {
        Ok(root) => root,
        Err(err) => return ShredAuthVerdict::ParseFailed(err),
    };
    if !verify_canonical_shred_leader_signature(&header, &merkle_root, scheduled_leader) {
        return ShredAuthVerdict::BadLeaderSignature {
            slot: header.slot,
            index: header.index,
            fec_set_index: header.fec_set_index,
        };
    }
    let mut chained_root = [0u8; 32];
    chained_root.copy_from_slice(&datagram[header.chained_root_range()]);
    ShredAuthVerdict::Authenticated {
        kind: header.kind,
        slot: header.slot,
        index: header.index,
        fec_set_index: header.fec_set_index,
        resigned: header.resigned,
        merkle_root,
        chained_root,
        label: SHRED_AUTH_LABEL,
    }
}

/// Receive buffer size. Deliberately larger than the 1,232-byte
/// canonical datagram ceiling so oversized datagrams are observed
/// and counted as oversized. A datagram larger than this buffer is
/// truncated by the kernel to exactly this many bytes, which is
/// still over the ceiling and therefore still counted oversized;
/// `bytes_received` is then a lower bound on bytes sent.
pub const RECV_BUFFER_BYTES: usize = 2_048;

// Hard caps: config values above these are rejected, so memory and
// work per run are bounded no matter what a caller asks for.
pub const HARD_MAX_DEDUP_ENTRIES: usize = 262_144;
pub const HARD_MAX_SOURCES: usize = 65_536;
pub const HARD_MAX_RATE_PER_SEC: u64 = 1_000_000;
pub const HARD_MAX_BURST: u64 = 65_536;
pub const HARD_MAX_DATAGRAMS_PER_RUN: usize = 65_536;
pub const HARD_MAX_RUN_DURATION: Duration = Duration::from_secs(600);

/// Bounded ingestion configuration. [`UdpIngestReceiver::new`]
/// rejects zero or over-hard-cap values instead of silently
/// clamping, so a misconfiguration is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpIngestConfig {
    /// Must be loopback with port 0 (ephemeral). Default
    /// `127.0.0.1:0`. Non-loopback or fixed-port binds are refused.
    pub bind_addr: SocketAddr,
    /// Datagrams longer than this are oversized. At most the
    /// canonical 1,232-byte ceiling ([`MAX_UDP_DATAGRAM_BYTES`]).
    pub max_datagram_bytes: usize,
    /// Expected cluster shred version gate passed to
    /// `parse_canonical_shred`; `None` accepts any version field.
    pub expected_shred_version: Option<u16>,
    /// Content-fingerprint dedup window size (FIFO eviction).
    pub dedup_capacity: usize,
    /// Maximum distinct source addresses tracked for rate limiting.
    /// New sources beyond this are dropped and counted, never
    /// evicting an existing source's bucket.
    pub max_sources: usize,
    /// Global token-bucket refill, datagrams per second.
    pub global_rate_per_sec: u64,
    /// Global token-bucket capacity (burst), datagrams.
    pub global_burst: u64,
    /// Per-source token-bucket refill, datagrams per second.
    pub per_source_rate_per_sec: u64,
    /// Per-source token-bucket capacity (burst), datagrams.
    pub per_source_burst: u64,
    /// Retain accepted datagram payloads in the run report. Off by
    /// default; metadata and metrics are always kept.
    pub retain_payloads: bool,
}

impl Default for UdpIngestConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_datagram_bytes: MAX_UDP_DATAGRAM_BYTES,
            expected_shred_version: None,
            dedup_capacity: 8_192,
            max_sources: 1_024,
            global_rate_per_sec: 50_000,
            global_burst: 8_192,
            per_source_rate_per_sec: 10_000,
            per_source_burst: 2_048,
            retain_payloads: false,
        }
    }
}

/// Why a configuration or bind was refused.
#[derive(Debug)]
pub enum UdpIngestError {
    /// Bind address is not loopback; refused before binding.
    NonLoopbackBind(SocketAddr),
    /// Bind port is not 0; only ephemeral loopback binds allowed.
    NonEphemeralPort(SocketAddr),
    /// A config field is zero or above its hard cap.
    InvalidConfig(&'static str),
    /// The loopback bind itself failed.
    Bind(io::Error),
}

impl fmt::Display for UdpIngestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackBind(addr) => {
                write!(f, "refusing non-loopback UDP bind {addr}")
            }
            Self::NonEphemeralPort(addr) => {
                write!(f, "refusing non-ephemeral UDP bind {addr} (port must be 0)")
            }
            Self::InvalidConfig(field) => write!(f, "invalid udp_ingest config field: {field}"),
            Self::Bind(err) => write!(f, "loopback UDP bind failed: {err}"),
        }
    }
}

impl std::error::Error for UdpIngestError {}

/// Validates a bind address without binding: loopback IP and
/// ephemeral port 0 only. This is the exact gate
/// [`UdpIngestReceiver::new`] applies before `UdpSocket::bind`.
pub fn validate_bind_addr(addr: SocketAddr) -> Result<(), UdpIngestError> {
    if !addr.ip().is_loopback() {
        return Err(UdpIngestError::NonLoopbackBind(addr));
    }
    if addr.port() != 0 {
        return Err(UdpIngestError::NonEphemeralPort(addr));
    }
    Ok(())
}

impl UdpIngestConfig {
    pub fn validate(&self) -> Result<(), UdpIngestError> {
        validate_bind_addr(self.bind_addr)?;
        let bad = |field: &'static str| Err(UdpIngestError::InvalidConfig(field));
        if self.max_datagram_bytes == 0 || self.max_datagram_bytes > MAX_UDP_DATAGRAM_BYTES {
            return bad("max_datagram_bytes");
        }
        if self.dedup_capacity == 0 || self.dedup_capacity > HARD_MAX_DEDUP_ENTRIES {
            return bad("dedup_capacity");
        }
        if self.max_sources == 0 || self.max_sources > HARD_MAX_SOURCES {
            return bad("max_sources");
        }
        if self.global_rate_per_sec == 0 || self.global_rate_per_sec > HARD_MAX_RATE_PER_SEC {
            return bad("global_rate_per_sec");
        }
        if self.global_burst == 0 || self.global_burst > HARD_MAX_BURST {
            return bad("global_burst");
        }
        if self.per_source_rate_per_sec == 0 || self.per_source_rate_per_sec > HARD_MAX_RATE_PER_SEC
        {
            return bad("per_source_rate_per_sec");
        }
        if self.per_source_burst == 0 || self.per_source_burst > HARD_MAX_BURST {
            return bad("per_source_burst");
        }
        Ok(())
    }
}

/// Structural classification of one datagram. Labels are framing
/// evidence only, never proof of origin or payload validity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramClass {
    Shred {
        kind: CanonicalShredKind,
        slot: u64,
        index: u32,
        fec_set_index: u32,
        resigned: bool,
    },
    Gossip {
        kind: GossipMessageKind,
    },
    Invalid(InvalidReason),
}

/// Coarse reason a datagram did not classify. The underlying parser
/// errors stay in `net_runtime`; this is the ingestion-level bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidReason {
    /// Zero-length datagram.
    Empty,
    /// Longer than the configured ceiling (default 1,232 bytes).
    Oversized { len: usize },
    /// Shorter than a gossip discriminant (4 bytes): truncated.
    TooShort { len: usize },
    /// Shred-shaped (exact shred length or shred variant byte) but
    /// `parse_canonical_shred` rejected it: truncated/corrupt shred.
    ShredParseFailed { len: usize },
    /// Gossip-shaped (discriminant in `0..=5`) but
    /// `classify_gossip_datagram` rejected its framing: truncated
    /// or malformed gossip.
    GossipParseFailed { len: usize },
    /// Neither shred-shaped nor gossip-shaped.
    Unrecognized { len: usize },
}

/// Result of classifying one datagram, including the both-parsers
/// ambiguity signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    pub class: DatagramClass,
    /// True when the datagram parses as both a shred and gossip.
    /// Classified shred-first (documented precedence); counted in
    /// metrics so the ambiguity is never hidden.
    pub ambiguous_both: bool,
}

/// Pure structural classification via the existing `net_runtime`
/// parsers. Shred-first precedence: a datagram that
/// `parse_canonical_shred` accepts is a shred even if it also
/// frames as gossip (then `ambiguous_both` is set).
pub fn classify_datagram(
    datagram: &[u8],
    max_datagram_bytes: usize,
    expected_shred_version: Option<u16>,
) -> Classification {
    let invalid = |reason| Classification {
        class: DatagramClass::Invalid(reason),
        ambiguous_both: false,
    };
    if datagram.is_empty() {
        return invalid(InvalidReason::Empty);
    }
    if datagram.len() > max_datagram_bytes {
        return invalid(InvalidReason::Oversized {
            len: datagram.len(),
        });
    }
    if datagram.len() < 4 {
        return invalid(InvalidReason::TooShort {
            len: datagram.len(),
        });
    }
    let shred = parse_canonical_shred(datagram, expected_shred_version);
    let gossip = classify_gossip_datagram(datagram);
    match (shred, gossip) {
        (Ok(header), gossip_result) => Classification {
            class: DatagramClass::Shred {
                kind: header.kind,
                slot: header.slot,
                index: header.index,
                fec_set_index: header.fec_set_index,
                resigned: header.resigned,
            },
            ambiguous_both: gossip_result.is_ok(),
        },
        (Err(_), Ok(kind)) => Classification {
            class: DatagramClass::Gossip { kind },
            ambiguous_both: false,
        },
        (Err(_), Err(_)) => {
            // Shape hints decide the failure bucket: shred variant
            // byte at offset 64, else gossip discriminant range.
            let shred_shaped =
                datagram.len() > 64 && matches!(datagram[64], 0x96 | 0xb6 | 0x66 | 0x76);
            let discriminant =
                u32::from_le_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
            if shred_shaped {
                invalid(InvalidReason::ShredParseFailed {
                    len: datagram.len(),
                })
            } else if discriminant <= 5 {
                invalid(InvalidReason::GossipParseFailed {
                    len: datagram.len(),
                })
            } else {
                invalid(InvalidReason::Unrecognized {
                    len: datagram.len(),
                })
            }
        }
    }
}

/// Terminal outcome of one processed datagram. Every received
/// datagram ends in exactly one outcome; metrics count them and
/// [`UdpIngestMetrics::check_invariants`] proves the sum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    Accepted(DatagramClass),
    Duplicate,
    Oversized { len: usize },
    Empty,
    NonLoopbackSource,
    RateLimitedGlobal,
    RateLimitedSource,
    SourceTableFull,
    Invalid(InvalidReason),
}

/// Saturating counters for the receiver's lifetime. Invariant:
/// `datagrams_received` equals the sum of all terminal-outcome
/// counters (accepted + duplicate + oversized + empty +
/// non-loopback + rate-limited + source-table-full + invalid).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpIngestMetrics {
    pub datagrams_received: u64,
    /// Sum of received lengths; a lower bound when a datagram was
    /// kernel-truncated to [`RECV_BUFFER_BYTES`].
    pub bytes_received: u64,
    pub accepted_shred_data: u64,
    pub accepted_shred_coding: u64,
    pub accepted_gossip_pull_request: u64,
    pub accepted_gossip_pull_response: u64,
    pub accepted_gossip_push: u64,
    pub accepted_gossip_prune: u64,
    pub accepted_gossip_ping: u64,
    pub accepted_gossip_pong: u64,
    /// Accepted datagrams that also parsed as the other family.
    pub ambiguous_both: u64,
    pub duplicates: u64,
    pub dedup_evictions: u64,
    pub oversized: u64,
    pub empty: u64,
    pub non_loopback_source: u64,
    pub rate_limited_global: u64,
    pub rate_limited_source: u64,
    pub source_table_full: u64,
    pub invalid_too_short: u64,
    pub invalid_shred_parse_failed: u64,
    pub invalid_gossip_parse_failed: u64,
    pub invalid_unrecognized: u64,
    /// Receive-loop timeouts (idle or deadline) observed.
    pub recv_timeouts: u64,
    /// Receive-loop I/O errors other than timeout/interrupted.
    pub recv_io_errors: u64,
    /// Logical-clock regressions clamped in `process_datagram`.
    pub clock_regressions: u64,
}

impl UdpIngestMetrics {
    pub fn accepted_total(&self) -> u64 {
        self.accepted_shred_data
            .saturating_add(self.accepted_shred_coding)
            .saturating_add(self.accepted_gossip_pull_request)
            .saturating_add(self.accepted_gossip_pull_response)
            .saturating_add(self.accepted_gossip_push)
            .saturating_add(self.accepted_gossip_prune)
            .saturating_add(self.accepted_gossip_ping)
            .saturating_add(self.accepted_gossip_pong)
    }

    pub fn invalid_total(&self) -> u64 {
        self.invalid_too_short
            .saturating_add(self.invalid_shred_parse_failed)
            .saturating_add(self.invalid_gossip_parse_failed)
            .saturating_add(self.invalid_unrecognized)
    }

    /// Exact accounting check: every received datagram is in
    /// exactly one terminal bucket. Saturating counters make this
    /// false only after >u64::MAX datagrams, i.e. never in practice;
    /// a false result means a counting bug, not traffic.
    pub fn check_invariants(&self) -> bool {
        let terminal = self
            .accepted_total()
            .saturating_add(self.duplicates)
            .saturating_add(self.oversized)
            .saturating_add(self.empty)
            .saturating_add(self.non_loopback_source)
            .saturating_add(self.rate_limited_global)
            .saturating_add(self.rate_limited_source)
            .saturating_add(self.source_table_full)
            .saturating_add(self.invalid_total());
        terminal == self.datagrams_received
    }
}

/// Integer token bucket in milli-tokens (1 datagram = 1,000), so
/// rate limiting is deterministic with no float rounding.
#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    milli_tokens: u64,
    capacity_milli: u64,
    rate_per_sec: u64,
    last_refill_ms: u64,
}

impl TokenBucket {
    fn new(rate_per_sec: u64, burst: u64, now_ms: u64) -> Self {
        Self {
            milli_tokens: burst.saturating_mul(1_000),
            capacity_milli: burst.saturating_mul(1_000),
            rate_per_sec,
            last_refill_ms: now_ms,
        }
    }

    fn try_take(&mut self, now_ms: u64) -> bool {
        let elapsed_ms = now_ms.saturating_sub(self.last_refill_ms);
        if elapsed_ms > 0 {
            // rate tokens/sec == rate milli-tokens/ms.
            let refill = self.rate_per_sec.saturating_mul(elapsed_ms);
            self.milli_tokens = self
                .milli_tokens
                .saturating_add(refill)
                .min(self.capacity_milli);
            self.last_refill_ms = now_ms;
        }
        if self.milli_tokens >= 1_000 {
            self.milli_tokens -= 1_000;
            true
        } else {
            false
        }
    }
}

/// One accepted datagram in a run report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedDatagram {
    pub source: SocketAddr,
    pub class: DatagramClass,
    pub len: usize,
    /// SHA-256 content fingerprint (dedup key; not a signature).
    pub fingerprint: [u8; 32],
    /// Payload bytes, only when `retain_payloads` was set.
    pub payload: Option<Vec<u8>>,
}

/// Bounds for one [`UdpIngestReceiver::run`] call. The loop always
/// stops at whichever bound hits first; it can never run unbounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunLimits {
    /// Stop after this many datagrams (all outcomes count).
    pub max_datagrams: usize,
    /// Stop after this much wall time from run start.
    pub max_duration: Duration,
    /// Stop after this long with no datagram received.
    pub idle_timeout: Duration,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            max_datagrams: 4_096,
            max_duration: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(5),
        }
    }
}

impl RunLimits {
    pub fn validate(&self) -> Result<(), UdpIngestError> {
        if self.max_datagrams == 0 || self.max_datagrams > HARD_MAX_DATAGRAMS_PER_RUN {
            return Err(UdpIngestError::InvalidConfig("max_datagrams"));
        }
        if self.max_duration.is_zero() || self.max_duration > HARD_MAX_RUN_DURATION {
            return Err(UdpIngestError::InvalidConfig("max_duration"));
        }
        if self.idle_timeout.is_zero() || self.idle_timeout > HARD_MAX_RUN_DURATION {
            return Err(UdpIngestError::InvalidConfig("idle_timeout"));
        }
        Ok(())
    }
}

/// Why a bounded receive loop stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    MaxDatagrams,
    Deadline,
    IdleTimeout,
    IoError(io::ErrorKind),
}

/// Result of one bounded run: exact counts for this run (metrics
/// delta), accepted datagrams, and the stop reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub stop_reason: StopReason,
    /// Datagrams processed in this run (all outcomes).
    pub datagrams_processed: usize,
    pub accepted: Vec<AcceptedDatagram>,
    /// Lifetime metrics at end of run (not just this run).
    pub metrics: UdpIngestMetrics,
}

/// Loopback UDP ingestion receiver. Owns the socket; never sends.
/// Single-threaded: a caller that wants concurrency moves the
/// receiver into its own thread.
pub struct UdpIngestReceiver {
    socket: UdpSocket,
    config: UdpIngestConfig,
    metrics: UdpIngestMetrics,
    global_bucket: TokenBucket,
    source_buckets: BTreeMap<IpAddr, (TokenBucket, u64)>,
    last_source_sweep_ms: u64,
    dedup_set: HashSet<[u8; 32]>,
    dedup_order: VecDeque<[u8; 32]>,
    last_now_ms: u64,
    started: Instant,
}

impl UdpIngestReceiver {
    /// Validates config (loopback + ephemeral + hard caps) and only
    /// then binds. A non-loopback config never reaches `bind`.
    pub fn new(config: UdpIngestConfig) -> Result<Self, UdpIngestError> {
        config.validate()?;
        let socket = UdpSocket::bind(config.bind_addr).map_err(UdpIngestError::Bind)?;
        Ok(Self {
            socket,
            config,
            metrics: UdpIngestMetrics::default(),
            global_bucket: TokenBucket::new(config.global_rate_per_sec, config.global_burst, 0),
            source_buckets: BTreeMap::new(),
            last_source_sweep_ms: 0,
            dedup_set: HashSet::new(),
            dedup_order: VecDeque::new(),
            last_now_ms: 0,
            started: Instant::now(),
        })
    }

    /// The actual bound address (loopback, ephemeral port chosen by
    /// the kernel). Senders on this host send here.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn config(&self) -> &UdpIngestConfig {
        &self.config
    }

    pub fn metrics(&self) -> UdpIngestMetrics {
        self.metrics
    }

    /// Processes one datagram through the full pipeline at logical
    /// time `now_ms`: size/empty gate, loopback-source gate, global
    /// then per-source rate limits (duplicates count against rate,
    /// so a duplicate flood is throttled before dedup lookup),
    /// content dedup, then structural classification. Returns the
    /// terminal outcome and, for accepted datagrams, the report
    /// entry. Pure with respect to the socket, so adversarial cases
    /// are testable with exact logical time.
    pub fn process_datagram(
        &mut self,
        datagram: &[u8],
        source: SocketAddr,
        now_ms: u64,
    ) -> (IngestOutcome, Option<AcceptedDatagram>) {
        let now_ms = if now_ms < self.last_now_ms {
            self.metrics.clock_regressions = self.metrics.clock_regressions.saturating_add(1);
            self.last_now_ms
        } else {
            self.last_now_ms = now_ms;
            now_ms
        };
        self.metrics.datagrams_received = self.metrics.datagrams_received.saturating_add(1);
        self.metrics.bytes_received = self
            .metrics
            .bytes_received
            .saturating_add(datagram.len() as u64);

        if datagram.is_empty() {
            self.metrics.empty = self.metrics.empty.saturating_add(1);
            return (IngestOutcome::Empty, None);
        }
        if datagram.len() > self.config.max_datagram_bytes {
            self.metrics.oversized = self.metrics.oversized.saturating_add(1);
            return (
                IngestOutcome::Oversized {
                    len: datagram.len(),
                },
                None,
            );
        }
        if !source.ip().is_loopback() {
            self.metrics.non_loopback_source = self.metrics.non_loopback_source.saturating_add(1);
            return (IngestOutcome::NonLoopbackSource, None);
        }
        // Key by IP (port rotation must not reset buckets)
        // and expire idle buckets amortised, not O(sources) per
        // datagram: sweep at most once per second of logical time,
        // or when the table is full and a new source arrives.
        let source_ip = source.ip();
        if now_ms.saturating_sub(self.last_source_sweep_ms) >= 1_000
            || (!self.source_buckets.contains_key(&source_ip)
                && self.source_buckets.len() >= self.config.max_sources)
        {
            self.last_source_sweep_ms = now_ms;
            self.source_buckets
                .retain(|_, (_, last)| now_ms.saturating_sub(*last) <= 60_000);
        }
        if !self.source_buckets.contains_key(&source_ip)
            && self.source_buckets.len() >= self.config.max_sources
        {
            self.metrics.source_table_full = self.metrics.source_table_full.saturating_add(1);
            return (IngestOutcome::SourceTableFull, None);
        }
        let entry = self.source_buckets.entry(source_ip).or_insert_with(|| {
            (
                TokenBucket::new(
                    self.config.per_source_rate_per_sec,
                    self.config.per_source_burst,
                    now_ms,
                ),
                now_ms,
            )
        });
        if !entry.0.try_take(now_ms) {
            self.metrics.rate_limited_source = self.metrics.rate_limited_source.saturating_add(1);
            return (IngestOutcome::RateLimitedSource, None);
        }
        entry.1 = now_ms;
        if !self.global_bucket.try_take(now_ms) {
            self.metrics.rate_limited_global = self.metrics.rate_limited_global.saturating_add(1);
            return (IngestOutcome::RateLimitedGlobal, None);
        }

        // Dedup key includes source IP, so pre-playing an
        // honest datagram from another address cannot suppress it;
        // only classified-valid datagrams enter the window, so
        // invalid floods cannot evict honest fingerprints.
        let fingerprint = {
            let mut buf = Vec::with_capacity(16 + datagram.len());
            match source_ip {
                IpAddr::V4(v4) => buf.extend_from_slice(&v4.octets()),
                IpAddr::V6(v6) => buf.extend_from_slice(&v6.octets()),
            }
            buf.extend_from_slice(datagram);
            sha256(&buf)
        };
        if self.dedup_set.contains(&fingerprint) {
            self.metrics.duplicates = self.metrics.duplicates.saturating_add(1);
            return (IngestOutcome::Duplicate, None);
        }
        let classification = classify_datagram(
            datagram,
            self.config.max_datagram_bytes,
            self.config.expected_shred_version,
        );
        if !matches!(classification.class, DatagramClass::Invalid(_)) {
            if self.dedup_order.len() >= self.config.dedup_capacity
                && let Some(evicted) = self.dedup_order.pop_front()
            {
                self.dedup_set.remove(&evicted);
                self.metrics.dedup_evictions = self.metrics.dedup_evictions.saturating_add(1);
            }
            self.dedup_set.insert(fingerprint);
            self.dedup_order.push_back(fingerprint);
        }
        match classification.class {
            DatagramClass::Invalid(reason) => {
                match reason {
                    InvalidReason::TooShort { .. } => {
                        self.metrics.invalid_too_short =
                            self.metrics.invalid_too_short.saturating_add(1);
                    }
                    InvalidReason::ShredParseFailed { .. } => {
                        self.metrics.invalid_shred_parse_failed =
                            self.metrics.invalid_shred_parse_failed.saturating_add(1);
                    }
                    InvalidReason::GossipParseFailed { .. } => {
                        self.metrics.invalid_gossip_parse_failed =
                            self.metrics.invalid_gossip_parse_failed.saturating_add(1);
                    }
                    InvalidReason::Unrecognized { .. } => {
                        self.metrics.invalid_unrecognized =
                            self.metrics.invalid_unrecognized.saturating_add(1);
                    }
                    // Empty/oversized are gated above and cannot
                    // reach here; count defensively in their own
                    // buckets rather than dropping the accounting.
                    InvalidReason::Empty => {
                        self.metrics.empty = self.metrics.empty.saturating_add(1);
                        return (IngestOutcome::Empty, None);
                    }
                    InvalidReason::Oversized { len } => {
                        self.metrics.oversized = self.metrics.oversized.saturating_add(1);
                        return (IngestOutcome::Oversized { len }, None);
                    }
                }
                (IngestOutcome::Invalid(reason), None)
            }
            class => {
                match class {
                    DatagramClass::Shred {
                        kind: CanonicalShredKind::Data,
                        ..
                    } => {
                        self.metrics.accepted_shred_data =
                            self.metrics.accepted_shred_data.saturating_add(1);
                    }
                    DatagramClass::Shred {
                        kind: CanonicalShredKind::Coding,
                        ..
                    } => {
                        self.metrics.accepted_shred_coding =
                            self.metrics.accepted_shred_coding.saturating_add(1);
                    }
                    DatagramClass::Gossip { kind } => {
                        let counter = match kind {
                            GossipMessageKind::PullRequest => {
                                &mut self.metrics.accepted_gossip_pull_request
                            }
                            GossipMessageKind::PullResponse => {
                                &mut self.metrics.accepted_gossip_pull_response
                            }
                            GossipMessageKind::PushMessage => {
                                &mut self.metrics.accepted_gossip_push
                            }
                            GossipMessageKind::PruneMessage => {
                                &mut self.metrics.accepted_gossip_prune
                            }
                            GossipMessageKind::PingMessage => {
                                &mut self.metrics.accepted_gossip_ping
                            }
                            GossipMessageKind::PongMessage => {
                                &mut self.metrics.accepted_gossip_pong
                            }
                        };
                        *counter = counter.saturating_add(1);
                    }
                    DatagramClass::Invalid(_) => unreachable!("handled above"),
                }
                if classification.ambiguous_both {
                    self.metrics.ambiguous_both = self.metrics.ambiguous_both.saturating_add(1);
                }
                let accepted = AcceptedDatagram {
                    source,
                    class,
                    len: datagram.len(),
                    fingerprint,
                    payload: if self.config.retain_payloads {
                        Some(datagram.to_vec())
                    } else {
                        None
                    },
                };
                (IngestOutcome::Accepted(class), Some(accepted))
            }
        }
    }

    /// Bounded receive loop: reads datagrams until `limits` stops
    /// it (max datagrams, deadline, or idle timeout) or a socket
    /// error occurs. Each socket read gets a timeout of the smaller
    /// remaining idle/deadline budget, so the loop never blocks
    /// unbounded. Interrupted reads retry inside the same bounds.
    pub fn run(&mut self, limits: RunLimits) -> Result<RunReport, UdpIngestError> {
        limits.validate()?;
        let run_start = Instant::now();
        let mut last_datagram_at = run_start;
        let mut processed = 0usize;
        let mut accepted = Vec::new();
        let mut buf = vec![0u8; RECV_BUFFER_BYTES];
        let stop_reason = loop {
            if processed >= limits.max_datagrams {
                break StopReason::MaxDatagrams;
            }
            let now = Instant::now();
            let deadline_remaining = limits
                .max_duration
                .checked_sub(now.duration_since(run_start));
            let idle_remaining = limits
                .idle_timeout
                .checked_sub(now.duration_since(last_datagram_at));
            let wait = match (deadline_remaining, idle_remaining) {
                (Some(d), Some(i)) => d.min(i),
                (Some(d), None) => {
                    let _ = d;
                    break StopReason::IdleTimeout;
                }
                (None, _) => break StopReason::Deadline,
            };
            if wait.is_zero() {
                break if deadline_remaining == Some(Duration::ZERO) {
                    StopReason::Deadline
                } else {
                    StopReason::IdleTimeout
                };
            }
            if let Err(err) = self.socket.set_read_timeout(Some(wait)) {
                self.metrics.recv_io_errors = self.metrics.recv_io_errors.saturating_add(1);
                break StopReason::IoError(err.kind());
            }
            match self.socket.recv_from(&mut buf) {
                Ok((len, source)) => {
                    last_datagram_at = Instant::now();
                    let now_ms = self.started.elapsed().as_millis() as u64;
                    let (_outcome, entry) = self.process_datagram(&buf[..len], source, now_ms);
                    if let Some(entry) = entry {
                        accepted.push(entry);
                    }
                    processed += 1;
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::TimedOut =>
                {
                    self.metrics.recv_timeouts = self.metrics.recv_timeouts.saturating_add(1);
                    let now = Instant::now();
                    break if now.duration_since(run_start) >= limits.max_duration {
                        StopReason::Deadline
                    } else {
                        StopReason::IdleTimeout
                    };
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(err) => {
                    self.metrics.recv_io_errors = self.metrics.recv_io_errors.saturating_add(1);
                    break StopReason::IoError(err.kind());
                }
            }
        };
        Ok(RunReport {
            stop_reason,
            datagrams_processed: processed,
            accepted,
            metrics: self.metrics,
        })
    }
}

// ---------------------------------------------------------------------
// QUIC boundary model (admission + stream budgets; no transport)
//
// The gate above (`open_quic_endpoint`) says QUIC cannot run in
// this tree. This section models the boundary a future pinned,
// audited QUIC+TLS 1.3 adapter would have to enforce, so the
// policy is specified and tested before any transport exists:
// which endpoint, how many connections, how many concurrent
// streams per connection, whether a staked identity is required,
// and when idle connections expire. It performs no handshake, no
// TLS, no packet I/O, and admits nothing on any wire: a
// `WouldAdmit` verdict is a policy decision, not a connection.
// ---------------------------------------------------------------------

/// Provenance of every QUIC boundary verdict in this section.
pub const QUIC_BOUNDARY_LABEL: &str = "quic boundary model only: endpoint/admission/stream-budget \
    policy with no QUIC or TLS implementation, no handshake, no packet sent or received, \
    hand-rolled QUIC/TLS crypto out of bounds, transport gated until a pinned audited \
    dependency decision, no peer contacted, no mainnet";

/// Hard caps for [`QuicBoundaryConfig`]: policy values above these
/// are rejected, so a future adapter's worst-case connection and
/// stream state is bounded by construction.
pub const HARD_MAX_QUIC_CONNECTIONS: usize = 4_096;
pub const HARD_MAX_QUIC_STREAMS_PER_CONNECTION: usize = 1_024;
pub const HARD_MAX_QUIC_STREAM_BYTES: usize = 1 << 20;
pub const HARD_MAX_QUIC_TIMEOUT_MS: u64 = 600_000;

/// The QUIC endpoints named in contact info (socket tags in
/// `canonical_net::contact_info_socket_tag_name`). Turbine shred
/// propagation itself is UDP; these are the transaction / vote /
/// repair endpoints that run over QUIC in a canonical client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuicEndpointKind {
    /// `tpu_quic`: transaction ingestion.
    Tpu,
    /// `tpu_forwards_quic`: forwarded transactions.
    TpuForwards,
    /// `tpu_vote_quic`: vote transactions.
    TpuVote,
    /// `tvu_quic`: shred/repair-related TVU traffic.
    Tvu,
    /// `serve_repair_quic`: repair serving.
    ServeRepair,
}

impl QuicEndpointKind {
    /// Contact-info socket tag key for this endpoint.
    pub fn contact_info_key(&self) -> u8 {
        match self {
            Self::ServeRepair => 1,
            Self::TpuForwards => 7,
            Self::Tpu => 8,
            Self::Tvu => 11,
            Self::TpuVote => 12,
        }
    }

    /// Contact-info socket tag name for this endpoint.
    pub fn name(&self) -> &'static str {
        match self {
            Self::ServeRepair => "serve_repair_quic",
            Self::TpuForwards => "tpu_forwards_quic",
            Self::Tpu => "tpu_quic",
            Self::Tvu => "tvu_quic",
            Self::TpuVote => "tpu_vote_quic",
        }
    }

    /// Inverse of [`QuicEndpointKind::contact_info_key`]: `None`
    /// for non-QUIC tags (gossip, rpc, plain tpu/tvu, ...) and
    /// unknown keys. A UDP endpoint tag must never be silently
    /// treated as a QUIC endpoint.
    pub fn from_contact_info_key(key: u8) -> Option<Self> {
        Some(match key {
            1 => Self::ServeRepair,
            7 => Self::TpuForwards,
            8 => Self::Tpu,
            11 => Self::Tvu,
            12 => Self::TpuVote,
            _ => return None,
        })
    }

    /// Every QUIC endpoint kind, for exhaustive gate checks.
    pub const ALL: [Self; 5] = [
        Self::Tpu,
        Self::TpuForwards,
        Self::TpuVote,
        Self::Tvu,
        Self::ServeRepair,
    ];
}

/// Bounded QUIC boundary policy for one endpoint. Defaults are a
/// conservative model choice (staked identity required, modest
/// connection/stream caps), not a claim about canonical client
/// limits; a real adapter must re-derive them from the pinned
/// reference client's QoS behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicBoundaryConfig {
    pub endpoint: QuicEndpointKind,
    /// Max simultaneous connections admitted by the model.
    pub max_connections: usize,
    /// Max concurrent streams on one connection.
    pub max_streams_per_connection: usize,
    /// Max bytes accepted on one stream before it must close.
    pub max_stream_bytes: usize,
    /// A connection with no activity for this long expires.
    pub idle_timeout_ms: u64,
    /// Handshake budget for a future adapter (modelled only;
    /// must not exceed the idle timeout).
    pub handshake_timeout_ms: u64,
    /// Require an identified peer with stake > 0. When false, an
    /// identified unstaked peer (or, in the pure admission check,
    /// an anonymous one) may be admitted within the same caps.
    pub require_staked_identity: bool,
}

impl QuicBoundaryConfig {
    pub fn new(endpoint: QuicEndpointKind) -> Self {
        Self {
            endpoint,
            max_connections: 512,
            max_streams_per_connection: 128,
            max_stream_bytes: 65_536,
            idle_timeout_ms: 30_000,
            handshake_timeout_ms: 5_000,
            require_staked_identity: true,
        }
    }

    pub fn validate(&self) -> Result<(), QuicBoundaryConfigError> {
        use QuicBoundaryConfigError::*;
        if self.max_connections == 0 {
            return Err(Zero("max_connections"));
        }
        if self.max_connections > HARD_MAX_QUIC_CONNECTIONS {
            return Err(AboveHardCap("max_connections"));
        }
        if self.max_streams_per_connection == 0 {
            return Err(Zero("max_streams_per_connection"));
        }
        if self.max_streams_per_connection > HARD_MAX_QUIC_STREAMS_PER_CONNECTION {
            return Err(AboveHardCap("max_streams_per_connection"));
        }
        if self.max_stream_bytes == 0 {
            return Err(Zero("max_stream_bytes"));
        }
        if self.max_stream_bytes > HARD_MAX_QUIC_STREAM_BYTES {
            return Err(AboveHardCap("max_stream_bytes"));
        }
        if self.idle_timeout_ms == 0 || self.handshake_timeout_ms == 0 {
            return Err(Zero("idle/handshake timeout"));
        }
        if self.idle_timeout_ms > HARD_MAX_QUIC_TIMEOUT_MS
            || self.handshake_timeout_ms > HARD_MAX_QUIC_TIMEOUT_MS
        {
            return Err(AboveHardCap("idle/handshake timeout"));
        }
        if self.handshake_timeout_ms > self.idle_timeout_ms {
            return Err(Inconsistent("handshake_timeout_ms > idle_timeout_ms"));
        }
        Ok(())
    }
}

/// Why a [`QuicBoundaryConfig`] was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicBoundaryConfigError {
    Zero(&'static str),
    AboveHardCap(&'static str),
    Inconsistent(&'static str),
}

/// Stake classification of an admitted peer. Caller-asserted:
/// this module cannot verify stake against the stake table, and
/// a future adapter must bind the identity to the TLS client
/// certificate the QUIC stack presents — never to a self-claimed
/// field in application data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicStakeTier {
    Staked,
    Unstaked,
}

/// One admission request presented to the boundary model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicAdmissionRequest {
    /// Peer identity if the (future) handshake authenticated one.
    pub peer: Option<[u8; 32]>,
    /// Caller-asserted stake for `peer` (0 when unknown/unstaked).
    pub stake: u64,
    /// Source address of the connection attempt.
    pub source: SocketAddr,
}

/// Why the boundary model refused admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicRejectReason {
    /// No authenticated identity, and policy requires one.
    MissingIdentity,
    /// Identified but stake == 0, and policy requires stake.
    UnstakedIdentity,
    /// Connection table is at `max_connections`.
    ConnectionCapReached,
    /// This source already holds a connection in the model.
    DuplicateConnection,
    /// Unspecified/multicast source or port 0: not a real peer.
    InvalidSource,
}

/// Admission policy verdict. `WouldAdmit` is deliberately not
/// `Admitted`: no transport exists to admit anything on (see
/// [`QUIC_BOUNDARY_LABEL`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicAdmissionVerdict {
    WouldAdmit {
        endpoint: QuicEndpointKind,
        stake_tier: QuicStakeTier,
        label: &'static str,
    },
    Reject(QuicRejectReason),
}

/// Pure admission policy check: source sanity, identity/stake
/// policy, duplicate and cap checks, in that order. Stateful
/// tracking is [`QuicBoundaryState`]; this function is the policy
/// core both use, so the two cannot drift.
pub fn evaluate_quic_admission(
    config: &QuicBoundaryConfig,
    request: &QuicAdmissionRequest,
    current_connections: usize,
    already_connected: bool,
) -> QuicAdmissionVerdict {
    let ip = request.source.ip();
    if ip.is_unspecified() || ip.is_multicast() || request.source.port() == 0 {
        return QuicAdmissionVerdict::Reject(QuicRejectReason::InvalidSource);
    }
    if config.require_staked_identity {
        if request.peer.is_none() {
            return QuicAdmissionVerdict::Reject(QuicRejectReason::MissingIdentity);
        }
        if request.stake == 0 {
            return QuicAdmissionVerdict::Reject(QuicRejectReason::UnstakedIdentity);
        }
    }
    if already_connected {
        return QuicAdmissionVerdict::Reject(QuicRejectReason::DuplicateConnection);
    }
    if current_connections >= config.max_connections {
        return QuicAdmissionVerdict::Reject(QuicRejectReason::ConnectionCapReached);
    }
    QuicAdmissionVerdict::WouldAdmit {
        endpoint: config.endpoint,
        // Asserted stake without an identity is not a
        // staked tier.
        stake_tier: if request.peer.is_some() && request.stake > 0 {
            QuicStakeTier::Staked
        } else {
            QuicStakeTier::Unstaked
        },
        label: QUIC_BOUNDARY_LABEL,
    }
}

/// One modelled connection. Keyed by source address in
/// [`QuicBoundaryState`]: a peer reconnecting from a new port is
/// a new connection and counts against the cap again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicConnectionState {
    pub peer: Option<[u8; 32]>,
    pub stake: u64,
    pub streams_open: usize,
    pub admitted_ms: u64,
    pub last_activity_ms: u64,
}

/// Saturating counters for [`QuicBoundaryState`]. Invariant:
/// `would_admit == current_connections + released + expired`
/// (checked by [`QuicBoundaryState::check_invariants`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuicBoundaryMetrics {
    pub would_admit: u64,
    pub admission_rejected: u64,
    pub connections_released: u64,
    pub connections_expired: u64,
    pub streams_opened: u64,
    pub streams_closed: u64,
    pub stream_rejected: u64,
}

/// Result of opening one modelled stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicStreamVerdict {
    Opened {
        /// Streams now open on this connection.
        streams_open: usize,
    },
    /// No such connection (never admitted, released, or expired
    /// and already removed).
    UnknownConnection,
    /// Connection exceeded the idle timeout; it has been expired
    /// and removed, freeing its slot.
    IdleExpired,
    /// Connection is at `max_streams_per_connection`.
    StreamCapReached,
}

/// Stateful QUIC boundary model for one endpoint: connection
/// table, per-connection stream budgets, idle expiry, metrics.
/// Logical millisecond clock supplied by the caller; regressions
/// are clamped by saturating arithmetic (activity timestamps only
/// move forward). No sockets, no crypto, no peer contacted.
#[derive(Debug)]
pub struct QuicBoundaryState {
    config: QuicBoundaryConfig,
    connections: BTreeMap<SocketAddr, QuicConnectionState>,
    metrics: QuicBoundaryMetrics,
}

impl QuicBoundaryState {
    pub fn new(config: QuicBoundaryConfig) -> Result<Self, QuicBoundaryConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            connections: BTreeMap::new(),
            metrics: QuicBoundaryMetrics::default(),
        })
    }

    pub fn config(&self) -> &QuicBoundaryConfig {
        &self.config
    }

    pub fn metrics(&self) -> QuicBoundaryMetrics {
        self.metrics
    }

    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    pub fn streams_open_total(&self) -> usize {
        self.connections
            .values()
            .map(|conn| conn.streams_open)
            .sum()
    }

    pub fn connection(&self, source: &SocketAddr) -> Option<QuicConnectionState> {
        self.connections.get(source).copied()
    }

    /// Exact accounting check: every would-admit connection is
    /// either still present, released, or expired.
    pub fn check_invariants(&self) -> bool {
        let accounted = (self.connections.len() as u64)
            .saturating_add(self.metrics.connections_released)
            .saturating_add(self.metrics.connections_expired);
        accounted == self.metrics.would_admit
            && self
                .connections
                .values()
                .all(|conn| conn.streams_open <= self.config.max_streams_per_connection)
            && self.connections.len() <= self.config.max_connections
    }

    /// Present one admission request. On `WouldAdmit` the
    /// connection is recorded (that is the model state a future
    /// adapter would create after a real handshake); on `Reject`
    /// nothing is recorded.
    pub fn admit(&mut self, request: &QuicAdmissionRequest, now_ms: u64) -> QuicAdmissionVerdict {
        let verdict = evaluate_quic_admission(
            &self.config,
            request,
            self.connections.len(),
            self.connections.contains_key(&request.source),
        );
        match verdict {
            QuicAdmissionVerdict::WouldAdmit { .. } => {
                self.connections.insert(
                    request.source,
                    QuicConnectionState {
                        peer: request.peer,
                        stake: request.stake,
                        streams_open: 0,
                        admitted_ms: now_ms,
                        last_activity_ms: now_ms,
                    },
                );
                self.metrics.would_admit = self.metrics.would_admit.saturating_add(1);
            }
            QuicAdmissionVerdict::Reject(_) => {
                self.metrics.admission_rejected = self.metrics.admission_rejected.saturating_add(1);
            }
        }
        verdict
    }

    /// Open one stream on a modelled connection, enforcing the
    /// per-connection stream cap and idle expiry. Activity is
    /// recorded only on a successful open.
    pub fn open_stream(&mut self, source: &SocketAddr, now_ms: u64) -> QuicStreamVerdict {
        let Some(conn) = self.connections.get(source).copied() else {
            self.metrics.stream_rejected = self.metrics.stream_rejected.saturating_add(1);
            return QuicStreamVerdict::UnknownConnection;
        };
        if now_ms.saturating_sub(conn.last_activity_ms) > self.config.idle_timeout_ms {
            self.connections.remove(source);
            self.metrics.connections_expired = self.metrics.connections_expired.saturating_add(1);
            self.metrics.stream_rejected = self.metrics.stream_rejected.saturating_add(1);
            return QuicStreamVerdict::IdleExpired;
        }
        if conn.streams_open >= self.config.max_streams_per_connection {
            self.metrics.stream_rejected = self.metrics.stream_rejected.saturating_add(1);
            return QuicStreamVerdict::StreamCapReached;
        }
        // Checked above; `if let` keeps this panic-free even if
        // the checks and this lookup ever drift apart.
        if let Some(entry) = self.connections.get_mut(source) {
            entry.streams_open += 1;
            entry.last_activity_ms = entry.last_activity_ms.max(now_ms);
            self.metrics.streams_opened = self.metrics.streams_opened.saturating_add(1);
            QuicStreamVerdict::Opened {
                streams_open: entry.streams_open,
            }
        } else {
            self.metrics.stream_rejected = self.metrics.stream_rejected.saturating_add(1);
            QuicStreamVerdict::UnknownConnection
        }
    }

    /// Close one stream. Returns the remaining open count, or
    /// `None` for an unknown connection / no open stream (a
    /// double-close is reported, never underflows).
    pub fn close_stream(&mut self, source: &SocketAddr, now_ms: u64) -> Option<usize> {
        let entry = self.connections.get_mut(source)?;
        if entry.streams_open == 0 {
            return None;
        }
        entry.streams_open -= 1;
        entry.last_activity_ms = entry.last_activity_ms.max(now_ms);
        self.metrics.streams_closed = self.metrics.streams_closed.saturating_add(1);
        Some(entry.streams_open)
    }

    /// Release a connection (peer disconnect / local close).
    /// Frees its cap slot immediately. False when unknown.
    pub fn release(&mut self, source: &SocketAddr) -> bool {
        if self.connections.remove(source).is_some() {
            self.metrics.connections_released = self.metrics.connections_released.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Expire every connection idle beyond the timeout at
    /// `now_ms`. Returns how many were removed.
    pub fn expire_idle(&mut self, now_ms: u64) -> usize {
        let idle_timeout_ms = self.config.idle_timeout_ms;
        let before = self.connections.len();
        self.connections
            .retain(|_, conn| now_ms.saturating_sub(conn.last_activity_ms) <= idle_timeout_ms);
        let expired = before - self.connections.len();
        self.metrics.connections_expired = self
            .metrics
            .connections_expired
            .saturating_add(expired as u64);
        expired
    }
}

/// Why opening a QUIC endpoint was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicOpenError {
    /// Policy config invalid; checked before the transport gate
    /// so misconfiguration is visible even while gated.
    InvalidConfig(QuicBoundaryConfigError),
    /// Config valid, but no QUIC transport exists in this tree.
    Gated {
        endpoint: QuicEndpointKind,
        blocker: &'static str,
        requirements: &'static [&'static str],
    },
}

impl fmt::Display for QuicOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(err) => write!(f, "invalid QUIC boundary config: {err:?}"),
            Self::Gated {
                endpoint, blocker, ..
            } => write!(f, "QUIC transport gated for {}: {blocker}", endpoint.name()),
        }
    }
}

impl std::error::Error for QuicOpenError {}

/// Attempt to open a typed QUIC endpoint under a boundary policy.
/// Always refused in this tree: config is validated first, then
/// the transport gate ([`QUIC_BLOCKER`]) refuses. There is no
/// fallback that speaks UDP and calls it QUIC, for any endpoint.
pub fn open_quic_endpoint_for(config: &QuicBoundaryConfig) -> Result<(), QuicOpenError> {
    config.validate().map_err(QuicOpenError::InvalidConfig)?;
    Err(QuicOpenError::Gated {
        endpoint: config.endpoint,
        blocker: QUIC_BLOCKER,
        requirements: QUIC_UNBLOCK_REQUIREMENTS,
    })
}

// ---------------------------------------------------------------------
// UDP retransmit send-plan model (loopback only; sends nothing)
//
// `shred_ingest::plan_fanout` decides *which peers* a shred goes
// to; this decides whether a datagram may be *addressed* to a set
// of destinations in this tree. The receiver above never sends,
// and neither does this: it validates a would-be send set so the
// fanout -> transport handoff is specified and tested. Real
// (non-loopback) devnet/mainnet destinations are refused until a
// deliberate transport decision lifts the loopback boundary.
// ---------------------------------------------------------------------

/// Max destinations in one retransmit send plan: the Turbine
/// data-plane fanout (`shred_ingest::TURBINE_DATA_PLANE_FANOUT`,
/// mirrored here so the transport boundary enforces it even if a
/// caller bypasses the fanout planner).
pub const MAX_RETRANSMIT_DESTINATIONS: usize = 200;

/// Provenance of every [`UdpRetransmitPlan`].
pub const UDP_RETRANSMIT_PLAN_LABEL: &str = "udp retransmit send-plan model only: loopback \
    destinations validated, no datagram sent, non-loopback peer destinations refused \
    in this tree, not Turbine transport, no mainnet";

/// A validated would-be send set for one shred datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpRetransmitPlan {
    pub datagram_len: usize,
    /// Destinations in caller (tree) order; no duplicates, never
    /// the sender itself, all loopback with non-zero ports.
    pub destinations: Vec<SocketAddr>,
    /// [`UDP_RETRANSMIT_PLAN_LABEL`].
    pub label: &'static str,
}

/// Why a retransmit send plan was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpRetransmitError {
    EmptyDatagram,
    OversizedDatagram {
        len: usize,
        cap: usize,
    },
    NoDestinations,
    TooManyDestinations {
        got: usize,
        cap: usize,
    },
    DuplicateDestination {
        destination: SocketAddr,
    },
    /// Sending to ourselves would loop the shred back into our
    /// own ingest as a duplicate; the tree planner already
    /// excludes self, and the boundary refuses it again.
    SelfDestination,
    /// Non-loopback destination: refused in this tree (see
    /// [`UDP_RETRANSMIT_PLAN_LABEL`]).
    NonLoopbackDestination {
        destination: SocketAddr,
    },
    /// Port 0 is not a reachable peer endpoint.
    ZeroPortDestination {
        destination: SocketAddr,
    },
}

/// Validate a would-be retransmit send set. Pure: sends nothing,
/// holds no socket. Checks, in order: datagram size against the
/// canonical ceiling, destination count against the fanout cap,
/// then per-destination self/duplicate/loopback/port sanity.
pub fn plan_udp_retransmit(
    datagram_len: usize,
    destinations: &[SocketAddr],
    self_addr: SocketAddr,
) -> Result<UdpRetransmitPlan, UdpRetransmitError> {
    if datagram_len == 0 {
        return Err(UdpRetransmitError::EmptyDatagram);
    }
    if datagram_len > MAX_UDP_DATAGRAM_BYTES {
        return Err(UdpRetransmitError::OversizedDatagram {
            len: datagram_len,
            cap: MAX_UDP_DATAGRAM_BYTES,
        });
    }
    if destinations.is_empty() {
        return Err(UdpRetransmitError::NoDestinations);
    }
    if destinations.len() > MAX_RETRANSMIT_DESTINATIONS {
        return Err(UdpRetransmitError::TooManyDestinations {
            got: destinations.len(),
            cap: MAX_RETRANSMIT_DESTINATIONS,
        });
    }
    let mut seen: Vec<SocketAddr> = Vec::with_capacity(destinations.len());
    for &destination in destinations {
        if destination == self_addr {
            return Err(UdpRetransmitError::SelfDestination);
        }
        if seen.contains(&destination) {
            return Err(UdpRetransmitError::DuplicateDestination { destination });
        }
        if !destination.ip().is_loopback() {
            return Err(UdpRetransmitError::NonLoopbackDestination { destination });
        }
        if destination.port() == 0 {
            return Err(UdpRetransmitError::ZeroPortDestination { destination });
        }
        seen.push(destination);
    }
    Ok(UdpRetransmitPlan {
        datagram_len,
        destinations: destinations.to_vec(),
        label: UDP_RETRANSMIT_PLAN_LABEL,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_gate_refuses_non_loopback_and_fixed_ports() {
        assert!(validate_bind_addr("127.0.0.1:0".parse().unwrap()).is_ok());
        assert!(matches!(
            validate_bind_addr("0.0.0.0:0".parse().unwrap()),
            Err(UdpIngestError::NonLoopbackBind(_))
        ));
        assert!(matches!(
            validate_bind_addr("192.168.1.10:0".parse().unwrap()),
            Err(UdpIngestError::NonLoopbackBind(_))
        ));
        assert!(matches!(
            validate_bind_addr("127.0.0.1:8001".parse().unwrap()),
            Err(UdpIngestError::NonEphemeralPort(_))
        ));
    }

    #[test]
    fn classify_empty_oversized_too_short() {
        assert_eq!(
            classify_datagram(&[], MAX_UDP_DATAGRAM_BYTES, None).class,
            DatagramClass::Invalid(InvalidReason::Empty)
        );
        let big = vec![0u8; MAX_UDP_DATAGRAM_BYTES + 1];
        assert_eq!(
            classify_datagram(&big, MAX_UDP_DATAGRAM_BYTES, None).class,
            DatagramClass::Invalid(InvalidReason::Oversized { len: big.len() })
        );
        assert_eq!(
            classify_datagram(&[4, 0], MAX_UDP_DATAGRAM_BYTES, None).class,
            DatagramClass::Invalid(InvalidReason::TooShort { len: 2 })
        );
    }
}
