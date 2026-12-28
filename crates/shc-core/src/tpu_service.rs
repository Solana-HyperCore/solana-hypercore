//! Devnet-ready TPU ingress queue + leader-forward *decision model*.
//!
//! Scope, exactly: a bounded in-memory ingress queue for serialized
//! Solana transactions with structural wire validation, signature
//! deduplication over a bounded FIFO window, global + per-source
//! token-bucket rate limits on a caller-supplied logical clock,
//! priority-ordered draining, blockhash-expiry eviction, and a pure
//! leader-forward decision function (execute locally / forward to the
//! next leader / hold / drop expired) over a caller-supplied leader
//! schedule view.
//!
//! Stake-weighted QoS is modelled, not transported: when the caller
//! enables [`StakeQosConfig`] and reports each authenticated peer's
//! stake share via [`TpuQueue::ingest_staked`], that peer's token
//! bucket is sized by stake (capped per peer, with a small unstaked
//! floor), unstaked ingress cannot spend the last quarter of
//! the global bucket, which is reserved for staked peers, and a
//! staked peer with a non-zero allowance cannot be locked out of
//! the bounded source table by active unstaked identities: it
//! preempts the idlest unprotected source slot (idle victims are
//! always taken first, unprotected before protected). The stake
//! share and the peer identity behind `source` are
//! the caller's proof burden — they must come from the authenticated
//! QUIC peer identity and a canonical stake table, never from peer
//! self-report; this module cannot verify either.
//!
//! What this is **not**: no socket, no QUIC, no UDP, no peer contact, no
//! forwarding actually performed, no signature verification, no
//! execution, no keys, and no funds. Canonical TPU is
//! QUIC-based; this tree has no QUIC/TLS stack (see the `udp_ingest`
//! module's QUIC blocker), so transport is deliberately out of scope:
//! [`TpuQueue::drain_for_forward`] hands the caller the transactions a
//! decision says to forward, and sending them — over a future audited
//! QUIC transport, to a schedule the caller has proven canonical — is
//! the coordinator's integration step. Until then the honest label is
//! [`TPU_SERVICE_LABEL`].
//!
//! [`QuicTpuAdmission`] is the connection-admission gate a future
//! QUIC transport must call *before* [`TpuQueue`] ingress: bounded
//! half-open (unauthenticated) connections with a handshake deadline
//! activity cannot extend, per-IP and per-peer connection caps, a
//! per-IP connection-churn bucket, connection slots reserved for
//! staked peers (an unauthenticated connection squatting in the
//! reserve is preempted, never an authenticated one), client
//! unidirectional stream-id and concurrency rules with one
//! transaction per stream, and raw packet token buckets (global,
//! per-peer, per-connection) charged for *every* packet attempt —
//! invalid, duplicate, oversized, unauthenticated, or bogus-stream —
//! before any wire validation or dedup digest runs. That charge is
//! what bounds pre-validation CPU; queue rate limits alone do not,
//! because invalid and duplicate packets never reach them. The gate
//! is still a model: no socket, no QUIC handshake/TLS, and the
//! authenticated peer id and stake share remain the caller's proof
//! burden (see [`QUIC_TPU_ADMISSION_LABEL`]).
//!
//! Admission order is deliberate and documented because it decides what
//! an attacker can burn: structural validation first (invalid input
//! consumes nothing), then dedup (replays consume nothing), then queue
//! capacity, then rate limits (both buckets must pass before either is
//! charged). Every collection is capped by [`TpuConfig`] hard caps,
//! every counter saturates, and no input can panic this module. Time is
//! a caller-supplied logical millisecond clock, clamped monotonic; it
//! must be the coordinator's own monotonic clock, never a peer-supplied
//! timestamp (see the clock-discipline bound below). Validation and
//! the dedup digest run before queue rate limiting by design, so the
//! transport must route packets through [`QuicTpuAdmission`], whose
//! raw buckets bound packet rate per connection before ingress; what
//! this module guarantees is that no rejected
//! packet triggers a scan proportional to queue, dedup, or source-table
//! size — every rejection path is logarithmic in those collections.
//!
//! Clock discipline matches `admission_control` (defence in depth
//! against a buggy caller feeding peer-influenced time): effective
//! time is only *peeked* during an attempt and committed only on
//! admission, one admission may advance it by at most
//! [`MAX_CLOCK_ADVANCE_MS`] past the last committed time, and
//! bucket balances are peeked without committing refill
//! timestamps. A future-dated invalid, duplicate, queue-full, or
//! rate-limited packet therefore mints no refill and cannot freeze
//! refill at a poisoned high-water mark. Residual, bounded: the
//! first admission establishes the clock baseline (so epoch-ms
//! callers work), repeated future-dated *admissions* still advance
//! effective time one capped step each, and a rejected attempt
//! from a known source still refreshes its idle clock at the
//! capped peeked time (so active sources are not evicted and
//! bucket-reset), which can protect that source's own table slot
//! for at most the capped advance.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::net::IpAddr;

/// Honest scope label for anything built on this module.
pub const TPU_SERVICE_LABEL: &str = "TPU ingress/forward decision model only: bounded \
    queue, structural validation, dedup window, token-bucket rate limits with \
    optional caller-reported stake-weighted QoS, priority drain, leader-forward \
    decisions; no socket, no QUIC, no peer contacted, nothing forwarded, no \
    signature verification, no keys, no funds";

/// Solana packet-size limit for a serialized transaction.
pub const MAX_WIRE_TX_BYTES: usize = 1_232;
/// Model cap on signatures per transaction.
pub const MAX_TX_SIGNATURES: usize = 16;
/// Hard cap on queued transactions.
pub const HARD_MAX_QUEUE: usize = 65_536;
/// Hard cap on the dedup window (signatures remembered).
pub const HARD_MAX_DEDUP: usize = 262_144;
/// Hard cap on distinct rate-limit sources tracked at once.
pub const HARD_MAX_SOURCES: usize = 16_384;
/// Hard cap on one drain batch.
pub const HARD_MAX_DRAIN_BATCH: usize = 8_192;
/// Longest accepted source identifier, in bytes.
pub const MAX_SOURCE_ID_BYTES: usize = 128;
/// Stake shares are basis points of total stake: 10_000 == 100%.
pub const MAX_STAKE_BPS: u32 = 10_000;
/// Canonical account-lock ceiling: static keys plus lookup-loaded
/// accounts in one transaction.
pub const MAX_TX_ACCOUNTS: usize = 64;
/// Most times one drained transaction may be returned via
/// [`TpuQueue::requeue`] before the lease is refused, bounding
/// drain/forward/requeue loops.
pub const MAX_REQUEUES_PER_TX: u8 = 16;
/// Share of the global token bucket (basis points of its burst
/// capacity) that unstaked ingress may not consume while stake QoS
/// is enabled. Without a reserve, Sybil unstaked identities at the
/// floor allowance can drain the global bucket and starve staked
/// peers whose per-source buckets are full; with it, the last
/// quarter of global burst is spendable only by peers reporting a
/// non-zero stake share via [`TpuQueue::ingest_staked`]. The
/// reserve never makes unstaked admission impossible at a full
/// bucket: it is capped so at least one token stays unstaked-
/// spendable whenever the global burst is at least 1.
pub const STAKED_GLOBAL_RESERVE_BPS: u64 = 2_500;
/// Idle time after which a tracked source may be evicted to admit a
/// new source when the source table is full. Every attempt from a
/// known source refreshes its idle clock — accepted, rate-limited,
/// duplicate, invalid, or queue-full alike — so an active source
/// cannot be evicted (and its bucket reset) under it. The one
/// exception is stake QoS preemption: a staked peer with a
/// non-zero allowance may take the idlest *unprotected* slot even
/// before it idles out, so unstaked Sybils cannot lock staked
/// peers out of the table by staying active.
pub const SOURCE_IDLE_EVICT_MS: u64 = 60_000;
/// Most one admission may advance effective time past the last
/// committed time (parity with `admission_control`). Bounds a
/// single future-dated call's refill/idle-eviction effect;
/// rejected attempts advance it not at all.
pub const MAX_CLOCK_ADVANCE_MS: u64 = 86_400_000;

// ---------------------------------------------------------------------------
// Structural wire validation (duplicated from the RPC service model on
// purpose: each file must compile standalone via `#[path]` inclusion
// until the coordinator registers both modules, after which this should
// be deduplicated into one shared validator).
// ---------------------------------------------------------------------------

/// Why a serialized transaction failed structural validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxWireError {
    Empty,
    TooLarge {
        len: usize,
        max: usize,
    },
    BadSignatureCount,
    TruncatedSignatures,
    UnsupportedMessageVersion(u8),
    TruncatedMessageHeader,
    SignatureCountMismatch {
        declared: u8,
        present: usize,
    },
    BadAccountKeyCount,
    TruncatedAccountKeys,
    TruncatedBlockhash,
    TruncatedInstructions,
    /// An all-zero signature is an unsigned placeholder, not a
    /// signature; queueing it would fabricate a transaction id
    /// (parity with the RPC service model).
    ZeroSignature,
    /// The same signature bytes for two required signers cannot
    /// be two distinct authorizations.
    DuplicateSignature,
    /// An all-zero recent blockhash names no real block.
    ZeroBlockhash,
}

impl fmt::Display for TxWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxWireError::Empty => write!(f, "transaction is empty"),
            TxWireError::TooLarge { len, max } => {
                write!(
                    f,
                    "transaction is {len} bytes, over the {max}-byte packet limit"
                )
            }
            TxWireError::BadSignatureCount => write!(f, "invalid signature count"),
            TxWireError::TruncatedSignatures => write!(f, "truncated signatures"),
            TxWireError::UnsupportedMessageVersion(v) => {
                write!(f, "unsupported message version {v}")
            }
            TxWireError::TruncatedMessageHeader => write!(f, "truncated message header"),
            TxWireError::SignatureCountMismatch { declared, present } => write!(
                f,
                "message requires {declared} signatures but {present} are present"
            ),
            TxWireError::BadAccountKeyCount => write!(f, "invalid account key count"),
            TxWireError::TruncatedAccountKeys => write!(f, "truncated account keys"),
            TxWireError::TruncatedBlockhash => write!(f, "truncated recent blockhash"),
            TxWireError::TruncatedInstructions => write!(f, "truncated instructions"),
            TxWireError::ZeroSignature => {
                write!(f, "all-zero signature (unsigned placeholder)")
            }
            TxWireError::DuplicateSignature => write!(f, "duplicate signature"),
            TxWireError::ZeroBlockhash => {
                write!(f, "all-zero recent blockhash (placeholder)")
            }
        }
    }
}

impl std::error::Error for TxWireError {}

fn decode_compact_u16(bytes: &[u8], pos: usize) -> Option<(u16, usize)> {
    let mut value: u32 = 0;
    for i in 0..3 {
        let byte = *bytes.get(pos + i)?;
        if i == 2 && byte > 0x03 {
            return None;
        }
        value |= ((byte & 0x7F) as u32) << (7 * i);
        if byte & 0x80 == 0 {
            if i > 0 && (byte & 0x7F) == 0 {
                return None;
            }
            return Some((value as u16, i + 1));
        }
    }
    None
}

/// Validate the structural shape of a serialized Solana transaction and
/// return its first signature (the transaction id / dedup key).
/// Signatures are *not* verified; instructions are *not* decoded.
pub fn validate_wire_tx(wire: &[u8]) -> Result<[u8; 64], TxWireError> {
    if wire.is_empty() {
        return Err(TxWireError::Empty);
    }
    if wire.len() > MAX_WIRE_TX_BYTES {
        return Err(TxWireError::TooLarge {
            len: wire.len(),
            max: MAX_WIRE_TX_BYTES,
        });
    }
    let (sig_count, used) = decode_compact_u16(wire, 0).ok_or(TxWireError::BadSignatureCount)?;
    let sig_count = sig_count as usize;
    if sig_count == 0 || sig_count > MAX_TX_SIGNATURES {
        return Err(TxWireError::BadSignatureCount);
    }
    let mut pos = used;
    if wire.len() < pos + sig_count * 64 {
        return Err(TxWireError::TruncatedSignatures);
    }
    for i in 0..sig_count {
        let sig = &wire[pos + i * 64..pos + (i + 1) * 64];
        if sig.iter().all(|&b| b == 0) {
            return Err(TxWireError::ZeroSignature);
        }
        for j in (i + 1)..sig_count {
            if sig == &wire[pos + j * 64..pos + (j + 1) * 64] {
                return Err(TxWireError::DuplicateSignature);
            }
        }
    }
    let mut first_signature = [0u8; 64];
    first_signature.copy_from_slice(&wire[pos..pos + 64]);
    pos += sig_count * 64;

    let first = *wire.get(pos).ok_or(TxWireError::TruncatedMessageHeader)?;
    let versioned = first & 0x80 != 0;
    if versioned {
        let version = first & 0x7F;
        if version != 0 {
            return Err(TxWireError::UnsupportedMessageVersion(version));
        }
        pos += 1;
    }
    if wire.len() < pos + 3 {
        return Err(TxWireError::TruncatedMessageHeader);
    }
    let required_signatures = wire[pos];
    let readonly_signed = wire[pos + 1] as usize;
    let readonly_unsigned = wire[pos + 2] as usize;
    pos += 3;
    if required_signatures as usize != sig_count {
        return Err(TxWireError::SignatureCountMismatch {
            declared: required_signatures,
            present: sig_count,
        });
    }
    let (key_count, used) = decode_compact_u16(wire, pos).ok_or(TxWireError::BadAccountKeyCount)?;
    let key_count = key_count as usize;
    pos += used;
    if key_count == 0
        || key_count > MAX_TX_ACCOUNTS
        || key_count < sig_count
        || readonly_signed >= sig_count
        || readonly_unsigned > key_count - sig_count
    {
        return Err(TxWireError::BadAccountKeyCount);
    }
    if wire.len() < pos + key_count * 32 {
        return Err(TxWireError::TruncatedAccountKeys);
    }
    // Duplicate account keys are non-canonical.
    for i in 0..key_count {
        for j in (i + 1)..key_count {
            if wire[pos + i * 32..pos + (i + 1) * 32] == wire[pos + j * 32..pos + (j + 1) * 32] {
                return Err(TxWireError::BadAccountKeyCount);
            }
        }
    }
    pos += key_count * 32;
    if wire.len() < pos + 32 {
        return Err(TxWireError::TruncatedBlockhash);
    }
    if wire[pos..pos + 32].iter().all(|&b| b == 0) {
        return Err(TxWireError::ZeroBlockhash);
    }
    pos += 32;
    // Fully parse instructions (and v0 lookups),
    // require >=1 instruction, exact length consumption.
    // Instruction account/program indices are checked against
    // static keys plus lookup-loaded accounts (counted below,
    // after instructions, so collect the max index first).
    let (ix_count, used) =
        decode_compact_u16(wire, pos).ok_or(TxWireError::TruncatedInstructions)?;
    pos += used;
    if ix_count == 0 {
        return Err(TxWireError::TruncatedInstructions);
    }
    let mut max_account_index: usize = 0;
    let mut max_program_index: usize = 0;
    for _ in 0..ix_count {
        let program_index = *wire.get(pos).ok_or(TxWireError::TruncatedInstructions)?;
        pos += 1;
        // Programs cannot be loaded through a lookup table: the
        // program index must name a static key (canonical
        // `wire::sanitize_message` rule), checked below.
        max_program_index = max_program_index.max(program_index as usize);
        let (acct_count, used) =
            decode_compact_u16(wire, pos).ok_or(TxWireError::TruncatedInstructions)?;
        pos += used;
        if wire.len() < pos + acct_count as usize {
            return Err(TxWireError::TruncatedInstructions);
        }
        for k in 0..acct_count as usize {
            max_account_index = max_account_index.max(wire[pos + k] as usize);
        }
        pos += acct_count as usize;
        let (data_len, used) =
            decode_compact_u16(wire, pos).ok_or(TxWireError::TruncatedInstructions)?;
        pos += used;
        if wire.len() < pos + data_len as usize {
            return Err(TxWireError::TruncatedInstructions);
        }
        pos += data_len as usize;
    }
    let mut loaded_accounts: usize = 0;
    if versioned {
        let (lookup_count, used) =
            decode_compact_u16(wire, pos).ok_or(TxWireError::TruncatedInstructions)?;
        pos += used;
        // A lookup table may appear at most once (canonical
        // `wire::sanitize_message` rule), even with disjoint
        // indices across the duplicate entries.
        let mut seen_tables: Vec<[u8; 32]> = Vec::new();
        for _ in 0..lookup_count {
            if wire.len() < pos + 32 {
                return Err(TxWireError::TruncatedInstructions);
            }
            let mut table_key = [0u8; 32];
            table_key.copy_from_slice(&wire[pos..pos + 32]);
            if seen_tables.contains(&table_key) {
                return Err(TxWireError::BadAccountKeyCount);
            }
            seen_tables.push(table_key);
            pos += 32;
            // One lookup table may not load the same index twice
            // (writable/readonly overlap or duplicates are
            // non-canonical and would double-count account locks).
            let mut seen_indices = [false; 256];
            for _ in 0..2 {
                let (idx_count, used) =
                    decode_compact_u16(wire, pos).ok_or(TxWireError::TruncatedInstructions)?;
                pos += used;
                if wire.len() < pos + idx_count as usize {
                    return Err(TxWireError::TruncatedInstructions);
                }
                for k in 0..idx_count as usize {
                    let index = wire[pos + k] as usize;
                    if seen_indices[index] {
                        return Err(TxWireError::TruncatedInstructions);
                    }
                    seen_indices[index] = true;
                }
                pos += idx_count as usize;
                loaded_accounts += idx_count as usize;
            }
        }
    }
    if pos != wire.len() {
        return Err(TxWireError::TruncatedInstructions);
    }
    if key_count + loaded_accounts > MAX_TX_ACCOUNTS
        || max_program_index >= key_count
        || max_account_index >= key_count + loaded_accounts
    {
        return Err(TxWireError::TruncatedInstructions);
    }
    Ok(first_signature)
}

/// SHA-256 (FIPS 180-4), one-shot. Duplicated in this
/// self-contained module (canonical implementation:
/// `crate::hash`) because this file must compile standalone
/// via `#[path]` inclusion; pinned by the known-answer test
/// in the regression suite.
fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
        );
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Configuration.
// ---------------------------------------------------------------------------

/// Queue / dedup / rate-limit bounds. All fields are validated against
/// hard caps. A rate of 0 means "burst only, never refills".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpuConfig {
    pub queue_capacity: usize,
    pub dedup_capacity: usize,
    pub max_sources: usize,
    pub global_burst: u64,
    pub global_rate_per_sec: u64,
    pub source_burst: u64,
    pub source_rate_per_sec: u64,
    /// Forward only when the next leader's slot is at most this many
    /// slots ahead; further out, hold (the schedule may still change
    /// and the blockhash may expire before that leader's window).
    pub max_forward_slots_ahead: u64,
    pub max_drain_batch: usize,
    /// Caller-supplied priority is clamped to this cap so
    /// u64::MAX cannot head every drain forever.
    pub max_priority: u64,
    /// Max queued transactions from one source at once,
    /// so one source cannot fill the whole queue. Must be at
    /// least 1; values above `queue_capacity` simply never bind
    /// before the global queue cap does.
    pub max_queued_per_source: usize,
}

impl Default for TpuConfig {
    fn default() -> Self {
        TpuConfig {
            queue_capacity: 4_096,
            dedup_capacity: 16_384,
            max_sources: 1_024,
            global_burst: 10_000,
            global_rate_per_sec: 10_000,
            source_burst: 100,
            source_rate_per_sec: 100,
            max_forward_slots_ahead: 2,
            max_drain_batch: 512,
            max_priority: 1_000_000,
            max_queued_per_source: 512,
        }
    }
}

/// Invalid [`TpuConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpuConfigError(pub &'static str);

impl fmt::Display for TpuConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid TPU configuration: {}", self.0)
    }
}

impl std::error::Error for TpuConfigError {}

impl TpuConfig {
    pub fn validate(&self) -> Result<(), TpuConfigError> {
        if self.queue_capacity == 0 || self.queue_capacity > HARD_MAX_QUEUE {
            return Err(TpuConfigError("queue_capacity out of bounds"));
        }
        if self.dedup_capacity < self.queue_capacity || self.dedup_capacity > HARD_MAX_DEDUP {
            return Err(TpuConfigError(
                "dedup_capacity must cover the queue and stay under the hard cap",
            ));
        }
        if self.max_sources == 0 || self.max_sources > HARD_MAX_SOURCES {
            return Err(TpuConfigError("max_sources out of bounds"));
        }
        if self.global_burst == 0 || self.source_burst == 0 {
            return Err(TpuConfigError("rate-limit bursts must be at least 1"));
        }
        if self.max_drain_batch == 0 || self.max_drain_batch > HARD_MAX_DRAIN_BATCH {
            return Err(TpuConfigError("max_drain_batch out of bounds"));
        }
        // Rates/bursts/forward window cannot be configured away.
        if self.global_burst > 1_000_000
            || self.source_burst > 1_000_000
            || self.global_rate_per_sec > 1_000_000
            || self.source_rate_per_sec > 1_000_000
        {
            return Err(TpuConfigError("rate/burst out of bounds"));
        }
        if self.max_forward_slots_ahead > 64 {
            return Err(TpuConfigError("max_forward_slots_ahead out of bounds"));
        }
        if self.max_priority == 0 {
            return Err(TpuConfigError("max_priority out of bounds"));
        }
        if self.max_queued_per_source == 0 || self.max_queued_per_source > HARD_MAX_QUEUE {
            return Err(TpuConfigError("max_queued_per_source out of bounds"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Stake-weighted QoS (caller-reported stake share; see module docs).
// ---------------------------------------------------------------------------

/// Stake-weighted per-peer allowance policy. A peer's burst/rate is
/// the unstaked floor plus its stake share of the staked pool, with
/// the share counted at most `max_share_bps` so one whale peer cannot
/// claim the whole pool. Unstaked peers keep only the floor; Sybil
/// unstaked identities are still bounded by the global bucket,
/// `max_sources`, and the per-source queued cap, and may not spend
/// the staked reserve of the global bucket
/// ([`STAKED_GLOBAL_RESERVE_BPS`]). An unstaked floor of 0 is a
/// deliberate staked-only policy; zero-allowance unstaked identities
/// are refused without consuming a source-table slot. A zero burst
/// beside a positive rate is rejected as incoherent: a bucket with
/// no capacity can never accumulate a token, so the rate would be
/// a silent blackhole rather than a drip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StakeQosConfig {
    pub unstaked_burst: u64,
    pub unstaked_rate_per_sec: u64,
    pub staked_pool_burst: u64,
    pub staked_pool_rate_per_sec: u64,
    /// Per-peer share ceiling in basis points, 1..=10_000.
    pub max_share_bps: u32,
}

impl Default for StakeQosConfig {
    fn default() -> Self {
        StakeQosConfig {
            unstaked_burst: 10,
            unstaked_rate_per_sec: 10,
            staked_pool_burst: 10_000,
            staked_pool_rate_per_sec: 10_000,
            max_share_bps: 2_500,
        }
    }
}

impl StakeQosConfig {
    pub fn validate(&self) -> Result<(), TpuConfigError> {
        if self.unstaked_burst > 1_000_000
            || self.unstaked_rate_per_sec > 1_000_000
            || self.staked_pool_burst > 1_000_000
            || self.staked_pool_rate_per_sec > 1_000_000
        {
            return Err(TpuConfigError("stake QoS burst/rate out of bounds"));
        }
        if self.max_share_bps == 0 || self.max_share_bps > MAX_STAKE_BPS {
            return Err(TpuConfigError("stake QoS max_share_bps out of bounds"));
        }
        // Zero burst capacity can never hold a token: a positive
        // rate beside it admits nothing, ever. Fail fast instead
        // of silently blackholing that class. (A zero pool burst
        // beside a real floor is fine: the floor supplies the
        // capacity the pool rate refills.)
        if self.unstaked_burst == 0
            && (self.unstaked_rate_per_sec > 0
                || (self.staked_pool_burst == 0 && self.staked_pool_rate_per_sec > 0))
        {
            return Err(TpuConfigError(
                "stake QoS zero burst with positive rate can never admit",
            ));
        }
        Ok(())
    }

    /// `(burst, rate_per_sec)` for a peer holding `stake_bps` of
    /// total stake. `None` if the share itself is impossible
    /// (>100%), which the caller must treat as a bug or an attack,
    /// never clamp silently into a full allowance. Monotonic in
    /// stake, flat above `max_share_bps`, exact integer math.
    pub fn allowance(&self, stake_bps: u32) -> Option<(u64, u64)> {
        if stake_bps > MAX_STAKE_BPS {
            return None;
        }
        let share = stake_bps.min(self.max_share_bps) as u128;
        let burst = self.unstaked_burst as u128
            + self.staked_pool_burst as u128 * share / MAX_STAKE_BPS as u128;
        let rate = self.unstaked_rate_per_sec as u128
            + self.staked_pool_rate_per_sec as u128 * share / MAX_STAKE_BPS as u128;
        Some((burst as u64, rate as u64))
    }
}

// ---------------------------------------------------------------------------
// Token bucket (integer milli-tokens; no floats, no wall clock).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    milli_tokens: u64,
    capacity_milli: u64,
    rate_per_sec: u64,
    last_refill_ms: u64,
}

impl TokenBucket {
    fn new(burst: u64, rate_per_sec: u64, now_ms: u64) -> Self {
        let capacity_milli = burst.saturating_mul(1_000);
        TokenBucket {
            milli_tokens: capacity_milli,
            capacity_milli,
            rate_per_sec,
            last_refill_ms: now_ms,
        }
    }

    /// Balance at `now_ms` without mutating: a rejected attempt
    /// must not commit a (possibly future-dated) refill timestamp
    /// or mint the refill it merely peeked at. Rate tokens/sec
    /// == rate milli-tokens per millisecond.
    fn balance_at(&self, now_ms: u64) -> u64 {
        if now_ms <= self.last_refill_ms {
            return self.milli_tokens;
        }
        let gained = (now_ms - self.last_refill_ms).saturating_mul(self.rate_per_sec);
        self.milli_tokens
            .saturating_add(gained)
            .min(self.capacity_milli)
    }

    fn refill(&mut self, now_ms: u64) {
        self.milli_tokens = self.balance_at(now_ms);
        self.last_refill_ms = self.last_refill_ms.max(now_ms);
    }

    /// Whether one token is spendable while leaving `reserve_milli`
    /// milli-tokens untouched (the staked-peer global reserve).
    /// Pure peek; charging is `take_above`.
    fn available_above(&self, now_ms: u64, reserve_milli: u64) -> bool {
        self.balance_at(now_ms) >= 1_000u64.saturating_add(reserve_milli)
    }

    /// Reserve floor for unstaked ingress: a quarter of capacity,
    /// capped so a full bucket always has one unstaked-spendable
    /// token (a burst-1 global bucket reserves nothing).
    fn unstaked_reserve_milli(&self) -> u64 {
        let quarter = self.capacity_milli / 10_000 * STAKED_GLOBAL_RESERVE_BPS
            + self.capacity_milli % 10_000 * STAKED_GLOBAL_RESERVE_BPS / 10_000;
        quarter.min(self.capacity_milli.saturating_sub(1_000))
    }

    /// Milliseconds until one token is spendable above
    /// `reserve_milli`; `None` if the bucket never refills to the
    /// threshold. Pure peek.
    fn retry_after_above_ms(&self, now_ms: u64, reserve_milli: u64) -> Option<u64> {
        let balance = self.balance_at(now_ms);
        let threshold = 1_000u64.saturating_add(reserve_milli);
        if balance >= threshold {
            return Some(0);
        }
        if self.rate_per_sec == 0 || threshold > self.capacity_milli {
            // Never refills, or the reserve threshold is above
            // capacity so refill alone can never reach it.
            return None;
        }
        Some((threshold - balance).div_ceil(self.rate_per_sec))
    }

    /// Whether resizing to `(burst, rate_per_sec)` only ever
    /// restricts this bucket. A pure downgrade is applied even
    /// when the attempt is then rejected (it must bite at once);
    /// an upgrade — or a mixed change — becomes pending refill
    /// credit and commits only on admission, so a rejected
    /// future-dated report cannot mint refill or poison the
    /// refill timestamp.
    fn is_pure_downgrade(&self, burst: u64, rate_per_sec: u64) -> bool {
        let capacity_milli = burst.saturating_mul(1_000);
        capacity_milli <= self.capacity_milli
            && rate_per_sec <= self.rate_per_sec
            && (capacity_milli < self.capacity_milli || rate_per_sec < self.rate_per_sec)
    }

    /// Resize the bucket (stake-table update). Refills at the old
    /// rate first, then caps held tokens at the new capacity: a
    /// stake downgrade bites immediately, and an upgrade mints no
    /// instant burst — it only refills faster from here.
    fn set_allowance(&mut self, burst: u64, rate_per_sec: u64, now_ms: u64) {
        self.refill(now_ms);
        self.capacity_milli = burst.saturating_mul(1_000);
        self.milli_tokens = self.milli_tokens.min(self.capacity_milli);
        self.rate_per_sec = rate_per_sec;
    }

    /// Charge one token, committing the peeked refill. The only
    /// path that moves `last_refill_ms` on an admission attempt,
    /// reached only after both buckets passed their peeks.
    fn take_above(&mut self, now_ms: u64, reserve_milli: u64) -> bool {
        let balance = self.balance_at(now_ms);
        if balance < 1_000u64.saturating_add(reserve_milli) {
            return false;
        }
        self.milli_tokens = balance - 1_000;
        self.last_refill_ms = self.last_refill_ms.max(now_ms);
        true
    }

    fn take(&mut self, now_ms: u64) -> bool {
        self.take_above(now_ms, 0)
    }

    /// Commit a stake-table resize and charge one token against
    /// the tentative balance the admission decision peeked
    /// (which may include pending-resize refill credit).
    fn take_with_allowance(
        &mut self,
        burst: u64,
        rate_per_sec: u64,
        balance: u64,
        now_ms: u64,
    ) -> bool {
        if balance < 1_000 {
            return false;
        }
        self.capacity_milli = burst.saturating_mul(1_000);
        self.rate_per_sec = rate_per_sec;
        self.milli_tokens = balance - 1_000;
        self.last_refill_ms = self.last_refill_ms.max(now_ms);
        true
    }
}

// ---------------------------------------------------------------------------
// Queue entries, outcomes, metrics.
// ---------------------------------------------------------------------------

/// One admitted transaction awaiting local execution or forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedTx {
    /// Monotonic admission sequence; FIFO tie-break under equal priority.
    pub seq: u64,
    pub signature: [u8; 64],
    pub wire: Vec<u8>,
    pub source: String,
    pub received_at_ms: u64,
    /// Caller-supplied priority (e.g. priority fee per compute unit).
    /// Higher drains first. This model does not price or verify it.
    pub priority: u64,
    /// Last block height at which the recent blockhash is still valid,
    /// when the caller knows it; drives expiry eviction.
    pub last_valid_block_height: Option<u64>,
}

/// Which rate limit refused admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitScope {
    Global,
    Source,
}

/// Result of one ingress attempt. Exactly one outcome counter moves
/// per attempt, so `attempts == accepted + duplicates + rate_limited
/// + queue_full + source_queue_full + invalid` always holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    Accepted {
        seq: u64,
        queue_len: usize,
    },
    Duplicate,
    RateLimited {
        scope: RateLimitScope,
        retry_after_ms: Option<u64>,
    },
    QueueFull,
    /// This source already holds its queued-share cap.
    SourceQueueFull,
    Invalid(InvalidReason),
}

/// Why ingress input was structurally invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidReason {
    BadSourceId,
    /// Stake share above 100% (see [`StakeQosConfig::allowance`]).
    BadStakeShare,
    Wire(TxWireError),
}

/// Saturating queue counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TpuMetrics {
    pub attempts: u64,
    pub accepted: u64,
    pub duplicates: u64,
    pub rate_limited: u64,
    pub queue_full: u64,
    pub invalid: u64,
    pub drained: u64,
    pub expired: u64,
    pub sources_evicted: u64,
    /// Admissions whose first signature was already
    /// known with a *different* wire digest (possible
    /// front-running attempt; admitted on its own digest,
    /// never censored by the earlier claim).
    pub signature_conflicts: u64,
    /// Queued transactions evicted by a strictly
    /// higher-priority admission when the queue was full.
    pub evicted_for_priority: u64,
    /// Admissions refused by the per-source queued cap.
    pub source_queue_full: u64,
    /// Forwarded transactions returned via `requeue`.
    pub requeued: u64,
    /// Attempts whose claimed `now_ms` was clamped (backwards
    /// regression, or further than [`MAX_CLOCK_ADVANCE_MS`] past
    /// the last committed time). Observation only: a rising count
    /// means the coordinator's clock feed is suspect.
    pub clock_clamped: u64,
}

fn inc(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

/// A stake resize reported on an attempt that was then
/// rejected, when the resize was not a pure downgrade (those
/// apply at once). The bucket itself stays at the old allowance
/// until an admission commits the resize, but refill at the new
/// rate is credited from the report time on later attempts —
/// otherwise an upgrade from a zero-rate floor could never earn
/// its first token. `base_milli` is the balance at the last
/// committed time, never at a future-claimed report time, so a
/// future-dated report mints nothing; re-reporting at real time
/// replaces `since_ms`, so it freezes nothing either.
#[derive(Debug, Clone, Copy)]
struct PendingResize {
    burst: u64,
    rate_per_sec: u64,
    since_ms: u64,
    base_milli: u64,
}

impl PendingResize {
    fn balance_at(&self, now_ms: u64) -> u64 {
        let gained = now_ms
            .saturating_sub(self.since_ms)
            .saturating_mul(self.rate_per_sec);
        self.base_milli
            .saturating_add(gained)
            .min(self.burst.saturating_mul(1_000))
    }
}

#[derive(Debug, Clone)]
struct SourceState {
    bucket: TokenBucket,
    pending_resize: Option<PendingResize>,
    last_seen_ms: u64,
    /// Stake-QoS protection class: true only while the peer's last
    /// stake report under the current policy gave it a non-zero
    /// allowance. Protected slots are evicted only when idle;
    /// unprotected slots may be preempted by a protected peer.
    qos_protected: bool,
}

// ---------------------------------------------------------------------------
// Leader-forward decision model.
// ---------------------------------------------------------------------------

/// The next known leader after the current slot, per the caller's
/// schedule view. Schedule canonicity is the caller's proof burden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextLeader {
    pub slot: u64,
    pub peer_id: [u8; 32],
    /// Whether a TPU endpoint for this leader is known (gossip/contact
    /// info). Forwarding to an unknown endpoint is held, never guessed.
    pub tpu_endpoint_known: bool,
}

/// Caller-supplied schedule/clock view for one decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaderContext {
    pub current_slot: u64,
    pub current_block_height: u64,
    /// This node's next leader slot, if it is in the schedule.
    pub my_next_leader_slot: Option<u64>,
    pub next_leader: Option<NextLeader>,
}

/// Why a transaction is held instead of forwarded or executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldReason {
    QueueEmpty,
    NoKnownLeader,
    /// The known next leader is further ahead than policy allows.
    LeaderTooFar {
        slots_ahead: u64,
        max_slots_ahead: u64,
    },
    /// This node leads soon; wait for its own window.
    WaitingForLocalLeader {
        leader_slot: u64,
    },
    /// Next leader is near but its TPU endpoint is unknown.
    LeaderEndpointUnknown {
        leader_slot: u64,
    },
    /// Schedule view is stale (next leader slot already passed).
    StaleSchedule {
        leader_slot: u64,
        current_slot: u64,
    },
}

/// Why a transaction is dropped rather than held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    Expired {
        last_valid_block_height: u64,
        current_block_height: u64,
    },
}

/// The forward decision for the head-of-queue transaction. A decision
/// is advice to the caller; this module performs no send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardDecision {
    ExecuteLocally { leader_slot: u64 },
    Forward { peer_id: [u8; 32], leader_slot: u64 },
    Hold { reason: HoldReason },
    Drop { reason: DropReason },
}

/// Pure decision function: given policy, schedule view, and the head
/// transaction's expiry, decide. Expiry is checked first (an expired
/// transaction is dropped even in our own leader window), then local
/// leadership, then the nearest upcoming leader.
pub fn decide_forward(
    max_forward_slots_ahead: u64,
    ctx: &LeaderContext,
    head_last_valid_block_height: Option<u64>,
) -> ForwardDecision {
    if let Some(last_valid) = head_last_valid_block_height
        && ctx.current_block_height > last_valid
    {
        return ForwardDecision::Drop {
            reason: DropReason::Expired {
                last_valid_block_height: last_valid,
                current_block_height: ctx.current_block_height,
            },
        };
    }
    if ctx.my_next_leader_slot == Some(ctx.current_slot) {
        return ForwardDecision::ExecuteLocally {
            leader_slot: ctx.current_slot,
        };
    }
    // A recorded own leader slot in the past is stale, but it must
    // not block forwarding to a valid upcoming leader: only hold
    // on it when there is no usable next leader either.
    if let Some(mine) = ctx.my_next_leader_slot
        && mine < ctx.current_slot
        && ctx
            .next_leader
            .is_none_or(|next| next.slot < ctx.current_slot)
    {
        return ForwardDecision::Hold {
            reason: HoldReason::StaleSchedule {
                leader_slot: mine,
                current_slot: ctx.current_slot,
            },
        };
    }
    // Whichever leadership comes first governs: if we lead before (or
    // at the same slot as) the next known leader, hold for our window
    // rather than forwarding away.
    let i_lead_first = match (ctx.my_next_leader_slot, ctx.next_leader) {
        (Some(mine), Some(next)) => mine >= ctx.current_slot && mine <= next.slot,
        (Some(mine), None) => mine >= ctx.current_slot,
        _ => false,
    };
    if i_lead_first {
        let mine = ctx.my_next_leader_slot.expect("checked above");
        let slots_ahead = mine - ctx.current_slot;
        if slots_ahead > max_forward_slots_ahead {
            return ForwardDecision::Hold {
                reason: HoldReason::LeaderTooFar {
                    slots_ahead,
                    max_slots_ahead: max_forward_slots_ahead,
                },
            };
        }
        return ForwardDecision::Hold {
            reason: HoldReason::WaitingForLocalLeader { leader_slot: mine },
        };
    }
    match ctx.next_leader {
        None => ForwardDecision::Hold {
            reason: HoldReason::NoKnownLeader,
        },
        Some(next) => {
            if next.slot < ctx.current_slot {
                return ForwardDecision::Hold {
                    reason: HoldReason::StaleSchedule {
                        leader_slot: next.slot,
                        current_slot: ctx.current_slot,
                    },
                };
            }
            let slots_ahead = next.slot - ctx.current_slot;
            if slots_ahead > max_forward_slots_ahead {
                return ForwardDecision::Hold {
                    reason: HoldReason::LeaderTooFar {
                        slots_ahead,
                        max_slots_ahead: max_forward_slots_ahead,
                    },
                };
            }
            if !next.tpu_endpoint_known || next.peer_id == [0u8; 32] {
                // A zero peer id is not an endpoint, whatever the
                // schedule view claims.
                return ForwardDecision::Hold {
                    reason: HoldReason::LeaderEndpointUnknown {
                        leader_slot: next.slot,
                    },
                };
            }
            ForwardDecision::Forward {
                peer_id: next.peer_id,
                leader_slot: next.slot,
            }
        }
    }
}

/// [`decide_forward`] plus a self-identity guard: if the schedule
/// view names this node as the next leader, hold for (or execute in)
/// its own window instead of forwarding transactions to itself,
/// which would loop them through ingress. The guard applies
/// whenever the own-slot view does not already place this node's
/// window at or before that slot — including a later or stale
/// own-slot entry, either of which would otherwise let the
/// unchecked decision forward to this node's own peer id. Callers
/// that know their own peer id should prefer this over the
/// unchecked decision.
pub fn decide_forward_checked(
    max_forward_slots_ahead: u64,
    ctx: &LeaderContext,
    head_last_valid_block_height: Option<u64>,
    own_peer_id: [u8; 32],
) -> ForwardDecision {
    if let Some(next) = ctx.next_leader
        && own_peer_id != [0u8; 32]
        && next.peer_id == own_peer_id
        && next.slot >= ctx.current_slot
        && match ctx.my_next_leader_slot {
            None => true,
            Some(mine) => mine < ctx.current_slot || mine > next.slot,
        }
    {
        let mut fixed = *ctx;
        fixed.my_next_leader_slot = Some(next.slot);
        fixed.next_leader = None;
        return decide_forward(
            max_forward_slots_ahead,
            &fixed,
            head_last_valid_block_height,
        );
    }
    decide_forward(max_forward_slots_ahead, ctx, head_last_valid_block_height)
}

/// Result of [`TpuQueue::drain_for_forward`]: the decision, the
/// transactions handed to the caller (non-empty only on `Forward`), and
/// any expired transactions evicted first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardDrain {
    pub decision: ForwardDecision,
    pub txs: Vec<QueuedTx>,
    pub expired: Vec<QueuedTx>,
}

// ---------------------------------------------------------------------------
// The ingress queue.
// ---------------------------------------------------------------------------

/// Bounded TPU ingress queue. See module docs for scope and admission
/// order. Priority drain is a linear scan for the best entry (capacity
/// is capped; default 4,096), which keeps expiry/removal exact and
/// avoids heap-ordering subtleties.
/// Admission record kept with each dedup entry so a drained
/// transaction's lease can be verified field-for-field on
/// [`TpuQueue::requeue`] (source stored as a digest: bounded size,
/// no second copy of the identifier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DedupMeta {
    seq: u64,
    source_digest: [u8; 32],
    priority: u64,
    received_at_ms: u64,
    last_valid_block_height: Option<u64>,
    requeues: u8,
}

type DedupEvictableKey = (u64, ([u8; 64], [u8; 32]));
type QueueOrderKey = (u64, Reverse<u64>, [u8; 64], [u8; 32], [u8; 32]);

pub struct TpuQueue {
    config: TpuConfig,
    stake_qos: Option<StakeQosConfig>,
    queue: Vec<QueuedTx>,
    /// Dedup key is (first signature, SHA-256 of the
    /// full wire bytes). An unverified signature alone earns
    /// no dedup credit, so a garbage transaction reusing an
    /// honest signature cannot censor the honest transaction.
    dedup: BTreeMap<([u8; 64], [u8; 32]), DedupMeta>,
    /// Dedup keys of transactions currently in `queue`; their dedup
    /// entries are never evicted, so a queued transaction can never
    /// be re-ingested as a second copy.
    queued_keys: HashSet<([u8; 64], [u8; 32])>,
    /// Dedup entries whose transaction is no longer queued, keyed
    /// by admission sequence: the only evictable entries, oldest
    /// first, in O(log n). (The previous FIFO scan skipped queued
    /// keys linearly on every admission once the window was full,
    /// so keeping old low-priority transactions queued made every
    /// later admission scan past them.)
    dedup_evictable: BTreeSet<DedupEvictableKey>,
    /// Live dedup entries per first signature (conflict and
    /// `seen_signature` accounting).
    dedup_sig_counts: BTreeMap<[u8; 64], usize>,
    /// Queued transactions keyed by `(priority, Reverse(seq),
    /// signature, wire digest, source digest)`: the minimum is
    /// the priority-
    /// eviction victim class (lowest priority, newest first) and
    /// the maximum is the drain head (highest priority, oldest
    /// first), both O(log n). Deciding queue-full rejection from
    /// this index keeps a full-queue packet flood from scanning
    /// the whole queue before rate limiting. Invariant:
    /// `queue_order.len() == queue.len()`.
    queue_order: BTreeSet<QueueOrderKey>,
    queued_by_source: BTreeMap<String, usize>,
    sources: BTreeMap<String, SourceState>,
    /// `(last_seen_ms, source)` mirror of `sources` so finding the
    /// idlest source is O(log n), not a table scan a new-source
    /// flood can trigger per packet when the table is full.
    /// Invariant: same length and ids as `sources`.
    sources_by_last_seen: BTreeSet<(u64, String)>,
    /// Same mirror restricted to sources without stake-QoS
    /// protection, so idle eviction can prefer unprotected
    /// victims and a protected peer can find its preemption
    /// victim in O(log n). Invariant: exactly the
    /// `!qos_protected` entries of `sources`.
    unprotected_by_last_seen: BTreeSet<(u64, String)>,
    global_bucket: TokenBucket,
    next_seq: u64,
    /// Last *committed* effective time; only an admission moves
    /// it. `clock_initialized` is false until the first
    /// admission, so epoch-millisecond callers establish their
    /// own baseline instead of being clamped against zero, and
    /// a rejected first attempt establishes nothing.
    last_now_ms: u64,
    clock_initialized: bool,
    metrics: TpuMetrics,
}

impl TpuQueue {
    pub fn new(config: TpuConfig) -> Result<Self, TpuConfigError> {
        config.validate()?;
        Ok(TpuQueue {
            global_bucket: TokenBucket::new(config.global_burst, config.global_rate_per_sec, 0),
            config,
            stake_qos: None,
            queue: Vec::new(),
            dedup: BTreeMap::new(),
            queued_keys: HashSet::new(),
            dedup_evictable: BTreeSet::new(),
            dedup_sig_counts: BTreeMap::new(),
            queue_order: BTreeSet::new(),
            queued_by_source: BTreeMap::new(),
            sources: BTreeMap::new(),
            sources_by_last_seen: BTreeSet::new(),
            unprotected_by_last_seen: BTreeSet::new(),
            next_seq: 1,
            last_now_ms: 0,
            clock_initialized: false,
            metrics: TpuMetrics::default(),
        })
    }

    pub fn config(&self) -> TpuConfig {
        self.config
    }

    /// Enable (or replace) stake-weighted QoS. A changed policy
    /// bites immediately: every tracked source bucket is capped to
    /// the new unstaked floor until its next
    /// [`TpuQueue::ingest_staked`] reports a share under the new
    /// policy, so tightening QoS cannot leave pre-change allowances
    /// (legacy or previously staked) spendable, and source-table
    /// protection earned under the old policy is reset with it.
    /// Re-enabling the identical policy is a no-op and caps
    /// nothing. New sources admitted via plain
    /// [`TpuQueue::ingest`] get the unstaked floor instead of the
    /// legacy `source_burst`.
    pub fn enable_stake_qos(&mut self, qos: StakeQosConfig) -> Result<(), TpuConfigError> {
        qos.validate()?;
        if self.stake_qos != Some(qos) {
            let now_ms = self.last_now_ms;
            for state in self.sources.values_mut() {
                state
                    .bucket
                    .set_allowance(qos.unstaked_burst, qos.unstaked_rate_per_sec, now_ms);
                state.qos_protected = false;
                state.pending_resize = None;
            }
            self.unprotected_by_last_seen = self.sources_by_last_seen.clone();
            self.stake_qos = Some(qos);
        }
        Ok(())
    }

    pub fn stake_qos(&self) -> Option<StakeQosConfig> {
        self.stake_qos
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn metrics(&self) -> TpuMetrics {
        self.metrics
    }

    pub fn tracked_sources(&self) -> usize {
        self.sources.len()
    }

    /// Whether this signature is in the dedup window (queued or
    /// recently drained/expired, until the window evicts it).
    pub fn seen_signature(&self, signature: &[u8; 64]) -> bool {
        self.dedup_sig_counts.contains_key(signature)
    }

    /// Effective time for one attempt, peeked without
    /// committing: monotonic against the last committed time
    /// (a backwards step never refills buckets or reorders
    /// receipts) and at most [`MAX_CLOCK_ADVANCE_MS`] past it.
    /// Only an admission commits it (`commit_effective_now`),
    /// so a future-dated rejected packet cannot poison the
    /// high-water mark refill is measured from.
    fn peek_effective_now(&mut self, now_ms: u64) -> u64 {
        if !self.clock_initialized {
            return now_ms;
        }
        let effective = now_ms.clamp(
            self.last_now_ms,
            self.last_now_ms.saturating_add(MAX_CLOCK_ADVANCE_MS),
        );
        if effective != now_ms {
            inc(&mut self.metrics.clock_clamped);
        }
        effective
    }

    fn commit_effective_now(&mut self, effective_ms: u64) {
        self.clock_initialized = true;
        self.last_now_ms = self.last_now_ms.max(effective_ms);
    }

    /// Admit one serialized transaction from `source` at logical time
    /// `now_ms`. See module docs for the admission order. With stake
    /// QoS enabled a new source gets the unstaked floor; an existing
    /// source keeps the allowance its last stake report set, but
    /// plain ingress counts as unstaked for the global-bucket
    /// reserve — staked peers should report via
    /// [`TpuQueue::ingest_staked`] on every admission.
    pub fn ingest(
        &mut self,
        source: &str,
        wire: &[u8],
        priority: u64,
        last_valid_block_height: Option<u64>,
        now_ms: u64,
    ) -> IngestOutcome {
        self.ingest_inner(
            source,
            wire,
            priority,
            last_valid_block_height,
            now_ms,
            None,
        )
    }

    /// Admit with the peer's stake share in basis points of total
    /// stake, from the caller's canonical stake table keyed by the
    /// authenticated peer identity behind `source` — never from peer
    /// self-report. The share resizes the peer's bucket immediately
    /// (see [`StakeQosConfig`]); a share above 100% is invalid and
    /// consumes nothing. Requires [`TpuQueue::enable_stake_qos`]:
    /// without it the share is validated but legacy per-source
    /// limits apply.
    pub fn ingest_staked(
        &mut self,
        source: &str,
        wire: &[u8],
        priority: u64,
        last_valid_block_height: Option<u64>,
        now_ms: u64,
        stake_bps: u32,
    ) -> IngestOutcome {
        self.ingest_inner(
            source,
            wire,
            priority,
            last_valid_block_height,
            now_ms,
            Some(stake_bps),
        )
    }

    fn ingest_inner(
        &mut self,
        source: &str,
        wire: &[u8],
        priority: u64,
        last_valid_block_height: Option<u64>,
        now_ms: u64,
        stake_bps: Option<u32>,
    ) -> IngestOutcome {
        inc(&mut self.metrics.attempts);
        let now_ms = self.peek_effective_now(now_ms);
        // Same identity charset as the RPC client id: printable
        // non-space ASCII. Spaces/unicode in a source label are
        // log-injection and label-aliasing shapes (e.g. a source
        // that renders like another peer's id).
        if source.is_empty()
            || source.len() > MAX_SOURCE_ID_BYTES
            || !source.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            inc(&mut self.metrics.invalid);
            return IngestOutcome::Invalid(InvalidReason::BadSourceId);
        }
        if stake_bps.is_some_and(|bps| bps > MAX_STAKE_BPS) {
            inc(&mut self.metrics.invalid);
            return IngestOutcome::Invalid(InvalidReason::BadStakeShare);
        }
        // Any attempt from a known source refreshes its idle
        // clock, including the duplicate / invalid / queue-full
        // rejections below that never reach the rate stage:
        // otherwise an actively flooding source could be idle-
        // evicted and return with a reset bucket, paying it for
        // the flood. A new source is not created here, so refused
        // identities still hold no slot.
        self.touch_source(source, now_ms);
        let signature = match validate_wire_tx(wire) {
            Ok(sig) => sig,
            Err(e) => {
                inc(&mut self.metrics.invalid);
                return IngestOutcome::Invalid(InvalidReason::Wire(e));
            }
        };
        // Dedup on (signature, full-wire digest), never
        // the unverified signature alone.
        let wire_digest = sha256_digest(wire);
        let dedup_key = (signature, wire_digest);
        if self.dedup.contains_key(&dedup_key) {
            inc(&mut self.metrics.duplicates);
            return IngestOutcome::Duplicate;
        }
        let signature_conflict = self.dedup_sig_counts.contains_key(&signature);
        let clamped_priority = priority.min(self.config.max_priority);
        // A full queue still admits a strictly
        // higher-priority transaction by evicting the lowest
        // priority queued one (eviction happens only after
        // rate limits pass, below). The decision reads the
        // queue-order index minimum in O(log n): scanning the
        // queue here would let a packet flood against a full
        // queue burn O(queue) CPU per packet before the rate
        // limiter ever sees it. The victim's Vec index is found
        // by scan only after both buckets are charged, so that
        // scan is rate-bounded.
        let queue_full = self.queue.len() >= self.config.queue_capacity;
        let lowest = self.queue_order.iter().next().copied();
        let evict_lowest = queue_full
            && lowest
                .is_some_and(|(lowest_priority, _, _, _, _)| clamped_priority > lowest_priority);
        // Per-source queued-share fairness cap. One
        // exception: a source at its cap may still replace its
        // *own* lowest-priority queued transaction (the eviction
        // victim) with a strictly higher-priority one, since its
        // queued share does not grow; without this, a peer's own
        // low-priority backlog permanently blocks its urgent
        // transactions while other sources may evict freely.
        // Evicting another source's entry never bypasses the cap.
        let source_at_cap = self.queued_by_source.get(source).copied().unwrap_or(0)
            >= self.config.max_queued_per_source;
        let victim_is_own = source_at_cap
            && evict_lowest
            && lowest.is_some_and(|(_, _, _, _, victim_source_digest)| {
                victim_source_digest == sha256_digest(source.as_bytes())
            });
        if source_at_cap && !victim_is_own {
            inc(&mut self.metrics.source_queue_full);
            return IngestOutcome::SourceQueueFull;
        }
        if queue_full && !evict_lowest {
            inc(&mut self.metrics.queue_full);
            return IngestOutcome::QueueFull;
        }
        // Rate limits: both buckets must pass before either is charged,
        // so a source-limited attempt never burns global tokens and
        // vice versa. With stake QoS enabled, unstaked ingress
        // (plain `ingest`, or a zero share) may not spend the
        // staked reserve of the global bucket, so Sybil floor
        // identities cannot starve staked peers globally.
        let allowance = match (self.stake_qos, stake_bps) {
            (Some(qos), Some(bps)) => qos.allowance(bps),
            (Some(qos), None) => qos.allowance(0),
            (None, _) => None,
        };
        let staked = self.stake_qos.is_some() && stake_bps.is_some_and(|bps| bps > 0);
        let reserve_milli = if self.stake_qos.is_some() && !staked {
            self.global_bucket.unstaked_reserve_milli()
        } else {
            0
        };
        // A known source's idle clock (touched above) and QoS
        // protection class follow its latest stake report even
        // if a bucket then refuses: a downgrade must lose
        // protection at once, and an actively attempting source
        // must not become evictable (bucket reset) while it is
        // still attempting. Its bucket resize is tentative
        // until admission, though: balances are peeked, a pure
        // downgrade is applied on rejection so it bites, and an
        // upgrade is recorded as pending (refill credited from
        // the report, base balance taken at committed time) and
        // commits only with the charge — a rejected
        // future-dated report mints no refill and commits no
        // refill timestamp. A *new* source is only tracked
        // after the global check, so a global-saturated flood
        // cannot fill the source table.
        let known_source = self.sources.contains_key(source);
        // Tentative resize for a known source reporting stake
        // under an enabled policy; plain ingress never resizes.
        let resize = if known_source && stake_bps.is_some() {
            allowance
        } else {
            None
        };
        if let Some((burst, _)) = resize {
            self.set_qos_protected(source, staked && burst > 0);
        }
        // Tentative source balance under the reported allowance,
        // including any pending-resize refill credit.
        let tentative_balance = resize.and_then(|(burst, _)| {
            self.source_balance_at(source, now_ms)
                .map(|balance| balance.min(burst.saturating_mul(1_000)))
        });
        if !self.global_bucket.available_above(now_ms, reserve_milli) {
            self.note_rejected_resize(source, resize, tentative_balance, now_ms);
            inc(&mut self.metrics.rate_limited);
            return IngestOutcome::RateLimited {
                scope: RateLimitScope::Global,
                retry_after_ms: self
                    .global_bucket
                    .retry_after_above_ms(now_ms, reserve_milli),
            };
        }
        if !known_source && !self.ensure_new_source(source, now_ms, allowance, staked) {
            inc(&mut self.metrics.rate_limited);
            return IngestOutcome::RateLimited {
                scope: RateLimitScope::Source,
                retry_after_ms: None,
            };
        }
        let source_balance = match (resize, tentative_balance) {
            (Some(_), balance) => balance,
            (None, _) => self
                .sources
                .get(source)
                .map(|state| state.bucket.balance_at(now_ms)),
        };
        if source_balance.is_none_or(|balance| balance < 1_000) {
            let retry_after_ms = match (resize, source_balance) {
                (Some((burst, rate)), Some(balance)) => {
                    if rate == 0 || burst == 0 {
                        None
                    } else {
                        Some((1_000 - balance).div_ceil(rate))
                    }
                }
                _ => self
                    .sources
                    .get(source)
                    .and_then(|state| state.bucket.retry_after_above_ms(now_ms, 0)),
            };
            self.note_rejected_resize(source, resize, tentative_balance, now_ms);
            inc(&mut self.metrics.rate_limited);
            return IngestOutcome::RateLimited {
                scope: RateLimitScope::Source,
                retry_after_ms,
            };
        }
        // Both buckets passed their peeks: commit the clock and
        // charge both. The charges re-check availability
        // (including the staked reserve) and cannot fail here
        // single-threaded, but stay total regardless.
        self.commit_effective_now(now_ms);
        let global_charged = self.global_bucket.take_above(now_ms, reserve_milli);
        let source_charged = self
            .sources
            .get_mut(source)
            .map(|state| {
                let charged = match (resize, source_balance) {
                    (Some((burst, rate)), Some(balance)) => state
                        .bucket
                        .take_with_allowance(burst, rate, balance, now_ms),
                    _ => state.bucket.take(now_ms),
                };
                if charged {
                    state.pending_resize = None;
                }
                charged
            })
            .unwrap_or(false);
        debug_assert!(global_charged && source_charged);

        if evict_lowest {
            // Rate-bounded victim scan: lowest priority, newest
            // among equals. The index minimum already proved a
            // strictly-lower-priority victim exists.
            let index = self
                .queue
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| {
                    a.priority.cmp(&b.priority).then_with(|| b.seq.cmp(&a.seq))
                })
                .map(|(index, _)| index);
            if let Some(index) = index {
                let evicted = self.queue.remove(index);
                self.note_dequeued(&evicted);
                // The evicted transaction may be re-ingested later;
                // its dedup credit is returned.
                self.forget_dedup((evicted.signature, sha256_digest(&evicted.wire)));
                inc(&mut self.metrics.evicted_for_priority);
            }
        }
        if signature_conflict {
            inc(&mut self.metrics.signature_conflicts);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.queued_keys.insert(dedup_key);
        self.remember_dedup(
            dedup_key,
            DedupMeta {
                seq,
                source_digest: sha256_digest(source.as_bytes()),
                priority: clamped_priority,
                received_at_ms: now_ms,
                last_valid_block_height,
                requeues: 0,
            },
        );
        *self.queued_by_source.entry(source.to_string()).or_insert(0) += 1;
        self.queue_order.insert((
            clamped_priority,
            Reverse(seq),
            signature,
            wire_digest,
            sha256_digest(source.as_bytes()),
        ));
        self.queue.push(QueuedTx {
            seq,
            signature,
            wire: wire.to_vec(),
            source: source.to_string(),
            received_at_ms: now_ms,
            priority: clamped_priority,
            last_valid_block_height,
        });
        inc(&mut self.metrics.accepted);
        IngestOutcome::Accepted {
            seq,
            queue_len: self.queue.len(),
        }
    }

    /// Refresh a known source's idle clock in both last-seen
    /// indexes. Unknown sources are not created.
    fn touch_source(&mut self, source: &str, now_ms: u64) {
        let Some(state) = self.sources.get(source) else {
            return;
        };
        let (last_seen_ms, qos_protected) = (state.last_seen_ms, state.qos_protected);
        if last_seen_ms == now_ms {
            return;
        }
        self.sources_by_last_seen
            .remove(&(last_seen_ms, source.to_string()));
        self.sources_by_last_seen
            .insert((now_ms, source.to_string()));
        if !qos_protected {
            self.unprotected_by_last_seen
                .remove(&(last_seen_ms, source.to_string()));
            self.unprotected_by_last_seen
                .insert((now_ms, source.to_string()));
        }
        if let Some(state) = self.sources.get_mut(source) {
            state.last_seen_ms = now_ms;
        }
    }

    /// Move a known source between protection classes, keeping
    /// the unprotected index exact.
    fn set_qos_protected(&mut self, source: &str, qos_protected: bool) {
        let Some(state) = self.sources.get_mut(source) else {
            return;
        };
        if state.qos_protected == qos_protected {
            return;
        }
        state.qos_protected = qos_protected;
        let entry = (state.last_seen_ms, source.to_string());
        if qos_protected {
            self.unprotected_by_last_seen.remove(&entry);
        } else {
            self.unprotected_by_last_seen.insert(entry);
        }
    }

    /// Remove one tracked source from the table and both indexes.
    fn evict_source(&mut self, entry: (u64, String)) {
        self.sources_by_last_seen.remove(&entry);
        self.unprotected_by_last_seen.remove(&entry);
        self.sources.remove(&entry.1);
        inc(&mut self.metrics.sources_evicted);
    }

    /// A known source's balance at `now_ms`, peeked: the stored
    /// bucket's refill, or a pending resize's refill credit from
    /// its report time, whichever is larger (the pending base
    /// was taken at committed time, so the stored bucket still
    /// accounts refill at the old rate up to now).
    fn source_balance_at(&self, source: &str, now_ms: u64) -> Option<u64> {
        self.sources.get(source).map(|state| {
            let stored = state.bucket.balance_at(now_ms);
            match state.pending_resize {
                Some(pending) => stored.max(pending.balance_at(now_ms)),
                None => stored,
            }
        })
    }

    /// Record a tentative stake resize whose attempt was
    /// rejected. A pure downgrade applies at once so it bites;
    /// anything else becomes pending refill credit (see
    /// `PendingResize`), with its base balance taken at the
    /// last committed time so a future-dated report cannot
    /// mint the refill it peeked at.
    fn note_rejected_resize(
        &mut self,
        source: &str,
        resize: Option<(u64, u64)>,
        tentative_balance: Option<u64>,
        now_ms: u64,
    ) {
        let (Some((burst, rate)), Some(_)) = (resize, tentative_balance) else {
            return;
        };
        let committed_ms = if self.clock_initialized {
            self.last_now_ms
        } else {
            0
        };
        let base_milli = self
            .source_balance_at(source, committed_ms)
            .map(|balance| balance.min(burst.saturating_mul(1_000)))
            .unwrap_or(0);
        if let Some(state) = self.sources.get_mut(source) {
            if state.bucket.is_pure_downgrade(burst, rate) {
                // Balance capped under the new allowance at the
                // claimed time: minting is bounded by the new,
                // smaller cap, and an upgrade re-report earns
                // refill from its own report via the pending
                // path, so the capped refill timestamp cannot
                // freeze the source.
                let balance = state
                    .bucket
                    .balance_at(now_ms)
                    .max(state.pending_resize.map_or(0, |p| p.balance_at(now_ms)))
                    .min(burst.saturating_mul(1_000));
                state.bucket.set_allowance(burst, rate, now_ms);
                state.bucket.milli_tokens = balance;
                state.pending_resize = None;
            } else {
                state.pending_resize = Some(PendingResize {
                    burst,
                    rate_per_sec: rate,
                    since_ms: now_ms,
                    base_milli,
                });
            }
        }
    }

    /// Track a new source's bucket, evicting a victim when the table
    /// is full. Eviction resets that source's allowance if it
    /// returns; the global bucket still bounds total admission, and
    /// the table itself can never grow past `max_sources`. Victim
    /// order: the idlest unprotected source if idle, else the
    /// idlest source if idle, else — only for a new peer whose
    /// stake report earns protection (non-zero allowance) — the
    /// idlest unprotected source even if active, so unstaked
    /// Sybils staying active cannot lock a staked peer out of the
    /// table indefinitely. A protected peer never preempts
    /// another protected peer, and a zero-allowance report earns
    /// no preemption. A new unstaked source whose allowance burst
    /// is 0 (staked-only policy) is refused *without* a table
    /// slot: it could never be admitted, and tracking it would let
    /// zero-stake Sybils fill the table and block legitimate new
    /// peers. A staked source with a zero-rounded allowance is
    /// tracked (unprotected), so a later stake upgrade refills
    /// instead of minting a fresh full bucket.
    fn ensure_new_source(
        &mut self,
        source: &str,
        now_ms: u64,
        allowance: Option<(u64, u64)>,
        staked: bool,
    ) -> bool {
        debug_assert!(!self.sources.contains_key(source));
        let (burst, rate) =
            allowance.unwrap_or((self.config.source_burst, self.config.source_rate_per_sec));
        if burst == 0 && !staked {
            return false;
        }
        let qos_protected = staked && burst > 0;
        if self.sources.len() >= self.config.max_sources {
            // Stake-aware: an active source is never
            // evicted for an unprotected newcomer; only idle
            // sources expire, unprotected before protected. A
            // protected newcomer may additionally preempt the
            // idlest unprotected slot. Every victim is an index
            // minimum, so refusal stays O(log n), not a scan a
            // new-source flood can trigger per packet.
            let idle =
                |entry: &(u64, String)| now_ms.saturating_sub(entry.0) > SOURCE_IDLE_EVICT_MS;
            let victim = self
                .unprotected_by_last_seen
                .iter()
                .next()
                .filter(|entry| idle(entry))
                .cloned()
                .or_else(|| {
                    self.sources_by_last_seen
                        .iter()
                        .next()
                        .filter(|entry| idle(entry))
                        .cloned()
                })
                .or_else(|| {
                    if qos_protected {
                        self.unprotected_by_last_seen.iter().next().cloned()
                    } else {
                        None
                    }
                });
            match victim {
                Some(entry) => self.evict_source(entry),
                None => return false,
            }
        }
        self.sources_by_last_seen
            .insert((now_ms, source.to_string()));
        if !qos_protected {
            self.unprotected_by_last_seen
                .insert((now_ms, source.to_string()));
        }
        self.sources.insert(
            source.to_string(),
            SourceState {
                bucket: TokenBucket::new(burst, rate, now_ms),
                pending_resize: None,
                last_seen_ms: now_ms,
                qos_protected,
            },
        );
        true
    }

    fn remember_dedup(&mut self, key: ([u8; 64], [u8; 32]), meta: DedupMeta) {
        if self.dedup.insert(key, meta).is_none() {
            *self.dedup_sig_counts.entry(key.0).or_insert(0) += 1;
            // Evict oldest non-queued first, in O(log n) each from
            // the evictable index, but never an entry whose
            // transaction is still queued: that would let the same
            // wire be admitted as a second queued copy. A victim
            // always exists here (queued <= queue_capacity <=
            // dedup_capacity < dedup.len()); the break is a
            // defensive bound, not an expected path.
            while self.dedup.len() > self.config.dedup_capacity {
                let victim = self.dedup_evictable.iter().next().copied();
                match victim {
                    Some(entry) => {
                        self.dedup_evictable.remove(&entry);
                        if !self.queued_keys.contains(&entry.1) {
                            self.forget_dedup(entry.1);
                        }
                    }
                    None => break,
                }
            }
        }
    }

    fn forget_dedup(&mut self, key: ([u8; 64], [u8; 32])) {
        if let Some(meta) = self.dedup.remove(&key) {
            self.dedup_evictable.remove(&(meta.seq, key));
            if let Some(count) = self.dedup_sig_counts.get_mut(&key.0) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.dedup_sig_counts.remove(&key.0);
                }
            }
        }
    }

    /// Single exit path for a queued transaction: keeps
    /// `queued_keys`, `queue_order`, `queued_by_source`, and the
    /// dedup-evictable index in sync. Every queue removal
    /// (pop/drain/expire/priority-eviction) goes through here.
    fn note_dequeued(&mut self, tx: &QueuedTx) {
        let key = (tx.signature, sha256_digest(&tx.wire));
        self.queued_keys.remove(&key);
        self.queue_order.remove(&(
            tx.priority,
            Reverse(tx.seq),
            tx.signature,
            key.1,
            sha256_digest(tx.source.as_bytes()),
        ));
        if let Some(meta) = self.dedup.get(&key) {
            self.dedup_evictable.insert((meta.seq, key));
        }
        if let Some(count) = self.queued_by_source.get_mut(&tx.source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.queued_by_source.remove(&tx.source);
            }
        }
    }

    /// Index of the next transaction to drain: highest priority, then
    /// lowest admission sequence, read from the queue-order index
    /// maximum. Locating that sequence in the Vec is a scan, but
    /// removal memmoves the Vec anyway; the index exists so
    /// *rejection* paths never scan.
    fn head_index(&self) -> Option<usize> {
        let head_seq = self.queue_order.iter().next_back()?.1.0;
        self.queue.iter().position(|tx| tx.seq == head_seq)
    }

    pub fn peek_next(&self) -> Option<&QueuedTx> {
        self.head_index().map(|i| &self.queue[i])
    }

    /// Remove and return the next transaction in drain order. Its
    /// signature stays in the dedup window.
    pub fn pop_next(&mut self) -> Option<QueuedTx> {
        let index = self.head_index()?;
        inc(&mut self.metrics.drained);
        let tx = self.queue.remove(index);
        self.note_dequeued(&tx);
        Some(tx)
    }

    /// Drain up to `max` transactions in drain order, bounded by the
    /// configured batch cap.
    pub fn drain_batch(&mut self, max: usize) -> Vec<QueuedTx> {
        let limit = max.min(self.config.max_drain_batch).min(self.queue.len());
        // One sort, not a linear head scan per pop.
        self.queue
            .sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.seq.cmp(&b.seq)));
        let out: Vec<QueuedTx> = self.queue.drain(..limit).collect();
        for tx in &out {
            self.note_dequeued(tx);
        }
        self.metrics.drained = self.metrics.drained.saturating_add(out.len() as u64);
        out
    }

    /// Evict every queued transaction whose blockhash validity has
    /// passed at `current_block_height`. Signatures stay in the dedup
    /// window, so an expired transaction cannot be re-ingested as new.
    pub fn expire(&mut self, current_block_height: u64) -> Vec<QueuedTx> {
        let mut expired = Vec::new();
        let mut kept = Vec::with_capacity(self.queue.len());
        for tx in self.queue.drain(..) {
            match tx.last_valid_block_height {
                Some(last_valid) if current_block_height > last_valid => expired.push(tx),
                _ => kept.push(tx),
            }
        }
        self.queue = kept;
        for tx in &expired {
            self.note_dequeued(tx);
        }
        self.metrics.expired = self.metrics.expired.saturating_add(expired.len() as u64);
        expired
    }

    /// Return previously drained transactions after a
    /// transport failure. The lease is verified field-for-field
    /// against the admission record (seq, source, priority,
    /// receipt time, expiry): a mutated lease — extended expiry,
    /// raised priority, reassigned source, forged sequence — is
    /// refused, as are entries past the drain-batch bound, entries
    /// already queued, and transactions returned more than
    /// [`MAX_REQUEUES_PER_TX`] times. Callers should treat
    /// `drain_for_forward` output as a lease until the send is
    /// acknowledged or this returns it.
    pub fn requeue(&mut self, txs: Vec<QueuedTx>) -> usize {
        let mut accepted = 0usize;
        for tx in txs.into_iter().take(self.config.max_drain_batch) {
            // Bound every field before hashing any of it:
            // `QueuedTx` fields are public, so a forged lease can
            // carry a multi-megabyte wire or source, and hashing
            // first would make requeue an unbounded-CPU oracle.
            if tx.wire.len() > MAX_WIRE_TX_BYTES
                || tx.source.is_empty()
                || tx.source.len() > MAX_SOURCE_ID_BYTES
                || !tx.source.bytes().all(|b| (0x21..=0x7e).contains(&b))
                || validate_wire_tx(&tx.wire) != Ok(tx.signature)
            {
                continue;
            }
            let key = (tx.signature, sha256_digest(&tx.wire));
            let lease_ok = self.dedup.get(&key).is_some_and(|meta| {
                meta.seq == tx.seq
                    && meta.source_digest == sha256_digest(tx.source.as_bytes())
                    && meta.priority == tx.priority
                    && meta.received_at_ms == tx.received_at_ms
                    && meta.last_valid_block_height == tx.last_valid_block_height
                    && meta.requeues < MAX_REQUEUES_PER_TX
            });
            if !lease_ok
                || self.queue.len() >= self.config.queue_capacity
                || self.queued_by_source.get(&tx.source).copied().unwrap_or(0)
                    >= self.config.max_queued_per_source
                || self.queued_keys.contains(&key)
            {
                continue;
            }
            if let Some(meta) = self.dedup.get_mut(&key) {
                meta.requeues = meta.requeues.saturating_add(1);
            }
            self.dedup_evictable.remove(&(tx.seq, key));
            self.queued_keys.insert(key);
            self.queue_order.insert((
                tx.priority,
                Reverse(tx.seq),
                tx.signature,
                key.1,
                sha256_digest(tx.source.as_bytes()),
            ));
            *self.queued_by_source.entry(tx.source.clone()).or_insert(0) += 1;
            self.queue.push(tx);
            accepted += 1;
        }
        self.metrics.requeued = self.metrics.requeued.saturating_add(accepted as u64);
        accepted
    }

    /// Forward decision for the current head of queue, without
    /// mutating anything.
    pub fn forward_decision(&self, ctx: &LeaderContext) -> ForwardDecision {
        match self.peek_next() {
            None => ForwardDecision::Hold {
                reason: HoldReason::QueueEmpty,
            },
            Some(head) => decide_forward(
                self.config.max_forward_slots_ahead,
                ctx,
                head.last_valid_block_height,
            ),
        }
    }

    /// Expire stale transactions, decide, and — only on `Forward` —
    /// drain up to `max` transactions for the caller to send. On
    /// `ExecuteLocally` nothing is drained here: local execution pulls
    /// via [`TpuQueue::drain_batch`] under the bank's own policy. On
    /// `Hold`/`Drop` the queue is left intact (apart from expiry).
    pub fn drain_for_forward(&mut self, ctx: &LeaderContext, max: usize) -> ForwardDrain {
        let expired = self.expire(ctx.current_block_height);
        let decision = self.forward_decision(ctx);
        let txs = match decision {
            ForwardDecision::Forward { .. } => self.drain_batch(max),
            _ => Vec::new(),
        };
        ForwardDrain {
            decision,
            txs,
            expired,
        }
    }

    /// [`TpuQueue::drain_for_forward`] with the self-identity guard
    /// of [`decide_forward_checked`]: never drains transactions to
    /// forward to this node's own peer id.
    pub fn drain_for_forward_checked(
        &mut self,
        ctx: &LeaderContext,
        max: usize,
        own_peer_id: [u8; 32],
    ) -> ForwardDrain {
        let expired = self.expire(ctx.current_block_height);
        let decision = match self.peek_next() {
            None => ForwardDecision::Hold {
                reason: HoldReason::QueueEmpty,
            },
            Some(head) => decide_forward_checked(
                self.config.max_forward_slots_ahead,
                ctx,
                head.last_valid_block_height,
                own_peer_id,
            ),
        };
        let txs = match decision {
            ForwardDecision::Forward { .. } => self.drain_batch(max),
            _ => Vec::new(),
        };
        ForwardDrain {
            decision,
            txs,
            expired,
        }
    }
}

// ---------------------------------------------------------------------------
// QUIC TPU connection admission gate (model; see module docs).
//
// The transport this models: a client opens a QUIC connection to the
// TPU endpoint, authenticates with a client certificate whose public
// key is the peer id, and sends one serialized transaction per client
// unidirectional stream. Stake-weighted QoS sizes both the connection
// table (reserved slots) and the raw packet buckets by the peer's
// share of total stake. None of that transport exists here: the
// caller reports connection/stream/packet events plus the
// authenticated peer id and stake share from its canonical stake
// table, and this gate decides admission. A caller that lets a peer
// self-report its stake, or that feeds packets to `TpuQueue` without
// this gate, gets none of these bounds.
// ---------------------------------------------------------------------------

/// Honest scope label for anything built on the admission gate.
pub const QUIC_TPU_ADMISSION_LABEL: &str = "QUIC TPU admission model only: bounded \
    half-open/authenticated connection table, per-IP and per-peer caps, churn \
    bucket, staked-reserve slots, stream rules, raw packet buckets charged \
    before wire validation; no socket, no QUIC handshake/TLS, peer identity \
    and stake share are caller-supplied proof burdens, nothing received or sent";

/// Hard cap on tracked QUIC TPU connections (half-open + authenticated).
pub const HARD_MAX_QUIC_TPU_CONNECTIONS: usize = 16_384;
/// Hard cap on concurrent streams on one connection.
pub const HARD_MAX_QUIC_TPU_STREAMS_PER_CONNECTION: usize = 1_024;
/// Hard cap on IPs tracked by the connection-churn bucket table.
pub const HARD_MAX_QUIC_TPU_TRACKED_IPS: usize = 16_384;
/// Largest QUIC stream id (2^62 - 1, RFC 9000 s16 variable-length
/// integer ceiling). Duplicated from `canonical_net` so this file
/// keeps compiling standalone via `#[path]` inclusion.
pub const QUIC_TPU_MAX_STREAM_ID: u64 = (1u64 << 62) - 1;
/// Longest configurable handshake deadline. A half-open connection
/// that has not authenticated by then is expired; packet/stream
/// activity never extends it (slowloris bound).
pub const MAX_QUIC_TPU_HANDSHAKE_TIMEOUT_MS: u64 = 60_000;
/// Longest configurable authenticated idle timeout.
pub const MAX_QUIC_TPU_IDLE_TIMEOUT_MS: u64 = 3_600_000;
/// Idle time after which a churn-table IP entry may be evicted to
/// track a new IP when the churn table is full.
pub const QUIC_TPU_CHURN_IDLE_EVICT_MS: u64 = 60_000;

/// Bounds for [`QuicTpuAdmission`]. Every field is validated against
/// hard caps; a policy that would silently blackhole or unbound a
/// class is rejected at construction, not discovered under load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicTpuAdmissionConfig {
    /// Total connections tracked at once (half-open + authenticated).
    pub max_connections: usize,
    /// Half-open (unauthenticated) quota. Small on purpose: a
    /// handshake flood can hold at most this many slots, and only
    /// until each handshake deadline.
    pub max_unauthenticated: usize,
    /// Connection slots only a peer authenticating with a non-zero
    /// stake share may hold. Unauthenticated and unstaked
    /// connections together never exceed
    /// `max_connections - staked_reserve_connections`, so unstaked
    /// Sybils cannot fill the table and lock staked peers out. A
    /// half-open connection may *borrow* a reserve slot only when
    /// the non-reserve space is full, and is then preemptable by
    /// the next connection attempt (see
    /// [`QuicTpuAdmission::begin_connection`]).
    pub staked_reserve_connections: usize,
    /// Connections (any class) from one remote IP at once.
    pub max_connections_per_ip: usize,
    /// Authenticated connections for one peer id at once. Bounds
    /// how far one identity can multiply its per-connection raw
    /// bucket; the per-peer raw bucket and the queue's per-source
    /// bucket are shared across all of them regardless.
    pub max_connections_per_peer: usize,
    /// Concurrent open streams per connection.
    pub max_streams_per_connection: usize,
    /// IPs tracked by the churn table at once.
    pub max_tracked_ips: usize,
    /// New-connection churn bucket per IP (burst, then refill).
    /// Charged for every connection attempt from a tracked IP,
    /// admitted or not, so connect/preempt cycling is bounded.
    pub churn_burst: u64,
    pub churn_rate_per_sec: u64,
    /// Global raw packet bucket: every stream-open and packet
    /// attempt on a known connection charges it, valid or not.
    /// Unstaked/unauthenticated ingress may not spend its last
    /// quarter ([`STAKED_GLOBAL_RESERVE_BPS`]).
    pub global_raw_burst: u64,
    pub global_raw_rate_per_sec: u64,
    /// Per-connection and per-peer raw packet allowance by stake
    /// share (unstaked floor + capped share of the staked pool).
    /// An unstaked floor burst of 0 is a deliberate staked-only
    /// policy: unauthenticated packets then always raw-limit.
    pub raw_qos: StakeQosConfig,
    /// Deadline for a half-open connection to authenticate.
    pub handshake_timeout_ms: u64,
    /// Idle deadline for an authenticated connection; only charged
    /// stream/packet activity refreshes it.
    pub idle_timeout_ms: u64,
}

impl Default for QuicTpuAdmissionConfig {
    fn default() -> Self {
        QuicTpuAdmissionConfig {
            max_connections: 2_048,
            max_unauthenticated: 256,
            staked_reserve_connections: 512,
            max_connections_per_ip: 32,
            max_connections_per_peer: 8,
            max_streams_per_connection: 128,
            max_tracked_ips: 4_096,
            churn_burst: 20,
            churn_rate_per_sec: 5,
            global_raw_burst: 50_000,
            global_raw_rate_per_sec: 50_000,
            raw_qos: StakeQosConfig {
                unstaked_burst: 100,
                unstaked_rate_per_sec: 100,
                staked_pool_burst: 20_000,
                staked_pool_rate_per_sec: 20_000,
                max_share_bps: 2_500,
            },
            handshake_timeout_ms: 10_000,
            idle_timeout_ms: 120_000,
        }
    }
}

impl QuicTpuAdmissionConfig {
    pub fn validate(&self) -> Result<(), TpuConfigError> {
        if self.max_connections == 0 || self.max_connections > HARD_MAX_QUIC_TPU_CONNECTIONS {
            return Err(TpuConfigError("max_connections out of bounds"));
        }
        if self.max_unauthenticated == 0 || self.max_unauthenticated > self.max_connections {
            return Err(TpuConfigError("max_unauthenticated out of bounds"));
        }
        // At least one non-reserve slot must exist, or no half-open
        // connection could ever begin to prove its stake.
        if self.staked_reserve_connections >= self.max_connections {
            return Err(TpuConfigError("staked_reserve_connections out of bounds"));
        }
        if self.max_connections_per_ip == 0 || self.max_connections_per_ip > self.max_connections {
            return Err(TpuConfigError("max_connections_per_ip out of bounds"));
        }
        if self.max_connections_per_peer == 0
            || self.max_connections_per_peer > self.max_connections
        {
            return Err(TpuConfigError("max_connections_per_peer out of bounds"));
        }
        if self.max_streams_per_connection == 0
            || self.max_streams_per_connection > HARD_MAX_QUIC_TPU_STREAMS_PER_CONNECTION
        {
            return Err(TpuConfigError("max_streams_per_connection out of bounds"));
        }
        if self.max_tracked_ips == 0 || self.max_tracked_ips > HARD_MAX_QUIC_TPU_TRACKED_IPS {
            return Err(TpuConfigError("max_tracked_ips out of bounds"));
        }
        if self.churn_burst == 0 || self.global_raw_burst == 0 {
            return Err(TpuConfigError("raw/churn bursts must be at least 1"));
        }
        if self.churn_burst > 1_000_000
            || self.churn_rate_per_sec > 1_000_000
            || self.global_raw_burst > 1_000_000
            || self.global_raw_rate_per_sec > 1_000_000
        {
            return Err(TpuConfigError("raw/churn rate/burst out of bounds"));
        }
        self.raw_qos.validate()?;
        if self.handshake_timeout_ms == 0
            || self.handshake_timeout_ms > MAX_QUIC_TPU_HANDSHAKE_TIMEOUT_MS
        {
            return Err(TpuConfigError("handshake_timeout_ms out of bounds"));
        }
        if self.idle_timeout_ms == 0 || self.idle_timeout_ms > MAX_QUIC_TPU_IDLE_TIMEOUT_MS {
            return Err(TpuConfigError("idle_timeout_ms out of bounds"));
        }
        Ok(())
    }

    /// Slots unauthenticated + unstaked connections may hold in
    /// total (before reserve borrowing by half-open connections).
    fn non_staked_slots(&self) -> usize {
        self.max_connections - self.staked_reserve_connections
    }
}

/// Opaque connection handle issued by
/// [`QuicTpuAdmission::begin_connection`]. Ids are monotonic and
/// never reused, so a stale handle can never alias a later
/// connection from the same peer or IP.
pub type QuicConnectionId = u64;

/// Which raw packet bucket refused a stream-open/packet attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicRawScope {
    Global,
    Peer,
    Connection,
}

/// Why the admission gate refused an event. Every refusal is
/// fail-closed: no slot, stream, or queue entry is created, and
/// raw/churn charges already made stay charged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicAdmissionReject {
    /// Per-IP new-connection churn bucket empty.
    ChurnRateLimited {
        retry_after_ms: Option<u64>,
    },
    /// Churn table full of recently active IPs; a new IP cannot be
    /// tracked, so its connection cannot be admitted unbounded.
    ChurnTableFull,
    PerIpLimit,
    UnauthenticatedQuota,
    ConnectionTableFull,
    UnknownConnection,
    AlreadyAuthenticated,
    NotAuthenticated,
    /// The all-zero peer id authenticates nobody.
    ZeroPeerId,
    /// Stake share above 100%; never clamped into an allowance.
    BadStakeShare,
    /// Handshake deadline passed before authentication.
    HandshakeExpired,
    PerPeerLimit,
    /// Stream id is not a client-initiated unidirectional id
    /// (`id % 4 == 2`, RFC 9000 s2.1) or exceeds the varint ceiling.
    BadStreamId,
    /// Stream ids are never reused and, under this gate's stricter
    /// sequential policy, must strictly increase per connection.
    StreamIdReuse,
    StreamLimit,
    /// Packet on a stream that is not open (never opened, already
    /// carried its one transaction, or connection reset it).
    UnknownStream,
    EmptyPacket,
    OversizedPacket {
        len: usize,
        max: usize,
    },
    RawRateLimited {
        scope: QuicRawScope,
        retry_after_ms: Option<u64>,
    },
}

impl fmt::Display for QuicAdmissionReject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuicAdmissionReject::ChurnRateLimited { .. } => {
                write!(f, "connection churn rate limited")
            }
            QuicAdmissionReject::ChurnTableFull => write!(f, "churn table full"),
            QuicAdmissionReject::PerIpLimit => write!(f, "per-IP connection limit"),
            QuicAdmissionReject::UnauthenticatedQuota => {
                write!(f, "unauthenticated connection quota")
            }
            QuicAdmissionReject::ConnectionTableFull => write!(f, "connection table full"),
            QuicAdmissionReject::UnknownConnection => write!(f, "unknown connection"),
            QuicAdmissionReject::AlreadyAuthenticated => write!(f, "already authenticated"),
            QuicAdmissionReject::NotAuthenticated => write!(f, "not authenticated"),
            QuicAdmissionReject::ZeroPeerId => write!(f, "zero peer id"),
            QuicAdmissionReject::BadStakeShare => write!(f, "stake share above 100%"),
            QuicAdmissionReject::HandshakeExpired => write!(f, "handshake deadline passed"),
            QuicAdmissionReject::PerPeerLimit => write!(f, "per-peer connection limit"),
            QuicAdmissionReject::BadStreamId => write!(f, "invalid stream id"),
            QuicAdmissionReject::StreamIdReuse => write!(f, "stream id reuse"),
            QuicAdmissionReject::StreamLimit => write!(f, "stream concurrency limit"),
            QuicAdmissionReject::UnknownStream => write!(f, "unknown stream"),
            QuicAdmissionReject::EmptyPacket => write!(f, "empty packet"),
            QuicAdmissionReject::OversizedPacket { len, max } => {
                write!(f, "packet is {len} bytes, over the {max}-byte limit")
            }
            QuicAdmissionReject::RawRateLimited { scope, .. } => {
                write!(f, "raw packet rate limited ({scope:?})")
            }
        }
    }
}

impl std::error::Error for QuicAdmissionReject {}

/// Result of one packet attempt through the gate. `Queued` carries
/// the queue's own outcome (accepted, duplicate, rate-limited,
/// invalid wire, ...): reaching the queue at all means the raw
/// buckets were charged and the stream was consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicPacketOutcome {
    Queued(IngestOutcome),
    Rejected(QuicAdmissionReject),
}

/// Result of a stake-table refresh for one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicStakeUpdate {
    Updated,
    /// The peer lost its stake while every non-reserve slot was
    /// taken, so the connection was closed rather than left
    /// holding a reserve slot on stale stake. The peer may
    /// reconnect and compete for a non-reserve slot.
    ClosedUnstakedQuota,
}

/// Saturating admission-gate counters. Packet accounting:
/// `packet_attempts == packets_queued + packets_rejected`, where
/// `packets_queued` counts attempts handed to the queue whatever
/// the queue then decided.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuicAdmissionMetrics {
    pub connection_attempts: u64,
    pub connections_begun: u64,
    pub connections_rejected: u64,
    pub connections_authenticated: u64,
    pub connections_preempted: u64,
    pub connections_expired: u64,
    pub connections_closed: u64,
    pub churn_rate_limited: u64,
    pub stream_attempts: u64,
    pub streams_opened: u64,
    pub streams_rejected: u64,
    pub packet_attempts: u64,
    pub packets_queued: u64,
    pub packets_rejected: u64,
    pub raw_rate_limited: u64,
    pub clock_clamped: u64,
}

#[derive(Debug, Clone)]
struct QuicConnection {
    remote: IpAddr,
    /// `None` while half-open. The stake share is meaningful only
    /// once authenticated; before that the connection is unstaked
    /// class whatever it claims.
    peer_id: Option<[u8; 32]>,
    stake_bps: u32,
    created_ms: u64,
    last_seen_ms: u64,
    /// Handshake deadline while half-open (never extended by
    /// activity), idle deadline once authenticated (refreshed only
    /// by charged activity).
    deadline_ms: u64,
    raw_bucket: TokenBucket,
    open_streams: BTreeSet<u64>,
    highest_stream_id: Option<u64>,
}

impl QuicConnection {
    fn is_staked(&self) -> bool {
        self.peer_id.is_some() && self.stake_bps > 0
    }
}

#[derive(Debug, Clone, Copy)]
struct ChurnState {
    bucket: TokenBucket,
    last_seen_ms: u64,
}

/// Bounded QUIC TPU connection/stream/raw-packet admission gate in
/// front of [`TpuQueue`]. See module docs for scope. Every
/// collection is capped by [`QuicTpuAdmissionConfig`] hard caps,
/// every rejection path is logarithmic in table size (expiry and
/// preemption victims come from ordered indexes, never scans), and
/// no input can panic this gate.
///
/// Clock discipline matches the queue: caller-supplied logical
/// milliseconds, clamped monotonic and to at most
/// [`MAX_CLOCK_ADVANCE_MS`] past the last committed time, committed
/// only by state-advancing successes (connection begun,
/// authenticated, stake updated, charged stream/packet, explicit
/// expire/close). A future-dated rejected attempt therefore mints
/// no raw refill and expires nobody; repeated *successful* events
/// still advance effective time one capped step each, the same
/// bounded residual the queue documents. The clock must be the
/// coordinator's own monotonic clock, never peer-supplied.
pub struct QuicTpuAdmission {
    config: QuicTpuAdmissionConfig,
    connections: BTreeMap<QuicConnectionId, QuicConnection>,
    /// `(deadline_ms, id)` expiry index. Invariant: exactly the
    /// live connections, keyed by their current deadline.
    by_deadline: BTreeSet<(u64, QuicConnectionId)>,
    /// `(last_seen_ms, id)` for half-open connections only: the
    /// preemption victim pool. Authenticated connections are never
    /// preempted. Invariant: exactly the `peer_id.is_none()` set.
    unauthenticated_by_last_seen: BTreeSet<(u64, QuicConnectionId)>,
    per_ip_counts: BTreeMap<IpAddr, usize>,
    per_peer_counts: BTreeMap<[u8; 32], usize>,
    /// Raw bucket shared by all connections of one peer, so
    /// multiplying connections does not multiply raw allowance.
    /// Removed when the peer's last connection goes away; a
    /// reconnect then starts with a fresh raw burst, bounded by
    /// the churn bucket, the per-peer cap, and the queue's
    /// persistent per-source bucket.
    peer_raw_buckets: BTreeMap<[u8; 32], TokenBucket>,
    churn: BTreeMap<IpAddr, ChurnState>,
    /// `(last_seen_ms, ip)` churn eviction index.
    churn_by_last_seen: BTreeSet<(u64, IpAddr)>,
    global_raw_bucket: TokenBucket,
    unauthenticated_count: usize,
    unstaked_count: usize,
    staked_count: usize,
    next_connection_id: u64,
    last_now_ms: u64,
    clock_initialized: bool,
    metrics: QuicAdmissionMetrics,
}

impl QuicTpuAdmission {
    pub fn new(config: QuicTpuAdmissionConfig) -> Result<Self, TpuConfigError> {
        config.validate()?;
        Ok(QuicTpuAdmission {
            global_raw_bucket: TokenBucket::new(
                config.global_raw_burst,
                config.global_raw_rate_per_sec,
                0,
            ),
            config,
            connections: BTreeMap::new(),
            by_deadline: BTreeSet::new(),
            unauthenticated_by_last_seen: BTreeSet::new(),
            per_ip_counts: BTreeMap::new(),
            per_peer_counts: BTreeMap::new(),
            peer_raw_buckets: BTreeMap::new(),
            churn: BTreeMap::new(),
            churn_by_last_seen: BTreeSet::new(),
            unauthenticated_count: 0,
            unstaked_count: 0,
            staked_count: 0,
            next_connection_id: 1,
            last_now_ms: 0,
            clock_initialized: false,
            metrics: QuicAdmissionMetrics::default(),
        })
    }

    pub fn config(&self) -> QuicTpuAdmissionConfig {
        self.config
    }

    pub fn metrics(&self) -> QuicAdmissionMetrics {
        self.metrics
    }

    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    pub fn unauthenticated_count(&self) -> usize {
        self.unauthenticated_count
    }

    pub fn unstaked_count(&self) -> usize {
        self.unstaked_count
    }

    pub fn staked_count(&self) -> usize {
        self.staked_count
    }

    pub fn tracked_ips(&self) -> usize {
        self.churn.len()
    }

    fn peek_effective_now(&mut self, now_ms: u64) -> u64 {
        if !self.clock_initialized {
            return now_ms;
        }
        let effective = now_ms.clamp(
            self.last_now_ms,
            self.last_now_ms.saturating_add(MAX_CLOCK_ADVANCE_MS),
        );
        if effective != now_ms {
            inc(&mut self.metrics.clock_clamped);
        }
        effective
    }

    fn commit_effective_now(&mut self, effective_ms: u64) {
        self.clock_initialized = true;
        self.last_now_ms = self.last_now_ms.max(effective_ms);
    }

    /// Remove one connection and every index/count entry it holds.
    /// The single exit path for close, expiry, preemption, and
    /// quota closure, so the indexes cannot drift apart.
    fn remove_connection(&mut self, id: QuicConnectionId) -> Option<QuicConnection> {
        let conn = self.connections.remove(&id)?;
        self.by_deadline.remove(&(conn.deadline_ms, id));
        match conn.peer_id {
            None => {
                self.unauthenticated_by_last_seen
                    .remove(&(conn.last_seen_ms, id));
                self.unauthenticated_count = self.unauthenticated_count.saturating_sub(1);
            }
            Some(peer_id) => {
                if conn.stake_bps > 0 {
                    self.staked_count = self.staked_count.saturating_sub(1);
                } else {
                    self.unstaked_count = self.unstaked_count.saturating_sub(1);
                }
                let peer_gone = match self.per_peer_counts.get_mut(&peer_id) {
                    Some(count) => {
                        *count = count.saturating_sub(1);
                        *count == 0
                    }
                    None => true,
                };
                if peer_gone {
                    self.per_peer_counts.remove(&peer_id);
                    self.peer_raw_buckets.remove(&peer_id);
                }
            }
        }
        let ip_gone = match self.per_ip_counts.get_mut(&conn.remote) {
            Some(count) => {
                *count = count.saturating_sub(1);
                *count == 0
            }
            None => true,
        };
        if ip_gone {
            self.per_ip_counts.remove(&conn.remote);
        }
        Some(conn)
    }

    /// Expire every connection whose deadline has passed at
    /// `now_ms` (already clamped/committed by the caller). Each
    /// expiry is amortized O(log n) via the deadline index.
    fn expire_due(&mut self, now_ms: u64) -> usize {
        let mut expired = 0usize;
        while let Some(&(deadline_ms, id)) = self.by_deadline.first() {
            if deadline_ms > now_ms {
                break;
            }
            self.by_deadline.remove(&(deadline_ms, id));
            if self.remove_connection(id).is_some() {
                expired += 1;
                inc(&mut self.metrics.connections_expired);
            }
        }
        expired
    }

    /// Explicit coordinator sweep: expire half-open connections
    /// past their handshake deadline and authenticated ones past
    /// their idle deadline. Returns how many expired. Successes
    /// elsewhere also sweep lazily at their committed time.
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let now_ms = self.peek_effective_now(now_ms);
        self.commit_effective_now(now_ms);
        self.expire_due(now_ms)
    }

    /// Charge the per-IP churn bucket for one connection attempt.
    /// A new IP is tracked only if the churn table has room or an
    /// idle entry can be evicted; otherwise the attempt is refused
    /// rather than admitted untracked.
    fn charge_churn(&mut self, remote: IpAddr, now_ms: u64) -> Result<(), QuicAdmissionReject> {
        if let Some(state) = self.churn.get_mut(&remote) {
            self.churn_by_last_seen
                .remove(&(state.last_seen_ms, remote));
            state.last_seen_ms = now_ms;
            self.churn_by_last_seen.insert((now_ms, remote));
            if state.bucket.take(now_ms) {
                return Ok(());
            }
            inc(&mut self.metrics.churn_rate_limited);
            return Err(QuicAdmissionReject::ChurnRateLimited {
                retry_after_ms: state.bucket.retry_after_above_ms(now_ms, 0),
            });
        }
        if self.churn.len() >= self.config.max_tracked_ips {
            // Evict the idlest tracked IP only once it has been
            // idle long enough that its bucket has refilled to
            // burst anyway; evicting an active IP would hand it a
            // fresh churn burst on its next attempt.
            let victim = self.churn_by_last_seen.first().copied();
            match victim {
                Some((last_seen_ms, ip))
                    if now_ms.saturating_sub(last_seen_ms) >= QUIC_TPU_CHURN_IDLE_EVICT_MS =>
                {
                    self.churn_by_last_seen.remove(&(last_seen_ms, ip));
                    self.churn.remove(&ip);
                }
                _ => return Err(QuicAdmissionReject::ChurnTableFull),
            }
        }
        let mut bucket = TokenBucket::new(
            self.config.churn_burst,
            self.config.churn_rate_per_sec,
            now_ms,
        );
        // The first attempt charges the fresh bucket like any other.
        let charged = bucket.take(now_ms);
        debug_assert!(charged, "churn burst validated >= 1");
        self.churn.insert(
            remote,
            ChurnState {
                bucket,
                last_seen_ms: now_ms,
            },
        );
        self.churn_by_last_seen.insert((now_ms, remote));
        Ok(())
    }

    /// Preempt the idlest half-open connection if it has been idle
    /// at least half the handshake timeout. Authenticated
    /// connections — staked or not — are never preempted by an
    /// unauthenticated attempt, and a recently active handshake is
    /// protected by the grace period. Returns whether a slot was
    /// freed.
    fn preempt_idlest_unauthenticated(&mut self, now_ms: u64) -> bool {
        let grace_ms = self.config.handshake_timeout_ms / 2;
        let Some(&(last_seen_ms, victim_id)) = self.unauthenticated_by_last_seen.first() else {
            return false;
        };
        if now_ms.saturating_sub(last_seen_ms) < grace_ms {
            return false;
        }
        self.remove_connection(victim_id);
        inc(&mut self.metrics.connections_preempted);
        true
    }

    /// Begin a half-open connection from `remote`. The connection
    /// holds no identity and may send nothing until
    /// [`QuicTpuAdmission::authenticate`] succeeds before the
    /// handshake deadline.
    ///
    /// Admission order: churn charge, per-IP cap, half-open quota,
    /// then table space. When only staked-reserve slots remain, a
    /// half-open connection may borrow one — stake is unknowable
    /// before authentication, and refusing would lock staked peers
    /// out behind unstaked ones — but a borrowed slot is
    /// preemptable. The same applies to the half-open quota
    /// itself: a quota full of idle squatters must not lock a
    /// staked peer out before it can even begin. So when the
    /// quota or the table is full, the attempt first preempts the
    /// idlest *unauthenticated* connection (never an authenticated
    /// one) provided it has been idle at least half the handshake
    /// timeout — a handshake actively progressing is protected,
    /// an idle squatter is not. Preemption is itself bounded by
    /// the churn bucket, so connect cycling cannot be used to
    /// churn other peers' handshakes at unbounded rate.
    pub fn begin_connection(
        &mut self,
        remote: IpAddr,
        now_ms: u64,
    ) -> Result<QuicConnectionId, QuicAdmissionReject> {
        inc(&mut self.metrics.connection_attempts);
        let now_ms = self.peek_effective_now(now_ms);
        let reject = |gate: &mut Self, reason: QuicAdmissionReject| {
            inc(&mut gate.metrics.connections_rejected);
            reason
        };
        if let Err(reason) = self.charge_churn(remote, now_ms) {
            return Err(reject(self, reason));
        }
        if self.per_ip_counts.get(&remote).copied().unwrap_or(0)
            >= self.config.max_connections_per_ip
        {
            return Err(reject(self, QuicAdmissionReject::PerIpLimit));
        }
        if self.unauthenticated_count >= self.config.max_unauthenticated
            && !self.preempt_idlest_unauthenticated(now_ms)
        {
            return Err(reject(self, QuicAdmissionReject::UnauthenticatedQuota));
        }
        if self.connections.len() >= self.config.max_connections
            && !self.preempt_idlest_unauthenticated(now_ms)
        {
            return Err(reject(self, QuicAdmissionReject::ConnectionTableFull));
        }
        let id = self.next_connection_id;
        self.next_connection_id = self.next_connection_id.saturating_add(1);
        let (burst, rate) = self
            .config
            .raw_qos
            .allowance(0)
            .expect("zero stake share is always valid");
        let deadline_ms = now_ms.saturating_add(self.config.handshake_timeout_ms);
        self.connections.insert(
            id,
            QuicConnection {
                remote,
                peer_id: None,
                stake_bps: 0,
                created_ms: now_ms,
                last_seen_ms: now_ms,
                deadline_ms,
                raw_bucket: TokenBucket::new(burst, rate, now_ms),
                open_streams: BTreeSet::new(),
                highest_stream_id: None,
            },
        );
        self.by_deadline.insert((deadline_ms, id));
        self.unauthenticated_by_last_seen.insert((now_ms, id));
        *self.per_ip_counts.entry(remote).or_insert(0) += 1;
        self.unauthenticated_count += 1;
        self.commit_effective_now(now_ms);
        self.expire_due(now_ms);
        inc(&mut self.metrics.connections_begun);
        Ok(id)
    }

    /// Authenticate a half-open connection as `peer_id` holding
    /// `stake_bps` of total stake, both from the caller's
    /// authenticated transport identity and canonical stake table.
    /// A staked peer may hold a reserve slot; an unstaked peer is
    /// refused (and its half-open slot freed) if every non-reserve
    /// slot is already held by unauthenticated/unstaked
    /// connections, so promotion cannot break the reserve
    /// invariant. Note the half-open connection itself already
    /// counts against the non-reserve space unless it borrowed a
    /// reserve slot, in which case unstaked promotion is exactly
    /// the case refused here.
    pub fn authenticate(
        &mut self,
        id: QuicConnectionId,
        peer_id: [u8; 32],
        stake_bps: u32,
        now_ms: u64,
    ) -> Result<(), QuicAdmissionReject> {
        let now_ms = self.peek_effective_now(now_ms);
        if peer_id == [0u8; 32] {
            return Err(QuicAdmissionReject::ZeroPeerId);
        }
        if stake_bps > MAX_STAKE_BPS {
            return Err(QuicAdmissionReject::BadStakeShare);
        }
        let conn = match self.connections.get(&id) {
            Some(conn) => conn,
            None => return Err(QuicAdmissionReject::UnknownConnection),
        };
        if conn.peer_id.is_some() {
            return Err(QuicAdmissionReject::AlreadyAuthenticated);
        }
        if now_ms >= conn.deadline_ms {
            self.remove_connection(id);
            inc(&mut self.metrics.connections_expired);
            return Err(QuicAdmissionReject::HandshakeExpired);
        }
        if self.per_peer_counts.get(&peer_id).copied().unwrap_or(0)
            >= self.config.max_connections_per_peer
        {
            return Err(QuicAdmissionReject::PerPeerLimit);
        }
        if stake_bps == 0 {
            // After promotion this connection is unstaked class;
            // the non-staked total (unauthenticated + unstaked,
            // including this connection either way) must fit the
            // non-reserve space.
            let non_staked = self.unauthenticated_count + self.unstaked_count;
            if non_staked > self.config.non_staked_slots() {
                self.remove_connection(id);
                inc(&mut self.metrics.connections_closed);
                return Err(QuicAdmissionReject::ConnectionTableFull);
            }
        }
        let (burst, rate) = self
            .config
            .raw_qos
            .allowance(stake_bps)
            .expect("stake share validated above");
        let conn = self.connections.get_mut(&id).expect("checked above");
        self.by_deadline.remove(&(conn.deadline_ms, id));
        self.unauthenticated_by_last_seen
            .remove(&(conn.last_seen_ms, id));
        conn.peer_id = Some(peer_id);
        conn.stake_bps = stake_bps;
        conn.last_seen_ms = now_ms;
        conn.deadline_ms = now_ms.saturating_add(self.config.idle_timeout_ms);
        // Authentication establishes the connection's raw
        // allowance at its stake-sized burst: half-open charges
        // were for refused attempts and do not cap an authenticated
        // staked peer at the unstaked floor. Reminting by reconnect
        // cycling is bounded by the churn bucket, the per-peer
        // cap, the shared per-peer raw bucket (which is resized,
        // never reset, below), and the queue's persistent
        // per-source bucket. Stake *updates* after authentication
        // only resize and mint nothing.
        conn.raw_bucket = TokenBucket::new(burst, rate, now_ms);
        let deadline_ms = conn.deadline_ms;
        self.by_deadline.insert((deadline_ms, id));
        self.unauthenticated_count = self.unauthenticated_count.saturating_sub(1);
        if stake_bps > 0 {
            self.staked_count += 1;
        } else {
            self.unstaked_count += 1;
        }
        *self.per_peer_counts.entry(peer_id).or_insert(0) += 1;
        self.peer_raw_buckets
            .entry(peer_id)
            .or_insert_with(|| TokenBucket::new(burst, rate, now_ms))
            .set_allowance(burst, rate, now_ms);
        self.commit_effective_now(now_ms);
        self.expire_due(now_ms);
        inc(&mut self.metrics.connections_authenticated);
        Ok(())
    }

    /// Whether `id` is a live connection at `now_ms`. A connection
    /// at/past its deadline is expired on the spot and reported
    /// not live, so charged activity can never refresh (resurrect)
    /// a connection whose handshake/idle deadline has passed.
    fn live_connection(&mut self, id: QuicConnectionId, now_ms: u64) -> bool {
        match self.connections.get(&id) {
            None => false,
            Some(conn) if now_ms >= conn.deadline_ms => {
                self.remove_connection(id);
                inc(&mut self.metrics.connections_expired);
                false
            }
            Some(_) => true,
        }
    }

    /// Refresh one authenticated connection's stake share from the
    /// caller's stake table. A downgrade caps its raw buckets
    /// immediately; an upgrade refills faster but mints no instant
    /// burst. Losing stake entirely while the non-reserve space is
    /// full closes the connection (see [`QuicStakeUpdate`]).
    pub fn update_stake(
        &mut self,
        id: QuicConnectionId,
        stake_bps: u32,
        now_ms: u64,
    ) -> Result<QuicStakeUpdate, QuicAdmissionReject> {
        let now_ms = self.peek_effective_now(now_ms);
        if stake_bps > MAX_STAKE_BPS {
            return Err(QuicAdmissionReject::BadStakeShare);
        }
        if !self.live_connection(id, now_ms) {
            return Err(QuicAdmissionReject::UnknownConnection);
        }
        let conn = self.connections.get(&id).expect("live checked above");
        let peer_id = match conn.peer_id {
            Some(peer_id) => peer_id,
            None => return Err(QuicAdmissionReject::NotAuthenticated),
        };
        let was_staked = conn.stake_bps > 0;
        if was_staked && stake_bps == 0 {
            let non_staked_after = self.unauthenticated_count + self.unstaked_count + 1;
            if non_staked_after > self.config.non_staked_slots() {
                self.remove_connection(id);
                inc(&mut self.metrics.connections_closed);
                self.commit_effective_now(now_ms);
                return Ok(QuicStakeUpdate::ClosedUnstakedQuota);
            }
        }
        let (burst, rate) = self
            .config
            .raw_qos
            .allowance(stake_bps)
            .expect("stake share validated above");
        let conn = self.connections.get_mut(&id).expect("checked above");
        conn.stake_bps = stake_bps;
        conn.raw_bucket.set_allowance(burst, rate, now_ms);
        if let Some(bucket) = self.peer_raw_buckets.get_mut(&peer_id) {
            bucket.set_allowance(burst, rate, now_ms);
        }
        match (was_staked, stake_bps > 0) {
            (true, false) => {
                self.staked_count = self.staked_count.saturating_sub(1);
                self.unstaked_count += 1;
            }
            (false, true) => {
                self.unstaked_count = self.unstaked_count.saturating_sub(1);
                self.staked_count += 1;
            }
            _ => {}
        }
        self.commit_effective_now(now_ms);
        Ok(QuicStakeUpdate::Updated)
    }

    /// Close a connection (peer disconnect, transport error, or
    /// local policy), freeing its slot, streams, and quotas.
    /// Returns whether the connection existed. Closing is a
    /// coordinator action and commits the clock.
    pub fn close_connection(&mut self, id: QuicConnectionId, now_ms: u64) -> bool {
        let now_ms = self.peek_effective_now(now_ms);
        self.commit_effective_now(now_ms);
        let existed = self.remove_connection(id).is_some();
        if existed {
            inc(&mut self.metrics.connections_closed);
        }
        self.expire_due(now_ms);
        existed
    }

    /// Whether this connection exists and has authenticated.
    pub fn is_authenticated(&self, id: QuicConnectionId) -> bool {
        self.connections
            .get(&id)
            .is_some_and(|conn| conn.peer_id.is_some())
    }

    /// Open streams on this connection, if it exists.
    pub fn open_stream_count(&self, id: QuicConnectionId) -> Option<usize> {
        self.connections
            .get(&id)
            .map(|conn| conn.open_streams.len())
    }

    /// Refresh activity indexes after a *charged* stream/packet
    /// attempt. Authenticated idle deadline moves; the half-open
    /// handshake deadline never does.
    fn refresh_activity(&mut self, id: QuicConnectionId, now_ms: u64) {
        let Some(conn) = self.connections.get_mut(&id) else {
            return;
        };
        if conn.peer_id.is_none() {
            self.unauthenticated_by_last_seen
                .remove(&(conn.last_seen_ms, id));
            conn.last_seen_ms = now_ms;
            self.unauthenticated_by_last_seen.insert((now_ms, id));
        } else {
            self.by_deadline.remove(&(conn.deadline_ms, id));
            conn.last_seen_ms = now_ms;
            conn.deadline_ms = now_ms.saturating_add(self.config.idle_timeout_ms);
            let deadline_ms = conn.deadline_ms;
            self.by_deadline.insert((deadline_ms, id));
        }
    }

    /// Charge one raw token against global, per-peer (when
    /// authenticated), and per-connection buckets. All buckets
    /// must pass before any is charged, so a refusal by one scope
    /// never spends another scope's allowance. Unstaked and
    /// unauthenticated attempts may not spend the staked reserve
    /// quarter of the global bucket.
    fn charge_raw(&mut self, id: QuicConnectionId, now_ms: u64) -> Result<(), QuicAdmissionReject> {
        let conn = self
            .connections
            .get(&id)
            .expect("caller checked connection exists");
        let staked = conn.is_staked();
        let peer_id = conn.peer_id;
        let reserve_milli = if staked {
            0
        } else {
            self.global_raw_bucket.unstaked_reserve_milli()
        };
        let mut refuse = |scope: QuicRawScope, retry_after_ms: Option<u64>| {
            inc(&mut self.metrics.raw_rate_limited);
            QuicAdmissionReject::RawRateLimited {
                scope,
                retry_after_ms,
            }
        };
        if !self
            .global_raw_bucket
            .available_above(now_ms, reserve_milli)
        {
            let retry = self
                .global_raw_bucket
                .retry_after_above_ms(now_ms, reserve_milli);
            return Err(refuse(QuicRawScope::Global, retry));
        }
        if let Some(peer_id) = peer_id {
            match self.peer_raw_buckets.get(&peer_id) {
                Some(bucket) if bucket.available_above(now_ms, 0) => {}
                Some(bucket) => {
                    let retry = bucket.retry_after_above_ms(now_ms, 0);
                    return Err(refuse(QuicRawScope::Peer, retry));
                }
                // Invariant says the bucket exists; if it somehow
                // does not, fail closed rather than admit unmetered.
                None => return Err(refuse(QuicRawScope::Peer, None)),
            }
        }
        let conn = self.connections.get(&id).expect("checked above");
        if !conn.raw_bucket.available_above(now_ms, 0) {
            let retry = conn.raw_bucket.retry_after_above_ms(now_ms, 0);
            return Err(refuse(QuicRawScope::Connection, retry));
        }
        let took_global = self.global_raw_bucket.take_above(now_ms, reserve_milli);
        debug_assert!(took_global);
        if let Some(peer_id) = peer_id
            && let Some(bucket) = self.peer_raw_buckets.get_mut(&peer_id)
        {
            let took_peer = bucket.take(now_ms);
            debug_assert!(took_peer);
        }
        let conn = self.connections.get_mut(&id).expect("checked above");
        let took_conn = conn.raw_bucket.take(now_ms);
        debug_assert!(took_conn);
        Ok(())
    }

    /// Open one client unidirectional stream on an authenticated
    /// connection. The attempt charges the raw buckets first, so
    /// stream-id probing and open/reset cycling are metered like
    /// packets; a raw-limited attempt consumes no stream id and
    /// may retry the same id after refill. Stream ids must be
    /// client-initiated unidirectional (`id % 4 == 2`) and strictly
    /// increase over the connection's life — stricter than RFC
    /// 9000, which permits gaps and out-of-order first use, and
    /// chosen so reuse detection needs no remembered-id set.
    pub fn open_stream(
        &mut self,
        id: QuicConnectionId,
        stream_id: u64,
        now_ms: u64,
    ) -> Result<(), QuicAdmissionReject> {
        inc(&mut self.metrics.stream_attempts);
        let now_ms = self.peek_effective_now(now_ms);
        if !self.live_connection(id, now_ms) {
            inc(&mut self.metrics.streams_rejected);
            return Err(QuicAdmissionReject::UnknownConnection);
        }
        if let Err(reason) = self.charge_raw(id, now_ms) {
            inc(&mut self.metrics.streams_rejected);
            return Err(reason);
        }
        self.refresh_activity(id, now_ms);
        self.commit_effective_now(now_ms);
        let conn = self.connections.get_mut(&id).expect("checked above");
        let reject = if conn.peer_id.is_none() {
            Some(QuicAdmissionReject::NotAuthenticated)
        } else if stream_id > QUIC_TPU_MAX_STREAM_ID || stream_id % 4 != 2 {
            Some(QuicAdmissionReject::BadStreamId)
        } else if conn
            .highest_stream_id
            .is_some_and(|highest| stream_id <= highest)
        {
            Some(QuicAdmissionReject::StreamIdReuse)
        } else if conn.open_streams.len() >= self.config.max_streams_per_connection {
            Some(QuicAdmissionReject::StreamLimit)
        } else {
            None
        };
        if let Some(reason) = reject {
            inc(&mut self.metrics.streams_rejected);
            self.expire_due(now_ms);
            return Err(reason);
        }
        conn.open_streams.insert(stream_id);
        conn.highest_stream_id = Some(stream_id);
        inc(&mut self.metrics.streams_opened);
        self.expire_due(now_ms);
        Ok(())
    }

    /// Admit one transaction packet arriving on `stream_id` of
    /// connection `id`, handing it to `queue` only after every
    /// gate check passes. Order is the security property:
    ///
    /// 1. Raw buckets charge first — invalid, duplicate,
    ///    oversized, unauthenticated, and bogus-stream packets all
    ///    pay, so none can burn wire-validation or dedup-digest
    ///    CPU at unbounded rate. A raw-limited packet consumes
    ///    neither the stream nor a queue attempt.
    /// 2. Authentication, then stream existence; a charged packet
    ///    consumes its stream whatever happens next (one
    ///    transaction per stream; retry on a fresh stream).
    /// 3. Packet size (`1..=MAX_WIRE_TX_BYTES`) before the queue
    ///    sees a byte.
    /// 4. [`TpuQueue::ingest_staked`] under the peer-id source
    ///    label (hex), shared by all of the peer's connections,
    ///    with the authenticated stake share. Enable stake QoS on
    ///    the queue for stake-sized queue allowances; without it
    ///    the share is validated and legacy source limits apply.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_packet(
        &mut self,
        queue: &mut TpuQueue,
        id: QuicConnectionId,
        stream_id: u64,
        wire: &[u8],
        priority: u64,
        last_valid_block_height: Option<u64>,
        now_ms: u64,
    ) -> QuicPacketOutcome {
        inc(&mut self.metrics.packet_attempts);
        let now_ms = self.peek_effective_now(now_ms);
        if !self.live_connection(id, now_ms) {
            inc(&mut self.metrics.packets_rejected);
            return QuicPacketOutcome::Rejected(QuicAdmissionReject::UnknownConnection);
        }
        if let Err(reason) = self.charge_raw(id, now_ms) {
            inc(&mut self.metrics.packets_rejected);
            return QuicPacketOutcome::Rejected(reason);
        }
        self.refresh_activity(id, now_ms);
        self.commit_effective_now(now_ms);
        let conn = self.connections.get_mut(&id).expect("checked above");
        let peer_id = match conn.peer_id {
            Some(peer_id) => peer_id,
            None => {
                inc(&mut self.metrics.packets_rejected);
                self.expire_due(now_ms);
                return QuicPacketOutcome::Rejected(QuicAdmissionReject::NotAuthenticated);
            }
        };
        if !conn.open_streams.remove(&stream_id) {
            inc(&mut self.metrics.packets_rejected);
            self.expire_due(now_ms);
            return QuicPacketOutcome::Rejected(QuicAdmissionReject::UnknownStream);
        }
        let stake_bps = conn.stake_bps;
        if wire.is_empty() {
            inc(&mut self.metrics.packets_rejected);
            self.expire_due(now_ms);
            return QuicPacketOutcome::Rejected(QuicAdmissionReject::EmptyPacket);
        }
        if wire.len() > MAX_WIRE_TX_BYTES {
            inc(&mut self.metrics.packets_rejected);
            self.expire_due(now_ms);
            return QuicPacketOutcome::Rejected(QuicAdmissionReject::OversizedPacket {
                len: wire.len(),
                max: MAX_WIRE_TX_BYTES,
            });
        }
        let source = peer_source_label(&peer_id);
        let outcome = queue.ingest_staked(
            &source,
            wire,
            priority,
            last_valid_block_height,
            now_ms,
            stake_bps,
        );
        inc(&mut self.metrics.packets_queued);
        self.expire_due(now_ms);
        QuicPacketOutcome::Queued(outcome)
    }
}

/// Queue source label for an authenticated peer: lowercase hex of
/// the peer id (64 printable ASCII bytes, inside the queue's
/// source-id rules). All connections of one peer share it, so the
/// queue's per-source bucket and queued-share cap are per-peer,
/// never per-connection.
fn peer_source_label(peer_id: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut label = String::with_capacity(64);
    for byte in peer_id {
        label.push(HEX[(byte >> 4) as usize] as char);
        label.push(HEX[(byte & 0x0f) as usize] as char);
    }
    label
}
