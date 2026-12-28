//! Canonical-network differential subset: repair protocol
//! grammar, Reed-Solomon FEC recovery, gossip CRDS/contact-info
//! grammar, deshredding, and leader-schedule derivation checks.
//!
//! In simple words: beyond parsing a shred-shaped packet and
//! checking its fingerprint, this covers the *neighbours* of that
//! packet, still on one machine and still contacting nobody:
//! the exact byte shape of a repair request ("send me shred N of
//! slot S"), rebuilding missing shreds from any 32 of a 64-shred
//! group, reading the gossip address-book entries validators
//! exchange, joining consecutive data shreds back into ledger
//! bytes, and checking the inputs of the leader-schedule recipe.
//!
//! # Provenance, exactly (checked 2026-12-16)
//!
//! Every layout below is derived from published Agave crate source
//! text on docs.rs, not from a running client:
//!
//! * Repair: `solana-core` 1.10.39 `serve_repair.rs`
//!   (`RepairProtocol` variant order, `RepairRequestHeader` fields,
//!   signable bytes `payload[..4] || payload[4+64..]`,
//!   `SIGNED_REPAIR_TIME_WINDOW` 10 minutes, orphan cap 10,
//!   ancestor cap 30) and `solana-ledger` shred `Nonce = u32`.
//!   Variants 12-14 (block-id repair) appear only in secondary
//!   protocol-spec material, so they are recognised and rejected
//!   as unpinned, never decoded by guesswork.
//! * Reed-Solomon: Agave uses the `reed-solomon-erasure` crate
//!   (galois_8); its published construction is a systematic
//!   Vandermonde matrix over GF(2^8) with reduction polynomial
//!   0x11d (`build_matrix`: Vandermonde, invert the top square,
//!   multiply). This module re-implements that construction from
//!   the description and pins it with independently computed
//!   known-answer vectors (Python, see tests). It is erasure
//!   coding arithmetic, not cryptography. Byte-identity with a
//!   running Agave leader's coding shreds is still must-prove:
//!   no reference client was run and no real coding shred was
//!   captured.
//! * Gossip CRDS: `solana-gossip` 2.2.1 `crds_data.rs` (variant
//!   order 0..=13, sanitize bounds `MAX_WALLCLOCK = MAX_SLOT =
//!   10^15`), 2.2.3 `legacy_contact_info.rs`, 3.0.8
//!   `crds_value.rs` (signature over bincode `CrdsData`),
//!   `contact_info.rs` (socket tags 0..=13, varint wallclock,
//!   short-vec addrs/sockets/extensions, sanitize-entries rules)
//!   and `tlv.rs` (extension = type u8 + short-vec length +
//!   bytes); `solana-version` 3.1.1 `Version` fields.
//! * Leader schedule: `solana-ledger` 1.8.2
//!   `leader_schedule_utils.rs` (seed = epoch LE in first 8
//!   bytes, rest zero; stakes sorted descending, pubkey
//!   descending on ties, deduped) and `leader_schedule.rs`
//!   (`ChaChaRng::from_seed` + `WeightedIndex`, one draw per
//!   4-slot window). Agave pins `rand` 0.9.5 / `rand_chacha`
//!   0.3.1 for this derivation; neither crate is in this tree
//!   and hand-rolling ChaCha would break the no-custom-crypto
//!   contract, so the draw stream itself is must-prove. The
//!   seed, ordering, and schedule-comparison checks around it
//!   are implemented and tested here.
//!
//! # What this is not
//!
//! Hardening (bounds/auth only, still no live proof):
//! repair slot/index bounds at decode and verify, cheap checks
//! before any signature verification, replay-cache expiry in
//! expiry order, Pong refused by the replay cache, repair
//! response size caps, ancestor-ping verification bound to the
//! expected peer, QUIC-preferred Turbine/repair/TPU endpoint
//! selection under the public-IP policy, CRDS slot-hash and
//! contact-info extension bounds, and a signature-verifying
//! gossip push/pull parse. Adds the feasible-now
//! Turbine/QUIC *framing* subset at the end of this module:
//! RFC 9000 variable-length integers, long/short packet-header
//! grammar, STREAM/DATAGRAM frame grammar (RFC 9000/9221), and
//! a strictly bounded one-shred-per-stream reassembler over
//! already-decrypted plaintext frames. That is framing proof
//! only: no QUIC handshake, TLS, packet protection/decryption,
//! congestion/flow control, Turbine tree/shuffle, socket, peer,
//! or live cluster is implemented or claimed, and byte-identity
//! with Agave's TVU-QUIC sender remains must-prove against a
//! reference client.
//!
//! No external peer, no cluster, no mainnet, no custom
//! consensus. Passing these parsers proves agreement with the
//! cited source text on the tested vectors only. The one socket
//! section is the loopback peer session at the end of this
//! module ([`LoopbackPeerEndpoint`], [`run_loopback_peer_proof`]):
//! two ephemeral `127.0.0.1` UDP endpoints plus the localhost
//! TCP handshake, exercising the gossip/Turbine/QUIC-framing
//! checks above over real loopback datagrams. That is a
//! localhost proof harness, not a live validator: no devnet or
//! mainnet peer is contacted, no vote or block is produced, and
//! QUIC remains framing-only (no handshake/TLS/transport). The
//! complete proven / feasible-now / must-prove list with
//! blockers lives in `docs/ARCHITECTURE.md`.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use crate::consensus_model::{LeaderSchedule, StakeEntry, StakeSnapshot, ValidatorId};
use crate::hash::sha256;
use crate::net_runtime::{
    CODING_SHRED_BYTES, CanonicalShredError, CanonicalShredHeader, CanonicalShredKind,
    DATA_SHRED_BYTES, FEC_CODING_SHREDS, FEC_DATA_SHREDS, MAX_SHREDS_PER_SLOT,
    MAX_UDP_DATAGRAM_BYTES, NodeConfig, NodeRuntime, PeerConnection, parse_canonical_shred,
    validate_canonical_fec_set,
};
use crate::udp_ingest::{ShredAuthVerdict, authenticate_shred_datagram};

/// Label for every result from this module.
pub const CANONICAL_NET_DEEP_LABEL: &str = "canonical-shaped repair/FEC/CRDS/deshred/leader-check model only: \
    layouts per cited Agave crate source text, not proven against a running reference client, no peer contacted";

/// Errors from the canonical-network subset. Every variant is a
/// fail-closed rejection: no partial value is returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalNetError {
    /// Datagram longer than the 1,232-byte UDP ceiling.
    OversizedDatagram(usize),
    /// Input ended before the grammar was satisfied.
    Truncated { needed: usize, available: usize },
    /// Bytes remained after an exact-consumption parse.
    TrailingBytes(usize),
    /// Repair discriminant 0..=6: legacy ContactInfo-carrying
    /// variants. Recognised, deliberately not decoded (the
    /// signed-header variants 7..=11 are the subset).
    UnsupportedLegacyRepairVariant(u32),
    /// Repair discriminant 12..=14: block-id repair variants seen
    /// only in secondary material; unpinned, not decoded.
    UnpinnedRepairVariant(u32),
    /// Repair discriminant outside every known range.
    UnknownRepairVariant(u32),
    /// Exact-length rule for a repair variant violated.
    WrongRepairLength {
        discriminant: u32,
        expected: usize,
        got: usize,
    },
    /// Signed repair request addressed to a different recipient.
    RepairRecipientMismatch,
    /// Signed repair timestamp outside the 10-minute window.
    RepairTimestampSkew { diff_ms: u64 },
    /// Signed repair signature does not verify under the sender.
    RepairSignatureInvalid,
    /// Repair response nonce does not match the outstanding request.
    RepairNonceMismatch { expected: u32, got: u32 },
    /// Repair request field outside its canonical/local bound
    /// (slot, shred index, zero/self identity, zero pong hash).
    /// Distinct from a signature failure: the request is not
    /// merely unauthenticated, it can never be valid here.
    RepairOutOfBounds(&'static str),
    /// Signed repair request refused by the replay cache
    /// (replay, per-sender/global cap, or Pong presented to a
    /// cache that cannot record it).
    RepairReplayRejected(&'static str),
    /// Gossip push/pull discriminant other than 1/2. Distinct
    /// from the repair discriminant errors.
    UnknownGossipVariant(u32),
    /// Ancestor-hashes response carried more than the cap of 30.
    TooManyAncestorHashes(usize),
    /// Ancestor-hashes response failed semantic validation
    /// (empty, non-descending/duplicate slots, zero hash, or
    /// slots above the requested slot).
    InvalidAncestorHashes(&'static str),
    /// FEC input shape wrong (counts, lengths, duplicates).
    InvalidFecShape(&'static str),
    /// Fewer than 32 distinct shreds/shards: recovery impossible
    /// in principle, no bytes returned.
    InsufficientShards { present: usize, needed: usize },
    /// Present shards are not one Reed-Solomon codeword: the
    /// re-encoded parity disagrees with a present shard
    /// (SIMD-0504 "always recover" check).
    FecCodewordMismatch,
    /// CRDS discriminant outside 0..=13.
    UnknownCrdsVariant(u32),
    /// Known CRDS variant outside this grammar subset. The walker
    /// stops here rather than guessing its length.
    UnsupportedCrdsVariant(u32),
    /// CRDS sanitize bound violated (wallclock/slot >= 10^15,
    /// deprecated field nonzero, index out of range, ...).
    CrdsSanitize(&'static str),
    /// ContactInfo sanitize-entries rule violated.
    ContactInfoSanitize(&'static str),
    /// Non-canonical varint/short-vec encoding.
    NonCanonicalVarint,
    /// Varint/short-vec value overflowed its target type.
    VarintOverflow,
    /// Deshredding input is not one consecutive data-shred run.
    InvalidDeshred(&'static str),
    /// A shred header/datagram pair failed round-1 validation.
    Shred(CanonicalShredError),
}

impl fmt::Display for CanonicalNetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CanonicalNetError {}

impl From<CanonicalShredError> for CanonicalNetError {
    fn from(err: CanonicalShredError) -> Self {
        Self::Shred(err)
    }
}

fn read_u32_le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}
fn read_u64_le(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

/// Bounded cursor over one datagram/value. All reads fail closed.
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
    fn exact(&mut self, len: usize) -> Result<&'a [u8], CanonicalNetError> {
        if self.remaining() < len {
            return Err(CanonicalNetError::Truncated {
                needed: len,
                available: self.remaining(),
            });
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, CanonicalNetError> {
        Ok(self.exact(1)?[0])
    }
    fn u16_le(&mut self) -> Result<u16, CanonicalNetError> {
        let b = self.exact(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32_le(&mut self) -> Result<u32, CanonicalNetError> {
        let b = self.exact(4)?;
        Ok(u32::from_le_bytes(b.try_into().expect("4 bytes")))
    }
    fn u64_le(&mut self) -> Result<u64, CanonicalNetError> {
        let b = self.exact(8)?;
        Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }
    fn array32(&mut self) -> Result<[u8; 32], CanonicalNetError> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.exact(32)?);
        Ok(out)
    }
    fn array64(&mut self) -> Result<[u8; 64], CanonicalNetError> {
        let mut out = [0u8; 64];
        out.copy_from_slice(self.exact(64)?);
        Ok(out)
    }
    /// Unsigned LEB128 varint (`solana-serde-varint`), canonical
    /// shortest form only, bounded to `max_bytes` for the target.
    fn varint(&mut self, max_bytes: usize) -> Result<u64, CanonicalNetError> {
        let mut value: u64 = 0;
        for group in 0..max_bytes {
            let byte = self.u8()?;
            let low = u64::from(byte & 0x7f);
            // Bits that would fall outside the target type.
            if group == max_bytes - 1 && max_bytes < 10 {
                let allowed_bits = match max_bytes {
                    3 => 2, // u16: 7+7+2
                    5 => 4, // u32: 7*4+4
                    _ => 7,
                };
                if low >= (1u64 << allowed_bits) {
                    return Err(CanonicalNetError::VarintOverflow);
                }
            }
            if group == 9 && low > 1 {
                return Err(CanonicalNetError::VarintOverflow);
            }
            value |= low << (7 * group);
            if byte & 0x80 == 0 {
                if group > 0 && low == 0 {
                    return Err(CanonicalNetError::NonCanonicalVarint);
                }
                return Ok(value);
            }
        }
        Err(CanonicalNetError::VarintOverflow)
    }
    fn varint_u16(&mut self) -> Result<u16, CanonicalNetError> {
        Ok(self.varint(3)? as u16)
    }
    fn varint_u64(&mut self) -> Result<u64, CanonicalNetError> {
        self.varint(10)
    }
    /// Compact-u16 short-vec length (`solana-short-vec`), same
    /// canonical rules as the transaction wire format.
    fn short_vec_len(&mut self) -> Result<usize, CanonicalNetError> {
        Ok(self.varint_u16()? as usize)
    }
    fn finish(&self) -> Result<(), CanonicalNetError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(CanonicalNetError::TrailingBytes(self.remaining()))
        }
    }
}

// ---------------------------------------------------------------------
// Repair protocol (signed-header subset, discriminants 7..=11)
// ---------------------------------------------------------------------

/// Repair ping token size (`REPAIR_PING_TOKEN_SIZE = HASH_BYTES`).
pub const REPAIR_PING_TOKEN_BYTES: usize = 32;
/// Signed repair requests are accepted within this timestamp
/// window (`SIGNED_REPAIR_TIME_WINDOW`, 10 minutes, milliseconds;
/// a difference strictly greater than this is rejected).
pub const SIGNED_REPAIR_TIME_WINDOW_MS: u64 = 600_000;
/// Orphan repair response cap (`MAX_ORPHAN_REPAIR_RESPONSES`).
/// Agave's expected-response count is cap + 1 (`run_orphan` uses
/// `<=`); both numbers are stated, neither is hidden.
pub const MAX_ORPHAN_REPAIR_RESPONSES: usize = 10;
/// Ancestor-hashes response cap (`MAX_ANCESTOR_RESPONSES`,
/// static-asserted 30 in Agave source).
pub const MAX_ANCESTOR_RESPONSES: usize = 30;
/// Serialized signed repair header: signature 64 + sender 32 +
/// recipient 32 + timestamp 8 + nonce 4.
pub const REPAIR_HEADER_BYTES: usize = 140;
/// Exclusive slot bound for repair requests: the CRDS sanitize
/// `MAX_SLOT` (10^15). A repair request at or above it names a
/// slot this model can never hold, so decode and verify both
/// fail closed instead of queueing work for it. This is a
/// local bound from the cited sanitize rule, not a claim that
/// Agave's repair handler checks the same constant.
pub const REPAIR_SLOT_EXCLUSIVE_MAX: u64 = CRDS_MAX_WALLCLOCK;
/// Exclusive shred-index bound for repair requests
/// (`MAX_SHREDS_PER_SLOT`, 32,768): indices are `0..32_768`.
pub const REPAIR_SHRED_INDEX_EXCLUSIVE_MAX: u64 = MAX_SHREDS_PER_SLOT as u64;

fn check_repair_slot_index(slot: u64, shred_index: Option<u64>) -> Result<(), CanonicalNetError> {
    if slot >= REPAIR_SLOT_EXCLUSIVE_MAX {
        return Err(CanonicalNetError::RepairOutOfBounds(
            "repair slot at or above 10^15",
        ));
    }
    if let Some(index) = shred_index
        && index >= REPAIR_SHRED_INDEX_EXCLUSIVE_MAX
    {
        return Err(CanonicalNetError::RepairOutOfBounds(
            "repair shred index at or above 32768",
        ));
    }
    Ok(())
}

/// Signed repair request header (`RepairRequestHeader`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairRequestHeader {
    pub signature: [u8; 64],
    pub sender: [u8; 32],
    pub recipient: [u8; 32],
    /// Milliseconds since epoch (`solana_sdk::timing::timestamp`).
    pub timestamp_ms: u64,
    pub nonce: u32,
}

/// One repair-protocol message in the signed-header subset.
/// Discriminants are the `RepairProtocol` enum order in Agave
/// source: legacy variants occupy 0..=6, then Pong 7,
/// WindowIndex 8, HighestWindowIndex 9, Orphan 10,
/// AncestorHashes 11.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalRepairRequest {
    /// Answer to a repair ping challenge: `from`, token hash,
    /// signature over the hash (ping-pong grammar).
    Pong {
        from: [u8; 32],
        hash: [u8; 32],
        signature: [u8; 64],
    },
    /// "Send data shred `shred_index` of `slot`."
    WindowIndex {
        header: RepairRequestHeader,
        slot: u64,
        shred_index: u64,
    },
    /// "Send your highest data shred of `slot` at or above
    /// `shred_index` (or the last-in-slot shred)."
    HighestWindowIndex {
        header: RepairRequestHeader,
        slot: u64,
        shred_index: u64,
    },
    /// "Send shreds that connect orphan slot `slot` to ancestry."
    Orphan {
        header: RepairRequestHeader,
        slot: u64,
    },
    /// "Send (slot, hash) ancestor pairs for `slot`."
    AncestorHashes {
        header: RepairRequestHeader,
        slot: u64,
    },
}

impl CanonicalRepairRequest {
    pub fn discriminant(&self) -> u32 {
        match self {
            Self::Pong { .. } => 7,
            Self::WindowIndex { .. } => 8,
            Self::HighestWindowIndex { .. } => 9,
            Self::Orphan { .. } => 10,
            Self::AncestorHashes { .. } => 11,
        }
    }
    /// Exact serialized length for this variant.
    pub fn serialized_len(&self) -> usize {
        match self {
            Self::Pong { .. } => 132,
            Self::WindowIndex { .. } | Self::HighestWindowIndex { .. } => 160,
            Self::Orphan { .. } | Self::AncestorHashes { .. } => 152,
        }
    }
    pub fn header(&self) -> Option<&RepairRequestHeader> {
        match self {
            Self::Pong { .. } => None,
            Self::WindowIndex { header, .. }
            | Self::HighestWindowIndex { header, .. }
            | Self::Orphan { header, .. }
            | Self::AncestorHashes { header, .. } => Some(header),
        }
    }
}

/// Serializes one repair request exactly as bincode would:
/// `u32` LE discriminant, then fields in declaration order.
/// The header signature is copied as given; signing is the
/// caller's job over [`repair_signable_bytes`] of the result
/// (Agave signs after serialization, patching bytes 4..68).
pub fn encode_canonical_repair_request(request: &CanonicalRepairRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(request.serialized_len());
    out.extend_from_slice(&request.discriminant().to_le_bytes());
    match request {
        CanonicalRepairRequest::Pong {
            from,
            hash,
            signature,
        } => {
            out.extend_from_slice(from);
            out.extend_from_slice(hash);
            out.extend_from_slice(signature);
        }
        CanonicalRepairRequest::WindowIndex {
            header,
            slot,
            shred_index,
        }
        | CanonicalRepairRequest::HighestWindowIndex {
            header,
            slot,
            shred_index,
        } => {
            encode_repair_header(&mut out, header);
            out.extend_from_slice(&slot.to_le_bytes());
            out.extend_from_slice(&shred_index.to_le_bytes());
        }
        CanonicalRepairRequest::Orphan { header, slot }
        | CanonicalRepairRequest::AncestorHashes { header, slot } => {
            encode_repair_header(&mut out, header);
            out.extend_from_slice(&slot.to_le_bytes());
        }
    }
    debug_assert_eq!(out.len(), request.serialized_len());
    out
}

fn encode_repair_header(out: &mut Vec<u8>, header: &RepairRequestHeader) {
    out.extend_from_slice(&header.signature);
    out.extend_from_slice(&header.sender);
    out.extend_from_slice(&header.recipient);
    out.extend_from_slice(&header.timestamp_ms.to_le_bytes());
    out.extend_from_slice(&header.nonce.to_le_bytes());
}

/// Parses one repair datagram in the signed-header subset.
/// Exact lengths only; legacy (0..=6), block-id (12..=14), and
/// unknown discriminants are distinct rejections, never guesses.
/// This checks grammar only — call
/// [`verify_canonical_repair_request`] for recipient, timestamp
/// window, and signature.
pub fn decode_canonical_repair_request(
    datagram: &[u8],
) -> Result<CanonicalRepairRequest, CanonicalNetError> {
    if datagram.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(CanonicalNetError::OversizedDatagram(datagram.len()));
    }
    if datagram.len() < 4 {
        return Err(CanonicalNetError::Truncated {
            needed: 4,
            available: datagram.len(),
        });
    }
    let discriminant = read_u32_le(datagram, 0);
    let expected = match discriminant {
        0..=6 => {
            return Err(CanonicalNetError::UnsupportedLegacyRepairVariant(
                discriminant,
            ));
        }
        7 => 132,
        8 | 9 => 160,
        10 | 11 => 152,
        12..=14 => return Err(CanonicalNetError::UnpinnedRepairVariant(discriminant)),
        other => return Err(CanonicalNetError::UnknownRepairVariant(other)),
    };
    if datagram.len() != expected {
        return Err(CanonicalNetError::WrongRepairLength {
            discriminant,
            expected,
            got: datagram.len(),
        });
    }
    if discriminant == 7 {
        let mut from = [0u8; 32];
        from.copy_from_slice(&datagram[4..36]);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&datagram[36..68]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&datagram[68..132]);
        return Ok(CanonicalRepairRequest::Pong {
            from,
            hash,
            signature,
        });
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&datagram[4..68]);
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&datagram[68..100]);
    let mut recipient = [0u8; 32];
    recipient.copy_from_slice(&datagram[100..132]);
    let header = RepairRequestHeader {
        signature,
        sender,
        recipient,
        timestamp_ms: read_u64_le(datagram, 132),
        nonce: read_u32_le(datagram, 140),
    };
    let slot = read_u64_le(datagram, 144);
    // Bounds at decode, not only at verify: an out-of-range
    // request must not reach queueing/matching code that trusts
    // the parsed struct.
    check_repair_slot_index(
        slot,
        matches!(discriminant, 8 | 9).then(|| read_u64_le(datagram, 152)),
    )?;
    Ok(match discriminant {
        8 => CanonicalRepairRequest::WindowIndex {
            header,
            slot,
            shred_index: read_u64_le(datagram, 152),
        },
        9 => CanonicalRepairRequest::HighestWindowIndex {
            header,
            slot,
            shred_index: read_u64_le(datagram, 152),
        },
        10 => CanonicalRepairRequest::Orphan { header, slot },
        _ => CanonicalRepairRequest::AncestorHashes { header, slot },
    })
}

/// Bytes the header signature covers: discriminant plus
/// everything after the signature field
/// (`payload[..4] || payload[4 + 64..]` in Agave source).
/// `None` for Pong (its signature covers the token hash) and for
/// datagrams too short to contain a header.
pub fn repair_signable_bytes(datagram: &[u8]) -> Option<Vec<u8>> {
    // Only exact signed-header repair variants have signable
    // bytes; Pong (7) and non-repair data return None.
    if datagram.len() < 68 {
        return None;
    }
    let expected = match read_u32_le(datagram, 0) {
        8 | 9 => 160,
        10 | 11 => 152,
        _ => return None,
    };
    if datagram.len() != expected {
        return None;
    }
    let mut out = Vec::with_capacity(datagram.len() - 64);
    out.extend_from_slice(&datagram[..4]);
    out.extend_from_slice(&datagram[68..]);
    Some(out)
}

/// Cheap, unauthenticated-field checks for a signed repair
/// request, in fail-fast order: exact-encoding binding,
/// identity bounds, recipient, slot/index bounds, timestamp
/// window. No signature work happens here, so callers (the
/// replay cache) can reject replays and junk before paying for
/// verification. Passing this proves nothing about authenticity.
fn repair_precheck<'a>(
    datagram: &[u8],
    request: &'a CanonicalRepairRequest,
    my_id: &[u8; 32],
    now_ms: u64,
) -> Result<&'a RepairRequestHeader, CanonicalNetError> {
    let header = request
        .header()
        .ok_or(CanonicalNetError::RepairOutOfBounds(
            "pong has no signed header",
        ))?;
    // The datagram must be the exact encoding of the request,
    // or later checks would bless bytes the caller never parsed.
    if encode_canonical_repair_request(request) != datagram {
        return Err(CanonicalNetError::RepairSignatureInvalid);
    }
    if *my_id == [0u8; 32] || header.sender == [0u8; 32] || header.recipient == [0u8; 32] {
        return Err(CanonicalNetError::RepairOutOfBounds("zero repair identity"));
    }
    if header.sender == header.recipient {
        return Err(CanonicalNetError::RepairOutOfBounds(
            "repair request addressed to its sender",
        ));
    }
    if &header.recipient != my_id {
        return Err(CanonicalNetError::RepairRecipientMismatch);
    }
    match request {
        CanonicalRepairRequest::WindowIndex {
            slot, shred_index, ..
        }
        | CanonicalRepairRequest::HighestWindowIndex {
            slot, shred_index, ..
        } => check_repair_slot_index(*slot, Some(*shred_index))?,
        CanonicalRepairRequest::Orphan { slot, .. }
        | CanonicalRepairRequest::AncestorHashes { slot, .. } => {
            check_repair_slot_index(*slot, None)?;
        }
        CanonicalRepairRequest::Pong { .. } => unreachable!("header checked above"),
    }
    let diff_ms = now_ms.abs_diff(header.timestamp_ms);
    if diff_ms > SIGNED_REPAIR_TIME_WINDOW_MS {
        return Err(CanonicalNetError::RepairTimestampSkew { diff_ms });
    }
    Ok(header)
}

/// Full signed-request check mirroring Agave
/// `verify_signed_packet`: recipient must be us, timestamp
/// within 10 minutes of `now_ms` (strictly greater difference
/// rejects), signature verifies under the header sender over
/// [`repair_signable_bytes`]. Slot/index/identity bounds and the
/// exact-encoding binding are checked before the signature.
/// Pong is checked as a ping-pong signature over its token
/// hash; recipient/window do not apply, so a bare Pong is
/// replayable — prefer [`verify_pong_expected`] bound to the
/// outstanding challenge.
pub fn verify_canonical_repair_request(
    datagram: &[u8],
    request: &CanonicalRepairRequest,
    my_id: &[u8; 32],
    now_ms: u64,
) -> Result<(), CanonicalNetError> {
    match request {
        CanonicalRepairRequest::Pong {
            from,
            hash,
            signature,
        } => {
            // Datagram must be exact encoding of this Pong.
            if encode_canonical_repair_request(request) != datagram {
                return Err(CanonicalNetError::RepairSignatureInvalid);
            }
            if *from == [0u8; 32] || *hash == [0u8; 32] {
                return Err(CanonicalNetError::RepairOutOfBounds(
                    "zero pong identity or token hash",
                ));
            }
            if crate::auth::verify_signature(from, signature, hash) {
                Ok(())
            } else {
                Err(CanonicalNetError::RepairSignatureInvalid)
            }
        }
        _ => {
            let header = repair_precheck(datagram, request, my_id, now_ms)?;
            let signable =
                repair_signable_bytes(datagram).ok_or(CanonicalNetError::RepairSignatureInvalid)?;
            if crate::auth::verify_signature(&header.sender, &header.signature, &signable) {
                Ok(())
            } else {
                Err(CanonicalNetError::RepairSignatureInvalid)
            }
        }
    }
}

/// Bounded replay cache for signed repair
/// requests, keyed by (sender, nonce, timestamp). Per-sender
/// quota (one identity cannot fill the cache and deny honest
/// senders), global cap, and amortised expiry via an
/// expiry-ordered index (no full retain scan per verify, and
/// no insertion-order blocking). Expiry stays anchored at
/// `timestamp + window`:
/// expiring earlier would reopen replay of a future-dated
/// request that is still inside its validity window.
#[derive(Debug, Default)]
pub struct RepairReplayCache {
    seen: std::collections::BTreeMap<([u8; 32], u32, u64), u64>,
    sender_counts: std::collections::BTreeMap<[u8; 32], usize>,
    /// Expiry-ordered index into `seen`. A set ordered by
    /// expiry (not insertion order), so a future-dated entry
    /// cannot block purging of expired entries behind it.
    expiry_index: std::collections::BTreeSet<(u64, ([u8; 32], u32, u64))>,
}

/// Hard cap on replay-cache entries across all senders.
pub const MAX_REPAIR_REPLAY_ENTRIES: usize = 65_536;
/// Hard cap on replay-cache entries for one sender identity.
pub const MAX_REPAIR_REPLAY_PER_SENDER: usize = 1_024;

impl RepairReplayCache {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.seen.len()
    }
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
    fn purge_expired(&mut self, now_ms: u64) {
        // Smallest expiry first; each entry is removed at most
        // once, and out-of-order/future-dated timestamps cannot
        // pin expired entries in memory.
        while let Some(&(expiry, key)) = self.expiry_index.iter().next() {
            if now_ms <= expiry {
                break;
            }
            self.expiry_index.remove(&(expiry, key));
            if self.seen.get(&key) == Some(&expiry) {
                self.seen.remove(&key);
                if let Some(count) = self.sender_counts.get_mut(&key.0) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.sender_counts.remove(&key.0);
                    }
                }
            }
        }
    }
    /// Verify and record; a second presentation inside the
    /// window is rejected as a replay. Order matters: cheap
    /// prechecks, then the replay/cap lookup, then signature
    /// verification, then insertion. A captured packet replayed
    /// at volume therefore costs no signature work, while
    /// insertion still happens only after verification, so a
    /// spoofed sender cannot poison the cache. Pong is refused
    /// outright: this cache cannot record it, and silently
    /// accepting it would leave it replayable — use
    /// [`verify_pong_expected`] for the outstanding challenge.
    pub fn verify_and_record(
        &mut self,
        datagram: &[u8],
        request: &CanonicalRepairRequest,
        my_id: &[u8; 32],
        now_ms: u64,
    ) -> Result<(), CanonicalNetError> {
        if request.header().is_none() {
            return Err(CanonicalNetError::RepairReplayRejected(
                "pong is not recordable in the repair replay cache",
            ));
        }
        let header = *repair_precheck(datagram, request, my_id, now_ms)?;
        self.purge_expired(now_ms);
        let key = (header.sender, header.nonce, header.timestamp_ms);
        let sender_count = self.sender_counts.get(&header.sender).copied().unwrap_or(0);
        if self.seen.contains_key(&key) {
            return Err(CanonicalNetError::RepairReplayRejected(
                "signed repair request already recorded",
            ));
        }
        if self.seen.len() >= MAX_REPAIR_REPLAY_ENTRIES {
            return Err(CanonicalNetError::RepairReplayRejected(
                "repair replay cache at global cap",
            ));
        }
        if sender_count >= MAX_REPAIR_REPLAY_PER_SENDER {
            return Err(CanonicalNetError::RepairReplayRejected(
                "repair replay cache at per-sender cap",
            ));
        }
        let signable =
            repair_signable_bytes(datagram).ok_or(CanonicalNetError::RepairSignatureInvalid)?;
        if !crate::auth::verify_signature(&header.sender, &header.signature, &signable) {
            return Err(CanonicalNetError::RepairSignatureInvalid);
        }
        let expiry = header
            .timestamp_ms
            .saturating_add(SIGNED_REPAIR_TIME_WINDOW_MS);
        self.seen.insert(key, expiry);
        *self.sender_counts.entry(header.sender).or_insert(0) += 1;
        self.expiry_index.insert((expiry, key));
        Ok(())
    }
}

/// Pong verification bound to the expected peer and the
/// outstanding ping token hash.
pub fn verify_pong_expected(
    request: &CanonicalRepairRequest,
    expected_from: &[u8; 32],
    expected_hash: &[u8; 32],
) -> Result<(), CanonicalNetError> {
    if *expected_from == [0u8; 32] || *expected_hash == [0u8; 32] {
        return Err(CanonicalNetError::RepairOutOfBounds(
            "zero expected pong identity or token hash",
        ));
    }
    match request {
        CanonicalRepairRequest::Pong {
            from,
            hash,
            signature,
        } if from == expected_from
            && hash == expected_hash
            && crate::auth::verify_signature(from, signature, hash) =>
        {
            Ok(())
        }
        _ => Err(CanonicalNetError::RepairSignatureInvalid),
    }
}

/// Splits a repair *data* response packet into payload and the
/// trailing request nonce (`SIZE_OF_NONCE = 4`). Ping challenges
/// carry no nonce and must not be passed here.
pub fn split_repair_response_nonce(
    packet: &[u8],
    expected_nonce: u32,
) -> Result<&[u8], CanonicalNetError> {
    // One datagram, non-empty payload: a bare nonce answers
    // nothing, and an oversized packet is not a repair response
    // this model will slice or queue.
    if packet.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(CanonicalNetError::OversizedDatagram(packet.len()));
    }
    if packet.len() < 5 {
        return Err(CanonicalNetError::Truncated {
            needed: 5,
            available: packet.len(),
        });
    }
    let got = read_u32_le(packet, packet.len() - 4);
    if got != expected_nonce {
        return Err(CanonicalNetError::RepairNonceMismatch {
            expected: expected_nonce,
            got,
        });
    }
    Ok(&packet[..packet.len() - 4])
}

/// Ancestor-hashes repair response (`AncestorHashesResponse`):
/// discriminant 0 = hashes, 1 = ping challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AncestorHashesResponse {
    Hashes(Vec<(u64, [u8; 32])>),
    /// 128-byte ping (`from[32] || token[32] || signature[64]`),
    /// exactly as carried; verify before answering with Pong.
    Ping([u8; 128]),
}

/// Decodes an ancestor-hashes response packet. Data responses
/// end with the outstanding request nonce; ping challenges are
/// exactly 132 bytes with no nonce. Hash count is capped at
/// [`MAX_ANCESTOR_RESPONSES`] and must consume the packet
/// exactly (before the nonce).
pub fn decode_ancestor_hashes_response(
    packet: &[u8],
    expected_nonce: u32,
) -> Result<AncestorHashesResponse, CanonicalNetError> {
    if packet.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(CanonicalNetError::OversizedDatagram(packet.len()));
    }
    if packet.len() < 4 {
        return Err(CanonicalNetError::Truncated {
            needed: 4,
            available: packet.len(),
        });
    }
    match read_u32_le(packet, 0) {
        1 => {
            if packet.len() != 132 {
                return Err(CanonicalNetError::WrongRepairLength {
                    discriminant: 1,
                    expected: 132,
                    got: packet.len(),
                });
            }
            let mut ping = [0u8; 128];
            ping.copy_from_slice(&packet[4..132]);
            Ok(AncestorHashesResponse::Ping(ping))
        }
        0 => {
            let body = split_repair_response_nonce(packet, expected_nonce)?;
            let mut reader = Reader::new(body);
            reader.u32_le()?;
            let count = reader.u64_le()?;
            if count > MAX_ANCESTOR_RESPONSES as u64 {
                return Err(CanonicalNetError::TooManyAncestorHashes(
                    usize::try_from(count).unwrap_or(usize::MAX),
                ));
            }
            let mut hashes = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let slot = reader.u64_le()?;
                let hash = reader.array32()?;
                hashes.push((slot, hash));
            }
            reader.finish()?;
            // Semantic shape, not just framing: a hash
            // list is non-empty, strictly descending by slot
            // (unique, newest first), and carries no zero hash.
            // Binding to the requested slot/chain is
            // `validate_ancestor_hashes_for_request`.
            if hashes.is_empty()
                || hashes
                    .iter()
                    .any(|(slot, hash)| *slot >= REPAIR_SLOT_EXCLUSIVE_MAX || *hash == [0u8; 32])
                || hashes.windows(2).any(|pair| pair[0].0 <= pair[1].0)
            {
                return Err(CanonicalNetError::InvalidAncestorHashes(
                    "empty, non-descending, duplicate, or zero-hash ancestor list",
                ));
            }
            Ok(AncestorHashesResponse::Hashes(hashes))
        }
        other => Err(CanonicalNetError::UnknownRepairVariant(other)),
    }
}

/// Verifies an ancestor-hashes ping challenge
/// (`from[32] || token[32] || signature[64]`, signature over
/// the token) bound to the peer the request was sent to.
/// Decoding a ping proves framing only; answering an
/// unverified or wrong-peer ping would let any sender harvest
/// a Pong. The token must still be matched against the
/// outstanding challenge by the caller before answering.
pub fn verify_ancestor_ping(
    ping: &[u8; 128],
    expected_from: &[u8; 32],
) -> Result<(), CanonicalNetError> {
    let from: [u8; 32] = ping[..32].try_into().expect("32 bytes");
    let token: [u8; 32] = ping[32..64].try_into().expect("32 bytes");
    let signature: [u8; 64] = ping[64..].try_into().expect("64 bytes");
    if *expected_from == [0u8; 32] || token == [0u8; 32] {
        return Err(CanonicalNetError::RepairOutOfBounds(
            "zero expected ping identity or token",
        ));
    }
    if &from == expected_from && crate::auth::verify_signature(&from, &signature, &token) {
        Ok(())
    } else {
        Err(CanonicalNetError::RepairSignatureInvalid)
    }
}

/// Request-bound validation for an ancestor-hashes
/// response. Callers must run this (with the slot they asked
/// about) before recording any ancestor claim: every returned
/// slot must be at or below the requested slot, the list must
/// be non-empty and strictly descending, and no hash may be
/// zero. Chain relationship to local state (parent links,
/// rooted hash) remains the caller's check against its own
/// blockstore view; this binds the response to the request.
/// A `Ping` response passes here by shape only — it must be
/// authenticated with [`verify_ancestor_ping`] before any
/// Pong is sent.
pub fn validate_ancestor_hashes_for_request(
    response: &AncestorHashesResponse,
    requested_slot: u64,
) -> Result<(), CanonicalNetError> {
    match response {
        AncestorHashesResponse::Ping(_) => Ok(()),
        AncestorHashesResponse::Hashes(hashes) => {
            if hashes.is_empty() {
                return Err(CanonicalNetError::InvalidAncestorHashes("empty hash list"));
            }
            if hashes.len() > MAX_ANCESTOR_RESPONSES {
                return Err(CanonicalNetError::TooManyAncestorHashes(hashes.len()));
            }
            if hashes
                .iter()
                .any(|(slot, hash)| *slot > requested_slot || *hash == [0u8; 32])
            {
                return Err(CanonicalNetError::InvalidAncestorHashes(
                    "slot above requested slot or zero hash",
                ));
            }
            if hashes.windows(2).any(|pair| pair[0].0 <= pair[1].0) {
                return Err(CanonicalNetError::InvalidAncestorHashes(
                    "slots not strictly descending",
                ));
            }
            Ok(())
        }
    }
}

/// Whether a shred answers an outstanding shred-repair request,
/// per Agave `ShredRepairType::verify_response` semantics:
/// exact slot/index for WindowIndex; slot exact and index at or
/// above (or last-in-slot) for HighestWindowIndex; shred slot
/// not above the request for Orphan. AncestorHashes/Pong are
/// not shred requests and never match.
pub fn repair_response_matches(
    request: &CanonicalRepairRequest,
    shred: &CanonicalShredHeader,
) -> bool {
    // Data requests are answered by data shreds only; a
    // coding shred never matches, whatever its index. Orphan
    // matching is stricter than Agave's `verify_response`: only
    // a last-in-slot data shred of a strictly earlier slot can
    // prove ancestry/parentage, so an unrelated old shred does
    // not fulfil an orphan want.
    if shred.kind != CanonicalShredKind::Data {
        return false;
    }
    match request {
        CanonicalRepairRequest::WindowIndex {
            slot, shred_index, ..
        } => shred.slot == *slot && u64::from(shred.index) == *shred_index,
        CanonicalRepairRequest::HighestWindowIndex {
            slot, shred_index, ..
        } => {
            shred.slot == *slot
                && (u64::from(shred.index) >= *shred_index || shred.is_last_in_slot())
        }
        CanonicalRepairRequest::Orphan { slot, .. } => {
            shred.slot < *slot && shred.is_last_in_slot()
        }
        CanonicalRepairRequest::AncestorHashes { .. } | CanonicalRepairRequest::Pong { .. } => {
            false
        }
    }
}

// ---------------------------------------------------------------------
// FEC completeness boundary + Reed-Solomon 32+32 recovery
// ---------------------------------------------------------------------

/// Completeness of one FEC set as a boundary report. The exact
/// thresholds: recovery is possible in principle iff at least 32
/// distinct leaves are present; the set is complete iff all 64
/// are. A partial set passing consistency checks is neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FecCompleteness {
    pub data_present: usize,
    pub coding_present: usize,
    pub distinct_leaves: usize,
    /// Missing leaf positions in `0..64`, ascending.
    pub missing_leaves: Vec<u32>,
    pub recoverable_in_principle: bool,
    pub complete: bool,
}

/// Counts distinct leaves of the shreds given, after the round-1
/// FEC-set consistency validation (agreement on slot, version,
/// fec_set_index, chained/Merkle root, unique leaves, padding
/// rule). Empty input is the zero report, not an error: zero is
/// below every threshold and the report says so.
pub fn canonical_fec_completeness(
    shreds: &[(&CanonicalShredHeader, &[u8])],
) -> Result<FecCompleteness, CanonicalNetError> {
    if shreds.is_empty() {
        return Ok(FecCompleteness {
            data_present: 0,
            coding_present: 0,
            distinct_leaves: 0,
            missing_leaves: (0..64).collect(),
            recoverable_in_principle: false,
            complete: false,
        });
    }
    validate_canonical_fec_set(shreds)?;
    let mut present = [false; 64];
    let (mut data_present, mut coding_present) = (0usize, 0usize);
    for (header, _) in shreds {
        present[header.leaf_index() as usize] = true;
        match header.kind {
            CanonicalShredKind::Data => data_present += 1,
            CanonicalShredKind::Coding => coding_present += 1,
        }
    }
    let distinct_leaves = present.iter().filter(|p| **p).count();
    Ok(FecCompleteness {
        data_present,
        coding_present,
        distinct_leaves,
        missing_leaves: (0..64u32).filter(|i| !present[*i as usize]).collect(),
        recoverable_in_principle: distinct_leaves >= FEC_DATA_SHREDS as usize,
        complete: distinct_leaves == (FEC_DATA_SHREDS + FEC_CODING_SHREDS) as usize,
    })
}

// GF(2^8) with reduction polynomial 0x11d, generator 2 — the
// field of `reed-solomon-erasure`'s galois_8. Tables are built
// by the defining recurrence, not copied constants.
const fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    let mut i = 255;
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}
const GF_EXP: [u8; 512] = gf_tables().0;
const GF_LOG: [u8; 256] = gf_tables().1;

fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize]
    }
}
fn gf_div(a: u8, b: u8) -> u8 {
    debug_assert!(b != 0);
    if a == 0 {
        0
    } else {
        GF_EXP[(GF_LOG[a as usize] as usize + 255 - GF_LOG[b as usize] as usize) % 255]
    }
}
fn gf_pow(a: u8, p: usize) -> u8 {
    if p == 0 {
        1
    } else if a == 0 {
        0
    } else {
        GF_EXP[(GF_LOG[a as usize] as usize * p) % 255]
    }
}

/// Inverts a square GF(2^8) matrix by Gauss-Jordan elimination.
/// `None` if singular (cannot happen for distinct Vandermonde
/// rows; fail-closed anyway).
fn gf_invert(matrix: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let n = matrix.len();
    let mut aug: Vec<Vec<u8>> = matrix
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let mut r = row.clone();
            r.extend((0..n).map(|j| u8::from(i == j)));
            r
        })
        .collect();
    for col in 0..n {
        let pivot = (col..n).find(|&r| aug[r][col] != 0)?;
        aug.swap(col, pivot);
        let inv = gf_div(1, aug[col][col]);
        for v in &mut aug[col] {
            *v = gf_mul(*v, inv);
        }
        for row in 0..n {
            if row != col && aug[row][col] != 0 {
                let factor = aug[row][col];
                for k in 0..2 * n {
                    let sub = gf_mul(factor, aug[col][k]);
                    aug[row][k] ^= sub;
                }
            }
        }
    }
    Some(aug.into_iter().map(|row| row[n..].to_vec()).collect())
}

/// Systematic generator matrix of the 32+32 code, built exactly
/// as `reed-solomon-erasure` documents: Vandermonde
/// `V[r][c] = r^c` over GF(2^8)/0x11d, multiplied by the inverse
/// of its top 32x32 square, so the top half is the identity and
/// rows 32..64 are the coding coefficients.
fn fec_generator_matrix() -> Vec<Vec<u8>> {
    let k = FEC_DATA_SHREDS as usize;
    let n = k + FEC_CODING_SHREDS as usize;
    let vandermonde: Vec<Vec<u8>> = (0..n)
        .map(|r| (0..k).map(|c| gf_pow(r as u8, c)).collect())
        .collect();
    let top_inverse = gf_invert(&vandermonde[..k]).expect("Vandermonde top square is invertible");
    (0..n)
        .map(|r| {
            (0..k)
                .map(|c| {
                    (0..k).fold(0u8, |acc, j| {
                        acc ^ gf_mul(vandermonde[r][j], top_inverse[j][c])
                    })
                })
                .collect()
        })
        .collect()
}

/// Maximum erasure-shard length accepted here. Canonical shards
/// are 987 bytes (chained) or 923 (resigned); the cap leaves
/// headroom while bounding work from untrusted shapes.
pub const MAX_FEC_SHARD_BYTES: usize = 4_096;

fn check_shard_shape(shards: &[Option<&[u8]>]) -> Result<usize, CanonicalNetError> {
    let mut len: Option<usize> = None;
    for shard in shards.iter().flatten() {
        if shard.is_empty() || shard.len() > MAX_FEC_SHARD_BYTES {
            return Err(CanonicalNetError::InvalidFecShape(
                "shard length outside 1..=4096",
            ));
        }
        match len {
            None => len = Some(shard.len()),
            Some(expected) if expected != shard.len() => {
                return Err(CanonicalNetError::InvalidFecShape(
                    "shards have unequal lengths",
                ));
            }
            _ => {}
        }
    }
    len.ok_or(CanonicalNetError::InvalidFecShape("no shards present"))
}

/// Computes the 32 coding shards for 32 data shards of equal
/// length. This is the leader-side encode; byte-identity with a
/// running Agave leader is must-prove (see module docs), the
/// construction and known answers are pinned in tests.
pub fn fec_encode_coding_shards(data_shards: &[&[u8]]) -> Result<Vec<Vec<u8>>, CanonicalNetError> {
    let k = FEC_DATA_SHREDS as usize;
    if data_shards.len() != k {
        return Err(CanonicalNetError::InvalidFecShape(
            "exactly 32 data shards required",
        ));
    }
    let wrapped: Vec<Option<&[u8]>> = data_shards.iter().map(|s| Some(*s)).collect();
    let shard_len = check_shard_shape(&wrapped)?;
    let matrix = fec_generator_matrix();
    Ok((k..2 * k)
        .map(|r| {
            (0..shard_len)
                .map(|byte| {
                    (0..k).fold(0u8, |acc, c| {
                        acc ^ gf_mul(matrix[r][c], data_shards[c][byte])
                    })
                })
                .collect()
        })
        .collect())
}

/// Decodes the full 64-shard codeword from exactly 32 present
/// leaf positions (`subset`, indices into `shards`).
fn fec_decode_codeword(
    shards: &[Option<Vec<u8>>],
    subset: &[usize],
    matrix: &[Vec<u8>],
    shard_len: usize,
) -> Result<Vec<Vec<u8>>, CanonicalNetError> {
    let k = FEC_DATA_SHREDS as usize;
    let rows: Vec<Vec<u8>> = subset.iter().map(|&i| matrix[i].clone()).collect();
    let decode = gf_invert(&rows).ok_or(CanonicalNetError::InvalidFecShape(
        "present rows are singular",
    ))?;
    let mut data: Vec<Vec<u8>> = vec![vec![0u8; shard_len]; k];
    for (c, data_shard) in data.iter_mut().enumerate() {
        for (byte, slot) in data_shard.iter_mut().enumerate() {
            *slot = (0..k).fold(0u8, |acc, j| {
                acc ^ gf_mul(
                    decode[c][j],
                    shards[subset[j]].as_ref().expect("present")[byte],
                )
            });
        }
    }
    let data_refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let coding = fec_encode_coding_shards(&data_refs)?;
    let mut full: Vec<Vec<u8>> = data;
    full.extend(coding);
    Ok(full)
}

fn fec_present_positions(
    shards: &[Option<Vec<u8>>],
) -> Result<(Vec<usize>, usize), CanonicalNetError> {
    let k = FEC_DATA_SHREDS as usize;
    if shards.len() != 2 * k {
        return Err(CanonicalNetError::InvalidFecShape(
            "exactly 64 shard slots required",
        ));
    }
    let present: Vec<usize> = (0..2 * k).filter(|&i| shards[i].is_some()).collect();
    if present.len() < k {
        return Err(CanonicalNetError::InsufficientShards {
            present: present.len(),
            needed: k,
        });
    }
    let refs: Vec<Option<&[u8]>> = shards.iter().map(|s| s.as_deref()).collect();
    let shard_len = check_shard_shape(&refs)?;
    Ok((present, shard_len))
}

/// Recovers every missing shard of a 32+32 FEC set from any 32
/// present shards, then re-encodes and verifies **all** present
/// shards against the recovered codeword (SIMD-0504's
/// always-recover rule: a set whose coding shreds are not the
/// parity of its data is invalid even if every shred is
/// individually signed). On any failure the input is left
/// unmodified and no bytes are returned.
///
/// `shards` is indexed by leaf position: 0..32 data, 32..64
/// coding. Present shards must share one length.
pub fn fec_recover_shards(shards: &mut [Option<Vec<u8>>]) -> Result<(), CanonicalNetError> {
    let k = FEC_DATA_SHREDS as usize;
    let (present, shard_len) = fec_present_positions(shards)?;
    let matrix = fec_generator_matrix();
    let full = fec_decode_codeword(shards, &present[..k], &matrix, shard_len)?;
    for &i in &present {
        if shards[i].as_ref().expect("present") != &full[i] {
            return Err(CanonicalNetError::FecCodewordMismatch);
        }
    }
    for (slot, recovered) in shards.iter_mut().zip(full) {
        if slot.is_none() {
            *slot = Some(recovered);
        }
    }
    Ok(())
}

/// Recovery that tolerates exactly one corrupt present
/// shard, for availability when more than 32 shards are held.
/// Tries the first-32 subset and each leave-one-out swap with
/// the first extra shard (at most 33 bounded decodes), and
/// accepts a codeword only when it matches all but at most
/// one present shard and at least 34 shards are present (with
/// 33 present, one corrupt shard is indistinguishable from
/// the odd good shard, so this fails closed like
/// [`fec_recover_shards`]). On success the corrupt present
/// shard, if any, is overwritten with the recovered bytes and
/// its leaf index returned (`None` = no corruption found);
/// missing shards are filled. On failure the input is
/// unmodified. This is an explicit opt-in: the strict
/// SIMD-0504 always-recover check remains
/// [`fec_recover_shards`], and a corrected set must not be
/// reported as canonically valid without that check passing
/// on the corrected bytes.
pub fn fec_recover_shards_tolerating_one_corrupt(
    shards: &mut [Option<Vec<u8>>],
) -> Result<Option<usize>, CanonicalNetError> {
    let k = FEC_DATA_SHREDS as usize;
    let (present, shard_len) = fec_present_positions(shards)?;
    let matrix = fec_generator_matrix();
    let mut subsets: Vec<Vec<usize>> = vec![present[..k].to_vec()];
    if present.len() >= k + 2 {
        for i in 0..k {
            let mut subset = present[..k].to_vec();
            subset[i] = present[k];
            subsets.push(subset);
        }
    }
    for subset in subsets {
        let full = fec_decode_codeword(shards, &subset, &matrix, shard_len)?;
        let mismatched: Vec<usize> = present
            .iter()
            .copied()
            .filter(|&i| shards[i].as_ref().expect("present") != &full[i])
            .collect();
        if mismatched.is_empty() {
            for (slot, recovered) in shards.iter_mut().zip(full) {
                if slot.is_none() {
                    *slot = Some(recovered);
                }
            }
            return Ok(None);
        }
        if mismatched.len() == 1 && present.len() >= k + 2 {
            let corrupt = mismatched[0];
            for (index, (slot, recovered)) in shards.iter_mut().zip(full).enumerate() {
                if slot.is_none() || index == corrupt {
                    *slot = Some(recovered);
                }
            }
            return Ok(Some(corrupt));
        }
    }
    Err(CanonicalNetError::FecCodewordMismatch)
}

/// Extracts erasure shards from parsed shred datagrams by leaf
/// position, for [`fec_recover_shards`]. Consistency is checked
/// first (one slot/version/fec set/root/family); absent leaves
/// are `None`. Recovered *shard bytes* are not shreds: turning
/// them back into datagrams needs the variant envelope and
/// revalidation, which stays must-prove.
pub fn fec_shards_from_shreds(
    shreds: &[(&CanonicalShredHeader, &[u8])],
) -> Result<Vec<Option<Vec<u8>>>, CanonicalNetError> {
    if !shreds.is_empty() {
        validate_canonical_fec_set(shreds)?;
    }
    let mut out: Vec<Option<Vec<u8>>> = vec![None; 64];
    for (header, bytes) in shreds {
        out[header.leaf_index() as usize] = Some(bytes[header.erasure_shard_range()].to_vec());
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Deshredding subset: consecutive data shreds -> ledger bytes
// ---------------------------------------------------------------------

/// Result of joining one consecutive run of data shreds.
/// `bytes` is exactly the concatenation of each shred's
/// `[88, size)` ledger region — padding is never included.
/// Entry-batch decoding of those bytes is a separate, must-prove
/// step; this type does not claim the bytes are valid entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeshreddedRun {
    pub slot: u64,
    pub parent_offset: u16,
    pub shred_version: u16,
    pub first_index: u32,
    pub last_index: u32,
    pub bytes: Vec<u8>,
    /// Absolute shred indices whose shred carried the
    /// data-complete flag: component boundaries.
    pub component_ends: Vec<u32>,
    pub last_in_slot: bool,
}

/// Joins consecutive data shreds of one slot into ledger bytes.
/// Input may be unordered; exact duplicates are deduplicated,
/// conflicting duplicates rejected. Rules enforced: all data
/// shreds, one slot/version/parent_offset, indices consecutive
/// with no gaps, last-in-slot only on the final shred, and the
/// SIMD-0504 padding rule inside each FEC set (after the first
/// short shred, later shreds in that set are minimum-size).
/// Signature/root validity is *not* checked here — callers must
/// have validated the FEC set(s) and leader signature first;
/// this function says so rather than implying it.
pub fn deshred_canonical_data_shreds(
    shreds: &[(&CanonicalShredHeader, &[u8])],
) -> Result<DeshreddedRun, CanonicalNetError> {
    if shreds.is_empty() {
        return Err(CanonicalNetError::InvalidDeshred("empty run"));
    }
    // Bound input before parsing every copy.
    if shreds.len() > 32_768 {
        return Err(CanonicalNetError::InvalidDeshred("too many shreds"));
    }
    // Re-validate every (header, datagram) pair before slicing.
    let mut by_index: std::collections::BTreeMap<u32, (&CanonicalShredHeader, &[u8])> =
        std::collections::BTreeMap::new();
    for &(header, bytes) in shreds {
        if parse_canonical_shred(bytes, None).as_ref() != Ok(header) {
            return Err(CanonicalNetError::Shred(
                CanonicalShredError::HeaderDatagramMismatch,
            ));
        }
        if header.kind != CanonicalShredKind::Data {
            return Err(CanonicalNetError::InvalidDeshred(
                "coding shred in data run",
            ));
        }
        match by_index.get(&header.index) {
            Some((_, existing)) if *existing != bytes => {
                return Err(CanonicalNetError::InvalidDeshred(
                    "conflicting duplicate index",
                ));
            }
            Some(_) => {}
            None => {
                by_index.insert(header.index, (header, bytes));
            }
        }
    }
    let first = by_index.values().next().expect("nonempty").0;
    let (slot, version, parent_offset) = (
        first.slot,
        first.shred_version,
        first.parent_offset.expect("data shred"),
    );
    let first_index = *by_index.keys().next().expect("nonempty");
    let last_index = *by_index.keys().next_back().expect("nonempty");
    if u64::from(last_index - first_index) + 1 != by_index.len() as u64 {
        return Err(CanonicalNetError::InvalidDeshred(
            "gap in consecutive indices",
        ));
    }
    let mut bytes = Vec::new();
    let mut component_ends = Vec::new();
    let mut padding_fec_set: Option<u32> = None;
    for (&index, &(header, datagram)) in &by_index {
        if header.slot != slot
            || header.shred_version != version
            || header.parent_offset != Some(parent_offset)
        {
            return Err(CanonicalNetError::InvalidDeshred(
                "slot/version/parent disagreement",
            ));
        }
        if header.is_last_in_slot() && index != last_index {
            return Err(CanonicalNetError::InvalidDeshred(
                "shred after last-in-slot",
            ));
        }
        let size = header.data_size.expect("data shred");
        let max_size =
            (crate::net_runtime::DATA_SHRED_HEADER_BYTES + header.payload_capacity()) as u16;
        if padding_fec_set == Some(header.fec_set_index)
            && size != crate::net_runtime::DATA_SHRED_HEADER_BYTES as u16
        {
            return Err(CanonicalNetError::InvalidDeshred(
                "non-minimum shred after padding started in FEC set",
            ));
        }
        if size < max_size {
            padding_fec_set = Some(header.fec_set_index);
        }
        let range = header
            .ledger_data_range()
            .ok_or(CanonicalNetError::InvalidDeshred("ledger range invalid"))?;
        bytes.extend_from_slice(&datagram[range]);
        if header.is_data_complete() {
            component_ends.push(index);
        }
    }
    Ok(DeshreddedRun {
        slot,
        parent_offset,
        shred_version: version,
        first_index,
        last_index,
        bytes,
        component_ends,
        last_in_slot: by_index[&last_index].0.is_last_in_slot(),
    })
}

// ---------------------------------------------------------------------
// Gossip CRDS grammar subset + contact info
// ---------------------------------------------------------------------

/// CRDS sanitize bound: wallclock and slot values must be
/// strictly below 10^15 (`MAX_WALLCLOCK` / `MAX_SLOT`).
pub const CRDS_MAX_WALLCLOCK: u64 = 1_000_000_000_000_000;
/// Vote CRDS index bound (`MAX_VOTES`); vote payloads themselves
/// are outside this subset.
pub const CRDS_MAX_VOTES: u8 = 32;
/// Epoch-slots CRDS index bound (`MAX_EPOCH_SLOTS`).
pub const CRDS_MAX_EPOCH_SLOTS: u8 = 255;

/// Socket tag keys in modern `ContactInfo` (Agave
/// `contact_info.rs` 3.0.8), named so endpoint selection never
/// uses bare numbers. Values are pinned against
/// [`contact_info_socket_tag_name`] in tests.
pub const SOCKET_TAG_GOSSIP: u8 = 0;
pub const SOCKET_TAG_SERVE_REPAIR_QUIC: u8 = 1;
pub const SOCKET_TAG_RPC: u8 = 2;
pub const SOCKET_TAG_RPC_PUBSUB: u8 = 3;
pub const SOCKET_TAG_SERVE_REPAIR: u8 = 4;
pub const SOCKET_TAG_TPU: u8 = 5;
pub const SOCKET_TAG_TPU_FORWARDS: u8 = 6;
pub const SOCKET_TAG_TPU_FORWARDS_QUIC: u8 = 7;
pub const SOCKET_TAG_TPU_QUIC: u8 = 8;
pub const SOCKET_TAG_TPU_VOTE: u8 = 9;
pub const SOCKET_TAG_TVU: u8 = 10;
pub const SOCKET_TAG_TVU_QUIC: u8 = 11;
pub const SOCKET_TAG_TPU_VOTE_QUIC: u8 = 12;
pub const SOCKET_TAG_ALPENGLOW: u8 = 13;

/// Transport an advertised endpoint is for. Selection only:
/// this module implements no QUIC handshake, stream framing,
/// or Turbine retransmission, and returning `Quic` proves
/// nothing about a live peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalTransport {
    Quic,
    Udp,
}

/// Socket tags in modern `ContactInfo` (Agave `contact_info.rs`
/// 3.0.8): the registry a socket key refers to. Unknown keys are
/// preserved as data (forward compatibility) but resolve to no
/// named service here.
pub fn contact_info_socket_tag_name(key: u8) -> Option<&'static str> {
    Some(match key {
        0 => "gossip",
        1 => "serve_repair_quic",
        2 => "rpc",
        3 => "rpc_pubsub",
        4 => "serve_repair",
        5 => "tpu",
        6 => "tpu_forwards",
        7 => "tpu_forwards_quic",
        8 => "tpu_quic",
        9 => "tpu_vote",
        10 => "tvu",
        11 => "tvu_quic",
        12 => "tpu_vote_quic",
        13 => "alpenglow",
        _ => return None,
    })
}

/// `solana-version` Version as carried in contact info.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
    pub commit: u32,
    pub feature_set: u32,
    pub client: u16,
}

/// One resolved contact-info socket: tag key plus endpoint.
/// Port is the cumulative sum of entry offsets in encoded order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContactInfoSocket {
    pub key: u8,
    pub addr: SocketAddr,
}

/// Modern contact info (CRDS discriminant 11), sanitized per
/// Agave `sanitize_entries`: unique IPs, unique socket keys,
/// every IP referenced, port offsets never overflow, wallclock
/// below 10^15. Extension TLVs are preserved raw (type + bytes);
/// no extension types are defined in the pinned source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalContactInfo {
    pub pubkey: [u8; 32],
    pub wallclock: u64,
    pub outset: u64,
    pub shred_version: u16,
    pub version: CanonicalVersion,
    pub addrs: Vec<IpAddr>,
    pub sockets: Vec<ContactInfoSocket>,
    pub extensions: Vec<(u8, Vec<u8>)>,
}

/// True for globally routable unicast IPs (policy).
/// Full special-use coverage for both families.
/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is classified by the
/// embedded IPv4 address, so a mapped loopback/private address
/// can never pass as public; transition ranges (Teredo, 6to4,
/// NAT64), documentation, benchmarking, discard, ORCHID, ULA,
/// link-local, multicast, and anything outside the allocated
/// global-unicast `2000::/3` block are not public endpoints.
pub fn is_public_ip(ip: IpAddr) -> bool {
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

/// One advertised endpoint under the dial policy: nonzero
/// port, specified non-multicast IP, and public unless the
/// caller explicitly opted into a local cluster. Shared by
/// modern and legacy contact info so the legacy fixed fields
/// cannot bypass the policy the modern socket map enforces.
fn usable_endpoint(addr: SocketAddr, allow_private: bool) -> Option<SocketAddr> {
    (addr.port() != 0
        && !addr.ip().is_unspecified()
        && !addr.ip().is_multicast()
        && (allow_private || is_public_ip(addr.ip())))
    .then_some(addr)
}

/// QUIC-preferred selection between a QUIC endpoint and its
/// UDP counterpart. A QUIC entry that is unusable under the
/// policy (e.g. private while UDP is public) falls back to
/// UDP rather than steering the dial to the private address;
/// the same addr:port for both is legitimate (different
/// protocols) and is not rejected.
fn prefer_quic(
    quic: Option<SocketAddr>,
    udp: Option<SocketAddr>,
) -> Option<(SocketAddr, CanonicalTransport)> {
    quic.map(|addr| (addr, CanonicalTransport::Quic))
        .or_else(|| udp.map(|addr| (addr, CanonicalTransport::Udp)))
}

impl CanonicalContactInfo {
    /// Endpoint for a named socket tag, if present and usable
    /// (nonzero port, specified non-multicast IP — Agave
    /// `sanitize_socket`; unusable sockets are dropped from the
    /// cache in Agave, mirrored here by returning `None`).
    pub fn socket(&self, key: u8) -> Option<SocketAddr> {
        // Public-only by default; gossip-advertised private /
        // loopback / link-local / broadcast must not steer dials.
        self.socket_with_policy(key, false)
    }
    /// Explicit opt-in for local clusters.
    pub fn socket_allow_private(&self, key: u8) -> Option<SocketAddr> {
        self.socket_with_policy(key, true)
    }
    fn socket_with_policy(&self, key: u8, allow_private: bool) -> Option<SocketAddr> {
        self.sockets
            .iter()
            .find(|s| s.key == key)
            .and_then(|s| usable_endpoint(s.addr, allow_private))
    }
    fn endpoint_with_policy(
        &self,
        quic_key: u8,
        udp_key: u8,
        allow_private: bool,
    ) -> Option<(SocketAddr, CanonicalTransport)> {
        prefer_quic(
            self.socket_with_policy(quic_key, allow_private),
            self.socket_with_policy(udp_key, allow_private),
        )
    }
    /// Turbine (TVU) endpoint, QUIC preferred over UDP,
    /// public-IP policy by default.
    pub fn turbine_endpoint(&self) -> Option<(SocketAddr, CanonicalTransport)> {
        self.endpoint_with_policy(SOCKET_TAG_TVU_QUIC, SOCKET_TAG_TVU, false)
    }
    /// Turbine endpoint with explicit local-cluster opt-in.
    pub fn turbine_endpoint_allow_private(&self) -> Option<(SocketAddr, CanonicalTransport)> {
        self.endpoint_with_policy(SOCKET_TAG_TVU_QUIC, SOCKET_TAG_TVU, true)
    }
    /// Repair (serve-repair) endpoint, QUIC preferred over UDP,
    /// public-IP policy by default.
    pub fn repair_endpoint(&self) -> Option<(SocketAddr, CanonicalTransport)> {
        self.endpoint_with_policy(SOCKET_TAG_SERVE_REPAIR_QUIC, SOCKET_TAG_SERVE_REPAIR, false)
    }
    /// Repair endpoint with explicit local-cluster opt-in.
    pub fn repair_endpoint_allow_private(&self) -> Option<(SocketAddr, CanonicalTransport)> {
        self.endpoint_with_policy(SOCKET_TAG_SERVE_REPAIR_QUIC, SOCKET_TAG_SERVE_REPAIR, true)
    }
    /// TPU endpoint, QUIC preferred over UDP, public-IP policy
    /// by default.
    pub fn tpu_endpoint(&self) -> Option<(SocketAddr, CanonicalTransport)> {
        self.endpoint_with_policy(SOCKET_TAG_TPU_QUIC, SOCKET_TAG_TPU, false)
    }
    /// TPU endpoint with explicit local-cluster opt-in.
    pub fn tpu_endpoint_allow_private(&self) -> Option<(SocketAddr, CanonicalTransport)> {
        self.endpoint_with_policy(SOCKET_TAG_TPU_QUIC, SOCKET_TAG_TPU, true)
    }
}

/// Legacy contact info (CRDS discriminant 0): fixed socket
/// fields in declaration order. Deprecated in Agave; decoded
/// here for grammar completeness, never originated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyContactInfo {
    pub id: [u8; 32],
    pub gossip: SocketAddr,
    pub tvu: SocketAddr,
    pub tvu_quic: SocketAddr,
    pub serve_repair_quic: SocketAddr,
    pub tpu: SocketAddr,
    pub tpu_forwards: SocketAddr,
    pub tpu_vote: SocketAddr,
    pub rpc: SocketAddr,
    pub rpc_pubsub: SocketAddr,
    pub serve_repair: SocketAddr,
    pub wallclock: u64,
    pub shred_version: u16,
}

impl LegacyContactInfo {
    fn endpoint_with_policy(
        &self,
        quic: SocketAddr,
        udp: SocketAddr,
        allow_private: bool,
    ) -> Option<(SocketAddr, CanonicalTransport)> {
        prefer_quic(
            usable_endpoint(quic, allow_private),
            usable_endpoint(udp, allow_private),
        )
    }
    /// Turbine (TVU) endpoint, QUIC preferred, public-IP
    /// policy by default. The raw fields stay readable as
    /// grammar data; dials must go through here (or the
    /// explicit local-cluster variant), never the raw field.
    pub fn turbine_endpoint(&self) -> Option<(SocketAddr, CanonicalTransport)> {
        self.endpoint_with_policy(self.tvu_quic, self.tvu, false)
    }
    pub fn turbine_endpoint_allow_private(&self) -> Option<(SocketAddr, CanonicalTransport)> {
        self.endpoint_with_policy(self.tvu_quic, self.tvu, true)
    }
    /// Repair endpoint, QUIC preferred, public-IP policy by
    /// default.
    pub fn repair_endpoint(&self) -> Option<(SocketAddr, CanonicalTransport)> {
        self.endpoint_with_policy(self.serve_repair_quic, self.serve_repair, false)
    }
    pub fn repair_endpoint_allow_private(&self) -> Option<(SocketAddr, CanonicalTransport)> {
        self.endpoint_with_policy(self.serve_repair_quic, self.serve_repair, true)
    }
    /// Gossip endpoint under the public-IP policy by default.
    pub fn gossip_endpoint(&self) -> Option<SocketAddr> {
        usable_endpoint(self.gossip, false)
    }
    pub fn gossip_endpoint_allow_private(&self) -> Option<SocketAddr> {
        usable_endpoint(self.gossip, true)
    }
}

/// CRDS payload subset. Discriminants are the `CrdsData` enum
/// order 0..=13; variants not listed here (Vote 1, EpochSlots 5,
/// LegacyVersion 6, Version 7, DuplicateShred 9,
/// RestartLastVotedForkSlots 12, RestartHeaviestFork 13) are
/// rejected as [`CanonicalNetError::UnsupportedCrdsVariant`]
/// rather than length-guessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrdsDataSubset {
    LegacyContactInfo(Box<LegacyContactInfo>),
    LowestSlot {
        from: [u8; 32],
        lowest: u64,
        wallclock: u64,
    },
    /// Discriminants 3 and 4 share the AccountsHashes shape.
    AccountsHashes {
        legacy: bool,
        from: [u8; 32],
        hashes: Vec<(u64, [u8; 32])>,
        wallclock: u64,
    },
    NodeInstance {
        from: [u8; 32],
        wallclock: u64,
        timestamp: u64,
        token: u64,
    },
    SnapshotHashes {
        from: [u8; 32],
        full: (u64, [u8; 32]),
        incremental: Vec<(u64, [u8; 32])>,
        wallclock: u64,
    },
    ContactInfo(CanonicalContactInfo),
}

impl CrdsDataSubset {
    pub fn discriminant(&self) -> u32 {
        match self {
            Self::LegacyContactInfo(_) => 0,
            Self::LowestSlot { .. } => 2,
            Self::AccountsHashes { legacy: true, .. } => 3,
            Self::AccountsHashes { legacy: false, .. } => 4,
            Self::NodeInstance { .. } => 8,
            Self::SnapshotHashes { .. } => 10,
            Self::ContactInfo(_) => 11,
        }
    }
    /// Owner pubkey the value's signature must verify under.
    pub fn pubkey(&self) -> [u8; 32] {
        match self {
            Self::LegacyContactInfo(ci) => ci.id,
            Self::LowestSlot { from, .. }
            | Self::AccountsHashes { from, .. }
            | Self::NodeInstance { from, .. }
            | Self::SnapshotHashes { from, .. } => *from,
            Self::ContactInfo(ci) => ci.pubkey,
        }
    }
    pub fn wallclock(&self) -> u64 {
        match self {
            Self::LegacyContactInfo(ci) => ci.wallclock,
            Self::LowestSlot { wallclock, .. }
            | Self::AccountsHashes { wallclock, .. }
            | Self::NodeInstance { wallclock, .. }
            | Self::SnapshotHashes { wallclock, .. } => *wallclock,
            Self::ContactInfo(ci) => ci.wallclock,
        }
    }
}

/// One parsed CRDS value: signature plus payload. The signature
/// covers the bincode `CrdsData` bytes (everything after the
/// 64-byte signature); verify with
/// [`verify_crds_value_signature`] over the original bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCrdsValue {
    pub signature: [u8; 64],
    pub data: CrdsDataSubset,
}

fn sanitize_wallclock(wallclock: u64) -> Result<(), CanonicalNetError> {
    if wallclock >= CRDS_MAX_WALLCLOCK {
        Err(CanonicalNetError::CrdsSanitize("wallclock >= 10^15"))
    } else {
        Ok(())
    }
}
fn sanitize_slot(slot: u64) -> Result<(), CanonicalNetError> {
    if slot >= CRDS_MAX_WALLCLOCK {
        Err(CanonicalNetError::CrdsSanitize("slot >= 10^15"))
    } else {
        Ok(())
    }
}

/// Bincode `SocketAddr`: `u32` discriminant (0 = V4, 1 = V6),
/// then address octets and port. V4 port is the serde `u16`
/// (little-endian under bincode); V6 adds flowinfo/scope `u32`s.
fn read_socket_addr(reader: &mut Reader) -> Result<SocketAddr, CanonicalNetError> {
    match reader.u32_le()? {
        0 => {
            let octets: [u8; 4] = reader.exact(4)?.try_into().expect("4 bytes");
            let port = reader.u16_le()?;
            Ok(SocketAddr::from((Ipv4Addr::from(octets), port)))
        }
        1 => {
            let octets: [u8; 16] = reader.exact(16)?.try_into().expect("16 bytes");
            let port = reader.u16_le()?;
            let flowinfo = reader.u32_le()?;
            let scope_id = reader.u32_le()?;
            Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                flowinfo,
                scope_id,
            )))
        }
        _ => Err(CanonicalNetError::CrdsSanitize(
            "socket addr discriminant not 0/1",
        )),
    }
}

/// Bincode `IpAddr` as in contact-info `addrs`: `u32`
/// discriminant (0 = V4, 1 = V6) plus octets, no port.
fn read_ip_addr(reader: &mut Reader) -> Result<IpAddr, CanonicalNetError> {
    match reader.u32_le()? {
        0 => {
            let octets: [u8; 4] = reader.exact(4)?.try_into().expect("4 bytes");
            Ok(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        1 => {
            let octets: [u8; 16] = reader.exact(16)?.try_into().expect("16 bytes");
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => Err(CanonicalNetError::CrdsSanitize(
            "ip addr discriminant not 0/1",
        )),
    }
}

fn read_slot_hashes(reader: &mut Reader) -> Result<Vec<(u64, [u8; 32])>, CanonicalNetError> {
    let count = reader.u64_le()?;
    // Each record is 40 bytes; reject counts that cannot fit
    // before allocating or looping.
    if count > (reader.remaining() / 40) as u64 {
        return Err(CanonicalNetError::Truncated {
            needed: usize::try_from(count.saturating_mul(40)).unwrap_or(usize::MAX),
            available: reader.remaining(),
        });
    }
    let mut out = Vec::with_capacity(count as usize);
    let mut seen_slots = BTreeSet::new();
    for _ in 0..count {
        let slot = reader.u64_le()?;
        sanitize_slot(slot)?;
        let hash = reader.array32()?;
        // A slot-hash list naming one slot twice (possibly
        // with two hashes) or carrying a zero hash is
        // ambiguous evidence; reject instead of letting a
        // later consumer pick a winner. Order is not enforced:
        // the pinned source does not fix one here.
        if hash == [0u8; 32] || !seen_slots.insert(slot) {
            return Err(CanonicalNetError::CrdsSanitize(
                "slot-hash list has duplicate slot or zero hash",
            ));
        }
        out.push((slot, hash));
    }
    Ok(out)
}

fn parse_contact_info(reader: &mut Reader) -> Result<CanonicalContactInfo, CanonicalNetError> {
    let pubkey = reader.array32()?;
    let wallclock = reader.varint_u64()?;
    sanitize_wallclock(wallclock)?;
    let outset = reader.u64_le()?;
    let shred_version = reader.u16_le()?;
    let version = CanonicalVersion {
        major: reader.varint_u16()?,
        minor: reader.varint_u16()?,
        patch: reader.varint_u16()?,
        commit: reader.u32_le()?,
        feature_set: reader.u32_le()?,
        client: reader.varint_u16()?,
    };
    let addr_count = reader.short_vec_len()?;
    if addr_count > reader.remaining() / 8 {
        return Err(CanonicalNetError::Truncated {
            needed: addr_count.saturating_mul(8),
            available: reader.remaining(),
        });
    }
    let mut addrs = Vec::with_capacity(addr_count);
    for _ in 0..addr_count {
        addrs.push(read_ip_addr(reader)?);
    }
    let socket_count = reader.short_vec_len()?;
    if socket_count > reader.remaining() / 3 {
        return Err(CanonicalNetError::Truncated {
            needed: socket_count.saturating_mul(3),
            available: reader.remaining(),
        });
    }
    let mut entries = Vec::with_capacity(socket_count);
    for _ in 0..socket_count {
        let key = reader.u8()?;
        let index = reader.u8()?;
        let offset = reader.varint_u16()?;
        entries.push((key, index, offset));
    }
    let extension_count = reader.short_vec_len()?;
    // Minimum TLV is 2 bytes (type + zero length); reject
    // counts that cannot fit before looping, and reject
    // duplicate types — two values for one extension type is
    // ambiguous, and no extension types are defined in the
    // pinned source to resolve it with.
    if extension_count > reader.remaining() / 2 {
        return Err(CanonicalNetError::Truncated {
            needed: extension_count.saturating_mul(2),
            available: reader.remaining(),
        });
    }
    let mut extensions = Vec::with_capacity(extension_count);
    let mut extension_types = BTreeSet::new();
    for _ in 0..extension_count {
        let typ = reader.u8()?;
        if !extension_types.insert(typ) {
            return Err(CanonicalNetError::ContactInfoSanitize(
                "duplicate extension type",
            ));
        }
        let len = reader.short_vec_len()?;
        extensions.push((typ, reader.exact(len)?.to_vec()));
    }
    // sanitize_entries, exactly: unique addrs, unique keys,
    // every addr referenced, indices in range, offsets fit.
    {
        let mut seen = BTreeSet::new();
        for addr in &addrs {
            if !seen.insert(addr.to_string()) {
                return Err(CanonicalNetError::ContactInfoSanitize(
                    "duplicate ip address",
                ));
            }
        }
        let mut keys = BTreeSet::new();
        for (key, _, _) in &entries {
            if !keys.insert(*key) {
                return Err(CanonicalNetError::ContactInfoSanitize(
                    "duplicate socket key",
                ));
            }
        }
    }
    let mut hits = vec![false; addrs.len()];
    let mut port: u16 = 0;
    let mut sockets = Vec::with_capacity(entries.len());
    for (key, index, offset) in entries {
        port = port
            .checked_add(offset)
            .ok_or(CanonicalNetError::ContactInfoSanitize(
                "port offsets overflow",
            ))?;
        let addr = addrs
            .get(usize::from(index))
            .ok_or(CanonicalNetError::ContactInfoSanitize(
                "ip address index out of range",
            ))?;
        hits[usize::from(index)] = true;
        sockets.push(ContactInfoSocket {
            key,
            addr: SocketAddr::new(*addr, port),
        });
    }
    if hits.iter().any(|hit| !hit) {
        return Err(CanonicalNetError::ContactInfoSanitize("unused ip address"));
    }
    Ok(CanonicalContactInfo {
        pubkey,
        wallclock,
        outset,
        shred_version,
        version,
        addrs,
        sockets,
        extensions,
    })
}

fn parse_crds_data(reader: &mut Reader) -> Result<CrdsDataSubset, CanonicalNetError> {
    let discriminant = reader.u32_le()?;
    Ok(match discriminant {
        0 => {
            let id = reader.array32()?;
            let gossip = read_socket_addr(reader)?;
            let tvu = read_socket_addr(reader)?;
            let tvu_quic = read_socket_addr(reader)?;
            let serve_repair_quic = read_socket_addr(reader)?;
            let tpu = read_socket_addr(reader)?;
            let tpu_forwards = read_socket_addr(reader)?;
            let tpu_vote = read_socket_addr(reader)?;
            let rpc = read_socket_addr(reader)?;
            let rpc_pubsub = read_socket_addr(reader)?;
            let serve_repair = read_socket_addr(reader)?;
            let wallclock = reader.u64_le()?;
            sanitize_wallclock(wallclock)?;
            let shred_version = reader.u16_le()?;
            CrdsDataSubset::LegacyContactInfo(Box::new(LegacyContactInfo {
                id,
                gossip,
                tvu,
                tvu_quic,
                serve_repair_quic,
                tpu,
                tpu_forwards,
                tpu_vote,
                rpc,
                rpc_pubsub,
                serve_repair,
                wallclock,
                shred_version,
            }))
        }
        2 => {
            // Deprecated index must be zero (sanitize).
            if reader.u8()? != 0 {
                return Err(CanonicalNetError::CrdsSanitize("lowest-slot index nonzero"));
            }
            let from = reader.array32()?;
            if reader.u64_le()? != 0 {
                return Err(CanonicalNetError::CrdsSanitize(
                    "lowest-slot deprecated root nonzero",
                ));
            }
            let lowest = reader.u64_le()?;
            sanitize_slot(lowest)?;
            // Deprecated slots set and stash vec must be empty;
            // their element grammars are not decoded by guess.
            if reader.u64_le()? != 0 || reader.u64_le()? != 0 {
                return Err(CanonicalNetError::CrdsSanitize(
                    "lowest-slot deprecated collections nonempty",
                ));
            }
            let wallclock = reader.u64_le()?;
            sanitize_wallclock(wallclock)?;
            CrdsDataSubset::LowestSlot {
                from,
                lowest,
                wallclock,
            }
        }
        3 | 4 => {
            let from = reader.array32()?;
            let hashes = read_slot_hashes(reader)?;
            let wallclock = reader.u64_le()?;
            sanitize_wallclock(wallclock)?;
            CrdsDataSubset::AccountsHashes {
                legacy: discriminant == 3,
                from,
                hashes,
                wallclock,
            }
        }
        8 => {
            let from = reader.array32()?;
            let wallclock = reader.u64_le()?;
            sanitize_wallclock(wallclock)?;
            let timestamp = reader.u64_le()?;
            let token = reader.u64_le()?;
            CrdsDataSubset::NodeInstance {
                from,
                wallclock,
                timestamp,
                token,
            }
        }
        10 => {
            let from = reader.array32()?;
            let full_slot = reader.u64_le()?;
            sanitize_slot(full_slot)?;
            let full = (full_slot, reader.array32()?);
            if full.1 == [0u8; 32] {
                return Err(CanonicalNetError::CrdsSanitize(
                    "snapshot full hash is zero",
                ));
            }
            let incremental = read_slot_hashes(reader)?;
            if incremental.iter().any(|(slot, _)| full.0 >= *slot) {
                return Err(CanonicalNetError::CrdsSanitize(
                    "snapshot incremental slot not above full slot",
                ));
            }
            let wallclock = reader.u64_le()?;
            sanitize_wallclock(wallclock)?;
            CrdsDataSubset::SnapshotHashes {
                from,
                full,
                incremental,
                wallclock,
            }
        }
        11 => CrdsDataSubset::ContactInfo(parse_contact_info(reader)?),
        1 | 5 | 6 | 7 | 9 | 12 | 13 => {
            return Err(CanonicalNetError::UnsupportedCrdsVariant(discriminant));
        }
        other => return Err(CanonicalNetError::UnknownCrdsVariant(other)),
    })
}

/// Parses one CRDS value from the front of `bytes`, returning
/// the value and bytes consumed (for push/pull walking). The
/// caller must bound `bytes` (one datagram); the exact parser
/// [`parse_crds_value`] enforces that bound itself.
pub fn parse_crds_value_prefix(
    bytes: &[u8],
) -> Result<(ParsedCrdsValue, usize), CanonicalNetError> {
    let mut reader = Reader::new(bytes);
    let signature = reader.array64()?;
    let data = parse_crds_data(&mut reader)?;
    Ok((ParsedCrdsValue { signature, data }, reader.pos))
}

/// Parses exactly one CRDS value; trailing bytes reject. A
/// standalone value larger than one datagram is rejected
/// before parsing: CRDS values travel inside gossip packets,
/// and an unbounded exact parse is an allocation vector for
/// whoever hands this function a stream buffer.
pub fn parse_crds_value(bytes: &[u8]) -> Result<ParsedCrdsValue, CanonicalNetError> {
    if bytes.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(CanonicalNetError::OversizedDatagram(bytes.len()));
    }
    let (value, consumed) = parse_crds_value_prefix(bytes)?;
    if consumed != bytes.len() {
        return Err(CanonicalNetError::TrailingBytes(bytes.len() - consumed));
    }
    Ok(value)
}

/// Verifies a CRDS value's signature under its owner pubkey over
/// the bincode `CrdsData` bytes. `bytes` must be the exact value
/// encoding (as produced for [`parse_crds_value`]).
pub fn verify_crds_value_signature(
    bytes: &[u8],
    value: &ParsedCrdsValue,
) -> Result<(), CanonicalNetError> {
    if bytes.len() < 68 || bytes[..64] != value.signature {
        return Err(CanonicalNetError::CrdsSanitize(
            "bytes do not match parsed value",
        ));
    }
    // Reparse and require exact equality, binding signed
    // bytes to the parsed struct the caller will act on.
    if parse_crds_value(bytes).as_ref() != Ok(value) {
        return Err(CanonicalNetError::CrdsSanitize(
            "bytes do not match parsed value",
        ));
    }
    if crate::auth::verify_signature(&value.data.pubkey(), &value.signature, &bytes[64..]) {
        Ok(())
    } else {
        Err(CanonicalNetError::CrdsSanitize(
            "crds signature does not verify",
        ))
    }
}

/// Parsed gossip PushMessage/PullResponse payload: sender plus
/// the CRDS values that fit this grammar subset. A value outside
/// the subset stops the walk with
/// [`CanonicalNetError::UnsupportedCrdsVariant`] — the count and
/// framing were still checked, nothing is silently skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGossipValues {
    pub sender: [u8; 32],
    pub values: Vec<ParsedCrdsValue>,
}

/// Parses a whole PushMessage (discriminant 2) or PullResponse
/// (1) datagram: `u32` discriminant, sender pubkey, `u64` value
/// count, then that many CRDS values consuming the datagram
/// exactly. Framing classification alone (round 1) never proved
/// payload validity; this does, for the subset variants.
/// Signatures are **not** verified here — use
/// [`parse_gossip_push_pull_verified`] before trusting any
/// value, or verify each value against its original bytes.
pub fn parse_gossip_push_pull(datagram: &[u8]) -> Result<ParsedGossipValues, CanonicalNetError> {
    parse_gossip_push_pull_inner(datagram, false)
}

/// [`parse_gossip_push_pull`] plus signature verification of
/// every value under its owner pubkey, over the exact bytes
/// carried in the datagram. Any unverified value rejects the
/// whole datagram; nothing partial is returned. The verified
/// form also rejects an exact duplicate value and an
/// intra-datagram equivocation (same owner, variant and
/// wallclock, different signed payload): neither can be a
/// legitimate push, and accepting either would let one
/// datagram seed two conflicting CRDS entries at one wallclock
/// or waste the receiver's dedup budget.
pub fn parse_gossip_push_pull_verified(
    datagram: &[u8],
) -> Result<ParsedGossipValues, CanonicalNetError> {
    parse_gossip_push_pull_inner(datagram, true)
}

/// Verified gossip parse additionally bound to one expected
/// sender: the datagram's sender field must equal
/// `expected_sender` (non-zero), and at least one value must be
/// present. This is the check a peer session needs after its
/// handshake pins which identity may speak on the socket; the
/// unbound verified parse alone would accept a correctly signed
/// push relayed or injected under any other sender claim.
/// Values may still be owned by other pubkeys (gossip relay is
/// legitimate); only the sender claim is pinned here, and every
/// value signature is still verified under its own owner.
pub fn parse_gossip_push_pull_verified_from(
    datagram: &[u8],
    expected_sender: &[u8; 32],
) -> Result<ParsedGossipValues, CanonicalNetError> {
    if *expected_sender == [0u8; 32] {
        return Err(CanonicalNetError::CrdsSanitize(
            "zero expected gossip sender",
        ));
    }
    let parsed = parse_gossip_push_pull_inner(datagram, true)?;
    if parsed.sender != *expected_sender {
        return Err(CanonicalNetError::CrdsSanitize(
            "gossip sender does not match expected peer",
        ));
    }
    if parsed.values.is_empty() {
        return Err(CanonicalNetError::CrdsSanitize(
            "verified gossip datagram carries no values",
        ));
    }
    Ok(parsed)
}

fn parse_gossip_push_pull_inner(
    datagram: &[u8],
    verify_signatures: bool,
) -> Result<ParsedGossipValues, CanonicalNetError> {
    if datagram.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(CanonicalNetError::OversizedDatagram(datagram.len()));
    }
    if datagram.len() < 44 {
        return Err(CanonicalNetError::Truncated {
            needed: 44,
            available: datagram.len(),
        });
    }
    match read_u32_le(datagram, 0) {
        1 | 2 => {}
        other => return Err(CanonicalNetError::UnknownGossipVariant(other)),
    }
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&datagram[4..36]);
    if sender == [0u8; 32] {
        return Err(CanonicalNetError::CrdsSanitize("zero gossip sender"));
    }
    let count = read_u64_le(datagram, 36);
    // Minimum value size is 68 (signature + discriminant).
    if count > ((datagram.len() - 44) / 68) as u64 {
        return Err(CanonicalNetError::Truncated {
            needed: usize::try_from(count.saturating_mul(68)).unwrap_or(usize::MAX),
            available: datagram.len() - 44,
        });
    }
    let mut pos = 44usize;
    let mut values = Vec::with_capacity(count as usize);
    // Verified form only: (owner, variant, wallclock) -> signature.
    // A second value at the same key is an exact duplicate (same
    // signature) or an equivocation (different signature); both
    // reject the whole datagram. Bounded by the datagram ceiling:
    // at most (1232-44)/68 = 17 entries can exist.
    let mut seen: BTreeSet<([u8; 32], u32, u64, [u8; 64])> = BTreeSet::new();
    let mut seen_keys: BTreeSet<([u8; 32], u32, u64)> = BTreeSet::new();
    for _ in 0..count {
        let (value, consumed) = parse_crds_value_prefix(&datagram[pos..])?;
        if verify_signatures {
            verify_crds_value_signature(&datagram[pos..pos + consumed], &value)?;
            let key = (
                value.data.pubkey(),
                value.data.discriminant(),
                value.data.wallclock(),
            );
            if seen.contains(&(key.0, key.1, key.2, value.signature)) {
                return Err(CanonicalNetError::CrdsSanitize(
                    "duplicate CRDS value in one gossip datagram",
                ));
            }
            if seen_keys.contains(&key) {
                return Err(CanonicalNetError::CrdsSanitize(
                    "equivocating CRDS values in one gossip datagram",
                ));
            }
            seen.insert((key.0, key.1, key.2, value.signature));
            seen_keys.insert(key);
        }
        pos += consumed;
        values.push(value);
    }
    if pos != datagram.len() {
        return Err(CanonicalNetError::TrailingBytes(datagram.len() - pos));
    }
    Ok(ParsedGossipValues { sender, values })
}

// ---------------------------------------------------------------------
// Leader-schedule derivation checks (seed, ordering, comparison)
// ---------------------------------------------------------------------

/// Canonical leader-schedule seed for an epoch: epoch as `u64`
/// LE in the first 8 bytes, remaining 24 bytes zero
/// (`leader_schedule_utils::leader_schedule`).
pub fn canonical_leader_schedule_seed(epoch: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&epoch.to_le_bytes());
    seed
}

/// Canonical stake ordering before weighted sampling: stake
/// descending, pubkey descending on ties, exact duplicates
/// removed (`sort_stakes`). Zero-stake entries are retained as
/// data (Agave's snapshot source normally excludes them; the
/// check below flags them rather than hiding them).
pub fn canonical_sort_stakes(entries: &[StakeEntry]) -> Vec<StakeEntry> {
    // One entry per validator (highest stake wins
    // deterministically) so weight cannot be double-counted.
    let mut by_validator: std::collections::BTreeMap<ValidatorId, StakeEntry> =
        std::collections::BTreeMap::new();
    for entry in entries {
        by_validator
            .entry(entry.validator)
            .and_modify(|e| {
                if entry.stake_lamports > e.stake_lamports {
                    *e = *entry;
                }
            })
            .or_insert(*entry);
    }
    let mut stakes: Vec<StakeEntry> = by_validator.into_values().collect();
    stakes.sort_unstable_by(|l, r| {
        if r.stake_lamports == l.stake_lamports {
            r.validator.cmp(&l.validator)
        } else {
            r.stake_lamports.cmp(&l.stake_lamports)
        }
    });
    stakes.dedup();
    stakes
}

/// One problem found checking a schedule against a stake
/// snapshot. An empty list means shape-consistent, **not**
/// derivation-proven: the ChaCha/WeightedIndex draw stream is
/// must-prove (see module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaderScheduleIssue {
    /// Scheduled leader absent from the stake snapshot.
    UnknownLeader(ValidatorId),
    /// Scheduled leader has zero stake in the snapshot; the
    /// canonical weighted draw can never pick it.
    ZeroStakeLeader(ValidatorId),
}

/// Checks every distinct scheduled leader against the snapshot.
pub fn check_leader_schedule_against_stakes(
    snapshot: &StakeSnapshot,
    schedule: &LeaderSchedule,
) -> Vec<LeaderScheduleIssue> {
    let mut issues = Vec::new();
    for (validator, _slots) in schedule.slot_counts() {
        match snapshot.stake_of(&validator) {
            None => issues.push(LeaderScheduleIssue::UnknownLeader(validator)),
            Some(0) => issues.push(LeaderScheduleIssue::ZeroStakeLeader(validator)),
            Some(_) => {}
        }
    }
    issues
}

/// Slot-by-slot comparison of two schedules over their overlap —
/// the differential harness a reference epoch schedule
/// (`getLeaderSchedule`/`getSlotLeaders`) is checked with once
/// one is pinned. `None` divergence over the full overlap is
/// agreement on those slots only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderScheduleComparison {
    pub slots_compared: u64,
    pub mismatches: u64,
    pub first_divergence: Option<(u64, ValidatorId, ValidatorId)>,
}

pub fn compare_leader_schedules(
    expected: &LeaderSchedule,
    actual: &LeaderSchedule,
) -> LeaderScheduleComparison {
    // Interval sweep over leader windows with checked
    // end arithmetic; work is O(windows), never O(slots), and
    // a window end that would overflow ends the overlap.
    let mut comparison = LeaderScheduleComparison {
        slots_compared: 0,
        mismatches: 0,
        first_divergence: None,
    };
    let (e_windows, a_windows) = (expected.windows(), actual.windows());
    let (mut ei, mut ai) = (0usize, 0usize);
    while ei < e_windows.len() && ai < a_windows.len() {
        let (e, a) = (&e_windows[ei], &a_windows[ai]);
        let (Some(e_end), Some(a_end)) = (e.end_slot_exclusive(), a.end_slot_exclusive()) else {
            break;
        };
        let start = e.start_slot.max(a.start_slot);
        let end = e_end.min(a_end);
        if start < end {
            let count = end - start;
            comparison.slots_compared += count;
            if e.leader != a.leader {
                comparison.mismatches += count;
                if comparison.first_divergence.is_none() {
                    comparison.first_divergence = Some((start, e.leader, a.leader));
                }
            }
        }
        if e_end <= a_end {
            ei += 1;
        }
        if a_end <= e_end {
            ai += 1;
        }
    }
    comparison
}

// ---------------------------------------------------------------------
// Turbine / QUIC framing subset (feasible-now only)
//
// In simple words: a Turbine shred is 1,203 or 1,228 bytes. This
// section proves the *envelope* such a shred can travel in over
// QUIC can be written and read back exactly, with hard size caps
// at every step, on one machine, contacting nobody.
//
// Provenance, exactly:
// * Variable-length integers, long/short packet headers, stream
//   IDs, and STREAM frames: RFC 9000 (sections 12.4, 16, 17, 19.8).
// * DATAGRAM frames (0x30/0x31): RFC 9221 section 4.
// * The payload is one canonical shred as already modelled by
//   `parse_canonical_shred` (SIMD-0504-shaped, see net_runtime).
//
// Local strictness beyond the RFCs, stated so it is not mistaken
// for a wire requirement: varints must use the shortest encoding
// (RFC 9000 permits longer forms; shortest-only removes encoding
// malleability), STREAM/DATAGRAM frames must carry an explicit
// length (so concatenated frames are unambiguous), one stream
// carries exactly one shred, chunks must arrive in order, and
// every count/size below is capped. A real QUIC stack may legally
// do more; this subset fails closed instead of guessing.
//
// What this is NOT: no handshake, TLS, keys, packet protection or
// decryption (real QUIC frame bytes are encrypted; the frame
// grammar here is the plaintext a QUIC library would hand up
// after decryption), no congestion/flow control, no Turbine
// retransmit tree or stake-weighted shuffle, no socket, no peer,
// no devnet/mainnet/live-cluster claim, and no claim that Agave's
// TVU-QUIC sender emits exactly this stream layout. That last
// point is must-prove against a reference client; the framing
// arithmetic and bounds are what is proven here.
// ---------------------------------------------------------------------

/// Label for every result from the Turbine/QUIC framing subset.
pub const TURBINE_QUIC_FRAMING_LABEL: &str = "Turbine/QUIC framing model only: RFC 9000/9221 \
    varint, packet-header, STREAM/DATAGRAM grammar and bounded one-shred reassembly over \
    plaintext frames; no handshake, TLS, decryption, socket, peer, Turbine tree, or live \
    cluster, and not proven byte-identical to an Agave TVU-QUIC sender";

/// Largest QUIC variable-length integer (2^62 - 1, RFC 9000 s16).
pub const QUIC_VARINT_MAX: u64 = (1u64 << 62) - 1;
/// The only long-header version this subset interprets: QUIC
/// version 1 (RFC 9000). Other versions are refused, never
/// decoded with v1 rules: QUIC version 2 (RFC 9369 s3.2, wire
/// value 0x6b3343cf) remaps every long-header packet-type value
/// (Initial 0b01, 0-RTT 0b10, Handshake 0b11, Retry 0b00), so
/// reading a v2 packet with the v1 mapping would mislabel e.g.
/// a v2 Retry as an Initial. Reserved/grease and draft versions
/// are likewise not v1 grammar. Short headers carry no version
/// on the wire; the negotiated version is the caller's to bind.
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
/// Largest connection ID length (RFC 9000 s17.2).
pub const QUIC_MAX_CONNECTION_ID_BYTES: usize = 20;
/// One shred is the largest Turbine payload: the coding shred.
pub const MAX_TURBINE_SHRED_BYTES: usize = CODING_SHRED_BYTES;
/// Local ceiling for one modelled QUIC packet / frame bundle,
/// aligned with the 1,232-byte UDP datagram ceiling used by the
/// rest of this module. A coding shred plus frame header exceeds
/// it, which is exactly why stream fragmentation exists below.
pub const MAX_TURBINE_QUIC_PACKET_BYTES: usize = MAX_UDP_DATAGRAM_BYTES;
/// Cap on frames in one modelled packet payload.
pub const MAX_TURBINE_QUIC_FRAMES_PER_PACKET: usize = 16;
/// Largest single frame this subset decodes standalone: type
/// varint (1) + stream ID varint (8) + offset varint (2, values
/// are shred-bounded) + length varint (2) + one coding shred.
/// A frame this large still cannot ride one modelled packet
/// (see [`MAX_TURBINE_QUIC_PACKET_BYTES`]); it is the bound for
/// handing one already-extracted frame to the decoder.
pub const MAX_TURBINE_QUIC_FRAME_BYTES: usize = 1 + 8 + 2 + 2 + CODING_SHRED_BYTES;
/// Cap on concurrently incomplete shred streams. Each buffers at
/// most [`MAX_TURBINE_SHRED_BYTES`], so worst-case reassembly
/// memory is 256 * 1,228 = 314,368 bytes plus map overhead.
pub const MAX_TURBINE_QUIC_STREAMS: usize = 256;
/// Cap on remembered completed stream IDs / shred identities
/// (replay suppression). Fail-closed when full: entries are never
/// evicted to make room, because eviction would reopen replay.
pub const MAX_TURBINE_QUIC_COMPLETED: usize = 4_096;

/// Errors from the Turbine/QUIC framing subset. Every variant is
/// a fail-closed rejection: no partial frame/shred is returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurbineQuicError {
    /// Varint value above 2^62 - 1, or an encoding whose value
    /// bits overflow the 62-bit space.
    VarintTooLarge(u64),
    /// Varint used a longer encoding than its value needs
    /// (local shortest-form rule; see section docs).
    NonCanonicalVarint,
    /// Input ended before the grammar was satisfied.
    Truncated { needed: usize, available: usize },
    /// Bytes remained after an exact-consumption parse.
    TrailingBytes(usize),
    /// Packet/frame bundle above the 1,232-byte local ceiling,
    /// or empty.
    OversizedPacket(usize),
    /// More than [`MAX_TURBINE_QUIC_FRAMES_PER_PACKET`] frames.
    TooManyFrames(usize),
    /// Frame type outside STREAM (0x08..=0x0f) / DATAGRAM
    /// (0x30/0x31). Other QUIC frames (ACK, CRYPTO, ...) belong
    /// to a real QUIC stack, not this Turbine subset.
    UnknownFrameType(u64),
    /// STREAM frame without the LEN bit, or DATAGRAM 0x30
    /// without a length: rejected so frame boundaries are never
    /// inferred from "rest of packet".
    MissingFrameLength,
    /// Payload/offset arithmetic outside one-shred bounds
    /// (offset or offset+len above 1,228, empty non-FIN chunk,
    /// chunk size 0 or above the shred ceiling, ...).
    FrameOutOfBounds(&'static str),
    /// Stream is not unidirectional, or was initiated by the
    /// wrong side for this reassembler's configured direction.
    WrongStreamKind { stream_id: u64 },
    /// Chunk offset is not exactly the buffered length: gaps,
    /// overlaps, and retransmitted ranges are all refused
    /// (in-order delivery is the local contract).
    OutOfOrderChunk { expected: usize, got: u64 },
    /// FIN arrived but the buffered bytes are not exactly one
    /// canonical shred (wrong length, variant, version, ...).
    InvalidShred(CanonicalShredError),
    /// Stream ID already completed (or terminally failed): a
    /// second shred on one stream is never accepted.
    StreamReplay(u64),
    /// Same shred identity (slot, index, kind) already completed
    /// on another stream or as a datagram.
    DuplicateShred { slot: u64, index: u32 },
    /// Incomplete-stream cap reached.
    TooManyStreams(usize),
    /// Completed/replay memory cap reached; fail closed rather
    /// than evicting replay state.
    CompletedCacheFull(usize),
    /// Packet-header grammar violation (fixed/reserved bits,
    /// connection-ID length, length-field mismatch, ...).
    InvalidPacketHeader(&'static str),
    /// Version-negotiation packet (version 0), a long-header
    /// version other than QUIC v1, or a packet type presented
    /// where a data packet was required: recognised, never
    /// treated as shred-carrying, and never decoded with
    /// another version's packet-type mapping.
    UnsupportedPacket(&'static str),
}

impl fmt::Display for TurbineQuicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TurbineQuicError {}

impl From<CanonicalShredError> for TurbineQuicError {
    fn from(err: CanonicalShredError) -> Self {
        Self::InvalidShred(err)
    }
}

/// Encodes one QUIC variable-length integer in shortest form
/// (RFC 9000 s16: 1/2/4/8 bytes for 6/14/30/62 value bits).
pub fn encode_quic_varint(value: u64) -> Result<Vec<u8>, TurbineQuicError> {
    if value > QUIC_VARINT_MAX {
        return Err(TurbineQuicError::VarintTooLarge(value));
    }
    let (len, prefix): (usize, u8) = if value < 1 << 6 {
        (1, 0x00)
    } else if value < 1 << 14 {
        (2, 0x40)
    } else if value < 1 << 30 {
        (4, 0x80)
    } else {
        (8, 0xc0)
    };
    let mut out = value.to_be_bytes()[8 - len..].to_vec();
    out[0] |= prefix;
    Ok(out)
}

/// Decodes one QUIC variable-length integer, returning the value
/// and bytes consumed. Shortest form only (local rule).
pub fn decode_quic_varint(bytes: &[u8]) -> Result<(u64, usize), TurbineQuicError> {
    let first = *bytes.first().ok_or(TurbineQuicError::Truncated {
        needed: 1,
        available: 0,
    })?;
    let len = 1usize << (first >> 6);
    if bytes.len() < len {
        return Err(TurbineQuicError::Truncated {
            needed: len,
            available: bytes.len(),
        });
    }
    let mut value = u64::from(first & 0x3f);
    for &byte in &bytes[1..len] {
        value = (value << 8) | u64::from(byte);
    }
    // Shortest-form check: the value must not fit a smaller form.
    let minimal = if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    };
    if len != minimal {
        return Err(TurbineQuicError::NonCanonicalVarint);
    }
    Ok((value, len))
}

/// Which side initiated a QUIC stream (low bit of the stream ID,
/// RFC 9000 s2.1). Turbine direction is a deployment choice --
/// the sender may be the QUIC client (it dialled) or server --
/// so it is configured, never assumed from Agave behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurbineQuicInitiator {
    Client,
    Server,
}

/// Stream-ID classification (RFC 9000 s2.1): low two bits are
/// initiator (0 client, 1 server) and directionality
/// (0 bidirectional, 1 unidirectional).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicStreamKind {
    ClientBidirectional,
    ServerBidirectional,
    ClientUnidirectional,
    ServerUnidirectional,
}

pub fn quic_stream_kind(stream_id: u64) -> QuicStreamKind {
    match stream_id & 0b11 {
        0 => QuicStreamKind::ClientBidirectional,
        1 => QuicStreamKind::ServerBidirectional,
        2 => QuicStreamKind::ClientUnidirectional,
        _ => QuicStreamKind::ServerUnidirectional,
    }
}

fn check_turbine_stream_id(
    stream_id: u64,
    initiator: TurbineQuicInitiator,
) -> Result<(), TurbineQuicError> {
    if stream_id > QUIC_VARINT_MAX {
        return Err(TurbineQuicError::VarintTooLarge(stream_id));
    }
    let expected = match initiator {
        TurbineQuicInitiator::Client => QuicStreamKind::ClientUnidirectional,
        TurbineQuicInitiator::Server => QuicStreamKind::ServerUnidirectional,
    };
    if quic_stream_kind(stream_id) != expected {
        return Err(TurbineQuicError::WrongStreamKind { stream_id });
    }
    Ok(())
}

/// One decoded Turbine-carrying QUIC frame over plaintext bytes.
/// A STREAM frame carries a chunk of one shred; a DATAGRAM frame
/// carries exactly one whole canonical shred (header included so
/// callers never re-parse to learn slot/index).
#[derive(Debug)]
pub enum TurbineQuicFrame<'a> {
    Stream {
        stream_id: u64,
        offset: u64,
        fin: bool,
        payload: &'a [u8],
    },
    Datagram {
        header: CanonicalShredHeader,
        payload: &'a [u8],
    },
}

/// Encodes one STREAM frame (RFC 9000 s19.8) with explicit
/// length; the offset field is present iff `offset > 0`
/// (canonical choice). Bounds: payload fits one shred, and
/// `offset + payload.len()` stays within the shred ceiling; an
/// empty payload is only meaningful as a bare FIN.
pub fn encode_turbine_quic_stream_frame(
    stream_id: u64,
    offset: u64,
    fin: bool,
    payload: &[u8],
) -> Result<Vec<u8>, TurbineQuicError> {
    if stream_id > QUIC_VARINT_MAX {
        return Err(TurbineQuicError::VarintTooLarge(stream_id));
    }
    let end = offset
        .checked_add(payload.len() as u64)
        .ok_or(TurbineQuicError::FrameOutOfBounds("stream offset overflow"))?;
    if end > MAX_TURBINE_SHRED_BYTES as u64 {
        return Err(TurbineQuicError::FrameOutOfBounds(
            "stream chunk ends beyond one-shred ceiling",
        ));
    }
    if payload.is_empty() && !fin {
        return Err(TurbineQuicError::FrameOutOfBounds(
            "empty non-FIN stream chunk",
        ));
    }
    // Type byte: 0x08 | OFF(0x04) | LEN(0x02) | FIN(0x01).
    let mut out = vec![0x08 | 0x02 | if offset > 0 { 0x04 } else { 0 } | u8::from(fin)];
    out.extend(encode_quic_varint(stream_id)?);
    if offset > 0 {
        out.extend(encode_quic_varint(offset)?);
    }
    out.extend(encode_quic_varint(payload.len() as u64)?);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encodes one DATAGRAM frame (RFC 9221 s4, type 0x31 with
/// explicit length) carrying exactly one canonical shred. The
/// shred is validated before encoding, so this function can
/// never emit a frame its own decoder would reject.
pub fn encode_turbine_quic_datagram_frame(
    shred: &[u8],
    expected_shred_version: Option<u16>,
) -> Result<Vec<u8>, TurbineQuicError> {
    parse_canonical_shred(shred, expected_shred_version)?;
    let mut out = vec![0x31];
    out.extend(encode_quic_varint(shred.len() as u64)?);
    out.extend_from_slice(shred);
    Ok(out)
}

/// Splits one canonical shred into STREAM frames of at most
/// `max_payload_per_frame` payload bytes, FIN on the last frame
/// only. This is the fragmentation a coding shred needs: at
/// 1,228 bytes plus header it cannot fit the 1,232-byte packet
/// ceiling in one frame. Frame count is bounded by the shred
/// ceiling divided by a non-zero chunk size.
pub fn encode_turbine_quic_stream_frames(
    stream_id: u64,
    initiator: TurbineQuicInitiator,
    shred: &[u8],
    max_payload_per_frame: usize,
    expected_shred_version: Option<u16>,
) -> Result<Vec<Vec<u8>>, TurbineQuicError> {
    check_turbine_stream_id(stream_id, initiator)?;
    if max_payload_per_frame == 0 || max_payload_per_frame > MAX_TURBINE_SHRED_BYTES {
        return Err(TurbineQuicError::FrameOutOfBounds(
            "chunk size outside 1..=1228",
        ));
    }
    parse_canonical_shred(shred, expected_shred_version)?;
    let mut frames = Vec::with_capacity(shred.len().div_ceil(max_payload_per_frame));
    let mut offset = 0usize;
    while offset < shred.len() {
        let end = (offset + max_payload_per_frame).min(shred.len());
        frames.push(encode_turbine_quic_stream_frame(
            stream_id,
            offset as u64,
            end == shred.len(),
            &shred[offset..end],
        )?);
        offset = end;
    }
    Ok(frames)
}

/// Decodes exactly one frame from the front of `bytes`,
/// returning it and the bytes consumed. Strict local rules:
/// explicit length required, STREAM chunk within one-shred
/// bounds, DATAGRAM payload exactly one canonical shred of the
/// expected version. Trailing bytes are the caller's to parse as
/// further frames (see [`decode_turbine_quic_packet_frames`]).
pub fn decode_turbine_quic_frame(
    bytes: &[u8],
    expected_shred_version: Option<u16>,
) -> Result<(TurbineQuicFrame<'_>, usize), TurbineQuicError> {
    if bytes.is_empty() || bytes.len() > MAX_TURBINE_QUIC_FRAME_BYTES {
        return Err(TurbineQuicError::OversizedPacket(bytes.len()));
    }
    let (frame_type, mut pos) = decode_quic_varint(bytes)?;
    match frame_type {
        0x08..=0x0f => {
            let fin = frame_type & 0x01 != 0;
            if frame_type & 0x02 == 0 {
                return Err(TurbineQuicError::MissingFrameLength);
            }
            let (stream_id, used) = decode_quic_varint(&bytes[pos..])?;
            pos += used;
            let offset = if frame_type & 0x04 != 0 {
                let (offset, used) = decode_quic_varint(&bytes[pos..])?;
                pos += used;
                if offset == 0 {
                    // Canonical form omits the offset field at 0;
                    // accepting both spellings is malleability.
                    return Err(TurbineQuicError::FrameOutOfBounds(
                        "offset field present with value zero",
                    ));
                }
                offset
            } else {
                0
            };
            let (length, used) = decode_quic_varint(&bytes[pos..])?;
            pos += used;
            let end = offset
                .checked_add(length)
                .ok_or(TurbineQuicError::FrameOutOfBounds("stream offset overflow"))?;
            if end > MAX_TURBINE_SHRED_BYTES as u64 {
                return Err(TurbineQuicError::FrameOutOfBounds(
                    "stream chunk ends beyond one-shred ceiling",
                ));
            }
            if length == 0 && !fin {
                return Err(TurbineQuicError::FrameOutOfBounds(
                    "empty non-FIN stream chunk",
                ));
            }
            let length = length as usize;
            if bytes.len() - pos < length {
                return Err(TurbineQuicError::Truncated {
                    needed: length,
                    available: bytes.len() - pos,
                });
            }
            Ok((
                TurbineQuicFrame::Stream {
                    stream_id,
                    offset,
                    fin,
                    payload: &bytes[pos..pos + length],
                },
                pos + length,
            ))
        }
        0x30 => Err(TurbineQuicError::MissingFrameLength),
        0x31 => {
            let (length, used) = decode_quic_varint(&bytes[pos..])?;
            pos += used;
            if length != DATA_SHRED_BYTES as u64 && length != CODING_SHRED_BYTES as u64 {
                return Err(TurbineQuicError::FrameOutOfBounds(
                    "datagram payload is not one shred length",
                ));
            }
            let length = length as usize;
            if bytes.len() - pos < length {
                return Err(TurbineQuicError::Truncated {
                    needed: length,
                    available: bytes.len() - pos,
                });
            }
            let payload = &bytes[pos..pos + length];
            let header = parse_canonical_shred(payload, expected_shred_version)?;
            Ok((TurbineQuicFrame::Datagram { header, payload }, pos + length))
        }
        other => Err(TurbineQuicError::UnknownFrameType(other)),
    }
}

/// Decodes a whole modelled packet payload: concatenated frames,
/// exact consumption, at most
/// [`MAX_TURBINE_QUIC_FRAMES_PER_PACKET`] frames and
/// [`MAX_TURBINE_QUIC_PACKET_BYTES`] bytes, every STREAM frame on
/// a unidirectional stream from `initiator`. This is plaintext
/// frame grammar only -- a real QUIC packet payload is encrypted
/// and only a QUIC stack can produce these bytes.
pub fn decode_turbine_quic_packet_frames(
    bytes: &[u8],
    initiator: TurbineQuicInitiator,
    expected_shred_version: Option<u16>,
) -> Result<Vec<TurbineQuicFrame<'_>>, TurbineQuicError> {
    if bytes.is_empty() || bytes.len() > MAX_TURBINE_QUIC_PACKET_BYTES {
        return Err(TurbineQuicError::OversizedPacket(bytes.len()));
    }
    let mut frames = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if frames.len() >= MAX_TURBINE_QUIC_FRAMES_PER_PACKET {
            return Err(TurbineQuicError::TooManyFrames(frames.len() + 1));
        }
        let (frame, used) = decode_turbine_quic_frame(&bytes[pos..], expected_shred_version)?;
        if let TurbineQuicFrame::Stream { stream_id, .. } = frame {
            check_turbine_stream_id(stream_id, initiator)?;
        }
        pos += used;
        frames.push(frame);
    }
    Ok(frames)
}

/// Long-header packet types (RFC 9000 s17.2, bits 4-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicLongPacketType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

/// Parsed QUIC packet-header grammar. Header only: the packet
/// number and payload that follow are protected/encrypted in a
/// real connection, and nothing here decrypts or authenticates
/// them. `header_len` is where the packet-number field starts
/// (long) or the destination connection ID ends (short).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicPacketHeader {
    Long {
        packet_type: QuicLongPacketType,
        version: u32,
        destination_connection_id: Vec<u8>,
        source_connection_id: Vec<u8>,
        /// Initial only: token length in bytes.
        token_len: Option<u64>,
        /// Initial/0-RTT/Handshake: length field value (packet
        /// number + protected payload). `None` for Retry, which
        /// has no length field.
        length: Option<u64>,
        packet_number_len: Option<usize>,
        header_len: usize,
    },
    Short {
        spin_bit: bool,
        key_phase: bool,
        packet_number_len: usize,
        destination_connection_id: Vec<u8>,
        header_len: usize,
    },
}

/// AEAD authentication tag length assumed for the strict
/// minimum-payload check (RFC 9001 packet protection). Grammar
/// bound only; no tag is verified here.
pub const QUIC_AEAD_TAG_BYTES: usize = 16;

/// Parses one QUIC packet header with strict bounds: total
/// packet within the 1,232-byte local ceiling, fixed bit set,
/// reserved bits zero, connection IDs at most 20 bytes, Initial
/// token and length fields exactly consistent with the bytes
/// present, and enough room after the header for the packet
/// number plus an AEAD tag. `short_dcid_len` is the locally
/// chosen destination connection ID length a short header must
/// be read with (RFC 9000 s17.3: it is not on the wire); it is
/// required for short headers and ignored for long headers.
/// Version-negotiation (version 0) is recognised and refused,
/// as is every long-header version other than
/// [`QUIC_VERSION_1`] (v2 remaps the packet-type values, so v1
/// decoding of it would mislabel packets), and a Retry with a
/// zero-length token (RFC 9000 s17.2.5.2).
pub fn parse_quic_packet_header(
    packet: &[u8],
    short_dcid_len: Option<usize>,
) -> Result<QuicPacketHeader, TurbineQuicError> {
    if packet.is_empty() || packet.len() > MAX_TURBINE_QUIC_PACKET_BYTES {
        return Err(TurbineQuicError::OversizedPacket(packet.len()));
    }
    let first = packet[0];
    if first & 0x40 == 0 {
        return Err(TurbineQuicError::InvalidPacketHeader("fixed bit not set"));
    }
    if first & 0x80 == 0 {
        // Short header: form 0, fixed 1, spin, reserved 00,
        // key phase, packet-number length - 1.
        if first & 0x18 != 0 {
            return Err(TurbineQuicError::InvalidPacketHeader(
                "short-header reserved bits nonzero",
            ));
        }
        let dcid_len = short_dcid_len.ok_or(TurbineQuicError::InvalidPacketHeader(
            "short header needs a known dcid length",
        ))?;
        if dcid_len > QUIC_MAX_CONNECTION_ID_BYTES {
            return Err(TurbineQuicError::InvalidPacketHeader(
                "dcid length above 20",
            ));
        }
        let packet_number_len = usize::from(first & 0x03) + 1;
        let header_len = 1 + dcid_len;
        if packet.len() < header_len + packet_number_len + QUIC_AEAD_TAG_BYTES {
            return Err(TurbineQuicError::Truncated {
                needed: header_len + packet_number_len + QUIC_AEAD_TAG_BYTES,
                available: packet.len(),
            });
        }
        return Ok(QuicPacketHeader::Short {
            spin_bit: first & 0x20 != 0,
            key_phase: first & 0x04 != 0,
            packet_number_len,
            destination_connection_id: packet[1..header_len].to_vec(),
            header_len,
        });
    }
    // Long header.
    if packet.len() < 5 {
        return Err(TurbineQuicError::Truncated {
            needed: 5,
            available: packet.len(),
        });
    }
    let version = u32::from_be_bytes(packet[1..5].try_into().expect("4 bytes"));
    if version == 0 {
        return Err(TurbineQuicError::UnsupportedPacket(
            "version negotiation carries no shreds",
        ));
    }
    if version != QUIC_VERSION_1 {
        // Fail closed rather than mislabel: the packet-type
        // mapping below is v1-only, and v2 (RFC 9369) remaps
        // every type value. Supporting another version means
        // adding its mapping explicitly, not reusing this one.
        return Err(TurbineQuicError::UnsupportedPacket(
            "unsupported QUIC version: only version 1 long-header grammar is modelled",
        ));
    }
    let packet_type = match (first >> 4) & 0x03 {
        0 => QuicLongPacketType::Initial,
        1 => QuicLongPacketType::ZeroRtt,
        2 => QuicLongPacketType::Handshake,
        _ => QuicLongPacketType::Retry,
    };
    // Reserved bits must be zero except on Retry, where the low
    // four bits are unused (RFC 9000 s17.2.5).
    if packet_type != QuicLongPacketType::Retry && first & 0x0c != 0 {
        return Err(TurbineQuicError::InvalidPacketHeader(
            "long-header reserved bits nonzero",
        ));
    }
    let mut pos = 5usize;
    let read_cid = |packet: &[u8], pos: &mut usize| -> Result<Vec<u8>, TurbineQuicError> {
        let len = *packet.get(*pos).ok_or(TurbineQuicError::Truncated {
            needed: 1,
            available: 0,
        })? as usize;
        *pos += 1;
        if len > QUIC_MAX_CONNECTION_ID_BYTES {
            return Err(TurbineQuicError::InvalidPacketHeader(
                "connection id length above 20",
            ));
        }
        if packet.len() - *pos < len {
            return Err(TurbineQuicError::Truncated {
                needed: len,
                available: packet.len() - *pos,
            });
        }
        let cid = packet[*pos..*pos + len].to_vec();
        *pos += len;
        Ok(cid)
    };
    let destination_connection_id = read_cid(packet, &mut pos)?;
    let source_connection_id = read_cid(packet, &mut pos)?;
    if packet_type == QuicLongPacketType::Retry {
        // Retry token + 16-byte integrity tag fill the rest.
        // The token must be non-empty: RFC 9000 s17.2.5.2
        // requires discarding a Retry with a zero-length Retry
        // Token field, so exactly-tag-sized remainder refuses.
        // Grammar only: the tag is not verified and Retry
        // carries no shred.
        if packet.len() - pos <= QUIC_AEAD_TAG_BYTES {
            return Err(TurbineQuicError::InvalidPacketHeader(
                "retry packet with empty retry token",
            ));
        }
        return Ok(QuicPacketHeader::Long {
            packet_type,
            version,
            destination_connection_id,
            source_connection_id,
            token_len: None,
            length: None,
            packet_number_len: None,
            header_len: pos,
        });
    }
    let token_len = if packet_type == QuicLongPacketType::Initial {
        let (token_len, used) = decode_quic_varint(&packet[pos..])?;
        pos += used;
        if token_len > (packet.len() - pos) as u64 {
            return Err(TurbineQuicError::InvalidPacketHeader(
                "initial token length beyond packet",
            ));
        }
        pos += token_len as usize;
        Some(token_len)
    } else {
        None
    };
    let (length, used) = decode_quic_varint(&packet[pos..])?;
    pos += used;
    let packet_number_len = usize::from(first & 0x03) + 1;
    // Length covers packet number + protected payload and must
    // consume the rest of the datagram exactly in this
    // one-packet-per-datagram model (coalesced packets are a
    // real stack's job; refusing them fails closed).
    if length != (packet.len() - pos) as u64 {
        return Err(TurbineQuicError::InvalidPacketHeader(
            "length field does not consume packet exactly",
        ));
    }
    if length < (packet_number_len + QUIC_AEAD_TAG_BYTES) as u64 {
        return Err(TurbineQuicError::InvalidPacketHeader(
            "protected payload shorter than packet number plus tag",
        ));
    }
    Ok(QuicPacketHeader::Long {
        packet_type,
        version,
        destination_connection_id,
        source_connection_id,
        token_len,
        length: Some(length),
        packet_number_len: Some(packet_number_len),
        header_len: pos,
    })
}

/// One completed Turbine shred from the reassembler: exact shred
/// bytes plus their parsed header. `stream_id` is `None` for a
/// DATAGRAM-carried shred. Completion proves framing and shred
/// grammar only -- leader signature, Merkle proof, FEC, and
/// Turbine-tree provenance are other layers' checks.
#[derive(Debug)]
pub struct CompletedTurbineShred {
    pub stream_id: Option<u64>,
    pub header: CanonicalShredHeader,
    pub shred: Vec<u8>,
}

/// Strictly bounded one-shred-per-stream reassembler.
///
/// Contract: unidirectional streams from the configured
/// initiator only; chunks in exact order (offset == buffered
/// length, so gaps/overlaps/retransmits refuse); at most
/// [`MAX_TURBINE_QUIC_STREAMS`] incomplete streams each buffering
/// at most one shred (a FIN on a new stream retains no buffer
/// and is not refused by that cap); FIN and abort are terminal
/// whatever the outcome (a failed or aborted stream ID can
/// never be retried or restarted); completed stream IDs
/// and shred identities are remembered up to
/// [`MAX_TURBINE_QUIC_COMPLETED`] with fail-closed refusal --
/// never eviction -- beyond that. No timers or sockets: expiry
/// policy belongs to the caller, which can [`Self::abort_stream`]
/// incomplete streams to reclaim their slots.
#[derive(Debug)]
pub struct TurbineQuicReassembler {
    initiator: TurbineQuicInitiator,
    expected_shred_version: Option<u16>,
    incomplete: std::collections::BTreeMap<u64, Vec<u8>>,
    completed_streams: BTreeSet<u64>,
    completed_shreds: BTreeSet<(u64, u32, u8)>,
}

impl TurbineQuicReassembler {
    pub fn new(initiator: TurbineQuicInitiator, expected_shred_version: Option<u16>) -> Self {
        Self {
            initiator,
            expected_shred_version,
            incomplete: std::collections::BTreeMap::new(),
            completed_streams: BTreeSet::new(),
            completed_shreds: BTreeSet::new(),
        }
    }

    pub fn incomplete_streams(&self) -> usize {
        self.incomplete.len()
    }

    /// Total buffered bytes; bounded by
    /// `MAX_TURBINE_QUIC_STREAMS * MAX_TURBINE_SHRED_BYTES`.
    pub fn buffered_bytes(&self) -> usize {
        self.incomplete.values().map(Vec::len).sum()
    }

    pub fn completed_count(&self) -> usize {
        self.completed_shreds.len()
    }

    /// Drops one incomplete stream (RESET_STREAM / timeout
    /// model), reclaiming its slot. The stream ID is terminal:
    /// it is recorded with the completed/failed IDs, so the
    /// same ID can never be restarted from offset 0 afterwards
    /// (a QUIC stream ID is never reusable). The shred identity
    /// is not poisoned -- the same shred may still complete on
    /// a different stream or as a datagram. Returns whether an
    /// incomplete stream was aborted; `false` when none was
    /// present, or when terminal-ID memory is at its cap, in
    /// which case the incomplete stream is retained rather
    /// than dropped unrecorded (dropping it would reopen the
    /// ID, so fail closed and let the caller retry after the
    /// reassembler is replaced).
    pub fn abort_stream(&mut self, stream_id: u64) -> bool {
        if !self.incomplete.contains_key(&stream_id) {
            return false;
        }
        if self.completed_streams.len() >= MAX_TURBINE_QUIC_COMPLETED {
            return false;
        }
        self.incomplete.remove(&stream_id);
        self.completed_streams.insert(stream_id);
        true
    }

    fn shred_key(header: &CanonicalShredHeader) -> (u64, u32, u8) {
        let kind = match header.kind {
            CanonicalShredKind::Data => 0,
            CanonicalShredKind::Coding => 1,
        };
        (header.slot, header.index, kind)
    }

    fn finish_shred(
        &mut self,
        stream_id: Option<u64>,
        shred: Vec<u8>,
    ) -> Result<CompletedTurbineShred, TurbineQuicError> {
        let header = parse_canonical_shred(&shred, self.expected_shred_version)?;
        let key = Self::shred_key(&header);
        if self.completed_shreds.contains(&key) {
            return Err(TurbineQuicError::DuplicateShred {
                slot: header.slot,
                index: header.index,
            });
        }
        if self.completed_shreds.len() >= MAX_TURBINE_QUIC_COMPLETED {
            return Err(TurbineQuicError::CompletedCacheFull(
                self.completed_shreds.len(),
            ));
        }
        self.completed_shreds.insert(key);
        Ok(CompletedTurbineShred {
            stream_id,
            header,
            shred,
        })
    }

    /// Feeds one decoded frame. Returns `Ok(Some(..))` exactly
    /// when a shred completes (stream FIN with a valid shred, or
    /// any DATAGRAM frame), `Ok(None)` for an accepted non-final
    /// chunk. On any error nothing is completed; a FIN error is
    /// terminal for that stream ID.
    pub fn push_frame(
        &mut self,
        frame: &TurbineQuicFrame<'_>,
    ) -> Result<Option<CompletedTurbineShred>, TurbineQuicError> {
        match frame {
            TurbineQuicFrame::Datagram { payload, .. } => {
                // Re-validate against this reassembler's version
                // expectation; the frame decoder may have used a
                // different one.
                self.finish_shred(None, payload.to_vec()).map(Some)
            }
            TurbineQuicFrame::Stream {
                stream_id,
                offset,
                fin,
                payload,
            } => {
                check_turbine_stream_id(*stream_id, self.initiator)?;
                if self.completed_streams.contains(stream_id) {
                    return Err(TurbineQuicError::StreamReplay(*stream_id));
                }
                let buffered = self.incomplete.get(stream_id).map_or(0, Vec::len);
                if *offset != buffered as u64 {
                    return Err(TurbineQuicError::OutOfOrderChunk {
                        expected: buffered,
                        got: *offset,
                    });
                }
                if buffered + payload.len() > MAX_TURBINE_SHRED_BYTES {
                    return Err(TurbineQuicError::FrameOutOfBounds(
                        "stream chunk ends beyond one-shred ceiling",
                    ));
                }
                if payload.is_empty() && !fin {
                    return Err(TurbineQuicError::FrameOutOfBounds(
                        "empty non-FIN stream chunk",
                    ));
                }
                // The incomplete-stream cap bounds retained
                // buffers, so it applies only to a chunk that
                // will be retained. A FIN chunk on a new stream
                // (the single-frame shred case) buffers nothing
                // after this call and is bounded instead by the
                // terminal-ID cap below; refusing it here would
                // let 256 stalled streams block every complete
                // shred behind them.
                if !fin
                    && !self.incomplete.contains_key(stream_id)
                    && self.incomplete.len() >= MAX_TURBINE_QUIC_STREAMS
                {
                    return Err(TurbineQuicError::TooManyStreams(self.incomplete.len()));
                }
                // FIN is terminal even if the shred is invalid
                // or a duplicate, and even if replay memory is
                // full: record the stream before finishing so it
                // can never be retried. The completed-stream set
                // is itself bounded by the same fail-closed cap
                // via completed_shreds on success; terminal
                // failures additionally refuse new FINs once the
                // set reaches the cap.
                if *fin && self.completed_streams.len() >= MAX_TURBINE_QUIC_COMPLETED {
                    self.incomplete.remove(stream_id);
                    return Err(TurbineQuicError::CompletedCacheFull(
                        self.completed_streams.len(),
                    ));
                }
                let mut buffer = self.incomplete.remove(stream_id).unwrap_or_default();
                buffer.extend_from_slice(payload);
                if !fin {
                    self.incomplete.insert(*stream_id, buffer);
                    return Ok(None);
                }
                self.completed_streams.insert(*stream_id);
                self.finish_shred(Some(*stream_id), buffer).map(Some)
            }
        }
    }
}

// ---------------------------------------------------------------------
// Localhost peer session: handshake + gossip + Turbine + QUIC framing
//
// Feasible-now live-node subset, exactly: two ephemeral loopback
// UDP endpoints (connected sockets, so the kernel already filters
// other sources, plus an explicit source-address check on every
// datagram) exchanging (1) a signature-verified gossip push/pull
// bound to a pinned sender, (2) a leader-authenticated Turbine
// shred bound to a pinned leader key and shred version, and
// (3) QUIC STREAM/DATAGRAM *framing* bytes carrying the same
// shred through the bounded reassembler, with replay/duplicate
// rejection counted. `run_loopback_peer_proof` additionally runs
// the localhost TCP Hello/HelloAck handshake (pinned peer id)
// from `net_runtime` before the datagram phases.
//
// What this is not: no external peer (non-loopback destinations
// and sources are refused), no gossip CRDS state machine or
// prune/pull selection, no Turbine tree/retransmit to a cluster,
// no QUIC handshake/TLS/packet protection (framing bytes ride
// plain loopback UDP here, which is a test transport, not QUIC),
// no consensus, vote, block production, devnet or mainnet. A
// passing proof shows the local checks compose over real
// sockets; it is not live-validator evidence.
// ---------------------------------------------------------------------

/// Honest scope label for every loopback peer result.
pub const LOOPBACK_PEER_LABEL: &str = "localhost peer proof only: ephemeral loopback UDP \
    endpoints plus localhost TCP handshake, signature-verified gossip bound to a pinned \
    sender, leader-authenticated Turbine shred, QUIC framing bytes over plain UDP (no QUIC \
    handshake/TLS/transport); no external peer, no vote/block, no devnet/mainnet, \
    not a live validator";

/// Hard cap on one loopback peer send/receive timeout.
pub const MAX_LOOPBACK_PEER_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap on remembered accepted-datagram fingerprints (replay
/// suppression for gossip/shred datagrams). Fail-closed when
/// full: entries are never evicted, because eviction would
/// reopen replay of the evicted datagram.
pub const MAX_LOOPBACK_REPLAY_ENTRIES: usize = 4_096;

/// Pinned expectations for one loopback peer session. Every field
/// is caller-supplied schedule/identity data; the endpoint holds
/// no keys and signs nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopbackPeerConfig {
    /// Gossip sender pubkey every accepted push/pull must claim.
    pub expected_gossip_sender: [u8; 32],
    /// Scheduled-leader pubkey Turbine shreds must verify under.
    pub scheduled_leader: [u8; 32],
    /// Shred version every accepted shred/frame must carry.
    /// Zero is refused as a local policy: it is the unset field
    /// value, and pinning it would accept unversioned shreds.
    pub shred_version: u16,
    /// Per-datagram send/receive timeout, `(0, 10s]`.
    pub timeout: Duration,
}

impl LoopbackPeerConfig {
    pub fn validate(&self) -> Result<(), LoopbackPeerError> {
        if self.expected_gossip_sender == [0u8; 32] {
            return Err(LoopbackPeerError::InvalidConfig(
                "expected_gossip_sender must be non-zero",
            ));
        }
        if self.scheduled_leader == [0u8; 32] {
            return Err(LoopbackPeerError::InvalidConfig(
                "scheduled_leader must be non-zero",
            ));
        }
        if self.shred_version == 0 {
            return Err(LoopbackPeerError::InvalidConfig(
                "shred_version must be non-zero",
            ));
        }
        if self.timeout.is_zero() || self.timeout > MAX_LOOPBACK_PEER_TIMEOUT {
            return Err(LoopbackPeerError::InvalidConfig(
                "timeout outside (0, MAX_LOOPBACK_PEER_TIMEOUT]",
            ));
        }
        Ok(())
    }
}

/// Exact counters for one endpoint. Every received datagram ends
/// in exactly one terminal bucket, which
/// [`LoopbackPeerMetrics::check_invariants`] verifies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoopbackPeerMetrics {
    pub sent: u64,
    pub send_rejected: u64,
    pub received: u64,
    pub accepted_gossip: u64,
    pub accepted_shreds: u64,
    pub accepted_quic_frames: u64,
    pub completed_quic_shreds: u64,
    pub rejected_replay: u64,
    pub rejected_invalid: u64,
    pub rejected_oversized: u64,
    pub source_mismatches: u64,
    pub timeouts: u64,
}

impl LoopbackPeerMetrics {
    pub fn check_invariants(&self) -> bool {
        self.received
            == self
                .accepted_gossip
                .saturating_add(self.accepted_shreds)
                .saturating_add(self.accepted_quic_frames)
                .saturating_add(self.rejected_replay)
                .saturating_add(self.rejected_invalid)
                .saturating_add(self.rejected_oversized)
                .saturating_add(self.source_mismatches)
            && self.completed_quic_shreds <= self.accepted_quic_frames
    }
}

/// Why one loopback peer operation was refused. Every variant is
/// fail-closed: nothing partial is accepted, and the endpoint
/// stays usable after a rejected datagram (the rejection is
/// counted, the next datagram is judged on its own).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopbackPeerError {
    InvalidConfig(&'static str),
    /// Send/receive attempted before `connect_peer` pinned a peer.
    NotConnected,
    /// A second, different peer was offered after pinning.
    PeerAlreadyPinned,
    NonLoopbackPeer(SocketAddr),
    /// Peer address is this endpoint's own address or port 0.
    SelfOrZeroPortPeer(SocketAddr),
    Io(io::ErrorKind),
    Timeout,
    SourceMismatch {
        expected: SocketAddr,
        got: SocketAddr,
    },
    OversizedDatagram {
        len: usize,
    },
    /// Exact datagram already accepted once in this session.
    Replay,
    ReplayCacheFull,
    Gossip(CanonicalNetError),
    /// Shred parse/root/leader-signature authentication failed.
    ShredNotAuthenticated,
    Quic(TurbineQuicError),
    /// Localhost TCP handshake phase failed.
    Handshake(String),
    /// A datagram that had to be rejected was accepted; the
    /// proof fails rather than reporting success.
    UnexpectedAcceptance(&'static str),
}

impl fmt::Display for LoopbackPeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for LoopbackPeerError {}

/// One ephemeral loopback UDP endpoint pinned to at most one
/// peer. See the section docs for the exact scope.
pub struct LoopbackPeerEndpoint {
    socket: UdpSocket,
    config: LoopbackPeerConfig,
    peer: Option<SocketAddr>,
    reassembler: TurbineQuicReassembler,
    seen: BTreeSet<[u8; 32]>,
    metrics: LoopbackPeerMetrics,
}

impl LoopbackPeerEndpoint {
    /// Validates config, then binds `127.0.0.1:0`. No other bind
    /// is offered: a fixed or non-loopback port cannot be asked
    /// for through this API.
    pub fn bind(config: LoopbackPeerConfig) -> Result<Self, LoopbackPeerError> {
        config.validate()?;
        let socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .map_err(|err| LoopbackPeerError::Io(err.kind()))?;
        socket
            .set_read_timeout(Some(config.timeout))
            .map_err(|err| LoopbackPeerError::Io(err.kind()))?;
        socket
            .set_write_timeout(Some(config.timeout))
            .map_err(|err| LoopbackPeerError::Io(err.kind()))?;
        Ok(Self {
            socket,
            config,
            peer: None,
            reassembler: TurbineQuicReassembler::new(
                TurbineQuicInitiator::Client,
                Some(config.shred_version),
            ),
            seen: BTreeSet::new(),
            metrics: LoopbackPeerMetrics::default(),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, LoopbackPeerError> {
        self.socket
            .local_addr()
            .map_err(|err| LoopbackPeerError::Io(err.kind()))
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    pub fn config(&self) -> &LoopbackPeerConfig {
        &self.config
    }

    pub fn metrics(&self) -> LoopbackPeerMetrics {
        self.metrics
    }

    /// Pins the one peer this endpoint will talk to and connects
    /// the socket to it (kernel-level source filtering on top of
    /// the explicit per-datagram source check). Loopback with a
    /// non-zero port only, never this endpoint itself, and never
    /// re-pinnable to a different peer mid-session.
    pub fn connect_peer(&mut self, peer: SocketAddr) -> Result<(), LoopbackPeerError> {
        if !peer.ip().is_loopback() {
            return Err(LoopbackPeerError::NonLoopbackPeer(peer));
        }
        if peer.port() == 0 || peer == self.local_addr()? {
            return Err(LoopbackPeerError::SelfOrZeroPortPeer(peer));
        }
        match self.peer {
            Some(pinned) if pinned == peer => return Ok(()),
            Some(_) => return Err(LoopbackPeerError::PeerAlreadyPinned),
            None => {}
        }
        self.socket
            .connect(peer)
            .map_err(|err| LoopbackPeerError::Io(err.kind()))?;
        self.peer = Some(peer);
        Ok(())
    }

    /// Sends one datagram to the pinned peer. Empty and
    /// over-ceiling datagrams are refused before sending and
    /// counted; nothing is ever addressed anywhere else.
    pub fn send_datagram(&mut self, datagram: &[u8]) -> Result<(), LoopbackPeerError> {
        if self.peer.is_none() {
            self.metrics.send_rejected = self.metrics.send_rejected.saturating_add(1);
            return Err(LoopbackPeerError::NotConnected);
        }
        if datagram.is_empty() || datagram.len() > MAX_UDP_DATAGRAM_BYTES {
            self.metrics.send_rejected = self.metrics.send_rejected.saturating_add(1);
            return Err(LoopbackPeerError::OversizedDatagram {
                len: datagram.len(),
            });
        }
        match self.socket.send(datagram) {
            Ok(sent) if sent == datagram.len() => {
                self.metrics.sent = self.metrics.sent.saturating_add(1);
                Ok(())
            }
            Ok(_) => {
                self.metrics.send_rejected = self.metrics.send_rejected.saturating_add(1);
                Err(LoopbackPeerError::Io(io::ErrorKind::WriteZero))
            }
            Err(err) => {
                self.metrics.send_rejected = self.metrics.send_rejected.saturating_add(1);
                Err(LoopbackPeerError::Io(err.kind()))
            }
        }
    }

    /// Receives one raw datagram from the pinned peer, applying
    /// the timeout, source-address, and size gates. Terminal
    /// metric buckets for source/oversize are counted here;
    /// content buckets are counted by the typed receivers.
    fn recv_raw(&mut self) -> Result<Vec<u8>, LoopbackPeerError> {
        let expected = self.peer.ok_or(LoopbackPeerError::NotConnected)?;
        // Larger than the ceiling so an oversized datagram is
        // observed and counted, not silently truncated into a
        // valid-looking one.
        let mut buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES + 1_024];
        match self.socket.recv_from(&mut buf) {
            Ok((len, source)) => {
                self.metrics.received = self.metrics.received.saturating_add(1);
                if source != expected {
                    self.metrics.source_mismatches =
                        self.metrics.source_mismatches.saturating_add(1);
                    return Err(LoopbackPeerError::SourceMismatch {
                        expected,
                        got: source,
                    });
                }
                if len == 0 || len > MAX_UDP_DATAGRAM_BYTES {
                    self.metrics.rejected_oversized =
                        self.metrics.rejected_oversized.saturating_add(1);
                    return Err(LoopbackPeerError::OversizedDatagram { len });
                }
                buf.truncate(len);
                Ok(buf)
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                self.metrics.timeouts = self.metrics.timeouts.saturating_add(1);
                Err(LoopbackPeerError::Timeout)
            }
            Err(err) => Err(LoopbackPeerError::Io(err.kind())),
        }
    }

    /// Replay gate shared by gossip/shred datagrams. The
    /// fingerprint is recorded only after the datagram passes
    /// its content checks, so an invalid flood cannot fill the
    /// cache and lock out honest datagrams; a full cache fails
    /// closed instead of evicting.
    fn check_replay(&mut self, datagram: &[u8]) -> Result<[u8; 32], LoopbackPeerError> {
        let fingerprint = sha256(datagram);
        if self.seen.contains(&fingerprint) {
            self.metrics.rejected_replay = self.metrics.rejected_replay.saturating_add(1);
            return Err(LoopbackPeerError::Replay);
        }
        Ok(fingerprint)
    }

    fn record_accepted(&mut self, fingerprint: [u8; 32]) -> Result<(), LoopbackPeerError> {
        if self.seen.len() >= MAX_LOOPBACK_REPLAY_ENTRIES {
            self.metrics.rejected_invalid = self.metrics.rejected_invalid.saturating_add(1);
            return Err(LoopbackPeerError::ReplayCacheFull);
        }
        self.seen.insert(fingerprint);
        Ok(())
    }

    /// Receives one gossip push/pull datagram: source-pinned,
    /// sender-pinned, every CRDS value signature-verified, at
    /// least one value, no duplicate/equivocating values, and
    /// not an exact replay of an earlier accepted datagram.
    pub fn recv_gossip(&mut self) -> Result<ParsedGossipValues, LoopbackPeerError> {
        let datagram = self.recv_raw()?;
        let fingerprint = self.check_replay(&datagram)?;
        match parse_gossip_push_pull_verified_from(&datagram, &self.config.expected_gossip_sender) {
            Ok(parsed) => {
                self.record_accepted(fingerprint)?;
                self.metrics.accepted_gossip = self.metrics.accepted_gossip.saturating_add(1);
                Ok(parsed)
            }
            Err(err) => {
                self.metrics.rejected_invalid = self.metrics.rejected_invalid.saturating_add(1);
                Err(LoopbackPeerError::Gossip(err))
            }
        }
    }

    /// Receives one Turbine shred datagram and authenticates it
    /// (parse, Merkle root, leader signature under the pinned
    /// leader at the pinned shred version). Structural shape
    /// alone never counts as accepted.
    pub fn recv_turbine_shred(&mut self) -> Result<ShredAuthVerdict, LoopbackPeerError> {
        let datagram = self.recv_raw()?;
        let fingerprint = self.check_replay(&datagram)?;
        let verdict = authenticate_shred_datagram(
            &datagram,
            &self.config.scheduled_leader,
            Some(self.config.shred_version),
        );
        if matches!(verdict, ShredAuthVerdict::Authenticated { .. }) {
            self.record_accepted(fingerprint)?;
            self.metrics.accepted_shreds = self.metrics.accepted_shreds.saturating_add(1);
            Ok(verdict)
        } else {
            self.metrics.rejected_invalid = self.metrics.rejected_invalid.saturating_add(1);
            Err(LoopbackPeerError::ShredNotAuthenticated)
        }
    }

    /// Receives one datagram carrying exactly one QUIC
    /// STREAM/DATAGRAM frame (framing bytes over plain loopback
    /// UDP; see section docs) and feeds the bounded reassembler.
    /// Returns the completed shred on FIN/DATAGRAM completion.
    /// Stream replay, duplicate shred, wrong stream kind, and
    /// out-of-order chunks are counted rejections.
    pub fn recv_quic_frame(&mut self) -> Result<Option<CompletedTurbineShred>, LoopbackPeerError> {
        let datagram = self.recv_raw()?;
        let frames = match decode_turbine_quic_packet_frames(
            &datagram,
            TurbineQuicInitiator::Client,
            Some(self.config.shred_version),
        ) {
            Ok(frames) if frames.len() == 1 => frames,
            Ok(_) => {
                self.metrics.rejected_invalid = self.metrics.rejected_invalid.saturating_add(1);
                return Err(LoopbackPeerError::Quic(TurbineQuicError::FrameOutOfBounds(
                    "loopback session carries exactly one frame per datagram",
                )));
            }
            Err(err) => {
                self.metrics.rejected_invalid = self.metrics.rejected_invalid.saturating_add(1);
                return Err(LoopbackPeerError::Quic(err));
            }
        };
        match self.reassembler.push_frame(&frames[0]) {
            Ok(completed) => {
                self.metrics.accepted_quic_frames =
                    self.metrics.accepted_quic_frames.saturating_add(1);
                if completed.is_some() {
                    self.metrics.completed_quic_shreds =
                        self.metrics.completed_quic_shreds.saturating_add(1);
                }
                Ok(completed)
            }
            Err(err) => {
                self.metrics.rejected_invalid = self.metrics.rejected_invalid.saturating_add(1);
                Err(LoopbackPeerError::Quic(err))
            }
        }
    }
}

/// Result of [`run_loopback_peer_proof`]. Counts are exact for
/// the run; `label` states the scope that must accompany them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackPeerProofReport {
    pub label: &'static str,
    /// Node id pinned and confirmed by the TCP handshake.
    pub handshake_peer_id: u32,
    pub gossip_sender: [u8; 32],
    pub gossip_values: usize,
    pub shred_slot: u64,
    pub shred_index: u32,
    pub quic_frames: usize,
    pub quic_completed_slot: u64,
    pub quic_completed_index: u32,
    /// The exact gossip datagram resent after acceptance was
    /// rejected as a replay.
    pub gossip_replay_rejected: bool,
    /// The same shred resent as a QUIC DATAGRAM frame after
    /// stream completion was rejected as a duplicate.
    pub quic_duplicate_rejected: bool,
    pub receiver_metrics: LoopbackPeerMetrics,
    pub sender_metrics: LoopbackPeerMetrics,
}

/// One-call localhost peer proof: TCP handshake with a pinned
/// peer id, then verified gossip, authenticated Turbine shred,
/// QUIC-framing reassembly of the same shred (byte-identical and
/// re-authenticated), and replay/duplicate rejection, all over
/// ephemeral loopback sockets. Caller supplies the signed gossip
/// datagram and leader-signed shred matching `config`; invalid
/// inputs fail the proof at the phase that rejects them, over
/// the wire, rather than being pre-filtered. See
/// [`LOOPBACK_PEER_LABEL`] for what a pass does and does not
/// prove.
pub fn run_loopback_peer_proof(
    gossip_datagram: &[u8],
    turbine_shred: &[u8],
    config: LoopbackPeerConfig,
) -> Result<LoopbackPeerProofReport, LoopbackPeerError> {
    config.validate()?;

    // Phase 0: localhost TCP handshake, pinned peer id 11,
    // caller claims 22, allowlist contains only 22.
    let mut node_config = NodeConfig::new(11, Vec::new());
    node_config.allowed_peer_ids = vec![22];
    node_config.io_timeout = config.timeout;
    node_config.idle_timeout = config.timeout;
    let node = NodeRuntime::start(node_config)
        .map_err(|err| LoopbackPeerError::Handshake(err.to_string()))?;
    let handshake = (|| -> Result<u32, LoopbackPeerError> {
        let mut peer = PeerConnection::connect_expected(node.local_addr(), 22, 11, config.timeout)
            .map_err(|err| LoopbackPeerError::Handshake(err.to_string()))?;
        let status = peer
            .query_root()
            .map_err(|err| LoopbackPeerError::Handshake(err.to_string()))?;
        let peer_id = peer.peer_node_id();
        peer.close();
        if status.node_id != 11 || peer_id != 11 {
            return Err(LoopbackPeerError::Handshake(
                "handshake peer id mismatch".to_string(),
            ));
        }
        Ok(peer_id)
    })();
    node.shutdown();
    let handshake_peer_id = handshake?;

    // Datagram phases over two connected loopback endpoints.
    let mut receiver = LoopbackPeerEndpoint::bind(config)?;
    let mut sender = LoopbackPeerEndpoint::bind(config)?;
    receiver.connect_peer(sender.local_addr()?)?;
    sender.connect_peer(receiver.local_addr()?)?;

    sender.send_datagram(gossip_datagram)?;
    let gossip = receiver.recv_gossip()?;

    sender.send_datagram(turbine_shred)?;
    let (shred_slot, shred_index) = match receiver.recv_turbine_shred()? {
        ShredAuthVerdict::Authenticated { slot, index, .. } => (slot, index),
        _ => return Err(LoopbackPeerError::ShredNotAuthenticated),
    };

    let frames = encode_turbine_quic_stream_frames(
        2,
        TurbineQuicInitiator::Client,
        turbine_shred,
        512,
        Some(config.shred_version),
    )
    .map_err(LoopbackPeerError::Quic)?;
    let quic_frames = frames.len();
    let mut completed = None;
    for frame in &frames {
        sender.send_datagram(frame)?;
        if let Some(done) = receiver.recv_quic_frame()? {
            completed = Some(done);
        }
    }
    let completed = completed.ok_or(LoopbackPeerError::UnexpectedAcceptance(
        "QUIC stream frames never completed a shred",
    ))?;
    if completed.shred != turbine_shred
        || completed.header.slot != shred_slot
        || completed.header.index != shred_index
    {
        return Err(LoopbackPeerError::UnexpectedAcceptance(
            "reassembled shred differs from the authenticated shred",
        ));
    }
    // Framing completion alone is not authentication: the
    // reassembled bytes must still verify under the leader.
    if !matches!(
        authenticate_shred_datagram(
            &completed.shred,
            &config.scheduled_leader,
            Some(config.shred_version),
        ),
        ShredAuthVerdict::Authenticated { .. }
    ) {
        return Err(LoopbackPeerError::ShredNotAuthenticated);
    }

    // Replay: exact gossip datagram again must be rejected.
    sender.send_datagram(gossip_datagram)?;
    let gossip_replay_rejected = match receiver.recv_gossip() {
        Err(LoopbackPeerError::Replay) => true,
        Err(err) => return Err(err),
        Ok(_) => {
            return Err(LoopbackPeerError::UnexpectedAcceptance(
                "gossip replay was accepted",
            ));
        }
    };

    // Duplicate: same shred as a QUIC DATAGRAM frame after
    // stream completion must be rejected by the reassembler.
    let datagram_frame =
        encode_turbine_quic_datagram_frame(turbine_shred, Some(config.shred_version))
            .map_err(LoopbackPeerError::Quic)?;
    sender.send_datagram(&datagram_frame)?;
    let quic_duplicate_rejected = match receiver.recv_quic_frame() {
        Err(LoopbackPeerError::Quic(TurbineQuicError::DuplicateShred { .. })) => true,
        Err(err) => return Err(err),
        Ok(_) => {
            return Err(LoopbackPeerError::UnexpectedAcceptance(
                "duplicate QUIC shred was accepted",
            ));
        }
    };

    let receiver_metrics = receiver.metrics();
    let sender_metrics = sender.metrics();
    if !receiver_metrics.check_invariants() || !sender_metrics.check_invariants() {
        return Err(LoopbackPeerError::UnexpectedAcceptance(
            "loopback peer metrics invariant violated",
        ));
    }
    Ok(LoopbackPeerProofReport {
        label: LOOPBACK_PEER_LABEL,
        handshake_peer_id,
        gossip_sender: gossip.sender,
        gossip_values: gossip.values.len(),
        shred_slot,
        shred_index,
        quic_frames,
        quic_completed_slot: completed.header.slot,
        quic_completed_index: completed.header.index,
        gossip_replay_rejected,
        quic_duplicate_rejected,
        receiver_metrics,
        sender_metrics,
    })
}

// ---------------------------------------------------------------------
// Canonical service/port registry + TPU QUIC ingress framing gate
//
// Live-ready *shape*, honestly labelled: this section is the layer a
// future audited QUIC stack would feed after handshake/TLS/packet
// protection -- plaintext STREAM frames in, bounded transaction bytes
// out. It opens no socket and proves nothing about a live peer.
//
// BLOCKED-LIVE (exact, do not soften): UDP egress is blocked in this
// VM, there is no QUIC/TLS library in this tree, no gossip/Turbine/
// TPU peer has been contacted, and byte-identity with an Agave
// TPU-QUIC sender is must-prove against a pinned reference client.
// Stake-weighted QoS, peer authentication, and transaction
// structural/signature validation are downstream caller burdens
// (`tpu_service` models admission/QoS/queueing; this gate only bounds
// framing memory, connection/stream counts, and malformed floods so
// garbage is dropped before it can allocate unbounded state).
// ---------------------------------------------------------------------

/// Honest scope label for the registry + TPU ingress gate.
pub const TPU_QUIC_INGRESS_LABEL: &str = "TPU QUIC ingress framing gate only: bounded \
    plaintext STREAM-frame reassembly (one transaction per client unidirectional stream) \
    with connection/stream/memory caps and malformed-flood drop; no socket, no QUIC \
    handshake/TLS/decryption, no peer contacted, no stake QoS, no transaction validation, \
    not proven byte-identical to an Agave TPU-QUIC sender";

/// Exact blocked-live list for canonical networking. Passing every
/// local test in this module removes none of these items.
pub const CANONICAL_NET_LIVE_BLOCKER: &str = "BLOCKED-LIVE: UDP egress blocked in this VM; \
    no QUIC/TLS stack in tree; no live gossip/Turbine/QUIC/TPU peer contacted; no Devnet \
    join/vote/block; differential proof vs a pinned Agave/Firedancer reference client, \
    entrypoint discovery, stake-weighted shuffle/QoS from a canonical stake table, and \
    lossy multi-node load evidence all remain must-prove";

/// Transport a canonical service is advertised for. `Unpinned` means
/// the repo docs do not pin the wire transport (Alpenglow vote
/// traffic); guessing one would be an overclaim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalServiceTransport {
    Udp,
    Quic,
    Tcp,
    Unpinned,
}

/// One row of the canonical service registry: the `ContactInfo`
/// socket tag (Agave `contact_info.rs` 3.0.8, tags 0..=13 as pinned
/// in `docs/ARCHITECTURE.md`), its name, and its transport.
///
/// Ports: `fixed_port` is `None` for every service, deliberately.
/// The repo docs pin **no** fixed canonical port for any service;
/// endpoints are advertised per-validator in contact info (cumulative
/// port offsets) and the gossip entrypoint is operator-configured.
/// Hard-coding a "canonical" 8001/8899-style default here would invent
/// a constant the differential sources do not state, and dialling a
/// fixed port instead of the advertised endpoint is wrong against a
/// validator on a dynamic port range. The only port rules enforced
/// are the sourced ones: port 0 is unusable, and the public-IP dial
/// policy in [`CanonicalContactInfo::socket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalService {
    pub tag: u8,
    pub name: &'static str,
    pub transport: CanonicalServiceTransport,
    pub fixed_port: Option<u16>,
}

/// All 14 contact-info services, in tag order. Differential-checked
/// against [`contact_info_socket_tag_name`] and the socket-tag /
/// protocol constants in `docs/ARCHITECTURE.md` by
/// `tests/cr17_canonical_net.rs`.
pub const CANONICAL_SERVICES: [CanonicalService; 14] = [
    CanonicalService {
        tag: SOCKET_TAG_GOSSIP,
        name: "gossip",
        transport: CanonicalServiceTransport::Udp,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_SERVE_REPAIR_QUIC,
        name: "serve_repair_quic",
        transport: CanonicalServiceTransport::Quic,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_RPC,
        name: "rpc",
        transport: CanonicalServiceTransport::Tcp,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_RPC_PUBSUB,
        name: "rpc_pubsub",
        transport: CanonicalServiceTransport::Tcp,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_SERVE_REPAIR,
        name: "serve_repair",
        transport: CanonicalServiceTransport::Udp,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_TPU,
        name: "tpu",
        transport: CanonicalServiceTransport::Udp,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_TPU_FORWARDS,
        name: "tpu_forwards",
        transport: CanonicalServiceTransport::Udp,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_TPU_FORWARDS_QUIC,
        name: "tpu_forwards_quic",
        transport: CanonicalServiceTransport::Quic,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_TPU_QUIC,
        name: "tpu_quic",
        transport: CanonicalServiceTransport::Quic,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_TPU_VOTE,
        name: "tpu_vote",
        transport: CanonicalServiceTransport::Udp,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_TVU,
        name: "tvu",
        transport: CanonicalServiceTransport::Udp,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_TVU_QUIC,
        name: "tvu_quic",
        transport: CanonicalServiceTransport::Quic,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_TPU_VOTE_QUIC,
        name: "tpu_vote_quic",
        transport: CanonicalServiceTransport::Quic,
        fixed_port: None,
    },
    CanonicalService {
        tag: SOCKET_TAG_ALPENGLOW,
        name: "alpenglow",
        transport: CanonicalServiceTransport::Unpinned,
        fixed_port: None,
    },
];

/// Registry row for a contact-info socket tag, if pinned.
pub fn canonical_service(tag: u8) -> Option<&'static CanonicalService> {
    CANONICAL_SERVICES.iter().find(|s| s.tag == tag)
}

/// Validates one advertised endpoint for a pinned service under the
/// dial policy (nonzero port, specified non-multicast IP, public
/// unless `allow_private`). Returns the endpoint unchanged; this
/// never substitutes a fixed/default port.
pub fn validate_advertised_endpoint(
    tag: u8,
    addr: SocketAddr,
    allow_private: bool,
) -> Option<SocketAddr> {
    canonical_service(tag)?;
    usable_endpoint(addr, allow_private)
}

/// Protocol constants pinned by `docs/ARCHITECTURE.md` and
/// the modules it cites, gathered so a differential test can check
/// every value against both the doc text and the defining constant
/// in one place. Values are references to the defining constants,
/// never re-typed literals, so drift is a compile-visible change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalProtocolConstants {
    pub max_udp_datagram_bytes: usize,
    pub data_shred_bytes: usize,
    pub coding_shred_bytes: usize,
    pub fec_data_shreds: u16,
    pub fec_coding_shreds: u16,
    pub max_shreds_per_slot: u32,
    pub gossip_discriminants: (u32, u32),
    pub contact_info_socket_tags: (u8, u8),
    pub quic_version_1: u32,
    pub max_tpu_tx_bytes: usize,
}

pub const CANONICAL_PROTOCOL_CONSTANTS: CanonicalProtocolConstants = CanonicalProtocolConstants {
    max_udp_datagram_bytes: MAX_UDP_DATAGRAM_BYTES,
    data_shred_bytes: DATA_SHRED_BYTES,
    coding_shred_bytes: CODING_SHRED_BYTES,
    fec_data_shreds: FEC_DATA_SHREDS,
    fec_coding_shreds: FEC_CODING_SHREDS,
    max_shreds_per_slot: MAX_SHREDS_PER_SLOT,
    gossip_discriminants: (0, 5),
    contact_info_socket_tags: (SOCKET_TAG_GOSSIP, SOCKET_TAG_ALPENGLOW),
    quic_version_1: QUIC_VERSION_1,
    max_tpu_tx_bytes: MAX_TPU_TX_BYTES,
};

/// Largest serialized transaction accepted on TPU ingress: the
/// 1,232-byte packet ceiling (`docs/ARCHITECTURE.md`; same value as
/// `tpu_service::MAX_WIRE_TX_BYTES` and [`MAX_UDP_DATAGRAM_BYTES`],
/// asserted equal in tests so the three cannot drift apart).
pub const MAX_TPU_TX_BYTES: usize = 1_232;
/// Largest single TPU STREAM frame decoded standalone: type (1) +
/// stream-id varint (8) + offset varint (2) + length varint (2) +
/// one maximum transaction.
pub const MAX_TPU_QUIC_FRAME_BYTES: usize = 1 + 8 + 2 + 2 + MAX_TPU_TX_BYTES;
/// Hard cap on tracked TPU ingress connections.
pub const HARD_MAX_TPU_INGRESS_CONNECTIONS: usize = 16_384;
/// Hard cap on concurrent incomplete streams per connection.
pub const HARD_MAX_TPU_STREAMS_PER_CONNECTION: usize = 1_024;
/// Hard cap on total buffered incomplete-transaction bytes.
pub const HARD_MAX_TPU_BUFFERED_BYTES: usize = 64 * 1_024 * 1_024;

/// Errors from the TPU QUIC ingress framing gate. Every variant is
/// fail-closed; protocol violations additionally charge the
/// connection's malformed budget (see [`TpuQuicIngressGate`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpuIngressError {
    InvalidConfig(&'static str),
    /// Unspecified/multicast peer IP can never be a QUIC peer.
    InvalidPeerIp,
    ConnectionTableFull(usize),
    PerIpConnectionLimit(usize),
    UnknownConnection(u64),
    /// Frame grammar violation (wraps the shared QUIC framing
    /// error where one applies).
    MalformedFrame(&'static str),
    /// Stream id is not client-initiated unidirectional (`id % 4
    /// == 2`, RFC 9000 s2.1): TPU clients open uni streams.
    WrongStreamKind {
        stream_id: u64,
    },
    /// New stream id not strictly greater than every earlier new
    /// stream id on this connection: reuse/replay, refused with
    /// O(1) state instead of an ever-growing terminal-id set.
    StreamIdReuse {
        stream_id: u64,
    },
    OutOfOrderChunk {
        expected: usize,
        got: u64,
    },
    TooManyStreams(usize),
    BufferedBytesFull(usize),
    EmptyTransaction,
    /// Malformed budget exhausted: the connection has been dropped
    /// and removed; later frames get [`Self::UnknownConnection`].
    MalformedFloodConnectionDropped {
        malformed: u64,
    },
}

impl fmt::Display for TpuIngressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TpuIngressError {}

fn check_tpu_stream_id(stream_id: u64) -> Result<(), TpuIngressError> {
    if stream_id > QUIC_VARINT_MAX {
        return Err(TpuIngressError::MalformedFrame(
            "stream id above varint ceiling",
        ));
    }
    if quic_stream_kind(stream_id) != QuicStreamKind::ClientUnidirectional {
        return Err(TpuIngressError::WrongStreamKind { stream_id });
    }
    Ok(())
}

/// Encodes one transaction as client-unidirectional STREAM frames
/// (explicit length, FIN on the last frame only), chunked at
/// `max_payload_per_frame`. Framing only: the transaction bytes are
/// not structurally validated here -- that is the downstream
/// `tpu_service` burden, and claiming otherwise would overclaim.
pub fn encode_tpu_quic_stream_frames(
    stream_id: u64,
    tx: &[u8],
    max_payload_per_frame: usize,
) -> Result<Vec<Vec<u8>>, TpuIngressError> {
    check_tpu_stream_id(stream_id)?;
    if tx.is_empty() || tx.len() > MAX_TPU_TX_BYTES {
        return Err(TpuIngressError::MalformedFrame(
            "transaction length outside 1..=1232",
        ));
    }
    if max_payload_per_frame == 0 || max_payload_per_frame > MAX_TPU_TX_BYTES {
        return Err(TpuIngressError::MalformedFrame(
            "chunk size outside 1..=1232",
        ));
    }
    let mut frames = Vec::with_capacity(tx.len().div_ceil(max_payload_per_frame));
    let mut offset = 0usize;
    while offset < tx.len() {
        let end = (offset + max_payload_per_frame).min(tx.len());
        let fin = end == tx.len();
        // Type byte: 0x08 | OFF(0x04) | LEN(0x02) | FIN(0x01).
        let mut frame = vec![0x08 | 0x02 | if offset > 0 { 0x04 } else { 0 } | u8::from(fin)];
        frame.extend(
            encode_quic_varint(stream_id)
                .map_err(|_| TpuIngressError::MalformedFrame("stream id varint"))?,
        );
        if offset > 0 {
            frame.extend(
                encode_quic_varint(offset as u64)
                    .map_err(|_| TpuIngressError::MalformedFrame("offset varint"))?,
            );
        }
        frame.extend(
            encode_quic_varint((end - offset) as u64)
                .map_err(|_| TpuIngressError::MalformedFrame("length varint"))?,
        );
        frame.extend_from_slice(&tx[offset..end]);
        frames.push(frame);
        offset = end;
    }
    Ok(frames)
}

/// One decoded TPU-carrying STREAM frame over plaintext bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpuQuicFrame<'a> {
    pub stream_id: u64,
    pub offset: u64,
    pub fin: bool,
    pub payload: &'a [u8],
}

/// Decodes exactly one TPU STREAM frame from the front of `bytes`.
/// Strict local rules, same family as the Turbine subset: explicit
/// length required, shortest varints, canonical offset spelling,
/// client-unidirectional stream only, chunk within the
/// one-transaction ceiling, empty payload only as a bare FIN.
pub fn decode_tpu_quic_frame(bytes: &[u8]) -> Result<(TpuQuicFrame<'_>, usize), TpuIngressError> {
    if bytes.is_empty() || bytes.len() > MAX_TPU_QUIC_FRAME_BYTES {
        return Err(TpuIngressError::MalformedFrame(
            "frame length outside bounds",
        ));
    }
    let bad = |_| TpuIngressError::MalformedFrame("invalid varint");
    let (frame_type, mut pos) = decode_quic_varint(bytes).map_err(bad)?;
    if !(0x08..=0x0f).contains(&frame_type) {
        return Err(TpuIngressError::MalformedFrame(
            "not a STREAM frame (DATAGRAM/other frames are not TPU ingress)",
        ));
    }
    let fin = frame_type & 0x01 != 0;
    if frame_type & 0x02 == 0 {
        return Err(TpuIngressError::MalformedFrame(
            "STREAM frame without length",
        ));
    }
    let (stream_id, used) = decode_quic_varint(&bytes[pos..]).map_err(bad)?;
    pos += used;
    check_tpu_stream_id(stream_id)?;
    let offset = if frame_type & 0x04 != 0 {
        let (offset, used) = decode_quic_varint(&bytes[pos..]).map_err(bad)?;
        pos += used;
        if offset == 0 {
            return Err(TpuIngressError::MalformedFrame(
                "offset field present with value zero",
            ));
        }
        offset
    } else {
        0
    };
    let (length, used) = decode_quic_varint(&bytes[pos..]).map_err(bad)?;
    pos += used;
    let end = offset
        .checked_add(length)
        .ok_or(TpuIngressError::MalformedFrame("stream offset overflow"))?;
    if end > MAX_TPU_TX_BYTES as u64 {
        return Err(TpuIngressError::MalformedFrame(
            "stream chunk ends beyond one-transaction ceiling",
        ));
    }
    if length == 0 && !fin {
        return Err(TpuIngressError::MalformedFrame(
            "empty non-FIN stream chunk",
        ));
    }
    let length = length as usize;
    if bytes.len() - pos < length {
        return Err(TpuIngressError::MalformedFrame("truncated stream payload"));
    }
    Ok((
        TpuQuicFrame {
            stream_id,
            offset,
            fin,
            payload: &bytes[pos..pos + length],
        },
        pos + length,
    ))
}

/// Bounds for [`TpuQuicIngressGate`], validated against hard caps
/// at construction: a policy that would unbound memory or blackhole
/// every connection is rejected, not discovered under flood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpuQuicIngressConfig {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub max_streams_per_connection: usize,
    /// Total incomplete-transaction bytes buffered across all
    /// connections. Worst-case framing memory is this plus
    /// per-stream map overhead bounded by
    /// `max_connections * max_streams_per_connection` entries.
    pub max_buffered_bytes: usize,
    /// Protocol violations tolerated per connection before it is
    /// dropped. `0` = drop on the first violation.
    pub max_malformed_per_connection: u64,
}

impl Default for TpuQuicIngressConfig {
    fn default() -> Self {
        Self {
            max_connections: 2_048,
            max_connections_per_ip: 32,
            max_streams_per_connection: 128,
            max_buffered_bytes: 8 * 1_024 * 1_024,
            max_malformed_per_connection: 16,
        }
    }
}

impl TpuQuicIngressConfig {
    pub fn validate(&self) -> Result<(), TpuIngressError> {
        if self.max_connections == 0 || self.max_connections > HARD_MAX_TPU_INGRESS_CONNECTIONS {
            return Err(TpuIngressError::InvalidConfig(
                "max_connections out of bounds",
            ));
        }
        if self.max_connections_per_ip == 0 || self.max_connections_per_ip > self.max_connections {
            return Err(TpuIngressError::InvalidConfig(
                "max_connections_per_ip out of bounds",
            ));
        }
        if self.max_streams_per_connection == 0
            || self.max_streams_per_connection > HARD_MAX_TPU_STREAMS_PER_CONNECTION
        {
            return Err(TpuIngressError::InvalidConfig(
                "max_streams_per_connection out of bounds",
            ));
        }
        if self.max_buffered_bytes < MAX_TPU_TX_BYTES
            || self.max_buffered_bytes > HARD_MAX_TPU_BUFFERED_BYTES
        {
            return Err(TpuIngressError::InvalidConfig(
                "max_buffered_bytes out of bounds",
            ));
        }
        Ok(())
    }
}

/// Counters for [`TpuQuicIngressGate`]; all saturating, so a flood
/// can never wrap a counter back to a small value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TpuIngressMetrics {
    pub connections_opened: u64,
    pub connections_rejected: u64,
    pub frames_accepted: u64,
    pub malformed_frames: u64,
    pub transactions_completed: u64,
    pub malformed_flood_drops: u64,
    pub expired_streams: u64,
    pub expired_connections: u64,
}

struct TpuIngressStream {
    buf: Vec<u8>,
    last_chunk_ms: u64,
}

struct TpuIngressConnection {
    ip: IpAddr,
    streams: std::collections::BTreeMap<u64, TpuIngressStream>,
    highest_new_stream_id: Option<u64>,
    malformed: u64,
    last_activity_ms: u64,
}

/// Bounded TPU QUIC ingress framing gate (see module section docs
/// and [`TPU_QUIC_INGRESS_LABEL`]).
///
/// Contract: the caller (a future QUIC stack) reports connection
/// open/close and hands up one plaintext STREAM frame per
/// [`Self::push_frame_bytes`] call on a caller-supplied logical
/// millisecond clock (clamped monotonic; must be the coordinator's
/// clock, never peer-supplied). One transaction per stream, chunks
/// in exact order, new stream ids strictly increasing per
/// connection. Every protocol violation charges the connection's
/// malformed budget and aborts the offending stream; exhausting the
/// budget drops the whole connection. Capacity rejections
/// (stream/buffer caps) are *not* malformed charges -- a busy but
/// honest peer is backpressured, not punished -- but they retain no
/// new state. Completed transaction bytes are returned for
/// downstream validation/admission; nothing here validates them.
pub struct TpuQuicIngressGate {
    config: TpuQuicIngressConfig,
    connections: std::collections::BTreeMap<u64, TpuIngressConnection>,
    per_ip: std::collections::BTreeMap<IpAddr, usize>,
    next_connection_id: u64,
    buffered_bytes: usize,
    last_now_ms: u64,
    metrics: TpuIngressMetrics,
}

impl TpuQuicIngressGate {
    pub fn new(config: TpuQuicIngressConfig) -> Result<Self, TpuIngressError> {
        config.validate()?;
        Ok(Self {
            config,
            connections: std::collections::BTreeMap::new(),
            per_ip: std::collections::BTreeMap::new(),
            next_connection_id: 1,
            buffered_bytes: 0,
            last_now_ms: 0,
            metrics: TpuIngressMetrics::default(),
        })
    }

    fn now(&mut self, now_ms: u64) -> u64 {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        self.last_now_ms
    }

    pub fn metrics(&self) -> TpuIngressMetrics {
        self.metrics
    }

    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Opens a tracked connection. Ids are monotonic and never
    /// reused, so a stale handle cannot alias a later connection.
    pub fn open_connection(&mut self, ip: IpAddr, now_ms: u64) -> Result<u64, TpuIngressError> {
        let now_ms = self.now(now_ms);
        if ip.is_unspecified() || ip.is_multicast() {
            self.metrics.connections_rejected = self.metrics.connections_rejected.saturating_add(1);
            return Err(TpuIngressError::InvalidPeerIp);
        }
        if self.connections.len() >= self.config.max_connections {
            self.metrics.connections_rejected = self.metrics.connections_rejected.saturating_add(1);
            return Err(TpuIngressError::ConnectionTableFull(self.connections.len()));
        }
        let per_ip = self.per_ip.get(&ip).copied().unwrap_or(0);
        if per_ip >= self.config.max_connections_per_ip {
            self.metrics.connections_rejected = self.metrics.connections_rejected.saturating_add(1);
            return Err(TpuIngressError::PerIpConnectionLimit(per_ip));
        }
        let id = self.next_connection_id;
        self.next_connection_id = self.next_connection_id.saturating_add(1);
        self.per_ip.insert(ip, per_ip + 1);
        self.connections.insert(
            id,
            TpuIngressConnection {
                ip,
                streams: std::collections::BTreeMap::new(),
                highest_new_stream_id: None,
                malformed: 0,
                last_activity_ms: now_ms,
            },
        );
        self.metrics.connections_opened = self.metrics.connections_opened.saturating_add(1);
        Ok(id)
    }

    fn remove_connection(&mut self, id: u64) -> Option<TpuIngressConnection> {
        let conn = self.connections.remove(&id)?;
        let freed: usize = conn.streams.values().map(|s| s.buf.len()).sum();
        self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
        if let Some(count) = self.per_ip.get_mut(&conn.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_ip.remove(&conn.ip);
            }
        }
        Some(conn)
    }

    /// Closes a connection, freeing its buffered bytes. Returns
    /// whether it existed.
    pub fn close_connection(&mut self, id: u64) -> bool {
        self.remove_connection(id).is_some()
    }

    /// Charges one malformed violation; drops the connection when
    /// the budget is exhausted. Always returns the error to report.
    fn charge_malformed(&mut self, id: u64, err: TpuIngressError) -> TpuIngressError {
        self.metrics.malformed_frames = self.metrics.malformed_frames.saturating_add(1);
        let over = match self.connections.get_mut(&id) {
            Some(conn) => {
                conn.malformed = conn.malformed.saturating_add(1);
                (conn.malformed > self.config.max_malformed_per_connection)
                    .then_some(conn.malformed)
            }
            None => None,
        };
        match over {
            Some(malformed) => {
                self.remove_connection(id);
                self.metrics.malformed_flood_drops =
                    self.metrics.malformed_flood_drops.saturating_add(1);
                TpuIngressError::MalformedFloodConnectionDropped { malformed }
            }
            None => err,
        }
    }

    /// Feeds one plaintext STREAM frame. `Ok(Some(tx))` exactly when
    /// a FIN completes a 1..=1,232-byte transaction; `Ok(None)` for
    /// an accepted non-final chunk.
    pub fn push_frame_bytes(
        &mut self,
        connection_id: u64,
        frame_bytes: &[u8],
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, TpuIngressError> {
        let now_ms = self.now(now_ms);
        if !self.connections.contains_key(&connection_id) {
            return Err(TpuIngressError::UnknownConnection(connection_id));
        }
        let (frame, used) = match decode_tpu_quic_frame(frame_bytes) {
            Ok(decoded) => decoded,
            Err(err) => return Err(self.charge_malformed(connection_id, err)),
        };
        if used != frame_bytes.len() {
            // One frame per call: trailing bytes would let a peer
            // smuggle a second frame past per-frame accounting.
            return Err(self.charge_malformed(
                connection_id,
                TpuIngressError::MalformedFrame("trailing bytes after STREAM frame"),
            ));
        }
        let stream_id = frame.stream_id;
        let is_open = self.connections[&connection_id]
            .streams
            .contains_key(&stream_id);
        if !is_open {
            // New stream: strictly increasing ids only (O(1) replay
            // suppression), must start at offset 0.
            let highest = self.connections[&connection_id].highest_new_stream_id;
            if highest.is_some_and(|h| stream_id <= h) {
                return Err(self.charge_malformed(
                    connection_id,
                    TpuIngressError::StreamIdReuse { stream_id },
                ));
            }
            if frame.offset != 0 {
                // Record the id as seen before rejecting, so the
                // same id cannot be retried from offset 0.
                self.connections
                    .get_mut(&connection_id)
                    .expect("checked above")
                    .highest_new_stream_id = Some(stream_id);
                return Err(self.charge_malformed(
                    connection_id,
                    TpuIngressError::OutOfOrderChunk {
                        expected: 0,
                        got: frame.offset,
                    },
                ));
            }
            if !frame.fin
                && self.connections[&connection_id].streams.len()
                    >= self.config.max_streams_per_connection
            {
                return Err(TpuIngressError::TooManyStreams(
                    self.connections[&connection_id].streams.len(),
                ));
            }
        } else {
            let expected = self.connections[&connection_id].streams[&stream_id]
                .buf
                .len();
            if frame.offset != expected as u64 {
                // Abort the offending stream (freeing its buffer);
                // its id stays terminal via the monotonic rule.
                let aborted = self
                    .connections
                    .get_mut(&connection_id)
                    .expect("checked above")
                    .streams
                    .remove(&stream_id)
                    .expect("is_open checked");
                self.buffered_bytes = self.buffered_bytes.saturating_sub(aborted.buf.len());
                return Err(self.charge_malformed(
                    connection_id,
                    TpuIngressError::OutOfOrderChunk {
                        expected,
                        got: frame.offset,
                    },
                ));
            }
        }
        if !frame.fin && self.buffered_bytes + frame.payload.len() > self.config.max_buffered_bytes
        {
            // Backpressure, not a malformed charge; retain nothing.
            // A FIN chunk retains nothing either, so a stalled
            // buffer cannot block complete transactions behind it.
            return Err(TpuIngressError::BufferedBytesFull(self.buffered_bytes));
        }
        self.metrics.frames_accepted = self.metrics.frames_accepted.saturating_add(1);
        let conn = self
            .connections
            .get_mut(&connection_id)
            .expect("checked above");
        conn.last_activity_ms = now_ms;
        if !is_open {
            conn.highest_new_stream_id = Some(stream_id);
        }
        if frame.fin {
            let mut tx = conn
                .streams
                .remove(&stream_id)
                .map(|s| s.buf)
                .unwrap_or_default();
            self.buffered_bytes = self.buffered_bytes.saturating_sub(tx.len());
            tx.extend_from_slice(frame.payload);
            if tx.is_empty() {
                return Err(self.charge_malformed(connection_id, TpuIngressError::EmptyTransaction));
            }
            self.metrics.transactions_completed =
                self.metrics.transactions_completed.saturating_add(1);
            return Ok(Some(tx));
        }
        self.buffered_bytes += frame.payload.len();
        let stream = conn.streams.entry(stream_id).or_insert(TpuIngressStream {
            buf: Vec::new(),
            last_chunk_ms: now_ms,
        });
        stream.buf.extend_from_slice(frame.payload);
        stream.last_chunk_ms = now_ms;
        Ok(None)
    }

    /// Expires incomplete streams idle for at least
    /// `stream_ttl_ms` and connections idle for at least
    /// `connection_idle_ms` (either `0` disables that sweep),
    /// freeing buffered bytes. Expired stream ids stay terminal
    /// via the monotonic-id rule. Returns `(streams, connections)`
    /// expired. Slowloris bound: a peer cannot pin stream slots or
    /// connection slots forever by trickling.
    pub fn sweep_expired(
        &mut self,
        now_ms: u64,
        stream_ttl_ms: u64,
        connection_idle_ms: u64,
    ) -> (usize, usize) {
        let now_ms = self.now(now_ms);
        let mut expired_streams = 0usize;
        if stream_ttl_ms > 0 {
            for conn in self.connections.values_mut() {
                let before = conn.streams.len();
                let mut freed = 0usize;
                conn.streams.retain(|_, stream| {
                    let keep = now_ms.saturating_sub(stream.last_chunk_ms) < stream_ttl_ms;
                    if !keep {
                        freed += stream.buf.len();
                    }
                    keep
                });
                expired_streams += before - conn.streams.len();
                self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
            }
        }
        let mut expired_connections = 0usize;
        if connection_idle_ms > 0 {
            let idle: Vec<u64> = self
                .connections
                .iter()
                .filter(|(_, conn)| {
                    now_ms.saturating_sub(conn.last_activity_ms) >= connection_idle_ms
                })
                .map(|(id, _)| *id)
                .collect();
            for id in idle {
                if self.remove_connection(id).is_some() {
                    expired_connections += 1;
                }
            }
        }
        self.metrics.expired_streams = self
            .metrics
            .expired_streams
            .saturating_add(expired_streams as u64);
        self.metrics.expired_connections = self
            .metrics
            .expired_connections
            .saturating_add(expired_connections as u64);
        (expired_streams, expired_connections)
    }
}
