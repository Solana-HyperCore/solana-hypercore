//! Lossless state-diff compression for account-write batches.
//!
//! A receiver that already holds the previous account state should not need
//! the full new state re-sent. This codec sends only what changed:
//!
//! ```text
//! payload:
//!   magic:            "SHCD" (4 bytes)
//!   version:          u8, must be 1
//!   count:            varint, number of writes
//!   new_state_hash:   32 bytes, domain-separated SHA-256 over the
//!                     reconstructed (id, new_lamports, new_data) entries
//!   entries (ids strictly increasing):
//!     id_delta:       u8 trimmed length L (0..=32) + L bytes: the 256-bit
//!                     big-endian difference from the previous id (from
//!                     zero for the first entry), leading zero bytes cut
//!     lamport_delta:  zigzag varint of (new_lamports - prev_lamports)
//!     new_data_len:   varint
//!     data_ops:       RLE over (new_data XOR prev_data, prev zero-padded
//!                     or truncated to new_data_len), covering exactly
//!                     new_data_len bytes. Each op header is a varint
//!                     (run_len << 2) | kind:
//!                       kind 0: zero run, no payload (unchanged bytes)
//!                       kind 1: literal run, run_len payload bytes
//!                       kind 2: repeat run, 1 payload byte repeated
//! trailer:
//!   payload_hash:     32 bytes, domain-separated SHA-256 of the payload
//! ```
//!
//! Properties:
//! - **Lossless, exact.** Decoding with the correct previous state
//!   reproduces every new lamport balance and data byte exactly. There is
//!   no lossy mode.
//! - **Corruption detected.** The trailer hash is verified before any
//!   parsing, and the reconstructed new state is verified against
//!   `new_state_hash`, so a wrong/stale previous state is also detected
//!   rather than silently producing wrong accounts. These hashes are
//!   integrity checks only, not authentication: anyone can recompute them,
//!   so they prove nothing about who produced a diff.
//! - **Bounded decode.** Encoded size, write count, per-account data, and
//!   total reconstructed data are all capped and checked before the
//!   allocation they would drive. Varints must be canonical (no overlong
//!   encodings, no overflow bits).
//! - **Honest negative case.** Random ids, random lamports, and random
//!   data do not compress; the encoding is then slightly *larger* than
//!   sending the full new state. [`synthetic_report`] measures that case
//!   alongside the shapes that do compress, so the overhead is a measured
//!   number, not an assumption.
//!
//! Previous-state contract: [`decode_diff`] takes the receiver's previous
//! accounts sorted by id. An id absent from that list is treated as a new
//! account (0 lamports, empty data). If the previous state does not match
//! what the encoder diffed against, decoding fails with
//! [`DiffError::NewStateHashMismatch`].

use crate::hash::hash_domain;
use std::fmt;

const MAGIC: &[u8; 4] = b"SHCD";
const VERSION: u8 = 1;

/// Maximum writes in one diff batch (encode and decode).
pub const MAX_WRITES: usize = 100_000;
/// Maximum new data length for one account (Solana's 10 MiB account cap).
pub const MAX_DATA_LEN: usize = 10 * 1024 * 1024;
/// Maximum total reconstructed new data across one batch.
pub const MAX_TOTAL_DATA_LEN: usize = 32 * 1024 * 1024;
/// Maximum accepted encoded size. Random data expands slightly, so this
/// sits above [`MAX_TOTAL_DATA_LEN`] plus per-write overhead headroom.
pub const MAX_ENCODED_LEN: usize = 40 * 1024 * 1024;

const PAYLOAD_DOMAIN: &[u8] = b"shc-diff-compression-v1-payload";
const NEW_STATE_DOMAIN: &[u8] = b"shc-diff-compression-v1-new-state";

/// One account write as a diff against its previous state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDiff {
    pub account_id: [u8; 32],
    pub prev_lamports: u64,
    pub new_lamports: u64,
    pub prev_data: Vec<u8>,
    pub new_data: Vec<u8>,
}

/// A previous account held by the receiver, for [`decode_diff`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrevAccount {
    pub account_id: [u8; 32],
    pub lamports: u64,
    pub data: Vec<u8>,
}

/// One reconstructed account write produced by [`decode_diff`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedWrite {
    pub account_id: [u8; 32],
    pub lamports: u64,
    pub data: Vec<u8>,
}

/// Why encoding or decoding a diff failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffError {
    /// Encoded input exceeds [`MAX_ENCODED_LEN`].
    EncodedTooLarge {
        len: usize,
    },
    /// Input shorter than header + hash trailer, or a field is cut off.
    Truncated,
    /// Trailer hash does not match the payload: corrupted or tampered.
    PayloadHashMismatch,
    /// Reconstructed state does not match the embedded new-state hash:
    /// the supplied previous state is not what was diffed against.
    NewStateHashMismatch,
    BadMagic,
    UnsupportedVersion(u8),
    /// Write count above [`MAX_WRITES`].
    TooManyWrites {
        count: u128,
    },
    /// Encode input ids are not strictly increasing (unsorted/duplicate),
    /// or a decoded id delta is zero after the first entry.
    IdsNotStrictlyIncreasing,
    /// Id delta length byte above 32, or non-canonical leading zero byte.
    BadIdDelta,
    /// Overlong, overflowing, or otherwise non-canonical varint.
    BadVarint,
    /// One account's new data exceeds [`MAX_DATA_LEN`].
    DataTooLarge {
        len: u128,
    },
    /// Total new data across the batch exceeds [`MAX_TOTAL_DATA_LEN`].
    TotalDataTooLarge,
    /// RLE ops do not cover exactly `new_data_len` bytes, a run length is
    /// zero, or an unknown op kind appears.
    BadDataOps,
    /// Lamport delta applied to the previous balance leaves `u64` range.
    LamportOverflow,
    /// Bytes remain after the last entry.
    TrailingBytes,
    /// Previous accounts passed to [`decode_diff`] are not sorted by id
    /// with unique ids, or one exceeds [`MAX_DATA_LEN`].
    BadPrevState,
}

impl fmt::Display for DiffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiffError::EncodedTooLarge { len } => {
                write!(
                    f,
                    "encoded diff of {len} bytes exceeds cap {MAX_ENCODED_LEN}"
                )
            }
            DiffError::Truncated => write!(f, "encoded diff is truncated"),
            DiffError::PayloadHashMismatch => {
                write!(f, "payload hash mismatch: diff is corrupted")
            }
            DiffError::NewStateHashMismatch => write!(
                f,
                "new-state hash mismatch: previous state does not match this diff"
            ),
            DiffError::BadMagic => write!(f, "bad magic bytes"),
            DiffError::UnsupportedVersion(v) => write!(f, "unsupported version {v}"),
            DiffError::TooManyWrites { count } => {
                write!(f, "write count {count} exceeds cap {MAX_WRITES}")
            }
            DiffError::IdsNotStrictlyIncreasing => {
                write!(f, "account ids are not strictly increasing")
            }
            DiffError::BadIdDelta => write!(f, "malformed account id delta"),
            DiffError::BadVarint => write!(f, "non-canonical or overflowing varint"),
            DiffError::DataTooLarge { len } => {
                write!(f, "account data length {len} exceeds cap {MAX_DATA_LEN}")
            }
            DiffError::TotalDataTooLarge => {
                write!(f, "total new data exceeds cap {MAX_TOTAL_DATA_LEN}")
            }
            DiffError::BadDataOps => write!(f, "data RLE ops do not cover new_data_len"),
            DiffError::LamportOverflow => {
                write!(f, "lamport delta leaves u64 range for previous balance")
            }
            DiffError::TrailingBytes => write!(f, "trailing bytes after last entry"),
            DiffError::BadPrevState => {
                write!(
                    f,
                    "previous accounts must be sorted, unique, within data cap"
                )
            }
        }
    }
}

impl std::error::Error for DiffError {}

// ---------------------------------------------------------------------------
// Varint (unsigned LEB128 over u128) and zigzag
// ---------------------------------------------------------------------------

fn write_varint(out: &mut Vec<u8>, mut value: u128) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Encoded size of `value` as a varint; used by tests to pin size accounting.
#[allow(dead_code)]
fn varint_len(mut value: u128) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DiffError> {
        if self.remaining() < n {
            return Err(DiffError::Truncated);
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, DiffError> {
        Ok(self.take(1)?[0])
    }

    /// Canonical unsigned LEB128 into u128: at most 19 bytes, the final
    /// byte carries only the 2 bits that fit, and a multi-byte encoding
    /// may not end in a zero group (that would be an overlong encoding of
    /// a smaller value).
    fn varint(&mut self) -> Result<u128, DiffError> {
        let mut value: u128 = 0;
        for i in 0..19 {
            let byte = self.u8().map_err(|_| DiffError::Truncated)?;
            let group = (byte & 0x7f) as u128;
            if i == 18 && group > 0b11 {
                return Err(DiffError::BadVarint);
            }
            value |= group << (7 * i);
            if byte & 0x80 == 0 {
                if i > 0 && group == 0 {
                    return Err(DiffError::BadVarint);
                }
                return Ok(value);
            }
        }
        Err(DiffError::BadVarint)
    }
}

fn zigzag_encode(value: i128) -> u128 {
    if value >= 0 {
        (value as u128) << 1
    } else {
        // value is a lamport delta, far from i128::MIN, so -value is safe.
        ((-value) as u128) * 2 - 1
    }
}

fn zigzag_decode(value: u128) -> i128 {
    if value.is_multiple_of(2) {
        (value / 2) as i128
    } else {
        -(value.div_ceil(2) as i128)
    }
}

// ---------------------------------------------------------------------------
// 256-bit account id delta
// ---------------------------------------------------------------------------

/// `id - prev` as a 256-bit big-endian integer. Caller guarantees id >= prev.
fn id_delta(id: &[u8; 32], prev: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow: i16 = 0;
    for i in (0..32).rev() {
        let diff = id[i] as i16 - prev[i] as i16 - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    debug_assert_eq!(borrow, 0);
    out
}

/// `prev + delta`; `None` on 256-bit overflow.
fn id_add(prev: &[u8; 32], delta: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry: u16 = 0;
    for i in (0..32).rev() {
        let sum = prev[i] as u16 + delta[i] as u16 + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    if carry == 0 { Some(out) } else { None }
}

// ---------------------------------------------------------------------------
// Data XOR-RLE
// ---------------------------------------------------------------------------

const OP_ZERO: u128 = 0;
const OP_LITERAL: u128 = 1;
const OP_REPEAT: u128 = 2;

fn write_op_header(out: &mut Vec<u8>, run_len: usize, kind: u128) {
    write_varint(out, ((run_len as u128) << 2) | kind);
}

/// Greedy RLE over the XOR stream: zero runs (unchanged bytes) and repeat
/// runs (same XOR byte, e.g. a field set to a constant) collapse to a
/// header; everything else is literal. A zero run of length 1 still wins
/// over a literal (header only vs header + byte), a repeat needs 3 to win.
fn encode_data_ops(out: &mut Vec<u8>, xor: &[u8]) {
    let mut i = 0;
    while i < xor.len() {
        if xor[i] == 0 {
            let start = i;
            while i < xor.len() && xor[i] == 0 {
                i += 1;
            }
            write_op_header(out, i - start, OP_ZERO);
        } else if repeat_run(xor, i) >= 3 {
            let run = repeat_run(xor, i);
            write_op_header(out, run, OP_REPEAT);
            out.push(xor[i]);
            i += run;
        } else {
            let start = i;
            while i < xor.len() && xor[i] != 0 && repeat_run(xor, i) < 3 {
                i += 1;
            }
            write_op_header(out, i - start, OP_LITERAL);
            out.extend_from_slice(&xor[start..i]);
        }
    }
}

fn repeat_run(bytes: &[u8], start: usize) -> usize {
    let mut end = start + 1;
    while end < bytes.len() && bytes[end] == bytes[start] {
        end += 1;
    }
    end - start
}

/// Reads ops covering exactly `new_len` bytes into the XOR stream.
/// `new_len` is already cap-checked by the caller, so the allocation is
/// bounded; each run is checked against the remaining length before it
/// writes anything.
fn decode_data_ops(reader: &mut Reader<'_>, new_len: usize) -> Result<Vec<u8>, DiffError> {
    let mut xor = vec![0u8; new_len];
    let mut filled = 0usize;
    while filled < new_len {
        let header = reader.varint()?;
        let kind = header & 0b11;
        let run = header >> 2;
        if run == 0 || run > (new_len - filled) as u128 {
            return Err(DiffError::BadDataOps);
        }
        let run = run as usize;
        match kind {
            OP_ZERO => {}
            OP_LITERAL => {
                let bytes = reader.take(run)?;
                xor[filled..filled + run].copy_from_slice(bytes);
            }
            OP_REPEAT => {
                let byte = reader.u8()?;
                xor[filled..filled + run].fill(byte);
            }
            _ => return Err(DiffError::BadDataOps),
        }
        filled += run;
    }
    Ok(xor)
}

// ---------------------------------------------------------------------------
// Encode / decode
// ---------------------------------------------------------------------------

fn new_state_hash(entries: &[([u8; 32], u64, &[u8])]) -> [u8; 32] {
    let mut parts: Vec<&[u8]> = Vec::with_capacity(entries.len() * 3);
    let lamport_bytes: Vec<[u8; 8]> = entries.iter().map(|e| e.1.to_be_bytes()).collect();
    for (i, entry) in entries.iter().enumerate() {
        parts.push(&entry.0);
        parts.push(&lamport_bytes[i]);
        parts.push(entry.2);
    }
    hash_domain(NEW_STATE_DOMAIN, &parts)
}

/// Encodes a batch of account-write diffs. Ids must be strictly increasing
/// (sorted, unique); caps mirror the decode caps so anything this returns
/// decodes. Deterministic: the same input always yields the same bytes.
pub fn encode_diff(diffs: &[AccountDiff]) -> Result<Vec<u8>, DiffError> {
    if diffs.len() > MAX_WRITES {
        return Err(DiffError::TooManyWrites {
            count: diffs.len() as u128,
        });
    }
    let mut total_data: usize = 0;
    for (i, diff) in diffs.iter().enumerate() {
        if i > 0 && diff.account_id <= diffs[i - 1].account_id {
            return Err(DiffError::IdsNotStrictlyIncreasing);
        }
        if diff.new_data.len() > MAX_DATA_LEN {
            return Err(DiffError::DataTooLarge {
                len: diff.new_data.len() as u128,
            });
        }
        total_data = total_data
            .checked_add(diff.new_data.len())
            .filter(|&t| t <= MAX_TOTAL_DATA_LEN)
            .ok_or(DiffError::TotalDataTooLarge)?;
    }

    let state_entries: Vec<([u8; 32], u64, &[u8])> = diffs
        .iter()
        .map(|d| (d.account_id, d.new_lamports, d.new_data.as_slice()))
        .collect();

    let mut payload = Vec::new();
    payload.extend_from_slice(MAGIC);
    payload.push(VERSION);
    write_varint(&mut payload, diffs.len() as u128);
    payload.extend_from_slice(&new_state_hash(&state_entries));

    let mut prev_id = [0u8; 32];
    for diff in diffs {
        let delta = id_delta(&diff.account_id, &prev_id);
        let first_nonzero = delta.iter().position(|&b| b != 0).unwrap_or(32);
        payload.push((32 - first_nonzero) as u8);
        payload.extend_from_slice(&delta[first_nonzero..]);
        prev_id = diff.account_id;

        let lamport_delta = diff.new_lamports as i128 - diff.prev_lamports as i128;
        write_varint(&mut payload, zigzag_encode(lamport_delta));

        write_varint(&mut payload, diff.new_data.len() as u128);
        let xor: Vec<u8> = diff
            .new_data
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ diff.prev_data.get(i).copied().unwrap_or(0))
            .collect();
        encode_data_ops(&mut payload, &xor);
    }

    if payload.len() + 32 > MAX_ENCODED_LEN {
        return Err(DiffError::EncodedTooLarge {
            len: payload.len() + 32,
        });
    }
    let trailer = hash_domain(PAYLOAD_DOMAIN, &[&payload]);
    payload.extend_from_slice(&trailer);
    Ok(payload)
}

struct ParsedEntry {
    account_id: [u8; 32],
    lamport_delta: i128,
    xor: Vec<u8>,
}

/// Decodes a diff against the receiver's previous state (sorted by id,
/// unique; absent id = new account with 0 lamports and empty data).
/// Exact or an error: there is no partial or lossy result.
pub fn decode_diff(encoded: &[u8], prev: &[PrevAccount]) -> Result<Vec<DecodedWrite>, DiffError> {
    if encoded.len() > MAX_ENCODED_LEN {
        return Err(DiffError::EncodedTooLarge { len: encoded.len() });
    }
    // Header minimum: magic + version + count varint + state hash + trailer.
    if encoded.len() < 4 + 1 + 1 + 32 + 32 {
        return Err(DiffError::Truncated);
    }
    for (i, account) in prev.iter().enumerate() {
        if account.data.len() > MAX_DATA_LEN
            || (i > 0 && account.account_id <= prev[i - 1].account_id)
        {
            return Err(DiffError::BadPrevState);
        }
    }

    let (payload, trailer) = encoded.split_at(encoded.len() - 32);
    if hash_domain(PAYLOAD_DOMAIN, &[payload]).as_slice() != trailer {
        return Err(DiffError::PayloadHashMismatch);
    }

    let mut reader = Reader::new(payload);
    if reader.take(4)? != MAGIC.as_slice() {
        return Err(DiffError::BadMagic);
    }
    let version = reader.u8()?;
    if version != VERSION {
        return Err(DiffError::UnsupportedVersion(version));
    }
    let count = reader.varint()?;
    if count > MAX_WRITES as u128 {
        return Err(DiffError::TooManyWrites { count });
    }
    let expected_state_hash: [u8; 32] = reader.take(32)?.try_into().expect("32 bytes");

    let mut entries: Vec<ParsedEntry> = Vec::with_capacity(count as usize);
    let mut prev_id = [0u8; 32];
    let mut total_data: usize = 0;
    for index in 0..count {
        let delta_len = reader.u8()? as usize;
        if delta_len > 32 {
            return Err(DiffError::BadIdDelta);
        }
        let delta_bytes = reader.take(delta_len)?;
        if delta_len > 0 && delta_bytes[0] == 0 {
            return Err(DiffError::BadIdDelta); // non-canonical leading zero
        }
        let mut delta = [0u8; 32];
        delta[32 - delta_len..].copy_from_slice(delta_bytes);
        if index > 0 && delta == [0u8; 32] {
            return Err(DiffError::IdsNotStrictlyIncreasing);
        }
        let account_id = id_add(&prev_id, &delta).ok_or(DiffError::BadIdDelta)?;
        prev_id = account_id;

        let lamport_delta = zigzag_decode(reader.varint()?);
        // A real lamport delta fits in [-(2^64-1), 2^64-1]; anything wider
        // is malformed regardless of the previous balance.
        if lamport_delta.unsigned_abs() > u64::MAX as u128 {
            return Err(DiffError::LamportOverflow);
        }

        let new_len = reader.varint()?;
        if new_len > MAX_DATA_LEN as u128 {
            return Err(DiffError::DataTooLarge { len: new_len });
        }
        let new_len = new_len as usize;
        total_data = total_data
            .checked_add(new_len)
            .filter(|&t| t <= MAX_TOTAL_DATA_LEN)
            .ok_or(DiffError::TotalDataTooLarge)?;
        let xor = decode_data_ops(&mut reader, new_len)?;

        entries.push(ParsedEntry {
            account_id,
            lamport_delta,
            xor,
        });
    }
    if reader.remaining() != 0 {
        return Err(DiffError::TrailingBytes);
    }

    let mut writes: Vec<DecodedWrite> = Vec::with_capacity(entries.len());
    for entry in entries {
        let prev_account = prev
            .binary_search_by(|a| a.account_id.cmp(&entry.account_id))
            .ok()
            .map(|i| &prev[i]);
        let prev_lamports = prev_account.map_or(0, |a| a.lamports);
        let new_lamports = prev_lamports as i128 + entry.lamport_delta;
        if !(0..=u64::MAX as i128).contains(&new_lamports) {
            return Err(DiffError::LamportOverflow);
        }
        let prev_data: &[u8] = prev_account.map_or(&[], |a| &a.data);
        let data: Vec<u8> = entry
            .xor
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ prev_data.get(i).copied().unwrap_or(0))
            .collect();
        writes.push(DecodedWrite {
            account_id: entry.account_id,
            lamports: new_lamports as u64,
            data,
        });
    }

    let state_entries: Vec<([u8; 32], u64, &[u8])> = writes
        .iter()
        .map(|w| (w.account_id, w.lamports, w.data.as_slice()))
        .collect();
    if new_state_hash(&state_entries) != expected_state_hash {
        return Err(DiffError::NewStateHashMismatch);
    }
    Ok(writes)
}

// ---------------------------------------------------------------------------
// Compression ratio reporting on synthetic shapes
// ---------------------------------------------------------------------------

/// Measured size of one diff batch against the uncompressed baseline of
/// sending the full new state: per write, 32-byte id + 8-byte lamports +
/// 4-byte data length + new data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressionReport {
    pub shape: &'static str,
    pub writes: usize,
    pub raw_bytes: usize,
    pub encoded_bytes: usize,
    /// `encoded * 10_000 / raw`; 10_000 = same size, above = expansion.
    pub ratio_bps: u64,
    /// `raw - encoded`; negative when the encoding expands the batch.
    pub saved_bytes: i64,
}

impl CompressionReport {
    /// Encoded size as a fraction of raw (1.0 = same size, >1 = larger).
    pub fn ratio(&self) -> f64 {
        if self.raw_bytes == 0 {
            return 1.0;
        }
        self.encoded_bytes as f64 / self.raw_bytes as f64
    }
}

/// Uncompressed baseline size for a batch (full new state per write).
pub fn raw_bytes(diffs: &[AccountDiff]) -> usize {
    diffs.iter().map(|d| 32 + 8 + 4 + d.new_data.len()).sum()
}

/// Encodes `diffs` and reports the measured ratio for `shape`.
pub fn report_for(
    shape: &'static str,
    diffs: &[AccountDiff],
) -> Result<CompressionReport, DiffError> {
    let encoded = encode_diff(diffs)?;
    let raw = raw_bytes(diffs);
    Ok(CompressionReport {
        shape,
        writes: diffs.len(),
        raw_bytes: raw,
        encoded_bytes: encoded.len(),
        ratio_bps: if raw == 0 {
            10_000
        } else {
            (encoded.len() as u128 * 10_000 / raw as u128) as u64
        },
        saved_bytes: raw as i64 - encoded.len() as i64,
    })
}

/// Deterministic xorshift64* for synthetic shapes only. Not cryptography,
/// never for keys, ids, or anything security-relevant.
struct SyntheticRng(u64);

impl SyntheticRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_be_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

fn id_from_u64(base: u8, value: u64) -> [u8; 32] {
    let mut id = [base; 32];
    id[24..].copy_from_slice(&value.to_be_bytes());
    id
}

/// The three synthetic shapes the ratio report is measured on. Synthetic
/// means exactly that: these bound the codec's behavior on named shapes,
/// they are not measurements of real chain traffic.
pub fn synthetic_shapes() -> Vec<(&'static str, Vec<AccountDiff>)> {
    // Sparse updates: 1,000 clustered ids, small lamport moves, 256-byte
    // accounts with 4 bytes changed each.
    let sparse: Vec<AccountDiff> = (0..1_000u64)
        .map(|i| {
            let prev_data: Vec<u8> = (0..256u32).map(|j| ((i as u32 + j) % 251) as u8).collect();
            let mut new_data = prev_data.clone();
            for k in 0..4 {
                new_data[(i as usize * 37 + k * 61) % 256] ^= 0x5a;
            }
            AccountDiff {
                account_id: id_from_u64(0x10, 1_000_000 + i * 7),
                prev_lamports: 1_000_000 + i,
                new_lamports: if i % 2 == 0 {
                    1_000_003 + i
                } else {
                    999_997 + i
                },
                prev_data,
                new_data,
            }
        })
        .collect();

    // Hot account: one 16 KiB account, 16 bytes changed, +1 lamport.
    let hot_prev: Vec<u8> = (0..16_384u32).map(|j| (j % 251) as u8).collect();
    let mut hot_new = hot_prev.clone();
    for k in 0..16 {
        hot_new[k * 1_009 % 16_384] ^= 0xa5;
    }
    let hot = vec![AccountDiff {
        account_id: id_from_u64(0x20, 42),
        prev_lamports: 5_000_000,
        new_lamports: 5_000_001,
        prev_data: hot_prev,
        new_data: hot_new,
    }];

    // Random data (negative case): random ids, random lamports, 256 bytes
    // of fresh random data per account. Nothing here can compress.
    let mut rng = SyntheticRng(0x9e37_79b9_7f4a_7c15);
    let mut random: Vec<AccountDiff> = (0..128)
        .map(|_| {
            let mut account_id = [0u8; 32];
            rng.fill(&mut account_id);
            let mut prev_data = vec![0u8; 256];
            let mut new_data = vec![0u8; 256];
            rng.fill(&mut prev_data);
            rng.fill(&mut new_data);
            AccountDiff {
                account_id,
                prev_lamports: rng.next_u64(),
                new_lamports: rng.next_u64(),
                prev_data,
                new_data,
            }
        })
        .collect();
    random.sort_by_key(|d| d.account_id);
    random.dedup_by_key(|d| d.account_id);

    vec![
        ("sparse_updates", sparse),
        ("hot_account", hot),
        ("random_data", random),
    ]
}

/// Measured ratio report for every synthetic shape.
pub fn synthetic_report() -> Vec<CompressionReport> {
    synthetic_shapes()
        .iter()
        .map(|(shape, diffs)| report_for(shape, diffs).expect("synthetic shapes are encodable"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prev_of(diffs: &[AccountDiff]) -> Vec<PrevAccount> {
        diffs
            .iter()
            .map(|d| PrevAccount {
                account_id: d.account_id,
                lamports: d.prev_lamports,
                data: d.prev_data.clone(),
            })
            .collect()
    }

    fn assert_roundtrip(diffs: &[AccountDiff]) {
        let encoded = encode_diff(diffs).expect("encode");
        assert_eq!(
            encoded,
            encode_diff(diffs).expect("encode again"),
            "deterministic"
        );
        let decoded = decode_diff(&encoded, &prev_of(diffs)).expect("decode");
        assert_eq!(decoded.len(), diffs.len());
        for (write, diff) in decoded.iter().zip(diffs) {
            assert_eq!(write.account_id, diff.account_id);
            assert_eq!(write.lamports, diff.new_lamports);
            assert_eq!(write.data, diff.new_data);
        }
    }

    #[test]
    fn roundtrip_synthetic_shapes_exact() {
        for (shape, diffs) in synthetic_shapes() {
            assert_roundtrip(&diffs);
            let _ = shape;
        }
    }

    #[test]
    fn roundtrip_edge_cases() {
        // Empty batch.
        assert_roundtrip(&[]);
        // Zero id, max id, lamport extremes, grow, shrink, empty data.
        let diffs = vec![
            AccountDiff {
                account_id: [0u8; 32],
                prev_lamports: 0,
                new_lamports: u64::MAX,
                prev_data: vec![],
                new_data: vec![1, 2, 3],
            },
            AccountDiff {
                account_id: id_from_u64(0x30, 1),
                prev_lamports: u64::MAX,
                new_lamports: 0,
                prev_data: vec![9u8; 100],
                new_data: vec![],
            },
            AccountDiff {
                account_id: [0xffu8; 32],
                prev_lamports: 7,
                new_lamports: 7,
                prev_data: vec![0u8; 64],
                new_data: vec![0u8; 64],
            },
        ];
        assert_roundtrip(&diffs);
    }

    #[test]
    fn roundtrip_new_account_absent_from_prev() {
        let diffs = vec![AccountDiff {
            account_id: id_from_u64(0x40, 9),
            prev_lamports: 0,
            new_lamports: 123,
            prev_data: vec![],
            new_data: b"hello".to_vec(),
        }];
        let encoded = encode_diff(&diffs).unwrap();
        let decoded = decode_diff(&encoded, &[]).unwrap();
        assert_eq!(decoded[0].lamports, 123);
        assert_eq!(decoded[0].data, b"hello");
    }

    #[test]
    fn measured_ratios_on_synthetic_shapes() {
        for report in synthetic_report() {
            eprintln!(
                "shape={} writes={} raw={} encoded={} ratio={:.4} ratio_bps={} saved={}",
                report.shape,
                report.writes,
                report.raw_bytes,
                report.encoded_bytes,
                report.ratio(),
                report.ratio_bps,
                report.saved_bytes
            );
            match report.shape {
                // Clustered ids + mostly-unchanged data: well under 15%.
                "sparse_updates" => assert!(report.ratio() < 0.15, "{report:?}"),
                // One hot account, 16 of 16 KiB bytes changed: under 2%.
                "hot_account" => assert!(report.ratio() < 0.02, "{report:?}"),
                // Negative case: random everything expands, but the
                // overhead is bounded (id delta byte, wide lamport
                // varint, literal headers, fixed hashes).
                "random_data" => {
                    assert!(report.ratio() > 1.0, "must honestly expand: {report:?}");
                    assert!(report.ratio() < 1.10, "overhead bounded: {report:?}");
                    assert!(report.saved_bytes < 0);
                }
                other => panic!("unexpected shape {other}"),
            }
        }
    }

    #[test]
    fn encode_rejects_unsorted_duplicate_and_oversize() {
        let a = AccountDiff {
            account_id: id_from_u64(0x50, 2),
            prev_lamports: 0,
            new_lamports: 0,
            prev_data: vec![],
            new_data: vec![],
        };
        let mut b = a.clone();
        b.account_id = id_from_u64(0x50, 1);
        assert_eq!(
            encode_diff(&[a.clone(), b]),
            Err(DiffError::IdsNotStrictlyIncreasing)
        );
        assert_eq!(
            encode_diff(&[a.clone(), a.clone()]),
            Err(DiffError::IdsNotStrictlyIncreasing)
        );
        let mut big = a;
        big.new_data = vec![0u8; MAX_DATA_LEN + 1];
        assert!(matches!(
            encode_diff(&[big]),
            Err(DiffError::DataTooLarge { .. })
        ));
    }

    #[test]
    fn corruption_and_wrong_prev_detected() {
        let (_, diffs) = synthetic_shapes().into_iter().next().unwrap();
        let encoded = encode_diff(&diffs).unwrap();

        let mut flipped = encoded.clone();
        flipped[50] ^= 0xff;
        assert_eq!(
            decode_diff(&flipped, &prev_of(&diffs)),
            Err(DiffError::PayloadHashMismatch)
        );
        let mut flipped_trailer = encoded.clone();
        let last = flipped_trailer.len() - 1;
        flipped_trailer[last] ^= 1;
        assert_eq!(
            decode_diff(&flipped_trailer, &prev_of(&diffs)),
            Err(DiffError::PayloadHashMismatch)
        );
        assert_eq!(
            decode_diff(&encoded[..encoded.len() - 1], &prev_of(&diffs)),
            Err(DiffError::PayloadHashMismatch)
        );
        assert_eq!(decode_diff(&encoded[..40], &[]), Err(DiffError::Truncated));

        // Wrong previous data: payload is intact, reconstruction is not.
        let mut wrong_prev = prev_of(&diffs);
        wrong_prev[0].data[0] ^= 1;
        assert_eq!(
            decode_diff(&encoded, &wrong_prev),
            Err(DiffError::NewStateHashMismatch)
        );
        // Unsorted previous state is rejected before use.
        let mut unsorted_prev = prev_of(&diffs);
        unsorted_prev.swap(0, 1);
        assert_eq!(
            decode_diff(&encoded, &unsorted_prev),
            Err(DiffError::BadPrevState)
        );
    }

    /// Wraps a hand-crafted payload with a valid trailer hash so malformed
    /// tests reach the parser instead of failing the hash check.
    fn wrap(payload: &[u8]) -> Vec<u8> {
        let mut out = payload.to_vec();
        out.extend_from_slice(&hash_domain(PAYLOAD_DOMAIN, &[payload]));
        out
    }

    fn header(count: u128) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(MAGIC);
        payload.push(VERSION);
        write_varint(&mut payload, count);
        payload.extend_from_slice(&[0u8; 32]); // state hash, checked last
        payload
    }

    #[test]
    fn malformed_inputs_rejected_with_caps() {
        // Bad magic / version.
        let mut payload = header(0);
        payload[0] = b'X';
        assert_eq!(decode_diff(&wrap(&payload), &[]), Err(DiffError::BadMagic));
        let mut payload = header(0);
        payload[4] = 99;
        assert_eq!(
            decode_diff(&wrap(&payload), &[]),
            Err(DiffError::UnsupportedVersion(99))
        );
        // Count above cap: rejected before allocation.
        let payload = header(MAX_WRITES as u128 + 1);
        assert!(matches!(
            decode_diff(&wrap(&payload), &[]),
            Err(DiffError::TooManyWrites { .. })
        ));
        // Trailing byte after a zero-count batch.
        let mut payload = header(0);
        payload.push(0);
        assert_eq!(
            decode_diff(&wrap(&payload), &[]),
            Err(DiffError::TrailingBytes)
        );
        // Non-canonical (overlong) count varint: 0 encoded in two bytes.
        let mut payload = Vec::new();
        payload.extend_from_slice(MAGIC);
        payload.push(VERSION);
        payload.extend_from_slice(&[0x80, 0x00]);
        payload.extend_from_slice(&[0u8; 32]);
        assert_eq!(decode_diff(&wrap(&payload), &[]), Err(DiffError::BadVarint));
        // Varint with overflow bits in the 19th byte.
        let mut payload = Vec::new();
        payload.extend_from_slice(MAGIC);
        payload.push(VERSION);
        payload.extend_from_slice(&[0xff; 18]);
        payload.push(0x7f);
        payload.extend_from_slice(&[0u8; 32]);
        assert_eq!(decode_diff(&wrap(&payload), &[]), Err(DiffError::BadVarint));

        // Entry-level malformations: id delta, data length, RLE coverage.
        let entry = |body: &[u8]| {
            let mut payload = header(1);
            payload.extend_from_slice(body);
            wrap(&payload)
        };
        // Id delta length 33.
        assert_eq!(decode_diff(&entry(&[33]), &[]), Err(DiffError::BadIdDelta));
        // Id delta with leading zero byte (non-canonical).
        assert_eq!(
            decode_diff(&entry(&[2, 0, 5]), &[]),
            Err(DiffError::BadIdDelta)
        );
        // new_data_len above per-account cap.
        let mut body = vec![1, 7, 0]; // id delta 7, lamport delta 0
        write_varint(&mut body, MAX_DATA_LEN as u128 + 1);
        assert!(matches!(
            decode_diff(&entry(&body), &[]),
            Err(DiffError::DataTooLarge { .. })
        ));
        // RLE run longer than new_data_len.
        let mut body = vec![1, 7, 0];
        write_varint(&mut body, 4);
        write_op_header(&mut body, 5, OP_ZERO);
        assert_eq!(decode_diff(&entry(&body), &[]), Err(DiffError::BadDataOps));
        // Zero-length RLE run.
        let mut body = vec![1, 7, 0];
        write_varint(&mut body, 4);
        write_op_header(&mut body, 0, OP_ZERO);
        assert_eq!(decode_diff(&entry(&body), &[]), Err(DiffError::BadDataOps));
        // Unknown op kind 3.
        let mut body = vec![1, 7, 0];
        write_varint(&mut body, 4);
        write_varint(&mut body, (4 << 2) | 3);
        assert_eq!(decode_diff(&entry(&body), &[]), Err(DiffError::BadDataOps));
        // Literal run truncated inside payload.
        let mut body = vec![1, 7, 0];
        write_varint(&mut body, 4);
        write_op_header(&mut body, 4, OP_LITERAL);
        body.extend_from_slice(&[1, 2]);
        assert_eq!(decode_diff(&entry(&body), &[]), Err(DiffError::Truncated));
        // Lamport delta wider than u64 range.
        let mut body = vec![1, 7];
        write_varint(&mut body, zigzag_encode(u64::MAX as i128 + 1));
        write_varint(&mut body, 0);
        assert_eq!(
            decode_diff(&entry(&body), &[]),
            Err(DiffError::LamportOverflow)
        );

        // Second entry with zero id delta (duplicate id).
        let mut payload = header(2);
        payload.extend_from_slice(&[1, 7, 0, 0]); // id 7, delta 0, len 0
        payload.extend_from_slice(&[0, 0, 0]); // zero id delta again
        assert_eq!(
            decode_diff(&wrap(&payload), &[]),
            Err(DiffError::IdsNotStrictlyIncreasing)
        );

        // Total-data cap: four 10 MiB zero-run entries exceed 32 MiB; the
        // cap fires on the fourth length before its ops are read.
        let mut payload = header(4);
        for i in 0..4u8 {
            payload.extend_from_slice(&[1, i + 1, 0]);
            write_varint(&mut payload, MAX_DATA_LEN as u128);
            write_op_header(&mut payload, MAX_DATA_LEN, OP_ZERO);
        }
        assert_eq!(
            decode_diff(&wrap(&payload), &[]),
            Err(DiffError::TotalDataTooLarge)
        );

        // Encoded-size cap fires before hashing/parsing.
        let huge = vec![0u8; MAX_ENCODED_LEN + 1];
        assert!(matches!(
            decode_diff(&huge, &[]),
            Err(DiffError::EncodedTooLarge { .. })
        ));
    }

    #[test]
    fn zigzag_and_varint_roundtrip() {
        for value in [
            0i128,
            1,
            -1,
            63,
            -64,
            1_000_000,
            -(1_000_000),
            u64::MAX as i128,
            -(u64::MAX as i128),
        ] {
            assert_eq!(zigzag_decode(zigzag_encode(value)), value);
        }
        for value in [0u128, 1, 127, 128, u64::MAX as u128, u128::MAX] {
            let mut buf = Vec::new();
            write_varint(&mut buf, value);
            assert_eq!(buf.len(), varint_len(value));
            assert_eq!(Reader::new(&buf).varint().unwrap(), value);
        }
    }
}
