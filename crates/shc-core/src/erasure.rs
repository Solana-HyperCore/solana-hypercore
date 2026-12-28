//! XOR-parity erasure coding for data availability experiments.
//!
//! In simple words: split data into `k` data shards and add `m` parity
//! shards. Example: `k = 4, m = 2` turns 400 bytes into six 100-byte
//! shards (600 bytes stored). Any 4 of the 6 shards rebuild the original
//! 400 bytes, so any 2 shards can be lost. Plain replication that also
//! survives 2 losses needs 3 full copies (1,200 bytes). The saving is
//! real, but only if the shards actually live in different failure
//! domains — this module does no placement, networking, or storage.
//!
//! # What is implemented (and what is not)
//!
//! * `m = 1`, any `k` in `1..=MAX_K`: one XOR parity shard,
//!   `P[t] = D_0[t] ^ D_1[t] ^ ... ^ D_{k-1}[t]`. Any single shard loss
//!   is recoverable by XORing the survivors. (`k = 1, m = 1` degenerates
//!   to plain replication: the parity shard is a copy.)
//! * `m = 2`, only when `k + 1` is prime (`k = 2, 4, 6, 10, 12, 16, ...`):
//!   the row parity above plus an EVENODD-style diagonal parity shard
//!   (Blaum et al.). All operations are XOR of whole bytes; there is no
//!   Galois-field arithmetic. With `p = k + 1` (prime), each shard is cut
//!   into blocks of `k` bytes (rows `0..k`), an imaginary all-zero row
//!   `k` is assumed, and per block
//!   `S = D_1[k-1] ^ D_2[k-2] ^ ... ^ D_{k-1}[1]` and
//!   `Q[r] = S ^ XOR over j of D_j[(r - j) mod p]` (terms landing on the
//!   imaginary row are omitted). EVENODD is a known MDS array code for
//!   prime `p`: any 2 of the `k + 2` columns suffice. This module does
//!   not reprove that; instead the decoder builds the GF(2) coefficient
//!   matrix for the actual loss pattern, rank-checks it, and fails
//!   closed ([`ErasureError::SingularSystem`]) if it is not invertible,
//!   and the reconstructed bytes must still match the manifest content
//!   hash before anything is returned. Tests exhaustively check every
//!   loss pattern for `k = 2, 4, 6, 10` at `m = 2`; larger supported `k`
//!   rely on the EVENODD result plus the runtime rank/hash checks, not
//!   on exhaustive tests here.
//! * Everything else is rejected, not approximated: `m = 0`, `m > 2`,
//!   `m > k`, `k = 0`, `k > MAX_K`, and `m = 2` with `k + 1` composite
//!   all return an error. **General Reed–Solomon is not implemented and
//!   not claimed**; arbitrary `(k, m)` would need a real RS/GF code,
//!   which is a separate, reviewed dependency decision.
//!
//! # Corruption vs. loss
//!
//! The manifest carries a domain-separated SHA-256 hash of every shard
//! (binding `k`, `m`, shard index, original length, and shard length)
//! plus a content hash of the original data. A presented shard whose
//! hash does not match is treated as an erasure (known-missing), so
//! losses and detected corruptions together are tolerable up to `m`
//! shards. Beyond that, reconstruction returns
//! [`ErasureError::InsufficientShards`] and no bytes. If shard hashes
//! were forged to match corrupt shards, the final content-hash check
//! still rejects the result ([`ErasureError::HashMismatch`]).
//!
//! # Trust and scope limits (read before quoting)
//!
//! * [`verify_codeword`] checks a complete presented set as a
//!   codeword (every shard hash, both parity equations, padding,
//!   content hash) without reconstructing. [`reconstruct`] alone
//!   does not: with all data shards present it returns the data
//!   even if a parity shard is corrupt/inconsistent, because the
//!   data + content hash already prove the bytes. Callers that
//!   will later rely on parity for recovery (the Turbine/FEC
//!   shape) must verify the codeword while all leaves are in
//!   hand, or an invalid parity shard is discovered only when a
//!   data shard is already missing.
//! * Hashes are integrity checks, not authentication. Whoever supplies
//!   the manifest controls the hashes; a forged manifest with forged
//!   shards verifies perfectly. The manifest must come from a trusted
//!   source. Nothing here signs shards or manifests.
//! * No wire codec for the manifest, no peer discovery, no placement,
//!   no repair scheduling, no bandwidth measurement. The manifest byte
//!   count in [`OverheadReport`] is a stated model (fixed fields plus
//!   32 bytes per shard hash), not a measured encoding.
//! * Padding: data is zero-padded to `k * shard_len`. For `m = 2`,
//!   `shard_len` is additionally rounded up to a multiple of `k`, so
//!   tiny inputs at large `k` have large relative overhead (see
//!   [`OverheadReport`]; e.g. 1 byte at `k = 10, m = 2` stores
//!   12 shards × 10 bytes = 120 shard bytes). Padding must be zero;
//!   nonzero padding is rejected.
//! * Bounds: original data `1..=MAX_DATA_LEN` bytes, `k <= MAX_K`.
//!   Empty data is rejected. Decoding a 2-shard loss runs a GF(2)
//!   Gaussian elimination over at most `2k` byte-variables per block
//!   (factored once, applied to every block); it is not benchmarked
//!   here and no throughput claim is made.

use std::fmt;

/// Maximum data shards `k`.
pub const MAX_K: usize = 64;
/// Maximum parity shards `m` implemented (1 or 2; see module docs).
pub const MAX_M: usize = 2;
/// Maximum original data length accepted by [`encode`].
pub const MAX_DATA_LEN: usize = 16 * 1024 * 1024;
/// Modelled fixed manifest bytes: `k`, `m`, original length, shard
/// length (8 bytes each) plus the 32-byte content hash. Per-shard
/// hashes add 32 bytes each. Model only; there is no manifest codec.
pub const MANIFEST_FIXED_BYTES: usize = 8 * 4 + 32;

const CONTENT_DOMAIN: &[u8] = b"shc-erasure-content-v1";
const SHARD_DOMAIN: &[u8] = b"shc-erasure-shard-v1";

/// Errors from encoding, manifest validation, and reconstruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErasureError {
    /// `k` outside `1..=MAX_K`.
    InvalidK(usize),
    /// `m` is 0 or above [`MAX_M`]. General Reed–Solomon is not
    /// implemented; this is a hard rejection, not a fallback.
    UnsupportedParity(usize),
    /// `m > k`.
    ParityExceedsData { k: usize, m: usize },
    /// `m = 2` requires `k + 1` prime (EVENODD scope); rejected
    /// otherwise rather than silently producing a non-MDS code.
    UnsupportedKForDoubleParity(usize),
    /// Original data length outside `1..=MAX_DATA_LEN`.
    InvalidDataLen(usize),
    /// Manifest fields are mutually inconsistent or out of bounds.
    InvalidManifest(&'static str),
    /// Presented shard slice length is not exactly `k + m`.
    WrongShardCount { expected: usize, actual: usize },
    /// A presented shard's length is not the manifest shard length.
    /// Checked before hashing, so oversize shards are never hashed.
    WrongShardLength {
        index: usize,
        expected: usize,
        actual: usize,
    },
    /// Fewer than `k` valid shards remain after dropping missing and
    /// hash-mismatching (corrupt) shards. No bytes are returned.
    InsufficientShards {
        valid: usize,
        needed: usize,
        corrupt: usize,
    },
    /// Reconstructed bytes (or their padding) do not match the
    /// manifest content hash. No bytes are returned.
    HashMismatch,
    /// The GF(2) system for this loss pattern is not invertible.
    /// Should be unreachable for supported parameters; fail-closed
    /// guard instead of returning wrong bytes.
    SingularSystem,
    /// Checked arithmetic overflowed while sizing shards.
    SizeOverflow,
}

impl fmt::Display for ErasureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidK(k) => write!(f, "invalid k {k}: must be 1..={MAX_K}"),
            Self::UnsupportedParity(m) => {
                write!(
                    f,
                    "unsupported parity m {m}: only m = 1 or 2 is implemented"
                )
            }
            Self::ParityExceedsData { k, m } => write!(f, "parity m {m} exceeds data k {k}"),
            Self::UnsupportedKForDoubleParity(k) => write!(
                f,
                "m = 2 requires k + 1 prime (EVENODD scope); k {k} is unsupported"
            ),
            Self::InvalidDataLen(len) => {
                write!(f, "invalid data length {len}: must be 1..={MAX_DATA_LEN}")
            }
            Self::InvalidManifest(why) => write!(f, "invalid erasure manifest: {why}"),
            Self::WrongShardCount { expected, actual } => {
                write!(f, "expected {expected} shard slots, got {actual}")
            }
            Self::WrongShardLength {
                index,
                expected,
                actual,
            } => write!(f, "shard {index} has length {actual}, expected {expected}"),
            Self::InsufficientShards {
                valid,
                needed,
                corrupt,
            } => write!(
                f,
                "insufficient valid shards: {valid} valid ({corrupt} corrupt dropped), need {needed}"
            ),
            Self::HashMismatch => {
                write!(f, "reconstructed data does not match manifest content hash")
            }
            Self::SingularSystem => {
                write!(
                    f,
                    "loss pattern is not reconstructible (singular GF(2) system)"
                )
            }
            Self::SizeOverflow => write!(f, "size arithmetic overflow"),
        }
    }
}

impl std::error::Error for ErasureError {}

/// Validated `(k, m)` erasure parameters. Construction is the only way
/// to obtain one, so unsupported combinations cannot reach the codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErasureParams {
    k: usize,
    m: usize,
}

impl ErasureParams {
    /// Validates the honestly supported scope: `m = 1` for any
    /// `k` in `1..=MAX_K`; `m = 2` only for `k <= MAX_K` with
    /// `k + 1` prime; `m <= k` always.
    pub fn new(k: usize, m: usize) -> Result<Self, ErasureError> {
        if k == 0 || k > MAX_K {
            return Err(ErasureError::InvalidK(k));
        }
        if m == 0 || m > MAX_M {
            return Err(ErasureError::UnsupportedParity(m));
        }
        if m > k {
            return Err(ErasureError::ParityExceedsData { k, m });
        }
        if m == 2 && !is_prime(k + 1) {
            return Err(ErasureError::UnsupportedKForDoubleParity(k));
        }
        Ok(Self { k, m })
    }

    /// Number of data shards.
    pub fn k(&self) -> usize {
        self.k
    }

    /// Number of parity shards.
    pub fn m(&self) -> usize {
        self.m
    }

    /// Total shards, `k + m`. Any `k` valid shards reconstruct.
    pub fn total_shards(&self) -> usize {
        self.k + self.m
    }
}

fn is_prime(n: usize) -> bool {
    if n < 2 {
        return false;
    }
    let mut d = 2usize;
    while d * d <= n {
        if n.is_multiple_of(d) {
            return false;
        }
        d += 1;
    }
    true
}

/// Shard length for `original_len` under `params`: `ceil(len / k)`,
/// additionally rounded up to a multiple of `k` when `m = 2` (EVENODD
/// blocks have `k` rows). All shards, data and parity, have this length.
pub fn expected_shard_len(
    params: ErasureParams,
    original_len: usize,
) -> Result<usize, ErasureError> {
    if original_len == 0 || original_len > MAX_DATA_LEN {
        return Err(ErasureError::InvalidDataLen(original_len));
    }
    let raw = original_len.div_ceil(params.k);
    if params.m == 2 {
        raw.div_ceil(params.k)
            .checked_mul(params.k)
            .ok_or(ErasureError::SizeOverflow)
    } else {
        Ok(raw)
    }
}

/// Everything a receiver must obtain from a trusted source to verify
/// shards and reconstruction. Fields are public for storage by the
/// caller; [`reconstruct`] re-validates consistency before use, but a
/// forged manifest still verifies against forged shards (hashes are
/// not authentication — see module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErasureManifest {
    pub params: ErasureParams,
    pub original_len: usize,
    pub shard_len: usize,
    pub content_hash: [u8; 32],
    /// One hash per shard, in shard order (`0..k` data, `k..k+m` parity).
    pub shard_hashes: Vec<[u8; 32]>,
}

impl ErasureManifest {
    fn validate(&self) -> Result<(), ErasureError> {
        let expected = expected_shard_len(self.params, self.original_len)
            .map_err(|_| ErasureError::InvalidManifest("original_len out of bounds"))?;
        if self.shard_len != expected {
            return Err(ErasureError::InvalidManifest(
                "shard_len inconsistent with original_len and params",
            ));
        }
        if self.shard_hashes.len() != self.params.total_shards() {
            return Err(ErasureError::InvalidManifest(
                "shard_hashes length is not k + m",
            ));
        }
        Ok(())
    }
}

/// Output of [`encode`]: the manifest plus `k + m` shards in order
/// (data shards first, then parity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encoded {
    pub manifest: ErasureManifest,
    pub shards: Vec<Vec<u8>>,
}

fn content_hash(params: ErasureParams, data: &[u8]) -> [u8; 32] {
    let mut header = [0u8; 24];
    header[0..8].copy_from_slice(&(params.k as u64).to_be_bytes());
    header[8..16].copy_from_slice(&(params.m as u64).to_be_bytes());
    header[16..24].copy_from_slice(&(data.len() as u64).to_be_bytes());
    crate::hash::hash_domain(CONTENT_DOMAIN, &[&header, data])
}

fn shard_hash(params: ErasureParams, index: usize, original_len: usize, shard: &[u8]) -> [u8; 32] {
    let mut header = [0u8; 40];
    header[0..8].copy_from_slice(&(params.k as u64).to_be_bytes());
    header[8..16].copy_from_slice(&(params.m as u64).to_be_bytes());
    header[16..24].copy_from_slice(&(index as u64).to_be_bytes());
    header[24..32].copy_from_slice(&(original_len as u64).to_be_bytes());
    header[32..40].copy_from_slice(&(shard.len() as u64).to_be_bytes());
    crate::hash::hash_domain(SHARD_DOMAIN, &[&header, shard])
}

/// Splits `data` into `k` zero-padded data shards and computes `m`
/// XOR parity shards deterministically (same input, same shards).
pub fn encode(params: ErasureParams, data: &[u8]) -> Result<Encoded, ErasureError> {
    let shard_len = expected_shard_len(params, data.len())?;
    let (k, m) = (params.k, params.m);

    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(k + m);
    for j in 0..k {
        let mut shard = vec![0u8; shard_len];
        let start = j * shard_len;
        if start < data.len() {
            let end = data.len().min(start + shard_len);
            shard[..end - start].copy_from_slice(&data[start..end]);
        }
        shards.push(shard);
    }

    // Row parity P (the only parity when m = 1).
    let mut parity = vec![0u8; shard_len];
    for shard in &shards {
        for (dst, src) in parity.iter_mut().zip(shard) {
            *dst ^= src;
        }
    }
    shards.push(parity);

    if m == 2 {
        shards.push(diagonal_parity(
            &shards[..k].iter().map(Vec::as_slice).collect::<Vec<_>>(),
            k,
            shard_len,
        ));
    }

    let manifest = ErasureManifest {
        params,
        original_len: data.len(),
        shard_len,
        content_hash: content_hash(params, data),
        shard_hashes: shards
            .iter()
            .enumerate()
            .map(|(index, shard)| shard_hash(params, index, data.len(), shard))
            .collect(),
    };
    Ok(Encoded { manifest, shards })
}

/// EVENODD diagonal parity Q. `data_shards` are the `k` data shards,
/// each `shard_len` bytes with `shard_len` a multiple of `k`.
fn diagonal_parity(data_shards: &[&[u8]], k: usize, shard_len: usize) -> Vec<u8> {
    let p = k + 1;
    let mut q = vec![0u8; shard_len];
    for block_start in (0..shard_len).step_by(k) {
        // S = XOR over j = 1..k of D_j[k - j] within this block.
        let mut s = 0u8;
        for (j, shard) in data_shards.iter().enumerate().skip(1) {
            s ^= shard[block_start + (k - j)];
        }
        for r in 0..k {
            let mut value = s;
            for (j, shard) in data_shards.iter().enumerate() {
                let row = (r + p - j) % p;
                if row < k {
                    value ^= shard[block_start + row];
                }
            }
            q[block_start + r] = value;
        }
    }
    q
}

/// Reconstructs the original data from presented shards.
///
/// `shards` must have exactly `k + m` slots in shard order; `None` is a
/// known-missing shard. Present shards with a wrong length are an
/// error; present shards whose hash does not match the manifest are
/// dropped as corrupt (counted against the `m`-shard tolerance).
/// Returns bytes only if at least `k` valid shards remain, the loss
/// pattern's GF(2) system is invertible, padding is zero, and the
/// content hash matches. Note this does **not** prove the presented
/// set is a valid codeword: surplus/corrupt parity is ignored when
/// the data already proves itself. Use [`verify_codeword`] for
/// that check.
pub fn reconstruct(
    manifest: &ErasureManifest,
    shards: &[Option<&[u8]>],
) -> Result<Vec<u8>, ErasureError> {
    manifest.validate()?;
    let params = manifest.params;
    let (k, shard_len) = (params.k, manifest.shard_len);
    if shards.len() != params.total_shards() {
        return Err(ErasureError::WrongShardCount {
            expected: params.total_shards(),
            actual: shards.len(),
        });
    }

    let mut valid: Vec<Option<&[u8]>> = Vec::with_capacity(shards.len());
    let mut corrupt = 0usize;
    for (index, slot) in shards.iter().enumerate() {
        match slot {
            None => valid.push(None),
            Some(shard) => {
                if shard.len() != shard_len {
                    return Err(ErasureError::WrongShardLength {
                        index,
                        expected: shard_len,
                        actual: shard.len(),
                    });
                }
                let hash = shard_hash(params, index, manifest.original_len, shard);
                if hash == manifest.shard_hashes[index] {
                    valid.push(Some(shard));
                } else {
                    corrupt += 1;
                    valid.push(None);
                }
            }
        }
    }

    let valid_count = valid.iter().filter(|slot| slot.is_some()).count();
    if valid_count < k {
        return Err(ErasureError::InsufficientShards {
            valid: valid_count,
            needed: k,
            corrupt,
        });
    }

    let missing_data: Vec<usize> = (0..k).filter(|&j| valid[j].is_none()).collect();
    let mut data_shards: Vec<Vec<u8>> = Vec::with_capacity(k);
    for slot in valid.iter().take(k) {
        match slot {
            Some(shard) => data_shards.push(shard.to_vec()),
            None => data_shards.push(vec![0u8; shard_len]),
        }
    }

    if !missing_data.is_empty() {
        let recovered = recover_missing(manifest, &valid, &missing_data)?;
        for (shard, &j) in recovered.into_iter().zip(&missing_data) {
            data_shards[j] = shard;
        }
    }

    let mut padded = Vec::with_capacity(k * shard_len);
    for shard in &data_shards {
        padded.extend_from_slice(shard);
    }
    if padded[manifest.original_len..].iter().any(|&b| b != 0) {
        return Err(ErasureError::HashMismatch);
    }
    padded.truncate(manifest.original_len);
    if content_hash(params, &padded) != manifest.content_hash {
        return Err(ErasureError::HashMismatch);
    }
    Ok(padded)
}

/// Verdict of [`verify_codeword`] over a presented shard set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodewordVerdict {
    /// Every shard present, every shard hash matches, both
    /// parity equations hold, padding is zero, and the content
    /// hash matches: any `k` of these shards reconstruct the
    /// manifest's data.
    Valid,
    /// At least one shard slot is `None`: a partial set cannot
    /// be verified as a codeword (it may still reconstruct).
    MissingShards { missing: usize },
    /// First presented shard whose hash does not match the
    /// manifest (corrupt or transplanted to the wrong index;
    /// the hash binds the index).
    ShardHashMismatch { index: usize },
    /// All shard hashes match the manifest, but a parity
    /// equation does not hold over the data shards: the set is
    /// not a codeword of this code, so recovery from parity
    /// would fabricate wrong bytes (caught later only by the
    /// content hash). Reachable when the manifest's parity hash
    /// was forged/transplanted to match a wrong parity shard —
    /// hashes are not authentication (see module docs).
    ParityMismatch,
    /// Parity holds but padding is nonzero or the content hash
    /// does not match the data shards.
    ContentMismatch,
}

/// Verifies a complete presented set as a codeword of the
/// manifest's parameters, without reconstructing: shard hashes,
/// row (and diagonal, for `m = 2`) parity equations over the
/// data shards, zero padding, and the content hash.
///
/// Malformed inputs (inconsistent manifest, wrong slot count,
/// wrong shard length — checked before hashing, so oversize
/// shards are never hashed) are errors, exactly as in
/// [`reconstruct`]; a well-formed but invalid/incomplete set is
/// a [`CodewordVerdict`], not an error. Duplicate presentation
/// is impossible to express here (one slot per index): a shard
/// duplicated into another index fails that index's hash.
pub fn verify_codeword(
    manifest: &ErasureManifest,
    shards: &[Option<&[u8]>],
) -> Result<CodewordVerdict, ErasureError> {
    manifest.validate()?;
    let params = manifest.params;
    let (k, shard_len) = (params.k, manifest.shard_len);
    if shards.len() != params.total_shards() {
        return Err(ErasureError::WrongShardCount {
            expected: params.total_shards(),
            actual: shards.len(),
        });
    }
    let mut missing = 0usize;
    for (index, slot) in shards.iter().enumerate() {
        match slot {
            None => missing += 1,
            Some(shard) => {
                if shard.len() != shard_len {
                    return Err(ErasureError::WrongShardLength {
                        index,
                        expected: shard_len,
                        actual: shard.len(),
                    });
                }
            }
        }
    }
    if missing > 0 {
        return Ok(CodewordVerdict::MissingShards { missing });
    }
    let present: Vec<&[u8]> = shards
        .iter()
        .map(|slot| slot.expect("none missing"))
        .collect();
    for (index, shard) in present.iter().enumerate() {
        if shard_hash(params, index, manifest.original_len, shard) != manifest.shard_hashes[index] {
            return Ok(CodewordVerdict::ShardHashMismatch { index });
        }
    }
    // Row parity: P must equal XOR of all data shards.
    let mut parity = vec![0u8; shard_len];
    for shard in &present[..k] {
        for (dst, src) in parity.iter_mut().zip(*shard) {
            *dst ^= src;
        }
    }
    if parity.as_slice() != present[k] {
        return Ok(CodewordVerdict::ParityMismatch);
    }
    if params.m == 2 && diagonal_parity(&present[..k], k, shard_len).as_slice() != present[k + 1] {
        return Ok(CodewordVerdict::ParityMismatch);
    }
    let mut padded = Vec::with_capacity(k * shard_len);
    for shard in &present[..k] {
        padded.extend_from_slice(shard);
    }
    if padded[manifest.original_len..].iter().any(|&b| b != 0) {
        return Ok(CodewordVerdict::ContentMismatch);
    }
    padded.truncate(manifest.original_len);
    if content_hash(params, &padded) != manifest.content_hash {
        return Ok(CodewordVerdict::ContentMismatch);
    }
    Ok(CodewordVerdict::Valid)
}

/// Recovers the missing data shards. Caller guarantees at least `k`
/// valid shards, so enough parity equations exist; the GF(2) solver
/// still rank-checks and fails closed.
fn recover_missing(
    manifest: &ErasureManifest,
    valid: &[Option<&[u8]>],
    missing_data: &[usize],
) -> Result<Vec<Vec<u8>>, ErasureError> {
    let params = manifest.params;
    let k = params.k;
    let row_parity = valid[k];
    let diagonal = if params.m == 2 { valid[k + 1] } else { None };

    // Fast path: one missing data shard and row parity present.
    if missing_data.len() == 1
        && let Some(parity) = row_parity
    {
        let mut recovered = parity.to_vec();
        for shard in valid.iter().take(k).copied().flatten() {
            for (dst, src) in recovered.iter_mut().zip(shard) {
                *dst ^= src;
            }
        }
        return Ok(vec![recovered]);
    }

    solve_missing_gf2(manifest, valid, missing_data, row_parity, diagonal)
}

/// One parity equation within a block: row `r` of P, or row `r` of Q.
#[derive(Clone, Copy)]
enum Equation {
    Row(usize),
    Diagonal(usize),
}

/// Coefficient of variable `D_col[row]` in `equation` (per block).
/// Q's coefficient toggles when the diagonal term and the `S` term
/// name the same byte, because that byte is XORed twice.
fn coefficient(equation: Equation, col: usize, row: usize, k: usize) -> bool {
    match equation {
        Equation::Row(r) => row == r,
        Equation::Diagonal(r) => {
            let p = k + 1;
            let diagonal_row = (r + p - col) % p;
            let diagonal = diagonal_row == row;
            let s_term = col >= 1 && row == k - col;
            diagonal ^ s_term
        }
    }
}

/// Generic GF(2) solver for the remaining cases: one missing data
/// shard with only Q present, or two missing with P and Q present
/// (`m = 2`). The coefficient matrix depends only on the loss pattern,
/// so it is factored once (Gauss–Jordan, tracking equation
/// combinations) and applied to every `k`-byte block.
fn solve_missing_gf2(
    manifest: &ErasureManifest,
    valid: &[Option<&[u8]>],
    missing_data: &[usize],
    row_parity: Option<&[u8]>,
    diagonal: Option<&[u8]>,
) -> Result<Vec<Vec<u8>>, ErasureError> {
    let k = manifest.params.k;
    let shard_len = manifest.shard_len;
    // m = 2 here (m = 1 with a missing data shard always has P, or the
    // caller already returned InsufficientShards), so shard_len is a
    // multiple of k and blocks are k rows.
    debug_assert_eq!(shard_len % k, 0);

    let mut equations: Vec<Equation> = Vec::new();
    if row_parity.is_some() {
        equations.extend((0..k).map(Equation::Row));
    }
    if diagonal.is_some() {
        equations.extend((0..k).map(Equation::Diagonal));
    }
    let n_eq = equations.len();
    let n_var = missing_data.len() * k;
    if n_eq < n_var {
        return Err(ErasureError::InsufficientShards {
            valid: valid.iter().filter(|slot| slot.is_some()).count(),
            needed: k,
            corrupt: 0,
        });
    }

    // coeff[e][v], and transform[e][*] tracking which original
    // equations XOR together to form row e.
    let mut coeff: Vec<Vec<bool>> = equations
        .iter()
        .map(|&eq| {
            missing_data
                .iter()
                .flat_map(|&col| (0..k).map(move |row| coefficient(eq, col, row, k)))
                .collect()
        })
        .collect();
    let mut transform: Vec<Vec<bool>> = (0..n_eq)
        .map(|e| (0..n_eq).map(|i| i == e).collect())
        .collect();

    let mut pivot_for_var: Vec<Option<usize>> = vec![None; n_var];
    let mut pivot_row = 0usize;
    for var in 0..n_var {
        let Some(found) = (pivot_row..n_eq).find(|&e| coeff[e][var]) else {
            continue;
        };
        coeff.swap(pivot_row, found);
        transform.swap(pivot_row, found);
        for e in 0..n_eq {
            if e != pivot_row && coeff[e][var] {
                for v in 0..n_var {
                    let bit = coeff[pivot_row][v];
                    coeff[e][v] ^= bit;
                }
                for i in 0..n_eq {
                    let bit = transform[pivot_row][i];
                    transform[e][i] ^= bit;
                }
            }
        }
        pivot_for_var[var] = Some(pivot_row);
        pivot_row += 1;
        if pivot_row == n_eq {
            break;
        }
    }
    if pivot_for_var.iter().any(Option::is_none) {
        return Err(ErasureError::SingularSystem);
    }
    // solution_eqs[var] = original equation indices to XOR for var.
    let solution_eqs: Vec<Vec<usize>> = pivot_for_var
        .iter()
        .map(|pivot| {
            let row = &transform[pivot.expect("checked above")];
            (0..n_eq).filter(|&i| row[i]).collect()
        })
        .collect();

    let mut recovered: Vec<Vec<u8>> = missing_data.iter().map(|_| vec![0u8; shard_len]).collect();
    let p = k + 1;
    for block_start in (0..shard_len).step_by(k) {
        // RHS: parity byte XOR contributions of present data shards.
        let mut rhs = vec![0u8; n_eq];
        for (e, &eq) in equations.iter().enumerate() {
            let mut value = match eq {
                Equation::Row(r) => row_parity.expect("equation implies present")[block_start + r],
                Equation::Diagonal(r) => {
                    diagonal.expect("equation implies present")[block_start + r]
                }
            };
            for col in 0..k {
                let Some(shard) = valid[col] else { continue };
                match eq {
                    Equation::Row(r) => value ^= shard[block_start + r],
                    Equation::Diagonal(r) => {
                        let row = (r + p - col) % p;
                        if row < k {
                            value ^= shard[block_start + row];
                        }
                        if col >= 1 {
                            value ^= shard[block_start + (k - col)];
                        }
                    }
                }
            }
            rhs[e] = value;
        }
        for (var, eqs) in solution_eqs.iter().enumerate() {
            let mut value = 0u8;
            for &e in eqs {
                value ^= rhs[e];
            }
            recovered[var / k][block_start + (var % k)] = value;
        }
    }
    Ok(recovered)
}

/// Provenance of [`verify_partial_codeword`] verdicts.
pub const PARTIAL_CODEWORD_LABEL: &str = "partial codeword check over the XOR/EVENODD code in this \
    module only (m <= 2, not 32-of-64 Reed-Solomon): hash-valid presented shards are checked for \
    mutual consistency by reconstruction and re-encoding; manifest hashes are integrity, not \
    authentication, so a forged manifest can still refute or bless a set it controls";

/// Verdict of [`verify_partial_codeword`] over a possibly
/// incomplete presented set — the FEC question that matters
/// mid-recovery: "are the leaves I hold mutually consistent,
/// or is this codeword invalid and recovery from it would
/// fabricate bytes?"
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartialCodewordVerdict {
    /// At least `k` hash-valid shards, reconstruction matches
    /// the content hash, and every hash-valid presented shard
    /// (surplus parity included) equals the re-encoded shard:
    /// the set is a consistent codeword fragment. `corrupt`
    /// hash-mismatching shards were dropped as erasures.
    Consistent {
        valid: usize,
        corrupt: usize,
        /// Hash-valid shards beyond the `k` needed.
        surplus: usize,
    },
    /// The hash-valid shards refute each other: either a
    /// presented shard disagrees with the re-encoding of the
    /// reconstructed data (`index` names it — e.g. parity
    /// transplanted with its hash from another codeword), or
    /// reconstruction from `k` hash-valid shards fails the
    /// content hash (`index: None`, culprit unknown). Recovery
    /// credit must be revoked and missing data repaired, never
    /// trusted from this set.
    InvalidCodeword {
        index: Option<usize>,
        valid: usize,
        corrupt: usize,
    },
    /// Fewer than `k` hash-valid shards: consistency cannot be
    /// judged yet. Neither consistent nor refuted — collect or
    /// repair more leaves. A premature invalid verdict here
    /// would needlessly forfeit recovery.
    Insufficient {
        valid: usize,
        corrupt: usize,
        needed: usize,
    },
}

/// Checks a possibly partial presented set for codeword
/// consistency, where [`verify_codeword`] requires completeness
/// and [`reconstruct`] alone ignores surplus inconsistent
/// parity when the data already proves itself.
///
/// Method: drop hash-mismatching shards as corrupt erasures;
/// below `k` valid, return `Insufficient`. Otherwise
/// reconstruct (content-hash checked) and re-encode, then
/// compare every hash-valid presented shard against the
/// re-encoding. Malformed inputs (inconsistent manifest,
/// wrong slot count, wrong shard length — checked before
/// hashing) are errors, as in [`reconstruct`].
pub fn verify_partial_codeword(
    manifest: &ErasureManifest,
    shards: &[Option<&[u8]>],
) -> Result<PartialCodewordVerdict, ErasureError> {
    manifest.validate()?;
    let params = manifest.params;
    if shards.len() != params.total_shards() {
        return Err(ErasureError::WrongShardCount {
            expected: params.total_shards(),
            actual: shards.len(),
        });
    }
    let mut valid_mask = vec![false; shards.len()];
    let (mut valid, mut corrupt) = (0usize, 0usize);
    for (index, slot) in shards.iter().enumerate() {
        if let Some(shard) = slot {
            if shard.len() != manifest.shard_len {
                return Err(ErasureError::WrongShardLength {
                    index,
                    expected: manifest.shard_len,
                    actual: shard.len(),
                });
            }
            if shard_hash(params, index, manifest.original_len, shard)
                == manifest.shard_hashes[index]
            {
                valid_mask[index] = true;
                valid += 1;
            } else {
                corrupt += 1;
            }
        }
    }
    if valid < params.k {
        return Ok(PartialCodewordVerdict::Insufficient {
            valid,
            corrupt,
            needed: params.k,
        });
    }
    let data = match reconstruct(manifest, shards) {
        Ok(data) => data,
        Err(ErasureError::HashMismatch) => {
            return Ok(PartialCodewordVerdict::InvalidCodeword {
                index: None,
                valid,
                corrupt,
            });
        }
        Err(err) => return Err(err),
    };
    let reencoded = encode(params, &data)?;
    for (index, slot) in shards.iter().enumerate() {
        if valid_mask[index]
            && let Some(shard) = slot
            && *shard != reencoded.shards[index].as_slice()
        {
            return Ok(PartialCodewordVerdict::InvalidCodeword {
                index: Some(index),
                valid,
                corrupt,
            });
        }
    }
    Ok(PartialCodewordVerdict::Consistent {
        valid,
        corrupt,
        surplus: valid - params.k,
    })
}

/// Storage overhead accounting for one encoded object. All byte counts
/// are exact given the layout; ratios are integer basis points
/// (1 bp = 0.01%), floored. Manifest bytes use the modelled layout in
/// [`MANIFEST_FIXED_BYTES`] plus 32 bytes per shard hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverheadReport {
    pub original_len: usize,
    pub shard_len: usize,
    /// `k * shard_len` (includes zero padding).
    pub data_shard_bytes: usize,
    /// `m * shard_len`.
    pub parity_bytes: usize,
    /// `(k + m) * shard_len`.
    pub total_shard_bytes: usize,
    /// `k * shard_len - original_len` zero padding inside data shards.
    pub padding_bytes: usize,
    /// Modelled manifest size (see [`MANIFEST_FIXED_BYTES`]).
    pub manifest_bytes: usize,
    /// `total_shard_bytes + manifest_bytes - original_len`.
    pub overhead_bytes: usize,
    /// `overhead_bytes * 10_000 / original_len`, floored.
    pub overhead_basis_points: u64,
    /// `(total_shard_bytes + manifest_bytes) * 10_000 / original_len`,
    /// floored. 10_000 bp = storing exactly the original size.
    pub storage_ratio_basis_points: u64,
    /// Bytes for `m + 1` full copies, the replication scheme that also
    /// survives `m` losses (of whole copies; shard placement and
    /// failure-domain assumptions differ — see module docs).
    pub replication_bytes_same_tolerance: usize,
}

/// Computes the [`OverheadReport`] for `original_len` under `params`
/// without encoding anything.
pub fn overhead_report(
    params: ErasureParams,
    original_len: usize,
) -> Result<OverheadReport, ErasureError> {
    let shard_len = expected_shard_len(params, original_len)?;
    let data_shard_bytes = params
        .k
        .checked_mul(shard_len)
        .ok_or(ErasureError::SizeOverflow)?;
    let parity_bytes = params
        .m
        .checked_mul(shard_len)
        .ok_or(ErasureError::SizeOverflow)?;
    let total_shard_bytes = data_shard_bytes
        .checked_add(parity_bytes)
        .ok_or(ErasureError::SizeOverflow)?;
    let manifest_bytes = MANIFEST_FIXED_BYTES + params.total_shards() * 32;
    let stored = total_shard_bytes
        .checked_add(manifest_bytes)
        .ok_or(ErasureError::SizeOverflow)?;
    let overhead_bytes = stored - original_len;
    Ok(OverheadReport {
        original_len,
        shard_len,
        data_shard_bytes,
        parity_bytes,
        total_shard_bytes,
        padding_bytes: data_shard_bytes - original_len,
        manifest_bytes,
        overhead_bytes,
        overhead_basis_points: (overhead_bytes as u128 * 10_000 / original_len as u128) as u64,
        storage_ratio_basis_points: (stored as u128 * 10_000 / original_len as u128) as u64,
        replication_bytes_same_tolerance: (params.m + 1) * original_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic pseudo-random bytes (xorshift64*), no fixtures.
    fn sample_data(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
            })
            .collect()
    }

    fn present<'a>(encoded: &'a Encoded, missing: &[usize]) -> Vec<Option<&'a [u8]>> {
        encoded
            .shards
            .iter()
            .enumerate()
            .map(|(index, shard)| {
                if missing.contains(&index) {
                    None
                } else {
                    Some(shard.as_slice())
                }
            })
            .collect()
    }

    #[test]
    fn known_vector_k2_m2() {
        // Hand-computed: D0=[1,2], D1=[3,4], P=[1^3, 2^4]=[2,6],
        // S=D1[1]=4, Q0=S^D0[0]=5 (D1 term hits imaginary row),
        // Q1=S^D0[1]^D1[0]=4^2^3=5.
        let encoded = encode(ErasureParams::new(2, 2).unwrap(), &[1, 2, 3, 4]).unwrap();
        assert_eq!(encoded.manifest.shard_len, 2);
        assert_eq!(
            encoded.shards,
            vec![vec![1, 2], vec![3, 4], vec![2, 6], vec![5, 5]]
        );
    }

    #[test]
    fn encode_is_deterministic() {
        let params = ErasureParams::new(6, 2).unwrap();
        let data = sample_data(1_000, 42);
        assert_eq!(
            encode(params, &data).unwrap(),
            encode(params, &data).unwrap()
        );
    }

    #[test]
    fn m1_every_single_loss_reconstructs() {
        for k in [1usize, 2, 3, 5, 8, 64] {
            let params = ErasureParams::new(k, 1).unwrap();
            for len in [1usize, 2, 7, 100, 101, 4_096] {
                let data = sample_data(len, (k * 1_000 + len) as u64);
                let encoded = encode(params, &data).unwrap();
                assert_eq!(encoded.shards.len(), k + 1);
                // No loss, and each single loss (any k of k+1).
                for missing in std::iter::once(vec![]).chain((0..=k).map(|i| vec![i])) {
                    let got = reconstruct(&encoded.manifest, &present(&encoded, &missing))
                        .unwrap_or_else(|e| panic!("k={k} len={len} missing={missing:?}: {e}"));
                    assert_eq!(got, data, "k={k} len={len} missing={missing:?}");
                }
                // Two losses exceed m = 1.
                if k >= 2 {
                    assert!(matches!(
                        reconstruct(&encoded.manifest, &present(&encoded, &[0, 1])),
                        Err(ErasureError::InsufficientShards { .. })
                    ));
                }
            }
        }
    }

    #[test]
    fn m2_every_pair_loss_reconstructs() {
        // Exhaustive any-k-of-(k+2) for every supported k up to 10.
        for k in [2usize, 4, 6, 10] {
            let params = ErasureParams::new(k, 2).unwrap();
            for len in [1usize, 3, 40, 257, 4_096] {
                let data = sample_data(len, (k * 10_000 + len) as u64);
                let encoded = encode(params, &data).unwrap();
                let n = k + 2;
                let mut patterns: Vec<Vec<usize>> = vec![vec![]];
                patterns.extend((0..n).map(|i| vec![i]));
                for a in 0..n {
                    for b in (a + 1)..n {
                        patterns.push(vec![a, b]);
                    }
                }
                for missing in &patterns {
                    let got = reconstruct(&encoded.manifest, &present(&encoded, missing))
                        .unwrap_or_else(|e| panic!("k={k} len={len} missing={missing:?}: {e}"));
                    assert_eq!(got, data, "k={k} len={len} missing={missing:?}");
                }
                // Three losses exceed m = 2.
                assert!(matches!(
                    reconstruct(&encoded.manifest, &present(&encoded, &[0, 1, 2])),
                    Err(ErasureError::InsufficientShards {
                        valid,
                        needed,
                        ..
                    }) if valid == k - 1 && needed == k
                ));
            }
        }
    }

    #[test]
    fn m2_larger_supported_k_spot_checked() {
        // k = 12, 16, 60 (k+1 = 13, 17, 61 prime): sampled patterns,
        // including both-data, data+parity, and both-parity losses.
        for k in [12usize, 16, 60] {
            let params = ErasureParams::new(k, 2).unwrap();
            let data = sample_data(10_000, k as u64);
            let encoded = encode(params, &data).unwrap();
            for missing in [
                vec![0, 1],
                vec![0, k - 1],
                vec![k / 2, k - 1],
                vec![0, k],
                vec![k - 1, k + 1],
                vec![k, k + 1],
            ] {
                let got = reconstruct(&encoded.manifest, &present(&encoded, &missing))
                    .unwrap_or_else(|e| panic!("k={k} missing={missing:?}: {e}"));
                assert_eq!(got, data, "k={k} missing={missing:?}");
            }
        }
    }

    #[test]
    fn unsupported_combinations_are_rejected() {
        assert_eq!(ErasureParams::new(0, 1), Err(ErasureError::InvalidK(0)));
        assert_eq!(
            ErasureParams::new(MAX_K + 1, 1),
            Err(ErasureError::InvalidK(MAX_K + 1))
        );
        assert_eq!(
            ErasureParams::new(4, 0),
            Err(ErasureError::UnsupportedParity(0))
        );
        // m = 3 would need general Reed-Solomon; rejected, not faked.
        assert_eq!(
            ErasureParams::new(4, 3),
            Err(ErasureError::UnsupportedParity(3))
        );
        assert_eq!(
            ErasureParams::new(1, 2),
            Err(ErasureError::ParityExceedsData { k: 1, m: 2 })
        );
        // m = 2 with k + 1 composite is outside the EVENODD scope.
        for k in [3usize, 5, 7, 8, 9, 15] {
            assert_eq!(
                ErasureParams::new(k, 2),
                Err(ErasureError::UnsupportedKForDoubleParity(k)),
                "k={k}"
            );
        }
        for k in [
            2usize, 4, 6, 10, 12, 16, 18, 22, 28, 30, 36, 40, 42, 46, 52, 58, 60,
        ] {
            assert!(ErasureParams::new(k, 2).is_ok(), "k={k}");
        }
    }

    #[test]
    fn data_len_bounds() {
        let params = ErasureParams::new(4, 2).unwrap();
        assert_eq!(encode(params, &[]), Err(ErasureError::InvalidDataLen(0)));
        let too_big = vec![0u8; MAX_DATA_LEN + 1];
        assert_eq!(
            encode(params, &too_big),
            Err(ErasureError::InvalidDataLen(MAX_DATA_LEN + 1))
        );
        assert_eq!(
            overhead_report(params, 0),
            Err(ErasureError::InvalidDataLen(0))
        );
    }

    #[test]
    fn corruption_is_detected_and_treated_as_erasure() {
        let params = ErasureParams::new(4, 2).unwrap();
        let data = sample_data(400, 7);
        let encoded = encode(params, &data).unwrap();

        // Corrupt one data shard, lose another: hash check drops the
        // corrupt shard, P+Q rebuild both.
        let mut corrupt_shard = encoded.shards[0].clone();
        corrupt_shard[0] ^= 0xFF;
        let mut slots = present(&encoded, &[1]);
        slots[0] = Some(&corrupt_shard);
        assert_eq!(reconstruct(&encoded.manifest, &slots).unwrap(), data);

        // Corrupt Q, lose a data shard: P alone rebuilds it.
        let mut corrupt_q = encoded.shards[5].clone();
        corrupt_q[10] ^= 1;
        let mut slots = present(&encoded, &[2]);
        slots[5] = Some(&corrupt_q);
        assert_eq!(reconstruct(&encoded.manifest, &slots).unwrap(), data);

        // Corrupt P, lose a data shard: Q alone rebuilds it (solver).
        let mut corrupt_p = encoded.shards[4].clone();
        corrupt_p[10] ^= 1;
        let mut slots = present(&encoded, &[2]);
        slots[4] = Some(&corrupt_p);
        assert_eq!(reconstruct(&encoded.manifest, &slots).unwrap(), data);

        // Three corrupt/missing shards exceed m = 2: no bytes out.
        let mut slots = present(&encoded, &[1, 2]);
        slots[0] = Some(&corrupt_shard);
        assert_eq!(
            reconstruct(&encoded.manifest, &slots),
            Err(ErasureError::InsufficientShards {
                valid: 3,
                needed: 4,
                corrupt: 1
            })
        );
    }

    #[test]
    fn forged_shard_hash_still_fails_content_hash() {
        // Attacker corrupts a shard AND rewrites its manifest shard
        // hash to match. Reconstruction must still reject via the
        // content hash rather than return wrong bytes.
        let params = ErasureParams::new(4, 1).unwrap();
        let data = sample_data(400, 9);
        let mut encoded = encode(params, &data).unwrap();
        let mut corrupt_shard = encoded.shards[0].clone();
        corrupt_shard[0] ^= 0xFF;
        encoded.manifest.shard_hashes[0] = shard_hash(params, 0, data.len(), &corrupt_shard);
        let mut slots = present(&encoded, &[4]); // parity gone, k shards left
        slots[0] = Some(&corrupt_shard);
        assert_eq!(
            reconstruct(&encoded.manifest, &slots),
            Err(ErasureError::HashMismatch)
        );

        // Tampered content hash is likewise rejected.
        let mut encoded = encode(params, &data).unwrap();
        encoded.manifest.content_hash[0] ^= 1;
        assert_eq!(
            reconstruct(&encoded.manifest, &present(&encoded, &[])),
            Err(ErasureError::HashMismatch)
        );
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        let params = ErasureParams::new(4, 2).unwrap();
        let data = sample_data(400, 11);
        let encoded = encode(params, &data).unwrap();

        // Wrong slot count.
        assert!(matches!(
            reconstruct(&encoded.manifest, &present(&encoded, &[])[..5]),
            Err(ErasureError::WrongShardCount {
                expected: 6,
                actual: 5
            })
        ));

        // Wrong shard length (checked before hashing).
        let short = vec![0u8; 3];
        let mut slots = present(&encoded, &[]);
        slots[0] = Some(&short);
        assert!(matches!(
            reconstruct(&encoded.manifest, &slots),
            Err(ErasureError::WrongShardLength {
                index: 0,
                expected: 100,
                actual: 3
            })
        ));

        // Inconsistent manifest fields.
        let mut manifest = encoded.manifest.clone();
        manifest.shard_len += 4;
        assert!(matches!(
            reconstruct(&manifest, &present(&encoded, &[])),
            Err(ErasureError::InvalidManifest(_))
        ));
        let mut manifest = encoded.manifest.clone();
        manifest.shard_hashes.pop();
        assert!(matches!(
            reconstruct(&manifest, &present(&encoded, &[])),
            Err(ErasureError::InvalidManifest(_))
        ));
        let mut manifest = encoded.manifest.clone();
        manifest.original_len = MAX_DATA_LEN + 1;
        assert!(matches!(
            reconstruct(&manifest, &present(&encoded, &[])),
            Err(ErasureError::InvalidManifest(_))
        ));

        // A shard transplanted to another index fails its hash and is
        // dropped; with everything else present, data still rebuilds.
        let mut slots = present(&encoded, &[]);
        slots[0] = Some(&encoded.shards[1]);
        assert_eq!(reconstruct(&encoded.manifest, &slots).unwrap(), data);
    }

    #[test]
    fn overhead_report_exact_numbers() {
        // k=4, m=2, 400 bytes: six 100-byte shards, no padding.
        let report = overhead_report(ErasureParams::new(4, 2).unwrap(), 400).unwrap();
        assert_eq!(report.shard_len, 100);
        assert_eq!(report.data_shard_bytes, 400);
        assert_eq!(report.parity_bytes, 200);
        assert_eq!(report.total_shard_bytes, 600);
        assert_eq!(report.padding_bytes, 0);
        assert_eq!(report.manifest_bytes, MANIFEST_FIXED_BYTES + 6 * 32);
        assert_eq!(report.overhead_bytes, 200 + report.manifest_bytes);
        // Shard bytes alone are 1.5x; 3-copy replication is 3x.
        assert_eq!(report.replication_bytes_same_tolerance, 1_200);
        assert_eq!(
            report.storage_ratio_basis_points,
            ((600 + report.manifest_bytes) as u64 * 10_000) / 400
        );
        assert_eq!(
            report.overhead_basis_points,
            report.storage_ratio_basis_points - 10_000
        );

        // k=4, m=1, 400 bytes: five 100-byte shards (1.25x shard bytes).
        let report = overhead_report(ErasureParams::new(4, 1).unwrap(), 400).unwrap();
        assert_eq!(report.total_shard_bytes, 500);
        assert_eq!(report.replication_bytes_same_tolerance, 800);

        // Padding: 401 bytes at k=4, m=2 -> shard_len rounds 101 -> 104.
        let report = overhead_report(ErasureParams::new(4, 2).unwrap(), 401).unwrap();
        assert_eq!(report.shard_len, 104);
        assert_eq!(report.padding_bytes, 4 * 104 - 401);
        assert_eq!(report.total_shard_bytes, 6 * 104);

        // Tiny input, large k: overhead dominates and is reported, not
        // hidden. 1 byte at k=10, m=2 -> 12 shards x 10 bytes.
        let report = overhead_report(ErasureParams::new(10, 2).unwrap(), 1).unwrap();
        assert_eq!(report.shard_len, 10);
        assert_eq!(report.total_shard_bytes, 120);
        assert!(report.overhead_basis_points > 1_000_000);

        // At scale the ratio approaches (k+m)/k: 1 MiB at k=10, m=2 is
        // ~1.2x shard bytes, vs 3x for replication at same tolerance.
        let report = overhead_report(ErasureParams::new(10, 2).unwrap(), 1024 * 1024).unwrap();
        assert!(report.storage_ratio_basis_points < 12_100);
        assert_eq!(report.replication_bytes_same_tolerance, 3 * 1024 * 1024);
    }

    #[test]
    fn overhead_matches_actual_encoding() {
        for (k, m, len) in [(4usize, 2usize, 401usize), (6, 2, 1_000), (5, 1, 999)] {
            let params = ErasureParams::new(k, m).unwrap();
            let data = sample_data(len, 3);
            let encoded = encode(params, &data).unwrap();
            let report = overhead_report(params, len).unwrap();
            assert_eq!(encoded.manifest.shard_len, report.shard_len);
            assert_eq!(
                encoded.shards.iter().map(Vec::len).sum::<usize>(),
                report.total_shard_bytes
            );
        }
    }
}
