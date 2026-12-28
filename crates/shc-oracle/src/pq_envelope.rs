//! Versioned post-quantum transaction envelope (wire format), RESEARCH ONLY.
//!
//! This module defines the canonical byte format that carries PQ (and
//! hybrid Ed25519+PQ) signatures for Hypercore research. It contains no
//! cryptography: signing/verification live in [`crate::pq_auth`], which
//! uses established libraries only.
//!
//! Honesty labels, repeated wherever they matter:
//!
//! - Canonical Solana mainnet admission remains Ed25519 (`verify_strict`
//!   in `shc-core::auth`) until protocol/SIMD adoption says otherwise.
//!   Nothing in this format is mainnet admission authorization.
//! - ML-DSA-44 / ML-DSA-65 are FIPS 204 parameter sets, implemented here
//!   via the RustCrypto `ml-dsa` crate, which states it has never been
//!   independently audited.
//! - Falcon-512 here is provisional FN-DSA via `fn-dsa`: FIPS 206 is not
//!   final, keys/signatures are not promised backward compatible.
//! - A hybrid envelope is not "quantum-safe" as a whole: its Ed25519
//!   member is classical. Hybrid means *both* members must verify, so an
//!   attacker must break both; it does not upgrade the classical member.
//!
//! ## Wire format v1 (all integers big-endian, canonical)
//!
//! ```text
//! magic          4 bytes  "SHPQ"
//! version        u8       = 1 (0 and anything else rejected; see downgrade)
//! scheme         u8       PqScheme id (0 = none/classical-only: rejected)
//! signer_count   u8       1..=MAX_SIGNERS
//! domain_len     u8       1..=MAX_DOMAIN_BYTES
//! domain         bytes    domain separation string (also the ML-DSA
//! context string / FN-DSA domain context)
//! slot           u64      slot the envelope is bound to
//! batch_id       u64      batch the envelope is bound to
//! expiry_slot    u64      last slot at which it may be authorized;
//! slot <= expiry_slot <= slot + MAX_SLOT_WINDOW
//! message_len    u32      1..=MAX_MESSAGE_BYTES
//! message        bytes    transaction message bytes being authorized
//! signers        signer_count entries, strictly ascending by key bytes:
//! key_len      u16      must equal the scheme's exact key size
//! key          bytes    public key(s); hybrid: ed25519_key || pq_key
//! sig_len      u16      must equal the scheme's exact signature size
//! signature    bytes    signature(s); hybrid: ed25519_sig || pq_sig
//! ```
//!
//! Canonical-encoding rules enforced by [`decode_envelope`] (each maps to
//! a named [`EnvelopeError`]): exact key/signature sizes per scheme (no
//! padding, no truncation, no oversized fields), no trailing bytes,
//! signer entries strictly sorted by key bytes with no duplicates
//! (reordering/duplicate malleability rejected), bounded counts/lengths
//! checked before any allocation proportional to them, total size cap,
//! version 0 / scheme 0 rejected as downgrade attempts rather than
//! silently treated as classical-only.
//!
//! The bytes each signer actually signs are built by [`signing_payload`]:
//! a domain-separated, length-prefixed encoding binding magic, version,
//! scheme, domain, slot, batch, expiry, message, signer count, signer
//! index, and that signer's own public key bytes. A signature therefore
//! cannot be replayed across domains, slots, batches, schemes, versions,
//! messages, or keys without failing verification.

use std::fmt;

/// Envelope magic bytes.
pub const ENVELOPE_MAGIC: [u8; 4] = *b"SHPQ";
/// The only envelope version this build decodes.
pub const ENVELOPE_VERSION: u8 = 1;
/// Maximum signers per envelope. PQ keys/signatures are kilobytes each;
/// this bound plus [`MAX_ENVELOPE_BYTES`] caps decode/verify work.
pub const MAX_SIGNERS: usize = 4;
/// Maximum domain-separation string length (also within the 255-byte
/// FIPS 204 context-string limit).
pub const MAX_DOMAIN_BYTES: usize = 64;
/// Maximum authorized message length. Solana v1 transactions cap at
/// 4,096 bytes total; 8,192 leaves research headroom without inviting
/// unbounded messages.
pub const MAX_MESSAGE_BYTES: usize = 8_192;
/// Maximum total envelope size accepted by the decoder.
pub const MAX_ENVELOPE_BYTES: usize = 65_536;
/// Maximum `expiry_slot - slot` window. Bounds how long a signed
/// envelope stays authorizable (replay exposure), independent of the
/// replay guard in [`crate::pq_auth`].
pub const MAX_SLOT_WINDOW: u64 = 512;

/// Ed25519 public key / signature sizes (classical hybrid member).
pub const ED25519_KEY_BYTES: usize = 32;
pub const ED25519_SIG_BYTES: usize = 64;
/// ML-DSA-44 key/signature sizes (FIPS 204 Table 2).
pub const MLDSA44_KEY_BYTES: usize = 1_312;
pub const MLDSA44_SIG_BYTES: usize = 2_420;
/// ML-DSA-65 key/signature sizes (FIPS 204 Table 2).
pub const MLDSA65_KEY_BYTES: usize = 1_952;
pub const MLDSA65_SIG_BYTES: usize = 3_309;
/// Falcon-512 (provisional FN-DSA) key/signature sizes; signature is the
/// fixed padded size produced by `fn-dsa`.
pub const FALCON512_KEY_BYTES: usize = 897;
pub const FALCON512_SIG_BYTES: usize = 666;

/// Signature scheme carried by an envelope. Id 0 is reserved for
/// "none/classical-only" and is always rejected in a PQ envelope
/// (downgrade protection); it is not a variant here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqScheme {
    /// ML-DSA-44 only (FIPS 204, category 2). PQ-only.
    MlDsa44,
    /// ML-DSA-65 only (FIPS 204, category 3). PQ-only.
    MlDsa65,
    /// Falcon-512 only, provisional FN-DSA (pre-standard, FIPS 206 not
    /// final). PQ-only.
    Falcon512Provisional,
    /// Ed25519 + ML-DSA-44; both must verify.
    HybridEd25519MlDsa44,
    /// Ed25519 + ML-DSA-65; both must verify.
    HybridEd25519MlDsa65,
    /// Ed25519 + Falcon-512 provisional; both must verify.
    HybridEd25519Falcon512Provisional,
}

impl PqScheme {
    pub fn id(self) -> u8 {
        match self {
            PqScheme::MlDsa44 => 1,
            PqScheme::MlDsa65 => 2,
            PqScheme::Falcon512Provisional => 3,
            PqScheme::HybridEd25519MlDsa44 => 4,
            PqScheme::HybridEd25519MlDsa65 => 5,
            PqScheme::HybridEd25519Falcon512Provisional => 6,
        }
    }

    pub fn from_id(id: u8) -> Result<Self, EnvelopeError> {
        match id {
            0 => Err(EnvelopeError::DowngradeScheme),
            1 => Ok(PqScheme::MlDsa44),
            2 => Ok(PqScheme::MlDsa65),
            3 => Ok(PqScheme::Falcon512Provisional),
            4 => Ok(PqScheme::HybridEd25519MlDsa44),
            5 => Ok(PqScheme::HybridEd25519MlDsa65),
            6 => Ok(PqScheme::HybridEd25519Falcon512Provisional),
            other => Err(EnvelopeError::UnknownScheme(other)),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            PqScheme::MlDsa44 => "ML-DSA-44",
            PqScheme::MlDsa65 => "ML-DSA-65",
            PqScheme::Falcon512Provisional => "Falcon-512 (provisional FN-DSA, pre-standard)",
            PqScheme::HybridEd25519MlDsa44 => "Hybrid Ed25519+ML-DSA-44",
            PqScheme::HybridEd25519MlDsa65 => "Hybrid Ed25519+ML-DSA-65",
            PqScheme::HybridEd25519Falcon512Provisional => {
                "Hybrid Ed25519+Falcon-512 (provisional FN-DSA, pre-standard)"
            }
        }
    }

    /// Whether the scheme has an Ed25519 member that must also verify.
    pub fn is_hybrid(self) -> bool {
        matches!(
            self,
            PqScheme::HybridEd25519MlDsa44
                | PqScheme::HybridEd25519MlDsa65
                | PqScheme::HybridEd25519Falcon512Provisional
        )
    }

    /// Whether the PQ member is provisional/pre-standard Falcon.
    pub fn is_falcon_provisional(self) -> bool {
        matches!(
            self,
            PqScheme::Falcon512Provisional | PqScheme::HybridEd25519Falcon512Provisional
        )
    }

    /// Exact encoded public-key bytes per signer (hybrid: ed || pq).
    pub fn key_bytes(self) -> usize {
        let pq = match self {
            PqScheme::MlDsa44 | PqScheme::HybridEd25519MlDsa44 => MLDSA44_KEY_BYTES,
            PqScheme::MlDsa65 | PqScheme::HybridEd25519MlDsa65 => MLDSA65_KEY_BYTES,
            PqScheme::Falcon512Provisional | PqScheme::HybridEd25519Falcon512Provisional => {
                FALCON512_KEY_BYTES
            }
        };
        if self.is_hybrid() {
            ED25519_KEY_BYTES + pq
        } else {
            pq
        }
    }

    /// Exact encoded signature bytes per signer (hybrid: ed || pq).
    pub fn signature_bytes(self) -> usize {
        let pq = match self {
            PqScheme::MlDsa44 | PqScheme::HybridEd25519MlDsa44 => MLDSA44_SIG_BYTES,
            PqScheme::MlDsa65 | PqScheme::HybridEd25519MlDsa65 => MLDSA65_SIG_BYTES,
            PqScheme::Falcon512Provisional | PqScheme::HybridEd25519Falcon512Provisional => {
                FALCON512_SIG_BYTES
            }
        };
        if self.is_hybrid() {
            ED25519_SIG_BYTES + pq
        } else {
            pq
        }
    }

    /// All schemes, for exhaustive tests/models.
    pub const ALL: [PqScheme; 6] = [
        PqScheme::MlDsa44,
        PqScheme::MlDsa65,
        PqScheme::Falcon512Provisional,
        PqScheme::HybridEd25519MlDsa44,
        PqScheme::HybridEd25519MlDsa65,
        PqScheme::HybridEd25519Falcon512Provisional,
    ];
}

/// Why an envelope was rejected at decode time. Verification failures
/// are reported by [`crate::pq_auth`], not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Total input exceeds [`MAX_ENVELOPE_BYTES`].
    Oversized { len: usize },
    /// Input ended before a complete field/entry.
    Truncated,
    /// Magic bytes do not match.
    BadMagic,
    /// Version 0: treated as a downgrade attempt, never as legacy.
    DowngradeVersion,
    /// Version this build does not decode.
    UnsupportedVersion(u8),
    /// Scheme 0 (none/classical-only) inside a PQ envelope: downgrade.
    DowngradeScheme,
    /// Scheme id this build does not know.
    UnknownScheme(u8),
    /// Signer count is 0 or above [`MAX_SIGNERS`].
    BadSignerCount(usize),
    /// Domain length is 0 or above [`MAX_DOMAIN_BYTES`].
    BadDomainLength(usize),
    /// Domain is not printable ASCII (canonical form requirement).
    NonCanonicalDomain,
    /// `expiry_slot < slot` or window above [`MAX_SLOT_WINDOW`].
    BadSlotWindow { slot: u64, expiry_slot: u64 },
    /// Message length is 0 or above [`MAX_MESSAGE_BYTES`].
    BadMessageLength(usize),
    /// A key/signature length field differs from the scheme's exact
    /// size (covers padded, truncated, and oversized fields).
    BadFieldLength {
        index: usize,
        expected: usize,
        actual: usize,
    },
    /// Signer entries are not strictly ascending by key bytes
    /// (reordering malleability or duplicate signer).
    NonCanonicalSignerOrder { index: usize },
    /// Extra bytes after the last signer entry.
    TrailingBytes { extra: usize },
    /// A component/member key repeats across signer entries: two
    /// hybrid entries sharing one Ed25519 or one PQ member
    /// must not count as two distinct signers.
    DuplicateMemberKey { index: usize },
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnvelopeError::Oversized { len } => {
                write!(
                    f,
                    "envelope oversized: {len} bytes (max {MAX_ENVELOPE_BYTES})"
                )
            }
            EnvelopeError::Truncated => write!(f, "envelope truncated"),
            EnvelopeError::BadMagic => write!(f, "envelope bad magic"),
            EnvelopeError::DowngradeVersion => {
                write!(f, "envelope version 0 rejected (downgrade)")
            }
            EnvelopeError::UnsupportedVersion(v) => {
                write!(f, "envelope version {v} unsupported")
            }
            EnvelopeError::DowngradeScheme => {
                write!(
                    f,
                    "scheme 0 (classical-only) rejected in PQ envelope (downgrade)"
                )
            }
            EnvelopeError::UnknownScheme(id) => write!(f, "unknown PQ scheme id {id}"),
            EnvelopeError::BadSignerCount(n) => write!(f, "bad signer count {n}"),
            EnvelopeError::BadDomainLength(n) => write!(f, "bad domain length {n}"),
            EnvelopeError::NonCanonicalDomain => {
                write!(f, "domain is not printable ASCII")
            }
            EnvelopeError::BadSlotWindow { slot, expiry_slot } => write!(
                f,
                "bad slot window: slot {slot}, expiry {expiry_slot} (max window {MAX_SLOT_WINDOW})"
            ),
            EnvelopeError::BadMessageLength(n) => write!(f, "bad message length {n}"),
            EnvelopeError::BadFieldLength {
                index,
                expected,
                actual,
            } => write!(
                f,
                "signer {index} field length {actual}, expected exactly {expected}"
            ),
            EnvelopeError::NonCanonicalSignerOrder { index } => write!(
                f,
                "signer entries not strictly ascending by key bytes at index {index}"
            ),
            EnvelopeError::TrailingBytes { extra } => {
                write!(f, "{extra} trailing bytes after envelope")
            }
            EnvelopeError::DuplicateMemberKey { index } => write!(
                f,
                "signer {index} repeats a component/member key of an earlier signer"
            ),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// One signer entry: exact-size key and signature bytes for the scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeSigner {
    pub key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A decoded, canonical envelope. Construction via [`decode_envelope`]
/// guarantees every canonical rule above; fields are public for the
/// authorization layer and tests, so a hand-built value carries no
/// such guarantee until re-encoded and re-decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqEnvelope {
    pub scheme: PqScheme,
    pub domain: Vec<u8>,
    pub slot: u64,
    pub batch_id: u64,
    pub expiry_slot: u64,
    pub message: Vec<u8>,
    pub signers: Vec<EnvelopeSigner>,
}

fn check_header_fields(
    scheme: PqScheme,
    domain: &[u8],
    slot: u64,
    expiry_slot: u64,
    message_len: usize,
    signer_count: usize,
) -> Result<(), EnvelopeError> {
    if signer_count == 0 || signer_count > MAX_SIGNERS {
        return Err(EnvelopeError::BadSignerCount(signer_count));
    }
    if domain.is_empty() || domain.len() > MAX_DOMAIN_BYTES {
        return Err(EnvelopeError::BadDomainLength(domain.len()));
    }
    if !domain.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(EnvelopeError::NonCanonicalDomain);
    }
    if expiry_slot < slot || expiry_slot - slot > MAX_SLOT_WINDOW {
        return Err(EnvelopeError::BadSlotWindow { slot, expiry_slot });
    }
    if message_len == 0 || message_len > MAX_MESSAGE_BYTES {
        return Err(EnvelopeError::BadMessageLength(message_len));
    }
    let _ = scheme;
    Ok(())
}

/// Member-key slices of one signer key: hybrid splits into
/// (Ed25519, PQ); PQ-only is the whole key. Exact sizes assumed
/// (checked by callers before use).
fn member_keys(scheme: PqScheme, key: &[u8]) -> Vec<&[u8]> {
    if scheme.is_hybrid() && key.len() == scheme.key_bytes() {
        vec![&key[..ED25519_KEY_BYTES], &key[ED25519_KEY_BYTES..]]
    } else {
        vec![key]
    }
}

/// Reject any repeated component/member key across
/// signer entries, not only repeated whole joined keys.
fn check_no_duplicate_members(
    scheme: PqScheme,
    signers: &[EnvelopeSigner],
) -> Result<(), EnvelopeError> {
    for (index, signer) in signers.iter().enumerate() {
        for member in member_keys(scheme, &signer.key) {
            for earlier in &signers[..index] {
                if member_keys(scheme, &earlier.key).contains(&member) {
                    return Err(EnvelopeError::DuplicateMemberKey { index });
                }
            }
        }
    }
    Ok(())
}

/// Encode an envelope canonically. Signer entries must already be in
/// strictly ascending key order with exact scheme sizes; encoding
/// refuses anything the decoder would reject, so encode/decode
/// round-trips are exact.
pub fn encode_envelope(env: &PqEnvelope) -> Result<Vec<u8>, EnvelopeError> {
    check_header_fields(
        env.scheme,
        &env.domain,
        env.slot,
        env.expiry_slot,
        env.message.len(),
        env.signers.len(),
    )?;
    for (index, signer) in env.signers.iter().enumerate() {
        if signer.key.len() != env.scheme.key_bytes() {
            return Err(EnvelopeError::BadFieldLength {
                index,
                expected: env.scheme.key_bytes(),
                actual: signer.key.len(),
            });
        }
        if signer.signature.len() != env.scheme.signature_bytes() {
            return Err(EnvelopeError::BadFieldLength {
                index,
                expected: env.scheme.signature_bytes(),
                actual: signer.signature.len(),
            });
        }
        if index > 0 && env.signers[index - 1].key >= signer.key {
            return Err(EnvelopeError::NonCanonicalSignerOrder { index });
        }
    }
    check_no_duplicate_members(env.scheme, &env.signers)?;
    let total = 4
        + 1
        + 1
        + 1
        + 1
        + env.domain.len()
        + 8
        + 8
        + 8
        + 4
        + env.message.len()
        + env.signers.len() * (2 + env.scheme.key_bytes() + 2 + env.scheme.signature_bytes());
    if total > MAX_ENVELOPE_BYTES {
        return Err(EnvelopeError::Oversized { len: total });
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&ENVELOPE_MAGIC);
    out.push(ENVELOPE_VERSION);
    out.push(env.scheme.id());
    out.push(env.signers.len() as u8);
    out.push(env.domain.len() as u8);
    out.extend_from_slice(&env.domain);
    out.extend_from_slice(&env.slot.to_be_bytes());
    out.extend_from_slice(&env.batch_id.to_be_bytes());
    out.extend_from_slice(&env.expiry_slot.to_be_bytes());
    out.extend_from_slice(&(env.message.len() as u32).to_be_bytes());
    out.extend_from_slice(&env.message);
    for signer in &env.signers {
        out.extend_from_slice(&(signer.key.len() as u16).to_be_bytes());
        out.extend_from_slice(&signer.key);
        out.extend_from_slice(&(signer.signature.len() as u16).to_be_bytes());
        out.extend_from_slice(&signer.signature);
    }
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], EnvelopeError> {
        // Length is validated against remaining input before slicing;
        // callers validate n against scheme/limit caps first, so no
        // allocation is ever sized by an unchecked field.
        if self.bytes.len() - self.pos < n {
            return Err(EnvelopeError::Truncated);
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, EnvelopeError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, EnvelopeError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("2 bytes"),
        ))
    }
    fn u32(&mut self) -> Result<u32, EnvelopeError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn u64(&mut self) -> Result<u64, EnvelopeError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
}

/// Decode and canonically validate an envelope. Does not verify any
/// signature; see [`crate::pq_auth::authorize_pq_research`].
pub fn decode_envelope(bytes: &[u8]) -> Result<PqEnvelope, EnvelopeError> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(EnvelopeError::Oversized { len: bytes.len() });
    }
    let mut r = Reader { bytes, pos: 0 };
    if r.take(4)? != ENVELOPE_MAGIC {
        return Err(EnvelopeError::BadMagic);
    }
    match r.u8()? {
        0 => return Err(EnvelopeError::DowngradeVersion),
        ENVELOPE_VERSION => {}
        other => return Err(EnvelopeError::UnsupportedVersion(other)),
    }
    let scheme = PqScheme::from_id(r.u8()?)?;
    let signer_count = r.u8()? as usize;
    let domain_len = r.u8()? as usize;
    // Validate counts/lengths before reading bodies.
    if signer_count == 0 || signer_count > MAX_SIGNERS {
        return Err(EnvelopeError::BadSignerCount(signer_count));
    }
    if domain_len == 0 || domain_len > MAX_DOMAIN_BYTES {
        return Err(EnvelopeError::BadDomainLength(domain_len));
    }
    let domain = r.take(domain_len)?.to_vec();
    let slot = r.u64()?;
    let batch_id = r.u64()?;
    let expiry_slot = r.u64()?;
    let message_len = r.u32()? as usize;
    check_header_fields(
        scheme,
        &domain,
        slot,
        expiry_slot,
        message_len,
        signer_count,
    )?;
    let message = r.take(message_len)?.to_vec();
    let mut signers: Vec<EnvelopeSigner> = Vec::with_capacity(signer_count);
    for index in 0..signer_count {
        let key_len = r.u16()? as usize;
        if key_len != scheme.key_bytes() {
            return Err(EnvelopeError::BadFieldLength {
                index,
                expected: scheme.key_bytes(),
                actual: key_len,
            });
        }
        let key = r.take(key_len)?.to_vec();
        let sig_len = r.u16()? as usize;
        if sig_len != scheme.signature_bytes() {
            return Err(EnvelopeError::BadFieldLength {
                index,
                expected: scheme.signature_bytes(),
                actual: sig_len,
            });
        }
        let signature = r.take(sig_len)?.to_vec();
        if index > 0 && signers[index - 1].key >= key {
            return Err(EnvelopeError::NonCanonicalSignerOrder { index });
        }
        signers.push(EnvelopeSigner { key, signature });
    }
    if r.pos != bytes.len() {
        return Err(EnvelopeError::TrailingBytes {
            extra: bytes.len() - r.pos,
        });
    }
    check_no_duplicate_members(scheme, &signers)?;
    Ok(PqEnvelope {
        scheme,
        domain,
        slot,
        batch_id,
        expiry_slot,
        message,
        signers,
    })
}

/// The exact bytes signer `index` signs (and the verifier checks).
///
/// Domain-separated and length-prefixed: every variable field is
/// preceded by its length, so no two distinct field tuples share a
/// payload. Binds version, scheme, domain, slot, batch, expiry,
/// message, signer count, signer index, and the signer's own key.
/// The domain is additionally passed as the ML-DSA context string /
/// FN-DSA domain context by [`crate::pq_auth`], so domain separation
/// holds even if a payload were ever reused outside this format.
///
/// Precondition: `env` is canonical (as produced by
/// [`decode_envelope`] or accepted by [`encode_envelope`], so at most
/// [`MAX_SIGNERS`] signers) and `index < env.signers.len()`. Signer
/// count and index are encoded as single bytes, which is exact under
/// that precondition; a hand-built non-canonical envelope must be
/// validated with [`encode_envelope`] before its payload is signed or
/// verified (`pq_auth::verify_envelope_signatures` does this).
/// Checked [`signing_payload`]: refuses out-of-range
/// signer index/count and over-long domain/message instead of
/// silently truncating counts/indices/lengths. New callers must use
/// this; the legacy infallible form is exact only for canonical
/// envelopes (validated by encode/decode).
#[allow(deprecated)]
pub fn signing_payload_checked(env: &PqEnvelope, index: usize) -> Result<Vec<u8>, EnvelopeError> {
    encode_envelope(env)?;
    if index >= env.signers.len() {
        return Err(EnvelopeError::BadSignerCount(index));
    }
    Ok(signing_payload(env, index))
}

#[deprecated(
    note = "use signing_payload_checked; infallible form truncates counts on invalid envelopes (D4-16)"
)]
pub fn signing_payload(env: &PqEnvelope, index: usize) -> Vec<u8> {
    fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let mut out = Vec::with_capacity(64 + env.domain.len() + env.message.len());
    out.extend_from_slice(b"SHC-PQ-SIGN-V1");
    out.push(ENVELOPE_VERSION);
    out.push(env.scheme.id());
    push_len_prefixed(&mut out, &env.domain);
    out.extend_from_slice(&env.slot.to_be_bytes());
    out.extend_from_slice(&env.batch_id.to_be_bytes());
    out.extend_from_slice(&env.expiry_slot.to_be_bytes());
    push_len_prefixed(&mut out, &env.message);
    out.push(env.signers.len() as u8);
    out.push(index as u8);
    if let Some(signer) = env.signers.get(index) {
        push_len_prefixed(&mut out, &signer.key);
    }
    // Bind the full co-signer key set (canonical order),
    // so a signature cannot transplant into an envelope with
    // different co-signers at the same index/count.
    push_len_prefixed(&mut out, b"signer-set-v1");
    for signer in &env.signers {
        push_len_prefixed(&mut out, &signer.key);
    }
    out
}

/// SHA-256 digest of the canonical envelope bytes (replay-guard key).
/// Uses `shc-core`'s FIPS 180-4 SHA-256; a digest identifies an
/// envelope, it does not authorize anything.
pub fn envelope_digest(canonical_bytes: &[u8]) -> [u8; 32] {
    shc_core::hash::sha256(canonical_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_env(scheme: PqScheme) -> PqEnvelope {
        PqEnvelope {
            scheme,
            domain: b"solana-hypercore/pq-research/v1".to_vec(),
            slot: 100,
            batch_id: 7,
            expiry_slot: 200,
            message: b"tx-message".to_vec(),
            signers: vec![EnvelopeSigner {
                key: vec![1u8; scheme.key_bytes()],
                signature: vec![2u8; scheme.signature_bytes()],
            }],
        }
    }

    #[test]
    fn round_trip_all_schemes() {
        for scheme in PqScheme::ALL {
            let env = dummy_env(scheme);
            let bytes = encode_envelope(&env).unwrap();
            assert_eq!(decode_envelope(&bytes).unwrap(), env, "{}", scheme.name());
            // Canonical: re-encoding the decoded form is byte-identical.
            assert_eq!(
                encode_envelope(&decode_envelope(&bytes).unwrap()).unwrap(),
                bytes
            );
        }
    }

    #[test]
    fn scheme_sizes_are_exact() {
        assert_eq!(PqScheme::MlDsa44.key_bytes(), 1312);
        assert_eq!(PqScheme::MlDsa44.signature_bytes(), 2420);
        assert_eq!(PqScheme::MlDsa65.key_bytes(), 1952);
        assert_eq!(PqScheme::MlDsa65.signature_bytes(), 3309);
        assert_eq!(PqScheme::Falcon512Provisional.key_bytes(), 897);
        assert_eq!(PqScheme::Falcon512Provisional.signature_bytes(), 666);
        assert_eq!(PqScheme::HybridEd25519MlDsa44.key_bytes(), 32 + 1312);
        assert_eq!(PqScheme::HybridEd25519MlDsa44.signature_bytes(), 64 + 2420);
        assert_eq!(PqScheme::HybridEd25519MlDsa65.signature_bytes(), 64 + 3309);
        assert_eq!(
            PqScheme::HybridEd25519Falcon512Provisional.signature_bytes(),
            64 + 666
        );
    }

    #[test]
    fn downgrade_and_unknown_ids_rejected() {
        let bytes = encode_envelope(&dummy_env(PqScheme::MlDsa44)).unwrap();
        let mut v0 = bytes.clone();
        v0[4] = 0;
        assert_eq!(decode_envelope(&v0), Err(EnvelopeError::DowngradeVersion));
        let mut v9 = bytes.clone();
        v9[4] = 9;
        assert_eq!(
            decode_envelope(&v9),
            Err(EnvelopeError::UnsupportedVersion(9))
        );
        let mut s0 = bytes.clone();
        s0[5] = 0;
        assert_eq!(decode_envelope(&s0), Err(EnvelopeError::DowngradeScheme));
        let mut s9 = bytes;
        s9[5] = 9;
        assert_eq!(decode_envelope(&s9), Err(EnvelopeError::UnknownScheme(9)));
    }

    #[test]
    fn truncation_at_every_prefix_rejected() {
        let bytes =
            encode_envelope(&dummy_env(PqScheme::HybridEd25519Falcon512Provisional)).unwrap();
        for cut in 0..bytes.len() {
            assert!(decode_envelope(&bytes[..cut]).is_err(), "prefix {cut}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            decode_envelope(&trailing),
            Err(EnvelopeError::TrailingBytes { extra: 1 })
        );
        assert_eq!(
            decode_envelope(&vec![0u8; MAX_ENVELOPE_BYTES + 1]),
            Err(EnvelopeError::Oversized {
                len: MAX_ENVELOPE_BYTES + 1
            })
        );
    }
}
