//! Post-quantum production-hardening layer, RESEARCH MODE ONLY.
//!
//! This module hardens the *policy, provenance, lifecycle, and accounting*
//! around the existing PQ research implementation ([`crate::pq_envelope`],
//! [`crate::pq_auth`], [`crate::pq_kat`]). It contains no cryptography of
//! its own: signature verification is delegated to those modules, which use
//! established libraries only (`ml-dsa =0.1.3`, unaudited; `fn-dsa =0.4.0`,
//! provisional FN-DSA; Ed25519 via `ed25519-dalek verify_strict`). The only
//! hash used here is `shc_core::hash::sha256` for bundle/replay digests.
//!
//! Boundaries, repeated wherever they matter:
//!
//! - Canonical Solana mainnet admission remains Ed25519 (`verify_strict`)
//!   until protocol/SIMD adoption. [`MAINNET_ADMISSION_AUTHORIZED`] is
//!   `false` and every report type here carries that fact.
//! - A hybrid envelope is not "quantum-safe" as a whole: its Ed25519 member
//!   is classical. Hybrid means *both* members must verify.
//! - No keys, funds, or mainnet transactions are handled here. Key
//!   lifecycle types hold public metadata only, never secret material.
//! - KAT provenance is labelled, never upgraded: the embedded vector set is
//!   **partial** (one ACVP-derived partial vector plus self-generated
//!   regression and constructed negative vectors). No complete NIST ACVP or
//!   Wycheproof set is embedded; see [`current_kat_status`] and
//!   [`production_blockers`].
//!
//! Coordinator integration: add `pub mod pq_hardening;` to `lib.rs`. This
//! file deliberately does not edit `lib.rs`, docs, or `Cargo.toml`.

use crate::pq_auth::{
    MonotonicSlot, PqActivation, PqAuthError, PqResearchAuthorized, PqResearchConfig, ReplayGuard,
    ReplayStore, VerifyCostBudget, activation_epoch_is_halted, authorize_pq_research_activated,
    authorize_pq_research_with_store, verify_envelope_signatures,
};
use crate::pq_envelope::{
    ED25519_KEY_BYTES, ED25519_SIG_BYTES, EnvelopeError, FALCON512_KEY_BYTES, FALCON512_SIG_BYTES,
    MAX_SIGNERS, MLDSA44_KEY_BYTES, MLDSA44_SIG_BYTES, MLDSA65_KEY_BYTES, MLDSA65_SIG_BYTES,
    PqEnvelope, PqScheme, decode_envelope, encode_envelope, envelope_digest,
};
use crate::pq_kat::{ACVP_KEYGEN_44_TC1, SEEDED_VECTORS, constructed_negative_signatures};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt;

/// Permanently `false` in this build. PQ/hybrid authorization is research
/// mode only; mainnet admission remains Ed25519 until SIMD adoption.
pub const MAINNET_ADMISSION_AUTHORIZED: bool = false;

/// Why a hardening check refused something. Every variant is a refusal, not
/// a warning: callers must fail closed on any of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardeningError {
    /// Envelope failed canonical decoding (see [`EnvelopeError`]).
    Envelope(EnvelopeError),
    /// Authorization layer refused (policy, replay, signature, ...).
    Auth(PqAuthError),
    /// Input exceeds a strict size/count bound.
    Oversized {
        what: &'static str,
        len: usize,
        max: usize,
    },
    /// Input ended before a complete field.
    Truncated { what: &'static str },
    /// Bytes after the last expected field.
    TrailingBytes { extra: usize },
    /// Bad magic / version / enum id, including downgrade ids (0).
    BadTag { what: &'static str, value: u64 },
    /// A field violates a canonical-encoding rule.
    NonCanonical { what: &'static str },
    /// KAT bundle digest trailer does not match its contents.
    BundleDigestMismatch,
    /// KAT provenance claim is not supported by the vector's fields/source.
    ProvenanceNotSupported {
        vector_id: String,
        why: &'static str,
    },
    /// Duplicate identifier where uniqueness is required.
    Duplicate { what: &'static str },
    /// Binding mismatch (domain/slot/batch/scheme/message).
    BindingMismatch { what: &'static str },
    /// Policy matrix verdict is reject.
    PolicyRejected { why: &'static str },
    /// Key lifecycle transition is not allowed from the current state.
    BadLifecycleTransition { from: KeyState, event: KeyEvent },
    /// Key metadata violates a lifecycle/storage rule.
    BadKeyMetadata { why: &'static str },
    /// Signer key fingerprint is on the revocation list.
    SignerRevoked { index: usize },
    /// Measurement/accounting input is out of bounds or inconsistent.
    BadMeasurement { why: &'static str },
    /// Checked arithmetic overflowed; refused rather than wrapping.
    ArithmeticOverflow { what: &'static str },
    /// Envelope signer key is not in the identity registry: the
    /// envelope proves some key signed, not an authorized identity
    /// Always a refusal in the bound path.
    UnknownSigner { index: usize },
    /// Envelope scheme does not exactly equal the scheme pinned for
    /// the signer's registered account (downgrade *and* substitution).
    SchemePinMismatch { index: usize },
    /// Registered key lifecycle state/window does not permit verifying
    /// a new authorization (suspended/revoked/expired/not-yet-active).
    KeyNotUsable { index: usize, state: KeyState },
    /// Envelope signer maps to an account outside the required set.
    UnauthorizedAccount { index: usize },
    /// Two envelope signers map to the same account; threshold
    /// counting must be over distinct accounts.
    DuplicateAccount { index: usize },
    /// Distinct authorized accounts present are below threshold.
    ThresholdNotMet { have: usize, need: usize },
    /// Fee-payer account did not sign.
    FeePayerMissing,
    /// Registry mutation refused (duplicate member key, scheme-pin
    /// conflict, capacity, bad metadata, ...).
    RegistryRejected { why: &'static str },
    /// Registration proof-of-possession envelope invalid.
    RegistrationPopInvalid { why: &'static str },
    /// Live registry state does not match the digest pinned for this
    /// activation: a key was added/rotated/revoked/suspended (or the
    /// revocation list changed) after pinning. Refused before any
    /// replay/budget state is touched; re-pinning is an explicit
    /// operator decision, never automatic.
    RegistryPinMismatch,
}

impl fmt::Display for HardeningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HardeningError::Envelope(e) => write!(f, "envelope rejected: {e}"),
            HardeningError::Auth(e) => write!(f, "authorization refused: {e}"),
            HardeningError::Oversized { what, len, max } => {
                write!(f, "{what} oversized: {len} (max {max})")
            }
            HardeningError::Truncated { what } => write!(f, "{what} truncated"),
            HardeningError::TrailingBytes { extra } => write!(f, "{extra} trailing bytes"),
            HardeningError::BadTag { what, value } => write!(f, "bad {what} tag {value}"),
            HardeningError::NonCanonical { what } => write!(f, "non-canonical {what}"),
            HardeningError::BundleDigestMismatch => {
                write!(f, "KAT bundle digest mismatch (tampered or corrupt)")
            }
            HardeningError::ProvenanceNotSupported { vector_id, why } => {
                write!(
                    f,
                    "vector {vector_id}: provenance claim not supported: {why}"
                )
            }
            HardeningError::Duplicate { what } => write!(f, "duplicate {what}"),
            HardeningError::BindingMismatch { what } => write!(f, "binding mismatch: {what}"),
            HardeningError::PolicyRejected { why } => write!(f, "policy rejected: {why}"),
            HardeningError::BadLifecycleTransition { from, event } => {
                write!(f, "key lifecycle: {event:?} not allowed from {from:?}")
            }
            HardeningError::BadKeyMetadata { why } => write!(f, "bad key metadata: {why}"),
            HardeningError::SignerRevoked { index } => write!(f, "signer {index} key revoked"),
            HardeningError::BadMeasurement { why } => write!(f, "bad measurement: {why}"),
            HardeningError::ArithmeticOverflow { what } => {
                write!(f, "arithmetic overflow in {what}")
            }
            HardeningError::UnknownSigner { index } => {
                write!(f, "signer {index} key not in identity registry")
            }
            HardeningError::SchemePinMismatch { index } => {
                write!(f, "signer {index} scheme does not match account pin")
            }
            HardeningError::KeyNotUsable { index, state } => {
                write!(f, "signer {index} key not usable in state {state:?}")
            }
            HardeningError::UnauthorizedAccount { index } => {
                write!(f, "signer {index} account not in required set")
            }
            HardeningError::DuplicateAccount { index } => {
                write!(f, "signer {index} duplicates an earlier account")
            }
            HardeningError::ThresholdNotMet { have, need } => {
                write!(
                    f,
                    "threshold not met: {have} distinct accounts, need {need}"
                )
            }
            HardeningError::FeePayerMissing => write!(f, "fee payer did not sign"),
            HardeningError::RegistryRejected { why } => {
                write!(f, "registry rejected: {why}")
            }
            HardeningError::RegistrationPopInvalid { why } => {
                write!(f, "registration proof-of-possession invalid: {why}")
            }
            HardeningError::RegistryPinMismatch => {
                write!(
                    f,
                    "registry state does not match pinned digest (re-pin explicitly)"
                )
            }
        }
    }
}

impl std::error::Error for HardeningError {}

impl From<EnvelopeError> for HardeningError {
    fn from(e: EnvelopeError) -> Self {
        HardeningError::Envelope(e)
    }
}

impl From<PqAuthError> for HardeningError {
    fn from(e: PqAuthError) -> Self {
        HardeningError::Auth(e)
    }
}

type Result<T> = std::result::Result<T, HardeningError>;

// 1. KAT vector bundle: canonical format + provenance / anti-faking

/// KAT bundle magic / version. Version 0 is a downgrade attempt, rejected.
pub const KAT_BUNDLE_MAGIC: [u8; 4] = *b"SHKB";
pub const KAT_BUNDLE_VERSION: u8 = 1;
/// Strict bounds, checked before any allocation sized by the input.
pub const MAX_KAT_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_KAT_VECTORS: usize = 4_096;
pub const MAX_KAT_ID_BYTES: usize = 128;
pub const MAX_KAT_URI_BYTES: usize = 512;
pub const MAX_KAT_REF_BYTES: usize = 256;
pub const MAX_KAT_SEED_BYTES: usize = 64;
pub const MAX_KAT_MESSAGE_BYTES: usize = 8_192;
pub const MAX_KAT_CONTEXT_BYTES: usize = 255;
pub const MAX_KAT_KEY_BYTES: usize = 4_096;
pub const MAX_KAT_SIG_BYTES: usize = 8_192;
pub const MAX_KAT_PREFIX_BYTES: usize = 512;

/// What a KAT vector exercises. KATs are per-algorithm: hybrid schemes are
/// refused in bundles (a hybrid has two members, each with its own KATs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KatVectorKind {
    KeyGen,
    SigGenDeterministic,
    SigVerPositive,
    SigVerNegative,
    ConstructedNegative,
    SeededRegression,
}

impl KatVectorKind {
    fn id(self) -> u8 {
        match self {
            KatVectorKind::KeyGen => 1,
            KatVectorKind::SigGenDeterministic => 2,
            KatVectorKind::SigVerPositive => 3,
            KatVectorKind::SigVerNegative => 4,
            KatVectorKind::ConstructedNegative => 5,
            KatVectorKind::SeededRegression => 6,
        }
    }
    fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(KatVectorKind::KeyGen),
            2 => Ok(KatVectorKind::SigGenDeterministic),
            3 => Ok(KatVectorKind::SigVerPositive),
            4 => Ok(KatVectorKind::SigVerNegative),
            5 => Ok(KatVectorKind::ConstructedNegative),
            6 => Ok(KatVectorKind::SeededRegression),
            other => Err(HardeningError::BadTag {
                what: "KAT vector kind",
                value: u64::from(other),
            }),
        }
    }
}

/// Where a vector's expected values came from. The distinction is the
/// point; validation in [`validate_kat_bundle`] refuses labels the fields
/// and source do not support, so a self-generated vector cannot be
/// relabelled as an authoritative KAT by editing one enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KatProvenance {
    /// Complete vector from NIST ACVP (full expected values, pinned
    /// ACVP-Server source). Structural checks only: authenticity still
    /// requires the bundle digest to match an out-of-band reviewed pin,
    /// see [`assess_kat_claim`].
    AcvpFull,
    /// ACVP-derived but incomplete (e.g. seed + public-key prefix only).
    /// Must never be cited as a complete ACVP KAT pass.
    AcvpPartial,
    /// Complete vector from C2SP Wycheproof (full values, pinned source).
    WycheproofFull,
    /// Generated by this implementation. Regression pin, NOT a KAT.
    SelfGeneratedRegression,
    /// Malformed encoding constructed locally. NOT a Wycheproof vector.
    ConstructedLocal,
}

impl KatProvenance {
    fn id(self) -> u8 {
        match self {
            KatProvenance::AcvpFull => 1,
            KatProvenance::AcvpPartial => 2,
            KatProvenance::WycheproofFull => 3,
            KatProvenance::SelfGeneratedRegression => 4,
            KatProvenance::ConstructedLocal => 5,
        }
    }
    fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(KatProvenance::AcvpFull),
            2 => Ok(KatProvenance::AcvpPartial),
            3 => Ok(KatProvenance::WycheproofFull),
            4 => Ok(KatProvenance::SelfGeneratedRegression),
            5 => Ok(KatProvenance::ConstructedLocal),
            other => Err(HardeningError::BadTag {
                what: "KAT provenance",
                value: u64::from(other),
            }),
        }
    }
    /// Whether this label claims complete authoritative expected values.
    pub fn claims_authoritative_full(self) -> bool {
        matches!(
            self,
            KatProvenance::AcvpFull | KatProvenance::WycheproofFull
        )
    }
    pub fn label(self) -> &'static str {
        match self {
            KatProvenance::AcvpFull => {
                "NIST ACVP full vector (authenticity requires pinned bundle digest)"
            }
            KatProvenance::AcvpPartial => "ACVP-derived partial vector (NOT a complete ACVP KAT)",
            KatProvenance::WycheproofFull => {
                "C2SP Wycheproof full vector (authenticity requires pinned bundle digest)"
            }
            KatProvenance::SelfGeneratedRegression => {
                "self-generated regression vector (NOT a NIST/Wycheproof KAT)"
            }
            KatProvenance::ConstructedLocal => {
                "locally constructed negative vector (NOT a Wycheproof vector)"
            }
        }
    }
}

/// One KAT/regression vector. Optional fields are explicit: `None` means
/// "not carried", `Some(vec![])` means "carried and empty" (a real case
/// for message/context). A seed may only be carried when it is a public
/// test-vector seed; secret seeds must never enter a bundle, code, or logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KatVector {
    pub id: String,
    /// PQ-only scheme (hybrid refused by validation).
    pub scheme: PqScheme,
    pub kind: KatVectorKind,
    pub provenance: KatProvenance,
    /// Source URI (`https://...` for authoritative claims, `local:...`
    /// for self-generated/constructed vectors).
    pub source_uri: String,
    /// Pinned source reference: 40-hex commit for authoritative claims;
    /// free-form retrieval note otherwise.
    pub source_ref: String,
    pub seed: Option<Vec<u8>>,
    /// Must be `true` whenever `seed` is present.
    pub seed_is_public_test_vector: bool,
    pub message: Option<Vec<u8>>,
    pub context: Option<Vec<u8>>,
    pub public_key: Option<Vec<u8>>,
    pub signature: Option<Vec<u8>>,
    /// Externally sourced public-key prefix (partial vectors only).
    pub expected_pk_prefix: Option<Vec<u8>>,
    /// Local regression digest of the full public key. Never an
    /// authoritative expected value by itself.
    pub expected_pk_sha256: Option<[u8; 32]>,
    pub expected_sig_sha256: Option<[u8; 32]>,
    /// Expected verification verdict for sigVer vectors.
    pub expected_verify: Option<bool>,
}

/// A bundle of vectors, canonically ordered by strictly ascending `id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KatBundle {
    pub vectors: Vec<KatVector>,
}

/// PQ-member key/signature sizes for a scheme (KATs test the PQ member).
fn pq_member_sizes(scheme: PqScheme) -> (usize, usize) {
    match scheme {
        PqScheme::MlDsa44 | PqScheme::HybridEd25519MlDsa44 => {
            (MLDSA44_KEY_BYTES, MLDSA44_SIG_BYTES)
        }
        PqScheme::MlDsa65 | PqScheme::HybridEd25519MlDsa65 => {
            (MLDSA65_KEY_BYTES, MLDSA65_SIG_BYTES)
        }
        PqScheme::Falcon512Provisional | PqScheme::HybridEd25519Falcon512Provisional => {
            (FALCON512_KEY_BYTES, FALCON512_SIG_BYTES)
        }
    }
}

fn is_printable_ascii(s: &str, allow_space: bool) -> bool {
    s.bytes()
        .all(|b| (0x21..=0x7e).contains(&b) || (allow_space && b == b' '))
}

fn is_pinned_commit(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn acvp_uri(uri: &str) -> bool {
    uri.starts_with("https://github.com/usnistgov/ACVP-Server/")
        || uri.starts_with("https://raw.githubusercontent.com/usnistgov/ACVP-Server/")
}

fn wycheproof_uri(uri: &str) -> bool {
    uri.starts_with("https://github.com/C2SP/wycheproof/")
        || uri.starts_with("https://raw.githubusercontent.com/C2SP/wycheproof/")
}

/// Semantic validation: bounds, uniqueness, and provenance anti-faking.
///
/// Anti-faking rules (each refusal names the vector):
/// - `AcvpFull` requires an ACVP-Server URI, a pinned 40-hex commit, and
///   the *complete* expected values for its kind (full public key for
///   keyGen, full signature for sigGen, full key+signature+verdict for
///   sigVer). A prefix or a digest alone can never support `AcvpFull`.
/// - `WycheproofFull` likewise requires a C2SP/wycheproof URI, pinned
///   commit, sigVer kind, and full key/signature/message/verdict.
/// - Self-generated/constructed vectors must use a `local:` source and
///   must not cite an authoritative URI (no borrowed authority).
/// - `AcvpPartial` must carry an expected-key prefix and is capped at a
///   partial claim by [`assess_kat_claim`] regardless of other fields.
/// - Any carried seed must be labelled a public test-vector seed.
/// - Hybrid schemes are refused: KATs are per-algorithm.
///
/// Note the honest limit: these checks prove a claim is *structurally
/// supported*, not that the bytes truly came from NIST/C2SP. Authenticity
/// requires comparing [`kat_bundle_digest`] against a digest pinned after
/// out-of-band review of the source at the pinned commit.
pub fn validate_kat_bundle(bundle: &KatBundle) -> Result<()> {
    if bundle.vectors.is_empty() || bundle.vectors.len() > MAX_KAT_VECTORS {
        return Err(HardeningError::Oversized {
            what: "KAT vector count",
            len: bundle.vectors.len(),
            max: MAX_KAT_VECTORS,
        });
    }
    for (i, v) in bundle.vectors.iter().enumerate() {
        let bad = |why: &'static str| HardeningError::ProvenanceNotSupported {
            vector_id: v.id.clone(),
            why,
        };
        if i > 0 && bundle.vectors[i - 1].id >= v.id {
            return Err(HardeningError::NonCanonical {
                what: "KAT vectors not strictly ascending by id (or duplicate id)",
            });
        }
        if v.id.is_empty() || v.id.len() > MAX_KAT_ID_BYTES || !is_printable_ascii(&v.id, false) {
            return Err(bad("id empty, oversized, or non-printable"));
        }
        if v.scheme.is_hybrid() {
            return Err(bad("hybrid scheme in KAT bundle; KATs are per-algorithm"));
        }
        if v.source_uri.is_empty()
            || v.source_uri.len() > MAX_KAT_URI_BYTES
            || !is_printable_ascii(&v.source_uri, false)
        {
            return Err(bad("source_uri empty, oversized, or non-printable"));
        }
        if v.source_ref.len() > MAX_KAT_REF_BYTES || !is_printable_ascii(&v.source_ref, true) {
            return Err(bad("source_ref oversized or non-printable"));
        }
        let fields: [(&str, &Option<Vec<u8>>, usize); 6] = [
            ("seed", &v.seed, MAX_KAT_SEED_BYTES),
            ("message", &v.message, MAX_KAT_MESSAGE_BYTES),
            ("context", &v.context, MAX_KAT_CONTEXT_BYTES),
            ("public_key", &v.public_key, MAX_KAT_KEY_BYTES),
            ("signature", &v.signature, MAX_KAT_SIG_BYTES),
            (
                "expected_pk_prefix",
                &v.expected_pk_prefix,
                MAX_KAT_PREFIX_BYTES,
            ),
        ];
        for (name, field, max) in fields {
            if let Some(bytes) = field
                && bytes.len() > max
            {
                return Err(HardeningError::Oversized {
                    what: name,
                    len: bytes.len(),
                    max,
                });
            }
        }
        if v.seed.is_some() && !v.seed_is_public_test_vector {
            return Err(bad(
                "seed carried without public-test-vector label; secret seeds never enter bundles",
            ));
        }
        let (key_bytes, sig_bytes) = pq_member_sizes(v.scheme);
        let full_key = v.public_key.as_ref().is_some_and(|k| k.len() == key_bytes);
        let full_sig = v.signature.as_ref().is_some_and(|s| s.len() == sig_bytes);
        // Verdict polarity and seed length must match kind.
        match v.kind {
            KatVectorKind::SigVerPositive if v.expected_verify == Some(false) => {
                return Err(bad("SigVerPositive with expected_verify=false"));
            }
            KatVectorKind::SigVerNegative if v.expected_verify == Some(true) => {
                return Err(bad("SigVerNegative with expected_verify=true"));
            }
            KatVectorKind::KeyGen | KatVectorKind::SigGenDeterministic
                if v.seed.as_ref().is_some_and(|s| s.len() != 32) =>
            {
                return Err(bad("KeyGen/SigGen seed must be exactly 32 bytes"));
            }
            _ => {}
        }
        // Provisional Falcon cannot carry full-standard labels;
        // deterministic sigGen is not a Falcon KAT kind here; any carried
        // key/signature must be exact-size (no truncated partial fields).
        if matches!(v.scheme, PqScheme::Falcon512Provisional)
            && matches!(
                v.provenance,
                KatProvenance::AcvpFull | KatProvenance::WycheproofFull
            )
        {
            return Err(bad(
                "provisional Falcon cannot claim full-standard provenance",
            ));
        }
        if v.kind == KatVectorKind::SigGenDeterministic
            && matches!(v.scheme, PqScheme::Falcon512Provisional)
        {
            return Err(bad(
                "SigGenDeterministic not suitable for provisional Falcon",
            ));
        }
        if v.public_key.as_ref().is_some_and(|k| k.len() != key_bytes)
            || v.signature.as_ref().is_some_and(|s| s.len() != sig_bytes)
        {
            return Err(bad("carried key/signature must be exact size for scheme"));
        }
        match v.provenance {
            KatProvenance::AcvpFull => {
                if !acvp_uri(&v.source_uri) {
                    return Err(bad("AcvpFull requires a usnistgov/ACVP-Server source URI"));
                }
                if !is_pinned_commit(&v.source_ref) {
                    return Err(bad("AcvpFull requires a pinned 40-hex source commit"));
                }
                let complete = match v.kind {
                    KatVectorKind::KeyGen => {
                        v.seed.as_ref().is_some_and(|s| s.len() == 32) && full_key
                    }
                    KatVectorKind::SigGenDeterministic => {
                        v.seed.as_ref().is_some_and(|s| s.len() == 32)
                            && v.message.is_some()
                            && v.context.is_some()
                            && full_sig
                    }
                    KatVectorKind::SigVerPositive | KatVectorKind::SigVerNegative => {
                        full_key && full_sig && v.message.is_some() && v.expected_verify.is_some()
                    }
                    KatVectorKind::ConstructedNegative | KatVectorKind::SeededRegression => {
                        return Err(bad("constructed/regression kind cannot claim AcvpFull"));
                    }
                };
                if !complete {
                    return Err(bad(
                        "AcvpFull requires complete expected values (prefix/digest alone is partial)",
                    ));
                }
            }
            KatProvenance::WycheproofFull => {
                if !wycheproof_uri(&v.source_uri) {
                    return Err(bad("WycheproofFull requires a C2SP/wycheproof source URI"));
                }
                if !is_pinned_commit(&v.source_ref) {
                    return Err(bad("WycheproofFull requires a pinned 40-hex source commit"));
                }
                if !matches!(
                    v.kind,
                    KatVectorKind::SigVerPositive | KatVectorKind::SigVerNegative
                ) || !full_key
                    || !full_sig
                    || v.message.is_none()
                    || v.expected_verify.is_none()
                {
                    return Err(bad(
                        "WycheproofFull requires sigVer kind with full key/signature/message/verdict",
                    ));
                }
            }
            KatProvenance::AcvpPartial => {
                if v.expected_pk_prefix.as_ref().is_none_or(|p| p.is_empty()) {
                    return Err(bad("AcvpPartial requires a non-empty expected_pk_prefix"));
                }
                // No local/arbitrary source. Either the ACVP
                // repo at a pinned commit, or an https secondary
                // reproduction explicitly disclosed as such in the
                // ref (claim stays capped partial either way).
                let secondary = v.source_uri.starts_with("https://")
                    && v.source_ref.contains("secondary reproduction");
                if !(acvp_uri(&v.source_uri) && is_pinned_commit(&v.source_ref)) && !secondary {
                    return Err(bad(
                        "AcvpPartial requires ACVP URI+pinned commit or disclosed https secondary reproduction",
                    ));
                }
            }
            KatProvenance::SelfGeneratedRegression | KatProvenance::ConstructedLocal => {
                if !v.source_uri.starts_with("local:") {
                    return Err(bad(
                        "self-generated/constructed vectors must use a local: source",
                    ));
                }
                if acvp_uri(&v.source_uri) || wycheproof_uri(&v.source_uri) {
                    return Err(bad("local vector citing authoritative URI"));
                }
            }
        }
        if v.kind == KatVectorKind::ConstructedNegative
            && v.provenance != KatProvenance::ConstructedLocal
        {
            return Err(bad(
                "constructed negative kind requires ConstructedLocal provenance",
            ));
        }
        if v.kind == KatVectorKind::SeededRegression
            && v.provenance != KatProvenance::SelfGeneratedRegression
        {
            return Err(bad(
                "seeded regression kind requires SelfGeneratedRegression provenance",
            ));
        }
    }
    Ok(())
}

// canonical binary encoding
//
// magic "SHKB", version u8 (=1; 0 = downgrade, rejected), count u32 BE,
// then per vector (strictly ascending id): length-prefixed id, scheme u8,
// kind u8, provenance u8, length-prefixed source_uri/source_ref, seed flag
// + optional length-prefixed fields, optional digests/verdict, and finally
// a SHA-256 trailer over all preceding bytes. The trailer detects
// tampering relative to a pinned digest; it does not prove provenance.

struct Writer(Vec<u8>);
impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
    }
    fn opt_bytes(&mut self, b: &Option<Vec<u8>>) {
        match b {
            None => self.u8(0),
            Some(bytes) => {
                self.u8(1);
                self.bytes(bytes);
            }
        }
    }
    fn opt_digest(&mut self, d: &Option<[u8; 32]>) {
        match d {
            None => self.u8(0),
            Some(digest) => {
                self.u8(1);
                self.0.extend_from_slice(digest);
            }
        }
    }
}

/// Encode a validated bundle canonically with a SHA-256 digest trailer.
/// Refuses anything [`validate_kat_bundle`] refuses.
pub fn encode_kat_bundle(bundle: &KatBundle) -> Result<Vec<u8>> {
    validate_kat_bundle(bundle)?;
    // Precompute exact encoded length, reject before allocating.
    let mut total: usize = KAT_BUNDLE_MAGIC.len() + 1 + 4 + 32;
    for v in &bundle.vectors {
        let mut add = |n: usize| total = total.saturating_add(n);
        add(4 + v.id.len() + 3 + 4 + v.source_uri.len() + 4 + v.source_ref.len() + 1);
        for field in [
            &v.seed,
            &v.message,
            &v.context,
            &v.public_key,
            &v.signature,
            &v.expected_pk_prefix,
        ] {
            add(1 + field.as_ref().map_or(0, |b| 4 + b.len()));
        }
        add(1 + if v.expected_pk_sha256.is_some() {
            32
        } else {
            0
        });
        add(1 + if v.expected_sig_sha256.is_some() {
            32
        } else {
            0
        });
        add(1);
    }
    if total > MAX_KAT_BUNDLE_BYTES {
        return Err(HardeningError::Oversized {
            what: "KAT bundle",
            len: total,
            max: MAX_KAT_BUNDLE_BYTES,
        });
    }
    let mut w = Writer(Vec::with_capacity(total));
    w.0.extend_from_slice(&KAT_BUNDLE_MAGIC);
    w.u8(KAT_BUNDLE_VERSION);
    w.u32(bundle.vectors.len() as u32);
    for v in &bundle.vectors {
        w.bytes(v.id.as_bytes());
        w.u8(v.scheme.id());
        w.u8(v.kind.id());
        w.u8(v.provenance.id());
        w.bytes(v.source_uri.as_bytes());
        w.bytes(v.source_ref.as_bytes());
        w.u8(u8::from(v.seed_is_public_test_vector));
        w.opt_bytes(&v.seed);
        w.opt_bytes(&v.message);
        w.opt_bytes(&v.context);
        w.opt_bytes(&v.public_key);
        w.opt_bytes(&v.signature);
        w.opt_bytes(&v.expected_pk_prefix);
        w.opt_digest(&v.expected_pk_sha256);
        w.opt_digest(&v.expected_sig_sha256);
        match v.expected_verify {
            None => w.u8(0),
            Some(false) => w.u8(1),
            Some(true) => w.u8(2),
        }
    }
    debug_assert_eq!(w.0.len() + 32, total);
    let digest = shc_core::hash::sha256(&w.0);
    w.0.extend_from_slice(&digest);
    Ok(w.0)
}

/// SHA-256 of the canonical bundle encoding (without trailer), for pinning
/// after out-of-band source review. `None` if the bundle does not validate.
pub fn kat_bundle_digest(bundle: &KatBundle) -> Option<[u8; 32]> {
    let encoded = encode_kat_bundle(bundle).ok()?;
    let body = encoded.get(..encoded.len().checked_sub(32)?)?;
    Some(shc_core::hash::sha256(body))
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(HardeningError::Oversized {
            what,
            len: n,
            max: MAX_KAT_BUNDLE_BYTES,
        })?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(HardeningError::Truncated { what })?;
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self, what: &'static str) -> Result<u8> {
        Ok(self.take(1, what)?[0])
    }
    fn u32(&mut self, what: &'static str) -> Result<u32> {
        let b = self.take(4, what)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn bytes(&mut self, what: &'static str, max: usize) -> Result<Vec<u8>> {
        let len = self.u32(what)? as usize;
        if len > max {
            return Err(HardeningError::Oversized { what, len, max });
        }
        Ok(self.take(len, what)?.to_vec())
    }
    fn string(&mut self, what: &'static str, max: usize) -> Result<String> {
        let bytes = self.bytes(what, max)?;
        String::from_utf8(bytes).map_err(|_| HardeningError::NonCanonical { what })
    }
    fn opt_bytes(&mut self, what: &'static str, max: usize) -> Result<Option<Vec<u8>>> {
        match self.u8(what)? {
            0 => Ok(None),
            1 => Ok(Some(self.bytes(what, max)?)),
            other => Err(HardeningError::BadTag {
                what,
                value: u64::from(other),
            }),
        }
    }
    fn opt_digest(&mut self, what: &'static str) -> Result<Option<[u8; 32]>> {
        match self.u8(what)? {
            0 => Ok(None),
            1 => {
                let b = self.take(32, what)?;
                let mut digest = [0u8; 32];
                digest.copy_from_slice(b);
                Ok(Some(digest))
            }
            other => Err(HardeningError::BadTag {
                what,
                value: u64::from(other),
            }),
        }
    }
}

/// Decode a KAT bundle strictly: size cap, digest trailer verified before
/// parsing, version 0 rejected as downgrade, every length bounded before
/// allocation, no trailing bytes, then full semantic validation. A bundle
/// that decodes is structurally canonical and its provenance labels are
/// supported by its fields — authenticity still needs a pinned digest.
pub fn decode_kat_bundle(bytes: &[u8]) -> Result<KatBundle> {
    if bytes.len() > MAX_KAT_BUNDLE_BYTES + 32 {
        return Err(HardeningError::Oversized {
            what: "KAT bundle",
            len: bytes.len(),
            max: MAX_KAT_BUNDLE_BYTES + 32,
        });
    }
    if bytes.len() < 4 + 1 + 4 + 32 {
        return Err(HardeningError::Truncated { what: "KAT bundle" });
    }
    let (body, trailer) = bytes.split_at(bytes.len() - 32);
    if shc_core::hash::sha256(body).as_slice() != trailer {
        return Err(HardeningError::BundleDigestMismatch);
    }
    let mut r = Reader {
        bytes: body,
        pos: 0,
    };
    if r.take(4, "KAT bundle magic")? != KAT_BUNDLE_MAGIC {
        return Err(HardeningError::BadTag {
            what: "KAT bundle magic",
            value: 0,
        });
    }
    match r.u8("KAT bundle version")? {
        0 => {
            return Err(HardeningError::BadTag {
                what: "KAT bundle version (downgrade)",
                value: 0,
            });
        }
        KAT_BUNDLE_VERSION => {}
        other => {
            return Err(HardeningError::BadTag {
                what: "KAT bundle version",
                value: u64::from(other),
            });
        }
    }
    let count = r.u32("KAT vector count")? as usize;
    if count == 0 || count > MAX_KAT_VECTORS {
        return Err(HardeningError::Oversized {
            what: "KAT vector count",
            len: count,
            max: MAX_KAT_VECTORS,
        });
    }
    let mut vectors = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let id = r.string("KAT vector id", MAX_KAT_ID_BYTES)?;
        let scheme = PqScheme::from_id(r.u8("KAT scheme")?)?;
        let kind = KatVectorKind::from_id(r.u8("KAT vector kind")?)?;
        let provenance = KatProvenance::from_id(r.u8("KAT provenance")?)?;
        let source_uri = r.string("KAT source_uri", MAX_KAT_URI_BYTES)?;
        let source_ref = r.string("KAT source_ref", MAX_KAT_REF_BYTES)?;
        let seed_is_public_test_vector = match r.u8("KAT seed label")? {
            0 => false,
            1 => true,
            other => {
                return Err(HardeningError::BadTag {
                    what: "KAT seed label",
                    value: u64::from(other),
                });
            }
        };
        let seed = r.opt_bytes("KAT seed", MAX_KAT_SEED_BYTES)?;
        let message = r.opt_bytes("KAT message", MAX_KAT_MESSAGE_BYTES)?;
        let context = r.opt_bytes("KAT context", MAX_KAT_CONTEXT_BYTES)?;
        let public_key = r.opt_bytes("KAT public_key", MAX_KAT_KEY_BYTES)?;
        let signature = r.opt_bytes("KAT signature", MAX_KAT_SIG_BYTES)?;
        let expected_pk_prefix = r.opt_bytes("KAT expected_pk_prefix", MAX_KAT_PREFIX_BYTES)?;
        let expected_pk_sha256 = r.opt_digest("KAT expected_pk_sha256")?;
        let expected_sig_sha256 = r.opt_digest("KAT expected_sig_sha256")?;
        let expected_verify = match r.u8("KAT expected_verify")? {
            0 => None,
            1 => Some(false),
            2 => Some(true),
            other => {
                return Err(HardeningError::BadTag {
                    what: "KAT expected_verify",
                    value: u64::from(other),
                });
            }
        };
        vectors.push(KatVector {
            id,
            scheme,
            kind,
            provenance,
            source_uri,
            source_ref,
            seed,
            seed_is_public_test_vector,
            message,
            context,
            public_key,
            signature,
            expected_pk_prefix,
            expected_pk_sha256,
            expected_sig_sha256,
            expected_verify,
        });
    }
    if r.pos != body.len() {
        return Err(HardeningError::TrailingBytes {
            extra: body.len() - r.pos,
        });
    }
    let bundle = KatBundle { vectors };
    validate_kat_bundle(&bundle)?;
    Ok(bundle)
}

/// What a KAT bundle may honestly be claimed as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KatClaimLevel {
    /// Every vector authoritative-full, keyGen+sigGen+sigVer covered, and
    /// the bundle digest matches an out-of-band reviewed pin.
    FullAuthoritativePinned,
    /// Structurally authoritative, but no (matching) reviewed pin: the
    /// bytes could have been fabricated with a plausible source URI.
    AuthoritativeClaimUnpinned,
    /// Contains ACVP-derived partial vector(s); not a complete KAT pass.
    Partial,
    /// Only self-generated/constructed vectors.
    RegressionOnly,
    /// Fails validation; no claim at all.
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KatClaimReport {
    pub level: KatClaimLevel,
    pub vector_count: usize,
    pub authoritative_full_count: usize,
    pub partial_count: usize,
    pub regression_or_constructed_count: usize,
    pub bundle_digest: Option<[u8; 32]>,
    pub mainnet_admission_authorized: bool,
}

/// Assess a bundle's claim level. `pinned_digest` is the digest a reviewer
/// pinned after checking the bundle against its source at the pinned
/// commit; without a matching pin, even a structurally perfect
/// authoritative bundle is only [`KatClaimLevel::AuthoritativeClaimUnpinned`].
pub fn assess_kat_claim(bundle: &KatBundle, pinned_digest: Option<&[u8; 32]>) -> KatClaimReport {
    let digest = kat_bundle_digest(bundle);
    let authoritative = bundle
        .vectors
        .iter()
        .filter(|v| v.provenance.claims_authoritative_full())
        .count();
    let partial = bundle
        .vectors
        .iter()
        .filter(|v| v.provenance == KatProvenance::AcvpPartial)
        .count();
    let regression = bundle.vectors.len().saturating_sub(authoritative + partial);
    let level = if validate_kat_bundle(bundle).is_err() {
        KatClaimLevel::Invalid
    } else if authoritative == bundle.vectors.len() && !bundle.vectors.is_empty() {
        // Full coverage is per claimed (present) scheme and
        // requires both SigVer polarities for each such scheme.
        let schemes: Vec<PqScheme> = bundle
            .vectors
            .iter()
            .map(|v| v.scheme)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let full_coverage = !schemes.is_empty()
            && schemes.iter().all(|scheme| {
                [
                    KatVectorKind::KeyGen,
                    KatVectorKind::SigGenDeterministic,
                    KatVectorKind::SigVerPositive,
                    KatVectorKind::SigVerNegative,
                ]
                .iter()
                .all(|kind| {
                    bundle
                        .vectors
                        .iter()
                        .any(|v| v.scheme == *scheme && v.kind == *kind)
                })
            });
        if full_coverage && pinned_digest.is_some() && pinned_digest == digest.as_ref() {
            KatClaimLevel::FullAuthoritativePinned
        } else {
            KatClaimLevel::AuthoritativeClaimUnpinned
        }
    } else if partial > 0 {
        KatClaimLevel::Partial
    } else {
        KatClaimLevel::RegressionOnly
    };
    KatClaimReport {
        level,
        vector_count: bundle.vectors.len(),
        authoritative_full_count: authoritative,
        partial_count: partial,
        regression_or_constructed_count: regression,
        bundle_digest: digest,
        mainnet_admission_authorized: MAINNET_ADMISSION_AUTHORIZED,
    }
}

fn hex32(hex: &str) -> Option<[u8; 32]> {
    shc_core::hash::from_hex(hex).ok()?.try_into().ok()
}

/// The vector set actually embedded in this repo, as a bundle: one
/// ACVP-derived **partial** vector, the deterministic seeded regression
/// vectors, and the constructed negative hint vectors. Its claim level is
/// [`KatClaimLevel::Partial`] — no complete ACVP/Wycheproof set could be
/// obtained and embedded here, and this function must not be cited as a
/// full KAT pass. Seeds carried are public test-vector seeds only.
pub fn embedded_partial_kat_bundle() -> KatBundle {
    let mut vectors = Vec::new();
    if let (Some(seed), Some(prefix)) = (
        shc_core::hash::from_hex(ACVP_KEYGEN_44_TC1.seed_hex).ok(),
        shc_core::hash::from_hex(ACVP_KEYGEN_44_TC1.expected_pk_prefix_hex).ok(),
    ) {
        vectors.push(KatVector {
            id: "acvp-mldsa44-keygen-tc1-partial".to_string(),
            scheme: PqScheme::MlDsa44,
            kind: KatVectorKind::KeyGen,
            provenance: KatProvenance::AcvpPartial,
            source_uri:
                "https://Hawkynt.github.io/Cipher/docs/algorithms/asymmetric-ciphers/dilithium.html"
                    .to_string(),
            source_ref: "secondary reproduction of NIST ACVP ML-DSA-keyGen-FIPS204 tcId 1, \
                         retrieved 2026-12-16; full ACVP public key not embedded"
                .to_string(),
            seed: Some(seed),
            seed_is_public_test_vector: true,
            message: None,
            context: None,
            public_key: None,
            signature: None,
            expected_pk_prefix: Some(prefix),
            expected_pk_sha256: hex32(ACVP_KEYGEN_44_TC1.pk_sha256_hex),
            expected_sig_sha256: None,
            expected_verify: None,
        });
    }
    for (i, v) in SEEDED_VECTORS.iter().enumerate() {
        vectors.push(KatVector {
            id: format!("seeded-regression-{i}"),
            scheme: v.scheme,
            kind: KatVectorKind::SeededRegression,
            provenance: KatProvenance::SelfGeneratedRegression,
            source_uri: "local:crates/shc-oracle/src/pq_kat.rs".to_string(),
            source_ref: "deterministic seeded regression pin; NOT a NIST KAT".to_string(),
            seed: Some(v.seed.to_vec()),
            seed_is_public_test_vector: true,
            message: Some(v.message.to_vec()),
            context: Some(v.context.to_vec()),
            public_key: None,
            signature: None,
            expected_pk_prefix: None,
            expected_pk_sha256: hex32(v.pk_sha256_hex),
            expected_sig_sha256: hex32(v.sig_sha256_hex),
            expected_verify: Some(true),
        });
    }
    for (i, (pk, sig, msg, ctx)) in constructed_negative_signatures().into_iter().enumerate() {
        vectors.push(KatVector {
            id: format!("constructed-negative-hint-{i}"),
            scheme: PqScheme::MlDsa44,
            kind: KatVectorKind::ConstructedNegative,
            provenance: KatProvenance::ConstructedLocal,
            source_uri: "local:crates/shc-oracle/src/pq_kat.rs".to_string(),
            source_ref: "mutated ML-DSA-44 hint encoding; modelled on Wycheproof tcId 18, \
                         NOT a Wycheproof vector"
                .to_string(),
            seed: None,
            seed_is_public_test_vector: false,
            message: Some(msg),
            context: Some(ctx),
            public_key: Some(pk),
            signature: Some(sig),
            expected_pk_prefix: None,
            expected_pk_sha256: None,
            expected_sig_sha256: None,
            expected_verify: Some(false),
        });
    }
    vectors.sort_by(|a, b| a.id.cmp(&b.id));
    KatBundle { vectors }
}

/// Honest KAT status of this build, for reports that must not overclaim.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KatStatus {
    pub claim: KatClaimReport,
    /// Always `false` until full ACVP/Wycheproof sets are embedded, run
    /// in CI, and pinned after source review.
    pub full_acvp_or_wycheproof_embedded: bool,
    pub note: &'static str,
}

pub fn current_kat_status() -> KatStatus {
    KatStatus {
        claim: assess_kat_claim(&embedded_partial_kat_bundle(), None),
        full_acvp_or_wycheproof_embedded: false,
        note: "PARTIAL: one ACVP-derived partial vector (seed + 64-byte pk prefix via secondary \
               source), seeded regression vectors, constructed negatives. No complete NIST \
               ACVP keyGen/sigGen/sigVer or Wycheproof set is embedded.",
    }
}

// 2. Hybrid policy matrix + downgrade rejection

/// Verdict for one signature member. `NotEvaluated` exists so a
/// short-circuiting verifier is *rejected* by policy instead of silently
/// accepted: hybrid verification must always evaluate both members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberVerdict {
    Valid,
    Invalid,
    Missing,
    Malformed,
    NotEvaluated,
}

impl MemberVerdict {
    pub const ALL: [MemberVerdict; 5] = [
        MemberVerdict::Valid,
        MemberVerdict::Invalid,
        MemberVerdict::Missing,
        MemberVerdict::Malformed,
        MemberVerdict::NotEvaluated,
    ];
}

/// Research-mode hybrid policy. There is deliberately no
/// `allow_classical_only` switch: classical-only inside a PQ envelope is a
/// downgrade and is always rejected. Canonical mainnet Ed25519 admission
/// is a separate path (`shc-core`), not a policy option here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridPolicy {
    /// Reject PQ-only schemes; only hybrid Ed25519+PQ may authorize.
    pub require_hybrid: bool,
    /// Separate explicit opt-in for provisional/pre-standard Falcon-512.
    pub allow_falcon_provisional: bool,
}

impl Default for HybridPolicy {
    fn default() -> Self {
        HybridPolicy {
            require_hybrid: true,
            allow_falcon_provisional: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Research-mode accept only. Never mainnet admission. There is
    /// deliberately no settable `mainnet_admission_authorized` field
    /// on this variant: the previous bool
    /// field could be constructed/cloned-and-mutated to `true`,
    /// forging an admission claim no policy evaluation made. Use
    /// [`PolicyDecision::mainnet_admission_authorized`], a constant
    /// `false` method, instead.
    AcceptResearchOnly,
    Reject {
        why: &'static str,
    },
}

impl PolicyDecision {
    pub fn is_accept(self) -> bool {
        matches!(self, PolicyDecision::AcceptResearchOnly)
    }
    /// Constant false: a PQ policy decision never authorizes
    /// canonical Solana mainnet admission.
    pub fn mainnet_admission_authorized(self) -> bool {
        MAINNET_ADMISSION_AUTHORIZED
    }
    /// Constant false.
    pub fn mainnet_admission(self) -> bool {
        false
    }
}

/// Evaluate the hybrid policy matrix for one envelope.
///
/// - `scheme: None` represents classical-only / scheme id 0 presented to
///   the PQ path: always rejected as downgrade, even if the classical
///   member is valid.
/// - Hybrid: accept iff **both** members are `Valid`. Any other verdict
///   for either member (including `NotEvaluated`) rejects.
/// - PQ-only: rejected while `require_hybrid`; otherwise accept iff the
///   PQ member is `Valid` and no classical member is presented as a
///   substitute (`classical` must be `Missing`/`NotEvaluated`).
/// - Falcon-provisional schemes reject without their explicit opt-in.
pub fn evaluate_hybrid_policy(
    scheme: Option<PqScheme>,
    classical: MemberVerdict,
    pq: MemberVerdict,
    policy: &HybridPolicy,
) -> PolicyDecision {
    let reject = |why: &'static str| PolicyDecision::Reject { why };
    let Some(scheme) = scheme else {
        return reject("classical-only presented to PQ path (downgrade)");
    };
    if scheme.is_falcon_provisional() && !policy.allow_falcon_provisional {
        return reject("Falcon-512 provisional without explicit opt-in");
    }
    if scheme.is_hybrid() {
        if classical != MemberVerdict::Valid {
            return reject("hybrid classical member not valid (both members required)");
        }
        if pq != MemberVerdict::Valid {
            return reject("hybrid PQ member not valid (both members required)");
        }
    } else {
        if policy.require_hybrid {
            return reject("PQ-only scheme while policy requires hybrid");
        }
        // Any *presented* classical member (Valid, Invalid, or
        // Malformed) for a PQ-only scheme is scheme confusion. Only
        // Missing/NotEvaluated mean "no classical member was presented";
        // Malformed previously slipped through this gate.
        if !matches!(
            classical,
            MemberVerdict::Missing | MemberVerdict::NotEvaluated
        ) {
            return reject("classical member presented for PQ-only scheme (scheme confusion)");
        }
        if pq != MemberVerdict::Valid {
            return reject("PQ member not valid");
        }
    }
    PolicyDecision::AcceptResearchOnly
}

/// One row of the exhaustive policy matrix (for tests/audits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyMatrixRow {
    pub scheme: Option<PqScheme>,
    pub classical: MemberVerdict,
    pub pq: MemberVerdict,
    pub decision: PolicyDecision,
}

/// Exhaustive matrix over {classical-only} ∪ all schemes × all member
/// verdict pairs, under a given policy.
pub fn hybrid_policy_matrix(policy: &HybridPolicy) -> Vec<PolicyMatrixRow> {
    let mut rows = Vec::new();
    let schemes = std::iter::once(None).chain(PqScheme::ALL.into_iter().map(Some));
    for scheme in schemes {
        for classical in MemberVerdict::ALL {
            for pq in MemberVerdict::ALL {
                rows.push(PolicyMatrixRow {
                    scheme,
                    classical,
                    pq,
                    decision: evaluate_hybrid_policy(scheme, classical, pq, policy),
                });
            }
        }
    }
    rows
}

/// PQ category rank for downgrade comparison only (not a security proof):
/// Falcon-512 category 1 (provisional), ML-DSA-44 category 2, ML-DSA-65
/// category 3.
fn pq_category(scheme: PqScheme) -> u8 {
    match scheme {
        PqScheme::Falcon512Provisional | PqScheme::HybridEd25519Falcon512Provisional => 1,
        PqScheme::MlDsa44 | PqScheme::HybridEd25519MlDsa44 => 2,
        PqScheme::MlDsa65 | PqScheme::HybridEd25519MlDsa65 => 3,
    }
}

/// Reject scheme transitions that weaken an established expectation:
/// losing the classical or PQ member, lowering the PQ category, or moving
/// to provisional Falcon. Same scheme, adding a member, or raising the
/// category is not a downgrade (still research-only either way).
pub fn check_scheme_transition(expected: PqScheme, presented: PqScheme) -> Result<()> {
    if expected.is_hybrid() && !presented.is_hybrid() {
        return Err(HardeningError::PolicyRejected {
            why: "hybrid expected, PQ-only presented (member-loss downgrade)",
        });
    }
    if pq_category(presented) < pq_category(expected) {
        return Err(HardeningError::PolicyRejected {
            why: "PQ category lowered (downgrade)",
        });
    }
    if presented.is_falcon_provisional() && !expected.is_falcon_provisional() {
        return Err(HardeningError::PolicyRejected {
            why: "provisional Falcon substituted for standardized scheme (downgrade)",
        });
    }
    Ok(())
}

// 3. Replay / domain binding checks

/// What an envelope must be bound to. For the diagnostic
/// [`check_envelope_binding`], `None` fields are unchecked; set every
/// field the caller's context knows. [`authorize_hardened`] is
/// stricter: it refuses an incomplete binding outright.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedBinding {
    pub domain: Vec<u8>,
    pub current_slot: u64,
    pub batch_id: Option<u64>,
    pub scheme: Option<PqScheme>,
    pub message_sha256: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BindingReport {
    pub scheme: PqScheme,
    pub slot: u64,
    pub batch_id: u64,
    pub expiry_slot: u64,
    pub signer_count: usize,
    /// Replay identity: digest of the exact canonical envelope bytes.
    pub replay_digest: [u8; 32],
    pub mainnet_admission_authorized: bool,
}

/// Check an envelope's domain/slot/batch/scheme/message binding against
/// the caller's expectation, without verifying signatures. Cross-domain,
/// cross-slot, cross-batch, cross-scheme, and cross-message replays fail
/// here *and* at signature verification (the signing payload binds all of
/// them); this check gives the named, early refusal.
pub fn check_envelope_binding(bytes: &[u8], expected: &ExpectedBinding) -> Result<BindingReport> {
    // Full canonical check (encoding fixed point *and* signer
    // canonicality), so a malleated copy (e.g. Ed25519 `S + L`, ML-DSA
    // hint mutation) gets no binding report / replay digest here.
    let env = check_canonical_envelope(bytes)?;
    check_binding_of(&env, expected)?;
    Ok(BindingReport {
        scheme: env.scheme,
        slot: env.slot,
        batch_id: env.batch_id,
        expiry_slot: env.expiry_slot,
        signer_count: env.signers.len(),
        replay_digest: envelope_digest(bytes),
        mainnet_admission_authorized: MAINNET_ADMISSION_AUTHORIZED,
    })
}

fn check_binding_of(env: &PqEnvelope, expected: &ExpectedBinding) -> Result<()> {
    if env.domain != expected.domain {
        return Err(HardeningError::BindingMismatch { what: "domain" });
    }
    if expected.current_slot < env.slot {
        return Err(HardeningError::BindingMismatch {
            what: "slot not yet valid",
        });
    }
    if expected.current_slot > env.expiry_slot {
        return Err(HardeningError::BindingMismatch {
            what: "slot expired",
        });
    }
    if let Some(batch_id) = expected.batch_id
        && env.batch_id != batch_id
    {
        return Err(HardeningError::BindingMismatch { what: "batch_id" });
    }
    if let Some(scheme) = expected.scheme {
        if env.scheme != scheme {
            return Err(HardeningError::BindingMismatch { what: "scheme" });
        }
        check_scheme_transition(scheme, env.scheme)?;
    }
    if let Some(digest) = expected.message_sha256
        && shc_core::hash::sha256(&env.message) != digest
    {
        return Err(HardeningError::BindingMismatch { what: "message" });
    }
    Ok(())
}

/// Replay identity of an envelope: the digest of its exact canonical
/// bytes. Deliberately not message-only or signature-only, so a malleated
/// copy has a different identity and cannot burn the genuine envelope's
/// replay slot (the guard records only after successful verification).
pub fn replay_key(canonical_bytes: &[u8]) -> Result<[u8; 32]> {
    check_canonical_envelope(canonical_bytes)?;
    Ok(envelope_digest(canonical_bytes))
}

/// Indices of intra-batch replay duplicates and of malformed entries.
/// Malformed entries are reported, never silently treated as unique.
///
/// Two duplicate classes: `duplicate_indices` are exact
/// canonical-byte duplicates of an earlier entry;
/// `message_duplicate_indices` are entries whose domain+message replay
/// identity repeats an earlier entry's even though the envelope bytes
/// differ (re-signed under a fresh slot/batch/scheme/signer set). The
/// store-backed authorize path records that identity, so the second
/// such entry in a batch can never authorize; flagging it here lets a
/// batch caller refuse before spending PQ verification on it. An exact
/// duplicate appears in both lists.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BatchReplayReport {
    pub duplicate_indices: Vec<usize>,
    pub message_duplicate_indices: Vec<usize>,
    pub malformed_indices: Vec<usize>,
}

pub fn find_batch_replay_duplicates(batch: &[Vec<u8>]) -> BatchReplayReport {
    // Capped batch, hash-set membership (was O(n^2) uncapped).
    const MAX_BATCH: usize = 4_096;
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut seen_messages: HashSet<[u8; 32]> = HashSet::new();
    let mut report = BatchReplayReport {
        duplicate_indices: Vec::new(),
        message_duplicate_indices: Vec::new(),
        malformed_indices: Vec::new(),
    };
    for (index, bytes) in batch.iter().enumerate() {
        if index >= MAX_BATCH {
            report.malformed_indices.push(index);
            continue;
        }
        match check_canonical_envelope(bytes) {
            Ok(env) => {
                if !seen.insert(envelope_digest(bytes)) {
                    report.duplicate_indices.push(index);
                }
                let message_id = crate::pq_auth::message_replay_identity(&env.domain, &env.message);
                if !seen_messages.insert(message_id) {
                    report.message_duplicate_indices.push(index);
                }
            }
            Err(_) => report.malformed_indices.push(index),
        }
    }
    report
}

// 4. Malleability / canonical-encoding rejection

/// Canonical fixed-point check: decode strictly, re-encode, and require
/// byte equality. Rejects trailing/padded/reordered encodings even if a
/// future decoder change became lenient.
///
/// Signer canonicality ([`check_envelope_signers_canonical`])
/// is part of this check, not a separate step callers can forget. A
/// malleated envelope (Ed25519 `S + L` / small-order member, ML-DSA
/// hint mutation, Falcon header/coefficient substitution, degenerate
/// member) is therefore refused by every consumer of this function —
/// [`replay_key`], [`check_envelope_binding`],
/// [`find_batch_replay_duplicates`] (reported malformed, never a
/// second replay identity), registration PoP/authority envelopes, and
/// both authorize paths — instead of only by the authorize paths that
/// remembered the extra call. This is encoding validation only; it
/// does not verify any signature.
pub fn check_canonical_envelope(bytes: &[u8]) -> Result<PqEnvelope> {
    let env = decode_envelope(bytes)?;
    let reencoded = encode_envelope(&env)?;
    if reencoded != bytes {
        return Err(HardeningError::NonCanonical {
            what: "envelope re-encoding differs from presented bytes",
        });
    }
    check_envelope_signers_canonical(&env)?;
    Ok(env)
}

/// ML-DSA hint-encoding structural check (FIPS 204 `HintBitUnpack` rules):
/// per-polynomial hint indices strictly increasing, cut points monotonic
/// and within omega, zero indices beyond the final cut. This is encoding
/// validation only; cryptographic verification stays in `ml-dsa`. It pins
/// the repeated-hint malleability class (GHSA-5x2r-hc65-25f9) at this
/// layer too, so a future library regression is caught here.
fn check_mldsa_hint_canonical(scheme: PqScheme, sig: &[u8]) -> Result<()> {
    let (omega, k) = match scheme {
        PqScheme::MlDsa44 | PqScheme::HybridEd25519MlDsa44 => (80usize, 4usize),
        PqScheme::MlDsa65 | PqScheme::HybridEd25519MlDsa65 => (55usize, 6usize),
        _ => return Ok(()),
    };
    let hint_len = omega + k;
    if sig.len() < hint_len {
        return Err(HardeningError::NonCanonical {
            what: "ML-DSA signature shorter than hint encoding",
        });
    }
    let hint = &sig[sig.len() - hint_len..];
    let (indices, cuts) = hint.split_at(omega);
    let mut start = 0usize;
    for &cut in cuts {
        let end = usize::from(cut);
        if end < start || end > omega {
            return Err(HardeningError::NonCanonical {
                what: "ML-DSA hint cuts non-monotonic or beyond omega",
            });
        }
        let segment = &indices[start..end];
        if segment.windows(2).any(|w| w[0] >= w[1]) {
            return Err(HardeningError::NonCanonical {
                what: "ML-DSA hint indices not strictly increasing",
            });
        }
        start = end;
    }
    if indices[start..].iter().any(|&b| b != 0) {
        return Err(HardeningError::NonCanonical {
            what: "ML-DSA non-zero hint index beyond final cut",
        });
    }
    Ok(())
}

/// Ed25519 member canonicality, encoding rules only -- point
/// validity and the verification equation stay with `verify_strict` in
/// `shc-core`: the public key `A` and signature `R` must encode a
/// field element `y < p = 2^255 - 19` (sign bit masked), must not be
/// a small-order (torsion) point encoding, and the scalar `S` must be
/// canonical, `S < L` (group order). `S >= L` is the classic Ed25519
/// signature-malleability class: `(R, S + L)` must never be a second
/// accepted encoding of one signature.
///
/// The small-order screen covers every torsion encoding, not
/// only the identity: masked `y` in {0, 1, p - 1} (orders 4, 1, 2, in
/// either sign-bit variant, including the `x = 0` negative-zero
/// encodings) plus the four order-8 encodings. `verify_strict`
/// already rejects weak `A` and small-order `R`; pinning the list
/// here means a malleated/weak member is refused at the canonical
/// layer (hence by [`check_canonical_envelope`]) even if a future
/// verifier change became lenient. Honest limit: this is *not* a
/// torsion-free proof — a mixed prime-order-plus-torsion point is not
/// in this list and remains `verify_strict`'s decision.
fn check_ed25519_member_canonical(key: &[u8], signature: &[u8]) -> Result<()> {
    // Little-endian encodings of p (with sign bit clear) and L.
    const P_LE: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    fn le_lt(a: &[u8], b: &[u8; 32]) -> bool {
        // Compare as little-endian integers: most significant byte last.
        for i in (0..32).rev() {
            if a[i] != b[i] {
                return a[i] < b[i];
            }
        }
        false // equal is not less
    }
    // The four order-8 point encodings (exact bytes, sign bit
    // included). The remaining torsion points are caught by masked
    // `y` below: y = 0 (order 4), y = 1 (identity), y = p - 1
    // (order 2), each in both sign-bit variants.
    const ORDER8_ENCODINGS: [[u8; 32]; 4] = [
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0xfa,
        ],
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ],
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x85,
        ],
    ];
    for point in [key, &signature[..ED25519_KEY_BYTES]] {
        let mut y = [0u8; 32];
        y.copy_from_slice(point);
        y[31] &= 0x7f; // mask the x sign bit
        if !le_lt(&y, &P_LE) {
            return Err(HardeningError::NonCanonical {
                what: "Ed25519 member point y >= p (non-canonical field element)",
            });
        }
        // Masked y = 0, y = 1 (identity), or y = p - 1: small-order
        // in either sign-bit variant.
        let y_is_zero = y.iter().all(|&b| b == 0);
        let y_is_one = y[0] == 1 && y[1..].iter().all(|&b| b == 0);
        let mut p_minus_one = P_LE;
        p_minus_one[0] -= 1; // p ends in 0xed, no borrow
        if y_is_zero
            || y_is_one
            || y == p_minus_one
            || ORDER8_ENCODINGS.iter().any(|e| e.as_slice() == point)
        {
            return Err(HardeningError::NonCanonical {
                what: "Ed25519 member small-order point encoding",
            });
        }
    }
    if !le_lt(&signature[ED25519_KEY_BYTES..], &L_LE) {
        return Err(HardeningError::NonCanonical {
            what: "Ed25519 member scalar S >= L (malleable signature encoding)",
        });
    }
    Ok(())
}

/// Falcon-512 (provisional FN-DSA, pinned `fn-dsa =0.4.0`) encoding
/// canonicality: public-key header must be exactly `0x09`
/// (logn = 9; a Falcon-1024/weak-parameter key cannot be substituted
/// under the 512 scheme id), every packed 14-bit public-key coefficient
/// must be `< q = 12289`, and the signature header must be exactly
/// `0x39` (`0x30 + logn`). Compressed-`s2` canonicality (including
/// zero padding and the `-0` rejection) remains the `fn-dsa`
/// verifier's job and is not re-claimed here.
fn check_falcon512_canonical(key: &[u8], signature: &[u8]) -> Result<()> {
    if key.first() != Some(&0x09) {
        return Err(HardeningError::NonCanonical {
            what: "Falcon-512 public key header is not logn=9 (0x09)",
        });
    }
    if signature.first() != Some(&0x39) {
        return Err(HardeningError::NonCanonical {
            what: "Falcon-512 signature header is not 0x30+logn (0x39)",
        });
    }
    // Coefficients: 512 values, 14 bits each, little-endian bit packing
    // in groups of 4 coefficients per 7 bytes after the header byte.
    let body = &key[1..];
    if body.len() != 7 * (512 / 4) {
        return Err(HardeningError::NonCanonical {
            what: "Falcon-512 public key body length not exact",
        });
    }
    for group in body.as_chunks::<7>().0 {
        let mut x = 0u64;
        for (i, &b) in group.iter().enumerate() {
            x |= u64::from(b) << (8 * i);
        }
        for shift in [0u32, 14, 28, 42] {
            if ((x >> shift) & 0x3fff) >= 12_289 {
                return Err(HardeningError::NonCanonical {
                    what: "Falcon-512 public key coefficient >= q",
                });
            }
        }
    }
    Ok(())
}

/// Structural canonical check of one signer entry: exact key/signature
/// sizes for the scheme (no padding/truncation), non-degenerate (not
/// all-zero) key/signature, ML-DSA hint canonicality, Falcon-512
/// header/coefficient canonicality, and (hybrid) Ed25519 member
/// canonicality (`y < p`, non-identity, `S < L`).
pub fn check_signer_canonical(scheme: PqScheme, key: &[u8], signature: &[u8]) -> Result<()> {
    if key.len() != scheme.key_bytes() {
        return Err(HardeningError::NonCanonical {
            what: "signer key length not exact for scheme",
        });
    }
    if signature.len() != scheme.signature_bytes() {
        return Err(HardeningError::NonCanonical {
            what: "signer signature length not exact for scheme",
        });
    }
    if key.iter().all(|&b| b == 0) || signature.iter().all(|&b| b == 0) {
        return Err(HardeningError::NonCanonical {
            what: "degenerate all-zero key or signature",
        });
    }
    // Hybrid members are individually non-degenerate.
    if scheme.is_hybrid()
        && (key[..ED25519_KEY_BYTES].iter().all(|&b| b == 0)
            || key[ED25519_KEY_BYTES..].iter().all(|&b| b == 0)
            || signature[..ED25519_SIG_BYTES].iter().all(|&b| b == 0)
            || signature[ED25519_SIG_BYTES..].iter().all(|&b| b == 0))
    {
        return Err(HardeningError::NonCanonical {
            what: "degenerate all-zero hybrid member key or signature",
        });
    }
    if scheme.is_hybrid() {
        check_ed25519_member_canonical(&key[..ED25519_KEY_BYTES], &signature[..ED25519_SIG_BYTES])?;
    }
    let (pq_key, pq_sig) = if scheme.is_hybrid() {
        (&key[ED25519_KEY_BYTES..], &signature[ED25519_SIG_BYTES..])
    } else {
        (key, signature)
    };
    if scheme.is_falcon_provisional() {
        check_falcon512_canonical(pq_key, pq_sig)?;
    }
    check_mldsa_hint_canonical(scheme, pq_sig)
}

/// Canonical check of every signer in an envelope.
pub fn check_envelope_signers_canonical(env: &PqEnvelope) -> Result<()> {
    // Re-validate header/count/order rules via the encoder first.
    encode_envelope(env)?;
    for signer in &env.signers {
        check_signer_canonical(env.scheme, &signer.key, &signer.signature)?;
    }
    Ok(())
}

// 5. Key-management lifecycle model (metadata only, no secret material)

/// Lifecycle states. `Revoked` and `Destroyed` are terminal for signing;
/// a revoked key must also stop verifying new authorizations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// Generated inside its storage boundary; not yet stored/activated.
    Generated,
    /// Stored (HSM/KMS/keychain/encrypted file); not yet active.
    Stored,
    /// May sign and verify.
    Active,
    /// Successor is active; this key is verify-only during overlap.
    RotatingVerifyOnly,
    /// Temporarily disabled; may resume to `Active` after review.
    Suspended,
    /// Compromised or retired by decision; never sign/verify again.
    Revoked,
    /// Past expiry; verify-only for historical envelopes, never sign.
    Expired,
    /// Secret material destroyed with zeroization attestation. Terminal.
    Destroyed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEvent {
    Store,
    Activate,
    BeginRotation,
    Suspend,
    Resume,
    Revoke,
    Expire,
    Destroy,
}

/// Where secret material lives. This module never holds it; the class is
/// metadata for policy. `Unknown` and test-only storage cannot activate
/// for production-labelled use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStorageClass {
    Hsm,
    Kms,
    OsKeychain,
    EncryptedFile,
    /// Deterministic test seeds / memory-only fixtures. Research only.
    MemoryOnlyTest,
    Unknown,
}

/// Zeroization requirements. Labelled honestly: these are requirements on
/// the (future) secret-holding component, **not** implemented here — this
/// module holds no secret material to zeroize. The pinned `ml-dsa` crate
/// is built with its `zeroize` feature; that does not prove every copy
/// (seeds, expanded keys, Falcon signing keys, Ed25519 seeds) is wiped.
pub const ZEROIZATION_REQUIREMENTS: &[&str] = &[
    "REQUIREMENT (not implemented here): secret seeds/expanded keys zeroized on drop in the \
     secret-holding component, including error paths",
    "REQUIREMENT (not implemented here): no secret material in code, logs, Debug output, \
     error messages, metrics, or crash dumps",
    "REQUIREMENT (not implemented here): rotation/revocation/destroy transitions require a \
     zeroization attestation from the storage boundary before completing",
    "REQUIREMENT (not implemented here): deterministic test seeds are public fixtures and must \
     be refused by any production-labelled activation path",
    "REQUIREMENT (not implemented here): secret material never crosses environment boundaries \
     (dev/test keys never authorize production-labelled envelopes)",
];

/// Public key metadata + lifecycle state. Contains no secret material, so
/// its `Debug` output is safe to log. `fingerprint` is SHA-256 of the
/// encoded public key bytes as carried in envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMetadata {
    pub fingerprint: [u8; 32],
    pub scheme: PqScheme,
    pub state: KeyState,
    pub storage: KeyStorageClass,
    pub created_slot: u64,
    pub expires_slot: Option<u64>,
    /// Fingerprint of the rotation successor, once rotation begins.
    pub successor_fingerprint: Option<[u8; 32]>,
    /// Research/test key (e.g. deterministic seed). Never production.
    pub research_only: bool,
}

impl KeyMetadata {
    /// Legacy whole-presentation fingerprint: SHA-256 of the encoded
    /// public key as carried in envelopes (exact scheme size
    /// required). Kept for metadata identity/back-compat; it differs
    /// across scheme presentations of the same member key, so
    /// revocation must use [`member_fingerprints`].
    pub fn fingerprint_of(scheme: PqScheme, public_key: &[u8]) -> Result<[u8; 32]> {
        if public_key.len() != scheme.key_bytes() {
            return Err(HardeningError::BadKeyMetadata {
                why: "public key length not exact for scheme",
            });
        }
        Ok(shc_core::hash::sha256(public_key))
    }

    pub fn validate(&self) -> Result<()> {
        if self.fingerprint == [0u8; 32] {
            return Err(HardeningError::BadKeyMetadata {
                why: "zero fingerprint",
            });
        }
        if let Some(expires) = self.expires_slot
            && expires <= self.created_slot
        {
            return Err(HardeningError::BadKeyMetadata {
                why: "expiry at or before creation",
            });
        }
        if self.successor_fingerprint == Some([0u8; 32]) {
            return Err(HardeningError::BadKeyMetadata {
                why: "zero successor fingerprint",
            });
        }
        if self.successor_fingerprint == Some(self.fingerprint) {
            return Err(HardeningError::BadKeyMetadata {
                why: "successor is the key itself",
            });
        }
        if self.state == KeyState::RotatingVerifyOnly && self.successor_fingerprint.is_none() {
            return Err(HardeningError::BadKeyMetadata {
                why: "rotating without a successor fingerprint",
            });
        }
        if matches!(self.state, KeyState::Active | KeyState::RotatingVerifyOnly) {
            if self.storage == KeyStorageClass::Unknown {
                return Err(HardeningError::BadKeyMetadata {
                    why: "active key with unknown storage class",
                });
            }
            if self.storage == KeyStorageClass::MemoryOnlyTest && !self.research_only {
                return Err(HardeningError::BadKeyMetadata {
                    why: "memory-only/test storage active without research-only label",
                });
            }
        }
        Ok(())
    }

    /// May this key sign a new envelope at `slot`?
    pub fn can_sign(&self, slot: u64) -> bool {
        // Usability must not skip validation (storage class,
        // research-only labelling, successor sanity).
        self.validate().is_ok()
            && self.state == KeyState::Active
            && slot >= self.created_slot
            && self.expires_slot.is_none_or(|e| slot < e)
    }

    /// May this key verify a *new* authorization at `slot`? Revoked,
    /// suspended, destroyed, and not-yet-active keys may not. Expired and
    /// rotating keys are verify-only within their window.
    ///
    /// `expires_slot` is exclusive (the first slot at which the key is
    /// no longer usable), identical to [`KeyMetadata::can_sign`]; the
    /// earlier `slot <= expires` here disagreed at the boundary
    /// (minor).
    pub fn can_verify_new(&self, slot: u64) -> bool {
        // Validate first; Rotating/Expired keys with no expiry
        // must not verify new authorizations forever.
        self.validate().is_ok()
            && matches!(
                self.state,
                KeyState::Active | KeyState::RotatingVerifyOnly | KeyState::Expired
            )
            && slot >= self.created_slot
            && match self.state {
                KeyState::RotatingVerifyOnly | KeyState::Expired => {
                    self.expires_slot.is_some_and(|e| slot < e)
                }
                _ => self.expires_slot.is_none_or(|e| slot < e),
            }
    }

    /// Slot-aware transition: `Expire` requires the expiry
    /// slot to have been reached. Legacy [`Self::transition`] cannot
    /// check this and is retained for compatibility.
    pub fn transition_at(
        &mut self,
        event: KeyEvent,
        zeroization_attested: bool,
        slot: u64,
    ) -> Result<KeyState> {
        if event == KeyEvent::Expire {
            match self.expires_slot {
                Some(expiry) if slot >= expiry => {}
                _ => {
                    return Err(HardeningError::BadKeyMetadata {
                        why: "expire transition before expiry slot (or no expiry set)",
                    });
                }
            }
        }
        self.transition(event, zeroization_attested)
    }

    /// Apply a lifecycle event. `zeroization_attested` is required for
    /// `Destroy` (and only meaningful there): the storage boundary must
    /// attest the secret was wiped; this module cannot wipe what it never
    /// held. Terminal states reject every event.
    pub fn transition(&mut self, event: KeyEvent, zeroization_attested: bool) -> Result<KeyState> {
        self.validate()?;
        let next = match (self.state, event) {
            (KeyState::Generated, KeyEvent::Store) => KeyState::Stored,
            (KeyState::Stored, KeyEvent::Activate) => {
                if self.storage == KeyStorageClass::Unknown {
                    return Err(HardeningError::BadKeyMetadata {
                        why: "cannot activate key with unknown storage class",
                    });
                }
                if self.storage == KeyStorageClass::MemoryOnlyTest && !self.research_only {
                    return Err(HardeningError::BadKeyMetadata {
                        why: "cannot activate test-storage key without research-only label",
                    });
                }
                KeyState::Active
            }
            (KeyState::Active, KeyEvent::BeginRotation) => {
                if self.successor_fingerprint.is_none() {
                    return Err(HardeningError::BadKeyMetadata {
                        why: "rotation requires a successor fingerprint first",
                    });
                }
                KeyState::RotatingVerifyOnly
            }
            (KeyState::Active, KeyEvent::Suspend) => KeyState::Suspended,
            (KeyState::Suspended, KeyEvent::Resume) => {
                // Resume re-applies Activate's storage
                // checks (metadata may have been edited while suspended).
                if self.storage == KeyStorageClass::Unknown {
                    return Err(HardeningError::BadKeyMetadata {
                        why: "cannot resume key with unknown storage class",
                    });
                }
                if self.storage == KeyStorageClass::MemoryOnlyTest && !self.research_only {
                    return Err(HardeningError::BadKeyMetadata {
                        why: "cannot resume test-storage key without research-only label",
                    });
                }
                KeyState::Active
            }
            (KeyState::Active | KeyState::RotatingVerifyOnly, KeyEvent::Expire) => {
                KeyState::Expired
            }
            // Revocation is allowed from every non-terminal state: a
            // compromised key must be revocable wherever it is.
            (
                KeyState::Generated
                | KeyState::Stored
                | KeyState::Active
                | KeyState::RotatingVerifyOnly
                | KeyState::Suspended
                | KeyState::Expired,
                KeyEvent::Revoke,
            ) => KeyState::Revoked,
            (
                KeyState::Generated
                | KeyState::Stored
                | KeyState::Active
                | KeyState::RotatingVerifyOnly
                | KeyState::Revoked
                | KeyState::Expired
                | KeyState::Suspended,
                KeyEvent::Destroy,
            ) => {
                if !zeroization_attested {
                    return Err(HardeningError::BadKeyMetadata {
                        why: "destroy requires zeroization attestation from storage boundary",
                    });
                }
                KeyState::Destroyed
            }
            (from, event) => {
                return Err(HardeningError::BadLifecycleTransition { from, event });
            }
        };
        self.state = next;
        Ok(next)
    }
}

/// Declared secret-handling practices of a component, checked against
/// policy. All fields describe the *caller's* component; this module
/// holds no secrets itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SecretHandling {
    pub secret_in_code: bool,
    pub secret_in_logs_or_debug: bool,
    pub secret_in_plaintext_file: bool,
    pub deterministic_test_seed_in_production: bool,
    pub shared_across_environments: bool,
    pub zeroize_on_drop: bool,
    pub generation_from_os_randomness_or_hsm: bool,
}

/// Policy violations in a declared secret-handling posture. Empty means
/// the *declared* posture is acceptable; it is not an audit of the code.
pub fn check_secret_handling(handling: &SecretHandling) -> Vec<&'static str> {
    let mut violations = Vec::new();
    if handling.secret_in_code {
        violations.push("secret material in code");
    }
    if handling.secret_in_logs_or_debug {
        violations.push("secret material in logs/Debug output");
    }
    if handling.secret_in_plaintext_file {
        violations.push("secret material in plaintext file");
    }
    if handling.deterministic_test_seed_in_production {
        violations.push("deterministic test seed used for production-labelled key");
    }
    if handling.shared_across_environments {
        violations.push("secret shared across environments");
    }
    if !handling.zeroize_on_drop {
        violations.push("no zeroize-on-drop for secret material (requirement unmet)");
    }
    if !handling.generation_from_os_randomness_or_hsm {
        violations.push("key generation not from OS randomness/HSM");
    }
    violations
}

/// One member algorithm of a (possibly hybrid) signer key. Revocation
/// fingerprints are per member: the same Ed25519 member
/// presented under hybrid-44, hybrid-65, or hybrid-Falcon, and the
/// same ML-DSA member presented PQ-only or hybrid, must produce the
/// same fingerprint, or revocation is evaded by switching scheme id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberKind {
    Ed25519,
    MlDsa44,
    MlDsa65,
    Falcon512Provisional,
}

impl MemberKind {
    fn domain(self) -> &'static [u8] {
        match self {
            MemberKind::Ed25519 => b"shc/pq-member-fingerprint/v1/ed25519",
            MemberKind::MlDsa44 => b"shc/pq-member-fingerprint/v1/ml-dsa-44",
            MemberKind::MlDsa65 => b"shc/pq-member-fingerprint/v1/ml-dsa-65",
            MemberKind::Falcon512Provisional => {
                b"shc/pq-member-fingerprint/v1/falcon512-provisional"
            }
        }
    }
    fn key_bytes(self) -> usize {
        match self {
            MemberKind::Ed25519 => ED25519_KEY_BYTES,
            MemberKind::MlDsa44 => MLDSA44_KEY_BYTES,
            MemberKind::MlDsa65 => MLDSA65_KEY_BYTES,
            MemberKind::Falcon512Provisional => FALCON512_KEY_BYTES,
        }
    }
}

/// Domain-separated fingerprint of one member key (exact size required).
/// This is the fingerprint revocation lists should carry.
pub fn member_fingerprint(kind: MemberKind, member_key: &[u8]) -> Result<[u8; 32]> {
    if member_key.len() != kind.key_bytes() {
        return Err(HardeningError::BadKeyMetadata {
            why: "member key length not exact for member kind",
        });
    }
    Ok(shc_core::hash::hash_domain(kind.domain(), &[member_key]))
}

/// Member fingerprints of an envelope signer key, in member order
/// (classical first for hybrid). Exact total key size required.
pub fn member_fingerprints(
    scheme: PqScheme,
    public_key: &[u8],
) -> Result<Vec<(MemberKind, [u8; 32])>> {
    if public_key.len() != scheme.key_bytes() {
        return Err(HardeningError::BadKeyMetadata {
            why: "public key length not exact for scheme",
        });
    }
    let pq_kind = match scheme {
        PqScheme::MlDsa44 | PqScheme::HybridEd25519MlDsa44 => MemberKind::MlDsa44,
        PqScheme::MlDsa65 | PqScheme::HybridEd25519MlDsa65 => MemberKind::MlDsa65,
        PqScheme::Falcon512Provisional | PqScheme::HybridEd25519Falcon512Provisional => {
            MemberKind::Falcon512Provisional
        }
    };
    if scheme.is_hybrid() {
        let (ed, pq) = public_key.split_at(ED25519_KEY_BYTES);
        Ok(vec![
            (
                MemberKind::Ed25519,
                member_fingerprint(MemberKind::Ed25519, ed)?,
            ),
            (pq_kind, member_fingerprint(pq_kind, pq)?),
        ])
    } else {
        Ok(vec![(pq_kind, member_fingerprint(pq_kind, public_key)?)])
    }
}

pub const MAX_REVOCATION_LIST: usize = 100_000;

/// Refuse envelopes with a revoked signer. A signer is revoked if
/// *any member* fingerprint ([`member_fingerprints`]) is listed, so
/// re-presenting a compromised member under another scheme id does
/// not evade revocation. The legacy whole-key
/// [`KeyMetadata::fingerprint_of`] value is also honoured so existing
/// revocation lists keep working; new lists should carry member
/// fingerprints. Bounded list; public fingerprints only.
pub fn check_signers_not_revoked(
    env: &PqEnvelope,
    revoked_fingerprints: &[[u8; 32]],
) -> Result<()> {
    if revoked_fingerprints.len() > MAX_REVOCATION_LIST {
        return Err(HardeningError::Oversized {
            what: "revocation list",
            len: revoked_fingerprints.len(),
            max: MAX_REVOCATION_LIST,
        });
    }
    if env.signers.len() > MAX_SIGNERS {
        return Err(HardeningError::Oversized {
            what: "envelope signer count",
            len: env.signers.len(),
            max: MAX_SIGNERS,
        });
    }
    let revoked: HashSet<&[u8; 32]> = revoked_fingerprints.iter().collect();
    for (index, signer) in env.signers.iter().enumerate() {
        let legacy_whole_key = shc_core::hash::sha256(&signer.key);
        if revoked.contains(&legacy_whole_key) {
            return Err(HardeningError::SignerRevoked { index });
        }
        for (_, fingerprint) in member_fingerprints(env.scheme, &signer.key)? {
            if revoked.contains(&fingerprint) {
                return Err(HardeningError::SignerRevoked { index });
            }
        }
    }
    Ok(())
}

// 6. Measured TPS / bandwidth accounting (inputs -> exact rates)

pub const MAX_MEASUREMENT_SAMPLES: usize = 10_000;
pub const MAX_MEASUREMENT_WORKERS: u32 = 1_024;

/// One measured run. Inputs are counts and elapsed time as observed by
/// the caller; this module computes rates from them and never invents a
/// measurement. `envelope_bytes` is the exact per-transaction wire size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasurementSample {
    pub scheme: PqScheme,
    pub tx_count: u64,
    pub envelope_bytes: u64,
    pub elapsed_ns: u64,
    pub workers: u32,
}

impl MeasurementSample {
    pub fn validate(&self) -> Result<()> {
        if self.tx_count == 0 {
            return Err(HardeningError::BadMeasurement {
                why: "tx_count is zero",
            });
        }
        if self.envelope_bytes == 0 {
            return Err(HardeningError::BadMeasurement {
                why: "envelope_bytes is zero",
            });
        }
        if self.elapsed_ns == 0 {
            return Err(HardeningError::BadMeasurement {
                why: "elapsed_ns is zero (rate would be infinite)",
            });
        }
        if self.workers == 0 || self.workers > MAX_MEASUREMENT_WORKERS {
            return Err(HardeningError::BadMeasurement {
                why: "workers out of bounds",
            });
        }
        Ok(())
    }
}

/// Exact rate as a reduced fraction (tx/sec = numerator/denominator),
/// alongside f64 renderings. The fraction is the exact value; f64 fields
/// are for display and are labelled as such by their names.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct RateAccounting {
    pub scheme: PqScheme,
    pub tx_count: u64,
    pub envelope_bytes: u64,
    pub workers: u32,
    /// Exact tx/sec, reduced: `tx_count * 1e9 / elapsed_ns`.
    pub tx_per_sec_numerator: u128,
    pub tx_per_sec_denominator: u128,
    pub tx_per_sec_f64: f64,
    pub per_worker_tx_per_sec_f64: f64,
    pub ns_per_tx_f64: f64,
    pub bytes_per_sec_f64: f64,
    pub mbit_per_sec_f64: f64,
    /// This is accounting over a caller-supplied measurement, not a model
    /// projection and not a mainnet TPS claim.
    pub is_measurement_accounting: bool,
    pub mainnet_admission_authorized: bool,
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Account one measured sample into exact rates.
pub fn account_measurement(sample: &MeasurementSample) -> Result<RateAccounting> {
    sample.validate()?;
    let numerator = u128::from(sample.tx_count)
        .checked_mul(1_000_000_000)
        .ok_or(HardeningError::ArithmeticOverflow {
            what: "tx_per_sec numerator",
        })?;
    let denominator = u128::from(sample.elapsed_ns);
    let divisor = gcd(numerator, denominator).max(1);
    let tx_per_sec = numerator as f64 / denominator as f64;
    let bytes_per_sec = tx_per_sec * sample.envelope_bytes as f64;
    Ok(RateAccounting {
        scheme: sample.scheme,
        tx_count: sample.tx_count,
        envelope_bytes: sample.envelope_bytes,
        workers: sample.workers,
        tx_per_sec_numerator: numerator / divisor,
        tx_per_sec_denominator: denominator / divisor,
        tx_per_sec_f64: tx_per_sec,
        per_worker_tx_per_sec_f64: tx_per_sec / f64::from(sample.workers),
        ns_per_tx_f64: sample.elapsed_ns as f64 / sample.tx_count as f64,
        bytes_per_sec_f64: bytes_per_sec,
        mbit_per_sec_f64: bytes_per_sec * 8.0 / 1e6,
        is_measurement_accounting: true,
        mainnet_admission_authorized: MAINNET_ADMISSION_AUTHORIZED,
    })
}

/// Summary over repeated measured runs of the same scheme/envelope size:
/// min/median/mean/max rate, population and sample variance, and
/// coefficient of variation, so run-to-run noise is reported, not hidden
/// behind a single best number.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct MeasurementSummary {
    pub scheme: PqScheme,
    pub envelope_bytes: u64,
    pub runs: usize,
    pub total_tx: u128,
    pub min_tx_per_sec_f64: f64,
    pub median_tx_per_sec_f64: f64,
    pub mean_tx_per_sec_f64: f64,
    pub max_tx_per_sec_f64: f64,
    /// Population variance of per-run tx/sec.
    pub variance_population_f64: f64,
    /// Sample variance (n-1); `None` for a single run.
    pub variance_sample_f64: Option<f64>,
    pub stddev_population_f64: f64,
    /// stddev / mean; high values mean the measurement is noise-dominated.
    pub coefficient_of_variation_f64: f64,
    pub mean_mbit_per_sec_f64: f64,
    pub mainnet_admission_authorized: bool,
}

pub fn summarize_measurements(samples: &[MeasurementSample]) -> Result<MeasurementSummary> {
    if samples.is_empty() || samples.len() > MAX_MEASUREMENT_SAMPLES {
        return Err(HardeningError::BadMeasurement {
            why: "sample count out of bounds",
        });
    }
    let first = samples[0];
    let mut rates = Vec::with_capacity(samples.len());
    let mut total_tx: u128 = 0;
    for sample in samples {
        sample.validate()?;
        if sample.scheme != first.scheme || sample.envelope_bytes != first.envelope_bytes {
            return Err(HardeningError::BadMeasurement {
                why: "mixed scheme/envelope_bytes in one summary",
            });
        }
        rates.push(account_measurement(sample)?.tx_per_sec_f64);
        total_tx = total_tx
            .checked_add(u128::from(sample.tx_count))
            .ok_or(HardeningError::ArithmeticOverflow { what: "total_tx" })?;
    }
    let n = rates.len() as f64;
    let mean = rates.iter().sum::<f64>() / n;
    let variance_population = rates.iter().map(|r| (r - mean) * (r - mean)).sum::<f64>() / n;
    let variance_sample = if rates.len() > 1 {
        Some(variance_population * n / (n - 1.0))
    } else {
        None
    };
    let mut sorted = rates.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = if sorted.len() % 2 == 1 {
        sorted[sorted.len() / 2]
    } else {
        (sorted[sorted.len() / 2 - 1] + sorted[sorted.len() / 2]) / 2.0
    };
    let stddev = variance_population.sqrt();
    Ok(MeasurementSummary {
        scheme: first.scheme,
        envelope_bytes: first.envelope_bytes,
        runs: samples.len(),
        total_tx,
        min_tx_per_sec_f64: sorted[0],
        median_tx_per_sec_f64: median,
        mean_tx_per_sec_f64: mean,
        max_tx_per_sec_f64: sorted[sorted.len() - 1],
        variance_population_f64: variance_population,
        variance_sample_f64: variance_sample,
        stddev_population_f64: stddev,
        coefficient_of_variation_f64: if mean > 0.0 { stddev / mean } else { 0.0 },
        mean_mbit_per_sec_f64: mean * first.envelope_bytes as f64 * 8.0 / 1e6,
        mainnet_admission_authorized: MAINNET_ADMISSION_AUTHORIZED,
    })
}

/// Model projection (NOT a measurement): exact wire cost at a target TPS.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct BandwidthProjection {
    pub envelope_bytes: u64,
    pub target_tps: u64,
    /// Exact: envelope_bytes * target_tps.
    pub bytes_per_sec_exact: u128,
    /// Exact: bytes_per_sec * 8.
    pub bits_per_sec_exact: u128,
    pub mbit_per_sec_f64: f64,
    pub gbit_per_sec_f64: f64,
    pub is_model_projection: bool,
    pub mainnet_admission_authorized: bool,
}

pub fn project_bandwidth(envelope_bytes: u64, target_tps: u64) -> Result<BandwidthProjection> {
    if envelope_bytes == 0 || target_tps == 0 {
        return Err(HardeningError::BadMeasurement {
            why: "envelope_bytes/target_tps must be non-zero",
        });
    }
    let bytes_per_sec = u128::from(envelope_bytes)
        .checked_mul(u128::from(target_tps))
        .ok_or(HardeningError::ArithmeticOverflow {
            what: "projected bytes/sec",
        })?;
    let bits_per_sec = bytes_per_sec
        .checked_mul(8)
        .ok_or(HardeningError::ArithmeticOverflow {
            what: "projected bits/sec",
        })?;
    Ok(BandwidthProjection {
        envelope_bytes,
        target_tps,
        bytes_per_sec_exact: bytes_per_sec,
        bits_per_sec_exact: bits_per_sec,
        mbit_per_sec_f64: bits_per_sec as f64 / 1e6,
        gbit_per_sec_f64: bits_per_sec as f64 / 1e9,
        is_model_projection: true,
        mainnet_admission_authorized: MAINNET_ADMISSION_AUTHORIZED,
    })
}

/// Model projection: whole workers needed to sustain `target_tps` at an
/// exact measured per-worker rate (fraction), assuming perfect scaling.
/// Real scaling is worse; this understates cost and says so by being a
/// projection, not a measurement.
pub fn workers_needed_for_target(
    target_tps: u64,
    per_worker_rate_numerator: u128,
    per_worker_rate_denominator: u128,
) -> Result<u128> {
    if target_tps == 0 || per_worker_rate_numerator == 0 || per_worker_rate_denominator == 0 {
        return Err(HardeningError::BadMeasurement {
            why: "target/rate must be non-zero",
        });
    }
    // ceil(target / (num/den)) = ceil(target*den / num)
    let scaled = u128::from(target_tps)
        .checked_mul(per_worker_rate_denominator)
        .ok_or(HardeningError::ArithmeticOverflow {
            what: "workers_needed scaling",
        })?;
    Ok(scaled.div_ceil(per_worker_rate_numerator))
}

// 7. Identity / account / threshold binding
//
// The envelope alone proves "some key signed". This section binds
// keys to accounts so authorization can prove "the required accounts
// signed, under their pinned schemes, with usable lifecycle state".
//
// Honest limits: this is a research-mode *model* of a key registry,
// held in memory by the caller. It is not consensus state, not
// distributed/gossiped, not persisted here, and no SIMD authorizes
// it for mainnet admission. Registration requires proof of
// possession of every hybrid member (a signed registration envelope),
// per-account scheme pinning is exact, and revocation is per member
// key. Deriving the required-signer set from a transaction message
// remains the caller's/protocol's job: the message here is opaque,
// so `RequiredSigners` is an explicit input, never guessed.

/// Opaque account identifier (32 bytes, Solana-pubkey-shaped; this
/// module does not claim it is a Solana account or derive it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId(pub [u8; 32]);

/// One registered key: account binding + pinned scheme + lifecycle
/// metadata. `metadata.fingerprint` must equal
/// `KeyMetadata::fingerprint_of(scheme, public_key)` and
/// `metadata.scheme` must equal `scheme`, checked at registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredKey {
    pub account: AccountId,
    pub scheme: PqScheme,
    pub public_key: Vec<u8>,
    pub metadata: KeyMetadata,
}

pub const MAX_REGISTRY_ENTRIES: usize = 100_000;
pub const MAX_REQUIRED_ACCOUNTS: usize = 64;

/// Canonical digest of full key metadata: every field that
/// registration would store, so authorization/PoP cannot be
/// front-run with altered state/expiry/storage/research-only/successor.
pub fn key_metadata_digest(metadata: &KeyMetadata) -> [u8; 32] {
    fn state_id(state: KeyState) -> u8 {
        match state {
            KeyState::Generated => 1,
            KeyState::Stored => 2,
            KeyState::Active => 3,
            KeyState::RotatingVerifyOnly => 4,
            KeyState::Suspended => 5,
            KeyState::Revoked => 6,
            KeyState::Expired => 7,
            KeyState::Destroyed => 8,
        }
    }
    fn storage_id(storage: KeyStorageClass) -> u8 {
        match storage {
            KeyStorageClass::Hsm => 1,
            KeyStorageClass::Kms => 2,
            KeyStorageClass::OsKeychain => 3,
            KeyStorageClass::EncryptedFile => 4,
            KeyStorageClass::MemoryOnlyTest => 5,
            KeyStorageClass::Unknown => 6,
        }
    }
    let expires = metadata.expires_slot.map_or([0u8; 9], |slot| {
        let mut e = [0u8; 9];
        e[0] = 1;
        e[1..].copy_from_slice(&slot.to_be_bytes());
        e
    });
    let successor = metadata.successor_fingerprint.map_or([0u8; 33], |fp| {
        let mut e = [0u8; 33];
        e[0] = 1;
        e[1..].copy_from_slice(&fp);
        e
    });
    shc_core::hash::hash_domain(
        b"shc/pq-key-metadata/v1",
        &[
            &metadata.fingerprint,
            &[metadata.scheme.id()],
            &[state_id(metadata.state)],
            &[storage_id(metadata.storage)],
            &metadata.created_slot.to_be_bytes(),
            &expires,
            &successor,
            &[u8::from(metadata.research_only)],
        ],
    )
}

/// Canonical registration message (v2) a proof-of-possession
/// envelope and account-owner authorization must sign: binds account,
/// scheme, key fingerprint, full metadata digest, and registry nonce.
pub fn registration_message(
    account: AccountId,
    scheme: PqScheme,
    public_key: &[u8],
    metadata: &KeyMetadata,
    registry_nonce: u64,
) -> Vec<u8> {
    let fingerprint = shc_core::hash::sha256(public_key);
    let metadata_digest = key_metadata_digest(metadata);
    let mut out = Vec::new();
    let mut push = |bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    push(b"shc/pq-registration/v2");
    push(&account.0);
    push(&[scheme.id()]);
    push(&fingerprint);
    push(&metadata_digest);
    push(&registry_nonce.to_be_bytes());
    out
}

/// Account-owner authorization for [`PqKeyRegistry::register_authorized`]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationAuthority {
    /// Ed25519 signature by the account authority; the pubkey must
    /// equal the account id bytes.
    AccountEd25519 {
        authority_pubkey: [u8; 32],
        signature: [u8; 64],
    },
    /// Envelope signed by an already-registered usable key of the
    /// same account, over the registration message.
    ExistingKeyEnvelope(Vec<u8>),
}

/// In-memory identity registry (research model; see section docs).
/// Entries are never removed: revoked/expired keys stay visible so
/// the same member key can never be silently re-registered, and
/// member-fingerprint lookup is hash-indexed (no linear scan per
/// signer on the authorize path).
#[derive(Debug)]
pub struct PqKeyRegistry {
    entries: Vec<RegisteredKey>,
    by_member: HashMap<[u8; 32], usize>,
    revoked_members: Vec<[u8; 32]>,
    revoked_set: HashSet<[u8; 32]>,
    used_pop_digests: HashSet<[u8; 32]>,
    capacity: usize,
    /// Strict registries refuse plain `register` (operator
    /// bootstrap, PoP only) and require account-owner authorization
    /// via `register_authorized`.
    strict_authorization: bool,
    /// Cached pin digest, invalidated on every mutation.
    cached_pin: RefCell<Option<[u8; 32]>>,
}

impl PqKeyRegistry {
    /// Capacity clamped to [`MAX_REGISTRY_ENTRIES`].
    pub fn new(capacity: usize) -> Self {
        PqKeyRegistry {
            entries: Vec::new(),
            by_member: HashMap::new(),
            revoked_members: Vec::new(),
            revoked_set: HashSet::new(),
            used_pop_digests: HashSet::new(),
            capacity: capacity.min(MAX_REGISTRY_ENTRIES),
            strict_authorization: false,
            cached_pin: RefCell::new(None),
        }
    }

    /// Strict registry: plain [`Self::register`] is refused;
    /// every registration must carry account-owner authorization
    /// through [`Self::register_authorized`]. New deployments that
    /// expose registration to untrusted callers must use this.
    pub fn new_strict(capacity: usize) -> Self {
        let mut registry = Self::new(capacity);
        registry.strict_authorization = true;
        registry
    }

    pub fn is_strict(&self) -> bool {
        self.strict_authorization
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn revoked_members(&self) -> &[[u8; 32]] {
        &self.revoked_members
    }
    /// O(signers) revocation check via maintained index.
    fn check_env_not_revoked(&self, env: &PqEnvelope) -> Result<()> {
        for (index, signer) in env.signers.iter().enumerate() {
            if self
                .revoked_set
                .contains(&shc_core::hash::sha256(&signer.key))
            {
                return Err(HardeningError::SignerRevoked { index });
            }
            for (_, fp) in member_fingerprints(env.scheme, &signer.key)? {
                if self.revoked_set.contains(&fp) {
                    return Err(HardeningError::SignerRevoked { index });
                }
            }
        }
        Ok(())
    }

    pub fn entries_for_account(&self, account: AccountId) -> Vec<&RegisteredKey> {
        self.entries
            .iter()
            .filter(|e| e.account == account)
            .collect()
    }

    /// Canonical digest of every authorization-relevant registry
    /// fact: strict-authorization mode, and for each entry (sorted,
    /// so registration order does not matter) account, pinned
    /// scheme, public-key digest, and lifecycle metadata (state,
    /// storage class, created/expiry slots, successor, research-only
    /// label), plus the sorted member-revocation list.
    ///
    /// Pin this digest when arming a controlled activation
    /// ([`authorize_bound_activated`]): any later registration,
    /// rotation, suspension, revocation, or revocation-list change
    /// changes the digest and authorization fails closed with
    /// [`HardeningError::RegistryPinMismatch`] until an operator
    /// explicitly re-pins. The used-PoP digest set is excluded: it
    /// only grows alongside a registration, which already changes
    /// this digest. This is an integrity pin over caller-held state,
    /// not a signature and not consensus state.
    fn invalidate_pin(&self) {
        *self.cached_pin.borrow_mut() = None;
    }
    pub fn pin_digest(&self) -> [u8; 32] {
        if let Some(cached) = *self.cached_pin.borrow() {
            return cached;
        }
        let digest = self.compute_pin_digest();
        *self.cached_pin.borrow_mut() = Some(digest);
        digest
    }
    fn compute_pin_digest(&self) -> [u8; 32] {
        fn state_id(state: KeyState) -> u8 {
            match state {
                KeyState::Generated => 1,
                KeyState::Stored => 2,
                KeyState::Active => 3,
                KeyState::RotatingVerifyOnly => 4,
                KeyState::Suspended => 5,
                KeyState::Revoked => 6,
                KeyState::Expired => 7,
                KeyState::Destroyed => 8,
            }
        }
        fn storage_id(storage: KeyStorageClass) -> u8 {
            match storage {
                KeyStorageClass::Hsm => 1,
                KeyStorageClass::Kms => 2,
                KeyStorageClass::OsKeychain => 3,
                KeyStorageClass::EncryptedFile => 4,
                KeyStorageClass::MemoryOnlyTest => 5,
                KeyStorageClass::Unknown => 6,
            }
        }
        let mut entry_digests: Vec<[u8; 32]> = self
            .entries
            .iter()
            .map(|entry| {
                let metadata = &entry.metadata;
                let key_digest = shc_core::hash::sha256(&entry.public_key);
                let expires = metadata.expires_slot.map_or([0u8; 9], |slot| {
                    let mut encoded = [0u8; 9];
                    encoded[0] = 1;
                    encoded[1..].copy_from_slice(&slot.to_be_bytes());
                    encoded
                });
                let successor = metadata.successor_fingerprint.map_or([0u8; 33], |fp| {
                    let mut encoded = [0u8; 33];
                    encoded[0] = 1;
                    encoded[1..].copy_from_slice(&fp);
                    encoded
                });
                shc_core::hash::hash_domain(
                    b"shc/pq-registry-entry/v1",
                    &[
                        &entry.account.0,
                        &[entry.scheme.id()],
                        &key_digest,
                        &metadata.fingerprint,
                        &[metadata.scheme.id()],
                        &[state_id(metadata.state)],
                        &[storage_id(metadata.storage)],
                        &metadata.created_slot.to_be_bytes(),
                        &expires,
                        &successor,
                        &[u8::from(metadata.research_only)],
                    ],
                )
            })
            .collect();
        entry_digests.sort_unstable();
        let mut revoked = self.revoked_members.clone();
        revoked.sort_unstable();
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(3 + entry_digests.len() + revoked.len());
        parts.push(vec![u8::from(self.strict_authorization)]);
        parts.push((entry_digests.len() as u64).to_be_bytes().to_vec());
        parts.extend(entry_digests.iter().map(|digest| digest.to_vec()));
        parts.push((revoked.len() as u64).to_be_bytes().to_vec());
        parts.extend(revoked.iter().map(|fingerprint| fingerprint.to_vec()));
        let part_refs: Vec<&[u8]> = parts.iter().map(|part| part.as_slice()).collect();
        shc_core::hash::hash_domain(b"shc/pq-registry-pin/v1", &part_refs)
    }

    /// Register a key with proof of possession. `pop_envelope` must be
    /// a canonical single-signer envelope under `entry.scheme`, in
    /// `expected_domain`, valid at `current_slot`, whose signer key is
    /// exactly `entry.public_key` and whose message is exactly
    /// [`registration_message`] for this account/scheme/key/nonce;
    /// both hybrid members must verify (the envelope verifier always
    /// evaluates both). A PoP envelope digest is single-use.
    ///
    /// Refused: over capacity; metadata not bound to the key/scheme;
    /// state other than Stored/Active; any member key already
    /// registered (to any account, including this one — rotation
    /// requires fresh member keys) or already revoked; a different
    /// scheme for an account that still has a live (Stored/Active/
    /// Rotating/Suspended) key — the account pin changes only after
    /// the old key is revoked/expired/destroyed.
    ///
    /// Registration performs one PQ verification; callers must
    /// rate-limit it like any unauthenticated verify.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &mut self,
        entry: RegisteredKey,
        pop_envelope: &[u8],
        expected_domain: &[u8],
        current_slot: u64,
        registry_nonce: u64,
    ) -> Result<()> {
        if self.strict_authorization {
            return Err(HardeningError::RegistryRejected {
                why: "strict registry: register_authorized with account-owner authorization required (D-01)",
            });
        }
        self.register_inner(
            entry,
            pop_envelope,
            expected_domain,
            current_slot,
            registry_nonce,
        )
    }

    /// Register with account-owner authorization. In
    /// addition to the new key's proof of possession, the caller
    /// must present authorization over the same
    /// [`registration_message`]: either an Ed25519 signature by the
    /// account authority key (`authority_pubkey` must equal the
    /// account id bytes, the Solana account-as-pubkey model), or a
    /// single-signer envelope signed by an already-registered,
    /// currently usable key of the same account. Exactly one form
    /// must be supplied. This prevents squatting/adding a key to a
    /// victim account with only the attacker's own PoP.
    #[allow(clippy::too_many_arguments)]
    pub fn register_authorized(
        &mut self,
        entry: RegisteredKey,
        pop_envelope: &[u8],
        expected_domain: &[u8],
        current_slot: u64,
        registry_nonce: u64,
        authority: &RegistrationAuthority,
    ) -> Result<()> {
        let message = registration_message(
            entry.account,
            entry.scheme,
            &entry.public_key,
            &entry.metadata,
            registry_nonce,
        );
        let authorized = match authority {
            RegistrationAuthority::AccountEd25519 {
                authority_pubkey,
                signature,
            } => {
                *authority_pubkey == entry.account.0
                    && shc_core::auth::verify_signature(authority_pubkey, signature, &message)
            }
            RegistrationAuthority::ExistingKeyEnvelope(bytes) => {
                let Ok(env) = check_canonical_envelope(bytes) else {
                    return Err(HardeningError::RegistryRejected {
                        why: "authority envelope not canonical",
                    });
                };
                env.domain == expected_domain
                    && current_slot >= env.slot
                    && current_slot <= env.expiry_slot
                    && env.signers.len() == 1
                    && env.message == message
                    && env.signers[0].key != entry.public_key
                    && self.entries.iter().any(|existing| {
                        existing.account == entry.account
                            && existing.scheme == env.scheme
                            && existing.public_key == env.signers[0].key
                            && existing.metadata.can_verify_new(current_slot)
                            // Emergency-revoked member cannot authorize.
                            && member_fingerprints(existing.scheme, &existing.public_key)
                                .is_ok_and(|members| {
                                    members.iter().all(|(_, fp)| {
                                        !self.revoked_set.contains(fp)
                                    })
                                })
                    })
                    && verify_envelope_signatures(&env).is_ok()
            }
        };
        if !authorized {
            return Err(HardeningError::RegistryRejected {
                why: "account-owner authorization missing or invalid (D-01)",
            });
        }
        self.register_inner(
            entry,
            pop_envelope,
            expected_domain,
            current_slot,
            registry_nonce,
        )
    }

    fn register_inner(
        &mut self,
        entry: RegisteredKey,
        pop_envelope: &[u8],
        expected_domain: &[u8],
        current_slot: u64,
        registry_nonce: u64,
    ) -> Result<()> {
        let rejected = |why: &'static str| HardeningError::RegistryRejected { why };
        if self.entries.len() >= self.capacity {
            return Err(rejected("registry at capacity"));
        }
        entry.metadata.validate()?;
        if entry.metadata.scheme != entry.scheme {
            return Err(rejected("metadata scheme does not match pinned scheme"));
        }
        if entry.metadata.fingerprint
            != KeyMetadata::fingerprint_of(entry.scheme, &entry.public_key)?
        {
            return Err(rejected("metadata fingerprint does not match public key"));
        }
        if !matches!(entry.metadata.state, KeyState::Stored | KeyState::Active) {
            return Err(rejected("only Stored/Active keys may register"));
        }
        let members = member_fingerprints(entry.scheme, &entry.public_key)?;
        for (_, fingerprint) in &members {
            if self.by_member.contains_key(fingerprint) {
                return Err(rejected(
                    "member key already registered (fresh member keys required)",
                ));
            }
            if self.revoked_set.contains(fingerprint) {
                return Err(rejected("member key is revoked"));
            }
        }
        for existing in &self.entries {
            if existing.account == entry.account
                && existing.scheme != entry.scheme
                && matches!(
                    existing.metadata.state,
                    KeyState::Stored
                        | KeyState::Active
                        | KeyState::RotatingVerifyOnly
                        | KeyState::Suspended
                )
            {
                return Err(rejected(
                    "account scheme pin conflict: revoke/expire the live key first",
                ));
            }
        }
        // Proof of possession of every member.
        let pop_invalid = |why: &'static str| HardeningError::RegistrationPopInvalid { why };
        let env = check_canonical_envelope(pop_envelope)
            .map_err(|_| pop_invalid("PoP envelope not canonical"))?;
        if env.scheme != entry.scheme {
            return Err(pop_invalid("PoP scheme does not match pinned scheme"));
        }
        if env.domain != expected_domain {
            return Err(pop_invalid("PoP domain mismatch"));
        }
        if current_slot < env.slot || current_slot > env.expiry_slot {
            return Err(pop_invalid("PoP envelope outside its slot window"));
        }
        if env.signers.len() != 1 || env.signers[0].key != entry.public_key {
            return Err(pop_invalid("PoP signer is not exactly the registered key"));
        }
        if env.message
            != registration_message(
                entry.account,
                entry.scheme,
                &entry.public_key,
                &entry.metadata,
                registry_nonce,
            )
        {
            return Err(pop_invalid(
                "PoP message does not bind account/scheme/key/metadata/nonce",
            ));
        }
        let pop_digest = envelope_digest(pop_envelope);
        if self.used_pop_digests.contains(&pop_digest) {
            return Err(pop_invalid("PoP envelope already used (single-use)"));
        }
        verify_envelope_signatures(&env)
            .map_err(|_| pop_invalid("PoP signature member did not verify"))?;
        let index = self.entries.len();
        for (_, fingerprint) in members {
            self.by_member.insert(fingerprint, index);
        }
        self.used_pop_digests.insert(pop_digest);
        self.entries.push(entry);
        self.invalidate_pin();
        Ok(())
    }

    /// Emergency-revoke one member fingerprint: every presentation
    /// containing that member is refused from now on, under any
    /// scheme id. Idempotent; bounded list.
    pub fn revoke_member(&mut self, fingerprint: [u8; 32]) -> Result<()> {
        if self.revoked_members.contains(&fingerprint) {
            return Ok(());
        }
        if self.revoked_members.len() >= MAX_REVOCATION_LIST {
            return Err(HardeningError::Oversized {
                what: "revocation list",
                len: self.revoked_members.len(),
                max: MAX_REVOCATION_LIST,
            });
        }
        self.revoked_members.push(fingerprint);
        self.revoked_set.insert(fingerprint);
        // Matching entries leave usable states immediately.
        for entry in &mut self.entries {
            if entry.metadata.state != KeyState::Destroyed
                && member_fingerprints(entry.scheme, &entry.public_key)
                    .is_ok_and(|m| m.iter().any(|(_, fp)| *fp == fingerprint))
            {
                entry.metadata.state = KeyState::Revoked;
            }
        }
        self.invalidate_pin();
        Ok(())
    }

    /// Revoke every key of an account and revoke all their member
    /// fingerprints. Returns how many keys changed state.
    pub fn revoke_account(&mut self, account: AccountId) -> Result<usize> {
        // Compute every fallible step before mutating, so a
        // revocation-list capacity failure leaves state untouched.
        let mut to_revoke: Vec<[u8; 32]> = Vec::new();
        for entry in &self.entries {
            if entry.account != account {
                continue;
            }
            if let Ok(members) = member_fingerprints(entry.scheme, &entry.public_key) {
                for (_, fp) in members {
                    if !self.revoked_set.contains(&fp) && !to_revoke.contains(&fp) {
                        to_revoke.push(fp);
                    }
                }
            }
        }
        if self.revoked_members.len() + to_revoke.len() > MAX_REVOCATION_LIST {
            return Err(HardeningError::Oversized {
                what: "revocation list",
                len: self.revoked_members.len() + to_revoke.len(),
                max: MAX_REVOCATION_LIST,
            });
        }
        let mut changed = 0;
        for entry in &mut self.entries {
            if entry.account == account
                && entry.metadata.transition(KeyEvent::Revoke, false).is_ok()
            {
                changed += 1;
            }
        }
        self.revoked_set.extend(to_revoke.iter().copied());
        self.revoked_members.extend(to_revoke);
        self.invalidate_pin();
        Ok(changed)
    }

    /// Set the rotation successor fingerprint for one registered key
    /// (identified by account + legacy whole-key fingerprint), so
    /// `BeginRotation` can proceed through [`Self::transition_key`].
    pub fn set_successor(
        &mut self,
        account: AccountId,
        fingerprint: [u8; 32],
        successor_fingerprint: [u8; 32],
    ) -> Result<()> {
        // Validate-then-mutate. Successor must exist for the
        // same account, be usable (Stored/Active), differ from the
        // key, the key must not be terminal, and an existing
        // different successor is not silently overwritten.
        let index = self
            .entries
            .iter()
            .position(|e| e.account == account && e.metadata.fingerprint == fingerprint)
            .ok_or(HardeningError::RegistryRejected {
                why: "no such registered key",
            })?;
        let entry = &self.entries[index];
        if matches!(
            entry.metadata.state,
            KeyState::Revoked | KeyState::Destroyed | KeyState::Expired
        ) {
            return Err(HardeningError::RegistryRejected {
                why: "cannot set successor on a terminal/expired key",
            });
        }
        if let Some(existing) = entry.metadata.successor_fingerprint {
            if existing != successor_fingerprint {
                return Err(HardeningError::RegistryRejected {
                    why: "successor already set to a different key",
                });
            }
            return Ok(());
        }
        let successor_ok = self.entries.iter().any(|e| {
            e.account == account
                && e.metadata.fingerprint == successor_fingerprint
                && e.metadata.fingerprint != fingerprint
                && matches!(e.metadata.state, KeyState::Stored | KeyState::Active)
                && e.metadata.validate().is_ok()
        });
        if !successor_ok {
            return Err(HardeningError::RegistryRejected {
                why: "successor does not exist for this account or is not usable",
            });
        }
        let mut trial = self.entries[index].metadata.clone();
        trial.successor_fingerprint = Some(successor_fingerprint);
        trial.validate()?;
        self.entries[index].metadata.successor_fingerprint = Some(successor_fingerprint);
        self.invalidate_pin();
        Ok(())
    }

    /// Apply a lifecycle event to one registered key. `Revoke` also
    /// revokes its member fingerprints. Lifecycle state is enforced
    /// by [`authorize_bound`], not merely modelled.
    pub fn transition_key(
        &mut self,
        account: AccountId,
        fingerprint: [u8; 32],
        event: KeyEvent,
        zeroization_attested: bool,
    ) -> Result<KeyState> {
        let index = self
            .entries
            .iter()
            .position(|e| e.account == account && e.metadata.fingerprint == fingerprint)
            .ok_or(HardeningError::RegistryRejected {
                why: "no such registered key",
            })?;
        // For Revoke, check revocation capacity before the
        // lifecycle transition, so failure cannot strand the key
        // Revoked-but-members-unrevoked with no retry path.
        let mut to_revoke: Vec<[u8; 32]> = Vec::new();
        if event == KeyEvent::Revoke {
            let entry = &self.entries[index];
            for (_, fp) in member_fingerprints(entry.scheme, &entry.public_key)? {
                if !self.revoked_set.contains(&fp) && !to_revoke.contains(&fp) {
                    to_revoke.push(fp);
                }
            }
            if self.revoked_members.len() + to_revoke.len() > MAX_REVOCATION_LIST {
                return Err(HardeningError::Oversized {
                    what: "revocation list",
                    len: self.revoked_members.len() + to_revoke.len(),
                    max: MAX_REVOCATION_LIST,
                });
            }
        }
        let state = self.entries[index]
            .metadata
            .transition(event, zeroization_attested)?;
        self.revoked_set.extend(to_revoke.iter().copied());
        self.revoked_members.extend(to_revoke);
        self.invalidate_pin();
        Ok(state)
    }

    /// Registry index for an envelope signer, if *every* member maps
    /// to the same registered entry. Mixed-member presentations
    /// (classical member of one key + PQ member of another) and
    /// unknown members return `None`. Scheme equality is *not*
    /// required here so the caller can report a pin mismatch for a
    /// known key presented under the wrong scheme.
    fn lookup_index(&self, scheme: PqScheme, public_key: &[u8]) -> Option<usize> {
        let members = member_fingerprints(scheme, public_key).ok()?;
        let mut found: Option<usize> = None;
        for (_, fingerprint) in &members {
            let index = *self.by_member.get(fingerprint)?;
            match found {
                None => found = Some(index),
                Some(prev) if prev != index => return None,
                _ => {}
            }
        }
        found
    }
}

/// Required-signer / threshold rule for one authorization, derived by
/// the caller from the transaction message (the message is opaque to
/// this layer). Fee payer must be first in `required` (mirroring the
/// Ed25519 path) and must sign; at least `threshold` distinct
/// required accounts must sign; no signer outside `required`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredSigners {
    pub fee_payer: AccountId,
    pub required: Vec<AccountId>,
    pub threshold: usize,
}

impl RequiredSigners {
    pub fn validate(&self) -> Result<()> {
        let bad = |why: &'static str| HardeningError::RegistryRejected { why };
        if self.required.is_empty() || self.required.len() > MAX_REQUIRED_ACCOUNTS {
            return Err(bad("required account count out of bounds"));
        }
        if self.required[0] != self.fee_payer {
            return Err(bad("fee payer must be first required account"));
        }
        if self.threshold == 0 || self.threshold > self.required.len() {
            return Err(bad("threshold out of bounds"));
        }
        if self.threshold > MAX_SIGNERS {
            return Err(bad("threshold exceeds envelope signer cap"));
        }
        let unique: HashSet<AccountId> = self.required.iter().copied().collect();
        if unique.len() != self.required.len() {
            return Err(bad("duplicate required account"));
        }
        Ok(())
    }
}

/// Strict binding for the bound path: every field required, no
/// `Option` that silently skips a check when forgotten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictBinding {
    pub domain: Vec<u8>,
    pub current_slot: u64,
    pub batch_id: u64,
    pub message_sha256: [u8; 32],
}

/// Successful bound authorization. Fields are private with accessors
/// and `mainnet_admission_authorized` is a constant-`false` method,
/// not a settable field, so this type cannot be forged into a
/// mainnet claim by construction (for this new type).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundAuthorized {
    authorized: PqResearchAuthorized,
    accounts: Vec<AccountId>,
    fee_payer: AccountId,
    threshold: usize,
}

impl BoundAuthorized {
    pub fn authorized(&self) -> &PqResearchAuthorized {
        &self.authorized
    }
    /// Distinct signing accounts, in envelope signer order.
    pub fn accounts(&self) -> &[AccountId] {
        &self.accounts
    }
    pub fn fee_payer(&self) -> AccountId {
        self.fee_payer
    }
    pub fn threshold(&self) -> usize {
        self.threshold
    }
    pub fn research_only(&self) -> bool {
        true
    }
    pub fn mainnet_admission_authorized(&self) -> bool {
        MAINNET_ADMISSION_AUTHORIZED
    }
}

/// Identity-bound research authorization. Cheap checks first,
/// PQ verification last:
/// canonical envelope + signer canonicality, strict domain/slot/
/// batch/message binding, hybrid/Falcon policy gate, member-level
/// revocation, then per signer: registered identity (unknown or
/// mixed-member keys refused), exact per-account scheme pin,
/// lifecycle usability at `current_slot`, account in the required
/// set, distinct accounts; then fee-payer-present and threshold.
/// Only then does it delegate to
/// [`authorize_pq_research_with_store`] (rewind guard, expected
/// batch, both replay identities, cost budget charged before
/// verification, both members verified, replay recorded after
/// verification, store errors fail closed).
///
/// Success is research-only. It does not authorize mainnet
/// admission, and the registry/replay store behind it are caller-held
/// models until a SIMD + consensus-state design exists.
#[allow(clippy::too_many_arguments)]
pub fn authorize_bound<S: ReplayStore>(
    bytes: &[u8],
    config: &PqResearchConfig,
    policy: &HybridPolicy,
    expected: &StrictBinding,
    registry: &PqKeyRegistry,
    requirement: &RequiredSigners,
    store: &mut S,
    slot_guard: &mut MonotonicSlot,
    budget: &mut VerifyCostBudget,
) -> Result<BoundAuthorized> {
    authorize_bound_inner(
        bytes,
        config,
        policy,
        expected,
        registry,
        requirement,
        store,
        slot_guard,
        budget,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn authorize_bound_inner<S: ReplayStore>(
    bytes: &[u8],
    config: &PqResearchConfig,
    policy: &HybridPolicy,
    expected: &StrictBinding,
    registry: &PqKeyRegistry,
    requirement: &RequiredSigners,
    store: &mut S,
    slot_guard: &mut MonotonicSlot,
    budget: &mut VerifyCostBudget,
    activation: Option<&PqActivation>,
) -> Result<BoundAuthorized> {
    requirement.validate()?;
    let env = check_canonical_envelope(bytes)?;
    check_envelope_signers_canonical(&env)?;
    if env.domain != expected.domain {
        return Err(HardeningError::BindingMismatch { what: "domain" });
    }
    if expected.current_slot < env.slot {
        return Err(HardeningError::BindingMismatch {
            what: "slot not yet valid",
        });
    }
    if expected.current_slot > env.expiry_slot {
        return Err(HardeningError::BindingMismatch {
            what: "slot expired",
        });
    }
    if env.batch_id != expected.batch_id {
        return Err(HardeningError::BindingMismatch { what: "batch_id" });
    }
    if shc_core::hash::sha256(&env.message) != expected.message_sha256 {
        return Err(HardeningError::BindingMismatch { what: "message" });
    }
    if env.scheme.is_falcon_provisional() && !policy.allow_falcon_provisional {
        return Err(HardeningError::PolicyRejected {
            why: "Falcon-512 provisional without explicit opt-in",
        });
    }
    if policy.require_hybrid && !env.scheme.is_hybrid() {
        return Err(HardeningError::PolicyRejected {
            why: "PQ-only scheme while policy requires hybrid",
        });
    }
    registry.check_env_not_revoked(&env)?;
    let mut accounts: Vec<AccountId> = Vec::with_capacity(env.signers.len());
    for (index, signer) in env.signers.iter().enumerate() {
        let entry_index = registry
            .lookup_index(env.scheme, &signer.key)
            .ok_or(HardeningError::UnknownSigner { index })?;
        let entry = &registry.entries[entry_index];
        if entry.scheme != env.scheme || entry.public_key != signer.key {
            // Known member(s), wrong presentation: exact pin refuses
            // downgrade, upgrade-substitution, and member mixing.
            check_scheme_transition(entry.scheme, env.scheme)?;
            return Err(HardeningError::SchemePinMismatch { index });
        }
        if !entry.metadata.can_verify_new(expected.current_slot) {
            return Err(HardeningError::KeyNotUsable {
                index,
                state: entry.metadata.state,
            });
        }
        if !requirement.required.contains(&entry.account) {
            return Err(HardeningError::UnauthorizedAccount { index });
        }
        if accounts.contains(&entry.account) {
            return Err(HardeningError::DuplicateAccount { index });
        }
        accounts.push(entry.account);
    }
    if !accounts.contains(&requirement.fee_payer) {
        return Err(HardeningError::FeePayerMissing);
    }
    if accounts.len() < requirement.threshold {
        return Err(HardeningError::ThresholdNotMet {
            have: accounts.len(),
            need: requirement.threshold,
        });
    }
    // Activated path re-checks the pin at delegation time (defense
    // in depth over the wrapper's pre-checks) and derives its config
    // from the activation, ignoring the caller's config entirely.
    let authorized = match activation {
        Some(activation) => authorize_pq_research_activated(
            bytes,
            activation,
            expected.current_slot,
            expected.batch_id,
            store,
            slot_guard,
            budget,
        )?,
        None => authorize_pq_research_with_store(
            bytes,
            config,
            expected.current_slot,
            expected.batch_id,
            store,
            slot_guard,
            budget,
        )?,
    };
    Ok(BoundAuthorized {
        authorized,
        accounts,
        fee_payer: requirement.fee_payer,
        threshold: requirement.threshold,
    })
}

/// Successful controlled-activation bound authorization: the
/// [`BoundAuthorized`] result plus the exact pins it was authorized
/// under (activation id, genesis hash, epoch, registry pin), so a
/// receipt can never be silently re-attributed to another cluster,
/// epoch, or registry state. Private fields; research-only, never
/// mainnet admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivatedBoundAuthorized {
    bound: BoundAuthorized,
    activation_id: [u8; 32],
    genesis_hash: [u8; 32],
    epoch: u64,
    registry_pin: [u8; 32],
}

impl ActivatedBoundAuthorized {
    pub fn bound(&self) -> &BoundAuthorized {
        &self.bound
    }
    pub fn activation_id(&self) -> [u8; 32] {
        self.activation_id
    }
    pub fn genesis_hash(&self) -> [u8; 32] {
        self.genesis_hash
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn registry_pin(&self) -> [u8; 32] {
        self.registry_pin
    }
    /// Revalidate this receipt against the epoch kill switch: an
    /// authorization issued before a halt must not be acted on
    /// after it. Callers that hold a receipt across any await/queue
    /// boundary must call this immediately before acting; `Err`
    /// means the epoch was halted in this process and the receipt
    /// is dead, however valid it was when issued.
    pub fn ensure_epoch_not_halted(&self) -> Result<()> {
        if activation_epoch_is_halted(self.genesis_hash, self.epoch) {
            return Err(HardeningError::Auth(PqAuthError::ActivationRefused(
                "activation epoch halted (kill switch); receipt no longer valid",
            )));
        }
        Ok(())
    }
    pub fn research_only(&self) -> bool {
        true
    }
    pub fn mainnet_admission_authorized(&self) -> bool {
        MAINNET_ADMISSION_AUTHORIZED
    }
}

/// Identity-bound authorization under a controlled activation: the
/// devnet-trial entry point, composing every pin in one call.
///
/// The caller supplies no config and no policy — both are derived
/// from the [`PqActivation`] pin — and must supply the registry
/// digest pinned when the activation was armed
/// ([`PqKeyRegistry::pin_digest`]). Checks, all fail-closed and
/// burn-free on refusal (no replay record, no verify budget, no
/// slot-guard advance): activation active at `expected.current_slot`;
/// registry state still exactly the pinned state
/// ([`HardeningError::RegistryPinMismatch`] otherwise — a key added,
/// rotated, suspended, or revoked after arming stops authorization
/// until an operator explicitly re-pins); `expected.domain` equal to
/// the activation domain (pinned genesis + epoch); envelope domain/
/// scheme/window matching the activation pin. Only then does it run
/// the [`authorize_bound`] checks (strict binding, per-account
/// scheme pin, lifecycle, threshold/fee-payer, both replay
/// identities, budget-before-verify, both hybrid members),
/// delegating through
/// [`crate::pq_auth::authorize_pq_research_activated`] so the pin is
/// re-checked at authorization time.
///
/// Cross-cluster/cross-epoch replay fails because the domain (hence
/// signature context and message replay identity) is derived from
/// genesis + epoch; same-activation re-signing of the same message
/// fails on the message replay identity. Success is research-only
/// and authorizes no mainnet admission; the activation, registry,
/// and replay store are caller-held models, not consensus state.
#[allow(clippy::too_many_arguments)]
pub fn authorize_bound_activated<S: ReplayStore>(
    bytes: &[u8],
    activation: &PqActivation,
    pinned_registry_digest: [u8; 32],
    expected: &StrictBinding,
    registry: &PqKeyRegistry,
    requirement: &RequiredSigners,
    store: &mut S,
    slot_guard: &mut MonotonicSlot,
    budget: &mut VerifyCostBudget,
) -> Result<ActivatedBoundAuthorized> {
    activation.check_active(expected.current_slot)?;
    if registry.pin_digest() != pinned_registry_digest {
        return Err(HardeningError::RegistryPinMismatch);
    }
    let Some(domain) = activation.domain() else {
        // check_active already refused a disabled activation.
        return Err(HardeningError::Auth(PqAuthError::ActivationRefused(
            "activation disabled",
        )));
    };
    if expected.domain != domain {
        return Err(HardeningError::BindingMismatch {
            what: "domain does not match pinned activation (genesis/epoch)",
        });
    }
    let env = check_canonical_envelope(bytes)?;
    activation.check_envelope(&env, expected.current_slot)?;
    let config = activation.derived_config();
    let policy = HybridPolicy {
        require_hybrid: true,
        allow_falcon_provisional: config.allow_falcon_provisional,
    };
    let bound = authorize_bound_inner(
        bytes,
        &config,
        &policy,
        expected,
        registry,
        requirement,
        store,
        slot_guard,
        budget,
        Some(activation),
    )?;
    // Receipt linearization point: a halt pulled while the bound
    // checks/verification ran refuses the receipt even though the
    // inner authorization succeeded (its replay records stay
    // written, fail-closed). Holders must still revalidate with
    // `ActivatedBoundAuthorized::ensure_epoch_not_halted` before
    // acting on a receipt they kept.
    activation.check_active(expected.current_slot)?;
    Ok(ActivatedBoundAuthorized {
        bound,
        // Active above implies scheduled, so both pins exist; the
        // zero fallback is unreachable and never a valid pin (zero
        // genesis/epoch are rejected at scheduling).
        activation_id: activation.activation_id().unwrap_or([0u8; 32]),
        genesis_hash: activation.genesis_hash().unwrap_or([0u8; 32]),
        epoch: activation.epoch().unwrap_or(0),
        registry_pin: pinned_registry_digest,
    })
}

// Hardened authorization wrapper + production blockers

/// Private fields + accessors; no settable
/// mainnet-admission boolean to forge by clone-and-mutate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HardenedAuthorized {
    authorized: PqResearchAuthorized,
    binding: BindingReport,
}

impl HardenedAuthorized {
    pub fn authorized(&self) -> &PqResearchAuthorized {
        &self.authorized
    }
    pub fn binding(&self) -> &BindingReport {
        &self.binding
    }
    pub fn research_only(&self) -> bool {
        true
    }
    pub fn mainnet_admission_authorized(&self) -> bool {
        MAINNET_ADMISSION_AUTHORIZED
    }
}

/// Research-mode authorization with the hardening layer applied, in order:
/// canonical fixed-point check, signer canonicality (exact sizes, ML-DSA
/// hint rules, Falcon headers/coefficients, Ed25519 member `S < L`),
/// revocation check, domain/slot/batch/scheme/message binding, hybrid
/// policy gate (scheme-level), then the store-backed authorization
/// (research-mode gate, expected-batch re-check, **both** replay
/// identities -- exact envelope and domain+message -- charged to a
/// one-envelope verify budget, both-members signature verification,
/// replay recorded only after verification). Any refusal fails
/// closed; success is research-only, never mainnet admission.
///
/// Tightening: `expected.batch_id`, `expected.scheme`, and
/// `expected.message_sha256` must all be `Some`. A `None` previously
/// silently skipped that binding check, so a caller that forgot a
/// field got cross-batch/cross-scheme/cross-message acceptance from a
/// function named "hardened"; it now refuses with
/// [`HardeningError::BindingMismatch`] before any verification, and a
/// re-signed copy of the same message under a fresh slot/batch is a
/// replay (message identity), not a second authorization. Note the
/// replay guard now stores two records per authorization, so its
/// capacity must cover both.
///
/// Compatibility path only: it has **no identity/account/threshold
/// binding**. New callers must use [`authorize_bound`].
#[allow(clippy::too_many_arguments)]
pub fn authorize_hardened(
    bytes: &[u8],
    config: &PqResearchConfig,
    policy: &HybridPolicy,
    expected: &ExpectedBinding,
    revoked_fingerprints: &[[u8; 32]],
    replay: &mut ReplayGuard,
) -> Result<HardenedAuthorized> {
    // Complete binding or refusal: never let a forgotten
    // Option silently unbind batch/scheme/message on an authorize path.
    let (Some(batch_id), Some(_scheme), Some(_message_sha256)) =
        (expected.batch_id, expected.scheme, expected.message_sha256)
    else {
        return Err(HardeningError::BindingMismatch {
            what: "incomplete expected binding (batch_id, scheme, message_sha256 all required)",
        });
    };
    let env = check_canonical_envelope(bytes)?;
    check_envelope_signers_canonical(&env)?;
    check_signers_not_revoked(&env, revoked_fingerprints)?;
    check_binding_of(&env, expected)?;
    // Scheme-level policy gate before signature work. Member verdicts are
    // decided by the store-backed authorize, which always evaluates both
    // hybrid members; here we refuse scheme/policy combinations that can
    // never accept (PQ-only under require_hybrid, Falcon without opt-in).
    if env.scheme.is_falcon_provisional() && !policy.allow_falcon_provisional {
        return Err(HardeningError::PolicyRejected {
            why: "Falcon-512 provisional without explicit opt-in",
        });
    }
    if policy.require_hybrid && !env.scheme.is_hybrid() {
        return Err(HardeningError::PolicyRejected {
            why: "PQ-only scheme while policy requires hybrid",
        });
    }
    let binding = BindingReport {
        scheme: env.scheme,
        slot: env.slot,
        batch_id: env.batch_id,
        expiry_slot: env.expiry_slot,
        signer_count: env.signers.len(),
        replay_digest: envelope_digest(bytes),
        mainnet_admission_authorized: MAINNET_ADMISSION_AUTHORIZED,
    };
    // Both replay identities via the store-backed path: the
    // legacy envelope-digest-only guard let a re-signed copy of the
    // same domain+message authorize again. The slot guard is local to
    // this call (the compatibility signature carries none), so rewind
    // protection remains a reason to prefer `authorize_bound`; the
    // budget is exactly this one envelope.
    let mut slot_guard = MonotonicSlot::new();
    let mut budget = VerifyCostBudget::new(
        1,
        VerifyCostBudget::cost_units(env.scheme, env.signers.len()),
        bytes.len(),
    );
    let authorized = authorize_pq_research_with_store(
        bytes,
        config,
        expected.current_slot,
        batch_id,
        replay,
        &mut slot_guard,
        &mut budget,
    )?;
    Ok(HardenedAuthorized {
        authorized,
        binding,
    })
}

/// One exact blocker between this research implementation and any
/// production authorization use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductionBlocker {
    pub id: &'static str,
    pub area: &'static str,
    pub detail: &'static str,
    pub clears_when: &'static str,
}

/// Exact blockers. Until every one clears *and* a separate admission
/// design is reviewed, PQ authorization stays out of the pipeline and
/// mainnet admission remains Ed25519 `verify_strict`.
pub fn production_blockers() -> Vec<ProductionBlocker> {
    vec![
        ProductionBlocker {
            id: "ml-dsa-library-audit",
            area: "library audit",
            detail: "ml-dsa =0.1.3 (RustCrypto) states it has never been independently \
                     audited. FIPS 204 being final is not an audit of this code.",
            clears_when: "independent audit of the pinned implementation (or a switch to an \
                          audited one) with findings remediated",
        },
        ProductionBlocker {
            id: "fn-dsa-provisional",
            area: "library audit / standardization",
            detail: "fn-dsa =0.4.0 is provisional FN-DSA: FIPS 206 is not final, no \
                     key/signature backward-compatibility promise, constant-time \
                     best-effort, no independent audit claimed.",
            clears_when: "final FIPS 206 plus a crate release committing to compatibility \
                          with it, and an independent audit",
        },
        ProductionBlocker {
            id: "simd-adoption",
            area: "protocol adoption",
            detail: "No Solana SIMD/protocol change authorizes PQ or hybrid signatures for \
                     mainnet admission; canonical admission remains Ed25519 verify_strict.",
            clears_when: "an adopted SIMD/protocol change specifying PQ admission rules, \
                          wired beside (not instead of) the Ed25519 rule until it says otherwise",
        },
        ProductionBlocker {
            id: "tx-format-and-key-distribution",
            area: "wire format",
            detail: "ML-DSA envelopes exceed Solana legacy/v0 (1,232 B) and, with realistic \
                     messages, v1 (4,096 B) transaction limits; public-key \
                     distribution/caching is undesigned, so keys are carried and \
                     re-expanded per envelope.",
            clears_when: "a transaction-format decision plus key caching/distribution design \
                          with measured hit-rate and cost",
        },
        ProductionBlocker {
            id: "full-kat-embedding",
            area: "known-answer tests",
            detail: "Only a partial ACVP-derived vector plus self-generated regression and \
                     constructed negative vectors are embedded. No complete NIST ACVP \
                     keyGen/sigGen/sigVer or Wycheproof set is embedded or run in CI.",
            clears_when: "full ACVP/Wycheproof sets embedded from a pinned authoritative \
                          commit, run in CI, bundle digest pinned after source review \
                          (KatClaimLevel::FullAuthoritativePinned)",
        },
        ProductionBlocker {
            id: "key-management-implementation",
            area: "key management",
            detail: "Lifecycle state is enforced in authorize_bound and secret Debug output \
                     is redacted, but no HSM/KMS-backed generation, \
                     storage, rotation, revocation distribution, or zeroization-audited \
                     secret handling exists; test seeds and throwaway OS-random keys are \
                     fixtures.",
            clears_when: "implemented secret-holding component meeting \
                          ZEROIZATION_REQUIREMENTS and check_secret_handling with no \
                          violations, independently reviewed",
        },
        ProductionBlocker {
            id: "validator-class-measurement",
            area: "performance evidence",
            detail: "Envelope verify rates were measured on a shared, loaded VM and are far \
                     below 100K TPS per validator uncached/unbatched; no batch \
                     verification API exists in the pinned crates and PQ-BatchProof via \
                     STARK proving remains killed (500-1000x native cost).",
            clears_when: "re-measurement on unloaded validator-class hardware with key \
                          caching, reported with variance (summarize_measurements), and a \
                          verification-cost plan proven at target TPS",
        },
        ProductionBlocker {
            id: "identity-registry-consensus-wiring",
            area: "authorization binding",
            detail: "An identity/account/threshold registry model now exists in this module \
                     (PoP registration, per-account scheme pinning, lifecycle/revocation \
                     enforcement in authorize_bound), but it is caller-held in-memory \
                     research code: not consensus state, not distributed to validators, \
                     not persisted here, and required-signer derivation from transaction \
                     messages is unspecified.",
            clears_when: "a SIMD-specified registry/key-distribution design in consensus \
                          state with message-derived required signers, independently reviewed",
        },
        ProductionBlocker {
            id: "durable-replay-state",
            area: "replay protection",
            detail: "ReplayStore is an interface with an in-memory reference implementation \
                     and snapshot/restore; no durable/consensus-visible store exists, so \
                     cross-restart/cross-node replay protection is not yet real.",
            clears_when: "replay identities recorded in consensus state (or an equivalently \
                          durable, shared store) with the record_if_absent atomicity contract \
                          proven under crash/fork tests",
        },
        ProductionBlocker {
            id: "side-channel-review",
            area: "implementation security",
            detail: "Advisory history includes a decomposition timing side-channel \
                     (RUSTSEC-2025-0144, patched in the pin) and repeated-hint \
                     malleability (GHSA-5x2r-hc65-25f9, patched in the pin); no \
                     side-channel/constant-time review of the pinned builds has been \
                     done by this project.",
            clears_when: "side-channel review of the exact pinned builds on target hardware, \
                          with advisory monitoring in CI",
        },
    ]
}
