//! Deterministic replay certificates: a bounded, canonical record of a
//! *claim* that an operator replayed some or all of one batch.
//!
//! A certificate binds together: format version, batch id, slot,
//! transaction count, input root, pre- and post-state roots, outcome
//! counts for the replayed transactions, coverage in permille, the
//! operator id, and — for partial (sampled) replay — the exact set of
//! sampled transaction indices. A trailing SHA-256 digest (via
//! [`crate::hash::hash_domain`]) covers the canonical encoding of all
//! of those fields, so changing any field without recomputing the
//! digest is detected on decode and on [`ReplayCertificate::verify`].
//!
//! # What this is not (read before trusting a certificate)
//!
//! - **Not a signature and not authentication.** The digest is an
//!   unkeyed hash. Anyone can construct a certificate naming any
//!   operator id and compute a valid digest for it. It proves nothing
//!   about who produced the certificate.
//! - **Not proof of execution.** A certificate is a structured claim
//!   that replay happened and produced the stated roots and outcomes.
//!   Nothing here re-executes anything, checks the roots against a
//!   real state, or proves the operator did the work. Verification
//!   here means only: the record is internally consistent, its digest
//!   matches its fields, and (optionally) its roots match roots the
//!   caller already trusts from elsewhere.
//! - **Coverage is only as honest as the sample ids.** Aggregation
//!   counts the union of claimed sample ids without double counting,
//!   but it cannot tell whether those transactions were actually
//!   replayed.
//!
//! # Coverage semantics
//!
//! `sample_ids` are transaction indices in `[0, tx_count)`, stored
//! strictly increasing. Three shapes are valid:
//!
//! - *Enumerated* (non-empty `sample_ids`): exactly those transactions
//!   were replayed. `coverage_permille` must equal
//!   `floor(sample_ids.len() * 1000 / tx_count)` (so a tiny sample of a
//!   huge batch honestly floors to 0 permille), and the outcome counts
//!   must sum to `sample_ids.len()`.
//! - *Full claim* (empty `sample_ids`, `coverage_permille == 1000`):
//!   the whole batch was replayed, without enumerating every index.
//!   Outcome counts must sum to `tx_count`.
//! - *No replay* (empty `sample_ids`, `coverage_permille == 0`):
//!   outcome counts must sum to 0. An empty batch (`tx_count == 0`)
//!   must use this shape; vacuous "100% of nothing" is not claimed.
//!
//! A partial coverage claim without enumerated sample ids is rejected:
//! unenumerated partial coverage cannot be unioned or audited, so this
//! format does not carry it.
//!
//! Outcome counts always count **replayed** transactions only, never
//! the whole batch when coverage is partial.

use std::collections::BTreeSet;
use std::fmt;

use crate::hash::hash_domain;

/// Current certificate format version. Decoders reject any other.
pub const REPLAY_CERTIFICATE_VERSION: u16 = 1;

/// Maximum operator id length in bytes. The id is opaque bytes (for
/// example a pubkey or a short name); it is a label, not an identity
/// proof — see the module docs.
pub const MAX_OPERATOR_ID_LEN: usize = 64;

/// Maximum transactions in one batch a certificate may describe.
pub const MAX_TX_COUNT: u64 = 100_000_000;

/// Maximum enumerated sample ids in one certificate. Bounds the
/// encoded size (8 bytes per id) and decode-time allocation.
pub const MAX_SAMPLE_IDS: usize = 1_000_000;

/// Maximum certificates accepted by one aggregation.
pub const MAX_CERTIFICATES_PER_AGGREGATE: usize = 1_024;

/// Maximum total enumerated sample ids across one aggregation.
pub const MAX_AGGREGATE_SAMPLE_IDS: usize = 4_000_000;

/// Magic prefix of the canonical encoding.
const MAGIC: &[u8; 8] = b"SHCRC001";

/// Domain separator for the integrity digest.
const DIGEST_DOMAIN: &[u8] = b"shc.replay-certificate.v1";

/// Domain separator for deterministic sample selection.
const SAMPLE_DOMAIN: &[u8] = b"shc.replay-certificate.sample.v1";

/// Fixed-size part of the encoding, excluding operator id, sample ids,
/// and the trailing digest:
/// magic(8) version(2) batch_id(32) slot(8) tx_count(8) input_root(32)
/// pre_state_root(32) post_state_root(32) succeeded(8) failed(8)
/// skipped(8) coverage_permille(2) operator_len(2) sample_count(4).
const FIXED_LEN: usize = 8 + 2 + 32 + 8 + 8 + 32 + 32 + 32 + 8 + 8 + 8 + 2 + 2 + 4;

/// Largest encoding [`ReplayCertificate::decode`] will accept.
pub const MAX_ENCODED_LEN: usize = FIXED_LEN + MAX_OPERATOR_ID_LEN + MAX_SAMPLE_IDS * 8 + 32;

/// Outcome counts for the replayed transactions only (see module docs
/// for which transactions those are at each coverage shape).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OutcomeCounts {
    /// Replayed transactions that succeeded.
    pub succeeded: u64,
    /// Replayed transactions that failed during execution.
    pub failed: u64,
    /// Replayed transactions skipped (for example not applicable to
    /// the replayed state). The reason is not recorded here.
    pub skipped: u64,
}

impl OutcomeCounts {
    /// Total counted outcomes, or `None` on `u64` overflow.
    pub fn total(&self) -> Option<u64> {
        self.succeeded
            .checked_add(self.failed)?
            .checked_add(self.skipped)
    }

    fn checked_add(self, other: OutcomeCounts) -> Option<OutcomeCounts> {
        Some(OutcomeCounts {
            succeeded: self.succeeded.checked_add(other.succeeded)?,
            failed: self.failed.checked_add(other.failed)?,
            skipped: self.skipped.checked_add(other.skipped)?,
        })
    }
}

/// Caller-trusted values a certificate is checked against in
/// [`ReplayCertificate::verify_against`]. Every field is optional;
/// `None` means "not checked", which is the caller's decision to make
/// explicitly. Roots checked here must come from a source the caller
/// trusts independently — comparing a certificate against roots copied
/// from the same untrusted place proves nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExpectedReplay {
    /// Expected batch id, if known.
    pub batch_id: Option<[u8; 32]>,
    /// Expected slot, if known.
    pub slot: Option<u64>,
    /// Expected transaction count, if known.
    pub tx_count: Option<u64>,
    /// Expected input root, if known.
    pub input_root: Option<[u8; 32]>,
    /// Expected pre-state root, if known.
    pub pre_state_root: Option<[u8; 32]>,
    /// Expected post-state root, if known.
    pub post_state_root: Option<[u8; 32]>,
    /// Expected integrity digest, if the caller pinned one earlier.
    /// This detects later modification of a specific certificate; it
    /// still does not authenticate its producer.
    pub digest: Option<[u8; 32]>,
}

/// Everything that can be wrong with a certificate or an aggregation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayCertificateError {
    /// Format version is not [`REPLAY_CERTIFICATE_VERSION`].
    UnsupportedVersion(u16),
    /// Operator id is empty.
    EmptyOperatorId,
    /// Operator id exceeds [`MAX_OPERATOR_ID_LEN`] bytes.
    OperatorIdTooLong(usize),
    /// `tx_count` exceeds [`MAX_TX_COUNT`].
    TxCountTooLarge(u64),
    /// More than [`MAX_SAMPLE_IDS`] enumerated sample ids.
    TooManySampleIds(usize),
    /// Sample ids are not strictly increasing (unsorted or duplicated),
    /// so the encoding would not be canonical.
    SampleIdsNotStrictlyIncreasing,
    /// A sample id is not a transaction index in this batch.
    SampleIdOutOfRange {
        /// The offending sample id.
        sample_id: u64,
        /// The batch transaction count it had to be below.
        tx_count: u64,
    },
    /// `coverage_permille` is above 1000.
    CoveragePermilleTooLarge(u16),
    /// Partial coverage claimed without enumerated sample ids.
    UnenumeratedPartialCoverage(u16),
    /// `coverage_permille` does not match the enumerated sample size.
    CoveragePermilleMismatch {
        /// Permille stated in the certificate.
        stated: u16,
        /// Permille derived from `sample_ids.len()` and `tx_count`.
        derived: u16,
    },
    /// Outcome counts overflow `u64` when summed.
    OutcomeCountOverflow,
    /// Outcome counts do not sum to the replayed transaction count.
    OutcomeTotalMismatch {
        /// Sum of the outcome counts.
        outcome_total: u64,
        /// Transactions the certificate claims were replayed.
        replayed_count: u64,
    },
    /// Stored digest does not match the digest of the fields: the
    /// certificate was modified after its digest was computed (or the
    /// digest was never computed over these fields). Note the converse
    /// does not hold — a matching digest does not authenticate anyone,
    /// because anyone can recompute it.
    DigestMismatch,
    /// Encoded bytes are shorter than the fixed-size part plus digest.
    EncodedTooShort(usize),
    /// Encoded bytes exceed [`MAX_ENCODED_LEN`].
    EncodedTooLong(usize),
    /// Magic prefix does not match.
    BadMagic,
    /// Encoded length does not exactly match the lengths declared
    /// inside it (truncated, or trailing bytes present).
    EncodedLengthMismatch {
        /// Actual byte length handed to decode.
        actual: usize,
        /// Length implied by the declared operator/sample lengths.
        implied: usize,
    },
    /// A field differs from the caller's [`ExpectedReplay`] value.
    /// The payload names the field (`"batch_id"`, `"slot"`,
    /// `"tx_count"`, `"input_root"`, `"pre_state_root"`,
    /// `"post_state_root"`, or `"digest"`).
    ExpectedMismatch(&'static str),
    /// Aggregation was handed no certificates.
    NoCertificates,
    /// Aggregation was handed more than
    /// [`MAX_CERTIFICATES_PER_AGGREGATE`] certificates.
    TooManyCertificates(usize),
    /// Aggregation sample ids exceed [`MAX_AGGREGATE_SAMPLE_IDS`] in
    /// total, or the running total overflowed.
    AggregateSampleIdsTooMany,
    /// Certificates in one aggregation disagree on batch identity
    /// (batch id, slot, tx count, or a root). The payload names the
    /// first disagreeing field. Aggregating across batches or across
    /// different claimed roots would manufacture coverage, so it is
    /// refused rather than averaged.
    ConflictingCertificates(&'static str),
    /// Two full-coverage certificates in one aggregation report
    /// different outcome counts for the same batch. At most one of
    /// them can describe the replay; aggregation refuses to pick.
    ConflictingFullOutcomes,
    /// An enumerated certificate's outcome counts cannot be a
    /// subset of a full-coverage certificate's counts for the same
    /// batch (e.g. it reports more failures in its sample than the
    /// full claim reports in the whole batch, or an enumerated
    /// whole-batch claim disagrees with the full claim). At most
    /// one side describes the replay; aggregation refuses to
    /// silently prefer the full claim.
    ConflictingEnumeratedOutcomes,
    /// Deterministic sample selection was asked for more samples than
    /// [`MAX_SAMPLE_IDS`], or for samples from an empty batch.
    InvalidSampleRequest,
}

impl fmt::Display for ReplayCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "unsupported certificate version {v}"),
            Self::EmptyOperatorId => write!(f, "operator id is empty"),
            Self::OperatorIdTooLong(n) => {
                write!(f, "operator id is {n} bytes, max {MAX_OPERATOR_ID_LEN}")
            }
            Self::TxCountTooLarge(n) => write!(f, "tx_count {n} exceeds max {MAX_TX_COUNT}"),
            Self::TooManySampleIds(n) => {
                write!(f, "{n} sample ids exceeds max {MAX_SAMPLE_IDS}")
            }
            Self::SampleIdsNotStrictlyIncreasing => {
                write!(f, "sample ids are not strictly increasing")
            }
            Self::SampleIdOutOfRange {
                sample_id,
                tx_count,
            } => {
                write!(f, "sample id {sample_id} is not below tx_count {tx_count}")
            }
            Self::CoveragePermilleTooLarge(p) => {
                write!(f, "coverage permille {p} exceeds 1000")
            }
            Self::UnenumeratedPartialCoverage(p) => write!(
                f,
                "partial coverage {p} permille without enumerated sample ids"
            ),
            Self::CoveragePermilleMismatch { stated, derived } => write!(
                f,
                "coverage permille stated {stated} but sample ids derive {derived}"
            ),
            Self::OutcomeCountOverflow => write!(f, "outcome counts overflow u64"),
            Self::OutcomeTotalMismatch {
                outcome_total,
                replayed_count,
            } => write!(
                f,
                "outcome counts sum to {outcome_total}, replayed count is {replayed_count}"
            ),
            Self::DigestMismatch => write!(f, "certificate digest does not match its fields"),
            Self::EncodedTooShort(n) => write!(f, "encoded certificate is {n} bytes, too short"),
            Self::EncodedTooLong(n) => {
                write!(f, "encoded certificate is {n} bytes, max {MAX_ENCODED_LEN}")
            }
            Self::BadMagic => write!(f, "encoded certificate has bad magic"),
            Self::EncodedLengthMismatch { actual, implied } => write!(
                f,
                "encoded certificate is {actual} bytes, declared lengths imply {implied}"
            ),
            Self::ExpectedMismatch(field) => {
                write!(f, "certificate {field} differs from expected value")
            }
            Self::NoCertificates => write!(f, "aggregation needs at least one certificate"),
            Self::TooManyCertificates(n) => {
                write!(
                    f,
                    "{n} certificates exceeds max {MAX_CERTIFICATES_PER_AGGREGATE}"
                )
            }
            Self::AggregateSampleIdsTooMany => {
                write!(
                    f,
                    "aggregate sample ids exceed max {MAX_AGGREGATE_SAMPLE_IDS}"
                )
            }
            Self::ConflictingCertificates(field) => {
                write!(f, "certificates disagree on {field}")
            }
            Self::ConflictingFullOutcomes => {
                write!(f, "full-coverage certificates report different outcomes")
            }
            Self::ConflictingEnumeratedOutcomes => {
                write!(
                    f,
                    "enumerated certificate outcomes contradict the full-coverage outcomes"
                )
            }
            Self::InvalidSampleRequest => write!(f, "invalid deterministic sample request"),
        }
    }
}

impl std::error::Error for ReplayCertificateError {}

type Result<T> = std::result::Result<T, ReplayCertificateError>;

/// `floor(count * 1000 / total)`, with `total == 0` defined as 0.
/// Uses `u128` internally so no `u64` count can overflow the product.
pub fn coverage_permille(count: u64, total: u64) -> u16 {
    if total == 0 {
        return 0;
    }
    let permille = (count as u128 * 1000) / total as u128;
    // count <= total is the caller's invariant in every internal use;
    // clamp anyway so this helper can never wrap.
    permille.min(1000) as u16
}

/// A deterministic replay certificate. See the module docs for exactly
/// what it does and does not establish.
///
/// Fields are public so callers can inspect (and tests can tamper);
/// [`ReplayCertificate::new`] is the checked constructor, and
/// [`ReplayCertificate::verify`] re-checks consistency plus digest
/// after any mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayCertificate {
    /// Format version; must be [`REPLAY_CERTIFICATE_VERSION`].
    pub version: u16,
    /// Batch identifier (opaque 32 bytes, e.g. a batch hash).
    pub batch_id: [u8; 32],
    /// Slot the batch belongs to.
    pub slot: u64,
    /// Transactions in the batch.
    pub tx_count: u64,
    /// Root of the batch inputs that were replayed.
    pub input_root: [u8; 32],
    /// State root before the batch.
    pub pre_state_root: [u8; 32],
    /// State root the replay claims to have produced.
    pub post_state_root: [u8; 32],
    /// Outcomes of the replayed transactions only.
    pub outcomes: OutcomeCounts,
    /// Coverage in permille; see module docs for the exact rules.
    pub coverage_permille: u16,
    /// Opaque operator label, 1..=[`MAX_OPERATOR_ID_LEN`] bytes.
    /// A label, not an identity proof.
    pub operator_id: Vec<u8>,
    /// Enumerated sampled transaction indices, strictly increasing.
    /// Empty only for the full-claim and no-replay shapes.
    pub sample_ids: Vec<u64>,
    /// Integrity digest over the canonical encoding of every field
    /// above. Unkeyed hash: tamper-evidence against a pinned copy,
    /// not a signature.
    pub digest: [u8; 32],
}

impl ReplayCertificate {
    /// Checked constructor: validates internal consistency and computes
    /// the integrity digest. `version` is set to
    /// [`REPLAY_CERTIFICATE_VERSION`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        batch_id: [u8; 32],
        slot: u64,
        tx_count: u64,
        input_root: [u8; 32],
        pre_state_root: [u8; 32],
        post_state_root: [u8; 32],
        outcomes: OutcomeCounts,
        coverage_permille: u16,
        operator_id: Vec<u8>,
        sample_ids: Vec<u64>,
    ) -> Result<Self> {
        let mut cert = ReplayCertificate {
            version: REPLAY_CERTIFICATE_VERSION,
            batch_id,
            slot,
            tx_count,
            input_root,
            pre_state_root,
            post_state_root,
            outcomes,
            coverage_permille,
            operator_id,
            sample_ids,
            digest: [0; 32],
        };
        cert.validate()?;
        cert.digest = cert.compute_digest();
        Ok(cert)
    }

    /// Transactions this certificate claims were replayed, derived
    /// from the coverage shape. Meaningful only after validation;
    /// for an unvalidated certificate this follows the same rules
    /// [`ReplayCertificate::validate`] enforces.
    pub fn replayed_count(&self) -> u64 {
        if !self.sample_ids.is_empty() {
            self.sample_ids.len() as u64
        } else if self.coverage_permille == 1000 {
            self.tx_count
        } else {
            0
        }
    }

    /// True for the unenumerated full-coverage shape.
    pub fn is_full_claim(&self) -> bool {
        self.sample_ids.is_empty() && self.coverage_permille == 1000
    }

    /// Internal consistency only: bounds, canonical sample ids,
    /// coverage/outcome agreement. Does not check the digest; use
    /// [`ReplayCertificate::verify`] for both.
    pub fn validate(&self) -> Result<()> {
        if self.version != REPLAY_CERTIFICATE_VERSION {
            return Err(ReplayCertificateError::UnsupportedVersion(self.version));
        }
        if self.operator_id.is_empty() {
            return Err(ReplayCertificateError::EmptyOperatorId);
        }
        if self.operator_id.len() > MAX_OPERATOR_ID_LEN {
            return Err(ReplayCertificateError::OperatorIdTooLong(
                self.operator_id.len(),
            ));
        }
        if self.tx_count > MAX_TX_COUNT {
            return Err(ReplayCertificateError::TxCountTooLarge(self.tx_count));
        }
        if self.sample_ids.len() > MAX_SAMPLE_IDS {
            return Err(ReplayCertificateError::TooManySampleIds(
                self.sample_ids.len(),
            ));
        }
        if self.coverage_permille > 1000 {
            return Err(ReplayCertificateError::CoveragePermilleTooLarge(
                self.coverage_permille,
            ));
        }
        let mut previous: Option<u64> = None;
        for &sample_id in &self.sample_ids {
            if sample_id >= self.tx_count {
                return Err(ReplayCertificateError::SampleIdOutOfRange {
                    sample_id,
                    tx_count: self.tx_count,
                });
            }
            if let Some(prev) = previous
                && sample_id <= prev
            {
                return Err(ReplayCertificateError::SampleIdsNotStrictlyIncreasing);
            }
            previous = Some(sample_id);
        }
        if self.sample_ids.is_empty() {
            // Full claim or no replay. An empty batch may not claim
            // vacuous full coverage.
            if self.coverage_permille != 0 && self.coverage_permille != 1000 {
                return Err(ReplayCertificateError::UnenumeratedPartialCoverage(
                    self.coverage_permille,
                ));
            }
            if self.tx_count == 0 && self.coverage_permille == 1000 {
                return Err(ReplayCertificateError::UnenumeratedPartialCoverage(1000));
            }
        } else {
            let derived = coverage_permille(self.sample_ids.len() as u64, self.tx_count);
            if derived != self.coverage_permille {
                return Err(ReplayCertificateError::CoveragePermilleMismatch {
                    stated: self.coverage_permille,
                    derived,
                });
            }
        }
        let outcome_total = self
            .outcomes
            .total()
            .ok_or(ReplayCertificateError::OutcomeCountOverflow)?;
        let replayed_count = self.replayed_count();
        if outcome_total != replayed_count {
            return Err(ReplayCertificateError::OutcomeTotalMismatch {
                outcome_total,
                replayed_count,
            });
        }
        Ok(())
    }

    /// Digest of the canonical body encoding (everything except the
    /// trailing digest itself). Anyone can compute this; see module
    /// docs.
    pub fn compute_digest(&self) -> [u8; 32] {
        hash_domain(DIGEST_DOMAIN, &[&self.encode_body()])
    }

    /// Full internal verification: consistency plus digest match.
    /// Passing means the record is well-formed and unmodified since
    /// its digest was computed — not that the replay happened, and
    /// not that the named operator produced it.
    pub fn verify(&self) -> Result<()> {
        self.validate()?;
        if self.compute_digest() != self.digest {
            return Err(ReplayCertificateError::DigestMismatch);
        }
        Ok(())
    }

    /// [`ReplayCertificate::verify`] plus comparison against every
    /// caller-supplied expected value in `expected`.
    pub fn verify_against(&self, expected: &ExpectedReplay) -> Result<()> {
        self.verify()?;
        let checks: [(&'static str, bool); 7] = [
            (
                "batch_id",
                expected.batch_id.is_none_or(|v| v == self.batch_id),
            ),
            ("slot", expected.slot.is_none_or(|v| v == self.slot)),
            (
                "tx_count",
                expected.tx_count.is_none_or(|v| v == self.tx_count),
            ),
            (
                "input_root",
                expected.input_root.is_none_or(|v| v == self.input_root),
            ),
            (
                "pre_state_root",
                expected
                    .pre_state_root
                    .is_none_or(|v| v == self.pre_state_root),
            ),
            (
                "post_state_root",
                expected
                    .post_state_root
                    .is_none_or(|v| v == self.post_state_root),
            ),
            ("digest", expected.digest.is_none_or(|v| v == self.digest)),
        ];
        for (field, matches) in checks {
            if !matches {
                return Err(ReplayCertificateError::ExpectedMismatch(field));
            }
        }
        Ok(())
    }

    /// Canonical encoding: fixed layout, big-endian integers, operator
    /// id and sample ids length-prefixed by count, stored digest
    /// appended. The stored digest is written as-is and **not**
    /// recomputed, so encoding a tampered certificate produces bytes
    /// that [`ReplayCertificate::decode`] rejects. Structural bounds
    /// (operator/sample lengths) are still enforced here so an
    /// encoding can never exceed [`MAX_ENCODED_LEN`]; full validation
    /// happens on decode and in [`ReplayCertificate::verify`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.operator_id.len() > MAX_OPERATOR_ID_LEN {
            return Err(ReplayCertificateError::OperatorIdTooLong(
                self.operator_id.len(),
            ));
        }
        if self.sample_ids.len() > MAX_SAMPLE_IDS {
            return Err(ReplayCertificateError::TooManySampleIds(
                self.sample_ids.len(),
            ));
        }
        let mut out = self.encode_body();
        out.extend_from_slice(&self.digest);
        Ok(out)
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(FIXED_LEN + self.operator_id.len() + self.sample_ids.len() * 8);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.batch_id);
        out.extend_from_slice(&self.slot.to_be_bytes());
        out.extend_from_slice(&self.tx_count.to_be_bytes());
        out.extend_from_slice(&self.input_root);
        out.extend_from_slice(&self.pre_state_root);
        out.extend_from_slice(&self.post_state_root);
        out.extend_from_slice(&self.outcomes.succeeded.to_be_bytes());
        out.extend_from_slice(&self.outcomes.failed.to_be_bytes());
        out.extend_from_slice(&self.outcomes.skipped.to_be_bytes());
        out.extend_from_slice(&self.coverage_permille.to_be_bytes());
        // Lengths are bounded by validate()/encode() before this is
        // reachable with oversized values through the public API; the
        // casts are exact within those bounds. compute_digest() on a
        // hand-mutated oversized certificate still hashes *something*
        // deterministic, and verify() rejects it in validate() first.
        out.extend_from_slice(&(self.operator_id.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.operator_id);
        out.extend_from_slice(&(self.sample_ids.len() as u32).to_be_bytes());
        for sample_id in &self.sample_ids {
            out.extend_from_slice(&sample_id.to_be_bytes());
        }
        out
    }

    /// Decode canonical bytes. Bounded before allocating: total length,
    /// declared operator length, and declared sample count are all
    /// checked against the maxima and against the actual byte length
    /// before any `Vec` is sized from them. The decoded certificate is
    /// fully verified (consistency + digest) before it is returned,
    /// so any tampering with the bytes is an error here.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENCODED_LEN {
            return Err(ReplayCertificateError::EncodedTooLong(bytes.len()));
        }
        if bytes.len() < FIXED_LEN + 32 {
            return Err(ReplayCertificateError::EncodedTooShort(bytes.len()));
        }
        let mut cursor = Cursor { bytes, pos: 0 };
        if cursor.take(8)? != MAGIC.as_slice() {
            return Err(ReplayCertificateError::BadMagic);
        }
        let version = cursor.u16()?;
        let batch_id = cursor.array32()?;
        let slot = cursor.u64()?;
        let tx_count = cursor.u64()?;
        let input_root = cursor.array32()?;
        let pre_state_root = cursor.array32()?;
        let post_state_root = cursor.array32()?;
        let outcomes = OutcomeCounts {
            succeeded: cursor.u64()?,
            failed: cursor.u64()?,
            skipped: cursor.u64()?,
        };
        let coverage = cursor.u16()?;
        let operator_len = cursor.u16()? as usize;
        if operator_len > MAX_OPERATOR_ID_LEN {
            return Err(ReplayCertificateError::OperatorIdTooLong(operator_len));
        }
        let operator_id = cursor.take(operator_len)?.to_vec();
        let sample_count = cursor.u32()? as usize;
        if sample_count > MAX_SAMPLE_IDS {
            return Err(ReplayCertificateError::TooManySampleIds(sample_count));
        }
        // Exact-length check before allocating the sample vector:
        // declared lengths must account for every byte, no truncation
        // and no trailing garbage.
        let implied = FIXED_LEN + operator_len + sample_count * 8 + 32;
        if implied != bytes.len() {
            return Err(ReplayCertificateError::EncodedLengthMismatch {
                actual: bytes.len(),
                implied,
            });
        }
        let mut sample_ids = Vec::with_capacity(sample_count);
        for _ in 0..sample_count {
            sample_ids.push(cursor.u64()?);
        }
        let digest = cursor.array32()?;
        debug_assert_eq!(cursor.pos, bytes.len());
        let cert = ReplayCertificate {
            version,
            batch_id,
            slot,
            tx_count,
            input_root,
            pre_state_root,
            post_state_root,
            outcomes,
            coverage_permille: coverage,
            operator_id,
            sample_ids,
            digest,
        };
        cert.verify()?;
        Ok(cert)
    }
}

/// Minimal big-endian reader over a slice whose length was already
/// bounded. Every read is checked; short reads report
/// [`ReplayCertificateError::EncodedTooShort`] with the total length.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(ReplayCertificateError::EncodedTooShort(self.bytes.len()))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn array32(&mut self) -> Result<[u8; 32]> {
        Ok(self.take(32)?.try_into().unwrap())
    }
}

/// Deterministically select `sample_count` distinct transaction
/// indices from a batch, derived only from `input_root` (and
/// `tx_count`). Every operator sampling the same batch with the same
/// count derives the identical set — which aggregation then correctly
/// counts once, not once per operator. Different counts give
/// different sets; overlapping sets from different counts still union
/// without double counting.
///
/// This is deterministic selection for coverage accounting, not
/// statistical sampling: indices are hash outputs reduced modulo
/// `tx_count`, so a negligible modulo bias exists and no uniformity
/// or unpredictability claim is made. Anyone who knows the input root
/// can predict the sample, so it must not be used where the sampled
/// party could adapt to the sample in advance.
pub fn deterministic_sample_ids(
    input_root: &[u8; 32],
    tx_count: u64,
    sample_count: u64,
) -> Result<Vec<u64>> {
    if tx_count == 0
        || tx_count > MAX_TX_COUNT
        || sample_count > tx_count
        || sample_count > MAX_SAMPLE_IDS as u64
    {
        // Asking for more distinct indices than the batch holds is
        // an error, not a silently smaller sample: a caller that
        // records "sampled N" must get N or a refusal. (Zero is a
        // valid empty selection.)
        return Err(ReplayCertificateError::InvalidSampleRequest);
    }
    if sample_count == tx_count {
        // Whole batch, enumerated. tx_count == sample_count <=
        // MAX_SAMPLE_IDS here, so the enumeration is bounded.
        return Ok((0..tx_count).collect());
    }
    let mut chosen: BTreeSet<u64> = BTreeSet::new();
    // Bounded attempts: with sample_count < tx_count, collisions are
    // rare; the cap only guards pathological inputs, and exhausting
    // it is an error rather than a silently smaller sample.
    let max_attempts = sample_count
        .checked_mul(64)
        .and_then(|n| n.checked_add(1024))
        .ok_or(ReplayCertificateError::InvalidSampleRequest)?;
    let mut counter: u64 = 0;
    while (chosen.len() as u64) < sample_count {
        if counter >= max_attempts {
            return Err(ReplayCertificateError::InvalidSampleRequest);
        }
        let digest = hash_domain(
            SAMPLE_DOMAIN,
            &[input_root, &tx_count.to_be_bytes(), &counter.to_be_bytes()],
        );
        counter += 1;
        let wide = u128::from_be_bytes(digest[..16].try_into().unwrap());
        chosen.insert((wide % tx_count as u128) as u64);
    }
    Ok(chosen.into_iter().collect())
}

/// Why aggregate outcome counts are unavailable, when they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomesUnavailable {
    /// Enumerated samples overlap between certificates. Counts alone
    /// cannot be deduplicated per transaction, and summing would
    /// double count the overlap, so no total is reported.
    OverlappingSamples,
}

/// Union of several certificates' claimed coverage of one batch.
/// See [`aggregate_certificates`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageAggregate {
    /// Batch all certificates agreed on.
    pub batch_id: [u8; 32],
    /// Slot all certificates agreed on.
    pub slot: u64,
    /// Transaction count all certificates agreed on.
    pub tx_count: u64,
    /// Input root all certificates agreed on.
    pub input_root: [u8; 32],
    /// Pre-state root all certificates agreed on.
    pub pre_state_root: [u8; 32],
    /// Post-state root all certificates agreed on.
    pub post_state_root: [u8; 32],
    /// Union of enumerated sample ids, strictly increasing. When
    /// `full_claim_present` is true the true claimed coverage is the
    /// whole batch even if this enumeration is smaller.
    pub union_sample_ids: Vec<u64>,
    /// Transactions covered by the union: `tx_count` if a full claim
    /// is present, else `union_sample_ids.len()`. Never double counts
    /// a transaction claimed by several certificates.
    pub union_replayed_count: u64,
    /// `floor(union_replayed_count * 1000 / tx_count)`.
    pub union_coverage_permille: u16,
    /// Distinct certificates that contributed (exact duplicates by
    /// digest are counted once).
    pub certificate_count: usize,
    /// Exact duplicate certificates ignored.
    pub duplicates_ignored: usize,
    /// Distinct operator ids among contributing certificates. Labels
    /// only — one actor can mint many ids, so this is not a count of
    /// independent operators.
    pub distinct_operator_count: usize,
    /// At least one certificate claimed full unenumerated coverage.
    pub full_claim_present: bool,
    /// Summed outcome counts, when they can be summed without double
    /// counting: either a full claim supplies the whole-batch counts
    /// (all full claims must agree), or enumerated samples are
    /// pairwise disjoint. Otherwise `None` with
    /// `outcomes_unavailable` set. Never a double-counted sum.
    pub outcomes: Option<OutcomeCounts>,
    /// Why `outcomes` is `None`, when it is.
    pub outcomes_unavailable: Option<OutcomesUnavailable>,
}

/// Aggregate sampled-coverage certificates for one batch into union
/// coverage without double counting.
///
/// The total enumerated sample ids across **all** certificates
/// handed in (exact duplicates included) is bounded by
/// [`MAX_AGGREGATE_SAMPLE_IDS`] before any certificate is hashed
/// for verification, so aggregation cost is bounded by the cap,
/// not by `certificates x per-certificate cap`. Every certificate
/// is then verified. All must agree on batch id, slot, tx count,
/// and all three roots — disagreement is an error, because
/// unioning coverage across different claimed batches or roots
/// would manufacture coverage of nothing in particular. Exact
/// duplicates (same digest) are ignored and reported. When a full
/// claim is present, every enumerated certificate's outcome counts
/// must be a component-wise subset of the full claim's counts.
///
/// The result is still only a union of *claims*: it establishes that
/// the certificates together claim to cover
/// `union_replayed_count` distinct transactions, not that any replay
/// actually happened.
pub fn aggregate_certificates(certs: &[ReplayCertificate]) -> Result<CoverageAggregate> {
    if certs.is_empty() {
        return Err(ReplayCertificateError::NoCertificates);
    }
    if certs.len() > MAX_CERTIFICATES_PER_AGGREGATE {
        return Err(ReplayCertificateError::TooManyCertificates(certs.len()));
    }
    // Bound total work before hashing anything for verification:
    // lengths are already in memory, digests are not yet computed.
    let mut total_sample_ids: usize = 0;
    for cert in certs {
        total_sample_ids = total_sample_ids
            .checked_add(cert.sample_ids.len())
            .filter(|&n| n <= MAX_AGGREGATE_SAMPLE_IDS)
            .ok_or(ReplayCertificateError::AggregateSampleIdsTooMany)?;
    }
    for cert in certs {
        cert.verify()?;
    }
    let first = &certs[0];
    for cert in &certs[1..] {
        let conflict = if cert.batch_id != first.batch_id {
            Some("batch_id")
        } else if cert.slot != first.slot {
            Some("slot")
        } else if cert.tx_count != first.tx_count {
            Some("tx_count")
        } else if cert.input_root != first.input_root {
            Some("input_root")
        } else if cert.pre_state_root != first.pre_state_root {
            Some("pre_state_root")
        } else if cert.post_state_root != first.post_state_root {
            Some("post_state_root")
        } else {
            None
        };
        if let Some(field) = conflict {
            return Err(ReplayCertificateError::ConflictingCertificates(field));
        }
    }

    // Deduplicate exact copies by digest before counting anything.
    let mut seen_digests: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut distinct: Vec<&ReplayCertificate> = Vec::new();
    let mut duplicates_ignored = 0usize;
    for cert in certs {
        if seen_digests.insert(cert.digest) {
            distinct.push(cert);
        } else {
            duplicates_ignored += 1;
        }
    }

    let mut union: BTreeSet<u64> = BTreeSet::new();
    let mut enumerated_total: u64 = 0;
    let mut operators: BTreeSet<&[u8]> = BTreeSet::new();
    let mut full_outcomes: Option<OutcomeCounts> = None;
    for cert in &distinct {
        operators.insert(&cert.operator_id);
        enumerated_total += cert.sample_ids.len() as u64;
        union.extend(cert.sample_ids.iter().copied());
        if cert.is_full_claim() {
            match full_outcomes {
                None => full_outcomes = Some(cert.outcomes),
                Some(existing) if existing != cert.outcomes => {
                    return Err(ReplayCertificateError::ConflictingFullOutcomes);
                }
                Some(_) => {}
            }
        }
    }
    // An enumerated claim must be consistent with a full claim:
    // its per-outcome counts are a subset of the whole batch, so
    // each component must fit inside the full claim's component
    // (an enumerated whole-batch claim must match exactly, which
    // the subset check plus equal totals already forces). Without
    // this, aggregation would silently prefer the full claim over
    // a contradicting sample.
    if let Some(full) = full_outcomes {
        for cert in &distinct {
            if !cert.sample_ids.is_empty()
                && (cert.outcomes.succeeded > full.succeeded
                    || cert.outcomes.failed > full.failed
                    || cert.outcomes.skipped > full.skipped)
            {
                return Err(ReplayCertificateError::ConflictingEnumeratedOutcomes);
            }
        }
    }
    let full_claim_present = full_outcomes.is_some();
    let union_sample_ids: Vec<u64> = union.into_iter().collect();
    let union_replayed_count = if full_claim_present {
        first.tx_count
    } else {
        union_sample_ids.len() as u64
    };

    // Outcomes: a full claim already counts every transaction, so its
    // counts are the total (partial claims add nothing). Without one,
    // counts sum only if no transaction was claimed twice.
    let (outcomes, outcomes_unavailable) = if let Some(full) = full_outcomes {
        (Some(full), None)
    } else if enumerated_total == union_sample_ids.len() as u64 {
        let mut sum = OutcomeCounts::default();
        for cert in &distinct {
            sum = sum
                .checked_add(cert.outcomes)
                .ok_or(ReplayCertificateError::OutcomeCountOverflow)?;
        }
        (Some(sum), None)
    } else {
        (None, Some(OutcomesUnavailable::OverlappingSamples))
    };

    Ok(CoverageAggregate {
        batch_id: first.batch_id,
        slot: first.slot,
        tx_count: first.tx_count,
        input_root: first.input_root,
        pre_state_root: first.pre_state_root,
        post_state_root: first.post_state_root,
        union_sample_ids,
        union_replayed_count,
        union_coverage_permille: coverage_permille(union_replayed_count, first.tx_count),
        certificate_count: distinct.len(),
        duplicates_ignored,
        distinct_operator_count: operators.len(),
        full_claim_present,
        outcomes,
        outcomes_unavailable,
    })
}

// ---------------------------------------------------------------------
// Sampled challenge assignment + receipt (certificate) verification
// ---------------------------------------------------------------------
//
// Simple example: instead of letting an operator pick the easiest 5%
// to replay, a challenge assigns operator A one deterministic sample
// and operator B a different one, both derived from a seed, the epoch,
// the operator label, and the batch id. Anyone can recompute the
// assignment and check that a returned certificate covers exactly the
// assigned sample — self-selected work is rejected. What this still
// does not do: the seed must be unpredictable until assignment time in
// a real network (here it is a caller-supplied simulation input), the
// operator label is not an identity proof, and a matching root is only
// meaningful against canonical roots the caller trusts. Without
// stake/identity cost, one actor registering many labels before
// assignment still receives many assignments; duplicate-work
// detection below caps credit for the *same* work, it does not create
// Sybil resistance out of nothing. No token, no payout promise.

/// Domain separator for sampled challenge assignment.
const CHALLENGE_DOMAIN: &[u8] = b"shc.replay-certificate.challenge.v1";
/// Domain separator for duplicate-work fingerprints.
const WORK_FINGERPRINT_DOMAIN: &[u8] = b"shc.replay-certificate.work-fingerprint.v1";

/// A deterministic sampled-replay challenge for one operator label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleChallenge {
    /// Caller-supplied assignment seed. In a real network this must
    /// not be knowable/adaptable by operators before assignment;
    /// in this local simulation it is just a deterministic input.
    pub seed: [u8; 32],
    /// Epoch the challenge belongs to.
    pub epoch: u64,
    /// Operator label the sample is assigned to (not an identity proof).
    pub operator_id: Vec<u8>,
    /// Batch the sample is drawn from.
    pub batch_id: [u8; 32],
    /// Transactions in the batch.
    pub tx_count: u64,
    /// Assigned transaction indices, strictly increasing.
    pub sample_ids: Vec<u64>,
}

/// Assign a deterministic sample challenge. Same inputs always give
/// the same sample; changing seed, epoch, operator, or batch changes
/// it. Distinct operators therefore get (overwhelmingly) distinct
/// samples, so copying another operator's certificate does not answer
/// your own challenge.
pub fn assign_sample_challenge(
    seed: [u8; 32],
    epoch: u64,
    operator_id: &[u8],
    batch_id: [u8; 32],
    tx_count: u64,
    sample_count: u64,
) -> Result<SampleChallenge> {
    if operator_id.is_empty() {
        return Err(ReplayCertificateError::EmptyOperatorId);
    }
    if operator_id.len() > MAX_OPERATOR_ID_LEN {
        return Err(ReplayCertificateError::OperatorIdTooLong(operator_id.len()));
    }
    if tx_count == 0 || tx_count > MAX_TX_COUNT {
        return Err(ReplayCertificateError::InvalidSampleRequest);
    }
    if sample_count == 0 || sample_count > tx_count || sample_count > MAX_SAMPLE_IDS as u64 {
        return Err(ReplayCertificateError::InvalidSampleRequest);
    }
    if sample_count == tx_count {
        // The assigned set is uniquely the whole batch; enumerating
        // it directly avoids a coupon-collector hash search that
        // could exhaust the attempt cap on a legitimate request.
        return Ok(SampleChallenge {
            seed,
            epoch,
            operator_id: operator_id.to_vec(),
            batch_id,
            tx_count,
            sample_ids: (0..tx_count).collect(),
        });
    }
    let mut chosen: BTreeSet<u64> = BTreeSet::new();
    let max_attempts = sample_count
        .checked_mul(64)
        .and_then(|n| n.checked_add(1024))
        .ok_or(ReplayCertificateError::InvalidSampleRequest)?;
    let mut counter: u64 = 0;
    while (chosen.len() as u64) < sample_count {
        if counter >= max_attempts {
            return Err(ReplayCertificateError::InvalidSampleRequest);
        }
        let digest = hash_domain(
            CHALLENGE_DOMAIN,
            &[
                &seed,
                &epoch.to_be_bytes(),
                operator_id,
                &batch_id,
                &tx_count.to_be_bytes(),
                &counter.to_be_bytes(),
            ],
        );
        counter += 1;
        let wide = u128::from_be_bytes(digest[..16].try_into().unwrap());
        chosen.insert((wide % tx_count as u128) as u64);
    }
    Ok(SampleChallenge {
        seed,
        epoch,
        operator_id: operator_id.to_vec(),
        batch_id,
        tx_count,
        sample_ids: chosen.into_iter().collect(),
    })
}

/// Fingerprint of the *work* a certificate claims, excluding operator
/// label, digest, and format version (the same work re-encoded under
/// a future version is still the same work for credit-cap purposes).
/// The same replayed sample with the same roots and outcomes under
/// many operator labels has one fingerprint — that is how
/// duplicate/Sybil copies of the same work are detected. It is an
/// unkeyed hash: it identifies identical claims, not identical actors.
/// Callers must verify certificates first (as
/// [`detect_duplicate_work`] does); fingerprinting an unverified
/// certificate identifies its claim, not valid work.
pub fn work_fingerprint(cert: &ReplayCertificate) -> [u8; 32] {
    let mut samples = Vec::with_capacity(cert.sample_ids.len() * 8);
    for id in &cert.sample_ids {
        samples.extend_from_slice(&id.to_be_bytes());
    }
    hash_domain(
        WORK_FINGERPRINT_DOMAIN,
        &[
            &cert.batch_id,
            &cert.slot.to_be_bytes(),
            &cert.tx_count.to_be_bytes(),
            &cert.input_root,
            &cert.pre_state_root,
            &cert.post_state_root,
            &cert.outcomes.succeeded.to_be_bytes(),
            &cert.outcomes.failed.to_be_bytes(),
            &cert.outcomes.skipped.to_be_bytes(),
            &cert.coverage_permille.to_be_bytes(),
            &samples,
        ],
    )
}

/// Why a certificate does not answer a challenge. Every variant means
/// zero credit for that receipt; none is silently merged or repaired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeRejection {
    /// Certificate itself is malformed or its digest does not match.
    InvalidCertificate,
    /// Certificate names a different operator label than assigned.
    OperatorMismatch,
    /// Certificate is for a different batch than assigned.
    BatchMismatch,
    /// Certificate's tx_count differs from the challenge.
    TxCountMismatch,
    /// Sample is not exactly the assigned sample: self-selected,
    /// partial, superset, or copied from another operator.
    SampleMismatch,
    /// A root differs from the caller-trusted canonical root.
    /// Payload names the field. This is the fake-receipt case:
    /// well-formed, correctly assigned, but the claimed result is
    /// not the canonical result.
    RootMismatch(&'static str),
    /// A non-root caller-supplied expected value (batch id, slot,
    /// tx count, or pinned digest) differs from the certificate.
    /// Payload names the field. Supplying an expected value and
    /// having it silently ignored would be a false check.
    ExpectedMismatch(&'static str),
}

/// Result of checking a certificate against a challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeVerdict {
    /// Answers the assigned challenge exactly.
    Verified {
        /// Distinct transactions in the assigned sample.
        unique_txs: u64,
        /// True only when input, pre-state, and post-state roots were
        /// all supplied by the caller and all matched. Credit must
        /// require this; `false` means "right sample, roots unchecked",
        /// which is self-reported work.
        canonical_roots_checked: bool,
    },
    /// Zero-credit rejection, with the reason.
    Rejected(ChallengeRejection),
}

/// Verify a receipt certificate against its assigned challenge and,
/// when supplied, caller-trusted canonical roots in `expected`.
/// Passing with `canonical_roots_checked == true` is the only outcome
/// a credit layer may reward, and even then only up to its
/// replication cap for the same work (see `contribution`).
pub fn verify_challenge_response(
    cert: &ReplayCertificate,
    challenge: &SampleChallenge,
    expected: &ExpectedReplay,
) -> ChallengeVerdict {
    if cert.verify().is_err() {
        return ChallengeVerdict::Rejected(ChallengeRejection::InvalidCertificate);
    }
    if cert.operator_id != challenge.operator_id {
        return ChallengeVerdict::Rejected(ChallengeRejection::OperatorMismatch);
    }
    if cert.batch_id != challenge.batch_id {
        return ChallengeVerdict::Rejected(ChallengeRejection::BatchMismatch);
    }
    if cert.tx_count != challenge.tx_count {
        return ChallengeVerdict::Rejected(ChallengeRejection::TxCountMismatch);
    }
    if cert.sample_ids != challenge.sample_ids {
        return ChallengeVerdict::Rejected(ChallengeRejection::SampleMismatch);
    }
    // Every supplied expected value is checked, not only roots:
    // slot and digest are not part of the challenge, so without
    // this a caller pinning them would get a false "checked".
    for (field, matches) in [
        (
            "batch_id",
            expected.batch_id.is_none_or(|v| v == cert.batch_id),
        ),
        ("slot", expected.slot.is_none_or(|v| v == cert.slot)),
        (
            "tx_count",
            expected.tx_count.is_none_or(|v| v == cert.tx_count),
        ),
        ("digest", expected.digest.is_none_or(|v| v == cert.digest)),
    ] {
        if !matches {
            return ChallengeVerdict::Rejected(ChallengeRejection::ExpectedMismatch(field));
        }
    }
    for (field, expected_root, actual) in [
        ("input_root", expected.input_root, cert.input_root),
        (
            "pre_state_root",
            expected.pre_state_root,
            cert.pre_state_root,
        ),
        (
            "post_state_root",
            expected.post_state_root,
            cert.post_state_root,
        ),
    ] {
        if let Some(root) = expected_root
            && root != actual
        {
            return ChallengeVerdict::Rejected(ChallengeRejection::RootMismatch(field));
        }
    }
    ChallengeVerdict::Verified {
        unique_txs: challenge.sample_ids.len() as u64,
        canonical_roots_checked: expected.input_root.is_some()
            && expected.pre_state_root.is_some()
            && expected.post_state_root.is_some(),
    }
}

/// One set of certificates claiming identical work (same fingerprint).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateWorkGroup {
    /// Shared work fingerprint (operator label excluded).
    pub fingerprint: [u8; 32],
    /// Certificates in the group, exact duplicates included.
    pub certificate_count: usize,
    /// Distinct operator labels in the group, sorted. One actor can
    /// mint many labels, so this counts labels, not people.
    pub distinct_operator_ids: Vec<Vec<u8>>,
    /// Certificates beyond the first: copies that must not multiply
    /// coverage or credit for this work beyond the replication cap.
    pub excess_copies: usize,
}

/// Group certificates by work fingerprint and return only groups with
/// more than one certificate, sorted by fingerprint. This detects
/// the same work presented under many identities; deciding how many
/// copies earn credit (the replication cap) is the caller's policy.
///
/// Every certificate is verified first and total enumerated sample
/// ids are bounded by [`MAX_AGGREGATE_SAMPLE_IDS`] before any
/// fingerprinting, matching [`aggregate_certificates`]: grouping
/// unverified claims would let tampered or malformed certificates
/// manufacture (or hide) duplicate-work groups, and unbounded
/// fingerprinting is unbounded hashing/allocation.
pub fn detect_duplicate_work(certs: &[ReplayCertificate]) -> Result<Vec<DuplicateWorkGroup>> {
    if certs.len() > MAX_CERTIFICATES_PER_AGGREGATE {
        return Err(ReplayCertificateError::TooManyCertificates(certs.len()));
    }
    let mut total_sample_ids: usize = 0;
    for cert in certs {
        total_sample_ids = total_sample_ids
            .checked_add(cert.sample_ids.len())
            .filter(|&n| n <= MAX_AGGREGATE_SAMPLE_IDS)
            .ok_or(ReplayCertificateError::AggregateSampleIdsTooMany)?;
    }
    for cert in certs {
        cert.verify()?;
    }
    let mut groups: std::collections::BTreeMap<[u8; 32], Vec<&ReplayCertificate>> =
        std::collections::BTreeMap::new();
    for cert in certs {
        groups.entry(work_fingerprint(cert)).or_default().push(cert);
    }
    let mut out = Vec::new();
    for (fingerprint, group) in groups {
        if group.len() < 2 {
            continue;
        }
        let mut operators: Vec<Vec<u8>> = group.iter().map(|c| c.operator_id.clone()).collect();
        operators.sort();
        operators.dedup();
        out.push(DuplicateWorkGroup {
            fingerprint,
            certificate_count: group.len(),
            excess_copies: group.len() - 1,
            distinct_operator_ids: operators,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    /// Enumerated certificate over `sample_ids` of a 1000-tx batch.
    fn sampled(operator: &[u8], sample_ids: Vec<u64>) -> ReplayCertificate {
        let n = sample_ids.len() as u64;
        ReplayCertificate::new(
            root(1),
            42,
            1000,
            root(2),
            root(3),
            root(4),
            OutcomeCounts {
                succeeded: n,
                failed: 0,
                skipped: 0,
            },
            coverage_permille(n, 1000),
            operator.to_vec(),
            sample_ids,
        )
        .unwrap()
    }

    fn full(operator: &[u8]) -> ReplayCertificate {
        ReplayCertificate::new(
            root(1),
            42,
            1000,
            root(2),
            root(3),
            root(4),
            OutcomeCounts {
                succeeded: 990,
                failed: 10,
                skipped: 0,
            },
            1000,
            operator.to_vec(),
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn roundtrip_enumerated_full_and_empty() {
        let certs = [
            sampled(b"op-a", vec![0, 5, 999]),
            full(b"op-b"),
            ReplayCertificate::new(
                root(1),
                0,
                0,
                root(2),
                root(3),
                root(3),
                OutcomeCounts::default(),
                0,
                b"op-c".to_vec(),
                Vec::new(),
            )
            .unwrap(),
        ];
        for cert in certs {
            let bytes = cert.encode().unwrap();
            assert_eq!(ReplayCertificate::decode(&bytes).unwrap(), cert);
            // Encoding is canonical: decode then re-encode is identity.
            let decoded = ReplayCertificate::decode(&bytes).unwrap();
            assert_eq!(decoded.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn tamper_detection_bytes_fields_and_digest() {
        let cert = sampled(b"op-a", vec![1, 2, 3]);
        let bytes = cert.encode().unwrap();

        // Flip a byte in the body (slot field) and in the digest.
        for pos in [20, bytes.len() - 1] {
            let mut tampered = bytes.clone();
            tampered[pos] ^= 0x01;
            assert_eq!(
                ReplayCertificate::decode(&tampered),
                Err(ReplayCertificateError::DigestMismatch),
                "flip at {pos}"
            );
        }
        // Truncation, trailing bytes, bad magic.
        assert!(matches!(
            ReplayCertificate::decode(&bytes[..bytes.len() - 1]),
            Err(ReplayCertificateError::EncodedLengthMismatch { .. })
        ));
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(matches!(
            ReplayCertificate::decode(&extended),
            Err(ReplayCertificateError::EncodedLengthMismatch { .. })
        ));
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            ReplayCertificate::decode(&bad_magic),
            Err(ReplayCertificateError::BadMagic)
        );
        assert_eq!(
            ReplayCertificate::decode(&bytes[..10]),
            Err(ReplayCertificateError::EncodedTooShort(10))
        );

        // Mutating a field in memory breaks verify() and decode of its
        // encoding (encode writes the stale digest as-is).
        let mut mutated = cert.clone();
        mutated.post_state_root = root(9);
        assert_eq!(
            mutated.verify(),
            Err(ReplayCertificateError::DigestMismatch)
        );
        assert_eq!(
            ReplayCertificate::decode(&mutated.encode().unwrap()),
            Err(ReplayCertificateError::DigestMismatch)
        );

        // Honest limit: recomputing the digest makes the tampered
        // record verify again. The digest is not a signature; only a
        // pinned expected digest/root catches this.
        mutated.digest = mutated.compute_digest();
        assert!(mutated.verify().is_ok());
        let pinned = ExpectedReplay {
            digest: Some(cert.digest),
            post_state_root: Some(root(4)),
            ..Default::default()
        };
        assert_eq!(
            mutated.verify_against(&pinned),
            Err(ReplayCertificateError::ExpectedMismatch("post_state_root"))
        );
    }

    #[test]
    fn verify_against_expected_roots() {
        let cert = full(b"op-a");
        let expected = ExpectedReplay {
            batch_id: Some(root(1)),
            slot: Some(42),
            tx_count: Some(1000),
            input_root: Some(root(2)),
            pre_state_root: Some(root(3)),
            post_state_root: Some(root(4)),
            digest: Some(cert.digest),
        };
        assert!(cert.verify_against(&expected).is_ok());
        for (field, wrong) in [
            (
                "input_root",
                ExpectedReplay {
                    input_root: Some(root(7)),
                    ..Default::default()
                },
            ),
            (
                "pre_state_root",
                ExpectedReplay {
                    pre_state_root: Some(root(7)),
                    ..Default::default()
                },
            ),
            (
                "slot",
                ExpectedReplay {
                    slot: Some(43),
                    ..Default::default()
                },
            ),
        ] {
            assert_eq!(
                cert.verify_against(&wrong),
                Err(ReplayCertificateError::ExpectedMismatch(field))
            );
        }
    }

    #[test]
    fn internal_consistency_rejections() {
        let base = |coverage: u16, outcomes: OutcomeCounts, ids: Vec<u64>| {
            ReplayCertificate::new(
                root(1),
                42,
                1000,
                root(2),
                root(3),
                root(4),
                outcomes,
                coverage,
                b"op".to_vec(),
                ids,
            )
        };
        let one = OutcomeCounts {
            succeeded: 1,
            ..Default::default()
        };
        // Unenumerated partial coverage.
        assert_eq!(
            base(500, OutcomeCounts::default(), vec![]),
            Err(ReplayCertificateError::UnenumeratedPartialCoverage(500))
        );
        // Coverage does not match enumerated sample size (1/1000 = 1).
        assert_eq!(
            base(2, one, vec![7]),
            Err(ReplayCertificateError::CoveragePermilleMismatch {
                stated: 2,
                derived: 1
            })
        );
        // Outcomes must count replayed transactions only.
        assert_eq!(
            base(
                1,
                OutcomeCounts {
                    succeeded: 1000,
                    ..Default::default()
                },
                vec![7]
            ),
            Err(ReplayCertificateError::OutcomeTotalMismatch {
                outcome_total: 1000,
                replayed_count: 1
            })
        );
        // Unsorted / duplicated / out-of-range sample ids.
        assert_eq!(
            base(
                2,
                OutcomeCounts {
                    succeeded: 2,
                    ..Default::default()
                },
                vec![9, 3]
            ),
            Err(ReplayCertificateError::SampleIdsNotStrictlyIncreasing)
        );
        assert_eq!(
            base(1, one, vec![1000]),
            Err(ReplayCertificateError::SampleIdOutOfRange {
                sample_id: 1000,
                tx_count: 1000
            })
        );
        // Permille above 1000, empty operator, empty-batch full claim.
        assert_eq!(
            base(1001, OutcomeCounts::default(), vec![]),
            Err(ReplayCertificateError::CoveragePermilleTooLarge(1001))
        );
        assert_eq!(
            ReplayCertificate::new(
                root(1),
                42,
                0,
                root(2),
                root(3),
                root(3),
                OutcomeCounts::default(),
                1000,
                b"op".to_vec(),
                vec![]
            ),
            Err(ReplayCertificateError::UnenumeratedPartialCoverage(1000))
        );
    }

    #[test]
    fn overflow_and_bounds() {
        // Outcome sum overflow is reported as overflow, not a mismatch.
        let overflowing = ReplayCertificate::new(
            root(1),
            42,
            1000,
            root(2),
            root(3),
            root(4),
            OutcomeCounts {
                succeeded: u64::MAX,
                failed: 1,
                skipped: 0,
            },
            1000,
            b"op".to_vec(),
            vec![],
        );
        assert_eq!(
            overflowing,
            Err(ReplayCertificateError::OutcomeCountOverflow)
        );
        // tx_count and operator bounds.
        assert_eq!(
            ReplayCertificate::new(
                root(1),
                42,
                MAX_TX_COUNT + 1,
                root(2),
                root(3),
                root(4),
                OutcomeCounts::default(),
                0,
                b"op".to_vec(),
                vec![]
            ),
            Err(ReplayCertificateError::TxCountTooLarge(MAX_TX_COUNT + 1))
        );
        assert_eq!(
            ReplayCertificate::new(
                root(1),
                42,
                1000,
                root(2),
                root(3),
                root(4),
                OutcomeCounts::default(),
                0,
                vec![b'x'; MAX_OPERATOR_ID_LEN + 1],
                vec![]
            ),
            Err(ReplayCertificateError::OperatorIdTooLong(
                MAX_OPERATOR_ID_LEN + 1
            ))
        );
        // Decode rejects a declared sample count above the cap before
        // allocating, and oversized inputs outright.
        let cert = sampled(b"op", vec![1]);
        let mut bytes = cert.encode().unwrap();
        let count_pos = FIXED_LEN - 4 + 2; // operator_len(2) + "op" before count
        bytes[count_pos..count_pos + 4]
            .copy_from_slice(&((MAX_SAMPLE_IDS as u32) + 1).to_be_bytes());
        assert_eq!(
            ReplayCertificate::decode(&bytes),
            Err(ReplayCertificateError::TooManySampleIds(MAX_SAMPLE_IDS + 1))
        );
        assert_eq!(
            ReplayCertificate::decode(&vec![0u8; MAX_ENCODED_LEN + 1]),
            Err(ReplayCertificateError::EncodedTooLong(MAX_ENCODED_LEN + 1))
        );
        // Permille helper cannot overflow on huge counts.
        assert_eq!(coverage_permille(u64::MAX, u64::MAX), 1000);
        assert_eq!(coverage_permille(1, 100_000), 0); // honest floor
    }

    #[test]
    fn coverage_union_without_double_counting() {
        // Overlapping samples: union counts 1,2,3,4 once (4, not 6),
        // and outcome totals are withheld rather than double counted.
        let a = sampled(b"op-a", vec![1, 2, 3]);
        let b = sampled(b"op-b", vec![3, 4]);
        let agg = aggregate_certificates(&[a.clone(), b]).unwrap();
        assert_eq!(agg.union_sample_ids, vec![1, 2, 3, 4]);
        assert_eq!(agg.union_replayed_count, 4);
        assert_eq!(agg.union_coverage_permille, 4);
        assert_eq!(agg.certificate_count, 2);
        assert_eq!(agg.distinct_operator_count, 2);
        assert!(!agg.full_claim_present);
        assert_eq!(agg.outcomes, None);
        assert_eq!(
            agg.outcomes_unavailable,
            Some(OutcomesUnavailable::OverlappingSamples)
        );

        // Disjoint samples: outcomes sum exactly.
        let c = sampled(b"op-c", vec![10, 11]);
        let agg = aggregate_certificates(&[a.clone(), c]).unwrap();
        assert_eq!(agg.union_replayed_count, 5);
        assert_eq!(
            agg.outcomes,
            Some(OutcomeCounts {
                succeeded: 5,
                failed: 0,
                skipped: 0
            })
        );

        // Exact duplicate contributes nothing twice.
        let agg = aggregate_certificates(&[a.clone(), a.clone()]).unwrap();
        assert_eq!(agg.certificate_count, 1);
        assert_eq!(agg.duplicates_ignored, 1);
        assert_eq!(agg.union_replayed_count, 3);

        // Identical deterministic samples from two operators: still
        // only counted once — same sample, no extra coverage.
        let ids = deterministic_sample_ids(&root(2), 1000, 50).unwrap();
        let agg = aggregate_certificates(&[sampled(b"op-a", ids.clone()), sampled(b"op-b", ids)])
            .unwrap();
        assert_eq!(agg.union_replayed_count, 50);
        assert_eq!(agg.union_coverage_permille, 50);
    }

    #[test]
    fn aggregation_full_claim_and_conflicts() {
        // Full claim dominates: union is the whole batch, outcomes are
        // the full claim's, partial claims add nothing.
        let agg = aggregate_certificates(&[sampled(b"op-a", vec![1, 2]), full(b"op-b")]).unwrap();
        assert!(agg.full_claim_present);
        assert_eq!(agg.union_replayed_count, 1000);
        assert_eq!(agg.union_coverage_permille, 1000);
        assert_eq!(agg.union_sample_ids, vec![1, 2]); // enumeration kept honest
        assert_eq!(
            agg.outcomes,
            Some(OutcomeCounts {
                succeeded: 990,
                failed: 10,
                skipped: 0
            })
        );

        // Two full claims disagreeing on outcomes: refuse to pick.
        let mut other_full = full(b"op-c");
        other_full.outcomes = OutcomeCounts {
            succeeded: 1000,
            failed: 0,
            skipped: 0,
        };
        other_full.digest = other_full.compute_digest();
        assert_eq!(
            aggregate_certificates(&[full(b"op-b"), other_full]),
            Err(ReplayCertificateError::ConflictingFullOutcomes)
        );

        // Different claimed post root: no manufactured union.
        let mut conflicting = sampled(b"op-d", vec![1]);
        conflicting.post_state_root = root(8);
        conflicting.digest = conflicting.compute_digest();
        assert_eq!(
            aggregate_certificates(&[sampled(b"op-a", vec![2]), conflicting]),
            Err(ReplayCertificateError::ConflictingCertificates(
                "post_state_root"
            ))
        );

        // A tampered certificate poisons the aggregation, and empty
        // input is an error.
        let mut tampered = sampled(b"op-a", vec![1]);
        tampered.slot = 43;
        assert_eq!(
            aggregate_certificates(&[tampered]),
            Err(ReplayCertificateError::DigestMismatch)
        );
        assert_eq!(
            aggregate_certificates(&[]),
            Err(ReplayCertificateError::NoCertificates)
        );
    }

    #[test]
    fn deterministic_sample_selection() {
        let a = deterministic_sample_ids(&root(2), 1000, 50).unwrap();
        let b = deterministic_sample_ids(&root(2), 1000, 50).unwrap();
        assert_eq!(a, b); // same input root, same sample, every operator
        assert_eq!(a.len(), 50);
        assert!(a.windows(2).all(|w| w[0] < w[1]));
        assert!(a.iter().all(|&id| id < 1000));
        // Different input root, (overwhelmingly) different sample.
        assert_ne!(a, deterministic_sample_ids(&root(6), 1000, 50).unwrap());
        // Asking for the whole batch enumerates it; invalid asks fail.
        assert_eq!(
            deterministic_sample_ids(&root(2), 5, 5).unwrap(),
            vec![0, 1, 2, 3, 4]
        );
        assert_eq!(
            deterministic_sample_ids(&root(2), 0, 1),
            Err(ReplayCertificateError::InvalidSampleRequest)
        );
        assert_eq!(
            deterministic_sample_ids(&root(2), 1000, MAX_SAMPLE_IDS as u64 + 1),
            Err(ReplayCertificateError::InvalidSampleRequest)
        );
        // Selected ids plug straight into a valid certificate.
        let cert = sampled(b"op", a);
        assert_eq!(cert.coverage_permille, 50);
        assert!(cert.verify().is_ok());
    }

    #[test]
    fn challenge_assignment_is_deterministic_and_operator_specific() {
        let a = assign_sample_challenge(root(9), 7, b"op-a", root(1), 10_000, 100).unwrap();
        let again = assign_sample_challenge(root(9), 7, b"op-a", root(1), 10_000, 100).unwrap();
        assert_eq!(a, again);
        assert_eq!(a.sample_ids.len(), 100);
        assert!(a.sample_ids.windows(2).all(|w| w[0] < w[1]));
        // Different operator / epoch / seed: different assigned sample,
        // so one operator's receipt does not answer another's challenge.
        let b = assign_sample_challenge(root(9), 7, b"op-b", root(1), 10_000, 100).unwrap();
        assert_ne!(a.sample_ids, b.sample_ids);
        assert_ne!(
            a.sample_ids,
            assign_sample_challenge(root(9), 8, b"op-a", root(1), 10_000, 100)
                .unwrap()
                .sample_ids
        );
        assert_ne!(
            a.sample_ids,
            assign_sample_challenge(root(10), 7, b"op-a", root(1), 10_000, 100)
                .unwrap()
                .sample_ids
        );
        // Adversarial assignment requests are refused, not clamped.
        assert!(assign_sample_challenge(root(9), 7, b"", root(1), 100, 10).is_err());
        assert!(assign_sample_challenge(root(9), 7, b"op", root(1), 0, 10).is_err());
        assert!(assign_sample_challenge(root(9), 7, b"op", root(1), 100, 0).is_err());
        assert!(assign_sample_challenge(root(9), 7, b"op", root(1), 100, 101).is_err());
    }

    #[test]
    fn challenge_response_fake_and_self_selected_are_rejected() {
        let challenge = assign_sample_challenge(root(9), 7, b"op-a", root(1), 1000, 50).unwrap();
        let canonical = ExpectedReplay {
            input_root: Some(root(2)),
            pre_state_root: Some(root(3)),
            post_state_root: Some(root(4)),
            ..Default::default()
        };
        let honest = sampled(b"op-a", challenge.sample_ids.clone());
        assert_eq!(
            verify_challenge_response(&honest, &challenge, &canonical),
            ChallengeVerdict::Verified {
                unique_txs: 50,
                canonical_roots_checked: true
            }
        );
        // Right sample, roots not supplied: verified shape, but not
        // creditworthy — self-reported until canonical roots check.
        assert_eq!(
            verify_challenge_response(&honest, &challenge, &ExpectedReplay::default()),
            ChallengeVerdict::Verified {
                unique_txs: 50,
                canonical_roots_checked: false
            }
        );
        // Fake receipt: assigned sample, invented post root (digest
        // recomputed, so only the canonical comparison catches it).
        let mut fake = honest.clone();
        fake.post_state_root = root(8);
        fake.digest = fake.compute_digest();
        assert_eq!(
            verify_challenge_response(&fake, &challenge, &canonical),
            ChallengeVerdict::Rejected(ChallengeRejection::RootMismatch("post_state_root"))
        );
        // Self-selected easy sample instead of the assigned one.
        let easy = sampled(b"op-a", (0..50).collect());
        assert_eq!(
            verify_challenge_response(&easy, &challenge, &canonical),
            ChallengeVerdict::Rejected(ChallengeRejection::SampleMismatch)
        );
        // Copied receipt under the copier's label, and tampered receipt.
        let copied = sampled(b"op-b", challenge.sample_ids.clone());
        assert_eq!(
            verify_challenge_response(&copied, &challenge, &canonical),
            ChallengeVerdict::Rejected(ChallengeRejection::OperatorMismatch)
        );
        let mut tampered = honest.clone();
        tampered.slot = 99;
        assert_eq!(
            verify_challenge_response(&tampered, &challenge, &canonical),
            ChallengeVerdict::Rejected(ChallengeRejection::InvalidCertificate)
        );
    }

    #[test]
    fn duplicate_work_same_claim_many_identities_one_group() {
        // Ten labels, byte-identical work claim: one fingerprint group.
        let certs: Vec<ReplayCertificate> = (0..10)
            .map(|i| sampled(format!("sybil-{i}").as_bytes(), vec![1, 2, 3]))
            .collect();
        let groups = detect_duplicate_work(&certs).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].certificate_count, 10);
        assert_eq!(groups[0].distinct_operator_ids.len(), 10);
        assert_eq!(groups[0].excess_copies, 9);
        // Distinct work is not flagged; fingerprint ignores operator.
        let distinct = vec![sampled(b"op-a", vec![1, 2]), sampled(b"op-b", vec![3, 4])];
        assert!(detect_duplicate_work(&distinct).unwrap().is_empty());
        assert_eq!(
            work_fingerprint(&sampled(b"op-a", vec![1, 2])),
            work_fingerprint(&sampled(b"op-b", vec![1, 2]))
        );
        assert_ne!(
            work_fingerprint(&sampled(b"op-a", vec![1, 2])),
            work_fingerprint(&sampled(b"op-a", vec![1, 3]))
        );
    }

    #[test]
    fn aggregation_rejects_enumerated_outcomes_contradicting_full_claim() {
        // Sample of 20 all-failed cannot be a subset of a full claim
        // reporting only 10 failures in the whole batch.
        let mut contradicting = sampled(b"op-a", (0..20).collect());
        contradicting.outcomes = OutcomeCounts {
            succeeded: 0,
            failed: 20,
            skipped: 0,
        };
        contradicting.digest = contradicting.compute_digest();
        assert_eq!(
            aggregate_certificates(&[contradicting, full(b"op-b")]),
            Err(ReplayCertificateError::ConflictingEnumeratedOutcomes)
        );
        // Enumerated whole batch (1000 succeeded) vs full claim
        // (990 succeeded / 10 failed): also a contradiction, not a
        // silent preference for either side.
        let enumerated_full = sampled(b"op-a", (0..1000).collect());
        assert_eq!(
            aggregate_certificates(&[enumerated_full, full(b"op-b")]),
            Err(ReplayCertificateError::ConflictingEnumeratedOutcomes)
        );
        // A consistent subset still aggregates with full outcomes.
        let mut consistent = sampled(b"op-a", (0..20).collect());
        consistent.outcomes = OutcomeCounts {
            succeeded: 15,
            failed: 5,
            skipped: 0,
        };
        consistent.digest = consistent.compute_digest();
        let agg = aggregate_certificates(&[consistent, full(b"op-b")]).unwrap();
        assert_eq!(
            agg.outcomes,
            Some(OutcomeCounts {
                succeeded: 990,
                failed: 10,
                skipped: 0
            })
        );
    }

    #[test]
    fn aggregate_and_duplicate_work_bound_total_sample_ids_before_hashing() {
        // Four certificates each carrying just over 1M sample ids
        // exceed the 4M aggregate cap in total. The cap fires on
        // lengths alone, before verification/fingerprint hashing,
        // and exact duplicates count toward it.
        let mut bloated = sampled(b"op-a", vec![1]);
        bloated.sample_ids = vec![0; MAX_SAMPLE_IDS + 1];
        let certs = vec![bloated.clone(), bloated.clone(), bloated.clone(), bloated];
        assert_eq!(
            aggregate_certificates(&certs),
            Err(ReplayCertificateError::AggregateSampleIdsTooMany)
        );
        assert_eq!(
            detect_duplicate_work(&certs),
            Err(ReplayCertificateError::AggregateSampleIdsTooMany)
        );
        // Tampered certificates are refused by duplicate detection,
        // not grouped by their (unverified) claim.
        let mut tampered = sampled(b"op-a", vec![1, 2, 3]);
        tampered.slot = 43;
        assert_eq!(
            detect_duplicate_work(&[tampered, sampled(b"op-b", vec![1, 2, 3])]),
            Err(ReplayCertificateError::DigestMismatch)
        );
        assert!(detect_duplicate_work(&[]).unwrap().is_empty());
    }

    #[test]
    fn sample_requests_are_exact_or_refused() {
        // More distinct indices than the batch holds: error, not a
        // silently smaller sample. Zero is an empty selection.
        assert_eq!(
            deterministic_sample_ids(&root(2), 5, 6),
            Err(ReplayCertificateError::InvalidSampleRequest)
        );
        assert_eq!(
            deterministic_sample_ids(&root(2), 5, 0).unwrap(),
            Vec::<u64>::new()
        );
        // Full-batch challenge assignment enumerates directly.
        let challenge =
            assign_sample_challenge(root(9), 7, b"op-a", root(1), 100_000, 100_000).unwrap();
        assert_eq!(challenge.sample_ids.len(), 100_000);
        assert_eq!(challenge.sample_ids.first(), Some(&0));
        assert_eq!(challenge.sample_ids.last(), Some(&99_999));
    }

    #[test]
    fn challenge_response_checks_every_supplied_expected_value() {
        let challenge = assign_sample_challenge(root(9), 7, b"op-a", root(1), 1000, 50).unwrap();
        let honest = sampled(b"op-a", challenge.sample_ids.clone());
        // Slot/digest are not in the challenge; pinning wrong values
        // must reject, pinning right values must still verify.
        for expected in [
            ExpectedReplay {
                slot: Some(43),
                ..Default::default()
            },
            ExpectedReplay {
                digest: Some(root(9)),
                ..Default::default()
            },
            ExpectedReplay {
                batch_id: Some(root(9)),
                ..Default::default()
            },
        ] {
            assert!(matches!(
                verify_challenge_response(&honest, &challenge, &expected),
                ChallengeVerdict::Rejected(ChallengeRejection::ExpectedMismatch(_))
            ));
        }
        let pinned = ExpectedReplay {
            batch_id: Some(root(1)),
            slot: Some(42),
            tx_count: Some(1000),
            input_root: Some(root(2)),
            pre_state_root: Some(root(3)),
            post_state_root: Some(root(4)),
            digest: Some(honest.digest),
        };
        assert_eq!(
            verify_challenge_response(&honest, &challenge, &pinned),
            ChallengeVerdict::Verified {
                unique_txs: 50,
                canonical_roots_checked: true
            }
        );
    }
}
