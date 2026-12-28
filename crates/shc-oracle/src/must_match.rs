//! Must-Match Ledger: full-corpus blocker classification plus
//! pinned-Agave-oracle conformance receipts (gates G0-G1 in
//! `docs/STATUS.md`).
//!
//! # In simple words
//!
//! Example: the saved Devnet corpus has 289 transactions. This
//! module puts **every one** into exactly one named bucket —
//! `matched`, `diverged`, a covered-but-not-compared bucket, or
//! `uncovered-<primary-reason>` — and ranks the blocker buckets
//! so the next coverage work is driven by counts, not opinion.
//! Re-running over the same bundles must produce byte-identical
//! ledger text; [`MustMatchLedger::verify_rerun`] is that check.
//!
//! Separately, a conformance receipt records one comparison
//! against a *pinned* Agave oracle bundle: the exact binary name,
//! version, binary SHA-256, cluster, command, bundle fingerprint,
//! and input fingerprint must all match an explicit allowlist
//! entry ([`OraclePin`]), every vector must be compared, every
//! accepted output must be pinned, produced, and matched, and
//! there must be zero divergences, extras, duplicates, or
//! over-cap candidates. Anything less issues a `blocked` receipt
//! naming every reason — never a conforming one.
//!
//! # Honest scope (no overclaim)
//!
//! * Corpus replay here uses [`ReplayOptions::default`]: the
//!   synthetic labelled pre-state. A `matched` bucket entry means
//!   the compared covered subset matched the bundle's recorded
//!   status/fee (and exact-model CU where recorded) under that
//!   invented funding. It is **not** source-chain evidence, not
//!   bank-hash parity, and not Agave/Firedancer equivalence.
//! * Uncovered transactions are classified, not executed and not
//!   compared. `289/289 classified` is a statement about the
//!   ledger's accounting, not about coverage: covered, compared,
//!   and matched counts are reported separately and are much
//!   smaller.
//! * A conforming receipt proves agreement on the pinned
//!   bundle's vectors and compared fields only, under a
//!   provenance *claim* recorded in the bundle. This module runs
//!   no Agave binary, opens no network connection, and cannot
//!   verify the named binary really produced the vectors. The
//!   receipt fingerprint is tamper-evidence, not a signature: a
//!   wholly fabricated bundle, allowlist, and receipt with
//!   well-shaped fields is still only a claim. What the pin does
//!   guarantee is that mutating any oracle result, candidate,
//!   provenance field, or receipt field after pinning is caught
//!   by [`verify_conformance_receipt`] /
//!   [`ConformanceReceipt::fingerprint_ok`].
//! * `source-text`, `synthetic`, and `harness-binary` bundles can
//!   never receive a conforming pinned-Agave receipt here, however
//!   cleanly they agree.
use std::collections::{BTreeMap, BTreeSet};

use shc_core::hash::{hash_domain, to_hex};

use crate::agave_diff::{
    AgaveProvenance, AgaveReferenceBundle, CandidateOutcome, EvidenceKind, compare_candidates,
    validate_bundle, validate_provenance,
};
use crate::block_bundle::{BlockBundle, bundle_integrity_hash, encode_hex};
use crate::block_replay::{
    BlockReplayReport, CoverageCauseCategory, ReplayNotCompared, ReplayOptions, ReplayTxVerdict,
    ReplayUncoveredKind, replay_block,
};

/// Maximum corpus bundles accepted into one ledger. Beyond this
/// the ledger is refused as a whole (see
/// [`build_must_match_ledger`]) rather than silently truncated:
/// a partial corpus must never read as the full corpus.
pub const MAX_CORPUS_BUNDLES: usize = 1_024;
/// Maximum corpus transactions classified in one ledger.
pub const MAX_CORPUS_TXS: usize = 1_000_000;
/// Maximum oracle cases (receipts) in one ledger.
pub const MAX_ORACLE_CASES: usize = 1_024;
/// Maximum allowlist pins considered for one receipt.
pub const MAX_ORACLE_PINS: usize = 1_024;

// Corpus classification (G0)

/// The exactly-one bucket every corpus transaction lands in.
/// Uncovered transactions partition by their *primary* (first,
/// most fundamental) uncovered reason, so bucket counts sum
/// exactly to the corpus total.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MustMatchBucket {
    /// Covered, compared, and every compared field matched.
    Matched,
    /// Covered and compared, at least one field diverged. Any
    /// entry here is an unexplained divergence until fixed.
    Diverged,
    /// Covered but executed after an uncovered transaction:
    /// state is incomplete, so the outcome is not comparable.
    CoveredNotComparedIncompleteState,
    /// Covered and executed, but the bundle recorded no
    /// expectation to compare against.
    CoveredNotComparedMissingExpected,
    /// Covered shape, but replay refused over the pre-state cap.
    CoveredNotComparedPreStateOverCap,
    /// Outside the covered subset, partitioned by primary reason.
    Uncovered(ReplayUncoveredKind),
    /// The replay report was internally inconsistent for this
    /// transaction (for example uncovered with no reason). Kept
    /// as its own bucket so the partition still reconciles, and
    /// it blocks [`MustMatchLedger::is_fully_classified`].
    Unclassified,
}

impl MustMatchBucket {
    /// Stable token used in the canonical ledger text.
    pub fn token(self) -> String {
        match self {
            MustMatchBucket::Matched => "matched".to_string(),
            MustMatchBucket::Diverged => "diverged".to_string(),
            MustMatchBucket::CoveredNotComparedIncompleteState => {
                "covered-not-compared-incomplete-state".to_string()
            }
            MustMatchBucket::CoveredNotComparedMissingExpected => {
                "covered-not-compared-missing-expected".to_string()
            }
            MustMatchBucket::CoveredNotComparedPreStateOverCap => {
                "covered-not-compared-pre-state-over-cap".to_string()
            }
            MustMatchBucket::Uncovered(kind) => format!("uncovered-{}", kind.as_str()),
            MustMatchBucket::Unclassified => "unclassified".to_string(),
        }
    }

    /// True for buckets that block a must-match claim on the
    /// corpus (everything except `matched`; uncovered buckets
    /// block coverage claims but are *explained* blockers, while
    /// `diverged`/`unclassified` are unexplained).
    pub fn is_blocker(self) -> bool {
        self != MustMatchBucket::Matched
    }

    /// True when the bucket is an unexplained divergence or an
    /// accounting inconsistency, as opposed to an explained
    /// coverage/comparison gap.
    pub fn is_unexplained(self) -> bool {
        matches!(
            self,
            MustMatchBucket::Diverged | MustMatchBucket::Unclassified
        )
    }
}

/// One classified corpus transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MustMatchEntry {
    /// Bundle name as recorded in the bundle.
    pub bundle_name: String,
    /// SHA-256 integrity hash of the bundle (hex), binding the
    /// entry to the exact bundle bytes' canonical content.
    pub bundle_integrity_hex: String,
    pub cluster: String,
    pub slot: u64,
    /// Transaction index inside its bundle.
    pub tx_index: usize,
    /// Wire version token (`legacy`/`v0`/`v1`/`unknown`).
    pub version: String,
    pub bucket: MustMatchBucket,
    /// Every distinct uncovered reason kind token, in report
    /// order (empty when covered). The bucket uses only the
    /// primary; the full set is kept so secondary blockers are
    /// not hidden by the partition.
    pub reason_kinds: Vec<String>,
    /// Distinct uncovered program ids (hex) invoked by this
    /// transaction's uncovered instructions, sorted. Names the
    /// concrete coverage gap behind an `uncovered-*` bucket.
    pub uncovered_programs: Vec<String>,
    /// Recorded expected status token, or `none`.
    pub expected_status: String,
    /// Local actual status token, or `none` when not executed.
    pub actual_status: String,
    pub expected_fee: Option<u64>,
    pub actual_fee: Option<u64>,
    /// CU comparison status token from replay (`matched`,
    /// `diverged`, `not-compared`, ...). A `matched` bucket with
    /// `cu=not-compared` never claims a CU match.
    pub cu_status: String,
    pub executed_after_uncovered: bool,
}

impl MustMatchEntry {
    fn canonical_line(&self, sequence: usize) -> String {
        format!(
            "tx seq={} bundle={} bundle-integrity={} cluster={} slot={} index={} version={} bucket={} reasons={} programs={} expected={} actual={} expected-fee={} actual-fee={} cu={} after-uncovered={}",
            sequence,
            sanitize(&self.bundle_name),
            sanitize(&self.bundle_integrity_hex),
            sanitize(&self.cluster),
            self.slot,
            self.tx_index,
            sanitize(&self.version),
            self.bucket.token(),
            join_or_none(&self.reason_kinds),
            join_or_none(&self.uncovered_programs),
            sanitize(&self.expected_status),
            sanitize(&self.actual_status),
            opt_u64(self.expected_fee),
            opt_u64(self.actual_fee),
            sanitize(&self.cu_status),
            self.executed_after_uncovered,
        )
    }
}

/// Per-bundle accounting inside the ledger, reconciled against
/// the replay report that produced the entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusBundleSummary {
    pub bundle_name: String,
    pub bundle_integrity_hex: String,
    pub cluster: String,
    pub slot: u64,
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    pub compared: usize,
    pub matched: usize,
    pub diverged: usize,
    pub not_compared: usize,
    /// Replay state-source label (`synthetic-labelled` for the
    /// default options this module always uses).
    pub state_source: String,
    /// True when the replay report's own partitions reconciled
    /// and every entry index was present exactly once.
    pub report_consistent: bool,
}

// Pinned Agave oracle conformance receipts (G1)

/// One explicit allowlist pin for a pinned Agave oracle bundle.
/// Every field must match exactly; there is no wildcard, prefix,
/// or "any version" pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OraclePin {
    pub bundle_name: String,
    /// Fingerprint of the whole reference bundle
    /// ([`AgaveReferenceBundle::fingerprint_hex`]).
    pub bundle_fingerprint_hex: String,
    /// Input fingerprint recorded in the bundle. A conforming
    /// receipt additionally requires it to equal the bundle's
    /// computed vector fingerprint, so the pin binds the exact
    /// vector contents, not an adapter-chosen label.
    pub input_fingerprint_hex: String,
    pub binary_name: String,
    pub binary_version: String,
    pub binary_sha256_hex: String,
    pub cluster: String,
    /// Exact command recorded in the bundle provenance.
    pub command: String,
}

/// Why a receipt is blocked. Every applicable reason is listed;
/// fixing one never hides another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReceiptBlocker {
    EmptyAllowlist,
    AllowlistOverCap,
    MalformedPin,
    DuplicatePin,
    NoMatchingPin,
    AmbiguousPin,
    InvalidBundle,
    NotAgaveBinaryEvidence,
    InvalidProvenance,
    InputFingerprintNotVectorBound,
    ReportIntegrityMismatch,
    NoVectorsCompared,
    NotAllVectorsCompared,
    Diverged,
    FalseAccept,
    OutputNotCompared,
    ExtraCandidates,
    DuplicateCandidates,
    CandidatesOverCap,
    AccountingInconsistent,
}

impl ReceiptBlocker {
    pub fn token(self) -> &'static str {
        match self {
            ReceiptBlocker::EmptyAllowlist => "empty-allowlist",
            ReceiptBlocker::AllowlistOverCap => "allowlist-over-cap",
            ReceiptBlocker::MalformedPin => "malformed-pin",
            ReceiptBlocker::DuplicatePin => "duplicate-pin",
            ReceiptBlocker::NoMatchingPin => "no-matching-pin",
            ReceiptBlocker::AmbiguousPin => "ambiguous-pin",
            ReceiptBlocker::InvalidBundle => "invalid-bundle",
            ReceiptBlocker::NotAgaveBinaryEvidence => "not-agave-binary-evidence",
            ReceiptBlocker::InvalidProvenance => "invalid-provenance",
            ReceiptBlocker::InputFingerprintNotVectorBound => "input-fingerprint-not-vector-bound",
            ReceiptBlocker::ReportIntegrityMismatch => "report-integrity-mismatch",
            ReceiptBlocker::NoVectorsCompared => "no-vectors-compared",
            ReceiptBlocker::NotAllVectorsCompared => "not-all-vectors-compared",
            ReceiptBlocker::Diverged => "diverged",
            ReceiptBlocker::FalseAccept => "false-accept",
            ReceiptBlocker::OutputNotCompared => "output-not-compared",
            ReceiptBlocker::ExtraCandidates => "extra-candidates",
            ReceiptBlocker::DuplicateCandidates => "duplicate-candidates",
            ReceiptBlocker::CandidatesOverCap => "candidates-over-cap",
            ReceiptBlocker::AccountingInconsistent => "accounting-inconsistent",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "empty-allowlist" => ReceiptBlocker::EmptyAllowlist,
            "allowlist-over-cap" => ReceiptBlocker::AllowlistOverCap,
            "malformed-pin" => ReceiptBlocker::MalformedPin,
            "duplicate-pin" => ReceiptBlocker::DuplicatePin,
            "no-matching-pin" => ReceiptBlocker::NoMatchingPin,
            "ambiguous-pin" => ReceiptBlocker::AmbiguousPin,
            "invalid-bundle" => ReceiptBlocker::InvalidBundle,
            "not-agave-binary-evidence" => ReceiptBlocker::NotAgaveBinaryEvidence,
            "invalid-provenance" => ReceiptBlocker::InvalidProvenance,
            "input-fingerprint-not-vector-bound" => ReceiptBlocker::InputFingerprintNotVectorBound,
            "report-integrity-mismatch" => ReceiptBlocker::ReportIntegrityMismatch,
            "no-vectors-compared" => ReceiptBlocker::NoVectorsCompared,
            "not-all-vectors-compared" => ReceiptBlocker::NotAllVectorsCompared,
            "diverged" => ReceiptBlocker::Diverged,
            "false-accept" => ReceiptBlocker::FalseAccept,
            "output-not-compared" => ReceiptBlocker::OutputNotCompared,
            "extra-candidates" => ReceiptBlocker::ExtraCandidates,
            "duplicate-candidates" => ReceiptBlocker::DuplicateCandidates,
            "candidates-over-cap" => ReceiptBlocker::CandidatesOverCap,
            "accounting-inconsistent" => ReceiptBlocker::AccountingInconsistent,
            _ => return None,
        })
    }
}

/// Receipt verdict. There is deliberately no "clients are
/// equivalent" variant: `MustMatch` is scoped to the pinned
/// bundle's vectors and compared fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptVerdict {
    MustMatch,
    Blocked(Vec<ReceiptBlocker>),
}

impl ReceiptVerdict {
    pub fn token(&self) -> &'static str {
        match self {
            ReceiptVerdict::MustMatch => "must-match",
            ReceiptVerdict::Blocked(_) => "blocked",
        }
    }
}

/// One conformance receipt: the pinned identity, the candidate
/// set fingerprint, the comparison accounting, the verdict, and
/// a fingerprint over all of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceReceipt {
    pub bundle_name: String,
    pub bundle_fingerprint_hex: String,
    pub input_fingerprint_hex: String,
    /// Fingerprint of the candidate records (canonical order:
    /// candidate order in the input does not change it, any
    /// candidate content change does).
    pub candidates_fingerprint_hex: String,
    pub evidence: EvidenceKind,
    pub binary_name: Option<String>,
    pub binary_version: Option<String>,
    pub binary_sha256_hex: Option<String>,
    pub cluster: Option<String>,
    pub command: String,
    pub captured_at: String,
    /// True when exactly one well-formed allowlist pin matched
    /// every pinned field.
    pub pin_matched: bool,
    pub total: usize,
    pub compared: usize,
    pub agreed: usize,
    pub diverged: usize,
    pub not_compared: usize,
    pub false_accepts: usize,
    pub false_rejects: usize,
    pub output_compared: usize,
    pub output_matched: usize,
    pub output_diverged: usize,
    pub output_not_compared: usize,
    pub extra_candidates: usize,
    pub duplicate_candidates: usize,
    pub candidates_over_cap: usize,
    /// Integrity seal of the underlying comparison report.
    pub report_integrity_hex: String,
    pub verdict: ReceiptVerdict,
    /// Fingerprint over every field above. Tamper-evidence
    /// only, not a signature (see module docs).
    pub receipt_fingerprint_hex: String,
}

impl ConformanceReceipt {
    fn compute_fingerprint_hex(&self) -> String {
        let blockers = match &self.verdict {
            ReceiptVerdict::MustMatch => "none".to_string(),
            ReceiptVerdict::Blocked(list) => {
                list.iter().map(|b| b.token()).collect::<Vec<_>>().join(",")
            }
        };
        let parts: Vec<String> = vec![
            self.bundle_name.clone(),
            self.bundle_fingerprint_hex.clone(),
            self.input_fingerprint_hex.clone(),
            self.candidates_fingerprint_hex.clone(),
            self.evidence.token().to_string(),
            opt_str(self.binary_name.as_deref()),
            opt_str(self.binary_version.as_deref()),
            opt_str(self.binary_sha256_hex.as_deref()),
            opt_str(self.cluster.as_deref()),
            self.command.clone(),
            self.captured_at.clone(),
            self.pin_matched.to_string(),
            self.total.to_string(),
            self.compared.to_string(),
            self.agreed.to_string(),
            self.diverged.to_string(),
            self.not_compared.to_string(),
            self.false_accepts.to_string(),
            self.false_rejects.to_string(),
            self.output_compared.to_string(),
            self.output_matched.to_string(),
            self.output_diverged.to_string(),
            self.output_not_compared.to_string(),
            self.extra_candidates.to_string(),
            self.duplicate_candidates.to_string(),
            self.candidates_over_cap.to_string(),
            self.report_integrity_hex.clone(),
            self.verdict.token().to_string(),
            blockers,
        ];
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
        to_hex(&hash_domain(b"shc-must-match-receipt-v1", &refs))
    }

    /// True when no receipt field was mutated after issuance.
    pub fn fingerprint_ok(&self) -> bool {
        valid_hex32(&self.receipt_fingerprint_hex)
            && self.receipt_fingerprint_hex == self.compute_fingerprint_hex()
    }

    /// True only for an unmutated `must-match` receipt. This
    /// alone does not prove the receipt was honestly issued —
    /// use [`verify_conformance_receipt`] against the bundle,
    /// candidates, and allowlist for that.
    pub fn is_conforming(&self) -> bool {
        self.fingerprint_ok()
            && self.verdict == ReceiptVerdict::MustMatch
            && self.pin_matched
            && self.evidence == EvidenceKind::AgaveBinary
    }

    /// Canonical one-receipt text form (see
    /// [`parse_conformance_receipt`]).
    pub fn serialize(&self) -> String {
        let blockers = match &self.verdict {
            ReceiptVerdict::MustMatch => "none".to_string(),
            ReceiptVerdict::Blocked(list) if list.is_empty() => "none".to_string(),
            ReceiptVerdict::Blocked(list) => {
                list.iter().map(|b| b.token()).collect::<Vec<_>>().join(",")
            }
        };
        format!(
            "hypercore-must-match-receipt 1\n\
             bundle {bundle}\n\
             bundle-fingerprint {bundle_fp}\n\
             input-fingerprint {input_fp}\n\
             candidates-fingerprint {candidates_fp}\n\
             evidence {evidence}\n\
             binary-name {binary}\n\
             binary-version {version}\n\
             binary-sha256 {sha}\n\
             cluster {cluster}\n\
             command {command}\n\
             captured-at {captured}\n\
             pin-matched {pin}\n\
             accounting total={total} compared={compared} agreed={agreed} diverged={diverged} not-compared={not_compared} false-accepts={fa} false-rejects={fr} output-compared={oc} output-matched={om} output-diverged={od} output-not-compared={onc} extra-candidates={extra} duplicate-candidates={dup} candidates-over-cap={over}\n\
             report-integrity {report}\n\
             verdict {verdict}\n\
             blockers {blockers}\n\
             receipt-fingerprint {receipt_fp}\n\
             end\n",
            bundle = sanitize(&self.bundle_name),
            bundle_fp = sanitize(&self.bundle_fingerprint_hex),
            input_fp = sanitize(&self.input_fingerprint_hex),
            candidates_fp = sanitize(&self.candidates_fingerprint_hex),
            evidence = self.evidence.token(),
            binary = sanitize(self.binary_name.as_deref().unwrap_or("none")),
            version = sanitize(self.binary_version.as_deref().unwrap_or("none")),
            sha = sanitize(self.binary_sha256_hex.as_deref().unwrap_or("none")),
            cluster = sanitize(self.cluster.as_deref().unwrap_or("none")),
            command = sanitize_command(&self.command),
            captured = sanitize(&self.captured_at),
            pin = self.pin_matched,
            total = self.total,
            compared = self.compared,
            agreed = self.agreed,
            diverged = self.diverged,
            not_compared = self.not_compared,
            fa = self.false_accepts,
            fr = self.false_rejects,
            oc = self.output_compared,
            om = self.output_matched,
            od = self.output_diverged,
            onc = self.output_not_compared,
            extra = self.extra_candidates,
            dup = self.duplicate_candidates,
            over = self.candidates_over_cap,
            report = sanitize(&self.report_integrity_hex),
            verdict = self.verdict.token(),
            blockers = blockers,
            receipt_fp = sanitize(&self.receipt_fingerprint_hex),
        )
    }
}

/// Parse the canonical receipt text. Strict: exact directive
/// order, canonical numbers, known tokens, and the receipt
/// fingerprint must verify — a mutated receipt line is a parse
/// error, never a conforming receipt.
pub fn parse_conformance_receipt(text: &str) -> Result<ConformanceReceipt, String> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != 19 {
        return Err(format!(
            "receipt must have exactly 19 lines, got {}",
            lines.len()
        ));
    }
    if lines[0] != "hypercore-must-match-receipt 1" {
        return Err("line 1: bad receipt header".to_string());
    }
    if lines[18] != "end" {
        return Err("line 19: receipt must end with 'end'".to_string());
    }
    let field = |idx: usize, key: &str| -> Result<String, String> {
        let line = lines[idx];
        let rest = line
            .strip_prefix(key)
            .and_then(|r| r.strip_prefix(' '))
            .ok_or_else(|| format!("line {}: expected '{key} <value>'", idx + 1))?;
        if rest.is_empty() || rest.trim() != rest {
            return Err(format!("line {}: non-canonical value", idx + 1));
        }
        Ok(rest.to_string())
    };
    let opt_field = |idx: usize, key: &str| -> Result<Option<String>, String> {
        let value = field(idx, key)?;
        Ok(if value == "none" { None } else { Some(value) })
    };
    let evidence = match field(5, "evidence")?.as_str() {
        "agave-binary" => EvidenceKind::AgaveBinary,
        "harness-binary" => EvidenceKind::HarnessBinary,
        "source-text" => EvidenceKind::SourceText,
        "synthetic" => EvidenceKind::Synthetic,
        other => return Err(format!("line 6: unknown evidence '{other}'")),
    };
    let pin_matched = match field(12, "pin-matched")?.as_str() {
        "true" => true,
        "false" => false,
        other => {
            return Err(format!(
                "line 13: pin-matched must be true/false, got '{other}'"
            ));
        }
    };
    let accounting_line = field(13, "accounting")?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for pair in accounting_line.split(' ') {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| format!("line 14: bad accounting pair '{pair}'"))?;
        let parsed = parse_canonical_usize(value)
            .ok_or_else(|| format!("line 14: non-canonical count '{pair}'"))?;
        if counts.insert(key.to_string(), parsed).is_some() {
            return Err(format!("line 14: duplicate accounting key '{key}'"));
        }
    }
    let count = |key: &str| -> Result<usize, String> {
        counts
            .get(key)
            .copied()
            .ok_or_else(|| format!("line 14: missing accounting key '{key}'"))
    };
    if counts.len() != 14 {
        return Err("line 14: accounting must carry exactly 14 counts".to_string());
    }
    let verdict_token = field(15, "verdict")?;
    let blockers_token = field(16, "blockers")?;
    let verdict = match (verdict_token.as_str(), blockers_token.as_str()) {
        ("must-match", "none") => ReceiptVerdict::MustMatch,
        ("blocked", "none") => {
            return Err("blocked receipt must name at least one blocker".to_string());
        }
        ("blocked", list) => {
            let mut blockers = Vec::new();
            for token in list.split(',') {
                let blocker = ReceiptBlocker::from_token(token)
                    .ok_or_else(|| format!("line 17: unknown blocker '{token}'"))?;
                if blockers.contains(&blocker) {
                    return Err(format!("line 17: duplicate blocker '{token}'"));
                }
                blockers.push(blocker);
            }
            let mut sorted = blockers.clone();
            sorted.sort();
            if sorted != blockers {
                return Err("line 17: blockers must be in canonical order".to_string());
            }
            ReceiptVerdict::Blocked(blockers)
        }
        _ => return Err("verdict/blockers combination is not canonical".to_string()),
    };
    let receipt = ConformanceReceipt {
        bundle_name: field(1, "bundle")?,
        bundle_fingerprint_hex: field(2, "bundle-fingerprint")?,
        input_fingerprint_hex: field(3, "input-fingerprint")?,
        candidates_fingerprint_hex: field(4, "candidates-fingerprint")?,
        evidence,
        binary_name: opt_field(6, "binary-name")?,
        binary_version: opt_field(7, "binary-version")?,
        binary_sha256_hex: opt_field(8, "binary-sha256")?,
        cluster: opt_field(9, "cluster")?,
        command: field(10, "command")?,
        captured_at: field(11, "captured-at")?,
        pin_matched,
        total: count("total")?,
        compared: count("compared")?,
        agreed: count("agreed")?,
        diverged: count("diverged")?,
        not_compared: count("not-compared")?,
        false_accepts: count("false-accepts")?,
        false_rejects: count("false-rejects")?,
        output_compared: count("output-compared")?,
        output_matched: count("output-matched")?,
        output_diverged: count("output-diverged")?,
        output_not_compared: count("output-not-compared")?,
        extra_candidates: count("extra-candidates")?,
        duplicate_candidates: count("duplicate-candidates")?,
        candidates_over_cap: count("candidates-over-cap")?,
        report_integrity_hex: field(14, "report-integrity")?,
        verdict,
        receipt_fingerprint_hex: field(17, "receipt-fingerprint")?,
    };
    if !receipt.fingerprint_ok() {
        return Err("receipt fingerprint mismatch: receipt was mutated".to_string());
    }
    // Canonical-form check: re-serializing must reproduce the
    // input byte for byte (catches spacing/ordering drift the
    // field checks above might miss). The command line is the
    // one free-text field; sanitize_command is idempotent on
    // canonical commands, so this holds for issued receipts.
    if receipt.serialize() != text {
        return Err("receipt text is not in canonical form".to_string());
    }
    Ok(receipt)
}

fn pin_is_well_formed(pin: &OraclePin) -> bool {
    valid_token(&pin.bundle_name)
        && valid_hex32(&pin.bundle_fingerprint_hex)
        && !is_zero_hex32(&pin.bundle_fingerprint_hex)
        && valid_hex32(&pin.input_fingerprint_hex)
        && !is_zero_hex32(&pin.input_fingerprint_hex)
        && valid_token(&pin.binary_name)
        && pin.binary_name != "none"
        && valid_token(&pin.binary_version)
        && valid_hex32(&pin.binary_sha256_hex)
        && !is_zero_hex32(&pin.binary_sha256_hex)
        && valid_token(&pin.cluster)
        && !pin.command.is_empty()
        && pin.command.len() <= 512
        && !pin.command.chars().any(|c| c.is_control())
}

fn pin_matches(pin: &OraclePin, bundle: &AgaveReferenceBundle) -> bool {
    let p = &bundle.provenance;
    pin.bundle_name == bundle.name
        && pin.bundle_fingerprint_hex == bundle.fingerprint_hex()
        && pin.input_fingerprint_hex == bundle.input_fingerprint_hex
        && p.binary_name.as_deref() == Some(pin.binary_name.as_str())
        && p.binary_version.as_deref() == Some(pin.binary_version.as_str())
        && p.binary_sha256_hex.as_deref() == Some(pin.binary_sha256_hex.as_str())
        && p.cluster.as_deref() == Some(pin.cluster.as_str())
        && p.command == pin.command
}

/// Fingerprint of a candidate set, order-independent.
pub fn candidates_fingerprint_hex(candidates: &[CandidateOutcome]) -> String {
    let mut rows: Vec<String> = candidates
        .iter()
        .map(|c| {
            format!(
                "{}:{} {} {}:{}",
                c.id.len(),
                c.id,
                c.decision.token(),
                c.output_hex.as_deref().map_or(0, str::len),
                c.output_hex.as_deref().unwrap_or("")
            )
        })
        .collect();
    rows.sort();
    let refs: Vec<&[u8]> = rows.iter().map(|r| r.as_bytes()).collect();
    to_hex(&hash_domain(b"shc-must-match-candidates-v1", &refs))
}

/// Issue a conformance receipt for one pinned-oracle comparison.
/// Always returns a receipt; non-conforming inputs produce a
/// `blocked` receipt naming every blocker found.
pub fn issue_conformance_receipt(
    bundle: &AgaveReferenceBundle,
    candidates: &[CandidateOutcome],
    allowlist: &[OraclePin],
) -> ConformanceReceipt {
    let mut blockers: BTreeSet<ReceiptBlocker> = BTreeSet::new();

    if allowlist.is_empty() {
        blockers.insert(ReceiptBlocker::EmptyAllowlist);
    }
    if allowlist.len() > MAX_ORACLE_PINS {
        blockers.insert(ReceiptBlocker::AllowlistOverCap);
    }
    let considered = &allowlist[..allowlist.len().min(MAX_ORACLE_PINS)];
    let mut seen_pins: Vec<OraclePin> = Vec::new();
    let mut matching = 0usize;
    for pin in considered {
        if !pin_is_well_formed(pin) {
            blockers.insert(ReceiptBlocker::MalformedPin);
            continue;
        }
        if seen_pins.contains(pin) {
            blockers.insert(ReceiptBlocker::DuplicatePin);
            continue;
        }
        seen_pins.push(pin.clone());
        if pin_matches(pin, bundle) {
            matching += 1;
        }
    }
    let pin_matched = matching == 1;
    if matching == 0 && !allowlist.is_empty() {
        blockers.insert(ReceiptBlocker::NoMatchingPin);
    }
    if matching > 1 {
        blockers.insert(ReceiptBlocker::AmbiguousPin);
    }

    if validate_bundle(bundle).is_err() {
        blockers.insert(ReceiptBlocker::InvalidBundle);
    }
    if bundle.provenance.evidence != EvidenceKind::AgaveBinary {
        blockers.insert(ReceiptBlocker::NotAgaveBinaryEvidence);
    }
    if validate_provenance(&bundle.provenance).is_err() {
        blockers.insert(ReceiptBlocker::InvalidProvenance);
    }
    if bundle.input_fingerprint_hex != bundle.computed_input_fingerprint_hex() {
        blockers.insert(ReceiptBlocker::InputFingerprintNotVectorBound);
    }

    let report = compare_candidates(bundle, candidates);
    let a = &report.accounting;
    if !report.integrity_ok() {
        blockers.insert(ReceiptBlocker::ReportIntegrityMismatch);
    }
    if a.total == 0 || a.compared == 0 {
        blockers.insert(ReceiptBlocker::NoVectorsCompared);
    }
    if a.not_compared > 0 || a.compared != a.total {
        blockers.insert(ReceiptBlocker::NotAllVectorsCompared);
    }
    if a.diverged > 0 || a.output_diverged > 0 || !report.divergences.is_empty() {
        blockers.insert(ReceiptBlocker::Diverged);
    }
    if report.has_false_accept() {
        blockers.insert(ReceiptBlocker::FalseAccept);
    }
    if a.output_not_compared > 0 {
        blockers.insert(ReceiptBlocker::OutputNotCompared);
    }
    if a.extra_candidates > 0 {
        blockers.insert(ReceiptBlocker::ExtraCandidates);
    }
    if a.duplicate_candidates > 0 {
        blockers.insert(ReceiptBlocker::DuplicateCandidates);
    }
    if a.candidates_over_cap > 0 {
        blockers.insert(ReceiptBlocker::CandidatesOverCap);
    }
    if !a.is_consistent() {
        blockers.insert(ReceiptBlocker::AccountingInconsistent);
    }

    let p: &AgaveProvenance = &bundle.provenance;
    // String fields are stored in canonical (serialized) form so
    // a parsed receipt verifies byte-identically even when the
    // bundle carried non-canonical text (which blocks anyway).
    let mut receipt = ConformanceReceipt {
        bundle_name: sanitize(&bundle.name),
        bundle_fingerprint_hex: sanitize(&bundle.fingerprint_hex()),
        input_fingerprint_hex: sanitize(&bundle.input_fingerprint_hex),
        candidates_fingerprint_hex: candidates_fingerprint_hex(candidates),
        evidence: p.evidence,
        binary_name: canonical_opt(p.binary_name.as_deref()),
        binary_version: canonical_opt(p.binary_version.as_deref()),
        binary_sha256_hex: canonical_opt(p.binary_sha256_hex.as_deref()),
        cluster: canonical_opt(p.cluster.as_deref()),
        command: sanitize_command(&p.command),
        captured_at: sanitize(&p.captured_at),
        pin_matched,
        total: a.total,
        compared: a.compared,
        agreed: a.agreed,
        diverged: a.diverged,
        not_compared: a.not_compared,
        false_accepts: a.false_accepts,
        false_rejects: a.false_rejects,
        output_compared: a.output_compared,
        output_matched: a.output_matched,
        output_diverged: a.output_diverged,
        output_not_compared: a.output_not_compared,
        extra_candidates: a.extra_candidates,
        duplicate_candidates: a.duplicate_candidates,
        candidates_over_cap: a.candidates_over_cap,
        report_integrity_hex: report.integrity_hex.clone(),
        verdict: if blockers.is_empty() {
            ReceiptVerdict::MustMatch
        } else {
            ReceiptVerdict::Blocked(blockers.into_iter().collect())
        },
        receipt_fingerprint_hex: String::new(),
    };
    receipt.receipt_fingerprint_hex = receipt.compute_fingerprint_hex();
    receipt
}

/// Verify a receipt by re-issuing it from the bundle, candidates,
/// and allowlist and requiring byte-identical canonical text.
/// This is the mutated-oracle check: changing any expected
/// decision/output, candidate, provenance field, or pin after
/// issuance makes verification fail.
pub fn verify_conformance_receipt(
    receipt: &ConformanceReceipt,
    bundle: &AgaveReferenceBundle,
    candidates: &[CandidateOutcome],
    allowlist: &[OraclePin],
) -> bool {
    receipt.fingerprint_ok()
        && issue_conformance_receipt(bundle, candidates, allowlist).serialize()
            == receipt.serialize()
}

// The ledger

/// One oracle case fed to the ledger builder.
pub struct OracleCase<'a> {
    pub bundle: &'a AgaveReferenceBundle,
    pub candidates: &'a [CandidateOutcome],
    pub allowlist: &'a [OraclePin],
}

/// The Must-Match Ledger: corpus classification entries, bundle
/// summaries, and conformance receipts, hash-chained in
/// canonical order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MustMatchLedger {
    pub bundles: Vec<CorpusBundleSummary>,
    pub entries: Vec<MustMatchEntry>,
    pub receipts: Vec<ConformanceReceipt>,
    /// Set when the corpus/oracle inputs exceeded the caps and
    /// the ledger was refused whole (empty entries/receipts).
    pub refusal: Option<String>,
}

impl MustMatchLedger {
    pub fn total(&self) -> usize {
        self.entries.len()
    }

    /// Bucket counts; values sum exactly to [`Self::total`].
    pub fn bucket_counts(&self) -> BTreeMap<String, usize> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for entry in &self.entries {
            *counts.entry(entry.bucket.token()).or_insert(0) += 1;
        }
        counts
    }

    /// Blocker buckets ranked for coverage work: count
    /// descending, bucket token ascending on ties (deterministic).
    /// `matched` is excluded.
    pub fn ranked_blockers(&self) -> Vec<(String, usize)> {
        let mut ranked: Vec<(String, usize)> = self
            .bucket_counts()
            .into_iter()
            .filter(|(bucket, _)| bucket != "matched")
            .collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked
    }

    /// Uncovered program ids ranked by transactions invoking
    /// them (once per transaction per program), count descending
    /// then program id ascending.
    pub fn ranked_uncovered_programs(&self) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for entry in &self.entries {
            for program in &entry.uncovered_programs {
                *counts.entry(program.clone()).or_insert(0) += 1;
            }
        }
        let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked
    }

    /// Uncovered entries partitioned by gating-cause category
    /// under the same precedence as
    /// [`crate::block_replay::coverage_cause_report`]:
    /// `unsupported-program` first, then ALT resolution kinds,
    /// then `other`. All six categories are present, zeros
    /// included; missing-syscall / CPI / prestate are always zero
    /// here because uncovered entries were classified, not
    /// executed — zero means unobserved, not unneeded. Values sum
    /// exactly to the number of entries in uncovered buckets (an
    /// `unclassified` entry, if any, is in no category and breaks
    /// that equality visibly). This is the ledger
    /// cross-check of the replay-side cause report: the two must
    /// agree category for category on the same corpus, while the
    /// bucket partition above (primary reason, lookup first)
    /// answers a different question and generally differs.
    pub fn gating_cause_category_counts(&self) -> BTreeMap<CoverageCauseCategory, usize> {
        let mut counts: BTreeMap<CoverageCauseCategory, usize> = CoverageCauseCategory::all()
            .into_iter()
            .map(|category| (category, 0))
            .collect();
        for entry in &self.entries {
            if !matches!(entry.bucket, MustMatchBucket::Uncovered(_)) {
                continue;
            }
            let has = |token: &str| entry.reason_kinds.iter().any(|kind| kind == token);
            let category = if has(ReplayUncoveredKind::UnsupportedProgram.as_str()) {
                CoverageCauseCategory::UnsupportedProgram
            } else if has(ReplayUncoveredKind::LookupTableMissing.as_str())
                || has(ReplayUncoveredKind::LookupIndexOutOfRange.as_str())
                || has(ReplayUncoveredKind::DuplicateResolvedAccount.as_str())
            {
                CoverageCauseCategory::Alt
            } else {
                CoverageCauseCategory::Other
            };
            *counts.entry(category).or_insert(0) += 1;
        }
        counts
    }

    pub fn matched(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.bucket == MustMatchBucket::Matched)
            .count()
    }

    pub fn unexplained_divergences(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.bucket.is_unexplained())
            .count()
    }

    /// G0 exit condition, exactly: no refusal, at least one
    /// bundle, every bundle report consistent, entries partition
    /// the corpus total, and no `unclassified` entry. This says
    /// nothing about coverage or matching — see the counts.
    pub fn is_fully_classified(&self) -> bool {
        if self.refusal.is_some() || self.bundles.is_empty() {
            return false;
        }
        let declared_total = self
            .bundles
            .iter()
            .try_fold(0usize, |acc, b| acc.checked_add(b.total));
        declared_total == Some(self.entries.len())
            && self.bundles.iter().all(|b| b.report_consistent)
            && self
                .entries
                .iter()
                .all(|e| e.bucket != MustMatchBucket::Unclassified)
            && self.bucket_counts().values().sum::<usize>() == self.entries.len()
    }

    /// True when every receipt in the ledger is conforming and
    /// at least one receipt exists. An empty receipt set is not
    /// oracle evidence.
    pub fn all_receipts_conforming(&self) -> bool {
        !self.receipts.is_empty() && self.receipts.iter().all(|r| r.is_conforming())
    }

    /// Canonical ledger text. Deterministic: same inputs produce
    /// byte-identical output, including the hash chain.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        out.push_str("hypercore-must-match-ledger 1\n");
        out.push_str(
            "scope corpus-replay=synthetic-labelled-pre-state classification-not-coverage \
             receipts=pinned-agave-vectors-only not-client-equivalence\n",
        );
        if let Some(refusal) = &self.refusal {
            out.push_str(&format!("refusal {}\n", sanitize(refusal)));
        }
        for bundle in &self.bundles {
            out.push_str(&format!(
                "bundle name={} integrity={} cluster={} slot={} total={} covered={} uncovered={} compared={} matched={} diverged={} not-compared={} state-source={} report-consistent={}\n",
                sanitize(&bundle.bundle_name),
                sanitize(&bundle.bundle_integrity_hex),
                sanitize(&bundle.cluster),
                bundle.slot,
                bundle.total,
                bundle.covered,
                bundle.uncovered,
                bundle.compared,
                bundle.matched,
                bundle.diverged,
                bundle.not_compared,
                sanitize(&bundle.state_source),
                bundle.report_consistent,
            ));
        }
        // Hash chain over entries then receipts, in order: any
        // insertion, deletion, reordering, or field edit changes
        // every later link and the final chain value.
        let mut chain = to_hex(&hash_domain(b"shc-must-match-ledger-v1", &[b"genesis"]));
        for (sequence, entry) in self.entries.iter().enumerate() {
            let line = entry.canonical_line(sequence);
            chain = to_hex(&hash_domain(
                b"shc-must-match-ledger-v1",
                &[chain.as_bytes(), line.as_bytes()],
            ));
            out.push_str(&line);
            out.push_str(&format!(" chain={chain}\n"));
        }
        for receipt in &self.receipts {
            let line = format!(
                "receipt bundle={} verdict={} pin-matched={} total={} compared={} diverged={} fingerprint={}",
                sanitize(&receipt.bundle_name),
                receipt.verdict.token(),
                receipt.pin_matched,
                receipt.total,
                receipt.compared,
                receipt.diverged,
                sanitize(&receipt.receipt_fingerprint_hex),
            );
            chain = to_hex(&hash_domain(
                b"shc-must-match-ledger-v1",
                &[chain.as_bytes(), line.as_bytes()],
            ));
            out.push_str(&line);
            out.push_str(&format!(" chain={chain}\n"));
        }
        let counts = self.bucket_counts();
        let counts_text = if counts.is_empty() {
            "none".to_string()
        } else {
            counts
                .iter()
                .map(|(bucket, count)| format!("{bucket}={count}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        out.push_str(&format!(
            "summary bundles={} total={} classified={} matched={} unexplained-divergences={} fully-classified={} receipts={} all-receipts-conforming={}\n",
            self.bundles.len(),
            self.total(),
            self.entries
                .iter()
                .filter(|e| e.bucket != MustMatchBucket::Unclassified)
                .count(),
            self.matched(),
            self.unexplained_divergences(),
            self.is_fully_classified(),
            self.receipts.len(),
            self.all_receipts_conforming(),
        ));
        out.push_str(&format!("buckets {counts_text}\n"));
        let blockers = self.ranked_blockers();
        out.push_str(&format!(
            "ranked-blockers {}\n",
            if blockers.is_empty() {
                "none".to_string()
            } else {
                blockers
                    .iter()
                    .map(|(bucket, count)| format!("{bucket}={count}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        ));
        out.push_str(&format!("ledger-chain {chain}\n"));
        out.push_str("end\n");
        out
    }

    /// Fingerprint of the canonical ledger text.
    pub fn fingerprint_hex(&self) -> String {
        to_hex(&hash_domain(
            b"shc-must-match-ledger-text-v1",
            &[self.serialize().as_bytes()],
        ))
    }

    /// Byte-identical-rerun check (G0): rebuild from the same
    /// inputs and require identical canonical text.
    pub fn verify_rerun(&self, corpus: &[BlockBundle], oracle_cases: &[OracleCase<'_>]) -> bool {
        build_must_match_ledger(corpus, oracle_cases).serialize() == self.serialize()
    }
}

fn classify_entry(
    bundle: &BlockBundle,
    integrity_hex: &str,
    entry: &crate::block_replay::BlockReplayEntry,
) -> MustMatchEntry {
    let classification = &entry.classification;
    let bucket = if !classification.covered() {
        match classification.primary_reason() {
            Some(kind) => MustMatchBucket::Uncovered(kind),
            None => MustMatchBucket::Unclassified,
        }
    } else {
        match &entry.verdict {
            ReplayTxVerdict::Matched => MustMatchBucket::Matched,
            ReplayTxVerdict::Diverged(_) => MustMatchBucket::Diverged,
            ReplayTxVerdict::NotCompared(ReplayNotCompared::IncompleteState) => {
                MustMatchBucket::CoveredNotComparedIncompleteState
            }
            ReplayTxVerdict::NotCompared(ReplayNotCompared::MissingExpected) => {
                MustMatchBucket::CoveredNotComparedMissingExpected
            }
            ReplayTxVerdict::NotCompared(ReplayNotCompared::PreStateOverCap) => {
                MustMatchBucket::CoveredNotComparedPreStateOverCap
            }
            // Covered but "not compared because uncovered" is a
            // report inconsistency, not a bucket to hide in.
            ReplayTxVerdict::NotCompared(ReplayNotCompared::Uncovered) => {
                MustMatchBucket::Unclassified
            }
        }
    };
    let mut reason_kinds: Vec<String> = Vec::new();
    for reason in &classification.reasons {
        let token = reason.kind.as_str().to_string();
        if !reason_kinds.contains(&token) {
            reason_kinds.push(token);
        }
    }
    // Uncovered programs for this transaction: instructions
    // outside the covered shape. (The report-level
    // uncovered_program_counts is the aggregate of exactly this.)
    let mut programs: BTreeSet<String> = BTreeSet::new();
    if !classification.covered() {
        for instruction in &classification.instructions {
            if !instruction.covered_shape {
                programs.insert(encode_hex(&instruction.program_id));
            }
        }
    }
    MustMatchEntry {
        bundle_name: bundle.name.clone(),
        bundle_integrity_hex: integrity_hex.to_string(),
        cluster: bundle.cluster.clone(),
        slot: bundle.slot,
        tx_index: entry.index,
        version: classification.version.as_str().to_string(),
        bucket,
        reason_kinds,
        uncovered_programs: programs.into_iter().collect(),
        expected_status: entry
            .expected
            .map(|expected| expected.status.as_str().to_string())
            .unwrap_or_else(|| "none".to_string()),
        actual_status: entry
            .actual
            .as_ref()
            .map(|actual| actual.status.as_str().to_string())
            .unwrap_or_else(|| "none".to_string()),
        expected_fee: entry.expected.and_then(|expected| expected.fee_lamports),
        actual_fee: entry.actual.as_ref().map(|actual| actual.fee_charged),
        cu_status: entry.cu_comparison.status.as_str().to_string(),
        executed_after_uncovered: entry.executed_after_uncovered,
    }
}

fn report_is_consistent(bundle: &BlockBundle, report: &BlockReplayReport) -> bool {
    report.total == bundle.txs.len()
        && report.entries.len() == report.total
        && report.covered + report.uncovered == report.total
        && report.compared + report.not_compared == report.total
        && report.matched_txs + report.diverged_txs == report.compared
        && report.primary_reason_counts.values().sum::<usize>() == report.uncovered
        && report
            .entries
            .iter()
            .enumerate()
            .all(|(index, entry)| entry.index == index)
        && report.bundle_name == bundle.name
        && report.slot == bundle.slot
        && report.cluster == bundle.cluster
}

/// Build the ledger over a saved corpus plus zero or more
/// pinned-oracle cases. Corpus replay always uses
/// [`ReplayOptions::default`] (synthetic labelled pre-state) so
/// reruns are byte-identical and the state source is never a
/// hidden caller input. Inputs over the caps refuse the whole
/// ledger instead of truncating it.
pub fn build_must_match_ledger(
    corpus: &[BlockBundle],
    oracle_cases: &[OracleCase<'_>],
) -> MustMatchLedger {
    let corpus_txs: usize = corpus.iter().map(|bundle| bundle.txs.len()).sum();
    let refusal = if corpus.len() > MAX_CORPUS_BUNDLES {
        Some(format!(
            "corpus-bundles-{}-over-cap-{MAX_CORPUS_BUNDLES}",
            corpus.len()
        ))
    } else if corpus_txs > MAX_CORPUS_TXS {
        Some(format!("corpus-txs-{corpus_txs}-over-cap-{MAX_CORPUS_TXS}"))
    } else if oracle_cases.len() > MAX_ORACLE_CASES {
        Some(format!(
            "oracle-cases-{}-over-cap-{MAX_ORACLE_CASES}",
            oracle_cases.len()
        ))
    } else {
        None
    };
    if let Some(refusal) = refusal {
        return MustMatchLedger {
            bundles: Vec::new(),
            entries: Vec::new(),
            receipts: Vec::new(),
            refusal: Some(refusal),
        };
    }

    let mut bundles = Vec::with_capacity(corpus.len());
    let mut entries = Vec::with_capacity(corpus_txs);
    for bundle in corpus {
        let report = replay_block(bundle, &ReplayOptions::default());
        let integrity_hex = encode_hex(&bundle_integrity_hash(bundle));
        for entry in &report.entries {
            entries.push(classify_entry(bundle, &integrity_hex, entry));
        }
        bundles.push(CorpusBundleSummary {
            bundle_name: bundle.name.clone(),
            bundle_integrity_hex: integrity_hex,
            cluster: bundle.cluster.clone(),
            slot: bundle.slot,
            total: report.total,
            covered: report.covered,
            uncovered: report.uncovered,
            compared: report.compared,
            matched: report.matched_txs,
            diverged: report.diverged_txs,
            not_compared: report.not_compared,
            state_source: report.state_source.label(),
            report_consistent: report_is_consistent(bundle, &report),
        });
    }
    let receipts = oracle_cases
        .iter()
        .map(|case| issue_conformance_receipt(case.bundle, case.candidates, case.allowlist))
        .collect();
    MustMatchLedger {
        bundles,
        entries,
        receipts,
        refusal: None,
    }
}

// Small canonical-text helpers

fn sanitize(value: &str) -> String {
    let out: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '+' | '/') {
                c
            } else {
                '_'
            }
        })
        .take(256)
        .collect();
    if out.is_empty() { "-".to_string() } else { out }
}

/// Commands keep single spaces (they are the one free-text
/// field); control characters and runs of whitespace collapse
/// deterministically so a command can never inject a ledger or
/// receipt line. Issued receipts over canonical commands
/// round-trip exactly.
fn sanitize_command(value: &str) -> String {
    let mut out = String::new();
    let mut last_space = true;
    for c in value.chars().take(512) {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '+' | '/' | '=') {
            out.push(c);
            last_space = false;
        } else if !last_space {
            out.push(' ');
            last_space = true;
        }
    }
    let out = out.trim_end().to_string();
    if out.is_empty() { "-".to_string() } else { out }
}

fn join_or_none(values: &[String]) -> String {
    if values.is_empty() {
        "none".to_string()
    } else {
        values
            .iter()
            .map(|value| sanitize(value))
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn opt_u64(value: Option<u64>) -> String {
    value
        .map(|v| v.to_string())
        .unwrap_or_else(|| "none".into())
}

/// Canonical optional field: sanitized, and a present `none`
/// (the absent token) is renamed so serialization round-trips.
fn canonical_opt(value: Option<&str>) -> Option<String> {
    value.map(|value| {
        let sanitized = sanitize(value);
        if sanitized == "none" {
            "none-invalid".to_string()
        } else {
            sanitized
        }
    })
}

fn opt_str(value: Option<&str>) -> String {
    // Tag-prefixed so None can never collide with a present
    // sentinel such as "none".
    match value {
        Some(value) => format!("some:{value}"),
        None => "none".to_string(),
    }
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_hex32(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_zero_hex32(token: &str) -> bool {
    token.bytes().all(|b| b == b'0')
}

fn parse_canonical_usize(token: &str) -> Option<usize> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if token.len() > 1 && token.starts_with('0') {
        return None;
    }
    token.parse().ok()
}
