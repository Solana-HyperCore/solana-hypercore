//! Agave differential reference-vector bundles: provenance-bound
//! accept/reject vectors, agreement accounting, and a divergence
//! ledger.
//!
//! # In simple words
//!
//! A reference vector is one saved question and answer: "given this
//! input, did the reference accept or reject it, and if it accepted,
//! what output bytes did it produce?" Examples: a leader-schedule
//! derivation for a fixed stake set, a BLS aggregate verification, a
//! QUIC handshake transcript decision, a shred parse. This module
//! reads a bundle of such vectors (format
//! `hypercore-agave-reference 1`), compares Hypercore's candidate
//! answers against them, and accounts for every vector: agreed,
//! diverged, or not compared. A vector the reference accepted but
//! Hypercore rejects is a *false reject*; a vector the reference
//! rejected but Hypercore accepts is a *false accept* — the
//! security-critical direction, counted and flagged separately.
//!
//! # Anti-faking provenance (the point of this module)
//!
//! Every bundle must declare what kind of evidence it is, and the
//! parser enforces the declaration structurally:
//!
//! * `agave-binary` — a real Agave binary ran. The binary name must
//!   be a known Agave binary, and version, SHA-256 of the binary
//!   file, the exact command (whose first word must be that binary),
//!   cluster, and a captured-at label are all mandatory. Placeholder
//!   values (`none`, `unknown`, an all-zero hash) are rejected.
//! * `harness-binary` — a locally built harness binary ran (for
//!   example a small program linking a pinned Agave crate). Same
//!   mandatory version/hash/command/label, any binary name. This is
//!   binary evidence about the linked crates, not about a running
//!   validator, and the report says so.
//! * `source-text` — the expected answers were derived by *reading*
//!   Agave source or a SIMD, not by running anything. Binary name,
//!   version, and hash must be `none` — a source-text bundle
//!   structurally cannot dress itself up as a binary run — and the
//!   command field must be a `source:` reference naming what was
//!   read. Source-text vectors prove Hypercore matches a reading of
//!   the source; they are labelled **not binary evidence** in every
//!   render and blocker list.
//! * `synthetic` — invented or hand-computed vectors. Same `none`
//!   rules; proves the harness only.
//!
//! Provenance is a claim recorded in the bundle, not a proof: this
//! module cannot verify that the named binary really produced the
//! vectors. What it guarantees is that the claim is explicit,
//! complete, internally consistent, and impossible to upgrade
//! silently — changing any provenance or vector byte changes
//! [`AgaveReferenceBundle::fingerprint_hex`], so a ledger entry can
//! be tied to the exact bundle that produced it.
//!
//! # Honest scope
//!
//! Agreement on a bundle proves agreement on those vectors and
//! compared fields only. [`AgaveDiffReport::equivalence_blockers`]
//! is always non-empty. This module runs no binary, opens no
//! network connection, and links no Agave crate; capture adapters
//! run elsewhere and hand this module a bundle file or values.
//!
//! CU recording ([`compare_cu_records`]) is exact-match only with
//! signed deltas; the structured divergence log
//! ([`DivergenceLogEntry`]) round-trips through its text form.
//!
//! Reports carry an integrity seal (`integrity_hex`, computed by
//! the compare functions over every report field). Mutating a
//! report after comparison — upgrading its evidence label,
//! editing CU values/models/categories, or rewriting counts —
//! breaks the seal, and `is_blocker`, `is_binary_evidence`,
//! renders, and ledger ingestion all fail closed on a mismatch.
//! The seal is tamper-*evidence*, not authenticity: it is not a
//! signature, and a wholly fabricated bundle/report with a
//! well-shaped provenance claim is still only a claim (above).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use shc_core::hash::{Sha256, hash_domain, to_hex};

/// Maximum number of lines accepted in one bundle file.
const MAX_LINES: usize = 100_000;
/// Maximum length of one line, in bytes (a vector line can carry
/// two maximum-size hex fields plus its fixed fields).
const MAX_LINE_BYTES: usize = 140_000;
/// Maximum number of vectors in one bundle. The parser rejects
/// more; `compare_candidates` processes at most this many from a
/// hand-built bundle and counts the rest not-compared.
pub const MAX_VECTORS: usize = 10_000;
/// Maximum hex characters in one input or output field (32 KiB).
const MAX_HEX_CHARS: usize = 65_536;
/// Maximum length of the recorded command, in bytes.
const MAX_COMMAND_BYTES: usize = 512;

/// Binary names accepted for `agave-binary` evidence. A bundle
/// claiming a real Agave run must name one of these; anything else
/// is at most `harness-binary` evidence.
pub const KNOWN_AGAVE_BINARIES: &[&str] = &[
    "agave-validator",
    "solana-validator",
    "solana-test-validator",
    "agave-test-validator",
    "agave-ledger-tool",
    "solana-ledger-tool",
    "agave-install",
    "solana",
    "solana-keygen",
    "solana-genesis",
];

/// What kind of evidence a bundle is. Declared in the file and
/// enforced by the parser; see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceKind {
    /// A known Agave binary was run; answers are its output.
    AgaveBinary,
    /// A locally built harness binary was run (it may link pinned
    /// Agave crates); answers are its output.
    HarnessBinary,
    /// Answers derived by reading source/SIMD text. Not binary
    /// evidence, ever.
    SourceText,
    /// Invented or hand-computed answers. Proves the harness only.
    Synthetic,
}

impl EvidenceKind {
    /// Canonical file-format token.
    pub fn token(self) -> &'static str {
        match self {
            EvidenceKind::AgaveBinary => "agave-binary",
            EvidenceKind::HarnessBinary => "harness-binary",
            EvidenceKind::SourceText => "source-text",
            EvidenceKind::Synthetic => "synthetic",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "agave-binary" => EvidenceKind::AgaveBinary,
            "harness-binary" => EvidenceKind::HarnessBinary,
            "source-text" => EvidenceKind::SourceText,
            "synthetic" => EvidenceKind::Synthetic,
            _ => return None,
        })
    }

    /// True only when a binary actually ran to produce the answers.
    /// Source-text and synthetic bundles are never binary evidence.
    pub fn is_binary(self) -> bool {
        matches!(
            self,
            EvidenceKind::AgaveBinary | EvidenceKind::HarnessBinary
        )
    }

    /// Human label used in renders. The non-binary kinds carry
    /// their limitation in the label itself so a copied render line
    /// cannot be mistaken for binary evidence.
    pub fn label(self) -> &'static str {
        match self {
            EvidenceKind::AgaveBinary => "agave-binary",
            EvidenceKind::HarnessBinary => "harness-binary (not a running validator)",
            EvidenceKind::SourceText => "source-text (not binary evidence)",
            EvidenceKind::Synthetic => "synthetic (not binary evidence)",
        }
    }
}

/// Provenance of a reference bundle. Fields that do not apply to
/// the evidence kind are `None` and must be written `none` in the
/// file; the parser rejects a bundle that fills them in for
/// non-binary evidence or leaves them out for binary evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgaveProvenance {
    pub evidence: EvidenceKind,
    /// Binary file name, for binary evidence only.
    pub binary_name: Option<String>,
    /// Binary version token (for example `4.5.0`), binary only.
    pub binary_version: Option<String>,
    /// SHA-256 of the binary file, lowercase hex, binary only.
    pub binary_sha256_hex: Option<String>,
    /// Exact command run (binary evidence; first word must be the
    /// binary name), or a `source:` / `synthetic:` reference naming
    /// what was read or invented.
    pub command: String,
    /// Cluster token (`devnet`, `testnet`, `mainnet-beta`,
    /// `local-test`, …). Mandatory for `agave-binary`, `None` for
    /// source-text/synthetic, either for a harness.
    pub cluster: Option<String>,
    /// When the answers were captured, as a label (for example
    /// `2026-12-16T20:36+0545`). A label, not a parsed timestamp:
    /// capture adapters own clock truth, this module owns that a
    /// real label is present. `none`/`unknown` are rejected for
    /// every evidence kind.
    pub captured_at: String,
}

/// Which subsystem a vector exercises. Categories keep the ledger
/// readable when one bundle mixes, say, leader-schedule and BLS
/// vectors captured in one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VectorCategory {
    LeaderSchedule,
    Bls,
    Quic,
    Transaction,
    Shred,
    Gossip,
    Other,
}

impl VectorCategory {
    /// Canonical file-format token.
    pub fn token(self) -> &'static str {
        match self {
            VectorCategory::LeaderSchedule => "leader-schedule",
            VectorCategory::Bls => "bls",
            VectorCategory::Quic => "quic",
            VectorCategory::Transaction => "transaction",
            VectorCategory::Shred => "shred",
            VectorCategory::Gossip => "gossip",
            VectorCategory::Other => "other",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "leader-schedule" => VectorCategory::LeaderSchedule,
            "bls" => VectorCategory::Bls,
            "quic" => VectorCategory::Quic,
            "transaction" => VectorCategory::Transaction,
            "shred" => VectorCategory::Shred,
            "gossip" => VectorCategory::Gossip,
            "other" => VectorCategory::Other,
            _ => return None,
        })
    }
}

/// The accept/reject decision for one vector, expected or actual.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    Accept,
    Reject,
}

impl Decision {
    /// Canonical file-format token.
    pub fn token(self) -> &'static str {
        match self {
            Decision::Accept => "accept",
            Decision::Reject => "reject",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "accept" => Decision::Accept,
            "reject" => Decision::Reject,
            _ => return None,
        })
    }
}

/// One reference vector: an input, the reference decision, and —
/// for accepted inputs the reference produced output for — the
/// expected output bytes. `expected_output_hex: None` on an accept
/// means the output is not compared (counted not-compared, never
/// matched); on a reject it is mandatory, so a rejection reason can
/// never be smuggled in as a comparable output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceVector {
    pub id: String,
    pub category: VectorCategory,
    pub expected: Decision,
    /// Input bytes, lowercase hex; empty means an empty input.
    pub input_hex: String,
    pub expected_output_hex: Option<String>,
}

/// One complete reference bundle, bound to its inputs by
/// `input_fingerprint_hex` (supplied by the capture adapter, for
/// example [`crate::differential::bundle_input_fingerprint`] when
/// the vectors derive from a fixture bundle, or a hash of the
/// capture inputs otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgaveReferenceBundle {
    pub name: String,
    pub input_fingerprint_hex: String,
    pub provenance: AgaveProvenance,
    pub vectors: Vec<ReferenceVector>,
}

impl AgaveReferenceBundle {
    /// Fingerprint of the whole bundle — name, input fingerprint,
    /// every provenance field, and every vector — over its
    /// canonical serialization. Any edit, including upgrading the
    /// evidence kind, changes it.
    pub fn fingerprint_hex(&self) -> String {
        to_hex(&hash_domain(
            b"shc-agave-reference-bundle-v1",
            &[serialize_bundle(self).as_bytes()],
        ))
    }

    /// True only for `agave-binary` / `harness-binary` bundles
    /// that also pass re-validation (hand-built bundles
    /// cannot claim binary evidence by construction alone).
    pub fn is_binary_evidence(&self) -> bool {
        self.provenance.evidence.is_binary() && validate_bundle(self).is_ok()
    }

    /// Computed fingerprint over vector contents. Callers who
    /// need input binding compare this to `input_fingerprint_hex`;
    /// adapters may legitimately fingerprint external capture
    /// inputs instead, so equality is not forced by the parser.
    pub fn computed_input_fingerprint_hex(&self) -> String {
        let mut parts: Vec<Vec<u8>> = Vec::new();
        for v in &self.vectors {
            parts.push(
                format!(
                    "{} {} {} {} {}",
                    v.id,
                    v.category.token(),
                    v.expected.token(),
                    v.input_hex,
                    v.expected_output_hex.as_deref().unwrap_or("none")
                )
                .into_bytes(),
            );
        }
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        to_hex(&hash_domain(b"shc-agave-bundle-inputs-v1", &refs))
    }
}

/// Full provenance re-validation, shared by bundle validation
/// and report binary-evidence classification so the two can
/// never disagree (a report must not call itself binary evidence
/// for a provenance the bundle validator would reject).
pub fn validate_provenance(p: &AgaveProvenance) -> Result<(), String> {
    if !valid_command(&p.command) {
        return Err("command is not canonical single-line text".to_string());
    }
    if !valid_captured_at(&p.captured_at) {
        return Err("captured-at is not a date-shaped label".to_string());
    }
    match p.evidence {
        EvidenceKind::AgaveBinary | EvidenceKind::HarnessBinary => {
            let binary = p
                .binary_name
                .as_deref()
                .ok_or("binary evidence requires binary-name")?;
            if !valid_token(binary) || binary == "none" {
                // `none` is the format's reserved absent token: a
                // hand-built harness naming its binary `none`
                // claims a run the parser could never record.
                return Err("binary-name is not a valid token".to_string());
            }
            if p.evidence == EvidenceKind::AgaveBinary && !KNOWN_AGAVE_BINARIES.contains(&binary) {
                return Err("agave-binary name is not a known Agave binary".to_string());
            }
            match &p.binary_version {
                Some(v) if valid_version(v) => {}
                _ => return Err("binary evidence requires x.y.z binary-version".to_string()),
            }
            match &p.binary_sha256_hex {
                Some(h) if valid_hex32(h) && !is_zero_hex32(h) => {}
                _ => return Err("binary evidence requires nonzero binary-sha256".to_string()),
            }
            valid_binary_command(&p.command, binary)?;
            if let Some(cluster) = &p.cluster
                && !valid_cluster(cluster)
            {
                return Err("cluster is not a known cluster token".to_string());
            }
            if p.evidence == EvidenceKind::AgaveBinary && p.cluster.is_none() {
                return Err("agave-binary evidence requires cluster".to_string());
            }
        }
        EvidenceKind::SourceText | EvidenceKind::Synthetic => {
            if p.binary_name.is_some()
                || p.binary_version.is_some()
                || p.binary_sha256_hex.is_some()
                || p.cluster.is_some()
            {
                return Err("non-binary evidence must not carry binary fields".to_string());
            }
            let prefix = if p.evidence == EvidenceKind::SourceText {
                "source:"
            } else {
                "synthetic:"
            };
            if !p.command.starts_with(prefix) || p.command.len() <= prefix.len() {
                return Err("non-binary command must carry its evidence prefix".to_string());
            }
        }
    }
    Ok(())
}

/// Re-validation of a (possibly hand-built) bundle against
/// the parser's provenance/vector rules.
pub fn validate_bundle(bundle: &AgaveReferenceBundle) -> Result<(), String> {
    if !valid_name(&bundle.name) {
        return Err("bundle name is not a valid token".to_string());
    }
    if !valid_hex32(&bundle.input_fingerprint_hex) || is_zero_hex32(&bundle.input_fingerprint_hex) {
        return Err("input fingerprint is not nonzero 64-char lowercase hex".to_string());
    }
    validate_provenance(&bundle.provenance)?;
    if bundle.vectors.is_empty() || bundle.vectors.len() > MAX_VECTORS {
        return Err("bundle vector count out of range".to_string());
    }
    let mut ids = BTreeSet::new();
    for v in &bundle.vectors {
        if !valid_token(&v.id) || !ids.insert(v.id.clone()) {
            return Err(format!("vector id '{}' invalid or duplicate", v.id));
        }
        if !valid_hex(&v.input_hex, true) {
            return Err(format!("vector '{}' input is not lowercase hex", v.id));
        }
        match (&v.expected, &v.expected_output_hex) {
            (Decision::Reject, Some(_)) => {
                return Err(format!("reject vector '{}' carries output", v.id));
            }
            (_, Some(out)) if !valid_hex(out, true) => {
                return Err(format!("vector '{}' output is not lowercase hex", v.id));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Serialize only after re-validation.
pub fn try_serialize_bundle(bundle: &AgaveReferenceBundle) -> Result<String, String> {
    validate_bundle(bundle)?;
    Ok(serialize_bundle(bundle))
}

fn err(line: usize, message: impl fmt::Display) -> String {
    format!("line {line}: {message}")
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 64
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Version tokens look like `4.5.0` or `4.5.0-rc.1`: start with a
/// digit, contain a dot, token charset plus `+`.
fn valid_version(token: &str) -> bool {
    // Three numeric components, optional -suffix/+build.
    if token.len() > 64
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
    {
        return false;
    }
    let core = token.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3
        || !parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        || parts.iter().all(|part| part.bytes().all(|b| b == b'0'))
    {
        // `0.0.0` is a placeholder, not a released binary version.
        return false;
    }
    // Any -suffix/+build part must be non-empty dot-separated
    // components: `1.2.3-`, `1.2.3+`, `1.2.3-rc..1` are not versions.
    let rest = &token[core.len()..];
    rest.is_empty()
        || rest.split(['-', '+']).skip(1).all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && !part.contains("..")
        })
}

/// Cluster allowlist.
pub const KNOWN_CLUSTERS: &[&str] = &[
    "devnet",
    "testnet",
    "mainnet-beta",
    "mainnet",
    "local-test",
    "local",
];

fn valid_cluster(token: &str) -> bool {
    KNOWN_CLUSTERS.contains(&token)
}

/// Single-line token sanitization for renders/logs.
fn sanitize_token(value: &str) -> String {
    let mut out: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '+') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    if out.is_empty() {
        out.push('-');
    }
    out
}

/// Borrowed form of [`sanitize_token`] when the value is already
/// in sanitized form (the common case at CU scale, where building
/// a sanitized `String` per record dominated consistency checks).
fn sanitize_token_cow(value: &str) -> std::borrow::Cow<'_, str> {
    if !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+'))
    {
        std::borrow::Cow::Borrowed(value)
    } else {
        std::borrow::Cow::Owned(sanitize_token(value))
    }
}

/// Like [`sanitize_token`] but preserves up to `max` chars; used
/// where truncating at 128 would lose exact content (pinned hex
/// outputs in ledger lines, hand-built fields in serialization).
/// Valid format fields are unchanged.
fn sanitize_token_n(value: &str, max: usize) -> String {
    let mut out: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '+') {
                c
            } else {
                '_'
            }
        })
        .take(max)
        .collect();
    if out.is_empty() {
        out.push('-');
    }
    out
}

/// Hex-field sanitizer for serialization: valid lowercase hex is
/// preserved at full length; any other character (including a
/// newline that would inject a directive) becomes `_`.
fn sanitize_hex_field(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_digit() || ('a'..='f').contains(&c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Fingerprint stored for a refused ledger ingestion: the claimed
/// fingerprint when it is well-formed, otherwise a hash of the
/// claimed value (deterministic, valid hex, and never mistaken
/// for a real bundle fingerprint it does not name).
fn ledger_fingerprint(claimed: &str) -> String {
    if valid_hex32(claimed) && !is_zero_hex32(claimed) {
        claimed.to_string()
    } else {
        to_hex(&hash_domain(
            b"shc-agave-ledger-refused-fingerprint-v1",
            &[claimed.as_bytes()],
        ))
    }
}

fn fingerprint_prefix(fingerprint: &str) -> String {
    sanitize_token(&fingerprint.chars().take(16).collect::<String>())
}

/// Captured-at labels look like `2026-12-16T20:36+0545` or a plain
/// date; charset is token plus `:` and `+`.
fn valid_captured_at(token: &str) -> bool {
    // Date-shaped label YYYY-MM-DD[THH:MM[:SS][tz]].
    let bytes = token.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let num = |range: std::ops::Range<usize>| -> Option<u32> { token.get(range)?.parse().ok() };
    let (Some(year), Some(month), Some(day)) = (num(0..4), num(5..7), num(8..10)) else {
        return false;
    };
    if year == 0 || !(1..=12).contains(&month) {
        return false;
    }
    // Real calendar day, leap years included: 2026-02-31 and
    // 2026-02-29 are not capture dates.
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    if day == 0 || day > days_in_month {
        return false;
    }
    if bytes.len() == 10 {
        return true;
    }
    if bytes[10] != b'T' || bytes.len() < 16 || bytes[13] != b':' {
        return false;
    }
    let (Some(hour), Some(minute)) = (num(11..13), num(14..16)) else {
        return false;
    };
    if hour > 23 || minute > 59 {
        return false;
    }
    let rest = &token[16..];
    let rest = if let Some(stripped) = rest.strip_prefix(':') {
        if stripped.len() < 2 || stripped[..2].parse::<u32>().map_or(true, |sec| sec > 60) {
            return false;
        }
        &stripped[2..]
    } else {
        rest
    };
    if rest.is_empty() || rest == "Z" {
        return true;
    }
    // Numeric offset: sign, then HHMM or HH:MM, within the real
    // UTC-offset range (-12:00..=+14:00); +99:99 is not a timezone.
    if !(rest.starts_with('+') || rest.starts_with('-')) {
        return false;
    }
    let digits: String = rest[1..].chars().filter(|c| *c != ':').collect();
    let shape_ok = (rest.len() == 5 && rest[1..].bytes().all(|b| b.is_ascii_digit()))
        || (rest.len() == 6
            && rest.as_bytes()[3] == b':'
            && rest[1..3].bytes().all(|b| b.is_ascii_digit())
            && rest[4..6].bytes().all(|b| b.is_ascii_digit()));
    if !shape_ok {
        return false;
    }
    let Ok(offset_hhmm) = digits.parse::<u32>() else {
        return false;
    };
    let (oh, om) = (offset_hhmm / 100, offset_hhmm % 100);
    om <= 59 && (oh < 14 || (oh == 14 && om == 0))
}

/// Canonical command text: printable ASCII, single spaces, no
/// leading/trailing space. This is a record of what ran, never
/// something this module executes.
fn valid_command(command: &str) -> bool {
    !command.is_empty()
        && command.len() <= MAX_COMMAND_BYTES
        && !command.starts_with(' ')
        && !command.ends_with(' ')
        && !command.contains("  ")
        && command.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// A recorded binary command must plausibly be the run that
/// produced vectors: it invokes exactly the declared binary,
/// carries at least one real argument, contains no help/version
/// flag or subcommand anywhere (`--help --reset` still just
/// prints help), and contains no shell metacharacters — the
/// record is one argv, not a shell line that could hide the
/// program that actually produced the answers (`run; cat fake`).
fn valid_binary_command(command: &str, binary: &str) -> Result<(), String> {
    if command.bytes().any(|b| {
        matches!(
            b,
            b';' | b'|'
                | b'&'
                | b'$'
                | b'`'
                | b'<'
                | b'>'
                | b'\\'
                | b'"'
                | b'\''
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'*'
                | b'?'
                | b'~'
                | b'#'
        )
    }) {
        return Err("command contains shell metacharacters".to_string());
    }
    let mut words = command.split(' ');
    if words.next() != Some(binary) {
        return Err("command first word must be the binary name".to_string());
    }
    let args: Vec<&str> = words.collect();
    if args.is_empty()
        || args.iter().any(|a| {
            matches!(
                *a,
                "--help" | "-h" | "--version" | "-V" | "version" | "help"
            )
        })
    {
        return Err("command is help/version-only".to_string());
    }
    Ok(())
}

fn valid_hex(token: &str, allow_empty: bool) -> bool {
    (allow_empty || !token.is_empty())
        && token.len() <= MAX_HEX_CHARS
        && token.len().is_multiple_of(2)
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_hex32(token: &str) -> bool {
    token.len() == 64 && valid_hex(token, false)
}

fn is_zero_hex32(token: &str) -> bool {
    token.bytes().all(|b| b == b'0')
}

fn expect_arity(tokens: &[&str], arity: usize, line: usize, directive: &str) -> Result<(), String> {
    if tokens.len() != arity {
        return Err(err(
            line,
            format!(
                "'{directive}' takes {} argument(s), got {}",
                arity - 1,
                tokens.len() - 1
            ),
        ));
    }
    Ok(())
}

/// Parse a bundle in format `hypercore-agave-reference 1`. Strict
/// and canonical: fixed directive order, exact arity, canonical
/// tokens/hex, unique vector ids, and the anti-faking provenance
/// rules from the module docs. Every error names its line.
///
/// ```text
/// hypercore-agave-reference 1
/// bundle <name>
/// input-fingerprint <64 lowercase hex>
/// evidence <agave-binary|harness-binary|source-text|synthetic>
/// binary-name <token|none>
/// binary-version <version|none>
/// binary-sha256 <64 lowercase hex|none>
/// command <rest of line>
/// cluster <token|none>
/// captured-at <label>
/// vector <id> <category> <accept|reject> <input-hex|empty> <output-hex|empty|none>
/// ...
/// end
/// ```
pub fn parse_bundle(text: &str) -> Result<AgaveReferenceBundle, String> {
    let mut lines: Vec<(usize, &str)> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        if raw.len() > MAX_LINE_BYTES {
            return Err(err(line_no, format!("line exceeds {MAX_LINE_BYTES} bytes")));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if raw != trimmed {
            return Err(err(line_no, "leading/trailing whitespace is not canonical"));
        }
        lines.push((line_no, raw));
        if lines.len() > MAX_LINES {
            return Err(err(line_no, format!("more than {MAX_LINES} lines")));
        }
    }
    let mut cursor = 0usize;
    let mut next = |what: &str| -> Result<(usize, &str), String> {
        let item = lines
            .get(cursor)
            .copied()
            .ok_or_else(|| format!("unexpected end of bundle: expected {what}"))?;
        cursor += 1;
        Ok(item)
    };

    let (line, header) = next("header")?;
    if header != "hypercore-agave-reference 1" {
        return Err(err(
            line,
            format!("expected 'hypercore-agave-reference 1', got '{header}'"),
        ));
    }

    let (line, raw) = next("'bundle'")?;
    let tokens: Vec<&str> = raw.split(' ').collect();
    expect_arity(&tokens, 2, line, "bundle")?;
    if tokens[0] != "bundle" || !valid_name(tokens[1]) {
        return Err(err(line, format!("malformed bundle name in '{raw}'")));
    }
    let name = tokens[1].to_string();

    let (line, raw) = next("'input-fingerprint'")?;
    let tokens: Vec<&str> = raw.split(' ').collect();
    expect_arity(&tokens, 2, line, "input-fingerprint")?;
    if tokens[0] != "input-fingerprint" || !valid_hex32(tokens[1]) {
        return Err(err(
            line,
            "input-fingerprint must be 64 lowercase hex characters",
        ));
    }
    if is_zero_hex32(tokens[1]) {
        return Err(err(
            line,
            "input-fingerprint is all zeros (placeholder, not a fingerprint)",
        ));
    }
    let input_fingerprint_hex = tokens[1].to_string();

    let (line, raw) = next("'evidence'")?;
    let tokens: Vec<&str> = raw.split(' ').collect();
    expect_arity(&tokens, 2, line, "evidence")?;
    if tokens[0] != "evidence" {
        return Err(err(line, format!("expected 'evidence', got '{raw}'")));
    }
    let evidence = EvidenceKind::from_token(tokens[1]).ok_or_else(|| {
        err(
            line,
            format!(
                "unknown evidence kind '{}' (agave-binary, harness-binary, source-text, synthetic)",
                tokens[1]
            ),
        )
    })?;

    let (binary_name_line, raw) = next("'binary-name'")?;
    let tokens: Vec<&str> = raw.split(' ').collect();
    expect_arity(&tokens, 2, binary_name_line, "binary-name")?;
    if tokens[0] != "binary-name" {
        return Err(err(
            binary_name_line,
            format!("expected 'binary-name', got '{raw}'"),
        ));
    }
    let binary_name = optional_token(tokens[1], binary_name_line, "binary-name")?;

    let (binary_version_line, raw) = next("'binary-version'")?;
    let tokens: Vec<&str> = raw.split(' ').collect();
    expect_arity(&tokens, 2, binary_version_line, "binary-version")?;
    if tokens[0] != "binary-version" {
        return Err(err(
            binary_version_line,
            format!("expected 'binary-version', got '{raw}'"),
        ));
    }
    let binary_version = if tokens[1] == "none" {
        None
    } else if valid_version(tokens[1]) {
        Some(tokens[1].to_string())
    } else {
        return Err(err(
            binary_version_line,
            format!(
                "binary-version must be a version like 4.5.0 or 'none', got '{}'",
                tokens[1]
            ),
        ));
    };

    let (binary_sha_line, raw) = next("'binary-sha256'")?;
    let tokens: Vec<&str> = raw.split(' ').collect();
    expect_arity(&tokens, 2, binary_sha_line, "binary-sha256")?;
    if tokens[0] != "binary-sha256" {
        return Err(err(
            binary_sha_line,
            format!("expected 'binary-sha256', got '{raw}'"),
        ));
    }
    let binary_sha256_hex = if tokens[1] == "none" {
        None
    } else if valid_hex32(tokens[1]) && !is_zero_hex32(tokens[1]) {
        Some(tokens[1].to_string())
    } else {
        return Err(err(
            binary_sha_line,
            "binary-sha256 must be 64 lowercase hex characters (not all zeros) or 'none'",
        ));
    };

    let (command_line, raw) = next("'command'")?;
    let command = raw.strip_prefix("command ").ok_or_else(|| {
        err(
            command_line,
            format!("expected 'command <text>', got '{raw}'"),
        )
    })?;
    if !valid_command(command) {
        return Err(err(
            command_line,
            "command must be printable ASCII, single-spaced, at most 512 bytes",
        ));
    }
    let command = command.to_string();

    let (cluster_line, raw) = next("'cluster'")?;
    let tokens: Vec<&str> = raw.split(' ').collect();
    expect_arity(&tokens, 2, cluster_line, "cluster")?;
    if tokens[0] != "cluster" {
        return Err(err(
            cluster_line,
            format!("expected 'cluster', got '{raw}'"),
        ));
    }
    let cluster = optional_token(tokens[1], cluster_line, "cluster")?;

    let (captured_line, raw) = next("'captured-at'")?;
    let tokens: Vec<&str> = raw.split(' ').collect();
    expect_arity(&tokens, 2, captured_line, "captured-at")?;
    if tokens[0] != "captured-at" || !valid_captured_at(tokens[1]) {
        return Err(err(
            captured_line,
            "captured-at must be a real label like 2026-12-16T20:36+0545 (not none/unknown)",
        ));
    }
    let captured_at = tokens[1].to_string();

    // Anti-faking provenance rules, checked once every field is in.
    match evidence {
        EvidenceKind::AgaveBinary | EvidenceKind::HarnessBinary => {
            let binary = binary_name.as_deref().ok_or_else(|| {
                err(
                    binary_name_line,
                    format!(
                        "{} evidence requires a binary-name (a binary claim without a binary is not binary evidence)",
                        evidence.token()
                    ),
                )
            })?;
            if evidence == EvidenceKind::AgaveBinary && !KNOWN_AGAVE_BINARIES.contains(&binary) {
                return Err(err(
                    binary_name_line,
                    format!(
                        "'{binary}' is not a known Agave binary; record it as harness-binary, not agave-binary"
                    ),
                ));
            }
            if binary_version.is_none() {
                return Err(err(
                    binary_version_line,
                    format!("{} evidence requires a binary-version", evidence.token()),
                ));
            }
            if binary_sha256_hex.is_none() {
                return Err(err(
                    binary_sha_line,
                    format!(
                        "{} evidence requires the binary-sha256 of the binary file that ran",
                        evidence.token()
                    ),
                ));
            }
            // No path prefix; first word is the binary name.
            // Help/version anywhere, or shell metacharacters,
            // cannot have produced vectors as recorded.
            if let Err(reason) = valid_binary_command(&command, binary) {
                return Err(err(
                    command_line,
                    format!(
                        "command does not record a vector-producing run of '{binary}': {reason}"
                    ),
                ));
            }
            if let Some(cluster) = &cluster
                && !valid_cluster(cluster)
            {
                return Err(err(
                    cluster_line,
                    format!("cluster '{cluster}' is not a known cluster token"),
                ));
            }
            if evidence == EvidenceKind::AgaveBinary && cluster.is_none() {
                return Err(err(
                    cluster_line,
                    "agave-binary evidence requires a cluster (devnet, testnet, mainnet-beta, local-test, ...)",
                ));
            }
        }
        EvidenceKind::SourceText | EvidenceKind::Synthetic => {
            // Non-binary evidence must not carry binary identity
            // fields: that is exactly how a source reading would be
            // dressed up as a binary run.
            if binary_name.is_some() {
                return Err(err(
                    binary_name_line,
                    format!(
                        "{} evidence must declare binary-name none (it is not binary evidence)",
                        evidence.token()
                    ),
                ));
            }
            if binary_version.is_some() {
                return Err(err(
                    binary_version_line,
                    format!(
                        "{} evidence must declare binary-version none",
                        evidence.token()
                    ),
                ));
            }
            if binary_sha256_hex.is_some() {
                return Err(err(
                    binary_sha_line,
                    format!(
                        "{} evidence must declare binary-sha256 none",
                        evidence.token()
                    ),
                ));
            }
            if cluster.is_some() {
                return Err(err(
                    cluster_line,
                    format!("{} evidence must declare cluster none", evidence.token()),
                ));
            }
            let prefix = match evidence {
                EvidenceKind::SourceText => "source:",
                _ => "synthetic:",
            };
            if !command.starts_with(prefix) || command.len() <= prefix.len() {
                return Err(err(
                    command_line,
                    format!(
                        "{} evidence requires command '{prefix}<what was {}>'",
                        evidence.token(),
                        if evidence == EvidenceKind::SourceText {
                            "read"
                        } else {
                            "invented"
                        }
                    ),
                ));
            }
        }
    }

    let mut vectors: Vec<ReferenceVector> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    loop {
        let (line, raw) = next("'vector' or 'end'")?;
        if raw == "end" {
            break;
        }
        let tokens: Vec<&str> = raw.split(' ').collect();
        expect_arity(&tokens, 6, line, "vector")?;
        if tokens[0] != "vector" {
            return Err(err(
                line,
                format!("expected 'vector' or 'end', got '{raw}'"),
            ));
        }
        if vectors.len() >= MAX_VECTORS {
            return Err(err(line, format!("more than {MAX_VECTORS} vectors")));
        }
        let id = tokens[1];
        if !valid_token(id) {
            return Err(err(line, format!("malformed vector id '{id}'")));
        }
        if !seen_ids.insert(id.to_string()) {
            return Err(err(line, format!("duplicate vector id '{id}'")));
        }
        let category = VectorCategory::from_token(tokens[2]).ok_or_else(|| {
            err(
                line,
                format!(
                    "unknown vector category '{}' (leader-schedule, bls, quic, transaction, shred, gossip, other)",
                    tokens[2]
                ),
            )
        })?;
        let expected = Decision::from_token(tokens[3]).ok_or_else(|| {
            err(
                line,
                format!("expected decision accept|reject, got '{}'", tokens[3]),
            )
        })?;
        let input_hex = if tokens[4] == "empty" {
            String::new()
        } else if valid_hex(tokens[4], false) {
            tokens[4].to_string()
        } else {
            return Err(err(
                line,
                "vector input must be even-length lowercase hex or 'empty'",
            ));
        };
        let expected_output_hex = if tokens[5] == "none" {
            None
        } else if tokens[5] == "empty" {
            // A pinned empty output is a real comparable output,
            // distinct from `none` (not compared).
            Some(String::new())
        } else if valid_hex(tokens[5], false) {
            Some(tokens[5].to_string())
        } else {
            return Err(err(
                line,
                "vector output must be even-length lowercase hex, 'empty', or 'none'",
            ));
        };
        if expected == Decision::Reject && expected_output_hex.is_some() {
            return Err(err(
                line,
                "a reject vector must declare output none (decision only; rejection reasons are not comparable outputs)",
            ));
        }
        vectors.push(ReferenceVector {
            id: id.to_string(),
            category,
            expected,
            input_hex,
            expected_output_hex,
        });
    }
    if cursor != lines.len() {
        let (line, raw) = lines[cursor];
        return Err(err(line, format!("content after 'end': '{raw}'")));
    }
    if vectors.is_empty() {
        return Err("bundle contains no vectors".to_string());
    }

    Ok(AgaveReferenceBundle {
        name,
        input_fingerprint_hex,
        provenance: AgaveProvenance {
            evidence,
            binary_name,
            binary_version,
            binary_sha256_hex,
            command,
            cluster,
            captured_at,
        },
        vectors,
    })
}

fn optional_token(token: &str, line: usize, directive: &str) -> Result<Option<String>, String> {
    if token == "none" {
        Ok(None)
    } else if valid_token(token) {
        Ok(Some(token.to_string()))
    } else {
        Err(err(
            line,
            format!("{directive} must be a token or 'none', got '{token}'"),
        ))
    }
}

/// Canonical serialization. `parse_bundle(serialize_bundle(b))`
/// returns `b` for every bundle the parser accepts.
pub fn serialize_bundle(bundle: &AgaveReferenceBundle) -> String {
    // Hand-built field values cannot inject directives.
    let p = &bundle.provenance;
    let mut out = String::new();
    out.push_str("hypercore-agave-reference 1\n");
    out.push_str(&format!(
        "bundle {}\n",
        sanitize_token_n(&bundle.name, 1024)
    ));
    out.push_str(&format!(
        "input-fingerprint {}\n",
        sanitize_token_n(&bundle.input_fingerprint_hex, 1024)
    ));
    out.push_str(&format!("evidence {}\n", p.evidence.token()));
    out.push_str(&format!(
        "binary-name {}\n",
        sanitize_token_n(p.binary_name.as_deref().unwrap_or("none"), 1024)
    ));
    out.push_str(&format!(
        "binary-version {}\n",
        sanitize_token_n(p.binary_version.as_deref().unwrap_or("none"), 1024)
    ));
    out.push_str(&format!(
        "binary-sha256 {}\n",
        sanitize_token_n(p.binary_sha256_hex.as_deref().unwrap_or("none"), 1024)
    ));
    let command: String = p
        .command
        .chars()
        .map(|c| {
            if (0x20..=0x7e).contains(&(c as u32)) {
                c
            } else {
                '_'
            }
        })
        .collect();
    out.push_str(&format!("command {command}\n"));
    out.push_str(&format!(
        "cluster {}\n",
        sanitize_token_n(p.cluster.as_deref().unwrap_or("none"), 1024)
    ));
    out.push_str(&format!(
        "captured-at {}\n",
        sanitize_token_n(&p.captured_at, 1024)
    ));
    for vector in &bundle.vectors {
        out.push_str(&format!(
            "vector {} {} {} {} {}\n",
            sanitize_token_n(&vector.id, 1024),
            vector.category.token(),
            vector.expected.token(),
            if vector.input_hex.is_empty() {
                "empty".to_string()
            } else {
                sanitize_hex_field(&vector.input_hex)
            },
            match vector.expected_output_hex.as_deref() {
                None => "none".to_string(),
                Some("") => "empty".to_string(),
                Some(out) => sanitize_hex_field(out),
            },
        ));
    }
    out.push_str("end\n");
    out
}

/// Hypercore's candidate answer for one vector, supplied by the
/// caller (the engine/derivation under test runs elsewhere).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateOutcome {
    pub id: String,
    pub decision: Decision,
    /// Output bytes as lowercase hex when the candidate accepted
    /// and produced output; `None` when it rejected or produced
    /// none. Compared only when the reference pinned an output.
    pub output_hex: Option<String>,
}

/// Why one vector (or candidate) diverged. Every kind is a
/// blocker; `FalseAccept` is the security-critical direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgaveDivergenceKind {
    /// Reference rejected, Hypercore accepted.
    FalseAccept,
    /// Reference accepted, Hypercore rejected.
    FalseReject,
    /// Both accepted, output bytes differ.
    OutputMismatch,
    /// Candidate output was not canonical lowercase hex.
    InvalidCandidateOutput,
    /// No candidate was supplied for a reference vector.
    MissingCandidate,
    /// A candidate named a vector the bundle does not contain.
    ExtraCandidate,
    /// Two candidates named the same vector; neither is trusted.
    DuplicateCandidate,
    /// Recorded reference CU and candidate CU both exist and differ
    /// (exact comparison, no tolerance). Produced by
    /// [`compare_cu_records`], never by decision comparison.
    ComputeUnitMismatch,
    /// Bundle failed re-validation in compare.
    InvalidBundle,
    /// Candidates beyond [`MAX_CANDIDATES`] were not processed;
    /// one entry carrying the exact dropped count. Agreement can
    /// never be claimed from a truncated candidate set.
    CandidateOverflow,
    /// One divergence from a real-block corpus run
    /// (`crate::differential::run_corpus`) that carries an
    /// explanation. Explained is not matched; it still blocks.
    CorpusDivergence,
    /// One corpus divergence with no explanation attached: the
    /// corpus divergence-log gate (empty, or every entry explained)
    /// failed for this entry.
    UnexplainedCorpusDivergence,
}

impl AgaveDivergenceKind {
    /// Canonical token.
    pub fn token(self) -> &'static str {
        match self {
            AgaveDivergenceKind::FalseAccept => "false-accept",
            AgaveDivergenceKind::FalseReject => "false-reject",
            AgaveDivergenceKind::OutputMismatch => "output-mismatch",
            AgaveDivergenceKind::InvalidCandidateOutput => "invalid-candidate-output",
            AgaveDivergenceKind::MissingCandidate => "missing-candidate",
            AgaveDivergenceKind::ExtraCandidate => "extra-candidate",
            AgaveDivergenceKind::DuplicateCandidate => "duplicate-candidate",
            AgaveDivergenceKind::ComputeUnitMismatch => "compute-unit-mismatch",
            AgaveDivergenceKind::InvalidBundle => "invalid-bundle",
            AgaveDivergenceKind::CandidateOverflow => "candidate-overflow",
            AgaveDivergenceKind::CorpusDivergence => "corpus-divergence",
            AgaveDivergenceKind::UnexplainedCorpusDivergence => "unexplained-corpus-divergence",
        }
    }

    pub fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "false-accept" => AgaveDivergenceKind::FalseAccept,
            "false-reject" => AgaveDivergenceKind::FalseReject,
            "output-mismatch" => AgaveDivergenceKind::OutputMismatch,
            "invalid-candidate-output" => AgaveDivergenceKind::InvalidCandidateOutput,
            "missing-candidate" => AgaveDivergenceKind::MissingCandidate,
            "extra-candidate" => AgaveDivergenceKind::ExtraCandidate,
            "duplicate-candidate" => AgaveDivergenceKind::DuplicateCandidate,
            "compute-unit-mismatch" => AgaveDivergenceKind::ComputeUnitMismatch,
            "invalid-bundle" => AgaveDivergenceKind::InvalidBundle,
            "candidate-overflow" => AgaveDivergenceKind::CandidateOverflow,
            "corpus-divergence" => AgaveDivergenceKind::CorpusDivergence,
            "unexplained-corpus-divergence" => AgaveDivergenceKind::UnexplainedCorpusDivergence,
            _ => return None,
        })
    }
}

/// One divergence-ledger entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgaveDivergence {
    pub kind: AgaveDivergenceKind,
    pub vector_id: String,
    /// `None` for extra/duplicate candidates with no reference
    /// vector to take a category from.
    pub category: Option<VectorCategory>,
    pub expected: String,
    pub actual: String,
}

impl AgaveDivergence {
    /// Deterministic one-line ledger form.
    pub fn to_log_line(&self) -> String {
        format!(
            "divergence kind={} vector={} category={} expected={} actual={}",
            self.kind.token(),
            sanitize_token(&self.vector_id),
            self.category.map(|c| c.token()).unwrap_or("-"),
            sanitize_token_n(&self.expected, MAX_HEX_CHARS),
            sanitize_token_n(&self.actual, MAX_HEX_CHARS)
        )
    }
}

/// One structured divergence-log entry: sequence number and the
/// bundle fingerprint it belongs to, plus the divergence itself.
/// [`DivergenceLedger::log_entries`] yields these in ledger order;
/// [`DivergenceLogEntry::to_log_line`] is the canonical text form
/// and [`DivergenceLogEntry::parse_log_line`] reads it back
/// (expected/actual must be single tokens, as every producer in
/// this module emits; a line that does not parse exactly is an
/// error, never a best-effort entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergenceLogEntry {
    pub seq: usize,
    pub bundle_fingerprint_hex: String,
    pub divergence: AgaveDivergence,
}

impl DivergenceLogEntry {
    pub fn to_log_line(&self) -> String {
        format!(
            "seq={} bundle={} {}",
            self.seq,
            sanitize_token(&self.bundle_fingerprint_hex),
            self.divergence.to_log_line()
        )
    }

    pub fn parse_log_line(line: &str) -> Result<DivergenceLogEntry, String> {
        // Exact shape/order, no duplicate or reordered keys:
        // seq=<n> bundle=<hex> divergence kind=<k> vector=<id>
        // category=<c|-> expected=<tok> actual=<tok>
        // Canonical form is single-space separated; tabs, runs of
        // spaces, or leading/trailing space are not the log format.
        let tokens: Vec<&str> = line.split(' ').collect();
        if tokens.len() != 8 || tokens.iter().any(|t| t.is_empty()) || tokens[2] != "divergence" {
            return Err("log line must have exactly 8 tokens with 'divergence' third".into());
        }
        let field = |index: usize, key: &str| -> Result<&str, String> {
            tokens[index]
                .strip_prefix(key)
                .and_then(|rest| rest.strip_prefix('='))
                .ok_or_else(|| format!("log token {index} must be {key}=<value>"))
        };
        let seq_token = field(0, "seq")?;
        // Digits only: `+1` parses as a number in Rust but is not
        // the canonical log form `to_log_line` emits.
        if seq_token.is_empty()
            || !seq_token.bytes().all(|b| b.is_ascii_digit())
            || (seq_token.len() > 1 && seq_token.starts_with('0'))
        {
            return Err("log seq is not canonical decimal".into());
        }
        let seq: usize = seq_token
            .parse()
            .map_err(|_| "log seq is not a number".to_string())?;
        let bundle = field(1, "bundle")?;
        if bundle.is_empty()
            || bundle.len() > 64
            || !bundle.len().is_multiple_of(2)
            || !bundle
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("log bundle fingerprint is not even lowercase hex".into());
        }
        let kind = AgaveDivergenceKind::from_token(field(3, "kind")?).ok_or("log kind unknown")?;
        let vector = field(4, "vector")?;
        // Exactly the charset/length `sanitize_token` can emit, so
        // every produced entry round-trips (extra-candidate and CU
        // ids are sanitized at creation) and nothing wider parses.
        if vector.is_empty()
            || vector.len() > 128
            || !vector
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+'))
        {
            return Err("log vector id is not a valid token".into());
        }
        let category = match field(5, "category")? {
            "-" => None,
            token => Some(VectorCategory::from_token(token).ok_or("log category unknown")?),
        };
        let expected = field(6, "expected")?;
        let actual = field(7, "actual")?;
        for value in [expected, actual] {
            if value.is_empty()
                || value.len() > MAX_HEX_CHARS
                || !value.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+')
                })
            {
                return Err("log expected/actual is not a valid token".into());
            }
        }
        Ok(DivergenceLogEntry {
            seq,
            bundle_fingerprint_hex: bundle.to_string(),
            divergence: AgaveDivergence {
                kind,
                vector_id: vector.to_string(),
                category,
                expected: expected.to_string(),
                actual: actual.to_string(),
            },
        })
    }
}

impl fmt::Display for AgaveDivergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_log_line())
    }
}

/// Append-only divergence ledger across one or more reports, each
/// entry tied to the bundle fingerprint that produced it so an
/// entry can never be re-attributed to a different (for example
/// evidence-upgraded) bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DivergenceLedger {
    pub entries: Vec<(String, AgaveDivergence)>,
}

impl DivergenceLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_report(report: &AgaveDiffReport) -> Self {
        let mut ledger = Self::new();
        ledger.extend_report(report);
        ledger
    }

    pub fn extend_report(&mut self, report: &AgaveDiffReport) {
        if !report.integrity_ok() {
            // A tampered report's divergences are not laundered
            // into the ledger under its claimed fingerprint; one
            // invalid-bundle entry records the refusal instead.
            self.entries.push((
                ledger_fingerprint(&report.bundle_fingerprint_hex),
                AgaveDivergence {
                    kind: AgaveDivergenceKind::InvalidBundle,
                    vector_id: sanitize_token(&report.bundle_name),
                    category: None,
                    expected: "integrity-ok-report".to_string(),
                    actual: "integrity-mismatch".to_string(),
                },
            ));
            return;
        }
        for divergence in &report.divergences {
            self.entries
                .push((report.bundle_fingerprint_hex.clone(), divergence.clone()));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Read-only view (append-only by convention; renders sanitize).
    pub fn entries(&self) -> &[(String, AgaveDivergence)] {
        &self.entries
    }

    /// Structured entries in ledger order, sequence-numbered.
    pub fn log_entries(&self) -> Vec<DivergenceLogEntry> {
        self.entries
            .iter()
            .enumerate()
            .map(|(seq, (fingerprint, divergence))| DivergenceLogEntry {
                seq,
                bundle_fingerprint_hex: fingerprint.clone(),
                divergence: divergence.clone(),
            })
            .collect()
    }

    /// Canonical log text: one [`DivergenceLogEntry::to_log_line`]
    /// per entry. Round-trips through `parse_log_line`.
    pub fn render_log(&self) -> String {
        let mut out = String::new();
        for entry in self.log_entries() {
            out.push_str(&entry.to_log_line());
            out.push('\n');
        }
        out
    }

    pub fn counts_by_category(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for (_, entry) in &self.entries {
            let key = entry.category.map(|c| c.token()).unwrap_or("-");
            *counts.entry(key).or_insert(0) += 1;
        }
        counts
    }

    /// Ingest CU divergences from [`compare_cu_records`] under the
    /// fingerprint of the bundle they were recorded against. The
    /// fingerprint must be a nonzero 64-char lowercase hex bundle
    /// fingerprint and the report must be sealed and consistent;
    /// otherwise one invalid-bundle entry records the refusal and
    /// no CU divergence is attributed to the claimed bundle.
    pub fn extend_cu_report(&mut self, bundle_fingerprint_hex: &str, report: &CuDiffReport) {
        if !valid_hex32(bundle_fingerprint_hex)
            || is_zero_hex32(bundle_fingerprint_hex)
            || !report.is_consistent()
        {
            self.entries.push((
                ledger_fingerprint(bundle_fingerprint_hex),
                AgaveDivergence {
                    kind: AgaveDivergenceKind::InvalidBundle,
                    vector_id: "cu-report".to_string(),
                    category: None,
                    expected: "valid-fingerprint-and-sealed-cu-report".to_string(),
                    actual: "invalid-fingerprint-or-cu-report".to_string(),
                },
            ));
            return;
        }
        for divergence in &report.divergences {
            self.entries
                .push((bundle_fingerprint_hex.to_string(), divergence.clone()));
        }
    }

    /// Ingest a real-block corpus report
    /// ([`crate::differential::run_corpus`]) into the ledger, tied
    /// to the report's integrity seal as its fingerprint so entries
    /// can never be re-attributed to a different run. Each corpus
    /// divergence becomes one entry: explained entries as
    /// [`AgaveDivergenceKind::CorpusDivergence`], unexplained as
    /// [`AgaveDivergenceKind::UnexplainedCorpusDivergence`] (the
    /// log gate — empty, or every entry explained — failed for
    /// those). A tampered or inconsistent corpus report is refused
    /// whole: one invalid-bundle entry records the refusal and no
    /// corpus divergence is laundered into the ledger. An empty,
    /// consistent corpus log ingests as zero entries — that, and
    /// only that, is a clean corpus gate in ledger terms; uncovered
    /// and not-compared transactions still block equivalence via
    /// the corpus report itself.
    pub fn extend_corpus_report(&mut self, report: &crate::differential::CorpusReport) {
        if !report.is_consistent() {
            self.entries.push((
                ledger_fingerprint(&report.integrity_hex),
                AgaveDivergence {
                    kind: AgaveDivergenceKind::InvalidBundle,
                    vector_id: "corpus-report".to_string(),
                    category: None,
                    expected: "sealed-consistent-corpus-report".to_string(),
                    actual: "invalid-corpus-report".to_string(),
                },
            ));
            return;
        }
        for entry in &report.divergences {
            self.entries.push((
                report.integrity_hex.clone(),
                AgaveDivergence {
                    kind: if entry.explanation.is_some() {
                        AgaveDivergenceKind::CorpusDivergence
                    } else {
                        AgaveDivergenceKind::UnexplainedCorpusDivergence
                    },
                    vector_id: sanitize_token(&format!(
                        "{}-{}-{}",
                        entry.bundle_name,
                        entry.slot,
                        entry
                            .tx_index
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| "-".to_string())
                    )),
                    category: None,
                    expected: sanitize_token(&format!("{}:{}", entry.kind.token(), entry.expected)),
                    actual: sanitize_token(&entry.actual),
                },
            ));
        }
    }

    /// True when any entry is an unexplained corpus divergence:
    /// the corpus log gate failed and must not be quoted as clean.
    pub fn has_unexplained_corpus_divergence(&self) -> bool {
        self.entries
            .iter()
            .any(|(_, e)| e.kind == AgaveDivergenceKind::UnexplainedCorpusDivergence)
    }

    pub fn counts_by_kind(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for (_, entry) in &self.entries {
            *counts.entry(entry.kind.token()).or_insert(0) += 1;
        }
        counts
    }

    /// True when any entry is a false accept.
    pub fn has_false_accept(&self) -> bool {
        self.entries
            .iter()
            .any(|(_, e)| e.kind == AgaveDivergenceKind::FalseAccept)
    }

    /// Header, one line per entry in order, and a summary line.
    pub fn render(&self) -> String {
        let mut out = format!("divergence-ledger entries={}\n", self.entries.len());
        for (fingerprint, entry) in &self.entries {
            out.push_str(&format!(
                "bundle={} {}\n",
                fingerprint_prefix(fingerprint),
                entry.to_log_line()
            ));
        }
        let summary: Vec<String> = self
            .counts_by_kind()
            .iter()
            .map(|(kind, count)| format!("{kind}={count}"))
            .collect();
        out.push_str(&format!(
            "divergence-summary {}\n",
            if summary.is_empty() {
                "none".to_string()
            } else {
                summary.join(" ")
            }
        ));
        out
    }
}

/// Accept/reject agreement accounting. Invariants:
/// `compared == agreed + diverged`,
/// `agreed == accept_agreed + reject_agreed`,
/// `diverged == false_accepts + false_rejects`, and
/// `total == compared + not_compared`. `not_compared` is never
/// folded into agreed. Output accounting is separate: an accepted
/// vector whose output was not pinned or not produced counts
/// output-not-compared, not output-matched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgreementAccounting {
    pub total: usize,
    pub compared: usize,
    pub agreed: usize,
    pub diverged: usize,
    pub not_compared: usize,
    pub accept_agreed: usize,
    pub reject_agreed: usize,
    /// Reference reject, candidate accept (security-critical).
    pub false_accepts: usize,
    /// Reference accept, candidate reject.
    pub false_rejects: usize,
    pub output_compared: usize,
    pub output_matched: usize,
    pub output_diverged: usize,
    pub output_not_compared: usize,
    /// Accepted, reference pinned no output (subset of
    /// `output_not_compared`).
    pub output_unpinned: usize,
    /// Accepted, reference pinned an output the candidate did not
    /// produce (subset of `output_not_compared`).
    pub output_unproduced: usize,
    /// Candidates naming no reference vector.
    pub extra_candidates: usize,
    /// Vector ids with more than one candidate.
    pub duplicate_candidates: usize,
    /// Candidate records in duplicate groups (so candidate
    /// accounting partitions exactly; `duplicate_candidates`
    /// counts ids, this counts records).
    pub duplicate_candidate_records: usize,
    /// Candidate records supplied by the caller.
    pub candidates_total: usize,
    /// Candidate records processed (at most [`MAX_CANDIDATES`]).
    pub candidates_processed: usize,
    /// Candidate records dropped over the cap; nonzero is a
    /// `candidate-overflow` divergence and blocks agreement.
    pub candidates_over_cap: usize,
}

impl AgreementAccounting {
    /// Exact partition check. Every count must reconcile:
    /// vectors, decisions, outputs, and candidate records.
    /// `false` means the accounting itself cannot be trusted
    /// (for example a hand-built bundle with duplicate vector
    /// ids, where one candidate would be counted per duplicate).
    pub fn is_consistent(&self) -> bool {
        // Checked arithmetic throughout: hand-built counts near
        // `usize::MAX` must read inconsistent, never panic (debug)
        // or wrap into a false partition (release).
        let sum_eq = |total: usize, a: usize, b: usize| a.checked_add(b) == Some(total);
        sum_eq(self.total, self.compared, self.not_compared)
            && sum_eq(self.compared, self.agreed, self.diverged)
            && sum_eq(self.agreed, self.accept_agreed, self.reject_agreed)
            && sum_eq(self.diverged, self.false_accepts, self.false_rejects)
            && sum_eq(
                self.output_compared,
                self.output_matched,
                self.output_diverged,
            )
            && sum_eq(
                self.output_not_compared,
                self.output_unpinned,
                self.output_unproduced,
            )
            && sum_eq(
                self.candidates_total,
                self.candidates_processed,
                self.candidates_over_cap,
            )
            && self
                .compared
                .checked_add(self.duplicate_candidate_records)
                .and_then(|n| n.checked_add(self.extra_candidates))
                == Some(self.candidates_processed)
            // Cross-field bounds the partitions alone do not imply:
            // a duplicate group has at least two records, matched /
            // not-compared outputs arise only on accept-agree, and
            // each compared vector contributes at most one output
            // bucket (exactly one when it accept-agrees).
            && (self.duplicate_candidates == 0) == (self.duplicate_candidate_records == 0)
            && self
                .duplicate_candidates
                .checked_mul(2)
                .is_some_and(|min_records| self.duplicate_candidate_records >= min_records)
            && self.output_matched <= self.accept_agreed
            && self.output_not_compared <= self.accept_agreed
            && self
                .output_compared
                .checked_add(self.output_not_compared)
                .is_some_and(|buckets| {
                    buckets >= self.accept_agreed && buckets <= self.compared
                })
    }
}

/// Maximum candidate records processed in one comparison.
/// Beyond this, records are counted exactly as over-cap and a
/// `candidate-overflow` divergence blocks any agreement claim;
/// they are never silently ignored.
pub const MAX_CANDIDATES: usize = 100_000;

/// Overall verdict. There is deliberately no "clients are
/// equivalent" variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgaveVerdict {
    /// Every vector compared and agreed on decision; outputs
    /// matched wherever pinned and produced (see accounting for
    /// output-not-compared).
    AgreedComparedVectors,
    /// At least one false accept/reject, output mismatch, invalid,
    /// extra, or duplicate candidate. Blocker.
    Diverged,
    /// No divergence, but at least one vector was not compared
    /// (missing candidate). Blocker for any agreement claim.
    Incomplete,
}

impl AgaveVerdict {
    /// Canonical token.
    pub fn token(self) -> &'static str {
        match self {
            AgaveVerdict::AgreedComparedVectors => "agreed-compared-vectors",
            AgaveVerdict::Diverged => "diverged",
            AgaveVerdict::Incomplete => "incomplete",
        }
    }
}

/// Result of comparing one bundle against candidate outcomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgaveDiffReport {
    pub bundle_name: String,
    pub bundle_fingerprint_hex: String,
    pub provenance: AgaveProvenance,
    pub verdict: AgaveVerdict,
    pub accounting: AgreementAccounting,
    pub divergences: Vec<AgaveDivergence>,
    /// Integrity seal over every field above, set by
    /// `compare_candidates`. Any later mutation breaks
    /// [`AgaveDiffReport::integrity_ok`]. Tamper-evidence only,
    /// not a signature or authenticity proof.
    pub integrity_hex: String,
}

/// Streaming integrity seal: same length-prefixed framing as
/// `hash_domain`, without cloning every field at report scale.
fn seal_begin(domain: &[u8]) -> Sha256 {
    let mut hasher = Sha256::new();
    hasher.update(&(domain.len() as u64).to_be_bytes());
    hasher.update(domain);
    hasher
}

fn seal_part(hasher: &mut Sha256, part: &str) {
    hasher.update(&(part.len() as u64).to_be_bytes());
    hasher.update(part.as_bytes());
}

/// Seal an optional field with an explicit tag, so `None` can
/// never collide with a present sentinel value such as `"none"`
/// or `"-"` (a mutation between the two must break the seal).
fn seal_opt(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(value) => {
            seal_part(hasher, "some");
            seal_part(hasher, value);
        }
        None => seal_part(hasher, "none"),
    }
}

fn seal_provenance(hasher: &mut Sha256, p: &AgaveProvenance) {
    seal_part(hasher, p.evidence.token());
    seal_opt(hasher, p.binary_name.as_deref());
    seal_opt(hasher, p.binary_version.as_deref());
    seal_opt(hasher, p.binary_sha256_hex.as_deref());
    seal_part(hasher, &p.command);
    seal_opt(hasher, p.cluster.as_deref());
    seal_part(hasher, &p.captured_at);
}

fn seal_divergences(hasher: &mut Sha256, divergences: &[AgaveDivergence]) {
    seal_part(hasher, &divergences.len().to_string());
    for d in divergences {
        seal_part(hasher, d.kind.token());
        seal_part(hasher, &d.vector_id);
        seal_opt(hasher, d.category.map(|c| c.token()));
        seal_part(hasher, &d.expected);
        seal_part(hasher, &d.actual);
    }
}

impl AgaveDiffReport {
    fn compute_integrity_hex(&self) -> String {
        let a = &self.accounting;
        let mut hasher = seal_begin(b"shc-agave-diff-report-integrity-v1");
        seal_part(&mut hasher, &self.bundle_name);
        seal_part(&mut hasher, &self.bundle_fingerprint_hex);
        seal_provenance(&mut hasher, &self.provenance);
        seal_part(&mut hasher, self.verdict.token());
        for value in [
            a.total,
            a.compared,
            a.agreed,
            a.diverged,
            a.not_compared,
            a.accept_agreed,
            a.reject_agreed,
            a.false_accepts,
            a.false_rejects,
            a.output_compared,
            a.output_matched,
            a.output_diverged,
            a.output_not_compared,
            a.output_unpinned,
            a.output_unproduced,
            a.extra_candidates,
            a.duplicate_candidates,
            a.duplicate_candidate_records,
            a.candidates_total,
            a.candidates_processed,
            a.candidates_over_cap,
        ] {
            seal_part(&mut hasher, &value.to_string());
        }
        seal_divergences(&mut hasher, &self.divergences);
        to_hex(&hasher.finalize())
    }

    /// True when no report field was mutated after comparison.
    /// A forged evidence label, verdict, count, or divergence
    /// added/removed after the fact makes this false.
    pub fn integrity_ok(&self) -> bool {
        valid_hex32(&self.integrity_hex) && self.integrity_hex == self.compute_integrity_hex()
    }

    /// True when this report blocks claiming agreement on this
    /// bundle: any divergence, or incomplete coverage.
    pub fn is_blocker(&self) -> bool {
        self.is_blocker_with_integrity(self.integrity_ok())
    }

    fn is_blocker_with_integrity(&self, integrity_ok: bool) -> bool {
        // Not the verdict alone: a hand-built (or corrupted) report
        // claiming agreement while carrying divergences, diverged /
        // not-compared counts, extra/duplicate/over-cap candidates,
        // no compared vectors, unreconciled accounting, or a
        // broken integrity seal still blocks. `output_not_compared`
        // alone does not block decision agreement; it blocks
        // equivalence (see `equivalence_blockers`).
        let a = &self.accounting;
        !integrity_ok
            || self.verdict != AgaveVerdict::AgreedComparedVectors
            || !self.divergences.is_empty()
            || a.total == 0
            || a.compared == 0
            || a.not_compared > 0
            || a.diverged > 0
            || a.output_diverged > 0
            || a.extra_candidates > 0
            || a.duplicate_candidates > 0
            || a.candidates_over_cap > 0
            || !a.is_consistent()
    }

    /// True when the bundle is binary evidence (a binary ran).
    /// Source-text and synthetic bundles return false however
    /// cleanly Hypercore agrees with them, and a report whose
    /// provenance label was swapped after comparison returns
    /// false however well-shaped the forged label is.
    pub fn is_binary_evidence(&self) -> bool {
        // Same full provenance validation as the bundle parser:
        // known binary name, command invoking it (not help-only),
        // cluster rules, version/hash/date shape. A weaker check
        // here would let an invalid bundle report itself as
        // binary evidence.
        self.integrity_ok()
            && self.provenance.evidence.is_binary()
            && validate_provenance(&self.provenance).is_ok()
    }

    /// Divergence counts by kind token, exact.
    pub fn divergences_by_kind(&self) -> BTreeMap<&'static str, usize> {
        DivergenceLedger::from_report(self).counts_by_kind()
    }

    /// Divergence counts by category token (`-` = no category).
    pub fn divergences_by_category(&self) -> BTreeMap<&'static str, usize> {
        DivergenceLedger::from_report(self).counts_by_category()
    }

    /// True when any vector is a false accept.
    pub fn has_false_accept(&self) -> bool {
        // Either source suffices: accounting and ledger must not be
        // able to hide a false accept from each other.
        self.accounting.false_accepts > 0
            || self
                .divergences
                .iter()
                .any(|d| d.kind == AgaveDivergenceKind::FalseAccept)
    }

    /// Why this report, even when fully agreed, does not establish
    /// equivalence with Agave. Always non-empty.
    pub fn equivalence_blockers(&self) -> Vec<String> {
        let mut blockers = vec![
            "agreement on one vector bundle cannot prove general client equivalence".to_string(),
        ];
        if !self.integrity_ok() {
            blockers.push(
                "report integrity seal mismatch: fields were mutated after comparison; the evidence label and counts are not trusted and this is not binary evidence"
                    .to_string(),
            );
        }
        match self.provenance.evidence {
            EvidenceKind::AgaveBinary => {}
            EvidenceKind::HarnessBinary => blockers.push(
                "harness-binary evidence: a local harness ran, not a running Agave validator; it proves only the linked crates/paths it exercised"
                    .to_string(),
            ),
            EvidenceKind::SourceText => blockers.push(
                "source-text vectors are not binary evidence: expected answers came from reading source/SIMD text, and no Agave binary was run"
                    .to_string(),
            ),
            EvidenceKind::Synthetic => blockers.push(
                "synthetic vectors are not binary evidence: they prove the harness only".to_string(),
            ),
        }
        if self.provenance.evidence.is_binary() && validate_provenance(&self.provenance).is_err() {
            blockers.push(
                "binary-evidence claim fails provenance re-validation; not binary evidence"
                    .to_string(),
            );
        }
        if self.accounting.candidates_over_cap > 0 {
            blockers.push(format!(
                "{} candidate record(s) over the cap were not processed",
                self.accounting.candidates_over_cap
            ));
        }
        if !self.accounting.is_consistent() {
            blockers.push("accounting partitions do not reconcile exactly".to_string());
        }
        if self.accounting.output_not_compared > 0 {
            blockers.push(format!(
                "{} accepted vector output(s) were not compared (unpinned or unproduced)",
                self.accounting.output_not_compared
            ));
        }
        // Divergence/count blockers key off the evidence, not the
        // verdict label, so an agreed-labelled report carrying
        // divergences still names them.
        if !self.divergences.is_empty() || self.accounting.diverged > 0 {
            blockers.push(format!(
                "{} divergence(s) must be resolved first",
                self.divergences.len().max(self.accounting.diverged)
            ));
        }
        if self.accounting.total == 0 || self.accounting.compared == 0 {
            blockers.push("no vectors were compared".to_string());
        }
        if self.verdict == AgaveVerdict::Incomplete || self.accounting.not_compared > 0 {
            blockers.push("some vectors were not compared (missing candidate)".to_string());
        }
        blockers
    }

    /// Deterministic human/machine summary with the ledger. The
    /// evidence label in the first line carries the non-binary
    /// limitation for source-text/synthetic bundles.
    pub fn render(&self) -> String {
        let a = &self.accounting;
        let p = &self.provenance;
        // A seal mismatch means the label fields may be forged:
        // render none of them, so a copied first line can never
        // carry a forged `evidence=agave-binary` claim.
        let integrity_ok = self.integrity_ok();
        let (evidence, binary, version, cluster, captured) = if integrity_ok {
            (
                p.evidence.label(),
                sanitize_token(p.binary_name.as_deref().unwrap_or("none")),
                sanitize_token(p.binary_version.as_deref().unwrap_or("none")),
                sanitize_token(p.cluster.as_deref().unwrap_or("none")),
                sanitize_token(&p.captured_at),
            )
        } else {
            (
                "invalid-report-integrity (not binary evidence)",
                "none".to_string(),
                "none".to_string(),
                "none".to_string(),
                "none".to_string(),
            )
        };
        let mut out = format!(
            "agave-differential bundle={} fingerprint={} evidence={} binary={} version={} cluster={} captured-at={} verdict={} blocker={} integrity={}\n",
            sanitize_token(&self.bundle_name),
            fingerprint_prefix(&self.bundle_fingerprint_hex),
            evidence,
            binary,
            version,
            cluster,
            captured,
            self.verdict.token(),
            self.is_blocker_with_integrity(integrity_ok),
            if integrity_ok { "ok" } else { "mismatch" }
        );
        out.push_str(&format!(
            "accounting total={} compared={} agreed={} diverged={} not-compared={} accept-agreed={} reject-agreed={} false-accepts={} false-rejects={}\n",
            a.total,
            a.compared,
            a.agreed,
            a.diverged,
            a.not_compared,
            a.accept_agreed,
            a.reject_agreed,
            a.false_accepts,
            a.false_rejects
        ));
        out.push_str(&format!(
            "output-accounting compared={} matched={} diverged={} not-compared={} extra-candidates={} duplicate-candidates={} candidates-total={} candidates-processed={} candidates-over-cap={} accounting-consistent={}\n",
            a.output_compared,
            a.output_matched,
            a.output_diverged,
            a.output_not_compared,
            a.extra_candidates,
            a.duplicate_candidates,
            a.candidates_total,
            a.candidates_processed,
            a.candidates_over_cap,
            a.is_consistent()
        ));
        out.push_str(&DivergenceLedger::from_report(self).render());
        out
    }
}

/// Why vectors/outputs were not compared, partitioned exactly:
/// `missing_candidate + duplicate_candidate == accounting.not_compared`
/// and `output_unpinned + output_unproduced ==
/// accounting.output_not_compared`. Coverage-gap refinement: a
/// missing candidate is a harness gap, a duplicate is untrusted
/// input, an unpinned output is a capture gap, and an unproduced
/// output is a candidate gap — four different fixes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NotComparedBreakdown {
    pub missing_candidate: usize,
    pub duplicate_candidate: usize,
    pub output_unpinned: usize,
    pub output_unproduced: usize,
}

impl AgaveDiffReport {
    pub fn not_compared_breakdown(&self) -> NotComparedBreakdown {
        NotComparedBreakdown {
            missing_candidate: self
                .divergences
                .iter()
                .filter(|d| d.kind == AgaveDivergenceKind::MissingCandidate)
                .count(),
            // Vectors not compared for a duplicate candidate, not
            // duplicated ids: duplicate vector occurrences and
            // over-cap vectors (invalid bundle) also land here,
            // and this keeps missing + duplicate == not_compared
            // exact. `saturating_sub` leaves a hand-built report
            // whose missing entries exceed not_compared visibly
            // broken.
            duplicate_candidate: self.accounting.not_compared.saturating_sub(
                self.divergences
                    .iter()
                    .filter(|d| d.kind == AgaveDivergenceKind::MissingCandidate)
                    .count(),
            ),
            output_unpinned: self.accounting.output_unpinned,
            output_unproduced: self.accounting.output_unproduced,
        }
    }
}

/// One CU recording for one vector/transaction: reference CU and
/// candidate CU, each `None` when not recorded/modelled. Compared
/// exactly — there is no tolerance, because a tolerance would
/// hide precisely the metering drift this exists to catch; the
/// signed delta is recorded instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuRecord {
    pub id: String,
    pub category: Option<VectorCategory>,
    pub expected_cu: Option<u64>,
    pub actual_cu: Option<u64>,
    /// Model that produced `actual_cu` (e.g. `exact-builtin-150`,
    /// `not-modelled:allocation-bound-only`). Must be a canonical
    /// token (1–128 chars of `[A-Za-z0-9._:+-]`) and must not
    /// contradict the value: a `not-modelled` label carrying an
    /// `actual_cu`, or an `exact` label with none, is an invalid
    /// record, never a match.
    pub actual_model: String,
}

/// Canonical CU model label shape.
fn valid_cu_model(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 128
        && model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+'))
}

/// Why a CU record cannot be compared at all (identity or model
/// label unusable), independent of duplicate detection.
fn cu_record_invalid(record: &CuRecord) -> bool {
    cu_label_invalid(&record.id, record.actual_cu, &record.actual_model)
}

fn cu_label_invalid(id: &str, actual_cu: Option<u64>, actual_model: &str) -> bool {
    id.is_empty()
        || id.len() > 128
        || !valid_cu_model(actual_model)
        || (actual_cu.is_some()
            && (actual_model == "not-modelled" || actual_model.starts_with("not-modelled:")))
        || (actual_cu.is_none()
            && (actual_model == "exact"
                || actual_model.starts_with("exact-")
                || actual_model.starts_with("exact:")))
}

/// Per-record CU outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CuRecordStatus {
    Matched,
    Diverged,
    ExpectedNotRecorded,
    ActualNotModelled,
    NeitherRecorded,
    DuplicateRecord,
    /// Identity/model label unusable or self-contradictory, or
    /// the sanitized id collides with a different raw id. Counted
    /// in `not_compared`, never matched or diverged.
    InvalidRecord,
}

impl CuRecordStatus {
    pub fn token(self) -> &'static str {
        match self {
            CuRecordStatus::Matched => "matched",
            CuRecordStatus::Diverged => "diverged",
            CuRecordStatus::ExpectedNotRecorded => "expected-not-recorded",
            CuRecordStatus::ActualNotModelled => "actual-not-modelled",
            CuRecordStatus::NeitherRecorded => "neither-recorded",
            CuRecordStatus::DuplicateRecord => "duplicate-record",
            CuRecordStatus::InvalidRecord => "invalid-record",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuRecordOutcome {
    pub id: String,
    pub category: Option<VectorCategory>,
    pub status: CuRecordStatus,
    pub expected_cu: Option<u64>,
    pub actual_cu: Option<u64>,
    pub delta: Option<i128>,
    pub actual_model: String,
}

impl CuRecordOutcome {
    pub fn to_log_line(&self) -> String {
        format!(
            "cu id={} status={} expected={} actual={} delta={} model={}",
            sanitize_token(&self.id),
            self.status.token(),
            self.expected_cu
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            self.actual_cu
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            self.delta
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            sanitize_token(&self.actual_model)
        )
    }
}

/// CU comparison accounting. Invariants: total equals processed plus
/// dropped_over_cap; processed equals compared plus not_compared plus
/// duplicate_records; compared equals matched plus diverged;
/// not_compared equals expected_not_recorded plus actual_not_modelled
/// plus neither_recorded plus invalid_records. Total is
/// the caller-supplied count, never the capped count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuDiffReport {
    /// Records beyond the cap were not processed.
    pub truncated: bool,
    /// Records supplied by the caller (before the cap).
    pub total: usize,
    /// Records processed (at most [`MAX_CU_RECORDS`]).
    pub processed: usize,
    /// Records dropped over the cap, counted exactly.
    pub dropped_over_cap: usize,
    pub compared: usize,
    pub matched: usize,
    pub diverged: usize,
    pub not_compared: usize,
    pub expected_not_recorded: usize,
    pub actual_not_modelled: usize,
    pub neither_recorded: usize,
    /// Records rejected for identity/model-label reasons
    /// (subset of `not_compared`).
    pub invalid_records: usize,
    pub duplicate_records: usize,
    /// Sum of signed deltas over compared records.
    pub total_delta: i128,
    pub outcomes: Vec<CuRecordOutcome>,
    /// One `compute-unit-mismatch` divergence per diverged record,
    /// for [`DivergenceLedger::extend_cu_report`].
    pub divergences: Vec<AgaveDivergence>,
    /// Integrity seal over every field above, set by
    /// `compare_cu_records`. Tamper-evidence only, not a signature.
    pub integrity_hex: String,
}

impl CuDiffReport {
    fn compute_integrity_hex(&self) -> String {
        let mut hasher = seal_begin(b"shc-agave-cu-report-integrity-v1");
        for part in [
            self.truncated.to_string(),
            self.total.to_string(),
            self.processed.to_string(),
            self.dropped_over_cap.to_string(),
            self.compared.to_string(),
            self.matched.to_string(),
            self.diverged.to_string(),
            self.not_compared.to_string(),
            self.expected_not_recorded.to_string(),
            self.actual_not_modelled.to_string(),
            self.neither_recorded.to_string(),
            self.invalid_records.to_string(),
            self.duplicate_records.to_string(),
            self.total_delta.to_string(),
            self.outcomes.len().to_string(),
        ] {
            seal_part(&mut hasher, &part);
        }
        for outcome in &self.outcomes {
            seal_part(&mut hasher, &outcome.id);
            seal_opt(&mut hasher, outcome.category.map(|c| c.token()));
            seal_part(&mut hasher, outcome.status.token());
            seal_opt(
                &mut hasher,
                outcome.expected_cu.map(|v| v.to_string()).as_deref(),
            );
            seal_opt(
                &mut hasher,
                outcome.actual_cu.map(|v| v.to_string()).as_deref(),
            );
            seal_opt(&mut hasher, outcome.delta.map(|v| v.to_string()).as_deref());
            seal_part(&mut hasher, &outcome.actual_model);
        }
        seal_divergences(&mut hasher, &self.divergences);
        to_hex(&hasher.finalize())
    }

    /// True when no CU report field was mutated after comparison
    /// (values, model labels, categories, counts, or divergences).
    pub fn integrity_ok(&self) -> bool {
        valid_hex32(&self.integrity_hex) && self.integrity_hex == self.compute_integrity_hex()
    }

    /// True when this report blocks claiming CU agreement: any
    /// divergence, not-compared/invalid/duplicate record,
    /// truncation, no compared records, or a broken seal.
    pub fn is_blocker(&self) -> bool {
        !self.is_consistent()
            || self.compared == 0
            || self.diverged > 0
            || self.not_compared > 0
            || self.duplicate_records > 0
            || self.truncated
    }

    /// Exact partition check (see struct docs). Includes the
    /// integrity seal: a tampered report is never consistent,
    /// however carefully its counts were rebalanced.
    pub fn is_consistent(&self) -> bool {
        self.is_consistent_with_integrity(self.integrity_ok())
    }

    fn is_consistent_with_integrity(&self, integrity_ok: bool) -> bool {
        if !integrity_ok {
            return false;
        }
        // Checked arithmetic (hand-built counts must not panic or
        // wrap), then the outcomes/divergences themselves must
        // tally with the counts: status counts, per-outcome delta
        // correctness, total delta, and one matching
        // compute-unit-mismatch divergence per diverged outcome.
        let sum_eq = |total: usize, a: usize, b: usize| a.checked_add(b) == Some(total);
        if !(sum_eq(self.total, self.processed, self.dropped_over_cap)
            && self.truncated == (self.dropped_over_cap > 0)
            && self
                .compared
                .checked_add(self.not_compared)
                .and_then(|n| n.checked_add(self.duplicate_records))
                == Some(self.processed)
            && sum_eq(self.compared, self.matched, self.diverged)
            && self
                .expected_not_recorded
                .checked_add(self.actual_not_modelled)
                .and_then(|n| n.checked_add(self.neither_recorded))
                .and_then(|n| n.checked_add(self.invalid_records))
                == Some(self.not_compared)
            && self.outcomes.len() == self.processed
            && self.divergences.len() == self.diverged)
        {
            return false;
        }
        let (mut matched, mut diverged, mut expected_missing) = (0usize, 0usize, 0usize);
        let (mut actual_missing, mut neither, mut duplicates) = (0usize, 0usize, 0usize);
        let mut invalid = 0usize;
        let mut delta_sum: i128 = 0;
        // (sanitized id, category, expected, actual) per divergence.
        let mut expected_divergences: BTreeMap<(String, String, String, String), usize> =
            BTreeMap::new();
        // Distinct raw ids per sanitized id: a collision makes
        // every colliding record invalid (ledger ids would merge).
        let mut first_raw_by_sanitized: BTreeMap<std::borrow::Cow<'_, str>, &str> = BTreeMap::new();
        let mut collided_sanitized: BTreeSet<std::borrow::Cow<'_, str>> = BTreeSet::new();
        for outcome in &self.outcomes {
            let sanitized = sanitize_token_cow(&outcome.id);
            match first_raw_by_sanitized.get(&sanitized) {
                Some(first) if *first != outcome.id.as_str() => {
                    collided_sanitized.insert(sanitized);
                }
                Some(_) => {}
                None => {
                    first_raw_by_sanitized.insert(sanitized, outcome.id.as_str());
                }
            }
        }
        for outcome in &self.outcomes {
            let label_invalid =
                cu_label_invalid(&outcome.id, outcome.actual_cu, &outcome.actual_model)
                    || collided_sanitized.contains(&sanitize_token_cow(&outcome.id));
            let shape_ok = match outcome.status {
                CuRecordStatus::Matched => {
                    matched += 1;
                    !label_invalid
                        && matches!((outcome.expected_cu, outcome.actual_cu, outcome.delta),
                        (Some(e), Some(a), Some(d)) if e == a && d == 0)
                }
                CuRecordStatus::Diverged => {
                    diverged += 1;
                    match (outcome.expected_cu, outcome.actual_cu, outcome.delta) {
                        (Some(e), Some(a), Some(d))
                            if e != a && d == i128::from(a) - i128::from(e) =>
                        {
                            if label_invalid {
                                false
                            } else {
                                *expected_divergences
                                    .entry((
                                        sanitize_token(&outcome.id),
                                        outcome
                                            .category
                                            .map(|c| c.token())
                                            .unwrap_or("-")
                                            .to_string(),
                                        e.to_string(),
                                        a.to_string(),
                                    ))
                                    .or_insert(0) += 1;
                                true
                            }
                        }
                        _ => false,
                    }
                }
                CuRecordStatus::ExpectedNotRecorded => {
                    expected_missing += 1;
                    !label_invalid
                        && outcome.expected_cu.is_none()
                        && outcome.actual_cu.is_some()
                        && outcome.delta.is_none()
                }
                CuRecordStatus::ActualNotModelled => {
                    actual_missing += 1;
                    !label_invalid
                        && outcome.expected_cu.is_some()
                        && outcome.actual_cu.is_none()
                        && outcome.delta.is_none()
                }
                CuRecordStatus::NeitherRecorded => {
                    neither += 1;
                    !label_invalid
                        && outcome.expected_cu.is_none()
                        && outcome.actual_cu.is_none()
                        && outcome.delta.is_none()
                }
                CuRecordStatus::DuplicateRecord => {
                    duplicates += 1;
                    outcome.delta.is_none()
                }
                CuRecordStatus::InvalidRecord => {
                    invalid += 1;
                    label_invalid && outcome.delta.is_none()
                }
            };
            if !shape_ok {
                return false;
            }
            if let Some(delta) = outcome.delta {
                match delta_sum.checked_add(delta) {
                    Some(sum) => delta_sum = sum,
                    None => return false,
                }
            }
        }
        if matched != self.matched
            || diverged != self.diverged
            || expected_missing != self.expected_not_recorded
            || actual_missing != self.actual_not_modelled
            || neither != self.neither_recorded
            || duplicates != self.duplicate_records
            || invalid != self.invalid_records
            || delta_sum != self.total_delta
        {
            return false;
        }
        for divergence in &self.divergences {
            if divergence.kind != AgaveDivergenceKind::ComputeUnitMismatch {
                return false;
            }
            let key = (
                divergence.vector_id.clone(),
                divergence
                    .category
                    .map(|c| c.token())
                    .unwrap_or("-")
                    .to_string(),
                divergence.expected.clone(),
                divergence.actual.clone(),
            );
            match expected_divergences.get_mut(&key) {
                Some(count) if *count > 0 => *count -= 1,
                _ => return false,
            }
        }
        expected_divergences.values().all(|count| *count == 0)
    }

    pub fn render(&self) -> String {
        let integrity_ok = self.integrity_ok();
        let consistent = self.is_consistent_with_integrity(integrity_ok);
        let blocker = !consistent
            || self.compared == 0
            || self.diverged > 0
            || self.not_compared > 0
            || self.duplicate_records > 0
            || self.truncated;
        let mut out = format!(
            "cu-differential total={} processed={} dropped-over-cap={} truncated={} compared={} matched={} diverged={} not-compared={} \
             expected-not-recorded={} actual-not-modelled={} neither-recorded={} invalid-records={} \
             duplicate-records={} total-delta={} integrity={} consistent={} blocker={}\n",
            self.total,
            self.processed,
            self.dropped_over_cap,
            self.truncated,
            self.compared,
            self.matched,
            self.diverged,
            self.not_compared,
            self.expected_not_recorded,
            self.actual_not_modelled,
            self.neither_recorded,
            self.invalid_records,
            self.duplicate_records,
            self.total_delta,
            if integrity_ok { "ok" } else { "mismatch" },
            consistent,
            blocker
        );
        for outcome in &self.outcomes {
            out.push_str(&outcome.to_log_line());
            out.push('\n');
        }
        out
    }
}

/// Compare CU records exactly. Duplicate ids are not compared
/// (neither value trusted), mirroring duplicate candidates.
pub const MAX_CU_RECORDS: usize = 100_000;

pub fn compare_cu_records(records: &[CuRecord]) -> CuDiffReport {
    let total = records.len();
    let truncated = total > MAX_CU_RECORDS;
    let records = &records[..total.min(MAX_CU_RECORDS)];
    let mut id_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut first_raw_by_sanitized: BTreeMap<std::borrow::Cow<'_, str>, &str> = BTreeMap::new();
    let mut collided_sanitized: BTreeSet<std::borrow::Cow<'_, str>> = BTreeSet::new();
    for record in records {
        let count = id_counts.entry(record.id.as_str()).or_insert(0);
        *count = count.saturating_add(1);
        let sanitized = sanitize_token_cow(&record.id);
        match first_raw_by_sanitized.get(&sanitized) {
            Some(first) if *first != record.id.as_str() => {
                collided_sanitized.insert(sanitized);
            }
            Some(_) => {}
            None => {
                first_raw_by_sanitized.insert(sanitized, record.id.as_str());
            }
        }
    }
    let mut report = CuDiffReport {
        truncated,
        total,
        processed: records.len(),
        dropped_over_cap: total - records.len(),
        compared: 0,
        matched: 0,
        diverged: 0,
        not_compared: 0,
        expected_not_recorded: 0,
        actual_not_modelled: 0,
        neither_recorded: 0,
        invalid_records: 0,
        duplicate_records: 0,
        total_delta: 0,
        outcomes: Vec::new(),
        divergences: Vec::new(),
        integrity_hex: String::new(),
    };
    for record in records {
        let sanitized_collision = collided_sanitized.contains(&sanitize_token_cow(&record.id));
        let (status, delta) = if id_counts[record.id.as_str()] > 1 {
            report.duplicate_records = report.duplicate_records.saturating_add(1);
            (CuRecordStatus::DuplicateRecord, None)
        } else if cu_record_invalid(record) || sanitized_collision {
            // Forged/contradictory model label, unusable identity,
            // or an id that would merge with another in the
            // ledger: not compared, never matched.
            report.not_compared = report.not_compared.saturating_add(1);
            report.invalid_records = report.invalid_records.saturating_add(1);
            (CuRecordStatus::InvalidRecord, None)
        } else {
            match (record.expected_cu, record.actual_cu) {
                (Some(expected), Some(actual)) => {
                    report.compared = report.compared.saturating_add(1);
                    let delta = i128::from(actual) - i128::from(expected);
                    report.total_delta = report.total_delta.saturating_add(delta);
                    if actual == expected {
                        report.matched = report.matched.saturating_add(1);
                        (CuRecordStatus::Matched, Some(delta))
                    } else {
                        report.diverged = report.diverged.saturating_add(1);
                        report.divergences.push(AgaveDivergence {
                            kind: AgaveDivergenceKind::ComputeUnitMismatch,
                            // Sanitized at creation, as extra
                            // candidates: log round-trip exact.
                            vector_id: sanitize_token(&record.id),
                            category: record.category,
                            expected: expected.to_string(),
                            actual: actual.to_string(),
                        });
                        (CuRecordStatus::Diverged, Some(delta))
                    }
                }
                (None, Some(_)) => {
                    report.not_compared = report.not_compared.saturating_add(1);
                    report.expected_not_recorded = report.expected_not_recorded.saturating_add(1);
                    (CuRecordStatus::ExpectedNotRecorded, None)
                }
                (Some(_), None) => {
                    report.not_compared = report.not_compared.saturating_add(1);
                    report.actual_not_modelled = report.actual_not_modelled.saturating_add(1);
                    (CuRecordStatus::ActualNotModelled, None)
                }
                (None, None) => {
                    report.not_compared = report.not_compared.saturating_add(1);
                    report.neither_recorded = report.neither_recorded.saturating_add(1);
                    (CuRecordStatus::NeitherRecorded, None)
                }
            }
        };
        report.outcomes.push(CuRecordOutcome {
            id: record.id.clone(),
            category: record.category,
            status,
            expected_cu: record.expected_cu,
            actual_cu: record.actual_cu,
            delta,
            actual_model: record.actual_model.clone(),
        });
    }
    report.integrity_hex = report.compute_integrity_hex();
    report
}

/// Compare candidate outcomes against a reference bundle, vector by
/// vector. Candidates are matched by id; order does not matter.
/// Missing, extra, and duplicate candidates are ledger entries,
/// never silently ignored. A hand-built bundle over
/// [`MAX_VECTORS`] is processed only up to the cap: the remainder
/// counts not-compared (candidates naming it are extra), so work
/// and accounting stay bounded and exact at any input scale.
/// Duplicate vector ids: only the first occurrence can compare;
/// later occurrences count not-compared, so one candidate is
/// never counted twice.
pub fn compare_candidates(
    bundle: &AgaveReferenceBundle,
    candidates: &[CandidateOutcome],
) -> AgaveDiffReport {
    let candidates_total = candidates.len();
    let candidates = &candidates[..candidates_total.min(MAX_CANDIDATES)];
    let mut accounting = AgreementAccounting {
        total: bundle.vectors.len(),
        candidates_total,
        candidates_processed: candidates.len(),
        candidates_over_cap: candidates_total - candidates.len(),
        ..AgreementAccounting::default()
    };
    let mut divergences: Vec<AgaveDivergence> = Vec::new();
    if accounting.candidates_over_cap > 0 {
        divergences.push(AgaveDivergence {
            kind: AgaveDivergenceKind::CandidateOverflow,
            vector_id: sanitize_token(&bundle.name),
            category: None,
            expected: format!("at-most-{MAX_CANDIDATES}-candidates"),
            actual: format!("{}-over-cap", accounting.candidates_over_cap),
        });
    }
    if validate_bundle(bundle).is_err() {
        divergences.push(AgaveDivergence {
            kind: AgaveDivergenceKind::InvalidBundle,
            vector_id: sanitize_token(&bundle.name),
            category: None,
            expected: "valid-bundle".to_string(),
            actual: "invalid-bundle".to_string(),
        });
    }

    let processed_vectors = &bundle.vectors[..bundle.vectors.len().min(MAX_VECTORS)];
    accounting.not_compared += bundle.vectors.len() - processed_vectors.len();
    let reference_ids: BTreeSet<&str> = processed_vectors.iter().map(|v| v.id.as_str()).collect();
    // Category lookup built once: per-duplicate linear scans made
    // comparison quadratic at bundle scale.
    let category_by_id: BTreeMap<&str, VectorCategory> = processed_vectors
        .iter()
        .map(|v| (v.id.as_str(), v.category))
        .collect();
    let mut by_id: BTreeMap<&str, Vec<&CandidateOutcome>> = BTreeMap::new();
    for candidate in candidates {
        by_id
            .entry(candidate.id.as_str())
            .or_default()
            .push(candidate);
    }
    for (id, group) in &by_id {
        if !reference_ids.contains(id) {
            accounting.extra_candidates += group.len();
            for candidate in group {
                divergences.push(AgaveDivergence {
                    kind: AgaveDivergenceKind::ExtraCandidate,
                    // Sanitized at creation: a hostile candidate id
                    // cannot inject log lines or break round-trip.
                    vector_id: sanitize_token(id),
                    category: None,
                    expected: "no-such-vector".to_string(),
                    actual: candidate.decision.token().to_string(),
                });
            }
        } else if group.len() > 1 {
            accounting.duplicate_candidates += 1;
            accounting.duplicate_candidate_records += group.len();
            divergences.push(AgaveDivergence {
                kind: AgaveDivergenceKind::DuplicateCandidate,
                vector_id: (*id).to_string(),
                category: category_by_id.get(id).copied(),
                expected: "one-candidate".to_string(),
                actual: format!("{}-candidates", group.len()),
            });
        }
    }

    let mut seen_vector_ids: BTreeSet<&str> = BTreeSet::new();
    for vector in processed_vectors {
        if !seen_vector_ids.insert(vector.id.as_str()) {
            // Duplicate vector id (invalid bundle): not compared
            // again, or one candidate would count per duplicate.
            accounting.not_compared += 1;
            continue;
        }
        let group = by_id.get(vector.id.as_str());
        let candidate = match group {
            Some(group) if group.len() == 1 => group[0],
            Some(_) => {
                // Duplicate: already a ledger entry; the vector is
                // not compared because neither answer is trusted.
                accounting.not_compared += 1;
                continue;
            }
            None => {
                accounting.not_compared += 1;
                divergences.push(AgaveDivergence {
                    kind: AgaveDivergenceKind::MissingCandidate,
                    vector_id: vector.id.clone(),
                    category: Some(vector.category),
                    expected: vector.expected.token().to_string(),
                    actual: "missing".to_string(),
                });
                continue;
            }
        };

        accounting.compared += 1;
        match (vector.expected, candidate.decision) {
            (Decision::Accept, Decision::Accept) => {
                accounting.agreed += 1;
                accounting.accept_agreed += 1;
                match (&vector.expected_output_hex, &candidate.output_hex) {
                    (Some(expected), Some(actual)) => {
                        if !valid_hex(actual, true) {
                            accounting.output_compared += 1;
                            accounting.output_diverged += 1;
                            divergences.push(AgaveDivergence {
                                kind: AgaveDivergenceKind::InvalidCandidateOutput,
                                vector_id: vector.id.clone(),
                                category: Some(vector.category),
                                expected: "lowercase-hex".to_string(),
                                actual: "invalid-hex".to_string(),
                            });
                        } else if !valid_hex(expected, true) {
                            accounting.output_compared += 1;
                            accounting.output_diverged += 1;
                            divergences.push(AgaveDivergence {
                                kind: AgaveDivergenceKind::OutputMismatch,
                                vector_id: vector.id.clone(),
                                category: Some(vector.category),
                                expected: "invalid-reference-hex".to_string(),
                                actual: if actual.is_empty() {
                                    "empty".to_string()
                                } else {
                                    actual.clone()
                                },
                            });
                        } else if expected == actual {
                            accounting.output_compared += 1;
                            accounting.output_matched += 1;
                        } else {
                            accounting.output_compared += 1;
                            accounting.output_diverged += 1;
                            divergences.push(AgaveDivergence {
                                kind: AgaveDivergenceKind::OutputMismatch,
                                vector_id: vector.id.clone(),
                                category: Some(vector.category),
                                expected: if expected.is_empty() {
                                    "empty".to_string()
                                } else {
                                    expected.clone()
                                },
                                actual: if actual.is_empty() {
                                    "empty".to_string()
                                } else {
                                    actual.clone()
                                },
                            });
                        }
                    }
                    (None, Some(actual)) if !valid_hex(actual, true) => {
                        // Invalid output diverges even unpinned.
                        accounting.output_compared += 1;
                        accounting.output_diverged += 1;
                        divergences.push(AgaveDivergence {
                            kind: AgaveDivergenceKind::InvalidCandidateOutput,
                            vector_id: vector.id.clone(),
                            category: Some(vector.category),
                            expected: "lowercase-hex".to_string(),
                            actual: "invalid-hex".to_string(),
                        });
                    }
                    (None, _) => {
                        accounting.output_not_compared += 1;
                        accounting.output_unpinned += 1;
                    }
                    (Some(_), None) => {
                        accounting.output_not_compared += 1;
                        accounting.output_unproduced += 1;
                    }
                }
            }
            (Decision::Reject, Decision::Reject) => {
                accounting.agreed += 1;
                accounting.reject_agreed += 1;
                // Output on a reject is a divergence, and
                // it was examined: output_compared must include it
                // or matched+diverged would not reconcile.
                if candidate.output_hex.is_some() {
                    accounting.output_compared += 1;
                    accounting.output_diverged += 1;
                    divergences.push(AgaveDivergence {
                        kind: AgaveDivergenceKind::InvalidCandidateOutput,
                        vector_id: vector.id.clone(),
                        category: Some(vector.category),
                        expected: "no-output-on-reject".to_string(),
                        actual: "output-on-reject".to_string(),
                    });
                }
            }
            (Decision::Reject, Decision::Accept) => {
                accounting.diverged += 1;
                accounting.false_accepts += 1;
                if candidate
                    .output_hex
                    .as_deref()
                    .is_some_and(|out| !valid_hex(out, true))
                {
                    accounting.output_compared += 1;
                    accounting.output_diverged += 1;
                    divergences.push(AgaveDivergence {
                        kind: AgaveDivergenceKind::InvalidCandidateOutput,
                        vector_id: vector.id.clone(),
                        category: Some(vector.category),
                        expected: "lowercase-hex".to_string(),
                        actual: "invalid-hex".to_string(),
                    });
                }
                divergences.push(AgaveDivergence {
                    kind: AgaveDivergenceKind::FalseAccept,
                    vector_id: vector.id.clone(),
                    category: Some(vector.category),
                    expected: "reject".to_string(),
                    actual: "accept".to_string(),
                });
            }
            (Decision::Accept, Decision::Reject) => {
                accounting.diverged += 1;
                accounting.false_rejects += 1;
                // A reject carrying output is malformed whatever
                // the reference decided; classify it, do not drop
                // it silently (mirrors the reject-agree arm).
                if candidate.output_hex.is_some() {
                    accounting.output_compared += 1;
                    accounting.output_diverged += 1;
                    divergences.push(AgaveDivergence {
                        kind: AgaveDivergenceKind::InvalidCandidateOutput,
                        vector_id: vector.id.clone(),
                        category: Some(vector.category),
                        expected: "no-output-on-reject".to_string(),
                        actual: "output-on-reject".to_string(),
                    });
                }
                divergences.push(AgaveDivergence {
                    kind: AgaveDivergenceKind::FalseReject,
                    vector_id: vector.id.clone(),
                    category: Some(vector.category),
                    expected: "accept".to_string(),
                    actual: "reject".to_string(),
                });
            }
        }
    }

    // Deterministic ledger order regardless of candidate order:
    // by vector id, then kind token. (Reference order is preserved
    // in accounting; the ledger is a log, sorted for diffability.)
    divergences.sort_by(|a, b| {
        a.vector_id
            .cmp(&b.vector_id)
            .then_with(|| a.kind.token().cmp(b.kind.token()))
            .then_with(|| {
                a.category
                    .map(|c| c.token())
                    .cmp(&b.category.map(|c| c.token()))
            })
            .then_with(|| a.expected.cmp(&b.expected))
            .then_with(|| a.actual.cmp(&b.actual))
    });

    let hard_divergence = divergences
        .iter()
        .any(|d| d.kind != AgaveDivergenceKind::MissingCandidate);
    let verdict = if hard_divergence {
        AgaveVerdict::Diverged
    } else if accounting.not_compared > 0 {
        AgaveVerdict::Incomplete
    } else {
        AgaveVerdict::AgreedComparedVectors
    };

    // Fingerprint without serializing an over-cap hand-built
    // bundle whole: processed prefix plus exact total count.
    let bundle_fingerprint_hex = if bundle.vectors.len() <= MAX_VECTORS {
        bundle.fingerprint_hex()
    } else {
        let prefix = AgaveReferenceBundle {
            name: bundle.name.clone(),
            input_fingerprint_hex: bundle.input_fingerprint_hex.clone(),
            provenance: bundle.provenance.clone(),
            vectors: processed_vectors.to_vec(),
        };
        to_hex(&hash_domain(
            b"shc-agave-reference-bundle-over-cap-v1",
            &[
                prefix.fingerprint_hex().as_bytes(),
                bundle.vectors.len().to_string().as_bytes(),
            ],
        ))
    };
    let mut report = AgaveDiffReport {
        bundle_name: bundle.name.clone(),
        bundle_fingerprint_hex,
        provenance: bundle.provenance.clone(),
        verdict,
        accounting,
        divergences,
        integrity_hex: String::new(),
    };
    report.integrity_hex = report.compute_integrity_hex();
    report
}
