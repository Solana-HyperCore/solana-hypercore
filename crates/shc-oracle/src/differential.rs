//! External-oracle differential harness: ingest reference-client expected
//! outcomes, compare Hypercore against them field by field, and account
//! for every divergence as a blocker.
//!
//! # In simple words
//!
//! A reference expectation is a saved answer sheet produced *outside*
//! Hypercore: for each transaction, did it succeed, what fee was charged,
//! what error occurred, and what final balances resulted. This module
//! reads that answer sheet (format `hypercore-reference 1`, documented in
//! `docs/ARCHITECTURE.md`), runs the same bundle inputs through Hypercore, and
//! compares success, fee, error, final balances, and — only when the
//! reference can actually produce one — the state root.
//!
//! Example: a public RPC `simulateTransaction` call for a 1,000-lamport
//! system transfer returned `err: null`, `fee: 5000`, and pre/post
//! balances. An adapter records those fields as a reference expectation;
//! this harness then checks Hypercore produces the same success, fee,
//! and final balances on the same starting balances. Any differing field
//! is a divergence, every divergence is a blocker, and the divergence
//! log names each one. A field the reference cannot supply (for an
//! external client, the Hypercore state root) is counted
//! *not compared* — never silently treated as matched.
//!
//! # Honest scope
//!
//! Matching one reference expectation proves agreement on the compared
//! fields of that one input. It does not prove equivalence with Agave,
//! Firedancer, or any other client in general, and
//! [`DifferentialReport::equivalence_blockers`] always says why not.
//! Synthetic and hand-computed references prove the harness itself; only
//! `agave-local`, `public-rpc-simulated`, `public-rpc-recorded`, and
//! `other-external` sources are external evidence, and even a public RPC
//! endpoint reporting a `solana-core` version does not prove which
//! client implementation or operator produced the answer.
//!
//! This module performs no network access and links no external client.
//! Adapters (a local Agave harness, an RPC exporter) run elsewhere and
//! hand this module a reference file or [`RecordedOutcome`] values.
//!
//! Reports carry an integrity seal (`integrity_hex`, computed by
//! [`compare_reference`] over every report field: provenance label,
//! verdict, accounting, divergences, outcomes including compute
//! units, final balances, and the state root). Mutating a report
//! after comparison — upgrading a synthetic label to `agave-local`,
//! clearing divergences, or rewriting balances/root — breaks the
//! seal, and `is_blocker`, `is_external_evidence`, renders, and
//! divergence-log ingestion all fail closed on a mismatch, exactly
//! as the Agave/CU reports in [`crate::agave_diff`] do. The seal is
//! tamper-*evidence*, not authenticity: it is not a signature, and
//! a wholly fabricated reference with a well-shaped provenance
//! claim is still only a claim.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use shc_core::exec::Engine;
use shc_core::hash::{Sha256, hash_domain, to_hex};
use shc_core::state::State;
use shc_core::types::{AccountId, TxError, TxOutcome};

use crate::block_bundle::{BlockBundle, parse_block_bundle};
use crate::block_replay::{DivergenceField, ReplayOptions, RootComparison, replay_block};
use crate::fixture::{FixtureBundle, bundle_state};

/// Maximum number of lines accepted in one reference file.
const MAX_LINES: usize = 100_000;
/// Maximum length of one line, in bytes.
const MAX_LINE_BYTES: usize = 1_024;
/// Maximum number of reference transactions.
const MAX_TXS: usize = 10_000;
/// Maximum number of reference final balances.
const MAX_BALANCES: usize = 10_000;

/// Where a reference expectation came from. Provenance is mandatory in
/// the file format so a synthetic answer sheet can never be mistaken
/// for external-client evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKind {
    /// Generated locally from Hypercore's own expectations or run.
    /// Proves the harness, never external agreement.
    Synthetic,
    /// Computed by hand from the bundle semantics.
    HandComputed,
    /// A public RPC `simulateTransaction` response (read-only, state
    /// not pinned; see `docs/ARCHITECTURE.md` for the exact caveats).
    PublicRpcSimulated,
    /// Recorded outcomes of transactions that already executed on a
    /// cluster (for example RPC `getTransaction` metadata).
    PublicRpcRecorded,
    /// A locally run Agave validator or bank-level harness.
    AgaveLocal,
    /// Any other external client, named in the client token.
    OtherExternal,
}

impl SourceKind {
    /// Canonical file-format token.
    pub fn token(self) -> &'static str {
        match self {
            SourceKind::Synthetic => "synthetic",
            SourceKind::HandComputed => "hand-computed",
            SourceKind::PublicRpcSimulated => "public-rpc-simulated",
            SourceKind::PublicRpcRecorded => "public-rpc-recorded",
            SourceKind::AgaveLocal => "agave-local",
            SourceKind::OtherExternal => "other-external",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "synthetic" => SourceKind::Synthetic,
            "hand-computed" => SourceKind::HandComputed,
            "public-rpc-simulated" => SourceKind::PublicRpcSimulated,
            "public-rpc-recorded" => SourceKind::PublicRpcRecorded,
            "agave-local" => SourceKind::AgaveLocal,
            "other-external" => SourceKind::OtherExternal,
            _ => return None,
        })
    }

    /// True when the answer sheet came from outside Hypercore.
    pub fn is_external(self) -> bool {
        matches!(
            self,
            SourceKind::PublicRpcSimulated
                | SourceKind::PublicRpcRecorded
                | SourceKind::AgaveLocal
                | SourceKind::OtherExternal
        )
    }
}

/// Provenance of a reference expectation: source kind, client token
/// (for example `solana-core-4.5.0` or `agave-2.1.0`), cluster token,
/// optional slot the answer was observed at, and a detail token for
/// adapter conditions that affect interpretation (for example
/// `sigverify-false-replace-blockhash`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub source: SourceKind,
    pub client: String,
    pub cluster: String,
    pub slot: Option<u64>,
    pub detail: String,
}

/// Error kind mirroring [`TxError`] variants, without parameters.
/// `invalid-nonce` parameters travel separately in [`ExpectedError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    Duplicate,
    UnknownFeePayer,
    InvalidNonce,
    InsufficientForFee,
    InsufficientFunds,
    Overflow,
    UnknownAccount,
    ZeroAmount,
    SelfTransfer,
    InvalidOwner,
}

impl ErrorKind {
    /// Canonical file-format token.
    pub fn token(self) -> &'static str {
        match self {
            ErrorKind::Duplicate => "duplicate",
            ErrorKind::UnknownFeePayer => "unknown-fee-payer",
            ErrorKind::InvalidNonce => "invalid-nonce",
            ErrorKind::InsufficientForFee => "insufficient-for-fee",
            ErrorKind::InsufficientFunds => "insufficient-funds",
            ErrorKind::Overflow => "overflow",
            ErrorKind::UnknownAccount => "unknown-account",
            ErrorKind::ZeroAmount => "zero-amount",
            ErrorKind::SelfTransfer => "self-transfer",
            ErrorKind::InvalidOwner => "invalid-owner",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "duplicate" => ErrorKind::Duplicate,
            "unknown-fee-payer" => ErrorKind::UnknownFeePayer,
            "invalid-nonce" => ErrorKind::InvalidNonce,
            "insufficient-for-fee" => ErrorKind::InsufficientForFee,
            "insufficient-funds" => ErrorKind::InsufficientFunds,
            "overflow" => ErrorKind::Overflow,
            "unknown-account" => ErrorKind::UnknownAccount,
            "zero-amount" => ErrorKind::ZeroAmount,
            "self-transfer" => ErrorKind::SelfTransfer,
            "invalid-owner" => ErrorKind::InvalidOwner,
            _ => return None,
        })
    }

    /// The kind of an actual engine error.
    pub fn of(error: TxError) -> Self {
        match error {
            TxError::Duplicate => ErrorKind::Duplicate,
            TxError::UnknownFeePayer => ErrorKind::UnknownFeePayer,
            TxError::InvalidNonce { .. } => ErrorKind::InvalidNonce,
            TxError::InsufficientForFee => ErrorKind::InsufficientForFee,
            TxError::InsufficientFunds => ErrorKind::InsufficientFunds,
            TxError::Overflow => ErrorKind::Overflow,
            TxError::UnknownAccount => ErrorKind::UnknownAccount,
            TxError::ZeroAmount => ErrorKind::ZeroAmount,
            TxError::SelfTransfer => ErrorKind::SelfTransfer,
            TxError::InvalidOwner => ErrorKind::InvalidOwner,
        }
    }
}

/// The error a reference expects for one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedError {
    /// The transaction succeeded; no error.
    None,
    /// The transaction failed, but the adapter could not or did not
    /// map the failure to a kind. Counted not-compared.
    Any,
    /// An exact kind. The optional pair is `(expected, got)` and is
    /// only meaningful for `invalid-nonce`; when present both numbers
    /// must match too.
    Exact(ErrorKind, Option<(u64, u64)>),
    /// The external client reported an error the adapter has no
    /// mapping for (token kept verbatim, for example
    /// `instruction-error-custom-1`). This is a divergence-class
    /// blocker: the mapping gap must be resolved, not papered over.
    Unmapped(String),
}

impl ExpectedError {
    fn token(&self) -> String {
        match self {
            ExpectedError::None => "none".to_string(),
            ExpectedError::Any => "any-error".to_string(),
            ExpectedError::Exact(kind, None) => kind.token().to_string(),
            ExpectedError::Exact(kind, Some((expected, got))) => {
                format!("{}/{expected}/{got}", kind.token())
            }
            ExpectedError::Unmapped(token) => format!("unmapped:{token}"),
        }
    }

    fn parse(token: &str, line: usize) -> Result<Self, String> {
        match token {
            "none" => return Ok(ExpectedError::None),
            "any-error" => return Ok(ExpectedError::Any),
            _ => {}
        }
        if let Some(rest) = token.strip_prefix("unmapped:") {
            if !valid_token(rest) {
                return Err(err(
                    line,
                    format!(
                        "unmapped error token must be 1-64 chars of [A-Za-z0-9._-], got '{rest}'"
                    ),
                ));
            }
            return Ok(ExpectedError::Unmapped(rest.to_string()));
        }
        let mut parts = token.split('/');
        let kind_token = parts.next().unwrap_or_default();
        let kind = ErrorKind::from_token(kind_token).ok_or_else(|| {
            err(
                line,
                format!("unknown expected error '{token}' (use none, any-error, a known kind, or unmapped:<token>)"),
            )
        })?;
        let params: Vec<&str> = parts.collect();
        match params.as_slice() {
            [] => Ok(ExpectedError::Exact(kind, None)),
            [expected, got] if kind == ErrorKind::InvalidNonce => Ok(ExpectedError::Exact(
                kind,
                Some((
                    parse_u64(expected, line, "invalid-nonce expected")?,
                    parse_u64(got, line, "invalid-nonce got")?,
                )),
            )),
            _ => Err(err(
                line,
                format!("error '{token}': only invalid-nonce takes /<expected>/<got> parameters"),
            )),
        }
    }
}

/// Expected outcome of one transaction, in bundle index order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceTx {
    pub index: usize,
    pub success: bool,
    pub fee_charged: u64,
    pub error: ExpectedError,
}

/// Expected final balance of one account. `Absent` is distinct from a
/// present zero balance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedBalance {
    Lamports(u64),
    Absent,
}

impl ExpectedBalance {
    fn token(self) -> String {
        match self {
            ExpectedBalance::Lamports(lamports) => lamports.to_string(),
            ExpectedBalance::Absent => "absent".to_string(),
        }
    }
}

/// Expected final state root. External clients do not produce
/// Hypercore's root definition, so an honest external reference says
/// `NotComparable`; only a reference that genuinely computed the
/// Hypercore root may pin `Hex`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedRoot {
    Hex(String),
    NotComparable,
}

/// One complete reference expectation, bound to one bundle input by
/// name and by [`bundle_input_fingerprint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceExpectation {
    pub bundle_name: String,
    pub input_fingerprint_hex: String,
    pub provenance: Provenance,
    pub txs: Vec<ReferenceTx>,
    /// Final balances in strictly increasing account-id order.
    pub balances: Vec<(AccountId, ExpectedBalance)>,
    pub root: ExpectedRoot,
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

fn valid_hex32(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_zero_hex32(token: &str) -> bool {
    token.bytes().all(|b| b == b'0')
}

/// Single-line token sanitization for renders/logs/serialization:
/// a hand-built field value can never inject a directive or a
/// forged render line. Valid format tokens are unchanged (`/` is
/// kept for `invalid-nonce/<expected>/<got>` error tokens).
fn sanitize_token(value: &str) -> String {
    let mut out: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '+' | '/') {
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

/// Provenance re-validation, shared by the parser, recorded-outcome
/// ingestion, comparison, and report classification so they can
/// never disagree: a hand-built reference cannot claim external
/// evidence with a label the parser would reject (synthetic data
/// under an external source, an `agave-local` claim naming no
/// Agave client, or non-token label fields).
pub fn validate_provenance(p: &Provenance) -> Result<(), String> {
    if !valid_token(&p.client) || !valid_token(&p.cluster) || !valid_token(&p.detail) {
        return Err("provenance client/cluster/detail must be canonical tokens".to_string());
    }
    if p.source == SourceKind::Synthetic && !p.client.starts_with("synthetic") {
        return Err(
            "source synthetic requires a client token starting with 'synthetic'".to_string(),
        );
    }
    if p.source == SourceKind::AgaveLocal && !p.client.starts_with("agave") {
        return Err(
            "source agave-local requires a client token starting with 'agave' (name the version, e.g. agave-2.1.0)"
                .to_string(),
        );
    }
    if p.source.is_external() && p.client.starts_with("synthetic") {
        return Err(
            "external source with a synthetic client token is a contradictory label".to_string(),
        );
    }
    Ok(())
}

/// Re-validation of a (possibly hand-built) reference against the
/// parser's structural rules. Comparison records an
/// `invalid-report` divergence for a reference that fails this,
/// so bypassing the parser cannot produce a clean matched report.
pub fn validate_reference(reference: &ReferenceExpectation) -> Result<(), String> {
    if !valid_name(&reference.bundle_name) {
        return Err("bundle name is not a valid token".to_string());
    }
    if !valid_hex32(&reference.input_fingerprint_hex)
        || is_zero_hex32(&reference.input_fingerprint_hex)
    {
        return Err("input fingerprint is not nonzero 64-char lowercase hex".to_string());
    }
    validate_provenance(&reference.provenance)?;
    if reference.txs.len() > MAX_TXS {
        return Err("reference transaction count out of range".to_string());
    }
    for (position, tx) in reference.txs.iter().enumerate() {
        if tx.index != position {
            return Err(format!("tx index {} out of order at {position}", tx.index));
        }
        if tx.success && tx.error != ExpectedError::None {
            return Err(format!("tx {position}: success with a non-none error"));
        }
        if !tx.success && tx.error == ExpectedError::None {
            return Err(format!("tx {position}: failure with error none"));
        }
        match &tx.error {
            ExpectedError::Unmapped(token) if !valid_token(token) => {
                return Err(format!("tx {position}: unmapped error token invalid"));
            }
            ExpectedError::Exact(kind, Some(_)) if *kind != ErrorKind::InvalidNonce => {
                return Err(format!(
                    "tx {position}: only invalid-nonce takes error parameters"
                ));
            }
            _ => {}
        }
    }
    if reference.balances.len() > MAX_BALANCES {
        return Err("reference balance count out of range".to_string());
    }
    for pair in reference.balances.windows(2) {
        if pair[1].0 <= pair[0].0 {
            return Err(
                "balance accounts must be strictly increasing (sorted, no duplicates)".to_string(),
            );
        }
    }
    if let ExpectedRoot::Hex(hex) = &reference.root
        && !valid_hex32(hex)
    {
        return Err("root is not 64-char lowercase hex".to_string());
    }
    Ok(())
}

fn parse_hex32(token: &str, line: usize, what: &str) -> Result<[u8; 32], String> {
    if token.len() != 64 {
        return Err(err(
            line,
            format!(
                "{what} must be exactly 64 lowercase hex characters, got {} characters",
                token.len()
            ),
        ));
    }
    let bytes = token.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_value(bytes[2 * i])
            .ok_or_else(|| err(line, format!("{what} must be lowercase hex, got '{token}'")))?;
        let lo = hex_value(bytes[2 * i + 1])
            .ok_or_else(|| err(line, format!("{what} must be lowercase hex, got '{token}'")))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn parse_u64(token: &str, line: usize, what: &str) -> Result<u64, String> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err(
            line,
            format!("{what} must be an unsigned decimal integer, got '{token}'"),
        ));
    }
    if token.len() > 1 && token.starts_with('0') {
        return Err(err(
            line,
            format!("{what} must not have leading zeros, got '{token}'"),
        ));
    }
    token
        .parse::<u64>()
        .map_err(|_| err(line, format!("{what} is out of range for u64: '{token}'")))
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

/// Fingerprint of a bundle's *inputs only* (name, initial accounts,
/// transactions with transfers and declared accesses) — not its
/// hand-written expectations or root. A reference expectation carries
/// this fingerprint so it cannot be silently applied to different
/// inputs that happen to share a bundle name.
pub fn bundle_input_fingerprint(bundle: &FixtureBundle) -> String {
    let mut owned: Vec<Vec<u8>> = Vec::new();
    owned.push(bundle.name.as_bytes().to_vec());
    owned.push((bundle.accounts.len() as u64).to_le_bytes().to_vec());
    for account in &bundle.accounts {
        owned.push(account.id.to_vec());
        owned.push(account.lamports.to_le_bytes().to_vec());
        owned.push(account.nonce.to_le_bytes().to_vec());
    }
    owned.push((bundle.transactions.len() as u64).to_le_bytes().to_vec());
    for tx in &bundle.transactions {
        owned.push(tx.seq.to_le_bytes().to_vec());
        owned.push(tx.id.to_vec());
        owned.push(tx.fee_payer.to_vec());
        owned.push(tx.fee.to_le_bytes().to_vec());
        owned.push(tx.nonce.to_le_bytes().to_vec());
        owned.push(tx.recent_blockhash.to_vec());
        owned.push(tx.compute_units.to_le_bytes().to_vec());
        owned.push((tx.transfers.len() as u64).to_le_bytes().to_vec());
        for transfer in &tx.transfers {
            owned.push(transfer.from.to_vec());
            owned.push(transfer.to.to_vec());
            owned.push(transfer.lamports.to_le_bytes().to_vec());
        }
        owned.push((tx.read_accounts.len() as u64).to_le_bytes().to_vec());
        for id in &tx.read_accounts {
            owned.push(id.to_vec());
        }
        owned.push((tx.write_accounts.len() as u64).to_le_bytes().to_vec());
        for id in &tx.write_accounts {
            owned.push(id.to_vec());
        }
    }
    let parts: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    to_hex(&hash_domain(b"shc-reference-input-v1", &parts))
}

/// Parse a reference expectation in format `hypercore-reference 1`
/// (see `docs/ARCHITECTURE.md`). Strict and canonical like bundle format v1:
/// fixed directive order, exact arity, canonical numbers/hex/tokens,
/// transaction indices in order, balance accounts strictly increasing,
/// success/error consistency, and every error names its line.
pub fn parse_reference(text: &str) -> Result<ReferenceExpectation, String> {
    // Meaningful lines with 1-based numbers; blanks and full-line
    // comments are ignored, as in bundle format v1.
    let mut lines: Vec<(usize, Vec<&str>)> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        if line > MAX_LINES {
            return Err(err(line, format!("reference exceeds {MAX_LINES} lines")));
        }
        if raw.len() > MAX_LINE_BYTES {
            return Err(err(line, format!("line exceeds {MAX_LINE_BYTES} bytes")));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        lines.push((line, trimmed.split_whitespace().collect()));
    }
    let mut pos = 0usize;
    let mut next = |what: &str| -> Result<(usize, Vec<&str>), String> {
        let item = lines
            .get(pos)
            .cloned()
            .ok_or_else(|| format!("unexpected end of reference: expected {what}"))?;
        pos += 1;
        Ok(item)
    };

    let (line, tokens) = next("'hypercore-reference 1'")?;
    if tokens != ["hypercore-reference", "1"] {
        return Err(err(
            line,
            "first line must be exactly 'hypercore-reference 1'",
        ));
    }
    let (line, tokens) = next("'bundle <name>'")?;
    if tokens.first() != Some(&"bundle") {
        return Err(err(line, "second line must be 'bundle <bundle-name>'"));
    }
    expect_arity(&tokens, 2, line, "bundle")?;
    if !valid_name(tokens[1]) {
        return Err(err(
            line,
            format!(
                "bundle name must be 1-128 characters of [A-Za-z0-9_-], got '{}'",
                tokens[1]
            ),
        ));
    }
    let bundle_name = tokens[1].to_string();

    let (line, tokens) = next("'input-fingerprint <hex>'")?;
    if tokens.first() != Some(&"input-fingerprint") {
        return Err(err(line, "expected 'input-fingerprint <hex>'"));
    }
    expect_arity(&tokens, 2, line, "input-fingerprint")?;
    parse_hex32(tokens[1], line, "input fingerprint")?;
    if is_zero_hex32(tokens[1]) {
        return Err(err(
            line,
            "input-fingerprint is all zeros (placeholder, not a fingerprint)",
        ));
    }
    let input_fingerprint_hex = tokens[1].to_string();

    let (line, tokens) = next("'source <kind>'")?;
    if tokens.first() != Some(&"source") {
        return Err(err(line, "expected 'source <kind>'"));
    }
    expect_arity(&tokens, 2, line, "source")?;
    let source = SourceKind::from_token(tokens[1]).ok_or_else(|| {
        err(
            line,
            format!(
                "unknown source '{}' (synthetic, hand-computed, public-rpc-simulated, public-rpc-recorded, agave-local, other-external)",
                tokens[1]
            ),
        )
    })?;

    macro_rules! token_field {
        ($directive:expr) => {{
            let directive: &str = $directive;
            let (line, tokens) = next(&format!("'{directive} <token>'"))?;
            if tokens.first() != Some(&directive) {
                return Err(err(line, format!("expected '{directive} <token>'")));
            }
            expect_arity(&tokens, 2, line, directive)?;
            if !valid_token(tokens[1]) {
                return Err(err(
                    line,
                    format!(
                        "{directive} must be 1-64 chars of [A-Za-z0-9._-], got '{}'",
                        tokens[1]
                    ),
                ));
            }
            tokens[1].to_string()
        }};
    }
    let client = token_field!("client");
    let cluster = token_field!("cluster");

    let (line, tokens) = next("'slot <number|none>'")?;
    if tokens.first() != Some(&"slot") {
        return Err(err(line, "expected 'slot <number|none>'"));
    }
    expect_arity(&tokens, 2, line, "slot")?;
    let slot = if tokens[1] == "none" {
        None
    } else {
        Some(parse_u64(tokens[1], line, "slot")?)
    };
    let detail = token_field!("detail");

    // Synthetic references must not dress up as an external
    // client, and external labels must not contradict themselves.
    // Same validation hand-built references face in comparison.
    validate_provenance(&Provenance {
        source,
        client: client.clone(),
        cluster: cluster.clone(),
        slot,
        detail: detail.clone(),
    })
    .map_err(|reason| err(line, reason))?;

    let mut txs: Vec<ReferenceTx> = Vec::new();
    let mut balances: Vec<(AccountId, ExpectedBalance)> = Vec::new();
    let mut root: Option<ExpectedRoot> = None;
    let mut seen_balance = false;
    loop {
        let (line, tokens) = next("'tx', 'balance', 'root', or 'end'")?;
        match tokens[0] {
            "tx" => {
                if seen_balance || root.is_some() {
                    return Err(err(
                        line,
                        "'tx' lines must come before 'balance' and 'root'",
                    ));
                }
                expect_arity(&tokens, 5, line, "tx")?;
                if txs.len() >= MAX_TXS {
                    return Err(err(
                        line,
                        format!("reference exceeds {MAX_TXS} transactions"),
                    ));
                }
                let index = parse_u64(tokens[1], line, "tx index")?;
                if index != txs.len() as u64 {
                    return Err(err(
                        line,
                        format!("tx index must be {} (in order), got {index}", txs.len()),
                    ));
                }
                let success = match tokens[2] {
                    "true" => true,
                    "false" => false,
                    other => {
                        return Err(err(
                            line,
                            format!("tx success must be 'true' or 'false', got '{other}'"),
                        ));
                    }
                };
                let fee_charged = parse_u64(tokens[3], line, "tx fee")?;
                let error = ExpectedError::parse(tokens[4], line)?;
                if success && error != ExpectedError::None {
                    return Err(err(line, "successful tx must have error 'none'"));
                }
                if !success && error == ExpectedError::None {
                    return Err(err(line, "failed tx must name an error (or any-error)"));
                }
                txs.push(ReferenceTx {
                    index: index as usize,
                    success,
                    fee_charged,
                    error,
                });
            }
            "balance" => {
                if root.is_some() {
                    return Err(err(line, "'balance' lines must come before 'root'"));
                }
                expect_arity(&tokens, 3, line, "balance")?;
                if balances.len() >= MAX_BALANCES {
                    return Err(err(
                        line,
                        format!("reference exceeds {MAX_BALANCES} balances"),
                    ));
                }
                let id = parse_hex32(tokens[1], line, "balance account")?;
                if let Some((prev, _)) = balances.last()
                    && id <= *prev
                {
                    return Err(err(
                        line,
                        "balance accounts must be strictly increasing (sorted, no duplicates)",
                    ));
                }
                let balance = if tokens[2] == "absent" {
                    ExpectedBalance::Absent
                } else {
                    ExpectedBalance::Lamports(parse_u64(tokens[2], line, "balance lamports")?)
                };
                balances.push((id, balance));
                seen_balance = true;
            }
            "root" => {
                expect_arity(&tokens, 2, line, "root")?;
                if root.is_some() {
                    return Err(err(line, "duplicate 'root' line"));
                }
                root = Some(if tokens[1] == "not-comparable" {
                    ExpectedRoot::NotComparable
                } else {
                    parse_hex32(tokens[1], line, "root")?;
                    ExpectedRoot::Hex(tokens[1].to_string())
                });
            }
            "end" => {
                expect_arity(&tokens, 1, line, "end")?;
                if root.is_none() {
                    return Err(err(
                        line,
                        "missing 'root <hex|not-comparable>' line before 'end' (state it explicitly)",
                    ));
                }
                if pos != lines.len() {
                    let (extra_line, _) = lines[pos];
                    return Err(err(extra_line, "unexpected content after 'end'"));
                }
                break;
            }
            other => {
                return Err(err(line, format!("unknown directive '{other}'")));
            }
        }
    }

    Ok(ReferenceExpectation {
        bundle_name,
        input_fingerprint_hex,
        provenance: Provenance {
            source,
            client,
            cluster,
            slot,
            detail,
        },
        txs,
        balances,
        root: root.expect("root checked before end"),
    })
}

/// Serialize in canonical form; parsing it yields the same reference
/// and serializing again yields the identical text. Balances are
/// emitted sorted by account id.
pub fn serialize_reference(reference: &ReferenceExpectation) -> String {
    // Hand-built field values are sanitized to single tokens: a
    // newline in a label field cannot inject a directive (for
    // example a second `source agave-local` line) into the
    // canonical form. Valid references serialize unchanged.
    let mut out = String::new();
    out.push_str("hypercore-reference 1\n");
    out.push_str(&format!(
        "bundle {}\n",
        sanitize_token(&reference.bundle_name)
    ));
    out.push_str(&format!(
        "input-fingerprint {}\n",
        sanitize_token(&reference.input_fingerprint_hex)
    ));
    out.push_str(&format!("source {}\n", reference.provenance.source.token()));
    out.push_str(&format!(
        "client {}\n",
        sanitize_token(&reference.provenance.client)
    ));
    out.push_str(&format!(
        "cluster {}\n",
        sanitize_token(&reference.provenance.cluster)
    ));
    match reference.provenance.slot {
        Some(slot) => out.push_str(&format!("slot {slot}\n")),
        None => out.push_str("slot none\n"),
    }
    out.push_str(&format!(
        "detail {}\n",
        sanitize_token(&reference.provenance.detail)
    ));
    for tx in &reference.txs {
        out.push_str(&format!(
            "tx {} {} {} {}\n",
            tx.index,
            tx.success,
            tx.fee_charged,
            sanitize_token(&tx.error.token())
        ));
    }
    let mut balances = reference.balances.clone();
    balances.sort_by_key(|(id, _)| *id);
    for (id, balance) in &balances {
        out.push_str(&format!("balance {} {}\n", to_hex(id), balance.token()));
    }
    match &reference.root {
        ExpectedRoot::Hex(hex) => out.push_str(&format!("root {}\n", sanitize_token(hex))),
        ExpectedRoot::NotComparable => out.push_str("root not-comparable\n"),
    }
    out.push_str("end\n");
    out
}

/// One adapter-observed outcome, before binding to a bundle. This is
/// the shape an RPC exporter produces from `simulateTransaction` /
/// `getTransaction` metadata (`err`, `fee`, `postBalances` paired with
/// account keys) or a local Agave harness produces from its bank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedOutcome {
    pub success: bool,
    pub fee_charged: u64,
    pub error: ExpectedError,
    /// Post-execution balances the adapter observed. Across outcomes
    /// the last observation of an account wins, mirroring sequential
    /// execution; accounts never observed are not compared.
    pub post_balances: Vec<(AccountId, ExpectedBalance)>,
}

/// Build a reference expectation for `bundle` from adapter-observed
/// outcomes. Validates count and success/error consistency; the root
/// is always `NotComparable` here because an external adapter does not
/// produce Hypercore's root.
pub fn reference_from_recorded(
    bundle: &FixtureBundle,
    provenance: Provenance,
    recorded: &[RecordedOutcome],
) -> Result<ReferenceExpectation, String> {
    validate_provenance(&provenance)?;
    if recorded.len() != bundle.transactions.len() {
        return Err(format!(
            "recorded {} outcomes but bundle {} has {} transactions",
            recorded.len(),
            bundle.name,
            bundle.transactions.len()
        ));
    }
    let mut txs = Vec::with_capacity(recorded.len());
    let mut balances: BTreeMap<AccountId, ExpectedBalance> = BTreeMap::new();
    for (index, outcome) in recorded.iter().enumerate() {
        if outcome.success && outcome.error != ExpectedError::None {
            return Err(format!(
                "recorded tx {index}: success with a non-none error"
            ));
        }
        if !outcome.success && outcome.error == ExpectedError::None {
            return Err(format!("recorded tx {index}: failure with error none"));
        }
        txs.push(ReferenceTx {
            index,
            success: outcome.success,
            fee_charged: outcome.fee_charged,
            error: outcome.error.clone(),
        });
        for (id, balance) in &outcome.post_balances {
            balances.insert(*id, *balance);
        }
    }
    Ok(ReferenceExpectation {
        bundle_name: bundle.name.clone(),
        input_fingerprint_hex: bundle_input_fingerprint(bundle),
        provenance,
        txs,
        balances: balances.into_iter().collect(),
        root: ExpectedRoot::NotComparable,
    })
}

/// Synthetic reference built from the bundle's own hand-written
/// expectations plus caller-supplied final balances. Circular by
/// construction — it proves the harness compares what it claims to
/// compare, and its provenance says so. Failure error kinds are
/// `any-error` because bundle v1 does not record them.
pub fn synthetic_reference_from_bundle(
    bundle: &FixtureBundle,
    final_balances: &[(AccountId, ExpectedBalance)],
) -> ReferenceExpectation {
    let txs = bundle
        .expected_success
        .iter()
        .zip(bundle.expected_fees.iter())
        .enumerate()
        .map(|(index, (success, fee))| ReferenceTx {
            index,
            success: *success,
            fee_charged: *fee,
            error: if *success {
                ExpectedError::None
            } else {
                ExpectedError::Any
            },
        })
        .collect();
    let mut balances: Vec<(AccountId, ExpectedBalance)> = final_balances.to_vec();
    balances.sort_by_key(|(id, _)| *id);
    balances.dedup_by_key(|(id, _)| *id);
    ReferenceExpectation {
        bundle_name: bundle.name.clone(),
        input_fingerprint_hex: bundle_input_fingerprint(bundle),
        provenance: Provenance {
            source: SourceKind::Synthetic,
            client: "synthetic-self".to_string(),
            cluster: "local".to_string(),
            slot: None,
            detail: "from-bundle-expectations".to_string(),
        },
        txs,
        balances,
        root: match &bundle.expected_root_hex {
            Some(hex) => ExpectedRoot::Hex(hex.clone()),
            None => ExpectedRoot::NotComparable,
        },
    }
}

/// Why one compared field diverged. Every kind is a blocker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DivergenceKind {
    BundleNameMismatch,
    InputFingerprintMismatch,
    TxCountMismatch,
    SuccessMismatch,
    FeeMismatch,
    ErrorMismatch,
    UnmappedError,
    BalanceMismatch,
    RootMismatch,
    /// The reference failed re-validation in comparison, or a
    /// report whose integrity seal broke was refused by the
    /// divergence log instead of being laundered into it.
    InvalidReport,
}

impl DivergenceKind {
    pub fn token(self) -> &'static str {
        match self {
            DivergenceKind::BundleNameMismatch => "bundle-name-mismatch",
            DivergenceKind::InputFingerprintMismatch => "input-fingerprint-mismatch",
            DivergenceKind::TxCountMismatch => "tx-count-mismatch",
            DivergenceKind::SuccessMismatch => "success-mismatch",
            DivergenceKind::FeeMismatch => "fee-mismatch",
            DivergenceKind::ErrorMismatch => "error-mismatch",
            DivergenceKind::UnmappedError => "unmapped-error",
            DivergenceKind::BalanceMismatch => "balance-mismatch",
            DivergenceKind::RootMismatch => "root-mismatch",
            DivergenceKind::InvalidReport => "invalid-report",
        }
    }
}

/// One divergence: what field, where, expected versus actual.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    pub kind: DivergenceKind,
    pub tx_index: Option<usize>,
    pub account: Option<AccountId>,
    pub expected: String,
    pub actual: String,
}

impl Divergence {
    /// Deterministic one-line log form.
    pub fn to_log_line(&self) -> String {
        format!(
            "divergence kind={} tx={} account={} expected={} actual={}",
            self.kind.token(),
            self.tx_index
                .map(|i| i.to_string())
                .unwrap_or_else(|| "-".to_string()),
            self.account
                .map(|id| to_hex(&id))
                .unwrap_or_else(|| "-".to_string()),
            sanitize_token(&self.expected),
            sanitize_token(&self.actual)
        )
    }
}

impl fmt::Display for Divergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_log_line())
    }
}

/// Append-only divergence log across one or more reports, with counts
/// by kind. Rendering is deterministic.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DivergenceLog {
    pub entries: Vec<Divergence>,
}

impl DivergenceLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_report(report: &DifferentialReport) -> Self {
        let mut log = Self::new();
        log.extend_report(report);
        log
    }

    pub fn extend_report(&mut self, report: &DifferentialReport) {
        if !report.integrity_ok() {
            // A tampered report's divergences are not laundered
            // into the log; one invalid-report entry records the
            // refusal instead (mirrors the Agave ledger).
            self.entries.push(Divergence {
                kind: DivergenceKind::InvalidReport,
                tx_index: None,
                account: None,
                expected: "integrity-ok-report".to_string(),
                actual: "integrity-mismatch".to_string(),
            });
            return;
        }
        self.entries.extend(report.divergences.iter().cloned());
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn counts_by_kind(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for entry in &self.entries {
            *counts.entry(entry.kind.token()).or_insert(0) += 1;
        }
        counts
    }

    /// Header, one line per divergence in order, and a summary line.
    pub fn render(&self) -> String {
        let mut out = format!("divergence-log entries={}\n", self.entries.len());
        for entry in &self.entries {
            out.push_str(&entry.to_log_line());
            out.push('\n');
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

/// Per-category field accounting. Invariant:
/// `compared == matched + diverged`; `not_compared` is separate and
/// is never folded into matched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FieldAccounting {
    pub compared: usize,
    pub matched: usize,
    pub diverged: usize,
    pub not_compared: usize,
}

impl FieldAccounting {
    fn record_match(&mut self) {
        self.compared += 1;
        self.matched += 1;
    }
    fn record_divergence(&mut self) {
        self.compared += 1;
        self.diverged += 1;
    }
    fn record_not_compared(&mut self) {
        self.not_compared += 1;
    }

    /// Exact partition check with checked arithmetic: hand-built
    /// counts near `usize::MAX` read inconsistent, never panic or
    /// wrap into a false partition.
    pub fn is_consistent(&self) -> bool {
        self.matched.checked_add(self.diverged) == Some(self.compared)
    }
}

/// Accounting for every compared category.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Accounting {
    /// Bundle-name, input-fingerprint, and tx-count binding checks.
    pub binding: FieldAccounting,
    pub success: FieldAccounting,
    pub fee: FieldAccounting,
    pub error: FieldAccounting,
    pub balance: FieldAccounting,
    pub root: FieldAccounting,
}

impl Accounting {
    pub fn total(&self) -> FieldAccounting {
        let mut total = FieldAccounting::default();
        for part in [
            self.binding,
            self.success,
            self.fee,
            self.error,
            self.balance,
            self.root,
        ] {
            // Saturating: a hand-built/tampered report's counts
            // must not panic a render; `is_consistent` is the
            // exact check and fails on such counts.
            total.compared = total.compared.saturating_add(part.compared);
            total.matched = total.matched.saturating_add(part.matched);
            total.diverged = total.diverged.saturating_add(part.diverged);
            total.not_compared = total.not_compared.saturating_add(part.not_compared);
        }
        total
    }

    /// Every category partitions exactly.
    pub fn is_consistent(&self) -> bool {
        [
            self.binding,
            self.success,
            self.fee,
            self.error,
            self.balance,
            self.root,
        ]
        .iter()
        .all(|part| part.is_consistent())
    }

    fn categories(&self) -> [FieldAccounting; 6] {
        [
            self.binding,
            self.success,
            self.fee,
            self.error,
            self.balance,
            self.root,
        ]
    }
}

/// Overall verdict. There is deliberately no "clients are equivalent"
/// variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// No divergences, and success/fee/error were compared for every
    /// transaction and balances for every final account. The root may
    /// still be not-compared (see accounting); that blocks any
    /// equivalence claim, not this verdict.
    MatchedComparedFields,
    /// At least one divergence. Blocker.
    Diverged,
    /// No divergences, but some success/fee/error/balance field was
    /// not compared (missing reference tx, `any-error`, or balances
    /// covering only a subset of final accounts). Blocker for any
    /// agreement claim beyond the compared fields.
    Incomplete,
}

impl Verdict {
    pub fn token(self) -> &'static str {
        match self {
            Verdict::MatchedComparedFields => "matched-compared-fields",
            Verdict::Diverged => "diverged",
            Verdict::Incomplete => "incomplete",
        }
    }
}

/// Result of running one bundle against one reference expectation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialReport {
    pub bundle_name: String,
    pub provenance: Provenance,
    pub verdict: Verdict,
    pub divergences: Vec<Divergence>,
    pub accounting: Accounting,
    pub outcomes: Vec<TxOutcome>,
    /// Final balances of every account in the final state, sorted.
    pub final_balances: Vec<(AccountId, u64)>,
    pub actual_root_hex: String,
    /// Integrity seal over every field above, set by
    /// `compare_reference`. Any later mutation — forged source
    /// label, verdict, counts, outcome compute units, final
    /// balances, or state root — breaks
    /// [`DifferentialReport::integrity_ok`]. Tamper-evidence only,
    /// not a signature or authenticity proof.
    pub integrity_hex: String,
}

/// Streaming integrity seal: same length-prefixed framing as
/// `hash_domain`, without cloning every field at report scale.
/// Option fields seal an explicit tag, so `None` can never
/// collide with a present sentinel value such as `"none"`.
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

fn seal_opt(hasher: &mut Sha256, value: Option<String>) {
    match value {
        Some(value) => {
            seal_part(hasher, "some");
            seal_part(hasher, &value);
        }
        None => seal_part(hasher, "none"),
    }
}

impl DifferentialReport {
    fn compute_integrity_hex(&self) -> String {
        let mut hasher = seal_begin(b"shc-differential-report-integrity-v1");
        seal_part(&mut hasher, &self.bundle_name);
        seal_part(&mut hasher, self.provenance.source.token());
        seal_part(&mut hasher, &self.provenance.client);
        seal_part(&mut hasher, &self.provenance.cluster);
        seal_opt(&mut hasher, self.provenance.slot.map(|s| s.to_string()));
        seal_part(&mut hasher, &self.provenance.detail);
        seal_part(&mut hasher, self.verdict.token());
        for part in self.accounting.categories() {
            for value in [
                part.compared,
                part.matched,
                part.diverged,
                part.not_compared,
            ] {
                seal_part(&mut hasher, &value.to_string());
            }
        }
        seal_part(&mut hasher, &self.divergences.len().to_string());
        for d in &self.divergences {
            seal_part(&mut hasher, d.kind.token());
            seal_opt(&mut hasher, d.tx_index.map(|i| i.to_string()));
            seal_opt(&mut hasher, d.account.map(|id| to_hex(&id)));
            seal_part(&mut hasher, &d.expected);
            seal_part(&mut hasher, &d.actual);
        }
        seal_part(&mut hasher, &self.outcomes.len().to_string());
        for outcome in &self.outcomes {
            seal_part(&mut hasher, &to_hex(&outcome.id));
            seal_part(&mut hasher, &outcome.seq.to_string());
            seal_part(&mut hasher, &outcome.success.to_string());
            seal_opt(
                &mut hasher,
                outcome.error.map(|e| actual_error_token(Some(e))),
            );
            seal_part(&mut hasher, &outcome.fee_charged.to_string());
            seal_part(&mut hasher, &outcome.compute_units.to_string());
        }
        seal_part(&mut hasher, &self.final_balances.len().to_string());
        for (id, lamports) in &self.final_balances {
            seal_part(&mut hasher, &to_hex(id));
            seal_part(&mut hasher, &lamports.to_string());
        }
        seal_part(&mut hasher, &self.actual_root_hex);
        to_hex(&hasher.finalize())
    }

    /// True when no report field was mutated after comparison.
    /// A forged source label, verdict, count, divergence,
    /// outcome, balance, or root edited after the fact makes
    /// this false.
    pub fn integrity_ok(&self) -> bool {
        valid_hex32(&self.integrity_hex) && self.integrity_hex == self.compute_integrity_hex()
    }

    fn incomplete_fields(&self) -> bool {
        self.accounting.success.not_compared > 0
            || self.accounting.fee.not_compared > 0
            || self.accounting.error.not_compared > 0
            || self.accounting.balance.not_compared > 0
    }

    /// Exact internal consistency: accounting partitions, the
    /// divergence count, verdict/coverage agreement, outcome
    /// success/error agreement, sorted final balances, and a
    /// well-formed root — plus the integrity seal. A tampered
    /// report is never consistent, however carefully its counts
    /// were rebalanced.
    pub fn is_consistent(&self) -> bool {
        self.is_consistent_with_integrity(self.integrity_ok())
    }

    fn is_consistent_with_integrity(&self, integrity_ok: bool) -> bool {
        if !integrity_ok || !self.accounting.is_consistent() {
            return false;
        }
        let a = &self.accounting;
        let diverged_total = a
            .categories()
            .iter()
            .try_fold(0usize, |sum, part| sum.checked_add(part.diverged));
        let tx_fields = |part: FieldAccounting| part.compared.checked_add(part.not_compared);
        let verdict_ok = match self.verdict {
            Verdict::MatchedComparedFields => {
                self.divergences.is_empty() && !self.incomplete_fields()
            }
            Verdict::Diverged => !self.divergences.is_empty(),
            Verdict::Incomplete => self.divergences.is_empty() && self.incomplete_fields(),
        };
        diverged_total == Some(self.divergences.len())
            // Three binding checks, plus one when the reference
            // itself failed re-validation (`invalid-report`).
            && (3..=4).contains(&a.binding.compared)
            && a.binding.not_compared == 0
            && a.root.compared.checked_add(a.root.not_compared) == Some(1)
            && tx_fields(a.success) == tx_fields(a.fee)
            && tx_fields(a.success) == tx_fields(a.error)
            && tx_fields(a.success).is_some_and(|n| n >= self.outcomes.len())
            && a.balance
                .compared
                .checked_add(a.balance.not_compared)
                .is_some_and(|n| n >= self.final_balances.len())
            && self
                .final_balances
                .windows(2)
                .all(|pair| pair[1].0 > pair[0].0)
            && self
                .outcomes
                .iter()
                .all(|outcome| outcome.success == outcome.error.is_none())
            && valid_hex32(&self.actual_root_hex)
            && verdict_ok
    }

    /// True when this report blocks claiming agreement on this
    /// input: any divergence, incomplete field coverage, an
    /// inconsistent report, or a broken integrity seal. Not the
    /// verdict alone — a matched-labelled report carrying
    /// divergences or a forged label still blocks.
    pub fn is_blocker(&self) -> bool {
        self.is_blocker_with_integrity(self.integrity_ok())
    }

    fn is_blocker_with_integrity(&self, integrity_ok: bool) -> bool {
        !integrity_ok
            || self.verdict != Verdict::MatchedComparedFields
            || !self.divergences.is_empty()
            || self.incomplete_fields()
            || !self.is_consistent_with_integrity(integrity_ok)
    }

    /// True only for a sealed report whose provenance is a
    /// well-shaped external source. A synthetic report relabelled
    /// `agave-local` after comparison returns false however
    /// well-shaped the forged label is.
    pub fn is_external_evidence(&self) -> bool {
        self.integrity_ok()
            && self.provenance.source.is_external()
            && validate_provenance(&self.provenance).is_ok()
    }

    /// Why this report, even when matched, does not establish client
    /// equivalence. Always non-empty.
    pub fn equivalence_blockers(&self) -> Vec<String> {
        let mut blockers =
            vec!["one bundle input cannot prove general client equivalence".to_string()];
        if !self.integrity_ok() {
            blockers.push(
                "report integrity seal mismatch: fields were mutated after comparison; the source label, counts, balances, and root are not trusted and this is not external evidence"
                    .to_string(),
            );
        }
        match self.provenance.source {
            SourceKind::Synthetic => blockers.push(
                "reference is synthetic (Hypercore's own expectations); it proves the harness only"
                    .to_string(),
            ),
            SourceKind::HandComputed => {
                blockers.push("reference is hand-computed, not produced by an external client".to_string())
            }
            SourceKind::PublicRpcSimulated => blockers.push(
                "public RPC simulation: endpoint operator/client implementation not proven, pre-state not pinned, signature/blockhash checks may be relaxed by adapter options"
                    .to_string(),
            ),
            SourceKind::PublicRpcRecorded => blockers.push(
                "recorded cluster outcomes: producing client not identified and full pre-state not replayed"
                    .to_string(),
            ),
            SourceKind::AgaveLocal | SourceKind::OtherExternal => {}
        }
        if validate_provenance(&self.provenance).is_err() {
            blockers
                .push("provenance label fails re-validation; not external evidence".to_string());
        }
        if self.accounting.root.not_compared > 0 {
            blockers.push(
                "state root not compared (external client does not produce Hypercore's root definition)"
                    .to_string(),
            );
        }
        // Divergence/coverage blockers key off the evidence, not
        // the verdict label, so a matched-labelled report carrying
        // divergences or gaps still names them.
        let diverged = self.divergences.len().max(self.accounting.total().diverged);
        if diverged > 0 {
            blockers.push(format!("{diverged} divergence(s) must be resolved first"));
        }
        if self.incomplete_fields() {
            blockers.push("some success/fee/error/balance fields were not compared".to_string());
        }
        if !self.accounting.is_consistent() {
            blockers.push("accounting partitions do not reconcile exactly".to_string());
        }
        blockers
    }

    /// Deterministic human/machine summary with the divergence log.
    pub fn render(&self) -> String {
        let total = self.accounting.total();
        // A seal mismatch means the label fields may be forged:
        // render none of them, so a copied first line can never
        // carry a forged `source=agave-local` claim.
        let integrity_ok = self.integrity_ok();
        let (source, client, cluster, slot, detail) = if integrity_ok {
            (
                self.provenance.source.token().to_string(),
                sanitize_token(&self.provenance.client),
                sanitize_token(&self.provenance.cluster),
                self.provenance
                    .slot
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "none".to_string()),
                sanitize_token(&self.provenance.detail),
            )
        } else {
            (
                "invalid-report-integrity (not external evidence)".to_string(),
                "none".to_string(),
                "none".to_string(),
                "none".to_string(),
                "none".to_string(),
            )
        };
        let mut out = format!(
            "differential bundle={} source={} client={} cluster={} slot={} detail={} verdict={} blocker={} integrity={}\n",
            sanitize_token(&self.bundle_name),
            source,
            client,
            cluster,
            slot,
            detail,
            self.verdict.token(),
            self.is_blocker_with_integrity(integrity_ok),
            if integrity_ok { "ok" } else { "mismatch" }
        );
        for (name, part) in [
            ("binding", self.accounting.binding),
            ("success", self.accounting.success),
            ("fee", self.accounting.fee),
            ("error", self.accounting.error),
            ("balance", self.accounting.balance),
            ("root", self.accounting.root),
            ("total", total),
        ] {
            out.push_str(&format!(
                "accounting {name} compared={} matched={} diverged={} not-compared={}\n",
                part.compared, part.matched, part.diverged, part.not_compared
            ));
        }
        out.push_str(&DivergenceLog::from_report(self).render());
        out
    }
}

fn actual_error_token(error: Option<TxError>) -> String {
    match error {
        None => "none".to_string(),
        Some(TxError::InvalidNonce { expected, got }) => {
            format!("invalid-nonce/{expected}/{got}")
        }
        Some(other) => ErrorKind::of(other).token().to_string(),
    }
}

/// Compare already-produced outcomes and final state against a
/// reference. `bundle` supplies the name/fingerprint binding and the
/// transaction count; execution itself is the caller's, so outcomes
/// from any execution path can be checked.
pub fn compare_reference(
    bundle: &FixtureBundle,
    reference: &ReferenceExpectation,
    outcomes: &[TxOutcome],
    final_state: &State,
) -> DifferentialReport {
    let mut divergences: Vec<Divergence> = Vec::new();
    let mut accounting = Accounting::default();

    // A hand-built reference faces the parser's rules: a forged
    // or contradictory provenance label (or duplicate balances,
    // out-of-order tx indices, success/error contradictions)
    // is a binding divergence, never a clean match.
    if validate_reference(reference).is_err() {
        accounting.binding.record_divergence();
        divergences.push(Divergence {
            kind: DivergenceKind::InvalidReport,
            tx_index: None,
            account: None,
            expected: "valid-reference".to_string(),
            actual: "invalid-reference".to_string(),
        });
    }
    if reference.bundle_name == bundle.name {
        accounting.binding.record_match();
    } else {
        accounting.binding.record_divergence();
        divergences.push(Divergence {
            kind: DivergenceKind::BundleNameMismatch,
            tx_index: None,
            account: None,
            expected: reference.bundle_name.clone(),
            actual: bundle.name.clone(),
        });
    }
    let fingerprint = bundle_input_fingerprint(bundle);
    if reference.input_fingerprint_hex == fingerprint {
        accounting.binding.record_match();
    } else {
        accounting.binding.record_divergence();
        divergences.push(Divergence {
            kind: DivergenceKind::InputFingerprintMismatch,
            tx_index: None,
            account: None,
            expected: reference.input_fingerprint_hex.clone(),
            actual: fingerprint,
        });
    }
    if reference.txs.len() == outcomes.len() {
        accounting.binding.record_match();
    } else {
        accounting.binding.record_divergence();
        divergences.push(Divergence {
            kind: DivergenceKind::TxCountMismatch,
            tx_index: None,
            account: None,
            expected: reference.txs.len().to_string(),
            actual: outcomes.len().to_string(),
        });
    }

    for (index, outcome) in outcomes.iter().enumerate() {
        let Some(expected) = reference.txs.get(index) else {
            accounting.success.record_not_compared();
            accounting.fee.record_not_compared();
            accounting.error.record_not_compared();
            continue;
        };
        if expected.success == outcome.success {
            accounting.success.record_match();
        } else {
            accounting.success.record_divergence();
            divergences.push(Divergence {
                kind: DivergenceKind::SuccessMismatch,
                tx_index: Some(index),
                account: None,
                expected: expected.success.to_string(),
                actual: outcome.success.to_string(),
            });
        }
        if expected.fee_charged == outcome.fee_charged {
            accounting.fee.record_match();
        } else {
            accounting.fee.record_divergence();
            divergences.push(Divergence {
                kind: DivergenceKind::FeeMismatch,
                tx_index: Some(index),
                account: None,
                expected: expected.fee_charged.to_string(),
                actual: outcome.fee_charged.to_string(),
            });
        }
        match &expected.error {
            ExpectedError::Any => accounting.error.record_not_compared(),
            ExpectedError::Unmapped(token) => {
                accounting.error.record_divergence();
                divergences.push(Divergence {
                    kind: DivergenceKind::UnmappedError,
                    tx_index: Some(index),
                    account: None,
                    expected: format!("unmapped:{token}"),
                    actual: actual_error_token(outcome.error),
                });
            }
            ExpectedError::None => {
                if outcome.error.is_none() {
                    accounting.error.record_match();
                } else {
                    accounting.error.record_divergence();
                    divergences.push(Divergence {
                        kind: DivergenceKind::ErrorMismatch,
                        tx_index: Some(index),
                        account: None,
                        expected: "none".to_string(),
                        actual: actual_error_token(outcome.error),
                    });
                }
            }
            ExpectedError::Exact(kind, params) => {
                let matched = match outcome.error {
                    Some(actual) if ErrorKind::of(actual) == *kind => match (params, actual) {
                        (
                            Some((expected_nonce, got_nonce)),
                            TxError::InvalidNonce { expected, got },
                        ) => *expected_nonce == expected && *got_nonce == got,
                        _ => true,
                    },
                    _ => false,
                };
                if matched {
                    accounting.error.record_match();
                } else {
                    accounting.error.record_divergence();
                    divergences.push(Divergence {
                        kind: DivergenceKind::ErrorMismatch,
                        tx_index: Some(index),
                        account: None,
                        expected: expected.error.token(),
                        actual: actual_error_token(outcome.error),
                    });
                }
            }
        }
    }
    // Reference transactions with no actual outcome: not compared
    // (the count mismatch above is already a divergence).
    for _ in outcomes.len()..reference.txs.len() {
        accounting.success.record_not_compared();
        accounting.fee.record_not_compared();
        accounting.error.record_not_compared();
    }

    let expected_balances: BTreeMap<AccountId, ExpectedBalance> =
        reference.balances.iter().copied().collect();
    for (id, expected) in &reference.balances {
        let actual = final_state.get(id).map(|account| account.lamports);
        let matched = match (expected, actual) {
            (ExpectedBalance::Lamports(lamports), Some(actual)) => *lamports == actual,
            (ExpectedBalance::Absent, None) => true,
            _ => false,
        };
        if matched {
            accounting.balance.record_match();
        } else {
            accounting.balance.record_divergence();
            divergences.push(Divergence {
                kind: DivergenceKind::BalanceMismatch,
                tx_index: None,
                account: Some(*id),
                expected: expected.token(),
                actual: actual
                    .map(|lamports| lamports.to_string())
                    .unwrap_or_else(|| "absent".to_string()),
            });
        }
    }
    // Final accounts the reference did not list are not compared.
    for (id, _) in final_state.iter() {
        if !expected_balances.contains_key(id) {
            accounting.balance.record_not_compared();
        }
    }

    let actual_root_hex = to_hex(&final_state.state_root());
    match &reference.root {
        ExpectedRoot::NotComparable => accounting.root.record_not_compared(),
        ExpectedRoot::Hex(expected) => {
            if *expected == actual_root_hex {
                accounting.root.record_match();
            } else {
                accounting.root.record_divergence();
                divergences.push(Divergence {
                    kind: DivergenceKind::RootMismatch,
                    tx_index: None,
                    account: None,
                    expected: expected.clone(),
                    actual: actual_root_hex.clone(),
                });
            }
        }
    }

    let incomplete = accounting.success.not_compared > 0
        || accounting.fee.not_compared > 0
        || accounting.error.not_compared > 0
        || accounting.balance.not_compared > 0;
    let verdict = if !divergences.is_empty() {
        Verdict::Diverged
    } else if incomplete {
        Verdict::Incomplete
    } else {
        Verdict::MatchedComparedFields
    };

    let mut report = DifferentialReport {
        bundle_name: bundle.name.clone(),
        provenance: reference.provenance.clone(),
        verdict,
        divergences,
        accounting,
        outcomes: outcomes.to_vec(),
        final_balances: final_state
            .iter()
            .map(|(id, account)| (*id, account.lamports))
            .collect(),
        actual_root_hex,
        integrity_hex: String::new(),
    };
    report.integrity_hex = report.compute_integrity_hex();
    report
}

/// Execute `bundle` on a fresh engine (sequential reference path, as
/// in [`crate::compare::run_and_compare`]) and compare against
/// `reference` field by field.
pub fn run_differential(
    bundle: &FixtureBundle,
    reference: &ReferenceExpectation,
) -> DifferentialReport {
    let mut engine = Engine::new(bundle_state(bundle));
    let outcomes = engine.execute_batch(&bundle.transactions);
    compare_reference(bundle, reference, &outcomes, &engine.state)
}

// Real-block corpus: many saved bundles, one accounting, one divergence log
//
// In simple words: one block proves little. A corpus run ingests many
// saved block bundles (for example every `fixtures/devnet*/*.bundle`
// export), replays each through `block_replay`, and accounts for every
// transaction exactly once per block and in aggregate:
// covered + uncovered == total, matched + diverged == compared, and
// compared + not-compared == total. Post-state expectations supplied by
// an exporter sidecar (balance / owner / data-hash per account) are
// compared field by field; a field the sidecar or the actual snapshot
// does not carry is not-compared, never matched. Fees compare inside
// replay (status/fee/CU divergences), and the root compares only when
// `block_replay` says it is comparable (pinned, fully covered, real
// pre-state); otherwise root is not-compared, never matched.
//
// Every mismatch becomes one divergence-log entry. The log gate is:
// the log is empty, or every entry carries a non-empty explanation
// attached with `CorpusReport::explain`. An explained divergence is
// still a divergence — it blocks any equivalence claim exactly like an
// unexplained one; explanation only satisfies the log-format gate so a
// known, understood mismatch is never silently dropped or hidden.
//
// Synthetic bundles (cluster or provenance labelled synthetic) are
// counted separately and never folded into the real-block count. The
// report carries the same style of integrity seal as
// `DifferentialReport`: mutating counts, entries, or explanations after
// the run breaks `integrity_ok`, and the rendered log carries its own
// seal line so a tampered log line fails `parse_corpus_divergence_log`.
// Seals are tamper-evidence, not authenticity: bundle labels are still
// exporter claims (see `block_bundle` docs). This module does no
// network access; RPC export happens elsewhere and hands in bundle text.

/// Maximum blocks in one corpus run. Bounds replay work; a larger
/// corpus is split into several runs, never silently truncated.
pub const MAX_CORPUS_BLOCKS: usize = 512;
/// Maximum transactions across one corpus run.
pub const MAX_CORPUS_TXS: usize = 200_000;
/// Maximum repeats in one repeated corpus run (determinism check).
pub const MAX_CORPUS_REPEATS: usize = 16;
/// Maximum post-state accounts (expected or actual) per block.
pub const MAX_POST_STATE_ACCOUNTS: usize = 100_000;

/// One account's post-block state as an exporter sidecar recorded it
/// (expected) or as a caller snapshot observed it (actual). `None`
/// means "not recorded", never zero/absent: comparison counts it
/// not-compared. An expected account missing entirely from the actual
/// snapshot is a divergence (`actual=absent`), distinct from a
/// present account whose field was not recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostStateAccount {
    pub account: [u8; 32],
    pub lamports: Option<u64>,
    pub owner: Option<[u8; 32]>,
    /// Hash of the account data (see [`post_state_data_hash`]), so a
    /// sidecar need not carry full account bytes to pin the data.
    pub data_hash: Option<[u8; 32]>,
}

/// Canonical data hash for [`PostStateAccount::data_hash`].
pub fn post_state_data_hash(data: &[u8]) -> [u8; 32] {
    hash_domain(b"shc-corpus-post-state-data-v1", &[data])
}

/// One corpus block: the bundle, its replay inputs (pre-state etc.),
/// and optional post-state expectations. `actual_post: None` derives
/// the actual snapshot from replay final balances only — balance is
/// known, owner/data are not, so those fields count not-compared.
/// Supply `actual_post` (for example from a caller-held final state)
/// to compare ownership and data as well.
#[derive(Debug, Clone)]
pub struct CorpusBlockInput {
    pub bundle: BlockBundle,
    pub options: ReplayOptions,
    pub expected_post: Vec<PostStateAccount>,
    pub actual_post: Option<Vec<PostStateAccount>>,
}

impl CorpusBlockInput {
    /// Bundle with default replay options (synthetic labelled
    /// pre-state, no post-state expectations).
    pub fn new(bundle: BlockBundle) -> Self {
        Self {
            bundle,
            options: ReplayOptions::default(),
            expected_post: Vec::new(),
            actual_post: None,
        }
    }
}

/// True when a bundle labels itself synthetic. Such blocks are
/// counted apart from recorded real blocks in every corpus report.
pub fn is_synthetic_bundle(bundle: &BlockBundle) -> bool {
    bundle.cluster == "synthetic" || bundle.provenance.contains("synthetic")
}

/// Ingest saved bundle texts into a corpus: parse each strictly,
/// reject duplicates by `(cluster, slot)` and by name, sort by
/// `(cluster, slot, name)` so ingestion order never changes the run.
/// Empty input and over-cap input are errors, never empty/truncated
/// corpora that could be quoted as a clean run.
pub fn ingest_corpus_bundles(texts: &[&str]) -> Result<Vec<BlockBundle>, String> {
    if texts.is_empty() {
        return Err("corpus ingestion: no bundles supplied".to_string());
    }
    if texts.len() > MAX_CORPUS_BLOCKS {
        return Err(format!(
            "corpus ingestion: {} bundles exceeds cap {MAX_CORPUS_BLOCKS}",
            texts.len()
        ));
    }
    let mut bundles = Vec::with_capacity(texts.len());
    let mut seen_slots: BTreeSet<(String, u64)> = BTreeSet::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut total_txs = 0usize;
    for (index, text) in texts.iter().enumerate() {
        let bundle = parse_block_bundle(text)
            .map_err(|e| format!("corpus ingestion: bundle {index}: {e}"))?;
        if !seen_slots.insert((bundle.cluster.clone(), bundle.slot)) {
            return Err(format!(
                "corpus ingestion: duplicate block {} slot {}",
                bundle.cluster, bundle.slot
            ));
        }
        if !seen_names.insert(bundle.name.clone()) {
            return Err(format!(
                "corpus ingestion: duplicate bundle name {}",
                bundle.name
            ));
        }
        total_txs = total_txs
            .checked_add(bundle.txs.len())
            .ok_or("corpus ingestion: transaction count overflow")?;
        if total_txs > MAX_CORPUS_TXS {
            return Err(format!(
                "corpus ingestion: {total_txs} transactions exceeds cap {MAX_CORPUS_TXS}"
            ));
        }
        bundles.push(bundle);
    }
    bundles.sort_by(|a, b| (&a.cluster, a.slot, &a.name).cmp(&(&b.cluster, b.slot, &b.name)));
    Ok(bundles)
}

/// Why one corpus field diverged. Every kind is a blocker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CorpusDivergenceKind {
    Status,
    Fee,
    ComputeUnits,
    FinalBalance,
    StateRoot,
    PostBalance,
    PostOwner,
    PostData,
}

impl CorpusDivergenceKind {
    pub fn token(self) -> &'static str {
        match self {
            CorpusDivergenceKind::Status => "status",
            CorpusDivergenceKind::Fee => "fee",
            CorpusDivergenceKind::ComputeUnits => "compute-units",
            CorpusDivergenceKind::FinalBalance => "final-balance",
            CorpusDivergenceKind::StateRoot => "state-root",
            CorpusDivergenceKind::PostBalance => "post-balance",
            CorpusDivergenceKind::PostOwner => "post-owner",
            CorpusDivergenceKind::PostData => "post-data",
        }
    }

    pub fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "status" => CorpusDivergenceKind::Status,
            "fee" => CorpusDivergenceKind::Fee,
            "compute-units" => CorpusDivergenceKind::ComputeUnits,
            "final-balance" => CorpusDivergenceKind::FinalBalance,
            "state-root" => CorpusDivergenceKind::StateRoot,
            "post-balance" => CorpusDivergenceKind::PostBalance,
            "post-owner" => CorpusDivergenceKind::PostOwner,
            "post-data" => CorpusDivergenceKind::PostData,
            _ => return None,
        })
    }
}

/// One corpus divergence-log entry: which block, which transaction or
/// account, what field, expected versus actual, and — once a human or
/// a later investigation attaches it — why. `explanation: None` means
/// unexplained and fails the log gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusDivergence {
    pub slot: u64,
    pub bundle_name: String,
    pub tx_index: Option<usize>,
    pub account: Option<[u8; 32]>,
    pub kind: CorpusDivergenceKind,
    pub expected: String,
    pub actual: String,
    pub explanation: Option<String>,
}

impl CorpusDivergence {
    /// Canonical one-line log form (single-space separated tokens;
    /// free-text fields are sanitized to one token each).
    pub fn to_log_line(&self, seq: usize) -> String {
        format!(
            "seq={} slot={} bundle={} tx={} account={} kind={} expected={} actual={} explanation={}",
            seq,
            self.slot,
            sanitize_token(&self.bundle_name),
            self.tx_index
                .map(|i| i.to_string())
                .unwrap_or_else(|| "-".to_string()),
            self.account
                .map(|id| to_hex(&id))
                .unwrap_or_else(|| "-".to_string()),
            self.kind.token(),
            sanitize_token(&self.expected),
            sanitize_token(&self.actual),
            self.explanation
                .as_deref()
                .map(sanitize_token)
                .unwrap_or_else(|| "-".to_string()),
        )
    }
}

/// Per-block corpus accounting. Partitions (checked by
/// [`CorpusBlockAccounting::is_consistent`]):
/// `covered + uncovered == total`, `matched + diverged == compared`,
/// `compared + not_compared == total`, the not-compared breakdown
/// sums to `not_compared`, every field accounting partitions, and
/// `replay_divergences + post_divergences` is this block's share of
/// the corpus divergence log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusBlockAccounting {
    pub bundle_name: String,
    pub cluster: String,
    pub provenance: String,
    pub synthetic: bool,
    pub slot: u64,
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    pub compared: usize,
    pub matched: usize,
    pub diverged: usize,
    pub not_compared: usize,
    pub not_compared_uncovered: usize,
    pub not_compared_missing_expected: usize,
    /// Incomplete-state / pre-state-over-cap not-compared.
    pub not_compared_other: usize,
    /// Uncovered reason incidence (once per tx per distinct kind;
    /// can sum above `uncovered`, stated not hidden).
    pub reason_counts: BTreeMap<String, usize>,
    pub status: FieldAccounting,
    pub fee: FieldAccounting,
    pub compute_units: FieldAccounting,
    /// Compared txs whose bundle recorded no `cu=` (not in
    /// `compute_units.not_compared`, which is recorded-but-unmodelled).
    pub cu_not_recorded: usize,
    pub post_balance: FieldAccounting,
    pub post_owner: FieldAccounting,
    pub post_data: FieldAccounting,
    pub root: FieldAccounting,
    /// Actual post-state accounts with no expectation (only counted
    /// when both snapshots were caller-supplied; untouched state is
    /// reported, not diverged).
    pub extra_actual_post_accounts: usize,
    pub replay_divergences: usize,
    pub post_divergences: usize,
}

impl CorpusBlockAccounting {
    pub fn is_consistent(&self) -> bool {
        let sum_eq = |total: usize, a: usize, b: usize| a.checked_add(b) == Some(total);
        sum_eq(self.total, self.covered, self.uncovered)
            && sum_eq(self.compared, self.matched, self.diverged)
            && sum_eq(self.total, self.compared, self.not_compared)
            && self
                .not_compared_uncovered
                .checked_add(self.not_compared_missing_expected)
                .and_then(|n| n.checked_add(self.not_compared_other))
                == Some(self.not_compared)
            && self.not_compared_uncovered <= self.uncovered
            && [
                self.status,
                self.fee,
                self.compute_units,
                self.post_balance,
                self.post_owner,
                self.post_data,
                self.root,
            ]
            .iter()
            .all(|part| part.is_consistent())
            && self.status.compared == self.compared
            && self.root.compared.checked_add(self.root.not_compared) == Some(1)
    }
}

/// Aggregate corpus accounting: exact sums of the per-block rows.
/// Real and synthetic blocks/txs are always reported apart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CorpusAccounting {
    pub blocks: usize,
    pub real_blocks: usize,
    pub synthetic_blocks: usize,
    pub total: usize,
    pub real_total: usize,
    pub synthetic_total: usize,
    pub covered: usize,
    pub uncovered: usize,
    pub compared: usize,
    pub matched: usize,
    pub diverged: usize,
    pub not_compared: usize,
    pub status: FieldAccounting,
    pub fee: FieldAccounting,
    pub compute_units: FieldAccounting,
    pub post_balance: FieldAccounting,
    pub post_owner: FieldAccounting,
    pub post_data: FieldAccounting,
    pub root: FieldAccounting,
    pub divergence_entries: usize,
    pub explained_entries: usize,
    pub unexplained_entries: usize,
}

impl CorpusAccounting {
    pub fn is_consistent(&self) -> bool {
        let sum_eq = |total: usize, a: usize, b: usize| a.checked_add(b) == Some(total);
        sum_eq(self.blocks, self.real_blocks, self.synthetic_blocks)
            && sum_eq(self.total, self.real_total, self.synthetic_total)
            && sum_eq(self.total, self.covered, self.uncovered)
            && sum_eq(self.compared, self.matched, self.diverged)
            && sum_eq(self.total, self.compared, self.not_compared)
            && sum_eq(
                self.divergence_entries,
                self.explained_entries,
                self.unexplained_entries,
            )
            && [
                self.status,
                self.fee,
                self.compute_units,
                self.post_balance,
                self.post_owner,
                self.post_data,
                self.root,
            ]
            .iter()
            .all(|part| part.is_consistent())
            && self.root.compared.checked_add(self.root.not_compared) == Some(self.blocks)
    }
}

fn add_field(total: &mut FieldAccounting, part: FieldAccounting) {
    total.compared = total.compared.saturating_add(part.compared);
    total.matched = total.matched.saturating_add(part.matched);
    total.diverged = total.diverged.saturating_add(part.diverged);
    total.not_compared = total.not_compared.saturating_add(part.not_compared);
}

/// Result of one corpus run: per-block rows, aggregate accounting,
/// and the divergence log. Sealed; see module section docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusReport {
    pub blocks: Vec<CorpusBlockAccounting>,
    pub accounting: CorpusAccounting,
    pub divergences: Vec<CorpusDivergence>,
    pub integrity_hex: String,
}

impl CorpusReport {
    fn compute_integrity_hex(&self) -> String {
        let mut hasher = seal_begin(b"shc-corpus-report-integrity-v1");
        for block in &self.blocks {
            seal_part(&mut hasher, &block.bundle_name);
            seal_part(&mut hasher, &block.cluster);
            seal_part(&mut hasher, &block.provenance);
            seal_part(&mut hasher, &block.synthetic.to_string());
            seal_part(&mut hasher, &block.slot.to_string());
            for value in [
                block.total,
                block.covered,
                block.uncovered,
                block.compared,
                block.matched,
                block.diverged,
                block.not_compared,
                block.not_compared_uncovered,
                block.not_compared_missing_expected,
                block.not_compared_other,
                block.cu_not_recorded,
                block.extra_actual_post_accounts,
                block.replay_divergences,
                block.post_divergences,
            ] {
                seal_part(&mut hasher, &value.to_string());
            }
            for (kind, count) in &block.reason_counts {
                seal_part(&mut hasher, kind);
                seal_part(&mut hasher, &count.to_string());
            }
            for part in [
                block.status,
                block.fee,
                block.compute_units,
                block.post_balance,
                block.post_owner,
                block.post_data,
                block.root,
            ] {
                for value in [
                    part.compared,
                    part.matched,
                    part.diverged,
                    part.not_compared,
                ] {
                    seal_part(&mut hasher, &value.to_string());
                }
            }
        }
        let a = &self.accounting;
        for value in [
            a.blocks,
            a.real_blocks,
            a.synthetic_blocks,
            a.total,
            a.real_total,
            a.synthetic_total,
            a.covered,
            a.uncovered,
            a.compared,
            a.matched,
            a.diverged,
            a.not_compared,
            a.divergence_entries,
            a.explained_entries,
            a.unexplained_entries,
        ] {
            seal_part(&mut hasher, &value.to_string());
        }
        for part in [
            a.status,
            a.fee,
            a.compute_units,
            a.post_balance,
            a.post_owner,
            a.post_data,
            a.root,
        ] {
            for value in [
                part.compared,
                part.matched,
                part.diverged,
                part.not_compared,
            ] {
                seal_part(&mut hasher, &value.to_string());
            }
        }
        seal_part(&mut hasher, &self.divergences.len().to_string());
        for entry in &self.divergences {
            seal_part(&mut hasher, &entry.slot.to_string());
            seal_part(&mut hasher, &entry.bundle_name);
            seal_opt(&mut hasher, entry.tx_index.map(|i| i.to_string()));
            seal_opt(&mut hasher, entry.account.map(|id| to_hex(&id)));
            seal_part(&mut hasher, entry.kind.token());
            seal_part(&mut hasher, &entry.expected);
            seal_part(&mut hasher, &entry.actual);
            seal_opt(&mut hasher, entry.explanation.clone());
        }
        to_hex(&hasher.finalize())
    }

    /// True when no report field was mutated after the run (or after
    /// a legitimate `explain`, which reseals).
    pub fn integrity_ok(&self) -> bool {
        valid_hex32(&self.integrity_hex) && self.integrity_hex == self.compute_integrity_hex()
    }

    /// Exact internal consistency: seal, per-block partitions, the
    /// aggregate being the exact sum of the rows, and the log length
    /// equalling replay + post-state divergence counts. A tampered
    /// report is never consistent, however carefully rebalanced.
    pub fn is_consistent(&self) -> bool {
        if !self.integrity_ok() || !self.accounting.is_consistent() {
            return false;
        }
        if !self.blocks.iter().all(|b| b.is_consistent()) {
            return false;
        }
        let mut sum = CorpusAccounting::default();
        for block in &self.blocks {
            sum.blocks += 1;
            if block.synthetic {
                sum.synthetic_blocks += 1;
                sum.synthetic_total += block.total;
            } else {
                sum.real_blocks += 1;
                sum.real_total += block.total;
            }
            sum.total += block.total;
            sum.covered += block.covered;
            sum.uncovered += block.uncovered;
            sum.compared += block.compared;
            sum.matched += block.matched;
            sum.diverged += block.diverged;
            sum.not_compared += block.not_compared;
            add_field(&mut sum.status, block.status);
            add_field(&mut sum.fee, block.fee);
            add_field(&mut sum.compute_units, block.compute_units);
            add_field(&mut sum.post_balance, block.post_balance);
            add_field(&mut sum.post_owner, block.post_owner);
            add_field(&mut sum.post_data, block.post_data);
            add_field(&mut sum.root, block.root);
            sum.divergence_entries += block.replay_divergences + block.post_divergences;
        }
        sum.explained_entries = self
            .divergences
            .iter()
            .filter(|e| e.explanation.is_some())
            .count();
        sum.unexplained_entries = self.divergences.len() - sum.explained_entries;
        sum == self.accounting && self.divergences.len() == sum.divergence_entries
    }

    /// Entries with no explanation attached.
    pub fn unexplained(&self) -> usize {
        self.divergences
            .iter()
            .filter(|e| e.explanation.is_none())
            .count()
    }

    /// The divergence-log gate: the log is empty or every entry is
    /// explained, on a sealed, consistent report. Passing this gate
    /// does not make explained divergences matches.
    pub fn log_gate_passes(&self) -> bool {
        self.is_consistent() && self.unexplained() == 0
    }

    /// Attach an explanation to log entry `seq` and reseal. Refuses
    /// on a tampered report (explanations cannot launder edits),
    /// an out-of-range seq, or empty/overlong/multi-line text.
    pub fn explain(&mut self, seq: usize, explanation: &str) -> Result<(), String> {
        if !self.integrity_ok() {
            return Err("corpus explain: report integrity mismatch".to_string());
        }
        let text = explanation.trim();
        if text.is_empty() || text.len() > 256 || text.contains(['\n', '\r']) {
            return Err("corpus explain: explanation must be 1-256 chars on one line".to_string());
        }
        let entry = self
            .divergences
            .get_mut(seq)
            .ok_or_else(|| format!("corpus explain: no log entry {seq}"))?;
        if entry.explanation.is_none() {
            self.accounting.explained_entries += 1;
            self.accounting.unexplained_entries -= 1;
        }
        entry.explanation = Some(text.to_string());
        self.integrity_hex = self.compute_integrity_hex();
        Ok(())
    }

    /// Why this corpus run, even fully matched on compared fields,
    /// does not establish client equivalence. Always non-empty.
    pub fn equivalence_blockers(&self) -> Vec<String> {
        let mut blockers =
            vec!["a finite block corpus cannot prove general client equivalence".to_string()];
        if !self.integrity_ok() {
            blockers.push(
                "report integrity seal mismatch: counts, entries, or explanations were mutated after the run"
                    .to_string(),
            );
        }
        if !self.is_consistent() {
            blockers.push("corpus accounting does not reconcile exactly".to_string());
        }
        let a = &self.accounting;
        if a.uncovered > 0 {
            blockers.push(format!(
                "{} of {} transactions uncovered (not executed, not compared)",
                a.uncovered, a.total
            ));
        }
        if a.not_compared > a.uncovered {
            blockers.push(format!(
                "{} covered transactions not compared (missing expectation or incomplete state)",
                a.not_compared - a.uncovered.min(a.not_compared)
            ));
        }
        if a.divergence_entries > 0 {
            blockers.push(format!(
                "{} divergence(s) in the log ({} unexplained); explained is not matched",
                a.divergence_entries, a.unexplained_entries
            ));
        }
        if a.synthetic_blocks > 0 {
            blockers.push(format!(
                "{} synthetic block(s) prove the harness only, not recorded-chain agreement",
                a.synthetic_blocks
            ));
        }
        if a.root.not_compared > 0 {
            blockers.push(format!(
                "state root not compared for {} of {} blocks",
                a.root.not_compared, a.blocks
            ));
        }
        let post_not_compared =
            a.post_balance.not_compared + a.post_owner.not_compared + a.post_data.not_compared;
        if post_not_compared > 0 {
            blockers.push(format!(
                "{post_not_compared} post-state field(s) not compared (balance/owner/data not recorded)"
            ));
        }
        blockers
    }

    /// Canonical divergence-log text: header, one line per entry in
    /// order, summary, and a seal over the entry lines. Round-trips
    /// through [`parse_corpus_divergence_log`]; any edited line,
    /// count, or dropped entry breaks the seal or the summary.
    pub fn render_divergence_log(&self) -> String {
        let mut out = format!(
            "hypercore-corpus-divergence-log 1 entries={}\n",
            self.divergences.len()
        );
        let mut lines = String::new();
        for (seq, entry) in self.divergences.iter().enumerate() {
            lines.push_str(&entry.to_log_line(seq));
            lines.push('\n');
        }
        out.push_str(&lines);
        out.push_str(&format!(
            "summary explained={} unexplained={}\n",
            self.divergences.len() - self.unexplained(),
            self.unexplained()
        ));
        out.push_str(&format!(
            "seal {}\n",
            to_hex(&hash_domain(
                b"shc-corpus-divergence-log-v1",
                &[lines.as_bytes()]
            ))
        ));
        out
    }

    /// Deterministic summary: one line per block, aggregate line,
    /// then the divergence log. A seal mismatch renders no labels
    /// that could be quoted as real-block evidence.
    pub fn render(&self) -> String {
        if !self.integrity_ok() {
            return "corpus integrity=mismatch (not evidence)\n".to_string()
                + &self.render_divergence_log();
        }
        let mut out = String::new();
        for block in &self.blocks {
            out.push_str(&format!(
                "block name={} cluster={} slot={} synthetic={} total={} covered={} uncovered={} compared={} matched={} diverged={} not-compared={}\n",
                sanitize_token(&block.bundle_name),
                sanitize_token(&block.cluster),
                block.slot,
                block.synthetic,
                block.total,
                block.covered,
                block.uncovered,
                block.compared,
                block.matched,
                block.diverged,
                block.not_compared
            ));
        }
        let a = &self.accounting;
        out.push_str(&format!(
            "corpus blocks={} real-blocks={} synthetic-blocks={} total={} covered={} uncovered={} compared={} matched={} diverged={} not-compared={} log-gate={} integrity=ok\n",
            a.blocks,
            a.real_blocks,
            a.synthetic_blocks,
            a.total,
            a.covered,
            a.uncovered,
            a.compared,
            a.matched,
            a.diverged,
            a.not_compared,
            if self.log_gate_passes() { "pass" } else { "fail" }
        ));
        out.push_str(&self.render_divergence_log());
        out
    }
}

/// Parse canonical corpus divergence-log text exactly: header, seq
/// numbers contiguous from 0, summary counts matching the entries,
/// and the seal matching the entry lines. Any tampering — edited
/// expected/actual, dropped or reordered entry, forged explanation,
/// rewritten summary — is an error, never a best-effort log.
pub fn parse_corpus_divergence_log(text: &str) -> Result<Vec<CorpusDivergence>, String> {
    let mut lines = text.lines();
    let header = lines.next().ok_or("corpus log: empty")?;
    let declared: usize = header
        .strip_prefix("hypercore-corpus-divergence-log 1 entries=")
        .and_then(|n| n.parse().ok())
        .ok_or("corpus log: bad header")?;
    let rest: Vec<&str> = lines.collect();
    if rest.len() != declared + 2 {
        return Err(format!(
            "corpus log: header declares {declared} entries, found {} lines after header",
            rest.len()
        ));
    }
    let (entry_lines, tail) = rest.split_at(declared);
    let mut entries = Vec::with_capacity(declared);
    for (seq, line) in entry_lines.iter().enumerate() {
        let tokens: Vec<&str> = line.split(' ').collect();
        if tokens.len() != 9 || tokens.iter().any(|t| t.is_empty()) {
            return Err(format!(
                "corpus log: entry {seq} must have exactly 9 tokens"
            ));
        }
        let field = |index: usize, key: &str| -> Result<&str, String> {
            tokens[index]
                .strip_prefix(key)
                .and_then(|rest| rest.strip_prefix('='))
                .ok_or_else(|| {
                    format!("corpus log: entry {seq} token {index} must be {key}=<value>")
                })
        };
        if field(0, "seq")? != seq.to_string() {
            return Err(format!("corpus log: entry {seq} seq out of order"));
        }
        let slot: u64 = field(1, "slot")?
            .parse()
            .map_err(|_| format!("corpus log: entry {seq} bad slot"))?;
        let bundle_name = field(2, "bundle")?.to_string();
        let tx_index = match field(3, "tx")? {
            "-" => None,
            value => Some(
                value
                    .parse()
                    .map_err(|_| format!("corpus log: entry {seq} bad tx"))?,
            ),
        };
        let account = match field(4, "account")? {
            "-" => None,
            hex => {
                let bytes = crate::block_bundle::decode_hex32(hex)
                    .map_err(|_| format!("corpus log: entry {seq} bad account"))?;
                Some(bytes)
            }
        };
        let kind = CorpusDivergenceKind::from_token(field(5, "kind")?)
            .ok_or_else(|| format!("corpus log: entry {seq} unknown kind"))?;
        let explanation = match field(8, "explanation")? {
            "-" => None,
            value => Some(value.to_string()),
        };
        entries.push(CorpusDivergence {
            slot,
            bundle_name,
            tx_index,
            account,
            kind,
            expected: field(6, "expected")?.to_string(),
            actual: field(7, "actual")?.to_string(),
            explanation,
        });
    }
    let explained = entries.iter().filter(|e| e.explanation.is_some()).count();
    let expected_summary = format!(
        "summary explained={} unexplained={}",
        explained,
        entries.len() - explained
    );
    if tail[0] != expected_summary {
        return Err("corpus log: summary does not match entries".to_string());
    }
    let mut joined = String::new();
    for line in entry_lines {
        joined.push_str(line);
        joined.push('\n');
    }
    let expected_seal = format!(
        "seal {}",
        to_hex(&hash_domain(
            b"shc-corpus-divergence-log-v1",
            &[joined.as_bytes()]
        ))
    );
    if tail[1] != expected_seal {
        return Err("corpus log: seal mismatch (tampered log)".to_string());
    }
    Ok(entries)
}

fn compare_post_field<T: PartialEq + Copy>(
    accounting: &mut FieldAccounting,
    expected: Option<T>,
    actual_account: Option<&PostStateAccount>,
    actual: impl Fn(&PostStateAccount) -> Option<T>,
    render: impl Fn(T) -> String,
    entry: &mut dyn FnMut(String, String),
) {
    let Some(expected_value) = expected else {
        accounting.record_not_compared();
        return;
    };
    match actual_account {
        None => {
            accounting.record_divergence();
            entry(render(expected_value), "absent".to_string());
        }
        Some(account) => match actual(account) {
            None => accounting.record_not_compared(),
            Some(actual_value) if actual_value == expected_value => {
                accounting.record_match();
            }
            Some(actual_value) => {
                accounting.record_divergence();
                entry(render(expected_value), render(actual_value));
            }
        },
    }
}

/// Run one corpus: replay every block, compare post-state and root,
/// and build the sealed report with its divergence log. Inputs are
/// validated fail-closed (caps, duplicate `(cluster, slot)`,
/// duplicate post-state accounts); nothing is truncated or skipped.
pub fn run_corpus(inputs: &[CorpusBlockInput]) -> Result<CorpusReport, String> {
    if inputs.is_empty() {
        return Err("corpus run: no blocks supplied".to_string());
    }
    if inputs.len() > MAX_CORPUS_BLOCKS {
        return Err(format!(
            "corpus run: {} blocks exceeds cap {MAX_CORPUS_BLOCKS}",
            inputs.len()
        ));
    }
    let mut seen: BTreeSet<(String, u64)> = BTreeSet::new();
    let mut total_txs = 0usize;
    for input in inputs {
        if !seen.insert((input.bundle.cluster.clone(), input.bundle.slot)) {
            return Err(format!(
                "corpus run: duplicate block {} slot {}",
                input.bundle.cluster, input.bundle.slot
            ));
        }
        total_txs = total_txs
            .checked_add(input.bundle.txs.len())
            .ok_or("corpus run: transaction count overflow")?;
        if input.expected_post.len() > MAX_POST_STATE_ACCOUNTS
            || input
                .actual_post
                .as_ref()
                .is_some_and(|a| a.len() > MAX_POST_STATE_ACCOUNTS)
        {
            return Err(format!(
                "corpus run: block {} post-state exceeds cap {MAX_POST_STATE_ACCOUNTS}",
                input.bundle.name
            ));
        }
        for (label, accounts) in [
            ("expected", Some(&input.expected_post)),
            ("actual", input.actual_post.as_ref()),
        ] {
            if let Some(accounts) = accounts {
                let mut ids = BTreeSet::new();
                for account in accounts {
                    if !ids.insert(account.account) {
                        return Err(format!(
                            "corpus run: block {} duplicate {label} post-state account {}",
                            input.bundle.name,
                            to_hex(&account.account)
                        ));
                    }
                }
            }
        }
    }
    if total_txs > MAX_CORPUS_TXS {
        return Err(format!(
            "corpus run: {total_txs} transactions exceeds cap {MAX_CORPUS_TXS}"
        ));
    }

    let mut blocks = Vec::with_capacity(inputs.len());
    let mut divergences: Vec<CorpusDivergence> = Vec::new();
    for input in inputs {
        let bundle = &input.bundle;
        let replay = replay_block(bundle, &input.options);
        let mut block_divergences: Vec<CorpusDivergence> = replay
            .divergences
            .iter()
            .map(|d| CorpusDivergence {
                slot: bundle.slot,
                bundle_name: bundle.name.clone(),
                tx_index: d.tx_index,
                account: None,
                kind: match d.field {
                    DivergenceField::Status => CorpusDivergenceKind::Status,
                    DivergenceField::Fee => CorpusDivergenceKind::Fee,
                    DivergenceField::ComputeUnits => CorpusDivergenceKind::ComputeUnits,
                    DivergenceField::FinalBalance => CorpusDivergenceKind::FinalBalance,
                    DivergenceField::StateRoot => CorpusDivergenceKind::StateRoot,
                },
                expected: d.expected.clone(),
                actual: d.actual.clone(),
                explanation: None,
            })
            .collect();
        let replay_divergences = block_divergences.len();

        // Status/fee field accounting from the compared entries.
        let mut status = FieldAccounting::default();
        let mut fee = FieldAccounting::default();
        for entry in &replay.entries {
            let compared = matches!(
                entry.verdict,
                crate::block_replay::ReplayTxVerdict::Matched
                    | crate::block_replay::ReplayTxVerdict::Diverged(_)
            );
            if !compared {
                continue;
            }
            let diverged_on = |field: DivergenceField| {
                replay
                    .divergences
                    .iter()
                    .any(|d| d.tx_index == Some(entry.index) && d.field == field)
            };
            if diverged_on(DivergenceField::Status) {
                status.record_divergence();
            } else {
                status.record_match();
            }
            match entry.expected.and_then(|e| e.fee_lamports) {
                None => fee.record_not_compared(),
                Some(_) if diverged_on(DivergenceField::Fee) => fee.record_divergence(),
                Some(_) => fee.record_match(),
            }
        }
        let compute_units = FieldAccounting {
            compared: replay.cu_compared_txs,
            matched: replay.cu_matched_txs,
            diverged: replay.cu_diverged_txs,
            not_compared: replay.cu_not_compared_txs,
        };

        // Post-state comparison (balance / ownership / data).
        let derived_actual: Vec<PostStateAccount>;
        let actual_accounts: &[PostStateAccount] = match &input.actual_post {
            Some(actual) => actual,
            None => {
                derived_actual = replay
                    .final_balances
                    .iter()
                    .map(|(account, lamports)| PostStateAccount {
                        account: *account,
                        lamports: Some(*lamports),
                        owner: None,
                        data_hash: None,
                    })
                    .collect();
                &derived_actual
            }
        };
        let actual_by_id: BTreeMap<[u8; 32], &PostStateAccount> =
            actual_accounts.iter().map(|a| (a.account, a)).collect();
        let mut post_balance = FieldAccounting::default();
        let mut post_owner = FieldAccounting::default();
        let mut post_data = FieldAccounting::default();
        let mut post_divergences = 0usize;
        for expected in &input.expected_post {
            let actual = actual_by_id.get(&expected.account).copied();
            let mut push = |kind: CorpusDivergenceKind,
                            expected_s: String,
                            actual_s: String,
                            divergences: &mut Vec<CorpusDivergence>| {
                post_divergences += 1;
                divergences.push(CorpusDivergence {
                    slot: bundle.slot,
                    bundle_name: bundle.name.clone(),
                    tx_index: None,
                    account: Some(expected.account),
                    kind,
                    expected: expected_s,
                    actual: actual_s,
                    explanation: None,
                });
            };
            let mut pending: Vec<(CorpusDivergenceKind, String, String)> = Vec::new();
            compare_post_field(
                &mut post_balance,
                expected.lamports,
                actual,
                |a| a.lamports,
                |v| v.to_string(),
                &mut |e, a| pending.push((CorpusDivergenceKind::PostBalance, e, a)),
            );
            compare_post_field(
                &mut post_owner,
                expected.owner,
                actual,
                |a| a.owner,
                |v| to_hex(&v),
                &mut |e, a| pending.push((CorpusDivergenceKind::PostOwner, e, a)),
            );
            compare_post_field(
                &mut post_data,
                expected.data_hash,
                actual,
                |a| a.data_hash,
                |v| to_hex(&v),
                &mut |e, a| pending.push((CorpusDivergenceKind::PostData, e, a)),
            );
            for (kind, e, a) in pending {
                push(kind, e, a, &mut block_divergences);
            }
        }
        let extra_actual_post_accounts =
            if input.actual_post.is_some() && !input.expected_post.is_empty() {
                let expected_ids: BTreeSet<[u8; 32]> =
                    input.expected_post.iter().map(|a| a.account).collect();
                actual_accounts
                    .iter()
                    .filter(|a| !expected_ids.contains(&a.account))
                    .count()
            } else {
                0
            };

        let mut root = FieldAccounting::default();
        match replay.root_comparison {
            RootComparison::Matched => root.record_match(),
            RootComparison::Mismatched { .. } => root.record_divergence(),
            RootComparison::NotPinned
            | RootComparison::NotComparableUncovered { .. }
            | RootComparison::NotComparableSyntheticState
            | RootComparison::NotComparablePreStateOverCap => root.record_not_compared(),
        }

        let not_compared_other = replay
            .not_compared
            .saturating_sub(replay.not_compared_uncovered)
            .saturating_sub(replay.not_compared_missing_expected);
        blocks.push(CorpusBlockAccounting {
            bundle_name: bundle.name.clone(),
            cluster: bundle.cluster.clone(),
            provenance: bundle.provenance.clone(),
            synthetic: is_synthetic_bundle(bundle),
            slot: bundle.slot,
            total: replay.total,
            covered: replay.covered,
            uncovered: replay.uncovered,
            compared: replay.compared,
            matched: replay.matched_txs,
            diverged: replay.diverged_txs,
            not_compared: replay.not_compared,
            not_compared_uncovered: replay.not_compared_uncovered,
            not_compared_missing_expected: replay.not_compared_missing_expected,
            not_compared_other,
            reason_counts: replay
                .reason_counts
                .iter()
                .map(|(kind, count)| (kind.as_str().to_string(), *count))
                .collect(),
            status,
            fee,
            compute_units,
            cu_not_recorded: replay.cu_not_recorded_txs,
            post_balance,
            post_owner,
            post_data,
            root,
            extra_actual_post_accounts,
            replay_divergences,
            post_divergences,
        });
        divergences.extend(block_divergences);
    }

    let mut accounting = CorpusAccounting::default();
    for block in &blocks {
        accounting.blocks += 1;
        if block.synthetic {
            accounting.synthetic_blocks += 1;
            accounting.synthetic_total += block.total;
        } else {
            accounting.real_blocks += 1;
            accounting.real_total += block.total;
        }
        accounting.total += block.total;
        accounting.covered += block.covered;
        accounting.uncovered += block.uncovered;
        accounting.compared += block.compared;
        accounting.matched += block.matched;
        accounting.diverged += block.diverged;
        accounting.not_compared += block.not_compared;
        add_field(&mut accounting.status, block.status);
        add_field(&mut accounting.fee, block.fee);
        add_field(&mut accounting.compute_units, block.compute_units);
        add_field(&mut accounting.post_balance, block.post_balance);
        add_field(&mut accounting.post_owner, block.post_owner);
        add_field(&mut accounting.post_data, block.post_data);
        add_field(&mut accounting.root, block.root);
    }
    accounting.divergence_entries = divergences.len();
    accounting.unexplained_entries = divergences.len();
    accounting.explained_entries = 0;

    let mut report = CorpusReport {
        blocks,
        accounting,
        divergences,
        integrity_hex: String::new(),
    };
    report.integrity_hex = report.compute_integrity_hex();
    Ok(report)
}

/// Repeated corpus run: the same corpus replayed `repeats` times
/// must produce byte-identical sealed reports (determinism proof for
/// repeated real-block runs). `scaled_total_txs` is the exact
/// transaction count across all repeats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusRepeatReport {
    pub repeats: usize,
    pub deterministic: bool,
    pub scaled_total_txs: usize,
    pub report: CorpusReport,
}

pub fn run_corpus_repeated(
    inputs: &[CorpusBlockInput],
    repeats: usize,
) -> Result<CorpusRepeatReport, String> {
    if repeats == 0 || repeats > MAX_CORPUS_REPEATS {
        return Err(format!(
            "corpus repeat: repeats must be 1..={MAX_CORPUS_REPEATS}, got {repeats}"
        ));
    }
    let first = run_corpus(inputs)?;
    let mut deterministic = true;
    for _ in 1..repeats {
        let again = run_corpus(inputs)?;
        if again != first {
            deterministic = false;
        }
    }
    let scaled_total_txs = first
        .accounting
        .total
        .checked_mul(repeats)
        .ok_or("corpus repeat: scaled transaction count overflow")?;
    Ok(CorpusRepeatReport {
        repeats,
        deterministic,
        scaled_total_txs,
        report: first,
    })
}
