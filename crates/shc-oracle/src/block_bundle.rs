//! Real-block import bundles for external-oracle differential replay.
//!
//! A block bundle carries one block's transactions as raw wire bytes
//! (hex), in block order, with the slot they came from and, where the
//! exporter knows them, the outcome each transaction had on the source
//! chain (status, fee, compute units) and an optional expected final
//! root. The format is documented in `docs/ARCHITECTURE.md`.
//!
//! Format v1 caps one transaction at 1,232 wire bytes (the legacy/v0
//! packet limit), so a Solana v1 transaction — up to 4,096 bytes —
//! cannot be represented in it at all. Format v2 raises the per-tx cap
//! to 4,096 bytes and adds a required `integrity` line: SHA-256 (from
//! `shc_core::hash`, the FIPS 180-4 implementation pinned by NIST
//! vectors; no cryptography is implemented here) over the canonical
//! v2 serialization of everything before that line. That hash is
//! tamper-*evidence* against corruption or edits that do not recompute
//! it; it is not authentication, because anyone holding the file can
//! recompute it. Parsing accepts both versions; serializing emits v1
//! unless a transaction needs v2, so existing v1 bundles round-trip
//! byte-identically.
//!
//! Apart from that hash and Ed25519 precompile verification
//! (`shc_core::native_programs`, an established primitive — no
//! cryptography is implemented here) this module is self-contained.
//! It does three things and no more:
//!
//! 1. Parse/serialize the bundle text strictly and canonically
//!    ([`parse_block_bundle`], [`serialize_block_bundle`]).
//! 2. Classify each transaction against the covered subset — legacy
//!    or v0 messages whose every instruction is a System Program
//!    transfer or a strict-verified Ed25519 precompile instruction
//!    (exactly zero accounts, 1..=[`MAX_COVERED_ED25519_ENTRIES`]
//!    entries, every entry verified by
//!    `shc_core::native_programs::verify_ed25519_instruction` with
//!    cross-instruction references resolved against the whole
//!    transaction; the same shape `block_replay` executes), with
//!    lookup tables supplied in the bundle — and count, per reason,
//!    the transactions outside that subset ([`classify_block`]).
//!    Uncovered is reported, never silently dropped or counted as
//!    covered. An Ed25519 instruction that does not strict-verify is
//!    uncovered ([`UncoveredKind::UnsupportedEd25519Shape`]), not an
//!    execution failure: strict rejection does not prove canonical
//!    rejection. Secp256k1 and the Address Lookup Table program stay
//!    uncovered — no secp256k1/keccak verification primitive and no
//!    lookup-table state transition are modelled here, and shape
//!    classification alone is never coverage.
//! 3. Compare caller-supplied actual outcomes against the bundle's
//!    expected outcomes **only where the subset covers the transaction
//!    and an expectation exists** ([`compare_block_replay`]). A match
//!    therefore means "the compared covered subset matched", never
//!    "Hypercore reproduced the block" and never mainnet equivalence.
//!
//! Classification is structural, plus Ed25519 precompile entry
//! verification where that program is invoked. It does not verify
//! transaction signatures, check blockhash age or durable nonces, or
//! know account state, rent, or sysvars; a covered transaction can
//! still be rejected or fail at execution for those reasons. The expected root, when present, is in
//! Hypercore's own state-root definition; a source chain's blockhash
//! is recorded separately (`blockhash`) and is never compared as a
//! root.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Maximum number of lines accepted in one bundle.
pub const MAX_LINES: usize = 100_000;
/// Maximum length of one line in a format v1 bundle, in bytes. A
/// maximal v1 wire transaction is 1,232 bytes (2,464 hex characters)
/// plus outcome suffixes, so this only bounds parser work on hostile
/// input. Lines before the header (comments) use this cap in both
/// formats.
pub const MAX_LINE_BYTES: usize = 8_192;
/// Maximum length of one line after the header in a format v2 bundle:
/// a 4,096-byte transaction is 8,192 hex characters, plus index and
/// outcome suffixes.
pub const MAX_LINE_BYTES_V2: usize = 16_384;
/// Maximum number of transactions in one block bundle.
pub const MAX_TRANSACTIONS: usize = 20_000;
/// Maximum size of one wire transaction in a format v1 bundle, in
/// bytes (the legacy/v0 Solana packet limit).
pub const MAX_TX_BYTES: usize = 1_232;
/// Maximum size of one wire transaction in a format v2 bundle, in
/// bytes (the Solana v1 transaction limit, SIMD-0385). A transaction
/// larger than this is rejected, never truncated to fit.
pub const MAX_TX_BYTES_V2: usize = 4_096;
/// Oldest bundle format version this parser reads.
pub const BUNDLE_FORMAT_V1: u8 = 1;
/// Bundle format version that represents oversized (v1) transactions.
pub const BUNDLE_FORMAT_V2: u8 = 2;
/// Maximum number of lookup tables declared in one bundle.
pub const MAX_LOOKUPS: usize = 1_000;
/// Maximum number of addresses in one declared lookup table.
pub const MAX_LOOKUP_ADDRESSES: usize = 256;
/// Maximum static plus lookup-loaded accounts in a covered transaction.
pub const MAX_ACCOUNT_LOCKS: usize = 64;

/// The System Program id (32 zero bytes), whose transfer
/// instruction the covered subset includes.
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0; 32];

/// The Ed25519 signature-verification precompile id, whose
/// strict-verified instruction shape the covered subset includes
/// (see module docs). Re-exported so callers need not restate the
/// bytes; the definition lives in `shc_core::native_programs`.
pub use shc_core::native_programs::ED25519_PROGRAM_ID;

/// Maximum Ed25519 precompile entries in one covered instruction,
/// mirroring the cap `block_replay` enforces on the same shape.
/// Bounds verification work per instruction; an instruction over
/// the cap is uncovered, never partially verified.
pub const MAX_COVERED_ED25519_ENTRIES: usize = 32;

/// System Program transfer discriminant (u32 little-endian prefix of
/// the 12-byte instruction data: discriminant + lamports).
const SYSTEM_TRANSFER_DISCRIMINANT: u32 = 2;

// Hex

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Encode bytes as canonical lowercase hex (empty input, empty string).
pub fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decode canonical lowercase hex: even length, `0-9a-f` only.
///
/// Uppercase, odd length, `0x` prefixes, and whitespace are errors, so
/// one byte string has exactly one spelling in a bundle. The error
/// names the offending position where one exists.
pub fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!(
            "hex must have even length, got {} characters",
            bytes.len()
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in 0..bytes.len() / 2 {
        let hi = hex_value(bytes[2 * pair]).ok_or_else(|| {
            format!(
                "hex character at position {} must be lowercase (0-9, a-f), got '{}'",
                2 * pair,
                bytes[2 * pair] as char
            )
        })?;
        let lo = hex_value(bytes[2 * pair + 1]).ok_or_else(|| {
            format!(
                "hex character at position {} must be lowercase (0-9, a-f), got '{}'",
                2 * pair + 1,
                bytes[2 * pair + 1] as char
            )
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decode exactly 64 lowercase hex characters into 32 bytes.
pub fn decode_hex32(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 {
        return Err(format!(
            "must be exactly 64 lowercase hex characters, got {} characters",
            text.len()
        ));
    }
    let bytes = decode_hex(text)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// Bundle model

/// What happened to one transaction, expected or actual.
///
/// For a transaction imported from a real block, the exporter maps a
/// null `meta.err` to [`OutcomeStatus::Committed`] and a non-null one
/// to [`OutcomeStatus::ExecutionFailed`]; an included block transaction
/// was never [`OutcomeStatus::Rejected`] on the source chain, but the
/// status exists so local replay outcomes use the same vocabulary as
/// the wire-fixture pipeline statuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutcomeStatus {
    Committed,
    ExecutionFailed,
    Rejected,
}

impl OutcomeStatus {
    /// Canonical bundle spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            OutcomeStatus::Committed => "committed",
            OutcomeStatus::ExecutionFailed => "execution-failed",
            OutcomeStatus::Rejected => "rejected",
        }
    }

    /// Parse the canonical bundle spelling.
    pub fn parse(text: &str) -> Option<OutcomeStatus> {
        match text {
            "committed" => Some(OutcomeStatus::Committed),
            "execution-failed" => Some(OutcomeStatus::ExecutionFailed),
            "rejected" => Some(OutcomeStatus::Rejected),
            _ => None,
        }
    }
}

impl fmt::Display for OutcomeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One transaction outcome: status, plus fee and compute units where
/// known. `None` means "not recorded", never zero; comparison treats a
/// recorded expectation with no actual value as a mismatch, not a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxOutcome {
    pub status: OutcomeStatus,
    pub fee_lamports: Option<u64>,
    pub compute_units: Option<u64>,
}

impl TxOutcome {
    /// An outcome with only a status recorded.
    pub fn status_only(status: OutcomeStatus) -> TxOutcome {
        TxOutcome {
            status,
            fee_lamports: None,
            compute_units: None,
        }
    }
}

/// One transaction in a block bundle: raw wire bytes in block order,
/// plus its expected outcome where the exporter recorded one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTx {
    pub wire_bytes: Vec<u8>,
    pub expected: Option<TxOutcome>,
}

/// A parsed real-block bundle.
///
/// `cluster` and `provenance` are exporter-declared labels (for
/// example `mainnet-beta` / `getblock-export`, or `synthetic` /
/// `synthetic-example` for hand-built test data). The parser checks
/// their shape, not their truth: a bundle is only as trustworthy as
/// its exporter, and the labels exist so synthetic data can never be
/// mistaken for a real block by omission. `blockhash` is source-chain
/// metadata; `expected_root` is a Hypercore-definition state root and
/// is normally absent for imported blocks (see module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockBundle {
    pub name: String,
    pub cluster: String,
    pub provenance: String,
    pub slot: u64,
    pub parent_slot: Option<u64>,
    pub blockhash: Option<[u8; 32]>,
    /// Declared address-lookup-table contents, table id then addresses
    /// in table order. Trusted exporter data, as in wire bundles: a
    /// bundle proves resolution against what it declares, never that
    /// such a table exists on any chain.
    pub lookups: Vec<([u8; 32], Vec<[u8; 32]>)>,
    pub txs: Vec<BlockTx>,
    pub expected_root: Option<[u8; 32]>,
}

// Parsing and serialization

fn err(line: usize, message: impl fmt::Display) -> String {
    format!("line {line}: {message}")
}

/// Parse a canonical unsigned decimal: digits only, no sign, and no
/// leading zero unless the value is exactly `0`.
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

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 128
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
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

fn parse_label(token: &str, line: usize, what: &str) -> Result<String, String> {
    if !valid_label(token) {
        return Err(err(
            line,
            format!("{what} must be 1-128 characters of [A-Za-z0-9_-], got '{token}'"),
        ));
    }
    Ok(token.to_string())
}

fn parse_hex32(token: &str, line: usize, what: &str) -> Result<[u8; 32], String> {
    decode_hex32(token).map_err(|e| err(line, format!("{what} {e}")))
}

/// Parse the optional `expect=... fee=... cu=...` suffix of a `tx`
/// line. Suffixes must appear in that order, each at most once, and
/// `fee=`/`cu=` require `expect=`: a fee without a status is not an
/// outcome.
fn parse_tx_suffix(tokens: &[&str], line: usize) -> Result<Option<TxOutcome>, String> {
    let mut status: Option<OutcomeStatus> = None;
    let mut fee: Option<u64> = None;
    let mut cu: Option<u64> = None;
    // Canonical order ranks: expect < fee < cu, strictly increasing.
    let mut last_rank: Option<usize> = None;
    for token in tokens {
        let Some((key, value)) = token.split_once('=') else {
            return Err(err(
                line,
                format!(
                    "tx suffix must be expect=<status>, fee=<lamports>, or cu=<units>, got '{token}'"
                ),
            ));
        };
        let rank = match key {
            "expect" => 0,
            "fee" => 1,
            "cu" => 2,
            _ => {
                return Err(err(
                    line,
                    format!("unknown tx suffix '{key}=' (expected expect=, fee=, or cu=)"),
                ));
            }
        };
        if last_rank.is_some_and(|last| rank <= last) {
            return Err(err(
                line,
                "tx suffixes must appear once each, in expect= fee= cu= order",
            ));
        }
        last_rank = Some(rank);
        match key {
            "expect" => {
                status = Some(OutcomeStatus::parse(value).ok_or_else(|| {
                    err(
                        line,
                        format!(
                            "expected status must be 'committed', 'execution-failed', \
                             or 'rejected', got '{value}'"
                        ),
                    )
                })?);
            }
            "fee" => fee = Some(parse_u64(value, line, "expected fee")?),
            _ => cu = Some(parse_u64(value, line, "expected compute units")?),
        }
    }
    match status {
        Some(status) => Ok(Some(TxOutcome {
            status,
            fee_lamports: fee,
            compute_units: cu,
        })),
        None if fee.is_none() && cu.is_none() => Ok(None),
        None => Err(err(line, "fee=/cu= suffixes require an expect= status")),
    }
}

/// Parse a block bundle (format documented in `docs/ARCHITECTURE.md`).
///
/// Strict and canonical, mirroring the fixture parsers: fixed section
/// order, exact arity, canonical numbers/hex/labels, `tx` indices in
/// block order from 0, and every error naming its 1-based line number
/// (`line N: ...`), so the same input always fails the same way.
/// Wire bytes are not validated beyond hex shape and size here:
/// malformed or unsupported transactions are legitimate block content
/// and are decided by [`classify_block`], not rejected at import.
///
/// Both format versions parse through this entry point: v1 (per-tx cap
/// [`MAX_TX_BYTES`]) and v2 (per-tx cap [`MAX_TX_BYTES_V2`], required
/// `integrity` line verified before returning). Use
/// [`parse_block_bundle_versioned`] when the declared version itself
/// matters; [`BlockBundle`] deliberately does not carry it, so
/// re-serializing a v2 bundle whose transactions all fit v1 emits v1.
pub fn parse_block_bundle(text: &str) -> Result<BlockBundle, String> {
    parse_block_bundle_versioned(text).map(|(bundle, _version)| bundle)
}

/// Parse a block bundle and report its declared format version
/// ([`BUNDLE_FORMAT_V1`] or [`BUNDLE_FORMAT_V2`]). Same strictness and
/// integrity verification as [`parse_block_bundle`].
pub fn parse_block_bundle_versioned(text: &str) -> Result<(BlockBundle, u8), String> {
    // Section stages, in the only order directives may appear.
    const STAGE_HEADER: usize = 0;
    const STAGE_NAME: usize = 1;
    const STAGE_CLUSTER: usize = 2;
    const STAGE_PROVENANCE: usize = 3;
    const STAGE_SLOT: usize = 4;
    const STAGE_META: usize = 5; // parent-slot, then blockhash, each optional
    const STAGE_LOOKUP: usize = 6;
    const STAGE_TX: usize = 7;
    const STAGE_ROOT: usize = 8;
    const STAGE_INTEGRITY: usize = 9; // v2 only, required there
    const STAGE_END: usize = 10;

    let mut stage = STAGE_HEADER;
    let mut name: Option<String> = None;
    let mut cluster: Option<String> = None;
    let mut provenance: Option<String> = None;
    let mut slot: Option<u64> = None;
    let mut parent_slot: Option<u64> = None;
    let mut seen_parent_slot = false;
    let mut blockhash: Option<[u8; 32]> = None;
    let mut seen_blockhash = false;
    let mut lookups: Vec<([u8; 32], Vec<[u8; 32]>)> = Vec::new();
    let mut txs: Vec<BlockTx> = Vec::new();
    let mut expected_root: Option<[u8; 32]> = None;
    let mut format_version: Option<u8> = None;
    let mut integrity: Option<([u8; 32], usize)> = None;
    let mut seen_end = false;
    let mut last_line = 0usize;

    for (index, raw_line) in text.lines().enumerate() {
        let line = index + 1;
        last_line = line;
        if line > MAX_LINES {
            return Err(err(line, format!("bundle exceeds {MAX_LINES} lines")));
        }
        // The v2 line cap applies only after a v2 header; v1 bundles
        // and pre-header comments keep the original bound exactly.
        let max_line_bytes = if format_version == Some(BUNDLE_FORMAT_V2) {
            MAX_LINE_BYTES_V2
        } else {
            MAX_LINE_BYTES
        };
        if raw_line.len() > max_line_bytes {
            return Err(err(line, format!("line exceeds {max_line_bytes} bytes")));
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if seen_end {
            return Err(err(line, "unexpected content after 'end'"));
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let directive = tokens[0];

        match directive {
            "hypercore-block-bundle" => {
                if stage != STAGE_HEADER {
                    return Err(err(line, "duplicate 'hypercore-block-bundle' line"));
                }
                format_version = Some(match tokens.as_slice() {
                    ["hypercore-block-bundle", "1"] => BUNDLE_FORMAT_V1,
                    ["hypercore-block-bundle", "2"] => BUNDLE_FORMAT_V2,
                    _ => {
                        return Err(err(
                            line,
                            "first line must be exactly 'hypercore-block-bundle 1'                              or 'hypercore-block-bundle 2'",
                        ));
                    }
                });
                stage = STAGE_NAME;
            }
            "name" | "cluster" | "provenance" | "slot" => {
                let (want_stage, next_stage) = match directive {
                    "name" => (STAGE_NAME, STAGE_CLUSTER),
                    "cluster" => (STAGE_CLUSTER, STAGE_PROVENANCE),
                    "provenance" => (STAGE_PROVENANCE, STAGE_SLOT),
                    _ => (STAGE_SLOT, STAGE_META),
                };
                if stage < want_stage {
                    return Err(err(
                        line,
                        format!(
                            "'{directive}' is out of order: expected {} first",
                            match stage {
                                STAGE_HEADER => "'hypercore-block-bundle <1|2>'",
                                STAGE_NAME => "'name <bundle-name>'",
                                STAGE_CLUSTER => "'cluster <label>'",
                                STAGE_PROVENANCE => "'provenance <label>'",
                                _ => "'slot <slot>'",
                            }
                        ),
                    ));
                }
                if stage > want_stage {
                    return Err(err(
                        line,
                        format!("duplicate or misplaced '{directive}' line"),
                    ));
                }
                expect_arity(&tokens, 2, line, directive)?;
                match directive {
                    "name" => name = Some(parse_label(tokens[1], line, "bundle name")?),
                    "cluster" => cluster = Some(parse_label(tokens[1], line, "cluster label")?),
                    "provenance" => {
                        provenance = Some(parse_label(tokens[1], line, "provenance label")?)
                    }
                    _ => slot = Some(parse_u64(tokens[1], line, "slot")?),
                }
                stage = next_stage;
            }
            "parent-slot" | "blockhash" => {
                if stage < STAGE_META {
                    return Err(err(line, format!("'{directive}' must come after 'slot'")));
                }
                if stage > STAGE_META {
                    return Err(err(
                        line,
                        format!("'{directive}' lines must come before any 'lookup' or 'tx' line"),
                    ));
                }
                expect_arity(&tokens, 2, line, directive)?;
                if directive == "parent-slot" {
                    if seen_parent_slot {
                        return Err(err(line, "duplicate 'parent-slot' line"));
                    }
                    if seen_blockhash {
                        return Err(err(line, "'parent-slot' must come before 'blockhash'"));
                    }
                    let parent = parse_u64(tokens[1], line, "parent slot")?;
                    let slot_value = slot.expect("slot stage precedes meta stage");
                    if parent >= slot_value {
                        return Err(err(
                            line,
                            format!("parent slot {parent} must be less than slot {slot_value}"),
                        ));
                    }
                    parent_slot = Some(parent);
                    seen_parent_slot = true;
                } else {
                    if seen_blockhash {
                        return Err(err(line, "duplicate 'blockhash' line"));
                    }
                    blockhash = Some(parse_hex32(tokens[1], line, "blockhash")?);
                    seen_blockhash = true;
                }
            }
            "lookup" => {
                if stage < STAGE_META {
                    return Err(err(line, "'lookup' lines must come after 'slot'"));
                }
                if stage > STAGE_LOOKUP {
                    return Err(err(line, "'lookup' lines must come before any 'tx' line"));
                }
                stage = STAGE_LOOKUP;
                if tokens.len() < 3 {
                    return Err(err(
                        line,
                        "'lookup' takes a table id and at least one address",
                    ));
                }
                if lookups.len() >= MAX_LOOKUPS {
                    return Err(err(
                        line,
                        format!("bundle exceeds {MAX_LOOKUPS} lookup tables"),
                    ));
                }
                if tokens.len() - 2 > MAX_LOOKUP_ADDRESSES {
                    return Err(err(
                        line,
                        format!("lookup table exceeds {MAX_LOOKUP_ADDRESSES} addresses"),
                    ));
                }
                let table = parse_hex32(tokens[1], line, "lookup table id")?;
                if lookups.iter().any(|(existing, _)| *existing == table) {
                    return Err(err(
                        line,
                        format!("duplicate lookup table id '{}'", tokens[1]),
                    ));
                }
                let mut addresses = Vec::with_capacity(tokens.len() - 2);
                for token in &tokens[2..] {
                    addresses.push(parse_hex32(token, line, "lookup address")?);
                }
                lookups.push((table, addresses));
            }
            "tx" => {
                if stage < STAGE_META {
                    return Err(err(line, "'tx' lines must come after 'slot'"));
                }
                if stage > STAGE_TX {
                    return Err(err(
                        line,
                        "'tx' lines must come before 'expect-root', 'integrity', and 'end'",
                    ));
                }
                stage = STAGE_TX;
                if tokens.len() < 3 {
                    return Err(err(
                        line,
                        "'tx' takes an index, wire hex, and optional expect=/fee=/cu= suffixes",
                    ));
                }
                if txs.len() >= MAX_TRANSACTIONS {
                    return Err(err(
                        line,
                        format!("bundle exceeds {MAX_TRANSACTIONS} transactions"),
                    ));
                }
                let tx_index = parse_u64(tokens[1], line, "tx index")?;
                if tx_index != txs.len() as u64 {
                    return Err(err(
                        line,
                        format!(
                            "tx index must be {} (block order), got {tx_index}",
                            txs.len()
                        ),
                    ));
                }
                if tokens[2].is_empty() {
                    return Err(err(line, "tx wire bytes must be non-empty lowercase hex"));
                }
                let wire_bytes =
                    decode_hex(tokens[2]).map_err(|e| err(line, format!("tx wire bytes: {e}")))?;
                let max_tx_bytes = if format_version == Some(BUNDLE_FORMAT_V2) {
                    MAX_TX_BYTES_V2
                } else {
                    MAX_TX_BYTES
                };
                if wire_bytes.len() > max_tx_bytes {
                    return Err(err(
                        line,
                        format!(
                            "tx wire bytes are {} bytes, exceeding the {max_tx_bytes} \
                             byte limit of bundle format {}; refusing to truncate",
                            wire_bytes.len(),
                            format_version.unwrap_or(BUNDLE_FORMAT_V1)
                        ),
                    ));
                }
                let expected = parse_tx_suffix(&tokens[3..], line)?;
                txs.push(BlockTx {
                    wire_bytes,
                    expected,
                });
            }
            "expect-root" => {
                if stage < STAGE_META {
                    return Err(err(line, "'expect-root' must come after 'slot'"));
                }
                if stage >= STAGE_ROOT {
                    return Err(err(line, "duplicate 'expect-root' line"));
                }
                expect_arity(&tokens, 2, line, directive)?;
                expected_root = Some(parse_hex32(tokens[1], line, "expected root")?);
                stage = STAGE_ROOT;
            }
            "integrity" => {
                if format_version != Some(BUNDLE_FORMAT_V2) {
                    return Err(err(line, "'integrity' is only valid in bundle format 2"));
                }
                if stage < STAGE_META {
                    return Err(err(line, "'integrity' must come after 'slot'"));
                }
                if stage >= STAGE_INTEGRITY {
                    return Err(err(line, "duplicate 'integrity' line"));
                }
                expect_arity(&tokens, 2, line, directive)?;
                integrity = Some((parse_hex32(tokens[1], line, "integrity hash")?, line));
                stage = STAGE_INTEGRITY;
            }
            "end" => {
                if format_version == Some(BUNDLE_FORMAT_V2)
                    && stage >= STAGE_META
                    && integrity.is_none()
                {
                    return Err(err(
                        line,
                        "bundle format 2 requires an 'integrity <hex32>' line before 'end'",
                    ));
                }
                if stage < STAGE_META {
                    return Err(err(
                        line,
                        format!(
                            "'end' before the bundle header is complete: expected {} first",
                            match stage {
                                STAGE_HEADER => "'hypercore-block-bundle <1|2>'",
                                STAGE_NAME => "'name <bundle-name>'",
                                STAGE_CLUSTER => "'cluster <label>'",
                                STAGE_PROVENANCE => "'provenance <label>'",
                                _ => "'slot <slot>'",
                            }
                        ),
                    ));
                }
                expect_arity(&tokens, 1, line, directive)?;
                stage = STAGE_END;
                seen_end = true;
            }
            _ => {
                if stage == STAGE_HEADER {
                    return Err(err(
                        line,
                        "first line must be exactly 'hypercore-block-bundle 1' \
                         or 'hypercore-block-bundle 2'",
                    ));
                }
                return Err(err(line, format!("unknown directive '{directive}'")));
            }
        }
    }

    let eof_line = last_line + 1;
    if !seen_end {
        let missing = match stage {
            STAGE_HEADER => "empty bundle: missing 'hypercore-block-bundle <1|2>'",
            STAGE_NAME => "unexpected end of bundle: missing 'name' line",
            STAGE_CLUSTER => "unexpected end of bundle: missing 'cluster' line",
            STAGE_PROVENANCE => "unexpected end of bundle: missing 'provenance' line",
            STAGE_SLOT => "unexpected end of bundle: missing 'slot' line",
            _ => "unexpected end of bundle: missing 'end' line",
        };
        return Err(err(eof_line, missing));
    }

    let bundle = BlockBundle {
        name: name.expect("end implies name stage passed"),
        cluster: cluster.expect("end implies cluster stage passed"),
        provenance: provenance.expect("end implies provenance stage passed"),
        slot: slot.expect("end implies slot stage passed"),
        parent_slot,
        blockhash,
        lookups,
        txs,
        expected_root,
    };
    let version = format_version.expect("end implies header stage passed");
    if version == BUNDLE_FORMAT_V2 {
        // `end` already required the line; verify it against the
        // canonical re-serialization, so comments and whitespace in
        // the file do not affect the hash but every field, count,
        // order, and wire byte does.
        let (declared, integrity_line) = integrity.expect("v2 end implies integrity line present");
        let computed = bundle_integrity_hash(&bundle);
        if declared != computed {
            return Err(err(
                integrity_line,
                format!(
                    "integrity hash mismatch: declared {}, computed {} over the \
                     canonical bundle contents; the bundle was altered or \
                     corrupted after hashing (or the hash was not recomputed)",
                    encode_hex(&declared),
                    encode_hex(&computed)
                ),
            ));
        }
    }
    Ok((bundle, version))
}

/// The smallest bundle format version that can represent `bundle`:
/// [`BUNDLE_FORMAT_V2`] when any transaction exceeds the v1 cap,
/// otherwise [`BUNDLE_FORMAT_V1`]. A transaction over
/// [`MAX_TX_BYTES_V2`] fits neither; serialization still emits v2 for
/// it and parsing then rejects it, exactly as a hand-built bundle
/// violating the other format invariants does not parse back.
pub fn bundle_format_version(bundle: &BlockBundle) -> u8 {
    if bundle
        .txs
        .iter()
        .any(|tx| tx.wire_bytes.len() > MAX_TX_BYTES)
    {
        BUNDLE_FORMAT_V2
    } else {
        BUNDLE_FORMAT_V1
    }
}

/// Integrity hash of a bundle as format v2 defines it: SHA-256 over a
/// domain separator plus the canonical v2 serialization of every line
/// before `integrity` (header, labels, slot, lookups, transactions in
/// order with outcomes, expected root). Changing any field, count,
/// order, or wire byte changes the hash; comments and whitespace do
/// not, because the preimage is the canonical form. This is
/// tamper-evidence against corruption or edits that do not recompute
/// the hash — not authentication: anyone holding the file can
/// recompute it, so trust still comes from the exporter.
pub fn bundle_integrity_hash(bundle: &BlockBundle) -> [u8; 32] {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"hypercore-block-bundle-v2-integrity\0");
    preimage.extend_from_slice(serialize_bundle_prefix(bundle, BUNDLE_FORMAT_V2).as_bytes());
    shc_core::hash::sha256(&preimage)
}

/// Canonical serialization of everything before the `integrity`/`end`
/// lines, at the given format version.
fn serialize_bundle_prefix(bundle: &BlockBundle, version: u8) -> String {
    let mut out = String::new();
    out.push_str(&format!("hypercore-block-bundle {version}\n"));
    out.push_str(&format!("name {}\n", bundle.name));
    out.push_str(&format!("cluster {}\n", bundle.cluster));
    out.push_str(&format!("provenance {}\n", bundle.provenance));
    out.push_str(&format!("slot {}\n", bundle.slot));
    if let Some(parent_slot) = bundle.parent_slot {
        out.push_str(&format!("parent-slot {parent_slot}\n"));
    }
    if let Some(blockhash) = &bundle.blockhash {
        out.push_str(&format!("blockhash {}\n", encode_hex(blockhash)));
    }
    for (table, addresses) in &bundle.lookups {
        out.push_str(&format!("lookup {}", encode_hex(table)));
        for address in addresses {
            out.push_str(&format!(" {}", encode_hex(address)));
        }
        out.push('\n');
    }
    for (index, tx) in bundle.txs.iter().enumerate() {
        out.push_str(&format!("tx {index} {}", encode_hex(&tx.wire_bytes)));
        if let Some(expected) = &tx.expected {
            out.push_str(&format!(" expect={}", expected.status));
            if let Some(fee) = expected.fee_lamports {
                out.push_str(&format!(" fee={fee}"));
            }
            if let Some(cu) = expected.compute_units {
                out.push_str(&format!(" cu={cu}"));
            }
        }
        out.push('\n');
    }
    if let Some(root) = &bundle.expected_root {
        out.push_str(&format!("expect-root {}\n", encode_hex(root)));
    }
    out
}

/// Serialize a bundle in canonical form at the smallest version that
/// represents it ([`bundle_format_version`]): v1 byte-identically to
/// the original format when every transaction fits, v2 with its
/// `integrity` line when one does not. Oversized transactions are
/// written in full, never truncated.
///
/// For any bundle produced by [`parse_block_bundle`] whose version was
/// minimal, `parse_block_bundle(&serialize_block_bundle(&bundle))`
/// yields the same bundle and serializing again yields identical
/// text. Comments are not preserved. Hand-built bundles must satisfy
/// the format invariants (valid labels, parent slot below slot,
/// non-empty wire bytes within [`MAX_TX_BYTES_V2`], lookup tables with
/// at least one address) for the output to parse back.
pub fn serialize_block_bundle(bundle: &BlockBundle) -> String {
    match bundle_format_version(bundle) {
        BUNDLE_FORMAT_V2 => serialize_block_bundle_v2(bundle),
        _ => {
            let mut out = serialize_bundle_prefix(bundle, BUNDLE_FORMAT_V1);
            out.push_str("end\n");
            out
        }
    }
}

/// Serialize a bundle as format v2 unconditionally, including the
/// `integrity` line, even when every transaction would fit v1. Use
/// this when the integrity hash must travel with the file regardless
/// of transaction sizes.
pub fn serialize_block_bundle_v2(bundle: &BlockBundle) -> String {
    let mut out = serialize_bundle_prefix(bundle, BUNDLE_FORMAT_V2);
    out.push_str(&format!(
        "integrity {}\n",
        encode_hex(&bundle_integrity_hash(bundle))
    ));
    out.push_str("end\n");
    out
}

// Coverage classification

/// Why a transaction is outside the covered subset, as a countable
/// kind. One transaction can carry several kinds (for example two
/// unsupported programs); summary counts count each transaction once
/// per kind, so kind counts can sum to more than the uncovered
/// transaction count. That is stated, not hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UncoveredKind {
    /// Wire bytes are not a structurally valid legacy/v0 transaction
    /// under the local sanitizer's rules (truncated, trailing bytes,
    /// non-canonical shortvec, bad header, duplicate static keys,
    /// signature-count mismatch, index out of range, too many
    /// accounts, no instructions, oversized, ...).
    MalformedWire,
    /// Versioned message with a version other than 0 (for example v1).
    UnsupportedVersion,
    /// An instruction invokes a program other than the System Program
    /// or the Ed25519 precompile (this includes compute-budget
    /// instructions, so priority-fee transactions are uncovered, not
    /// approximated, and the Secp256k1 precompile and Address Lookup
    /// Table program, whose semantics are not modelled here).
    UnsupportedProgram,
    /// A System Program instruction that is not a well-formed transfer
    /// (data not exactly discriminant 2 + lamports, or not exactly two
    /// account indices).
    UnsupportedSystemInstruction,
    /// An Ed25519 precompile instruction outside the covered
    /// strict-verified shape: accounts present, zero entries, over
    /// [`MAX_COVERED_ED25519_ENTRIES`] entries, malformed offsets, or
    /// an entry that does not strict-verify. Uncovered, never an
    /// execution failure and never covered on shape alone.
    UnsupportedEd25519Shape,
    /// The bundle declares no contents for a lookup table the message
    /// references, so loaded accounts cannot be resolved.
    LookupTableMissing,
    /// A lookup index is past the end of the declared table contents.
    LookupIndexOutOfRange,
    /// Resolved account keys (static plus loaded) contain a duplicate.
    DuplicateResolvedAccount,
    /// A transfer source is not a signer of the transaction.
    TransferSourceNotSigner,
    /// A transfer source or destination is not writable.
    TransferAccountNotWritable,
}

impl UncoveredKind {
    /// Stable kebab-case label for reports.
    pub fn as_str(self) -> &'static str {
        match self {
            UncoveredKind::MalformedWire => "malformed-wire",
            UncoveredKind::UnsupportedVersion => "unsupported-version",
            UncoveredKind::UnsupportedProgram => "unsupported-program",
            UncoveredKind::UnsupportedSystemInstruction => "unsupported-system-instruction",
            UncoveredKind::UnsupportedEd25519Shape => "unsupported-ed25519-shape",
            UncoveredKind::LookupTableMissing => "lookup-table-missing",
            UncoveredKind::LookupIndexOutOfRange => "lookup-index-out-of-range",
            UncoveredKind::DuplicateResolvedAccount => "duplicate-resolved-account",
            UncoveredKind::TransferSourceNotSigner => "transfer-source-not-signer",
            UncoveredKind::TransferAccountNotWritable => "transfer-account-not-writable",
        }
    }
}

impl fmt::Display for UncoveredKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One uncovered reason on one transaction: a countable kind plus a
/// deterministic human-readable detail (instruction index, program id
/// hex, table id hex, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncoveredReason {
    pub kind: UncoveredKind,
    pub detail: String,
}

/// Coverage verdict for one transaction. Covered exactly when
/// `reasons` is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxCoverage {
    pub index: usize,
    pub reasons: Vec<UncoveredReason>,
}

impl TxCoverage {
    pub fn covered(&self) -> bool {
        self.reasons.is_empty()
    }
}

/// Coverage over a whole block bundle.
///
/// `covered + uncovered == total` always. `reason_counts` counts each
/// uncovered transaction once per distinct kind it carries, so its
/// values can sum above `uncovered`; both numbers are reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageSummary {
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    pub reason_counts: BTreeMap<UncoveredKind, usize>,
    pub per_tx: Vec<TxCoverage>,
}

/// Bounds-checked cursor over wire bytes. Every failure is a
/// deterministic detail string for [`UncoveredKind::MalformedWire`].
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let byte = *self.bytes.get(self.pos).ok_or("input truncated")?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], String> {
        if self.remaining() < len {
            return Err("input truncated".to_string());
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn read_array32(&mut self) -> Result<[u8; 32], String> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.read_exact(32)?);
        Ok(out)
    }

    /// Canonical Solana shortvec (compact-u16): 1-3 bytes, seven
    /// payload bits per byte; a multi-byte encoding whose final group
    /// is zero could have been shorter and is malformed here, matching
    /// the local sanitizer.
    fn read_shortvec(&mut self) -> Result<usize, String> {
        let mut value: u32 = 0;
        for group in 0..3 {
            let byte = self.read_u8()?;
            let low = byte & 0x7f;
            if group == 2 && (byte & 0x80 != 0 || low > 0x03) {
                return Err("shortvec length exceeds compact-u16 range".to_string());
            }
            value |= (low as u32) << (7 * group);
            if byte & 0x80 == 0 {
                if group > 0 && low == 0 {
                    return Err("shortvec length is not canonically encoded".to_string());
                }
                return Ok(value as usize);
            }
        }
        Err("shortvec length exceeds compact-u16 range".to_string())
    }

    fn read_indices(&mut self) -> Result<Vec<u8>, String> {
        let count = self.read_shortvec()?;
        Ok(self.read_exact(count)?.to_vec())
    }
}

struct InspectedInstruction {
    program_id_index: u8,
    account_indices: Vec<u8>,
    data: Vec<u8>,
}

struct InspectedLookup {
    table: [u8; 32],
    writable_indices: Vec<u8>,
    readonly_indices: Vec<u8>,
}

/// The structural facts classification needs, extracted without
/// verifying signatures or resolving lookup contents.
struct InspectedTx {
    num_required_signatures: usize,
    num_readonly_signed: usize,
    num_readonly_unsigned: usize,
    account_keys: Vec<[u8; 32]>,
    instructions: Vec<InspectedInstruction>,
    lookups: Vec<InspectedLookup>,
}

impl InspectedTx {
    fn loaded_count(&self) -> usize {
        self.lookups
            .iter()
            .map(|l| l.writable_indices.len() + l.readonly_indices.len())
            .sum()
    }

    fn total_accounts(&self) -> usize {
        self.account_keys.len() + self.loaded_count()
    }

    /// Signer flag per resolved position: static signers first, loaded
    /// accounts are never signers.
    fn signer_flags(&self) -> Vec<bool> {
        let mut flags = vec![false; self.total_accounts()];
        for flag in flags
            .iter_mut()
            .take(self.num_required_signatures.min(self.account_keys.len()))
        {
            *flag = true;
        }
        flags
    }

    /// Writable flag per resolved position, in canonical loaded order
    /// (static, then all writable loaded, then all readonly loaded).
    /// Computable from the message alone, without table contents.
    fn writable_flags(&self) -> Vec<bool> {
        let keys = self.account_keys.len();
        let required = self.num_required_signatures;
        let mut flags = Vec::with_capacity(self.total_accounts());
        for index in 0..keys {
            let writable = if index < required {
                index < required.saturating_sub(self.num_readonly_signed)
            } else {
                index < keys.saturating_sub(self.num_readonly_unsigned)
            };
            flags.push(writable);
        }
        for lookup in &self.lookups {
            flags.extend(std::iter::repeat_n(true, lookup.writable_indices.len()));
        }
        for lookup in &self.lookups {
            flags.extend(std::iter::repeat_n(false, lookup.readonly_indices.len()));
        }
        flags
    }
}

fn malformed(detail: impl Into<String>) -> Vec<UncoveredReason> {
    vec![UncoveredReason {
        kind: UncoveredKind::MalformedWire,
        detail: detail.into(),
    }]
}

/// Structural inspection mirroring the local sanitizer's rules.
/// `Err` carries exactly one reason: malformed wire, or an unsupported
/// message version (whose layout this subset does not attempt to read).
fn inspect_wire(wire_bytes: &[u8]) -> Result<InspectedTx, Vec<UncoveredReason>> {
    if wire_bytes.is_empty() {
        return Err(malformed("empty input"));
    }
    if wire_bytes.len() > MAX_TX_BYTES_V2 {
        return Err(malformed(format!(
            "input of {} bytes exceeds maximum transaction size {MAX_TX_BYTES_V2}",
            wire_bytes.len()
        )));
    }
    // A Solana v1 transaction starts with version byte 0x81 and
    // carries signatures at the tail (SIMD-0385); it is outside this
    // classifier's legacy/v0 subset at any size up to the v1 cap, so
    // report it as unsupported-version, never as malformed or covered.
    // (A legacy/v0 signature-count shortvec cannot start with 0x81:
    // that would claim over 127 signatures.)
    if wire_bytes[0] == 0x81 {
        return Err(vec![UncoveredReason {
            kind: UncoveredKind::UnsupportedVersion,
            detail: format!(
                "unsupported transaction version 1 ({} bytes)",
                wire_bytes.len()
            ),
        }]);
    }
    if wire_bytes.len() > MAX_TX_BYTES {
        return Err(malformed(format!(
            "input of {} bytes exceeds maximum legacy/v0 transaction size {MAX_TX_BYTES}",
            wire_bytes.len()
        )));
    }
    let mut reader = Reader::new(wire_bytes);
    let signature_count = reader.read_shortvec().map_err(malformed)?;
    if signature_count == 0 {
        return Err(malformed("transaction has no signatures"));
    }
    if signature_count.saturating_mul(64) > reader.remaining() {
        return Err(malformed("input truncated"));
    }
    reader.read_exact(signature_count * 64).map_err(malformed)?;
    if reader.remaining() == 0 {
        return Err(malformed("input truncated"));
    }

    // A first message byte with the high bit set is a version prefix;
    // 0x80 is version 0. Otherwise it is the header's first field.
    let first = reader.read_u8().map_err(malformed)?;
    let (is_v0, num_required_signatures) = if first & 0x80 != 0 {
        if first != 0x80 {
            return Err(vec![UncoveredReason {
                kind: UncoveredKind::UnsupportedVersion,
                detail: format!("unsupported message version {}", first & 0x7f),
            }]);
        }
        (true, reader.read_u8().map_err(malformed)? as usize)
    } else {
        (false, first as usize)
    };
    let num_readonly_signed = reader.read_u8().map_err(malformed)? as usize;
    let num_readonly_unsigned = reader.read_u8().map_err(malformed)? as usize;

    let account_key_count = reader.read_shortvec().map_err(malformed)?;
    if account_key_count == 0 {
        return Err(malformed("message has no account keys"));
    }
    if account_key_count > MAX_ACCOUNT_LOCKS {
        return Err(malformed(format!(
            "account count {account_key_count} exceeds maximum {MAX_ACCOUNT_LOCKS}"
        )));
    }
    let mut account_keys = Vec::with_capacity(account_key_count);
    let mut seen_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
    for _ in 0..account_key_count {
        let key = reader.read_array32().map_err(malformed)?;
        if !seen_keys.insert(key) {
            return Err(malformed("duplicate account key"));
        }
        account_keys.push(key);
    }
    if num_required_signatures == 0 {
        return Err(malformed(
            "invalid message header: num_required_signatures must be at least 1",
        ));
    }
    if num_required_signatures > account_keys.len() {
        return Err(malformed(
            "invalid message header: num_required_signatures exceeds account key count",
        ));
    }
    if num_readonly_signed >= num_required_signatures {
        return Err(malformed(
            "invalid message header: readonly signed accounts must leave the fee payer writable",
        ));
    }
    if num_readonly_unsigned > account_keys.len() - num_required_signatures {
        return Err(malformed(
            "invalid message header: num_readonly_unsigned_accounts exceeds unsigned account key count",
        ));
    }
    if signature_count != num_required_signatures {
        return Err(malformed(format!(
            "signature count {signature_count} does not match required signatures {num_required_signatures}"
        )));
    }

    // Recent blockhash: presence checked, value not judged here.
    reader.read_array32().map_err(malformed)?;

    let instruction_count = reader.read_shortvec().map_err(malformed)?;
    if instruction_count == 0 {
        return Err(malformed("message has no instructions"));
    }
    let mut instructions = Vec::new();
    for _ in 0..instruction_count {
        let program_id_index = reader.read_u8().map_err(malformed)?;
        let account_indices = reader.read_indices().map_err(malformed)?;
        let data_len = reader.read_shortvec().map_err(malformed)?;
        if data_len > MAX_TX_BYTES {
            return Err(malformed(format!(
                "instruction data length {data_len} exceeds maximum transaction size {MAX_TX_BYTES}"
            )));
        }
        let data = reader.read_exact(data_len).map_err(malformed)?.to_vec();
        instructions.push(InspectedInstruction {
            program_id_index,
            account_indices,
            data,
        });
    }

    let mut lookups = Vec::new();
    if is_v0 {
        let lookup_count = reader.read_shortvec().map_err(malformed)?;
        let mut seen_tables: BTreeSet<[u8; 32]> = BTreeSet::new();
        for _ in 0..lookup_count {
            let table = reader.read_array32().map_err(malformed)?;
            if !seen_tables.insert(table) {
                return Err(malformed("duplicate lookup table"));
            }
            let writable_indices = reader.read_indices().map_err(malformed)?;
            let readonly_indices = reader.read_indices().map_err(malformed)?;
            let mut seen_indices: BTreeSet<u8> = BTreeSet::new();
            for index in writable_indices.iter().chain(readonly_indices.iter()) {
                if !seen_indices.insert(*index) {
                    return Err(malformed("lookup index repeated within one address lookup"));
                }
            }
            lookups.push(InspectedLookup {
                table,
                writable_indices,
                readonly_indices,
            });
        }
    }

    if reader.remaining() != 0 {
        return Err(malformed("trailing bytes after final field"));
    }

    let inspected = InspectedTx {
        num_required_signatures,
        num_readonly_signed,
        num_readonly_unsigned,
        account_keys,
        instructions,
        lookups,
    };
    if inspected.total_accounts() > MAX_ACCOUNT_LOCKS {
        return Err(malformed(format!(
            "account count {} exceeds maximum {MAX_ACCOUNT_LOCKS}",
            inspected.total_accounts()
        )));
    }
    let total = inspected.total_accounts();
    for instruction in &inspected.instructions {
        if instruction.program_id_index as usize >= inspected.account_keys.len() {
            return Err(malformed(format!(
                "program index {} out of range for {} static account keys",
                instruction.program_id_index,
                inspected.account_keys.len()
            )));
        }
        for index in &instruction.account_indices {
            if *index as usize >= total {
                return Err(malformed(format!(
                    "account index {index} out of range for {total} accounts"
                )));
            }
        }
    }
    Ok(inspected)
}

/// Covered Ed25519 precompile shape, mirroring `block_replay`:
/// exactly zero accounts, 1..=[`MAX_COVERED_ED25519_ENTRIES`]
/// entries (cap checked before any verification work), and every
/// entry strict-verified. `Err` is the uncovered detail; a strict
/// failure is uncovered, never an execution failure, because strict
/// rejection does not prove canonical rejection.
fn covered_ed25519_shape(
    instruction: &InspectedInstruction,
    all_datas: &[&[u8]],
    ix_index: usize,
) -> Result<(), String> {
    use shc_core::native_programs::{parse_ed25519_instruction, verify_ed25519_instruction};
    if !instruction.account_indices.is_empty() {
        return Err(format!(
            "instruction {ix_index}: ed25519-precompile with {} accounts is \
             outside the covered shape (exactly 0 accounts)",
            instruction.account_indices.len()
        ));
    }
    let parsed = parse_ed25519_instruction(&instruction.data).map_err(|error| {
        format!(
            "instruction {ix_index}: ed25519-precompile malformed shape ({error}); \
             not covered"
        )
    })?;
    if parsed.entries.is_empty() {
        return Err(format!(
            "instruction {ix_index}: ed25519-precompile with zero entries is \
             outside the covered shape"
        ));
    }
    if parsed.entries.len() > MAX_COVERED_ED25519_ENTRIES {
        return Err(format!(
            "instruction {ix_index}: ed25519-precompile with {} entries exceeds \
             the covered cap of {MAX_COVERED_ED25519_ENTRIES} entries; not covered",
            parsed.entries.len()
        ));
    }
    verify_ed25519_instruction(&instruction.data, all_datas, ix_index).map_err(|error| {
        format!(
            "instruction {ix_index}: ed25519-precompile did not strict-verify \
             ({error}); strict rejection is not a canonical verdict, so it is \
             not covered"
        )
    })?;
    Ok(())
}

/// Classify one transaction against the covered subset, resolving
/// lookup tables against the bundle's declared `lookups`.
///
/// Covered means: legacy or v0, structurally valid under the local
/// sanitizer's rules, every referenced lookup table declared with all
/// indices in range, resolved accounts unique, and every instruction
/// either a System Program transfer whose source signs and whose
/// source and destination are writable, or an Ed25519 precompile
/// instruction in the covered strict-verified shape (zero accounts,
/// 1..=[`MAX_COVERED_ED25519_ENTRIES`] entries, every entry
/// strict-verified against the transaction's instruction datas).
/// Anything else is uncovered with every
/// applicable reason collected (not just the first), in deterministic
/// order: lookup reasons in message order, then duplicate-resolved,
/// then per-instruction reasons in instruction order.
pub fn classify_tx(
    index: usize,
    wire_bytes: &[u8],
    lookups: &[([u8; 32], Vec<[u8; 32]>)],
) -> TxCoverage {
    let inspected = match inspect_wire(wire_bytes) {
        Ok(inspected) => inspected,
        Err(reasons) => return TxCoverage { index, reasons },
    };

    let mut reasons: Vec<UncoveredReason> = Vec::new();

    // Resolve loaded accounts where the bundle declares the table.
    // `resolved` stays `None` if any table is missing or an index is
    // out of range; signer/writable flags do not need the contents.
    let declared: BTreeMap<&[u8; 32], &Vec<[u8; 32]>> = lookups
        .iter()
        .map(|(table, addresses)| (table, addresses))
        .collect();
    let mut resolved: Option<Vec<[u8; 32]>> = Some(inspected.account_keys.clone());
    let mut loaded_writable: Vec<[u8; 32]> = Vec::new();
    let mut loaded_readonly: Vec<[u8; 32]> = Vec::new();
    for lookup in &inspected.lookups {
        match declared.get(&lookup.table) {
            None => {
                reasons.push(UncoveredReason {
                    kind: UncoveredKind::LookupTableMissing,
                    detail: format!(
                        "no contents declared for lookup table {}",
                        encode_hex(&lookup.table)
                    ),
                });
                resolved = None;
            }
            Some(addresses) => {
                for (indices, sink) in [
                    (&lookup.writable_indices, &mut loaded_writable),
                    (&lookup.readonly_indices, &mut loaded_readonly),
                ] {
                    for &table_index in indices {
                        match addresses.get(table_index as usize) {
                            Some(address) => sink.push(*address),
                            None => {
                                reasons.push(UncoveredReason {
                                    kind: UncoveredKind::LookupIndexOutOfRange,
                                    detail: format!(
                                        "lookup index {table_index} out of range for table {} with {} entries",
                                        encode_hex(&lookup.table),
                                        addresses.len()
                                    ),
                                });
                                resolved = None;
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(keys) = &mut resolved {
        keys.extend(loaded_writable);
        keys.extend(loaded_readonly);
        let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        for key in keys.iter() {
            if !seen.insert(*key) {
                reasons.push(UncoveredReason {
                    kind: UncoveredKind::DuplicateResolvedAccount,
                    detail: format!("resolved account {} appears twice", encode_hex(key)),
                });
                break;
            }
        }
    }

    let signer = inspected.signer_flags();
    let writable = inspected.writable_flags();
    // Ed25519 entries may reference slices of other instructions'
    // data; verification resolves against the whole transaction.
    let all_datas: Vec<&[u8]> = inspected
        .instructions
        .iter()
        .map(|ix| ix.data.as_slice())
        .collect();
    for (ix_index, instruction) in inspected.instructions.iter().enumerate() {
        let program = inspected.account_keys[instruction.program_id_index as usize];
        if program == ED25519_PROGRAM_ID {
            if let Err(detail) = covered_ed25519_shape(instruction, &all_datas, ix_index) {
                reasons.push(UncoveredReason {
                    kind: UncoveredKind::UnsupportedEd25519Shape,
                    detail,
                });
            }
            continue;
        }
        if program != SYSTEM_PROGRAM_ID {
            reasons.push(UncoveredReason {
                kind: UncoveredKind::UnsupportedProgram,
                detail: format!(
                    "instruction {ix_index}: unsupported program {}",
                    encode_hex(&program)
                ),
            });
            continue;
        }
        let well_formed_transfer = instruction.data.len() == 12
            && u32::from_le_bytes(
                instruction.data[0..4]
                    .try_into()
                    .expect("length checked above"),
            ) == SYSTEM_TRANSFER_DISCRIMINANT
            && instruction.account_indices.len() == 2;
        if !well_formed_transfer {
            reasons.push(UncoveredReason {
                kind: UncoveredKind::UnsupportedSystemInstruction,
                detail: format!("instruction {ix_index}: only system transfers are covered"),
            });
            continue;
        }
        let from_index = instruction.account_indices[0] as usize;
        let to_index = instruction.account_indices[1] as usize;
        if !signer[from_index] {
            reasons.push(UncoveredReason {
                kind: UncoveredKind::TransferSourceNotSigner,
                detail: format!("instruction {ix_index}: transfer source is not a signer"),
            });
        }
        if !writable[from_index] || !writable[to_index] {
            reasons.push(UncoveredReason {
                kind: UncoveredKind::TransferAccountNotWritable,
                detail: format!(
                    "instruction {ix_index}: transfer source or destination is not writable"
                ),
            });
        }
    }

    TxCoverage { index, reasons }
}

/// Classify every transaction in a bundle and count coverage honestly:
/// covered, uncovered, and per-kind reason counts (see
/// [`CoverageSummary`] for the counting rule).
pub fn classify_block(bundle: &BlockBundle) -> CoverageSummary {
    let per_tx: Vec<TxCoverage> = bundle
        .txs
        .iter()
        .enumerate()
        .map(|(index, tx)| classify_tx(index, &tx.wire_bytes, &bundle.lookups))
        .collect();
    let covered = per_tx.iter().filter(|tx| tx.covered()).count();
    let mut reason_counts: BTreeMap<UncoveredKind, usize> = BTreeMap::new();
    for tx in &per_tx {
        let kinds: BTreeSet<UncoveredKind> = tx.reasons.iter().map(|r| r.kind).collect();
        for kind in kinds {
            *reason_counts.entry(kind).or_insert(0) += 1;
        }
    }
    CoverageSummary {
        total: per_tx.len(),
        covered,
        uncovered: per_tx.len() - covered,
        reason_counts,
        per_tx,
    }
}

// Replay comparison model

/// Why a transaction's outcome was not compared. Not compared is a
/// reported outcome, never a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotComparedReason {
    /// Outside the covered subset; its actual outcome (the local
    /// pipeline would reject it as unsupported) says nothing about
    /// the source chain's outcome.
    Uncovered,
    /// Covered, but the bundle records no expected outcome.
    MissingExpected,
    /// Covered with an expectation, but the caller supplied no actual
    /// outcome for this index.
    MissingActual,
}

impl NotComparedReason {
    pub fn as_str(self) -> &'static str {
        match self {
            NotComparedReason::Uncovered => "uncovered",
            NotComparedReason::MissingExpected => "missing-expected",
            NotComparedReason::MissingActual => "missing-actual",
        }
    }
}

/// Per-transaction replay verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxVerdict {
    /// Compared and every recorded field matched.
    Match,
    /// Compared and at least one field differed; one message per
    /// differing field.
    Mismatch(Vec<String>),
    /// Not compared, with the reason.
    NotCompared(NotComparedReason),
}

/// One transaction's replay entry, in block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxReplayEntry {
    pub index: usize,
    pub covered: bool,
    pub verdict: TxVerdict,
}

/// What happened with the optional expected root.
///
/// A root is only comparable when every transaction is covered:
/// replaying a subset cannot reproduce a whole block's final state,
/// so with any uncovered transaction the root is
/// [`RootVerdict::NotComparableUncovered`], neither a match nor a
/// mismatch. Even then, the bundle carries no initial state, so a
/// root comparison also assumes the caller's replay started from the
/// correct pre-block state in Hypercore's state model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootVerdict {
    NotPinned,
    Matched,
    Mismatched {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// Pinned and fully covered, but the caller supplied no actual root.
    MissingActual {
        expected: [u8; 32],
    },
    NotComparableUncovered {
        uncovered: usize,
    },
}

/// Overall replay verdict. There is deliberately no "block matched"
/// variant: the strongest claim available is that the compared
/// covered subset matched, with `fully_compared` saying whether that
/// subset was the whole block (and the root, if pinned, matched).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerdict {
    /// At least one compared field (or the root, or an extra actual
    /// outcome) disagreed.
    MismatchesFound,
    /// Everything compared matched. `fully_compared` is true only
    /// when every transaction was compared and a pinned root matched;
    /// otherwise part of the block was not verified at all.
    ComparedSubsetMatched { fully_compared: bool },
    /// Nothing was compared (no covered transaction with both an
    /// expectation and an actual outcome, and no root comparison).
    NothingCompared,
}

/// Result of comparing actual replay outcomes against a block bundle.
///
/// Counts are exact and partition the block:
/// `compared + not_compared == total`, and
/// `matched_txs + mismatched_txs == compared`. `mismatches` holds one
/// message per differing field, plus root and extra-actual messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    pub slot: u64,
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    pub reason_counts: BTreeMap<UncoveredKind, usize>,
    pub compared: usize,
    pub matched_txs: usize,
    pub mismatched_txs: usize,
    pub not_compared: usize,
    pub not_compared_uncovered: usize,
    pub not_compared_missing_expected: usize,
    pub not_compared_missing_actual: usize,
    /// Actual outcomes supplied beyond the block's transaction count.
    pub extra_actual: usize,
    pub entries: Vec<TxReplayEntry>,
    pub root: RootVerdict,
    pub mismatches: Vec<String>,
    pub verdict: ReplayVerdict,
}

/// Compare actual outcomes against a bundle's expectations, only
/// where the covered subset covers the transaction.
///
/// `actual[i]` is the caller's replay outcome for block transaction
/// `i` (`None` where replay produced or recorded none); entries past
/// the block length are counted as `extra_actual` mismatches, never
/// ignored. Status always compares; fee and compute units compare
/// where the expectation records them, and a recorded expectation
/// with no actual value is a mismatch. Actual outcomes for uncovered
/// transactions are not compared (see
/// [`NotComparedReason::Uncovered`]).
pub fn compare_block_replay(
    bundle: &BlockBundle,
    actual: &[Option<TxOutcome>],
    actual_root: Option<[u8; 32]>,
) -> ReplayReport {
    let coverage = classify_block(bundle);
    let mut entries: Vec<TxReplayEntry> = Vec::with_capacity(bundle.txs.len());
    let mut mismatches: Vec<String> = Vec::new();
    let mut compared = 0usize;
    let mut matched_txs = 0usize;
    let mut mismatched_txs = 0usize;
    let mut not_compared_uncovered = 0usize;
    let mut not_compared_missing_expected = 0usize;
    let mut not_compared_missing_actual = 0usize;

    for (index, tx) in bundle.txs.iter().enumerate() {
        let covered = coverage.per_tx[index].covered();
        let verdict = if !covered {
            not_compared_uncovered += 1;
            TxVerdict::NotCompared(NotComparedReason::Uncovered)
        } else if tx.expected.is_none() {
            not_compared_missing_expected += 1;
            TxVerdict::NotCompared(NotComparedReason::MissingExpected)
        } else if actual.get(index).copied().flatten().is_none() {
            not_compared_missing_actual += 1;
            TxVerdict::NotCompared(NotComparedReason::MissingActual)
        } else {
            let expected = tx.expected.expect("checked above");
            let actual_outcome = actual[index].expect("checked above");
            compared += 1;
            let mut problems: Vec<String> = Vec::new();
            if expected.status != actual_outcome.status {
                problems.push(format!(
                    "tx {index}: expected status {}, got {}",
                    expected.status, actual_outcome.status
                ));
            }
            if let Some(expected_fee) = expected.fee_lamports {
                match actual_outcome.fee_lamports {
                    Some(actual_fee) if actual_fee == expected_fee => {}
                    Some(actual_fee) => problems.push(format!(
                        "tx {index}: expected fee {expected_fee}, got {actual_fee}"
                    )),
                    None => problems.push(format!(
                        "tx {index}: expected fee {expected_fee}, actual fee not reported"
                    )),
                }
            }
            if let Some(expected_cu) = expected.compute_units {
                match actual_outcome.compute_units {
                    Some(actual_cu) if actual_cu == expected_cu => {}
                    Some(actual_cu) => problems.push(format!(
                        "tx {index}: expected compute units {expected_cu}, got {actual_cu}"
                    )),
                    None => problems.push(format!(
                        "tx {index}: expected compute units {expected_cu}, actual compute units not reported"
                    )),
                }
            }
            if problems.is_empty() {
                matched_txs += 1;
                TxVerdict::Match
            } else {
                mismatched_txs += 1;
                mismatches.extend(problems.iter().cloned());
                TxVerdict::Mismatch(problems)
            }
        };
        entries.push(TxReplayEntry {
            index,
            covered,
            verdict,
        });
    }

    let extra_actual = actual.len().saturating_sub(bundle.txs.len());
    if extra_actual > 0 {
        mismatches.push(format!(
            "actual outcomes supplied for {extra_actual} transaction(s) beyond the block's {}",
            bundle.txs.len()
        ));
    }

    let root = match bundle.expected_root {
        None => RootVerdict::NotPinned,
        Some(_expected) if coverage.uncovered > 0 => RootVerdict::NotComparableUncovered {
            uncovered: coverage.uncovered,
        },
        Some(expected) => match actual_root {
            None => RootVerdict::MissingActual { expected },
            Some(actual) if actual == expected => RootVerdict::Matched,
            Some(actual) => {
                mismatches.push(format!(
                    "state root: expected {}, got {}",
                    encode_hex(&expected),
                    encode_hex(&actual)
                ));
                RootVerdict::Mismatched { expected, actual }
            }
        },
    };

    let not_compared =
        not_compared_uncovered + not_compared_missing_expected + not_compared_missing_actual;
    let root_compared = matches!(root, RootVerdict::Matched | RootVerdict::Mismatched { .. });
    let fully_compared = not_compared == 0
        && extra_actual == 0
        && matches!(root, RootVerdict::NotPinned | RootVerdict::Matched);
    let verdict =
        if mismatched_txs > 0 || extra_actual > 0 || matches!(root, RootVerdict::Mismatched { .. })
        {
            ReplayVerdict::MismatchesFound
        } else if compared == 0 && !root_compared {
            ReplayVerdict::NothingCompared
        } else {
            ReplayVerdict::ComparedSubsetMatched { fully_compared }
        };

    ReplayReport {
        slot: bundle.slot,
        total: bundle.txs.len(),
        covered: coverage.covered,
        uncovered: coverage.uncovered,
        reason_counts: coverage.reason_counts,
        compared,
        matched_txs,
        mismatched_txs,
        not_compared,
        not_compared_uncovered,
        not_compared_missing_expected,
        not_compared_missing_actual,
        extra_actual,
        entries,
        root,
        mismatches,
        verdict,
    }
}

// Tests. Every bundle and transaction below is SYNTHETIC, built by hand
// in this file and labelled synthetic in its cluster/provenance lines.
// None of it is mainnet data and none of it may be quoted as such.

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn shortvec(value: usize) -> Vec<u8> {
        assert!(value < 128, "test helper only encodes one-byte shortvecs");
        vec![value as u8]
    }

    struct TestIx {
        program_id_index: u8,
        account_indices: Vec<u8>,
        data: Vec<u8>,
    }

    fn transfer_ix(program_id_index: u8, from: u8, to: u8, lamports: u64) -> TestIx {
        let mut data = SYSTEM_TRANSFER_DISCRIMINANT.to_le_bytes().to_vec();
        data.extend_from_slice(&lamports.to_le_bytes());
        TestIx {
            program_id_index,
            account_indices: vec![from, to],
            data,
        }
    }

    /// Build a synthetic signed-shape transaction: dummy signature
    /// bytes (classification does not verify signatures), then a
    /// legacy message, or a v0 message when `lookups` is non-empty or
    /// `force_v0` is set.
    fn synthetic_tx(
        header: (u8, u8, u8),
        keys: &[[u8; 32]],
        instructions: &[TestIx],
        lookups: &[([u8; 32], Vec<u8>, Vec<u8>)],
        force_v0: bool,
    ) -> Vec<u8> {
        let mut message = Vec::new();
        if force_v0 || !lookups.is_empty() {
            message.push(0x80);
        }
        message.extend_from_slice(&[header.0, header.1, header.2]);
        message.extend(shortvec(keys.len()));
        for key in keys {
            message.extend_from_slice(key);
        }
        message.extend_from_slice(&[9u8; 32]); // synthetic blockhash
        message.extend(shortvec(instructions.len()));
        for ix in instructions {
            message.push(ix.program_id_index);
            message.extend(shortvec(ix.account_indices.len()));
            message.extend_from_slice(&ix.account_indices);
            message.extend(shortvec(ix.data.len()));
            message.extend_from_slice(&ix.data);
        }
        if force_v0 || !lookups.is_empty() {
            message.extend(shortvec(lookups.len()));
            for (table, writable, readonly) in lookups {
                message.extend_from_slice(table);
                message.extend(shortvec(writable.len()));
                message.extend_from_slice(writable);
                message.extend(shortvec(readonly.len()));
                message.extend_from_slice(readonly);
            }
        }
        let mut wire = shortvec(header.0 as usize);
        for _ in 0..header.0 {
            wire.extend_from_slice(&[7u8; 64]); // dummy signature bytes
        }
        wire.extend_from_slice(&message);
        wire
    }

    /// Synthetic legacy system transfer: payer -> dest, system last.
    fn synthetic_transfer() -> Vec<u8> {
        synthetic_tx(
            (1, 0, 1),
            &[key(1), key(2), SYSTEM_PROGRAM_ID],
            &[transfer_ix(2, 0, 1, 100_000)],
            &[],
            false,
        )
    }

    /// Synthetic transaction invoking a non-system program.
    fn synthetic_unsupported_program() -> Vec<u8> {
        synthetic_tx(
            (1, 0, 1),
            &[key(1), key(2), key(0xaa)],
            &[TestIx {
                program_id_index: 2,
                account_indices: vec![0, 1],
                data: vec![1, 2, 3],
            }],
            &[],
            false,
        )
    }

    /// Synthetic v1-shaped bytes: version prefix 0x81, body unread.
    fn synthetic_v1() -> Vec<u8> {
        let mut wire = synthetic_transfer();
        // Insert a v1 prefix where the legacy header starts (after the
        // 1-byte signature count and one 64-byte signature).
        wire.insert(65, 0x81);
        wire
    }

    /// The labelled synthetic example bundle used across tests: one
    /// covered transfer, one unsupported-program tx, one v1 tx, one
    /// malformed tx. Slot and hashes are invented.
    fn synthetic_bundle_text() -> String {
        format!(
            "# SYNTHETIC example, hand-built for tests; not a real block.\n\
             hypercore-block-bundle 1\n\
             name synthetic-example\n\
             cluster synthetic\n\
             provenance synthetic-example\n\
             slot 123456\n\
             parent-slot 123455\n\
             blockhash {}\n\
             tx 0 {} expect=committed fee=5000 cu=150\n\
             tx 1 {} expect=committed fee=5000\n\
             tx 2 {} expect=execution-failed fee=5000 cu=200\n\
             tx 3 deadbeef\n\
             end\n",
            encode_hex(&key(0xbb)),
            encode_hex(&synthetic_transfer()),
            encode_hex(&synthetic_unsupported_program()),
            encode_hex(&synthetic_v1()),
        )
    }

    #[test]
    fn hex_round_trip_and_strictness() {
        assert_eq!(encode_hex(&[]), "");
        assert_eq!(encode_hex(&[0x00, 0xff, 0x1a]), "00ff1a");
        assert_eq!(decode_hex("00ff1a"), Ok(vec![0x00, 0xff, 0x1a]));
        assert_eq!(decode_hex(""), Ok(vec![]));
        assert_eq!(decode_hex32(&"ab".repeat(32)), Ok([0xab; 32]));
        for bad in ["abc", "AB", "0x12", "zz", "12 34"] {
            assert!(decode_hex(bad).is_err(), "{bad:?} must not decode");
        }
        assert!(decode_hex32(&"ab".repeat(31)).is_err());
        // Deterministic: same input, same error.
        assert_eq!(decode_hex("AB"), decode_hex("AB"));
    }

    #[test]
    fn synthetic_bundle_parses_and_round_trips() {
        let bundle = parse_block_bundle(&synthetic_bundle_text()).expect("synthetic parses");
        assert_eq!(bundle.name, "synthetic-example");
        assert_eq!(bundle.cluster, "synthetic");
        assert_eq!(bundle.provenance, "synthetic-example");
        assert_eq!(bundle.slot, 123_456);
        assert_eq!(bundle.parent_slot, Some(123_455));
        assert_eq!(bundle.blockhash, Some(key(0xbb)));
        assert_eq!(bundle.txs.len(), 4);
        assert_eq!(
            bundle.txs[0].expected,
            Some(TxOutcome {
                status: OutcomeStatus::Committed,
                fee_lamports: Some(5_000),
                compute_units: Some(150),
            })
        );
        assert_eq!(bundle.txs[3].expected, None);
        assert_eq!(bundle.expected_root, None);

        let serialized = serialize_block_bundle(&bundle);
        let reparsed = parse_block_bundle(&serialized).expect("serialized form parses");
        assert_eq!(bundle, reparsed);
        assert_eq!(serialize_block_bundle(&reparsed), serialized);
        assert!(!serialized.contains('#'));
    }

    #[test]
    fn empty_block_with_root_round_trips() {
        let text = format!(
            "hypercore-block-bundle 1\nname empty-synthetic\ncluster synthetic\n\
             provenance synthetic-example\nslot 7\nexpect-root {}\nend\n",
            encode_hex(&key(0xcc))
        );
        let bundle = parse_block_bundle(&text).expect("parses");
        assert!(bundle.txs.is_empty());
        assert_eq!(bundle.expected_root, Some(key(0xcc)));
        assert_eq!(serialize_block_bundle(&bundle), text);
    }

    #[test]
    fn parse_errors_are_deterministic_and_name_the_line() {
        let header = "hypercore-block-bundle 1\nname x\ncluster synthetic\n\
                      provenance synthetic-example\nslot 10\n";
        let cases: Vec<(String, &str)> = vec![
            (String::new(), "line 1:"),
            ("hypercore-block-bundle 3\n".into(), "line 1:"),
            ("name x\n".into(), "line 1:"),
            // Sections out of order / duplicated.
            (
                "hypercore-block-bundle 1\ncluster synthetic\n".into(),
                "line 2:",
            ),
            (
                "hypercore-block-bundle 1\nname x\nname y\n".into(),
                "line 3:",
            ),
            (
                "hypercore-block-bundle 1\nname bad name\n".into(),
                "line 2:",
            ),
            // Slot rules.
            (
                "hypercore-block-bundle 1\nname x\ncluster synthetic\n\
                 provenance synthetic-example\nslot 010\nend\n"
                    .into(),
                "line 5:",
            ),
            (format!("{header}parent-slot 10\nend\n"), "line 6:"),
            (format!("{header}parent-slot 11\nend\n"), "line 6:"),
            (
                format!(
                    "{header}blockhash {}\nparent-slot 9\nend\n",
                    "ab".repeat(32)
                ),
                "line 7:",
            ),
            // tx index must be block order.
            (format!("{header}tx 1 00ff\nend\n"), "line 6:"),
            (format!("{header}tx 0 00ff\ntx 0 00ff\nend\n"), "line 7:"),
            // Wire hex strictness.
            (format!("{header}tx 0 ABC\nend\n"), "line 6:"),
            (format!("{header}tx 0 abc\nend\n"), "line 6:"),
            // Suffix rules.
            (format!("{header}tx 0 00ff fee=5000\nend\n"), "line 6:"),
            (
                format!("{header}tx 0 00ff cu=1 expect=committed\nend\n"),
                "line 6:",
            ),
            (format!("{header}tx 0 00ff expect=maybe\nend\n"), "line 6:"),
            (
                format!("{header}tx 0 00ff expect=committed expect=committed\nend\n"),
                "line 6:",
            ),
            (format!("{header}tx 0 00ff bogus=1\nend\n"), "line 6:"),
            // Lookup after tx; duplicate table.
            (
                format!(
                    "{header}tx 0 00ff\nlookup {} {}\nend\n",
                    "11".repeat(32),
                    "22".repeat(32)
                ),
                "line 7:",
            ),
            (
                format!(
                    "{header}lookup {0} {1}\nlookup {0} {1}\nend\n",
                    "11".repeat(32),
                    "22".repeat(32)
                ),
                "line 7:",
            ),
            // Root twice; content after end; missing end; unknown directive.
            (
                format!(
                    "{header}expect-root {0}\nexpect-root {0}\nend\n",
                    "ab".repeat(32)
                ),
                "line 7:",
            ),
            (format!("{header}end\ntx 0 00ff\n"), "line 7:"),
            (header.to_string(), "line 6:"),
            (format!("{header}bogus 1\nend\n"), "line 6:"),
        ];
        for (text, prefix) in cases {
            let error = parse_block_bundle(&text).expect_err("must not parse");
            assert!(
                error.starts_with(prefix),
                "expected error starting with {prefix:?}, got {error:?} for input {text:?}"
            );
            // Same input, byte-identical error.
            assert_eq!(parse_block_bundle(&text).expect_err("still fails"), error);
        }
    }

    #[test]
    fn coverage_counts_covered_and_uncovered_reasons() {
        let bundle = parse_block_bundle(&synthetic_bundle_text()).expect("parses");
        let coverage = classify_block(&bundle);
        assert_eq!(coverage.total, 4);
        assert_eq!(coverage.covered, 1);
        assert_eq!(coverage.uncovered, 3);
        assert_eq!(coverage.covered + coverage.uncovered, coverage.total);
        assert!(coverage.per_tx[0].covered());
        assert_eq!(
            coverage
                .reason_counts
                .get(&UncoveredKind::UnsupportedProgram),
            Some(&1)
        );
        assert_eq!(
            coverage
                .reason_counts
                .get(&UncoveredKind::UnsupportedVersion),
            Some(&1)
        );
        assert_eq!(
            coverage.reason_counts.get(&UncoveredKind::MalformedWire),
            Some(&1)
        );
        // Unsupported-program detail names the program id.
        assert!(
            coverage.per_tx[1].reasons[0]
                .detail
                .contains(&"aa".repeat(32))
        );
    }

    #[test]
    fn v0_lookup_transfer_covered_only_with_declared_table() {
        // Destination arrives via lookup table as first loaded
        // writable account (combined index 2).
        let table = key(0x7a);
        let wire = synthetic_tx(
            (1, 0, 1),
            &[key(1), SYSTEM_PROGRAM_ID],
            &[transfer_ix(1, 0, 2, 50_000)],
            &[(table, vec![0], vec![])],
            false,
        );
        let without = classify_tx(0, &wire, &[]);
        assert!(!without.covered());
        assert_eq!(without.reasons.len(), 1);
        assert_eq!(without.reasons[0].kind, UncoveredKind::LookupTableMissing);

        let with = classify_tx(0, &wire, &[(table, vec![key(2)])]);
        assert!(with.covered(), "reasons: {:?}", with.reasons);

        // Declared but too short, and declared with a duplicate of a
        // static key: both uncovered, distinctly.
        let short = classify_tx(0, &wire, &[(table, vec![])]);
        assert_eq!(short.reasons[0].kind, UncoveredKind::LookupIndexOutOfRange);
        let duplicate = classify_tx(0, &wire, &[(table, vec![key(1)])]);
        assert_eq!(
            duplicate.reasons[0].kind,
            UncoveredKind::DuplicateResolvedAccount
        );
    }

    #[test]
    fn uncovered_reasons_collect_per_instruction() {
        // Two unsupported programs plus a non-transfer system
        // instruction: all three reasons, kinds counted once per tx.
        let wire = synthetic_tx(
            (1, 0, 3),
            &[key(1), key(2), SYSTEM_PROGRAM_ID, key(0xaa), key(0xdd)],
            &[
                TestIx {
                    program_id_index: 3,
                    account_indices: vec![0],
                    data: vec![],
                },
                TestIx {
                    program_id_index: 4,
                    account_indices: vec![0],
                    data: vec![],
                },
                TestIx {
                    program_id_index: 2,
                    account_indices: vec![0, 1],
                    data: vec![0, 0, 0, 0], // system, but not a transfer
                },
            ],
            &[],
            false,
        );
        let coverage = classify_tx(0, &wire, &[]);
        assert_eq!(coverage.reasons.len(), 3);

        let bundle = BlockBundle {
            name: "synthetic-multi".into(),
            cluster: "synthetic".into(),
            provenance: "synthetic-example".into(),
            slot: 1,
            parent_slot: None,
            blockhash: None,
            lookups: vec![],
            txs: vec![BlockTx {
                wire_bytes: wire,
                expected: None,
            }],
            expected_root: None,
        };
        let summary = classify_block(&bundle);
        assert_eq!(summary.uncovered, 1);
        // Two unsupported-program instructions on one tx count once.
        assert_eq!(
            summary
                .reason_counts
                .get(&UncoveredKind::UnsupportedProgram),
            Some(&1)
        );
        assert_eq!(
            summary
                .reason_counts
                .get(&UncoveredKind::UnsupportedSystemInstruction),
            Some(&1)
        );
    }

    #[test]
    fn transfer_signer_and_writable_rules_are_coverage() {
        // Source is the readonly unsigned destination position: not a
        // signer and not writable, both reasons reported.
        let wire = synthetic_tx(
            (1, 0, 2),
            &[key(1), key(2), SYSTEM_PROGRAM_ID],
            &[transfer_ix(2, 1, 0, 1)],
            &[],
            false,
        );
        let coverage = classify_tx(0, &wire, &[]);
        let kinds: Vec<UncoveredKind> = coverage.reasons.iter().map(|r| r.kind).collect();
        assert_eq!(
            kinds,
            vec![
                UncoveredKind::TransferSourceNotSigner,
                UncoveredKind::TransferAccountNotWritable
            ]
        );
    }

    #[test]
    fn replay_compares_only_covered_subset() {
        let bundle = parse_block_bundle(&synthetic_bundle_text()).expect("parses");
        let actual = vec![
            Some(TxOutcome {
                status: OutcomeStatus::Committed,
                fee_lamports: Some(5_000),
                compute_units: Some(150),
            }),
            // Uncovered: even a matching-looking actual is not compared.
            Some(TxOutcome::status_only(OutcomeStatus::Committed)),
            Some(TxOutcome::status_only(OutcomeStatus::ExecutionFailed)),
            None,
        ];
        let report = compare_block_replay(&bundle, &actual, None);
        assert_eq!(report.slot, 123_456);
        assert_eq!(report.total, 4);
        assert_eq!(report.covered, 1);
        assert_eq!(report.uncovered, 3);
        assert_eq!(report.compared, 1);
        assert_eq!(report.matched_txs, 1);
        assert_eq!(report.mismatched_txs, 0);
        assert_eq!(report.not_compared, 3);
        assert_eq!(report.not_compared_uncovered, 3);
        assert_eq!(report.compared + report.not_compared, report.total);
        assert_eq!(report.entries[0].verdict, TxVerdict::Match);
        assert_eq!(
            report.entries[1].verdict,
            TxVerdict::NotCompared(NotComparedReason::Uncovered)
        );
        assert_eq!(report.root, RootVerdict::NotPinned);
        // The subset matched; the block as a whole was not verified.
        assert_eq!(
            report.verdict,
            ReplayVerdict::ComparedSubsetMatched {
                fully_compared: false
            }
        );
    }

    #[test]
    fn replay_mismatches_and_missing_pieces_are_explicit() {
        let mut bundle = parse_block_bundle(&synthetic_bundle_text()).expect("parses");
        // Keep only the covered tx, pin a root.
        bundle.txs.truncate(1);
        bundle.expected_root = Some(key(0xcc));

        // Status and fee differ; cu not reported; root differs.
        let actual = vec![Some(TxOutcome {
            status: OutcomeStatus::ExecutionFailed,
            fee_lamports: Some(0),
            compute_units: None,
        })];
        let report = compare_block_replay(&bundle, &actual, Some(key(0xdd)));
        assert_eq!(report.verdict, ReplayVerdict::MismatchesFound);
        assert_eq!(report.mismatched_txs, 1);
        assert_eq!(report.mismatches.len(), 4); // status, fee, cu, root
        assert!(matches!(report.root, RootVerdict::Mismatched { .. }));

        // Exact match including root: fully compared.
        let actual = vec![bundle.txs[0].expected];
        let report = compare_block_replay(&bundle, &actual, Some(key(0xcc)));
        assert_eq!(
            report.verdict,
            ReplayVerdict::ComparedSubsetMatched {
                fully_compared: true
            }
        );
        assert_eq!(report.root, RootVerdict::Matched);

        // No actual outcome: nothing compared, root missing its actual.
        let report = compare_block_replay(&bundle, &[None], None);
        assert_eq!(report.verdict, ReplayVerdict::NothingCompared);
        assert_eq!(report.not_compared_missing_actual, 1);
        assert!(matches!(report.root, RootVerdict::MissingActual { .. }));

        // Extra actual outcomes are mismatches, never ignored.
        let actual = vec![
            bundle.txs[0].expected,
            Some(TxOutcome::status_only(OutcomeStatus::Committed)),
        ];
        let report = compare_block_replay(&bundle, &actual, Some(key(0xcc)));
        assert_eq!(report.extra_actual, 1);
        assert_eq!(report.verdict, ReplayVerdict::MismatchesFound);
    }

    #[test]
    fn root_not_comparable_while_any_tx_uncovered() {
        let mut bundle = parse_block_bundle(&synthetic_bundle_text()).expect("parses");
        bundle.expected_root = Some(key(0xcc));
        let actual: Vec<Option<TxOutcome>> = bundle.txs.iter().map(|tx| tx.expected).collect();
        // Even with the "right" root supplied, a subset replay cannot
        // verify a whole-block root.
        let report = compare_block_replay(&bundle, &actual, Some(key(0xcc)));
        assert_eq!(
            report.root,
            RootVerdict::NotComparableUncovered { uncovered: 3 }
        );
        assert_eq!(
            report.verdict,
            ReplayVerdict::ComparedSubsetMatched {
                fully_compared: false
            }
        );
    }

    #[test]
    fn covered_without_expectation_is_not_compared() {
        let bundle = BlockBundle {
            name: "synthetic-no-expect".into(),
            cluster: "synthetic".into(),
            provenance: "synthetic-example".into(),
            slot: 42,
            parent_slot: None,
            blockhash: None,
            lookups: vec![],
            txs: vec![BlockTx {
                wire_bytes: synthetic_transfer(),
                expected: None,
            }],
            expected_root: None,
        };
        let actual = vec![Some(TxOutcome::status_only(OutcomeStatus::Committed))];
        let report = compare_block_replay(&bundle, &actual, None);
        assert_eq!(report.covered, 1);
        assert_eq!(report.compared, 0);
        assert_eq!(report.not_compared_missing_expected, 1);
        assert_eq!(report.verdict, ReplayVerdict::NothingCompared);
        // And it round-trips through the text format.
        let reparsed = parse_block_bundle(&serialize_block_bundle(&bundle)).expect("round-trips");
        assert_eq!(bundle, reparsed);
    }
}
