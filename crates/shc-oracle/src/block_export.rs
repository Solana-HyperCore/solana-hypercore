//! Bounded read-only `getBlock` exporter for real-block bundles.
//!
//! In simple words: this asks a public Solana RPC endpoint for one
//! block (or a small range of blocks), saves each transaction's exact
//! wire bytes, and writes the result in the block-bundle format from
//! `docs/ARCHITECTURE.md`. Example: a block has 300 transactions and
//! the caller caps the export at 10. The export then carries the first
//! 10, says `original_tx_count = 300`, `exported_tx_count = 10`, and
//! `truncated = true`. It never pretends the 10 are the whole block.
//!
//! How it fetches: std only plus a `curl` subprocess, the same pattern
//! as [`crate::census`]. No shell is involved: curl receives an
//! argument array, the JSON-RPC body goes over stdin, and the endpoint
//! must pass a strict allowlist (https only, a known public Solana RPC
//! host, no credentials, query, fragment, or non-443 port) before any
//! subprocess is spawned. Redirects are refused and the protocol is
//! pinned to https, so a hostile or misconfigured endpoint cannot
//! bounce the request somewhere else. The response body is read with a
//! hard byte cap; an oversized response is an error, not a partial
//! parse.
//!
//! Exact wire bytes: the request uses `encoding: "base64"`, so each
//! transaction arrives as the serialized bytes the chain accepted.
//! Those bytes are base64-decoded strictly and stored verbatim. JSON
//! encoding is never re-serialized into wire bytes (see
//! `docs/ARCHITECTURE.md`, "Exporting from `getBlock`"). The blockhash
//! and previous blockhash arrive as base58 and are decoded to the
//! 32 bytes the bundle format stores as hex; the original base58
//! spelling is kept in the provenance.
//!
//! Outcomes: `meta.err` null maps to `expect=committed`, non-null to
//! `expect=execution-failed`, `meta.fee` to `fee=`. Compute units are
//! recorded only when the caller opts in
//! ([`ExportConfig::include_compute_units`]), because replay does
//! not yet report consumption (must-prove), so a recorded `cu=`
//! would be reported not-compared, never matched. A transaction with
//! no `meta` (or no `meta.err`) gets no expected outcome: unknown is
//! recorded as unknown, never as success. Lookup-table contents are
//! not fetched, so exported bundles declare no `lookup` lines and v0
//! transactions that reference tables classify as
//! `lookup-table-missing`, exactly as the bundle document prescribes.
//! `expect-root` is never set: a source chain does not produce a
//! Hypercore-definition root.
//!
//! Large transactions: current mainnet blocks contain v1 transactions
//! larger than the legacy/v0 1,232-byte packet limit (measured live
//! during development: 2,422-byte and 2,731-byte transactions in
//! finalized blocks). Bundle format v2 represents them in full, up to
//! the 4,096-byte v1 limit, with an integrity hash line; an export
//! containing one is a v2 bundle and says so in its provenance,
//! comment header, and summary JSON. Only a transaction over 4,096
//! bytes cannot be represented at all — not cut, not placeholdered.
//! For those, the default [`OversizedTxPolicy::Fail`] fails the
//! export naming the transaction; a caller may opt into
//! [`OversizedTxPolicy::SkipAndFlag`]: such transactions are omitted,
//! counted, their block indices recorded, and the bundle is labelled
//! incomplete in its name, provenance label, comment header, and
//! summary JSON. An incomplete bundle's transaction indices are
//! renumbered positions among the kept transactions, not block
//! positions, and its coverage denominator excludes the skipped
//! transactions; it must never be read as the whole block.
//!
//! Provenance honesty: `fetched_at_label` is supplied by the caller
//! and copied verbatim; this module does not invent a timestamp. The
//! cluster label must match the allowlisted endpoint's cluster, so a
//! devnet block cannot be labelled mainnet by configuration mistake.
//! A truncated export says so in its provenance, in its bundle name
//! (`-truncated` suffix), in its bundle provenance label
//! (`getblock-export-truncated`), and in the comment header of the
//! bundle text, so the truncation cannot be lost by copying the file.
//!
//! Bounds (hard caps, enforced before any network call): at most
//! [`HARD_MAX_BLOCKS`] blocks per range, at most
//! [`HARD_MAX_TXS_PER_BLOCK`] transactions kept per block, at most
//! [`HARD_MAX_TOTAL_TXS`] across a range, a per-request timeout of at
//! most [`HARD_MAX_TIMEOUT_SECS`] seconds, and a response body of at
//! most [`HARD_MAX_RESPONSE_BYTES`] bytes. Requests are sequential,
//! one at a time. This module only reads: it never sends
//! transactions, never signs, and never runs a validator.
//!
//! Wiring note: this file is not yet declared in `lib.rs`; the
//! coordinator adds `pub mod block_export;`. It depends only on
//! [`crate::block_bundle`] types and the standard library.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use crate::block_bundle::{
    BlockBundle, BlockTx, MAX_TRANSACTIONS, MAX_TX_BYTES, MAX_TX_BYTES_V2, OutcomeStatus,
    TxOutcome, bundle_format_version, bundle_integrity_hash, encode_hex, serialize_block_bundle,
};

/// Hard cap on blocks in one range export.
pub const HARD_MAX_BLOCKS: usize = 10;
/// Hard cap on transactions kept from one block (the bundle limit).
pub const HARD_MAX_TXS_PER_BLOCK: usize = MAX_TRANSACTIONS;
/// Hard cap on transactions kept across one range export.
pub const HARD_MAX_TOTAL_TXS: usize = MAX_TRANSACTIONS;
/// Hard cap on the per-request timeout, in seconds.
pub const HARD_MAX_TIMEOUT_SECS: u64 = 60;
/// Hard cap on one RPC response body, in bytes.
pub const HARD_MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Smallest accepted response cap; a real `getBlock` reply is larger
/// than this, so a smaller cap is a configuration error, not a bound.
pub const MIN_RESPONSE_BYTES: usize = 1024;
/// Hard cap on `maxSupportedTransactionVersion` this exporter will
/// request or accept during version negotiation.
pub const HARD_MAX_SUPPORTED_VERSION: u64 = 10;
/// JSON nesting cap for response parsing (adversarial-input guard).
const MAX_JSON_DEPTH: usize = 100;
/// Longest accepted bundle-name prefix, leaving room for `-<slot>`
/// and a possible `-truncated` suffix inside the 128-char label limit.
const MAX_NAME_PREFIX_CHARS: usize = 96;
/// Most skipped-oversized block indices recorded in provenance. The
/// skipped count is always exact; only the index list is bounded.
pub const MAX_RECORDED_SKIPPED_INDICES: usize = 100;

/// Public mainnet-beta RPC endpoint (read-only use only here).
pub const MAINNET_BETA_ENDPOINT: &str = "https://api.mainnet-beta.solana.com";
/// Public devnet RPC endpoint (read-only use only here; see
/// `docs/ARCHITECTURE.md`). No keys, funds, or transaction submission.
pub const DEVNET_ENDPOINT: &str = "https://api.devnet.solana.com";
/// Public testnet RPC endpoint (read-only use only here).
pub const TESTNET_ENDPOINT: &str = "https://api.testnet.solana.com";

/// Allowlisted public RPC endpoints: `(host, cluster label)`. The
/// cluster label in the config must match the host's cluster.
const ENDPOINT_ALLOWLIST: [(&str, &str); 3] = [
    ("api.mainnet-beta.solana.com", "mainnet-beta"),
    ("api.devnet.solana.com", "devnet"),
    ("api.testnet.solana.com", "testnet"),
];

/// What to do with a transaction whose wire bytes exceed even bundle
/// format v2's 4,096-byte limit (see module docs). Transactions of
/// 1,233-4,096 bytes need no policy: v2 represents them in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OversizedTxPolicy {
    /// Fail the whole export, naming the transaction index and size.
    /// The default: an export is the whole block (subject to the
    /// truncation cap) or it is an error.
    Fail,
    /// Omit oversized transactions and flag the export incomplete
    /// everywhere it can be labelled: provenance counts and skipped
    /// indices, bundle name (`-incomplete`), bundle provenance label
    /// (`getblock-export-incomplete`), comment header, summary JSON.
    SkipAndFlag,
}

/// Exporter configuration. Every limit is checked by
/// [`ExportConfig::validate`] against the hard caps before any
/// network call; the fetch functions validate first and refuse to run
/// on an invalid config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportConfig {
    /// RPC endpoint URL. Must be https on an allowlisted host.
    pub endpoint: String,
    /// Cluster label written into bundles; must match the endpoint.
    pub cluster: String,
    /// Bundle name prefix; the slot (and `-truncated` when the export
    /// is truncated) is appended. Label characters only.
    pub name_prefix: String,
    /// Caller-supplied fetch-time label, copied verbatim into
    /// provenance. This module never invents a timestamp: if the
    /// caller wants a time recorded, the caller states it here
    /// (for example `2026-12-16T11:06:50Z`). Required, non-empty.
    pub fetched_at_label: String,
    /// Maximum blocks in one range export (1..=[`HARD_MAX_BLOCKS`]).
    pub max_blocks: usize,
    /// Maximum transactions kept per block; a larger block is
    /// truncated to this many and flagged, never silently shortened.
    pub max_txs_per_block: usize,
    /// Maximum transactions kept across a whole range export.
    pub max_total_txs: usize,
    /// Per-request timeout in seconds (1..=[`HARD_MAX_TIMEOUT_SECS`]).
    pub timeout_secs: u64,
    /// Maximum RPC response body in bytes; larger is an error.
    pub max_response_bytes: usize,
    /// Initial `maxSupportedTransactionVersion` for `getBlock`. If the
    /// endpoint rejects it because the block holds a newer-version
    /// transaction (RPC error -32015), the same slot is retried once
    /// at the version the endpoint names, provided it is within
    /// [`HARD_MAX_SUPPORTED_VERSION`], and the negotiation is noted.
    pub max_supported_transaction_version: u64,
    /// Record `meta.computeUnitsConsumed` as `cu=`. Off by default:
    /// replay enforces CU limits exactly for the covered subset
    /// (150 per instruction) but does not yet report consumption,
    /// so a recorded `cu=` is not-compared, never matched.
    pub include_compute_units: bool,
    /// Policy for transactions over bundle format v2's 4,096-byte
    /// wire limit. Defaults to [`OversizedTxPolicy::Fail`].
    pub oversized_tx_policy: OversizedTxPolicy,
}

impl ExportConfig {
    /// Mainnet-beta defaults with the caller's fetch-time label.
    /// Limits default to a single modest block; raise them explicitly.
    pub fn new(fetched_at_label: impl Into<String>) -> ExportConfig {
        ExportConfig::for_cluster("mainnet-beta", fetched_at_label)
            .expect("mainnet-beta is an allowlisted cluster")
    }

    /// Defaults for one allowlisted cluster (`mainnet-beta`, `devnet`,
    /// or `testnet`): endpoint and bundle-name prefix are derived from
    /// the cluster, so a devnet export cannot be mislabelled mainnet
    /// (or the reverse) by a mismatched endpoint string. Any other
    /// cluster label is refused before any network call.
    pub fn for_cluster(
        cluster: &str,
        fetched_at_label: impl Into<String>,
    ) -> Result<ExportConfig, String> {
        let (endpoint, name_prefix) = match cluster {
            "mainnet-beta" => (MAINNET_BETA_ENDPOINT, "real-block"),
            "devnet" => (DEVNET_ENDPOINT, "devnet-block"),
            "testnet" => (TESTNET_ENDPOINT, "testnet-block"),
            other => {
                return Err(format!(
                    "unknown cluster '{other}'; expected mainnet-beta, devnet, or testnet"
                ));
            }
        };
        Ok(ExportConfig {
            endpoint: endpoint.to_string(),
            cluster: cluster.to_string(),
            name_prefix: name_prefix.to_string(),
            fetched_at_label: fetched_at_label.into(),
            max_blocks: 1,
            max_txs_per_block: 5_000,
            max_total_txs: 5_000,
            timeout_secs: 20,
            max_response_bytes: 16 * 1024 * 1024,
            max_supported_transaction_version: 1,
            include_compute_units: false,
            oversized_tx_policy: OversizedTxPolicy::Fail,
        })
    }

    /// Devnet defaults: public devnet RPC, `devnet` cluster label,
    /// `devnet-block` bundle-name prefix. Read-only; see
    /// [`crate::devnet`] and `docs/ARCHITECTURE.md`.
    pub fn devnet(fetched_at_label: impl Into<String>) -> ExportConfig {
        ExportConfig::for_cluster("devnet", fetched_at_label)
            .expect("devnet is an allowlisted cluster")
    }

    /// Check every field against the hard caps and the endpoint
    /// allowlist. Pure: no network, no subprocess.
    pub fn validate(&self) -> Result<(), String> {
        validate_endpoint(&self.endpoint, &self.cluster)?;
        if !valid_label(&self.name_prefix) || self.name_prefix.len() > MAX_NAME_PREFIX_CHARS {
            return Err(format!(
                "name_prefix must be 1-{MAX_NAME_PREFIX_CHARS} characters of \
                 [A-Za-z0-9_-], got '{}'",
                self.name_prefix
            ));
        }
        validate_fetched_at_label(&self.fetched_at_label)?;
        if self.max_blocks == 0 || self.max_blocks > HARD_MAX_BLOCKS {
            return Err(format!(
                "max_blocks must be between 1 and {HARD_MAX_BLOCKS}, got {}",
                self.max_blocks
            ));
        }
        if self.max_txs_per_block == 0 || self.max_txs_per_block > HARD_MAX_TXS_PER_BLOCK {
            return Err(format!(
                "max_txs_per_block must be between 1 and {HARD_MAX_TXS_PER_BLOCK}, got {}",
                self.max_txs_per_block
            ));
        }
        if self.max_total_txs == 0 || self.max_total_txs > HARD_MAX_TOTAL_TXS {
            return Err(format!(
                "max_total_txs must be between 1 and {HARD_MAX_TOTAL_TXS}, got {}",
                self.max_total_txs
            ));
        }
        if self.timeout_secs == 0 || self.timeout_secs > HARD_MAX_TIMEOUT_SECS {
            return Err(format!(
                "timeout_secs must be between 1 and {HARD_MAX_TIMEOUT_SECS}, got {}",
                self.timeout_secs
            ));
        }
        if self.max_response_bytes < MIN_RESPONSE_BYTES
            || self.max_response_bytes > HARD_MAX_RESPONSE_BYTES
        {
            return Err(format!(
                "max_response_bytes must be between {MIN_RESPONSE_BYTES} and \
                 {HARD_MAX_RESPONSE_BYTES}, got {}",
                self.max_response_bytes
            ));
        }
        if self.max_supported_transaction_version > HARD_MAX_SUPPORTED_VERSION {
            return Err(format!(
                "max_supported_transaction_version must be at most \
                 {HARD_MAX_SUPPORTED_VERSION}, got {}",
                self.max_supported_transaction_version
            ));
        }
        Ok(())
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 128
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The fetch-time label is copied into bundle comments and JSON, so it
/// is restricted to characters that need no escaping in either and
/// cannot break out of a comment line: letters, digits, and
/// `- _ . : +` (enough for an ISO-8601 timestamp with offset).
fn validate_fetched_at_label(label: &str) -> Result<(), String> {
    let ok = !label.is_empty()
        && label.len() <= 128
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "fetched_at_label must be caller-supplied, 1-128 characters of \
             [A-Za-z0-9_.:+-] (for example an ISO-8601 UTC time), got '{label}'"
        ))
    }
}

/// Strict endpoint check: `https://<allowlisted-host>[:443][/]` and
/// nothing else. No credentials, query, fragment, path, or other port,
/// and the cluster label must be the host's cluster. This runs before
/// curl is spawned, so shell or curl-option injection through the
/// endpoint string has no surface: the URL is also passed as a single
/// argument after `--`, never through a shell.
pub fn validate_endpoint(endpoint: &str, cluster: &str) -> Result<(), String> {
    let rest = endpoint.strip_prefix("https://").ok_or_else(|| {
        format!("endpoint must start with https:// (plain http is refused), got '{endpoint}'")
    })?;
    if rest.is_empty()
        || rest.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(
                    b,
                    b'@' | b'?' | b'#' | b'\\' | b'"' | b'\'' | b'`' | b';' | b'|'
                )
        })
    {
        return Err(format!(
            "endpoint must be a bare https URL with no credentials, query, \
             fragment, or shell metacharacters, got '{endpoint}'"
        ));
    }
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, Some(path)),
        None => (rest, None),
    };
    if let Some(path) = path
        && !path.is_empty()
    {
        return Err(format!(
            "endpoint path must be empty or '/', got '{endpoint}'"
        ));
    }
    let host = match authority.split_once(':') {
        Some((host, port)) => {
            if port != "443" {
                return Err(format!(
                    "endpoint port must be absent or 443, got '{endpoint}'"
                ));
            }
            host
        }
        None => authority,
    };
    let expected_cluster = ENDPOINT_ALLOWLIST
        .iter()
        .find(|(allowed_host, _)| *allowed_host == host)
        .map(|(_, cluster)| *cluster)
        .ok_or_else(|| {
            let allowed: Vec<&str> = ENDPOINT_ALLOWLIST.iter().map(|(h, _)| *h).collect();
            format!(
                "endpoint host '{host}' is not on the allowlist ({}); \
                 refusing to contact an unlisted host",
                allowed.join(", ")
            )
        })?;
    if cluster != expected_cluster {
        return Err(format!(
            "cluster label '{cluster}' does not match endpoint host '{host}' \
             (cluster '{expected_cluster}'); refusing to mislabel the export"
        ));
    }
    Ok(())
}

/// Where an exported block came from and exactly what was kept or cut.
/// Every count here is measured from the response, not assumed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportProvenance {
    /// Endpoint the block was fetched from (or, for offline parsing,
    /// the endpoint named in the config the caller supplied).
    pub endpoint: String,
    /// Cluster label (validated against the endpoint host).
    pub cluster: String,
    /// Caller-supplied fetch-time label, verbatim. Never invented here.
    pub fetched_at_label: String,
    /// Slot the caller asked for.
    pub requested_slot: u64,
    /// Slot recorded in the bundle (the requested slot; `getBlock`
    /// results do not carry their own slot field).
    pub slot: u64,
    /// `result.parentSlot`, when reported and below `slot`.
    pub parent_slot: Option<u64>,
    /// `result.blockhash` exactly as the endpoint spelled it (base58).
    pub blockhash_base58: Option<String>,
    /// The same blockhash as lowercase hex (what the bundle stores).
    pub blockhash_hex: Option<String>,
    /// `result.previousBlockhash` as spelled by the endpoint (base58).
    pub previous_blockhash_base58: Option<String>,
    /// `result.blockHeight`, when reported.
    pub block_height: Option<u64>,
    /// `result.blockTime` (Unix seconds), when reported. This is the
    /// chain's block time, not the fetch time.
    pub block_time: Option<i64>,
    /// Transactions in the block as returned by the endpoint.
    pub original_tx_count: usize,
    /// Transactions kept in the bundle.
    pub exported_tx_count: usize,
    /// True when a transaction cap stopped the export before every
    /// transaction was examined. A truncated bundle never holds the
    /// whole block.
    pub truncated: bool,
    /// Bundle format version the export serializes as: 2 when any
    /// kept transaction exceeds the v1 1,232-byte cap, else 1.
    pub bundle_format_version: u8,
    /// Kept transactions over the v1 1,232-byte cap (represented in
    /// full by format v2, never truncated).
    pub large_tx_count: usize,
    /// Format v2 integrity hash (hex) of the bundle, when
    /// `bundle_format_version` is 2. Tamper-evidence, not
    /// authentication (see `block_bundle::bundle_integrity_hash`).
    pub integrity_hash_hex: Option<String>,
    /// Transactions omitted under
    /// [`OversizedTxPolicy::SkipAndFlag`] because their wire bytes
    /// exceed format v2's 4,096-byte limit. Zero under the default
    /// fail policy (which errors instead).
    pub skipped_oversized_count: usize,
    /// Block indices of the skipped oversized transactions, first
    /// [`MAX_RECORDED_SKIPPED_INDICES`] of them;
    /// `skipped_indices_truncated` says whether the list was cut.
    pub skipped_oversized_indices: Vec<usize>,
    /// True when `skipped_oversized_indices` does not list every
    /// skipped transaction (the count above is always exact).
    pub skipped_indices_truncated: bool,
    /// True when the bundle does not hold the whole block for any
    /// reason: `truncated || skipped_oversized_count > 0`.
    pub incomplete: bool,
    /// Kept transactions with no recorded expected outcome (missing
    /// `meta` or `meta.err`): unknown, not success.
    pub missing_outcome_count: usize,
    /// Kept transactions by reported version: `legacy`, `0`, `1`, …
    /// Counts cover kept transactions only; when truncated, the cut
    /// transactions' versions are not counted here.
    pub version_counts: Vec<(String, usize)>,
    /// `maxSupportedTransactionVersion` the successful request used.
    pub max_supported_transaction_version_used: u64,
    /// Whether `cu=` values were recorded.
    pub include_compute_units: bool,
    /// Caveats measured during this export (negotiation, missing
    /// fields, lookup tables not fetched, …).
    pub notes: Vec<String>,
}

/// One exported block: the bundle plus its provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedBlock {
    pub bundle: BlockBundle,
    pub provenance: ExportProvenance,
}

/// Result of a range export. Slots that failed (skipped slots, RPC
/// errors) are listed in `failures`, never silently dropped; when the
/// total-transaction cap stops the range early, `range_truncated` is
/// true and `unfetched_slots` says how many requested slots were
/// never asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeExport {
    pub blocks: Vec<ExportedBlock>,
    pub failures: Vec<(u64, String)>,
    pub range_truncated: bool,
    pub unfetched_slots: usize,
}

// Minimal strict JSON parser (std only)
//
// The census module's parser is private to that module, so the subset
// needed here is implemented again, stricter where an exporter must
// be: duplicate object keys are rejected (two `transactions` arrays
// must not race), numbers must match the JSON grammar exactly, and
// nesting is capped. Input size is capped by the caller before this
// runs, so parser work is bounded.

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    /// Raw number literal, validated against the JSON grammar and
    /// parsed on demand so large integers stay exact.
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Exact unsigned integer: the literal must be plain decimal
    /// digits (no sign, fraction, or exponent), so a fee of `1e3` or
    /// `-5` is malformed here rather than silently rounded.
    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(raw) if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) => {
                raw.parse::<u64>().ok()
            }
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Num(raw) => raw.parse::<i64>().ok(),
            _ => None,
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn error(&self, what: &str) -> String {
        format!("invalid JSON at byte {}: {}", self.pos, what)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Result<u8, String> {
        self.skip_ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| self.error("unexpected end of input"))
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek()? == byte {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.error(&format!("expected '{}'", byte as char)))
        }
    }

    fn parse_document(&mut self) -> Result<Json, String> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.error("trailing data after JSON value"));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.error("nesting deeper than the supported limit"));
        }
        match self.peek()? {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => Ok(Json::Str(self.parse_string()?)),
            b't' => self.parse_literal("true", Json::Bool(true)),
            b'f' => self.parse_literal("false", Json::Bool(false)),
            b'n' => self.parse_literal("null", Json::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(self.error(&format!("unexpected character '{}'", other as char))),
        }
    }

    fn parse_literal(&mut self, literal: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(literal.as_bytes()) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(self.error("invalid literal"))
        }
    }

    /// Strict JSON number grammar: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`
    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while self.bytes.get(self.pos).is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.error("invalid number")),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !self.bytes.get(self.pos).is_some_and(|b| b.is_ascii_digit()) {
                return Err(self.error("invalid number: fraction needs digits"));
            }
            while self.bytes.get(self.pos).is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !self.bytes.get(self.pos).is_some_and(|b| b.is_ascii_digit()) {
                return Err(self.error("invalid number: exponent needs digits"));
            }
            while self.bytes.get(self.pos).is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.error("invalid number"))?;
        Ok(Json::Num(raw.to_string()))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| self.error("unterminated string"))?;
            self.pos += 1;
            match byte {
                b'"' => break,
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| self.error("unterminated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let ch = self.parse_unicode_escape()?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(self.error("invalid string escape")),
                    }
                }
                0x00..=0x1F => return Err(self.error("unescaped control character in string")),
                // Raw byte of a UTF-8 sequence; the input is a &str, so
                // the collected bytes remain valid UTF-8.
                _ => out.push(byte),
            }
        }
        String::from_utf8(out).map_err(|_| self.error("string is not valid UTF-8"))
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let byte = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| self.error("truncated unicode escape"))?;
            self.pos += 1;
            let digit = match byte {
                b'0'..=b'9' => u32::from(byte - b'0'),
                b'a'..=b'f' => u32::from(byte - b'a') + 10,
                b'A'..=b'F' => u32::from(byte - b'A') + 10,
                _ => return Err(self.error("invalid unicode escape")),
            };
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn parse_unicode_escape(&mut self) -> Result<char, String> {
        let first = self.parse_hex4()?;
        if (0xD800..0xDC00).contains(&first) {
            if self.bytes[self.pos..].starts_with(b"\\u") {
                self.pos += 2;
                let second = self.parse_hex4()?;
                if (0xDC00..=0xDFFF).contains(&second) {
                    let code = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                    return char::from_u32(code)
                        .ok_or_else(|| self.error("invalid unicode code point"));
                }
            }
            return Err(self.error("unpaired high surrogate in unicode escape"));
        }
        char::from_u32(first).ok_or_else(|| self.error("invalid unicode code point"))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Json, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        if self.peek()? == b']' {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(self.error("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Json, String> {
        self.expect(b'{')?;
        let mut pairs: Vec<(String, Json)> = Vec::new();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            let key = self.parse_string()?;
            if pairs.iter().any(|(existing, _)| *existing == key) {
                return Err(self.error(&format!("duplicate object key '{key}'")));
            }
            self.expect(b':')?;
            let value = self.parse_value(depth + 1)?;
            pairs.push((key, value));
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                _ => return Err(self.error("expected ',' or '}' in object")),
            }
        }
    }
}

fn parse_json(text: &str) -> Result<Json, String> {
    JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    }
    .parse_document()
}

// Base64 / base58 decoding (strict, std only)

fn base64_value(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some(u32::from(byte - b'A')),
        b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict canonical base64: length a multiple of 4, standard alphabet,
/// `=` padding only as the final one or two characters, and the
/// unused trailing bits of a padded final group must be zero, so one
/// byte string has exactly one accepted spelling. Whitespace and the
/// URL-safe alphabet are rejected.
pub fn decode_base64(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err("base64 must be non-empty".to_string());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(format!(
            "base64 length must be a multiple of 4, got {}",
            bytes.len()
        ));
    }
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return Err("base64 padding must be at most two '=' characters".to_string());
    }
    let body = &bytes[..bytes.len() - padding];
    if body.contains(&b'=') {
        return Err("base64 '=' padding may only appear at the end".to_string());
    }
    let mut values = Vec::with_capacity(bytes.len());
    for (index, &byte) in body.iter().enumerate() {
        values.push(base64_value(byte).ok_or_else(|| {
            format!(
                "base64 character at position {index} is not in the standard \
                 alphabet: '{}'",
                byte as char
            )
        })?);
    }
    // Canonical trailing bits: with one '=' the final group carries
    // 2 bytes, so the last value's low 2 bits must be zero; with two
    // '=' it carries 1 byte, so the low 4 bits must be zero.
    if let Some(&last) = values.last() {
        let mask = match padding {
            1 => 0b11,
            2 => 0b1111,
            _ => 0,
        };
        if last & mask != 0 {
            return Err("base64 is not canonically encoded (non-zero trailing bits)".to_string());
        }
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for group in values.chunks(4) {
        let mut acc: u32 = 0;
        for &value in group {
            acc = (acc << 6) | value;
        }
        // A short final group (padding removed) holds fewer bytes.
        match group.len() {
            4 => {
                out.push((acc >> 16) as u8);
                out.push((acc >> 8) as u8);
                out.push(acc as u8);
            }
            3 => {
                out.push((acc >> 10) as u8);
                out.push((acc >> 2) as u8);
            }
            2 => out.push((acc >> 4) as u8),
            _ => return Err("base64 final group is too short".to_string()),
        }
    }
    Ok(out)
}

/// Validate strict canonical base64 shape (same rules as
/// [`decode_base64`]) and return the decoded length without
/// allocating the bytes. Used to measure an oversized transaction
/// without decoding megabytes just to reject or skip it.
pub fn base64_decoded_len(text: &str) -> Result<usize, String> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err("base64 must be non-empty".to_string());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(format!(
            "base64 length must be a multiple of 4, got {}",
            bytes.len()
        ));
    }
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return Err("base64 padding must be at most two '=' characters".to_string());
    }
    let body = &bytes[..bytes.len() - padding];
    let mut last_value = 0u32;
    for (index, &byte) in body.iter().enumerate() {
        last_value = base64_value(byte).ok_or_else(|| {
            format!(
                "base64 character at position {index} is not in the standard \
                 alphabet: '{}'",
                byte as char
            )
        })?;
    }
    let mask = match padding {
        1 => 0b11,
        2 => 0b1111,
        _ => 0,
    };
    if last_value & mask != 0 {
        return Err("base64 is not canonically encoded (non-zero trailing bits)".to_string());
    }
    Ok(bytes.len() / 4 * 3 - padding)
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_value(byte: u8) -> Option<u32> {
    BASE58_ALPHABET
        .iter()
        .position(|&c| c == byte)
        .map(|pos| pos as u32)
}

/// Decode a base58 string into exactly 32 bytes (a blockhash or key).
/// Leading `1` characters are leading zero bytes. Anything that does
/// not decode to exactly 32 bytes is an error, never padded or cut.
pub fn decode_base58_32(text: &str) -> Result<[u8; 32], String> {
    if text.is_empty() || text.len() > 64 {
        return Err(format!(
            "base58 value must be 1-64 characters, got {}",
            text.len()
        ));
    }
    let leading_zeros = text.bytes().take_while(|&b| b == b'1').count();
    // Big-endian accumulator; 64 base58 digits fit far inside this.
    let mut acc = [0u8; 64];
    let mut acc_len = 0usize;
    for (index, byte) in text.bytes().enumerate() {
        let mut carry = base58_value(byte).ok_or_else(|| {
            format!(
                "base58 character at position {index} is not in the alphabet: '{}'",
                byte as char
            )
        })?;
        for slot in acc.iter_mut().take(acc_len) {
            let value = u32::from(*slot) * 58 + carry;
            *slot = (value & 0xff) as u8;
            carry = value >> 8;
        }
        while carry > 0 {
            if acc_len >= acc.len() {
                return Err("base58 value is too large for 32 bytes".to_string());
            }
            acc[acc_len] = (carry & 0xff) as u8;
            acc_len += 1;
            carry >>= 8;
        }
    }
    // acc holds the value little-endian, without leading zero bytes.
    let total = leading_zeros + acc_len;
    if total != 32 {
        return Err(format!(
            "base58 value decodes to {total} bytes, expected exactly 32"
        ));
    }
    let mut out = [0u8; 32];
    for (index, byte) in acc[..acc_len].iter().rev().enumerate() {
        out[leading_zeros + index] = *byte;
    }
    Ok(out)
}

// getBlock response -> bundle conversion (offline, testable)

/// Why a response could not be converted. Kept structured so the live
/// path can react to the unsupported-version RPC error (-32015)
/// without string-matching.
enum ExportFailure {
    Message(String),
    Rpc { code: i64, message: String },
}

impl ExportFailure {
    fn describe(&self) -> String {
        match self {
            ExportFailure::Message(text) => text.clone(),
            ExportFailure::Rpc { code, message } => {
                format!("RPC error code {code}: {message}")
            }
        }
    }
}

impl From<String> for ExportFailure {
    fn from(text: String) -> ExportFailure {
        ExportFailure::Message(text)
    }
}

/// Convert one `getBlock` response body into an exported block.
///
/// Accepts the JSON-RPC envelope (`{"result": {...}}`) or a bare block
/// result object. The response must be the base64 encoding this
/// exporter requests: each transaction's `transaction` field must be
/// `[base64-wire-bytes, "base64"]`. A JSON-encoded transaction object
/// is rejected, because re-serializing it could produce bytes that
/// differ from what the chain accepted.
///
/// Caps are enforced here as well as on the live path, so offline
/// input gets the same bounds: the body must fit
/// `config.max_response_bytes`, and at most
/// `config.max_txs_per_block` transactions are kept (stopping early
/// is flagged as truncation). A transaction whose wire bytes are
/// empty or not valid base64 fails the whole export with its index
/// named. A transaction of 1,233-4,096 bytes is kept in full and
/// makes the bundle format v2; one over 4,096 bytes follows
/// `config.oversized_tx_policy`: fail by default, or skip-and-flag
/// when the caller opted in.
pub fn parse_get_block_response(
    body: &[u8],
    requested_slot: u64,
    config: &ExportConfig,
) -> Result<ExportedBlock, String> {
    config.validate()?;
    parse_get_block_response_inner(
        body,
        requested_slot,
        config,
        config.max_txs_per_block,
        config.max_supported_transaction_version,
        Vec::new(),
    )
    .map_err(|failure| failure.describe())
}

fn parse_get_block_response_inner(
    body: &[u8],
    requested_slot: u64,
    config: &ExportConfig,
    tx_cap: usize,
    version_used: u64,
    mut notes: Vec<String>,
) -> Result<ExportedBlock, ExportFailure> {
    if body.len() > config.max_response_bytes {
        return Err(format!(
            "getBlock response for slot {requested_slot} is {} bytes, over the \
             {} byte cap; refusing to parse an oversized response",
            body.len(),
            config.max_response_bytes
        )
        .into());
    }
    let text = std::str::from_utf8(body).map_err(|err| {
        format!("getBlock response for slot {requested_slot} is not valid UTF-8: {err}")
    })?;
    let parsed = parse_json(text).map_err(|err| {
        format!("getBlock response for slot {requested_slot} is not valid JSON: {err}")
    })?;
    let result = block_result(&parsed, requested_slot)?;

    let txs_json = result
        .get("transactions")
        .and_then(Json::as_arr)
        .ok_or_else(|| {
            format!(
                "getBlock result for slot {requested_slot} has no transactions \
                 array; transactionDetails must be \"full\""
            )
        })?;
    let original_tx_count = txs_json.len();

    let parent_slot = match result.get("parentSlot") {
        None | Some(Json::Null) => {
            notes.push("result.parentSlot not reported; parent slot unknown".to_string());
            None
        }
        Some(value) => {
            let parent = value.as_u64().ok_or_else(|| {
                format!(
                    "getBlock result for slot {requested_slot}: parentSlot is not an \
                     unsigned integer"
                )
            })?;
            if parent >= requested_slot {
                return Err(format!(
                    "getBlock result for slot {requested_slot}: parentSlot {parent} \
                     is not below the slot; refusing inconsistent metadata"
                )
                .into());
            }
            Some(parent)
        }
    };

    let (blockhash, blockhash_base58) =
        decode_optional_hash(result, "blockhash", requested_slot, &mut notes)?;
    let (_, previous_blockhash_base58) =
        decode_optional_hash(result, "previousBlockhash", requested_slot, &mut notes)?;

    let block_height = optional_u64(result, "blockHeight", requested_slot)?;
    let block_time = match result.get("blockTime") {
        None | Some(Json::Null) => None,
        Some(value) => Some(value.as_i64().ok_or_else(|| {
            format!("getBlock result for slot {requested_slot}: blockTime is not an integer")
        })?),
    };

    // Scan in block order, keeping at most tx_cap transactions.
    // Oversized transactions either fail the export (default) or are
    // skipped and recorded (opt-in); scanning continues past a skip
    // so the cap counts kept transactions. If the cap fills before
    // the block ends, the unexamined remainder makes the export
    // truncated, whatever those transactions would have been.
    let mut txs: Vec<BlockTx> = Vec::with_capacity(original_tx_count.min(tx_cap));
    let mut missing_outcome_count = 0usize;
    let mut version_counts: Vec<(String, usize)> = Vec::new();
    let mut skipped_oversized_count = 0usize;
    let mut skipped_oversized_indices: Vec<usize> = Vec::new();
    let mut truncated = false;
    for (index, tx_json) in txs_json.iter().enumerate() {
        if txs.len() >= tx_cap {
            truncated = true;
            break;
        }
        let wire_bytes = match decode_wire_bytes(tx_json, index, requested_slot)? {
            WireBytes::Kept(bytes) => bytes,
            WireBytes::Oversized(size) => match config.oversized_tx_policy {
                OversizedTxPolicy::Fail => {
                    return Err(format!(
                        "getBlock slot {requested_slot} tx {index}: wire bytes are \
                         {size} bytes, over the {MAX_TX_BYTES_V2} byte bundle format v2 limit; \
                         refusing to cut or drop it (opt into \
                         OversizedTxPolicy::SkipAndFlag to export the rest of the \
                         block labelled incomplete)"
                    )
                    .into());
                }
                OversizedTxPolicy::SkipAndFlag => {
                    skipped_oversized_count += 1;
                    if skipped_oversized_indices.len() < MAX_RECORDED_SKIPPED_INDICES {
                        skipped_oversized_indices.push(index);
                    }
                    continue;
                }
            },
        };
        let expected = decode_expected_outcome(tx_json, index, requested_slot, config)?;
        if expected.is_none() {
            missing_outcome_count += 1;
        }
        let version_label = match tx_json.get("version") {
            Some(Json::Str(s)) => s.clone(),
            Some(Json::Num(raw)) => raw.clone(),
            _ => "unknown".to_string(),
        };
        match version_counts
            .iter_mut()
            .find(|(label, _)| *label == version_label)
        {
            Some((_, count)) => *count += 1,
            None => version_counts.push((version_label, 1)),
        }
        txs.push(BlockTx {
            wire_bytes,
            expected,
        });
    }
    version_counts.sort();
    let kept = txs.len();
    let skipped_indices_truncated = skipped_oversized_indices.len() < skipped_oversized_count;
    let incomplete = truncated || skipped_oversized_count > 0;
    if truncated {
        notes.push(format!(
            "truncated: kept {kept} transactions and stopped at the cap of \
             {tx_cap} before examining all {original_tx_count} transactions in \
             the block; this bundle is not the whole block"
        ));
    }
    if skipped_oversized_count > 0 {
        notes.push(format!(
            "incomplete: skipped {skipped_oversized_count} oversized transactions \
             (wire bytes over the {MAX_TX_BYTES_V2} byte bundle format v2 limit) at block \
             indices {:?}{}; bundle tx indices are renumbered positions among \
             the kept transactions, not block positions",
            skipped_oversized_indices,
            if skipped_indices_truncated {
                " (index list truncated; count is exact)"
            } else {
                ""
            }
        ));
    }
    let large_tx_count = txs
        .iter()
        .filter(|tx| tx.wire_bytes.len() > MAX_TX_BYTES)
        .count();
    if large_tx_count > 0 {
        notes.push(format!(
            "{large_tx_count} kept transactions exceed the {MAX_TX_BYTES} byte \
             bundle format v1 limit and are represented in full by format v2 \
             (per-tx cap {MAX_TX_BYTES_V2} bytes) with an integrity hash line; \
             none was truncated"
        ));
    }
    if missing_outcome_count > 0 {
        notes.push(format!(
            "{missing_outcome_count} of {kept} kept transactions report no meta.err; \
             their expected outcome is unknown and recorded as absent, not success"
        ));
    }
    notes.push(
        "lookup-table contents were not fetched; no lookup lines are declared, so \
         v0 transactions referencing tables classify as lookup-table-missing"
            .to_string(),
    );
    if !config.include_compute_units {
        notes.push(
            "compute units not recorded (include_compute_units is off); cu= is \
             omitted rather than compared against a different accounting model"
                .to_string(),
        );
    }

    let suffix = match (truncated, skipped_oversized_count > 0) {
        (true, true) => "-truncated-incomplete",
        (true, false) => "-truncated",
        (false, true) => "-incomplete",
        (false, false) => "",
    };
    let bundle = BlockBundle {
        name: format!("{}-{requested_slot}{suffix}", config.name_prefix),
        cluster: config.cluster.clone(),
        provenance: format!("getblock-export{suffix}"),
        slot: requested_slot,
        parent_slot,
        blockhash,
        lookups: Vec::new(),
        txs,
        expected_root: None,
    };
    let format_version = bundle_format_version(&bundle);
    let integrity_hash_hex =
        (format_version == 2).then(|| encode_hex(&bundle_integrity_hash(&bundle)));
    let provenance = ExportProvenance {
        endpoint: config.endpoint.clone(),
        cluster: config.cluster.clone(),
        fetched_at_label: config.fetched_at_label.clone(),
        requested_slot,
        slot: requested_slot,
        parent_slot,
        blockhash_hex: blockhash.map(|hash| encode_hex(&hash)),
        blockhash_base58,
        previous_blockhash_base58,
        block_height,
        block_time,
        original_tx_count,
        exported_tx_count: kept,
        bundle_format_version: format_version,
        large_tx_count,
        integrity_hash_hex,
        truncated,
        skipped_oversized_count,
        skipped_oversized_indices,
        skipped_indices_truncated,
        incomplete,
        missing_outcome_count,
        version_counts,
        max_supported_transaction_version_used: version_used,
        include_compute_units: config.include_compute_units,
        notes,
    };
    Ok(ExportedBlock { bundle, provenance })
}

/// Resolve the JSON-RPC envelope, surfacing RPC errors verbatim.
fn block_result(value: &Json, requested_slot: u64) -> Result<&Json, ExportFailure> {
    if let Some(error) = value.get("error")
        && !error.is_null()
    {
        return Err(ExportFailure::Rpc {
            code: error.get("code").and_then(Json::as_i64).unwrap_or(0),
            message: error
                .get("message")
                .and_then(Json::as_str)
                .unwrap_or("unknown RPC error")
                .to_string(),
        });
    }
    if let Some(result) = value.get("result") {
        if result.is_null() {
            return Err(format!(
                "getBlock slot {requested_slot} returned a null result \
                 (block not available for that slot)"
            )
            .into());
        }
        return Ok(result);
    }
    // Bare block result object without the envelope (offline input).
    Ok(value)
}

fn decode_optional_hash(
    result: &Json,
    field: &str,
    requested_slot: u64,
    notes: &mut Vec<String>,
) -> Result<(Option<[u8; 32]>, Option<String>), ExportFailure> {
    match result.get(field) {
        None | Some(Json::Null) => {
            notes.push(format!("result.{field} not reported; recorded as unknown"));
            Ok((None, None))
        }
        Some(value) => {
            let spelled = value.as_str().ok_or_else(|| {
                format!("getBlock result for slot {requested_slot}: {field} is not a string")
            })?;
            let bytes = decode_base58_32(spelled).map_err(|err| {
                format!(
                    "getBlock result for slot {requested_slot}: {field} '{spelled}' \
                     does not decode as base58-32: {err}"
                )
            })?;
            Ok((Some(bytes), Some(spelled.to_string())))
        }
    }
}

fn optional_u64(
    result: &Json,
    field: &str,
    requested_slot: u64,
) -> Result<Option<u64>, ExportFailure> {
    match result.get(field) {
        None | Some(Json::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            format!(
                "getBlock result for slot {requested_slot}: {field} is not an \
                 unsigned integer"
            )
            .into()
        }),
    }
}

/// Wire bytes of one transaction, or its measured size when it
/// exceeds the bundle limit (policy decides what happens then).
enum WireBytes {
    Kept(Vec<u8>),
    Oversized(usize),
}

/// Exact wire bytes from the base64 transaction encoding. Any other
/// shape is an error: this exporter never re-serializes JSON into
/// wire bytes. Oversized wire bytes are measured, not decoded.
fn decode_wire_bytes(
    tx_json: &Json,
    index: usize,
    requested_slot: u64,
) -> Result<WireBytes, ExportFailure> {
    let transaction = tx_json.get("transaction").ok_or_else(|| {
        format!(
            "getBlock slot {requested_slot} tx {index}: no transaction field; \
             transactionDetails must be \"full\""
        )
    })?;
    let pair = transaction.as_arr().ok_or_else(|| {
        format!(
            "getBlock slot {requested_slot} tx {index}: transaction is not the \
             [base64, \"base64\"] pair; JSON-encoded transactions cannot be \
             exported as exact wire bytes"
        )
    })?;
    if pair.len() != 2 || pair[1].as_str() != Some("base64") {
        return Err(format!(
            "getBlock slot {requested_slot} tx {index}: transaction encoding is \
             not \"base64\"; refusing to guess at wire bytes"
        )
        .into());
    }
    let encoded = pair[0].as_str().ok_or_else(|| {
        format!("getBlock slot {requested_slot} tx {index}: base64 wire bytes are not a string")
    })?;
    let decoded_len = base64_decoded_len(encoded).map_err(|err| {
        format!("getBlock slot {requested_slot} tx {index}: invalid base64 wire bytes: {err}")
    })?;
    if decoded_len == 0 {
        return Err(
            format!("getBlock slot {requested_slot} tx {index}: wire bytes are empty").into(),
        );
    }
    if decoded_len > MAX_TX_BYTES_V2 {
        return Ok(WireBytes::Oversized(decoded_len));
    }
    let wire_bytes = decode_base64(encoded).map_err(|err| {
        format!("getBlock slot {requested_slot} tx {index}: invalid base64 wire bytes: {err}")
    })?;
    debug_assert_eq!(wire_bytes.len(), decoded_len);
    Ok(WireBytes::Kept(wire_bytes))
}

/// `meta.err` null -> committed, non-null -> execution-failed, absent
/// meta or err -> unknown (`None`). Fee and (opt-in) compute units
/// must be exact unsigned integers when present.
fn decode_expected_outcome(
    tx_json: &Json,
    index: usize,
    requested_slot: u64,
    config: &ExportConfig,
) -> Result<Option<TxOutcome>, ExportFailure> {
    let meta = match tx_json.get("meta") {
        None | Some(Json::Null) => return Ok(None),
        Some(meta) => meta,
    };
    let status = match meta.get("err") {
        None => return Ok(None),
        Some(err) if err.is_null() => OutcomeStatus::Committed,
        Some(_) => OutcomeStatus::ExecutionFailed,
    };
    let fee_lamports = match meta.get("fee") {
        None | Some(Json::Null) => None,
        Some(value) => Some(value.as_u64().ok_or_else(|| {
            format!(
                "getBlock slot {requested_slot} tx {index}: meta.fee is not an \
                 unsigned integer"
            )
        })?),
    };
    let compute_units = if config.include_compute_units {
        match meta.get("computeUnitsConsumed") {
            None | Some(Json::Null) => None,
            Some(value) => Some(value.as_u64().ok_or_else(|| {
                format!(
                    "getBlock slot {requested_slot} tx {index}: \
                     meta.computeUnitsConsumed is not an unsigned integer"
                )
            })?),
        }
    } else {
        None
    };
    Ok(Some(TxOutcome {
        status,
        fee_lamports,
        compute_units,
    }))
}

// Serialization: bundle text and summary JSON

/// Make arbitrary text safe for a bundle `#` comment line: printable
/// ASCII only, one line, bounded length.
fn comment_safe(text: &str) -> String {
    let mut out: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .take(300)
        .collect();
    if text.chars().count() > 300 {
        out.push_str("...");
    }
    out
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_opt_string(value: &Option<String>) -> String {
    match value {
        Some(text) => format!("\"{}\"", json_escape(text)),
        None => "null".to_string(),
    }
}

fn json_opt_u64(value: Option<u64>) -> String {
    value
        .map(|v| v.to_string())
        .unwrap_or_else(|| "null".to_string())
}

impl ExportedBlock {
    /// Bundle text (format v1, or v2 when a kept transaction needs
    /// it) preceded by a `#` provenance comment
    /// header. The bundle parser ignores comments, so the text parses
    /// as exactly [`ExportedBlock::bundle`]; the header exists so the
    /// slot, blockhash, fetch label, counts, and truncation flag
    /// travel with the file. Truncation is also in the bundle name
    /// and provenance label, which comments alone could lose.
    pub fn to_bundle_text(&self) -> String {
        let p = &self.provenance;
        let mut out = String::new();
        out.push_str("# hypercore real-block export (getBlock, base64 wire bytes)\n");
        out.push_str(&format!("# endpoint: {}\n", comment_safe(&p.endpoint)));
        out.push_str(&format!("# cluster: {}\n", comment_safe(&p.cluster)));
        out.push_str(&format!(
            "# fetched-at (caller-supplied label): {}\n",
            comment_safe(&p.fetched_at_label)
        ));
        out.push_str(&format!("# slot: {}\n", p.slot));
        out.push_str(&format!(
            "# parent-slot: {}\n",
            p.parent_slot
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        ));
        out.push_str(&format!(
            "# blockhash (base58): {}\n",
            p.blockhash_base58.as_deref().unwrap_or("unknown")
        ));
        out.push_str(&format!(
            "# bundle-format: {} (large-txs over {} bytes: {}, integrity: {})\n",
            p.bundle_format_version,
            MAX_TX_BYTES,
            p.large_tx_count,
            p.integrity_hash_hex
                .as_deref()
                .unwrap_or("none (format v1)")
        ));
        out.push_str(&format!(
            "# transactions: exported {} of {} (truncated: {}, \
             skipped-oversized: {}, incomplete: {})\n",
            p.exported_tx_count,
            p.original_tx_count,
            p.truncated,
            p.skipped_oversized_count,
            p.incomplete
        ));
        for note in &p.notes {
            out.push_str(&format!("# note: {}\n", comment_safe(note)));
        }
        out.push_str(&serialize_block_bundle(&self.bundle));
        out
    }

    /// Small JSON summary of the export: full provenance and counts,
    /// plus at most `max_txs_in_summary` transactions (wire hex and
    /// expected outcome). When the summary holds fewer transactions
    /// than the bundle, `summary_truncated` is true; when the bundle
    /// itself is a prefix of the block, `truncated` is true. Both
    /// flags are always present so a sample file can never be
    /// mistaken for a complete block.
    pub fn to_summary_json(&self, max_txs_in_summary: usize) -> String {
        let p = &self.provenance;
        let summary_txs = self.bundle.txs.len().min(max_txs_in_summary);
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"format\": \"hypercore-real-block-sample 1\",\n");
        out.push_str(&format!(
            "  \"endpoint\": \"{}\",\n",
            json_escape(&p.endpoint)
        ));
        out.push_str(&format!(
            "  \"cluster\": \"{}\",\n",
            json_escape(&p.cluster)
        ));
        out.push_str(&format!(
            "  \"fetched_at_label\": \"{}\",\n",
            json_escape(&p.fetched_at_label)
        ));
        out.push_str(&format!("  \"slot\": {},\n", p.slot));
        out.push_str(&format!(
            "  \"parent_slot\": {},\n",
            json_opt_u64(p.parent_slot)
        ));
        out.push_str(&format!(
            "  \"blockhash_base58\": {},\n",
            json_opt_string(&p.blockhash_base58)
        ));
        out.push_str(&format!(
            "  \"blockhash_hex\": {},\n",
            json_opt_string(&p.blockhash_hex)
        ));
        out.push_str(&format!(
            "  \"previous_blockhash_base58\": {},\n",
            json_opt_string(&p.previous_blockhash_base58)
        ));
        out.push_str(&format!(
            "  \"block_height\": {},\n",
            json_opt_u64(p.block_height)
        ));
        out.push_str(&format!(
            "  \"block_time\": {},\n",
            p.block_time
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string())
        ));
        out.push_str(&format!(
            "  \"original_tx_count\": {},\n",
            p.original_tx_count
        ));
        out.push_str(&format!(
            "  \"exported_tx_count\": {},\n",
            p.exported_tx_count
        ));
        out.push_str(&format!(
            "  \"bundle_format_version\": {},\n",
            p.bundle_format_version
        ));
        out.push_str(&format!("  \"large_tx_count\": {},\n", p.large_tx_count));
        out.push_str(&format!(
            "  \"integrity_hash_hex\": {},\n",
            json_opt_string(&p.integrity_hash_hex)
        ));
        out.push_str(&format!("  \"truncated\": {},\n", p.truncated));
        out.push_str(&format!(
            "  \"skipped_oversized_count\": {},\n",
            p.skipped_oversized_count
        ));
        out.push_str("  \"skipped_oversized_indices\": [");
        let indices: Vec<String> = p
            .skipped_oversized_indices
            .iter()
            .map(|index| index.to_string())
            .collect();
        out.push_str(&indices.join(", "));
        out.push_str("],\n");
        out.push_str(&format!(
            "  \"skipped_indices_truncated\": {},\n",
            p.skipped_indices_truncated
        ));
        out.push_str(&format!("  \"incomplete\": {},\n", p.incomplete));
        out.push_str(&format!(
            "  \"missing_outcome_count\": {},\n",
            p.missing_outcome_count
        ));
        out.push_str("  \"version_counts_kept_txs\": {");
        let versions: Vec<String> = p
            .version_counts
            .iter()
            .map(|(label, count)| format!("\"{}\": {count}", json_escape(label)))
            .collect();
        out.push_str(&versions.join(", "));
        out.push_str("},\n");
        out.push_str(&format!(
            "  \"max_supported_transaction_version_used\": {},\n",
            p.max_supported_transaction_version_used
        ));
        out.push_str(&format!(
            "  \"include_compute_units\": {},\n",
            p.include_compute_units
        ));
        out.push_str("  \"notes\": [");
        let notes: Vec<String> = p
            .notes
            .iter()
            .map(|note| format!("\"{}\"", json_escape(note)))
            .collect();
        out.push_str(&notes.join(", "));
        out.push_str("],\n");
        out.push_str(&format!("  \"summary_tx_count\": {summary_txs},\n"));
        out.push_str(&format!(
            "  \"summary_truncated\": {},\n",
            summary_txs < self.bundle.txs.len()
        ));
        out.push_str("  \"transactions\": [");
        for (index, tx) in self.bundle.txs.iter().take(summary_txs).enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str("\n    {");
            out.push_str(&format!("\"index\": {index}, "));
            out.push_str(&format!("\"wire_bytes_len\": {}, ", tx.wire_bytes.len()));
            out.push_str(&format!(
                "\"wire_hex\": \"{}\", ",
                encode_hex(&tx.wire_bytes)
            ));
            match &tx.expected {
                Some(expected) => {
                    out.push_str(&format!("\"expect\": \"{}\", ", expected.status));
                    out.push_str(&format!(
                        "\"fee_lamports\": {}, ",
                        json_opt_u64(expected.fee_lamports)
                    ));
                    out.push_str(&format!(
                        "\"compute_units\": {}",
                        json_opt_u64(expected.compute_units)
                    ));
                }
                None => {
                    out.push_str(
                        "\"expect\": null, \"fee_lamports\": null, \
                                   \"compute_units\": null",
                    );
                }
            }
            out.push('}');
        }
        if summary_txs > 0 {
            out.push('\n');
            out.push_str("  ");
        }
        out.push_str("]\n}\n");
        out
    }
}

// Live fetch (curl subprocess, sequential, bounded)

/// One `getBlock` JSON-RPC request body. Every interpolated value is
/// a number this module formatted, so no caller text reaches the body.
fn get_block_request_body(slot: u64, max_supported_version: u64) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getBlock\",\"params\":[{slot},\
         {{\"encoding\":\"base64\",\"transactionDetails\":\"full\",\"rewards\":false,\
         \"commitment\":\"finalized\",\
         \"maxSupportedTransactionVersion\":{max_supported_version}}}]}}"
    )
}

/// POST one request body through curl and return the response body,
/// enforcing the size cap while reading (not after buffering an
/// unbounded body). No shell: arguments are an array, the endpoint
/// was allowlist-validated, it is passed after `--`, redirects are
/// refused, and the protocol is pinned to https both ways.
fn rpc_post(config: &ExportConfig, body: &str, what: &str) -> Result<Vec<u8>, String> {
    let timeout = config.timeout_secs.to_string();
    let connect_timeout = config.timeout_secs.min(10).to_string();
    let max_filesize = config.max_response_bytes.to_string();
    // Proxy env is cleared by default so the environment cannot
    // alter TLS or routing. Operators whose egress requires a
    // proxy opt in explicitly with HYPERCORE_ALLOW_ENV_PROXY=1;
    // TLS verification and https pinning still apply.
    let allow_env_proxy = std::env::var("HYPERCORE_ALLOW_ENV_PROXY").is_ok_and(|v| v == "1");
    let mut command = Command::new("curl");
    command.env_remove("CURL_HOME");
    if !allow_env_proxy {
        for key in [
            "http_proxy",
            "https_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "all_proxy",
            "ALL_PROXY",
        ] {
            command.env_remove(key);
        }
    }
    let mut child = command
        .args([
            "-q",
            "-sS",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "0",
            "--connect-timeout",
            &connect_timeout,
            "--max-time",
            &timeout,
            "--max-filesize",
            &max_filesize,
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            "--",
            &config.endpoint,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("block export blocker: could not run curl for {what}: {err}"))?;

    // The request body is a few hundred bytes; writing it before
    // reading stdout cannot deadlock on pipe capacity.
    let write_result = child
        .stdin
        .take()
        .expect("stdin was piped")
        .write_all(body.as_bytes());
    if let Err(err) = write_result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "block export blocker: could not send {what} request body to curl: {err}"
        ));
    }

    let mut stdout = child.stdout.take().expect("stdout was piped");
    let mut response = Vec::new();
    let read_result = stdout
        .by_ref()
        .take(config.max_response_bytes as u64 + 1)
        .read_to_end(&mut response);
    if let Err(err) = read_result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "block export blocker: could not read {what} response from curl: {err}"
        ));
    }
    if response.len() > config.max_response_bytes {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "block export blocker: {what} response exceeds the {} byte cap; \
             refusing an oversized response",
            config.max_response_bytes
        ));
    }
    let status = child
        .wait()
        .map_err(|err| format!("block export blocker: curl for {what} did not exit: {err}"))?;
    if !status.success() {
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.by_ref().take(4096).read_to_string(&mut stderr);
        }
        return Err(format!(
            "block export blocker: curl {what} to {} failed with {status}: {}",
            config.endpoint,
            stderr.trim()
        ));
    }
    Ok(response)
}

/// Extract the required version from an RPC -32015 message of the form
/// `... "maxSupportedTransactionVersion": 1`. Bounded: an absurd
/// version number is `None`, not a request this exporter will make.
fn parse_required_version(message: &str) -> Option<u64> {
    let marker = "maxSupportedTransactionVersion";
    let after_marker = &message[message.find(marker)? + marker.len()..];
    let digits: String = after_marker
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .take(3)
        .collect();
    let version: u64 = digits.parse().ok()?;
    (version <= HARD_MAX_SUPPORTED_VERSION).then_some(version)
}

/// Fetch and convert one slot, negotiating the transaction version
/// once if the endpoint requires a newer one. `tx_cap` is the
/// effective per-block cap (already min'ed with any remaining range
/// budget by the caller).
fn fetch_block(
    config: &ExportConfig,
    slot: u64,
    tx_cap: usize,
    version: &mut u64,
    negotiated: &mut bool,
) -> Result<ExportedBlock, String> {
    let body = get_block_request_body(slot, *version);
    let response = rpc_post(config, &body, &format!("getBlock slot {slot}"))?;
    match parse_get_block_response_inner(&response, slot, config, tx_cap, *version, Vec::new()) {
        Ok(block) => Ok(block),
        Err(ExportFailure::Rpc {
            code: -32015,
            message,
        }) if !*negotiated => {
            let required = parse_required_version(&message).ok_or_else(|| {
                format!(
                    "block export blocker: getBlock slot {slot} rejected \
                     maxSupportedTransactionVersion {version} (RPC error code \
                     -32015: {message}) and no acceptable required version \
                     (at most {HARD_MAX_SUPPORTED_VERSION}) could be read from \
                     the error"
                )
            })?;
            if required <= *version {
                return Err(format!(
                    "block export blocker: getBlock slot {slot} rejected \
                     maxSupportedTransactionVersion {version} (RPC error code \
                     -32015: {message}) but named version {required}, which is \
                     not newer; not retrying"
                ));
            }
            let note = format!(
                "getBlock with maxSupportedTransactionVersion {version} was \
                 rejected at slot {slot} (RPC error code -32015: {message}); \
                 retried with maxSupportedTransactionVersion {required}"
            );
            *version = required;
            *negotiated = true;
            let retry_body = get_block_request_body(slot, *version);
            let retry_response = rpc_post(config, &retry_body, &format!("getBlock slot {slot}"))?;
            parse_get_block_response_inner(
                &retry_response,
                slot,
                config,
                tx_cap,
                *version,
                vec![note],
            )
            .map_err(|failure| match failure {
                ExportFailure::Message(text) => format!("block export blocker: {text}"),
                rpc @ ExportFailure::Rpc { .. } => format!(
                    "block export blocker: getBlock slot {slot} at \
                     maxSupportedTransactionVersion {version}: {}",
                    rpc.describe()
                ),
            })
        }
        Err(failure) => Err(match failure {
            ExportFailure::Message(text) => format!("block export blocker: {text}"),
            rpc @ ExportFailure::Rpc { .. } => format!(
                "block export blocker: getBlock slot {slot}: {}",
                rpc.describe()
            ),
        }),
    }
}

/// Export one finalized block by slot. Read-only; sequential; bounded
/// by `config`. The error string is the exact blocker (invalid
/// config, curl failure, RPC error, oversized or malformed response).
pub fn export_block(config: &ExportConfig, slot: u64) -> Result<ExportedBlock, String> {
    config.validate()?;
    let mut version = config.max_supported_transaction_version;
    let mut negotiated = false;
    fetch_block(
        config,
        slot,
        config.max_txs_per_block,
        &mut version,
        &mut negotiated,
    )
}

/// Parse a `getSlot` JSON-RPC response body into the slot number.
/// Offline and testable; RPC errors surface verbatim, and anything
/// that is not an exact unsigned integer result is refused.
pub fn parse_get_slot_response(body: &[u8]) -> Result<u64, String> {
    let text = std::str::from_utf8(body)
        .map_err(|err| format!("getSlot response is not valid UTF-8: {err}"))?;
    let parsed =
        parse_json(text).map_err(|err| format!("getSlot response is not valid JSON: {err}"))?;
    if let Some(error) = parsed.get("error")
        && !error.is_null()
    {
        return Err(format!(
            "getSlot: RPC error code {}: {}",
            error.get("code").and_then(Json::as_i64).unwrap_or(0),
            error
                .get("message")
                .and_then(Json::as_str)
                .unwrap_or("unknown RPC error")
        ));
    }
    parsed
        .get("result")
        .and_then(Json::as_u64)
        .ok_or_else(|| "getSlot response has no unsigned-integer result".to_string())
}

/// Fetch the current finalized slot with one read-only `getSlot`
/// request (`commitment: "finalized"`). This is how the devnet
/// read/replay mode picks recent finalized blocks without the caller
/// guessing a slot; it sends no transaction and needs no key.
pub fn fetch_finalized_slot(config: &ExportConfig) -> Result<u64, String> {
    config.validate()?;
    let body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getSlot\",\
                \"params\":[{\"commitment\":\"finalized\"}]}";
    let response = rpc_post(config, body, "getSlot")?;
    parse_get_slot_response(&response)
        .map_err(|err| format!("block export blocker: {err} (endpoint {})", config.endpoint))
}

/// Export a small ascending range of finalized blocks starting at
/// `first_slot`. `block_count` must be between 1 and
/// `config.max_blocks` (itself hard-capped). Requests are sequential,
/// one at a time. A slot that fails (skipped slot, RPC error) is
/// recorded in `failures` and the range continues; the total
/// transaction cap truncates later blocks and, once exhausted, stops
/// the range with `range_truncated` set and the unfetched slots
/// counted. Only an invalid config or range is an `Err` before any
/// request; per-slot failures are data, reported in the result.
pub fn export_range(
    config: &ExportConfig,
    first_slot: u64,
    block_count: usize,
) -> Result<RangeExport, String> {
    config.validate()?;
    if block_count == 0 || block_count > config.max_blocks {
        return Err(format!(
            "block_count must be between 1 and max_blocks ({}), got {block_count}",
            config.max_blocks
        ));
    }
    first_slot
        .checked_add(block_count as u64 - 1)
        .ok_or_else(|| {
            format!("slot range starting at {first_slot} with {block_count} blocks overflows u64")
        })?;

    let mut blocks = Vec::new();
    let mut failures = Vec::new();
    let mut kept_total = 0usize;
    let mut range_truncated = false;
    let mut unfetched_slots = 0usize;
    let mut version = config.max_supported_transaction_version;
    let mut negotiated = false;

    for offset in 0..block_count {
        let slot = first_slot + offset as u64;
        let remaining = config.max_total_txs - kept_total;
        if remaining == 0 {
            range_truncated = true;
            unfetched_slots = block_count - offset;
            break;
        }
        let tx_cap = config.max_txs_per_block.min(remaining);
        match fetch_block(config, slot, tx_cap, &mut version, &mut negotiated) {
            Ok(block) => {
                kept_total += block.provenance.exported_tx_count;
                if block.provenance.truncated && tx_cap < config.max_txs_per_block {
                    range_truncated = true;
                }
                blocks.push(block);
            }
            Err(blocker) => failures.push((slot, blocker)),
        }
    }

    Ok(RangeExport {
        blocks,
        failures,
        range_truncated,
        unfetched_slots,
    })
}

// Tests. All block JSON below is SYNTHETIC, hand-built for these tests;
// it is not mainnet data and must never be quoted as such. No test
// here touches the network: endpoint and cap validation run before
// any subprocess, and conversion is exercised offline.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_bundle::parse_block_bundle;

    fn test_config() -> ExportConfig {
        let mut config = ExportConfig::new("2026-01-01T00:00:00Z");
        config.name_prefix = "synthetic-export".to_string();
        config
    }

    /// SYNTHETIC getBlock response (base64 encoding): 3 transactions.
    /// Tx 0: wire [1,2,3] ("AQID"), committed, fee 5000, cu 200.
    /// Tx 1: wire [255] ("/w=="), execution-failed, fee 5000, no cu.
    /// Tx 2: wire [9,9] ("CQk="), meta null (outcome unknown).
    /// Blockhash/previous are 32 zero bytes in base58 ("1" x 32).
    fn synthetic_response() -> String {
        let zeros = "1".repeat(32);
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{
              "blockhash":"{zeros}",
              "previousBlockhash":"{zeros}",
              "parentSlot":41,
              "blockHeight":40,
              "blockTime":1700000000,
              "transactions":[
                {{"version":"legacy",
                  "meta":{{"err":null,"fee":5000,"computeUnitsConsumed":200}},
                  "transaction":["AQID","base64"]}},
                {{"version":0,
                  "meta":{{"err":{{"InstructionError":[0,"Custom"]}},"fee":5000}},
                  "transaction":["/w==","base64"]}},
                {{"version":1,"meta":null,"transaction":["CQk=","base64"]}}
              ]}}}}"#
        )
    }

    #[test]
    fn synthetic_block_converts_to_bundle_with_provenance() {
        let config = test_config();
        let exported = parse_get_block_response(synthetic_response().as_bytes(), 42, &config)
            .expect("synthetic response converts");
        let p = &exported.provenance;
        assert_eq!(p.slot, 42);
        assert_eq!(p.parent_slot, Some(41));
        assert_eq!(
            p.blockhash_base58.as_deref(),
            Some("11111111111111111111111111111111")
        );
        assert_eq!(p.blockhash_hex.as_deref(), Some("00".repeat(32).as_str()));
        assert_eq!(p.block_height, Some(40));
        assert_eq!(p.block_time, Some(1_700_000_000));
        assert_eq!(p.original_tx_count, 3);
        assert_eq!(p.exported_tx_count, 3);
        assert!(!p.truncated);
        assert_eq!(p.skipped_oversized_count, 0);
        assert!(!p.incomplete);
        assert_eq!(p.missing_outcome_count, 1);
        assert_eq!(p.fetched_at_label, "2026-01-01T00:00:00Z");
        assert_eq!(
            p.version_counts,
            vec![
                ("0".to_string(), 1),
                ("1".to_string(), 1),
                ("legacy".to_string(), 1)
            ]
        );

        let bundle = &exported.bundle;
        assert_eq!(bundle.name, "synthetic-export-42");
        assert_eq!(bundle.cluster, "mainnet-beta");
        assert_eq!(bundle.provenance, "getblock-export");
        assert_eq!(bundle.slot, 42);
        assert_eq!(bundle.parent_slot, Some(41));
        assert_eq!(bundle.blockhash, Some([0u8; 32]));
        assert!(bundle.lookups.is_empty());
        assert_eq!(bundle.expected_root, None);
        assert_eq!(bundle.txs[0].wire_bytes, vec![1, 2, 3]);
        assert_eq!(
            bundle.txs[0].expected,
            Some(TxOutcome {
                status: OutcomeStatus::Committed,
                fee_lamports: Some(5000),
                // cu omitted: include_compute_units defaults off.
                compute_units: None,
            })
        );
        assert_eq!(
            bundle.txs[1].expected.map(|o| o.status),
            Some(OutcomeStatus::ExecutionFailed)
        );
        assert_eq!(bundle.txs[2].expected, None);

        // Bundle text (with provenance comments) parses back to the
        // same bundle: comments are ignored by the bundle parser.
        let text = exported.to_bundle_text();
        assert!(text.contains("# slot: 42"));
        assert!(text.contains("truncated: false"));
        assert_eq!(
            parse_block_bundle(&text).expect("bundle text parses"),
            *bundle
        );

        // Summary JSON carries both truncation flags, always.
        let summary = exported.to_summary_json(2);
        assert!(summary.contains("\"original_tx_count\": 3"));
        assert!(summary.contains("\"truncated\": false"));
        assert!(summary.contains("\"summary_tx_count\": 2"));
        assert!(summary.contains("\"summary_truncated\": true"));
        assert!(summary.contains("\"wire_hex\": \"010203\""));
    }

    #[test]
    fn compute_units_recorded_only_when_opted_in() {
        let mut config = test_config();
        config.include_compute_units = true;
        let exported = parse_get_block_response(synthetic_response().as_bytes(), 42, &config)
            .expect("synthetic response converts");
        assert_eq!(
            exported.bundle.txs[0]
                .expected
                .and_then(|o| o.compute_units),
            Some(200)
        );
        assert_eq!(
            exported.bundle.txs[1]
                .expected
                .and_then(|o| o.compute_units),
            None
        );
    }

    #[test]
    fn tx_cap_truncates_and_flags_everywhere() {
        let mut config = test_config();
        config.max_txs_per_block = 2;
        let exported = parse_get_block_response(synthetic_response().as_bytes(), 42, &config)
            .expect("synthetic response converts");
        let p = &exported.provenance;
        assert_eq!(p.original_tx_count, 3);
        assert_eq!(p.exported_tx_count, 2);
        assert!(p.truncated);
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("truncated: kept 2 transactions"))
        );
        assert_eq!(exported.bundle.name, "synthetic-export-42-truncated");
        assert_eq!(exported.bundle.provenance, "getblock-export-truncated");
        assert!(exported.to_bundle_text().contains("truncated: true"));
        assert!(exported.to_summary_json(10).contains("\"truncated\": true"));
    }

    #[test]
    fn oversized_response_is_rejected_before_parsing() {
        let mut config = test_config();
        config.max_response_bytes = MIN_RESPONSE_BYTES;
        let body = vec![b' '; MIN_RESPONSE_BYTES + 1];
        let err =
            parse_get_block_response(&body, 42, &config).expect_err("oversized response must fail");
        assert!(err.contains("over the"), "error names the cap: {err}");
        // Exactly at the cap is parsed (and then fails as JSON, which
        // proves the size check itself passed).
        let body = vec![b' '; MIN_RESPONSE_BYTES];
        let err = parse_get_block_response(&body, 42, &config).expect_err("blank body is not JSON");
        assert!(
            err.contains("not valid JSON"),
            "size passed, JSON failed: {err}"
        );
    }

    #[test]
    fn malformed_json_and_rpc_errors_are_reported() {
        let config = test_config();
        for (body, needle) in [
            ("{not json", "not valid JSON"),
            (
                r#"{"result":{"transactions":[]}} trailing"#,
                "not valid JSON",
            ),
            (
                r#"{"error":{"code":-32009,"message":"Slot 42 was skipped"}}"#,
                "RPC error code -32009: Slot 42 was skipped",
            ),
            (r#"{"result":null}"#, "null result"),
            (r#"{"result":{}}"#, "no transactions array"),
            // Duplicate keys must not race two transactions arrays.
            (
                r#"{"result":{"transactions":[],"transactions":[]}}"#,
                "duplicate object key",
            ),
            // JSON-encoded transaction: not exact wire bytes.
            (
                r#"{"result":{"transactions":[{"meta":null,"transaction":{"message":{},"signatures":[]}}]}}"#,
                "cannot be exported as exact wire bytes",
            ),
            // Wrong encoding tag.
            (
                r#"{"result":{"transactions":[{"meta":null,"transaction":["AQID","base58"]}]}}"#,
                "not \"base64\"",
            ),
            // Invalid base64 wire bytes.
            (
                r#"{"result":{"transactions":[{"meta":null,"transaction":["AQI!","base64"]}]}}"#,
                "invalid base64",
            ),
            // parentSlot not below slot.
            (
                r#"{"result":{"parentSlot":42,"transactions":[]}}"#,
                "not below the slot",
            ),
            // Blockhash that is not base58-32.
            (
                r#"{"result":{"blockhash":"0OIl","transactions":[]}}"#,
                "does not decode as base58-32",
            ),
            // Fee that is not an exact unsigned integer.
            (
                r#"{"result":{"transactions":[{"meta":{"err":null,"fee":-5},"transaction":["AQID","base64"]}]}}"#,
                "meta.fee is not an unsigned integer",
            ),
        ] {
            let err = parse_get_block_response(body.as_bytes(), 42, &config)
                .expect_err("malformed input must fail");
            assert!(
                err.contains(needle),
                "body {body}: error '{err}' lacks '{needle}'"
            );
        }
        // Excessive nesting is rejected, not recursed into.
        let deep = "[".repeat(MAX_JSON_DEPTH + 50);
        let err = parse_get_block_response(deep.as_bytes(), 42, &config)
            .expect_err("deep nesting must fail");
        assert!(err.contains("not valid JSON"), "{err}");
        // Non-UTF8 body.
        let err =
            parse_get_block_response(&[0xff, 0xfe], 42, &config).expect_err("non-UTF8 must fail");
        assert!(err.contains("not valid UTF-8"), "{err}");
    }

    #[test]
    fn oversized_wire_tx_fails_instead_of_being_dropped() {
        // 1,233 zero bytes: over the v1 1,232-byte cap, so format v2
        // represents it in full instead of failing or skipping it.
        // Canonical base64 by hand: "AAAA" per 3 bytes, 1233 / 3 = 411.
        let large = "AAAA".repeat(411);
        let body = format!(
            r#"{{"result":{{"transactions":[{{"version":1,"meta":null,"transaction":["{large}","base64"]}}]}}}}"#
        );
        let exported = parse_get_block_response(body.as_bytes(), 42, &test_config())
            .expect("1,233-byte tx is represented by format v2");
        assert_eq!(exported.bundle.txs[0].wire_bytes.len(), 1_233);
        assert_eq!(exported.provenance.bundle_format_version, 2);
        assert_eq!(exported.provenance.large_tx_count, 1);
        assert!(exported.provenance.integrity_hash_hex.is_some());
        assert!(!exported.provenance.incomplete);
        assert_eq!(
            parse_block_bundle(&exported.to_bundle_text()).expect("v2 bundle parses"),
            exported.bundle
        );

        // 4,097 zero bytes: over even the v2 cap. Canonical base64:
        // 4095 bytes as "AAAA" x 1365, then 2 bytes as "AAA=".
        let encoded = format!("{}AAA=", "AAAA".repeat(1_365));
        let body = format!(
            r#"{{"result":{{"transactions":[{{"meta":null,"transaction":["{encoded}","base64"]}}]}}}}"#
        );
        let err = parse_get_block_response(body.as_bytes(), 42, &test_config())
            .expect_err("wire tx over the v2 cap must fail by default");
        assert!(err.contains("tx 0"), "{err}");
        assert!(err.contains("4097 bytes"), "{err}");

        // Opt-in skip-and-flag: the oversized tx (block index 1) is
        // omitted, counted, indexed, and labelled incomplete
        // everywhere; the small txs around it are kept in order.
        let body = format!(
            r#"{{"result":{{"transactions":[
              {{"version":"legacy","meta":{{"err":null,"fee":1}},"transaction":["AQID","base64"]}},
              {{"version":1,"meta":{{"err":null,"fee":1}},"transaction":["{encoded}","base64"]}},
              {{"version":0,"meta":null,"transaction":["CQk=","base64"]}}
            ]}}}}"#
        );
        let mut config = test_config();
        config.oversized_tx_policy = OversizedTxPolicy::SkipAndFlag;
        let exported = parse_get_block_response(body.as_bytes(), 42, &config)
            .expect("skip-and-flag export succeeds");
        let p = &exported.provenance;
        assert_eq!(p.original_tx_count, 3);
        assert_eq!(p.exported_tx_count, 2);
        assert!(!p.truncated);
        assert_eq!(p.skipped_oversized_count, 1);
        assert_eq!(p.skipped_oversized_indices, vec![1]);
        assert!(!p.skipped_indices_truncated);
        assert!(p.incomplete);
        assert!(p.notes.iter().any(|n| n.contains("incomplete: skipped 1")));
        assert_eq!(exported.bundle.name, "synthetic-export-42-incomplete");
        assert_eq!(exported.bundle.provenance, "getblock-export-incomplete");
        assert_eq!(exported.bundle.txs[0].wire_bytes, vec![1, 2, 3]);
        assert_eq!(exported.bundle.txs[1].wire_bytes, vec![9, 9]);
        assert!(exported.to_bundle_text().contains("incomplete: true"));
        let summary = exported.to_summary_json(10);
        assert!(summary.contains("\"skipped_oversized_count\": 1"));
        assert!(summary.contains("\"skipped_oversized_indices\": [1]"));
        assert!(summary.contains("\"incomplete\": true"));
        // The incomplete bundle still parses as a bundle.
        assert_eq!(
            parse_block_bundle(&exported.to_bundle_text()).expect("bundle parses"),
            exported.bundle
        );
    }

    #[test]
    fn cluster_constructors_pin_endpoint_and_label() {
        let devnet = ExportConfig::devnet("2026-01-01T00:00:00Z");
        assert_eq!(devnet.endpoint, DEVNET_ENDPOINT);
        assert_eq!(devnet.cluster, "devnet");
        assert_eq!(devnet.name_prefix, "devnet-block");
        devnet.validate().expect("devnet config validates");
        let mainnet = ExportConfig::new("2026-01-01T00:00:00Z");
        assert_eq!(mainnet.endpoint, MAINNET_BETA_ENDPOINT);
        assert_eq!(mainnet.cluster, "mainnet-beta");
        assert_eq!(mainnet.name_prefix, "real-block");
        let testnet =
            ExportConfig::for_cluster("testnet", "2026-01-01T00:00:00Z").expect("testnet");
        assert_eq!(testnet.endpoint, TESTNET_ENDPOINT);
        assert!(ExportConfig::for_cluster("localnet", "2026-01-01T00:00:00Z").is_err());
        assert!(ExportConfig::for_cluster("", "2026-01-01T00:00:00Z").is_err());
    }

    #[test]
    fn get_slot_response_parses_and_surfaces_errors() {
        assert_eq!(
            parse_get_slot_response(br#"{"jsonrpc":"2.0","result":123456,"id":1}"#),
            Ok(123456)
        );
        let err = parse_get_slot_response(
            br#"{"jsonrpc":"2.0","error":{"code":-32005,"message":"Node is behind"},"id":1}"#,
        )
        .expect_err("RPC error surfaces");
        assert!(err.contains("-32005"), "{err}");
        assert!(err.contains("Node is behind"), "{err}");
        assert!(parse_get_slot_response(br#"{"result":"123"}"#).is_err());
        assert!(parse_get_slot_response(br#"{"result":-1}"#).is_err());
        assert!(parse_get_slot_response(br#"{"result":null}"#).is_err());
        assert!(parse_get_slot_response(b"not json").is_err());
    }

    #[test]
    fn endpoint_allowlist_rejects_injection_and_mislabels() {
        for (endpoint, cluster) in [
            ("https://api.mainnet-beta.solana.com", "mainnet-beta"),
            ("https://api.mainnet-beta.solana.com/", "mainnet-beta"),
            ("https://api.mainnet-beta.solana.com:443", "mainnet-beta"),
            ("https://api.devnet.solana.com", "devnet"),
            ("https://api.testnet.solana.com", "testnet"),
        ] {
            assert!(
                validate_endpoint(endpoint, cluster).is_ok(),
                "{endpoint} / {cluster} should pass"
            );
        }
        for (endpoint, cluster, needle) in [
            (
                "http://api.mainnet-beta.solana.com",
                "mainnet-beta",
                "https://",
            ),
            ("https://evil.example.com", "mainnet-beta", "allowlist"),
            (
                "https://api.mainnet-beta.solana.com.evil.example.com",
                "mainnet-beta",
                "allowlist",
            ),
            (
                "https://user:pass@api.mainnet-beta.solana.com",
                "mainnet-beta",
                "credentials",
            ),
            (
                "https://api.mainnet-beta.solana.com?x=1",
                "mainnet-beta",
                "credentials",
            ),
            (
                "https://api.mainnet-beta.solana.com#frag",
                "mainnet-beta",
                "credentials",
            ),
            (
                "https://api.mainnet-beta.solana.com:8443",
                "mainnet-beta",
                "port",
            ),
            (
                "https://api.mainnet-beta.solana.com/rpc",
                "mainnet-beta",
                "path",
            ),
            (
                "https://api.mainnet-beta.solana.com; rm -rf /",
                "mainnet-beta",
                "metacharacters",
            ),
            (
                "https://api.mainnet-beta.solana.com`id`",
                "mainnet-beta",
                "metacharacters",
            ),
            ("-K/etc/passwd", "mainnet-beta", "https://"),
            // Cluster mislabel: devnet endpoint, mainnet label.
            (
                "https://api.devnet.solana.com",
                "mainnet-beta",
                "does not match",
            ),
            ("", "mainnet-beta", "https://"),
        ] {
            let err = validate_endpoint(endpoint, cluster).expect_err("bad endpoint must fail");
            assert!(
                err.contains(needle),
                "{endpoint}: error '{err}' lacks '{needle}'"
            );
        }
    }

    #[test]
    fn config_caps_are_enforced_before_any_network() {
        assert!(test_config().validate().is_ok());
        type MutateCase = (Box<dyn Fn(&mut ExportConfig)>, &'static str);
        let cases: Vec<MutateCase> = vec![
            (Box::new(|c| c.max_blocks = 0), "max_blocks"),
            (
                Box::new(|c| c.max_blocks = HARD_MAX_BLOCKS + 1),
                "max_blocks",
            ),
            (Box::new(|c| c.max_txs_per_block = 0), "max_txs_per_block"),
            (
                Box::new(|c| c.max_txs_per_block = HARD_MAX_TXS_PER_BLOCK + 1),
                "max_txs_per_block",
            ),
            (Box::new(|c| c.max_total_txs = 0), "max_total_txs"),
            (
                Box::new(|c| c.max_total_txs = HARD_MAX_TOTAL_TXS + 1),
                "max_total_txs",
            ),
            (Box::new(|c| c.timeout_secs = 0), "timeout_secs"),
            (
                Box::new(|c| c.timeout_secs = HARD_MAX_TIMEOUT_SECS + 1),
                "timeout_secs",
            ),
            (
                Box::new(|c| c.max_response_bytes = MIN_RESPONSE_BYTES - 1),
                "max_response_bytes",
            ),
            (
                Box::new(|c| c.max_response_bytes = HARD_MAX_RESPONSE_BYTES + 1),
                "max_response_bytes",
            ),
            (
                Box::new(|c| c.max_supported_transaction_version = HARD_MAX_SUPPORTED_VERSION + 1),
                "max_supported_transaction_version",
            ),
            (
                Box::new(|c| c.fetched_at_label = String::new()),
                "fetched_at_label",
            ),
            (
                Box::new(|c| c.fetched_at_label = "now\n# injected".to_string()),
                "fetched_at_label",
            ),
            (
                Box::new(|c| c.name_prefix = "bad name!".to_string()),
                "name_prefix",
            ),
            (
                Box::new(|c| c.endpoint = "https://evil.example.com".to_string()),
                "allowlist",
            ),
        ];
        for (mutate, needle) in cases {
            let mut config = test_config();
            mutate(&mut config);
            let err = config.validate().expect_err("bad config must fail");
            assert!(err.contains(needle), "error '{err}' lacks '{needle}'");
            // The fetch entry points refuse before spawning curl.
            assert!(export_block(&config, 42).is_err());
            assert!(export_range(&config, 42, 1).is_err());
        }
        // Range shape checks also run before any request.
        let config = test_config();
        assert!(export_range(&config, 42, 0).is_err());
        assert!(export_range(&config, 42, config.max_blocks + 1).is_err());
        let mut wide = test_config();
        wide.max_blocks = HARD_MAX_BLOCKS;
        let err = export_range(&wide, u64::MAX - 1, 3).expect_err("overflow must fail");
        assert!(err.contains("overflows"), "{err}");
    }

    #[test]
    fn base64_and_base58_decoders_are_strict() {
        assert_eq!(decode_base64("AQID").unwrap(), vec![1, 2, 3]);
        assert_eq!(decode_base64("/w==").unwrap(), vec![255]);
        assert_eq!(decode_base64("CQk=").unwrap(), vec![9, 9]);
        assert_eq!(decode_base64("AAAA").unwrap(), vec![0, 0, 0]);
        for (encoded, len) in [("AQID", 3), ("/w==", 1), ("CQk=", 2), ("AAAA", 3)] {
            assert_eq!(base64_decoded_len(encoded).unwrap(), len);
            assert_eq!(decode_base64(encoded).unwrap().len(), len);
        }
        for bad in [
            "", "AQI", "AQID ", "AQ=D", "A===", "====", "/x==", // non-canonical trailing bits
            "CQl=", // non-canonical trailing bits
            "AQID\n", "-w==", // URL-safe alphabet is not accepted
        ] {
            assert!(decode_base64(bad).is_err(), "base64 '{bad}' must fail");
            assert!(
                base64_decoded_len(bad).is_err(),
                "base64 length '{bad}' must fail"
            );
        }

        assert_eq!(decode_base58_32(&"1".repeat(32)).unwrap(), [0u8; 32]);
        // Known vector: 31 zero bytes then 0x01.
        let mut expected = [0u8; 32];
        expected[31] = 1;
        assert_eq!(
            decode_base58_32(&format!("{}2", "1".repeat(31))).unwrap(),
            expected
        );
        // The census sample's blockhash decodes to 32 bytes and its
        // hex form is stable (value cross-checked in docs/ARCHITECTURE.md
        // only as base58; here we assert shape, not a copied hex).
        let decoded = decode_base58_32("UjXsacNqmrGAcmYY61ideTsxvyhuDEFZash2i6sMCFN").unwrap();
        assert_eq!(encode_hex(&decoded).len(), 64);
        for bad in [
            "",
            "0",
            "O",
            "I",
            "l",
            "2",
            &"1".repeat(31),
            &"1".repeat(33),
        ] {
            assert!(decode_base58_32(bad).is_err(), "base58 '{bad}' must fail");
        }
    }

    #[test]
    fn required_version_extraction_is_bounded() {
        let message = "Transaction version (1) is not supported by the requesting \
                       client. Please try the request again with the following \
                       configuration parameter: \"maxSupportedTransactionVersion\": 1";
        assert_eq!(parse_required_version(message), Some(1));
        assert_eq!(parse_required_version("no version here"), None);
        assert_eq!(
            parse_required_version("\"maxSupportedTransactionVersion\": 999"),
            None
        );
    }

    #[test]
    fn request_body_is_fixed_shape() {
        let body = get_block_request_body(42, 1);
        assert!(body.contains("\"method\":\"getBlock\""));
        assert!(body.contains("\"encoding\":\"base64\""));
        assert!(body.contains("\"commitment\":\"finalized\""));
        assert!(body.contains("\"maxSupportedTransactionVersion\":1"));
        // The body is valid JSON under our own strict parser.
        assert!(parse_json(&body).is_ok());
    }
}
