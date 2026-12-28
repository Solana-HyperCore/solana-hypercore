//! Bounded read-only Solana mainnet census.
//!
//! Two entry points:
//! - [`census_offline`]: parse `getBlock` JSON text supplied by the caller
//!   (a JSON-RPC envelope, a bare block result object, or an array of either).
//! - [`census_live`]: fetch a small number of finalized blocks sequentially
//!   from the public mainnet RPC endpoint through a `curl` subprocess.
//!   At most 20 blocks, one request at a time, 20 second timeout per request.
//!
//! Extracted per transaction: `meta.computeUnitsConsumed`, the transaction
//! version (`"legacy"`, numeric `0` for v0, numeric `1` for v1, anything
//! else as other), signer count (`header.numRequiredSignatures`, falling
//! back to the `signatures` array length), instruction count
//! (`message.instructions` length), lookup use (non-empty
//! `meta.loadedAddresses` or `message.addressTableLookups`), the account
//! count (static `accountKeys` plus `meta.loadedAddresses` writable and
//! readonly), and writable accounts. Writable derivation for string
//! account keys uses the message header (`numRequiredSignatures`,
//! `numReadonlySignedAccounts`, `numReadonlyUnsignedAccounts`) plus
//! `loadedAddresses.writable`. Object-shaped account keys (jsonParsed
//! style, with `pubkey`/`writable` fields) are also accepted.
//!
//! Coverage shapes, so exporter/replay coverage can be checked against
//! what sampled blocks actually contain:
//! - v1 config-mask usage, derived from the non-null fields of
//!   `message.transactionConfig` (the RPC's decoded form of the SIMD-0385
//!   config mask: bits 0-1 priority fee, bit 2 compute-unit limit, bit 3
//!   loaded-accounts data size limit, bit 4 heap size). The census input
//!   is JSON, not wire bytes, so the mask is reconstructed from field
//!   presence; a v1 transaction without a config object has an unknown
//!   mask, never mask 0.
//! - Compute Budget presence: top-level instructions invoking
//!   `ComputeBudget111111111111111111111111111111`, by transaction and by
//!   variant tag. In v1 transactions those instructions do not configure
//!   the transaction (limits live in the message config), so v1 presence
//!   is counted separately instead of being folded into the legacy/v0
//!   shape.
//! - Program frequency over top-level instructions only
//!   (`meta.innerInstructions` CPI calls are not counted; transactions
//!   carrying them are counted so the exclusion is visible).
//! - Fee shapes: zero-fee (`meta.fee == 0`, the gasless shape as far as
//!   this data can show it), fee-payer-only (the payer signs but appears
//!   in no non-Compute-Budget instruction's accounts), and the narrower
//!   sponsored shape (fee-payer-only, positive fee, and the payer's
//!   balance fell by exactly the fee). The sponsored shape is consistent
//!   with a third party paying the fee; it does not prove sponsorship,
//!   and it is never reported as proof.
//!
//! Honest limits: this is a small sample, not a network total. A
//! transaction whose meta or `computeUnitsConsumed` is absent is counted
//! in `txs_sampled` but excluded from the compute-unit statistics, and
//! that exclusion is recorded in `notes`. The same rule applies to every
//! shape above: missing or unresolvable data is counted as unknown in a
//! named field and in `notes`, never silently as zero or absent. Unknown
//! is reported as unknown, never as zero-cost.
//!
//! No external dependencies: the JSON parser below covers the subset of
//! JSON that `getBlock` returns (objects, arrays, strings with escapes,
//! numbers kept as raw literals, booleans, null), with a nesting depth cap.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::process::{Command, Stdio};

/// Public mainnet RPC endpoint used by [`census_live`].
const RPC_URL: &str = "https://api.mainnet-beta.solana.com";
/// Hard bound on blocks per live census. No hammering.
const MAX_LIVE_BLOCKS: usize = 20;
/// Per-request curl timeout, in seconds.
const REQUEST_TIMEOUT_SECS: u64 = 20;
/// Nesting depth cap for the JSON parser (adversarial-input guard).
const MAX_JSON_DEPTH: usize = 200;
/// Input size cap for offline parsing, in bytes.
const MAX_OFFLINE_BYTES: usize = 64 * 1024 * 1024;
/// Number of hot accounts reported.
const HOT_ACCOUNT_LIMIT: usize = 10;
/// Number of programs reported in `top_programs`.
const TOP_PROGRAM_LIMIT: usize = 10;
/// Compute Budget program id, base58 form as published in Solana docs
/// (same value as `shc-core`'s compute-budget module; duplicated because
/// this module stays std-only and self-contained).
const COMPUTE_BUDGET_PROGRAM_ID: &str = "ComputeBudget111111111111111111111111111111";
/// SIMD-0385 v1 config-mask bits, as decoded by the RPC into
/// `message.transactionConfig` fields. Priority fee occupies bits 0 and
/// 1 together (one u64 value); the other fields are one bit each.
const V1_MASK_PRIORITY_FEE: u32 = 0b0_0011;
const V1_MASK_COMPUTE_UNIT_LIMIT: u32 = 0b0_0100;
const V1_MASK_LOADED_ACCOUNTS_DATA_SIZE: u32 = 0b0_1000;
const V1_MASK_HEAP_SIZE: u32 = 0b1_0000;

/// How often one program is invoked by top-level instructions in the
/// sample. Inner (CPI) instructions are not counted here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramFrequency {
    /// Program id as it appears in the resolved account list (base58 in
    /// `json` encoding), or the `programId` string in parsed encoding.
    pub program: String,
    /// Sampled transactions invoking this program at least once at the
    /// top level.
    pub tx_count: usize,
    /// Top-level instructions invoking this program across the sample.
    pub instruction_count: usize,
}

/// Summary statistics over a sampled set of mainnet blocks.
#[derive(Debug, Clone, PartialEq)]
pub struct CensusReport {
    /// Where the data came from (endpoint and method, or offline input).
    pub source: String,
    /// Number of blocks included in the sample.
    pub blocks_sampled: usize,
    /// Number of transactions across the sampled blocks.
    pub txs_sampled: usize,
    /// Transactions whose `version` is the string `"legacy"`.
    pub legacy_txs: usize,
    /// Transactions whose `version` is the number `0` (versioned v0).
    pub v0_txs: usize,
    /// Transactions with any other `version` value (a newer numeric
    /// version, or a missing/null/unrecognised one; the latter is also
    /// counted in `notes`). `legacy_txs + v0_txs + other_version_txs`
    /// always equals `txs_sampled`. Version-1 transactions are inside
    /// this bucket and are also broken out in `v1_txs`.
    pub other_version_txs: usize,
    /// Transactions whose `version` is the number `1` (a subset of
    /// `other_version_txs`).
    pub v1_txs: usize,
    /// Mean signer count per sampled transaction
    /// (`header.numRequiredSignatures`, falling back to the `signatures`
    /// array length). A transaction reporting neither contributes 0 and
    /// is counted in `notes`.
    pub avg_signers_per_tx: f64,
    /// Mean `message.instructions` length per sampled transaction. A
    /// transaction without a message or instructions array contributes 0
    /// and is counted in `notes`.
    pub avg_instructions_per_tx: f64,
    /// Transactions that use address lookup tables: loaded addresses
    /// (writable + readonly) above zero, or a non-empty
    /// `message.addressTableLookups` array when present.
    pub lookup_txs: usize,
    /// Mean loaded-account count per sampled transaction
    /// (`meta.loadedAddresses` writable + readonly). A transaction
    /// reporting no `loadedAddresses` contributes 0 and is counted in
    /// `notes`.
    pub avg_loaded_accounts_per_tx: f64,
    /// Largest account count (static keys + loaded addresses) observed
    /// in any single sampled transaction; 0 when no transactions were
    /// sampled.
    pub max_accounts_per_tx: usize,
    /// Mean `computeUnitsConsumed` over transactions that report it.
    pub avg_cu_per_tx: f64,
    /// Median `computeUnitsConsumed` (mean of the two middle values for an
    /// even count).
    pub median_cu_per_tx: f64,
    /// 95th percentile `computeUnitsConsumed`, nearest-rank method:
    /// the value at index `ceil(0.95 * n) - 1` of the sorted values.
    pub p95_cu_per_tx: f64,
    /// Most frequent writable accounts as `(account, tx_count)`, counting
    /// each account at most once per transaction. Sorted by count
    /// descending, then account ascending. At most 10 entries.
    pub hot_accounts: Vec<(String, usize)>,
    /// Mean account count per transaction (static keys + loaded addresses).
    pub avg_accounts_per_tx: f64,
    // v1 config-mask usage (derived from `message.transactionConfig`)
    /// v1 transactions carrying a `transactionConfig` object.
    /// `v1_config_reported_txs + v1_config_unknown_txs == v1_txs`.
    pub v1_config_reported_txs: usize,
    /// v1 transactions with no usable `transactionConfig` object
    /// (absent, null, not an object, or no message). Their config mask
    /// is unknown; they are never counted as mask 0.
    pub v1_config_unknown_txs: usize,
    /// Reported configs that could not be turned into a mask because
    /// they carry an unrecognised field, a duplicated field, or a
    /// non-numeric non-null value. They are excluded from
    /// `v1_config_mask_usage` (a partial mask would understate usage)
    /// and counted here and in `notes`. Known numeric fields in such a
    /// config still count toward the per-field counts below.
    pub v1_config_unclassified_txs: usize,
    /// Derived config-mask usage as `(mask, tx_count)`, sorted by mask
    /// ascending, over classified reported configs only. Mask bits:
    /// 0-1 priority fee, 2 compute-unit limit, 3 loaded-accounts data
    /// size limit, 4 heap size. A field present with value 0 still sets
    /// its bit(s): presence, not usefulness, is what the mask records.
    pub v1_config_mask_usage: Vec<(u32, usize)>,
    /// Reported v1 configs with a non-null `priorityFee` (bits 0-1),
    /// including explicit zeros.
    pub v1_priority_fee_txs: usize,
    /// Reported v1 configs whose `priorityFee` is present but exactly 0
    /// (mask bits set, no priority fee paid; a subset of
    /// `v1_priority_fee_txs`).
    pub v1_priority_fee_zero_txs: usize,
    /// Reported v1 configs with a non-null `computeUnitLimit` (bit 2).
    pub v1_compute_unit_limit_txs: usize,
    /// Reported v1 configs with a non-null
    /// `loadedAccountsDataSizeLimit` (bit 3).
    pub v1_loaded_accounts_data_size_txs: usize,
    /// Reported v1 configs with a non-null `heapSize` (bit 4).
    pub v1_heap_size_txs: usize,
    /// Non-v1 transactions carrying a `transactionConfig` object. Not
    /// interpreted (the field belongs to v1); counted so unexpected
    /// exporter/RPC shapes are visible instead of silently dropped.
    pub non_v1_transaction_config_txs: usize,
    // Compute Budget presence (top-level instructions only)
    /// Transactions with at least one top-level Compute Budget
    /// instruction, any version. A lower bound when
    /// `program_unknown_txs` is non-zero.
    pub compute_budget_txs: usize,
    /// Top-level Compute Budget instructions across the sample.
    pub compute_budget_instructions: usize,
    /// v1 transactions carrying Compute Budget instructions (a subset
    /// of `compute_budget_txs`). In v1 these instructions do not
    /// configure the transaction; the message config does.
    pub compute_budget_v1_txs: usize,
    /// Compute Budget instructions by variant as `(label, count)` in
    /// canonical tag order: `request-heap-frame` (1),
    /// `set-compute-unit-limit` (2), `set-compute-unit-price` (3),
    /// `set-loaded-accounts-data-size-limit` (4), then `unknown-tag`
    /// and `undecodable-data`. The tag is read from the first decoded
    /// data byte (base58 in `json` encoding) or the parsed instruction
    /// type; payload length is not validated, so a known tag with
    /// trailing bytes still counts under its variant.
    pub compute_budget_variant_instructions: Vec<(String, usize)>,
    // Program frequency (top-level instructions only)
    /// Distinct programs invoked by resolved top-level instructions.
    pub distinct_programs: usize,
    /// Most invoked programs, sorted by transaction count descending,
    /// then instruction count descending, then program ascending. At
    /// most 10 entries. Inner (CPI) instructions are excluded.
    pub top_programs: Vec<ProgramFrequency>,
    /// Top-level instructions whose program could not be resolved
    /// (missing/out-of-range `programIdIndex`, unparseable account
    /// key, or no program identifier). Excluded from program frequency
    /// and Compute Budget counts, and counted here and in `notes`.
    pub unknown_program_instructions: usize,
    /// Transactions whose program shape is partly or wholly unknown:
    /// no instructions array, or at least one unresolvable program.
    /// Program and Compute Budget counts are lower bounds by this many
    /// transactions.
    pub program_unknown_txs: usize,
    /// Transactions with a non-empty `meta.innerInstructions`. Their
    /// inner (CPI) program invocations are not in `top_programs`; this
    /// count keeps that exclusion measurable.
    pub txs_with_inner_instructions: usize,
    // Fee / sponsored / gasless shapes
    /// Transactions reporting a numeric `meta.fee`. The denominator
    /// for `zero_fee_txs`; transactions without a reported fee are
    /// unknown, not zero-fee, and are counted in `notes`.
    pub fee_reported_txs: usize,
    /// Transactions whose reported `meta.fee` is exactly 0: the
    /// gasless shape as far as this data shows it. Nothing here shows
    /// who, if anyone, paid instead.
    pub zero_fee_txs: usize,
    /// Transactions where the fee payer (first account key) appears in
    /// no non-Compute-Budget top-level instruction's accounts. The
    /// payer signs and pays but does not otherwise participate in the
    /// declared instructions.
    pub fee_payer_only_txs: usize,
    /// Subset of `fee_payer_only_txs` also paying a positive fee with
    /// the payer's balance (`meta.preBalances[0]` to
    /// `meta.postBalances[0]`) falling by exactly that fee: a shape
    /// consistent with sponsored fee payment. It does not prove
    /// sponsorship (the payer may be acting for itself in ways the
    /// declared accounts do not show), and it is a lower bound when
    /// `fee_shape_unknown_txs` is non-zero.
    pub sponsored_shape_txs: usize,
    /// Transactions whose fee shape could not be fully classified:
    /// fee payer or instructions missing, an instruction's accounts
    /// unresolvable while the payer was not already found
    /// participating, or a fee-payer-only transaction missing the fee
    /// or payer balances needed for the sponsored-shape check.
    pub fee_shape_unknown_txs: usize,
    /// Provenance and caveats: slots sampled, version mix, failed
    /// transactions, missing compute-unit values, partial samples, and any
    /// RPC negotiation that was required.
    pub notes: Vec<String>,
}

// Minimal JSON value + parser (std only)

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    /// Raw number literal, parsed on demand so large integers stay exact.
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

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(raw) => raw.parse::<u64>().ok().or_else(|| {
                raw.parse::<f64>().ok().and_then(|f| {
                    if f >= 0.0 && f <= u64::MAX as f64 {
                        Some(f as u64)
                    } else {
                        None
                    }
                })
            }),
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

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Parser {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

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

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'
            )
        {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.error("invalid number"))?;
        // Validate shape; keep the raw literal for exact integer reads.
        raw.parse::<f64>()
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
                // Raw byte of a UTF-8 sequence; the input is a &str, so the
                // collected bytes remain valid UTF-8.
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
            // High surrogate: a low surrogate must follow.
            if self.bytes[self.pos..].starts_with(b"\\u") {
                self.pos += 2;
                let second = self.parse_hex4()?;
                if (0xDC00..0xE000).contains(&second) {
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
        let mut pairs = Vec::new();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            let key = self.parse_string()?;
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
    Parser::new(text).parse_document()
}

// Accumulator shared by the offline and live paths

#[derive(Default)]
struct Accumulator {
    blocks: usize,
    txs: usize,
    legacy_txs: usize,
    v0_txs: usize,
    other_version_txs: usize,
    unknown_version_txs: usize,
    signers_total: usize,
    missing_signers: usize,
    instructions_total: usize,
    missing_instructions: usize,
    lookup_txs: usize,
    loaded_accounts_total: usize,
    missing_loaded_addresses: usize,
    max_accounts_per_tx: usize,
    compute_units: Vec<u64>,
    accounts_total: usize,
    hot: BTreeMap<String, usize>,
    failed_txs: usize,
    missing_cu: usize,
    missing_message: usize,
    versions: BTreeMap<String, usize>,
    v1_txs: usize,
    v1_config_reported_txs: usize,
    v1_config_unknown_txs: usize,
    v1_config_unclassified_txs: usize,
    v1_config_mask_usage: BTreeMap<u32, usize>,
    v1_priority_fee_txs: usize,
    v1_priority_fee_zero_txs: usize,
    v1_compute_unit_limit_txs: usize,
    v1_loaded_accounts_data_size_txs: usize,
    v1_heap_size_txs: usize,
    non_v1_transaction_config_txs: usize,
    compute_budget_txs: usize,
    compute_budget_instructions: usize,
    compute_budget_v1_txs: usize,
    /// Variant label -> instruction count.
    compute_budget_variants: BTreeMap<&'static str, usize>,
    /// Program -> (tx count, top-level instruction count).
    programs: BTreeMap<String, (usize, usize)>,
    unknown_program_instructions: usize,
    program_unknown_txs: usize,
    txs_with_inner_instructions: usize,
    fee_reported_txs: usize,
    zero_fee_txs: usize,
    fee_payer_only_txs: usize,
    sponsored_shape_txs: usize,
    fee_shape_unknown_txs: usize,
}

impl Accumulator {
    /// Add one block result object (the `result` of a `getBlock` response,
    /// which carries a `transactions` array).
    fn add_block(&mut self, block: &Json) -> Result<(), String> {
        let txs = block
            .get("transactions")
            .and_then(Json::as_arr)
            .ok_or_else(|| {
                "getBlock result has no transactions array; \
                 transactionDetails must be \"full\""
                    .to_string()
            })?;
        self.blocks += 1;
        for tx in txs {
            self.add_tx(tx);
        }
        Ok(())
    }

    fn add_tx(&mut self, tx: &Json) {
        self.txs += 1;

        let version = match tx.get("version") {
            Some(Json::Str(s)) => s.clone(),
            Some(Json::Num(raw)) => raw.clone(),
            _ => "unknown".to_string(),
        };
        *self.versions.entry(version).or_insert(0) += 1;
        let is_v1 = matches!(tx.get("version"), Some(Json::Num(raw)) if raw == "1");
        match tx.get("version") {
            Some(Json::Str(s)) if s == "legacy" => self.legacy_txs += 1,
            Some(Json::Num(raw)) if raw == "0" => self.v0_txs += 1,
            Some(Json::Num(_)) => self.other_version_txs += 1,
            // Missing, null, a non-"legacy" string, or any other shape:
            // still counted so the three buckets sum to txs_sampled, but
            // flagged in notes rather than silently treated as a known
            // newer version.
            _ => {
                self.other_version_txs += 1;
                self.unknown_version_txs += 1;
            }
        }
        if is_v1 {
            self.v1_txs += 1;
        }

        let meta = tx.get("meta").filter(|m| !m.is_null());
        match meta
            .and_then(|m| m.get("computeUnitsConsumed"))
            .and_then(Json::as_u64)
        {
            Some(cu) => self.compute_units.push(cu),
            None => self.missing_cu += 1,
        }
        if let Some(meta) = meta {
            if meta.get("err").is_some_and(|err| !err.is_null()) {
                self.failed_txs += 1;
            }
            if meta
                .get("innerInstructions")
                .and_then(Json::as_arr)
                .is_some_and(|inner| !inner.is_empty())
            {
                self.txs_with_inner_instructions += 1;
            }
        }
        // Fee shape inputs. A missing fee is unknown, never zero-fee.
        let fee = meta.and_then(|m| m.get("fee")).and_then(Json::as_u64);
        if let Some(fee) = fee {
            self.fee_reported_txs += 1;
            if fee == 0 {
                self.zero_fee_txs += 1;
            }
        }
        let balance_at = |name: &str| -> Option<i128> {
            meta.and_then(|m| m.get(name))
                .and_then(Json::as_arr)
                .and_then(|balances| balances.first())
                .and_then(Json::as_u64)
                .map(|value| value as i128)
        };
        let payer_pre_balance = balance_at("preBalances");
        let payer_post_balance = balance_at("postBalances");

        let mut writable: BTreeSet<String> = BTreeSet::new();
        let mut account_count = 0usize;
        let mut signers: Option<usize> = None;
        let mut instructions: Option<usize> = None;
        let mut has_table_lookups = false;
        // Resolved account list in canonical order (static keys, then
        // loaded writable, then loaded readonly), one slot per declared
        // account so instruction indices stay aligned. `None` marks a
        // key that could not be read as a string.
        let mut resolved: Vec<Option<String>> = Vec::new();
        let mut instruction_items: Option<&[Json]> = None;
        let mut transaction_config: Option<&Json> = None;
        let mut static_keys_present = false;

        let transaction = tx.get("transaction").filter(|t| !t.is_null());
        let message = transaction
            .and_then(|t| t.get("message"))
            .filter(|m| !m.is_null());
        match message {
            Some(message) => {
                let static_keys = message.get("accountKeys").and_then(Json::as_arr);
                static_keys_present = static_keys.is_some();
                let keys = static_keys.unwrap_or(&[]);
                account_count += keys.len();
                resolved.extend(keys.iter().map(account_key_string));
                let header = message.get("header");
                let header_field = |name: &str| -> Option<usize> {
                    header
                        .and_then(|h| h.get(name))
                        .and_then(Json::as_u64)
                        .map(|v| v as usize)
                };
                let required_signatures = header_field("numRequiredSignatures");
                signers = required_signatures;
                instruction_items = message.get("instructions").and_then(Json::as_arr);
                instructions = instruction_items.map(|items| items.len());
                transaction_config = message
                    .get("transactionConfig")
                    .filter(|config| !config.is_null());
                has_table_lookups = message
                    .get("addressTableLookups")
                    .and_then(Json::as_arr)
                    .is_some_and(|lookups| !lookups.is_empty());
                let readonly_signed = header_field("numReadonlySignedAccounts").unwrap_or(0);
                let readonly_unsigned = header_field("numReadonlyUnsignedAccounts").unwrap_or(0);

                for (index, key) in keys.iter().enumerate() {
                    // Object-shaped keys (jsonParsed) carry their own flags.
                    if let Some(pubkey) = key.get("pubkey").and_then(Json::as_str) {
                        if key.get("writable").and_then(Json::as_bool) == Some(true) {
                            writable.insert(pubkey.to_string());
                        }
                        continue;
                    }
                    let Some(pubkey) = key.as_str() else {
                        continue;
                    };
                    let is_writable = match required_signatures {
                        Some(required) if index < required => index + readonly_signed < required,
                        Some(_) => index + readonly_unsigned < keys.len(),
                        // No header: only the fee payer (first key) is
                        // certainly writable. Anything else is unknown and
                        // is not counted as writable.
                        None => index == 0,
                    };
                    if is_writable {
                        writable.insert(pubkey.to_string());
                    }
                }
            }
            None => self.missing_message += 1,
        }

        // Signer fallback: the signatures array, when the header does
        // not report numRequiredSignatures.
        if signers.is_none() {
            signers = transaction
                .and_then(|t| t.get("signatures"))
                .and_then(Json::as_arr)
                .map(|items| items.len());
        }
        match signers {
            Some(count) => self.signers_total += count,
            None => self.missing_signers += 1,
        }
        match instructions {
            Some(count) => self.instructions_total += count,
            None => self.missing_instructions += 1,
        }

        let mut loaded_count = 0usize;
        let loaded = meta
            .and_then(|m| m.get("loadedAddresses"))
            .filter(|loaded| !loaded.is_null());
        match loaded {
            Some(loaded) => {
                let writable_loaded = loaded.get("writable").and_then(Json::as_arr);
                let readonly_loaded = loaded.get("readonly").and_then(Json::as_arr);
                if let Some(writable_loaded) = writable_loaded {
                    loaded_count += writable_loaded.len();
                    for key in writable_loaded {
                        if let Some(pubkey) = account_key_string(key) {
                            writable.insert(pubkey);
                        }
                    }
                }
                if let Some(readonly_loaded) = readonly_loaded {
                    loaded_count += readonly_loaded.len();
                }
                // Loaded keys only join the resolved list at their
                // canonical positions when every preceding segment is
                // known. If static keys or the loaded-writable segment
                // is missing, later indices cannot be aligned, so
                // placeholders keep them honestly unknown instead of
                // resolving an index to the wrong account.
                if static_keys_present {
                    match (writable_loaded, readonly_loaded) {
                        (Some(writable_loaded), readonly_loaded) => {
                            resolved.extend(writable_loaded.iter().map(account_key_string));
                            if let Some(readonly_loaded) = readonly_loaded {
                                resolved.extend(readonly_loaded.iter().map(account_key_string));
                            }
                        }
                        (None, Some(readonly_loaded)) => {
                            resolved.extend(std::iter::repeat_n(None, readonly_loaded.len()));
                        }
                        (None, None) => {}
                    }
                } else {
                    resolved.extend(std::iter::repeat_n(None, loaded_count));
                }
            }
            None => self.missing_loaded_addresses += 1,
        }
        account_count += loaded_count;
        self.loaded_accounts_total += loaded_count;
        if loaded_count > 0 || has_table_lookups {
            self.lookup_txs += 1;
        }

        self.classify_v1_config(is_v1, transaction_config);
        self.classify_programs_and_fee_shape(
            is_v1,
            instruction_items,
            &resolved,
            fee,
            payer_pre_balance,
            payer_post_balance,
        );

        self.accounts_total += account_count;
        self.max_accounts_per_tx = self.max_accounts_per_tx.max(account_count);
        for account in writable {
            *self.hot.entry(account).or_insert(0) += 1;
        }
    }

    /// v1 config-mask usage from the RPC's decoded
    /// `message.transactionConfig`. Field presence (non-null) sets the
    /// mask bits; an absent config is unknown, never mask 0.
    fn classify_v1_config(&mut self, is_v1: bool, config: Option<&Json>) {
        if !is_v1 {
            if config.is_some() {
                self.non_v1_transaction_config_txs += 1;
            }
            return;
        }
        let Some(Json::Obj(pairs)) = config else {
            self.v1_config_unknown_txs += 1;
            return;
        };
        self.v1_config_reported_txs += 1;
        let mut mask: u32 = 0;
        let mut classified = true;
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for (key, value) in pairs {
            if !seen.insert(key.as_str()) {
                // A duplicated field cannot be trusted to one value.
                classified = false;
                continue;
            }
            let bit = match key.as_str() {
                "priorityFee" => V1_MASK_PRIORITY_FEE,
                "computeUnitLimit" => V1_MASK_COMPUTE_UNIT_LIMIT,
                "loadedAccountsDataSizeLimit" => V1_MASK_LOADED_ACCOUNTS_DATA_SIZE,
                "heapSize" => V1_MASK_HEAP_SIZE,
                // Unrecognised field: the derived mask would be
                // incomplete, so the config is unclassified rather
                // than understated.
                _ => {
                    classified = false;
                    continue;
                }
            };
            if value.is_null() {
                continue;
            }
            let Some(number) = value.as_u64() else {
                classified = false;
                continue;
            };
            mask |= bit;
            match key.as_str() {
                "priorityFee" => {
                    self.v1_priority_fee_txs += 1;
                    if number == 0 {
                        self.v1_priority_fee_zero_txs += 1;
                    }
                }
                "computeUnitLimit" => self.v1_compute_unit_limit_txs += 1,
                "loadedAccountsDataSizeLimit" => {
                    self.v1_loaded_accounts_data_size_txs += 1;
                }
                "heapSize" => self.v1_heap_size_txs += 1,
                _ => unreachable!("known config field"),
            }
        }
        if classified {
            *self.v1_config_mask_usage.entry(mask).or_insert(0) += 1;
        } else {
            self.v1_config_unclassified_txs += 1;
        }
    }

    /// Program frequency, Compute Budget presence, and fee shapes over
    /// top-level instructions. Anything unresolvable is counted as
    /// unknown; counts that could only grow with better data are lower
    /// bounds and are described that way in `notes`.
    fn classify_programs_and_fee_shape(
        &mut self,
        is_v1: bool,
        instruction_items: Option<&[Json]>,
        resolved: &[Option<String>],
        fee: Option<u64>,
        payer_pre_balance: Option<i128>,
        payer_post_balance: Option<i128>,
    ) {
        let payer: Option<&str> = resolved.first().and_then(|key| key.as_deref());
        let Some(items) = instruction_items else {
            self.program_unknown_txs += 1;
            self.fee_shape_unknown_txs += 1;
            return;
        };

        let mut programs_in_tx: BTreeSet<String> = BTreeSet::new();
        let mut has_compute_budget = false;
        let mut program_unknown = false;
        // Fee-payer participation: found in a definite non-Compute-
        // Budget instruction, or possibly hidden in an instruction
        // whose program/accounts could not be resolved.
        let mut payer_participates = false;
        let mut payer_participation_unknown = payer.is_none();

        for instruction in items {
            let program = instruction_program(instruction, resolved);
            let is_compute_budget = program.as_deref() == Some(COMPUTE_BUDGET_PROGRAM_ID);
            match &program {
                Some(program) => {
                    programs_in_tx.insert(program.clone());
                    self.programs.entry(program.clone()).or_insert((0, 0)).1 += 1;
                    if is_compute_budget {
                        has_compute_budget = true;
                        self.compute_budget_instructions += 1;
                        let variant = compute_budget_variant(instruction);
                        *self.compute_budget_variants.entry(variant).or_insert(0) += 1;
                    }
                }
                None => {
                    self.unknown_program_instructions += 1;
                    program_unknown = true;
                }
            }

            // Instruction accounts: numeric indices into the resolved
            // list (`json` encoding) or pubkey strings (parsed).
            let Some(accounts) = instruction.get("accounts").and_then(Json::as_arr) else {
                if !is_compute_budget {
                    payer_participation_unknown = true;
                }
                continue;
            };
            for account in accounts {
                let account_key: Option<&str> = match account {
                    Json::Num(_) => account
                        .as_u64()
                        .and_then(|index| resolved.get(index as usize))
                        .and_then(|key| key.as_deref()),
                    Json::Str(pubkey) => Some(pubkey.as_str()),
                    _ => account.get("pubkey").and_then(Json::as_str),
                };
                match account_key {
                    Some(account_key) => {
                        // Compute Budget accounts are ignored: those
                        // instructions configure, they do not make the
                        // payer a participant. An unknown program's
                        // accounts still count if the payer is there,
                        // because participation is then certain.
                        if !is_compute_budget && Some(account_key) == payer {
                            payer_participates = true;
                        }
                    }
                    None => {
                        if !is_compute_budget {
                            payer_participation_unknown = true;
                        }
                    }
                }
            }
        }

        for program in programs_in_tx {
            self.programs.entry(program).or_insert((0, 0)).0 += 1;
        }
        if program_unknown {
            self.program_unknown_txs += 1;
        }
        if has_compute_budget {
            self.compute_budget_txs += 1;
            if is_v1 {
                self.compute_budget_v1_txs += 1;
            }
        }

        if payer_participates {
            return;
        }
        if payer_participation_unknown {
            self.fee_shape_unknown_txs += 1;
            return;
        }
        // Fee payer signs/pays but participates in no declared
        // non-Compute-Budget instruction.
        self.fee_payer_only_txs += 1;
        match (fee, payer_pre_balance, payer_post_balance) {
            (Some(fee), Some(pre), Some(post)) => {
                if fee > 0 && post - pre == -(fee as i128) {
                    self.sponsored_shape_txs += 1;
                }
            }
            // Payer-only is known, sponsored shape is not.
            _ => self.fee_shape_unknown_txs += 1,
        }
    }

    fn finish(self, source: String, mut notes: Vec<String>) -> CensusReport {
        let mut cus = self.compute_units;
        cus.sort_unstable();
        let (avg_cu, median_cu, p95_cu) = if cus.is_empty() {
            (0.0, 0.0, 0.0)
        } else {
            let n = cus.len();
            let avg = cus.iter().map(|&cu| cu as f64).sum::<f64>() / n as f64;
            let median = if n % 2 == 1 {
                cus[n / 2] as f64
            } else {
                (cus[n / 2 - 1] as f64 + cus[n / 2] as f64) / 2.0
            };
            let rank = (0.95 * n as f64).ceil() as usize;
            let p95 = cus[rank.saturating_sub(1).min(n - 1)] as f64;
            (avg, median, p95)
        };

        let mut hot_accounts: Vec<(String, usize)> = self.hot.into_iter().collect();
        hot_accounts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        hot_accounts.truncate(HOT_ACCOUNT_LIMIT);

        let distinct_programs = self.programs.len();
        let mut top_programs: Vec<ProgramFrequency> = self
            .programs
            .iter()
            .map(
                |(program, &(tx_count, instruction_count))| ProgramFrequency {
                    program: program.clone(),
                    tx_count,
                    instruction_count,
                },
            )
            .collect();
        top_programs.sort_by(|a, b| {
            b.tx_count
                .cmp(&a.tx_count)
                .then_with(|| b.instruction_count.cmp(&a.instruction_count))
                .then_with(|| a.program.cmp(&b.program))
        });
        top_programs.truncate(TOP_PROGRAM_LIMIT);

        // Canonical tag order, not alphabetical, so variant lists read
        // the same way in every report.
        const VARIANT_ORDER: [&str; 6] = [
            "request-heap-frame",
            "set-compute-unit-limit",
            "set-compute-unit-price",
            "set-loaded-accounts-data-size-limit",
            "unknown-tag",
            "undecodable-data",
        ];
        let compute_budget_variant_instructions: Vec<(String, usize)> = VARIANT_ORDER
            .iter()
            .filter_map(|label| {
                self.compute_budget_variants
                    .get(label)
                    .map(|&count| (label.to_string(), count))
            })
            .collect();
        let v1_config_mask_usage: Vec<(u32, usize)> = self
            .v1_config_mask_usage
            .iter()
            .map(|(&m, &c)| (m, c))
            .collect();

        // Per-transaction averages divide by every sampled transaction;
        // a transaction missing the underlying field contributes 0 and
        // is counted in the notes below (same convention as accounts).
        let per_tx = |total: usize| -> f64 {
            if self.txs == 0 {
                0.0
            } else {
                total as f64 / self.txs as f64
            }
        };
        let avg_accounts = per_tx(self.accounts_total);
        let avg_signers = per_tx(self.signers_total);
        let avg_instructions = per_tx(self.instructions_total);
        let avg_loaded_accounts = per_tx(self.loaded_accounts_total);

        if !self.versions.is_empty() {
            let mix: Vec<String> = self
                .versions
                .iter()
                .map(|(version, count)| format!("{version}={count}"))
                .collect();
            notes.push(format!("transaction versions: {}", mix.join(", ")));
        }
        if self.failed_txs > 0 {
            notes.push(format!(
                "{} of {} sampled transactions have a non-null meta.err (failed on chain; \
                 their compute units are still counted)",
                self.failed_txs, self.txs
            ));
        }
        if self.missing_cu > 0 {
            notes.push(format!(
                "{} of {} sampled transactions report no computeUnitsConsumed; \
                 they are excluded from compute-unit statistics (unknown, not zero)",
                self.missing_cu, self.txs
            ));
        }
        if self.missing_message > 0 {
            notes.push(format!(
                "{} of {} sampled transactions have no transaction.message; \
                 their static accounts are unknown and counted as 0",
                self.missing_message, self.txs
            ));
        }
        if self.unknown_version_txs > 0 {
            notes.push(format!(
                "{} of {} sampled transactions have a missing or unrecognised \
                 version (not \"legacy\" and not numeric); they are counted in \
                 other_version_txs",
                self.unknown_version_txs, self.txs
            ));
        }
        if self.missing_signers > 0 {
            notes.push(format!(
                "{} of {} sampled transactions report neither \
                 header.numRequiredSignatures nor a signatures array; their \
                 signer count is unknown and counted as 0 in \
                 avg_signers_per_tx",
                self.missing_signers, self.txs
            ));
        }
        if self.missing_instructions > 0 {
            notes.push(format!(
                "{} of {} sampled transactions have no message.instructions \
                 array; their instruction count is unknown and counted as 0 \
                 in avg_instructions_per_tx",
                self.missing_instructions, self.txs
            ));
        }
        if self.missing_loaded_addresses > 0 {
            notes.push(format!(
                "{} of {} sampled transactions report no \
                 meta.loadedAddresses; their loaded-account count is unknown \
                 and counted as 0 in avg_loaded_accounts_per_tx, and their \
                 lookup status relies only on message.addressTableLookups",
                self.missing_loaded_addresses, self.txs
            ));
        }
        if self.v1_txs > 0 {
            let masks: Vec<String> = v1_config_mask_usage
                .iter()
                .map(|(mask, count)| format!("mask {mask:#07b}={count}"))
                .collect();
            notes.push(format!(
                "v1 config masks derived from message.transactionConfig field \
                 presence (bits 0-1 priority fee, 2 compute-unit limit, 3 \
                 loaded-accounts data size, 4 heap size) over {} classified \
                 of {} v1 transactions: {}",
                v1_config_mask_usage
                    .iter()
                    .map(|(_, count)| count)
                    .sum::<usize>(),
                self.v1_txs,
                if masks.is_empty() {
                    "none classified".to_string()
                } else {
                    masks.join(", ")
                }
            ));
        }
        if self.v1_config_unknown_txs > 0 {
            notes.push(format!(
                "{} of {} v1 transactions report no usable \
                 message.transactionConfig; their config mask is unknown, \
                 not mask 0",
                self.v1_config_unknown_txs, self.v1_txs
            ));
        }
        if self.v1_config_unclassified_txs > 0 {
            notes.push(format!(
                "{} v1 transactions carry a transactionConfig with an \
                 unrecognised, duplicated, or non-numeric field; they are \
                 excluded from v1_config_mask_usage rather than given a \
                 partial mask",
                self.v1_config_unclassified_txs
            ));
        }
        if self.non_v1_transaction_config_txs > 0 {
            notes.push(format!(
                "{} non-v1 transactions carry a message.transactionConfig; \
                 it is counted in non_v1_transaction_config_txs and not \
                 interpreted",
                self.non_v1_transaction_config_txs
            ));
        }
        if self.txs > 0 {
            notes.push(format!(
                "compute-budget instructions in {} of {} sampled transactions \
                 ({} instructions, {} of those transactions v1 where they do \
                 not configure the transaction); program frequency covers \
                 top-level instructions only, {} distinct programs, inner \
                 (CPI) instructions excluded ({} transactions carry them)",
                self.compute_budget_txs,
                self.txs,
                self.compute_budget_instructions,
                self.compute_budget_v1_txs,
                distinct_programs,
                self.txs_with_inner_instructions
            ));
        }
        if self.program_unknown_txs > 0 {
            notes.push(format!(
                "{} of {} sampled transactions have no instructions array or \
                 an unresolvable instruction program ({} unknown-program \
                 instructions); program and compute-budget counts are lower \
                 bounds",
                self.program_unknown_txs, self.txs, self.unknown_program_instructions
            ));
        }
        if self.txs > 0 {
            notes.push(format!(
                "fee shapes: {} of {} sampled transactions report meta.fee, \
                 {} of those zero-fee; {} fee-payer-only, {} of those with \
                 the sponsored shape (positive fee, payer balance fell by \
                 exactly the fee; consistent with sponsored payment, not \
                 proof of it)",
                self.fee_reported_txs,
                self.txs,
                self.zero_fee_txs,
                self.fee_payer_only_txs,
                self.sponsored_shape_txs
            ));
        }
        if self.fee_shape_unknown_txs > 0 {
            notes.push(format!(
                "{} of {} sampled transactions could not be fully \
                 fee-shape classified (missing payer, instructions, fee, \
                 payer balances, or unresolvable instruction accounts); \
                 fee-payer-only and sponsored-shape counts are lower bounds",
                self.fee_shape_unknown_txs, self.txs
            ));
        }
        if self.txs == 0 {
            notes.push(
                "no transactions in the sampled blocks; statistics are 0 because \
                 there is nothing to measure"
                    .to_string(),
            );
        }

        CensusReport {
            source,
            blocks_sampled: self.blocks,
            txs_sampled: self.txs,
            legacy_txs: self.legacy_txs,
            v0_txs: self.v0_txs,
            other_version_txs: self.other_version_txs,
            v1_txs: self.v1_txs,
            avg_signers_per_tx: avg_signers,
            avg_instructions_per_tx: avg_instructions,
            lookup_txs: self.lookup_txs,
            avg_loaded_accounts_per_tx: avg_loaded_accounts,
            max_accounts_per_tx: self.max_accounts_per_tx,
            avg_cu_per_tx: avg_cu,
            median_cu_per_tx: median_cu,
            p95_cu_per_tx: p95_cu,
            hot_accounts,
            avg_accounts_per_tx: avg_accounts,
            v1_config_reported_txs: self.v1_config_reported_txs,
            v1_config_unknown_txs: self.v1_config_unknown_txs,
            v1_config_unclassified_txs: self.v1_config_unclassified_txs,
            v1_config_mask_usage,
            v1_priority_fee_txs: self.v1_priority_fee_txs,
            v1_priority_fee_zero_txs: self.v1_priority_fee_zero_txs,
            v1_compute_unit_limit_txs: self.v1_compute_unit_limit_txs,
            v1_loaded_accounts_data_size_txs: self.v1_loaded_accounts_data_size_txs,
            v1_heap_size_txs: self.v1_heap_size_txs,
            non_v1_transaction_config_txs: self.non_v1_transaction_config_txs,
            compute_budget_txs: self.compute_budget_txs,
            compute_budget_instructions: self.compute_budget_instructions,
            compute_budget_v1_txs: self.compute_budget_v1_txs,
            compute_budget_variant_instructions,
            distinct_programs,
            top_programs,
            unknown_program_instructions: self.unknown_program_instructions,
            program_unknown_txs: self.program_unknown_txs,
            txs_with_inner_instructions: self.txs_with_inner_instructions,
            fee_reported_txs: self.fee_reported_txs,
            zero_fee_txs: self.zero_fee_txs,
            fee_payer_only_txs: self.fee_payer_only_txs,
            sponsored_shape_txs: self.sponsored_shape_txs,
            fee_shape_unknown_txs: self.fee_shape_unknown_txs,
            notes,
        }
    }
}

fn account_key_string(key: &Json) -> Option<String> {
    key.as_str()
        .map(str::to_string)
        .or_else(|| key.get("pubkey").and_then(Json::as_str).map(str::to_string))
}

/// Resolve an instruction's program: `programId` string (parsed
/// encoding), the parsed `program` name for Compute Budget, or
/// `programIdIndex` into the resolved account list (`json` encoding).
/// `None` means unknown, never a guessed program.
fn instruction_program(instruction: &Json, resolved: &[Option<String>]) -> Option<String> {
    if let Some(program_id) = instruction.get("programId").and_then(Json::as_str) {
        return Some(program_id.to_string());
    }
    if instruction.get("program").and_then(Json::as_str) == Some("compute-budget") {
        return Some(COMPUTE_BUDGET_PROGRAM_ID.to_string());
    }
    let index = instruction.get("programIdIndex")?.as_u64()? as usize;
    resolved.get(index).cloned().flatten()
}

/// Compute Budget variant label for one instruction, from the parsed
/// instruction type when present, else the first data byte (tag).
/// Payload length is not validated: on-chain samples carry known tags
/// with trailing bytes, and presence classification must not pretend
/// those instructions are something else.
fn compute_budget_variant(instruction: &Json) -> &'static str {
    if let Some(kind) = instruction
        .get("parsed")
        .and_then(|parsed| parsed.get("type"))
        .and_then(Json::as_str)
    {
        return match kind {
            "requestHeapFrame" => "request-heap-frame",
            "setComputeUnitLimit" => "set-compute-unit-limit",
            "setComputeUnitPrice" => "set-compute-unit-price",
            "setLoadedAccountsDataSizeLimit" => "set-loaded-accounts-data-size-limit",
            _ => "unknown-tag",
        };
    }
    let Some(data) = instruction.get("data").and_then(Json::as_str) else {
        return "undecodable-data";
    };
    match base58_first_byte(data) {
        Some(1) => "request-heap-frame",
        Some(2) => "set-compute-unit-limit",
        Some(3) => "set-compute-unit-price",
        Some(4) => "set-loaded-accounts-data-size-limit",
        Some(_) => "unknown-tag",
        None => "undecodable-data",
    }
}

/// First byte of a base58 string (instruction data in `json` encoding),
/// or `None` for empty, over-long, or non-base58 input. Compute Budget
/// data is a tag plus at most 8 payload bytes, so anything far longer
/// is not decoded here; the cap also bounds the quadratic decode.
fn base58_first_byte(text: &str) -> Option<u8> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if text.is_empty() || text.len() > 128 {
        return None;
    }
    // Leading '1's are leading zero bytes.
    if text.starts_with('1') {
        // Still validate the rest of the alphabet.
        if text.bytes().all(|byte| ALPHABET.contains(&byte)) {
            return Some(0);
        }
        return None;
    }
    let mut bytes: Vec<u8> = Vec::new();
    for byte in text.bytes() {
        let digit = ALPHABET.iter().position(|&c| c == byte)? as u32;
        let mut carry = digit;
        for slot in bytes.iter_mut().rev() {
            let value = u32::from(*slot) * 58 + carry;
            *slot = (value & 0xff) as u8;
            carry = value >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    bytes.first().copied()
}

/// Resolve one parsed JSON value to a block result object, surfacing
/// JSON-RPC errors verbatim instead of guessing.
fn block_result(value: &Json) -> Result<&Json, String> {
    if let Some(error) = value.get("error") {
        let code = error
            .get("code")
            .and_then(Json::as_i64)
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let message = error
            .get("message")
            .and_then(Json::as_str)
            .unwrap_or("unknown RPC error");
        return Err(format!("RPC error code {code}: {message}"));
    }
    if let Some(result) = value.get("result") {
        if result.is_null() {
            return Err(
                "RPC result is null: block not available for the requested slot".to_string(),
            );
        }
        return Ok(result);
    }
    // Bare block result object without the JSON-RPC envelope.
    Ok(value)
}

// Public API

/// Parse `getBlock` JSON text and compute census statistics offline.
///
/// Accepts a JSON-RPC envelope (`{"result": {"transactions": [...]}}`), a
/// bare block result object (`{"transactions": [...]}`), or an array of
/// either for a multi-block sample. Returns an error string for malformed
/// JSON, an RPC error envelope, or a block without a transactions array.
pub fn census_offline(json_text: &str) -> Result<CensusReport, String> {
    if json_text.len() > MAX_OFFLINE_BYTES {
        return Err(format!(
            "offline census input is {} bytes, over the {} byte limit",
            json_text.len(),
            MAX_OFFLINE_BYTES
        ));
    }
    let parsed = parse_json(json_text)?;
    let mut accumulator = Accumulator::default();
    match &parsed {
        Json::Arr(blocks) => {
            if blocks.is_empty() {
                return Err("offline census input is an empty array: no blocks".to_string());
            }
            for block in blocks {
                accumulator.add_block(block_result(block)?)?;
            }
        }
        _ => accumulator.add_block(block_result(&parsed)?)?,
    }
    Ok(accumulator.finish(
        "offline getBlock JSON (caller-supplied)".to_string(),
        vec![
            "offline parse of caller-supplied getBlock JSON; provenance of the \
             sample is the caller's responsibility"
                .to_string(),
        ],
    ))
}

/// Why an RPC call failed, kept structured so the live census can react to
/// specific RPC errors (unsupported transaction version, skipped slot)
/// instead of string-matching.
enum RpcFailure {
    /// Transport or parse failure. The string is the exact blocker.
    Blocker(String),
    /// The endpoint answered with a JSON-RPC error object.
    RpcError { code: i64, message: String },
}

impl RpcFailure {
    fn describe(&self) -> String {
        match self {
            RpcFailure::Blocker(text) => text.clone(),
            RpcFailure::RpcError { code, message } => {
                format!("RPC error code {code}: {message}")
            }
        }
    }
}

/// One sequential JSON-RPC call through a `curl` subprocess.
fn rpc_call(method: &str, params_json: &str) -> Result<Json, RpcFailure> {
    let body = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{method}\",\"params\":{params_json}}}"
    );
    // -q ignores ~/.curlrc; proxy/CURL_HOME env cleared; https pinned;
    // response capped while reading (never unbounded .output()).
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
            "--max-time",
            &REQUEST_TIMEOUT_SECS.to_string(),
            "--max-filesize",
            &MAX_OFFLINE_BYTES.to_string(),
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            &body,
            "--",
            RPC_URL,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            RpcFailure::Blocker(format!(
                "census_live blocker: could not run curl for {method}: {err}"
            ))
        })?;
    let mut stdout = Vec::new();
    let read_result = child
        .stdout
        .take()
        .expect("stdout was piped")
        .take(MAX_OFFLINE_BYTES as u64 + 1)
        .read_to_end(&mut stdout);
    if read_result.is_err() || stdout.len() > MAX_OFFLINE_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(RpcFailure::Blocker(format!(
            "census_live blocker: {method} response exceeds the {MAX_OFFLINE_BYTES}-byte cap or could not be read"
        )));
    }
    let status = child.wait().map_err(|err| {
        RpcFailure::Blocker(format!(
            "census_live blocker: curl for {method} did not exit: {err}"
        ))
    })?;
    if !status.success() {
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.by_ref().take(4096).read_to_string(&mut stderr);
        }
        return Err(RpcFailure::Blocker(format!(
            "census_live blocker: curl {method} to {RPC_URL} failed with {status}: {}",
            stderr.trim()
        )));
    }
    struct Output {
        stdout: Vec<u8>,
    }
    let output = Output { stdout };
    let text = String::from_utf8(output.stdout).map_err(|err| {
        RpcFailure::Blocker(format!(
            "census_live blocker: {method} response is not valid UTF-8: {err}"
        ))
    })?;
    let parsed = parse_json(&text).map_err(|err| {
        RpcFailure::Blocker(format!(
            "census_live blocker: {method} response is not valid JSON: {err}"
        ))
    })?;
    if let Some(error) = parsed.get("error") {
        return Err(RpcFailure::RpcError {
            code: error.get("code").and_then(Json::as_i64).unwrap_or(0),
            message: error
                .get("message")
                .and_then(Json::as_str)
                .unwrap_or("unknown RPC error")
                .to_string(),
        });
    }
    parsed.get("result").cloned().ok_or_else(|| {
        RpcFailure::Blocker(format!(
            "census_live blocker: {method} response has neither result nor error"
        ))
    })
}

/// Fetch `getBlock` for one slot at one `maxSupportedTransactionVersion`.
fn fetch_block(slot: u64, max_supported_version: u64) -> Result<Json, RpcFailure> {
    let params = format!(
        "[{slot},{{\"encoding\":\"json\",\"transactionDetails\":\"full\",\
         \"rewards\":false,\"commitment\":\"finalized\",\
         \"maxSupportedTransactionVersion\":{max_supported_version}}}]"
    );
    let result = rpc_call("getBlock", &params)?;
    if result.is_null() {
        return Err(RpcFailure::Blocker(format!(
            "census_live blocker: getBlock slot {slot} returned a null result \
             (block not available)"
        )));
    }
    Ok(result)
}

/// Bounded read-only live census of finalized mainnet blocks.
///
/// `blocks` must be between 1 and 20. Requests are sequential: one
/// `getSlot`, then `getBlock` walking backwards from that slot, skipping
/// unavailable slots, with a bounded number of attempts. Each request has
/// a 20 second timeout.
///
/// The first `getBlock` asks for `maxSupportedTransactionVersion: 0`. If
/// the endpoint rejects that because the block contains a newer-version
/// transaction (RPC error -32015), the same slot is retried once with the
/// version the endpoint names, that version is used for the remaining
/// blocks, and the negotiation is recorded in `notes`. Without this, a
/// version-0-only client can sample zero current blocks.
///
/// On failure the error string is the exact blocker. If some but not all
/// requested blocks could be sampled, the partial report is returned with
/// the shortfall recorded in `notes`.
pub fn census_live(blocks: usize) -> Result<CensusReport, String> {
    if blocks == 0 {
        return Err("census_live blocker: blocks must be at least 1".to_string());
    }
    if blocks > MAX_LIVE_BLOCKS {
        return Err(format!(
            "census_live blocker: blocks={blocks} exceeds the bound of \
             {MAX_LIVE_BLOCKS} blocks per census (no hammering)"
        ));
    }

    let slot_json = rpc_call("getSlot", "[{\"commitment\":\"finalized\"}]")
        .map_err(|failure| failure.describe())?;
    let head_slot = slot_json.as_u64().ok_or_else(|| {
        "census_live blocker: getSlot result is not an unsigned integer".to_string()
    })?;

    let mut accumulator = Accumulator::default();
    let mut notes: Vec<String> = Vec::new();
    let mut sampled_slots: Vec<u64> = Vec::new();
    let mut max_supported_version: u64 = 0;
    let mut version_negotiated = false;
    // Bounded attempts: requested blocks plus slack for skipped slots.
    let max_attempts = blocks + 10;
    let mut attempts = 0usize;
    let mut slot = head_slot;
    let mut last_blocker: Option<String> = None;

    while sampled_slots.len() < blocks && attempts < max_attempts {
        attempts += 1;
        match fetch_block(slot, max_supported_version) {
            Ok(block) => {
                accumulator
                    .add_block(&block)
                    .map_err(|err| format!("census_live blocker: slot {slot}: {err}"))?;
                sampled_slots.push(slot);
            }
            Err(RpcFailure::RpcError {
                code: -32015,
                message,
            }) if !version_negotiated => {
                // Block contains a transaction version newer than the one
                // requested. Retry the same slot once at the version the
                // endpoint requires, then keep using it.
                let required = parse_required_version(&message).ok_or_else(|| {
                    format!(
                        "census_live blocker: getBlock slot {slot} rejected \
                         maxSupportedTransactionVersion {max_supported_version} \
                         (RPC error code -32015: {message}) and the required \
                         version could not be read from the error"
                    )
                })?;
                notes.push(format!(
                    "getBlock with maxSupportedTransactionVersion \
                     {max_supported_version} was rejected at slot {slot} \
                     (RPC error code -32015: {message}); retried with \
                     maxSupportedTransactionVersion {required} and used it \
                     for the remaining blocks"
                ));
                max_supported_version = required;
                version_negotiated = true;
                match fetch_block(slot, max_supported_version) {
                    Ok(block) => {
                        accumulator
                            .add_block(&block)
                            .map_err(|err| format!("census_live blocker: slot {slot}: {err}"))?;
                        sampled_slots.push(slot);
                    }
                    Err(failure) => {
                        last_blocker = Some(format!(
                            "getBlock slot {slot} at maxSupportedTransactionVersion \
                             {max_supported_version}: {}",
                            failure.describe()
                        ));
                    }
                }
            }
            Err(failure) => {
                // Skipped or unavailable slot: record and walk backwards.
                last_blocker = Some(format!("getBlock slot {slot}: {}", failure.describe()));
            }
        }
        if slot == 0 {
            break;
        }
        slot -= 1;
    }

    if sampled_slots.is_empty() {
        return Err(format!(
            "census_live blocker: sampled 0 of {blocks} requested blocks from \
             {RPC_URL} starting at finalized slot {head_slot}; last failure: {}",
            last_blocker.unwrap_or_else(|| "none recorded".to_string())
        ));
    }
    if sampled_slots.len() < blocks {
        notes.push(format!(
            "partial sample: {} of {blocks} requested blocks sampled within \
             {max_attempts} attempts; last failure: {}",
            sampled_slots.len(),
            last_blocker.unwrap_or_else(|| "none recorded".to_string())
        ));
    }
    let slot_list: Vec<String> = sampled_slots.iter().map(u64::to_string).collect();
    notes.push(format!(
        "finalized head slot {head_slot}; sampled slots (newest first): {}",
        slot_list.join(", ")
    ));
    notes.push(format!(
        "maxSupportedTransactionVersion used: {max_supported_version}; \
         rewards: false; transactionDetails: full; encoding: json"
    ));

    Ok(accumulator.finish(
        format!(
            "{RPC_URL} getSlot+getBlock (finalized, sequential curl, \
             at most {MAX_LIVE_BLOCKS} blocks)"
        ),
        notes,
    ))
}

/// Extract the required version from an RPC -32015 message of the form
/// `... "maxSupportedTransactionVersion": 1`. Returns `None` if absent.
fn parse_required_version(message: &str) -> Option<u64> {
    let marker = "maxSupportedTransactionVersion";
    let after_marker = &message[message.find(marker)? + marker.len()..];
    let digits: String = after_marker
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SYNTHETIC fixture, constructed by hand for this test. It is not
    /// mainnet data and must never be quoted as such.
    ///
    /// Four transactions, compute units 100 / 200 / 300 / 10000:
    /// avg = 2650, median = 250, p95 (nearest-rank) = 10000.
    ///
    /// Tx 1: keys [HotA, Bee, Cee], header required=1, readonly_signed=0,
    /// readonly_unsigned=1 -> writable HotA, Bee. Loaded writable [Dee],
    /// loaded readonly [Ee]. Accounts = 3 + 1 + 1 = 5.
    /// Tx 2: keys [HotA, Eff], header required=1, readonly 0/0 ->
    /// writable HotA, Eff. Accounts = 2.
    /// Tx 3: keys [HotA, Gee], header required=2, readonly_signed=1,
    /// readonly_unsigned=0 -> writable HotA only (Gee is a readonly
    /// signer). Accounts = 2. meta.err set (failed).
    /// Tx 4: keys [HotA], header required=1 -> writable HotA. Accounts = 1.
    /// Avg accounts = (5 + 2 + 2 + 1) / 4 = 2.5.
    /// Hot accounts: HotA=4, Bee=1, Dee=1, Eff=1 (ties by name ascending).
    const SYNTHETIC_BLOCK: &str = r#"{
      "jsonrpc": "2.0",
      "id": 1,
      "result": {
        "blockHeight": 1,
        "transactions": [
          {
            "version": "legacy",
            "meta": {
              "computeUnitsConsumed": 100,
              "err": null,
              "loadedAddresses": {"writable": ["Dee"], "readonly": ["Ee"]}
            },
            "transaction": {"message": {
              "accountKeys": ["HotA", "Bee", "Cee"],
              "header": {"numRequiredSignatures": 1,
                         "numReadonlySignedAccounts": 0,
                         "numReadonlyUnsignedAccounts": 1}
            }}
          },
          {
            "version": 0,
            "meta": {"computeUnitsConsumed": 200, "err": null,
                     "loadedAddresses": {"writable": [], "readonly": []}},
            "transaction": {"message": {
              "accountKeys": ["HotA", "Eff"],
              "header": {"numRequiredSignatures": 1,
                         "numReadonlySignedAccounts": 0,
                         "numReadonlyUnsignedAccounts": 0}
            }}
          },
          {
            "version": 1,
            "meta": {"computeUnitsConsumed": 300,
                     "err": {"InstructionError": [0, "Custom"]},
                     "loadedAddresses": {"writable": [], "readonly": []}},
            "transaction": {"message": {
              "accountKeys": ["HotA", "Gee"],
              "header": {"numRequiredSignatures": 2,
                         "numReadonlySignedAccounts": 1,
                         "numReadonlyUnsignedAccounts": 0}
            }}
          },
          {
            "version": 1,
            "meta": {"computeUnitsConsumed": 10000, "err": null},
            "transaction": {"message": {
              "accountKeys": ["HotA"],
              "header": {"numRequiredSignatures": 1,
                         "numReadonlySignedAccounts": 0,
                         "numReadonlyUnsignedAccounts": 0}
            }}
          }
        ]
      }
    }"#;

    #[test]
    fn synthetic_block_statistics_are_exact() {
        let report = census_offline(SYNTHETIC_BLOCK).expect("synthetic block parses");
        assert_eq!(report.blocks_sampled, 1);
        assert_eq!(report.txs_sampled, 4);
        assert_eq!(report.avg_cu_per_tx, 2650.0);
        assert_eq!(report.median_cu_per_tx, 250.0);
        assert_eq!(report.p95_cu_per_tx, 10000.0);
        assert_eq!(report.avg_accounts_per_tx, 2.5);
        // Versions: legacy, 0, 1, 1. Signers from headers: 1+1+2+1.
        // No instructions arrays in this fixture (counted 0, noted).
        // Only tx 1 loads addresses (1 writable + 1 readonly).
        assert_eq!(report.legacy_txs, 1);
        assert_eq!(report.v0_txs, 1);
        assert_eq!(report.other_version_txs, 2);
        assert_eq!(
            report.legacy_txs + report.v0_txs + report.other_version_txs,
            report.txs_sampled
        );
        assert_eq!(report.avg_signers_per_tx, 1.25);
        assert_eq!(report.avg_instructions_per_tx, 0.0);
        assert_eq!(report.lookup_txs, 1);
        assert_eq!(report.avg_loaded_accounts_per_tx, 0.5);
        assert_eq!(report.max_accounts_per_tx, 5);
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("no message.instructions")),
            "missing-instructions note present: {:?}",
            report.notes
        );
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("no meta.loadedAddresses")),
            "missing-loadedAddresses note present (tx 4): {:?}",
            report.notes
        );
        assert_eq!(
            report.hot_accounts,
            vec![
                ("HotA".to_string(), 4),
                ("Bee".to_string(), 1),
                ("Dee".to_string(), 1),
                ("Eff".to_string(), 1),
            ]
        );
        assert!(
            report.notes.iter().any(|n| n.contains("legacy=1")),
            "version mix note present: {:?}",
            report.notes
        );
        assert!(
            report.notes.iter().any(|n| n.contains("failed on chain")),
            "failed-tx note present: {:?}",
            report.notes
        );
    }

    /// SYNTHETIC fixture in the saved sample's shape (version, header,
    /// instructions, loadedAddresses), constructed by hand; not mainnet
    /// data.
    ///
    /// Tx 1: legacy, header signers=2, 3 instructions, 3 static keys,
    /// loaded 1 writable + 1 readonly -> lookup, 5 accounts.
    /// Tx 2: v0, no header (signers fall back to 2 signatures),
    /// 1 instruction, 2 static keys, no loaded addresses but a
    /// non-empty addressTableLookups -> lookup, 2 accounts.
    /// Tx 3: version 1 (other), header signers=1, 2 instructions,
    /// 1 static key, loaded empty, no lookups -> not lookup, 1 account.
    /// Signers avg = 5/3, instructions avg = 6/3 = 2, loaded avg = 2/3.
    #[test]
    fn version_signer_instruction_and_lookup_classification() {
        let json = r#"{"result": {"transactions": [
          {"version": "legacy",
           "meta": {"computeUnitsConsumed": 100, "err": null,
                    "loadedAddresses": {"writable": ["Dee"],
                                        "readonly": ["Ee"]}},
           "transaction": {
             "signatures": ["SigA", "SigB"],
             "message": {
               "accountKeys": ["HotA", "Bee", "Cee"],
               "header": {"numRequiredSignatures": 2,
                          "numReadonlySignedAccounts": 0,
                          "numReadonlyUnsignedAccounts": 1},
               "instructions": [{}, {}, {}]}}},
          {"version": 0,
           "meta": {"computeUnitsConsumed": 200, "err": null,
                    "loadedAddresses": {"writable": [], "readonly": []}},
           "transaction": {
             "signatures": ["SigC", "SigD"],
             "message": {
               "accountKeys": ["HotA", "Eff"],
               "addressTableLookups": [
                 {"accountKey": "TableA", "writableIndexes": [0],
                  "readonlyIndexes": []}],
               "instructions": [{}]}}},
          {"version": 1,
           "meta": {"computeUnitsConsumed": 300, "err": null,
                    "loadedAddresses": {"writable": [], "readonly": []}},
           "transaction": {
             "signatures": ["SigE"],
             "message": {
               "accountKeys": ["HotA"],
               "header": {"numRequiredSignatures": 1,
                          "numReadonlySignedAccounts": 0,
                          "numReadonlyUnsignedAccounts": 0},
               "addressTableLookups": [],
               "instructions": [{}, {}]}}}
        ]}}"#;
        let report = census_offline(json).expect("synthetic shape parses");
        assert_eq!(report.txs_sampled, 3);
        assert_eq!(report.legacy_txs, 1);
        assert_eq!(report.v0_txs, 1);
        assert_eq!(report.other_version_txs, 1);
        assert_eq!(
            report.legacy_txs + report.v0_txs + report.other_version_txs,
            report.txs_sampled
        );
        assert_eq!(report.avg_signers_per_tx, 5.0 / 3.0);
        assert_eq!(report.avg_instructions_per_tx, 2.0);
        assert_eq!(report.lookup_txs, 2);
        assert_eq!(report.avg_loaded_accounts_per_tx, 2.0 / 3.0);
        assert_eq!(report.max_accounts_per_tx, 5);
        // Every field above was reported, so no missing-field notes.
        assert!(
            !report
                .notes
                .iter()
                .any(|n| n.contains("unknown and counted")),
            "no missing-field notes expected: {:?}",
            report.notes
        );
    }

    #[test]
    fn bare_result_and_array_forms_parse() {
        let bare = r#"{"transactions": []}"#;
        let report = census_offline(bare).expect("bare result parses");
        assert_eq!(report.blocks_sampled, 1);
        assert_eq!(report.txs_sampled, 0);
        assert_eq!(report.avg_cu_per_tx, 0.0);
        assert_eq!(report.legacy_txs, 0);
        assert_eq!(report.v0_txs, 0);
        assert_eq!(report.other_version_txs, 0);
        assert_eq!(report.avg_signers_per_tx, 0.0);
        assert_eq!(report.avg_instructions_per_tx, 0.0);
        assert_eq!(report.lookup_txs, 0);
        assert_eq!(report.avg_loaded_accounts_per_tx, 0.0);
        assert_eq!(report.max_accounts_per_tx, 0);
        assert!(report.notes.iter().any(|n| n.contains("no transactions")));

        let array = format!("[{SYNTHETIC_BLOCK}, {SYNTHETIC_BLOCK}]");
        let report = census_offline(&array).expect("array of blocks parses");
        assert_eq!(report.blocks_sampled, 2);
        assert_eq!(report.txs_sampled, 8);
        assert_eq!(
            report.legacy_txs + report.v0_txs + report.other_version_txs,
            report.txs_sampled
        );
        assert_eq!(report.lookup_txs, 2);
        assert_eq!(report.max_accounts_per_tx, 5);
        assert_eq!(report.hot_accounts[0], ("HotA".to_string(), 8));
    }

    #[test]
    fn missing_compute_units_are_excluded_not_zeroed() {
        // SYNTHETIC: one tx with CU, one with null meta.
        let json = r#"{"result": {"transactions": [
          {"version": "legacy",
           "meta": {"computeUnitsConsumed": 500, "err": null},
           "transaction": {"message": {"accountKeys": ["Aaa"],
             "header": {"numRequiredSignatures": 1,
                        "numReadonlySignedAccounts": 0,
                        "numReadonlyUnsignedAccounts": 0}}}},
          {"version": "legacy", "meta": null,
           "transaction": {"message": {"accountKeys": ["Bbb"],
             "header": {"numRequiredSignatures": 1,
                        "numReadonlySignedAccounts": 0,
                        "numReadonlyUnsignedAccounts": 0}}}}
        ]}}"#;
        let report = census_offline(json).expect("parses");
        assert_eq!(report.txs_sampled, 2);
        assert_eq!(report.avg_cu_per_tx, 500.0);
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("excluded from compute-unit statistics"))
        );
    }

    #[test]
    fn rpc_error_envelope_is_reported_verbatim() {
        let json = r#"{"jsonrpc":"2.0","error":{"code":-32015,"message":
            "Transaction version (1) is not supported"},"id":1}"#;
        let err = census_offline(json).expect_err("error envelope must fail");
        assert!(err.contains("-32015"), "{err}");
        assert!(err.contains("not supported"), "{err}");

        let null_result = r#"{"jsonrpc":"2.0","result":null,"id":1}"#;
        let err = census_offline(null_result).expect_err("null result must fail");
        assert!(err.contains("null"), "{err}");
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        assert!(census_offline("").is_err());
        assert!(census_offline("{not json").is_err());
        assert!(census_offline("{\"result\": {}} trailing").is_err());
        assert!(census_offline("[]").is_err());
        // Block without a transactions array (e.g. transactionDetails none).
        assert!(census_offline(r#"{"result": {"blockHeight": 7}}"#).is_err());
        // Excessive nesting is rejected, not a stack overflow.
        let deep = "[".repeat(MAX_JSON_DEPTH + 50);
        assert!(census_offline(&deep).is_err());
    }

    #[test]
    fn live_bounds_are_enforced_without_network() {
        let err = census_live(0).expect_err("zero blocks rejected");
        assert!(err.contains("at least 1"), "{err}");
        let err = census_live(MAX_LIVE_BLOCKS + 1).expect_err("over bound rejected");
        assert!(err.contains("exceeds the bound"), "{err}");
    }

    #[test]
    fn required_version_is_read_from_rpc_message() {
        let message = "Transaction version (1) is not supported by the requesting \
                       client. Please try the request again with the following \
                       configuration parameter: \"maxSupportedTransactionVersion\": 1";
        assert_eq!(parse_required_version(message), Some(1));
        assert_eq!(parse_required_version("some other error"), None);
    }

    /// Real saved mainnet sample: fixtures/census-sample.json at the
    /// workspace root. Provenance is documented in docs/ARCHITECTURE.md.
    #[test]
    fn saved_real_sample_parses_with_plausible_statistics() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/census-sample.json"
        );
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|err| panic!("saved census sample unreadable at {path}: {err}"));
        let report = census_offline(&text).expect("saved sample parses");
        println!("saved sample report: {report:#?}");
        assert_eq!(report.blocks_sampled, 1);
        assert!(report.txs_sampled > 0, "real block has transactions");
        assert!(report.avg_cu_per_tx > 0.0);
        assert!(report.median_cu_per_tx > 0.0);
        assert!(report.p95_cu_per_tx >= report.median_cu_per_tx);
        assert!(report.avg_accounts_per_tx > 1.0);
        // No hardcoded counts for the big fixture: only the invariants
        // that must hold for any sample.
        assert_eq!(
            report.legacy_txs + report.v0_txs + report.other_version_txs,
            report.txs_sampled
        );
        assert!(report.lookup_txs <= report.txs_sampled);
        assert!(report.avg_signers_per_tx >= 0.0);
        assert!(report.avg_instructions_per_tx >= 0.0);
        assert!(report.avg_loaded_accounts_per_tx >= 0.0);
        assert!(report.max_accounts_per_tx as f64 >= report.avg_accounts_per_tx);
        assert!(!report.hot_accounts.is_empty());
        assert!(report.hot_accounts.len() <= HOT_ACCOUNT_LIMIT);
    }

    /// Live network check. Ignored by default so the test suite stays
    /// offline; run explicitly with `--ignored --nocapture`.
    #[test]
    #[ignore = "live mainnet RPC; run explicitly"]
    fn live_census_samples_two_blocks() {
        let report = census_live(2).expect("live census succeeds");
        println!("live report: {report:#?}");
        assert_eq!(report.blocks_sampled, 2);
        assert!(report.txs_sampled > 0);
    }
}
