//! Devnet-ready JSON-RPC + WebSocket subscription *service model*.
//!
//! Scope, exactly: a bounded, dependency-free JSON codec, JSON-RPC 2.0
//! request/response modelling for `getHealth`, `getVersion`, `getSlot`,
//! `getBlockHeight`, `getLatestBlockhash`,
//! `getMinimumBalanceForRentExemption` (a deterministic protocol
//! formula, needing no chain data), `sendTransaction`, and
//! `simulateTransaction`, plus a bounded WebSocket subscription model
//! (`slotSubscribe`/`accountSubscribe`/`signatureSubscribe` and their
//! unsubscribes, with notification payload builders). Chain state is a
//! caller-supplied [`ChainSnapshot`]; this module reads no ledger, opens
//! no socket, contacts no peer, holds no keys, and moves no funds.
//!
//! `sendTransaction` validates the wire shape (size, signature count,
//! message header/account-key/blockhash structure) and *queues only*
//! through a [`TxSink`]. It does not verify signatures, does not run
//! preflight execution, and does not send anything to any leader/TPU
//! endpoint. `simulateTransaction` returns the Solana-shaped result
//! envelope, but execution is delegated to a caller-supplied
//! [`Simulator`]; the default [`UnavailableSimulator`] honestly reports
//! `SimulationUnavailable` instead of fabricating success. Likewise the
//! subscription manager models ids, bounds, and notification JSON only:
//! no WebSocket framing, TLS, or network delivery exists here.
//!
//! Error codes follow the JSON-RPC 2.0 reserved range plus the Solana
//! server-error conventions this model adopts (`-32005` node unhealthy,
//! `-32016` min-context-slot not reached). They are *modelled*, not
//! differential-verified against a pinned reference client; that proof,
//! a real transport (HTTP/WebSocket server), signature verification at
//! admission, and preflight against live bank state are the coordinator's
//! integration steps before anything here may be called a devnet RPC
//! endpoint. Until then the honest label is [`RPC_SERVICE_LABEL`].
//!
//! Method coverage is explicit ([`SUPPORTED_METHODS`]): every other
//! Solana method (account/block/transaction reads and the rest of
//! [`KNOWN_UNSUPPORTED_SOLANA_METHODS`]) is refused with
//! `ERR_METHOD_NOT_FOUND` and a message saying no verified data
//! source is wired, rather than answered with invented state. The
//! same no-fabrication rule applies inside supported methods: a
//! snapshot with an all-zero blockhash or an empty core version is
//! an error, not a plausible-looking answer, and config fields this
//! model cannot honour (e.g. `sigVerify=true`,
//! `enableReceivedNotification=true`, `innerInstructions=true`) are
//! rejected instead of silently ignored.
//!
//! Every input is bounded: request bytes, JSON depth/node count, batch
//! size, transaction wire size (1,232 bytes, the Solana packet limit),
//! queue capacity, and subscription counts all have hard caps, and no
//! input can panic this module. Time is not read; all state transitions
//! are driven by the caller.
//!
//! Authentication/authorization and cross-payload rate limiting are
//! opt-in but fail-closed once configured (see [`RpcAuthPolicy`] and
//! [`RpcRateLimit`]): with a policy set, the plain entry points carry
//! no credential and are denied, authenticated entry points require a
//! bearer token mapped to a client id and method scopes, and a
//! WebSocket client id must match the authenticated principal (so one
//! client cannot unsubscribe or exhaust another by claiming its id).
//! Without a policy the model is public exactly as before, so a
//! coordinator exposing this beyond a trusted boundary MUST set a
//! policy (and a rate limit) first; tokens arrive from the transport
//! (e.g. an Authorization header), never inside JSON params, and this
//! module neither logs nor echoes them. A snapshot that is
//! unpopulated (all-zero blockhash) or internally inconsistent
//! (commitment ordering, heights, blockhash validity window) is
//! refused by chain-data reads, send/simulate, and context-bearing
//! notifications instead of being clamped into a plausible answer;
//! all-zero/duplicate transaction signatures and an all-zero recent
//! blockhash are likewise rejected as unsigned/placeholder data.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fmt;

/// Honest scope label for anything built on this module.
pub const RPC_SERVICE_LABEL: &str = "JSON-RPC/WebSocket service model only: bounded \
    codec, caller-supplied chain snapshot, validate-and-queue sendTransaction, \
    delegated simulation, bounded subscription bookkeeping, opt-in bearer-token \
    scopes and per-client cost windows (public until configured); no socket, no \
    peer contacted, no signature verification, no execution, no keys, no funds";

/// Solana packet-size limit for a serialized transaction.
pub const MAX_WIRE_TX_BYTES: usize = 1_232;
/// Model cap on signatures per transaction (packet size binds first in
/// practice; this stops absurd signature-count headers early).
pub const MAX_TX_SIGNATURES: usize = 16;
/// Canonical account-lock ceiling: static keys plus lookup-loaded
/// accounts in one transaction (matches `wire::MAX_ACCOUNT_LOCKS`).
pub const MAX_TX_ACCOUNTS: usize = 64;
/// Hard cap on one JSON-RPC request payload (single or batch).
pub const HARD_MAX_REQUEST_BYTES: usize = 256 * 1_024;
/// Hard cap on JSON nesting depth accepted by the codec.
pub const HARD_MAX_JSON_DEPTH: usize = 32;
/// Hard cap on JSON values (nodes) in one payload.
pub const HARD_MAX_JSON_NODES: usize = 16_384;
/// Hard cap on requests in one JSON-RPC batch.
pub const HARD_MAX_BATCH: usize = 64;
/// Hard cap on live subscriptions across all clients.
pub const HARD_MAX_SUBSCRIPTIONS: usize = 8_192;
/// Hard cap on the built-in transaction queue.
pub const HARD_MAX_TX_QUEUE: usize = 65_536;
/// Hard cap on bearer tokens in one [`RpcAuthPolicy`].
pub const HARD_MAX_AUTH_TOKENS: usize = 1_024;
/// Bearer-token length bounds (bytes). Short tokens are guessable;
/// long ones are an allocation/log-amplification shape.
pub const MIN_AUTH_TOKEN_BYTES: usize = 16;
pub const MAX_AUTH_TOKEN_BYTES: usize = 256;
/// Hard cap on distinct clients tracked by one rate-limit window.
/// Past it, new clients are denied (fail closed) rather than the
/// tracking map growing without bound.
pub const HARD_MAX_RATE_TRACKED_CLIENTS: usize = 16_384;
/// Solana blockhash validity window, in blocks: a latest blockhash
/// whose `lastValidBlockHeight` is outside
/// `block_height ..= block_height + 150` is inconsistent snapshot
/// data, not a usable blockhash.
pub const BLOCKHASH_VALIDITY_BLOCKS: u64 = 150;
/// Total payload-byte budget for one notification fan-out call
/// (account/signature), so many subscribers cannot amplify one
/// caller-supplied value into unbounded output.
pub const MAX_NOTIFICATION_TOTAL_BYTES: usize = 16 * 1_024 * 1_024;

// JSON-RPC 2.0 reserved codes.
pub const ERR_PARSE: i64 = -32_700;
pub const ERR_INVALID_REQUEST: i64 = -32_600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32_601;
pub const ERR_INVALID_PARAMS: i64 = -32_602;
pub const ERR_INTERNAL: i64 = -32_603;
// Solana-convention server codes adopted by this model (see module docs:
// modelled, not differential-verified).
pub const ERR_NODE_UNHEALTHY: i64 = -32_005;
pub const ERR_MIN_CONTEXT_SLOT: i64 = -32_016;
/// Generic server error: queue full, duplicate, rate limited, bounds.
pub const ERR_SERVER: i64 = -32_000;

/// Every method this model actually implements (HTTP + WebSocket).
/// Anything not listed here is refused, never fabricated.
pub const SUPPORTED_METHODS: &[&str] = &[
    "getHealth",
    "getVersion",
    "getSlot",
    "getBlockHeight",
    "getLatestBlockhash",
    "getMinimumBalanceForRentExemption",
    "sendTransaction",
    "simulateTransaction",
    "slotSubscribe",
    "accountSubscribe",
    "signatureSubscribe",
    "slotUnsubscribe",
    "accountUnsubscribe",
    "signatureUnsubscribe",
];

/// Real Solana JSON-RPC methods this model deliberately does not
/// implement because no verified ledger/account/block data source is
/// wired into it. Named so callers get an honest "unsupported, no
/// data source" error instead of a bare "method not found" (and so
/// coverage gaps are auditable in one place).
pub const KNOWN_UNSUPPORTED_SOLANA_METHODS: &[&str] = &[
    "getAccountInfo",
    "getBalance",
    "getBlock",
    "getBlockCommitment",
    "getBlockProduction",
    "getBlocks",
    "getBlocksWithLimit",
    "getBlockTime",
    "getClusterNodes",
    "getEpochInfo",
    "getEpochSchedule",
    "getFeeForMessage",
    "getFirstAvailableBlock",
    "getGenesisHash",
    "getHighestSnapshotSlot",
    "getIdentity",
    "getInflationGovernor",
    "getInflationRate",
    "getInflationReward",
    "getLargestAccounts",
    "getLeaderSchedule",
    "getMaxRetransmitSlot",
    "getMaxShredInsertSlot",
    "getMultipleAccounts",
    "getProgramAccounts",
    "getRecentPerformanceSamples",
    "getRecentPrioritizationFees",
    "getSignatureStatuses",
    "getSignaturesForAddress",
    "getSlotLeader",
    "getSlotLeaders",
    "getStakeMinimumDelegation",
    "getSupply",
    "getTokenAccountBalance",
    "getTokenAccountsByDelegate",
    "getTokenAccountsByOwner",
    "getTokenLargestAccounts",
    "getTokenSupply",
    "getTransaction",
    "getTransactionCount",
    "getVoteAccounts",
    "isBlockhashValid",
    "minimumLedgerSlot",
    "requestAirdrop",
    "logsSubscribe",
    "logsUnsubscribe",
    "programSubscribe",
    "programUnsubscribe",
    "rootSubscribe",
    "rootUnsubscribe",
    "blockSubscribe",
    "blockUnsubscribe",
    "voteSubscribe",
    "voteUnsubscribe",
];

/// Whether `method` is implemented by this model (see
/// [`SUPPORTED_METHODS`]).
pub fn is_supported_method(method: &str) -> bool {
    SUPPORTED_METHODS.contains(&method)
}

/// Solana's maximum account data length (10 MiB); bounds the
/// `getMinimumBalanceForRentExemption` parameter.
pub const MAX_ACCOUNT_DATA_LEN: u64 = 10 * 1_024 * 1_024;
/// Rent constants (protocol values): storage overhead bytes charged
/// per account, lamports per byte-year, and the exemption threshold
/// in years (x100 to stay integral: 200 = 2.0 years).
pub const RENT_ACCOUNT_STORAGE_OVERHEAD: u64 = 128;
pub const RENT_LAMPORTS_PER_BYTE_YEAR: u64 = 3_480;
pub const RENT_EXEMPTION_THRESHOLD_X100: u64 = 200;

/// Bounds on a delegated simulator's output before it is emitted:
/// an out-of-bounds result is an internal error, never relayed.
pub const MAX_SIMULATION_LOG_LINES: usize = 1_024;
pub const MAX_SIMULATION_LOG_LINE_BYTES: usize = 4_096;
pub const MAX_SIMULATION_RETURN_DATA_BYTES: usize = 1_024;
/// Canonical per-transaction compute-unit ceiling; a simulator
/// reporting more consumed units than this is reporting impossible
/// execution, not a result to relay.
pub const MAX_SIMULATION_UNITS_CONSUMED: u64 = 1_400_000;

/// Minimum lamports for rent exemption of an account holding
/// `data_len` bytes: `(128 + data_len) * 3480 * 2.0`. Deterministic
/// protocol arithmetic; `None` past [`MAX_ACCOUNT_DATA_LEN`].
pub fn minimum_balance_for_rent_exemption(data_len: u64) -> Option<u64> {
    if data_len > MAX_ACCOUNT_DATA_LEN {
        return None;
    }
    let lamports = (RENT_ACCOUNT_STORAGE_OVERHEAD as u128 + data_len as u128)
        * RENT_LAMPORTS_PER_BYTE_YEAR as u128
        * RENT_EXEMPTION_THRESHOLD_X100 as u128
        / 100;
    u64::try_from(lamports).ok()
}

/// Bound caller-controlled text echoed into an error message.
fn echo_bounded(raw: &str) -> String {
    const MAX_ECHO_CHARS: usize = 64;
    if raw.chars().count() <= MAX_ECHO_CHARS {
        raw.to_string()
    } else {
        let mut out: String = raw.chars().take(MAX_ECHO_CHARS).collect();
        out.push_str("...");
        out
    }
}

// ---------------------------------------------------------------------------
// Minimal bounded JSON value, parser, and serializer (std only).
// ---------------------------------------------------------------------------

/// A JSON value. Numbers keep their raw literal so 64-bit slots/heights
/// round-trip exactly; use [`JsonValue::as_u64`] / [`JsonValue::as_i64`]
/// for checked numeric access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

/// Why JSON parsing failed. `offset` is a byte offset into the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonError {
    pub offset: usize,
    pub reason: &'static str,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON error at byte {}: {}", self.offset, self.reason)
    }
}

impl std::error::Error for JsonError {}

fn is_valid_json_number(raw: &str) -> bool {
    // Grammar: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
    let b = raw.as_bytes();
    let mut i = 0;
    if b.get(i) == Some(&b'-') {
        i += 1;
    }
    match b.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            while matches!(b.get(i), Some(b'0'..=b'9')) {
                i += 1;
            }
        }
        _ => return false,
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if !matches!(b.get(i), Some(b'0'..=b'9')) {
            return false;
        }
        while matches!(b.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !matches!(b.get(i), Some(b'0'..=b'9')) {
            return false;
        }
        while matches!(b.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
    }
    i == b.len()
}

impl JsonValue {
    pub fn string(s: impl Into<String>) -> Self {
        JsonValue::String(s.into())
    }

    pub fn number_u64(n: u64) -> Self {
        JsonValue::Number(n.to_string())
    }

    pub fn number_i64(n: i64) -> Self {
        JsonValue::Number(n.to_string())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(o) => Some(o),
            _ => None,
        }
    }

    /// First value for `key` in an object value, else `None`.
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    /// Checked unsigned access: rejects negatives, fractions, exponents,
    /// and overflow instead of silently rounding.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(raw) => raw.parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(raw) => raw.parse::<i64>().ok(),
            _ => None,
        }
    }

    /// Parse one complete JSON document under the hard caps.
    pub fn parse(input: &str) -> Result<JsonValue, JsonError> {
        if input.len() > HARD_MAX_REQUEST_BYTES {
            return Err(JsonError {
                offset: HARD_MAX_REQUEST_BYTES,
                reason: "payload exceeds hard byte cap",
            });
        }
        let mut p = JsonParser {
            bytes: input.as_bytes(),
            pos: 0,
            nodes: 0,
        };
        p.skip_ws();
        let value = p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(p.err("trailing data after JSON value"));
        }
        Ok(value)
    }

    /// Serialize compactly with full string escaping.
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        // Iterative with an explicit stack: `JsonValue` is a public
        // enum, so a caller can construct nesting far deeper than
        // the parser cap; recursion here would overflow the stack
        // on such a value instead of serializing it.
        enum Work<'a> {
            Value(&'a JsonValue),
            Raw(&'static str),
            Key(&'a str),
        }
        let mut stack: Vec<Work<'_>> = vec![Work::Value(self)];
        while let Some(work) = stack.pop() {
            match work {
                Work::Raw(raw) => out.push_str(raw),
                Work::Key(key) => {
                    write_json_string(key, out);
                    out.push(':');
                }
                Work::Value(JsonValue::Null) => out.push_str("null"),
                Work::Value(JsonValue::Bool(true)) => out.push_str("true"),
                Work::Value(JsonValue::Bool(false)) => out.push_str("false"),
                Work::Value(JsonValue::Number(raw)) => {
                    // Never emit an unvalidated raw literal.
                    if is_valid_json_number(raw) {
                        out.push_str(raw);
                    } else {
                        out.push_str("null");
                    }
                }
                Work::Value(JsonValue::String(text)) => write_json_string(text, out),
                Work::Value(JsonValue::Array(items)) => {
                    out.push('[');
                    stack.push(Work::Raw("]"));
                    for (i, item) in items.iter().enumerate().rev() {
                        stack.push(Work::Value(item));
                        if i > 0 {
                            stack.push(Work::Raw(","));
                        }
                    }
                }
                Work::Value(JsonValue::Object(pairs)) => {
                    out.push('{');
                    stack.push(Work::Raw("}"));
                    for (i, (key, value)) in pairs.iter().enumerate().rev() {
                        stack.push(Work::Value(value));
                        stack.push(Work::Key(key));
                        if i > 0 {
                            stack.push(Work::Raw(","));
                        }
                    }
                }
            }
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn err(&self, reason: &'static str) -> JsonError {
        JsonError {
            offset: self.pos,
            reason,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8, reason: &'static str) -> Result<(), JsonError> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(reason))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > HARD_MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting exceeds hard depth cap"));
        }
        self.nodes += 1;
        if self.nodes > HARD_MAX_JSON_NODES {
            return Err(self.err("JSON node count exceeds hard cap"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_lit("null", JsonValue::Null),
            Some(b't') => self.parse_lit("true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_lit("false", JsonValue::Bool(false)),
            Some(b'"') => Ok(JsonValue::String(self.parse_string()?)),
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                loop {
                    items.push(self.parse_value(depth + 1)?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(JsonValue::Array(items));
                        }
                        _ => return Err(self.err("expected ',' or ']' in array")),
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut pairs = Vec::new();
                // Duplicate detection must not be a linear scan per
                // key: a 256 KiB payload of tiny keys would make
                // parsing quadratic (~10^8 comparisons) inside the
                // byte cap. Keys also count as nodes, so the node
                // cap bounds total keys, not just values.
                let mut seen_keys: HashSet<String> = HashSet::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(JsonValue::Object(pairs));
                }
                loop {
                    self.skip_ws();
                    if self.peek() != Some(b'"') {
                        return Err(self.err("object key must be a string"));
                    }
                    let key = self.parse_string()?;
                    self.nodes += 1;
                    if self.nodes > HARD_MAX_JSON_NODES {
                        return Err(self.err("JSON node count exceeds hard cap"));
                    }
                    // Duplicate keys are a parser-differential
                    // smuggling shape; reject.
                    if !seen_keys.insert(key.clone()) {
                        return Err(self.err("duplicate object key"));
                    }
                    self.skip_ws();
                    self.expect(b':', "expected ':' after object key")?;
                    let value = self.parse_value(depth + 1)?;
                    pairs.push((key, value));
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(JsonValue::Object(pairs));
                        }
                        _ => return Err(self.err("expected ',' or '}' in object")),
                    }
                }
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(self.err("unexpected byte where JSON value expected")),
        }
    }

    fn parse_lit(&mut self, lit: &str, value: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes.len() - self.pos >= lit.len()
            && &self.bytes[self.pos..self.pos + lit.len()] == lit.as_bytes()
        {
            self.pos += lit.len();
            Ok(value)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("fraction requires at least one digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("exponent requires at least one digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        // Raw literal is ASCII by construction.
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("number is not ASCII"))?
            .to_string();
        Ok(JsonValue::Number(raw))
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.expect(b'"', "expected string")?;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&unit) {
                                // High surrogate: a low surrogate must follow.
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let low = self.parse_hex4()?;
                                    if !(0xDC00..0xE000).contains(&low) {
                                        return Err(self.err("invalid low surrogate"));
                                    }
                                    let cp = 0x1_0000
                                        + (((unit - 0xD800) as u32) << 10)
                                        + (low - 0xDC00) as u32;
                                    let ch = char::from_u32(cp)
                                        .ok_or_else(|| self.err("invalid code point"))?;
                                    out.push(ch);
                                } else {
                                    return Err(self.err("unpaired high surrogate"));
                                }
                            } else if (0xDC00..0xE000).contains(&unit) {
                                return Err(self.err("unpaired low surrogate"));
                            } else {
                                let ch = char::from_u32(unit as u32)
                                    .ok_or_else(|| self.err("invalid code point"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("invalid string escape")),
                    }
                }
                0x00..=0x1F => return Err(self.err("raw control byte in string")),
                _ => {
                    // Decode one scalar from its leading byte
                    // only (was O(n^2) revalidation of the remainder).
                    let width = if byte < 0x80 {
                        1
                    } else if byte >> 5 == 0b110 {
                        2
                    } else if byte >> 4 == 0b1110 {
                        3
                    } else if byte >> 3 == 0b11110 {
                        4
                    } else {
                        return Err(self.err("string is not valid UTF-8"));
                    };
                    let end = self.pos + width;
                    let slice = self
                        .bytes
                        .get(self.pos..end)
                        .ok_or_else(|| self.err("unterminated string"))?;
                    let text = std::str::from_utf8(slice)
                        .map_err(|_| self.err("string is not valid UTF-8"))?;
                    let ch = text
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unterminated string"))?;
                    if ch.len_utf8() != width {
                        return Err(self.err("string is not valid UTF-8"));
                    }
                    out.push(ch);
                    self.pos = end;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let byte = self
                .peek()
                .ok_or_else(|| self.err("truncated \\u escape"))?;
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(self.err("invalid hex digit in \\u escape")),
            };
            value = (value << 4) | digit as u16;
            self.pos += 1;
        }
        Ok(value)
    }
}

// ---------------------------------------------------------------------------
// Base58 / base64 codecs (transaction encodings, keys, signatures).
// ---------------------------------------------------------------------------

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Encode bytes as base58 (Solana's key/signature/blockhash encoding).
pub fn base58_encode(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    // log58(256) < 1.38 digits per byte; +1 for safety.
    let mut digits = vec![0u8; bytes.len() * 138 / 100 + 1];
    let mut used = 0usize;
    for &byte in &bytes[zeros..] {
        let mut carry = byte as u32;
        for digit in digits.iter_mut().take(used) {
            carry += (*digit as u32) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits[used] = (carry % 58) as u8;
            used += 1;
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + used);
    for _ in 0..zeros {
        out.push('1');
    }
    for i in (0..used).rev() {
        out.push(BASE58_ALPHABET[digits[i] as usize] as char);
    }
    out
}

/// Decode base58, refusing output longer than `max_len` bytes. Returns
/// `None` on any non-alphabet character or overflow past the cap.
pub fn base58_decode(input: &str, max_len: usize) -> Option<Vec<u8>> {
    if input.len() > max_len.saturating_mul(2).saturating_add(8) {
        return None;
    }
    let zeros = input.bytes().take_while(|&b| b == b'1').count();
    if zeros > max_len {
        return None;
    }
    let mut bytes: Vec<u8> = Vec::new();
    for ch in input.bytes().skip(zeros) {
        let mut carry = BASE58_ALPHABET.iter().position(|&a| a == ch)? as u32;
        for byte in bytes.iter_mut() {
            carry += (*byte as u32) * 58;
            *byte = (carry & 0xFF) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xFF) as u8);
            carry >>= 8;
            if zeros + bytes.len() > max_len {
                return None;
            }
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    if out.len() > max_len {
        return None;
    }
    Some(out)
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode bytes as standard base64 with padding.
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(BASE64_ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            BASE64_ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64_ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Strict base64 decode: canonical padding required, no whitespace, no
/// URL-safe alphabet, output capped at `max_len` bytes.
pub fn base64_decode(input: &str, max_len: usize) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    // Checked: a hostile `max_len`/input pair must not overflow.
    let decoded_cap = (bytes.len() / 4).checked_mul(3)?;
    if decoded_cap > max_len.saturating_add(2) {
        return None;
    }
    let value = |b: u8| -> Option<u32> {
        BASE64_ALPHABET
            .iter()
            .position(|&a| a == b)
            .map(|p| p as u32)
    };
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(decoded_cap);
    for (i, chunk) in bytes.chunks(4).enumerate() {
        let last = (i + 1) * 4 == bytes.len();
        let mut vals = [0u32; 4];
        for (j, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if !last || j < 4 - padding {
                    return None;
                }
                vals[j] = 0;
            } else {
                vals[j] = value(b)?;
            }
        }
        // Reject non-canonical trailing bits in the final quantum.
        if last && padding == 1 && vals[2] & 0x03 != 0 {
            return None;
        }
        if last && padding == 2 && vals[1] & 0x0F != 0 {
            return None;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if !(last && padding == 2) {
            out.push((n >> 8) as u8);
        }
        if !(last && padding >= 1) {
            out.push(n as u8);
        }
    }
    if out.len() > max_len {
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Transaction wire-shape validation (structural only, no signature check).
// ---------------------------------------------------------------------------

/// Why a serialized transaction failed structural validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxWireError {
    Empty,
    TooLarge {
        len: usize,
        max: usize,
    },
    BadSignatureCount,
    TruncatedSignatures,
    UnsupportedMessageVersion(u8),
    TruncatedMessageHeader,
    SignatureCountMismatch {
        declared: u8,
        present: usize,
    },
    BadAccountKeyCount,
    TruncatedAccountKeys,
    TruncatedBlockhash,
    TruncatedInstructions,
    /// An all-zero signature is an unsigned placeholder, not a
    /// signature; queueing it would fabricate a transaction id.
    ZeroSignature,
    /// The same signature bytes for two required signers cannot be
    /// two distinct authorizations.
    DuplicateSignature,
    /// An all-zero recent blockhash names no real block.
    ZeroBlockhash,
}

impl fmt::Display for TxWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxWireError::Empty => write!(f, "transaction is empty"),
            TxWireError::TooLarge { len, max } => {
                write!(
                    f,
                    "transaction is {len} bytes, over the {max}-byte packet limit"
                )
            }
            TxWireError::BadSignatureCount => write!(f, "invalid signature count"),
            TxWireError::TruncatedSignatures => write!(f, "truncated signatures"),
            TxWireError::UnsupportedMessageVersion(v) => {
                write!(f, "unsupported message version {v}")
            }
            TxWireError::TruncatedMessageHeader => write!(f, "truncated message header"),
            TxWireError::SignatureCountMismatch { declared, present } => write!(
                f,
                "message requires {declared} signatures but {present} are present"
            ),
            TxWireError::BadAccountKeyCount => write!(f, "invalid account key count"),
            TxWireError::TruncatedAccountKeys => write!(f, "truncated account keys"),
            TxWireError::TruncatedBlockhash => write!(f, "truncated recent blockhash"),
            TxWireError::TruncatedInstructions => write!(f, "truncated instructions"),
            TxWireError::ZeroSignature => {
                write!(f, "all-zero signature (unsigned placeholder)")
            }
            TxWireError::DuplicateSignature => write!(f, "duplicate signature"),
            TxWireError::ZeroBlockhash => {
                write!(f, "all-zero recent blockhash (placeholder)")
            }
        }
    }
}

impl std::error::Error for TxWireError {}

/// Decode a Solana compact-u16 (shortvec) at `pos`; returns value and
/// bytes consumed. Non-canonical encodings (leading zero groups) are
/// rejected.
fn decode_compact_u16(bytes: &[u8], pos: usize) -> Option<(u16, usize)> {
    let mut value: u32 = 0;
    for i in 0..3 {
        let byte = *bytes.get(pos + i)?;
        if i == 2 && byte > 0x03 {
            return None; // would overflow u16
        }
        value |= ((byte & 0x7F) as u32) << (7 * i);
        if byte & 0x80 == 0 {
            if i > 0 && (byte & 0x7F) == 0 {
                return None; // non-canonical: value fits in fewer bytes
            }
            return Some((value as u16, i + 1));
        }
    }
    None
}

/// Validate the structural shape of a serialized Solana transaction and
/// return its first signature (the transaction id). This checks sizes
/// and layout only: signatures are *not* verified and instructions are
/// *not* decoded or executed.
pub fn validate_wire_tx(wire: &[u8]) -> Result<[u8; 64], TxWireError> {
    if wire.is_empty() {
        return Err(TxWireError::Empty);
    }
    if wire.len() > MAX_WIRE_TX_BYTES {
        return Err(TxWireError::TooLarge {
            len: wire.len(),
            max: MAX_WIRE_TX_BYTES,
        });
    }
    let (sig_count, used) = decode_compact_u16(wire, 0).ok_or(TxWireError::BadSignatureCount)?;
    let sig_count = sig_count as usize;
    if sig_count == 0 || sig_count > MAX_TX_SIGNATURES {
        return Err(TxWireError::BadSignatureCount);
    }
    let mut pos = used;
    if wire.len() < pos + sig_count * 64 {
        return Err(TxWireError::TruncatedSignatures);
    }
    for i in 0..sig_count {
        let sig = &wire[pos + i * 64..pos + (i + 1) * 64];
        if sig.iter().all(|&b| b == 0) {
            return Err(TxWireError::ZeroSignature);
        }
        for j in (i + 1)..sig_count {
            if sig == &wire[pos + j * 64..pos + (j + 1) * 64] {
                return Err(TxWireError::DuplicateSignature);
            }
        }
    }
    let mut first_signature = [0u8; 64];
    first_signature.copy_from_slice(&wire[pos..pos + 64]);
    pos += sig_count * 64;

    // Message: optional version prefix (0x80 | version), then the
    // 3-byte header. Only legacy and v0 are structurally accepted.
    let first = *wire.get(pos).ok_or(TxWireError::TruncatedMessageHeader)?;
    let versioned = first & 0x80 != 0;
    if versioned {
        let version = first & 0x7F;
        if version != 0 {
            return Err(TxWireError::UnsupportedMessageVersion(version));
        }
        pos += 1;
    }
    if wire.len() < pos + 3 {
        return Err(TxWireError::TruncatedMessageHeader);
    }
    let required_signatures = wire[pos];
    let readonly_signed = wire[pos + 1] as usize;
    let readonly_unsigned = wire[pos + 2] as usize;
    pos += 3;
    if required_signatures as usize != sig_count {
        return Err(TxWireError::SignatureCountMismatch {
            declared: required_signatures,
            present: sig_count,
        });
    }
    let (key_count, used) = decode_compact_u16(wire, pos).ok_or(TxWireError::BadAccountKeyCount)?;
    let key_count = key_count as usize;
    pos += used;
    if key_count == 0
        || key_count > MAX_TX_ACCOUNTS
        || key_count < sig_count
        || readonly_signed >= sig_count
        || readonly_unsigned > key_count - sig_count
    {
        return Err(TxWireError::BadAccountKeyCount);
    }
    if wire.len() < pos + key_count * 32 {
        return Err(TxWireError::TruncatedAccountKeys);
    }
    // Duplicate account keys are non-canonical.
    for i in 0..key_count {
        for j in (i + 1)..key_count {
            if wire[pos + i * 32..pos + (i + 1) * 32] == wire[pos + j * 32..pos + (j + 1) * 32] {
                return Err(TxWireError::BadAccountKeyCount);
            }
        }
    }
    pos += key_count * 32;
    if wire.len() < pos + 32 {
        return Err(TxWireError::TruncatedBlockhash);
    }
    if wire[pos..pos + 32].iter().all(|&b| b == 0) {
        return Err(TxWireError::ZeroBlockhash);
    }
    pos += 32;
    // Fully parse instructions (and v0 lookups),
    // require >=1 instruction, exact length consumption.
    // Instruction account/program indices are checked against
    // static keys plus lookup-loaded accounts (counted below,
    // after instructions, so collect the max index first).
    let (ix_count, used) =
        decode_compact_u16(wire, pos).ok_or(TxWireError::TruncatedInstructions)?;
    pos += used;
    if ix_count == 0 {
        return Err(TxWireError::TruncatedInstructions);
    }
    let mut max_account_index: usize = 0;
    let mut max_program_index: usize = 0;
    for _ in 0..ix_count {
        let program_index = *wire.get(pos).ok_or(TxWireError::TruncatedInstructions)?;
        pos += 1;
        // Programs cannot be loaded through a lookup table: the
        // program index must name a static key (canonical
        // `wire::sanitize_message` rule), checked below once
        // `key_count` is compared against it.
        max_program_index = max_program_index.max(program_index as usize);
        let (acct_count, used) =
            decode_compact_u16(wire, pos).ok_or(TxWireError::TruncatedInstructions)?;
        pos += used;
        if wire.len() < pos + acct_count as usize {
            return Err(TxWireError::TruncatedInstructions);
        }
        for k in 0..acct_count as usize {
            max_account_index = max_account_index.max(wire[pos + k] as usize);
        }
        pos += acct_count as usize;
        let (data_len, used) =
            decode_compact_u16(wire, pos).ok_or(TxWireError::TruncatedInstructions)?;
        pos += used;
        if wire.len() < pos + data_len as usize {
            return Err(TxWireError::TruncatedInstructions);
        }
        pos += data_len as usize;
    }
    let mut loaded_accounts: usize = 0;
    if versioned {
        let (lookup_count, used) =
            decode_compact_u16(wire, pos).ok_or(TxWireError::TruncatedInstructions)?;
        pos += used;
        // (table key, index) pairs already loaded: loading the
        // exact same account twice is non-canonical, and a lookup
        // table may appear at most once (canonical
        // `wire::sanitize_message` rule; disjoint indices via a
        // second entry for the same table are still a duplicate
        // table, not a runtime detail).
        let mut loaded: Vec<([u8; 32], u8)> = Vec::new();
        let mut seen_tables: Vec<[u8; 32]> = Vec::new();
        for _ in 0..lookup_count {
            if wire.len() < pos + 32 {
                return Err(TxWireError::TruncatedInstructions);
            }
            let mut table_key = [0u8; 32];
            table_key.copy_from_slice(&wire[pos..pos + 32]);
            pos += 32;
            if seen_tables.contains(&table_key) {
                return Err(TxWireError::BadAccountKeyCount);
            }
            seen_tables.push(table_key);
            for _ in 0..2 {
                let (idx_count, used) =
                    decode_compact_u16(wire, pos).ok_or(TxWireError::TruncatedInstructions)?;
                pos += used;
                if wire.len() < pos + idx_count as usize {
                    return Err(TxWireError::TruncatedInstructions);
                }
                for k in 0..idx_count as usize {
                    let entry = (table_key, wire[pos + k]);
                    if loaded.contains(&entry) {
                        return Err(TxWireError::BadAccountKeyCount);
                    }
                    loaded.push(entry);
                }
                pos += idx_count as usize;
                loaded_accounts += idx_count as usize;
            }
        }
    }
    if pos != wire.len() {
        return Err(TxWireError::TruncatedInstructions);
    }
    // Canonical account-lock ceiling (static + loaded), matching
    // `wire::MAX_ACCOUNT_LOCKS`; the previous 256 bound admitted
    // transactions the runtime sanitizer rejects outright.
    if key_count + loaded_accounts > MAX_TX_ACCOUNTS {
        return Err(TxWireError::BadAccountKeyCount);
    }
    if max_program_index >= key_count {
        return Err(TxWireError::TruncatedInstructions);
    }
    if max_account_index >= key_count + loaded_accounts {
        return Err(TxWireError::TruncatedInstructions);
    }
    Ok(first_signature)
}

// ---------------------------------------------------------------------------
// JSON-RPC request / response model.
// ---------------------------------------------------------------------------

/// One JSON-RPC error object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<JsonValue>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: JsonValue) -> Self {
        self.data = Some(data);
        self
    }

    fn to_json(&self) -> JsonValue {
        let mut pairs = vec![
            ("code".to_string(), JsonValue::number_i64(self.code)),
            (
                "message".to_string(),
                JsonValue::string(self.message.clone()),
            ),
        ];
        if let Some(data) = &self.data {
            pairs.push(("data".to_string(), data.clone()));
        }
        JsonValue::Object(pairs)
    }
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RPC error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for RpcError {}

/// A parsed JSON-RPC request. `id` is preserved verbatim (number, string,
/// or null); notifications (absent id) are modelled with `id = Null` and
/// `is_notification = true`, and still answered by this model so tests
/// and callers can inspect the outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcRequest {
    pub id: JsonValue,
    pub is_notification: bool,
    pub method: String,
    pub params: JsonValue,
}

/// A JSON-RPC response: exactly one of `result` / `error` is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcResponse {
    pub id: JsonValue,
    pub result: Option<JsonValue>,
    pub error: Option<RpcError>,
}

impl RpcResponse {
    pub fn ok(id: JsonValue, result: JsonValue) -> Self {
        RpcResponse {
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: JsonValue, error: RpcError) -> Self {
        RpcResponse {
            id,
            result: None,
            error: Some(error),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut pairs = vec![("jsonrpc".to_string(), JsonValue::string("2.0"))];
        if let Some(error) = &self.error {
            pairs.push(("error".to_string(), error.to_json()));
        } else {
            pairs.push((
                "result".to_string(),
                self.result.clone().unwrap_or(JsonValue::Null),
            ));
        }
        pairs.push(("id".to_string(), self.id.clone()));
        JsonValue::Object(pairs)
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_json_string()
    }
}

/// Parse and validate one request object. On failure the returned
/// response is ready to send (id recovered when possible).
pub fn parse_request(value: &JsonValue) -> Result<RpcRequest, Box<RpcResponse>> {
    let id = value.get("id").cloned().unwrap_or(JsonValue::Null);
    let invalid = |msg: &str| {
        Err(Box::new(RpcResponse::err(
            id.clone(),
            RpcError::new(ERR_INVALID_REQUEST, msg.to_string()),
        )))
    };
    let Some(pairs) = value.as_object() else {
        return invalid("request must be a JSON object");
    };
    // Strict envelope: unknown top-level fields are a
    // parser-differential shape, not silently ignored.
    for (key, _) in pairs {
        if !matches!(key.as_str(), "jsonrpc" | "id" | "method" | "params") {
            return invalid("request has an unsupported top-level field");
        }
    }
    match value.get("jsonrpc").and_then(JsonValue::as_str) {
        Some("2.0") => {}
        _ => return invalid("jsonrpc field must be \"2.0\""),
    }
    let method = match value.get("method").and_then(JsonValue::as_str) {
        Some(m) if !m.is_empty() && m.len() <= 128 => m.to_string(),
        _ => return invalid("method must be a non-empty string"),
    };
    let is_notification = value.get("id").is_none();
    if let Some(id_value) = value.get("id") {
        match id_value {
            // JSON-RPC 2.0: ids must not contain fractional parts;
            // exponent/fraction literals are rejected, and string
            // ids are bounded so responses cannot amplify them.
            JsonValue::Number(raw) if !raw.contains(['.', 'e', 'E']) && raw.len() <= 32 => {}
            JsonValue::String(s) if s.len() <= 128 => {}
            JsonValue::Null => {}
            _ => {
                return invalid("id must be an integer, a string of at most 128 bytes, or null");
            }
        }
    }
    let params = value.get("params").cloned().unwrap_or(JsonValue::Null);
    match &params {
        JsonValue::Array(_) | JsonValue::Object(_) | JsonValue::Null => {}
        _ => return invalid("params must be an array, object, or absent"),
    }
    Ok(RpcRequest {
        id,
        is_notification,
        method,
        params,
    })
}

/// Solana commitment levels accepted in config objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Commitment {
    Processed,
    Confirmed,
    Finalized,
}

impl Commitment {
    pub fn parse(s: &str) -> Option<Commitment> {
        match s {
            "processed" => Some(Commitment::Processed),
            "confirmed" => Some(Commitment::Confirmed),
            "finalized" => Some(Commitment::Finalized),
            _ => None,
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Commitment::Processed => 0,
            Commitment::Confirmed => 1,
            Commitment::Finalized => 2,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Commitment::Processed => "processed",
            Commitment::Confirmed => "confirmed",
            Commitment::Finalized => "finalized",
        }
    }
}

/// Caller-supplied view of chain state. The service never invents these
/// values; the coordinator refreshes the snapshot from its own bank /
/// replay state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSnapshot {
    /// Processed slot.
    pub slot: u64,
    pub confirmed_slot: u64,
    pub finalized_slot: u64,
    pub block_height: u64,
    pub confirmed_block_height: u64,
    pub finalized_block_height: u64,
    pub latest_blockhash: [u8; 32],
    pub last_valid_block_height: u64,
    /// Reported verbatim as `solana-core` by `getVersion`. Callers must
    /// not claim a reference-client version they do not run; Hypercore's
    /// own version string belongs here.
    pub core_version: String,
    pub feature_set: Option<u32>,
    pub healthy: bool,
    pub health_detail: Option<String>,
}

impl Default for ChainSnapshot {
    fn default() -> Self {
        ChainSnapshot {
            slot: 0,
            confirmed_slot: 0,
            finalized_slot: 0,
            block_height: 0,
            confirmed_block_height: 0,
            finalized_block_height: 0,
            latest_blockhash: [0u8; 32],
            last_valid_block_height: 0,
            // Empty, not invented: getVersion refuses until the
            // caller supplies its real version string.
            core_version: String::new(),
            feature_set: None,
            healthy: false,
            health_detail: Some("no chain snapshot supplied yet".to_string()),
        }
    }
}

impl ChainSnapshot {
    /// Slot at the requested commitment (clamped so
    /// finalized <= confirmed <= processed even if caller errs).
    pub fn slot_for(&self, commitment: Commitment) -> u64 {
        match commitment {
            Commitment::Processed => self.slot,
            Commitment::Confirmed => self.confirmed_slot.min(self.slot),
            Commitment::Finalized => self.finalized_slot.min(self.confirmed_slot).min(self.slot),
        }
    }
    pub fn block_height_for(&self, commitment: Commitment) -> u64 {
        match commitment {
            Commitment::Processed => self.block_height,
            Commitment::Confirmed => self.confirmed_block_height.min(self.block_height),
            Commitment::Finalized => self
                .finalized_block_height
                .min(self.confirmed_block_height)
                .min(self.block_height),
        }
    }

    /// Internal consistency of caller-supplied chain state.
    /// Commitment views must be ordered (finalized <= confirmed <=
    /// processed) for both slots and block heights, a block height
    /// cannot exceed its slot, and the blockhash validity window
    /// must be the protocol window. Inconsistent data is an error
    /// for chain-data methods rather than being silently clamped
    /// into a plausible-looking answer by `slot_for` /
    /// `block_height_for` (which remain as defence in depth).
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(self.finalized_slot <= self.confirmed_slot && self.confirmed_slot <= self.slot) {
            return Err("snapshot slots are not ordered finalized <= confirmed <= processed");
        }
        if !(self.finalized_block_height <= self.confirmed_block_height
            && self.confirmed_block_height <= self.block_height)
        {
            return Err(
                "snapshot block heights are not ordered finalized <= confirmed <= processed",
            );
        }
        if self.block_height > self.slot
            || self.confirmed_block_height > self.confirmed_slot
            || self.finalized_block_height > self.finalized_slot
        {
            return Err("snapshot block height exceeds its slot");
        }
        if self.latest_blockhash == [0u8; 32] {
            if self.last_valid_block_height != 0 {
                return Err("snapshot has a validity height but no blockhash");
            }
        } else if self.last_valid_block_height < self.block_height
            || self.last_valid_block_height
                > self.block_height.saturating_add(BLOCKHASH_VALIDITY_BLOCKS)
        {
            return Err("snapshot blockhash validity window is inconsistent");
        }
        Ok(())
    }

    /// Whether this snapshot carries chain data at all. An all-zero
    /// blockhash is the unpopulated default (a real genesis hash is
    /// non-zero), so slot/height/context answers from it would be
    /// fabricated zeros.
    pub fn is_populated(&self) -> bool {
        self.latest_blockhash != [0u8; 32] && self.validate().is_ok()
    }
}

// ---------------------------------------------------------------------------
// Transaction sink (sendTransaction queue) and simulator delegation.
// ---------------------------------------------------------------------------

/// Encoding a transaction arrived in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxEncoding {
    Base58,
    Base64,
}

/// A structurally validated transaction ready to queue. Signatures are
/// unverified (see [`validate_wire_tx`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTx {
    pub signature: [u8; 64],
    pub wire: Vec<u8>,
    pub encoding: TxEncoding,
    pub skip_preflight: bool,
    pub max_retries: Option<u64>,
}

/// Why a sink refused a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkError {
    Duplicate,
    Full,
    RateLimited {
        retry_after_ms: Option<u64>,
    },
    /// The transaction failed structural wire validation, its
    /// claimed signature is not the wire's first signature, or
    /// its retry bound is out of range. The built-in queue
    /// checks this itself: `ValidatedTx` fields are public, so
    /// a caller could otherwise enqueue an unbounded or
    /// placeholder wire that never passed `validate_wire_tx`.
    Invalid,
}

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SinkError::Duplicate => write!(f, "duplicate transaction signature"),
            SinkError::Full => write!(f, "transaction queue is full"),
            SinkError::RateLimited { retry_after_ms } => match retry_after_ms {
                Some(ms) => write!(f, "rate limited; retry after {ms} ms"),
                None => write!(f, "rate limited"),
            },
            SinkError::Invalid => write!(f, "invalid transaction wire or signature"),
        }
    }
}

impl std::error::Error for SinkError {}

/// Receipt for a queued transaction. `position` is the queue depth at
/// admission (0 = head), when the sink can report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueReceipt {
    pub position: Option<usize>,
}

/// Where `sendTransaction` puts validated transactions. Implementations
/// queue only; forwarding/execution is a separate, explicit step (see
/// the TPU service model).
pub trait TxSink {
    fn enqueue(&mut self, tx: ValidatedTx) -> Result<QueueReceipt, SinkError>;
    fn queued_len(&self) -> usize;
}

/// Built-in bounded FIFO sink. Dedup covers resident transactions
/// plus a capacity-bounded window of recently popped signatures.
/// Every enqueue re-validates the wire shape and signature binding
/// (see [`SinkError::Invalid`]).
#[derive(Debug, Clone)]
pub struct BoundedTxQueue {
    capacity: usize,
    queue: VecDeque<ValidatedTx>,
    resident: HashSet<[u8; 64]>,
    /// Recently popped signatures (FIFO, capacity-bounded)
    /// so a popped tx cannot be immediately re-queued.
    recent: VecDeque<[u8; 64]>,
    recent_set: HashSet<[u8; 64]>,
}

impl BoundedTxQueue {
    pub fn new(capacity: usize) -> Result<Self, RpcConfigError> {
        if capacity == 0 || capacity > HARD_MAX_TX_QUEUE {
            return Err(RpcConfigError("tx queue capacity out of bounds"));
        }
        Ok(BoundedTxQueue {
            capacity,
            queue: VecDeque::new(),
            resident: HashSet::new(),
            recent: VecDeque::new(),
            recent_set: HashSet::new(),
        })
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn pop_front(&mut self) -> Option<ValidatedTx> {
        let tx = self.queue.pop_front()?;
        self.resident.remove(&tx.signature);
        if self.recent_set.insert(tx.signature) {
            self.recent.push_back(tx.signature);
            while self.recent.len() > self.capacity {
                if let Some(old) = self.recent.pop_front() {
                    self.recent_set.remove(&old);
                }
            }
        }
        Some(tx)
    }

    pub fn contains(&self, signature: &[u8; 64]) -> bool {
        self.resident.contains(signature)
    }
}

impl TxSink for BoundedTxQueue {
    fn enqueue(&mut self, tx: ValidatedTx) -> Result<QueueReceipt, SinkError> {
        // Never trust the type name: `ValidatedTx` is a public
        // struct, so re-validate the wire, bind the claimed
        // signature to the wire's first signature, and bound
        // retries exactly as `sendTransaction` does. Without
        // this a direct caller could queue an unbounded wire
        // (memory) or a signature that names no queued bytes.
        if tx.max_retries.is_some_and(|retries| retries > 100)
            || validate_wire_tx(&tx.wire) != Ok(tx.signature)
        {
            return Err(SinkError::Invalid);
        }
        if self.resident.contains(&tx.signature) || self.recent_set.contains(&tx.signature) {
            return Err(SinkError::Duplicate);
        }
        if self.queue.len() >= self.capacity {
            return Err(SinkError::Full);
        }
        let position = self.queue.len();
        self.resident.insert(tx.signature);
        self.queue.push_back(tx);
        Ok(QueueReceipt {
            position: Some(position),
        })
    }

    fn queued_len(&self) -> usize {
        self.queue.len()
    }
}

/// Outcome of a delegated simulation, in Solana's result shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulationResult {
    /// `None` = simulated without error; otherwise a Solana-shaped
    /// error value (e.g. `{"InstructionError":[0,"Custom"]}`).
    pub err: Option<JsonValue>,
    pub logs: Vec<String>,
    pub units_consumed: u64,
    /// `(program_id_base58, data)` when the program set return data.
    pub return_data: Option<(String, Vec<u8>)>,
}

/// Execution hook for `simulateTransaction`. The service model never
/// executes; a coordinator wires its real executor here.
pub trait Simulator {
    fn simulate(&mut self, tx: &ValidatedTx, snapshot: &ChainSnapshot) -> SimulationResult;
}

/// Default simulator: honestly unavailable. Never fabricates success.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableSimulator;

impl Simulator for UnavailableSimulator {
    fn simulate(&mut self, _tx: &ValidatedTx, _snapshot: &ChainSnapshot) -> SimulationResult {
        SimulationResult {
            err: Some(JsonValue::Object(vec![(
                "SimulationUnavailable".to_string(),
                JsonValue::string(
                    "no executor wired into this RPC service model; \
                     transaction was validated structurally only",
                ),
            )])),
            logs: Vec::new(),
            units_consumed: 0,
            return_data: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Configuration and metrics.
// ---------------------------------------------------------------------------

/// Service bounds. All fields are validated against hard caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcConfig {
    pub max_request_bytes: usize,
    pub max_batch: usize,
    pub max_subscriptions: usize,
    pub max_subscriptions_per_client: usize,
    pub tx_queue_capacity: usize,
    /// Method-cost budget per payload (simulate=16,
    /// send=4, other=1); bounds batch amplification.
    pub max_cost_per_payload: usize,
}

impl Default for RpcConfig {
    fn default() -> Self {
        RpcConfig {
            max_request_bytes: 64 * 1_024,
            max_batch: 16,
            max_subscriptions: 1_024,
            max_subscriptions_per_client: 64,
            tx_queue_capacity: 4_096,
            max_cost_per_payload: 32,
        }
    }
}

/// Invalid [`RpcConfig`] (or queue capacity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcConfigError(pub &'static str);

impl fmt::Display for RpcConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid RPC configuration: {}", self.0)
    }
}

impl std::error::Error for RpcConfigError {}

impl RpcConfig {
    pub fn validate(&self) -> Result<(), RpcConfigError> {
        if self.max_request_bytes == 0 || self.max_request_bytes > HARD_MAX_REQUEST_BYTES {
            return Err(RpcConfigError("max_request_bytes out of bounds"));
        }
        if self.max_batch == 0 || self.max_batch > HARD_MAX_BATCH {
            return Err(RpcConfigError("max_batch out of bounds"));
        }
        if self.max_subscriptions == 0 || self.max_subscriptions > HARD_MAX_SUBSCRIPTIONS {
            return Err(RpcConfigError("max_subscriptions out of bounds"));
        }
        if self.max_subscriptions_per_client == 0
            || self.max_subscriptions_per_client > self.max_subscriptions
        {
            return Err(RpcConfigError("max_subscriptions_per_client out of bounds"));
        }
        if self.tx_queue_capacity == 0 || self.tx_queue_capacity > HARD_MAX_TX_QUEUE {
            return Err(RpcConfigError("tx_queue_capacity out of bounds"));
        }
        if self.max_cost_per_payload == 0 || self.max_cost_per_payload > 1_024 {
            return Err(RpcConfigError("max_cost_per_payload out of bounds"));
        }
        Ok(())
    }
}

/// Saturating service counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RpcMetrics {
    pub requests: u64,
    pub batches: u64,
    pub parse_errors: u64,
    pub method_errors: u64,
    pub tx_queued: u64,
    pub tx_rejected: u64,
    pub simulations: u64,
    pub subscriptions_created: u64,
    pub subscriptions_removed: u64,
    pub notifications_built: u64,
    /// Requests denied by the auth policy (missing/invalid token,
    /// insufficient scope, or client-id/principal mismatch).
    pub auth_failures: u64,
    /// Requests denied by the per-client cost window.
    pub rate_limited: u64,
}

fn inc(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

// ---------------------------------------------------------------------------
// WebSocket subscription model.
// ---------------------------------------------------------------------------

/// What a subscription watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubscriptionKind {
    Slot,
    Account([u8; 32]),
    Signature([u8; 64]),
}

impl SubscriptionKind {
    pub fn method(&self) -> &'static str {
        match self {
            SubscriptionKind::Slot => "slotSubscribe",
            SubscriptionKind::Account(_) => "accountSubscribe",
            SubscriptionKind::Signature(_) => "signatureSubscribe",
        }
    }
}

/// One live subscription. Ids are monotonic per service instance and are
/// never reused, so a stale unsubscribe cannot kill a newer subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub id: u64,
    pub client_id: String,
    pub kind: SubscriptionKind,
    pub commitment: Commitment,
}

/// Caller-supplied account state for `accountNotification` payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSnapshot {
    pub lamports: u64,
    pub owner: [u8; 32],
    pub executable: bool,
    pub rent_epoch: u64,
    pub data: Vec<u8>,
}

/// Cap on account data embedded in one notification payload.
pub const MAX_NOTIFICATION_ACCOUNT_DATA: usize = 1_024 * 1_024;

/// Truncate to at most `max_bytes` without splitting a UTF-8
/// character (`String::truncate` panics off-boundary).
fn truncate_on_char_boundary(value: &mut String, max_bytes: usize) {
    if value.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
}

/// Bound a delegated simulator's output before relaying it: log
/// volume, return-data size, a real 32-byte program id, and a
/// shallow/small error value. Violations are internal errors; the
/// model never emits an unbounded or malformed result envelope.
/// Iterative bounds check for a caller-supplied JSON value that is
/// about to be relayed (simulation/signature-notification errors):
/// node count, depth, string/key size, duplicate keys, and number
/// literal validity. No recursion on caller data.
fn json_value_within_bounds(value: &JsonValue) -> bool {
    let mut stack: Vec<(&JsonValue, usize)> = vec![(value, 0)];
    let mut nodes = 0usize;
    while let Some((value, depth)) = stack.pop() {
        nodes += 1;
        if nodes > 256 || depth > 16 {
            return false;
        }
        match value {
            JsonValue::Array(items) => {
                stack.extend(items.iter().map(|item| (item, depth + 1)));
            }
            JsonValue::Object(pairs) => {
                for (i, (key, _)) in pairs.iter().enumerate() {
                    if key.len() > 256 || pairs[..i].iter().any(|(k, _)| k == key) {
                        return false;
                    }
                }
                stack.extend(pairs.iter().map(|(_, v)| (v, depth + 1)));
            }
            JsonValue::String(text) if text.len() > MAX_SIMULATION_LOG_LINE_BYTES => {
                return false;
            }
            JsonValue::Number(raw) if !is_valid_json_number(raw) => return false,
            _ => {}
        }
    }
    true
}

fn validate_simulation_result(result: &SimulationResult) -> Result<(), RpcError> {
    let internal = |msg: &str| RpcError::new(ERR_INTERNAL, msg.to_string());
    if result.logs.len() > MAX_SIMULATION_LOG_LINES
        || result
            .logs
            .iter()
            .any(|line| line.len() > MAX_SIMULATION_LOG_LINE_BYTES)
    {
        return Err(internal("simulator returned out-of-bounds logs"));
    }
    if let Some((program_id, data)) = &result.return_data {
        if data.len() > MAX_SIMULATION_RETURN_DATA_BYTES {
            return Err(internal("simulator returned oversized return data"));
        }
        match base58_decode(program_id, 32) {
            // Canonical encoding only: a non-canonical spelling
            // (e.g. padded with leading `1`s) decodes to the
            // same 32 bytes but is not the program id clients
            // would compute, so relaying it verbatim would
            // emit an aliased identifier.
            Some(bytes) if bytes.len() == 32 && base58_encode(&bytes) == *program_id => {}
            _ => return Err(internal("simulator returned an invalid program id")),
        }
    }
    if let Some(err) = &result.err
        && !json_value_within_bounds(err)
    {
        return Err(internal("simulator returned an out-of-bounds error value"));
    }
    if result.units_consumed > MAX_SIMULATION_UNITS_CONSUMED {
        return Err(internal(
            "simulator returned unitsConsumed above the compute-unit ceiling",
        ));
    }
    Ok(())
}

/// `-32016` with Solana-shaped `data: {"contextSlot": <current>}`.
fn min_context_slot_error(min: u64, current: u64) -> RpcError {
    RpcError::new(
        ERR_MIN_CONTEXT_SLOT,
        format!("minimum context slot {min} not reached (current {current})"),
    )
    .with_data(JsonValue::Object(vec![(
        "contextSlot".to_string(),
        JsonValue::number_u64(current),
    )]))
}

// ---------------------------------------------------------------------------
// Authentication, authorization scopes, and per-client rate limiting.
// ---------------------------------------------------------------------------

/// A client id the transport may claim: 1..=128 printable,
/// non-space ASCII bytes. Control/whitespace bytes are log- and
/// header-injection shapes and are refused everywhere an id is
/// accepted, so an id can never alias the anonymous rate bucket.
pub fn is_valid_client_id(client_id: &str) -> bool {
    !client_id.is_empty()
        && client_id.len() <= 128
        && client_id.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// One authorization scope. Method mapping: chain reads and
/// `getMinimumBalanceForRentExemption` need `Read`,
/// `sendTransaction` needs `Send`, `simulateTransaction` needs
/// `Simulate`, subscribe/unsubscribe need `Subscribe`. Unknown or
/// unsupported methods need no scope and are refused as before
/// (but still require authentication when a policy is set, so the
/// method registry is not probed anonymously).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcScope {
    Read,
    Send,
    Simulate,
    Subscribe,
}

impl RpcScope {
    fn bit(self) -> u8 {
        match self {
            RpcScope::Read => 1,
            RpcScope::Send => 2,
            RpcScope::Simulate => 4,
            RpcScope::Subscribe => 8,
        }
    }

    /// Scope a method requires, if it is a supported method.
    pub fn required_for(method: &str) -> Option<RpcScope> {
        match method {
            "getHealth"
            | "getVersion"
            | "getSlot"
            | "getBlockHeight"
            | "getLatestBlockhash"
            | "getMinimumBalanceForRentExemption" => Some(RpcScope::Read),
            "sendTransaction" => Some(RpcScope::Send),
            "simulateTransaction" => Some(RpcScope::Simulate),
            "slotSubscribe"
            | "accountSubscribe"
            | "signatureSubscribe"
            | "slotUnsubscribe"
            | "accountUnsubscribe"
            | "signatureUnsubscribe" => Some(RpcScope::Subscribe),
            _ => None,
        }
    }
}

/// A set of [`RpcScope`]s granted to one principal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RpcScopes(u8);

impl RpcScopes {
    pub const NONE: RpcScopes = RpcScopes(0);
    pub const READ: RpcScopes = RpcScopes(1);
    pub const SEND: RpcScopes = RpcScopes(2);
    pub const SIMULATE: RpcScopes = RpcScopes(4);
    pub const SUBSCRIBE: RpcScopes = RpcScopes(8);
    pub const ALL: RpcScopes = RpcScopes(1 | 2 | 4 | 8);

    pub fn contains(&self, scope: RpcScope) -> bool {
        self.0 & scope.bit() != 0
    }

    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }
}

impl std::ops::BitOr for RpcScopes {
    type Output = RpcScopes;
    fn bitor(self, rhs: RpcScopes) -> RpcScopes {
        RpcScopes(self.0 | rhs.0)
    }
}

/// An authenticated identity: the client id its subscriptions and
/// rate budget belong to, plus its scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcPrincipal {
    client_id: String,
    scopes: RpcScopes,
}

impl RpcPrincipal {
    /// `None` for an invalid client id or empty scopes (a principal
    /// that may do nothing is a configuration error, not a grant).
    pub fn new(client_id: impl Into<String>, scopes: RpcScopes) -> Option<Self> {
        let client_id = client_id.into();
        if !is_valid_client_id(&client_id) || scopes.is_empty() {
            return None;
        }
        Some(RpcPrincipal { client_id, scopes })
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn scopes(&self) -> RpcScopes {
        self.scopes
    }
}

/// Constant-time byte equality for token comparison (length
/// difference is folded in; the loop always covers the longer
/// input so a prefix match is not a timing oracle).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u32;
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0) as u32;
        let y = b.get(i).copied().unwrap_or(0) as u32;
        diff |= x ^ y;
    }
    diff == 0
}

/// Bearer-token authentication policy: token -> principal. Tokens
/// are secrets supplied by the coordinator and presented by the
/// transport out of band; they are never accepted inside JSON
/// params, never echoed, and `Debug` is redacted. One client may
/// hold several tokens (rotation); one token maps to exactly one
/// principal. This is a model: a real transport must terminate TLS
/// (or equivalent) before a token is presented, and token storage
/// at rest is the coordinator's responsibility.
#[derive(Clone, Default)]
pub struct RpcAuthPolicy {
    entries: Vec<(String, RpcPrincipal)>,
}

impl fmt::Debug for RpcAuthPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RpcAuthPolicy {{ tokens: {} (redacted) }}",
            self.entries.len()
        )
    }
}

impl RpcAuthPolicy {
    pub fn new() -> Self {
        RpcAuthPolicy {
            entries: Vec::new(),
        }
    }

    pub fn token_count(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add a token. Rejects out-of-bounds/non-printable tokens,
    /// duplicate tokens, and policies past
    /// [`HARD_MAX_AUTH_TOKENS`].
    pub fn add_token(
        &mut self,
        token: &str,
        principal: RpcPrincipal,
    ) -> Result<(), RpcConfigError> {
        if token.len() < MIN_AUTH_TOKEN_BYTES
            || token.len() > MAX_AUTH_TOKEN_BYTES
            || !token.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(RpcConfigError("auth token out of bounds"));
        }
        if self.entries.len() >= HARD_MAX_AUTH_TOKENS {
            return Err(RpcConfigError("too many auth tokens"));
        }
        if self
            .entries
            .iter()
            .any(|(existing, _)| constant_time_eq(existing.as_bytes(), token.as_bytes()))
        {
            return Err(RpcConfigError("duplicate auth token"));
        }
        self.entries.push((token.to_string(), principal));
        Ok(())
    }

    /// Resolve a presented token to its principal. Every entry is
    /// compared (no early exit on a match), and an out-of-bounds
    /// token resolves to `None` without comparison.
    pub fn authenticate(&self, token: Option<&str>) -> Option<RpcPrincipal> {
        let token = token?;
        if token.len() < MIN_AUTH_TOKEN_BYTES || token.len() > MAX_AUTH_TOKEN_BYTES {
            return None;
        }
        let mut matched: Option<RpcPrincipal> = None;
        for (existing, principal) in &self.entries {
            if constant_time_eq(existing.as_bytes(), token.as_bytes()) {
                matched = Some(principal.clone());
            }
        }
        matched
    }

    /// Revoke one token (rotation/compromise response). Returns
    /// the principal it belonged to, or `None` if the token was
    /// not present (including out-of-bounds shapes, which are
    /// never compared). Every entry is compared before removal
    /// so revocation is not a token-existence timing oracle
    /// beyond the boolean the caller already receives.
    pub fn remove_token(&mut self, token: &str) -> Option<RpcPrincipal> {
        if token.len() < MIN_AUTH_TOKEN_BYTES || token.len() > MAX_AUTH_TOKEN_BYTES {
            return None;
        }
        let mut matched: Option<usize> = None;
        for (index, (existing, _)) in self.entries.iter().enumerate() {
            if constant_time_eq(existing.as_bytes(), token.as_bytes()) {
                matched = Some(index);
            }
        }
        matched.map(|index| self.entries.remove(index).1)
    }

    /// Revoke every token belonging to `client_id`. Returns how
    /// many tokens were removed.
    pub fn remove_principal(&mut self, client_id: &str) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|(_, principal)| principal.client_id() != client_id);
        before - self.entries.len()
    }
}

/// Per-client method-cost budget for one caller-driven window
/// (simulate=16, send=4, other=1, as in the per-payload budget).
/// Malformed payloads (oversize, unparseable, invalid envelope,
/// bad batch shape, invalid WS client id) cost 1 each, and an
/// exhausted bucket is refused before parsing, so the window
/// bounds garbage floods as well as well-formed traffic.
/// The module reads no clock: the coordinator calls
/// [`RpcService::advance_rate_window`] on its own schedule (e.g.
/// once per second), which clears every client's spent cost.
/// Without this, the per-payload budget alone lets one client
/// repeat payloads without limit and fill the tx queue or burn
/// simulation capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcRateLimit {
    max_cost_per_window: usize,
    max_tracked_clients: usize,
}

impl RpcRateLimit {
    pub fn new(
        max_cost_per_window: usize,
        max_tracked_clients: usize,
    ) -> Result<Self, RpcConfigError> {
        if max_cost_per_window == 0 || max_cost_per_window > 1_000_000 {
            return Err(RpcConfigError("max_cost_per_window out of bounds"));
        }
        if max_tracked_clients == 0 || max_tracked_clients > HARD_MAX_RATE_TRACKED_CLIENTS {
            return Err(RpcConfigError("max_tracked_clients out of bounds"));
        }
        Ok(RpcRateLimit {
            max_cost_per_window,
            max_tracked_clients,
        })
    }

    pub fn max_cost_per_window(&self) -> usize {
        self.max_cost_per_window
    }

    pub fn max_tracked_clients(&self) -> usize {
        self.max_tracked_clients
    }
}

// ---------------------------------------------------------------------------
// The service.
// ---------------------------------------------------------------------------

/// JSON-RPC + subscription service model over a caller-supplied
/// snapshot, transaction sink, and simulator.
pub struct RpcService<S: TxSink = BoundedTxQueue, Sim: Simulator = UnavailableSimulator> {
    snapshot: ChainSnapshot,
    config: RpcConfig,
    sink: S,
    simulator: Sim,
    subscriptions: BTreeMap<u64, Subscription>,
    /// Indexes kept exact with `subscriptions` on every insert
    /// and removal path, so subscribe dedup, per-client caps,
    /// disconnect, and notification fan-out are O(log n) /
    /// O(matches) instead of scans of every live subscription
    /// (8,192 subscriptions made subscribe churn and each
    /// account/signature event quadratic in live state).
    subscriptions_by_client: BTreeMap<String, BTreeSet<u64>>,
    subscriptions_by_kind: BTreeMap<SubscriptionKind, BTreeSet<u64>>,
    subscription_index: BTreeMap<(String, SubscriptionKind, Commitment), u64>,
    next_subscription_id: u64,
    metrics: RpcMetrics,
    payload_cost_used: usize,
    auth_policy: Option<RpcAuthPolicy>,
    rate_limit: Option<RpcRateLimit>,
    /// Spent method cost per client in the current rate window.
    client_cost: BTreeMap<String, usize>,
}

impl RpcService<BoundedTxQueue, UnavailableSimulator> {
    pub fn new(snapshot: ChainSnapshot, config: RpcConfig) -> Result<Self, RpcConfigError> {
        config.validate()?;
        let sink = BoundedTxQueue::new(config.tx_queue_capacity)?;
        Ok(RpcService::with_sink(
            snapshot,
            config,
            sink,
            UnavailableSimulator,
        ))
    }
}

impl<S: TxSink, Sim: Simulator> RpcService<S, Sim> {
    pub fn with_sink(
        mut snapshot: ChainSnapshot,
        mut config: RpcConfig,
        sink: S,
        simulator: Sim,
    ) -> Self {
        // Every constructor enforces hard caps (clamped,
        // since this constructor is infallible) and bounds
        // snapshot strings echoed verbatim.
        config.max_request_bytes = config.max_request_bytes.clamp(1, HARD_MAX_REQUEST_BYTES);
        config.max_batch = config.max_batch.clamp(1, HARD_MAX_BATCH);
        config.max_subscriptions = config.max_subscriptions.clamp(1, HARD_MAX_SUBSCRIPTIONS);
        config.max_subscriptions_per_client = config
            .max_subscriptions_per_client
            .clamp(1, config.max_subscriptions);
        config.tx_queue_capacity = config.tx_queue_capacity.clamp(1, HARD_MAX_TX_QUEUE);
        config.max_cost_per_payload = config.max_cost_per_payload.clamp(1, 1_024);
        truncate_on_char_boundary(&mut snapshot.core_version, 128);
        if let Some(detail) = &mut snapshot.health_detail {
            truncate_on_char_boundary(detail, 512);
        }
        RpcService {
            snapshot,
            config,
            sink,
            simulator,
            subscriptions: BTreeMap::new(),
            subscriptions_by_client: BTreeMap::new(),
            subscriptions_by_kind: BTreeMap::new(),
            subscription_index: BTreeMap::new(),
            next_subscription_id: 1,
            metrics: RpcMetrics::default(),
            payload_cost_used: 0,
            auth_policy: None,
            rate_limit: None,
            client_cost: BTreeMap::new(),
        }
    }

    pub fn set_snapshot(&mut self, mut snapshot: ChainSnapshot) {
        truncate_on_char_boundary(&mut snapshot.core_version, 128);
        if let Some(detail) = &mut snapshot.health_detail {
            truncate_on_char_boundary(detail, 512);
        }
        self.snapshot = snapshot;
    }

    pub fn snapshot(&self) -> &ChainSnapshot {
        &self.snapshot
    }

    pub fn sink(&self) -> &S {
        &self.sink
    }

    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.sink
    }

    pub fn metrics(&self) -> RpcMetrics {
        self.metrics
    }

    /// Install (or, with `None`, explicitly remove) the bearer-token
    /// auth policy. Once a policy is set, the plain
    /// [`RpcService::handle_str`] / [`RpcService::handle_ws_str`]
    /// entry points carry no credential and every request through
    /// them is denied; use the `*_authenticated` entry points. An
    /// empty policy is rejected (it would deny everything) and
    /// leaves the previous policy unchanged.
    ///
    /// Installing or removing a policy drops every existing
    /// subscription: subscriptions were authorized under the old
    /// policy's scopes (or under no policy at all), and scope is
    /// checked at subscribe time, so keeping them would let a
    /// downgraded or de-authenticated principal keep receiving
    /// notifications it may no longer subscribe to. Clients
    /// re-subscribe under the new policy.
    pub fn set_auth_policy(&mut self, policy: Option<RpcAuthPolicy>) -> Result<(), RpcConfigError> {
        if let Some(policy) = &policy
            && policy.is_empty()
        {
            return Err(RpcConfigError("auth policy has no tokens"));
        }
        self.auth_policy = policy;
        let dropped = self.clear_subscriptions();
        self.metrics.subscriptions_removed = self
            .metrics
            .subscriptions_removed
            .saturating_add(dropped as u64);
        Ok(())
    }

    /// Revoke one bearer token and drop that principal's
    /// subscriptions (subscriptions are keyed by client id, not
    /// by token, so a remaining rotated token must re-subscribe
    /// rather than inherit the revoked token's watches). Returns
    /// whether the token was present. Revoking the last token
    /// leaves an empty policy installed: the service stays
    /// fail-closed (every authenticated request denied) instead
    /// of silently reopening as public.
    pub fn revoke_token(&mut self, token: &str) -> bool {
        let Some(policy) = &mut self.auth_policy else {
            return false;
        };
        match policy.remove_token(token) {
            Some(principal) => {
                self.disconnect_client(principal.client_id());
                true
            }
            None => false,
        }
    }

    /// Revoke every token for `client_id` and drop its
    /// subscriptions. Returns how many tokens were removed.
    /// As with [`RpcService::revoke_token`], an emptied policy
    /// stays installed and fail-closed.
    pub fn revoke_principal(&mut self, client_id: &str) -> usize {
        let Some(policy) = &mut self.auth_policy else {
            return 0;
        };
        let removed = policy.remove_principal(client_id);
        if removed > 0 {
            self.disconnect_client(client_id);
        }
        removed
    }

    pub fn auth_required(&self) -> bool {
        self.auth_policy.is_some()
    }

    /// Install (or remove) the per-client cost window. Changing it
    /// resets the current window.
    pub fn set_rate_limit(&mut self, rate_limit: Option<RpcRateLimit>) {
        self.rate_limit = rate_limit;
        self.client_cost.clear();
    }

    pub fn rate_limit(&self) -> Option<RpcRateLimit> {
        self.rate_limit
    }

    /// Start a new rate-limit window: every client's spent cost is
    /// cleared. The coordinator calls this on its own schedule;
    /// disconnecting a client deliberately does not reset its
    /// budget, so reconnecting cannot evade the limit.
    pub fn advance_rate_window(&mut self) {
        self.client_cost.clear();
    }

    /// Distinct clients with spent cost in the current window.
    pub fn rate_tracked_clients(&self) -> usize {
        self.client_cost.len()
    }

    pub fn subscription_count(&self) -> usize {
        self.subscriptions.len()
    }

    pub fn subscriptions_for(&self, client_id: &str) -> usize {
        self.subscriptions_by_client
            .get(client_id)
            .map_or(0, BTreeSet::len)
    }

    /// Insert a subscription and its index entries together.
    fn insert_subscription(&mut self, subscription: Subscription) {
        self.subscriptions_by_client
            .entry(subscription.client_id.clone())
            .or_default()
            .insert(subscription.id);
        self.subscriptions_by_kind
            .entry(subscription.kind)
            .or_default()
            .insert(subscription.id);
        self.subscription_index.insert(
            (
                subscription.client_id.clone(),
                subscription.kind,
                subscription.commitment,
            ),
            subscription.id,
        );
        self.subscriptions.insert(subscription.id, subscription);
    }

    /// Remove one subscription and its index entries together.
    /// Every removal path goes through here (or
    /// `clear_subscriptions`) so the indexes cannot drift.
    fn remove_subscription(&mut self, subscription_id: u64) -> Option<Subscription> {
        let subscription = self.subscriptions.remove(&subscription_id)?;
        let client_empty = match self
            .subscriptions_by_client
            .get_mut(&subscription.client_id)
        {
            Some(ids) => {
                ids.remove(&subscription_id);
                ids.is_empty()
            }
            None => false,
        };
        if client_empty {
            self.subscriptions_by_client.remove(&subscription.client_id);
        }
        let kind_empty = match self.subscriptions_by_kind.get_mut(&subscription.kind) {
            Some(ids) => {
                ids.remove(&subscription_id);
                ids.is_empty()
            }
            None => false,
        };
        if kind_empty {
            self.subscriptions_by_kind.remove(&subscription.kind);
        }
        self.subscription_index.remove(&(
            subscription.client_id.clone(),
            subscription.kind,
            subscription.commitment,
        ));
        Some(subscription)
    }

    fn clear_subscriptions(&mut self) -> usize {
        let removed = self.subscriptions.len();
        self.subscriptions.clear();
        self.subscriptions_by_client.clear();
        self.subscriptions_by_kind.clear();
        self.subscription_index.clear();
        removed
    }

    /// Remove every subscription owned by a disconnected client.
    /// Returns how many were removed.
    pub fn disconnect_client(&mut self, client_id: &str) -> usize {
        let ids: Vec<u64> = self
            .subscriptions_by_client
            .get(client_id)
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default();
        let mut removed = 0usize;
        for id in ids {
            if self.remove_subscription(id).is_some() {
                removed += 1;
            }
        }
        self.metrics.subscriptions_removed = self
            .metrics
            .subscriptions_removed
            .saturating_add(removed as u64);
        removed
    }

    /// Charge `cost` to `rate_identity`'s window. `false` (and no
    /// charge) when the window or the tracked-client cap is full.
    /// With no rate limit configured this always succeeds.
    fn charge_rate(&mut self, rate_identity: &str, cost: usize) -> bool {
        let Some(limit) = self.rate_limit else {
            return true;
        };
        let allowed = match self.client_cost.get(rate_identity).copied() {
            Some(spent) => spent.saturating_add(cost) <= limit.max_cost_per_window,
            None => {
                self.client_cost.len() < limit.max_tracked_clients
                    && cost <= limit.max_cost_per_window
            }
        };
        if !allowed {
            return false;
        }
        *self
            .client_cost
            .entry(rate_identity.to_string())
            .or_insert(0) += cost;
        true
    }

    /// Whether no further request from `rate_identity` can fit the
    /// window (minimum method cost is 1), so the payload can be
    /// refused before paying to parse it. An untracked identity
    /// past the tracked-client cap is likewise refused up front.
    fn rate_exhausted(&self, rate_identity: &str) -> bool {
        let Some(limit) = self.rate_limit else {
            return false;
        };
        match self.client_cost.get(rate_identity) {
            Some(spent) => *spent >= limit.max_cost_per_window,
            None => self.client_cost.len() >= limit.max_tracked_clients,
        }
    }

    fn rate_limited_response(&mut self, id: JsonValue) -> RpcResponse {
        inc(&mut self.metrics.rate_limited);
        inc(&mut self.metrics.method_errors);
        RpcResponse::err(
            id,
            RpcError::new(ERR_SERVER, "rate limit exceeded for this client").with_data(
                JsonValue::Object(vec![(
                    "reason".to_string(),
                    JsonValue::string("rate_limited"),
                )]),
            ),
        )
    }

    /// Handle one HTTP-style payload: a single request object or a
    /// bounded batch array. Always returns a JSON string to send back.
    /// Subscription methods are refused here (WebSocket only, as in
    /// Solana); use [`RpcService::handle_ws_str`]. This entry point
    /// carries no credential: if an auth policy is set, every
    /// request through it is denied as unauthenticated.
    pub fn handle_str(&mut self, payload: &str) -> String {
        self.handle_http(payload, None, false)
    }

    /// [`RpcService::handle_str`] with a bearer token presented by
    /// the transport (never inside the JSON payload). Fail-closed:
    /// with no auth policy configured this denies everything rather
    /// than silently serving publicly, because the caller clearly
    /// expected authentication to be enforced.
    pub fn handle_str_authenticated(&mut self, token: Option<&str>, payload: &str) -> String {
        // An oversize payload is refused on length alone; do not
        // pay the constant-time token scan for it first, or an
        // unauthenticated flood of oversize payloads burns auth
        // CPU that no rate window ever sees. It is charged to the
        // anonymous bucket inside `handle_http`.
        if payload.len() > self.config.max_request_bytes {
            return self.handle_http(payload, None, true);
        }
        let principal = self
            .auth_policy
            .as_ref()
            .and_then(|policy| policy.authenticate(token));
        self.handle_http(payload, principal, true)
    }

    fn handle_http(
        &mut self,
        payload: &str,
        principal: Option<RpcPrincipal>,
        force_auth: bool,
    ) -> String {
        self.payload_cost_used = 0;
        let auth_required = force_auth || self.auth_policy.is_some();
        // Anonymous HTTP callers share one rate bucket; the sentinel
        // contains a NUL byte, which no valid client id can contain.
        let rate_identity = principal
            .as_ref()
            .map(|p| p.client_id().to_string())
            .unwrap_or_else(|| "\0anonymous".to_string());
        // Malformed traffic is rate-charged too (below): without
        // that, a flood of unparseable/oversize payloads or invalid
        // envelopes never reached the charge in `dispatch_value`
        // and the window bounded only well-behaved clients. Once
        // the bucket is exhausted, refuse before parsing at all.
        if self.rate_exhausted(&rate_identity) {
            return self.rate_limited_response(JsonValue::Null).to_json_string();
        }
        if payload.len() > self.config.max_request_bytes {
            self.charge_rate(&rate_identity, 1);
            inc(&mut self.metrics.parse_errors);
            return RpcResponse::err(
                JsonValue::Null,
                RpcError::new(ERR_INVALID_REQUEST, "request exceeds configured byte cap"),
            )
            .to_json_string();
        }
        let value = match JsonValue::parse(payload) {
            Ok(v) => v,
            Err(e) => {
                self.charge_rate(&rate_identity, 1);
                inc(&mut self.metrics.parse_errors);
                return RpcResponse::err(
                    JsonValue::Null,
                    RpcError::new(ERR_PARSE, format!("parse error: {e}")),
                )
                .to_json_string();
            }
        };
        match &value {
            JsonValue::Array(items) => {
                if items.is_empty() {
                    self.charge_rate(&rate_identity, 1);
                    inc(&mut self.metrics.parse_errors);
                    return RpcResponse::err(
                        JsonValue::Null,
                        RpcError::new(ERR_INVALID_REQUEST, "batch must not be empty"),
                    )
                    .to_json_string();
                }
                if items.len() > self.config.max_batch {
                    self.charge_rate(&rate_identity, 1);
                    inc(&mut self.metrics.parse_errors);
                    return RpcResponse::err(
                        JsonValue::Null,
                        RpcError::new(ERR_INVALID_REQUEST, "batch exceeds configured cap"),
                    )
                    .to_json_string();
                }
                inc(&mut self.metrics.batches);
                let responses: Vec<JsonValue> = items
                    .iter()
                    .map(|item| {
                        self.dispatch_value(item, None, &principal, auth_required, &rate_identity)
                            .to_json()
                    })
                    .collect();
                JsonValue::Array(responses).to_json_string()
            }
            _ => self
                .dispatch_value(&value, None, &principal, auth_required, &rate_identity)
                .to_json_string(),
        }
    }

    /// Handle one WebSocket-style message for `client_id`: subscription
    /// methods plus the regular read/send/simulate methods. Batches are
    /// not accepted over this model transport. `client_id` here is a
    /// transport claim: with an auth policy set this entry point is
    /// denied, and [`RpcService::handle_ws_str_authenticated`] binds
    /// the claim to the token's principal.
    pub fn handle_ws_str(&mut self, client_id: &str, payload: &str) -> String {
        self.handle_ws(client_id, payload, None, false)
    }

    /// [`RpcService::handle_ws_str`] with a bearer token. The
    /// token's principal must own `client_id`; a mismatch is denied
    /// and charged to the anonymous rate bucket, never to the
    /// claimed client's budget or subscriptions.
    pub fn handle_ws_str_authenticated(
        &mut self,
        client_id: &str,
        token: Option<&str>,
        payload: &str,
    ) -> String {
        // As in `handle_str_authenticated`: refuse an invalid
        // client id / oversize payload before the token scan.
        if !is_valid_client_id(client_id) || payload.len() > self.config.max_request_bytes {
            return self.handle_ws(client_id, payload, None, true);
        }
        let principal = self
            .auth_policy
            .as_ref()
            .and_then(|policy| policy.authenticate(token));
        self.handle_ws(client_id, payload, principal, true)
    }

    fn handle_ws(
        &mut self,
        client_id: &str,
        payload: &str,
        principal: Option<RpcPrincipal>,
        force_auth: bool,
    ) -> String {
        self.payload_cost_used = 0;
        let auth_required = force_auth || self.auth_policy.is_some();
        // Only a principal that owns the claimed client id counts;
        // anything else is unauthenticated for this connection.
        let bound = principal.filter(|p| p.client_id() == client_id);
        let rate_identity = if is_valid_client_id(client_id) && (bound.is_some() || !auth_required)
        {
            client_id.to_string()
        } else {
            "\0anonymous".to_string()
        };
        if self.rate_exhausted(&rate_identity) {
            return self.rate_limited_response(JsonValue::Null).to_json_string();
        }
        if !is_valid_client_id(client_id) {
            self.charge_rate(&rate_identity, 1);
            inc(&mut self.metrics.parse_errors);
            return RpcResponse::err(
                JsonValue::Null,
                RpcError::new(ERR_INVALID_REQUEST, "invalid client id"),
            )
            .to_json_string();
        }
        if payload.len() > self.config.max_request_bytes {
            self.charge_rate(&rate_identity, 1);
            inc(&mut self.metrics.parse_errors);
            return RpcResponse::err(
                JsonValue::Null,
                RpcError::new(ERR_INVALID_REQUEST, "request exceeds configured byte cap"),
            )
            .to_json_string();
        }
        let value = match JsonValue::parse(payload) {
            Ok(v) => v,
            Err(e) => {
                self.charge_rate(&rate_identity, 1);
                inc(&mut self.metrics.parse_errors);
                return RpcResponse::err(
                    JsonValue::Null,
                    RpcError::new(ERR_PARSE, format!("parse error: {e}")),
                )
                .to_json_string();
            }
        };
        if matches!(value, JsonValue::Array(_)) {
            self.charge_rate(&rate_identity, 1);
            inc(&mut self.metrics.parse_errors);
            return RpcResponse::err(
                JsonValue::Null,
                RpcError::new(
                    ERR_INVALID_REQUEST,
                    "batches are not accepted on the subscription transport",
                ),
            )
            .to_json_string();
        }
        self.dispatch_value(
            &value,
            Some(client_id),
            &bound,
            auth_required,
            &rate_identity,
        )
        .to_json_string()
    }

    fn dispatch_value(
        &mut self,
        value: &JsonValue,
        client: Option<&str>,
        principal: &Option<RpcPrincipal>,
        auth_required: bool,
        rate_identity: &str,
    ) -> RpcResponse {
        inc(&mut self.metrics.requests);
        let request = match parse_request(value) {
            Ok(r) => r,
            Err(response) => {
                // Invalid envelopes are charged like any other
                // request, so a batch of them cannot probe the
                // parser for free past the window.
                if !self.charge_rate(rate_identity, 1) {
                    return self.rate_limited_response(response.id.clone());
                }
                inc(&mut self.metrics.method_errors);
                return *response;
            }
        };
        let id = request.id.clone();
        let cost = match request.method.as_str() {
            "simulateTransaction" => 16,
            "sendTransaction" => 4,
            _ => 1,
        };
        // Cross-payload per-client cost window (when configured).
        // Charged before auth so credential probing is bounded too;
        // unauthenticated traffic charges the anonymous bucket, so
        // it cannot exhaust a named client's budget.
        if !self.charge_rate(rate_identity, cost) {
            return self.rate_limited_response(id);
        }
        // Authentication + scope authorization (when configured or
        // when the authenticated entry point was used). Missing and
        // invalid tokens are indistinguishable in the response.
        if auth_required {
            let denial = match principal {
                None => Some(("unauthorized", "authentication required")),
                Some(principal) => match RpcScope::required_for(&request.method) {
                    Some(scope) if !principal.scopes().contains(scope) => {
                        Some(("insufficient_scope", "insufficient scope for this method"))
                    }
                    _ => None,
                },
            };
            if let Some((reason, message)) = denial {
                inc(&mut self.metrics.auth_failures);
                inc(&mut self.metrics.method_errors);
                return RpcResponse::err(
                    id,
                    RpcError::new(ERR_SERVER, message).with_data(JsonValue::Object(vec![(
                        "reason".to_string(),
                        JsonValue::string(reason),
                    )])),
                );
            }
        }
        // Per-payload method-cost budget.
        if self.payload_cost_used.saturating_add(cost) > self.config.max_cost_per_payload {
            inc(&mut self.metrics.method_errors);
            return RpcResponse::err(
                id,
                RpcError::new(ERR_SERVER, "request cost budget exceeded for this payload"),
            );
        }
        self.payload_cost_used += cost;
        let outcome = self.dispatch(&request, client);
        match outcome {
            Ok(result) => RpcResponse::ok(id, result),
            Err(error) => {
                inc(&mut self.metrics.method_errors);
                RpcResponse::err(id, error)
            }
        }
    }

    fn dispatch(
        &mut self,
        request: &RpcRequest,
        client: Option<&str>,
    ) -> Result<JsonValue, RpcError> {
        match request.method.as_str() {
            "getHealth" => self.get_health(request),
            "getVersion" => self.get_version(request),
            "getSlot" => {
                let commitment = self.check_context(request, 0)?;
                self.require_populated_snapshot()?;
                Ok(JsonValue::number_u64(self.snapshot.slot_for(commitment)))
            }
            "getBlockHeight" => {
                let commitment = self.check_context(request, 0)?;
                self.require_populated_snapshot()?;
                Ok(JsonValue::number_u64(
                    self.snapshot.block_height_for(commitment),
                ))
            }
            "getLatestBlockhash" => self.get_latest_blockhash(request),
            "getMinimumBalanceForRentExemption" => {
                self.get_minimum_balance_for_rent_exemption(request)
            }
            "sendTransaction" => self.send_transaction(request),
            "simulateTransaction" => self.simulate_transaction(request),
            "slotSubscribe" | "accountSubscribe" | "signatureSubscribe" => match client {
                Some(client_id) => self.subscribe(request, client_id),
                None => Err(RpcError::new(
                    ERR_METHOD_NOT_FOUND,
                    "subscription methods require the WebSocket transport",
                )),
            },
            "slotUnsubscribe" | "accountUnsubscribe" | "signatureUnsubscribe" => match client {
                Some(client_id) => self.unsubscribe(request, client_id),
                None => Err(RpcError::new(
                    ERR_METHOD_NOT_FOUND,
                    "subscription methods require the WebSocket transport",
                )),
            },
            other if KNOWN_UNSUPPORTED_SOLANA_METHODS.contains(&other) => Err(RpcError::new(
                ERR_METHOD_NOT_FOUND,
                format!(
                    "method not supported by this service model: {other}                          (no verified data source is wired for it; refusing                          to fabricate a result)"
                ),
            )),
            other => Err(RpcError::new(
                ERR_METHOD_NOT_FOUND,
                format!("method not found: {}", echo_bounded(other)),
            )),
        }
    }

    // -- parameter helpers -------------------------------------------------

    fn params_array<'a>(&self, request: &'a RpcRequest) -> Result<&'a [JsonValue], RpcError> {
        match &request.params {
            JsonValue::Array(items) => Ok(items),
            JsonValue::Null => Ok(&[]),
            _ => Err(RpcError::new(
                ERR_INVALID_PARAMS,
                "params must be an array for this method",
            )),
        }
    }

    /// Validate an optional config object at `params[index]`: commitment
    /// spelling and `minContextSlot` against the snapshot.
    fn check_context(&self, request: &RpcRequest, index: usize) -> Result<Commitment, RpcError> {
        let params = self.params_array(request)?;
        if params.len() > index + 1 {
            return Err(RpcError::new(ERR_INVALID_PARAMS, "too many parameters"));
        }
        let Some(config) = params.get(index) else {
            return Ok(Commitment::Finalized);
        };
        let pairs = config.as_object().ok_or_else(|| {
            RpcError::new(ERR_INVALID_PARAMS, "config parameter must be an object")
        })?;
        let mut commitment = Commitment::Finalized;
        let mut min_context_slot: Option<u64> = None;
        for (key, value) in pairs {
            match key.as_str() {
                "commitment" => {
                    let raw = value.as_str().ok_or_else(|| {
                        RpcError::new(ERR_INVALID_PARAMS, "commitment must be a string")
                    })?;
                    commitment = Commitment::parse(raw).ok_or_else(|| {
                        RpcError::new(
                            ERR_INVALID_PARAMS,
                            format!("invalid commitment: {}", echo_bounded(raw)),
                        )
                    })?;
                }
                "minContextSlot" => {
                    min_context_slot = Some(value.as_u64().ok_or_else(|| {
                        RpcError::new(
                            ERR_INVALID_PARAMS,
                            "minContextSlot must be an unsigned integer",
                        )
                    })?);
                }
                other => {
                    return Err(RpcError::new(
                        ERR_INVALID_PARAMS,
                        format!("unsupported config field: {}", echo_bounded(other)),
                    ));
                }
            }
        }
        // Compare against the requested commitment's slot.
        if let Some(min) = min_context_slot {
            let current = self.snapshot.slot_for(commitment);
            if min > current {
                return Err(min_context_slot_error(min, current));
            }
        }
        Ok(commitment)
    }

    /// Chain-data methods refuse an unpopulated or inconsistent
    /// snapshot instead of answering with fabricated/clamped values.
    fn require_populated_snapshot(&self) -> Result<(), RpcError> {
        if let Err(reason) = self.snapshot.validate() {
            return Err(RpcError::new(
                ERR_SERVER,
                format!("chain snapshot is inconsistent ({reason}); refusing to answer from it"),
            ));
        }
        if self.snapshot.latest_blockhash == [0u8; 32] {
            return Err(RpcError::new(
                ERR_SERVER,
                "no chain snapshot supplied; refusing to report placeholder chain state",
            ));
        }
        Ok(())
    }

    fn context_json_for(&self, commitment: Commitment) -> JsonValue {
        JsonValue::Object(vec![(
            "slot".to_string(),
            JsonValue::number_u64(self.snapshot.slot_for(commitment)),
        )])
    }

    // -- read methods ------------------------------------------------------

    fn get_health(&self, request: &RpcRequest) -> Result<JsonValue, RpcError> {
        let params = self.params_array(request)?;
        if !params.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                "getHealth takes no parameters",
            ));
        }
        if self.snapshot.healthy
            && self.snapshot.is_populated()
            && !self.snapshot.core_version.trim().is_empty()
        {
            Ok(JsonValue::string("ok"))
        } else if self.snapshot.healthy {
            // A healthy flag over placeholder/inconsistent state is
            // not health; say so instead of reporting "ok".
            Err(RpcError::new(
                ERR_NODE_UNHEALTHY,
                "snapshot is unpopulated or inconsistent; node health is not established",
            ))
        } else {
            let detail = self
                .snapshot
                .health_detail
                .clone()
                .unwrap_or_else(|| "node is unhealthy".to_string());
            Err(RpcError::new(ERR_NODE_UNHEALTHY, detail))
        }
    }

    fn get_version(&self, request: &RpcRequest) -> Result<JsonValue, RpcError> {
        let params = self.params_array(request)?;
        if !params.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                "getVersion takes no parameters",
            ));
        }
        if self.snapshot.core_version.trim().is_empty() {
            return Err(RpcError::new(
                ERR_SERVER,
                "no core version supplied in the chain snapshot; refusing to invent one",
            ));
        }
        let mut pairs = vec![(
            "solana-core".to_string(),
            JsonValue::string(self.snapshot.core_version.clone()),
        )];
        if let Some(feature_set) = self.snapshot.feature_set {
            pairs.push((
                "feature-set".to_string(),
                JsonValue::number_u64(feature_set as u64),
            ));
        }
        Ok(JsonValue::Object(pairs))
    }

    fn get_latest_blockhash(&self, request: &RpcRequest) -> Result<JsonValue, RpcError> {
        let commitment = self.check_context(request, 0)?;
        self.require_populated_snapshot()?;
        Ok(JsonValue::Object(vec![
            ("context".to_string(), self.context_json_for(commitment)),
            (
                "value".to_string(),
                JsonValue::Object(vec![
                    (
                        "blockhash".to_string(),
                        JsonValue::string(base58_encode(&self.snapshot.latest_blockhash)),
                    ),
                    (
                        "lastValidBlockHeight".to_string(),
                        JsonValue::number_u64(self.snapshot.last_valid_block_height),
                    ),
                ]),
            ),
        ]))
    }

    fn get_minimum_balance_for_rent_exemption(
        &self,
        request: &RpcRequest,
    ) -> Result<JsonValue, RpcError> {
        let params = self.params_array(request)?;
        if params.len() > 2 {
            return Err(RpcError::new(ERR_INVALID_PARAMS, "too many parameters"));
        }
        let data_len = params.first().and_then(JsonValue::as_u64).ok_or_else(|| {
            RpcError::new(
                ERR_INVALID_PARAMS,
                "first parameter must be the account data length (unsigned integer)",
            )
        })?;
        // Optional config: commitment spelling is validated even
        // though the formula itself is commitment-independent.
        if let Some(config) = params.get(1) {
            let pairs = config.as_object().ok_or_else(|| {
                RpcError::new(ERR_INVALID_PARAMS, "config parameter must be an object")
            })?;
            for (key, value) in pairs {
                match key.as_str() {
                    "commitment" => {
                        let raw = value.as_str().ok_or_else(|| {
                            RpcError::new(ERR_INVALID_PARAMS, "commitment must be a string")
                        })?;
                        Commitment::parse(raw).ok_or_else(|| {
                            RpcError::new(
                                ERR_INVALID_PARAMS,
                                format!("invalid commitment: {}", echo_bounded(raw)),
                            )
                        })?;
                    }
                    other => {
                        return Err(RpcError::new(
                            ERR_INVALID_PARAMS,
                            format!("unsupported config field: {}", echo_bounded(other)),
                        ));
                    }
                }
            }
        }
        let lamports = minimum_balance_for_rent_exemption(data_len).ok_or_else(|| {
            RpcError::new(
                ERR_INVALID_PARAMS,
                format!("account data length exceeds the {MAX_ACCOUNT_DATA_LEN}-byte maximum"),
            )
        })?;
        Ok(JsonValue::number_u64(lamports))
    }

    // -- transaction methods ----------------------------------------------

    /// Decode + structurally validate the transaction parameter shared
    /// by send/simulate. Returns the validated tx, the raw config, and
    /// the effective commitment (`preflightCommitment` for send,
    /// `commitment` for simulate; finalized by default). Config
    /// fields belonging to the other method are rejected, never
    /// silently ignored.
    fn decode_tx_param(
        &self,
        request: &RpcRequest,
        for_send: bool,
    ) -> Result<(ValidatedTx, Vec<(String, JsonValue)>, Commitment), RpcError> {
        let params = self.params_array(request)?;
        let encoded = params.first().and_then(JsonValue::as_str).ok_or_else(|| {
            RpcError::new(
                ERR_INVALID_PARAMS,
                "first parameter must be the encoded transaction string",
            )
        })?;
        if encoded.len() > MAX_WIRE_TX_BYTES * 2 {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                "encoded transaction exceeds size cap",
            ));
        }
        let config: Vec<(String, JsonValue)> = match params.get(1) {
            None => Vec::new(),
            Some(value) => value
                .as_object()
                .map(|pairs| pairs.to_vec())
                .ok_or_else(|| {
                    RpcError::new(ERR_INVALID_PARAMS, "config parameter must be an object")
                })?,
        };
        if params.len() > 2 {
            return Err(RpcError::new(ERR_INVALID_PARAMS, "too many parameters"));
        }
        let mut encoding = TxEncoding::Base58; // Solana default.
        let mut skip_preflight = false;
        let mut max_retries = None;
        let mut commitment = Commitment::Finalized;
        let mut min_context_slot: Option<u64> = None;
        for (key, value) in &config {
            match key.as_str() {
                "encoding" => {
                    encoding = match value.as_str() {
                        Some("base58") => TxEncoding::Base58,
                        Some("base64") => TxEncoding::Base64,
                        _ => {
                            return Err(RpcError::new(
                                ERR_INVALID_PARAMS,
                                "encoding must be \"base58\" or \"base64\"",
                            ));
                        }
                    };
                }
                "skipPreflight" => {
                    if !for_send {
                        return Err(RpcError::new(
                            ERR_INVALID_PARAMS,
                            "skipPreflight is a sendTransaction-only field",
                        ));
                    }
                    skip_preflight = value.as_bool().ok_or_else(|| {
                        RpcError::new(ERR_INVALID_PARAMS, "skipPreflight must be a boolean")
                    })?;
                }
                "maxRetries" => {
                    if !for_send {
                        return Err(RpcError::new(
                            ERR_INVALID_PARAMS,
                            "maxRetries is a sendTransaction-only field",
                        ));
                    }
                    let retries = value.as_u64().ok_or_else(|| {
                        RpcError::new(ERR_INVALID_PARAMS, "maxRetries must be an unsigned integer")
                    })?;
                    if retries > 100 {
                        return Err(RpcError::new(
                            ERR_INVALID_PARAMS,
                            "maxRetries exceeds cap of 100",
                        ));
                    }
                    max_retries = Some(retries);
                }
                "preflightCommitment" => {
                    if !for_send {
                        return Err(RpcError::new(
                            ERR_INVALID_PARAMS,
                            "preflightCommitment is a sendTransaction-only field;                              simulateTransaction uses commitment",
                        ));
                    }
                    let raw = value.as_str().ok_or_else(|| {
                        RpcError::new(ERR_INVALID_PARAMS, "commitment must be a string")
                    })?;
                    commitment = Commitment::parse(raw).ok_or_else(|| {
                        RpcError::new(
                            ERR_INVALID_PARAMS,
                            format!("invalid commitment: {}", echo_bounded(raw)),
                        )
                    })?;
                }
                "commitment" => {
                    if for_send {
                        return Err(RpcError::new(
                            ERR_INVALID_PARAMS,
                            "commitment is not a sendTransaction field;                              use preflightCommitment",
                        ));
                    }
                    let raw = value.as_str().ok_or_else(|| {
                        RpcError::new(ERR_INVALID_PARAMS, "commitment must be a string")
                    })?;
                    commitment = Commitment::parse(raw).ok_or_else(|| {
                        RpcError::new(
                            ERR_INVALID_PARAMS,
                            format!("invalid commitment: {}", echo_bounded(raw)),
                        )
                    })?;
                }
                "minContextSlot" => {
                    min_context_slot = Some(value.as_u64().ok_or_else(|| {
                        RpcError::new(
                            ERR_INVALID_PARAMS,
                            "minContextSlot must be an unsigned integer",
                        )
                    })?);
                }
                // Simulate-only fields are rejected on send,
                // never silently ignored.
                "sigVerify" | "replaceRecentBlockhash" | "accounts" | "innerInstructions" => {
                    if for_send {
                        return Err(RpcError::new(
                            ERR_INVALID_PARAMS,
                            format!("{key} is a simulateTransaction-only field"),
                        ));
                    }
                }
                other => {
                    return Err(RpcError::new(
                        ERR_INVALID_PARAMS,
                        format!("unsupported config field: {}", echo_bounded(other)),
                    ));
                }
            }
        }
        // Compared against the effective commitment's slot, after
        // the whole config is read (field order must not matter).
        if let Some(min) = min_context_slot {
            let current = self.snapshot.slot_for(commitment);
            if min > current {
                return Err(min_context_slot_error(min, current));
            }
        }
        let wire = match encoding {
            TxEncoding::Base58 => base58_decode(encoded, MAX_WIRE_TX_BYTES),
            TxEncoding::Base64 => base64_decode(encoded, MAX_WIRE_TX_BYTES),
        }
        .ok_or_else(|| {
            RpcError::new(
                ERR_INVALID_PARAMS,
                "transaction string is not valid for its encoding or exceeds the packet limit",
            )
        })?;
        let signature = validate_wire_tx(&wire)
            .map_err(|e| RpcError::new(ERR_INVALID_PARAMS, format!("invalid transaction: {e}")))?;
        Ok((
            ValidatedTx {
                signature,
                wire,
                encoding,
                skip_preflight,
                max_retries,
            },
            config,
            commitment,
        ))
    }

    /// Validate and queue only. No network send, no signature
    /// verification, no preflight execution (see module docs).
    fn send_transaction(&mut self, request: &RpcRequest) -> Result<JsonValue, RpcError> {
        let (tx, _config, _commitment) = self.decode_tx_param(request, true)?;
        // Accepting (and returning a signature for) a transaction
        // while no verified chain state is supplied would imply a
        // node that does not exist yet in this model.
        self.require_populated_snapshot()?;
        let signature = base58_encode(&tx.signature);
        match self.sink.enqueue(tx) {
            Ok(_receipt) => {
                inc(&mut self.metrics.tx_queued);
                Ok(JsonValue::string(signature))
            }
            Err(e) => {
                inc(&mut self.metrics.tx_rejected);
                let (reason, retry_after_ms) = match e {
                    SinkError::Duplicate => ("duplicate", None),
                    SinkError::Full => ("queue_full", None),
                    SinkError::RateLimited { retry_after_ms } => ("rate_limited", retry_after_ms),
                    SinkError::Invalid => ("invalid", None),
                };
                let mut data = vec![("reason".to_string(), JsonValue::string(reason))];
                if let Some(ms) = retry_after_ms {
                    data.push(("retryAfterMs".to_string(), JsonValue::number_u64(ms)));
                }
                Err(RpcError::new(ERR_SERVER, format!("sendTransaction: {e}"))
                    .with_data(JsonValue::Object(data)))
            }
        }
    }

    fn simulate_transaction(&mut self, request: &RpcRequest) -> Result<JsonValue, RpcError> {
        let (tx, config, commitment) = self.decode_tx_param(request, false)?;
        for (key, value) in &config {
            match key.as_str() {
                "sigVerify" => {
                    // This model never verifies signatures, so
                    // sigVerify=true is refused explicitly instead of
                    // being accepted for shape compatibility and
                    // silently not performed.
                    match value.as_bool() {
                        Some(true) => {
                            return Err(RpcError::new(
                                ERR_INVALID_PARAMS,
                                "sigVerify=true is not supported by this service model: signatures are not verified here",
                            ));
                        }
                        Some(false) => {}
                        None => {
                            return Err(RpcError::new(
                                ERR_INVALID_PARAMS,
                                "sigVerify must be a boolean",
                            ));
                        }
                    }
                }
                "replaceRecentBlockhash" => {
                    if value.as_bool() == Some(true) {
                        return Err(RpcError::new(
                            ERR_INVALID_PARAMS,
                            "replaceRecentBlockhash is not supported by this service model",
                        ));
                    }
                    value.as_bool().ok_or_else(|| {
                        RpcError::new(
                            ERR_INVALID_PARAMS,
                            "replaceRecentBlockhash must be a boolean",
                        )
                    })?;
                }
                "accounts" => {
                    return Err(RpcError::new(
                        ERR_INVALID_PARAMS,
                        "accounts return config is not supported by this service model",
                    ));
                }
                "innerInstructions" => match value.as_bool() {
                    Some(true) => {
                        return Err(RpcError::new(
                            ERR_INVALID_PARAMS,
                            "innerInstructions=true is not supported by this service model",
                        ));
                    }
                    Some(false) => {}
                    None => {
                        return Err(RpcError::new(
                            ERR_INVALID_PARAMS,
                            "innerInstructions must be a boolean",
                        ));
                    }
                },
                _ => {}
            }
        }
        // Context slot in the result must come from real supplied
        // state, and the simulator must not run against a
        // placeholder snapshot.
        self.require_populated_snapshot()?;
        inc(&mut self.metrics.simulations);
        let snapshot = self.snapshot.clone();
        let result = self.simulator.simulate(&tx, &snapshot);
        validate_simulation_result(&result)?;
        let return_data = match &result.return_data {
            None => JsonValue::Null,
            Some((program_id, data)) => JsonValue::Object(vec![
                (
                    "programId".to_string(),
                    JsonValue::string(program_id.clone()),
                ),
                (
                    "data".to_string(),
                    JsonValue::Array(vec![
                        JsonValue::string(base64_encode(data)),
                        JsonValue::string("base64"),
                    ]),
                ),
            ]),
        };
        Ok(JsonValue::Object(vec![
            ("context".to_string(), self.context_json_for(commitment)),
            (
                "value".to_string(),
                JsonValue::Object(vec![
                    ("err".to_string(), result.err.unwrap_or(JsonValue::Null)),
                    (
                        "logs".to_string(),
                        JsonValue::Array(result.logs.into_iter().map(JsonValue::string).collect()),
                    ),
                    ("accounts".to_string(), JsonValue::Null),
                    (
                        "unitsConsumed".to_string(),
                        JsonValue::number_u64(result.units_consumed),
                    ),
                    ("returnData".to_string(), return_data),
                    ("innerInstructions".to_string(), JsonValue::Null),
                ]),
            ),
        ]))
    }

    // -- subscriptions -----------------------------------------------------

    fn subscribe(&mut self, request: &RpcRequest, client_id: &str) -> Result<JsonValue, RpcError> {
        let params = self.params_array(request)?;
        let (kind, commitment) = match request.method.as_str() {
            "slotSubscribe" => {
                if params.len() > 1 {
                    return Err(RpcError::new(
                        ERR_INVALID_PARAMS,
                        "slotSubscribe takes at most one config parameter",
                    ));
                }
                (SubscriptionKind::Slot, self.check_context(request, 0)?)
            }
            "accountSubscribe" => {
                let raw = params.first().and_then(JsonValue::as_str).ok_or_else(|| {
                    RpcError::new(
                        ERR_INVALID_PARAMS,
                        "accountSubscribe requires a base58 pubkey string",
                    )
                })?;
                let decoded = base58_decode(raw, 32).ok_or_else(|| {
                    RpcError::new(ERR_INVALID_PARAMS, "pubkey is not valid base58")
                })?;
                if decoded.len() != 32 {
                    return Err(RpcError::new(
                        ERR_INVALID_PARAMS,
                        "pubkey must decode to 32 bytes",
                    ));
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(&decoded);
                // Config at index 1 may also carry encoding; only
                // base64 notification data is modelled.
                if let Some(config) = params.get(1)
                    && let Some(encoding) = config.get("encoding")
                    && encoding.as_str() != Some("base64")
                {
                    return Err(RpcError::new(
                        ERR_INVALID_PARAMS,
                        "only base64 account encoding is modelled",
                    ));
                }
                let commitment = self.subscription_commitment(request, 1, &["encoding"])?;
                (SubscriptionKind::Account(key), commitment)
            }
            "signatureSubscribe" => {
                let raw = params.first().and_then(JsonValue::as_str).ok_or_else(|| {
                    RpcError::new(
                        ERR_INVALID_PARAMS,
                        "signatureSubscribe requires a base58 signature string",
                    )
                })?;
                let decoded = base58_decode(raw, 64).ok_or_else(|| {
                    RpcError::new(ERR_INVALID_PARAMS, "signature is not valid base58")
                })?;
                if decoded.len() != 64 {
                    return Err(RpcError::new(
                        ERR_INVALID_PARAMS,
                        "signature must decode to 64 bytes",
                    ));
                }
                if decoded.iter().all(|&b| b == 0) {
                    return Err(RpcError::new(
                        ERR_INVALID_PARAMS,
                        "signature must not be the all-zero placeholder",
                    ));
                }
                let mut sig = [0u8; 64];
                sig.copy_from_slice(&decoded);
                if let Some(config) = params.get(1)
                    && let Some(flag) = config.get("enableReceivedNotification")
                {
                    match flag.as_bool() {
                        // Received notifications are never built by
                        // this model; accepting `true` would promise
                        // a notification that cannot arrive.
                        Some(true) => {
                            return Err(RpcError::new(
                                ERR_INVALID_PARAMS,
                                "enableReceivedNotification=true is not supported                                  by this service model",
                            ));
                        }
                        Some(false) => {}
                        None => {
                            return Err(RpcError::new(
                                ERR_INVALID_PARAMS,
                                "enableReceivedNotification must be a boolean",
                            ));
                        }
                    }
                }
                let commitment =
                    self.subscription_commitment(request, 1, &["enableReceivedNotification"])?;
                (SubscriptionKind::Signature(sig), commitment)
            }
            _ => {
                return Err(RpcError::new(
                    ERR_METHOD_NOT_FOUND,
                    "not a subscribe method",
                ));
            }
        };

        // Idempotent per (client, kind, commitment):
        // re-subscribing returns the existing id instead of
        // leaking bounded slots. Index lookup, not a scan of
        // every live subscription per subscribe.
        if let Some(existing_id) =
            self.subscription_index
                .get(&(client_id.to_string(), kind, commitment))
        {
            return Ok(JsonValue::number_u64(*existing_id));
        }
        if self.subscriptions.len() >= self.config.max_subscriptions {
            return Err(RpcError::new(
                ERR_SERVER,
                "subscription limit reached for this node",
            ));
        }
        if self.subscriptions_for(client_id) >= self.config.max_subscriptions_per_client {
            return Err(RpcError::new(
                ERR_SERVER,
                "subscription limit reached for this client",
            ));
        }
        let id = self.next_subscription_id;
        self.next_subscription_id = self
            .next_subscription_id
            .checked_add(1)
            .ok_or_else(|| RpcError::new(ERR_INTERNAL, "subscription id space exhausted"))?;
        self.insert_subscription(Subscription {
            id,
            client_id: client_id.to_string(),
            kind,
            commitment,
        });
        inc(&mut self.metrics.subscriptions_created);
        Ok(JsonValue::number_u64(id))
    }

    /// Commitment from a subscribe config object, tolerating the named
    /// extra fields (validated by the caller) and rejecting the rest.
    fn subscription_commitment(
        &self,
        request: &RpcRequest,
        index: usize,
        extra_fields: &[&str],
    ) -> Result<Commitment, RpcError> {
        let params = self.params_array(request)?;
        if params.len() > index + 1 {
            return Err(RpcError::new(ERR_INVALID_PARAMS, "too many parameters"));
        }
        let Some(config) = params.get(index) else {
            return Ok(Commitment::Finalized);
        };
        let pairs = config.as_object().ok_or_else(|| {
            RpcError::new(ERR_INVALID_PARAMS, "config parameter must be an object")
        })?;
        let mut commitment = Commitment::Finalized;
        for (key, value) in pairs {
            if key == "commitment" {
                let raw = value.as_str().ok_or_else(|| {
                    RpcError::new(ERR_INVALID_PARAMS, "commitment must be a string")
                })?;
                commitment = Commitment::parse(raw).ok_or_else(|| {
                    RpcError::new(
                        ERR_INVALID_PARAMS,
                        format!("invalid commitment: {}", echo_bounded(raw)),
                    )
                })?;
            } else if !extra_fields.contains(&key.as_str()) {
                return Err(RpcError::new(
                    ERR_INVALID_PARAMS,
                    format!("unsupported config field: {}", echo_bounded(key)),
                ));
            }
        }
        Ok(commitment)
    }

    fn unsubscribe(
        &mut self,
        request: &RpcRequest,
        client_id: &str,
    ) -> Result<JsonValue, RpcError> {
        let params = self.params_array(request)?;
        let id = params.first().and_then(JsonValue::as_u64).ok_or_else(|| {
            RpcError::new(
                ERR_INVALID_PARAMS,
                "unsubscribe requires a numeric subscription id",
            )
        })?;
        if params.len() > 1 {
            return Err(RpcError::new(ERR_INVALID_PARAMS, "too many parameters"));
        }
        // Only the owning client can remove a subscription, and
        // only via its own method family; a foreign,
        // unknown, or wrong-family id is a plain `false`.
        let family_ok = |kind: SubscriptionKind| match request.method.as_str() {
            "slotUnsubscribe" => kind == SubscriptionKind::Slot,
            "accountUnsubscribe" => matches!(kind, SubscriptionKind::Account(_)),
            "signatureUnsubscribe" => matches!(kind, SubscriptionKind::Signature(_)),
            _ => false,
        };
        let owned = self
            .subscriptions
            .get(&id)
            .map(|s| s.client_id == client_id && family_ok(s.kind))
            .unwrap_or(false);
        if owned {
            self.remove_subscription(id);
            inc(&mut self.metrics.subscriptions_removed);
        }
        Ok(JsonValue::Bool(owned))
    }

    // -- notification payload builders ------------------------------------
    //
    // Each returns one JSON string per matching subscription, ready for
    // the caller's transport to deliver to that subscription's client.
    // Delivery itself is out of scope (no socket here).

    fn notification(&mut self, method: &str, subscription: u64, result: JsonValue) -> String {
        inc(&mut self.metrics.notifications_built);
        JsonValue::Object(vec![
            ("jsonrpc".to_string(), JsonValue::string("2.0")),
            ("method".to_string(), JsonValue::string(method)),
            (
                "params".to_string(),
                JsonValue::Object(vec![
                    ("result".to_string(), result),
                    (
                        "subscription".to_string(),
                        JsonValue::number_u64(subscription),
                    ),
                ]),
            ),
        ])
        .to_json_string()
    }

    /// `slotNotification` payloads for every slot subscription.
    pub fn slot_notifications(&mut self, slot: u64, parent: u64, root: u64) -> Vec<String> {
        self.slot_notifications_at(slot, parent, root)
            .into_iter()
            .map(|(_, payload)| payload)
            .collect()
    }

    /// Routable `(client_id, payload)` slot notifications.
    /// Internally inconsistent events (root past the slot, parent
    /// not before the slot) build nothing rather than relaying
    /// impossible chain shape to subscribers.
    pub fn slot_notifications_at(
        &mut self,
        slot: u64,
        parent: u64,
        root: u64,
    ) -> Vec<(String, String)> {
        if root > slot || (slot == 0 && parent != 0) || (slot > 0 && parent >= slot) {
            return Vec::new();
        }
        // Finalized subscribers only for rooted slots,
        // confirmed only at/below the confirmed slot.
        let confirmed = self.snapshot.slot_for(Commitment::Confirmed);
        let targets: Vec<(u64, String)> = self
            .subscriptions_by_kind
            .get(&SubscriptionKind::Slot)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.subscriptions.get(id))
                    .filter(|sub| match sub.commitment {
                        Commitment::Processed => true,
                        Commitment::Confirmed => slot <= confirmed.max(root),
                        Commitment::Finalized => slot <= root,
                    })
                    .map(|sub| (sub.id, sub.client_id.clone()))
                    .collect()
            })
            .unwrap_or_default();
        targets
            .into_iter()
            .map(|(id, client_id)| {
                let result = JsonValue::Object(vec![
                    ("slot".to_string(), JsonValue::number_u64(slot)),
                    ("parent".to_string(), JsonValue::number_u64(parent)),
                    ("root".to_string(), JsonValue::number_u64(root)),
                ]);
                let payload = self.notification("slotNotification", id, result);
                (client_id, payload)
            })
            .collect()
    }

    /// `accountNotification` payloads for subscriptions watching
    /// `account`. Oversized account data yields no payloads (bounded
    /// model; the caller must not embed unbounded data).
    pub fn account_notifications(
        &mut self,
        account: &[u8; 32],
        snapshot: &AccountSnapshot,
    ) -> Vec<String> {
        // Legacy wrapper: caller asserts finalized state.
        self.account_notifications_at(account, snapshot, Commitment::Finalized)
            .into_iter()
            .map(|(_, payload)| payload)
            .collect()
    }

    /// Commitment-filtered, routable
    /// `(client_id, payload)` pairs, one shared encoding, total
    /// payload byte budget.
    pub fn account_notifications_at(
        &mut self,
        account: &[u8; 32],
        snapshot: &AccountSnapshot,
        commitment: Commitment,
    ) -> Vec<(String, String)> {
        if snapshot.data.len() > MAX_NOTIFICATION_ACCOUNT_DATA || !self.snapshot.is_populated() {
            // Oversized data, or a context slot that would be a
            // fabricated placeholder: build nothing.
            return Vec::new();
        }
        let encoded = base64_encode(&snapshot.data);
        let owner = base58_encode(&snapshot.owner);
        let targets: Vec<(u64, String)> = self
            .subscriptions_by_kind
            .get(&SubscriptionKind::Account(*account))
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.subscriptions.get(id))
                    .filter(|sub| commitment.rank() >= sub.commitment.rank())
                    .map(|sub| (sub.id, sub.client_id.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let mut budget: usize = MAX_NOTIFICATION_TOTAL_BYTES;
        let mut out = Vec::new();
        for (id, client_id) in targets {
            if encoded.len() > budget {
                break;
            }
            budget -= encoded.len();
            let result = JsonValue::Object(vec![
                ("context".to_string(), self.context_json_for(commitment)),
                (
                    "value".to_string(),
                    JsonValue::Object(vec![
                        (
                            "data".to_string(),
                            JsonValue::Array(vec![
                                JsonValue::string(encoded.clone()),
                                JsonValue::string("base64"),
                            ]),
                        ),
                        (
                            "executable".to_string(),
                            JsonValue::Bool(snapshot.executable),
                        ),
                        (
                            "lamports".to_string(),
                            JsonValue::number_u64(snapshot.lamports),
                        ),
                        ("owner".to_string(), JsonValue::string(owner.clone())),
                        (
                            "rentEpoch".to_string(),
                            JsonValue::number_u64(snapshot.rent_epoch),
                        ),
                        (
                            "space".to_string(),
                            JsonValue::number_u64(snapshot.data.len() as u64),
                        ),
                    ]),
                ),
            ]);
            let payload = self.notification("accountNotification", id, result);
            out.push((client_id, payload));
        }
        out
    }

    /// `signatureNotification` payloads for subscriptions watching
    /// `signature`. `err = None` reports success at the subscription's
    /// commitment, as supplied by the caller's confirmation tracking.
    pub fn signature_notifications(
        &mut self,
        signature: &[u8; 64],
        err: Option<JsonValue>,
    ) -> Vec<String> {
        self.signature_notifications_at(signature, err, Commitment::Finalized)
            .into_iter()
            .map(|(_, payload)| payload)
            .collect()
    }

    /// Only subscriptions whose commitment is met;
    /// terminal notification removes the subscription. An
    /// out-of-bounds `err` value, an all-zero signature, or an
    /// unpopulated snapshot builds nothing and removes nothing
    /// (the subscription is not terminally consumed by a payload
    /// that was never honestly built). Fan-out is byte-budgeted;
    /// subscriptions past the budget stay live for a later call.
    pub fn signature_notifications_at(
        &mut self,
        signature: &[u8; 64],
        err: Option<JsonValue>,
        commitment: Commitment,
    ) -> Vec<(String, String)> {
        if signature.iter().all(|&b| b == 0) || !self.snapshot.is_populated() {
            return Vec::new();
        }
        if let Some(err) = &err
            && !json_value_within_bounds(err)
        {
            return Vec::new();
        }
        let err_bytes = err
            .as_ref()
            .map(|value| value.to_json_string().len())
            .unwrap_or(4);
        let per_payload = err_bytes.saturating_add(256);
        let targets: Vec<(u64, String)> = self
            .subscriptions_by_kind
            .get(&SubscriptionKind::Signature(*signature))
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.subscriptions.get(id))
                    .filter(|sub| commitment.rank() >= sub.commitment.rank())
                    .map(|sub| (sub.id, sub.client_id.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let mut budget: usize = MAX_NOTIFICATION_TOTAL_BYTES;
        let mut out = Vec::new();
        for (id, client_id) in targets {
            if per_payload > budget {
                break;
            }
            budget -= per_payload;
            let result = JsonValue::Object(vec![
                ("context".to_string(), self.context_json_for(commitment)),
                (
                    "value".to_string(),
                    JsonValue::Object(vec![(
                        "err".to_string(),
                        err.clone().unwrap_or(JsonValue::Null),
                    )]),
                ),
            ]);
            let payload = self.notification("signatureNotification", id, result);
            out.push((client_id, payload));
            if self.remove_subscription(id).is_some() {
                inc(&mut self.metrics.subscriptions_removed);
            }
        }
        out
    }
}
