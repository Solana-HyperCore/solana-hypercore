//! Bounded read-only devnet account / lookup-table / program fetch.
//!
//! In simple words: this asks the public Solana devnet RPC endpoint
//! for a few named accounts, saves exactly what came back (lamports,
//! owner, executable flag, rent epoch, and the raw data bytes with
//! their SHA-256), and can decode two account shapes Hypercore cares
//! about: address lookup tables (the stored address list, in index
//! order) and program accounts (which loader owns them, and for the
//! upgradeable loader, which programdata account holds the ELF).
//! Example: fetching the Address Lookup Table program account
//! shows `executable=true`, owner `BPFLoaderUpgradeab1e…`, 36 data
//! bytes, and the programdata address inside those bytes. It does
//! **not** fetch that programdata account unless its address is
//! also named,
//! and the provenance notes say so when that happens.
//!
//! What this is not: no keys are loaded, no funds are held or moved,
//! no transaction is sent, and Hypercore does not join devnet as a
//! validator. The only RPC methods used are the read-only
//! `getAccountInfo` and `getMultipleAccounts`, both with
//! `commitment: "finalized"` and `encoding: "base64"`, through the
//! same `curl`-subprocess pattern as [`crate::block_export`]: no
//! shell, argument array, request body over stdin, redirects refused,
//! protocol pinned to https, response read under a hard byte cap.
//! The endpoint is pinned to the public devnet host
//! (`https://api.devnet.solana.com`, cluster label `devnet`) by
//! [`crate::block_export::validate_endpoint`], so an account fetched
//! here cannot be mislabelled mainnet by configuration mistake.
//!
//! Honesty rules:
//!
//! * A missing account (`value: null`) is recorded as missing data,
//!   never as an empty account and never dropped: requested, found,
//!   and missing counts always add up.
//! * Data is stored verbatim or not at all. There is no `dataSlice`:
//!   a data hash here is always the hash of the account's full data
//!   at the context slot. An account whose data exceeds the caps is
//!   an exact blocker error, never a truncated snapshot.
//! * One public endpoint is trusted for the answer. There is no
//!   proof, cross-check, or validator verification in this module,
//!   and account state is only the state at the response's context
//!   slot; it may change in later slots. The provenance notes state
//!   both limits on every fetch.
//! * Lookup-table usability is not claimed from the table alone:
//!   whether a deactivating table is still usable depends on the
//!   slot-hashes history, which this module does not fetch. It
//!   reports `deactivation_slot` exactly and leaves usability to a
//!   caller that has the history.
//! * `fetched_at_label` is supplied by the caller and copied
//!   verbatim; this module never invents a timestamp.
//!
//! Bounds (hard caps, enforced before any network call): at most
//! [`HARD_MAX_ACCOUNTS`] accounts per fetch, at most
//! [`HARD_MAX_ACCOUNT_DATA_BYTES`] data bytes per account, at most
//! [`HARD_MAX_TOTAL_DATA_BYTES`] across a fetch, a per-request
//! timeout of at most [`HARD_MAX_TIMEOUT_SECS`] seconds, and a
//! response body of at most [`HARD_MAX_RESPONSE_BYTES`] bytes.
//! Requests are single and sequential; there is no retry, so a
//! rate-limit answer is reported as the blocker it is instead of
//! being hammered. Duplicate requested keys are refused, so counts
//! and totals can never double-count one account.
//!
//! Cache fixture: [`AccountFetch::to_cache_text`] writes a strict
//! text format (provenance header, one line per requested account in
//! request order, full data as hex with its SHA-256, and an
//! integrity hash over everything before it) that
//! [`parse_account_cache`] reads back offline with the same bounds.
//! The integrity hash is tamper-evidence against edits that do not
//! recompute it, not authentication: anyone holding the file can
//! recompute it. It proves the file is internally consistent, not
//! that devnet really said this; the provenance is a claim recorded
//! at fetch time.
//!
//! The pre-state model at the end of this file
//! ([`PreStateRequirement`], [`plan_pre_state_fetch`],
//! [`verify_pre_state_fetches`], [`pre_state_from_fetches`]) is
//! pure/offline over already-fetched values: planning and
//! verification perform no network call, and a fetch whose context
//! slot is not strictly before the block slot is refused as a
//! pre-state, never relabelled. The touched-account manifest at
//! the end of this file ([`verify_touched_manifest`],
//! [`fetch_touched_manifest`]) extends that to the full closure a
//! real block needs — ALT contents bound to their fetched table
//! accounts, owner programs, loaders, and programdata ELF holders
//! — failing closed on any missing, absent-where-required, extra,
//! or inconsistent account, with hash bindings over the touched
//! set, the ALT contents, and the whole manifest.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

use crate::block_bundle::encode_hex;
use crate::block_export::{
    DEVNET_ENDPOINT, base64_decoded_len, decode_base58_32, decode_base64, validate_endpoint,
};

/// Hard cap on accounts in one fetch. The RPC itself allows 100 keys
/// in `getMultipleAccounts`; this module is deliberately far below
/// that, because it exists to sample a few named accounts politely.
pub const HARD_MAX_ACCOUNTS: usize = 32;
/// Hard cap on one account's data, in bytes. This is Solana's
/// maximum account data size (10 MiB); no real account exceeds it.
pub const HARD_MAX_ACCOUNT_DATA_BYTES: usize = 10 * 1024 * 1024;
/// Hard cap on summed account data across one fetch, in bytes.
pub const HARD_MAX_TOTAL_DATA_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on the per-request timeout, in seconds.
pub const HARD_MAX_TIMEOUT_SECS: u64 = 60;
/// Hard cap on one RPC response body, in bytes.
pub const HARD_MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// Smallest accepted response cap; a real account reply with data is
/// larger than this, so a smaller cap is a configuration error.
pub const MIN_RESPONSE_BYTES: usize = 1024;
/// JSON nesting cap for response parsing (adversarial-input guard).
const MAX_JSON_DEPTH: usize = 100;
const MAX_JSON_OBJECT_KEYS: usize = 1024;
const MAX_JSON_ARRAY_ITEMS: usize = 100_000;
/// Most provenance notes a fetch or cache file may carry.
const MAX_NOTES: usize = 2 * HARD_MAX_ACCOUNTS + 8;
/// Longest provenance note, in characters.
const MAX_NOTE_CHARS: usize = 512;

/// Address Lookup Table program id
/// (`AddressLookupTab1e1111111111111111111111111111`). Accounts it owns
/// are lookup tables; see [`decode_lookup_table`].
pub const ADDRESS_LOOKUP_TABLE_PROGRAM_ID: [u8; 32] = [
    2, 119, 166, 175, 151, 51, 155, 122, 200, 141, 24, 146, 201, 4, 70, 245, 0, 2, 48, 146, 102,
    246, 46, 83, 193, 24, 36, 73, 130, 0, 0, 0,
];
/// Native loader id (`NativeLoader1111111111111111111111111111111`):
/// owner of native programs such as the System Program. (The
/// lookup-table program itself is upgradeable-loader owned, as a
/// live devnet fetch confirms; do not assume native.)
pub const NATIVE_LOADER_ID: [u8; 32] = [
    5, 135, 132, 191, 20, 139, 164, 40, 47, 176, 18, 87, 72, 136, 169, 241, 83, 160, 125, 173, 247,
    101, 192, 69, 92, 154, 151, 3, 128, 0, 0, 0,
];
/// BPF loader v1 id (`BPFLoader1111111111111111111111111111111111`):
/// executable accounts it owns carry the ELF in their own data.
pub const BPF_LOADER_V1_ID: [u8; 32] = [
    2, 168, 246, 145, 78, 136, 161, 107, 189, 35, 149, 133, 95, 100, 4, 217, 180, 244, 86, 183,
    130, 27, 176, 20, 87, 73, 66, 140, 0, 0, 0, 0,
];
/// BPF loader v2 id (`BPFLoader2111111111111111111111111111111111`):
/// executable accounts it owns carry the ELF in their own data.
pub const BPF_LOADER_V2_ID: [u8; 32] = [
    2, 168, 246, 145, 78, 136, 161, 110, 57, 90, 225, 40, 148, 143, 250, 105, 86, 147, 55, 104, 24,
    221, 71, 67, 82, 33, 243, 198, 0, 0, 0, 0,
];
/// Upgradeable BPF loader id
/// (`BPFLoaderUpgradeab1e11111111111111111111111`): executable
/// accounts it owns point at a separate programdata account holding
/// the ELF; see [`decode_upgradeable_loader_state`].
pub const BPF_LOADER_UPGRADEABLE_ID: [u8; 32] = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
];

/// Serialized lookup-table metadata size; stored addresses follow at
/// this offset, 32 bytes each.
pub const LOOKUP_TABLE_META_SIZE: usize = 56;
/// Most addresses one lookup table can hold (u8 index space).
pub const LOOKUP_TABLE_MAX_ADDRESSES: usize = 256;
/// Largest valid lookup-table account data: metadata plus 256
/// addresses.
pub const LOOKUP_TABLE_MAX_DATA_BYTES: usize =
    LOOKUP_TABLE_META_SIZE + LOOKUP_TABLE_MAX_ADDRESSES * 32;
/// Upgradeable-loader programdata metadata size; the ELF follows at
/// this offset.
pub const PROGRAMDATA_METADATA_SIZE: usize = 45;
/// Upgradeable-loader buffer metadata size; the ELF follows at this
/// offset.
pub const BUFFER_METADATA_SIZE: usize = 37;
/// Exact size of an upgradeable-loader program account (discriminant
/// plus programdata address).
pub const UPGRADEABLE_PROGRAM_ACCOUNT_BYTES: usize = 36;

/// Which read-only RPC method produced a fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountRpcMethod {
    GetAccountInfo,
    GetMultipleAccounts,
}

impl AccountRpcMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            AccountRpcMethod::GetAccountInfo => "getAccountInfo",
            AccountRpcMethod::GetMultipleAccounts => "getMultipleAccounts",
        }
    }

    fn from_str(text: &str) -> Option<AccountRpcMethod> {
        match text {
            "getAccountInfo" => Some(AccountRpcMethod::GetAccountInfo),
            "getMultipleAccounts" => Some(AccountRpcMethod::GetMultipleAccounts),
            _ => None,
        }
    }
}

/// Fetch configuration. Every limit is checked by
/// [`DevnetAccountsConfig::validate`] against the hard caps before
/// any network call; the fetch functions validate first and refuse
/// to run on an invalid config. The endpoint must be the public
/// devnet host: this module is devnet-only by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevnetAccountsConfig {
    /// RPC endpoint URL. Must be the allowlisted devnet host.
    pub endpoint: String,
    /// Caller-supplied fetch-time label, copied verbatim into
    /// provenance. This module never invents a timestamp: if the
    /// caller wants a time recorded, the caller states it here
    /// (for example `2026-12-16T15:04:05Z`). Required, non-empty.
    pub fetched_at_label: String,
    /// Maximum accounts in one fetch (1..=[`HARD_MAX_ACCOUNTS`]).
    pub max_accounts: usize,
    /// Maximum data bytes kept for one account; a larger account is
    /// an exact blocker, never truncated.
    pub max_account_data_bytes: usize,
    /// Maximum summed data bytes across one fetch.
    pub max_total_data_bytes: usize,
    /// Per-request timeout in seconds (1..=[`HARD_MAX_TIMEOUT_SECS`]).
    pub timeout_secs: u64,
    /// Maximum RPC response body in bytes; larger is an error. Note
    /// base64 inflates data by 4/3, so this must exceed the data
    /// caps it is meant to admit or the fetch fails with that exact
    /// blocker instead of returning partial accounts.
    pub max_response_bytes: usize,
}

impl DevnetAccountsConfig {
    /// Devnet defaults with the caller's fetch-time label: at most
    /// 16 accounts, 1 MiB of data per account, 4 MiB in total. A
    /// lookup table (at most 8,248 bytes) and a program account
    /// (36 bytes) fit easily; fetching a large programdata ELF means
    /// raising the data caps explicitly.
    pub fn new(fetched_at_label: impl Into<String>) -> DevnetAccountsConfig {
        DevnetAccountsConfig {
            endpoint: DEVNET_ENDPOINT.to_string(),
            fetched_at_label: fetched_at_label.into(),
            max_accounts: 16,
            max_account_data_bytes: 1024 * 1024,
            max_total_data_bytes: 4 * 1024 * 1024,
            timeout_secs: 20,
            max_response_bytes: 8 * 1024 * 1024,
        }
    }

    /// Check every field against the hard caps and the devnet
    /// endpoint allowlist. Pure: no network, no subprocess.
    pub fn validate(&self) -> Result<(), String> {
        validate_endpoint(&self.endpoint, "devnet")?;
        validate_fetched_at_label(&self.fetched_at_label)?;
        if self.max_accounts == 0 || self.max_accounts > HARD_MAX_ACCOUNTS {
            return Err(format!(
                "max_accounts must be between 1 and {HARD_MAX_ACCOUNTS}, got {}",
                self.max_accounts
            ));
        }
        if self.max_account_data_bytes > HARD_MAX_ACCOUNT_DATA_BYTES {
            return Err(format!(
                "max_account_data_bytes must be at most \
                 {HARD_MAX_ACCOUNT_DATA_BYTES}, got {}",
                self.max_account_data_bytes
            ));
        }
        if self.max_total_data_bytes > HARD_MAX_TOTAL_DATA_BYTES {
            return Err(format!(
                "max_total_data_bytes must be at most \
                 {HARD_MAX_TOTAL_DATA_BYTES}, got {}",
                self.max_total_data_bytes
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
        Ok(())
    }
}

/// The fetch-time label is copied into cache text and JSON, so it is
/// restricted to characters that need no escaping in either and
/// cannot break out of a line: letters, digits, and `- _ . : +`
/// (enough for an ISO-8601 timestamp with offset). Same rule as
/// `block_export`'s label validation.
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

/// An `apiVersion` string is recorded only if it is short and made
/// of label characters; anything else is malformed input, not data
/// to copy into provenance.
fn validate_api_version(version: &str) -> Result<(), String> {
    let ok = !version.is_empty()
        && version.len() <= 64
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "context.apiVersion must be 1-64 characters of [A-Za-z0-9_.+-], \
             got '{version}'"
        ))
    }
}

// Base58 encoding (decoding is reused from block_export)

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Canonical base58 spelling of a 32-byte key: leading zero bytes are
/// leading `1` characters, so the System Program is 32 `1`s.
pub fn encode_base58_32(key: &[u8; 32]) -> String {
    let leading_zeros = key.iter().take_while(|&&b| b == 0).count();
    // Little-endian base58 digits; 32 bytes need at most 44 digits.
    let mut digits: Vec<u8> = Vec::with_capacity(44);
    for &byte in &key[leading_zeros..] {
        let mut carry = u32::from(byte);
        for digit in digits.iter_mut() {
            let value = u32::from(*digit) * 256 + carry;
            *digit = (value % 58) as u8;
            carry = value / 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading_zeros + digits.len());
    out.extend(std::iter::repeat_n('1', leading_zeros));
    for digit in digits.iter().rev() {
        out.push(BASE58_ALPHABET[*digit as usize] as char);
    }
    out
}

/// Parse a base58 public key, requiring the canonical spelling:
/// exactly the string [`encode_base58_32`] would produce for those
/// bytes. A non-canonical spelling of the same key is refused, so
/// one account has exactly one accepted name in requests and cache
/// files.
pub fn parse_pubkey_base58(text: &str) -> Result<[u8; 32], String> {
    let key = decode_base58_32(text)
        .map_err(|err| format!("public key '{text}' does not decode as base58-32: {err}"))?;
    let canonical = encode_base58_32(&key);
    if canonical != text {
        return Err(format!(
            "public key '{text}' is not the canonical base58 spelling \
             (canonical is '{canonical}')"
        ));
    }
    Ok(key)
}

/// Validate a requested key list before any network call: non-empty,
/// within the config cap, no duplicates. Pure.
fn validate_requested_keys(keys: &[[u8; 32]], config: &DevnetAccountsConfig) -> Result<(), String> {
    if keys.is_empty() {
        return Err("at least one account key must be requested".to_string());
    }
    if keys.len() > config.max_accounts {
        return Err(format!(
            "requested {} accounts, over the configured cap of {} \
             (hard cap {HARD_MAX_ACCOUNTS}); refusing an unbounded fetch",
            keys.len(),
            config.max_accounts
        ));
    }
    for (index, key) in keys.iter().enumerate() {
        if keys[..index].contains(key) {
            return Err(format!(
                "requested account {} ({}) is a duplicate; duplicates are \
                 refused so counts and totals cannot double-count",
                encode_base58_32(key),
                encode_hex(key)
            ));
        }
    }
    Ok(())
}

// Account snapshots, provenance, accounting

/// One account exactly as the endpoint reported it at the context
/// slot. `data` is the full account data, verbatim; its hash is
/// derived, never stored separately, so the two cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSnapshot {
    pub lamports: u64,
    pub owner: [u8; 32],
    pub executable: bool,
    /// `rentEpoch` when reported; `None` is unknown, not zero.
    pub rent_epoch: Option<u64>,
    /// `space` when reported; validated to equal `data.len()`.
    pub space: Option<u64>,
    pub data: Vec<u8>,
}

impl AccountSnapshot {
    pub fn owner_base58(&self) -> String {
        encode_base58_32(&self.owner)
    }

    pub fn data_len(&self) -> usize {
        self.data.len()
    }

    /// SHA-256 of the full account data. Integrity evidence for the
    /// cached bytes, not authentication of the endpoint's answer.
    pub fn data_sha256(&self) -> [u8; 32] {
        shc_core::hash::sha256(&self.data)
    }

    pub fn data_sha256_hex(&self) -> String {
        encode_hex(&self.data_sha256())
    }

    /// True when the Address Lookup Table program owns this account,
    /// i.e. it claims to be a lookup table. Decoding can still fail;
    /// see [`AccountSlot::lookup_table`].
    pub fn is_lookup_table_owned(&self) -> bool {
        self.owner == ADDRESS_LOOKUP_TABLE_PROGRAM_ID
    }
}

/// One requested key and what came back for it. `account: None`
/// means the endpoint reported the account does not exist at the
/// context slot; that is recorded data, not an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSlot {
    pub pubkey: [u8; 32],
    pub account: Option<AccountSnapshot>,
}

impl AccountSlot {
    pub fn pubkey_base58(&self) -> String {
        encode_base58_32(&self.pubkey)
    }

    pub fn exists(&self) -> bool {
        self.account.is_some()
    }

    /// Decode this slot as a lookup table. Errors name the exact
    /// blocker: missing account, wrong owner, or malformed table
    /// data. Success means the bytes are a well-formed table; it
    /// does not by itself prove the table is usable at any slot
    /// (deactivation depends on slot-hashes history).
    pub fn lookup_table(&self) -> Result<LookupTable, String> {
        let account = self.account.as_ref().ok_or_else(|| {
            format!(
                "account {} does not exist at the context slot; \
                 it is not a lookup table",
                self.pubkey_base58()
            )
        })?;
        if !account.is_lookup_table_owned() {
            return Err(format!(
                "account {} is owned by {}, not the Address Lookup Table \
                 program {}; refusing to decode it as a lookup table",
                self.pubkey_base58(),
                account.owner_base58(),
                encode_base58_32(&ADDRESS_LOOKUP_TABLE_PROGRAM_ID)
            ));
        }
        decode_lookup_table(&account.data).map_err(|err| {
            format!(
                "lookup table {} has malformed data: {err}",
                self.pubkey_base58()
            )
        })
    }
}

/// Where a fetch came from and exactly what was counted. Every count
/// is measured from the response (or, for a cache file, verified
/// against the account lines), never assumed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountFetchProvenance {
    /// Endpoint fetched from (or named in the cache file).
    pub endpoint: String,
    /// Cluster label; always `devnet` in this module.
    pub cluster: String,
    /// Caller-supplied fetch-time label, verbatim. Never invented.
    pub fetched_at_label: String,
    pub method: AccountRpcMethod,
    /// `result.context.slot` when reported. Account state is the
    /// state at this slot; `None` means the endpoint did not report
    /// one and the slot is unknown, not current.
    pub context_slot: Option<u64>,
    /// `result.context.apiVersion` when reported.
    pub api_version: Option<String>,
    pub requested_count: usize,
    pub found_count: usize,
    pub missing_count: usize,
    /// Summed data bytes of found accounts.
    pub total_data_bytes: usize,
    /// Caveats measured during this fetch (missing accounts,
    /// unfetched programdata, trust limits, …).
    pub notes: Vec<String>,
}

/// One fetch: provenance plus one slot per requested key, in
/// request order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountFetch {
    pub provenance: AccountFetchProvenance,
    pub accounts: Vec<AccountSlot>,
}

/// Exact aggregate accounting over a fetch. Invariants:
/// `found + missing == requested`, owner counts sum to `found`,
/// and `total_data_bytes` is the sum over found accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountAccounting {
    pub requested: usize,
    pub found: usize,
    pub missing: usize,
    pub executable: usize,
    pub non_executable: usize,
    /// Summed lamports of found accounts (u128 so adversarial
    /// lamport values cannot overflow the total).
    pub total_lamports: u128,
    pub total_data_bytes: usize,
    /// `(owner, found accounts, summed data bytes)`, sorted by
    /// owner bytes for determinism.
    pub by_owner: Vec<([u8; 32], usize, usize)>,
    /// Found accounts owned by the lookup-table program that decode
    /// as well-formed tables, and their summed stored addresses.
    pub lookup_tables: usize,
    pub lookup_table_addresses: usize,
    /// Lookup-table-owned accounts whose data does not decode.
    /// Counted and named in notes, never silently treated as
    /// ordinary accounts or as empty tables.
    pub invalid_lookup_tables: usize,
    /// Executable accounts, by loader kind. `other_executable_owner`
    /// is an executable account whose owner is none of the known
    /// loaders; it is reported as-is, not guessed at.
    pub native_programs: usize,
    pub bpf_loader_programs: usize,
    pub upgradeable_programs: usize,
    pub other_executable_owner: usize,
    /// Non-executable upgradeable-loader accounts that decode as
    /// programdata (the ELF holders), and summed ELF bytes.
    pub programdata_accounts: usize,
    pub programdata_elf_bytes: usize,
    /// Non-executable loader buffer accounts + ELF bytes.
    pub buffer_accounts: usize,
    pub buffer_elf_bytes: usize,
}

impl AccountFetch {
    pub fn found(&self) -> usize {
        self.accounts.iter().filter(|slot| slot.exists()).count()
    }

    pub fn missing(&self) -> usize {
        self.accounts.len() - self.found()
    }

    pub fn slot(&self, pubkey: &[u8; 32]) -> Option<&AccountSlot> {
        self.accounts.iter().find(|slot| slot.pubkey == *pubkey)
    }

    /// Aggregate counts, derived from the slots themselves (not
    /// copied from provenance), so a hand-built fetch is accounted
    /// exactly as it stands.
    pub fn accounting(&self) -> AccountAccounting {
        let mut by_owner_map: BTreeMap<[u8; 32], (usize, usize)> = BTreeMap::new();
        let mut acc = AccountAccounting {
            requested: self.accounts.len(),
            found: 0,
            missing: 0,
            executable: 0,
            non_executable: 0,
            total_lamports: 0,
            total_data_bytes: 0,
            by_owner: Vec::new(),
            lookup_tables: 0,
            lookup_table_addresses: 0,
            invalid_lookup_tables: 0,
            native_programs: 0,
            bpf_loader_programs: 0,
            upgradeable_programs: 0,
            other_executable_owner: 0,
            programdata_accounts: 0,
            programdata_elf_bytes: 0,
            buffer_accounts: 0,
            buffer_elf_bytes: 0,
        };
        for slot in &self.accounts {
            let Some(account) = &slot.account else {
                acc.missing += 1;
                continue;
            };
            acc.found += 1;
            acc.total_lamports += u128::from(account.lamports);
            acc.total_data_bytes = acc.total_data_bytes.saturating_add(account.data.len());
            let entry = by_owner_map.entry(account.owner).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(account.data.len());
            if account.executable {
                acc.executable += 1;
                match LoaderKind::from_owner(&account.owner) {
                    LoaderKind::Native => acc.native_programs += 1,
                    LoaderKind::BpfLoaderV1 | LoaderKind::BpfLoaderV2 => {
                        acc.bpf_loader_programs += 1
                    }
                    LoaderKind::Upgradeable => acc.upgradeable_programs += 1,
                    LoaderKind::Other => acc.other_executable_owner += 1,
                }
            } else {
                acc.non_executable += 1;
            }
            if account.is_lookup_table_owned() {
                match decode_lookup_table(&account.data) {
                    Ok(table) => {
                        acc.lookup_tables += 1;
                        acc.lookup_table_addresses += table.addresses.len();
                    }
                    Err(_) => acc.invalid_lookup_tables += 1,
                }
            }
            // Only non-executable accounts count as
            // programdata/buffer ELF holders.
            if account.owner == BPF_LOADER_UPGRADEABLE_ID && !account.executable {
                match decode_upgradeable_loader_state(&account.data) {
                    Ok(UpgradeableLoaderState::ProgramData { elf_len, .. }) => {
                        acc.programdata_accounts += 1;
                        acc.programdata_elf_bytes =
                            acc.programdata_elf_bytes.saturating_add(elf_len);
                    }
                    Ok(UpgradeableLoaderState::Buffer { elf_len, .. }) => {
                        acc.buffer_accounts += 1;
                        acc.buffer_elf_bytes = acc.buffer_elf_bytes.saturating_add(elf_len);
                    }
                    _ => {}
                }
            }
        }
        acc.by_owner = by_owner_map
            .into_iter()
            .map(|(owner, (count, bytes))| (owner, count, bytes))
            .collect();
        acc
    }

    /// Every lookup-table-owned slot with its decode result, in
    /// request order. Invalid tables carry their exact error.
    pub fn lookup_tables(&self) -> Vec<([u8; 32], Result<LookupTable, String>)> {
        self.accounts
            .iter()
            .filter(|slot| {
                slot.account
                    .as_ref()
                    .is_some_and(|account| account.is_lookup_table_owned())
            })
            .map(|slot| (slot.pubkey, slot.lookup_table()))
            .collect()
    }

    /// Program-shaped accounts: every executable account, plus
    /// non-executable upgradeable-loader accounts (programdata and
    /// buffers hold the ELF but are not themselves executable).
    pub fn program_accounts(&self) -> Vec<ProgramAccountInfo> {
        self.accounts
            .iter()
            .filter_map(|slot| {
                let account = slot.account.as_ref()?;
                if account.executable || account.owner == BPF_LOADER_UPGRADEABLE_ID {
                    Some(ProgramAccountInfo::from_slot(slot))
                } else {
                    None
                }
            })
            .collect()
    }
}

// Address lookup table decoding

/// A decoded address lookup table. `addresses` is in stored index
/// order: `addresses[i]` is what a v0 message lookup index `i`
/// resolves to. Duplicates are preserved exactly as stored; this
/// decoder does not sort, deduplicate, or judge them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupTable {
    /// Slot at which deactivation was requested, or `u64::MAX`
    /// when the table is not deactivating.
    pub deactivation_slot: u64,
    /// Last slot at which the table was extended.
    pub last_extended_slot: u64,
    /// Index at which the last extension began appending.
    pub last_extended_slot_start_index: u8,
    /// Authority that may extend/freeze/deactivate the table;
    /// `None` means frozen (no authority).
    pub authority: Option<[u8; 32]>,
    pub addresses: Vec<[u8; 32]>,
}

impl LookupTable {
    /// True only in the exact sense the bytes prove: no
    /// deactivation slot has been set. A table with a deactivation
    /// slot set may still be usable for a while; deciding that
    /// needs slot-hashes history this module does not fetch.
    pub fn is_not_deactivating(&self) -> bool {
        self.deactivation_slot == u64::MAX
    }

    pub fn address_base58(&self, index: usize) -> Option<String> {
        self.addresses.get(index).map(encode_base58_32)
    }

    /// The block-bundle `lookup` line declaring this table's
    /// contents, in the format `block_bundle` parses:
    /// `lookup <table-hex> <address-hex>…`. `None` for an empty
    /// table, because the bundle format requires at least one
    /// address per `lookup` line; an empty table resolves no index
    /// anyway, so omitting it loses nothing and invents nothing.
    pub fn to_bundle_lookup_line(&self, table: &[u8; 32]) -> Option<String> {
        if self.addresses.is_empty() {
            return None;
        }
        let mut line = format!("lookup {}", encode_hex(table));
        for address in &self.addresses {
            line.push(' ');
            line.push_str(&encode_hex(address));
        }
        Some(line)
    }
}

fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64_le(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(bytes);
    Some(u64::from_le_bytes(array))
}

fn read_key(data: &[u8], offset: usize) -> Option<[u8; 32]> {
    let bytes = data.get(offset..offset.checked_add(32)?)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(bytes);
    Some(key)
}

/// Decode lookup-table account data strictly.
///
/// Layout (56-byte metadata, then 32 bytes per address): state
/// discriminant u32 LE at 0 (`1` = lookup table, `0` =
/// uninitialized), `deactivation_slot` u64 LE at 4,
/// `last_extended_slot` u64 LE at 12,
/// `last_extended_slot_start_index` u8 at 20, authority option tag
/// u8 at 21 (`0`/`1`), authority key at 22 when present, zero
/// padding/reserved through byte 56, then the addresses. Anything
/// else — unknown discriminant or option tag, non-zero
/// padding/reserved bytes, a data length that is not
/// `56 + 32*N`, more than 256 addresses, or a last-extension start
/// index past the stored addresses — is an error naming the exact
/// defect, never a partial table. Ownership is the caller's check
/// (see [`AccountSlot::lookup_table`]); this function judges bytes.
pub fn decode_lookup_table(data: &[u8]) -> Result<LookupTable, String> {
    if data.len() < LOOKUP_TABLE_META_SIZE {
        return Err(format!(
            "lookup table data is {} bytes, under the {LOOKUP_TABLE_META_SIZE} \
             byte metadata size",
            data.len()
        ));
    }
    if data.len() > LOOKUP_TABLE_MAX_DATA_BYTES {
        return Err(format!(
            "lookup table data is {} bytes, over the maximum \
             {LOOKUP_TABLE_MAX_DATA_BYTES} ({LOOKUP_TABLE_META_SIZE} + \
             {LOOKUP_TABLE_MAX_ADDRESSES} addresses)",
            data.len()
        ));
    }
    let address_bytes = data.len() - LOOKUP_TABLE_META_SIZE;
    if !address_bytes.is_multiple_of(32) {
        return Err(format!(
            "lookup table data length {} is not {LOOKUP_TABLE_META_SIZE} + 32*N \
             ({} trailing bytes are not whole addresses)",
            data.len(),
            address_bytes % 32
        ));
    }
    let discriminant = read_u32_le(data, 0).ok_or("lookup table discriminant is truncated")?;
    match discriminant {
        1 => {}
        0 => {
            return Err("lookup table state is uninitialized (discriminant 0); \
                 it holds no addresses"
                .to_string());
        }
        other => {
            return Err(format!(
                "lookup table state discriminant is {other}, expected 1 \
                 (lookup table) or 0 (uninitialized)"
            ));
        }
    }
    let deactivation_slot =
        read_u64_le(data, 4).ok_or("lookup table deactivation_slot is truncated")?;
    let last_extended_slot =
        read_u64_le(data, 12).ok_or("lookup table last_extended_slot is truncated")?;
    let last_extended_slot_start_index = *data
        .get(20)
        .ok_or("lookup table last_extended_slot_start_index is truncated")?;
    let authority_tag = *data
        .get(21)
        .ok_or("lookup table authority tag is truncated")?;
    let authority = match authority_tag {
        0 => {
            // Reserved region must be canonically zero; non-zero
            // bytes here are not an authority and must not be read
            // as one or ignored.
            if data[22..LOOKUP_TABLE_META_SIZE].iter().any(|&b| b != 0) {
                return Err("lookup table authority is absent (tag 0) but the \
                     reserved metadata bytes 22..56 are not all zero"
                    .to_string());
            }
            None
        }
        1 => {
            if data[54..LOOKUP_TABLE_META_SIZE].iter().any(|&b| b != 0) {
                return Err("lookup table metadata padding bytes 54..56 are not zero".to_string());
            }
            Some(read_key(data, 22).ok_or("lookup table authority key is truncated")?)
        }
        other => {
            return Err(format!(
                "lookup table authority option tag is {other}, expected 0 or 1"
            ));
        }
    };
    let address_count = address_bytes / 32;
    if usize::from(last_extended_slot_start_index) > address_count {
        return Err(format!(
            "lookup table last_extended_slot_start_index {} is past the \
             {address_count} stored addresses",
            last_extended_slot_start_index
        ));
    }
    let mut addresses = Vec::with_capacity(address_count);
    for index in 0..address_count {
        let offset = LOOKUP_TABLE_META_SIZE + index * 32;
        addresses.push(
            read_key(data, offset)
                .ok_or_else(|| format!("lookup table address {index} is truncated"))?,
        );
    }
    Ok(LookupTable {
        deactivation_slot,
        last_extended_slot,
        last_extended_slot_start_index,
        authority,
        addresses,
    })
}

// Program account / upgradeable-loader decoding

/// Which loader owns a program account, by owner id. `Other` is an
/// executable account owned by none of the known loaders; it is
/// reported exactly, never guessed into a loader family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderKind {
    Native,
    BpfLoaderV1,
    BpfLoaderV2,
    Upgradeable,
    Other,
}

impl LoaderKind {
    pub fn from_owner(owner: &[u8; 32]) -> LoaderKind {
        match *owner {
            NATIVE_LOADER_ID => LoaderKind::Native,
            BPF_LOADER_V1_ID => LoaderKind::BpfLoaderV1,
            BPF_LOADER_V2_ID => LoaderKind::BpfLoaderV2,
            BPF_LOADER_UPGRADEABLE_ID => LoaderKind::Upgradeable,
            _ => LoaderKind::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            LoaderKind::Native => "native-loader",
            LoaderKind::BpfLoaderV1 => "bpf-loader-v1",
            LoaderKind::BpfLoaderV2 => "bpf-loader-v2",
            LoaderKind::Upgradeable => "bpf-loader-upgradeable",
            LoaderKind::Other => "other-owner",
        }
    }
}

/// Decoded upgradeable-loader account state. ELF length and hash
/// cover exactly the bytes after the metadata header, so a
/// programdata hash here is comparable across fetches of the same
/// account; it is not a claim that the ELF is valid or verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeableLoaderState {
    Uninitialized {
        data_len: usize,
    },
    Buffer {
        authority: Option<[u8; 32]>,
        elf_len: usize,
        elf_sha256: [u8; 32],
    },
    /// The executable program account: 36 bytes pointing at its
    /// programdata account, which must be fetched separately to
    /// see the ELF.
    Program {
        programdata_address: [u8; 32],
    },
    ProgramData {
        /// Slot at which this programdata was last deployed/upgraded.
        slot: u64,
        upgrade_authority: Option<[u8; 32]>,
        elf_len: usize,
        elf_sha256: [u8; 32],
    },
}

impl UpgradeableLoaderState {
    pub fn kind_str(&self) -> &'static str {
        match self {
            UpgradeableLoaderState::Uninitialized { .. } => "uninitialized",
            UpgradeableLoaderState::Buffer { .. } => "buffer",
            UpgradeableLoaderState::Program { .. } => "program",
            UpgradeableLoaderState::ProgramData { .. } => "programdata",
        }
    }
}

/// Decode upgradeable-loader account data strictly.
///
/// Layout: state discriminant u32 LE at 0 (`0` uninitialized, `1`
/// buffer, `2` program, `3` programdata). A program account is
/// exactly 36 bytes with the programdata address at 4. A buffer has
/// a 37-byte header (authority option tag at 4, key at 5) then the
/// ELF. Programdata has a 45-byte header (deployment slot u64 LE at
/// 4, upgrade-authority option tag at 12, key at 13) then the ELF.
/// Unknown discriminants or option tags, wrong program-account
/// length, and truncated headers are errors naming the exact
/// defect. Non-zero bytes in the authority key region when the tag
/// is `0` are NOT an error: canonical Agave state is bincode
/// `UpgradeableLoaderState`, where `Option::None` serializes as the
/// single tag byte, so `SetAuthority` to `None` (making a program
/// immutable, or a buffer authority-less) rewrites only the tag and
/// leaves the previous authority key sitting in the reserved
/// region, and canonical deserialization ignores those bytes. Real
/// immutable programdata accounts carry exactly that shape in
/// fetched samples; the ELF still starts at the fixed header size.
/// Ownership and the executable flag are the caller's checks
/// (program accounts executable, buffer/programdata not, all owned
/// by the loader); this function judges bytes.
pub fn decode_upgradeable_loader_state(data: &[u8]) -> Result<UpgradeableLoaderState, String> {
    let discriminant = read_u32_le(data, 0).ok_or_else(|| {
        format!(
            "upgradeable loader data is {} bytes, under the 4 byte discriminant",
            data.len()
        )
    })?;
    match discriminant {
        0 => Ok(UpgradeableLoaderState::Uninitialized {
            data_len: data.len(),
        }),
        1 => {
            if data.len() < BUFFER_METADATA_SIZE {
                return Err(format!(
                    "upgradeable loader buffer data is {} bytes, under the \
                     {BUFFER_METADATA_SIZE} byte buffer header",
                    data.len()
                ));
            }
            let authority = decode_option_key(data, 4, "buffer authority")?;
            let elf = &data[BUFFER_METADATA_SIZE..];
            Ok(UpgradeableLoaderState::Buffer {
                authority,
                elf_len: elf.len(),
                elf_sha256: shc_core::hash::sha256(elf),
            })
        }
        2 => {
            if data.len() != UPGRADEABLE_PROGRAM_ACCOUNT_BYTES {
                return Err(format!(
                    "upgradeable loader program account data is {} bytes, \
                     expected exactly {UPGRADEABLE_PROGRAM_ACCOUNT_BYTES}",
                    data.len()
                ));
            }
            let programdata_address =
                read_key(data, 4).ok_or("programdata address is truncated")?;
            Ok(UpgradeableLoaderState::Program {
                programdata_address,
            })
        }
        3 => {
            if data.len() < PROGRAMDATA_METADATA_SIZE {
                return Err(format!(
                    "upgradeable loader programdata data is {} bytes, under \
                     the {PROGRAMDATA_METADATA_SIZE} byte programdata header",
                    data.len()
                ));
            }
            let slot = read_u64_le(data, 4).ok_or("programdata slot is truncated")?;
            let upgrade_authority = decode_option_key(data, 12, "programdata upgrade authority")?;
            let elf = &data[PROGRAMDATA_METADATA_SIZE..];
            Ok(UpgradeableLoaderState::ProgramData {
                slot,
                upgrade_authority,
                elf_len: elf.len(),
                elf_sha256: shc_core::hash::sha256(elf),
            })
        }
        other => Err(format!(
            "upgradeable loader state discriminant is {other}, expected \
             0 (uninitialized), 1 (buffer), 2 (program), or 3 (programdata)"
        )),
    }
}

/// Option-key at `tag_offset` with the key in the following 32
/// bytes: tag `1` reads the key, tag `0` is absent authority and
/// the key region is ignored whatever it holds (canonical bincode
/// `Option::None` is just the tag byte; see
/// [`decode_upgradeable_loader_state`]). Callers have already
/// required the full fixed-size header, so the region exists.
fn decode_option_key(
    data: &[u8],
    tag_offset: usize,
    what: &str,
) -> Result<Option<[u8; 32]>, String> {
    let tag = *data
        .get(tag_offset)
        .ok_or_else(|| format!("{what} option tag is truncated"))?;
    match tag {
        0 => Ok(None),
        1 => Ok(Some(
            read_key(data, tag_offset + 1).ok_or_else(|| format!("{what} key is truncated"))?,
        )),
        other => Err(format!("{what} option tag is {other}, expected 0 or 1")),
    }
}

/// Accounting view of one program-shaped account: executable flag,
/// owner/loader, data length and hash, and the decoded
/// upgradeable-loader state when the owner is that loader. A state
/// decode failure is carried in `state_error`, never hidden and
/// never fatal to the whole fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramAccountInfo {
    pub pubkey: [u8; 32],
    pub owner: [u8; 32],
    pub loader: LoaderKind,
    pub executable: bool,
    pub lamports: u64,
    pub data_len: usize,
    pub data_sha256: [u8; 32],
    pub upgradeable_state: Option<UpgradeableLoaderState>,
    pub state_error: Option<String>,
}

impl ProgramAccountInfo {
    fn from_slot(slot: &AccountSlot) -> ProgramAccountInfo {
        // Callers filter to present accounts; a missing slot yields
        // an exact zero view rather than a panic if misused.
        let (owner, executable, lamports, data_len, data_sha256, state, state_error) =
            match &slot.account {
                Some(account) => {
                    let (state, state_error) = if account.owner == BPF_LOADER_UPGRADEABLE_ID {
                        match decode_upgradeable_loader_state(&account.data) {
                            Ok(state) => (Some(state), None),
                            Err(err) => (None, Some(err)),
                        }
                    } else {
                        (None, None)
                    };
                    (
                        account.owner,
                        account.executable,
                        account.lamports,
                        account.data.len(),
                        account.data_sha256(),
                        state,
                        state_error,
                    )
                }
                None => (
                    [0u8; 32],
                    false,
                    0,
                    0,
                    shc_core::hash::sha256(&[]),
                    None,
                    Some("account does not exist".to_string()),
                ),
            };
        ProgramAccountInfo {
            pubkey: slot.pubkey,
            owner,
            loader: LoaderKind::from_owner(&owner),
            executable,
            lamports,
            data_len,
            data_sha256,
            upgradeable_state: state,
            state_error,
        }
    }

    pub fn pubkey_base58(&self) -> String {
        encode_base58_32(&self.pubkey)
    }

    pub fn owner_base58(&self) -> String {
        encode_base58_32(&self.owner)
    }

    pub fn data_sha256_hex(&self) -> String {
        encode_hex(&self.data_sha256)
    }

    /// Programdata address when this is an upgradeable program
    /// account; fetching the ELF means requesting that address in
    /// a follow-up fetch.
    pub fn programdata_address(&self) -> Option<[u8; 32]> {
        match &self.upgradeable_state {
            Some(UpgradeableLoaderState::Program {
                programdata_address,
            }) => Some(*programdata_address),
            _ => None,
        }
    }
}

// Minimal strict JSON parser (std only)
//
// The block_export parser is private to that module, so the subset
// needed here is implemented again with the same strictness:
// duplicate object keys are rejected (two `value` fields must not
// race), numbers must match the JSON grammar exactly, and nesting
// is capped. Input size is capped by the caller before this runs,
// so parser work is bounded.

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

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Exact unsigned integer: plain decimal digits only, so a
    /// lamport balance of `1e3` or `-5` is malformed here rather
    /// than silently rounded.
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

    /// Strict JSON number grammar:
    /// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`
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
                // Raw byte of a UTF-8 sequence; the input is a &str,
                // so the collected bytes remain valid UTF-8.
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
            if items.len() >= MAX_JSON_ARRAY_ITEMS {
                return Err(self.error("array longer than the supported limit"));
            }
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
        let mut seen_keys: std::collections::BTreeSet<String> = Default::default();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            if pairs.len() >= MAX_JSON_OBJECT_KEYS {
                return Err(self.error("object has more keys than the supported limit"));
            }
            let key = self.parse_string()?;
            if !seen_keys.insert(key.clone()) {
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

// RPC response -> AccountFetch conversion (offline, testable)

struct RpcContext {
    slot: Option<u64>,
    api_version: Option<String>,
}

/// Parse the JSON-RPC envelope shared by both methods: an `error`
/// object is the exact RPC blocker, `result` must be an object
/// carrying `value`, and `result.context` is read when present.
/// Unknown extra fields are ignored (forward compatibility);
/// duplicate keys were already rejected by the JSON parser.
fn rpc_result(parsed: &Json, method: AccountRpcMethod) -> Result<(&Json, RpcContext), String> {
    // Envelope: jsonrpc version + request id must match.
    if parsed.get("jsonrpc").and_then(Json::as_str) != Some("2.0") {
        return Err(format!(
            "{} response jsonrpc field is not \"2.0\"",
            method.as_str()
        ));
    }
    if parsed.get("id").and_then(Json::as_i64) != Some(1) {
        return Err(format!(
            "{} response id does not match request id 1",
            method.as_str()
        ));
    }
    if let Some(error) = parsed.get("error")
        && !error.is_null()
    {
        if parsed.get("result").is_some_and(|r| !r.is_null()) {
            return Err(format!(
                "{} response carries both error and result",
                method.as_str()
            ));
        }
        let code = error.get("code").and_then(Json::as_i64);
        let message = error.get("message").and_then(Json::as_str);
        return match (code, message) {
            (Some(code), Some(message)) => Err(format!(
                "{}: RPC error code {code}: {message}",
                method.as_str()
            )),
            _ => Err(format!(
                "{} response error is not an object with integer code and string message",
                method.as_str()
            )),
        };
    }
    let result = parsed
        .get("result")
        .ok_or_else(|| format!("{} response has no result object", method.as_str()))?;
    if result.is_null() || !matches!(result, Json::Obj(_)) {
        return Err(format!(
            "{} result is not an object with context and value",
            method.as_str()
        ));
    }
    let mut context = RpcContext {
        slot: None,
        api_version: None,
    };
    let Some(context_json) = result.get("context") else {
        return Err(format!("{} result has no context object", method.as_str()));
    };
    {
        let context_json = context_json;
        if !matches!(context_json, Json::Obj(_)) {
            return Err(format!(
                "{} result.context is not an object",
                method.as_str()
            ));
        }
        if let Some(slot) = context_json.get("slot") {
            context.slot = Some(slot.as_u64().ok_or_else(|| {
                format!(
                    "{} result.context.slot is not an unsigned integer",
                    method.as_str()
                )
            })?);
        }
        if let Some(version) = context_json.get("apiVersion") {
            let version = version.as_str().ok_or_else(|| {
                format!(
                    "{} result.context.apiVersion is not a string",
                    method.as_str()
                )
            })?;
            validate_api_version(version).map_err(|err| format!("{} {err}", method.as_str()))?;
            context.api_version = Some(version.to_string());
        }
    }
    let value = result
        .get("value")
        .ok_or_else(|| format!("{} result has no value field", method.as_str()))?;
    Ok((value, context))
}

/// Parse one account object (or `null` for missing). Data caps are
/// checked from the base64 length before decoding, so an oversized
/// account is refused without allocating its bytes; `total_so_far`
/// is the summed data of accounts already accepted in this fetch.
fn parse_account_value(
    value: &Json,
    pubkey: &[u8; 32],
    config: &DevnetAccountsConfig,
    total_so_far: usize,
) -> Result<Option<AccountSnapshot>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let name = encode_base58_32(pubkey);
    if !matches!(value, Json::Obj(_)) {
        return Err(format!(
            "account {name}: value is neither null nor an account object"
        ));
    }
    let lamports = value
        .get("lamports")
        .and_then(Json::as_u64)
        .ok_or_else(|| format!("account {name}: lamports is missing or not an unsigned integer"))?;
    let executable = value
        .get("executable")
        .and_then(Json::as_bool)
        .ok_or_else(|| format!("account {name}: executable is missing or not a boolean"))?;
    let owner_spelled = value
        .get("owner")
        .and_then(Json::as_str)
        .ok_or_else(|| format!("account {name}: owner is missing or not a string"))?;
    let owner =
        parse_pubkey_base58(owner_spelled).map_err(|err| format!("account {name}: owner {err}"))?;
    let rent_epoch = match value.get("rentEpoch") {
        None | Some(Json::Null) => None,
        Some(raw) => Some(
            raw.as_u64()
                .ok_or_else(|| format!("account {name}: rentEpoch is not an unsigned integer"))?,
        ),
    };
    let space = match value.get("space") {
        None | Some(Json::Null) => None,
        Some(raw) => Some(
            raw.as_u64()
                .ok_or_else(|| format!("account {name}: space is not an unsigned integer"))?,
        ),
    };
    let data_pair = value.get("data").and_then(Json::as_arr).ok_or_else(|| {
        format!(
            "account {name}: data is not the [base64, \"base64\"] pair; \
                 JSON-encoded account data cannot be recorded as exact bytes"
        )
    })?;
    if data_pair.len() != 2 || data_pair[1].as_str() != Some("base64") {
        return Err(format!(
            "account {name}: data encoding is not \"base64\"; refusing to \
             guess at account bytes"
        ));
    }
    let encoded = data_pair[0]
        .as_str()
        .ok_or_else(|| format!("account {name}: base64 data is not a string"))?;
    // Empty data is spelled "" in base64 account encoding; the
    // strict decoder in block_export requires non-empty input
    // because wire transactions are never empty, so handle it here.
    let decoded_len = if encoded.is_empty() {
        0
    } else {
        base64_decoded_len(encoded)
            .map_err(|err| format!("account {name}: invalid base64 data: {err}"))?
    };
    if decoded_len > config.max_account_data_bytes {
        return Err(format!(
            "account {name}: data is {decoded_len} bytes, over the \
             configured per-account cap of {} bytes; refusing a \
             truncated snapshot (raise max_account_data_bytes to fetch it)",
            config.max_account_data_bytes
        ));
    }
    if total_so_far.saturating_add(decoded_len) > config.max_total_data_bytes {
        return Err(format!(
            "account {name}: data of {decoded_len} bytes would take the \
             fetch total to {} bytes, over the configured total cap of \
             {} bytes; refusing a partial fetch",
            total_so_far.saturating_add(decoded_len),
            config.max_total_data_bytes
        ));
    }
    let data = if encoded.is_empty() {
        Vec::new()
    } else {
        decode_base64(encoded)
            .map_err(|err| format!("account {name}: invalid base64 data: {err}"))?
    };
    if data.len() != decoded_len {
        return Err(format!(
            "account {name}: decoded data length {} does not match the \
             measured base64 length {decoded_len}",
            data.len()
        ));
    }
    if let Some(space) = space
        && space != data.len() as u64
    {
        return Err(format!(
            "account {name}: reported space {space} does not equal the \
             decoded data length {}; refusing inconsistent metadata",
            data.len()
        ));
    }
    Ok(Some(AccountSnapshot {
        lamports,
        owner,
        executable,
        rent_epoch,
        space,
        data,
    }))
}

/// Assemble provenance (counts measured from the slots, caveat
/// notes derived from what was actually found) around parsed slots.
fn finalize_fetch(
    config: &DevnetAccountsConfig,
    method: AccountRpcMethod,
    context: RpcContext,
    accounts: Vec<AccountSlot>,
) -> AccountFetch {
    let requested_count = accounts.len();
    let found_count = accounts.iter().filter(|slot| slot.exists()).count();
    let missing_count = requested_count - found_count;
    let total_data_bytes: usize = accounts
        .iter()
        .filter_map(|slot| slot.account.as_ref())
        .map(|account| account.data.len())
        .sum();
    let mut notes = vec![
        "read-only fetch from a single public endpoint; no proof or \
         cross-check was performed, so this records what the endpoint \
         reported, not independently verified chain state"
            .to_string(),
    ];
    match context.slot {
        Some(slot) => notes.push(format!(
            "account state is the state at context slot {slot} \
             (finalized commitment requested); it may change in later slots"
        )),
        None => notes.push(
            "endpoint did not report result.context.slot; the slot this \
             state belongs to is unknown"
                .to_string(),
        ),
    }
    if missing_count > 0 {
        // Bounded note (cache note cap is 512 chars).
        let missing: Vec<String> = accounts
            .iter()
            .filter(|slot| !slot.exists())
            .take(4)
            .map(|slot| slot.pubkey_base58())
            .collect();
        let more = missing_count.saturating_sub(missing.len());
        notes.push(format!(
            "{missing_count} of {requested_count} requested accounts do not \
             exist at the context slot: {}{}",
            missing.join(", "),
            if more > 0 {
                format!(" (+{more} more)")
            } else {
                String::new()
            }
        ));
    }
    // Aggregate per-account caveats so a maximal fetch stays
    // within the cache note cap.
    let mut invalid_alt: Vec<String> = Vec::new();
    let mut unfetched_programdata: Vec<String> = Vec::new();
    let mut invalid_loader: Vec<String> = Vec::new();
    for slot in &accounts {
        let Some(account) = &slot.account else {
            continue;
        };
        if account.is_lookup_table_owned() && decode_lookup_table(&account.data).is_err() {
            invalid_alt.push(slot.pubkey_base58());
        }
        if account.owner == BPF_LOADER_UPGRADEABLE_ID {
            match decode_upgradeable_loader_state(&account.data) {
                Ok(UpgradeableLoaderState::Program {
                    programdata_address,
                }) => {
                    if !accounts.iter().any(|s| s.pubkey == programdata_address) {
                        unfetched_programdata.push(format!(
                            "{}->{}",
                            slot.pubkey_base58(),
                            encode_base58_32(&programdata_address)
                        ));
                    }
                }
                Ok(_) => {}
                Err(_) => invalid_loader.push(slot.pubkey_base58()),
            }
        }
    }
    for (label, items) in [
        (
            "accounts owned by the Address Lookup Table program whose data does not decode as a lookup table",
            invalid_alt,
        ),
        (
            "programs whose programdata was not fetched (ELF not in this fetch)",
            unfetched_programdata,
        ),
        (
            "accounts owned by the upgradeable loader whose state does not decode",
            invalid_loader,
        ),
    ] {
        if !items.is_empty() {
            let shown = items.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            let more = items.len().saturating_sub(3);
            notes.push(format!(
                "{} {label}: {}{}",
                items.len(),
                shown,
                if more > 0 {
                    format!(" (+{more} more)")
                } else {
                    String::new()
                }
            ));
        }
    }
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: config.endpoint.clone(),
            cluster: "devnet".to_string(),
            fetched_at_label: config.fetched_at_label.clone(),
            method,
            context_slot: context.slot,
            api_version: context.api_version,
            requested_count,
            found_count,
            missing_count,
            total_data_bytes,
            notes,
        },
        accounts,
    }
}

fn parse_response_envelope(
    body: &[u8],
    method: AccountRpcMethod,
    config: &DevnetAccountsConfig,
) -> Result<Json, String> {
    if body.len() > config.max_response_bytes {
        return Err(format!(
            "{} response is {} bytes, over the {} byte cap; refusing to \
             parse an oversized response",
            method.as_str(),
            body.len(),
            config.max_response_bytes
        ));
    }
    let text = std::str::from_utf8(body)
        .map_err(|err| format!("{} response is not valid UTF-8: {err}", method.as_str()))?;
    parse_json(text).map_err(|err| format!("{} response is not valid JSON: {err}", method.as_str()))
}

/// Convert one `getAccountInfo` response body for `pubkey` into a
/// fetch. Offline and testable; caps are enforced here exactly as
/// on the live path. A `value: null` result is a missing account,
/// recorded as such, not an error.
pub fn parse_get_account_info_response(
    body: &[u8],
    pubkey: &[u8; 32],
    config: &DevnetAccountsConfig,
) -> Result<AccountFetch, String> {
    config.validate()?;
    validate_requested_keys(std::slice::from_ref(pubkey), config)?;
    let method = AccountRpcMethod::GetAccountInfo;
    let parsed = parse_response_envelope(body, method, config)?;
    let (value, context) = rpc_result(&parsed, method)?;
    let account = parse_account_value(value, pubkey, config, 0)?;
    Ok(finalize_fetch(
        config,
        method,
        context,
        vec![AccountSlot {
            pubkey: *pubkey,
            account,
        }],
    ))
}

/// Convert one `getMultipleAccounts` response body for `keys` (in
/// request order) into a fetch. The `value` array must have exactly
/// one entry per requested key; a shorter or longer array is
/// malformed, never zipped into a partial result.
pub fn parse_get_multiple_accounts_response(
    body: &[u8],
    keys: &[[u8; 32]],
    config: &DevnetAccountsConfig,
) -> Result<AccountFetch, String> {
    config.validate()?;
    validate_requested_keys(keys, config)?;
    let method = AccountRpcMethod::GetMultipleAccounts;
    let parsed = parse_response_envelope(body, method, config)?;
    let (value, context) = rpc_result(&parsed, method)?;
    let values = value
        .as_arr()
        .ok_or_else(|| "getMultipleAccounts result.value is not an array".to_string())?;
    if values.len() != keys.len() {
        return Err(format!(
            "getMultipleAccounts returned {} values for {} requested \
             accounts; refusing to guess which account each value \
             belongs to",
            values.len(),
            keys.len()
        ));
    }
    let mut accounts = Vec::with_capacity(keys.len());
    let mut total_so_far = 0usize;
    for (pubkey, account_value) in keys.iter().zip(values.iter()) {
        let account = parse_account_value(account_value, pubkey, config, total_so_far)?;
        if let Some(snapshot) = &account {
            total_so_far = total_so_far.saturating_add(snapshot.data.len());
        }
        accounts.push(AccountSlot {
            pubkey: *pubkey,
            account,
        });
    }
    Ok(finalize_fetch(config, method, context, accounts))
}

// Cache fixture format
//
// ```text
// hypercore-devnet-accounts 1
// endpoint https://api.devnet.solana.com
// cluster devnet
// fetched-at 2026-12-16T15:04:05Z
// method getMultipleAccounts
// context-slot 533729159
// api-version 2.1.0
// requested 2
// found 1
// missing 1
// total-data-bytes 36
// note <printable text, repeatable>
// account <pubkey-hex> missing
// account <pubkey-hex> present lamports=… owner=<hex> owner-base58=…
// executable=true rent-epoch=… space=… data-len=36
// data-sha256=<hex> data-hex=<hex or - for empty>
// end
// integrity <sha256 hex of every line above, including newlines>
// ```
//
// `context-slot`, `api-version`, `rent-epoch`, and `space` use the
// literal `unknown` when the endpoint did not report them. Parsing
// is strict and canonical: exact field order, exact counts, data
// length and hash verified against the hex, owner base58 verified
// against the owner hex, no duplicates, no trailing lines, and the
// integrity hash verified. The hash is tamper-evidence, not
// authentication (see module docs).

fn validate_notes(notes: &[String]) -> Result<(), String> {
    if notes.len() > MAX_NOTES {
        return Err(format!(
            "provenance has {} notes, over the maximum {MAX_NOTES}",
            notes.len()
        ));
    }
    for note in notes {
        if note.is_empty()
            || note.chars().count() > MAX_NOTE_CHARS
            || !note.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(format!(
                "provenance note must be 1-{MAX_NOTE_CHARS} printable ASCII \
                 characters on one line, got '{note}'"
            ));
        }
    }
    Ok(())
}

/// Internal consistency + bounds check shared by cache writing
/// (hard caps) and cache reading (the caller's config caps), so a
/// fetch that cannot be read back is never written.
fn validate_fetch(
    fetch: &AccountFetch,
    max_accounts: usize,
    max_account_data_bytes: usize,
    max_total_data_bytes: usize,
) -> Result<(), String> {
    let p = &fetch.provenance;
    validate_endpoint(&p.endpoint, "devnet")?;
    if p.cluster != "devnet" {
        return Err(format!(
            "provenance cluster must be 'devnet', got '{}'",
            p.cluster
        ));
    }
    validate_fetched_at_label(&p.fetched_at_label)?;
    if let Some(version) = &p.api_version {
        validate_api_version(version)?;
    }
    validate_notes(&p.notes)?;
    if fetch.accounts.is_empty() || fetch.accounts.len() > max_accounts {
        return Err(format!(
            "fetch holds {} accounts, outside 1..={max_accounts}",
            fetch.accounts.len()
        ));
    }
    if p.method == AccountRpcMethod::GetAccountInfo && fetch.accounts.len() != 1 {
        return Err(format!(
            "getAccountInfo fetch must hold exactly 1 account, holds {}",
            fetch.accounts.len()
        ));
    }
    let found = fetch.found();
    let missing = fetch.accounts.len() - found;
    let total_data_bytes: usize = fetch
        .accounts
        .iter()
        .filter_map(|slot| slot.account.as_ref())
        .map(|account| account.data.len())
        .sum();
    if p.requested_count != fetch.accounts.len()
        || p.found_count != found
        || p.missing_count != missing
        || p.total_data_bytes != total_data_bytes
    {
        return Err(format!(
            "provenance counts (requested {}, found {}, missing {}, \
             total-data-bytes {}) do not match the accounts \
             (requested {}, found {found}, missing {missing}, \
             total-data-bytes {total_data_bytes})",
            p.requested_count,
            p.found_count,
            p.missing_count,
            p.total_data_bytes,
            fetch.accounts.len()
        ));
    }
    if total_data_bytes > max_total_data_bytes {
        return Err(format!(
            "fetch total data {total_data_bytes} bytes is over the cap \
             of {max_total_data_bytes} bytes"
        ));
    }
    for (index, slot) in fetch.accounts.iter().enumerate() {
        if fetch.accounts[..index]
            .iter()
            .any(|earlier| earlier.pubkey == slot.pubkey)
        {
            return Err(format!(
                "fetch holds duplicate account {}",
                slot.pubkey_base58()
            ));
        }
        if let Some(account) = &slot.account {
            if account.data.len() > max_account_data_bytes {
                return Err(format!(
                    "account {} data is {} bytes, over the cap of \
                     {max_account_data_bytes} bytes",
                    slot.pubkey_base58(),
                    account.data.len()
                ));
            }
            if let Some(space) = account.space
                && space != account.data.len() as u64
            {
                return Err(format!(
                    "account {} space {space} does not equal its data \
                     length {}",
                    slot.pubkey_base58(),
                    account.data.len()
                ));
            }
        }
    }
    Ok(())
}

fn opt_u64_text(value: Option<u64>) -> String {
    value
        .map(|v| v.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

impl AccountFetch {
    /// Serialize to the cache fixture format. Fails rather than
    /// writing a file [`parse_account_cache`] would refuse:
    /// provenance must match the accounts, bounds are the hard caps.
    pub fn to_cache_text(&self) -> Result<String, String> {
        validate_fetch(
            self,
            HARD_MAX_ACCOUNTS,
            HARD_MAX_ACCOUNT_DATA_BYTES,
            HARD_MAX_TOTAL_DATA_BYTES,
        )?;
        let p = &self.provenance;
        let mut out = String::new();
        out.push_str("hypercore-devnet-accounts 1\n");
        out.push_str(&format!("endpoint {}\n", p.endpoint));
        out.push_str(&format!("cluster {}\n", p.cluster));
        out.push_str(&format!("fetched-at {}\n", p.fetched_at_label));
        out.push_str(&format!("method {}\n", p.method.as_str()));
        out.push_str(&format!("context-slot {}\n", opt_u64_text(p.context_slot)));
        out.push_str(&format!(
            "api-version {}\n",
            p.api_version.as_deref().unwrap_or("unknown")
        ));
        out.push_str(&format!("requested {}\n", p.requested_count));
        out.push_str(&format!("found {}\n", p.found_count));
        out.push_str(&format!("missing {}\n", p.missing_count));
        out.push_str(&format!("total-data-bytes {}\n", p.total_data_bytes));
        for note in &p.notes {
            out.push_str(&format!("note {note}\n"));
        }
        for slot in &self.accounts {
            match &slot.account {
                None => out.push_str(&format!("account {} missing\n", encode_hex(&slot.pubkey))),
                Some(account) => {
                    let data_hex = if account.data.is_empty() {
                        "-".to_string()
                    } else {
                        encode_hex(&account.data)
                    };
                    out.push_str(&format!(
                        "account {} present lamports={} owner={} \
                         owner-base58={} executable={} rent-epoch={} \
                         space={} data-len={} data-sha256={} data-hex={}\n",
                        encode_hex(&slot.pubkey),
                        account.lamports,
                        encode_hex(&account.owner),
                        account.owner_base58(),
                        account.executable,
                        opt_u64_text(account.rent_epoch),
                        opt_u64_text(account.space),
                        account.data.len(),
                        account.data_sha256_hex(),
                        data_hex
                    ));
                }
            }
        }
        out.push_str("end\n");
        let integrity = encode_hex(&shc_core::hash::sha256(out.as_bytes()));
        out.push_str(&format!("integrity {integrity}\n"));
        Ok(out)
    }
}

fn cache_err(line: usize, message: impl Into<String>) -> String {
    format!("devnet account cache line {}: {}", line + 1, message.into())
}

/// Canonical decimal u64: digits only, no sign, no leading zeros
/// unless the value is exactly `0` — one spelling per number.
fn parse_canonical_u64(text: &str) -> Option<u64> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse::<u64>().ok()
}

fn parse_opt_u64_text(text: &str) -> Option<Option<u64>> {
    if text == "unknown" {
        Some(None)
    } else {
        parse_canonical_u64(text).map(Some)
    }
}

fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    let bytes = crate::block_bundle::decode_hex(text).ok()?;
    bytes.try_into().ok()
}

fn next_cache_line<'a>(
    lines: &[&'a str],
    cursor: &mut usize,
    what: &str,
) -> Result<(usize, &'a str), String> {
    let line = lines
        .get(*cursor)
        .ok_or_else(|| format!("devnet account cache ends before {what}"))?;
    *cursor += 1;
    Ok((*cursor - 1, line))
}

fn cache_count_field(lines: &[&str], cursor: &mut usize, name: &str) -> Result<usize, String> {
    let (line_no, line) = next_cache_line(lines, cursor, name)?;
    let value = line
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix(' '))
        .filter(|value| !value.is_empty() && !value.contains(' '))
        .ok_or_else(|| cache_err(line_no, format!("expected '{name} <value>'")))?;
    let parsed = parse_canonical_u64(value)
        .ok_or_else(|| cache_err(line_no, format!("{name} must be a canonical u64")))?;
    usize::try_from(parsed).map_err(|_| cache_err(line_no, format!("{name} does not fit in usize")))
}

/// Read a cache fixture back, offline, under the config's bounds.
/// The config's endpoint/label are not required to match the file:
/// provenance travels in the file and is validated on its own
/// (devnet allowlist, label charset), while the config supplies the
/// account/data caps the reader is willing to accept.
pub fn parse_account_cache(
    text: &str,
    config: &DevnetAccountsConfig,
) -> Result<AccountFetch, String> {
    config.validate()?;
    // Size bounds before any per-line work: hex doubles data bytes.
    let max_text_bytes = config
        .max_total_data_bytes
        .saturating_mul(2)
        .saturating_add(64 * 1024);
    if text.len() > max_text_bytes {
        return Err(format!(
            "devnet account cache is {} bytes, over the {} byte bound \
             implied by the configured data caps",
            text.len(),
            max_text_bytes
        ));
    }
    if !text.ends_with('\n') || text.contains('\r') {
        return Err(
            "devnet account cache must use LF line endings and end with \
             a newline"
                .to_string(),
        );
    }
    let lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
    let max_lines = HARD_MAX_ACCOUNTS + MAX_NOTES + 16;
    if lines.len() > max_lines {
        return Err(format!(
            "devnet account cache has {} lines, over the maximum {max_lines}",
            lines.len()
        ));
    }
    let max_line_bytes = config
        .max_account_data_bytes
        .saturating_mul(2)
        .saturating_add(1024);
    for (index, line) in lines.iter().enumerate() {
        if line.is_empty() {
            return Err(cache_err(index, "blank lines are not allowed"));
        }
        if line.len() > max_line_bytes {
            return Err(cache_err(
                index,
                format!(
                    "line is {} bytes, over the {max_line_bytes} byte bound \
                     implied by the configured per-account data cap",
                    line.len()
                ),
            ));
        }
    }
    // Integrity is the last line and covers every byte before it.
    let (integrity_line, body_lines) = lines
        .split_last()
        .ok_or_else(|| "devnet account cache is empty".to_string())?;
    let integrity_hex = integrity_line
        .strip_prefix("integrity ")
        .ok_or_else(|| cache_err(lines.len() - 1, "last line must be 'integrity <hex>'"))?;
    let claimed_integrity = parse_hex32(integrity_hex)
        .ok_or_else(|| cache_err(lines.len() - 1, "integrity is not 64 lowercase hex chars"))?;
    let body_len = text.len() - integrity_line.len() - 1;
    let computed_integrity = shc_core::hash::sha256(&text.as_bytes()[..body_len]);
    if computed_integrity != claimed_integrity {
        return Err(format!(
            "devnet account cache integrity mismatch: file claims {}, \
             computed {}; the file was edited or corrupted (integrity \
             is tamper-evidence, not authentication)",
            encode_hex(&claimed_integrity),
            encode_hex(&computed_integrity)
        ));
    }

    let mut cursor = 0usize;
    let field = |line_no: usize, line: &str, name: &str| -> Result<String, String> {
        line.strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(' '))
            .filter(|value| !value.is_empty() && !value.contains(' '))
            .map(str::to_string)
            .ok_or_else(|| cache_err(line_no, format!("expected '{name} <value>'")))
    };

    let (line_no, line) = next_cache_line(body_lines, &mut cursor, "the header")?;
    if line != "hypercore-devnet-accounts 1" {
        return Err(cache_err(
            line_no,
            "first line must be 'hypercore-devnet-accounts 1'",
        ));
    }
    let (line_no, line) = next_cache_line(body_lines, &mut cursor, "endpoint")?;
    let endpoint = field(line_no, line, "endpoint")?;
    validate_endpoint(&endpoint, "devnet").map_err(|err| cache_err(line_no, err))?;
    let (line_no, line) = next_cache_line(body_lines, &mut cursor, "cluster")?;
    let cluster = field(line_no, line, "cluster")?;
    if cluster != "devnet" {
        return Err(cache_err(
            line_no,
            format!("cluster must be 'devnet', got '{cluster}'"),
        ));
    }
    let (line_no, line) = next_cache_line(body_lines, &mut cursor, "fetched-at")?;
    let fetched_at_label = field(line_no, line, "fetched-at")?;
    validate_fetched_at_label(&fetched_at_label).map_err(|err| cache_err(line_no, err))?;
    let (line_no, line) = next_cache_line(body_lines, &mut cursor, "method")?;
    let method_text = field(line_no, line, "method")?;
    let method = AccountRpcMethod::from_str(&method_text).ok_or_else(|| {
        cache_err(
            line_no,
            format!("method must be getAccountInfo or getMultipleAccounts, got '{method_text}'"),
        )
    })?;
    let (line_no, line) = next_cache_line(body_lines, &mut cursor, "context-slot")?;
    let context_slot = parse_opt_u64_text(&field(line_no, line, "context-slot")?)
        .ok_or_else(|| cache_err(line_no, "context-slot must be a canonical u64 or 'unknown'"))?;
    let (line_no, line) = next_cache_line(body_lines, &mut cursor, "api-version")?;
    let api_version_text = field(line_no, line, "api-version")?;
    let api_version = if api_version_text == "unknown" {
        None
    } else {
        validate_api_version(&api_version_text).map_err(|err| cache_err(line_no, err))?;
        Some(api_version_text)
    };
    let requested_count = cache_count_field(body_lines, &mut cursor, "requested")?;
    let found_count = cache_count_field(body_lines, &mut cursor, "found")?;
    let missing_count = cache_count_field(body_lines, &mut cursor, "missing")?;
    let total_data_bytes = cache_count_field(body_lines, &mut cursor, "total-data-bytes")?;
    if requested_count == 0 || requested_count > config.max_accounts {
        return Err(format!(
            "devnet account cache requested count {requested_count} is \
             outside 1..={} (configured cap)",
            config.max_accounts
        ));
    }

    let mut notes = Vec::new();
    while let Some(line) = body_lines.get(cursor) {
        let Some(note) = line.strip_prefix("note ") else {
            break;
        };
        notes.push(note.to_string());
        cursor += 1;
    }
    validate_notes(&notes)?;

    let mut accounts = Vec::with_capacity(requested_count);
    for _ in 0..requested_count {
        let (line_no, line) = next_cache_line(body_lines, &mut cursor, "an account line")?;
        accounts.push(parse_cache_account_line(line_no, line, config)?);
    }
    let (line_no, line) = next_cache_line(body_lines, &mut cursor, "'end'")?;
    if line != "end" {
        return Err(cache_err(line_no, "expected 'end' after the account lines"));
    }
    if cursor != body_lines.len() {
        return Err(cache_err(
            cursor,
            "unexpected lines after 'end' (only the integrity line may follow)",
        ));
    }

    let fetch = AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint,
            cluster,
            fetched_at_label,
            method,
            context_slot,
            api_version,
            requested_count,
            found_count,
            missing_count,
            total_data_bytes,
            notes,
        },
        accounts,
    };
    validate_fetch(
        &fetch,
        config.max_accounts,
        config.max_account_data_bytes,
        config.max_total_data_bytes,
    )?;
    Ok(fetch)
}

fn parse_cache_account_line(
    line_no: usize,
    line: &str,
    config: &DevnetAccountsConfig,
) -> Result<AccountSlot, String> {
    let tokens: Vec<&str> = line.split(' ').collect();
    if tokens.len() < 3 || tokens[0] != "account" || tokens.iter().any(|t| t.is_empty()) {
        return Err(cache_err(
            line_no,
            "expected 'account <pubkey-hex> missing' or 'account \
             <pubkey-hex> present …'",
        ));
    }
    let pubkey = parse_hex32(tokens[1])
        .ok_or_else(|| cache_err(line_no, "account pubkey is not 64 lowercase hex chars"))?;
    match tokens[2] {
        "missing" => {
            if tokens.len() != 3 {
                return Err(cache_err(line_no, "missing account line has extra fields"));
            }
            Ok(AccountSlot {
                pubkey,
                account: None,
            })
        }
        "present" => {
            // Exact field set, exact order: one canonical spelling.
            let names = [
                "lamports",
                "owner",
                "owner-base58",
                "executable",
                "rent-epoch",
                "space",
                "data-len",
                "data-sha256",
                "data-hex",
            ];
            if tokens.len() != 3 + names.len() {
                return Err(cache_err(
                    line_no,
                    format!(
                        "present account line must have exactly {} fields",
                        names.len()
                    ),
                ));
            }
            let mut values: Vec<&str> = Vec::with_capacity(names.len());
            for (token, name) in tokens[3..].iter().zip(names.iter()) {
                let value = token
                    .strip_prefix(name)
                    .and_then(|rest| rest.strip_prefix('='))
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        cache_err(line_no, format!("expected field '{name}=<value>'"))
                    })?;
                values.push(value);
            }
            let lamports = parse_canonical_u64(values[0])
                .ok_or_else(|| cache_err(line_no, "lamports is not a canonical u64"))?;
            let owner = parse_hex32(values[1])
                .ok_or_else(|| cache_err(line_no, "owner is not 64 lowercase hex chars"))?;
            if values[2] != encode_base58_32(&owner) {
                return Err(cache_err(
                    line_no,
                    format!(
                        "owner-base58 '{}' does not match owner {}",
                        values[2],
                        encode_base58_32(&owner)
                    ),
                ));
            }
            let executable = match values[3] {
                "true" => true,
                "false" => false,
                other => {
                    return Err(cache_err(
                        line_no,
                        format!("executable must be true or false, got '{other}'"),
                    ));
                }
            };
            let rent_epoch = parse_opt_u64_text(values[4]).ok_or_else(|| {
                cache_err(line_no, "rent-epoch must be a canonical u64 or 'unknown'")
            })?;
            let space = parse_opt_u64_text(values[5])
                .ok_or_else(|| cache_err(line_no, "space must be a canonical u64 or 'unknown'"))?;
            let data_len = parse_canonical_u64(values[6])
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| cache_err(line_no, "data-len is not a canonical u64"))?;
            if data_len > config.max_account_data_bytes {
                return Err(cache_err(
                    line_no,
                    format!(
                        "data-len {data_len} is over the configured \
                         per-account cap of {} bytes",
                        config.max_account_data_bytes
                    ),
                ));
            }
            let claimed_hash = parse_hex32(values[7])
                .ok_or_else(|| cache_err(line_no, "data-sha256 is not 64 lowercase hex chars"))?;
            let data = if values[8] == "-" {
                Vec::new()
            } else {
                crate::block_bundle::decode_hex(values[8])
                    .map_err(|err| cache_err(line_no, format!("data-hex is invalid: {err}")))?
            };
            if data.len() != data_len {
                return Err(cache_err(
                    line_no,
                    format!(
                        "data-hex decodes to {} bytes but data-len says {data_len}",
                        data.len()
                    ),
                ));
            }
            if shc_core::hash::sha256(&data) != claimed_hash {
                return Err(cache_err(
                    line_no,
                    "data-sha256 does not match the data-hex bytes",
                ));
            }
            Ok(AccountSlot {
                pubkey,
                account: Some(AccountSnapshot {
                    lamports,
                    owner,
                    executable,
                    rent_epoch,
                    space,
                    data,
                }),
            })
        }
        other => Err(cache_err(
            line_no,
            format!("account state must be 'missing' or 'present', got '{other}'"),
        )),
    }
}

// Rendering: human report and summary JSON (no data bytes; hashes only)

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

/// Classification label for one slot, derived from owner/executable
/// and strict decoding — never from the endpoint's say-so.
fn slot_kind(slot: &AccountSlot) -> &'static str {
    let Some(account) = &slot.account else {
        return "missing";
    };
    if account.is_lookup_table_owned() {
        return if decode_lookup_table(&account.data).is_ok() {
            "lookup-table"
        } else {
            "lookup-table-invalid"
        };
    }
    if account.owner == BPF_LOADER_UPGRADEABLE_ID {
        return match decode_upgradeable_loader_state(&account.data) {
            Ok(UpgradeableLoaderState::Program { .. }) => "program-upgradeable",
            Ok(UpgradeableLoaderState::ProgramData { .. }) => "programdata",
            Ok(UpgradeableLoaderState::Buffer { .. }) => "program-buffer",
            Ok(UpgradeableLoaderState::Uninitialized { .. }) => "loader-uninitialized",
            Err(_) => "loader-state-invalid",
        };
    }
    if account.executable {
        return match LoaderKind::from_owner(&account.owner) {
            LoaderKind::Native => "program-native",
            LoaderKind::BpfLoaderV1 | LoaderKind::BpfLoaderV2 => "program-bpf-loader",
            LoaderKind::Upgradeable => "program-upgradeable",
            LoaderKind::Other => "executable-other-owner",
        };
    }
    "ordinary"
}

impl AccountFetch {
    /// Human report: exact counts, per-account kind/owner/hash, and
    /// the trust limits. Data bytes themselves are in the cache
    /// text, not here.
    pub fn to_human(&self) -> String {
        let p = &self.provenance;
        let a = self.accounting();
        let mut out = String::new();
        out.push_str(
            "devnet accounts (read-only: getAccountInfo/getMultipleAccounts; \
             no keys, no funds, no transaction sent, not a validator join)\n",
        );
        out.push_str(&format!("  endpoint: {}\n", p.endpoint));
        out.push_str(&format!("  fetched-at: {}\n", p.fetched_at_label));
        out.push_str(&format!(
            "  method: {}  context-slot: {}  api-version: {}\n",
            p.method.as_str(),
            opt_u64_text(p.context_slot),
            p.api_version.as_deref().unwrap_or("unknown")
        ));
        out.push_str(&format!(
            "  accounts: requested={} found={} missing={} executable={} \
             total-lamports={} total-data-bytes={}\n",
            a.requested, a.found, a.missing, a.executable, a.total_lamports, a.total_data_bytes
        ));
        out.push_str(&format!(
            "  lookup-tables: {} ({} addresses, {} invalid)  programs: \
             native={} bpf-loader={} upgradeable={} other-owner={}  \
             programdata: {} ({} ELF bytes)\n",
            a.lookup_tables,
            a.lookup_table_addresses,
            a.invalid_lookup_tables,
            a.native_programs,
            a.bpf_loader_programs,
            a.upgradeable_programs,
            a.other_executable_owner,
            a.programdata_accounts,
            a.programdata_elf_bytes
        ));
        for slot in &self.accounts {
            match &slot.account {
                None => out.push_str(&format!("  {} missing\n", slot.pubkey_base58())),
                Some(account) => {
                    out.push_str(&format!(
                        "  {} {} owner={} executable={} lamports={} \
                         data-len={} data-sha256={}\n",
                        slot.pubkey_base58(),
                        slot_kind(slot),
                        account.owner_base58(),
                        account.executable,
                        account.lamports,
                        account.data.len(),
                        account.data_sha256_hex()
                    ));
                    if let Ok(table) = slot.lookup_table() {
                        out.push_str(&format!(
                            "    lookup-table: addresses={} authority={} \
                             deactivation-slot={} last-extended-slot={} \
                             last-extended-start-index={}\n",
                            table.addresses.len(),
                            table
                                .authority
                                .map(|key| encode_base58_32(&key))
                                .unwrap_or_else(|| "none (frozen)".to_string()),
                            table.deactivation_slot,
                            table.last_extended_slot,
                            table.last_extended_slot_start_index
                        ));
                    }
                }
            }
        }
        for note in &p.notes {
            out.push_str(&format!("  note: {note}\n"));
        }
        out
    }

    /// Deterministic JSON summary (fixed key order): provenance,
    /// accounting, and per-account metadata with data hashes,
    /// lookup-table addresses, and program state. Raw data bytes
    /// are deliberately absent; the cache text carries them.
    pub fn to_summary_json(&self) -> String {
        let p = &self.provenance;
        let a = self.accounting();
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"format\": \"hypercore-devnet-accounts-summary 1\",\n");
        out.push_str(
            "  \"mode\": \"read-only (getAccountInfo/getMultipleAccounts; \
             no keys, no funds, no transaction sent, not a validator join)\",\n",
        );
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
        out.push_str(&format!("  \"method\": \"{}\",\n", p.method.as_str()));
        out.push_str(&format!(
            "  \"context_slot\": {},\n",
            json_opt_u64(p.context_slot)
        ));
        out.push_str(&format!(
            "  \"api_version\": {},\n",
            json_opt_string(&p.api_version)
        ));
        out.push_str(&format!(
            "  \"accounting\": {{\"requested\": {}, \"found\": {}, \
             \"missing\": {}, \"executable\": {}, \"non_executable\": {}, \
             \"total_lamports\": {}, \"total_data_bytes\": {}, \
             \"lookup_tables\": {}, \"lookup_table_addresses\": {}, \
             \"invalid_lookup_tables\": {}, \"native_programs\": {}, \
             \"bpf_loader_programs\": {}, \"upgradeable_programs\": {}, \
             \"other_executable_owner\": {}, \"programdata_accounts\": {}, \
             \"programdata_elf_bytes\": {}}},\n",
            a.requested,
            a.found,
            a.missing,
            a.executable,
            a.non_executable,
            a.total_lamports,
            a.total_data_bytes,
            a.lookup_tables,
            a.lookup_table_addresses,
            a.invalid_lookup_tables,
            a.native_programs,
            a.bpf_loader_programs,
            a.upgradeable_programs,
            a.other_executable_owner,
            a.programdata_accounts,
            a.programdata_elf_bytes
        ));
        out.push_str("  \"by_owner\": [");
        for (index, (owner, count, bytes)) in a.by_owner.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!(
                "{{\"owner\": \"{}\", \"accounts\": {count}, \"data_bytes\": {bytes}}}",
                encode_base58_32(owner)
            ));
        }
        out.push_str("],\n");
        out.push_str("  \"notes\": [");
        let notes: Vec<String> = p
            .notes
            .iter()
            .map(|note| format!("\"{}\"", json_escape(note)))
            .collect();
        out.push_str(&notes.join(", "));
        out.push_str("],\n");
        out.push_str("  \"accounts\": [");
        for (index, slot) in self.accounts.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str("\n    {");
            out.push_str(&format!(
                "\"pubkey\": \"{}\", \"pubkey_hex\": \"{}\", \"kind\": \"{}\"",
                slot.pubkey_base58(),
                encode_hex(&slot.pubkey),
                slot_kind(slot)
            ));
            match &slot.account {
                None => out.push_str(", \"exists\": false"),
                Some(account) => {
                    out.push_str(&format!(
                        ", \"exists\": true, \"lamports\": {}, \
                         \"owner\": \"{}\", \"owner_hex\": \"{}\", \
                         \"executable\": {}, \"rent_epoch\": {}, \
                         \"space\": {}, \"data_len\": {}, \
                         \"data_sha256\": \"{}\"",
                        account.lamports,
                        account.owner_base58(),
                        encode_hex(&account.owner),
                        account.executable,
                        json_opt_u64(account.rent_epoch),
                        json_opt_u64(account.space),
                        account.data.len(),
                        account.data_sha256_hex()
                    ));
                    if account.is_lookup_table_owned() {
                        match decode_lookup_table(&account.data) {
                            Ok(table) => {
                                let addresses: Vec<String> = table
                                    .addresses
                                    .iter()
                                    .map(|key| format!("\"{}\"", encode_base58_32(key)))
                                    .collect();
                                out.push_str(&format!(
                                    ", \"lookup_table\": {{\"authority\": {}, \
                                     \"deactivation_slot\": {}, \
                                     \"last_extended_slot\": {}, \
                                     \"last_extended_slot_start_index\": {}, \
                                     \"addresses\": [{}]}}",
                                    table
                                        .authority
                                        .map(|key| format!("\"{}\"", encode_base58_32(&key)))
                                        .unwrap_or_else(|| "null".to_string()),
                                    table.deactivation_slot,
                                    table.last_extended_slot,
                                    table.last_extended_slot_start_index,
                                    addresses.join(", ")
                                ));
                            }
                            Err(err) => out.push_str(&format!(
                                ", \"lookup_table_error\": \"{}\"",
                                json_escape(&err)
                            )),
                        }
                    }
                    if account.owner == BPF_LOADER_UPGRADEABLE_ID {
                        match decode_upgradeable_loader_state(&account.data) {
                            Ok(state) => {
                                out.push_str(&format!(
                                    ", \"loader_state\": \"{}\"",
                                    state.kind_str()
                                ));
                                match &state {
                                    UpgradeableLoaderState::Program {
                                        programdata_address,
                                    } => out.push_str(&format!(
                                        ", \"programdata_address\": \"{}\"",
                                        encode_base58_32(programdata_address)
                                    )),
                                    UpgradeableLoaderState::ProgramData {
                                        slot: deployed_slot,
                                        upgrade_authority,
                                        elf_len,
                                        elf_sha256,
                                    } => out.push_str(&format!(
                                        ", \"deployed_slot\": {deployed_slot}, \
                                         \"upgrade_authority\": {}, \
                                         \"elf_len\": {elf_len}, \
                                         \"elf_sha256\": \"{}\"",
                                        upgrade_authority
                                            .map(|key| format!("\"{}\"", encode_base58_32(&key)))
                                            .unwrap_or_else(|| "null".to_string()),
                                        encode_hex(elf_sha256)
                                    )),
                                    UpgradeableLoaderState::Buffer {
                                        authority,
                                        elf_len,
                                        elf_sha256,
                                    } => out.push_str(&format!(
                                        ", \"buffer_authority\": {}, \
                                         \"elf_len\": {elf_len}, \
                                         \"elf_sha256\": \"{}\"",
                                        authority
                                            .map(|key| format!("\"{}\"", encode_base58_32(&key)))
                                            .unwrap_or_else(|| "null".to_string()),
                                        encode_hex(elf_sha256)
                                    )),
                                    UpgradeableLoaderState::Uninitialized { .. } => {}
                                }
                            }
                            Err(err) => out.push_str(&format!(
                                ", \"loader_state_error\": \"{}\"",
                                json_escape(&err)
                            )),
                        }
                    }
                }
            }
            out.push('}');
        }
        if !self.accounts.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }
}

// Live fetch (curl subprocess, single request, bounded, no retry)

/// One `getAccountInfo` JSON-RPC request body. The only interpolated
/// value is a base58 key this module encoded, so no caller text
/// reaches the body. Finalized commitment, base64 data, no
/// `dataSlice` (full data or an exact cap blocker).
pub fn get_account_info_request_body(pubkey: &[u8; 32]) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getAccountInfo\",\
         \"params\":[\"{}\",{{\"encoding\":\"base64\",\
         \"commitment\":\"finalized\"}}]}}",
        encode_base58_32(pubkey)
    )
}

/// One `getMultipleAccounts` JSON-RPC request body, same rules as
/// [`get_account_info_request_body`]. Key-list validation (count,
/// duplicates) happens in the fetch/parse functions against the
/// config; this builder only formats.
pub fn get_multiple_accounts_request_body(keys: &[[u8; 32]]) -> String {
    get_multiple_accounts_request_body_with_min_context_slot(keys, None)
}

/// Same body plus `minContextSlot` when given. Honest semantics:
/// `minContextSlot` is a lower bound only — the endpoint answers
/// from a bank at or after that slot, never from a historical
/// slot — so it can refuse stale state but cannot by itself prove
/// the answer is the exact parent-slot snapshot. Callers that need
/// an exact pre-state must still check `result.context.slot`
/// against the parent slot (see [`fetch_pre_state`]).
pub fn get_multiple_accounts_request_body_with_min_context_slot(
    keys: &[[u8; 32]],
    min_context_slot: Option<u64>,
) -> String {
    let spelled: Vec<String> = keys
        .iter()
        .map(|key| format!("\"{}\"", encode_base58_32(key)))
        .collect();
    let min_context = match min_context_slot {
        Some(slot) => format!(",\"minContextSlot\":{slot}"),
        None => String::new(),
    };
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getMultipleAccounts\",\
         \"params\":[[{}],{{\"encoding\":\"base64\",\
         \"commitment\":\"finalized\"{min_context}}}]}}",
        spelled.join(",")
    )
}

/// POST one request body through curl and return the response body,
/// enforcing the size cap while reading. No shell: arguments are an
/// array, the endpoint was allowlist-validated and is passed after
/// `--`, redirects are refused, and the protocol is pinned to https
/// both ways. Same pattern as `block_export`'s private `rpc_post`.
fn rpc_post(config: &DevnetAccountsConfig, body: &str, what: &str) -> Result<Vec<u8>, String> {
    let timeout = config.timeout_secs.to_string();
    let connect_timeout = config.timeout_secs.min(10).to_string();
    let max_filesize = config.max_response_bytes.to_string();
    // Pin curl resolution; never search PATH.
    let curl_path = ["/usr/bin/curl", "/bin/curl", "/usr/local/bin/curl"]
        .into_iter()
        .find(|candidate| std::path::Path::new(candidate).exists())
        .ok_or_else(|| {
            format!(
                "devnet accounts blocker: no curl at a pinned path \
                 (/usr/bin/curl, /bin/curl, /usr/local/bin/curl) for {what}"
            )
        })?;
    // Proxy env is cleared by default so the environment cannot
    // alter TLS or routing. Operators whose egress requires a
    // proxy opt in explicitly with HYPERCORE_ALLOW_ENV_PROXY=1
    // (same opt-in as `block_export`/`census`); TLS verification
    // and https pinning still apply.
    let allow_env_proxy = std::env::var("HYPERCORE_ALLOW_ENV_PROXY").is_ok_and(|v| v == "1");
    let mut command = Command::new(curl_path);
    // -q: ignore ~/.curlrc/CURL_HOME.
    command.env_remove("CURL_HOME");
    if !allow_env_proxy {
        for key in [
            "http_proxy",
            "https_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "all_proxy",
            "ALL_PROXY",
            "no_proxy",
            "NO_PROXY",
        ] {
            command.env_remove(key);
        }
    }
    let mut args: Vec<&str> = vec!["-q", "-sS"];
    if !allow_env_proxy {
        args.extend(["--noproxy", "*"]);
    }
    args.extend([
        "--write-out",
        "\n%{http_code}",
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
    ]);
    let mut child = command
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("devnet accounts blocker: could not run curl for {what}: {err}"))?;

    // Drain stderr concurrently (bounded) so a chatty curl
    // cannot deadlock against a full stderr pipe. Builder spawn:
    // a spawn failure kills the child and returns the usual
    // blocker error instead of panicking with curl left running.
    let stderr_thread = match child.stderr.take() {
        Some(mut pipe) => {
            match std::thread::Builder::new()
                .name("hypercore-curl-stderr".to_string())
                .spawn(move || {
                    let mut kept = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        match pipe.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if kept.len() < 4096 {
                                    let take = n.min(4096 - kept.len());
                                    kept.extend_from_slice(&buf[..take]);
                                }
                            }
                        }
                    }
                    String::from_utf8_lossy(&kept).into_owned()
                }) {
                Ok(thread) => Some(thread),
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "devnet accounts blocker: could not spawn stderr drain for {what}: {err}"
                    ));
                }
            }
        }
        None => None,
    };

    // The request body is a few hundred bytes; writing it before
    // reading stdout cannot deadlock on pipe capacity.
    let write_result = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(body.as_bytes()),
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "devnet accounts blocker: curl stdin was not piped for {what}"
            ));
        }
    };
    if let Err(err) = write_result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "devnet accounts blocker: could not send {what} request body to curl: {err}"
        ));
    }

    let mut stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "devnet accounts blocker: curl stdout was not piped for {what}"
            ));
        }
    };
    let mut response = Vec::new();
    let read_result = stdout
        .by_ref()
        .take(config.max_response_bytes as u64 + 16)
        .read_to_end(&mut response);
    if let Err(err) = read_result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "devnet accounts blocker: could not read {what} response from curl: {err}"
        ));
    }
    if response.len() > config.max_response_bytes + 8 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "devnet accounts blocker: {what} response exceeds the {} byte \
             cap; refusing an oversized response",
            config.max_response_bytes
        ));
    }
    let status = child
        .wait()
        .map_err(|err| format!("devnet accounts blocker: curl for {what} did not exit: {err}"))?;
    let stderr = stderr_thread
        .and_then(|thread| thread.join().ok())
        .unwrap_or_default();
    if !status.success() {
        return Err(format!(
            "devnet accounts blocker: curl {what} to {} failed with {status}: {}",
            config.endpoint,
            stderr.trim()
        ));
    }
    // HTTP status appended by --write-out must be 2xx.
    let text = String::from_utf8_lossy(&response);
    let Some((body_text, code_text)) = text.rsplit_once('\n') else {
        return Err(format!(
            "devnet accounts blocker: curl {what} response missing HTTP status"
        ));
    };
    let http_code: u32 = code_text.trim().parse().map_err(|_| {
        format!("devnet accounts blocker: curl {what} response has unreadable HTTP status")
    })?;
    if !(200..300).contains(&http_code) {
        return Err(format!(
            "devnet accounts blocker: {what} HTTP status {http_code} from {}",
            config.endpoint
        ));
    }
    Ok(body_text.as_bytes().to_vec())
}

/// Fetch one account with a single read-only `getAccountInfo`
/// request. The error string is the exact blocker (invalid config,
/// curl failure, RPC error, oversized or malformed response). A
/// missing account is a successful fetch with `account: None`.
pub fn fetch_account(
    config: &DevnetAccountsConfig,
    pubkey: &[u8; 32],
) -> Result<AccountFetch, String> {
    config.validate()?;
    validate_requested_keys(std::slice::from_ref(pubkey), config)?;
    let body = get_account_info_request_body(pubkey);
    let response = rpc_post(
        config,
        &body,
        &format!("getAccountInfo {}", encode_base58_32(pubkey)),
    )?;
    parse_get_account_info_response(&response, pubkey, config)
        .map_err(|err| format!("devnet accounts blocker: {err}"))
}

/// Fetch a few accounts with a single read-only
/// `getMultipleAccounts` request, so every account in the result
/// belongs to the same context slot. Validation (count, duplicates,
/// caps) runs before any network call; there is no retry.
pub fn fetch_accounts(
    config: &DevnetAccountsConfig,
    keys: &[[u8; 32]],
) -> Result<AccountFetch, String> {
    fetch_accounts_with_min_context_slot(config, keys, None)
}

/// [`fetch_accounts`] with a `minContextSlot` lower bound. If the
/// endpoint has not reached that slot it answers with an RPC
/// error, surfaced verbatim as the blocker; if it has passed it,
/// the context slot in the result is the exact slot the state
/// belongs to and may be later than the bound.
pub fn fetch_accounts_with_min_context_slot(
    config: &DevnetAccountsConfig,
    keys: &[[u8; 32]],
    min_context_slot: Option<u64>,
) -> Result<AccountFetch, String> {
    config.validate()?;
    validate_requested_keys(keys, config)?;
    let body = get_multiple_accounts_request_body_with_min_context_slot(keys, min_context_slot);
    let response = rpc_post(
        config,
        &body,
        &format!("getMultipleAccounts ({} accounts)", keys.len()),
    )?;
    parse_get_multiple_accounts_response(&response, keys, config)
        .map_err(|err| format!("devnet accounts blocker: {err}"))
}

// Real pre-state fetch / verify model (offline-testable)

/// Hard cap on accounts in one pre-state requirement. A block's
/// covered subset touches far fewer; the cap keeps a fetch plan
/// polite and bounded (batches of at most the config cap each).
pub const MAX_PRESTATE_ACCOUNTS: usize = 1024;

/// What a real (non-synthetic) replay pre-state must contain: the
/// exact account keys, the block slot they must predate, and a
/// provenance label. Built and validated offline; fetching is the
/// caller's explicit, separate step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreStateRequirement {
    pub keys: Vec<[u8; 32]>,
    pub block_slot: u64,
    /// Exact parent slot the state must belong to, when known from
    /// `getBlock`'s `parentSlot` (see `crate::block_export`). The
    /// parent of a produced block is the previous produced slot,
    /// which is `block_slot - 1` only when no slot was skipped.
    /// `None` keeps the strict default: parent is `block_slot - 1`.
    pub parent_slot: Option<u64>,
    pub label: String,
}

impl PreStateRequirement {
    pub fn new(
        keys: Vec<[u8; 32]>,
        block_slot: u64,
        label: impl Into<String>,
    ) -> Result<PreStateRequirement, String> {
        let label = label.into();
        if keys.is_empty() {
            return Err("pre-state requirement needs at least one account key".to_string());
        }
        if keys.len() > MAX_PRESTATE_ACCOUNTS {
            return Err(format!(
                "pre-state requirement has {} keys, over the cap of {MAX_PRESTATE_ACCOUNTS}",
                keys.len()
            ));
        }
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].contains(key) {
                return Err(format!(
                    "pre-state requirement key {} is a duplicate",
                    encode_base58_32(key)
                ));
            }
        }
        if label.trim().is_empty() {
            return Err("pre-state requirement needs a provenance label".to_string());
        }
        Ok(PreStateRequirement {
            keys,
            block_slot,
            parent_slot: None,
            label,
        })
    }

    /// Requirement with an explicit parent slot, for a block whose
    /// `parentSlot` (from `getBlock`) is below `block_slot - 1`
    /// because intervening slots were skipped. State at that exact
    /// parent slot is the block's true pre-state; state at any
    /// other slot is still refused.
    pub fn with_parent_slot(
        keys: Vec<[u8; 32]>,
        block_slot: u64,
        parent_slot: u64,
        label: impl Into<String>,
    ) -> Result<PreStateRequirement, String> {
        if parent_slot >= block_slot {
            return Err(format!(
                "pre-state parent slot {parent_slot} is not before block slot {block_slot}"
            ));
        }
        let mut requirement = PreStateRequirement::new(keys, block_slot, label)?;
        requirement.parent_slot = Some(parent_slot);
        Ok(requirement)
    }

    /// The one context slot a usable fetch must report: the
    /// explicit parent slot, else `block_slot - 1`. `None` only
    /// for block slot 0 with no explicit parent (no parent exists).
    pub fn effective_parent_slot(&self) -> Option<u64> {
        self.parent_slot.or_else(|| self.block_slot.checked_sub(1))
    }
}

/// A bounded fetch plan: sequential `getMultipleAccounts` batches,
/// each within the config cap. Planning performs no network call.
///
/// Honest limit, stated in `warnings`: `getAccountInfo` /
/// `getMultipleAccounts` have no historical-slot parameter, so a
/// fetch returns state at its context slot. It is a usable
/// pre-state for `block_slot` only if every batch's context slot
/// is the same slot and strictly before `block_slot` — in
/// practice that means fetching before the block exists (or for a
/// future replay), never reconstructing a historical block's
/// pre-state after the fact from this endpoint.: usable only
/// at exactly the parent slot `block_slot - 1`; older state may
/// miss intervening blocks and is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreStateFetchPlan {
    pub batches: Vec<Vec<[u8; 32]>>,
    pub block_slot: u64,
    pub warnings: Vec<String>,
}

pub fn plan_pre_state_fetch(
    requirement: &PreStateRequirement,
    config: &DevnetAccountsConfig,
) -> Result<PreStateFetchPlan, String> {
    config.validate()?;
    let batches: Vec<Vec<[u8; 32]>> = requirement
        .keys
        .chunks(config.max_accounts)
        .map(|chunk| chunk.to_vec())
        .collect();
    let parent_text = match requirement.effective_parent_slot() {
        Some(parent) => parent.to_string(),
        None => "none (block slot 0 has no parent)".to_string(),
    };
    let mut warnings = vec![format!(
        "getMultipleAccounts has no historical-slot parameter: fetched state is at the \
         response context slot and is a usable pre-state only if that slot is exactly \
         the parent slot ({parent_text}); minContextSlot is a lower bound, not an \
         exact-slot selector"
    )];
    if batches.len() > 1 {
        warnings.push(format!(
            "{} sequential batches: all batches must land on the same context slot, \
             or the combined state is not one snapshot and verification refuses it",
            batches.len()
        ));
    }
    Ok(PreStateFetchPlan {
        batches,
        block_slot: requirement.block_slot,
        warnings,
    })
}

/// Verification of fetched batches against a requirement. `usable`
/// is true only with zero blockers. Missing accounts (endpoint
/// reported absence) are data, listed in `absent_keys`, not
/// blockers: replay treats them as absent, exactly as reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreStateVerification {
    pub usable: bool,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    /// Distinct context slots across batches, sorted.
    pub context_slots: Vec<u64>,
    pub found: usize,
    /// Required keys reported absent.
    pub absent_keys: Vec<[u8; 32]>,
    /// Unexpected keys reported absent (not counted absent).
    pub unexpected_absent_keys: Vec<[u8; 32]>,
    pub unrequested_required_keys: Vec<[u8; 32]>,
    pub unexpected_keys: Vec<[u8; 32]>,
}

/// Verify fetched batches as a pre-state for the requirement.
/// Pure/offline: operates on already-fetched (or cache-parsed)
/// [`AccountFetch`] values, so tests need no network.
pub fn verify_pre_state_fetches(
    fetches: &[AccountFetch],
    requirement: &PreStateRequirement,
) -> PreStateVerification {
    let mut blockers = Vec::new();
    let mut warnings = Vec::new();
    if fetches.is_empty() {
        blockers.push("no account fetches supplied".to_string());
    }
    let mut context_slots: Vec<u64> = Vec::new();
    let mut seen: Vec<[u8; 32]> = Vec::new();
    let mut absent_keys = Vec::new();
    let mut unexpected_absent_keys = Vec::new();
    let mut unexpected_keys = Vec::new();
    let mut found = 0usize;
    for (batch, fetch) in fetches.iter().enumerate() {
        // Hand-built fetches must pass the same validation as
        // cache-parsed ones.
        if let Err(err) = validate_fetch(
            fetch,
            HARD_MAX_ACCOUNTS,
            HARD_MAX_ACCOUNT_DATA_BYTES,
            HARD_MAX_TOTAL_DATA_BYTES,
        ) {
            blockers.push(format!("batch {batch} fetch is invalid: {err}"));
        }
        if fetch.provenance.cluster != "devnet" {
            blockers.push(format!(
                "batch {batch} cluster is '{}', not devnet",
                fetch.provenance.cluster
            ));
        }
        match fetch.provenance.context_slot {
            None => blockers.push(format!(
                "batch {batch} reports no context slot; state slot is unknown, \
                 so it cannot be proven to predate block slot {}",
                requirement.block_slot
            )),
            Some(slot) => {
                if !context_slots.contains(&slot) {
                    context_slots.push(slot);
                }
                if slot >= requirement.block_slot {
                    blockers.push(format!(
                        "batch {batch} context slot {slot} is not before block slot {}; \
                         the state may already include the block's effects and is \
                         not a pre-state for it",
                        requirement.block_slot
                    ));
                } else if requirement.effective_parent_slot() != Some(slot) {
                    blockers.push(format!(
                        "batch {batch} context slot {slot} is not the parent slot {} \
                         of block slot {}; stale pre-state may miss intervening blocks",
                        requirement
                            .effective_parent_slot()
                            .map(|parent| parent.to_string())
                            .unwrap_or_else(|| "none".to_string()),
                        requirement.block_slot
                    ));
                }
            }
        }
        for slot in &fetch.accounts {
            if seen.contains(&slot.pubkey) {
                blockers.push(format!(
                    "account {} fetched more than once; batches disagree on one snapshot",
                    encode_base58_32(&slot.pubkey)
                ));
                continue;
            }
            seen.push(slot.pubkey);
            let required = requirement.keys.contains(&slot.pubkey);
            if !required {
                unexpected_keys.push(slot.pubkey);
            }
            match &slot.account {
                Some(_) => {
                    if required {
                        found += 1;
                    }
                }
                None => {
                    if required {
                        absent_keys.push(slot.pubkey);
                    } else {
                        unexpected_absent_keys.push(slot.pubkey);
                    }
                }
            }
        }
    }
    context_slots.sort_unstable();
    if context_slots.len() > 1 {
        blockers.push(format!(
            "batches landed on {} different context slots {context_slots:?}; \
             combined state is not one snapshot",
            context_slots.len()
        ));
    }
    let unrequested_required_keys: Vec<[u8; 32]> = requirement
        .keys
        .iter()
        .copied()
        .filter(|key| !seen.contains(key))
        .collect();
    if !unrequested_required_keys.is_empty() {
        blockers.push(format!(
            "{} required account(s) were not fetched: {}",
            unrequested_required_keys.len(),
            unrequested_required_keys
                .iter()
                .map(encode_base58_32)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !absent_keys.is_empty() {
        warnings.push(format!(
            "{} required account(s) reported absent at the context slot; \
             replay will treat them as absent, not zero-balance",
            absent_keys.len()
        ));
    }
    if !unexpected_keys.is_empty() {
        warnings.push(format!(
            "{} fetched account(s) were not required; conversion excludes them",
            unexpected_keys.len()
        ));
    }
    PreStateVerification {
        usable: blockers.is_empty(),
        blockers,
        warnings,
        context_slots,
        found,
        absent_keys,
        unexpected_absent_keys,
        unrequested_required_keys,
        unexpected_keys,
    }
}

/// A verified fetch converted to replay pre-state, with every
/// lossy step named. The RPC does not report Hypercore's local
/// `nonce`/`version` account fields or (in the replay account
/// map) the executable flag; converted accounts carry
/// nonce/version 0 and executable accounts are listed, so a root
/// over converted state is never mistaken for a chain root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreStateConversion {
    pub pre_state: crate::block_replay::PreState,
    pub verification: PreStateVerification,
    pub converted: usize,
    pub absent: usize,
    /// Required keys the endpoint reported absent, in requirement
    /// order. Kept explicitly because the converted account map
    /// cannot distinguish known-absent from never-fetched; feed
    /// this to `block_replay::pre_state_coverage` so unknown
    /// touched accounts are never counted as absent.
    pub absent_keys: Vec<[u8; 32]>,
    /// Every required key actually fetched (present or absent),
    /// in requirement order.
    pub fetched_keys: Vec<[u8; 32]>,
    pub executable_flag_dropped: Vec<[u8; 32]>,
    /// Accounts whose rent_epoch the replay model drops.
    pub rent_epoch_dropped: Vec<[u8; 32]>,
    /// Unexpected absent keys excluded from `absent`.
    pub unexpected_absent: usize,
    pub warnings: Vec<String>,
}

/// Convert verified fetches to [`crate::block_replay::PreState`].
/// Refuses (returning the verification) when not usable: an
/// at-or-after-block or multi-slot fetch must never silently
/// become a "real" pre-state.
pub fn pre_state_from_fetches(
    fetches: &[AccountFetch],
    requirement: &PreStateRequirement,
) -> Result<PreStateConversion, Box<PreStateVerification>> {
    let verification = verify_pre_state_fetches(fetches, requirement);
    if !verification.usable {
        return Err(Box::new(verification));
    }
    let context_slot = verification.context_slots.first().copied().unwrap_or(0);
    let mut accounts = std::collections::BTreeMap::new();
    let mut executable_flag_dropped = Vec::new();
    let mut rent_epoch_dropped = Vec::new();
    for fetch in fetches {
        for slot in &fetch.accounts {
            if !requirement.keys.contains(&slot.pubkey) {
                continue;
            }
            if let Some(account) = &slot.account {
                if account.executable {
                    executable_flag_dropped.push(slot.pubkey);
                }
                if account.rent_epoch.is_some() {
                    rent_epoch_dropped.push(slot.pubkey);
                }
                accounts.insert(
                    slot.pubkey,
                    shc_core::system_program::Account {
                        lamports: account.lamports,
                        owner: account.owner,
                        data: account.data.clone(),
                        nonce: 0,
                        version: 0,
                    },
                );
            }
        }
    }
    let converted = accounts.len();
    let unexpected_absent = verification.unexpected_absent_keys.len();
    let absent = verification.absent_keys.len();
    let mut warnings = verification.warnings.clone();
    warnings.push(
        "converted accounts carry nonce=0/version=0 (not reported by RPC) and the \
         replay account map has no executable flag; roots over this state are \
         Hypercore-definition only"
            .to_string(),
    );
    if !executable_flag_dropped.is_empty() {
        warnings.push(format!(
            "{} executable account(s) converted without the executable flag",
            executable_flag_dropped.len()
        ));
    }
    let absent_keys: Vec<[u8; 32]> = requirement
        .keys
        .iter()
        .copied()
        .filter(|key| verification.absent_keys.contains(key))
        .collect();
    let fetched_keys: Vec<[u8; 32]> = requirement
        .keys
        .iter()
        .copied()
        .filter(|key| accounts.contains_key(key) || verification.absent_keys.contains(key))
        .collect();
    Ok(PreStateConversion {
        pre_state: crate::block_replay::PreState {
            source: crate::block_replay::PreStateSource::CallerProvided,
            label: format!(
                "devnet-account-fetch context-slot={context_slot} block-slot={} ({})",
                requirement.block_slot, requirement.label
            ),
            accounts,
        },
        absent_keys,
        fetched_keys,
        verification,
        converted,
        absent,
        executable_flag_dropped,
        rent_epoch_dropped,
        unexpected_absent,
        warnings,
    })
}

/// ALT contents extracted from one fetch, plus exact errors for
/// lookup-table-owned accounts that do not decode (never omitted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltExtraction {
    pub contents: Vec<crate::block_replay::AltContents>,
    pub errors: Vec<String>,
}

impl AccountFetch {
    /// Extract mergeable ALT contents (with deactivation /
    /// last-extended / authority metadata and a provenance label
    /// naming endpoint, context slot, and fetch label) for every
    /// lookup-table-owned account in this fetch. Feed the result
    /// to `block_replay::merge_alt_contents` against the block
    /// slot before replaying with it.
    pub fn alt_contents(&self) -> AltExtraction {
        let source_label = format!(
            "{} context-slot={} fetched-at={}",
            self.provenance.endpoint,
            self.provenance
                .context_slot
                .map(|slot| slot.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            self.provenance.fetched_at_label
        );
        let mut contents = Vec::new();
        let mut errors = Vec::new();
        for slot in &self.accounts {
            let Some(account) = &slot.account else {
                continue;
            };
            if !account.is_lookup_table_owned() {
                continue;
            }
            match slot.lookup_table() {
                Ok(table) => contents.push(crate::block_replay::AltContents {
                    table: slot.pubkey,
                    addresses: table.addresses,
                    source_label: source_label.clone(),
                    deactivation_slot: Some(table.deactivation_slot),
                    last_extended_slot: Some(table.last_extended_slot),
                    authority: Some(table.authority),
                }),
                Err(error) => errors.push(error),
            }
        }
        AltExtraction { contents, errors }
    }
}

// Live exact-parent pre-state fetch + exact report (cov_state)

/// Outcome of one live pre-state fetch attempt: every batch that
/// was actually fetched (with provenance) plus the verification
/// verdict. An unusable outcome is still returned, never hidden,
/// so the caller can cache/report the exact blocker (for example a
/// context slot that overshot the parent slot). Only a transport
/// or RPC error, or an invalid requirement/config, is an `Err`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreStateFetchOutcome {
    pub block_slot: u64,
    /// Parent slot every batch was required to land on exactly.
    pub parent_slot: u64,
    /// `minContextSlot` sent with every batch (the parent slot):
    /// a lower bound that refuses stale banks, not proof of exactness.
    pub min_context_slot: u64,
    pub fetches: Vec<AccountFetch>,
    pub verification: PreStateVerification,
}

impl PreStateFetchOutcome {
    pub fn usable(&self) -> bool {
        self.verification.usable
    }
}

/// Fetch a real pre-state for `requirement` from devnet, batch by
/// batch, each batch a single `getMultipleAccounts` with
/// `commitment: "finalized"` and `minContextSlot = parent_slot`.
///
/// Feasibility, stated exactly: the endpoint has no historical
/// slot parameter, so this succeeds as a usable pre-state only
/// when every batch's reported context slot is exactly the parent
/// slot. In practice that is the prospective capture — fetch
/// while the finalized bank is the parent slot, then confirm with
/// `getBlock` (see `crate::block_export`) that the next produced
/// block's `parentSlot` is that slot. Fetching after the fact for
/// an old block overshoots the parent and verification refuses
/// it; nothing here relabels later state as pre-state. Batches
/// stop at the first batch whose context slot is not the parent,
/// so a doomed attempt costs one request, and the verification
/// names the unfetched remainder exactly.
pub fn fetch_pre_state(
    config: &DevnetAccountsConfig,
    requirement: &PreStateRequirement,
) -> Result<PreStateFetchOutcome, String> {
    config.validate()?;
    let parent_slot = requirement.effective_parent_slot().ok_or_else(|| {
        format!(
            "pre-state blocker: block slot {} has no parent slot; \
             no pre-state fetch is possible",
            requirement.block_slot
        )
    })?;
    let plan = plan_pre_state_fetch(requirement, config)?;
    let mut fetches = Vec::new();
    for batch in &plan.batches {
        let fetch = fetch_accounts_with_min_context_slot(config, batch, Some(parent_slot))?;
        let landed = fetch.provenance.context_slot;
        fetches.push(fetch);
        if landed != Some(parent_slot) {
            break;
        }
    }
    let verification = verify_pre_state_fetches(&fetches, requirement);
    Ok(PreStateFetchOutcome {
        block_slot: requirement.block_slot,
        parent_slot,
        min_context_slot: parent_slot,
        fetches,
        verification,
    })
}

/// SHA-256 over the canonical state lines of a pre-state, in
/// requirement key order: block slot, parent slot, then per key
/// `absent`, `unfetched`, or lamports/owner/executable/data hash.
/// Two reports with the same hash claim the same accounts at the
/// same slots; the hash is tamper-evidence over the claim, not
/// authentication of the endpoint (same limit as the cache file).
pub fn pre_state_state_sha256(
    requirement: &PreStateRequirement,
    fetches: &[AccountFetch],
) -> [u8; 32] {
    let mut canonical = format!(
        "hypercore-devnet-prestate-state 1\nblock-slot {}\nparent-slot {}\n",
        requirement.block_slot,
        requirement
            .effective_parent_slot()
            .map(|parent| parent.to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    for key in &requirement.keys {
        let slot = fetches.iter().find_map(|fetch| fetch.slot(key));
        match slot {
            None => canonical.push_str(&format!("{} unfetched\n", encode_hex(key))),
            Some(slot) => match &slot.account {
                None => canonical.push_str(&format!("{} absent\n", encode_hex(key))),
                Some(account) => canonical.push_str(&format!(
                    "{} present lamports={} owner={} executable={} data-len={} data-sha256={}\n",
                    encode_hex(key),
                    account.lamports,
                    encode_hex(&account.owner),
                    account.executable,
                    account.data.len(),
                    account.data_sha256_hex()
                )),
            },
        }
    }
    shc_core::hash::sha256(canonical.as_bytes())
}

fn json_string_list(items: &[String]) -> String {
    let spelled: Vec<String> = items
        .iter()
        .map(|item| format!("\"{}\"", json_escape(item)))
        .collect();
    format!("[{}]", spelled.join(", "))
}

fn json_key_list(keys: &[[u8; 32]]) -> String {
    let spelled: Vec<String> = keys
        .iter()
        .map(|key| format!("\"{}\"", encode_base58_32(key)))
        .collect();
    format!("[{}]", spelled.join(", "))
}

/// Deterministic exact report for a pre-state requirement, its
/// fetches, and their verification: provenance per batch,
/// per-account metadata with data hashes (raw bytes stay in the
/// cache text), exact found/absent/unfetched/unexpected counts,
/// blockers, warnings, and the state hash. Pure/offline, so a
/// cache-parsed fixture regenerates the identical report.
pub fn pre_state_report_json(
    requirement: &PreStateRequirement,
    fetches: &[AccountFetch],
    verification: &PreStateVerification,
) -> String {
    let parent = requirement.effective_parent_slot();
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"format\": \"hypercore-devnet-prestate-report 1\",\n");
    out.push_str(
        "  \"mode\": \"read-only (getMultipleAccounts, finalized, minContextSlot=parent slot; \
         no keys, no funds, no transaction sent, not a validator join)\",\n",
    );
    out.push_str(&format!(
        "  \"label\": \"{}\",\n",
        json_escape(&requirement.label)
    ));
    out.push_str(&format!("  \"block_slot\": {},\n", requirement.block_slot));
    out.push_str(&format!("  \"parent_slot\": {},\n", json_opt_u64(parent)));
    out.push_str(&format!(
        "  \"parent_slot_source\": \"{}\",\n",
        if requirement.parent_slot.is_some() {
            "explicit (getBlock parentSlot)"
        } else {
            "block-slot-minus-1 (strict default)"
        }
    ));
    out.push_str(&format!(
        "  \"min_context_slot\": {},\n",
        json_opt_u64(parent)
    ));
    out.push_str(
        "  \"feasibility\": \"getMultipleAccounts has no historical-slot parameter and \
         minContextSlot is a lower bound only; usable only when every batch context slot \
         is exactly the parent slot (prospective capture, confirmed against getBlock \
         parentSlot); later state is refused, never relabelled as pre-state\",\n",
    );
    out.push_str(&format!("  \"usable\": {},\n", verification.usable));
    out.push_str(&format!(
        "  \"context_slots\": [{}],\n",
        verification
            .context_slots
            .iter()
            .map(|slot| slot.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "  \"required\": {}, \"found\": {}, \"absent\": {}, \"unfetched\": {}, \
         \"unexpected\": {}, \"unexpected_absent\": {},\n",
        requirement.keys.len(),
        verification.found,
        verification.absent_keys.len(),
        verification.unrequested_required_keys.len(),
        verification.unexpected_keys.len(),
        verification.unexpected_absent_keys.len()
    ));
    out.push_str(&format!(
        "  \"absent_keys\": {},\n",
        json_key_list(&verification.absent_keys)
    ));
    out.push_str(&format!(
        "  \"unfetched_keys\": {},\n",
        json_key_list(&verification.unrequested_required_keys)
    ));
    out.push_str(&format!(
        "  \"unexpected_keys\": {},\n",
        json_key_list(&verification.unexpected_keys)
    ));
    out.push_str(&format!(
        "  \"blockers\": {},\n",
        json_string_list(&verification.blockers)
    ));
    out.push_str(&format!(
        "  \"warnings\": {},\n",
        json_string_list(&verification.warnings)
    ));
    out.push_str(&format!(
        "  \"state_sha256\": \"{}\",\n",
        encode_hex(&pre_state_state_sha256(requirement, fetches))
    ));
    out.push_str("  \"batches\": [");
    for (index, fetch) in fetches.iter().enumerate() {
        let p = &fetch.provenance;
        if index > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\n    {{\"endpoint\": \"{}\", \"cluster\": \"{}\", \"fetched_at_label\": \"{}\", \
             \"method\": \"{}\", \"context_slot\": {}, \"api_version\": {}, \
             \"requested\": {}, \"found\": {}, \"missing\": {}, \"total_data_bytes\": {}, \
             \"notes\": {}}}",
            json_escape(&p.endpoint),
            json_escape(&p.cluster),
            json_escape(&p.fetched_at_label),
            p.method.as_str(),
            json_opt_u64(p.context_slot),
            json_opt_string(&p.api_version),
            p.requested_count,
            p.found_count,
            p.missing_count,
            p.total_data_bytes,
            json_string_list(&p.notes)
        ));
    }
    if !fetches.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n");
    out.push_str("  \"accounts\": [");
    for (index, key) in requirement.keys.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let slot = fetches.iter().find_map(|fetch| fetch.slot(key));
        match slot {
            None => out.push_str(&format!(
                "\n    {{\"pubkey\": \"{}\", \"status\": \"unfetched\"}}",
                encode_base58_32(key)
            )),
            Some(slot) => match &slot.account {
                None => out.push_str(&format!(
                    "\n    {{\"pubkey\": \"{}\", \"status\": \"absent\"}}",
                    encode_base58_32(key)
                )),
                Some(account) => out.push_str(&format!(
                    "\n    {{\"pubkey\": \"{}\", \"status\": \"present\", \"lamports\": {}, \
                     \"owner\": \"{}\", \"executable\": {}, \"rent_epoch\": {}, \"space\": {}, \
                     \"data_len\": {}, \"data_sha256\": \"{}\"}}",
                    encode_base58_32(key),
                    account.lamports,
                    account.owner_base58(),
                    account.executable,
                    json_opt_u64(account.rent_epoch),
                    json_opt_u64(account.space),
                    account.data.len(),
                    account.data_sha256_hex()
                )),
            },
        }
    }
    if !requirement.keys.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}\n");
    out
}

// Full touched-account pre-state requirement + accounting

/// Build the pre-state requirement for a block's *full* touched
/// set (see `block_replay::touched_accounts`): every static key,
/// lookup-loaded account, program, fee payer, and lookup table
/// account, in sorted key order.
///
/// Refuses, naming the exact gap, when the touched set is
/// incomplete (a transaction did not sanitize or a lookup did not
/// resolve — fetching the known subset and calling it the block's
/// pre-state would overclaim), when it is empty, or when it
/// exceeds [`MAX_PRESTATE_ACCOUNTS`]. `parent_slot` is the exact
/// `getBlock` `parentSlot` when known; `None` keeps the strict
/// `block_slot - 1` default.
pub fn pre_state_requirement_for_touched(
    touched: &crate::block_replay::TouchedAccounts,
    parent_slot: Option<u64>,
    label: impl Into<String>,
) -> Result<PreStateRequirement, String> {
    if !touched.is_complete() {
        return Err(format!(
            "touched set for slot {} is incomplete ({} incomplete tx(s) {:?}, {} \
             unresolved lookup reference(s)); refusing to build a full pre-state \
             requirement from a partial account set: {}",
            touched.slot,
            touched.incomplete_txs.len(),
            touched.incomplete_txs,
            touched.unresolved_lookups.len(),
            touched.blockers.join("; ")
        ));
    }
    if touched.accounts.len() > MAX_PRESTATE_ACCOUNTS {
        return Err(format!(
            "touched set for slot {} has {} accounts, over the pre-state cap of \
             {MAX_PRESTATE_ACCOUNTS}; refusing rather than truncating the requirement",
            touched.slot,
            touched.accounts.len()
        ));
    }
    match parent_slot {
        Some(parent) => {
            PreStateRequirement::with_parent_slot(touched.keys(), touched.slot, parent, label)
        }
        None => PreStateRequirement::new(touched.keys(), touched.slot, label),
    }
}

/// [`pre_state_requirement_for_touched`] straight from a bundle:
/// derive the touched set (bundle-declared lookups merged with
/// caller-supplied fetched ALT contents), then build the
/// requirement. `parent_slot` defaults to the bundle's recorded
/// `parent_slot` when the caller passes `None`. Returns both, so
/// the caller keeps the touched accounting beside the fetch plan.
/// Pure and offline; fetching remains the caller's explicit step
/// ([`fetch_pre_state`]).
pub fn pre_state_requirement_for_bundle(
    bundle: &crate::block_bundle::BlockBundle,
    alt_contents: &[crate::block_replay::AltContents],
    parent_slot: Option<u64>,
    label: impl Into<String>,
) -> Result<(PreStateRequirement, crate::block_replay::TouchedAccounts), String> {
    let touched = crate::block_replay::touched_accounts(bundle, alt_contents);
    let requirement =
        pre_state_requirement_for_touched(&touched, parent_slot.or(bundle.parent_slot), label)?;
    Ok((requirement, touched))
}

/// Accounting of fetched batches against a block's full touched
/// set: the coverage partition (present / known-absent / unknown,
/// writable subset included) plus the fetch verification verdict.
/// `usable_for_replay` is true only when *all* of these hold: the
/// touched set is complete, the requirement is for the touched
/// slot and covers every touched key, every batch verified at
/// exactly the parent slot, and every touched account was fetched
/// (present or known-absent). A usable fetch of a subset — for
/// example a handful of sampled program/sysvar accounts — is
/// reported here as exactly that subset, never as the block's
/// pre-state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchedPreStateAccounting {
    pub coverage: crate::block_replay::PreStateCoverage,
    pub verification: PreStateVerification,
    /// Commitment over the exact fetched state this accounting
    /// judged (see [`fetched_state_sha256`]): present accounts'
    /// lamports/owner/data-hash plus known-absent keys, in sorted
    /// order. Coverage counts alone cannot detect a substituted
    /// account with the same count; downstream gates (the replay
    /// ladder) recompute this over the state they are handed and
    /// refuse a mismatch, so the state judged is the state that
    /// was verified. Executable/rent-epoch are not in the
    /// converted account map and so not in this hash (same limit
    /// as `pre_state_from_fetches`).
    pub fetched_state_sha256: [u8; 32],
    /// Touched keys the requirement never asked for.
    pub missing_from_requirement_keys: Vec<[u8; 32]>,
    pub usable_for_replay: bool,
    pub blockers: Vec<String>,
}

impl TouchedPreStateAccounting {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"usable_for_replay\": {}, \"verification_usable\": {}, \
             \"missing_from_requirement\": {}, \"fetched_state_sha256_hex\": \"{}\", \
             \"coverage\": {}}}\n",
            self.usable_for_replay,
            self.verification.usable,
            self.missing_from_requirement_keys.len(),
            crate::block_bundle::encode_hex(&self.fetched_state_sha256),
            self.coverage.to_json().trim()
        )
    }
}

/// Account fetched batches against the full touched set. Pure and
/// offline over already-fetched (or cache-parsed) values.
pub fn account_touched_pre_state(
    touched: &crate::block_replay::TouchedAccounts,
    requirement: &PreStateRequirement,
    fetches: &[AccountFetch],
) -> TouchedPreStateAccounting {
    let verification = verify_pre_state_fetches(fetches, requirement);
    let mut present: BTreeMap<[u8; 32], shc_core::system_program::Account> = BTreeMap::new();
    let mut known_absent: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    for fetch in fetches {
        for slot in &fetch.accounts {
            match &slot.account {
                Some(account) => {
                    present
                        .entry(slot.pubkey)
                        .or_insert(shc_core::system_program::Account {
                            lamports: account.lamports,
                            owner: account.owner,
                            data: account.data.clone(),
                            nonce: 0,
                            version: 0,
                        });
                }
                None => {
                    known_absent.insert(slot.pubkey);
                }
            }
        }
    }
    let coverage = crate::block_replay::pre_state_coverage(touched, &present, &known_absent);
    let missing_from_requirement_keys: Vec<[u8; 32]> = touched
        .keys()
        .into_iter()
        .filter(|key| !requirement.keys.contains(key))
        .collect();

    let mut blockers: Vec<String> = Vec::new();
    if requirement.block_slot != touched.slot {
        blockers.push(format!(
            "requirement is for block slot {} but the touched set is for slot {}",
            requirement.block_slot, touched.slot
        ));
    }
    if !touched.is_complete() {
        blockers.push(format!(
            "touched set incomplete ({} incomplete tx(s), {} unresolved lookup \
             reference(s))",
            touched.incomplete_txs.len(),
            touched.unresolved_lookups.len()
        ));
    }
    if !missing_from_requirement_keys.is_empty() {
        blockers.push(format!(
            "requirement covers {} of {} touched account(s); {} touched account(s) \
             were never requested ({} writable)",
            touched.accounts.len() - missing_from_requirement_keys.len(),
            touched.accounts.len(),
            missing_from_requirement_keys.len(),
            coverage.unknown_writable
        ));
    }
    if coverage.unknown > 0 && missing_from_requirement_keys.is_empty() {
        blockers.push(format!(
            "{} touched account(s) required but not fetched (present or known-absent)",
            coverage.unknown
        ));
    }
    if !coverage.contradictory_keys.is_empty() {
        blockers.push(format!(
            "{} account(s) claimed both present and absent",
            coverage.contradictory_keys.len()
        ));
    }
    for blocker in &verification.blockers {
        blockers.push(format!("fetch verification: {blocker}"));
    }
    let usable_for_replay = blockers.is_empty()
        && verification.usable
        && coverage.complete
        && missing_from_requirement_keys.is_empty();
    let fetched_state_sha256 = fetched_state_sha256(&present, &known_absent);
    TouchedPreStateAccounting {
        coverage,
        verification,
        fetched_state_sha256,
        missing_from_requirement_keys,
        usable_for_replay,
        blockers,
    }
}

/// Domain-separated SHA-256 over a fetched pre-state exactly as
/// converted for replay: every present account (key, lamports,
/// owner, data length + data hash) and every known-absent key,
/// both in sorted key order. Deterministic; any substituted,
/// added, dropped, or tampered account changes the hash.
pub fn fetched_state_sha256(
    present: &BTreeMap<[u8; 32], shc_core::system_program::Account>,
    known_absent: &std::collections::BTreeSet<[u8; 32]>,
) -> [u8; 32] {
    let mut preimage: Vec<u8> = Vec::new();
    preimage.extend_from_slice(&(present.len() as u64).to_be_bytes());
    for (key, account) in present {
        preimage.extend_from_slice(key);
        preimage.extend_from_slice(&account.lamports.to_be_bytes());
        preimage.extend_from_slice(&account.owner);
        preimage.extend_from_slice(&(account.data.len() as u64).to_be_bytes());
        preimage.extend_from_slice(&shc_core::hash::sha256(&account.data));
    }
    preimage.extend_from_slice(&(known_absent.len() as u64).to_be_bytes());
    for key in known_absent {
        preimage.extend_from_slice(key);
    }
    shc_core::hash::hash_domain(b"hypercore-fetched-prestate-state-v1", &[&preimage])
}

// Full touched-account manifest: ALT + loader/program closure
//
// In simple words: the touched set is every account named by the
// block's transactions. That alone is not the full pre-state. A
// lookup-loaded account is only proven if the lookup table account
// itself was fetched at the parent slot and its stored addresses
// are exactly the contents used to resolve the block. An invoked
// upgradeable program is only proven if its program account, its
// programdata account (the ELF), and its loader account were all
// fetched. Every present account's owner program is likewise part
// of the state the runtime loads. This manifest computes that
// closure from fetched accounts, round by round, and fails closed:
// anything required but not fetched, fetched absent where presence
// is required, fetched extra, or inconsistent is a named blocker,
// never silently dropped or invented.
//
// Scope, stated exactly: `complete` means the wire-visible touched
// set plus the ALT-contents, owner-program, loader, and
// programdata closure over it, plus the Clock/Rent sysvar accounts
// the runtime consults, were all fetched at exactly the parent
// slot and are mutually consistent. It does not prove accounts no
// wire byte or fetched account names (for example a sysvar a
// program reads by syscall without listing it, or slot-hashes
// history); those limits ride in `warnings` on every manifest.

/// Hard cap on manifest entries (touched + closure). A manifest
/// that would exceed it is a blocker, never a truncated manifest.
pub const MAX_MANIFEST_ACCOUNTS: usize = 4096;
/// Most fetch rounds [`fetch_touched_manifest`] will run: round 1
/// is the touched set, later rounds fetch closure accounts the
/// previous round discovered (programdata, loaders, owners).
pub const MAX_MANIFEST_FETCH_ROUNDS: usize = 8;

/// Clock sysvar account (`SysvarC1ock11111111111111111111111111111111`).
pub const CLOCK_SYSVAR_ID: [u8; 32] = [
    6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155,
    75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
];
/// Rent sysvar account (`SysvarRent111111111111111111111111111111111`).
pub const RENT_SYSVAR_ID: [u8; 32] = [
    6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161,
    253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
];

/// Why a manifest entry is required. An entry can carry several
/// reasons (a program that is also a touched static key, a loader
/// that is also an owner program, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ManifestReason {
    /// Named by the block's transactions (static, loaded, payer…).
    Touched,
    /// Referenced as an address lookup table; its fetched contents
    /// must equal the contents used to resolve the block.
    AltTable,
    /// Invoked as an instruction program.
    InvokedProgram,
    /// Owner program of a present manifest account.
    OwnerProgram,
    /// A known loader account (native / BPF v1 / v2 / upgradeable).
    Loader,
    /// Programdata account holding an upgradeable program's ELF.
    ProgramData,
    /// Clock/Rent sysvar the runtime consults for every block.
    ImplicitRuntime,
}

impl ManifestReason {
    pub fn as_str(self) -> &'static str {
        match self {
            ManifestReason::Touched => "touched",
            ManifestReason::AltTable => "alt-table",
            ManifestReason::InvokedProgram => "invoked-program",
            ManifestReason::OwnerProgram => "owner-program",
            ManifestReason::Loader => "loader",
            ManifestReason::ProgramData => "programdata",
            ManifestReason::ImplicitRuntime => "implicit-runtime",
        }
    }

    fn bit(self) -> u32 {
        match self {
            ManifestReason::Touched => 1,
            ManifestReason::AltTable => 2,
            ManifestReason::InvokedProgram => 4,
            ManifestReason::OwnerProgram => 8,
            ManifestReason::Loader => 16,
            ManifestReason::ProgramData => 32,
            ManifestReason::ImplicitRuntime => 64,
        }
    }

    /// Presence is required: a fetched-absent entry with any of
    /// these reasons blocks completeness. A touched-only account
    /// may legitimately be absent before the block.
    fn requires_presence(self) -> bool {
        !matches!(self, ManifestReason::Touched)
    }
}

/// Fetch status of one manifest entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestEntryStatus {
    Present,
    /// Fetched at the parent slot; endpoint reported absence.
    Absent,
    /// Required by the closure but not fetched at all. Unknown,
    /// never treated as absent.
    Missing,
}

impl ManifestEntryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ManifestEntryStatus::Present => "present",
            ManifestEntryStatus::Absent => "absent",
            ManifestEntryStatus::Missing => "missing",
        }
    }
}

/// One required account in the manifest, with the exact fetched
/// state it was judged on (hashes, not raw bytes; raw bytes stay
/// in the fetch/cache).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub pubkey: [u8; 32],
    pub reasons: Vec<ManifestReason>,
    /// Accounts whose fetched state required this entry (sorted).
    /// Empty for touched/implicit seed entries.
    pub via: Vec<[u8; 32]>,
    pub status: ManifestEntryStatus,
    pub lamports: Option<u64>,
    pub owner: Option<[u8; 32]>,
    pub executable: Option<bool>,
    pub rent_epoch: Option<u64>,
    pub data_len: Option<usize>,
    pub data_sha256: Option<[u8; 32]>,
    /// Decoded shape when one was proven (`lookup-table`,
    /// `upgradeable-program`, `programdata`, `buffer`,
    /// `native-program`, `bpf-program`, `account`).
    pub decoded_kind: Option<&'static str>,
    /// For an upgradeable program: its programdata account.
    pub programdata_address: Option<[u8; 32]>,
    /// For a lookup table: stored address count (contents are
    /// bound by `alt_contents_sha256` and the data hash).
    pub alt_address_count: Option<usize>,
    /// For programdata/buffer/BPF program: ELF length and hash.
    pub elf_len: Option<usize>,
    pub elf_sha256: Option<[u8; 32]>,
}

impl ManifestEntry {
    pub fn pubkey_base58(&self) -> String {
        encode_base58_32(&self.pubkey)
    }
}

/// One account blocking manifest completeness, named by exact
/// address, every role (reason) it is required under, and the
/// accounts whose fetched state required it (`via`). This is the
/// structured form of a `missing_keys` / `absent_blocking_keys`
/// entry: a flat key list alone does not say whether the next
/// fetch round is chasing a programdata ELF holder, a loader, an
/// owner program, or a lookup table, and those need different
/// handling (a missing account can be fetched; an absent program
/// cannot be fixed by fetching again at the same slot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestGap {
    pub pubkey: [u8; 32],
    pub reasons: Vec<ManifestReason>,
    pub via: Vec<[u8; 32]>,
    /// `Missing` (not fetched; unknown) or `Absent` (fetched at
    /// the parent slot and reported gone where presence is
    /// required). Never `Present`.
    pub status: ManifestEntryStatus,
}

impl ManifestGap {
    pub fn pubkey_base58(&self) -> String {
        encode_base58_32(&self.pubkey)
    }

    /// Role names joined for display, e.g. `programdata` or
    /// `touched+invoked-program`.
    pub fn roles_str(&self) -> String {
        self.reasons
            .iter()
            .map(|reason| reason.as_str())
            .collect::<Vec<_>>()
            .join("+")
    }
}

/// The judged manifest: completeness verdict, exact partition of
/// required accounts, every blocker by name, and hash bindings
/// over the touched set, the ALT contents, and the whole manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchedManifest {
    pub block_slot: u64,
    pub parent_slot: Option<u64>,
    /// True only with zero blockers: touched set complete, every
    /// ALT bound to its fetched table account, closure closed,
    /// every required account fetched at exactly the parent slot,
    /// nothing extra fetched. See the scope note above.
    pub complete: bool,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    /// Required entries, sorted by pubkey.
    pub entries: Vec<ManifestEntry>,
    pub required: usize,
    pub present: usize,
    pub absent: usize,
    pub missing: usize,
    /// Required but not fetched (sorted): the next fetch round.
    pub missing_keys: Vec<[u8; 32]>,
    /// Fetched absent where presence is required (sorted).
    pub absent_blocking_keys: Vec<[u8; 32]>,
    /// Fetched but not required by the closure (sorted). Extra
    /// state is a blocker: the manifest is an exact set.
    pub extra_keys: Vec<[u8; 32]>,
    pub alt_tables_required: usize,
    pub alt_tables_bound: usize,
    pub programs_checked: usize,
    pub loaders_checked: usize,
    pub programdata_checked: usize,
    pub closure_rounds: usize,
    /// Domain-separated hash of the touched set (keys + roles).
    pub touched_sha256: [u8; 32],
    /// Domain-separated hash of the ALT contents used to resolve
    /// the block (table + ordered addresses + metadata).
    pub alt_contents_sha256: [u8; 32],
    /// Domain-separated hash binding block/parent slots, the two
    /// hashes above, and every entry (reasons, via edges, status,
    /// lamports, owner, executable, rent epoch, data hash, decoded
    /// links). Any substituted, dropped, added, or re-roled account
    /// changes it. Tamper-evidence over the claim, not
    /// authentication of the endpoint.
    pub manifest_sha256: [u8; 32],
}

fn gaps_by_role(gaps: &[ManifestGap]) -> BTreeMap<&'static str, Vec<[u8; 32]>> {
    let mut by_role: BTreeMap<&'static str, Vec<[u8; 32]>> = BTreeMap::new();
    for gap in gaps {
        for reason in &gap.reasons {
            by_role.entry(reason.as_str()).or_default().push(gap.pubkey);
        }
    }
    by_role
}

fn json_gaps_by_role(by_role: &BTreeMap<&'static str, Vec<[u8; 32]>>) -> String {
    let parts: Vec<String> = by_role
        .iter()
        .map(|(role, keys)| format!("\"{role}\": {}", json_key_list(keys)))
        .collect();
    format!("{{{}}}", parts.join(", "))
}

impl TouchedManifest {
    /// Keys the next read-only fetch round must request to close
    /// the manifest. Empty does not by itself mean complete: check
    /// `complete` / `blockers` (an absent program needs no fetch
    /// and still blocks).
    pub fn next_fetch_keys(&self) -> Vec<[u8; 32]> {
        self.missing_keys.clone()
    }

    /// Required-but-not-fetched accounts as structured gaps:
    /// address + roles + via, sorted by pubkey. Exactly
    /// `missing_keys`, with the reason each key is owed.
    pub fn missing_gaps(&self) -> Vec<ManifestGap> {
        self.gaps_with_status(ManifestEntryStatus::Missing)
    }

    /// Fetched-absent accounts where presence is required, as
    /// structured gaps. Exactly `absent_blocking_keys`, with roles.
    /// A touched-only absent account is legitimate pre-state and
    /// is not a gap.
    pub fn absent_blocking_gaps(&self) -> Vec<ManifestGap> {
        self.entries
            .iter()
            .filter(|entry| {
                entry.status == ManifestEntryStatus::Absent
                    && self.absent_blocking_keys.contains(&entry.pubkey)
            })
            .map(|entry| ManifestGap {
                pubkey: entry.pubkey,
                reasons: entry.reasons.clone(),
                via: entry.via.clone(),
                status: entry.status,
            })
            .collect()
    }

    fn gaps_with_status(&self, status: ManifestEntryStatus) -> Vec<ManifestGap> {
        self.entries
            .iter()
            .filter(|entry| entry.status == status)
            .map(|entry| ManifestGap {
                pubkey: entry.pubkey,
                reasons: entry.reasons.clone(),
                via: entry.via.clone(),
                status: entry.status,
            })
            .collect()
    }

    /// Missing accounts grouped by role name. An account required
    /// under several roles appears under each, so the role lists
    /// can sum above `missing`; each list is sorted by pubkey.
    pub fn missing_by_role(&self) -> BTreeMap<&'static str, Vec<[u8; 32]>> {
        gaps_by_role(&self.missing_gaps())
    }

    /// Absent-where-presence-is-required accounts grouped by role
    /// name, same overlap rule as [`Self::missing_by_role`].
    pub fn absent_blocking_by_role(&self) -> BTreeMap<&'static str, Vec<[u8; 32]>> {
        gaps_by_role(&self.absent_blocking_gaps())
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"format\": \"hypercore-touched-manifest 1\",\n");
        out.push_str(
            "  \"scope\": \"wire-visible touched set + ALT-contents/owner/loader/programdata \
             closure + clock/rent sysvars, all at exactly the parent slot; accounts no wire \
             byte or fetched account names are not proven\",\n",
        );
        out.push_str(&format!("  \"block_slot\": {},\n", self.block_slot));
        out.push_str(&format!(
            "  \"parent_slot\": {},\n",
            json_opt_u64(self.parent_slot)
        ));
        out.push_str(&format!("  \"complete\": {},\n", self.complete));
        out.push_str(&format!(
            "  \"required\": {}, \"present\": {}, \"absent\": {}, \"missing\": {}, \
             \"absent_blocking\": {}, \"extra\": {},\n",
            self.required,
            self.present,
            self.absent,
            self.missing,
            self.absent_blocking_keys.len(),
            self.extra_keys.len()
        ));
        out.push_str(&format!(
            "  \"alt_tables_required\": {}, \"alt_tables_bound\": {}, \
             \"programs_checked\": {}, \"loaders_checked\": {}, \
             \"programdata_checked\": {}, \"closure_rounds\": {},\n",
            self.alt_tables_required,
            self.alt_tables_bound,
            self.programs_checked,
            self.loaders_checked,
            self.programdata_checked,
            self.closure_rounds
        ));
        out.push_str(&format!(
            "  \"touched_sha256\": \"{}\",\n  \"alt_contents_sha256\": \"{}\",\n  \
             \"manifest_sha256\": \"{}\",\n",
            encode_hex(&self.touched_sha256),
            encode_hex(&self.alt_contents_sha256),
            encode_hex(&self.manifest_sha256)
        ));
        out.push_str(&format!(
            "  \"missing_keys\": {},\n  \"absent_blocking_keys\": {},\n  \
             \"extra_keys\": {},\n",
            json_key_list(&self.missing_keys),
            json_key_list(&self.absent_blocking_keys),
            json_key_list(&self.extra_keys)
        ));
        out.push_str(&format!(
            "  \"missing_by_role\": {},\n  \"absent_blocking_by_role\": {},\n",
            json_gaps_by_role(&self.missing_by_role()),
            json_gaps_by_role(&self.absent_blocking_by_role())
        ));
        out.push_str(&format!(
            "  \"blockers\": {},\n  \"warnings\": {},\n",
            json_string_list(&self.blockers),
            json_string_list(&self.warnings)
        ));
        out.push_str("  \"entries\": [");
        for (index, entry) in self.entries.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let reasons: Vec<String> = entry
                .reasons
                .iter()
                .map(|reason| format!("\"{}\"", reason.as_str()))
                .collect();
            out.push_str(&format!(
                "\n    {{\"pubkey\": \"{}\", \"reasons\": [{}], \"via\": {}, \
                 \"status\": \"{}\", \"lamports\": {}, \"owner\": {}, \
                 \"executable\": {}, \"data_len\": {}, \"data_sha256\": {}, \
                 \"decoded_kind\": {}, \"programdata\": {}, \
                 \"alt_address_count\": {}, \"elf_len\": {}, \"elf_sha256\": {}}}",
                entry.pubkey_base58(),
                reasons.join(", "),
                json_key_list(&entry.via),
                entry.status.as_str(),
                json_opt_u64(entry.lamports),
                entry
                    .owner
                    .map(|owner| format!("\"{}\"", encode_base58_32(&owner)))
                    .unwrap_or_else(|| "null".to_string()),
                entry
                    .executable
                    .map(|flag| flag.to_string())
                    .unwrap_or_else(|| "null".to_string()),
                json_opt_u64(entry.data_len.map(|len| len as u64)),
                entry
                    .data_sha256
                    .map(|hash| format!("\"{}\"", encode_hex(&hash)))
                    .unwrap_or_else(|| "null".to_string()),
                entry
                    .decoded_kind
                    .map(|kind| format!("\"{kind}\""))
                    .unwrap_or_else(|| "null".to_string()),
                entry
                    .programdata_address
                    .map(|key| format!("\"{}\"", encode_base58_32(&key)))
                    .unwrap_or_else(|| "null".to_string()),
                json_opt_u64(entry.alt_address_count.map(|count| count as u64)),
                json_opt_u64(entry.elf_len.map(|len| len as u64)),
                entry
                    .elf_sha256
                    .map(|hash| format!("\"{}\"", encode_hex(&hash)))
                    .unwrap_or_else(|| "null".to_string()),
            ));
        }
        if !self.entries.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }
}

/// Hash of the touched set alone: slot, then each account's key,
/// role flags, and transaction counts in sorted key order.
pub fn touched_set_sha256(touched: &crate::block_replay::TouchedAccounts) -> [u8; 32] {
    let mut accounts: Vec<&crate::block_replay::TouchedAccount> = touched.accounts.iter().collect();
    accounts.sort_by_key(|account| account.pubkey);
    let mut preimage: Vec<u8> = Vec::new();
    preimage.extend_from_slice(&touched.slot.to_be_bytes());
    preimage.extend_from_slice(&(accounts.len() as u64).to_be_bytes());
    for account in accounts {
        preimage.extend_from_slice(&account.pubkey);
        let flags = u32::from(account.writable)
            | u32::from(account.signer) << 1
            | u32::from(account.fee_payer) << 2
            | u32::from(account.program) << 3
            | u32::from(account.lookup_table) << 4
            | u32::from(account.loaded) << 5
            | u32::from(account.static_key) << 6;
        preimage.extend_from_slice(&flags.to_be_bytes());
        preimage.extend_from_slice(&(account.tx_count as u64).to_be_bytes());
        preimage.extend_from_slice(&(account.writable_tx_count as u64).to_be_bytes());
        preimage.extend_from_slice(&(account.first_tx_index as u64).to_be_bytes());
    }
    shc_core::hash::hash_domain(b"hypercore-touched-set-v1", &[&preimage])
}

/// Hash of the ALT contents used to resolve the block: per table
/// (sorted), the ordered addresses and the metadata claims.
/// Reordering addresses changes the hash, as it must: index order
/// is the meaning of a lookup table.
pub fn alt_contents_sha256(alt_contents: &[crate::block_replay::AltContents]) -> [u8; 32] {
    let mut tables: Vec<&crate::block_replay::AltContents> = alt_contents.iter().collect();
    tables.sort_by_key(|alt| alt.table);
    let mut preimage: Vec<u8> = Vec::new();
    preimage.extend_from_slice(&(tables.len() as u64).to_be_bytes());
    for alt in tables {
        preimage.extend_from_slice(&alt.table);
        preimage.extend_from_slice(&(alt.addresses.len() as u64).to_be_bytes());
        for address in &alt.addresses {
            preimage.extend_from_slice(address);
        }
        for slot in [alt.deactivation_slot, alt.last_extended_slot] {
            match slot {
                Some(value) => {
                    preimage.push(1);
                    preimage.extend_from_slice(&value.to_be_bytes());
                }
                None => preimage.push(0),
            }
        }
        match alt.authority {
            None => preimage.push(0),
            Some(None) => preimage.push(1),
            Some(Some(key)) => {
                preimage.push(2);
                preimage.extend_from_slice(&key);
            }
        }
    }
    shc_core::hash::hash_domain(b"hypercore-alt-contents-v1", &[&preimage])
}

#[derive(Default)]
struct ManifestBuilder {
    reasons: std::collections::BTreeSet<ManifestReason>,
    via: std::collections::BTreeSet<[u8; 32]>,
    decoded_kind: Option<&'static str>,
    programdata_address: Option<[u8; 32]>,
    alt_address_count: Option<usize>,
    elf_len: Option<usize>,
    elf_sha256: Option<[u8; 32]>,
}

/// Judge fetched batches as the full touched-account manifest for
/// a block. Pure/offline over already-fetched (or cache-parsed)
/// values; `alt_contents` must be the exact contents the touched
/// set was resolved against, so each table can be bound to its
/// fetched account. `parent_slot` is the exact `getBlock`
/// `parentSlot` when known; `None` keeps the strict
/// `block_slot - 1` default. Fail-closed throughout: see the
/// section docs.
pub fn verify_touched_manifest(
    touched: &crate::block_replay::TouchedAccounts,
    alt_contents: &[crate::block_replay::AltContents],
    parent_slot: Option<u64>,
    fetches: &[AccountFetch],
) -> TouchedManifest {
    let block_slot = touched.slot;
    let parent = parent_slot.or_else(|| block_slot.checked_sub(1));
    let mut blockers: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = vec![
        "manifest scope is the wire-visible touched set plus ALT/owner/loader/programdata \
         closure and clock/rent sysvars; accounts no wire byte or fetched account names \
         (unlisted sysvars, slot-hashes history) are not proven by this manifest"
            .to_string(),
        "single public endpoint trusted for fetched state; hashes bind the claim, they do \
         not authenticate the endpoint"
            .to_string(),
    ];

    match parent {
        None => blockers.push(format!(
            "block slot {block_slot} has no parent slot; no pre-state manifest is possible"
        )),
        Some(parent) if parent >= block_slot => blockers.push(format!(
            "parent slot {parent} is not before block slot {block_slot}"
        )),
        _ => {}
    }
    if !touched.is_complete() {
        blockers.push(format!(
            "touched set for slot {block_slot} is incomplete ({} incomplete tx(s) {:?}, {} \
             unresolved lookup reference(s)); the full account set is unknown, not the \
             listed subset: {}",
            touched.incomplete_txs.len(),
            touched.incomplete_txs,
            touched.unresolved_lookups.len(),
            touched.blockers.join("; ")
        ));
    }
    {
        let mut seen = std::collections::BTreeSet::new();
        for account in &touched.accounts {
            if !seen.insert(account.pubkey) {
                blockers.push(format!(
                    "touched set lists account {} more than once",
                    encode_base58_32(&account.pubkey)
                ));
            }
        }
    }
    if touched.accounts.len() > MAX_MANIFEST_ACCOUNTS {
        blockers.push(format!(
            "touched set has {} accounts, over the manifest cap of {MAX_MANIFEST_ACCOUNTS}",
            touched.accounts.len()
        ));
    }

    // ALT contents supplied vs tables the block references.
    let mut alt_by_table: BTreeMap<[u8; 32], &crate::block_replay::AltContents> = BTreeMap::new();
    for alt in alt_contents {
        if alt_by_table.insert(alt.table, alt).is_some() {
            blockers.push(format!(
                "lookup table {} contents supplied more than once; refusing to pick one",
                encode_base58_32(&alt.table)
            ));
        }
        if alt.addresses.len() > LOOKUP_TABLE_MAX_ADDRESSES {
            blockers.push(format!(
                "lookup table {} contents hold {} addresses, over the \
                 {LOOKUP_TABLE_MAX_ADDRESSES} index space",
                encode_base58_32(&alt.table),
                alt.addresses.len()
            ));
        }
        match touched.get(&alt.table) {
            Some(row) if row.lookup_table => {}
            _ => blockers.push(format!(
                "lookup table {} contents supplied but the block does not reference that \
                 table; unbound contents are not part of this manifest",
                encode_base58_32(&alt.table)
            )),
        }
    }
    let alt_tables_required = touched.lookup_table_count();
    for account in &touched.accounts {
        if account.lookup_table && !alt_by_table.contains_key(&account.pubkey) {
            blockers.push(format!(
                "lookup table {} is referenced by the block but its contents were not \
                 supplied; loaded accounts cannot be bound to the fetched table",
                encode_base58_32(&account.pubkey)
            ));
        }
    }
    // Every lookup-loaded touched account must actually appear in
    // the supplied contents of a referenced table. Without this,
    // a touched set and a table-contents set that disagree (the
    // loaded account came from no supplied table) could still
    // judge complete as long as each fetched table matched the
    // supplied contents. The reverse is not required: a table
    // legitimately stores addresses this block never indexes.
    {
        let loaded_from_tables: std::collections::BTreeSet<[u8; 32]> = alt_by_table
            .values()
            .flat_map(|alt| alt.addresses.iter().copied())
            .collect();
        for account in &touched.accounts {
            if account.loaded && !loaded_from_tables.contains(&account.pubkey) {
                blockers.push(format!(
                    "account {} is lookup-loaded in the touched set but appears in no \
                     supplied lookup table contents; the touched set and the table \
                     contents disagree, so its pre-state is not bound to any fetched \
                     table",
                    encode_base58_32(&account.pubkey)
                ));
            }
        }
    }

    // Fetched state: validate each batch, exact parent slot only,
    // no key fetched twice.
    let mut fetched: BTreeMap<[u8; 32], Option<AccountSnapshot>> = BTreeMap::new();
    if fetches.is_empty() {
        blockers.push("no account fetches supplied".to_string());
    }
    for (batch, fetch) in fetches.iter().enumerate() {
        if let Err(err) = validate_fetch(
            fetch,
            HARD_MAX_ACCOUNTS,
            HARD_MAX_ACCOUNT_DATA_BYTES,
            HARD_MAX_TOTAL_DATA_BYTES,
        ) {
            blockers.push(format!("batch {batch} fetch is invalid: {err}"));
        }
        match (fetch.provenance.context_slot, parent) {
            (Some(slot), Some(parent)) if slot == parent => {}
            (Some(slot), _) => blockers.push(format!(
                "batch {batch} context slot {slot} is not exactly the parent slot {}; \
                 state from another slot is not this block's pre-state",
                parent
                    .map(|parent| parent.to_string())
                    .unwrap_or_else(|| "none".to_string())
            )),
            (None, _) => blockers.push(format!(
                "batch {batch} reports no context slot; state slot is unknown"
            )),
        }
        for slot in &fetch.accounts {
            if fetched.insert(slot.pubkey, slot.account.clone()).is_some() {
                blockers.push(format!(
                    "account {} fetched more than once; batches disagree on one snapshot",
                    encode_base58_32(&slot.pubkey)
                ));
            }
        }
    }

    // Closure. Seed with touched + implicit sysvars, then expand
    // from fetched accounts until no entry gains a reason. An
    // entry is re-checked whenever its reasons grow, because a
    // later reason (programdata, loader) adds its own proof duties.
    let mut required: BTreeMap<[u8; 32], ManifestBuilder> = BTreeMap::new();
    let require = |required: &mut BTreeMap<[u8; 32], ManifestBuilder>,
                   key: [u8; 32],
                   reason: ManifestReason,
                   via: Option<[u8; 32]>| {
        let entry = required.entry(key).or_default();
        entry.reasons.insert(reason);
        if let Some(via) = via
            && via != key
        {
            entry.via.insert(via);
        }
    };
    for account in &touched.accounts {
        require(&mut required, account.pubkey, ManifestReason::Touched, None);
        if account.lookup_table {
            require(
                &mut required,
                account.pubkey,
                ManifestReason::AltTable,
                None,
            );
        }
        if account.program {
            require(
                &mut required,
                account.pubkey,
                ManifestReason::InvokedProgram,
                None,
            );
        }
    }
    for sysvar in [CLOCK_SYSVAR_ID, RENT_SYSVAR_ID] {
        require(&mut required, sysvar, ManifestReason::ImplicitRuntime, None);
    }

    let mut checked: BTreeMap<[u8; 32], std::collections::BTreeSet<ManifestReason>> =
        BTreeMap::new();
    let mut alt_tables_bound = 0usize;
    let mut programs_checked = 0usize;
    let mut loaders_checked = 0usize;
    let mut programdata_checked = 0usize;
    let mut closure_rounds = 0usize;
    loop {
        closure_rounds += 1;
        if closure_rounds > 64 || required.len() > MAX_MANIFEST_ACCOUNTS {
            blockers.push(format!(
                "manifest closure did not close within bounds ({} entries, cap \
                 {MAX_MANIFEST_ACCOUNTS}); refusing a truncated manifest",
                required.len()
            ));
            break;
        }
        // Snapshot the work list; expansion mutates `required`.
        let work: Vec<([u8; 32], std::collections::BTreeSet<ManifestReason>)> = required
            .iter()
            .filter(|(key, builder)| checked.get(*key) != Some(&builder.reasons))
            .map(|(key, builder)| (*key, builder.reasons.clone()))
            .collect();
        if work.is_empty() {
            break;
        }
        for (key, reasons) in work {
            let first_check = !checked.contains_key(&key);
            checked.insert(key, reasons.clone());
            let name = encode_base58_32(&key);
            let Some(fetched_slot) = fetched.get(&key) else {
                continue; // Missing: named below; cannot expand.
            };
            let Some(account) = fetched_slot else {
                continue; // Absent: judged below by reason.
            };
            if first_check {
                if reasons.contains(&ManifestReason::InvokedProgram) {
                    programs_checked += 1;
                }
                if reasons.contains(&ManifestReason::Loader) {
                    loaders_checked += 1;
                }
                if reasons.contains(&ManifestReason::ProgramData) {
                    programdata_checked += 1;
                }
            }

            // Owner program is always part of the loaded state.
            require(
                &mut required,
                account.owner,
                ManifestReason::OwnerProgram,
                Some(key),
            );
            if LoaderKind::from_owner(&account.owner) != LoaderKind::Other {
                require(
                    &mut required,
                    account.owner,
                    ManifestReason::Loader,
                    Some(key),
                );
            }
            if (reasons.contains(&ManifestReason::OwnerProgram)
                || reasons.contains(&ManifestReason::Loader)
                || reasons.contains(&ManifestReason::InvokedProgram))
                && !account.executable
            {
                blockers.push(format!(
                    "account {name} is required as a program/loader but is not \
                         executable at the parent slot"
                ));
            }

            // Program shape: invoked programs and any executable
            // account must prove where their ELF lives.
            if account.executable || reasons.contains(&ManifestReason::InvokedProgram) {
                match LoaderKind::from_owner(&account.owner) {
                    LoaderKind::Native => {
                        if account.data.is_empty() {
                            blockers.push(format!(
                                "native program {name} has empty data; no program \
                                 identity is proven"
                            ));
                        }
                        if let Some(builder) = required.get_mut(&key) {
                            builder.decoded_kind = Some("native-program");
                            builder.elf_len = Some(account.data.len());
                            builder.elf_sha256 = Some(account.data_sha256());
                        }
                    }
                    LoaderKind::BpfLoaderV1 | LoaderKind::BpfLoaderV2 => {
                        if account.data.is_empty() {
                            blockers.push(format!(
                                "BPF program {name} has empty data; no ELF is proven"
                            ));
                        }
                        if let Some(builder) = required.get_mut(&key) {
                            builder.decoded_kind = Some("bpf-program");
                            builder.elf_len = Some(account.data.len());
                            builder.elf_sha256 = Some(account.data_sha256());
                        }
                    }
                    LoaderKind::Upgradeable => {
                        match decode_upgradeable_loader_state(&account.data) {
                            Ok(UpgradeableLoaderState::Program {
                                programdata_address,
                            }) => {
                                if let Some(builder) = required.get_mut(&key) {
                                    builder.decoded_kind = Some("upgradeable-program");
                                    builder.programdata_address = Some(programdata_address);
                                }
                                require(
                                    &mut required,
                                    programdata_address,
                                    ManifestReason::ProgramData,
                                    Some(key),
                                );
                            }
                            Ok(state) => blockers.push(format!(
                                "executable upgradeable-loader account {name} decodes as \
                                 {}, not a program account; its ELF location is unproven",
                                state.kind_str()
                            )),
                            Err(err) => blockers.push(format!(
                                "executable upgradeable-loader account {name} does not \
                                 decode: {err}"
                            )),
                        }
                    }
                    LoaderKind::Other => blockers.push(format!(
                        "executable account {name} is owned by {}, none of the known \
                         loaders; where its ELF lives is unproven, refusing to guess",
                        account.owner_base58()
                    )),
                }
            }

            // Programdata duty: the ELF holder itself.
            if reasons.contains(&ManifestReason::ProgramData) {
                if account.executable {
                    blockers.push(format!(
                        "programdata account {name} is executable; programdata accounts \
                         are not executable"
                    ));
                }
                if account.owner != BPF_LOADER_UPGRADEABLE_ID {
                    blockers.push(format!(
                        "programdata account {name} is owned by {}, not the upgradeable \
                         loader",
                        account.owner_base58()
                    ));
                } else {
                    match decode_upgradeable_loader_state(&account.data) {
                        Ok(UpgradeableLoaderState::ProgramData {
                            slot,
                            elf_len,
                            elf_sha256,
                            ..
                        }) => {
                            if elf_len == 0 {
                                blockers
                                    .push(format!("programdata account {name} holds an empty ELF"));
                            }
                            if let Some(parent) = parent
                                && slot > parent
                            {
                                blockers.push(format!(
                                    "programdata account {name} deployment slot {slot} is \
                                     after the parent slot {parent}; inconsistent with \
                                     parent-slot state"
                                ));
                            }
                            if let Some(builder) = required.get_mut(&key) {
                                builder.decoded_kind = Some("programdata");
                                builder.elf_len = Some(elf_len);
                                builder.elf_sha256 = Some(elf_sha256);
                            }
                        }
                        Ok(state) => blockers.push(format!(
                            "programdata account {name} decodes as {}, not programdata",
                            state.kind_str()
                        )),
                        Err(err) => blockers
                            .push(format!("programdata account {name} does not decode: {err}")),
                    }
                }
            } else if account.owner == BPF_LOADER_UPGRADEABLE_ID && !account.executable {
                // A touched loader-owned account must still decode
                // as what it claims to be.
                match decode_upgradeable_loader_state(&account.data) {
                    Ok(state) => {
                        if let Some(builder) = required.get_mut(&key) {
                            builder.decoded_kind = Some(state.kind_str());
                            if let UpgradeableLoaderState::Buffer {
                                elf_len,
                                elf_sha256,
                                ..
                            }
                            | UpgradeableLoaderState::ProgramData {
                                elf_len,
                                elf_sha256,
                                ..
                            } = state
                            {
                                builder.elf_len = Some(elf_len);
                                builder.elf_sha256 = Some(elf_sha256);
                            }
                        }
                    }
                    Err(err) => blockers.push(format!(
                        "upgradeable-loader account {name} does not decode: {err}"
                    )),
                }
            }

            // ALT duty: fetched table must be exactly the contents
            // the block was resolved against.
            if reasons.contains(&ManifestReason::AltTable) {
                if account.executable {
                    blockers.push(format!(
                        "lookup table {name} is executable; lookup table accounts are not"
                    ));
                }
                if !account.is_lookup_table_owned() {
                    blockers.push(format!(
                        "lookup table {name} is owned by {}, not the Address Lookup \
                         Table program",
                        account.owner_base58()
                    ));
                } else {
                    match decode_lookup_table(&account.data) {
                        Ok(table) => {
                            if let Some(builder) = required.get_mut(&key) {
                                builder.decoded_kind = Some("lookup-table");
                                builder.alt_address_count = Some(table.addresses.len());
                            }
                            if table.deactivation_slot != u64::MAX {
                                blockers.push(format!(
                                    "lookup table {name} is deactivating (slot {}); \
                                     usability at block slot {block_slot} needs \
                                     slot-hashes history, which this manifest does not \
                                     fetch",
                                    table.deactivation_slot
                                ));
                            }
                            if let Some(parent) = parent
                                && table.last_extended_slot > parent
                            {
                                blockers.push(format!(
                                    "lookup table {name} last extended at slot {}, after \
                                     the parent slot {parent}; inconsistent with \
                                     parent-slot state",
                                    table.last_extended_slot
                                ));
                            }
                            if let Some(supplied) = alt_by_table.get(&key) {
                                let mut bound = true;
                                if supplied.addresses != table.addresses {
                                    bound = false;
                                    blockers.push(format!(
                                        "lookup table {name} fetched contents ({} \
                                             addresses) differ from the contents used to \
                                             resolve the block ({} addresses); loaded \
                                             accounts are not bound to this table",
                                        table.addresses.len(),
                                        supplied.addresses.len()
                                    ));
                                }
                                if let Some(claimed) = supplied.deactivation_slot
                                    && claimed != table.deactivation_slot
                                {
                                    bound = false;
                                    blockers.push(format!(
                                        "lookup table {name} supplied deactivation \
                                             slot {claimed} differs from fetched {}",
                                        table.deactivation_slot
                                    ));
                                }
                                if let Some(claimed) = supplied.last_extended_slot
                                    && claimed != table.last_extended_slot
                                {
                                    bound = false;
                                    blockers.push(format!(
                                        "lookup table {name} supplied \
                                             last-extended slot {claimed} differs from \
                                             fetched {}",
                                        table.last_extended_slot
                                    ));
                                }
                                if let Some(claimed) = supplied.authority
                                    && claimed != table.authority
                                {
                                    bound = false;
                                    blockers.push(format!(
                                        "lookup table {name} supplied authority \
                                             differs from the fetched table authority"
                                    ));
                                }
                                if bound && first_check {
                                    alt_tables_bound += 1;
                                }
                            }
                        }
                        Err(err) => blockers
                            .push(format!("lookup table {name} data does not decode: {err}")),
                    }
                }
            } else if account.is_lookup_table_owned() {
                warnings.push(format!(
                    "account {name} is lookup-table-owned but the block does not \
                     reference it as a table; its contents are captured as account \
                     data only, not bound as ALT contents"
                ));
            }
            if required
                .get(&key)
                .is_some_and(|builder| builder.decoded_kind.is_none())
                && let Some(builder) = required.get_mut(&key)
            {
                builder.decoded_kind = Some("account");
            }
        }
    }

    // Partition required vs fetched; exact set, nothing extra.
    let mut entries: Vec<ManifestEntry> = Vec::with_capacity(required.len());
    let mut missing_keys = Vec::new();
    let mut absent_blocking_keys = Vec::new();
    let (mut present, mut absent) = (0usize, 0usize);
    for (key, builder) in &required {
        let (status, snapshot) = match fetched.get(key) {
            None => {
                missing_keys.push(*key);
                (ManifestEntryStatus::Missing, None)
            }
            Some(None) => {
                absent += 1;
                if builder
                    .reasons
                    .iter()
                    .any(|reason| reason.requires_presence())
                {
                    absent_blocking_keys.push(*key);
                    blockers.push(format!(
                        "account {} is required as {} but was reported absent at the \
                         parent slot; the closure cannot be proven over an absent \
                         program/table/loader",
                        encode_base58_32(key),
                        builder
                            .reasons
                            .iter()
                            .filter(|reason| reason.requires_presence())
                            .map(|reason| reason.as_str())
                            .collect::<Vec<_>>()
                            .join("+")
                    ));
                }
                (ManifestEntryStatus::Absent, None)
            }
            Some(Some(account)) => {
                present += 1;
                (ManifestEntryStatus::Present, Some(account))
            }
        };
        entries.push(ManifestEntry {
            pubkey: *key,
            reasons: builder.reasons.iter().copied().collect(),
            via: builder.via.iter().copied().collect(),
            status,
            lamports: snapshot.map(|account| account.lamports),
            owner: snapshot.map(|account| account.owner),
            executable: snapshot.map(|account| account.executable),
            rent_epoch: snapshot.and_then(|account| account.rent_epoch),
            data_len: snapshot.map(|account| account.data.len()),
            data_sha256: snapshot.map(|account| account.data_sha256()),
            decoded_kind: builder.decoded_kind,
            programdata_address: builder.programdata_address,
            alt_address_count: builder.alt_address_count,
            elf_len: builder.elf_len,
            elf_sha256: builder.elf_sha256,
        });
    }
    if !missing_keys.is_empty() {
        // Name each missing account by address, role(s), and the
        // account(s) that required it, so the next fetch round
        // knows exactly what it is chasing (programdata ELF
        // holder vs loader vs owner program vs table).
        let named: Vec<String> = entries
            .iter()
            .filter(|entry| entry.status == ManifestEntryStatus::Missing)
            .map(|entry| {
                let roles = entry
                    .reasons
                    .iter()
                    .map(|reason| reason.as_str())
                    .collect::<Vec<_>>()
                    .join("+");
                if entry.via.is_empty() {
                    format!("{}[{roles}]", entry.pubkey_base58())
                } else {
                    format!(
                        "{}[{roles} via {}]",
                        entry.pubkey_base58(),
                        entry
                            .via
                            .iter()
                            .map(encode_base58_32)
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                }
            })
            .collect();
        blockers.push(format!(
            "{} required account(s) were not fetched ({}); unknown is not absent, and \
             closure beyond a missing account cannot be proven until it is fetched",
            missing_keys.len(),
            named.join(", ")
        ));
    }
    let extra_keys: Vec<[u8; 32]> = fetched
        .keys()
        .copied()
        .filter(|key| !required.contains_key(key))
        .collect();
    if !extra_keys.is_empty() {
        blockers.push(format!(
            "{} fetched account(s) are not required by the manifest closure ({}); the \
             manifest is an exact set, extra state is refused",
            extra_keys.len(),
            extra_keys
                .iter()
                .map(encode_base58_32)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let touched_hash = touched_set_sha256(touched);
    let alt_hash = alt_contents_sha256(alt_contents);
    let manifest_hash = manifest_sha256(block_slot, parent, &touched_hash, &alt_hash, &entries);
    let complete = blockers.is_empty();
    TouchedManifest {
        block_slot,
        parent_slot: parent,
        complete,
        blockers,
        warnings,
        required: entries.len(),
        present,
        absent,
        missing: missing_keys.len(),
        entries,
        missing_keys,
        absent_blocking_keys,
        extra_keys,
        alt_tables_required,
        alt_tables_bound,
        programs_checked,
        loaders_checked,
        programdata_checked,
        closure_rounds,
        touched_sha256: touched_hash,
        alt_contents_sha256: alt_hash,
        manifest_sha256: manifest_hash,
    }
}

fn manifest_sha256(
    block_slot: u64,
    parent: Option<u64>,
    touched_hash: &[u8; 32],
    alt_hash: &[u8; 32],
    entries: &[ManifestEntry],
) -> [u8; 32] {
    let mut preimage: Vec<u8> = Vec::new();
    preimage.extend_from_slice(&block_slot.to_be_bytes());
    match parent {
        Some(parent) => {
            preimage.push(1);
            preimage.extend_from_slice(&parent.to_be_bytes());
        }
        None => preimage.push(0),
    }
    preimage.extend_from_slice(touched_hash);
    preimage.extend_from_slice(alt_hash);
    preimage.extend_from_slice(&(entries.len() as u64).to_be_bytes());
    for entry in entries {
        preimage.extend_from_slice(&entry.pubkey);
        let bits = entry
            .reasons
            .iter()
            .fold(0u32, |bits, reason| bits | reason.bit());
        preimage.extend_from_slice(&bits.to_be_bytes());
        preimage.extend_from_slice(&(entry.via.len() as u64).to_be_bytes());
        for via in &entry.via {
            preimage.extend_from_slice(via);
        }
        preimage.push(match entry.status {
            ManifestEntryStatus::Present => 1,
            ManifestEntryStatus::Absent => 2,
            ManifestEntryStatus::Missing => 3,
        });
        if let Some(lamports) = entry.lamports {
            preimage.extend_from_slice(&lamports.to_be_bytes());
        }
        if let Some(owner) = entry.owner {
            preimage.extend_from_slice(&owner);
        }
        preimage.push(u8::from(entry.executable.unwrap_or(false)));
        match entry.rent_epoch {
            Some(epoch) => {
                preimage.push(1);
                preimage.extend_from_slice(&epoch.to_be_bytes());
            }
            None => preimage.push(0),
        }
        preimage.extend_from_slice(&(entry.data_len.unwrap_or(0) as u64).to_be_bytes());
        if let Some(hash) = entry.data_sha256 {
            preimage.extend_from_slice(&hash);
        }
        let kind = entry.decoded_kind.unwrap_or("");
        preimage.extend_from_slice(&(kind.len() as u64).to_be_bytes());
        preimage.extend_from_slice(kind.as_bytes());
        match entry.programdata_address {
            Some(key) => {
                preimage.push(1);
                preimage.extend_from_slice(&key);
            }
            None => preimage.push(0),
        }
        preimage.extend_from_slice(&(entry.alt_address_count.unwrap_or(0) as u64).to_be_bytes());
        preimage.extend_from_slice(&(entry.elf_len.unwrap_or(0) as u64).to_be_bytes());
        if let Some(hash) = entry.elf_sha256 {
            preimage.extend_from_slice(&hash);
        }
    }
    shc_core::hash::hash_domain(b"hypercore-touched-manifest-v1", &[&preimage])
}

/// Round-1 fetch requirement for a manifest: the touched keys,
/// refused unless the touched set is complete and every referenced
/// lookup table's contents are supplied exactly once (so the
/// fetched table can later be bound). Closure accounts discovered
/// from round 1 are fetched in later rounds; see
/// [`TouchedManifest::next_fetch_keys`] and
/// [`fetch_touched_manifest`].
pub fn initial_manifest_requirement(
    touched: &crate::block_replay::TouchedAccounts,
    alt_contents: &[crate::block_replay::AltContents],
    parent_slot: Option<u64>,
    label: impl Into<String>,
) -> Result<PreStateRequirement, String> {
    let mut seen = std::collections::BTreeSet::new();
    for alt in alt_contents {
        if !seen.insert(alt.table) {
            return Err(format!(
                "lookup table {} contents supplied more than once",
                encode_base58_32(&alt.table)
            ));
        }
        match touched.get(&alt.table) {
            Some(row) if row.lookup_table => {}
            _ => {
                return Err(format!(
                    "lookup table {} contents supplied but the block does not reference \
                     that table",
                    encode_base58_32(&alt.table)
                ));
            }
        }
    }
    for account in &touched.accounts {
        if account.lookup_table && !seen.contains(&account.pubkey) {
            return Err(format!(
                "lookup table {} contents not supplied; refusing a manifest fetch that \
                 cannot bind its loaded accounts",
                encode_base58_32(&account.pubkey)
            ));
        }
    }
    pre_state_requirement_for_touched(touched, parent_slot, label)
}

/// Outcome of a live manifest capture attempt: every batch fetched
/// plus the judged manifest. An incomplete manifest is returned,
/// never hidden, with the exact missing/blocking accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchedManifestFetchOutcome {
    pub manifest: TouchedManifest,
    pub fetches: Vec<AccountFetch>,
    pub rounds: usize,
    pub warnings: Vec<String>,
}

/// Capture a full touched-account manifest from devnet, read-only:
/// fetch the touched set, judge the closure, fetch exactly the
/// missing closure accounts, repeat — every batch
/// `getMultipleAccounts`, finalized, `minContextSlot = parent`,
/// and every batch must land on exactly the parent slot or the
/// attempt stops and the manifest says so.
///
/// Feasibility, stated exactly: there is no historical-slot
/// parameter, so this can only complete prospectively, while the
/// finalized bank is the parent slot, and each extra round spends
/// part of that window. After the fact it overshoots and refuses;
/// later state is never relabelled as pre-state. No keys, no
/// funds, no transaction, no validator join.
pub fn fetch_touched_manifest(
    config: &DevnetAccountsConfig,
    touched: &crate::block_replay::TouchedAccounts,
    alt_contents: &[crate::block_replay::AltContents],
    parent_slot: Option<u64>,
    max_rounds: usize,
) -> Result<TouchedManifestFetchOutcome, String> {
    config.validate()?;
    if max_rounds == 0 || max_rounds > MAX_MANIFEST_FETCH_ROUNDS {
        return Err(format!(
            "max_rounds must be between 1 and {MAX_MANIFEST_FETCH_ROUNDS}, got {max_rounds}"
        ));
    }
    // Validate completeness/ALT binding before any network call.
    let requirement = initial_manifest_requirement(touched, alt_contents, parent_slot, "manifest")?;
    let parent = requirement.effective_parent_slot().ok_or_else(|| {
        format!(
            "manifest blocker: block slot {} has no parent slot",
            touched.slot
        )
    })?;
    let mut warnings = vec![format!(
        "prospective capture only: every batch must land on exactly parent slot {parent}; \
         closure rounds spend part of that window and an overshoot refuses the manifest"
    )];
    let mut fetches: Vec<AccountFetch> = Vec::new();
    let mut keys = requirement.keys.clone();
    // Implicit sysvars ride round 1 when not already touched.
    for sysvar in [CLOCK_SYSVAR_ID, RENT_SYSVAR_ID] {
        if !keys.contains(&sysvar) {
            keys.push(sysvar);
        }
    }
    let mut rounds = 0usize;
    let manifest = loop {
        rounds += 1;
        let mut overshot = false;
        for batch in keys.chunks(config.max_accounts) {
            let fetch = fetch_accounts_with_min_context_slot(config, batch, Some(parent))?;
            overshot = fetch.provenance.context_slot != Some(parent);
            fetches.push(fetch);
            if overshot {
                break;
            }
        }
        let manifest = verify_touched_manifest(touched, alt_contents, Some(parent), &fetches);
        if overshot || manifest.complete || manifest.missing_keys.is_empty() {
            break manifest;
        }
        if rounds >= max_rounds {
            warnings.push(format!(
                "stopped after {rounds} round(s) with {} account(s) still missing; \
                 raise max_rounds (cap {MAX_MANIFEST_FETCH_ROUNDS}) only while the \
                 parent-slot window is still open",
                manifest.missing_keys.len()
            ));
            break manifest;
        }
        keys = manifest.next_fetch_keys();
    };
    Ok(TouchedManifestFetchOutcome {
        manifest,
        fetches,
        rounds,
        warnings,
    })
}

// Pre-state miss quantification + historical ALT binding
//
// In simple words: "uncovered" mixes two different problems. Some
// transactions are uncovered only because a lookup table's contents
// were never captured — data, fixable by fetching the table. Some
// invoke programs or shapes the code does not model — semantics,
// not fixable by any fetch. And covered transactions still cannot
// be compared against real outcomes without the real pre-state.
// This section counts those apart, exactly, and provides the one
// historical-data fix that is sound: binding a lookup table fetched
// after the block, when the table proves it has not changed since
// before the block.

/// Per-bundle row of [`PrestateMissQuantification`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrestateMissRow {
    pub slot: u64,
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    /// Uncovered whose every reason is ALT resolution
    /// (`lookup-table-missing` / `lookup-index-out-of-range` /
    /// `duplicate-resolved-account`): capturing table contents is
    /// the only named gap.
    pub uncovered_alt_only: usize,
    /// Uncovered with an ALT reason and a code-semantics reason:
    /// fetching tables alone cannot flip these.
    pub uncovered_alt_plus_semantics: usize,
    /// Uncovered with no ALT reason: code semantics gate these,
    /// no pre-state or table fetch flips them.
    pub uncovered_semantics_only: usize,
    /// Distinct referenced tables with no contents, and uncovered
    /// transactions referencing at least one of them.
    pub distinct_missing_tables: usize,
    pub txs_referencing_missing_tables: usize,
    /// Covered transactions compared / matched / diverged against
    /// recorded outcomes, and covered-but-not-compared because the
    /// state was incomplete (the real pre-state gap).
    pub covered_compared: usize,
    pub covered_matched: usize,
    pub covered_diverged: usize,
    pub covered_not_compared_incomplete_state: usize,
    /// Manifest accounting when supplied for this bundle: required
    /// accounts and how many were not fetched (unknown state).
    pub manifest_required: Option<usize>,
    pub manifest_missing: Option<usize>,
    pub manifest_complete: Option<bool>,
}

/// Exact partition of misses by cause over a sample of replay
/// reports (and, when supplied in parallel, their manifests).
/// Invariants: `covered + uncovered == total`;
/// `alt_only + alt_plus_semantics + semantics_only == uncovered`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrestateMissQuantification {
    pub rows: Vec<PrestateMissRow>,
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    pub uncovered_alt_only: usize,
    pub uncovered_alt_plus_semantics: usize,
    pub uncovered_semantics_only: usize,
    /// Uncovered transactions carrying each code-semantics reason
    /// kind (once per transaction per kind; overlaps, so this can
    /// sum above the semantics-gated count — it names what waits
    /// behind the ALT gap).
    pub semantics_kind_counts: BTreeMap<String, usize>,
    pub distinct_missing_tables: usize,
    pub txs_referencing_missing_tables: usize,
    pub covered_compared: usize,
    pub covered_matched: usize,
    pub covered_diverged: usize,
    pub covered_not_compared_incomplete_state: usize,
    pub manifest_required: usize,
    pub manifest_missing: usize,
    pub manifests_complete: usize,
    pub manifests_supplied: usize,
}

impl PrestateMissQuantification {
    pub fn reconciles(&self) -> bool {
        self.covered + self.uncovered == self.total
            && self.uncovered_alt_only
                + self.uncovered_alt_plus_semantics
                + self.uncovered_semantics_only
                == self.uncovered
            && self.rows.iter().all(|row| {
                row.covered + row.uncovered == row.total
                    && row.uncovered_alt_only
                        + row.uncovered_alt_plus_semantics
                        + row.uncovered_semantics_only
                        == row.uncovered
            })
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"format\": \"hypercore-prestate-miss-quantification 1\",\n");
        out.push_str(&format!(
            "  \"total\": {}, \"covered\": {}, \"uncovered\": {},\n  \
             \"uncovered_alt_only\": {}, \"uncovered_alt_plus_semantics\": {}, \
             \"uncovered_semantics_only\": {},\n  \
             \"distinct_missing_tables\": {}, \"txs_referencing_missing_tables\": {},\n  \
             \"covered_compared\": {}, \"covered_matched\": {}, \"covered_diverged\": {}, \
             \"covered_not_compared_incomplete_state\": {},\n  \
             \"manifests_supplied\": {}, \"manifests_complete\": {}, \
             \"manifest_required\": {}, \"manifest_missing\": {},\n",
            self.total,
            self.covered,
            self.uncovered,
            self.uncovered_alt_only,
            self.uncovered_alt_plus_semantics,
            self.uncovered_semantics_only,
            self.distinct_missing_tables,
            self.txs_referencing_missing_tables,
            self.covered_compared,
            self.covered_matched,
            self.covered_diverged,
            self.covered_not_compared_incomplete_state,
            self.manifests_supplied,
            self.manifests_complete,
            self.manifest_required,
            self.manifest_missing
        ));
        out.push_str("  \"semantics_kind_counts\": {");
        for (index, (kind, count)) in self.semantics_kind_counts.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("\"{}\": {}", json_escape(kind), count));
        }
        out.push_str("},\n  \"rows\": [");
        for (index, row) in self.rows.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "\n    {{\"slot\": {}, \"total\": {}, \"covered\": {}, \"uncovered\": {}, \
                 \"alt_only\": {}, \"alt_plus_semantics\": {}, \"semantics_only\": {}, \
                 \"distinct_missing_tables\": {}, \"txs_referencing_missing_tables\": {}, \
                 \"covered_compared\": {}, \"covered_matched\": {}, \"covered_diverged\": {}, \
                 \"covered_not_compared_incomplete_state\": {}, \
                 \"manifest_required\": {}, \"manifest_missing\": {}, \
                 \"manifest_complete\": {}}}",
                row.slot,
                row.total,
                row.covered,
                row.uncovered,
                row.uncovered_alt_only,
                row.uncovered_alt_plus_semantics,
                row.uncovered_semantics_only,
                row.distinct_missing_tables,
                row.txs_referencing_missing_tables,
                row.covered_compared,
                row.covered_matched,
                row.covered_diverged,
                row.covered_not_compared_incomplete_state,
                json_opt_u64(row.manifest_required.map(|n| n as u64)),
                json_opt_u64(row.manifest_missing.map(|n| n as u64)),
                row.manifest_complete
                    .map(|flag| flag.to_string())
                    .unwrap_or_else(|| "null".to_string())
            ));
        }
        if !self.rows.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }
}

fn is_alt_reason(kind: crate::block_replay::ReplayUncoveredKind) -> bool {
    matches!(
        kind,
        crate::block_replay::ReplayUncoveredKind::LookupTableMissing
            | crate::block_replay::ReplayUncoveredKind::LookupIndexOutOfRange
            | crate::block_replay::ReplayUncoveredKind::DuplicateResolvedAccount
    )
}

/// Count, per bundle and in total, how many uncovered transactions
/// are blocked by missing ALT contents alone, by ALT plus code
/// semantics, or by code semantics alone; how many covered
/// transactions could not be compared for incomplete state; and,
/// when `manifests` parallels `reports`, how much required
/// pre-state is unknown. Pure/offline over already-computed
/// reports. A `manifests` slice of a different length is treated
/// as not supplied rather than misaligned.
pub fn quantify_prestate_misses(
    reports: &[crate::block_replay::BlockReplayReport],
    manifests: &[TouchedManifest],
) -> PrestateMissQuantification {
    let manifests = if manifests.len() == reports.len() {
        manifests
    } else {
        &[]
    };
    let mut out = PrestateMissQuantification {
        rows: Vec::new(),
        total: 0,
        covered: 0,
        uncovered: 0,
        uncovered_alt_only: 0,
        uncovered_alt_plus_semantics: 0,
        uncovered_semantics_only: 0,
        semantics_kind_counts: BTreeMap::new(),
        distinct_missing_tables: 0,
        txs_referencing_missing_tables: 0,
        covered_compared: 0,
        covered_matched: 0,
        covered_diverged: 0,
        covered_not_compared_incomplete_state: 0,
        manifest_required: 0,
        manifest_missing: 0,
        manifests_complete: 0,
        manifests_supplied: manifests.len(),
    };
    let mut all_missing_tables = std::collections::BTreeSet::new();
    for (index, report) in reports.iter().enumerate() {
        let mut row = PrestateMissRow {
            slot: report.slot,
            total: report.total,
            covered: report.covered,
            uncovered: report.uncovered,
            uncovered_alt_only: 0,
            uncovered_alt_plus_semantics: 0,
            uncovered_semantics_only: 0,
            distinct_missing_tables: report.missing_lookup_table_counts.len(),
            txs_referencing_missing_tables: 0,
            covered_compared: report.compared,
            covered_matched: report.matched_txs,
            covered_diverged: report.diverged_txs,
            covered_not_compared_incomplete_state: report.not_compared_incomplete_state,
            manifest_required: None,
            manifest_missing: None,
            manifest_complete: None,
        };
        for table in report.missing_lookup_table_counts.keys() {
            all_missing_tables.insert(table.clone());
        }
        for entry in &report.entries {
            let classification = &entry.classification;
            if !classification.lookup_tables_missing.is_empty() {
                row.txs_referencing_missing_tables += 1;
            }
            if classification.covered() {
                continue;
            }
            let has_alt = classification
                .reasons
                .iter()
                .any(|reason| is_alt_reason(reason.kind));
            let mut semantics_kinds = std::collections::BTreeSet::new();
            for reason in &classification.reasons {
                if !is_alt_reason(reason.kind) {
                    semantics_kinds.insert(reason.kind.as_str());
                }
            }
            for kind in &semantics_kinds {
                *out.semantics_kind_counts
                    .entry(kind.to_string())
                    .or_insert(0) += 1;
            }
            match (has_alt, semantics_kinds.is_empty()) {
                (true, true) => row.uncovered_alt_only += 1,
                (true, false) => row.uncovered_alt_plus_semantics += 1,
                (false, _) => row.uncovered_semantics_only += 1,
            }
        }
        if let Some(manifest) = manifests.get(index) {
            row.manifest_required = Some(manifest.required);
            row.manifest_missing = Some(manifest.missing);
            row.manifest_complete = Some(manifest.complete);
            out.manifest_required += manifest.required;
            out.manifest_missing += manifest.missing;
            if manifest.complete {
                out.manifests_complete += 1;
            }
        }
        out.total += row.total;
        out.covered += row.covered;
        out.uncovered += row.uncovered;
        out.uncovered_alt_only += row.uncovered_alt_only;
        out.uncovered_alt_plus_semantics += row.uncovered_alt_plus_semantics;
        out.uncovered_semantics_only += row.uncovered_semantics_only;
        out.txs_referencing_missing_tables += row.txs_referencing_missing_tables;
        out.covered_compared += row.covered_compared;
        out.covered_matched += row.covered_matched;
        out.covered_diverged += row.covered_diverged;
        out.covered_not_compared_incomplete_state += row.covered_not_compared_incomplete_state;
        out.rows.push(row);
    }
    out.distinct_missing_tables = all_missing_tables.len();
    out
}

/// A lookup table fetched after a block, proven to hold exactly
/// the contents it held for that block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalAltBinding {
    pub contents: crate::block_replay::AltContents,
    pub block_slot: u64,
    pub fetched_context_slot: u64,
    /// Limits that remain even though contents identity is proven
    /// (for example deactivation usability needs slot hashes).
    pub caveats: Vec<String>,
}

/// Bind a fetched lookup table to a historical block, fail-closed.
///
/// Why this is sound when it succeeds: lookup table addresses are
/// append-only — an existing index is never rewritten or removed
/// while the account exists, and the account address is a PDA of
/// (authority, creation slot), so a closed table cannot be
/// recreated at the same address with different contents. If the
/// fetched table's `last_extended_slot` is strictly before the
/// block slot, no extension happened at or after the block (the
/// field records the latest extension), so the fetched address
/// list is exactly the list the block resolved against. This is
/// the one piece of historical pre-state a later read-only fetch
/// can prove; ordinary account state has no such property and
/// remains prospective-capture only.
///
/// Refused, with the exact blocker: table not in the fetch, absent
/// (closed or never existed — contents unprovable), wrong owner,
/// undecodable, unknown or pre-block context slot (contents could
/// have grown between fetch and block), or
/// `last_extended_slot >= block_slot` (contents may include
/// addresses appended during/after the block; which prefix the
/// block saw is unprovable from this fetch).
pub fn bind_fetched_alt_for_historical_block(
    fetch: &AccountFetch,
    table: &[u8; 32],
    block_slot: u64,
) -> Result<HistoricalAltBinding, String> {
    let name = encode_base58_32(table);
    let context_slot = fetch.provenance.context_slot.ok_or_else(|| {
        format!(
            "lookup table {name}: fetch reports no context slot; contents cannot be \
             dated against block slot {block_slot}"
        )
    })?;
    if context_slot < block_slot {
        return Err(format!(
            "lookup table {name}: fetched at context slot {context_slot}, before block \
             slot {block_slot}; the table could have been extended between fetch and \
             block, so these contents are not proven for the block"
        ));
    }
    let slot = fetch.slot(table).ok_or_else(|| {
        format!("lookup table {name} was not in the fetch; its contents are unknown")
    })?;
    let account = slot.account.as_ref().ok_or_else(|| {
        format!(
            "lookup table {name} was reported absent at context slot {context_slot} \
             (closed or never existed); its historical contents are unprovable from \
             this fetch"
        )
    })?;
    if !account.is_lookup_table_owned() {
        return Err(format!(
            "lookup table {name} is owned by {}, not the Address Lookup Table program",
            account.owner_base58()
        ));
    }
    let decoded = decode_lookup_table(&account.data)
        .map_err(|err| format!("lookup table {name} data does not decode: {err}"))?;
    if decoded.last_extended_slot >= block_slot {
        return Err(format!(
            "lookup table {name} was last extended at slot {}, at or after block slot \
             {block_slot}; fetched contents may include addresses appended during or \
             after the block and the prefix the block saw is unprovable from this fetch",
            decoded.last_extended_slot
        ));
    }
    let mut caveats = Vec::new();
    if decoded.deactivation_slot != u64::MAX {
        caveats.push(format!(
            "table is deactivating (slot {}): contents identity is proven, but usability \
             at block slot {block_slot} needs slot-hashes history, not fetched here",
            decoded.deactivation_slot
        ));
    }
    Ok(HistoricalAltBinding {
        contents: crate::block_replay::AltContents {
            table: *table,
            addresses: decoded.addresses,
            source_label: format!(
                "{} context-slot={context_slot} fetched-at={} historical-alt-binding \
                 block-slot={block_slot} last-extended-slot={}",
                fetch.provenance.endpoint,
                fetch.provenance.fetched_at_label,
                decoded.last_extended_slot
            ),
            deactivation_slot: Some(decoded.deactivation_slot),
            last_extended_slot: Some(decoded.last_extended_slot),
            authority: Some(decoded.authority),
        },
        block_slot,
        fetched_context_slot: context_slot,
        caveats,
    })
}

/// An upgradeable program fetched after a block, proven to hold
/// exactly the ELF it held for that block. See
/// [`bind_fetched_program_for_historical_block`] for what is and
/// is not proven; lamports, rent, and upgrade authority at the
/// block are explicitly not part of this binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalProgramBinding {
    pub program: [u8; 32],
    pub programdata: [u8; 32],
    /// Loader account required present in the same fetch
    /// (`BPF_LOADER_UPGRADEABLE_ID`); its historical identity as a
    /// builtin is a caveat, not slot-proven.
    pub loader: [u8; 32],
    pub block_slot: u64,
    pub fetched_context_slot: u64,
    /// Programdata deployment/upgrade slot, strictly before
    /// `block_slot` (the proof obligation).
    pub deployment_slot: u64,
    pub elf_len: usize,
    pub elf_sha256: [u8; 32],
    pub program_data_sha256: [u8; 32],
    pub programdata_data_sha256: [u8; 32],
    /// Limits that remain even though ELF identity is proven.
    pub caveats: Vec<String>,
}

impl HistoricalProgramBinding {
    pub fn program_base58(&self) -> String {
        encode_base58_32(&self.program)
    }

    pub fn programdata_base58(&self) -> String {
        encode_base58_32(&self.programdata)
    }
}

/// Bind a fetched upgradeable program to a historical block,
/// fail-closed: prove the fetched ELF is the ELF the block ran.
///
/// Why this is sound when it succeeds: the program account points
/// at a fixed programdata account, and every deploy/upgrade
/// rewrites that programdata account and stamps it with the slot
/// of the write. If the fetch context slot is at or after the
/// block slot and the programdata deployment slot is strictly
/// before the block slot, no deploy/upgrade happened in
/// `[block_slot, context_slot]` — one would have re-stamped the
/// slot into that range — so the fetched ELF bytes are the bytes
/// in force for the block. Deployment in the block slot itself
/// (`deployment_slot == block_slot`) is refused: ordering within
/// the slot is not proven by this fetch.
///
/// The whole closure must be in the one fetch, named by address
/// and role when it is not: the program account, its programdata
/// account (discovered from the program account, never supplied
/// by the caller), and the upgradeable loader account.
///
/// Refused, with the exact blocker: unknown or pre-block context
/// slot; program not in the fetch, absent, not executable, or
/// owned by a native/BPF loader (those accounts carry no
/// deployment-slot metadata, so their historical ELF is
/// unprovable from a later fetch — never guessed); program
/// account not decoding as a program; programdata or loader
/// missing/absent/wrong-owner/not-executable-as-required;
/// programdata not decoding as programdata, holding an empty
/// ELF, or stamped at/after the block slot.
///
/// Not proven, stated in `caveats`: program/programdata lamports,
/// rent epoch, and upgrade authority at the block (authority can
/// change without an upgrade), the loader builtin's historical
/// identity, and exact ELF length against a later programdata
/// extension appending zero bytes, which the deployment slot
/// alone does not rule out.
pub fn bind_fetched_program_for_historical_block(
    fetch: &AccountFetch,
    program: &[u8; 32],
    block_slot: u64,
) -> Result<HistoricalProgramBinding, String> {
    let name = encode_base58_32(program);
    let context_slot = fetch.provenance.context_slot.ok_or_else(|| {
        format!(
            "program {name} [invoked-program]: fetch reports no context slot; program \
             state cannot be dated against block slot {block_slot}"
        )
    })?;
    if context_slot < block_slot {
        return Err(format!(
            "program {name} [invoked-program]: fetched at context slot {context_slot}, \
             before block slot {block_slot}; the program could have been upgraded \
             between fetch and block, so this ELF is not proven for the block"
        ));
    }
    let slot = fetch.slot(program).ok_or_else(|| {
        format!(
            "program {name} [invoked-program] was not in the fetch; its program \
             account is unknown"
        )
    })?;
    let account = slot.account.as_ref().ok_or_else(|| {
        format!(
            "program {name} [invoked-program] was reported absent at context slot \
             {context_slot} (closed or never existed); its historical ELF is \
             unprovable from this fetch"
        )
    })?;
    if !account.executable {
        return Err(format!(
            "program {name} [invoked-program] is not executable at context slot \
             {context_slot}; it is not proven to be the program the block invoked"
        ));
    }
    match LoaderKind::from_owner(&account.owner) {
        LoaderKind::Upgradeable => {}
        LoaderKind::Native | LoaderKind::BpfLoaderV1 | LoaderKind::BpfLoaderV2 => {
            return Err(format!(
                "program {name} [invoked-program] is owned by {} ({}); that loader \
                 stamps no deployment slot on the program account, so a later fetch \
                 cannot prove its ELF is the one block slot {block_slot} ran",
                account.owner_base58(),
                LoaderKind::from_owner(&account.owner).as_str()
            ));
        }
        LoaderKind::Other => {
            return Err(format!(
                "program {name} [invoked-program] is owned by {}, none of the known \
                 loaders; where its ELF lives is unproven, refusing to guess",
                account.owner_base58()
            ));
        }
    }
    let programdata = match decode_upgradeable_loader_state(&account.data) {
        Ok(UpgradeableLoaderState::Program {
            programdata_address,
        }) => programdata_address,
        Ok(state) => {
            return Err(format!(
                "program {name} [invoked-program] decodes as {}, not a program \
                 account; its ELF location is unproven",
                state.kind_str()
            ));
        }
        Err(err) => {
            return Err(format!(
                "program {name} [invoked-program] does not decode: {err}"
            ));
        }
    };
    let programdata_name = encode_base58_32(&programdata);
    let pd_slot = fetch.slot(&programdata).ok_or_else(|| {
        format!(
            "programdata {programdata_name} [programdata via {name}] was not in the \
             fetch; the ELF holder must be captured with the program account"
        )
    })?;
    let pd_account = pd_slot.account.as_ref().ok_or_else(|| {
        format!(
            "programdata {programdata_name} [programdata via {name}] was reported \
             absent at context slot {context_slot}; the historical ELF is unprovable \
             from this fetch"
        )
    })?;
    if pd_account.executable {
        return Err(format!(
            "programdata {programdata_name} [programdata via {name}] is executable; \
             programdata accounts are not executable"
        ));
    }
    if pd_account.owner != BPF_LOADER_UPGRADEABLE_ID {
        return Err(format!(
            "programdata {programdata_name} [programdata via {name}] is owned by {}, \
             not the upgradeable loader",
            pd_account.owner_base58()
        ));
    }
    let (deployment_slot, elf_len, elf_sha256) =
        match decode_upgradeable_loader_state(&pd_account.data) {
            Ok(UpgradeableLoaderState::ProgramData {
                slot,
                elf_len,
                elf_sha256,
                ..
            }) => (slot, elf_len, elf_sha256),
            Ok(state) => {
                return Err(format!(
                    "programdata {programdata_name} [programdata via {name}] decodes \
                     as {}, not programdata",
                    state.kind_str()
                ));
            }
            Err(err) => {
                return Err(format!(
                    "programdata {programdata_name} [programdata via {name}] does not \
                     decode: {err}"
                ));
            }
        };
    if elf_len == 0 {
        return Err(format!(
            "programdata {programdata_name} [programdata via {name}] holds an empty ELF"
        ));
    }
    if deployment_slot >= block_slot {
        return Err(format!(
            "programdata {programdata_name} [programdata via {name}] was deployed or \
             upgraded at slot {deployment_slot}, at or after block slot {block_slot}; \
             the fetched ELF may postdate the block and the ELF the block ran is \
             unprovable from this fetch"
        ));
    }
    let loader = BPF_LOADER_UPGRADEABLE_ID;
    let loader_name = encode_base58_32(&loader);
    let loader_slot = fetch.slot(&loader).ok_or_else(|| {
        format!(
            "loader {loader_name} [loader via {name}] was not in the fetch; the \
             program/programdata/loader closure must be captured together"
        )
    })?;
    let loader_account = loader_slot.account.as_ref().ok_or_else(|| {
        format!(
            "loader {loader_name} [loader via {name}] was reported absent at context \
             slot {context_slot}; the closure cannot be proven over an absent loader"
        )
    })?;
    if !loader_account.executable {
        return Err(format!(
            "loader {loader_name} [loader via {name}] is not executable at context \
             slot {context_slot}"
        ));
    }
    Ok(HistoricalProgramBinding {
        program: *program,
        programdata,
        loader,
        block_slot,
        fetched_context_slot: context_slot,
        deployment_slot,
        elf_len,
        elf_sha256,
        program_data_sha256: account.data_sha256(),
        programdata_data_sha256: pd_account.data_sha256(),
        caveats: vec![
            "ELF identity and the program-to-programdata link are proven for the block; \
             program/programdata lamports, rent epoch, and upgrade authority at the \
             block are not (authority can change without an upgrade)"
                .to_string(),
            "loader account presence/executability is proven at the fetch context slot; \
             its historical identity as a builtin is not slot-proven"
                .to_string(),
            "a later programdata extension appending zero bytes is not ruled out by the \
             deployment slot alone; exact ELF length at the block carries that limit"
                .to_string(),
            "single public endpoint trusted for fetched state; hashes bind the claim, \
             they do not authenticate the endpoint"
                .to_string(),
        ],
    })
}

/// Bind every program the block invoked, in sorted program order,
/// against one later fetch. Each entry is that program's own
/// fail-closed verdict (address + role named on refusal), so one
/// unprovable program — a native program, an upgraded program, a
/// missing programdata — never hides the verdicts of the others
/// and is never silently dropped.
pub fn bind_fetched_programs_for_historical_block(
    fetch: &AccountFetch,
    touched: &crate::block_replay::TouchedAccounts,
) -> Vec<([u8; 32], Result<HistoricalProgramBinding, String>)> {
    let mut programs: Vec<[u8; 32]> = touched
        .accounts
        .iter()
        .filter(|account| account.program)
        .map(|account| account.pubkey)
        .collect();
    programs.sort_unstable();
    programs.dedup();
    programs
        .into_iter()
        .map(|program| {
            let verdict = bind_fetched_program_for_historical_block(fetch, &program, touched.slot);
            (program, verdict)
        })
        .collect()
}

/// Bind every lookup table the block referenced, in sorted table
/// order, against one later fetch. Same per-account verdict rule
/// as [`bind_fetched_programs_for_historical_block`]: a table that
/// cannot be bound is named, never dropped, and does not hide the
/// tables that can.
pub fn bind_fetched_alts_for_historical_block(
    fetch: &AccountFetch,
    touched: &crate::block_replay::TouchedAccounts,
) -> Vec<([u8; 32], Result<HistoricalAltBinding, String>)> {
    let mut tables: Vec<[u8; 32]> = touched
        .accounts
        .iter()
        .filter(|account| account.lookup_table)
        .map(|account| account.pubkey)
        .collect();
    tables.sort_unstable();
    tables.dedup();
    tables
        .into_iter()
        .map(|table| {
            let verdict = bind_fetched_alt_for_historical_block(fetch, &table, touched.slot);
            (table, verdict)
        })
        .collect()
}
