//! Fail-closed reader for `fixtures/prestate-cache/`.
//!
//! In simple words: the saved Devnet sample blocks are historical,
//! and `getMultipleAccounts` has no historical-slot parameter
//! (`minContextSlot` is a lower bound only), so exact-parent-slot
//! account state for those blocks cannot be fetched after the fact.
//! The cache therefore holds *real labelled context* — account
//! state at the fetch context slots, ALT contents, and historical
//! `getBlock` pre/post lamports — and this module judges it
//! fail-closed: a transaction's pre-state is complete only when
//! every touched account was captured at exactly the parent slot
//! with its data bytes present. Later state is never relabelled.
//!
//! The cache files are JSONL with sorted keys, one record per
//! line. Parsing here is deliberately small and strict (field
//! extraction over the controlled format, every cached data blob
//! re-hashed against its recorded SHA-256); it is not a general
//! JSON parser and refuses records it cannot account for exactly.
//!
//! Wired as `shc_oracle::prestate_cache`.

use std::collections::BTreeMap;

use crate::block_bundle::encode_hex;
use crate::block_export::decode_base64;

/// Largest account data cached verbatim; larger accounts (mostly
/// programdata ELFs) are cached as metadata + SHA-256 only and
/// count as missing data for completeness, never as present bytes.
pub const CACHE_DATA_CAP_BYTES: usize = 65_536;

/// One cached account record from `accounts.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedAccount {
    pub pubkey: String,
    /// True when the endpoint reported the account present at
    /// `context_slot`; false when it reported absence there.
    /// Absence at a later slot says nothing about the parent slot.
    pub present: bool,
    pub context_slot: u64,
    pub lamports: Option<u64>,
    pub owner: Option<String>,
    pub executable: Option<bool>,
    pub data_len: Option<usize>,
    pub data_sha256: Option<String>,
    /// Full data, present only when `data_len <= CACHE_DATA_CAP_BYTES`.
    pub data: Option<Vec<u8>>,
    /// True when data exceeded the cap and only its hash was kept.
    pub data_omitted: bool,
    /// For an upgradeable program account: its programdata account.
    pub upgradeable_programdata: Option<String>,
    /// For a programdata account: deployment/upgrade slot.
    pub programdata_deployment_slot: Option<u64>,
    pub elf_len: Option<usize>,
    pub elf_sha256: Option<String>,
}

fn field_str<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\": \"");
    let start = line.find(&needle)? + needle.len();
    let end = line[start..].find('"')? + start;
    Some(&line[start..end])
}

fn field_num(line: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\": ");
    let start = line.find(&needle)? + needle.len();
    let digits: String = line[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

fn field_bool(line: &str, key: &str) -> Option<bool> {
    if line.contains(&format!("\"{key}\": true")) {
        Some(true)
    } else if line.contains(&format!("\"{key}\": false")) {
        Some(false)
    } else {
        None
    }
}

/// Extract a JSON array of strings for `key` (controlled format:
/// base58 strings, no escapes).
pub fn field_str_array(line: &str, key: &str) -> Option<Vec<String>> {
    let needle = format!("\"{key}\": [");
    let start = line.find(&needle)? + needle.len();
    let end = line[start..].find(']')? + start;
    let inner = &line[start..end];
    if inner.trim().is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in inner.split(", ") {
        out.push(part.trim().trim_matches('"').to_string());
    }
    Some(out)
}

/// Extract a JSON array of unsigned integers for `key`.
pub fn field_num_array(line: &str, key: &str) -> Option<Vec<u64>> {
    let needle = format!("\"{key}\": [");
    let start = line.find(&needle)? + needle.len();
    let end = line[start..].find(']')? + start;
    let inner = &line[start..end];
    if inner.trim().is_empty() {
        return Some(Vec::new());
    }
    inner
        .split(", ")
        .map(|part| part.trim().parse::<u64>().ok())
        .collect()
}

/// Parse and verify `accounts.jsonl`: sorted unique pubkeys, every
/// present record fully accounted for, cached data re-hashed.
pub fn parse_accounts_jsonl(text: &str) -> Result<Vec<CachedAccount>, String> {
    let mut out: Vec<CachedAccount> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let at = |msg: &str| format!("accounts.jsonl line {}: {msg}", index + 1);
        if line.trim().is_empty() {
            return Err(at("blank line"));
        }
        let pubkey = field_str(line, "pubkey")
            .ok_or_else(|| at("missing pubkey"))?
            .to_string();
        if let Some(prev) = out.last()
            && prev.pubkey >= pubkey
        {
            return Err(at("pubkeys not strictly sorted/unique"));
        }
        let status = field_str(line, "status").ok_or_else(|| at("missing status"))?;
        let present = match status {
            "present-at-context-slot" => true,
            "absent-at-context-slot" => false,
            other => return Err(at(&format!("unknown status {other}"))),
        };
        let context_slot =
            field_num(line, "context_slot").ok_or_else(|| at("missing context_slot"))?;
        let mut rec = CachedAccount {
            pubkey,
            present,
            context_slot,
            lamports: field_num(line, "lamports"),
            owner: field_str(line, "owner").map(str::to_string),
            executable: field_bool(line, "executable"),
            data_len: field_num(line, "data_len").map(|n| n as usize),
            data_sha256: field_str(line, "data_sha256").map(str::to_string),
            data: None,
            data_omitted: line.contains("\"data_omitted\":"),
            upgradeable_programdata: field_str(line, "upgradeable_programdata").map(str::to_string),
            programdata_deployment_slot: field_num(line, "programdata_deployment_slot"),
            elf_len: field_num(line, "elf_len").map(|n| n as usize),
            elf_sha256: field_str(line, "elf_sha256").map(str::to_string),
        };
        if present {
            if rec.lamports.is_none()
                || rec.owner.is_none()
                || rec.executable.is_none()
                || rec.data_len.is_none()
                || rec.data_sha256.is_none()
            {
                return Err(at(
                    "present record missing lamports/owner/executable/data fields",
                ));
            }
            let data_len = rec.data_len.unwrap();
            match field_str(line, "data_b64") {
                Some(b64) => {
                    if rec.data_omitted {
                        return Err(at("record has both data_b64 and data_omitted"));
                    }
                    if data_len > CACHE_DATA_CAP_BYTES {
                        return Err(at("data_b64 present over the cache cap"));
                    }
                    let data = if b64.is_empty() {
                        Vec::new()
                    } else {
                        decode_base64(b64).map_err(|e| at(&e))?
                    };
                    if data.len() != data_len {
                        return Err(at("data_b64 length != data_len"));
                    }
                    if encode_hex(&shc_core::hash::sha256(&data))
                        != rec.data_sha256.as_deref().unwrap()
                    {
                        return Err(at("data_b64 sha256 != data_sha256"));
                    }
                    rec.data = Some(data);
                }
                None => {
                    if !rec.data_omitted {
                        return Err(at("present record has neither data_b64 nor data_omitted"));
                    }
                    if data_len <= CACHE_DATA_CAP_BYTES {
                        return Err(at("data omitted at or under the cache cap"));
                    }
                }
            }
        } else if rec.lamports.is_some() || rec.data_len.is_some() || rec.data_omitted {
            return Err(at("absent record carries present-only fields"));
        }
        out.push(rec);
    }
    if out.is_empty() {
        return Err("accounts.jsonl is empty".to_string());
    }
    Ok(out)
}

/// Index cached accounts by pubkey.
pub fn accounts_by_pubkey(accounts: &[CachedAccount]) -> BTreeMap<&str, &CachedAccount> {
    accounts.iter().map(|a| (a.pubkey.as_str(), a)).collect()
}

/// Fail-closed exact-parent pre-state verdict for one transaction:
/// complete only when every touched account is cached at exactly
/// `parent_slot` (present with data bytes, or reported absent at
/// that slot). Returns `(complete, missing)` where `missing` is
/// every touched account without exact-parent state, sorted.
/// Current-context state, omitted data, and historical lamports
/// never count toward completeness.
pub fn exact_parent_verdict(
    touched: &[String],
    accounts: &BTreeMap<&str, &CachedAccount>,
    parent_slot: u64,
) -> (bool, Vec<String>) {
    let mut missing: Vec<String> = Vec::new();
    for key in touched {
        let exact = match accounts.get(key.as_str()) {
            Some(rec) if rec.context_slot == parent_slot => !rec.present || rec.data.is_some(),
            _ => false,
        };
        if !exact {
            missing.push(key.clone());
        }
    }
    missing.sort();
    missing.dedup();
    (missing.is_empty() && !touched.is_empty(), missing)
}

/// Historical ALT binding from cache metadata: contents are proven
/// for `block_slot` only when the table was fetched at/after the
/// block and last extended strictly before it (append-only tables;
/// see `devnet_accounts::bind_fetched_alt_for_historical_block`).
pub fn alt_historically_bound(
    last_extended_slot: u64,
    fetched_context_slot: u64,
    block_slot: u64,
) -> bool {
    fetched_context_slot >= block_slot && last_extended_slot < block_slot
}

/// Historical program-ELF binding from cache metadata: proven only
/// for an upgradeable program whose programdata account is cached
/// present with a deployment slot strictly before `block_slot`.
/// Returns the ELF sha256 when bound. Native/BPF-loader programs,
/// absent programdata, and post-block upgrades are refused.
pub fn program_elf_historically_bound(
    program: &str,
    accounts: &BTreeMap<&str, &CachedAccount>,
    block_slot: u64,
) -> Option<String> {
    let rec = accounts.get(program)?;
    if !rec.present || rec.executable != Some(true) {
        return None;
    }
    let programdata = rec.upgradeable_programdata.as_deref()?;
    let pd = accounts.get(programdata)?;
    if !pd.present {
        return None;
    }
    let deployed = pd.programdata_deployment_slot?;
    if deployed >= block_slot {
        return None;
    }
    pd.elf_sha256.clone()
}
