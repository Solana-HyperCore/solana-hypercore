//! Program cache: provenance manifest for fetched Devnet
//! program + programdata accounts (`fixtures/program-cache/`).
//!
//! In simple words: the saved Devnet bundles are gated by 70
//! distinct unsupported programs (281 incidences, 258 gating
//! transactions, top program gating 98). This module reads the
//! manifest that records the read-only fetch of those programs'
//! accounts — program and programdata paired in one
//! `getMultipleAccounts` call per batch, so each pair shares one
//! context slot — and verifies it against the cache files
//! themselves through `sbpf_pipeline::extract_program_elf`.
//!
//! Honest limits, stated exactly:
//! - `getMultipleAccounts` has no historical-slot parameter. The
//!   fetched state is current finalized state at each batch's
//!   context slot, never historical bundle-slot state.
//! - An ELF counts for a saved bundle slot only when it is proven
//!   live there (`SlotProof::Proven`: deploy slot at or before the
//!   bundle slot, observed at or after it; immutable loaders need
//!   observation only). Programs upgraded after the bundles,
//!   native programs (no ELF exists), and programs whose
//!   programdata account is missing are recorded as-is, never
//!   faked or folded into the proven count.
//! - Fetching an ELF does not flip coverage by itself: execution,
//!   syscalls, CPI, pre-state, and comparison stay downstream.
//! - Single public endpoint, no proof or cross-check: the cache
//!   records what the endpoint reported.
//!
//! Wired as `shc_oracle::program_cache`.

use crate::devnet_accounts::AccountFetch;
use crate::sbpf_pipeline::extract_program_elf;
use shc_core::hash::to_hex;

/// Saved Devnet bundle slots the fetch is judged against
/// (`fixtures/devnet*`, nine bundles, 289 transactions).
pub const BUNDLE_SLOTS: [u64; 9] = [
    533_729_155,
    533_729_156,
    533_729_157,
    533_907_253,
    533_907_254,
    533_907_255,
    533_944_950,
    533_944_951,
    533_944_952,
];

/// One manifest program entry, in top-frequency-first order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramCacheEntry {
    pub program_id_hex: String,
    pub program_id: String,
    /// Uncovered transactions invoking this program (overlap kept:
    /// incidences sum to 281, more than the 259 uncovered).
    pub incidences: usize,
    /// Uncovered transactions whose first unsupported program is
    /// this one (sums to 258; the remaining uncovered transaction
    /// is gated by an unsupported Memo shape).
    pub gating_txs: usize,
    /// `elf-fetched`, `elf-in-program-account`, `native-no-elf`,
    /// `programdata-missing`, or another named non-ELF status.
    pub status: String,
    pub cache_file: String,
    pub context_slot: u64,
    pub programdata_id: Option<String>,
    pub elf_len: Option<usize>,
    pub elf_sha256: Option<String>,
    pub deploy_slot: Option<u64>,
    /// Bundle slots this ELF is proven live at (see module docs).
    pub proven_for_bundle_slots: Vec<u64>,
}

impl ProgramCacheEntry {
    pub fn has_elf(&self) -> bool {
        matches!(
            self.status.as_str(),
            "elf-fetched" | "elf-in-program-account"
        )
    }

    pub fn proven_for_all_bundle_slots(&self) -> bool {
        self.proven_for_bundle_slots.len() == BUNDLE_SLOTS.len()
    }
}

/// Parsed manifest: endpoint provenance plus ranked entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramCacheManifest {
    pub endpoint: String,
    pub fetched_at: String,
    pub entries: Vec<ProgramCacheEntry>,
}

fn field_str(chunk: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\": \"");
    let start = chunk.find(&needle)? + needle.len();
    let end = chunk[start..].find('"')? + start;
    Some(chunk[start..end].to_string())
}

fn field_u64(chunk: &str, key: &str) -> Option<Option<u64>> {
    let needle = format!("\"{key}\": ");
    let start = chunk.find(&needle)? + needle.len();
    let rest = &chunk[start..];
    if rest.starts_with("null") {
        return Some(None);
    }
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok().map(Some)
}

fn required_u64(chunk: &str, key: &str) -> Result<u64, String> {
    field_u64(chunk, key)
        .and_then(|v| v)
        .ok_or_else(|| format!("manifest entry missing numeric field {key}"))
}

/// Parse `fixtures/program-cache/manifest.json`. The oracle crate
/// is std-only (no serde), so this is a strict field scan over the
/// exact shape the fetch wrote; anything missing is an error,
/// never a default.
pub fn parse_program_cache_manifest(text: &str) -> Result<ProgramCacheManifest, String> {
    if !text.contains("\"format\": \"hypercore-program-cache-manifest 1\"") {
        return Err("manifest format is not hypercore-program-cache-manifest 1".to_string());
    }
    let endpoint = field_str(text, "endpoint").ok_or("manifest missing endpoint")?;
    let fetched_at = field_str(text, "fetched_at").ok_or("manifest missing fetched_at")?;
    let programs_at = text
        .rfind("\n  \"programs\": [")
        .ok_or("manifest missing programs array")?;
    let body = &text[programs_at..];
    let mut entries = Vec::new();
    for chunk in body.split("\"program_id_hex\": \"").skip(1) {
        let hex_end = chunk.find('"').ok_or("unterminated program_id_hex")?;
        let program_id_hex = chunk[..hex_end].to_string();
        if program_id_hex.len() != 64
            || !program_id_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(format!(
                "program_id_hex is not 64 lowercase hex: {program_id_hex}"
            ));
        }
        let proven = {
            let needle = "\"proven_for_bundle_slots\": [";
            let start = chunk
                .find(needle)
                .ok_or("manifest entry missing proven_for_bundle_slots")?
                + needle.len();
            let end = chunk[start..]
                .find(']')
                .ok_or("unterminated proven_for_bundle_slots")?
                + start;
            chunk[start..end]
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.parse::<u64>()
                        .map_err(|_| format!("proven slot is not a u64: {s}"))
                })
                .collect::<Result<Vec<u64>, String>>()?
        };
        entries.push(ProgramCacheEntry {
            program_id_hex,
            program_id: field_str(chunk, "program_id").ok_or("entry missing program_id")?,
            incidences: usize::try_from(required_u64(chunk, "incidences")?)
                .map_err(|_| "incidences does not fit usize")?,
            gating_txs: usize::try_from(required_u64(chunk, "gating_txs")?)
                .map_err(|_| "gating_txs does not fit usize")?,
            status: field_str(chunk, "status").ok_or("entry missing status")?,
            cache_file: field_str(chunk, "cache_file").ok_or("entry missing cache_file")?,
            context_slot: required_u64(chunk, "context_slot")?,
            programdata_id: field_str(chunk, "programdata_id"),
            elf_len: match field_u64(chunk, "elf_len") {
                Some(v) => v
                    .map(usize::try_from)
                    .transpose()
                    .map_err(|_| "elf_len does not fit usize")?,
                None => None,
            },
            elf_sha256: field_str(chunk, "elf_sha256"),
            deploy_slot: field_u64(chunk, "deploy_slot").flatten(),
            proven_for_bundle_slots: proven,
        });
    }
    if entries.is_empty() {
        return Err("manifest has no program entries".to_string());
    }
    Ok(ProgramCacheManifest {
        endpoint,
        fetched_at,
        entries,
    })
}

/// Aggregate verification outcome. Incidences and gating counts are
/// kept separate throughout: neither is a transaction-coverage
/// claim.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProgramCacheSummary {
    pub programs: usize,
    pub incidences: usize,
    pub gating_txs: usize,
    pub elf_fetched: usize,
    pub elf_fetched_incidences: usize,
    pub elf_fetched_gating_txs: usize,
    pub proven_for_all_bundle_slots: usize,
    pub proven_for_all_incidences: usize,
    pub proven_for_all_gating_txs: usize,
    pub total_elf_bytes: usize,
    /// `(status, programs)` for non-ELF statuses, sorted by status.
    pub non_elf_statuses: Vec<(String, usize)>,
}

fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Verify every manifest entry against the parsed cache fetches:
/// ELF entries must extract with the exact recorded length, hash,
/// deploy slot, and proven-slot set; non-ELF entries must fail
/// extraction with the matching named kind. Any disagreement is
/// an error naming the program, never a silent recount.
pub fn verify_program_cache(
    manifest: &ProgramCacheManifest,
    fetches: &[AccountFetch],
) -> Result<ProgramCacheSummary, String> {
    let fetch_refs: Vec<&AccountFetch> = fetches.iter().collect();
    let mut summary = ProgramCacheSummary {
        programs: manifest.entries.len(),
        ..ProgramCacheSummary::default()
    };
    let mut non_elf: Vec<(String, usize)> = Vec::new();
    for entry in &manifest.entries {
        summary.incidences += entry.incidences;
        summary.gating_txs += entry.gating_txs;
        let program_id = parse_hex32(&entry.program_id_hex)
            .ok_or_else(|| format!("{}: bad program_id_hex", entry.program_id))?;
        let extracted = extract_program_elf(&fetch_refs, &program_id);
        if entry.has_elf() {
            let elf = extracted.map_err(|e| {
                format!(
                    "{}: manifest says {} but extraction failed: {e}",
                    entry.program_id, entry.status
                )
            })?;
            if Some(elf.elf_len()) != entry.elf_len {
                return Err(format!(
                    "{}: elf_len manifest {:?} != extracted {}",
                    entry.program_id,
                    entry.elf_len,
                    elf.elf_len()
                ));
            }
            if entry.elf_sha256.as_deref() != Some(to_hex(&elf.elf_sha256).as_str()) {
                return Err(format!(
                    "{}: elf_sha256 manifest {:?} != extracted {}",
                    entry.program_id,
                    entry.elf_sha256,
                    to_hex(&elf.elf_sha256)
                ));
            }
            if elf.deploy_slot != entry.deploy_slot {
                return Err(format!(
                    "{}: deploy_slot manifest {:?} != extracted {:?}",
                    entry.program_id, entry.deploy_slot, elf.deploy_slot
                ));
            }
            if elf.observation_slot() != Some(entry.context_slot) {
                return Err(format!(
                    "{}: context_slot manifest {} != extracted {:?}",
                    entry.program_id,
                    entry.context_slot,
                    elf.observation_slot()
                ));
            }
            let proven: Vec<u64> = BUNDLE_SLOTS
                .iter()
                .copied()
                .filter(|slot| elf.proof_for_slot(*slot).is_proven())
                .collect();
            if proven != entry.proven_for_bundle_slots {
                return Err(format!(
                    "{}: proven slots manifest {:?} != extracted {:?}",
                    entry.program_id, entry.proven_for_bundle_slots, proven
                ));
            }
            summary.elf_fetched += 1;
            summary.elf_fetched_incidences += entry.incidences;
            summary.elf_fetched_gating_txs += entry.gating_txs;
            summary.total_elf_bytes += elf.elf_len();
            if entry.proven_for_all_bundle_slots() {
                summary.proven_for_all_bundle_slots += 1;
                summary.proven_for_all_incidences += entry.incidences;
                summary.proven_for_all_gating_txs += entry.gating_txs;
            }
        } else {
            let expected_kind = match entry.status.as_str() {
                "native-no-elf" => "native-program",
                "programdata-missing" => "programdata-missing",
                "missing-account" => "missing-account",
                "not-executable" => "not-executable",
                "unknown-loader" => "unknown-loader",
                other => {
                    return Err(format!(
                        "{}: unknown manifest status {other}",
                        entry.program_id
                    ));
                }
            };
            match extracted {
                Ok(_) => {
                    return Err(format!(
                        "{}: manifest says {} but an ELF extracted",
                        entry.program_id, entry.status
                    ));
                }
                Err(e) if e.kind() != expected_kind => {
                    return Err(format!(
                        "{}: manifest says {} but extraction failed as {}",
                        entry.program_id,
                        entry.status,
                        e.kind()
                    ));
                }
                Err(_) => {}
            }
            if !entry.proven_for_bundle_slots.is_empty() {
                return Err(format!(
                    "{}: non-ELF entry claims proven slots",
                    entry.program_id
                ));
            }
            match non_elf.iter_mut().find(|(s, _)| *s == entry.status) {
                Some((_, count)) => *count += 1,
                None => non_elf.push((entry.status.clone(), 1)),
            }
        }
    }
    non_elf.sort();
    summary.non_elf_statuses = non_elf;
    Ok(summary)
}
