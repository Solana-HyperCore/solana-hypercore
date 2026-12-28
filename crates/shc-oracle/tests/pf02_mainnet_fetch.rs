//! Program fetch + pre-state round: mainnet program +
//! programdata cache for the gating programs of slot 482183926
//! (covered 6/276, uncovered 270 all unsupported-program, 77
//! distinct gating programs), cached under
//! `fixtures/program-cache-mainnet/` by
//! `fetch_mainnet_programs.py` (read-only public RPC:
//! getBlock + getMultipleAccounts, finalized).
//!
//! What this file proves offline, from the manifest and the cached
//! bytes alone (no network):
//!
//! * The gating set is exactly the recorded one: 77 programs ranked
//!   by top-level tx-incidence (largest 73), incidences summing to
//!   429, re-derived from the block by the fetch script (distinct
//!   top-level programs 79 minus System/ComputeBudget; the 6
//!   transactions invoking only those two are the covered 6).
//! * Selection is exactly top-incidence-first under the 16 MiB
//!   stored-bytes cap: replaying the greedy rule over the
//!   manifest's per-program stored costs reproduces every
//!   cached/skipped-by-size status. Cached: 30 programs, 342/429
//!   incidences; skipped-by-size: 47 programs, 87 incidences, with
//!   exact sizes/hashes still pinned. The 189/270 figure is an
//!   upper bound only (uncovered txs whose every gating program is
//!   cached); pre-state, syscalls, CPI and ALT contents still gate
//!   replay, so no coverage flip is claimed here.
//! * Cached files reconstruct the exact account bytes: stored
//!   files trim trailing zero bytes only (programdata accounts are
//!   often allocated far beyond the ELF), and stored prefix +
//!   `trailing_zero_bytes` zeros hashes to the pinned full-data
//!   sha256 at the pinned `data_len` for every cached account.
//! * Upgradeable program accounts decode (via the oracle's own
//!   loader decoder) to the manifest's programdata address, and
//!   cached programdata decodes to the pinned deployment slot and
//!   ELF-region hash with ELF magic present.
//! * Historical honesty: every fetch context slot is far after the
//!   block slot (getMultipleAccounts has no historical-slot
//!   parameter; minContextSlot is a lower bound only), so nothing
//!   here is slot-482183926 account state. The only historical
//!   claim is per-program ELF binding: deployment slot strictly
//!   before the block and still current at fetch time means that
//!   ELF was live at the block (15 of the 30 cached; 46 of 77
//!   overall). Upgraded-at/after the block (10 cached),
//!   BPF-loader-v2 with no deployment slot (2 cached, incl. the
//!   largest, AToken), programdata-missing (2 cached program-only)
//!   and native (1 cached) are labelled not-bound exactly.
//!
//! If the cache is re-fetched, the pinned numbers below are
//! supposed to fail: re-derive them from the new manifest, never
//! edit one number to match a claim.
//!
//! Cache-push decision (see docs/STATUS.md): the cached
//! account bytes under `accounts/` (17 MB binary) are NOT pushed
//! to GitHub; the manifest and `fetch_mainnet_programs.py` are.
//! When `accounts/` is absent (CI), the manifest-internal
//! assertions below still run in full (provenance, ranking,
//! totals, greedy selection, pinned hashes/counts, binding
//! partition) and only the byte-reconstruction / decode portion
//! is skipped, with an explicit `CACHE-DATA-ABSENT` line printed
//! -- never a silent pass. When `accounts/` is present, every
//! byte is verified exactly as before, and a partial cache
//! fails (missing/orphan files are named).

use std::collections::BTreeSet;
use std::path::PathBuf;

use shc_oracle::block_bundle::encode_hex;
use shc_oracle::devnet_accounts::{
    LoaderKind, UpgradeableLoaderState, decode_upgradeable_loader_state, encode_base58_32,
    parse_pubkey_base58,
};

const BLOCK_SLOT: u64 = 482_183_926;
const CAP_BYTES: u64 = 16 * 1024 * 1024;

fn cache_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/program-cache-mainnet")
}

/// Cache-push decision: cached account bytes are not in
/// git; manifest + fetch script are. Absence is all-or-nothing:
/// no `accounts/` directory means CI mode (manifest-internal
/// verification + labelled skip of byte verification); a present
/// directory must be complete or the tests fail naming files.
fn cache_data_present() -> bool {
    // Sentinel: the largest cached program account. A stray
    // accounts/ directory holding only a file or two (for example
    // the native Ed25519 program file that reached GitHub) is not
    // the cache and must take the labelled absent path; once the
    // sentinel is present the cache must be complete or the tests
    // fail naming missing/orphan files.
    cache_dir()
        .join("accounts/ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL.program.bin")
        .is_file()
}

fn cache_data_absent_skip(what: &str) {
    eprintln!(
        "CACHE-DATA-ABSENT: fixtures/program-cache-mainnet/accounts/ not in tree; \
         skipping {what}; manifest-internal pins above still verified. \
         Refetch with fixtures/program-cache-mainnet/fetch_mainnet_programs.py \
         for full byte verification (docs/STATUS.md)."
    );
}

fn manifest_text() -> String {
    std::fs::read_to_string(cache_dir().join("manifest.json"))
        .expect("program-cache-mainnet manifest must exist")
}

/// Minimal field extraction for this manifest's known shape (the
/// oracle crate is std-only; no JSON dependency). Each helper finds
/// the first `"key": value` in `text`.
fn field<'a>(text: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":");
    let start = text
        .find(&needle)
        .unwrap_or_else(|| panic!("manifest missing field {key}"))
        + needle.len();
    text[start..].trim_start()
}

fn num(text: &str, key: &str) -> u64 {
    let rest = field(text, key);
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("field {key} is not a number: {rest:.40}"))
}

fn opt_num(text: &str, key: &str) -> Option<u64> {
    if field(text, key).starts_with("null") {
        None
    } else {
        Some(num(text, key))
    }
}

fn string(text: &str, key: &str) -> String {
    let rest = field(text, key);
    assert!(rest.starts_with('"'), "field {key} is not a string");
    rest[1..].split('"').next().unwrap().to_string()
}

fn opt_string(text: &str, key: &str) -> Option<String> {
    if field(text, key).starts_with("null") {
        None
    } else {
        Some(string(text, key))
    }
}

fn boolean(text: &str, key: &str) -> bool {
    field(text, key).starts_with("true")
}

/// One program record: the manifest chunk from its `"rank":` to the
/// next program's, split at the nested account objects.
struct Program {
    head: String,
    program_account: Option<String>,
    programdata: Option<String>,
}

impl Program {
    fn rank(&self) -> u64 {
        num(&self.head, "rank")
    }
    fn id(&self) -> String {
        string(&self.head, "program_id")
    }
    fn incidence(&self) -> u64 {
        num(&self.head, "tx_incidence")
    }
    fn status(&self) -> String {
        string(&self.head, "status")
    }
    fn binding(&self) -> String {
        string(&self.head, "historical_binding")
    }
    fn loader(&self) -> String {
        string(&self.head, "loader_kind")
    }
    fn is_cached(&self) -> bool {
        matches!(
            self.status().as_str(),
            "cached" | "cached-native-no-elf" | "cached-program-only-programdata-missing"
        )
    }
    /// Stored bytes this program would occupy (recorded for cached
    /// and skipped alike, from the full fetch).
    fn stored_cost(&self) -> u64 {
        let mut cost = 0;
        if let Some(pa) = &self.program_account {
            cost += num(pa, "stored_len");
        }
        if let Some(pd) = &self.programdata
            && string(pd, "status") == "present"
        {
            cost += num(pd, "stored_len");
        }
        cost
    }
}

fn programs(manifest: &str) -> Vec<Program> {
    let programs_at = manifest.find("\"programs\":").expect("programs array");
    let body = &manifest[programs_at..];
    body.split("\"rank\":")
        .skip(1)
        .map(|chunk| {
            let chunk = format!("\"rank\":{chunk}");
            let (head, rest) = match chunk.split_once("\"program_account\":") {
                Some((head, rest)) => (head.to_string(), rest.to_string()),
                None => (chunk.clone(), String::new()),
            };
            let (pa, pd) = match rest.split_once("\"programdata\":") {
                Some((pa, pd)) => (Some(pa.to_string()), Some(pd.to_string())),
                None => (None, None),
            };
            // `"program_account": null` / `"programdata": null` shapes.
            let pa = pa.filter(|text| !text.trim_start().starts_with("null"));
            let pd = pd.filter(|text| !text.trim_start().starts_with("null"));
            Program {
                head,
                program_account: pa,
                programdata: pd,
            }
        })
        .collect()
}

fn totals(manifest: &str) -> &str {
    let at = manifest.find("\"totals\":").expect("totals object");
    &manifest[at..]
}

/// Reconstruct exact account bytes from a cached stored file and
/// verify every pinned length/hash in its manifest record.
fn reconstruct(account_record: &str, what: &str) -> Vec<u8> {
    let file = opt_string(account_record, "file")
        .unwrap_or_else(|| panic!("{what}: cached account has no file"));
    let stored = std::fs::read(cache_dir().join(&file))
        .unwrap_or_else(|err| panic!("{what}: cannot read {file}: {err}"));
    assert_eq!(
        stored.len() as u64,
        num(account_record, "stored_len"),
        "{what}: stored_len"
    );
    assert_eq!(
        encode_hex(&shc_core::hash::sha256(&stored)),
        string(account_record, "stored_sha256"),
        "{what}: stored_sha256"
    );
    assert!(
        stored.last().is_none_or(|byte| *byte != 0),
        "{what}: stored prefix must end at the last non-zero byte"
    );
    let mut data = stored;
    data.resize(num(account_record, "data_len") as usize, 0);
    assert_eq!(
        data.len() as u64 - num(account_record, "stored_len"),
        num(account_record, "trailing_zero_bytes"),
        "{what}: trailing_zero_bytes"
    );
    assert_eq!(
        encode_hex(&shc_core::hash::sha256(&data)),
        string(account_record, "data_sha256"),
        "{what}: reconstructed data_sha256"
    );
    assert_eq!(
        opt_num(account_record, "space"),
        Some(data.len() as u64),
        "{what}: space equals data_len"
    );
    data
}

#[test]
fn manifest_provenance_is_exact_and_not_historical_state() {
    let manifest = manifest_text();
    assert_eq!(
        string(&manifest, "format"),
        "hypercore-mainnet-program-cache 1"
    );
    assert_eq!(string(&manifest, "cluster"), "mainnet-beta");
    assert_eq!(
        string(&manifest, "endpoint"),
        "https://api.mainnet-beta.solana.com"
    );
    assert_eq!(num(&manifest, "slot"), BLOCK_SLOT);
    assert_eq!(num(&manifest, "parent_slot"), BLOCK_SLOT - 1);
    assert_eq!(num(&manifest, "tx_count"), 276);
    assert_eq!(num(&manifest, "distinct_top_level_programs"), 79);
    assert_eq!(num(&manifest, "gating_programs"), 77);
    assert_eq!(num(&manifest, "largest_gating_tx_incidence"), 73);
    assert_eq!(num(&manifest, "txs_with_no_gating_program"), 6);
    assert_eq!(num(&manifest, "max_total_data_bytes"), CAP_BYTES);
    // Fetch provenance: 24 read-only requests, no throttling hit.
    assert_eq!(num(&manifest, "request_count"), 24);
    assert!(
        manifest.contains("\"throttle_events_429\": []"),
        "no 429 was recorded for this fetch"
    );
    assert!(
        manifest.contains("minContextSlot is a lower bound only"),
        "historical limitation must stay stated in the manifest"
    );
    // Every recorded context slot is fetch-time state, far after
    // the block: never relabelled as slot-482183926 state.
    let mut context_slots = Vec::new();
    for chunk in manifest.split("\"context_slot\":").skip(1) {
        let rest = chunk.trim_start();
        if rest.starts_with("null") {
            continue;
        }
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        context_slots.push(digits.parse::<u64>().unwrap());
    }
    assert!(!context_slots.is_empty());
    assert!(
        context_slots
            .iter()
            .all(|slot| *slot > BLOCK_SLOT + 1_000_000),
        "context slots {context_slots:?} must all be fetch-time, not block-time"
    );
    eprintln!(
        "pf02 context slots {}..={} (block {BLOCK_SLOT})",
        context_slots.iter().min().unwrap(),
        context_slots.iter().max().unwrap()
    );
}

#[test]
fn gating_set_ranking_and_totals_are_pinned() {
    let manifest = manifest_text();
    let programs = programs(&manifest);
    assert_eq!(programs.len(), 77);
    let mut ids = BTreeSet::new();
    let mut previous_incidence = u64::MAX;
    for (index, program) in programs.iter().enumerate() {
        assert_eq!(program.rank(), index as u64 + 1);
        assert!(ids.insert(program.id()), "duplicate {}", program.id());
        assert!(
            program.incidence() <= previous_incidence,
            "rank {} breaks incidence order",
            program.rank()
        );
        previous_incidence = program.incidence();
        // Every gating program was fetched in full (hashes pinned)
        // whether or not the cap kept its bytes.
        assert!(program.program_account.is_some(), "{}", program.id());
    }
    assert_eq!(
        programs[0].id(),
        "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
    );
    assert_eq!(programs[0].incidence(), 73);
    assert_eq!(programs.iter().map(|p| p.incidence()).sum::<u64>(), 429);

    let totals = totals(&manifest);
    assert_eq!(num(totals, "gating_programs"), 77);
    assert_eq!(num(totals, "gating_tx_incidences"), 429);
    assert_eq!(num(totals, "cached_programs"), 30);
    assert_eq!(num(totals, "cached_tx_incidences"), 342);
    assert_eq!(num(totals, "skipped_by_size"), 47);
    assert_eq!(num(totals, "skipped_by_size_tx_incidences"), 87);
    assert_eq!(num(totals, "missing_or_malformed"), 0);
    assert_eq!(num(totals, "stored_data_bytes"), 16_773_931);
    assert!(num(totals, "stored_data_bytes") <= CAP_BYTES);
    assert_eq!(num(totals, "reconstructed_data_bytes"), 35_690_123);
    assert_eq!(num(totals, "downloaded_data_bytes_all_gating"), 90_348_360);
    assert_eq!(
        num(
            totals,
            "uncovered_txs_all_gating_programs_cached_upper_bound"
        ),
        189,
        "upper bound only; not a coverage flip"
    );
    // Cross-check totals against the per-program records.
    let cached: Vec<&Program> = programs.iter().filter(|p| p.is_cached()).collect();
    assert_eq!(cached.len(), 30);
    assert_eq!(cached.iter().map(|p| p.incidence()).sum::<u64>(), 342);
    assert_eq!(
        programs
            .iter()
            .filter(|p| p.status() == "skipped-by-size")
            .count(),
        47
    );
    // The top 18 by incidence are all cached; the first skip is
    // rank 19. Later cached programs are the small ones that fit
    // the remaining cap.
    assert!(programs[..18].iter().all(|p| p.is_cached()));
    assert_eq!(programs[18].status(), "skipped-by-size");
}

#[test]
fn selection_replays_exactly_as_top_first_greedy_under_cap() {
    let manifest = manifest_text();
    let programs = programs(&manifest);
    let mut remaining = CAP_BYTES;
    for program in &programs {
        let cost = program.stored_cost();
        if cost <= remaining {
            assert!(
                program.is_cached(),
                "rank {} {} cost {cost} fits remaining {remaining} but status is {}",
                program.rank(),
                program.id(),
                program.status()
            );
            remaining -= cost;
            assert_eq!(num(&program.head, "stored_data_bytes"), cost);
        } else {
            assert_eq!(
                program.status(),
                "skipped-by-size",
                "rank {} {} cost {cost} exceeds remaining {remaining}",
                program.rank(),
                program.id()
            );
            assert_eq!(num(&program.head, "stored_data_bytes"), 0);
        }
    }
    assert_eq!(CAP_BYTES - remaining, 16_773_931);
    eprintln!("pf02 cap spare bytes: {remaining}");
}

#[test]
fn cached_files_reconstruct_exact_bytes_and_no_orphans() {
    let manifest = manifest_text();
    let programs = programs(&manifest);
    let mut expected_files = BTreeSet::new();
    let mut stored_total = 0u64;
    for program in &programs {
        for (role, record) in [
            ("program", &program.program_account),
            ("programdata", &program.programdata),
        ] {
            let Some(record) = record else { continue };
            if role == "programdata" && string(record, "status") == "missing" {
                assert_eq!(program.binding(), "programdata-missing");
                continue;
            }
            if program.is_cached() {
                let file = opt_string(record, "file")
                    .unwrap_or_else(|| panic!("{} {role}: cached but no file", program.id()));
                assert_eq!(
                    file,
                    format!("accounts/{}.{role}.bin", program.id()),
                    "canonical cache filename"
                );
                expected_files.insert(file);
                stored_total += num(record, "stored_len");
                if cache_data_present() {
                    reconstruct(record, &format!("{} {role}", program.id()));
                } else {
                    // Manifest pin still checked without bytes:
                    // exact stored/full hashes and lengths recorded.
                    assert_eq!(string(record, "stored_sha256").len(), 64);
                    assert_eq!(string(record, "data_sha256").len(), 64);
                    assert_eq!(
                        num(record, "data_len") - num(record, "stored_len"),
                        num(record, "trailing_zero_bytes"),
                        "{} {role} trailing_zero_bytes pin",
                        program.id()
                    );
                }
            } else {
                // Skipped-by-size: exact hashes/sizes pinned, bytes
                // deliberately not cached.
                assert_eq!(opt_string(record, "file"), None, "{}", program.id());
                assert_eq!(string(record, "data_sha256").len(), 64);
                assert!(num(record, "data_len") > 0);
            }
        }
    }
    assert_eq!(stored_total, 16_773_931);
    assert_eq!(expected_files.len(), 55);
    if !cache_data_present() {
        cache_data_absent_skip("cached-file reconstruction and orphan check");
        return;
    }
    let on_disk: BTreeSet<String> = std::fs::read_dir(cache_dir().join("accounts"))
        .expect("accounts dir")
        .map(|entry| {
            format!(
                "accounts/{}",
                entry.expect("dir entry").file_name().to_string_lossy()
            )
        })
        .collect();
    assert_eq!(on_disk, expected_files, "no orphan or missing cache files");
}

#[test]
fn upgradeable_links_programdata_and_historical_binding() {
    let manifest = manifest_text();
    let programs = programs(&manifest);
    let mut binding_counts = std::collections::BTreeMap::new();
    let mut cached_binding_counts = std::collections::BTreeMap::new();
    let mut immutable_nonzero_reserved: Vec<String> = Vec::new();
    for program in &programs {
        *binding_counts.entry(program.binding()).or_insert(0usize) += 1;
        if program.is_cached() {
            *cached_binding_counts
                .entry(program.binding())
                .or_insert(0usize) += 1;
        }
        let pa = program.program_account.as_ref().unwrap();
        assert!(
            boolean(pa, "executable"),
            "{} program executable",
            program.id()
        );
        let owner = parse_pubkey_base58(&string(pa, "owner")).unwrap();
        assert_eq!(
            LoaderKind::from_owner(&owner).as_str(),
            program.loader(),
            "{} loader kind from owner",
            program.id()
        );
        match program.loader().as_str() {
            "bpf-loader-upgradeable" => {
                let pd = program.programdata.as_ref().unwrap();
                if string(pd, "status") == "missing" {
                    assert_eq!(program.binding(), "programdata-missing");
                    continue;
                }
                assert!(!boolean(pd, "executable"), "{} programdata", program.id());
                assert!(boolean(pd, "elf_magic"), "{} ELF magic", program.id());
                let deployment_slot = num(pd, "deployment_slot");
                let expected = if deployment_slot < BLOCK_SLOT {
                    "elf-proven-at-block-slot"
                } else {
                    "upgraded-at-or-after-block-slot-elf-not-bound"
                };
                assert_eq!(program.binding(), expected, "{}", program.id());
                if program.is_cached() && cache_data_present() {
                    // Program account decodes to exactly the
                    // manifest programdata address.
                    let program_data = reconstruct(pa, &program.id());
                    match decode_upgradeable_loader_state(&program_data) {
                        Ok(UpgradeableLoaderState::Program {
                            programdata_address,
                        }) => assert_eq!(
                            encode_base58_32(&programdata_address),
                            string(pd, "address"),
                            "{} programdata link",
                            program.id()
                        ),
                        other => panic!("{} program state: {other:?}", program.id()),
                    }
                    // Programdata decodes to the pinned deployment
                    // slot, authority and ELF-region hash.
                    // An immutable program (authority
                    // tag 0) whose reserved header bytes still
                    // hold the old authority key is canonical
                    // Agave state (bincode Option::None rewrites
                    // only the tag; SetAuthority to None leaves
                    // the key bytes, and canonical deserialization
                    // ignores them), so the decoder now accepts
                    // it as authority None instead of rejecting.
                    // The shape is still detected and pinned
                    // exactly below -- acceptance is not silence,
                    // and any decode error is a failure.
                    let pd_data = reconstruct(pd, &program.id());
                    if pd_data[12] == 0 && pd_data[13..45].iter().any(|byte| *byte != 0) {
                        immutable_nonzero_reserved.push(program.id());
                        assert_eq!(opt_string(pd, "upgrade_authority"), None);
                        assert_eq!(
                            u32::from_le_bytes(pd_data[0..4].try_into().unwrap()),
                            3,
                            "{} programdata discriminant",
                            program.id()
                        );
                        assert_eq!(
                            u64::from_le_bytes(pd_data[4..12].try_into().unwrap()),
                            deployment_slot,
                            "{} deployment slot",
                            program.id()
                        );
                    }
                    match decode_upgradeable_loader_state(&pd_data) {
                        Ok(UpgradeableLoaderState::ProgramData {
                            slot,
                            upgrade_authority,
                            elf_len,
                            elf_sha256,
                        }) => {
                            assert_eq!(slot, deployment_slot, "{}", program.id());
                            assert_eq!(
                                upgrade_authority.map(|key| encode_base58_32(&key)),
                                opt_string(pd, "upgrade_authority"),
                                "{} upgrade authority",
                                program.id()
                            );
                            assert_eq!(elf_len as u64, num(pd, "elf_region_len"));
                            assert_eq!(
                                encode_hex(&elf_sha256),
                                string(pd, "elf_region_sha256"),
                                "{} ELF region hash",
                                program.id()
                            );
                            assert_eq!(&pd_data[45..49], b"\x7fELF");
                        }
                        other => panic!("{} programdata state: {other:?}", program.id()),
                    }
                }
            }
            "bpf-loader-v2" => {
                // ELF lives in the program account; no deployment
                // slot exists, so historical binding is unproven.
                assert_eq!(program.binding(), "unbound-no-deployment-slot");
                assert!(program.programdata.is_none());
                assert!(boolean(pa, "elf_magic"), "{} ELF magic", program.id());
                if program.is_cached() && cache_data_present() {
                    let data = reconstruct(pa, &program.id());
                    assert_eq!(&data[..4], b"\x7fELF", "{}", program.id());
                }
            }
            "native-loader" => {
                assert_eq!(program.binding(), "native-no-elf");
                assert_eq!(program.id(), "Ed25519SigVerify111111111111111111111111111");
                if program.is_cached() && cache_data_present() {
                    assert_eq!(reconstruct(pa, &program.id()), b"ed25519_program");
                }
            }
            other => panic!("unexpected loader kind {other} for {}", program.id()),
        }
    }
    // Pinned binding partition: 46 proven of 77 overall, 15 of the
    // 30 cached; the rest are labelled not-bound, never upgraded.
    assert_eq!(binding_counts["elf-proven-at-block-slot"], 46);
    assert_eq!(
        binding_counts["upgraded-at-or-after-block-slot-elf-not-bound"],
        26
    );
    assert_eq!(binding_counts["unbound-no-deployment-slot"], 2);
    assert_eq!(binding_counts["programdata-missing"], 2);
    assert_eq!(binding_counts["native-no-elf"], 1);
    assert_eq!(cached_binding_counts["elf-proven-at-block-slot"], 15);
    assert_eq!(
        cached_binding_counts["upgraded-at-or-after-block-slot-elf-not-bound"],
        10
    );
    assert_eq!(cached_binding_counts["unbound-no-deployment-slot"], 2);
    assert_eq!(cached_binding_counts["programdata-missing"], 2);
    assert_eq!(cached_binding_counts["native-no-elf"], 1);
    if cache_data_present() {
        // Exactly one cached programdata has the immutable-with-
        // non-zero-reserved shape; since it decodes as
        // authority None (canonical), and the shape stays pinned.
        assert_eq!(
            immutable_nonzero_reserved,
            vec!["L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95".to_string()]
        );
    } else {
        // Manifest-side pin for the same program: recorded
        // upgrade authority is null (immutable). The reserved-
        // bytes shape itself is byte-level and joins the skip.
        let immutable = programs
            .iter()
            .find(|p| p.id() == "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95")
            .expect("pinned immutable program in manifest");
        let pd = immutable.programdata.as_ref().unwrap();
        assert_eq!(opt_string(pd, "upgrade_authority"), None);
        cache_data_absent_skip("cached program/programdata decode and ELF binding bytes");
    }
    eprintln!("pf02 binding counts: {binding_counts:?} cached: {cached_binding_counts:?}");
}
