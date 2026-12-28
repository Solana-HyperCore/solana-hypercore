//! Program fetch: the 70 distinct unsupported programs gating
//! the saved Devnet bundles (289 tx, covered 30, uncovered 259;
//! 281 incidences, 258 gating tx, top program gating 98) fetched
//! read-only from public Devnet RPC — program + programdata paired
//! in one `getMultipleAccounts` call per batch (<=100 keys; here
//! <=8), cached under `fixtures/program-cache/` in the canonical
//! `hypercore-devnet-accounts 1` format with a provenance manifest
//! (program id, context slot, endpoint, SHA-256 per account/ELF).
//!
//! What this proves, exactly: the manifest and the cache files
//! agree, account by account, through the same
//! `extract_program_elf` the sBPF pipeline uses, and the
//! proven-for-bundle-slot set is recomputed from deploy slot +
//! observation slot, not copied from the manifest's claim.
//!
//! What it does not prove: historical state. `getMultipleAccounts`
//! has no historical-slot parameter, so the fetch is current
//! finalized state at each batch context slot. An ELF deployed
//! after the bundle slots is present in the cache but proven for
//! none of them; native programs have no ELF; two programs'
//! programdata accounts were missing at fetch time. All are
//! recorded as-is. Fetching ELFs also flips no coverage by itself:
//! execution/syscalls/CPI/pre-state/comparison stay downstream.
//!
//! If a refetch changes any pinned count, re-derive the table from
//! the new manifest; never edit one number to match a claim.
//!
//! Cache-push decision (see docs/STATUS.md): the 18 batch
//! cache files (122 MB hex) are NOT pushed to GitHub; the manifest
//! is. When no batch file is present (CI), every manifest-internal
//! pin below still runs (ranking, counts, status partition, ELF
//! hash/length pins, proven-slot partition recomputed from the
//! manifest entries) and only the cache-byte verification is
//! skipped, with an explicit `CACHE-DATA-ABSENT` line printed --
//! never a silent pass. A partial cache (some batches present)
//! fails: present mode requires all 18.

use shc_oracle::devnet_accounts::{AccountFetch, DevnetAccountsConfig, parse_account_cache};
use shc_oracle::program_cache::{
    BUNDLE_SLOTS, ProgramCacheManifest, parse_program_cache_manifest, verify_program_cache,
};

fn cache_dir() -> String {
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/program-cache").to_string()
}

fn load_manifest() -> ProgramCacheManifest {
    let text = std::fs::read_to_string(format!("{}/manifest.json", cache_dir()))
        .expect("program-cache manifest fixture");
    parse_program_cache_manifest(&text).expect("manifest must parse")
}

/// Cache-reading caps raised to the hard maxima: programdata ELFs
/// are megabyte-scale, unlike the sampling defaults.
fn config() -> DevnetAccountsConfig {
    let mut config = DevnetAccountsConfig::new("pf01-test");
    config.max_accounts = 32;
    config.max_account_data_bytes = 10 * 1024 * 1024;
    config.max_total_data_bytes = 16 * 1024 * 1024;
    config.max_response_bytes = 32 * 1024 * 1024;
    config
}

/// Cache-push decision: batch bytes are not in git, the
/// manifest is. All-or-nothing: zero batch files = CI mode
/// (manifest-internal verification + labelled skip); any batch
/// present = full verification, missing batches fail by name.
fn cache_data_present(manifest: &ProgramCacheManifest) -> bool {
    let present = manifest
        .entries
        .iter()
        .map(|e| e.cache_file.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .iter()
        .filter(|file| std::path::Path::new(&format!("{}/{file}", cache_dir())).exists())
        .count();
    assert!(
        present == 0 || present == 18,
        "partial program cache: {present}/18 batch files present; \
         restore all batches or remove them all (docs/STATUS.md)"
    );
    present == 18
}

fn cache_data_absent_skip(what: &str) {
    eprintln!(
        "CACHE-DATA-ABSENT: fixtures/program-cache/batch-*.cache not in tree; \
         skipping {what}; manifest-internal pins still verified. \
         Refetch the paired program/programdata batches for full \
         byte verification (docs/STATUS.md)."
    );
}

/// Manifest-internal pins that must hold with or without the
/// batch bytes: status partition, ELF hash/length pins, and the
/// proven-slot partition recomputed from manifest entries.
fn verify_manifest_internal(manifest: &ProgramCacheManifest) {
    assert_eq!(manifest.entries.len(), 70);
    let elf: Vec<_> = manifest.entries.iter().filter(|e| e.has_elf()).collect();
    assert_eq!(elf.len(), 67, "67/70 ELFs fetched per manifest");
    assert_eq!(elf.iter().map(|e| e.incidences).sum::<usize>(), 278);
    assert_eq!(elf.iter().map(|e| e.gating_txs).sum::<usize>(), 256);
    assert_eq!(
        elf.iter().filter_map(|e| e.elf_len).sum::<usize>(),
        63_815_304,
        "pinned total ELF bytes"
    );
    for entry in &manifest.entries {
        if entry.has_elf() {
            let hash = entry.elf_sha256.as_ref().expect("ELF entry pins hash");
            assert_eq!(hash.len(), 64, "{} elf_sha256 pin", entry.program_id);
            assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
            assert!(entry.elf_len.is_some_and(|len| len > 0));
        } else {
            assert!(
                entry.proven_for_bundle_slots.is_empty(),
                "non-ELF {} claims no proven slots",
                entry.program_id
            );
        }
        for slot in &entry.proven_for_bundle_slots {
            assert!(BUNDLE_SLOTS.contains(slot));
            assert!(entry.context_slot >= *slot);
        }
    }
    let mut non_elf: Vec<(String, usize)> = Vec::new();
    for entry in manifest.entries.iter().filter(|e| !e.has_elf()) {
        match non_elf
            .iter_mut()
            .find(|(status, _)| *status == entry.status)
        {
            Some((_, count)) => *count += 1,
            None => non_elf.push((entry.status.clone(), 1)),
        }
    }
    non_elf.sort();
    assert_eq!(
        non_elf,
        vec![
            ("native-no-elf".to_string(), 1),
            ("programdata-missing".to_string(), 2),
        ]
    );
    let proven_all: Vec<_> = manifest
        .entries
        .iter()
        .filter(|e| e.proven_for_all_bundle_slots())
        .collect();
    assert_eq!(proven_all.len(), 60);
    assert_eq!(proven_all.iter().map(|e| e.incidences).sum::<usize>(), 270);
    assert_eq!(proven_all.iter().map(|e| e.gating_txs).sum::<usize>(), 249);
    let partial: Vec<(&str, usize)> = manifest
        .entries
        .iter()
        .filter(|e| e.has_elf() && !e.proven_for_all_bundle_slots())
        .map(|e| (e.program_id.as_str(), e.proven_for_bundle_slots.len()))
        .collect();
    assert_eq!(partial.len(), 7);
    assert_eq!(
        partial.iter().filter(|(_, proven)| *proven == 0).count(),
        6,
        "six ELFs deployed after every bundle slot: {partial:?}"
    );
    assert!(
        partial.iter().any(
            |(id, proven)| *id == "AHZ4nAbNhMVAePEPD7L7thnUez2SnNYyuwiXqw73GbdX" && *proven == 6
        ),
        "one ELF deployed mid-corpus, proven for 6 of 9 slots: {partial:?}"
    );
}

fn load_fetches(manifest: &ProgramCacheManifest) -> Vec<AccountFetch> {
    let mut files: Vec<&str> = manifest
        .entries
        .iter()
        .map(|e| e.cache_file.as_str())
        .collect();
    files.sort_unstable();
    files.dedup();
    assert_eq!(files.len(), 18, "18 paired batches");
    files
        .iter()
        .map(|file| {
            let text = std::fs::read_to_string(format!("{}/{file}", cache_dir()))
                .unwrap_or_else(|e| panic!("read {file}: {e}"));
            parse_account_cache(&text, &config()).unwrap_or_else(|e| panic!("parse {file}: {e}"))
        })
        .collect()
}

#[test]
fn pf01_manifest_ranked_top_frequency_first() {
    let manifest = load_manifest();
    assert_eq!(manifest.endpoint, "https://api.devnet.solana.com");
    assert_eq!(manifest.entries.len(), 70);
    // Ranked by incidence, descending; sums are the recount
    // (281 incidences over 258 gating transactions).
    assert!(
        manifest
            .entries
            .windows(2)
            .all(|w| w[0].incidences >= w[1].incidences)
    );
    assert_eq!(
        manifest.entries.iter().map(|e| e.incidences).sum::<usize>(),
        281
    );
    assert_eq!(
        manifest.entries.iter().map(|e| e.gating_txs).sum::<usize>(),
        258
    );
    let top = &manifest.entries[0];
    assert_eq!(
        top.program_id,
        "TroLg8TEhJbB633xDmaePigrjD34BYWyk49NpNoct8G"
    );
    assert_eq!((top.incidences, top.gating_txs), (102, 98));
    assert_eq!(top.status, "elf-fetched");
    assert!(top.proven_for_all_bundle_slots());
    // No duplicate program ids.
    let mut ids: Vec<&str> = manifest
        .entries
        .iter()
        .map(|e| e.program_id_hex.as_str())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 70);
}

#[test]
fn pf01_cache_verifies_against_manifest() {
    let manifest = load_manifest();
    verify_manifest_internal(&manifest);
    if !cache_data_present(&manifest) {
        cache_data_absent_skip("manifest-vs-cache-byte verification (verify_program_cache)");
        return;
    }
    let fetches = load_fetches(&manifest);
    // Paired accounting: 138 accounts requested (70 programs + 68
    // programdata), 136 found, 2 missing (the two programdata
    // accounts below). Every batch shares one context slot, so
    // each program/programdata pair is same-slot bound.
    assert_eq!(fetches.iter().map(|f| f.accounts.len()).sum::<usize>(), 138);
    assert_eq!(fetches.iter().map(|f| f.found()).sum::<usize>(), 136);
    assert_eq!(fetches.iter().map(|f| f.missing()).sum::<usize>(), 2);
    for fetch in &fetches {
        assert_eq!(fetch.provenance.endpoint, "https://api.devnet.solana.com");
        assert_eq!(fetch.provenance.cluster, "devnet");
        assert!(fetch.provenance.context_slot.is_some());
        assert!(fetch.accounts.len() <= 100);
    }

    let summary = verify_program_cache(&manifest, &fetches)
        .expect("manifest and cache files must agree exactly");
    eprintln!("PF01 summary: {summary:?}");
    assert_eq!(summary.programs, 70);
    assert_eq!(summary.incidences, 281);
    assert_eq!(summary.gating_txs, 258);
    // 67/70 ELFs fetched (66 upgradeable programdata + AToken's
    // loader-v2 ELF in the program account), covering 278/281
    // incidences and 256/258 gating transactions. The other three:
    // Ed25519 native (no ELF exists, gating 0) and two programs
    // whose programdata was missing at fetch time (gating 1 each).
    assert_eq!(summary.elf_fetched, 67);
    assert_eq!(summary.elf_fetched_incidences, 278);
    assert_eq!(summary.elf_fetched_gating_txs, 256);
    assert_eq!(
        summary.non_elf_statuses,
        vec![
            ("native-no-elf".to_string(), 1),
            ("programdata-missing".to_string(), 2),
        ]
    );
    // 60 ELFs are proven live at every saved bundle slot
    // (deploy slot <= earliest bundle slot <= observation):
    // 270 incidences, 249 gating transactions. Of the remaining
    // fetched ELFs, one was deployed mid-corpus (proven for the
    // last 6 bundle slots) and six were deployed after all bundle
    // slots (present, proven for none — historical ELF unavailable
    // via this RPC, recorded honestly, never substituted).
    assert_eq!(summary.proven_for_all_bundle_slots, 60);
    assert_eq!(summary.proven_for_all_incidences, 270);
    assert_eq!(summary.proven_for_all_gating_txs, 249);
    assert_eq!(summary.total_elf_bytes, 63_815_304);

    let partial: Vec<(&str, usize)> = manifest
        .entries
        .iter()
        .filter(|e| e.has_elf() && !e.proven_for_all_bundle_slots())
        .map(|e| (e.program_id.as_str(), e.proven_for_bundle_slots.len()))
        .collect();
    assert_eq!(partial.len(), 7);
    assert_eq!(
        partial.iter().filter(|(_, proven)| *proven == 0).count(),
        6,
        "six ELFs deployed after every bundle slot: {partial:?}"
    );
    assert!(
        partial.iter().any(
            |(id, proven)| *id == "AHZ4nAbNhMVAePEPD7L7thnUez2SnNYyuwiXqw73GbdX" && *proven == 6
        ),
        "one ELF deployed mid-corpus, proven for 6 of 9 slots: {partial:?}"
    );
    for entry in &manifest.entries {
        for slot in &entry.proven_for_bundle_slots {
            assert!(BUNDLE_SLOTS.contains(slot));
            assert!(entry.context_slot >= *slot);
        }
    }
}

#[test]
fn pf01_tampered_manifest_is_refused() {
    let mut manifest = load_manifest();
    if !cache_data_present(&manifest) {
        // Without batch bytes there is nothing to refuse against;
        // pin the exact manifest hash the tamper case mutates, so
        // a manifest edit still fails here, and label the skip.
        assert_eq!(
            manifest.entries[0].elf_sha256.as_deref(),
            Some("766fee12ad1e24b8c6d8ca1326b9fde40fada60738fbac5c5617ee3f553ab319"),
            "top program ELF hash pin"
        );
        cache_data_absent_skip("tampered-manifest refusal against cache bytes");
        return;
    }
    let fetches = load_fetches(&manifest);
    // A manifest claiming a different ELF hash than the cache
    // holds must fail verification, naming the program.
    manifest.entries[0].elf_sha256 = Some("00".repeat(32));
    let err =
        verify_program_cache(&manifest, &fetches).expect_err("tampered elf_sha256 must be refused");
    assert!(
        err.contains("TroLg8TEhJbB633xDmaePigrjD34BYWyk49NpNoct8G"),
        "{err}"
    );
    // A non-ELF entry claiming proven slots is likewise refused.
    let mut manifest = load_manifest();
    let native = manifest
        .entries
        .iter_mut()
        .find(|e| e.status == "native-no-elf")
        .expect("one native entry");
    native.proven_for_bundle_slots = vec![BUNDLE_SLOTS[0]];
    assert!(verify_program_cache(&manifest, &fetches).is_err());
}
