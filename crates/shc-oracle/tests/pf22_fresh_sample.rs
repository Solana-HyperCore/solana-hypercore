//! Prospective exact capture of a fresh Devnet sample.
//!
//! Simple words: historical pre-state cannot be fetched after the
//! fact, but a snapshot taken before looking at a block can
//! be exact pre-state for that block. `capture.py` derived a
//! 400-account candidate universe from earlier finalized blocks
//! only, snapshotted it in parallel finalized
//! `getMultipleAccounts` batches (an attempt counts only when all
//! batch context slots are equal; unequal attempts are the race,
//! recorded in the manifest and not merged), and only then
//! revealed the child block whose `parent_slot` equals the
//! snapshot context slot. The snapshot is the rooted bank state
//! at the parent slot, so it is exact pre-state for that child —
//! for universe accounts only. Accounts outside the universe have
//! no pre-state here and are never relabelled; txs touching them
//! stay uncovered / not-compared.
//!
//! Cache-push decision (see docs/STATUS.md): the five
//! cache data files (`prestate.cache` + four program batches,
//! 26 MB) are NOT pushed to GitHub; the manifest, bundle, meta,
//! alt-contents, universe and `capture.py` are. When the cache
//! files are absent (CI), manifest-internal pins and every
//! small-file check below still run, and only the portions that
//! need cache bytes are skipped with an explicit
//! `CACHE-DATA-ABSENT` line -- never a silent pass, and replay
//! counts are not claimed in that mode. A partial cache fails.
//!
//! This test is offline: it verifies the committed fixtures,
//! recomputes the exactness cross-checks against parent/child
//! meta balances, binds every invoked program ELF for the child
//! slot, and replays the block through the fixture path,
//! pinning status/fee/post-balance comparison counts exactly
//! (1/11 compared and matched after the runtime-seam
//! fix; it was 0/11 before: see the replay test).

use std::collections::{BTreeMap, BTreeSet};

use shc_oracle::block_bundle::{encode_hex, parse_block_bundle};
use shc_oracle::block_replay::{
    AltContents, FixtureText, ReplayFixtureInputs, parse_replay_cache, replay_block_with_fixtures,
    touched_accounts,
};
use shc_oracle::devnet_accounts::{decode_lookup_table, encode_base58_32, parse_pubkey_base58};
use shc_oracle::prestate_cache::{field_num_array, field_str_array};
use shc_oracle::sbpf_pipeline::extract_program_elf;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/fresh-sample");
const PARENT_SLOT: u64 = 536_787_965;
const CHILD_SLOT: u64 = 536_787_966;
const BUNDLE_FILE: &str = "devnet-block-536787966.bundle";
const PROGRAM_BATCHES: [&str; 4] = [
    "program-cache-batch-00.cache",
    "program-cache-batch-01.cache",
    "program-cache-batch-02.cache",
    "program-cache-batch-03.cache",
];

/// Cache data files excluded from git by the decision,
/// with their manifest-pinned byte lengths and SHA-256.
const CACHE_FILES: [(&str, u64, &str); 5] = [
    (
        "prestate.cache",
        5_394_968,
        "643866f73b665bc0e865c47ff39be8d7eabf326991ca4223b742863f26019c0f",
    ),
    (
        "program-cache-batch-00.cache",
        6_597_277,
        "28c2cb07d136c72f4622511f12151308f627139c5ffbb94a98a8a321b0ac266f",
    ),
    (
        "program-cache-batch-01.cache",
        6_749_008,
        "c61ec80691e2bf814bd1b5226ac8fb5e2a4cfbc06272cebebdd6382324a57bf0",
    ),
    (
        "program-cache-batch-02.cache",
        5_190_169,
        "e82b3820d035ecdd0ceec581713af7605397cf20f14e1d448c48be5fa81e7a11",
    ),
    (
        "program-cache-batch-03.cache",
        2_448_278,
        "7c0499a89825ca846d0bf4b5454338493926ea5f4d9fde2c1dc87c318ad63fb7",
    ),
];

/// All-or-nothing: zero cache files = CI mode; any present =
/// full verification and the rest must exist too.
fn cache_data_present() -> bool {
    let present = CACHE_FILES
        .iter()
        .filter(|(name, _, _)| std::path::Path::new(&format!("{DIR}/{name}")).exists())
        .count();
    assert!(
        present == 0 || present == CACHE_FILES.len(),
        "partial fresh-sample cache: {present}/{} files present; \
         restore all or remove all (docs/STATUS.md)",
        CACHE_FILES.len()
    );
    present == CACHE_FILES.len()
}

fn cache_data_absent_skip(what: &str) {
    eprintln!(
        "CACHE-DATA-ABSENT: fixtures/fresh-sample/*.cache not in tree; \
         skipping {what}; manifest/small-file pins still verified. \
         Recapture with fixtures/fresh-sample/capture.py for full \
         verification (docs/STATUS.md)."
    );
}

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn num_field(line: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\": ");
    let start = line
        .find(&needle)
        .unwrap_or_else(|| panic!("{key} in {line:.80}"))
        + needle.len();
    line[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap()
}

#[test]
fn manifest_hashes_and_capture_shape() {
    let manifest = read("manifest.json");
    assert!(manifest.contains("\"format\": \"hypercore-fresh-sample-manifest 1\""));
    assert!(manifest.contains(&format!("\"parent_slot_context\": {PARENT_SLOT}")));
    assert!(manifest.contains(&format!("\"child_slot\": {CHILD_SLOT}")));
    assert!(manifest.contains("\"previous_blockhash_matches_parent\": true"));
    // Race evidence is recorded, not hidden: 10 attempts, 5 with
    // equal batch contexts, 5 unequal (spread up to 2 slots).
    assert!(manifest.contains("\"equal_context_attempts\": 5"));
    assert!(manifest.contains("\"unequal_context_attempts\": 5"));
    assert!(manifest.contains("\"max_batch_context_spread_slots\": 2"));
    // Universe was blind: history ends well before the parent slot.
    assert!(manifest.contains("\"last_slot\": 536787714"));
    // Every small fixture file hash in the manifest matches the
    // file (these files are in git in both modes).
    for name in [
        "alt-contents.jsonl",
        BUNDLE_FILE,
        "capture.py",
        "meta.jsonl",
        "parent-meta.jsonl",
        "universe.json",
    ] {
        let sha = encode_hex(&shc_core::hash::sha256(read(name).as_bytes()));
        assert!(
            manifest.contains(&sha),
            "manifest sha256 for {name} must match the committed file"
        );
    }
    // Cache data files: hash-verified when present; when absent
    // (CI), the manifest must still pin their exact byte length
    // and SHA-256, checked against the literals above.
    for (name, bytes, sha) in CACHE_FILES {
        assert!(
            manifest.contains(&format!("\"{name}\"")),
            "manifest must list {name}"
        );
        assert!(
            manifest.contains(&format!("\"bytes\": {bytes}")),
            "manifest byte pin for {name}"
        );
        assert!(manifest.contains(sha), "manifest sha256 pin for {name}");
        if cache_data_present() {
            let actual = encode_hex(&shc_core::hash::sha256(read(name).as_bytes()));
            assert_eq!(actual, sha, "cache file {name} hash");
        }
    }
    if !cache_data_present() {
        cache_data_absent_skip("cache-file hash verification (pins checked instead)");
    }
}

#[test]
fn prestate_is_exact_parent_slot_for_universe_only() {
    if !cache_data_present() {
        // CI mode: snapshot counts come from the manifest pins,
        // the touched/missing split is recomputed from the
        // pushed universe.json + bundle + meta, and only the
        // snapshot-byte checks (account contents, ALT decode
        // from snapshot data) are skipped, labelled.
        let manifest = read("manifest.json");
        for pin in [
            "\"snapshot_accounts\": 400",
            "\"snapshot_present\": 371",
            "\"snapshot_absent\": 29",
        ] {
            assert!(manifest.contains(pin), "manifest pin {pin}");
        }
        let universe = read("universe.json");
        let snapshot_keys: BTreeSet<String> = universe
            .split("\"pubkey\": \"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap().to_string())
            .collect();
        assert_eq!(snapshot_keys.len(), 400, "universe accounts");
        let bundle = parse_block_bundle(&read(BUNDLE_FILE)).unwrap();
        assert_eq!(bundle.slot, CHILD_SLOT);
        assert_eq!(bundle.parent_slot, Some(PARENT_SLOT));
        assert_eq!(bundle.txs.len(), 11);
        assert_eq!(bundle.lookups.len(), 1);
        let alts: Vec<AltContents> = bundle
            .lookups
            .iter()
            .map(|(table, addresses)| {
                AltContents::declared(*table, addresses.clone(), "pf22 snapshot-at-parent")
            })
            .collect();
        let meta = read("meta.jsonl");
        let meta_lines: Vec<&str> = meta.lines().collect();
        assert_eq!(meta_lines.len(), 11);
        let mut fully_in = 0usize;
        for (index, tx) in bundle.txs.iter().enumerate() {
            let mut single = bundle.clone();
            single.txs = vec![tx.clone()];
            let touched = touched_accounts(&single, &alts);
            assert!(touched.is_complete(), "tx{index} touched set");
            let mut touched_b58: Vec<String> = touched
                .accounts
                .iter()
                .map(|a| encode_base58_32(&a.pubkey))
                .collect();
            touched_b58.sort();
            let line = meta_lines[index];
            assert_eq!(field_str_array(line, "touched").unwrap(), touched_b58);
            let missing: Vec<String> = touched_b58
                .iter()
                .filter(|k| !snapshot_keys.contains(*k))
                .cloned()
                .collect();
            assert_eq!(
                field_str_array(line, "touched_missing_from_snapshot").unwrap(),
                missing,
                "tx{index} missing split"
            );
            if missing.is_empty() {
                fully_in += 1;
            }
            let expected = tx.expected.unwrap();
            assert_eq!(expected.fee_lamports, Some(num_field(line, "fee")));
        }
        assert_eq!(fully_in, 5);
        cache_data_absent_skip("snapshot account contents and ALT decode from snapshot bytes");
        return;
    }
    let prestate = parse_replay_cache("prestate.cache", &read("prestate.cache")).unwrap();
    assert!(!prestate.synthetic);
    assert_eq!(prestate.cluster, "devnet");
    assert_eq!(prestate.slot, Some(PARENT_SLOT));
    assert_eq!(prestate.accounts.len(), 400);
    assert_eq!(
        prestate.accounts.values().filter(|a| a.is_some()).count(),
        371
    );
    assert_eq!(
        prestate.accounts.values().filter(|a| a.is_none()).count(),
        29
    );

    let bundle = parse_block_bundle(&read(BUNDLE_FILE)).unwrap();
    assert_eq!(bundle.slot, CHILD_SLOT);
    assert_eq!(bundle.parent_slot, Some(PARENT_SLOT));
    assert_eq!(bundle.txs.len(), 11);
    assert_eq!(bundle.lookups.len(), 1);

    // ALT contents in the bundle decode from the snapshot itself
    // (exact at the parent slot), last extended long before.
    let alt_text = read("alt-contents.jsonl");
    let alt_line = alt_text.lines().next().unwrap();
    assert!(alt_line.contains("\"source\": \"snapshot-at-parent-slot\""));
    assert!(alt_line.contains("\"bound\": true"));
    assert!(alt_line.contains("\"loaded_addresses_match\": true"));
    let (table, addresses) = &bundle.lookups[0];
    let table_account = prestate.accounts[table].as_ref().unwrap();
    let decoded = decode_lookup_table(&table_account.data).unwrap();
    assert_eq!(&decoded.addresses, addresses);
    assert!(decoded.last_extended_slot < CHILD_SLOT);
    assert_eq!(decoded.deactivation_slot, u64::MAX);

    // Per-tx touched sets recomputed from wire + ALT contents
    // must equal meta.jsonl, and the in/missing split against the
    // snapshot universe must match exactly.
    let alts: Vec<AltContents> = bundle
        .lookups
        .iter()
        .map(|(table, addresses)| {
            AltContents::declared(*table, addresses.clone(), "pf22 snapshot-at-parent")
        })
        .collect();
    let meta = read("meta.jsonl");
    let meta_lines: Vec<&str> = meta.lines().collect();
    assert_eq!(meta_lines.len(), 11);
    let snapshot_keys: BTreeSet<String> = prestate.accounts.keys().map(encode_base58_32).collect();
    let mut fully_in = 0usize;
    for (index, tx) in bundle.txs.iter().enumerate() {
        let mut single = bundle.clone();
        single.txs = vec![tx.clone()];
        let touched = touched_accounts(&single, &alts);
        assert!(
            touched.is_complete(),
            "tx{index} touched set must resolve: {:?}",
            touched.blockers
        );
        let mut touched_b58: Vec<String> = touched
            .accounts
            .iter()
            .map(|a| encode_base58_32(&a.pubkey))
            .collect();
        touched_b58.sort();
        let line = meta_lines[index];
        assert_eq!(field_str_array(line, "touched").unwrap(), touched_b58);
        let missing: Vec<String> = touched_b58
            .iter()
            .filter(|k| !snapshot_keys.contains(*k))
            .cloned()
            .collect();
        assert_eq!(
            field_str_array(line, "touched_missing_from_snapshot").unwrap(),
            missing,
            "tx{index} missing split"
        );
        if missing.is_empty() {
            fully_in += 1;
        }
        // Bundle outcome/fee agree with meta.
        let expected = tx.expected.unwrap();
        assert_eq!(expected.fee_lamports, Some(num_field(line, "fee")));
        assert_eq!(
            line.contains("\"err\": null"),
            expected.status == shc_oracle::block_bundle::OutcomeStatus::Committed
        );
    }
    // 5 of 11 txs have every touched account in the exact
    // snapshot; the first 2 are the comparable prefix.
    assert_eq!(fully_in, 5);
}

#[test]
fn snapshot_lamports_match_parent_post_and_child_pre_balances() {
    if !cache_data_present() {
        // The recomputation needs snapshot lamports (cache bytes);
        // in CI mode the manifest's recorded cross-check counts
        // are pinned exactly instead, and the skip is labelled.
        let manifest = read("manifest.json");
        assert!(manifest.contains("\"snapshot_vs_parent_post_balances_last_touch\""));
        assert!(manifest.contains("\"snapshot_vs_child_pre_balances_first_touch\""));
        assert_eq!(manifest.matches("\"compared\": 46").count(), 1);
        assert_eq!(manifest.matches("\"matched\": 46").count(), 1);
        assert_eq!(manifest.matches("\"compared\": 64").count(), 1);
        assert_eq!(manifest.matches("\"matched\": 64").count(), 1);
        cache_data_absent_skip("snapshot lamport recomputation (46/46 and 64/64 pins checked)");
        return;
    }
    let prestate = parse_replay_cache("prestate.cache", &read("prestate.cache")).unwrap();
    let snapshot_lamports: BTreeMap<String, u64> = prestate
        .accounts
        .iter()
        .map(|(k, v)| {
            (
                encode_base58_32(k),
                v.as_ref().map(|a| a.lamports).unwrap_or(0),
            )
        })
        .collect();
    // Parent postBalances, last touch per account.
    let parent_meta = read("parent-meta.jsonl");
    let parent_lines: Vec<&str> = parent_meta.lines().collect();
    let (mut compared, mut matched) = (0usize, 0usize);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for line in parent_lines.iter().rev() {
        let keys = field_str_array(line, "account_keys").unwrap();
        let balances = field_num_array(line, "post_balances").unwrap();
        for (key, lamports) in keys.iter().zip(balances.iter()) {
            if !seen.insert(key.clone()) {
                continue;
            }
            if let Some(snapshot) = snapshot_lamports.get(key) {
                compared += 1;
                if snapshot == lamports {
                    matched += 1;
                }
            }
        }
    }
    assert_eq!((compared, matched), (46, 46), "parent postBalances");
    // Child preBalances, first touch per account.
    let meta = read("meta.jsonl");
    let (mut compared, mut matched) = (0usize, 0usize);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for line in meta.lines() {
        let keys = field_str_array(line, "account_keys").unwrap();
        let balances = field_num_array(line, "pre_balances").unwrap();
        for (key, lamports) in keys.iter().zip(balances.iter()) {
            if !seen.insert(key.clone()) {
                continue;
            }
            if let Some(snapshot) = snapshot_lamports.get(key) {
                compared += 1;
                if snapshot == lamports {
                    matched += 1;
                }
            }
        }
    }
    assert_eq!((compared, matched), (64, 64), "child preBalances");
}

#[test]
fn invoked_program_elf_binding_for_child_slot() {
    if !cache_data_present() {
        // Manifest-side binding partition: 15 invoked programs in
        // meta, 13 ELF-bound for the child slot, 2 native. Byte
        // extraction/proof is skipped, labelled.
        let meta = read("meta.jsonl");
        let mut programs: Vec<String> = Vec::new();
        for line in meta.lines() {
            for program in field_str_array(line, "programs").unwrap() {
                if !programs.contains(&program) {
                    programs.push(program);
                }
            }
        }
        assert_eq!(programs.len(), 15);
        let manifest = read("manifest.json");
        assert_eq!(
            manifest
                .matches("\"elf_bound_for_child_slot\": true")
                .count(),
            13
        );
        assert_eq!(manifest.matches("\"kind\": \"native-no-elf\"").count(), 2);
        cache_data_absent_skip("program ELF extraction and slot-proof from cache bytes");
        return;
    }
    let batches: Vec<_> = PROGRAM_BATCHES
        .iter()
        .map(|name| parse_replay_cache(name, &read(name)).unwrap())
        .collect();
    for batch in &batches {
        assert!(!batch.synthetic);
        assert_eq!(batch.cluster, "devnet");
        assert!(
            batch.slot.unwrap() >= CHILD_SLOT,
            "observation context must be at/after the child slot"
        );
    }
    let fetches: Vec<&shc_oracle::devnet_accounts::AccountFetch> =
        batches.iter().map(|b| &b.fetch).collect();
    let meta = read("meta.jsonl");
    let mut programs: Vec<String> = Vec::new();
    for line in meta.lines() {
        for program in field_str_array(line, "programs").unwrap() {
            if !programs.contains(&program) {
                programs.push(program);
            }
        }
    }
    assert_eq!(programs.len(), 15);
    let (mut proven, mut native, extractor_rejected) = (0usize, 0usize, 0usize);
    for program in &programs {
        let id = parse_pubkey_base58(program).unwrap();
        match extract_program_elf(&fetches, &id) {
            Ok(elf) => {
                assert!(
                    elf.proof_for_slot(CHILD_SLOT).is_proven(),
                    "{program} ELF must be proven live at {CHILD_SLOT}: {:?}",
                    elf.proof_for_slot(CHILD_SLOT)
                );
                if let Some(deploy) = elf.deploy_slot {
                    assert!(deploy < CHILD_SLOT, "{program} deploy {deploy}");
                }
                proven += 1;
            }
            Err(e) => {
                if program == "11111111111111111111111111111111"
                    || program == "ComputeBudget111111111111111111111111111111"
                {
                    native += 1;
                } else {
                    // No pinned exception remains: DMFxwagvZTHas1TxrNawvg8wHtUPXDC9KuJZkUxy9PVG
                    // (absent upgrade authority, tag 0, non-zero
                    // reserved header bytes) was extractor-rejected
                    // when first captured and is now extracted and
                    // proven live at the child slot like the rest.
                    // Any future rejection here is a regression.
                    panic!("{program} must resolve or be native: {e:?}");
                }
            }
        }
    }
    assert_eq!((proven, native, extractor_rejected), (13, 2, 0));
}

#[test]
fn replay_status_fee_and_post_balances() {
    if !cache_data_present() {
        // Replay needs prestate + program cache bytes. In CI mode
        // only the bundle/manifest shape is pinned and NO replay
        // count (compared/matched/flipped) is claimed.
        let bundle = parse_block_bundle(&read(BUNDLE_FILE)).unwrap();
        assert_eq!(bundle.slot, CHILD_SLOT);
        assert_eq!(bundle.parent_slot, Some(PARENT_SLOT));
        assert_eq!(bundle.txs.len(), 11);
        let manifest = read("manifest.json");
        assert!(
            manifest.contains("\"captured\": false"),
            "poststate not captured"
        );
        cache_data_absent_skip(
            "fresh-sample replay (compared/matched/flipped counts not claimed in CI mode)",
        );
        return;
    }
    let bundle = parse_block_bundle(&read(BUNDLE_FILE)).unwrap();
    let prestate_text = read("prestate.cache");
    let batch_texts: Vec<String> = PROGRAM_BATCHES.iter().map(|n| read(n)).collect();
    let inputs = ReplayFixtureInputs {
        program_caches: PROGRAM_BATCHES
            .iter()
            .zip(batch_texts.iter())
            .map(|(name, text)| FixtureText {
                name,
                text,
                expected_sha256: None,
            })
            .collect(),
        prestate_caches: vec![FixtureText {
            name: "prestate.cache",
            text: &prestate_text,
            expected_sha256: None,
        }],
        poststate_caches: Vec::new(),
    };
    let report = replay_block_with_fixtures(&bundle, &inputs).unwrap();
    eprintln!("{}", report.summary_line());
    for comparison in &report.tx_comparisons {
        eprintln!(
            "tx{} {} {}",
            comparison.index, comparison.verdict, comparison.detail
        );
    }
    for line in &report.divergences {
        eprintln!("{line}");
    }
    for entry in &report.route.entries {
        eprintln!(
            "route tx{} flipped={} after_uncovered={} outcome={} seam={:?} detail={}",
            entry.index,
            entry.flipped,
            entry.after_uncovered,
            entry.outcome_kind,
            entry.seam,
            entry.detail
        );
    }
    assert!(report.reconciles(), "{}", report.summary_line());
    assert!(!report.synthetic_labelled);
    assert_eq!(report.total, 11);
    // Exact counts after the runtime-seam fix
    // (2026-12-25). Before this was covered_before=1,
    // flipped=0, compared=0: tx0/tx3/tx4/tx8 guest-failed
    // (AddressOverflow / MemoryOutOfBounds / MemoryMisaligned)
    // against exact parent state and slot-bound ELFs.
    // fixed the canonical memory/entry model (4096-byte stack
    // frames growing up from STACK_BASE, r2 = instruction-data
    // pointer, unaligned guest accesses, sysvars sourced from
    // replay state, reserved-scratch writes not blocking
    // commit), and all four now execute and commit, matching
    // their reference `err: null`. tx0 is first in the block,
    // so it is compared: status and fee match the reference
    // meta (compared=1, matched=1, fee_compared=1). tx3/tx4/tx8
    // flipped but sit after uncovered tx1/tx2, so they are
    // not-compared:incomplete-state — no status/fee claim is
    // made for them. Post-state account data was not captured
    // (see manifest poststate.captured=false); only meta
    // postBalances exist, so post-state stays not-comparable.
    assert_eq!(
        (
            report.covered_before,
            report.flipped_txs,
            report.covered_after,
            report.uncovered_after
        ),
        (1, 4, 5, 6)
    );
    assert_eq!(
        (
            report.compared_txs,
            report.matched_txs,
            report.diverged_txs,
            report.not_compared_txs
        ),
        (1, 1, 0, 10)
    );
    assert_eq!(report.fee_compared_txs, 1);
    assert_eq!(
        report.poststate_status,
        "not-comparable:no-poststate-reference"
    );
    assert_eq!(report.poststate_compared_accounts, 0);
    let verdicts: Vec<&str> = report
        .tx_comparisons
        .iter()
        .map(|c| c.verdict.as_str())
        .collect();
    assert_eq!(
        verdicts,
        vec![
            "matched",
            "not-compared:uncovered:missing-prestate-account",
            "not-compared:uncovered:other-uncovered-reasons",
            "not-compared:incomplete-state",
            "not-compared:incomplete-state",
            "not-compared:uncovered:missing-prestate-account",
            "not-compared:uncovered:fee-payer-unavailable",
            "not-compared:uncovered:fee-payer-unavailable",
            "not-compared:incomplete-state",
            "not-compared:uncovered:missing-prestate-account",
            "not-compared:incomplete-state",
        ]
    );
}
