//! Touched-account pre-state fetch for the saved
//! Devnet sample (9 bundles, 289 txs), judged fail-closed offline
//! over `fixtures/prestate-cache/`.
//!
//! Honest result pinned here: exact-parent-slot pre-state is
//! **0 complete / 289 incomplete**. `getMultipleAccounts` has no
//! historical-slot parameter (`minContextSlot` is a lower bound),
//! and the cache's proof request shows the endpoint answering a
//! parent-slot request with state millions of slots later. What
//! was captured instead, all real and labelled context, never
//! pre-state: current-context state for the full touched closure
//! (static, ALT-loaded, ALT tables, owners/loaders/programdata,
//! clock/rent sysvars), ALT contents historically bound by
//! `last_extended_slot < block_slot` and cross-checked against
//! `getBlock` loaded addresses, program ELF bindings where the
//! programdata deployment slot predates the block, and historical
//! `getBlock` pre/post lamports for every transaction.
//!
//! No network in this test: it verifies the committed cache.

use std::collections::{BTreeMap, BTreeSet};

use shc_oracle::block_bundle::{OutcomeStatus, encode_hex, parse_block_bundle};
use shc_oracle::block_replay::{AltContents, touched_accounts};
use shc_oracle::devnet_accounts::{
    AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    bind_fetched_alt_for_historical_block, decode_lookup_table, encode_base58_32,
    parse_pubkey_base58,
};
use shc_oracle::prestate_cache::{
    accounts_by_pubkey, alt_historically_bound, exact_parent_verdict, field_num_array,
    field_str_array, parse_accounts_jsonl, program_elf_historically_bound,
};

const MANIFEST: &str = include_str!("../../../fixtures/prestate-cache/manifest.json");
const ACCOUNTS: &str = include_str!("../../../fixtures/prestate-cache/accounts.jsonl");
const TX_MANIFEST: &str = include_str!("../../../fixtures/prestate-cache/tx-manifest.jsonl");
const ALT_CONTENTS: &str = include_str!("../../../fixtures/prestate-cache/alt-contents.jsonl");
const HISTORICAL: &str = include_str!("../../../fixtures/prestate-cache/historical-balances.jsonl");

const BUNDLES: [(&str, &str); 9] = [
    (
        "devnet-block-533729155.bundle",
        include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
    ),
    (
        "devnet-block-533729156.bundle",
        include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
    ),
    (
        "devnet-block-533729157.bundle",
        include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
    ),
    (
        "devnet-block-533907253.bundle",
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907253.bundle"),
    ),
    (
        "devnet-block-533907254.bundle",
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907254.bundle"),
    ),
    (
        "devnet-block-533907255.bundle",
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907255.bundle"),
    ),
    (
        "devnet-block-533944950.bundle",
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944950.bundle"),
    ),
    (
        "devnet-block-533944951.bundle",
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944951.bundle"),
    ),
    (
        "devnet-block-533944952.bundle",
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944952.bundle"),
    ),
];

fn num_field(line: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\": ");
    let start = line.find(&needle).unwrap() + needle.len();
    line[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap()
}

fn str_field<'a>(line: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\": \"");
    let start = line.find(&needle).unwrap() + needle.len();
    let end = line[start..].find('"').unwrap() + start;
    &line[start..end]
}

struct AltRow {
    table: String,
    context_slot: u64,
    last_extended_slot: u64,
    deactivation_slot: u64,
    addresses: Vec<String>,
}

fn alt_rows() -> Vec<AltRow> {
    ALT_CONTENTS
        .lines()
        .map(|line| AltRow {
            table: str_field(line, "table").to_string(),
            context_slot: num_field(line, "context_slot"),
            last_extended_slot: num_field(line, "last_extended_slot"),
            deactivation_slot: num_field(line, "deactivation_slot"),
            addresses: field_str_array(line, "addresses").unwrap(),
        })
        .collect()
}

fn alt_contents() -> Vec<AltContents> {
    alt_rows()
        .iter()
        .map(|row| AltContents {
            table: parse_pubkey_base58(&row.table).unwrap(),
            addresses: row
                .addresses
                .iter()
                .map(|a| parse_pubkey_base58(a).unwrap())
                .collect(),
            source_label: format!(
                "fixtures/prestate-cache alt-contents context-slot={} last-extended-slot={}",
                row.context_slot, row.last_extended_slot
            ),
            deactivation_slot: Some(row.deactivation_slot),
            last_extended_slot: Some(row.last_extended_slot),
            authority: None,
        })
        .collect()
}

#[test]
fn manifest_proves_historical_state_unavailable_and_files_hash_match() {
    // The proof request asked minContextSlot = earliest parent
    // slot; the endpoint answered at a far later context slot.
    assert!(MANIFEST.contains("\"minContextSlot\": 533729154"));
    let proof_ctx = num_field(MANIFEST, "slot");
    assert!(
        proof_ctx > 533_944_952,
        "proof context slot {proof_ctx} must postdate every sample block"
    );
    assert!(MANIFEST.contains("\"tx_exact_parent_complete\": 0"));
    assert!(MANIFEST.contains("\"tx_exact_parent_incomplete\": 289"));
    assert!(MANIFEST.contains("never be relabelled") || MANIFEST.contains("never pre-state"));
    for (name, text) in [
        ("accounts.jsonl", ACCOUNTS),
        ("tx-manifest.jsonl", TX_MANIFEST),
        ("alt-contents.jsonl", ALT_CONTENTS),
        ("historical-balances.jsonl", HISTORICAL),
    ] {
        let sha = encode_hex(&shc_core::hash::sha256(text.as_bytes()));
        assert!(
            MANIFEST.contains(&sha),
            "manifest.json sha256 for {name} must match the committed file"
        );
    }
}

#[test]
fn cached_accounts_verify_exact_counts() {
    let accounts = parse_accounts_jsonl(ACCOUNTS).unwrap();
    assert_eq!(accounts.len(), 1_155);
    assert_eq!(accounts.iter().filter(|a| a.present).count(), 940);
    assert_eq!(accounts.iter().filter(|a| !a.present).count(), 215);
    assert_eq!(accounts.iter().filter(|a| a.data_omitted).count(), 74);
    // Every record is current-context state after every sample
    // block; none may masquerade as parent-slot pre-state.
    assert!(accounts.iter().all(|a| a.context_slot > 533_944_952));
    // Clock + rent sysvars are in the closure.
    let by_key = accounts_by_pubkey(&accounts);
    for sysvar in [
        "SysvarC1ock11111111111111111111111111111111",
        "SysvarRent111111111111111111111111111111111",
    ] {
        assert!(by_key[sysvar].present, "{sysvar} must be cached present");
    }
}

#[test]
fn every_sample_tx_is_incomplete_with_exact_missing_list() {
    let accounts = parse_accounts_jsonl(ACCOUNTS).unwrap();
    let by_key = accounts_by_pubkey(&accounts);
    let alts = alt_contents();
    let manifest_lines: Vec<&str> = TX_MANIFEST.lines().collect();
    assert_eq!(manifest_lines.len(), 289);
    let mut by_tx: BTreeMap<(u64, u64), &str> = BTreeMap::new();
    for line in &manifest_lines {
        by_tx.insert(
            (num_field(line, "block_slot"), num_field(line, "tx_index")),
            line,
        );
    }
    let (mut total, complete, mut alt_txs) = (0usize, 0usize, 0usize);
    for (label, text) in BUNDLES {
        let bundle = parse_block_bundle(text).unwrap();
        let parent = bundle.parent_slot.expect("sample bundle parent slot");
        for (index, tx) in bundle.txs.iter().enumerate() {
            total += 1;
            let mut single = bundle.clone();
            single.txs = vec![tx.clone()];
            let touched = touched_accounts(&single, &alts);
            assert!(
                touched.is_complete(),
                "{label} tx{index}: touched set must fully resolve with cached ALT contents: {:?}",
                touched.blockers
            );
            let mut touched_b58: Vec<String> = touched
                .accounts
                .iter()
                .map(|a| encode_base58_32(&a.pubkey))
                .collect();
            touched_b58.sort();
            let line = by_tx[&(bundle.slot, index as u64)];
            assert_eq!(num_field(line, "parent_slot"), parent);
            assert_eq!(
                field_str_array(line, "touched").unwrap(),
                touched_b58,
                "{label} tx{index}: manifest touched set must equal recomputed touched set"
            );
            // Fail-closed verdict: incomplete, missing = every
            // touched account (no exact-parent state exists).
            let (is_complete, missing) = exact_parent_verdict(&touched_b58, &by_key, parent);
            assert!(!is_complete, "{label} tx{index} must not be complete");
            assert_eq!(missing, touched_b58, "{label} tx{index}");
            assert_eq!(
                field_str_array(line, "missing_exact_parent_state").unwrap(),
                touched_b58
            );
            assert_eq!(str_field(line, "exact_parent_prestate"), "incomplete");
            if !field_str_array(line, "alt_tables").unwrap().is_empty() {
                alt_txs += 1;
                assert!(line.contains("\"alt_contents_historically_bound\": true"));
            }
            // Every touched account does have current-context
            // capture (present or reported absent there).
            for key in &touched_b58 {
                assert!(by_key.contains_key(key.as_str()), "{label} tx{index} {key}");
            }
        }
    }
    assert_eq!(total, 289);
    assert_eq!(complete, 0);
    assert_eq!(alt_txs, 4);
}

#[test]
fn alt_contents_decode_bind_and_match_loaded_addresses() {
    let accounts = parse_accounts_jsonl(ACCOUNTS).unwrap();
    let by_key = accounts_by_pubkey(&accounts);
    let rows = alt_rows();
    assert_eq!(rows.len(), 2);
    for row in &rows {
        let cached = by_key[row.table.as_str()];
        assert!(cached.present);
        let decoded = decode_lookup_table(cached.data.as_ref().unwrap()).unwrap();
        assert_eq!(decoded.last_extended_slot, row.last_extended_slot);
        assert_eq!(decoded.deactivation_slot, u64::MAX);
        let decoded_b58: Vec<String> = decoded.addresses.iter().map(encode_base58_32).collect();
        assert_eq!(decoded_b58, row.addresses);
        // Bound for every sample block (last extended long before).
        for slot in [533_729_155u64, 533_907_253, 533_944_952] {
            assert!(alt_historically_bound(
                row.last_extended_slot,
                row.context_slot,
                slot
            ));
        }
        // The existing fail-closed binder agrees over a fetch
        // rebuilt from the cache.
        let fetch = AccountFetch {
            provenance: AccountFetchProvenance {
                endpoint: "https://api.devnet.solana.com".to_string(),
                cluster: "devnet".to_string(),
                fetched_at_label: "fixtures/prestate-cache".to_string(),
                method: AccountRpcMethod::GetMultipleAccounts,
                context_slot: Some(row.context_slot),
                api_version: Some("4.5.0".to_string()),
                requested_count: 1,
                found_count: 1,
                missing_count: 0,
                total_data_bytes: cached.data_len.unwrap(),
                notes: Vec::new(),
            },
            accounts: vec![AccountSlot {
                pubkey: parse_pubkey_base58(&row.table).unwrap(),
                account: Some(AccountSnapshot {
                    lamports: cached.lamports.unwrap(),
                    owner: parse_pubkey_base58(cached.owner.as_ref().unwrap()).unwrap(),
                    executable: cached.executable.unwrap(),
                    rent_epoch: Some(u64::MAX),
                    space: Some(cached.data_len.unwrap() as u64),
                    data: cached.data.clone().unwrap(),
                }),
            }],
        };
        let binding = bind_fetched_alt_for_historical_block(
            &fetch,
            &parse_pubkey_base58(&row.table).unwrap(),
            533_729_155,
        )
        .unwrap();
        assert_eq!(binding.contents.addresses, decoded.addresses);
    }
}

#[test]
fn historical_balances_cover_every_tx_and_match_bundle_outcomes() {
    let lines: Vec<&str> = HISTORICAL.lines().collect();
    assert_eq!(lines.len(), 289);
    let mut by_tx: BTreeMap<(u64, u64), &str> = BTreeMap::new();
    for line in &lines {
        by_tx.insert(
            (num_field(line, "block_slot"), num_field(line, "tx_index")),
            line,
        );
    }
    for (label, text) in BUNDLES {
        let bundle = parse_block_bundle(text).unwrap();
        for (index, tx) in bundle.txs.iter().enumerate() {
            let line = by_tx[&(bundle.slot, index as u64)];
            let keys = field_str_array(line, "account_keys").unwrap();
            let pre = field_num_array(line, "pre_balances").unwrap();
            let post = field_num_array(line, "post_balances").unwrap();
            assert_eq!(keys.len(), pre.len(), "{label} tx{index}");
            assert_eq!(keys.len(), post.len(), "{label} tx{index}");
            assert_eq!(num_field(line, "parent_slot"), bundle.parent_slot.unwrap());
            if let Some(expected) = &tx.expected {
                if let Some(fee) = expected.fee_lamports {
                    assert_eq!(num_field(line, "fee"), fee, "{label} tx{index} fee");
                }
                let err_null = line.contains("\"err\": null");
                assert_eq!(
                    err_null,
                    expected.status == OutcomeStatus::Committed,
                    "{label} tx{index} err vs bundle outcome"
                );
            }
        }
    }
}

#[test]
fn program_elf_binding_counts_are_exact_and_fail_closed() {
    let accounts = parse_accounts_jsonl(ACCOUNTS).unwrap();
    let by_key = accounts_by_pubkey(&accounts);
    let mut pairs: BTreeSet<(u64, String)> = BTreeSet::new();
    let mut tx_all_bound = 0usize;
    for line in TX_MANIFEST.lines() {
        let slot = num_field(line, "block_slot");
        let programs = field_str_array(line, "programs").unwrap();
        if programs
            .iter()
            .all(|p| program_elf_historically_bound(p, &by_key, slot).is_some())
        {
            tx_all_bound += 1;
        }
        for program in programs {
            pairs.insert((slot, program));
        }
    }
    let bound = pairs
        .iter()
        .filter(|(slot, program)| program_elf_historically_bound(program, &by_key, *slot).is_some())
        .count();
    // 152 (block, program) pairs; 108 ELF-bound, 44 refused
    // (native/BPF-loader, upgraded after the block, or programdata
    // absent now). 77 txs have every invoked program ELF-bound.
    // ELF binding is not pre-state: lamports/data still missing.
    assert_eq!(pairs.len(), 152);
    assert_eq!(bound, 108);
    assert_eq!(tx_all_bound, 77);
}
