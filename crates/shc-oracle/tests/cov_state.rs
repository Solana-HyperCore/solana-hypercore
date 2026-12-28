//! Coverage: real on-chain account state fetch for replay
//! (`devnet_accounts` pre-state at an exact slot context).
//!
//! Two kinds of evidence, never mixed:
//! * SYNTHETIC offline responses, hand-built below, pinning the
//!   request shape (`minContextSlot` lower bound), exact-parent
//!   verification, and refusal of stale/overshot/multi-slot state.
//! * One REAL devnet capture under
//!   `fixtures/devnet-prestate-2026-12-17/` (see
//!   `examples/fetch_devnet_prestate.rs`): accounts fetched with
//!   `getMultipleAccounts`, then confirmed as the exact pre-state
//!   of the next produced block via `getBlock` `parentSlot`.
//!   Its provenance, counts, and hashes are pinned exactly.
//!   No network in these tests.

use shc_oracle::devnet_accounts::{
    AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    DevnetAccountsConfig, PreStateRequirement, encode_base58_32, fetch_pre_state,
    get_multiple_accounts_request_body, get_multiple_accounts_request_body_with_min_context_slot,
    parse_account_cache, parse_pubkey_base58, plan_pre_state_fetch, pre_state_from_fetches,
    pre_state_report_json, pre_state_state_sha256, verify_pre_state_fetches,
};

fn config() -> DevnetAccountsConfig {
    DevnetAccountsConfig::new("2026-12-17T00:00:00Z")
}

/// SYNTHETIC fetch builder (not devnet data).
fn synthetic_fetch(context_slot: Option<u64>, slots: Vec<AccountSlot>) -> AccountFetch {
    let found = slots.iter().filter(|slot| slot.account.is_some()).count();
    let total_data_bytes = slots
        .iter()
        .filter_map(|slot| slot.account.as_ref())
        .map(|account| account.data.len())
        .sum();
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: "https://api.devnet.solana.com".into(),
            cluster: "devnet".into(),
            fetched_at_label: "synthetic".into(),
            method: AccountRpcMethod::GetMultipleAccounts,
            context_slot,
            api_version: None,
            requested_count: slots.len(),
            found_count: found,
            missing_count: slots.len() - found,
            total_data_bytes,
            notes: Vec::new(),
        },
        accounts: slots,
    }
}

fn synthetic_slot(key: [u8; 32], lamports: Option<u64>, data: &[u8]) -> AccountSlot {
    AccountSlot {
        pubkey: key,
        account: lamports.map(|lamports| AccountSnapshot {
            lamports,
            owner: [0u8; 32],
            executable: false,
            rent_epoch: None,
            space: Some(data.len() as u64),
            data: data.to_vec(),
        }),
    }
}

#[test]
fn min_context_slot_body_is_exact_and_lower_bound_only() {
    let keys = [[0u8; 32], [1u8; 32]];
    // No bound: byte-identical to the long-standing body.
    assert_eq!(
        get_multiple_accounts_request_body(&keys),
        get_multiple_accounts_request_body_with_min_context_slot(&keys, None)
    );
    let body = get_multiple_accounts_request_body_with_min_context_slot(&keys, Some(999));
    assert_eq!(
        body,
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getMultipleAccounts\",\
             \"params\":[[\"{}\",\"{}\"],{{\"encoding\":\"base64\",\
             \"commitment\":\"finalized\",\"minContextSlot\":999}}]}}",
            encode_base58_32(&keys[0]),
            encode_base58_32(&keys[1])
        )
    );
    assert!(!body.contains("dataSlice"), "{body}");
    assert!(!body.contains("sendTransaction"), "{body}");
}

#[test]
fn exact_parent_usable_stale_overshot_and_skipped_parent_rules() {
    let (a, b, absent) = ([10u8; 32], [11u8; 32], [12u8; 32]);
    let keys = vec![a, b, absent];
    let at = |slot: u64| {
        vec![synthetic_fetch(
            Some(slot),
            vec![
                synthetic_slot(a, Some(5_000), &[1, 2, 3]),
                synthetic_slot(b, Some(0), &[]),
                synthetic_slot(absent, None, &[]),
            ],
        )]
    };

    // Strict default: parent is block-1.
    let req = PreStateRequirement::new(keys.clone(), 1_000, "synthetic").unwrap();
    assert_eq!(req.effective_parent_slot(), Some(999));
    let v = verify_pre_state_fetches(&at(999), &req);
    assert!(v.usable, "{:?}", v.blockers);
    assert_eq!(
        (v.found, v.absent_keys.len(), v.context_slots.clone()),
        (2, 1, vec![999])
    );
    let conversion = pre_state_from_fetches(&at(999), &req).unwrap();
    assert_eq!((conversion.converted, conversion.absent), (2, 1));

    // Stale (parent-1): refused, may miss intervening blocks.
    let v = verify_pre_state_fetches(&at(998), &req);
    assert!(!v.usable);
    assert!(
        v.blockers
            .iter()
            .any(|b| b.contains("is not the parent slot 999")),
        "{:?}",
        v.blockers
    );
    // Overshot (the block slot itself, e.g. fetched after the
    // fact): refused, may already include the block's effects.
    let v = verify_pre_state_fetches(&at(1_000), &req);
    assert!(!v.usable);
    assert!(
        v.blockers
            .iter()
            .any(|b| b.contains("not before block slot 1000")),
        "{:?}",
        v.blockers
    );
    assert!(pre_state_from_fetches(&at(1_000), &req).is_err());

    // Skipped slots: getBlock parentSlot below block-1 is the true
    // parent; state there is usable, state at block-1 (a skipped
    // slot's bank never existed) is not the parent and is refused.
    let req = PreStateRequirement::with_parent_slot(keys, 1_000, 997, "synthetic").unwrap();
    assert_eq!(req.effective_parent_slot(), Some(997));
    assert!(verify_pre_state_fetches(&at(997), &req).usable);
    assert!(!verify_pre_state_fetches(&at(999), &req).usable);
    // Parent at/after the block is a construction error.
    assert!(PreStateRequirement::with_parent_slot(vec![a], 1_000, 1_000, "x").is_err());
    assert!(PreStateRequirement::with_parent_slot(vec![a], 1_000, 1_001, "x").is_err());
}

#[test]
fn multi_batch_must_land_on_one_parent_slot() {
    let (a, b) = ([20u8; 32], [21u8; 32]);
    let req = PreStateRequirement::new(vec![a, b], 500, "synthetic").unwrap();
    let mut cfg = config();
    cfg.max_accounts = 1;
    let plan = plan_pre_state_fetch(&req, &cfg).unwrap();
    assert_eq!(plan.batches.len(), 2);
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("minContextSlot is a lower bound")),
        "{:?}",
        plan.warnings
    );

    let one = |slot: u64, key: [u8; 32]| {
        synthetic_fetch(Some(slot), vec![synthetic_slot(key, Some(1), &[])])
    };
    assert!(verify_pre_state_fetches(&[one(499, a), one(499, b)], &req).usable);
    let split = verify_pre_state_fetches(&[one(499, a), one(500, b)], &req);
    assert!(!split.usable);
    assert_eq!(split.context_slots, vec![499, 500]);
    assert!(
        split
            .blockers
            .iter()
            .any(|b| b.contains("different context slots")),
        "{:?}",
        split.blockers
    );
    // Early stop shape: second batch never fetched is exact.
    let partial = verify_pre_state_fetches(&[one(501, a)], &req);
    assert!(!partial.usable);
    assert_eq!(partial.unrequested_required_keys, vec![b]);
}

#[test]
fn fetch_pre_state_validation_fails_before_any_network() {
    // Block slot 0 has no parent: exact blocker, no request made.
    let req = PreStateRequirement::new(vec![[1u8; 32]], 0, "synthetic").unwrap();
    let err = fetch_pre_state(&config(), &req).unwrap_err();
    assert!(err.contains("has no parent slot"), "{err}");
    // Non-devnet endpoint is refused by config validation first.
    let mut bad = config();
    bad.endpoint = "https://api.mainnet-beta.solana.com".into();
    let req = PreStateRequirement::new(vec![[1u8; 32]], 10, "synthetic").unwrap();
    assert!(fetch_pre_state(&bad, &req).is_err());
}

#[test]
fn report_json_and_state_hash_are_deterministic_and_exact() {
    let (a, absent) = ([30u8; 32], [31u8; 32]);
    let req = PreStateRequirement::new(vec![a, absent], 100, "synthetic-report").unwrap();
    let fetches = vec![synthetic_fetch(
        Some(99),
        vec![
            synthetic_slot(a, Some(42), &[9, 9]),
            synthetic_slot(absent, None, &[]),
        ],
    )];
    let v = verify_pre_state_fetches(&fetches, &req);
    let report = pre_state_report_json(&req, &fetches, &v);
    assert_eq!(report, pre_state_report_json(&req, &fetches, &v));
    for needle in [
        "\"format\": \"hypercore-devnet-prestate-report 1\"",
        "\"block_slot\": 100",
        "\"parent_slot\": 99",
        "\"min_context_slot\": 99",
        "\"usable\": true",
        "\"context_slots\": [99]",
        "\"required\": 2, \"found\": 1, \"absent\": 1, \"unfetched\": 0",
        "\"status\": \"present\", \"lamports\": 42",
        "\"status\": \"absent\"",
        "minContextSlot is a lower bound only",
    ] {
        assert!(report.contains(needle), "missing {needle} in {report}");
    }
    // State hash changes with lamports, data, slot, and absence —
    // it is over the claimed state, not just the key list.
    let hash = pre_state_state_sha256(&req, &fetches);
    let changed = vec![synthetic_fetch(
        Some(99),
        vec![
            synthetic_slot(a, Some(43), &[9, 9]),
            synthetic_slot(absent, None, &[]),
        ],
    )];
    assert_ne!(hash, pre_state_state_sha256(&req, &changed));
    let unfetched = pre_state_report_json(&req, &[], &verify_pre_state_fetches(&[], &req));
    assert!(
        unfetched.contains("\"status\": \"unfetched\""),
        "{unfetched}"
    );
    assert!(unfetched.contains("\"usable\": false"), "{unfetched}");
}

// REAL devnet capture fixture (not synthetic). Values pinned from
// fixtures/devnet-prestate-2026-12-17/prestate-report.json, which
// the capture example wrote from the live endpoint; regenerating
// the report from the cache fixture must reproduce it byte-exact.

const REAL_CACHE: &str =
    include_str!("../../../fixtures/devnet-prestate-2026-12-17/prestate-accounts.cache");
const REAL_REPORT: &str =
    include_str!("../../../fixtures/devnet-prestate-2026-12-17/prestate-report.json");
const REAL_BLOCK_SUMMARY: &str = include_str!(concat!(
    "../../../fixtures/devnet-prestate-2026-12-17/block-",
    "534045036",
    "-summary.json"
));

const REAL_KEYS_BASE58: [&str; 6] = [
    "11111111111111111111111111111111",
    "AddressLookupTab1e1111111111111111111111111",
    "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "SysvarC1ock11111111111111111111111111111111",
    "SysvarRent111111111111111111111111111111111",
];

#[test]
fn real_devnet_prestate_fixture_is_exact() {
    let fetch = parse_account_cache(REAL_CACHE, &config()).unwrap();
    let p = &fetch.provenance;
    assert_eq!(p.endpoint, "https://api.devnet.solana.com");
    assert_eq!(p.cluster, "devnet");
    assert_eq!(p.method, AccountRpcMethod::GetMultipleAccounts);
    assert_eq!(p.fetched_at_label, "2026-12-17T11:24:43Z");
    assert_eq!(p.context_slot, Some(534_045_035));
    assert_eq!(p.api_version.as_deref(), Some("4.5.0"));
    assert_eq!(p.total_data_bytes, 74_943);
    assert_eq!(
        (p.requested_count, p.found_count, p.missing_count),
        (6, 6, 0)
    );

    let keys: Vec<[u8; 32]> = REAL_KEYS_BASE58
        .iter()
        .map(|text| parse_pubkey_base58(text).unwrap())
        .collect();
    assert_eq!(
        fetch
            .accounts
            .iter()
            .map(|slot| slot.pubkey)
            .collect::<Vec<_>>(),
        keys
    );
    // Exact per-account state at context slot 534045035:
    // (lamports, executable, data_len, data_sha256).
    let pinned: [(u64, bool, usize, &str); 6] = [
        (
            1,
            true,
            14,
            "d8e11c483f20607a1e5f015d768e4dd294213e33b948a69640f7bacaaf25e280",
        ),
        (
            1_141_440,
            true,
            36,
            "d4f22a2fecd5ba2e4296f71aac0cae81a2122e796a3b0cd7f83c9b21c2e2d7b5",
        ),
        (
            41_509_631_334,
            true,
            74_800,
            "f520eaf096361abbb9639ea4dc3e5388a87b9330e121f476607b87c46ef67954",
        ),
        (
            20_518_277_857,
            true,
            36,
            "5b31219b7bc4060b1638b933be5f50df3400109acfef12408a196d57ad119748",
        ),
        (
            1_169_280,
            false,
            40,
            "7034ea413ad084e0cffdb5220e4bd09b99d9a7532c74fd3c07720a66fc17e988",
        ),
        (
            1_009_200,
            false,
            17,
            "1c26aafb28640387bd3c0b02db0d6505fe37ac0acc1e7939ceed1395d58b72c8",
        ),
    ];
    for (slot, (lamports, executable, data_len, data_sha256)) in fetch.accounts.iter().zip(pinned) {
        let account = slot.account.as_ref().unwrap();
        assert_eq!(
            (account.lamports, account.executable, account.data.len()),
            (lamports, executable, data_len),
            "{}",
            slot.pubkey_base58()
        );
        assert_eq!(
            account.data_sha256_hex(),
            data_sha256,
            "{}",
            slot.pubkey_base58()
        );
    }

    // Exact pre-state of the captured block: context == parentSlot.
    let req = PreStateRequirement::with_parent_slot(
        keys.clone(),
        534_045_036,
        534_045_035,
        "devnet-prestate-capture-2026-12-17T11:24:43Z",
    )
    .unwrap();
    let fetches = vec![fetch];
    let v = verify_pre_state_fetches(&fetches, &req);
    assert!(v.usable, "{:?}", v.blockers);
    assert_eq!((v.found, v.absent_keys.len()), (6, 0));
    // Report regenerates byte-exact from the cache fixture.
    assert_eq!(pre_state_report_json(&req, &fetches, &v), REAL_REPORT);
    // Block summary independently names the same parent slot.
    assert!(
        REAL_BLOCK_SUMMARY.contains("\"parent_slot\": 534045035"),
        "{REAL_BLOCK_SUMMARY}"
    );
    // Conversion keeps all six accounts; executable flags dropped
    // are named, not hidden.
    let conversion = pre_state_from_fetches(&fetches, &req).unwrap();
    assert_eq!((conversion.converted, conversion.absent), (6, 0));
    assert!(!conversion.executable_flag_dropped.is_empty());

    // The same state is refused for neighbouring blocks: it is
    // one slot's pre-state, not a generic snapshot.
    let context = v.context_slots[0];
    for wrong_block in [context, context + 2] {
        let wrong = PreStateRequirement::new(keys.clone(), wrong_block, "wrong").unwrap();
        assert!(
            !verify_pre_state_fetches(&fetches, &wrong).usable,
            "block {wrong_block}"
        );
    }

    // Tampering with cached bytes breaks the integrity hash.
    let tampered = REAL_CACHE.replacen("lamports=1 ", "lamports=2 ", 1);
    assert_ne!(tampered, REAL_CACHE);
    assert!(parse_account_cache(&tampered, &config()).is_err());
}
