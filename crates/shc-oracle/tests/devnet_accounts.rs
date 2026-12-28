#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Offline tests for `devnet_accounts` (no network, ever).
//!
//! Every RPC response below is SYNTHETIC, hand-built for these
//! tests; none of it is devnet data and none of it may be quoted as
//! such. The live proof is a separate bounded fetch whose raw
//! response is cached under `/tmp`, not in the repo. These tests
//! pin: devnet endpoint pinning and hard caps, exact
//! requested/found/missing accounting, strict lookup-table and
//! upgradeable-loader decoding, program owner/executable/hash
//! accounting, cache-fixture round-trip and tamper rejection, and
//! no-panic behaviour on truncated/adversarial inputs.
//!
//! Wiring note: these tests import `shc_oracle::devnet_accounts`;
//! the coordinator adds `pub mod devnet_accounts;` to `lib.rs`.

use shc_oracle::devnet_accounts::{
    ADDRESS_LOOKUP_TABLE_PROGRAM_ID, AccountRpcMethod, BPF_LOADER_UPGRADEABLE_ID,
    DevnetAccountsConfig, HARD_MAX_ACCOUNTS, LoaderKind, NATIVE_LOADER_ID, UpgradeableLoaderState,
    decode_lookup_table, decode_upgradeable_loader_state, encode_base58_32, fetch_account,
    fetch_accounts, get_account_info_request_body, get_multiple_accounts_request_body,
    parse_account_cache, parse_get_account_info_response, parse_get_multiple_accounts_response,
    parse_pubkey_base58,
};

fn config() -> DevnetAccountsConfig {
    DevnetAccountsConfig::new("2026-01-01T00:00:00Z")
}

fn key(byte: u8) -> [u8; 32] {
    [byte; 32]
}

/// Standard base64 encoding for building synthetic responses.
fn b64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// SYNTHETIC account object JSON.
fn account_json(lamports: u64, owner: &[u8; 32], executable: bool, data: &[u8]) -> String {
    format!(
        "{{\"data\":[\"{}\",\"base64\"],\"executable\":{executable},\
         \"lamports\":{lamports},\"owner\":\"{}\",\"rentEpoch\":18446744073709551615,\
         \"space\":{}}}",
        b64(data),
        encode_base58_32(owner),
        data.len()
    )
}

/// SYNTHETIC getMultipleAccounts envelope.
fn multiple_response(values: &[String]) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"context\":\
         {{\"apiVersion\":\"2.1.0\",\"slot\":424242}},\"value\":[{}]}}}}",
        values.join(",")
    )
}

/// SYNTHETIC lookup-table data: active, authority `key(0xaa)`,
/// addresses in the given order.
fn lookup_table_data(authority: Option<[u8; 32]>, addresses: &[[u8; 32]]) -> Vec<u8> {
    let mut data = vec![0u8; 56];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
    data[12..20].copy_from_slice(&123_456u64.to_le_bytes());
    data[20] = 0;
    if let Some(authority) = authority {
        data[21] = 1;
        data[22..54].copy_from_slice(&authority);
    }
    for address in addresses {
        data.extend_from_slice(address);
    }
    data
}

/// SYNTHETIC upgradeable program account pointing at `programdata`.
fn program_data(programdata: &[u8; 32]) -> Vec<u8> {
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(programdata);
    data
}

/// SYNTHETIC programdata account: slot, authority, ELF bytes.
fn programdata_data(slot: u64, authority: Option<[u8; 32]>, elf: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; 45];
    data[0..4].copy_from_slice(&3u32.to_le_bytes());
    data[4..12].copy_from_slice(&slot.to_le_bytes());
    if let Some(authority) = authority {
        data[12] = 1;
        data[13..45].copy_from_slice(&authority);
    }
    data.extend_from_slice(elf);
    data
}

#[test]
fn base58_known_ids_round_trip_and_canonical_only() {
    // System Program: 32 zero bytes, 32 '1's.
    assert_eq!(encode_base58_32(&[0u8; 32]), "1".repeat(32));
    assert_eq!(parse_pubkey_base58(&"1".repeat(32)).unwrap(), [0u8; 32]);
    for (id, spelled) in [
        (
            ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            "AddressLookupTab1e1111111111111111111111111",
        ),
        (
            BPF_LOADER_UPGRADEABLE_ID,
            "BPFLoaderUpgradeab1e11111111111111111111111",
        ),
        (
            NATIVE_LOADER_ID,
            "NativeLoader1111111111111111111111111111111",
        ),
    ] {
        assert_eq!(encode_base58_32(&id), spelled);
        assert_eq!(parse_pubkey_base58(spelled).unwrap(), id);
    }
    // Non-alphabet, wrong length, and non-canonical spellings fail.
    assert!(parse_pubkey_base58("0OIl").is_err());
    assert!(parse_pubkey_base58("1111").is_err());
    assert!(parse_pubkey_base58(&format!("1{}", encode_base58_32(&key(7)))).is_err());
}

#[test]
fn config_pins_devnet_and_hard_caps() {
    let cfg = config();
    assert_eq!(cfg.endpoint, "https://api.devnet.solana.com");
    cfg.validate().unwrap();

    let mut mainnet = config();
    mainnet.endpoint = "https://api.mainnet-beta.solana.com".to_string();
    let err = mainnet.validate().unwrap_err();
    assert!(err.contains("devnet"), "{err}");

    let mut bad = config();
    bad.endpoint = "http://api.devnet.solana.com".to_string();
    assert!(bad.validate().is_err());
    bad.endpoint = "https://api.devnet.solana.com@evil.example".to_string();
    assert!(bad.validate().is_err());

    let mut capped = config();
    capped.max_accounts = HARD_MAX_ACCOUNTS + 1;
    assert!(capped.validate().is_err());
    capped.max_accounts = 0;
    assert!(capped.validate().is_err());

    let bad_label = DevnetAccountsConfig::new("not a label!");
    assert!(bad_label.validate().is_err());
    let empty_label = DevnetAccountsConfig::new("");
    assert!(empty_label.validate().is_err());
}

#[test]
fn request_bodies_are_exact_and_read_only() {
    assert_eq!(
        get_account_info_request_body(&[0u8; 32]),
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getAccountInfo\",\
         \"params\":[\"11111111111111111111111111111111\",\
         {\"encoding\":\"base64\",\"commitment\":\"finalized\"}]}"
    );
    let body = get_multiple_accounts_request_body(&[[0u8; 32], key(1)]);
    assert!(
        body.contains("\"method\":\"getMultipleAccounts\""),
        "{body}"
    );
    assert!(body.contains("\"commitment\":\"finalized\""), "{body}");
    assert!(!body.contains("dataSlice"), "{body}");
    assert!(!body.contains("sendTransaction"), "{body}");
}

#[test]
fn get_account_info_present_and_missing() {
    let cfg = config();
    let owner = key(0x11);
    let body = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"context\":{{\"slot\":99}},\
         \"value\":{}}}}}",
        account_json(5_000, &owner, false, &[1, 2, 3])
    );
    let fetch = parse_get_account_info_response(body.as_bytes(), &key(0x22), &cfg).unwrap();
    assert_eq!(fetch.provenance.method, AccountRpcMethod::GetAccountInfo);
    assert_eq!(fetch.provenance.context_slot, Some(99));
    assert_eq!(
        (
            fetch.provenance.requested_count,
            fetch.provenance.found_count,
            fetch.provenance.missing_count,
            fetch.provenance.total_data_bytes
        ),
        (1, 1, 0, 3)
    );
    let account = fetch.accounts[0].account.as_ref().unwrap();
    assert_eq!(account.lamports, 5_000);
    assert_eq!(account.owner, owner);
    assert!(!account.executable);
    assert_eq!(account.data, vec![1, 2, 3]);
    // SHA-256 of [1,2,3] is a fixed known value.
    assert_eq!(
        account.data_sha256_hex(),
        "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81"
    );

    let missing = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\
                   {\"context\":{\"slot\":100},\"value\":null}}";
    let fetch = parse_get_account_info_response(missing.as_bytes(), &key(0x22), &cfg).unwrap();
    assert_eq!((fetch.found(), fetch.missing()), (0, 1));
    assert!(fetch.accounts[0].account.is_none());
    assert!(
        fetch
            .provenance
            .notes
            .iter()
            .any(|note| note.contains("do not exist")),
        "{:?}",
        fetch.provenance.notes
    );
}

#[test]
fn get_multiple_accounts_exact_accounting() {
    let cfg = config();
    let table_key = key(0x33);
    let program_key = key(0x44);
    let programdata_key = key(0x55);
    let missing_key = key(0x66);
    let table_data = lookup_table_data(Some(key(0xaa)), &[key(1), key(2), key(1)]);
    let values = vec![
        account_json(
            2_039_280,
            &ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            false,
            &table_data,
        ),
        account_json(
            1_141_440,
            &BPF_LOADER_UPGRADEABLE_ID,
            true,
            &program_data(&programdata_key),
        ),
        account_json(
            10_000_000,
            &BPF_LOADER_UPGRADEABLE_ID,
            false,
            &programdata_data(777, Some(key(0xbb)), &[0x7f, b'E', b'L', b'F', 2, 1]),
        ),
        "null".to_string(),
        // Native program with empty data (System-shaped).
        account_json(1, &NATIVE_LOADER_ID, true, &[]),
    ];
    let keys = [
        table_key,
        program_key,
        programdata_key,
        missing_key,
        [0u8; 32],
    ];
    let body = multiple_response(&values);
    let fetch = parse_get_multiple_accounts_response(body.as_bytes(), &keys, &cfg).unwrap();

    assert_eq!(fetch.provenance.context_slot, Some(424242));
    assert_eq!(fetch.provenance.api_version.as_deref(), Some("2.1.0"));
    let a = fetch.accounting();
    assert_eq!((a.requested, a.found, a.missing), (5, 4, 1));
    assert_eq!((a.executable, a.non_executable), (2, 2));
    assert_eq!(a.total_lamports, 2_039_280 + 1_141_440 + 10_000_000 + 1);
    // Table + program (36) + programdata (51); System data is empty.
    assert_eq!(a.total_data_bytes, table_data.len() + 36 + 51);
    assert_eq!(
        (
            a.lookup_tables,
            a.lookup_table_addresses,
            a.invalid_lookup_tables
        ),
        (1, 3, 0)
    );
    assert_eq!(
        (
            a.native_programs,
            a.upgradeable_programs,
            a.other_executable_owner
        ),
        (1, 1, 0)
    );
    assert_eq!((a.programdata_accounts, a.programdata_elf_bytes), (1, 6));
    // by_owner sorted, sums to found.
    assert_eq!(
        a.by_owner.iter().map(|(_, count, _)| count).sum::<usize>(),
        4
    );
    let upgradeable = a
        .by_owner
        .iter()
        .find(|(owner, _, _)| *owner == BPF_LOADER_UPGRADEABLE_ID)
        .unwrap();
    assert_eq!((upgradeable.1, upgradeable.2), (2, 36 + 51));

    // Lookup table: order and duplicates preserved exactly.
    let table = fetch.slot(&table_key).unwrap().lookup_table().unwrap();
    assert_eq!(table.addresses, vec![key(1), key(2), key(1)]);
    assert_eq!(table.authority, Some(key(0xaa)));
    assert!(table.is_not_deactivating());
    assert_eq!(table.last_extended_slot, 123_456);
    let line = table.to_bundle_lookup_line(&table_key).unwrap();
    assert!(
        line.starts_with(&format!("lookup {}", "33".repeat(32))),
        "{line}"
    );
    assert_eq!(line.split(' ').count(), 2 + 3);

    // Program accounts: executable program + non-executable
    // programdata + native program; table and missing excluded.
    let programs = fetch.program_accounts();
    assert_eq!(programs.len(), 3);
    let program = programs.iter().find(|p| p.pubkey == program_key).unwrap();
    assert_eq!(program.loader, LoaderKind::Upgradeable);
    assert!(program.executable);
    assert_eq!(program.data_len, 36);
    assert_eq!(program.programdata_address(), Some(programdata_key));
    // Programdata was fetched too, so no "not fetched" note.
    assert!(
        !fetch
            .provenance
            .notes
            .iter()
            .any(|note| note.contains("was not fetched")),
        "{:?}",
        fetch.provenance.notes
    );
    let programdata = programs
        .iter()
        .find(|p| p.pubkey == programdata_key)
        .unwrap();
    assert!(!programdata.executable);
    match &programdata.upgradeable_state {
        Some(UpgradeableLoaderState::ProgramData {
            slot,
            upgrade_authority,
            elf_len,
            ..
        }) => {
            assert_eq!(*slot, 777);
            assert_eq!(*upgrade_authority, Some(key(0xbb)));
            assert_eq!(*elf_len, 6);
        }
        other => panic!("expected programdata state, got {other:?}"),
    }

    // Empty-data native account hashes as SHA-256 of nothing.
    let system = fetch.slot(&[0u8; 32]).unwrap().account.as_ref().unwrap();
    assert_eq!(
        system.data_sha256_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // Summary JSON and human report carry the exact counts.
    let json = fetch.to_summary_json();
    assert!(json.contains("\"requested\": 5"), "{json}");
    assert!(json.contains("\"kind\": \"lookup-table\""), "{json}");
    assert!(json.contains("\"kind\": \"programdata\""), "{json}");
    assert!(json.contains("\"context_slot\": 424242"), "{json}");
    let human = fetch.to_human();
    assert!(human.contains("found=4 missing=1"), "{human}");
    assert!(human.contains("no transaction sent"), "{human}");
}

#[test]
fn unfetched_programdata_is_named_in_notes() {
    let cfg = config();
    let programdata_key = key(0x55);
    let values = vec![account_json(
        1,
        &BPF_LOADER_UPGRADEABLE_ID,
        true,
        &program_data(&programdata_key),
    )];
    let fetch = parse_get_multiple_accounts_response(
        multiple_response(&values).as_bytes(),
        &[key(0x44)],
        &cfg,
    )
    .unwrap();
    assert!(
        fetch.provenance.notes.iter().any(|note| {
            note.contains(&encode_base58_32(&programdata_key)) && note.contains("was not fetched")
        }),
        "{:?}",
        fetch.provenance.notes
    );
}

#[test]
fn lookup_table_decode_strictness() {
    // Frozen table (no authority), zero addresses.
    let frozen = lookup_table_data(None, &[]);
    let table = decode_lookup_table(&frozen).unwrap();
    assert_eq!(table.authority, None);
    assert!(table.addresses.is_empty());
    assert!(table.to_bundle_lookup_line(&key(1)).is_none());

    // Deactivating table still decodes; usability is not claimed.
    let mut deactivating = lookup_table_data(Some(key(9)), &[key(3)]);
    deactivating[4..12].copy_from_slice(&500u64.to_le_bytes());
    let table = decode_lookup_table(&deactivating).unwrap();
    assert_eq!(table.deactivation_slot, 500);
    assert!(!table.is_not_deactivating());

    // Every defect is an exact error, never a partial table.
    assert!(decode_lookup_table(&[]).is_err());
    assert!(decode_lookup_table(&[0u8; 55]).is_err());
    let mut uninitialized = lookup_table_data(None, &[]);
    uninitialized[0..4].copy_from_slice(&0u32.to_le_bytes());
    let err = decode_lookup_table(&uninitialized).unwrap_err();
    assert!(err.contains("uninitialized"), "{err}");
    let mut bad_disc = lookup_table_data(None, &[]);
    bad_disc[0..4].copy_from_slice(&2u32.to_le_bytes());
    assert!(decode_lookup_table(&bad_disc).is_err());
    let mut bad_tag = lookup_table_data(None, &[]);
    bad_tag[21] = 2;
    assert!(decode_lookup_table(&bad_tag).is_err());
    let mut dirty_reserved = lookup_table_data(None, &[]);
    dirty_reserved[30] = 1;
    assert!(decode_lookup_table(&dirty_reserved).is_err());
    let mut dirty_padding = lookup_table_data(Some(key(9)), &[]);
    dirty_padding[55] = 1;
    assert!(decode_lookup_table(&dirty_padding).is_err());
    let mut ragged = lookup_table_data(None, &[key(1)]);
    ragged.push(0);
    assert!(decode_lookup_table(&ragged).is_err());
    let too_many = lookup_table_data(None, &vec![key(1); 257]);
    assert!(decode_lookup_table(&too_many).is_err());
    let max_ok = lookup_table_data(None, &vec![key(1); 256]);
    assert_eq!(decode_lookup_table(&max_ok).unwrap().addresses.len(), 256);
    let mut bad_start = lookup_table_data(None, &[key(1)]);
    bad_start[20] = 2;
    assert!(decode_lookup_table(&bad_start).is_err());
}

#[test]
fn upgradeable_loader_decode_strictness() {
    assert_eq!(
        decode_upgradeable_loader_state(&[0, 0, 0, 0]).unwrap(),
        UpgradeableLoaderState::Uninitialized { data_len: 4 }
    );
    // Buffer with authority and ELF.
    let mut buffer = vec![0u8; 37];
    buffer[0..4].copy_from_slice(&1u32.to_le_bytes());
    buffer[4] = 1;
    buffer[5..37].copy_from_slice(&key(0xcc));
    buffer.extend_from_slice(&[9, 9, 9]);
    match decode_upgradeable_loader_state(&buffer).unwrap() {
        UpgradeableLoaderState::Buffer {
            authority, elf_len, ..
        } => {
            assert_eq!(authority, Some(key(0xcc)));
            assert_eq!(elf_len, 3);
        }
        other => panic!("expected buffer, got {other:?}"),
    }
    // Programdata with no upgrade authority (immutable program).
    let immutable = programdata_data(42, None, &[1, 2]);
    match decode_upgradeable_loader_state(&immutable).unwrap() {
        UpgradeableLoaderState::ProgramData {
            upgrade_authority,
            elf_len,
            ..
        } => {
            assert_eq!(upgrade_authority, None);
            assert_eq!(elf_len, 2);
        }
        other => panic!("expected programdata, got {other:?}"),
    }
    // Defects.
    assert!(decode_upgradeable_loader_state(&[]).is_err());
    assert!(decode_upgradeable_loader_state(&[9, 0, 0, 0]).is_err());
    let mut short_program = program_data(&key(1));
    short_program.pop();
    assert!(decode_upgradeable_loader_state(&short_program).is_err());
    let mut long_program = program_data(&key(1));
    long_program.push(0);
    assert!(decode_upgradeable_loader_state(&long_program).is_err());
    // Non-zero reserved bytes with authority tag 0 are
    // canonical Agave state (bincode Option::None rewrites only
    // the tag; SetAuthority to None leaves the old key bytes and
    // canonical deserialization ignores them), so this decodes
    // as immutable, not an error. Real immutable programdata
    // accounts carry exactly this shape.
    let mut dirty = programdata_data(42, None, &[]);
    dirty[20] = 1;
    match decode_upgradeable_loader_state(&dirty).unwrap() {
        UpgradeableLoaderState::ProgramData {
            slot,
            upgrade_authority,
            elf_len,
            ..
        } => {
            assert_eq!(slot, 42);
            assert_eq!(upgrade_authority, None);
            assert_eq!(elf_len, 0);
        }
        other => panic!("expected programdata, got {other:?}"),
    }
    let mut bad_tag = programdata_data(42, None, &[]);
    bad_tag[12] = 7;
    assert!(decode_upgradeable_loader_state(&bad_tag).is_err());
}

#[test]
fn malformed_responses_are_exact_blockers() {
    let cfg = config();
    let keys = [key(1), key(2)];

    // RPC error surfaces verbatim.
    let rpc_error = "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":\
                     {\"code\":-32602,\"message\":\"Invalid param\"}}";
    let err = parse_get_multiple_accounts_response(rpc_error.as_bytes(), &keys, &cfg).unwrap_err();
    assert!(
        err.contains("-32602") && err.contains("Invalid param"),
        "{err}"
    );

    // Wrong value count is never zipped into a partial result.
    let short = multiple_response(&["null".to_string()]);
    let err = parse_get_multiple_accounts_response(short.as_bytes(), &keys, &cfg).unwrap_err();
    assert!(err.contains("1 values for 2 requested"), "{err}");

    // Duplicate requested keys refused before parsing.
    let dup = parse_get_multiple_accounts_response(
        multiple_response(&["null".into(), "null".into()]).as_bytes(),
        &[key(1), key(1)],
        &cfg,
    )
    .unwrap_err();
    assert!(dup.contains("duplicate"), "{dup}");
    assert!(parse_get_multiple_accounts_response(b"{}", &[], &cfg).is_err());

    // Non-base64 data, float lamports, space mismatch, bad owner.
    let owner = encode_base58_32(&key(0x11));
    for bad_value in [
        format!(
            "{{\"data\":[\"AQID\",\"base58\"],\"executable\":false,\"lamports\":1,\"owner\":\"{owner}\"}}"
        ),
        format!(
            "{{\"data\":[\"AQID\",\"base64\"],\"executable\":false,\"lamports\":1.5,\"owner\":\"{owner}\"}}"
        ),
        format!(
            "{{\"data\":[\"AQID\",\"base64\"],\"executable\":false,\"lamports\":-1,\"owner\":\"{owner}\"}}"
        ),
        format!(
            "{{\"data\":[\"AQID\",\"base64\"],\"executable\":false,\"lamports\":1,\"owner\":\"{owner}\",\"space\":99}}"
        ),
        "{\"data\":[\"AQID\",\"base64\"],\"executable\":false,\"lamports\":1,\"owner\":\"0OIl\"}"
            .to_string(),
        format!(
            "{{\"data\":{{\"parsed\":{{}}}},\"executable\":false,\"lamports\":1,\"owner\":\"{owner}\"}}"
        ),
        format!(
            "{{\"data\":[\"!!!\",\"base64\"],\"executable\":false,\"lamports\":1,\"owner\":\"{owner}\"}}"
        ),
    ] {
        let body = multiple_response(&[bad_value, "null".to_string()]);
        assert!(
            parse_get_multiple_accounts_response(body.as_bytes(), &keys, &cfg).is_err(),
            "must refuse: {body}"
        );
    }

    // Duplicate JSON keys, trailing data, deep nesting.
    let dup_key = "{\"result\":{\"value\":null,\"value\":null}}";
    assert!(parse_get_account_info_response(dup_key.as_bytes(), &key(1), &cfg).is_err());
    assert!(parse_get_account_info_response(b"{} garbage", &key(1), &cfg).is_err());
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    assert!(parse_get_account_info_response(deep.as_bytes(), &key(1), &cfg).is_err());
    assert!(parse_get_account_info_response(&[0xff, 0xfe], &key(1), &cfg).is_err());
}

#[test]
fn data_caps_refuse_oversized_accounts_without_truncation() {
    let mut cfg = config();
    cfg.max_account_data_bytes = 4;
    cfg.max_total_data_bytes = 6;
    let values = vec![account_json(1, &key(0x11), false, &[1, 2, 3, 4, 5])];
    let err = parse_get_multiple_accounts_response(
        multiple_response(&values).as_bytes(),
        &[key(1)],
        &cfg,
    )
    .unwrap_err();
    assert!(err.contains("per-account cap"), "{err}");

    // Each fits alone; together they exceed the total cap.
    let values = vec![
        account_json(1, &key(0x11), false, &[1, 2, 3, 4]),
        account_json(1, &key(0x11), false, &[5, 6, 7]),
    ];
    let err = parse_get_multiple_accounts_response(
        multiple_response(&values).as_bytes(),
        &[key(1), key(2)],
        &cfg,
    )
    .unwrap_err();
    assert!(err.contains("total cap"), "{err}");

    // Response body cap.
    let mut tiny = config();
    tiny.max_response_bytes = 1024;
    let big = multiple_response(&[account_json(1, &key(0x11), false, &[7u8; 900])]);
    assert!(big.len() > 1024);
    let err = parse_get_multiple_accounts_response(big.as_bytes(), &[key(1)], &tiny).unwrap_err();
    assert!(err.contains("byte cap"), "{err}");
}

#[test]
fn invalid_lookup_table_owned_account_is_counted_not_hidden() {
    let cfg = config();
    let values = vec![account_json(
        1,
        &ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
        false,
        &[1, 2, 3],
    )];
    let fetch = parse_get_multiple_accounts_response(
        multiple_response(&values).as_bytes(),
        &[key(8)],
        &cfg,
    )
    .unwrap();
    let a = fetch.accounting();
    assert_eq!((a.lookup_tables, a.invalid_lookup_tables), (0, 1));
    assert!(fetch.accounts[0].lookup_table().is_err());
    assert!(
        fetch
            .provenance
            .notes
            .iter()
            .any(|note| note.contains("does not decode as a lookup table")),
        "{:?}",
        fetch.provenance.notes
    );
    // Wrong owner is refused as a table even with table-shaped data.
    let values = vec![account_json(
        1,
        &key(0x11),
        false,
        &lookup_table_data(None, &[key(1)]),
    )];
    let fetch = parse_get_multiple_accounts_response(
        multiple_response(&values).as_bytes(),
        &[key(8)],
        &cfg,
    )
    .unwrap();
    let err = fetch.accounts[0].lookup_table().unwrap_err();
    assert!(
        err.contains("not the Address Lookup Table program"),
        "{err}"
    );
}

#[test]
fn cache_round_trip_is_exact() {
    let cfg = config();
    let table_data = lookup_table_data(Some(key(0xaa)), &[key(1), key(2)]);
    let values = vec![
        account_json(
            2_039_280,
            &ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            false,
            &table_data,
        ),
        "null".to_string(),
        account_json(1, &NATIVE_LOADER_ID, true, &[]),
    ];
    let keys = [key(0x33), key(0x66), [0u8; 32]];
    let fetch =
        parse_get_multiple_accounts_response(multiple_response(&values).as_bytes(), &keys, &cfg)
            .unwrap();
    let text = fetch.to_cache_text().unwrap();
    assert!(text.starts_with("hypercore-devnet-accounts 1\n"), "{text}");
    assert!(text.contains("cluster devnet\n"), "{text}");
    assert!(text.contains("context-slot 424242\n"), "{text}");
    assert!(text.contains("data-hex=-\n"), "empty data spelling: {text}");
    let back = parse_account_cache(&text, &cfg).unwrap();
    assert_eq!(back, fetch);
    // Serializing the parsed copy is byte-identical (canonical).
    assert_eq!(back.to_cache_text().unwrap(), text);
}

#[test]
fn cache_tampering_and_inconsistency_are_refused() {
    let cfg = config();
    let values = vec![account_json(5_000, &key(0x11), false, &[1, 2, 3])];
    let fetch = parse_get_multiple_accounts_response(
        multiple_response(&values).as_bytes(),
        &[key(1)],
        &cfg,
    )
    .unwrap();
    let text = fetch.to_cache_text().unwrap();

    // Edited lamports: integrity catches it.
    let tampered = text.replace("lamports=5000", "lamports=5001");
    let err = parse_account_cache(&tampered, &cfg).unwrap_err();
    assert!(err.contains("integrity mismatch"), "{err}");

    // Edited data with recomputed integrity: data hash catches it.
    let tampered = text.replace("data-hex=010203", "data-hex=010204");
    let body = tampered.rsplit_once("integrity ").unwrap().0;
    let fixed = format!(
        "{body}integrity {}\n",
        shc_core::hash::to_hex(&shc_core::hash::sha256(body.as_bytes()))
    );
    let err = parse_account_cache(&fixed, &cfg).unwrap_err();
    assert!(err.contains("data-sha256 does not match"), "{err}");

    // Count edited with recomputed integrity: count check catches it.
    let tampered = text.replace("found 1", "found 0");
    let body = tampered.rsplit_once("integrity ").unwrap().0;
    let fixed = format!(
        "{body}integrity {}\n",
        shc_core::hash::to_hex(&shc_core::hash::sha256(body.as_bytes()))
    );
    assert!(parse_account_cache(&fixed, &cfg).is_err());

    // Truncation, trailing junk, wrong cluster, missing newline.
    assert!(parse_account_cache(&text[..text.len() / 2], &cfg).is_err());
    assert!(parse_account_cache(&format!("{text}extra\n"), &cfg).is_err());
    assert!(parse_account_cache(text.trim_end(), &cfg).is_err());
    let wrong_cluster = text.replace("cluster devnet", "cluster mainnet-beta");
    assert!(parse_account_cache(&wrong_cluster, &cfg).is_err());

    // A fetch whose provenance disagrees with its accounts cannot
    // be written in the first place.
    let mut inconsistent = fetch.clone();
    inconsistent.provenance.found_count = 0;
    assert!(inconsistent.to_cache_text().is_err());
}

#[test]
fn fetch_validation_fails_before_any_network() {
    // These return Err offline: validation runs before curl spawns.
    let cfg = config();
    assert!(fetch_accounts(&cfg, &[]).is_err());
    assert!(fetch_accounts(&cfg, &[key(1), key(1)]).is_err());
    let too_many: Vec<[u8; 32]> = (0..=cfg.max_accounts as u8).map(key).collect();
    assert!(fetch_accounts(&cfg, &too_many).is_err());
    let mut bad = config();
    bad.endpoint = "https://api.mainnet-beta.solana.com".to_string();
    assert!(fetch_account(&bad, &key(1)).is_err());
}

#[test]
fn truncated_and_mutated_inputs_never_panic() {
    let cfg = config();
    let table = lookup_table_data(Some(key(0xaa)), &[key(1), key(2)]);
    for len in 0..table.len() {
        let _ = decode_lookup_table(&table[..len]);
    }
    let programdata = programdata_data(1, Some(key(2)), &[3u8; 64]);
    for len in 0..programdata.len() {
        let _ = decode_upgradeable_loader_state(&programdata[..len]);
    }
    // Single-byte mutations across both decoders.
    for index in 0..table.len() {
        let mut mutated = table.clone();
        mutated[index] ^= 0xff;
        let _ = decode_lookup_table(&mutated);
    }
    for index in 0..programdata.len() {
        let mut mutated = programdata.clone();
        mutated[index] ^= 0xff;
        let _ = decode_upgradeable_loader_state(&mutated);
    }
    // Every prefix of a response and of a cache file.
    let values = vec![account_json(
        1,
        &ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
        false,
        &table,
    )];
    let body = multiple_response(&values);
    for len in 0..body.len() {
        let _ = parse_get_multiple_accounts_response(&body.as_bytes()[..len], &[key(1)], &cfg);
    }
    let fetch = parse_get_multiple_accounts_response(body.as_bytes(), &[key(1)], &cfg).unwrap();
    let text = fetch.to_cache_text().unwrap();
    for len in 0..text.len() {
        if text.is_char_boundary(len) {
            let _ = parse_account_cache(&text[..len], &cfg);
        }
    }
}
