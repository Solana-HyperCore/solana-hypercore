//! JSON-RPC method coverage / validation / error codes /
//! bounds / no-fake-data for `rpc_service`. No socket, keys, or
//! funds: sendTransaction queues only, simulation is delegated.

use shc_core::rpc_service::{
    ChainSnapshot, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
    ERR_MIN_CONTEXT_SLOT, ERR_PARSE, ERR_SERVER, JsonValue, KNOWN_UNSUPPORTED_SOLANA_METHODS,
    MAX_ACCOUNT_DATA_LEN, RpcConfig, RpcService, SUPPORTED_METHODS, SimulationResult, Simulator,
    ValidatedTx, base58_encode, base64_encode, is_supported_method,
    minimum_balance_for_rent_exemption, validate_wire_tx,
};

fn wire_tx(seed: u8) -> Vec<u8> {
    let mut wire = vec![1u8];
    wire.extend_from_slice(&[seed; 64]);
    wire.extend_from_slice(&[1, 0, 1]);
    wire.push(2);
    wire.extend_from_slice(&[seed.wrapping_add(1); 32]);
    wire.extend_from_slice(&[seed.wrapping_add(2); 32]);
    wire.extend_from_slice(&[7u8; 32]);
    wire.extend_from_slice(&[1, 1, 1, 0, 0]);
    wire
}

fn snapshot() -> ChainSnapshot {
    ChainSnapshot {
        slot: 100,
        confirmed_slot: 99,
        finalized_slot: 98,
        block_height: 90,
        confirmed_block_height: 89,
        finalized_block_height: 88,
        latest_blockhash: [7u8; 32],
        last_valid_block_height: 240,
        core_version: "hypercore-test".to_string(),
        feature_set: Some(123),
        healthy: true,
        health_detail: None,
    }
}

fn service() -> RpcService {
    RpcService::new(snapshot(), RpcConfig::default()).unwrap()
}

fn call(svc: &mut RpcService, payload: &str) -> JsonValue {
    JsonValue::parse(&svc.handle_str(payload)).unwrap()
}
fn ws(svc: &mut RpcService, client: &str, payload: &str) -> JsonValue {
    JsonValue::parse(&svc.handle_ws_str(client, payload)).unwrap()
}
fn req(id: u64, method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#)
}
fn result(resp: &JsonValue) -> &JsonValue {
    resp.get("result").expect("expected result")
}
fn error_code(resp: &JsonValue) -> i64 {
    resp.get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_i64)
        .expect("expected error code")
}
fn error_message(resp: &JsonValue) -> &str {
    resp.get("error")
        .and_then(|e| e.get("message"))
        .and_then(JsonValue::as_str)
        .expect("expected error message")
}

// --- coverage registry -------------------------------------------------

#[test]
fn supported_registry_matches_dispatch_and_unsupported_is_honest() {
    assert_eq!(SUPPORTED_METHODS.len(), 14);
    for m in SUPPORTED_METHODS {
        assert!(is_supported_method(m), "{m}");
        assert!(!KNOWN_UNSUPPORTED_SOLANA_METHODS.contains(m), "{m}");
    }
    // No duplicates in either list.
    for list in [SUPPORTED_METHODS, KNOWN_UNSUPPORTED_SOLANA_METHODS] {
        let mut sorted = list.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), list.len());
    }
    let mut svc = service();
    // Known Solana read methods: refused, explicitly no data source.
    for m in [
        "getAccountInfo",
        "getBalance",
        "getBlock",
        "requestAirdrop",
        "isBlockhashValid",
    ] {
        let resp = call(&mut svc, &req(1, m, "[]"));
        assert_eq!(error_code(&resp), ERR_METHOD_NOT_FOUND, "{m}");
        assert!(
            error_message(&resp).contains("no verified data source"),
            "{m}: {}",
            error_message(&resp)
        );
        assert!(
            resp.get("result").is_none(),
            "{m} must not fabricate a result"
        );
    }
    // Truly unknown method: plain not-found, bounded echo.
    let resp = call(&mut svc, &req(1, "getWhatever", "[]"));
    assert_eq!(error_code(&resp), ERR_METHOD_NOT_FOUND);
    assert!(error_message(&resp).starts_with("method not found"));
    // Case sensitivity: no fuzzy matching.
    let resp = call(&mut svc, &req(1, "getslot", "[]"));
    assert_eq!(error_code(&resp), ERR_METHOD_NOT_FOUND);
}

// --- rent exemption (deterministic formula) ----------------------------

#[test]
fn rent_exemption_known_values_and_bounds() {
    // Protocol-known values: 0 bytes -> 890_880; 165-byte token
    // account -> 2_039_280.
    assert_eq!(minimum_balance_for_rent_exemption(0), Some(890_880));
    assert_eq!(minimum_balance_for_rent_exemption(165), Some(2_039_280));
    assert_eq!(
        minimum_balance_for_rent_exemption(MAX_ACCOUNT_DATA_LEN),
        Some((128 + MAX_ACCOUNT_DATA_LEN) * 6_960)
    );
    assert_eq!(
        minimum_balance_for_rent_exemption(MAX_ACCOUNT_DATA_LEN + 1),
        None
    );
    assert_eq!(minimum_balance_for_rent_exemption(u64::MAX), None);

    let mut svc = service();
    let resp = call(
        &mut svc,
        &req(1, "getMinimumBalanceForRentExemption", "[0]"),
    );
    assert_eq!(result(&resp).as_u64(), Some(890_880));
    let resp = call(
        &mut svc,
        &req(
            2,
            "getMinimumBalanceForRentExemption",
            r#"[165,{"commitment":"confirmed"}]"#,
        ),
    );
    assert_eq!(result(&resp).as_u64(), Some(2_039_280));
    for params in [
        "[]",
        "[-1]",
        "[1.5]",
        "[\"165\"]",
        "[165,{},1]",
        "[165,{\"bogus\":1}]",
        "[165,{\"commitment\":\"soon\"}]",
    ] {
        let resp = call(
            &mut svc,
            &req(3, "getMinimumBalanceForRentExemption", params),
        );
        assert_eq!(error_code(&resp), ERR_INVALID_PARAMS, "{params}");
    }
    let resp = call(
        &mut svc,
        &req(
            4,
            "getMinimumBalanceForRentExemption",
            &format!("[{}]", MAX_ACCOUNT_DATA_LEN + 1),
        ),
    );
    assert_eq!(error_code(&resp), ERR_INVALID_PARAMS);
}

// --- envelope validation ------------------------------------------------

#[test]
fn envelope_strictness() {
    let mut svc = service();
    // Unknown top-level field.
    let resp = call(
        &mut svc,
        r#"{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[],"extra":1}"#,
    );
    assert_eq!(error_code(&resp), ERR_INVALID_REQUEST);
    // Fractional / exponent ids rejected; integer and string kept.
    for payload in [
        r#"{"jsonrpc":"2.0","id":1.5,"method":"getSlot"}"#,
        r#"{"jsonrpc":"2.0","id":1e3,"method":"getSlot"}"#,
        r#"{"jsonrpc":"2.0","id":true,"method":"getSlot"}"#,
        r#"{"jsonrpc":"2.0","id":[],"method":"getSlot"}"#,
    ] {
        assert_eq!(
            error_code(&call(&mut svc, payload)),
            ERR_INVALID_REQUEST,
            "{payload}"
        );
    }
    let long_id = format!(
        r#"{{"jsonrpc":"2.0","id":"{}","method":"getSlot"}}"#,
        "a".repeat(129)
    );
    assert_eq!(error_code(&call(&mut svc, &long_id)), ERR_INVALID_REQUEST);
    let resp = call(
        &mut svc,
        r#"{"jsonrpc":"2.0","id":-7,"method":"getSlot","params":[]}"#,
    );
    assert_eq!(resp.get("id").and_then(JsonValue::as_i64), Some(-7));
    assert_eq!(result(&resp).as_u64(), Some(98)); // finalized default
    // Parse error keeps id null and -32700.
    let resp = call(&mut svc, "{oops");
    assert_eq!(error_code(&resp), ERR_PARSE);
    assert_eq!(resp.get("id"), Some(&JsonValue::Null));
    // Named (object) params are not accepted for positional methods.
    let resp = call(
        &mut svc,
        &req(1, "getSlot", r#"{"commitment":"confirmed"}"#),
    );
    assert_eq!(error_code(&resp), ERR_INVALID_PARAMS);
}

// --- read-method parameter bounds ---------------------------------------

#[test]
fn read_methods_reject_extra_params() {
    let mut svc = service();
    for (method, params) in [
        ("getSlot", "[{},{}]"),
        ("getBlockHeight", "[{\"commitment\":\"processed\"},1]"),
        ("getLatestBlockhash", "[{},null]"),
        ("getHealth", "[1]"),
        ("getVersion", "[{}]"),
    ] {
        let resp = call(&mut svc, &req(1, method, params));
        assert_eq!(error_code(&resp), ERR_INVALID_PARAMS, "{method} {params}");
    }
    // Commitment-selected values come from the snapshot only.
    let resp = call(
        &mut svc,
        &req(1, "getSlot", r#"[{"commitment":"processed"}]"#),
    );
    assert_eq!(result(&resp).as_u64(), Some(100));
    let resp = call(
        &mut svc,
        &req(1, "getBlockHeight", r#"[{"commitment":"confirmed"}]"#),
    );
    assert_eq!(result(&resp).as_u64(), Some(89));
}

#[test]
fn min_context_slot_error_shape_and_commitment_basis() {
    let mut svc = service();
    // Finalized slot is 98: min 99 fails finalized but passes processed.
    let resp = call(&mut svc, &req(1, "getSlot", r#"[{"minContextSlot":99}]"#));
    assert_eq!(error_code(&resp), ERR_MIN_CONTEXT_SLOT);
    let data_slot = resp
        .get("error")
        .and_then(|e| e.get("data"))
        .and_then(|d| d.get("contextSlot"))
        .and_then(JsonValue::as_u64);
    assert_eq!(data_slot, Some(98));
    let resp = call(
        &mut svc,
        &req(
            1,
            "getSlot",
            r#"[{"commitment":"processed","minContextSlot":99}]"#,
        ),
    );
    assert_eq!(result(&resp).as_u64(), Some(100));
    // Field order must not matter for send/simulate either.
    let encoded = base64_encode(&wire_tx(3));
    let params = format!(
        r#"["{encoded}",{{"encoding":"base64","minContextSlot":99,"commitment":"processed"}}]"#
    );
    let resp = call(&mut svc, &req(1, "simulateTransaction", &params));
    assert!(resp.get("result").is_some(), "{}", resp.to_json_string());
    let params = format!(r#"["{encoded}",{{"encoding":"base64","minContextSlot":99}}]"#);
    let resp = call(&mut svc, &req(1, "simulateTransaction", &params));
    assert_eq!(error_code(&resp), ERR_MIN_CONTEXT_SLOT);
}

// --- no fake data --------------------------------------------------------

#[test]
fn zero_blockhash_and_empty_version_are_errors_not_answers() {
    let mut snap = snapshot();
    snap.latest_blockhash = [0u8; 32];
    snap.core_version = "  ".to_string();
    let mut svc = RpcService::new(snap, RpcConfig::default()).unwrap();
    let resp = call(&mut svc, &req(1, "getLatestBlockhash", "[]"));
    assert_eq!(error_code(&resp), ERR_SERVER);
    assert!(resp.get("result").is_none());
    let resp = call(&mut svc, &req(2, "getVersion", "[]"));
    assert_eq!(error_code(&resp), ERR_SERVER);
    // Default snapshot (nothing supplied) must not invent either.
    let mut svc = RpcService::new(ChainSnapshot::default(), RpcConfig::default()).unwrap();
    assert_eq!(
        error_code(&call(&mut svc, &req(1, "getLatestBlockhash", "[]"))),
        ERR_SERVER
    );
    assert_eq!(
        error_code(&call(&mut svc, &req(1, "getHealth", "[]"))),
        shc_core::rpc_service::ERR_NODE_UNHEALTHY
    );
}

// --- send/simulate config-field strictness -------------------------------

#[test]
fn send_simulate_config_fields_are_method_specific() {
    let mut svc = service();
    let encoded = base64_encode(&wire_tx(5));
    let send = |svc: &mut RpcService, cfg: &str| {
        call(
            svc,
            &req(1, "sendTransaction", &format!(r#"["{encoded}",{cfg}]"#)),
        )
    };
    let sim = |svc: &mut RpcService, cfg: &str| {
        call(
            svc,
            &req(1, "simulateTransaction", &format!(r#"["{encoded}",{cfg}]"#)),
        )
    };
    // commitment is not a send field; preflightCommitment is not simulate's.
    assert_eq!(
        error_code(&send(
            &mut svc,
            r#"{"encoding":"base64","commitment":"confirmed"}"#
        )),
        ERR_INVALID_PARAMS
    );
    assert_eq!(
        error_code(&sim(
            &mut svc,
            r#"{"encoding":"base64","preflightCommitment":"confirmed"}"#
        )),
        ERR_INVALID_PARAMS
    );
    // Send-only fields rejected on simulate (were silently ignored).
    assert_eq!(
        error_code(&sim(
            &mut svc,
            r#"{"encoding":"base64","skipPreflight":true}"#
        )),
        ERR_INVALID_PARAMS
    );
    assert_eq!(
        error_code(&sim(&mut svc, r#"{"encoding":"base64","maxRetries":3}"#)),
        ERR_INVALID_PARAMS
    );
    // Simulate-only fields rejected on send, incl. innerInstructions.
    for cfg in [
        r#"{"encoding":"base64","sigVerify":false}"#,
        r#"{"encoding":"base64","innerInstructions":false}"#,
        r#"{"encoding":"base64","accounts":null}"#,
    ] {
        assert_eq!(
            error_code(&send(&mut svc, cfg)),
            ERR_INVALID_PARAMS,
            "{cfg}"
        );
    }
    // innerInstructions: false ok, true honestly refused, non-bool invalid.
    assert!(
        sim(
            &mut svc,
            r#"{"encoding":"base64","innerInstructions":false}"#
        )
        .get("result")
        .is_some()
    );
    assert_eq!(
        error_code(&sim(
            &mut svc,
            r#"{"encoding":"base64","innerInstructions":true}"#
        )),
        ERR_INVALID_PARAMS
    );
    assert_eq!(
        error_code(&sim(
            &mut svc,
            r#"{"encoding":"base64","innerInstructions":"yes"}"#
        )),
        ERR_INVALID_PARAMS
    );
    // Valid send still queues exactly once; duplicate carries reason data.
    let ok = send(
        &mut svc,
        r#"{"encoding":"base64","skipPreflight":true,"preflightCommitment":"confirmed","maxRetries":2}"#,
    );
    assert_eq!(
        result(&ok).as_str(),
        Some(base58_encode(&[5u8; 64]).as_str())
    );
    let dup = send(&mut svc, r#"{"encoding":"base64"}"#);
    assert_eq!(error_code(&dup), ERR_SERVER);
    let reason = dup
        .get("error")
        .and_then(|e| e.get("data"))
        .and_then(|d| d.get("reason"))
        .and_then(JsonValue::as_str);
    assert_eq!(reason, Some("duplicate"));
}

#[test]
fn simulate_context_slot_matches_commitment() {
    let mut svc = service();
    let encoded = base64_encode(&wire_tx(9));
    for (cfg, slot) in [
        (r#"{"encoding":"base64"}"#, 98),
        (r#"{"encoding":"base64","commitment":"processed"}"#, 100),
        (r#"{"encoding":"base64","commitment":"confirmed"}"#, 99),
    ] {
        let resp = call(
            &mut svc,
            &req(1, "simulateTransaction", &format!(r#"["{encoded}",{cfg}]"#)),
        );
        let ctx = result(&resp)
            .get("context")
            .and_then(|c| c.get("slot"))
            .and_then(JsonValue::as_u64);
        assert_eq!(ctx, Some(slot), "{cfg}");
        // Default simulator stays honest: err present, no fake success.
        let err = result(&resp)
            .get("value")
            .and_then(|v| v.get("err"))
            .unwrap();
        assert!(err.get("SimulationUnavailable").is_some());
    }
}

// --- simulator output bounds ----------------------------------------------

struct FixedSim(SimulationResult);
impl Simulator for FixedSim {
    fn simulate(&mut self, _tx: &ValidatedTx, _s: &ChainSnapshot) -> SimulationResult {
        self.0.clone()
    }
}

fn sim_service(
    result: SimulationResult,
) -> RpcService<shc_core::rpc_service::BoundedTxQueue, FixedSim> {
    RpcService::with_sink(
        snapshot(),
        RpcConfig::default(),
        shc_core::rpc_service::BoundedTxQueue::new(8).unwrap(),
        FixedSim(result),
    )
}

#[test]
fn simulator_output_is_bounded_before_relay() {
    let encoded = base64_encode(&wire_tx(11));
    let payload = req(
        1,
        "simulateTransaction",
        &format!(r#"["{encoded}",{{"encoding":"base64"}}]"#),
    );
    let base = SimulationResult {
        err: None,
        logs: vec!["ok".into()],
        units_consumed: 10,
        return_data: None,
    };

    let mut svc = sim_service(base.clone());
    let resp = JsonValue::parse(&svc.handle_str(&payload)).unwrap();
    assert!(resp.get("result").is_some());

    for bad in [
        SimulationResult {
            logs: vec!["x".into(); 1_025],
            ..base.clone()
        },
        SimulationResult {
            logs: vec!["x".repeat(4_097)],
            ..base.clone()
        },
        SimulationResult {
            return_data: Some((base58_encode(&[1u8; 32]), vec![0u8; 1_025])),
            ..base.clone()
        },
        SimulationResult {
            return_data: Some(("not-a-pubkey".into(), vec![1])),
            ..base.clone()
        },
        SimulationResult {
            err: Some(JsonValue::string("x".repeat(5_000))),
            ..base.clone()
        },
    ] {
        let mut svc = sim_service(bad);
        let resp = JsonValue::parse(&svc.handle_str(&payload)).unwrap();
        assert_eq!(error_code(&resp), ERR_INTERNAL);
        assert!(resp.get("result").is_none());
    }
    // Valid return data round-trips.
    let mut svc = sim_service(SimulationResult {
        return_data: Some((base58_encode(&[2u8; 32]), vec![1, 2, 3])),
        ..base
    });
    let resp = JsonValue::parse(&svc.handle_str(&payload)).unwrap();
    let rd = result(&resp)
        .get("value")
        .and_then(|v| v.get("returnData"))
        .unwrap();
    assert_eq!(
        rd.get("programId").and_then(JsonValue::as_str),
        Some(base58_encode(&[2u8; 32]).as_str())
    );
}

// --- subscriptions ---------------------------------------------------------

#[test]
fn signature_subscribe_received_notification_not_promised() {
    let mut svc = service();
    let sig = base58_encode(&[4u8; 64]);
    let resp = ws(
        &mut svc,
        "alice",
        &req(
            1,
            "signatureSubscribe",
            &format!(r#"["{sig}",{{"enableReceivedNotification":true}}]"#),
        ),
    );
    assert_eq!(error_code(&resp), ERR_INVALID_PARAMS);
    assert_eq!(svc.subscription_count(), 0);
    let resp = ws(
        &mut svc,
        "alice",
        &req(
            2,
            "signatureSubscribe",
            &format!(r#"["{sig}",{{"enableReceivedNotification":false}}]"#),
        ),
    );
    assert!(result(&resp).as_u64().is_some());
    // Subscription methods over HTTP: method-not-found, not fake ids.
    let resp = call(&mut svc, &req(3, "slotSubscribe", "[]"));
    assert_eq!(error_code(&resp), ERR_METHOD_NOT_FOUND);
    // Extra params on subscribe/unsubscribe.
    let resp = ws(&mut svc, "alice", &req(4, "slotSubscribe", "[{},{}]"));
    assert_eq!(error_code(&resp), ERR_INVALID_PARAMS);
    let resp = ws(&mut svc, "alice", &req(5, "slotUnsubscribe", "[1,2]"));
    assert_eq!(error_code(&resp), ERR_INVALID_PARAMS);
}

// --- wire-tx lookup validation ----------------------------------------------

fn v0_tx(lookups: &[([u8; 32], &[u8], &[u8])], program_index: u8) -> Vec<u8> {
    let mut wire = vec![1u8];
    wire.extend_from_slice(&[1u8; 64]);
    wire.push(0x80); // v0
    wire.extend_from_slice(&[1, 0, 1]);
    wire.push(2);
    wire.extend_from_slice(&[2u8; 32]);
    wire.extend_from_slice(&[3u8; 32]);
    wire.extend_from_slice(&[7u8; 32]);
    wire.extend_from_slice(&[1, program_index, 1, 0, 0]);
    wire.push(lookups.len() as u8);
    for (key, writable, readonly) in lookups {
        wire.extend_from_slice(key);
        wire.push(writable.len() as u8);
        wire.extend_from_slice(writable);
        wire.push(readonly.len() as u8);
        wire.extend_from_slice(readonly);
    }
    wire
}

#[test]
fn wire_tx_lookup_duplicates_and_account_cap() {
    // Distinct loaded accounts: ok (program index 1 = static key;
    // instruction account index 0 is static, loaded are 2..).
    assert!(validate_wire_tx(&v0_tx(&[([9u8; 32], &[0], &[1])], 1)).is_ok());
    // Program index 2 = first lookup-loaded account: rejected,
    // programs cannot be loaded through a lookup table
    // (canonical wire::sanitize_message rule).
    assert!(validate_wire_tx(&v0_tx(&[([9u8; 32], &[0], &[1])], 2)).is_err());
    // Same account loaded writable+readonly: rejected.
    assert!(validate_wire_tx(&v0_tx(&[([9u8; 32], &[0], &[0])], 1)).is_err());
    // Same table+index via two lookup entries: rejected.
    assert!(
        validate_wire_tx(&v0_tx(&[([9u8; 32], &[0], &[]), ([9u8; 32], &[], &[0])], 1)).is_err()
    );
    // Same table, disjoint indices: still a duplicate lookup
    // table, rejected (canonical wire::sanitize_message rule).
    assert!(
        validate_wire_tx(&v0_tx(&[([9u8; 32], &[0], &[]), ([9u8; 32], &[1], &[])], 1)).is_err()
    );
    // Index beyond static+loaded: rejected.
    assert!(validate_wire_tx(&v0_tx(&[([9u8; 32], &[0], &[])], 3)).is_err());
}

// --- error-message echo bound ----------------------------------------------

#[test]
fn caller_text_echo_in_errors_is_bounded() {
    let mut svc = service();
    let long = "z".repeat(500);
    let resp = call(
        &mut svc,
        &req(1, "getSlot", &format!(r#"[{{"commitment":"{long}"}}]"#)),
    );
    assert_eq!(error_code(&resp), ERR_INVALID_PARAMS);
    assert!(
        error_message(&resp).len() < 128,
        "{}",
        error_message(&resp).len()
    );
    let resp = call(
        &mut svc,
        &req(1, "getSlot", &format!(r#"[{{"{long}":1}}]"#)),
    );
    assert!(error_message(&resp).len() < 128);
}
