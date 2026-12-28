//! Track RPC-14: authentication/scopes, per-client rate windows,
//! snapshot no-fake-data gates, placeholder-signature/blockhash
//! rejection, and notification fan-out bounds for `rpc_service`.
//! Model only: no socket, keys, or funds.

use shc_core::rpc_service::{
    AccountSnapshot, ChainSnapshot, Commitment, ERR_INVALID_PARAMS, ERR_NODE_UNHEALTHY, ERR_SERVER,
    JsonValue, RpcAuthPolicy, RpcConfig, RpcPrincipal, RpcRateLimit, RpcScopes, RpcService, TxSink,
    TxWireError, base58_encode, base64_encode, is_valid_client_id, validate_wire_tx,
};

const READER_TOKEN: &str = "reader-token-0123456789";
const SENDER_TOKEN: &str = "sender-token-0123456789";
const ALICE_TOKEN: &str = "alice-token-0123456789ab";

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
        feature_set: None,
        healthy: true,
        health_detail: None,
    }
}

fn service() -> RpcService {
    RpcService::new(snapshot(), RpcConfig::default()).unwrap()
}

fn req(id: u64, method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#)
}

fn parse(raw: &str) -> JsonValue {
    JsonValue::parse(raw).unwrap()
}

fn error_code(resp: &JsonValue) -> i64 {
    resp.get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_i64)
        .expect("expected error code")
}

fn error_reason(resp: &JsonValue) -> Option<&str> {
    resp.get("error")
        .and_then(|e| e.get("data"))
        .and_then(|d| d.get("reason"))
        .and_then(JsonValue::as_str)
}

fn policy() -> RpcAuthPolicy {
    let mut policy = RpcAuthPolicy::new();
    policy
        .add_token(
            READER_TOKEN,
            RpcPrincipal::new("reader", RpcScopes::READ).unwrap(),
        )
        .unwrap();
    policy
        .add_token(
            SENDER_TOKEN,
            RpcPrincipal::new("sender", RpcScopes::READ | RpcScopes::SEND).unwrap(),
        )
        .unwrap();
    policy
        .add_token(
            ALICE_TOKEN,
            RpcPrincipal::new("alice", RpcScopes::ALL).unwrap(),
        )
        .unwrap();
    policy
}

fn authed_service() -> RpcService {
    let mut svc = service();
    svc.set_auth_policy(Some(policy())).unwrap();
    svc
}

// --- auth policy construction bounds ------------------------------------

#[test]
fn auth_policy_and_principal_bounds() {
    // Principal: valid id + non-empty scopes only.
    assert!(RpcPrincipal::new("alice", RpcScopes::READ).is_some());
    assert!(RpcPrincipal::new("", RpcScopes::READ).is_none());
    assert!(RpcPrincipal::new("a b", RpcScopes::READ).is_none());
    assert!(RpcPrincipal::new("a\nb", RpcScopes::READ).is_none());
    assert!(RpcPrincipal::new("x".repeat(129), RpcScopes::READ).is_none());
    assert!(RpcPrincipal::new("alice", RpcScopes::NONE).is_none());
    assert!(is_valid_client_id("client-1.example:8899"));
    assert!(!is_valid_client_id(""));
    assert!(!is_valid_client_id("has space"));

    let mut policy = RpcAuthPolicy::new();
    let principal = || RpcPrincipal::new("alice", RpcScopes::ALL).unwrap();
    // Too short, whitespace/control, and oversized tokens rejected.
    assert!(policy.add_token("short", principal()).is_err());
    assert!(
        policy
            .add_token("has space in token 123", principal())
            .is_err()
    );
    assert!(policy.add_token(&"t".repeat(257), principal()).is_err());
    policy.add_token(ALICE_TOKEN, principal()).unwrap();
    // Duplicate token rejected; rotation (second token, same
    // principal) allowed.
    assert!(policy.add_token(ALICE_TOKEN, principal()).is_err());
    policy
        .add_token("alice-token-rotated-0123", principal())
        .unwrap();
    assert_eq!(policy.token_count(), 2);
    // Debug never leaks token material.
    let debug = format!("{policy:?}");
    assert!(!debug.contains(ALICE_TOKEN), "{debug}");
    assert!(debug.contains("redacted"), "{debug}");
    // Authentication: exact match only.
    assert_eq!(
        policy
            .authenticate(Some(ALICE_TOKEN))
            .map(|p| p.client_id().to_string()),
        Some("alice".to_string())
    );
    assert!(
        policy
            .authenticate(Some("alice-token-0123456789ac"))
            .is_none()
    );
    assert!(policy.authenticate(Some("short")).is_none());
    assert!(policy.authenticate(None).is_none());

    // Empty policy cannot be installed; previous policy survives.
    let mut svc = authed_service();
    assert!(svc.set_auth_policy(Some(RpcAuthPolicy::new())).is_err());
    assert!(svc.auth_required());
    // Explicit removal returns to public model behaviour.
    svc.set_auth_policy(None).unwrap();
    assert!(!svc.auth_required());
    let resp = parse(&svc.handle_str(&req(1, "getSlot", "[]")));
    assert_eq!(resp.get("result").and_then(JsonValue::as_u64), Some(98));
}

// --- auth enforcement -----------------------------------------------------

#[test]
fn policy_denies_unauthenticated_and_wrong_scope() {
    let mut svc = authed_service();
    // Plain entry point carries no credential: denied, no result,
    // and the method registry is not probed (unknown method too).
    for method in ["getSlot", "getAccountInfo", "noSuchMethod"] {
        let resp = parse(&svc.handle_str(&req(1, method, "[]")));
        assert_eq!(error_code(&resp), ERR_SERVER, "{method}");
        assert_eq!(error_reason(&resp), Some("unauthorized"), "{method}");
        assert!(resp.get("result").is_none(), "{method}");
    }
    // Missing and invalid tokens are indistinguishable.
    for token in [None, Some("wrong-token-0123456789")] {
        let resp = parse(&svc.handle_str_authenticated(token, &req(2, "getSlot", "[]")));
        assert_eq!(error_reason(&resp), Some("unauthorized"));
    }
    // Reader can read but cannot send or simulate; nothing queues.
    let resp = parse(&svc.handle_str_authenticated(Some(READER_TOKEN), &req(3, "getSlot", "[]")));
    assert_eq!(resp.get("result").and_then(JsonValue::as_u64), Some(98));
    let encoded = base64_encode(&wire_tx(3));
    let send = req(
        4,
        "sendTransaction",
        &format!(r#"["{encoded}",{{"encoding":"base64"}}]"#),
    );
    let resp = parse(&svc.handle_str_authenticated(Some(READER_TOKEN), &send));
    assert_eq!(error_reason(&resp), Some("insufficient_scope"));
    assert_eq!(svc.sink().queued_len(), 0);
    let sim = req(
        5,
        "simulateTransaction",
        &format!(r#"["{encoded}",{{"encoding":"base64"}}]"#),
    );
    let resp = parse(&svc.handle_str_authenticated(Some(SENDER_TOKEN), &sim));
    assert_eq!(error_reason(&resp), Some("insufficient_scope"));
    // Sender (read+send) queues exactly once.
    let resp = parse(&svc.handle_str_authenticated(Some(SENDER_TOKEN), &send));
    assert!(resp.get("result").is_some(), "{}", resp.to_json_string());
    assert_eq!(svc.sink().queued_len(), 1);
    assert!(svc.metrics().auth_failures >= 6);
}

#[test]
fn authenticated_entry_point_fails_closed_without_policy() {
    // Caller expected auth; none configured: deny, never serve public.
    let mut svc = service();
    let resp = parse(&svc.handle_str_authenticated(Some(ALICE_TOKEN), &req(1, "getSlot", "[]")));
    assert_eq!(error_reason(&resp), Some("unauthorized"));
    let resp = parse(&svc.handle_ws_str_authenticated(
        "alice",
        Some(ALICE_TOKEN),
        &req(2, "slotSubscribe", "[]"),
    ));
    assert_eq!(error_reason(&resp), Some("unauthorized"));
    assert_eq!(svc.subscription_count(), 0);
}

#[test]
fn batch_scopes_apply_per_method() {
    let mut svc = authed_service();
    let encoded = base64_encode(&wire_tx(4));
    let batch = format!(
        "[{},{}]",
        req(1, "getSlot", "[]"),
        req(
            2,
            "sendTransaction",
            &format!(r#"["{encoded}",{{"encoding":"base64"}}]"#)
        )
    );
    let resp = parse(&svc.handle_str_authenticated(Some(READER_TOKEN), &batch));
    let items = resp.as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items[0].get("result").is_some());
    assert_eq!(error_reason(&items[1]), Some("insufficient_scope"));
    assert_eq!(svc.sink().queued_len(), 0);
}

#[test]
fn ws_client_id_is_bound_to_principal() {
    let mut svc = authed_service();
    // Alice subscribes with her own token/id.
    let resp = parse(&svc.handle_ws_str_authenticated(
        "alice",
        Some(ALICE_TOKEN),
        &req(1, "slotSubscribe", "[]"),
    ));
    let sub_id = resp.get("result").and_then(JsonValue::as_u64).unwrap();
    // Claiming alice's id with reader's token (or none, or via the
    // plain entry point) cannot unsubscribe her.
    for raw in [
        svc.handle_ws_str_authenticated(
            "alice",
            Some(READER_TOKEN),
            &req(2, "slotUnsubscribe", &format!("[{sub_id}]")),
        ),
        svc.handle_ws_str_authenticated(
            "alice",
            None,
            &req(3, "slotUnsubscribe", &format!("[{sub_id}]")),
        ),
        svc.handle_ws_str("alice", &req(4, "slotUnsubscribe", &format!("[{sub_id}]"))),
    ] {
        let resp = parse(&raw);
        assert_eq!(error_reason(&resp), Some("unauthorized"));
    }
    assert_eq!(svc.subscription_count(), 1);
    // Reader scope also lacks Subscribe even under its own id.
    let resp = parse(&svc.handle_ws_str_authenticated(
        "reader",
        Some(READER_TOKEN),
        &req(5, "slotSubscribe", "[]"),
    ));
    assert_eq!(error_reason(&resp), Some("insufficient_scope"));
    // Owner can unsubscribe.
    let resp = parse(&svc.handle_ws_str_authenticated(
        "alice",
        Some(ALICE_TOKEN),
        &req(6, "slotUnsubscribe", &format!("[{sub_id}]")),
    ));
    assert_eq!(resp.get("result"), Some(&JsonValue::Bool(true)));
    assert_eq!(svc.subscription_count(), 0);
}

// --- rate windows ---------------------------------------------------------

#[test]
fn rate_limit_bounds_cross_payload_cost() {
    assert!(RpcRateLimit::new(0, 10).is_err());
    assert!(RpcRateLimit::new(10, 0).is_err());
    assert!(RpcRateLimit::new(1_000_001, 10).is_err());
    assert!(RpcRateLimit::new(10, 16_385).is_err());

    let mut svc = service();
    svc.set_rate_limit(Some(RpcRateLimit::new(5, 4).unwrap()));
    // WS client "alice": 5 reads fit, the 6th is rate limited.
    for id in 1..=5 {
        let resp = parse(&svc.handle_ws_str("alice", &req(id, "getSlot", "[]")));
        assert!(resp.get("result").is_some(), "{id}");
    }
    let resp = parse(&svc.handle_ws_str("alice", &req(6, "getSlot", "[]")));
    assert_eq!(error_code(&resp), ERR_SERVER);
    assert_eq!(error_reason(&resp), Some("rate_limited"));
    // A different client has its own budget.
    let resp = parse(&svc.handle_ws_str("bob", &req(7, "getSlot", "[]")));
    assert!(resp.get("result").is_some());
    // Disconnect does not reset the budget (reconnect evasion).
    svc.disconnect_client("alice");
    let resp = parse(&svc.handle_ws_str("alice", &req(8, "getSlot", "[]")));
    assert_eq!(error_reason(&resp), Some("rate_limited"));
    // Coordinator advancing the window restores service.
    svc.advance_rate_window();
    assert_eq!(svc.rate_tracked_clients(), 0);
    let resp = parse(&svc.handle_ws_str("alice", &req(9, "getSlot", "[]")));
    assert!(resp.get("result").is_some());
    assert!(svc.metrics().rate_limited >= 2);
}

#[test]
fn rate_limit_cost_weights_and_tracked_client_cap() {
    let mut svc = authed_service();
    // Window of 4: one send (cost 4) exhausts it; reads then deny.
    svc.set_rate_limit(Some(RpcRateLimit::new(4, 2).unwrap()));
    let encoded = base64_encode(&wire_tx(6));
    let send = req(
        1,
        "sendTransaction",
        &format!(r#"["{encoded}",{{"encoding":"base64"}}]"#),
    );
    let resp = parse(&svc.handle_str_authenticated(Some(SENDER_TOKEN), &send));
    assert!(resp.get("result").is_some());
    let resp = parse(&svc.handle_str_authenticated(Some(SENDER_TOKEN), &req(2, "getSlot", "[]")));
    assert_eq!(error_reason(&resp), Some("rate_limited"));
    // Unauthenticated probing charges the anonymous bucket, not the
    // sender's: after advancing, sender works again even though
    // anonymous traffic filled its own bucket meanwhile.
    for id in 3..=6 {
        let resp = parse(&svc.handle_str(&req(id, "getSlot", "[]")));
        assert_eq!(error_reason(&resp), Some("unauthorized"), "{id}");
    }
    // Tracked-client cap: anonymous + sender = 2 = cap, so a third
    // identity is denied (fail closed) instead of growing the map.
    let resp = parse(&svc.handle_str_authenticated(Some(READER_TOKEN), &req(7, "getSlot", "[]")));
    assert_eq!(error_reason(&resp), Some("rate_limited"));
    svc.advance_rate_window();
    let resp = parse(&svc.handle_str_authenticated(Some(SENDER_TOKEN), &req(8, "getSlot", "[]")));
    assert!(resp.get("result").is_some());
}

// --- snapshot no-fake-data gates -------------------------------------------

#[test]
fn unpopulated_snapshot_refuses_chain_data() {
    let mut svc = RpcService::new(ChainSnapshot::default(), RpcConfig::default()).unwrap();
    for method in ["getSlot", "getBlockHeight", "getLatestBlockhash"] {
        let resp = parse(&svc.handle_str(&req(1, method, "[]")));
        assert_eq!(error_code(&resp), ERR_SERVER, "{method}");
        assert!(resp.get("result").is_none(), "{method} fabricated a result");
    }
    // Default version is not invented either.
    let resp = parse(&svc.handle_str(&req(2, "getVersion", "[]")));
    assert_eq!(error_code(&resp), ERR_SERVER);
    // Send/simulate refuse placeholder chain state; nothing queues.
    let encoded = base64_encode(&wire_tx(7));
    for method in ["sendTransaction", "simulateTransaction"] {
        let payload = req(
            3,
            method,
            &format!(r#"["{encoded}",{{"encoding":"base64"}}]"#),
        );
        let resp = parse(&svc.handle_str(&payload));
        assert_eq!(error_code(&resp), ERR_SERVER, "{method}");
    }
    assert_eq!(svc.sink().queued_len(), 0);
    // Deterministic rent formula needs no chain data and still works.
    let resp = parse(&svc.handle_str(&req(4, "getMinimumBalanceForRentExemption", "[0]")));
    assert_eq!(
        resp.get("result").and_then(JsonValue::as_u64),
        Some(890_880)
    );
}

#[test]
fn inconsistent_snapshot_is_refused_not_clamped() {
    for mutate in [
        (|s: &mut ChainSnapshot| s.finalized_slot = 101) as fn(&mut ChainSnapshot),
        |s: &mut ChainSnapshot| s.confirmed_block_height = 91,
        |s: &mut ChainSnapshot| s.block_height = 101,
        // Expired blockhash presented as latest.
        |s: &mut ChainSnapshot| s.last_valid_block_height = 89,
        // Validity window beyond the protocol 150 blocks.
        |s: &mut ChainSnapshot| s.last_valid_block_height = 241,
    ] {
        let mut snap = snapshot();
        mutate(&mut snap);
        assert!(snap.validate().is_err());
        assert!(!snap.is_populated());
        let mut svc = RpcService::new(snap, RpcConfig::default()).unwrap();
        for method in ["getSlot", "getLatestBlockhash"] {
            let resp = parse(&svc.handle_str(&req(1, method, "[]")));
            assert_eq!(error_code(&resp), ERR_SERVER, "{method}");
            assert!(resp.get("result").is_none(), "{method}");
        }
        // Healthy flag over inconsistent state is not "ok".
        let resp = parse(&svc.handle_str(&req(2, "getHealth", "[]")));
        assert_eq!(error_code(&resp), ERR_NODE_UNHEALTHY);
    }
    // Boundary values are consistent: lastValid == height + 150.
    assert!(snapshot().validate().is_ok());
    assert!(snapshot().is_populated());
}

// --- placeholder signatures / blockhash ------------------------------------

#[test]
fn wire_tx_rejects_zero_and_duplicate_signatures_and_zero_blockhash() {
    assert!(validate_wire_tx(&wire_tx(1)).is_ok());

    let mut zero_sig = wire_tx(1);
    zero_sig[1..65].fill(0);
    assert_eq!(validate_wire_tx(&zero_sig), Err(TxWireError::ZeroSignature));

    let mut zero_bh = wire_tx(1);
    // Blockhash sits after sig(64) + header(3) + keycount(1) + keys(64).
    zero_bh[1 + 64 + 3 + 1 + 64..1 + 64 + 3 + 1 + 64 + 32].fill(0);
    assert_eq!(validate_wire_tx(&zero_bh), Err(TxWireError::ZeroBlockhash));

    // Two required signers, identical signature bytes.
    let mut dup = vec![2u8];
    dup.extend_from_slice(&[9u8; 64]);
    dup.extend_from_slice(&[9u8; 64]);
    dup.extend_from_slice(&[2, 0, 1]);
    dup.push(3);
    dup.extend_from_slice(&[2u8; 32]);
    dup.extend_from_slice(&[3u8; 32]);
    dup.extend_from_slice(&[4u8; 32]);
    dup.extend_from_slice(&[7u8; 32]);
    dup.extend_from_slice(&[1, 2, 1, 0, 0]);
    assert_eq!(validate_wire_tx(&dup), Err(TxWireError::DuplicateSignature));

    // Distinct second signature is structurally fine.
    let mut ok = dup.clone();
    ok[65] = 8;
    assert!(validate_wire_tx(&ok).is_ok());

    // Through sendTransaction: unsigned tx queues nothing.
    let mut svc = service();
    let encoded = base64_encode(&zero_sig);
    let resp = parse(&svc.handle_str(&req(
        1,
        "sendTransaction",
        &format!(r#"["{encoded}",{{"encoding":"base64"}}]"#),
    )));
    assert_eq!(error_code(&resp), ERR_INVALID_PARAMS);
    assert_eq!(svc.sink().queued_len(), 0);
}

// --- subscription / notification bounds ------------------------------------

#[test]
fn zero_signature_subscription_rejected() {
    let mut svc = service();
    let zero = base58_encode(&[0u8; 64]);
    let resp = parse(&svc.handle_ws_str(
        "alice",
        &req(1, "signatureSubscribe", &format!(r#"["{zero}"]"#)),
    ));
    assert_eq!(error_code(&resp), ERR_INVALID_PARAMS);
    assert_eq!(svc.subscription_count(), 0);
    // Invalid client ids (control/space) are refused on WS.
    for client in ["", "a b", "a\tb"] {
        let resp = parse(&svc.handle_ws_str(client, &req(2, "slotSubscribe", "[]")));
        assert!(resp.get("error").is_some(), "{client:?}");
    }
    assert_eq!(svc.subscription_count(), 0);
}

#[test]
fn notification_shape_and_err_bounds() {
    let mut svc = service();
    let signature = [5u8; 64];
    let resp = parse(&svc.handle_ws_str(
        "alice",
        &req(
            1,
            "signatureSubscribe",
            &format!(r#"["{}"]"#, base58_encode(&signature)),
        ),
    ));
    assert!(resp.get("result").is_some());
    parse(&svc.handle_ws_str("alice", &req(2, "slotSubscribe", "[]")));

    // Inconsistent slot events build nothing.
    assert!(svc.slot_notifications(90, 90, 80).is_empty()); // parent == slot
    assert!(svc.slot_notifications(90, 89, 91).is_empty()); // root > slot
    assert!(svc.slot_notifications(0, 1, 0).is_empty());
    // Routable variant names the owning client.
    let notes = svc.slot_notifications_at(98, 97, 98);
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].0, "alice");

    // Out-of-bounds err: nothing built, subscription NOT consumed.
    let huge = JsonValue::string("x".repeat(5_000));
    assert!(
        svc.signature_notifications_at(&signature, Some(huge), Commitment::Finalized)
            .is_empty()
    );
    assert_eq!(svc.subscriptions_for("alice"), 2);
    // Duplicate keys / invalid number literals in err are refused.
    let dup = JsonValue::Object(vec![
        ("a".to_string(), JsonValue::number_u64(1)),
        ("a".to_string(), JsonValue::number_u64(2)),
    ]);
    assert!(
        svc.signature_notifications_at(&signature, Some(dup), Commitment::Finalized)
            .is_empty()
    );
    let bad_num = JsonValue::Number("1e999999".to_string());
    // Syntactically valid literal: allowed shape, still bounded.
    assert_eq!(
        svc.signature_notifications_at(&signature, Some(bad_num), Commitment::Finalized)
            .len(),
        1
    );
    // Terminal notification consumed exactly that subscription.
    assert_eq!(svc.subscriptions_for("alice"), 1);
}

#[test]
fn notifications_require_populated_snapshot_context() {
    let mut svc = RpcService::new(ChainSnapshot::default(), RpcConfig::default()).unwrap();
    let account = [3u8; 32];
    let resp = parse(&svc.handle_ws_str(
        "alice",
        &req(
            1,
            "accountSubscribe",
            &format!(r#"["{}"]"#, base58_encode(&account)),
        ),
    ));
    assert!(resp.get("result").is_some());
    let acct = AccountSnapshot {
        lamports: 1,
        owner: [1u8; 32],
        executable: false,
        rent_epoch: 0,
        data: vec![1],
    };
    // Context slot would be a fabricated 0: build nothing.
    assert!(svc.account_notifications(&account, &acct).is_empty());
    // Once real state is supplied, notifications flow.
    svc.set_snapshot(snapshot());
    assert_eq!(svc.account_notifications(&account, &acct).len(), 1);
}

// --- JSON serializer depth --------------------------------------------------

#[test]
fn json_serializer_handles_caller_built_deep_values() {
    // Far deeper than the parser cap: serialization is iterative.
    let mut value = JsonValue::Null;
    for _ in 0..20_000 {
        value = JsonValue::Array(vec![value]);
    }
    let text = value.to_json_string();
    assert_eq!(text.len(), 20_000 * 2 + 4);
    assert!(text.starts_with("[[["));
    // Avoid recursive drop of the deep value in the test itself.
    std::mem::forget(value);
}
