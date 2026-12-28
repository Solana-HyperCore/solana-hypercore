//! RPC/WS auth, bounds, and rate gaps.
//!
//! - Malformed RPC payloads (unparseable, oversize, invalid
//!   envelope, bad batch shape, invalid WS client id) are charged
//!   to the rate window and an exhausted bucket is refused before
//!   parsing; previously only well-formed envelopes were charged,
//!   so garbage floods bypassed the limit entirely.
//! - JSON object keys count as nodes and duplicate detection is
//!   not quadratic in the number of keys.
//! - A WS label is anonymous or authenticated, never both: an
//!   anonymous session squatting on a label is evicted when the
//!   authenticated principal connects (it previously kept its
//!   unrestricted scopes beside the scoped principal).
//! - WS subscribe churn is op-rate bounded per session, and the
//!   session/subscription indexes stay consistent across every
//!   removal path (unsubscribe, disconnect, TTL expiry, terminal
//!   signature fan-out).
//!
//! Model only: no socket, keys, or funds.

use shc_core::rpc_service::{
    ChainSnapshot, JsonValue, RpcAuthPolicy, RpcConfig, RpcPrincipal, RpcRateLimit, RpcScopes,
    RpcService,
};
use shc_core::ws_service::{
    AccountEncoding, AuthenticatedIdentity, CloseReason, Commitment as WsCommitment,
    MAX_SUBSCRIBE_OPS_PER_SESSION_WINDOW, SUBSCRIBE_RATE_WINDOW_MS, SignatureEvent,
    SignatureEventKind, SubscriptionRequest, WsConfig, WsError, WsScopes, WsService,
};

const ALICE_TOKEN: &str = "alice-token-0123456789abcdef";
const WRONG_TOKEN: &str = "wrong-token-0123456789abcdef";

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

fn req(method: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#)
}

fn reason(raw: &str) -> Option<String> {
    let resp = JsonValue::parse(raw).unwrap();
    resp.get("error")
        .and_then(|e| e.get("data"))
        .and_then(|d| d.get("reason"))
        .and_then(JsonValue::as_str)
        .map(str::to_string)
}

fn rate_limited(raw: &str) -> bool {
    reason(raw).as_deref() == Some("rate_limited")
}

fn limited_service(max_cost: usize) -> RpcService {
    let mut svc = RpcService::new(snapshot(), RpcConfig::default()).unwrap();
    svc.set_rate_limit(Some(RpcRateLimit::new(max_cost, 8).unwrap()));
    svc
}

#[test]
fn malformed_payloads_are_rate_charged_and_exhausted_bucket_refuses_early() {
    let mut svc = limited_service(3);
    for _ in 0..3 {
        let resp = svc.handle_str("{not json");
        assert!(!rate_limited(&resp), "parse error expected: {resp}");
    }
    // The window is now exhausted by garbage alone: even a valid
    // request is refused, and further garbage gets the rate
    // refusal (before parsing) instead of a parse error.
    assert!(rate_limited(&svc.handle_str(&req("getHealth"))));
    assert!(rate_limited(&svc.handle_str("{not json")));
    assert_eq!(svc.rate_tracked_clients(), 1, "one anonymous bucket");
    assert!(svc.metrics().rate_limited >= 2);
    // A fresh window restores service.
    svc.advance_rate_window();
    assert!(!rate_limited(&svc.handle_str(&req("getHealth"))));
}

#[test]
fn invalid_envelopes_in_a_batch_are_charged_per_item() {
    let mut svc = limited_service(2);
    let batch = "[{}, {}, {}, {}]";
    let resp = JsonValue::parse(&svc.handle_str(batch)).unwrap();
    let items = resp.as_array().unwrap();
    assert_eq!(items.len(), 4);
    let reasons: Vec<Option<String>> = items
        .iter()
        .map(|item| {
            item.get("error")
                .and_then(|e| e.get("data"))
                .and_then(|d| d.get("reason"))
                .and_then(JsonValue::as_str)
                .map(str::to_string)
        })
        .collect();
    assert_eq!(reasons[0], None, "first invalid envelope: {items:?}");
    assert_eq!(reasons[1], None, "second invalid envelope: {items:?}");
    assert_eq!(reasons[2].as_deref(), Some("rate_limited"));
    assert_eq!(reasons[3].as_deref(), Some("rate_limited"));
}

#[test]
fn oversize_and_bad_batch_shapes_are_rate_charged() {
    let config = RpcConfig {
        max_request_bytes: 128,
        ..RpcConfig::default()
    };
    let mut svc = RpcService::new(snapshot(), config).unwrap();
    svc.set_rate_limit(Some(RpcRateLimit::new(2, 8).unwrap()));
    let oversize = "x".repeat(200);
    assert!(!rate_limited(&svc.handle_str(&oversize)));
    assert!(!rate_limited(&svc.handle_str("[]"))); // empty batch
    assert!(rate_limited(&svc.handle_str(&req("getHealth"))));
}

#[test]
fn ws_invalid_client_id_charges_anonymous_bucket_not_the_claim() {
    let mut svc = limited_service(1);
    let resp = svc.handle_ws_str("bad id with spaces", &req("getHealth"));
    assert!(!rate_limited(&resp), "invalid client id expected: {resp}");
    // The charge landed in the shared anonymous bucket, so HTTP
    // anonymous traffic is now exhausted too, and no tracked-client
    // slot was burned on the untrusted claim string.
    assert_eq!(svc.rate_tracked_clients(), 1);
    assert!(rate_limited(&svc.handle_str(&req("getHealth"))));
}

#[test]
fn authenticated_malformed_charges_principal_bad_token_charges_anonymous() {
    let mut svc = limited_service(2);
    let mut policy = RpcAuthPolicy::new();
    policy
        .add_token(
            ALICE_TOKEN,
            RpcPrincipal::new("alice", RpcScopes::READ).unwrap(),
        )
        .unwrap();
    svc.set_auth_policy(Some(policy)).unwrap();

    // Bad-token garbage exhausts only the anonymous bucket.
    for _ in 0..2 {
        let resp = svc.handle_str_authenticated(Some(WRONG_TOKEN), "{not json");
        assert!(!rate_limited(&resp), "{resp}");
    }
    assert!(rate_limited(
        &svc.handle_str_authenticated(Some(WRONG_TOKEN), &req("getHealth"))
    ));
    // Alice's own budget is untouched by the probing.
    let resp = svc.handle_str_authenticated(Some(ALICE_TOKEN), &req("getHealth"));
    assert!(!rate_limited(&resp), "{resp}");
    assert!(resp.contains("\"result\""), "{resp}");

    // Alice's own malformed payload charges her bucket (1 left).
    let resp = svc.handle_str_authenticated(Some(ALICE_TOKEN), "{not json");
    assert!(!rate_limited(&resp), "{resp}");
    assert!(rate_limited(
        &svc.handle_str_authenticated(Some(ALICE_TOKEN), &req("getHealth"))
    ));
}

#[test]
fn json_object_keys_count_as_nodes_and_duplicates_still_rejected() {
    // 9,000 keys + 9,000 values + root exceeds the 16,384 node cap
    // only because keys count; the payload is well inside the byte
    // cap, so this is the node bound doing the work.
    let mut payload = String::from("{");
    for i in 0..9_000 {
        if i > 0 {
            payload.push(',');
        }
        payload.push_str(&format!("\"k{i}\":0"));
    }
    payload.push('}');
    assert!(payload.len() < 256 * 1_024);
    assert!(JsonValue::parse(&payload).is_err());

    // A moderately wide object still parses, duplicates do not.
    let mut payload = String::from("{");
    for i in 0..1_000 {
        if i > 0 {
            payload.push(',');
        }
        payload.push_str(&format!("\"k{i}\":{i}"));
    }
    payload.push('}');
    let value = JsonValue::parse(&payload).unwrap();
    assert_eq!(value.as_object().unwrap().len(), 1_000);
    assert!(JsonValue::parse(r#"{"a":1,"a":2}"#).is_err());
}

fn account_request(seed: u8) -> SubscriptionRequest {
    SubscriptionRequest::Account {
        pubkey: [seed; 32],
        commitment: WsCommitment::Processed,
        encoding: AccountEncoding::Base64,
    }
}

#[test]
fn anonymous_squatter_is_evicted_when_principal_claims_label() {
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    // Anonymous session claims "alice" first and, being
    // unrestricted, subscribes to an account.
    let squatter = svc.connect("alice", 0).unwrap();
    svc.subscribe(squatter, account_request(1), 0).unwrap();
    assert_eq!(svc.subscription_count(), 1);

    // The scoped principal connects: the squatter (and its
    // subscription) must not survive beside her.
    let alice = svc
        .connect_authenticated(AuthenticatedIdentity::new("alice", WsScopes::SLOT), 1_000)
        .unwrap();
    assert!(svc.session_info(squatter).is_none());
    assert_eq!(svc.subscription_count(), 0);
    assert_eq!(svc.session_count(), 1);
    // Her scopes are the only ones on the label now.
    assert_eq!(
        svc.subscribe(alice, account_request(1), 1_000),
        Err(WsError::ScopeDenied {
            method: shc_core::ws_service::SubscriptionMethod::Account
        })
    );
    svc.subscribe(alice, SubscriptionRequest::Slot, 1_000)
        .unwrap();
    // And anonymous re-claim while she is live stays refused.
    assert_eq!(
        svc.connect("alice", 2_000),
        Err(WsError::AuthenticationRequired)
    );
    // Once she disconnects the label is free again.
    svc.disconnect(alice, CloseReason::ClientDisconnect)
        .unwrap();
    svc.connect("alice", 3_000).unwrap();
}

#[test]
fn subscribe_op_rate_window_bounds_churn_and_rolls_over() {
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    let session = svc.connect("churner", 0).unwrap();
    // Idempotent re-subscribes count as ops: dedup churn is the
    // cheapest flood and must be bounded too.
    let id = svc
        .subscribe(session, SubscriptionRequest::Slot, 0)
        .unwrap();
    for _ in 1..MAX_SUBSCRIBE_OPS_PER_SESSION_WINDOW {
        assert_eq!(
            svc.subscribe(session, SubscriptionRequest::Slot, 0)
                .unwrap(),
            id
        );
    }
    assert_eq!(
        svc.subscribe(session, SubscriptionRequest::Slot, 0),
        Err(WsError::RateLimited {
            retry_after_ms: SUBSCRIBE_RATE_WINDOW_MS
        })
    );
    assert_eq!(svc.metrics().subscribe_rate_limited, 1);
    // Still refused inside the window, allowed after it rolls.
    assert!(matches!(
        svc.subscribe(
            session,
            SubscriptionRequest::Slot,
            SUBSCRIBE_RATE_WINDOW_MS - 1
        ),
        Err(WsError::RateLimited { .. })
    ));
    assert_eq!(
        svc.subscribe(session, SubscriptionRequest::Slot, SUBSCRIBE_RATE_WINDOW_MS)
            .unwrap(),
        id
    );
    // Another session has its own window.
    let other = svc.connect("other", SUBSCRIBE_RATE_WINDOW_MS).unwrap();
    svc.subscribe(other, SubscriptionRequest::Slot, SUBSCRIBE_RATE_WINDOW_MS)
        .unwrap();
}

#[test]
fn subscription_indexes_consistent_across_removal_paths() {
    let config = WsConfig {
        signature_ttl_ms: Some(10_000),
        idle_timeout_ms: None,
        ..WsConfig::default()
    };
    let mut svc = WsService::new(config).unwrap();
    let a = svc.connect("a", 0).unwrap();
    let b = svc.connect("b", 0).unwrap();

    // Same request on two sessions: distinct ids, dedup per session.
    let a_sub = svc.subscribe(a, account_request(7), 0).unwrap();
    let b_sub = svc.subscribe(b, account_request(7), 0).unwrap();
    assert_ne!(a_sub, b_sub);
    assert_eq!(svc.subscribe(a, account_request(7), 0).unwrap(), a_sub);
    assert_eq!(svc.session_info(a).unwrap().subscription_count, 1);

    // Unsubscribe frees the dedup slot: re-subscribe is a new id.
    assert!(svc.unsubscribe(a, a_sub));
    let a_sub2 = svc.subscribe(a, account_request(7), 0).unwrap();
    assert_ne!(a_sub2, a_sub);
    assert_eq!(svc.subscription_count(), 2);

    // Terminal signature fan-out removes and frees the slot.
    let sig = SubscriptionRequest::Signature {
        signature: [9u8; 64],
        commitment: WsCommitment::Confirmed,
        enable_received_notification: false,
    };
    let sig_sub = svc.subscribe(a, sig.clone(), 0).unwrap();
    let report = svc
        .publish_signature(
            &SignatureEvent {
                signature: [9u8; 64],
                slot: 10,
                commitment: WsCommitment::Confirmed,
                kind: SignatureEventKind::Landed { err: None },
            },
            1_000,
        )
        .unwrap();
    assert_eq!(report.terminated_subscriptions, 1);
    assert!(svc.subscription(sig_sub).is_none());
    let sig_sub2 = svc.subscribe(a, sig, 1_000).unwrap();
    assert_ne!(sig_sub2, sig_sub);

    // TTL expiry removes it again.
    let report = svc.expire(11_000).unwrap();
    assert_eq!(report.expired_signature_subscriptions, vec![sig_sub2]);
    assert_eq!(svc.session_info(a).unwrap().subscription_count, 1);

    // Disconnect tears down only that session's subscriptions.
    svc.disconnect(a, CloseReason::ClientDisconnect).unwrap();
    assert_eq!(svc.subscription_count(), 1);
    assert_eq!(svc.subscriptions_for_session(a).len(), 0);
    assert_eq!(svc.subscriptions_for_session(b).len(), 1);
    assert_eq!(svc.subscribe(b, account_request(7), 11_000).unwrap(), b_sub);
}

#[test]
fn per_client_session_cap_frees_on_disconnect() {
    let config = WsConfig {
        max_sessions_per_client: 2,
        ..WsConfig::default()
    };
    let mut svc = WsService::new(config).unwrap();
    let first = svc.connect("cap", 0).unwrap();
    svc.connect("cap", 0).unwrap();
    assert_eq!(svc.connect("cap", 0), Err(WsError::SessionLimitReached));
    svc.disconnect(first, CloseReason::ClientDisconnect)
        .unwrap();
    svc.connect("cap", 0).unwrap();
    // A different label was never affected.
    svc.connect("elsewhere", 0).unwrap();
}
