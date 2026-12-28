#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Integration tests for `src/rpc_service.rs` + `src/tpu_service.rs`
//! (devnet-ready JSON-RPC/WebSocket service model and TPU ingress /
//! leader-forward decision model). Both modules are included by path
//! because `lib.rs` does not declare them yet; they are std-only and
//! self-contained, so no re-export shim is needed. No network, keys,
//! or funds exist in this test: sendTransaction queues only, and the
//! TPU queue hands transactions back to the caller instead of sending.

#[path = "../src/rpc_service.rs"]
mod rpc_service;

#[path = "../src/tpu_service.rs"]
mod tpu_service;

use rpc_service::{
    AccountSnapshot, ChainSnapshot, JsonValue, QueueReceipt, RpcConfig, RpcService,
    SimulationResult, Simulator, SinkError, TxSink, ValidatedTx, base58_encode, base64_encode,
};
use tpu_service::{
    ForwardDecision, HoldReason, IngestOutcome, InvalidReason, LeaderContext, NextLeader,
    RateLimitScope, TpuConfig, TpuQueue,
};

/// Structurally valid legacy transaction: 1 signature (seed-filled),
/// header [1 required, 0 readonly-signed, 1 readonly-unsigned],
/// 2 distinct account keys, blockhash, 1 instruction (program 1,
/// account 0, empty data). Signature bytes are filler.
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

fn result(resp: &JsonValue) -> &JsonValue {
    resp.get("result").expect("expected result, got error")
}

fn error_code(resp: &JsonValue) -> i64 {
    resp.get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_i64)
        .expect("expected error code")
}

fn req(id: u64, method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#)
}

// ---------------------------------------------------------------------------
// JSON codec + envelope handling
// ---------------------------------------------------------------------------

#[test]
fn json_codec_round_trips_and_bounds() {
    let value =
        JsonValue::parse(r#"{"a":[1,"x\né😀",true,null],"b":18446744073709551615}"#).unwrap();
    assert_eq!(value.get("b").and_then(JsonValue::as_u64), Some(u64::MAX));
    let reparsed = JsonValue::parse(&value.to_json_string()).unwrap();
    assert_eq!(value, reparsed);
    // Surrogate pair escape decodes to the same scalar.
    assert_eq!(
        JsonValue::parse(r#""\ud83d\ude00""#).unwrap(),
        JsonValue::string("😀")
    );
    assert!(JsonValue::parse(r#""\ud83d x""#).is_err());
    assert!(JsonValue::parse("{} trailing").is_err());
    assert!(JsonValue::parse("[01]").is_err());
    let deep = "[".repeat(64) + &"]".repeat(64);
    assert!(JsonValue::parse(&deep).is_err(), "depth cap must reject");
}

#[test]
fn envelope_errors_and_batch() {
    let mut svc = service();
    let resp = call(&mut svc, "not json");
    assert_eq!(error_code(&resp), rpc_service::ERR_PARSE);
    assert_eq!(resp.get("id"), Some(&JsonValue::Null));

    let resp = call(&mut svc, r#"{"jsonrpc":"1.0","id":1,"method":"getSlot"}"#);
    assert_eq!(error_code(&resp), rpc_service::ERR_INVALID_REQUEST);

    let resp = call(&mut svc, &req(2, "getNope", "[]"));
    assert_eq!(error_code(&resp), rpc_service::ERR_METHOD_NOT_FOUND);
    assert_eq!(resp.get("id").and_then(JsonValue::as_u64), Some(2));

    // Batch: mixed success/error, order preserved, ids preserved.
    let batch = format!(
        "[{},{},{}]",
        req(10, "getSlot", "[]"),
        req(11, "getNope", "[]"),
        r#"{"jsonrpc":"2.0","id":"abc","method":"getBlockHeight","params":[]}"#
    );
    let resp = call(&mut svc, &batch);
    let items = resp.as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(result(&items[0]).as_u64(), Some(98)); // finalized default
    assert_eq!(error_code(&items[1]), rpc_service::ERR_METHOD_NOT_FOUND);
    assert_eq!(result(&items[2]).as_u64(), Some(88)); // finalized
    assert_eq!(items[2].get("id").and_then(JsonValue::as_str), Some("abc"));

    assert_eq!(
        error_code(&call(&mut svc, "[]")),
        rpc_service::ERR_INVALID_REQUEST
    );
    let oversized = " ".repeat(RpcConfig::default().max_request_bytes + 1);
    assert_eq!(
        error_code(&call(&mut svc, &oversized)),
        rpc_service::ERR_INVALID_REQUEST
    );
}

// ---------------------------------------------------------------------------
// Read methods
// ---------------------------------------------------------------------------

#[test]
fn read_methods_and_context_checks() {
    let mut svc = service();
    assert_eq!(
        result(&call(&mut svc, &req(1, "getHealth", "[]"))).as_str(),
        Some("ok")
    );
    let version = call(&mut svc, &req(2, "getVersion", "[]"));
    assert_eq!(
        result(&version)
            .get("solana-core")
            .and_then(JsonValue::as_str),
        Some("hypercore-test")
    );
    assert_eq!(
        result(&version)
            .get("feature-set")
            .and_then(JsonValue::as_u64),
        Some(123)
    );
    let bh = call(
        &mut svc,
        &req(3, "getLatestBlockhash", r#"[{"commitment":"confirmed"}]"#),
    );
    let value = result(&bh).get("value").unwrap();
    assert_eq!(
        value.get("blockhash").and_then(JsonValue::as_str),
        Some(base58_encode(&[7u8; 32]).as_str())
    );
    assert_eq!(
        value
            .get("lastValidBlockHeight")
            .and_then(JsonValue::as_u64),
        Some(240)
    );
    assert_eq!(
        result(&bh)
            .get("context")
            .and_then(|c| c.get("slot"))
            .and_then(JsonValue::as_u64),
        Some(99) // confirmed context slot
    );

    // minContextSlot ahead of the snapshot is a server error, bad
    // commitment / unknown config fields are invalid params.
    let resp = call(&mut svc, &req(4, "getSlot", r#"[{"minContextSlot":101}]"#));
    assert_eq!(error_code(&resp), rpc_service::ERR_MIN_CONTEXT_SLOT);
    let resp = call(&mut svc, &req(5, "getSlot", r#"[{"commitment":"soon"}]"#));
    assert_eq!(error_code(&resp), rpc_service::ERR_INVALID_PARAMS);
    let resp = call(&mut svc, &req(6, "getSlot", r#"[{"bogus":1}]"#));
    assert_eq!(error_code(&resp), rpc_service::ERR_INVALID_PARAMS);

    // Unhealthy snapshot: getHealth errors with the detail, reads work.
    let mut sick = snapshot();
    sick.healthy = false;
    sick.health_detail = Some("behind by 50 slots".to_string());
    svc.set_snapshot(sick);
    let resp = call(&mut svc, &req(7, "getHealth", "[]"));
    assert_eq!(error_code(&resp), rpc_service::ERR_NODE_UNHEALTHY);
    assert_eq!(
        result(&call(&mut svc, &req(8, "getSlot", "[]"))).as_u64(),
        Some(98) // default finalized
    );
}

// ---------------------------------------------------------------------------
// sendTransaction / simulateTransaction
// ---------------------------------------------------------------------------

#[test]
fn send_transaction_validates_and_queues_only() {
    let mut svc = service();
    let wire = wire_tx(3);
    let encoded = base64_encode(&wire);
    let payload = req(
        1,
        "sendTransaction",
        &format!(r#"["{encoded}",{{"encoding":"base64","skipPreflight":true}}]"#),
    );
    let resp = call(&mut svc, &payload);
    assert_eq!(
        result(&resp).as_str(),
        Some(base58_encode(&[3u8; 64]).as_str()),
        "result is the first signature, base58"
    );
    assert_eq!(svc.sink().queued_len(), 1);
    assert_eq!(svc.metrics().tx_queued, 1);

    // Duplicate while resident is refused; after popping the
    // recent-signature window still refuses re-queue.
    assert_eq!(
        error_code(&call(&mut svc, &payload)),
        rpc_service::ERR_SERVER
    );
    let popped = svc.sink_mut().pop_front().unwrap();
    assert_eq!(popped.wire, wire);
    assert!(popped.skip_preflight);
    assert_eq!(
        error_code(&call(&mut svc, &payload)),
        rpc_service::ERR_SERVER
    );

    // Default encoding is base58.
    let b58 = base58_encode(&wire_tx(4));
    let resp = call(
        &mut svc,
        &req(2, "sendTransaction", &format!(r#"["{b58}"]"#)),
    );
    assert!(resp.get("result").is_some(), "base58 default: {resp:?}");

    // Garbage encoding, structurally invalid tx, oversized tx, and
    // bad config are all invalid params; nothing extra is queued.
    let before = svc.sink().queued_len();
    for params in [
        r#"["!!!not-base58!!!"]"#.to_string(),
        format!(
            r#"["{}",{{"encoding":"base64"}}]"#,
            base64_encode(&[1, 2, 3])
        ),
        format!(
            r#"["{}",{{"encoding":"base64"}}]"#,
            base64_encode(&vec![9u8; 1_233])
        ),
        format!(r#"["{encoded}",{{"encoding":"hex"}}]"#),
        format!(r#"["{encoded}",{{"encoding":"base64","maxRetries":-1}}]"#),
    ] {
        let resp = call(&mut svc, &req(3, "sendTransaction", &params));
        assert_eq!(
            error_code(&resp),
            rpc_service::ERR_INVALID_PARAMS,
            "params {params}"
        );
    }
    assert_eq!(svc.sink().queued_len(), before);
}

#[test]
fn send_transaction_queue_full_is_server_error() {
    let config = RpcConfig {
        tx_queue_capacity: 1,
        ..RpcConfig::default()
    };
    let mut svc = RpcService::new(snapshot(), config).unwrap();
    for seed in [1u8, 2] {
        let encoded = base64_encode(&wire_tx(seed));
        let resp = call(
            &mut svc,
            &req(
                seed as u64,
                "sendTransaction",
                &format!(r#"["{encoded}",{{"encoding":"base64"}}]"#),
            ),
        );
        if seed == 1 {
            assert!(resp.get("result").is_some());
        } else {
            assert_eq!(error_code(&resp), rpc_service::ERR_SERVER);
        }
    }
}

struct OkSimulator;
impl Simulator for OkSimulator {
    fn simulate(&mut self, _tx: &ValidatedTx, _snap: &ChainSnapshot) -> SimulationResult {
        SimulationResult {
            err: None,
            logs: vec!["Program log: ok".to_string()],
            units_consumed: 42,
            return_data: None,
        }
    }
}

#[test]
fn simulate_transaction_shape_and_honest_default() {
    let encoded = base64_encode(&wire_tx(5));
    let params = format!(r#"["{encoded}",{{"encoding":"base64"}}]"#);

    // Default: shape is Solana's, verdict honestly unavailable.
    let mut svc = service();
    let resp = call(&mut svc, &req(1, "simulateTransaction", &params));
    let value = result(&resp).get("value").unwrap().clone();
    assert!(
        value
            .get("err")
            .and_then(|e| e.get("SimulationUnavailable"))
            .is_some(),
        "default simulator must not fabricate success: {value:?}"
    );
    assert_eq!(
        value.get("unitsConsumed").and_then(JsonValue::as_u64),
        Some(0)
    );
    assert_eq!(value.get("accounts"), Some(&JsonValue::Null));
    assert_eq!(svc.sink().queued_len(), 0, "simulation never queues");

    // Wired executor: its verdict flows through verbatim.
    let mut svc = RpcService::with_sink(
        snapshot(),
        RpcConfig::default(),
        rpc_service::BoundedTxQueue::new(8).unwrap(),
        OkSimulator,
    );
    let raw = svc.handle_str(&req(2, "simulateTransaction", &params));
    let resp = JsonValue::parse(&raw).unwrap();
    let value = result(&resp).get("value").unwrap();
    assert_eq!(value.get("err"), Some(&JsonValue::Null));
    assert_eq!(
        value.get("unitsConsumed").and_then(JsonValue::as_u64),
        Some(42)
    );

    // Unsupported model features are refused, not silently ignored.
    let mut svc = service();
    for extra in [
        r#""replaceRecentBlockhash":true"#,
        r#""accounts":{"addresses":[]}"#,
    ] {
        let params = format!(r#"["{encoded}",{{"encoding":"base64",{extra}}}]"#);
        let resp = call(&mut svc, &req(3, "simulateTransaction", &params));
        assert_eq!(error_code(&resp), rpc_service::ERR_INVALID_PARAMS);
    }
}

// ---------------------------------------------------------------------------
// Subscriptions
// ---------------------------------------------------------------------------

fn ws(svc: &mut RpcService, client: &str, payload: &str) -> JsonValue {
    JsonValue::parse(&svc.handle_ws_str(client, payload)).unwrap()
}

#[test]
fn subscriptions_lifecycle_and_notifications() {
    let mut svc = service();
    // Subscribe methods are refused on the HTTP-style transport.
    let resp = call(&mut svc, &req(1, "slotSubscribe", "[]"));
    assert_eq!(error_code(&resp), rpc_service::ERR_METHOD_NOT_FOUND);

    let slot_id = result(&ws(&mut svc, "alice", &req(1, "slotSubscribe", "[]")))
        .as_u64()
        .unwrap();
    // Idempotent re-subscribe returns the same id.
    let again = result(&ws(&mut svc, "alice", &req(2, "slotSubscribe", "[]")))
        .as_u64()
        .unwrap();
    assert_eq!(slot_id, again);
    assert_eq!(svc.subscription_count(), 1);

    let account = [9u8; 32];
    let account_id = result(&ws(
        &mut svc,
        "alice",
        &req(
            3,
            "accountSubscribe",
            &format!(
                r#"["{}",{{"commitment":"confirmed","encoding":"base64"}}]"#,
                base58_encode(&account)
            ),
        ),
    ))
    .as_u64()
    .unwrap();
    let signature = [3u8; 64];
    let sig_id = result(&ws(
        &mut svc,
        "bob",
        &req(
            4,
            "signatureSubscribe",
            &format!(r#"["{}"]"#, base58_encode(&signature)),
        ),
    ))
    .as_u64()
    .unwrap();
    assert!(slot_id < account_id && account_id < sig_id, "ids monotonic");

    // Notifications go only to matching subscriptions.
    let notes = svc.slot_notifications(90, 89, 90);
    assert_eq!(notes.len(), 1);
    let note = JsonValue::parse(&notes[0]).unwrap();
    assert_eq!(
        note.get("method").and_then(JsonValue::as_str),
        Some("slotNotification")
    );
    assert_eq!(
        note.get("params")
            .and_then(|p| p.get("subscription"))
            .and_then(JsonValue::as_u64),
        Some(slot_id)
    );
    assert_eq!(
        note.get("params")
            .and_then(|p| p.get("result"))
            .and_then(|r| r.get("slot"))
            .and_then(JsonValue::as_u64),
        Some(90)
    );

    let acct_snap = AccountSnapshot {
        lamports: 5_000,
        owner: [1u8; 32],
        executable: false,
        rent_epoch: 0,
        data: vec![1, 2, 3],
    };
    assert_eq!(svc.account_notifications(&[8u8; 32], &acct_snap).len(), 0);
    let notes = svc.account_notifications(&account, &acct_snap);
    assert_eq!(notes.len(), 1);
    let note = JsonValue::parse(&notes[0]).unwrap();
    let value = note
        .get("params")
        .and_then(|p| p.get("result"))
        .and_then(|r| r.get("value"))
        .unwrap()
        .clone();
    assert_eq!(
        value.get("lamports").and_then(JsonValue::as_u64),
        Some(5_000)
    );
    assert_eq!(value.get("space").and_then(JsonValue::as_u64), Some(3));

    let notes = svc.signature_notifications(&signature, None);
    assert_eq!(notes.len(), 1);

    // Foreign unsubscribe is a plain false and removes nothing.
    let resp = ws(
        &mut svc,
        "bob",
        &req(5, "slotUnsubscribe", &format!("[{slot_id}]")),
    );
    assert_eq!(result(&resp), &JsonValue::Bool(false));
    // Signature subscription was removed by its terminal
    // notification: slot + account remain.
    assert_eq!(svc.subscription_count(), 2);
    let resp = ws(
        &mut svc,
        "alice",
        &req(6, "slotUnsubscribe", &format!("[{slot_id}]")),
    );
    assert_eq!(result(&resp), &JsonValue::Bool(true));
    assert_eq!(svc.slot_notifications(102, 101, 91).len(), 0);

    // Disconnect removes only that client's subscriptions.
    assert_eq!(svc.disconnect_client("alice"), 1);
    assert_eq!(svc.subscription_count(), 0);
    assert_eq!(svc.subscriptions_for("bob"), 0);
}

#[test]
fn subscription_bounds_and_validation() {
    let config = RpcConfig {
        max_subscriptions: 3,
        max_subscriptions_per_client: 2,
        ..RpcConfig::default()
    };
    let mut svc = RpcService::new(snapshot(), config).unwrap();
    for seed in [1u8, 2] {
        let resp = ws(
            &mut svc,
            "alice",
            &req(
                seed as u64,
                "accountSubscribe",
                &format!(r#"["{}"]"#, base58_encode(&[seed; 32])),
            ),
        );
        assert!(resp.get("result").is_some(), "{resp:?}");
    }
    // Per-client bound.
    let resp = ws(&mut svc, "alice", &req(3, "slotSubscribe", "[]"));
    assert_eq!(error_code(&resp), rpc_service::ERR_SERVER);
    // Global bound.
    assert!(
        ws(&mut svc, "bob", &req(4, "slotSubscribe", "[]"))
            .get("result")
            .is_some()
    );
    let resp = ws(&mut svc, "carol", &req(5, "slotSubscribe", "[]"));
    assert_eq!(error_code(&resp), rpc_service::ERR_SERVER);

    // Invalid keys / encodings / batches on WS.
    let resp = ws(
        &mut svc,
        "dave",
        &req(6, "accountSubscribe", r#"["not!base58"]"#),
    );
    assert_eq!(error_code(&resp), rpc_service::ERR_INVALID_PARAMS);
    let resp = ws(
        &mut svc,
        "dave",
        &req(
            7,
            "accountSubscribe",
            &format!(
                r#"["{}",{{"encoding":"jsonParsed"}}]"#,
                base58_encode(&[1u8; 32])
            ),
        ),
    );
    assert_eq!(error_code(&resp), rpc_service::ERR_INVALID_PARAMS);
    let resp = JsonValue::parse(&svc.handle_ws_str("dave", "[]")).unwrap();
    assert_eq!(error_code(&resp), rpc_service::ERR_INVALID_REQUEST);
}

#[test]
fn rpc_config_validation() {
    assert!(
        RpcService::new(
            snapshot(),
            RpcConfig {
                max_batch: 0,
                ..RpcConfig::default()
            }
        )
        .is_err()
    );
    assert!(
        RpcService::new(
            snapshot(),
            RpcConfig {
                max_subscriptions_per_client: 10,
                max_subscriptions: 5,
                ..RpcConfig::default()
            }
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// TPU ingress queue
// ---------------------------------------------------------------------------

fn tpu_config() -> TpuConfig {
    TpuConfig {
        queue_capacity: 4,
        dedup_capacity: 8,
        max_sources: 2,
        global_burst: 100,
        global_rate_per_sec: 100,
        source_burst: 100,
        source_rate_per_sec: 100,
        max_forward_slots_ahead: 2,
        max_drain_batch: 2,
        max_priority: 1_000_000,
        max_queued_per_source: 4,
    }
}

#[test]
fn tpu_admission_dedup_and_priority_drain() {
    let mut queue = TpuQueue::new(tpu_config()).unwrap();
    assert!(matches!(
        queue.ingest("rpc", &wire_tx(1), 10, None, 0),
        IngestOutcome::Accepted { seq: 1, .. }
    ));
    assert_eq!(
        queue.ingest("rpc", &wire_tx(1), 10, None, 0),
        IngestOutcome::Duplicate
    );
    queue.ingest("rpc", &wire_tx(2), 50, None, 0);
    queue.ingest("rpc", &wire_tx(3), 50, None, 0);
    // Highest priority first, FIFO within equal priority.
    let drained = queue.drain_batch(10);
    assert_eq!(drained.len(), 2, "batch cap applies");
    assert_eq!(drained[0].signature, [2u8; 64]);
    assert_eq!(drained[1].signature, [3u8; 64]);
    // Dedup survives draining.
    assert_eq!(
        queue.ingest("rpc", &wire_tx(2), 1, None, 0),
        IngestOutcome::Duplicate
    );
    let m = queue.metrics();
    assert_eq!(
        m.attempts,
        m.accepted + m.duplicates + m.rate_limited + m.queue_full + m.invalid
    );
}

#[test]
fn tpu_invalid_input_consumes_no_rate_budget() {
    let config = TpuConfig {
        source_burst: 1,
        source_rate_per_sec: 1, // 1 token/sec
        ..tpu_config()
    };
    let mut queue = TpuQueue::new(config).unwrap();
    assert!(matches!(
        queue.ingest("a", &[1, 2, 3], 0, None, 0),
        IngestOutcome::Invalid(InvalidReason::Wire(_))
    ));
    assert!(matches!(
        queue.ingest("", &wire_tx(1), 0, None, 0),
        IngestOutcome::Invalid(InvalidReason::BadSourceId)
    ));
    // The single burst token is still there for a valid transaction.
    assert!(matches!(
        queue.ingest("a", &wire_tx(1), 0, None, 0),
        IngestOutcome::Accepted { .. }
    ));
    // Next distinct tx from same source is rate limited, with retry.
    match queue.ingest("a", &wire_tx(2), 0, None, 0) {
        IngestOutcome::RateLimited {
            scope,
            retry_after_ms,
        } => {
            assert_eq!(scope, RateLimitScope::Source);
            assert_eq!(retry_after_ms, Some(1_000));
        }
        other => panic!("expected rate limited, got {other:?}"),
    }
    // A different source has its own bucket.
    assert!(matches!(
        queue.ingest("b", &wire_tx(2), 0, None, 0),
        IngestOutcome::Accepted { .. }
    ));
    // After 1s of logical time the first source refills.
    assert!(matches!(
        queue.ingest("a", &wire_tx(3), 0, None, 1_000),
        IngestOutcome::Accepted { .. }
    ));
    // Backwards clock steps never refill.
    assert!(matches!(
        queue.ingest("a", &wire_tx(4), 0, None, 0),
        IngestOutcome::RateLimited { .. }
    ));
}

#[test]
fn tpu_global_limit_queue_full_and_source_eviction() {
    let config = TpuConfig {
        global_burst: 1,
        global_rate_per_sec: 0, // never refills
        ..tpu_config()
    };
    let mut queue = TpuQueue::new(config).unwrap();
    assert!(matches!(
        queue.ingest("a", &wire_tx(1), 0, None, 0),
        IngestOutcome::Accepted { .. }
    ));
    match queue.ingest("b", &wire_tx(2), 0, None, 60_000) {
        IngestOutcome::RateLimited {
            scope,
            retry_after_ms,
        } => {
            assert_eq!(scope, RateLimitScope::Global);
            assert_eq!(retry_after_ms, None);
        }
        other => panic!("expected global rate limit, got {other:?}"),
    }

    // Queue-full is reported before rate limits and burns no tokens.
    let config = TpuConfig {
        queue_capacity: 1,
        dedup_capacity: 4,
        ..tpu_config()
    };
    let mut queue = TpuQueue::new(config).unwrap();
    queue.ingest("a", &wire_tx(1), 0, None, 0);
    assert_eq!(
        queue.ingest("a", &wire_tx(2), 0, None, 0),
        IngestOutcome::QueueFull
    );

    // Source table bounded; active sources are never evicted to
    // admit a new one, idle sources expire.
    let mut queue = TpuQueue::new(tpu_config()).unwrap(); // max_sources = 2
    queue.ingest("a", &wire_tx(1), 0, None, 0);
    queue.ingest("b", &wire_tx(2), 0, None, 1);
    assert!(matches!(
        queue.ingest("c", &wire_tx(3), 0, None, 2),
        IngestOutcome::RateLimited { .. }
    ));
    assert_eq!(queue.tracked_sources(), 2);
    assert_eq!(queue.metrics().sources_evicted, 0);
    assert!(matches!(
        queue.ingest("c", &wire_tx(3), 0, None, 61_002),
        IngestOutcome::Accepted { .. }
    ));
    assert_eq!(queue.metrics().sources_evicted, 1);
}

#[test]
fn tpu_expiry_and_dedup_window() {
    let mut queue = TpuQueue::new(tpu_config()).unwrap();
    queue.ingest("a", &wire_tx(1), 0, Some(90), 0);
    queue.ingest("a", &wire_tx(2), 0, Some(200), 0);
    queue.ingest("a", &wire_tx(3), 0, None, 0);
    let expired = queue.expire(91);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].signature, [1u8; 64]);
    assert_eq!(queue.len(), 2);
    // Expired signature cannot re-enter as new.
    assert_eq!(
        queue.ingest("a", &wire_tx(1), 0, Some(300), 0),
        IngestOutcome::Duplicate
    );
    assert!(queue.seen_signature(&[1u8; 64]));
}

#[test]
fn tpu_config_validation() {
    assert!(
        TpuQueue::new(TpuConfig {
            queue_capacity: 0,
            ..tpu_config()
        })
        .is_err()
    );
    assert!(
        TpuQueue::new(TpuConfig {
            queue_capacity: 10,
            dedup_capacity: 5,
            ..tpu_config()
        })
        .is_err()
    );
    assert!(
        TpuQueue::new(TpuConfig {
            source_burst: 0,
            ..tpu_config()
        })
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// Leader-forward decisions
// ---------------------------------------------------------------------------

fn ctx(current_slot: u64) -> LeaderContext {
    LeaderContext {
        current_slot,
        current_block_height: 90,
        my_next_leader_slot: None,
        next_leader: None,
    }
}

fn leader(slot: u64, endpoint: bool) -> Option<NextLeader> {
    Some(NextLeader {
        slot,
        peer_id: [42u8; 32],
        tpu_endpoint_known: endpoint,
    })
}

#[test]
fn leader_forward_decision_table() {
    use tpu_service::decide_forward;
    // Expired beats everything, even our own leader window.
    let mut c = ctx(100);
    c.my_next_leader_slot = Some(100);
    assert!(matches!(
        decide_forward(2, &c, Some(89)),
        ForwardDecision::Drop { .. }
    ));
    // We lead now.
    assert_eq!(
        decide_forward(2, &c, Some(200)),
        ForwardDecision::ExecuteLocally { leader_slot: 100 }
    );
    // Next leader near + endpoint known: forward.
    let mut c = ctx(100);
    c.next_leader = leader(102, true);
    assert_eq!(
        decide_forward(2, &c, None),
        ForwardDecision::Forward {
            peer_id: [42u8; 32],
            leader_slot: 102
        }
    );
    // Too far / endpoint unknown / unknown / stale: hold, with reasons.
    let mut c = ctx(100);
    c.next_leader = leader(103, true);
    assert_eq!(
        decide_forward(2, &c, None),
        ForwardDecision::Hold {
            reason: HoldReason::LeaderTooFar {
                slots_ahead: 3,
                max_slots_ahead: 2
            }
        }
    );
    c.next_leader = leader(101, false);
    assert_eq!(
        decide_forward(2, &c, None),
        ForwardDecision::Hold {
            reason: HoldReason::LeaderEndpointUnknown { leader_slot: 101 }
        }
    );
    assert_eq!(
        decide_forward(2, &ctx(100), None),
        ForwardDecision::Hold {
            reason: HoldReason::NoKnownLeader
        }
    );
    c.next_leader = leader(99, true);
    assert!(matches!(
        decide_forward(2, &c, None),
        ForwardDecision::Hold {
            reason: HoldReason::StaleSchedule { .. }
        }
    ));
    // We lead before the next known leader: wait for our window.
    let mut c = ctx(100);
    c.my_next_leader_slot = Some(101);
    c.next_leader = leader(102, true);
    assert_eq!(
        decide_forward(2, &c, None),
        ForwardDecision::Hold {
            reason: HoldReason::WaitingForLocalLeader { leader_slot: 101 }
        }
    );
}

#[test]
fn drain_for_forward_only_on_forward_decision() {
    let mut queue = TpuQueue::new(tpu_config()).unwrap();
    queue.ingest("a", &wire_tx(1), 0, Some(80), 0); // expired at height 90
    queue.ingest("a", &wire_tx(2), 0, Some(200), 0);
    queue.ingest("a", &wire_tx(3), 0, Some(200), 0);

    // Hold: nothing drained, expiry still evicted and reported.
    let drain = queue.drain_for_forward(&ctx(100), 10);
    assert!(matches!(drain.decision, ForwardDecision::Hold { .. }));
    assert!(drain.txs.is_empty());
    assert_eq!(drain.expired.len(), 1);
    assert_eq!(queue.len(), 2);

    // Forward: batch-capped drain handed to the caller (no send here).
    let mut c = ctx(100);
    c.next_leader = leader(101, true);
    let drain = queue.drain_for_forward(&c, 10);
    assert!(matches!(drain.decision, ForwardDecision::Forward { .. }));
    assert_eq!(drain.txs.len(), 2);
    assert!(queue.is_empty());

    // Empty queue decision is an explicit hold.
    assert_eq!(
        queue.forward_decision(&c),
        ForwardDecision::Hold {
            reason: HoldReason::QueueEmpty
        }
    );
}

// ---------------------------------------------------------------------------
// RPC -> TPU composition (the coordinator wiring, modelled in-test)
// ---------------------------------------------------------------------------

struct TpuSink {
    queue: TpuQueue,
    now_ms: u64,
}

impl TxSink for TpuSink {
    fn enqueue(&mut self, tx: ValidatedTx) -> Result<QueueReceipt, SinkError> {
        match self.queue.ingest("rpc", &tx.wire, 0, None, self.now_ms) {
            IngestOutcome::Accepted { queue_len, .. } => Ok(QueueReceipt {
                position: Some(queue_len - 1),
            }),
            IngestOutcome::Duplicate => Err(SinkError::Duplicate),
            IngestOutcome::QueueFull | IngestOutcome::SourceQueueFull => Err(SinkError::Full),
            IngestOutcome::RateLimited { retry_after_ms, .. } => {
                Err(SinkError::RateLimited { retry_after_ms })
            }
            // Unreachable: RPC already validated the wire shape.
            IngestOutcome::Invalid(_) => Err(SinkError::Full),
        }
    }

    fn queued_len(&self) -> usize {
        self.queue.len()
    }
}

#[test]
fn rpc_send_flows_into_tpu_queue_with_dedup() {
    let sink = TpuSink {
        queue: TpuQueue::new(tpu_config()).unwrap(),
        now_ms: 0,
    };
    let mut svc = RpcService::with_sink(
        snapshot(),
        RpcConfig::default(),
        sink,
        rpc_service::UnavailableSimulator,
    );
    let encoded = base64_encode(&wire_tx(7));
    let payload = req(
        1,
        "sendTransaction",
        &format!(r#"["{encoded}",{{"encoding":"base64"}}]"#),
    );
    let resp = JsonValue::parse(&svc.handle_str(&payload)).unwrap();
    assert!(resp.get("result").is_some());
    assert_eq!(svc.sink().queued_len(), 1);
    // TPU dedup window rejects the replay at the RPC layer too.
    let resp = JsonValue::parse(&svc.handle_str(&payload)).unwrap();
    assert_eq!(error_code(&resp), rpc_service::ERR_SERVER);
    // And the queued tx is forwardable per the decision model.
    let mut c = ctx(100);
    c.next_leader = leader(100, true);
    let drain = svc.sink_mut().queue.drain_for_forward(&c, 10);
    assert!(matches!(drain.decision, ForwardDecision::Forward { .. }));
    assert_eq!(drain.txs.len(), 1);
}
