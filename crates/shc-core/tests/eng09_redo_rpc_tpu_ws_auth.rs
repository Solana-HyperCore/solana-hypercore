//! RPC / TPU / WebSocket auth, scopes, and
//! no-fake-data parity.
//!
//! Covers the gaps found re-auditing the three service models
//! against each other and against the canonical sanitizer
//! (`wire::sanitize_message`): RPC token/principal revocation and
//! policy-change subscription clearing, simulation units ceiling,
//! RPC+TPU wire-validator parity (64 account-lock cap, program
//! must be a static key, duplicate lookup table, zero/duplicate
//! signatures, zero blockhash), TPU source-id charset, WS
//! anonymous label claiming, zero-signature placeholder, slot-0
//! parent shape, and auth-expired sessions receiving fan-out.
//! Models only: no socket, credential verification, ledger, keys,
//! or funds exist here.

use shc_core::rpc_service::{
    BoundedTxQueue, ChainSnapshot, JsonValue, RpcAuthPolicy, RpcConfig, RpcPrincipal, RpcScopes,
    RpcService, SimulationResult, Simulator, ValidatedTx, validate_wire_tx as rpc_validate_wire_tx,
};
use shc_core::tpu_service::{
    IngestOutcome, InvalidReason, TpuConfig, TpuQueue, TxWireError as TpuWireError,
    validate_wire_tx as tpu_validate_wire_tx,
};
use shc_core::ws_service::{
    AccountEncoding, AuthenticatedIdentity, CloseReason, Commitment as WsCommitment,
    SignatureEvent, SignatureEventKind, SlotEvent, SubscriptionRequest, WsAuthPolicy, WsConfig,
    WsError, WsScopes, WsService,
};

const ALICE_TOKEN: &str = "alice-token-0123456789ab";
const ALICE_TOKEN_2: &str = "alice-token-rotated-0123";
const READER_TOKEN: &str = "reader-token-0123456789a";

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

fn req(id: u64, method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#)
}

fn parse(raw: &str) -> JsonValue {
    JsonValue::parse(raw).unwrap()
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
            ALICE_TOKEN,
            RpcPrincipal::new("alice", RpcScopes::ALL).unwrap(),
        )
        .unwrap();
    policy
        .add_token(
            ALICE_TOKEN_2,
            RpcPrincipal::new("alice", RpcScopes::ALL).unwrap(),
        )
        .unwrap();
    policy
        .add_token(
            READER_TOKEN,
            RpcPrincipal::new("reader", RpcScopes::READ).unwrap(),
        )
        .unwrap();
    policy
}

fn authed_service() -> RpcService {
    let mut svc = RpcService::new(snapshot(), RpcConfig::default()).unwrap();
    svc.set_auth_policy(Some(policy())).unwrap();
    svc
}

/// Structurally valid legacy tx, distinct per seed.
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

/// V0 tx: 2 static keys, one instruction (program `program_index`,
/// account 0), then the given lookups.
fn v0_tx(lookups: &[([u8; 32], &[u8], &[u8])], program_index: u8) -> Vec<u8> {
    let mut wire = vec![1u8];
    wire.extend_from_slice(&[1u8; 64]);
    wire.push(0x80);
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

// ---------------------------------------------------------------------------
// RPC auth lifecycle: revocation + policy change.
// ---------------------------------------------------------------------------

#[test]
fn rpc_revoke_token_drops_subscriptions_and_last_token_stays_fail_closed() {
    let mut svc = authed_service();
    let resp = parse(&svc.handle_ws_str_authenticated(
        "alice",
        Some(ALICE_TOKEN),
        &req(1, "slotSubscribe", "[]"),
    ));
    assert!(resp.get("result").and_then(JsonValue::as_u64).is_some());
    assert_eq!(svc.subscription_count(), 1);

    // Unknown / malformed tokens revoke nothing.
    assert!(!svc.revoke_token("no-such-token-0123456789"));
    assert!(!svc.revoke_token("short"));
    assert_eq!(svc.subscription_count(), 1);

    // Revoking the presented token drops alice's subscriptions;
    // the rotated token still authenticates but must re-subscribe.
    assert!(svc.revoke_token(ALICE_TOKEN));
    assert_eq!(svc.subscription_count(), 0);
    let resp = parse(&svc.handle_str_authenticated(Some(ALICE_TOKEN), &req(2, "getSlot", "[]")));
    assert_eq!(error_reason(&resp), Some("unauthorized"));
    let resp = parse(&svc.handle_str_authenticated(Some(ALICE_TOKEN_2), &req(3, "getSlot", "[]")));
    assert_eq!(resp.get("result").and_then(JsonValue::as_u64), Some(98));

    // Revoking every remaining token leaves the policy installed
    // and fail-closed: the service must not reopen as public.
    assert!(svc.revoke_token(ALICE_TOKEN_2));
    assert!(svc.revoke_token(READER_TOKEN));
    assert!(svc.auth_required());
    let resp = parse(&svc.handle_str(&req(4, "getSlot", "[]")));
    assert_eq!(error_reason(&resp), Some("unauthorized"));
    let resp = parse(&svc.handle_str_authenticated(Some(READER_TOKEN), &req(5, "getSlot", "[]")));
    assert_eq!(error_reason(&resp), Some("unauthorized"));
}

#[test]
fn rpc_revoke_principal_and_policy_change_clear_subscriptions() {
    let mut svc = authed_service();
    svc.handle_ws_str_authenticated("alice", Some(ALICE_TOKEN), &req(1, "slotSubscribe", "[]"));
    assert_eq!(svc.subscription_count(), 1);
    // Both of alice's tokens go; reader is untouched.
    assert_eq!(svc.revoke_principal("alice"), 2);
    assert_eq!(svc.revoke_principal("alice"), 0);
    assert_eq!(svc.subscription_count(), 0);
    let resp = parse(&svc.handle_str_authenticated(Some(READER_TOKEN), &req(2, "getSlot", "[]")));
    assert!(resp.get("result").is_some());

    // Public subscriptions do not survive installing a policy
    // (they were authorized under no scopes at all)...
    let mut svc = RpcService::new(snapshot(), RpcConfig::default()).unwrap();
    svc.handle_ws_str("alice", &req(1, "slotSubscribe", "[]"));
    assert_eq!(svc.subscription_count(), 1);
    svc.set_auth_policy(Some(policy())).unwrap();
    assert_eq!(svc.subscription_count(), 0);
    assert_eq!(svc.metrics().subscriptions_removed, 1);

    // ...nor does an authenticated subscription survive removing
    // the policy (anonymous callers could then claim the label).
    svc.handle_ws_str_authenticated("alice", Some(ALICE_TOKEN), &req(2, "slotSubscribe", "[]"));
    assert_eq!(svc.subscription_count(), 1);
    svc.set_auth_policy(None).unwrap();
    assert_eq!(svc.subscription_count(), 0);

    // A rejected (empty) policy changes nothing, subscriptions
    // included.
    svc.handle_ws_str("alice", &req(3, "slotSubscribe", "[]"));
    assert!(svc.set_auth_policy(Some(RpcAuthPolicy::new())).is_err());
    assert_eq!(svc.subscription_count(), 1);
}

// ---------------------------------------------------------------------------
// Wire-validator parity: RPC == TPU == canonical sanitizer rules.
// ---------------------------------------------------------------------------

#[test]
fn rpc_and_tpu_wire_validators_agree_on_canonical_rules() {
    let mut zero_sig = wire_tx(9);
    zero_sig[1..65].fill(0);
    let mut zero_blockhash = wire_tx(9);
    let bh = zero_blockhash.len() - 32 - 5;
    zero_blockhash[bh..bh + 32].fill(0);
    // Two required signers carrying identical signature bytes.
    let mut dup_sig = vec![2u8];
    dup_sig.extend_from_slice(&[5u8; 64]);
    dup_sig.extend_from_slice(&[5u8; 64]);
    dup_sig.extend_from_slice(&[2, 0, 1]);
    dup_sig.push(3);
    dup_sig.extend_from_slice(&[1u8; 32]);
    dup_sig.extend_from_slice(&[2u8; 32]);
    dup_sig.extend_from_slice(&[3u8; 32]);
    dup_sig.extend_from_slice(&[7u8; 32]);
    dup_sig.extend_from_slice(&[1, 2, 1, 0, 0]);
    // 65 static keys: over the 64 account-lock ceiling.
    let mut many_keys = vec![1u8];
    many_keys.extend_from_slice(&[1u8; 64]);
    many_keys.extend_from_slice(&[1, 0, 0]);
    many_keys.push(65);
    for i in 0..65u8 {
        let mut key = [0u8; 32];
        key[0] = i;
        key[1] = 9;
        many_keys.extend_from_slice(&key);
    }
    many_keys.extend_from_slice(&[7u8; 32]);
    many_keys.extend_from_slice(&[1, 1, 1, 0, 0]);
    // 2 static + 62 loaded = 64 total (ok); +63 loaded = 65 (err).
    let loaded62: Vec<u8> = (0..62).collect();
    let loaded63: Vec<u8> = (0..63).collect();
    let mut trailing = wire_tx(3);
    trailing.push(0);

    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("valid legacy", wire_tx(3), true),
        ("zero signature", zero_sig, false),
        ("duplicate signature", dup_sig, false),
        ("zero blockhash", zero_blockhash, false),
        ("65 static keys", many_keys, false),
        ("trailing byte", trailing, false),
        (
            "v0 valid, program static",
            v0_tx(&[([9u8; 32], &[0], &[1])], 1),
            true,
        ),
        (
            "v0 program is lookup-loaded",
            v0_tx(&[([9u8; 32], &[0], &[1])], 2),
            false,
        ),
        (
            "v0 duplicate table, disjoint indices",
            v0_tx(&[([9u8; 32], &[0], &[]), ([9u8; 32], &[1], &[])], 1),
            false,
        ),
        (
            "v0 exactly 64 accounts",
            v0_tx(&[([9u8; 32], &loaded62, &[])], 1),
            true,
        ),
        (
            "v0 65 accounts total",
            v0_tx(&[([9u8; 32], &loaded63, &[])], 1),
            false,
        ),
    ];
    for (name, wire, ok) in cases {
        assert_eq!(rpc_validate_wire_tx(&wire).is_ok(), ok, "rpc: {name}");
        assert_eq!(tpu_validate_wire_tx(&wire).is_ok(), ok, "tpu: {name}");
    }
    // TPU placeholder errors are named, not generic truncation.
    let mut zero_sig = wire_tx(9);
    zero_sig[1..65].fill(0);
    assert_eq!(
        tpu_validate_wire_tx(&zero_sig),
        Err(TpuWireError::ZeroSignature)
    );
}

#[test]
fn tpu_source_id_charset_matches_rpc_client_id() {
    let mut queue = TpuQueue::new(TpuConfig::default()).unwrap();
    for bad in ["has space", "peeré", "peer\t", ""] {
        assert_eq!(
            queue.ingest(bad, &wire_tx(1), 0, None, 0),
            IngestOutcome::Invalid(InvalidReason::BadSourceId),
            "source {bad:?}"
        );
    }
    assert!(matches!(
        queue.ingest("validator-1.example:8003", &wire_tx(1), 0, None, 0),
        IngestOutcome::Accepted { .. }
    ));
}

// ---------------------------------------------------------------------------
// Simulation no-fake-data: units ceiling.
// ---------------------------------------------------------------------------

struct FixedUnits(u64);
impl Simulator for FixedUnits {
    fn simulate(&mut self, _tx: &ValidatedTx, _snapshot: &ChainSnapshot) -> SimulationResult {
        SimulationResult {
            err: None,
            logs: Vec::new(),
            units_consumed: self.0,
            return_data: None,
        }
    }
}

#[test]
fn rpc_simulation_units_above_ceiling_are_not_relayed() {
    let encoded = shc_core::rpc_service::base64_encode(&wire_tx(4));
    let params = format!(r#"["{encoded}",{{"encoding":"base64"}}]"#);
    for (units, ok) in [(1_400_000u64, true), (1_400_001, false), (u64::MAX, false)] {
        let mut svc = RpcService::with_sink(
            snapshot(),
            RpcConfig::default(),
            BoundedTxQueue::new(8).unwrap(),
            FixedUnits(units),
        );
        let resp = parse(&svc.handle_str(&req(1, "simulateTransaction", &params)));
        if ok {
            let consumed = resp
                .get("result")
                .and_then(|r| r.get("value"))
                .and_then(|v| v.get("unitsConsumed"))
                .and_then(JsonValue::as_u64);
            assert_eq!(consumed, Some(units));
        } else {
            assert!(resp.get("error").is_some(), "units {units}: {resp:?}");
            assert!(resp.get("result").is_none());
        }
    }
}

// ---------------------------------------------------------------------------
// WebSocket auth / no-fake-data.
// ---------------------------------------------------------------------------

fn required_auth() -> WsAuthPolicy {
    WsAuthPolicy {
        require_authenticated: true,
        max_auth_failures: 3,
        auth_failure_window_ms: 10_000,
        auth_lockout_ms: 5_000,
    }
}

#[test]
fn ws_anonymous_cannot_claim_authenticated_or_revoked_label() {
    // Public policy, but a live authenticated session owns "alice":
    // an anonymous claim would bypass her scopes and eat her cap.
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    let alice = svc
        .connect_authenticated(AuthenticatedIdentity::new("alice", WsScopes::SLOT), 0)
        .unwrap();
    assert_eq!(
        svc.connect("alice", 1),
        Err(WsError::AuthenticationRequired)
    );
    assert!(svc.connect("bob", 1).is_ok());
    // Once the authenticated session is gone the label is free.
    svc.disconnect(alice, CloseReason::ClientDisconnect);
    assert!(svc.connect("alice", 2).is_ok());

    // Identity charset matches RPC/TPU: no spaces/unicode labels.
    assert_eq!(svc.connect("has space", 2), Err(WsError::InvalidClientId));
    assert!(matches!(
        svc.connect_authenticated(AuthenticatedIdentity::new("a b", WsScopes::ALL), 2),
        Err(WsError::InvalidIdentity(_))
    ));

    // A revoked label stays refused for anonymous connects too.
    svc.revoke_principal("bob", 3).unwrap();
    assert_eq!(svc.connect("bob", 4), Err(WsError::AuthenticationRevoked));
    assert_eq!(
        svc.connect_authenticated(AuthenticatedIdentity::new("bob", WsScopes::ALL), 4),
        Err(WsError::AuthenticationRevoked)
    );
}

#[test]
fn ws_zero_signature_and_slot_zero_parent_rejected_without_clock_poison() {
    let mut svc = WsService::new_with_auth(WsConfig::default(), required_auth()).unwrap();
    let session = svc
        .connect_authenticated(AuthenticatedIdentity::new("alice", WsScopes::ALL), 10)
        .unwrap();
    // All-zero signature placeholder: refused at subscribe...
    assert!(matches!(
        svc.subscribe(
            session,
            SubscriptionRequest::Signature {
                signature: [0u8; 64],
                commitment: WsCommitment::Confirmed,
                enable_received_notification: false,
            },
            100,
        ),
        Err(WsError::InvalidEvent(_))
    ));
    // ...and the refused call did not commit its far-future clock.
    svc.subscribe(session, SubscriptionRequest::Slot, 50)
        .unwrap();
    // Slot 0 with a nonzero parent is impossible chain shape.
    assert!(matches!(
        svc.publish_slot(
            SlotEvent {
                slot: 0,
                parent: 5,
                root: 0,
            },
            60,
        ),
        Err(WsError::InvalidEvent(_))
    ));
    // All-zero signature event: refused at publish, never a
    // fabricated terminal success.
    assert!(matches!(
        svc.publish_signature(
            &SignatureEvent {
                signature: [0u8; 64],
                slot: 51,
                commitment: WsCommitment::Confirmed,
                kind: SignatureEventKind::Landed { err: None },
            },
            61,
        ),
        Err(WsError::InvalidEvent(_))
    ));
    // A real account subscription still works afterwards.
    svc.subscribe(
        session,
        SubscriptionRequest::Account {
            pubkey: [7u8; 32],
            commitment: WsCommitment::Processed,
            encoding: AccountEncoding::Base64,
        },
        62,
    )
    .unwrap();
}

#[test]
fn ws_publish_closes_auth_expired_sessions_instead_of_feeding_them() {
    let mut svc = WsService::new_with_auth(WsConfig::default(), required_auth()).unwrap();
    let alice = svc
        .connect_authenticated(
            AuthenticatedIdentity::new("alice", WsScopes::ALL).with_expiry_ms(1_000),
            0,
        )
        .unwrap();
    svc.subscribe(alice, SubscriptionRequest::Slot, 0).unwrap();
    // Before expiry: fan-out lands.
    let report = svc
        .publish_slot(
            SlotEvent {
                slot: 10,
                parent: 9,
                root: 8,
            },
            999,
        )
        .unwrap();
    assert_eq!(report.enqueued, 1);
    assert_eq!(svc.poll(alice, 10).unwrap().len(), 1);
    // At expiry, without any expire() sweep: the session is
    // closed by the publish itself and receives nothing.
    let report = svc
        .publish_slot(
            SlotEvent {
                slot: 11,
                parent: 10,
                root: 9,
            },
            1_000,
        )
        .unwrap();
    assert_eq!(report.matched, 0);
    assert_eq!(report.enqueued, 0);
    assert!(svc.session_info(alice).is_none());
    assert_eq!(svc.subscription_count(), 0);
    assert_eq!(svc.metrics().auth_expired_disconnects, 1);
}
