//! RPC/WS hardening: requeue-lease content binding, tx-queue
//! wire re-validation, and subscription index consistency.
//!
//! - A WS requeue lease was previously just a live id: the
//!   transport could mutate the drained message (payload,
//!   subscription, seq) or requeue it after unsubscribe and
//!   the queue accepted it. Leases are now bound to the exact
//!   drained message and to subscription liveness (terminal
//!   signature messages exempt, by design), with a global
//!   lease cap.
//! - `BoundedTxQueue::enqueue` trusted the `ValidatedTx` type
//!   name although its fields are public; it now re-validates
//!   the wire and signature binding itself.
//! - RPC subscribe dedup/caps/disconnect/fan-out and WS
//!   publish fan-out scanned every live subscription; both
//!   now use indexes that must stay exact across every
//!   removal path.
//!
//! Model only: no socket, keys, or funds.

use shc_core::rpc_service::{
    AccountSnapshot, BoundedTxQueue, ChainSnapshot, Commitment as RpcCommitment, JsonValue,
    RpcConfig, RpcService, SinkError, TxEncoding, TxSink, ValidatedTx, base58_encode,
    base64_encode,
};
use shc_core::ws_service::{
    AccountEncoding, AccountEvent, AccountState, CloseReason, Commitment as WsCommitment,
    Notification, SignatureEvent, SignatureEventKind, SlotEvent, SubscriptionRequest, WsConfig,
    WsService,
};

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

fn account_request(pubkey: [u8; 32]) -> SubscriptionRequest {
    SubscriptionRequest::Account {
        pubkey,
        commitment: WsCommitment::Processed,
        encoding: AccountEncoding::Base64,
    }
}

fn account_event(account: [u8; 32], slot: u64) -> AccountEvent {
    AccountEvent {
        account,
        slot,
        write_version: 1,
        commitment: WsCommitment::Processed,
        state: AccountState {
            lamports: 10,
            owner: [3u8; 32],
            executable: false,
            rent_epoch: 0,
            data: vec![1, 2, 3],
        },
    }
}

#[test]
fn ws_requeue_refuses_mutated_message_but_keeps_genuine_lease() {
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    let session = svc.connect("client-a", 1_000).unwrap();
    svc.subscribe(session, SubscriptionRequest::Slot, 1_000)
        .unwrap();
    svc.publish_slot(
        SlotEvent {
            slot: 10,
            parent: 9,
            root: 8,
        },
        1_100,
    )
    .unwrap();
    let messages = svc.poll(session, 10).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(svc.total_outstanding_leases(), 1);

    // Mutate the payload and fix up byte_len so only the lease
    // binding can catch it.
    let mut forged = messages.clone();
    forged[0].notification = Notification::Slot(SlotEvent {
        slot: 999,
        parent: 998,
        root: 997,
    });
    forged[0].byte_len = forged[0].notification.json_len(forged[0].subscription_id);
    assert_eq!(svc.requeue_front(session, forged), 0);
    assert_eq!(svc.queued_messages(session), Some(0));

    // Mutating seq/enqueue time is likewise refused.
    let mut forged = messages.clone();
    forged[0].enqueued_ms += 1;
    assert_eq!(svc.requeue_front(session, forged), 0);

    // The genuine message still requeues (failed attempts do
    // not consume the lease), exactly once.
    assert_eq!(svc.requeue_front(session, messages.clone()), 1);
    assert_eq!(svc.total_outstanding_leases(), 0);
    assert_eq!(svc.requeue_front(session, messages), 0);
    assert_eq!(svc.queued_messages(session), Some(1));
}

#[test]
fn ws_requeue_after_unsubscribe_refused_and_lease_purged() {
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    let session = svc.connect("client-a", 1_000).unwrap();
    let sub = svc
        .subscribe(session, account_request([9u8; 32]), 1_000)
        .unwrap();
    svc.publish_account(&account_event([9u8; 32], 10), 1_100)
        .unwrap();
    let messages = svc.poll(session, 10).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(svc.total_outstanding_leases(), 1);

    assert!(svc.unsubscribe(session, sub));
    assert_eq!(
        svc.total_outstanding_leases(),
        0,
        "unsubscribe purges polled-message leases"
    );
    assert_eq!(svc.requeue_front(session, messages), 0);
    assert_eq!(svc.queued_messages(session), Some(0));
}

#[test]
fn ws_terminal_signature_requeue_allowed_received_after_terminal_refused() {
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    let session = svc.connect("client-a", 1_000).unwrap();
    let signature = [5u8; 64];
    svc.subscribe(
        session,
        SubscriptionRequest::Signature {
            signature,
            commitment: WsCommitment::Confirmed,
            enable_received_notification: true,
        },
        1_000,
    )
    .unwrap();
    svc.publish_signature(
        &SignatureEvent {
            signature,
            slot: 10,
            commitment: WsCommitment::Processed,
            kind: SignatureEventKind::Received,
        },
        1_100,
    )
    .unwrap();
    let received = svc.poll(session, 10).unwrap();
    assert_eq!(received.len(), 1);

    // Terminal lands: subscription is removed by design.
    svc.publish_signature(
        &SignatureEvent {
            signature,
            slot: 11,
            commitment: WsCommitment::Confirmed,
            kind: SignatureEventKind::Landed { err: None },
        },
        1_200,
    )
    .unwrap();
    assert_eq!(svc.subscription_count(), 0);

    // The stale received notification cannot be resurrected
    // after the terminal one.
    assert_eq!(svc.requeue_front(session, received), 0);

    // The terminal message itself requeues despite its
    // subscription being gone.
    let terminal = svc.poll(session, 10).unwrap();
    assert_eq!(terminal.len(), 1);
    assert!(terminal[0].notification.is_terminal_signature());
    assert_eq!(svc.requeue_front(session, terminal), 1);
    assert_eq!(svc.queued_messages(session), Some(1));
}

#[test]
fn ws_requeue_requires_fifo_order_and_disconnect_drops_leases() {
    let config = WsConfig {
        coalesce_slot_notifications: false,
        ..WsConfig::default()
    };
    let mut svc = WsService::new(config).unwrap();
    let session = svc.connect("client-a", 1_000).unwrap();
    svc.subscribe(session, SubscriptionRequest::Slot, 1_000)
        .unwrap();
    for (slot, now) in [(10u64, 1_100u64), (11, 1_200)] {
        svc.publish_slot(
            SlotEvent {
                slot,
                parent: slot - 1,
                root: slot - 2,
            },
            now,
        )
        .unwrap();
    }
    let messages = svc.poll(session, 10).unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(svc.total_outstanding_leases(), 2);

    let mut reversed = messages.clone();
    reversed.reverse();
    assert_eq!(svc.requeue_front(session, reversed), 0);
    assert_eq!(svc.requeue_front(session, messages), 2);
    assert_eq!(svc.total_outstanding_leases(), 0);

    // Leases held at disconnect are released from the global
    // accounting.
    let _ = svc.poll(session, 10).unwrap();
    assert_eq!(svc.total_outstanding_leases(), 2);
    assert!(
        svc.disconnect(session, CloseReason::ClientDisconnect)
            .is_some()
    );
    assert_eq!(svc.total_outstanding_leases(), 0);
}

#[test]
fn ws_subject_index_stays_exact_across_removal_paths() {
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    let a = svc.connect("client-a", 1_000).unwrap();
    let b = svc.connect("client-b", 1_000).unwrap();
    let mut now = 1_000u64;
    let mut a_subs = Vec::new();
    for seed in 0..50u8 {
        now += 1;
        a_subs.push(svc.subscribe(a, account_request([seed; 32]), now).unwrap());
        svc.subscribe(b, account_request([seed; 32]), now).unwrap();
    }
    // One account event matches exactly its two watchers.
    let report = svc
        .publish_account(&account_event([7u8; 32], 10), 2_000)
        .unwrap();
    assert_eq!(report.matched, 2);
    assert_eq!(report.enqueued, 2);

    // Unsubscribe one watcher: only the other matches now.
    assert!(svc.unsubscribe(a, a_subs[7]));
    let report = svc
        .publish_account(&account_event([7u8; 32], 11), 2_100)
        .unwrap();
    assert_eq!(report.matched, 1);

    // Disconnect the other watcher: nobody matches.
    assert!(svc.disconnect(b, CloseReason::ClientDisconnect).is_some());
    let report = svc
        .publish_account(&account_event([7u8; 32], 12), 2_200)
        .unwrap();
    assert_eq!(report.matched, 0);
    assert_eq!(svc.subscription_count(), 49);
}

#[test]
fn rpc_tx_queue_revalidates_wire_and_signature_binding() {
    let mut queue = BoundedTxQueue::new(4).unwrap();
    let valid = ValidatedTx {
        signature: [9u8; 64],
        wire: wire_tx(9),
        encoding: TxEncoding::Base64,
        skip_preflight: false,
        max_retries: None,
    };
    assert!(queue.enqueue(valid.clone()).is_ok());
    assert_eq!(queue.enqueue(valid), Err(SinkError::Duplicate));

    // Claimed signature does not match the wire.
    let mismatched = ValidatedTx {
        signature: [8u8; 64],
        wire: wire_tx(9),
        encoding: TxEncoding::Base64,
        skip_preflight: false,
        max_retries: None,
    };
    assert_eq!(queue.enqueue(mismatched), Err(SinkError::Invalid));

    // Unbounded/placeholder wire never enters the queue.
    let oversized = ValidatedTx {
        signature: [1u8; 64],
        wire: vec![0u8; 1_000_000],
        encoding: TxEncoding::Base64,
        skip_preflight: false,
        max_retries: None,
    };
    assert_eq!(queue.enqueue(oversized), Err(SinkError::Invalid));
    let zero_sig = ValidatedTx {
        signature: [0u8; 64],
        wire: wire_tx(0),
        encoding: TxEncoding::Base64,
        skip_preflight: false,
        max_retries: None,
    };
    assert_eq!(queue.enqueue(zero_sig), Err(SinkError::Invalid));

    // Retry bound matches the sendTransaction cap.
    let retries = ValidatedTx {
        signature: [10u8; 64],
        wire: wire_tx(10),
        encoding: TxEncoding::Base64,
        skip_preflight: false,
        max_retries: Some(101),
    };
    assert_eq!(queue.enqueue(retries), Err(SinkError::Invalid));
    assert_eq!(queue.queued_len(), 1);
}

#[test]
fn rpc_send_transaction_still_queues_through_revalidating_sink() {
    let mut svc = RpcService::new(snapshot(), RpcConfig::default()).unwrap();
    let payload = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["{}",{{"encoding":"base64"}}]}}"#,
        base64_encode(&wire_tx(9))
    );
    let resp = JsonValue::parse(&svc.handle_str(&payload)).unwrap();
    assert_eq!(
        resp.get("result").and_then(JsonValue::as_str),
        Some(base58_encode(&[9u8; 64]).as_str()),
        "{resp:?}"
    );
}

fn rpc_subscribe_account(svc: &mut RpcService, client: &str, pubkey: [u8; 32]) -> u64 {
    let payload = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"accountSubscribe","params":["{}"]}}"#,
        base58_encode(&pubkey)
    );
    let resp = JsonValue::parse(&svc.handle_ws_str(client, &payload)).unwrap();
    resp.get("result")
        .and_then(JsonValue::as_u64)
        .unwrap_or_else(|| panic!("subscribe failed: {resp:?}"))
}

#[test]
fn rpc_subscription_indexes_stay_exact_across_removal_paths() {
    let config = RpcConfig {
        max_subscriptions: 512,
        max_subscriptions_per_client: 256,
        ..RpcConfig::default()
    };
    let mut svc = RpcService::new(snapshot(), config).unwrap();

    let mut alice_ids = Vec::new();
    for seed in 0..100u8 {
        alice_ids.push(rpc_subscribe_account(&mut svc, "alice", [seed; 32]));
        rpc_subscribe_account(&mut svc, "bob", [seed; 32]);
    }
    assert_eq!(svc.subscription_count(), 200);
    assert_eq!(svc.subscriptions_for("alice"), 100);
    assert_eq!(svc.subscriptions_for("bob"), 100);

    // Dedup returns the existing id, counts unchanged.
    assert_eq!(
        rpc_subscribe_account(&mut svc, "alice", [7u8; 32]),
        alice_ids[7]
    );
    assert_eq!(svc.subscription_count(), 200);

    // Account fan-out reaches exactly the two watchers.
    let account = AccountSnapshot {
        lamports: 1,
        owner: [3u8; 32],
        executable: false,
        rent_epoch: 0,
        data: vec![1],
    };
    let notes = svc.account_notifications_at(&[7u8; 32], &account, RpcCommitment::Finalized);
    assert_eq!(notes.len(), 2);

    // Unsubscribe alice's watcher; fan-out and counts follow.
    let payload = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"accountUnsubscribe","params":[{}]}}"#,
        alice_ids[7]
    );
    let resp = JsonValue::parse(&svc.handle_ws_str("alice", &payload)).unwrap();
    assert_eq!(resp.get("result").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(svc.subscriptions_for("alice"), 99);
    let notes = svc.account_notifications_at(&[7u8; 32], &account, RpcCommitment::Finalized);
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].0, "bob");

    // Re-subscribing after removal mints a fresh id.
    let fresh = rpc_subscribe_account(&mut svc, "alice", [7u8; 32]);
    assert_ne!(fresh, alice_ids[7]);
    assert_eq!(svc.subscriptions_for("alice"), 100);

    // Disconnect drops exactly bob's subscriptions.
    assert_eq!(svc.disconnect_client("bob"), 100);
    assert_eq!(svc.subscriptions_for("bob"), 0);
    assert_eq!(svc.subscription_count(), 100);
    let notes = svc.account_notifications_at(&[7u8; 32], &account, RpcCommitment::Finalized);
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].0, "alice");

    // Signature terminal notification removes via the indexes:
    // a second notification builds nothing, and re-subscribing
    // afterwards works with a fresh id.
    let signature = [5u8; 64];
    let payload = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"signatureSubscribe","params":["{}"]}}"#,
        base58_encode(&signature)
    );
    let resp = JsonValue::parse(&svc.handle_ws_str("alice", &payload)).unwrap();
    let sig_id = resp.get("result").and_then(JsonValue::as_u64).unwrap();
    assert_eq!(svc.subscriptions_for("alice"), 101);
    let notes = svc.signature_notifications_at(&signature, None, RpcCommitment::Finalized);
    assert_eq!(notes.len(), 1);
    assert_eq!(svc.subscriptions_for("alice"), 100);
    let notes = svc.signature_notifications_at(&signature, None, RpcCommitment::Finalized);
    assert_eq!(notes.len(), 0);
    let resp = JsonValue::parse(&svc.handle_ws_str("alice", &payload)).unwrap();
    let sig_id2 = resp.get("result").and_then(JsonValue::as_u64).unwrap();
    assert_ne!(sig_id, sig_id2);

    // Installing/removing an auth policy clears every index:
    // counts reset and the same subscribe succeeds fresh
    // instead of deduping against a ghost entry.
    svc.set_auth_policy(None).unwrap();
    assert_eq!(svc.subscription_count(), 0);
    assert_eq!(svc.subscriptions_for("alice"), 0);
    let again = rpc_subscribe_account(&mut svc, "alice", [7u8; 32]);
    assert_ne!(again, fresh);
    assert_eq!(svc.subscriptions_for("alice"), 1);
    let notes = svc.account_notifications_at(&[7u8; 32], &account, RpcCommitment::Finalized);
    assert_eq!(notes.len(), 1);
}
