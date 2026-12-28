#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Integration tests for `src/ws_service.rs` (WebSocket subscription
//! service model). The module is included by path because `lib.rs`
//! does not declare it yet; it is std-only and self-contained, so no
//! re-export shim is needed. No socket, network, keys, or funds exist
//! in this test: sessions are in-memory, events and clock are
//! caller-supplied, and queued messages are drained by hand exactly
//! as a real transport would write them.

#[path = "../src/hash.rs"]
mod hash;
#[path = "../src/ws_service.rs"]
mod ws_service;

use ws_service::{
    AccountEncoding, AccountEvent, AccountState, CloseReason, Commitment, Notification, SessionId,
    SignatureEvent, SignatureEventKind, SlotEvent, SubscriptionMethod, SubscriptionRequest,
    WsConfig, WsError, WsService, base58_encode, base64_encode,
};

fn service() -> WsService {
    WsService::new(WsConfig::default()).unwrap()
}

fn small_config() -> WsConfig {
    WsConfig {
        max_sessions: 4,
        max_subscriptions_per_session: 4,
        max_subscriptions_total: 8,
        max_queue_messages_per_session: 3,
        max_queued_messages_total: 6,
        max_queue_bytes_per_session: 64 * 1_024,
        max_queued_bytes_total: 128 * 1_024,
        max_message_bytes: 32 * 1_024,
        max_account_data_bytes: 16 * 1_024,
        ..WsConfig::default()
    }
}

fn account_request(seed: u8, commitment: Commitment) -> SubscriptionRequest {
    SubscriptionRequest::Account {
        pubkey: [seed; 32],
        commitment,
        encoding: AccountEncoding::Base64,
    }
}

fn signature_request(seed: u8, commitment: Commitment, received: bool) -> SubscriptionRequest {
    SubscriptionRequest::Signature {
        signature: [seed; 64],
        commitment,
        enable_received_notification: received,
    }
}

fn account_event(seed: u8, slot: u64, write_version: u64, commitment: Commitment) -> AccountEvent {
    AccountEvent {
        account: [seed; 32],
        slot,
        write_version,
        commitment,
        state: AccountState {
            lamports: 1_000_000,
            owner: [9u8; 32],
            executable: false,
            rent_epoch: 0,
            data: vec![1, 2, 3],
        },
    }
}

fn landed(seed: u8, slot: u64, commitment: Commitment, err: Option<String>) -> SignatureEvent {
    SignatureEvent {
        signature: [seed; 64],
        slot,
        commitment,
        kind: SignatureEventKind::Landed { err },
    }
}

// ---------------------------------------------------------------------------
// Config, encodings, session lifecycle
// ---------------------------------------------------------------------------

#[test]
fn config_validation_bounds() {
    let base = WsConfig::default();
    assert!(base.validate().is_ok());
    let invalid = |cfg: WsConfig| assert!(cfg.validate().is_err(), "{cfg:?}");
    assert!(matches!(
        WsService::new(WsConfig {
            max_sessions: 0,
            ..base
        }),
        Err(WsError::InvalidConfig(_))
    ));
    invalid(WsConfig {
        max_subscriptions_total: base.max_subscriptions_per_session - 1,
        ..base
    });
    invalid(WsConfig {
        max_queued_messages_total: base.max_queue_messages_per_session - 1,
        ..base
    });
    // Account data whose encoded form cannot fit one message.
    invalid(WsConfig {
        max_account_data_bytes: base.max_message_bytes,
        ..base
    });
    // Queue bytes must fit at least one maximal message.
    invalid(WsConfig {
        max_queue_bytes_per_session: base.max_message_bytes - 1,
        ..base
    });
    // Ping must precede idle expiry.
    invalid(WsConfig {
        ping_interval_ms: base.idle_timeout_ms,
        ..base
    });
    invalid(WsConfig {
        signature_ttl_ms: Some(10),
        ..base
    });
}

#[test]
fn encodings_known_vectors() {
    assert_eq!(base64_encode(b""), "");
    assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
    assert_eq!(base64_encode(&[1, 2, 3]), "AQID");
    assert_eq!(base58_encode(b""), "");
    assert_eq!(
        base58_encode(&[0u8; 32]),
        "11111111111111111111111111111111"
    );
    assert_eq!(base58_encode(b"hello world"), "StV1DL6CwTryKyV");
    assert_eq!(base58_encode(&[0, 0, 1]), "112");
}

#[test]
fn session_lifecycle_ids_never_reused() {
    let mut svc = WsService::new(small_config()).unwrap();
    assert_eq!(svc.connect("", 0), Err(WsError::InvalidClientId));
    assert_eq!(svc.connect("bad\nid", 0), Err(WsError::InvalidClientId));
    assert_eq!(
        svc.connect(&"x".repeat(129), 0),
        Err(WsError::InvalidClientId)
    );
    let a = svc.connect("peer-a", 0).unwrap();
    // Same label, distinct session.
    let b = svc.connect("peer-a", 0).unwrap();
    assert_ne!(a, b);
    let report = svc.disconnect(a, CloseReason::ClientDisconnect).unwrap();
    assert_eq!(report.session_id, a);
    assert!(svc.disconnect(a, CloseReason::ClientDisconnect).is_none());
    let c = svc.connect("peer-c", 1).unwrap();
    assert!(c.0 > b.0, "ids are monotonic and never reused");
    assert_eq!(svc.session_count(), 2);
    assert_eq!(svc.session_info(b).unwrap().client_id, "peer-a");
    // Session cap.
    svc.connect("peer-d", 2).unwrap();
    svc.connect("peer-e", 2).unwrap();
    assert_eq!(svc.connect("peer-f", 2), Err(WsError::SessionLimitReached));
    // Disconnect frees a slot.
    svc.disconnect(b, CloseReason::ClientDisconnect).unwrap();
    assert!(svc.connect("peer-f", 3).is_ok());
    assert_eq!(svc.metrics().sessions_opened, 6);
}

#[test]
fn clock_regression_rejected() {
    let mut svc = service();
    let session = svc.connect("peer", 1_000).unwrap();
    assert_eq!(
        svc.subscribe(session, SubscriptionRequest::Slot, 999),
        Err(WsError::ClockRegression {
            last_ms: 1_000,
            now_ms: 999
        })
    );
    assert!(
        svc.publish_slot(
            SlotEvent {
                slot: 1,
                parent: 0,
                root: 0
            },
            500
        )
        .is_err()
    );
    // Same instant is fine.
    assert!(
        svc.subscribe(session, SubscriptionRequest::Slot, 1_000)
            .is_ok()
    );
}

// ---------------------------------------------------------------------------
// Subscription lifecycle
// ---------------------------------------------------------------------------

#[test]
fn subscribe_dedup_caps_and_unsubscribe_ownership() {
    let mut svc = WsService::new(small_config()).unwrap();
    let a = svc.connect("a", 0).unwrap();
    let b = svc.connect("b", 0).unwrap();
    assert_eq!(
        svc.subscribe(SessionId(999), SubscriptionRequest::Slot, 0),
        Err(WsError::UnknownSession(SessionId(999)))
    );
    let slot_id = svc.subscribe(a, SubscriptionRequest::Slot, 0).unwrap();
    // Identical re-subscribe returns the existing id.
    assert_eq!(
        svc.subscribe(a, SubscriptionRequest::Slot, 1).unwrap(),
        slot_id
    );
    assert_eq!(svc.subscription_count(), 1);
    // Different commitment is a distinct subscription.
    let processed = svc
        .subscribe(a, account_request(7, Commitment::Processed), 1)
        .unwrap();
    let finalized = svc
        .subscribe(a, account_request(7, Commitment::Finalized), 1)
        .unwrap();
    assert_ne!(processed, finalized);
    // Per-session cap (4): one more fits, the next does not.
    svc.subscribe(a, signature_request(8, Commitment::Confirmed, false), 1)
        .unwrap();
    assert_eq!(
        svc.subscribe(a, signature_request(9, Commitment::Confirmed, false), 1),
        Err(WsError::SubscriptionLimitReached { scope: "session" })
    );
    // Foreign unsubscribe removes nothing; typed mismatch too.
    assert!(!svc.unsubscribe(b, slot_id));
    assert!(!svc.unsubscribe_method(a, slot_id, SubscriptionMethod::Account));
    assert!(svc.subscription(slot_id).is_some());
    assert!(svc.unsubscribe_method(a, slot_id, SubscriptionMethod::Slot));
    assert!(!svc.unsubscribe(a, slot_id), "stale id is a plain false");
    // Freed slot can be reused by a new subscription (new id).
    let again = svc.subscribe(a, SubscriptionRequest::Slot, 2).unwrap();
    assert!(again > slot_id);
    assert_eq!(svc.subscriptions_for_session(a).len(), 4);
    assert_eq!(svc.subscriptions_for_session(b).len(), 0);
}

#[test]
fn total_subscription_cap() {
    let mut cfg = small_config();
    cfg.max_subscriptions_per_session = 4;
    cfg.max_subscriptions_total = 4;
    let mut svc = WsService::new(cfg).unwrap();
    let a = svc.connect("a", 0).unwrap();
    let b = svc.connect("b", 0).unwrap();
    for seed in 0..4u8 {
        svc.subscribe(a, account_request(seed, Commitment::Processed), 0)
            .unwrap();
    }
    assert_eq!(
        svc.subscribe(b, SubscriptionRequest::Slot, 0),
        Err(WsError::SubscriptionLimitReached { scope: "total" })
    );
}

// ---------------------------------------------------------------------------
// Slot notifications
// ---------------------------------------------------------------------------

#[test]
fn slot_fanout_json_and_stale_suppression() {
    let mut svc = service();
    let a = svc.connect("a", 0).unwrap();
    let b = svc.connect("b", 0).unwrap();
    let sub_a = svc.subscribe(a, SubscriptionRequest::Slot, 0).unwrap();
    svc.subscribe(b, account_request(7, Commitment::Processed), 0)
        .unwrap();
    let report = svc
        .publish_slot(
            SlotEvent {
                slot: 101,
                parent: 100,
                root: 90,
            },
            10,
        )
        .unwrap();
    assert_eq!(report.matched, 1);
    assert_eq!(report.enqueued, 1);
    assert_eq!(svc.queued_messages(b), Some(0));
    let messages = svc.poll(a, 10).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].seq, 1);
    assert_eq!(messages[0].byte_len, messages[0].to_json().len());
    assert_eq!(
        messages[0].to_json(),
        format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"slotNotification\",\"params\":\
             {{\"result\":{{\"slot\":101,\"parent\":100,\"root\":90}},\"subscription\":{sub_a}}}}}"
        )
    );
    // Same or older slot: stale, no fan-out.
    for slot in [101, 100] {
        let report = svc
            .publish_slot(
                SlotEvent {
                    slot,
                    parent: slot - 1,
                    root: 90,
                },
                11,
            )
            .unwrap();
        assert!(report.stale);
        assert_eq!(report.enqueued, 0);
    }
    assert_eq!(svc.queued_messages(a), Some(0));
    // Inconsistent parent/root refused.
    assert!(matches!(
        svc.publish_slot(
            SlotEvent {
                slot: 102,
                parent: 102,
                root: 90
            },
            12
        ),
        Err(WsError::InvalidEvent(_))
    ));
    assert!(matches!(
        svc.publish_slot(
            SlotEvent {
                slot: 102,
                parent: 101,
                root: 103
            },
            12
        ),
        Err(WsError::InvalidEvent(_))
    ));
    assert_eq!(svc.last_slot_published(), Some(101));
}

#[test]
fn slot_notifications_coalesce_in_place() {
    let mut svc = WsService::new(small_config()).unwrap();
    let a = svc.connect("a", 0).unwrap();
    svc.subscribe(a, SubscriptionRequest::Slot, 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    // Queue an account message first so position preservation shows.
    svc.publish_account(&account_event(7, 50, 1, Commitment::Processed), 1)
        .unwrap();
    let first = svc
        .publish_slot(
            SlotEvent {
                slot: 51,
                parent: 50,
                root: 40,
            },
            2,
        )
        .unwrap();
    assert_eq!(first.enqueued, 1);
    let second = svc
        .publish_slot(
            SlotEvent {
                slot: 52,
                parent: 51,
                root: 41,
            },
            3,
        )
        .unwrap();
    assert_eq!(second.coalesced, 1);
    assert_eq!(second.enqueued, 0);
    assert_eq!(svc.queued_messages(a), Some(2));
    let messages = svc.poll(a, 10).unwrap();
    assert_eq!(
        messages[0].notification.method(),
        SubscriptionMethod::Account
    );
    assert!(matches!(
        messages[1].notification,
        Notification::Slot(SlotEvent { slot: 52, .. })
    ));
    assert_eq!(messages[1].seq, 2, "coalesced message keeps its seq");
    assert_eq!(svc.metrics().notifications_coalesced, 1);
}

// ---------------------------------------------------------------------------
// Account notifications
// ---------------------------------------------------------------------------

#[test]
fn account_commitment_filtering_and_duplicate_suppression() {
    let mut svc = service();
    let a = svc.connect("a", 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    svc.subscribe(a, account_request(7, Commitment::Finalized), 0)
        .unwrap();
    svc.subscribe(a, account_request(8, Commitment::Processed), 0)
        .unwrap();

    // Processed publish: only the processed subscription is served.
    let report = svc
        .publish_account(&account_event(7, 50, 1, Commitment::Processed), 1)
        .unwrap();
    assert_eq!(report.matched, 2);
    assert_eq!(report.enqueued, 1);
    assert_eq!(report.filtered_commitment, 1);

    // Same update republished finalized: finalized sub served now,
    // processed sub not re-notified.
    let report = svc
        .publish_account(&account_event(7, 50, 1, Commitment::Finalized), 2)
        .unwrap();
    assert_eq!(report.enqueued, 1);
    assert_eq!(report.duplicate_suppressed, 1);

    // New write version in the same slot is a new update for both.
    let report = svc
        .publish_account(&account_event(7, 50, 2, Commitment::Finalized), 3)
        .unwrap();
    assert_eq!(report.enqueued, 2);

    // Older key is suppressed for both.
    let report = svc
        .publish_account(&account_event(7, 49, 9, Commitment::Finalized), 4)
        .unwrap();
    // Older key is stale-suppressed, not an exact duplicate.
    assert_eq!(report.stale_suppressed, 2);
    assert_eq!(report.duplicate_suppressed, 0);
    assert_eq!(svc.queued_messages(a), Some(4));
}

#[test]
fn account_notification_json_encodings_and_oversize() {
    let mut svc = service();
    let a = svc.connect("a", 0).unwrap();
    let b64_sub = svc
        .subscribe(a, account_request(7, Commitment::Confirmed), 0)
        .unwrap();
    let b58_sub = svc
        .subscribe(
            a,
            SubscriptionRequest::Account {
                pubkey: [7u8; 32],
                commitment: Commitment::Confirmed,
                encoding: AccountEncoding::Base58,
            },
            0,
        )
        .unwrap();
    svc.publish_account(&account_event(7, 50, 1, Commitment::Confirmed), 1)
        .unwrap();
    let messages = svc.poll(a, 10).unwrap();
    assert_eq!(messages.len(), 2);
    let by_sub = |id: u64| {
        messages
            .iter()
            .find(|m| m.subscription_id == id)
            .unwrap()
            .to_json()
    };
    let owner = base58_encode(&[9u8; 32]);
    assert_eq!(
        by_sub(b64_sub),
        format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"accountNotification\",\"params\":\
             {{\"result\":{{\"context\":{{\"slot\":50}},\"value\":{{\"data\":[\"AQID\",\"base64\"],\
             \"executable\":false,\"lamports\":1000000,\"owner\":\"{owner}\",\"rentEpoch\":0,\
             \"space\":3}}}},\"subscription\":{b64_sub}}}}}"
        )
    );
    assert!(by_sub(b58_sub).contains(&format!(
        "\"data\":[\"{}\",\"base58\"]",
        base58_encode(&[1, 2, 3])
    )));

    // Oversized data refuses atomically: error, nothing queued.
    let mut big = account_event(7, 51, 1, Commitment::Confirmed);
    big.state.data = vec![0u8; WsConfig::default().max_account_data_bytes + 1];
    assert!(matches!(
        svc.publish_account(&big, 2),
        Err(WsError::MessageTooLarge { .. })
    ));
    assert_eq!(svc.queued_messages(a), Some(0));
}

// ---------------------------------------------------------------------------
// Signature notifications
// ---------------------------------------------------------------------------

#[test]
fn signature_received_opt_in_once_then_terminal() {
    let mut svc = service();
    let a = svc.connect("a", 0).unwrap();
    let with_received = svc
        .subscribe(a, signature_request(5, Commitment::Confirmed, true), 0)
        .unwrap();
    let without_received = svc
        .subscribe(a, signature_request(5, Commitment::Confirmed, false), 0)
        .unwrap();
    let received = SignatureEvent {
        signature: [5u8; 64],
        slot: 50,
        commitment: Commitment::Processed,
        kind: SignatureEventKind::Received,
    };
    let report = svc.publish_signature(&received, 1).unwrap();
    assert_eq!(report.matched, 2);
    assert_eq!(report.enqueued, 1);
    assert_eq!(report.received_suppressed, 1);
    // Second received event: suppressed for both.
    let report = svc.publish_signature(&received, 2).unwrap();
    assert_eq!(report.enqueued, 0);
    assert_eq!(report.received_suppressed, 2);
    // Landed below commitment: filtered, subscriptions stay alive.
    let report = svc
        .publish_signature(&landed(5, 50, Commitment::Processed, None), 3)
        .unwrap();
    assert_eq!(report.filtered_commitment, 2);
    assert_eq!(svc.subscription_count(), 2);
    // Landed at commitment: terminal for both, one-shot removal.
    let report = svc
        .publish_signature(&landed(5, 50, Commitment::Confirmed, None), 4)
        .unwrap();
    assert_eq!(report.enqueued, 2);
    assert_eq!(report.terminated_subscriptions, 2);
    assert_eq!(svc.subscription_count(), 0);
    let messages = svc.poll(a, 10).unwrap();
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0].subscription_id, with_received);
    assert!(messages[0].to_json().contains("\"receivedSignature\":true"));
    assert!(!messages[0].notification.is_terminal_signature());
    let terminal: Vec<_> = messages
        .iter()
        .filter(|m| m.notification.is_terminal_signature())
        .collect();
    assert_eq!(terminal.len(), 2);
    assert!(
        terminal
            .iter()
            .any(|m| m.subscription_id == without_received)
    );
    assert!(terminal[0].to_json().contains("\"err\":null"));
    assert_eq!(svc.metrics().subscriptions_terminated, 2);
}

#[test]
fn signature_error_string_escaped_and_bounded() {
    let mut svc = service();
    let a = svc.connect("a", 0).unwrap();
    svc.subscribe(a, signature_request(5, Commitment::Finalized, false), 0)
        .unwrap();
    let report = svc
        .publish_signature(
            &landed(
                5,
                50,
                Commitment::Finalized,
                Some("custom \"error\"\nline".to_string()),
            ),
            1,
        )
        .unwrap();
    assert_eq!(report.enqueued, 1);
    let messages = svc.poll(a, 1).unwrap();
    assert!(
        messages[0]
            .to_json()
            .contains(r#""err":"custom \"error\"\nline""#)
    );
    // Overlong error strings are refused before fan-out.
    svc.subscribe(a, signature_request(6, Commitment::Finalized, false), 2)
        .unwrap();
    assert!(matches!(
        svc.publish_signature(
            &landed(6, 51, Commitment::Finalized, Some("x".repeat(2_000))),
            3
        ),
        Err(WsError::InvalidEvent(_))
    ));
    assert_eq!(svc.subscription_count(), 1);
}

// ---------------------------------------------------------------------------
// Bounded queues and backpressure
// ---------------------------------------------------------------------------

#[test]
fn queue_cap_drops_newest_non_terminal_and_poll_is_fifo() {
    let mut cfg = small_config();
    cfg.max_queue_messages_per_session = 2;
    cfg.max_queued_messages_total = 2;
    let mut svc = WsService::new(cfg).unwrap();
    let a = svc.connect("a", 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    for write_version in 1..=3u64 {
        let report = svc
            .publish_account(
                &account_event(7, 50, write_version, Commitment::Processed),
                write_version,
            )
            .unwrap();
        if write_version < 3 {
            assert_eq!(report.enqueued, 1);
        } else {
            assert_eq!(report.dropped, 1, "full queue drops newest, counted");
        }
    }
    assert_eq!(svc.total_queued_messages(), 2);
    assert_eq!(svc.peek(a).unwrap().seq, 1);
    let first = svc.poll(a, 1).unwrap();
    assert_eq!(first[0].seq, 1);
    // The dropped update was not marked delivered: after draining,
    // republication lands.
    let report = svc
        .publish_account(&account_event(7, 50, 3, Commitment::Processed), 10)
        .unwrap();
    assert_eq!(report.enqueued, 1);
    let rest = svc.poll(a, 100).unwrap();
    assert_eq!(rest.len(), 2);
    assert_eq!(rest[0].seq, 2);
    assert_eq!(rest[1].seq, 3);
    assert_eq!(svc.total_queued_messages(), 0);
    assert_eq!(svc.total_queued_bytes(), 0);
    assert_eq!(svc.metrics().notifications_dropped, 1);
    assert_eq!(svc.metrics().notifications_drained, 3);
    assert_eq!(
        svc.poll(SessionId(999), 1),
        Err(WsError::UnknownSession(SessionId(999)))
    );
    assert!(svc.poll(a, 0).unwrap().is_empty());
}

#[test]
fn account_coalescing_when_configured() {
    let mut cfg = small_config();
    cfg.coalesce_account_notifications = true;
    let mut svc = WsService::new(cfg).unwrap();
    let a = svc.connect("a", 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    svc.publish_account(&account_event(7, 50, 1, Commitment::Processed), 1)
        .unwrap();
    let mut newer = account_event(7, 50, 2, Commitment::Processed);
    newer.state.lamports = 42;
    let report = svc.publish_account(&newer, 2).unwrap();
    assert_eq!(report.coalesced, 1);
    assert_eq!(svc.queued_messages(a), Some(1));
    let messages = svc.poll(a, 1).unwrap();
    assert!(matches!(
        &messages[0].notification,
        Notification::Account { state, .. } if state.lamports == 42
    ));
}

#[test]
fn queue_byte_cap_bounds_total_bytes() {
    // One account notification with 1 KiB data renders to ~1.6 KiB;
    // a 4 KiB session byte cap admits two, drops the third.
    let cfg = WsConfig {
        max_subscriptions_per_session: 4,
        max_queue_messages_per_session: 100,
        max_queued_messages_total: 100,
        max_queue_bytes_per_session: 4 * 1_024,
        max_queued_bytes_total: 4 * 1_024,
        max_message_bytes: 4 * 1_024,
        max_account_data_bytes: 2 * 1_024,
        ..WsConfig::default()
    };
    let mut svc = WsService::new(cfg).unwrap();
    let a = svc.connect("a", 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    let mut outcomes = Vec::new();
    for write_version in 1..=3u64 {
        let mut event = account_event(7, 50, write_version, Commitment::Processed);
        event.state.data = vec![3u8; 1_024];
        let report = svc.publish_account(&event, write_version).unwrap();
        outcomes.push((report.enqueued, report.dropped));
    }
    assert_eq!(outcomes, vec![(1, 0), (1, 0), (0, 1)]);
    assert!(svc.queued_bytes(a).unwrap() <= 4 * 1_024);
    assert_eq!(svc.queued_bytes(a), Some(svc.total_queued_bytes()));
}

#[test]
fn global_queue_cap_spans_sessions() {
    let mut cfg = small_config();
    cfg.max_queue_messages_per_session = 10;
    cfg.max_queued_messages_total = 10;
    cfg.max_subscriptions_per_session = 2;
    let mut svc = WsService::new(cfg).unwrap();
    let a = svc.connect("a", 0).unwrap();
    let b = svc.connect("b", 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    svc.subscribe(b, account_request(7, Commitment::Processed), 0)
        .unwrap();
    // Each publish enqueues 2; the global cap of 10 binds at 5.
    for write_version in 1..=6u64 {
        let report = svc
            .publish_account(
                &account_event(7, 50, write_version, Commitment::Processed),
                write_version,
            )
            .unwrap();
        if write_version <= 5 {
            assert_eq!(report.enqueued, 2, "write_version {write_version}");
        } else {
            assert_eq!(report.enqueued, 0);
            assert_eq!(report.dropped, 2);
        }
    }
    assert_eq!(svc.total_queued_messages(), 10);
}

#[test]
fn terminal_signature_evicts_oldest_non_terminal() {
    let mut cfg = small_config();
    cfg.max_queue_messages_per_session = 2;
    cfg.max_queued_messages_total = 2;
    let mut svc = WsService::new(cfg).unwrap();
    let a = svc.connect("a", 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    let sig_sub = svc
        .subscribe(a, signature_request(5, Commitment::Confirmed, false), 0)
        .unwrap();
    // Fill the queue with account notifications.
    svc.publish_account(&account_event(7, 50, 1, Commitment::Processed), 1)
        .unwrap();
    svc.publish_account(&account_event(7, 50, 2, Commitment::Processed), 2)
        .unwrap();
    assert_eq!(svc.queued_messages(a), Some(2));
    // Terminal signature evicts the oldest account message.
    let report = svc
        .publish_signature(&landed(5, 51, Commitment::Confirmed, None), 3)
        .unwrap();
    assert_eq!(report.enqueued, 1);
    assert_eq!(report.evicted, 1);
    assert_eq!(report.dropped, 0);
    assert!(report.disconnected_sessions.is_empty());
    assert!(svc.subscription(sig_sub).is_none(), "one-shot removal");
    let messages = svc.poll(a, 10).unwrap();
    assert_eq!(messages.len(), 2);
    assert!(matches!(
        messages[0].notification,
        Notification::Account {
            write_version: 2,
            ..
        }
    ));
    assert!(messages[1].notification.is_terminal_signature());
    assert_eq!(svc.metrics().notifications_evicted, 1);
}

#[test]
fn slow_consumer_disconnected_when_terminal_cannot_fit() {
    let mut cfg = small_config();
    cfg.max_queue_messages_per_session = 2;
    cfg.max_queued_messages_total = 2;
    let mut svc = WsService::new(cfg).unwrap();
    let a = svc.connect("a", 0).unwrap();
    let b = svc.connect("b", 0).unwrap();
    for seed in [5u8, 6, 7] {
        svc.subscribe(a, signature_request(seed, Commitment::Confirmed, false), 0)
            .unwrap();
    }
    svc.subscribe(b, SubscriptionRequest::Slot, 0).unwrap();
    // Two terminal notifications fill a's queue; nothing evictable.
    svc.publish_signature(&landed(5, 50, Commitment::Confirmed, None), 1)
        .unwrap();
    svc.publish_signature(&landed(6, 50, Commitment::Confirmed, None), 2)
        .unwrap();
    assert_eq!(svc.queued_messages(a), Some(2));
    // The third terminal cannot fit and must not vanish silently:
    // the session is closed as a slow consumer.
    let report = svc
        .publish_signature(&landed(7, 50, Commitment::Confirmed, None), 3)
        .unwrap();
    assert_eq!(report.enqueued, 0);
    assert_eq!(report.disconnected_sessions, vec![a]);
    assert_eq!(svc.session_info(a), None);
    assert_eq!(svc.subscription_count(), 1, "only b's slot sub remains");
    assert_eq!(svc.total_queued_messages(), 0);
    assert_eq!(svc.metrics().slow_consumer_disconnects, 1);
    // Other sessions are unaffected and keep receiving.
    let report = svc
        .publish_slot(
            SlotEvent {
                slot: 51,
                parent: 50,
                root: 40,
            },
            4,
        )
        .unwrap();
    assert_eq!(report.enqueued, 1);
    assert_eq!(svc.queued_messages(b), Some(1));
}

// ---------------------------------------------------------------------------
// Expiry, ping, disconnect cleanup
// ---------------------------------------------------------------------------

#[test]
fn idle_expiry_ping_and_activity() {
    let mut cfg = small_config();
    cfg.idle_timeout_ms = Some(10_000);
    cfg.ping_interval_ms = Some(3_000);
    let mut svc = WsService::new(cfg).unwrap();
    let a = svc.connect("a", 0).unwrap();
    let b = svc.connect("b", 0).unwrap();
    svc.subscribe(a, SubscriptionRequest::Slot, 0).unwrap();
    // Ping due after the interval with no ping sent.
    assert!(svc.sessions_due_for_ping(2_999).is_empty());
    assert_eq!(svc.sessions_due_for_ping(3_000), vec![a, b]);
    svc.mark_ping_sent(a, 3_000).unwrap();
    assert_eq!(svc.sessions_due_for_ping(3_000), vec![b]);
    // Pong counts as activity for b; a stays idle since connect.
    svc.note_pong(b, 9_000).unwrap();
    let report = svc.expire(10_000).unwrap();
    assert_eq!(report.closed_sessions.len(), 1);
    assert_eq!(report.closed_sessions[0].session_id, a);
    assert_eq!(report.closed_sessions[0].reason, CloseReason::IdleTimeout);
    assert_eq!(report.closed_sessions[0].subscriptions_removed, 1);
    assert!(svc.session_info(b).is_some());
    assert_eq!(svc.metrics().idle_disconnects, 1);
    // Explicit activity also holds a session open.
    svc.note_activity(b, 15_000).unwrap();
    assert!(svc.expire(24_999).unwrap().closed_sessions.is_empty());
    assert_eq!(svc.expire(25_000).unwrap().closed_sessions.len(), 1);
    assert_eq!(
        svc.note_activity(b, 25_001),
        Err(WsError::UnknownSession(b))
    );
}

#[test]
fn signature_ttl_expiry_only() {
    let mut cfg = small_config();
    cfg.signature_ttl_ms = Some(5_000);
    cfg.idle_timeout_ms = None;
    cfg.ping_interval_ms = None;
    let mut svc = WsService::new(cfg).unwrap();
    let a = svc.connect("a", 0).unwrap();
    let sig_sub = svc
        .subscribe(a, signature_request(5, Commitment::Confirmed, false), 0)
        .unwrap();
    svc.subscribe(a, SubscriptionRequest::Slot, 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    assert!(
        svc.expire(4_999)
            .unwrap()
            .expired_signature_subscriptions
            .is_empty()
    );
    let report = svc.expire(5_000).unwrap();
    assert_eq!(report.expired_signature_subscriptions, vec![sig_sub]);
    assert_eq!(svc.subscription_count(), 2, "slot/account subs survive");
    assert_eq!(svc.metrics().subscriptions_expired, 1);
    // A late terminal event matches nothing.
    let report = svc
        .publish_signature(&landed(5, 60, Commitment::Confirmed, None), 6_000)
        .unwrap();
    assert_eq!(report.matched, 0);
}

#[test]
fn disconnect_and_shutdown_cleanup() {
    let mut svc = WsService::new(small_config()).unwrap();
    let a = svc.connect("a", 0).unwrap();
    let b = svc.connect("b", 0).unwrap();
    svc.subscribe(a, SubscriptionRequest::Slot, 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    svc.subscribe(b, SubscriptionRequest::Slot, 0).unwrap();
    svc.publish_slot(
        SlotEvent {
            slot: 10,
            parent: 9,
            root: 5,
        },
        1,
    )
    .unwrap();
    svc.publish_account(&account_event(7, 10, 1, Commitment::Processed), 1)
        .unwrap();
    assert_eq!(svc.total_queued_messages(), 3);
    let report = svc.disconnect(a, CloseReason::ClientDisconnect).unwrap();
    assert_eq!(report.subscriptions_removed, 2);
    assert_eq!(report.queued_messages_discarded, 2);
    assert!(report.queued_bytes_discarded > 0);
    assert_eq!(svc.total_queued_messages(), 1);
    assert_eq!(svc.subscription_count(), 1);
    // b still receives; a's subjects no longer fan out to anyone.
    let report = svc
        .publish_account(&account_event(7, 11, 1, Commitment::Processed), 2)
        .unwrap();
    assert_eq!(report.matched, 0);
    let closed = svc.shutdown_all();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].session_id, b);
    assert_eq!(closed[0].reason, CloseReason::ServerShutdown);
    assert_eq!(svc.session_count(), 0);
    assert_eq!(svc.subscription_count(), 0);
    assert_eq!(svc.total_queued_messages(), 0);
    assert_eq!(svc.total_queued_bytes(), 0);
}

#[test]
fn fanout_isolation_and_method_names() {
    let mut svc = service();
    let a = svc.connect("a", 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    svc.subscribe(a, signature_request(5, Commitment::Processed, true), 0)
        .unwrap();
    // Different account / signature: no match, nothing queued.
    assert_eq!(
        svc.publish_account(&account_event(8, 50, 1, Commitment::Finalized), 1)
            .unwrap()
            .matched,
        0
    );
    assert_eq!(
        svc.publish_signature(&landed(6, 50, Commitment::Finalized, None), 1)
            .unwrap()
            .matched,
        0
    );
    assert_eq!(svc.queued_messages(a), Some(0));
    assert_eq!(SubscriptionMethod::Slot.subscribe_name(), "slotSubscribe");
    assert_eq!(
        SubscriptionMethod::Account.unsubscribe_name(),
        "accountUnsubscribe"
    );
    assert_eq!(
        SubscriptionMethod::Signature.notification_name(),
        "signatureNotification"
    );
    assert_eq!(Commitment::Finalized.as_str(), "finalized");
    assert_eq!(svc.config().max_sessions, WsConfig::default().max_sessions);
    assert_eq!(svc.session_ids(), vec![a]);
    assert_eq!(Commitment::parse("confirmed"), Some(Commitment::Confirmed));
    assert_eq!(Commitment::parse("soon"), None);
    assert!(Commitment::Processed < Commitment::Confirmed);
    assert!(Commitment::Confirmed < Commitment::Finalized);
    assert!(ws_service::WS_SERVICE_LABEL.contains("no socket"));
}

#[test]
fn evicted_account_update_can_be_republished() {
    let mut cfg = small_config();
    cfg.max_queue_messages_per_session = 2;
    cfg.max_queued_messages_total = 2;
    let mut svc = WsService::new(cfg).unwrap();
    let a = svc.connect("a", 0).unwrap();
    svc.subscribe(a, account_request(7, Commitment::Processed), 0)
        .unwrap();
    svc.subscribe(a, account_request(8, Commitment::Processed), 0)
        .unwrap();
    svc.subscribe(a, signature_request(5, Commitment::Confirmed, false), 0)
        .unwrap();
    // Fill the queue; the terminal signature then evicts account 7's
    // update, which was that subscription's latest delivered key.
    svc.publish_account(&account_event(7, 50, 1, Commitment::Processed), 1)
        .unwrap();
    svc.publish_account(&account_event(8, 50, 1, Commitment::Processed), 2)
        .unwrap();
    let report = svc
        .publish_signature(&landed(5, 51, Commitment::Confirmed, None), 3)
        .unwrap();
    assert_eq!(report.evicted, 1);
    svc.poll(a, 10).unwrap();
    // Republication is not duplicate-suppressed: it never arrived.
    let report = svc
        .publish_account(&account_event(7, 50, 1, Commitment::Processed), 4)
        .unwrap();
    assert_eq!(report.enqueued, 1);
    assert_eq!(report.duplicate_suppressed, 0);
}
