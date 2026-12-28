//! WebSocket auth lifecycle (scopes, expiry, revocation,
//! per-principal caps, bounded failure lockout) and backpressure
//! fairness (a terminal notification blocked only by global queue
//! caps must not disconnect an innocent session). In-memory model
//! only: no socket, credential, ledger, keys, or funds. Identities
//! here stand for identities a transport already authenticated.

use shc_core::ws_service::*;

fn required_auth() -> WsAuthPolicy {
    WsAuthPolicy {
        require_authenticated: true,
        max_auth_failures: 3,
        auth_failure_window_ms: 10_000,
        auth_lockout_ms: 5_000,
    }
}

fn identity(principal: &str, scopes: WsScopes) -> AuthenticatedIdentity {
    AuthenticatedIdentity::new(principal, scopes)
}

fn account_request(seed: u8) -> SubscriptionRequest {
    SubscriptionRequest::Account {
        pubkey: [seed; 32],
        commitment: Commitment::Processed,
        encoding: AccountEncoding::Base64,
    }
}

fn signature_request(seed: u8) -> SubscriptionRequest {
    SubscriptionRequest::Signature {
        signature: [seed; 64],
        commitment: Commitment::Confirmed,
        enable_received_notification: false,
    }
}

fn account_event(seed: u8, write_version: u64) -> AccountEvent {
    AccountEvent {
        account: [seed; 32],
        slot: 50,
        write_version,
        commitment: Commitment::Processed,
        state: AccountState {
            lamports: 1,
            owner: [9u8; 32],
            executable: false,
            rent_epoch: 0,
            data: vec![1, 2, 3],
        },
    }
}

fn landed(seed: u8) -> SignatureEvent {
    SignatureEvent {
        signature: [seed; 64],
        slot: 51,
        commitment: Commitment::Confirmed,
        kind: SignatureEventKind::Landed { err: None },
    }
}

#[test]
fn require_authenticated_refuses_anonymous_and_binds_principal() {
    let mut svc = WsService::new_with_auth(WsConfig::default(), required_auth()).unwrap();
    assert_eq!(
        svc.connect("alice", 0),
        Err(WsError::AuthenticationRequired)
    );
    let session = svc
        .connect_authenticated(identity("alice", WsScopes::SLOT), 0)
        .unwrap();
    let info = svc.session_info(session).unwrap();
    assert_eq!(info.client_id, "alice");
    assert_eq!(info.principal_id.as_deref(), Some("alice"));
    assert_eq!(info.scopes, Some(WsScopes::SLOT));
    assert_eq!(svc.metrics().authenticated_sessions_opened, 1);
    assert_eq!(svc.metrics().sessions_opened, 1);
}

#[test]
fn anonymous_public_default_is_unchanged() {
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    assert!(!svc.auth_policy().require_authenticated);
    let session = svc.connect("anyone", 0).unwrap();
    assert_eq!(svc.session_info(session).unwrap().principal_id, None);
    svc.subscribe(session, SubscriptionRequest::Slot, 0)
        .unwrap();
    svc.subscribe(session, account_request(7), 0).unwrap();
    svc.subscribe(session, signature_request(5), 0).unwrap();
}

#[test]
fn scopes_gate_each_subscription_family_without_poisoning_clock() {
    let mut svc = WsService::new_with_auth(WsConfig::default(), required_auth()).unwrap();
    let session = svc
        .connect_authenticated(identity("slot-only", WsScopes::SLOT), 0)
        .unwrap();
    assert_eq!(
        svc.subscribe(session, account_request(7), 10_000),
        Err(WsError::ScopeDenied {
            method: SubscriptionMethod::Account
        })
    );
    assert_eq!(
        svc.subscribe(session, signature_request(5), 10_000),
        Err(WsError::ScopeDenied {
            method: SubscriptionMethod::Signature
        })
    );
    // Denied subscribes at t=10_000 did not commit the clock.
    svc.subscribe(session, SubscriptionRequest::Slot, 1)
        .unwrap();
    // Combined scopes allow exactly their families.
    let both = svc
        .connect_authenticated(identity("both", WsScopes::ACCOUNT | WsScopes::SIGNATURE), 2)
        .unwrap();
    svc.subscribe(both, account_request(7), 2).unwrap();
    svc.subscribe(both, signature_request(5), 2).unwrap();
    assert!(matches!(
        svc.subscribe(both, SubscriptionRequest::Slot, 2),
        Err(WsError::ScopeDenied { .. })
    ));
}

#[test]
fn invalid_identities_and_policies_are_refused() {
    let mut svc = WsService::new_with_auth(WsConfig::default(), required_auth()).unwrap();
    for bad in [
        identity("", WsScopes::ALL),
        identity("bad\nname", WsScopes::ALL),
        identity(&"x".repeat(MAX_CLIENT_ID_BYTES + 1), WsScopes::ALL),
        identity("noscopes", WsScopes::NONE),
        identity("zero", WsScopes::ALL).with_max_sessions(0),
        identity("zero", WsScopes::ALL).with_max_subscriptions_per_session(0),
        identity("huge", WsScopes::ALL).with_max_sessions(HARD_MAX_SESSIONS + 1),
    ] {
        assert!(
            matches!(
                svc.connect_authenticated(bad, 0),
                Err(WsError::InvalidIdentity(_))
            ),
            "identity must be refused"
        );
    }
    assert_eq!(svc.session_count(), 0);
    for policy in [
        WsAuthPolicy {
            max_auth_failures: 0,
            ..required_auth()
        },
        WsAuthPolicy {
            auth_failure_window_ms: 10,
            ..required_auth()
        },
        WsAuthPolicy {
            auth_lockout_ms: 0,
            ..required_auth()
        },
    ] {
        assert!(matches!(
            WsService::new_with_auth(WsConfig::default(), policy),
            Err(WsError::InvalidConfig(_))
        ));
    }
}

#[test]
fn identity_expiry_blocks_connect_and_subscribe_then_expire_closes() {
    let cfg = WsConfig {
        idle_timeout_ms: None,
        ping_interval_ms: None,
        ..WsConfig::default()
    };
    let mut svc = WsService::new_with_auth(cfg, required_auth()).unwrap();
    // Already expired at connect.
    assert_eq!(
        svc.connect_authenticated(identity("late", WsScopes::ALL).with_expiry_ms(100), 100),
        Err(WsError::AuthenticationExpired)
    );
    let session = svc
        .connect_authenticated(identity("alice", WsScopes::ALL).with_expiry_ms(1_000), 0)
        .unwrap();
    svc.subscribe(session, SubscriptionRequest::Slot, 999)
        .unwrap();
    // At expiry, even re-subscribing the existing subscription is
    // refused; activity does not extend identity expiry.
    svc.note_activity(session, 999).unwrap();
    assert_eq!(
        svc.subscribe(session, SubscriptionRequest::Slot, 1_000),
        Err(WsError::AuthenticationExpired)
    );
    let report = svc.expire(1_000).unwrap();
    assert_eq!(report.closed_sessions.len(), 1);
    assert_eq!(report.closed_sessions[0].reason, CloseReason::AuthExpired);
    assert_eq!(report.closed_sessions[0].subscriptions_removed, 1);
    assert_eq!(svc.session_count(), 0);
    assert_eq!(svc.metrics().auth_expired_disconnects, 1);
}

#[test]
fn revocation_closes_sessions_blocks_reconnect_and_can_clear() {
    let mut svc = WsService::new_with_auth(WsConfig::default(), required_auth()).unwrap();
    let a = svc
        .connect_authenticated(identity("alice", WsScopes::ALL), 0)
        .unwrap();
    let b = svc
        .connect_authenticated(identity("alice", WsScopes::ALL), 0)
        .unwrap();
    let other = svc
        .connect_authenticated(identity("bob", WsScopes::ALL), 0)
        .unwrap();
    svc.subscribe(a, SubscriptionRequest::Slot, 0).unwrap();
    let closed = svc.revoke_principal("alice", 10).unwrap();
    assert_eq!(closed.len(), 2);
    assert!(closed.iter().all(|r| r.reason == CloseReason::AuthRevoked));
    assert!(svc.session_info(a).is_none() && svc.session_info(b).is_none());
    assert!(svc.session_info(other).is_some());
    assert!(svc.is_principal_revoked("alice"));
    assert_eq!(
        svc.connect_authenticated(identity("alice", WsScopes::ALL), 11),
        Err(WsError::AuthenticationRevoked)
    );
    assert_eq!(svc.metrics().auth_revoked_disconnects, 2);
    assert!(svc.clear_principal_revocation("alice"));
    assert!(!svc.clear_principal_revocation("alice"));
    svc.connect_authenticated(identity("alice", WsScopes::ALL), 12)
        .unwrap();
}

#[test]
fn per_principal_caps_only_tighten_service_caps() {
    let cfg = WsConfig {
        max_sessions_per_client: 4,
        max_subscriptions_per_session: 8,
        ..WsConfig::default()
    };
    let mut svc = WsService::new_with_auth(cfg, required_auth()).unwrap();
    let capped = identity("capped", WsScopes::ALL)
        .with_max_sessions(1)
        .with_max_subscriptions_per_session(2);
    let session = svc.connect_authenticated(capped.clone(), 0).unwrap();
    assert_eq!(
        svc.connect_authenticated(capped, 0),
        Err(WsError::SessionLimitReached)
    );
    svc.subscribe(session, SubscriptionRequest::Slot, 0)
        .unwrap();
    svc.subscribe(session, account_request(7), 0).unwrap();
    assert_eq!(
        svc.subscribe(session, account_request(8), 0),
        Err(WsError::SubscriptionLimitReached { scope: "session" })
    );
    // A cap above the service cap does not loosen it.
    let mut svc = WsService::new_with_auth(cfg, required_auth()).unwrap();
    for _ in 0..4 {
        svc.connect_authenticated(identity("wide", WsScopes::ALL).with_max_sessions(100), 0)
            .unwrap();
    }
    assert_eq!(
        svc.connect_authenticated(identity("wide", WsScopes::ALL).with_max_sessions(100), 0),
        Err(WsError::SessionLimitReached)
    );
}

#[test]
fn auth_failure_lockout_lifecycle() {
    let mut svc = WsService::new_with_auth(WsConfig::default(), required_auth()).unwrap();
    assert!(!svc.note_auth_failure("alice", 0).unwrap());
    assert!(!svc.note_auth_failure("alice", 1).unwrap());
    // A successful authenticated connect clears the failure count.
    let session = svc
        .connect_authenticated(identity("alice", WsScopes::ALL), 2)
        .unwrap();
    svc.disconnect(session, CloseReason::ClientDisconnect);
    assert!(!svc.note_auth_failure("alice", 3).unwrap());
    assert!(!svc.note_auth_failure("alice", 4).unwrap());
    assert!(
        svc.note_auth_failure("alice", 5).unwrap(),
        "third failure locks"
    );
    assert_eq!(svc.metrics().auth_lockouts, 1);
    // Locked: authenticated and anonymous connects both refused.
    assert_eq!(
        svc.connect_authenticated(identity("alice", WsScopes::ALL), 6),
        Err(WsError::AuthenticationLockedOut {
            retry_after_ms: 4_999
        })
    );
    // Failures during lockout do not extend it.
    assert!(svc.note_auth_failure("alice", 4_000).unwrap());
    assert_eq!(
        svc.connect_authenticated(identity("alice", WsScopes::ALL), 5_004),
        Err(WsError::AuthenticationLockedOut { retry_after_ms: 1 })
    );
    // Lockout was 5_000 ms from t=5; at t=5_005 it has lapsed.
    svc.connect_authenticated(identity("alice", WsScopes::ALL), 5_005)
        .unwrap();
    // Other labels were never affected.
    svc.connect_authenticated(identity("bob", WsScopes::ALL), 5_005)
        .unwrap();
}

#[test]
fn auth_failures_outside_window_do_not_accumulate() {
    let mut svc = WsService::new_with_auth(WsConfig::default(), required_auth()).unwrap();
    assert!(!svc.note_auth_failure("alice", 0).unwrap());
    assert!(!svc.note_auth_failure("alice", 1).unwrap());
    // Window is 10_000 ms from the first failure; this starts fresh.
    assert!(!svc.note_auth_failure("alice", 10_000).unwrap());
    assert!(!svc.note_auth_failure("alice", 10_001).unwrap());
    svc.connect_authenticated(identity("alice", WsScopes::ALL), 10_002)
        .unwrap();
}

#[test]
fn auth_failure_registry_is_bounded_and_never_evicts_lockouts() {
    let policy = WsAuthPolicy {
        require_authenticated: false,
        max_auth_failures: 1,
        auth_failure_window_ms: 60_000,
        auth_lockout_ms: 60_000,
    };
    let mut svc = WsService::new_with_auth(WsConfig::default(), policy).unwrap();
    // Fill the registry with active lockouts.
    for i in 0..HARD_MAX_AUTH_FAILURE_ENTRIES {
        assert!(svc.note_auth_failure(&format!("k{i}"), 0).unwrap());
    }
    // A new label beyond the cap is not tracked (bounded memory),
    // and flooding it cannot flush an existing lockout.
    assert!(!svc.note_auth_failure("overflow", 1).unwrap());
    assert!(matches!(
        svc.connect("k0", 1),
        Err(WsError::AuthenticationLockedOut { .. })
    ));
    svc.connect("overflow", 1).unwrap();
}

#[test]
fn terminal_blocked_only_by_global_caps_retains_subscription() {
    let cfg = WsConfig {
        max_subscriptions_per_session: 4,
        max_subscriptions_total: 8,
        max_queue_messages_per_session: 2,
        max_queued_messages_total: 2,
        ..WsConfig::default()
    };
    let mut svc = WsService::new(cfg).unwrap();
    let noisy = svc.connect("noisy", 0).unwrap();
    let victim = svc.connect("victim", 0).unwrap();
    svc.subscribe(noisy, account_request(7), 0).unwrap();
    let sig_sub = svc.subscribe(victim, signature_request(5), 0).unwrap();
    // Noisy session fills the *global* queue; victim's queue is empty.
    svc.publish_account(&account_event(7, 1), 1).unwrap();
    svc.publish_account(&account_event(7, 2), 2).unwrap();
    assert_eq!(svc.total_queued_messages(), 2);
    assert_eq!(svc.queued_messages(victim), Some(0));

    let report = svc.publish_signature(&landed(5), 3).unwrap();
    assert_eq!(report.enqueued, 0);
    assert_eq!(report.undeliverable_terminal, 1);
    assert!(report.disconnected_sessions.is_empty());
    assert!(svc.session_info(victim).is_some(), "innocent session kept");
    assert!(svc.subscription(sig_sub).is_some(), "subscription retained");
    assert_eq!(svc.metrics().slow_consumer_disconnects, 0);

    // Once global room frees, republication delivers and terminates.
    svc.poll(noisy, 10).unwrap();
    let report = svc.publish_signature(&landed(5), 4).unwrap();
    assert_eq!(report.enqueued, 1);
    assert_eq!(report.terminated_subscriptions, 1);
    assert!(svc.subscription(sig_sub).is_none());
    let messages = svc.poll(victim, 10).unwrap();
    assert_eq!(messages.len(), 1);
    assert!(messages[0].notification.is_terminal_signature());
}

#[test]
fn terminal_blocked_by_own_full_queue_still_disconnects_slow_consumer() {
    let cfg = WsConfig {
        max_subscriptions_per_session: 4,
        max_subscriptions_total: 8,
        max_queue_messages_per_session: 1,
        max_queued_messages_total: 8,
        ..WsConfig::default()
    };
    let mut svc = WsService::new(cfg).unwrap();
    let slow = svc.connect("slow", 0).unwrap();
    svc.subscribe(slow, signature_request(5), 0).unwrap();
    svc.subscribe(slow, signature_request(6), 0).unwrap();
    svc.publish_signature(&landed(5), 1).unwrap();
    // Own queue holds a non-evictable terminal; second terminal
    // cannot fit -> slow-consumer disconnect, named in the report.
    let report = svc.publish_signature(&landed(6), 2).unwrap();
    assert_eq!(report.disconnected_sessions, vec![slow]);
    assert_eq!(report.undeliverable_terminal, 0);
    assert!(svc.session_info(slow).is_none());
}

#[test]
fn resubscribe_renews_signature_ttl() {
    let cfg = WsConfig {
        signature_ttl_ms: Some(5_000),
        idle_timeout_ms: None,
        ping_interval_ms: None,
        ..WsConfig::default()
    };
    let mut svc = WsService::new(cfg).unwrap();
    let session = svc.connect("a", 0).unwrap();
    let sub = svc.subscribe(session, signature_request(5), 0).unwrap();
    // Reaffirm just before the original deadline.
    assert_eq!(
        svc.subscribe(session, signature_request(5), 4_999).unwrap(),
        sub
    );
    assert!(
        svc.expire(5_000)
            .unwrap()
            .expired_signature_subscriptions
            .is_empty(),
        "renewed TTL survives the original deadline"
    );
    assert_eq!(
        svc.expire(9_999).unwrap().expired_signature_subscriptions,
        vec![sub]
    );
}

#[test]
fn unsubscribe_purges_queued_notifications_and_reclaims_budget() {
    let mut svc = WsService::new(WsConfig::default()).unwrap();
    let session = svc.connect("a", 0).unwrap();
    let sub = svc.subscribe(session, account_request(7), 0).unwrap();
    svc.publish_account(&account_event(7, 1), 1).unwrap();
    assert_eq!(svc.total_queued_messages(), 1);
    assert!(svc.total_queued_bytes() > 0);
    assert!(svc.unsubscribe(session, sub));
    assert_eq!(svc.queued_messages(session), Some(0));
    assert_eq!(svc.total_queued_messages(), 0);
    assert_eq!(svc.total_queued_bytes(), 0);
}
