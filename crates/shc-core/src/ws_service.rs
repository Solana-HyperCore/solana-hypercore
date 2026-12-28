//! WebSocket subscription *service model* for Solana Hypercore.
//!
//! Scope, exactly: transport-agnostic session and subscription
//! lifecycle, bounded per-session outbound queues with a deterministic
//! backpressure policy, and typed slot / account / signature
//! notification fan-out with Solana-shaped JSON rendering. A caller
//! (the coordinator's real WebSocket transport) owns sockets, TLS,
//! framing, ping/pong wire bytes, and actually writing messages; this
//! module opens no socket, contacts no peer, reads no ledger, holds
//! no keys, and moves no funds. Chain events and time are supplied by
//! the caller: every mutating call that needs time takes a monotonic
//! `now_ms`, and a regressing clock is rejected instead of guessed at.
//!
//! Relationship to `rpc_service`: that module models JSON-RPC request
//! parsing and notification payloads. This module is the deeper
//! session layer underneath a real transport — who is connected, what
//! each session subscribed to, what is still queued for it, and what
//! happens when a consumer is too slow. Notification JSON shapes here
//! follow the same Solana conventions and are *modelled*, not
//! differential-verified against a pinned reference client.
//!
//! Backpressure policy (deterministic, never silent):
//! - Slot notifications coalesce by default: an undelivered slot
//!   notification for a subscription is replaced in place by the
//!   newer slot, because a stale slot has no value once a newer one
//!   exists. Account notifications coalesce only if configured,
//!   because intermediate account states can matter.
//! - A non-terminal notification that does not fit the session queue
//!   (message-count or byte cap, per-session or global) is dropped
//!   newest-first and counted in the [`PublishReport`] and metrics.
//!   Account drops do not mark the update as delivered, so the same
//!   update republished at a higher commitment can still land.
//! - A terminal signature notification is never silently dropped: it
//!   evicts the oldest non-terminal queued message in its own
//!   session to make room. If its own queue is full of
//!   non-evictable messages the session is closed as a slow
//!   consumer and named in the report. If it is blocked only by
//!   global caps other sessions filled, the session is kept, the
//!   subscription retained, and the terminal counted
//!   `undeliverable_terminal` for republication. Signature
//!   subscriptions are one-shot: a delivered terminal notification
//!   removes the subscription.
//!
//! Every bound is validated against a hard cap, ids are monotonic and
//! never reused (a stale unsubscribe cannot kill a newer
//! subscription), and no input can panic this module. Until a real
//! transport is wired and verified, the honest label is
//! [`WS_SERVICE_LABEL`].
//!
//! Authentication boundary, exactly: this module holds no credential
//! and verifies none. The transport verifies the credential (API
//! key, JWT, mTLS, ...) and only then hands this module an
//! [`AuthenticatedIdentity`]; everything downstream of that handoff
//! is enforced here — per-method scopes, identity expiry, principal
//! revocation, per-principal session/subscription caps, and bounded
//! auth-failure lockout. A label is either anonymous or
//! authenticated, never both: an anonymous session squatting on a
//! label is evicted when the authenticated principal connects.
//! Subscribe churn is op-rate bounded per session
//! ([`MAX_SUBSCRIBE_OPS_PER_SESSION_WINDOW`]). [`WsService::new`]
//! keeps the historical
//! anonymous-public behaviour; [`WsService::new_with_auth`] with
//! `require_authenticated` refuses anonymous sessions. A caller that
//! fabricates an identity without verifying a credential has broken
//! its own side of the boundary; nothing here can detect that.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::sync::Arc;

/// Honest scope label for anything built on this module.
pub const WS_SERVICE_LABEL: &str = "WebSocket subscription service model only: \
    bounded sessions, subscriptions, and outbound queues with caller-supplied \
    events and clock; no socket, no TLS, no framing, no peer contacted, no \
    ledger read, no keys, no funds";

/// Hard cap on simultaneous sessions.
pub const HARD_MAX_SESSIONS: usize = 16_384;
/// Hard cap on subscriptions held by one session.
pub const HARD_MAX_SUBSCRIPTIONS_PER_SESSION: usize = 4_096;
/// Hard cap on live subscriptions across all sessions.
pub const HARD_MAX_SUBSCRIPTIONS_TOTAL: usize = 65_536;
/// Hard cap on queued outbound messages for one session.
pub const HARD_MAX_QUEUE_MESSAGES_PER_SESSION: usize = 8_192;
/// Hard cap on queued outbound messages across all sessions.
pub const HARD_MAX_QUEUED_MESSAGES_TOTAL: usize = 262_144;
/// Hard cap on queued outbound bytes for one session.
pub const HARD_MAX_QUEUE_BYTES_PER_SESSION: usize = 64 * 1_024 * 1_024;
/// Hard cap on queued outbound bytes across all sessions.
pub const HARD_MAX_QUEUED_BYTES_TOTAL: usize = 512 * 1_024 * 1_024;
/// Hard cap on one rendered notification message.
pub const HARD_MAX_MESSAGE_BYTES: usize = 4 * 1_024 * 1_024;
/// Hard cap on account data embedded in one notification.
pub const HARD_MAX_ACCOUNT_DATA_BYTES: usize = 1_024 * 1_024;
/// Hard cap on a signature error string embedded in a notification.
pub const MAX_SIGNATURE_ERROR_BYTES: usize = 1_024;
/// Hard cap on a client-id label.
pub const MAX_CLIENT_ID_BYTES: usize = 128;
/// Hard cap on messages returned by one [`WsService::poll`] call.
pub const HARD_MAX_POLL_BATCH: usize = 1_024;
/// Hard cap on live requeue leases across all sessions. Per-session
/// lease memory was already bounded, but the sum over up to
/// [`HARD_MAX_SESSIONS`] sessions was not: poll/refill cycles could
/// accumulate lease records far beyond the global queue caps.
/// At the cap the oldest lease of the polling session is expired
/// first; a session with no lease to expire drains lease-less
/// (messages delivered, just not requeueable) rather than growing
/// lease state past the cap.
pub const HARD_MAX_OUTSTANDING_LEASES: usize = HARD_MAX_QUEUED_MESSAGES_TOTAL;
/// Hard cap on revoked principals remembered at once. Revoking a
/// new principal beyond this is refused, never silently forgotten
/// (which would re-admit a revoked principal).
pub const HARD_MAX_REVOKED_PRINCIPALS: usize = 16_384;
/// Hard cap on auth-failure records tracked at once. Failure
/// records for new keys beyond this are not tracked (bounded
/// memory beats perfect lockout accounting); active lockouts are
/// never evicted to make room, so an attacker cannot flush their
/// own lockout by flooding fresh keys.
pub const HARD_MAX_AUTH_FAILURE_ENTRIES: usize = 4_096;
/// Subscribe operations (including idempotent re-subscribes) one
/// session may complete per [`SUBSCRIBE_RATE_WINDOW_MS`]. Session
/// and subscription caps bound live state, not churn: without an
/// op-rate bound one session can cycle subscribe/unsubscribe
/// without limit and burn fan-out bookkeeping CPU. The cap is far
/// above the per-session subscription hard cap, so filling a
/// session in one window is never refused.
pub const MAX_SUBSCRIBE_OPS_PER_SESSION_WINDOW: usize = 8_192;
/// Window for [`MAX_SUBSCRIBE_OPS_PER_SESSION_WINDOW`].
pub const SUBSCRIBE_RATE_WINDOW_MS: u64 = 60_000;

// ---------------------------------------------------------------------------
// Configuration.
// ---------------------------------------------------------------------------

/// Service bounds. All fields are validated against hard caps by
/// [`WsConfig::validate`]; [`WsService::new`] refuses invalid config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsConfig {
    pub max_sessions: usize,
    /// Sessions one client_id may hold at once.
    pub max_sessions_per_client: usize,
    pub max_subscriptions_per_session: usize,
    pub max_subscriptions_total: usize,
    pub max_queue_messages_per_session: usize,
    pub max_queued_messages_total: usize,
    pub max_queue_bytes_per_session: usize,
    pub max_queued_bytes_total: usize,
    /// Largest single rendered notification accepted into a queue.
    pub max_message_bytes: usize,
    /// Largest account data payload accepted for fan-out.
    pub max_account_data_bytes: usize,
    /// Close a session with no inbound activity for this long.
    /// `None` disables idle expiry (transport owns liveness).
    pub idle_timeout_ms: Option<u64>,
    /// A session is due a ping after this long without one.
    /// `None` disables ping scheduling hints.
    pub ping_interval_ms: Option<u64>,
    /// Expire signature subscriptions this long after creation if no
    /// terminal event arrived. `None` keeps them until unsubscribe
    /// or disconnect. Expiry is counted/reported, never notified
    /// (Solana sends no expiry notification to invent here).
    pub signature_ttl_ms: Option<u64>,
    /// Replace an undelivered slot notification with the newer slot.
    pub coalesce_slot_notifications: bool,
    /// Replace an undelivered account notification with the newer
    /// state for the same subscription. Off by default.
    pub coalesce_account_notifications: bool,
}

impl Default for WsConfig {
    fn default() -> Self {
        WsConfig {
            max_sessions: 1_024,
            max_sessions_per_client: 16,
            max_subscriptions_per_session: 64,
            max_subscriptions_total: 8_192,
            max_queue_messages_per_session: 256,
            max_queued_messages_total: 65_536,
            max_queue_bytes_per_session: 1_024 * 1_024,
            max_queued_bytes_total: 64 * 1_024 * 1_024,
            max_message_bytes: 256 * 1_024,
            max_account_data_bytes: 64 * 1_024,
            idle_timeout_ms: Some(60_000),
            ping_interval_ms: Some(20_000),
            signature_ttl_ms: Some(120_000),
            coalesce_slot_notifications: true,
            coalesce_account_notifications: false,
        }
    }
}

impl WsConfig {
    pub fn validate(&self) -> Result<(), WsError> {
        let bad = |reason: &'static str| Err(WsError::InvalidConfig(reason));
        if self.max_sessions == 0 || self.max_sessions > HARD_MAX_SESSIONS {
            return bad("max_sessions out of bounds");
        }
        if self.max_sessions_per_client == 0 || self.max_sessions_per_client > HARD_MAX_SESSIONS {
            return bad("max_sessions_per_client out of bounds");
        }
        if self.max_subscriptions_per_session == 0
            || self.max_subscriptions_per_session > HARD_MAX_SUBSCRIPTIONS_PER_SESSION
        {
            return bad("max_subscriptions_per_session out of bounds");
        }
        if self.max_subscriptions_total == 0
            || self.max_subscriptions_total > HARD_MAX_SUBSCRIPTIONS_TOTAL
            || self.max_subscriptions_total < self.max_subscriptions_per_session
        {
            return bad("max_subscriptions_total out of bounds");
        }
        if self.max_queue_messages_per_session == 0
            || self.max_queue_messages_per_session > HARD_MAX_QUEUE_MESSAGES_PER_SESSION
        {
            return bad("max_queue_messages_per_session out of bounds");
        }
        if self.max_queued_messages_total < self.max_queue_messages_per_session
            || self.max_queued_messages_total > HARD_MAX_QUEUED_MESSAGES_TOTAL
        {
            return bad("max_queued_messages_total out of bounds");
        }
        if self.max_message_bytes < 512 || self.max_message_bytes > HARD_MAX_MESSAGE_BYTES {
            return bad("max_message_bytes out of bounds");
        }
        if self.max_account_data_bytes > HARD_MAX_ACCOUNT_DATA_BYTES {
            return bad("max_account_data_bytes out of bounds");
        }
        // Worst-case encoded account data (base58 expands ~1.37x,
        // base64 ~1.34x) plus JSON overhead must fit one message, or
        // every maximal account notification would be undeliverable.
        let encoded_worst = self
            .max_account_data_bytes
            .saturating_mul(140)
            .saturating_div(100)
            .saturating_add(512);
        if encoded_worst > self.max_message_bytes {
            return bad("max_account_data_bytes encoded size exceeds max_message_bytes");
        }
        if self.max_queue_bytes_per_session < self.max_message_bytes
            || self.max_queue_bytes_per_session > HARD_MAX_QUEUE_BYTES_PER_SESSION
        {
            return bad("max_queue_bytes_per_session out of bounds");
        }
        if self.max_queued_bytes_total < self.max_queue_bytes_per_session
            || self.max_queued_bytes_total > HARD_MAX_QUEUED_BYTES_TOTAL
        {
            return bad("max_queued_bytes_total out of bounds");
        }
        if let Some(idle) = self.idle_timeout_ms
            && idle < 1_000
        {
            return bad("idle_timeout_ms below minimum");
        }
        if let Some(ping) = self.ping_interval_ms {
            if ping < 100 {
                return bad("ping_interval_ms below minimum");
            }
            if let Some(idle) = self.idle_timeout_ms
                && ping >= idle
            {
                return bad("ping_interval_ms must be below idle_timeout_ms");
            }
        }
        if let Some(ttl) = self.signature_ttl_ms
            && ttl < 1_000
        {
            return bad("signature_ttl_ms below minimum");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Authentication / authorization model.
// ---------------------------------------------------------------------------

/// Which subscription families an authenticated identity may use.
/// Bitflags; combine with `|`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct WsScopes(u8);

impl WsScopes {
    pub const NONE: WsScopes = WsScopes(0);
    pub const SLOT: WsScopes = WsScopes(0b001);
    pub const ACCOUNT: WsScopes = WsScopes(0b010);
    pub const SIGNATURE: WsScopes = WsScopes(0b100);
    pub const ALL: WsScopes = WsScopes(0b111);

    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    pub fn allows(&self, method: SubscriptionMethod) -> bool {
        let bit = match method {
            SubscriptionMethod::Slot => WsScopes::SLOT,
            SubscriptionMethod::Account => WsScopes::ACCOUNT,
            SubscriptionMethod::Signature => WsScopes::SIGNATURE,
        };
        self.0 & bit.0 != 0
    }
}

impl std::ops::BitOr for WsScopes {
    type Output = WsScopes;
    fn bitor(self, rhs: WsScopes) -> WsScopes {
        WsScopes(self.0 | rhs.0)
    }
}

impl fmt::Debug for WsScopes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names = Vec::new();
        if self.allows(SubscriptionMethod::Slot) {
            names.push("slot");
        }
        if self.allows(SubscriptionMethod::Account) {
            names.push("account");
        }
        if self.allows(SubscriptionMethod::Signature) {
            names.push("signature");
        }
        write!(f, "WsScopes({})", names.join("|"))
    }
}

/// An identity the *transport* has already authenticated (see the
/// module docs for the boundary). `principal_id` becomes the
/// session's `client_id`, so an authenticated session cannot pose
/// under a different label for per-client limits. Optional caps
/// only ever tighten the service-wide config, never loosen it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedIdentity {
    pub principal_id: String,
    pub scopes: WsScopes,
    /// Identity expiry instant; subscribing at/after it is refused
    /// and [`WsService::expire`] closes the session. `None` = the
    /// credential does not expire (revocation still applies).
    pub expires_ms: Option<u64>,
    pub max_sessions: Option<usize>,
    pub max_subscriptions_per_session: Option<usize>,
}

impl AuthenticatedIdentity {
    pub fn new(principal_id: impl Into<String>, scopes: WsScopes) -> Self {
        AuthenticatedIdentity {
            principal_id: principal_id.into(),
            scopes,
            expires_ms: None,
            max_sessions: None,
            max_subscriptions_per_session: None,
        }
    }

    pub fn with_expiry_ms(mut self, expires_ms: u64) -> Self {
        self.expires_ms = Some(expires_ms);
        self
    }

    pub fn with_max_sessions(mut self, max_sessions: usize) -> Self {
        self.max_sessions = Some(max_sessions);
        self
    }

    pub fn with_max_subscriptions_per_session(mut self, cap: usize) -> Self {
        self.max_subscriptions_per_session = Some(cap);
        self
    }

    fn validate(&self) -> Result<(), WsError> {
        if !valid_label(&self.principal_id) {
            return Err(WsError::InvalidIdentity("principal_id out of bounds"));
        }
        if self.scopes.is_empty() {
            return Err(WsError::InvalidIdentity("scopes must not be empty"));
        }
        if self
            .max_sessions
            .is_some_and(|cap| cap == 0 || cap > HARD_MAX_SESSIONS)
        {
            return Err(WsError::InvalidIdentity("max_sessions out of bounds"));
        }
        if self
            .max_subscriptions_per_session
            .is_some_and(|cap| cap == 0 || cap > HARD_MAX_SUBSCRIPTIONS_PER_SESSION)
        {
            return Err(WsError::InvalidIdentity(
                "max_subscriptions_per_session out of bounds",
            ));
        }
        Ok(())
    }
}

/// Service-wide authentication policy. The default is the
/// historical public model: anonymous sessions allowed with all
/// scopes. Set `require_authenticated` to refuse them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsAuthPolicy {
    pub require_authenticated: bool,
    /// Failures inside `auth_failure_window_ms` that trigger a
    /// lockout of that client/principal label.
    pub max_auth_failures: u32,
    pub auth_failure_window_ms: u64,
    /// How long a lockout lasts. Failures during a lockout do not
    /// extend it, so a label cannot be locked out forever by a
    /// third party failing auth under its name.
    pub auth_lockout_ms: u64,
}

impl Default for WsAuthPolicy {
    fn default() -> Self {
        WsAuthPolicy {
            require_authenticated: false,
            max_auth_failures: 5,
            auth_failure_window_ms: 60_000,
            auth_lockout_ms: 60_000,
        }
    }
}

impl WsAuthPolicy {
    pub fn validate(&self) -> Result<(), WsError> {
        let bad = |reason: &'static str| Err(WsError::InvalidConfig(reason));
        if self.max_auth_failures == 0 || self.max_auth_failures > 1_000 {
            return bad("max_auth_failures out of bounds");
        }
        if !(1_000..=86_400_000).contains(&self.auth_failure_window_ms) {
            return bad("auth_failure_window_ms out of bounds");
        }
        if !(1_000..=86_400_000).contains(&self.auth_lockout_ms) {
            return bad("auth_lockout_ms out of bounds");
        }
        Ok(())
    }
}

/// A bounded label (client id / principal id): printable
/// non-space ASCII, the same identity charset as the RPC client
/// id and the TPU source id, so one principal label means the
/// same thing across all three services and cannot alias another
/// label through whitespace/unicode rendering.
fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_CLIENT_ID_BYTES
        && label.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

// ---------------------------------------------------------------------------
// Errors and metrics.
// ---------------------------------------------------------------------------

/// Why an operation was refused. Publish-time backpressure outcomes
/// are not errors; they are reported in [`PublishReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsError {
    InvalidConfig(&'static str),
    InvalidClientId,
    SessionLimitReached,
    UnknownSession(SessionId),
    /// `scope` is `"session"` or `"total"`.
    SubscriptionLimitReached {
        scope: &'static str,
    },
    InvalidEvent(&'static str),
    MessageTooLarge {
        bytes: usize,
        cap: usize,
    },
    ClockRegression {
        last_ms: u64,
        now_ms: u64,
    },
    IdExhausted(&'static str),
    /// Anonymous connect while the policy requires authentication.
    AuthenticationRequired,
    /// Identity malformed (label, empty scopes, or caps).
    InvalidIdentity(&'static str),
    /// Identity expired at connect or subscribe time.
    AuthenticationExpired,
    /// Principal is on the revocation list.
    AuthenticationRevoked,
    /// Label is in auth-failure lockout for this much longer.
    AuthenticationLockedOut {
        retry_after_ms: u64,
    },
    /// Identity's scopes do not cover this subscription family.
    ScopeDenied {
        method: SubscriptionMethod,
    },
    /// A bounded auth registry (revocations) is full.
    AuthStateLimitReached,
    /// Subscribe-op rate bound for this session; retry after the
    /// current window rolls over.
    RateLimited {
        retry_after_ms: u64,
    },
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WsError::InvalidConfig(reason) => write!(f, "invalid WebSocket config: {reason}"),
            WsError::InvalidClientId => write!(f, "invalid client id"),
            WsError::SessionLimitReached => write!(f, "session limit reached for this node"),
            WsError::UnknownSession(id) => write!(f, "unknown session {}", id.0),
            WsError::SubscriptionLimitReached { scope } => {
                write!(f, "subscription limit reached ({scope})")
            }
            WsError::InvalidEvent(reason) => write!(f, "invalid event: {reason}"),
            WsError::MessageTooLarge { bytes, cap } => {
                write!(f, "message of {bytes} bytes exceeds cap of {cap} bytes")
            }
            WsError::ClockRegression { last_ms, now_ms } => {
                write!(f, "clock regression: last {last_ms} ms, now {now_ms} ms")
            }
            WsError::IdExhausted(what) => write!(f, "{what} id space exhausted"),
            WsError::AuthenticationRequired => {
                write!(f, "authentication required for this service")
            }
            WsError::InvalidIdentity(reason) => write!(f, "invalid identity: {reason}"),
            WsError::AuthenticationExpired => write!(f, "authenticated identity expired"),
            WsError::AuthenticationRevoked => write!(f, "principal revoked"),
            WsError::AuthenticationLockedOut { retry_after_ms } => {
                write!(
                    f,
                    "authentication locked out, retry after {retry_after_ms} ms"
                )
            }
            WsError::ScopeDenied { method } => {
                write!(f, "scope denied for {}", method.subscribe_name())
            }
            WsError::AuthStateLimitReached => write!(f, "auth registry limit reached"),
            WsError::RateLimited { retry_after_ms } => {
                write!(f, "subscribe rate limited, retry after {retry_after_ms} ms")
            }
        }
    }
}

impl std::error::Error for WsError {}

/// Saturating service counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WsMetrics {
    pub sessions_opened: u64,
    pub sessions_closed: u64,
    pub slow_consumer_disconnects: u64,
    pub idle_disconnects: u64,
    pub subscriptions_created: u64,
    pub subscriptions_removed: u64,
    pub subscriptions_terminated: u64,
    pub subscriptions_expired: u64,
    pub slot_events_published: u64,
    pub account_events_published: u64,
    pub signature_events_published: u64,
    pub notifications_enqueued: u64,
    pub notifications_coalesced: u64,
    pub notifications_dropped: u64,
    pub notifications_evicted: u64,
    pub notifications_drained: u64,
    pub bytes_drained: u64,
    pub authenticated_sessions_opened: u64,
    pub auth_failures_recorded: u64,
    pub auth_lockouts: u64,
    pub auth_expired_disconnects: u64,
    pub auth_revoked_disconnects: u64,
    pub subscribe_rate_limited: u64,
}

fn inc(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

fn add(counter: &mut u64, amount: u64) {
    *counter = counter.saturating_add(amount);
}

// ---------------------------------------------------------------------------
// Subscriptions and events.
// ---------------------------------------------------------------------------

/// Commitment level, ordered `Processed < Confirmed < Finalized`.
/// An account/signature event is delivered to a subscription once the
/// event's commitment reaches the subscription's commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Commitment {
    Processed,
    Confirmed,
    Finalized,
}

impl Commitment {
    pub fn parse(raw: &str) -> Option<Commitment> {
        match raw {
            "processed" => Some(Commitment::Processed),
            "confirmed" => Some(Commitment::Confirmed),
            "finalized" => Some(Commitment::Finalized),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Commitment::Processed => "processed",
            Commitment::Confirmed => "confirmed",
            Commitment::Finalized => "finalized",
        }
    }
}

/// Account data encoding in `accountNotification` payloads. Only the
/// two encodings this model renders; `jsonParsed` is not modelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountEncoding {
    Base64,
    Base58,
}

impl AccountEncoding {
    pub fn as_str(&self) -> &'static str {
        match self {
            AccountEncoding::Base64 => "base64",
            AccountEncoding::Base58 => "base58",
        }
    }
}

/// Which Solana subscription family a request/notification belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubscriptionMethod {
    Slot,
    Account,
    Signature,
}

impl SubscriptionMethod {
    pub fn subscribe_name(&self) -> &'static str {
        match self {
            SubscriptionMethod::Slot => "slotSubscribe",
            SubscriptionMethod::Account => "accountSubscribe",
            SubscriptionMethod::Signature => "signatureSubscribe",
        }
    }

    pub fn unsubscribe_name(&self) -> &'static str {
        match self {
            SubscriptionMethod::Slot => "slotUnsubscribe",
            SubscriptionMethod::Account => "accountUnsubscribe",
            SubscriptionMethod::Signature => "signatureUnsubscribe",
        }
    }

    pub fn notification_name(&self) -> &'static str {
        match self {
            SubscriptionMethod::Slot => "slotNotification",
            SubscriptionMethod::Account => "accountNotification",
            SubscriptionMethod::Signature => "signatureNotification",
        }
    }
}

/// What a session asks to watch. Re-subscribing with an identical
/// request on the same session returns the existing subscription id
/// instead of leaking a bounded slot; a different commitment,
/// encoding, or received-notification flag is a distinct
/// subscription. Slot subscriptions carry no commitment, matching
/// Solana's `slotSubscribe`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SubscriptionRequest {
    Slot,
    Account {
        pubkey: [u8; 32],
        commitment: Commitment,
        encoding: AccountEncoding,
    },
    Signature {
        signature: [u8; 64],
        commitment: Commitment,
        enable_received_notification: bool,
    },
}

impl SubscriptionRequest {
    pub fn method(&self) -> SubscriptionMethod {
        match self {
            SubscriptionRequest::Slot => SubscriptionMethod::Slot,
            SubscriptionRequest::Account { .. } => SubscriptionMethod::Account,
            SubscriptionRequest::Signature { .. } => SubscriptionMethod::Signature,
        }
    }
}

/// One live subscription. Ids are monotonic per service instance and
/// never reused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub id: u64,
    pub session_id: SessionId,
    pub request: SubscriptionRequest,
    pub created_ms: u64,
    /// Signature subscriptions only: expiry instant, if TTL enabled.
    pub expires_ms: Option<u64>,
    /// Last account update `(slot, write_version, exact state)`
    /// actually enqueued for this subscription; suppresses
    /// re-delivery and rejects stale/conflicting updates.
    last_account_key: Option<(u64, u64, Arc<AccountState>)>,
    /// Whether a received-signature notification was enqueued.
    received_notified: bool,
}

/// Caller-supplied slot event for `slotNotification` fan-out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotEvent {
    pub slot: u64,
    pub parent: u64,
    pub root: u64,
}

/// Caller-supplied account state for `accountNotification` payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountState {
    pub lamports: u64,
    pub owner: [u8; 32],
    pub executable: bool,
    pub rent_epoch: u64,
    pub data: Vec<u8>,
}

/// One account change. `(slot, write_version)` identifies the update:
/// republication of the same key at a higher commitment reaches
/// subscriptions that were waiting for that commitment without
/// re-notifying subscriptions already served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountEvent {
    pub account: [u8; 32],
    pub slot: u64,
    pub write_version: u64,
    pub commitment: Commitment,
    pub state: AccountState,
}

/// Signature lifecycle step reported by the caller's confirmation
/// tracking. `Landed` at or above a subscription's commitment is
/// terminal for that subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureEventKind {
    /// Transaction received by the node (only delivered to
    /// subscriptions that opted in; never terminal).
    Received,
    /// Transaction landed; `err` is `None` on success, otherwise a
    /// bounded human-readable error string.
    Landed { err: Option<String> },
}

/// One signature status change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEvent {
    pub signature: [u8; 64],
    pub slot: u64,
    pub commitment: Commitment,
    pub kind: SignatureEventKind,
}

// Account suppression compares the exact last-delivered
// `AccountState` (every rendered field, including `rent_epoch`),
// never a collision-prone hash of a subset of fields.

// ---------------------------------------------------------------------------
// Notifications and outbound messages.
// ---------------------------------------------------------------------------

/// One typed notification ready for a transport to render and write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notification {
    Slot(SlotEvent),
    Account {
        account: [u8; 32],
        slot: u64,
        write_version: u64,
        commitment: Commitment,
        encoding: AccountEncoding,
        /// Shared across fan-out targets: one allocation.
        state: Arc<AccountState>,
    },
    Signature {
        signature: [u8; 64],
        slot: u64,
        commitment: Commitment,
        /// `true` for a received notification, `false` for landed.
        received: bool,
        err: Option<String>,
        /// Terminal for the subscription (landed at its commitment).
        terminal: bool,
    },
}

impl Notification {
    pub fn method(&self) -> SubscriptionMethod {
        match self {
            Notification::Slot(_) => SubscriptionMethod::Slot,
            Notification::Account { .. } => SubscriptionMethod::Account,
            Notification::Signature { .. } => SubscriptionMethod::Signature,
        }
    }

    pub fn is_terminal_signature(&self) -> bool {
        matches!(self, Notification::Signature { terminal: true, .. })
    }

    /// Render the Solana-shaped JSON-RPC notification for
    /// `subscription_id`. This exact string is what queue byte
    /// accounting charges for the message.
    pub fn to_json(&self, subscription_id: u64) -> String {
        let result = match self {
            Notification::Slot(event) => format!(
                "{{\"slot\":{},\"parent\":{},\"root\":{}}}",
                event.slot, event.parent, event.root
            ),
            Notification::Account {
                slot,
                encoding,
                state,
                ..
            } => {
                let data = match encoding {
                    AccountEncoding::Base64 => base64_encode(&state.data),
                    AccountEncoding::Base58 => base58_encode(&state.data),
                };
                format!(
                    "{{\"context\":{{\"slot\":{slot}}},\"value\":{{\"data\":[\"{data}\",\"{}\"],\
                     \"executable\":{},\"lamports\":{},\"owner\":\"{}\",\"rentEpoch\":{},\
                     \"space\":{}}}}}",
                    encoding.as_str(),
                    state.executable,
                    state.lamports,
                    base58_encode(&state.owner),
                    state.rent_epoch,
                    state.data.len(),
                )
            }
            Notification::Signature {
                slot,
                received,
                err,
                ..
            } => {
                let err_json = match err {
                    Some(message) => format!("\"{}\"", json_escape(message)),
                    None => "null".to_string(),
                };
                if *received {
                    format!(
                        "{{\"context\":{{\"slot\":{slot}}},\"value\":{{\"err\":null,\
                         \"receivedSignature\":true}}}}"
                    )
                } else {
                    format!("{{\"context\":{{\"slot\":{slot}}},\"value\":{{\"err\":{err_json}}}}}")
                }
            }
        };
        format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"{}\",\"params\":{{\"result\":{result},\
             \"subscription\":{subscription_id}}}}}",
            self.method().notification_name()
        )
    }

    /// Exact rendered length for `subscription_id`; the byte charge
    /// used by every queue cap.
    pub fn json_len(&self, subscription_id: u64) -> usize {
        // Arithmetic length, no full JSON render (and no
        // base64 encode) merely to measure. Base58 length still
        // requires the digit count, computed from the encoding.
        fn digits(mut n: u64) -> usize {
            let mut d = 1;
            while n >= 10 {
                n /= 10;
                d += 1;
            }
            d
        }
        let result_len = match self {
            Notification::Slot(event) => {
                r#"{"slot":,"parent":,"root":}"#.len()
                    + digits(event.slot)
                    + digits(event.parent)
                    + digits(event.root)
            }
            Notification::Account {
                slot,
                encoding,
                state,
                ..
            } => {
                let data_len = match encoding {
                    AccountEncoding::Base64 => state.data.len().div_ceil(3) * 4,
                    AccountEncoding::Base58 => base58_encode(&state.data).len(),
                };
                // Template with empty data/owner/numbers, plus fields.
                let template = "{\"context\":{\"slot\":},\"value\":{\"data\":[\"\",\"\"],\"executable\":,\"lamports\":,\"owner\":\"\",\"rentEpoch\":,\"space\":}}";
                template.len()
                    + digits(*slot)
                    + data_len
                    + encoding.as_str().len()
                    + if state.executable { 4 } else { 5 }
                    + digits(state.lamports)
                    + base58_encode(&state.owner).len()
                    + digits(state.rent_epoch)
                    + digits(state.data.len() as u64)
            }
            Notification::Signature {
                slot,
                received,
                err,
                ..
            } => {
                if *received {
                    "{\"context\":{\"slot\":},\"value\":{\"err\":null,\"receivedSignature\":true}}"
                        .len()
                        + digits(*slot)
                } else {
                    let err_len = match err {
                        Some(message) => json_escape(message).len() + 2,
                        None => 4,
                    };
                    "{\"context\":{\"slot\":},\"value\":{\"err\":}}".len() + digits(*slot) + err_len
                }
            }
        };
        let template =
            "{\"jsonrpc\":\"2.0\",\"method\":\"\",\"params\":{\"result\":,\"subscription\":}}";
        template.len()
            + self.method().notification_name().len()
            + result_len
            + digits(subscription_id)
    }
}

/// Opaque session handle. Monotonic per service instance, never
/// reused, so a stale disconnect cannot close a newer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(pub u64);

/// One queued outbound message. `seq` is monotonic per session from
/// 1; a coalesced message keeps its original `seq` and queue
/// position with the newer payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMessage {
    pub seq: u64,
    pub subscription_id: u64,
    pub notification: Notification,
    pub enqueued_ms: u64,
    /// Exact rendered JSON length charged against queue byte caps.
    pub byte_len: usize,
    /// Requeue lease: 0 while queued; `poll` stamps a
    /// unique nonzero lease on each drained message, and
    /// `requeue_front` accepts only messages carrying a live
    /// lease for that session (consumed on requeue). A forged,
    /// duplicated, or already-requeued message has no live
    /// lease and is refused. The lease is bound to the exact
    /// message `poll` drained (seq, subscription, enqueue time,
    /// byte length, and a SHA-256 fingerprint of the
    /// notification): mutating any field after poll, or
    /// requeueing a non-terminal message whose subscription has
    /// since been removed, is refused.
    pub lease_id: u64,
}

impl OutboundMessage {
    /// Rendered JSON for the transport to write as one text frame.
    pub fn to_json(&self) -> String {
        self.notification.to_json(self.subscription_id)
    }
}

/// Snapshot of one session for operators/tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: SessionId,
    pub client_id: String,
    pub connected_ms: u64,
    pub last_activity_ms: u64,
    pub last_ping_ms: Option<u64>,
    pub subscription_count: usize,
    pub queued_messages: usize,
    pub queued_bytes: usize,
    /// Authenticated principal, `None` for an anonymous session.
    pub principal_id: Option<String>,
    pub scopes: Option<WsScopes>,
    pub auth_expires_ms: Option<u64>,
}

/// Why a session was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    ClientDisconnect,
    IdleTimeout,
    SlowConsumer,
    ServerShutdown,
    AuthExpired,
    AuthRevoked,
    /// Anonymous session evicted because an authenticated
    /// principal claimed its label (see
    /// [`WsService::connect_authenticated`]).
    LabelClaimedByPrincipal,
}

/// What closing a session discarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectReport {
    pub session_id: SessionId,
    pub reason: CloseReason,
    pub subscriptions_removed: usize,
    pub queued_messages_discarded: usize,
    pub queued_bytes_discarded: usize,
}

/// Outcome of one `publish_*` fan-out. Every matched subscription is
/// accounted for exactly once across enqueued / coalesced / dropped /
/// filtered / duplicate-suppressed, except that a slow-consumer
/// disconnect also removes that session's other subscriptions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublishReport {
    /// Subscriptions watching the published subject.
    pub matched: usize,
    pub enqueued: usize,
    pub coalesced: usize,
    /// Non-terminal notifications dropped by queue caps.
    pub dropped: usize,
    /// Queued non-terminal messages evicted to fit a terminal
    /// signature notification.
    pub evicted: usize,
    /// Matched subscriptions whose commitment was not yet reached.
    pub filtered_commitment: usize,
    /// Account updates already delivered to that subscription.
    pub duplicate_suppressed: usize,
    /// Received-signature notifications suppressed (not opted in, or
    /// already sent).
    pub received_suppressed: usize,
    /// Signature subscriptions removed by a terminal notification.
    pub terminated_subscriptions: usize,
    /// Sessions closed as slow consumers during this fan-out.
    pub disconnected_sessions: Vec<SessionId>,
    /// Slot event at or below the last published slot; no fan-out.
    pub stale: bool,
    /// Account updates suppressed as stale or conflicting with
    /// the last delivered `(slot, write_version, state)`.
    pub stale_suppressed: usize,
    /// Terminal signature notifications that could not be
    /// queued through no fault of the owning session (oversized
    /// for the configured message cap, or blocked only by
    /// global queue caps filled by other sessions); the
    /// subscription is retained for republication, never
    /// silently terminated, and the session is not disconnected.
    pub undeliverable_terminal: usize,
}

/// Outcome of one [`WsService::expire`] sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpireReport {
    pub closed_sessions: Vec<DisconnectReport>,
    pub expired_signature_subscriptions: Vec<u64>,
}

// ---------------------------------------------------------------------------
// Minimal encodings (std only, bounded by caller-side caps).
// ---------------------------------------------------------------------------

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Base58 encode (Bitcoin/Solana alphabet), preserving leading zero
/// bytes as leading `1`s.
pub fn base58_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let zeros = data.iter().take_while(|b| **b == 0).count();
    // Little-endian base58 digits.
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 138 / 100 + 1);
    for byte in &data[zeros..] {
        let mut carry = u32::from(*byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for digit in digits.iter().rev() {
        out.push(BASE58_ALPHABET[*digit as usize] as char);
    }
    out
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 encode with padding (standard alphabet).
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).map_or(0, |b| u32::from(*b));
        let b2 = chunk.get(2).map_or(0, |b| u32::from(*b));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_ALPHABET[(triple >> 18) as usize & 63] as char);
        out.push(BASE64_ALPHABET[(triple >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            BASE64_ALPHABET[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64_ALPHABET[triple as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Escape a string for embedding inside JSON double quotes.
fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The service.
// ---------------------------------------------------------------------------

/// What a live requeue lease was issued for. `requeue_front`
/// compares every field, so a lease cannot be transplanted onto
/// a mutated or fabricated message.
struct LeaseRecord {
    seq: u64,
    subscription_id: u64,
    enqueued_ms: u64,
    byte_len: usize,
    fingerprint: [u8; 32],
    /// Whether the subscription was live when `poll` drained the
    /// message. A terminal signature notification is queued
    /// after its subscription is removed by design, so it is
    /// the one message legitimately requeueable with no live
    /// subscription; a non-terminal message whose subscription
    /// has since been removed (unsubscribe, TTL expiry, terminal
    /// signature) must not be resurrected into the queue.
    subscription_live_at_poll: bool,
    terminal: bool,
}

/// SHA-256 fingerprint of every rendered notification field,
/// domain-separated and length-prefixed per part (the
/// `hash::hash_domain` preimage shape, streamed so account
/// data is hashed in place, never cloned), so no two distinct
/// notifications share a preimage by shifting bytes between
/// fields.
fn notification_fingerprint(notification: &Notification) -> [u8; 32] {
    let mut hasher = crate::hash::Sha256::new();
    let domain = b"shc-ws-requeue-lease-v1";
    hasher.update(&(domain.len() as u64).to_be_bytes());
    hasher.update(domain);
    let part = |hasher: &mut crate::hash::Sha256, bytes: &[u8]| {
        hasher.update(&(bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    };
    let part_u64 = |hasher: &mut crate::hash::Sha256, value: u64| {
        part(hasher, &value.to_be_bytes());
    };
    match notification {
        Notification::Slot(event) => {
            part(&mut hasher, b"slot");
            part_u64(&mut hasher, event.slot);
            part_u64(&mut hasher, event.parent);
            part_u64(&mut hasher, event.root);
        }
        Notification::Account {
            account,
            slot,
            write_version,
            commitment,
            encoding,
            state,
        } => {
            part(&mut hasher, b"account");
            part(&mut hasher, account);
            part_u64(&mut hasher, *slot);
            part_u64(&mut hasher, *write_version);
            part(&mut hasher, commitment.as_str().as_bytes());
            part(&mut hasher, encoding.as_str().as_bytes());
            part_u64(&mut hasher, state.lamports);
            part(&mut hasher, &state.owner);
            part(&mut hasher, &[u8::from(state.executable)]);
            part_u64(&mut hasher, state.rent_epoch);
            part(&mut hasher, &state.data);
        }
        Notification::Signature {
            signature,
            slot,
            commitment,
            received,
            err,
            terminal,
        } => {
            part(&mut hasher, b"signature");
            part(&mut hasher, signature);
            part_u64(&mut hasher, *slot);
            part(&mut hasher, commitment.as_str().as_bytes());
            part(&mut hasher, &[u8::from(*received), u8::from(*terminal)]);
            match err {
                Some(message) => {
                    part(&mut hasher, &[1]);
                    part(&mut hasher, message.as_bytes());
                }
                None => part(&mut hasher, &[0]),
            }
        }
    }
    hasher.finalize()
}

struct SessionAuth {
    principal_id: String,
    scopes: WsScopes,
    expires_ms: Option<u64>,
    max_subscriptions_per_session: Option<usize>,
}

struct Session {
    id: SessionId,
    client_id: String,
    connected_ms: u64,
    last_activity_ms: u64,
    last_ping_ms: Option<u64>,
    queue: VecDeque<OutboundMessage>,
    queue_bytes: usize,
    next_seq: u64,
    /// Live requeue leases issued by `poll`, bounded
    /// per session and globally, each bound to the exact
    /// message drained.
    outstanding_leases: BTreeMap<u64, LeaseRecord>,
    auth: Option<SessionAuth>,
    /// Subscribe-op rate window (see
    /// [`MAX_SUBSCRIBE_OPS_PER_SESSION_WINDOW`]).
    subscribe_window_start_ms: Option<u64>,
    subscribe_ops_in_window: usize,
}

/// Live session counts for one client label, maintained
/// incrementally so connect-time cap/claim checks are O(log n)
/// instead of a scan of every session (a connect flood against a
/// full service was quadratic).
#[derive(Default, Clone, Copy)]
struct ClientSessionCounts {
    total: usize,
    authenticated: usize,
}

#[derive(Clone, Copy)]
struct AuthFailureState {
    failures: u32,
    window_start_ms: u64,
    locked_until_ms: Option<u64>,
}

/// Snapshot of one account subscription matched by a publish, taken
/// before fan-out mutates queues/subscriptions.
struct AccountTarget {
    subscription_id: u64,
    session_id: SessionId,
    commitment: Commitment,
    encoding: AccountEncoding,
    last_key: Option<(u64, u64, Arc<AccountState>)>,
}

/// Snapshot of one signature subscription matched by a publish.
struct SignatureTarget {
    subscription_id: u64,
    session_id: SessionId,
    commitment: Commitment,
    enable_received: bool,
    received_notified: bool,
}

enum EnqueueOutcome {
    Enqueued,
    Coalesced,
    Dropped,
    /// Terminal notification undeliverable through no fault of
    /// the owning session: oversized or blocked only by
    /// global queue caps. Subscription retained, session kept.
    UndeliverableTerminal,
    DisconnectedSlowConsumer,
}

/// Fan-out subject of a subscription, for the publish index:
/// commitment/encoding/flags stay on the subscription itself.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SubjectKey {
    Slot,
    Account([u8; 32]),
    Signature([u8; 64]),
}

impl SubjectKey {
    fn of(request: &SubscriptionRequest) -> SubjectKey {
        match request {
            SubscriptionRequest::Slot => SubjectKey::Slot,
            SubscriptionRequest::Account { pubkey, .. } => SubjectKey::Account(*pubkey),
            SubscriptionRequest::Signature { signature, .. } => SubjectKey::Signature(*signature),
        }
    }
}

/// Bounded WebSocket session/subscription service model. See the
/// module docs for scope and the backpressure policy.
pub struct WsService {
    config: WsConfig,
    auth_policy: WsAuthPolicy,
    revoked_principals: BTreeSet<String>,
    auth_failures: BTreeMap<String, AuthFailureState>,
    sessions: BTreeMap<SessionId, Session>,
    sessions_by_client: BTreeMap<String, ClientSessionCounts>,
    subscriptions: BTreeMap<u64, Subscription>,
    /// (session, request) -> subscription id, so dedup is O(1)
    /// instead of a scan of every live subscription per subscribe
    /// (65,536 subscriptions made subscribe churn quadratic).
    subscription_index: HashMap<(SessionId, SubscriptionRequest), u64>,
    /// Subscription ids per session, for cap checks and teardown
    /// without scanning all subscriptions.
    subscriptions_by_session: BTreeMap<SessionId, BTreeSet<u64>>,
    /// Subscription ids per fan-out subject, so publishing an
    /// account/signature event is O(matches) instead of a scan
    /// of every live subscription (65,536) per event.
    subscriptions_by_subject: BTreeMap<SubjectKey, BTreeSet<u64>>,
    next_session_id: u64,
    next_subscription_id: u64,
    total_queued_messages: usize,
    total_queued_bytes: usize,
    total_outstanding_leases: usize,
    next_lease_id: u64,
    last_slot_published: Option<u64>,
    last_now_ms: Option<u64>,
    metrics: WsMetrics,
}

impl WsService {
    /// Anonymous-public service (historical behaviour): anonymous
    /// sessions allowed with all scopes, auth-failure lockout at
    /// policy defaults. Use [`WsService::new_with_auth`] to
    /// require authenticated identities.
    pub fn new(config: WsConfig) -> Result<Self, WsError> {
        Self::new_with_auth(config, WsAuthPolicy::default())
    }

    pub fn new_with_auth(config: WsConfig, auth_policy: WsAuthPolicy) -> Result<Self, WsError> {
        config.validate()?;
        auth_policy.validate()?;
        Ok(WsService {
            config,
            auth_policy,
            revoked_principals: BTreeSet::new(),
            auth_failures: BTreeMap::new(),
            sessions: BTreeMap::new(),
            sessions_by_client: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            subscription_index: HashMap::new(),
            subscriptions_by_session: BTreeMap::new(),
            subscriptions_by_subject: BTreeMap::new(),
            next_session_id: 1,
            next_subscription_id: 1,
            total_queued_messages: 0,
            total_queued_bytes: 0,
            total_outstanding_leases: 0,
            next_lease_id: 1,
            last_slot_published: None,
            last_now_ms: None,
            metrics: WsMetrics::default(),
        })
    }

    pub fn config(&self) -> WsConfig {
        self.config
    }

    pub fn auth_policy(&self) -> WsAuthPolicy {
        self.auth_policy
    }

    pub fn is_principal_revoked(&self, principal_id: &str) -> bool {
        self.revoked_principals.contains(principal_id)
    }

    pub fn metrics(&self) -> WsMetrics {
        self.metrics
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn subscription_count(&self) -> usize {
        self.subscriptions.len()
    }

    pub fn total_queued_messages(&self) -> usize {
        self.total_queued_messages
    }

    pub fn total_queued_bytes(&self) -> usize {
        self.total_queued_bytes
    }

    /// Live requeue leases across all sessions; never exceeds
    /// [`HARD_MAX_OUTSTANDING_LEASES`].
    pub fn total_outstanding_leases(&self) -> usize {
        self.total_outstanding_leases
    }

    pub fn last_slot_published(&self) -> Option<u64> {
        self.last_slot_published
    }

    /// Two-phase clock: validate without committing, so
    /// a call that then fails validation (unknown session,
    /// limit, bad event) cannot poison later legitimate calls
    /// with a far-future timestamp. Commit only once every
    /// fallible input check has passed.
    fn validate_clock(&self, now_ms: u64) -> Result<(), WsError> {
        if let Some(last_ms) = self.last_now_ms
            && now_ms < last_ms
        {
            return Err(WsError::ClockRegression { last_ms, now_ms });
        }
        Ok(())
    }

    fn commit_clock(&mut self, now_ms: u64) {
        self.last_now_ms = Some(now_ms);
    }

    fn check_clock(&mut self, now_ms: u64) -> Result<(), WsError> {
        self.validate_clock(now_ms)?;
        self.commit_clock(now_ms);
        Ok(())
    }

    // -- session lifecycle -------------------------------------------------

    /// Open a session for a transport connection. `client_id` is a
    /// bounded label (peer address, API key id, ...); several
    /// sessions may share one label, each with its own id, queue,
    /// and subscriptions.
    pub fn connect(&mut self, client_id: &str, now_ms: u64) -> Result<SessionId, WsError> {
        // Validate before committing clock state.
        if !valid_label(client_id) {
            return Err(WsError::InvalidClientId);
        }
        if self.auth_policy.require_authenticated {
            return Err(WsError::AuthenticationRequired);
        }
        // An anonymous session may not claim a revoked principal's
        // label, nor the label of a live authenticated session:
        // anonymous sessions are unrestricted, so claiming the
        // label would both bypass that principal's scopes and
        // exhaust its per-client session cap. The transport must
        // authenticate as that principal instead.
        if self.revoked_principals.contains(client_id) {
            return Err(WsError::AuthenticationRevoked);
        }
        if self
            .sessions_by_client
            .get(client_id)
            .is_some_and(|counts| counts.authenticated > 0)
        {
            return Err(WsError::AuthenticationRequired);
        }
        self.check_lockout(client_id, now_ms)?;
        // An anonymous connect deliberately does NOT clear auth
        // failures for the label: otherwise a locked-out attacker
        // could reset their own failure count at will.
        self.open_session(client_id, None, self.config.max_sessions_per_client, now_ms)
    }

    /// Open a session for an identity the transport has already
    /// authenticated. Enforces revocation, expiry, lockout, and
    /// the tighter of the service per-client cap and the
    /// identity's own session cap. A successful authenticated
    /// connect clears the principal's auth-failure record.
    pub fn connect_authenticated(
        &mut self,
        identity: AuthenticatedIdentity,
        now_ms: u64,
    ) -> Result<SessionId, WsError> {
        identity.validate()?;
        if self.revoked_principals.contains(&identity.principal_id) {
            return Err(WsError::AuthenticationRevoked);
        }
        if identity.expires_ms.is_some_and(|expiry| now_ms >= expiry) {
            return Err(WsError::AuthenticationExpired);
        }
        self.check_lockout(&identity.principal_id, now_ms)?;
        self.validate_clock(now_ms)?;
        let per_client_cap = identity
            .max_sessions
            .map_or(self.config.max_sessions_per_client, |cap| {
                cap.min(self.config.max_sessions_per_client)
            });
        // Symmetric to the anonymous-connect rule: a label is
        // either anonymous or authenticated, never both. An
        // anonymous session that claimed this label first is
        // unrestricted, so leaving it live beside a scoped
        // principal would bypass the principal's scopes and eat
        // its per-client cap. The authenticated principal wins:
        // anonymous sessions on the label are evicted (with their
        // subscriptions) before the new session opens. Refusing
        // the principal instead would let a squatter lock it out.
        // Pre-check the caps the eviction cannot fix, so a doomed
        // connect does not evict anyone on its way to failing.
        let counts = self
            .sessions_by_client
            .get(&identity.principal_id)
            .copied()
            .unwrap_or_default();
        let anonymous_on_label = counts.total - counts.authenticated;
        if counts.authenticated >= per_client_cap
            || self.sessions.len() - anonymous_on_label >= self.config.max_sessions
        {
            return Err(WsError::SessionLimitReached);
        }
        if anonymous_on_label > 0 {
            let squatters: Vec<SessionId> = self
                .sessions
                .values()
                .filter(|session| {
                    session.client_id == identity.principal_id && session.auth.is_none()
                })
                .map(|session| session.id)
                .collect();
            for session_id in squatters {
                self.disconnect(session_id, CloseReason::LabelClaimedByPrincipal);
            }
        }
        let principal_id = identity.principal_id.clone();
        let auth = SessionAuth {
            principal_id: identity.principal_id,
            scopes: identity.scopes,
            expires_ms: identity.expires_ms,
            max_subscriptions_per_session: identity.max_subscriptions_per_session,
        };
        let id = self.open_session(&principal_id, Some(auth), per_client_cap, now_ms)?;
        self.auth_failures.remove(&principal_id);
        inc(&mut self.metrics.authenticated_sessions_opened);
        Ok(id)
    }

    fn check_lockout(&self, label: &str, now_ms: u64) -> Result<(), WsError> {
        if let Some(state) = self.auth_failures.get(label)
            && let Some(locked_until) = state.locked_until_ms
            && now_ms < locked_until
        {
            return Err(WsError::AuthenticationLockedOut {
                retry_after_ms: locked_until - now_ms,
            });
        }
        Ok(())
    }

    fn open_session(
        &mut self,
        client_id: &str,
        auth: Option<SessionAuth>,
        per_client_cap: usize,
        now_ms: u64,
    ) -> Result<SessionId, WsError> {
        if self.sessions.len() >= self.config.max_sessions
            || self
                .sessions_by_client
                .get(client_id)
                .is_some_and(|counts| counts.total >= per_client_cap)
        {
            return Err(WsError::SessionLimitReached);
        }
        self.validate_clock(now_ms)?;
        let id = SessionId(self.next_session_id);
        self.next_session_id = self
            .next_session_id
            .checked_add(1)
            .ok_or(WsError::IdExhausted("session"))?;
        self.commit_clock(now_ms);
        let is_authenticated = auth.is_some();
        self.sessions.insert(
            id,
            Session {
                id,
                client_id: client_id.to_string(),
                connected_ms: now_ms,
                last_activity_ms: now_ms,
                last_ping_ms: None,
                queue: VecDeque::new(),
                queue_bytes: 0,
                next_seq: 1,
                outstanding_leases: BTreeMap::new(),
                auth,
                subscribe_window_start_ms: None,
                subscribe_ops_in_window: 0,
            },
        );
        let counts = self
            .sessions_by_client
            .entry(client_id.to_string())
            .or_default();
        counts.total += 1;
        if is_authenticated {
            counts.authenticated += 1;
        }
        inc(&mut self.metrics.sessions_opened);
        Ok(id)
    }

    /// Record a failed authentication attempt for `label` (the
    /// attempted principal/client id; the transport may key it by
    /// source instead if it wants per-source lockout). Returns
    /// whether the label is now locked out. Failures during an
    /// active lockout do not extend it. Tracking is bounded by
    /// [`HARD_MAX_AUTH_FAILURE_ENTRIES`]: expired records are
    /// reclaimed first, active lockouts are never evicted, and a
    /// new label beyond the cap is simply not tracked.
    pub fn note_auth_failure(&mut self, label: &str, now_ms: u64) -> Result<bool, WsError> {
        if !valid_label(label) {
            return Err(WsError::InvalidClientId);
        }
        self.validate_clock(now_ms)?;
        self.commit_clock(now_ms);
        inc(&mut self.metrics.auth_failures_recorded);
        if !self.auth_failures.contains_key(label)
            && self.auth_failures.len() >= HARD_MAX_AUTH_FAILURE_ENTRIES
        {
            let window = self.auth_policy.auth_failure_window_ms;
            self.auth_failures.retain(|_, state| {
                state.locked_until_ms.is_some_and(|until| now_ms < until)
                    || now_ms.saturating_sub(state.window_start_ms) < window
            });
            if self.auth_failures.len() >= HARD_MAX_AUTH_FAILURE_ENTRIES {
                return Ok(false);
            }
        }
        let policy = self.auth_policy;
        let state = self
            .auth_failures
            .entry(label.to_string())
            .or_insert(AuthFailureState {
                failures: 0,
                window_start_ms: now_ms,
                locked_until_ms: None,
            });
        if state.locked_until_ms.is_some_and(|until| now_ms < until) {
            return Ok(true);
        }
        if now_ms.saturating_sub(state.window_start_ms) >= policy.auth_failure_window_ms {
            state.failures = 0;
            state.window_start_ms = now_ms;
            state.locked_until_ms = None;
        }
        state.failures = state.failures.saturating_add(1);
        if state.failures >= policy.max_auth_failures {
            state.locked_until_ms = Some(now_ms.saturating_add(policy.auth_lockout_ms));
            state.failures = 0;
            state.window_start_ms = now_ms;
            inc(&mut self.metrics.auth_lockouts);
            return Ok(true);
        }
        Ok(false)
    }

    /// Revoke a principal: close all its sessions now and refuse
    /// future authenticated connects until
    /// [`WsService::clear_principal_revocation`]. Anonymous
    /// sessions under the same label are also closed (the label
    /// is the principal), and anonymous re-connect under the
    /// revoked label is refused as revoked.
    pub fn revoke_principal(
        &mut self,
        principal_id: &str,
        now_ms: u64,
    ) -> Result<Vec<DisconnectReport>, WsError> {
        if !valid_label(principal_id) {
            return Err(WsError::InvalidIdentity("principal_id out of bounds"));
        }
        if !self.revoked_principals.contains(principal_id)
            && self.revoked_principals.len() >= HARD_MAX_REVOKED_PRINCIPALS
        {
            return Err(WsError::AuthStateLimitReached);
        }
        self.validate_clock(now_ms)?;
        self.commit_clock(now_ms);
        self.revoked_principals.insert(principal_id.to_string());
        let ids: Vec<SessionId> = self
            .sessions
            .values()
            .filter(|s| s.client_id == principal_id)
            .map(|s| s.id)
            .collect();
        Ok(ids
            .into_iter()
            .filter_map(|id| self.disconnect(id, CloseReason::AuthRevoked))
            .collect())
    }

    /// Lift a revocation. Returns whether one was in force.
    pub fn clear_principal_revocation(&mut self, principal_id: &str) -> bool {
        self.revoked_principals.remove(principal_id)
    }

    /// Close a session, removing its subscriptions and discarding
    /// its queue. Returns `None` for an unknown/already-closed id.
    pub fn disconnect(
        &mut self,
        session_id: SessionId,
        reason: CloseReason,
    ) -> Option<DisconnectReport> {
        let session = self.sessions.remove(&session_id)?;
        let label_empty = match self.sessions_by_client.get_mut(&session.client_id) {
            Some(counts) => {
                counts.total = counts.total.saturating_sub(1);
                if session.auth.is_some() {
                    counts.authenticated = counts.authenticated.saturating_sub(1);
                }
                counts.total == 0
            }
            None => false,
        };
        if label_empty {
            self.sessions_by_client.remove(&session.client_id);
        }
        let owned: Vec<u64> = self
            .subscriptions_by_session
            .remove(&session_id)
            .map(|ids| ids.into_iter().collect())
            .unwrap_or_default();
        let subscriptions_removed = owned.len();
        for subscription_id in owned {
            if let Some(subscription) = self.subscriptions.remove(&subscription_id) {
                self.subscription_index
                    .remove(&(session_id, subscription.request.clone()));
                self.remove_from_subject_index(&subscription);
            }
        }
        self.total_queued_messages = self
            .total_queued_messages
            .saturating_sub(session.queue.len());
        self.total_queued_bytes = self.total_queued_bytes.saturating_sub(session.queue_bytes);
        self.total_outstanding_leases = self
            .total_outstanding_leases
            .saturating_sub(session.outstanding_leases.len());
        inc(&mut self.metrics.sessions_closed);
        add(
            &mut self.metrics.subscriptions_removed,
            subscriptions_removed as u64,
        );
        match reason {
            CloseReason::SlowConsumer => inc(&mut self.metrics.slow_consumer_disconnects),
            CloseReason::IdleTimeout => inc(&mut self.metrics.idle_disconnects),
            CloseReason::AuthExpired => inc(&mut self.metrics.auth_expired_disconnects),
            CloseReason::AuthRevoked => inc(&mut self.metrics.auth_revoked_disconnects),
            CloseReason::ClientDisconnect
            | CloseReason::ServerShutdown
            | CloseReason::LabelClaimedByPrincipal => {}
        }
        Some(DisconnectReport {
            session_id,
            reason,
            subscriptions_removed,
            queued_messages_discarded: session.queue.len(),
            queued_bytes_discarded: session.queue_bytes,
        })
    }

    /// Close every session (server shutdown), in session-id order.
    pub fn shutdown_all(&mut self) -> Vec<DisconnectReport> {
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        ids.into_iter()
            .filter_map(|id| self.disconnect(id, CloseReason::ServerShutdown))
            .collect()
    }

    /// Remove one subscription and its index entries. Every
    /// removal path goes through here (or `disconnect`, which
    /// tears down a whole session) so the indexes cannot drift
    /// from `subscriptions`.
    fn remove_from_subject_index(&mut self, subscription: &Subscription) {
        let subject = SubjectKey::of(&subscription.request);
        let subject_empty = match self.subscriptions_by_subject.get_mut(&subject) {
            Some(ids) => {
                ids.remove(&subscription.id);
                ids.is_empty()
            }
            None => false,
        };
        if subject_empty {
            self.subscriptions_by_subject.remove(&subject);
        }
    }

    fn remove_subscription(&mut self, subscription_id: u64) -> Option<Subscription> {
        let subscription = self.subscriptions.remove(&subscription_id)?;
        self.subscription_index
            .remove(&(subscription.session_id, subscription.request.clone()));
        self.remove_from_subject_index(&subscription);
        let session_empty = match self
            .subscriptions_by_session
            .get_mut(&subscription.session_id)
        {
            Some(ids) => {
                ids.remove(&subscription_id);
                ids.is_empty()
            }
            None => false,
        };
        if session_empty {
            self.subscriptions_by_session
                .remove(&subscription.session_id);
        }
        Some(subscription)
    }

    pub fn session_info(&self, session_id: SessionId) -> Option<SessionInfo> {
        let session = self.sessions.get(&session_id)?;
        Some(SessionInfo {
            id: session.id,
            client_id: session.client_id.clone(),
            connected_ms: session.connected_ms,
            last_activity_ms: session.last_activity_ms,
            last_ping_ms: session.last_ping_ms,
            subscription_count: self
                .subscriptions_by_session
                .get(&session_id)
                .map_or(0, BTreeSet::len),
            queued_messages: session.queue.len(),
            queued_bytes: session.queue_bytes,
            principal_id: session.auth.as_ref().map(|a| a.principal_id.clone()),
            scopes: session.auth.as_ref().map(|a| a.scopes),
            auth_expires_ms: session.auth.as_ref().and_then(|a| a.expires_ms),
        })
    }

    pub fn session_ids(&self) -> Vec<SessionId> {
        self.sessions.keys().copied().collect()
    }

    /// Record inbound activity (any frame) for idle-timeout purposes.
    pub fn note_activity(&mut self, session_id: SessionId, now_ms: u64) -> Result<(), WsError> {
        self.validate_clock(now_ms)?;
        if !self.sessions.contains_key(&session_id) {
            return Err(WsError::UnknownSession(session_id));
        }
        self.commit_clock(now_ms);
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.last_activity_ms = now_ms;
        }
        Ok(())
    }

    /// Record that the transport sent a ping to this session.
    pub fn mark_ping_sent(&mut self, session_id: SessionId, now_ms: u64) -> Result<(), WsError> {
        self.validate_clock(now_ms)?;
        if !self.sessions.contains_key(&session_id) {
            return Err(WsError::UnknownSession(session_id));
        }
        self.commit_clock(now_ms);
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.last_ping_ms = Some(now_ms);
        }
        Ok(())
    }

    /// Record a pong: inbound activity that also clears ping debt.
    pub fn note_pong(&mut self, session_id: SessionId, now_ms: u64) -> Result<(), WsError> {
        self.validate_clock(now_ms)?;
        if !self.sessions.contains_key(&session_id) {
            return Err(WsError::UnknownSession(session_id));
        }
        self.commit_clock(now_ms);
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.last_activity_ms = now_ms;
            session.last_ping_ms = Some(now_ms);
        }
        Ok(())
    }

    /// Sessions due a ping at `now_ms` (never pinged, or ping
    /// interval elapsed), in session-id order. Empty when ping
    /// scheduling is disabled.
    pub fn sessions_due_for_ping(&self, now_ms: u64) -> Vec<SessionId> {
        let Some(interval) = self.config.ping_interval_ms else {
            return Vec::new();
        };
        self.sessions
            .values()
            .filter(|s| match s.last_ping_ms {
                None => now_ms.saturating_sub(s.connected_ms) >= interval,
                Some(last) => now_ms.saturating_sub(last) >= interval,
            })
            .map(|s| s.id)
            .collect()
    }

    /// Sweep at `now_ms`: close auth-expired sessions first, then
    /// idle sessions (subscriptions counted in each disconnect
    /// report), then expire signature subscriptions past their
    /// TTL in the remaining sessions. Deterministic order
    /// throughout; a session is closed at most once per sweep.
    pub fn expire(&mut self, now_ms: u64) -> Result<ExpireReport, WsError> {
        self.check_clock(now_ms)?;
        let mut report = ExpireReport::default();
        let auth_expired_ids: Vec<SessionId> = self
            .sessions
            .values()
            .filter(|s| {
                s.auth
                    .as_ref()
                    .and_then(|a| a.expires_ms)
                    .is_some_and(|expiry| now_ms >= expiry)
            })
            .map(|s| s.id)
            .collect();
        for id in auth_expired_ids {
            if let Some(closed) = self.disconnect(id, CloseReason::AuthExpired) {
                report.closed_sessions.push(closed);
            }
        }
        if let Some(idle) = self.config.idle_timeout_ms {
            let idle_ids: Vec<SessionId> = self
                .sessions
                .values()
                .filter(|s| now_ms.saturating_sub(s.last_activity_ms) >= idle)
                .map(|s| s.id)
                .collect();
            for id in idle_ids {
                if let Some(closed) = self.disconnect(id, CloseReason::IdleTimeout) {
                    report.closed_sessions.push(closed);
                }
            }
        }
        let expired: Vec<u64> = self
            .subscriptions
            .values()
            .filter(|s| s.expires_ms.is_some_and(|deadline| now_ms >= deadline))
            .map(|s| s.id)
            .collect();
        for id in expired {
            if let Some(sub) = self.remove_subscription(id) {
                self.purge_queued_for_subscription(sub.session_id, id);
                inc(&mut self.metrics.subscriptions_expired);
                inc(&mut self.metrics.subscriptions_removed);
                report.expired_signature_subscriptions.push(id);
            }
        }
        Ok(report)
    }

    // -- subscription lifecycle --------------------------------------------

    /// Subscribe a session. Identical re-subscribe on the same
    /// session returns the existing id. Counts as inbound activity.
    pub fn subscribe(
        &mut self,
        session_id: SessionId,
        request: SubscriptionRequest,
        now_ms: u64,
    ) -> Result<u64, WsError> {
        self.validate_clock(now_ms)?;
        let Some(session) = self.sessions.get(&session_id) else {
            return Err(WsError::UnknownSession(session_id));
        };
        // Authorization before dedup: an expired identity cannot
        // renew anything, and scope denial must not commit the
        // clock. Anonymous sessions (public policy) are
        // unrestricted here.
        let mut per_session_cap = self.config.max_subscriptions_per_session;
        if let Some(auth) = &session.auth {
            if auth.expires_ms.is_some_and(|expiry| now_ms >= expiry) {
                return Err(WsError::AuthenticationExpired);
            }
            if !auth.scopes.allows(request.method()) {
                return Err(WsError::ScopeDenied {
                    method: request.method(),
                });
            }
            if let Some(cap) = auth.max_subscriptions_per_session {
                per_session_cap = per_session_cap.min(cap);
            }
        }
        // An all-zero signature is an unsigned placeholder, not a
        // transaction to watch (parity with the RPC model, which
        // rejects it at subscribe and at notify time).
        if let SubscriptionRequest::Signature { signature, .. } = &request
            && signature.iter().all(|&b| b == 0)
        {
            return Err(WsError::InvalidEvent(
                "signature must not be the all-zero placeholder",
            ));
        }
        // Subscribe-op rate bound: completed subscribes (new or
        // idempotent re-subscribe) count against a fixed window.
        // Checked before dedup so re-subscribe churn is bounded
        // too; a refusal commits no clock and counts no op.
        let (window_start, ops_in_window) = {
            let session = self.sessions.get(&session_id).expect("checked above");
            match session.subscribe_window_start_ms {
                Some(start) if now_ms.saturating_sub(start) < SUBSCRIBE_RATE_WINDOW_MS => {
                    (Some(start), session.subscribe_ops_in_window)
                }
                _ => (None, 0),
            }
        };
        if ops_in_window >= MAX_SUBSCRIBE_OPS_PER_SESSION_WINDOW {
            inc(&mut self.metrics.subscribe_rate_limited);
            let retry_after_ms = window_start
                .map(|start| {
                    start
                        .saturating_add(SUBSCRIBE_RATE_WINDOW_MS)
                        .saturating_sub(now_ms)
                        .min(SUBSCRIBE_RATE_WINDOW_MS)
                })
                .unwrap_or(SUBSCRIBE_RATE_WINDOW_MS);
            return Err(WsError::RateLimited { retry_after_ms });
        }
        let existing_id = self
            .subscription_index
            .get(&(session_id, request.clone()))
            .copied();
        if let Some(id) = existing_id {
            self.commit_clock(now_ms);
            self.note_subscribe_op(session_id, now_ms);
            // Re-subscribing renews a signature subscription's
            // TTL: returning the existing id with its original
            // near-expiry deadline would silently kill a watch
            // the client just reaffirmed.
            if matches!(request, SubscriptionRequest::Signature { .. })
                && let Some(ttl) = self.config.signature_ttl_ms
                && let Some(subscription) = self.subscriptions.get_mut(&id)
            {
                subscription.expires_ms = Some(now_ms.saturating_add(ttl));
            }
            if let Some(session) = self.sessions.get_mut(&session_id) {
                session.last_activity_ms = now_ms;
            }
            return Ok(id);
        }
        if self
            .subscriptions_by_session
            .get(&session_id)
            .map_or(0, BTreeSet::len)
            >= per_session_cap
        {
            return Err(WsError::SubscriptionLimitReached { scope: "session" });
        }
        if self.subscriptions.len() >= self.config.max_subscriptions_total {
            return Err(WsError::SubscriptionLimitReached { scope: "total" });
        }
        let id = self.next_subscription_id;
        self.next_subscription_id = self
            .next_subscription_id
            .checked_add(1)
            .ok_or(WsError::IdExhausted("subscription"))?;
        self.commit_clock(now_ms);
        let expires_ms = match (&request, self.config.signature_ttl_ms) {
            (SubscriptionRequest::Signature { .. }, Some(ttl)) => Some(now_ms.saturating_add(ttl)),
            _ => None,
        };
        self.subscription_index
            .insert((session_id, request.clone()), id);
        self.subscriptions_by_session
            .entry(session_id)
            .or_default()
            .insert(id);
        self.subscriptions_by_subject
            .entry(SubjectKey::of(&request))
            .or_default()
            .insert(id);
        self.subscriptions.insert(
            id,
            Subscription {
                id,
                session_id,
                request,
                created_ms: now_ms,
                expires_ms,
                last_account_key: None,
                received_notified: false,
            },
        );
        self.note_subscribe_op(session_id, now_ms);
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.last_activity_ms = now_ms;
        }
        inc(&mut self.metrics.subscriptions_created);
        Ok(id)
    }

    /// Count one completed subscribe op in the session's rate
    /// window, rolling the window when it has elapsed.
    fn note_subscribe_op(&mut self, session_id: SessionId, now_ms: u64) {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            match session.subscribe_window_start_ms {
                Some(start) if now_ms.saturating_sub(start) < SUBSCRIBE_RATE_WINDOW_MS => {
                    session.subscribe_ops_in_window =
                        session.subscribe_ops_in_window.saturating_add(1);
                }
                _ => {
                    session.subscribe_window_start_ms = Some(now_ms);
                    session.subscribe_ops_in_window = 1;
                }
            }
        }
    }

    /// Remove a subscription owned by `session_id`. Foreign, stale,
    /// or unknown ids are a plain `false`, never an error oracle.
    /// Queued notifications for the removed subscription are
    /// purged and their queue budget reclaimed, so a client that
    /// unsubscribed is not still charged for (or sent) its backlog.
    pub fn unsubscribe(&mut self, session_id: SessionId, subscription_id: u64) -> bool {
        let owned = self
            .subscriptions
            .get(&subscription_id)
            .is_some_and(|s| s.session_id == session_id);
        if owned {
            self.remove_subscription(subscription_id);
            inc(&mut self.metrics.subscriptions_removed);
            self.purge_queued_for_subscription(session_id, subscription_id);
        }
        owned
    }

    fn purge_queued_for_subscription(&mut self, session_id: SessionId, subscription_id: u64) {
        if let Some(session) = self.sessions.get_mut(&session_id) {
            let before_len = session.queue.len();
            let before_bytes = session.queue_bytes;
            session
                .queue
                .retain(|m| m.subscription_id != subscription_id);
            session.queue_bytes = session.queue.iter().map(|m| m.byte_len).sum();
            self.total_queued_messages = self
                .total_queued_messages
                .saturating_sub(before_len - session.queue.len());
            self.total_queued_bytes = self
                .total_queued_bytes
                .saturating_sub(before_bytes - session.queue_bytes);
            // Polled-but-unwritten messages for the removed
            // subscription lose their requeue leases too, so a
            // later requeue cannot resurrect what unsubscribe /
            // TTL expiry just purged. (Terminal signature
            // leases are never purged here: that path does not
            // call this function.)
            let before_leases = session.outstanding_leases.len();
            session
                .outstanding_leases
                .retain(|_, record| record.subscription_id != subscription_id);
            self.total_outstanding_leases = self
                .total_outstanding_leases
                .saturating_sub(before_leases - session.outstanding_leases.len());
        }
    }

    /// [`WsService::unsubscribe`] with a method check, mirroring
    /// Solana's per-family unsubscribe methods: a slot unsubscribe
    /// naming an account subscription removes nothing.
    pub fn unsubscribe_method(
        &mut self,
        session_id: SessionId,
        subscription_id: u64,
        method: SubscriptionMethod,
    ) -> bool {
        let matches = self
            .subscriptions
            .get(&subscription_id)
            .is_some_and(|s| s.session_id == session_id && s.request.method() == method);
        if matches {
            self.remove_subscription(subscription_id);
            inc(&mut self.metrics.subscriptions_removed);
            self.purge_queued_for_subscription(session_id, subscription_id);
        }
        matches
    }

    pub fn subscription(&self, subscription_id: u64) -> Option<&Subscription> {
        self.subscriptions.get(&subscription_id)
    }

    pub fn subscriptions_for_session(&self, session_id: SessionId) -> Vec<&Subscription> {
        match self.subscriptions_by_session.get(&session_id) {
            Some(ids) => ids
                .iter()
                .filter_map(|id| self.subscriptions.get(id))
                .collect(),
            None => Vec::new(),
        }
    }

    // -- outbound queue ------------------------------------------------------

    pub fn queued_messages(&self, session_id: SessionId) -> Option<usize> {
        self.sessions.get(&session_id).map(|s| s.queue.len())
    }

    pub fn queued_bytes(&self, session_id: SessionId) -> Option<usize> {
        self.sessions.get(&session_id).map(|s| s.queue_bytes)
    }

    /// Oldest queued message for a session, without removing it.
    pub fn peek(&self, session_id: SessionId) -> Option<&OutboundMessage> {
        self.sessions.get(&session_id)?.queue.front()
    }

    /// Drain up to `max` queued messages FIFO for the transport to
    /// write. `max` is clamped to [`HARD_MAX_POLL_BATCH`]. Draining
    /// is server-side progress, not client activity, so it does not
    /// reset the idle timer.
    pub fn poll(
        &mut self,
        session_id: SessionId,
        max: usize,
    ) -> Result<Vec<OutboundMessage>, WsError> {
        let limit = max.min(HARD_MAX_POLL_BATCH);
        if !self.sessions.contains_key(&session_id) {
            return Err(WsError::UnknownSession(session_id));
        }
        let count = {
            let session = self.sessions.get(&session_id).expect("checked above");
            limit.min(session.queue.len())
        };
        let mut drained: Vec<OutboundMessage> = {
            let session = self.sessions.get_mut(&session_id).expect("checked above");
            session.queue.drain(..count).collect()
        };
        // Stamp a unique live lease on each drained
        // message; only leased messages may be requeued, once,
        // and only exactly as drained (see `LeaseRecord`).
        for message in &mut drained {
            // Lease ids are never reused: at saturation the
            // message is drained lease-less (not requeueable)
            // rather than stamped with a duplicate lease another
            // message may still hold.
            if self.next_lease_id == u64::MAX {
                message.lease_id = 0;
                continue;
            }
            // Bound lease memory per session and globally:
            // expire this session's oldest leases first (their
            // messages can no longer be requeued). If the
            // global cap is full and this session holds no
            // lease to expire, drain lease-less instead of
            // growing lease state past the cap.
            let mut expired = 0usize;
            if let Some(session) = self.sessions.get_mut(&session_id) {
                while session.outstanding_leases.len() >= HARD_MAX_QUEUE_MESSAGES_PER_SESSION
                    || (self.total_outstanding_leases - expired >= HARD_MAX_OUTSTANDING_LEASES
                        && !session.outstanding_leases.is_empty())
                {
                    let Some(oldest) = session.outstanding_leases.keys().next().copied() else {
                        break;
                    };
                    session.outstanding_leases.remove(&oldest);
                    expired += 1;
                }
            }
            self.total_outstanding_leases = self.total_outstanding_leases.saturating_sub(expired);
            if self.total_outstanding_leases >= HARD_MAX_OUTSTANDING_LEASES {
                message.lease_id = 0;
                continue;
            }
            let lease = self.next_lease_id;
            self.next_lease_id += 1;
            message.lease_id = lease;
            let record = LeaseRecord {
                seq: message.seq,
                subscription_id: message.subscription_id,
                enqueued_ms: message.enqueued_ms,
                byte_len: message.byte_len,
                fingerprint: notification_fingerprint(&message.notification),
                subscription_live_at_poll: self
                    .subscriptions
                    .get(&message.subscription_id)
                    .is_some_and(|s| s.session_id == session_id),
                terminal: message.notification.is_terminal_signature(),
            };
            if let Some(session) = self.sessions.get_mut(&session_id) {
                session.outstanding_leases.insert(lease, record);
                self.total_outstanding_leases = self.total_outstanding_leases.saturating_add(1);
            } else {
                message.lease_id = 0;
            }
        }
        let bytes: usize = drained.iter().map(|m| m.byte_len).sum();
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.queue_bytes = session.queue_bytes.saturating_sub(bytes);
        }
        self.total_queued_messages = self.total_queued_messages.saturating_sub(count);
        self.total_queued_bytes = self.total_queued_bytes.saturating_sub(bytes);
        add(&mut self.metrics.notifications_drained, count as u64);
        add(&mut self.metrics.bytes_drained, bytes as u64);
        Ok(drained)
    }

    /// Return polled messages to the front of the queue after a
    /// transport write failure, preserving order. The
    /// batch is validated atomically — every message must
    /// carry a live lease issued by `poll` for this session
    /// (forged, duplicated, cross-session, or already-requeued
    /// messages are refused), must be exactly the message that
    /// lease was issued for (seq, subscription, enqueue time,
    /// byte length, and notification fingerprint all match;
    /// a lease transplanted onto a mutated payload is
    /// refused), must still belong to a live subscription of
    /// this session unless it is a terminal signature
    /// notification (whose subscription is removed by design),
    /// must be in strictly increasing seq order, and
    /// per-session/global message and byte caps must still
    /// hold. On any violation nothing is requeued and 0 is
    /// returned; leases are consumed only on success. Returns
    /// how many were requeued.
    pub fn requeue_front(
        &mut self,
        session_id: SessionId,
        messages: Vec<OutboundMessage>,
    ) -> usize {
        if messages.is_empty() || messages.len() > HARD_MAX_POLL_BATCH {
            return 0;
        }
        let Some(session) = self.sessions.get(&session_id) else {
            return 0;
        };
        let mut leases = BTreeSet::new();
        let mut bytes = 0usize;
        let mut previous_seq: Option<u64> = None;
        for message in &messages {
            let Some(record) = session.outstanding_leases.get(&message.lease_id) else {
                return 0;
            };
            // The lease binds the exact drained message: any
            // mutation (payload, subscription, seq, timing,
            // length) or a non-terminal message whose
            // subscription has since been removed is refused,
            // so requeue cannot fabricate or resurrect
            // notifications. Terminal signature messages are
            // exempt from the liveness rule only: their
            // subscription is removed when they are queued.
            let subscription_live = self
                .subscriptions
                .get(&message.subscription_id)
                .is_some_and(|s| {
                    s.session_id == session_id
                        && s.request.method() == message.notification.method()
                });
            if message.lease_id == 0
                || !leases.insert(message.lease_id)
                || previous_seq.is_some_and(|previous| message.seq <= previous)
                || session.queue.iter().any(|queued| queued.seq == message.seq)
                || record.seq != message.seq
                || record.subscription_id != message.subscription_id
                || record.enqueued_ms != message.enqueued_ms
                || record.byte_len != message.byte_len
                || record.fingerprint != notification_fingerprint(&message.notification)
                || record.terminal != message.notification.is_terminal_signature()
                || (!record.terminal && (!record.subscription_live_at_poll || !subscription_live))
                || message.byte_len != message.notification.json_len(message.subscription_id)
                || message.byte_len > self.config.max_message_bytes
            {
                return 0;
            }
            previous_seq = Some(message.seq);
            bytes = match bytes.checked_add(message.byte_len) {
                Some(total) => total,
                None => return 0,
            };
        }
        if session.queue.len().saturating_add(messages.len())
            > self.config.max_queue_messages_per_session
            || session.queue_bytes.saturating_add(bytes) > self.config.max_queue_bytes_per_session
            || self.total_queued_messages.saturating_add(messages.len())
                > self.config.max_queued_messages_total
            || self.total_queued_bytes.saturating_add(bytes) > self.config.max_queued_bytes_total
        {
            return 0;
        }
        let count = messages.len();
        let session = self.sessions.get_mut(&session_id).expect("checked above");
        for lease in &leases {
            session.outstanding_leases.remove(lease);
        }
        self.total_outstanding_leases = self.total_outstanding_leases.saturating_sub(leases.len());
        for mut message in messages.into_iter().rev() {
            message.lease_id = 0;
            session.queue.push_front(message);
        }
        session.queue_bytes = session.queue_bytes.saturating_add(bytes);
        self.total_queued_messages = self.total_queued_messages.saturating_add(count);
        self.total_queued_bytes = self.total_queued_bytes.saturating_add(bytes);
        count
    }

    fn fits(&self, session: &Session, byte_len: usize) -> bool {
        session.queue.len() < self.config.max_queue_messages_per_session
            && session.queue_bytes.saturating_add(byte_len)
                <= self.config.max_queue_bytes_per_session
            && self.total_queued_messages < self.config.max_queued_messages_total
            && self.total_queued_bytes.saturating_add(byte_len)
                <= self.config.max_queued_bytes_total
    }

    /// Evict the oldest non-terminal queued message, preferring
    /// `prefer_session`, then the globally oldest by
    /// `(enqueued_ms, session_id, seq)`. Returns false when every
    /// queued message is terminal (or queues are empty).
    fn evict_oldest_non_terminal(&mut self, prefer_session: SessionId) -> bool {
        let find_in = |session: &Session| {
            session
                .queue
                .iter()
                .position(|m| !m.notification.is_terminal_signature())
        };
        // Evict only within the owning session; never
        // another tenant's queued messages.
        let target = self
            .sessions
            .get(&prefer_session)
            .and_then(find_in)
            .map(|index| (prefer_session, index));
        let Some((session_id, index)) = target else {
            return false;
        };
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return false;
        };
        let Some(evicted) = session.queue.remove(index) else {
            return false;
        };
        session.queue_bytes = session.queue_bytes.saturating_sub(evicted.byte_len);
        // An evicted message was never delivered, so clear the
        // delivered-marker it set: republication may retry it.
        if let Some(subscription) = self.subscriptions.get_mut(&evicted.subscription_id) {
            match &evicted.notification {
                Notification::Account {
                    slot,
                    write_version,
                    state,
                    ..
                } if subscription.last_account_key.as_ref().is_some_and(
                    |(last_slot, last_wv, last_state)| {
                        *last_slot == *slot && *last_wv == *write_version && **last_state == **state
                    },
                ) =>
                {
                    subscription.last_account_key = None;
                }
                Notification::Signature { received: true, .. } => {
                    subscription.received_notified = false;
                }
                _ => {}
            }
        }
        self.total_queued_messages = self.total_queued_messages.saturating_sub(1);
        self.total_queued_bytes = self.total_queued_bytes.saturating_sub(evicted.byte_len);
        inc(&mut self.metrics.notifications_evicted);
        true
    }

    /// Enqueue one notification under the backpressure policy in the
    /// module docs, updating `report` counters.
    fn enqueue(
        &mut self,
        session_id: SessionId,
        subscription_id: u64,
        notification: Notification,
        now_ms: u64,
        report: &mut PublishReport,
    ) -> EnqueueOutcome {
        let byte_len = notification.json_len(subscription_id);
        if byte_len > self.config.max_message_bytes {
            inc(&mut self.metrics.notifications_dropped);
            report.dropped += 1;
            return EnqueueOutcome::UndeliverableTerminal;
        }
        if !self.sessions.contains_key(&session_id) {
            // Session closed earlier in this fan-out.
            inc(&mut self.metrics.notifications_dropped);
            report.dropped += 1;
            return EnqueueOutcome::Dropped;
        }

        // Coalescing: replace an undelivered notification for the
        // same subscription in place when policy allows.
        let coalesce = match &notification {
            Notification::Slot(_) => self.config.coalesce_slot_notifications,
            Notification::Account { .. } => self.config.coalesce_account_notifications,
            Notification::Signature { .. } => false,
        };
        if coalesce {
            let session = self.sessions.get_mut(&session_id).expect("checked above");
            if let Some(existing) = session.queue.iter_mut().find(|m| {
                m.subscription_id == subscription_id
                    && m.notification.method() == notification.method()
            }) {
                let new_queue_bytes = session
                    .queue_bytes
                    .saturating_sub(existing.byte_len)
                    .saturating_add(byte_len);
                let new_total_bytes = self
                    .total_queued_bytes
                    .saturating_sub(existing.byte_len)
                    .saturating_add(byte_len);
                if new_queue_bytes <= self.config.max_queue_bytes_per_session
                    && new_total_bytes <= self.config.max_queued_bytes_total
                {
                    session.queue_bytes = new_queue_bytes;
                    self.total_queued_bytes = new_total_bytes;
                    existing.notification = notification;
                    existing.enqueued_ms = now_ms;
                    existing.byte_len = byte_len;
                    inc(&mut self.metrics.notifications_coalesced);
                    report.coalesced += 1;
                    return EnqueueOutcome::Coalesced;
                }
                // Replacement would break a byte cap; keep the older
                // queued payload and drop the newer one, counted.
                inc(&mut self.metrics.notifications_dropped);
                report.dropped += 1;
                return EnqueueOutcome::Dropped;
            }
        }

        // Capacity: terminal signature notifications evict; others
        // drop newest. A terminal that still cannot fit because
        // its *own* session queue is full closes that session as
        // a slow consumer instead of vanishing silently. A
        // terminal blocked only by global caps (other sessions
        // filled them; this session's queue has room and nothing
        // evictable) must not punish an innocent session: it is
        // reported undeliverable and the subscription retained
        // for republication once global room frees up.
        loop {
            let session = self.sessions.get(&session_id).expect("checked above");
            if self.fits(session, byte_len) {
                break;
            }
            if notification.is_terminal_signature() && self.evict_oldest_non_terminal(session_id) {
                report.evicted += 1;
                continue;
            }
            if notification.is_terminal_signature() {
                let session = self.sessions.get(&session_id).expect("checked above");
                let own_queue_full = session.queue.len()
                    >= self.config.max_queue_messages_per_session
                    || session.queue_bytes.saturating_add(byte_len)
                        > self.config.max_queue_bytes_per_session;
                if !own_queue_full {
                    inc(&mut self.metrics.notifications_dropped);
                    report.dropped += 1;
                    return EnqueueOutcome::UndeliverableTerminal;
                }
                self.disconnect(session_id, CloseReason::SlowConsumer);
                report.disconnected_sessions.push(session_id);
                return EnqueueOutcome::DisconnectedSlowConsumer;
            }
            inc(&mut self.metrics.notifications_dropped);
            report.dropped += 1;
            return EnqueueOutcome::Dropped;
        }

        let session = self.sessions.get_mut(&session_id).expect("checked above");
        let seq = session.next_seq;
        session.next_seq = session.next_seq.saturating_add(1);
        session.queue.push_back(OutboundMessage {
            seq,
            subscription_id,
            notification,
            enqueued_ms: now_ms,
            byte_len,
            lease_id: 0,
        });
        session.queue_bytes = session.queue_bytes.saturating_add(byte_len);
        self.total_queued_messages = self.total_queued_messages.saturating_add(1);
        self.total_queued_bytes = self.total_queued_bytes.saturating_add(byte_len);
        inc(&mut self.metrics.notifications_enqueued);
        report.enqueued += 1;
        EnqueueOutcome::Enqueued
    }

    // -- fan-out -------------------------------------------------------------

    /// Close sessions whose authenticated identity has expired
    /// at `now_ms`, before fan-out: an expired identity must not
    /// keep receiving notifications merely because the
    /// coordinator has not run [`WsService::expire`] yet.
    /// (Revoked principals' sessions are already closed by
    /// [`WsService::revoke_principal`].)
    fn close_auth_expired(&mut self, now_ms: u64) {
        let expired: Vec<SessionId> = self
            .sessions
            .values()
            .filter(|s| {
                s.auth
                    .as_ref()
                    .and_then(|a| a.expires_ms)
                    .is_some_and(|expiry| now_ms >= expiry)
            })
            .map(|s| s.id)
            .collect();
        for id in expired {
            self.disconnect(id, CloseReason::AuthExpired);
        }
    }

    /// Publish a slot event to every slot subscription. Slots must
    /// strictly increase: an event at or below the last published
    /// slot is reported `stale` with no fan-out (fork replays are
    /// the caller's to resolve before publishing).
    pub fn publish_slot(
        &mut self,
        event: SlotEvent,
        now_ms: u64,
    ) -> Result<PublishReport, WsError> {
        if event.root > event.slot
            || (event.slot == 0 && event.parent != 0)
            || (event.slot > 0 && event.parent >= event.slot)
        {
            return Err(WsError::InvalidEvent(
                "slot parent/root inconsistent with slot",
            ));
        }
        self.check_clock(now_ms)?;
        self.close_auth_expired(now_ms);
        inc(&mut self.metrics.slot_events_published);
        let targets: Vec<(u64, SessionId)> = self
            .subscriptions_by_subject
            .get(&SubjectKey::Slot)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.subscriptions.get(id))
                    .map(|s| (s.id, s.session_id))
                    .collect()
            })
            .unwrap_or_default();
        let mut report = PublishReport {
            matched: targets.len(),
            ..PublishReport::default()
        };
        if self
            .last_slot_published
            .is_some_and(|last| event.slot <= last)
        {
            report.stale = true;
            return Ok(report);
        }
        self.last_slot_published = Some(event.slot);
        for (subscription_id, session_id) in targets {
            self.enqueue(
                session_id,
                subscription_id,
                Notification::Slot(event),
                now_ms,
                &mut report,
            );
        }
        Ok(report)
    }

    /// Publish an account change to subscriptions watching that
    /// account, honoring each subscription's commitment and
    /// suppressing re-delivery of the same `(slot, write_version)`
    /// update. Oversized account data refuses the whole publish
    /// atomically (no partial fan-out).
    pub fn publish_account(
        &mut self,
        event: &AccountEvent,
        now_ms: u64,
    ) -> Result<PublishReport, WsError> {
        if event.state.data.len() > self.config.max_account_data_bytes {
            return Err(WsError::MessageTooLarge {
                bytes: event.state.data.len(),
                cap: self.config.max_account_data_bytes,
            });
        }
        self.check_clock(now_ms)?;
        self.close_auth_expired(now_ms);
        inc(&mut self.metrics.account_events_published);
        let targets: Vec<AccountTarget> = self
            .subscriptions_by_subject
            .get(&SubjectKey::Account(event.account))
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.subscriptions.get(id))
                    .filter_map(|s| match &s.request {
                        SubscriptionRequest::Account {
                            commitment,
                            encoding,
                            ..
                        } => Some(AccountTarget {
                            subscription_id: s.id,
                            session_id: s.session_id,
                            commitment: *commitment,
                            encoding: *encoding,
                            last_key: s.last_account_key.clone(),
                        }),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut report = PublishReport {
            matched: targets.len(),
            ..PublishReport::default()
        };
        let shared_state = Arc::new(event.state.clone());
        let key = (event.slot, event.write_version, Arc::clone(&shared_state));
        for AccountTarget {
            subscription_id,
            session_id,
            commitment,
            encoding,
            last_key,
        } in targets
        {
            if event.commitment < commitment {
                report.filtered_commitment += 1;
                continue;
            }
            // Exact-state duplicate suppression;
            // older updates and same-key conflicting states are
            // suppressed as stale, never delivered after newer
            // state.
            if let Some(last) = &last_key {
                if (key.0, key.1) == (last.0, last.1) && *key.2 == *last.2 {
                    report.duplicate_suppressed += 1;
                    continue;
                }
                if (key.0, key.1) <= (last.0, last.1) {
                    report.stale_suppressed += 1;
                    continue;
                }
            }
            let outcome = self.enqueue(
                session_id,
                subscription_id,
                Notification::Account {
                    account: event.account,
                    slot: event.slot,
                    write_version: event.write_version,
                    commitment: event.commitment,
                    encoding,
                    state: Arc::clone(&shared_state),
                },
                now_ms,
                &mut report,
            );
            // Only a queued notification counts as delivered; a drop
            // leaves the key unmarked so republication can retry.
            if matches!(
                outcome,
                EnqueueOutcome::Enqueued | EnqueueOutcome::Coalesced
            ) && let Some(subscription) = self.subscriptions.get_mut(&subscription_id)
            {
                subscription.last_account_key = Some(key.clone());
            }
        }
        Ok(report)
    }

    /// Publish a signature status change. Received notifications go
    /// only to opted-in subscriptions, at most once. A landed event
    /// at or above a subscription's commitment is terminal: the
    /// notification is enqueued under the never-silent policy and
    /// the subscription is removed.
    pub fn publish_signature(
        &mut self,
        event: &SignatureEvent,
        now_ms: u64,
    ) -> Result<PublishReport, WsError> {
        if let SignatureEventKind::Landed { err: Some(message) } = &event.kind
            && message.len() > MAX_SIGNATURE_ERROR_BYTES
        {
            return Err(WsError::InvalidEvent("signature error string too long"));
        }
        if event.signature.iter().all(|&b| b == 0) {
            return Err(WsError::InvalidEvent(
                "signature must not be the all-zero placeholder",
            ));
        }
        self.check_clock(now_ms)?;
        self.close_auth_expired(now_ms);
        inc(&mut self.metrics.signature_events_published);
        let targets: Vec<SignatureTarget> = self
            .subscriptions_by_subject
            .get(&SubjectKey::Signature(event.signature))
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.subscriptions.get(id))
                    .filter_map(|s| match &s.request {
                        SubscriptionRequest::Signature {
                            commitment,
                            enable_received_notification,
                            ..
                        } => Some(SignatureTarget {
                            subscription_id: s.id,
                            session_id: s.session_id,
                            commitment: *commitment,
                            enable_received: *enable_received_notification,
                            received_notified: s.received_notified,
                        }),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut report = PublishReport {
            matched: targets.len(),
            ..PublishReport::default()
        };
        for SignatureTarget {
            subscription_id,
            session_id,
            commitment,
            enable_received,
            received_notified,
        } in targets
        {
            // An earlier target in this fan-out may have closed the
            // session (slow consumer), removing this subscription.
            if !self.subscriptions.contains_key(&subscription_id) {
                report.dropped += 1;
                inc(&mut self.metrics.notifications_dropped);
                continue;
            }
            match &event.kind {
                SignatureEventKind::Received => {
                    if !enable_received || received_notified {
                        report.received_suppressed += 1;
                        continue;
                    }
                    let outcome = self.enqueue(
                        session_id,
                        subscription_id,
                        Notification::Signature {
                            signature: event.signature,
                            slot: event.slot,
                            commitment: event.commitment,
                            received: true,
                            err: None,
                            terminal: false,
                        },
                        now_ms,
                        &mut report,
                    );
                    if matches!(outcome, EnqueueOutcome::Enqueued)
                        && let Some(subscription) = self.subscriptions.get_mut(&subscription_id)
                    {
                        subscription.received_notified = true;
                    }
                }
                SignatureEventKind::Landed { err } => {
                    if event.commitment < commitment {
                        report.filtered_commitment += 1;
                        continue;
                    }
                    let outcome = self.enqueue(
                        session_id,
                        subscription_id,
                        Notification::Signature {
                            signature: event.signature,
                            slot: event.slot,
                            commitment: event.commitment,
                            received: false,
                            err: err.clone(),
                            terminal: true,
                        },
                        now_ms,
                        &mut report,
                    );
                    // An undeliverable terminal
                    // notification (oversized for the configured
                    // message cap, or blocked only by global
                    // queue caps) does not silently terminate the
                    // subscription: it is retained and reported,
                    // so the caller can republish it.
                    if matches!(outcome, EnqueueOutcome::UndeliverableTerminal) {
                        report.undeliverable_terminal += 1;
                        continue;
                    }
                    // One-shot: terminal removes the subscription
                    // whether it queued or the session was closed as
                    // a slow consumer trying to queue it.
                    if self.remove_subscription(subscription_id).is_some() {
                        inc(&mut self.metrics.subscriptions_terminated);
                        inc(&mut self.metrics.subscriptions_removed);
                        report.terminated_subscriptions += 1;
                    }
                }
            }
        }
        Ok(report)
    }
}
