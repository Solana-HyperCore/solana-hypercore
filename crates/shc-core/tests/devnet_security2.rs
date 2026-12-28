#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Devnet security wave 2: DoS bounds (admission control) and key
//! isolation hardening.
//!
//! Adversarial focus: future-dated / malformed requests must not
//! poison clocks, refill timestamps, rate windows, or prune state;
//! configuration cannot allocate unbounded heap state; bound
//! signatures cannot replay; production key policy fails closed.

use shc_core::admission_control::{
    AdmissionConfig, AdmissionController, AdmissionDecision, AdmissionRequest, BucketConfig,
    ConfigError, CostWeights, MAX_CLOCK_ADVANCE_MS, MAX_CONSECUTIVE_PRIORITY, MAX_CU_ESTIMATE,
    MAX_QUEUE_BYTES, MAX_QUEUE_COUNT, MAX_SIGNATURES_PER_REQUEST, MAX_TRACKED_SOURCES,
    PRUNE_SCAN_LIMIT, PriorityClass, RejectionReason,
};
use shc_core::key_isolation::{
    BoundContext, GuardConfig, GuardedSigner, InProcessTestSigner, IsolatedSignerStub,
    IsolationLevel, KeyMetadata, KeyPurpose, MAX_AUDIT_CAPACITY, MAX_SIGNATURES_PER_WINDOW,
    SignError, Signer, validate_production_key_set, validate_purpose_separation,
    verify_purpose_signature, verify_purpose_signature_bound_at_slot,
};

fn config() -> AdmissionConfig {
    AdmissionConfig {
        per_source: BucketConfig {
            capacity_tokens: 70,
            refill_tokens_per_sec: 7,
        },
        global: BucketConfig {
            capacity_tokens: 700_000,
            refill_tokens_per_sec: 70_000,
        },
        weights: CostWeights::default(),
        max_queue_count: 100,
        max_queue_bytes: 1_000_000,
        max_request_bytes: 4_096,
        max_tracked_sources: 16,
        unknown_reserve_count: 10,
        unknown_reserve_bytes: 1_000,
        max_consecutive_priority: 4,
    }
}

/// 100 bytes, 1 sig, 0 CU = 7_000 milli-tokens.
fn req(source: u64, payload_id: u64) -> AdmissionRequest {
    AdmissionRequest {
        source,
        class: PriorityClass::Unknown,
        bytes: 100,
        signatures: 1,
        cu_estimate: 0,
        payload_id,
    }
}

fn admitted(d: AdmissionDecision) -> u64 {
    match d {
        AdmissionDecision::Admitted { seq, .. } => seq,
        other => panic!("expected admission, got {other:?}"),
    }
}

#[test]
fn admission_config_hard_ceilings() {
    let base = config();
    for bad in [
        AdmissionConfig {
            max_queue_count: MAX_QUEUE_COUNT + 1,
            ..base
        },
        AdmissionConfig {
            max_queue_bytes: MAX_QUEUE_BYTES + 1,
            ..base
        },
        AdmissionConfig {
            max_tracked_sources: MAX_TRACKED_SOURCES + 1,
            ..base
        },
        AdmissionConfig {
            max_consecutive_priority: MAX_CONSECUTIVE_PRIORITY + 1,
            ..base
        },
        // u64::MAX queue bytes previously risked overflow in the
        // byte-cap comparison; now rejected at construction.
        AdmissionConfig {
            max_queue_bytes: u64::MAX,
            ..base
        },
    ] {
        assert_eq!(
            AdmissionController::new(bad).unwrap_err(),
            ConfigError::ConfigTooLarge
        );
    }
    // Zero weight = free dimension to maximise.
    for weights in [
        CostWeights {
            per_byte_milli: 0,
            ..CostWeights::default()
        },
        CostWeights {
            per_signature_milli: 0,
            ..CostWeights::default()
        },
        CostWeights {
            per_cu_milli: 0,
            ..CostWeights::default()
        },
    ] {
        assert_eq!(
            AdmissionController::new(AdmissionConfig { weights, ..base }).unwrap_err(),
            ConfigError::ZeroCostWeight
        );
    }
    // Reserve configured away = starvation guard gone.
    for bad in [
        AdmissionConfig {
            unknown_reserve_count: 0,
            ..base
        },
        AdmissionConfig {
            unknown_reserve_bytes: 0,
            ..base
        },
    ] {
        assert_eq!(
            AdmissionController::new(bad).unwrap_err(),
            ConfigError::InvalidReserve
        );
    }
}

#[test]
fn admission_request_dimension_bounds() {
    let mut cfg = config();
    cfg.per_source.capacity_tokens = 10_000_000;
    cfg.global.capacity_tokens = 10_000_000;
    let mut c = AdmissionController::new(cfg).unwrap();

    let mut r = req(1, 0);
    r.signatures = MAX_SIGNATURES_PER_REQUEST + 1;
    assert_eq!(
        c.admit(r, 0),
        AdmissionDecision::Rejected(RejectionReason::InvalidRequest)
    );
    r = req(1, 0);
    r.cu_estimate = MAX_CU_ESTIMATE + 1;
    assert_eq!(
        c.admit(r, 0),
        AdmissionDecision::Rejected(RejectionReason::InvalidRequest)
    );
    // At the bounds: admitted (and charged for every unit).
    r = req(1, 1);
    r.signatures = MAX_SIGNATURES_PER_REQUEST;
    admitted(c.admit(r, 0));
    r = req(1, 2);
    r.cu_estimate = MAX_CU_ESTIMATE;
    admitted(c.admit(r, 0));
    assert_eq!(c.tracked_sources(), 1);
}

#[test]
fn future_dated_junk_does_not_poison_clock_or_refill() {
    let mut c = AdmissionController::new(config()).unwrap();
    // Drain source 1 at t=0 (10 x 7 tokens = 70-token bucket).
    for i in 0..10 {
        admitted(c.admit(req(1, i), 0));
    }
    // Future-dated malformed and never-admissible junk.
    let mut junk = req(1, 90);
    junk.bytes = 0;
    assert!(matches!(
        c.admit(junk, u64::MAX),
        AdmissionDecision::Rejected(RejectionReason::InvalidRequest)
    ));
    junk = req(1, 91);
    junk.bytes = 4_097;
    assert!(matches!(
        c.admit(junk, u64::MAX),
        AdmissionDecision::Rejected(RejectionReason::OversizedRequest)
    ));
    junk = req(1, 92);
    junk.cu_estimate = MAX_CU_ESTIMATE; // cost >> 70-token capacity
    assert!(matches!(
        c.admit(junk, u64::MAX),
        AdmissionDecision::Rejected(RejectionReason::CostExceedsCapacity)
    ));
    // Real time t=1_000: exactly one request's worth has refilled.
    // If junk had moved the clock/refill timestamps, this would be
    // rate-limited (or the bucket would wrongly be full).
    admitted(c.admit(req(1, 93), 1_000));
    assert_eq!(c.source_available_milli(1, 1_000), Some(0));
    assert_eq!(c.metrics().clock_regressions, 0);
}

#[test]
fn future_dated_rejection_does_not_commit_refill() {
    // Queue-full rejection at a future time must not commit the
    // global/source refill timestamps.
    let mut cfg = config();
    cfg.max_queue_count = 11;
    cfg.unknown_reserve_count = 1;
    let mut c = AdmissionController::new(cfg).unwrap();
    for i in 0..10 {
        admitted(c.admit(req(1, i), 0));
    }
    admitted(c.admit(req(2, 100), 0)); // queue now 11/11, source 2 at 63 tokens
    // Valid but queue-full, far in the future.
    assert_eq!(
        c.admit(req(2, 101), 10_000_000),
        AdmissionDecision::Rejected(RejectionReason::QueueFullCount)
    );
    // Free one slot, then admit at real t=0: source 2 still has
    // exactly 63 tokens (no future refill was committed), so nine
    // more admissions drain it precisely. Dequeue between each to
    // keep the queue from binding.
    assert!(c.pop_next(0).is_some());
    for i in 0..9 {
        admitted(c.admit(req(2, 200 + i), 0));
        assert!(c.pop_next(0).is_some());
    }
    assert_eq!(c.source_available_milli(2, 0), Some(0));
}

#[test]
fn single_call_clock_advance_is_clamped() {
    let mut c = AdmissionController::new(config()).unwrap();
    admitted(c.admit(req(1, 0), 0));
    // A valid request dated u64::MAX advances effective time by at
    // most MAX_CLOCK_ADVANCE_MS, visible in the enqueue timestamp.
    admitted(c.admit(req(1, 1), u64::MAX));
    assert!(c.pop_next(MAX_CLOCK_ADVANCE_MS).is_some());
    let entry = c.pop_next(MAX_CLOCK_ADVANCE_MS).unwrap();
    assert_eq!(entry.enqueued_ms, MAX_CLOCK_ADVANCE_MS);
    // Regression to real time clamps to effective time, counted,
    // and grants no extra refill beyond it.
    let before = c.source_available_milli(1, MAX_CLOCK_ADVANCE_MS);
    let _ = c.admit(req(1, 2), 5);
    assert_eq!(c.metrics().clock_regressions, 1);
    assert_eq!(c.source_available_milli(1, MAX_CLOCK_ADVANCE_MS), {
        // Either admitted (charged 7_000) or rejected (unchanged);
        // never refilled past the clamped balance.
        let b = before.unwrap();
        if c.metrics().admitted_total == 3 {
            Some(b - 7_000)
        } else {
            Some(b)
        }
    });
}

#[test]
fn cancel_front_back_middle_and_missing() {
    let mut cfg = config();
    cfg.per_source.capacity_tokens = 100_000;
    let mut c = AdmissionController::new(cfg).unwrap();
    let seqs: Vec<u64> = (0..20).map(|i| admitted(c.admit(req(1, i), 0))).collect();
    assert_eq!(c.queue_bytes(), 2_000);
    // Back (the pipeline's synchronous-cancel shape), front, middle.
    assert_eq!(c.cancel(*seqs.last().unwrap()).unwrap().payload_id, 19);
    assert_eq!(c.cancel(seqs[0]).unwrap().payload_id, 0);
    assert_eq!(c.cancel(seqs[10]).unwrap().payload_id, 10);
    assert!(c.cancel(seqs[10]).is_none());
    assert!(c.cancel(u64::MAX).is_none());
    assert_eq!(c.queue_count(), 17);
    assert_eq!(c.queue_bytes(), 1_700);
    assert_eq!(c.metrics().cancelled_total, 3);
}

#[test]
fn expire_is_front_prefix_and_exact() {
    let mut cfg = config();
    cfg.per_source.capacity_tokens = 100_000;
    let mut c = AdmissionController::new(cfg).unwrap();
    for i in 0..5 {
        admitted(c.admit(req(1, i), i * 100));
    }
    // At t=450, max age 200: t=0,100,200 expire (age > 200);
    // t=300 (age 150) and t=400 stay. Repeated call expires none.
    assert_eq!(c.expire_older_than(450, 200), 3);
    assert_eq!(c.expire_older_than(450, 200), 0);
    assert_eq!(c.queue_count(), 2);
    assert_eq!(c.queue_bytes(), 200);
    assert_eq!(c.pop_next(450).unwrap().payload_id, 3);
}

#[test]
fn prune_scan_is_bounded() {
    let sources = PRUNE_SCAN_LIMIT + 808;
    let mut cfg = config();
    cfg.max_tracked_sources = sources;
    cfg.max_queue_count = sources + 100;
    cfg.global.capacity_tokens = 10_000_000;
    let mut c = AdmissionController::new(cfg).unwrap();
    for source in 0..sources as u64 {
        admitted(c.admit(req(source, source), 0));
    }
    assert_eq!(c.tracked_sources(), sources);
    // At t=1_000 every bucket has refilled to full. A new source
    // triggers one prune scan, bounded to PRUNE_SCAN_LIMIT entries.
    admitted(c.admit(req(999_999, 0), 1_000));
    let pruned = c.metrics().source_buckets_pruned;
    assert!(
        pruned > 0 && pruned <= PRUNE_SCAN_LIMIT as u64,
        "pruned={pruned}"
    );
    assert_eq!(c.tracked_sources(), sources - pruned as usize + 1);
}

// ---------- key isolation ----------

/// The authorized validator identity: a real derived public key.
/// Rejects weak/small-order authorized validators at config
/// time, so the old `[4u8; 32]` placeholder is now InvalidConfig
/// (pinned in guard_config_hard_ceilings).
fn validator_key() -> [u8; 32] {
    InProcessTestSigner::new([4u8; 32], KeyPurpose::Identity)
        .metadata()
        .public_key
}

fn guard_config() -> GuardConfig {
    GuardConfig {
        max_signatures_per_window: 3,
        window_ms: 1_000,
        max_total_signatures: None,
        audit_capacity: 16,
        allow_unbound_signing: true,
        authorized_validator: Some(validator_key()),
    }
}

fn guarded() -> GuardedSigner<InProcessTestSigner> {
    GuardedSigner::new(
        InProcessTestSigner::new([7u8; 32], KeyPurpose::Vote),
        guard_config(),
    )
    .unwrap()
}

#[test]
fn guard_config_hard_ceilings() {
    let signer = || InProcessTestSigner::new([6u8; 32], KeyPurpose::Vote);
    for bad in [
        GuardConfig {
            audit_capacity: MAX_AUDIT_CAPACITY + 1,
            ..guard_config()
        },
        GuardConfig {
            max_signatures_per_window: MAX_SIGNATURES_PER_WINDOW + 1,
            ..guard_config()
        },
        // A weak/small-order authorized validator identifies
        // no real secret holder; refused at config time.
        GuardConfig {
            authorized_validator: Some([4u8; 32]),
            ..guard_config()
        },
    ] {
        assert!(matches!(
            GuardedSigner::new(signer(), bad),
            Err(SignError::InvalidConfig)
        ));
    }
}

#[test]
fn future_dated_probe_does_not_poison_signer_clock() {
    let mut g = guarded();
    g.sign_digest_at(KeyPurpose::Vote, &[1u8; 32], 100).unwrap();
    // Purpose-mismatch probe dated u64::MAX: rejected, audited, and
    // must not advance the clock.
    assert!(matches!(
        g.sign_digest_at(KeyPurpose::Withdraw, &[1u8; 32], u64::MAX),
        Err(SignError::PurposeMismatch { .. })
    ));
    // Legitimate signing at real time still works (previously this
    // was a permanent ClockRegression lockout).
    g.sign_digest_at(KeyPurpose::Vote, &[2u8; 32], 101).unwrap();
    assert_eq!(g.counts().approved, 2);
    assert_eq!(g.counts().rejected_purpose_mismatch, 1);
}

/// Signer that refuses one sentinel digest, to prove a future-dated
/// inner refusal does not prune the rate window.
struct FlakySigner {
    inner: InProcessTestSigner,
}
impl Signer for FlakySigner {
    fn metadata(&self) -> &KeyMetadata {
        self.inner.metadata()
    }
    fn sign_digest(
        &mut self,
        purpose: KeyPurpose,
        digest: &[u8; 32],
    ) -> Result<[u8; 64], SignError> {
        if *digest == [0xFFu8; 32] {
            return Err(SignError::ExternalChannelUnavailable);
        }
        self.inner.sign_digest(purpose, digest)
    }
}

#[test]
fn future_dated_refusal_does_not_reset_rate_window() {
    let mut g = GuardedSigner::new(
        FlakySigner {
            inner: InProcessTestSigner::new([8u8; 32], KeyPurpose::Vote),
        },
        guard_config(),
    )
    .unwrap();
    // Fill the window (3) at t=100.
    for i in 0..3u8 {
        g.sign_digest_at(KeyPurpose::Vote, &[i; 32], 100).unwrap();
    }
    // Window full at real time.
    assert!(matches!(
        g.sign_digest_at(KeyPurpose::Vote, &[9u8; 32], 101),
        Err(SignError::RateLimitExceeded { .. })
    ));
    // Future-dated request passes the (aged-out) rate check, then
    // the inner signer refuses. That refusal must not prune the
    // approval window or advance the clock.
    assert_eq!(
        g.sign_digest_at(KeyPurpose::Vote, &[0xFFu8; 32], 10_000_000),
        Err(SignError::ExternalChannelUnavailable)
    );
    assert!(matches!(
        g.sign_digest_at(KeyPurpose::Vote, &[9u8; 32], 102),
        Err(SignError::RateLimitExceeded { .. })
    ));
    // Window slides at t=1_100 as before.
    g.sign_digest_at(KeyPurpose::Vote, &[9u8; 32], 1_100)
        .unwrap();
}

fn bound_ctx(nonce: u64) -> BoundContext {
    BoundContext {
        genesis_hash: [3u8; 32],
        validator: validator_key(),
        slot: 100,
        expiry_slot: 110,
        nonce,
    }
}

#[test]
fn bound_signing_replay_window_and_context() {
    let mut cfg = guard_config();
    cfg.max_signatures_per_window = 100;
    let mut g =
        GuardedSigner::new(InProcessTestSigner::new([9u8; 32], KeyPurpose::Vote), cfg).unwrap();
    let digest = [5u8; 32];
    let ctx = bound_ctx(1);
    let sig = g
        .sign_digest_bound_at(KeyPurpose::Vote, &digest, &ctx, 0)
        .unwrap();
    let pk = g.metadata().public_key;
    // Verifies inside the slot window only.
    for (current, ok) in [(99, false), (100, true), (110, true), (111, false)] {
        assert_eq!(
            verify_purpose_signature_bound_at_slot(
                &pk,
                KeyPurpose::Vote,
                &digest,
                &ctx.genesis_hash,
                &ctx.validator,
                ctx.slot,
                ctx.expiry_slot,
                ctx.nonce,
                current,
                &sig
            ),
            ok,
            "current_slot={current}"
        );
    }
    // Not an unbound signature, not another validator's.
    assert!(!verify_purpose_signature(
        &pk,
        KeyPurpose::Vote,
        &digest,
        &sig
    ));
    assert!(!verify_purpose_signature_bound_at_slot(
        &pk,
        KeyPurpose::Vote,
        &digest,
        &ctx.genesis_hash,
        &[6u8; 32],
        ctx.slot,
        ctx.expiry_slot,
        ctx.nonce,
        105,
        &sig
    ));
    // Replay of the same nonce (and any lower nonce) is rejected.
    assert_eq!(
        g.sign_digest_bound_at(KeyPurpose::Vote, &digest, &bound_ctx(1), 1),
        Err(SignError::NonceReplay {
            last_nonce: 1,
            supplied_nonce: 1
        })
    );
    assert!(matches!(
        g.sign_digest_bound_at(KeyPurpose::Vote, &digest, &bound_ctx(0), 1),
        Err(SignError::NonceReplay { .. })
    ));
    // A rejected request does not consume its nonce: purpose
    // mismatch with nonce 2, then nonce 2 legitimately succeeds.
    assert!(matches!(
        g.sign_digest_bound_at(KeyPurpose::Withdraw, &digest, &bound_ctx(2), 1),
        Err(SignError::PurposeMismatch { .. })
    ));
    g.sign_digest_bound_at(KeyPurpose::Vote, &digest, &bound_ctx(2), 1)
        .unwrap();
    // Empty slot window rejected, nonce not consumed.
    let mut bad = bound_ctx(3);
    bad.expiry_slot = bad.slot - 1;
    assert!(matches!(
        g.sign_digest_bound_at(KeyPurpose::Vote, &digest, &bad, 2),
        Err(SignError::InvalidSlotWindow { .. })
    ));
    g.sign_digest_bound_at(KeyPurpose::Vote, &digest, &bound_ctx(3), 2)
        .unwrap();
}

#[test]
fn bound_signing_stub_fails_closed() {
    let mut g = GuardedSigner::new(
        IsolatedSignerStub::without_channel([9u8; 32], KeyPurpose::Withdraw),
        guard_config(),
    )
    .unwrap();
    assert_eq!(
        g.sign_digest_bound_at(KeyPurpose::Withdraw, &[1u8; 32], &bound_ctx(1), 0),
        Err(SignError::ExternalChannelUnavailable)
    );
    assert_eq!(g.counts().approved, 0);
}

#[test]
fn production_key_set_policy() {
    let identity = InProcessTestSigner::new([1u8; 32], KeyPurpose::Identity);
    let stub = IsolatedSignerStub::without_channel([9u8; 32], KeyPurpose::Withdraw);
    // Separation alone passes; production policy must not.
    let keys = [*identity.metadata(), *stub.metadata()];
    assert_eq!(validate_purpose_separation(&keys), Ok(()));
    assert_eq!(
        validate_production_key_set(&keys),
        Err(SignError::NotProductionIsolated {
            purpose: KeyPurpose::Identity
        })
    );
    // Genuinely isolated full purpose set passes.
    let mk = |seed: u8, purpose: KeyPurpose| KeyMetadata {
        public_key: InProcessTestSigner::new([seed; 32], purpose)
            .metadata()
            .public_key,
        purpose,
        isolation: IsolationLevel::IsolatedExternal,
    };
    let isolated = mk(10, KeyPurpose::Vote);
    assert!(isolated.is_production_ready());
    assert!(
        validate_production_key_set(&[isolated]).is_err(),
        "incomplete set refused"
    );
    assert_eq!(
        validate_production_key_set(&[
            mk(11, KeyPurpose::Identity),
            isolated,
            mk(12, KeyPurpose::Withdraw)
        ]),
        Ok(())
    );
    // All-zero public key rejected everywhere.
    let zero = KeyMetadata {
        public_key: [0u8; 32],
        ..isolated
    };
    assert_eq!(
        validate_purpose_separation(&[zero]),
        Err(SignError::InvalidPublicKey)
    );
    assert_eq!(
        validate_production_key_set(&[zero]),
        Err(SignError::InvalidPublicKey)
    );
}

#[test]
fn audit_eviction_is_counted() {
    let mut cfg = guard_config();
    cfg.audit_capacity = 4;
    cfg.max_signatures_per_window = 100;
    let mut g =
        GuardedSigner::new(InProcessTestSigner::new([4u8; 32], KeyPurpose::Vote), cfg).unwrap();
    // Rejection flood churns the retained log; counts stay exact
    // and evictions are visible, not silent.
    for _ in 0..10 {
        let _ = g.sign_digest_at(KeyPurpose::Withdraw, &[0u8; 32], 0);
    }
    let counts = g.counts();
    assert_eq!(counts.total_requests, 10);
    assert_eq!(counts.rejected_purpose_mismatch, 10);
    assert_eq!(counts.audit_evicted, 6);
    assert_eq!(g.audit_len(), 4);
    let seqs: Vec<u64> = g.audit_log().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![7, 8, 9, 10]);
}
