#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Devnet PQ controlled activation (round 2): genesis/epoch pinning,
//! exact scheme allowlist, bounded activation window + kill switch,
//! registry pin digest, and replay separation across clusters/epochs.
//!
//! Research/devnet mode only throughout: default activation refuses,
//! success is never mainnet admission, and nothing here is a
//! quantum-safe claim. No network/devnet validator is contacted;
//! "devnet" is the pinned cluster identity (genesis hash) an
//! activation is bound to.

use shc_oracle::pq_auth::{
    MonotonicSlot, PqActivation, PqActivationStatus, PqAuthError, PqSignerMaterial, ReplayGuard,
    ReplayStore, VerifyCostBudget, authorize_pq_research_activated, build_signed_envelope,
};
use shc_oracle::pq_envelope::{PqScheme, decode_envelope};
use shc_oracle::pq_hardening::{
    AccountId, HardeningError, KeyEvent, KeyMetadata, KeyState, KeyStorageClass, PqKeyRegistry,
    RegisteredKey, RequiredSigners, StrictBinding, authorize_bound_activated, registration_message,
};

const GENESIS_A: [u8; 32] = [0xA1; 32];
const GENESIS_B: [u8; 32] = [0xB2; 32];
const EPOCH: u64 = 3;
const ACTIVATE: u64 = 100;
const DEACTIVATE: u64 = 500;
const NOW: u64 = 150;
const BATCH: u64 = 7;
const MSG: &[u8] = b"devnet pq transfer message";
const SCHEME: PqScheme = PqScheme::HybridEd25519MlDsa44;

fn activation(genesis: [u8; 32], epoch: u64) -> PqActivation {
    PqActivation::scheduled(genesis, epoch, ACTIVATE, DEACTIVATE, &[SCHEME], false)
        .expect("schedule activation")
}

fn material(scheme: PqScheme, ed: u8, pq: u8) -> PqSignerMaterial {
    match scheme {
        PqScheme::HybridEd25519MlDsa44 => PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [ed; 32],
            pq_seed: [pq; 32],
        },
        PqScheme::HybridEd25519MlDsa65 => PqSignerMaterial::HybridMlDsa65 {
            ed25519_seed: [ed; 32],
            pq_seed: [pq; 32],
        },
        other => panic!("test material not implemented for {other:?}"),
    }
}

fn envelope(
    domain: &[u8],
    scheme: PqScheme,
    signers: &[(u8, u8)],
    message: &[u8],
    batch: u64,
    slot: u64,
    expiry: u64,
) -> Vec<u8> {
    let materials: Vec<PqSignerMaterial> = signers
        .iter()
        .map(|&(ed, pq)| material(scheme, ed, pq))
        .collect();
    build_signed_envelope(scheme, domain, slot, batch, expiry, message, &materials)
        .expect("build test envelope")
}

fn public_key_of(scheme: PqScheme, ed: u8, pq: u8) -> Vec<u8> {
    let bytes = envelope(
        b"solana-hypercore/pq-research/v1",
        scheme,
        &[(ed, pq)],
        b"key extraction",
        1,
        100,
        200,
    );
    decode_envelope(&bytes).unwrap().signers[0].key.clone()
}

fn register(
    registry: &mut PqKeyRegistry,
    account: AccountId,
    scheme: PqScheme,
    ed: u8,
    pq: u8,
    nonce: u64,
    domain: &[u8],
) {
    let public_key = public_key_of(scheme, ed, pq);
    let entry = RegisteredKey {
        account,
        scheme,
        metadata: KeyMetadata {
            fingerprint: KeyMetadata::fingerprint_of(scheme, &public_key).unwrap(),
            scheme,
            state: KeyState::Active,
            storage: KeyStorageClass::MemoryOnlyTest,
            created_slot: 10,
            expires_slot: Some(1_000),
            successor_fingerprint: None,
            research_only: true,
        },
        public_key: public_key.clone(),
    };
    let pop_message = registration_message(account, scheme, &public_key, &entry.metadata, nonce);
    let pop = envelope(domain, scheme, &[(ed, pq)], &pop_message, 1, 100, 200);
    registry
        .register(entry, &pop, domain, NOW, nonce)
        .expect("register key");
}

fn account(byte: u8) -> AccountId {
    AccountId([byte; 32])
}

fn requirement() -> RequiredSigners {
    RequiredSigners {
        fee_payer: account(1),
        required: vec![account(1)],
        threshold: 1,
    }
}

fn binding(domain: &[u8], message: &[u8], batch: u64, current_slot: u64) -> StrictBinding {
    StrictBinding {
        domain: domain.to_vec(),
        current_slot,
        batch_id: batch,
        message_sha256: shc_core::hash::sha256(message),
    }
}

fn generous_budget() -> VerifyCostBudget {
    VerifyCostBudget::new(64, 10_000, 64 * 1024 * 1024)
}

/// Registry with account(1)'s SCHEME key, plus the activation for
/// GENESIS_A/EPOCH and its domain.
fn setup() -> (PqActivation, Vec<u8>, PqKeyRegistry) {
    let act = activation(GENESIS_A, EPOCH);
    let domain = act.domain().expect("scheduled domain");
    let mut registry = PqKeyRegistry::new(16);
    register(&mut registry, account(1), SCHEME, 0x22, 0x11, 1, &domain);
    (act, domain, registry)
}

#[test]
fn activation_parameters_fail_closed() {
    let bad = |result: Result<PqActivation, PqAuthError>| {
        assert!(matches!(result, Err(PqAuthError::BadActivation(_))));
    };
    // Unset pins.
    bad(PqActivation::scheduled(
        [0; 32],
        EPOCH,
        ACTIVATE,
        DEACTIVATE,
        &[SCHEME],
        false,
    ));
    bad(PqActivation::scheduled(
        GENESIS_A,
        0,
        ACTIVATE,
        DEACTIVATE,
        &[SCHEME],
        false,
    ));
    // Empty/inverted and unbounded windows.
    bad(PqActivation::scheduled(
        GENESIS_A,
        EPOCH,
        DEACTIVATE,
        DEACTIVATE,
        &[SCHEME],
        false,
    ));
    bad(PqActivation::scheduled(
        GENESIS_A,
        EPOCH,
        0,
        shc_oracle::pq_auth::MAX_PQ_ACTIVATION_WINDOW_SLOTS + 1,
        &[SCHEME],
        false,
    ));
    // Scheme pin: empty, duplicate, PQ-only, Falcon without opt-in,
    // and opt-in without a Falcon scheme are all inconsistent pins.
    bad(PqActivation::scheduled(
        GENESIS_A,
        EPOCH,
        ACTIVATE,
        DEACTIVATE,
        &[],
        false,
    ));
    bad(PqActivation::scheduled(
        GENESIS_A,
        EPOCH,
        ACTIVATE,
        DEACTIVATE,
        &[SCHEME, SCHEME],
        false,
    ));
    bad(PqActivation::scheduled(
        GENESIS_A,
        EPOCH,
        ACTIVATE,
        DEACTIVATE,
        &[PqScheme::MlDsa44],
        false,
    ));
    bad(PqActivation::scheduled(
        GENESIS_A,
        EPOCH,
        ACTIVATE,
        DEACTIVATE,
        &[PqScheme::HybridEd25519Falcon512Provisional],
        false,
    ));
    bad(PqActivation::scheduled(
        GENESIS_A,
        EPOCH,
        ACTIVATE,
        DEACTIVATE,
        &[SCHEME],
        true,
    ));
    // Falcon hybrid with its explicit opt-in is a consistent pin.
    let falcon = PqActivation::scheduled(
        GENESIS_A,
        EPOCH,
        ACTIVATE,
        DEACTIVATE,
        &[PqScheme::HybridEd25519Falcon512Provisional],
        true,
    )
    .expect("falcon pin with opt-in");
    assert!(falcon.derived_config().allow_falcon_provisional);
    assert!(falcon.derived_config().require_hybrid);

    // Default/disabled: no domain, no id, disabled derived config.
    let disabled = PqActivation::default();
    assert_eq!(disabled.status_at(NOW), PqActivationStatus::Disabled);
    assert_eq!(disabled.domain(), None);
    assert_eq!(disabled.activation_id(), None);
    assert!(!disabled.derived_config().enabled);

    // Domain/id pinning: genesis and epoch change both; window and
    // scheme list change the id (domain is genesis+epoch by design,
    // window/scheme are enforced by check_envelope).
    let base = activation(GENESIS_A, EPOCH);
    let other_genesis = activation(GENESIS_B, EPOCH);
    let other_epoch = activation(GENESIS_A, EPOCH + 1);
    let other_window = PqActivation::scheduled(
        GENESIS_A,
        EPOCH,
        ACTIVATE,
        DEACTIVATE + 100,
        &[SCHEME],
        false,
    )
    .unwrap();
    assert_ne!(base.domain(), other_genesis.domain());
    assert_ne!(base.domain(), other_epoch.domain());
    assert_ne!(base.activation_id(), other_genesis.activation_id());
    assert_ne!(base.activation_id(), other_epoch.activation_id());
    assert_ne!(base.activation_id(), other_window.activation_id());
    assert_eq!(base.domain(), other_window.domain());
    let domain = base.domain().unwrap();
    assert!(domain.len() <= 64 && domain.iter().all(|b| b.is_ascii_graphic()));
    assert_eq!(base.status_at(ACTIVATE - 1), PqActivationStatus::Armed);
    assert_eq!(base.status_at(ACTIVATE), PqActivationStatus::Active);
    assert_eq!(base.status_at(DEACTIVATE - 1), PqActivationStatus::Active);
    assert_eq!(base.status_at(DEACTIVATE), PqActivationStatus::Expired);
}

#[test]
fn activated_bound_authorizes_and_receipt_carries_pins() {
    let (act, domain, registry) = setup();
    let pin = registry.pin_digest();
    let bytes = envelope(&domain, SCHEME, &[(0x22, 0x11)], MSG, BATCH, 120, 300);
    let ok = authorize_bound_activated(
        &bytes,
        &act,
        pin,
        &binding(&domain, MSG, BATCH, NOW),
        &registry,
        &requirement(),
        &mut ReplayGuard::new(64),
        &mut MonotonicSlot::new(),
        &mut generous_budget(),
    )
    .expect("activated bound authorization");
    assert_eq!(ok.bound().accounts(), &[account(1)]);
    assert_eq!(ok.activation_id(), act.activation_id().unwrap());
    assert_eq!(ok.genesis_hash(), GENESIS_A);
    assert_eq!(ok.epoch(), EPOCH);
    assert_eq!(ok.registry_pin(), pin);
    assert!(ok.research_only());
    assert!(!ok.mainnet_admission_authorized());
    assert!(!ok.bound().mainnet_admission_authorized());
}

#[test]
fn disabled_armed_expired_halted_refuse_without_burning_state() {
    let (act, domain, registry) = setup();
    let pin = registry.pin_digest();
    // Envelope window inside [ACTIVATE, DEACTIVATE) and valid at NOW
    // and at 250, so the same bytes can succeed after refusals.
    let bytes = envelope(&domain, SCHEME, &[(0x22, 0x11)], MSG, BATCH, 120, 400);
    let mut store = ReplayGuard::new(64);
    let mut slot_guard = MonotonicSlot::new();
    let mut budget = generous_budget();
    let budget_before = budget.remaining_envelopes();

    let attempt = |activation: &PqActivation,
                   current_slot: u64,
                   store: &mut ReplayGuard,
                   slot_guard: &mut MonotonicSlot,
                   budget: &mut VerifyCostBudget| {
        authorize_bound_activated(
            &bytes,
            activation,
            pin,
            &binding(&domain, MSG, BATCH, current_slot),
            &registry,
            &requirement(),
            store,
            slot_guard,
            budget,
        )
    };

    // Disabled (default), armed (before window), expired (window
    // over), halted (kill switch inside the window).
    assert!(matches!(
        attempt(
            &PqActivation::disabled(),
            NOW,
            &mut store,
            &mut slot_guard,
            &mut budget
        ),
        Err(HardeningError::Auth(PqAuthError::ActivationRefused(_)))
    ));
    assert!(matches!(
        attempt(&act, ACTIVATE - 1, &mut store, &mut slot_guard, &mut budget),
        Err(HardeningError::Auth(PqAuthError::ActivationRefused(_)))
    ));
    assert!(matches!(
        attempt(&act, DEACTIVATE, &mut store, &mut slot_guard, &mut budget),
        Err(HardeningError::Auth(PqAuthError::ActivationRefused(_)))
    ));
    let mut halted = activation([0xC3; 32], EPOCH); // unique: halt registry is process-global (D4-54)
    halted.halt();
    assert_eq!(halted.status_at(NOW), PqActivationStatus::Halted);
    assert!(!halted.derived_config().enabled);
    assert!(matches!(
        attempt(&halted, NOW, &mut store, &mut slot_guard, &mut budget),
        Err(HardeningError::Auth(PqAuthError::ActivationRefused(_)))
    ));

    // Nothing was burned: no replay record, no budget, no slot mark.
    assert_eq!(store.live_records(), 0);
    assert_eq!(budget.remaining_envelopes(), budget_before);
    assert_eq!(slot_guard.last_authorized_slot(), None);

    // The same envelope still authorizes once legitimately active.
    attempt(&act, NOW, &mut store, &mut slot_guard, &mut budget).expect("active after refusals");
    assert_eq!(store.live_records(), 2);
}

#[test]
fn cross_cluster_cross_epoch_and_generic_domain_rejected() {
    let (act_a, domain_a, registry) = setup();
    let pin = registry.pin_digest();
    let act_b = activation(GENESIS_B, EPOCH);
    let domain_b = act_b.domain().unwrap();
    let act_epoch2 = activation(GENESIS_A, EPOCH + 1);
    let domain_epoch2 = act_epoch2.domain().unwrap();

    let bytes_a = envelope(&domain_a, SCHEME, &[(0x22, 0x11)], MSG, BATCH, 120, 300);
    let bytes_b = envelope(&domain_b, SCHEME, &[(0x22, 0x11)], MSG, BATCH, 120, 300);
    let bytes_epoch2 = envelope(
        &domain_epoch2,
        SCHEME,
        &[(0x22, 0x11)],
        MSG,
        BATCH,
        120,
        300,
    );
    let bytes_generic = envelope(
        b"solana-hypercore/pq-research/v1",
        SCHEME,
        &[(0x22, 0x11)],
        MSG,
        BATCH,
        120,
        300,
    );

    let mut store = ReplayGuard::new(64);
    let mut slot_guard = MonotonicSlot::new();
    let mut budget = generous_budget();
    let attempt = |bytes: &[u8],
                   store: &mut ReplayGuard,
                   slot_guard: &mut MonotonicSlot,
                   budget: &mut VerifyCostBudget| {
        authorize_bound_activated(
            bytes,
            &act_a,
            pin,
            &binding(&domain_a, MSG, BATCH, NOW),
            &registry,
            &requirement(),
            store,
            slot_guard,
            budget,
        )
    };

    // Same key/message signed for another cluster, another epoch, or
    // the generic research domain: none authorize under this pin.
    for foreign in [&bytes_b, &bytes_epoch2, &bytes_generic] {
        assert!(matches!(
            attempt(foreign, &mut store, &mut slot_guard, &mut budget),
            Err(HardeningError::Auth(
                PqAuthError::ActivationBindingMismatch(_)
            ))
        ));
    }
    assert_eq!(store.live_records(), 0);

    // Expected-binding domain must itself equal the pinned domain.
    assert!(matches!(
        authorize_bound_activated(
            &bytes_a,
            &act_a,
            pin,
            &binding(b"solana-hypercore/pq-research/v1", MSG, BATCH, NOW),
            &registry,
            &requirement(),
            &mut store,
            &mut slot_guard,
            &mut budget,
        ),
        Err(HardeningError::BindingMismatch { .. })
    ));

    attempt(&bytes_a, &mut store, &mut slot_guard, &mut budget).expect("pinned cluster envelope");
    // Replay: exact resubmission, and re-signing the same message
    // under a fresh batch, are both replay in this activation.
    assert!(matches!(
        attempt(&bytes_a, &mut store, &mut slot_guard, &mut budget),
        Err(HardeningError::Auth(PqAuthError::Replay))
    ));
    let resigned = envelope(&domain_a, SCHEME, &[(0x22, 0x11)], MSG, BATCH + 1, 130, 300);
    assert!(matches!(
        authorize_bound_activated(
            &resigned,
            &act_a,
            pin,
            &binding(&domain_a, MSG, BATCH + 1, NOW),
            &registry,
            &requirement(),
            &mut store,
            &mut slot_guard,
            &mut budget,
        ),
        Err(HardeningError::Auth(PqAuthError::Replay))
    ));

    // The other cluster's envelope is a distinct replay identity:
    // authorizing it under its own activation (same store) is not
    // blocked by cluster A's record. Separation, not a global burn.
    authorize_pq_research_activated(
        &bytes_b,
        &act_b,
        NOW,
        BATCH,
        &mut store,
        &mut slot_guard,
        &mut budget,
    )
    .expect("other cluster under its own activation");
}

#[test]
fn scheme_allowlist_and_envelope_window_pinned() {
    let (act, domain, mut registry) = setup();
    // Register a HybridMlDsa65 key too, then pin that registry: the
    // per-account pin would accept it, the activation allowlist
    // (HybridMlDsa44 only) must not.
    register(
        &mut registry,
        account(2),
        PqScheme::HybridEd25519MlDsa65,
        0x33,
        0x44,
        2,
        &domain,
    );
    let pin = registry.pin_digest();
    let req2 = RequiredSigners {
        fee_payer: account(2),
        required: vec![account(2)],
        threshold: 1,
    };
    let bytes65 = envelope(
        &domain,
        PqScheme::HybridEd25519MlDsa65,
        &[(0x33, 0x44)],
        MSG,
        BATCH,
        120,
        300,
    );
    assert!(matches!(
        authorize_bound_activated(
            &bytes65,
            &act,
            pin,
            &binding(&domain, MSG, BATCH, NOW),
            &registry,
            &req2,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget(),
        ),
        Err(HardeningError::Auth(
            PqAuthError::ActivationBindingMismatch(_)
        ))
    ));

    // Pre-signed before activation, and expiring at/past
    // deactivation: refused even while currently active.
    for (slot, expiry) in [(ACTIVATE - 10, 300), (120, DEACTIVATE)] {
        let bytes = envelope(&domain, SCHEME, &[(0x22, 0x11)], MSG, BATCH, slot, expiry);
        assert!(matches!(
            authorize_bound_activated(
                &bytes,
                &act,
                pin,
                &binding(&domain, MSG, BATCH, NOW),
                &registry,
                &requirement(),
                &mut ReplayGuard::new(64),
                &mut MonotonicSlot::new(),
                &mut generous_budget(),
            ),
            Err(HardeningError::Auth(
                PqAuthError::ActivationBindingMismatch(_)
            ))
        ));
    }
}

#[test]
fn registry_mutation_after_pinning_fails_closed_until_repinned() {
    let (act, domain, mut registry) = setup();
    let pin = registry.pin_digest();
    let bytes = envelope(&domain, SCHEME, &[(0x22, 0x11)], MSG, BATCH, 120, 300);
    let mut store = ReplayGuard::new(64);
    let mut slot_guard = MonotonicSlot::new();
    let mut budget = generous_budget();

    // A key added after arming changes the pin: refuse, burn-free.
    register(&mut registry, account(2), SCHEME, 0x33, 0x44, 2, &domain);
    assert_ne!(registry.pin_digest(), pin);
    assert!(matches!(
        authorize_bound_activated(
            &bytes,
            &act,
            pin,
            &binding(&domain, MSG, BATCH, NOW),
            &registry,
            &requirement(),
            &mut store,
            &mut slot_guard,
            &mut budget,
        ),
        Err(HardeningError::RegistryPinMismatch)
    ));
    assert_eq!(store.live_records(), 0);
    assert_eq!(slot_guard.last_authorized_slot(), None);

    // Explicit re-pin (operator decision) authorizes again.
    let repinned = registry.pin_digest();
    authorize_bound_activated(
        &bytes,
        &act,
        repinned,
        &binding(&domain, MSG, BATCH, NOW),
        &registry,
        &requirement(),
        &mut store,
        &mut slot_guard,
        &mut budget,
    )
    .expect("authorize after explicit re-pin");

    // Lifecycle/revocation mutations also change the pin.
    let fingerprint =
        KeyMetadata::fingerprint_of(SCHEME, &public_key_of(SCHEME, 0x22, 0x11)).unwrap();
    let before = registry.pin_digest();
    registry
        .transition_key(account(1), fingerprint, KeyEvent::Suspend, false)
        .unwrap();
    assert_ne!(registry.pin_digest(), before);
    let before = registry.pin_digest();
    registry.revoke_member([9; 32]).unwrap();
    assert_ne!(registry.pin_digest(), before);
}

#[test]
fn registry_pin_is_registration_order_independent() {
    let act = activation(GENESIS_A, EPOCH);
    let domain = act.domain().unwrap();
    let mut first = PqKeyRegistry::new(16);
    register(&mut first, account(1), SCHEME, 0x22, 0x11, 1, &domain);
    register(&mut first, account(2), SCHEME, 0x33, 0x44, 2, &domain);
    let mut second = PqKeyRegistry::new(16);
    register(&mut second, account(2), SCHEME, 0x33, 0x44, 7, &domain);
    register(&mut second, account(1), SCHEME, 0x22, 0x11, 8, &domain);
    assert_eq!(first.pin_digest(), second.pin_digest());
    // Strict mode is part of the pin.
    assert_ne!(
        first.pin_digest(),
        PqKeyRegistry::new_strict(16).pin_digest()
    );
}

#[test]
fn auth_layer_activated_path_derives_config_from_pin() {
    let act = activation(GENESIS_A, EPOCH);
    let domain = act.domain().unwrap();
    let bytes = envelope(&domain, SCHEME, &[(0x22, 0x11)], MSG, BATCH, 120, 300);
    let mut store = ReplayGuard::new(64);
    let mut slot_guard = MonotonicSlot::new();
    let mut budget = generous_budget();

    // Disabled activation refuses before burning anything.
    assert!(matches!(
        authorize_pq_research_activated(
            &bytes,
            &PqActivation::disabled(),
            NOW,
            BATCH,
            &mut store,
            &mut slot_guard,
            &mut budget,
        ),
        Err(PqAuthError::ActivationRefused(_))
    ));
    assert_eq!(store.live_records(), 0);

    let ok = authorize_pq_research_activated(
        &bytes,
        &act,
        NOW,
        BATCH,
        &mut store,
        &mut slot_guard,
        &mut budget,
    )
    .expect("activated authorization");
    assert!(ok.research_only());
    assert!(!ok.mainnet_admission_authorized());
    assert!(!ok.mainnet_admission());
    // Exact replay refused.
    assert!(matches!(
        authorize_pq_research_activated(
            &bytes,
            &act,
            NOW,
            BATCH,
            &mut store,
            &mut slot_guard,
            &mut budget,
        ),
        Err(PqAuthError::Replay)
    ));
}
