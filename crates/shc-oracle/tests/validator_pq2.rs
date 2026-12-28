#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! PQ hardening round 2 (internal audit 02 crypto/PQ): identity /
//! account / threshold binding, per-account scheme pinning
//! replay persistence interface + transaction-level identity
//! revocation lifecycle enforcement, DoS cost caps
//! secret Debug redaction + seed-reuse rejection.
//!
//! Research mode only throughout: default config refuses, success is
//! never mainnet admission, and nothing here is a quantum-safe claim.

use shc_oracle::pq_auth::{
    MAX_AUTHORIZE_BATCH, MAX_REPLAY_GUARD_CAPACITY, MonotonicSlot, PqAuthError, PqResearchConfig,
    PqSignerMaterial, ReplayGuard, ReplayRecord, ReplayStore, ReplayStoreError, VerifyCostBudget,
    authorize_pq_research_batch, authorize_pq_research_with_store, build_signed_envelope,
};
use shc_oracle::pq_envelope::{PqScheme, decode_envelope};
use shc_oracle::pq_hardening::{
    AccountId, HardeningError, HybridPolicy, KeyEvent, KeyMetadata, KeyState, KeyStorageClass,
    MemberKind, PqKeyRegistry, RegisteredKey, RequiredSigners, StrictBinding, authorize_bound,
    check_signers_not_revoked, member_fingerprint, member_fingerprints, registration_message,
};

const DOMAIN: &[u8] = b"solana-hypercore/pq-research/v1";
const SLOT: u64 = 100;
const EXPIRY: u64 = 200;
const NOW: u64 = 150;
const BATCH: u64 = 7;
const MSG: &[u8] = b"transfer message bytes";

fn config() -> PqResearchConfig {
    PqResearchConfig::research_hybrid()
}

fn account(byte: u8) -> AccountId {
    AccountId([byte; 32])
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
        PqScheme::MlDsa44 => PqSignerMaterial::MlDsa44 { seed: [pq; 32] },
        other => panic!("test material not implemented for {other:?}"),
    }
}

fn envelope(scheme: PqScheme, signers: &[(u8, u8)], message: &[u8], batch: u64) -> Vec<u8> {
    let materials: Vec<PqSignerMaterial> = signers
        .iter()
        .map(|&(ed, pq)| material(scheme, ed, pq))
        .collect();
    build_signed_envelope(scheme, DOMAIN, SLOT, batch, EXPIRY, message, &materials)
        .expect("build test envelope")
}

fn public_key_of(scheme: PqScheme, ed: u8, pq: u8) -> Vec<u8> {
    let bytes = envelope(scheme, &[(ed, pq)], b"key extraction", 1);
    decode_envelope(&bytes).unwrap().signers[0].key.clone()
}

fn metadata(scheme: PqScheme, public_key: &[u8], expires_slot: Option<u64>) -> KeyMetadata {
    KeyMetadata {
        fingerprint: KeyMetadata::fingerprint_of(scheme, public_key).unwrap(),
        scheme,
        state: KeyState::Active,
        storage: KeyStorageClass::MemoryOnlyTest,
        created_slot: 10,
        expires_slot,
        successor_fingerprint: None,
        research_only: true,
    }
}

/// Register (ed,pq) under `account`/`scheme` with a genuine PoP.
fn register(
    registry: &mut PqKeyRegistry,
    acct: AccountId,
    scheme: PqScheme,
    ed: u8,
    pq: u8,
    nonce: u64,
) -> Result<(), HardeningError> {
    register_expiring(registry, acct, scheme, ed, pq, nonce, Some(1_000))
}

fn register_expiring(
    registry: &mut PqKeyRegistry,
    acct: AccountId,
    scheme: PqScheme,
    ed: u8,
    pq: u8,
    nonce: u64,
    expires_slot: Option<u64>,
) -> Result<(), HardeningError> {
    let public_key = public_key_of(scheme, ed, pq);
    let entry = RegisteredKey {
        account: acct,
        scheme,
        metadata: metadata(scheme, &public_key, expires_slot),
        public_key: public_key.clone(),
    };
    let pop_message = registration_message(acct, scheme, &public_key, &entry.metadata, nonce);
    let pop = envelope(scheme, &[(ed, pq)], &pop_message, 1);
    registry.register(entry, &pop, DOMAIN, NOW, nonce)
}

fn binding(message: &[u8], batch: u64, current_slot: u64) -> StrictBinding {
    StrictBinding {
        domain: DOMAIN.to_vec(),
        current_slot,
        batch_id: batch,
        message_sha256: shc_core::hash::sha256(message),
    }
}

fn requirement(
    fee_payer: AccountId,
    required: Vec<AccountId>,
    threshold: usize,
) -> RequiredSigners {
    RequiredSigners {
        fee_payer,
        required,
        threshold,
    }
}

fn generous_budget() -> VerifyCostBudget {
    VerifyCostBudget::new(64, 10_000, 64 * 1024 * 1024)
}

fn bound(
    bytes: &[u8],
    registry: &PqKeyRegistry,
    req: &RequiredSigners,
    message: &[u8],
    batch: u64,
    store: &mut ReplayGuard,
    slot_guard: &mut MonotonicSlot,
    budget: &mut VerifyCostBudget,
) -> Result<shc_oracle::pq_hardening::BoundAuthorized, HardeningError> {
    authorize_bound(
        bytes,
        &config(),
        &HybridPolicy::default(),
        &binding(message, batch, NOW),
        registry,
        req,
        store,
        slot_guard,
        budget,
    )
}

#[test]
fn unknown_signer_rejected_registered_signer_bound() {
    let bytes = envelope(PqScheme::HybridEd25519MlDsa44, &[(0x22, 0x11)], MSG, BATCH);
    let req = requirement(account(1), vec![account(1)], 1);

    // A self-generated keypair alone authorizes nothing.
    let empty = PqKeyRegistry::new(16);
    let mut store = ReplayGuard::new(64);
    assert!(matches!(
        bound(
            &bytes,
            &empty,
            &req,
            MSG,
            BATCH,
            &mut store,
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::UnknownSigner { index: 0 })
    ));

    let mut registry = PqKeyRegistry::new(16);
    register(
        &mut registry,
        account(1),
        PqScheme::HybridEd25519MlDsa44,
        0x22,
        0x11,
        1,
    )
    .unwrap();
    let mut store = ReplayGuard::new(64);
    let ok = bound(
        &bytes,
        &registry,
        &req,
        MSG,
        BATCH,
        &mut store,
        &mut MonotonicSlot::new(),
        &mut generous_budget(),
    )
    .expect("registered signer");
    assert_eq!(ok.accounts(), &[account(1)]);
    assert_eq!(ok.fee_payer(), account(1));
    assert_eq!(ok.threshold(), 1);
    assert!(ok.research_only());
    assert!(!ok.mainnet_admission_authorized());
    assert!(!ok.authorized().mainnet_admission_authorized());
}

#[test]
fn threshold_fee_payer_and_required_set_enforced() {
    let mut registry = PqKeyRegistry::new(16);
    register(
        &mut registry,
        account(1),
        PqScheme::HybridEd25519MlDsa44,
        0x22,
        0x11,
        1,
    )
    .unwrap();
    register(
        &mut registry,
        account(2),
        PqScheme::HybridEd25519MlDsa44,
        0x33,
        0x44,
        2,
    )
    .unwrap();
    register(
        &mut registry,
        account(3),
        PqScheme::HybridEd25519MlDsa44,
        0x55,
        0x66,
        3,
    )
    .unwrap();
    let req2 = requirement(account(1), vec![account(1), account(2)], 2);

    // Only the non-fee-payer signed.
    let only_b = envelope(PqScheme::HybridEd25519MlDsa44, &[(0x33, 0x44)], MSG, BATCH);
    assert!(matches!(
        bound(
            &only_b,
            &registry,
            &req2,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::FeePayerMissing)
    ));
    // Only fee payer, threshold 2.
    let only_a = envelope(PqScheme::HybridEd25519MlDsa44, &[(0x22, 0x11)], MSG, BATCH);
    assert!(matches!(
        bound(
            &only_a,
            &registry,
            &req2,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::ThresholdNotMet { have: 1, need: 2 })
    ));
    // Signer outside the required set, even with threshold met.
    let req1 = requirement(account(1), vec![account(1), account(2)], 1);
    let a_and_c = envelope(
        PqScheme::HybridEd25519MlDsa44,
        &[(0x22, 0x11), (0x55, 0x66)],
        MSG,
        BATCH,
    );
    assert!(matches!(
        bound(
            &a_and_c,
            &registry,
            &req1,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::UnauthorizedAccount { .. })
    ));
    // Both required accounts: success, distinct accounts counted.
    let both = envelope(
        PqScheme::HybridEd25519MlDsa44,
        &[(0x22, 0x11), (0x33, 0x44)],
        MSG,
        BATCH,
    );
    let ok = bound(
        &both,
        &registry,
        &req2,
        MSG,
        BATCH,
        &mut ReplayGuard::new(64),
        &mut MonotonicSlot::new(),
        &mut generous_budget(),
    )
    .expect("threshold met");
    assert_eq!(ok.accounts().len(), 2);

    // Two keys of the same account do not count twice.
    register(
        &mut registry,
        account(1),
        PqScheme::HybridEd25519MlDsa44,
        0x77,
        0x78,
        4,
    )
    .unwrap();
    let same_account_twice = envelope(
        PqScheme::HybridEd25519MlDsa44,
        &[(0x22, 0x11), (0x77, 0x78)],
        MSG,
        BATCH,
    );
    assert!(matches!(
        bound(
            &same_account_twice,
            &registry,
            &req2,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::DuplicateAccount { .. })
    ));

    // Malformed requirement: fee payer not first / threshold zero.
    let bad = requirement(account(2), vec![account(1), account(2)], 1);
    assert!(bad.validate().is_err());
    assert!(
        requirement(account(1), vec![account(1)], 0)
            .validate()
            .is_err()
    );
}

#[test]
fn registration_pop_and_member_uniqueness() {
    let mut registry = PqKeyRegistry::new(16);
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let public_key = public_key_of(scheme, 0x22, 0x11);
    let entry = |acct: AccountId| RegisteredKey {
        account: acct,
        scheme,
        metadata: metadata(scheme, &public_key, Some(1_000)),
        public_key: public_key.clone(),
    };
    // PoP message binds a different account than the registration.
    let wrong_pop = envelope(
        scheme,
        &[(0x22, 0x11)],
        &registration_message(
            account(9),
            scheme,
            &public_key,
            &metadata(scheme, &public_key, Some(1_000)),
            1,
        ),
        1,
    );
    assert!(matches!(
        registry.register(entry(account(1)), &wrong_pop, DOMAIN, NOW, 1),
        Err(HardeningError::RegistrationPopInvalid { .. })
    ));
    // PoP signed by a different key than the one being registered.
    let other_pop = envelope(
        scheme,
        &[(0x33, 0x44)],
        &registration_message(
            account(1),
            scheme,
            &public_key,
            &metadata(scheme, &public_key, Some(1_000)),
            1,
        ),
        1,
    );
    assert!(matches!(
        registry.register(entry(account(1)), &other_pop, DOMAIN, NOW, 1),
        Err(HardeningError::RegistrationPopInvalid { .. })
    ));
    // Genuine PoP registers; the same member keys cannot then bind a
    // second account, even with a genuine PoP for that account.
    register(&mut registry, account(1), scheme, 0x22, 0x11, 1).unwrap();
    assert!(matches!(
        register(&mut registry, account(2), scheme, 0x22, 0x11, 2),
        Err(HardeningError::RegistryRejected { .. })
    ));
    // Metadata not bound to the key is refused.
    let other_key = public_key_of(scheme, 0x33, 0x44);
    let mut bad_entry = RegisteredKey {
        account: account(2),
        scheme,
        metadata: metadata(scheme, &other_key, Some(1_000)),
        public_key: other_key.clone(),
    };
    bad_entry.metadata.fingerprint = [9u8; 32];
    let pop = envelope(
        scheme,
        &[(0x33, 0x44)],
        &registration_message(account(2), scheme, &other_key, &bad_entry.metadata, 3),
        1,
    );
    assert!(registry.register(bad_entry, &pop, DOMAIN, NOW, 3).is_err());
}

#[test]
fn per_account_scheme_pinning_and_downgrade_rejection() {
    let mut registry = PqKeyRegistry::new(16);
    // Account pinned to ML-DSA-65 hybrid.
    register(
        &mut registry,
        account(1),
        PqScheme::HybridEd25519MlDsa65,
        0x22,
        0x11,
        1,
    )
    .unwrap();
    let req = requirement(account(1), vec![account(1)], 1);
    // Downgrade presentation: same Ed25519 member, ML-DSA-44 member.
    let downgraded = envelope(PqScheme::HybridEd25519MlDsa44, &[(0x22, 0x11)], MSG, BATCH);
    assert!(
        bound(
            &downgraded,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        )
        .is_err(),
        "category-2 presentation of a category-3 pinned account must reject"
    );
    // Registering a second scheme for the live account is a pin conflict.
    assert!(matches!(
        register(
            &mut registry,
            account(1),
            PqScheme::HybridEd25519MlDsa44,
            0x33,
            0x44,
            2
        ),
        Err(HardeningError::RegistryRejected { .. })
    ));
    // After revoking the old key, a scheme change may register
    // (fresh member keys), and the old key stays revoked.
    registry.revoke_account(account(1)).unwrap();
    register(
        &mut registry,
        account(1),
        PqScheme::HybridEd25519MlDsa44,
        0x33,
        0x44,
        3,
    )
    .unwrap();
    let new_bytes = envelope(PqScheme::HybridEd25519MlDsa44, &[(0x33, 0x44)], MSG, BATCH);
    assert!(
        bound(
            &new_bytes,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        )
        .is_ok()
    );
    let old_bytes = envelope(PqScheme::HybridEd25519MlDsa65, &[(0x22, 0x11)], MSG, BATCH);
    assert!(
        bound(
            &old_bytes,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        )
        .is_err(),
        "revoked old-scheme key must stay rejected"
    );

    // PQ-only presentation of a hybrid-registered key: member loss.
    let mut registry2 = PqKeyRegistry::new(16);
    register(
        &mut registry2,
        account(1),
        PqScheme::HybridEd25519MlDsa44,
        0x22,
        0x11,
        1,
    )
    .unwrap();
    let pq_only = envelope(PqScheme::MlDsa44, &[(0, 0x11)], MSG, BATCH);
    assert!(
        bound(
            &pq_only,
            &registry2,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        )
        .is_err()
    );
}

#[test]
fn member_revocation_cannot_be_evaded_by_scheme_switch() {
    // Same Ed25519 member fingerprint across hybrid presentations;
    // same ML-DSA member fingerprint PQ-only vs hybrid.
    let hybrid44 = decode_envelope(&envelope(
        PqScheme::HybridEd25519MlDsa44,
        &[(0x22, 0x11)],
        MSG,
        BATCH,
    ))
    .unwrap();
    let hybrid65 = decode_envelope(&envelope(
        PqScheme::HybridEd25519MlDsa65,
        &[(0x22, 0x11)],
        MSG,
        BATCH,
    ))
    .unwrap();
    let ed_fp_44 = member_fingerprints(hybrid44.scheme, &hybrid44.signers[0].key).unwrap()[0].1;
    let ed_fp_65 = member_fingerprints(hybrid65.scheme, &hybrid65.signers[0].key).unwrap()[0].1;
    assert_eq!(ed_fp_44, ed_fp_65);
    // Revoking the member blocks the other presentation too.
    assert!(matches!(
        check_signers_not_revoked(&hybrid65, &[ed_fp_44]),
        Err(HardeningError::SignerRevoked { index: 0 })
    ));
    let pq_only = decode_envelope(&envelope(PqScheme::MlDsa44, &[(0, 0x11)], MSG, BATCH)).unwrap();
    let pq_fp_only = member_fingerprints(pq_only.scheme, &pq_only.signers[0].key).unwrap()[0].1;
    let pq_fp_hybrid = member_fingerprints(hybrid44.scheme, &hybrid44.signers[0].key).unwrap()[1].1;
    assert_eq!(pq_fp_only, pq_fp_hybrid);
    assert_eq!(
        pq_fp_only,
        member_fingerprint(MemberKind::MlDsa44, &pq_only.signers[0].key).unwrap()
    );

    // Registry-level: revoke one member, bound authorization refuses.
    let mut registry = PqKeyRegistry::new(16);
    register(
        &mut registry,
        account(1),
        PqScheme::HybridEd25519MlDsa44,
        0x22,
        0x11,
        1,
    )
    .unwrap();
    registry.revoke_member(ed_fp_44).unwrap();
    let bytes = envelope(PqScheme::HybridEd25519MlDsa44, &[(0x22, 0x11)], MSG, BATCH);
    let req = requirement(account(1), vec![account(1)], 1);
    assert!(matches!(
        bound(
            &bytes,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::SignerRevoked { index: 0 })
    ));
}

#[test]
fn lifecycle_state_enforced_in_bound_authorize() {
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let mut registry = PqKeyRegistry::new(16);
    register(&mut registry, account(1), scheme, 0x22, 0x11, 1).unwrap();
    let fingerprint =
        KeyMetadata::fingerprint_of(scheme, &public_key_of(scheme, 0x22, 0x11)).unwrap();
    let bytes = envelope(scheme, &[(0x22, 0x11)], MSG, BATCH);
    let req = requirement(account(1), vec![account(1)], 1);

    // Suspended: refused; resumed: accepted.
    registry
        .transition_key(account(1), fingerprint, KeyEvent::Suspend, false)
        .unwrap();
    assert!(matches!(
        bound(
            &bytes,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::KeyNotUsable {
            state: KeyState::Suspended,
            ..
        })
    ));
    registry
        .transition_key(account(1), fingerprint, KeyEvent::Resume, false)
        .unwrap();
    assert!(
        bound(
            &bytes,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        )
        .is_ok()
    );

    // Rotation: old key verify-only, successor active; both usable,
    // old key can no longer be the account's only... it still verifies
    // new envelopes during overlap by design.
    register(&mut registry, account(1), scheme, 0x33, 0x44, 2).unwrap();
    let successor_fp =
        KeyMetadata::fingerprint_of(scheme, &public_key_of(scheme, 0x33, 0x44)).unwrap();
    registry
        .set_successor(account(1), fingerprint, successor_fp)
        .unwrap();
    assert_eq!(
        registry
            .transition_key(account(1), fingerprint, KeyEvent::BeginRotation, false)
            .unwrap(),
        KeyState::RotatingVerifyOnly
    );
    assert!(
        bound(
            &bytes,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        )
        .is_ok()
    );

    // Revoke: refused as revoked, permanently.
    registry
        .transition_key(account(1), fingerprint, KeyEvent::Revoke, false)
        .unwrap();
    assert!(matches!(
        bound(
            &bytes,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::SignerRevoked { .. })
    ));

    // Expiry boundary is exclusive and enforced: expires at NOW.
    let mut registry2 = PqKeyRegistry::new(16);
    register_expiring(&mut registry2, account(1), scheme, 0x22, 0x11, 1, Some(NOW)).unwrap();
    assert!(matches!(
        bound(
            &bytes,
            &registry2,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::KeyNotUsable { .. })
    ));
}

#[test]
fn replay_survives_snapshot_restore_and_resigning() {
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let mut registry = PqKeyRegistry::new(16);
    register(&mut registry, account(1), scheme, 0x22, 0x11, 1).unwrap();
    let req = requirement(account(1), vec![account(1)], 1);
    let bytes = envelope(scheme, &[(0x22, 0x11)], MSG, BATCH);

    let mut store = ReplayGuard::new(64);
    let mut slot_guard = MonotonicSlot::new();
    bound(
        &bytes,
        &registry,
        &req,
        MSG,
        BATCH,
        &mut store,
        &mut slot_guard,
        &mut generous_budget(),
    )
    .unwrap();
    // Exact replay in the same guard.
    assert!(matches!(
        bound(
            &bytes,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut store,
            &mut slot_guard,
            &mut generous_budget()
        ),
        Err(HardeningError::Auth(PqAuthError::Replay))
    ));
    // Simulated restart: snapshot -> restore into a fresh guard.
    let snapshot = store.snapshot();
    let mut restored = ReplayGuard::restore(&snapshot, 64, NOW).unwrap();
    assert!(matches!(
        bound(
            &bytes,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut restored,
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::Auth(PqAuthError::Replay))
    ));
    // Re-signed same message under a fresh batch is still a replay
    // (transaction-level identity), even though envelope bytes differ.
    let resigned = envelope(scheme, &[(0x22, 0x11)], MSG, BATCH + 1);
    assert_ne!(resigned, bytes);
    assert!(matches!(
        bound(
            &resigned,
            &registry,
            &req,
            MSG,
            BATCH + 1,
            &mut restored,
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::Auth(PqAuthError::Replay))
    ));
    // Tampered snapshot fails closed; expired records prune on restore.
    let mut tampered = snapshot.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(ReplayGuard::restore(&tampered, 64, NOW).is_err());
    let pruned = ReplayGuard::restore(&snapshot, 64, EXPIRY + 1).unwrap();
    assert!(pruned.is_empty());
    // Restore into too-small capacity fails rather than forgetting.
    assert!(ReplayGuard::restore(&snapshot, 1, NOW).is_err());
}

#[test]
fn tampered_envelope_does_not_burn_replay_and_store_failure_fails_closed() {
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let mut registry = PqKeyRegistry::new(16);
    register(&mut registry, account(1), scheme, 0x22, 0x11, 1).unwrap();
    let req = requirement(account(1), vec![account(1)], 1);
    let bytes = envelope(scheme, &[(0x22, 0x11)], MSG, BATCH);
    let mut tampered = bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let mut store = ReplayGuard::new(64);
    assert!(
        bound(
            &tampered,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut store,
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        )
        .is_err()
    );
    assert!(store.is_empty(), "failed verify must record nothing");
    assert!(
        bound(
            &bytes,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut store,
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        )
        .is_ok()
    );

    // A replay store that errors on presence-check or on record must
    // refuse authorization, never treat the envelope as fresh.
    struct FailStore {
        fail_record: bool,
    }
    impl ReplayStore for FailStore {
        fn contains(&self, _digest: &[u8; 32]) -> Result<bool, ReplayStoreError> {
            if self.fail_record {
                Ok(false)
            } else {
                Err(ReplayStoreError::Unavailable("test backend down"))
            }
        }
        fn record_if_absent(
            &mut self,
            _record: &ReplayRecord,
            _current_slot: u64,
        ) -> Result<bool, ReplayStoreError> {
            Err(ReplayStoreError::Unavailable("test write not durable"))
        }
        fn prune_expired(&mut self, _current_slot: u64) -> Result<usize, ReplayStoreError> {
            Ok(0)
        }
        fn live_records(&self) -> usize {
            0
        }
    }
    for fail_record in [false, true] {
        let mut slot_guard = MonotonicSlot::new();
        let result = authorize_bound(
            &bytes,
            &config(),
            &HybridPolicy::default(),
            &binding(MSG, BATCH, NOW),
            &registry,
            &req,
            &mut FailStore { fail_record },
            &mut slot_guard,
            &mut generous_budget(),
        );
        assert!(
            matches!(
                result,
                Err(HardeningError::Auth(PqAuthError::ReplayStoreUnavailable(_)))
            ),
            "fail_record={fail_record}"
        );
        assert_eq!(slot_guard.last_authorized_slot(), None);
    }
}

#[test]
fn slot_rewind_wrong_batch_and_strict_binding() {
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let mut registry = PqKeyRegistry::new(16);
    register(&mut registry, account(1), scheme, 0x22, 0x11, 1).unwrap();
    let req = requirement(account(1), vec![account(1)], 1);
    let bytes = envelope(scheme, &[(0x22, 0x11)], MSG, BATCH);
    let mut store = ReplayGuard::new(64);
    let mut slot_guard = MonotonicSlot::new();
    bound(
        &bytes,
        &registry,
        &req,
        MSG,
        BATCH,
        &mut store,
        &mut slot_guard,
        &mut generous_budget(),
    )
    .unwrap();
    // Rewound slot source cannot reopen the window.
    let other = envelope(scheme, &[(0x22, 0x11)], b"second message", BATCH);
    let rewound = authorize_bound(
        &other,
        &config(),
        &HybridPolicy::default(),
        &binding(b"second message", BATCH, NOW - 10),
        &registry,
        &req,
        &mut store,
        &mut slot_guard,
        &mut generous_budget(),
    );
    assert!(matches!(
        rewound,
        Err(HardeningError::Auth(PqAuthError::SlotRewound { .. }))
    ));
    // Strict binding: wrong batch / wrong message named early.
    let fresh = envelope(scheme, &[(0x22, 0x11)], b"third message", BATCH);
    assert!(matches!(
        bound(
            &fresh,
            &registry,
            &req,
            b"third message",
            BATCH + 9,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::BindingMismatch { what: "batch_id" })
    ));
    assert!(matches!(
        bound(
            &fresh,
            &registry,
            &req,
            b"different message",
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::BindingMismatch { what: "message" })
    ));
    // Base store path also requires the expected batch.
    let mut store2 = ReplayGuard::new(64);
    assert!(matches!(
        authorize_pq_research_with_store(
            &fresh,
            &config(),
            NOW,
            BATCH + 9,
            &mut store2,
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(PqAuthError::WrongBatch { .. })
    ));
    // Default-off config refuses even a fully bound envelope.
    assert!(matches!(
        authorize_bound(
            &fresh,
            &PqResearchConfig::default(),
            &HybridPolicy::default(),
            &binding(b"third message", BATCH, NOW),
            &registry,
            &req,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut generous_budget()
        ),
        Err(HardeningError::Auth(PqAuthError::ResearchModeDisabled))
    ));
}

#[test]
fn dos_cost_caps_batch_workers_and_guard_capacity() {
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let mut registry = PqKeyRegistry::new(16);
    register(&mut registry, account(1), scheme, 0x22, 0x11, 1).unwrap();
    let req = requirement(account(1), vec![account(1)], 1);
    let bytes = envelope(scheme, &[(0x22, 0x11)], MSG, BATCH);

    // Budget of one envelope: second distinct message refused.
    let mut budget = VerifyCostBudget::new(1, 10_000, 64 * 1024 * 1024);
    let mut store = ReplayGuard::new(64);
    bound(
        &bytes,
        &registry,
        &req,
        MSG,
        BATCH,
        &mut store,
        &mut MonotonicSlot::new(),
        &mut budget,
    )
    .unwrap();
    let second = envelope(scheme, &[(0x22, 0x11)], b"second message", BATCH);
    assert!(matches!(
        bound(
            &second,
            &registry,
            &req,
            b"second message",
            BATCH,
            &mut store,
            &mut MonotonicSlot::new(),
            &mut budget
        ),
        Err(HardeningError::Auth(PqAuthError::CostCapExceeded { .. }))
    ));

    // Cheap classical member pre-screened before charging PQ
    // verify budget, so garbage Ed25519 reports InvalidSignature
    // without consuming the tiny budget.
    // Tamper the first Ed25519 signature byte (canonicality still
    // passes; only verification would fail).
    let mut tampered = bytes.clone();
    let sig_start = tampered.len() - scheme.signature_bytes();
    tampered[sig_start] ^= 1;
    let mut tiny = VerifyCostBudget::new(64, 1, 64 * 1024 * 1024);
    assert!(matches!(
        bound(
            &tampered,
            &registry,
            &req,
            MSG,
            BATCH,
            &mut ReplayGuard::new(64),
            &mut MonotonicSlot::new(),
            &mut tiny
        ),
        Err(HardeningError::Auth(PqAuthError::InvalidSignature { .. }))
    ));
    assert_eq!(
        VerifyCostBudget::cost_units(PqScheme::HybridEd25519MlDsa44, 1),
        3
    );
    assert_eq!(
        VerifyCostBudget::cost_units(PqScheme::HybridEd25519MlDsa65, 2),
        8
    );

    // Batch cap: entries beyond MAX_AUTHORIZE_BATCH refused per-entry
    // without verification; worker count clamped (huge workers with a
    // small valid batch still succeeds, no thread explosion).
    let mut batch: Vec<Vec<u8>> = (0..MAX_AUTHORIZE_BATCH).map(|_| vec![1, 2, 3]).collect();
    batch.push(bytes.clone());
    let results =
        authorize_pq_research_batch(&batch, &config(), NOW, &mut ReplayGuard::new(64), 10_000);
    assert_eq!(results.len(), MAX_AUTHORIZE_BATCH + 1);
    assert!(matches!(
        results[MAX_AUTHORIZE_BATCH],
        Err(PqAuthError::CostCapExceeded { .. })
    ));
    let small = vec![envelope(scheme, &[(0x22, 0x11)], b"batch one", BATCH)];
    let results =
        authorize_pq_research_batch(&small, &config(), NOW, &mut ReplayGuard::new(64), 10_000);
    assert!(results[0].is_ok());

    // Guard capacity hard cap.
    assert_eq!(
        ReplayGuard::new(usize::MAX).capacity(),
        MAX_REPLAY_GUARD_CAPACITY
    );
    assert!(ReplayGuard::try_new(MAX_REPLAY_GUARD_CAPACITY + 1).is_err());
}

#[test]
fn secret_debug_redacted_and_hybrid_seed_reuse_rejected() {
    let material = PqSignerMaterial::HybridMlDsa44 {
        ed25519_seed: [0xCD; 32],
        pq_seed: [0xAB; 32],
    };
    let debug = format!("{material:?}");
    assert!(debug.contains("<redacted>"), "debug was: {debug}");
    for leak in ["171", "205", "ab", "cd", "AB", "CD"] {
        assert!(!debug.contains(leak), "debug leaked {leak}: {debug}");
    }
    let falcon = PqSignerMaterial::Falcon512Provisional {
        sign_key: vec![0xAB; 64],
        public_key: vec![1; 897],
    };
    let debug = format!("{falcon:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("171"));

    // Equal hybrid seeds compromise both members: refused at build.
    let reused = PqSignerMaterial::HybridMlDsa65 {
        ed25519_seed: [0x42; 32],
        pq_seed: [0x42; 32],
    };
    assert!(reused.validate().is_err());
    assert!(matches!(
        build_signed_envelope(
            PqScheme::HybridEd25519MlDsa65,
            DOMAIN,
            SLOT,
            BATCH,
            EXPIRY,
            MSG,
            &[reused]
        ),
        Err(PqAuthError::SigningFixture(_))
    ));
}

#[test]
fn falcon_padded_signature_mutations_reject() {
    // Probe: mutate trailing Falcon signature bytes; every
    // mutated copy must fail verification (no alternate encoding).
    use shc_oracle::pq_auth::{falcon512_keygen, verify_envelope_signatures};
    let (sign_key, public_key) = falcon512_keygen();
    let material = PqSignerMaterial::HybridFalcon512Provisional {
        ed25519_seed: [0x22; 32],
        sign_key,
        public_key,
    };
    let bytes = build_signed_envelope(
        PqScheme::HybridEd25519Falcon512Provisional,
        DOMAIN,
        SLOT,
        BATCH,
        EXPIRY,
        MSG,
        &[material],
    )
    .unwrap();
    let env = decode_envelope(&bytes).unwrap();
    verify_envelope_signatures(&env).unwrap();
    for from_end in [0usize, 1, 2, 4, 8, 16, 32, 64] {
        let mut mutated = env.clone();
        let sig = &mut mutated.signers[0].signature;
        let pos = sig.len() - 1 - from_end;
        sig[pos] ^= 1;
        assert!(
            verify_envelope_signatures(&mutated).is_err(),
            "Falcon signature mutation at from_end={from_end} must reject"
        );
    }
}
