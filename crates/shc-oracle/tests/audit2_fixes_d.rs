#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Regression tests (oracle):,,,
//! Research mode only; no mainnet admission.

use shc_oracle::pq_auth::{
    PqSignerMaterial, ReplayGuard, ReplayRecord, ReplayRecordKind, ReplayStore,
    build_signed_envelope,
};
use shc_oracle::pq_envelope::{PqScheme, decode_envelope, signing_payload_checked};
use shc_oracle::pq_hardening::{
    AccountId, KatVectorKind, KeyMetadata, KeyState, KeyStorageClass, PqKeyRegistry, RegisteredKey,
    RegistrationAuthority, embedded_partial_kat_bundle, registration_message, validate_kat_bundle,
};

const DOMAIN: &[u8] = b"solana-hypercore/pq-research/v1";
const NOW: u64 = 150;

fn material(ed: u8, pq: u8) -> PqSignerMaterial {
    PqSignerMaterial::HybridMlDsa44 {
        ed25519_seed: [ed; 32],
        pq_seed: [pq; 32],
    }
}
fn envelope(signers: &[(u8, u8)], message: &[u8]) -> Vec<u8> {
    let materials: Vec<_> = signers.iter().map(|&(ed, pq)| material(ed, pq)).collect();
    build_signed_envelope(
        PqScheme::HybridEd25519MlDsa44,
        DOMAIN,
        100,
        1,
        200,
        message,
        &materials,
    )
    .expect("envelope")
}
fn public_key(ed: u8, pq: u8) -> Vec<u8> {
    decode_envelope(&envelope(&[(ed, pq)], b"probe"))
        .unwrap()
        .signers[0]
        .key
        .clone()
}
fn entry(account: AccountId, ed: u8, pq: u8) -> RegisteredKey {
    let key = public_key(ed, pq);
    RegisteredKey {
        account,
        scheme: PqScheme::HybridEd25519MlDsa44,
        metadata: KeyMetadata {
            fingerprint: KeyMetadata::fingerprint_of(PqScheme::HybridEd25519MlDsa44, &key).unwrap(),
            scheme: PqScheme::HybridEd25519MlDsa44,
            state: KeyState::Active,
            storage: KeyStorageClass::MemoryOnlyTest,
            created_slot: 10,
            expires_slot: Some(1000),
            successor_fingerprint: None,
            research_only: true,
        },
        public_key: key,
    }
}
fn pop(account: AccountId, ed: u8, pq: u8, nonce: u64) -> Vec<u8> {
    let key = public_key(ed, pq);
    let message = registration_message(
        account,
        PqScheme::HybridEd25519MlDsa44,
        &key,
        &entry(account, ed, pq).metadata,
        nonce,
    );
    envelope(&[(ed, pq)], &message)
}

// Hybrid entries sharing a component key are rejected.
#[test]
fn d07_duplicate_member_key_rejected() {
    // Same Ed25519 seed, different PQ seeds.
    let materials = vec![material(0x22, 0x11), material(0x22, 0x33)];
    assert!(
        build_signed_envelope(
            PqScheme::HybridEd25519MlDsa44,
            DOMAIN,
            100,
            1,
            200,
            b"msg",
            &materials,
        )
        .is_err()
    );
    // Same PQ seed, different Ed25519 seeds.
    let materials = vec![material(0x22, 0x11), material(0x44, 0x11)];
    assert!(
        build_signed_envelope(
            PqScheme::HybridEd25519MlDsa44,
            DOMAIN,
            100,
            1,
            200,
            b"msg",
            &materials,
        )
        .is_err()
    );
    // Distinct members still work; checked payload rejects bad index.
    let bytes = envelope(&[(0x22, 0x11), (0x44, 0x33)], b"msg");
    let env = decode_envelope(&bytes).unwrap();
    assert!(signing_payload_checked(&env, 0).is_ok());
    assert!(signing_payload_checked(&env, 99).is_err());
}

// Strict registry refuses PoP-only registration; account
// authority and existing-key authority work.
#[test]
fn d01_strict_registry_requires_authority() {
    let account = AccountId([1; 32]);
    let mut registry = PqKeyRegistry::new_strict(16);
    assert!(registry.is_strict());
    // Plain register (possession only) refused in strict mode.
    assert!(
        registry
            .register(
                entry(account, 0x22, 0x11),
                &pop(account, 0x22, 0x11, 1),
                DOMAIN,
                NOW,
                1,
            )
            .is_err()
    );
    // Wrong account authority refused.
    let message = registration_message(
        account,
        PqScheme::HybridEd25519MlDsa44,
        &public_key(0x22, 0x11),
        &entry(account, 0x22, 0x11).metadata,
        1,
    );
    let (bad_sig, _) = shc_core::auth::sign_message(&[9u8; 32], &message);
    assert!(
        registry
            .register_authorized(
                entry(account, 0x22, 0x11),
                &pop(account, 0x22, 0x11, 1),
                DOMAIN,
                NOW,
                1,
                &RegistrationAuthority::AccountEd25519 {
                    authority_pubkey: [2; 32],
                    signature: bad_sig,
                },
            )
            .is_err()
    );
    // Account authority: account id is the Ed25519 pubkey.
    let (sig, account_pubkey) = shc_core::auth::sign_message(&[5u8; 32], b"probe");
    let _ = sig;
    let account2 = AccountId(account_pubkey);
    let message2 = registration_message(
        account2,
        PqScheme::HybridEd25519MlDsa44,
        &public_key(0x22, 0x11),
        &entry(account2, 0x22, 0x11).metadata,
        1,
    );
    let (sig2, _) = shc_core::auth::sign_message(&[5u8; 32], &message2);
    registry
        .register_authorized(
            entry(account2, 0x22, 0x11),
            &pop(account2, 0x22, 0x11, 1),
            DOMAIN,
            NOW,
            1,
            &RegistrationAuthority::AccountEd25519 {
                authority_pubkey: account_pubkey,
                signature: sig2,
            },
        )
        .expect("account-authorized registration");
    // Rotation authorized by existing registered key.
    let rotation_message = registration_message(
        account2,
        PqScheme::HybridEd25519MlDsa44,
        &public_key(0x44, 0x33),
        &entry(account2, 0x44, 0x33).metadata,
        2,
    );
    let authority_envelope = envelope(&[(0x22, 0x11)], &rotation_message);
    registry
        .register_authorized(
            entry(account2, 0x44, 0x33),
            &pop(account2, 0x44, 0x33, 2),
            DOMAIN,
            NOW,
            2,
            &RegistrationAuthority::ExistingKeyEnvelope(authority_envelope),
        )
        .expect("existing-key rotation");
}

// Expired replay record re-recordable; kind round-trip.
#[test]
fn d10_replay_expiry_and_kind() {
    let mut guard = ReplayGuard::new(16);
    let record = ReplayRecord {
        kind: ReplayRecordKind::Envelope,
        digest: [7; 32],
        expiry_slot: 100,
    };
    assert!(guard.record_if_absent(&record, 50).unwrap());
    assert!(!guard.record_if_absent(&record, 60).unwrap());
    // After expiry the same digest can be recorded again.
    let later = ReplayRecord {
        expiry_slot: 300,
        ..record
    };
    assert!(guard.record_if_absent(&later, 150).unwrap());
    // Same digest under Message kind is a distinct record and
    // round-trips through snapshot/restore.
    let message_record = ReplayRecord {
        kind: ReplayRecordKind::Message,
        digest: [7; 32],
        expiry_slot: 300,
    };
    assert!(guard.record_if_absent(&message_record, 150).unwrap());
    let restored = ReplayGuard::restore(&guard.snapshot(), 16, 150).unwrap();
    assert_eq!(restored.len(), 2);
}

// Polarity mismatches rejected; embedded bundle stays partial.
#[test]
fn d12_kat_polarity() {
    let mut bundle = embedded_partial_kat_bundle();
    validate_kat_bundle(&bundle).unwrap();
    for vector in &mut bundle.vectors {
        if vector.expected_verify == Some(true) {
            vector.kind = KatVectorKind::SigVerPositive;
            vector.expected_verify = Some(false);
        }
    }
    // If the embedded bundle had a positive vector, flipping it
    // must now fail validation.
    let has_positive = embedded_partial_kat_bundle()
        .vectors
        .iter()
        .any(|v| v.expected_verify == Some(true));
    if has_positive {
        assert!(validate_kat_bundle(&bundle).is_err());
    }
}

// Expired-without-expiry cannot verify new; failed
// set_successor leaves state unchanged.
#[test]
fn d13_d14_key_lifecycle_atomicity() {
    let account = AccountId([1; 32]);
    let mut registry = PqKeyRegistry::new(16);
    registry
        .register(
            entry(account, 0x22, 0x11),
            &pop(account, 0x22, 0x11, 1),
            DOMAIN,
            NOW,
            1,
        )
        .unwrap();
    let fingerprint = entry(account, 0x22, 0x11).metadata.fingerprint;
    // Successor that does not exist: error, no mutation.
    assert!(
        registry
            .set_successor(account, fingerprint, [9; 32])
            .is_err()
    );
    let stored = registry
        .entries_for_account(account)
        .into_iter()
        .find(|e| e.metadata.fingerprint == fingerprint)
        .unwrap();
    assert_eq!(stored.metadata.successor_fingerprint, None);

    let mut metadata = entry(account, 0x22, 0x11).metadata;
    metadata.state = KeyState::Expired;
    metadata.expires_slot = None;
    assert!(!metadata.can_verify_new(NOW));
    assert!(!metadata.can_sign(NOW));
}
