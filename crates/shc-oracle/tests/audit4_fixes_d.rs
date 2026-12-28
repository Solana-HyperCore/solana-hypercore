//! Audit lot4 track D regression tests (PQ).
use shc_oracle::pq_auth::*;
use shc_oracle::pq_envelope::PqScheme;
use shc_oracle::pq_hardening::*;

fn metadata() -> KeyMetadata {
    KeyMetadata {
        fingerprint: [9u8; 32],
        scheme: PqScheme::HybridEd25519MlDsa44,
        state: KeyState::Active,
        storage: KeyStorageClass::Hsm,
        created_slot: 10,
        expires_slot: Some(1_000),
        successor_fingerprint: None,
        research_only: true,
    }
}

#[test]
fn d4_02_registration_message_binds_metadata() {
    let key = vec![7u8; PqScheme::HybridEd25519MlDsa44.key_bytes()];
    let base = registration_message(
        AccountId([1u8; 32]),
        PqScheme::HybridEd25519MlDsa44,
        &key,
        &metadata(),
        3,
    );
    let mut altered = metadata();
    altered.expires_slot = None;
    assert_ne!(
        base,
        registration_message(
            AccountId([1u8; 32]),
            PqScheme::HybridEd25519MlDsa44,
            &key,
            &altered,
            3
        )
    );
    let mut altered = metadata();
    altered.research_only = false;
    assert_ne!(
        base,
        registration_message(
            AccountId([1u8; 32]),
            PqScheme::HybridEd25519MlDsa44,
            &key,
            &altered,
            3
        )
    );
    let mut altered = metadata();
    altered.storage = KeyStorageClass::MemoryOnlyTest;
    assert_ne!(
        base,
        registration_message(
            AccountId([1u8; 32]),
            PqScheme::HybridEd25519MlDsa44,
            &key,
            &altered,
            3
        )
    );
}

#[test]
fn d4_53_expired_replay_record_refused() {
    let mut guard = ReplayGuard::new(16);
    let record = ReplayRecord {
        kind: ReplayRecordKind::Envelope,
        digest: [5u8; 32],
        expiry_slot: 10,
    };
    assert!(guard.record_if_absent(&record, 20).is_err());
}

#[test]
fn d4_54_halted_activation_cannot_be_reconstructed() {
    let args = ([42u8; 32], 777u64, 100u64, 200u64);
    let mut act = PqActivation::scheduled(
        args.0,
        args.1,
        args.2,
        args.3,
        &[PqScheme::HybridEd25519MlDsa44],
        false,
    )
    .unwrap();
    act.halt();
    assert!(
        PqActivation::scheduled(
            args.0,
            args.1,
            args.2,
            args.3,
            &[PqScheme::HybridEd25519MlDsa44],
            false
        )
        .is_err()
    );
}

#[test]
fn d4_15_invalid_falcon_material_refused() {
    let material = PqSignerMaterial::Falcon512Provisional {
        sign_key: vec![0u8; 16],
        public_key: vec![0u8; 16],
    };
    assert!(material.validate().is_err());
}
