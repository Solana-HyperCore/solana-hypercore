#![cfg(feature = "pq")]
//! Audit lot 3 track D regression tests (H3 type enforcement is
//! compile-time: private fields; L1/L2/L3/L5 runtime checks).
use shc_oracle::pq_auth::{
    ReplayGuard, ReplayRecord, ReplayRecordKind, ReplayStore, VerifyCostBudget,
};
use shc_oracle::pq_envelope::{EnvelopeSigner, PqEnvelope, PqScheme, signing_payload_checked};
use shc_oracle::pq_hardening::{KeyEvent, KeyMetadata, KeyState, KeyStorageClass};

#[test]
fn l1_cost_budget_charge_overflow_refused() {
    // First huge charge fits exactly; the second must refuse
    // (checked), never wrap/reset the spent counters.
    let mut budget = VerifyCostBudget::new(usize::MAX, usize::MAX, usize::MAX);
    budget.charge(PqScheme::MlDsa44, 1, usize::MAX).unwrap();
    assert!(budget.charge(PqScheme::MlDsa44, 1, usize::MAX).is_err());
}

#[test]
fn l3_replay_kinds_distinct_and_far_future_expiry_refused() {
    let mut guard = ReplayGuard::new(16);
    let digest = [5u8; 32];
    let record = ReplayRecord {
        kind: ReplayRecordKind::Message,
        digest,
        expiry_slot: 200,
    };
    assert!(guard.record_if_absent(&record, 100).unwrap());
    assert!(
        guard
            .contains_kind(ReplayRecordKind::Message, &digest)
            .unwrap()
    );
    assert!(
        !guard
            .contains_kind(ReplayRecordKind::Envelope, &digest)
            .unwrap()
    );
    let far = ReplayRecord {
        kind: ReplayRecordKind::Envelope,
        digest: [6u8; 32],
        expiry_slot: u64::MAX,
    };
    assert!(guard.record_if_absent(&far, 100).is_err());
}

#[test]
fn l2_signing_payload_binds_cosigners() {
    let signer = |n: u8| EnvelopeSigner {
        key: vec![n; PqScheme::MlDsa44.key_bytes()],
        signature: vec![2u8; PqScheme::MlDsa44.signature_bytes()],
    };
    let env = |co: u8| PqEnvelope {
        scheme: PqScheme::MlDsa44,
        domain: b"solana-hypercore/pq-research/v1".to_vec(),
        slot: 100,
        batch_id: 7,
        expiry_slot: 200,
        message: b"tx".to_vec(),
        signers: vec![signer(1), signer(co)],
    };
    assert_ne!(
        signing_payload_checked(&env(2), 0).unwrap(),
        signing_payload_checked(&env(3), 0).unwrap(),
        "different co-signer must change signer 0's payload"
    );
}

fn metadata(state: KeyState, storage: KeyStorageClass, research_only: bool) -> KeyMetadata {
    KeyMetadata {
        fingerprint: [9u8; 32],
        scheme: PqScheme::MlDsa44,
        state,
        storage,
        created_slot: 10,
        expires_slot: Some(1_000),
        successor_fingerprint: None,
        research_only,
    }
}

#[test]
fn l5_resume_rechecks_storage_and_destroy_from_generated() {
    let mut key = metadata(KeyState::Suspended, KeyStorageClass::MemoryOnlyTest, false);
    assert!(key.transition(KeyEvent::Resume, false).is_err());
    assert_eq!(key.state, KeyState::Suspended);
    let mut key = metadata(KeyState::Generated, KeyStorageClass::Hsm, false);
    assert!(key.transition(KeyEvent::Destroy, false).is_err());
    assert_eq!(
        key.transition(KeyEvent::Destroy, true).unwrap(),
        KeyState::Destroyed
    );
}
