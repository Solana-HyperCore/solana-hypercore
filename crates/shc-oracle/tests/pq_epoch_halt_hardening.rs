//! PQ hardening: epoch halt must bind *every* authorization path.
//!
//! Gap closed here: the kill switch was enforced only where a
//! `PqActivation` object was presented. The caller-config paths
//! (`authorize_pq_research`, `authorize_pq_research_with_store`,
//! `authorize_pq_research_batch`, and through them
//! `authorize_bound`/`authorize_hardened`) accepted a hand-built
//! config naming the halted epoch's domain, so envelopes signed
//! under a halted epoch still authorized. The halt registry now
//! also indexes halted domains and every path refuses them —
//! before verification (burn-free) and again immediately before a
//! receipt is issued, so a halt recorded mid-verification (store
//! callback / concurrent thread) refuses the receipt too.
//!
//! Also: `halt_activation_epoch` pulls the switch without holding
//! an activation object (including pre-emptively), and an issued
//! `ActivatedBoundAuthorized` receipt can be revalidated with
//! `ensure_epoch_not_halted`.
//!
//! Research mode only: success below is never mainnet admission.
//! The halt registry is process-global, so every test uses a
//! unique genesis hash.

use std::cell::Cell;

use shc_oracle::pq_auth::{
    MonotonicSlot, PqActivation, PqAuthError, PqResearchConfig, PqSignerMaterial, ReplayGuard,
    ReplayRecord, ReplayRecordKind, ReplayStore, ReplayStoreError, VerifyCostBudget,
    activation_epoch_is_halted, authorize_pq_research, authorize_pq_research_batch,
    authorize_pq_research_with_store, build_signed_envelope, halt_activation_epoch,
};
use shc_oracle::pq_envelope::{PqScheme, decode_envelope};
use shc_oracle::pq_hardening::{
    AccountId, ExpectedBinding, HardeningError, HybridPolicy, KeyMetadata, KeyState,
    KeyStorageClass, PqKeyRegistry, RegisteredKey, RequiredSigners, StrictBinding,
    authorize_bound_activated, authorize_hardened, registration_message,
};

const SCHEME: PqScheme = PqScheme::HybridEd25519MlDsa44;
const NOW: u64 = 150;
const BATCH: u64 = 7;
const MSG: &[u8] = b"epoch halt hardening message";

fn activation(genesis: [u8; 32], epoch: u64) -> PqActivation {
    PqActivation::scheduled(genesis, epoch, 100, 500, &[SCHEME], false)
        .expect("schedule activation")
}

fn envelope(domain: &[u8], message: &[u8]) -> Vec<u8> {
    build_signed_envelope(
        SCHEME,
        domain,
        120,
        BATCH,
        300,
        message,
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .expect("build envelope")
}

/// Hand-built config naming an activation domain: the downgrade
/// route around the activation object.
fn rogue_config(domain: &[u8]) -> PqResearchConfig {
    PqResearchConfig {
        enabled: true,
        expected_domain: domain.to_vec(),
        allow_falcon_provisional: false,
        require_hybrid: true,
    }
}

fn fresh() -> (ReplayGuard, MonotonicSlot, VerifyCostBudget) {
    (
        ReplayGuard::new(64),
        MonotonicSlot::new(),
        VerifyCostBudget::new(10, 100, 1_000_000),
    )
}

fn assert_halt_refused<T: std::fmt::Debug>(result: Result<T, PqAuthError>) {
    assert!(
        matches!(result, Err(PqAuthError::ActivationRefused(_))),
        "expected halt refusal, got {result:?}"
    );
}

#[test]
fn halted_epoch_domain_refused_on_every_config_path() {
    let genesis = [0xE1; 32];
    let mut act = activation(genesis, 11);
    let domain = act.domain().unwrap();
    let bytes = envelope(&domain, MSG);
    let config = rogue_config(&domain);

    // Before the halt the rogue-config route really works
    // (research-only), proving the bypass was real.
    let (mut store, mut slot_guard, mut budget) = fresh();
    let ok = authorize_pq_research_with_store(
        &bytes,
        &config,
        NOW,
        BATCH,
        &mut store,
        &mut slot_guard,
        &mut budget,
    )
    .expect("config path authorizes before halt");
    assert!(ok.research_only());
    assert!(!ok.mainnet_admission_authorized());

    act.halt();
    assert!(activation_epoch_is_halted(genesis, 11));

    // Legacy path: refused, nothing recorded.
    let mut replay = ReplayGuard::new(64);
    assert_halt_refused(authorize_pq_research(&bytes, &config, NOW, &mut replay));
    assert_eq!(replay.live_records(), 0);

    // Store path: refused before budget/replay/slot state moves.
    let (mut store, mut slot_guard, mut budget) = fresh();
    assert_halt_refused(authorize_pq_research_with_store(
        &bytes,
        &config,
        NOW,
        BATCH,
        &mut store,
        &mut slot_guard,
        &mut budget,
    ));
    assert_eq!(store.live_records(), 0);
    assert_eq!(budget.remaining_envelopes(), 10);
    assert_eq!(slot_guard.last_authorized_slot(), None);

    // Batch path (parallel workers): every entry refused.
    let mut replay = ReplayGuard::new(64);
    let other = envelope(&domain, b"second halted message");
    let results =
        authorize_pq_research_batch(&[bytes.clone(), other], &config, NOW, &mut replay, 4);
    assert_eq!(results.len(), 2);
    for result in results {
        assert_halt_refused(result);
    }
    assert_eq!(replay.live_records(), 0);

    // Hardened compatibility path (delegates to the store path).
    let mut replay = ReplayGuard::new(64);
    let binding = ExpectedBinding {
        domain: domain.clone(),
        current_slot: NOW,
        batch_id: Some(BATCH),
        scheme: Some(SCHEME),
        message_sha256: Some(shc_core::hash::sha256(MSG)),
    };
    let policy = HybridPolicy {
        require_hybrid: true,
        allow_falcon_provisional: false,
    };
    assert!(matches!(
        authorize_hardened(&bytes, &config, &policy, &binding, &[], &mut replay),
        Err(HardeningError::Auth(PqAuthError::ActivationRefused(_)))
    ));
    assert_eq!(replay.live_records(), 0);

    // Scope is the epoch: the next epoch's domain still authorizes
    // through the same config route.
    let next = activation(genesis, 12);
    let next_domain = next.domain().unwrap();
    let next_bytes = envelope(&next_domain, MSG);
    let (mut store, mut slot_guard, mut budget) = fresh();
    authorize_pq_research_with_store(
        &next_bytes,
        &rogue_config(&next_domain),
        NOW,
        BATCH,
        &mut store,
        &mut slot_guard,
        &mut budget,
    )
    .expect("next epoch unaffected");
}

/// Store that pulls the kill switch from inside a callback,
/// modelling a halt recorded by another thread mid-authorization.
struct HaltingStore {
    inner: ReplayGuard,
    genesis: [u8; 32],
    epoch: u64,
    halt_on_contains: Cell<bool>,
    halt_on_record: bool,
}

impl ReplayStore for HaltingStore {
    fn contains(&self, digest: &[u8; 32]) -> Result<bool, ReplayStoreError> {
        self.inner.contains(digest)
    }
    fn contains_kind(
        &self,
        kind: ReplayRecordKind,
        digest: &[u8; 32],
    ) -> Result<bool, ReplayStoreError> {
        if self.halt_on_contains.replace(false) {
            halt_activation_epoch(self.genesis, self.epoch);
        }
        self.inner.contains_kind(kind, digest)
    }
    fn record_if_absent(
        &mut self,
        record: &ReplayRecord,
        current_slot: u64,
    ) -> Result<bool, ReplayStoreError> {
        let recorded = self.inner.record_if_absent(record, current_slot);
        if self.halt_on_record {
            halt_activation_epoch(self.genesis, self.epoch);
        }
        recorded
    }
    fn prune_expired(&mut self, current_slot: u64) -> Result<usize, ReplayStoreError> {
        self.inner.prune_expired(current_slot)
    }
    fn live_records(&self) -> usize {
        self.inner.live_records()
    }
}

#[test]
fn halt_recorded_during_authorization_refuses_receipt() {
    // Halt lands in the replay-presence callback, before
    // verification: receipt refused, no replay record written,
    // slot guard not advanced.
    let genesis = [0xE2; 32];
    let act = activation(genesis, 21);
    let domain = act.domain().unwrap();
    let bytes = envelope(&domain, MSG);
    let mut store = HaltingStore {
        inner: ReplayGuard::new(64),
        genesis,
        epoch: 21,
        halt_on_contains: Cell::new(true),
        halt_on_record: false,
    };
    let mut slot_guard = MonotonicSlot::new();
    let mut budget = VerifyCostBudget::new(10, 100, 1_000_000);
    assert_halt_refused(authorize_pq_research_with_store(
        &bytes,
        &rogue_config(&domain),
        NOW,
        BATCH,
        &mut store,
        &mut slot_guard,
        &mut budget,
    ));
    assert_eq!(store.live_records(), 0);
    assert_eq!(slot_guard.last_authorized_slot(), None);
    assert_eq!(
        act.status_at(NOW),
        shc_oracle::pq_auth::PqActivationStatus::Halted
    );

    // Halt lands while recording, after verification succeeded:
    // receipt still refused; records already written stay written
    // (fail-closed, replay never reopened), slot guard unmoved.
    let genesis = [0xE3; 32];
    let act = activation(genesis, 22);
    let domain = act.domain().unwrap();
    let bytes = envelope(&domain, MSG);
    let mut store = HaltingStore {
        inner: ReplayGuard::new(64),
        genesis,
        epoch: 22,
        halt_on_contains: Cell::new(false),
        halt_on_record: true,
    };
    let mut slot_guard = MonotonicSlot::new();
    let mut budget = VerifyCostBudget::new(10, 100, 1_000_000);
    assert_halt_refused(authorize_pq_research_with_store(
        &bytes,
        &rogue_config(&domain),
        NOW,
        BATCH,
        &mut store,
        &mut slot_guard,
        &mut budget,
    ));
    assert!(
        store.live_records() >= 1,
        "recorded identities stay recorded"
    );
    assert_eq!(slot_guard.last_authorized_slot(), None);
    // And the envelope can never authorize afterwards either.
    let (mut store2, mut slot_guard2, mut budget2) = fresh();
    assert_halt_refused(authorize_pq_research_with_store(
        &bytes,
        &rogue_config(&domain),
        NOW,
        BATCH,
        &mut store2,
        &mut slot_guard2,
        &mut budget2,
    ));
}

#[test]
fn preemptive_halt_without_activation_object() {
    let genesis = [0xE4; 32];
    // Halt before the epoch is ever scheduled in this process.
    assert!(halt_activation_epoch(genesis, 31));
    assert!(activation_epoch_is_halted(genesis, 31));
    // Idempotent: second pull reports not-newly-halted.
    assert!(!halt_activation_epoch(genesis, 31));
    // Scheduling the pre-halted epoch is refused.
    assert!(matches!(
        PqActivation::scheduled(genesis, 31, 100, 500, &[SCHEME], false),
        Err(PqAuthError::BadActivation(_))
    ));
    // Neighbouring epoch is untouched and schedulable.
    assert!(!activation_epoch_is_halted(genesis, 32));
    let _next = activation(genesis, 32);
    // Unset pins are no-ops and never report halted.
    assert!(!halt_activation_epoch([0u8; 32], 31));
    assert!(!halt_activation_epoch(genesis, 0));
    assert!(!activation_epoch_is_halted([0u8; 32], 31));
    assert!(!activation_epoch_is_halted(genesis, 0));
}

fn register_account1(registry: &mut PqKeyRegistry, domain: &[u8]) {
    let account = AccountId([1u8; 32]);
    let probe = envelope(domain, b"key extraction");
    let public_key = decode_envelope(&probe).unwrap().signers[0].key.clone();
    let entry = RegisteredKey {
        account,
        scheme: SCHEME,
        metadata: KeyMetadata {
            fingerprint: KeyMetadata::fingerprint_of(SCHEME, &public_key).unwrap(),
            scheme: SCHEME,
            state: KeyState::Active,
            storage: KeyStorageClass::MemoryOnlyTest,
            created_slot: 10,
            expires_slot: Some(1_000),
            successor_fingerprint: None,
            research_only: true,
        },
        public_key: public_key.clone(),
    };
    let pop_message = registration_message(account, SCHEME, &public_key, &entry.metadata, 1);
    let pop = envelope(domain, &pop_message);
    registry
        .register(entry, &pop, domain, NOW, 1)
        .expect("register key");
}

#[test]
fn issued_receipt_dies_when_epoch_halts() {
    let genesis = [0xE5; 32];
    let mut act = activation(genesis, 41);
    let domain = act.domain().unwrap();
    let mut registry = PqKeyRegistry::new(16);
    register_account1(&mut registry, &domain);
    let pin = registry.pin_digest();
    let bytes = envelope(&domain, MSG);
    let binding = StrictBinding {
        domain: domain.clone(),
        current_slot: NOW,
        batch_id: BATCH,
        message_sha256: shc_core::hash::sha256(MSG),
    };
    let requirement = RequiredSigners {
        fee_payer: AccountId([1u8; 32]),
        required: vec![AccountId([1u8; 32])],
        threshold: 1,
    };
    let (mut store, mut slot_guard, mut budget) = fresh();
    let receipt = authorize_bound_activated(
        &bytes,
        &act,
        pin,
        &binding,
        &registry,
        &requirement,
        &mut store,
        &mut slot_guard,
        &mut budget,
    )
    .expect("bound activated authorization");
    assert!(receipt.research_only());
    assert!(!receipt.mainnet_admission_authorized());
    receipt.ensure_epoch_not_halted().expect("live before halt");

    act.halt();
    assert!(matches!(
        receipt.ensure_epoch_not_halted(),
        Err(HardeningError::Auth(PqAuthError::ActivationRefused(_)))
    ));
}
