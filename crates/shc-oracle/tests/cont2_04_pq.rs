//! PQ: halt/downgrade binding gap.
//!
//! The activation envelope domain binds genesis+epoch only (window
//! and scheme list are enforced by `check_envelope`), while the
//! process-local halt registry was keyed by the full activation id
//! (genesis+epoch+window+schemes+Falcon opt-in). So after `halt()`:
//! a twin activation constructed *before* the halt, or a
//! reconstruction with a tweaked window/scheme list, had a different
//! id, was not halted, shared the same domain, and could still
//! authorize the very envelopes the kill switch was pulled on.
//!
//! The halt registry is now epoch-scoped `(genesis, epoch)`:
//! halting one activation halts every activation for that
//! genesis+epoch in this process and refuses scheduling another;
//! re-arming requires a new epoch (hence a new domain). Native
//! Ed25519 remains the canonical mainnet admission path; every
//! success below is research-only with admission `false`.

use shc_oracle::pq_auth::{
    MonotonicSlot, PqActivation, PqActivationStatus, PqAuthError, PqSignerMaterial, ReplayGuard,
    ReplayStore, VerifyCostBudget, authorize_pq_research_activated, build_signed_envelope,
};
use shc_oracle::pq_envelope::{EnvelopeError, PqScheme, decode_envelope, encode_envelope};

const H44: PqScheme = PqScheme::HybridEd25519MlDsa44;
const H65: PqScheme = PqScheme::HybridEd25519MlDsa65;
const HFALCON: PqScheme = PqScheme::HybridEd25519Falcon512Provisional;
const NOW: u64 = 150;
const BATCH: u64 = 7;
const MSG: &[u8] = b"cont2-04 halt binding message";

fn activation(
    genesis: [u8; 32],
    epoch: u64,
    activate: u64,
    deactivate: u64,
    schemes: &[PqScheme],
    falcon: bool,
) -> Result<PqActivation, PqAuthError> {
    PqActivation::scheduled(genesis, epoch, activate, deactivate, schemes, falcon)
}

fn envelope(domain: &[u8]) -> Vec<u8> {
    build_signed_envelope(
        H44,
        domain,
        120,
        BATCH,
        300,
        MSG,
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .unwrap()
}

fn attempt(
    bytes: &[u8],
    act: &PqActivation,
    store: &mut ReplayGuard,
    slot_guard: &mut MonotonicSlot,
    budget: &mut VerifyCostBudget,
) -> Result<shc_oracle::pq_auth::PqResearchAuthorized, PqAuthError> {
    authorize_pq_research_activated(bytes, act, NOW, BATCH, store, slot_guard, budget)
}

fn fresh() -> (ReplayGuard, MonotonicSlot, VerifyCostBudget) {
    (
        ReplayGuard::new(64),
        MonotonicSlot::new(),
        VerifyCostBudget::new(10, 100, 1_000_000),
    )
}

#[test]
fn halted_epoch_cannot_be_resurrected_by_twin_or_tweaked_reconstruction() {
    // Unique genesis: the halt registry is process-global.
    let genesis = [0xD1; 32];
    let epoch = 41;
    let mut original = activation(genesis, epoch, 100, 500, &[H44], false).unwrap();
    // Twins constructed before the halt: wider window / wider scheme
    // list. Same domain (genesis+epoch), different activation ids.
    let twin_window = activation(genesis, epoch, 100, 900, &[H44], false).unwrap();
    let twin_schemes = activation(genesis, epoch, 100, 500, &[H44, H65], false).unwrap();
    let domain = original.domain().unwrap();
    assert_eq!(twin_window.domain().unwrap(), domain);
    assert_eq!(twin_schemes.domain().unwrap(), domain);
    assert_ne!(twin_window.activation_id(), original.activation_id());
    assert_ne!(twin_schemes.activation_id(), original.activation_id());

    let bytes = envelope(&domain);
    // The twin really could authorize this envelope before the halt
    // (research-only; never mainnet admission).
    let (mut store, mut slot_guard, mut budget) = fresh();
    let ok = attempt(
        &bytes,
        &twin_window,
        &mut store,
        &mut slot_guard,
        &mut budget,
    )
    .unwrap();
    assert!(ok.research_only());
    assert!(!ok.mainnet_admission_authorized());
    assert!(!ok.mainnet_admission());

    original.halt();

    // Pre-constructed twins are halted too, and a refused attempt
    // burns no replay record, budget, or slot mark.
    for twin in [&twin_window, &twin_schemes] {
        assert_eq!(twin.status_at(NOW), PqActivationStatus::Halted);
        assert!(!twin.derived_config().enabled);
        let (mut store, mut slot_guard, mut budget) = fresh();
        assert!(matches!(
            attempt(&bytes, twin, &mut store, &mut slot_guard, &mut budget),
            Err(PqAuthError::ActivationRefused(_))
        ));
        assert_eq!(store.live_records(), 0);
        assert_eq!(budget.remaining_envelopes(), 10);
        assert_eq!(slot_guard.last_authorized_slot(), None);
    }

    // Reconstruction is refused exactly and under every tweak that
    // keeps the domain (hence signed envelopes) unchanged: extended
    // or narrowed window, earlier activation, added scheme, and a
    // Falcon widening with its opt-in.
    for (activate, deactivate, schemes, falcon) in [
        (100, 500, &[H44][..], false),
        (100, 900, &[H44][..], false),
        (100, 400, &[H44][..], false),
        (50, 500, &[H44][..], false),
        (100, 500, &[H44, H65][..], false),
        (100, 500, &[H65][..], false),
        (100, 500, &[H44, HFALCON][..], true),
    ] {
        assert!(
            matches!(
                activation(genesis, epoch, activate, deactivate, schemes, falcon),
                Err(PqAuthError::BadActivation(_))
            ),
            "tweak {activate}..{deactivate} {schemes:?} falcon={falcon} must not resurrect"
        );
    }

    // Scope is the epoch, not a global kill: a new epoch (new
    // domain) and a different genesis still schedule and are active.
    // The halted epoch's envelope does not bind to either domain.
    let next_epoch = activation(genesis, epoch + 1, 100, 500, &[H44], false).unwrap();
    assert_eq!(next_epoch.status_at(NOW), PqActivationStatus::Active);
    assert_ne!(next_epoch.domain().unwrap(), domain);
    let other_genesis = activation([0xD9; 32], epoch, 100, 500, &[H44], false).unwrap();
    assert_eq!(other_genesis.status_at(NOW), PqActivationStatus::Active);
    for act in [&next_epoch, &other_genesis] {
        let (mut store, mut slot_guard, mut budget) = fresh();
        assert!(matches!(
            attempt(&bytes, act, &mut store, &mut slot_guard, &mut budget),
            Err(PqAuthError::ActivationBindingMismatch(_))
        ));
        assert_eq!(store.live_records(), 0);
    }
}

#[test]
fn activated_path_rejects_downgrade_and_malleated_without_burning() {
    let genesis = [0xD2; 32];
    let act = activation(genesis, 7, 100, 500, &[H44], false).unwrap();
    let domain = act.domain().unwrap();
    let bytes = envelope(&domain);

    // Version 0 / scheme 0 are downgrades, never legacy/classical.
    for (at, expected) in [
        (4usize, EnvelopeError::DowngradeVersion),
        (5usize, EnvelopeError::DowngradeScheme),
    ] {
        let mut downgraded = bytes.clone();
        downgraded[at] = 0;
        let (mut store, mut slot_guard, mut budget) = fresh();
        assert_eq!(
            attempt(&downgraded, &act, &mut store, &mut slot_guard, &mut budget),
            Err(PqAuthError::Envelope(expected))
        );
        assert_eq!(store.live_records(), 0);
    }

    // Ed25519 (R, S + L): malleable second encoding of the classical
    // member, refused as non-canonical before any state is touched.
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut env = decode_envelope(&bytes).unwrap();
    let s = &mut env.signers[0].signature[32..64];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(s[i]) + u16::from(L_LE[i]) + carry;
        s[i] = v as u8;
        carry = v >> 8;
    }
    let malleated = encode_envelope(&env).unwrap();
    assert_ne!(malleated, bytes);
    let (mut store, mut slot_guard, mut budget) = fresh();
    assert!(matches!(
        attempt(&malleated, &act, &mut store, &mut slot_guard, &mut budget),
        Err(PqAuthError::NonCanonical(_))
    ));
    assert_eq!(store.live_records(), 0);
    assert_eq!(budget.remaining_envelopes(), 10);
    assert_eq!(slot_guard.last_authorized_slot(), None);

    // Genuine envelope still authorizes afterwards, research-only.
    let ok = attempt(&bytes, &act, &mut store, &mut slot_guard, &mut budget).unwrap();
    assert!(ok.research_only());
    assert!(!ok.mainnet_admission_authorized());
}
