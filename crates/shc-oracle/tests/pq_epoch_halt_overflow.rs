//! PQ epoch-halt registry overflow: bounded memory must never
//! resurrect a halted epoch.
//!
//! ISOLATED BINARY, SINGLE TEST: this trips the process-global
//! halt-all latch on purpose. Do not merge into another test file
//! or add tests here that schedule activations — after the latch
//! trips, every activation epoch in the process is halted.
//!
//! Research mode only; nothing here authorizes mainnet admission.

use shc_oracle::pq_auth::{
    MAX_HALTED_ACTIVATION_EPOCHS, MonotonicSlot, PqActivation, PqAuthError, PqResearchConfig,
    PqSignerMaterial, ReplayGuard, ReplayStore, VerifyCostBudget, activation_epoch_is_halted,
    authorize_pq_research_with_store, build_signed_envelope, halt_activation_epoch,
};
use shc_oracle::pq_envelope::PqScheme;

const SCHEME: PqScheme = PqScheme::HybridEd25519MlDsa44;

#[test]
fn halt_registry_overflow_latches_shut_instead_of_forgetting() {
    let genesis = [0xF1; 32];
    // Fill the registry exactly to its cap with distinct epochs.
    for epoch in 1..=(MAX_HALTED_ACTIVATION_EPOCHS as u64) {
        assert!(halt_activation_epoch(genesis, epoch), "epoch {epoch}");
    }
    assert!(activation_epoch_is_halted(genesis, 1));

    // One more distinct epoch trips the halt-all latch rather than
    // evicting/forgotten-halt resurrecting the oldest epoch.
    assert!(halt_activation_epoch(
        genesis,
        MAX_HALTED_ACTIVATION_EPOCHS as u64 + 1
    ));
    assert!(
        activation_epoch_is_halted(genesis, 1),
        "oldest halt remembered"
    );
    // Now every epoch — even a never-halted genesis — is halted,
    // and scheduling is refused process-wide.
    let fresh_genesis = [0xF2; 32];
    assert!(activation_epoch_is_halted(fresh_genesis, 999));
    assert!(matches!(
        PqActivation::scheduled(fresh_genesis, 999, 100, 500, &[SCHEME], false),
        Err(PqAuthError::BadActivation(_))
    ));

    // A hand-built config naming any activation-style domain is
    // refused on the config path (domain derived from a genesis
    // that was never individually halted).
    let domain = {
        // Reconstruct an activation domain shape without scheduling
        // (scheduling is now refused): prefix + 40 hex chars. The
        // latch refuses by prefix, so exact derivation is moot.
        let mut d = b"shc/pq-devnet/v1/".to_vec();
        d.extend(std::iter::repeat_n(b'a', 40));
        d
    };
    let bytes = build_signed_envelope(
        SCHEME,
        &domain,
        120,
        7,
        300,
        b"overflow latch message",
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .expect("build envelope");
    let config = PqResearchConfig {
        enabled: true,
        expected_domain: domain,
        allow_falcon_provisional: false,
        require_hybrid: true,
    };
    let mut store = ReplayGuard::new(64);
    let mut slot_guard = MonotonicSlot::new();
    let mut budget = VerifyCostBudget::new(10, 100, 1_000_000);
    assert!(matches!(
        authorize_pq_research_with_store(
            &bytes,
            &config,
            150,
            7,
            &mut store,
            &mut slot_guard,
            &mut budget
        ),
        Err(PqAuthError::ActivationRefused(_))
    ));
    assert_eq!(store.live_records(), 0);
    assert_eq!(budget.remaining_envelopes(), 10);

    // Scope: unrelated research domains are not bricked by the
    // latch — only activation domains fail closed.
    let research_domain = b"solana-hypercore/pq-research/v1".to_vec();
    let bytes = build_signed_envelope(
        SCHEME,
        &research_domain,
        120,
        7,
        300,
        b"overflow latch message",
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .expect("build envelope");
    let config = PqResearchConfig {
        enabled: true,
        expected_domain: research_domain,
        allow_falcon_provisional: false,
        require_hybrid: true,
    };
    let ok = authorize_pq_research_with_store(
        &bytes,
        &config,
        150,
        7,
        &mut store,
        &mut slot_guard,
        &mut budget,
    )
    .expect("non-activation research domain unaffected by latch");
    assert!(ok.research_only());
    assert!(!ok.mainnet_admission_authorized());
}
