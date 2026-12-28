//! PQ hardening — replay / downgrade / malleability.
//!
//! Pins three gaps closed in this pass:
//! 1. The legacy `authorize_pq_research` path recorded only the exact
//!    envelope digest, so a re-signed copy of the same domain+message
//!    (fresh slot/batch/signature/scheme) authorized a second time
//!    through it, including cross-path after a store-backed
//!    authorization. It now records/checks both replay identities,
//!    both-or-neither under capacity pressure (no partial burn).
//! 2. Signer-encoding canonicality (malleability) was enforced only
//!    by the bound/hardened paths; the legacy, store-backed,
//!    activated, batch, and public verify paths accepted whatever
//!    the signature libraries accepted. Every `pq_auth` path now
//!    refuses non-canonical signer encodings cheap-first (before
//!    replay/budget state is touched) with `PqAuthError::NonCanonical`.
//! 3. `PolicyDecision::AcceptResearchOnly` carried a settable
//!    `mainnet_admission_authorized: bool` that could be forged to
//!    `true`. The field is gone; admission is a constant-`false`
//!    method. Canonical Solana mainnet admission remains Ed25519
//!    `verify_strict`; nothing here authorizes it.

use shc_oracle::pq_auth::{
    MonotonicSlot, PqAuthError, PqResearchConfig, PqSignerMaterial, ReplayGuard, ReplayStore,
    VerifyCostBudget, authorize_pq_research, authorize_pq_research_batch,
    authorize_pq_research_with_store, build_signed_envelope, falcon512_keygen,
    verify_envelope_signatures,
};
use shc_oracle::pq_envelope::{EnvelopeError, PqScheme, decode_envelope, encode_envelope};
use shc_oracle::pq_hardening::{
    HybridPolicy, MAINNET_ADMISSION_AUTHORIZED, MemberVerdict, check_scheme_transition,
    evaluate_hybrid_policy,
};

const DOMAIN: &[u8] = b"solana-hypercore/pq-research/v1";
const SLOT: u64 = 100;
const NOW: u64 = 150;
const EXPIRY: u64 = 200;
const MSG: &[u8] = b"eng8 tx message bytes";

fn config_all() -> PqResearchConfig {
    PqResearchConfig {
        enabled: true,
        allow_falcon_provisional: true,
        require_hybrid: false,
        ..PqResearchConfig::default()
    }
}

fn hybrid44(slot: u64, batch: u64, expiry: u64, message: &[u8]) -> Vec<u8> {
    build_signed_envelope(
        PqScheme::HybridEd25519MlDsa44,
        DOMAIN,
        slot,
        batch,
        expiry,
        message,
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .unwrap()
}

fn genuine() -> Vec<u8> {
    hybrid44(SLOT, 7, EXPIRY, MSG)
}

/// Same domain+message, re-signed under a fresh slot/batch: a replay,
/// not a second authorization, on every path.
fn resigned() -> Vec<u8> {
    hybrid44(110, 8, 210, MSG)
}

#[test]
fn legacy_path_rejects_resigned_same_message_and_cross_scheme() {
    let mut replay = ReplayGuard::new(64);
    let ok = authorize_pq_research(&genuine(), &config_all(), NOW, &mut replay).unwrap();
    assert!(ok.research_only());
    assert!(!ok.mainnet_admission_authorized());
    assert!(!ok.mainnet_admission());
    // Exact resubmission and re-signed copy both replay.
    assert_eq!(
        authorize_pq_research(&genuine(), &config_all(), NOW, &mut replay),
        Err(PqAuthError::Replay)
    );
    assert_ne!(resigned(), genuine());
    assert_eq!(
        authorize_pq_research(&resigned(), &config_all(), NOW, &mut replay),
        Err(PqAuthError::Replay)
    );
    // Same message under a different (PQ-only) scheme is still a
    // replay: message identity is domain+message, scheme-independent.
    let pq_only = build_signed_envelope(
        PqScheme::MlDsa44,
        DOMAIN,
        110,
        9,
        210,
        MSG,
        &[PqSignerMaterial::MlDsa44 { seed: [0x33; 32] }],
    )
    .unwrap();
    assert_eq!(
        authorize_pq_research(&pq_only, &config_all(), NOW, &mut replay),
        Err(PqAuthError::Replay)
    );
    // A distinct message still authorizes; two records per success.
    let other = hybrid44(SLOT, 7, EXPIRY, b"eng8 other message");
    assert!(authorize_pq_research(&other, &config_all(), NOW, &mut replay).is_ok());
    assert_eq!(replay.len(), 4);
}

#[test]
fn replay_is_cross_path_legacy_and_store_backed() {
    // Legacy first, then store-backed re-signed copy: replay.
    let mut guard = ReplayGuard::new(64);
    authorize_pq_research(&genuine(), &config_all(), NOW, &mut guard).unwrap();
    let mut slot_guard = MonotonicSlot::new();
    let mut budget = VerifyCostBudget::new(10, 100, 1_000_000);
    assert_eq!(
        authorize_pq_research_with_store(
            &resigned(),
            &config_all(),
            NOW,
            8,
            &mut guard,
            &mut slot_guard,
            &mut budget,
        ),
        Err(PqAuthError::Replay)
    );

    // Store-backed first, then legacy re-signed copy: replay.
    let mut guard = ReplayGuard::new(64);
    let mut slot_guard = MonotonicSlot::new();
    let mut budget = VerifyCostBudget::new(10, 100, 1_000_000);
    let ok = authorize_pq_research_with_store(
        &genuine(),
        &config_all(),
        NOW,
        7,
        &mut guard,
        &mut slot_guard,
        &mut budget,
    )
    .unwrap();
    assert!(!ok.mainnet_admission_authorized());
    assert_eq!(
        authorize_pq_research(&resigned(), &config_all(), NOW, &mut guard),
        Err(PqAuthError::Replay)
    );
}

#[test]
fn legacy_capacity_is_both_or_neither_no_partial_burn() {
    // Capacity 1 cannot hold both identities: refuse, record nothing,
    // and the genuine envelope is not burned for a bigger guard.
    let mut tiny = ReplayGuard::new(1);
    assert_eq!(
        authorize_pq_research(&genuine(), &config_all(), NOW, &mut tiny),
        Err(PqAuthError::Replay)
    );
    assert_eq!(tiny.len(), 0, "partial record would burn the envelope");
    let mut exact = ReplayGuard::new(2);
    assert!(authorize_pq_research(&genuine(), &config_all(), NOW, &mut exact).is_ok());
    assert_eq!(exact.len(), 2);
    // Tampered copy records nothing either.
    let mut guard = ReplayGuard::new(64);
    let mut tampered = genuine();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(authorize_pq_research(&tampered, &config_all(), NOW, &mut guard).is_err());
    assert_eq!(guard.len(), 0);
    assert!(authorize_pq_research(&genuine(), &config_all(), NOW, &mut guard).is_ok());
}

#[test]
fn legacy_replay_identities_survive_snapshot_restore() {
    let mut guard = ReplayGuard::new(64);
    authorize_pq_research(&genuine(), &config_all(), NOW, &mut guard).unwrap();
    let mut restored = ReplayGuard::restore(&guard.snapshot(), 64, NOW).unwrap();
    assert_eq!(restored.len(), 2, "envelope + message identities persist");
    assert_eq!(
        authorize_pq_research(&resigned(), &config_all(), NOW, &mut restored),
        Err(PqAuthError::Replay)
    );
}

/// Ed25519 `(R, S + L)`: the classic malleable second encoding.
fn ed25519_s_plus_l(bytes: &[u8]) -> Vec<u8> {
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut env = decode_envelope(bytes).unwrap();
    let s = &mut env.signers[0].signature[32..64];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(s[i]) + u16::from(L_LE[i]) + carry;
        s[i] = v as u8;
        carry = v >> 8;
    }
    encode_envelope(&env).unwrap()
}

/// ML-DSA-44 hint encoding with a repeated index (the
/// GHSA-5x2r-hc65-25f9 malleability class), constructed directly.
fn mldsa44_repeated_hint(bytes: &[u8]) -> Vec<u8> {
    let mut env = decode_envelope(bytes).unwrap();
    let sig = &mut env.signers[0].signature;
    let pq_start = sig.len() - 2420; // ML-DSA-44 signature member
    let hint_start = pq_start + 2420 - (80 + 4); // omega=80, k=4
    for b in &mut sig[hint_start..hint_start + 80] {
        *b = 0;
    }
    sig[hint_start] = 5;
    sig[hint_start + 1] = 5; // repeated index inside first polynomial
    sig[hint_start + 80..hint_start + 84].copy_from_slice(&[2, 2, 2, 2]);
    encode_envelope(&env).unwrap()
}

#[test]
fn malleable_encodings_refused_on_every_pq_auth_path() {
    for (name, malleated) in [
        ("ed25519 S+L", ed25519_s_plus_l(&genuine())),
        ("ml-dsa repeated hint", mldsa44_repeated_hint(&genuine())),
    ] {
        assert_ne!(malleated, genuine(), "{name}");
        // Public verifier: refused as non-canonical, not merely as a
        // signature failure a lenient library might one day accept.
        let env = decode_envelope(&malleated).unwrap();
        assert!(
            matches!(
                verify_envelope_signatures(&env),
                Err(PqAuthError::NonCanonical(_))
            ),
            "{name}: verify_envelope_signatures"
        );
        // Legacy path.
        let mut guard = ReplayGuard::new(64);
        assert!(
            matches!(
                authorize_pq_research(&malleated, &config_all(), NOW, &mut guard),
                Err(PqAuthError::NonCanonical(_))
            ),
            "{name}: legacy"
        );
        assert_eq!(guard.len(), 0, "{name}: nothing recorded");
        // Store-backed path: refused before budget/replay are touched.
        let mut store = ReplayGuard::new(64);
        let mut slot_guard = MonotonicSlot::new();
        let mut budget = VerifyCostBudget::new(10, 100, 1_000_000);
        assert!(
            matches!(
                authorize_pq_research_with_store(
                    &malleated,
                    &config_all(),
                    NOW,
                    7,
                    &mut store,
                    &mut slot_guard,
                    &mut budget,
                ),
                Err(PqAuthError::NonCanonical(_))
            ),
            "{name}: store-backed"
        );
        assert_eq!(store.live_records(), 0, "{name}: store untouched");
        assert_eq!(budget.remaining_envelopes(), 10, "{name}: budget unspent");
        assert_eq!(budget.remaining_cost_units(), 100, "{name}: budget unspent");
        assert_eq!(slot_guard.last_authorized_slot(), None, "{name}");
        // Genuine envelope still authorizes afterwards (no burn).
        assert!(
            authorize_pq_research(&genuine(), &config_all(), NOW, &mut guard).is_ok(),
            "{name}: genuine not burned"
        );
    }
}

#[test]
fn falcon_header_and_small_order_and_degenerate_members_refused() {
    // Falcon signature header 0x39 -> 0x38 (wrong logn tag).
    let (sign_key, public_key) = falcon512_keygen();
    let falcon = build_signed_envelope(
        PqScheme::HybridEd25519Falcon512Provisional,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        MSG,
        &[PqSignerMaterial::HybridFalcon512Provisional {
            ed25519_seed: [0x22; 32],
            sign_key,
            public_key,
        }],
    )
    .unwrap();
    let mut env = decode_envelope(&falcon).unwrap();
    env.signers[0].signature[64] = 0x38; // first Falcon sig byte
    let bad_header = encode_envelope(&env).unwrap();
    assert!(matches!(
        authorize_pq_research(&bad_header, &config_all(), NOW, &mut ReplayGuard::new(64)),
        Err(PqAuthError::NonCanonical(_))
    ));

    // Small-order Ed25519 member key (identity encoding y = 1).
    let mut env = decode_envelope(&genuine()).unwrap();
    env.signers[0].key[..32].copy_from_slice(&{
        let mut identity = [0u8; 32];
        identity[0] = 1;
        identity
    });
    let small_order = encode_envelope(&env).unwrap();
    assert!(matches!(
        authorize_pq_research(&small_order, &config_all(), NOW, &mut ReplayGuard::new(64)),
        Err(PqAuthError::NonCanonical(_))
    ));

    // Degenerate all-zero PQ member signature.
    let mut env = decode_envelope(&genuine()).unwrap();
    for b in &mut env.signers[0].signature[64..] {
        *b = 0;
    }
    let degenerate = encode_envelope(&env).unwrap();
    assert!(matches!(
        authorize_pq_research(&degenerate, &config_all(), NOW, &mut ReplayGuard::new(64)),
        Err(PqAuthError::NonCanonical(_))
    ));
}

#[test]
fn batch_malleated_entry_does_not_burn_genuine_or_message() {
    let mut guard = ReplayGuard::new(64);
    let results = authorize_pq_research_batch(
        &[ed25519_s_plus_l(&genuine()), genuine(), resigned()],
        &config_all(),
        NOW,
        &mut guard,
        1,
    );
    assert!(matches!(results[0], Err(PqAuthError::NonCanonical(_))));
    let ok = results[1].as_ref().unwrap();
    assert!(!ok.mainnet_admission_authorized());
    assert_eq!(results[2], Err(PqAuthError::Replay));
}

#[test]
fn downgrade_matrix_and_admission_false() {
    const { assert!(!MAINNET_ADMISSION_AUTHORIZED) };
    // Version 0 / scheme 0 are downgrades, never legacy/classical.
    let mut v0 = genuine();
    v0[4] = 0;
    assert_eq!(
        authorize_pq_research(&v0, &config_all(), NOW, &mut ReplayGuard::new(64)),
        Err(PqAuthError::Envelope(EnvelopeError::DowngradeVersion))
    );
    let mut s0 = genuine();
    s0[5] = 0;
    assert_eq!(
        authorize_pq_research(&s0, &config_all(), NOW, &mut ReplayGuard::new(64)),
        Err(PqAuthError::Envelope(EnvelopeError::DowngradeScheme))
    );
    // Default config: research mode off, even for a genuine hybrid.
    assert_eq!(
        authorize_pq_research(
            &genuine(),
            &PqResearchConfig::default(),
            NOW,
            &mut ReplayGuard::new(64)
        ),
        Err(PqAuthError::ResearchModeDisabled)
    );
    // Hybrid-required config refuses PQ-only (member-loss downgrade).
    let pq_only = build_signed_envelope(
        PqScheme::MlDsa44,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        MSG,
        &[PqSignerMaterial::MlDsa44 { seed: [0x33; 32] }],
    )
    .unwrap();
    assert_eq!(
        authorize_pq_research(
            &pq_only,
            &PqResearchConfig::research_hybrid(),
            NOW,
            &mut ReplayGuard::new(64)
        ),
        Err(PqAuthError::HybridRequired)
    );
    // Classical-only presented to the PQ policy: always reject, even
    // with both verdicts Valid. Accept carries admission=false only
    // via constant methods (no settable field exists to forge).
    let policy = HybridPolicy::default();
    let classical_only =
        evaluate_hybrid_policy(None, MemberVerdict::Valid, MemberVerdict::Valid, &policy);
    assert!(!classical_only.is_accept());
    assert!(!classical_only.mainnet_admission_authorized());
    let accept = evaluate_hybrid_policy(
        Some(PqScheme::HybridEd25519MlDsa44),
        MemberVerdict::Valid,
        MemberVerdict::Valid,
        &policy,
    );
    assert!(accept.is_accept());
    assert!(!accept.mainnet_admission_authorized());
    assert!(!accept.mainnet_admission());
    // Scheme-transition downgrades: category loss, member loss,
    // standardized -> provisional substitution.
    assert!(
        check_scheme_transition(
            PqScheme::HybridEd25519MlDsa65,
            PqScheme::HybridEd25519MlDsa44
        )
        .is_err()
    );
    assert!(check_scheme_transition(PqScheme::HybridEd25519MlDsa44, PqScheme::MlDsa44).is_err());
    assert!(
        check_scheme_transition(
            PqScheme::HybridEd25519MlDsa44,
            PqScheme::HybridEd25519Falcon512Provisional
        )
        .is_err()
    );
    assert!(
        check_scheme_transition(
            PqScheme::HybridEd25519MlDsa44,
            PqScheme::HybridEd25519MlDsa44
        )
        .is_ok()
    );
}
