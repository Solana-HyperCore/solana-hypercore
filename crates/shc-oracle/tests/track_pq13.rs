//! PQ replay / downgrade / malleability.
//!
//! Focus: a malleated copy of a genuine envelope must be refused by
//! *every* hardening surface (canonical check, binding report, replay
//! key, batch scan, authorize), must not burn replay state, and must
//! never become a second authorization; Ed25519 small-order member
//! encodings are refused at the canonical layer; envelope-header
//! downgrade mutations and config/policy disagreement fail closed
//! (stricter side wins).
//!
//! Research mode only: every success asserted here still carries
//! `mainnet_admission_authorized == false`. Canonical Solana mainnet
//! admission remains Ed25519 `verify_strict` until protocol/SIMD
//! adoption; nothing here proves otherwise.

use shc_oracle::pq_auth::{
    PqAuthError, PqResearchConfig, PqSignerMaterial, ReplayGuard, build_signed_envelope,
    falcon512_keygen,
};
use shc_oracle::pq_envelope::{PqScheme, decode_envelope, encode_envelope};
use shc_oracle::pq_hardening::{
    ExpectedBinding, HardeningError, HybridPolicy, MAINNET_ADMISSION_AUTHORIZED,
    authorize_hardened, check_canonical_envelope, check_envelope_binding, check_signer_canonical,
    find_batch_replay_duplicates, replay_key,
};

const DOMAIN: &[u8] = b"solana-hypercore/pq-research/v1";
const MSG: &[u8] = b"tx message bytes";
const SLOT: u64 = 100;
const EXPIRY: u64 = 200;
const NOW: u64 = 150;
const SCHEME: PqScheme = PqScheme::HybridEd25519MlDsa44;

fn config(require_hybrid: bool, allow_falcon: bool) -> PqResearchConfig {
    PqResearchConfig {
        enabled: true,
        expected_domain: DOMAIN.to_vec(),
        allow_falcon_provisional: allow_falcon,
        require_hybrid,
    }
}

fn binding() -> ExpectedBinding {
    ExpectedBinding {
        domain: DOMAIN.to_vec(),
        current_slot: NOW,
        batch_id: Some(7),
        scheme: Some(SCHEME),
        message_sha256: Some(shc_core::hash::sha256(MSG)),
    }
}

fn genuine() -> Vec<u8> {
    build_signed_envelope(
        SCHEME,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        MSG,
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .expect("build genuine hybrid ML-DSA-44 envelope")
}

fn authorize(
    bytes: &[u8],
    cfg: &PqResearchConfig,
    policy: &HybridPolicy,
    replay: &mut ReplayGuard,
) -> Result<shc_oracle::pq_hardening::HardenedAuthorized, HardeningError> {
    authorize_hardened(bytes, cfg, policy, &binding(), &[], replay)
}

/// Ed25519 `S + L` malleation of the genuine envelope, re-encoded so
/// only signer canonicality (not envelope framing) can refuse it.
fn malleated_s_plus_l() -> Vec<u8> {
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut env = decode_envelope(&genuine()).unwrap();
    let sig = &mut env.signers[0].signature;
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(sig[32 + i]) + u16::from(L_LE[i]) + carry;
        sig[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0, "S+L must fit for this fixture");
    encode_envelope(&env).unwrap()
}

/// ML-DSA-44 hint malleation: a non-zero hint index beyond the final
/// cut (or a duplicated index inside a segment if the hint is full).
fn malleated_hint() -> Vec<u8> {
    let mut env = decode_envelope(&genuine()).unwrap();
    let sig = &mut env.signers[0].signature;
    // Hybrid signature: Ed25519 64 bytes, then ML-DSA-44 signature
    // whose last omega+k = 80+4 bytes are the hint encoding.
    let hint_start = sig.len() - 84;
    let final_cut = usize::from(sig[hint_start + 83]);
    if final_cut < 80 {
        sig[hint_start + final_cut] = 7; // non-zero beyond final cut
    } else {
        // Full hint: duplicate the first index of the last segment.
        let prev_cut = usize::from(sig[hint_start + 82]);
        sig[hint_start + prev_cut + 1] = sig[hint_start + prev_cut];
    }
    // Precondition: signer canonicality itself refuses this fixture.
    assert!(
        check_signer_canonical(env.scheme, &env.signers[0].key, &env.signers[0].signature).is_err(),
        "hint mutation must be non-canonical"
    );
    encode_envelope(&env).unwrap()
}

#[test]
fn malleated_copies_refused_everywhere_and_never_burn_replay() {
    let genuine = genuine();
    check_canonical_envelope(&genuine).expect("genuine is canonical");
    let genuine_key = replay_key(&genuine).expect("genuine replay key");

    for (name, malleated) in [
        ("ed25519 S+L", malleated_s_plus_l()),
        ("ml-dsa hint", malleated_hint()),
    ] {
        assert_ne!(malleated, genuine, "{name}: fixture must differ");
        // No canonical verdict, no binding report, no replay identity:
        // a malleated copy cannot mint a second replay slot.
        assert!(
            matches!(
                check_canonical_envelope(&malleated),
                Err(HardeningError::NonCanonical { .. })
            ),
            "{name}: canonical check must refuse"
        );
        assert!(
            check_envelope_binding(&malleated, &binding()).is_err(),
            "{name}: binding report must refuse"
        );
        assert!(
            replay_key(&malleated).is_err(),
            "{name}: replay key must refuse"
        );
        // Batch scan reports it malformed (not a unique entry, and not
        // silently dropped); the genuine duplicate is still flagged.
        let report =
            find_batch_replay_duplicates(&[genuine.clone(), malleated.clone(), genuine.clone()]);
        assert_eq!(report.malformed_indices, vec![1], "{name}");
        assert_eq!(report.duplicate_indices, vec![2], "{name}");
        assert_eq!(report.message_duplicate_indices, vec![2], "{name}");

        // Authorize refuses burn-free, before and after the genuine
        // envelope authorizes; exact replay of genuine also refuses.
        let mut replay = ReplayGuard::new(64);
        assert!(
            authorize(
                &malleated,
                &config(true, false),
                &HybridPolicy::default(),
                &mut replay
            )
            .is_err(),
            "{name}: malleated authorize must refuse"
        );
        assert!(replay.is_empty(), "{name}: refusal burned replay state");
        let ok = authorize(
            &genuine,
            &config(true, false),
            &HybridPolicy::default(),
            &mut replay,
        )
        .expect("genuine authorizes after malleated attempt");
        assert!(!ok.mainnet_admission_authorized());
        assert!(ok.research_only());
        assert_eq!(ok.binding().replay_digest, genuine_key);
        assert!(
            authorize(
                &malleated,
                &config(true, false),
                &HybridPolicy::default(),
                &mut replay
            )
            .is_err(),
            "{name}: malleated copy after genuine must not authorize again"
        );
        assert!(matches!(
            authorize(
                &genuine,
                &config(true, false),
                &HybridPolicy::default(),
                &mut replay
            ),
            Err(HardeningError::Auth(PqAuthError::Replay))
        ));
    }
}

#[test]
fn ed25519_small_order_member_encodings_rejected() {
    let env = decode_envelope(&genuine()).unwrap();
    let signer = &env.signers[0];
    check_signer_canonical(env.scheme, &signer.key, &signer.signature)
        .expect("genuine signer canonical");

    fn hex32(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }
    // All torsion encodings: y=0 (order 4) and y=1 (identity) and
    // y=p-1 (order 2), each in both sign-bit variants (the sign-bit
    // forms are also the x=0 negative-zero encodings), plus the four
    // order-8 encodings.
    let mut torsion: Vec<[u8; 32]> = vec![
        hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
        hex32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        hex32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    ];
    for first in [0x00u8, 0x01, 0xec] {
        for sign in [0x00u8, 0x80] {
            let mut enc = if first == 0xec {
                [0xffu8; 32]
            } else {
                [0u8; 32]
            };
            enc[0] = first;
            enc[31] = if first == 0xec { 0x7f } else { 0x00 } | sign;
            torsion.push(enc);
        }
    }
    assert_eq!(torsion.len(), 10);
    for enc in &torsion {
        // As public key A.
        let mut key = signer.key.clone();
        key[..32].copy_from_slice(enc);
        assert!(
            check_signer_canonical(env.scheme, &key, &signer.signature).is_err(),
            "small-order A {enc:02x?} must reject"
        );
        // As signature R.
        let mut sig = signer.signature.clone();
        sig[..32].copy_from_slice(enc);
        assert!(
            check_signer_canonical(env.scheme, &signer.key, &sig).is_err(),
            "small-order R {enc:02x?} must reject"
        );
    }
}

#[test]
fn header_downgrade_mutations_refused_burn_free() {
    let genuine = genuine();
    // Envelope framing: magic(4) || version(1) || scheme(1) || ...
    assert_eq!(genuine[4], 1, "version byte offset");
    assert_eq!(genuine[5], SCHEME.id(), "scheme byte offset");
    let mutations: Vec<(&str, Vec<u8>)> = [
        ("version 0 downgrade", 4usize, 0u8),
        ("scheme 0 classical-only downgrade", 5, 0),
        (
            "scheme hybrid44 -> pq-only ml-dsa44",
            5,
            PqScheme::MlDsa44.id(),
        ),
        (
            "scheme hybrid44 -> hybrid falcon provisional",
            5,
            PqScheme::HybridEd25519Falcon512Provisional.id(),
        ),
        ("scheme unknown id", 5, 0xff),
        ("version unknown", 4, 0xff),
    ]
    .into_iter()
    .map(|(name, offset, value)| {
        let mut bytes = genuine.clone();
        bytes[offset] = value;
        (name, bytes)
    })
    .collect();
    let mut replay = ReplayGuard::new(64);
    for (name, bytes) in &mutations {
        assert!(check_canonical_envelope(bytes).is_err(), "{name}");
        assert!(replay_key(bytes).is_err(), "{name}");
        assert!(
            authorize(
                bytes,
                &config(true, false),
                &HybridPolicy::default(),
                &mut replay
            )
            .is_err(),
            "{name}: authorize must refuse"
        );
    }
    assert!(replay.is_empty(), "downgrade refusals burned replay state");
    let ok = authorize(
        &genuine,
        &config(true, false),
        &HybridPolicy::default(),
        &mut replay,
    )
    .expect("genuine still authorizes");
    assert!(!ok.mainnet_admission_authorized());
}

#[test]
fn config_policy_disagreement_fails_closed_stricter_side_wins() {
    // PQ-only genuine envelope: relaxed policy alone is not enough
    // while the config still requires hybrid (and vice versa).
    // Both must explicitly relax.
    let pq_only = build_signed_envelope(
        PqScheme::MlDsa44,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        MSG,
        &[PqSignerMaterial::MlDsa44 { seed: [0x11; 32] }],
    )
    .unwrap();
    let pq_binding = ExpectedBinding {
        scheme: Some(PqScheme::MlDsa44),
        ..binding()
    };
    let relaxed_policy = HybridPolicy {
        require_hybrid: false,
        allow_falcon_provisional: false,
    };
    let mut replay = ReplayGuard::new(64);
    assert!(
        authorize_hardened(
            &pq_only,
            &config(true, false), // config: hybrid required
            &relaxed_policy,      // policy: PQ-only allowed
            &pq_binding,
            &[],
            &mut replay,
        )
        .is_err(),
        "policy relaxation must not override strict config"
    );
    assert!(replay.is_empty());
    let ok = authorize_hardened(
        &pq_only,
        &config(false, false),
        &relaxed_policy,
        &pq_binding,
        &[],
        &mut replay,
    )
    .expect("both sides explicitly relaxed");
    assert!(!ok.mainnet_admission_authorized());

    // Falcon provisional: policy opt-in alone is not enough while the
    // config has Falcon off.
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
    let falcon_binding = ExpectedBinding {
        scheme: Some(PqScheme::HybridEd25519Falcon512Provisional),
        ..binding()
    };
    let falcon_policy = HybridPolicy {
        require_hybrid: true,
        allow_falcon_provisional: true,
    };
    let mut replay = ReplayGuard::new(64);
    assert!(
        authorize_hardened(
            &falcon,
            &config(true, false), // config: Falcon off
            &falcon_policy,       // policy: Falcon opted in
            &falcon_binding,
            &[],
            &mut replay,
        )
        .is_err(),
        "policy Falcon opt-in must not override config Falcon-off"
    );
    assert!(replay.is_empty());

    // Domain disagreement: binding domain matches the envelope but the
    // config expects another domain (cross-domain transplant setup).
    let mut cfg = config(true, false);
    cfg.expected_domain = b"other-domain".to_vec();
    let mut replay = ReplayGuard::new(64);
    assert!(
        authorize(&genuine(), &cfg, &HybridPolicy::default(), &mut replay).is_err(),
        "config/binding domain disagreement must refuse"
    );
    assert!(replay.is_empty());
}

#[test]
fn admission_stays_false() {
    const { assert!(!MAINNET_ADMISSION_AUTHORIZED) }
}
