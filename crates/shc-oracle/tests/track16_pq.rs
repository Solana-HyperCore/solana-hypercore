#![allow(dead_code, clippy::too_many_arguments)]
//! PQ hardening -- ML-DSA / Falcon / hybrid binding,
//! downgrade, replay, and malleability.
//!
//! Research mode only. Every success asserted here must still carry
//! `mainnet_admission_authorized == false`: canonical Solana mainnet
//! admission remains Ed25519 `verify_strict` until protocol/SIMD
//! adoption, and nothing in this file proves otherwise.

use shc_oracle::pq_auth::{
    PqAuthError, PqResearchConfig, PqSignerMaterial, ReplayGuard, build_signed_envelope,
    falcon512_keygen,
};
use shc_oracle::pq_envelope::{PqScheme, decode_envelope, encode_envelope};
use shc_oracle::pq_hardening::{
    ExpectedBinding, HardeningError, HybridPolicy, MAINNET_ADMISSION_AUTHORIZED, MemberVerdict,
    authorize_hardened, check_envelope_binding, check_scheme_transition, check_signer_canonical,
    evaluate_hybrid_policy, find_batch_replay_duplicates, hybrid_policy_matrix,
    production_blockers,
};

const DOMAIN: &[u8] = b"solana-hypercore/pq-research/v1";
const MSG: &[u8] = b"tx message bytes";
const SLOT: u64 = 100;
const EXPIRY: u64 = 200;
const NOW: u64 = 150;

fn config(require_hybrid: bool, allow_falcon: bool) -> PqResearchConfig {
    PqResearchConfig {
        enabled: true,
        expected_domain: DOMAIN.to_vec(),
        allow_falcon_provisional: allow_falcon,
        require_hybrid,
    }
}

fn binding(scheme: PqScheme, batch_id: u64, message: &[u8]) -> ExpectedBinding {
    ExpectedBinding {
        domain: DOMAIN.to_vec(),
        current_slot: NOW,
        batch_id: Some(batch_id),
        scheme: Some(scheme),
        message_sha256: Some(shc_core::hash::sha256(message)),
    }
}

fn hybrid44(ed_seed: u8, pq_seed: u8, slot: u64, batch: u64, expiry: u64, msg: &[u8]) -> Vec<u8> {
    build_signed_envelope(
        PqScheme::HybridEd25519MlDsa44,
        DOMAIN,
        slot,
        batch,
        expiry,
        msg,
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [ed_seed; 32],
            pq_seed: [pq_seed; 32],
        }],
    )
    .expect("build hybrid ML-DSA-44 envelope")
}

fn genuine44() -> Vec<u8> {
    hybrid44(0x22, 0x11, SLOT, 7, EXPIRY, MSG)
}

fn authorize(
    bytes: &[u8],
    cfg: &PqResearchConfig,
    policy: &HybridPolicy,
    bind: &ExpectedBinding,
    replay: &mut ReplayGuard,
) -> Result<shc_oracle::pq_hardening::HardenedAuthorized, HardeningError> {
    authorize_hardened(bytes, cfg, policy, bind, &[], replay)
}

// Downgrade: exhaustive hybrid policy matrix

#[test]
fn policy_matrix_never_accepts_downgrade_or_partial_hybrid() {
    let policies = [
        HybridPolicy::default(),
        HybridPolicy {
            require_hybrid: false,
            allow_falcon_provisional: true,
        },
        HybridPolicy {
            require_hybrid: false,
            allow_falcon_provisional: false,
        },
        HybridPolicy {
            require_hybrid: true,
            allow_falcon_provisional: true,
        },
    ];
    // Exact accept counts: default = hybrid44+hybrid65 only;
    // relaxed+falcon = 3 hybrid (both Valid) + 3 PQ-only (PQ Valid,
    // classical Missing/NotEvaluated); relaxed no-falcon = 2+4;
    // hybrid+falcon = 3 hybrid.
    let expected_accepts = [2usize, 9, 6, 3];
    for (policy, &want) in policies.iter().zip(&expected_accepts) {
        let rows = hybrid_policy_matrix(policy);
        assert_eq!(rows.len(), 7 * 5 * 5);
        let mut accepts = 0;
        for row in &rows {
            assert!(!row.decision.mainnet_admission());
            if !row.decision.is_accept() {
                continue;
            }
            accepts += 1;
            let scheme = row.scheme.expect("classical-only must never accept");
            assert_eq!(row.pq, MemberVerdict::Valid, "PQ member must be Valid");
            if scheme.is_hybrid() {
                assert_eq!(
                    row.classical,
                    MemberVerdict::Valid,
                    "hybrid needs BOTH members Valid (no short-circuit)"
                );
            } else {
                assert!(!policy.require_hybrid);
                assert!(matches!(
                    row.classical,
                    MemberVerdict::Missing | MemberVerdict::NotEvaluated
                ));
            }
            if scheme.is_falcon_provisional() {
                assert!(policy.allow_falcon_provisional);
            }
        }
        assert_eq!(accepts, want, "policy {policy:?}");
    }

    // Regression: a *Malformed* classical member presented for
    // a PQ-only scheme is scheme confusion, not "no classical member".
    let relaxed = policies[1];
    for scheme in [
        PqScheme::MlDsa44,
        PqScheme::MlDsa65,
        PqScheme::Falcon512Provisional,
    ] {
        for classical in [
            MemberVerdict::Valid,
            MemberVerdict::Invalid,
            MemberVerdict::Malformed,
        ] {
            assert!(
                !evaluate_hybrid_policy(Some(scheme), classical, MemberVerdict::Valid, &relaxed)
                    .is_accept(),
                "{scheme:?} with classical {classical:?} must reject"
            );
        }
    }
    // Classical-only (scheme id 0 presentation) rejects under every policy.
    for policy in &policies {
        assert!(
            !evaluate_hybrid_policy(None, MemberVerdict::Valid, MemberVerdict::Valid, policy)
                .is_accept()
        );
    }
}

#[test]
fn scheme_transition_never_loses_member_category_or_standardization() {
    fn category(scheme: PqScheme) -> u8 {
        match scheme {
            PqScheme::Falcon512Provisional | PqScheme::HybridEd25519Falcon512Provisional => 1,
            PqScheme::MlDsa44 | PqScheme::HybridEd25519MlDsa44 => 2,
            PqScheme::MlDsa65 | PqScheme::HybridEd25519MlDsa65 => 3,
        }
    }
    for expected in PqScheme::ALL {
        assert!(check_scheme_transition(expected, expected).is_ok());
        for presented in PqScheme::ALL {
            let downgrade = (expected.is_hybrid() && !presented.is_hybrid())
                || category(presented) < category(expected)
                || (presented.is_falcon_provisional() && !expected.is_falcon_provisional());
            assert_eq!(
                check_scheme_transition(expected, presented).is_err(),
                downgrade,
                "{expected:?} -> {presented:?}"
            );
        }
    }
}

// Binding: incomplete binding refused; transplants refused burn-free

#[test]
fn authorize_hardened_refuses_incomplete_binding_without_burning_replay() {
    let bytes = genuine44();
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let mut replay = ReplayGuard::new(64);
    for clear in ["batch", "scheme", "message"] {
        let mut bind = binding(scheme, 7, MSG);
        match clear {
            "batch" => bind.batch_id = None,
            "scheme" => bind.scheme = None,
            _ => bind.message_sha256 = None,
        }
        assert!(
            matches!(
                authorize(
                    &bytes,
                    &config(true, false),
                    &HybridPolicy::default(),
                    &bind,
                    &mut replay
                ),
                Err(HardeningError::BindingMismatch { .. })
            ),
            "missing {clear} binding must refuse, not silently skip"
        );
    }
    assert!(replay.is_empty(), "refusals must not burn replay records");
    let ok = authorize(
        &bytes,
        &config(true, false),
        &HybridPolicy::default(),
        &binding(scheme, 7, MSG),
        &mut replay,
    )
    .expect("complete binding authorizes");
    assert!(!ok.mainnet_admission_authorized());
    assert!(ok.research_only());
}

#[test]
fn cross_domain_batch_scheme_message_slot_transplants_rejected() {
    let bytes = genuine44();
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let mut replay = ReplayGuard::new(64);
    let mut wrongs = Vec::new();
    let mut w = binding(scheme, 7, MSG);
    w.domain = b"other-domain".to_vec();
    wrongs.push(w);
    wrongs.push(binding(scheme, 8, MSG)); // cross-batch
    wrongs.push(binding(PqScheme::HybridEd25519MlDsa65, 7, MSG)); // cross-scheme
    wrongs.push(binding(PqScheme::MlDsa44, 7, MSG)); // downgrade scheme pin
    wrongs.push(binding(scheme, 7, b"different message")); // cross-message
    let mut w = binding(scheme, 7, MSG);
    w.current_slot = SLOT - 1;
    wrongs.push(w);
    let mut w = binding(scheme, 7, MSG);
    w.current_slot = EXPIRY + 1;
    wrongs.push(w);
    for wrong in &wrongs {
        assert!(
            authorize(
                &bytes,
                &config(true, false),
                &HybridPolicy::default(),
                wrong,
                &mut replay
            )
            .is_err(),
            "transplant binding {wrong:?} must reject"
        );
        assert!(check_envelope_binding(&bytes, wrong).is_err());
    }
    assert!(replay.is_empty());
    let report = check_envelope_binding(&bytes, &binding(scheme, 7, MSG)).unwrap();
    assert!(!report.mainnet_admission_authorized);
    assert_eq!(report.scheme, scheme);
}

// Replay: exact, and re-signed same message under fresh slot/batch

#[test]
fn resigned_same_message_is_replay_not_second_authorization() {
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let mut replay = ReplayGuard::new(64);
    authorize(
        &genuine44(),
        &config(true, false),
        &HybridPolicy::default(),
        &binding(scheme, 7, MSG),
        &mut replay,
    )
    .expect("first authorization");

    // Exact replay.
    assert!(matches!(
        authorize(
            &genuine44(),
            &config(true, false),
            &HybridPolicy::default(),
            &binding(scheme, 7, MSG),
            &mut replay
        ),
        Err(HardeningError::Auth(PqAuthError::Replay))
    ));

    // Re-signed: same keys/message/domain, fresh slot+batch+expiry.
    // Envelope bytes and digest differ; domain+message identity does not.
    let resigned = hybrid44(0x22, 0x11, 110, 8, 210, MSG);
    assert_ne!(resigned, genuine44());
    assert!(matches!(
        authorize(
            &resigned,
            &config(true, false),
            &HybridPolicy::default(),
            &binding(scheme, 8, MSG),
            &mut replay
        ),
        Err(HardeningError::Auth(PqAuthError::Replay))
    ));

    // A different message in that fresh batch is not a replay.
    let other = hybrid44(0x22, 0x11, 110, 8, 210, b"another tx message");
    authorize(
        &other,
        &config(true, false),
        &HybridPolicy::default(),
        &binding(scheme, 8, b"another tx message"),
        &mut replay,
    )
    .expect("different message authorizes");
}

#[test]
fn batch_report_flags_message_duplicates_not_only_exact_bytes() {
    let genuine = genuine44();
    let resigned = hybrid44(0x22, 0x11, 110, 8, 210, MSG);
    let other = hybrid44(0x22, 0x11, SLOT, 7, EXPIRY, b"another tx message");
    let report =
        find_batch_replay_duplicates(&[genuine.clone(), resigned, other, vec![1, 2, 3], genuine]);
    assert_eq!(report.duplicate_indices, vec![4]);
    assert_eq!(report.message_duplicate_indices, vec![1, 4]);
    assert_eq!(report.malformed_indices, vec![3]);
}

// Hybrid binding + malleability

#[test]
fn hybrid_member_swap_between_signers_never_authorizes() {
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let a = decode_envelope(&genuine44()).unwrap();
    let b = decode_envelope(&hybrid44(0x44, 0x33, SLOT, 7, EXPIRY, MSG)).unwrap();
    // Ed25519 member = key[..32]/sig[..64]; ML-DSA member = the rest.
    let swaps: Vec<(&str, Vec<u8>, Vec<u8>)> = {
        let (ak, asig) = (&a.signers[0].key, &a.signers[0].signature);
        let (bk, bsig) = (&b.signers[0].key, &b.signers[0].signature);
        let join = |x: &[u8], y: &[u8]| [x, y].concat();
        vec![
            ("ed sig from B", ak.clone(), join(&bsig[..64], &asig[64..])),
            ("pq sig from B", ak.clone(), join(&asig[..64], &bsig[64..])),
            ("ed key from B", join(&bk[..32], &ak[32..]), asig.clone()),
            ("pq key from B", join(&ak[..32], &bk[32..]), asig.clone()),
            ("whole signer B", bk.clone(), bsig.clone()),
        ]
    };
    for (name, key, signature) in swaps {
        let mut env = a.clone();
        env.signers[0].key = key;
        env.signers[0].signature = signature;
        let bytes = encode_envelope(&env).unwrap();
        let mut replay = ReplayGuard::new(64);
        // "whole signer B" is a genuine signature by an unbound key:
        // this compatibility path has no identity registry, so it is
        // excluded from the must-reject set and documented in the
        // report; member swaps must all reject (payload binds the
        // full joined key, signer set, scheme, domain, slot, batch).
        if name == "whole signer B" {
            continue;
        }
        assert!(
            authorize(
                &bytes,
                &config(true, false),
                &HybridPolicy::default(),
                &binding(scheme, 7, MSG),
                &mut replay
            )
            .is_err(),
            "member swap '{name}' must reject"
        );
        assert!(replay.is_empty(), "swap '{name}' burned replay state");
    }
}

#[test]
fn ed25519_member_malleability_rejected_at_canonical_layer() {
    let env = decode_envelope(&genuine44()).unwrap();
    let signer = &env.signers[0];
    check_signer_canonical(env.scheme, &signer.key, &signer.signature)
        .expect("genuine hybrid signer is canonical");

    // S + L: the classic second encoding of one Ed25519 signature.
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut sig = signer.signature.clone();
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(sig[32 + i]) + u16::from(L_LE[i]) + carry;
        sig[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0, "S+L must fit for this fixture");
    assert!(check_signer_canonical(env.scheme, &signer.key, &sig).is_err());

    // S == L exactly, identity A, identity R, and y == p encodings.
    let mut sig = signer.signature.clone();
    sig[32..64].copy_from_slice(&L_LE);
    assert!(check_signer_canonical(env.scheme, &signer.key, &sig).is_err());

    let mut key = signer.key.clone();
    key[..32].copy_from_slice(&[1u8; 32]);
    key[1..32].fill(0);
    assert!(check_signer_canonical(env.scheme, &key, &signer.signature).is_err());

    let mut sig = signer.signature.clone();
    sig[..32].copy_from_slice(&[1u8; 32]);
    sig[1..32].fill(0);
    assert!(check_signer_canonical(env.scheme, &signer.key, &sig).is_err());

    let mut key = signer.key.clone();
    key[..32].copy_from_slice(&[0xff; 32]); // y = 2^255-1 masked >= p
    assert!(check_signer_canonical(env.scheme, &key, &signer.signature).is_err());
}

// ML-DSA-65, PQ-only gate, Falcon provisional gate + canonicality

#[test]
fn mldsa65_hybrid_authorizes_and_pq_only_needs_relaxed_policy() {
    let hybrid65 = build_signed_envelope(
        PqScheme::HybridEd25519MlDsa65,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        MSG,
        &[PqSignerMaterial::HybridMlDsa65 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .unwrap();
    let env = decode_envelope(&hybrid65).unwrap();
    check_signer_canonical(env.scheme, &env.signers[0].key, &env.signers[0].signature)
        .expect("genuine hybrid ML-DSA-65 signer canonical");
    let mut replay = ReplayGuard::new(64);
    let ok = authorize(
        &hybrid65,
        &config(true, false),
        &HybridPolicy::default(),
        &binding(PqScheme::HybridEd25519MlDsa65, 7, MSG),
        &mut replay,
    )
    .expect("hybrid ML-DSA-65 authorizes (research only)");
    assert!(!ok.mainnet_admission_authorized());

    // PQ-only ML-DSA-44: default policy (require hybrid) refuses even
    // though the signature is genuine; relaxed policy+config accepts.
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
    let mut replay = ReplayGuard::new(64);
    assert!(matches!(
        authorize(
            &pq_only,
            &config(true, false),
            &HybridPolicy::default(),
            &binding(PqScheme::MlDsa44, 7, MSG),
            &mut replay
        ),
        Err(HardeningError::PolicyRejected { .. })
    ));
    assert!(replay.is_empty());
    let relaxed = HybridPolicy {
        require_hybrid: false,
        allow_falcon_provisional: false,
    };
    let ok = authorize(
        &pq_only,
        &config(false, false),
        &relaxed,
        &binding(PqScheme::MlDsa44, 7, MSG),
        &mut replay,
    )
    .expect("PQ-only under explicitly relaxed policy");
    assert!(!ok.mainnet_admission_authorized());
}

#[test]
fn falcon_provisional_gate_and_canonical_headers() {
    let (sign_key, public_key) = falcon512_keygen();
    let bytes = build_signed_envelope(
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
    let scheme = PqScheme::HybridEd25519Falcon512Provisional;
    let env = decode_envelope(&bytes).unwrap();
    let signer = &env.signers[0];
    // Pinned fn-dsa 0.4.0 encodings: pk header 0x09, sig header 0x39.
    assert_eq!(signer.key[32], 0x09);
    assert_eq!(signer.signature[64], 0x39);
    check_signer_canonical(scheme, &signer.key, &signer.signature)
        .expect("genuine hybrid Falcon signer canonical");

    // Parameter substitution / header malleability at canonical layer.
    for (name, key, sig) in [
        (
            "pk logn=10",
            {
                let mut k = signer.key.clone();
                k[32] = 0x0a;
                k
            },
            signer.signature.clone(),
        ),
        (
            "pk logn=8",
            {
                let mut k = signer.key.clone();
                k[32] = 0x08;
                k
            },
            signer.signature.clone(),
        ),
        ("sig header 0x3a", signer.key.clone(), {
            let mut s = signer.signature.clone();
            s[64] = 0x3a;
            s
        }),
        (
            "pk coeff == q",
            {
                // First coefficient := 12289 in 14-bit LE packing.
                let mut k = signer.key.clone();
                let mut x = 0u64;
                for i in 0..7 {
                    x |= u64::from(k[33 + i]) << (8 * i);
                }
                x = (x & !0x3fff) | 12_289;
                for i in 0..7 {
                    k[33 + i] = (x >> (8 * i)) as u8;
                }
                k
            },
            signer.signature.clone(),
        ),
    ] {
        assert!(
            check_signer_canonical(scheme, &key, &sig).is_err(),
            "Falcon canonical mutation '{name}' must reject"
        );
    }

    // Provisional gate: default policy refuses, explicit opt-in accepts.
    let mut replay = ReplayGuard::new(64);
    assert!(matches!(
        authorize(
            &bytes,
            &config(true, true),
            &HybridPolicy::default(),
            &binding(scheme, 7, MSG),
            &mut replay
        ),
        Err(HardeningError::PolicyRejected { .. })
    ));
    assert!(replay.is_empty());
    let opted_in = HybridPolicy {
        require_hybrid: true,
        allow_falcon_provisional: true,
    };
    let ok = authorize(
        &bytes,
        &config(true, true),
        &opted_in,
        &binding(scheme, 7, MSG),
        &mut replay,
    )
    .expect("hybrid Falcon with explicit provisional opt-in");
    assert!(!ok.mainnet_admission_authorized());
}

#[test]
fn admission_stays_false_and_blockers_remain() {
    const { assert!(!MAINNET_ADMISSION_AUTHORIZED) }
    assert!(
        !production_blockers().is_empty(),
        "blockers must remain until independently cleared"
    );
    for policy in [
        HybridPolicy::default(),
        HybridPolicy {
            require_hybrid: false,
            allow_falcon_provisional: true,
        },
    ] {
        for row in hybrid_policy_matrix(&policy) {
            assert!(!row.decision.mainnet_admission());
        }
    }
}
