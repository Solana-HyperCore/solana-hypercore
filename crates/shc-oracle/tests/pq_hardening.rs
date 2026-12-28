#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Tests for the PQ production-hardening layer (`pq_hardening`).
//!
//! Research mode only: canonical Solana mainnet admission remains Ed25519
//! until protocol/SIMD adoption; nothing here authorizes a mainnet
//! transaction, and a hybrid envelope is not "quantum-safe" as a whole.
//! KAT status is partial (one ACVP-derived partial vector + self-generated
//! regression + constructed negatives); these tests pin that the partial
//! label cannot be upgraded by relabelling, and that a fabricated
//! "authoritative" bundle without a reviewed pinned digest is never
//! claimed as a full KAT pass.
//!
//! Integration note: requires `pub mod pq_hardening;` in
//! `crates/shc-oracle/src/lib.rs` (coordinator integrates).

use shc_oracle::pq_auth::{
    PqAuthError, PqResearchConfig, PqSignerMaterial, ReplayGuard, build_signed_envelope,
    falcon512_keygen,
};
use shc_oracle::pq_envelope::{PqScheme, decode_envelope};
use shc_oracle::pq_hardening::{
    ExpectedBinding, HardeningError, HybridPolicy, KatBundle, KatClaimLevel, KatProvenance,
    KatVector, KatVectorKind, KeyEvent, KeyMetadata, KeyState, KeyStorageClass,
    MAINNET_ADMISSION_AUTHORIZED, MeasurementSample, MemberVerdict, SecretHandling,
    account_measurement, assess_kat_claim, authorize_hardened, check_canonical_envelope,
    check_envelope_binding, check_scheme_transition, check_secret_handling, check_signer_canonical,
    current_kat_status, decode_kat_bundle, embedded_partial_kat_bundle, encode_kat_bundle,
    evaluate_hybrid_policy, find_batch_replay_duplicates, hybrid_policy_matrix, kat_bundle_digest,
    production_blockers, project_bandwidth, replay_key, summarize_measurements,
    validate_kat_bundle, workers_needed_for_target,
};
use shc_oracle::pq_kat::constructed_negative_signatures;

const DOMAIN: &[u8] = b"solana-hypercore/pq-research/v1";
const SLOT: u64 = 100;
const EXPIRY: u64 = 200;
const NOW: u64 = 150;

fn config() -> PqResearchConfig {
    PqResearchConfig {
        enabled: true,
        expected_domain: DOMAIN.to_vec(),
        allow_falcon_provisional: true,
        require_hybrid: true,
    }
}

fn hybrid44_bytes() -> Vec<u8> {
    build_signed_envelope(
        PqScheme::HybridEd25519MlDsa44,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        b"tx message bytes",
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .expect("build hybrid envelope")
}

fn binding() -> ExpectedBinding {
    ExpectedBinding {
        domain: DOMAIN.to_vec(),
        current_slot: NOW,
        batch_id: Some(7),
        scheme: Some(PqScheme::HybridEd25519MlDsa44),
        message_sha256: Some(shc_core::hash::sha256(b"tx message bytes")),
    }
}

// KAT bundle: format, provenance, anti-faking

#[test]
fn embedded_bundle_is_partial_and_round_trips_canonically() {
    let bundle = embedded_partial_kat_bundle();
    validate_kat_bundle(&bundle).expect("embedded bundle validates");
    let encoded = encode_kat_bundle(&bundle).expect("encode");
    let decoded = decode_kat_bundle(&encoded).expect("decode");
    assert_eq!(decoded, bundle);
    assert_eq!(encode_kat_bundle(&decoded).unwrap(), encoded);

    let status = current_kat_status();
    assert_eq!(status.claim.level, KatClaimLevel::Partial);
    assert!(!status.full_acvp_or_wycheproof_embedded);
    assert!(!status.claim.mainnet_admission_authorized);
    assert_eq!(status.claim.partial_count, 1);
    assert_eq!(status.claim.authoritative_full_count, 0);
    // Even pinning the embedded bundle's own digest cannot upgrade a
    // partial set to a full KAT claim.
    let digest = kat_bundle_digest(&bundle).expect("digest");
    assert_eq!(
        assess_kat_claim(&bundle, Some(&digest)).level,
        KatClaimLevel::Partial
    );
}

#[test]
fn kat_bundle_rejects_tamper_truncation_trailing_and_downgrade() {
    let encoded = encode_kat_bundle(&embedded_partial_kat_bundle()).unwrap();
    // Every strict prefix must fail, never panic.
    for len in 0..encoded.len() {
        assert!(decode_kat_bundle(&encoded[..len]).is_err(), "prefix {len}");
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(decode_kat_bundle(&trailing).is_err());
    let mut tampered = encoded.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 1;
    assert_eq!(
        decode_kat_bundle(&tampered),
        Err(HardeningError::BundleDigestMismatch)
    );
    // Version 0 downgrade (with a recomputed trailer, so only the version
    // rule can catch it).
    let mut downgrade = encoded[..encoded.len() - 32].to_vec();
    downgrade[4] = 0;
    let digest = shc_core::hash::sha256(&downgrade);
    downgrade.extend_from_slice(&digest);
    assert!(matches!(
        decode_kat_bundle(&downgrade),
        Err(HardeningError::BadTag { value: 0, .. })
    ));
    // Oversized input refused before parsing.
    assert!(matches!(
        decode_kat_bundle(&vec![0u8; 17 * 1024 * 1024]),
        Err(HardeningError::Oversized { .. })
    ));
}

fn vector(id: &str, provenance: KatProvenance) -> KatVector {
    KatVector {
        id: id.to_string(),
        scheme: PqScheme::MlDsa44,
        kind: KatVectorKind::KeyGen,
        provenance,
        source_uri: "local:test".to_string(),
        source_ref: "test".to_string(),
        seed: Some(vec![0x11; 32]),
        seed_is_public_test_vector: true,
        message: None,
        context: None,
        public_key: None,
        signature: None,
        expected_pk_prefix: None,
        expected_pk_sha256: None,
        expected_sig_sha256: None,
        expected_verify: None,
    }
}

#[test]
fn relabelling_self_generated_as_acvp_full_is_rejected() {
    // Plain relabel: local source cannot support AcvpFull.
    let bundle = KatBundle {
        vectors: vec![vector("a", KatProvenance::AcvpFull)],
    };
    assert!(matches!(
        validate_kat_bundle(&bundle),
        Err(HardeningError::ProvenanceNotSupported { .. })
    ));

    // Borrowed authority: authoritative URI + pinned-looking commit, but
    // only a prefix/digest instead of the full expected public key.
    let mut v = vector("a", KatProvenance::AcvpFull);
    v.source_uri =
        "https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json"
            .to_string();
    v.source_ref = "65370b8".repeat(5) + "65370"; // 40 hex chars
    assert_eq!(v.source_ref.len(), 40);
    v.expected_pk_prefix = Some(vec![0u8; 64]);
    v.expected_pk_sha256 = Some([0u8; 32]);
    let bundle = KatBundle { vectors: vec![v] };
    assert!(
        validate_kat_bundle(&bundle).is_err(),
        "prefix+digest must never support AcvpFull"
    );

    // Unpinned ref (branch name) cannot support AcvpFull either.
    let mut v = vector("a", KatProvenance::AcvpFull);
    v.source_uri = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/x.json".into();
    v.source_ref = "master".into();
    v.public_key = Some(vec![1u8; 1312]);
    assert!(validate_kat_bundle(&KatBundle { vectors: vec![v] }).is_err());

    // Self-generated vector citing an authoritative URI: borrowed authority.
    let mut v = vector("a", KatProvenance::SelfGeneratedRegression);
    v.kind = KatVectorKind::SeededRegression;
    v.source_uri = "https://github.com/usnistgov/ACVP-Server/".into();
    assert!(validate_kat_bundle(&KatBundle { vectors: vec![v] }).is_err());

    // Secret seed without the public-test-vector label.
    let mut v = vector("a", KatProvenance::SelfGeneratedRegression);
    v.kind = KatVectorKind::SeededRegression;
    v.seed_is_public_test_vector = false;
    assert!(validate_kat_bundle(&KatBundle { vectors: vec![v] }).is_err());

    // Hybrid scheme and duplicate/unordered ids are refused.
    let mut v = vector("a", KatProvenance::SelfGeneratedRegression);
    v.kind = KatVectorKind::SeededRegression;
    v.scheme = PqScheme::HybridEd25519MlDsa44;
    assert!(validate_kat_bundle(&KatBundle { vectors: vec![v] }).is_err());
    let dup = KatBundle {
        vectors: vec![
            vector("a", KatProvenance::AcvpPartial),
            vector("a", KatProvenance::AcvpPartial),
        ],
    };
    assert!(validate_kat_bundle(&dup).is_err());
}

#[test]
fn fabricated_authoritative_bundle_needs_reviewed_pin_for_full_claim() {
    // Structurally complete ACVP-style set (fabricated bytes): validation
    // passes, but without a reviewed pinned digest the claim is capped.
    let uri = "https://github.com/usnistgov/ACVP-Server/blob/x/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json";
    let commit = "a".repeat(40);
    let mut keygen = vector("a-keygen", KatProvenance::AcvpFull);
    keygen.source_uri = uri.into();
    keygen.source_ref = commit.clone();
    keygen.public_key = Some(vec![1u8; 1312]);
    let mut siggen = vector("b-siggen", KatProvenance::AcvpFull);
    siggen.kind = KatVectorKind::SigGenDeterministic;
    siggen.source_uri = uri.into();
    siggen.source_ref = commit.clone();
    siggen.message = Some(b"m".to_vec());
    siggen.context = Some(Vec::new());
    siggen.signature = Some(vec![2u8; 2420]);
    let mut sigver = vector("c-sigver", KatProvenance::AcvpFull);
    sigver.kind = KatVectorKind::SigVerPositive;
    sigver.source_uri = uri.into();
    sigver.source_ref = commit;
    sigver.seed = None;
    sigver.seed_is_public_test_vector = false;
    sigver.message = Some(b"m".to_vec());
    sigver.public_key = Some(vec![1u8; 1312]);
    sigver.signature = Some(vec![2u8; 2420]);
    sigver.expected_verify = Some(true);
    // Full coverage requires a negative SigVer vector too.
    let mut sigver_neg = sigver.clone();
    sigver_neg.id = "d-sigver-negative".into();
    sigver_neg.kind = KatVectorKind::SigVerNegative;
    sigver_neg.expected_verify = Some(false);
    let bundle = KatBundle {
        vectors: vec![keygen, siggen, sigver, sigver_neg],
    };
    validate_kat_bundle(&bundle).expect("structurally complete");
    assert_eq!(
        assess_kat_claim(&bundle, None).level,
        KatClaimLevel::AuthoritativeClaimUnpinned,
        "fabricated bytes + plausible URI must not claim a full KAT pass"
    );
    assert_eq!(
        assess_kat_claim(&bundle, Some(&[0u8; 32])).level,
        KatClaimLevel::AuthoritativeClaimUnpinned,
        "wrong pin must not claim a full KAT pass"
    );
    let digest = kat_bundle_digest(&bundle).unwrap();
    assert_eq!(
        assess_kat_claim(&bundle, Some(&digest)).level,
        KatClaimLevel::FullAuthoritativePinned
    );
}

// Hybrid policy matrix + downgrade

#[test]
fn hybrid_policy_matrix_both_required_and_downgrade_rejected() {
    let policy = HybridPolicy::default(); // require hybrid, Falcon off
    let rows = hybrid_policy_matrix(&policy);
    assert_eq!(rows.len(), 7 * 5 * 5);
    for row in &rows {
        let accept = row.decision.is_accept();
        match row.scheme {
            None => assert!(!accept, "classical-only must always reject: {row:?}"),
            Some(scheme) if scheme.is_falcon_provisional() => {
                assert!(!accept, "Falcon without opt-in must reject: {row:?}")
            }
            Some(scheme) if scheme.is_hybrid() => {
                let both_valid =
                    row.classical == MemberVerdict::Valid && row.pq == MemberVerdict::Valid;
                assert_eq!(accept, both_valid, "hybrid both-required: {row:?}");
            }
            Some(_) => assert!(!accept, "PQ-only under require_hybrid: {row:?}"),
        }
        if row.decision.is_accept() {
            assert!(!row.decision.mainnet_admission_authorized());
            assert!(!row.decision.mainnet_admission());
        }
    }

    // Relaxed research policy: PQ-only accepts only on PQ Valid with no
    // classical member presented; hybrid still needs both.
    let relaxed = HybridPolicy {
        require_hybrid: false,
        allow_falcon_provisional: true,
    };
    assert!(
        evaluate_hybrid_policy(
            Some(PqScheme::MlDsa44),
            MemberVerdict::Missing,
            MemberVerdict::Valid,
            &relaxed
        )
        .is_accept()
    );
    assert!(
        !evaluate_hybrid_policy(
            Some(PqScheme::MlDsa44),
            MemberVerdict::Valid,
            MemberVerdict::Valid,
            &relaxed
        )
        .is_accept()
    );
    // NotEvaluated (short-circuit) never accepts for hybrid.
    assert!(
        !evaluate_hybrid_policy(
            Some(PqScheme::HybridEd25519MlDsa44),
            MemberVerdict::Valid,
            MemberVerdict::NotEvaluated,
            &relaxed
        )
        .is_accept()
    );
    assert!(
        !evaluate_hybrid_policy(None, MemberVerdict::Valid, MemberVerdict::Valid, &relaxed)
            .is_accept()
    );
}

#[test]
fn scheme_transition_downgrades_rejected() {
    use PqScheme::*;
    assert!(check_scheme_transition(HybridEd25519MlDsa44, MlDsa44).is_err());
    assert!(check_scheme_transition(HybridEd25519MlDsa65, HybridEd25519MlDsa44).is_err());
    assert!(check_scheme_transition(MlDsa65, MlDsa44).is_err());
    assert!(check_scheme_transition(MlDsa44, Falcon512Provisional).is_err());
    assert!(
        check_scheme_transition(HybridEd25519MlDsa44, HybridEd25519Falcon512Provisional).is_err()
    );
    assert!(check_scheme_transition(MlDsa44, MlDsa44).is_ok());
    assert!(check_scheme_transition(MlDsa44, HybridEd25519MlDsa44).is_ok());
    assert!(check_scheme_transition(MlDsa44, MlDsa65).is_ok());
}

// Binding, replay, canonical/malleability, hardened authorize

#[test]
fn hardened_authorize_accepts_genuine_and_rejects_replay_and_tamper() {
    let bytes = hybrid44_bytes();
    let mut replay = ReplayGuard::new(64);
    let ok = authorize_hardened(
        &bytes,
        &config(),
        &HybridPolicy::default(),
        &binding(),
        &[],
        &mut replay,
    )
    .expect("genuine hybrid envelope");
    assert!(!ok.mainnet_admission_authorized());
    assert!(!ok.authorized().mainnet_admission_authorized());
    assert!(ok.authorized().research_only());

    // Exact replay.
    assert!(matches!(
        authorize_hardened(
            &bytes,
            &config(),
            &HybridPolicy::default(),
            &binding(),
            &[],
            &mut replay
        ),
        Err(HardeningError::Auth(PqAuthError::Replay))
    ));

    // Tamper either hybrid member: Ed25519 member is at the start of the
    // signature field, PQ member at the end of the envelope.
    let env = decode_envelope(&bytes).unwrap();
    let sig_len = env.signers[0].signature.len();
    for from_end in [sig_len - 1, 0] {
        let mut tampered = bytes.clone();
        let pos = tampered.len() - 1 - from_end;
        tampered[pos] ^= 1;
        let mut replay = ReplayGuard::new(64);
        assert!(
            authorize_hardened(
                &tampered,
                &config(),
                &HybridPolicy::default(),
                &binding(),
                &[],
                &mut replay
            )
            .is_err(),
            "tampered member at from_end={from_end} must reject"
        );
    }

    // Default-off config still refuses everything.
    let mut replay = ReplayGuard::new(64);
    assert!(matches!(
        authorize_hardened(
            &bytes,
            &PqResearchConfig::default(),
            &HybridPolicy::default(),
            &binding(),
            &[],
            &mut replay
        ),
        Err(HardeningError::Auth(PqAuthError::ResearchModeDisabled))
    ));
}

#[test]
fn binding_rejects_cross_domain_slot_batch_scheme_message() {
    let bytes = hybrid44_bytes();
    check_envelope_binding(&bytes, &binding()).expect("exact binding");

    let mut wrong = binding();
    wrong.domain = b"other-domain".to_vec();
    assert!(matches!(
        check_envelope_binding(&bytes, &wrong),
        Err(HardeningError::BindingMismatch { what: "domain" })
    ));
    let mut wrong = binding();
    wrong.current_slot = SLOT - 1;
    assert!(check_envelope_binding(&bytes, &wrong).is_err());
    let mut wrong = binding();
    wrong.current_slot = EXPIRY + 1;
    assert!(check_envelope_binding(&bytes, &wrong).is_err());
    let mut wrong = binding();
    wrong.batch_id = Some(8);
    assert!(check_envelope_binding(&bytes, &wrong).is_err());
    let mut wrong = binding();
    wrong.scheme = Some(PqScheme::HybridEd25519MlDsa65);
    assert!(check_envelope_binding(&bytes, &wrong).is_err());
    let mut wrong = binding();
    wrong.message_sha256 = Some(shc_core::hash::sha256(b"different message"));
    assert!(check_envelope_binding(&bytes, &wrong).is_err());
}

#[test]
fn canonical_and_malleability_rejections() {
    let bytes = hybrid44_bytes();
    check_canonical_envelope(&bytes).expect("genuine is canonical");
    assert_eq!(replay_key(&bytes).unwrap(), replay_key(&bytes).unwrap());

    // Trailing byte, every truncation prefix, downgrade version/scheme ids.
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(check_canonical_envelope(&trailing).is_err());
    for len in 0..bytes.len() {
        assert!(
            check_canonical_envelope(&bytes[..len]).is_err(),
            "prefix {len}"
        );
    }
    let mut downgrade_version = bytes.clone();
    downgrade_version[4] = 0;
    assert!(check_canonical_envelope(&downgrade_version).is_err());
    let mut downgrade_scheme = bytes.clone();
    downgrade_scheme[5] = 0;
    assert!(check_canonical_envelope(&downgrade_scheme).is_err());

    // Batch replay duplicates + malformed entries are named by index.
    let report = find_batch_replay_duplicates(&[bytes.clone(), vec![1, 2, 3], bytes.clone()]);
    assert_eq!(report.duplicate_indices, vec![2]);
    assert_eq!(report.malformed_indices, vec![1]);

    // Signer canonicality: exact sizes, degenerate, ML-DSA hint rules.
    let env = decode_envelope(&bytes).unwrap();
    let signer = &env.signers[0];
    check_signer_canonical(env.scheme, &signer.key, &signer.signature).expect("genuine signer");
    assert!(check_signer_canonical(env.scheme, &signer.key, &signer.signature[..100]).is_err());
    let mut padded = signer.signature.clone();
    padded.push(0);
    assert!(check_signer_canonical(env.scheme, &signer.key, &padded).is_err());
    assert!(
        check_signer_canonical(env.scheme, &vec![0u8; signer.key.len()], &signer.signature)
            .is_err()
    );

    // Constructed negative hint encodings (repeated index, non-monotonic
    // cuts, non-zero trailing) are rejected at this layer too.
    let negatives = constructed_negative_signatures();
    assert_eq!(negatives.len(), 3);
    for (pk, sig, _msg, _ctx) in &negatives {
        assert!(
            check_signer_canonical(PqScheme::MlDsa44, pk, sig).is_err(),
            "malleable hint encoding must reject"
        );
    }
}

#[test]
fn revoked_signer_and_falcon_gate() {
    let bytes = hybrid44_bytes();
    let env = decode_envelope(&bytes).unwrap();
    let fingerprint =
        KeyMetadata::fingerprint_of(env.scheme, &env.signers[0].key).expect("fingerprint");
    let mut replay = ReplayGuard::new(64);
    assert!(matches!(
        authorize_hardened(
            &bytes,
            &config(),
            &HybridPolicy::default(),
            &binding(),
            &[fingerprint],
            &mut replay
        ),
        Err(HardeningError::SignerRevoked { index: 0 })
    ));

    // Hybrid Falcon envelope under default policy (Falcon not opted in).
    let (sign_key, public_key) = falcon512_keygen();
    let falcon_bytes = build_signed_envelope(
        PqScheme::HybridEd25519Falcon512Provisional,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        b"tx message bytes",
        &[PqSignerMaterial::HybridFalcon512Provisional {
            ed25519_seed: [0x22; 32],
            sign_key,
            public_key,
        }],
    )
    .expect("build hybrid falcon envelope");
    let mut falcon_binding = binding();
    falcon_binding.scheme = Some(PqScheme::HybridEd25519Falcon512Provisional);
    let mut replay = ReplayGuard::new(64);
    assert!(matches!(
        authorize_hardened(
            &falcon_bytes,
            &config(),
            &HybridPolicy::default(),
            &falcon_binding,
            &[],
            &mut replay
        ),
        Err(HardeningError::PolicyRejected { .. })
    ));
    let opted_in = HybridPolicy {
        require_hybrid: true,
        allow_falcon_provisional: true,
    };
    let mut replay = ReplayGuard::new(64);
    assert!(
        authorize_hardened(
            &falcon_bytes,
            &config(),
            &opted_in,
            &falcon_binding,
            &[],
            &mut replay
        )
        .is_ok()
    );
}

// Key lifecycle

fn key(state: KeyState) -> KeyMetadata {
    KeyMetadata {
        fingerprint: [7u8; 32],
        scheme: PqScheme::HybridEd25519MlDsa44,
        state,
        storage: KeyStorageClass::Kms,
        created_slot: 10,
        expires_slot: Some(1_000),
        successor_fingerprint: None,
        research_only: false,
    }
}

#[test]
fn key_lifecycle_transitions_and_terminal_states() {
    let mut k = key(KeyState::Generated);
    assert!(!k.can_sign(100) && !k.can_verify_new(100));
    assert_eq!(
        k.transition(KeyEvent::Store, false).unwrap(),
        KeyState::Stored
    );
    assert_eq!(
        k.transition(KeyEvent::Activate, false).unwrap(),
        KeyState::Active
    );
    assert!(k.can_sign(100) && k.can_verify_new(100));
    assert!(!k.can_sign(1_000), "expired at expiry slot");
    // Rotation needs a successor, then verify-only.
    assert!(k.transition(KeyEvent::BeginRotation, false).is_err());
    k.successor_fingerprint = Some([9u8; 32]);
    assert_eq!(
        k.transition(KeyEvent::BeginRotation, false).unwrap(),
        KeyState::RotatingVerifyOnly
    );
    assert!(!k.can_sign(100) && k.can_verify_new(100));
    // Revoke from rotating, destroy only with zeroization attestation.
    assert_eq!(
        k.transition(KeyEvent::Revoke, false).unwrap(),
        KeyState::Revoked
    );
    assert!(!k.can_verify_new(100));
    assert!(k.transition(KeyEvent::Destroy, false).is_err());
    assert_eq!(
        k.transition(KeyEvent::Destroy, true).unwrap(),
        KeyState::Destroyed
    );
    for event in [
        KeyEvent::Store,
        KeyEvent::Activate,
        KeyEvent::Resume,
        KeyEvent::Revoke,
        KeyEvent::Destroy,
    ] {
        assert!(k.transition(event, true).is_err(), "destroyed is terminal");
    }

    // Suspend/resume and expire paths.
    let mut k = key(KeyState::Active);
    assert_eq!(
        k.transition(KeyEvent::Suspend, false).unwrap(),
        KeyState::Suspended
    );
    assert!(!k.can_sign(100) && !k.can_verify_new(100));
    assert_eq!(
        k.transition(KeyEvent::Resume, false).unwrap(),
        KeyState::Active
    );
    assert_eq!(
        k.transition(KeyEvent::Expire, false).unwrap(),
        KeyState::Expired
    );
    assert!(!k.can_sign(100) && k.can_verify_new(100));

    // Illegal jumps.
    let mut k = key(KeyState::Generated);
    assert!(k.transition(KeyEvent::Activate, false).is_err());
    // Generated/Stored have a Destroy path (attested).
    assert!(k.transition(KeyEvent::Destroy, false).is_err());
    assert_eq!(
        k.transition(KeyEvent::Destroy, true).unwrap(),
        KeyState::Destroyed
    );
}

#[test]
fn key_metadata_and_secret_handling_rules() {
    // Unknown storage / unlabelled test storage cannot activate.
    let mut k = key(KeyState::Stored);
    k.storage = KeyStorageClass::Unknown;
    assert!(k.transition(KeyEvent::Activate, false).is_err());
    let mut k = key(KeyState::Stored);
    k.storage = KeyStorageClass::MemoryOnlyTest;
    assert!(k.transition(KeyEvent::Activate, false).is_err());
    k.research_only = true;
    assert!(k.transition(KeyEvent::Activate, false).is_ok());

    let mut k = key(KeyState::Active);
    k.fingerprint = [0u8; 32];
    assert!(k.validate().is_err());
    let mut k = key(KeyState::Active);
    k.successor_fingerprint = Some(k.fingerprint);
    assert!(k.validate().is_err());

    let good = SecretHandling {
        zeroize_on_drop: true,
        generation_from_os_randomness_or_hsm: true,
        ..SecretHandling::default()
    };
    assert!(check_secret_handling(&good).is_empty());
    let bad = SecretHandling {
        secret_in_code: true,
        secret_in_logs_or_debug: true,
        deterministic_test_seed_in_production: true,
        ..SecretHandling::default()
    };
    let violations = check_secret_handling(&bad);
    assert_eq!(violations.len(), 5); // + no zeroize, + generation source
}

// Measured accounting: exact rates, variance, projections

fn sample(tx: u64, elapsed_ns: u64) -> MeasurementSample {
    MeasurementSample {
        scheme: PqScheme::HybridEd25519MlDsa44,
        tx_count: tx,
        envelope_bytes: 3_931,
        elapsed_ns,
        workers: 4,
    }
}

#[test]
fn accounting_exact_rates_and_bandwidth() {
    // 400 tx in 0.2 s = exactly 2,000 tx/s; 3,931 B envelopes.
    let accounting = account_measurement(&sample(400, 200_000_000)).unwrap();
    assert_eq!(accounting.tx_per_sec_numerator, 2_000);
    assert_eq!(accounting.tx_per_sec_denominator, 1);
    assert_eq!(accounting.tx_per_sec_f64, 2_000.0);
    assert_eq!(accounting.per_worker_tx_per_sec_f64, 500.0);
    assert_eq!(accounting.ns_per_tx_f64, 500_000.0);
    // 3931 * 2000 * 8 / 1e6 = 62.896 Mbit/s.
    assert!((accounting.mbit_per_sec_f64 - 62.896).abs() < 1e-9);
    assert!(accounting.is_measurement_accounting);
    assert!(!accounting.mainnet_admission_authorized);

    // Non-terminating rate stays exact as a reduced fraction: 1 tx / 3 ns.
    let accounting = account_measurement(&sample(1, 3)).unwrap();
    assert_eq!(accounting.tx_per_sec_numerator, 1_000_000_000);
    assert_eq!(accounting.tx_per_sec_denominator, 3);

    // Bounds: zero/invalid inputs refuse, never divide by zero or panic.
    assert!(account_measurement(&sample(0, 1)).is_err());
    assert!(account_measurement(&sample(1, 0)).is_err());
    let mut bad = sample(1, 1);
    bad.workers = 0;
    assert!(account_measurement(&bad).is_err());
    bad.workers = 100_000;
    assert!(account_measurement(&bad).is_err());
}

#[test]
fn accounting_variance_and_projections() {
    // Rates: 1000, 2000, 3000 tx/s -> mean/median 2000, population
    // variance 2_000_000/3, sample variance 1_000_000.
    let samples = [
        sample(100, 100_000_000),
        sample(200, 100_000_000),
        sample(300, 100_000_000),
    ];
    let summary = summarize_measurements(&samples).unwrap();
    assert_eq!(summary.runs, 3);
    assert_eq!(summary.total_tx, 600);
    assert_eq!(summary.min_tx_per_sec_f64, 1_000.0);
    assert_eq!(summary.median_tx_per_sec_f64, 2_000.0);
    assert_eq!(summary.mean_tx_per_sec_f64, 2_000.0);
    assert_eq!(summary.max_tx_per_sec_f64, 3_000.0);
    assert!((summary.variance_population_f64 - 2_000_000.0 / 3.0).abs() < 1e-6);
    assert!((summary.variance_sample_f64.unwrap() - 1_000_000.0).abs() < 1e-6);
    assert!(summary.coefficient_of_variation_f64 > 0.4);
    assert!(!summary.mainnet_admission_authorized);

    // Single run: sample variance undefined, population variance zero.
    let summary = summarize_measurements(&samples[..1]).unwrap();
    assert_eq!(summary.variance_sample_f64, None);
    assert_eq!(summary.variance_population_f64, 0.0);
    // Mixed schemes / empty refuse.
    assert!(summarize_measurements(&[]).is_err());
    let mut mixed = samples;
    mixed[1].scheme = PqScheme::MlDsa44;
    assert!(summarize_measurements(&mixed).is_err());

    // Projection is exact integer arithmetic and labelled a model:
    // 3,931 B at 100,000 TPS = 393,100,000 B/s = 3,144.8 Mbit/s.
    let projection = project_bandwidth(3_931, 100_000).unwrap();
    assert_eq!(projection.bytes_per_sec_exact, 393_100_000);
    assert_eq!(projection.bits_per_sec_exact, 3_144_800_000);
    assert!((projection.mbit_per_sec_f64 - 3_144.8).abs() < 1e-9);
    assert!(projection.is_model_projection);
    assert!(project_bandwidth(0, 100_000).is_err());

    // Workers needed at exactly 500 tx/s/worker for 100K TPS = 200;
    // at 1/3 tx/s... use fraction 1000/3 tx/s: ceil(100000*3/1000)=300.
    assert_eq!(workers_needed_for_target(100_000, 500, 1).unwrap(), 200);
    assert_eq!(workers_needed_for_target(100_000, 1_000, 3).unwrap(), 300);
    assert!(workers_needed_for_target(100_000, 0, 1).is_err());
}

#[test]
fn blockers_name_library_audit_and_simd_and_mainnet_stays_false() {
    const { assert!(!MAINNET_ADMISSION_AUTHORIZED) }
    let blockers = production_blockers();
    let ids: Vec<&str> = blockers.iter().map(|b| b.id).collect();
    for required in [
        "ml-dsa-library-audit",
        "fn-dsa-provisional",
        "simd-adoption",
        "full-kat-embedding",
        "key-management-implementation",
    ] {
        assert!(ids.contains(&required), "missing blocker {required}");
    }
    for blocker in &blockers {
        assert!(!blocker.detail.is_empty() && !blocker.clears_when.is_empty());
    }
}
