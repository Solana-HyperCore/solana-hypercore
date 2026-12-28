#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Adversarial tests for the PQ/hybrid research envelope + authorization.
//!
//! Research mode only: canonical Solana mainnet admission remains
//! Ed25519 until protocol/SIMD adoption. ML-DSA via unaudited
//! `ml-dsa =0.1.3`; Falcon-512 provisional/pre-standard via
//! `fn-dsa =0.4.0`.
//!
//! KAT status (honest gap): no complete NIST ACVP / Wycheproof vector
//! set is embedded in this repo — the `ml-dsa` crate's vector files
//! live in a git submodule that is not part of the published crate,
//! and no FIPS 206 vectors exist yet (standard not final). One
//! ACVP-derived partial vector (keyGen ML-DSA-44 tcId 1 seed +
//! 64-byte public-key prefix), deterministic seeded regression
//! vectors, and constructed negative hint-encoding vectors live in
//! `src/pq_kat.rs` with per-vector provenance labels. This file pins
//! deterministic self-generated envelope regression digests and
//! tamper vectors. Those pin *this implementation's* output; they are
//! not standard known-answer tests and are not labelled as such.

use shc_oracle::pq_auth::{
    PqAuthError, PqResearchConfig, PqSignerMaterial, ReplayGuard, SignatureMember,
    authorize_pq_research, authorize_pq_research_batch, bench_signed_pq_pipeline,
    build_signed_envelope, falcon512_keygen, measure_envelope_verify, pq_bandwidth_model,
};
use shc_oracle::pq_envelope::{
    EnvelopeError, PqScheme, decode_envelope, encode_envelope, envelope_digest,
};

const DOMAIN: &[u8] = b"solana-hypercore/pq-research/v1";
const SLOT: u64 = 100;
const EXPIRY: u64 = 200;
const NOW: u64 = 150;

fn config_all() -> PqResearchConfig {
    PqResearchConfig {
        enabled: true,
        expected_domain: DOMAIN.to_vec(),
        allow_falcon_provisional: true,
        require_hybrid: false,
    }
}

fn material(scheme: PqScheme) -> PqSignerMaterial {
    match scheme {
        PqScheme::MlDsa44 => PqSignerMaterial::MlDsa44 { seed: [0x11; 32] },
        PqScheme::MlDsa65 => PqSignerMaterial::MlDsa65 { seed: [0x11; 32] },
        PqScheme::Falcon512Provisional => {
            let (sign_key, public_key) = falcon512_keygen();
            PqSignerMaterial::Falcon512Provisional {
                sign_key,
                public_key,
            }
        }
        PqScheme::HybridEd25519MlDsa44 => PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        },
        PqScheme::HybridEd25519MlDsa65 => PqSignerMaterial::HybridMlDsa65 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        },
        PqScheme::HybridEd25519Falcon512Provisional => {
            let (sign_key, public_key) = falcon512_keygen();
            PqSignerMaterial::HybridFalcon512Provisional {
                ed25519_seed: [0x22; 32],
                sign_key,
                public_key,
            }
        }
    }
}

fn signed(scheme: PqScheme) -> Vec<u8> {
    build_signed_envelope(
        scheme,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        b"tx message bytes",
        &[material(scheme)],
    )
    .expect("build signed envelope")
}

fn authorize(bytes: &[u8]) -> Result<(), PqAuthError> {
    let mut replay = ReplayGuard::new(64);
    authorize_pq_research(bytes, &config_all(), NOW, &mut replay).map(|_| ())
}

/// Flip one byte inside signer 0's signature (offset from the end is
/// safe: signature is the last field).
fn tamper_sig(bytes: &[u8], from_end: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let pos = out.len() - 1 - from_end;
    out[pos] ^= 0x01;
    out
}

#[test]
fn all_schemes_sign_and_authorize_in_research_mode() {
    for scheme in PqScheme::ALL {
        let bytes = signed(scheme);
        let env = decode_envelope(&bytes).unwrap();
        assert_eq!(env.scheme, scheme);
        assert_eq!(env.signers[0].key.len(), scheme.key_bytes());
        assert_eq!(env.signers[0].signature.len(), scheme.signature_bytes());
        let mut replay = ReplayGuard::new(64);
        let ok = authorize_pq_research(&bytes, &config_all(), NOW, &mut replay)
            .unwrap_or_else(|e| panic!("{}: {e}", scheme.name()));
        assert!(ok.research_only());
        assert!(
            !ok.mainnet_admission_authorized(),
            "research authorization must never claim mainnet admission"
        );
        assert_eq!(ok.digest(), envelope_digest(&bytes));
    }
}

#[test]
fn default_off_and_policy_gates() {
    // Default: disabled, even for a perfectly valid hybrid envelope.
    let hybrid = signed(PqScheme::HybridEd25519MlDsa44);
    let mut replay = ReplayGuard::new(64);
    assert_eq!(
        authorize_pq_research(&hybrid, &PqResearchConfig::default(), NOW, &mut replay),
        Err(PqAuthError::ResearchModeDisabled)
    );
    // Research hybrid config: PQ-only refused, hybrid accepted.
    let pq_only = signed(PqScheme::MlDsa44);
    assert_eq!(
        authorize_pq_research(
            &pq_only,
            &PqResearchConfig::research_hybrid(),
            NOW,
            &mut ReplayGuard::new(64)
        ),
        Err(PqAuthError::HybridRequired)
    );
    assert!(
        authorize_pq_research(
            &hybrid,
            &PqResearchConfig::research_hybrid(),
            NOW,
            &mut ReplayGuard::new(64)
        )
        .is_ok()
    );
    // Falcon needs its own pre-standard opt-in on top of research mode.
    let falcon_hybrid = signed(PqScheme::HybridEd25519Falcon512Provisional);
    assert_eq!(
        authorize_pq_research(
            &falcon_hybrid,
            &PqResearchConfig::research_hybrid(),
            NOW,
            &mut ReplayGuard::new(64)
        ),
        Err(PqAuthError::FalconNotOptedIn)
    );
    let mut cfg = PqResearchConfig::research_hybrid();
    cfg.allow_falcon_provisional = true;
    assert!(authorize_pq_research(&falcon_hybrid, &cfg, NOW, &mut ReplayGuard::new(64)).is_ok());
}

#[test]
fn hybrid_either_member_failing_rejects() {
    // Tamper PQ member (last bytes) -> PQ member reported.
    let bytes = signed(PqScheme::HybridEd25519MlDsa44);
    assert_eq!(
        authorize(&tamper_sig(&bytes, 100)),
        Err(PqAuthError::InvalidSignature {
            index: 0,
            member: SignatureMember::PostQuantum
        })
    );
    // Tamper Ed25519 member (first 64 sig bytes; sig field starts
    // key_bytes+... from the end: total sig 2484, ed part is first 64).
    let sig_len = PqScheme::HybridEd25519MlDsa44.signature_bytes();
    assert_eq!(
        authorize(&tamper_sig(&bytes, sig_len - 10)),
        Err(PqAuthError::InvalidSignature {
            index: 0,
            member: SignatureMember::ClassicalEd25519
        })
    );
    // Both tampered: still rejects (classical reported first).
    let both = tamper_sig(&tamper_sig(&bytes, 100), sig_len - 10);
    assert!(matches!(
        authorize(&both),
        Err(PqAuthError::InvalidSignature { .. })
    ));
    // Same for hybrid Falcon and hybrid ML-DSA-65.
    for scheme in [
        PqScheme::HybridEd25519MlDsa65,
        PqScheme::HybridEd25519Falcon512Provisional,
    ] {
        let bytes = signed(scheme);
        assert!(
            authorize(&tamper_sig(&bytes, 10)).is_err(),
            "{}",
            scheme.name()
        );
        assert!(
            authorize(&tamper_sig(&bytes, scheme.signature_bytes() - 10)).is_err(),
            "{}",
            scheme.name()
        );
    }
}

#[test]
fn pq_only_tamper_and_wrong_key_reject() {
    for scheme in [
        PqScheme::MlDsa44,
        PqScheme::MlDsa65,
        PqScheme::Falcon512Provisional,
    ] {
        let bytes = signed(scheme);
        assert_eq!(
            authorize(&tamper_sig(&bytes, 50)),
            Err(PqAuthError::InvalidSignature {
                index: 0,
                member: SignatureMember::PostQuantum
            }),
            "{}",
            scheme.name()
        );
        // Key substitution: replace signer key with another valid key
        // of the same scheme; payload binds the key, so it must fail.
        let other = match scheme {
            PqScheme::MlDsa44 => signed_with_seed(scheme, 0x33),
            PqScheme::MlDsa65 => signed_with_seed(scheme, 0x33),
            _ => signed(scheme), // fresh Falcon keypair
        };
        let mut env = decode_envelope(&bytes).unwrap();
        env.signers[0].key = decode_envelope(&other).unwrap().signers[0].key.clone();
        let substituted = encode_envelope(&env).unwrap();
        assert!(authorize(&substituted).is_err(), "{}", scheme.name());
    }
}

fn signed_with_seed(scheme: PqScheme, seed: u8) -> Vec<u8> {
    let material = match scheme {
        PqScheme::MlDsa44 => PqSignerMaterial::MlDsa44 { seed: [seed; 32] },
        PqScheme::MlDsa65 => PqSignerMaterial::MlDsa65 { seed: [seed; 32] },
        _ => unreachable!(),
    };
    build_signed_envelope(
        scheme,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        b"tx message bytes",
        &[material],
    )
    .unwrap()
}

#[test]
fn wrong_domain_slot_batch_message_reject() {
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let bytes = signed(scheme);

    // Wrong expected domain in config.
    let mut cfg = config_all();
    cfg.expected_domain = b"other-domain/v1".to_vec();
    assert_eq!(
        authorize_pq_research(&bytes, &cfg, NOW, &mut ReplayGuard::new(64)),
        Err(PqAuthError::WrongDomain)
    );
    // Envelope signed for another domain, presented to this config.
    let other_domain = build_signed_envelope(
        scheme,
        b"other-domain/v1",
        SLOT,
        7,
        EXPIRY,
        b"tx message bytes",
        &[material(scheme)],
    )
    .unwrap();
    assert_eq!(
        authorize_pq_research(&other_domain, &config_all(), NOW, &mut ReplayGuard::new(64)),
        Err(PqAuthError::WrongDomain)
    );
    // Domain byte flipped in transit (same length): domain check or
    // signature failure, never acceptance.
    let mut flipped = bytes.clone();
    flipped[8] ^= 0x01; // first domain byte (magic4+ver+scheme+count+len)
    assert!(authorize(&flipped).is_err());

    // Slot binding: too early / expired.
    assert_eq!(
        authorize_pq_research(&bytes, &config_all(), SLOT - 1, &mut ReplayGuard::new(64)),
        Err(PqAuthError::SlotNotYetValid {
            slot: SLOT,
            current_slot: SLOT - 1
        })
    );
    assert_eq!(
        authorize_pq_research(&bytes, &config_all(), EXPIRY + 1, &mut ReplayGuard::new(64)),
        Err(PqAuthError::SlotExpired {
            expiry_slot: EXPIRY,
            current_slot: EXPIRY + 1
        })
    );
    // Boundary slots are valid.
    for now in [SLOT, EXPIRY] {
        assert!(
            authorize_pq_research(&bytes, &config_all(), now, &mut ReplayGuard::new(64)).is_ok()
        );
    }
    // Slot/batch/expiry/message tampered after signing: signature binds
    // all of them, so verification must fail (not just policy).
    for mutate in [
        (|e: &mut shc_oracle::pq_envelope::PqEnvelope| e.slot += 1) as fn(&mut _),
        |e: &mut shc_oracle::pq_envelope::PqEnvelope| e.batch_id += 1,
        |e: &mut shc_oracle::pq_envelope::PqEnvelope| e.expiry_slot += 1,
        |e: &mut shc_oracle::pq_envelope::PqEnvelope| e.message[0] ^= 1,
    ] {
        let mut env = decode_envelope(&bytes).unwrap();
        mutate(&mut env);
        let tampered = encode_envelope(&env).unwrap();
        assert!(authorize(&tampered).is_err());
    }
    // Cross-scheme replay: ML-DSA-44 signature relabelled hybrid (and
    // vice versa) cannot decode/verify as the other scheme.
    let mut relabelled = signed(PqScheme::MlDsa44);
    relabelled[5] = PqScheme::HybridEd25519MlDsa44.id();
    assert!(authorize(&relabelled).is_err());
}

#[test]
fn replay_rejected_and_tampered_copy_does_not_burn_slot() {
    let bytes = signed(PqScheme::HybridEd25519MlDsa65);
    let mut replay = ReplayGuard::new(64);
    // Tampered copy first: rejected, genuine envelope still usable.
    assert!(
        authorize_pq_research(&tamper_sig(&bytes, 5), &config_all(), NOW, &mut replay).is_err()
    );
    assert!(authorize_pq_research(&bytes, &config_all(), NOW, &mut replay).is_ok());
    // Exact resubmission: replay.
    assert_eq!(
        authorize_pq_research(&bytes, &config_all(), NOW, &mut replay),
        Err(PqAuthError::Replay)
    );
    // Full guard fails closed instead of forgetting. Two records
    // per authorization (envelope + domain/message identities),
    // so capacity 2 holds exactly one authorization.
    let mut tiny = ReplayGuard::new(2);
    assert!(authorize_pq_research(&bytes, &config_all(), NOW, &mut tiny).is_ok());
    let other = build_signed_envelope(
        PqScheme::HybridEd25519MlDsa65,
        DOMAIN,
        SLOT,
        8,
        EXPIRY,
        b"tx message bytes",
        &[material(PqScheme::HybridEd25519MlDsa65)],
    )
    .unwrap();
    assert_eq!(
        authorize_pq_research(&other, &config_all(), NOW, &mut tiny),
        Err(PqAuthError::Replay)
    );
}

#[test]
fn canonical_encoding_adversarial() {
    let bytes = signed(PqScheme::MlDsa44);
    // Truncation at several points, trailing byte, oversized input.
    for cut in [0, 3, 4, 7, 20, bytes.len() / 2, bytes.len() - 1] {
        assert!(authorize(&bytes[..cut]).is_err(), "cut {cut}");
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        authorize(&trailing),
        Err(PqAuthError::Envelope(EnvelopeError::TrailingBytes {
            extra: 1
        }))
    );
    assert!(matches!(
        authorize(&vec![0u8; 65_537]),
        Err(PqAuthError::Envelope(EnvelopeError::Oversized { .. }))
    ));
    // Downgrade: version 0, scheme 0, unknown version/scheme.
    for (pos, value) in [(4usize, 0u8), (5, 0), (4, 2), (5, 99)] {
        let mut mutated = bytes.clone();
        mutated[pos] = value;
        assert!(authorize(&mutated).is_err(), "pos {pos} value {value}");
    }
    // Signer count 0 / too many.
    for count in [0u8, 5, 255] {
        let mut mutated = bytes.clone();
        mutated[6] = count;
        assert!(matches!(
            authorize(&mutated),
            Err(PqAuthError::Envelope(EnvelopeError::BadSignerCount(_)))
        ));
    }
    // Padded signature length field (malleability): exact size enforced.
    let mut env = decode_envelope(&bytes).unwrap();
    env.signers[0].signature.push(0);
    assert!(encode_envelope(&env).is_err());
    // Duplicate signer / unsorted signers refused at build and decode.
    let dup = build_signed_envelope(
        PqScheme::MlDsa44,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        b"m",
        &[material(PqScheme::MlDsa44), material(PqScheme::MlDsa44)],
    );
    assert!(dup.is_err());
    let two = build_signed_envelope(
        PqScheme::MlDsa44,
        DOMAIN,
        SLOT,
        7,
        EXPIRY,
        b"m",
        &[
            PqSignerMaterial::MlDsa44 { seed: [0x11; 32] },
            PqSignerMaterial::MlDsa44 { seed: [0x33; 32] },
        ],
    )
    .unwrap();
    assert!(authorize(&two).is_ok());
    let mut env = decode_envelope(&two).unwrap();
    env.signers.swap(0, 1);
    assert!(
        encode_envelope(&env).is_err(),
        "unsorted signers not canonical"
    );
    // One of two signers tampered: whole envelope rejects.
    assert!(authorize(&tamper_sig(&two, 10)).is_err());
    // Bad slot window / empty message / oversized message at build.
    assert!(
        build_signed_envelope(
            PqScheme::MlDsa44,
            DOMAIN,
            200,
            7,
            100,
            b"m",
            &[material(PqScheme::MlDsa44)]
        )
        .is_err()
    );
    assert!(
        build_signed_envelope(
            PqScheme::MlDsa44,
            DOMAIN,
            SLOT,
            7,
            SLOT + 513,
            b"m",
            &[material(PqScheme::MlDsa44)]
        )
        .is_err()
    );
    assert!(
        build_signed_envelope(
            PqScheme::MlDsa44,
            DOMAIN,
            SLOT,
            7,
            EXPIRY,
            b"",
            &[material(PqScheme::MlDsa44)]
        )
        .is_err()
    );
    assert!(
        build_signed_envelope(
            PqScheme::MlDsa44,
            DOMAIN,
            SLOT,
            7,
            EXPIRY,
            &vec![1u8; 8193],
            &[material(PqScheme::MlDsa44)]
        )
        .is_err()
    );
    // Scheme/material mismatch.
    assert!(
        build_signed_envelope(
            PqScheme::MlDsa65,
            DOMAIN,
            SLOT,
            7,
            EXPIRY,
            b"m",
            &[material(PqScheme::MlDsa44)]
        )
        .is_err()
    );
}

#[test]
fn batch_parallel_order_replay_and_mixed_verdicts() {
    let scheme = PqScheme::HybridEd25519MlDsa44;
    let good1 = signed(scheme);
    let good2 = build_signed_envelope(
        scheme,
        DOMAIN,
        SLOT,
        8,
        EXPIRY,
        b"second tx",
        &[material(scheme)],
    )
    .unwrap();
    let bad = tamper_sig(&good2, 3);
    let batch = vec![good1.clone(), bad, good2.clone(), good1.clone()];
    let mut replay = ReplayGuard::new(64);
    let results = authorize_pq_research_batch(&batch, &config_all(), NOW, &mut replay, 4);
    assert!(results[0].is_ok());
    assert!(results[1].is_err());
    assert!(results[2].is_ok());
    assert_eq!(
        results[3],
        Err(PqAuthError::Replay),
        "intra-batch duplicate"
    );
    assert_eq!(replay.len(), 4, "envelope+message records for 2 verified");
}

#[test]
fn deterministic_regression_vectors() {
    // Self-generated regression vectors (NOT standard KATs; see file
    // header). Fixed seed/message/domain -> deterministic ML-DSA
    // signature, so the whole envelope is byte-stable. Digests pin
    // pk/signature/envelope against silent implementation drift.
    for (scheme, expected_envelope_digest_hex) in [
        (PqScheme::MlDsa44, MLDSA44_ENVELOPE_DIGEST),
        (PqScheme::MlDsa65, MLDSA65_ENVELOPE_DIGEST),
        (PqScheme::HybridEd25519MlDsa44, HYBRID44_ENVELOPE_DIGEST),
    ] {
        let bytes = signed(scheme);
        let digest = shc_core::hash::to_hex(&envelope_digest(&bytes));
        assert_eq!(digest, expected_envelope_digest_hex, "{}", scheme.name());
        // Deterministic: rebuilding gives identical bytes.
        assert_eq!(signed(scheme), bytes, "{}", scheme.name());
    }
}

// Filled from the first run of this implementation; see header note.
// Regenerated (signing payload now binds the co-signer set).
const MLDSA44_ENVELOPE_DIGEST: &str =
    "f078f573610b13eab53c230bbfb8a9a30da05e27fd75fdee9dc36bcececb0176";
const MLDSA65_ENVELOPE_DIGEST: &str =
    "eb4d7a5036fd29ec1a1d21963a698ebdb58310ca9706fe35a2f3e5aeb032c024";
const HYBRID44_ENVELOPE_DIGEST: &str =
    "48fd666a5a4ab7ea5f48b4b718fc617a44438dbdd270ebb7dd5976e3733ab7c5";

#[test]
fn bandwidth_model_rows() {
    let rows = pq_bandwidth_model(150, &[]);
    assert_eq!(rows.len(), 6);
    for row in &rows {
        assert!(!row.mainnet_admission_authorized);
        assert_eq!(row.verify_cores_at_100k_tps, None);
        assert!(row.envelope_bytes_per_tx > 150 + row.signature_bytes);
    }
    // ML-DSA-44 signature-only at 100K TPS: 2420 * 0.8 = 1936 Mbit/s.
    assert!((rows[0].signature_only_mbit_per_sec_at_100k_tps - 1936.0).abs() < 1e-9);
    // Falcon hybrid signature-only: 730 * 0.8 = 584 Mbit/s.
    assert!((rows[5].signature_only_mbit_per_sec_at_100k_tps - 584.0).abs() < 1e-9);
}

/// Measurement for docs/SECURITY-MODEL.md. Ignored by default (benchmark).
/// Run: cargo test --release -p shc-oracle --test pq_envelope_auth \
/// print_pq_measurements -- --ignored --nocapture
#[test]
#[ignore = "benchmark; run explicitly in release mode"]
fn print_pq_measurements() {
    for scheme in PqScheme::ALL {
        let single = measure_envelope_verify(scheme, 300, 1).expect("single");
        let parallel = measure_envelope_verify(scheme, 1200, 4).expect("parallel");
        println!(
            "{}: verify {:.0}/s single-thread, {:.0}/s on 4 workers (decode+verify, hybrid=both members)",
            scheme.name(),
            single,
            parallel
        );
    }
    for scheme in [
        PqScheme::HybridEd25519MlDsa44,
        PqScheme::HybridEd25519Falcon512Provisional,
        PqScheme::MlDsa44,
    ] {
        let bench = bench_signed_pq_pipeline(scheme, 400, 4).expect("pipeline bench");
        println!(
            "{}: signed pipeline {:.0} authorized/s ({} tx, {} workers, {} envelope bytes)",
            bench.scheme,
            bench.authorized_per_sec,
            bench.tx_count,
            bench.workers,
            bench.envelope_bytes
        );
    }
    for row in pq_bandwidth_model(150, &[]) {
        println!(
            "{}: envelope {} B/tx, wire {:.1} Mbit/s @100K TPS, sig-only {:.1} Mbit/s",
            row.scheme,
            row.envelope_bytes_per_tx,
            row.wire_mbit_per_sec_at_100k_tps,
            row.signature_only_mbit_per_sec_at_100k_tps
        );
    }
}
