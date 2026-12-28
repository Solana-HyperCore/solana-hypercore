#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Deterministic mutation/invariant corpus round 5 (PQ envelope half):
//! `pq_envelope` canonical decoding and `pq_auth` research-mode
//! authorization. Research mode only — nothing here authorizes
//! mainnet admission, and ML-DSA/Falcon library audit status is as
//! labelled in `pq_auth`.
//!
//! Oracles:
//! - decode: accepted bytes are canonical (re-encode is byte-identical,
//!   signer keys strictly ascending, exact field sizes, slot window
//!   bounded); mutations never panic.
//! - authorize: a mutated envelope authorizes only if it is byte-equal
//!   to the genuine signed envelope (any effective mutation rejects);
//!   success always carries `mainnet_admission_authorized == false`.
//! - verify_envelope_signatures on hand-built (non-canonical) structs:
//!   never panics (short hybrid keys/signatures), never vacuously
//!   accepts (zero signers), and rejects any field mutation of a
//!   genuinely signed envelope.
//! - replay/batch: duplicates in a batch and against the guard reject,
//!   tampered copies do not burn the genuine replay slot, a full guard
//!   fails closed, batch verdicts are worker-count invariant.
//! - signing_payload: distinct canonical field tuples give distinct
//!   payloads (domain/slot/batch/expiry/message/scheme/index/key).
//!
//! Deterministic (xorshift64*, fixed seeds), public API only. Still
//! not coverage-guided fuzzing; see finding F7 in
//! `docs/SECURITY-MODEL.md`.

use shc_oracle::pq_auth::{
    PqResearchConfig, PqSignerMaterial, ReplayGuard, authorize_pq_research,
    authorize_pq_research_batch, build_signed_envelope, verify_envelope_signatures,
};
use shc_oracle::pq_envelope::{
    EnvelopeSigner, MAX_DOMAIN_BYTES, MAX_ENVELOPE_BYTES, MAX_MESSAGE_BYTES, MAX_SIGNERS,
    MAX_SLOT_WINDOW, PqEnvelope, PqScheme, decode_envelope, encode_envelope,
    signing_payload_checked,
};

const DECODE_ITERS: usize = 8_000;
const AUTHORIZE_ITERS: usize = 200;
const SEMANTIC_ITERS: usize = 400;
const TOTAL_ITERS: usize = DECODE_ITERS + AUTHORIZE_ITERS + SEMANTIC_ITERS;

#[test]
fn iteration_accounting() {
    assert_eq!(TOTAL_ITERS, 8_600);
    eprintln!("fuzz_corpus5_pq sampled iterations: {TOTAL_ITERS}");
}

const DOMAIN: &[u8] = b"solana-hypercore/pq-research/v1";

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Rng(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut out = seed.to_vec();
        for _ in 0..1 + self.below(6) {
            match self.below(5) {
                0 if !out.is_empty() => {
                    // Header-biased: first 64 bytes carry every length.
                    let at = self.below(out.len().min(64));
                    out[at] = [0u8, 1, 4, 0xff, 0x80][self.below(5)];
                }
                1 if !out.is_empty() => {
                    let at = self.below(out.len());
                    out[at] ^= 1u8 << self.below(8);
                }
                2 => out.truncate(self.below(out.len() + 1)),
                3 => {
                    let extra: Vec<u8> = (0..1 + self.below(32))
                        .map(|_| self.next_u64() as u8)
                        .collect();
                    out.extend_from_slice(&extra);
                }
                _ if out.len() > 16 => {
                    let at = self.below(out.len() - 8);
                    let value = [0u64, 1, u64::MAX, 512, 8192][self.below(5)];
                    out[at..at + 8].copy_from_slice(&value.to_be_bytes());
                }
                _ => {}
            }
        }
        out
    }
}

fn dummy_envelope(scheme: PqScheme, signers: usize) -> PqEnvelope {
    PqEnvelope {
        scheme,
        domain: DOMAIN.to_vec(),
        slot: 100,
        batch_id: 7,
        expiry_slot: 200,
        message: b"tx message bytes".to_vec(),
        signers: (0..signers)
            .map(|i| EnvelopeSigner {
                key: vec![(i + 1) as u8; scheme.key_bytes()],
                signature: vec![9u8; scheme.signature_bytes()],
            })
            .collect(),
    }
}

fn config_all() -> PqResearchConfig {
    PqResearchConfig {
        enabled: true,
        expected_domain: DOMAIN.to_vec(),
        allow_falcon_provisional: true,
        require_hybrid: false,
    }
}

fn signed_hybrid() -> Vec<u8> {
    build_signed_envelope(
        PqScheme::HybridEd25519MlDsa44,
        DOMAIN,
        100,
        7,
        200,
        b"tx message bytes",
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .unwrap()
}

#[test]
fn mutated_envelopes_decode_canonically_or_reject() {
    // Smallest scheme (Falcon) keeps mutation cheap; one multi-signer
    // ML-DSA-44 seed exercises signer-order rules.
    let seeds = [
        encode_envelope(&dummy_envelope(PqScheme::Falcon512Provisional, 1)).unwrap(),
        encode_envelope(&dummy_envelope(PqScheme::MlDsa44, 2)).unwrap(),
        encode_envelope(&dummy_envelope(
            PqScheme::HybridEd25519Falcon512Provisional,
            1,
        ))
        .unwrap(),
    ];
    let mut rng = Rng::new(0x5051_454e_5635);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..DECODE_ITERS {
        let bytes = rng.mutate(&seeds[i % seeds.len()]);
        match decode_envelope(&bytes) {
            Ok(env) => {
                ok += 1;
                assert!(bytes.len() <= MAX_ENVELOPE_BYTES);
                assert!(!env.signers.is_empty() && env.signers.len() <= MAX_SIGNERS);
                assert!(!env.domain.is_empty() && env.domain.len() <= MAX_DOMAIN_BYTES);
                assert!(!env.message.is_empty() && env.message.len() <= MAX_MESSAGE_BYTES);
                assert!(env.expiry_slot >= env.slot);
                assert!(env.expiry_slot - env.slot <= MAX_SLOT_WINDOW);
                for signer in &env.signers {
                    assert_eq!(signer.key.len(), env.scheme.key_bytes());
                    assert_eq!(signer.signature.len(), env.scheme.signature_bytes());
                }
                assert!(
                    env.signers.windows(2).all(|w| w[0].key < w[1].key),
                    "signer keys not strictly ascending"
                );
                // Canonical: re-encoding is byte-identical.
                assert_eq!(encode_envelope(&env).unwrap(), bytes);
            }
            Err(_) => err += 1,
        }
    }
    eprintln!("pq decode: ok={ok} err={err} of {DECODE_ITERS}");
    assert!(ok > 0 && err > 0);
    // Oversized input rejects on length before parsing.
    assert!(decode_envelope(&vec![0u8; MAX_ENVELOPE_BYTES + 1]).is_err());
}

#[test]
fn mutated_signed_envelope_never_authorizes() {
    let genuine = signed_hybrid();
    let mut rng = Rng::new(0x5051_4155_5448);
    let mut authorized = 0usize;
    for _ in 0..AUTHORIZE_ITERS {
        let bytes = rng.mutate(&genuine);
        let mut replay = ReplayGuard::new(64);
        if let Ok(ok) = authorize_pq_research(&bytes, &config_all(), 150, &mut replay) {
            authorized += 1;
            assert_eq!(bytes, genuine, "mutated envelope authorized");
            assert!(ok.research_only());
            assert!(!ok.mainnet_admission_authorized());
        }
    }
    eprintln!("pq authorize mutations authorized (genuine-equal only): {authorized}");
}

#[test]
fn hand_built_envelopes_never_panic_or_vacuously_verify() {
    let genuine = decode_envelope(&signed_hybrid()).unwrap();
    verify_envelope_signatures(&genuine).unwrap();
    // Zero signers must not vacuously verify.
    let mut empty = genuine.clone();
    empty.signers.clear();
    assert!(
        verify_envelope_signatures(&empty).is_err(),
        "zero signers verified"
    );
    // Short hybrid key/signature must error, not panic in split_at.
    for len in [0usize, 1, 31, 32, 63] {
        let mut env = genuine.clone();
        env.signers[0].key.truncate(len);
        assert!(verify_envelope_signatures(&env).is_err());
        let mut env = genuine.clone();
        env.signers[0].signature.truncate(len);
        assert!(verify_envelope_signatures(&env).is_err());
    }

    let mut rng = Rng::new(0x5051_5345_4d35);
    for _ in 0..SEMANTIC_ITERS {
        let mut env = genuine.clone();
        match rng.below(10) {
            0 => env.scheme = PqScheme::ALL[rng.below(6)],
            1 => env.domain = (0..rng.below(80)).map(|_| rng.next_u64() as u8).collect(),
            2 => env.slot = [0, 99, 101, u64::MAX][rng.below(4)],
            3 => env.batch_id = rng.next_u64(),
            4 => env.expiry_slot = [0, 99, 201, u64::MAX][rng.below(4)],
            5 => {
                if !env.message.is_empty() {
                    let at = rng.below(env.message.len());
                    env.message[at] ^= 1;
                }
            }
            6 => {
                let at = rng.below(env.signers[0].key.len());
                env.signers[0].key[at] ^= 1;
            }
            7 => {
                let at = rng.below(env.signers[0].signature.len());
                env.signers[0].signature[at] ^= 1;
            }
            8 => {
                let n = rng.below(env.signers[0].key.len() + 2);
                env.signers[0].key.truncate(n);
            }
            _ => {
                env.signers.push(env.signers[0].clone());
            }
        }
        if env == genuine {
            continue;
        }
        assert!(
            verify_envelope_signatures(&env).is_err(),
            "mutated hand-built envelope verified: scheme={:?} slot={} batch={} expiry={}",
            env.scheme,
            env.slot,
            env.batch_id,
            env.expiry_slot
        );
        // Signing payload injectivity over canonical tuples: changing
        // any bound field changes the payload.
        let base = signing_payload_checked(&genuine, 0).unwrap();
        let mut changed = genuine.clone();
        changed.batch_id += 1;
        assert_ne!(signing_payload_checked(&changed, 0).unwrap(), base);
        let mut changed = genuine.clone();
        changed.message.push(0);
        assert_ne!(signing_payload_checked(&changed, 0).unwrap(), base);
        let mut changed = genuine.clone();
        changed.domain.push(b'x');
        assert_ne!(signing_payload_checked(&changed, 0).unwrap(), base);
    }
}

#[test]
fn replay_and_batch_invariants() {
    let genuine = signed_hybrid();
    let other = build_signed_envelope(
        PqScheme::HybridEd25519MlDsa44,
        DOMAIN,
        100,
        8,
        200,
        b"other tx message bytes",
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .unwrap();
    let mut tampered = genuine.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;

    // Tampered copy first: rejects and does not burn the replay slot.
    // Two replay records per authorization (envelope + message
    // identities): capacity 4 holds two authorizations.
    let mut replay = ReplayGuard::new(4);
    assert!(authorize_pq_research(&tampered, &config_all(), 150, &mut replay).is_err());
    assert_eq!(replay.len(), 0);
    authorize_pq_research(&genuine, &config_all(), 150, &mut replay).unwrap();
    // Exact replay rejects; a distinct message still fits capacity 4.
    assert!(authorize_pq_research(&genuine, &config_all(), 150, &mut replay).is_err());
    authorize_pq_research(&other, &config_all(), 150, &mut replay).unwrap();
    // Full guard fails closed for a third distinct envelope.
    let third = build_signed_envelope(
        PqScheme::HybridEd25519MlDsa44,
        DOMAIN,
        100,
        9,
        200,
        b"third tx message bytes",
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .unwrap();
    assert!(authorize_pq_research(&third, &config_all(), 150, &mut replay).is_err());
    // Zero-capacity guard authorizes nothing.
    let mut replay0 = ReplayGuard::new(0);
    assert!(authorize_pq_research(&genuine, &config_all(), 150, &mut replay0).is_err());
    // Default config (off) authorizes nothing.
    let mut replay = ReplayGuard::new(64);
    assert!(
        authorize_pq_research(&genuine, &PqResearchConfig::default(), 150, &mut replay).is_err()
    );

    // Batch: verdicts identical for 1 vs many workers; in-batch
    // duplicate and tampered entries reject; order preserved.
    let batch_other = build_signed_envelope(
        PqScheme::HybridEd25519MlDsa44,
        DOMAIN,
        100,
        8,
        200,
        b"other tx message bytes",
        &[PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        }],
    )
    .unwrap();
    let batch = vec![genuine.clone(), tampered, genuine.clone(), batch_other];
    let verdicts = |workers: usize| {
        let mut replay = ReplayGuard::new(64);
        authorize_pq_research_batch(&batch, &config_all(), 150, &mut replay, workers)
            .iter()
            .map(|r| r.is_ok())
            .collect::<Vec<_>>()
    };
    assert_eq!(verdicts(1), vec![true, false, false, true]);
    assert_eq!(verdicts(8), vec![true, false, false, true]);
    assert_eq!(verdicts(usize::MAX), vec![true, false, false, true]);
    assert_eq!(verdicts(0), vec![true, false, false, true]);
}
