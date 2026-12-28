//! Post-quantum signature cost study: ML-DSA-44 and Falcon-512.
//!
//! Established libraries only; this module contains no custom cryptography.
//! It exists to measure wire size and verification CPU cost for Hypercore
//! research. It is not wired into transaction authorization, and nothing here
//! is a claim that either scheme is ready for production use:
//!
//! - ML-DSA-44 is implemented by the RustCrypto `ml-dsa` crate (pinned
//!   `=0.1.3`), a pure-Rust implementation of FIPS 204. Its README states the
//!   implementation has never been independently audited.
//! - Falcon-512 is measured through the `fn-dsa` crate (pinned `=0.4.0`) by
//!   the Falcon author. FIPS 206 (FN-DSA) is not final; that crate is a
//!   provisional best guess at the future standard and explicitly does not
//!   promise backward compatibility for keys or signatures.
//!
//! Honesty rule for numbers: [`pq_reports`] never invents a measured value.
//! Its `measured_verify_per_sec` is always `None`; call
//! [`measure_mldsa44_verify`] or [`measure_falcon512_verify`] to run a real
//! in-process measurement on the current machine. See `docs/SECURITY-MODEL.md` for
//! sources, the CPU/wire model, and recorded measurements.

use std::hint::black_box;
use std::time::Instant;

/// ML-DSA-44 encoded public key size in bytes (FIPS 204, Table 2).
pub const MLDSA44_PUBLIC_KEY_BYTES: usize = 1312;
/// ML-DSA-44 encoded signature size in bytes (FIPS 204, Table 2).
pub const MLDSA44_SIGNATURE_BYTES: usize = 2420;
/// Falcon-512 encoded public key size in bytes (Falcon specification).
pub const FALCON512_PUBLIC_KEY_BYTES: usize = 897;
/// Falcon-512 signature size in bytes: the padded/fixed size used by the
/// `fn-dsa` crate. Compressed Falcon signatures are variable-length and
/// average near this size; budgeting uses the fixed 666.
pub const FALCON512_SIGNATURE_BYTES: usize = 666;

/// Fixed message used for self-checks and throughput measurement.
const STUDY_MESSAGE: &[u8] = b"solana-hypercore pq cost study";

/// One scheme's wire sizes plus, only when actually measured by a caller,
/// verification throughput.
#[derive(Debug, Clone, PartialEq)]
pub struct PqSchemeReport {
    pub scheme: String,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
    /// Verifications per second measured in-process. [`pq_reports`] always
    /// sets this to `None`; it is only `Some` when a caller fills it from
    /// [`measure_mldsa44_verify`] / [`measure_falcon512_verify`].
    pub measured_verify_per_sec: Option<f64>,
    pub notes: Vec<String>,
}

/// Reports for the two studied schemes, in a fixed order.
///
/// Sizes are the verified encoded sizes. `measured_verify_per_sec` is
/// `None` here by design: this function performs no measurement, so it must
/// not present a model number as a measured one.
pub fn pq_reports() -> Vec<PqSchemeReport> {
    vec![
        PqSchemeReport {
            scheme: "ML-DSA-44".to_string(),
            public_key_bytes: MLDSA44_PUBLIC_KEY_BYTES,
            signature_bytes: MLDSA44_SIGNATURE_BYTES,
            measured_verify_per_sec: None,
            notes: vec![
                "FIPS 204 parameter set, NIST security category 2.".to_string(),
                "Measured via RustCrypto ml-dsa =0.1.3; crate states it has never been \
                 independently audited."
                    .to_string(),
                "Call measure_mldsa44_verify(iterations) for a real measurement on this \
                 machine; pq_reports itself measures nothing."
                    .to_string(),
            ],
        },
        PqSchemeReport {
            scheme: "Falcon-512".to_string(),
            public_key_bytes: FALCON512_PUBLIC_KEY_BYTES,
            signature_bytes: FALCON512_SIGNATURE_BYTES,
            measured_verify_per_sec: None,
            notes: vec![
                "Falcon parameter set targeting NIST security category 1; not the same \
                 category as ML-DSA-44, so this is a wire/CPU comparison only."
                    .to_string(),
                "Measured via fn-dsa =0.4.0, a provisional FN-DSA implementation: FIPS 206 \
                 is not final and backward compatibility is not promised."
                    .to_string(),
                "Signature size is the fixed padded size; compressed Falcon signatures \
                 are variable-length."
                    .to_string(),
                "Call measure_falcon512_verify(iterations) for a real measurement on this \
                 machine; pq_reports itself measures nothing."
                    .to_string(),
            ],
        },
    ]
}

/// Wire bytes for one transaction carrying one signature of `scheme`:
/// `base_tx_bytes + signature_bytes`.
///
/// The public key is not added: a validator is assumed to already know the
/// signer's public key (as Solana transactions reference account keys rather
/// than carrying them per signature). If a design must carry the public key
/// in every transaction, add `public_key_bytes` from [`pq_reports`] as well.
///
/// Accepts `"ML-DSA-44"` and `"Falcon-512"` (also `"FN-DSA-512"`), ASCII
/// case-insensitive. Returns `None` for an unknown scheme or on overflow.
pub fn wire_bytes_per_tx(scheme: &str, base_tx_bytes: usize) -> Option<usize> {
    let signature_bytes = if scheme.eq_ignore_ascii_case("ML-DSA-44") {
        MLDSA44_SIGNATURE_BYTES
    } else if scheme.eq_ignore_ascii_case("Falcon-512") || scheme.eq_ignore_ascii_case("FN-DSA-512")
    {
        FALCON512_SIGNATURE_BYTES
    } else {
        return None;
    };
    base_tx_bytes.checked_add(signature_bytes)
}

/// A generated ML-DSA-44 key pair and signature, ready to verify repeatedly.
struct Mldsa44Fixture {
    verifying_key: ml_dsa::VerifyingKey<ml_dsa::MlDsa44>,
    signature: ml_dsa::Signature<ml_dsa::MlDsa44>,
}

fn mldsa44_fixture() -> Mldsa44Fixture {
    use ml_dsa::{Keypair, Signer};

    // Fixed seed, for measurement reproducibility only. This key is public
    // knowledge and must never authorize anything.
    let seed = [0x5au8; 32];
    let signing_key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&seed.into());
    let signature = signing_key.sign(STUDY_MESSAGE);
    Mldsa44Fixture {
        verifying_key: signing_key.verifying_key(),
        signature,
    }
}

/// Measure ML-DSA-44 verification throughput in-process.
///
/// Generates one key pair and signature (untimed), warms up, then times
/// `iterations` verifications of that same signature on this thread and
/// returns verifications per second. Returns `None` if `iterations` is zero
/// or if verification unexpectedly fails.
///
/// The decoded verifying key and signature are reused across iterations, so
/// this excludes per-transaction key/signature decoding cost and is an
/// optimistic bound on end-to-end verification cost. Release builds only
/// give meaningful numbers.
pub fn measure_mldsa44_verify(iterations: usize) -> Option<f64> {
    use ml_dsa::Verifier;

    if iterations == 0 {
        return None;
    }
    let fixture = mldsa44_fixture();
    for _ in 0..3 {
        fixture
            .verifying_key
            .verify(STUDY_MESSAGE, &fixture.signature)
            .ok()?;
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(
            fixture
                .verifying_key
                .verify(STUDY_MESSAGE, &fixture.signature)
                .is_ok(),
        );
    }
    let elapsed = start.elapsed().as_secs_f64();
    if elapsed <= 0.0 {
        return None;
    }
    Some(iterations as f64 / elapsed)
}

/// A generated Falcon-512 (provisional FN-DSA) key pair and signature.
struct Falcon512Fixture {
    verifying_key: fn_dsa::VerifyingKeyStandard,
    signature: Vec<u8>,
}

fn falcon512_fixture() -> Option<Falcon512Fixture> {
    use fn_dsa::{
        DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW, KeyPairGenerator, KeyPairGeneratorStandard,
        SigningKey, SigningKeyStandard, VerifyingKey, VerifyingKeyStandard, sign_key_size,
        signature_size, vrfy_key_size,
    };
    use rand_core::OsRng;

    // Key generation and signing contexts are large; keep them on the heap.
    let mut generator = Box::new(KeyPairGeneratorStandard::default());
    let mut sign_key = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
    let mut vrfy_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
    generator.keygen(FN_DSA_LOGN_512, &mut OsRng, &mut sign_key, &mut vrfy_key);

    let mut signing_key = Box::new(SigningKeyStandard::decode(&sign_key)?);
    let mut signature = vec![0u8; signature_size(signing_key.get_logn())];
    signing_key.sign(
        &mut OsRng,
        &DOMAIN_NONE,
        &HASH_ID_RAW,
        STUDY_MESSAGE,
        &mut signature,
    );

    let verifying_key = VerifyingKeyStandard::decode(&vrfy_key)?;
    Some(Falcon512Fixture {
        verifying_key,
        signature,
    })
}

/// Measure Falcon-512 verification throughput in-process, through the
/// provisional `fn-dsa` implementation.
///
/// Generates one key pair and signature with OS randomness (untimed), warms
/// up, then times `iterations` verifications of that same signature on this
/// thread and returns verifications per second. Returns `None` if
/// `iterations` is zero or if key generation, signing, or verification
/// unexpectedly fails.
///
/// The decoded verifying key is reused across iterations, so this excludes
/// per-transaction public-key decoding cost and is an optimistic bound on
/// end-to-end verification cost. Release builds only give meaningful
/// numbers.
pub fn measure_falcon512_verify(iterations: usize) -> Option<f64> {
    use fn_dsa::{DOMAIN_NONE, HASH_ID_RAW, VerifyingKey};

    if iterations == 0 {
        return None;
    }
    let fixture = falcon512_fixture()?;
    for _ in 0..3 {
        if !fixture.verifying_key.verify(
            &fixture.signature,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            STUDY_MESSAGE,
        ) {
            return None;
        }
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(fixture.verifying_key.verify(
            &fixture.signature,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            STUDY_MESSAGE,
        ));
    }
    let elapsed = start.elapsed().as_secs_f64();
    if elapsed <= 0.0 {
        return None;
    }
    Some(iterations as f64 / elapsed)
}

/// Ed25519 encoded public key size in bytes (classical baseline).
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;
/// Ed25519 encoded signature size in bytes (classical baseline).
pub const ED25519_SIGNATURE_BYTES: usize = 64;

/// One scheme's cost inside a hypothetical authorization pipeline at
/// 100,000 transactions per second, one signature per transaction.
///
/// Model vs measurement, stated plainly:
///
/// - `signature_bytes` / `public_key_bytes` are verified encoded sizes
///   (see `docs/SECURITY-MODEL.md` for sources).
/// - `verify_per_sec_single_thread` is a measurement only if the caller
///   measured it (for example via [`measure_mldsa44_verify`]) and passed
///   it in. This module never fills it from a model.
/// - `verify_cores_at_100k_tps` and `wire_mbit_per_sec_at_100k_tps` are
///   arithmetic derived from the sizes and any caller-supplied rate.
///   They are a model, not a measurement of any running pipeline: they
///   assume perfect parallel verification, exclude networking overhead,
///   transaction decoding, execution, and state access, and therefore
///   understate real cost.
#[derive(Debug, Clone, PartialEq)]
pub struct PqPipelineCost {
    pub scheme: String,
    pub signature_bytes: usize,
    pub public_key_bytes: usize,
    /// Caller-supplied measured single-thread verifications per second.
    /// `None` means not measured; a non-positive or non-finite input is
    /// also reported as `None`, never as a usable rate.
    pub verify_per_sec_single_thread: Option<f64>,
    /// Model: `100_000 / verify_per_sec_single_thread`. `None` when no
    /// measured rate was supplied, so the core cost is honestly unknown.
    pub verify_cores_at_100k_tps: Option<f64>,
    /// Model: `(base_tx_bytes + signature_bytes) * 100_000 * 8 / 1e6`
    /// Mbit/s received by one validator at 100,000 TPS. The public key
    /// is not counted, matching [`wire_bytes_per_tx`]: the validator is
    /// assumed to already know the signer's public key.
    pub wire_mbit_per_sec_at_100k_tps: f64,
    /// Whether this scheme may authorize transaction admission.
    /// Ed25519 (the current classical baseline) is `true`. The
    /// post-quantum schemes are `false`: study only, not wired into
    /// authorization, and this flag must stay `false` until the
    /// blockers in `docs/SECURITY-MODEL.md` (audit, final standard for
    /// Falcon, key management, transaction format) are resolved.
    pub admission_authorized: bool,
}

fn pipeline_cost(
    scheme: &str,
    signature_bytes: usize,
    public_key_bytes: usize,
    measured_verify_per_sec: Option<f64>,
    base_tx_bytes: usize,
    admission_authorized: bool,
) -> PqPipelineCost {
    // Only a real, positive, finite measurement counts as a rate.
    let rate = measured_verify_per_sec.filter(|r| r.is_finite() && *r > 0.0);
    PqPipelineCost {
        scheme: scheme.to_string(),
        signature_bytes,
        public_key_bytes,
        verify_per_sec_single_thread: rate,
        verify_cores_at_100k_tps: rate.map(|r| 100_000.0 / r),
        wire_mbit_per_sec_at_100k_tps: (base_tx_bytes as f64 + signature_bytes as f64)
            * 100_000.0
            * 8.0
            / 1e6,
        admission_authorized,
    }
}

/// Authorization-pipeline cost model at 100,000 TPS for the Ed25519
/// baseline, ML-DSA-44, and Falcon-512, in that order.
///
/// `base_tx_bytes` is the transaction size before the one signature
/// counted here. Each `measured_*_per_sec` argument is `Some` only when
/// the caller actually measured that scheme on some machine; pass
/// `None` to keep the core cost honestly unknown. This function
/// measures nothing itself and authorizes nothing: the post-quantum
/// rows always have `admission_authorized: false`.
pub fn pq_pipeline_costs(
    measured_ed25519_per_sec: Option<f64>,
    measured_mldsa44_per_sec: Option<f64>,
    measured_falcon512_per_sec: Option<f64>,
    base_tx_bytes: usize,
) -> Vec<PqPipelineCost> {
    vec![
        pipeline_cost(
            "Ed25519",
            ED25519_SIGNATURE_BYTES,
            ED25519_PUBLIC_KEY_BYTES,
            measured_ed25519_per_sec,
            base_tx_bytes,
            true,
        ),
        pipeline_cost(
            "ML-DSA-44",
            MLDSA44_SIGNATURE_BYTES,
            MLDSA44_PUBLIC_KEY_BYTES,
            measured_mldsa44_per_sec,
            base_tx_bytes,
            false,
        ),
        pipeline_cost(
            "Falcon-512",
            FALCON512_SIGNATURE_BYTES,
            FALCON512_PUBLIC_KEY_BYTES,
            measured_falcon512_per_sec,
            base_tx_bytes,
            false,
        ),
    ]
}

/// Human-readable rendering of [`pq_pipeline_costs`] with honest labels:
/// measured rates are marked caller-supplied, wire/core numbers are
/// marked as model arithmetic, missing rates are stated as not
/// measured, and post-quantum rows are stated as study only.
pub fn pq_pipeline_costs_human(costs: &[PqPipelineCost]) -> String {
    let mut out = String::from(
        "Authorization pipeline cost at 100,000 TPS, one signature per transaction \
         (model arithmetic, not a TPS measurement):\n",
    );
    for cost in costs {
        let verify = match cost.verify_per_sec_single_thread {
            Some(rate) => {
                format!("{rate:.0} verify/sec single-thread (caller-supplied measurement)")
            }
            None => "verify rate not measured".to_string(),
        };
        let cores = match cost.verify_cores_at_100k_tps {
            Some(cores) => {
                format!("{cores:.2} verify cores at 100k TPS (model: 100,000 / measured rate)")
            }
            None => "verify cores unknown (no measured rate)".to_string(),
        };
        let admission = if cost.admission_authorized {
            "authorized for admission (classical baseline)"
        } else {
            "NOT authorized for admission - study only"
        };
        out.push_str(&format!(
            "- {}: signature {} B, public key {} B; {}; {}; \
             wire {:.1} Mbit/s at 100k TPS (model: (base + signature) x 100,000 x 8 / 1e6); {}\n",
            cost.scheme,
            cost.signature_bytes,
            cost.public_key_bytes,
            verify,
            cores,
            cost.wire_mbit_per_sec_at_100k_tps,
            admission,
        ));
    }
    out.push_str(
        "Wire and core numbers exclude networking overhead, decoding, execution, and \
         state access, so real cost is higher. Public key bytes are not in the wire \
         number (validator assumed to already know the key). Post-quantum rows do not \
         authorize transactions.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_have_verified_sizes_and_no_fake_measurement() {
        let reports = pq_reports();
        assert_eq!(reports.len(), 2);

        assert_eq!(reports[0].scheme, "ML-DSA-44");
        assert_eq!(reports[0].public_key_bytes, 1312);
        assert_eq!(reports[0].signature_bytes, 2420);
        assert_eq!(reports[0].measured_verify_per_sec, None);

        assert_eq!(reports[1].scheme, "Falcon-512");
        assert_eq!(reports[1].public_key_bytes, 897);
        assert_eq!(reports[1].signature_bytes, 666);
        assert_eq!(reports[1].measured_verify_per_sec, None);
    }

    #[test]
    fn wire_bytes_adds_one_signature() {
        assert_eq!(wire_bytes_per_tx("ML-DSA-44", 200), Some(2620));
        assert_eq!(wire_bytes_per_tx("Falcon-512", 200), Some(866));
        assert_eq!(wire_bytes_per_tx("fn-dsa-512", 200), Some(866));
        assert_eq!(wire_bytes_per_tx("Ed25519", 200), None);
        assert_eq!(wire_bytes_per_tx("", 200), None);
        assert_eq!(wire_bytes_per_tx("ML-DSA-44", usize::MAX), None);
    }

    #[test]
    fn mldsa44_sign_verify_and_invalid_signature() {
        use ml_dsa::{KeyExport, SignatureEncoding, Verifier};

        let fixture = mldsa44_fixture();
        assert_eq!(fixture.verifying_key.to_bytes().len(), 1312);
        assert_eq!(fixture.signature.to_bytes().len(), 2420);

        // Valid signature verifies.
        assert!(
            fixture
                .verifying_key
                .verify(STUDY_MESSAGE, &fixture.signature)
                .is_ok()
        );
        // Same signature over a different message must not verify.
        assert!(
            fixture
                .verifying_key
                .verify(b"a different message", &fixture.signature)
                .is_err()
        );
        // A tampered signature must be rejected, either at decode time or
        // at verification time.
        let mut tampered = fixture.signature.to_bytes().to_vec();
        tampered[100] ^= 0x01;
        if let Ok(bad) = ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(&tampered[..]) {
            assert!(fixture.verifying_key.verify(STUDY_MESSAGE, &bad).is_err());
        }
    }

    #[test]
    fn falcon512_sign_verify_and_invalid_signature() {
        use fn_dsa::{DOMAIN_NONE, HASH_ID_RAW, VerifyingKey};

        let fixture = falcon512_fixture().expect("falcon fixture");
        assert_eq!(fixture.signature.len(), 666);

        // Valid signature verifies.
        assert!(fixture.verifying_key.verify(
            &fixture.signature,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            STUDY_MESSAGE
        ));
        // Same signature over a different message must not verify.
        assert!(!fixture.verifying_key.verify(
            &fixture.signature,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            b"a different message"
        ));
        // A tampered signature must not verify.
        let mut tampered = fixture.signature.clone();
        tampered[100] ^= 0x01;
        assert!(!fixture.verifying_key.verify(
            &tampered,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            STUDY_MESSAGE
        ));
    }

    #[test]
    fn measure_functions_return_real_positive_rates() {
        assert_eq!(measure_mldsa44_verify(0), None);
        assert_eq!(measure_falcon512_verify(0), None);

        let mldsa = measure_mldsa44_verify(5).expect("mldsa measurement");
        assert!(mldsa > 0.0 && mldsa.is_finite());
        let falcon = measure_falcon512_verify(5).expect("falcon measurement");
        assert!(falcon > 0.0 && falcon.is_finite());
    }

    #[test]
    fn pipeline_costs_sizes_wire_and_admission() {
        // Base 200 B: wire = (200 + signature) * 100_000 * 8 / 1e6
        //             = (200 + signature) * 0.8 Mbit/s.
        let costs = pq_pipeline_costs(None, None, None, 200);
        assert_eq!(costs.len(), 3);

        assert_eq!(costs[0].scheme, "Ed25519");
        assert_eq!(costs[0].signature_bytes, 64);
        assert_eq!(costs[0].public_key_bytes, 32);
        assert!((costs[0].wire_mbit_per_sec_at_100k_tps - 211.2).abs() < 1e-9);
        assert!(costs[0].admission_authorized);

        assert_eq!(costs[1].scheme, "ML-DSA-44");
        assert_eq!(costs[1].signature_bytes, 2420);
        assert_eq!(costs[1].public_key_bytes, 1312);
        assert!((costs[1].wire_mbit_per_sec_at_100k_tps - 2096.0).abs() < 1e-9);
        assert!(!costs[1].admission_authorized);

        assert_eq!(costs[2].scheme, "Falcon-512");
        assert_eq!(costs[2].signature_bytes, 666);
        assert_eq!(costs[2].public_key_bytes, 897);
        assert!((costs[2].wire_mbit_per_sec_at_100k_tps - 692.8).abs() < 1e-9);
        assert!(!costs[2].admission_authorized);
    }

    #[test]
    fn pipeline_cores_come_from_measured_rates_only() {
        // Cores = 100_000 / rate: 50k -> 2, 10k -> 10, 25k -> 4.
        let costs = pq_pipeline_costs(Some(50_000.0), Some(10_000.0), Some(25_000.0), 0);
        assert_eq!(costs[0].verify_per_sec_single_thread, Some(50_000.0));
        assert_eq!(costs[0].verify_cores_at_100k_tps, Some(2.0));
        assert_eq!(costs[1].verify_per_sec_single_thread, Some(10_000.0));
        assert_eq!(costs[1].verify_cores_at_100k_tps, Some(10.0));
        assert_eq!(costs[2].verify_per_sec_single_thread, Some(25_000.0));
        assert_eq!(costs[2].verify_cores_at_100k_tps, Some(4.0));
        // Signature-only wire at base 0: 64 * 0.8 = 51.2 Mbit/s.
        assert!((costs[0].wire_mbit_per_sec_at_100k_tps - 51.2).abs() < 1e-9);
    }

    #[test]
    fn pipeline_unmeasured_or_invalid_rates_stay_unknown() {
        let costs = pq_pipeline_costs(None, Some(0.0), Some(f64::INFINITY), 200);
        for cost in &costs {
            assert_eq!(cost.verify_per_sec_single_thread, None);
            assert_eq!(cost.verify_cores_at_100k_tps, None);
            // Wire arithmetic does not need a rate and is still reported.
            assert!(cost.wire_mbit_per_sec_at_100k_tps > 0.0);
        }
        let nan = pq_pipeline_costs(Some(f64::NAN), Some(-1.0), None, 200);
        assert_eq!(nan[0].verify_per_sec_single_thread, None);
        assert_eq!(nan[1].verify_per_sec_single_thread, None);
    }

    #[test]
    fn pipeline_human_labels_are_honest() {
        let text = pq_pipeline_costs_human(&pq_pipeline_costs(None, Some(10_000.0), None, 200));
        assert!(text.contains("model arithmetic, not a TPS measurement"));
        assert!(text.contains("Ed25519"));
        assert!(text.contains("authorized for admission (classical baseline)"));
        assert!(text.contains("ML-DSA-44"));
        assert!(text.contains("caller-supplied measurement"));
        assert!(text.contains("10.00 verify cores"));
        assert!(text.contains("Falcon-512"));
        assert!(text.contains("verify rate not measured"));
        assert!(text.contains("verify cores unknown"));
        assert_eq!(
            text.matches("NOT authorized for admission - study only")
                .count(),
            2
        );
        assert!(text.contains("do not authorize transactions"));
    }

    /// Throughput measurement for docs/SECURITY-MODEL.md. Ignored by default
    /// because it is a benchmark, not a correctness test. Run with:
    /// `cargo test --release -p shc-oracle pq::tests::print_verify_throughput -- --ignored --nocapture`
    #[test]
    #[ignore = "benchmark; run explicitly in release mode"]
    fn print_verify_throughput() {
        let mldsa = measure_mldsa44_verify(2000).expect("mldsa measurement");
        let falcon = measure_falcon512_verify(20000).expect("falcon measurement");
        println!("ML-DSA-44 verify/sec (single thread): {mldsa:.0}");
        println!("Falcon-512 verify/sec (single thread): {falcon:.0}");
    }
}
