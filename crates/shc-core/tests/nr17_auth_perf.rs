//! Authorization bottleneck / signed throughput.
//!
//! Correctness: strict verdicts (invalid, zero, malleated `s + L`,
//! wrong-message/key signatures rejected; batch == sequential,
//! including error variant/index) on every path this track touches.
//!
//! Bench (`--ignored --nocapture`, release): exact workloads below,
//! median of interleaved rounds, clone/setup excluded. Shapes:
//! distinct signer per tx (signed-bench shape), repeated fee payer
//! with distinct messages, exact duplicates, and the v1-shaped raw
//! check batch (old simulated algorithm: static contiguous chunks +
//! per-check `verify_signature` key re-parse; new: strict batch
//! engine with dedup + per-worker key cache + dynamic grains).
//! No 100K claim: `verify_strict` itself is the floor without the
//! ed25519-dalek `batch` feature (Cargo.toml, outside this track).

use shc_core::auth::{AuthError, authorize, authorize_batch, sign_message, verify_signature};
use shc_core::auth_batch::{
    SignatureCheck, authorize_batch_strict, verify_signatures_strict_batch,
    verify_signatures_strict_batch_report,
};
use shc_core::types::AccountId;
use shc_core::wire::{
    CompiledInstruction, MessageHeader, MessageVersion, SanitizedMessage, SanitizedTransaction,
    encode_legacy_message, encode_transaction,
};
use std::hint::black_box;
use std::time::{Duration, Instant};

fn seed_for(id: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&id.to_le_bytes());
    bytes[8] = 0xA7;
    bytes
}

/// One-signer legacy tx; `signer_seed` overrides the distinct signer.
fn tx_for_id(id: u64, signer_seed: Option<[u8; 32]>) -> SanitizedTransaction {
    let seed_bytes = signer_seed.unwrap_or_else(|| seed_for(id));
    let (_, key) = sign_message(&seed_bytes, b"");
    let account_keys = vec![key, [0xEE; 32]];
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let instructions = vec![CompiledInstruction {
        program_id_index: 1,
        account_indices: vec![0],
        data: vec![9],
    }];
    let mut recent_blockhash = [0u8; 32];
    recent_blockhash[..8].copy_from_slice(&id.to_le_bytes());
    let message_bytes =
        encode_legacy_message(&header, &account_keys, &recent_blockhash, &instructions);
    let (signature, _) = sign_message(&seed_bytes, &message_bytes);
    let signatures = vec![signature];
    let wire_bytes = encode_transaction(&signatures, &message_bytes);
    SanitizedTransaction {
        signatures,
        message: SanitizedMessage {
            header,
            account_keys,
            recent_blockhash,
            instructions,
            address_lookups: Vec::new(),
            message_bytes,
            version: MessageVersion::Legacy,
        },
        wire_bytes,
    }
}

fn multi_signer_tx(seeds: &[u8]) -> SanitizedTransaction {
    let account_keys: Vec<AccountId> = seeds
        .iter()
        .map(|&n| sign_message(&[n; 32], b"").1)
        .chain(std::iter::once([0xEE; 32]))
        .collect();
    let header = MessageHeader {
        num_required_signatures: seeds.len() as u8,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let instructions = vec![CompiledInstruction {
        program_id_index: (account_keys.len() - 1) as u8,
        account_indices: vec![0],
        data: vec![1, 2, 3],
    }];
    let recent_blockhash = [7u8; 32];
    let message_bytes =
        encode_legacy_message(&header, &account_keys, &recent_blockhash, &instructions);
    let signatures: Vec<[u8; 64]> = seeds
        .iter()
        .map(|&n| sign_message(&[n; 32], &message_bytes).0)
        .collect();
    let wire_bytes = encode_transaction(&signatures, &message_bytes);
    SanitizedTransaction {
        signatures,
        message: SanitizedMessage {
            header,
            account_keys,
            recent_blockhash,
            instructions,
            address_lookups: Vec::new(),
            message_bytes,
            version: MessageVersion::Legacy,
        },
        wire_bytes,
    }
}

fn malleate(signature: &[u8; 64]) -> [u8; 64] {
    const L_LE: [u8; 32] = [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut out = *signature;
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = out[32 + i] as u16 + L_LE[i] as u16 + carry;
        out[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    out
}

fn summarize(
    results: Vec<Result<shc_core::auth::AuthorizedTransaction, AuthError>>,
) -> Vec<Result<Vec<AccountId>, AuthError>> {
    results
        .into_iter()
        .map(|r| r.map(|a| a.signers().to_vec()))
        .collect()
}

#[test]
fn nr17_invalid_signatures_rejected_every_path() {
    // Direct strict verify: flipped, zero, malleated, wrong message/key.
    let (signature, key) = sign_message(&seed_for(42), b"nr17 message");
    assert!(verify_signature(&key, &signature, b"nr17 message"));
    let mut flipped = signature;
    flipped[10] ^= 0xFF;
    assert!(!verify_signature(&key, &flipped, b"nr17 message"));
    assert!(!verify_signature(&key, &[0u8; 64], b"nr17 message"));
    assert!(!verify_signature(
        &key,
        &malleate(&signature),
        b"nr17 message"
    ));
    assert!(!verify_signature(&key, &signature, b"nr17 messagf"));
    let (_, other_key) = sign_message(&seed_for(43), b"");
    assert!(!verify_signature(&other_key, &signature, b"nr17 message"));

    // Raw strict batch: invalid indices identified exactly, valid
    // neighbours (incl. exact duplicates of a valid and of an
    // invalid check) unaffected, any worker count.
    let messages: Vec<Vec<u8>> = (0..64u64)
        .map(|i| format!("nr17-check-{i}").into_bytes())
        .collect();
    let mut sigs: Vec<[u8; 64]> = Vec::new();
    let mut keys: Vec<AccountId> = Vec::new();
    for (i, message) in messages.iter().enumerate() {
        let (sig, k) = sign_message(&seed_for(i as u64), message);
        sigs.push(sig);
        keys.push(k);
    }
    sigs[5][0] ^= 1; // invalid
    sigs[17] = malleate(&sigs[17]); // malleated
    sigs[33] = [0u8; 64]; // zero
    // Exact duplicates appended: of valid #0 and invalid #5.
    let mut all_messages = messages.clone();
    all_messages.push(messages[0].clone());
    all_messages.push(messages[5].clone());
    sigs.push(sigs[0]);
    keys.push(keys[0]);
    sigs.push(sigs[5]);
    keys.push(keys[5]);
    let checks: Vec<SignatureCheck<'_>> = (0..all_messages.len())
        .map(|i| SignatureCheck {
            key: keys[i],
            signature: sigs[i],
            message: &all_messages[i],
        })
        .collect();
    for workers in [1usize, 2, 4] {
        let report = verify_signatures_strict_batch_report(&checks, workers);
        assert_eq!(report.invalid_indices, vec![5, 17, 33, 65], "w={workers}");
        assert_eq!(report.verdicts.iter().filter(|&&ok| ok).count(), 62);
        assert_eq!(
            verify_signatures_strict_batch(&checks, workers),
            report.verdicts
        );
    }
}

#[test]
fn nr17_batch_equals_sequential_mixed_workload() {
    let mut invalid_second = multi_signer_tx(&[31, 32, 33]);
    invalid_second.signatures[1][3] ^= 0x80;
    let mut malleated = tx_for_id(7, None);
    malleated.signatures[0] = malleate(&malleated.signatures[0]);
    let mut zero = tx_for_id(8, None);
    zero.signatures[0] = [0u8; 64];
    let repeated = [9u8; 32];
    let batch = vec![
        tx_for_id(1, None),
        multi_signer_tx(&[21, 22]),
        invalid_second,
        tx_for_id(2, Some(repeated)),
        tx_for_id(3, Some(repeated)),
        tx_for_id(1, None), // exact duplicate of #0
        malleated,
        zero,
        multi_signer_tx(&[41, 42, 43, 44]),
    ];
    let expected = summarize(batch.iter().cloned().map(authorize).collect());
    assert_eq!(
        expected[2],
        Err(AuthError::InvalidSignature { index: 1 }),
        "first failing signer decides"
    );
    assert_eq!(expected[6], Err(AuthError::InvalidSignature { index: 0 }));
    assert_eq!(expected[7], Err(AuthError::InvalidSignature { index: 0 }));
    for workers in [1usize, 2, 4, 8] {
        assert_eq!(
            summarize(authorize_batch(batch.clone(), workers)),
            expected,
            "authorize_batch w={workers}"
        );
        assert_eq!(
            summarize(authorize_batch_strict(batch.clone(), workers)),
            expected,
            "authorize_batch_strict w={workers}"
        );
    }
}

// ---- Bench harness (ignored; release) ----

fn median(mut durations: Vec<Duration>) -> Duration {
    durations.sort();
    durations[durations.len() / 2]
}

/// Median tx/s over `rounds` runs; workload cloned outside timing.
fn bench_batch(label: &str, template: &[SanitizedTransaction], workers: usize, rounds: usize) {
    let mut durations = Vec::new();
    for _ in 0..rounds {
        let batch = template.to_vec();
        let start = Instant::now();
        let results = authorize_batch(batch, workers);
        durations.push(start.elapsed());
        assert!(results.iter().all(|r| r.is_ok()));
        black_box(results.len());
    }
    let tps = template.len() as f64 / median(durations).as_secs_f64();
    println!("nr17 {label}: {tps:.0} tx/s (median of {rounds}, workers={workers})");
}

/// Simulated OLD v1 authorization core: static contiguous chunks,
/// per-check `verify_signature` (key re-parsed every check, no
/// dedup, no cache). This is the algorithm pipeline's v1 stage
/// used before; kept here only as the A/B baseline.
fn old_v1_style(checks: &[SignatureCheck<'_>], workers: usize) -> Vec<bool> {
    if workers <= 1 || checks.len() < 256 {
        return checks
            .iter()
            .map(|c| verify_signature(&c.key, &c.signature, c.message))
            .collect();
    }
    let chunk = checks.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let handles: Vec<_> = checks
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    part.iter()
                        .map(|c| verify_signature(&c.key, &c.signature, c.message))
                        .collect::<Vec<bool>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    })
}

#[test]
#[ignore = "bench: run release with --ignored --nocapture"]
fn nr17_bench_auth_throughput() {
    let n = 4096u64;
    let distinct: Vec<SanitizedTransaction> = (0..n).map(|id| tx_for_id(id, None)).collect();
    let repeated: Vec<SanitizedTransaction> =
        (0..n).map(|id| tx_for_id(id, Some([9u8; 32]))).collect();
    let duplicates: Vec<SanitizedTransaction> = (0..n).map(|_| distinct[0].clone()).collect();

    bench_batch("legacy distinct-signer 4096", &distinct, 4, 7);
    bench_batch("legacy distinct-signer 4096", &distinct, 1, 5);
    bench_batch("legacy repeated-payer 4096", &repeated, 4, 7);
    bench_batch("legacy duplicate-tx 4096", &duplicates, 4, 7);

    // Sequential authorize baseline, distinct shape.
    let mut durations = Vec::new();
    for _ in 0..3 {
        let batch = distinct.clone();
        let start = Instant::now();
        let ok = batch
            .into_iter()
            .map(authorize)
            .filter(|r| r.is_ok())
            .count();
        durations.push(start.elapsed());
        assert_eq!(ok, n as usize);
    }
    println!(
        "nr17 legacy distinct-signer 4096 sequential authorize: {:.0} tx/s (median of 3)",
        n as f64 / median(durations).as_secs_f64()
    );

    // Raw-check shapes (v1 stage): old algorithm vs strict batch
    // engine, interleaved ABBA, identical pre-built checks.
    for (label, template) in [("distinct", &distinct), ("repeated-payer", &repeated)] {
        let messages: Vec<&[u8]> = template
            .iter()
            .map(|tx| tx.message.message_bytes.as_slice())
            .collect();
        let checks: Vec<SignatureCheck<'_>> = template
            .iter()
            .zip(&messages)
            .map(|(tx, message)| SignatureCheck {
                key: tx.message.account_keys[0],
                signature: tx.signatures[0],
                message,
            })
            .collect();
        let (mut old_d, mut new_d) = (Vec::new(), Vec::new());
        for round in 0..7 {
            let order: [bool; 2] = if round % 2 == 0 {
                [true, false]
            } else {
                [false, true]
            };
            for old_first in order {
                let start = Instant::now();
                let verdicts = if old_first {
                    old_v1_style(&checks, 4)
                } else {
                    verify_signatures_strict_batch(&checks, 4)
                };
                let elapsed = start.elapsed();
                assert!(verdicts.iter().all(|&ok| ok));
                if old_first {
                    old_d.push(elapsed);
                } else {
                    new_d.push(elapsed);
                }
            }
        }
        let old_tps = n as f64 / median(old_d).as_secs_f64();
        let new_tps = n as f64 / median(new_d).as_secs_f64();
        println!(
            "nr17 raw-check {label} 4096 w=4: old-v1-style {old_tps:.0}/s, \
             strict-batch {new_tps:.0}/s, ratio {:.3}x (median of 7 ABBA)",
            new_tps / old_tps
        );
    }

    // Single-thread strict verify cost (the floor).
    let checks: Vec<SignatureCheck<'_>> = distinct[..512]
        .iter()
        .map(|tx| SignatureCheck {
            key: tx.message.account_keys[0],
            signature: tx.signatures[0],
            message: &tx.message.message_bytes,
        })
        .collect();
    let rounds = 20;
    let start = Instant::now();
    for _ in 0..rounds {
        black_box(
            checks
                .iter()
                .filter(|c| verify_signature(&c.key, &c.signature, c.message))
                .count(),
        );
    }
    let per = start.elapsed().as_secs_f64() / (rounds * checks.len()) as f64;
    println!(
        "nr17 verify_signature {:.2} us/check (single thread, distinct, msg {} bytes)",
        per * 1e6,
        checks[0].message.len()
    );
}
