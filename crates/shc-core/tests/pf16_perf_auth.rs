//! Signed-pipeline authorization profile + scheduler
//! hot-account revisit.
//!
//! Correctness (always run): batch verdicts identical to sequential
//! `authorize` (variant + index + order) on adversarial inputs —
//! invalid, zero, malleated `s + L`, small-order/weak signer key,
//! duplicate signer, missing signature, mutated structured fields,
//! transplanted wire bytes — at worker counts that exercise both
//! the sequential and parallel structural paths, plus a large
//! batch (> parallel-structural threshold) with failures scattered
//! across grains. Scheduler: pure-hot plan is the forced serial
//! chain (waves == n, no scheduler can beat it), plans validate
//! and outcomes match greedy on hot shapes.
//!
//! Bench (`--ignored --nocapture`, release): same workload before
//! and after the change, median of rounds, clone/setup
//! excluded. Shapes: 4096 one-signer legacy txs, distinct signer
//! per tx (signed-bench shape) / repeated fee payer / exact
//! duplicates, workers 1 and 4; raw strict checks (no structural
//! phase) and sequential `authorize` as profile references; plus
//! `plan_adaptive` planning time on hot / hot-burst / independent
//! / mixed / read-heavy shapes. Local synthetic numbers only.
//! No 100K claim: every unique check still runs `verify_strict`.

use shc_core::auth::{AuthError, authorize, authorize_batch, sign_message, verify_signature};
use shc_core::auth_batch::{
    SignatureCheck, authorize_batch_strict, verify_signatures_strict_batch,
};
use shc_core::scheduler_adaptive::{
    AdaptiveConfig, Strategy, plan_adaptive, plan_greedy_model, simulate_outcomes, validate_plan,
    workload_hot, workload_hot_burst, workload_independent, workload_mixed, workload_read_heavy,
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
    bytes[8] = 0xB3;
    bytes
}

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
fn pf16_batch_equals_sequential_adversarial() {
    let mut invalid = tx_for_id(101, None);
    invalid.signatures[0][10] ^= 0xFF;
    let mut zero = tx_for_id(102, None);
    zero.signatures[0] = [0u8; 64];
    let mut malleated = tx_for_id(103, None);
    malleated.signatures[0] = malleate(&malleated.signatures[0]);
    let mut mutated = tx_for_id(104, None);
    mutated.message.instructions[0].data = vec![7, 7, 7];
    let mut wire_transplant = tx_for_id(105, None);
    wire_transplant.wire_bytes = tx_for_id(106, None).wire_bytes;
    let mut missing = tx_for_id(107, None);
    missing.signatures.clear();
    // Small-order (identity) signer key: parses, verify_strict
    // rejects as weak. Signature is whatever a real signer made;
    // verdict must match sequential exactly.
    let mut weak_key = tx_for_id(108, None);
    let mut identity = [0u8; 32];
    identity[0] = 1;
    weak_key.message.account_keys[0] = identity;
    // Re-encode message/wire so only the key is weak, not the
    // signed-bytes binding.
    weak_key.message.message_bytes = encode_legacy_message(
        &weak_key.message.header,
        &weak_key.message.account_keys,
        &weak_key.message.recent_blockhash,
        &weak_key.message.instructions,
    );
    weak_key.wire_bytes = encode_transaction(&weak_key.signatures, &weak_key.message.message_bytes);

    let batch = vec![
        tx_for_id(1, None),
        invalid,
        zero,
        malleated,
        mutated,
        wire_transplant,
        missing,
        weak_key,
        tx_for_id(1, None), // exact duplicate of #0
        tx_for_id(2, None),
    ];
    let expected = summarize(batch.iter().cloned().map(authorize).collect());
    assert_eq!(expected[1], Err(AuthError::InvalidSignature { index: 0 }));
    assert_eq!(expected[2], Err(AuthError::InvalidSignature { index: 0 }));
    assert_eq!(expected[3], Err(AuthError::InvalidSignature { index: 0 }));
    assert_eq!(expected[4], Err(AuthError::InconsistentSignedBytes));
    assert_eq!(expected[5], Err(AuthError::InconsistentSignedBytes));
    assert_eq!(expected[6], Err(AuthError::MissingSignature { index: 0 }));
    assert!(expected[7].is_err(), "weak key must not authorize");
    assert!(expected[0].is_ok() && expected[8].is_ok() && expected[9].is_ok());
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
    // Direct strict verify still rejects malleated / zero.
    let (sig, key) = sign_message(&seed_for(9), b"pf16");
    assert!(verify_signature(&key, &sig, b"pf16"));
    assert!(!verify_signature(&key, &malleate(&sig), b"pf16"));
    assert!(!verify_signature(&key, &[0u8; 64], b"pf16"));
}

#[test]
fn pf16_large_batch_failures_scattered_across_grains() {
    // 1024 txs: above any parallel-structural threshold, failures
    // of each class scattered so grains mix pass/fail. Batch must
    // equal sequential verdict-for-verdict at workers 4.
    let mut batch: Vec<SanitizedTransaction> = (0..1024u64).map(|i| tx_for_id(i, None)).collect();
    for (pos, kind) in [
        (0usize, 0u8),
        (255, 1),
        (256, 2),
        (511, 3),
        (512, 0),
        (777, 1),
        (1023, 2),
    ] {
        match kind {
            0 => batch[pos].signatures[0][3] ^= 1,
            1 => batch[pos].message.instructions[0].data = vec![1, 2],
            2 => batch[pos].wire_bytes[10] ^= 1,
            _ => batch[pos].signatures[0] = malleate(&batch[pos].signatures[0]),
        }
    }
    let expected = summarize(batch.iter().cloned().map(authorize).collect());
    assert_eq!(expected.iter().filter(|r| r.is_err()).count(), 7);
    for workers in [1usize, 4] {
        assert_eq!(
            summarize(authorize_batch_strict(batch.clone(), workers)),
            expected,
            "w={workers}"
        );
    }
}

#[test]
fn pf16_scheduler_hot_account_revisit() {
    let cfg = AdaptiveConfig {
        workers: 4,
        hot_write_threshold: None,
    };
    // Pure hot: chain length n is the lower bound for every
    // scheduler; adaptive must tie greedy, via the serial lane.
    let hot = workload_hot(512);
    let plan = plan_adaptive(&hot, cfg);
    assert_eq!(plan.strategy, Strategy::SerialHotLane);
    assert_eq!(plan.waves.len(), 512);
    assert_eq!(plan.lower_bound_waves, 512);
    assert_eq!(plan_greedy_model(&hot, 4).len(), 512);
    assert!(validate_plan(&hot, &plan.waves, 4));

    for (name, txs) in [
        ("hot_burst", workload_hot_burst(410)),
        ("independent", workload_independent(1024)),
        ("mixed", workload_mixed(1024, 99)),
        ("read_heavy", workload_read_heavy(1024)),
    ] {
        let plan = plan_adaptive(&txs, cfg);
        let greedy = plan_greedy_model(&txs, 4);
        assert!(
            plan.waves.len() <= greedy.len(),
            "{name}: adaptive {} > greedy {}",
            plan.waves.len(),
            greedy.len()
        );
        assert!(validate_plan(&txs, &plan.waves, 4), "{name} invalid plan");
        assert_eq!(
            simulate_outcomes(&txs, &plan.waves),
            simulate_outcomes(&txs, &greedy),
            "{name} outcomes diverge"
        );
    }
}

// ---- Bench harness (ignored; release) ----

fn median(mut durations: Vec<Duration>) -> Duration {
    durations.sort();
    durations[durations.len() / 2]
}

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
    let secs = median(durations).as_secs_f64();
    println!(
        "pf16 {label}: {:.0} tx/s ({:.1} us/tx wall, median of {rounds}, workers={workers})",
        template.len() as f64 / secs,
        secs * 1e6 / template.len() as f64
    );
}

#[test]
#[ignore = "bench: run release with --ignored --nocapture"]
fn pf16_bench() {
    const N: u64 = 4096;
    let distinct: Vec<SanitizedTransaction> = (0..N).map(|i| tx_for_id(i, None)).collect();
    let repeated: Vec<SanitizedTransaction> = (0..N)
        .map(|i| tx_for_id(i, Some(seed_for(777_000))))
        .collect();
    let duplicates: Vec<SanitizedTransaction> = (0..N).map(|_| tx_for_id(42, None)).collect();
    println!(
        "pf16 message_bytes={} wire_bytes={}",
        distinct[0].message.message_bytes.len(),
        distinct[0].wire_bytes.len()
    );

    // Profile references: sequential authorize (structural+verify
    // on one thread) and raw strict checks (verify only, no
    // structural/wire phase) on the distinct shape.
    {
        let mut durations = Vec::new();
        for _ in 0..3 {
            let batch = distinct.clone();
            let start = Instant::now();
            let results: Vec<_> = batch.into_iter().map(authorize).collect();
            durations.push(start.elapsed());
            assert!(results.iter().all(|r| r.is_ok()));
        }
        let secs = median(durations).as_secs_f64();
        println!(
            "pf16 sequential_authorize distinct: {:.0} tx/s ({:.1} us/tx)",
            N as f64 / secs,
            secs * 1e6 / N as f64
        );
    }
    for workers in [1usize, 4] {
        let checks: Vec<SignatureCheck<'_>> = distinct
            .iter()
            .map(|tx| SignatureCheck {
                key: tx.message.account_keys[0],
                signature: tx.signatures[0],
                message: &tx.message.message_bytes,
            })
            .collect();
        let mut durations = Vec::new();
        for _ in 0..5 {
            let start = Instant::now();
            let verdicts = verify_signatures_strict_batch(&checks, workers);
            durations.push(start.elapsed());
            assert!(verdicts.iter().all(|&ok| ok));
        }
        let secs = median(durations).as_secs_f64();
        println!(
            "pf16 raw_strict_checks distinct: {:.0} checks/s ({:.1} us/check wall, workers={workers})",
            N as f64 / secs,
            secs * 1e6 / N as f64
        );
    }

    // Interleaved ABBA: raw checks vs full authorize_batch on the
    // distinct shape, alternating order per round so contention
    // drift hits both sides. The gap is the structural + wire +
    // presented-check bookkeeping share.
    {
        let checks: Vec<SignatureCheck<'_>> = distinct
            .iter()
            .map(|tx| SignatureCheck {
                key: tx.message.account_keys[0],
                signature: tx.signatures[0],
                message: &tx.message.message_bytes,
            })
            .collect();
        let (mut raw_times, mut batch_times) = (Vec::new(), Vec::new());
        for round in 0..6 {
            let raw = |times: &mut Vec<Duration>| {
                let start = Instant::now();
                let verdicts = verify_signatures_strict_batch(&checks, 4);
                times.push(start.elapsed());
                assert!(verdicts.iter().all(|&ok| ok));
            };
            let batch = |times: &mut Vec<Duration>| {
                let input = distinct.clone();
                let start = Instant::now();
                let results = authorize_batch(input, 4);
                times.push(start.elapsed());
                assert!(results.iter().all(|r| r.is_ok()));
            };
            if round % 2 == 0 {
                raw(&mut raw_times);
                batch(&mut batch_times);
            } else {
                batch(&mut batch_times);
                raw(&mut raw_times);
            }
        }
        let (raw_secs, batch_secs) = (
            median(raw_times).as_secs_f64(),
            median(batch_times).as_secs_f64(),
        );
        println!(
            "pf16 interleaved distinct w4: raw {:.0} checks/s, authorize_batch {:.0} tx/s, \
             batch/raw time ratio {:.3}",
            N as f64 / raw_secs,
            N as f64 / batch_secs,
            batch_secs / raw_secs
        );
    }

    for workers in [1usize, 4] {
        bench_batch("authorize_batch distinct", &distinct, workers, 5);
        bench_batch("authorize_batch repeated_payer", &repeated, workers, 5);
        bench_batch("authorize_batch duplicates", &duplicates, workers, 5);
    }

    // Scheduler planning (workers=4 to match auth bench).
    let cfg = AdaptiveConfig {
        workers: 4,
        hot_write_threshold: None,
    };
    for (name, txs) in [
        ("hot", workload_hot(4096)),
        ("hot_burst", workload_hot_burst(410)),
        ("independent", workload_independent(4096)),
        ("mixed", workload_mixed(4096, 99)),
        ("read_heavy", workload_read_heavy(4096)),
    ] {
        let mut durations = Vec::new();
        let mut waves = 0;
        for _ in 0..11 {
            let start = Instant::now();
            let plan = plan_adaptive(&txs, cfg);
            durations.push(start.elapsed());
            waves = plan.waves.len();
            black_box(plan.waves.len());
        }
        let greedy_waves = plan_greedy_model(&txs, 4).len();
        println!(
            "pf16 plan_adaptive {name}: txs={} waves={waves} greedy_waves={greedy_waves} \
             planning median {:.3} ms",
            txs.len(),
            median(durations).as_secs_f64() * 1e3
        );
    }
}
