#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Performance regression harness for the two planning/authorization
//! hot paths: `scheduler_adaptive::plan_adaptive` and
//! `auth_batch` strict batch verification.
//!
//! Honest scope: despite the `devnet_` prefix (kept for consistency
//! with the sibling `devnet_*2.rs` suites), nothing here touches a
//! network or a devnet validator. Workloads are deterministic local
//! synthetic shapes; timings are local wall-clock on whatever machine
//! runs them and prove nothing about devnet/mainnet TPS. The point is
//! before/after comparison of a bounded optimization on identical
//! inputs in the same environment: run the ignored timing test,
//! change code, run it again, compare min/median per shape.
//!
//! Correctness tests in this file run in the normal suite and pin the
//! exact wave counts / verdicts the timing shapes rely on, so a
//! "faster" plan that changes schedule shape or accepts a bad
//! signature fails here even if nobody runs the timer.
//!
//! Timing (release only; debug numbers are meaningless):
//!   cargo test -p shc-core --release --test devnet_perf2 \
//!       measure_devnet_perf2 -- --ignored --nocapture

use shc_core::auth::{sign_message, verify_signature};
use shc_core::auth_batch::{
    SignatureCheck, authorize_batch_strict, first_invalid_signature,
    verify_signatures_strict_batch_report,
};
use shc_core::scheduler_adaptive::{
    AdaptiveConfig, Strategy, TxAccess, plan_adaptive, plan_greedy_model, simulate_outcomes,
    validate_plan, workload_contended_pool, workload_hot, workload_hot_burst, workload_independent,
    workload_mixed, workload_paired_conflicts, workload_read_heavy,
};
use shc_core::types::AccountId;
use shc_core::wire::{
    CompiledInstruction, MessageHeader, MessageVersion, SanitizedMessage, SanitizedTransaction,
    encode_legacy_message, encode_transaction,
};
use std::hint::black_box;
use std::time::{Duration, Instant};

fn cfg(workers: usize) -> AdaptiveConfig {
    AdaptiveConfig {
        workers,
        hot_write_threshold: None,
    }
}

/// The exact shapes the timer measures, with their known wave counts
/// at 8 workers (from the module tests / lower bounds). If an
/// optimization changes any of these numbers it changed semantics,
/// not just speed.
fn scheduler_shapes() -> Vec<(&'static str, Vec<TxAccess>, usize)> {
    vec![
        ("independent_4096", workload_independent(4096), 512),
        ("hot_4096", workload_hot(4096), 4096),
        ("hot_burst_4100", workload_hot_burst(410), 820),
        ("mixed_4096", workload_mixed(4096, 99), 512),
        ("paired_4096", workload_paired_conflicts(2048), 512),
        ("read_heavy_4096", workload_read_heavy(4096), 576),
        ("contended_1024", workload_contended_pool(1024, 64, 11), 128),
        ("independent_32768", workload_independent(32768), 4096),
        ("mixed_32768", workload_mixed(32768, 99), 4096),
    ]
}

#[test]
fn scheduler_shapes_exact_wave_counts_and_valid() {
    for (name, txs, expected_waves) in scheduler_shapes() {
        let plan = plan_adaptive(&txs, cfg(8));
        assert_eq!(plan.waves.len(), expected_waves, "{name}");
        assert!(
            plan.waves.len() >= plan.lower_bound_waves,
            "{name}: below lower bound"
        );
        assert!(validate_plan(&txs, &plan.waves, 8), "{name}: invalid");
        let greedy = plan_greedy_model(&txs, 8);
        assert!(
            plan.waves.len() <= greedy.len(),
            "{name}: worse than greedy"
        );
        assert_eq!(
            simulate_outcomes(&txs, &plan.waves),
            simulate_outcomes(&txs, &greedy),
            "{name}: outcomes differ from greedy"
        );
        // Deterministic: identical input, identical plan.
        assert_eq!(plan, plan_adaptive(&txs, cfg(8)), "{name}");
    }
    // Pure hot must stay on the serial fast path (no graph built).
    assert_eq!(
        plan_adaptive(&workload_hot(512), cfg(8)).strategy,
        Strategy::SerialHotLane
    );
}

// ---------------------------------------------------------------------
// Auth shapes
// ---------------------------------------------------------------------

fn seed32(n: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&n.to_le_bytes());
    seed[8] = 0xA5;
    seed
}

/// `count` checks, each with a distinct signer and message: the shape
/// with no dedup/cache waste to remove, where `verify_strict`
/// dominates and bookkeeping changes should be near-invisible.
fn distinct_checks(count: usize) -> (Vec<[u8; 64]>, Vec<AccountId>, Vec<Vec<u8>>) {
    let mut signatures = Vec::with_capacity(count);
    let mut keys = Vec::with_capacity(count);
    let mut messages = Vec::with_capacity(count);
    for i in 0..count {
        let message = format!("devnet-perf2-check-{i}").into_bytes();
        let (signature, key) = sign_message(&seed32(i as u64 + 1), &message);
        signatures.push(signature);
        keys.push(key);
        messages.push(message);
    }
    (signatures, keys, messages)
}

fn as_checks<'a>(
    signatures: &[[u8; 64]],
    keys: &[AccountId],
    messages: &'a [Vec<u8>],
) -> Vec<SignatureCheck<'a>> {
    signatures
        .iter()
        .zip(keys)
        .zip(messages)
        .map(|((&signature, &key), message)| SignatureCheck {
            key,
            signature,
            message,
        })
        .collect()
}

/// One-signer legacy transaction signed by `seed32(n)`.
fn build_tx(n: u64) -> SanitizedTransaction {
    let (_, key) = sign_message(&seed32(n), b"");
    let account_keys = vec![key, [0xEE; 32]];
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let instructions = vec![CompiledInstruction {
        program_id_index: 1,
        account_indices: vec![0],
        data: vec![1, 2, 3],
    }];
    let recent_blockhash = [7u8; 32];
    let message_bytes =
        encode_legacy_message(&header, &account_keys, &recent_blockhash, &instructions);
    let signatures = vec![sign_message(&seed32(n), &message_bytes).0];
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

#[test]
fn auth_shapes_verdicts_match_sequential_strict() {
    let (mut signatures, keys, messages) = distinct_checks(300);
    // Corrupt a few, duplicate a few (valid and corrupted).
    signatures[7][10] ^= 0xFF;
    signatures[299] = [0u8; 64];
    let mut sigs = signatures.clone();
    let mut ks = keys.clone();
    let mut msgs = messages.clone();
    for i in [0usize, 7, 42, 299] {
        sigs.push(signatures[i]);
        ks.push(keys[i]);
        msgs.push(messages[i].clone());
    }
    let checks = as_checks(&sigs, &ks, &msgs);
    let expected: Vec<bool> = checks
        .iter()
        .map(|c| verify_signature(&c.key, &c.signature, c.message))
        .collect();
    for workers in [1usize, 2, 4] {
        let report = verify_signatures_strict_batch_report(&checks, workers);
        assert_eq!(report.verdicts, expected, "workers={workers}");
        assert_eq!(report.stats.presented_checks, checks.len());
        assert_eq!(
            report.stats.unique_checks + report.stats.duplicate_checks_reused,
            checks.len()
        );
        assert_eq!(report.stats.duplicate_checks_reused, 4);
        let expected_invalid: Vec<usize> = expected
            .iter()
            .enumerate()
            .filter_map(|(i, &ok)| (!ok).then_some(i))
            .collect();
        assert_eq!(report.invalid_indices, expected_invalid);
        assert_eq!(
            first_invalid_signature(&checks, workers),
            expected_invalid.first().copied()
        );
    }

    // authorize_batch_strict: distinct one-signer transactions, one bad.
    let mut txs: Vec<SanitizedTransaction> = (1..=128u64).map(build_tx).collect();
    txs[50].signatures[0][3] ^= 0x01;
    for workers in [1usize, 4] {
        let results = authorize_batch_strict(txs.clone(), workers);
        assert_eq!(results.len(), 128);
        for (i, result) in results.iter().enumerate() {
            assert_eq!(result.is_ok(), i != 50, "workers={workers} tx={i}");
        }
    }
}

// ---------------------------------------------------------------------
// Timing harness (ignored; release only)
// ---------------------------------------------------------------------

fn median(mut values: Vec<Duration>) -> Duration {
    values.sort();
    values[values.len() / 2]
}

/// Time `f` over `rounds` after one warmup; report min and median.
/// Min is the least contention-contaminated sample on a shared VM;
/// median shows the typical case. Neither is a TPS claim.
fn time_shape(label: &str, items: usize, rounds: usize, mut f: impl FnMut() -> usize) {
    black_box(f()); // warmup
    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        let out = black_box(f());
        samples.push(start.elapsed());
        black_box(out);
    }
    let min = *samples.iter().min().unwrap();
    let med = median(samples);
    println!(
        "{label:<44} items={items:<6} min={:>10.1}us median={:>10.1}us  min_ns/item={:>8.1}",
        min.as_secs_f64() * 1e6,
        med.as_secs_f64() * 1e6,
        min.as_nanos() as f64 / items as f64,
    );
}

#[test]
#[ignore = "timing harness; run manually in release with --nocapture"]
fn measure_devnet_perf2() {
    println!(
        "devnet_perf2 local synthetic timing (not devnet, not TPS); \
         available_parallelism={:?}",
        std::thread::available_parallelism().map(|n| n.get())
    );

    // Scheduler planning time per shape (waves returned so the work
    // cannot be optimised away; exact counts pinned by the test above).
    for (name, txs, _expected) in scheduler_shapes() {
        let n = txs.len();
        time_shape(&format!("plan_adaptive {name} w8"), n, 15, || {
            plan_adaptive(&txs, cfg(8)).waves.len()
        });
    }
    // Greedy planning on the same shapes, for context only.
    for (name, txs, _expected) in scheduler_shapes().into_iter().take(7) {
        let n = txs.len();
        time_shape(&format!("plan_greedy_model {name} w8"), n, 15, || {
            plan_greedy_model(&txs, 8).len()
        });
    }

    // Auth: distinct signers (verify_strict-dominated).
    let (signatures, keys, messages) = distinct_checks(2048);
    let checks = as_checks(&signatures, &keys, &messages);
    for workers in [1usize, 4] {
        time_shape(
            &format!("verify_strict_batch distinct_2048 w{workers}"),
            checks.len(),
            7,
            || {
                verify_signatures_strict_batch_report(&checks, workers)
                    .verdicts
                    .iter()
                    .filter(|&&ok| ok)
                    .count()
            },
        );
    }

    // Auth: one repeated signer, distinct messages (key-cache shape).
    let repeated_messages: Vec<Vec<u8>> = (0..2048)
        .map(|i| format!("devnet-perf2-repeated-{i}").into_bytes())
        .collect();
    let repeated_sigs: Vec<[u8; 64]> = repeated_messages
        .iter()
        .map(|m| sign_message(&seed32(9), m).0)
        .collect();
    let repeated_keys = vec![sign_message(&seed32(9), b"").1; 2048];
    let repeated = as_checks(&repeated_sigs, &repeated_keys, &repeated_messages);
    for workers in [1usize, 4] {
        time_shape(
            &format!("verify_strict_batch repeated_signer_2048 w{workers}"),
            repeated.len(),
            7,
            || {
                verify_signatures_strict_batch_report(&repeated, workers)
                    .verdicts
                    .iter()
                    .filter(|&&ok| ok)
                    .count()
            },
        );
    }

    // Auth: exact duplicates (dedup shape; bookkeeping-dominated).
    let dup_checks: Vec<SignatureCheck<'_>> = (0..4096).map(|_| checks[0]).collect();
    time_shape("verify_strict_batch duplicates_4096 w1", 4096, 15, || {
        verify_signatures_strict_batch_report(&dup_checks, 1)
            .verdicts
            .iter()
            .filter(|&&ok| ok)
            .count()
    });

    // Auth: non-canonical s (top scalar byte 0xFF), distinct keys.
    // No verify_strict runs, but error precedence (unparseable key
    // beats bad signature) means every distinct key is still
    // decompressed once, so this shape is key-parse dominated, not
    // bookkeeping dominated. Named accordingly.
    let mut reject_sigs = signatures.clone();
    for sig in &mut reject_sigs {
        sig[63] = 0xFF;
    }
    let reject_checks = as_checks(&reject_sigs, &keys, &messages);
    for workers in [1usize, 4] {
        time_shape(
            &format!("verify_strict_batch noncanonical_distinct_keys_2048 w{workers}"),
            reject_checks.len(),
            15,
            || {
                verify_signatures_strict_batch_report(&reject_checks, workers)
                    .invalid_indices
                    .len()
            },
        );
    }

    // Auth: bookkeeping isolation. One repeated (cached) key,
    // distinct signatures all rejected by the non-canonical-s
    // screen: no verify_strict, no key decompression after the
    // first. What remains is dedup hashing + cache lookup + screen,
    // which is where the entry-API / scalar-fast-path changes live.
    let bookkeeping_key = repeated_keys[0];
    let bookkeeping_sigs: Vec<[u8; 64]> = (0..32768u64)
        .map(|i| {
            let mut sig = [0u8; 64];
            sig[..8].copy_from_slice(&i.to_le_bytes());
            sig[63] = 0xFF;
            sig
        })
        .collect();
    let bookkeeping_keys = vec![bookkeeping_key; bookkeeping_sigs.len()];
    let bookkeeping_messages: Vec<Vec<u8>> =
        (0..bookkeeping_sigs.len()).map(|i| vec![i as u8]).collect();
    let bookkeeping = as_checks(&bookkeeping_sigs, &bookkeeping_keys, &bookkeeping_messages);
    time_shape(
        "verify_strict_batch bookkeeping_reject_32768 w1",
        bookkeeping.len(),
        15,
        || {
            verify_signatures_strict_batch_report(&bookkeeping, 1)
                .invalid_indices
                .len()
        },
    );

    // Auth: full authorize path, distinct one-signer transactions.
    // Clones are pre-made per round so clone cost is excluded.
    let template: Vec<SanitizedTransaction> = (1..=2048u64).map(build_tx).collect();
    for workers in [1usize, 4] {
        let mut rounds: Vec<Vec<SanitizedTransaction>> = (0..8).map(|_| template.clone()).collect();
        let mut next = 0usize;
        time_shape(
            &format!("authorize_batch_strict distinct_2048 w{workers}"),
            template.len(),
            7,
            || {
                let batch = std::mem::take(&mut rounds[next]);
                next += 1;
                authorize_batch_strict(batch, workers)
                    .iter()
                    .filter(|r| r.is_ok())
                    .count()
            },
        );
    }
}
