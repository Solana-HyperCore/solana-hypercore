//! Admission/DoS + invariants adversarial coverage.
//!
//! Fuzz-style deterministic drivers (fixed seeds, no external
//! crates) over the public admission and invariant-checker APIs:
//! extreme field values, clock jumps/regressions, forged report
//! results, and oversized diffs must never panic, never break the
//! queue/bucket caps, and never turn inconsistent evidence into a
//! pass. Every assertion is an invariant or an exact value, not a
//! snapshot of incidental behaviour.

use std::collections::BTreeSet;

use shc_core::admission_control::{
    AdmissionConfig, AdmissionController, AdmissionDecision, AdmissionRequest, BucketConfig,
    ConfigError, CostWeights, MAX_CU_ESTIMATE, MAX_SIGNATURES_PER_REQUEST, PRUNE_SCAN_LIMIT,
    PriorityClass, RejectionReason,
};
use shc_core::invariants::{
    Invariant, InvariantReport, InvariantResult, MAX_FORGED_READ_SAMPLES,
    check_lamport_conservation, check_no_double_commit, check_stale_version_rejection_hardened,
    check_unauthorized_no_fee_no_state, compare_parallel_sequential,
};
use shc_core::state::{AccountState, State, StateDiff};
use shc_core::types::{TxOutcome, account_id, tx_id};

/// Deterministic xorshift64* — same seed, same adversarial stream,
/// on every platform and run.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick(&mut self, values: &[u64]) -> u64 {
        values[self.below(values.len() as u64) as usize]
    }
}

const EXTREMES: &[u64] = &[
    0,
    1,
    2,
    63,
    64,
    65,
    1_232,
    4_096,
    1_400_000,
    1_000_000_000,
    u64::MAX / 1_000,
    u64::MAX - 1,
    u64::MAX,
];

fn small_config() -> AdmissionConfig {
    AdmissionConfig {
        per_source: BucketConfig {
            capacity_tokens: 70,
            refill_tokens_per_sec: 7,
        },
        global: BucketConfig {
            capacity_tokens: 700,
            refill_tokens_per_sec: 70,
        },
        weights: CostWeights::default(),
        max_queue_count: 32,
        max_queue_bytes: 8_192,
        max_request_bytes: 4_096,
        max_tracked_sources: 8,
        unknown_reserve_count: 4,
        unknown_reserve_bytes: 1_024,
        max_consecutive_priority: 4,
    }
}

fn assert_controller_invariants(c: &AdmissionController, config: &AdmissionConfig) {
    assert!(c.queue_count() <= config.max_queue_count, "queue count cap");
    assert!(c.queue_bytes() <= config.max_queue_bytes, "queue byte cap");
    assert_eq!(
        c.queue_count(),
        c.queue_count_class(PriorityClass::FeePaying) + c.queue_count_class(PriorityClass::Unknown),
        "class counts sum to queue count"
    );
    assert!(
        c.tracked_sources() <= config.max_tracked_sources,
        "source table cap"
    );
    let m = c.metrics();
    assert_eq!(
        m.admitted_total,
        m.admitted_fee_paying + m.admitted_unknown,
        "admitted class sum"
    );
    assert_eq!(
        m.admitted_total,
        m.dequeued_total + m.cancelled_total + m.expired_total + c.queue_count() as u64,
        "every admitted entry is queued, dequeued, cancelled, or expired"
    );
    assert_eq!(
        m.dequeued_total,
        m.dequeued_fee_paying + m.dequeued_unknown,
        "dequeued class sum"
    );
    assert_eq!(
        m.rejected_total,
        m.rejected_invalid
            + m.rejected_oversized
            + m.rejected_cost_overflow
            + m.rejected_cost_exceeds_capacity
            + m.rejected_source_rate_limited
            + m.rejected_global_rate_limited
            + m.rejected_queue_full_count
            + m.rejected_queue_full_bytes
            + m.rejected_source_table_full
            + m.rejected_sequence_exhausted,
        "rejection reason sum"
    );
    assert!(m.peak_queue_count <= config.max_queue_count);
    assert!(m.peak_queue_bytes <= config.max_queue_bytes);
    // Balances never exceed capacity, whatever time is claimed.
    for now in [0, 1_000, u64::MAX] {
        assert!(
            c.global_available_milli(now) <= config.global.capacity_tokens * 1_000,
            "global balance above capacity at now={now}"
        );
    }
}

/// One fuzz run; returns a decision log so determinism can be
/// checked by replaying the same seed.
fn fuzz_admission_run(seed: u64, ops: usize) -> String {
    let config = small_config();
    let mut c = AdmissionController::new(config).unwrap();
    let mut rng = Rng::new(seed);
    let mut log = String::new();
    let mut last_seq: Option<u64> = None;
    // Live sequence numbers, until an expiry makes membership
    // unknowable from outside (then only count invariants apply).
    let mut live: Option<BTreeSet<u64>> = Some(BTreeSet::new());
    let sources = [0u64, 1, 2, 3, 4, 5, 6, 7, 8, 9, u64::MAX];

    for op in 0..ops {
        let now = match rng.below(4) {
            0 => rng.below(20_000),
            1 => rng.pick(EXTREMES),
            2 => (op as u64) * 37,
            _ => rng.below(1_000),
        };
        match rng.below(10) {
            0..=6 => {
                let request = AdmissionRequest {
                    source: sources[rng.below(sources.len() as u64) as usize],
                    class: if rng.below(2) == 0 {
                        PriorityClass::FeePaying
                    } else {
                        PriorityClass::Unknown
                    },
                    bytes: match rng.below(3) {
                        0 => rng.below(5_000) as u32,
                        1 => rng.pick(EXTREMES) as u32,
                        _ => 100,
                    },
                    signatures: match rng.below(3) {
                        0 => rng.below(70) as u32,
                        1 => rng.pick(EXTREMES) as u32,
                        _ => 1,
                    },
                    cu_estimate: match rng.below(3) {
                        0 => rng.below(2_000_000),
                        1 => rng.pick(EXTREMES),
                        _ => 0,
                    },
                    payload_id: rng.next(),
                };
                let queue_before = (c.queue_count(), c.queue_bytes(), c.tracked_sources());
                let metrics_before = c.metrics();
                let expected_cost = c.cost_milli(&request);
                let decision = c.admit(request, now);
                log.push_str(&format!("{decision:?};"));
                match decision {
                    AdmissionDecision::Admitted {
                        seq, cost_milli, ..
                    } => {
                        assert_eq!(Some(cost_milli), expected_cost, "charged cost is exact");
                        if let Some(previous) = last_seq {
                            assert!(seq > previous, "sequence numbers strictly increase");
                        }
                        last_seq = Some(seq);
                        if let Some(live) = &mut live {
                            assert!(live.insert(seq), "sequence number reused");
                        }
                    }
                    AdmissionDecision::Rejected(_) => {
                        // Rejection charges nothing, queues nothing,
                        // and inserts/prunes no source bucket.
                        assert_eq!(
                            (c.queue_count(), c.queue_bytes(), c.tracked_sources()),
                            queue_before,
                            "rejection mutated queue/source state"
                        );
                        assert_eq!(
                            c.metrics().charged_milli_total,
                            metrics_before.charged_milli_total,
                            "rejection charged a bucket"
                        );
                        assert_eq!(c.metrics().admitted_total, metrics_before.admitted_total);
                        assert_eq!(
                            c.metrics().source_buckets_pruned,
                            metrics_before.source_buckets_pruned,
                            "rejection pruned source buckets"
                        );
                    }
                }
            }
            7 => {
                let entry = c.pop_next(now);
                log.push_str(&format!("pop={:?};", entry.map(|e| e.seq)));
                if let Some(entry) = entry
                    && let Some(live) = &mut live
                {
                    assert!(live.remove(&entry.seq), "dequeued a non-live entry");
                }
            }
            8 => {
                let seq = match (&live, rng.below(2)) {
                    (Some(live), 0) if !live.is_empty() => *live
                        .iter()
                        .nth(rng.below(live.len() as u64) as usize)
                        .unwrap(),
                    _ => rng.pick(EXTREMES),
                };
                let entry = c.cancel(seq);
                log.push_str(&format!("cancel={:?};", entry.map(|e| e.seq)));
                if let Some(entry) = entry {
                    assert_eq!(entry.seq, seq);
                    if let Some(live) = &mut live {
                        assert!(live.remove(&seq), "cancelled a non-live entry");
                    }
                }
            }
            _ => {
                let expired = c.expire_older_than(now, rng.pick(EXTREMES));
                log.push_str(&format!("expire={expired};"));
                if expired > 0 {
                    live = None;
                }
            }
        }
        assert_controller_invariants(&c, &config);
        if let Some(live) = &live {
            assert_eq!(live.len(), c.queue_count(), "live set tracks queue");
        }
    }
    log.push_str(&format!("{:?}", c.metrics()));
    log
}

#[test]
fn fuzz_admission_ops_never_panic_and_hold_invariants() {
    for seed in [1u64, 0xC0FF_EE11, 0x5EED_5EED, u64::MAX - 3] {
        let log = fuzz_admission_run(seed, 4_000);
        assert!(!log.is_empty());
    }
    // Same seed, same decisions, byte for byte.
    assert_eq!(fuzz_admission_run(42, 2_000), fuzz_admission_run(42, 2_000));
}

#[test]
fn fuzz_random_configs_never_panic() {
    let mut rng = Rng::new(0xAD15_5107);
    let mut constructed = 0usize;
    for _ in 0..2_000 {
        let config = AdmissionConfig {
            per_source: BucketConfig {
                capacity_tokens: rng.pick(EXTREMES),
                refill_tokens_per_sec: rng.pick(EXTREMES),
            },
            global: BucketConfig {
                capacity_tokens: rng.pick(EXTREMES),
                refill_tokens_per_sec: rng.pick(EXTREMES),
            },
            weights: CostWeights {
                base_milli: rng.pick(EXTREMES),
                per_byte_milli: rng.pick(EXTREMES),
                per_signature_milli: rng.pick(EXTREMES),
                per_cu_milli: rng.pick(EXTREMES),
            },
            max_queue_count: rng.pick(EXTREMES) as usize,
            max_queue_bytes: rng.pick(EXTREMES),
            max_request_bytes: rng.pick(EXTREMES) as u32,
            max_tracked_sources: rng.pick(EXTREMES) as usize,
            unknown_reserve_count: rng.pick(EXTREMES) as usize,
            unknown_reserve_bytes: rng.pick(EXTREMES),
            max_consecutive_priority: rng.pick(EXTREMES) as u32,
        };
        // Construction itself must fail closed, never panic or
        // pre-allocate toward an attacker-sized cap.
        let Ok(mut c) = AdmissionController::new(config) else {
            continue;
        };
        constructed += 1;
        for i in 0..8u64 {
            let request = AdmissionRequest {
                source: rng.pick(EXTREMES),
                class: if i % 2 == 0 {
                    PriorityClass::FeePaying
                } else {
                    PriorityClass::Unknown
                },
                bytes: rng.pick(EXTREMES) as u32,
                signatures: rng.pick(EXTREMES) as u32,
                cu_estimate: rng.pick(EXTREMES),
                payload_id: i,
            };
            let _ = c.cost_milli(&request);
            let _ = c.admit(request, rng.pick(EXTREMES));
            let _ = c.pop_next(rng.pick(EXTREMES));
            let _ = c.cancel(rng.pick(EXTREMES));
            let _ = c.expire_older_than(rng.pick(EXTREMES), rng.pick(EXTREMES));
            assert!(c.queue_count() <= config.max_queue_count);
            assert!(c.queue_bytes() <= config.max_queue_bytes);
            assert!(c.tracked_sources() <= config.max_tracked_sources);
        }
    }
    // The extreme table includes valid combinations; make sure the
    // loop actually exercised constructed controllers.
    assert!(constructed > 0, "no random config was ever valid");
}

#[test]
fn zero_queue_cap_is_diagnosed_before_zero_reserve() {
    let mut config = small_config();
    config.max_queue_count = 0;
    config.unknown_reserve_count = 0;
    assert_eq!(
        AdmissionController::new(config).unwrap_err(),
        ConfigError::ZeroQueueCap
    );
    let mut config = small_config();
    config.max_queue_bytes = 0;
    config.unknown_reserve_bytes = 0;
    assert_eq!(
        AdmissionController::new(config).unwrap_err(),
        ConfigError::ZeroQueueCap
    );
}

#[test]
fn prune_scan_window_and_cursor_are_exact() {
    // More sources than one prune scan window: the first new source
    // prunes exactly the first window of full buckets, the second
    // prunes the remainder (cursor advanced, then wraps). Pins the
    // single-pass prune plan to the documented window semantics.
    let sources = PRUNE_SCAN_LIMIT + 10;
    let mut config = small_config();
    config.max_tracked_sources = sources;
    config.max_queue_count = sources + 100;
    config.max_queue_bytes = 64 * 1024 * 1024;
    config.global.capacity_tokens = 100_000_000;
    let mut c = AdmissionController::new(config).unwrap();
    let request = |source: u64| AdmissionRequest {
        source,
        class: PriorityClass::Unknown,
        bytes: 100,
        signatures: 1,
        cu_estimate: 0,
        payload_id: source,
    };
    // Even source ids, so odd ids below the prune cursor can be
    // added later to prove the cursor really advanced.
    for source in (0..sources as u64).map(|n| n * 2) {
        assert!(matches!(
            c.admit(request(source), 0),
            AdmissionDecision::Admitted { .. }
        ));
    }
    // At t=1_000 every 70-token bucket has refilled to full. The
    // first scan prunes exactly one window (ids 0..=16_382) and
    // leaves the cursor at 16_383.
    assert!(matches!(
        c.admit(request(999_999), 1_000),
        AdmissionDecision::Admitted { .. }
    ));
    assert_eq!(c.metrics().source_buckets_pruned, PRUNE_SCAN_LIMIT as u64);
    assert_eq!(c.tracked_sources(), 11);
    // Drain the queue, then refill the source table with odd ids
    // below the cursor (all partly drained at t=1_000).
    while c.pop_next(1_000).is_some() {}
    for source in (1..=16_381u64).step_by(2) {
        assert!(matches!(
            c.admit(request(source), 1_000),
            AdmissionDecision::Admitted { .. }
        ));
    }
    assert_eq!(c.tracked_sources(), sources);
    // The next scan starts at the cursor, so it reaches the ten
    // remaining full even buckets before wrapping to the drained
    // odd ids, and prunes exactly those ten. A scan restarting at
    // zero would fill its window with drained odd ids, prune
    // nothing, and reject this source.
    assert!(matches!(
        c.admit(request(999_998), 1_000),
        AdmissionDecision::Admitted { .. }
    ));
    assert_eq!(c.metrics().source_buckets_pruned, sources as u64);
    assert_eq!(c.tracked_sources(), sources - 10 + 1);
}

#[test]
fn empty_pop_and_noop_expire_do_not_commit_future_clock() {
    let mut c = AdmissionController::new(small_config()).unwrap();
    assert!(c.pop_next(u64::MAX).is_none());
    assert_eq!(c.expire_older_than(u64::MAX, 0), 0);
    // The clock baseline is still unset: a real admission at t=10
    // is stamped t=10, not clamped against the future-dated calls.
    let decision = c.admit(
        AdmissionRequest {
            source: 1,
            class: PriorityClass::Unknown,
            bytes: 100,
            signatures: 1,
            cu_estimate: 0,
            payload_id: 7,
        },
        10,
    );
    assert!(matches!(decision, AdmissionDecision::Admitted { .. }));
    assert_eq!(c.pop_next(10).unwrap().enqueued_ms, 10);
}

#[test]
fn extreme_refill_rate_retry_after_is_exact() {
    let mut config = small_config();
    config.per_source.refill_tokens_per_sec = u64::MAX;
    config.global.capacity_tokens = 100_000;
    config.global.refill_tokens_per_sec = u64::MAX;
    let mut c = AdmissionController::new(config).unwrap();
    let request = |payload_id: u64| AdmissionRequest {
        source: 1,
        class: PriorityClass::Unknown,
        bytes: 100,
        signatures: 1,
        cu_estimate: 0,
        payload_id,
    };
    // Drain the 70-token source bucket (10 x 7 tokens).
    for i in 0..10 {
        assert!(matches!(
            c.admit(request(i), 0),
            AdmissionDecision::Admitted { .. }
        ));
        assert!(c.pop_next(0).is_some());
    }
    // Deficit 7_000 milli at u64::MAX milli/ms: exactly 1 ms.
    assert_eq!(
        c.admit(request(99), 0),
        AdmissionDecision::Rejected(RejectionReason::SourceRateLimited {
            retry_after_ms: Some(1)
        })
    );
    assert!(matches!(
        c.admit(request(100), 1),
        AdmissionDecision::Admitted { .. }
    ));
    assert_eq!(c.source_available_milli(1, 1), Some(63_000));
}

#[test]
fn unrepresentable_minimum_cost_fails_closed() {
    // Weights so large that even the smallest admissible request's
    // cost overflows u64 milli-tokens: the controller constructs
    // (weights are operator input) but every admission is rejected
    // as CostOverflow — never free, never wrapping to a small cost.
    let mut config = small_config();
    config.weights = CostWeights {
        base_milli: u64::MAX,
        per_byte_milli: u64::MAX,
        per_signature_milli: u64::MAX,
        per_cu_milli: u64::MAX,
    };
    let mut c = AdmissionController::new(config).unwrap();
    let request = AdmissionRequest {
        source: 1,
        class: PriorityClass::Unknown,
        bytes: 1,
        signatures: 1,
        cu_estimate: 0,
        payload_id: 0,
    };
    assert_eq!(c.cost_milli(&request), None);
    assert_eq!(
        c.admit(request, 0),
        AdmissionDecision::Rejected(RejectionReason::CostOverflow)
    );
    assert_eq!(c.tracked_sources(), 0);
    assert_eq!(c.queue_count(), 0);
}

#[test]
fn dimension_bounds_are_inclusive() {
    let mut config = small_config();
    config.per_source.capacity_tokens = 100_000_000;
    config.global.capacity_tokens = 100_000_000;
    let mut c = AdmissionController::new(config).unwrap();
    let mut request = AdmissionRequest {
        source: 1,
        class: PriorityClass::Unknown,
        bytes: 4_096,
        signatures: MAX_SIGNATURES_PER_REQUEST,
        cu_estimate: MAX_CU_ESTIMATE,
        payload_id: 0,
    };
    assert!(matches!(
        c.admit(request, 0),
        AdmissionDecision::Admitted { .. }
    ));
    request.signatures = MAX_SIGNATURES_PER_REQUEST + 1;
    assert_eq!(
        c.admit(request, 0),
        AdmissionDecision::Rejected(RejectionReason::InvalidRequest)
    );
    request.signatures = 1;
    request.cu_estimate = MAX_CU_ESTIMATE + 1;
    assert_eq!(
        c.admit(request, 0),
        AdmissionDecision::Rejected(RejectionReason::InvalidRequest)
    );
}

// ---------- invariants: forged reports and checker fuzz ----------

fn forged(passed: bool, checked: u64, violations: u64, evidence: &str) -> InvariantResult {
    InvariantResult {
        invariant: Invariant::LamportConservation,
        passed,
        checked,
        violations,
        evidence: evidence.to_string(),
    }
}

#[test]
fn forged_pass_with_violations_never_passes_report() {
    let report = InvariantReport::from_results(vec![forged(true, 10, 5, "forged")]);
    assert!(!report.passed(), "flag must not override violations");
    assert_eq!(report.failed(), vec![Invariant::LamportConservation]);
    assert_eq!(report.total_violations(), 5);
    assert!(
        report.summary().contains("lamport_conservation: FAIL"),
        "summary verdict must agree: {}",
        report.summary()
    );
    // A consistent pass still passes; a consistent fail still fails.
    assert!(InvariantReport::from_results(vec![forged(true, 10, 0, "ok")]).passed());
    assert!(!InvariantReport::from_results(vec![forged(false, 10, 0, "no")]).passed());
    // One forged pass poisons an otherwise passing report.
    let mixed = InvariantReport::from_results(vec![
        forged(true, 10, 0, "ok"),
        InvariantResult {
            invariant: Invariant::NoDoubleCommit,
            passed: true,
            checked: 1,
            violations: 1,
            evidence: "forged".to_string(),
        },
    ]);
    assert!(!mixed.passed());
    assert_eq!(mixed.failed(), vec![Invariant::NoDoubleCommit]);
}

#[test]
fn report_totals_saturate_instead_of_overflowing() {
    let report = InvariantReport::from_results(vec![
        forged(false, u64::MAX, u64::MAX, "a"),
        forged(false, u64::MAX, u64::MAX, "b"),
        forged(false, 1, 1, "c"),
    ]);
    assert_eq!(report.total_checked(), u64::MAX);
    assert_eq!(report.total_violations(), u64::MAX);
    assert!(!report.passed());
}

#[test]
fn summary_evidence_cannot_inject_lines() {
    let report = InvariantReport::from_results(vec![forged(
        false,
        1,
        1,
        "x\nlamport_conservation: PASS checked=9 violations=0 fake\r\nnext",
    )]);
    let summary = report.summary();
    assert_eq!(summary.lines().count(), 1, "summary: {summary:?}");
    assert!(!summary.contains('\r'));
    assert!(summary.contains("lamport_conservation: FAIL"));
}

fn account(lamports: u64) -> AccountState {
    AccountState {
        lamports,
        owner: [0; 32],
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
}

#[test]
fn fuzz_invariant_list_checkers_stay_consistent() {
    let mut rng = Rng::new(0x1A17_1A17);
    for _ in 0..2_000 {
        let mut before = State::new();
        let mut after = State::new();
        for seed in 1..=4u64 {
            before.insert(account_id(seed), account(rng.pick(EXTREMES) % 10_000));
            after.insert(account_id(seed), account(rng.pick(EXTREMES) % 10_000));
        }
        let outcomes: Vec<TxOutcome> = (0..rng.below(6))
            .map(|n| TxOutcome {
                id: tx_id(n),
                seq: n,
                success: rng.below(2) == 0,
                error: None,
                fee_charged: rng.pick(EXTREMES),
                compute_units: rng.pick(EXTREMES),
            })
            .collect();
        let fees: Vec<u64> = (0..rng.below(6)).map(|_| rng.pick(EXTREMES)).collect();
        let seen: Vec<_> = (0..rng.below(6)).map(|_| tx_id(rng.below(4))).collect();
        let committed: Vec<_> = (0..rng.below(6)).map(|_| tx_id(rng.below(5))).collect();

        let results = vec![
            check_lamport_conservation(&before, &after, &outcomes),
            check_unauthorized_no_fee_no_state(&before, &after, &fees),
            check_no_double_commit(&seen, &committed),
            compare_parallel_sequential(
                [rng.next() as u8; 32],
                &outcomes,
                [rng.next() as u8; 32],
                &outcomes[..outcomes.len() / 2],
            ),
        ];
        for result in &results {
            assert_eq!(
                result.passed,
                result.violations == 0,
                "helper verdict inconsistent: {}",
                result.evidence
            );
            assert!(!result.evidence.contains('\n'));
        }
        let report = InvariantReport::from_results(results);
        assert_eq!(
            report.passed(),
            report.results.iter().all(|r| r.passed && r.violations == 0)
        );
        assert_eq!(report.summary().lines().count(), report.results.len());
        let expected_violations: u128 = report
            .results
            .iter()
            .map(|r| r.violations as u128)
            .sum::<u128>()
            .min(u64::MAX as u128);
        assert_eq!(report.total_violations() as u128, expected_violations);
    }
}

#[test]
fn stale_hardened_bounds_forged_legs_on_huge_diff() {
    // A fresh diff recording 5,000 reads: forging every read would
    // clone the diff+state 10,000 times. The checker must sample
    // deterministically, disclose the truncation, and still pass
    // on the genuine diff.
    let reads = 5_000u64;
    let mut state = State::new();
    for seed in 0..reads {
        state.insert(account_id(seed), account(1_000));
    }
    let diff = StateDiff {
        tx_id: tx_id(1),
        seq: 0,
        read_versions: (0..reads).map(|seed| (account_id(seed), 0)).collect(),
        writes: vec![(account_id(0), account(1_000))],
        fee_charged: 0,
        success: true,
    };
    let result = check_stale_version_rejection_hardened(&state, &diff);
    assert!(result.passed, "{}", result.evidence);
    assert!(
        result.evidence.contains("forged_truncated=true"),
        "{}",
        result.evidence
    );
    // Sampled reads (<= budget + last entry), two neighbours each,
    // plus unknown-read and duplicate-twin legs.
    let attempts: u64 = result
        .evidence
        .split_whitespace()
        .find_map(|part| part.strip_prefix("forged_attempts="))
        .and_then(|value| value.parse().ok())
        .expect("evidence carries forged_attempts");
    assert!(
        attempts <= 2 * (MAX_FORGED_READ_SAMPLES as u64 + 1) + 2,
        "forged_attempts={attempts} not bounded"
    );
    // Caller's state untouched.
    assert_eq!(state.len(), reads as usize);
    assert_eq!(state.version_of(&account_id(0)), Some(0));

    // A small diff is forged exhaustively and says so.
    let mut small = State::new();
    small.insert(account_id(1), account(1_000));
    small.insert(account_id(2), account(1_000));
    let small_diff = StateDiff {
        tx_id: tx_id(2),
        seq: 0,
        read_versions: vec![(account_id(1), 0), (account_id(2), 0)],
        writes: vec![(account_id(1), account(1_000))],
        fee_charged: 0,
        success: true,
    };
    let result = check_stale_version_rejection_hardened(&small, &small_diff);
    assert!(result.passed, "{}", result.evidence);
    assert!(result.evidence.contains("forged_truncated=false"));
    assert!(result.evidence.contains("forged_reads_sampled=2"));
}
