//! ACGE measurement audit.
//!
//! Deterministic, integer-only measurement of the scheduler family on
//! identical synthetic workloads, through public APIs only:
//!
//! - `scheduler::plan_implicit` — uncapped conflict-graph levelling.
//!   Its wave count is the dependency critical path, but a wave may
//!   need far more than `workers` threads; it is reported with its
//!   peak wave width and is NOT idle-comparable at the worker cap.
//! - `scheduler::plan_packed_cu` with a transaction cap only
//!   (`max_tx_per_wave = workers`, CU cap effectively unbounded) —
//!   critical-path-height list scheduling under the same worker cap
//!   as adaptive/greedy, so waves/makespan/idle compare directly.
//! - `scheduler::plan_packed_cu` with a real per-wave CU-sum cap
//!   (the average wave CU sum at minimum wave count, floored at the
//!   largest single transaction) — the only planner here that
//!   enforces a per-wave CU budget. Its wave/makespan cost of that
//!   compliance is published even when it is worse.
//! - `scheduler_adaptive::plan_adaptive` — ACGE bounded join
//!   detection + critical-path CU packing model.
//! - `scheduler_adaptive::plan_greedy_model` — greedy account-lock
//!   baseline under the same worker cap.
//!
//! Metrics (recomputed independently in this file and cross-checked
//! against `packing_metrics` / `cu_makespan` / `compare_packing`):
//! waves, barrier CU makespan (sum over waves of the largest declared
//! CU in the wave), idle worker-CU (`workers * makespan - total_cu`)
//! and its share in basis points, unfilled worker slots, max wave
//! width, max wave CU sum, waves whose CU sum exceeds the packed cap,
//! and divergence: per-transaction outcome mismatches plus final
//! state equality versus serial canonical execution
//! (`simulate_outcomes` on singleton waves in canonical order).
//!
//! Honesty rules for this audit:
//! - No wall clock anywhere: every number is an exact integer function
//!   of the workload, so the table is reproducible on any machine.
//!   Planning-time cost is therefore NOT measured here.
//! - Declared CU is synthetic and the barrier model (a wave costs its
//!   straggler) is a model, not measured execution; a lower makespan
//!   here does not by itself prove higher TPS on any real validator.
//! - Negative results are published as measured: the report prints
//!   signed deltas, the sweep counts losses as well as wins, and no
//!   assertion requires adaptive (or packed) to win. The one
//!   directional assertion is the module's own documented claim —
//!   adaptive is never lexicographically worse than greedy on
//!   (waves, makespan) — audited here rather than assumed. Note that
//!   claim holds partly by construction (the greedy plan is a
//!   portfolio candidate), which the report states plainly.

use shc_core::scheduler::{
    CuPackingLimits, dependencies, plan_implicit, plan_packed_cu,
    validate_plan as validate_scheduler_plan, validate_plan_with_limits,
};
use shc_core::scheduler_adaptive::{
    AdaptiveConfig, MAX_JOIN_FANIN, MAX_JOIN_LOOKAHEAD, Strategy, TxAccess, compare_packing,
    cu_makespan, detect_joins, packing_metrics, plan_adaptive, plan_greedy_model,
    simulate_outcomes, validate_plan as validate_adaptive_plan, workload_contended_pool,
    workload_hot, workload_hot_burst, workload_independent, workload_mixed,
    workload_paired_conflicts, workload_read_heavy,
};
use shc_core::types::TxMetadata;

const WORKERS: usize = 8;

// ---------------------------------------------------------------------------
// Workload construction: abstract access sets + deterministic declared CU.
// ---------------------------------------------------------------------------

/// Skewed declared CU: 1/16 of transactions are 200k-CU stragglers,
/// 3/16 are 20k, the rest are 500..2000. Pure function of index.
fn skewed_cu(i: usize) -> u64 {
    if i.is_multiple_of(16) {
        200_000
    } else if i.is_multiple_of(4) {
        20_000
    } else {
        500 + ((i as u64).wrapping_mul(2_654_435_761) >> 16) % 1_500
    }
}

fn with_cu(mut txs: Vec<TxAccess>, cu: impl Fn(usize) -> u64) -> Vec<TxAccess> {
    for (i, tx) in txs.iter_mut().enumerate() {
        tx.compute_units = cu(i);
    }
    txs
}

/// Independent transactions with a 200k-CU straggler every 8th slot:
/// canonical-order greedy puts exactly one straggler in every wave,
/// while CU-aware packing can group stragglers together.
fn workload_straggler_spaced(n: usize) -> Vec<TxAccess> {
    with_cu(workload_independent(n), |i| {
        if i % 8 == 0 { 200_000 } else { 500 }
    })
}

/// 64 diamonds: two branch writers, then a join reading both branches,
/// with 5 independent fillers after each diamond.
fn workload_join_diamonds(diamonds: usize) -> Vec<TxAccess> {
    let mut txs = Vec::new();
    for d in 0..diamonds {
        let base = 100_000 + (d as u64) * 10;
        let push = |txs: &mut Vec<TxAccess>, reads: &[u64], writes: &[u64]| {
            let id = txs.len() as u64;
            txs.push(TxAccess::new(id, reads, writes));
        };
        push(&mut txs, &[], &[base]); // branch A
        push(&mut txs, &[], &[base + 1]); // branch B
        push(&mut txs, &[base, base + 1], &[base + 2]); // join
        for f in 0..5 {
            push(&mut txs, &[], &[500_000 + (d as u64) * 8 + f]);
        }
    }
    with_cu(txs, skewed_cu)
}

/// Wide fan-in joins: 12 branch writers then one join reading all 12
/// (fan-in 12 > MAX_JOIN_FANIN, so bounded detection must truncate),
/// plus 4 independent fillers per group.
fn workload_join_fanin_wide(groups: usize) -> Vec<TxAccess> {
    let mut txs = Vec::new();
    for g in 0..groups {
        let base = 200_000 + (g as u64) * 32;
        for b in 0..12u64 {
            let id = txs.len() as u64;
            txs.push(TxAccess::new(id, &[], &[base + b]));
        }
        let reads: Vec<u64> = (0..12u64).map(|b| base + b).collect();
        let id = txs.len() as u64;
        txs.push(TxAccess::new(id, &reads, &[base + 16]));
        for f in 0..4u64 {
            let id = txs.len() as u64;
            txs.push(TxAccess::new(id, &[], &[600_000 + (g as u64) * 8 + f]));
        }
    }
    with_cu(txs, skewed_cu)
}

fn workloads() -> Vec<(&'static str, Vec<TxAccess>)> {
    vec![
        (
            "independent_skewed",
            with_cu(workload_independent(512), skewed_cu),
        ),
        ("straggler_spaced", workload_straggler_spaced(512)),
        ("hot_skewed", with_cu(workload_hot(512), skewed_cu)),
        (
            "hot_burst_skewed",
            with_cu(workload_hot_burst(50), skewed_cu),
        ),
        ("mixed_skewed", with_cu(workload_mixed(1024, 99), skewed_cu)),
        (
            "mixed_uniform_cu",
            with_cu(workload_mixed(1024, 99), |_| 1_000),
        ),
        (
            "paired_skewed",
            with_cu(workload_paired_conflicts(256), skewed_cu),
        ),
        (
            "read_heavy_skewed",
            with_cu(workload_read_heavy(1024), skewed_cu),
        ),
        (
            "contended_pool_skewed",
            with_cu(workload_contended_pool(1024, 64, 11), skewed_cu),
        ),
        ("join_diamonds", workload_join_diamonds(64)),
        ("join_fanin_wide", workload_join_fanin_wide(32)),
    ]
}

/// Same workload as scheduler metadata: account `a` becomes the
/// 32-byte id with `a` in the first 8 bytes (little-endian).
fn to_metadata(txs: &[TxAccess]) -> Vec<TxMetadata> {
    let acct = |a: u64| {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&a.to_le_bytes());
        id
    };
    txs.iter()
        .enumerate()
        .map(|(i, tx)| {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            id[31] = 0xAC;
            TxMetadata {
                tx_index: i,
                id,
                seq: i as u64,
                reads: tx.reads.iter().map(|&a| acct(a)).collect(),
                writes: tx.writes.iter().map(|&a| acct(a)).collect(),
                compute_units: tx.compute_units,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Independent metric recomputation.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Metrics {
    waves: usize,
    makespan_cu: u64,
    idle_cu: u64,
    idle_share_bps: u64,
    slot_idle: usize,
    max_wave_tx: usize,
    max_wave_cu_sum: u64,
    waves_over_cap: usize,
    outcome_mismatches: usize,
    state_matches_serial: bool,
}

fn measure(
    txs: &[TxAccess],
    waves: &[Vec<usize>],
    workers: usize,
    cap: u64,
    serial: &(Vec<u64>, std::collections::BTreeMap<u64, u64>),
) -> Metrics {
    let total_cu: u64 = txs.iter().map(|t| t.compute_units).sum();
    let makespan_cu: u64 = waves
        .iter()
        .map(|w| w.iter().map(|&i| txs[i].compute_units).max().unwrap_or(0))
        .sum();
    let capacity = makespan_cu.saturating_mul(workers as u64);
    let idle_cu = capacity.saturating_sub(total_cu);
    let idle_share_bps = if capacity == 0 {
        0
    } else {
        (u128::from(idle_cu) * 10_000 / u128::from(capacity)) as u64
    };
    let (outcomes, state) = simulate_outcomes(txs, waves);
    Metrics {
        waves: waves.len(),
        makespan_cu,
        idle_cu,
        idle_share_bps,
        slot_idle: workers * waves.len() - txs.len().min(workers * waves.len()),
        max_wave_tx: waves.iter().map(Vec::len).max().unwrap_or(0),
        max_wave_cu_sum: waves
            .iter()
            .map(|w| w.iter().map(|&i| txs[i].compute_units).sum::<u64>())
            .max()
            .unwrap_or(0),
        waves_over_cap: waves
            .iter()
            .filter(|w| w.iter().map(|&i| txs[i].compute_units).sum::<u64>() > cap)
            .count(),
        outcome_mismatches: outcomes
            .iter()
            .zip(&serial.0)
            .filter(|(a, b)| a != b)
            .count(),
        state_matches_serial: state == serial.1,
    }
}

/// Per-wave CU cap for the capped packed planner: the average wave CU
/// sum if the batch packed into `ceil(n / workers)` waves, floored at
/// the largest single transaction (below that no packing exists).
fn cu_cap(txs: &[TxAccess], workers: usize) -> u64 {
    let total: u64 = txs.iter().map(|t| t.compute_units).sum();
    let min_waves = txs.len().div_ceil(workers.max(1)).max(1) as u64;
    let average = total.div_ceil(min_waves);
    let largest = txs.iter().map(|t| t.compute_units).max().unwrap_or(0);
    average.max(largest).max(1)
}

struct Audit {
    name: &'static str,
    txs: usize,
    total_cu: u64,
    cap: u64,
    lower_bound_waves: usize,
    strategy: Strategy,
    join_points: usize,
    truncated_joins: usize,
    implicit: Metrics,
    packed_txcap: Metrics,
    packed_cucap: Metrics,
    adaptive: Metrics,
    greedy: Metrics,
}

fn audit(name: &'static str, txs: &[TxAccess], workers: usize) -> Audit {
    let config = AdaptiveConfig {
        workers,
        hot_write_threshold: None,
    };
    let meta = to_metadata(txs);
    let cap = cu_cap(txs, workers);
    let serial_waves: Vec<Vec<usize>> = (0..txs.len()).map(|i| vec![i]).collect();
    let serial = simulate_outcomes(txs, &serial_waves);

    let implicit_plan = plan_implicit(&meta);
    validate_scheduler_plan(&meta, &implicit_plan).expect("implicit plan must validate");

    let packed_txcap_plan = plan_packed_cu(
        &meta,
        CuPackingLimits {
            max_cu_per_wave: u64::MAX,
            max_tx_per_wave: workers,
        },
    )
    .expect("tx-cap packed plan");
    validate_plan_with_limits(
        &meta,
        &packed_txcap_plan,
        CuPackingLimits {
            max_cu_per_wave: u64::MAX,
            max_tx_per_wave: workers,
        },
    )
    .expect("tx-cap packed plan must validate");

    let packed_cucap_plan = plan_packed_cu(
        &meta,
        CuPackingLimits {
            max_cu_per_wave: cap,
            max_tx_per_wave: workers,
        },
    )
    .expect("cu-cap packed plan");
    validate_plan_with_limits(
        &meta,
        &packed_cucap_plan,
        CuPackingLimits {
            max_cu_per_wave: cap,
            max_tx_per_wave: workers,
        },
    )
    .expect("cu-cap packed plan must validate");

    let adaptive_plan = plan_adaptive(txs, config);
    let greedy_waves = plan_greedy_model(txs, workers);
    assert!(
        validate_adaptive_plan(txs, &adaptive_plan.waves, workers),
        "{name}: adaptive plan invalid under cap"
    );
    assert!(
        validate_adaptive_plan(txs, &greedy_waves, workers),
        "{name}: greedy plan invalid under cap"
    );
    assert!(
        validate_adaptive_plan(txs, &packed_txcap_plan.waves, workers),
        "{name}: packed tx-cap plan invalid under cap"
    );
    assert!(
        validate_adaptive_plan(txs, &packed_cucap_plan.waves, workers),
        "{name}: packed cu-cap plan invalid under cap"
    );

    // Cross-check this file's recomputation against the public metrics
    // API; a disagreement is a measurement bug, not a planner result.
    for (label, waves) in [
        ("adaptive", &adaptive_plan.waves),
        ("greedy", &greedy_waves),
        ("packed_txcap", &packed_txcap_plan.waves),
        ("packed_cucap", &packed_cucap_plan.waves),
    ] {
        let m = measure(txs, waves, workers, cap, &serial);
        let public = packing_metrics(txs, waves, workers);
        assert_eq!(m.waves, public.waves, "{name}/{label} waves");
        assert_eq!(m.makespan_cu, public.makespan_cu, "{name}/{label} makespan");
        assert_eq!(
            m.makespan_cu,
            cu_makespan(txs, waves),
            "{name}/{label} cu_makespan"
        );
        assert_eq!(m.idle_cu, public.idle_cu, "{name}/{label} idle_cu");
        assert_eq!(
            m.idle_share_bps, public.idle_share_bps,
            "{name}/{label} idle_share_bps"
        );
    }
    let comparison = compare_packing(name, txs, config);
    assert!(
        comparison.outcomes_match,
        "{name}: compare_packing divergence"
    );
    assert_eq!(comparison.adaptive.waves, adaptive_plan.waves.len());
    assert_eq!(comparison.greedy.waves, greedy_waves.len());

    let joins = detect_joins(txs);
    Audit {
        name,
        txs: txs.len(),
        total_cu: txs.iter().map(|t| t.compute_units).sum(),
        cap,
        lower_bound_waves: adaptive_plan.lower_bound_waves,
        strategy: adaptive_plan.strategy,
        join_points: joins.joins.len(),
        truncated_joins: joins.truncated_joins,
        // Implicit idle is measured at its own peak wave width (the
        // parallelism it actually requires), not at the worker cap:
        // at the cap its capacity can be below total CU and the
        // saturating idle would misleadingly read as zero/perfect.
        implicit: measure(
            txs,
            &implicit_plan.waves,
            implicit_plan
                .waves
                .iter()
                .map(Vec::len)
                .max()
                .unwrap_or(0)
                .max(1),
            cap,
            &serial,
        ),
        packed_txcap: measure(txs, &packed_txcap_plan.waves, workers, cap, &serial),
        packed_cucap: measure(txs, &packed_cucap_plan.waves, workers, cap, &serial),
        adaptive: measure(txs, &adaptive_plan.waves, workers, cap, &serial),
        greedy: measure(txs, &greedy_waves, workers, cap, &serial),
    }
}

fn print_audit(a: &Audit) {
    println!(
        "{}: txs={} total_cu={} cu_cap={} lower_bound_waves={} strategy={:?} joins={} truncated_joins={}",
        a.name,
        a.txs,
        a.total_cu,
        a.cap,
        a.lower_bound_waves,
        a.strategy,
        a.join_points,
        a.truncated_joins
    );
    for (label, m) in [
        ("implicit_uncapped", &a.implicit),
        ("packed_txcap", &a.packed_txcap),
        ("packed_cucap", &a.packed_cucap),
        ("adaptive", &a.adaptive),
        ("greedy", &a.greedy),
    ] {
        println!(
            "  {label:<18} waves={:<5} makespan_cu={:<9} idle_cu={:<9} idle_bps={:<5} \
             slot_idle={:<5} max_wave_tx={:<4} max_wave_cu_sum={:<8} waves_over_cap={:<4} \
             divergence_outcomes={} state_match={}",
            m.waves,
            m.makespan_cu,
            m.idle_cu,
            m.idle_share_bps,
            m.slot_idle,
            m.max_wave_tx,
            m.max_wave_cu_sum,
            m.waves_over_cap,
            m.outcome_mismatches,
            m.state_matches_serial
        );
    }
    println!(
        "  deltas: adaptive-greedy waves={:+} makespan_cu={:+}; \
         adaptive-packed_txcap waves={:+} makespan_cu={:+}; \
         packed_cucap-adaptive waves={:+} makespan_cu={:+} (cost of per-wave CU cap compliance)",
        a.adaptive.waves as i64 - a.greedy.waves as i64,
        a.adaptive.makespan_cu as i128 - a.greedy.makespan_cu as i128,
        a.adaptive.waves as i64 - a.packed_txcap.waves as i64,
        a.adaptive.makespan_cu as i128 - a.packed_txcap.makespan_cu as i128,
        a.packed_cucap.waves as i64 - a.adaptive.waves as i64,
        a.packed_cucap.makespan_cu as i128 - a.adaptive.makespan_cu as i128,
    );
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn acge_measurement_table_zero_divergence_and_documented_claims() {
    println!(
        "ACGE measurement audit (synthetic deterministic workloads, workers={WORKERS}, \
         barrier CU model, declared CU, no wall clock; negative deltas published as measured; \
         implicit_uncapped idle is at its peak wave width, all other rows at the worker cap)"
    );
    for (name, txs) in workloads() {
        let a = audit(name, &txs, WORKERS);
        print_audit(&a);

        // Zero divergence for every planner, including uncapped implicit.
        for (label, m) in [
            ("implicit", &a.implicit),
            ("packed_txcap", &a.packed_txcap),
            ("packed_cucap", &a.packed_cucap),
            ("adaptive", &a.adaptive),
            ("greedy", &a.greedy),
        ] {
            assert_eq!(m.outcome_mismatches, 0, "{name}/{label} outcome divergence");
            assert!(
                m.state_matches_serial,
                "{name}/{label} final-state divergence"
            );
        }

        // Documented adaptive claim, audited: never lexicographically
        // worse than greedy on (waves, makespan). Partly by
        // construction (greedy is a portfolio candidate) — see header.
        assert!(
            (a.adaptive.waves, a.adaptive.makespan_cu) <= (a.greedy.waves, a.greedy.makespan_cu),
            "{name}: adaptive ({}, {}) worse than greedy ({}, {})",
            a.adaptive.waves,
            a.adaptive.makespan_cu,
            a.greedy.waves,
            a.greedy.makespan_cu
        );

        // Lower-bound discipline: no capped planner beats the bound,
        // and uncapped implicit waves are the critical path (<= bound).
        for (label, m) in [
            ("packed_txcap", &a.packed_txcap),
            ("packed_cucap", &a.packed_cucap),
            ("adaptive", &a.adaptive),
            ("greedy", &a.greedy),
        ] {
            assert!(
                m.waves >= a.lower_bound_waves,
                "{name}/{label} waves {} below lower bound {}",
                m.waves,
                a.lower_bound_waves
            );
            assert!(
                m.max_wave_tx <= WORKERS,
                "{name}/{label} exceeds worker cap"
            );
        }
        assert!(
            a.implicit.waves <= a.lower_bound_waves,
            "{name}: implicit above bound"
        );

        // Only the CU-capped packed planner enforces the per-wave CU
        // sum cap; the others' violations are counted in the table,
        // not asserted away.
        assert_eq!(
            a.packed_cucap.waves_over_cap, 0,
            "{name}: capped plan over cap"
        );
        assert!(
            a.packed_cucap.max_wave_cu_sum <= a.cap,
            "{name}: capped max over cap"
        );

        // Determinism: identical inputs, identical metrics.
        let again = audit(name, &txs, WORKERS);
        assert_eq!(
            a.adaptive, again.adaptive,
            "{name}: adaptive not deterministic"
        );
        assert_eq!(
            a.packed_cucap, again.packed_cucap,
            "{name}: packed not deterministic"
        );
        assert_eq!(a.greedy, again.greedy, "{name}: greedy not deterministic");
    }
}

#[test]
fn hand_derived_exact_shapes() {
    // Hot account, uniform CU: chain length n forces n singleton waves
    // for every capped planner; makespan is the CU sum, idle is
    // (workers-1) * total. No scheduler can win here — published tie.
    let txs = with_cu(workload_hot(64), |_| 1_000);
    let a = audit("hot_uniform_64", &txs, WORKERS);
    print_audit(&a);
    assert_eq!(a.strategy, Strategy::SerialHotLane);
    for m in [&a.packed_txcap, &a.packed_cucap, &a.adaptive, &a.greedy] {
        assert_eq!(m.waves, 64);
        assert_eq!(m.makespan_cu, 64_000);
        assert_eq!(m.idle_cu, 7 * 64_000);
        assert_eq!(m.max_wave_tx, 1);
    }
    assert_eq!(a.implicit.waves, 64);

    // Straggler-spaced independent, n=64, workers=8: greedy canonical
    // batches of 8 each contain exactly one 200k straggler, so greedy
    // makespan is exactly 8 * 200_000. CU-aware packing can do no
    // better than grouping all 8 stragglers into one wave:
    // 200_000 + 7 * 500 = 203_500 is the floor at 8 waves.
    let txs = workload_straggler_spaced(64);
    let a = audit("straggler_spaced_64", &txs, WORKERS);
    print_audit(&a);
    assert_eq!(a.greedy.waves, 8);
    assert_eq!(a.greedy.makespan_cu, 1_600_000);
    assert_eq!(a.adaptive.waves, 8);
    // Measured: adaptive achieves the floor exactly (all 8 stragglers
    // grouped into one wave, seven 500-CU waves behind it).
    assert_eq!(a.adaptive.makespan_cu, 203_500);
    assert_eq!(a.adaptive.idle_cu, 0);
    assert!(
        a.adaptive.makespan_cu <= a.greedy.makespan_cu,
        "adaptive makespan {} above greedy {}",
        a.adaptive.makespan_cu,
        a.greedy.makespan_cu
    );
    // Implicit uncapped: one wave of width 64 — makespan is one
    // straggler, but it needs 64 workers, not 8. Not a free win.
    assert_eq!(a.implicit.waves, 1);
    assert_eq!(a.implicit.max_wave_tx, 64);
    assert_eq!(a.implicit.makespan_cu, 200_000);

    // Empty and single-transaction edges: zero metrics, no divergence.
    for txs in [Vec::new(), workload_independent(1)] {
        let a = audit("edge", &txs, WORKERS);
        print_audit(&a);
        assert_eq!(a.adaptive.outcome_mismatches, 0);
        assert!(a.adaptive.state_matches_serial);
        assert_eq!(a.adaptive.waves, txs.len());
        assert_eq!(a.greedy.waves, txs.len());
    }
}

#[test]
fn join_detection_matches_scheduler_dependencies() {
    // Cross-module audit: bounded join detection (adaptive model) must
    // agree with the scheduler's exact dependency graph on fan-in, and
    // truncation must be exactly the documented bounds applied.
    for (name, txs) in workloads() {
        let meta = to_metadata(&txs);
        let deps = dependencies(&meta);
        let analysis = detect_joins(&txs);
        let mut expected_truncated = 0usize;
        for join in &analysis.joins {
            assert_eq!(
                join.fan_in,
                deps[join.tx].len(),
                "{name}: fan_in at {}",
                join.tx
            );
            assert!(join.fan_in >= 2, "{name}: reported join with fan_in < 2");
            assert!(
                join.predecessors.len() <= MAX_JOIN_FANIN,
                "{name}: fanin bound"
            );
            for &pred in &join.predecessors {
                assert!(
                    deps[join.tx].contains(&pred),
                    "{name}: predecessor not a dependency"
                );
                assert!(
                    join.tx - pred <= MAX_JOIN_LOOKAHEAD,
                    "{name}: lookahead bound"
                );
            }
            // Recompute the bounded retention from exact deps.
            let mut retained = 0usize;
            let mut skipped = 0usize;
            for &pred in &deps[join.tx] {
                if join.tx - pred <= MAX_JOIN_LOOKAHEAD && retained < MAX_JOIN_FANIN {
                    retained += 1;
                } else {
                    skipped += 1;
                }
            }
            assert_eq!(
                retained,
                join.predecessors.len(),
                "{name}: retained at {}",
                join.tx
            );
            assert_eq!(
                join.truncated,
                skipped > 0,
                "{name}: truncated flag at {}",
                join.tx
            );
            if join.truncated {
                expected_truncated += 1;
            }
        }
        assert_eq!(
            analysis.truncated_joins, expected_truncated,
            "{name}: truncated count"
        );
        println!(
            "{name}: joins={} truncated={} examined_edges={} skipped_edges={}",
            analysis.joins.len(),
            analysis.truncated_joins,
            analysis.examined_edges,
            analysis.skipped_edges
        );
    }
    // The wide fan-in workload must actually exercise truncation:
    // 32 joins of fan-in 12, each truncated by the fan-in bound.
    let analysis = detect_joins(&workload_join_fanin_wide(32));
    assert_eq!(analysis.joins.len(), 32);
    assert_eq!(analysis.truncated_joins, 32);
    assert!(
        analysis
            .joins
            .iter()
            .all(|j| j.fan_in == 12 && j.predecessors.len() == MAX_JOIN_FANIN)
    );
}

#[test]
fn worker_cap_sweep_mixed() {
    let txs = with_cu(workload_mixed(1024, 99), skewed_cu);
    println!("worker sweep, mixed_skewed (txs=1024):");
    let mut prev_adaptive_waves = usize::MAX;
    for workers in [1usize, 2, 4, 8, 16, 32, 64] {
        let a = audit("mixed_skewed", &txs, workers);
        println!(
            "  workers={workers:<3} lower_bound={:<5} adaptive waves={:<5} makespan_cu={:<9} idle_bps={:<5} | \
             greedy waves={:<5} makespan_cu={:<9} idle_bps={:<5} | packed_txcap waves={:<5} makespan_cu={:<9} | \
             packed_cucap waves={:<5} makespan_cu={:<9} cap={}",
            a.lower_bound_waves,
            a.adaptive.waves,
            a.adaptive.makespan_cu,
            a.adaptive.idle_share_bps,
            a.greedy.waves,
            a.greedy.makespan_cu,
            a.greedy.idle_share_bps,
            a.packed_txcap.waves,
            a.packed_txcap.makespan_cu,
            a.packed_cucap.waves,
            a.packed_cucap.makespan_cu,
            a.cap
        );
        assert_eq!(a.adaptive.outcome_mismatches, 0);
        assert!(
            (a.adaptive.waves, a.adaptive.makespan_cu) <= (a.greedy.waves, a.greedy.makespan_cu),
            "workers={workers}: adaptive worse than greedy"
        );
        // More workers never lengthen the adaptive schedule here.
        assert!(
            a.adaptive.waves <= prev_adaptive_waves,
            "workers={workers}: adaptive waves rose with more workers"
        );
        prev_adaptive_waves = a.adaptive.waves;
        if workers == 1 {
            // Single worker: every planner serialises; exact tie.
            assert_eq!(a.adaptive.waves, 1024);
            assert_eq!(a.greedy.waves, 1024);
            assert_eq!(a.packed_txcap.waves, 1024);
            assert_eq!(a.adaptive.makespan_cu, a.total_cu);
            assert_eq!(a.adaptive.idle_cu, 0);
        }
    }
}

#[test]
fn seeded_sweep_win_tie_loss_counts() {
    // 60 deterministic workloads across three shapes/seeds. Counts are
    // published win/tie/loss; losses are not asserted away except the
    // documented adaptive-vs-greedy claim. Adaptive vs packed_txcap
    // has no such guarantee (different priority policies), so its
    // loss count is a genuine measurement outcome.
    let mut vs_greedy = (0usize, 0usize, 0usize); // win, tie, loss (lexicographic)
    let mut vs_packed = (0usize, 0usize, 0usize);
    let mut cucap_cost_waves: i64 = 0;
    let mut cucap_cost_makespan: i128 = 0;
    let mut adaptive_over_cap_waves = 0usize;
    let mut total_waves_adaptive = 0usize;

    for seed in 1..=20u64 {
        let shapes: Vec<(&str, Vec<TxAccess>)> = vec![
            ("mixed", with_cu(workload_mixed(512, seed), skewed_cu)),
            (
                "contended",
                with_cu(workload_contended_pool(512, 32, seed), skewed_cu),
            ),
            (
                "contended_wide",
                with_cu(workload_contended_pool(512, 256, seed), skewed_cu),
            ),
        ];
        for (shape, txs) in shapes {
            let a = audit(shape, &txs, WORKERS);
            assert_eq!(
                a.adaptive.outcome_mismatches, 0,
                "{shape} seed={seed} divergence"
            );
            assert!(
                a.adaptive.state_matches_serial,
                "{shape} seed={seed} state divergence"
            );
            let key = |m: &Metrics| (m.waves, m.makespan_cu);
            match key(&a.adaptive).cmp(&key(&a.greedy)) {
                std::cmp::Ordering::Less => vs_greedy.0 += 1,
                std::cmp::Ordering::Equal => vs_greedy.1 += 1,
                std::cmp::Ordering::Greater => vs_greedy.2 += 1,
            }
            match key(&a.adaptive).cmp(&key(&a.packed_txcap)) {
                std::cmp::Ordering::Less => vs_packed.0 += 1,
                std::cmp::Ordering::Equal => vs_packed.1 += 1,
                std::cmp::Ordering::Greater => vs_packed.2 += 1,
            }
            cucap_cost_waves += a.packed_cucap.waves as i64 - a.adaptive.waves as i64;
            cucap_cost_makespan +=
                a.packed_cucap.makespan_cu as i128 - a.adaptive.makespan_cu as i128;
            adaptive_over_cap_waves += a.adaptive.waves_over_cap;
            total_waves_adaptive += a.adaptive.waves;
        }
    }
    println!(
        "seeded sweep (60 workloads, workers={WORKERS}): \
         adaptive vs greedy win/tie/loss = {}/{}/{}; \
         adaptive vs packed_txcap win/tie/loss = {}/{}/{}; \
         packed_cucap cost vs adaptive: total waves {:+} total makespan_cu {:+}; \
         adaptive waves exceeding the per-wave CU cap: {}/{} \
         (adaptive enforces no per-wave CU-sum bound)",
        vs_greedy.0,
        vs_greedy.1,
        vs_greedy.2,
        vs_packed.0,
        vs_packed.1,
        vs_packed.2,
        cucap_cost_waves,
        cucap_cost_makespan,
        adaptive_over_cap_waves,
        total_waves_adaptive
    );
    // Documented claim only; vs-packed losses, if any, stand as printed.
    assert_eq!(vs_greedy.2, 0, "adaptive lost to greedy in the sweep");
}
