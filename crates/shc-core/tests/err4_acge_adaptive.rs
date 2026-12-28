//! ACGE: bounded join detection +
//! critical-path CU packing in `scheduler_adaptive`.
//!
//! Proof shape, per the ACGE gate: makespan and idle share versus
//! greedy under the same worker cap, and zero divergence (identical
//! outcomes/final state versus greedy and versus canonical serial
//! execution). Negative results are pinned too: pure hot and uniform
//! independent workloads tie greedy exactly — no win is claimed
//! where the dependency chain / cap is the binding bound.

use shc_core::scheduler_adaptive::{
    AdaptiveConfig, MAX_JOIN_FANIN, MAX_JOIN_LOOKAHEAD, Strategy, TxAccess, compare_packing,
    cu_makespan, detect_joins, packing_metrics, plan_adaptive, plan_greedy_model,
    simulate_outcomes, validate_plan, workload_contended_pool, workload_hot, workload_independent,
    workload_join_heavy,
};

fn cfg(workers: usize) -> AdaptiveConfig {
    AdaptiveConfig {
        workers,
        hot_write_threshold: None,
    }
}

fn serial_waves(n: usize) -> Vec<Vec<usize>> {
    (0..n).map(|i| vec![i]).collect()
}

/// The join shape where the previous portfolio (aging / pure height /
/// height-work / work-height) and greedy all need 5 waves at 3
/// workers, and the bounded join-completion candidate reaches the
/// 4-wave lower bound. Dependencies (realised with one account per
/// edge, so the immediate-predecessor graph is exactly this DAG):
/// 3<-[1,2], 6<-[0,3], 7<-[1,4], 8<-[2,3,6], 9<-[7], 10<-[6],
/// 11<-[0,7]. Found by exhaustive small-DAG search against the
/// previous policies; expected waves derived from the documented
/// candidate scoring, not copied from a run.
fn join_shape() -> Vec<TxAccess> {
    vec![
        TxAccess::new(0, &[], &[1002, 1011]),
        TxAccess::new(1, &[], &[1000, 1004]),
        TxAccess::new(2, &[], &[1001, 1006]),
        TxAccess::new(3, &[1000, 1001], &[1003, 1007]),
        TxAccess::new(4, &[], &[1005]),
        TxAccess::new(5, &[], &[]),
        TxAccess::new(6, &[1002, 1003], &[1008, 1010]),
        TxAccess::new(7, &[1004, 1005], &[1009, 1012]),
        TxAccess::new(8, &[1006, 1007, 1008], &[]),
        TxAccess::new(9, &[1009], &[]),
        TxAccess::new(10, &[1010], &[]),
        TxAccess::new(11, &[1011, 1012], &[]),
    ]
}

#[test]
fn join_completion_reaches_lower_bound_where_portfolio_and_greedy_miss() {
    let txs = join_shape();
    let plan = plan_adaptive(&txs, cfg(3));
    assert_eq!(plan.lower_bound_waves, 4);
    assert_eq!(
        plan.waves,
        vec![vec![1, 2, 4], vec![0, 3, 7], vec![5, 6, 9], vec![8, 10, 11]],
        "join-completion packing"
    );
    assert!(validate_plan(&txs, &plan.waves, 3));

    let greedy = plan_greedy_model(&txs, 3);
    assert_eq!(greedy.len(), 5, "greedy misses the bound on this shape");

    // Zero divergence: adaptive == greedy == canonical serial.
    let canonical = simulate_outcomes(&txs, &serial_waves(txs.len()));
    assert_eq!(simulate_outcomes(&txs, &plan.waves), canonical);
    assert_eq!(simulate_outcomes(&txs, &greedy), canonical);

    // Makespan / idle versus greedy (unit CU: makespan == waves).
    let cmp = compare_packing("join_shape", &txs, cfg(3));
    assert!(cmp.outcomes_match);
    assert_eq!(cmp.adaptive.waves, 4);
    assert_eq!(cmp.greedy.waves, 5);
    assert_eq!(cmp.adaptive.makespan_cu, 4);
    assert_eq!(cmp.greedy.makespan_cu, 5);
    assert_eq!(cmp.makespan_delta_cu, -1);
    assert_eq!(cmp.adaptive.idle_cu, 0);
    assert_eq!(cmp.adaptive.idle_share_bps, 0);
    assert_eq!(cmp.greedy.idle_cu, 3);
    assert_eq!(cmp.greedy.idle_share_bps, 2_000);
    // Joins at 3, 6, 7, 8, 11; none truncated.
    assert_eq!(cmp.adaptive.join_points, 5);
    assert_eq!(cmp.adaptive.truncated_joins, 0);
}

#[test]
fn cu_packing_groups_long_transactions_at_equal_waves() {
    // Independent work, alternating long/short CU. Canonical greedy
    // pairs long+short (barrier makespan 100+100); CU packing pairs
    // long+long and short+short (100+1) at the same wave count.
    let mut txs = workload_independent(4);
    for (tx, cu) in txs.iter_mut().zip([100u64, 1, 100, 1]) {
        tx.compute_units = cu;
    }
    let plan = plan_adaptive(&txs, cfg(2));
    assert_eq!(plan.waves, vec![vec![0, 2], vec![1, 3]]);
    assert!(validate_plan(&txs, &plan.waves, 2));
    assert_eq!(cu_makespan(&txs, &plan.waves), 101);

    let cmp = compare_packing("cu_packing", &txs, cfg(2));
    assert!(cmp.outcomes_match);
    assert_eq!(cmp.adaptive.waves, cmp.greedy.waves);
    assert_eq!(cmp.greedy.makespan_cu, 200);
    assert_eq!(cmp.makespan_delta_cu, -99);
    assert_eq!(cmp.adaptive.idle_cu, 0);
    assert_eq!(cmp.greedy.idle_cu, 198);
    assert_eq!(cmp.greedy.idle_share_bps, 4_950);
    assert_eq!(cmp.adaptive.join_points, 0, "win is CU packing, not joins");

    // Uniform CU shift is not a scheduling input: relative CU packs,
    // absolute level does not change the plan.
    let mut shifted = txs.clone();
    for tx in &mut shifted {
        tx.compute_units += 123_456;
    }
    assert_eq!(plan_adaptive(&shifted, cfg(2)).waves, plan.waves);
}

#[test]
fn bounded_join_detection_reports_truncation() {
    // Fan-in bound: 12 writers, one reader of all 12 accounts.
    let mut txs: Vec<TxAccess> = (0..12)
        .map(|i| TxAccess::new(i, &[], &[1_000 + i]))
        .collect();
    let all: Vec<u64> = (0..12).map(|i| 1_000 + i).collect();
    txs.push(TxAccess::new(12, &all, &[2_000]));
    let analysis = detect_joins(&txs);
    assert_eq!(analysis.joins.len(), 1);
    let join = &analysis.joins[0];
    assert_eq!(join.tx, 12);
    assert_eq!(join.fan_in, 12);
    assert_eq!(join.predecessors.len(), MAX_JOIN_FANIN);
    assert!(join.truncated);
    assert_eq!(analysis.truncated_joins, 1);
    assert_eq!(analysis.examined_edges, MAX_JOIN_FANIN);
    assert_eq!(analysis.skipped_edges, 12 - MAX_JOIN_FANIN);
    // Truncated or not, the plan is valid and never worse than greedy.
    let plan = plan_adaptive(&txs, cfg(4));
    assert!(validate_plan(&txs, &plan.waves, 4));
    assert!(plan.waves.len() <= plan_greedy_model(&txs, 4).len());
    assert_eq!(
        simulate_outcomes(&txs, &plan.waves),
        simulate_outcomes(&txs, &serial_waves(txs.len()))
    );

    // Lookahead bound: a predecessor beyond MAX_JOIN_LOOKAHEAD
    // canonical positions is skipped and reported.
    let mut txs = vec![TxAccess::new(0, &[], &[7])];
    for i in 1..=MAX_JOIN_LOOKAHEAD + 6 {
        txs.push(TxAccess::new(i as u64, &[], &[10_000 + i as u64]));
    }
    let near_a = txs.len();
    txs.push(TxAccess::new(near_a as u64, &[], &[8]));
    let near_b = txs.len();
    txs.push(TxAccess::new(near_b as u64, &[], &[9]));
    let join_tx = txs.len();
    txs.push(TxAccess::new(join_tx as u64, &[7, 8, 9], &[10]));
    let analysis = detect_joins(&txs);
    assert_eq!(analysis.joins.len(), 1);
    let join = &analysis.joins[0];
    assert_eq!(join.tx, join_tx);
    assert_eq!(join.fan_in, 3);
    assert_eq!(join.predecessors, vec![near_a, near_b]);
    assert!(join.truncated, "far predecessor skipped by lookahead");
    assert_eq!(analysis.skipped_edges, 1);

    // No joins in independent work; detection is deterministic.
    let txs = workload_independent(64);
    let a = detect_joins(&txs);
    assert!(a.joins.is_empty());
    assert_eq!(a.examined_edges, 0);
    assert_eq!(a, detect_joins(&txs));
}

#[test]
fn join_heavy_beats_greedy_makespan_and_idle() {
    // 64 fork-join blocks, 320 txs, 8 workers: cap bound is 40
    // waves and critical-path packing fills every slot.
    let txs = workload_join_heavy(64);
    let cmp = compare_packing("join_heavy", &txs, cfg(8));
    assert!(cmp.outcomes_match);
    assert_eq!(cmp.adaptive.waves, 40);
    assert!(
        cmp.greedy.waves > cmp.adaptive.waves,
        "greedy {} vs adaptive {}",
        cmp.greedy.waves,
        cmp.adaptive.waves
    );
    assert_eq!(cmp.adaptive.idle_cu, 0);
    assert!(cmp.greedy.idle_cu > 0);
    assert!(cmp.makespan_delta_cu < 0);
    assert_eq!(cmp.adaptive.join_points, 64);
    assert_eq!(cmp.adaptive.truncated_joins, 0);

    // Same shape with varied declared CU: the guarantee is
    // lexicographic (waves, then makespan) versus greedy, and zero
    // divergence — not a makespan win at any wave count.
    let mut txs = workload_join_heavy(64);
    for (i, tx) in txs.iter_mut().enumerate() {
        tx.compute_units = (i as u64 % 5) * 10 + 1;
    }
    let cmp = compare_packing("join_heavy_cu", &txs, cfg(8));
    assert!(cmp.outcomes_match);
    assert!(
        (cmp.adaptive.waves, cmp.adaptive.makespan_cu)
            <= (cmp.greedy.waves, cmp.greedy.makespan_cu),
        "adaptive {:?} vs greedy {:?}",
        cmp.adaptive,
        cmp.greedy
    );
    let plan = plan_adaptive(&txs, cfg(8));
    assert!(validate_plan(&txs, &plan.waves, 8));
    assert_eq!(
        simulate_outcomes(&txs, &plan.waves),
        simulate_outcomes(&txs, &serial_waves(txs.len()))
    );
}

#[test]
fn negative_results_hot_and_uniform_independent_tie_greedy() {
    // Pure hot: chain length is the bound for every scheduler.
    let txs = workload_hot(64);
    let cmp = compare_packing("hot", &txs, cfg(8));
    assert_eq!(cmp.strategy, Strategy::SerialHotLane);
    assert!(cmp.outcomes_match);
    assert_eq!(cmp.adaptive.waves, 64);
    assert_eq!(cmp.adaptive.waves, cmp.greedy.waves);
    assert_eq!(cmp.makespan_delta_cu, 0);
    assert_eq!(cmp.adaptive.idle_cu, cmp.greedy.idle_cu);

    // Uniform independent: cap bound ties exactly.
    let txs = workload_independent(64);
    let cmp = compare_packing("independent", &txs, cfg(8));
    assert!(cmp.outcomes_match);
    assert_eq!(cmp.adaptive.waves, 8);
    assert_eq!(cmp.adaptive.waves, cmp.greedy.waves);
    assert_eq!(cmp.makespan_delta_cu, 0);
    assert_eq!(cmp.adaptive.idle_cu, 0);
}

#[test]
fn sweep_never_worse_than_greedy_and_zero_divergence() {
    for (pool, seed) in [(4u64, 25u64), (12, 7), (32, 5), (64, 11)] {
        for varied_cu in [false, true] {
            let mut txs = workload_contended_pool(256, pool, seed);
            if varied_cu {
                for (i, tx) in txs.iter_mut().enumerate() {
                    tx.compute_units = ((i as u64 * 37) % 91) + 1;
                }
            }
            for workers in [2usize, 3, 4, 8] {
                let plan = plan_adaptive(&txs, cfg(workers));
                assert_eq!(plan, plan_adaptive(&txs, cfg(workers)), "deterministic");
                assert!(validate_plan(&txs, &plan.waves, workers));
                assert!(plan.waves.len() >= plan.lower_bound_waves);

                let greedy = plan_greedy_model(&txs, workers);
                let adaptive_m = packing_metrics(&txs, &plan.waves, workers);
                let greedy_m = packing_metrics(&txs, &greedy, workers);
                assert!(
                    (adaptive_m.waves, adaptive_m.makespan_cu)
                        <= (greedy_m.waves, greedy_m.makespan_cu),
                    "pool={pool} seed={seed} varied={varied_cu} workers={workers}: \
                     adaptive {:?} greedy {:?}",
                    adaptive_m,
                    greedy_m
                );
                // Zero divergence versus canonical serial execution.
                assert_eq!(
                    simulate_outcomes(&txs, &plan.waves),
                    simulate_outcomes(&txs, &serial_waves(txs.len())),
                    "pool={pool} seed={seed} workers={workers}"
                );
                // Bounded detection invariants.
                let analysis = detect_joins(&txs);
                assert!(analysis.examined_edges <= analysis.joins.len() * MAX_JOIN_FANIN);
                for join in &analysis.joins {
                    assert!(join.predecessors.len() >= 2);
                    assert!(join.predecessors.len() <= MAX_JOIN_FANIN);
                    assert!(join.fan_in >= join.predecessors.len());
                    assert!(join.predecessors.windows(2).all(|w| w[0] < w[1]));
                    assert!(
                        join.predecessors
                            .iter()
                            .all(|&p| join.tx - p <= MAX_JOIN_LOOKAHEAD)
                    );
                }
            }
        }
    }
}

#[test]
fn degenerate_caps_and_extreme_cu_do_not_panic() {
    // Empty.
    let cmp = compare_packing("empty", &[], cfg(8));
    assert_eq!(cmp.adaptive.waves, 0);
    assert_eq!(cmp.adaptive.makespan_cu, 0);
    assert_eq!(cmp.adaptive.idle_share_bps, 0);
    assert!(cmp.outcomes_match);

    // Zero CU everywhere: makespan and idle are exactly zero.
    let mut txs = workload_independent(8);
    for tx in &mut txs {
        tx.compute_units = 0;
    }
    let cmp = compare_packing("zero_cu", &txs, cfg(2));
    assert_eq!(cmp.adaptive.makespan_cu, 0);
    assert_eq!(cmp.adaptive.idle_cu, 0);
    assert_eq!(cmp.adaptive.idle_share_bps, 0);

    // Extreme CU saturates instead of overflowing.
    let mut txs = workload_independent(2);
    txs[0].compute_units = u64::MAX;
    txs[1].compute_units = u64::MAX - 1;
    let plan = plan_adaptive(&txs, cfg(2));
    assert_eq!(plan.waves.len(), 1);
    assert_eq!(cu_makespan(&txs, &plan.waves), u64::MAX);
    let serial = plan_adaptive(&txs, cfg(1));
    assert_eq!(serial.waves.len(), 2);
    assert_eq!(cu_makespan(&txs, &serial.waves), u64::MAX, "saturating");
    let metrics = packing_metrics(&txs, &serial.waves, 1);
    assert_eq!(metrics.total_cu, u64::MAX, "saturating total");

    // Worker cap 0 clamps to serial; join shape stays valid.
    let txs = join_shape();
    let plan = plan_adaptive(&txs, cfg(0));
    assert_eq!(plan.waves.len(), txs.len());
    assert!(validate_plan(&txs, &plan.waves, 0));
}
