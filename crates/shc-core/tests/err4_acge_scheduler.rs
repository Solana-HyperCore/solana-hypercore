//! ACGE: deterministic conflict scheduling,
//! invalid-plan rejection, and CU packing bounds for
//! `shc_core::scheduler`'s checked entry points.
//!
//! Everything here is deterministic: fixed seeds, no wall clock, no
//! randomness beyond a seeded xorshift. Expected wave shapes are derived
//! by hand from the documented semantics, not copied from the code.

use shc_core::scheduler::{
    CuPackingLimits, ExecutionPlan, PlanError, dependencies, plan_implicit, plan_implicit_checked,
    plan_packed_cu, validate_plan, validate_plan_with_limits,
};
use shc_core::types::TxMetadata;

fn acct(n: u8) -> [u8; 32] {
    [n; 32]
}

/// Canonical metadata: position == tx_index, seq == position, unique id.
fn meta(index: usize, reads: &[u8], writes: &[u8], cu: u64) -> TxMetadata {
    let mut id = [0u8; 32];
    id[..8].copy_from_slice(&(index as u64).to_le_bytes());
    id[31] = 0xAC;
    TxMetadata {
        tx_index: index,
        id,
        seq: index as u64,
        reads: reads.iter().map(|&n| acct(n)).collect(),
        writes: writes.iter().map(|&n| acct(n)).collect(),
        compute_units: cu,
    }
}

fn limits(cu: u64, tx: usize) -> CuPackingLimits {
    CuPackingLimits {
        max_cu_per_wave: cu,
        max_tx_per_wave: tx,
    }
}

struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn random_workload(seed: u64, n: usize, pool: u64, max_cu: u64) -> Vec<TxMetadata> {
    let mut rng = XorShift(seed | 1);
    (0..n)
        .map(|i| {
            let reads: Vec<u8> = (0..rng.below(4)).map(|_| rng.below(pool) as u8).collect();
            let writes: Vec<u8> = (0..rng.below(3)).map(|_| rng.below(pool) as u8).collect();
            meta(i, &reads, &writes, rng.below(max_cu + 1))
        })
        .collect()
}

// ---------- checked planning: canonical metadata rejection ----------

#[test]
fn checked_plan_equals_implicit_on_canonical_metadata() {
    let txs = random_workload(7, 200, 8, 1_000);
    assert_eq!(plan_implicit_checked(&txs).unwrap(), plan_implicit(&txs));
    assert_eq!(
        plan_implicit_checked(&[]).unwrap(),
        ExecutionPlan::default()
    );
}

#[test]
fn checked_plan_rejects_non_increasing_seq() {
    let mut txs = vec![meta(0, &[], &[1], 1), meta(1, &[], &[2], 1)];
    txs[1].seq = 0; // duplicate seq
    assert_eq!(
        plan_implicit_checked(&txs),
        Err(PlanError::SeqNotStrictlyIncreasing { index: 1 })
    );
    txs[1].seq = 5;
    txs.push(meta(2, &[], &[3], 1));
    txs[2].seq = 4; // goes backwards
    assert_eq!(
        plan_implicit_checked(&txs),
        Err(PlanError::SeqNotStrictlyIncreasing { index: 2 })
    );
}

#[test]
fn checked_plan_rejects_duplicate_tx_id_and_tx_index_mismatch() {
    let mut txs = vec![meta(0, &[], &[1], 1), meta(1, &[], &[2], 1)];
    txs[1].id = txs[0].id;
    assert_eq!(
        plan_implicit_checked(&txs),
        Err(PlanError::DuplicateTxId { index: 1 })
    );

    let mut txs = vec![meta(0, &[], &[1], 1), meta(1, &[], &[2], 1)];
    txs[1].tx_index = 7;
    assert_eq!(
        plan_implicit_checked(&txs),
        Err(PlanError::TxIndexMismatch {
            index: 1,
            tx_index: 7
        })
    );
}

// ---------- invalid plan rejection ----------

fn diamond() -> (Vec<TxMetadata>, ExecutionPlan) {
    let txs = vec![
        meta(0, &[], &[1], 100),
        meta(1, &[1], &[2], 200),
        meta(2, &[1], &[3], 300),
        meta(3, &[2, 3], &[], 400),
    ];
    let plan = plan_implicit(&txs);
    assert_eq!(plan.waves, vec![vec![0], vec![1, 2], vec![3]]);
    (txs, plan)
}

#[test]
fn validate_accepts_implicit_and_greedy_shaped_plans() {
    let (txs, plan) = diamond();
    assert_eq!(validate_plan(&txs, &plan), Ok(()));
    // A fully serial plan is also conflict-safe (deps in earlier waves).
    let serial = ExecutionPlan {
        order: vec![0, 1, 2, 3],
        waves: vec![vec![0], vec![1], vec![2], vec![3]],
        critical_path: 4,
        total_compute: 1000,
    };
    assert_eq!(validate_plan(&txs, &serial), Ok(()));
    assert_eq!(validate_plan(&[], &ExecutionPlan::default()), Ok(()));
}

#[test]
fn validate_rejects_each_structural_fault() {
    let (txs, plan) = diamond();

    let mut p = plan.clone();
    p.waves.push(vec![]);
    assert_eq!(
        validate_plan(&txs, &p),
        Err(PlanError::EmptyWave { wave: 3 })
    );

    let mut p = plan.clone();
    p.waves[2] = vec![99];
    assert_eq!(
        validate_plan(&txs, &p),
        Err(PlanError::IndexOutOfRange { index: 99 })
    );

    let mut p = plan.clone();
    p.waves[1] = vec![1, 1];
    assert_eq!(
        validate_plan(&txs, &p),
        Err(PlanError::DuplicateIndex { index: 1 })
    );

    let mut p = plan.clone();
    p.waves[1] = vec![1];
    p.order = vec![0, 1, 3];
    p.critical_path = 3;
    assert_eq!(
        validate_plan(&txs, &p),
        Err(PlanError::MissingIndex { index: 2 })
    );

    let mut p = plan.clone();
    p.order = vec![0, 2, 1, 3];
    assert_eq!(validate_plan(&txs, &p), Err(PlanError::OrderMismatch));

    let mut p = plan.clone();
    p.critical_path = 2;
    assert_eq!(
        validate_plan(&txs, &p),
        Err(PlanError::CriticalPathMismatch {
            expected: 3,
            actual: 2
        })
    );

    let mut p = plan.clone();
    p.total_compute = 999;
    assert_eq!(
        validate_plan(&txs, &p),
        Err(PlanError::TotalComputeMismatch {
            expected: 1000,
            actual: 999
        })
    );

    let mut p = plan.clone();
    p.waves[1] = vec![2, 1];
    p.order = vec![0, 2, 1, 3];
    assert_eq!(
        validate_plan(&txs, &p),
        Err(PlanError::WaveNotSeqSorted { wave: 1 })
    );
}

#[test]
fn validate_rejects_conflicting_transactions_in_same_or_reversed_waves() {
    let (txs, _) = diamond();
    // tx1 depends on tx0 but shares its wave.
    let same_wave = ExecutionPlan {
        order: vec![0, 1, 2, 3],
        waves: vec![vec![0, 1], vec![2], vec![3]],
        critical_path: 3,
        total_compute: 1000,
    };
    assert_eq!(
        validate_plan(&txs, &same_wave),
        Err(PlanError::DependencyNotEarlier { tx: 1, dep: 0 })
    );
    // Dependent scheduled before its dependency.
    let reversed = ExecutionPlan {
        order: vec![1, 0, 2, 3],
        waves: vec![vec![1], vec![0, 2], vec![3]],
        critical_path: 3,
        total_compute: 1000,
    };
    assert_eq!(
        validate_plan(&txs, &reversed),
        Err(PlanError::DependencyNotEarlier { tx: 1, dep: 0 })
    );
    // WAR: writer must wait for every earlier reader.
    let war = vec![
        meta(0, &[1], &[], 10),
        meta(1, &[1], &[], 10),
        meta(2, &[], &[1], 10),
    ];
    let bad = ExecutionPlan {
        order: vec![0, 1, 2],
        waves: vec![vec![0, 1, 2]],
        critical_path: 1,
        total_compute: 30,
    };
    assert_eq!(
        validate_plan(&war, &bad),
        Err(PlanError::DependencyNotEarlier { tx: 2, dep: 0 })
    );
}

#[test]
fn validate_with_limits_rejects_zero_and_exceeded_bounds() {
    let (txs, plan) = diamond();
    assert_eq!(
        validate_plan_with_limits(&txs, &plan, limits(0, 4)),
        Err(PlanError::ZeroWaveCuLimit)
    );
    assert_eq!(
        validate_plan_with_limits(&txs, &plan, limits(1_000, 0)),
        Err(PlanError::ZeroWaveTxLimit)
    );
    // Wave 1 holds 2 txs / 500 CU: equality passes, one under fails.
    assert_eq!(
        validate_plan_with_limits(&txs, &plan, limits(500, 2)),
        Ok(())
    );
    assert_eq!(
        validate_plan_with_limits(&txs, &plan, limits(499, 2)),
        Err(PlanError::WaveCuExceeded {
            wave: 1,
            total: 500,
            limit: 499
        })
    );
    assert_eq!(
        validate_plan_with_limits(&txs, &plan, limits(500, 1)),
        Err(PlanError::WaveTxCountExceeded {
            wave: 1,
            count: 2,
            limit: 1
        })
    );
    // CU overflow saturates instead of wrapping under the limit.
    let huge = vec![meta(0, &[], &[1], u64::MAX), meta(1, &[], &[2], u64::MAX)];
    let plan = plan_implicit(&huge);
    assert_eq!(
        validate_plan_with_limits(&huge, &plan, limits(u64::MAX - 1, 2)),
        Err(PlanError::WaveCuExceeded {
            wave: 0,
            total: u64::MAX,
            limit: u64::MAX - 1
        })
    );
}

// ---------- CU packing ----------

#[test]
fn packing_rejects_zero_limits_and_oversized_transaction() {
    let txs = vec![meta(0, &[], &[1], 50), meta(1, &[], &[2], 150)];
    assert_eq!(
        plan_packed_cu(&txs, limits(0, 4)),
        Err(PlanError::ZeroWaveCuLimit)
    );
    assert_eq!(
        plan_packed_cu(&txs, limits(200, 0)),
        Err(PlanError::ZeroWaveTxLimit)
    );
    // First oversized transaction in slice order; never split or dropped.
    assert_eq!(
        plan_packed_cu(&txs, limits(100, 4)),
        Err(PlanError::TxExceedsWaveCu {
            tx: 1,
            compute_units: 150,
            limit: 100
        })
    );
    // Exactly at the limit packs fine.
    let plan = plan_packed_cu(&txs, limits(150, 4)).unwrap();
    assert_eq!(plan.waves, vec![vec![0], vec![1]]);
    // Zero limits are rejected even for an empty batch.
    assert_eq!(
        plan_packed_cu(&[], limits(0, 1)),
        Err(PlanError::ZeroWaveCuLimit)
    );
    assert_eq!(
        plan_packed_cu(&[], limits(1, 1)).unwrap(),
        ExecutionPlan::default()
    );
    // Non-canonical metadata is rejected, not packed.
    let mut bad = txs.clone();
    bad[1].seq = 0;
    assert_eq!(
        plan_packed_cu(&bad, limits(200, 4)),
        Err(PlanError::SeqNotStrictlyIncreasing { index: 1 })
    );
}

#[test]
fn packing_scan_fills_wave_past_a_transaction_that_does_not_fit() {
    // Independent, equal height: priority is seq order. Cap 100 admits
    // 60, defers 50, then scan-fill admits 40 behind it.
    let txs = vec![
        meta(0, &[], &[1], 60),
        meta(1, &[], &[2], 50),
        meta(2, &[], &[3], 40),
    ];
    let plan = plan_packed_cu(&txs, limits(100, 10)).unwrap();
    assert_eq!(plan.waves, vec![vec![0, 2], vec![1]]);
    assert_eq!(plan.order, vec![0, 2, 1]);
    assert_eq!(plan.critical_path, 2);
    assert_eq!(plan.total_compute, 150);
}

#[test]
fn packing_prioritises_critical_path_height_over_seq() {
    // tx0 independent; tx1 -> tx2 chain. One 60-CU slot per wave: the
    // chain head (height 2) wins the first wave over earlier-seq tx0,
    // then tx0 and tx2 tie on height and seq decides.
    let txs = vec![
        meta(0, &[], &[9], 60),
        meta(1, &[], &[1], 60),
        meta(2, &[1], &[], 60),
    ];
    let plan = plan_packed_cu(&txs, limits(60, 10)).unwrap();
    assert_eq!(plan.waves, vec![vec![1], vec![0], vec![2]]);
    assert_eq!(validate_plan(&txs, &plan), Ok(()));
}

#[test]
fn packing_respects_tx_count_bound_and_zero_cu() {
    let txs: Vec<TxMetadata> = (0..5).map(|i| meta(i, &[], &[i as u8], 0)).collect();
    let plan = plan_packed_cu(&txs, limits(1, 2)).unwrap();
    assert_eq!(plan.waves, vec![vec![0, 1], vec![2, 3], vec![4]]);
    // max_tx_per_wave == 1 serialises even fully independent work.
    let plan = plan_packed_cu(&txs, limits(u64::MAX, 1)).unwrap();
    assert_eq!(plan.waves.len(), 5);
}

#[test]
fn packing_never_places_dependent_in_unblocking_wave() {
    // Hot account: every writer depends on the previous one, so even a
    // huge CU budget cannot merge waves.
    let txs: Vec<TxMetadata> = (0..6).map(|i| meta(i, &[], &[7], 10)).collect();
    let plan = plan_packed_cu(&txs, limits(1_000_000, 100)).unwrap();
    assert_eq!(plan.waves.len(), 6);
    assert!(plan.waves.iter().all(|w| w.len() == 1));
}

#[test]
fn packing_with_unbounded_limits_equals_implicit_plan() {
    for (seed, n, pool) in [(1u64, 0usize, 4u64), (2, 50, 2), (3, 300, 8), (4, 300, 64)] {
        let txs = random_workload(seed, n, pool, 1_000);
        let packed = plan_packed_cu(&txs, limits(u64::MAX, usize::MAX)).unwrap();
        assert_eq!(packed, plan_implicit(&txs), "seed {seed}");
    }
}

#[test]
fn packing_is_deterministic_and_access_order_invariant() {
    let txs = random_workload(0xAC6E, 300, 16, 500);
    let first = plan_packed_cu(&txs, limits(2_000, 16)).unwrap();
    for _ in 0..25 {
        assert_eq!(plan_packed_cu(&txs, limits(2_000, 16)).unwrap(), first);
    }
    // Reordering/duplicating accesses inside a transaction, and moving an
    // account between reads and writes when it is written, changes
    // nothing: conflict semantics are set-based with write winning.
    let mut variant = txs.clone();
    for tx in &mut variant {
        tx.reads.reverse();
        tx.writes.reverse();
        if let Some(&w) = tx.writes.first() {
            tx.reads.push(w);
            tx.writes.push(w);
        }
        if let Some(&r) = tx.reads.first() {
            tx.reads.push(r);
        }
    }
    assert_eq!(dependencies(&variant), dependencies(&txs));
    assert_eq!(plan_packed_cu(&variant, limits(2_000, 16)).unwrap(), first);
}

#[test]
fn packing_properties_on_random_workloads() {
    for (seed, n, pool, cu_cap, tx_cap) in [
        (11u64, 200usize, 2u64, 300u64, 4usize),
        (12, 200, 8, 1_000, 8),
        (13, 500, 4, 250, 3),
        (14, 500, 256, 10_000, 64),
        (15, 128, 1, 100, 128),
    ] {
        let txs = random_workload(seed, n, pool, 100);
        let lim = limits(cu_cap, tx_cap);
        let plan = plan_packed_cu(&txs, lim).unwrap();

        // Valid by the independent validator, bounds included.
        assert_eq!(validate_plan_with_limits(&txs, &plan, lim), Ok(()));
        // Every wave inside both bounds, checked directly too.
        for wave in &plan.waves {
            assert!(wave.len() <= tx_cap);
            let cu: u64 = wave.iter().map(|&i| txs[i].compute_units).sum();
            assert!(cu <= cu_cap, "wave CU {cu} over cap {cu_cap}");
        }
        // Packing can only add waves versus the unbounded implicit plan,
        // and never fewer than the CU/tx lower bounds.
        let implicit = plan_implicit(&txs);
        assert!(plan.waves.len() >= implicit.waves.len());
        let total_cu: u64 = txs.iter().map(|t| t.compute_units).sum();
        assert!(plan.waves.len() as u64 >= total_cu.div_ceil(cu_cap));
        assert!(plan.waves.len() >= n.div_ceil(tx_cap));
        // Deterministic across repeats.
        assert_eq!(plan_packed_cu(&txs, lim).unwrap(), plan);
    }
}

#[test]
fn packing_boundary_cu_sums() {
    // Sum exactly at the cap shares a wave; one CU less splits it.
    let txs = vec![meta(0, &[], &[1], 30), meta(1, &[], &[2], 70)];
    assert_eq!(
        plan_packed_cu(&txs, limits(100, 10)).unwrap().waves,
        vec![vec![0, 1]]
    );
    assert_eq!(
        plan_packed_cu(&txs, limits(99, 10)).unwrap().waves,
        vec![vec![0], vec![1]]
    );
}
