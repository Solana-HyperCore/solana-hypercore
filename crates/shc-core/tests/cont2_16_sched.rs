//! Scheduler determinism / conflict hardening.
//!
//! Owns `src/scheduler.rs` + `src/scheduler_adaptive.rs`.
//!
//! Focus areas not already pinned by `eng15_redo_scheduler_determinism`
//! (implicit scheduler vs its previous algorithm) or the adaptive
//! module's own tests (named shapes / exact wave counts):
//!
//! 1. **Cross-module agreement** — the same messy workload fed to the
//!    implicit scheduler and to the adaptive scheduler must agree on
//!    conflict order: adaptive waves respect every implicit dependency
//!    edge, never place a transaction earlier than its implicit level,
//!    and simulated outcomes equal canonical sequential execution.
//! 2. **Representation invariance** — permuting/duplicating accesses,
//!    adding a read of a written account, and changing caller labels
//!    (`id`, `compute_units`) must not change either plan. A plan that
//!    depends on access-list order is a determinism bug: two nodes
//!    deriving the same access sets in different orders would diverge.
//! 3. **Exact optimality bounds on small inputs** — brute-force optimum
//!    (subset DP) must sandwich `lower_bound_waves <= optimum <=
//!    adaptive <= greedy` for every worker cap, including degenerate
//!    caps/thresholds (`workers = 0 / usize::MAX`,
//!    `hot_write_threshold = Some(0 / 1 / usize::MAX)`).
//! 4. **Plan metadata honesty** — `hot_accounts` counts, `lane_of`, and
//!    `backoff_waits` are recomputed independently from the input and
//!    the returned waves; stale or invented metadata fails here.
//! 5. **Invalid-plan handling** — `validate_plan` must reject empty
//!    waves (a barrier with no work inflates wave count and breaks
//!    lower-bound comparisons), and `simulate_outcomes` must fail
//!    closed on a plan that omits, duplicates, or invents a
//!    transaction instead of silently returning wrong outcomes/state
//!    (or panicking with a bare index error).

use std::collections::BTreeMap;

use shc_core::scheduler::{dependencies, plan_implicit};
use shc_core::scheduler_adaptive::{
    AdaptiveConfig, Strategy, TxAccess, detect_hot, plan_adaptive, plan_greedy_model,
    simulate_outcomes, validate_plan,
};
use shc_core::types::TxMetadata;

// ---------------------------------------------------------------------------
// Deterministic workload generation (messy on purpose)
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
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

/// Messy accesses: unsorted, duplicated, read/write overlap possible,
/// empty access sets possible. `pool` small => dense conflicts.
fn messy_txs(seed: u64, n: usize, pool: u64) -> Vec<TxAccess> {
    let mut rng = Rng(seed | 1);
    (0..n)
        .map(|i| {
            let reads: Vec<u64> = (0..rng.below(4)).map(|_| rng.below(pool)).collect();
            let writes: Vec<u64> = (0..rng.below(3)).map(|_| rng.below(pool)).collect();
            let mut tx = TxAccess::new(i as u64, &reads, &writes);
            tx.compute_units = rng.below(1_000);
            tx
        })
        .collect()
}

/// Normalised (reads, writes) per tx, recomputed independently:
/// sorted, deduplicated, write wins over read.
fn normalised(txs: &[TxAccess]) -> Vec<(Vec<u64>, Vec<u64>)> {
    txs.iter()
        .map(|tx| {
            let mut writes = tx.writes.clone();
            writes.sort_unstable();
            writes.dedup();
            let mut reads: Vec<u64> = tx
                .reads
                .iter()
                .copied()
                .filter(|a| !writes.contains(a))
                .collect();
            reads.sort_unstable();
            reads.dedup();
            (reads, writes)
        })
        .collect()
}

fn conflicts(norm: &[(Vec<u64>, Vec<u64>)], i: usize, j: usize) -> bool {
    let (ri, wi) = &norm[i];
    let (rj, wj) = &norm[j];
    wi.iter().any(|a| rj.contains(a) || wj.contains(a)) || wj.iter().any(|a| ri.contains(a))
}

fn wave_of(waves: &[Vec<usize>], n: usize) -> Vec<usize> {
    let mut out = vec![usize::MAX; n];
    for (w, wave) in waves.iter().enumerate() {
        for &i in wave {
            assert_eq!(out[i], usize::MAX, "tx {i} scheduled twice");
            out[i] = w;
        }
    }
    assert!(out.iter().all(|&w| w != usize::MAX), "tx missing from plan");
    out
}

fn cfg(workers: usize) -> AdaptiveConfig {
    AdaptiveConfig {
        workers,
        hot_write_threshold: None,
    }
}

/// Same workload as implicit-scheduler metadata (account `a` maps to a
/// 32-byte id with `a` in the first 8 bytes, seq = slice position).
fn as_metadata(txs: &[TxAccess]) -> Vec<TxMetadata> {
    let acct = |a: u64| {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&a.to_le_bytes());
        id
    };
    txs.iter()
        .enumerate()
        .map(|(i, tx)| TxMetadata {
            tx_index: i,
            id: acct(i as u64 ^ 0x5A5A),
            seq: i as u64,
            reads: tx.reads.iter().map(|&a| acct(a)).collect(),
            writes: tx.writes.iter().map(|&a| acct(a)).collect(),
            compute_units: tx.compute_units,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Cross-module agreement
// ---------------------------------------------------------------------------

#[test]
fn adaptive_respects_implicit_dependencies_and_levels() {
    for (seed, n, pool) in [
        (1u64, 0usize, 4u64),
        (2, 1, 1),
        (3, 64, 1),
        (4, 200, 3),
        (5, 200, 8),
        (6, 300, 64),
        (0xBEEF, 256, 5),
    ] {
        let txs = messy_txs(seed, n, pool);
        let meta = as_metadata(&txs);
        let deps = dependencies(&meta);
        let implicit = plan_implicit(&meta);
        let implicit_wave = if n == 0 {
            Vec::new()
        } else {
            wave_of(&implicit.waves, n)
        };
        // Canonical sequential execution is the ground truth both
        // schedulers must reproduce.
        let sequential: Vec<Vec<usize>> = (0..n).map(|i| vec![i]).collect();
        let truth = simulate_outcomes(&txs, &sequential);

        for workers in [1usize, 2, 3, 8, 32] {
            let plan = plan_adaptive(&txs, cfg(workers));
            assert!(validate_plan(&txs, &plan.waves, workers), "seed={seed}");
            assert_eq!(simulate_outcomes(&txs, &plan.waves), truth, "seed={seed}");
            let greedy = plan_greedy_model(&txs, workers);
            assert!(validate_plan(&txs, &greedy, workers), "seed={seed}");
            assert_eq!(simulate_outcomes(&txs, &greedy), truth, "seed={seed}");
            assert!(plan.waves.len() <= greedy.len(), "seed={seed}");
            assert!(plan.lower_bound_waves <= plan.waves.len(), "seed={seed}");

            let adaptive_wave = if n == 0 {
                Vec::new()
            } else {
                wave_of(&plan.waves, n)
            };
            for (i, tx_deps) in deps.iter().enumerate() {
                // Worker cap can only delay: never earlier than the
                // uncapped implicit level.
                assert!(
                    adaptive_wave[i] >= implicit_wave[i],
                    "seed={seed} workers={workers} tx={i}"
                );
                for &dep in tx_deps {
                    assert!(
                        adaptive_wave[dep] < adaptive_wave[i],
                        "seed={seed} workers={workers} dep {dep}->{i} not ordered"
                    );
                }
            }
        }
    }
}

#[test]
fn intra_wave_permutation_does_not_change_outcomes() {
    // Wave-mates are conflict-free, so executing a wave in any order
    // must give identical outcomes/state. If a conflicting pair ever
    // shared a wave, some permutation would expose it here.
    let txs = messy_txs(77, 240, 6);
    let sequential: Vec<Vec<usize>> = (0..txs.len()).map(|i| vec![i]).collect();
    let truth = simulate_outcomes(&txs, &sequential);
    let mut rng = Rng(9);
    for workers in [2usize, 4, 8, 64] {
        let plan = plan_adaptive(&txs, cfg(workers));
        for _ in 0..8 {
            let mut shuffled = plan.waves.clone();
            for wave in &mut shuffled {
                for i in (1..wave.len()).rev() {
                    let j = rng.below(i as u64 + 1) as usize;
                    wave.swap(i, j);
                }
            }
            assert_eq!(simulate_outcomes(&txs, &shuffled), truth);
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Representation invariance (determinism)
// ---------------------------------------------------------------------------

#[test]
fn access_representation_does_not_change_either_plan() {
    let base = messy_txs(4242, 300, 12);
    let mut rng = Rng(31);
    let mut variant = base.clone();
    for tx in &mut variant {
        for list in [&mut tx.reads, &mut tx.writes] {
            for i in (1..list.len()).rev() {
                let j = rng.below(i as u64 + 1) as usize;
                list.swap(i, j);
            }
            if !list.is_empty() {
                let dup = list[0];
                list.push(dup);
                list.push(dup);
            }
        }
        // Reading an account the tx already writes is a no-op.
        if let Some(&written) = tx.writes.first() {
            tx.reads.push(written);
        }
        // Caller labels are not scheduling inputs.
        tx.id = tx.id.wrapping_mul(0x9E37_79B9).wrapping_add(7);
        tx.compute_units = tx.compute_units.wrapping_add(123_456);
    }

    for workers in [1usize, 2, 8, 32] {
        assert_eq!(
            plan_adaptive(&variant, cfg(workers)),
            plan_adaptive(&base, cfg(workers)),
            "adaptive plan changed with representation, workers={workers}"
        );
        assert_eq!(
            plan_greedy_model(&variant, workers),
            plan_greedy_model(&base, workers),
            "greedy plan changed with representation, workers={workers}"
        );
    }
    assert_eq!(detect_hot(&variant, cfg(8)), detect_hot(&base, cfg(8)));

    // Implicit scheduler: same invariance, modulo total_compute which
    // legitimately sums the (changed) compute_units.
    let (base_meta, variant_meta) = (as_metadata(&base), as_metadata(&variant));
    assert_eq!(dependencies(&variant_meta), dependencies(&base_meta));
    let (a, b) = (plan_implicit(&base_meta), plan_implicit(&variant_meta));
    assert_eq!(a.waves, b.waves);
    assert_eq!(a.order, b.order);
    assert_eq!(a.critical_path, b.critical_path);
}

#[test]
fn repeated_planning_is_byte_identical_under_degenerate_configs() {
    let txs = messy_txs(123, 200, 4);
    for config in [
        cfg(0),
        cfg(1),
        cfg(usize::MAX),
        AdaptiveConfig {
            workers: 8,
            hot_write_threshold: Some(0),
        },
        AdaptiveConfig {
            workers: 8,
            hot_write_threshold: Some(1),
        },
        AdaptiveConfig {
            workers: 8,
            hot_write_threshold: Some(usize::MAX),
        },
    ] {
        let first = plan_adaptive(&txs, config);
        for _ in 0..10 {
            assert_eq!(plan_adaptive(&txs, config), first, "config={config:?}");
        }
        assert!(validate_plan(&txs, &first.waves, config.workers));
        assert!(first.lower_bound_waves <= first.waves.len());
    }
    // Thresholds below 2 clamp to 2; an unreachable threshold means
    // nothing is hot and every lane is the general lane.
    let clamped = AdaptiveConfig {
        workers: 8,
        hot_write_threshold: Some(0),
    };
    let two = AdaptiveConfig {
        workers: 8,
        hot_write_threshold: Some(2),
    };
    assert_eq!(detect_hot(&txs, clamped), detect_hot(&txs, two));
    let unreachable = AdaptiveConfig {
        workers: 8,
        hot_write_threshold: Some(usize::MAX),
    };
    assert!(detect_hot(&txs, unreachable).is_empty());
    assert!(
        plan_adaptive(&txs, unreachable)
            .lane_of
            .iter()
            .all(|&l| l == 0)
    );
    // An effectively unbounded worker cap collapses to the implicit
    // critical path: one wave per dependency level, no empty waves.
    let meta = as_metadata(&txs);
    assert_eq!(
        plan_adaptive(&txs, cfg(usize::MAX)).waves.len(),
        plan_implicit(&meta).waves.len()
    );
}

// ---------------------------------------------------------------------------
// 3. Exact optimality sandwich on small inputs
// ---------------------------------------------------------------------------

/// Brute-force minimum waves under the cap: DP over scheduled subsets.
/// A wave may contain a tx only once every earlier conflicting tx is
/// already scheduled, and wave-mates must be pairwise conflict-free.
fn brute_optimum(norm: &[(Vec<u64>, Vec<u64>)], workers: usize) -> usize {
    let n = norm.len();
    let workers = workers.max(1);
    // predecessors[i]: earlier txs conflicting with i.
    let preds: Vec<u32> = (0..n)
        .map(|i| {
            (0..i)
                .filter(|&j| conflicts(norm, j, i))
                .fold(0u32, |mask, j| mask | (1 << j))
        })
        .collect();
    let full = (1u32 << n) - 1;
    let mut dist = vec![usize::MAX; 1 << n];
    dist[0] = 0;
    for mask in 0..=full {
        let d = dist[mask as usize];
        if d == usize::MAX || mask == full {
            continue;
        }
        let ready: Vec<usize> = (0..n)
            .filter(|&i| mask & (1 << i) == 0 && preds[i] & !mask == 0)
            .collect();
        // Every non-empty conflict-free subset of ready within cap.
        for subset in 1u32..(1 << ready.len()) {
            if subset.count_ones() as usize > workers {
                continue;
            }
            let members: Vec<usize> = ready
                .iter()
                .enumerate()
                .filter(|(k, _)| subset & (1 << k) != 0)
                .map(|(_, &i)| i)
                .collect();
            let conflict_free = members
                .iter()
                .enumerate()
                .all(|(a, &i)| members[a + 1..].iter().all(|&j| !conflicts(norm, i, j)));
            if !conflict_free {
                continue;
            }
            let next = members.iter().fold(mask, |m, &i| m | (1 << i));
            dist[next as usize] = dist[next as usize].min(d + 1);
        }
    }
    dist[full as usize]
}

#[test]
fn lower_bound_and_plans_sandwich_brute_force_optimum() {
    for seed in 1..=24u64 {
        let n = 9;
        let txs = messy_txs(seed * 101, n, 3);
        let norm = normalised(&txs);
        for workers in [1usize, 2, 3, 8] {
            let optimum = brute_optimum(&norm, workers);
            let plan = plan_adaptive(&txs, cfg(workers));
            let greedy = plan_greedy_model(&txs, workers);
            assert!(
                plan.lower_bound_waves <= optimum,
                "seed={seed} workers={workers}: bound {} > optimum {optimum}",
                plan.lower_bound_waves
            );
            assert!(
                optimum <= plan.waves.len(),
                "seed={seed} workers={workers}: plan beats optimum (conflict bug)"
            );
            assert!(plan.waves.len() <= greedy.len(), "seed={seed}");
            assert!(validate_plan(&txs, &plan.waves, workers));
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Plan metadata honesty
// ---------------------------------------------------------------------------

#[test]
fn hot_accounts_lanes_and_backoff_match_independent_recompute() {
    for (seed, n, pool) in [(7u64, 400usize, 4u64), (8, 400, 32), (9, 128, 2)] {
        let txs = messy_txs(seed, n, pool);
        let norm = normalised(&txs);
        // Independent per-account counts.
        let mut counts: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
        for (reads, writes) in &norm {
            for a in reads {
                counts.entry(*a).or_default().0 += 1;
            }
            for a in writes {
                counts.entry(*a).or_default().1 += 1;
            }
        }
        for workers in [2usize, 8] {
            let plan = plan_adaptive(&txs, cfg(workers));
            // Hot list: exact counts, writers-desc/account-asc order,
            // lanes 1.. in that order.
            for (idx, hot) in plan.hot_accounts.iter().enumerate() {
                assert_eq!(hot.lane, idx + 1);
                assert_eq!(
                    (hot.readers, hot.writers),
                    counts[&hot.account],
                    "hot counts for account {}",
                    hot.account
                );
                if idx > 0 {
                    let prev = &plan.hot_accounts[idx - 1];
                    assert!(
                        prev.writers > hot.writers
                            || (prev.writers == hot.writers && prev.account < hot.account),
                        "hot order not total"
                    );
                }
            }
            // Lane of each tx: hottest written hot account, else
            // hottest read hot account, else general lane 0.
            let lane_of_account: BTreeMap<u64, usize> = plan
                .hot_accounts
                .iter()
                .map(|h| (h.account, h.lane))
                .collect();
            for (i, (reads, writes)) in norm.iter().enumerate() {
                let expected = writes
                    .iter()
                    .filter_map(|a| lane_of_account.get(a))
                    .min()
                    .or_else(|| reads.iter().filter_map(|a| lane_of_account.get(a)).min())
                    .copied()
                    .unwrap_or(0);
                assert_eq!(plan.lane_of[i], expected, "lane of tx {i}");
            }
            // Backoff: on the list-scheduled path, waits equal
            // wave - ready_wave, where ready_wave is one past the
            // latest dependency wave (0 for roots). Serial/greedy
            // paths document all-zero waits.
            match plan.strategy {
                Strategy::CriticalPathLanes => {
                    let deps = dependencies(&as_metadata(&txs));
                    let waves_at = wave_of(&plan.waves, n);
                    for i in 0..n {
                        let ready_wave =
                            deps[i].iter().map(|&d| waves_at[d] + 1).max().unwrap_or(0);
                        assert_eq!(
                            plan.backoff_waits[i],
                            waves_at[i] - ready_wave,
                            "backoff of tx {i} seed={seed} workers={workers}"
                        );
                    }
                }
                Strategy::SerialHotLane | Strategy::GreedyFallback => {
                    assert!(plan.backoff_waits.iter().all(|&w| w == 0));
                }
            }
            // Canonical wave form: ascending inside, never empty.
            for wave in &plan.waves {
                assert!(!wave.is_empty(), "empty wave in adaptive plan");
                assert!(wave.windows(2).all(|p| p[0] < p[1]), "wave not ascending");
                assert!(wave.len() <= workers);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Invalid-plan handling
// ---------------------------------------------------------------------------

#[test]
fn validate_plan_rejects_empty_waves() {
    let txs = vec![TxAccess::new(0, &[], &[1]), TxAccess::new(1, &[], &[2])];
    assert!(validate_plan(&txs, &[vec![0, 1]], 8));
    // An empty wave is a barrier with no work: it inflates the wave
    // count past the lower bound and is not a canonical plan, even
    // though conflict order is technically preserved.
    assert!(!validate_plan(&txs, &[vec![0], vec![], vec![1]], 8));
    assert!(!validate_plan(&txs, &[vec![], vec![0, 1]], 8));
    assert!(!validate_plan(&txs, &[vec![0, 1], vec![]], 8));
    // Empty input: only the truly empty plan is valid.
    assert!(validate_plan(&[], &[], 8));
    assert!(!validate_plan(&[], &[vec![]], 8));
}

#[test]
#[should_panic(expected = "simulate_outcomes: invalid plan")]
fn simulate_outcomes_rejects_missing_transaction() {
    let txs = vec![TxAccess::new(0, &[], &[1]), TxAccess::new(1, &[1], &[2])];
    // Silently returning a zero outcome for tx 1 and a final state
    // missing its write would corrupt any comparison built on it.
    let _ = simulate_outcomes(&txs, &[vec![0]]);
}

#[test]
#[should_panic(expected = "simulate_outcomes: invalid plan")]
fn simulate_outcomes_rejects_duplicate_transaction() {
    let txs = vec![TxAccess::new(0, &[], &[1])];
    let _ = simulate_outcomes(&txs, &[vec![0], vec![0]]);
}

#[test]
#[should_panic(expected = "simulate_outcomes: invalid plan")]
fn simulate_outcomes_rejects_out_of_range_transaction() {
    let txs = vec![TxAccess::new(0, &[], &[1])];
    let _ = simulate_outcomes(&txs, &[vec![0, 1]]);
}

#[test]
#[should_panic(expected = "simulate_outcomes: invalid plan")]
fn simulate_outcomes_rejects_empty_wave() {
    let txs = vec![TxAccess::new(0, &[], &[1])];
    let _ = simulate_outcomes(&txs, &[vec![], vec![0]]);
}

#[test]
#[should_panic(expected = "simulate_outcomes: invalid plan")]
fn simulate_outcomes_rejects_reversed_conflict_order() {
    // Reader scheduled in an earlier wave than the writer it must
    // observe: outcomes would silently be the non-canonical ones.
    let txs = vec![TxAccess::new(0, &[], &[1]), TxAccess::new(1, &[1], &[2])];
    let _ = simulate_outcomes(&txs, &[vec![1], vec![0]]);
}

#[test]
#[should_panic(expected = "simulate_outcomes: invalid plan")]
fn simulate_outcomes_rejects_conflicting_wave_mates() {
    // Tx 1 reads what tx 0 writes: same wave means its outcome
    // depends on intra-wave execution order — exactly the
    // nondeterminism the scheduler exists to prevent. The simulator
    // must not quietly pick slice order and call it canonical.
    let txs = vec![TxAccess::new(0, &[], &[1]), TxAccess::new(1, &[1], &[2])];
    let _ = simulate_outcomes(&txs, &[vec![0, 1]]);
}
