//! Scheduler determinism + conflict graph.
//!
//! The implicit scheduler (`scheduler.rs`) was rebuilt from a per-account
//! `HashMap` chain walk with three deduplication `HashSet`s allocated per
//! transaction into a fingerprint-sort conflict graph: flatten accesses
//! to 16-byte records, stable-sort by a 64-bit account fingerprint
//! (verified against exact ids, collisions split exactly), scan each
//! account chain, counting-sort edges flat, and level without
//! per-transaction sort/dedup or `Vec` allocation.
//!
//! This file pins the redo three ways:
//!
//! 1. **Differential oracle** — the previous algorithm, copied verbatim
//!    in semantics below, must produce identical dependencies and plans
//!    on every shape, including duplicates, unsorted accesses,
//!    read/write overlap, permuted `seq`, and structured account ids.
//! 2. **Exact numbers** — wave counts and FNV plan hashes for the eight
//!    named 8,192-transaction shapes (2,048 for wide-64) are asserted
//!    exactly; they are unchanged from the previous implementation.
//! 3. **Measured improvement** — `bench_old_vs_new` (ignored; run with
//!    `--release -- --ignored --nocapture`) interleaves old-oracle and
//!    new planning in one process, rotating order each round, and
//!    prints min/median milliseconds. Measured on the shared workspace
//!    VM at redo time (min of 15): independent 6.50 -> 1.13 ms (5.8x),
//!    hot 5.23 -> 1.08 (4.9x), mixed 6.58 -> 1.46 (4.5x), contended64
//!    3.92 -> 1.09 (3.6x), read_heavy 5.12 -> 0.98 (5.2x), paired
//!    3.55 -> 0.58 (6.1x), wide64 59.8 -> 9.00 (6.6x), war_fanin
//!    10.7 -> 1.72 (6.2x), mixed256 0.200 -> 0.032 (6.3x).
//!    Local synthetic numbers only.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use shc_core::scheduler::{ExecutionPlan, dependencies, plan_implicit};
use shc_core::types::{AccountId, TxMetadata};

// ---------------------------------------------------------------------------
// Workload construction (identical to the measurement harness)
// ---------------------------------------------------------------------------

fn acct(n: u64) -> AccountId {
    let mut a = [0u8; 32];
    a[..8].copy_from_slice(&n.to_be_bytes());
    a
}

/// Canonical metadata: sorted, deduplicated, write wins over read.
fn mk(seq: u64, mut reads: Vec<u64>, mut writes: Vec<u64>) -> TxMetadata {
    reads.sort_unstable();
    reads.dedup();
    writes.sort_unstable();
    writes.dedup();
    reads.retain(|r| !writes.contains(r));
    TxMetadata {
        tx_index: seq as usize,
        id: acct(seq ^ 0xA5A5),
        seq,
        reads: reads.iter().map(|&n| acct(n)).collect(),
        writes: writes.iter().map(|&n| acct(n)).collect(),
        compute_units: 1_000,
    }
}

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

fn shape_independent(n: usize) -> Vec<TxMetadata> {
    (0..n)
        .map(|i| {
            mk(
                i as u64,
                vec![0],
                vec![1_000_000 + i as u64, 2_000_000 + i as u64],
            )
        })
        .collect()
}

fn shape_hot(n: usize) -> Vec<TxMetadata> {
    (0..n)
        .map(|i| mk(i as u64, vec![0], vec![42, 2_000_000 + i as u64]))
        .collect()
}

fn shape_mixed(n: usize) -> Vec<TxMetadata> {
    let mut rng = Rng(99);
    (0..n)
        .map(|i| {
            if rng.below(100) < 25 {
                mk(
                    i as u64,
                    vec![0, 5_000 + rng.below(64)],
                    vec![42 + rng.below(4), 2_000_000 + i as u64],
                )
            } else {
                mk(
                    i as u64,
                    vec![0, 5_000 + rng.below(64)],
                    vec![5_000 + rng.below(64), 2_000_000 + i as u64],
                )
            }
        })
        .collect()
}

fn shape_contended(n: usize) -> Vec<TxMetadata> {
    let mut rng = Rng(11);
    (0..n)
        .map(|i| {
            let reads: Vec<u64> = (0..rng.below(3)).map(|_| 20_000 + rng.below(64)).collect();
            let writes: Vec<u64> = (0..rng.below(3)).map(|_| 20_000 + rng.below(64)).collect();
            mk(i as u64, reads, writes)
        })
        .collect()
}

fn shape_read_heavy(n: usize) -> Vec<TxMetadata> {
    (0..n)
        .map(|i| {
            if i % 64 == 63 {
                mk(i as u64, vec![0], vec![42])
            } else {
                mk(i as u64, vec![0, 42], vec![3_000_000 + i as u64])
            }
        })
        .collect()
}

fn shape_paired(pairs: usize) -> Vec<TxMetadata> {
    (0..pairs)
        .flat_map(|p| (0..2).map(move |k| mk((p * 2 + k) as u64, vec![0], vec![10_000 + p as u64])))
        .collect()
}

fn shape_wide(n: usize) -> Vec<TxMetadata> {
    let mut rng = Rng(7);
    (0..n)
        .map(|i| {
            let reads: Vec<u64> = (0..32).map(|_| 100_000 + rng.below(8_192)).collect();
            let writes: Vec<u64> = (0..32).map(|_| 100_000 + rng.below(8_192)).collect();
            mk(i as u64, reads, writes)
        })
        .collect()
}

fn shape_war_fanin(n: usize) -> Vec<TxMetadata> {
    (0..n)
        .map(|i| {
            if i % 64 == 63 {
                mk(i as u64, vec![0], vec![42, 43, 44, 45])
            } else {
                mk(
                    i as u64,
                    vec![0, 42, 43, 44, 45],
                    vec![3_000_000 + i as u64],
                )
            }
        })
        .collect()
}

/// (name, txs, exact wave count, exact FNV plan hash)
fn named_shapes() -> Vec<(&'static str, Vec<TxMetadata>, usize, u64)> {
    vec![
        (
            "independent",
            shape_independent(8_192),
            1,
            0x0751_9db7_e6e8_d7df,
        ),
        ("hot", shape_hot(8_192), 8_192, 0x83c3_022c_98b9_a325),
        ("mixed", shape_mixed(8_192), 698, 0x1150_a9ce_8add_f525),
        (
            "contended64",
            shape_contended(8_192),
            776,
            0xd82a_d3ca_8d0a_d535,
        ),
        (
            "read_heavy",
            shape_read_heavy(8_192),
            256,
            0x5a37_075f_ebc6_0725,
        ),
        ("paired", shape_paired(4_096), 2, 0xfb71_632d_faeb_cfed),
        ("wide64", shape_wide(2_048), 843, 0xf591_c3fd_0873_9d61),
        (
            "war_fanin",
            shape_war_fanin(8_192),
            256,
            0x5a37_075f_ebc6_0725,
        ),
    ]
}

fn plan_hash(plan: &ExecutionPlan) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for wave in &plan.waves {
        h ^= wave.len() as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        for &i in wave {
            h ^= i as u64 + 1;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h
}

// ---------------------------------------------------------------------------
// Previous algorithm, as differential oracle (semantics verbatim)
// ---------------------------------------------------------------------------

fn dependencies_old(meta: &[TxMetadata]) -> Vec<Vec<usize>> {
    #[derive(Default)]
    struct AccountChain {
        last_writer: Option<usize>,
        readers_since_writer: Vec<usize>,
    }

    let mut chains: HashMap<AccountId, AccountChain> = HashMap::new();
    let mut all_deps: Vec<Vec<usize>> = Vec::with_capacity(meta.len());

    for (i, tx) in meta.iter().enumerate() {
        let write_set: HashSet<&AccountId> = if tx.reads.is_empty() {
            HashSet::new()
        } else {
            tx.writes.iter().collect()
        };
        let mut seen_writes: HashSet<&AccountId> = HashSet::new();
        let unique_writes: Vec<&AccountId> =
            tx.writes.iter().filter(|a| seen_writes.insert(a)).collect();
        let mut seen_reads: HashSet<&AccountId> = HashSet::new();
        let unique_reads: Vec<&AccountId> =
            tx.reads.iter().filter(|a| seen_reads.insert(a)).collect();

        let mut deps: Vec<usize> = Vec::new();
        for account in &unique_writes {
            if let Some(chain) = chains.get(*account) {
                if chain.readers_since_writer.is_empty() {
                    if let Some(writer) = chain.last_writer {
                        deps.push(writer);
                    }
                } else {
                    deps.extend_from_slice(&chain.readers_since_writer);
                }
            }
        }
        for account in &unique_reads {
            if write_set.contains(account) {
                continue;
            }
            if let Some(chain) = chains.get(*account)
                && let Some(writer) = chain.last_writer
            {
                deps.push(writer);
            }
        }
        deps.sort_unstable();
        deps.dedup();
        all_deps.push(deps);

        for account in &unique_writes {
            let chain = chains.entry(**account).or_default();
            chain.last_writer = Some(i);
            chain.readers_since_writer.clear();
        }
        for account in &unique_reads {
            if write_set.contains(account) {
                continue;
            }
            chains
                .entry(**account)
                .or_default()
                .readers_since_writer
                .push(i);
        }
    }

    all_deps
}

fn plan_old(meta: &[TxMetadata]) -> ExecutionPlan {
    let deps = dependencies_old(meta);
    let mut levels: Vec<usize> = Vec::with_capacity(meta.len());
    let mut wave_count = 0usize;
    for tx_deps in &deps {
        let level = tx_deps
            .iter()
            .map(|&dep| levels[dep] + 1)
            .max()
            .unwrap_or(0);
        wave_count = wave_count.max(level + 1);
        levels.push(level);
    }
    let mut waves: Vec<Vec<usize>> = vec![Vec::new(); wave_count];
    for (i, &level) in levels.iter().enumerate() {
        waves[level].push(i);
    }
    for wave in &mut waves {
        wave.sort_by_key(|&i| (meta[i].seq, i));
    }
    let order: Vec<usize> = waves.iter().flatten().copied().collect();
    let total_compute = meta
        .iter()
        .fold(0u64, |sum, tx| sum.saturating_add(tx.compute_units));
    ExecutionPlan {
        order,
        critical_path: waves.len(),
        waves,
        total_compute,
    }
}

fn assert_matches_oracle(meta: &[TxMetadata], label: &str) {
    assert_eq!(dependencies(meta), dependencies_old(meta), "{label}: deps");
    assert_eq!(plan_implicit(meta), plan_old(meta), "{label}: plan");
}

// ---------------------------------------------------------------------------
// Exact numbers + differential equivalence on named shapes
// ---------------------------------------------------------------------------

#[test]
fn named_shapes_exact_wave_counts_and_plan_hashes() {
    for (name, txs, waves, hash) in named_shapes() {
        let plan = plan_implicit(&txs);
        assert_eq!(plan.waves.len(), waves, "{name}: wave count");
        assert_eq!(plan.critical_path, waves, "{name}: critical path");
        assert_eq!(plan_hash(&plan), hash, "{name}: plan hash");
        assert_eq!(plan.order.len(), txs.len(), "{name}: order length");
        assert_eq!(
            plan.total_compute,
            txs.len() as u64 * 1_000,
            "{name}: total compute"
        );
    }
}

#[test]
fn named_shapes_match_previous_algorithm_exactly() {
    for (name, txs, _, _) in named_shapes() {
        assert_matches_oracle(&txs, name);
    }
}

#[test]
fn deterministic_across_repeated_runs() {
    // No hash seed, no iteration order: 20 runs, byte-identical output.
    for (name, txs, _, hash) in named_shapes() {
        let first_deps = dependencies(&txs);
        for _ in 0..20 {
            assert_eq!(plan_hash(&plan_implicit(&txs)), hash, "{name}");
            assert_eq!(dependencies(&txs), first_deps, "{name}");
        }
    }
}

// ---------------------------------------------------------------------------
// Randomised differential coverage
// ---------------------------------------------------------------------------

fn random_meta(seed: u64, n: usize, pool: u64, messy: bool) -> Vec<TxMetadata> {
    let mut rng = Rng(seed | 1);
    (0..n)
        .map(|i| {
            let reads: Vec<u64> = (0..rng.below(4)).map(|_| rng.below(pool)).collect();
            let writes: Vec<u64> = (0..rng.below(3)).map(|_| rng.below(pool)).collect();
            if messy {
                // Unsorted, duplicated, read/write overlap preserved.
                let mut tx = mk(i as u64, vec![], vec![]);
                tx.reads = reads.iter().map(|&a| acct(a)).collect();
                tx.writes = writes.iter().map(|&a| acct(a)).collect();
                tx
            } else {
                mk(i as u64, reads, writes)
            }
        })
        .collect()
}

#[test]
fn random_workloads_match_oracle_canonical_and_messy() {
    for (seed, n, pool) in [
        (1u64, 0usize, 4u64),
        (2, 1, 1),
        (3, 50, 1),
        (4, 200, 2),
        (5, 200, 8),
        (6, 200, 64),
        (7, 500, 4),
        (8, 500, 256),
        (0xDEAD_BEEF, 300, 16),
        (0x1234_5678_9ABC_DEF0, 300, 3),
        (42, 1_000, 5),
        (43, 1_000, 1_000),
    ] {
        assert_matches_oracle(&random_meta(seed, n, pool, false), "canonical");
        assert_matches_oracle(&random_meta(seed, n, pool, true), "messy");
    }
}

#[test]
fn access_order_and_duplication_do_not_change_the_graph() {
    // Permuting reads/writes inside a transaction, duplicating entries,
    // and adding a read of an already-written account are all no-ops.
    let base = random_meta(9, 300, 16, false);
    let mut rng = Rng(1234);
    let mut permuted = base.clone();
    for tx in &mut permuted {
        for list in [&mut tx.reads, &mut tx.writes] {
            for i in (1..list.len()).rev() {
                let j = rng.below(i as u64 + 1) as usize;
                list.swap(i, j);
            }
            if !list.is_empty() {
                let dup = list[0];
                list.push(dup);
            }
        }
        if let Some(&written) = tx.writes.first() {
            tx.reads.push(written);
        }
    }
    assert_eq!(dependencies(&permuted), dependencies(&base));
    assert_eq!(plan_implicit(&permuted), plan_implicit(&base));
}

#[test]
fn seq_permutation_matches_oracle_wave_sorting() {
    // Out-of-order and duplicated seq values: waves still sort by
    // (seq, index) exactly as the previous implementation did.
    let mut txs = shape_independent(64);
    for (i, tx) in txs.iter_mut().enumerate() {
        tx.seq = ((63 - i) / 2) as u64;
    }
    assert_matches_oracle(&txs, "reversed duplicated seq");
    let plan = plan_implicit(&txs);
    assert_eq!(plan.waves.len(), 1);
    assert_eq!(plan.order[..4], [62, 63, 60, 61]);

    let mut txs = shape_mixed(512);
    let mut rng = Rng(77);
    for tx in &mut txs {
        tx.seq = rng.below(32);
    }
    assert_matches_oracle(&txs, "random duplicated seq");
}

#[test]
fn account_relabelling_preserves_waves() {
    // Injective relabelling of every account id (xor with a constant is
    // a bijection on 32-byte ids) must not change deps or waves: grouping
    // is by exact identity, not by id value or fingerprint bucket luck.
    let base = shape_mixed(1_024);
    let relabel = |a: &AccountId| {
        let mut out = *a;
        for (i, byte) in out.iter_mut().enumerate() {
            *byte ^= 0x5A ^ (i as u8).wrapping_mul(31);
        }
        out
    };
    let mut moved = base.clone();
    for tx in &mut moved {
        tx.reads.iter_mut().for_each(|a| *a = relabel(a));
        tx.writes.iter_mut().for_each(|a| *a = relabel(a));
    }
    assert_eq!(dependencies(&moved), dependencies(&base));
    assert_eq!(plan_implicit(&moved), plan_implicit(&base));
}

#[test]
fn structured_account_ids_match_oracle() {
    // Ids crafted to share long prefixes/suffixes: fingerprint grouping
    // must still separate them exactly (no prefix-truncation bug).
    let variants: Vec<Box<dyn Fn(u64) -> AccountId>> = vec![
        Box::new(|n| {
            let mut a = [0xFFu8; 32];
            a[31] = n as u8;
            a
        }),
        Box::new(|n| {
            let mut a = [0u8; 32];
            a[..16].copy_from_slice(&[0xAB; 16]);
            a[24..].copy_from_slice(&n.to_be_bytes());
            a
        }),
        Box::new(|n| {
            let mut a = [0u8; 32];
            a[..8].copy_from_slice(&n.to_le_bytes());
            a
        }),
        Box::new(|_| [0u8; 32]),
    ];
    for make in variants {
        let mut rng = Rng(5);
        let txs: Vec<TxMetadata> = (0..400)
            .map(|i| {
                let mut tx = mk(i as u64, vec![], vec![]);
                tx.reads = (0..rng.below(3)).map(|_| make(rng.below(8))).collect();
                tx.writes = (0..rng.below(3)).map(|_| make(rng.below(8))).collect();
                tx
            })
            .collect();
        assert_matches_oracle(&txs, "structured ids");
    }
}

#[test]
fn empty_single_and_no_access_transactions() {
    assert_matches_oracle(&[], "empty");
    assert_matches_oracle(&[mk(0, vec![], vec![])], "single no-access");
    let txs: Vec<TxMetadata> = (0..16).map(|i| mk(i as u64, vec![], vec![])).collect();
    assert_matches_oracle(&txs, "all no-access");
    assert_eq!(plan_implicit(&txs).waves.len(), 1);
    // Self read+write only: no self-dependency, one wave.
    let txs: Vec<TxMetadata> = (0..16)
        .map(|i| {
            let mut tx = mk(i as u64, vec![], vec![]);
            tx.reads = vec![acct(7)];
            tx.writes = vec![acct(7)];
            tx
        })
        .collect();
    // Every tx writes account 7, so they do serialise against each other.
    assert_eq!(plan_implicit(&txs).waves.len(), 16);
    assert_matches_oracle(&txs, "self read+write hot");
}

#[test]
fn every_conflicting_pair_is_strictly_ordered_exhaustively() {
    let txs = random_meta(2024, 300, 12, false);
    let plan = plan_implicit(&txs);
    let mut wave_of = vec![usize::MAX; txs.len()];
    for (level, wave) in plan.waves.iter().enumerate() {
        for &i in wave {
            wave_of[i] = level;
        }
    }
    assert!(wave_of.iter().all(|&w| w != usize::MAX));
    let conflicts = |a: &TxMetadata, b: &TxMetadata| {
        a.writes
            .iter()
            .any(|w| b.reads.contains(w) || b.writes.contains(w))
            || b.writes.iter().any(|w| a.reads.contains(w))
    };
    for i in 0..txs.len() {
        for j in (i + 1)..txs.len() {
            if conflicts(&txs[i], &txs[j]) {
                assert!(
                    wave_of[i] < wave_of[j],
                    "conflict {i},{j} same/backwards wave"
                );
            }
        }
    }
    // No spurious edges: each direct dep is a real conflict, dep < tx.
    for (i, deps) in dependencies(&txs).iter().enumerate() {
        for &dep in deps {
            assert!(dep < i);
            assert!(conflicts(&txs[dep], &txs[i]), "spurious dep {dep}->{i}");
        }
    }
}

#[test]
fn small_batches_match_oracle() {
    // Block-sized and smaller batches, where fixed overhead matters most.
    for n in [1usize, 2, 3, 8, 32, 64, 128, 256, 1_024] {
        assert_matches_oracle(&shape_independent(n), "small independent");
        assert_matches_oracle(&shape_hot(n), "small hot");
        assert_matches_oracle(&shape_mixed(n), "small mixed");
        assert_matches_oracle(&shape_read_heavy(n), "small read_heavy");
    }
}

// ---------------------------------------------------------------------------
// Measured improvement (ignored bench; exact counts asserted, times printed)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "benchmark: run with --release -- --ignored --nocapture"]
fn bench_old_vs_new() {
    let mut shapes = named_shapes();
    shapes.push(("independent256", shape_independent(256), 1, 0));
    shapes.push(("mixed256", shape_mixed(256), 0, 0));
    shapes.push(("mixed1024", shape_mixed(1_024), 0, 0));

    for (name, txs, waves, _) in &shapes {
        // Exactness first: identical plan, asserted wave count where pinned.
        let new_plan = plan_implicit(txs);
        assert_eq!(new_plan, plan_old(txs), "{name}");
        if *waves > 0 {
            assert_eq!(new_plan.waves.len(), *waves, "{name}");
        }
        let accesses: usize = txs.iter().map(|t| t.reads.len() + t.writes.len()).sum();
        let rounds = 15;
        let mut old_ms: Vec<f64> = Vec::new();
        let mut new_ms: Vec<f64> = Vec::new();
        for round in 0..rounds {
            // Rotate which side runs first to spread VM contention.
            for side in 0..2 {
                let run_old = (side + round) % 2 == 0;
                let start = Instant::now();
                let plan = if run_old {
                    plan_old(std::hint::black_box(txs))
                } else {
                    plan_implicit(std::hint::black_box(txs))
                };
                let ms = start.elapsed().as_secs_f64() * 1e3;
                std::hint::black_box(plan_hash(&plan));
                if run_old {
                    old_ms.push(ms);
                } else {
                    new_ms.push(ms);
                }
            }
        }
        let stats = |v: &mut Vec<f64>| {
            v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
            (v[0], v[v.len() / 2])
        };
        let (old_min, old_med) = stats(&mut old_ms);
        let (new_min, new_med) = stats(&mut new_ms);
        println!(
            "{name}: n={} accesses={} waves={} plan_hash={:016x} \
             old min={old_min:.3}ms med={old_med:.3}ms \
             new min={new_min:.3}ms med={new_med:.3}ms speedup_min={:.2}x speedup_med={:.2}x",
            txs.len(),
            accesses,
            new_plan.waves.len(),
            plan_hash(&new_plan),
            old_min / new_min,
            old_med / new_med,
        );
    }
}
