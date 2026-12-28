//! ACGE adversarial determinism fuzz.
//!
//! Seeded conflict graphs only: no wall clock, no entropy, no external
//! crates. Every graph is generated from a fixed seed, checked against a
//! naive in-test oracle (per-account chain walk over `BTreeMap`, written
//! independently of both schedulers), and then subjected to the three
//! properties this file exists to pin:
//!
//! 1. canonical order is preserved — every conflicting pair lands in
//!    strictly increasing waves (and earlier in the flattened order),
//!    for the implicit plan, the CU-packed plan, and the adaptive plan;
//! 2. invalid plans and non-canonical metadata are rejected
//!    deterministically, including plans mutated out of valid seeded
//!    plans (collapse/reverse a real dependency edge, duplicate, drop,
//!    reorder, corrupt the summary fields, shrink the packing bounds);
//! 3. planning is a pure function of the input — repeated, interleaved,
//!    rebuilt-from-seed, access-permuted/duplicated, account-renamed,
//!    and seq-gapped inputs all produce byte-identical plans.
//!
//! Adversarial shapes are deliberate: hot accounts, WAR fan-in, join
//! fan-in, paired conflicts, duplicate/read-write-overlapping accesses,
//! empty access sets, structured account ids (shared prefixes, sparse
//! high bits, reversed encodings — fingerprint-grouping stress), and
//! extreme/zero compute units.

use std::collections::{BTreeMap, BTreeSet};

use shc_core::scheduler::{
    CuPackingLimits, ExecutionPlan, PlanError, dependencies, plan_implicit, plan_implicit_checked,
    plan_packed_cu, validate_plan as validate_sched, validate_plan_with_limits,
};
use shc_core::scheduler_adaptive::{
    AdaptiveConfig, TxAccess, detect_joins, plan_adaptive, simulate_outcomes,
    validate_plan as validate_adaptive,
};
use shc_core::types::TxMetadata;

// ---------------------------------------------------------------------------
// Seeded generation: abstract graphs first, materialised per scheduler.
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // Splitmix-style seed expansion so nearby seeds decorrelate.
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        Rng((z ^ (z >> 31)) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0);
        self.next() % bound
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

/// One abstract transaction: account indices (not yet encoded), plus CU.
/// Access lists may deliberately contain duplicates and read/write
/// overlap; both schedulers must treat them as sets with write winning.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AbstractTx {
    reads: Vec<u64>,
    writes: Vec<u64>,
    cu: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Pool,
    Hot,
    ReadHeavy,
    WriteHeavy,
    Paired,
    JoinBlocks,
    WarFan,
    Independent,
    EmptyAccess,
    DuplicateOverlap,
}

const SHAPES: [Shape; 10] = [
    Shape::Pool,
    Shape::Hot,
    Shape::ReadHeavy,
    Shape::WriteHeavy,
    Shape::Paired,
    Shape::JoinBlocks,
    Shape::WarFan,
    Shape::Independent,
    Shape::EmptyAccess,
    Shape::DuplicateOverlap,
];

fn generate_graph(seed: u64, shape: Shape, n: usize, pool: u64) -> Vec<AbstractTx> {
    let mut rng = Rng::new(seed ^ ((shape as u64) << 56) ^ ((n as u64) << 16) ^ pool);
    let pick = |rng: &mut Rng| rng.below(pool.max(1));
    (0..n)
        .map(|i| {
            let (mut reads, mut writes) = match shape {
                Shape::Pool => (
                    (0..rng.below(4))
                        .map(|_| pick(&mut rng))
                        .collect::<Vec<_>>(),
                    (0..rng.below(3))
                        .map(|_| pick(&mut rng))
                        .collect::<Vec<_>>(),
                ),
                Shape::Hot => {
                    // Account 0 is the battleground; side accounts vary.
                    let mut r = Vec::new();
                    let mut w = Vec::new();
                    match rng.below(4) {
                        0 => w.push(0),
                        1 => r.push(0),
                        2 => {
                            r.push(0);
                            w.push(1 + pick(&mut rng));
                        }
                        _ => {
                            w.push(0);
                            r.push(1 + pick(&mut rng));
                        }
                    }
                    (r, w)
                }
                Shape::ReadHeavy => (
                    (0..1 + rng.below(6)).map(|_| pick(&mut rng)).collect(),
                    if rng.chance(15) {
                        vec![pick(&mut rng)]
                    } else {
                        Vec::new()
                    },
                ),
                Shape::WriteHeavy => (
                    if rng.chance(20) {
                        vec![pick(&mut rng)]
                    } else {
                        Vec::new()
                    },
                    (0..1 + rng.below(4)).map(|_| pick(&mut rng)).collect(),
                ),
                Shape::Paired => {
                    // Consecutive pairs fight over one account; the pair
                    // account itself is seeded, not just i/2.
                    let acct = ((i as u64 / 2) * 2_654_435_761 + seed) % pool.max(1);
                    if i % 2 == 0 {
                        (Vec::new(), vec![acct])
                    } else if rng.chance(50) {
                        (vec![acct], Vec::new())
                    } else {
                        (Vec::new(), vec![acct])
                    }
                }
                Shape::JoinBlocks => {
                    // Blocks of 8: seven writers on distinct accounts,
                    // then one join reading all seven (seeded account
                    // base per block so blocks do not alias).
                    let block = (i / 8) as u64;
                    let base = block * 16 + (seed % 5);
                    if i % 8 == 7 {
                        ((0..7).map(|k| base + k).collect(), vec![base + 8])
                    } else {
                        (Vec::new(), vec![base + (i % 8) as u64])
                    }
                }
                Shape::WarFan => {
                    // Cycles of readers, then a writer that must wait for
                    // every reader since the previous writer.
                    let acct = (i / 9) as u64 % pool.max(1);
                    if i % 9 == 8 {
                        (Vec::new(), vec![acct])
                    } else if i % 9 == 0 && i > 0 {
                        (vec![acct], vec![acct + pool.max(1)])
                    } else {
                        (vec![acct], Vec::new())
                    }
                }
                Shape::Independent => (vec![1_000_000 + i as u64], vec![2_000_000 + i as u64]),
                Shape::EmptyAccess => {
                    if rng.chance(70) {
                        (Vec::new(), Vec::new())
                    } else {
                        (vec![pick(&mut rng)], Vec::new())
                    }
                }
                Shape::DuplicateOverlap => {
                    let a = pick(&mut rng);
                    let b = pick(&mut rng);
                    // Same account read+written, duplicated everywhere.
                    (vec![a, a, b, a], vec![a, a])
                }
            };
            if shape == Shape::DuplicateOverlap {
                reads.push(reads[0]);
                writes.push(writes[0]);
            }
            // CU: mostly small, sometimes zero, sometimes descending with
            // canonical position (CU must never reorder conflicts).
            let cu = match rng.below(8) {
                0 => 0,
                1 => (n - i) as u64,
                _ => 1 + rng.below(200),
            };
            AbstractTx { reads, writes, cu }
        })
        .collect()
}

/// Structured 32-byte encodings of an abstract account index. The
/// conflict graph must be identical under every encoding: grouping is
/// by exact id, never by fingerprint or prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Sequential,
    SharedPrefix,
    SparseHighBits,
    Reversed,
    Multiplicative,
}

const ENCODINGS: [Encoding; 5] = [
    Encoding::Sequential,
    Encoding::SharedPrefix,
    Encoding::SparseHighBits,
    Encoding::Reversed,
    Encoding::Multiplicative,
];

fn encode(acct: u64, encoding: Encoding) -> [u8; 32] {
    let mut id = [0u8; 32];
    match encoding {
        Encoding::Sequential => id[..8].copy_from_slice(&acct.to_le_bytes()),
        Encoding::SharedPrefix => {
            id = [0xAB; 32];
            id[24..].copy_from_slice(&acct.to_le_bytes());
        }
        Encoding::SparseHighBits => {
            id[24..].copy_from_slice(&(acct << 40).to_le_bytes());
            id[0] = 0x01;
        }
        Encoding::Reversed => id[24..].copy_from_slice(&acct.to_be_bytes()),
        Encoding::Multiplicative => {
            let mixed = acct.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            for chunk in id.chunks_mut(8) {
                chunk.copy_from_slice(&mixed.to_le_bytes());
            }
            // Keep distinct accounts distinct even if the mix collides
            // in the repeated chunks (it is a bijection on u64, so this
            // is belt-and-braces, and it must not change the graph).
            id[31] ^= (acct >> 56) as u8;
        }
    }
    id
}

fn materialise(graph: &[AbstractTx], encoding: Encoding) -> Vec<TxMetadata> {
    graph
        .iter()
        .enumerate()
        .map(|(i, tx)| {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            id[31] = 0xF0;
            TxMetadata {
                tx_index: i,
                id,
                seq: i as u64,
                reads: tx.reads.iter().map(|&a| encode(a, encoding)).collect(),
                writes: tx.writes.iter().map(|&a| encode(a, encoding)).collect(),
                compute_units: tx.cu,
            }
        })
        .collect()
}

fn materialise_access(graph: &[AbstractTx]) -> Vec<TxAccess> {
    graph
        .iter()
        .enumerate()
        .map(|(i, tx)| {
            let mut t = TxAccess::new(i as u64, &tx.reads, &tx.writes);
            t.compute_units = tx.cu;
            t
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Naive oracle: normalised sets + per-account chain, BTreeMap only.
// ---------------------------------------------------------------------------

fn normalised(tx: &AbstractTx) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let writes: BTreeSet<u64> = tx.writes.iter().copied().collect();
    let reads: BTreeSet<u64> = tx
        .reads
        .iter()
        .copied()
        .filter(|a| !writes.contains(a))
        .collect();
    (reads, writes)
}

fn oracle_deps(graph: &[AbstractTx]) -> Vec<Vec<usize>> {
    // account -> (last writer, readers since that writer)
    let mut chains: BTreeMap<u64, (Option<usize>, Vec<usize>)> = BTreeMap::new();
    let mut all = Vec::with_capacity(graph.len());
    for (i, tx) in graph.iter().enumerate() {
        let (reads, writes) = normalised(tx);
        let mut deps = BTreeSet::new();
        for a in &writes {
            if let Some((writer, readers)) = chains.get(a) {
                if readers.is_empty() {
                    if let Some(w) = writer {
                        deps.insert(*w);
                    }
                } else {
                    deps.extend(readers.iter().copied());
                }
            }
        }
        for a in &reads {
            if let Some((Some(w), _)) = chains.get(a) {
                deps.insert(*w);
            }
        }
        all.push(deps.into_iter().collect());
        for a in &writes {
            chains.insert(*a, (Some(i), Vec::new()));
        }
        for a in &reads {
            chains.entry(*a).or_default().1.push(i);
        }
    }
    all
}

fn conflicts(norm: &[(BTreeSet<u64>, BTreeSet<u64>)], i: usize, j: usize) -> bool {
    let (ri, wi) = &norm[i];
    let (rj, wj) = &norm[j];
    wi.iter().any(|a| rj.contains(a) || wj.contains(a)) || wj.iter().any(|a| ri.contains(a))
}

/// Every conflicting pair in strictly increasing waves and earlier in
/// the flattened order; waves form an exact permutation of `0..n`.
fn assert_canonical_waves(graph: &[AbstractTx], waves: &[Vec<usize>], ctx: &str) {
    let n = graph.len();
    let mut wave_of = vec![usize::MAX; n];
    let mut position = vec![usize::MAX; n];
    let mut pos = 0;
    for (w, wave) in waves.iter().enumerate() {
        assert!(!wave.is_empty(), "{ctx}: empty wave {w}");
        for &i in wave {
            assert!(i < n, "{ctx}: index {i} out of range");
            assert_eq!(wave_of[i], usize::MAX, "{ctx}: tx {i} scheduled twice");
            wave_of[i] = w;
            position[i] = pos;
            pos += 1;
        }
    }
    assert_eq!(
        pos, n,
        "{ctx}: plan does not schedule every tx exactly once"
    );
    let norm: Vec<(BTreeSet<u64>, BTreeSet<u64>)> = graph.iter().map(normalised).collect();
    for i in 0..n {
        for j in (i + 1)..n {
            if conflicts(&norm, i, j) {
                assert!(
                    wave_of[i] < wave_of[j],
                    "{ctx}: conflicting pair ({i},{j}) in waves {} and {}",
                    wave_of[i],
                    wave_of[j]
                );
                assert!(
                    position[i] < position[j],
                    "{ctx}: conflicting pair ({i},{j}) flipped in flattened order"
                );
            }
        }
    }
}

fn assert_sched_plan(graph: &[AbstractTx], meta: &[TxMetadata], plan: &ExecutionPlan, ctx: &str) {
    assert_canonical_waves(graph, &plan.waves, ctx);
    assert_eq!(
        plan.order,
        plan.waves.iter().flatten().copied().collect::<Vec<_>>(),
        "{ctx}: order is not waves flattened"
    );
    assert_eq!(plan.critical_path, plan.waves.len(), "{ctx}: critical_path");
    assert_eq!(
        plan.total_compute,
        meta.iter()
            .fold(0u64, |s, t| s.saturating_add(t.compute_units)),
        "{ctx}: total_compute"
    );
    for wave in &plan.waves {
        assert!(
            wave.windows(2)
                .all(|p| (meta[p[0]].seq, p[0]) < (meta[p[1]].seq, p[1])),
            "{ctx}: wave not sorted by (seq, index): {wave:?}"
        );
    }
    assert_eq!(validate_sched(meta, plan), Ok(()), "{ctx}: validate_plan");
}

/// The seeded corpus: every shape at several sizes/pools. Sizes stay
/// modest so the O(n^2) oracle checks keep the whole file fast in debug.
fn corpus() -> Vec<(u64, Shape, Vec<AbstractTx>)> {
    let mut out = Vec::new();
    for shape in SHAPES {
        for (seed, n, pool) in [
            (1u64, 0usize, 4u64),
            (2, 1, 1),
            (3, 9, 1),
            (4, 64, 2),
            (5, 128, 8),
            (0xAC6E, 192, 16),
            (0xDEAD_BEEF, 160, 64),
            (42, 96, 3),
        ] {
            out.push((seed, shape, generate_graph(seed, shape, n, pool)));
        }
    }
    out
}

fn limits(cu: u64, tx: usize) -> CuPackingLimits {
    CuPackingLimits {
        max_cu_per_wave: cu,
        max_tx_per_wave: tx,
    }
}

// ---------------------------------------------------------------------------
// 1. Seeded graphs vs oracle; canonical order (implicit + checked).
// ---------------------------------------------------------------------------

#[test]
fn seeded_graphs_match_oracle_and_preserve_canonical_order() {
    for (seed, shape, graph) in corpus() {
        let ctx = format!("seed={seed:#x} shape={shape:?} n={}", graph.len());
        let meta = materialise(&graph, Encoding::Sequential);

        let deps = dependencies(&meta);
        assert_eq!(deps, oracle_deps(&graph), "{ctx}: dependencies vs oracle");
        for (i, d) in deps.iter().enumerate() {
            assert!(d.iter().all(|&dep| dep < i), "{ctx}: dep not earlier");
            assert!(!d.contains(&i), "{ctx}: self-dependency at {i}");
        }

        let plan = plan_implicit(&meta);
        assert_sched_plan(&graph, &meta, &plan, &ctx);
        assert_eq!(
            plan_implicit_checked(&meta).unwrap(),
            plan,
            "{ctx}: checked != implicit on canonical metadata"
        );
        // Unbounded packing degenerates to the implicit plan.
        assert_eq!(
            plan_packed_cu(&meta, limits(u64::MAX, usize::MAX)).unwrap(),
            plan,
            "{ctx}: unbounded packed != implicit"
        );
    }
}

#[test]
fn structured_account_ids_do_not_change_the_conflict_graph() {
    // Same abstract graph, five encodings (shared prefixes, sparse high
    // bits, reversed bytes, multiplicative spread): dependencies and
    // plans must be identical. A fingerprint-trusting implementation
    // would invent or drop edges under at least one encoding.
    for (seed, shape, graph) in corpus() {
        if graph.len() < 9 {
            continue;
        }
        let reference_meta = materialise(&graph, Encoding::Sequential);
        let reference_deps = dependencies(&reference_meta);
        let reference_plan = plan_implicit(&reference_meta);
        for encoding in ENCODINGS {
            let meta = materialise(&graph, encoding);
            assert_eq!(
                dependencies(&meta),
                reference_deps,
                "seed={seed:#x} shape={shape:?} encoding={encoding:?}"
            );
            assert_eq!(plan_implicit(&meta), reference_plan);
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Packed + adaptive plans on seeded graphs.
// ---------------------------------------------------------------------------

#[test]
fn seeded_packed_plans_respect_bounds_and_canonical_order() {
    for (seed, shape, graph) in corpus() {
        if graph.is_empty() {
            continue;
        }
        let ctx = format!("seed={seed:#x} shape={shape:?} n={}", graph.len());
        let meta = materialise(&graph, Encoding::SharedPrefix);
        let max_cu = graph.iter().map(|t| t.cu).max().unwrap_or(0).max(1);
        let implicit = plan_implicit(&meta);
        for lim in [
            limits(max_cu, 1),
            limits(max_cu, 3),
            limits(max_cu * 2 + 7, 2),
            limits(max_cu * 8, 8),
            limits(u64::MAX, 4),
        ] {
            let plan = plan_packed_cu(&meta, lim).unwrap();
            assert_sched_plan(&graph, &meta, &plan, &ctx);
            assert_eq!(
                validate_plan_with_limits(&meta, &plan, lim),
                Ok(()),
                "{ctx}: packed plan fails its own bounds {lim:?}"
            );
            for wave in &plan.waves {
                assert!(wave.len() <= lim.max_tx_per_wave, "{ctx}: tx bound");
                let cu: u64 = wave.iter().map(|&i| meta[i].compute_units).sum();
                assert!(cu <= lim.max_cu_per_wave, "{ctx}: CU bound {cu} > {lim:?}");
            }
            assert!(
                plan.waves.len() >= implicit.waves.len(),
                "{ctx}: packing beat the dependency lower bound"
            );
        }
    }
}

#[test]
fn seeded_adaptive_plans_preserve_canonical_order_and_outcomes() {
    for (seed, shape, graph) in corpus() {
        let ctx = format!("seed={seed:#x} shape={shape:?} n={}", graph.len());
        let txs = materialise_access(&graph);
        let serial: Vec<Vec<usize>> = (0..graph.len()).map(|i| vec![i]).collect();
        let canonical_outcome = simulate_outcomes(&txs, &serial);
        for workers in [0usize, 1, 2, 3, 8, 64] {
            let cfg = AdaptiveConfig {
                workers,
                hot_write_threshold: None,
            };
            let plan = plan_adaptive(&txs, cfg);
            assert_canonical_waves(&graph, &plan.waves, &ctx);
            assert!(
                validate_adaptive(&txs, &plan.waves, workers),
                "{ctx}: adaptive plan invalid at workers={workers}"
            );
            assert!(
                plan.waves.iter().all(|w| w.len() <= workers.max(1)),
                "{ctx}: worker cap exceeded"
            );
            // Zero divergence from canonical serial execution.
            assert_eq!(
                simulate_outcomes(&txs, &plan.waves),
                canonical_outcome,
                "{ctx}: adaptive outcome diverged at workers={workers}"
            );
            assert!(
                plan.waves.len() >= plan.lower_bound_waves,
                "{ctx}: below LB"
            );
            if workers <= 1 {
                assert_eq!(plan.waves, serial, "{ctx}: 1 worker must be serial");
            }
        }
        // Join detection is bounded and deterministic on every graph.
        let joins = detect_joins(&txs);
        assert_eq!(joins, detect_joins(&txs), "{ctx}: detect_joins repeat");
        for join in &joins.joins {
            assert!(join.predecessors.len() >= 2, "{ctx}: join fan-in < 2");
            assert!(
                join.predecessors.windows(2).all(|w| w[0] < w[1]),
                "{ctx}: join predecessors not ascending"
            );
            assert!(
                join.predecessors.iter().all(|&p| p < join.tx),
                "{ctx}: join predecessor not canonical-earlier"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Deterministic repeat: pure function of the input.
// ---------------------------------------------------------------------------

/// Stable byte encoding of a plan, so "deterministic" means identical
/// bytes, not just equal-after-normalisation.
fn plan_bytes(plan: &ExecutionPlan) -> Vec<u8> {
    let mut out = Vec::new();
    for wave in &plan.waves {
        out.extend_from_slice(&(wave.len() as u64).to_le_bytes());
        for &i in wave {
            out.extend_from_slice(&(i as u64).to_le_bytes());
        }
    }
    out.extend_from_slice(&(plan.critical_path as u64).to_le_bytes());
    out.extend_from_slice(&plan.total_compute.to_le_bytes());
    out
}

#[test]
fn deterministic_repeat_interleaved_and_rebuilt() {
    let graphs: Vec<Vec<AbstractTx>> = SHAPES
        .iter()
        .map(|&shape| generate_graph(0xF00D, shape, 160, 8))
        .collect();
    let metas: Vec<Vec<TxMetadata>> = graphs
        .iter()
        .map(|g| materialise(g, Encoding::Sequential))
        .collect();
    let lim = limits(500, 8);
    // (dependencies, implicit plan bytes, packed plan bytes) per graph.
    type Reference = (Vec<Vec<usize>>, Vec<u8>, Vec<u8>);
    let reference: Vec<Reference> = metas
        .iter()
        .map(|m| {
            (
                dependencies(m),
                plan_bytes(&plan_implicit(m)),
                plan_bytes(&plan_packed_cu(m, lim).unwrap()),
            )
        })
        .collect();

    // Repeat in reverse order, interleaved with other graphs' planning:
    // no hidden global state may leak between calls.
    for round in 0..6 {
        for (idx, meta) in metas.iter().enumerate().rev() {
            assert_eq!(
                dependencies(meta),
                reference[idx].0,
                "round {round} graph {idx}"
            );
            assert_eq!(plan_bytes(&plan_implicit(meta)), reference[idx].1);
            assert_eq!(
                plan_bytes(&plan_packed_cu(meta, lim).unwrap()),
                reference[idx].2
            );
            let txs = materialise_access(&graphs[idx]);
            let cfg = AdaptiveConfig {
                workers: 4,
                hot_write_threshold: None,
            };
            assert_eq!(plan_adaptive(&txs, cfg), plan_adaptive(&txs, cfg));
        }
    }

    // Rebuilt from the same seed: identical graph, identical plan.
    for (idx, &shape) in SHAPES.iter().enumerate() {
        let rebuilt = generate_graph(0xF00D, shape, 160, 8);
        assert_eq!(rebuilt, graphs[idx], "generator not deterministic");
        let meta = materialise(&rebuilt, Encoding::Sequential);
        assert_eq!(plan_bytes(&plan_implicit(&meta)), reference[idx].1);
    }
}

#[test]
fn access_permutation_duplication_and_overlap_are_invariant() {
    for (seed, shape, graph) in corpus() {
        if graph.len() < 9 {
            continue;
        }
        let ctx = format!("seed={seed:#x} shape={shape:?}");
        let meta = materialise(&graph, Encoding::Sequential);
        let lim = limits(500, 8);

        // Reverse every access list, duplicate entries, and add each
        // written account to reads too (write must still win).
        let mut variant = meta.clone();
        for tx in &mut variant {
            tx.reads.reverse();
            tx.writes.reverse();
            if let Some(&w) = tx.writes.first() {
                tx.reads.push(w);
                tx.writes.push(w);
                tx.reads.push(w);
            }
            if let Some(&r) = tx.reads.first() {
                tx.reads.push(r);
            }
        }
        assert_eq!(dependencies(&variant), dependencies(&meta), "{ctx}: deps");
        assert_eq!(
            plan_implicit(&variant),
            plan_implicit(&meta),
            "{ctx}: implicit"
        );
        assert_eq!(
            plan_packed_cu(&variant, lim).unwrap(),
            plan_packed_cu(&meta, lim).unwrap(),
            "{ctx}: packed"
        );

        let txs = materialise_access(&graph);
        let mut txs_variant = txs.clone();
        for tx in &mut txs_variant {
            tx.reads.reverse();
            tx.writes.reverse();
            if let Some(&w) = tx.writes.first() {
                tx.reads.push(w);
                tx.writes.push(w);
            }
        }
        let cfg = AdaptiveConfig {
            workers: 4,
            hot_write_threshold: None,
        };
        assert_eq!(
            plan_adaptive(&txs_variant, cfg),
            plan_adaptive(&txs, cfg),
            "{ctx}: adaptive"
        );
    }
}

#[test]
fn seq_gaps_and_id_values_do_not_change_wave_membership() {
    // Canonical order is slice order with strictly increasing seq; the
    // absolute seq values and the tx ids are not scheduling inputs.
    for (seed, shape, graph) in corpus() {
        if graph.len() < 9 {
            continue;
        }
        let meta = materialise(&graph, Encoding::Sequential);
        let mut shifted = meta.clone();
        let n = shifted.len();
        for (i, tx) in shifted.iter_mut().enumerate() {
            tx.seq = 1_000_000 + (i as u64) * 17;
            // Unique but reversed ids: descending id order must not
            // become the schedule order.
            tx.id = encode((n - i) as u64, Encoding::Multiplicative);
        }
        let ctx = format!("seed={seed:#x} shape={shape:?}");
        assert_eq!(dependencies(&shifted), dependencies(&meta), "{ctx}");
        assert_eq!(plan_implicit(&shifted), plan_implicit(&meta), "{ctx}");
        assert_eq!(
            plan_implicit_checked(&shifted).unwrap(),
            plan_implicit(&meta),
            "{ctx}"
        );
        assert_eq!(
            plan_packed_cu(&shifted, limits(500, 8)).unwrap(),
            plan_packed_cu(&meta, limits(500, 8)).unwrap(),
            "{ctx}"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Invalid plans rejected: mutations of valid seeded plans.
// ---------------------------------------------------------------------------

fn rebuild_summary(plan: &mut ExecutionPlan) {
    plan.order = plan.waves.iter().flatten().copied().collect();
    plan.critical_path = plan.waves.len();
}

#[test]
fn invalid_plan_mutations_rejected_for_seeded_graphs() {
    let mut unsorted_checked = 0usize;
    for (seed, shape, graph) in corpus() {
        if graph.len() < 16 {
            continue;
        }
        let ctx = format!("seed={seed:#x} shape={shape:?} n={}", graph.len());
        let meta = materialise(&graph, Encoding::Sequential);
        let plan = plan_implicit(&meta);
        let n = graph.len();
        assert_eq!(validate_sched(&meta, &plan), Ok(()), "{ctx}: base plan");

        // Empty wave appended.
        let mut p = plan.clone();
        p.waves.push(Vec::new());
        rebuild_summary(&mut p);
        assert_eq!(
            validate_sched(&meta, &p),
            Err(PlanError::EmptyWave {
                wave: plan.waves.len()
            }),
            "{ctx}: empty wave"
        );

        // Index out of range (checked before the missing index it causes).
        let mut p = plan.clone();
        *p.waves.last_mut().unwrap().last_mut().unwrap() = n + 7;
        rebuild_summary(&mut p);
        assert_eq!(
            validate_sched(&meta, &p),
            Err(PlanError::IndexOutOfRange { index: n + 7 }),
            "{ctx}: out of range"
        );

        // Duplicate index.
        let first = plan.waves[0][0];
        let mut p = plan.clone();
        *p.waves.last_mut().unwrap().last_mut().unwrap() = first;
        rebuild_summary(&mut p);
        assert_eq!(
            validate_sched(&meta, &p),
            Err(PlanError::DuplicateIndex { index: first }),
            "{ctx}: duplicate"
        );

        // Missing index, summary fields repaired so only the omission is wrong.
        let removed = plan.waves[0][0];
        let mut p = plan.clone();
        p.waves[0].remove(0);
        if p.waves[0].is_empty() {
            p.waves.remove(0);
        }
        rebuild_summary(&mut p);
        assert_eq!(
            validate_sched(&meta, &p),
            Err(PlanError::MissingIndex { index: removed }),
            "{ctx}: missing"
        );

        // Order not waves-flattened.
        let mut p = plan.clone();
        p.order.swap(0, 1);
        assert_eq!(
            validate_sched(&meta, &p),
            Err(PlanError::OrderMismatch),
            "{ctx}: order"
        );

        // Corrupt summary fields.
        let mut p = plan.clone();
        p.critical_path += 1;
        assert_eq!(
            validate_sched(&meta, &p),
            Err(PlanError::CriticalPathMismatch {
                expected: plan.waves.len(),
                actual: plan.waves.len() + 1
            }),
            "{ctx}: critical_path"
        );
        let mut p = plan.clone();
        p.total_compute += 1;
        assert_eq!(
            validate_sched(&meta, &p),
            Err(PlanError::TotalComputeMismatch {
                expected: plan.total_compute,
                actual: plan.total_compute + 1
            }),
            "{ctx}: total_compute"
        );

        // Wave internally unsorted by seq (where a multi-tx wave exists).
        if let Some(w) = plan.waves.iter().position(|wave| wave.len() >= 2) {
            let mut p = plan.clone();
            p.waves[w].reverse();
            rebuild_summary(&mut p);
            assert_eq!(
                validate_sched(&meta, &p),
                Err(PlanError::WaveNotSeqSorted { wave: w }),
                "{ctx}: unsorted wave"
            );
            unsorted_checked += 1;
        }

        // Shrunk packing bounds: first violating wave is reported.
        assert_eq!(
            validate_plan_with_limits(&meta, &plan, limits(0, 8)),
            Err(PlanError::ZeroWaveCuLimit),
            "{ctx}: zero CU limit"
        );
        assert_eq!(
            validate_plan_with_limits(&meta, &plan, limits(500, 0)),
            Err(PlanError::ZeroWaveTxLimit),
            "{ctx}: zero tx limit"
        );
        let max_wave_len = plan.waves.iter().map(|w| w.len()).max().unwrap_or(0);
        if max_wave_len >= 2 {
            let cap = max_wave_len - 1;
            let wave = plan.waves.iter().position(|w| w.len() > cap).unwrap();
            assert_eq!(
                validate_plan_with_limits(&meta, &plan, limits(u64::MAX, cap)),
                Err(PlanError::WaveTxCountExceeded {
                    wave,
                    count: plan.waves[wave].len(),
                    limit: cap
                }),
                "{ctx}: tx bound"
            );
        }
        let wave_cu: Vec<u64> = plan
            .waves
            .iter()
            .map(|w| w.iter().map(|&i| meta[i].compute_units).sum())
            .collect();
        let max_wave_cu = wave_cu.iter().copied().max().unwrap_or(0);
        if max_wave_cu >= 2 {
            let cap = max_wave_cu - 1;
            let wave = wave_cu.iter().position(|&cu| cu > cap).unwrap();
            assert_eq!(
                validate_plan_with_limits(&meta, &plan, limits(cap, usize::MAX)),
                Err(PlanError::WaveCuExceeded {
                    wave,
                    total: wave_cu[wave],
                    limit: cap
                }),
                "{ctx}: CU bound"
            );
        }
    }
    assert!(unsorted_checked > 0, "no multi-tx wave was ever mutated");
}

/// Move `tx` into `target_wave` of a copy of `plan`, keeping every
/// structural invariant (permutation, order, summary, seq-sorted waves)
/// so the *only* fault is conflict ordering.
fn move_tx(
    plan: &ExecutionPlan,
    meta: &[TxMetadata],
    tx: usize,
    target_wave: usize,
) -> ExecutionPlan {
    let mut waves: Vec<Vec<usize>> = plan
        .waves
        .iter()
        .map(|w| w.iter().copied().filter(|&i| i != tx).collect())
        .collect();
    // Removing tx may have emptied its old wave; account for the shift.
    let emptied_before = waves[..target_wave].iter().filter(|w| w.is_empty()).count();
    waves.retain(|w| !w.is_empty());
    let target = target_wave - emptied_before;
    waves[target].push(tx);
    waves[target].sort_by_key(|&i| (meta[i].seq, i));
    let mut p = ExecutionPlan {
        order: Vec::new(),
        waves,
        critical_path: 0,
        total_compute: plan.total_compute,
    };
    rebuild_summary(&mut p);
    p
}

#[test]
fn collapsing_or_reversing_a_real_dependency_edge_is_rejected() {
    let mut edges_checked = 0usize;
    for (seed, shape, graph) in corpus() {
        if graph.len() < 16 {
            continue;
        }
        let ctx = format!("seed={seed:#x} shape={shape:?}");
        let meta = materialise(&graph, Encoding::Sequential);
        let plan = plan_implicit(&meta);
        let deps = dependencies(&meta);
        let mut wave_of = vec![usize::MAX; graph.len()];
        for (w, wave) in plan.waves.iter().enumerate() {
            for &i in wave {
                wave_of[i] = w;
            }
        }
        // A deterministic stride sample of dependency edges from every
        // seeded graph (capped per graph so this stays fast in debug;
        // the stride still hits early/middle/late edges of each graph):
        // collapsing the dependent into its dependency's wave, and
        // dragging the dependency into the dependent's wave, must both
        // be rejected as DependencyNotEarlier — never accepted, never a
        // different (structural) error, because the mutation keeps
        // structure valid.
        let edges: Vec<(usize, usize)> = deps
            .iter()
            .enumerate()
            .flat_map(|(tx, tx_deps)| tx_deps.iter().map(move |&dep| (tx, dep)))
            .collect();
        let stride = edges.len().div_ceil(16).max(1);
        for &(tx, dep) in edges.iter().step_by(stride) {
            assert!(wave_of[dep] < wave_of[tx], "{ctx}: base plan edge order");
            for mutated in [
                move_tx(&plan, &meta, tx, wave_of[dep]),
                move_tx(&plan, &meta, dep, wave_of[tx]),
            ] {
                match validate_sched(&meta, &mutated) {
                    Err(PlanError::DependencyNotEarlier { .. }) => {}
                    other => panic!(
                        "{ctx}: edge {dep}->{tx} mutation gave {other:?}, \
                             waves {:?}",
                        mutated.waves
                    ),
                }
                // The bounded validator must reject it too (bounds
                // themselves are satisfied: caps are maximal).
                assert!(matches!(
                    validate_plan_with_limits(&meta, &mutated, limits(u64::MAX, usize::MAX)),
                    Err(PlanError::DependencyNotEarlier { .. })
                ));
                // Rejection is deterministic.
                assert_eq!(
                    validate_sched(&meta, &mutated),
                    validate_sched(&meta, &mutated)
                );
            }
            edges_checked += 1;
        }

        // Adaptive validator (bool) rejects the same collapse, plus
        // structural faults, on the mirrored graph.
        let txs = materialise_access(&graph);
        let adaptive = plan_adaptive(
            &txs,
            AdaptiveConfig {
                workers: 8,
                hot_write_threshold: None,
            },
        );
        assert!(
            validate_adaptive(&txs, &adaptive.waves, 8),
            "{ctx}: base adaptive"
        );
        if let Some((tx, dep)) = deps
            .iter()
            .enumerate()
            .find_map(|(tx, d)| d.first().map(|&dep| (tx, dep)))
        {
            let mut waves = adaptive.waves.clone();
            for wave in &mut waves {
                wave.retain(|&i| i != tx);
            }
            waves.retain(|w| !w.is_empty());
            let dep_wave = waves.iter().position(|w| w.contains(&dep)).unwrap();
            waves[dep_wave].push(tx);
            waves[dep_wave].sort_unstable();
            assert!(
                !validate_adaptive(&txs, &waves, usize::MAX),
                "{ctx}: adaptive accepted collapsed edge {dep}->{tx}"
            );
        }
        // Duplicate / missing / empty / out-of-range / over-cap.
        let mut waves = adaptive.waves.clone();
        waves.push(vec![0]);
        assert!(
            !validate_adaptive(&txs, &waves, 8),
            "{ctx}: adaptive duplicate"
        );
        let mut waves = adaptive.waves.clone();
        waves[0].remove(0);
        waves.retain(|w| !w.is_empty());
        assert!(
            !validate_adaptive(&txs, &waves, 8),
            "{ctx}: adaptive missing"
        );
        let mut waves = adaptive.waves.clone();
        waves.push(Vec::new());
        assert!(
            !validate_adaptive(&txs, &waves, 8),
            "{ctx}: adaptive empty wave"
        );
        let mut waves = adaptive.waves.clone();
        waves[0][0] = graph.len() + 1;
        assert!(
            !validate_adaptive(&txs, &waves, 8),
            "{ctx}: adaptive out of range"
        );
        if adaptive.waves.iter().any(|w| w.len() >= 2) {
            assert!(
                !validate_adaptive(&txs, &adaptive.waves, 1),
                "{ctx}: adaptive over worker cap"
            );
        }
    }
    assert!(edges_checked > 300, "only {edges_checked} edges mutated");
}

// ---------------------------------------------------------------------------
// 5. Non-canonical metadata + packing requests rejected deterministically.
// ---------------------------------------------------------------------------

#[test]
fn noncanonical_metadata_mutations_rejected_deterministically() {
    for shape in SHAPES {
        let graph = generate_graph(777, shape, 64, 8);
        let meta = materialise(&graph, Encoding::Sequential);
        for k in [1usize, 2, 17, 63] {
            // Duplicate seq.
            let mut bad = meta.clone();
            bad[k].seq = bad[k - 1].seq;
            let expected = Err(PlanError::SeqNotStrictlyIncreasing { index: k });
            for _ in 0..8 {
                assert_eq!(plan_implicit_checked(&bad), expected, "{shape:?} k={k}");
                assert_eq!(plan_packed_cu(&bad, limits(10_000, 8)), expected);
            }
            // Seq going backwards.
            let mut bad = meta.clone();
            bad[k].seq = bad[k - 1].seq.saturating_sub(1);
            if k >= 2 {
                assert_eq!(plan_implicit_checked(&bad), expected, "{shape:?} k={k}");
            }
            // Duplicate tx id (copy of an earlier tx).
            let mut bad = meta.clone();
            bad[k].id = bad[0].id;
            assert_eq!(
                plan_implicit_checked(&bad),
                Err(PlanError::DuplicateTxId { index: k }),
                "{shape:?} k={k}"
            );
            assert_eq!(
                plan_packed_cu(&bad, limits(10_000, 8)),
                Err(PlanError::DuplicateTxId { index: k })
            );
            // tx_index disagrees with slice position.
            let mut bad = meta.clone();
            bad[k].tx_index = 10_000 + k;
            assert_eq!(
                plan_implicit_checked(&bad),
                Err(PlanError::TxIndexMismatch {
                    index: k,
                    tx_index: 10_000 + k
                }),
                "{shape:?} k={k}"
            );
        }
        // Two faults: the earliest slice position is reported.
        let mut bad = meta.clone();
        bad[40].id = bad[0].id;
        bad[5].seq = bad[4].seq;
        assert_eq!(
            plan_implicit_checked(&bad),
            Err(PlanError::SeqNotStrictlyIncreasing { index: 5 }),
            "{shape:?}: earliest fault must win"
        );
    }
}

#[test]
fn packing_request_rejections_are_exact_and_deterministic() {
    for shape in SHAPES {
        let graph = generate_graph(31_337, shape, 96, 8);
        let mut meta = materialise(&graph, Encoding::Sequential);
        // Zero limits rejected even though the batch itself is fine,
        // and even for an empty batch.
        assert_eq!(
            plan_packed_cu(&meta, limits(0, 8)),
            Err(PlanError::ZeroWaveCuLimit)
        );
        assert_eq!(
            plan_packed_cu(&meta, limits(500, 0)),
            Err(PlanError::ZeroWaveTxLimit)
        );
        assert_eq!(
            plan_packed_cu(&[], limits(0, 0)),
            Err(PlanError::ZeroWaveCuLimit)
        );

        // Oversized transactions: first in slice order, never split.
        for tx in &mut meta {
            tx.compute_units = 10;
        }
        meta[50].compute_units = 999;
        meta[20].compute_units = 888;
        let expected = Err(PlanError::TxExceedsWaveCu {
            tx: 20,
            compute_units: 888,
            limit: 500,
        });
        for _ in 0..8 {
            assert_eq!(plan_packed_cu(&meta, limits(500, 8)), expected, "{shape:?}");
        }
        // Raising the cap to exactly the largest tx admits the batch.
        let plan = plan_packed_cu(&meta, limits(999, 8)).unwrap();
        assert_eq!(
            validate_plan_with_limits(&meta, &plan, limits(999, 8)),
            Ok(())
        );
    }
}

// ---------------------------------------------------------------------------
// 6. Adversarial fan shapes + degenerate/extreme inputs.
// ---------------------------------------------------------------------------

#[test]
fn war_and_join_fanin_edges_are_exact_under_seed_variation() {
    for seed in [1u64, 7, 99, 0xBEEF] {
        let mut rng = Rng::new(seed);
        // WAR: writer, R readers (seeded count), writer. The second
        // writer depends on exactly the readers — not the first writer
        // (ordered transitively), not a subset.
        let readers = 3 + rng.below(40) as usize;
        let mut graph = vec![AbstractTx {
            reads: vec![],
            writes: vec![5],
            cu: 1,
        }];
        for _ in 0..readers {
            graph.push(AbstractTx {
                reads: vec![5],
                writes: vec![],
                cu: 1,
            });
        }
        graph.push(AbstractTx {
            reads: vec![],
            writes: vec![5],
            cu: 1,
        });
        let meta = materialise(&graph, Encoding::SharedPrefix);
        let deps = dependencies(&meta);
        let writer = graph.len() - 1;
        assert_eq!(
            deps[writer],
            (1..=readers).collect::<Vec<_>>(),
            "seed={seed}: WAR fan-in edges"
        );
        let plan = plan_implicit(&meta);
        assert_eq!(plan.waves.len(), 3, "seed={seed}: WAR waves");
        assert_eq!(plan.waves[1].len(), readers);

        // Join: W writers on distinct accounts, one reader of all.
        // Its dependency set is exactly the writers; join detection
        // reports truncation honestly once fan-in exceeds the bound.
        let writers = 3 + rng.below(30) as usize;
        let mut graph: Vec<AbstractTx> = (0..writers)
            .map(|i| AbstractTx {
                reads: vec![],
                writes: vec![1_000 + i as u64],
                cu: 1,
            })
            .collect();
        graph.push(AbstractTx {
            reads: (0..writers).map(|i| 1_000 + i as u64).collect(),
            writes: vec![9_999],
            cu: 1,
        });
        let meta = materialise(&graph, Encoding::Sequential);
        assert_eq!(
            dependencies(&meta)[writers],
            (0..writers).collect::<Vec<_>>(),
            "seed={seed}: join edges"
        );
        let txs = materialise_access(&graph);
        let joins = detect_joins(&txs);
        assert_eq!(joins.joins.len(), 1, "seed={seed}");
        assert_eq!(joins.joins[0].fan_in, writers);
        assert_eq!(joins.joins[0].truncated, writers > 8, "seed={seed}");
        // Truncated or not, the adaptive plan stays canonical.
        let plan = plan_adaptive(
            &txs,
            AdaptiveConfig {
                workers: 4,
                hot_write_threshold: None,
            },
        );
        assert_canonical_waves(&graph, &plan.waves, "join fan-in");
        assert!(validate_adaptive(&txs, &plan.waves, 4));
    }
}

#[test]
fn degenerate_and_extreme_inputs_never_panic_or_overclaim() {
    // Empty batch everywhere.
    assert_eq!(dependencies(&[]), Vec::<Vec<usize>>::new());
    assert_eq!(plan_implicit(&[]), ExecutionPlan::default());
    assert_eq!(
        plan_implicit_checked(&[]).unwrap(),
        ExecutionPlan::default()
    );
    assert_eq!(
        plan_packed_cu(&[], limits(1, 1)).unwrap(),
        ExecutionPlan::default()
    );
    assert_eq!(validate_sched(&[], &ExecutionPlan::default()), Ok(()));
    assert!(validate_adaptive(&[], &[], 8));
    assert!(!validate_adaptive(&[], &[Vec::new()], 8));

    // All-empty access sets: no conflicts, one implicit wave; packing
    // splits purely by the tx bound, in canonical order.
    let graph: Vec<AbstractTx> = (0..50)
        .map(|_| AbstractTx {
            reads: vec![],
            writes: vec![],
            cu: 0,
        })
        .collect();
    let meta = materialise(&graph, Encoding::Sequential);
    assert!(dependencies(&meta).iter().all(|d| d.is_empty()));
    assert_eq!(
        plan_implicit(&meta).waves,
        vec![(0..50).collect::<Vec<_>>()]
    );
    assert_eq!(
        plan_packed_cu(&meta, limits(1, 7)).unwrap().waves.len(),
        8, // ceil(50/7)
    );
    assert_eq!(
        plan_packed_cu(&meta, limits(1, 7)).unwrap().order,
        (0..50).collect::<Vec<_>>()
    );

    // Pure hot chain with descending CU and reversed ids: canonical
    // order is slice order, full stop — one tx per wave, order 0..n.
    let n = 128;
    let graph: Vec<AbstractTx> = (0..n)
        .map(|i| AbstractTx {
            reads: vec![],
            writes: vec![42],
            cu: (n - i) as u64,
        })
        .collect();
    let mut meta = materialise(&graph, Encoding::Sequential);
    for (i, tx) in meta.iter_mut().enumerate() {
        tx.id = encode((n - i) as u64, Encoding::Reversed);
    }
    let plan = plan_implicit(&meta);
    assert_eq!(plan.waves.len(), n);
    assert_eq!(plan.order, (0..n).collect::<Vec<_>>());
    assert_eq!(
        plan_packed_cu(&meta, limits(u64::MAX, usize::MAX)).unwrap(),
        plan
    );

    // Extreme CU saturates; it never wraps under a bound.
    let graph = vec![
        AbstractTx {
            reads: vec![],
            writes: vec![1],
            cu: u64::MAX,
        },
        AbstractTx {
            reads: vec![],
            writes: vec![2],
            cu: u64::MAX - 1,
        },
    ];
    let meta = materialise(&graph, Encoding::Sequential);
    let plan = plan_implicit(&meta);
    assert_eq!(plan.total_compute, u64::MAX, "saturating total");
    assert_eq!(validate_sched(&meta, &plan), Ok(()));
    assert_eq!(
        validate_plan_with_limits(&meta, &plan, limits(u64::MAX - 1, 2)),
        Err(PlanError::WaveCuExceeded {
            wave: 0,
            total: u64::MAX,
            limit: u64::MAX - 1
        })
    );
    // A cap below the largest single tx is an exact rejection.
    assert_eq!(
        plan_packed_cu(&meta, limits(u64::MAX - 1, 2)),
        Err(PlanError::TxExceedsWaveCu {
            tx: 0,
            compute_units: u64::MAX,
            limit: u64::MAX - 1
        })
    );
    // At the maximal cap a single maximal-CU tx packs validly and
    // deterministically (with a zero-CU companion in the same wave).
    let graph = vec![
        AbstractTx {
            reads: vec![],
            writes: vec![1],
            cu: u64::MAX,
        },
        AbstractTx {
            reads: vec![],
            writes: vec![2],
            cu: 0,
        },
    ];
    let meta = materialise(&graph, Encoding::Sequential);
    let packed = plan_packed_cu(&meta, limits(u64::MAX, 2)).unwrap();
    assert_eq!(packed.waves, vec![vec![0, 1]]);
    assert_eq!(
        validate_plan_with_limits(&meta, &packed, limits(u64::MAX, 2)),
        Ok(())
    );
    assert_eq!(plan_packed_cu(&meta, limits(u64::MAX, 2)).unwrap(), packed);
}
