//! Cost-per-CU ledger + open benchmark corpus (sequence).
//! Seed corpus entries are transcribed from the recorded 2026-12-16
//! bench bundle (synthetic, local, one machine; raw bundle removed);
//! see `docs/BENCHMARKS.md` for provenance and limits.

use shc_core::cost_per_cu::{
    BenchmarkCorpus, CostVerdict, CuModel, Incomparable, LedgerEntry, LedgerError, OperatorPrices,
    ReproductionVerdict, compare_cost, verify_reproduction,
};
use shc_core::hash::to_hex;

const SEED_CORPUS: &str = include_str!("../../../fixtures/cost-per-cu-corpus-v1.txt");

fn seed() -> BenchmarkCorpus {
    BenchmarkCorpus::parse(SEED_CORPUS).expect("seed corpus must parse and reconcile")
}

fn entry<'a>(corpus: &'a BenchmarkCorpus, run_id: &str) -> &'a LedgerEntry {
    corpus
        .entries()
        .iter()
        .find(|e| e.run_id == run_id)
        .expect("run present in seed corpus")
}

/// Illustrative operator price for arithmetic checks only — not a
/// market quote and never a default in the library.
fn machine_prices() -> OperatorPrices {
    OperatorPrices {
        currency: "USD".into(),
        micro_per_core_hour: None,
        micro_per_machine_hour: Some(200_000),
        fixed_micro: 0,
    }
}

#[test]
fn seed_corpus_parses_reconciles_and_digest_is_pinned() {
    let corpus = seed();
    assert_eq!(corpus.entries().len(), 4);
    assert_eq!(
        to_hex(&corpus.digest()),
        "392cc0b730b83a13251e29ed836cab6b5c1b5bc1e7f15f2b7311005780c2b5d1"
    );
    assert_eq!(corpus.render(), SEED_CORPUS);
    for e in corpus.entries() {
        e.validate().unwrap();
        assert_eq!(e.offered, e.rejected_pre_execution + e.executed);
        assert_eq!(e.executed, e.committed + e.failed_execution);
        assert_eq!(
            e.cu_consumed_total,
            e.cu_consumed_committed + e.cu_consumed_failed
        );
        // CPU time and requested limits were not recorded in the
        // bundle: unknown, not zero, and never back-filled.
        assert_eq!(e.cpu_nanos, None);
        assert_eq!(e.cu_requested_executed, None);
    }
}

#[test]
fn seed_cu_models_are_labelled_honestly() {
    let corpus = seed();
    let signed = entry(&corpus, "bench-signed-500k");
    // 500k signed transfers x 1 System instruction x 150 CU.
    assert_eq!(signed.cu_model, CuModel::CanonicalMetered);
    assert_eq!(signed.cu_consumed_committed, 75_000_000);
    assert_eq!(signed.signatures_verified, 500_000);
    for run in [
        "bench-unsigned-independent-500k",
        "bench-unsigned-mixed-500k",
        "bench-unsigned-hot-account-500k",
    ] {
        let e = entry(&corpus, run);
        // 500k generated txs x 200 CU synthetic stamp: a label.
        assert_eq!(e.cu_model, CuModel::SyntheticLabel);
        assert_eq!(e.cu_consumed_committed, 100_000_000);
        assert_eq!(e.signatures_verified, 0);
    }
}

#[test]
fn seed_normalized_cost_at_operator_price() {
    let corpus = seed();
    let signed = entry(&corpus, "bench-signed-500k")
        .normalize(&machine_prices())
        .unwrap();
    // ceil(47.486675455s x 200_000 micro/machine-hour) = 2_639 micro;
    // per million committed CU = ceil(2639 x 1e6 / 75e6) = 36 micro.
    assert_eq!(signed.run_cost_micro, 2_639);
    assert_eq!(signed.micro_per_million_cu_committed, 36);
    assert_eq!(signed.committed_cu_per_wall_second_milli, 1_579_390_413);
    assert!(!signed.synthetic_cu_label);
    assert_eq!(signed.cpu_pico_per_cu, None);

    let hot = entry(&corpus, "bench-unsigned-hot-account-500k")
        .normalize(&machine_prices())
        .unwrap();
    assert_eq!(hot.run_cost_micro, 159);
    assert_eq!(hot.micro_per_million_cu_committed, 2);
    // The label travels with the figure: this is cost per labelled
    // CU of an unsigned synthetic workload, not canonical compute.
    assert!(hot.synthetic_cu_label);
}

#[test]
fn signed_vs_unsigned_is_not_comparable() {
    let corpus = seed();
    let cmp = compare_cost(
        entry(&corpus, "bench-signed-500k"),
        &machine_prices(),
        entry(&corpus, "bench-unsigned-hot-account-500k"),
        &machine_prices(),
    )
    .unwrap();
    // Different workload, different CU denominator, different
    // committed outcome (root): the unsigned run looking ~18x
    // cheaper per CU is not a result.
    assert_eq!(
        cmp.verdict,
        CostVerdict::NotComparable(vec![
            Incomparable::Workload,
            Incomparable::CuModel,
            Incomparable::CommittedOutcome
        ])
    );
    assert!(cmp.first.is_none() && cmp.second.is_none());
}

#[test]
fn per_core_pricing_refuses_unmeasured_cpu() {
    let corpus = seed();
    let core = OperatorPrices {
        currency: "USD".into(),
        micro_per_core_hour: Some(50_000),
        micro_per_machine_hour: None,
        fixed_micro: 0,
    };
    assert_eq!(
        entry(&corpus, "bench-signed-500k").normalize(&core),
        Err(LedgerError::MissingCpuTime)
    );
}

#[test]
fn third_party_rerun_reproduction() {
    let corpus = seed();
    let original = entry(&corpus, "bench-signed-500k").clone();
    let mut rerun = original.clone();
    rerun.run_id = "third-party-rerun-1".into();
    rerun.client = "hypercore 0.1.0".into();
    rerun.hardware_class = "16-vcpu dedicated".into();
    rerun.workers = 8;
    rerun.wall_nanos /= 2;
    rerun.cpu_nanos = Some(90_000_000_000);
    assert_eq!(
        verify_reproduction(&original, &rerun),
        ReproductionVerdict::Reproduced
    );
    // Same speed claim, different root: different work, caught.
    rerun.state_root = [3u8; 32];
    assert_eq!(
        verify_reproduction(&original, &rerun),
        ReproductionVerdict::Mismatch(vec!["state_root"])
    );
}

#[test]
fn ranking_never_crosses_workload_groups() {
    let corpus = seed();
    let groups = corpus.rank_within_workload(&machine_prices()).unwrap();
    // Four distinct workloads: four groups of one. No cross-workload
    // league table is produced.
    assert_eq!(groups.len(), 4);
    assert!(groups.iter().all(|g| g.ranked.len() == 1));
}

#[test]
fn corpus_tampering_and_respelling_fail() {
    // Faster wall time edited in: digest catches it.
    let tampered = SEED_CORPUS.replace("wall_nanos=47486675455", "wall_nanos=4748667545");
    assert_eq!(
        BenchmarkCorpus::parse(&tampered),
        Err(LedgerError::CorpusDigestMismatch)
    );
    // Inflated committed CU edited in: reconciliation catches it
    // before the digest is even checked.
    let tampered = SEED_CORPUS.replace(
        "cu_consumed_committed=75000000",
        "cu_consumed_committed=75000150",
    );
    assert!(matches!(
        BenchmarkCorpus::parse(&tampered),
        Err(LedgerError::CuDoesNotReconcile)
    ));
    // Entry count lying about the blocks present.
    let tampered = SEED_CORPUS.replace("entries=4", "entries=3");
    assert!(matches!(
        BenchmarkCorpus::parse(&tampered),
        Err(LedgerError::Parse(_))
    ));
}

#[test]
fn currency_mismatch_is_not_comparable() {
    let corpus = seed();
    let a = entry(&corpus, "bench-signed-500k").clone();
    let mut b = a.clone();
    b.run_id = "bench-signed-500k-b".into();
    let eur = OperatorPrices {
        currency: "EUR".into(),
        ..machine_prices()
    };
    let cmp = compare_cost(&a, &machine_prices(), &b, &eur).unwrap();
    assert_eq!(
        cmp.verdict,
        CostVerdict::NotComparable(vec![Incomparable::Currency])
    );
}

#[test]
fn identical_rerun_at_same_price_is_within_margin() {
    let corpus = seed();
    let a = entry(&corpus, "bench-signed-500k").clone();
    let mut b = a.clone();
    b.run_id = "bench-signed-500k-b".into();
    let cmp = compare_cost(&a, &machine_prices(), &b, &machine_prices()).unwrap();
    assert_eq!(cmp.verdict, CostVerdict::WithinMargin);
}
