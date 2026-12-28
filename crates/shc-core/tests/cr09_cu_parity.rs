//! Per-transaction CU recording and parity reporting.
//!
//! Local CU is **modelled** (150 CU per covered System/Compute
//! Budget instruction); reference CU is **measured** only when a
//! saved bundle recorded the cluster's `meta.computeUnitsConsumed`
//! as `cu=`. The saved bundles currently record none (exporter ran
//! with `include_compute_units` off), so real-block CU parity is
//! unproven: zero compared, not zero diverged-as-success.

use shc_core::compute_budget::{
    COMPUTE_BUDGET_PROGRAM_ID, CuProvenance, InstructionCuCharge, SYSTEM_PROGRAM_ID, record_tx_cu,
    record_tx_cu_charges,
};
use shc_core::cost_per_cu::{
    CuParityEntry, CuParityReport, CuParityStatus, LedgerError, TxCuOutcome,
};

const CB: [u8; 32] = COMPUTE_BUDGET_PROGRAM_ID;
const SYS: [u8; 32] = SYSTEM_PROGRAM_ID;
const UNMODELLED: [u8; 32] = [7; 32];

fn entry(
    tx_index: usize,
    outcome: TxCuOutcome,
    programs: &[[u8; 32]],
    limit: u32,
    reference_cu: Option<u64>,
) -> CuParityEntry {
    CuParityEntry {
        tx_index,
        outcome,
        local: record_tx_cu(programs.iter(), limit),
        reference_cu,
    }
}

#[test]
fn records_consumed_modelled_and_charged_limit_separately() {
    // Mainnet slot 482183926 shapes: single transfer at limit 150,
    // legacy limit+price+transfer at limit 450.
    let single = record_tx_cu([&SYS], 150);
    assert_eq!(single.modelled_consumed_cu, Some(150));
    assert_eq!(single.charged_cu_limit, 150);
    assert_eq!(single.unused_cu(), Some(0));
    assert_eq!(single.exceeds_limit_at, None);
    assert_eq!(single.provenance, CuProvenance::ModelledExactBuiltin150);
    assert_eq!(single.provenance.as_str(), "modelled-exact-builtin-150");

    // Consumed 450, charged on the 200,000 limit: different numbers,
    // both recorded, neither substituted for the other.
    let legacy = record_tx_cu([&CB, &CB, &SYS], 200_000);
    assert_eq!(legacy.instruction_count, 3);
    assert_eq!(legacy.covered_instruction_count, 3);
    assert_eq!(legacy.modelled_consumed_cu, Some(450));
    assert_eq!(legacy.charged_cu_limit, 200_000);
    assert_eq!(legacy.unused_cu(), Some(199_550));
}

#[test]
fn unmodelled_instruction_means_unknown_not_zero() {
    let record = record_tx_cu([&CB, &UNMODELLED, &SYS], 200_000);
    assert_eq!(record.modelled_consumed_cu, None);
    assert_eq!(record.covered_instruction_count, 2);
    assert_eq!(
        record.provenance,
        CuProvenance::NotModelled {
            first_unmodelled_index: 1
        }
    );
    assert_eq!(record.unused_cu(), None);
    // Charged limit is still recorded even when consumption is not.
    assert_eq!(record.charged_cu_limit, 200_000);
    // Exceeding the limit after an unmodelled instruction is not
    // decidable, and must not be reported as within-limit proof.
    let record = record_tx_cu([&UNMODELLED, &SYS, &SYS], 150);
    assert_eq!(record.exceeds_limit_at, None);
    assert_eq!(record.modelled_consumed_cu, None);
}

#[test]
fn exceeds_limit_at_first_crossing_instruction() {
    let record = record_tx_cu([&CB, &CB, &SYS], 449);
    assert_eq!(record.modelled_consumed_cu, Some(450));
    assert_eq!(record.exceeds_limit_at, Some(2));
    assert_eq!(record.unused_cu(), None);
    // Exactly at the limit commits under the model.
    assert_eq!(record_tx_cu([&CB, &CB, &SYS], 450).exceeds_limit_at, None);
}

#[test]
fn parity_statuses_and_exact_deltas() {
    let report = CuParityReport::build(vec![
        // Matched exactly.
        entry(0, TxCuOutcome::Committed, &[CB, CB, SYS], 450, Some(450)),
        // Model overstates by 150.
        entry(1, TxCuOutcome::Committed, &[CB, SYS], 200_000, Some(150)),
        // Model understates by 850.
        entry(2, TxCuOutcome::Committed, &[SYS], 200_000, Some(1_000)),
        // No reference recorded: not compared, not matched.
        entry(3, TxCuOutcome::Committed, &[SYS], 150, None),
        // Reference present, local unmodelled: not compared.
        entry(
            4,
            TxCuOutcome::Committed,
            &[UNMODELLED],
            200_000,
            Some(5_000),
        ),
        // Neither side.
        entry(
            5,
            TxCuOutcome::FailedExecution,
            &[UNMODELLED],
            200_000,
            None,
        ),
    ])
    .unwrap();
    assert_eq!(report.total, 6);
    assert_eq!(report.compared, 3);
    assert_eq!(report.matched, 1);
    assert_eq!(report.diverged, 2);
    assert_eq!(report.reference_missing, 1);
    assert_eq!(report.local_not_modelled, 1);
    assert_eq!(report.both_missing, 1);
    assert_eq!(
        report.total,
        report.matched
            + report.diverged
            + report.reference_missing
            + report.local_not_modelled
            + report.both_missing
    );
    // Exact deltas: 0 + 150 - 850.
    assert_eq!(report.entries[1].delta(), Some(150));
    assert_eq!(report.entries[2].delta(), Some(-850));
    assert_eq!(report.entries[3].delta(), None);
    assert_eq!(report.total_delta, -700);
    assert_eq!(report.max_abs_delta, 850);
    assert_eq!(report.entries[0].status(), CuParityStatus::Matched);
    assert_eq!(report.entries[3].status(), CuParityStatus::ReferenceMissing);
    assert!(!report.parity_proven_for_compared());
}

#[test]
fn zero_compared_is_not_parity_and_all_matched_is() {
    // The saved-bundle situation: modelled local values, no
    // reference CU anywhere. Compared = 0 proves nothing.
    let report = CuParityReport::build(vec![
        entry(0, TxCuOutcome::Committed, &[SYS], 150, None),
        entry(1, TxCuOutcome::Committed, &[CB, CB, SYS], 450, None),
    ])
    .unwrap();
    assert_eq!(report.compared, 0);
    assert_eq!(report.reference_missing, 2);
    assert!(!report.parity_proven_for_compared());

    let report = CuParityReport::build(vec![
        entry(0, TxCuOutcome::Committed, &[SYS], 150, Some(150)),
        entry(1, TxCuOutcome::Committed, &[CB, CB, SYS], 450, Some(450)),
    ])
    .unwrap();
    assert_eq!(report.compared, 2);
    assert_eq!(report.total_delta, 0);
    assert!(report.parity_proven_for_compared());
}

#[test]
fn modelled_exceeds_limit_but_committed_blocks_parity() {
    // No reference CU, but the outcome itself diverges from the
    // model: 450 modelled against a 449 limit cannot commit.
    let report = CuParityReport::build(vec![entry(
        0,
        TxCuOutcome::Committed,
        &[CB, CB, SYS],
        449,
        Some(450),
    )])
    .unwrap();
    assert_eq!(report.matched, 1);
    assert_eq!(report.modelled_exceeds_limit_committed, 1);
    assert!(!report.parity_proven_for_compared());
}

#[test]
fn aggregate_sums_split_committed_failed_charged_and_partial() {
    let report = CuParityReport::build(vec![
        entry(2, TxCuOutcome::FailedExecution, &[CB, SYS], 1_000, None),
        entry(0, TxCuOutcome::Committed, &[SYS], 150, None),
        entry(1, TxCuOutcome::Committed, &[UNMODELLED], 200_000, None),
        // Rejected pre-execution: excluded from every executed sum.
        entry(3, TxCuOutcome::RejectedPreExecution, &[SYS], 200_000, None),
    ])
    .unwrap();
    // Entries sorted by tx_index regardless of input order.
    assert_eq!(
        report
            .entries
            .iter()
            .map(|e| e.tx_index)
            .collect::<Vec<_>>(),
        vec![0, 1, 2, 3]
    );
    assert_eq!(report.modelled_cu_committed, 150);
    assert_eq!(report.modelled_cu_failed, 300);
    // Charged basis is the limit sum over executed txs only.
    assert_eq!(report.charged_cu_limit_executed, 150 + 200_000 + 1_000);
    // One executed tx is unmodelled: modelled sums are partial.
    assert_eq!(report.unmodelled_executed, 1);
}

#[test]
fn duplicate_tx_index_rejected() {
    let dup = vec![
        entry(0, TxCuOutcome::Committed, &[SYS], 150, None),
        entry(0, TxCuOutcome::Committed, &[SYS], 150, Some(150)),
    ];
    assert_eq!(
        CuParityReport::build(dup),
        Err(LedgerError::DuplicateTxIndex(0))
    );
}

#[test]
fn render_labels_modelled_vs_measured() {
    let report = CuParityReport::build(vec![entry(
        0,
        TxCuOutcome::Committed,
        &[CB, CB, SYS],
        450,
        Some(450),
    )])
    .unwrap();
    let text = report.render();
    assert!(text.contains("compared=1 matched=1 diverged=0"), "{text}");
    assert!(
        text.contains("modelled_consumed=450 (modelled-exact-builtin-150)"),
        "{text}"
    );
    assert!(text.contains("reference_measured=450 delta=0"), "{text}");
    assert!(text.contains("charged_limit=450"), "{text}");
}

/// Evidence check on the saved bundles: reference CU is absent, so
/// no real-block CU comparison can be claimed from them yet. If a
/// future export records `cu=`, this test fails loudly and the
/// parity numbers must be recomputed from the new bundles.
#[test]
fn saved_bundles_record_no_reference_cu() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let mut bundle_count = 0usize;
    let mut tx_with_expectation = 0usize;
    let mut tx_with_reference_cu = 0usize;
    for dir in ["devnet", "devnet-2026-12-17", "devnet-2026-12-17-0450z"] {
        for file in std::fs::read_dir(fixtures.join(dir)).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_none_or(|e| e != "bundle") {
                continue;
            }
            bundle_count += 1;
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                text.contains("compute units not recorded (include_compute_units is off)"),
                "{} must carry the exporter note",
                path.display()
            );
            for line in text.lines() {
                if line.contains(" expect=") {
                    tx_with_expectation += 1;
                }
                // A recorded reference is a `cu=<digits>` suffix
                // token, not the `cu=` mention in the header note.
                if line.split_whitespace().any(|t| {
                    t.strip_prefix("cu=")
                        .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                }) {
                    tx_with_reference_cu += 1;
                }
            }
        }
    }
    assert_eq!(bundle_count, 9);
    assert_eq!(tx_with_expectation, 289); // 267 committed + 22 execution-failed
    assert_eq!(tx_with_reference_cu, 0);

    // Mainnet sample likewise: 276 txs, compute units not recorded.
    let sample = std::fs::read_to_string(fixtures.join("real-block-sample.json")).unwrap();
    assert!(sample.contains("\"include_compute_units\": false"));
    assert!(sample.contains("\"slot\": 482183926"));
}

#[test]
fn allocation_bound_is_not_consumption_and_names_the_miss() {
    // Real shape: devnet slot 533729156 tx 18 committed on chain
    // with limit 150,000; charges are CB + CB + Memo + System.
    // Bound total 200,450 exceeds the limit by exactly 50,450, so
    // bound-based admission misses it — a coverage cause, not a
    // consumed-CU divergence. Consumed stays unknown (None).
    let local = record_tx_cu_charges(
        [
            InstructionCuCharge::Exact(150),
            InstructionCuCharge::Exact(150),
            InstructionCuCharge::AllocationBound(200_000),
            InstructionCuCharge::Exact(150),
        ],
        150_000,
    );
    assert_eq!(local.modelled_consumed_cu, None);
    assert_eq!(local.allocation_bound_cu, Some(200_450));
    assert_eq!(local.bound_exceeds_limit_at, Some(2));
    assert_eq!(
        local.provenance,
        CuProvenance::AllocationBoundOnly {
            first_bound_index: 2
        }
    );
    assert_eq!(local.provenance.as_str(), "allocation-bound-only");
    let report = CuParityReport::build(vec![CuParityEntry {
        tx_index: 18,
        outcome: TxCuOutcome::Committed,
        local,
        reference_cu: None,
    }])
    .unwrap();
    assert_eq!(report.bound_exceeds_limit_committed, 1);
    assert_eq!(report.diverged, 0);
    assert_eq!(report.compared, 0);
    assert!(report.render().contains("bound_exceeds_limit_committed=1"));
}
