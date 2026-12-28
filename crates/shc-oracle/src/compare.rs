//! Running a fixture bundle through the engine and comparing the result
//! against the bundle's hand-computed expectations.
//!
//! This compares Hypercore against its own fixture expectations. It does
//! not claim equivalence with Agave or any other client; an external
//! oracle is a separate black-box adapter described in `docs/ARCHITECTURE.md`.

use shc_core::exec::Engine;
use shc_core::hash::to_hex;
use shc_core::types::TxOutcome;

use crate::fixture::{FixtureBundle, bundle_state};

/// Result of running one bundle and comparing it with its expectations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffReport {
    /// True exactly when `mismatches` is empty.
    pub matched: bool,
    /// One human-readable entry per mismatch, in transaction order, with a
    /// root mismatch (if any) last. Empty when everything matched.
    pub mismatches: Vec<String>,
    /// Lowercase hex of the actual final state root after execution.
    pub actual_root_hex: String,
    /// The engine's outcomes, in canonical sequence order (the same order
    /// as the bundle's transactions and expectations).
    pub outcomes: Vec<TxOutcome>,
}

/// Compare expected success flags and fees against actual outcomes,
/// index by index. Returns one mismatch message per problem found; an
/// empty vector means every compared outcome matched.
///
/// Length disagreements are reported as mismatches rather than panicking:
/// if `expected_success` and `expected_fees` differ in length, or either
/// differs from `actual`, that is reported and the overlapping prefix is
/// still compared field by field.
pub fn compare_outcomes(
    expected_success: &[bool],
    expected_fees: &[u64],
    actual: &[TxOutcome],
) -> Vec<String> {
    let mut mismatches = Vec::new();
    if expected_success.len() != expected_fees.len() {
        mismatches.push(format!(
            "expectation length mismatch: {} expected success flags but {} expected fees",
            expected_success.len(),
            expected_fees.len()
        ));
    }
    let expected_len = expected_success.len().min(expected_fees.len());
    if expected_len != actual.len() {
        mismatches.push(format!(
            "outcome count mismatch: expected {expected_len} outcomes, got {}",
            actual.len()
        ));
    }
    for (index, outcome) in actual.iter().enumerate().take(expected_len) {
        if outcome.success != expected_success[index] {
            mismatches.push(format!(
                "tx {index} (seq {}, id {}): expected success={}, got success={}{}",
                outcome.seq,
                to_hex(&outcome.id),
                expected_success[index],
                outcome.success,
                match &outcome.error {
                    Some(error) => format!(" (error: {error})"),
                    None => String::new(),
                }
            ));
        }
        if outcome.fee_charged != expected_fees[index] {
            mismatches.push(format!(
                "tx {index} (seq {}, id {}): expected fee {}, got fee {}",
                outcome.seq,
                to_hex(&outcome.id),
                expected_fees[index],
                outcome.fee_charged
            ));
        }
    }
    mismatches
}

/// Execute a bundle on a fresh engine seeded from its accounts and compare
/// success flags, fees, and — when the bundle pins one — the final state
/// root against the bundle's expectations.
///
/// Execution uses the sequential reference path (`Engine::execute_batch`),
/// which processes transactions in canonical sequence order. Because
/// bundle transactions are already in strictly increasing `seq` order,
/// outcomes line up index-for-index with the expectations.
pub fn run_and_compare(bundle: &FixtureBundle) -> DiffReport {
    let mut engine = Engine::new(bundle_state(bundle));
    let outcomes = engine.execute_batch(&bundle.transactions);
    let actual_root_hex = to_hex(&engine.state.state_root());

    let mut mismatches =
        compare_outcomes(&bundle.expected_success, &bundle.expected_fees, &outcomes);
    if let Some(expected_root) = &bundle.expected_root_hex
        && *expected_root != actual_root_hex
    {
        mismatches.push(format!(
            "state root mismatch: expected {expected_root}, got {actual_root_hex}"
        ));
    }

    DiffReport {
        matched: mismatches.is_empty(),
        mismatches,
        actual_root_hex,
        outcomes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::parse_bundle;

    const SHIPPED: [&str; 3] = [
        include_str!("../../../fixtures/independent-transfers.bundle"),
        include_str!("../../../fixtures/hot-account-conflict-failure.bundle"),
        include_str!("../../../fixtures/duplicate-and-nonce-failure.bundle"),
    ];

    #[test]
    fn shipped_bundles_match_hand_computed_expectations() {
        for text in SHIPPED {
            let bundle = parse_bundle(text).expect("shipped bundle parses");
            let report = run_and_compare(&bundle);
            assert!(
                report.matched,
                "bundle {} mismatched: {:?}",
                bundle.name, report.mismatches
            );
            assert_eq!(report.outcomes.len(), bundle.transactions.len());
            assert_eq!(report.actual_root_hex.len(), 64);
            assert!(
                report
                    .actual_root_hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "root must be lowercase hex: {}",
                report.actual_root_hex
            );
            // Deterministic: running again gives the identical report.
            assert_eq!(run_and_compare(&bundle), report);
        }
    }

    #[test]
    fn pinned_root_matches_after_filling_from_a_run() {
        // Mirrors the coordinator flow for bundles shipped without a root:
        // run once, pin the observed root, run again and require a match.
        let mut bundle = parse_bundle(SHIPPED[0]).expect("parses");
        let first = run_and_compare(&bundle);
        bundle.expected_root_hex = Some(first.actual_root_hex.clone());
        let second = run_and_compare(&bundle);
        assert!(second.matched, "mismatches: {:?}", second.mismatches);
    }

    #[test]
    fn mismatch_detection_success_fee_and_root() {
        let mut bundle = parse_bundle(SHIPPED[0]).expect("parses");

        bundle.expected_success[0] = !bundle.expected_success[0];
        let report = run_and_compare(&bundle);
        assert!(!report.matched);
        assert_eq!(report.mismatches.len(), 1);
        assert!(
            report.mismatches[0].contains("tx 0"),
            "{:?}",
            report.mismatches
        );
        assert!(
            report.mismatches[0].contains("success"),
            "{:?}",
            report.mismatches
        );

        let mut bundle = parse_bundle(SHIPPED[0]).expect("parses");
        bundle.expected_fees[1] += 1;
        let report = run_and_compare(&bundle);
        assert!(!report.matched);
        assert_eq!(report.mismatches.len(), 1);
        assert!(
            report.mismatches[0].contains("tx 1"),
            "{:?}",
            report.mismatches
        );
        assert!(
            report.mismatches[0].contains("fee"),
            "{:?}",
            report.mismatches
        );

        let mut bundle = parse_bundle(SHIPPED[0]).expect("parses");
        bundle.expected_root_hex = Some("00".repeat(32));
        let report = run_and_compare(&bundle);
        assert!(!report.matched);
        assert_eq!(report.mismatches.len(), 1);
        assert!(
            report.mismatches[0].contains("state root mismatch"),
            "{:?}",
            report.mismatches
        );
    }

    #[test]
    fn compare_outcomes_reports_length_mismatches() {
        let bundle = parse_bundle(SHIPPED[0]).expect("parses");
        let report = run_and_compare(&bundle);
        assert!(report.matched);

        // Truncated expectations.
        let mismatches = compare_outcomes(&[true], &[5000], &report.outcomes);
        assert_eq!(mismatches.len(), 1);
        assert!(mismatches[0].contains("outcome count"), "{mismatches:?}");

        // Success/fee expectation lengths disagree with each other.
        let mismatches = compare_outcomes(&[true, true], &[5000], &report.outcomes);
        assert!(
            mismatches.iter().any(|m| m.contains("expectation length")),
            "{mismatches:?}"
        );

        // Exact expectations produce no mismatches.
        let mismatches = compare_outcomes(
            &bundle.expected_success,
            &bundle.expected_fees,
            &report.outcomes,
        );
        assert!(mismatches.is_empty());
    }
}
