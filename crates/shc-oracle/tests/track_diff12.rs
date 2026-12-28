//! Track diff12: Agave differential accounting/divergence
//! strictness. Synthetic vectors only — nothing here is Agave
//! binary evidence, and agreement on compared vectors is never
//! an equivalence claim.

use shc_oracle::agave_diff::{
    AgaveDivergence, AgaveDivergenceKind, AgaveVerdict, AgreementAccounting, CandidateOutcome,
    CuRecord, Decision, DivergenceLedger, DivergenceLogEntry, VectorCategory, compare_candidates,
    compare_cu_records, parse_bundle,
};

const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn bundle_text(vectors: &str) -> String {
    format!(
        "hypercore-agave-reference 1\n\
         bundle track-diff12\n\
         input-fingerprint {FP}\n\
         evidence synthetic\n\
         binary-name none\n\
         binary-version none\n\
         binary-sha256 none\n\
         command synthetic:track-diff12\n\
         cluster none\n\
         captured-at 2026-12-17T08:53+0545\n\
         {vectors}end\n"
    )
}

fn cand(id: &str, decision: Decision, out: Option<&str>) -> CandidateOutcome {
    CandidateOutcome {
        id: id.into(),
        decision,
        output_hex: out.map(str::to_string),
    }
}

#[test]
fn accounting_consistency_never_overflows_or_wraps() {
    // Hand-built counts whose partition sums overflow usize:
    // inconsistent, not a panic (debug) or wrapped equality.
    let a = AgreementAccounting {
        total: usize::MAX,
        compared: usize::MAX,
        not_compared: 1,
        ..AgreementAccounting::default()
    };
    assert!(!a.is_consistent());
    let a = AgreementAccounting {
        duplicate_candidates: usize::MAX / 2 + 1,
        duplicate_candidate_records: usize::MAX,
        ..AgreementAccounting::default()
    };
    assert!(!a.is_consistent());
}

#[test]
fn accounting_consistency_rejects_impossible_cross_field_counts() {
    // Output matched with no accept-agree to have produced it.
    let a = AgreementAccounting {
        total: 1,
        compared: 1,
        agreed: 1,
        reject_agreed: 1,
        output_compared: 1,
        output_matched: 1,
        candidates_total: 1,
        candidates_processed: 1,
        ..AgreementAccounting::default()
    };
    assert!(!a.is_consistent(), "matched output needs accept-agree");
    // A duplicate group of one record is not a duplicate group.
    let a = AgreementAccounting {
        total: 1,
        not_compared: 1,
        duplicate_candidates: 1,
        duplicate_candidate_records: 1,
        candidates_total: 1,
        candidates_processed: 1,
        ..AgreementAccounting::default()
    };
    assert!(!a.is_consistent(), "duplicate id needs >=2 records");
    // More output buckets than compared vectors.
    let a = AgreementAccounting {
        total: 1,
        compared: 1,
        agreed: 1,
        accept_agreed: 1,
        output_compared: 1,
        output_diverged: 1,
        output_not_compared: 1,
        output_unpinned: 1,
        candidates_total: 1,
        candidates_processed: 1,
        ..AgreementAccounting::default()
    };
    assert!(!a.is_consistent(), "one vector, at most one output bucket");
}

#[test]
fn agreed_label_cannot_hide_divergences_from_blocker_checks() {
    let bundle = parse_bundle(&bundle_text("vector a other reject aa none\n")).unwrap();
    let mut report = compare_candidates(&bundle, &[cand("a", Decision::Reject, None)]);
    assert_eq!(report.verdict, AgaveVerdict::AgreedComparedVectors);
    assert!(!report.is_blocker());
    assert!(!report.has_false_accept());
    // Forge the label/accounting around a real false accept: the
    // divergence ledger entry alone must block and flag.
    report.divergences.push(AgaveDivergence {
        kind: AgaveDivergenceKind::FalseAccept,
        vector_id: "a".into(),
        category: Some(VectorCategory::Other),
        expected: "reject".into(),
        actual: "accept".into(),
    });
    assert!(report.is_blocker());
    assert!(report.has_false_accept());
    assert!(
        report
            .equivalence_blockers()
            .iter()
            .any(|b| b.contains("divergence")),
        "{:?}",
        report.equivalence_blockers()
    );
    // An agreed-labelled report that compared nothing blocks too.
    let mut empty = report.clone();
    empty.divergences.clear();
    empty.accounting = AgreementAccounting::default();
    assert!(empty.is_blocker());
    assert!(
        empty
            .equivalence_blockers()
            .iter()
            .any(|b| b.contains("no vectors were compared"))
    );
}

#[test]
fn unpinned_output_agreement_is_not_blocker_but_never_equivalence() {
    let bundle = parse_bundle(&bundle_text("vector a other accept aa none\n")).unwrap();
    let report = compare_candidates(&bundle, &[cand("a", Decision::Accept, Some("bb"))]);
    assert_eq!(report.verdict, AgaveVerdict::AgreedComparedVectors);
    assert!(!report.is_blocker(), "decision agreement stands");
    assert_eq!(report.accounting.output_not_compared, 1);
    assert!(report.accounting.is_consistent());
    // Still not binary evidence, still not equivalence.
    assert!(!report.is_binary_evidence());
    assert!(!report.equivalence_blockers().is_empty());
}

#[test]
fn hostile_extra_and_cu_ids_are_sanitized_and_log_round_trip() {
    let bundle = parse_bundle(&bundle_text("vector a other accept aa bb\n")).unwrap();
    let report = compare_candidates(
        &bundle,
        &[
            cand("a", Decision::Accept, Some("bb")),
            cand("x:y+z\nseq=9 evil", Decision::Accept, None),
        ],
    );
    let ledger = DivergenceLedger::from_report(&report);
    let log = ledger.render_log();
    assert_eq!(log.lines().count(), 1, "no injected log line: {log}");
    let parsed = DivergenceLogEntry::parse_log_line(log.trim()).unwrap();
    assert_eq!(parsed, ledger.log_entries()[0]);

    let cu = compare_cu_records(&[CuRecord {
        id: "cu:id+1\nseq=9 evil".into(),
        category: None,
        expected_cu: Some(10),
        actual_cu: Some(25),
        actual_model: "m".into(),
    }]);
    assert!(cu.is_consistent(), "{cu:?}");
    let mut ledger = DivergenceLedger::new();
    ledger.extend_cu_report(FP, &cu);
    let parsed = DivergenceLogEntry::parse_log_line(ledger.render_log().trim()).unwrap();
    assert_eq!(parsed, ledger.log_entries()[0]);

    // `+1` is a number to Rust's parser but not canonical log form.
    let line = ledger.render_log();
    assert!(DivergenceLogEntry::parse_log_line(&line.trim().replace("seq=0", "seq=+0")).is_err());
}

#[test]
fn ledger_order_is_candidate_order_independent() {
    let bundle = parse_bundle(&bundle_text("vector a other accept aa bb\n")).unwrap();
    let forward = compare_candidates(
        &bundle,
        &[
            cand("a", Decision::Accept, Some("bb")),
            cand("x", Decision::Accept, None),
            cand("x", Decision::Reject, None),
        ],
    );
    let reversed = compare_candidates(
        &bundle,
        &[
            cand("x", Decision::Reject, None),
            cand("x", Decision::Accept, None),
            cand("a", Decision::Accept, Some("bb")),
        ],
    );
    assert_eq!(forward.divergences, reversed.divergences);
    assert_eq!(forward.accounting, reversed.accounting);
    assert!(forward.accounting.is_consistent());
}

#[test]
fn not_compared_breakdown_partitions_even_for_duplicate_vector_ids() {
    // Invalid bundle (duplicate vector ids) plus duplicate
    // candidates: both vector occurrences are not-compared, and
    // the breakdown must still partition not_compared exactly.
    let mut bundle = parse_bundle(&bundle_text("vector a other accept aa bb\n")).unwrap();
    bundle.vectors.push(bundle.vectors[0].clone());
    let report = compare_candidates(
        &bundle,
        &[
            cand("a", Decision::Accept, Some("bb")),
            cand("a", Decision::Accept, Some("bb")),
        ],
    );
    assert_eq!(report.verdict, AgaveVerdict::Diverged);
    assert_eq!(report.accounting.total, 2);
    assert_eq!(report.accounting.not_compared, 2);
    assert_eq!(report.accounting.duplicate_candidates, 1);
    let breakdown = report.not_compared_breakdown();
    assert_eq!(breakdown.missing_candidate, 0);
    assert_eq!(breakdown.duplicate_candidate, 2);
    assert_eq!(
        breakdown.missing_candidate + breakdown.duplicate_candidate,
        report.accounting.not_compared
    );
    assert!(report.is_blocker());
}

#[test]
fn cu_consistency_cross_checks_outcomes_and_divergences() {
    let rec = |id: &str, e: Option<u64>, a: Option<u64>| CuRecord {
        id: id.into(),
        category: None,
        expected_cu: e,
        actual_cu: a,
        actual_model: "m".into(),
    };
    let report = compare_cu_records(&[
        rec("match", Some(10), Some(10)),
        rec("diff", Some(10), Some(25)),
        rec("none", None, None),
    ]);
    assert!(report.is_consistent(), "{report:?}");

    let mut tampered = report.clone();
    tampered.total_delta += 1;
    assert!(!tampered.is_consistent(), "total delta must tally");

    let mut tampered = report.clone();
    tampered.outcomes[0].delta = Some(5);
    assert!(!tampered.is_consistent(), "matched delta must be zero");

    let mut tampered = report.clone();
    tampered.divergences[0].actual = "26".into();
    assert!(
        !tampered.is_consistent(),
        "divergence must match its outcome"
    );

    let mut tampered = report.clone();
    tampered.divergences[0].kind = AgaveDivergenceKind::FalseAccept;
    assert!(!tampered.is_consistent(), "CU ledger kind is fixed");

    // Overflow-shaped hand-built counts: inconsistent, no panic.
    let mut tampered = report;
    tampered.total = usize::MAX;
    tampered.processed = usize::MAX;
    tampered.dropped_over_cap = 1;
    assert!(!tampered.is_consistent());
}
