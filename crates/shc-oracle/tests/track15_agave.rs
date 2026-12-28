//! Agave differential scale/format, divergence
//! classification, exact accounting. Synthetic vectors only —
//! nothing here is Agave binary evidence or an equivalence claim.

use shc_oracle::agave_diff::{
    AgaveDivergenceKind, AgaveVerdict, CandidateOutcome, CuRecord, Decision, DivergenceLedger,
    DivergenceLogEntry, MAX_CANDIDATES, MAX_CU_RECORDS, compare_candidates, compare_cu_records,
    parse_bundle, serialize_bundle, validate_bundle, validate_provenance,
};

const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn bundle_text(vectors: &str) -> String {
    format!(
        "hypercore-agave-reference 1\n\
         bundle track15\n\
         input-fingerprint {FP}\n\
         evidence synthetic\n\
         binary-name none\n\
         binary-version none\n\
         binary-sha256 none\n\
         command synthetic:track15\n\
         cluster none\n\
         captured-at 2026-12-17T06:00+0545\n\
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
fn output_accounting_reconciles_on_every_divergence_path() {
    let bundle = parse_bundle(&bundle_text(
        "vector a other accept aa bb\n\
         vector b other reject cc none\n\
         vector c other accept dd none\n\
         vector d other reject ee none\n",
    ))
    .unwrap();
    // a: false-reject carrying output. b: reject-agree carrying
    // output. c: accept-agree invalid output, unpinned.
    // d: false-accept with invalid output.
    let report = compare_candidates(
        &bundle,
        &[
            cand("a", Decision::Reject, Some("bb")),
            cand("b", Decision::Reject, Some("00")),
            cand("c", Decision::Accept, Some("ZZ")),
            cand("d", Decision::Accept, Some("XYZ")),
        ],
    );
    let a = report.accounting;
    assert_eq!(report.verdict, AgaveVerdict::Diverged);
    assert_eq!((a.false_accepts, a.false_rejects), (1, 1));
    assert_eq!(a.output_compared, a.output_matched + a.output_diverged);
    assert_eq!(a.output_diverged, 4, "every malformed output examined");
    assert!(a.is_consistent(), "{a:?}");
    assert_eq!(report.divergences_by_kind()["invalid-candidate-output"], 4);
    assert_eq!(
        report.divergences_by_category()["other"],
        report.divergences.len()
    );
}

#[test]
fn empty_pinned_output_is_compared_not_unpinned() {
    let bundle = parse_bundle(&bundle_text("vector a other accept aa empty\n")).unwrap();
    assert_eq!(bundle.vectors[0].expected_output_hex.as_deref(), Some(""));
    // Round-trips through the format.
    assert_eq!(parse_bundle(&serialize_bundle(&bundle)).unwrap(), bundle);
    let ok = compare_candidates(&bundle, &[cand("a", Decision::Accept, Some(""))]);
    assert_eq!(ok.verdict, AgaveVerdict::AgreedComparedVectors);
    assert_eq!(
        (ok.accounting.output_compared, ok.accounting.output_matched),
        (1, 1)
    );
    assert!(ok.accounting.is_consistent());
    // Still not equivalence, and synthetic is not binary evidence.
    assert!(!ok.is_binary_evidence());
    assert!(!ok.equivalence_blockers().is_empty());
    let bad = compare_candidates(&bundle, &[cand("a", Decision::Accept, Some("aa"))]);
    assert_eq!(bad.accounting.output_diverged, 1);
    assert_eq!(bad.divergences[0].expected, "empty");
    assert!(bad.accounting.is_consistent());
}

#[test]
fn candidate_overflow_is_exact_and_blocks_agreement() {
    let bundle = parse_bundle(&bundle_text("vector a other accept aa bb\n")).unwrap();
    let mut candidates = vec![cand("a", Decision::Accept, Some("bb"))];
    candidates.resize(MAX_CANDIDATES + 3, cand("extra", Decision::Accept, None));
    // Index 0 stays the agreeing candidate; the rest are extras.
    let report = compare_candidates(&bundle, &candidates);
    let a = report.accounting;
    assert_eq!(a.candidates_total, MAX_CANDIDATES + 3);
    assert_eq!(a.candidates_processed, MAX_CANDIDATES);
    assert_eq!(a.candidates_over_cap, 3);
    assert_eq!(a.agreed, 1);
    assert_eq!(report.verdict, AgaveVerdict::Diverged);
    assert!(report.is_blocker());
    assert_eq!(report.divergences_by_kind()["candidate-overflow"], 1);
    assert!(a.is_consistent(), "{a:?}");
    assert!(
        report
            .equivalence_blockers()
            .iter()
            .any(|b| b.contains("over the cap"))
    );
}

#[test]
fn duplicate_and_extra_candidate_records_partition_exactly() {
    let bundle = parse_bundle(&bundle_text(
        "vector a other accept aa bb\nvector b other reject cc none\n",
    ))
    .unwrap();
    let report = compare_candidates(
        &bundle,
        &[
            cand("a", Decision::Accept, Some("bb")),
            cand("a", Decision::Accept, Some("bb")),
            cand("a", Decision::Reject, None),
            cand("b", Decision::Reject, None),
            cand("x", Decision::Accept, None),
            cand("x", Decision::Reject, None),
        ],
    );
    let a = report.accounting;
    assert_eq!(a.duplicate_candidates, 1, "one duplicated id");
    assert_eq!(a.duplicate_candidate_records, 3, "three records");
    assert_eq!(a.extra_candidates, 2);
    assert_eq!(a.not_compared, 1);
    assert!(a.is_consistent(), "{a:?}");
    let breakdown = report.not_compared_breakdown();
    assert_eq!(
        breakdown.missing_candidate + breakdown.duplicate_candidate,
        a.not_compared
    );
}

#[test]
fn report_binary_evidence_requires_full_provenance() {
    // Hand-built bundle dressing a non-Agave binary up as
    // agave-binary: bundle validation rejects it, and the report
    // must not call itself binary evidence either.
    let mut bundle = parse_bundle(&bundle_text("vector a other accept aa bb\n")).unwrap();
    bundle.provenance.evidence = shc_oracle::agave_diff::EvidenceKind::AgaveBinary;
    bundle.provenance.binary_name = Some("evil-validator".into());
    bundle.provenance.binary_version = Some("4.5.0".into());
    bundle.provenance.binary_sha256_hex = Some("bb".repeat(32));
    bundle.provenance.command = "evil-validator run".into();
    bundle.provenance.cluster = None;
    assert!(validate_provenance(&bundle.provenance).is_err());
    assert!(validate_bundle(&bundle).is_err());
    assert!(!bundle.is_binary_evidence());
    let report = compare_candidates(&bundle, &[cand("a", Decision::Accept, Some("bb"))]);
    assert!(!report.is_binary_evidence());
    assert_eq!(report.verdict, AgaveVerdict::Diverged);
    assert_eq!(report.divergences_by_kind()["invalid-bundle"], 1);
    assert!(
        report
            .equivalence_blockers()
            .iter()
            .any(|b| b.contains("not binary evidence"))
    );
}

#[test]
fn captured_at_and_version_must_be_real() {
    for bad_date in [
        "2026-02-31",
        "2026-02-29",
        "2026-04-31",
        "0000-01-01",
        "2026-12-17T06:00+9900",
        "2026-12-17T06:00+1460",
        "2026-12-17T06:00+1500",
    ] {
        let text =
            bundle_text("vector a other accept aa bb\n").replace("2026-12-17T06:00+0545", bad_date);
        assert!(parse_bundle(&text).is_err(), "{bad_date} must reject");
    }
    for good_date in ["2024-02-29", "2026-12-17T06:00+1400", "2026-12-17"] {
        let text = bundle_text("vector a other accept aa bb\n")
            .replace("2026-12-17T06:00+0545", good_date);
        assert!(parse_bundle(&text).is_ok(), "{good_date} must parse");
    }
    // Version suffixes: empty components are not versions.
    let binary = bundle_text("vector a other accept aa bb\n")
        .replace("evidence synthetic", "evidence harness-binary")
        .replace("binary-name none", "binary-name my-harness")
        .replace("binary-version none", "binary-version VERSION")
        .replace(
            "binary-sha256 none",
            &format!("binary-sha256 {}", "bb".repeat(32)),
        )
        .replace(
            "command synthetic:track15",
            "command my-harness run-vectors",
        );
    for bad in ["1.2.3-", "1.2.3+", "1.2.3-rc..1", "1.2.3-rc."] {
        assert!(
            parse_bundle(&binary.replace("VERSION", bad)).is_err(),
            "{bad} must reject"
        );
    }
    assert!(parse_bundle(&binary.replace("VERSION", "1.2.3-rc.1")).is_ok());
}

#[test]
fn serialize_cannot_inject_directives_from_hand_built_hex() {
    let mut bundle = parse_bundle(&bundle_text("vector a other accept aa bb\n")).unwrap();
    bundle.vectors[0].input_hex = "aa\nvector evil other accept aa bb".into();
    bundle.vectors[0].expected_output_hex = Some("bb\nend".into());
    let text = serialize_bundle(&bundle);
    assert_eq!(
        text.lines().filter(|l| l.starts_with("vector ")).count(),
        1,
        "injected directive must be neutralized:\n{text}"
    );
    assert_eq!(text.lines().filter(|l| *l == "end").count(), 1);
}

#[test]
fn ledger_log_round_trips_long_hex_and_rejects_noncanonical() {
    let long = "ab".repeat(500);
    let bundle = parse_bundle(&bundle_text(&format!("vector a other accept aa {long}\n"))).unwrap();
    let wrong = "cd".repeat(500);
    let report = compare_candidates(&bundle, &[cand("a", Decision::Accept, Some(&wrong))]);
    let ledger = DivergenceLedger::from_report(&report);
    let log = ledger.render_log();
    let parsed = DivergenceLogEntry::parse_log_line(log.trim()).unwrap();
    assert_eq!(parsed, ledger.log_entries()[0], "full hex must round-trip");
    assert_eq!(parsed.divergence.expected.len(), 1000);
    // Noncanonical spacing / seq forms are not the log format.
    assert!(DivergenceLogEntry::parse_log_line(&log.trim().replace("seq=0", "seq=00")).is_err());
    assert!(DivergenceLogEntry::parse_log_line(&format!(" {}", log.trim())).is_err());
    assert!(
        DivergenceLogEntry::parse_log_line(&log.trim().replace(" divergence ", "  divergence "))
            .is_err()
    );
    // A hand-built entry with a hostile fingerprint cannot inject
    // a second log line.
    let mut entry = ledger.log_entries()[0].clone();
    entry.bundle_fingerprint_hex = "abcd\nseq=9 evil".into();
    assert_eq!(entry.to_log_line().lines().count(), 1);
}

#[test]
fn cu_accounting_total_is_input_not_capped_count() {
    let records: Vec<CuRecord> = (0..MAX_CU_RECORDS + 5)
        .map(|i| CuRecord {
            id: format!("r{i}"),
            category: None,
            expected_cu: Some(100),
            actual_cu: Some(100),
            actual_model: "exact".into(),
        })
        .collect();
    let report = compare_cu_records(&records);
    assert_eq!(report.total, MAX_CU_RECORDS + 5);
    assert_eq!(report.processed, MAX_CU_RECORDS);
    assert_eq!(report.dropped_over_cap, 5);
    assert!(report.truncated);
    assert!(report.is_consistent());
    assert!(report.render().contains("dropped-over-cap=5"));
    assert!(report.render().contains("truncated=true"));
}

#[test]
fn cu_mixed_partition_is_consistent() {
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
        rec("no-exp", None, Some(1)),
        rec("no-act", Some(1), None),
        rec("neither", None, None),
        rec("dup", Some(1), Some(1)),
        rec("dup", Some(2), Some(2)),
    ]);
    assert_eq!(report.total_delta, 15);
    assert_eq!(report.divergences.len(), 1);
    assert_eq!(
        report.divergences[0].kind,
        AgaveDivergenceKind::ComputeUnitMismatch
    );
    assert!(report.is_consistent(), "{report:?}");
}

#[test]
fn scale_bundle_at_vector_cap_compares_exactly() {
    // 10,000 vectors (format cap), half accept half reject, all
    // agreed: accounting must reconcile at scale, verdict is
    // agreement on compared vectors only — never equivalence.
    let mut vectors = String::new();
    let mut candidates = Vec::new();
    for i in 0..10_000 {
        if i % 2 == 0 {
            vectors.push_str(&format!("vector v{i} other accept aa bb\n"));
            candidates.push(cand(&format!("v{i}"), Decision::Accept, Some("bb")));
        } else {
            vectors.push_str(&format!("vector v{i} other reject aa none\n"));
            candidates.push(cand(&format!("v{i}"), Decision::Reject, None));
        }
    }
    let bundle = parse_bundle(&bundle_text(&vectors)).unwrap();
    let report = compare_candidates(&bundle, &candidates);
    let a = report.accounting;
    assert_eq!(
        (a.total, a.compared, a.agreed, a.not_compared),
        (10_000, 10_000, 10_000, 0)
    );
    assert_eq!((a.accept_agreed, a.reject_agreed), (5_000, 5_000));
    assert!(a.is_consistent());
    assert_eq!(report.verdict, AgaveVerdict::AgreedComparedVectors);
    assert!(!report.equivalence_blockers().is_empty());
}
