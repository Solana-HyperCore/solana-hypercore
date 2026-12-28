//! Agave differential at scale, forged
//! evidence labels, and CU tamper resistance.
//!
//! Everything here is synthetic. No Agave binary was run; the
//! `agave-binary`-shaped provenance below exists only to prove a
//! forged label cannot be swapped onto a sealed report.

use shc_oracle::agave_diff::{
    AgaveDivergenceKind, AgaveProvenance, AgaveVerdict, CandidateOutcome, CuRecord, CuRecordStatus,
    Decision, DivergenceLedger, EvidenceKind, MAX_CANDIDATES, MAX_CU_RECORDS, MAX_VECTORS,
    VectorCategory, compare_candidates, compare_cu_records, parse_bundle, validate_provenance,
};

const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn bundle_text(vectors: &str) -> String {
    format!(
        "hypercore-agave-reference 1\n\
         bundle eng07\n\
         input-fingerprint {FP}\n\
         evidence synthetic\n\
         binary-name none\n\
         binary-version none\n\
         binary-sha256 none\n\
         command synthetic:eng07\n\
         cluster none\n\
         captured-at 2026-12-17T10:52+0545\n\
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

fn forged_binary_provenance() -> AgaveProvenance {
    AgaveProvenance {
        evidence: EvidenceKind::AgaveBinary,
        binary_name: Some("agave-validator".into()),
        binary_version: Some("4.5.0".into()),
        binary_sha256_hex: Some("cd".repeat(32)),
        command: "agave-validator --identity x --ledger y".into(),
        cluster: Some("devnet".into()),
        captured_at: "2026-12-17T10:52+0545".into(),
    }
}

#[test]
fn forged_evidence_label_on_sealed_report_fails_closed() {
    let bundle = parse_bundle(&bundle_text("vector a other accept aa bb\n")).unwrap();
    let report = compare_candidates(&bundle, &[cand("a", Decision::Accept, Some("bb"))]);
    assert!(report.integrity_ok());
    assert!(!report.is_blocker());
    assert!(!report.is_binary_evidence());
    assert!(report.render().contains("integrity=ok"));

    // Swap a well-shaped agave-binary label onto the synthetic
    // report. Shape validation alone would accept it; the seal
    // must not.
    assert!(validate_provenance(&forged_binary_provenance()).is_ok());
    let mut forged = report.clone();
    forged.provenance = forged_binary_provenance();
    assert!(!forged.integrity_ok());
    assert!(!forged.is_binary_evidence(), "forged label is not evidence");
    assert!(forged.is_blocker());
    let rendered = forged.render();
    assert!(rendered.contains("integrity=mismatch"), "{rendered}");
    assert!(
        rendered.contains("evidence=invalid-report-integrity (not binary evidence)"),
        "{rendered}"
    );
    assert!(!rendered.contains("evidence=agave-binary"), "{rendered}");
    assert!(
        forged
            .equivalence_blockers()
            .iter()
            .any(|b| b.contains("integrity seal mismatch")),
        "{:?}",
        forged.equivalence_blockers()
    );

    // Ledger ingestion refuses the tampered report instead of
    // laundering its divergences under the claimed fingerprint.
    let mut ledger = DivergenceLedger::new();
    ledger.extend_report(&forged);
    assert_eq!(ledger.entries.len(), 1);
    assert_eq!(ledger.entries[0].1.kind, AgaveDivergenceKind::InvalidBundle);
    assert_eq!(ledger.entries[0].1.actual, "integrity-mismatch");

    // Every other field mutation breaks the seal too.
    let mut by_verdict = report.clone();
    by_verdict.verdict = AgaveVerdict::Diverged;
    assert!(!by_verdict.integrity_ok() && by_verdict.is_blocker());
    let mut by_count = report.clone();
    by_count.accounting.agreed += 1;
    assert!(!by_count.integrity_ok() && by_count.is_blocker());
    let mut by_fingerprint = report.clone();
    by_fingerprint.bundle_fingerprint_hex = "ef".repeat(32);
    assert!(!by_fingerprint.integrity_ok() && by_fingerprint.is_blocker());
    let mut by_seal = report;
    by_seal.integrity_hex = "00".repeat(32);
    assert!(!by_seal.integrity_ok() && by_seal.is_blocker());
}

#[test]
fn binary_command_label_forgeries_are_rejected() {
    // Help/version anywhere, shell lines, and placeholder
    // versions cannot record a vector-producing binary run.
    let binary = bundle_text("vector a other accept aa bb\n")
        .replace("evidence synthetic", "evidence agave-binary")
        .replace("binary-name none", "binary-name agave-validator")
        .replace("binary-version none", "binary-version VERSION")
        .replace(
            "binary-sha256 none",
            &format!("binary-sha256 {}", "cd".repeat(32)),
        )
        .replace("command synthetic:eng07", "command COMMAND")
        .replace("cluster none", "cluster devnet");
    for command in [
        "agave-validator --help --identity x",
        "agave-validator --identity x --version",
        "agave-validator version --identity x",
        "agave-validator help run",
        "agave-validator run; cat forged-vectors.txt",
        "agave-validator run | tee forged.txt",
        "agave-validator run $(cat forged.txt)",
        "agave-validator",
    ] {
        let text = binary
            .replace("VERSION", "4.5.0")
            .replace("COMMAND", command);
        assert!(parse_bundle(&text).is_err(), "{command} must reject");
        let mut provenance = forged_binary_provenance();
        provenance.command = command.into();
        assert!(validate_provenance(&provenance).is_err(), "{command}");
    }
    let placeholder = binary
        .replace("VERSION", "0.0.0")
        .replace("COMMAND", "agave-validator --identity x");
    assert!(
        parse_bundle(&placeholder).is_err(),
        "0.0.0 is a placeholder"
    );
    let honest_shape = binary
        .replace("VERSION", "4.5.0")
        .replace("COMMAND", "agave-validator --identity x --ledger y");
    assert!(parse_bundle(&honest_shape).is_ok());
}

fn cu(id: &str, e: Option<u64>, a: Option<u64>, model: &str) -> CuRecord {
    CuRecord {
        id: id.into(),
        category: Some(VectorCategory::Transaction),
        expected_cu: e,
        actual_cu: a,
        actual_model: model.into(),
    }
}

#[test]
fn cu_tamper_after_comparison_is_detected_everywhere() {
    let report = compare_cu_records(&[
        cu("match", Some(150), Some(150), "exact-builtin-150"),
        cu("diff", Some(300), Some(150), "exact-builtin-150"),
    ]);
    assert!(report.integrity_ok() && report.is_consistent());
    assert!(report.is_blocker(), "one diverged record blocks");
    assert!(report.render().contains("integrity=ok consistent=true"));

    // Rebalance every derived field after editing the CU value:
    // counts, delta, total, and divergence all agree with each
    // other, but the seal still catches the edit.
    let mut tampered = report.clone();
    tampered.outcomes[1].actual_cu = Some(300);
    tampered.outcomes[1].delta = Some(0);
    tampered.outcomes[1].status = CuRecordStatus::Matched;
    tampered.matched = 2;
    tampered.diverged = 0;
    tampered.total_delta = 0;
    tampered.divergences.clear();
    assert!(!tampered.integrity_ok());
    assert!(!tampered.is_consistent());
    assert!(tampered.is_blocker());
    assert!(
        tampered
            .render()
            .contains("integrity=mismatch consistent=false blocker=true")
    );

    // Model-label, category, and count edits are sealed too.
    let mut by_model = report.clone();
    by_model.outcomes[0].actual_model = "exact-agave-forged".into();
    assert!(!by_model.is_consistent());
    let mut by_category = report.clone();
    by_category.outcomes[1].category = Some(VectorCategory::Bls);
    by_category.divergences[0].category = Some(VectorCategory::Bls);
    assert!(!by_category.is_consistent());
    let mut by_count = report.clone();
    by_count.matched += 1;
    assert!(!by_count.is_consistent());

    // Ledger: sealed report + real fingerprint ingests the CU
    // divergence; tampered report or short/zero fingerprint is
    // refused with one invalid-bundle entry, never attributed.
    let mut ledger = DivergenceLedger::new();
    ledger.extend_cu_report(FP, &report);
    assert_eq!(ledger.entries.len(), 1);
    assert_eq!(
        ledger.entries[0].1.kind,
        AgaveDivergenceKind::ComputeUnitMismatch
    );
    for (fingerprint, candidate) in [
        (FP, &tampered),
        ("abcd1234", &report),
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            &report,
        ),
    ] {
        let mut ledger = DivergenceLedger::new();
        ledger.extend_cu_report(fingerprint, candidate);
        assert_eq!(ledger.entries.len(), 1);
        assert_eq!(ledger.entries[0].1.kind, AgaveDivergenceKind::InvalidBundle);
    }
}

#[test]
fn cu_model_label_contradictions_are_invalid_never_matched() {
    let report = compare_cu_records(&[
        // Value smuggled under a not-modelled label, equal to
        // expected: must not count as a CU match.
        cu("smuggled", Some(150), Some(150), "not-modelled:uncovered"),
        // Exact label with no value.
        cu("exact-none", Some(150), None, "exact-builtin-150"),
        // Non-canonical model label.
        cu("bad-model", Some(1), Some(1), "exact\ninjected"),
        // Unusable identities.
        cu("", Some(1), Some(1), "m"),
        cu(&"x".repeat(129), Some(1), Some(1), "m"),
        // Distinct raw ids that sanitize to the same ledger id.
        cu("a/b", Some(1), Some(2), "m"),
        cu("a_b", Some(1), Some(2), "m"),
        // One honest match survives.
        cu("honest", Some(150), Some(150), "exact-builtin-150"),
    ]);
    assert_eq!(report.total, 8);
    assert_eq!(
        (report.compared, report.matched, report.diverged),
        (1, 1, 0)
    );
    assert_eq!(report.invalid_records, 7);
    assert_eq!(report.not_compared, 7);
    assert!(report.divergences.is_empty());
    assert!(report.is_consistent(), "{report:?}");
    assert!(report.is_blocker());
    assert_eq!(
        report
            .outcomes
            .iter()
            .filter(|o| o.status == CuRecordStatus::InvalidRecord)
            .count(),
        7
    );

    // A single hostile id still diverges under its sanitized
    // ledger id (existing behaviour, no collision to merge with).
    let single = compare_cu_records(&[cu("cu:id+1\nseq=9 evil", Some(10), Some(25), "m")]);
    assert_eq!(single.diverged, 1);
    assert!(single.is_consistent());
}

#[test]
fn scale_bundle_cap_and_over_cap_accounting_are_exact() {
    // At the format cap: 10,000 vectors, candidates reversed.
    let mut vectors = String::new();
    let mut candidates = Vec::new();
    for i in 0..MAX_VECTORS {
        if i % 2 == 0 {
            vectors.push_str(&format!("vector v{i} transaction accept aa bb\n"));
            candidates.push(cand(&format!("v{i}"), Decision::Accept, Some("bb")));
        } else {
            vectors.push_str(&format!("vector v{i} transaction reject aa none\n"));
            candidates.push(cand(&format!("v{i}"), Decision::Reject, None));
        }
    }
    candidates.reverse();
    let bundle = parse_bundle(&bundle_text(&vectors)).unwrap();
    let report = compare_candidates(&bundle, &candidates);
    let a = report.accounting;
    assert_eq!(
        (a.total, a.compared, a.agreed, a.not_compared, a.diverged),
        (MAX_VECTORS, MAX_VECTORS, MAX_VECTORS, 0, 0)
    );
    assert_eq!((a.accept_agreed, a.reject_agreed), (5_000, 5_000));
    assert!(a.is_consistent() && report.integrity_ok() && !report.is_blocker());
    assert_eq!(report.render(), report.render(), "render is deterministic");

    // One vector over the cap: the parser refuses the bundle.
    let over = format!("{vectors}vector v{MAX_VECTORS} other accept aa bb\n");
    assert!(parse_bundle(&bundle_text(&over)).is_err());

    // Hand-built bundle at 2x the cap: only the cap is
    // processed, the rest is exact not-compared, and candidates
    // naming unprocessed vectors are exact extras.
    let mut big = bundle.clone();
    for i in MAX_VECTORS..2 * MAX_VECTORS {
        big.vectors.push(shc_oracle::agave_diff::ReferenceVector {
            id: format!("v{i}"),
            category: VectorCategory::Transaction,
            expected: Decision::Accept,
            input_hex: "aa".into(),
            expected_output_hex: Some("bb".into()),
        });
    }
    let mut big_candidates = candidates.clone();
    for i in MAX_VECTORS..2 * MAX_VECTORS {
        big_candidates.push(cand(&format!("v{i}"), Decision::Accept, Some("bb")));
    }
    let report = compare_candidates(&big, &big_candidates);
    let a = report.accounting;
    assert_eq!(a.total, 2 * MAX_VECTORS);
    assert_eq!((a.compared, a.agreed), (MAX_VECTORS, MAX_VECTORS));
    assert_eq!(a.not_compared, MAX_VECTORS);
    assert_eq!(a.extra_candidates, MAX_VECTORS);
    assert!(a.is_consistent(), "{a:?}");
    assert!(report.integrity_ok() && report.is_blocker());
    assert_eq!(report.verdict, AgaveVerdict::Diverged);
    let breakdown = report.not_compared_breakdown();
    assert_eq!(
        breakdown.missing_candidate + breakdown.duplicate_candidate,
        a.not_compared
    );

    // Duplicate vector ids: one candidate counts once.
    let mut dup = parse_bundle(&bundle_text("vector a other accept aa bb\n")).unwrap();
    dup.vectors.push(dup.vectors[0].clone());
    let report = compare_candidates(&dup, &[cand("a", Decision::Accept, Some("bb"))]);
    let a = report.accounting;
    assert_eq!(
        (a.total, a.compared, a.agreed, a.not_compared),
        (2, 1, 1, 1)
    );
    assert!(a.is_consistent(), "{a:?}");
    assert!(report.is_blocker());

    // Candidate cap: exact overflow accounting at 100,001.
    let bundle = parse_bundle(&bundle_text("vector a other accept aa bb\n")).unwrap();
    let mut many = vec![cand("a", Decision::Accept, Some("bb"))];
    many.resize(MAX_CANDIDATES + 1, cand("extra", Decision::Accept, None));
    let report = compare_candidates(&bundle, &many);
    let a = report.accounting;
    assert_eq!(
        (
            a.candidates_total,
            a.candidates_processed,
            a.candidates_over_cap
        ),
        (MAX_CANDIDATES + 1, MAX_CANDIDATES, 1)
    );
    assert!(a.is_consistent() && report.integrity_ok() && report.is_blocker());
}

#[test]
fn scale_cu_records_partition_and_delta_are_exact() {
    // 100,000 records in a 4-way pattern, tallied independently.
    let mut records = Vec::with_capacity(MAX_CU_RECORDS + 5);
    let (mut matched, mut diverged, mut not_compared, mut delta) = (0usize, 0usize, 0usize, 0i128);
    for i in 0..MAX_CU_RECORDS {
        let record = match i % 4 {
            0 => {
                matched += 1;
                cu(&format!("r{i}"), Some(150), Some(150), "exact-builtin-150")
            }
            1 => {
                diverged += 1;
                delta += 25;
                cu(&format!("r{i}"), Some(150), Some(175), "exact-builtin-150")
            }
            2 => {
                not_compared += 1;
                cu(&format!("r{i}"), Some(150), None, "not-modelled:uncovered")
            }
            _ => {
                not_compared += 1;
                cu(&format!("r{i}"), None, Some(150), "exact-builtin-150")
            }
        };
        records.push(record);
    }
    let report = compare_cu_records(&records);
    assert_eq!(report.total, MAX_CU_RECORDS);
    assert_eq!(report.processed, MAX_CU_RECORDS);
    assert_eq!((report.matched, report.diverged), (matched, diverged));
    assert_eq!(report.not_compared, not_compared);
    assert_eq!(report.compared, matched + diverged);
    assert_eq!(report.total_delta, delta);
    assert_eq!(report.divergences.len(), diverged);
    assert!(!report.truncated && report.dropped_over_cap == 0);
    assert!(report.is_consistent() && report.integrity_ok());
    assert!(report.is_blocker(), "diverged/not-compared at scale blocks");

    // Over the cap: exact dropped count, truncation blocks.
    for i in 0..5 {
        records.push(cu(&format!("over{i}"), Some(1), Some(1), "m"));
    }
    let report = compare_cu_records(&records);
    assert_eq!(report.total, MAX_CU_RECORDS + 5);
    assert_eq!(report.processed, MAX_CU_RECORDS);
    assert_eq!(report.dropped_over_cap, 5);
    assert!(report.truncated);
    assert_eq!((report.matched, report.diverged), (matched, diverged));
    assert!(report.is_consistent() && report.integrity_ok() && report.is_blocker());
    assert!(
        report
            .render()
            .contains("dropped-over-cap=5 truncated=true")
    );
}
