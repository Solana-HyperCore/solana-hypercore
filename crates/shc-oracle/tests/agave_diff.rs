#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Agave differential bundle tests.
//!
//! All bundles here are synthetic text fixtures proving the parser,
//! anti-faking provenance rules, accounting, and ledger. No Agave
//! binary was run to produce them — including the bundle that
//! *declares* `agave-binary` evidence, which exists only to prove
//! the format accepts a complete, consistent binary claim and
//! rejects incomplete or inconsistent ones. It must never be
//! quoted as binary evidence.
//!
//! Coordinator note: `agave_diff` is not yet registered in
//! `lib.rs`, so this test includes the module by path. Once
//! `pub mod agave_diff;` lands, replace the include with
//! `use shc_oracle::agave_diff::{...};`.

use shc_oracle::agave_diff::{
    AgaveDivergenceKind, AgaveVerdict, CandidateOutcome, Decision, DivergenceLedger, EvidenceKind,
    compare_candidates, parse_bundle, serialize_bundle,
};

const FINGERPRINT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const BINARY_HASH: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn binary_bundle_text() -> String {
    format!(
        "hypercore-agave-reference 1\n\
         bundle leader-and-bls\n\
         input-fingerprint {FINGERPRINT}\n\
         evidence agave-binary\n\
         binary-name solana-test-validator\n\
         binary-version 4.5.0\n\
         binary-sha256 {BINARY_HASH}\n\
         command solana-test-validator --reset --quiet\n\
         cluster local-test\n\
         captured-at 2026-12-16T20:36+0545\n\
         vector ls-1 leader-schedule accept aabb ccdd\n\
         vector bls-1 bls reject 0011 none\n\
         vector bls-2 bls accept 2233 none\n\
         end\n"
    )
}

fn source_text_bundle_text() -> String {
    format!(
        "hypercore-agave-reference 1\n\
         bundle leader-source\n\
         input-fingerprint {FINGERPRINT}\n\
         evidence source-text\n\
         binary-name none\n\
         binary-version none\n\
         binary-sha256 none\n\
         command source:anza-xyz/agave@v4.5.0 leader-schedule crate reading\n\
         cluster none\n\
         captured-at 2026-12-16\n\
         vector ls-1 leader-schedule accept aabb ccdd\n\
         end\n"
    )
}

fn candidate(id: &str, decision: Decision, output: Option<&str>) -> CandidateOutcome {
    CandidateOutcome {
        id: id.to_string(),
        decision,
        output_hex: output.map(str::to_string),
    }
}

#[test]
fn binary_bundle_roundtrips_and_agrees() {
    let bundle = parse_bundle(&binary_bundle_text()).expect("binary bundle parses");
    assert!(bundle.is_binary_evidence());
    assert_eq!(bundle.provenance.evidence, EvidenceKind::AgaveBinary);
    assert_eq!(parse_bundle(&serialize_bundle(&bundle)).unwrap(), bundle);

    let report = compare_candidates(
        &bundle,
        &[
            candidate("ls-1", Decision::Accept, Some("ccdd")),
            candidate("bls-1", Decision::Reject, None),
            candidate("bls-2", Decision::Accept, Some("99")),
        ],
    );
    assert_eq!(report.verdict, AgaveVerdict::AgreedComparedVectors);
    assert!(!report.is_blocker());
    assert!(report.is_binary_evidence());
    let a = report.accounting;
    assert_eq!((a.total, a.compared, a.agreed, a.diverged), (3, 3, 3, 0));
    assert_eq!((a.accept_agreed, a.reject_agreed), (2, 1));
    // bls-2 output was unpinned: not compared, never matched.
    assert_eq!(
        (a.output_compared, a.output_matched, a.output_not_compared),
        (1, 1, 1)
    );
    // Even a clean binary bundle never proves equivalence.
    assert!(!report.equivalence_blockers().is_empty());
    assert!(report.render().contains("evidence=agave-binary"));
}

#[test]
fn source_text_is_labelled_not_binary_everywhere() {
    let bundle = parse_bundle(&source_text_bundle_text()).expect("source bundle parses");
    assert!(!bundle.is_binary_evidence());
    let report = compare_candidates(
        &bundle,
        &[candidate("ls-1", Decision::Accept, Some("ccdd"))],
    );
    assert_eq!(report.verdict, AgaveVerdict::AgreedComparedVectors);
    assert!(!report.is_binary_evidence());
    assert!(
        report
            .render()
            .contains("evidence=source-text (not binary evidence)"),
        "{}",
        report.render()
    );
    assert!(
        report
            .equivalence_blockers()
            .iter()
            .any(|b| b.contains("not binary evidence")),
        "{:?}",
        report.equivalence_blockers()
    );
}

#[test]
fn source_text_cannot_dress_up_as_binary() {
    // Each binary identity field filled in on a source-text bundle
    // is rejected on its own.
    for (from, to) in [
        ("binary-name none", "binary-name agave-validator"),
        ("binary-version none", "binary-version 4.5.0"),
        (
            "binary-sha256 none",
            &format!("binary-sha256 {BINARY_HASH}"),
        ),
        ("cluster none", "cluster devnet"),
        (
            "command source:anza-xyz/agave@v4.5.0 leader-schedule crate reading",
            "command agave-validator --identity x",
        ),
    ] {
        let text = source_text_bundle_text().replace(from, to);
        let error = parse_bundle(&text).expect_err("dressed-up source-text must fail");
        assert!(error.contains("line "), "{error}");
    }
}

#[test]
fn binary_claim_must_be_complete_and_consistent() {
    let base = binary_bundle_text();
    let cases: Vec<(String, &str)> = vec![
        (
            base.replace("binary-name solana-test-validator", "binary-name none"),
            "binary-name",
        ),
        (
            base.replace("binary-version 4.5.0", "binary-version none"),
            "binary-version",
        ),
        (
            base.replace(
                &format!("binary-sha256 {BINARY_HASH}"),
                "binary-sha256 none",
            ),
            "binary-sha256",
        ),
        (
            base.replace(
                &format!("binary-sha256 {BINARY_HASH}"),
                &format!("binary-sha256 {}", "0".repeat(64)),
            ),
            "binary-sha256",
        ),
        // Command runs something other than the declared binary.
        (
            base.replace(
                "command solana-test-validator --reset --quiet",
                "command cat vectors.txt",
            ),
            "command",
        ),
        // Unknown binary cannot claim agave-binary evidence.
        (
            base.replace("binary-name solana-test-validator", "binary-name my-script")
                .replace(
                    "command solana-test-validator --reset --quiet",
                    "command my-script --reset",
                ),
            "harness-binary",
        ),
        (
            base.replace("cluster local-test", "cluster none"),
            "cluster",
        ),
        (
            base.replace("captured-at 2026-12-16T20:36+0545", "captured-at unknown"),
            "captured-at",
        ),
        (
            base.replace(FINGERPRINT, &"0".repeat(64)),
            "input-fingerprint",
        ),
    ];
    for (text, needle) in cases {
        let error = parse_bundle(&text).expect_err("incomplete binary claim must fail");
        assert!(error.contains(needle), "expected {needle} in: {error}");
    }

    // A path-qualified invocation is refused (first word must
    // be exactly the binary name); the same unknown name is fine as
    // harness-binary.
    let pathed = base.replace(
        "command solana-test-validator --reset --quiet",
        "command /home/op/agave/bin/solana-test-validator --reset",
    );
    assert!(parse_bundle(&pathed).is_err());
    let harness = base
        .replace("evidence agave-binary", "evidence harness-binary")
        .replace(
            "binary-name solana-test-validator",
            "binary-name shc-harness",
        )
        .replace(
            "command solana-test-validator --reset --quiet",
            "command shc-harness --vectors ls",
        )
        .replace("cluster local-test", "cluster none");
    let bundle = parse_bundle(&harness).expect("harness bundle parses");
    assert!(bundle.is_binary_evidence());
    let report = compare_candidates(&bundle, &[]);
    assert!(
        report
            .equivalence_blockers()
            .iter()
            .any(|b| b.contains("not a running Agave validator")),
        "{:?}",
        report.equivalence_blockers()
    );
}

#[test]
fn false_accept_and_false_reject_are_counted_separately() {
    let bundle = parse_bundle(&binary_bundle_text()).unwrap();
    let report = compare_candidates(
        &bundle,
        &[
            candidate("ls-1", Decision::Reject, None),
            candidate("bls-1", Decision::Accept, Some("00")),
            candidate("bls-2", Decision::Accept, None),
        ],
    );
    assert_eq!(report.verdict, AgaveVerdict::Diverged);
    assert!(report.is_blocker());
    assert!(report.has_false_accept());
    let a = report.accounting;
    assert_eq!((a.compared, a.agreed, a.diverged), (3, 1, 2));
    assert_eq!((a.false_accepts, a.false_rejects), (1, 1));
    let kinds: Vec<AgaveDivergenceKind> = report.divergences.iter().map(|d| d.kind).collect();
    assert!(kinds.contains(&AgaveDivergenceKind::FalseAccept));
    assert!(kinds.contains(&AgaveDivergenceKind::FalseReject));

    let ledger = DivergenceLedger::from_report(&report);
    assert!(ledger.has_false_accept());
    assert_eq!(ledger.counts_by_kind()["false-accept"], 1);
    let rendered = ledger.render();
    assert!(
        rendered.contains("kind=false-accept vector=bls-1"),
        "{rendered}"
    );
    assert!(rendered.contains("divergence-summary"), "{rendered}");
}

#[test]
fn output_mismatch_and_invalid_output_diverge() {
    let bundle = parse_bundle(&binary_bundle_text()).unwrap();
    for (output, kind) in [
        ("ccee", AgaveDivergenceKind::OutputMismatch),
        ("CCDD", AgaveDivergenceKind::InvalidCandidateOutput),
        ("ccd", AgaveDivergenceKind::InvalidCandidateOutput),
    ] {
        let report = compare_candidates(
            &bundle,
            &[
                candidate("ls-1", Decision::Accept, Some(output)),
                candidate("bls-1", Decision::Reject, None),
                candidate("bls-2", Decision::Accept, None),
            ],
        );
        assert_eq!(report.verdict, AgaveVerdict::Diverged);
        assert_eq!(report.accounting.output_diverged, 1);
        assert_eq!(report.divergences[0].kind, kind);
    }
}

#[test]
fn missing_extra_and_duplicate_candidates_are_ledger_entries() {
    let bundle = parse_bundle(&binary_bundle_text()).unwrap();

    // Missing only: incomplete, not diverged, still a blocker.
    let report = compare_candidates(
        &bundle,
        &[candidate("ls-1", Decision::Accept, Some("ccdd"))],
    );
    assert_eq!(report.verdict, AgaveVerdict::Incomplete);
    assert!(report.is_blocker());
    assert_eq!(report.accounting.not_compared, 2);
    assert_eq!(report.accounting.agreed, 1);
    assert!(
        report
            .divergences
            .iter()
            .all(|d| d.kind == AgaveDivergenceKind::MissingCandidate)
    );

    // Extra + duplicate: diverged; duplicated vector not compared.
    let report = compare_candidates(
        &bundle,
        &[
            candidate("ls-1", Decision::Accept, Some("ccdd")),
            candidate("ls-1", Decision::Accept, Some("ccdd")),
            candidate("bls-1", Decision::Reject, None),
            candidate("bls-2", Decision::Accept, None),
            candidate("nope-1", Decision::Accept, None),
        ],
    );
    assert_eq!(report.verdict, AgaveVerdict::Diverged);
    assert_eq!(report.accounting.extra_candidates, 1);
    assert_eq!(report.accounting.duplicate_candidates, 1);
    assert_eq!(report.accounting.not_compared, 1);
    let kinds: Vec<AgaveDivergenceKind> = report.divergences.iter().map(|d| d.kind).collect();
    assert!(kinds.contains(&AgaveDivergenceKind::ExtraCandidate));
    assert!(kinds.contains(&AgaveDivergenceKind::DuplicateCandidate));
}

#[test]
fn malformed_bundles_are_rejected_with_line_numbers() {
    let base = binary_bundle_text();
    let cases: Vec<String> = vec![
        base.replace("hypercore-agave-reference 1", "hypercore-agave-reference 2"),
        // Duplicate vector id.
        base.replace(
            "vector bls-2 bls accept 2233 none",
            "vector bls-1 bls accept 2233 none",
        ),
        // Reject vector carrying a comparable output.
        base.replace(
            "vector bls-1 bls reject 0011 none",
            "vector bls-1 bls reject 0011 abcd",
        ),
        // Uppercase / odd-length hex.
        base.replace("accept aabb ccdd", "accept AABB ccdd"),
        base.replace("accept aabb ccdd", "accept aab ccdd"),
        // Unknown category / decision.
        base.replace("ls-1 leader-schedule", "ls-1 leader_schedule"),
        base.replace("bls-1 bls reject", "bls-1 bls maybe"),
        // Content after end, missing end, no vectors.
        format!("{base}vector x other accept aa none\n"),
        base.replace("end\n", ""),
        base.replace("vector ls-1 leader-schedule accept aabb ccdd\n", "")
            .replace("vector bls-1 bls reject 0011 none\n", "")
            .replace("vector bls-2 bls accept 2233 none\n", ""),
        // Out-of-order provenance directives.
        base.replace(
            "binary-name solana-test-validator\nbinary-version 4.5.0",
            "binary-version 4.5.0\nbinary-name solana-test-validator",
        ),
    ];
    for text in cases {
        assert!(parse_bundle(&text).is_err(), "must reject:\n{text}");
    }
}

#[test]
fn fingerprint_binds_provenance_and_vectors() {
    let bundle = parse_bundle(&binary_bundle_text()).unwrap();
    let same = parse_bundle(&binary_bundle_text()).unwrap();
    assert_eq!(bundle.fingerprint_hex(), same.fingerprint_hex());
    assert_eq!(bundle.fingerprint_hex().len(), 64);

    // Upgrading/downgrading evidence, or editing one vector byte,
    // changes the fingerprint a ledger entry is tied to.
    let mut edited = bundle.clone();
    edited.vectors[0].input_hex = "aabc".to_string();
    assert_ne!(bundle.fingerprint_hex(), edited.fingerprint_hex());
    let mut relabelled = bundle.clone();
    relabelled.provenance.captured_at = "2026-12-17".to_string();
    assert_ne!(bundle.fingerprint_hex(), relabelled.fingerprint_hex());
}

#[test]
fn ledger_accumulates_across_bundles_with_fingerprints() {
    let binary = parse_bundle(&binary_bundle_text()).unwrap();
    let source = parse_bundle(&source_text_bundle_text()).unwrap();
    let mut ledger = DivergenceLedger::new();
    assert!(ledger.is_empty());
    ledger.extend_report(&compare_candidates(&binary, &[]));
    assert!(!ledger.is_empty());
    ledger.extend_report(&compare_candidates(
        &source,
        &[candidate("ls-1", Decision::Reject, None)],
    ));
    assert_eq!(ledger.entries.len(), 4);
    assert_eq!(ledger.counts_by_kind()["missing-candidate"], 3);
    assert_eq!(ledger.counts_by_kind()["false-reject"], 1);
    // Entries from the two bundles carry different fingerprints.
    let fingerprints: std::collections::BTreeSet<&str> =
        ledger.entries.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(fingerprints.len(), 2);
}
