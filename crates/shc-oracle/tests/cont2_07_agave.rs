//! Forged-label / CU / state tamper resistance.
//!
//! The Agave vector report and the CU report already carried
//! integrity seals; the state differential report did not, so a
//! synthetic report could be relabelled `agave-local`, its
//! divergences cleared, and its balances/root rewritten while
//! still reading as a clean external match. These tests pin the
//! seal (and fail-closed blocker/render/log behaviour) on all
//! three report kinds, plus hand-built-reference label forgeries
//! that bypass the parser.
//!
//! Everything here is synthetic. No Agave binary was run; the
//! `agave-local`/`agave-binary`-shaped labels below exist only to
//! prove a forged label cannot be swapped onto a sealed report.

use shc_oracle::agave_diff::{
    AgaveProvenance, CandidateOutcome, CuRecord, CuRecordStatus, Decision, DivergenceLedger,
    EvidenceKind, VectorCategory, compare_candidates, compare_cu_records,
    parse_bundle as parse_agave, validate_provenance as validate_agave_provenance,
};
use shc_oracle::differential::{
    DivergenceKind, DivergenceLog, ErrorKind, ExpectedBalance, ExpectedError, Provenance,
    RecordedOutcome, SourceKind, Verdict, parse_reference, reference_from_recorded,
    run_differential, serialize_reference, synthetic_reference_from_bundle, validate_reference,
};
use shc_oracle::fixture::{FixtureBundle, parse_bundle};

const PAYER: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const DEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const TXID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH: &str = "9999999999999999999999999999999999999999999999999999999999999999";
const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn id(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex id");
    }
    out
}

fn bundle() -> FixtureBundle {
    parse_bundle(&format!(
        "hypercore-bundle 1\n\
         name cont2-07\n\
         account {PAYER} 1000000 0\n\
         account {DEST} 500000 0\n\
         tx 0 {TXID} {PAYER} 5000 0 {HASH} 200\n\
         transfer {PAYER} {DEST} 1000\n\
         expect 0 true 5000\n\
         end\n"
    ))
    .expect("bundle parses")
}

fn synthetic_report() -> shc_oracle::differential::DifferentialReport {
    let bundle = bundle();
    let reference = synthetic_reference_from_bundle(
        &bundle,
        &[
            (id(PAYER), ExpectedBalance::Lamports(994_000)),
            (id(DEST), ExpectedBalance::Lamports(501_000)),
        ],
    );
    let report = run_differential(&bundle, &reference);
    assert_eq!(
        report.verdict,
        Verdict::MatchedComparedFields,
        "{}",
        report.render()
    );
    report
}

#[test]
fn forged_label_on_sealed_state_report_fails_closed() {
    let report = synthetic_report();
    assert!(report.integrity_ok() && report.is_consistent());
    assert!(!report.is_blocker());
    assert!(!report.is_external_evidence(), "synthetic is not external");
    assert!(report.render().contains("source=synthetic"));
    assert!(report.render().contains("integrity=ok"));

    // Swap a well-shaped agave-local label onto the synthetic
    // report. Shape validation alone would accept it; the seal
    // must not, and no surface may repeat the forged claim.
    let mut forged = report.clone();
    forged.provenance = Provenance {
        source: SourceKind::AgaveLocal,
        client: "agave-2.1.0".to_string(),
        cluster: "mainnet-beta".to_string(),
        slot: Some(123),
        detail: "forged".to_string(),
    };
    assert!(!forged.integrity_ok());
    assert!(!forged.is_consistent());
    assert!(forged.is_blocker());
    assert!(
        !forged.is_external_evidence(),
        "forged label is not evidence"
    );
    let rendered = forged.render();
    assert!(rendered.contains("integrity=mismatch"), "{rendered}");
    assert!(rendered.contains("blocker=true"), "{rendered}");
    assert!(
        rendered.contains("source=invalid-report-integrity (not external evidence)"),
        "{rendered}"
    );
    assert!(!rendered.contains("source=agave-local"), "{rendered}");
    assert!(
        forged
            .equivalence_blockers()
            .iter()
            .any(|b| b.contains("integrity seal mismatch")),
        "{:?}",
        forged.equivalence_blockers()
    );

    // The divergence log refuses the tampered report instead of
    // laundering it (here: as a clean, empty log).
    let log = DivergenceLog::from_report(&forged);
    assert_eq!(log.entries.len(), 1);
    assert_eq!(log.entries[0].kind, DivergenceKind::InvalidReport);
    assert_eq!(log.entries[0].actual, "integrity-mismatch");
}

#[test]
fn clearing_divergences_and_rebalancing_counts_still_blocks() {
    let bundle = bundle();
    let mut reference = synthetic_reference_from_bundle(
        &bundle,
        &[
            (id(PAYER), ExpectedBalance::Lamports(994_000)),
            (id(DEST), ExpectedBalance::Lamports(501_000)),
        ],
    );
    reference.txs[0].fee_charged += 1;
    let report = run_differential(&bundle, &reference);
    assert_eq!(report.verdict, Verdict::Diverged);
    assert!(report.integrity_ok() && report.is_consistent() && report.is_blocker());
    assert_eq!(DivergenceLog::from_report(&report).entries.len(), 1);

    // Forge a clean match: verdict, divergences, and every count
    // rebalanced to agree with each other. The seal catches it.
    let mut forged = report;
    forged.verdict = Verdict::MatchedComparedFields;
    forged.divergences.clear();
    forged.accounting.fee.diverged = 0;
    forged.accounting.fee.matched += 1;
    assert!(!forged.integrity_ok());
    assert!(!forged.is_consistent());
    assert!(forged.is_blocker(), "rebalanced forgery still blocks");
    assert!(forged.render().contains("blocker=true integrity=mismatch"));
    let log = DivergenceLog::from_report(&forged);
    assert_eq!(log.entries.len(), 1);
    assert_eq!(log.entries[0].kind, DivergenceKind::InvalidReport);
}

#[test]
fn state_cu_and_count_tamper_breaks_the_seal() {
    let report = synthetic_report();
    type Mutation = (
        &'static str,
        Box<dyn Fn(&mut shc_oracle::differential::DifferentialReport)>,
    );
    let mutations: Vec<Mutation> = vec![
        ("final balance", Box::new(|r| r.final_balances[0].1 += 1)),
        (
            "balance account",
            Box::new(|r| r.final_balances[0].0 = id(DEST)),
        ),
        (
            "state root",
            Box::new(|r| r.actual_root_hex = "00".repeat(32)),
        ),
        ("outcome CU", Box::new(|r| r.outcomes[0].compute_units += 1)),
        ("outcome fee", Box::new(|r| r.outcomes[0].fee_charged = 0)),
        (
            "outcome success",
            Box::new(|r| r.outcomes[0].success = false),
        ),
        (
            "accounting count",
            Box::new(|r| r.accounting.balance.matched += 1),
        ),
        (
            "bundle name",
            Box::new(|r| r.bundle_name = "other".to_string()),
        ),
        ("slot", Box::new(|r| r.provenance.slot = Some(1))),
        ("seal", Box::new(|r| r.integrity_hex = "00".repeat(32))),
    ];
    for (name, mutate) in mutations {
        let mut tampered = report.clone();
        mutate(&mut tampered);
        assert!(!tampered.integrity_ok(), "{name} tamper breaks the seal");
        assert!(!tampered.is_consistent(), "{name}");
        assert!(tampered.is_blocker(), "{name}");
        assert!(!tampered.is_external_evidence(), "{name}");
    }

    // Overflow-shaped hand-built counts: inconsistent, no panic
    // in render/total, and blocking.
    let mut overflow = report;
    overflow.accounting.success.compared = usize::MAX;
    overflow.accounting.success.matched = usize::MAX;
    overflow.accounting.fee.diverged = usize::MAX;
    assert!(!overflow.accounting.is_consistent());
    assert!(overflow.is_blocker());
    assert!(overflow.render().contains("blocker=true"));
}

#[test]
fn hand_built_forged_reference_cannot_match_cleanly() {
    let bundle = bundle();
    let base = synthetic_reference_from_bundle(
        &bundle,
        &[
            (id(PAYER), ExpectedBalance::Lamports(994_000)),
            (id(DEST), ExpectedBalance::Lamports(501_000)),
        ],
    );
    assert!(validate_reference(&base).is_ok());

    // Label forgeries that bypass the parser: each must surface
    // as an invalid-report divergence on a sealed, blocking
    // report that is not external evidence.
    let mut forgeries = Vec::new();
    let mut r = base.clone();
    r.provenance.source = SourceKind::AgaveLocal; // client stays synthetic-self
    forgeries.push(("agave-local over synthetic client", r));
    let mut r = base.clone();
    r.provenance.source = SourceKind::PublicRpcSimulated;
    forgeries.push(("public-rpc over synthetic client", r));
    let mut r = base.clone();
    r.provenance.client = "agave-2.1.0".to_string(); // source stays synthetic
    forgeries.push(("synthetic over agave client", r));
    let mut r = base.clone();
    r.provenance.client = "x\nsource agave-local".to_string();
    forgeries.push(("newline in client label", r));
    let mut r = base.clone();
    r.balances.push(r.balances[0]);
    forgeries.push(("duplicate balance account", r));
    let mut r = base.clone();
    r.txs[0].index = 7;
    forgeries.push(("tx index out of order", r));
    let mut r = base.clone();
    r.txs[0].error = ExpectedError::Exact(ErrorKind::InsufficientFunds, None);
    forgeries.push(("success with an error", r));

    for (name, reference) in forgeries {
        assert!(validate_reference(&reference).is_err(), "{name}");
        let report = run_differential(&bundle, &reference);
        assert!(report.integrity_ok(), "{name}: report itself is sealed");
        assert_eq!(
            report.verdict,
            Verdict::Diverged,
            "{name}: {}",
            report.render()
        );
        assert!(report.is_blocker(), "{name}");
        assert!(!report.is_external_evidence(), "{name}");
        assert!(
            report
                .divergences
                .iter()
                .any(|d| d.kind == DivergenceKind::InvalidReport),
            "{name}: {}",
            report.render()
        );
    }

    // Recorded-outcome ingestion rejects the forged label too.
    let forged_provenance = Provenance {
        source: SourceKind::AgaveLocal,
        client: "synthetic-self".to_string(),
        cluster: "local".to_string(),
        slot: None,
        detail: "forged".to_string(),
    };
    assert!(
        reference_from_recorded(
            &bundle,
            forged_provenance,
            &[RecordedOutcome {
                success: true,
                fee_charged: 5_000,
                error: ExpectedError::None,
                post_balances: Vec::new(),
            }],
        )
        .is_err()
    );

    // Serialization cannot inject a forged source directive, and
    // the parser rejects an external source over a synthetic
    // client token.
    let mut injected = base.clone();
    injected.provenance.client = "x\nsource agave-local\nclient agave-2.1.0".to_string();
    let text = serialize_reference(&injected);
    assert_eq!(text.matches("\nsource ").count(), 1, "{text}");
    assert!(text.contains("source synthetic\n"), "{text}");
    let relabelled =
        serialize_reference(&base).replace("source synthetic", "source public-rpc-simulated");
    assert!(parse_reference(&relabelled).is_err(), "{relabelled}");
}

#[test]
fn agave_label_and_cu_tamper_regressions() {
    // Agave vector report: the absent/`none` sentinel mutation
    // breaks the seal (explicit option tags), and a harness
    // binary literally named `none` is not binary evidence.
    let bundle = parse_agave(&format!(
        "hypercore-agave-reference 1\n\
         bundle cont2-07\n\
         input-fingerprint {FP}\n\
         evidence synthetic\n\
         binary-name none\n\
         binary-version none\n\
         binary-sha256 none\n\
         command synthetic:cont2-07\n\
         cluster none\n\
         captured-at 2026-12-17T18:44+0545\n\
         vector a other accept aa bb\n\
         end\n"
    ))
    .unwrap();
    let report = compare_candidates(
        &bundle,
        &[CandidateOutcome {
            id: "a".to_string(),
            decision: Decision::Accept,
            output_hex: Some("bb".to_string()),
        }],
    );
    assert!(report.integrity_ok() && !report.is_blocker() && !report.is_binary_evidence());
    let mut sentinel = report.clone();
    sentinel.provenance.binary_name = Some("none".to_string());
    assert!(
        !sentinel.integrity_ok(),
        "None -> Some(none) breaks the seal"
    );
    assert!(sentinel.is_blocker() && !sentinel.is_binary_evidence());

    let none_binary = AgaveProvenance {
        evidence: EvidenceKind::HarnessBinary,
        binary_name: Some("none".to_string()),
        binary_version: Some("1.2.3".to_string()),
        binary_sha256_hex: Some("cd".repeat(32)),
        command: "none run".to_string(),
        cluster: None,
        captured_at: "2026-12-17T18:44+0545".to_string(),
    };
    assert!(validate_agave_provenance(&none_binary).is_err());
    let mut hand_built = bundle.clone();
    hand_built.provenance = none_binary;
    assert!(!hand_built.is_binary_evidence());
    let report = compare_candidates(&hand_built, &[]);
    assert!(report.is_blocker() && !report.is_binary_evidence());

    // CU report: rebalanced value/status/count/delta forgery and
    // a category edit both break the seal; the ledger refuses
    // the tampered report under a real fingerprint.
    let cu = |id: &str, e: u64, a: u64| CuRecord {
        id: id.to_string(),
        category: Some(VectorCategory::Transaction),
        expected_cu: Some(e),
        actual_cu: Some(a),
        actual_model: "exact-builtin-150".to_string(),
    };
    let report = compare_cu_records(&[cu("match", 150, 150), cu("diff", 300, 150)]);
    assert!(report.integrity_ok() && report.is_consistent() && report.is_blocker());
    let mut tampered = report.clone();
    tampered.outcomes[1].actual_cu = Some(300);
    tampered.outcomes[1].delta = Some(0);
    tampered.outcomes[1].status = CuRecordStatus::Matched;
    tampered.matched = 2;
    tampered.diverged = 0;
    tampered.total_delta = 0;
    tampered.divergences.clear();
    assert!(!tampered.integrity_ok() && !tampered.is_consistent() && tampered.is_blocker());
    let mut by_category = report.clone();
    by_category.outcomes[1].category = None;
    by_category.divergences[0].category = None;
    assert!(
        !by_category.integrity_ok(),
        "category -> None breaks the seal"
    );
    let mut ledger = DivergenceLedger::new();
    ledger.extend_cu_report(FP, &tampered);
    assert_eq!(ledger.entries.len(), 1);
    assert_eq!(
        ledger.entries[0].1.actual,
        "invalid-fingerprint-or-cu-report"
    );
}
