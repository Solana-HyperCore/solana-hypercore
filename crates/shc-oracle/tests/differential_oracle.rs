#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! External-oracle differential harness tests.
//!
//! Two cases use real reference outcomes generated 2026-12-16 from
//! bounded, read-only public RPC calls (`getVersion`,
//! `getMultipleAccounts`, two `simulateTransaction` calls against
//! api.mainnet-beta.solana.com, which reported solana-core 4.5.0).
//! The payer/destination accounts are the first two account keys of
//! transaction 0 in `fixtures/real-block-sample.json`. Simulation used
//! `sigVerify: false` and `replaceRecentBlockhash: true` with an
//! unsigned placeholder signature; no transaction was sent and no
//! funds moved. Pre-balances below are the `preBalances` from each
//! simulate response itself, so each case is self-consistent even
//! though the live payer balance drifted between calls. These cases
//! prove agreement with that endpoint's simulation on these two
//! inputs and compared fields — not Agave equivalence (the endpoint's
//! operator/client implementation is not proven, pre-state was not
//! pinned, and the state root is not comparable).
//!
//! The remaining cases are synthetic/hand-computed and prove the
//! harness detects and accounts for every divergence kind.

use shc_oracle::differential::{
    DivergenceKind, DivergenceLog, ErrorKind, ExpectedBalance, ExpectedError, ExpectedRoot,
    Provenance, RecordedOutcome, SourceKind, Verdict, bundle_input_fingerprint, parse_reference,
    reference_from_recorded, run_differential, serialize_reference,
    synthetic_reference_from_bundle,
};
use shc_oracle::fixture::parse_bundle;

const PAYER: &str = "96fa7d4a92db045534df681fc0d8699e399df52d2e6eaec7699a9808b33aab19";
const DEST: &str = "359b6388b82451826cbb83bb94217af9658608629f81634f0a2449de6b509c76";
const TXID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH: &str = "9999999999999999999999999999999999999999999999999999999999999999";

fn id(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex id");
    }
    out
}

fn rpc_bundle(
    name: &str,
    payer_lamports: u64,
    dest_lamports: u64,
    transfer: u64,
    expect: &str,
) -> shc_oracle::fixture::FixtureBundle {
    let text = format!(
        "hypercore-bundle 1\n\
         name {name}\n\
         account {PAYER} {payer_lamports} 0\n\
         account {DEST} {dest_lamports} 0\n\
         tx 0 {TXID} {PAYER} 5000 0 {HASH} 200\n\
         transfer {PAYER} {DEST} {transfer}\n\
         expect 0 {expect}\n\
         end\n"
    );
    parse_bundle(&text).expect("rpc bundle parses")
}

fn rpc_provenance(slot: u64) -> Provenance {
    Provenance {
        source: SourceKind::PublicRpcSimulated,
        client: "solana-core-4.5.0".to_string(),
        cluster: "mainnet-beta".to_string(),
        slot: Some(slot),
        detail: "sigverify-false-replace-blockhash".to_string(),
    }
}

#[test]
fn public_rpc_simulated_transfer_success_matches_compared_fields() {
    // simulateTransaction at slot 482205256: err null, fee 5000,
    // preBalances [906832480406, 1503360, 1],
    // postBalances [906832474406, 1504360, 1] for a 1000 transfer.
    let bundle = rpc_bundle(
        "rpc-sim-transfer-success",
        906_832_480_406,
        1_503_360,
        1_000,
        "true 5000",
    );
    let reference = reference_from_recorded(
        &bundle,
        rpc_provenance(482_205_256),
        &[RecordedOutcome {
            success: true,
            fee_charged: 5_000,
            error: ExpectedError::None,
            post_balances: vec![
                (id(PAYER), ExpectedBalance::Lamports(906_832_474_406)),
                (id(DEST), ExpectedBalance::Lamports(1_504_360)),
            ],
        }],
    )
    .expect("reference builds");

    // Canonical file round-trip.
    let text = serialize_reference(&reference);
    assert!(text.contains("source public-rpc-simulated\n"));
    assert!(text.contains("root not-comparable\n"));
    let parsed = parse_reference(&text).expect("reference parses");
    assert_eq!(parsed, reference);
    assert_eq!(serialize_reference(&parsed), text);

    let report = run_differential(&bundle, &parsed);
    assert_eq!(
        report.verdict,
        Verdict::MatchedComparedFields,
        "{}",
        report.render()
    );
    assert!(!report.is_blocker());
    assert!(report.divergences.is_empty());
    assert_eq!(report.accounting.binding.matched, 3);
    assert_eq!(report.accounting.success.matched, 1);
    assert_eq!(report.accounting.fee.matched, 1);
    assert_eq!(report.accounting.error.matched, 1);
    assert_eq!(report.accounting.balance.matched, 2);
    // Root is honestly not compared, never counted as matched.
    assert_eq!(report.accounting.root.compared, 0);
    assert_eq!(report.accounting.root.not_compared, 1);
    let total = report.accounting.total();
    assert_eq!(total.compared, total.matched + total.diverged);
    // Matched on compared fields still does not claim equivalence.
    let blockers = report.equivalence_blockers();
    assert!(
        blockers.iter().any(|b| b.contains("public RPC")),
        "{blockers:?}"
    );
    assert!(
        blockers.iter().any(|b| b.contains("state root")),
        "{blockers:?}"
    );
    assert!(report.render().contains("verdict=matched-compared-fields"));
    // Deterministic.
    assert_eq!(run_differential(&bundle, &parsed), report);
}

#[test]
fn public_rpc_simulated_insufficient_funds_matches_compared_fields() {
    // simulateTransaction at slot 482205289: err
    // InstructionError [0, Custom 1] (System insufficient lamports),
    // fee 5000, preBalances [906826727566, 1503360, 1],
    // postBalances [906826722566, 1503360, 1]. The adapter maps
    // Custom 1 from the System program to insufficient-funds; that
    // mapping is the adapter's assertion, recorded here explicitly.
    let bundle = rpc_bundle(
        "rpc-sim-insufficient-funds",
        906_826_727_566,
        1_503_360,
        906_832_480_406,
        "false 5000",
    );
    let reference = reference_from_recorded(
        &bundle,
        rpc_provenance(482_205_289),
        &[RecordedOutcome {
            success: false,
            fee_charged: 5_000,
            error: ExpectedError::Exact(ErrorKind::InsufficientFunds, None),
            post_balances: vec![
                (id(PAYER), ExpectedBalance::Lamports(906_826_722_566)),
                (id(DEST), ExpectedBalance::Lamports(1_503_360)),
            ],
        }],
    )
    .expect("reference builds");
    let report = run_differential(&bundle, &reference);
    assert_eq!(
        report.verdict,
        Verdict::MatchedComparedFields,
        "{}",
        report.render()
    );
    assert_eq!(report.accounting.error.matched, 1);
    assert_eq!(report.accounting.balance.matched, 2);
    assert_eq!(report.accounting.root.not_compared, 1);
}

#[test]
fn synthetic_reference_on_shipped_bundles_proves_harness_only() {
    let cases: [(&str, Vec<(&str, u64)>); 3] = [
        (
            include_str!("../../../fixtures/independent-transfers.bundle"),
            vec![
                (
                    "1111111111111111111111111111111111111111111111111111111111111111",
                    895_000,
                ),
                (
                    "2222222222222222222222222222222222222222222222222222222222222222",
                    600_000,
                ),
                (
                    "3333333333333333333333333333333333333333333333333333333333333333",
                    945_000,
                ),
                (
                    "4444444444444444444444444444444444444444444444444444444444444444",
                    550_000,
                ),
            ],
        ),
        (
            include_str!("../../../fixtures/hot-account-conflict-failure.bundle"),
            vec![
                (
                    "1111111111111111111111111111111111111111111111111111111111111111",
                    20_000,
                ),
                (
                    "2222222222222222222222222222222222222222222222222222222222222222",
                    85_000,
                ),
                (
                    "3333333333333333333333333333333333333333333333333333333333333333",
                    10_000,
                ),
                (
                    "4444444444444444444444444444444444444444444444444444444444444444",
                    10_000,
                ),
            ],
        ),
        (
            include_str!("../../../fixtures/duplicate-and-nonce-failure.bundle"),
            vec![
                (
                    "1111111111111111111111111111111111111111111111111111111111111111",
                    960_000,
                ),
                (
                    "2222222222222222222222222222222222222222222222222222222222222222",
                    130_000,
                ),
            ],
        ),
    ];
    for (text, balances) in cases {
        let bundle = parse_bundle(text).expect("shipped bundle parses");
        let balances: Vec<_> = balances
            .into_iter()
            .map(|(hex, lamports)| (id(hex), ExpectedBalance::Lamports(lamports)))
            .collect();
        let reference = synthetic_reference_from_bundle(&bundle, &balances);
        assert_eq!(reference.provenance.source, SourceKind::Synthetic);
        assert!(!reference.provenance.source.is_external());
        let report = run_differential(&bundle, &reference);
        assert!(
            report.divergences.is_empty(),
            "{}: {}",
            bundle.name,
            report.render()
        );
        assert_eq!(report.accounting.balance.matched, balances.len());
        assert_eq!(report.accounting.balance.not_compared, 0);
        // Failure error kinds are any-error in a synthetic reference,
        // so bundles with failures are honestly Incomplete, and even
        // a fully matched synthetic run blocks equivalence claims.
        let failures = bundle.expected_success.iter().filter(|s| !**s).count();
        assert_eq!(report.accounting.error.not_compared, failures);
        if failures == 0 {
            assert_eq!(report.verdict, Verdict::MatchedComparedFields);
        } else {
            assert_eq!(report.verdict, Verdict::Incomplete);
            assert!(report.is_blocker());
        }
        assert!(
            report
                .equivalence_blockers()
                .iter()
                .any(|b| b.contains("synthetic")),
            "{}",
            bundle.name
        );
    }
}

#[test]
fn every_divergence_kind_is_a_blocker_and_accounted() {
    let bundle = rpc_bundle(
        "rpc-sim-transfer-success",
        906_832_480_406,
        1_503_360,
        1_000,
        "true 5000",
    );
    let base = reference_from_recorded(
        &bundle,
        rpc_provenance(482_205_256),
        &[RecordedOutcome {
            success: true,
            fee_charged: 5_000,
            error: ExpectedError::None,
            post_balances: vec![
                (id(PAYER), ExpectedBalance::Lamports(906_832_474_406)),
                (id(DEST), ExpectedBalance::Lamports(1_504_360)),
            ],
        }],
    )
    .expect("reference builds");

    let check = |reference: shc_oracle::differential::ReferenceExpectation,
                 kind: DivergenceKind| {
        let report = run_differential(&bundle, &reference);
        assert_eq!(report.verdict, Verdict::Diverged, "{}", report.render());
        assert!(report.is_blocker());
        assert!(
            report.divergences.iter().any(|d| d.kind == kind),
            "expected {kind:?} in {}",
            report.render()
        );
        let total = report.accounting.total();
        assert_eq!(total.compared, total.matched + total.diverged);
        assert!(total.diverged >= 1);
        report
    };

    let mut r = base.clone();
    r.txs[0].fee_charged += 1;
    let report = check(r, DivergenceKind::FeeMismatch);
    assert_eq!(report.accounting.fee.diverged, 1);
    assert!(
        report.divergences[0]
            .to_log_line()
            .contains("kind=fee-mismatch tx=0")
    );

    let mut r = base.clone();
    r.txs[0].success = false;
    r.txs[0].error = ExpectedError::Exact(ErrorKind::InsufficientFunds, None);
    let report = check(r, DivergenceKind::SuccessMismatch);
    assert_eq!(report.accounting.success.diverged, 1);
    assert_eq!(report.accounting.error.diverged, 1);

    let mut r = base.clone();
    r.txs[0].success = false;
    r.txs[0].error = ExpectedError::Unmapped("instruction-error-custom-1".to_string());
    let report = check(r, DivergenceKind::UnmappedError);
    assert_eq!(report.accounting.error.diverged, 1);

    let mut r = base.clone();
    r.balances[0].1 = ExpectedBalance::Lamports(1);
    let report = check(r, DivergenceKind::BalanceMismatch);
    assert_eq!(report.accounting.balance.diverged, 1);
    assert_eq!(report.accounting.balance.matched, 1);

    // Absent is distinct from present: expecting a present account absent diverges.
    let mut r = base.clone();
    r.balances[0].1 = ExpectedBalance::Absent;
    check(r, DivergenceKind::BalanceMismatch);

    let mut r = base.clone();
    r.root = ExpectedRoot::Hex("00".repeat(32));
    let report = check(r, DivergenceKind::RootMismatch);
    assert_eq!(report.accounting.root.diverged, 1);
    assert_eq!(report.accounting.root.not_compared, 0);

    let mut r = base.clone();
    r.input_fingerprint_hex = "00".repeat(32);
    check(r, DivergenceKind::InputFingerprintMismatch);

    let mut r = base.clone();
    r.bundle_name = "some-other-bundle".to_string();
    check(r, DivergenceKind::BundleNameMismatch);

    let mut r = base.clone();
    r.txs.clear();
    let report = check(r, DivergenceKind::TxCountMismatch);
    assert_eq!(report.accounting.success.not_compared, 1);

    // Combined divergences accumulate in one log with kind counts.
    let mut r = base.clone();
    r.txs[0].fee_charged += 1;
    r.balances[1].1 = ExpectedBalance::Lamports(1);
    r.root = ExpectedRoot::Hex("00".repeat(32));
    let report = run_differential(&bundle, &r);
    let log = DivergenceLog::from_report(&report);
    assert_eq!(log.entries.len(), 3);
    let counts = log.counts_by_kind();
    assert_eq!(counts["fee-mismatch"], 1);
    assert_eq!(counts["balance-mismatch"], 1);
    assert_eq!(counts["root-mismatch"], 1);
    let rendered = log.render();
    assert!(rendered.starts_with("divergence-log entries=3\n"));
    assert!(
        rendered.contains("divergence-summary balance-mismatch=1 fee-mismatch=1 root-mismatch=1")
    );
    assert_eq!(log.render(), rendered, "rendering is deterministic");
}

#[test]
fn incomplete_coverage_is_not_a_match() {
    let bundle = rpc_bundle(
        "rpc-sim-transfer-success",
        906_832_480_406,
        1_503_360,
        1_000,
        "true 5000",
    );
    // Only the payer balance observed: destination not compared.
    let reference = reference_from_recorded(
        &bundle,
        rpc_provenance(482_205_256),
        &[RecordedOutcome {
            success: true,
            fee_charged: 5_000,
            error: ExpectedError::None,
            post_balances: vec![(id(PAYER), ExpectedBalance::Lamports(906_832_474_406))],
        }],
    )
    .expect("reference builds");
    let report = run_differential(&bundle, &reference);
    assert_eq!(report.verdict, Verdict::Incomplete);
    assert!(report.is_blocker());
    assert!(report.divergences.is_empty());
    assert_eq!(report.accounting.balance.matched, 1);
    assert_eq!(report.accounting.balance.not_compared, 1);

    // any-error: error kind not compared (failing bundle, pure case).
    let failing = rpc_bundle(
        "rpc-sim-insufficient-funds",
        906_826_727_566,
        1_503_360,
        906_832_480_406,
        "false 5000",
    );
    let reference = reference_from_recorded(
        &failing,
        rpc_provenance(482_205_289),
        &[RecordedOutcome {
            success: false,
            fee_charged: 5_000,
            error: ExpectedError::Any,
            post_balances: vec![
                (id(PAYER), ExpectedBalance::Lamports(906_826_722_566)),
                (id(DEST), ExpectedBalance::Lamports(1_503_360)),
            ],
        }],
    )
    .expect("reference builds");
    let report = run_differential(&failing, &reference);
    assert_eq!(report.verdict, Verdict::Incomplete);
    assert_eq!(report.accounting.error.not_compared, 1);
    assert_eq!(report.accounting.error.compared, 0);
}

#[test]
fn fingerprint_binds_reference_to_exact_inputs() {
    let bundle = rpc_bundle(
        "rpc-sim-transfer-success",
        906_832_480_406,
        1_503_360,
        1_000,
        "true 5000",
    );
    let changed = rpc_bundle(
        "rpc-sim-transfer-success",
        906_832_480_406,
        1_503_360,
        1_001,
        "true 5000",
    );
    assert_ne!(
        bundle_input_fingerprint(&bundle),
        bundle_input_fingerprint(&changed),
        "one lamport of input difference must change the fingerprint"
    );
    assert_eq!(
        bundle_input_fingerprint(&bundle),
        bundle_input_fingerprint(&bundle.clone())
    );
    assert_eq!(bundle_input_fingerprint(&bundle).len(), 64);
}

#[test]
fn parser_is_strict_and_provenance_cannot_be_faked() {
    let bundle = rpc_bundle(
        "rpc-sim-transfer-success",
        906_832_480_406,
        1_503_360,
        1_000,
        "true 5000",
    );
    let fingerprint = bundle_input_fingerprint(&bundle);
    let valid = format!(
        "hypercore-reference 1\n\
         bundle rpc-sim-transfer-success\n\
         input-fingerprint {fingerprint}\n\
         source agave-local\n\
         client agave-2.1.0\n\
         cluster local-test\n\
         slot none\n\
         detail bank-harness\n\
         tx 0 true 5000 none\n\
         balance {DEST} 1504360\n\
         balance {PAYER} 906832474406\n\
         root not-comparable\n\
         end\n"
    );
    // DEST hex sorts before PAYER hex, so this order is canonical.
    let parsed = parse_reference(&valid).expect("agave-local reference parses");
    assert_eq!(parsed.provenance.source, SourceKind::AgaveLocal);
    assert!(parsed.provenance.source.is_external());
    assert_eq!(serialize_reference(&parsed), valid);

    let rejects: Vec<(String, &str)> = vec![
        (
            valid.replace("source agave-local", "source agave"),
            "unknown source",
        ),
        (
            valid.replace("client agave-2.1.0", "client solana-core-4.5.0"),
            "agave-local requires",
        ),
        (
            valid.replace("source agave-local", "source synthetic"),
            "synthetic requires",
        ),
        (
            valid.replace("tx 0 true 5000 none", "tx 0 true 5000 duplicate"),
            "successful tx",
        ),
        (
            valid.replace("tx 0 true 5000 none", "tx 0 false 5000 none"),
            "failed tx",
        ),
        (
            valid.replace("tx 0 true 5000 none", "tx 0 false 5000 bogus-error"),
            "unknown expected error",
        ),
        (
            valid.replace("tx 0 true 5000 none", "tx 1 true 5000 none"),
            "tx index must be 0",
        ),
        (
            valid.replace(
                &format!("balance {DEST} 1504360\nbalance {PAYER} 906832474406"),
                &format!("balance {PAYER} 906832474406\nbalance {DEST} 1504360"),
            ),
            "strictly increasing",
        ),
        (valid.replace("root not-comparable\n", ""), "missing 'root"),
        (format!("{valid}tx 1 true 0 none\n"), "after 'end'"),
    ];
    for (text, needle) in rejects {
        let error = parse_reference(&text).expect_err("must reject");
        assert!(error.contains(needle), "expected '{needle}' in '{error}'");
        assert!(error.starts_with("line "), "{error}");
    }

    // invalid-nonce parameters parse and compare exactly.
    let nonce_text = valid.replace("tx 0 true 5000 none", "tx 0 false 0 invalid-nonce/1/5");
    let parsed = parse_reference(&nonce_text).expect("invalid-nonce params parse");
    assert_eq!(
        parsed.txs[0].error,
        ExpectedError::Exact(ErrorKind::InvalidNonce, Some((1, 5)))
    );
    assert!(serialize_reference(&parsed).contains("invalid-nonce/1/5"));
    let bad_params = valid.replace("tx 0 true 5000 none", "tx 0 false 0 duplicate/1/5");
    assert!(parse_reference(&bad_params).is_err());
}

#[test]
fn recorded_builder_validates_shape() {
    let bundle = rpc_bundle(
        "rpc-sim-transfer-success",
        906_832_480_406,
        1_503_360,
        1_000,
        "true 5000",
    );
    let error = reference_from_recorded(&bundle, rpc_provenance(1), &[])
        .expect_err("count mismatch rejected");
    assert!(error.contains("recorded 0 outcomes"), "{error}");
    let error = reference_from_recorded(
        &bundle,
        rpc_provenance(1),
        &[RecordedOutcome {
            success: true,
            fee_charged: 5_000,
            error: ExpectedError::Any,
            post_balances: vec![],
        }],
    )
    .expect_err("success with error rejected");
    assert!(error.contains("success with a non-none error"), "{error}");
}
