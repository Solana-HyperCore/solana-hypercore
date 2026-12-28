#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Must-Match Ledger (G0) + pinned Agave oracle conformance
//! receipts (G1).
//!
//! Honest scope: the saved-corpus test proves 289/289
//! *classification* under synthetic labelled pre-state — not
//! coverage (30/289 covered), not matching (2 compared/matched),
//! and not Agave equivalence. The oracle bundles here are
//! synthetic values declaring `agave-binary` provenance to prove
//! the pin/receipt mechanics; no Agave binary was run to produce
//! them and they must never be quoted as binary evidence.

use shc_oracle::agave_diff::{
    AgaveProvenance, AgaveReferenceBundle, CandidateOutcome, Decision, EvidenceKind,
    ReferenceVector, VectorCategory,
};
use shc_oracle::block_bundle::{BlockBundle, parse_block_bundle};
use shc_oracle::must_match::{
    ConformanceReceipt, MustMatchBucket, OracleCase, OraclePin, ReceiptBlocker, ReceiptVerdict,
    build_must_match_ledger, issue_conformance_receipt, parse_conformance_receipt,
    verify_conformance_receipt,
};

const BINARY_HASH: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn saved_corpus() -> Vec<BlockBundle> {
    let texts = [
        include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907253.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907254.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907255.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944950.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944951.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944952.bundle"),
    ];
    texts
        .iter()
        .map(|text| parse_block_bundle(text).expect("saved fixture must parse"))
        .collect()
}

#[test]
fn saved_corpus_is_fully_classified_289_of_289() {
    let corpus = saved_corpus();
    let ledger = build_must_match_ledger(&corpus, &[]);

    assert!(ledger.refusal.is_none());
    assert_eq!(ledger.bundles.len(), 9);
    assert_eq!(ledger.total(), 289);
    assert!(ledger.is_fully_classified(), "{}", ledger.serialize());
    // Classification is not coverage and not matching: exact
    // denominators stay visible and much smaller.
    let covered: usize = ledger.bundles.iter().map(|b| b.covered).sum();
    let compared: usize = ledger.bundles.iter().map(|b| b.compared).sum();
    assert_eq!(covered, 30);
    assert_eq!(compared, 2);
    assert_eq!(ledger.matched(), 2);
    assert_eq!(ledger.unexplained_divergences(), 0);
    assert!(
        ledger
            .bundles
            .iter()
            .all(|b| b.state_source == "synthetic-labelled" && b.report_consistent)
    );

    // Bucket partition reconciles exactly; blockers are the rest.
    let counts = ledger.bucket_counts();
    assert_eq!(counts.values().sum::<usize>(), 289);
    assert_eq!(counts["matched"], 2);
    assert!(!counts.contains_key("diverged"));
    assert!(!counts.contains_key("unclassified"));
    let uncovered: usize = counts
        .iter()
        .filter(|(bucket, _)| bucket.starts_with("uncovered-"))
        .map(|(_, count)| count)
        .sum();
    assert_eq!(uncovered, 259);
    let covered_not_compared: usize = counts
        .iter()
        .filter(|(bucket, _)| bucket.starts_with("covered-not-compared-"))
        .map(|(_, count)| count)
        .sum();
    assert_eq!(covered_not_compared, 28);

    // Ranked blockers: deterministic order, sums to 289 - 2.
    let ranked = ledger.ranked_blockers();
    assert_eq!(ranked.iter().map(|(_, count)| count).sum::<usize>(), 287);
    for pair in ranked.windows(2) {
        assert!(
            pair[0].1 > pair[1].1 || (pair[0].1 == pair[1].1 && pair[0].0 < pair[1].0),
            "ranked blockers must be count-desc, token-asc: {ranked:?}"
        );
    }
    assert!(ranked[0].0.starts_with("uncovered-"));

    // Ranked uncovered programs name concrete gaps.
    let programs = ledger.ranked_uncovered_programs();
    assert!(!programs.is_empty());
    assert!(
        programs
            .iter()
            .all(|(program, count)| program.len() == 64 && *count >= 1)
    );

    // Every (bundle, index) appears exactly once.
    let mut seen = std::collections::BTreeSet::new();
    for entry in &ledger.entries {
        assert!(seen.insert((entry.bundle_integrity_hex.clone(), entry.tx_index)));
        assert_eq!(
            entry.bucket.is_blocker(),
            entry.bucket != MustMatchBucket::Matched
        );
    }
    assert_eq!(seen.len(), 289);

    // No receipts is not oracle evidence.
    assert!(!ledger.all_receipts_conforming());
    assert!(ledger.serialize().contains("classification-not-coverage"));
    assert!(ledger.serialize().contains("not-client-equivalence"));
}

#[test]
fn saved_corpus_rerun_is_byte_identical_and_mutation_is_caught() {
    let corpus = saved_corpus();
    let ledger = build_must_match_ledger(&corpus, &[]);
    let rerun = build_must_match_ledger(&corpus, &[]);
    assert_eq!(ledger.serialize(), rerun.serialize());
    assert_eq!(ledger.fingerprint_hex(), rerun.fingerprint_hex());
    assert!(ledger.verify_rerun(&corpus, &[]));

    // Mutating one recorded expectation changes the bundle
    // integrity hash, the ledger bytes, and the rerun verdict.
    let mut mutated = corpus.clone();
    let matched = ledger
        .entries
        .iter()
        .find(|entry| entry.bucket == MustMatchBucket::Matched)
        .expect("saved corpus has matched entries")
        .clone();
    let bundle = mutated
        .iter_mut()
        .find(|bundle| bundle.slot == matched.slot && bundle.name == matched.bundle_name)
        .expect("matched bundle present");
    let expected = bundle.txs[matched.tx_index]
        .expected
        .as_mut()
        .expect("matched tx has an expectation");
    expected.fee_lamports = Some(expected.fee_lamports.unwrap_or(0) + 1);

    assert!(!ledger.verify_rerun(&mutated, &[]));
    let mutated_ledger = build_must_match_ledger(&mutated, &[]);
    assert_ne!(ledger.serialize(), mutated_ledger.serialize());
    assert_eq!(mutated_ledger.unexplained_divergences(), 1);
    assert_eq!(mutated_ledger.bucket_counts()["diverged"], 1);
    // Still fully classified: divergence is a named bucket, and
    // it blocks any must-match reading via the counts.
    assert!(mutated_ledger.is_fully_classified());
}

#[test]
fn empty_and_over_cap_inputs_never_read_as_classified() {
    let empty = build_must_match_ledger(&[], &[]);
    assert!(!empty.is_fully_classified());
    assert_eq!(empty.total(), 0);

    let corpus = saved_corpus();
    let bundle = oracle_bundle(EvidenceKind::AgaveBinary);
    let candidates = matching_candidates();
    let pin = pin_for(&bundle);
    let cases: Vec<OracleCase<'_>> = (0..=shc_oracle::must_match::MAX_ORACLE_CASES)
        .map(|_| OracleCase {
            bundle: &bundle,
            candidates: &candidates,
            allowlist: std::slice::from_ref(&pin),
        })
        .collect();
    let refused = build_must_match_ledger(&corpus, &cases);
    assert!(refused.refusal.is_some());
    assert!(!refused.is_fully_classified());
    assert!(refused.entries.is_empty(), "refused whole, not truncated");
    assert!(refused.serialize().contains("refusal oracle-cases-"));
}

// Pinned oracle receipts

fn oracle_bundle(evidence: EvidenceKind) -> AgaveReferenceBundle {
    let provenance = match evidence {
        EvidenceKind::AgaveBinary => AgaveProvenance {
            evidence,
            binary_name: Some("solana-test-validator".to_string()),
            binary_version: Some("4.5.0".to_string()),
            binary_sha256_hex: Some(BINARY_HASH.to_string()),
            command: "solana-test-validator --reset --quiet".to_string(),
            cluster: Some("local-test".to_string()),
            captured_at: "2026-12-17T21:12+0545".to_string(),
        },
        EvidenceKind::HarnessBinary => AgaveProvenance {
            evidence,
            binary_name: Some("hypercore-agave-harness".to_string()),
            binary_version: Some("0.1.0".to_string()),
            binary_sha256_hex: Some(BINARY_HASH.to_string()),
            command: "hypercore-agave-harness --vectors".to_string(),
            cluster: Some("local-test".to_string()),
            captured_at: "2026-12-17T21:12+0545".to_string(),
        },
        EvidenceKind::SourceText => AgaveProvenance {
            evidence,
            binary_name: None,
            binary_version: None,
            binary_sha256_hex: None,
            command: "source:anza-xyz/agave@v4.5.0 leader-schedule reading".to_string(),
            cluster: None,
            captured_at: "2026-12-17".to_string(),
        },
        EvidenceKind::Synthetic => AgaveProvenance {
            evidence,
            binary_name: None,
            binary_version: None,
            binary_sha256_hex: None,
            command: "synthetic:hand-computed-example".to_string(),
            cluster: None,
            captured_at: "2026-12-17".to_string(),
        },
    };
    let mut bundle = AgaveReferenceBundle {
        name: "pinned-oracle-example".to_string(),
        input_fingerprint_hex: "11".repeat(32),
        provenance,
        vectors: vec![
            ReferenceVector {
                id: "ls-1".to_string(),
                category: VectorCategory::LeaderSchedule,
                expected: Decision::Accept,
                input_hex: "aabb".to_string(),
                expected_output_hex: Some("ccdd".to_string()),
            },
            ReferenceVector {
                id: "bls-1".to_string(),
                category: VectorCategory::Bls,
                expected: Decision::Reject,
                input_hex: "0011".to_string(),
                expected_output_hex: None,
            },
        ],
    };
    bundle.input_fingerprint_hex = bundle.computed_input_fingerprint_hex();
    bundle
}

fn matching_candidates() -> Vec<CandidateOutcome> {
    vec![
        CandidateOutcome {
            id: "ls-1".to_string(),
            decision: Decision::Accept,
            output_hex: Some("ccdd".to_string()),
        },
        CandidateOutcome {
            id: "bls-1".to_string(),
            decision: Decision::Reject,
            output_hex: None,
        },
    ]
}

fn pin_for(bundle: &AgaveReferenceBundle) -> OraclePin {
    OraclePin {
        bundle_name: bundle.name.clone(),
        bundle_fingerprint_hex: bundle.fingerprint_hex(),
        input_fingerprint_hex: bundle.input_fingerprint_hex.clone(),
        binary_name: bundle
            .provenance
            .binary_name
            .clone()
            .unwrap_or_else(|| "solana-test-validator".to_string()),
        binary_version: bundle
            .provenance
            .binary_version
            .clone()
            .unwrap_or_else(|| "4.5.0".to_string()),
        binary_sha256_hex: bundle
            .provenance
            .binary_sha256_hex
            .clone()
            .unwrap_or_else(|| BINARY_HASH.to_string()),
        cluster: bundle
            .provenance
            .cluster
            .clone()
            .unwrap_or_else(|| "local-test".to_string()),
        command: bundle.provenance.command.clone(),
    }
}

fn blockers(receipt: &ConformanceReceipt) -> Vec<ReceiptBlocker> {
    match &receipt.verdict {
        ReceiptVerdict::MustMatch => Vec::new(),
        ReceiptVerdict::Blocked(list) => list.clone(),
    }
}

#[test]
fn pinned_agave_receipt_conforms_roundtrips_and_verifies() {
    let bundle = oracle_bundle(EvidenceKind::AgaveBinary);
    let candidates = matching_candidates();
    let allowlist = vec![pin_for(&bundle)];

    let receipt = issue_conformance_receipt(&bundle, &candidates, &allowlist);
    assert_eq!(receipt.verdict, ReceiptVerdict::MustMatch, "{receipt:?}");
    assert!(receipt.pin_matched);
    assert!(receipt.is_conforming());
    assert_eq!(
        (
            receipt.total,
            receipt.compared,
            receipt.agreed,
            receipt.diverged
        ),
        (2, 2, 2, 0)
    );
    assert_eq!(
        (
            receipt.output_compared,
            receipt.output_matched,
            receipt.output_not_compared
        ),
        (1, 1, 0)
    );

    let text = receipt.serialize();
    let parsed = parse_conformance_receipt(&text).expect("issued receipt must parse");
    assert_eq!(parsed, receipt);
    assert!(verify_conformance_receipt(
        &receipt,
        &bundle,
        &candidates,
        &allowlist
    ));

    // Candidate order does not change the receipt.
    let mut reversed = candidates.clone();
    reversed.reverse();
    assert!(verify_conformance_receipt(
        &receipt, &bundle, &reversed, &allowlist
    ));
}

#[test]
fn mutated_oracle_result_or_candidate_is_caught() {
    let bundle = oracle_bundle(EvidenceKind::AgaveBinary);
    let candidates = matching_candidates();
    let allowlist = vec![pin_for(&bundle)];
    let receipt = issue_conformance_receipt(&bundle, &candidates, &allowlist);
    assert!(receipt.is_conforming());

    // Mutated oracle output: old receipt no longer verifies, and
    // a fresh receipt is blocked (pin + vector-bound fingerprint
    // both break, divergence is named too).
    let mut mutated_bundle = bundle.clone();
    mutated_bundle.vectors[0].expected_output_hex = Some("eeff".to_string());
    assert!(!verify_conformance_receipt(
        &receipt,
        &mutated_bundle,
        &candidates,
        &allowlist
    ));
    let fresh = issue_conformance_receipt(&mutated_bundle, &candidates, &allowlist);
    assert!(!fresh.is_conforming());
    assert!(blockers(&fresh).contains(&ReceiptBlocker::NoMatchingPin));
    assert!(blockers(&fresh).contains(&ReceiptBlocker::InputFingerprintNotVectorBound));
    assert!(blockers(&fresh).contains(&ReceiptBlocker::Diverged));

    // Mutated candidate output: divergence, never conforming.
    let mut mutated_candidates = candidates.clone();
    mutated_candidates[0].output_hex = Some("eeff".to_string());
    assert!(!verify_conformance_receipt(
        &receipt,
        &bundle,
        &mutated_candidates,
        &allowlist
    ));
    let fresh = issue_conformance_receipt(&bundle, &mutated_candidates, &allowlist);
    assert!(blockers(&fresh).contains(&ReceiptBlocker::Diverged));

    // Mutated provenance (binary hash): pin breaks.
    let mut mutated_provenance = bundle.clone();
    mutated_provenance.provenance.binary_sha256_hex = Some("33".repeat(32));
    assert!(!verify_conformance_receipt(
        &receipt,
        &mutated_provenance,
        &candidates,
        &allowlist
    ));

    // Mutated receipt field / text: fingerprint catches it.
    let mut forged = receipt.clone();
    forged.diverged = 0;
    forged.agreed = 99;
    assert!(!forged.fingerprint_ok());
    assert!(!forged.is_conforming());
    let forged_text = receipt.serialize().replace("agreed=2", "agreed=99");
    assert!(parse_conformance_receipt(&forged_text).is_err());
    let upgraded_text = receipt
        .serialize()
        .replace("verdict must-match", "verdict blocked");
    assert!(parse_conformance_receipt(&upgraded_text).is_err());
}

#[test]
fn non_agave_evidence_never_conforms() {
    for evidence in [
        EvidenceKind::HarnessBinary,
        EvidenceKind::SourceText,
        EvidenceKind::Synthetic,
    ] {
        let bundle = oracle_bundle(evidence);
        let candidates = matching_candidates();
        let allowlist = vec![pin_for(&bundle)];
        let receipt = issue_conformance_receipt(&bundle, &candidates, &allowlist);
        assert!(!receipt.is_conforming(), "{evidence:?} must not conform");
        assert!(
            blockers(&receipt).contains(&ReceiptBlocker::NotAgaveBinaryEvidence),
            "{evidence:?}: {:?}",
            blockers(&receipt)
        );
        // Blocked receipts still round-trip and verify as blocked.
        let parsed = parse_conformance_receipt(&receipt.serialize()).unwrap();
        assert_eq!(parsed, receipt);
        assert!(verify_conformance_receipt(
            &parsed,
            &bundle,
            &candidates,
            &allowlist
        ));
    }
}

#[test]
fn allowlist_gaps_block_with_named_reasons() {
    let bundle = oracle_bundle(EvidenceKind::AgaveBinary);
    let candidates = matching_candidates();
    let pin = pin_for(&bundle);

    let receipt = issue_conformance_receipt(&bundle, &candidates, &[]);
    assert!(blockers(&receipt).contains(&ReceiptBlocker::EmptyAllowlist));

    let mut wrong_version = pin.clone();
    wrong_version.binary_version = "4.5.1".to_string();
    let receipt = issue_conformance_receipt(&bundle, &candidates, &[wrong_version]);
    assert!(blockers(&receipt).contains(&ReceiptBlocker::NoMatchingPin));
    assert!(!receipt.pin_matched);

    let mut malformed = pin.clone();
    malformed.binary_sha256_hex = "not-hex".to_string();
    let receipt = issue_conformance_receipt(&bundle, &candidates, &[malformed]);
    assert!(blockers(&receipt).contains(&ReceiptBlocker::MalformedPin));
    assert!(blockers(&receipt).contains(&ReceiptBlocker::NoMatchingPin));

    let receipt = issue_conformance_receipt(&bundle, &candidates, &[pin.clone(), pin]);
    assert!(blockers(&receipt).contains(&ReceiptBlocker::DuplicatePin));
    assert!(!receipt.is_conforming());
}

#[test]
fn incomplete_or_divergent_comparisons_block() {
    let bundle = oracle_bundle(EvidenceKind::AgaveBinary);
    let allowlist = vec![pin_for(&bundle)];

    // Missing candidate: not all vectors compared.
    let receipt = issue_conformance_receipt(&bundle, &matching_candidates()[..1], &allowlist);
    assert!(blockers(&receipt).contains(&ReceiptBlocker::NotAllVectorsCompared));

    // False accept (security-critical direction) is named.
    let mut candidates = matching_candidates();
    candidates[1].decision = Decision::Accept;
    candidates[1].output_hex = Some("00".to_string());
    let receipt = issue_conformance_receipt(&bundle, &candidates, &allowlist);
    assert!(blockers(&receipt).contains(&ReceiptBlocker::FalseAccept));
    assert!(blockers(&receipt).contains(&ReceiptBlocker::Diverged));
    assert_eq!(receipt.false_accepts, 1);

    // Extra candidate blocks even when every vector agrees.
    let mut candidates = matching_candidates();
    candidates.push(CandidateOutcome {
        id: "extra-1".to_string(),
        decision: Decision::Reject,
        output_hex: None,
    });
    let receipt = issue_conformance_receipt(&bundle, &candidates, &allowlist);
    assert!(blockers(&receipt).contains(&ReceiptBlocker::ExtraCandidates));

    // Duplicate candidate blocks.
    let mut candidates = matching_candidates();
    candidates.push(candidates[0].clone());
    let receipt = issue_conformance_receipt(&bundle, &candidates, &allowlist);
    assert!(blockers(&receipt).contains(&ReceiptBlocker::DuplicateCandidates));

    // Unpinned accepted output: decision agreement is not
    // must-match; output-not-compared blocks.
    let mut unpinned = bundle.clone();
    unpinned.vectors[0].expected_output_hex = None;
    unpinned.input_fingerprint_hex = unpinned.computed_input_fingerprint_hex();
    let allowlist = vec![pin_for(&unpinned)];
    let receipt = issue_conformance_receipt(&unpinned, &matching_candidates(), &allowlist);
    assert!(blockers(&receipt).contains(&ReceiptBlocker::OutputNotCompared));
    assert!(!receipt.is_conforming());

    // Adapter-chosen input fingerprint (not vector-bound) blocks
    // even with a matching pin over that label.
    let mut labelled = bundle.clone();
    labelled.input_fingerprint_hex = "44".repeat(32);
    let allowlist = vec![pin_for(&labelled)];
    let receipt = issue_conformance_receipt(&labelled, &matching_candidates(), &allowlist);
    assert!(receipt.pin_matched);
    assert!(blockers(&receipt).contains(&ReceiptBlocker::InputFingerprintNotVectorBound));
}

#[test]
fn ledger_combines_corpus_and_receipts_with_rerun_proof() {
    let corpus = saved_corpus();
    let bundle = oracle_bundle(EvidenceKind::AgaveBinary);
    let candidates = matching_candidates();
    let allowlist = vec![pin_for(&bundle)];
    let cases = [OracleCase {
        bundle: &bundle,
        candidates: &candidates,
        allowlist: &allowlist,
    }];
    let ledger = build_must_match_ledger(&corpus, &cases);
    assert!(ledger.is_fully_classified());
    assert!(ledger.all_receipts_conforming());
    assert_eq!(ledger.receipts.len(), 1);
    assert!(ledger.verify_rerun(&corpus, &cases));
    let text = ledger.serialize();
    assert!(text.contains("receipt bundle=pinned-oracle-example verdict=must-match"));
    assert!(text.contains("total=289"));
    assert!(text.contains("fully-classified=true"));

    // A mutated candidate breaks the byte-identical rerun.
    let mut mutated = candidates.clone();
    mutated[0].output_hex = Some("eeff".to_string());
    let mutated_cases = [OracleCase {
        bundle: &bundle,
        candidates: &mutated,
        allowlist: &allowlist,
    }];
    assert!(!ledger.verify_rerun(&corpus, &mutated_cases));
    let mutated_ledger = build_must_match_ledger(&corpus, &mutated_cases);
    assert!(!mutated_ledger.all_receipts_conforming());
}
