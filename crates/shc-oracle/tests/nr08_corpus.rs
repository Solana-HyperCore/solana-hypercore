//! Real-block corpus + divergence log.
//!
//! Saved corpus: all nine devnet bundles under `fixtures/devnet*`
//! (289 transactions). Synthetic blocks below are labelled synthetic
//! and prove harness/post-state/log behaviour only.

use shc_core::system_program::{Account, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_oracle::agave_diff::{AgaveDivergenceKind, DivergenceLedger};
use shc_oracle::block_bundle::{BlockBundle, BlockTx, OutcomeStatus, TxOutcome};
use shc_oracle::block_replay::{PreState, PreStateSource, ReplayOptions};
use shc_oracle::differential::{
    CorpusBlockInput, CorpusDivergenceKind, PostStateAccount, ingest_corpus_bundles,
    parse_corpus_divergence_log, post_state_data_hash, run_corpus, run_corpus_repeated,
};

const SAVED: [&str; 9] = [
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

#[test]
fn saved_devnet_corpus_accounting_partitions_exactly() {
    let bundles = ingest_corpus_bundles(&SAVED).expect("saved bundles ingest");
    assert_eq!(bundles.len(), 9);
    let slots: Vec<u64> = bundles.iter().map(|b| b.slot).collect();
    assert_eq!(
        slots,
        vec![
            533729155, 533729156, 533729157, 533907253, 533907254, 533907255, 533944950, 533944951,
            533944952
        ]
    );
    let inputs: Vec<CorpusBlockInput> = bundles.into_iter().map(CorpusBlockInput::new).collect();
    let repeated = run_corpus_repeated(&inputs, 3).expect("corpus runs");
    assert!(
        repeated.deterministic,
        "repeated corpus run must be identical"
    );
    assert_eq!(repeated.scaled_total_txs, 289 * 3);
    let report = &repeated.report;
    let a = &report.accounting;
    println!("{}", report.render());
    assert_eq!(a.blocks, 9);
    assert_eq!(a.real_blocks, 9);
    assert_eq!(a.synthetic_blocks, 0);
    assert_eq!(a.total, 289);
    assert_eq!(a.real_total, 289);
    assert_eq!(a.covered + a.uncovered, a.total);
    assert_eq!(a.matched + a.diverged, a.compared);
    assert_eq!(a.compared + a.not_compared, a.total);
    assert!(a.covered > 0 && a.uncovered > 0, "honest partial coverage");
    assert_eq!(a.root.not_compared, 9, "no pinned root in saved bundles");
    assert_eq!(a.root.compared, 0);
    assert!(report.is_consistent());
    assert!(report.integrity_ok());
    // Log gate is exactly "empty or every entry explained".
    assert_eq!(report.log_gate_passes(), report.unexplained() == 0);
    assert_eq!(a.divergence_entries, report.divergences.len());
    for block in &report.blocks {
        assert!(block.is_consistent(), "block {} partitions", block.slot);
        assert_eq!(block.covered + block.uncovered, block.total);
    }
    // Rendered log round-trips and is tamper-evident.
    let log = report.render_divergence_log();
    let parsed = parse_corpus_divergence_log(&log).expect("log parses");
    assert_eq!(parsed.len(), report.divergences.len());
    let tampered = log.replacen("entries=", "entries=9", 1);
    assert!(parse_corpus_divergence_log(&tampered).is_err());
    // Equivalence is never claimed from this corpus.
    assert!(!report.equivalence_blockers().is_empty());
}

#[test]
fn ingestion_rejects_empty_duplicate_and_garbage() {
    assert!(ingest_corpus_bundles(&[]).is_err());
    assert!(ingest_corpus_bundles(&[SAVED[0], SAVED[0]]).is_err());
    assert!(ingest_corpus_bundles(&["not a bundle"]).is_err());
    // Ingestion order does not change corpus order.
    let mut reversed = SAVED;
    reversed.reverse();
    let a = ingest_corpus_bundles(&SAVED).unwrap();
    let b = ingest_corpus_bundles(&reversed).unwrap();
    assert_eq!(
        a.iter().map(|x| x.slot).collect::<Vec<_>>(),
        b.iter().map(|x| x.slot).collect::<Vec<_>>()
    );
    assert!(run_corpus(&[]).is_err());
    assert!(run_corpus_repeated(&[CorpusBlockInput::new(a[0].clone())], 0).is_err());
    assert!(run_corpus_repeated(&[CorpusBlockInput::new(a[0].clone())], 17).is_err());
}

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

/// Synthetic labelled block: one system transfer payer -> dest.
fn synthetic_input(expected_fee: u64) -> (CorpusBlockInput, [u8; 32], [u8; 32]) {
    let payer = keypair(7);
    let dest = [42u8; 32];
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let keys = vec![payer.1, dest, SYSTEM_PROGRAM_ID];
    let message = encode_legacy_message(
        &header,
        &keys,
        &[9; 32],
        &[CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(1_000),
        }],
    );
    let wire = encode_transaction(
        &[shc_core::auth::sign_message(&payer.0, &message).0],
        &message,
    );
    let bundle = BlockBundle {
        name: "nr08-synthetic".to_string(),
        cluster: "synthetic".to_string(),
        provenance: "synthetic-example".to_string(),
        slot: 1_000,
        parent_slot: Some(999),
        blockhash: None,
        lookups: Vec::new(),
        txs: vec![BlockTx {
            wire_bytes: wire,
            expected: Some(TxOutcome {
                status: OutcomeStatus::Committed,
                fee_lamports: Some(expected_fee),
                compute_units: None,
            }),
        }],
        expected_root: None,
    };
    let mut input = CorpusBlockInput::new(bundle);
    input.options = ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "synthetic-test-pre-state".to_string(),
            accounts: [(payer.1, Account::system(10_000_000))]
                .into_iter()
                .collect(),
        }),
        ..ReplayOptions::default()
    };
    (input, payer.1, dest)
}

fn post(account: [u8; 32], lamports: u64, owner: [u8; 32]) -> PostStateAccount {
    PostStateAccount {
        account,
        lamports: Some(lamports),
        owner: Some(owner),
        data_hash: Some(post_state_data_hash(&[])),
    }
}

#[test]
fn synthetic_post_state_balance_owner_data_compare() {
    let (mut input, payer, dest) = synthetic_input(5_000);
    // payer: 10_000_000 - 1_000 transfer - 5_000 fee.
    input.expected_post = vec![
        post(payer, 9_994_000, SYSTEM_PROGRAM_ID),
        post(dest, 1_000, SYSTEM_PROGRAM_ID),
    ];
    input.actual_post = Some(input.expected_post.clone());
    let report = run_corpus(&[input]).unwrap();
    let a = &report.accounting;
    assert_eq!(a.synthetic_blocks, 1);
    assert_eq!(a.real_blocks, 0);
    assert_eq!((a.total, a.covered, a.compared, a.matched), (1, 1, 1, 1));
    assert_eq!(a.fee.matched, 1);
    assert_eq!(a.post_balance.matched, 2);
    assert_eq!(a.post_owner.matched, 2);
    assert_eq!(a.post_data.matched, 2);
    assert!(report.divergences.is_empty());
    assert!(report.log_gate_passes());
    assert!(report.is_consistent());
    // Synthetic still blocks equivalence claims.
    assert!(
        report
            .equivalence_blockers()
            .iter()
            .any(|b| b.contains("synthetic"))
    );
    // Clean corpus ingests into the Agave ledger as zero entries.
    let mut ledger = DivergenceLedger::new();
    ledger.extend_corpus_report(&report);
    assert!(ledger.is_empty());
}

#[test]
fn derived_actual_post_compares_balance_only() {
    let (mut input, payer, dest) = synthetic_input(5_000);
    input.expected_post = vec![
        post(payer, 9_994_000, SYSTEM_PROGRAM_ID),
        post(dest, 1_000, SYSTEM_PROGRAM_ID),
    ];
    // actual_post None: owner/data unknown in derived snapshot.
    let report = run_corpus(&[input]).unwrap();
    let a = &report.accounting;
    assert_eq!(a.post_balance.matched, 2);
    assert_eq!(a.post_owner.not_compared, 2);
    assert_eq!(a.post_owner.matched, 0);
    assert_eq!(a.post_data.not_compared, 2);
    assert!(report.is_consistent());
}

#[test]
fn divergence_log_gate_requires_every_entry_explained() {
    let (mut input, payer, dest) = synthetic_input(6_000); // wrong fee
    input.expected_post = vec![post(dest, 1_000, [3u8; 32])]; // wrong owner
    input.actual_post = Some(vec![
        post(payer, 9_994_000, SYSTEM_PROGRAM_ID), // extra actual
        post(dest, 1_000, SYSTEM_PROGRAM_ID),
    ]);
    let mut report = run_corpus(&[input]).unwrap();
    assert!(report.is_consistent());
    assert_eq!(report.blocks[0].extra_actual_post_accounts, 1);
    assert!(
        report
            .divergences
            .iter()
            .any(|d| d.kind == CorpusDivergenceKind::Fee)
    );
    assert!(
        report
            .divergences
            .iter()
            .any(|d| d.kind == CorpusDivergenceKind::PostOwner && d.account == Some(dest))
    );
    assert!(!report.log_gate_passes(), "unexplained entries fail gate");

    let mut ledger = DivergenceLedger::new();
    ledger.extend_corpus_report(&report);
    assert!(ledger.has_unexplained_corpus_divergence());
    assert_eq!(
        ledger.counts_by_kind()["unexplained-corpus-divergence"],
        report.divergences.len()
    );

    // Explain every entry: gate passes, divergences remain blockers.
    for seq in 0..report.divergences.len() {
        report
            .explain(seq, "known synthetic expectation error in test")
            .unwrap();
    }
    assert!(report.log_gate_passes());
    assert!(report.is_consistent());
    assert!(
        report
            .equivalence_blockers()
            .iter()
            .any(|b| b.contains("explained is not matched"))
    );
    let mut ledger = DivergenceLedger::new();
    ledger.extend_corpus_report(&report);
    assert!(!ledger.has_unexplained_corpus_divergence());
    assert_eq!(
        ledger.entries[0].1.kind,
        AgaveDivergenceKind::CorpusDivergence
    );
    // Log round-trip + tamper detection.
    let log = report.render_divergence_log();
    let parsed = parse_corpus_divergence_log(&log).unwrap();
    assert_eq!(parsed.len(), report.divergences.len());
    assert!(parsed.iter().all(|e| e.explanation.is_some()));
    let tampered = log.replacen("expected=", "expected=0", 1);
    assert!(parse_corpus_divergence_log(&tampered).is_err());
    let dropped = log.replacen(
        "summary explained=",
        "summary explained=0 unexplained=0 #",
        1,
    );
    assert!(parse_corpus_divergence_log(&dropped).is_err());
    assert!(report.explain(0, "").is_err());
    assert!(report.explain(999, "nope").is_err());
}

#[test]
fn tampered_report_fails_closed_everywhere() {
    let (mut input, _payer, dest) = synthetic_input(6_000);
    input.expected_post = vec![post(dest, 1_000, SYSTEM_PROGRAM_ID)];
    input.actual_post = Some(vec![]); // dest absent from actual
    let mut report = run_corpus(&[input]).unwrap();
    assert!(
        report
            .divergences
            .iter()
            .any(|d| d.kind == CorpusDivergenceKind::PostBalance && d.actual == "absent")
    );
    // Hand-edit counts to look clean: seal breaks.
    report.accounting.diverged = 0;
    report.accounting.matched = report.accounting.compared;
    assert!(!report.integrity_ok());
    assert!(!report.is_consistent());
    assert!(!report.log_gate_passes());
    assert!(report.explain(0, "laundered").is_err());
    assert!(report.render().contains("integrity=mismatch"));
    let mut ledger = DivergenceLedger::new();
    ledger.extend_corpus_report(&report);
    assert_eq!(ledger.entries.len(), 1);
    assert_eq!(ledger.entries[0].1.kind, AgaveDivergenceKind::InvalidBundle);
}

#[test]
fn duplicate_post_state_account_rejected() {
    let (mut input, _payer, dest) = synthetic_input(5_000);
    input.expected_post = vec![
        post(dest, 1_000, SYSTEM_PROGRAM_ID),
        post(dest, 1_000, SYSTEM_PROGRAM_ID),
    ];
    assert!(run_corpus(&[input]).is_err());
}
