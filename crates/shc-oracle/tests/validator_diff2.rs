#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Differential/replay parity tests: CU comparison
//! recording, root parity, coverage-reason refinement, ALT
//! contents merge, real pre-state fetch/verify model, Agave CU
//! records + structured divergence log. Offline only; synthetic
//! fixtures except the pinned cached devnet bundles, whose counts
//! must stay 127 total / 18 covered / 18 matched / 0 diverged /
//! 109 uncovered.

use shc_core::memo_program::MEMO_PROGRAM_ID;
use shc_core::system_program::{Account, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    encode_v0_message, system_transfer_data,
};
use shc_oracle::agave_diff::{
    AgaveProvenance, AgaveReferenceBundle, CandidateOutcome, CuRecord, Decision, DivergenceLedger,
    DivergenceLogEntry, EvidenceKind, ReferenceVector, VectorCategory, compare_candidates,
    compare_cu_records,
};
use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{
    AltContents, BlockReplayVerdict, CuComparisonStatus, CuNotModelledReason, DivergenceField,
    PreState, PreStateSource, ReplayOptions, ReplayUncoveredKind, RootComparison,
    merge_alt_contents, replay_block, validate_alt_contents,
};
use shc_oracle::devnet_accounts::{
    ADDRESS_LOOKUP_TABLE_PROGRAM_ID, AccountFetch, AccountFetchProvenance, AccountRpcMethod,
    AccountSlot, AccountSnapshot, DevnetAccountsConfig, PreStateRequirement, plan_pre_state_fetch,
    pre_state_from_fetches, verify_pre_state_fetches,
};

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    ([seed; 32], shc_core::auth::sign_message(&[seed; 32], b"").1)
}

fn signed(
    payer: &([u8; 32], [u8; 32]),
    keys: Vec<[u8; 32]>,
    header: (u8, u8, u8),
    ixs: Vec<(u8, Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: header.0,
        num_readonly_signed_accounts: header.1,
        num_readonly_unsigned_accounts: header.2,
    };
    let ixs: Vec<CompiledInstruction> = ixs
        .into_iter()
        .map(
            |(program_id_index, account_indices, data)| CompiledInstruction {
                program_id_index,
                account_indices,
                data,
            },
        )
        .collect();
    let message = encode_legacy_message(&header, &keys, &[9; 32], &ixs);
    let sig = shc_core::auth::sign_message(&payer.0, &message).0;
    encode_transaction(&[sig], &message)
}

fn transfer(payer: &([u8; 32], [u8; 32]), dest: [u8; 32], lamports: u64) -> Vec<u8> {
    signed(
        payer,
        vec![payer.1, dest, SYSTEM_PROGRAM_ID],
        (1, 0, 1),
        vec![(2, vec![0, 1], system_transfer_data(lamports))],
    )
}

fn bundle(txs: Vec<BlockTx>) -> BlockBundle {
    BlockBundle {
        name: "validator-diff2-synthetic".into(),
        cluster: "synthetic".into(),
        provenance: "synthetic-example".into(),
        slot: 1_000,
        parent_slot: Some(999),
        blockhash: None,
        lookups: Vec::new(),
        txs,
        expected_root: None,
    }
}

fn expect_cu(status: OutcomeStatus, fee: u64, cu: Option<u64>) -> Option<TxOutcome> {
    Some(TxOutcome {
        status,
        fee_lamports: Some(fee),
        compute_units: cu,
    })
}

fn funded(entries: &[([u8; 32], u64)]) -> ReplayOptions {
    ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "synthetic-test-pre-state".into(),
            accounts: entries
                .iter()
                .map(|(id, l)| (*id, Account::system(*l)))
                .collect(),
        }),
        ..ReplayOptions::default()
    }
}

#[test]
fn cu_exact_builtin_matched_and_diverged() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    // Recorded 150 == exact model: matched, CU compared.
    let b = bundle(vec![BlockTx {
        wire_bytes: transfer(&payer, dest, 100),
        expected: expect_cu(OutcomeStatus::Committed, 5_000, Some(150)),
    }]);
    let r = replay_block(&b, &funded(&[(payer.1, 1_000_000)]));
    assert_eq!(
        (r.cu_compared_txs, r.cu_matched_txs, r.cu_diverged_txs),
        (1, 1, 0)
    );
    assert_eq!(
        r.entries[0].cu_comparison.status,
        CuComparisonStatus::Matched
    );
    assert_eq!(r.entries[0].cu_comparison.delta, Some(0));
    assert_eq!(r.matched_txs, 1);

    // Recorded 999 != 150: diverged, structured log entry, delta -849.
    let b = bundle(vec![BlockTx {
        wire_bytes: transfer(&payer, dest, 100),
        expected: expect_cu(OutcomeStatus::Committed, 5_000, Some(999)),
    }]);
    let r = replay_block(&b, &funded(&[(payer.1, 1_000_000)]));
    assert_eq!(
        (r.cu_compared_txs, r.cu_matched_txs, r.cu_diverged_txs),
        (1, 0, 1)
    );
    assert_eq!(r.diverged_txs, 1);
    assert_eq!(r.entries[0].cu_comparison.delta, Some(-849));
    assert_eq!(r.divergences.len(), 1);
    assert_eq!(r.divergences[0].field, DivergenceField::ComputeUnits);
    assert!(
        r.divergences[0]
            .to_log_line()
            .contains("field=compute-units")
    );
    assert_eq!(r.verdict, BlockReplayVerdict::DivergencesFound);
}

#[test]
fn cu_not_modelled_reasons_named() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    // Memo shape: allocation bound only, recorded CU not compared.
    let memo_tx = signed(
        &payer,
        vec![payer.1, dest, SYSTEM_PROGRAM_ID, MEMO_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (2, vec![0, 1], system_transfer_data(100)),
            (3, vec![], b"hello".to_vec()),
        ],
    );
    // Failure point: transfer exceeds balance after fee.
    let fail_tx = transfer(&payer, dest, 999_999);
    let b = bundle(vec![
        BlockTx {
            wire_bytes: memo_tx,
            expected: expect_cu(OutcomeStatus::Committed, 5_000, Some(20_150)),
        },
        BlockTx {
            wire_bytes: fail_tx,
            expected: expect_cu(OutcomeStatus::ExecutionFailed, 5_000, Some(150)),
        },
    ]);
    let r = replay_block(&b, &funded(&[(payer.1, 1_000_000)]));
    assert_eq!(r.covered, 2);
    assert_eq!(r.cu_not_compared_txs, 2);
    assert_eq!(r.cu_compared_txs, 0);
    assert_eq!(
        r.entries[0].cu_comparison.status,
        CuComparisonStatus::NotCompared(CuNotModelledReason::AllocationBoundOnly)
    );
    assert_eq!(
        r.entries[1].cu_comparison.status,
        CuComparisonStatus::NotCompared(CuNotModelledReason::FailurePoint)
    );
    // Status/fee matched; CU gaps do not fake a divergence or a match claim.
    assert_eq!(r.matched_txs, 2);
    assert!(r.entries[0].cu_not_compared);
}

#[test]
fn root_parity_matched_mismatched_and_not_comparable() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let make = || {
        bundle(vec![BlockTx {
            wire_bytes: transfer(&payer, dest, 100),
            expected: expect_cu(OutcomeStatus::Committed, 5_000, None),
        }])
    };
    let opts = funded(&[(payer.1, 1_000_000)]);
    let first = replay_block(&make(), &opts);
    assert_eq!(first.root_comparison, RootComparison::NotPinned);

    let mut pinned = make();
    pinned.expected_root = Some(first.actual_state_root);
    let r = replay_block(&pinned, &opts);
    assert_eq!(r.root_comparison, RootComparison::Matched);
    assert_eq!(r.matched_txs, 1);

    pinned.expected_root = Some([0xEE; 32]);
    let r = replay_block(&pinned, &opts);
    assert!(matches!(
        r.root_comparison,
        RootComparison::Mismatched { .. }
    ));
    assert_eq!(r.verdict, BlockReplayVerdict::DivergencesFound);
    assert!(
        r.divergences
            .iter()
            .any(|d| d.field == DivergenceField::StateRoot)
    );

    // Synthetic state: root over invented funding never compares.
    let r = replay_block(&pinned, &ReplayOptions::default());
    assert_eq!(
        r.root_comparison,
        RootComparison::NotComparableSyntheticState
    );

    // Uncovered tx present: not comparable, count named.
    let mut with_uncovered = make();
    with_uncovered.txs.push(BlockTx {
        wire_bytes: vec![0xDE, 0xAD],
        expected: None,
    });
    with_uncovered.expected_root = Some(first.actual_state_root);
    let r = replay_block(&with_uncovered, &opts);
    assert_eq!(
        r.root_comparison,
        RootComparison::NotComparableUncovered { uncovered: 1 }
    );
    // Primary-reason partition sums exactly to uncovered.
    assert_eq!(r.primary_reason_counts.values().sum::<usize>(), r.uncovered);
    assert_eq!(r.uncovered_by_version.values().sum::<usize>(), r.uncovered);
}

#[test]
fn alt_merge_raises_coverage_and_conflicts_refuse() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let table = keypair(3).1;
    // v0: static [payer, system], destination via lookup index 0 (writable).
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let message = encode_v0_message(
        &header,
        &[payer.1, SYSTEM_PROGRAM_ID],
        &[9; 32],
        &[CompiledInstruction {
            program_id_index: 1,
            account_indices: vec![0, 2],
            data: system_transfer_data(100),
        }],
        &[AddressLookup {
            account_key: table,
            writable_indices: vec![0],
            readonly_indices: vec![],
        }],
    );
    let sig = shc_core::auth::sign_message(&payer.0, &message).0;
    let wire = encode_transaction(&[sig], &message);
    let mut b = bundle(vec![BlockTx {
        wire_bytes: wire,
        expected: expect_cu(OutcomeStatus::Committed, 5_000, Some(150)),
    }]);
    let opts = funded(&[(payer.1, 1_000_000)]);
    let r = replay_block(&b, &opts);
    assert_eq!((r.covered, r.uncovered), (0, 1));
    assert_eq!(
        r.primary_reason_counts[&ReplayUncoveredKind::LookupTableMissing],
        1
    );
    assert_eq!(r.missing_lookup_table_counts.len(), 1);
    assert_eq!(
        r.entries[0].classification.lookup_tables_missing,
        vec![table]
    );
    assert!(
        r.entries[0].classification.reasons[0]
            .detail
            .contains("writable indices [0]")
    );

    // Supplying real contents merges and the tx covers + matches.
    let contents = AltContents {
        table,
        addresses: vec![dest],
        source_label: "synthetic-fetch context-slot=999".into(),
        deactivation_slot: Some(u64::MAX),
        last_extended_slot: Some(900),
        authority: Some(Some(payer.1)),
    };
    let (merged, findings) =
        merge_alt_contents(&b.lookups, std::slice::from_ref(&contents), b.slot).unwrap();
    assert!(findings.iter().all(|f| !f.blocker));
    b.lookups = merged;
    let r = replay_block(&b, &opts);
    assert_eq!((r.covered, r.matched_txs, r.cu_matched_txs), (1, 1, 1));
    assert_eq!(r.final_balances[&dest], 100);

    // Conflicting contents refuse; deactivating/extended-late warn.
    let mut conflict = contents.clone();
    conflict.addresses = vec![keypair(4).1];
    assert!(merge_alt_contents(&b.lookups, &[conflict], b.slot).is_err());
    let mut stale = contents;
    stale.deactivation_slot = Some(950);
    stale.last_extended_slot = Some(1_000);
    let findings = validate_alt_contents(&[stale], 1_000);
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "deactivating" && !f.blocker)
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "extended-at-or-after-block")
    );
}

fn fetch(context_slot: Option<u64>, slots: Vec<AccountSlot>) -> AccountFetch {
    let found = slots.iter().filter(|s| s.account.is_some()).count();
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: "https://api.devnet.solana.com".into(),
            cluster: "devnet".into(),
            fetched_at_label: "synthetic".into(),
            method: AccountRpcMethod::GetMultipleAccounts,
            context_slot,
            api_version: None,
            requested_count: slots.len(),
            found_count: found,
            missing_count: slots.len() - found,
            total_data_bytes: 0,
            notes: Vec::new(),
        },
        accounts: slots,
    }
}

fn slot(key: [u8; 32], lamports: Option<u64>) -> AccountSlot {
    AccountSlot {
        pubkey: key,
        account: lamports.map(|lamports| AccountSnapshot {
            lamports,
            owner: SYSTEM_PROGRAM_ID,
            executable: false,
            rent_epoch: None,
            space: Some(0),
            data: Vec::new(),
        }),
    }
}

#[test]
fn pre_state_plan_verify_convert_and_replay() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let absent = keypair(5).1;
    let req =
        PreStateRequirement::new(vec![payer.1, dest, absent], 1_000, "synthetic-req").unwrap();
    let mut config = DevnetAccountsConfig::new("synthetic");
    config.max_accounts = 2;
    let plan = plan_pre_state_fetch(&req, &config).unwrap();
    assert_eq!(plan.batches.len(), 2);
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("no historical-slot"))
    );

    // Usable: one snapshot slot strictly before the block.
    let fetches = vec![
        fetch(
            Some(999),
            vec![slot(payer.1, Some(1_000_000)), slot(dest, Some(0))],
        ),
        fetch(Some(999), vec![slot(absent, None)]),
    ];
    let v = verify_pre_state_fetches(&fetches, &req);
    assert!(v.usable, "{:?}", v.blockers);
    assert_eq!((v.found, v.absent_keys.len()), (2, 1));
    let conversion = pre_state_from_fetches(&fetches, &req).unwrap();
    assert_eq!((conversion.converted, conversion.absent), (2, 1));
    assert!(conversion.pre_state.label.contains("context-slot=999"));

    // Replay against converted real-shaped pre-state.
    let b = bundle(vec![BlockTx {
        wire_bytes: transfer(&payer, dest, 100),
        expected: expect_cu(OutcomeStatus::Committed, 5_000, Some(150)),
    }]);
    let opts = ReplayOptions {
        pre_state: Some(conversion.pre_state),
        ..ReplayOptions::default()
    };
    let r = replay_block(&b, &opts);
    assert_eq!((r.matched_txs, r.cu_matched_txs), (1, 1));
    assert!(!r.state_source.is_synthetic());

    // Blockers: at/after block, multi-slot, unrequested, unknown slot.
    let late = vec![fetch(
        Some(1_000),
        vec![
            slot(payer.1, Some(1)),
            slot(dest, Some(0)),
            slot(absent, None),
        ],
    )];
    let v = verify_pre_state_fetches(&late, &req);
    assert!(
        !v.usable
            && v.blockers
                .iter()
                .any(|b| b.contains("not before block slot"))
    );
    assert!(pre_state_from_fetches(&late, &req).is_err());

    let multi = vec![
        fetch(Some(998), vec![slot(payer.1, Some(1)), slot(dest, Some(0))]),
        fetch(Some(999), vec![slot(absent, None)]),
    ];
    let v = verify_pre_state_fetches(&multi, &req);
    assert!(
        !v.usable
            && v.blockers
                .iter()
                .any(|b| b.contains("different context slots"))
    );

    let partial = vec![fetch(Some(999), vec![slot(payer.1, Some(1))])];
    let v = verify_pre_state_fetches(&partial, &req);
    assert!(!v.usable && v.unrequested_required_keys.len() == 2);

    let unknown = vec![fetch(
        None,
        vec![
            slot(payer.1, Some(1)),
            slot(dest, Some(0)),
            slot(absent, None),
        ],
    )];
    assert!(!verify_pre_state_fetches(&unknown, &req).usable);
}

#[test]
fn alt_extraction_from_fetch() {
    let table = keypair(3).1;
    let dest = keypair(2).1;
    let mut data = vec![0u8; 56];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
    data[12..20].copy_from_slice(&900u64.to_le_bytes());
    data.extend_from_slice(&dest);
    let f = fetch(
        Some(999),
        vec![AccountSlot {
            pubkey: table,
            account: Some(AccountSnapshot {
                lamports: 1_000_000,
                owner: ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
                executable: false,
                rent_epoch: None,
                space: Some(data.len() as u64),
                data,
            }),
        }],
    );
    let extraction = f.alt_contents();
    assert!(extraction.errors.is_empty());
    assert_eq!(extraction.contents.len(), 1);
    assert_eq!(extraction.contents[0].addresses, vec![dest]);
    assert_eq!(extraction.contents[0].deactivation_slot, Some(u64::MAX));
    assert!(
        extraction.contents[0]
            .source_label
            .contains("context-slot=999")
    );
}

#[test]
fn agave_cu_records_and_divergence_log_round_trip() {
    let records = vec![
        CuRecord {
            id: "a".into(),
            category: Some(VectorCategory::Transaction),
            expected_cu: Some(150),
            actual_cu: Some(150),
            actual_model: "exact-builtin-150".into(),
        },
        CuRecord {
            id: "b".into(),
            category: Some(VectorCategory::Transaction),
            expected_cu: Some(300),
            actual_cu: Some(150),
            actual_model: "exact-builtin-150".into(),
        },
        CuRecord {
            id: "c".into(),
            category: None,
            expected_cu: Some(1),
            actual_cu: None,
            actual_model: "not-modelled:allocation-bound-only".into(),
        },
        CuRecord {
            id: "d".into(),
            category: None,
            expected_cu: None,
            actual_cu: Some(1),
            actual_model: "exact-builtin-150".into(),
        },
        CuRecord {
            id: "e".into(),
            category: None,
            expected_cu: None,
            actual_cu: None,
            actual_model: "not-modelled:uncovered".into(),
        },
    ];
    let report = compare_cu_records(&records);
    assert_eq!(
        (
            report.total,
            report.compared,
            report.matched,
            report.diverged
        ),
        (5, 2, 1, 1)
    );
    assert_eq!(report.not_compared, 3);
    assert_eq!(report.total_delta, -150);
    assert_eq!(report.divergences.len(), 1);

    let mut ledger = DivergenceLedger::new();
    ledger.extend_cu_report(&"ab".repeat(32), &report);
    let log = ledger.render_log();
    let parsed = DivergenceLogEntry::parse_log_line(log.trim()).unwrap();
    assert_eq!(parsed, ledger.log_entries()[0]);
    assert_eq!(parsed.divergence.kind.token(), "compute-unit-mismatch");
    assert!(DivergenceLogEntry::parse_log_line("seq=x bundle=y divergence kind=nope").is_err());
}

#[test]
fn agave_not_compared_breakdown_partitions() {
    let bundle = AgaveReferenceBundle {
        name: "synthetic".into(),
        input_fingerprint_hex: "00".repeat(32),
        provenance: AgaveProvenance {
            evidence: EvidenceKind::Synthetic,
            binary_name: None,
            binary_version: None,
            binary_sha256_hex: None,
            command: "synthetic:test".into(),
            cluster: None,
            captured_at: "synthetic".into(),
        },
        vectors: vec![
            ReferenceVector {
                id: "unpinned".into(),
                category: VectorCategory::Other,
                expected: Decision::Accept,
                input_hex: "aa".into(),
                expected_output_hex: None,
            },
            ReferenceVector {
                id: "unproduced".into(),
                category: VectorCategory::Other,
                expected: Decision::Accept,
                input_hex: "bb".into(),
                expected_output_hex: Some("cc".into()),
            },
            ReferenceVector {
                id: "missing".into(),
                category: VectorCategory::Other,
                expected: Decision::Reject,
                input_hex: "dd".into(),
                expected_output_hex: None,
            },
        ],
    };
    let candidates = vec![
        CandidateOutcome {
            id: "unpinned".into(),
            decision: Decision::Accept,
            output_hex: Some("ee".into()),
        },
        CandidateOutcome {
            id: "unproduced".into(),
            decision: Decision::Accept,
            output_hex: None,
        },
    ];
    let report = compare_candidates(&bundle, &candidates);
    let breakdown = report.not_compared_breakdown();
    assert_eq!(breakdown.missing_candidate, 1);
    assert_eq!(breakdown.output_unpinned, 1);
    assert_eq!(breakdown.output_unproduced, 1);
    assert_eq!(
        breakdown.missing_candidate + breakdown.duplicate_candidate,
        report.accounting.not_compared
    );
}

#[test]
fn pinned_devnet_counts_unchanged() {
    let fixtures = [
        include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
    ];
    let (mut total, mut covered, mut matched, mut diverged, mut uncovered) = (0, 0, 0, 0, 0);
    let (mut primary_sum, mut cu_not_recorded) = (0, 0);
    for text in fixtures {
        let bundle = parse_block_bundle(text).unwrap();
        let report = replay_block(&bundle, &ReplayOptions::default());
        total += report.total;
        covered += report.covered;
        matched += report.matched_txs;
        diverged += report.diverged_txs;
        uncovered += report.uncovered;
        primary_sum += report.primary_reason_counts.values().sum::<usize>();
        cu_not_recorded += report.cu_not_recorded_txs;
        // Fixtures record no cu= (exporter note), so CU is
        // not-recorded for every compared tx, never matched.
        assert_eq!(report.cu_compared_txs, 0);
        assert_eq!(report.root_comparison, RootComparison::NotPinned);
    }
    assert_eq!(
        (total, covered, matched, diverged, uncovered),
        (127, 19, 0, 0, 108) // covered-after-uncovered never matched; +1 SPL Token covered tx (533729155 tx4)
    );
    assert_eq!(primary_sum, 108);
    assert_eq!(cu_not_recorded, 0); // no compared txs under C4-04
}
