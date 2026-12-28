//! Replay post-state comparison beyond status+fee.
//!
//! Pins exact denominators for presence/balance/ownership/data
//! (closure), fees (transactions), and root (1); proves a single
//! mutated balance/owner/data/fee/root is caught; proves equality
//! under incomplete state is not-comparable, never matched; and
//! proves covered/matched/diverged/covered-not-matched are
//! distinct on the same sample with no inflated matched count.
//! All fetches here are SYNTHETIC labelled examples; no network.

use std::collections::{BTreeMap, BTreeSet};

use shc_core::system_program::{AccountMap, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_oracle::block_bundle::{BlockBundle, BlockTx, OutcomeStatus, TxOutcome};
use shc_oracle::block_reconstruct::{
    PostStateAccountSnapshot as Snap, PostStateCompareInputs, PostStateRootDefinition,
    PostStateVerdict, ReplayContext, ReplayTxInput, RootInput, account_replay_standalone,
    compare_post_state,
};
use shc_oracle::block_replay::{
    BlockReplayReport, ReplayOptions, TouchedAccounts, replay_block, touched_accounts,
};
use shc_oracle::devnet_accounts::{
    AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    TouchedPreStateAccounting, account_touched_pre_state, pre_state_from_fetches,
    pre_state_requirement_for_bundle,
};
use shc_oracle::replay_ladder::{
    BankHashDefinition, ExpectedBankHash, LadderClaim, LadderRung, PostStateInputs,
    ReplayLadderInputs, ReplayLadderReport, RungStatus, evaluate_replay_ladder,
    evaluate_replay_ladder_with_post_state,
};

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn signed_legacy(
    payer: &([u8; 32], [u8; 32]),
    account_keys: Vec<[u8; 32]>,
    instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let instructions: Vec<CompiledInstruction> = instructions
        .into_iter()
        .map(
            |(program_id_index, account_indices, data)| CompiledInstruction {
                program_id_index,
                account_indices,
                data,
            },
        )
        .collect();
    let message = encode_legacy_message(&header, &account_keys, &[9; 32], &instructions);
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    encode_transaction(&[signature], &message)
}

fn transfer(payer: &([u8; 32], [u8; 32]), dest: [u8; 32], lamports: u64) -> Vec<u8> {
    signed_legacy(
        payer,
        vec![payer.1, dest, SYSTEM_PROGRAM_ID],
        vec![(2, vec![0, 1], system_transfer_data(lamports))],
    )
}

fn bundle(txs: Vec<BlockTx>) -> BlockBundle {
    BlockBundle {
        name: "cr08-synthetic".to_string(),
        cluster: "synthetic".to_string(),
        provenance: "synthetic-example".to_string(),
        slot: 1_000,
        parent_slot: Some(999),
        blockhash: None,
        lookups: Vec::new(),
        txs,
        expected_root: None,
    }
}

fn tx(wire_bytes: Vec<u8>, fee: Option<u64>) -> BlockTx {
    BlockTx {
        wire_bytes,
        expected: fee.map(|fee_lamports| TxOutcome {
            status: OutcomeStatus::Committed,
            fee_lamports: Some(fee_lamports),
            compute_units: None,
        }),
    }
}

fn synthetic_fetch(context_slot: u64, slots: Vec<AccountSlot>) -> AccountFetch {
    let found = slots.iter().filter(|slot| slot.account.is_some()).count();
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: "https://api.devnet.solana.com".into(),
            cluster: "devnet".into(),
            fetched_at_label: "synthetic".into(),
            method: AccountRpcMethod::GetMultipleAccounts,
            context_slot: Some(context_slot),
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

fn slot_present(key: [u8; 32], lamports: u64) -> AccountSlot {
    AccountSlot {
        pubkey: key,
        account: Some(AccountSnapshot {
            lamports,
            owner: SYSTEM_PROGRAM_ID,
            executable: false,
            rent_epoch: None,
            space: Some(0),
            data: Vec::new(),
        }),
    }
}

struct Happy {
    touched: TouchedAccounts,
    present: AccountMap,
    known_absent: BTreeSet<[u8; 32]>,
    accounting: TouchedPreStateAccounting,
    report: BlockReplayReport,
    expected_final: BTreeMap<[u8; 32], Option<u64>>,
    payer: [u8; 32],
    dest: [u8; 32],
}

fn make_happy() -> Happy {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let block = bundle(vec![tx(transfer(&payer, dest, 10_000), Some(5_000))]);
    let (requirement, touched) =
        pre_state_requirement_for_bundle(&block, &[], None, "synthetic-cr08").unwrap();
    assert_eq!(touched.accounts.len(), 3);
    let fetches = vec![synthetic_fetch(
        999,
        requirement
            .keys
            .iter()
            .map(|key| {
                if *key == dest {
                    AccountSlot {
                        pubkey: *key,
                        account: None,
                    }
                } else if *key == payer.1 {
                    slot_present(*key, 1_000_000)
                } else {
                    slot_present(*key, 1)
                }
            })
            .collect(),
    )];
    let accounting = account_touched_pre_state(&touched, &requirement, &fetches);
    assert!(accounting.usable_for_replay, "{:?}", accounting.blockers);
    let conversion = pre_state_from_fetches(&fetches, &requirement).unwrap();
    let present = conversion.pre_state.accounts.clone();
    let known_absent: BTreeSet<_> = conversion.absent_keys.iter().copied().collect();
    let report = replay_block(
        &block,
        &ReplayOptions {
            pre_state: Some(conversion.pre_state),
            ..ReplayOptions::default()
        },
    );
    assert_eq!(
        (report.total, report.covered, report.matched_txs),
        (1, 1, 1)
    );
    let expected_final: BTreeMap<_, _> = [
        (payer.1, Some(985_000)),
        (dest, Some(10_000)),
        (SYSTEM_PROGRAM_ID, Some(1)),
    ]
    .into_iter()
    .collect();
    Happy {
        touched,
        present,
        known_absent,
        accounting,
        report,
        expected_final,
        payer: payer.1,
        dest,
    }
}

fn inputs<'a>(happy: &'a Happy) -> ReplayLadderInputs<'a> {
    ReplayLadderInputs {
        touched: &happy.touched,
        present: &happy.present,
        known_absent: &happy.known_absent,
        accounting: Some(&happy.accounting),
        report: &happy.report,
        expected_final_balances: &happy.expected_final,
        expected_bank_hash: None,
        parent_slot: Some(999),
    }
}

fn post_map(happy: &Happy) -> BTreeMap<[u8; 32], Option<Snap>> {
    [
        (
            happy.payer,
            Some(Snap::new(985_000, SYSTEM_PROGRAM_ID, &[])),
        ),
        (happy.dest, Some(Snap::new(10_000, SYSTEM_PROGRAM_ID, &[]))),
        (
            SYSTEM_PROGRAM_ID,
            Some(Snap::new(1, SYSTEM_PROGRAM_ID, &[])),
        ),
    ]
    .into_iter()
    .collect()
}

fn evaluate_post(
    happy: &Happy,
    expected: &BTreeMap<[u8; 32], Option<Snap>>,
    actual: &BTreeMap<[u8; 32], Option<Snap>>,
) -> ReplayLadderReport {
    evaluate_post_full(
        happy,
        expected,
        actual,
        None,
        Some(happy.report.actual_state_root),
        PostStateRootDefinition::HypercoreReplayV1,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_post_full(
    happy: &Happy,
    expected: &BTreeMap<[u8; 32], Option<Snap>>,
    actual: &BTreeMap<[u8; 32], Option<Snap>>,
    expected_fees: Option<&[Option<u64>]>,
    expected_root: Option<[u8; 32]>,
    root_definition: PostStateRootDefinition,
    pin: Option<[u8; 32]>,
) -> ReplayLadderReport {
    let mut ladder_inputs = inputs(happy);
    ladder_inputs.expected_bank_hash = pin.map(|hash| ExpectedBankHash {
        hash,
        definition: BankHashDefinition::HypercoreTouchedClosureV1,
    });
    evaluate_replay_ladder_with_post_state(
        &ladder_inputs,
        &PostStateInputs {
            expected,
            actual,
            expected_fees,
            expected_root,
            root_definition,
        },
    )
}

#[test]
fn full_post_state_matches_with_exact_denominators() {
    let happy = make_happy();
    let expected = post_map(&happy);
    let actual = post_map(&happy);
    let report = evaluate_post(&happy, &expected, &actual);

    assert_eq!(report.claim, LadderClaim::FinalStateMatched);
    assert_eq!(
        report.rung(LadderRung::FinalStateCompare).status,
        RungStatus::Passed
    );
    let ps = &report.post_state;
    assert_eq!(ps.verdict, PostStateVerdict::Matched);
    assert!(ps.state_complete && ps.partitions_exact());
    for partition in [ps.presence, ps.balances, ps.ownership, ps.data] {
        assert_eq!(
            (partition.denominator, partition.matched, partition.diverged),
            (3, 3, 0)
        );
    }
    assert_eq!((ps.fees.denominator, ps.fees.matched), (1, 1));
    assert_eq!((ps.root.denominator, ps.root.matched), (1, 1));
    assert_eq!(ps.divergence_total, 0);
    assert!(report.post_state_commitment.is_some());
    // Deterministic commitment for the same evidence.
    let again = evaluate_post(&happy, &expected, &actual);
    assert_eq!(again.post_state_commitment, report.post_state_commitment);
    assert!(report.to_json().contains("\"verdict\": \"matched\""));
    assert!(format!("{report}").contains("ownership=3/3"));

    // Pinned bank hash still reaches the top rung when post-state matches.
    let pinned = evaluate_post_full(
        &happy,
        &expected,
        &actual,
        None,
        Some(happy.report.actual_state_root),
        PostStateRootDefinition::HypercoreReplayV1,
        Some(report.actual_bank_hash),
    );
    assert_eq!(pinned.claim, LadderClaim::BankHashMatched);
}

#[test]
fn balances_only_path_is_labelled_incomplete_post_state() {
    let happy = make_happy();
    let report = evaluate_replay_ladder(&inputs(&happy));
    // Legacy balances-only claim is preserved for compatibility, but
    // the post-state accounting says exactly that it is incomplete:
    // denominators exact, nothing matched, verdict not-supplied.
    assert_eq!(report.post_state.verdict, PostStateVerdict::NotSupplied);
    assert!(!report.post_state.state_complete);
    assert_eq!(
        (
            report.post_state.balances.denominator,
            report.post_state.balances.matched,
            report.post_state.balances.not_comparable,
            report.post_state.fees.denominator,
            report.post_state.root.denominator
        ),
        (3, 0, 3, 1, 1)
    );
    assert!(report.post_state.partitions_exact());
    assert!(report.post_state_commitment.is_none());
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("incomplete-post-state")),
        "{:?}",
        report.warnings
    );
    assert!(
        report
            .to_json()
            .contains("not-supplied-incomplete-post-state")
    );
}

#[test]
fn mutate_one_balance_is_caught_expected_and_actual() {
    let happy = make_happy();

    // Mutate one expected balance by 1 lamport: pure divergence.
    let mut expected = post_map(&happy);
    expected.insert(happy.dest, Some(Snap::new(10_001, SYSTEM_PROGRAM_ID, &[])));
    let actual = post_map(&happy);
    // Keep the two expectations consistent so only post-state catches it:
    // expected_final_balances still says 10_000, which is itself an
    // inconsistency the ladder must also name.
    let report = evaluate_post(&happy, &expected, &actual);
    assert_eq!(report.post_state.verdict, PostStateVerdict::Diverged);
    assert_eq!(
        (
            report.post_state.balances.matched,
            report.post_state.balances.diverged,
            report.post_state.balances.denominator
        ),
        (2, 1, 3)
    );
    assert_eq!(report.post_state.ownership.matched, 3);
    assert_eq!(report.post_state.data.matched, 3);
    assert!(report.post_state.partitions_exact());
    assert!(
        report
            .post_state
            .divergences
            .iter()
            .any(|d| d.account == Some(happy.dest)
                && d.field.as_str() == "balance"
                && d.expected.contains("lamports=10001")
                && d.actual.contains("lamports=10000")),
        "{:?}",
        report.post_state.divergences
    );
    assert_eq!(
        report.rung(LadderRung::FinalStateCompare).status,
        RungStatus::Failed
    );
    assert_eq!(report.claim, LadderClaim::FullCoverageReplayMatched);

    // Mutate one actual balance: divergence plus inconsistency with
    // the replay report's final balance, and a pinned equal bank
    // hash becomes not-comparable rather than matched.
    let expected = post_map(&happy);
    let mut actual = post_map(&happy);
    actual.insert(happy.dest, Some(Snap::new(9_999, SYSTEM_PROGRAM_ID, &[])));
    let probe = evaluate_post(&happy, &expected, &actual);
    let pinned = evaluate_post_full(
        &happy,
        &expected,
        &actual,
        None,
        Some(happy.report.actual_state_root),
        PostStateRootDefinition::HypercoreReplayV1,
        Some(probe.actual_bank_hash),
    );
    assert_eq!(pinned.post_state.balances.diverged, 1);
    assert_eq!(pinned.post_state.inconsistencies.len(), 1);
    assert!(
        pinned.post_state.inconsistencies[0].contains("not the replayed state"),
        "{:?}",
        pinned.post_state.inconsistencies
    );
    assert_eq!(
        pinned.rung(LadderRung::BankHash).status,
        RungStatus::NotComparable
    );
    assert_eq!(pinned.claim, LadderClaim::FullCoverageReplayMatched);
}

#[test]
fn mutate_owner_data_fee_and_root_each_caught_exactly() {
    let happy = make_happy();
    let expected = post_map(&happy);

    // Ownership: one owner differs.
    let mut actual = post_map(&happy);
    actual.insert(happy.dest, Some(Snap::new(10_000, keypair(77).1, &[])));
    let report = evaluate_post(&happy, &expected, &actual);
    assert_eq!(
        (
            report.post_state.ownership.matched,
            report.post_state.ownership.diverged
        ),
        (2, 1)
    );
    assert_eq!(report.post_state.balances.matched, 3);
    assert_eq!(report.claim, LadderClaim::FullCoverageReplayMatched);

    // Data: one account gains a byte.
    let mut actual = post_map(&happy);
    actual.insert(happy.dest, Some(Snap::new(10_000, SYSTEM_PROGRAM_ID, &[7])));
    let report = evaluate_post(&happy, &expected, &actual);
    assert_eq!(
        (
            report.post_state.data.matched,
            report.post_state.data.diverged
        ),
        (2, 1)
    );
    assert!(
        report
            .post_state
            .divergences
            .iter()
            .any(|d| d.field.as_str() == "data" && d.actual.contains("data_len=1"))
    );

    // Fee: supplied expected fee differs by 1 from charged.
    let actual = post_map(&happy);
    let report = evaluate_post_full(
        &happy,
        &expected,
        &actual,
        Some(&[Some(5_001)]),
        Some(happy.report.actual_state_root),
        PostStateRootDefinition::HypercoreReplayV1,
        None,
    );
    assert_eq!(
        (
            report.post_state.fees.denominator,
            report.post_state.fees.matched,
            report.post_state.fees.diverged
        ),
        (1, 0, 1)
    );
    assert_eq!(report.claim, LadderClaim::FullCoverageReplayMatched);

    // Missing fee expectation is missing, never zero-matched.
    let report = evaluate_post_full(
        &happy,
        &expected,
        &actual,
        Some(&[None]),
        Some(happy.report.actual_state_root),
        PostStateRootDefinition::HypercoreReplayV1,
        None,
    );
    assert_eq!(report.post_state.fees.missing_expected, 1);
    assert_eq!(report.post_state.verdict, PostStateVerdict::Incomplete);

    // Root: mutated root diverges 0/1; canonical definition is
    // not-comparable even with equal bytes; missing root is missing.
    let report = evaluate_post_full(
        &happy,
        &expected,
        &actual,
        None,
        Some([3; 32]),
        PostStateRootDefinition::HypercoreReplayV1,
        None,
    );
    assert_eq!(
        (
            report.post_state.root.matched,
            report.post_state.root.diverged
        ),
        (0, 1)
    );
    let report = evaluate_post_full(
        &happy,
        &expected,
        &actual,
        None,
        Some(happy.report.actual_state_root),
        PostStateRootDefinition::SolanaCanonical,
        None,
    );
    assert_eq!(
        (
            report.post_state.root.matched,
            report.post_state.root.not_comparable
        ),
        (0, 1)
    );
    assert_eq!(report.post_state.verdict, PostStateVerdict::Incomplete);
    let report = evaluate_post_full(
        &happy,
        &expected,
        &actual,
        None,
        None,
        PostStateRootDefinition::HypercoreReplayV1,
        None,
    );
    assert_eq!(report.post_state.root.missing_expected, 1);
}

#[test]
fn missing_vs_known_absent_and_unexpected_keys_fail_closed() {
    let happy = make_happy();
    let actual = post_map(&happy);

    // Missing expected key: unknown, counted missing on every field.
    let mut expected = post_map(&happy);
    expected.remove(&happy.dest);
    let report = evaluate_post(&happy, &expected, &actual);
    assert_eq!(report.post_state.verdict, PostStateVerdict::Incomplete);
    for partition in [
        report.post_state.presence,
        report.post_state.balances,
        report.post_state.ownership,
        report.post_state.data,
    ] {
        assert_eq!(
            (
                partition.matched,
                partition.missing_expected,
                partition.denominator
            ),
            (2, 1, 3)
        );
    }
    assert_eq!(report.claim, LadderClaim::FullCoverageReplayMatched);

    // Known-absent expected vs present actual: diverged everywhere,
    // absent is not a zero balance.
    let mut expected = post_map(&happy);
    expected.insert(happy.dest, None);
    let report = evaluate_post(&happy, &expected, &actual);
    assert_eq!(report.post_state.presence.diverged, 1);
    assert_eq!(report.post_state.balances.diverged, 1);

    // Unexpected key outside the closure: named, blocks match.
    let mut expected = post_map(&happy);
    expected.insert(keypair(42).1, Some(Snap::new(1, SYSTEM_PROGRAM_ID, &[])));
    let report = evaluate_post(&happy, &expected, &actual);
    assert_eq!(report.post_state.unexpected_expected_keys.len(), 1);
    assert_eq!(report.post_state.verdict, PostStateVerdict::Incomplete);
    assert_eq!(report.post_state.balances.matched, 3);
}

#[test]
fn incomplete_state_equality_is_not_comparable_never_matched() {
    let mut happy = make_happy();
    // Drop the system program from pre-state evidence: lower rungs
    // fail, so even byte-equal post-state proves nothing.
    happy.present.remove(&SYSTEM_PROGRAM_ID);
    let expected = post_map(&happy);
    let actual = post_map(&happy);
    let mut ladder_inputs = inputs(&happy);
    ladder_inputs.accounting = None;
    let report = evaluate_replay_ladder_with_post_state(
        &ladder_inputs,
        &PostStateInputs {
            expected: &expected,
            actual: &actual,
            expected_fees: None,
            expected_root: Some(happy.report.actual_state_root),
            root_definition: PostStateRootDefinition::HypercoreReplayV1,
        },
    );
    assert_eq!(report.claim, LadderClaim::None);
    assert_eq!(
        report.post_state.verdict,
        PostStateVerdict::NotComparableIncompleteState
    );
    assert!(!report.post_state.state_complete);
    for partition in [
        report.post_state.presence,
        report.post_state.balances,
        report.post_state.ownership,
        report.post_state.data,
    ] {
        assert_eq!(
            (
                partition.matched,
                partition.diverged,
                partition.not_comparable
            ),
            (0, 0, 3)
        );
    }
    assert_eq!(
        (
            report.post_state.fees.matched,
            report.post_state.fees.not_comparable
        ),
        (0, 1)
    );
    assert_eq!(
        (
            report.post_state.root.matched,
            report.post_state.root.not_comparable
        ),
        (0, 1)
    );
    assert!(
        report
            .post_state
            .blockers
            .iter()
            .any(|b| b.contains("incomplete-state")),
        "{:?}",
        report.post_state.blockers
    );
}

#[test]
fn covered_matched_diverged_covered_not_matched_exact_same_sample() {
    // Mixed sample: 1 matched, 1 diverged (wrong recorded fee),
    // 1 covered-not-compared (no expectation), 1 uncovered.
    let payer = keypair(1);
    let dest = keypair(2).1;
    let dest2 = keypair(3).1;
    let dest3 = keypair(4).1;
    let unknown_program = keypair(99).1;
    let uncovered = signed_legacy(
        &payer,
        vec![payer.1, unknown_program],
        vec![(1, vec![0], vec![1, 2, 3])],
    );
    let block = bundle(vec![
        tx(transfer(&payer, dest, 10_000), Some(5_000)),
        tx(transfer(&payer, dest2, 10_000), Some(9_999)),
        BlockTx {
            wire_bytes: transfer(&payer, dest3, 10_000),
            expected: None,
        },
        tx(uncovered, Some(5_000)),
    ]);
    let touched = touched_accounts(&block, &[]);
    let report = replay_block(&block, &ReplayOptions::default());
    let present = AccountMap::new();
    let known_absent = BTreeSet::new();
    let expected_final = BTreeMap::new();
    let ladder = evaluate_replay_ladder(&ReplayLadderInputs {
        touched: &touched,
        present: &present,
        known_absent: &known_absent,
        accounting: None,
        report: &report,
        expected_final_balances: &expected_final,
        expected_bank_hash: None,
        parent_slot: Some(999),
    });
    let partition = ladder.tx_partition;
    assert_eq!(
        (
            partition.total,
            partition.covered,
            partition.uncovered,
            partition.compared,
            partition.matched,
            partition.diverged,
            partition.covered_not_compared,
            partition.covered_not_matched,
            partition.not_compared
        ),
        (4, 3, 1, 2, 1, 1, 1, 2, 2)
    );
    assert!(partition.is_exact(), "{partition:?}");
    // Matched is 1 of covered 3 and total 4: never inflated by the
    // covered-not-compared or uncovered transactions.
    assert_eq!(
        partition.matched + partition.covered_not_matched,
        partition.covered
    );
    assert!(ladder.to_json().contains("\"covered_not_matched\": 2"));

    // Same distinction in block_reconstruct accounting.
    let accounting = account_replay_standalone(
        4,
        ReplayContext {
            block_complete: true,
            poh_proven: true,
        },
        vec![
            ReplayTxInput::CoveredMatched,
            ReplayTxInput::CoveredDiverged {
                details: vec!["fee".to_string()],
            },
            ReplayTxInput::CoveredNotCompared {
                reason: "missing-expected".to_string(),
            },
            ReplayTxInput::Uncovered {
                reasons: vec!["unknown-program".to_string()],
            },
        ],
        RootInput::default(),
    )
    .unwrap();
    assert_eq!(
        (
            accounting.total,
            accounting.covered,
            accounting.matched,
            accounting.diverged,
            accounting.covered_not_compared,
            accounting.covered_not_matched(),
            accounting.uncovered
        ),
        (4, 3, 1, 1, 1, 2, 1)
    );
    assert!(accounting.partition_is_exact());
}

#[test]
fn inflated_matched_counter_is_not_credited() {
    let mut happy = make_happy();
    // Tamper summary counters to claim 2 matched of 1 transaction.
    happy.report.matched_txs = 2;
    happy.report.compared = 2;
    let expected = post_map(&happy);
    let actual = post_map(&happy);
    let report = evaluate_post(&happy, &expected, &actual);
    assert_eq!(report.tx_partition.matched, 1);
    assert_eq!(report.tx_partition.total, 1);
    assert_eq!(
        report.rung(LadderRung::FullCoverageReplay).status,
        RungStatus::Failed
    );
    assert!(
        report
            .rung(LadderRung::FullCoverageReplay)
            .blockers
            .iter()
            .any(|b| b.contains("matched is inflated")),
        "{:?}",
        report.rung(LadderRung::FullCoverageReplay).blockers
    );
    // Post-state equality under the failed rung is not-comparable.
    assert_eq!(
        report.post_state.verdict,
        PostStateVerdict::NotComparableIncompleteState
    );
    assert_eq!(report.post_state.balances.matched, 0);
}

#[test]
fn compare_post_state_direct_partitions_duplicates_and_absent() {
    let a = keypair(20).1;
    let b = keypair(21).1;
    let c = keypair(22).1;
    let expected: BTreeMap<_, _> = [
        (a, Some(Snap::new(5, SYSTEM_PROGRAM_ID, b"x"))),
        (b, None),
        (c, Some(Snap::new(7, SYSTEM_PROGRAM_ID, &[]))),
    ]
    .into_iter()
    .collect();
    // a mutated balance, b absent-vs-absent matched, c missing actual.
    let actual: BTreeMap<_, _> = [(a, Some(Snap::new(6, SYSTEM_PROGRAM_ID, b"x"))), (b, None)]
        .into_iter()
        .collect();
    let accounting = compare_post_state(&PostStateCompareInputs {
        closure_keys: &[a, b, c, c],
        expected: &expected,
        actual: &actual,
        tx_total: 2,
        expected_fees: &[Some(5_000), Some(5_000), Some(1)],
        actual_fees: &[Some(5_000), None],
        expected_root: Some([1; 32]),
        actual_root: Some([1; 32]),
        root_definition: PostStateRootDefinition::HypercoreReplayV1,
        state_complete: true,
        incomplete_reasons: Vec::new(),
    });
    assert_eq!(accounting.closure_total, 3);
    assert_eq!(accounting.supplied_closure_keys, 4);
    assert_eq!(accounting.duplicate_closure_keys, vec![c]);
    assert_eq!(
        (
            accounting.balances.matched,
            accounting.balances.diverged,
            accounting.balances.missing_actual
        ),
        (1, 1, 1)
    );
    assert_eq!(accounting.presence.matched, 2);
    assert_eq!(
        (
            accounting.fees.matched,
            accounting.fees.missing_actual,
            accounting.unexpected_expected_fees
        ),
        (1, 1, 1)
    );
    assert_eq!(accounting.root.matched, 1);
    assert_eq!(accounting.verdict, PostStateVerdict::Diverged);
    assert!(accounting.partitions_exact());
}
