//! Touched-account closure -> real pre-state -> full-coverage
//! replay -> final-state compare -> bank-hash ladder.
//!
//! Pins exact coverage at every rung: closure expansion adds a
//! present upgradeable program's programdata account and refuses
//! unknown program/programdata accounts; unknown touched accounts
//! cap the claim at none even when balances and a pinned bank hash
//! would otherwise "match"; synthetic state caps at closure;
//! uncovered transactions cap at real-pre-state; diverged/missing
//! final balances cap below bank-hash; a Solana-canonical bank
//! hash is never compared cross-definition, even with equal
//! bytes. All bundles/fetches here are SYNTHETIC labelled examples
//! (parent-slot fetch shape, not devnet data); no network.

use std::collections::{BTreeMap, BTreeSet};

use shc_core::system_program::{Account, AccountMap, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_oracle::block_bundle::{BlockBundle, BlockTx, OutcomeStatus, TxOutcome};
use shc_oracle::block_replay::{
    BlockReplayReport, ReplayOptions, TouchedAccount, TouchedAccounts, replay_block,
    touched_accounts,
};
use shc_oracle::devnet_accounts::{
    AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    BPF_LOADER_UPGRADEABLE_ID, TouchedPreStateAccounting, account_touched_pre_state,
    pre_state_from_fetches, pre_state_requirement_for_bundle,
};
use shc_oracle::replay_ladder::{
    BankHashDefinition, ClosureOrigin, ExpectedBankHash, LadderClaim, LadderRung,
    ReplayLadderInputs, RungStatus, closure_pre_state_coverage, evaluate_replay_ladder,
    touched_closure,
};

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn signed_legacy(
    payer: &([u8; 32], [u8; 32]),
    account_keys: Vec<[u8; 32]>,
    header: (u8, u8, u8),
    instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: header.0,
        num_readonly_signed_accounts: header.1,
        num_readonly_unsigned_accounts: header.2,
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
        (1, 0, 1),
        vec![(2, vec![0, 1], system_transfer_data(lamports))],
    )
}

fn bundle(txs: Vec<BlockTx>) -> BlockBundle {
    BlockBundle {
        name: "replay-ladder-synthetic".to_string(),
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

fn tx(wire_bytes: Vec<u8>) -> BlockTx {
    BlockTx {
        wire_bytes,
        expected: Some(TxOutcome {
            status: OutcomeStatus::Committed,
            fee_lamports: Some(5_000),
            compute_units: None,
        }),
    }
}

/// SYNTHETIC fetch builder (not devnet data).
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
            total_data_bytes: slots
                .iter()
                .filter_map(|slot| slot.account.as_ref())
                .map(|account| account.data.len())
                .sum(),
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

fn slot_absent(key: [u8; 32]) -> AccountSlot {
    AccountSlot {
        pubkey: key,
        account: None,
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

/// One covered transfer, full touched fetch at the exact parent
/// slot (payer + system present, dest known-absent), replayed on
/// that real-shaped (synthetic labelled) pre-state.
fn make_happy() -> Happy {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let block = bundle(vec![tx(transfer(&payer, dest, 10_000))]);
    let (requirement, touched) =
        pre_state_requirement_for_bundle(&block, &[], None, "synthetic-ladder").unwrap();
    assert_eq!(touched.accounts.len(), 3);
    let fetches = vec![synthetic_fetch(
        999,
        requirement
            .keys
            .iter()
            .map(|key| {
                if *key == dest {
                    slot_absent(*key)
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
        (
            report.total,
            report.covered,
            report.matched_txs,
            report.uncovered
        ),
        (1, 1, 1, 0)
    );
    let expected_final: BTreeMap<_, _> = [
        (payer.1, Some(1_000_000 - 15_000)),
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

#[test]
fn full_ladder_reaches_bank_hash_matched_exactly() {
    let happy = make_happy();

    // Unpinned: rungs 1-4 pass, bank hash reported for pinning.
    let first = evaluate_replay_ladder(&inputs(&happy));
    assert_eq!(first.claim, LadderClaim::FinalStateMatched);
    for rung in [
        LadderRung::TouchedClosure,
        LadderRung::RealPreState,
        LadderRung::FullCoverageReplay,
        LadderRung::FinalStateCompare,
    ] {
        assert_eq!(first.rung(rung).status, RungStatus::Passed, "{rung:?}");
        assert!(first.rung(rung).blockers.is_empty());
    }
    assert_eq!(
        first.rung(LadderRung::BankHash).status,
        RungStatus::NotPinned
    );
    assert_eq!(
        (
            first.closure.seed_total,
            first.closure.accounts.len(),
            first.closure.added_programdata_keys.len()
        ),
        (3, 3, 0)
    );
    assert_eq!(
        (
            first.closure_coverage.present,
            first.closure_coverage.known_absent,
            first.closure_coverage.unknown,
            first.closure_coverage.contradictory_keys.len()
        ),
        (2, 1, 0, 0)
    );
    assert_eq!(
        (
            first.balances.matched,
            first.balances.diverged,
            first.balances.missing_expected,
            first.balances.not_comparable
        ),
        (3, 0, 0, 0)
    );
    assert!(first.balances.comparable);
    assert_eq!(
        (
            first.tx_total,
            first.tx_covered,
            first.tx_compared,
            first.tx_matched
        ),
        (1, 1, 1, 1)
    );

    // Deterministic: same evidence, same hash, same JSON.
    let again = evaluate_replay_ladder(&inputs(&happy));
    assert_eq!(again.actual_bank_hash, first.actual_bank_hash);
    assert_eq!(again.to_json(), first.to_json());
    assert!(
        first
            .to_json()
            .contains("\"claim\": \"final-state-matched\"")
    );
    assert!(format!("{first}").contains("not Solana canonical"));

    // Pin the hash under its own definition: top rung passes.
    let mut pinned = inputs(&happy);
    pinned.expected_bank_hash = Some(ExpectedBankHash {
        hash: first.actual_bank_hash,
        definition: BankHashDefinition::HypercoreTouchedClosureV1,
    });
    let top = evaluate_replay_ladder(&pinned);
    assert_eq!(top.rung(LadderRung::BankHash).status, RungStatus::Passed);
    assert_eq!(top.claim, LadderClaim::BankHashMatched);

    // A wrong pin diverges and caps the claim at final-state.
    let mut wrong = inputs(&happy);
    wrong.expected_bank_hash = Some(ExpectedBankHash {
        hash: [7; 32],
        definition: BankHashDefinition::HypercoreTouchedClosureV1,
    });
    let diverged = evaluate_replay_ladder(&wrong);
    assert_eq!(
        diverged.rung(LadderRung::BankHash).status,
        RungStatus::Failed
    );
    assert!(diverged.rung(LadderRung::BankHash).blockers[0].contains("diverged"));
    assert_eq!(diverged.claim, LadderClaim::FinalStateMatched);
}

#[test]
fn solana_canonical_bank_hash_is_never_compared_cross_definition() {
    let happy = make_happy();
    let actual = evaluate_replay_ladder(&inputs(&happy)).actual_bank_hash;
    // Even byte-equal to the Hypercore hash, a canonical-definition
    // pin is not-comparable, never matched.
    let mut canonical = inputs(&happy);
    canonical.expected_bank_hash = Some(ExpectedBankHash {
        hash: actual,
        definition: BankHashDefinition::SolanaCanonical,
    });
    let report = evaluate_replay_ladder(&canonical);
    assert_eq!(
        report.rung(LadderRung::BankHash).status,
        RungStatus::NotComparable
    );
    assert!(
        report.rung(LadderRung::BankHash).blockers[0].contains("full AccountsDB"),
        "{:?}",
        report.rung(LadderRung::BankHash).blockers
    );
    assert_eq!(report.claim, LadderClaim::FinalStateMatched);
}

#[test]
fn unknown_touched_account_caps_claim_at_none_despite_equal_hash() {
    let mut happy = make_happy();
    // Drop the system program account from the pre-state evidence:
    // it becomes unknown (replay would treat it as absent), while
    // the report, expected finals, and even a pinned equal bank
    // hash still look perfect. The ladder must refuse all of it.
    happy.present.remove(&SYSTEM_PROGRAM_ID);
    let mut probe = inputs(&happy);
    probe.accounting = None;
    let actual = evaluate_replay_ladder(&probe).actual_bank_hash;
    probe.expected_bank_hash = Some(ExpectedBankHash {
        hash: actual,
        definition: BankHashDefinition::HypercoreTouchedClosureV1,
    });
    let report = evaluate_replay_ladder(&probe);

    assert_eq!(report.claim, LadderClaim::None);
    assert_eq!(
        report.rung(LadderRung::TouchedClosure).status,
        RungStatus::Failed
    );
    assert!(
        report
            .rung(LadderRung::TouchedClosure)
            .blockers
            .iter()
            .any(|b| b.contains("program account") && b.contains("not fetched")),
        "{:?}",
        report.rung(LadderRung::TouchedClosure).blockers
    );
    assert_eq!(
        report.rung(LadderRung::RealPreState).status,
        RungStatus::Failed
    );
    assert_eq!(report.closure_coverage.unknown, 1);
    assert_eq!(report.closure_coverage.unknown_writable, 0);
    // Balances: supplied expectations are not-comparable, not matched.
    assert_eq!(
        (
            report.balances.matched,
            report.balances.diverged,
            report.balances.not_comparable
        ),
        (0, 0, 3)
    );
    assert_eq!(
        report.rung(LadderRung::BankHash).status,
        RungStatus::NotComparable
    );
}

#[test]
fn synthetic_state_caps_claim_at_closure() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let block = bundle(vec![tx(transfer(&payer, dest, 10_000))]);
    let touched = touched_accounts(&block, &[]);
    let report = replay_block(&block, &ReplayOptions::default());
    assert!(report.state_source.is_synthetic());
    // Present evidence supplied so closure itself is complete;
    // only provenance is synthetic/unaccounted.
    let present: AccountMap = [
        (payer.1, Account::system(1_000_000)),
        (SYSTEM_PROGRAM_ID, Account::system(1)),
    ]
    .into_iter()
    .collect();
    let known_absent: BTreeSet<_> = [dest].into_iter().collect();
    let expected_final: BTreeMap<_, _> = touched
        .keys()
        .into_iter()
        .map(|key| (key, Some(0)))
        .collect();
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
    assert_eq!(ladder.claim, LadderClaim::TouchedClosureComplete);
    assert_eq!(
        ladder.rung(LadderRung::TouchedClosure).status,
        RungStatus::Passed
    );
    assert_eq!(
        ladder.rung(LadderRung::RealPreState).status,
        RungStatus::Failed
    );
    assert!(
        ladder
            .rung(LadderRung::RealPreState)
            .blockers
            .iter()
            .any(|b| b.contains("synthetic")),
        "{:?}",
        ladder.rung(LadderRung::RealPreState).blockers
    );
    assert_eq!(ladder.balances.matched, 0);
    assert_eq!(ladder.balances.not_comparable, 3);
}

#[test]
fn uncovered_transaction_caps_claim_at_real_pre_state() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let unknown_program = keypair(99).1;
    let uncovered = signed_legacy(
        &payer,
        vec![payer.1, unknown_program],
        (1, 0, 1),
        vec![(1, vec![0], vec![1, 2, 3])],
    );
    let block = bundle(vec![
        tx(transfer(&payer, dest, 10_000)),
        BlockTx {
            wire_bytes: uncovered,
            expected: Some(TxOutcome {
                status: OutcomeStatus::Committed,
                fee_lamports: Some(5_000),
                compute_units: None,
            }),
        },
    ]);
    let (requirement, touched) =
        pre_state_requirement_for_bundle(&block, &[], None, "synthetic-ladder").unwrap();
    assert_eq!(touched.accounts.len(), 4);
    let fetches = vec![synthetic_fetch(
        999,
        requirement
            .keys
            .iter()
            .map(|key| {
                if *key == dest {
                    slot_absent(*key)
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
    assert_eq!((report.total, report.covered, report.uncovered), (2, 1, 1));
    let expected_final: BTreeMap<_, _> = touched
        .keys()
        .into_iter()
        .map(|key| (key, Some(0)))
        .collect();
    let ladder = evaluate_replay_ladder(&ReplayLadderInputs {
        touched: &touched,
        present: &present,
        known_absent: &known_absent,
        accounting: Some(&accounting),
        report: &report,
        expected_final_balances: &expected_final,
        expected_bank_hash: None,
        parent_slot: Some(999),
    });
    assert_eq!(ladder.claim, LadderClaim::RealPreStateComplete);
    assert_eq!(
        ladder.rung(LadderRung::FullCoverageReplay).status,
        RungStatus::Failed
    );
    assert!(
        ladder
            .rung(LadderRung::FullCoverageReplay)
            .blockers
            .iter()
            .any(|b| b.contains("1 of 2 transaction(s) uncovered")),
        "{:?}",
        ladder.rung(LadderRung::FullCoverageReplay).blockers
    );
    // Final balances over incomplete state: not-comparable exactly.
    assert_eq!(
        (
            ladder.balances.matched,
            ladder.balances.diverged,
            ladder.balances.not_comparable,
            ladder.balances.closure_total
        ),
        (0, 0, 4, 4)
    );
}

#[test]
fn diverged_missing_and_unexpected_final_balances_cap_below_bank_hash() {
    let mut happy = make_happy();
    happy.expected_final.insert(happy.dest, Some(10_001)); // diverged
    happy.expected_final.remove(&SYSTEM_PROGRAM_ID); // missing
    happy.expected_final.insert(keypair(42).1, Some(1)); // unexpected
    let mut probe = inputs(&happy);
    let actual = evaluate_replay_ladder(&probe).actual_bank_hash;
    probe.expected_bank_hash = Some(ExpectedBankHash {
        hash: actual,
        definition: BankHashDefinition::HypercoreTouchedClosureV1,
    });
    let report = evaluate_replay_ladder(&probe);
    assert_eq!(report.claim, LadderClaim::FullCoverageReplayMatched);
    assert_eq!(
        (
            report.balances.matched,
            report.balances.diverged,
            report.balances.missing_expected,
            report.balances.not_comparable,
            report.balances.unexpected_expected_keys.len()
        ),
        (1, 1, 1, 0, 1)
    );
    assert_eq!(
        report.balances.matched
            + report.balances.diverged
            + report.balances.missing_expected
            + report.balances.not_comparable,
        report.balances.closure_total
    );
    assert_eq!(
        report.rung(LadderRung::FinalStateCompare).status,
        RungStatus::Failed
    );
    assert_eq!(
        report.rung(LadderRung::BankHash).status,
        RungStatus::NotComparable
    );
    // Expected-absent is distinct from expected zero.
    let mut happy2 = make_happy();
    happy2.expected_final.insert(happy2.dest, None);
    let report = evaluate_replay_ladder(&inputs(&happy2));
    assert_eq!((report.balances.matched, report.balances.diverged), (2, 1));
}

fn touched_row(pubkey: [u8; 32], program: bool) -> TouchedAccount {
    TouchedAccount {
        pubkey,
        writable: false,
        signer: false,
        fee_payer: false,
        program,
        lookup_table: false,
        loaded: false,
        static_key: true,
        tx_count: 1,
        writable_tx_count: 0,
        first_tx_index: 0,
    }
}

fn hand_touched(rows: Vec<TouchedAccount>) -> TouchedAccounts {
    let mut rows = rows;
    rows.sort_by_key(|row| row.pubkey);
    TouchedAccounts {
        slot: 1_000,
        accounts: rows,
        total_txs: 1,
        complete_txs: 1,
        incomplete_txs: Vec::new(),
        unresolved_lookups: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
    }
}

fn loader_program_account(programdata: [u8; 32]) -> Account {
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&programdata);
    Account {
        lamports: 1,
        owner: BPF_LOADER_UPGRADEABLE_ID,
        data,
        nonce: 0,
        version: 0,
    }
}

fn loader_programdata_account() -> Account {
    let mut data = vec![0u8; 45];
    data[0..4].copy_from_slice(&3u32.to_le_bytes());
    data[4..12].copy_from_slice(&900u64.to_le_bytes());
    Account {
        lamports: 2,
        owner: BPF_LOADER_UPGRADEABLE_ID,
        data,
        nonce: 0,
        version: 0,
    }
}

#[test]
fn closure_expands_programdata_and_refuses_unknowns_exactly() {
    let program = keypair(10).1;
    let programdata = keypair(11).1;
    let payer = keypair(1).1;
    let touched = hand_touched(vec![touched_row(program, true), touched_row(payer, false)]);

    // Present program + present programdata: closure adds exactly
    // the programdata account, origin/depth recorded, complete.
    let present: AccountMap = [
        (program, loader_program_account(programdata)),
        (programdata, loader_programdata_account()),
        (payer, Account::system(5)),
    ]
    .into_iter()
    .collect();
    let closure = touched_closure(&touched, &present, &BTreeSet::new());
    assert!(closure.complete, "{:?}", closure.blockers);
    assert_eq!(closure.seed_total, 2);
    assert_eq!(closure.accounts.len(), 3);
    assert_eq!(closure.added_programdata_keys, vec![programdata]);
    assert_eq!(closure.programdata_refs, 1);
    assert_eq!(
        closure.get(&programdata).unwrap().origin,
        ClosureOrigin::ProgramData {
            via: program,
            depth: 1
        }
    );
    let coverage = closure_pre_state_coverage(&closure, &present, &BTreeSet::new());
    assert!(coverage.complete);
    assert_eq!((coverage.present, coverage.unknown), (3, 0));

    // Programdata not fetched: closure incomplete, named.
    let mut present_missing = present.clone();
    present_missing.remove(&programdata);
    let closure = touched_closure(&touched, &present_missing, &BTreeSet::new());
    assert!(!closure.complete);
    assert!(
        closure
            .blockers
            .iter()
            .any(|b| b.contains("added programdata account") && b.contains("not fetched")),
        "{:?}",
        closure.blockers
    );
    let coverage = closure_pre_state_coverage(&closure, &present_missing, &BTreeSet::new());
    assert_eq!(
        (coverage.present, coverage.unknown, coverage.complete),
        (2, 1, false)
    );

    // Program itself unknown: closure unknown, not empty.
    let closure = touched_closure(&touched, &AccountMap::new(), &BTreeSet::new());
    assert!(!closure.complete);
    assert_eq!(closure.added_programdata_keys.len(), 0);
    assert!(
        closure
            .blockers
            .iter()
            .any(|b| b.contains("program account") && b.contains("unknown, not empty")),
        "{:?}",
        closure.blockers
    );

    // Program known-absent: resolved, no programdata, warning kept.
    let known_absent: BTreeSet<_> = [program].into_iter().collect();
    let present_payer: AccountMap = [(payer, Account::system(5))].into_iter().collect();
    let closure = touched_closure(&touched, &present_payer, &known_absent);
    assert!(closure.complete, "{:?}", closure.blockers);
    assert!(closure.warnings.iter().any(|w| w.contains("known-absent")));

    // Malformed loader-owned data: blocker, never guessed past.
    let malformed: AccountMap = [
        (
            program,
            Account {
                lamports: 1,
                owner: BPF_LOADER_UPGRADEABLE_ID,
                data: vec![9, 0, 0, 0],
                nonce: 0,
                version: 0,
            },
        ),
        (payer, Account::system(5)),
    ]
    .into_iter()
    .collect();
    let closure = touched_closure(&touched, &malformed, &BTreeSet::new());
    assert!(!closure.complete);
    assert!(
        closure.blockers.iter().any(|b| b.contains("malformed")),
        "{:?}",
        closure.blockers
    );
}

#[test]
fn closure_coverage_partitions_exactly_with_contradiction_and_extras() {
    let a = keypair(20).1;
    let b = keypair(21).1;
    let c = keypair(22).1;
    let extra = keypair(23).1;
    let touched = hand_touched(vec![
        touched_row(a, false),
        touched_row(b, false),
        touched_row(c, false),
    ]);
    let present: AccountMap = [
        (a, Account::system(1)),
        (c, Account::system(1)),
        (extra, Account::system(1)),
    ]
    .into_iter()
    .collect();
    // b known-absent, c contradictory (present + known-absent).
    let known_absent: BTreeSet<_> = [b, c].into_iter().collect();
    let closure = touched_closure(&touched, &present, &known_absent);
    let coverage = closure_pre_state_coverage(&closure, &present, &known_absent);
    assert_eq!(
        (
            coverage.closure_total,
            coverage.present,
            coverage.known_absent,
            coverage.unknown,
            coverage.contradictory_keys.len(),
            coverage.extra_present_keys.len()
        ),
        (3, 1, 1, 0, 1, 1)
    );
    assert_eq!(
        coverage.present
            + coverage.known_absent
            + coverage.unknown
            + coverage.contradictory_keys.len(),
        coverage.closure_total
    );
    assert!(!coverage.complete);
}

#[test]
fn empty_block_and_tampered_prestate_never_claim() {
    // Empty block: 0/0 is no evidence at any rung.
    let block = bundle(Vec::new());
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
    assert_eq!(ladder.claim, LadderClaim::None);
    assert_eq!(ladder.balances.closure_total, 0);
    assert!(
        ladder
            .rung(LadderRung::TouchedClosure)
            .blockers
            .iter()
            .any(|b| b.contains("empty")),
        "{:?}",
        ladder.rung(LadderRung::TouchedClosure).blockers
    );

    // Tampering one pre-state lamport changes the bank hash and
    // breaks the accounting cross-check (state judged != verified).
    let happy = make_happy();
    let honest = evaluate_replay_ladder(&inputs(&happy));
    let mut tampered = happy.present.clone();
    tampered.get_mut(&happy.payer).unwrap().lamports += 1;
    let mut probe = inputs(&happy);
    probe.present = &tampered;
    let report = evaluate_replay_ladder(&probe);
    assert_ne!(report.actual_bank_hash, honest.actual_bank_hash);
    assert_eq!(
        report.rung(LadderRung::RealPreState).status,
        RungStatus::Failed
    );
    assert!(
        report
            .rung(LadderRung::RealPreState)
            .blockers
            .iter()
            .any(|b| b.contains("do not match the accounting")),
        "{:?}",
        report.rung(LadderRung::RealPreState).blockers
    );
    assert_eq!(report.claim, LadderClaim::TouchedClosureComplete);
}
