//! Full touched-account real pre-state replay /
//! compare accounting.
//!
//! Pins: the touched set is every static key + lookup-loaded
//! account + program + fee payer + lookup table account across
//! all transactions (covered or not); an unresolved lookup or a
//! malformed transaction makes it incomplete and refuses a
//! full pre-state requirement; pre-state coverage partitions
//! touched accounts into present / known-absent / unknown (unknown
//! is never absent); a subset fetch (the saved 6-account devnet
//! capture) accounts as a subset, never as a block's pre-state;
//! final-balance comparison over the touched set partitions
//! matched / diverged / not-compared / not-comparable exactly and
//! never matches under synthetic or partial state. Saved fixtures
//! only; no network. Synthetic bundles are labelled synthetic and
//! are not source-chain evidence.

use std::collections::{BTreeMap, BTreeSet};

use shc_core::system_program::{Account, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    encode_v0_message, system_transfer_data,
};
use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{
    ReplayOptions, TouchedBalanceStatus, compare_touched_final_balances, pre_state_coverage,
    replay_block, touched_accounts,
};
use shc_oracle::devnet_accounts::{
    AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    DevnetAccountsConfig, PreStateRequirement, account_touched_pre_state, parse_account_cache,
    plan_pre_state_fetch, pre_state_from_fetches, pre_state_requirement_for_bundle,
    pre_state_requirement_for_touched,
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
        name: "cont2-10-synthetic".to_string(),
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

#[test]
fn touched_set_merges_roles_across_legacy_and_v0_lookup_txs() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let loaded_writable = keypair(3).1;
    let loaded_readonly = keypair(4).1;
    let table = keypair(5).1;

    // v0: static [payer, system], table loads one writable + one
    // readonly account; instruction references resolved indices
    // 0=payer, 2=loaded writable (canonical loaded order).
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
            data: system_transfer_data(7),
        }],
        &[AddressLookup {
            account_key: table,
            writable_indices: vec![0],
            readonly_indices: vec![1],
        }],
    );
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    let v0_tx = encode_transaction(&[signature], &message);

    let mut block = bundle(vec![tx(transfer(&payer, dest, 10)), tx(v0_tx)]);
    block.lookups = vec![(table, vec![loaded_writable, loaded_readonly])];
    let touched = touched_accounts(&block, &[]);

    assert!(touched.is_complete(), "{:?}", touched.blockers);
    assert_eq!((touched.total_txs, touched.complete_txs), (2, 2));
    // payer, dest, system, loaded-w, loaded-r, table = 6.
    assert_eq!(touched.accounts.len(), 6);
    assert_eq!(touched.writable_count(), 3); // payer, dest, loaded-w
    assert_eq!(touched.readonly_count(), 3); // system, loaded-r, table
    assert_eq!(touched.signer_count(), 1);
    assert_eq!(touched.fee_payer_count(), 1);
    assert_eq!(touched.program_count(), 1);
    assert_eq!(touched.lookup_table_count(), 1);
    assert_eq!(touched.loaded_count(), 2);

    let payer_row = touched.get(&payer.1).unwrap();
    assert!(payer_row.writable && payer_row.signer && payer_row.fee_payer);
    assert_eq!((payer_row.tx_count, payer_row.writable_tx_count), (2, 2));
    let system_row = touched.get(&SYSTEM_PROGRAM_ID).unwrap();
    assert!(system_row.program && !system_row.writable && system_row.static_key);
    let table_row = touched.get(&table).unwrap();
    assert!(table_row.lookup_table && !table_row.writable && !table_row.static_key);
    let loaded_row = touched.get(&loaded_writable).unwrap();
    assert!(loaded_row.loaded && loaded_row.writable && !loaded_row.static_key);
    assert_eq!(loaded_row.first_tx_index, 1);
    // Keys are sorted and unique: the exact fetch list.
    let keys = touched.keys();
    let mut sorted = keys.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(keys, sorted);
    assert!(touched.to_json().contains("\"complete\": true"));
}

#[test]
fn unresolved_lookup_and_malformed_tx_refuse_full_requirement() {
    let payer = keypair(1);
    let table = keypair(5).1;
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
            account_indices: vec![0, 2, 3],
            data: system_transfer_data(7),
        }],
        &[AddressLookup {
            account_key: table,
            writable_indices: vec![0],
            readonly_indices: vec![1],
        }],
    );
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    let v0_tx = encode_transaction(&[signature], &message);

    // No declared table contents + one malformed tx.
    let block = bundle(vec![tx(v0_tx), tx(vec![1, 2, 3])]);
    let touched = touched_accounts(&block, &[]);
    assert!(!touched.is_complete());
    assert_eq!(touched.incomplete_txs, vec![0, 1]);
    assert_eq!(touched.unresolved_lookups.len(), 2);
    assert!(
        touched
            .unresolved_lookups
            .iter()
            .all(|r| r.table == table && r.reason == "missing-table-contents")
    );
    // Static keys + table account are listed; loaded accounts are
    // not invented.
    assert_eq!(touched.accounts.len(), 3);
    let err = pre_state_requirement_for_bundle(&block, &[], None, "synthetic").unwrap_err();
    assert!(err.contains("incomplete"), "{err}");
    assert!(err.contains("unresolved"), "{err}");
}

#[test]
fn coverage_partitions_present_known_absent_unknown_extra_contradictory() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let block = bundle(vec![tx(transfer(&payer, dest, 10))]);
    let touched = touched_accounts(&block, &[]);
    assert_eq!(touched.accounts.len(), 3); // payer, dest, system

    // Only the payer present, dest known-absent, system unknown,
    // plus one extra present and one extra known-absent.
    let extra = keypair(9).1;
    let extra_absent = keypair(10).1;
    let present: BTreeMap<_, _> = [
        (payer.1, Account::system(1_000)),
        (extra, Account::system(5)),
    ]
    .into_iter()
    .collect();
    let known_absent: BTreeSet<_> = [dest, extra_absent].into_iter().collect();
    let coverage = pre_state_coverage(&touched, &present, &known_absent);
    assert_eq!(
        (
            coverage.present,
            coverage.known_absent,
            coverage.unknown,
            coverage.unknown_writable
        ),
        (1, 1, 1, 0)
    );
    assert_eq!(coverage.unknown_keys, vec![SYSTEM_PROGRAM_ID]);
    assert_eq!(coverage.extra_present_keys, vec![extra]);
    assert_eq!(coverage.extra_known_absent_keys, vec![extra_absent]);
    assert!(
        !coverage.complete,
        "unknown system account blocks completeness"
    );

    // Full accounting completes; contradiction never does.
    let present_full: BTreeMap<_, _> = [
        (payer.1, Account::system(1_000)),
        (SYSTEM_PROGRAM_ID, Account::system(1)),
    ]
    .into_iter()
    .collect();
    let coverage = pre_state_coverage(&touched, &present_full, &known_absent);
    assert!(coverage.complete, "{coverage:?}");
    let contradictory: BTreeSet<_> = [dest, payer.1].into_iter().collect();
    let coverage = pre_state_coverage(&touched, &present_full, &contradictory);
    assert_eq!(coverage.contradictory_keys, vec![payer.1]);
    assert!(!coverage.complete);
}

#[test]
fn full_touched_prestate_replay_compare_accounting_end_to_end() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let block = bundle(vec![
        tx(transfer(&payer, dest, 10_000)),
        tx(transfer(&payer, dest, 5_000)),
    ]);
    let (requirement, touched) =
        pre_state_requirement_for_bundle(&block, &[], None, "synthetic-full").unwrap();
    assert_eq!(requirement.keys, touched.keys());
    assert_eq!(requirement.effective_parent_slot(), Some(999));

    // Fetch exactly the requirement at the parent slot: payer and
    // system present, dest known-absent before the block.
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
    assert_eq!(
        (
            accounting.coverage.present,
            accounting.coverage.known_absent,
            accounting.coverage.unknown
        ),
        (2, 1, 0)
    );

    let conversion = pre_state_from_fetches(&fetches, &requirement).unwrap();
    assert_eq!(conversion.absent_keys, vec![dest]);
    assert_eq!(conversion.fetched_keys, requirement.keys);

    let options = ReplayOptions {
        pre_state: Some(conversion.pre_state),
        ..ReplayOptions::default()
    };
    let report = replay_block(&block, &options);
    assert_eq!(
        (report.covered, report.matched_txs, report.uncovered),
        (2, 2, 0)
    );

    // Expected finals for every touched account: payer pays
    // 15_000 + 2*5_000 fee; dest receives 15_000; system unchanged.
    let expected: BTreeMap<_, _> = [
        (payer.1, Some(1_000_000 - 25_000)),
        (dest, Some(15_000)),
        (SYSTEM_PROGRAM_ID, Some(1)),
    ]
    .into_iter()
    .collect();
    let comparison = compare_touched_final_balances(&report, &touched, &expected);
    assert!(
        comparison.comparable,
        "{:?}",
        comparison.not_comparable_reasons
    );
    assert_eq!(
        (
            comparison.matched,
            comparison.diverged,
            comparison.not_compared_missing_expected,
            comparison.not_comparable
        ),
        (3, 0, 0, 0)
    );
    assert!(comparison.all_touched_matched());

    // One tampered expectation + one dropped + one unexpected key:
    // exact partition, no matched overclaim.
    let mut tampered = expected.clone();
    tampered.insert(dest, Some(15_001));
    tampered.remove(&SYSTEM_PROGRAM_ID);
    tampered.insert(keypair(42).1, Some(1));
    let comparison = compare_touched_final_balances(&report, &touched, &tampered);
    assert_eq!(
        (
            comparison.matched,
            comparison.diverged,
            comparison.not_compared_missing_expected,
            comparison.unexpected_expected_keys.len()
        ),
        (1, 1, 1, 1)
    );
    assert!(!comparison.all_touched_matched());
    assert_eq!(
        comparison.matched
            + comparison.diverged
            + comparison.not_compared_missing_expected
            + comparison.not_comparable,
        comparison.touched_total
    );

    // Expected-absent is distinct from expected zero.
    let mut absent_expected = expected.clone();
    absent_expected.insert(dest, None);
    let comparison = compare_touched_final_balances(&report, &touched, &absent_expected);
    assert_eq!(comparison.diverged, 1);
    assert!(
        comparison
            .checks
            .iter()
            .any(|c| c.account == dest && c.status == TouchedBalanceStatus::Diverged)
    );
}

#[test]
fn synthetic_or_partial_state_balance_compare_is_not_comparable() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let block = bundle(vec![tx(transfer(&payer, dest, 10_000))]);
    let touched = touched_accounts(&block, &[]);
    let expected: BTreeMap<_, _> = touched
        .keys()
        .into_iter()
        .map(|key| (key, Some(0)))
        .collect();

    // Synthetic pre-state: even exact-looking expectations are
    // not-comparable, never matched or diverged.
    let report = replay_block(&block, &ReplayOptions::default());
    let comparison = compare_touched_final_balances(&report, &touched, &expected);
    assert!(!comparison.comparable);
    assert_eq!(
        (
            comparison.matched,
            comparison.diverged,
            comparison.not_comparable
        ),
        (0, 0, 3)
    );
    assert!(!comparison.all_touched_matched());
}

#[test]
fn subset_fetch_accounts_as_subset_never_as_block_prestate() {
    // The saved real capture: 6 accounts at the exact parent slot
    // of block 534045036. Exact for those 6; it is not the full
    // touched pre-state of any saved bundle, and the accounting
    // must say so with counts.
    const REAL_CACHE: &str =
        include_str!("../../../fixtures/devnet-prestate-2026-12-17/prestate-accounts.cache");
    let config = DevnetAccountsConfig::new("2026-12-17T11:24:43Z");
    let fetch = parse_account_cache(REAL_CACHE, &config).unwrap();
    let keys: Vec<[u8; 32]> = fetch.accounts.iter().map(|slot| slot.pubkey).collect();
    assert_eq!(keys.len(), 6);
    let requirement = PreStateRequirement::with_parent_slot(
        keys,
        534_045_036,
        534_045_035,
        "devnet-prestate-capture-2026-12-17T11:24:43Z",
    )
    .unwrap();

    // Against a saved real bundle's touched set (different slot,
    // far more accounts) the capture is a small subset.
    const BUNDLE: &str =
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907254.bundle");
    let real = parse_block_bundle(BUNDLE).unwrap();
    let touched = touched_accounts(&real, &[]);
    let accounting = account_touched_pre_state(&touched, &requirement, &[fetch]);
    assert!(!accounting.usable_for_replay);
    assert!(
        accounting
            .blockers
            .iter()
            .any(|b| b.contains("never requested")),
        "{:?}",
        accounting.blockers
    );
    assert!(
        accounting.coverage.unknown > accounting.coverage.present,
        "{:?}",
        accounting.coverage
    );
    assert_eq!(
        accounting.coverage.present
            + accounting.coverage.known_absent
            + accounting.coverage.unknown
            + accounting.coverage.contradictory_keys.len(),
        accounting.coverage.touched_total
    );
}

#[test]
fn saved_devnet_bundles_touched_accounting_is_exact() {
    // (fixture, slot, txs, touched, writable, programs, tables,
    // unresolved lookup refs) — measured on the saved fixtures.
    // No lookup contents are declared in these bundles, so v0
    // references stay unresolved and those touched sets are
    // incomplete: a full pre-state requirement is refused for
    // them, exactly as it must be until table contents are fetched.
    type FixtureRow = (&'static str, u64, usize, usize, usize, usize, usize, usize);
    const FIXTURES: [FixtureRow; 3] = [
        (
            include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
            533_729_155,
            18,
            124,
            73,
            16,
            0,
            0,
        ),
        (
            include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
            533_729_156,
            94,
            376,
            223,
            41,
            1,
            20,
        ),
        (
            include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
            533_729_157,
            15,
            97,
            56,
            17,
            2,
            29,
        ),
    ];
    for (
        text,
        slot,
        txs,
        want_touched,
        want_writable,
        want_programs,
        want_tables,
        want_unresolved,
    ) in FIXTURES
    {
        let block = parse_block_bundle(text).unwrap();
        assert_eq!((block.slot, block.txs.len()), (slot, txs));
        let touched = touched_accounts(&block, &[]);
        assert_eq!(
            (
                touched.accounts.len(),
                touched.writable_count(),
                touched.program_count(),
                touched.lookup_table_count(),
                touched.unresolved_lookups.len()
            ),
            (
                want_touched,
                want_writable,
                want_programs,
                want_tables,
                want_unresolved
            ),
            "slot {slot}"
        );
        assert_eq!(
            touched.writable_count() + touched.readonly_count(),
            touched.accounts.len()
        );
        assert_eq!(touched.complete_txs + touched.incomplete_txs.len(), txs);
        match pre_state_requirement_for_touched(&touched, block.parent_slot, "saved-fixture") {
            Ok(requirement) => {
                assert!(touched.is_complete());
                assert_eq!(requirement.keys, touched.keys());
                // Fetch plan batches respect the per-fetch cap and
                // cover every key exactly once.
                let config = DevnetAccountsConfig::new("synthetic");
                let plan = plan_pre_state_fetch(&requirement, &config).unwrap();
                let planned: usize = plan.batches.iter().map(|b| b.len()).sum();
                assert_eq!(planned, requirement.keys.len());
                assert!(plan.batches.iter().all(|b| b.len() <= config.max_accounts));
            }
            Err(err) => {
                assert!(!touched.is_complete(), "slot {slot}: {err}");
                assert!(err.contains("incomplete"), "{err}");
            }
        }
    }
}
