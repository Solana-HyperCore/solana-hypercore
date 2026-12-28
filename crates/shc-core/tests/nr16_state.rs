//! Versioned state correctness under concurrent waves,
//! adversarial stale-version rejection, exact write-amplification
//! / state-growth measurement, and compaction-governor behaviour.
//!
//! "Concurrent wave" here is the model both state layers actually
//! implement: many writers build against the same snapshot/version
//! tokens, then commit serially. Exactly the writers whose tokens
//! still match may land; every other writer must be rejected
//! atomically and retain nothing (no entry, no version consumed).
//! Measurements are asserted as exact integers, and printed with
//! `--nocapture` for the report. Retained bytes are account-data
//! payload only; container overhead is not measured.

use shc_core::bank_accounts::{Account, BankConfig, BankError};
use shc_core::state::{AccountState, State, StateDiff};
use shc_core::state_fabric::{
    GOVERNOR_MAX_CONSECUTIVE_DEFERRALS, GovernorConfig, GovernorDecision, StateFabric,
    WriteAmplification, compare_checkpoints, measure_growth,
};

fn id(n: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..4].copy_from_slice(&n.to_le_bytes());
    out[31] = 0xA5;
    out
}

fn bank_config() -> BankConfig {
    BankConfig {
        max_banks: 256,
        max_root_distance_slots: 10_000,
        max_accounts: 100_000,
        max_total_data_bytes: 64 * 1024 * 1024,
        slots_per_epoch: 10,
        ..BankConfig::default()
    }
}

fn governor(max_index_entries: usize, budget: u64) -> GovernorConfig {
    GovernorConfig {
        max_index_entries,
        max_banks: 256,
        max_root_distance_slots: 10_000,
        trigger_permille: 500,
        critical_permille: 950,
        max_work_units_per_step: budget,
    }
}

fn acct(lamports: u64, data_len: usize, fill: u8) -> Account {
    let mut a = Account::system(lamports);
    a.data = vec![fill; data_len];
    a
}

// ---------------------------------------------------------------------
// Growth measurement: exact numbers
// ---------------------------------------------------------------------

#[test]
fn growth_history_amplification_exact_then_compacted_to_one_x() {
    // 100 accounts x 100 data bytes at genesis; 10 banks each
    // rewrite all 100. Live state never grows; history does.
    let genesis: Vec<_> = (1..=100u32)
        .map(|n| (id(n), acct(1_000_000, 100, 7)))
        .collect();
    let mut fabric =
        StateFabric::genesis(bank_config(), governor(1_100, 1_000_000), 0, genesis).unwrap();
    let before = fabric.measure_growth(0).unwrap();
    assert_eq!(before.index_entries, 100);
    assert_eq!(before.retained_data_bytes, 10_000);
    assert_eq!(before.entry_amplification_permille(), Some(1_000));

    for slot in 1..=10u64 {
        fabric.forks_mut().new_bank(slot, slot - 1).unwrap();
        for n in 1..=100u32 {
            let v = fabric.forks().account_version(slot, &id(n)).unwrap();
            fabric
                .forks_mut()
                .write_account(slot, id(n), Some(acct(1_000_000, 100, slot as u8)), v)
                .unwrap();
        }
        fabric.freeze_bank(slot).unwrap();
    }

    let after = fabric.measure_growth(10).unwrap();
    eprintln!(
        "nr16 history: entries={} ids={} tomb={} retained={} live={} live_bytes={} \
         entry_amp_permille={:?} data_amp_permille={:?} non_live={}",
        after.index_entries,
        after.index_account_ids,
        after.tombstone_entries,
        after.retained_data_bytes,
        after.live_accounts_tip,
        after.live_data_bytes_tip,
        after.entry_amplification_permille(),
        after.data_amplification_permille(),
        after.non_live_entries
    );
    assert_eq!(after.index_entries, 1_100);
    assert_eq!(after.index_account_ids, 100);
    assert_eq!(after.tombstone_entries, 0);
    assert_eq!(after.account_entries, 1_100);
    assert_eq!(after.retained_data_bytes, 110_000);
    assert_eq!(after.live_accounts_tip, 100);
    assert_eq!(after.live_data_bytes_tip, 10_000);
    assert_eq!(after.non_live_entries, 1_000);
    assert_eq!(after.entry_amplification_permille(), Some(11_000)); // 11.0x
    assert_eq!(after.data_amplification_permille(), Some(11_000));

    // 1,000 logical writes of 100 bytes retained 1,000 entries /
    // 100,000 bytes: exactly 1.0 entry and 1.0 byte per logical
    // write/byte before compaction.
    let amp = WriteAmplification::between(&before, &after, 1_000, 100_000);
    assert_eq!(amp.entries_delta, 1_000);
    assert_eq!(amp.retained_data_bytes_delta, 100_000);
    assert_eq!(amp.live_accounts_delta, 0);
    assert_eq!(amp.entries_per_write_permille, Some(1_000));
    assert_eq!(amp.retained_bytes_per_logical_byte_permille, Some(1_000));

    // Governed compaction to the tip: back to exactly 1.0x, and
    // the rooted checkpoint is byte-identical.
    let checkpoint_before = fabric.checkpoint(10).unwrap();
    let outcome = fabric.govern(Some(10)).unwrap();
    assert_eq!(
        outcome.decision,
        GovernorDecision::Compacted { new_root: 10 }
    );
    assert!(!outcome.over_budget && !outcome.escalated_after_deferrals);
    let prune = outcome.prune.unwrap();
    assert_eq!(prune.entries_removed, 1_000);
    assert_eq!(prune.banks_removed, 10);
    assert_eq!(prune.live_at_root, 100);
    assert_eq!(outcome.max_reclaimable_entries, Some(1_000));
    assert!(compare_checkpoints(&checkpoint_before, &fabric.checkpoint(10).unwrap()).identical);

    let compacted = fabric.measure_growth(10).unwrap();
    eprintln!(
        "nr16 compacted: entries={} retained={} entry_amp_permille={:?}",
        compacted.index_entries,
        compacted.retained_data_bytes,
        compacted.entry_amplification_permille()
    );
    assert_eq!(compacted.index_entries, 100);
    assert_eq!(compacted.retained_data_bytes, 10_000);
    assert_eq!(compacted.entry_amplification_permille(), Some(1_000));
    assert_eq!(compacted.data_amplification_permille(), Some(1_000));
    // Compaction as negative amplification against the same work.
    let reclaim = WriteAmplification::between(&after, &compacted, 0, 0);
    assert_eq!(reclaim.entries_delta, -1_000);
    assert_eq!(reclaim.entries_per_write_permille, None);
}

#[test]
fn growth_same_slot_rewrites_retain_one_entry() {
    // 1,000 writes to one account in one open bank replace the
    // same-slot entry: version churn, ~zero retained growth.
    let mut fabric = StateFabric::genesis(
        bank_config(),
        governor(1_000_000, 1_000_000),
        0,
        vec![(id(1), acct(1_000_000, 64, 1))],
    )
    .unwrap();
    let before = fabric.measure_growth(0).unwrap();
    fabric.forks_mut().new_bank(1, 0).unwrap();
    let mut expected = fabric.forks().account_version(1, &id(1)).unwrap();
    assert_eq!(expected, Some(1));
    for i in 0..1_000u64 {
        expected = Some(
            fabric
                .forks_mut()
                .write_account(1, id(1), Some(acct(1_000_000, 64, i as u8)), expected)
                .unwrap(),
        );
    }
    assert_eq!(expected, Some(1_001));
    let after = fabric.measure_growth(1).unwrap();
    eprintln!(
        "nr16 same-slot: writes=1000 entries {}->{} retained {}->{} next_version={}",
        before.index_entries,
        after.index_entries,
        before.retained_data_bytes,
        after.retained_data_bytes,
        fabric.forks().index().stats().next_version
    );
    assert_eq!(after.index_entries, 2); // genesis + one slot-1 entry
    assert_eq!(after.retained_data_bytes, 128);
    let amp = WriteAmplification::between(&before, &after, 1_000, 64_000);
    assert_eq!(amp.entries_delta, 1);
    assert_eq!(amp.entries_per_write_permille, Some(1)); // 0.001/write
    assert_eq!(amp.retained_bytes_per_logical_byte_permille, Some(1));
    assert_eq!(fabric.forks().index().stats().next_version, 1_002);
}

#[test]
fn growth_create_delete_cycles_same_bank_vs_across_banks() {
    // Same bank: 500 create+delete cycles over distinct ids retain
    // nothing (entry removed, no tombstone) but do consume 1,000
    // version tokens — versions are never reused.
    let mut fabric = StateFabric::genesis(
        bank_config(),
        governor(201, 1_000_000),
        0,
        vec![(id(1), acct(1_000_000, 0, 0))],
    )
    .unwrap();
    fabric.forks_mut().new_bank(1, 0).unwrap();
    for n in 0..500u32 {
        let x = id(10_000 + n);
        let v = fabric
            .forks_mut()
            .write_account(1, x, Some(acct(1_000, 32, 3)), None)
            .unwrap();
        fabric
            .forks_mut()
            .write_account(1, x, None, Some(v))
            .unwrap();
    }
    let m = fabric.measure_growth(1).unwrap();
    eprintln!(
        "nr16 same-bank create/delete x500: entries={} ids={} tomb={} next_version={}",
        m.index_entries,
        m.index_account_ids,
        m.tombstone_entries,
        fabric.forks().index().stats().next_version
    );
    assert_eq!(m.index_entries, 1);
    assert_eq!(m.index_account_ids, 1);
    assert_eq!(m.tombstone_entries, 0);
    assert_eq!(fabric.forks().index().stats().next_version, 1_002);
    fabric.freeze_bank(1).unwrap();

    // Across banks: create 100 in bank 2, delete them in bank 3.
    // Tombstones must shadow the live ancestor entries, so they
    // are retained until rooting passes them.
    fabric.forks_mut().new_bank(2, 1).unwrap();
    for n in 0..100u32 {
        fabric
            .forks_mut()
            .write_account(2, id(20_000 + n), Some(acct(1_000, 32, 4)), None)
            .unwrap();
    }
    fabric.freeze_bank(2).unwrap();
    fabric.forks_mut().new_bank(3, 2).unwrap();
    for n in 0..100u32 {
        let x = id(20_000 + n);
        let v = fabric.forks().account_version(3, &x).unwrap();
        fabric.forks_mut().write_account(3, x, None, v).unwrap();
    }
    fabric.freeze_bank(3).unwrap();
    let m = fabric.measure_growth(3).unwrap();
    eprintln!(
        "nr16 cross-bank create/delete x100: entries={} ids={} tomb={} retained={} live={}",
        m.index_entries,
        m.index_account_ids,
        m.tombstone_entries,
        m.retained_data_bytes,
        m.live_accounts_tip
    );
    assert_eq!(m.index_entries, 201); // 1 genesis + 100 creates + 100 tombstones
    assert_eq!(m.tombstone_entries, 100);
    assert_eq!(m.retained_data_bytes, 3_200);
    assert_eq!(m.live_accounts_tip, 1);

    // Rooting at 3 prunes every tombstone and dead create.
    let outcome = fabric.govern(Some(3)).unwrap();
    assert_eq!(
        outcome.decision,
        GovernorDecision::Compacted { new_root: 3 }
    );
    assert_eq!(outcome.prune.unwrap().entries_removed, 200);
    let m = fabric.measure_growth(3).unwrap();
    assert_eq!(m.index_entries, 1);
    assert_eq!(m.tombstone_entries, 0);
    assert_eq!(m.retained_data_bytes, 0);
}

#[test]
fn growth_measurement_zero_denominators_are_none_not_fabricated() {
    let fabric = StateFabric::genesis(bank_config(), governor(10, 10), 0, vec![]).unwrap();
    let m = fabric.measure_growth(0).unwrap();
    assert_eq!(m.index_entries, 0);
    assert_eq!(m.entry_amplification_permille(), None);
    assert_eq!(m.data_amplification_permille(), None);
    assert!(fabric.measure_growth(99).is_err());
    assert!(measure_growth(fabric.forks(), 99).is_err());
}

// ---------------------------------------------------------------------
// BankForks waves + adversarial stale writes
// ---------------------------------------------------------------------

#[test]
fn bank_wave_exactly_one_writer_wins_rejects_retain_nothing() {
    let mut fabric = StateFabric::genesis(
        bank_config(),
        governor(1_000_000, 1_000_000),
        0,
        vec![(id(1), acct(10_000, 16, 1))],
    )
    .unwrap();
    fabric.forks_mut().new_bank(1, 0).unwrap();
    let token = fabric.forks().account_version(1, &id(1)).unwrap();
    assert_eq!(token, Some(1));

    // 32 writers all built against token 1.
    let mut wins = 0;
    for i in 0..32u64 {
        match fabric
            .forks_mut()
            .write_account(1, id(1), Some(acct(10_000 + i, 16, i as u8)), token)
        {
            Ok(v) => {
                wins += 1;
                assert_eq!(v, 2);
            }
            Err(BankError::StaleVersion {
                expected, actual, ..
            }) => {
                assert_eq!(expected, Some(1));
                assert_eq!(actual, Some(2));
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert_eq!(wins, 1);
    // 31 rejected stale writes: no entries, no versions consumed.
    let stats = fabric.forks().index().stats();
    assert_eq!(stats.entries, 2);
    assert_eq!(stats.next_version, 3);
    // Winner's value is the first writer's, untouched by losers.
    let (_, live) = fabric.forks().get_account(1, &id(1)).unwrap().unwrap();
    assert_eq!(live.lamports, 10_000);
    // A fresh writer on the current token gets version 3 exactly,
    // proving the rejects consumed no sequence numbers.
    let v = fabric
        .forks_mut()
        .write_account(1, id(1), Some(acct(9_999, 16, 9)), Some(2))
        .unwrap();
    assert_eq!(v, 3);
}

#[test]
fn bank_adversarial_stale_tokens_fork_rollback_delete_recreate() {
    let mut fabric = StateFabric::genesis(
        bank_config(),
        governor(1_000_000, 1_000_000),
        0,
        vec![(id(1), acct(10_000, 8, 1)), (id(2), acct(5_000, 8, 2))],
    )
    .unwrap();
    // Genesis versions are assigned in sorted id order.
    let genesis_token = fabric.forks().account_version(0, &id(1)).unwrap();
    assert_eq!(genesis_token, Some(1));

    // Main fork bank 1 rewrites id(1); sibling fork bank 2 (also
    // child of genesis) must not accept bank 1's token, but the
    // genesis token is still valid there.
    fabric.forks_mut().new_bank(1, 0).unwrap();
    let main_token = fabric
        .forks_mut()
        .write_account(1, id(1), Some(acct(11_000, 8, 3)), genesis_token)
        .unwrap();
    fabric.freeze_bank(1).unwrap();
    fabric.forks_mut().new_bank(2, 0).unwrap();
    assert!(matches!(
        fabric
            .forks_mut()
            .write_account(2, id(1), Some(acct(1, 8, 9)), Some(main_token)),
        Err(BankError::StaleVersion {
            actual: Some(1),
            ..
        })
    ));
    // Absent-token against a live account, future token, and
    // zero token are all stale, never wildcards.
    for bad in [None, Some(u64::MAX), Some(0), Some(main_token + 100)] {
        assert!(matches!(
            fabric
                .forks_mut()
                .write_account(2, id(1), Some(acct(1, 8, 9)), bad),
            Err(BankError::StaleVersion { .. })
        ));
    }
    let fork_token = fabric
        .forks_mut()
        .write_account(2, id(1), Some(acct(12_000, 8, 4)), genesis_token)
        .unwrap();
    assert_ne!(fork_token, main_token);
    fabric.freeze_bank(2).unwrap();
    // Forks see only their own write.
    assert_eq!(
        fabric
            .forks()
            .get_account(1, &id(1))
            .unwrap()
            .unwrap()
            .1
            .lamports,
        11_000
    );
    assert_eq!(
        fabric
            .forks()
            .get_account(2, &id(1))
            .unwrap()
            .unwrap()
            .1
            .lamports,
        12_000
    );

    // Rollback bank 2 away; a new fork bank 3 must reject bank 2's
    // rolled-back token (versions are never reused).
    let report = fabric.forks_mut().rollback_to_parent(2).unwrap();
    assert_eq!(report.banks_removed, 1);
    assert_eq!(report.entries_removed, 1);
    fabric.forks_mut().new_bank(3, 0).unwrap();
    assert!(matches!(
        fabric
            .forks_mut()
            .write_account(3, id(1), Some(acct(1, 8, 9)), Some(fork_token)),
        Err(BankError::StaleVersion {
            actual: Some(1),
            ..
        })
    ));

    // Delete/recreate ABA in bank 3: pre-delete token stays stale
    // after recreation; absent token is stale while live.
    let pre_delete = fabric.forks().account_version(3, &id(2)).unwrap();
    fabric
        .forks_mut()
        .write_account(3, id(2), None, pre_delete)
        .unwrap();
    assert_eq!(fabric.forks().account_version(3, &id(2)).unwrap(), None);
    assert!(matches!(
        fabric
            .forks_mut()
            .write_account(3, id(2), Some(acct(1, 8, 9)), pre_delete),
        Err(BankError::StaleVersion { actual: None, .. })
    ));
    let recreated = fabric
        .forks_mut()
        .write_account(3, id(2), Some(acct(6_000, 8, 5)), None)
        .unwrap();
    assert!(recreated > pre_delete.unwrap());
    for bad in [pre_delete, None] {
        assert!(matches!(
            fabric
                .forks_mut()
                .write_account(3, id(2), Some(acct(1, 8, 9)), bad),
            Err(BankError::StaleVersion { .. })
        ));
    }
    assert_eq!(
        fabric
            .forks()
            .get_account(3, &id(2))
            .unwrap()
            .unwrap()
            .1
            .lamports,
        6_000
    );
}

// ---------------------------------------------------------------------
// State (diff) waves + adversarial stale diffs
// ---------------------------------------------------------------------

fn s_acct(lamports: u64, version: u64) -> AccountState {
    AccountState {
        lamports,
        owner: [0; 32],
        data: Vec::new(),
        nonce: 0,
        version,
    }
}

fn diff(reads: Vec<([u8; 32], u64)>, writes: Vec<([u8; 32], AccountState)>) -> StateDiff {
    StateDiff {
        tx_id: id(999_999),
        seq: 1,
        read_versions: reads,
        writes,
        fee_charged: 0,
        success: true,
    }
}

#[test]
fn state_wave_disjoint_all_commit_overlapping_exactly_one() {
    // Disjoint wave: 64 diffs built on the same snapshot, each
    // debiting its own account into a fresh sink. All commit.
    let mut state = State::new();
    for n in 0..64u32 {
        state.insert(id(n), s_acct(1_000, 1));
    }
    let wave: Vec<StateDiff> = (0..64u32)
        .map(|n| {
            diff(
                vec![(id(n), 1)],
                vec![(id(n), s_acct(900, 0)), (id(1_000 + n), s_acct(100, 0))],
            )
        })
        .collect();
    for d in wave {
        state.commit_diff(d).expect("disjoint wave diff commits");
    }
    assert_eq!(state.len(), 128);
    assert_eq!(state.total_lamports(), 64_000);
    for n in 0..64u32 {
        assert_eq!(state.version_of(&id(n)), Some(2));
        assert_eq!(state.version_of(&id(1_000 + n)), Some(1));
    }

    // Overlapping wave: 32 diffs all read the hot account at v1.
    let mut state = State::new();
    state.insert(id(1), s_acct(10_000, 1));
    let wave: Vec<StateDiff> = (0..32u64)
        .map(|i| {
            diff(
                vec![(id(1), 1)],
                vec![
                    (id(1), s_acct(10_000 - (i + 1), 0)),
                    (id(2_000 + i as u32), s_acct(i + 1, 0)),
                ],
            )
        })
        .collect();
    let mut wins = 0;
    for d in wave {
        if state.commit_diff(d).is_ok() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(state.version_of(&id(1)), Some(2)); // bumped once only
    assert_eq!(state.get(&id(1)).unwrap().lamports, 9_999);
    assert_eq!(state.len(), 2); // hot + winner's sink only
    assert_eq!(state.total_lamports(), 10_000);
}

#[test]
fn state_adversarial_stale_diffs_rejected_atomically() {
    let mut state = State::new();
    state.insert(id(1), s_acct(1_000, 5));
    state.insert(id(2), s_acct(500, 3));
    let before = state.clone();
    let root_before = state.state_root();

    let cases: Vec<StateDiff> = vec![
        // Past, future, and maximal read versions.
        diff(vec![(id(1), 4)], vec![(id(1), s_acct(1_000, 0))]),
        diff(vec![(id(1), 6)], vec![(id(1), s_acct(1_000, 0))]),
        diff(vec![(id(1), u64::MAX)], vec![(id(1), s_acct(1_000, 0))]),
        // Read of an account that does not exist.
        diff(vec![(id(77), 1)], vec![(id(1), s_acct(1_000, 0))]),
        // Conflicting duplicate reads: one right, one wrong.
        diff(
            vec![(id(1), 5), (id(1), 4)],
            vec![(id(1), s_acct(1_000, 0))],
        ),
        // Blind write: existing account not covered by reads.
        diff(
            vec![],
            vec![(id(1), s_acct(1_500, 0)), (id(2), s_acct(0, 0))],
        ),
        // Partially covered: id(2) written without a read token.
        diff(
            vec![(id(1), 5)],
            vec![(id(1), s_acct(900, 0)), (id(2), s_acct(600, 0))],
        ),
    ];
    for (i, d) in cases.into_iter().enumerate() {
        assert!(
            state.validate_diff(&d).is_err(),
            "case {i} must not validate"
        );
        assert!(state.commit_diff(d).is_err(), "case {i} must not commit");
        assert_eq!(state, before, "case {i} mutated state");
        assert_eq!(state.state_root(), root_before);
    }

    // Identical duplicate reads are harmless and validate.
    let dup_ok = diff(
        vec![(id(1), 5), (id(1), 5)],
        vec![(id(1), s_acct(1_000, 999))],
    );
    state
        .commit_diff(dup_ok)
        .expect("identical duplicate reads commit");
    // Written version field (999) is ignored; bump is exactly +1.
    assert_eq!(state.version_of(&id(1)), Some(6));

    // Stale creation: diff built while id(9) was absent, but a
    // wave-mate created it first. Uncovered existing write.
    let stale_create = diff(
        vec![(id(2), 3)],
        vec![(id(2), s_acct(400, 0)), (id(9), s_acct(100, 0))],
    );
    let create_first = diff(
        vec![(id(2), 3)],
        vec![(id(2), s_acct(450, 0)), (id(9), s_acct(50, 0))],
    );
    state.commit_diff(create_first).unwrap();
    let snapshot = state.clone();
    assert!(state.commit_diff(stale_create).is_err());
    assert_eq!(state, snapshot);
    assert_eq!(state.get(&id(9)).unwrap().lamports, 50);
}

#[test]
fn state_tombstone_growth_exact_and_aba_guard() {
    // 500 create/delete cycles over distinct ids: live state
    // returns to the payer alone (same root), but 500 tombstones
    // are retained — the honest, measured cost of the ABA guard.
    let mut state = State::new();
    state.insert(id(1), s_acct(10_000_000, 1));
    for n in 0..500u32 {
        let x = id(50_000 + n);
        let payer_v = state.version_of(&id(1)).unwrap();
        let payer_bal = state.get(&id(1)).unwrap().lamports;
        state
            .commit_diff(diff(
                vec![(id(1), payer_v)],
                vec![(id(1), s_acct(payer_bal - 100, 0)), (x, s_acct(100, 0))],
            ))
            .unwrap();
        let payer_v = state.version_of(&id(1)).unwrap();
        let payer_bal = state.get(&id(1)).unwrap().lamports;
        state
            .commit_diff(diff(
                vec![(id(1), payer_v), (x, 1)],
                vec![(id(1), s_acct(payer_bal + 100, 0)), (x, s_acct(0, 0))],
            ))
            .unwrap();
    }
    let stats = state.growth_stats();
    eprintln!(
        "nr16 state create/delete x500: live={} tombstones={} live_data={} lamports={}",
        stats.live_accounts, stats.tombstones, stats.live_data_bytes, stats.total_lamports
    );
    assert_eq!(stats.live_accounts, 1);
    assert_eq!(stats.tombstones, 500);
    assert_eq!(state.tombstone_count(), 500);
    assert_eq!(stats.total_lamports, 10_000_000);
    // Root is logical-state only: equals a fresh payer-only state.
    let mut fresh = State::new();
    fresh.insert(id(1), s_acct(10_000_000, 1));
    assert_eq!(state.state_root(), fresh.state_root());
    assert_ne!(state, fresh); // tombstones differ: future diffs see them

    // ABA: recreating a purged id continues its version sequence
    // (tombstone v1 -> recreated v2), so a diff built against the
    // old incarnation at v1 is stale.
    let x = id(50_000);
    let payer_v = state.version_of(&id(1)).unwrap();
    state
        .commit_diff(diff(
            vec![(id(1), payer_v)],
            vec![(id(1), s_acct(9_999_900, 0)), (x, s_acct(100, 0))],
        ))
        .unwrap();
    assert_eq!(state.version_of(&x), Some(2));
    assert_eq!(state.tombstone_count(), 499);
    let stale = diff(vec![(x, 1)], vec![(x, s_acct(100, 0))]);
    assert!(state.validate_diff(&stale).is_err());
}

// ---------------------------------------------------------------------
// Governor behaviour
// ---------------------------------------------------------------------

fn fabric_with_history(governor: GovernorConfig) -> StateFabric {
    // Genesis 3 accounts; banks 1..=4 rewrite id(1); fork bank 5
    // off bank 2 rewrites id(2). Entries: 3 + 4 + 1 = 8.
    let mut fabric = StateFabric::genesis(
        bank_config(),
        governor,
        0,
        vec![
            (id(1), acct(1_000_000, 32, 1)),
            (id(2), acct(500_000, 0, 0)),
            (id(3), acct(250_000, 128, 9)),
        ],
    )
    .unwrap();
    for slot in 1..=4u64 {
        fabric.forks_mut().new_bank(slot, slot - 1).unwrap();
        let v = fabric.forks().account_version(slot, &id(1)).unwrap();
        fabric
            .forks_mut()
            .write_account(slot, id(1), Some(acct(1_000_000 - slot, 32, slot as u8)), v)
            .unwrap();
        fabric.freeze_bank(slot).unwrap();
    }
    fabric.forks_mut().new_bank(5, 2).unwrap();
    let v = fabric.forks().account_version(5, &id(2)).unwrap();
    fabric
        .forks_mut()
        .write_account(5, id(2), Some(acct(499_000, 0, 0)), v)
        .unwrap();
    fabric.freeze_bank(5).unwrap();
    fabric
}

#[test]
fn governor_deferral_is_bounded_then_escalates_flagged() {
    // Pressure 8/12 = 666 permille: over trigger (500), under
    // critical (950); budget 1 forces deferral. Without a bound
    // this plateau would starve compaction forever.
    let mut fabric = fabric_with_history(governor(12, 1));
    assert_eq!(fabric.pressure().pressure_permille, 666);
    for expected in 1..=GOVERNOR_MAX_CONSECUTIVE_DEFERRALS {
        let outcome = fabric.govern(Some(3)).unwrap();
        assert!(matches!(
            outcome.decision,
            GovernorDecision::DeferredOverBudget { budget: 1, .. }
        ));
        assert_eq!(outcome.consecutive_deferrals, expected);
        assert!(!outcome.escalated_after_deferrals);
        assert_eq!(fabric.forks().root_slot(), 0);
        assert_eq!(fabric.pressure().index_entries, 8);
    }
    // Next step escalates: compaction runs, explicitly flagged.
    let outcome = fabric.govern(Some(3)).unwrap();
    eprintln!(
        "nr16 governor escalation: deferrals={} over_budget={} escalated={} work={} prune={:?}",
        outcome.consecutive_deferrals,
        outcome.over_budget,
        outcome.escalated_after_deferrals,
        outcome.work_units,
        outcome.prune
    );
    assert_eq!(
        outcome.decision,
        GovernorDecision::Compacted { new_root: 3 }
    );
    assert!(outcome.over_budget);
    assert!(outcome.escalated_after_deferrals);
    assert_eq!(
        outcome.consecutive_deferrals,
        GOVERNOR_MAX_CONSECUTIVE_DEFERRALS
    );
    assert_eq!(fabric.forks().root_slot(), 3);
    assert!(fabric.forks().bank(5).is_none(), "fork pruned");
    assert!(fabric.forks().bank(4).is_some(), "descendant kept");
}

#[test]
fn governor_deferral_streak_resets_on_blocked_or_new_candidate() {
    let mut fabric = fabric_with_history(governor(12, 1));
    for _ in 0..3 {
        fabric.govern(Some(3)).unwrap();
    }
    // No consensus root: blocked, streak reset, still no invention
    // of a root even though pressure is over trigger.
    let outcome = fabric.govern(None).unwrap();
    assert_eq!(outcome.decision, GovernorDecision::BlockedNoConsensusRoot);
    assert_eq!(outcome.consecutive_deferrals, 0);
    let outcome = fabric.govern(Some(3)).unwrap();
    assert_eq!(outcome.consecutive_deferrals, 1, "streak restarted");

    // Switching candidate restarts the streak for the new one.
    fabric.govern(Some(3)).unwrap();
    let outcome = fabric.govern(Some(4)).unwrap();
    assert!(matches!(
        outcome.decision,
        GovernorDecision::DeferredOverBudget { .. }
    ));
    assert_eq!(outcome.consecutive_deferrals, 1);
    assert_eq!(fabric.forks().root_slot(), 0);
}

#[test]
fn governor_never_compacts_without_consensus_even_at_critical() {
    // Entries 8/8 = 1000 permille >= critical, budget 1: with a
    // candidate this compacts immediately (flagged, not
    // escalated); without one it must never compact.
    let mut fabric = fabric_with_history(governor(8, 1));
    assert_eq!(fabric.pressure().pressure_permille, 1_000);
    for _ in 0..20 {
        let outcome = fabric.govern(None).unwrap();
        assert_eq!(outcome.decision, GovernorDecision::BlockedNoConsensusRoot);
        assert_eq!(fabric.forks().root_slot(), 0);
        assert_eq!(fabric.pressure().index_entries, 8);
    }
    // Unusable candidates at critical pressure also prune nothing.
    fabric.forks_mut().new_bank(6, 4).unwrap(); // open
    for candidate in [0u64, 6, 99] {
        let outcome = fabric.govern(Some(candidate)).unwrap();
        assert!(
            matches!(
                outcome.decision,
                GovernorDecision::BlockedCandidateNotAdvancing { .. }
                    | GovernorDecision::BlockedCandidateUnusable { .. }
            ),
            "candidate {candidate}: {:?}",
            outcome.decision
        );
        assert_eq!(fabric.forks().root_slot(), 0);
    }
    // Valid candidate at critical pressure: immediate, flagged
    // over-budget, not an escalation.
    let outcome = fabric.govern(Some(3)).unwrap();
    assert_eq!(
        outcome.decision,
        GovernorDecision::Compacted { new_root: 3 }
    );
    assert!(outcome.over_budget);
    assert!(!outcome.escalated_after_deferrals);
    assert_eq!(outcome.consecutive_deferrals, 0);
}

#[test]
fn governor_idle_below_trigger_prunes_nothing() {
    let mut fabric = fabric_with_history(governor(1_000_000, 1));
    assert!(fabric.pressure().pressure_permille < 500);
    let outcome = fabric.govern(Some(3)).unwrap();
    assert_eq!(outcome.decision, GovernorDecision::Idle);
    assert!(outcome.prune.is_none());
    assert_eq!(outcome.work_units, 0);
    assert_eq!(fabric.forks().root_slot(), 0);
    assert_eq!(fabric.pressure().index_entries, 8);
}
