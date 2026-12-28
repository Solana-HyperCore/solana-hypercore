//! Stake/ALT native coverage hardening.
//!
//! In simple words, the holes closed here:
//! - A lookup table deactivated in a *future* slot (slot-regressed
//!   context) used to read as fully deactivated and closable,
//!   because a future slot is absent from SlotHashes.
//! - Extending/deactivating a table at a slot before its last
//!   extension rewound `last_extended_slot`, making addresses
//!   usable before they were extended.
//! - ALT create accepted a recent slot at/after the current slot
//!   if a caller-supplied SlotHashes set listed it, and reported
//!   idempotent success over closed/frozen/malformed ALT-owned
//!   accounts, leaving no usable table behind.
//! - A presented ALT payer was not validated when no lamports
//!   were due (pre-funded create / rent-exempt extend).
//! - Direct `apply_stake_covered` callers could smuggle pinned
//!   sysvars with signer/writable flags, or one account with
//!   inconsistent flags, past the shape check's defence in depth.
//! - Stake workflow split/merge silently changed cluster config,
//!   and the withdrawer could rotate itself during an epoch
//!   lockup with no custodian. Delegation preflight ignored a
//!   root-without-vote and a vote after the snapshot slot.

use shc_core::alt_program::{
    ALT_PROGRAM_ID, AltAccount, AltContext, AltError, AltStatus, apply_alt_instruction,
    find_table_address, parse_alt_account,
};
use shc_core::native_programs::STAKE_PROGRAM_ID;
use shc_core::rent_sysvar::{CLOCK_SYSVAR_ID, RENT_SYSVAR_ID};
use shc_core::stake_program::{
    STAKE_ACCOUNT_BYTES, StakeCoveredInstruction, StakeError as NativeStakeError,
    apply_stake_covered,
};
use shc_core::stake_workflow::{
    Authorized, ClusterStakeHistory, DelegationPreflightFinding, DelegationPreflightPolicy,
    DelegationTargetSnapshot, Lockup, StakeAccount, StakeConfig, StakeError, StakeHistory,
    validate_delegation_preflight,
};
use shc_core::system_program::{
    Account, AccountMap, AccountMeta, RentParams, SYSTEM_PROGRAM_ID, SystemContext,
};

fn key(n: u8) -> [u8; 32] {
    [n; 32]
}

fn meta(id: [u8; 32], signer: bool, writable: bool) -> AccountMeta {
    AccountMeta {
        id,
        is_signer: signer,
        is_writable: writable,
    }
}

fn rent_min(len: u64) -> u64 {
    RentParams::CLASSIC.minimum_balance(len).unwrap()
}

fn create_data(recent_slot: u64, bump: u8) -> Vec<u8> {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&recent_slot.to_le_bytes());
    data.push(bump);
    data
}

fn extend_data(addresses: &[[u8; 32]]) -> Vec<u8> {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&(addresses.len() as u64).to_le_bytes());
    for address in addresses {
        data.extend_from_slice(address);
    }
    data
}

fn table(
    deactivation_slot: u64,
    last_extended_slot: u64,
    start_index: u8,
    authority: Option<[u8; 32]>,
    addresses: Vec<[u8; 32]>,
) -> AltAccount {
    AltAccount {
        deactivation_slot,
        last_extended_slot,
        last_extended_slot_start_index: start_index,
        authority,
        addresses,
    }
}

fn alt_account(table: &AltAccount, lamports: u64) -> Account {
    Account {
        lamports,
        owner: ALT_PROGRAM_ID,
        data: table.encode(),
        nonce: 0,
        version: 0,
    }
}

#[test]
fn alt_future_deactivation_is_cooling_down_not_closable() {
    let authority = key(1);
    let table_id = key(2);
    let t = table(100, 10, 0, Some(authority), vec![key(3)]);
    // Slot-regressed context: deactivation slot 100 is in the
    // future and therefore absent from SlotHashes.
    let ctx = AltContext::with_slot_hashes(50, vec![49, 48]);
    assert_eq!(t.status(&ctx), AltStatus::Deactivating);
    assert_eq!(t.usable_addresses(&ctx).unwrap(), &[key(3)][..]);
    // Even a (bogus) set listing the future slot changes nothing.
    let ctx = AltContext::with_slot_hashes(50, vec![100, 49]);
    assert_eq!(t.status(&ctx), AltStatus::Deactivating);

    let mut accounts: AccountMap = [(table_id, alt_account(&t, rent_min(88)))]
        .into_iter()
        .collect();
    let before = accounts.clone();
    let close_metas = [
        meta(table_id, false, true),
        meta(authority, true, false),
        meta(key(4), false, true),
    ];
    assert_eq!(
        apply_alt_instruction(
            &mut accounts,
            &close_metas,
            &4u32.to_le_bytes(),
            &ctx,
            RentParams::CLASSIC,
        ),
        Err(AltError::NotFullyDeactivated {
            deactivation_slot: 100
        })
    );
    assert_eq!(accounts, before, "failed close must not move lamports");
}

#[test]
fn alt_extend_and_deactivate_refuse_slot_regression() {
    let authority = key(1);
    let table_id = key(2);
    // Extended at slot 1_000: only index 0 was visible then.
    let t = table(u64::MAX, 1_000, 1, Some(authority), vec![key(3), key(4)]);
    let mut accounts: AccountMap = [
        (table_id, alt_account(&t, rent_min(10_000))),
        (authority, Account::system(10_000_000)),
    ]
    .into_iter()
    .collect();
    let before = accounts.clone();
    let ctx = AltContext::with_slot_hashes(999, vec![998]);
    let extend_metas = [
        meta(table_id, false, true),
        meta(authority, true, true),
        meta(authority, true, true),
        meta(SYSTEM_PROGRAM_ID, false, false),
    ];
    assert_eq!(
        apply_alt_instruction(
            &mut accounts,
            &extend_metas,
            &extend_data(&[key(5)]),
            &ctx,
            RentParams::CLASSIC,
        ),
        Err(AltError::SlotRegression {
            current_slot: 999,
            last_extended_slot: 1_000,
        })
    );
    assert_eq!(accounts, before);
    // Visibility at 999 is unchanged: the slot-1_000 address is
    // not usable before it was extended.
    let stored = parse_alt_account(&accounts[&table_id].data).unwrap();
    assert_eq!(stored.usable_addresses(&ctx).unwrap(), &[key(3)][..]);

    let unit_metas = [meta(table_id, false, true), meta(authority, true, false)];
    assert_eq!(
        apply_alt_instruction(
            &mut accounts,
            &unit_metas,
            &3u32.to_le_bytes(),
            &ctx,
            RentParams::CLASSIC,
        ),
        Err(AltError::SlotRegression {
            current_slot: 999,
            last_extended_slot: 1_000,
        })
    );
    assert_eq!(accounts, before);
    // Same-slot extend still works and keeps the start index.
    let ctx = AltContext::with_slot_hashes(1_000, vec![999]);
    apply_alt_instruction(
        &mut accounts,
        &extend_metas,
        &extend_data(&[key(5)]),
        &ctx,
        RentParams::CLASSIC,
    )
    .unwrap();
    let stored = parse_alt_account(&accounts[&table_id].data).unwrap();
    assert_eq!(stored.addresses.len(), 3);
    assert_eq!(stored.last_extended_slot_start_index, 1);
}

#[test]
fn alt_create_rejects_current_or_future_recent_slot() {
    let authority = key(1);
    for recent_slot in [1_000u64, 1_001] {
        let (table_id, bump) = find_table_address(&authority, recent_slot).unwrap();
        let mut accounts: AccountMap = [(authority, Account::system(10_000_000))]
            .into_iter()
            .collect();
        // Caller-supplied set wrongly lists the slot; SlotHashes
        // can only hold past slots.
        let ctx = AltContext::with_slot_hashes(1_000, vec![recent_slot, 999]);
        let metas = [
            meta(table_id, false, true),
            meta(authority, true, true),
            meta(authority, true, true),
            meta(SYSTEM_PROGRAM_ID, false, false),
        ];
        assert_eq!(
            apply_alt_instruction(
                &mut accounts,
                &metas,
                &create_data(recent_slot, bump),
                &ctx,
                RentParams::CLASSIC,
            ),
            Err(AltError::RecentSlotNotInSlotHashes { recent_slot })
        );
        assert!(!accounts.contains_key(&table_id));
        assert_eq!(accounts[&authority].lamports, 10_000_000);
    }
}

#[test]
fn alt_create_idempotent_only_for_wellformed_matching_table() {
    let authority = key(1);
    let (table_id, bump) = find_table_address(&authority, 999).unwrap();
    let ctx = AltContext::with_slot_hashes(1_000, vec![999]);
    let metas = [
        meta(table_id, false, true),
        meta(authority, true, true),
        meta(authority, true, true),
        meta(SYSTEM_PROGRAM_ID, false, false),
    ];

    // Closed (empty), malformed, frozen, and wrong-authority
    // ALT-owned accounts are not idempotent successes.
    let cases: Vec<Account> = vec![
        Account {
            lamports: 0,
            owner: ALT_PROGRAM_ID,
            data: Vec::new(),
            nonce: 0,
            version: 0,
        },
        Account {
            lamports: rent_min(56),
            owner: ALT_PROGRAM_ID,
            data: vec![1, 2, 3],
            nonce: 0,
            version: 0,
        },
        alt_account(&table(u64::MAX, 0, 0, None, vec![key(3)]), rent_min(88)),
        alt_account(
            &table(u64::MAX, 0, 0, Some(key(9)), Vec::new()),
            rent_min(56),
        ),
    ];
    for existing in cases {
        let mut accounts: AccountMap = [
            (table_id, existing),
            (authority, Account::system(10_000_000)),
        ]
        .into_iter()
        .collect();
        let before = accounts.clone();
        assert_eq!(
            apply_alt_instruction(
                &mut accounts,
                &metas,
                &create_data(999, bump),
                &ctx,
                RentParams::CLASSIC,
            ),
            Err(AltError::AccountAlreadyInitialized)
        );
        assert_eq!(accounts, before);
    }

    // A well-formed table with the presented authority still
    // succeeds idempotently and charges nothing.
    let mut accounts: AccountMap = [(authority, Account::system(10_000_000))]
        .into_iter()
        .collect();
    apply_alt_instruction(
        &mut accounts,
        &metas,
        &create_data(999, bump),
        &ctx,
        RentParams::CLASSIC,
    )
    .unwrap();
    let payer_after_create = accounts[&authority].lamports;
    apply_alt_instruction(
        &mut accounts,
        &metas,
        &create_data(999, bump),
        &ctx,
        RentParams::CLASSIC,
    )
    .unwrap();
    assert_eq!(accounts[&authority].lamports, payer_after_create);
}

#[test]
fn alt_presented_payer_validated_even_when_nothing_due() {
    let authority = key(1);
    let bad_payer = key(7);
    let non_system = Account {
        lamports: 10_000_000,
        owner: key(8),
        data: vec![0; 10],
        nonce: 0,
        version: 0,
    };

    // Pre-funded create: required top-up is zero, but the
    // presented payer is not a system-transfer source.
    let (table_id, bump) = find_table_address(&authority, 999).unwrap();
    let mut accounts: AccountMap = [
        (table_id, Account::system(rent_min(56))),
        (bad_payer, non_system.clone()),
    ]
    .into_iter()
    .collect();
    let before = accounts.clone();
    let ctx = AltContext::with_slot_hashes(1_000, vec![999]);
    let metas = [
        meta(table_id, false, true),
        meta(authority, false, false),
        meta(bad_payer, true, true),
        meta(SYSTEM_PROGRAM_ID, false, false),
    ];
    assert_eq!(
        apply_alt_instruction(
            &mut accounts,
            &metas,
            &create_data(999, bump),
            &ctx,
            RentParams::CLASSIC,
        ),
        Err(AltError::PayerNotSystemOwned)
    );
    assert_eq!(accounts, before);

    // Rent-exempt extend with a presented non-system payer.
    let t = table(u64::MAX, 10, 0, Some(authority), vec![key(3)]);
    let mut accounts: AccountMap = [
        (table_id, alt_account(&t, rent_min(10_000))),
        (bad_payer, non_system),
    ]
    .into_iter()
    .collect();
    let before = accounts.clone();
    let metas = [
        meta(table_id, false, true),
        meta(authority, true, false),
        meta(bad_payer, true, true),
        meta(SYSTEM_PROGRAM_ID, false, false),
    ];
    assert_eq!(
        apply_alt_instruction(
            &mut accounts,
            &metas,
            &extend_data(&[key(4)]),
            &AltContext::with_slot_hashes(1_000, vec![999]),
            RentParams::CLASSIC,
        ),
        Err(AltError::PayerNotSystemOwned)
    );
    assert_eq!(accounts, before);
}

// ---- Stake program direct-caller shape defence ----

fn stake_account(tag: u32, staker: [u8; 32], withdrawer: [u8; 32]) -> Account {
    let mut data = vec![0u8; STAKE_ACCOUNT_BYTES];
    data[0..4].copy_from_slice(&tag.to_le_bytes());
    data[12..44].copy_from_slice(&staker);
    data[44..76].copy_from_slice(&withdrawer);
    Account {
        lamports: rent_min(STAKE_ACCOUNT_BYTES as u64),
        owner: STAKE_PROGRAM_ID,
        data,
        nonce: 0,
        version: 0,
    }
}

#[test]
fn stake_apply_rejects_smuggled_sysvar_flags_and_inconsistent_flags() {
    let stake_id = key(1);
    let staker = key(2);
    let withdrawer = key(3);
    let ctx = SystemContext::default();

    // Clock sysvar id with writable+signer flags smuggled in.
    let mut state: AccountMap = [(stake_id, stake_account(1, staker, withdrawer))]
        .into_iter()
        .collect();
    let before = state.clone();
    let metas = [
        meta(stake_id, false, true),
        meta(CLOCK_SYSVAR_ID, true, true),
        meta(staker, true, false),
    ];
    assert_eq!(
        apply_stake_covered(
            &mut state,
            &metas,
            &StakeCoveredInstruction::AuthorizeStaker { new_staker: key(9) },
            &ctx,
        ),
        Err(NativeStakeError::ShapeMismatch)
    );
    assert_eq!(state, before);
    // Exact pinned clock meta succeeds (positive control).
    let metas = [
        meta(stake_id, false, true),
        meta(CLOCK_SYSVAR_ID, false, false),
        meta(staker, true, false),
    ];
    apply_stake_covered(
        &mut state,
        &metas,
        &StakeCoveredInstruction::AuthorizeStaker { new_staker: key(9) },
        &ctx,
    )
    .unwrap();
    assert_eq!(&state[&stake_id].data[12..44], &key(9)[..]);

    // Rent sysvar id writable on Initialize.
    let mut state: AccountMap = [(stake_id, stake_account(0, key(0), key(0)))]
        .into_iter()
        .collect();
    let before = state.clone();
    let metas = [
        meta(stake_id, false, true),
        meta(RENT_SYSVAR_ID, false, true),
    ];
    assert_eq!(
        apply_stake_covered(
            &mut state,
            &metas,
            &StakeCoveredInstruction::Initialize {
                staker,
                withdrawer,
                lockup_timestamp: 0,
                lockup_epoch: 0,
                lockup_custodian: key(0),
            },
            &ctx,
        ),
        Err(NativeStakeError::ShapeMismatch)
    );
    assert_eq!(state, before);

    // Same pubkey as authority (read-only signer) and as new
    // authority (writable signer): inconsistent flags.
    let mut state: AccountMap = [(stake_id, stake_account(1, staker, withdrawer))]
        .into_iter()
        .collect();
    let before = state.clone();
    let metas = [
        meta(stake_id, false, true),
        meta(staker, true, false),
        meta(staker, true, true),
    ];
    assert_eq!(
        apply_stake_covered(
            &mut state,
            &metas,
            &StakeCoveredInstruction::AuthorizeCheckedStaker,
            &ctx,
        ),
        Err(NativeStakeError::ShapeMismatch)
    );
    assert_eq!(state, before);
}

// ---- Stake workflow ----

const SOL: u64 = 1_000_000_000;
const RESERVE: u64 = 2_282_880;

fn config() -> StakeConfig {
    StakeConfig {
        min_delegation_lamports: SOL,
        warmup_cooldown_rate_bps: 2_500,
    }
}

fn history() -> StakeHistory {
    (0..=40)
        .map(|epoch| {
            (
                epoch,
                ClusterStakeHistory {
                    effective_lamports: 400_000_000_000_000_000,
                    activating_lamports: 4 * SOL,
                    deactivating_lamports: 4 * SOL,
                },
            )
        })
        .collect()
}

fn initialized(id: u8, lockup: Lockup) -> StakeAccount {
    let mut account = StakeAccount::new(key(id), config()).unwrap();
    account
        .initialize(
            10,
            Authorized {
                staker: key(2),
                withdrawer: key(3),
            },
            lockup,
            RESERVE,
            RESERVE + 4 * SOL,
        )
        .unwrap();
    account
}

#[test]
fn stake_workflow_split_and_merge_refuse_config_mismatch() {
    let history = history();
    let other_config = StakeConfig {
        min_delegation_lamports: 2 * SOL,
        warmup_cooldown_rate_bps: 1_000,
    };

    let mut source = initialized(1, Lockup::NONE);
    let mut dest = StakeAccount::new(key(21), other_config).unwrap();
    assert!(matches!(
        source.split(10, 0, &key(2), RESERVE + SOL, &mut dest, RESERVE, &history),
        Err(StakeError::IncompatibleMerge(_))
    ));
    assert_eq!(source.balance_lamports(), RESERVE + 4 * SOL);
    assert_eq!(dest.balance_lamports(), 0);

    let mut a = initialized(1, Lockup::NONE);
    let mut b = StakeAccount::new(key(22), other_config).unwrap();
    b.initialize(
        10,
        Authorized {
            staker: key(2),
            withdrawer: key(3),
        },
        Lockup::NONE,
        RESERVE,
        RESERVE + SOL,
    )
    .unwrap();
    assert!(matches!(
        a.merge(10, 0, &key(2), &mut b, &history),
        Err(StakeError::IncompatibleMerge(_))
    ));
    assert_eq!(a.balance_lamports(), RESERVE + 4 * SOL);
    assert_eq!(b.balance_lamports(), RESERVE + SOL);
}

#[test]
fn stake_workflow_withdrawer_rotation_fails_closed_under_epoch_lockup() {
    use shc_core::stake_workflow::AuthorityRole;
    let lockup = Lockup {
        unix_timestamp: 0,
        epoch: 20,
        custodian: Some(key(5)),
    };
    let mut account = initialized(1, lockup);
    // Staker rotation is not lockup-gated.
    account
        .authorize(10, &key(2), AuthorityRole::Staker, key(12))
        .unwrap();
    // Withdrawer cannot rotate itself out from under the lockup
    // (no custodian signer exists in this API).
    assert_eq!(
        account.authorize(10, &key(3), AuthorityRole::Withdrawer, key(13)),
        Err(StakeError::LockupInForce {
            lockup_epoch: 20,
            lockup_unix_timestamp: 0,
        })
    );
    assert_eq!(account.authorized().unwrap().withdrawer, key(3));
    // Once the epoch bound passes, rotation works again.
    account
        .authorize(20, &key(3), AuthorityRole::Withdrawer, key(13))
        .unwrap();
    assert_eq!(account.authorized().unwrap().withdrawer, key(13));
}

#[test]
fn stake_workflow_credit_rewards_checks_epoch_and_phase_first() {
    let history = history();
    let mut account = initialized(1, Lockup::NONE);
    account.delegate(10, &key(2), key(9), &history).unwrap();
    // Epoch regression is reported even for a wrong signer.
    assert!(matches!(
        account.credit_rewards(9, &key(99), SOL / 10),
        Err(StakeError::EpochRegression { .. })
    ));
    let mut fresh = StakeAccount::new(key(30), config()).unwrap();
    assert!(matches!(
        fresh.credit_rewards(10, &key(3), SOL / 10),
        Err(StakeError::WrongPhase { .. })
    ));
}

#[test]
fn stake_preflight_flags_inconsistent_vote_snapshot() {
    let history = history();
    let account = initialized(1, Lockup::NONE);
    let target = DelegationTargetSnapshot {
        vote_account: key(9),
        node_identity: key(10),
        authorized_voter: key(11),
        authorized_withdrawer: key(12),
        commission_percent: 5,
        activated_stake_lamports: 100 * SOL,
        last_vote_slot: None,
        root_slot: Some(900),
        observed_epoch: 10,
        observed_slot: 1_000,
    };
    let report = validate_delegation_preflight(
        &account,
        &target,
        10,
        1_000,
        &DelegationPreflightPolicy::permissive(),
        &history,
    )
    .unwrap();
    assert!(!report.passed());
    assert!(
        report
            .findings
            .contains(&DelegationPreflightFinding::RootWithoutLastVote { root_slot: 900 })
    );

    // A vote after the snapshot was observed cannot be in it.
    let target = DelegationTargetSnapshot {
        last_vote_slot: Some(1_001),
        root_slot: Some(900),
        ..target
    };
    let report = validate_delegation_preflight(
        &account,
        &target,
        10,
        2_000,
        &DelegationPreflightPolicy::permissive(),
        &history,
    )
    .unwrap();
    assert!(!report.passed());
    assert!(
        report
            .findings
            .contains(&DelegationPreflightFinding::LastVoteAfterObservedSlot {
                last_vote_slot: 1_001,
                observed_slot: 1_000,
            })
    );
}
