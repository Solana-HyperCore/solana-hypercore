//! Track 05/20: Stake / Vote / ALT canonical semantics hardening.
//!
//! Real-sample grounding (fixtures, measured 2026-12-17): the three
//! devnet replay samples total 189 transactions (27 + 35 + 127) with
//! **zero** Stake, Vote, or ALT-program instructions, so no covered
//! shape here flips a sampled transaction. `lookup-table-missing`
//! incidence is 7 transactions (6 + 0 + 1), and every uncovered
//! transaction in each sample also invokes an unsupported program
//! (27/27, 27/27, 125/125), so fetching ALT contents alone flips 0.
//! These tests therefore pin exact semantics and error precedence
//! for when such transactions do arrive, plus the gaps closed in
//! this track:
//!
//! - Invalid/overflowing caller rent parameters made stake
//!   initialize, vote withdraw, and ALT create/extend rent checks
//!   vacuous (or stored a `u64::MAX` sentinel reserve).
//! - Canonical `SetLockupChecked` data (timestamp/epoch options
//!   only; custodian is an account) was misreported as malformed,
//!   and trailing custodian-option data as a named outside shape.
//! - ALT close of a zero-lamport table created an empty recipient
//!   account entry; hand-constructed tables over the address cap
//!   or with a start index past their addresses resolved anyway.

use shc_core::alt_program::{
    ALT_PROGRAM_ID, AltAccount, AltContext, AltError, AltStatus, apply_alt_instruction,
    find_table_address, parse_alt_account,
};
use shc_core::native_programs::{STAKE_PROGRAM_ID, VOTE_PROGRAM_ID};
use shc_core::rent_sysvar::CLOCK_SYSVAR_ID;
use shc_core::stake_program::{
    STAKE_ACCOUNT_BYTES, StakeCoveredInstruction, StakeError, apply_stake_covered,
    stake_covered_data_shape, stake_covered_shape,
};
use shc_core::system_program::{
    Account, AccountMap, AccountMeta, RentParams, SYSTEM_PROGRAM_ID, SystemContext,
};
use shc_core::vote_program::{
    VoteCoveredInstruction, VoteError, apply_vote_covered, vote_account_data_v3, vote_covered_shape,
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
fn ctx_with_rent(rent: RentParams) -> SystemContext {
    SystemContext {
        rent,
        ..SystemContext::default()
    }
}
const ZERO_RENT: RentParams = RentParams {
    lamports_per_byte_year: 0,
    exemption_years: 2,
    account_overhead_bytes: 128,
};
const OVERFLOW_RENT: RentParams = RentParams {
    lamports_per_byte_year: u64::MAX,
    exemption_years: 2,
    account_overhead_bytes: 128,
};

// ---------------------------------------------------------------- Stake

fn stake_account(tag: u32, staker: [u8; 32], withdrawer: [u8; 32], lamports: u64) -> Account {
    let mut data = vec![0u8; STAKE_ACCOUNT_BYTES];
    data[0..4].copy_from_slice(&tag.to_le_bytes());
    data[12..44].copy_from_slice(&staker);
    data[44..76].copy_from_slice(&withdrawer);
    Account {
        lamports,
        owner: STAKE_PROGRAM_ID,
        data,
        nonce: 0,
        version: 0,
    }
}

fn initialize_ix() -> StakeCoveredInstruction {
    StakeCoveredInstruction::Initialize {
        staker: key(2),
        withdrawer: key(3),
        lockup_timestamp: 0,
        lockup_epoch: 0,
        lockup_custodian: key(0),
    }
}

#[test]
fn stake_initialize_rejects_invalid_or_overflowing_rent_without_writing() {
    for rent in [ZERO_RENT, OVERFLOW_RENT] {
        // Even a balance at the sentinel maximum must not pass an
        // overflowing rent computation.
        let mut state: AccountMap = [(key(1), stake_account(0, key(0), key(0), u64::MAX))]
            .into_iter()
            .collect();
        let before = state[&key(1)].data.clone();
        let error = apply_stake_covered(
            &mut state,
            &[meta(key(1), false, true)],
            &initialize_ix(),
            &ctx_with_rent(rent),
        )
        .unwrap_err();
        assert_eq!(error, StakeError::InvalidRentParams);
        assert_eq!(state[&key(1)].data, before, "no write on rent failure");
    }
    // Rent is not consulted by staker rotation: invalid rent does
    // not block an instruction whose semantics never read it.
    let mut state: AccountMap = [(key(1), stake_account(1, key(2), key(3), 0))]
        .into_iter()
        .collect();
    apply_stake_covered(
        &mut state,
        &[meta(key(1), false, true), meta(key(3), true, false)],
        &StakeCoveredInstruction::AuthorizeStaker { new_staker: key(9) },
        &ctx_with_rent(ZERO_RENT),
    )
    .expect("withdrawer may rotate staker; rent unused");
    assert_eq!(&state[&key(1)].data[12..44], &key(9));
}

#[test]
fn stake_initialize_exact_rent_boundary_and_tail_preservation() {
    let minimum = rent_min(STAKE_ACCOUNT_BYTES as u64);
    assert_eq!(minimum, 2_282_880, "classic 200-byte reserve");
    let mut account = stake_account(0, key(0), key(0), minimum - 1);
    account.data[124..].fill(0xAB);
    let mut state: AccountMap = [(key(1), account)].into_iter().collect();
    let metas = [meta(key(1), false, true)];
    assert_eq!(
        apply_stake_covered(
            &mut state,
            &metas,
            &initialize_ix(),
            &SystemContext::default()
        ),
        Err(StakeError::InsufficientRent {
            lamports: minimum - 1,
            minimum
        })
    );
    state.get_mut(&key(1)).unwrap().lamports = minimum;
    apply_stake_covered(
        &mut state,
        &metas,
        &initialize_ix(),
        &SystemContext::default(),
    )
    .unwrap();
    let data = &state[&key(1)].data;
    assert_eq!(&data[0..4], &1u32.to_le_bytes());
    assert_eq!(&data[4..12], &minimum.to_le_bytes());
    assert!(
        data[124..].iter().all(|b| *b == 0xAB),
        "capacity tail preserved"
    );
    // Second initialize is an exact already-initialized error.
    assert_eq!(
        apply_stake_covered(
            &mut state,
            &metas,
            &initialize_ix(),
            &SystemContext::default()
        ),
        Err(StakeError::AlreadyInitialized { tag: 1 })
    );
}

#[test]
fn stake_set_lockup_checked_canonical_data_is_outside_not_malformed() {
    // LockupCheckedArgs: Option<i64> + Option<u64>, custodian is
    // the trailing signer account, never instruction data.
    let canonical: Vec<Vec<u8>> = vec![
        [12u32.to_le_bytes().as_slice(), &[0, 0]].concat(),
        [
            12u32.to_le_bytes().as_slice(),
            &[1],
            &7i64.to_le_bytes(),
            &[0],
        ]
        .concat(),
        [12u32.to_le_bytes().as_slice(), &[0, 1], &9u64.to_le_bytes()].concat(),
    ];
    for data in &canonical {
        let error = stake_covered_data_shape(data).unwrap_err();
        assert!(
            error.detail.contains("set-lockup-checked")
                && error.detail.contains("stored lockup is in force"),
            "{error}"
        );
        let metas = [meta(key(1), false, true), meta(key(2), true, false)];
        assert_eq!(stake_covered_shape(data, &metas).unwrap_err(), error);
    }
    // A third custodian option (the SetLockup layout) is trailing
    // data here: malformed, not a named outside shape.
    let trailing = [12u32.to_le_bytes().as_slice(), &[0, 0, 0]].concat();
    let error = stake_covered_data_shape(&trailing).unwrap_err();
    assert!(error.detail.contains("malformed"), "{error}");
    // Bad option tag / truncated option payload are malformed too.
    for data in [
        [12u32.to_le_bytes().as_slice(), &[2, 0]].concat(),
        [12u32.to_le_bytes().as_slice(), &[1, 0, 0]].concat(),
    ] {
        assert!(
            stake_covered_data_shape(&data)
                .unwrap_err()
                .detail
                .contains("malformed")
        );
    }
    // SetLockup (6) keeps its three-option layout and named reason.
    let set_lockup = [6u32.to_le_bytes().as_slice(), &[0, 0, 0]].concat();
    let error = stake_covered_data_shape(&set_lockup).unwrap_err();
    assert!(error.detail.contains("set-lockup"), "{error}");
}

#[test]
fn stake_authorize_family_exact_authority_rules() {
    // Third party cannot rotate the staker; staker and withdrawer can.
    for (signer, ok) in [(key(2), true), (key(3), true), (key(4), false)] {
        let mut state: AccountMap = [(key(1), stake_account(2, key(2), key(3), 0))]
            .into_iter()
            .collect();
        let result = apply_stake_covered(
            &mut state,
            &[meta(key(1), false, true), meta(signer, true, false)],
            &StakeCoveredInstruction::AuthorizeStaker { new_staker: key(9) },
            &SystemContext::default(),
        );
        assert_eq!(result.is_ok(), ok, "signer {signer:?}");
        if !ok {
            assert_eq!(result.unwrap_err(), StakeError::MissingAuthoritySignature);
            assert_eq!(&state[&key(1)].data[12..44], &key(2), "unchanged");
        }
    }
    // Withdrawer rotation and unknown authorize types stay outside.
    let mut data = 1u32.to_le_bytes().to_vec();
    data.extend_from_slice(&key(9));
    data.extend_from_slice(&1u32.to_le_bytes());
    assert!(
        stake_covered_data_shape(&data)
            .unwrap_err()
            .detail
            .contains("withdrawer rotation needs lockup vs clock")
    );
    data.truncate(36);
    data.extend_from_slice(&2u32.to_le_bytes());
    assert!(
        stake_covered_data_shape(&data)
            .unwrap_err()
            .detail
            .contains("malformed")
    );
}

// ----------------------------------------------------------------- Vote

fn vote_state(lamports: u64) -> AccountMap {
    let data = vote_account_data_v3(key(9), key(3), 5);
    [(
        key(7),
        Account {
            lamports,
            owner: VOTE_PROGRAM_ID,
            data,
            nonce: 0,
            version: 0,
        },
    )]
    .into_iter()
    .collect()
}

#[test]
fn vote_withdraw_rejects_invalid_or_overflowing_rent_without_moving() {
    let data_len = vote_account_data_v3(key(9), key(3), 5).len() as u64;
    for rent in [ZERO_RENT, OVERFLOW_RENT] {
        let mut state = vote_state(u64::MAX);
        let metas = [
            meta(key(7), false, true),
            meta(key(8), false, true),
            meta(key(3), true, false),
        ];
        let error = apply_vote_covered(
            &mut state,
            &metas,
            &VoteCoveredInstruction::Withdraw { lamports: 1 },
            &ctx_with_rent(rent),
        )
        .unwrap_err();
        assert_eq!(error, VoteError::InvalidRentParams);
        assert_eq!(state[&key(7)].lamports, u64::MAX);
        assert!(!state.contains_key(&key(8)));
    }
    // Exact reserve boundary: leaving exactly the minimum succeeds,
    // one lamport more fails with the exact reserve error.
    let minimum = rent_min(data_len);
    let metas = [
        meta(key(7), false, true),
        meta(key(8), false, true),
        meta(key(3), true, false),
    ];
    let mut state = vote_state(minimum + 100);
    assert_eq!(
        apply_vote_covered(
            &mut state,
            &metas,
            &VoteCoveredInstruction::Withdraw { lamports: 101 },
            &SystemContext::default(),
        ),
        Err(VoteError::InsufficientRentReserve {
            remaining: minimum - 1,
            minimum
        })
    );
    apply_vote_covered(
        &mut state,
        &metas,
        &VoteCoveredInstruction::Withdraw { lamports: 100 },
        &SystemContext::default(),
    )
    .unwrap();
    assert_eq!(state[&key(7)].lamports, minimum);
    assert_eq!(state[&key(8)].lamports, 100);
    // Zero withdraw to an absent recipient creates no account entry.
    let mut state = vote_state(minimum);
    let metas = [
        meta(key(7), false, true),
        meta(key(8), false, true),
        meta(key(3), true, false),
    ];
    apply_vote_covered(
        &mut state,
        &metas,
        &VoteCoveredInstruction::Withdraw { lamports: 0 },
        &SystemContext::default(),
    )
    .unwrap();
    assert!(!state.contains_key(&key(8)));
}

#[test]
fn vote_commission_error_precedence_and_v4_tag() {
    // Wrong authority beats commission-too-high (canonical order:
    // stored withdrawer check first); correct authority then gets
    // the exact commission error, with no write either way.
    let mut data = 5u32.to_le_bytes().to_vec();
    data.push(101);
    for (signer, expected) in [
        (key(4), VoteError::MissingAuthoritySignature),
        (key(3), VoteError::CommissionTooHigh { commission: 101 }),
    ] {
        let metas = [meta(key(7), false, true), meta(signer, true, false)];
        let covered = vote_covered_shape(&data, &metas).expect("covered shape");
        let mut state = vote_state(10_000_000);
        assert_eq!(
            apply_vote_covered(&mut state, &metas, &covered, &SystemContext::default()),
            Err(expected)
        );
        assert_eq!(state[&key(7)].data[68], 5, "commission unchanged");
    }
    // V4 state (tag 3) execution-fails naming the version, never
    // writes through the V1/V3 prefix offsets.
    let mut state = vote_state(10_000_000);
    state.get_mut(&key(7)).unwrap().data[0..4].copy_from_slice(&3u32.to_le_bytes());
    let metas = [
        meta(key(7), false, true),
        meta(CLOCK_SYSVAR_ID, false, false),
        meta(key(3), true, false),
    ];
    assert_eq!(
        apply_vote_covered(
            &mut state,
            &metas,
            &VoteCoveredInstruction::AuthorizeWithdrawer {
                new_withdrawer: key(4)
            },
            &SystemContext::default(),
        ),
        Err(VoteError::UnsupportedStateVersion { tag: 3 })
    );
}

// ------------------------------------------------------------------ ALT

fn alt_data(discriminant: u32) -> Vec<u8> {
    discriminant.to_le_bytes().to_vec()
}
fn extend_data(addresses: &[[u8; 32]]) -> Vec<u8> {
    let mut data = alt_data(2);
    data.extend_from_slice(&(addresses.len() as u64).to_le_bytes());
    for address in addresses {
        data.extend_from_slice(address);
    }
    data
}
fn table_account(table: &AltAccount, lamports: u64) -> Account {
    Account {
        lamports,
        owner: ALT_PROGRAM_ID,
        data: table.encode(),
        nonce: 0,
        version: 0,
    }
}
fn active_table(authority: [u8; 32], addresses: Vec<[u8; 32]>) -> AltAccount {
    AltAccount {
        deactivation_slot: u64::MAX,
        last_extended_slot: 0,
        last_extended_slot_start_index: 0,
        authority: Some(authority),
        addresses,
    }
}

#[test]
fn alt_create_and_extend_reject_invalid_rent() {
    let authority = key(1);
    let payer = key(2);
    let (table_id, bump) = find_table_address(&authority, 90).unwrap();
    let mut create = alt_data(0);
    create.extend_from_slice(&90u64.to_le_bytes());
    create.push(bump);
    let metas = [
        meta(table_id, false, true),
        meta(authority, false, false),
        meta(payer, true, true),
        meta(SYSTEM_PROGRAM_ID, false, false),
    ];
    for rent in [ZERO_RENT, OVERFLOW_RENT] {
        let mut state: AccountMap = [(payer, Account::system(u64::MAX))].into_iter().collect();
        let error = apply_alt_instruction(
            &mut state,
            &metas,
            &create,
            &AltContext::with_slot_hashes(100, vec![90]),
            rent,
        )
        .unwrap_err();
        assert_eq!(error, AltError::InvalidRentParams);
        assert!(!state.contains_key(&table_id), "no table on rent failure");
        assert_eq!(state[&payer].lamports, u64::MAX, "payer untouched");
    }
    // Extend consults rent the same way, before any mutation.
    let table = active_table(authority, vec![key(5)]);
    let mut state: AccountMap = [
        (key(9), table_account(&table, rent_min(88))),
        (payer, Account::system(u64::MAX)),
    ]
    .into_iter()
    .collect();
    let metas = [
        meta(key(9), false, true),
        meta(authority, true, false),
        meta(payer, true, true),
        meta(SYSTEM_PROGRAM_ID, false, false),
    ];
    let error = apply_alt_instruction(
        &mut state,
        &metas,
        &extend_data(&[key(6)]),
        &AltContext::new(100),
        ZERO_RENT,
    )
    .unwrap_err();
    assert_eq!(error, AltError::InvalidRentParams);
    assert_eq!(
        parse_alt_account(&state[&key(9)].data).unwrap().addresses,
        vec![key(5)]
    );
}

#[test]
fn alt_full_lifecycle_and_resolution_edges() {
    let authority = key(1);
    let payer = key(2);
    let (table_id, bump) = find_table_address(&authority, 90).unwrap();
    let mut state: AccountMap = [(payer, Account::system(100_000_000))]
        .into_iter()
        .collect();
    let mut create = alt_data(0);
    create.extend_from_slice(&90u64.to_le_bytes());
    create.push(bump);
    apply_alt_instruction(
        &mut state,
        &[
            meta(table_id, false, true),
            meta(authority, false, false),
            meta(payer, true, true),
            meta(SYSTEM_PROGRAM_ID, false, false),
        ],
        &create,
        &AltContext::with_slot_hashes(100, vec![90, 99]),
        RentParams::CLASSIC,
    )
    .unwrap();
    // Empty table cannot freeze.
    assert_eq!(
        apply_alt_instruction(
            &mut state,
            &[meta(table_id, false, true), meta(authority, true, false)],
            &alt_data(1),
            &AltContext::new(100),
            RentParams::CLASSIC,
        ),
        Err(AltError::EmptyTableFreeze)
    );
    // Extend in slot 100: new addresses are not usable in slot 100,
    // usable from slot 101. A duplicate of an existing address in a
    // later extension is canonical (only intra-extension duplicates
    // are refused by the strict shape model).
    let extend_metas = [
        meta(table_id, false, true),
        meta(authority, true, false),
        meta(payer, true, true),
        meta(SYSTEM_PROGRAM_ID, false, false),
    ];
    apply_alt_instruction(
        &mut state,
        &extend_metas,
        &extend_data(&[key(5), key(6)]),
        &AltContext::new(100),
        RentParams::CLASSIC,
    )
    .unwrap();
    let table = parse_alt_account(&state[&table_id].data).unwrap();
    assert_eq!(
        table.usable_addresses(&AltContext::new(100)).unwrap(),
        &[] as &[[u8; 32]]
    );
    assert_eq!(
        table.usable_addresses(&AltContext::new(101)).unwrap(),
        &[key(5), key(6)]
    );
    apply_alt_instruction(
        &mut state,
        &extend_metas,
        &extend_data(&[key(5)]),
        &AltContext::new(101),
        RentParams::CLASSIC,
    )
    .unwrap();
    let table = parse_alt_account(&state[&table_id].data).unwrap();
    assert_eq!(table.addresses, vec![key(5), key(6), key(5)]);
    assert_eq!(
        table.usable_addresses(&AltContext::new(101)).unwrap(),
        &[key(5), key(6)],
        "same-slot extension tail hidden"
    );
    // Deactivate at 102: still usable while 102 is current or in
    // SlotHashes, unknown without SlotHashes after 102, deactivated
    // once 102 leaves the set; close only then.
    apply_alt_instruction(
        &mut state,
        &[meta(table_id, false, true), meta(authority, true, false)],
        &alt_data(3),
        &AltContext::new(102),
        RentParams::CLASSIC,
    )
    .unwrap();
    let table = parse_alt_account(&state[&table_id].data).unwrap();
    assert_eq!(table.status(&AltContext::new(102)), AltStatus::Deactivating);
    assert_eq!(
        table.usable_addresses(&AltContext::new(102)).unwrap().len(),
        3
    );
    assert_eq!(
        table.status(&AltContext::new(200)),
        AltStatus::UnknownDeactivation
    );
    assert!(matches!(
        table.usable_addresses(&AltContext::new(200)),
        Err(AltError::SlotHashesUnknown { .. })
    ));
    let cooled = AltContext::with_slot_hashes(200, vec![199]);
    assert_eq!(table.status(&cooled), AltStatus::Deactivated);
    // Freeze/extend after deactivation fail exactly; close succeeds
    // and drains every lamport to the recipient.
    assert_eq!(
        apply_alt_instruction(
            &mut state,
            &[meta(table_id, false, true), meta(authority, true, false)],
            &alt_data(1),
            &cooled,
            RentParams::CLASSIC,
        ),
        Err(AltError::AlreadyDeactivated {
            deactivation_slot: 102
        })
    );
    let table_lamports = state[&table_id].lamports;
    apply_alt_instruction(
        &mut state,
        &[
            meta(table_id, false, true),
            meta(authority, true, false),
            meta(key(8), false, true),
        ],
        &alt_data(4),
        &cooled,
        RentParams::CLASSIC,
    )
    .unwrap();
    assert_eq!(state[&key(8)].lamports, table_lamports);
    assert_eq!(state[&table_id].lamports, 0);
    assert!(state[&table_id].data.is_empty());
}

#[test]
fn alt_close_zero_lamports_creates_no_recipient_and_overflow_is_exact() {
    let authority = key(1);
    let mut table = active_table(authority, vec![key(5)]);
    table.deactivation_slot = 10;
    let cooled = AltContext::with_slot_hashes(200, vec![199]);
    let metas = [
        meta(key(9), false, true),
        meta(authority, true, false),
        meta(key(8), false, true),
    ];
    let mut state: AccountMap = [(key(9), table_account(&table, 0))].into_iter().collect();
    apply_alt_instruction(
        &mut state,
        &metas,
        &alt_data(4),
        &cooled,
        RentParams::CLASSIC,
    )
    .unwrap();
    assert!(!state.contains_key(&key(8)), "no empty recipient entry");
    // Recipient overflow: exact error, table untouched.
    let mut state: AccountMap = [
        (key(9), table_account(&table, 10)),
        (key(8), Account::system(u64::MAX)),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        apply_alt_instruction(
            &mut state,
            &metas,
            &alt_data(4),
            &cooled,
            RentParams::CLASSIC
        ),
        Err(AltError::Overflow)
    );
    assert_eq!(state[&key(9)].lamports, 10);
    assert!(!state[&key(9)].data.is_empty());
}

#[test]
fn alt_hand_constructed_invalid_tables_do_not_resolve() {
    let mut over_cap = active_table(key(1), vec![key(5); 257]);
    assert!(matches!(
        over_cap.usable_addresses(&AltContext::new(100)),
        Err(AltError::MalformedAccount(_))
    ));
    over_cap.addresses.truncate(256);
    over_cap.last_extended_slot = 100;
    over_cap.last_extended_slot_start_index = 255;
    assert_eq!(
        over_cap
            .usable_addresses(&AltContext::new(100))
            .unwrap()
            .len(),
        255,
        "start index boundary resolves exactly the pre-extension prefix"
    );
    assert_eq!(
        over_cap
            .usable_addresses(&AltContext::new(101))
            .unwrap()
            .len(),
        256
    );
    let mut bad_index = active_table(key(1), vec![key(5)]);
    bad_index.last_extended_slot_start_index = 2;
    assert!(bad_index.validate().is_err());
    assert!(bad_index.usable_addresses(&AltContext::new(100)).is_err());
}
