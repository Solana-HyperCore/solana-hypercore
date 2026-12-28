#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! ALT coverage: real table-account parsing, exact slot usability,
//! all five ALT instructions through `alt_program` and the public
//! pipeline, and v0 resolution from ALT-owned state accounts.
//!
//! Before: ALT instructions were unsupported in the pipeline and
//! v0 resolution used only operator-installed contents. After:
//! create/freeze/extend/deactivate/close execute with exact
//! checks, and state tables resolve with same-slot extension
//! truncation and deactivation-cooldown rules. Saved real-block
//! samples contain zero ALT-program transactions, so their
//! covered counts are unchanged (see oracle `cov_alt.rs`).

use shc_core::alt_program::{
    ALT_META_SIZE, ALT_PROGRAM_ID, AltAccount, AltContext, AltError, AltStatus,
    apply_alt_instruction, find_table_address, parse_alt_account, usable_contents_from_account,
};
use shc_core::auth::sign_message;
use shc_core::compute_budget::{COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit};
use shc_core::pipeline::{Pipeline, PipelineStatus};
use shc_core::state::{AccountState, State};
use shc_core::system_program::{Account, AccountMap, AccountMeta, RentParams, SYSTEM_PROGRAM_ID};
use shc_core::types::AccountId;
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    encode_v0_message, system_transfer_data,
};

fn keypair(seed: u8) -> ([u8; 32], AccountId) {
    let secret = [seed; 32];
    (secret, sign_message(&secret, b"").1)
}

fn rent_min(data_len: u64) -> u64 {
    RentParams::CLASSIC.minimum_balance(data_len).unwrap()
}

fn table_account(authority: Option<AccountId>, addresses: Vec<AccountId>) -> AltAccount {
    AltAccount {
        deactivation_slot: u64::MAX,
        last_extended_slot: 10,
        last_extended_slot_start_index: 0,
        authority,
        addresses,
    }
}

fn alt_state_account(table: &AltAccount) -> AccountState {
    AccountState {
        lamports: rent_min(table.encode().len() as u64),
        owner: ALT_PROGRAM_ID,
        data: table.encode(),
        nonce: 0,
        version: 0,
    }
}

#[test]
fn parse_encode_roundtrip_and_malformed_exact() {
    let authority = keypair(1).1;
    let table = table_account(Some(authority), vec![keypair(2).1, keypair(3).1]);
    let bytes = table.encode();
    assert_eq!(bytes.len(), ALT_META_SIZE + 64);
    assert_eq!(parse_alt_account(&bytes).unwrap(), table);

    let frozen = table_account(None, vec![keypair(2).1]);
    assert_eq!(parse_alt_account(&frozen.encode()).unwrap(), frozen);

    // Truncated, trailing partial address, bad discriminant,
    // non-zero padding, bad authority tag, start index past end.
    assert!(matches!(
        parse_alt_account(&bytes[..55]),
        Err(AltError::MalformedAccount(_))
    ));
    let mut bad = bytes.clone();
    bad.push(0);
    assert!(matches!(
        parse_alt_account(&bad),
        Err(AltError::MalformedAccount(_))
    ));
    let mut bad = bytes.clone();
    bad[0] = 0;
    assert!(parse_alt_account(&bad).is_err());
    let mut bad = bytes.clone();
    bad[54] = 1;
    assert!(parse_alt_account(&bad).is_err());
    let mut bad = bytes.clone();
    bad[21] = 2;
    assert!(parse_alt_account(&bad).is_err());
    let mut bad = bytes;
    bad[20] = 3;
    assert!(parse_alt_account(&bad).is_err());
}

#[test]
fn usable_addresses_slot_rules_exact() {
    let a = keypair(2).1;
    let b = keypair(3).1;
    let mut table = table_account(Some(keypair(1).1), vec![a, b]);
    table.last_extended_slot = 100;
    table.last_extended_slot_start_index = 1;

    // Extended in slot 100: only index 0 usable in 100, all in 101.
    let ctx = AltContext::with_slot_hashes(100, vec![99, 98]);
    assert_eq!(table.usable_addresses(&ctx).unwrap(), &[a]);
    let ctx = AltContext::with_slot_hashes(101, vec![100, 99]);
    assert_eq!(table.usable_addresses(&ctx).unwrap(), &[a, b]);

    // Deactivating: usable while deactivation slot is current or
    // in slot hashes; deactivated once it leaves; unknown without
    // the slot-hashes set.
    table.deactivation_slot = 100;
    let ctx = AltContext::with_slot_hashes(100, vec![99]);
    assert_eq!(table.status(&ctx), AltStatus::Deactivating);
    assert!(table.usable_addresses(&ctx).is_ok());
    let ctx = AltContext::with_slot_hashes(150, vec![149, 100]);
    assert_eq!(table.status(&ctx), AltStatus::Deactivating);
    let ctx = AltContext::with_slot_hashes(700, vec![699, 698]);
    assert_eq!(table.status(&ctx), AltStatus::Deactivated);
    assert!(matches!(
        table.usable_addresses(&ctx),
        Err(AltError::TableDeactivated { .. })
    ));
    let ctx = AltContext::new(150);
    assert_eq!(table.status(&ctx), AltStatus::UnknownDeactivation);
    assert!(matches!(
        table.usable_addresses(&ctx),
        Err(AltError::SlotHashesUnknown { .. })
    ));

    // Non-ALT owner is not a table; ALT-owned malformed errors.
    assert_eq!(
        usable_contents_from_account(&SYSTEM_PROGRAM_ID, &[0; 56], &ctx).unwrap(),
        None
    );
    assert!(usable_contents_from_account(&ALT_PROGRAM_ID, &[0; 56], &ctx).is_err());
}

fn metas(entries: &[(AccountId, bool, bool)]) -> Vec<AccountMeta> {
    entries
        .iter()
        .map(|(id, signer, writable)| AccountMeta {
            id: *id,
            is_signer: *signer,
            is_writable: *writable,
        })
        .collect()
}

fn create_data(recent_slot: u64, bump: u8) -> Vec<u8> {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&recent_slot.to_le_bytes());
    data.push(bump);
    data
}

fn extend_data(addresses: &[AccountId]) -> Vec<u8> {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&(addresses.len() as u64).to_le_bytes());
    for address in addresses {
        data.extend_from_slice(address);
    }
    data
}

#[test]
fn apply_lifecycle_exact_balances_and_checks() {
    let payer = keypair(1).1;
    let dest = keypair(2).1;
    let (table_id, bump) = find_table_address(&payer, 999).unwrap();
    let mut accounts: AccountMap = [(payer, Account::system(10_000_000))].into_iter().collect();
    let ctx = AltContext::with_slot_hashes(1_000, vec![999, 998]);
    let rent = RentParams::CLASSIC;
    let create_metas = metas(&[
        (table_id, false, true),
        (payer, true, true),
        (payer, true, true),
        (SYSTEM_PROGRAM_ID, false, false),
    ]);

    // Recent slot not in slot hashes: exact refusal, no mutation.
    let err = apply_alt_instruction(
        &mut accounts,
        &create_metas,
        &create_data(500, bump),
        &ctx,
        rent,
    )
    .unwrap_err();
    assert_eq!(
        err,
        AltError::RecentSlotNotInSlotHashes { recent_slot: 500 }
    );
    assert!(!accounts.contains_key(&table_id));

    apply_alt_instruction(
        &mut accounts,
        &create_metas,
        &create_data(999, bump),
        &ctx,
        rent,
    )
    .unwrap();
    assert_eq!(accounts[&table_id].lamports, rent_min(56));
    assert_eq!(accounts[&payer].lamports, 10_000_000 - rent_min(56));
    let created = parse_alt_account(&accounts[&table_id].data).unwrap();
    assert_eq!(created.authority, Some(payer));
    assert_eq!(created.last_extended_slot, 0);
    assert!(created.addresses.is_empty());

    // Idempotent create over the ALT-owned account.
    apply_alt_instruction(
        &mut accounts,
        &create_metas,
        &create_data(999, bump),
        &ctx,
        rent,
    )
    .unwrap();
    assert_eq!(accounts[&payer].lamports, 10_000_000 - rent_min(56));

    // Freeze empty fails; extend funds rent exactly; second
    // extension in the same slot keeps the start index.
    let unit_metas = metas(&[(table_id, false, true), (payer, true, false)]);
    assert_eq!(
        apply_alt_instruction(&mut accounts, &unit_metas, &1u32.to_le_bytes(), &ctx, rent)
            .unwrap_err(),
        AltError::EmptyTableFreeze
    );
    // Extend without payer: rent top-up required, exact refusal.
    assert!(matches!(
        apply_alt_instruction(
            &mut accounts,
            &unit_metas,
            &extend_data(&[dest]),
            &ctx,
            rent
        ),
        Err(AltError::MissingPayer { .. })
    ));
    apply_alt_instruction(
        &mut accounts,
        &create_metas,
        &extend_data(&[dest]),
        &ctx,
        rent,
    )
    .unwrap();
    assert_eq!(accounts[&table_id].lamports, rent_min(88));
    let extended = parse_alt_account(&accounts[&table_id].data).unwrap();
    assert_eq!(extended.last_extended_slot, 1_000);
    assert_eq!(extended.last_extended_slot_start_index, 0);
    apply_alt_instruction(
        &mut accounts,
        &create_metas,
        &extend_data(&[keypair(3).1]),
        &ctx,
        rent,
    )
    .unwrap();
    let extended = parse_alt_account(&accounts[&table_id].data).unwrap();
    assert_eq!(extended.addresses.len(), 2);
    assert_eq!(extended.last_extended_slot_start_index, 0);

    // Wrong authority, then deactivate; extend/freeze now fail;
    // close in cooldown fails; close after cooldown pays exactly.
    let wrong = metas(&[(table_id, false, true), (keypair(9).1, true, false)]);
    assert_eq!(
        apply_alt_instruction(&mut accounts, &wrong, &3u32.to_le_bytes(), &ctx, rent).unwrap_err(),
        AltError::IncorrectAuthority
    );
    apply_alt_instruction(&mut accounts, &unit_metas, &3u32.to_le_bytes(), &ctx, rent).unwrap();
    assert!(matches!(
        apply_alt_instruction(
            &mut accounts,
            &create_metas,
            &extend_data(&[keypair(4).1]),
            &ctx,
            rent
        ),
        Err(AltError::AlreadyDeactivated { .. })
    ));
    let close_metas = metas(&[
        (table_id, false, true),
        (payer, true, false),
        (dest, false, true),
    ]);
    assert!(matches!(
        apply_alt_instruction(&mut accounts, &close_metas, &4u32.to_le_bytes(), &ctx, rent),
        Err(AltError::NotFullyDeactivated { .. })
    ));
    let later = AltContext::with_slot_hashes(2_000, vec![1_999]);
    let table_lamports = accounts[&table_id].lamports;
    apply_alt_instruction(
        &mut accounts,
        &close_metas,
        &4u32.to_le_bytes(),
        &later,
        rent,
    )
    .unwrap();
    assert_eq!(accounts[&dest].lamports, table_lamports);
    assert_eq!(accounts[&table_id].lamports, 0);
    assert!(accounts[&table_id].data.is_empty());
}

#[test]
fn apply_freeze_then_immutable() {
    let payer = keypair(1).1;
    let (table_id, bump) = find_table_address(&payer, 999).unwrap();
    let mut accounts: AccountMap = [(payer, Account::system(10_000_000))].into_iter().collect();
    let ctx = AltContext::with_slot_hashes(1_000, vec![999]);
    let rent = RentParams::CLASSIC;
    let full = metas(&[
        (table_id, false, true),
        (payer, true, true),
        (payer, true, true),
        (SYSTEM_PROGRAM_ID, false, false),
    ]);
    apply_alt_instruction(&mut accounts, &full, &create_data(999, bump), &ctx, rent).unwrap();
    apply_alt_instruction(
        &mut accounts,
        &full,
        &extend_data(&[keypair(2).1]),
        &ctx,
        rent,
    )
    .unwrap();
    let unit = metas(&[(table_id, false, true), (payer, true, false)]);
    apply_alt_instruction(&mut accounts, &unit, &1u32.to_le_bytes(), &ctx, rent).unwrap();
    assert_eq!(
        parse_alt_account(&accounts[&table_id].data)
            .unwrap()
            .authority,
        None
    );
    assert_eq!(
        apply_alt_instruction(
            &mut accounts,
            &full,
            &extend_data(&[keypair(3).1]),
            &ctx,
            rent
        )
        .unwrap_err(),
        AltError::Frozen
    );
}

// ---- Pipeline ----

fn funded_state(payer: AccountId) -> State {
    let mut state = State::new();
    state.insert(
        payer,
        AccountState {
            lamports: 10_000_000,
            owner: SYSTEM_PROGRAM_ID,
            data: Vec::new(),
            nonce: 0,
            version: 0,
        },
    );
    state
}

fn balance(pipeline: &Pipeline, id: &AccountId) -> u64 {
    pipeline
        .engine()
        .state
        .get(id)
        .map_or(0, |account| account.lamports)
}

/// Legacy ALT tx: keys [payer, table, system, ALT, compute-budget],
/// payer is authority and payer.
fn alt_tx(
    payer: &([u8; 32], AccountId),
    table_id: AccountId,
    instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 3,
    };
    let keys = vec![
        payer.1,
        table_id,
        SYSTEM_PROGRAM_ID,
        ALT_PROGRAM_ID,
        COMPUTE_BUDGET_PROGRAM_ID,
    ];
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
    let message = encode_legacy_message(&header, &keys, &[9; 32], &instructions);
    encode_transaction(&[sign_message(&payer.0, &message).0], &message)
}

fn v0_transfer_tx(payer: &([u8; 32], AccountId), table_id: AccountId, lamports: u64) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let keys = vec![payer.1, SYSTEM_PROGRAM_ID];
    let instructions = vec![CompiledInstruction {
        program_id_index: 1,
        account_indices: vec![0, 2],
        data: system_transfer_data(lamports),
    }];
    let lookups = vec![AddressLookup {
        account_key: table_id,
        writable_indices: vec![0],
        readonly_indices: vec![],
    }];
    let message = encode_v0_message(&header, &keys, &[9; 32], &instructions, &lookups);
    encode_transaction(&[sign_message(&payer.0, &message).0], &message)
}

#[test]
fn pipeline_create_extend_then_v0_resolve_next_slot() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let (table_id, bump) = find_table_address(&payer.1, 999).unwrap();
    let mut pipeline = Pipeline::new(funded_state(payer.1));
    pipeline.set_alt_context(Some(AltContext::with_slot_hashes(1_000, vec![999])));

    let wire = alt_tx(
        &payer,
        table_id,
        vec![
            (3, vec![1, 0, 0, 2], create_data(999, bump)),
            (3, vec![1, 0, 0, 2], extend_data(&[dest])),
        ],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(
        report.outcomes[0].status,
        PipelineStatus::Committed,
        "{:?}",
        report.outcomes[0].error
    );
    assert_eq!(report.outcomes[0].fee_charged, 5_000);
    assert_eq!(balance(&pipeline, &table_id), rent_min(88));

    // Same slot: the just-extended address is not usable yet.
    let v0 = v0_transfer_tx(&payer, table_id, 50_000);
    let report = pipeline.process_batch(std::slice::from_ref(&v0), 1);
    assert_eq!(report.metrics.rejected_unsupported, 1);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    assert_eq!(balance(&pipeline, &dest), 0);

    // Next slot: resolves from the ALT-owned state account. The
    // rejected copy did not burn its id.
    pipeline.set_alt_context(Some(AltContext::with_slot_hashes(1_001, vec![1_000, 999])));
    let report = pipeline.process_batch(&[v0], 1);
    assert_eq!(
        report.outcomes[0].status,
        PipelineStatus::Committed,
        "{:?}",
        report.outcomes[0].error
    );
    assert_eq!(balance(&pipeline, &dest), 50_000);
}

#[test]
fn pipeline_alt_needs_slot_context_and_cu_bound() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let mut table = table_account(Some(payer.1), vec![dest]);
    table.last_extended_slot = 10;
    let table_id = keypair(7).1;

    // Extend without slot context: admission rejection, no fee.
    let mut state = funded_state(payer.1);
    state.insert(table_id, alt_state_account(&table));
    let mut pipeline = Pipeline::new(state);
    let wire = alt_tx(
        &payer,
        table_id,
        vec![(3, vec![1, 0, 0, 2], extend_data(&[keypair(3).1]))],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.metrics.rejected_unsupported, 1);
    assert_eq!(report.outcomes[0].fee_charged, 0);

    // Freeze needs no slot context and commits.
    let wire = alt_tx(
        &payer,
        table_id,
        vec![(3, vec![1, 0], 1u32.to_le_bytes().to_vec())],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(
        report.outcomes[0].status,
        PipelineStatus::Committed,
        "{:?}",
        report.outcomes[0].error
    );

    // CU limit below the 200,000 allocation bound: rejected.
    let mut state = funded_state(payer.1);
    state.insert(table_id, alt_state_account(&table));
    let mut pipeline = Pipeline::new(state);
    pipeline.set_alt_context(Some(AltContext::with_slot_hashes(1_000, vec![999])));
    let wire = alt_tx(
        &payer,
        table_id,
        vec![
            (4, vec![], encode_set_compute_unit_limit(10_000).to_vec()),
            (3, vec![1, 0, 0, 2], extend_data(&[keypair(3).1])),
        ],
    );
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.metrics.rejected_unsupported, 1);
    assert_eq!(report.outcomes[0].fee_charged, 0);
}

#[test]
fn pipeline_operator_conflict_and_close_then_use() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let table_id = keypair(7).1;
    let table = table_account(Some(payer.1), vec![dest]);

    // Operator contents conflict with state contents: reject.
    let mut state = funded_state(payer.1);
    state.insert(table_id, alt_state_account(&table));
    let mut pipeline = Pipeline::new(state);
    pipeline.set_alt_context(Some(AltContext::with_slot_hashes(1_000, vec![999])));
    assert!(pipeline.set_lookup_table(table_id, vec![keypair(3).1]));
    let report = pipeline.process_batch(&[v0_transfer_tx(&payer, table_id, 1_000)], 1);
    assert_eq!(report.metrics.rejected_unsupported, 1);
    assert!(
        report.outcomes[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("conflict"),
        "{:?}",
        report.outcomes[0].error
    );
    assert_eq!(balance(&pipeline, &dest), 0);

    // Fully deactivated table: close commits; v0 use of the same
    // table in the batch is rejected at resolution, no fee (a
    // table cannot go usable -> closed within one slot, so this
    // is the exact reachable form of close-then-use).
    let mut deactivated = table.clone();
    deactivated.deactivation_slot = 10;
    let mut state = funded_state(payer.1);
    state.insert(table_id, alt_state_account(&deactivated));
    let mut pipeline = Pipeline::new(state);
    pipeline.set_alt_context(Some(AltContext::with_slot_hashes(1_000, vec![999])));
    // Close recipient is the payer (keys[0], writable signer).
    let close = alt_tx(
        &payer,
        table_id,
        vec![(3, vec![1, 0, 0], 4u32.to_le_bytes().to_vec())],
    );
    let report = pipeline.process_batch(&[close, v0_transfer_tx(&payer, table_id, 1_000)], 1);
    assert_eq!(
        report.outcomes[0].status,
        PipelineStatus::Committed,
        "{:?}",
        report.outcomes[0].error
    );
    assert_eq!(report.outcomes[1].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[1].fee_charged, 0);
    assert_eq!(balance(&pipeline, &dest), 0);
}
