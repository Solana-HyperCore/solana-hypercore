//! Track 7/20 (respawn): native program flips — memo / ALT /
//! token secondary shapes.
//!
//! Honest flip accounting on the saved samples: **0 transactions
//! flip from this track alone.** The devnet uncovered reasons
//! (`unsupported-memo-shape` 1, `lookup-table-missing` 4, token
//! secondary shapes 5) are secondary on transactions that also
//! invoke unsupported application programs, and the wiring that
//! would admit these shapes (pipeline / block replay /
//! `token_program`) is outside this track's files. What lands
//! here is the exact semantics that wiring needs:
//!
//! - Memo v1 (`Memo1Uhk…`, UTF-8 only, NO signer check) validated
//!   separately from v2 instead of being folded into v2 rules or
//!   treated as an unknown program, plus a canonical-shape check
//!   distinct from the narrower covered subset.
//! - ALT lookup resolution with contents: writable/readonly v0
//!   indices resolved against the usable slice (same-slot
//!   extension truncation + deactivation cooldown), with a named
//!   out-of-range error, over the full create/extend/freeze and
//!   create/extend/deactivate/close lifecycles.
//! - SPL Token return-data secondary shapes (`GetAccountDataSize`,
//!   `AmountToUiAmount`, `UiAmountToAmount`) with exact
//!   formatting/parsing and the mint gate; `InitializeImmutableOwner`
//!   remains unmodelled, not guessed.
//! - One core-program dispatch so Memo/Token/ATA/ALT are never
//!   reported as unknown programs by a shape gate.

use shc_core::alt_program::{
    ALT_PROGRAM_ID, AltContext, AltError, apply_alt_instruction, find_table_address,
    parse_alt_account, resolve_lookup_from_account,
};
use shc_core::memo_program::{
    MEMO_PROGRAM_ID, MEMO_V1_PROGRAM_ID, MemoError, MemoProgramVersion, is_any_memo_program,
    is_memo_v1_program, memo_canonical_shape, memo_covered_shape,
    validate_memo_program_instruction, validate_memo_v1_instruction,
};
use shc_core::native_programs::{
    ADDRESS_LOOKUP_TABLE_PROGRAM_ID, ASSOCIATED_TOKEN_PROGRAM_ID, CoreProgramKind,
    NativeAccountMeta, SPL_TOKEN_PROGRAM_ID, SplTokenAccountView, SplTokenSecondaryError,
    SplTokenStateError, SplTokenUiAmountError, decode_spl_token_instruction,
    spl_token_amount_to_ui_amount, spl_token_amount_to_ui_amount_checked,
    spl_token_get_account_data_size, spl_token_instruction_is_return_data,
    spl_token_ui_amount_to_amount, spl_token_ui_amount_to_amount_checked,
    validate_core_program_strict,
};
use shc_core::system_program::{Account, AccountMap, AccountMeta, RentParams, SYSTEM_PROGRAM_ID};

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
fn native_meta(id: [u8; 32], signer: bool, writable: bool) -> NativeAccountMeta {
    NativeAccountMeta::new(id, signer, writable)
}

// ---------------------------------------------------------------- Memo

#[test]
fn memo_v1_has_no_signer_check_and_v2_keeps_its_own() {
    assert!(is_memo_v1_program(&MEMO_V1_PROGRAM_ID));
    assert!(is_any_memo_program(&MEMO_V1_PROGRAM_ID));
    assert!(is_any_memo_program(&MEMO_PROGRAM_ID));
    assert!(!is_any_memo_program(&key(9)));
    assert_eq!(
        MemoProgramVersion::from_program_id(&MEMO_V1_PROGRAM_ID),
        Some(MemoProgramVersion::V1)
    );
    assert!(!MemoProgramVersion::V1.requires_signer_accounts());
    assert!(MemoProgramVersion::V2.requires_signer_accounts());

    // v1: valid UTF-8 passes regardless of accounts/signers.
    assert_eq!(validate_memo_v1_instruction(b"hello"), Ok(()));
    assert_eq!(validate_memo_v1_instruction("héllo ✓".as_bytes()), Ok(()));
    assert_eq!(
        validate_memo_program_instruction(&MEMO_V1_PROGRAM_ID, b"hello", &[false, false]),
        Some(Ok(()))
    );
    // Same instruction under v2 execution-fails on the non-signer.
    assert_eq!(
        validate_memo_program_instruction(&MEMO_PROGRAM_ID, b"hello", &[false]),
        Some(Err(MemoError::MissingRequiredSignature {
            account_position: 0
        }))
    );
    // Invalid UTF-8 fails both versions, UTF-8 first.
    for program in [MEMO_V1_PROGRAM_ID, MEMO_PROGRAM_ID] {
        assert_eq!(
            validate_memo_program_instruction(&program, b"ok\xff", &[false]),
            Some(Err(MemoError::InvalidUtf8 { valid_up_to: 2 }))
        );
    }
    // Unknown program: not a memo, never guessed.
    assert_eq!(
        validate_memo_program_instruction(&key(9), b"hello", &[]),
        None
    );
    // Canonical error vocabulary.
    assert_eq!(
        MemoError::InvalidUtf8 { valid_up_to: 0 }.canonical_program_error(),
        "InvalidInstructionData"
    );
    assert_eq!(
        MemoError::MissingRequiredSignature {
            account_position: 0
        }
        .canonical_program_error(),
        "MissingRequiredSignature"
    );
}

#[test]
fn memo_canonical_shape_is_wider_than_covered_subset_but_bounded() {
    // Non-ASCII, control bytes, duplicate and writable accounts:
    // canonical execution shape, outside the covered subset.
    let accounts = [(key(1), true), (key(1), true)];
    assert_eq!(
        memo_canonical_shape("héllo\x07".as_bytes(), &accounts),
        Ok(())
    );
    assert!(memo_covered_shape("héllo".as_bytes(), 0).is_err());
    assert!(memo_covered_shape(b"hi\x07", 0).is_err());
    // Bounds still exact in the canonical shape.
    assert!(memo_canonical_shape(&[b'a'; 566], &[]).is_ok());
    assert!(memo_canonical_shape(&[b'a'; 567], &[]).is_err());
    assert!(memo_canonical_shape(b"m", &[(key(1), false); 5]).is_err());
}

// ---------------------------------------------------------------- ALT

fn alt_create_data(recent_slot: u64, bump: u8) -> Vec<u8> {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&recent_slot.to_le_bytes());
    data.push(bump);
    data
}
fn alt_extend_data(addresses: &[[u8; 32]]) -> Vec<u8> {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&(addresses.len() as u64).to_le_bytes());
    for address in addresses {
        data.extend_from_slice(address);
    }
    data
}
fn alt_unit_data(discriminant: u32) -> Vec<u8> {
    discriminant.to_le_bytes().to_vec()
}

fn funded_payer(payer: [u8; 32]) -> AccountMap {
    [(
        payer,
        Account {
            lamports: 10_000_000_000,
            owner: SYSTEM_PROGRAM_ID,
            data: Vec::new(),
            nonce: 0,
            version: 0,
        },
    )]
    .into_iter()
    .collect()
}

#[test]
fn alt_lifecycle_create_extend_resolve_freeze() {
    let authority = key(2);
    let payer = key(3);
    let (table_id, bump) = find_table_address(&authority, 99).unwrap();
    let mut state = funded_payer(payer);
    let ctx100 = AltContext::with_slot_hashes(100, vec![99]);
    apply_alt_instruction(
        &mut state,
        &[
            meta(table_id, false, true),
            meta(authority, false, false),
            meta(payer, true, true),
            meta(SYSTEM_PROGRAM_ID, false, false),
        ],
        &alt_create_data(99, bump),
        &ctx100,
        RentParams::CLASSIC,
    )
    .unwrap();

    let extend_metas = [
        meta(table_id, false, true),
        meta(authority, true, false),
        meta(payer, true, true),
        meta(SYSTEM_PROGRAM_ID, false, false),
    ];
    apply_alt_instruction(
        &mut state,
        &extend_metas,
        &alt_extend_data(&[key(5), key(6)]),
        &AltContext::new(100),
        RentParams::CLASSIC,
    )
    .unwrap();

    // Same-slot extension is not resolvable in slot 100.
    let table_data = state[&table_id].data.clone();
    assert_eq!(
        resolve_lookup_from_account(
            &ALT_PROGRAM_ID,
            &table_data,
            &AltContext::new(100),
            &[0],
            &[]
        ),
        Err(AltError::LookupIndexOutOfRange {
            index: 0,
            usable: 0
        })
    );
    // From slot 101 both indices resolve, writable/readonly split kept.
    assert_eq!(
        resolve_lookup_from_account(
            &ALT_PROGRAM_ID,
            &table_data,
            &AltContext::new(101),
            &[1],
            &[0]
        ),
        Ok(Some((vec![key(6)], vec![key(5)])))
    );
    // Out-of-range index names the usable count; non-ALT owner is None.
    assert_eq!(
        resolve_lookup_from_account(
            &ALT_PROGRAM_ID,
            &table_data,
            &AltContext::new(101),
            &[2],
            &[]
        ),
        Err(AltError::LookupIndexOutOfRange {
            index: 2,
            usable: 2
        })
    );
    assert_eq!(
        resolve_lookup_from_account(&key(9), &table_data, &AltContext::new(101), &[0], &[]),
        Ok(None)
    );

    // Freeze: authority gone forever, further extend refuses Frozen.
    apply_alt_instruction(
        &mut state,
        &[meta(table_id, false, true), meta(authority, true, false)],
        &alt_unit_data(1),
        &AltContext::new(101),
        RentParams::CLASSIC,
    )
    .unwrap();
    assert_eq!(
        parse_alt_account(&state[&table_id].data).unwrap().authority,
        None
    );
    assert_eq!(
        apply_alt_instruction(
            &mut state,
            &extend_metas,
            &alt_extend_data(&[key(7)]),
            &AltContext::new(102),
            RentParams::CLASSIC,
        ),
        Err(AltError::Frozen)
    );
    assert_eq!(
        AltError::Frozen.canonical_program_error(),
        "InvalidInstructionData"
    );
    // Frozen table still resolves its contents.
    let table = parse_alt_account(&state[&table_id].data).unwrap();
    assert_eq!(table.resolve_index(&AltContext::new(102), 0), Ok(key(5)));
}

#[test]
fn alt_lifecycle_deactivate_cooldown_then_close() {
    let authority = key(12);
    let payer = key(13);
    let recipient = key(14);
    let (table_id, bump) = find_table_address(&authority, 99).unwrap();
    let mut state = funded_payer(payer);
    apply_alt_instruction(
        &mut state,
        &[
            meta(table_id, false, true),
            meta(authority, false, false),
            meta(payer, true, true),
            meta(SYSTEM_PROGRAM_ID, false, false),
        ],
        &alt_create_data(99, bump),
        &AltContext::with_slot_hashes(100, vec![99]),
        RentParams::CLASSIC,
    )
    .unwrap();
    apply_alt_instruction(
        &mut state,
        &[
            meta(table_id, false, true),
            meta(authority, true, false),
            meta(payer, true, true),
            meta(SYSTEM_PROGRAM_ID, false, false),
        ],
        &alt_extend_data(&[key(15)]),
        &AltContext::new(100),
        RentParams::CLASSIC,
    )
    .unwrap();
    apply_alt_instruction(
        &mut state,
        &[meta(table_id, false, true), meta(authority, true, false)],
        &alt_unit_data(3),
        &AltContext::new(110),
        RentParams::CLASSIC,
    )
    .unwrap();
    let table_lamports = state[&table_id].lamports;
    assert!(table_lamports > 0);

    // Cooldown: deactivation slot still in SlotHashes -> cannot
    // close, but still resolves.
    let close_metas = [
        meta(table_id, false, true),
        meta(authority, true, false),
        meta(recipient, false, true),
    ];
    assert_eq!(
        apply_alt_instruction(
            &mut state,
            &close_metas,
            &alt_unit_data(4),
            &AltContext::with_slot_hashes(111, vec![110]),
            RentParams::CLASSIC,
        ),
        Err(AltError::NotFullyDeactivated {
            deactivation_slot: 110
        })
    );
    let table_data = state[&table_id].data.clone();
    assert_eq!(
        resolve_lookup_from_account(
            &ALT_PROGRAM_ID,
            &table_data,
            &AltContext::with_slot_hashes(111, vec![110]),
            &[0],
            &[]
        ),
        Ok(Some((vec![key(15)], vec![])))
    );
    // Unknown SlotHashes after deactivation: usability unknown, not guessed.
    assert!(matches!(
        resolve_lookup_from_account(
            &ALT_PROGRAM_ID,
            &table_data,
            &AltContext::new(111),
            &[0],
            &[]
        ),
        Err(AltError::SlotHashesUnknown { .. })
    ));
    // Fully deactivated: resolves nothing, closes, lamports move.
    assert_eq!(
        resolve_lookup_from_account(
            &ALT_PROGRAM_ID,
            &table_data,
            &AltContext::with_slot_hashes(700, vec![699]),
            &[0],
            &[]
        ),
        Err(AltError::TableDeactivated {
            deactivation_slot: 110
        })
    );
    apply_alt_instruction(
        &mut state,
        &close_metas,
        &alt_unit_data(4),
        &AltContext::with_slot_hashes(700, vec![699]),
        RentParams::CLASSIC,
    )
    .unwrap();
    assert_eq!(state[&recipient].lamports, table_lamports);
    assert_eq!(state[&table_id].lamports, 0);
    assert!(state[&table_id].data.is_empty());
}

// ---------------------------------------------------------------- Token secondary

fn mint_data(decimals: u8, initialized: bool) -> Vec<u8> {
    let mut data = vec![0u8; 82];
    data[44] = decimals;
    data[45] = u8::from(initialized);
    data
}
fn mint_view<'a>(data: &'a [u8]) -> SplTokenAccountView<'a> {
    SplTokenAccountView {
        pubkey: key(20),
        owner_program: SPL_TOKEN_PROGRAM_ID,
        data,
    }
}

#[test]
fn token_amount_ui_amount_roundtrip_exact() {
    for (amount, decimals, text) in [
        (0u64, 6u8, "0"),
        (42, 0, "42"),
        (1_000_000, 6, "1"),
        (1_500_000, 6, "1.5"),
        (1, 6, "0.000001"),
        (10, 6, "0.00001"),
        (123_456_789, 6, "123.456789"),
        (100, 2, "1"),
        (101, 2, "1.01"),
        (u64::MAX, 0, "18446744073709551615"),
    ] {
        assert_eq!(spl_token_amount_to_ui_amount(amount, decimals), text);
        assert_eq!(spl_token_ui_amount_to_amount(text, decimals), Ok(amount));
    }
    assert_eq!(spl_token_ui_amount_to_amount(".5", 6), Ok(500_000));
    assert_eq!(spl_token_ui_amount_to_amount("5.", 6), Ok(5_000_000));
    assert_eq!(spl_token_ui_amount_to_amount("0.000001", 6), Ok(1));
}

#[test]
fn token_ui_amount_parse_rejects_non_canonical_strings() {
    for bad in [
        "", ".", "-1", "+1", " 1", "1 ", "1e6", "1.2.3", "abc", "1,000",
    ] {
        assert_eq!(
            spl_token_ui_amount_to_amount(bad, 6),
            Err(SplTokenUiAmountError::InvalidFormat),
            "{bad:?}"
        );
    }
    assert_eq!(
        spl_token_ui_amount_to_amount("1.0000000", 6),
        Err(SplTokenUiAmountError::TooManyFractionalDigits {
            digits: 7,
            decimals: 6
        })
    );
    assert_eq!(
        spl_token_ui_amount_to_amount("18446744073709551616", 0),
        Err(SplTokenUiAmountError::Overflow)
    );
    assert_eq!(
        spl_token_ui_amount_to_amount("999999999999999999999999999999999999999999", 6),
        Err(SplTokenUiAmountError::Overflow)
    );
}

#[test]
fn token_return_data_shapes_gate_on_initialized_mint() {
    let data = mint_data(6, true);
    assert_eq!(spl_token_get_account_data_size(mint_view(&data)), Ok(165));
    assert_eq!(
        spl_token_amount_to_ui_amount_checked(mint_view(&data), 1_500_000),
        Ok("1.5".to_string())
    );
    assert_eq!(
        spl_token_ui_amount_to_amount_checked(mint_view(&data), "1.5"),
        Ok(1_500_000)
    );
    assert_eq!(
        spl_token_ui_amount_to_amount_checked(mint_view(&data), "nope"),
        Err(SplTokenSecondaryError::UiAmount(
            SplTokenUiAmountError::InvalidFormat
        ))
    );

    // Uninitialized mint and wrong owner fail before return data.
    let uninit = mint_data(6, false);
    assert_eq!(
        spl_token_get_account_data_size(mint_view(&uninit)),
        Err(SplTokenStateError::Uninitialized { role: "mint" })
    );
    let wrong_owner = SplTokenAccountView {
        owner_program: key(9),
        ..mint_view(&data)
    };
    assert_eq!(
        spl_token_amount_to_ui_amount_checked(wrong_owner, 1),
        Err(SplTokenStateError::WrongOwner { role: "mint" })
    );

    // Predicate matches exactly the three return-data variants.
    for (data, expected) in [
        (vec![21u8], true),
        ([vec![23u8], 1u64.to_le_bytes().to_vec()].concat(), true),
        ([vec![24u8], b"1.5".to_vec()].concat(), true),
        (vec![22u8], false), // InitializeImmutableOwner: unmodelled
        ([vec![3u8], 1u64.to_le_bytes().to_vec()].concat(), false),
    ] {
        let instruction = decode_spl_token_instruction(&data).unwrap();
        assert_eq!(spl_token_instruction_is_return_data(&instruction), expected);
    }
}

// ---------------------------------------------------------------- Dispatch

#[test]
fn core_dispatch_never_reports_modelled_programs_unknown() {
    // Memo v1/v2, canonical shape (non-ASCII passes dispatch;
    // covered-subset admission is a separate, narrower decision).
    for (program, kind) in [
        (MEMO_V1_PROGRAM_ID, CoreProgramKind::MemoV1),
        (MEMO_PROGRAM_ID, CoreProgramKind::MemoV2),
    ] {
        let validation = validate_core_program_strict(&program, "héllo".as_bytes(), Some(&[]))
            .unwrap()
            .expect("memo is modelled");
        assert_eq!(validation.kind, kind);
    }
    // Oversized memo is a shape error, not unknown-program.
    assert!(validate_core_program_strict(&MEMO_PROGRAM_ID, &[b'a'; 567], None).is_err());

    // SPL Token transfer with positional accounts.
    let mut transfer = vec![3u8];
    transfer.extend_from_slice(&7u64.to_le_bytes());
    let accounts = [
        native_meta(key(1), false, true),
        native_meta(key(2), false, true),
        native_meta(key(3), true, false),
    ];
    let validation =
        validate_core_program_strict(&SPL_TOKEN_PROGRAM_ID, &transfer, Some(&accounts))
            .unwrap()
            .expect("token is modelled");
    assert_eq!(validation.kind, CoreProgramKind::SplToken);
    assert_eq!(validation.label, "spl-token-transfer");
    // Malformed token data errors rather than falling through.
    assert!(validate_core_program_strict(&SPL_TOKEN_PROGRAM_ID, &[99], None).is_err());

    // ATA create-idempotent decode-only, ALT extend decode-only.
    let validation = validate_core_program_strict(&ASSOCIATED_TOKEN_PROGRAM_ID, &[1], None)
        .unwrap()
        .expect("ata is modelled");
    assert_eq!(validation.label, "associated-token-create-idempotent");
    let validation = validate_core_program_strict(
        &ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
        &alt_extend_data(&[key(5), key(6)]),
        None,
    )
    .unwrap()
    .expect("alt is modelled");
    assert_eq!(validation.kind, CoreProgramKind::AddressLookupTable);
    assert_eq!(validation.item_count, 2);

    // Genuinely unknown program stays Ok(None).
    assert_eq!(
        validate_core_program_strict(&key(9), b"whatever", None),
        Ok(None)
    );
    assert_eq!(CoreProgramKind::from_program_id(&key(9)), None);
}
