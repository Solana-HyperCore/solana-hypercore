//! Engineer-1: SPL Token + Associated Token Account exact checks,
//! pinned against the fresh devnet sample
//! (`fixtures/devnet-2026-12-17`, 35 txs, 8 covered, 27 uncovered).
//! Real keys/amounts below are copied from those bundles; they
//! prove shape/PDA/state checks, not execution or coverage.

use shc_core::native_programs::{
    ASSOCIATED_TOKEN_PROGRAM_ID, AssociatedTokenCreateOutcome, AssociatedTokenInstruction,
    FRESH_DEVNET_COVERED_TXS, FRESH_DEVNET_TOTAL_TXS, FRESH_DEVNET_UNCOVERED_APP_PROGRAM_TXS,
    FRESH_DEVNET_UNCOVERED_ATA_TXS, FRESH_DEVNET_UNCOVERED_SOLE_CORE_TXS,
    FRESH_DEVNET_UNCOVERED_SPL_TOKEN_TXS, FRESH_DEVNET_UNCOVERED_TXS, NativeAccountMeta,
    NativeParseError, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, SplTokenAccountView,
    SplTokenInstruction, SplTokenStateError, associated_token_address,
    check_associated_token_create_state, check_spl_token_transfer_strict,
    decode_associated_token_instruction, decode_spl_token_instruction,
    validate_associated_token_accounts_strict, validate_associated_token_program_accounts_strict,
    validate_spl_token_accounts_strict, validate_spl_token_program_accounts_strict,
};

// Fresh-sample keys (base58 in comments, raw bytes from bundles).
// Slot 533907253 tx7 / slot 533907254 tx2 / slot 533907255 tx7 share
// mint Aj1qyqJRvi7VFdCriNvLiiCvjkLW3pTRgFCKSyGtAbsk and authority
// 4tvnspM9Af164V6sBLrCB14p4nKUrJeNWTRRDRVUVWHo.
const MINT_AJ1: [u8; 32] = [
    144, 124, 135, 251, 31, 161, 158, 150, 151, 169, 163, 17, 22, 230, 151, 7, 10, 241, 199, 187,
    83, 45, 118, 125, 216, 95, 1, 238, 27, 164, 88, 191,
];
const AUTHORITY_4TV: [u8; 32] = [
    57, 224, 128, 241, 99, 122, 249, 117, 150, 130, 164, 218, 76, 253, 100, 142, 197, 152, 8, 87,
    148, 26, 226, 133, 87, 146, 132, 122, 72, 29, 119, 114,
];
// Slot 533907253 tx7: payer/owner 5LTCQsmPwnJoeMDk5RXvjPNv58a5JdxqRp82ALq21onL,
// ATA 9LrBdCNxDo4y3oB4ugbTv1nfjcPpUVxn9VTqPdwVp2fV,
// source 8AnqSPLDLU5gPpEpKs2zGBRHJYW11M1F2EwAwqYt4XbW.
const OWNER_5LT: [u8; 32] = [
    64, 106, 103, 98, 19, 117, 205, 62, 106, 183, 56, 216, 44, 133, 114, 108, 39, 165, 100, 68,
    197, 236, 33, 240, 70, 241, 7, 138, 240, 150, 170, 13,
];
const ATA_9LR: [u8; 32] = [
    123, 243, 36, 114, 175, 249, 224, 253, 61, 189, 236, 59, 237, 207, 91, 230, 195, 168, 60, 203,
    13, 229, 7, 0, 205, 223, 176, 14, 37, 194, 188, 180,
];
const SOURCE_8AN: [u8; 32] = [
    106, 131, 220, 153, 98, 40, 200, 7, 171, 86, 209, 165, 169, 99, 205, 118, 38, 59, 137, 231,
    107, 140, 117, 102, 151, 138, 36, 52, 65, 89, 93, 17,
];
// Slot 533907253 tx4 (sole core-program tx, v1): payer
// 8MeHtP2drAKZCTKk4Mja6qHu2tCLqoF66fr4WpRzYtkD, ATA
// 4ur8zXD8yxrhnZZntL6ZdKetHbD5rCThA3SbibgTbBwu, owner
// AMivvKEuNAe1Fpt64aADevAk1i38Shvf83D2BGa88vWL, mint
// 9QQwAmVjZmxjpAgE1HdfhFP5jiiUja9K6GV6UtosQY3a.
const PAYER_8ME: [u8; 32] = [
    109, 75, 151, 2, 218, 138, 133, 237, 143, 67, 54, 183, 195, 17, 173, 241, 107, 149, 203, 22,
    18, 161, 210, 170, 145, 23, 175, 91, 173, 166, 197, 158,
];
const ATA_4UR: [u8; 32] = [
    58, 28, 210, 184, 92, 245, 178, 79, 0, 214, 219, 45, 235, 107, 149, 221, 17, 244, 110, 93, 35,
    3, 170, 65, 5, 8, 85, 177, 160, 233, 231, 40,
];
const OWNER_AMI: [u8; 32] = [
    139, 8, 53, 97, 71, 154, 5, 25, 22, 39, 55, 82, 67, 182, 105, 36, 251, 101, 174, 150, 15, 109,
    18, 214, 240, 57, 231, 21, 16, 48, 219, 1,
];
const MINT_9QQ: [u8; 32] = [
    124, 220, 234, 140, 179, 115, 95, 84, 113, 103, 209, 171, 73, 53, 222, 101, 210, 108, 128, 73,
    23, 80, 193, 83, 175, 236, 92, 149, 220, 232, 92, 169,
];

fn meta(pubkey: [u8; 32], signer: bool, writable: bool) -> NativeAccountMeta {
    NativeAccountMeta::new(pubkey, signer, writable)
}

#[test]
fn fresh_sample_accounting_is_exact_and_not_overstated() {
    assert_eq!(FRESH_DEVNET_TOTAL_TXS, 35);
    assert_eq!(FRESH_DEVNET_COVERED_TXS + FRESH_DEVNET_UNCOVERED_TXS, 35);
    assert_eq!(FRESH_DEVNET_UNCOVERED_SPL_TOKEN_TXS, 3);
    assert_eq!(FRESH_DEVNET_UNCOVERED_ATA_TXS, 4);
    // Core-program execution alone can flip at most 1 of 27.
    assert_eq!(FRESH_DEVNET_UNCOVERED_SOLE_CORE_TXS, 1);
    assert_eq!(FRESH_DEVNET_UNCOVERED_APP_PROGRAM_TXS, 26);
    assert_eq!(
        FRESH_DEVNET_UNCOVERED_SOLE_CORE_TXS + FRESH_DEVNET_UNCOVERED_APP_PROGRAM_TXS,
        FRESH_DEVNET_UNCOVERED_TXS
    );
}

#[test]
fn fresh_ata_create_idempotent_shapes_validate_with_exact_pda() {
    // Slot 533907253 tx7 ix3: data [1], payer == owner, signer+writable.
    let accounts = [
        meta(OWNER_5LT, true, true),
        meta(ATA_9LR, false, true),
        meta(OWNER_5LT, true, true),
        meta(MINT_AJ1, false, false),
        meta(SYSTEM_PROGRAM_ID, false, false),
        meta(SPL_TOKEN_PROGRAM_ID, false, false),
    ];
    assert_eq!(
        validate_associated_token_program_accounts_strict(
            &ASSOCIATED_TOKEN_PROGRAM_ID,
            &[1],
            &accounts
        ),
        Ok(AssociatedTokenInstruction::CreateIdempotent)
    );
    assert_eq!(
        associated_token_address(&OWNER_5LT, &MINT_AJ1),
        Ok((ATA_9LR, 255))
    );

    // Slot 533907253 tx4 (sole core tx): payer != owner, bump 254.
    let accounts = [
        meta(PAYER_8ME, true, true),
        meta(ATA_4UR, false, true),
        meta(OWNER_AMI, false, false),
        meta(MINT_9QQ, false, false),
        meta(SYSTEM_PROGRAM_ID, false, false),
        meta(SPL_TOKEN_PROGRAM_ID, false, false),
    ];
    assert_eq!(
        validate_associated_token_accounts_strict(&[1], &accounts),
        Ok(AssociatedTokenInstruction::CreateIdempotent)
    );
    assert_eq!(
        associated_token_address(&OWNER_AMI, &MINT_9QQ),
        Ok((ATA_4UR, 254))
    );
}

#[test]
fn ata_wrong_address_or_token_program_is_rejected_not_approximated() {
    // A non-PDA account presented where the ATA belongs: PDA mismatch.
    let accounts = [
        meta(PAYER_8ME, true, true),
        meta([7; 32], false, true),
        meta(OWNER_AMI, false, false),
        meta(MINT_9QQ, false, false),
        meta(SYSTEM_PROGRAM_ID, false, false),
        meta(SPL_TOKEN_PROGRAM_ID, false, false),
    ];
    assert_eq!(
        validate_associated_token_accounts_strict(&[1], &accounts),
        Err(NativeParseError::PdaMismatch {
            role: "associated token account"
        })
    );
    // Token-2022 / any other token program id: pinned position fails.
    let mut accounts = [
        meta(PAYER_8ME, true, true),
        meta(ATA_4UR, false, true),
        meta(OWNER_AMI, false, false),
        meta(MINT_9QQ, false, false),
        meta(SYSTEM_PROGRAM_ID, false, false),
        meta([9; 32], false, false),
    ];
    assert!(matches!(
        validate_associated_token_accounts_strict(&[1], &accounts),
        Err(NativeParseError::AccountMismatch {
            role: "spl token program"
        })
    ));
    // Payer not signer.
    accounts[5] = meta(SPL_TOKEN_PROGRAM_ID, false, false);
    accounts[0] = meta(PAYER_8ME, false, true);
    assert!(matches!(
        validate_associated_token_accounts_strict(&[1], &accounts),
        Err(NativeParseError::AccountMismatch { role: "payer" })
    ));
    // Decode: legacy empty = Create; unknown/trailing rejected.
    assert_eq!(
        decode_associated_token_instruction(&[]),
        Ok(AssociatedTokenInstruction::Create)
    );
    assert!(matches!(
        decode_associated_token_instruction(&[3]),
        Err(NativeParseError::OutsideExactSubset { .. })
    ));
    assert!(matches!(
        decode_associated_token_instruction(&[1, 0]),
        Err(NativeParseError::WrongLength { .. })
    ));
}

#[test]
fn fresh_spl_token_transfer_shapes_validate() {
    // Slot 533907253 tx7 ix4: wire data 03 0075190300000000
    // (Transfer, amount 0x03197500), accounts [source, ATA, authority].
    let data = [3u8, 0x00, 0x75, 0x19, 0x03, 0, 0, 0, 0];
    assert_eq!(
        decode_spl_token_instruction(&data),
        Ok(SplTokenInstruction::Transfer {
            amount: 0x0319_7500
        })
    );
    let accounts = [
        meta(SOURCE_8AN, false, true),
        meta(ATA_9LR, false, true),
        meta(AUTHORITY_4TV, true, false),
    ];
    assert_eq!(
        validate_spl_token_program_accounts_strict(&SPL_TOKEN_PROGRAM_ID, &data, &accounts),
        Ok(SplTokenInstruction::Transfer {
            amount: 0x0319_7500
        })
    );
    // Authority not signer, destination not writable, extra
    // non-signer account: all rejected.
    let bad = [
        meta(SOURCE_8AN, false, true),
        meta(ATA_9LR, false, true),
        meta(AUTHORITY_4TV, false, false),
    ];
    assert!(validate_spl_token_accounts_strict(&data, &bad).is_err());
    let mut extra = accounts.to_vec();
    extra.push(meta([7; 32], false, false));
    assert!(validate_spl_token_accounts_strict(&data, &extra).is_err());
    // Multisig trailing signer form is accepted shape-only.
    extra[3] = meta([7; 32], true, false);
    assert!(validate_spl_token_accounts_strict(&data, &extra).is_ok());
    // Duplicate multisig signer rejected.
    extra.push(meta([7; 32], true, false));
    assert!(validate_spl_token_accounts_strict(&data, &extra).is_err());
}

#[test]
fn spl_token_decode_rejects_outside_subset_and_trailing_bytes() {
    // Token-2022 range (25+): named outside-subset, never
    // guessed. Classic discriminants 0..=24 all decode (exact
    // payloads pinned in track_native_token_init.rs); bare
    // discriminant bytes for payload-carrying variants are
    // truncation errors, not outside-subset.
    for discriminant in [25u8, 26, 255] {
        assert_eq!(
            decode_spl_token_instruction(&[discriminant]),
            Err(NativeParseError::OutsideExactSubset {
                program: "spl-token",
                discriminant: u32::from(discriminant),
            })
        );
    }
    // Transfer with trailing byte / truncated amount.
    assert!(decode_spl_token_instruction(&[3, 1, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    assert!(decode_spl_token_instruction(&[3, 1, 0]).is_err());
    assert!(decode_spl_token_instruction(&[]).is_err());
    // Checked forms carry decimals exactly.
    let mut data = vec![12u8];
    data.extend_from_slice(&1_000u64.to_le_bytes());
    data.push(6);
    assert_eq!(
        decode_spl_token_instruction(&data),
        Ok(SplTokenInstruction::TransferChecked {
            amount: 1_000,
            decimals: 6
        })
    );
}

fn token_account_data(
    mint: [u8; 32],
    owner: [u8; 32],
    amount: u64,
    delegate: Option<[u8; 32]>,
    delegated_amount: u64,
    state: u8,
) -> Vec<u8> {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(&mint);
    data[32..64].copy_from_slice(&owner);
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    if let Some(delegate) = delegate {
        data[72..76].copy_from_slice(&1u32.to_le_bytes());
        data[76..108].copy_from_slice(&delegate);
    }
    data[108] = state;
    data[121..129].copy_from_slice(&delegated_amount.to_le_bytes());
    data
}

fn mint_data(decimals: u8) -> Vec<u8> {
    let mut data = vec![0u8; 82];
    data[36..44].copy_from_slice(&1_000_000u64.to_le_bytes());
    data[44] = decimals;
    data[45] = 1;
    data
}

fn view<'a>(pubkey: [u8; 32], data: &'a [u8]) -> SplTokenAccountView<'a> {
    SplTokenAccountView {
        pubkey,
        owner_program: SPL_TOKEN_PROGRAM_ID,
        data,
    }
}

#[test]
fn token_transfer_state_check_exact_owner_delegate_and_checked() {
    let source_data = token_account_data(MINT_AJ1, AUTHORITY_4TV, 1_000, None, 0, 1);
    let dest_data = token_account_data(MINT_AJ1, OWNER_5LT, 50, None, 0, 1);
    let effect = check_spl_token_transfer_strict(
        view(SOURCE_8AN, &source_data),
        view(ATA_9LR, &dest_data),
        &AUTHORITY_4TV,
        true,
        400,
        None,
    )
    .unwrap();
    assert_eq!(effect.source_amount_after, 600);
    assert_eq!(effect.destination_amount_after, 450);
    assert_eq!(effect.delegated_amount_after, None);

    // Checked: mint + decimals must match exactly.
    let mint = mint_data(6);
    assert!(
        check_spl_token_transfer_strict(
            view(SOURCE_8AN, &source_data),
            view(ATA_9LR, &dest_data),
            &AUTHORITY_4TV,
            true,
            400,
            Some((view(MINT_AJ1, &mint), 6)),
        )
        .is_ok()
    );
    assert_eq!(
        check_spl_token_transfer_strict(
            view(SOURCE_8AN, &source_data),
            view(ATA_9LR, &dest_data),
            &AUTHORITY_4TV,
            true,
            400,
            Some((view(MINT_AJ1, &mint), 9)),
        ),
        Err(SplTokenStateError::DecimalsMismatch {
            expected: 9,
            actual: 6
        })
    );

    // Delegate authority bounded by delegated amount.
    let delegated = token_account_data(MINT_AJ1, AUTHORITY_4TV, 1_000, Some(OWNER_5LT), 300, 1);
    let effect = check_spl_token_transfer_strict(
        view(SOURCE_8AN, &delegated),
        view(ATA_9LR, &dest_data),
        &OWNER_5LT,
        true,
        300,
        None,
    )
    .unwrap();
    assert_eq!(effect.delegated_amount_after, Some(0));
    assert!(matches!(
        check_spl_token_transfer_strict(
            view(SOURCE_8AN, &delegated),
            view(ATA_9LR, &dest_data),
            &OWNER_5LT,
            true,
            301,
            None,
        ),
        Err(SplTokenStateError::InsufficientDelegatedAmount { .. })
    ));
}

#[test]
fn token_transfer_state_check_rejects_every_divergence() {
    let source_data = token_account_data(MINT_AJ1, AUTHORITY_4TV, 100, None, 0, 1);
    let dest_data = token_account_data(MINT_AJ1, OWNER_5LT, 0, None, 0, 1);
    // Insufficient balance, unsigned authority, wrong authority.
    assert!(matches!(
        check_spl_token_transfer_strict(
            view(SOURCE_8AN, &source_data),
            view(ATA_9LR, &dest_data),
            &AUTHORITY_4TV,
            true,
            101,
            None
        ),
        Err(SplTokenStateError::InsufficientFunds { .. })
    ));
    assert_eq!(
        check_spl_token_transfer_strict(
            view(SOURCE_8AN, &source_data),
            view(ATA_9LR, &dest_data),
            &AUTHORITY_4TV,
            false,
            1,
            None
        ),
        Err(SplTokenStateError::MissingSignature)
    );
    assert_eq!(
        check_spl_token_transfer_strict(
            view(SOURCE_8AN, &source_data),
            view(ATA_9LR, &dest_data),
            &OWNER_5LT,
            true,
            1,
            None
        ),
        Err(SplTokenStateError::AuthorityMismatch)
    );
    // Frozen destination, mint mismatch, wrong owner program.
    let frozen = token_account_data(MINT_AJ1, OWNER_5LT, 0, None, 0, 2);
    assert!(matches!(
        check_spl_token_transfer_strict(
            view(SOURCE_8AN, &source_data),
            view(ATA_9LR, &frozen),
            &AUTHORITY_4TV,
            true,
            1,
            None
        ),
        Err(SplTokenStateError::Frozen { .. })
    ));
    let other_mint = token_account_data(MINT_9QQ, OWNER_5LT, 0, None, 0, 1);
    assert_eq!(
        check_spl_token_transfer_strict(
            view(SOURCE_8AN, &source_data),
            view(ATA_9LR, &other_mint),
            &AUTHORITY_4TV,
            true,
            1,
            None
        ),
        Err(SplTokenStateError::MintMismatch)
    );
    let mut wrong_owner = view(SOURCE_8AN, &source_data);
    wrong_owner.owner_program = SYSTEM_PROGRAM_ID;
    assert!(matches!(
        check_spl_token_transfer_strict(
            wrong_owner,
            view(ATA_9LR, &dest_data),
            &AUTHORITY_4TV,
            true,
            1,
            None
        ),
        Err(SplTokenStateError::WrongOwner { .. })
    ));
    // Self-transfer validates and changes nothing.
    let effect = check_spl_token_transfer_strict(
        view(SOURCE_8AN, &source_data),
        view(SOURCE_8AN, &source_data),
        &AUTHORITY_4TV,
        true,
        100,
        None,
    )
    .unwrap();
    assert_eq!(effect.source_amount_after, 100);
    assert_eq!(effect.destination_amount_after, 100);
}

#[test]
fn ata_create_state_check_idempotent_vs_create_vs_wrong_account() {
    // Nothing there: would create (either instruction).
    for instruction in [
        AssociatedTokenInstruction::Create,
        AssociatedTokenInstruction::CreateIdempotent,
    ] {
        assert_eq!(
            check_associated_token_create_state(instruction, None, &OWNER_AMI, &MINT_9QQ),
            Ok(AssociatedTokenCreateOutcome::WouldCreate)
        );
    }
    // Expected account exists: idempotent no-op, plain create fails.
    let existing = token_account_data(MINT_9QQ, OWNER_AMI, 7, None, 0, 1);
    assert_eq!(
        check_associated_token_create_state(
            AssociatedTokenInstruction::CreateIdempotent,
            Some(view(ATA_4UR, &existing)),
            &OWNER_AMI,
            &MINT_9QQ,
        ),
        Ok(AssociatedTokenCreateOutcome::AlreadyExistsNoOp)
    );
    assert_eq!(
        check_associated_token_create_state(
            AssociatedTokenInstruction::Create,
            Some(view(ATA_4UR, &existing)),
            &OWNER_AMI,
            &MINT_9QQ,
        ),
        Err(SplTokenStateError::AlreadyExists)
    );
    // Wrong owner/mint at the address is never a no-op.
    let wrong = token_account_data(MINT_9QQ, OWNER_5LT, 7, None, 0, 1);
    assert_eq!(
        check_associated_token_create_state(
            AssociatedTokenInstruction::CreateIdempotent,
            Some(view(ATA_4UR, &wrong)),
            &OWNER_AMI,
            &MINT_9QQ,
        ),
        Err(SplTokenStateError::WrongExistingAccount)
    );
}
