//! Track 03/20: Associated Token Account create execution
//! semantics (`apply_associated_token_create_strict`), the most
//! common native/core shape in the nine saved Devnet bundles
//! with no state transition modelled (16 `CreateIdempotent`
//! instructions in 15 of 289 transactions; zero Vote/Stake/
//! Config/ALT/Secp instructions in the samples).
//!
//! These tests pin the pure transition only. Nothing here wires
//! ATA into pipeline/replay, so saved-sample coverage stays
//! 30/289: an honest 0-flip until that integration exists.

use shc_core::native_programs::{
    ASSOCIATED_TOKEN_COVERED_COMPUTE_UNIT_ALLOCATION, ASSOCIATED_TOKEN_NATIVE_MINT_ID,
    AssociatedTokenCreateApplied, AssociatedTokenCreateError, NativeAccountMeta,
    NativeAccountStateView, NativeParseError, SAVED_SAMPLES_ATA_INSTRUCTIONS,
    SAVED_SAMPLES_ATA_SOLE_CORE_TXS, SAVED_SAMPLES_ATA_TXS, SPL_TOKEN_ACCOUNT_BYTES,
    SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, SplTokenAccountState, SplTokenStateError,
    apply_associated_token_create_strict, associated_token_address,
};
use shc_core::rent_sysvar::RENT_SYSVAR_ID;

// Real sample keys (slot 533907253 tx4, the v1 sole-core ATA
// transaction): payer 8MeHtP2drAKZCTKk4Mja6qHu2tCLqoF66fr4WpRzYtkD,
// ATA 4ur8zXD8yxrhnZZntL6ZdKetHbD5rCThA3SbibgTbBwu, owner
// AMivvKEuNAe1Fpt64aADevAk1i38Shvf83D2BGa88vWL, mint
// 9QQwAmVjZmxjpAgE1HdfhFP5jiiUja9K6GV6UtosQY3a, bump 254.
const PAYER: [u8; 32] = [
    109, 75, 151, 2, 218, 138, 133, 237, 143, 67, 54, 183, 195, 17, 173, 241, 107, 149, 203, 22,
    18, 161, 210, 170, 145, 23, 175, 91, 173, 166, 197, 158,
];
const ATA: [u8; 32] = [
    58, 28, 210, 184, 92, 245, 178, 79, 0, 214, 219, 45, 235, 107, 149, 221, 17, 244, 110, 93, 35,
    3, 170, 65, 5, 8, 85, 177, 160, 233, 231, 40,
];
const OWNER: [u8; 32] = [
    139, 8, 53, 97, 71, 154, 5, 25, 22, 39, 55, 82, 67, 182, 105, 36, 251, 101, 174, 150, 15, 109,
    18, 214, 240, 57, 231, 21, 16, 48, 219, 1,
];
const MINT: [u8; 32] = [
    124, 220, 234, 140, 179, 115, 95, 84, 113, 103, 209, 171, 73, 53, 222, 101, 210, 108, 128, 73,
    23, 80, 193, 83, 175, 236, 92, 149, 220, 232, 92, 169,
];
// Slot 533907253 tx7: payer == owner
// 5LTCQsmPwnJoeMDk5RXvjPNv58a5JdxqRp82ALq21onL, ATA
// 9LrBdCNxDo4y3oB4ugbTv1nfjcPpUVxn9VTqPdwVp2fV, mint
// Aj1qyqJRvi7VFdCriNvLiiCvjkLW3pTRgFCKSyGtAbsk, bump 255.
const OWNER_PAYER: [u8; 32] = [
    64, 106, 103, 98, 19, 117, 205, 62, 106, 183, 56, 216, 44, 133, 114, 108, 39, 165, 100, 68,
    197, 236, 33, 240, 70, 241, 7, 138, 240, 150, 170, 13,
];
const ATA2: [u8; 32] = [
    123, 243, 36, 114, 175, 249, 224, 253, 61, 189, 236, 59, 237, 207, 91, 230, 195, 168, 60, 203,
    13, 229, 7, 0, 205, 223, 176, 14, 37, 194, 188, 180,
];
const MINT2: [u8; 32] = [
    144, 124, 135, 251, 31, 161, 158, 150, 151, 169, 163, 17, 22, 230, 151, 7, 10, 241, 199, 187,
    83, 45, 118, 125, 216, 95, 1, 238, 27, 164, 88, 191,
];

const RATE: u64 = 6_960; // pre-SIMD-0437 lamports per byte
const MINIMUM: u64 = 2_039_280; // (128 + 165) * 6_960

fn meta(pubkey: [u8; 32], signer: bool, writable: bool) -> NativeAccountMeta {
    NativeAccountMeta::new(pubkey, signer, writable)
}

fn accounts() -> [NativeAccountMeta; 6] {
    [
        meta(PAYER, true, true),
        meta(ATA, false, true),
        meta(OWNER, false, false),
        meta(MINT, false, false),
        meta(SYSTEM_PROGRAM_ID, false, false),
        meta(SPL_TOKEN_PROGRAM_ID, false, false),
    ]
}

fn view<'a>(owner_program: [u8; 32], lamports: u64, data: &'a [u8]) -> NativeAccountStateView<'a> {
    NativeAccountStateView {
        owner_program,
        lamports,
        data,
    }
}

fn funded_payer(lamports: u64) -> NativeAccountStateView<'static> {
    view(SYSTEM_PROGRAM_ID, lamports, &[])
}

fn mint_data() -> [u8; 82] {
    let mut data = [0u8; 82];
    data[44] = 6; // decimals
    data[45] = 1; // initialized
    data
}

fn token_account_data(owner: [u8; 32], mint: [u8; 32], amount: u64, state: u8) -> [u8; 165] {
    let mut data = [0u8; 165];
    data[0..32].copy_from_slice(&mint);
    data[32..64].copy_from_slice(&owner);
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    data[108] = state;
    data
}

#[test]
fn sample_accounting_and_bounds_are_exact_not_overstated() {
    assert_eq!(SAVED_SAMPLES_ATA_INSTRUCTIONS, 16);
    assert_eq!(SAVED_SAMPLES_ATA_TXS, 15);
    // Ceiling before CU/pre-state gates; one of the two sole-core
    // transactions has a 12,669 CU limit, below this bound.
    assert_eq!(SAVED_SAMPLES_ATA_SOLE_CORE_TXS, 2);
    assert_eq!(ASSOCIATED_TOKEN_COVERED_COMPUTE_UNIT_ALLOCATION, 200_000);
    assert_eq!(
        ASSOCIATED_TOKEN_NATIVE_MINT_ID,
        shc_core::token_program::NATIVE_MINT_ID
    );
}

#[test]
fn create_absent_account_charges_exact_rent_and_initializes() {
    let mint = mint_data();
    let effect = apply_associated_token_create_strict(
        &[1],
        &accounts(),
        funded_payer(10_000_000_000),
        None,
        view(SPL_TOKEN_PROGRAM_ID, 1_461_600, &mint),
        RATE,
    )
    .unwrap();
    assert_eq!(effect.outcome, AssociatedTokenCreateApplied::Created);
    assert_eq!(effect.bump, 254);
    assert_eq!(effect.rent_exempt_minimum, Some(MINIMUM));
    assert_eq!(effect.lamports_charged_to_payer, MINIMUM);
    assert_eq!(effect.payer_lamports_after, 10_000_000_000 - MINIMUM);
    assert_eq!(effect.associated_lamports_after, MINIMUM);
    assert_eq!(effect.associated_owner_program_after, SPL_TOKEN_PROGRAM_ID);
    let state = SplTokenAccountState::parse("ata", &effect.associated_data_after).unwrap();
    assert_eq!(state.mint, MINT);
    assert_eq!(state.owner, OWNER);
    assert_eq!(state.amount, 0);
    assert_eq!(state.state, 1);
    assert_eq!(state.delegate, None);
    assert_eq!(state.is_native, None);
    assert_eq!(state.delegated_amount, 0);
    assert_eq!(state.close_authority, None);
    // Every byte outside mint/owner/state is zero.
    assert!(
        effect.associated_data_after[64..108]
            .iter()
            .all(|b| *b == 0)
    );
    assert!(effect.associated_data_after[109..].iter().all(|b| *b == 0));
}

#[test]
fn payer_equals_owner_sample_shape_creates() {
    let accounts = [
        meta(OWNER_PAYER, true, true),
        meta(ATA2, false, true),
        meta(OWNER_PAYER, true, true),
        meta(MINT2, false, false),
        meta(SYSTEM_PROGRAM_ID, false, false),
        meta(SPL_TOKEN_PROGRAM_ID, false, false),
    ];
    let mint = mint_data();
    let effect = apply_associated_token_create_strict(
        &[1],
        &accounts,
        funded_payer(MINIMUM),
        None,
        view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
        RATE,
    )
    .unwrap();
    assert_eq!(effect.bump, 255);
    assert_eq!(effect.payer_lamports_after, 0);
}

#[test]
fn idempotent_noop_reads_neither_payer_mint_nor_rent() {
    // Canonical returns before rent/mint/payer: a broke
    // non-system payer, an absent mint account, and an
    // overflowing rent rate cannot fail the no-op, and the
    // existing bytes (balance, frozen state) are untouched.
    for state_byte in [1u8, 2] {
        let existing = token_account_data(OWNER, MINT, 12_345, state_byte);
        let effect = apply_associated_token_create_strict(
            &[1],
            &accounts(),
            view([9; 32], 0, &[7; 40]),
            Some(view(SPL_TOKEN_PROGRAM_ID, MINIMUM + 5, &existing)),
            view(SYSTEM_PROGRAM_ID, 0, &[]),
            u64::MAX,
        )
        .unwrap();
        assert_eq!(
            effect.outcome,
            AssociatedTokenCreateApplied::AlreadyExistsNoOp
        );
        assert_eq!(effect.rent_exempt_minimum, None);
        assert_eq!(effect.lamports_charged_to_payer, 0);
        assert_eq!(effect.payer_lamports_after, 0);
        assert_eq!(effect.associated_lamports_after, MINIMUM + 5);
        assert_eq!(effect.associated_data_after, existing);
    }
}

#[test]
fn existing_wrong_account_is_never_a_noop() {
    let mint = mint_data();
    let good = token_account_data(OWNER, MINT, 0, 1);
    // Non-idempotent create over the exact account: AlreadyExists,
    // for both the [0] and legacy empty-data encodings.
    for data in [&[0u8][..], &[][..]] {
        assert_eq!(
            apply_associated_token_create_strict(
                data,
                &accounts(),
                funded_payer(MINIMUM),
                Some(view(SPL_TOKEN_PROGRAM_ID, MINIMUM, &good)),
                view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
                RATE,
            ),
            Err(AssociatedTokenCreateError::State(
                SplTokenStateError::AlreadyExists
            ))
        );
    }
    let wrong_owner = token_account_data(PAYER, MINT, 0, 1);
    let wrong_mint = token_account_data(OWNER, MINT2, 0, 1);
    let uninitialized = token_account_data(OWNER, MINT, 0, 0);
    let cases: [([u8; 32], &[u8]); 6] = [
        (SPL_TOKEN_PROGRAM_ID, &wrong_owner),
        (SPL_TOKEN_PROGRAM_ID, &wrong_mint),
        (SPL_TOKEN_PROGRAM_ID, &uninitialized),
        (SPL_TOKEN_PROGRAM_ID, &good[..164]),
        ([9; 32], &good),
        (SYSTEM_PROGRAM_ID, &[1, 2, 3]),
    ];
    for (owner_program, data) in cases {
        assert_eq!(
            apply_associated_token_create_strict(
                &[1],
                &accounts(),
                funded_payer(MINIMUM),
                Some(view(owner_program, MINIMUM, data)),
                view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
                RATE,
            ),
            Err(AssociatedTokenCreateError::State(
                SplTokenStateError::WrongExistingAccount
            )),
            "owner {owner_program:?} data len {}",
            data.len()
        );
    }
    // Token-owned but empty (allocated, never initialized by a
    // squatter) is wrong-existing, not creatable.
    assert_eq!(
        apply_associated_token_create_strict(
            &[1],
            &accounts(),
            funded_payer(MINIMUM),
            Some(view(SPL_TOKEN_PROGRAM_ID, MINIMUM, &[])),
            view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
            RATE,
        ),
        Err(AssociatedTokenCreateError::State(
            SplTokenStateError::WrongExistingAccount
        ))
    );
}

#[test]
fn prefunded_account_is_topped_up_by_exact_shortfall_only() {
    let mint = mint_data();
    // Partially pre-funded: payer covers only the shortfall.
    let effect = apply_associated_token_create_strict(
        &[1],
        &accounts(),
        funded_payer(10_000_000),
        Some(view(SYSTEM_PROGRAM_ID, 1_000_000, &[])),
        view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
        RATE,
    )
    .unwrap();
    assert_eq!(effect.lamports_charged_to_payer, MINIMUM - 1_000_000);
    assert_eq!(effect.associated_lamports_after, MINIMUM);
    // At/above target: no transfer CPI, so even a broke
    // non-system payer succeeds and the excess is kept, never
    // refunded.
    for prefunded in [MINIMUM, MINIMUM + 777] {
        let effect = apply_associated_token_create_strict(
            &[0],
            &accounts(),
            view([9; 32], 0, &[]),
            Some(view(SYSTEM_PROGRAM_ID, prefunded, &[])),
            view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
            RATE,
        )
        .unwrap();
        assert_eq!(effect.lamports_charged_to_payer, 0);
        assert_eq!(effect.associated_lamports_after, prefunded);
        let state = SplTokenAccountState::parse("ata", &effect.associated_data_after).unwrap();
        assert_eq!(state.amount, 0);
    }
}

#[test]
fn payer_funding_errors_are_exact_and_precede_mint_errors() {
    let mint = mint_data();
    // One lamport short: exact available/required, and this
    // surfaces before the (also bad) mint, matching canonical
    // funding-CPI-first order.
    assert_eq!(
        apply_associated_token_create_strict(
            &[1],
            &accounts(),
            funded_payer(MINIMUM - 1),
            None,
            view(SYSTEM_PROGRAM_ID, 0, &[]),
            RATE,
        ),
        Err(AssociatedTokenCreateError::PayerInsufficientLamports {
            available: MINIMUM - 1,
            required: MINIMUM,
        })
    );
    // Non-system payer that must fund.
    assert_eq!(
        apply_associated_token_create_strict(
            &[1],
            &accounts(),
            view(SPL_TOKEN_PROGRAM_ID, MINIMUM, &[]),
            None,
            view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
            RATE,
        ),
        Err(AssociatedTokenCreateError::PayerNotSystemOwned)
    );
    // Sufficient payer, bad mint variants: wrong owner,
    // uninitialized, wrong length.
    let mut uninit = mint_data();
    uninit[45] = 0;
    for (owner_program, data, want) in [
        (
            SYSTEM_PROGRAM_ID,
            &mint[..],
            SplTokenStateError::WrongOwner { role: "mint" },
        ),
        (
            SPL_TOKEN_PROGRAM_ID,
            &uninit[..],
            SplTokenStateError::Uninitialized { role: "mint" },
        ),
        (
            SPL_TOKEN_PROGRAM_ID,
            &mint[..81],
            SplTokenStateError::WrongDataLen {
                role: "mint",
                expected: 82,
                len: 81,
            },
        ),
    ] {
        assert_eq!(
            apply_associated_token_create_strict(
                &[1],
                &accounts(),
                funded_payer(MINIMUM),
                None,
                view(owner_program, 0, data),
                RATE,
            ),
            Err(AssociatedTokenCreateError::State(want))
        );
    }
}

#[test]
fn native_mint_records_reserve_and_amount_above_it() {
    let (ata, _) = associated_token_address(&OWNER, &ASSOCIATED_TOKEN_NATIVE_MINT_ID).unwrap();
    let accounts = [
        meta(PAYER, true, true),
        meta(ata, false, true),
        meta(OWNER, false, false),
        meta(ASSOCIATED_TOKEN_NATIVE_MINT_ID, false, false),
        meta(SYSTEM_PROGRAM_ID, false, false),
        meta(SPL_TOKEN_PROGRAM_ID, false, false),
    ];
    let mint = mint_data();
    let effect = apply_associated_token_create_strict(
        &[1],
        &accounts,
        funded_payer(MINIMUM),
        None,
        view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
        RATE,
    )
    .unwrap();
    let state = SplTokenAccountState::parse("ata", &effect.associated_data_after).unwrap();
    assert_eq!(state.is_native, Some(MINIMUM));
    assert_eq!(state.amount, 0);
    // Pre-funded excess becomes wrapped-SOL amount, payer pays 0.
    let effect = apply_associated_token_create_strict(
        &[1],
        &accounts,
        view([9; 32], 0, &[]),
        Some(view(SYSTEM_PROGRAM_ID, 2_500_000, &[])),
        view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
        RATE,
    )
    .unwrap();
    assert_eq!(effect.lamports_charged_to_payer, 0);
    let state = SplTokenAccountState::parse("ata", &effect.associated_data_after).unwrap();
    assert_eq!(state.is_native, Some(MINIMUM));
    assert_eq!(state.amount, 2_500_000 - MINIMUM);
}

#[test]
fn rent_rate_is_caller_supplied_including_zero_and_overflow() {
    let mint = mint_data();
    // SIMD-0437 step rate: (128 + 165) * 5_080.
    let effect = apply_associated_token_create_strict(
        &[1],
        &accounts(),
        funded_payer(10_000_000),
        None,
        view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
        5_080,
    )
    .unwrap();
    assert_eq!(effect.rent_exempt_minimum, Some(1_488_440));
    assert_eq!(effect.lamports_charged_to_payer, 1_488_440);
    // Zero rate: minimum 0, but canonical funds max(minimum, 1).
    let effect = apply_associated_token_create_strict(
        &[1],
        &accounts(),
        funded_payer(10),
        None,
        view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
        0,
    )
    .unwrap();
    assert_eq!(effect.rent_exempt_minimum, Some(0));
    assert_eq!(effect.lamports_charged_to_payer, 1);
    assert_eq!(effect.associated_lamports_after, 1);
    // Overflowing rate on the create path is an error, never a
    // wrapped/saturated minimum.
    assert_eq!(
        apply_associated_token_create_strict(
            &[1],
            &accounts(),
            funded_payer(u64::MAX),
            None,
            view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
            u64::MAX,
        ),
        Err(AssociatedTokenCreateError::RentOverflow {
            lamports_per_byte: u64::MAX
        })
    );
}

#[test]
fn shape_attacks_are_refused_before_any_state_is_read() {
    let mint = mint_data();
    let payer = funded_payer(MINIMUM);
    let mint_view = view(SPL_TOKEN_PROGRAM_ID, 0, &mint);
    // Wrong PDA.
    let mut bad = accounts();
    bad[1] = meta([7; 32], false, true);
    assert!(matches!(
        apply_associated_token_create_strict(&[1], &bad, payer, None, mint_view, RATE),
        Err(AssociatedTokenCreateError::Shape(
            NativeParseError::PdaMismatch { .. }
        ))
    ));
    // Other token program pinned out (Token-2022 not modelled).
    let mut bad = accounts();
    bad[5] = meta([9; 32], false, false);
    assert!(matches!(
        apply_associated_token_create_strict(&[1], &bad, payer, None, mint_view, RATE),
        Err(AssociatedTokenCreateError::Shape(
            NativeParseError::AccountMismatch { .. }
        ))
    ));
    // Payer not signer / ATA not writable.
    let mut bad = accounts();
    bad[0] = meta(PAYER, false, true);
    assert!(
        apply_associated_token_create_strict(&[1], &bad, payer, None, mint_view, RATE).is_err()
    );
    let mut bad = accounts();
    bad[1] = meta(ATA, false, false);
    assert!(
        apply_associated_token_create_strict(&[1], &bad, payer, None, mint_view, RATE).is_err()
    );
    // Account count and data shape.
    assert!(
        apply_associated_token_create_strict(&[1], &accounts()[..5], payer, None, mint_view, RATE)
            .is_err()
    );
    for data in [&[1u8, 0][..], &[3][..], &[1, 1, 1][..]] {
        assert!(
            apply_associated_token_create_strict(data, &accounts(), payer, None, mint_view, RATE)
                .is_err()
        );
    }
    // Legacy seventh rent sysvar accepted only when pinned exact.
    let mut seven = accounts().to_vec();
    seven.push(meta(RENT_SYSVAR_ID, false, false));
    assert!(
        apply_associated_token_create_strict(&[1], &seven, payer, None, mint_view, RATE).is_ok()
    );
    seven[6] = meta([8; 32], false, false);
    assert!(
        apply_associated_token_create_strict(&[1], &seven, payer, None, mint_view, RATE).is_err()
    );
    // Payer is the ATA itself.
    let mut bad = accounts();
    bad[0] = meta(ATA, true, true);
    bad[1] = meta(ATA, true, true);
    assert_eq!(
        apply_associated_token_create_strict(&[1], &bad, payer, None, mint_view, RATE),
        Err(AssociatedTokenCreateError::PayerIsAssociatedAccount)
    );
}

#[test]
fn recover_nested_is_shape_validated_then_refused_not_approximated() {
    let wallet = OWNER;
    let (owner_ata, _) = associated_token_address(&wallet, &MINT).unwrap();
    let (dest_ata, _) = associated_token_address(&wallet, &MINT2).unwrap();
    let (nested_ata, _) = associated_token_address(&owner_ata, &MINT2).unwrap();
    let accounts = [
        meta(nested_ata, false, true),
        meta(MINT2, false, false),
        meta(dest_ata, false, true),
        meta(owner_ata, false, false),
        meta(MINT, false, false),
        meta(wallet, true, false),
        meta(SPL_TOKEN_PROGRAM_ID, false, false),
    ];
    let mint = mint_data();
    assert_eq!(
        apply_associated_token_create_strict(
            &[2],
            &accounts,
            funded_payer(MINIMUM),
            None,
            view(SPL_TOKEN_PROGRAM_ID, 0, &mint),
            RATE,
        ),
        Err(AssociatedTokenCreateError::RecoverNestedNotModelled)
    );
    assert_eq!(SPL_TOKEN_ACCOUNT_BYTES, 165);
}
