//! Native regression tests for three
//! native/token layer divergences.
//!
//! 1. Canonical SPL Token multisig form — authority is a
//!    multisig account that cannot sign itself, distinct
//!    trailing signers do — was rejected by
//!    `validate_spl_token_accounts_strict` (the positional spec
//!    required the authority signature unconditionally) while
//!    `token_program::token_covered_shape` accepted it. The two
//!    shape layers must agree.
//! 2. Owner-approved-as-own-delegate: canonical SPL Token (and
//!    `token_program` execution) take the delegate path first,
//!    so the delegated amount bounds the transfer and is
//!    decremented/cleared. `check_spl_token_transfer_strict`
//!    took the unbounded owner path first and disagreed.
//! 3. `apply_token` enforced no account-count bound, so a direct
//!    caller could execute outside the covered shape — e.g. a
//!    multisig threshold met only by a 12th trailing signer.

use shc_core::native_programs::{
    NativeAccountMeta, NativeParseError, SPL_TOKEN_PROGRAM_ID, SplTokenAccountView,
    SplTokenInstruction, SplTokenStateError, check_spl_token_transfer_strict,
    validate_spl_token_accounts_strict,
};
use shc_core::system_program::{Account, AccountMap, AccountMeta, RentParams};
use shc_core::token_program::{TokenError, apply_token, token_covered_shape};

fn key(seed: u8) -> [u8; 32] {
    [seed; 32]
}

const MINT: [u8; 32] = [9; 32];
const SOURCE: [u8; 32] = [1; 32];
const DEST: [u8; 32] = [2; 32];
const OWNER: [u8; 32] = [3; 32];
const MULTISIG: [u8; 32] = [30; 32];

fn transfer_data(amount: u64) -> Vec<u8> {
    let mut data = vec![3u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data
}

fn native_meta(pubkey: [u8; 32], is_signer: bool, is_writable: bool) -> NativeAccountMeta {
    NativeAccountMeta::new(pubkey, is_signer, is_writable)
}

/// Same accounts in both layers' meta types, asserting the two
/// shape validators agree on accept/reject.
fn assert_layers_agree(data: &[u8], accounts: &[NativeAccountMeta]) -> bool {
    let native_ok = validate_spl_token_accounts_strict(data, accounts).is_ok();
    let metas: Vec<AccountMeta> = accounts
        .iter()
        .map(|a| AccountMeta {
            id: a.pubkey,
            is_signer: a.is_signer,
            is_writable: a.is_writable,
        })
        .collect();
    let covered_ok = token_covered_shape(data, &metas).is_ok();
    assert_eq!(
        native_ok, covered_ok,
        "native strict and token covered shape disagree"
    );
    native_ok
}

#[test]
fn multisig_authority_shape_accepted_by_both_layers() {
    let data = transfer_data(100);
    // Canonical multisig form: authority (multisig account) does
    // not sign; two distinct trailing signers do.
    let multisig_form = vec![
        native_meta(SOURCE, false, true),
        native_meta(DEST, false, true),
        native_meta(MULTISIG, false, false),
        native_meta(key(31), true, false),
        native_meta(key(32), true, false),
    ];
    assert!(assert_layers_agree(&data, &multisig_form));
    assert_eq!(
        validate_spl_token_accounts_strict(&data, &multisig_form),
        Ok(SplTokenInstruction::Transfer { amount: 100 })
    );

    // Non-signing authority with no trailing signers: rejected.
    assert!(!assert_layers_agree(&data, &multisig_form[..3]));
    // Trailing non-signer does not rescue a non-signing authority.
    let mut bad = multisig_form.clone();
    bad[3].is_signer = false;
    bad.truncate(4);
    assert!(!assert_layers_agree(&data, &bad));
    // Duplicate trailing signer: rejected.
    let mut dup = multisig_form.clone();
    dup[4].pubkey = key(31);
    assert!(!assert_layers_agree(&data, &dup));
    // Twelve trailing signers exceed the multisig maximum.
    let mut many = multisig_form[..3].to_vec();
    for seed in 40..52u8 {
        many.push(native_meta(key(seed), true, false));
    }
    assert!(!assert_layers_agree(&data, &many));
    // Ordinary signing authority, with or without trailing
    // signers, still accepted (pre-existing behaviour).
    let mut signing = multisig_form.clone();
    signing[2] = native_meta(OWNER, true, false);
    assert!(assert_layers_agree(&data, &signing));
    assert!(assert_layers_agree(&data, &signing[..3]));

    // Revoke (authority-bearing, 2 pinned) multisig form.
    let revoke = vec![5u8];
    let revoke_accounts = vec![
        native_meta(SOURCE, false, true),
        native_meta(MULTISIG, false, false),
        native_meta(key(31), true, false),
    ];
    assert!(assert_layers_agree(&revoke, &revoke_accounts));

    // Non-authority instructions take exactly their pinned list:
    // SyncNative with a trailing signer is rejected by both.
    let sync = vec![17u8];
    let sync_accounts = vec![
        native_meta(SOURCE, false, true),
        native_meta(key(31), true, false),
    ];
    assert!(!assert_layers_agree(&sync, &sync_accounts));
    assert!(assert_layers_agree(&sync, &sync_accounts[..1]));
}

fn token_data(
    mint: [u8; 32],
    owner: [u8; 32],
    amount: u64,
    delegate: Option<[u8; 32]>,
    delegated_amount: u64,
    is_native_reserve: Option<u64>,
) -> Vec<u8> {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(&mint);
    data[32..64].copy_from_slice(&owner);
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    if let Some(delegate) = delegate {
        data[72..76].copy_from_slice(&1u32.to_le_bytes());
        data[76..108].copy_from_slice(&delegate);
    }
    data[108] = 1;
    if let Some(reserve) = is_native_reserve {
        data[109..113].copy_from_slice(&1u32.to_le_bytes());
        data[113..121].copy_from_slice(&reserve.to_le_bytes());
    }
    data[121..129].copy_from_slice(&delegated_amount.to_le_bytes());
    data
}

fn view<'a>(pubkey: [u8; 32], data: &'a [u8]) -> SplTokenAccountView<'a> {
    SplTokenAccountView {
        pubkey,
        owner_program: SPL_TOKEN_PROGRAM_ID,
        data,
    }
}

fn token_account(data: Vec<u8>, extra_lamports: u64) -> Account {
    Account {
        lamports: RentParams::CLASSIC
            .minimum_balance(data.len() as u64)
            .unwrap()
            + extra_lamports,
        owner: SPL_TOKEN_PROGRAM_ID,
        data,
        nonce: 0,
        version: 0,
    }
}

fn amount_of(map: &AccountMap, id: &[u8; 32]) -> u64 {
    u64::from_le_bytes(map[id].data[64..72].try_into().unwrap())
}

#[test]
fn owner_as_own_delegate_is_bounded_by_delegated_amount() {
    // Owner approved itself as delegate for 30 of its 1,000.
    let source_data = token_data(MINT, OWNER, 1_000, Some(OWNER), 30, None);
    let dest_data = token_data(MINT, key(4), 50, None, 0, None);

    // State-check layer: 40 exceeds the delegated amount even
    // though the authority is also the owner.
    assert_eq!(
        check_spl_token_transfer_strict(
            view(SOURCE, &source_data),
            view(DEST, &dest_data),
            &OWNER,
            true,
            40,
            None,
        ),
        Err(SplTokenStateError::InsufficientDelegatedAmount {
            available: 30,
            amount: 40,
        })
    );
    // Within the allowance: delegated amount is consumed.
    let effect = check_spl_token_transfer_strict(
        view(SOURCE, &source_data),
        view(DEST, &dest_data),
        &OWNER,
        true,
        30,
        None,
    )
    .unwrap();
    assert_eq!(effect.delegated_amount_after, Some(0));
    assert_eq!(effect.source_amount_after, 970);
    assert_eq!(effect.destination_amount_after, 80);

    // Execution layer agrees: 40 fails with no mutation, 30
    // succeeds and clears the delegate.
    let mut map = AccountMap::new();
    map.insert(SOURCE, token_account(source_data, 0));
    map.insert(DEST, token_account(dest_data, 0));
    let metas = [
        AccountMeta::writable(SOURCE),
        AccountMeta::writable(DEST),
        AccountMeta::readonly_signer(OWNER),
    ];
    assert_eq!(
        apply_token(
            &mut map,
            &metas,
            &SplTokenInstruction::Transfer { amount: 40 },
            RentParams::CLASSIC,
        ),
        Err(TokenError::InsufficientFunds {
            available: 30,
            amount: 40,
        })
    );
    assert_eq!(amount_of(&map, &SOURCE), 1_000);
    assert_eq!(amount_of(&map, &DEST), 50);

    apply_token(
        &mut map,
        &metas,
        &SplTokenInstruction::Transfer { amount: 30 },
        RentParams::CLASSIC,
    )
    .unwrap();
    assert_eq!(amount_of(&map, &SOURCE), 970);
    assert_eq!(amount_of(&map, &DEST), 80);
    // Delegate tag + key cleared, delegated amount zero.
    assert!(map[&SOURCE].data[72..108].iter().all(|b| *b == 0));
    assert_eq!(
        u64::from_le_bytes(map[&SOURCE].data[121..129].try_into().unwrap()),
        0
    );
}

fn multisig_data(m: u8, signers: &[[u8; 32]]) -> Vec<u8> {
    let mut data = vec![0u8; 355];
    data[0] = m;
    data[1] = signers.len() as u8;
    data[2] = 1;
    for (i, signer) in signers.iter().enumerate() {
        data[3 + i * 32..3 + (i + 1) * 32].copy_from_slice(signer);
    }
    data
}

#[test]
fn apply_token_enforces_covered_account_bound() {
    // Source owner is a 1-of-1 multisig naming key(31) only.
    let build = || {
        let mut map = AccountMap::new();
        map.insert(
            SOURCE,
            token_account(token_data(MINT, MULTISIG, 1_000, None, 0, None), 0),
        );
        map.insert(
            DEST,
            token_account(token_data(MINT, key(4), 0, None, 0, None), 0),
        );
        map.insert(MULTISIG, token_account(multisig_data(1, &[key(31)]), 0));
        map
    };
    let pinned = [
        AccountMeta::writable(SOURCE),
        AccountMeta::writable(DEST),
        AccountMeta::readonly(MULTISIG),
    ];

    // Named signer as the 12th trailing signer: outside the
    // covered shape, must not execute (and must not mutate).
    let mut map = build();
    let mut metas = pinned.to_vec();
    for seed in 40..51u8 {
        metas.push(AccountMeta::readonly_signer(key(seed)));
    }
    metas.push(AccountMeta::readonly_signer(key(31)));
    assert_eq!(
        apply_token(
            &mut map,
            &metas,
            &SplTokenInstruction::Transfer { amount: 10 },
            RentParams::CLASSIC,
        ),
        Err(TokenError::InvalidAccountData {
            role: "instruction accounts",
        })
    );
    assert_eq!(amount_of(&map, &SOURCE), 1_000);
    assert_eq!(amount_of(&map, &DEST), 0);

    // Named signer within the 11 trailing slots: executes.
    let mut map = build();
    let mut metas = pinned.to_vec();
    for seed in 40..50u8 {
        metas.push(AccountMeta::readonly_signer(key(seed)));
    }
    metas.push(AccountMeta::readonly_signer(key(31)));
    apply_token(
        &mut map,
        &metas,
        &SplTokenInstruction::Transfer { amount: 10 },
        RentParams::CLASSIC,
    )
    .unwrap();
    assert_eq!(amount_of(&map, &SOURCE), 990);
    assert_eq!(amount_of(&map, &DEST), 10);

    // Non-authority instruction with an extra account: rejected
    // with no mutation; exact list executes.
    let reserve = RentParams::CLASSIC.minimum_balance(165).unwrap();
    let mut map = AccountMap::new();
    map.insert(
        SOURCE,
        token_account(token_data(MINT, OWNER, 0, None, 0, Some(reserve)), 500),
    );
    let extra = [
        AccountMeta::writable(SOURCE),
        AccountMeta::readonly_signer(key(31)),
    ];
    assert_eq!(
        apply_token(
            &mut map,
            &extra,
            &SplTokenInstruction::SyncNative,
            RentParams::CLASSIC,
        ),
        Err(TokenError::InvalidAccountData {
            role: "instruction accounts",
        })
    );
    assert_eq!(amount_of(&map, &SOURCE), 0);
    apply_token(
        &mut map,
        &extra[..1],
        &SplTokenInstruction::SyncNative,
        RentParams::CLASSIC,
    )
    .unwrap();
    assert_eq!(amount_of(&map, &SOURCE), 500);

    // Sanity: the native shape error for the 12-signer form is a
    // count error, matching the execution bound above.
    let mut native_accounts = vec![
        native_meta(SOURCE, false, true),
        native_meta(DEST, false, true),
        native_meta(MULTISIG, false, false),
    ];
    for seed in 40..52u8 {
        native_accounts.push(native_meta(key(seed), true, false));
    }
    assert!(matches!(
        validate_spl_token_accounts_strict(&transfer_data(10), &native_accounts),
        Err(NativeParseError::AccountCount { .. })
    ));
}
