//! Native coverage expansion: classic SPL Token
//! InitializeMint[/2], InitializeMultisig[/2],
//! InitializeAccount2/3, and SetAuthority — exact decode,
//! positional shape, and state transition, plus the lifecycle
//! they unlock (init mint -> init account -> mint -> rotate
//! owner -> transfer; init multisig -> multisig-authorized
//! transfer). Stake/Vote gaps needing clock/epoch/stake-history
//! and ALT (already fully covered) are unchanged.

use shc_core::native_programs::{
    NativeAccountMeta, SPL_TOKEN_PROGRAM_ID, SplTokenAuthorityType, SplTokenInstruction,
    decode_spl_token_instruction, validate_spl_token_accounts_strict,
};
use shc_core::rent_sysvar::RENT_SYSVAR_ID;
use shc_core::system_program::{Account, AccountMap, AccountMeta, RentParams};
use shc_core::token_program::{TokenError, apply_token, token_covered_shape};

fn key(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn rent_min(data_len: usize) -> u64 {
    RentParams::CLASSIC
        .minimum_balance(data_len as u64)
        .unwrap()
}

fn blank(data_len: usize) -> Account {
    Account {
        lamports: rent_min(data_len),
        owner: SPL_TOKEN_PROGRAM_ID,
        data: vec![0u8; data_len],
        nonce: 0,
        version: 0,
    }
}

fn run(map: &mut AccountMap, data: &[u8], metas: &[AccountMeta]) -> Result<(), TokenError> {
    let ix = token_covered_shape(data, metas).expect("covered shape");
    apply_token(map, metas, &ix, RentParams::CLASSIC)
}

fn init_mint_data(
    disc: u8,
    decimals: u8,
    mint_auth: [u8; 32],
    freeze: Option<[u8; 32]>,
) -> Vec<u8> {
    let mut data = vec![disc, decimals];
    data.extend_from_slice(&mint_auth);
    match freeze {
        Some(f) => {
            data.push(1);
            data.extend_from_slice(&f);
        }
        None => data.push(0),
    }
    data
}

fn set_authority_data(authority_type: u8, new: Option<[u8; 32]>) -> Vec<u8> {
    let mut data = vec![6, authority_type];
    match new {
        Some(n) => {
            data.push(1);
            data.extend_from_slice(&n);
        }
        None => data.push(0),
    }
    data
}

const MINT: [u8; 32] = [10; 32];
const MINT_AUTH: [u8; 32] = [11; 32];
const FREEZE_AUTH: [u8; 32] = [12; 32];
const OWNER: [u8; 32] = [13; 32];
const ACCT: [u8; 32] = [14; 32];
const ACCT2: [u8; 32] = [15; 32];

fn map_with_mint() -> AccountMap {
    let mut map = AccountMap::new();
    map.insert(MINT, blank(82));
    run(
        &mut map,
        &init_mint_data(20, 6, MINT_AUTH, Some(FREEZE_AUTH)),
        &[AccountMeta::writable(MINT)],
    )
    .unwrap();
    map
}

#[test]
fn decode_exact_new_variants_and_reject_malformed() {
    assert_eq!(
        decode_spl_token_instruction(&init_mint_data(0, 9, MINT_AUTH, None)).unwrap(),
        SplTokenInstruction::InitializeMint {
            decimals: 9,
            mint_authority: MINT_AUTH,
            freeze_authority: None,
        }
    );
    assert_eq!(
        decode_spl_token_instruction(&init_mint_data(20, 0, MINT_AUTH, Some(FREEZE_AUTH)))
            .unwrap()
            .discriminant(),
        20
    );
    // COption tag other than 0/1, trailing bytes, truncation.
    let mut bad = init_mint_data(20, 6, MINT_AUTH, None);
    *bad.last_mut().unwrap() = 2;
    assert!(decode_spl_token_instruction(&bad).is_err());
    let mut trailing = init_mint_data(20, 6, MINT_AUTH, None);
    trailing.push(0);
    assert!(decode_spl_token_instruction(&trailing).is_err());
    assert!(decode_spl_token_instruction(&[0, 6, 1, 2]).is_err());
    assert!(decode_spl_token_instruction(&[2]).is_err());
    assert!(decode_spl_token_instruction(&[2, 2, 0]).is_err());
    assert_eq!(
        decode_spl_token_instruction(&[19, 2]).unwrap(),
        SplTokenInstruction::InitializeMultisig2 { m: 2 }
    );
    assert_eq!(
        decode_spl_token_instruction(&set_authority_data(3, None)).unwrap(),
        SplTokenInstruction::SetAuthority {
            authority_type: SplTokenAuthorityType::CloseAccount,
            new_authority: None,
        }
    );
    // Token-2022 authority types stay outside.
    assert!(decode_spl_token_instruction(&set_authority_data(4, None)).is_err());
    let mut acct3 = vec![18];
    acct3.extend_from_slice(&OWNER);
    assert_eq!(
        decode_spl_token_instruction(&acct3).unwrap(),
        SplTokenInstruction::InitializeAccount3 { owner: OWNER }
    );
}

#[test]
fn initialize_mint_and_mint2_exact_state_and_failures() {
    for (disc, metas) in [
        (
            0u8,
            vec![
                AccountMeta::writable(MINT),
                AccountMeta::readonly(RENT_SYSVAR_ID),
            ],
        ),
        (20u8, vec![AccountMeta::writable(MINT)]),
    ] {
        let mut map = AccountMap::new();
        map.insert(MINT, blank(82));
        run(
            &mut map,
            &init_mint_data(disc, 6, MINT_AUTH, Some(FREEZE_AUTH)),
            &metas,
        )
        .unwrap();
        let d = &map[&MINT].data;
        assert_eq!(&d[0..4], &1u32.to_le_bytes());
        assert_eq!(&d[4..36], &MINT_AUTH);
        assert_eq!(&d[36..44], &0u64.to_le_bytes(), "supply starts zero");
        assert_eq!(d[44], 6);
        assert_eq!(d[45], 1);
        assert_eq!(&d[50..82], &FREEZE_AUTH);
        // Second initialize fails, state unchanged.
        assert_eq!(
            run(&mut map, &init_mint_data(disc, 6, MINT_AUTH, None), &metas),
            Err(TokenError::AlreadyInUse)
        );
    }
    // Below rent exemption / wrong owner / wrong length / wrong rent pin.
    let mut map = AccountMap::new();
    let mut poor = blank(82);
    poor.lamports -= 1;
    map.insert(MINT, poor);
    assert!(matches!(
        run(
            &mut map,
            &init_mint_data(20, 6, MINT_AUTH, None),
            &[AccountMeta::writable(MINT)]
        ),
        Err(TokenError::NotRentExempt { .. })
    ));
    assert!(
        token_covered_shape(
            &init_mint_data(0, 6, MINT_AUTH, None),
            &[AccountMeta::writable(MINT), AccountMeta::readonly(key(99))]
        )
        .is_err()
    );
    // Extra account refused.
    assert!(
        token_covered_shape(
            &init_mint_data(20, 6, MINT_AUTH, None),
            &[AccountMeta::writable(MINT), AccountMeta::readonly(key(99))]
        )
        .is_err()
    );
}

#[test]
fn initialize_account2_and_3_owner_from_data() {
    for (disc, with_rent) in [(16u8, true), (18u8, false)] {
        let mut map = map_with_mint();
        map.insert(ACCT, blank(165));
        let mut data = vec![disc];
        data.extend_from_slice(&OWNER);
        let mut metas = vec![AccountMeta::writable(ACCT), AccountMeta::readonly(MINT)];
        if with_rent {
            metas.push(AccountMeta::readonly(RENT_SYSVAR_ID));
        }
        run(&mut map, &data, &metas).unwrap();
        let d = &map[&ACCT].data;
        assert_eq!(&d[0..32], &MINT);
        assert_eq!(&d[32..64], &OWNER);
        assert_eq!(d[108], 1);
        assert_eq!(run(&mut map, &data, &metas), Err(TokenError::AlreadyInUse));
    }
}

#[test]
fn initialize_multisig_then_multisig_authorized_transfer() {
    let multisig = key(20);
    let (s1, s2, s3) = (key(21), key(22), key(23));
    let mut map = map_with_mint();
    map.insert(multisig, blank(355));
    // Registered signer keys need not sign.
    let metas = [
        AccountMeta::writable(multisig),
        AccountMeta::readonly(s1),
        AccountMeta::readonly(s2),
        AccountMeta::readonly(s3),
    ];
    run(&mut map, &[19, 2], &metas).unwrap();
    let d = &map[&multisig].data;
    assert_eq!((d[0], d[1], d[2]), (2, 3, 1));
    assert_eq!(&d[3..35], &s1);
    assert_eq!(&d[67..99], &s3);
    assert!(d[99..].iter().all(|b| *b == 0));

    // m = 0 and m > n execution-fail; duplicate keys shape-refused.
    let mut map2 = AccountMap::new();
    map2.insert(multisig, blank(355));
    assert!(run(&mut map2, &[19, 0], &metas).is_err());
    assert!(run(&mut map2, &[19, 4], &metas).is_err());
    let dup = [
        AccountMeta::writable(multisig),
        AccountMeta::readonly(s1),
        AccountMeta::readonly(s1),
    ];
    assert!(token_covered_shape(&[19, 1], &dup).is_err());
    assert!(token_covered_shape(&[19, 1], &[AccountMeta::writable(multisig)]).is_err());
    // v1 form pins rent sysvar before signer keys.
    let v1 = [
        AccountMeta::writable(multisig),
        AccountMeta::readonly(RENT_SYSVAR_ID),
        AccountMeta::readonly(s1),
    ];
    let mut map3 = AccountMap::new();
    map3.insert(multisig, blank(355));
    run(&mut map3, &[2, 1], &v1).unwrap();

    // Lifecycle: account owned by the multisig, mint to it,
    // transfer out with 2 of 3 signers; 1 signer fails.
    map.insert(ACCT, blank(165));
    map.insert(ACCT2, blank(165));
    let mut init3 = vec![18];
    init3.extend_from_slice(&multisig);
    run(
        &mut map,
        &init3,
        &[AccountMeta::writable(ACCT), AccountMeta::readonly(MINT)],
    )
    .unwrap();
    let mut init3b = vec![18];
    init3b.extend_from_slice(&OWNER);
    run(
        &mut map,
        &init3b,
        &[AccountMeta::writable(ACCT2), AccountMeta::readonly(MINT)],
    )
    .unwrap();
    let mut mint_to = vec![7];
    mint_to.extend_from_slice(&500u64.to_le_bytes());
    run(
        &mut map,
        &mint_to,
        &[
            AccountMeta::writable(MINT),
            AccountMeta::writable(ACCT),
            AccountMeta::readonly_signer(MINT_AUTH),
        ],
    )
    .unwrap();
    let mut transfer = vec![3];
    transfer.extend_from_slice(&200u64.to_le_bytes());
    let one_signer = [
        AccountMeta::writable(ACCT),
        AccountMeta::writable(ACCT2),
        AccountMeta::readonly(multisig),
        AccountMeta::readonly_signer(s1),
    ];
    assert_eq!(
        run(&mut map, &transfer, &one_signer),
        Err(TokenError::MissingRequiredSignature)
    );
    let two_signers = [
        AccountMeta::writable(ACCT),
        AccountMeta::writable(ACCT2),
        AccountMeta::readonly(multisig),
        AccountMeta::readonly_signer(s1),
        AccountMeta::readonly_signer(s3),
    ];
    run(&mut map, &transfer, &two_signers).unwrap();
    assert_eq!(
        u64::from_le_bytes(map[&ACCT].data[64..72].try_into().unwrap()),
        300
    );
    assert_eq!(
        u64::from_le_bytes(map[&ACCT2].data[64..72].try_into().unwrap()),
        200
    );
}

#[test]
fn set_authority_all_four_types() {
    let mut map = map_with_mint();
    map.insert(ACCT, blank(165));
    let mut init3 = vec![18];
    init3.extend_from_slice(&OWNER);
    run(
        &mut map,
        &init3,
        &[AccountMeta::writable(ACCT), AccountMeta::readonly(MINT)],
    )
    .unwrap();

    // AccountOwner: wrong signer fails; owner rotates; clearing fails.
    let new_owner = key(30);
    assert_eq!(
        run(
            &mut map,
            &set_authority_data(2, Some(new_owner)),
            &[
                AccountMeta::writable(ACCT),
                AccountMeta::readonly_signer(key(99))
            ],
        ),
        Err(TokenError::OwnerMismatch)
    );
    assert!(
        run(
            &mut map,
            &set_authority_data(2, None),
            &[
                AccountMeta::writable(ACCT),
                AccountMeta::readonly_signer(OWNER)
            ],
        )
        .is_err()
    );
    run(
        &mut map,
        &set_authority_data(2, Some(new_owner)),
        &[
            AccountMeta::writable(ACCT),
            AccountMeta::readonly_signer(OWNER),
        ],
    )
    .unwrap();
    assert_eq!(&map[&ACCT].data[32..64], &new_owner);

    // CloseAccount: set then clear (authorized by close authority).
    let closer = key(31);
    run(
        &mut map,
        &set_authority_data(3, Some(closer)),
        &[
            AccountMeta::writable(ACCT),
            AccountMeta::readonly_signer(new_owner),
        ],
    )
    .unwrap();
    assert_eq!(&map[&ACCT].data[133..165], &closer);
    run(
        &mut map,
        &set_authority_data(3, None),
        &[
            AccountMeta::writable(ACCT),
            AccountMeta::readonly_signer(closer),
        ],
    )
    .unwrap();
    assert!(map[&ACCT].data[129..165].iter().all(|b| *b == 0));

    // FreezeAccount: rotate, then clear; cannot regain afterwards.
    run(
        &mut map,
        &set_authority_data(1, None),
        &[
            AccountMeta::writable(MINT),
            AccountMeta::readonly_signer(FREEZE_AUTH),
        ],
    )
    .unwrap();
    assert!(matches!(
        run(
            &mut map,
            &set_authority_data(1, Some(FREEZE_AUTH)),
            &[
                AccountMeta::writable(MINT),
                AccountMeta::readonly_signer(FREEZE_AUTH)
            ],
        ),
        Err(TokenError::AuthorityAbsent { .. })
    ));

    // MintTokens: clearing fixes supply; MintTo then fails.
    run(
        &mut map,
        &set_authority_data(0, None),
        &[
            AccountMeta::writable(MINT),
            AccountMeta::readonly_signer(MINT_AUTH),
        ],
    )
    .unwrap();
    let mut mint_to = vec![7];
    mint_to.extend_from_slice(&1u64.to_le_bytes());
    assert!(matches!(
        run(
            &mut map,
            &mint_to,
            &[
                AccountMeta::writable(MINT),
                AccountMeta::writable(ACCT),
                AccountMeta::readonly_signer(MINT_AUTH),
            ],
        ),
        Err(TokenError::AuthorityAbsent { .. })
    ));
    // Mint authority type against a token account (wrong length) fails.
    assert!(
        run(
            &mut map,
            &set_authority_data(0, Some(MINT_AUTH)),
            &[
                AccountMeta::writable(ACCT),
                AccountMeta::readonly_signer(new_owner)
            ],
        )
        .is_err()
    );
}

#[test]
fn strict_validator_agrees_on_new_shapes() {
    let meta =
        |id: [u8; 32], signer: bool, writable: bool| NativeAccountMeta::new(id, signer, writable);
    assert!(
        validate_spl_token_accounts_strict(
            &init_mint_data(20, 6, MINT_AUTH, None),
            &[meta(MINT, false, true)],
        )
        .is_ok()
    );
    assert!(
        validate_spl_token_accounts_strict(
            &[19, 2],
            &[meta(key(20), false, true), meta(key(21), false, false)],
        )
        .is_ok()
    );
    // No registered signer keys: refused.
    assert!(validate_spl_token_accounts_strict(&[19, 1], &[meta(key(20), false, true)]).is_err());
    // SetAuthority multisig form: authority need not sign with trailing signers.
    assert!(
        validate_spl_token_accounts_strict(
            &set_authority_data(2, Some(key(30))),
            &[
                meta(ACCT, false, true),
                meta(key(20), false, false),
                meta(key(21), true, false),
            ],
        )
        .is_ok()
    );
}
