//! Canonical SPL Token semantics hardening — native
//! (wrapped SOL) transfer/mint/burn rules, self-transfer,
//! SetAuthority dispatch, incinerator path, multisig counting,
//! initialize edge state, exact canonical error codes, and
//! overflow/adversarial cases. Every failure asserts no mutation.

use shc_core::native_programs::{SPL_TOKEN_PROGRAM_ID, SplTokenAuthorityType, SplTokenInstruction};
use shc_core::rent_sysvar::RENT_SYSVAR_ID;
use shc_core::system_program::{Account, AccountMap, AccountMeta, RentParams, SYSTEM_PROGRAM_ID};
use shc_core::token_program::{INCINERATOR_ID, NATIVE_MINT_ID, TokenError, apply_token};

fn key(seed: u8) -> [u8; 32] {
    [seed; 32]
}
fn rent_min(len: usize) -> u64 {
    RentParams::CLASSIC.minimum_balance(len as u64).unwrap()
}
fn acct(data: Vec<u8>) -> Account {
    Account {
        lamports: rent_min(data.len()),
        owner: SPL_TOKEN_PROGRAM_ID,
        data,
        nonce: 0,
        version: 0,
    }
}
#[allow(clippy::too_many_arguments)]
fn token_data(
    mint: [u8; 32],
    owner: [u8; 32],
    amount: u64,
    delegate: Option<[u8; 32]>,
    delegated: u64,
    state: u8,
    native_reserve: Option<u64>,
    close_authority: Option<[u8; 32]>,
) -> Vec<u8> {
    let mut d = vec![0u8; 165];
    d[0..32].copy_from_slice(&mint);
    d[32..64].copy_from_slice(&owner);
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    if let Some(delegate) = delegate {
        d[72..76].copy_from_slice(&1u32.to_le_bytes());
        d[76..108].copy_from_slice(&delegate);
    }
    d[108] = state;
    if let Some(reserve) = native_reserve {
        d[109..113].copy_from_slice(&1u32.to_le_bytes());
        d[113..121].copy_from_slice(&reserve.to_le_bytes());
    }
    d[121..129].copy_from_slice(&delegated.to_le_bytes());
    if let Some(close) = close_authority {
        d[129..133].copy_from_slice(&1u32.to_le_bytes());
        d[133..165].copy_from_slice(&close);
    }
    d
}
fn mint_data(
    mint_authority: Option<[u8; 32]>,
    supply: u64,
    decimals: u8,
    freeze_authority: Option<[u8; 32]>,
) -> Vec<u8> {
    let mut d = vec![0u8; 82];
    if let Some(a) = mint_authority {
        d[0..4].copy_from_slice(&1u32.to_le_bytes());
        d[4..36].copy_from_slice(&a);
    }
    d[36..44].copy_from_slice(&supply.to_le_bytes());
    d[44] = decimals;
    d[45] = 1;
    if let Some(a) = freeze_authority {
        d[46..50].copy_from_slice(&1u32.to_le_bytes());
        d[50..82].copy_from_slice(&a);
    }
    d
}
fn amount_of(map: &AccountMap, id: &[u8; 32]) -> u64 {
    u64::from_le_bytes(map[id].data[64..72].try_into().unwrap())
}
fn supply_of(map: &AccountMap, id: &[u8; 32]) -> u64 {
    u64::from_le_bytes(map[id].data[36..44].try_into().unwrap())
}
fn apply(
    map: &mut AccountMap,
    metas: &[AccountMeta],
    ix: &SplTokenInstruction,
) -> Result<(), TokenError> {
    apply_token(map, metas, ix, RentParams::CLASSIC)
}
fn fails_clean(
    map: &mut AccountMap,
    metas: &[AccountMeta],
    ix: &SplTokenInstruction,
) -> TokenError {
    let before = map.clone();
    let err = apply(map, metas, ix).unwrap_err();
    assert_eq!(*map, before, "failed instruction mutated state: {err}");
    err
}

const MINT: [u8; 32] = [10; 32];
const OWNER: [u8; 32] = [11; 32];
const OTHER: [u8; 32] = [12; 32];
const SRC: [u8; 32] = [13; 32];
const DST: [u8; 32] = [14; 32];
const DELEGATE: [u8; 32] = [15; 32];

fn base_map() -> AccountMap {
    let mut map = AccountMap::new();
    map.insert(MINT, acct(mint_data(Some(OWNER), 1_050, 6, Some(OWNER))));
    map.insert(
        SRC,
        acct(token_data(MINT, OWNER, 1_000, None, 0, 1, None, None)),
    );
    map.insert(
        DST,
        acct(token_data(MINT, OTHER, 50, None, 0, 1, None, None)),
    );
    map
}
fn native_map(src_amount: u64, dst_amount: u64) -> AccountMap {
    let reserve = rent_min(165);
    let mut map = AccountMap::new();
    map.insert(
        NATIVE_MINT_ID,
        acct(mint_data(Some(OWNER), u64::MAX, 9, Some(OWNER))),
    );
    let mut src = acct(token_data(
        NATIVE_MINT_ID,
        OWNER,
        src_amount,
        None,
        0,
        1,
        Some(reserve),
        None,
    ));
    src.lamports = reserve + src_amount;
    let mut dst = acct(token_data(
        NATIVE_MINT_ID,
        OTHER,
        dst_amount,
        None,
        0,
        1,
        Some(reserve),
        None,
    ));
    dst.lamports = reserve + dst_amount;
    map.insert(SRC, src);
    map.insert(DST, dst);
    map
}

#[test]
fn native_transfer_moves_lamports_and_mint_burn_reject_native() {
    let reserve = rent_min(165);
    let mut map = native_map(1_000, 50);
    apply(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::writable(DST),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::Transfer { amount: 400 },
    )
    .unwrap();
    assert_eq!(amount_of(&map, &SRC), 600);
    assert_eq!(amount_of(&map, &DST), 450);
    assert_eq!(map[&SRC].lamports, reserve + 600);
    assert_eq!(map[&DST].lamports, reserve + 450);

    // MintTo / Burn on native accounts: NativeNotSupported (10),
    // even with a mint authority present and exact decimals.
    let err = fails_clean(
        &mut map,
        &[
            AccountMeta::writable(NATIVE_MINT_ID),
            AccountMeta::writable(DST),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::MintToChecked {
            amount: 1,
            decimals: 9,
        },
    );
    assert_eq!(err.canonical_code(), Some(10));
    let err = fails_clean(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::writable(NATIVE_MINT_ID),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::BurnChecked {
            amount: 1,
            decimals: 9,
        },
    );
    assert_eq!(err.canonical_code(), Some(10));

    // Crafted native account whose lamports cannot cover the
    // transfer amount: Overflow, nothing moves.
    map.get_mut(&SRC).unwrap().lamports = 10;
    let err = fails_clean(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::writable(DST),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::Transfer { amount: 600 },
    );
    assert_eq!(err, TokenError::Overflow);
}

#[test]
fn self_transfer_validates_but_changes_nothing() {
    let mut map = base_map();
    map.insert(
        SRC,
        acct(token_data(
            MINT,
            OWNER,
            1_000,
            Some(DELEGATE),
            300,
            1,
            None,
            None,
        )),
    );
    let before = map.clone();
    // Delegate self-transfer: allowance NOT consumed.
    apply(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::writable(SRC),
            AccountMeta::readonly_signer(DELEGATE),
        ],
        &SplTokenInstruction::Transfer { amount: 300 },
    )
    .unwrap();
    assert_eq!(map, before);
    // Over allowance / over balance / wrong authority still fail.
    assert_eq!(
        fails_clean(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::writable(SRC),
                AccountMeta::readonly_signer(DELEGATE),
            ],
            &SplTokenInstruction::Transfer { amount: 301 },
        )
        .canonical_code(),
        Some(1)
    );
    assert_eq!(
        fails_clean(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::writable(SRC),
                AccountMeta::readonly_signer(key(99)),
            ],
            &SplTokenInstruction::Transfer { amount: 1 },
        ),
        TokenError::OwnerMismatch
    );
    // Zero transfer via delegate with zero allowance clears the
    // delegate (canonical delegated_amount == 0 rule).
    map.insert(
        SRC,
        acct(token_data(
            MINT,
            OWNER,
            1_000,
            Some(DELEGATE),
            0,
            1,
            None,
            None,
        )),
    );
    apply(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::writable(DST),
            AccountMeta::readonly_signer(DELEGATE),
        ],
        &SplTokenInstruction::Transfer { amount: 0 },
    )
    .unwrap();
    assert_eq!(map[&SRC].data[72..76], 0u32.to_le_bytes());
    assert_eq!(amount_of(&map, &SRC), 1_000);
}

#[test]
fn error_precedence_matches_canonical_order() {
    // Transfer: frozen before balance/mint; balance before mint
    // mismatch; mint mismatch before decimals; decimals before
    // authority.
    let mut map = base_map();
    map.insert(
        SRC,
        acct(token_data(key(40), OWNER, 5, None, 0, 2, None, None)),
    );
    let metas = [
        AccountMeta::writable(SRC),
        AccountMeta::writable(DST),
        AccountMeta::readonly_signer(key(99)),
    ];
    assert_eq!(
        fails_clean(
            &mut map,
            &metas,
            &SplTokenInstruction::Transfer { amount: 100 }
        )
        .canonical_code(),
        Some(17)
    );
    map.insert(
        SRC,
        acct(token_data(key(40), OWNER, 5, None, 0, 1, None, None)),
    );
    assert_eq!(
        fails_clean(
            &mut map,
            &metas,
            &SplTokenInstruction::Transfer { amount: 100 }
        )
        .canonical_code(),
        Some(1),
        "balance before mint mismatch"
    );
    assert_eq!(
        fails_clean(
            &mut map,
            &metas,
            &SplTokenInstruction::Transfer { amount: 5 }
        )
        .canonical_code(),
        Some(3)
    );
    // Checked: wrong mint key beats wrong decimals and bad signer.
    map.insert(
        SRC,
        acct(token_data(MINT, OWNER, 5, None, 0, 1, None, None)),
    );
    let checked = [
        AccountMeta::writable(SRC),
        AccountMeta::readonly(key(41)),
        AccountMeta::writable(DST),
        AccountMeta::readonly_signer(key(99)),
    ];
    assert_eq!(
        fails_clean(
            &mut map,
            &checked,
            &SplTokenInstruction::TransferChecked {
                amount: 1,
                decimals: 0
            },
        )
        .canonical_code(),
        Some(3)
    );
    let checked = [
        AccountMeta::writable(SRC),
        AccountMeta::readonly(MINT),
        AccountMeta::writable(DST),
        AccountMeta::readonly_signer(key(99)),
    ];
    assert_eq!(
        fails_clean(
            &mut map,
            &checked,
            &SplTokenInstruction::TransferChecked {
                amount: 1,
                decimals: 0
            },
        )
        .canonical_code(),
        Some(18),
        "decimals before authority"
    );
    // Freeze: already-frozen beats native/mint/authority.
    map.insert(
        SRC,
        acct(token_data(MINT, OWNER, 5, None, 0, 2, Some(1), None)),
    );
    assert_eq!(
        fails_clean(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::readonly(key(41)),
                AccountMeta::readonly_signer(key(99)),
            ],
            &SplTokenInstruction::FreezeAccount,
        )
        .canonical_code(),
        Some(13)
    );
    // Thaw of native frozen crafted account: NativeNotSupported.
    assert_eq!(
        fails_clean(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::readonly(MINT),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::ThawAccount,
        )
        .canonical_code(),
        Some(10)
    );
}

#[test]
fn set_authority_dispatch_frozen_and_rotation_clears() {
    let mut map = base_map();
    // Mint-type authority on a token account / account-type on a
    // mint: AuthorityTypeNotSupported (15), before authority.
    for (target, ty) in [
        (SRC, SplTokenAuthorityType::MintTokens),
        (SRC, SplTokenAuthorityType::FreezeAccount),
        (MINT, SplTokenAuthorityType::AccountOwner),
        (MINT, SplTokenAuthorityType::CloseAccount),
    ] {
        let err = fails_clean(
            &mut map,
            &[
                AccountMeta::writable(target),
                AccountMeta::readonly_signer(key(99)),
            ],
            &SplTokenInstruction::SetAuthority {
                authority_type: ty,
                new_authority: Some(OTHER),
            },
        );
        assert_eq!(err.canonical_code(), Some(15), "{ty:?} on {target:?}");
    }
    // Frozen account rejects owner rotation and close-authority.
    map.insert(
        SRC,
        acct(token_data(MINT, OWNER, 5, Some(DELEGATE), 7, 2, None, None)),
    );
    for ty in [
        SplTokenAuthorityType::AccountOwner,
        SplTokenAuthorityType::CloseAccount,
    ] {
        let err = fails_clean(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::SetAuthority {
                authority_type: ty,
                new_authority: Some(OTHER),
            },
        );
        assert_eq!(err.canonical_code(), Some(17));
    }
    // Owner rotation clears delegate + delegated amount; native
    // rotation also clears close authority.
    map.insert(
        SRC,
        acct(token_data(
            MINT,
            OWNER,
            5,
            Some(DELEGATE),
            7,
            1,
            Some(rent_min(165)),
            Some(key(50)),
        )),
    );
    apply(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::SetAuthority {
            authority_type: SplTokenAuthorityType::AccountOwner,
            new_authority: Some(OTHER),
        },
    )
    .unwrap();
    assert_eq!(&map[&SRC].data[32..64], &OTHER);
    assert!(map[&SRC].data[72..108].iter().all(|b| *b == 0));
    assert_eq!(
        u64::from_le_bytes(map[&SRC].data[121..129].try_into().unwrap()),
        0
    );
    assert!(map[&SRC].data[129..165].iter().all(|b| *b == 0));
    // Clearing owner: InvalidInstruction (12) after validation.
    let err = fails_clean(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::readonly_signer(OTHER),
        ],
        &SplTokenInstruction::SetAuthority {
            authority_type: SplTokenAuthorityType::AccountOwner,
            new_authority: None,
        },
    );
    assert_eq!(err.canonical_code(), Some(12));
    // Wrong-length target: InvalidArgument class (no custom code).
    map.insert(key(60), acct(vec![0u8; 100]));
    let err = fails_clean(
        &mut map,
        &[
            AccountMeta::writable(key(60)),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::SetAuthority {
            authority_type: SplTokenAuthorityType::AccountOwner,
            new_authority: Some(OTHER),
        },
    );
    assert_eq!(err.canonical_code(), None);
}

#[test]
fn incinerator_and_system_owner_burn_close() {
    for owner in [SYSTEM_PROGRAM_ID, INCINERATOR_ID] {
        let mut map = base_map();
        map.insert(
            SRC,
            acct(token_data(MINT, owner, 100, None, 0, 1, None, None)),
        );
        // Anyone may burn; no signer authority needed at all.
        apply(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::writable(MINT),
                AccountMeta::readonly(key(99)),
            ],
            &SplTokenInstruction::Burn { amount: 100 },
        )
        .unwrap();
        assert_eq!(amount_of(&map, &SRC), 0);
        assert_eq!(supply_of(&map, &MINT), 950);
        // Close only into the incinerator, without authority.
        let err = fails_clean(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::writable(key(61)),
                AccountMeta::readonly(key(99)),
            ],
            &SplTokenInstruction::CloseAccount,
        );
        assert_eq!(err.canonical_code(), None);
        let lamports = map[&SRC].lamports;
        apply(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::writable(INCINERATOR_ID),
                AccountMeta::readonly(key(99)),
            ],
            &SplTokenInstruction::CloseAccount,
        )
        .unwrap();
        assert_eq!(map[&INCINERATOR_ID].lamports, lamports);
        assert_eq!(map[&SRC].lamports, 0);
    }
}

#[test]
fn overflow_boundaries_never_wrap_or_mutate() {
    // Destination amount overflow.
    let mut map = base_map();
    map.insert(
        DST,
        acct(token_data(MINT, OTHER, u64::MAX, None, 0, 1, None, None)),
    );
    assert_eq!(
        fails_clean(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::writable(DST),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::Transfer { amount: 1 },
        ),
        TokenError::Overflow
    );
    // Mint supply overflow (destination has room).
    let mut map = base_map();
    map.insert(MINT, acct(mint_data(Some(OWNER), u64::MAX, 6, Some(OWNER))));
    assert_eq!(
        fails_clean(
            &mut map,
            &[
                AccountMeta::writable(MINT),
                AccountMeta::writable(DST),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::MintTo { amount: 1 },
        ),
        TokenError::Overflow
    );
    // Burn more than crafted supply: Overflow after balance pass.
    let mut map = base_map();
    map.insert(MINT, acct(mint_data(Some(OWNER), 10, 6, Some(OWNER))));
    assert_eq!(
        fails_clean(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::writable(MINT),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::Burn { amount: 100 },
        ),
        TokenError::Overflow
    );
    // Close lamport overflow at destination.
    let mut map = base_map();
    map.insert(
        SRC,
        acct(token_data(MINT, OWNER, 0, None, 0, 1, None, None)),
    );
    let mut rich = acct(vec![]);
    rich.owner = SYSTEM_PROGRAM_ID;
    rich.lamports = u64::MAX;
    map.insert(DST, rich);
    assert_eq!(
        fails_clean(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::writable(DST),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::CloseAccount,
        ),
        TokenError::Overflow
    );
    // Approve u64::MAX is legal (no balance check); delegate
    // transfer of full balance consumes exactly that much.
    let mut map = base_map();
    apply(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::readonly(DELEGATE),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::Approve { amount: u64::MAX },
    )
    .unwrap();
    apply(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::writable(DST),
            AccountMeta::readonly_signer(DELEGATE),
        ],
        &SplTokenInstruction::Transfer { amount: 1_000 },
    )
    .unwrap();
    assert_eq!(
        u64::from_le_bytes(map[&SRC].data[121..129].try_into().unwrap()),
        u64::MAX - 1_000
    );
    // Decimals boundaries 0 and 255 exact-match only.
    for decimals in [0u8, 255] {
        let mut map = base_map();
        map.insert(
            MINT,
            acct(mint_data(Some(OWNER), 1_050, decimals, Some(OWNER))),
        );
        apply(
            &mut map,
            &[
                AccountMeta::writable(SRC),
                AccountMeta::readonly(MINT),
                AccountMeta::writable(DST),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::TransferChecked {
                amount: 1,
                decimals,
            },
        )
        .unwrap();
        let wrong = decimals.wrapping_add(1);
        assert_eq!(
            fails_clean(
                &mut map,
                &[
                    AccountMeta::writable(SRC),
                    AccountMeta::readonly(MINT),
                    AccountMeta::writable(DST),
                    AccountMeta::readonly_signer(OWNER),
                ],
                &SplTokenInstruction::TransferChecked {
                    amount: 1,
                    decimals: wrong
                },
            ),
            TokenError::DecimalsMismatch {
                expected: wrong,
                actual: decimals
            }
        );
    }
}

#[test]
fn multisig_counting_canonical_edges() {
    let multisig = key(30);
    let (s1, s2) = (key(31), key(32));
    let mut map = base_map();
    map.insert(
        SRC,
        acct(token_data(MINT, multisig, 1_000, None, 0, 1, None, None)),
    );
    // Duplicate registered key: one presented signer counts for
    // both positions (2-of-2 with the same key twice).
    let mut ms = vec![0u8; 355];
    ms[0] = 2;
    ms[1] = 2;
    ms[2] = 1;
    ms[3..35].copy_from_slice(&s1);
    ms[35..67].copy_from_slice(&s1);
    map.insert(multisig, acct(ms));
    apply(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::writable(DST),
            AccountMeta::readonly(multisig),
            AccountMeta::readonly_signer(s1),
        ],
        &SplTokenInstruction::Transfer { amount: 10 },
    )
    .unwrap();
    assert_eq!(amount_of(&map, &SRC), 990);
    // Multisig authority signing itself does not bypass m-of-n.
    let err = fails_clean(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::writable(DST),
            AccountMeta::readonly_signer(multisig),
        ],
        &SplTokenInstruction::Transfer { amount: 10 },
    );
    assert_eq!(err, TokenError::MissingRequiredSignature);
    // Uninitialized multisig: UninitializedState (9).
    let mut ms = vec![0u8; 355];
    ms[0] = 1;
    ms[1] = 1;
    ms[3..35].copy_from_slice(&s1);
    map.insert(multisig, acct(ms));
    let err = fails_clean(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::writable(DST),
            AccountMeta::readonly(multisig),
            AccountMeta::readonly_signer(s1),
        ],
        &SplTokenInstruction::Transfer { amount: 10 },
    );
    assert_eq!(err.canonical_code(), Some(9));
    // Presented non-signer naming a position fails even when
    // another signer meets the threshold (direct-caller shape).
    let mut ms = vec![0u8; 355];
    ms[0] = 1;
    ms[1] = 2;
    ms[2] = 1;
    ms[3..35].copy_from_slice(&s1);
    ms[35..67].copy_from_slice(&s2);
    map.insert(multisig, acct(ms));
    let err = fails_clean(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::writable(DST),
            AccountMeta::readonly(multisig),
            AccountMeta::readonly_signer(s1),
            AccountMeta::readonly(s2),
        ],
        &SplTokenInstruction::Transfer { amount: 10 },
    );
    assert_eq!(err, TokenError::MissingRequiredSignature);
}

#[test]
fn initialize_edge_state_canonical() {
    // InitializeMint preserves pre-existing supply bytes.
    let mut map = AccountMap::new();
    let mut data = vec![0u8; 82];
    data[36..44].copy_from_slice(&777u64.to_le_bytes());
    map.insert(MINT, acct(data));
    apply(
        &mut map,
        &[AccountMeta::writable(MINT)],
        &SplTokenInstruction::InitializeMint2 {
            decimals: 6,
            mint_authority: OWNER,
            freeze_authority: None,
        },
    )
    .unwrap();
    assert_eq!(supply_of(&map, &MINT), 777);
    // Malformed COption tag beats AlreadyInUse.
    map.get_mut(&MINT).unwrap().data[0..4].copy_from_slice(&2u32.to_le_bytes());
    let err = fails_clean(
        &mut map,
        &[AccountMeta::writable(MINT)],
        &SplTokenInstruction::InitializeMint2 {
            decimals: 6,
            mint_authority: OWNER,
            freeze_authority: None,
        },
    );
    assert!(matches!(err, TokenError::InvalidAccountData { .. }));

    // InitializeAccount: native mint needs no mint account at
    // all; non-native invalid mint is InvalidMint (2), and a
    // non-token-owned mint is the owner-program error class.
    let mut map = AccountMap::new();
    let reserve = rent_min(165);
    let mut wrapped = acct(vec![0u8; 165]);
    wrapped.lamports = reserve + 42;
    map.insert(SRC, wrapped);
    apply(
        &mut map,
        &[
            AccountMeta::writable(SRC),
            AccountMeta::readonly(NATIVE_MINT_ID),
            AccountMeta::readonly(OWNER),
            AccountMeta::readonly(RENT_SYSVAR_ID),
        ],
        &SplTokenInstruction::InitializeAccount,
    )
    .unwrap();
    assert_eq!(amount_of(&map, &SRC), 42);

    let mut map = AccountMap::new();
    map.insert(SRC, acct(vec![0u8; 165]));
    map.insert(MINT, acct(vec![0u8; 82])); // uninitialized mint
    let err = fails_clean(
        &mut map,
        &[AccountMeta::writable(SRC), AccountMeta::readonly(MINT)],
        &SplTokenInstruction::InitializeAccount3 { owner: OWNER },
    );
    assert_eq!(err, TokenError::InvalidMint);
    assert_eq!(err.canonical_code(), Some(2));
    map.get_mut(&MINT).unwrap().owner = SYSTEM_PROGRAM_ID;
    let err = fails_clean(
        &mut map,
        &[AccountMeta::writable(SRC), AccountMeta::readonly(MINT)],
        &SplTokenInstruction::InitializeAccount3 { owner: OWNER },
    );
    assert!(matches!(err, TokenError::InvalidAccountData { .. }));

    // InitializeMultisig preserves signer slots at/after n.
    let multisig = key(30);
    let mut map = AccountMap::new();
    let mut data = vec![0u8; 355];
    data[99..131].copy_from_slice(&key(77));
    map.insert(multisig, acct(data));
    apply(
        &mut map,
        &[
            AccountMeta::writable(multisig),
            AccountMeta::readonly(key(31)),
        ],
        &SplTokenInstruction::InitializeMultisig2 { m: 1 },
    )
    .unwrap();
    assert_eq!(&map[&multisig].data[99..131], &key(77));
}

#[test]
fn sync_native_recomputes_reserve() {
    let reserve = rent_min(165);
    let mut map = native_map(500, 0);
    // Stale stored reserve is replaced by the current rent one.
    map.get_mut(&SRC).unwrap().data[113..121].copy_from_slice(&1u64.to_le_bytes());
    apply(
        &mut map,
        &[AccountMeta::writable(SRC)],
        &SplTokenInstruction::SyncNative,
    )
    .unwrap();
    assert_eq!(
        u64::from_le_bytes(map[&SRC].data[113..121].try_into().unwrap()),
        reserve
    );
    assert_eq!(amount_of(&map, &SRC), 500);
    // Lamports below reserve: Overflow, no mutation.
    map.get_mut(&SRC).unwrap().lamports = reserve - 1;
    assert_eq!(
        fails_clean(
            &mut map,
            &[AccountMeta::writable(SRC)],
            &SplTokenInstruction::SyncNative
        ),
        TokenError::Overflow
    );
    // Non-native: NonNativeNotSupported (19).
    let mut map = base_map();
    assert_eq!(
        fails_clean(
            &mut map,
            &[AccountMeta::writable(SRC)],
            &SplTokenInstruction::SyncNative
        )
        .canonical_code(),
        Some(19)
    );
}

#[test]
fn canonical_error_codes_table() {
    let cases: Vec<(TokenError, Option<u32>)> = vec![
        (TokenError::NotRentExempt { have: 0, need: 1 }, Some(0)),
        (
            TokenError::InsufficientFunds {
                available: 0,
                amount: 1,
            },
            Some(1),
        ),
        (TokenError::InvalidMint, Some(2)),
        (TokenError::MintMismatch, Some(3)),
        (TokenError::OwnerMismatch, Some(4)),
        (
            TokenError::AuthorityAbsent {
                detail: "mint has no mint authority (fixed supply)",
            },
            Some(5),
        ),
        (TokenError::AlreadyInUse, Some(6)),
        (
            TokenError::Uninitialized {
                role: "token account",
            },
            Some(9),
        ),
        (TokenError::NonNativeHasBalance, Some(11)),
        (TokenError::Overflow, Some(14)),
        (
            TokenError::AuthorityAbsent {
                detail: "mint has no freeze authority",
            },
            Some(16),
        ),
        (
            TokenError::AccountFrozen {
                role: "token account",
            },
            Some(17),
        ),
        (
            TokenError::DecimalsMismatch {
                expected: 9,
                actual: 6,
            },
            Some(18),
        ),
        (TokenError::MissingRequiredSignature, None),
        (
            TokenError::InvalidAccountData {
                role: "token account",
            },
            None,
        ),
        (TokenError::CloseIntoSelf, None),
    ];
    for (err, code) in cases {
        assert_eq!(err.canonical_code(), code, "{err:?}");
    }
}
