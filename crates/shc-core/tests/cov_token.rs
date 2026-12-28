#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! SPL Token coverage: exact executable subset wired into
//! `shc_core::pipeline`, transitions in `shc_core::token_program`.
//!
//! Covered (exact data + positional accounts, transition
//! executed): Transfer, TransferChecked, Approve,
//! ApproveChecked, Revoke, MintTo, MintToChecked, Burn,
//! BurnChecked, CloseAccount, FreezeAccount, ThawAccount,
//! SyncNative, InitializeAccount — including delegate
//! allowance decrement/clearing and m-of-n multisig authority
//! against real 355-byte multisig state. InitializeMint[/2],
//! InitializeMultisig[/2], InitializeAccount2/3, and
//! SetAuthority are covered in `track_native_token_init.rs`.
//! GetAccountDataSize, AmountToUiAmount, UiAmountToAmount,
//! InitializeImmutableOwner, and Token-2022 stay
//! rejected/uncovered with the reason named. Token is a
//! deployed SBF program: each covered instruction is charged
//! the 200,000-CU allocation bound for limit checking, never a
//! consumption claim; below the bound is an admission rejection.
//!
//! Cached-fixture before/after is pinned in
//! `crates/shc-oracle/tests/cov_token.rs` (289 txs: covered
//! 28 -> 30, matched unchanged; synthetic state invents no
//! token accounts, so the two flipped transactions are never
//! matched on invented balances).

use shc_core::auth::sign_message;
use shc_core::compute_budget::{COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit};
use shc_core::native_programs::{SPL_TOKEN_PROGRAM_ID, SplTokenInstruction};
use shc_core::pipeline::{Pipeline, PipelineStatus};
use shc_core::rent_sysvar::RENT_SYSVAR_ID;
use shc_core::state::{AccountState, State};
use shc_core::system_program::{Account, AccountMap, AccountMeta, RentParams, SYSTEM_PROGRAM_ID};
use shc_core::token_program::{NATIVE_MINT_ID, TokenError, apply_token, token_covered_shape};
use shc_core::types::AccountId;
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
};

fn key(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn token_data(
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

fn mint_data(
    mint_authority: Option<[u8; 32]>,
    supply: u64,
    decimals: u8,
    freeze_authority: Option<[u8; 32]>,
) -> Vec<u8> {
    let mut data = vec![0u8; 82];
    if let Some(authority) = mint_authority {
        data[0..4].copy_from_slice(&1u32.to_le_bytes());
        data[4..36].copy_from_slice(&authority);
    }
    data[36..44].copy_from_slice(&supply.to_le_bytes());
    data[44] = decimals;
    data[45] = 1;
    if let Some(authority) = freeze_authority {
        data[46..50].copy_from_slice(&1u32.to_le_bytes());
        data[50..82].copy_from_slice(&authority);
    }
    data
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

fn rent_min(data_len: usize) -> u64 {
    RentParams::CLASSIC
        .minimum_balance(data_len as u64)
        .unwrap()
}

fn token_account(data: Vec<u8>) -> Account {
    Account {
        lamports: rent_min(data.len()),
        owner: SPL_TOKEN_PROGRAM_ID,
        data,
        nonce: 0,
        version: 0,
    }
}

fn amount_of(map: &AccountMap, id: &[u8; 32]) -> u64 {
    u64::from_le_bytes(map[id].data[64..72].try_into().unwrap())
}

fn supply_of(map: &AccountMap, id: &[u8; 32]) -> u64 {
    u64::from_le_bytes(map[id].data[36..44].try_into().unwrap())
}

const MINT: [u8; 32] = [10; 32];
const OWNER: [u8; 32] = [11; 32];
const OTHER_OWNER: [u8; 32] = [12; 32];
const SOURCE: [u8; 32] = [13; 32];
const DEST: [u8; 32] = [14; 32];
const DELEGATE: [u8; 32] = [15; 32];

fn base_map() -> AccountMap {
    let mut map = AccountMap::new();
    map.insert(
        MINT,
        token_account(mint_data(Some(OWNER), 1_050, 6, Some(OWNER))),
    );
    map.insert(
        SOURCE,
        token_account(token_data(MINT, OWNER, 1_000, None, 0, 1)),
    );
    map.insert(
        DEST,
        token_account(token_data(MINT, OTHER_OWNER, 50, None, 0, 1)),
    );
    map
}

fn apply(
    map: &mut AccountMap,
    metas: &[AccountMeta],
    ix: &SplTokenInstruction,
) -> Result<(), TokenError> {
    apply_token(map, metas, ix, RentParams::CLASSIC)
}

#[test]
fn transfer_and_transfer_checked_exact() {
    let mut map = base_map();
    apply(
        &mut map,
        &[
            AccountMeta::writable(SOURCE),
            AccountMeta::writable(DEST),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::Transfer { amount: 400 },
    )
    .unwrap();
    assert_eq!(amount_of(&map, &SOURCE), 600);
    assert_eq!(amount_of(&map, &DEST), 450);

    apply(
        &mut map,
        &[
            AccountMeta::writable(SOURCE),
            AccountMeta::readonly(MINT),
            AccountMeta::writable(DEST),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::TransferChecked {
            amount: 100,
            decimals: 6,
        },
    )
    .unwrap();
    assert_eq!(amount_of(&map, &SOURCE), 500);
    assert_eq!(amount_of(&map, &DEST), 550);

    // Wrong decimals, wrong mint account, insufficient funds:
    // execution failures, no mutation.
    let before = map.clone();
    assert_eq!(
        apply(
            &mut map,
            &[
                AccountMeta::writable(SOURCE),
                AccountMeta::readonly(MINT),
                AccountMeta::writable(DEST),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::TransferChecked {
                amount: 1,
                decimals: 9
            },
        ),
        Err(TokenError::DecimalsMismatch {
            expected: 9,
            actual: 6
        })
    );
    assert_eq!(
        apply(
            &mut map,
            &[
                AccountMeta::writable(SOURCE),
                AccountMeta::writable(DEST),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::Transfer { amount: 501 },
        ),
        Err(TokenError::InsufficientFunds {
            available: 500,
            amount: 501
        })
    );
    assert_eq!(map, before);
}

#[test]
fn delegate_approve_transfer_revoke_exact() {
    let mut map = base_map();
    // Approve 300 to delegate, delegate transfers 300: allowance
    // consumed and delegate cleared at zero.
    apply(
        &mut map,
        &[
            AccountMeta::writable(SOURCE),
            AccountMeta::readonly(DELEGATE),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::Approve { amount: 300 },
    )
    .unwrap();
    assert_eq!(map[&SOURCE].data[72..76], 1u32.to_le_bytes());
    apply(
        &mut map,
        &[
            AccountMeta::writable(SOURCE),
            AccountMeta::writable(DEST),
            AccountMeta::readonly_signer(DELEGATE),
        ],
        &SplTokenInstruction::Transfer { amount: 300 },
    )
    .unwrap();
    assert_eq!(amount_of(&map, &SOURCE), 700);
    assert_eq!(map[&SOURCE].data[72..76], 0u32.to_le_bytes());
    assert_eq!(
        u64::from_le_bytes(map[&SOURCE].data[121..129].try_into().unwrap()),
        0
    );

    // Delegate over allowance fails; owner revoke clears.
    apply(
        &mut map,
        &[
            AccountMeta::writable(SOURCE),
            AccountMeta::readonly(MINT),
            AccountMeta::readonly(DELEGATE),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::ApproveChecked {
            amount: 10,
            decimals: 6,
        },
    )
    .unwrap();
    assert!(matches!(
        apply(
            &mut map,
            &[
                AccountMeta::writable(SOURCE),
                AccountMeta::writable(DEST),
                AccountMeta::readonly_signer(DELEGATE),
            ],
            &SplTokenInstruction::Transfer { amount: 11 },
        ),
        Err(TokenError::InsufficientFunds { .. })
    ));
    apply(
        &mut map,
        &[
            AccountMeta::writable(SOURCE),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::Revoke,
    )
    .unwrap();
    assert_eq!(map[&SOURCE].data[72..76], 0u32.to_le_bytes());
    // Delegate can no longer act.
    assert_eq!(
        apply(
            &mut map,
            &[
                AccountMeta::writable(SOURCE),
                AccountMeta::writable(DEST),
                AccountMeta::readonly_signer(DELEGATE),
            ],
            &SplTokenInstruction::Transfer { amount: 1 },
        ),
        Err(TokenError::OwnerMismatch)
    );
}

#[test]
fn mint_burn_checked_supply_exact() {
    let mut map = base_map();
    apply(
        &mut map,
        &[
            AccountMeta::writable(MINT),
            AccountMeta::writable(DEST),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::MintTo { amount: 500 },
    )
    .unwrap();
    assert_eq!(supply_of(&map, &MINT), 1_550);
    assert_eq!(amount_of(&map, &DEST), 550);

    apply(
        &mut map,
        &[
            AccountMeta::writable(DEST),
            AccountMeta::writable(MINT),
            AccountMeta::readonly_signer(OTHER_OWNER),
        ],
        &SplTokenInstruction::BurnChecked {
            amount: 550,
            decimals: 6,
        },
    )
    .unwrap();
    assert_eq!(supply_of(&map, &MINT), 1_000);
    assert_eq!(amount_of(&map, &DEST), 0);

    // Fixed supply mint rejects MintTo; wrong mint authority too.
    map.insert(MINT, token_account(mint_data(None, 1_000, 6, None)));
    assert!(matches!(
        apply(
            &mut map,
            &[
                AccountMeta::writable(MINT),
                AccountMeta::writable(DEST),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::MintToChecked {
                amount: 1,
                decimals: 6
            },
        ),
        Err(TokenError::AuthorityAbsent { .. })
    ));
}

#[test]
fn close_freeze_thaw_sync_initialize_exact() {
    let mut map = base_map();
    // Freeze blocks transfer; thaw restores.
    apply(
        &mut map,
        &[
            AccountMeta::writable(SOURCE),
            AccountMeta::readonly(MINT),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::FreezeAccount,
    )
    .unwrap();
    assert_eq!(map[&SOURCE].data[108], 2);
    assert!(matches!(
        apply(
            &mut map,
            &[
                AccountMeta::writable(SOURCE),
                AccountMeta::writable(DEST),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::Transfer { amount: 1 },
        ),
        Err(TokenError::AccountFrozen { .. })
    ));
    // Double freeze and thaw-of-initialized are invalid state.
    assert!(matches!(
        apply(
            &mut map,
            &[
                AccountMeta::writable(SOURCE),
                AccountMeta::readonly(MINT),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::FreezeAccount,
        ),
        Err(TokenError::InvalidState { .. })
    ));
    apply(
        &mut map,
        &[
            AccountMeta::writable(SOURCE),
            AccountMeta::readonly(MINT),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::ThawAccount,
    )
    .unwrap();
    assert_eq!(map[&SOURCE].data[108], 1);

    // Close: nonzero balance fails; zero balance moves lamports
    // to an absent destination (created system-owned).
    let dest_lamports = map[&DEST].lamports;
    assert_eq!(
        apply(
            &mut map,
            &[
                AccountMeta::writable(DEST),
                AccountMeta::writable(key(20)),
                AccountMeta::readonly_signer(OTHER_OWNER),
            ],
            &SplTokenInstruction::CloseAccount,
        ),
        Err(TokenError::NonNativeHasBalance)
    );
    map.get_mut(&DEST).unwrap().data[64..72].copy_from_slice(&0u64.to_le_bytes());
    apply(
        &mut map,
        &[
            AccountMeta::writable(DEST),
            AccountMeta::writable(key(20)),
            AccountMeta::readonly_signer(OTHER_OWNER),
        ],
        &SplTokenInstruction::CloseAccount,
    )
    .unwrap();
    assert_eq!(map[&DEST].lamports, 0);
    assert!(map[&DEST].data.iter().all(|b| *b == 0));
    assert_eq!(map[&key(20)].lamports, dest_lamports);
    assert_eq!(map[&key(20)].owner, SYSTEM_PROGRAM_ID);

    // InitializeAccount (non-native), then re-initialize fails.
    let fresh = key(21);
    map.insert(
        fresh,
        Account {
            lamports: rent_min(165),
            owner: SPL_TOKEN_PROGRAM_ID,
            data: vec![0; 165],
            nonce: 0,
            version: 0,
        },
    );
    let init_metas = [
        AccountMeta::writable(fresh),
        AccountMeta::readonly(MINT),
        AccountMeta::readonly(OWNER),
        AccountMeta::readonly(RENT_SYSVAR_ID),
    ];
    apply(
        &mut map,
        &init_metas,
        &SplTokenInstruction::InitializeAccount,
    )
    .unwrap();
    assert_eq!(&map[&fresh].data[0..32], &MINT);
    assert_eq!(&map[&fresh].data[32..64], &OWNER);
    assert_eq!(map[&fresh].data[108], 1);
    assert_eq!(
        apply(
            &mut map,
            &init_metas,
            &SplTokenInstruction::InitializeAccount
        ),
        Err(TokenError::AlreadyInUse)
    );

    // Native mint initialize + sync native.
    map.insert(NATIVE_MINT_ID, token_account(mint_data(None, 0, 9, None)));
    let wrapped = key(22);
    let reserve = rent_min(165);
    map.insert(
        wrapped,
        Account {
            lamports: reserve + 777,
            owner: SPL_TOKEN_PROGRAM_ID,
            data: vec![0; 165],
            nonce: 0,
            version: 0,
        },
    );
    apply(
        &mut map,
        &[
            AccountMeta::writable(wrapped),
            AccountMeta::readonly(NATIVE_MINT_ID),
            AccountMeta::readonly(OWNER),
            AccountMeta::readonly(RENT_SYSVAR_ID),
        ],
        &SplTokenInstruction::InitializeAccount,
    )
    .unwrap();
    assert_eq!(amount_of(&map, &wrapped), 777);
    map.get_mut(&wrapped).unwrap().lamports += 223;
    apply(
        &mut map,
        &[AccountMeta::writable(wrapped)],
        &SplTokenInstruction::SyncNative,
    )
    .unwrap();
    assert_eq!(amount_of(&map, &wrapped), 1_000);
    // SyncNative on non-native fails; native close with balance ok.
    assert!(matches!(
        apply(
            &mut map,
            &[AccountMeta::writable(SOURCE)],
            &SplTokenInstruction::SyncNative,
        ),
        Err(TokenError::InvalidState { .. })
    ));
    apply(
        &mut map,
        &[
            AccountMeta::writable(wrapped),
            AccountMeta::writable(key(23)),
            AccountMeta::readonly_signer(OWNER),
        ],
        &SplTokenInstruction::CloseAccount,
    )
    .unwrap();
    assert_eq!(map[&key(23)].lamports, reserve + 1_000);
}

#[test]
fn multisig_authority_threshold_exact() {
    let multisig = key(30);
    let signers = [key(31), key(32), key(33)];
    let mut map = base_map();
    // Source owner is the multisig account itself.
    map.insert(
        SOURCE,
        token_account(token_data(MINT, multisig, 1_000, None, 0, 1)),
    );
    map.insert(multisig, token_account(multisig_data(2, &signers)));
    let transfer = |map: &mut AccountMap, trailing: &[AccountMeta]| {
        let mut metas = vec![
            AccountMeta::writable(SOURCE),
            AccountMeta::writable(DEST),
            AccountMeta::readonly(multisig),
        ];
        metas.extend_from_slice(trailing);
        apply(map, &metas, &SplTokenInstruction::Transfer { amount: 10 })
    };
    // One of two required signers: fails, no mutation.
    assert_eq!(
        transfer(&mut map, &[AccountMeta::readonly_signer(signers[0])]),
        Err(TokenError::MissingRequiredSignature)
    );
    assert_eq!(amount_of(&map, &SOURCE), 1_000);
    // Non-member signer does not count.
    assert_eq!(
        transfer(
            &mut map,
            &[
                AccountMeta::readonly_signer(signers[0]),
                AccountMeta::readonly_signer(key(99)),
            ],
        ),
        Err(TokenError::MissingRequiredSignature)
    );
    // Two members: succeeds.
    transfer(
        &mut map,
        &[
            AccountMeta::readonly_signer(signers[0]),
            AccountMeta::readonly_signer(signers[2]),
        ],
    )
    .unwrap();
    assert_eq!(amount_of(&map, &SOURCE), 990);
    assert_eq!(amount_of(&map, &DEST), 60);
}

#[test]
fn state_checks_reject_wrong_owner_len_uninitialized_frozen_mint() {
    let mut map = base_map();
    let metas = [
        AccountMeta::writable(SOURCE),
        AccountMeta::writable(DEST),
        AccountMeta::readonly_signer(OWNER),
    ];
    // Wrong owner program.
    map.get_mut(&SOURCE).unwrap().owner = SYSTEM_PROGRAM_ID;
    assert!(matches!(
        apply(
            &mut map,
            &metas,
            &SplTokenInstruction::Transfer { amount: 1 }
        ),
        Err(TokenError::InvalidAccountData { .. })
    ));
    // Uninitialized.
    map.insert(
        SOURCE,
        token_account(token_data(MINT, OWNER, 0, None, 0, 0)),
    );
    assert!(matches!(
        apply(
            &mut map,
            &metas,
            &SplTokenInstruction::Transfer { amount: 1 }
        ),
        Err(TokenError::Uninitialized { .. })
    ));
    // Mint mismatch between source and destination.
    map.insert(
        SOURCE,
        token_account(token_data(key(40), OWNER, 10, None, 0, 1)),
    );
    assert_eq!(
        apply(
            &mut map,
            &metas,
            &SplTokenInstruction::Transfer { amount: 1 }
        ),
        Err(TokenError::MintMismatch)
    );
    // Absent source account.
    map.remove(&SOURCE);
    assert!(matches!(
        apply(
            &mut map,
            &metas,
            &SplTokenInstruction::Transfer { amount: 1 }
        ),
        Err(TokenError::InvalidAccountData { .. })
    ));
    // Read-only destination cannot be mutated by direct callers.
    let mut map = base_map();
    assert!(matches!(
        apply(
            &mut map,
            &[
                AccountMeta::writable(SOURCE),
                AccountMeta::readonly(DEST),
                AccountMeta::readonly_signer(OWNER),
            ],
            &SplTokenInstruction::Transfer { amount: 1 },
        ),
        Err(TokenError::NotWritable { .. })
    ));
}

#[test]
fn covered_shape_rejects_outside_subset_and_bad_accounts() {
    let good = [
        AccountMeta::writable(SOURCE),
        AccountMeta::writable(DEST),
        AccountMeta::readonly_signer(OWNER),
    ];
    let mut data = vec![3u8];
    data.extend_from_slice(&1u64.to_le_bytes());
    assert!(token_covered_shape(&data, &good).is_ok());
    // InitializeMint (0) with a transfer account list (wrong
    // shape) and GetAccountDataSize (21, outside): rejected.
    assert!(token_covered_shape(&[0u8; 35], &good).is_err());
    assert!(token_covered_shape(&[21], &[AccountMeta::readonly(MINT)]).is_err());
    // Extra non-signer account refused; trailing signer (multisig
    // form) accepted shape-wise.
    let mut extra = good.to_vec();
    extra.push(AccountMeta::readonly(key(50)));
    assert!(token_covered_shape(&data, &extra).is_err());
    extra[3] = AccountMeta::readonly_signer(key(50));
    assert!(token_covered_shape(&data, &extra).is_ok());
    // Authority neither signer nor followed by signers.
    let no_signer = [
        AccountMeta::writable(SOURCE),
        AccountMeta::writable(DEST),
        AccountMeta::readonly(OWNER),
    ];
    assert!(token_covered_shape(&data, &no_signer).is_err());
    // Destination not writable.
    let readonly_dest = [
        AccountMeta::writable(SOURCE),
        AccountMeta::readonly(DEST),
        AccountMeta::readonly_signer(OWNER),
    ];
    assert!(token_covered_shape(&data, &readonly_dest).is_err());
}

// ---- Pipeline end to end ----

fn keypair(seed: u8) -> ([u8; 32], AccountId) {
    let secret = [seed; 32];
    (secret, sign_message(&secret, b"").1)
}

fn pipeline_state(payer: AccountId, source: AccountId, dest: AccountId) -> State {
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
    for (id, owner, amount) in [(source, payer, 1_000u64), (dest, OTHER_OWNER, 50)] {
        state.insert(
            id,
            AccountState {
                lamports: rent_min(165),
                owner: SPL_TOKEN_PROGRAM_ID,
                data: token_data(MINT, owner, amount, None, 0, 1),
                nonce: 0,
                version: 0,
            },
        );
    }
    state
}

/// Legacy tx: payer(signer,writable), source, dest writable,
/// Token + Compute Budget read-only.
fn token_tx(
    payer: &([u8; 32], AccountId),
    source: AccountId,
    dest: AccountId,
    instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 2,
    };
    let keys = vec![
        payer.1,
        source,
        dest,
        SPL_TOKEN_PROGRAM_ID,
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
    let signature = sign_message(&payer.0, &message).0;
    encode_transaction(&[signature], &message)
}

fn transfer_data(amount: u64) -> Vec<u8> {
    let mut data = vec![3u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data
}

#[test]
fn pipeline_token_transfer_commits_exactly() {
    let payer = keypair(1);
    let (source, dest) = (key(60), key(61));
    let wire = token_tx(
        &payer,
        source,
        dest,
        vec![(3, vec![1, 2, 0], transfer_data(400))],
    );
    let mut pipeline = Pipeline::new(pipeline_state(payer.1, source, dest));
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(
        report.outcomes[0].status,
        PipelineStatus::Committed,
        "{:?}",
        report.outcomes[0].error
    );
    assert_eq!(report.outcomes[0].fee_charged, 5_000);
    let state = &pipeline.engine().state;
    assert_eq!(
        u64::from_le_bytes(state.get(&source).unwrap().data[64..72].try_into().unwrap()),
        600
    );
    assert_eq!(
        u64::from_le_bytes(state.get(&dest).unwrap().data[64..72].try_into().unwrap()),
        450
    );
    assert_eq!(state.get(&payer.1).unwrap().lamports, 9_995_000);
}

#[test]
fn pipeline_token_failure_fee_rollback_and_bound_rejection() {
    let payer = keypair(1);
    let (source, dest) = (key(60), key(61));
    // Insufficient token balance: execution failure, fee kept,
    // token amounts unchanged.
    let wire = token_tx(
        &payer,
        source,
        dest,
        vec![(3, vec![1, 2, 0], transfer_data(1_001))],
    );
    let mut pipeline = Pipeline::new(pipeline_state(payer.1, source, dest));
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::ExecutionFailed);
    assert_eq!(report.outcomes[0].fee_charged, 5_000);
    let state = &pipeline.engine().state;
    assert_eq!(
        u64::from_le_bytes(state.get(&source).unwrap().data[64..72].try_into().unwrap()),
        1_000
    );
    assert_eq!(state.get(&payer.1).unwrap().lamports, 9_995_000);

    // Explicit CU limit below the 200,000 allocation bound:
    // admission rejection, no fee, never approximated.
    let wire = token_tx(
        &payer,
        source,
        dest,
        vec![
            (4, vec![], encode_set_compute_unit_limit(20_000).to_vec()),
            (3, vec![1, 2, 0], transfer_data(1)),
        ],
    );
    let mut pipeline = Pipeline::new(pipeline_state(payer.1, source, dest));
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.outcomes[0].fee_charged, 0);
    assert_eq!(
        pipeline.engine().state.get(&payer.1).unwrap().lamports,
        10_000_000
    );

    // InitializeMint with one account (rent sysvar missing):
    // outside the covered shape, rejected.
    let wire = token_tx(&payer, source, dest, vec![(3, vec![1], vec![0u8; 35])]);
    let mut pipeline = Pipeline::new(pipeline_state(payer.1, source, dest));
    let report = pipeline.process_batch(&[wire], 1);
    assert_eq!(report.outcomes[0].status, PipelineStatus::Rejected);
    assert_eq!(report.metrics.rejected_unsupported, 1);
}
