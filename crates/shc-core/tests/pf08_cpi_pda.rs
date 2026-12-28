//! Track 8/20: CPI/PDA canonical semantics, adversarial
//! deepening of the `exec` bridge. Complements `cr06_cpi_pda` and
//! `nr05_cpi_pda`; pins the holes fixed plus boundary shapes
//! they did not cover:
//!
//! * sysvar-owner-owned accounts are protected whether or not the
//!   sysvar is modelled (writable/signer handing, credit target);
//! * the callee program account must have a program-shaped owner
//!   (not a system wallet, sysvar, or caller/callee/self-owned
//!   data account; the system program account must be
//!   system-owned);
//! * a registered nested executor must be handed to the callee
//!   read-only in the metas with a program-shaped account in
//!   state — a callee cannot nested-invoke a program it was never
//!   handed (or that does not exist) and debit its vaults;
//! * the data-growth create/allocate exemption is empty-system
//!   only: assign-then-grow a zeroed non-empty system account past
//!   the realloc bound has no canonical producer and rolls back;
//! * PDA seed boundaries at the bridge (32-byte seed, 16 seeds,
//!   empty seed list, 17 signers), seeds never promote writable
//!   and never auto-sign a non-signer meta;
//! * return data: nested setter stands, empty set stamps the
//!   setter, oversized set caught by the executor leaves the
//!   nested data, system callee surfaces none;
//! * depth 1 forbids nested invoke (caught failure still aborts),
//!   self-CPI at the top level, duplicate/native executor
//!   registration is host-config with no fee, borrow-ledger
//!   release/re-acquire rules;
//! * every known sysvar id (fees, epoch schedule/rewards, slot
//!   hashes/history, stake history, last restart slot,
//!   instructions, rewards) is borrow-protected and can neither
//!   invoke nor be an executor;
//! * owner assignment requires the account's signature (PDA
//!   signer counts; creating under a non-dispatching owner is
//!   still legal);
//! * return-data bytes/cap/set-then-fail/overwrite/clear shapes,
//!   signer-seed caps exact at 16/16/32, bump-search maximality,
//!   non-canonical lower-bump spend, privilege-promotion matrix,
//!   duplicate-meta borrow forgery, payer downgrade, and depth as
//!   a stack bound rather than a call count (sibling invokes).

use shc_core::exec::{
    AccountBorrowLedger, BorrowKind, CpiExecError, CpiTxRequest, Engine, INSTRUCTIONS_SYSVAR_ID,
    REWARDS_SYSVAR_ID, SLOT_HISTORY_SYSVAR_ID, execute_cpi_one,
};
use shc_core::memo_program::MEMO_PROGRAM_ID;
use shc_core::rent_sysvar::{CLOCK_SYSVAR_ID, RENT_SYSVAR_ID, SYSVAR_OWNER_ID};
use shc_core::sbpf::{
    CpiAccountMeta, CpiCallContext, CpiFrame, CpiInstruction, CpiSignerSeeds,
    EPOCH_REWARDS_SYSVAR_ID, EPOCH_SCHEDULE_SYSVAR_ID, FEES_SYSVAR_ID, LAST_RESTART_SLOT_SYSVAR_ID,
    MAX_CPI_DEPTH, MAX_CPI_SIGNERS, MAX_PDA_SEED_LEN, MAX_PDA_SEEDS, MAX_RETURN_DATA,
    SLOT_HASHES_SYSVAR_ID, STAKE_HISTORY_SYSVAR_ID, SbpfError, SharedComputeBudget,
    create_program_address, find_program_address, is_on_curve,
};
use shc_core::state::{AccountState, State};
use shc_core::system_program::{
    RECENT_BLOCKHASHES_SYSVAR_ID, SYSTEM_PROGRAM_ID, SystemInstruction,
};
use shc_core::types::AccountId;

const PAYER: AccountId = [1; 32];
const BOB: AccountId = [2; 32];
const CALLER: AccountId = [10; 32];
const CALLEE: AccountId = [11; 32];
const OTHER: AccountId = [12; 32];
const VAULT: AccountId = [20; 32];
const OTHER_VAULT: AccountId = [21; 32];
const UNKNOWN_SYSVAR: AccountId = [42; 32];
const LOADER: AccountId = [99; 32];
const FEE: u64 = 5;

fn account(lamports: u64, owner: AccountId) -> AccountState {
    AccountState {
        lamports,
        owner,
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
}

fn program_account() -> AccountState {
    let mut program = account(1_000_000, LOADER);
    program.data = vec![1, 2, 3];
    program
}

fn base_state() -> State {
    let mut state = State::new();
    state.insert(PAYER, account(100_000, SYSTEM_PROGRAM_ID));
    state.insert(BOB, account(500, SYSTEM_PROGRAM_ID));
    state.insert(VAULT, account(10_000, CALLEE));
    state.insert(OTHER_VAULT, account(10_000, OTHER));
    state.insert(CALLEE, program_account());
    state.insert(OTHER, program_account());
    state.insert(SYSTEM_PROGRAM_ID, account(1, SYSTEM_PROGRAM_ID));
    state
}

fn frame(metas: Vec<CpiAccountMeta>) -> CpiFrame {
    CpiFrame::new(CALLER, metas).unwrap()
}

fn std_frame() -> CpiFrame {
    frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::writable(OTHER_VAULT),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(OTHER),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ])
}

fn std_metas() -> Vec<CpiAccountMeta> {
    vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
    ]
}

fn callee_ix(metas: Vec<CpiAccountMeta>, data: Vec<u8>) -> CpiInstruction {
    CpiInstruction::new(CALLEE, metas, data).unwrap()
}

fn transfer_ix(from: AccountId, to: AccountId, lamports: u64) -> CpiInstruction {
    CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(from),
            CpiAccountMeta::writable(to),
        ],
        SystemInstruction::Transfer { lamports }.encode(),
    )
    .unwrap()
}

struct Rig {
    caller: CpiFrame,
    instruction: CpiInstruction,
    seeds: CpiSignerSeeds,
    executors: Vec<(AccountId, shc_core::sbpf::CpiExecutorFn)>,
    max_depth: usize,
    tx_seed: u8,
}

impl Rig {
    fn new(caller: CpiFrame, instruction: CpiInstruction) -> Self {
        Self {
            caller,
            instruction,
            seeds: Vec::new(),
            executors: Vec::new(),
            max_depth: MAX_CPI_DEPTH,
            tx_seed: 0xC8,
        }
    }
    fn request(&self) -> CpiTxRequest<'_> {
        CpiTxRequest {
            tx_id: [self.tx_seed; 32],
            seq: 0,
            fee_payer: PAYER,
            fee: FEE,
            nonce: 0,
            caller: &self.caller,
            instruction: &self.instruction,
            signer_seeds: &self.seeds,
            executors: &self.executors,
            max_depth: self.max_depth,
        }
    }
    fn run(&self, engine: &mut Engine) -> Result<shc_core::sbpf::CpiOutcome, CpiExecError> {
        let mut budget = SharedComputeBudget::new(100_000_000);
        engine.execute_cpi_tx(&self.request(), &mut budget)
    }
}

fn balance(engine: &Engine, id: &AccountId) -> Option<u64> {
    engine.state.get(id).map(|a| a.lamports)
}

fn assert_fee_only(engine: &Engine) {
    assert_eq!(balance(engine, &PAYER), Some(100_000 - FEE));
    assert_eq!(engine.state.get(&PAYER).unwrap().nonce, 1);
    assert_eq!(balance(engine, &BOB), Some(500));
    assert_eq!(balance(engine, &VAULT), Some(10_000));
    assert_eq!(balance(engine, &OTHER_VAULT), Some(10_000));
}

// ---- executors ----------------------------------------------------------

fn move_vault_to_bob(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&BOB, 100)
}

fn credit_unknown_sysvar(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&UNKNOWN_SYSVAR, 100)
}

/// Nested-invoke OTHER to debit its own vault, without OTHER's
/// program account necessarily being in this frame.
fn nested_other_move(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    let ix = CpiInstruction::new(
        OTHER,
        vec![
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::writable(OTHER_VAULT),
            CpiAccountMeta::readonly(OTHER),
        ],
        vec![],
    )
    .unwrap();
    ctx.invoke(&ix)?;
    Ok(())
}

fn move_other_vault_to_bob(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    ctx.debit_lamports(&OTHER_VAULT, 100)?;
    ctx.credit_lamports(&BOB, 100)
}

/// Assign BOB (system-owned, signer meta) to the callee via nested
/// system CPI, then grow its data to the length in the ix data.
fn assign_bob_then_grow(
    ctx: &mut CpiCallContext<'_>,
    ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    let assign = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![CpiAccountMeta::writable_signer(BOB)],
        SystemInstruction::Assign { owner: CALLEE }.encode(),
    )
    .unwrap();
    ctx.invoke(&assign)?;
    let len = u32::from_le_bytes(ix.data()[..4].try_into().unwrap()) as usize;
    ctx.set_account_data(&BOB, vec![7; len])
}

fn nested_system_transfer_catch(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    // Catch the nested failure and report success: canonical CPI
    // failure still aborts the whole invoke.
    let _ = ctx.invoke(&transfer_ix(PAYER, BOB, 40));
    Ok(())
}

fn set_return_empty(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_return_data(&[])
}

fn other_sets_return(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_return_data(b"from-other")
}

/// Invoke OTHER (which sets return data), then try an oversized
/// set, catch its error, and return Ok: the nested data stands.
fn nested_return_then_oversized_catch(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    let ix = CpiInstruction::new(OTHER, vec![CpiAccountMeta::readonly(OTHER)], vec![]).unwrap();
    ctx.invoke(&ix)?;
    assert!(ctx.set_return_data(&vec![9; 1025]).is_err());
    Ok(())
}

// ---- sysvar-owner protection ---------------------------------------------

#[test]
fn unmodelled_sysvar_owned_account_is_protected() {
    // Writable handing of an unknown sysvar (sysvar-owner-owned):
    // rejected before dispatch, fee charged, no compute.
    for meta in [
        CpiAccountMeta::writable(UNKNOWN_SYSVAR),
        CpiAccountMeta::readonly_signer(UNKNOWN_SYSVAR),
        CpiAccountMeta::writable_signer(UNKNOWN_SYSVAR),
    ] {
        let mut state = base_state();
        state.insert(UNKNOWN_SYSVAR, account(1_000, SYSVAR_OWNER_ID));
        let mut engine = Engine::new(state);
        let caller = frame(vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::writable(VAULT),
            CpiAccountMeta::writable_signer(UNKNOWN_SYSVAR),
            CpiAccountMeta::readonly(CALLEE),
            CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
        ]);
        let mut metas = std_metas();
        metas.push(meta);
        let mut rig = Rig::new(caller, callee_ix(metas, vec![]));
        rig.executors = vec![(CALLEE, credit_unknown_sysvar)];
        let mut budget = SharedComputeBudget::new(100_000_000);
        let err = engine
            .execute_cpi_tx(&rig.request(), &mut budget)
            .unwrap_err();
        assert!(
            matches!(err, CpiExecError::BorrowViolation { account, .. } if account == UNKNOWN_SYSVAR),
            "{meta:?}: {err:?}"
        );
        assert_eq!(budget.used(), 0, "rejected before dispatch");
        assert_fee_only(&engine);
        assert_eq!(balance(&engine, &UNKNOWN_SYSVAR), Some(1_000));
    }

    // Read-only observation is the canonical shape and passes; the
    // sysvar account is unchanged.
    let mut state = base_state();
    state.insert(UNKNOWN_SYSVAR, account(1_000, SYSVAR_OWNER_ID));
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(UNKNOWN_SYSVAR),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let mut metas = std_metas();
    metas.push(CpiAccountMeta::readonly(UNKNOWN_SYSVAR));
    let mut rig = Rig::new(caller, callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &BOB), Some(600));
    assert_eq!(balance(&engine, &UNKNOWN_SYSVAR), Some(1_000));
}

// ---- callee program-account shape -----------------------------------------

#[test]
fn callee_program_account_must_have_program_shaped_owner() {
    for (owner, label) in [
        (SYSTEM_PROGRAM_ID, "system-owned wallet"),
        (SYSVAR_OWNER_ID, "sysvar account"),
        (CALLER, "caller-owned data account"),
        (CALLEE, "self-owned data account"),
    ] {
        let mut state = base_state();
        state.insert(CALLEE, account(100_000, owner));
        let mut engine = Engine::new(state);
        let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
        rig.executors = vec![(CALLEE, move_vault_to_bob)];
        let mut budget = SharedComputeBudget::new(100_000_000);
        let err = engine
            .execute_cpi_tx(&rig.request(), &mut budget)
            .unwrap_err();
        assert!(
            matches!(err, CpiExecError::BorrowViolation { account, .. } if account == CALLEE),
            "{label}: {err:?}"
        );
        assert_eq!(budget.used(), 0, "{label}: no dispatch");
        assert_fee_only(&engine);
    }

    // System callee whose program account is not system-owned.
    let mut state = base_state();
    state.insert(SYSTEM_PROGRAM_ID, account(1, LOADER));
    let mut engine = Engine::new(state);
    let rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 1));
    let err = rig.run(&mut engine).unwrap_err();
    assert!(matches!(
        err,
        CpiExecError::BorrowViolation {
            account: SYSTEM_PROGRAM_ID,
            ..
        }
    ));
    assert_fee_only(&engine);
}

// ---- registered nested executor handing -----------------------------------

#[test]
fn nested_executor_must_be_handed_readonly_with_program_account() {
    // OTHER registered but not handed to the callee in the metas:
    // the callee's nested invoke into OTHER must never dispatch,
    // even though the engine alone would allow it.
    let mut engine = Engine::new(base_state());
    let mut metas = std_metas();
    metas.push(CpiAccountMeta::writable(OTHER_VAULT));
    let mut rig = Rig::new(std_frame(), callee_ix(metas.clone(), vec![]));
    rig.executors = vec![
        (CALLEE, nested_other_move),
        (OTHER, move_other_vault_to_bob),
    ];
    let mut budget = SharedComputeBudget::new(100_000_000);
    let err = engine
        .execute_cpi_tx(&rig.request(), &mut budget)
        .unwrap_err();
    assert!(
        matches!(err, CpiExecError::BorrowViolation { account, .. } if account == OTHER),
        "{err:?}"
    );
    assert_eq!(budget.used(), 0, "rejected before dispatch");
    assert_fee_only(&engine);

    // Positive control: handed read-only, the same nested invoke
    // lands and the owner write is authorized.
    let mut engine = Engine::new(base_state());
    metas.push(CpiAccountMeta::readonly(OTHER));
    let mut rig = Rig::new(std_frame(), callee_ix(metas.clone(), vec![]));
    rig.executors = vec![
        (CALLEE, nested_other_move),
        (OTHER, move_other_vault_to_bob),
    ];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &OTHER_VAULT), Some(9_900));
    assert_eq!(balance(&engine, &BOB), Some(600));

    // Handed read-only but absent from state: missing program.
    let mut state = State::new();
    state.insert(PAYER, account(100_000, SYSTEM_PROGRAM_ID));
    state.insert(BOB, account(500, SYSTEM_PROGRAM_ID));
    state.insert(VAULT, account(10_000, CALLEE));
    state.insert(OTHER_VAULT, account(10_000, OTHER));
    state.insert(CALLEE, program_account());
    state.insert(SYSTEM_PROGRAM_ID, account(1, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let mut rig = Rig::new(std_frame(), callee_ix(metas.clone(), vec![]));
    rig.executors = vec![
        (CALLEE, nested_other_move),
        (OTHER, move_other_vault_to_bob),
    ];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::BorrowViolation { account: OTHER, .. })
    ));
    assert_fee_only(&engine);

    // Handed read-only but a system-owned wallet at OTHER's id.
    let mut state = base_state();
    state.insert(OTHER, account(100_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![
        (CALLEE, nested_other_move),
        (OTHER, move_other_vault_to_bob),
    ];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::BorrowViolation { account: OTHER, .. })
    ));
    assert_fee_only(&engine);
}

// ---- data-growth exemption narrowing ---------------------------------------

#[test]
fn zeroed_nonempty_system_account_growth_is_bounded() {
    // BOB is system-owned with 100 zeroed data bytes. Assign to the
    // callee then grow to 1 MB in one invoke: canonical allocate
    // needs an empty account and realloc is bounded, so this rolls
    // back (owner and data restored, fee only).
    let mut state = base_state();
    let mut bob = account(500, SYSTEM_PROGRAM_ID);
    bob.data = vec![0; 100];
    state.insert(BOB, bob);
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable_signer(BOB),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable_signer(BOB),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ];
    let mut rig = Rig::new(
        caller.clone(),
        callee_ix(metas.clone(), 1_000_000u32.to_le_bytes().to_vec()),
    );
    rig.executors = vec![(CALLEE, assign_bob_then_grow)];
    let err = rig.run(&mut engine).unwrap_err();
    assert!(
        matches!(
            err,
            CpiExecError::AccountChangeViolation { account: BOB, .. }
        ),
        "{err:?}"
    );
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE));
    let bob = engine.state.get(&BOB).unwrap();
    assert_eq!(bob.owner, SYSTEM_PROGRAM_ID);
    assert_eq!(bob.data, vec![0; 100]);

    // Growth within the net bound after assign is canonical and
    // lands.
    let mut state = base_state();
    let mut bob = account(500, SYSTEM_PROGRAM_ID);
    bob.data = vec![0; 100];
    state.insert(BOB, bob);
    let mut engine = Engine::new(state);
    let mut rig = Rig::new(caller, callee_ix(metas, 1_000u32.to_le_bytes().to_vec()));
    rig.executors = vec![(CALLEE, assign_bob_then_grow)];
    rig.run(&mut engine).unwrap();
    let bob = engine.state.get(&BOB).unwrap();
    assert_eq!(bob.owner, CALLEE);
    assert_eq!(bob.data.len(), 1_000);
}

// ---- PDA seed boundaries ----------------------------------------------------

fn pda_spend_rig(vault: AccountId, vault_meta: CpiAccountMeta, seeds: CpiSignerSeeds) -> Rig {
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(vault),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![vault_meta, CpiAccountMeta::writable(BOB)],
        SystemInstruction::Transfer { lamports: 250 }.encode(),
    )
    .unwrap();
    let mut rig = Rig::new(caller, ix);
    rig.seeds = seeds;
    rig
}

fn pda_engine(vault: AccountId) -> Engine {
    let mut state = base_state();
    state.insert(vault, account(10_000, SYSTEM_PROGRAM_ID));
    Engine::new(state)
}

#[test]
fn pda_seed_boundaries_at_bridge() {
    // 32-byte seed (canonical MAX_SEED_LEN) signs.
    let seed32 = [7u8; 32];
    let (vault, bump) = find_program_address(&[&seed32], &CALLER).unwrap();
    let mut engine = pda_engine(vault);
    let rig = pda_spend_rig(
        vault,
        CpiAccountMeta::writable_signer(vault),
        vec![vec![seed32.to_vec(), vec![bump]]],
    );
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &vault), Some(9_750));
    assert_eq!(balance(&engine, &BOB), Some(750));

    // 33-byte seed: cap failure, fee charged, nothing moves.
    let mut engine = pda_engine(vault);
    let rig = pda_spend_rig(
        vault,
        CpiAccountMeta::writable_signer(vault),
        vec![vec![vec![7u8; 33], vec![bump]]],
    );
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_eq!(balance(&engine, &vault), Some(10_000));
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE));

    // 16 seeds total (15 + bump, canonical MAX_SEEDS) signs;
    // 17 seeds is a cap failure.
    let seed_refs: Vec<&[u8]> = (0..15).map(|_| b"s".as_slice()).collect();
    let (vault16, bump16) = find_program_address(&seed_refs, &CALLER).unwrap();
    let mut seeds16: Vec<Vec<u8>> = (0..15).map(|_| b"s".to_vec()).collect();
    seeds16.push(vec![bump16]);
    let mut engine = pda_engine(vault16);
    let rig = pda_spend_rig(
        vault16,
        CpiAccountMeta::writable_signer(vault16),
        vec![seeds16.clone()],
    );
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &vault16), Some(9_750));

    let mut seeds17 = seeds16;
    seeds17.push(b"extra".to_vec());
    let mut engine = pda_engine(vault16);
    let rig = pda_spend_rig(
        vault16,
        CpiAccountMeta::writable_signer(vault16),
        vec![seeds17],
    );
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_eq!(balance(&engine, &vault16), Some(10_000));

    // Empty seed list for one signer derives the no-seed PDA.
    // (If it were on-curve this shape could not sign; find a caller
    // variant is unnecessary — assert whichever canonical outcome
    // the derivation gives, consistently: success spends, on-curve
    // failure rolls back with fee.)
    let empty_pda = shc_core::sbpf::create_program_address(&[], &CALLER);
    match empty_pda {
        Ok(vault0) => {
            let mut engine = pda_engine(vault0);
            let rig = pda_spend_rig(
                vault0,
                CpiAccountMeta::writable_signer(vault0),
                vec![vec![]],
            );
            rig.run(&mut engine).unwrap();
            assert_eq!(balance(&engine, &vault0), Some(9_750));
        }
        Err(_) => {
            let (vault0, _) = find_program_address(&[b"vault"], &CALLER).unwrap();
            let mut engine = pda_engine(vault0);
            let rig = pda_spend_rig(
                vault0,
                CpiAccountMeta::writable_signer(vault0),
                vec![vec![]],
            );
            assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
            assert_eq!(balance(&engine, &vault0), Some(10_000));
        }
    }

    // 17 signer seed sets: cap failure even if each is valid.
    let (vault, bump) = find_program_address(&[b"vault"], &CALLER).unwrap();
    let mut engine = pda_engine(vault);
    let rig = pda_spend_rig(
        vault,
        CpiAccountMeta::writable_signer(vault),
        vec![vec![b"vault".to_vec(), vec![bump]]; 17],
    );
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_eq!(balance(&engine, &vault), Some(10_000));
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE));
}

#[test]
fn pda_seeds_never_promote_writable_or_auto_sign() {
    let (vault, bump) = find_program_address(&[b"vault"], &CALLER).unwrap();
    let seeds = vec![vec![b"vault".to_vec(), vec![bump]]];

    // Vault held read-only in the frame; valid signer seeds plus a
    // writable meta is writable escalation (seeds mint signer
    // only).
    let mut state = base_state();
    state.insert(vault, account(10_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::readonly(vault),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(vault),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports: 250 }.encode(),
    )
    .unwrap();
    let mut rig = Rig::new(caller, ix);
    rig.seeds = seeds.clone();
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiPrivilegeEscalation {
            writable: true,
            ..
        }))
    ));
    assert_eq!(balance(&engine, &vault), Some(10_000));

    // Seeds supplied but the meta is not signer: no auto-signing;
    // the system transfer fails for a missing signature.
    let mut engine = pda_engine(vault);
    let rig = pda_spend_rig(vault, CpiAccountMeta::writable(vault), seeds);
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_eq!(balance(&engine, &vault), Some(10_000));
    assert_eq!(balance(&engine, &BOB), Some(500));
}

// ---- return data -------------------------------------------------------------

#[test]
fn return_data_nested_empty_and_oversized_shapes() {
    // Nested setter stands; bytes surface with the nested setter.
    let mut engine = Engine::new(base_state());
    let mut metas = std_metas();
    metas.push(CpiAccountMeta::readonly(OTHER));
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![
        (CALLEE, nested_return_then_oversized_catch),
        (OTHER, other_sets_return),
    ];
    let mut budget = SharedComputeBudget::new(100_000_000);
    let (outcome, return_data) = engine
        .execute_cpi_tx_with_return_data(&rig.request(), &mut budget)
        .unwrap();
    assert_eq!(outcome.return_data, Some((OTHER, 10)));
    assert_eq!(return_data, Some((OTHER, b"from-other".to_vec())));

    // Explicit empty set stamps the callee with length zero,
    // distinct from no return data.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
    rig.executors = vec![(CALLEE, set_return_empty)];
    let mut budget = SharedComputeBudget::new(100_000_000);
    let (outcome, return_data) = engine
        .execute_cpi_tx_with_return_data(&rig.request(), &mut budget)
        .unwrap();
    assert_eq!(outcome.return_data, Some((CALLEE, 0)));
    assert_eq!(return_data, Some((CALLEE, Vec::new())));

    // System callee surfaces no return data.
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 1));
    let mut budget = SharedComputeBudget::new(100_000_000);
    let (outcome, return_data) = engine
        .execute_cpi_tx_with_return_data(&rig.request(), &mut budget)
        .unwrap();
    assert_eq!(outcome.return_data, None);
    assert_eq!(return_data, None);
}

// ---- depth / self-CPI / registration / borrow ledger -------------------------

#[test]
fn depth_one_forbids_nested_and_caught_failure_aborts() {
    let mut engine = Engine::new(base_state());
    let mut metas = std_metas();
    metas.push(CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID));
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, nested_system_transfer_catch)];
    rig.max_depth = 1;
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiDepthExceeded { .. }))
    ));
    assert_fee_only(&engine);
}

#[test]
fn top_level_self_cpi_lands() {
    // Callee == caller, registered as its own executor, program
    // account held read-only in its own frame.
    let mut state = base_state();
    state.insert(CALLER, program_account());
    state.insert(VAULT, account(10_000, CALLER));
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(CALLER),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let ix = CpiInstruction::new(CALLER, std_metas(), vec![]).unwrap();
    let mut rig = Rig::new(caller, ix);
    rig.executors = vec![(CALLER, move_vault_to_bob)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &VAULT), Some(9_900));
    assert_eq!(balance(&engine, &BOB), Some(600));
}

#[test]
fn duplicate_and_native_executor_registration_is_host_config() {
    for executors in [
        vec![
            (CALLEE, move_vault_to_bob as shc_core::sbpf::CpiExecutorFn),
            (CALLEE, move_vault_to_bob),
        ],
        vec![(MEMO_PROGRAM_ID, move_vault_to_bob)],
    ] {
        let mut engine = Engine::new(base_state());
        let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
        rig.executors = executors;
        assert!(matches!(
            rig.run(&mut engine),
            Err(CpiExecError::HostConfig(_))
        ));
        assert_eq!(balance(&engine, &PAYER), Some(100_000), "no fee");
        assert_eq!(engine.seen_count(), 0, "no id consumed");
    }
}

#[test]
fn borrow_ledger_release_and_reacquire_rules() {
    let mut ledger = AccountBorrowLedger::new();
    ledger.acquire(BOB, BorrowKind::Shared).unwrap();
    ledger.acquire(BOB, BorrowKind::Shared).unwrap();
    assert!(ledger.acquire(BOB, BorrowKind::Exclusive).is_err());
    ledger.release(&BOB);
    // One shared ref remains: still conflicts.
    assert!(ledger.acquire(BOB, BorrowKind::Exclusive).is_err());
    assert_eq!(ledger.kind_of(&BOB), Some(BorrowKind::Shared));
    ledger.release(&BOB);
    assert_eq!(ledger.kind_of(&BOB), None);
    // Fully released: exclusive now succeeds; releasing an unheld
    // account is a no-op and does not disturb other borrows.
    ledger.acquire(BOB, BorrowKind::Exclusive).unwrap();
    ledger.release(&VAULT);
    assert_eq!(ledger.kind_of(&BOB), Some(BorrowKind::Exclusive));
    ledger.release(&BOB);
    ledger.release(&BOB);
    assert_eq!(ledger.kind_of(&BOB), None);
}

#[test]
fn execute_cpi_one_return_data_none_on_rejection() {
    // A borrow-rejected invoke surfaces no return data and a
    // fee-only diff through the non-committing entry point too.
    let mut state = base_state();
    state.insert(UNKNOWN_SYSVAR, account(1_000, SYSVAR_OWNER_ID));
    let engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::writable(UNKNOWN_SYSVAR),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let mut metas = std_metas();
    metas.push(CpiAccountMeta::writable(UNKNOWN_SYSVAR));
    let mut rig = Rig::new(caller, callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, credit_unknown_sysvar)];
    let mut budget = SharedComputeBudget::new(100_000_000);
    let execution = execute_cpi_one(&engine.state, &rig.request(), &mut budget);
    assert!(execution.result.is_err());
    assert_eq!(execution.return_data, None);
    let diff = execution.diff.expect("fee-only diff");
    assert!(!diff.success);
    assert_eq!(diff.writes.len(), 1);
}

// ---- second pass: sysvar inventory, owner signature, return
// ---- data bytes, seed caps, bump maximality, promotion matrix ----

const NEW: AccountId = [4; 32];

const ALL_SYSVARS: [AccountId; 13] = [
    CLOCK_SYSVAR_ID,
    RENT_SYSVAR_ID,
    RECENT_BLOCKHASHES_SYSVAR_ID,
    SYSVAR_OWNER_ID,
    FEES_SYSVAR_ID,
    EPOCH_SCHEDULE_SYSVAR_ID,
    LAST_RESTART_SLOT_SYSVAR_ID,
    EPOCH_REWARDS_SYSVAR_ID,
    SLOT_HASHES_SYSVAR_ID,
    STAKE_HISTORY_SYSVAR_ID,
    INSTRUCTIONS_SYSVAR_ID,
    SLOT_HISTORY_SYSVAR_ID,
    REWARDS_SYSVAR_ID,
];

fn sysvar_state() -> State {
    let mut state = base_state();
    for sysvar in ALL_SYSVARS {
        state.insert(sysvar, account(1_000, SYSVAR_OWNER_ID));
    }
    state
}

fn noop(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Ok(())
}

/// Credit the sysvar named by the data byte (index into ALL_SYSVARS).
fn credit_sysvar(ctx: &mut CpiCallContext<'_>, ix: &CpiInstruction) -> Result<(), SbpfError> {
    let target = ALL_SYSVARS[ix.data().first().copied().unwrap_or(0) as usize];
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&target, 100)
}

fn set_return_hello(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_return_data(b"hello")
}

fn set_return_then_fail(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    ctx.set_return_data(b"doomed")?;
    ctx.debit_lamports(&VAULT, 100)?;
    Err(SbpfError::CpiMalformedInstruction("boom after set"))
}

fn set_return_sized(ctx: &mut CpiCallContext<'_>, ix: &CpiInstruction) -> Result<(), SbpfError> {
    let len = u16::from_le_bytes(ix.data()[..2].try_into().unwrap()) as usize;
    ctx.set_return_data(&vec![7u8; len])
}

/// Nested-invoke OTHER (sets return data), then per data byte:
/// 0 = leave standing, 1 = overwrite as CALLEE, 2 = clear.
fn nested_return_then(ctx: &mut CpiCallContext<'_>, ix: &CpiInstruction) -> Result<(), SbpfError> {
    let inner = CpiInstruction::new(
        OTHER,
        vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::readonly(OTHER),
        ],
        vec![],
    )?;
    ctx.invoke(&inner)?;
    match ix.data().first().copied().unwrap_or(0) {
        1 => ctx.set_return_data(b"outer"),
        2 => {
            ctx.clear_return_data();
            Ok(())
        }
        _ => Ok(()),
    }
}

fn invoke_other_twice(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    for _ in 0..2 {
        let inner = CpiInstruction::new(
            OTHER,
            vec![
                CpiAccountMeta::writable_signer(PAYER),
                CpiAccountMeta::writable(BOB),
                CpiAccountMeta::writable(VAULT),
                CpiAccountMeta::readonly(OTHER),
            ],
            vec![],
        )?;
        ctx.invoke(&inner)?;
    }
    Ok(())
}

#[test]
fn every_known_sysvar_is_borrow_protected() {
    for (index, sysvar) in ALL_SYSVARS.iter().enumerate() {
        // Writable meta: rejected before dispatch, fee only.
        let mut engine = Engine::new(sysvar_state());
        let caller = frame(vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::writable(VAULT),
            CpiAccountMeta::writable(*sysvar),
            CpiAccountMeta::readonly(CALLEE),
        ]);
        let mut rig = Rig::new(
            caller,
            callee_ix(
                vec![
                    CpiAccountMeta::writable_signer(PAYER),
                    CpiAccountMeta::writable(VAULT),
                    CpiAccountMeta::writable(*sysvar),
                ],
                vec![index as u8],
            ),
        );
        rig.executors = vec![(CALLEE, credit_sysvar)];
        let mut budget = SharedComputeBudget::new(100_000_000);
        let err = engine
            .execute_cpi_tx(&rig.request(), &mut budget)
            .unwrap_err();
        assert!(
            matches!(err, CpiExecError::BorrowViolation { account, .. } if account == *sysvar),
            "sysvar {index} writable: {err:?}"
        );
        assert_eq!(budget.used(), 0);
        assert_fee_only(&engine);
        assert_eq!(balance(&engine, sysvar), Some(1_000));

        // Signer split across duplicate metas: merged union forgery.
        let mut engine = Engine::new(sysvar_state());
        let caller = frame(vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::writable(VAULT),
            CpiAccountMeta::writable_signer(*sysvar),
            CpiAccountMeta::readonly(CALLEE),
        ]);
        let mut rig = Rig::new(
            caller,
            callee_ix(
                vec![
                    CpiAccountMeta::writable_signer(PAYER),
                    CpiAccountMeta::writable(VAULT),
                    CpiAccountMeta::readonly(*sysvar),
                    CpiAccountMeta::readonly_signer(*sysvar),
                ],
                vec![index as u8],
            ),
        );
        rig.executors = vec![(CALLEE, credit_sysvar)];
        let err = rig.run(&mut engine).unwrap_err();
        assert!(
            matches!(err, CpiExecError::BorrowViolation { account, .. } if account == *sysvar),
            "sysvar {index} signer: {err:?}"
        );
        assert_fee_only(&engine);

        // Readonly meta, callee credits anyway: checked credit
        // denies, debit rolls back.
        let mut engine = Engine::new(sysvar_state());
        let caller = frame(vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::writable(VAULT),
            CpiAccountMeta::readonly(*sysvar),
            CpiAccountMeta::readonly(CALLEE),
        ]);
        let mut metas = std_metas();
        metas.push(CpiAccountMeta::readonly(*sysvar));
        let mut rig = Rig::new(caller, callee_ix(metas, vec![index as u8]));
        rig.executors = vec![(CALLEE, credit_sysvar)];
        assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
        assert_fee_only(&engine);
        assert_eq!(balance(&engine, sysvar), Some(1_000));
    }

    // Fee payer is the instructions sysvar (funded, system-owned so
    // pre-checks pass): forgery, fee charged, no dispatch.
    let mut state = sysvar_state();
    state.insert(INSTRUCTIONS_SYSVAR_ID, account(100_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(INSTRUCTIONS_SYSVAR_ID),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::readonly(CALLEE),
    ]);
    let instruction = callee_ix(std_metas(), vec![]);
    let seeds: CpiSignerSeeds = Vec::new();
    let executors = [(CALLEE, noop as shc_core::sbpf::CpiExecutorFn)];
    let request = CpiTxRequest {
        tx_id: [0xC9; 32],
        seq: 0,
        fee_payer: INSTRUCTIONS_SYSVAR_ID,
        fee: FEE,
        nonce: 0,
        caller: &caller,
        instruction: &instruction,
        signer_seeds: &seeds,
        executors: &executors,
        max_depth: MAX_CPI_DEPTH,
    };
    let mut budget = SharedComputeBudget::new(100_000_000);
    let err = engine.execute_cpi_tx(&request, &mut budget).unwrap_err();
    assert!(matches!(
        err,
        CpiExecError::BorrowViolation { account, .. } if account == INSTRUCTIONS_SYSVAR_ID
    ));
    assert_eq!(
        balance(&engine, &INSTRUCTIONS_SYSVAR_ID),
        Some(100_000 - FEE)
    );
    assert_eq!(balance(&engine, &BOB), Some(500));
}

#[test]
fn sysvar_never_invokes_and_is_never_an_executor() {
    for sysvar in [
        INSTRUCTIONS_SYSVAR_ID,
        SLOT_HASHES_SYSVAR_ID,
        CLOCK_SYSVAR_ID,
    ] {
        let engine = Engine::new(sysvar_state());
        let caller = CpiFrame::new(
            sysvar,
            vec![
                CpiAccountMeta::writable_signer(PAYER),
                CpiAccountMeta::writable(BOB),
                CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
            ],
        )
        .unwrap();
        let rig = Rig::new(caller, transfer_ix(PAYER, BOB, 10));
        let mut budget = SharedComputeBudget::new(100_000_000);
        let execution = execute_cpi_one(&engine.state, &rig.request(), &mut budget);
        assert!(execution.diff.is_none());
        assert_eq!(execution.return_data, None);
        assert!(matches!(execution.result, Err(CpiExecError::HostConfig(_))));
        assert_eq!(budget.used(), 0);
    }
    for sysvar in ALL_SYSVARS {
        let engine = Engine::new(sysvar_state());
        let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
        rig.executors = vec![(CALLEE, noop), (sysvar, noop)];
        let mut budget = SharedComputeBudget::new(100_000_000);
        let execution = execute_cpi_one(&engine.state, &rig.request(), &mut budget);
        assert!(execution.diff.is_none(), "sysvar executor {sysvar:?}");
        assert!(matches!(execution.result, Err(CpiExecError::HostConfig(_))));
    }
}

#[test]
fn owner_assignment_requires_account_signature() {
    let system_ix = |metas: Vec<CpiAccountMeta>, ix: SystemInstruction| {
        CpiInstruction::new(SYSTEM_PROGRAM_ID, metas, ix.encode()).unwrap()
    };
    // Assign BOB without BOB signing fails; with signing lands.
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(
        std_frame(),
        system_ix(
            vec![CpiAccountMeta::writable(BOB)],
            SystemInstruction::Assign { owner: CALLEE },
        ),
    );
    assert!(rig.run(&mut engine).is_err());
    assert_eq!(engine.state.get(&BOB).unwrap().owner, SYSTEM_PROGRAM_ID);
    assert_fee_only(&engine);

    let mut engine = Engine::new(base_state());
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable_signer(BOB),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let rig = Rig::new(
        caller,
        system_ix(
            vec![CpiAccountMeta::writable_signer(BOB)],
            SystemInstruction::Assign { owner: CALLEE },
        ),
    );
    rig.run(&mut engine).unwrap();
    assert_eq!(engine.state.get(&BOB).unwrap().owner, CALLEE);

    // Create NEW under OTHER (not dispatching here — canonical
    // create-account allows any owner): unsigned fails, signed lands.
    for sign in [false, true] {
        let mut state = base_state();
        state.insert(PAYER, account(10_000_000, SYSTEM_PROGRAM_ID));
        let mut engine = Engine::new(state);
        let new_meta = if sign {
            CpiAccountMeta::writable_signer(NEW)
        } else {
            CpiAccountMeta::writable(NEW)
        };
        let caller = frame(vec![
            CpiAccountMeta::writable_signer(PAYER),
            new_meta,
            CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
        ]);
        let rig = Rig::new(
            caller,
            system_ix(
                vec![CpiAccountMeta::writable_signer(PAYER), new_meta],
                SystemInstruction::CreateAccount {
                    lamports: 1_000_000,
                    space: 8,
                    owner: OTHER,
                },
            ),
        );
        let result = rig.run(&mut engine);
        if sign {
            result.unwrap();
            let created = engine.state.get(&NEW).unwrap();
            assert_eq!(created.owner, OTHER);
            assert_eq!(created.data.len(), 8);
        } else {
            assert!(result.is_err());
            assert!(engine.state.get(&NEW).is_none());
        }
    }

    // Create a PDA under CALLEE, PDA signing via seeds.
    let (pda, bump) = find_program_address(&[b"pf08-vault"], &CALLER).unwrap();
    let mut state = base_state();
    state.insert(PAYER, account(10_000_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(pda),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let mut rig = Rig::new(
        caller,
        system_ix(
            vec![
                CpiAccountMeta::writable_signer(PAYER),
                CpiAccountMeta::writable_signer(pda),
            ],
            SystemInstruction::CreateAccount {
                lamports: 2_000_000,
                space: 16,
                owner: CALLEE,
            },
        ),
    );
    rig.seeds = vec![vec![b"pf08-vault".to_vec(), vec![bump]]];
    rig.run(&mut engine).unwrap();
    assert_eq!(engine.state.get(&pda).unwrap().owner, CALLEE);
}

#[test]
fn return_data_bytes_cap_and_failure_shapes() {
    // Plain set surfaces bytes; noop surfaces none.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
    rig.executors = vec![(CALLEE, set_return_hello)];
    let mut budget = SharedComputeBudget::new(100_000_000);
    let (outcome, return_data) = engine
        .execute_cpi_tx_with_return_data(&rig.request(), &mut budget)
        .unwrap();
    assert_eq!(outcome.return_data, Some((CALLEE, 5)));
    assert_eq!(return_data, Some((CALLEE, b"hello".to_vec())));

    // Set then fail: nothing surfaces, fee-only diff.
    let engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
    rig.executors = vec![(CALLEE, set_return_then_fail)];
    let mut budget = SharedComputeBudget::new(100_000_000);
    let execution = execute_cpi_one(&engine.state, &rig.request(), &mut budget);
    assert!(execution.result.is_err());
    assert_eq!(execution.return_data, None);
    assert!(!execution.diff.expect("rollback diff").success);

    // Exact cap.
    for (len, ok) in [(MAX_RETURN_DATA, true), (MAX_RETURN_DATA + 1, false)] {
        let engine = Engine::new(base_state());
        let mut rig = Rig::new(
            std_frame(),
            callee_ix(std_metas(), (len as u16).to_le_bytes().to_vec()),
        );
        rig.executors = vec![(CALLEE, set_return_sized)];
        let mut budget = SharedComputeBudget::new(100_000_000);
        let execution = execute_cpi_one(&engine.state, &rig.request(), &mut budget);
        assert_eq!(execution.result.is_ok(), ok, "len {len}");
        assert_eq!(
            execution.return_data,
            ok.then(|| (CALLEE, vec![7u8; MAX_RETURN_DATA]))
        );
    }

    // Nested setter: stands / overwritten / cleared.
    for (mode, expected) in [
        (0u8, Some((OTHER, b"hello".to_vec()))),
        (1, Some((CALLEE, b"outer".to_vec()))),
        (2, None),
    ] {
        let engine = Engine::new(base_state());
        let mut metas = std_metas();
        metas.push(CpiAccountMeta::readonly(OTHER));
        let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![mode]));
        rig.executors = vec![(CALLEE, nested_return_then), (OTHER, set_return_hello)];
        let mut budget = SharedComputeBudget::new(100_000_000);
        let execution = execute_cpi_one(&engine.state, &rig.request(), &mut budget);
        assert!(
            execution.result.is_ok(),
            "mode {mode}: {:?}",
            execution.result
        );
        assert_eq!(execution.return_data, expected, "mode {mode}");
    }
}

fn off_curve_seed_set(count: usize, seed_len: usize) -> Vec<Vec<u8>> {
    for tweak in 0..=u8::MAX {
        let mut seeds: Vec<Vec<u8>> = (0..count)
            .map(|i| vec![(i as u8).wrapping_add(1); seed_len])
            .collect();
        if let Some(last) = seeds.last_mut() {
            if last.is_empty() {
                last.push(tweak);
            } else {
                last[0] = tweak;
            }
        }
        let refs: Vec<&[u8]> = seeds.iter().map(|s| s.as_slice()).collect();
        if create_program_address(&refs, &CALLER).is_ok() {
            return seeds;
        }
    }
    panic!("no off-curve seed set");
}

#[test]
fn signer_seed_caps_exact_at_bridge() {
    let run_with_seeds = |seeds: CpiSignerSeeds| {
        let mut engine = Engine::new(base_state());
        let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
        rig.executors = vec![(CALLEE, noop)];
        rig.seeds = seeds;
        let result = rig.run(&mut engine);
        (result, engine)
    };
    let (result, _) = run_with_seeds(vec![off_curve_seed_set(1, 4); MAX_CPI_SIGNERS]);
    assert!(result.is_ok(), "16 signers: {result:?}");
    let (result, engine) = run_with_seeds(vec![off_curve_seed_set(1, 4); MAX_CPI_SIGNERS + 1]);
    assert!(matches!(result, Err(CpiExecError::Cpi(_))));
    assert_fee_only(&engine);

    let (result, _) = run_with_seeds(vec![off_curve_seed_set(MAX_PDA_SEEDS, 2)]);
    assert!(result.is_ok(), "16 seeds: {result:?}");
    let (result, _) = run_with_seeds(vec![off_curve_seed_set(1, MAX_PDA_SEED_LEN)]);
    assert!(result.is_ok(), "32-byte seed: {result:?}");
    let (result, engine) = run_with_seeds(vec![vec![vec![1u8; MAX_PDA_SEED_LEN + 1]]]);
    assert!(matches!(result, Err(CpiExecError::Cpi(_))));
    assert_fee_only(&engine);
}

#[test]
fn bump_search_is_canonical_and_maximal() {
    for (seeds, program) in [
        (vec![b"vault".as_slice()], CALLER),
        (vec![b"a".as_slice(), b"b".as_slice()], CALLEE),
        (vec![], OTHER),
        (vec![&[9u8; 32][..]], CALLER),
    ] {
        let (address, bump) = find_program_address(&seeds, &program).unwrap();
        assert!((1..=255).contains(&bump));
        assert!(!is_on_curve(&address));
        let bump_seed = [bump];
        let mut with_bump: Vec<&[u8]> = seeds.clone();
        with_bump.push(&bump_seed);
        assert_eq!(
            create_program_address(&with_bump, &program).unwrap(),
            address
        );
        for higher in (bump as u16 + 1)..=255 {
            let higher_seed = [higher as u8];
            let mut candidate: Vec<&[u8]> = seeds.clone();
            candidate.push(&higher_seed);
            assert!(
                create_program_address(&candidate, &program).is_err(),
                "bump {higher} above canonical {bump} must be on-curve"
            );
        }
    }
    // find takes at most 15 caller seeds (bump is the 16th).
    let fifteen: Vec<&[u8]> = vec![b"x"; MAX_PDA_SEEDS - 1];
    assert!(find_program_address(&fifteen, &CALLER).is_ok());
    let sixteen: Vec<&[u8]> = vec![b"x"; MAX_PDA_SEEDS];
    assert!(find_program_address(&sixteen, &CALLER).is_err());
    // Length cap precedes the search: cap error, not bump failure.
    let long = [7u8; MAX_PDA_SEED_LEN + 1];
    assert!(matches!(
        find_program_address(&[&long], &CALLER),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seed_len",
            ..
        })
    ));
}

#[test]
fn noncanonical_lower_bump_pda_still_signs() {
    let mut found = None;
    for tweak in 0..=u8::MAX {
        let seed = [b'p', b'f', b'0', b'8', tweak];
        let Ok((_, canonical)) = find_program_address(&[&seed], &CALLER) else {
            continue;
        };
        for lower in (1..canonical).rev() {
            if let Ok(address) = create_program_address(&[&seed, &[lower]], &CALLER) {
                found = Some((seed, address, lower));
                break;
            }
        }
        if found.is_some() {
            break;
        }
    }
    let (seed, pda, bump) = found.expect("seed with a lower off-curve bump");
    let mut engine = pda_engine(pda);
    let rig = pda_spend_rig(
        pda,
        CpiAccountMeta::writable_signer(pda),
        vec![vec![seed.to_vec(), vec![bump]]],
    );
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &pda), Some(9_750));
}

#[test]
fn privilege_promotion_matrix() {
    let (other_pda, other_bump) = find_program_address(&[b"not-bob"], &CALLER).unwrap();
    assert_ne!(other_pda, BOB);
    for meta in [
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::readonly_signer(BOB),
        CpiAccountMeta::writable_signer(BOB),
    ] {
        for with_seeds in [false, true] {
            let mut engine = Engine::new(base_state());
            let caller = frame(vec![
                CpiAccountMeta::writable_signer(PAYER),
                CpiAccountMeta::readonly(BOB),
                CpiAccountMeta::writable(VAULT),
                CpiAccountMeta::readonly(CALLEE),
            ]);
            let mut rig = Rig::new(
                caller,
                callee_ix(
                    vec![
                        CpiAccountMeta::writable_signer(PAYER),
                        CpiAccountMeta::writable(VAULT),
                        meta,
                    ],
                    vec![],
                ),
            );
            rig.executors = vec![(CALLEE, move_vault_to_bob)];
            if with_seeds {
                rig.seeds = vec![vec![b"not-bob".to_vec(), vec![other_bump]]];
            }
            let err = rig.run(&mut engine).unwrap_err();
            assert!(
                matches!(err, CpiExecError::Cpi(SbpfError::CpiPrivilegeEscalation { account, .. }) if account == BOB),
                "meta {meta:?} seeds {with_seeds}: {err:?}"
            );
            assert_fee_only(&engine);
        }
    }

    // Readonly PDA signer: signer granted, writable never — debit fails.
    let (vault, bump) = find_program_address(&[b"pf08-spend"], &CALLER).unwrap();
    let seeds = vec![vec![b"pf08-spend".to_vec(), vec![bump]]];
    let mut engine = pda_engine(vault);
    let rig = pda_spend_rig(vault, CpiAccountMeta::readonly_signer(vault), seeds.clone());
    assert!(rig.run(&mut engine).is_err());
    assert_eq!(balance(&engine, &vault), Some(10_000));
    // Writable signer with the same seeds spends.
    let mut engine = pda_engine(vault);
    let rig = pda_spend_rig(vault, CpiAccountMeta::writable_signer(vault), seeds);
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &vault), Some(9_750));
}

#[test]
fn duplicate_meta_borrow_forgery_and_payer_downgrade() {
    for dup in [
        CpiAccountMeta::writable(CALLEE),
        CpiAccountMeta::readonly_signer(CALLEE),
    ] {
        let mut engine = Engine::new(base_state());
        let mut metas = std_metas();
        metas.push(CpiAccountMeta::readonly(CALLEE));
        metas.push(dup);
        let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
        rig.executors = vec![(CALLEE, noop)];
        let err = rig.run(&mut engine).unwrap_err();
        assert!(
            matches!(err, CpiExecError::BorrowViolation { account, .. } if account == CALLEE),
            "dup {dup:?}: {err:?}"
        );
        assert_fee_only(&engine);
    }
    // Payer downgraded readonly in metas: legal, fee lands once.
    let mut engine = Engine::new(base_state());
    let metas = vec![
        CpiAccountMeta::readonly(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
    ];
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE));
    assert_eq!(balance(&engine, &BOB), Some(600));
}

#[test]
fn depth_is_stack_bound_not_call_count() {
    // max_depth 2: sibling nested invokes at depth 2 both land.
    // VAULT is OTHER-owned here: OTHER's executor debits it.
    let mut state = base_state();
    state.insert(VAULT, account(10_000, OTHER));
    let mut engine = Engine::new(state);
    let mut metas = std_metas();
    metas.push(CpiAccountMeta::readonly(OTHER));
    let mut rig = Rig::new(std_frame(), callee_ix(metas.clone(), vec![]));
    rig.executors = vec![(CALLEE, invoke_other_twice), (OTHER, move_vault_to_bob)];
    rig.max_depth = 2;
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &VAULT), Some(9_800));
    assert_eq!(balance(&engine, &BOB), Some(700));

    // max_depth 1: same shape exceeds the stack, rolls back.
    let mut state = base_state();
    state.insert(VAULT, account(10_000, OTHER));
    let mut engine = Engine::new(state);
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, invoke_other_twice), (OTHER, move_vault_to_bob)];
    rig.max_depth = 1;
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiDepthExceeded { .. }))
    ));
    assert_fee_only(&engine);
}
