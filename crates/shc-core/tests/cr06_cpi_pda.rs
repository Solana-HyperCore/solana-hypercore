//! Track 06/20: CPI/PDA transaction execution in `exec` — the bridge
//! that lands one top-level invoke (system program for real, or a
//! host-registered model executor) as a versioned-state transaction
//! with fee/nonce, account borrowing, privilege-ceiling and PDA
//! signer-seed enforcement, depth limits, and rollback atomicity.
//!
//! Adversarial focus: privilege forgery. Every forgery attempt must
//! fail with the fee charged and every account change rolled back
//! (or, for pre-check / host-config failures, with no fee and no
//! diff at all). Nothing here claims sample-transaction coverage
//! flips: uncovered sample transactions are gated on executing real
//! sBPF programs, which this bridge does not do.

use shc_core::exec::{
    AccountBorrowLedger, BorrowKind, CpiExecError, CpiTxRequest, Engine, execute_cpi_one,
};
use shc_core::sbpf::{
    CpiAccountMeta, CpiCallContext, CpiFrame, CpiInstruction, CpiSignerSeeds, MAX_CPI_DEPTH,
    SbpfError, SharedComputeBudget, create_program_address, find_program_address,
};
use shc_core::state::{AccountState, State};
use shc_core::system_program::{SYSTEM_PROGRAM_ID, SystemInstruction};
use shc_core::types::{AccountId, TxError};

const PAYER: AccountId = [1; 32];
const BOB: AccountId = [2; 32];
const EVE: AccountId = [3; 32];
const NEW: AccountId = [4; 32];
const CALLER: AccountId = [10; 32];
const CALLEE: AccountId = [11; 32];
const OTHER_PROG: AccountId = [12; 32];
const VAULT: AccountId = [20; 32];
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

/// Payer funded, Bob funded, a callee-owned vault, and the callee
/// program account (loader-owned, with data) in state.
fn base_state() -> State {
    let mut state = State::new();
    state.insert(PAYER, account(100_000, SYSTEM_PROGRAM_ID));
    state.insert(BOB, account(500, SYSTEM_PROGRAM_ID));
    state.insert(VAULT, account(10_000, CALLEE));
    let mut program = account(1_000_000, [99; 32]);
    program.data = vec![1, 2, 3];
    state.insert(CALLEE, program);
    state.insert(SYSTEM_PROGRAM_ID, account(1, SYSTEM_PROGRAM_ID));
    state
}

fn frame(metas: Vec<CpiAccountMeta>) -> CpiFrame {
    CpiFrame::new(CALLER, metas).unwrap()
}

/// Standard caller frame: payer writable signer, Bob and vault
/// writable, both program accounts read-only.
fn std_frame() -> CpiFrame {
    frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ])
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
    fee: u64,
    nonce: u64,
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
            fee: FEE,
            nonce: 0,
            tx_seed: 0xA0,
        }
    }
    fn request(&self) -> CpiTxRequest<'_> {
        CpiTxRequest {
            tx_id: [self.tx_seed; 32],
            seq: 0,
            fee_payer: PAYER,
            fee: self.fee,
            nonce: self.nonce,
            caller: &self.caller,
            instruction: &self.instruction,
            signer_seeds: &self.seeds,
            executors: &self.executors,
            max_depth: self.max_depth,
        }
    }
    fn run(&self, engine: &mut Engine) -> Result<shc_core::sbpf::CpiOutcome, CpiExecError> {
        let mut budget = SharedComputeBudget::new(10_000_000);
        engine.execute_cpi_tx(&self.request(), &mut budget)
    }
}

fn balance(engine: &Engine, id: &AccountId) -> Option<u64> {
    engine.state.get(id).map(|a| a.lamports)
}

/// The fee-only rollback shape: payer debited exactly the fee and
/// nonce advanced; every other seeded balance untouched.
fn assert_fee_only(engine: &Engine) {
    assert_eq!(balance(engine, &PAYER), Some(100_000 - FEE));
    assert_eq!(engine.state.get(&PAYER).unwrap().nonce, 1);
    assert_eq!(balance(engine, &BOB), Some(500));
    assert_eq!(balance(engine, &VAULT), Some(10_000));
}

// ---- executors (host model callees) -----------------------------------

fn move_vault_to_bob(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&BOB, 100)
}

fn move_then_fail(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&BOB, 100)?;
    Err(SbpfError::CpiMalformedInstruction("callee boom"))
}

fn credit_new_then_fail(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&NEW, 100)?;
    Err(SbpfError::CpiMalformedInstruction("callee boom"))
}

fn credit_new(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&NEW, 100)
}

fn unpaired_credit(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.credit_lamports(&BOB, 100)
}

fn credit_readonly_bob(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&BOB, 100)
}

fn write_vault_data(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_account_data(&VAULT, vec![7, 7, 7])
}

fn write_bob_data(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    // Bob is system-owned, not owned by the callee: must be denied.
    ctx.set_account_data(&BOB, vec![7])
}

fn nested_system_transfer(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    ctx.invoke(&transfer_ix(PAYER, BOB, 40))?;
    Ok(())
}

/// Nested privilege forgery: Bob was granted writable non-signer;
/// try to spend from Bob as signer in a nested invoke, catch the
/// failure, and return Ok. Canonical CPI failure aborts the whole
/// transaction, so catching must not save it.
fn nested_forge_and_catch(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    let forged = transfer_ix(BOB, PAYER, 1);
    let _ = ctx.invoke(&forged);
    Ok(())
}

/// Self-CPI recursion driven by the first data byte.
fn recurse(ctx: &mut CpiCallContext<'_>, ix: &CpiInstruction) -> Result<(), SbpfError> {
    let remaining = ix.data().first().copied().unwrap_or(0);
    if remaining == 0 {
        return Ok(());
    }
    let next = CpiInstruction::new(
        CALLEE,
        vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::writable(VAULT),
            CpiAccountMeta::readonly(CALLEE),
            CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
        ],
        vec![remaining - 1],
    )?;
    ctx.invoke(&next)?;
    Ok(())
}

fn callee_ix(metas: Vec<CpiAccountMeta>, data: Vec<u8>) -> CpiInstruction {
    CpiInstruction::new(CALLEE, metas, data).unwrap()
}

fn std_callee_metas() -> Vec<CpiAccountMeta> {
    vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
    ]
}

// ---- happy paths --------------------------------------------------------

#[test]
fn system_transfer_lands_with_fee_nonce_and_duplicate_guard() {
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 300));
    let outcome = rig.run(&mut engine).unwrap();
    assert_eq!(outcome.program_id, SYSTEM_PROGRAM_ID);
    assert_eq!(outcome.depth, 1);
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE - 300));
    assert_eq!(balance(&engine, &BOB), Some(800));
    assert_eq!(engine.state.get(&PAYER).unwrap().nonce, 1);
    assert_eq!(engine.seen_count(), 1);
    // Same id again: duplicate, no second fee.
    let err = rig.run(&mut engine).unwrap_err();
    assert_eq!(err, CpiExecError::PreCheck(TxError::Duplicate));
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE - 300));
}

#[test]
fn callee_observes_post_fee_balance() {
    // Payer holds 1_000, fee 5: transferring 995 succeeds only if
    // the fee was debited first and the callee sees 995; 996 must
    // fail inside the system program and roll back to fee-only.
    let mut state = base_state();
    state.insert(PAYER, account(1_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let mut rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 996));
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_eq!(balance(&engine, &PAYER), Some(995));
    assert_eq!(balance(&engine, &BOB), Some(500));

    let mut state = base_state();
    state.insert(PAYER, account(1_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    rig.tx_seed = 0xA1;
    rig.instruction = transfer_ix(PAYER, BOB, 995);
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &BOB), Some(500 + 995));
    // Payer drained to zero: purged, not retained.
    assert_eq!(balance(&engine, &PAYER), None);
}

#[test]
fn model_executor_moves_own_vault_and_commits_owner_write() {
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_callee_metas(), vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &VAULT), Some(9_900));
    assert_eq!(balance(&engine, &BOB), Some(600));
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE));
}

#[test]
fn owner_data_write_commits_through_owner_writes() {
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_callee_metas(), vec![]));
    rig.executors = vec![(CALLEE, write_vault_data)];
    // Diff-level view: the owner-write authorization is explicit.
    let mut budget = SharedComputeBudget::new(10_000_000);
    let execution = execute_cpi_one(&engine.state, &rig.request(), &mut budget);
    assert!(execution.result.is_ok());
    assert_eq!(execution.owner_writes, vec![(VAULT, CALLEE)]);
    rig.run(&mut engine).unwrap();
    assert_eq!(engine.state.get(&VAULT).unwrap().data, vec![7, 7, 7]);
}

#[test]
fn created_account_commits_and_failed_creation_rolls_back() {
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::writable(NEW),
    ];
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::writable(NEW),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    // Success: NEW is created by the credit.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(caller.clone(), callee_ix(metas.clone(), vec![]));
    rig.executors = vec![(CALLEE, credit_new)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &NEW), Some(100));
    assert_eq!(engine.state.get(&NEW).unwrap().version, 1);
    // Failure after creation: NEW must not exist afterwards.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(caller, callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, credit_new_then_fail)];
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_eq!(balance(&engine, &NEW), None);
    assert_fee_only(&engine);
}

// ---- PDA signer seeds ---------------------------------------------------

fn pda_vault() -> (AccountId, u8) {
    find_program_address(&[b"vault"], &CALLER).unwrap()
}

fn pda_state(vault: AccountId) -> State {
    let mut state = base_state();
    state.insert(vault, account(10_000, SYSTEM_PROGRAM_ID));
    state
}

fn pda_frame(vault: AccountId, vault_meta: CpiAccountMeta) -> CpiFrame {
    let _ = vault;
    frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        vault_meta,
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ])
}

#[test]
fn pda_signer_seeds_authorize_system_transfer() {
    let (vault, bump) = pda_vault();
    let mut engine = Engine::new(pda_state(vault));
    let mut rig = Rig::new(
        pda_frame(vault, CpiAccountMeta::writable(vault)),
        transfer_ix(vault, BOB, 250),
    );
    rig.seeds = vec![vec![b"vault".to_vec(), vec![bump]]];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &vault), Some(9_750));
    assert_eq!(balance(&engine, &BOB), Some(750));
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE));
}

#[test]
fn pda_forgery_variants_all_roll_back() {
    let (vault, bump) = pda_vault();

    // (a) No seeds: signer privilege cannot appear from nowhere.
    let mut engine = Engine::new(pda_state(vault));
    let rig = Rig::new(
        pda_frame(vault, CpiAccountMeta::writable(vault)),
        transfer_ix(vault, BOB, 250),
    );
    assert_eq!(
        rig.run(&mut engine).unwrap_err(),
        CpiExecError::Cpi(SbpfError::CpiPrivilegeEscalation {
            account: vault,
            signer: true,
            writable: false,
        })
    );
    assert_eq!(balance(&engine, &vault), Some(10_000));
    assert_eq!(balance(&engine, &BOB), Some(500));
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE));

    // (b) Seeds for another program's PDA: derivation is under the
    // caller only, so the other program's vault address gains
    // nothing from the caller's seeds.
    let (foreign_vault, foreign_bump) = find_program_address(&[b"vault"], &OTHER_PROG).unwrap();
    let mut engine = Engine::new(pda_state(foreign_vault));
    let mut rig = Rig::new(
        pda_frame(foreign_vault, CpiAccountMeta::writable(foreign_vault)),
        transfer_ix(foreign_vault, BOB, 250),
    );
    rig.seeds = vec![vec![b"vault".to_vec(), vec![foreign_bump]]];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiPrivilegeEscalation { .. }))
    ));
    assert_eq!(balance(&engine, &foreign_vault), Some(10_000));

    // (c) Wrong bump: derives a different address (or on-curve);
    // either way the real vault is not signed for.
    let mut engine = Engine::new(pda_state(vault));
    let mut rig = Rig::new(
        pda_frame(vault, CpiAccountMeta::writable(vault)),
        transfer_ix(vault, BOB, 250),
    );
    rig.seeds = vec![vec![b"vault".to_vec(), vec![bump.wrapping_sub(1)]]];
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_eq!(balance(&engine, &vault), Some(10_000));
    assert_eq!(balance(&engine, &BOB), Some(500));

    // (d) Seeds mint signer, never writable: vault held read-only,
    // requested writable signer with correct seeds still escalates.
    let mut engine = Engine::new(pda_state(vault));
    let mut rig = Rig::new(
        pda_frame(vault, CpiAccountMeta::readonly(vault)),
        transfer_ix(vault, BOB, 250),
    );
    rig.seeds = vec![vec![b"vault".to_vec(), vec![bump]]];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiPrivilegeEscalation {
            writable: true,
            ..
        }))
    ));
    assert_eq!(balance(&engine, &vault), Some(10_000));

    // (e) Correct seeds, but the PDA is not in the caller frame:
    // seeds do not conjure accounts into the invoke.
    let mut engine = Engine::new(pda_state(vault));
    let mut rig = Rig::new(std_frame(), transfer_ix(vault, BOB, 250));
    rig.seeds = vec![vec![b"vault".to_vec(), vec![bump]]];
    assert_eq!(
        rig.run(&mut engine).unwrap_err(),
        CpiExecError::Cpi(SbpfError::CpiAccountNotInCaller { account: vault })
    );
    assert_fee_only(&engine);

    // (f) Seeds present but the signer requested is Bob, not the
    // PDA: an unrelated valid seed set grants Bob nothing.
    let mut engine = Engine::new(pda_state(vault));
    let mut rig = Rig::new(
        pda_frame(vault, CpiAccountMeta::writable(vault)),
        transfer_ix(BOB, PAYER, 1),
    );
    rig.seeds = vec![vec![b"vault".to_vec(), vec![bump]]];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiPrivilegeEscalation {
            account: BOB,
            signer: true,
            ..
        }))
    ));
    assert_eq!(balance(&engine, &BOB), Some(500));
}

#[test]
fn signer_seed_caps_and_on_curve_seeds_rejected() {
    let (vault, bump) = pda_vault();
    // 17 signers exceeds MAX_CPI_SIGNERS (16).
    let mut engine = Engine::new(pda_state(vault));
    let mut rig = Rig::new(
        pda_frame(vault, CpiAccountMeta::writable(vault)),
        transfer_ix(vault, BOB, 1),
    );
    rig.seeds = (0..17)
        .map(|_| vec![b"vault".to_vec(), vec![bump]])
        .collect();
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiArgumentTooLarge { .. }))
    ));
    assert_eq!(balance(&engine, &vault), Some(10_000));

    // One seed over the 32-byte cap.
    let mut engine = Engine::new(pda_state(vault));
    let mut rig = Rig::new(
        pda_frame(vault, CpiAccountMeta::writable(vault)),
        transfer_ix(vault, BOB, 1),
    );
    rig.seeds = vec![vec![vec![0u8; 33]]];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiArgumentTooLarge { .. }))
    ));

    // On-curve seed set fails derivation even when no meta needs
    // the signer (canonical invoke_signed validates every seed set).
    let on_curve_bump = (1..=255u8)
        .find(|b| create_program_address(&[b"vault", &[*b]], &CALLER).is_err())
        .expect("some bump derives on-curve");
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 1));
    rig.seeds = vec![vec![b"vault".to_vec(), vec![on_curve_bump]]];
    assert_eq!(
        rig.run(&mut engine).unwrap_err(),
        CpiExecError::Cpi(SbpfError::PdaAddressOnCurve)
    );
    assert_fee_only(&engine);
}

// ---- privilege / borrowing forgery --------------------------------------

#[test]
fn duplicate_meta_privilege_smuggling_rejected() {
    // Bob held writable non-signer. Splitting the request into a
    // writable entry plus a read-only-signer entry merges to
    // writable signer: still escalation.
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::readonly_signer(BOB),
            CpiAccountMeta::writable(PAYER),
        ],
        SystemInstruction::Transfer { lamports: 1 }.encode(),
    )
    .unwrap();
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(std_frame(), ix);
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiPrivilegeEscalation {
            account: BOB,
            signer: true,
            ..
        }))
    ));
    assert_fee_only(&engine);

    // Mirror image: Bob held read-only signer, split request merges
    // to writable signer: writable escalation.
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::readonly_signer(BOB),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::readonly_signer(BOB),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::writable(PAYER),
        ],
        SystemInstruction::Transfer { lamports: 1 }.encode(),
    )
    .unwrap();
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(caller, ix);
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiPrivilegeEscalation {
            account: BOB,
            writable: true,
            ..
        }))
    ));
    assert_fee_only(&engine);
}

#[test]
fn program_account_borrowing_forgery_rejected() {
    // Callee program account passed writable (frame holds it
    // read-only): exclusive borrow conflicts with the executable
    // shared borrow.
    let mut metas = std_callee_metas();
    metas.push(CpiAccountMeta::writable(CALLEE));
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::BorrowViolation {
            account: CALLEE,
            ..
        })
    ));
    assert_fee_only(&engine);

    // Callee program account passed as signer.
    let mut metas = std_callee_metas();
    metas.push(CpiAccountMeta::readonly_signer(CALLEE));
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::BorrowViolation {
            account: CALLEE,
            ..
        })
    ));
    assert_fee_only(&engine);

    // Caller program account passed writable to the callee.
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(CALLER),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let mut metas = std_callee_metas();
    metas.push(CpiAccountMeta::writable(CALLER));
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(caller, callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::BorrowViolation {
            account: CALLER,
            ..
        })
    ));
    assert_fee_only(&engine);

    // Callee program account absent from the caller frame.
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(caller, transfer_ix(PAYER, BOB, 1));
    // System program account IS in this frame; remove it instead:
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
    ]);
    let rig = Rig { caller, ..rig };
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::BorrowViolation {
            account: SYSTEM_PROGRAM_ID,
            ..
        })
    ));
    assert_fee_only(&engine);

    // Frame itself holds the callee program account writable.
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::writable(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(caller, callee_ix(std_callee_metas(), vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::BorrowViolation {
            account: CALLEE,
            ..
        })
    ));
    assert_fee_only(&engine);
}

#[test]
fn fee_payer_and_unknown_account_forgery_rejected() {
    // Fee payer held writable but not signer in the frame.
    let caller = frame(vec![
        CpiAccountMeta::writable(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(caller, transfer_ix(PAYER, BOB, 1));
    let mut budget = SharedComputeBudget::new(10_000_000);
    let err = engine
        .execute_cpi_tx(&rig.request(), &mut budget)
        .unwrap_err();
    assert!(matches!(
        err,
        CpiExecError::BorrowViolation { account: PAYER, .. }
    ));
    assert_eq!(budget.used(), 0, "rejected before dispatch");
    assert_fee_only(&engine);

    // Account the caller does not hold at all.
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(std_frame(), transfer_ix(PAYER, EVE, 1));
    assert_eq!(
        rig.run(&mut engine).unwrap_err(),
        CpiExecError::Cpi(SbpfError::CpiAccountNotInCaller { account: EVE })
    );
    assert_fee_only(&engine);
}

#[test]
fn borrow_ledger_conflict_rules() {
    let mut ledger = AccountBorrowLedger::new();
    ledger.acquire(BOB, BorrowKind::Shared).unwrap();
    ledger.acquire(BOB, BorrowKind::Shared).unwrap();
    assert_eq!(ledger.kind_of(&BOB), Some(BorrowKind::Shared));
    // Upgrade shared -> exclusive conflicts.
    assert!(matches!(
        ledger.acquire(BOB, BorrowKind::Exclusive),
        Err(CpiExecError::BorrowViolation { account: BOB, .. })
    ));
    ledger.release(&BOB);
    ledger.release(&BOB);
    assert_eq!(ledger.kind_of(&BOB), None);
    ledger.acquire(BOB, BorrowKind::Exclusive).unwrap();
    // Shared borrow of an exclusively held account conflicts.
    assert!(ledger.acquire(BOB, BorrowKind::Shared).is_err());
    ledger.acquire(BOB, BorrowKind::Exclusive).unwrap();
}

// ---- nested invoke, depth, rollback -------------------------------------

#[test]
fn nested_invoke_depth_boundary() {
    // Depth 1: callee's nested system transfer exceeds the bound.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_callee_metas(), vec![]));
    rig.executors = vec![(CALLEE, nested_system_transfer)];
    rig.max_depth = 1;
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiDepthExceeded { .. }))
    ));
    assert_fee_only(&engine);
    // Depth 2: the same nested invoke lands.
    let mut engine = Engine::new(base_state());
    rig.max_depth = 2;
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &BOB), Some(540));
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE - 40));
}

#[test]
fn self_cpi_within_depth_and_exhaustion_rolls_back() {
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ];
    // Two self-invokes below the top call: within MAX_CPI_DEPTH.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(metas.clone(), vec![2]));
    rig.executors = vec![(CALLEE, recurse)];
    rig.run(&mut engine).unwrap();
    assert_fee_only(&engine);
    // Ten levels: depth exhaustion, fee-only rollback, no partial
    // state from the levels that did run.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![10]));
    rig.executors = vec![(CALLEE, recurse)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiDepthExceeded { .. }))
    ));
    assert_fee_only(&engine);
}

#[test]
fn nested_forgery_caught_by_callee_still_aborts() {
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_callee_metas(), vec![]));
    rig.executors = vec![(CALLEE, nested_forge_and_catch)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiPrivilegeEscalation {
            account: BOB,
            ..
        }))
    ));
    assert_fee_only(&engine);
}

#[test]
fn callee_failure_and_unpaired_credit_roll_back_atomically() {
    // Callee moves lamports then errors: both moves roll back.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_callee_metas(), vec![]));
    rig.executors = vec![(CALLEE, move_then_fail)];
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_fee_only(&engine);
    // The failed transaction landed (fee diff): id is consumed.
    assert_eq!(engine.seen_count(), 1);

    // Unpaired credit mints lamports: conservation guard rejects.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_callee_metas(), vec![]));
    rig.executors = vec![(CALLEE, unpaired_credit)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(
            SbpfError::CpiLamportConservationViolated { .. }
        ))
    ));
    assert_fee_only(&engine);
}

#[test]
fn readonly_and_non_owner_writes_denied() {
    // Bob granted read-only to the callee; crediting him is denied
    // and the vault debit rolls back with it.
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::readonly(BOB),
        CpiAccountMeta::writable(VAULT),
    ];
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, credit_readonly_bob)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiAccountWriteDenied { .. }))
    ));
    assert_fee_only(&engine);

    // Data write on an account the callee does not own.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_callee_metas(), vec![]));
    rig.executors = vec![(CALLEE, write_bob_data)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiAccountWriteDenied { .. }))
    ));
    assert_fee_only(&engine);
    assert!(engine.state.get(&BOB).unwrap().data.is_empty());
}

// ---- pre-checks, host config, budget ------------------------------------

#[test]
fn prechecks_and_host_config_charge_no_fee() {
    // Wrong nonce.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 1));
    rig.nonce = 7;
    assert_eq!(
        rig.run(&mut engine).unwrap_err(),
        CpiExecError::PreCheck(TxError::InvalidNonce {
            expected: 0,
            got: 7
        })
    );
    assert_eq!(balance(&engine, &PAYER), Some(100_000));
    assert_eq!(engine.seen_count(), 0, "pre-check failure burns no id");

    // Fee above balance.
    let mut rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 1));
    rig.fee = 200_000;
    assert_eq!(
        rig.run(&mut engine).unwrap_err(),
        CpiExecError::PreCheck(TxError::InsufficientForFee)
    );
    assert_eq!(balance(&engine, &PAYER), Some(100_000));

    // Depth outside 1..=MAX_CPI_DEPTH is host config, no fee.
    for depth in [0, MAX_CPI_DEPTH + 1] {
        let mut rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 1));
        rig.max_depth = depth;
        assert!(matches!(
            rig.run(&mut engine),
            Err(CpiExecError::HostConfig(_))
        ));
        assert_eq!(balance(&engine, &PAYER), Some(100_000));
    }

    // Registering an executor for the system program is host
    // config, no fee, and cannot replace system dispatch.
    let mut rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 1));
    rig.executors = vec![(SYSTEM_PROGRAM_ID, move_vault_to_bob)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::HostConfig(_))
    ));
    assert_eq!(balance(&engine, &PAYER), Some(100_000));
    assert_eq!(engine.seen_count(), 0);
}

#[test]
fn budget_exhaustion_charges_fee_but_no_compute() {
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 1));
    let mut budget = SharedComputeBudget::new(10);
    let err = engine
        .execute_cpi_tx(&rig.request(), &mut budget)
        .unwrap_err();
    assert!(matches!(
        err,
        CpiExecError::Cpi(SbpfError::CpiComputeBudgetExceeded { .. })
    ));
    assert_eq!(budget.used(), 0);
    assert_fee_only(&engine);
}

#[test]
fn unregistered_callee_is_never_fake_success() {
    // Callee in frame but no executor registered and not the
    // system program: explicit failure, fee-only rollback.
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(std_frame(), callee_ix(std_callee_metas(), vec![]));
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_fee_only(&engine);
}
