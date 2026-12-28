//! Track 05/20: CPI/PDA canonical semantics, differential
//! style. Complements `cr06_cpi_pda` (basic ceiling / PDA / rollback
//! bridge) with the canonical edges a differential oracle would pin:
//!
//! * protected program/sysvar accounts beyond caller/callee (system
//!   program, known natives, registered nested callees, sysvars)
//!   cannot be handed writable or as signer, credited, or rewritten;
//! * callee program account must exist, caller is never the system
//!   program, fee payer is never a program account;
//! * writable version-`u64::MAX` accounts fail before dispatch with
//!   the fee charged, not only at commit with no fee;
//! * canonical data-growth bound (realloc) vs create/allocate
//!   sizing exemption;
//! * PDA seeds: non-canonical bump, bump 0, empty seed, seed-split
//!   aliasing, 16-seed cap boundary, unused/duplicate seed sets,
//!   readonly PDA signer, multiple PDA signers, nested
//!   `invoke_signed` deriving under the nested caller only;
//! * privilege downgrade is legal, transitive escalation is not,
//!   cycles/self-CPI are legal within the exact depth boundary;
//! * inner success + outer failure and caught inner failure both
//!   roll back atomically; a panicking callee rolls back;
//! * system-program CPI differential: zero/self transfer legal,
//!   crediting a program-owned account legal, debiting one via the
//!   system program (even with PDA signer seeds) is not;
//! * owner-write authorization only from programs that can dispatch
//!   in the invoke (callee / registered nested callees), not from
//!   caller ownership alone.

use shc_core::exec::{
    CpiExecError, CpiTxRequest, Engine, MAX_PERMITTED_DATA_INCREASE, execute_cpi_one,
};
use shc_core::memo_program::MEMO_PROGRAM_ID;
use shc_core::rent_sysvar::RENT_SYSVAR_ID;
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
const OTHER: AccountId = [12; 32];
const THIRD: AccountId = [13; 32];
const VAULT: AccountId = [20; 32];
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

/// Payer/Bob/Eve funded, a callee-owned vault, and program accounts
/// for callee/other/third plus the system program in state. The
/// caller program account is deliberately absent (the bridge does
/// not require it; the callee's must exist).
fn base_state() -> State {
    let mut state = State::new();
    state.insert(PAYER, account(100_000, SYSTEM_PROGRAM_ID));
    state.insert(BOB, account(500, SYSTEM_PROGRAM_ID));
    state.insert(EVE, account(500, SYSTEM_PROGRAM_ID));
    state.insert(VAULT, account(10_000, CALLEE));
    state.insert(CALLEE, program_account());
    state.insert(OTHER, program_account());
    state.insert(THIRD, program_account());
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
        CpiAccountMeta::writable(EVE),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(OTHER),
        CpiAccountMeta::readonly(THIRD),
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

fn callee_ix(metas: Vec<CpiAccountMeta>, data: Vec<u8>) -> CpiInstruction {
    CpiInstruction::new(CALLEE, metas, data).unwrap()
}

fn std_metas() -> Vec<CpiAccountMeta> {
    vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
    ]
}

struct Rig {
    caller: CpiFrame,
    instruction: CpiInstruction,
    seeds: CpiSignerSeeds,
    executors: Vec<(AccountId, shc_core::sbpf::CpiExecutorFn)>,
    max_depth: usize,
    fee_payer: AccountId,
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
            fee_payer: PAYER,
            tx_seed: 0xB0,
        }
    }
    fn request(&self) -> CpiTxRequest<'_> {
        CpiTxRequest {
            tx_id: [self.tx_seed; 32],
            seq: 0,
            fee_payer: self.fee_payer,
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
}

// ---- executors ----------------------------------------------------------

fn move_vault_to_bob(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&BOB, 100)
}

fn debit_vault_credit_payer(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&PAYER, 100)
}

/// Credit whichever protected account the data byte names, after
/// debiting the vault: the classic "credit the program account"
/// forgery shape.
fn credit_named(ctx: &mut CpiCallContext<'_>, ix: &CpiInstruction) -> Result<(), SbpfError> {
    let target = match ix.data().first().copied().unwrap_or(0) {
        0 => SYSTEM_PROGRAM_ID,
        1 => OTHER,
        2 => RENT_SYSVAR_ID,
        3 => MEMO_PROGRAM_ID,
        _ => BOB,
    };
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&target, 100)
}

fn grow_vault(ctx: &mut CpiCallContext<'_>, ix: &CpiInstruction) -> Result<(), SbpfError> {
    let len = u32::from_le_bytes(ix.data()[..4].try_into().unwrap()) as usize;
    ctx.set_account_data(&VAULT, vec![7; len])
}

fn nested_transfer_then_fail(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    ctx.invoke(&transfer_ix(PAYER, BOB, 40))?;
    Err(SbpfError::CpiMalformedInstruction("outer boom"))
}

fn nested_insufficient_and_catch(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    // Inner failure (insufficient funds) caught and swallowed:
    // canonical CPI failure still aborts the whole invoke.
    let _ = ctx.invoke(&transfer_ix(PAYER, BOB, 10_000_000));
    Ok(())
}

fn nested_writable_escalation_and_catch(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    // Bob was granted read-only at the top level; asking for him
    // writable one level down is transitive escalation.
    let _ = ctx.invoke(&transfer_ix(PAYER, BOB, 1));
    Ok(())
}

fn panic_after_debit(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.debit_lamports(&VAULT, 100)?;
    panic!("callee panic (nr05 rollback probe)");
}

fn set_return_data(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_return_data(b"hi")
}

/// Cycle leg A (the root caller program, registered as a nested
/// callee): invoke the system program for a transfer.
fn cycle_a(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.invoke(&transfer_ix(PAYER, BOB, 40))?;
    Ok(())
}

/// Cycle leg B (the top callee): invoke back into A, then debit
/// its own vault. A -> B -> A -> system is a legal cycle.
fn cycle_b(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    let ix = CpiInstruction::new(
        CALLER,
        vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::writable(VAULT),
            CpiAccountMeta::readonly(CALLER),
            CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
        ],
        vec![],
    )?;
    ctx.invoke(&ix)?;
    ctx.debit_lamports(&VAULT, 100)?;
    ctx.credit_lamports(&BOB, 100)
}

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

/// Nested `invoke_signed`: data byte 0 derives the PDA under this
/// program (CALLEE, the nested caller) and spends from it; byte 1
/// tries to spend from the root caller's PDA with the same seeds,
/// which must not sign under this program.
fn nested_pda_spend(ctx: &mut CpiCallContext<'_>, ix: &CpiInstruction) -> Result<(), SbpfError> {
    let forge = ix.data().first().copied().unwrap_or(0) == 1;
    let (pda, bump) = find_program_address(&[b"nested"], if forge { &CALLER } else { &CALLEE })
        .expect("pda derives");
    let transfer = transfer_ix(pda, BOB, 60);
    ctx.invoke_signed(&transfer, &vec![vec![b"nested".to_vec(), vec![bump]]])?;
    Ok(())
}

/// Observe-only executor: succeeds iff the frame metas match the
/// signer/writable shape encoded in the data byte. This pins what
/// privilege the callee actually observed.
fn observe_shape(ctx: &mut CpiCallContext<'_>, ix: &CpiInstruction) -> Result<(), SbpfError> {
    let metas = ctx.frame().accounts();
    let shape = |id: &AccountId| {
        metas
            .iter()
            .find(|m| m.id == *id)
            .map(|m| (m.is_signer, m.is_writable))
    };
    let ok = match ix.data().first().copied().unwrap_or(0) {
        // 0: every non-payer meta is a readonly signer.
        0 => metas
            .iter()
            .filter(|m| m.id != PAYER)
            .all(|m| m.is_signer && !m.is_writable),
        // 1: payer downgraded to writable non-signer, Bob readonly.
        1 => shape(&PAYER) == Some((false, true)) && shape(&BOB) == Some((false, false)),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(SbpfError::CpiMalformedInstruction("unexpected frame shape"))
    }
}

/// Top callee that nested-invokes OTHER (the vault's owner in the
/// owner-authorization test) to move the vault.
fn nested_other_move(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    let ix = CpiInstruction::new(
        OTHER,
        vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::writable(VAULT),
            CpiAccountMeta::readonly(OTHER),
        ],
        vec![],
    )?;
    ctx.invoke(&ix)?;
    Ok(())
}

// ---- protected program / sysvar accounts --------------------------------

#[test]
fn protected_accounts_cannot_be_credited_signed_or_writable() {
    // (selector, target, frame holds target writable)
    for (selector, target) in [
        (0u8, SYSTEM_PROGRAM_ID),
        (1, OTHER),
        (2, RENT_SYSVAR_ID),
        (3, MEMO_PROGRAM_ID),
    ] {
        let mut state = base_state();
        state.insert(RENT_SYSVAR_ID, account(1_000, LOADER));
        state.insert(MEMO_PROGRAM_ID, program_account());
        let mut engine = Engine::new(state);
        let caller = frame(vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::writable(VAULT),
            CpiAccountMeta::writable(target),
            CpiAccountMeta::readonly(CALLEE),
            CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
        ]);
        let metas = vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(VAULT),
            CpiAccountMeta::writable(target),
        ];
        let mut rig = Rig::new(caller, callee_ix(metas, vec![selector]));
        // OTHER is a registered potential nested callee; the rest
        // are identified as system/native/sysvar accounts.
        rig.executors = vec![(CALLEE, credit_named), (OTHER, move_vault_to_bob)];
        let mut budget = SharedComputeBudget::new(100_000_000);
        let err = engine
            .execute_cpi_tx(&rig.request(), &mut budget)
            .unwrap_err();
        assert!(
            matches!(err, CpiExecError::BorrowViolation { account, .. } if account == target),
            "selector {selector}: {err:?}"
        );
        assert_eq!(budget.used(), 0, "rejected before dispatch");
        assert_fee_only(&engine);
    }

    // Signer meta for a registered program account, split across
    // duplicate entries so only the merged union reveals it.
    let mut engine = Engine::new(base_state());
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::writable_signer(OTHER),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(OTHER),
        CpiAccountMeta::readonly_signer(OTHER),
    ];
    let mut rig = Rig::new(caller, callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob), (OTHER, move_vault_to_bob)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::BorrowViolation { account: OTHER, .. })
    ));
    assert_fee_only(&engine);

    // The same accounts read-only are the canonical shape and pass.
    let mut engine = Engine::new(base_state());
    let mut metas = std_metas();
    metas.push(CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID));
    metas.push(CpiAccountMeta::readonly(OTHER));
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob), (OTHER, move_vault_to_bob)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &BOB), Some(600));
}

#[test]
fn callee_must_exist_caller_not_system_payer_not_program() {
    // Callee program account absent from state (but in frame and
    // registered): missing-program failure, fee charged.
    let mut state = base_state();
    state.insert(CALLEE, account(0, LOADER)); // zero-lamport seed stays present
    let mut engine = Engine::new(state);
    // Present-but-empty still dispatches as a model executor; the
    // absent case is the one below.
    let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    rig.run(&mut engine).unwrap();

    let mut state = State::new();
    state.insert(PAYER, account(100_000, SYSTEM_PROGRAM_ID));
    state.insert(BOB, account(500, SYSTEM_PROGRAM_ID));
    state.insert(VAULT, account(10_000, CALLEE));
    state.insert(SYSTEM_PROGRAM_ID, account(1, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::BorrowViolation {
            account: CALLEE,
            ..
        })
    ));
    assert_fee_only(&engine);

    // Caller claiming to be the system program: host config, no
    // fee, no id consumed (signer seeds must never derive under
    // the system id).
    let mut engine = Engine::new(base_state());
    let caller = CpiFrame::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
        ],
    )
    .unwrap();
    let rig = Rig::new(caller, transfer_ix(PAYER, BOB, 1));
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::HostConfig(_))
    ));
    assert_eq!(balance(&engine, &PAYER), Some(100_000));
    assert_eq!(engine.seen_count(), 0);

    // Fee payer is the caller program account (system-owned in
    // state so pre-checks pass): borrow violation, fee-only diff.
    let mut state = base_state();
    state.insert(CALLEE, account(100_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let caller = CpiFrame::new(
        CALLEE,
        vec![
            CpiAccountMeta::writable_signer(CALLEE),
            CpiAccountMeta::writable(BOB),
            CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
        ],
    )
    .unwrap();
    let mut rig = Rig::new(caller, transfer_ix(CALLEE, BOB, 1));
    rig.fee_payer = CALLEE;
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::BorrowViolation {
            account: CALLEE,
            ..
        })
    ));
    assert_eq!(balance(&engine, &CALLEE), Some(100_000 - FEE));
    assert_eq!(balance(&engine, &BOB), Some(500));
}

#[test]
fn writable_version_max_fails_before_dispatch_with_fee() {
    let mut state = base_state();
    let mut bob = account(500, SYSTEM_PROGRAM_ID);
    bob.version = u64::MAX;
    state.insert(BOB, bob);
    let mut engine = Engine::new(state);
    let rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 1));
    let mut budget = SharedComputeBudget::new(100_000_000);
    let err = engine
        .execute_cpi_tx(&rig.request(), &mut budget)
        .unwrap_err();
    assert!(matches!(
        err,
        CpiExecError::AccountChangeViolation { account: BOB, .. }
    ));
    assert_eq!(budget.used(), 0, "no dispatch, no compute");
    assert_fee_only(&engine);
    assert_eq!(engine.seen_count(), 1, "landed fee diff consumes the id");

    // Read-only observation of a version-max account is fine.
    let mut state = base_state();
    let mut bob = account(500, SYSTEM_PROGRAM_ID);
    bob.version = u64::MAX;
    state.insert(BOB, bob);
    let mut engine = Engine::new(state);
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::readonly(BOB),
        CpiAccountMeta::writable(VAULT),
    ];
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, debit_vault_credit_payer)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE + 100));
    assert_eq!(balance(&engine, &BOB), Some(500));
}

// ---- data growth ---------------------------------------------------------

#[test]
fn data_growth_bound_vs_create_allocate_exemption() {
    // Net bound at max_depth 1: callee level + one nested level.
    let bound = MAX_PERMITTED_DATA_INCREASE * 2;
    for (len, should_pass) in [(bound, true), (bound + 1, false), (1_000_000, false)] {
        let mut engine = Engine::new(base_state());
        let mut rig = Rig::new(
            std_frame(),
            callee_ix(std_metas(), (len as u32).to_le_bytes().to_vec()),
        );
        rig.executors = vec![(CALLEE, grow_vault)];
        rig.max_depth = 1;
        let result = rig.run(&mut engine);
        if should_pass {
            result.unwrap();
            assert_eq!(engine.state.get(&VAULT).unwrap().data.len(), len);
        } else {
            assert!(
                matches!(
                    result,
                    Err(CpiExecError::AccountChangeViolation { account: VAULT, .. })
                ),
                "len {len}: {result:?}"
            );
            assert_fee_only(&engine);
            assert!(engine.state.get(&VAULT).unwrap().data.is_empty());
        }
    }

    // Shrink is unrestricted.
    let mut state = base_state();
    let mut vault = account(10_000, CALLEE);
    vault.data = vec![9; 5_000];
    state.insert(VAULT, vault);
    let mut engine = Engine::new(state);
    let mut rig = Rig::new(
        std_frame(),
        callee_ix(std_metas(), 10u32.to_le_bytes().to_vec()),
    );
    rig.executors = vec![(CALLEE, grow_vault)];
    rig.run(&mut engine).unwrap();
    assert_eq!(engine.state.get(&VAULT).unwrap().data, vec![7; 10]);

    // CreateAccount may size a new account past the realloc bound
    // in one instruction (rent-funded).
    let mut state = base_state();
    state.insert(PAYER, account(600_000_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable_signer(NEW),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable_signer(NEW),
        ],
        SystemInstruction::CreateAccount {
            lamports: 350_000_000,
            space: 50_000,
            owner: CALLER,
        }
        .encode(),
    )
    .unwrap();
    Rig::new(caller, ix).run(&mut engine).unwrap();
    let created = engine.state.get(&NEW).unwrap();
    assert_eq!(created.data.len(), 50_000);
    assert!(created.data.iter().all(|b| *b == 0));
    assert_eq!(created.owner, CALLER);

    // Allocate on an empty system account likewise.
    let mut engine = Engine::new(base_state());
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable_signer(BOB),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![CpiAccountMeta::writable_signer(BOB)],
        SystemInstruction::Allocate { space: 50_000 }.encode(),
    )
    .unwrap();
    Rig::new(caller, ix).run(&mut engine).unwrap();
    let bob = engine.state.get(&BOB).unwrap();
    assert_eq!(bob.data.len(), 50_000);
    assert_eq!(bob.owner, SYSTEM_PROGRAM_ID);
}

// ---- PDA seeds, differential ---------------------------------------------

fn pda_rig(vault: AccountId, seeds: CpiSignerSeeds) -> Rig {
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(vault),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let mut rig = Rig::new(caller, transfer_ix(vault, BOB, 250));
    rig.seeds = seeds;
    rig
}

fn pda_engine(vault: AccountId, owner: AccountId) -> Engine {
    let mut state = base_state();
    state.insert(vault, account(10_000, owner));
    Engine::new(state)
}

#[test]
fn pda_noncanonical_bump_zero_bump_and_seed_aliasing() {
    let (canonical, bump) = find_program_address(&[b"vault"], &CALLER).unwrap();

    // Non-canonical bump: a lower bump that still derives
    // off-curve signs for the (different) address it derives.
    // invoke_signed never requires the canonical bump.
    let lower = (1..bump)
        .rev()
        .find(|b| create_program_address(&[b"vault", &[*b]], &CALLER).is_ok())
        .expect("a lower off-curve bump exists");
    let lower_addr = create_program_address(&[b"vault", &[lower]], &CALLER).unwrap();
    assert_ne!(lower_addr, canonical);
    let mut engine = pda_engine(lower_addr, SYSTEM_PROGRAM_ID);
    pda_rig(lower_addr, vec![vec![b"vault".to_vec(), vec![lower]]])
        .run(&mut engine)
        .unwrap();
    assert_eq!(balance(&engine, &lower_addr), Some(9_750));

    // Seed-split aliasing: boundaries are not length-prefixed in
    // the canonical preimage, so ["va","ult",bump] is the same PDA.
    let mut engine = pda_engine(canonical, SYSTEM_PROGRAM_ID);
    pda_rig(
        canonical,
        vec![vec![b"va".to_vec(), b"ult".to_vec(), vec![bump]]],
    )
    .run(&mut engine)
    .unwrap();
    assert_eq!(balance(&engine, &canonical), Some(9_750));

    // Bump 0 is never returned by find, but as an explicit seed it
    // signs if it derives off-curve.
    let (seed, addr) = (0..256u32)
        .find_map(|i| {
            let seed = format!("zero{i}");
            create_program_address(&[seed.as_bytes(), &[0]], &CALLER)
                .ok()
                .map(|addr| (seed, addr))
        })
        .expect("some seed derives off-curve with bump 0");
    let mut engine = pda_engine(addr, SYSTEM_PROGRAM_ID);
    pda_rig(addr, vec![vec![seed.into_bytes(), vec![0]]])
        .run(&mut engine)
        .unwrap();
    assert_eq!(balance(&engine, &addr), Some(9_750));

    // Empty seed is a legal seed.
    let (addr, bump) = find_program_address(&[b""], &CALLER).unwrap();
    let mut engine = pda_engine(addr, SYSTEM_PROGRAM_ID);
    pda_rig(addr, vec![vec![Vec::new(), vec![bump]]])
        .run(&mut engine)
        .unwrap();
    assert_eq!(balance(&engine, &addr), Some(9_750));
}

#[test]
fn pda_seed_count_boundary_and_unused_duplicate_sets() {
    // 15 seeds + bump = 16, the canonical cap: signs.
    let seed_strings: Vec<String> = (0..15).map(|i| format!("s{i}")).collect();
    let seed_refs: Vec<&[u8]> = seed_strings.iter().map(|s| s.as_bytes()).collect();
    let (addr, bump) = find_program_address(&seed_refs, &CALLER).unwrap();
    let mut seeds: Vec<Vec<u8>> = seed_strings.into_iter().map(String::into_bytes).collect();
    seeds.push(vec![bump]);
    assert_eq!(seeds.len(), 16);
    let mut engine = pda_engine(addr, SYSTEM_PROGRAM_ID);
    pda_rig(addr, vec![seeds.clone()]).run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &addr), Some(9_750));

    // 17 seeds: cap rejection, rollback.
    seeds.push(vec![1]);
    let mut engine = pda_engine(addr, SYSTEM_PROGRAM_ID);
    assert!(matches!(
        pda_rig(addr, vec![seeds]).run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiArgumentTooLarge { .. }))
    ));
    assert_eq!(balance(&engine, &addr), Some(10_000));
    assert_eq!(balance(&engine, &BOB), Some(500));

    // Unused and duplicate valid seed sets grant nothing and do
    // not fail the invoke.
    let (vault, bump) = find_program_address(&[b"vault"], &CALLER).unwrap();
    let _ = vault;
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 10));
    rig.seeds = vec![
        vec![b"vault".to_vec(), vec![bump]],
        vec![b"vault".to_vec(), vec![bump]],
    ];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &BOB), Some(510));
}

#[test]
fn pda_readonly_signer_multiple_signers_and_downgrade() {
    // Two PDAs as readonly signers; the callee observes exactly
    // that shape. Seeds mint signer without writable.
    let (pda1, bump1) = find_program_address(&[b"one"], &CALLER).unwrap();
    let (pda2, bump2) = find_program_address(&[b"two"], &CALLER).unwrap();
    let mut state = base_state();
    state.insert(pda1, account(1_000, SYSTEM_PROGRAM_ID));
    state.insert(pda2, account(1_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::readonly(pda1),
        CpiAccountMeta::readonly(pda2),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::readonly_signer(pda1),
        CpiAccountMeta::readonly_signer(pda2),
    ];
    let mut rig = Rig::new(caller, callee_ix(metas, vec![0]));
    rig.seeds = vec![
        vec![b"one".to_vec(), vec![bump1]],
        vec![b"two".to_vec(), vec![bump2]],
    ];
    rig.executors = vec![(CALLEE, observe_shape)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &pda1), Some(1_000));

    // Privilege downgrade is legal: payer signer -> writable
    // non-signer, Bob writable -> readonly, as observed.
    let mut engine = Engine::new(base_state());
    let metas = vec![
        CpiAccountMeta::writable(PAYER),
        CpiAccountMeta::readonly(BOB),
        CpiAccountMeta::writable(VAULT),
    ];
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![1]));
    rig.executors = vec![(CALLEE, observe_shape)];
    rig.run(&mut engine).unwrap();
    assert_fee_only(&engine);

    // But a downgrade cannot be undone one level down, and
    // catching the escalation does not save the invoke.
    let mut engine = Engine::new(base_state());
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::readonly(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ];
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, nested_writable_escalation_and_catch)];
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
fn nested_invoke_signed_derives_under_nested_caller_only() {
    let (pda, _) = find_program_address(&[b"nested"], &CALLEE).unwrap();
    let mut state = base_state();
    state.insert(pda, account(10_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(pda),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(pda),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ];
    let mut rig = Rig::new(caller, callee_ix(metas, vec![0]));
    rig.executors = vec![(CALLEE, nested_pda_spend)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &pda), Some(9_940));
    assert_eq!(balance(&engine, &BOB), Some(560));

    // Same seeds, root caller's PDA: derivation under the nested
    // caller (CALLEE) does not sign for it.
    let (foreign, _) = find_program_address(&[b"nested"], &CALLER).unwrap();
    let mut state = base_state();
    state.insert(foreign, account(10_000, SYSTEM_PROGRAM_ID));
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(foreign),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(foreign),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ];
    let mut rig = Rig::new(caller, callee_ix(metas, vec![1]));
    rig.executors = vec![(CALLEE, nested_pda_spend)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiPrivilegeEscalation { .. }))
    ));
    assert_eq!(balance(&engine, &foreign), Some(10_000));
    assert_fee_only(&engine);
}

// ---- reentrancy / depth / rollback ---------------------------------------

#[test]
fn cycle_reentrancy_and_exact_depth_boundary() {
    // A -> B -> A -> system: cycles are canonical within depth.
    let mut state = base_state();
    state.insert(CALLER, program_account());
    let mut engine = Engine::new(state);
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(CALLER),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(CALLER),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ];
    let mut rig = Rig::new(caller, callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, cycle_b), (CALLER, cycle_a)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &BOB), Some(500 + 40 + 100));
    assert_eq!(balance(&engine, &VAULT), Some(9_900));

    // Exact boundary at MAX_CPI_DEPTH: top invoke is level 1, so
    // 3 further self-invokes fit and the 4th exceeds.
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
        CpiAccountMeta::readonly(CALLEE),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ];
    for (remaining, should_pass) in [(3u8, true), (4, false)] {
        let mut engine = Engine::new(base_state());
        let mut rig = Rig::new(std_frame(), callee_ix(metas.clone(), vec![remaining]));
        rig.executors = vec![(CALLEE, recurse)];
        let result = rig.run(&mut engine);
        if should_pass {
            result.unwrap();
        } else {
            assert!(matches!(
                result,
                Err(CpiExecError::Cpi(SbpfError::CpiDepthExceeded { .. }))
            ));
        }
        assert_fee_only(&engine);
    }
}

#[test]
fn inner_failure_rollback_variants() {
    // Inner success, then outer failure: the inner transfer is
    // rolled back too.
    let mut engine = Engine::new(base_state());
    let mut metas = std_metas();
    metas.push(CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID));
    let mut rig = Rig::new(std_frame(), callee_ix(metas.clone(), vec![]));
    rig.executors = vec![(CALLEE, nested_transfer_then_fail)];
    let mut budget = SharedComputeBudget::new(100_000_000);
    assert!(matches!(
        engine.execute_cpi_tx(&rig.request(), &mut budget),
        Err(CpiExecError::Cpi(_))
    ));
    assert!(budget.used() > 0, "compute kept on failure");
    assert_fee_only(&engine);
    assert_eq!(engine.seen_count(), 1);

    // Caught inner failure still aborts.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, nested_insufficient_and_catch)];
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_fee_only(&engine);

    // Panicking callee after a debit: rollback, fee only.
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
    rig.executors = vec![(CALLEE, panic_after_debit)];
    assert!(matches!(
        rig.run(&mut engine),
        Err(CpiExecError::Cpi(SbpfError::CpiExecutorPanicked { .. }))
    ));
    assert_fee_only(&engine);
}

// ---- system-program differential ------------------------------------------

#[test]
fn system_cpi_canonical_differential() {
    // Zero transfer and self-transfer are legal system CPI
    // (unlike this crate's synthetic transfers).
    for (from, to, amount) in [(PAYER, BOB, 0), (PAYER, PAYER, 100)] {
        let mut engine = Engine::new(base_state());
        Rig::new(std_frame(), transfer_ix(from, to, amount))
            .run(&mut engine)
            .unwrap();
        assert_fee_only(&engine);
    }

    // Crediting a program-owned account is legal for anyone.
    let mut engine = Engine::new(base_state());
    Rig::new(std_frame(), transfer_ix(PAYER, VAULT, 50))
        .run(&mut engine)
        .unwrap();
    assert_eq!(balance(&engine, &VAULT), Some(10_050));

    // Debiting a program-owned account through the system program
    // is not, even with the account as signer in the frame.
    let mut engine = Engine::new(base_state());
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable_signer(VAULT),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    assert!(matches!(
        Rig::new(caller, transfer_ix(VAULT, BOB, 1)).run(&mut engine),
        Err(CpiExecError::Cpi(_))
    ));
    assert_fee_only(&engine);

    // PDA signer seeds do not change that: a caller-owned PDA
    // cannot be system-transferred out of.
    let (pda, bump) = find_program_address(&[b"vault"], &CALLER).unwrap();
    let mut engine = pda_engine(pda, CALLER);
    assert!(matches!(
        pda_rig(pda, vec![vec![b"vault".to_vec(), vec![bump]]]).run(&mut engine),
        Err(CpiExecError::Cpi(_))
    ));
    assert_eq!(balance(&engine, &pda), Some(10_000));

    // Assign: zeroed-data system account may be assigned;
    // non-zero data may not.
    for (data, should_pass) in [(vec![0u8; 16], true), (vec![1u8; 16], false)] {
        let mut state = base_state();
        let mut bob = account(500, SYSTEM_PROGRAM_ID);
        bob.data = data;
        state.insert(BOB, bob);
        let mut engine = Engine::new(state);
        let caller = frame(vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable_signer(BOB),
            CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
        ]);
        let ix = CpiInstruction::new(
            SYSTEM_PROGRAM_ID,
            vec![CpiAccountMeta::writable_signer(BOB)],
            SystemInstruction::Assign { owner: CALLEE }.encode(),
        )
        .unwrap();
        let result = Rig::new(caller, ix).run(&mut engine);
        if should_pass {
            result.unwrap();
            assert_eq!(engine.state.get(&BOB).unwrap().owner, CALLEE);
        } else {
            assert!(matches!(result, Err(CpiExecError::Cpi(_))));
            assert_eq!(engine.state.get(&BOB).unwrap().owner, SYSTEM_PROGRAM_ID);
        }
    }

    // Allocate on an absent account would create a zero-lamport
    // data account, which the diff model cannot represent: the
    // bridge rejects it (fee-only) rather than dropping it.
    let mut engine = Engine::new(base_state());
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable_signer(NEW),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![CpiAccountMeta::writable_signer(NEW)],
        SystemInstruction::Allocate { space: 16 }.encode(),
    )
    .unwrap();
    assert!(matches!(
        Rig::new(caller, ix).run(&mut engine),
        Err(CpiExecError::AccountChangeViolation { account: NEW, .. })
    ));
    assert_eq!(balance(&engine, &NEW), None);
    assert_fee_only(&engine);

    // CreateAccount with a PDA as the new account, signed by seeds.
    let (pda, bump) = find_program_address(&[b"created"], &CALLER).unwrap();
    let mut engine = Engine::new(base_state());
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable(pda),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(PAYER),
            CpiAccountMeta::writable_signer(pda),
        ],
        SystemInstruction::CreateAccount {
            lamports: 2_000_000,
            space: 100,
            owner: CALLER,
        }
        .encode(),
    )
    .unwrap();
    let mut rig = Rig::new(caller, ix);
    rig.seeds = vec![vec![b"created".to_vec(), vec![bump]]];
    // Payer cannot cover 2_000_000 from 100_000; fund it first.
    engine
        .state
        .insert(PAYER, account(10_000_000, SYSTEM_PROGRAM_ID));
    rig.run(&mut engine).unwrap();
    let created = engine.state.get(&pda).unwrap();
    assert_eq!(created.owner, CALLER);
    assert_eq!(created.data.len(), 100);
    assert_eq!(created.lamports, 2_000_000);
}

// ---- borrow / meta differential -------------------------------------------

#[test]
fn borrow_and_meta_differential() {
    // Duplicate metas merge: readonly + writable Bob is writable;
    // writable + readonly-signer Bob (signer held in frame) is a
    // legitimate merged signer.
    let mut engine = Engine::new(base_state());
    let metas = vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::readonly(BOB),
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
    ];
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &BOB), Some(600));

    let mut engine = Engine::new(base_state());
    let caller = frame(vec![
        CpiAccountMeta::writable_signer(PAYER),
        CpiAccountMeta::writable_signer(BOB),
        CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
    ]);
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::readonly_signer(BOB),
            CpiAccountMeta::writable(PAYER),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports: 1 }.encode(),
    )
    .unwrap();
    Rig::new(caller, ix).run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &BOB), Some(499));

    // Fee payer absent from the instruction metas, and callee
    // program account absent from metas (present in frame): both
    // canonical, fee still charged.
    let mut engine = Engine::new(base_state());
    let metas = vec![
        CpiAccountMeta::writable(BOB),
        CpiAccountMeta::writable(VAULT),
    ];
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &PAYER), Some(100_000 - FEE));
    assert_eq!(balance(&engine, &BOB), Some(600));

    // Caller program account passed readonly but not held in the
    // frame: seeds/frame do not conjure it into the invoke.
    let mut engine = Engine::new(base_state());
    let mut metas = std_metas();
    metas.push(CpiAccountMeta::readonly(CALLER));
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    assert_eq!(
        rig.run(&mut engine).unwrap_err(),
        CpiExecError::Cpi(SbpfError::CpiAccountNotInCaller { account: CALLER })
    );
    assert_fee_only(&engine);

    // Constructor caps: accounts, data, frame size.
    assert!(CpiInstruction::new(CALLEE, vec![CpiAccountMeta::readonly(BOB); 65], vec![]).is_err());
    assert!(CpiInstruction::new(CALLEE, vec![], vec![0; 10 * 1024 + 1]).is_err());
    assert!(CpiFrame::new(CALLER, vec![CpiAccountMeta::readonly(BOB); 65]).is_err());
}

// ---- owner-write authorization --------------------------------------------

#[test]
fn owner_write_only_from_dispatchable_programs() {
    // Vault owned by the caller: the callee cannot debit it, and
    // caller ownership alone authorizes no owner write here.
    let mut state = base_state();
    state.insert(VAULT, account(10_000, CALLER));
    let mut engine = Engine::new(state);
    let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    assert!(matches!(rig.run(&mut engine), Err(CpiExecError::Cpi(_))));
    assert_fee_only(&engine);

    // Vault owned by OTHER: top callee cannot debit it directly,
    // but nested-invoking OTHER (its owner) can, and the owner
    // write lands.
    let mut state = base_state();
    state.insert(VAULT, account(10_000, OTHER));
    let mut engine = Engine::new(state);
    let mut metas = std_metas();
    metas.push(CpiAccountMeta::readonly(OTHER));
    let mut rig = Rig::new(std_frame(), callee_ix(metas, vec![]));
    rig.executors = vec![(CALLEE, nested_other_move), (OTHER, move_vault_to_bob)];
    rig.run(&mut engine).unwrap();
    assert_eq!(balance(&engine, &VAULT), Some(9_900));
    assert_eq!(balance(&engine, &BOB), Some(600));
}

// ---- outcome / diff shape ---------------------------------------------------

#[test]
fn return_data_outcome_and_diff_shape() {
    let mut engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
    rig.executors = vec![(CALLEE, set_return_data)];
    let outcome = rig.run(&mut engine).unwrap();
    assert_eq!(outcome.return_data, Some((CALLEE, 2)));
    assert_fee_only(&engine);

    // Diff shape: sorted writes, explicit owner write, read
    // versions covering frame accounts present in state.
    let engine = Engine::new(base_state());
    let mut rig = Rig::new(std_frame(), callee_ix(std_metas(), vec![]));
    rig.executors = vec![(CALLEE, move_vault_to_bob)];
    let mut budget = SharedComputeBudget::new(100_000_000);
    let execution = execute_cpi_one(&engine.state, &rig.request(), &mut budget);
    assert!(execution.result.is_ok());
    assert_eq!(execution.owner_writes, vec![(VAULT, CALLEE)]);
    let diff = execution.diff.expect("success diff");
    assert!(diff.success);
    assert_eq!(diff.fee_charged, FEE);
    let write_ids: Vec<AccountId> = diff.writes.iter().map(|(id, _)| *id).collect();
    let mut sorted = write_ids.clone();
    sorted.sort_unstable();
    assert_eq!(write_ids, sorted, "writes sorted by account id");
    for id in [PAYER, BOB, VAULT, CALLEE, SYSTEM_PROGRAM_ID] {
        assert!(
            diff.read_versions.iter().any(|(read, _)| *read == id),
            "read_versions covers {id:?}"
        );
    }

    // A diff built against a stale snapshot does not commit.
    let mut state = engine.state.clone();
    let mut bob = account(999, SYSTEM_PROGRAM_ID);
    bob.version = 7;
    state.insert(BOB, bob);
    assert!(
        state
            .commit_diff_with_owner_writes(diff, &execution.owner_writes)
            .is_err()
    );
    assert_eq!(state.get(&BOB).unwrap().lamports, 999);

    // Duplicate-id and pre-check shapes stay distinct from CPI
    // failures (no fee for either).
    let mut engine = Engine::new(base_state());
    let rig = Rig::new(std_frame(), transfer_ix(PAYER, BOB, 1));
    rig.run(&mut engine).unwrap();
    assert_eq!(
        rig.run(&mut engine).unwrap_err(),
        CpiExecError::PreCheck(TxError::Duplicate)
    );
}
