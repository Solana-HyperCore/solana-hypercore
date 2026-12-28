#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Safe CPI subset: privilege ceiling, allowlist/system dispatch,
//! depth, reentrancy, shared compute pool, and the C-ABI parse
//! boundary, including adversarial cases. Model-PDA signer seeds,
//! return data, and the Rust ABI live in `sbpf_pda_return_rust.rs`.
//! Local model only; nothing here claims canonical Solana CPI
//! equivalence.

use shc_core::sbpf::{
    CPI_INVOKE_BASE_COST, Config, CpiAccountMeta, CpiCallContext, CpiEngine, CpiFrame,
    CpiInstruction, CpiSyscalls, HEAP_BASE, INPUT_BASE, MAX_CPI_ACCOUNTS, MAX_CPI_DATA_LEN,
    MAX_CPI_DEPTH, Memory, MemoryRegion, Permissions, Program, SYSCALL_SOL_INVOKE_SIGNED_C,
    SYSCALL_SOL_INVOKE_SIGNED_RUST, SbpfError, SharedComputeBudget, encode_raw,
    parse_sol_invoke_signed_c,
};
use shc_core::system_program::{
    Account, AccountMap, SYSTEM_PROGRAM_ID, SystemError, SystemInstruction,
};

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const EVE: [u8; 32] = [3; 32];
const ROOT: [u8; 32] = [200; 32];
const PROG_A: [u8; 32] = [10; 32];
const PROG_B: [u8; 32] = [11; 32];
const PROG_C: [u8; 32] = [12; 32];
const PROG_D: [u8; 32] = [13; 32];

fn transfer_ix(lamports: u64) -> CpiInstruction {
    CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports }.encode(),
    )
    .unwrap()
}

fn engine_with_alice(lamports: u64, max_depth: usize) -> CpiEngine {
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(lamports));
    CpiEngine::new(accounts, max_depth).unwrap()
}

fn root_frame() -> CpiFrame {
    CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap()
}

fn noop(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Ok(())
}

#[test]
fn system_transfer_dispatches_and_charges_shared_pool() {
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let mut budget = SharedComputeBudget::new(1_000_000);
    let ix = transfer_ix(300);
    // base 1000 + 2 accounts * 10 + 12 data bytes = 1032.
    assert_eq!(ix.compute_cost().unwrap(), 1032);
    let out = engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(out.program_id, SYSTEM_PROGRAM_ID);
    assert_eq!(out.depth, 1);
    assert_eq!(out.compute_charged, 1032);
    assert_eq!(budget.used(), 1032);
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 9_700);
    assert_eq!(engine.account(&BOB).unwrap().lamports, 300);
    assert_eq!(engine.dispatched_invokes(), 1);
    assert!(engine.active_programs().is_empty());
}

#[test]
fn privilege_escalation_signer_writable_and_both_rejected() {
    // Caller holds ALICE writable-but-not-signer, BOB readonly.
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(ALICE),
            CpiAccountMeta::readonly(BOB),
        ],
    )
    .unwrap();
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let mut budget = SharedComputeBudget::new(1_000_000);

    // Signer escalation only.
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![CpiAccountMeta::readonly_signer(ALICE)],
        SystemInstruction::Transfer { lamports: 1 }.encode(),
    )
    .unwrap();
    assert_eq!(
        engine.invoke(&caller, &ix, &mut budget).unwrap_err(),
        SbpfError::CpiPrivilegeEscalation {
            account: ALICE,
            signer: true,
            writable: false,
        }
    );
    // Writable escalation only (the full transfer shape).
    let err = engine
        .invoke(&caller, &transfer_ix(1), &mut budget)
        .unwrap_err();
    assert_eq!(
        err,
        SbpfError::CpiPrivilegeEscalation {
            account: ALICE,
            signer: true,
            writable: false,
        },
        "first escalating account is reported"
    );
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![CpiAccountMeta::writable(BOB)],
        vec![],
    )
    .unwrap();
    assert_eq!(
        engine.invoke(&caller, &ix, &mut budget).unwrap_err(),
        SbpfError::CpiPrivilegeEscalation {
            account: BOB,
            signer: false,
            writable: true,
        }
    );
    // Both privileges escalated at once.
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![CpiAccountMeta::writable_signer(BOB)],
        vec![],
    )
    .unwrap();
    assert_eq!(
        engine.invoke(&caller, &ix, &mut budget).unwrap_err(),
        SbpfError::CpiPrivilegeEscalation {
            account: BOB,
            signer: true,
            writable: true,
        }
    );
    // Nothing dispatched, nothing charged, nothing moved.
    assert_eq!(budget.used(), 0);
    assert_eq!(engine.dispatched_invokes(), 0);
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 10_000);
    assert!(engine.account(&BOB).is_none());
}

#[test]
fn account_not_in_caller_and_privilege_downgrade() {
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let _ = engine.register_executor(PROG_A, noop);
    let mut budget = SharedComputeBudget::new(1_000_000);
    // EVE is not held by the caller at all: CPI cannot introduce her.
    let ix = CpiInstruction::new(PROG_A, vec![CpiAccountMeta::readonly(EVE)], vec![]).unwrap();
    assert_eq!(
        engine.invoke(&root_frame(), &ix, &mut budget).unwrap_err(),
        SbpfError::CpiAccountNotInCaller { account: EVE }
    );
    // Downgrading held privileges is fine.
    // Duplicate metas merge privileges canonically:
    // readonly + readonly_signer = readonly_signer, within the
    // caller's writable_signer ceiling.
    let ix = CpiInstruction::new(
        PROG_A,
        vec![
            CpiAccountMeta::readonly(ALICE),
            CpiAccountMeta::readonly_signer(ALICE),
        ],
        vec![],
    )
    .unwrap();
    engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    let ix = CpiInstruction::new(PROG_A, vec![CpiAccountMeta::readonly(ALICE)], vec![]).unwrap();
    engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
}

#[test]
fn allowlist_and_unsupported_program_are_distinct() {
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let mut budget = SharedComputeBudget::new(1_000_000);
    let ix = CpiInstruction::new(PROG_A, vec![], vec![]).unwrap();
    assert_eq!(
        engine.invoke(&root_frame(), &ix, &mut budget).unwrap_err(),
        SbpfError::CpiProgramNotAllowed { program_id: PROG_A }
    );
    engine.allow_program(PROG_A).unwrap();
    assert!(engine.is_allowed(&PROG_A));
    assert_eq!(
        engine.invoke(&root_frame(), &ix, &mut budget).unwrap_err(),
        SbpfError::CpiProgramUnsupported { program_id: PROG_A },
        "allowlisted without an executor must not fake success"
    );
    assert_eq!(budget.used(), 0, "validation failures charge nothing");
    let _ = engine.register_executor(PROG_A, noop);
    engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(budget.used(), CPI_INVOKE_BASE_COST);
}

fn invoke_prog(ctx: &mut CpiCallContext<'_>, prog: [u8; 32]) -> Result<(), SbpfError> {
    let ix = CpiInstruction::new(prog, vec![], vec![]).unwrap();
    ctx.invoke(&ix).map(|_| ())
}
fn to_self(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    invoke_prog(ctx, PROG_A)
}
fn to_b(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    invoke_prog(ctx, PROG_B)
}
fn to_c(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    invoke_prog(ctx, PROG_C)
}
fn to_d(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    invoke_prog(ctx, PROG_D)
}
fn to_a(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    invoke_prog(ctx, PROG_A)
}

#[test]
fn reentrancy_self_and_cycle_rejected() {
    // Canonical: self-CPI and cycles are allowed;
    // only the depth limit stops recursion, and the nested
    // failure aborts the outer invoke.
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let _ = engine.register_executor(PROG_A, to_self);
    let mut budget = SharedComputeBudget::new(1_000_000);
    let ix = CpiInstruction::new(PROG_A, vec![], vec![]).unwrap();
    assert!(matches!(
        engine.invoke(&root_frame(), &ix, &mut budget),
        Err(SbpfError::CpiDepthExceeded { .. })
    ));
    assert_eq!(budget.used(), MAX_CPI_DEPTH as u64 * CPI_INVOKE_BASE_COST);
    assert!(engine.active_programs().is_empty());

    // A -> B -> A cycle recurses to the depth limit too.
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let _ = engine.register_executor(PROG_A, to_b);
    let _ = engine.register_executor(PROG_B, to_a);
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert!(matches!(
        engine.invoke(&root_frame(), &ix, &mut budget),
        Err(SbpfError::CpiDepthExceeded { .. })
    ));
    assert_eq!(budget.used(), MAX_CPI_DEPTH as u64 * CPI_INVOKE_BASE_COST);
    // Root program can be re-entered within the depth limit.
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let _ = engine.register_executor(ROOT, noop);
    let mut budget = SharedComputeBudget::new(1_000_000);
    let ix = CpiInstruction::new(ROOT, vec![], vec![]).unwrap();
    engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
}

#[test]
fn depth_limit_exact_and_exceeded() {
    assert!(CpiEngine::new(AccountMap::new(), 0).is_err());
    assert!(CpiEngine::new(AccountMap::new(), MAX_CPI_DEPTH + 1).is_err());

    // Chain A(1) -> B(2) -> C(3) -> D(4): exactly at the cap succeeds.
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let _ = engine.register_executor(PROG_A, to_b);
    let _ = engine.register_executor(PROG_B, to_c);
    let _ = engine.register_executor(PROG_C, to_d);
    let _ = engine.register_executor(PROG_D, noop);
    let mut budget = SharedComputeBudget::new(1_000_000);
    let ix = CpiInstruction::new(PROG_A, vec![], vec![]).unwrap();
    let out = engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(out.depth, 1);
    assert_eq!(budget.used(), 4 * CPI_INVOKE_BASE_COST);
    assert_eq!(engine.dispatched_invokes(), 4);

    // Same chain with max_depth = 2: C at depth 3 is refused.
    let mut engine = engine_with_alice(10_000, 2);
    let _ = engine.register_executor(PROG_A, to_b);
    let _ = engine.register_executor(PROG_B, to_c);
    let _ = engine.register_executor(PROG_C, noop);
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert_eq!(
        engine.invoke(&root_frame(), &ix, &mut budget).unwrap_err(),
        SbpfError::CpiDepthExceeded {
            max_depth: 2,
            depth: 3,
        }
    );
    assert_eq!(budget.used(), 2 * CPI_INVOKE_BASE_COST);
    assert!(engine.active_programs().is_empty());
}

#[test]
fn shared_budget_exhaustion_top_level() {
    let ix = transfer_ix(300);
    let cost = ix.compute_cost().unwrap();
    // Pool covers exactly one invoke; the caller also charges its own
    // work into the same pool first.
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let mut budget = SharedComputeBudget::new(cost + 50);
    budget.charge(50).unwrap();
    engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(budget.remaining(), 0);
    assert_eq!(
        engine.invoke(&root_frame(), &ix, &mut budget).unwrap_err(),
        SbpfError::CpiComputeBudgetExceeded {
            limit: cost + 50,
            used: cost + 50,
            cost,
        }
    );
    // Second invoke dispatched nothing: balances reflect one transfer.
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 9_700);
    assert_eq!(engine.account(&BOB).unwrap().lamports, 300);
    assert_eq!(budget.used(), cost + 50, "exhaustion charges nothing");
}

fn transfer_twice(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.invoke(&transfer_ix(300))?;
    ctx.invoke(&transfer_ix(300))?;
    Ok(())
}

#[test]
fn shared_budget_exhaustion_nested_rolls_back() {
    // Outer invoke grants ALICE/BOB to PROG_A; it transfers twice.
    // Pool: outer (1000 + 2*10) + one inner transfer (1032), not two.
    let outer = CpiInstruction::new(
        PROG_A,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
        vec![],
    )
    .unwrap();
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let _ = engine.register_executor(PROG_A, transfer_twice);
    let mut budget = SharedComputeBudget::new(1020 + 1032);
    assert!(matches!(
        engine.invoke(&root_frame(), &outer, &mut budget),
        Err(SbpfError::CpiComputeBudgetExceeded { .. })
    ));
    // First inner transfer succeeded, then the outer failed: all
    // account changes rolled back, charges kept.
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 10_000);
    assert!(engine.account(&BOB).is_none());
    assert_eq!(budget.used(), 1020 + 1032);
    assert_eq!(budget.remaining(), 0);
}

fn transfer_then_abort(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    ctx.invoke(&transfer_ix(300))?;
    Err(SbpfError::GuestAbort)
}

#[test]
fn outer_failure_after_nested_success_rolls_back() {
    let outer = CpiInstruction::new(
        PROG_A,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
        vec![],
    )
    .unwrap();
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let _ = engine.register_executor(PROG_A, transfer_then_abort);
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert_eq!(
        engine
            .invoke(&root_frame(), &outer, &mut budget)
            .unwrap_err(),
        SbpfError::GuestAbort
    );
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 10_000);
    assert!(engine.account(&BOB).is_none());
    assert_eq!(budget.used(), 1020 + 1032, "charges are not refunded");
}

fn escalate_from_readonly(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    // This program was granted ALICE readonly; it tries to spend her.
    ctx.invoke(&transfer_ix(300)).map(|_| ())
}

#[test]
fn nested_privilege_ceiling_is_transitive() {
    let outer = CpiInstruction::new(
        PROG_A,
        vec![
            CpiAccountMeta::readonly(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
        vec![],
    )
    .unwrap();
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let _ = engine.register_executor(PROG_A, escalate_from_readonly);
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert_eq!(
        engine
            .invoke(&root_frame(), &outer, &mut budget)
            .unwrap_err(),
        SbpfError::CpiPrivilegeEscalation {
            account: ALICE,
            signer: true,
            writable: true,
        }
    );
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 10_000);
}

#[test]
fn system_program_error_rolls_back_but_keeps_charge() {
    let mut engine = engine_with_alice(100, MAX_CPI_DEPTH);
    let mut budget = SharedComputeBudget::new(1_000_000);
    let err = engine
        .invoke(&root_frame(), &transfer_ix(300), &mut budget)
        .unwrap_err();
    assert_eq!(
        err,
        SbpfError::CpiSystemProgramError(SystemError::InsufficientFunds {
            account: ALICE,
            have: 100,
            need: 300,
        })
    );
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 100);
    assert!(engine.account(&BOB).is_none());
    assert_eq!(budget.used(), 1032);
}

#[test]
fn constructor_caps_and_duplicates() {
    let many: Vec<CpiAccountMeta> = (0..=MAX_CPI_ACCOUNTS)
        .map(|i| CpiAccountMeta::readonly([i as u8; 32]))
        .collect();
    assert!(matches!(
        CpiInstruction::new(PROG_A, many, vec![]),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "accounts",
            ..
        })
    ));
    assert!(matches!(
        CpiInstruction::new(PROG_A, vec![], vec![0; MAX_CPI_DATA_LEN + 1]),
        Err(SbpfError::CpiArgumentTooLarge { what: "data", .. })
    ));
    // Duplicate frame accounts merge by privilege union.
    let frame = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(ALICE),
            CpiAccountMeta::readonly_signer(ALICE),
        ],
    )
    .unwrap();
    assert_eq!(frame.accounts().len(), 1);
    assert_eq!(frame.accounts()[0], CpiAccountMeta::writable_signer(ALICE));
    // Budget arithmetic: exact charge ok, one more unit refused whole.
    let mut budget = SharedComputeBudget::new(10);
    budget.charge(10).unwrap();
    assert!(budget.charge(1).is_err());
    assert_eq!(budget.used(), 10);
    assert!(SharedComputeBudget::new(u64::MAX).charge(u64::MAX).is_ok());
}

// ---- C-ABI parse boundary ---------------------------------------------

struct Layout {
    bytes: Vec<u8>,
    metas_off: usize,
    infos_off: usize,
}

fn put_u64(bytes: &mut [u8], off: usize, v: u64) {
    bytes[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Build guest bytes for sol_invoke_signed_c at `base`: SolInstruction
/// at 0, metas at 64, then data, keys, and account-infos. Info flags
/// are written as given (tests forge them on purpose).
fn invoke_layout(
    base: u64,
    program_id: [u8; 32],
    metas: &[(bool, bool, [u8; 32])], // (signer, writable, id)
    data: &[u8],
    infos: &[(bool, bool, [u8; 32])],
) -> Layout {
    let mut bytes = vec![0u8; 8192];
    let metas_off = 64usize;
    let data_off = metas_off + metas.len() * 16;
    let mut key_off = data_off + data.len();
    let mut store_key = |bytes: &mut [u8], key: [u8; 32]| -> u64 {
        bytes[key_off..key_off + 32].copy_from_slice(&key);
        let ptr = base + key_off as u64;
        key_off += 32;
        ptr
    };
    let program_key_ptr = store_key(&mut bytes, program_id);
    let meta_key_ptrs: Vec<u64> = metas.iter().map(|m| store_key(&mut bytes, m.2)).collect();
    let info_key_ptrs: Vec<u64> = infos.iter().map(|m| store_key(&mut bytes, m.2)).collect();
    let infos_off = key_off;
    // SolInstruction: program_id, accounts, account_len, data, data_len.
    put_u64(&mut bytes, 0, program_key_ptr);
    put_u64(&mut bytes, 8, base + metas_off as u64);
    put_u64(&mut bytes, 16, metas.len() as u64);
    put_u64(&mut bytes, 24, base + data_off as u64);
    put_u64(&mut bytes, 32, data.len() as u64);
    bytes[data_off..data_off + data.len()].copy_from_slice(data);
    for (i, (signer, writable, _)) in metas.iter().enumerate() {
        let off = metas_off + i * 16;
        put_u64(&mut bytes, off, meta_key_ptrs[i]);
        bytes[off + 8] = *writable as u8;
        bytes[off + 9] = *signer as u8;
    }
    for (i, (signer, writable, _)) in infos.iter().enumerate() {
        let off = infos_off + i * 56;
        put_u64(&mut bytes, off, info_key_ptrs[i]);
        bytes[off + 48] = *signer as u8;
        bytes[off + 49] = *writable as u8;
    }
    Layout {
        bytes,
        metas_off,
        infos_off,
    }
}

fn heap_memory(bytes: Vec<u8>) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: HEAP_BASE,
        data: bytes,
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

fn transfer_layout(base: u64) -> Layout {
    invoke_layout(
        base,
        SYSTEM_PROGRAM_ID,
        &[(true, true, ALICE), (false, true, BOB)],
        &SystemInstruction::Transfer { lamports: 300 }.encode(),
        &[(true, true, ALICE), (false, true, BOB)],
    )
}

fn invoke_regs(base: u64, infos_off: usize, infos_len: u64) -> [u64; 11] {
    let mut regs = [0u64; 11];
    regs[1] = base;
    regs[2] = base + infos_off as u64;
    regs[3] = infos_len;
    regs
}

#[test]
fn parse_c_abi_happy_path_and_zero_len() {
    let layout = transfer_layout(HEAP_BASE);
    let mem = heap_memory(layout.bytes);
    let ix = parse_sol_invoke_signed_c(&mem, &invoke_regs(HEAP_BASE, layout.infos_off, 2)).unwrap();
    assert_eq!(ix, transfer_ix(300));

    // Zero accounts / zero data with null pointers never dereference.
    let layout = invoke_layout(HEAP_BASE, PROG_A, &[], &[], &[]);
    let mut bytes = layout.bytes;
    put_u64(&mut bytes, 8, 0);
    put_u64(&mut bytes, 24, 0);
    let mem = heap_memory(bytes);
    let mut regs = invoke_regs(HEAP_BASE, layout.infos_off, 0);
    regs[2] = 0;
    let ix = parse_sol_invoke_signed_c(&mem, &regs).unwrap();
    assert_eq!(ix.program_id(), PROG_A);
    assert!(ix.accounts().is_empty() && ix.data().is_empty());
}

#[test]
fn parse_c_abi_adversarial() {
    // Signer seeds via the no-seeds convenience parser: rejected
    // before the (bogus) seeds pointer is read, never silently
    // discarded. The with-seeds parser is covered in
    // sbpf_pda_return_rust.rs.
    let layout = transfer_layout(HEAP_BASE);
    let mem = heap_memory(layout.bytes.clone());
    let mut regs = invoke_regs(HEAP_BASE, layout.infos_off, 2);
    regs[4] = 0xdead_0000;
    regs[5] = 1;
    assert_eq!(
        parse_sol_invoke_signed_c(&mem, &regs).unwrap_err(),
        SbpfError::CpiSignerSeedsUnsupported
    );
    // Account-info count cap, checked before reading the array.
    let mut regs = invoke_regs(HEAP_BASE, layout.infos_off, 65);
    regs[2] = 0xdead_0000;
    assert!(matches!(
        parse_sol_invoke_signed_c(&mem, &regs),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "account_infos",
            ..
        })
    ));
    // Instruction pointer unmapped / spanning the region end.
    let mut regs = invoke_regs(HEAP_BASE, layout.infos_off, 2);
    regs[1] = 0xdead_0000;
    assert!(matches!(
        parse_sol_invoke_signed_c(&mem, &regs),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    regs[1] = HEAP_BASE + 8192 - 8;
    assert!(matches!(
        parse_sol_invoke_signed_c(&mem, &regs),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));

    // account_len / data_len caps fire before the arrays are read
    // (array pointers are deliberately dead).
    let mut bytes = layout.bytes.clone();
    put_u64(&mut bytes, 8, 0xdead_0000);
    put_u64(&mut bytes, 16, (MAX_CPI_ACCOUNTS + 1) as u64);
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_c(&mem, &invoke_regs(HEAP_BASE, layout.infos_off, 2)),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "accounts",
            ..
        })
    ));
    let mut bytes = layout.bytes.clone();
    put_u64(&mut bytes, 24, 0xdead_0000);
    put_u64(&mut bytes, 32, (MAX_CPI_DATA_LEN + 1) as u64);
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_c(&mem, &invoke_regs(HEAP_BASE, layout.infos_off, 2)),
        Err(SbpfError::CpiArgumentTooLarge { what: "data", .. })
    ));
    // Non-boolean flag byte in a meta.
    let mut bytes = layout.bytes.clone();
    bytes[layout.metas_off + 8] = 2;
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_c(&mem, &invoke_regs(HEAP_BASE, layout.infos_off, 2)),
        Err(SbpfError::CpiMalformedInstruction(_))
    ));
    // Meta pubkey pointer unmapped.
    let mut bytes = layout.bytes.clone();
    put_u64(&mut bytes, layout.metas_off, 0xdead_0000);
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_c(&mem, &invoke_regs(HEAP_BASE, layout.infos_off, 2)),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    // Duplicate instruction accounts merge privileges canonically
    // Both metas point at ALICE, one account-info.
    let dup = invoke_layout(
        HEAP_BASE,
        SYSTEM_PROGRAM_ID,
        &[(true, true, ALICE), (false, true, ALICE)],
        &[],
        &[(true, true, ALICE)],
    );
    let mem = heap_memory(dup.bytes);
    let parsed =
        parse_sol_invoke_signed_c(&mem, &invoke_regs(HEAP_BASE, dup.infos_off, 1)).unwrap();
    assert_eq!(parsed.accounts().len(), 2);
    // Instruction account missing from account-infos.
    let missing = invoke_layout(
        HEAP_BASE,
        SYSTEM_PROGRAM_ID,
        &[(true, true, ALICE), (false, true, BOB)],
        &[],
        &[(true, true, ALICE)],
    );
    let mem = heap_memory(missing.bytes);
    assert!(matches!(
        parse_sol_invoke_signed_c(&mem, &invoke_regs(HEAP_BASE, missing.infos_off, 1)),
        Err(SbpfError::CpiMalformedInstruction(_))
    ));
    // Duplicate account-info keys.
    let dup_info = invoke_layout(
        HEAP_BASE,
        SYSTEM_PROGRAM_ID,
        &[(true, true, ALICE)],
        &[],
        &[(true, true, ALICE), (true, true, ALICE)],
    );
    let mem = heap_memory(dup_info.bytes);
    assert!(matches!(
        parse_sol_invoke_signed_c(&mem, &invoke_regs(HEAP_BASE, dup_info.infos_off, 2)),
        Err(SbpfError::CpiMalformedInstruction(_))
    ));
}

#[test]
fn forged_account_info_flags_do_not_grant_privilege() {
    // Guest memory claims ALICE is signer+writable in account-infos
    // and requests signer in the meta; the host caller frame holds her
    // as writable non-signer. Host frame wins: escalation error.
    let layout = transfer_layout(HEAP_BASE);
    let mem = heap_memory(layout.bytes);
    let ix = parse_sol_invoke_signed_c(&mem, &invoke_regs(HEAP_BASE, layout.infos_off, 2)).unwrap();
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    let mut engine = engine_with_alice(10_000, MAX_CPI_DEPTH);
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert_eq!(
        engine.invoke(&caller, &ix, &mut budget).unwrap_err(),
        SbpfError::CpiPrivilegeEscalation {
            account: ALICE,
            signer: true,
            writable: false,
        }
    );
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 10_000);
}

// ---- Syscall handler end-to-end through a guest program ---------------

const TEXT_VADDR: u64 = 0x1_0000_0000;

fn make_elf(text: &[[u8; 8]]) -> Vec<u8> {
    let phoff = 64usize;
    let text_off = phoff + 56;
    let text_len = text.len() * 8;
    let mut b = vec![0u8; text_off + text_len];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&247u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[48..52].copy_from_slice(&3u32.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    let p = phoff;
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    b[p + 8..p + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
    b[p + 16..p + 24].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&(text_len as u64).to_le_bytes());
    b[p + 40..p + 48].copy_from_slice(&(text_len as u64).to_le_bytes());
    b[p + 48..p + 56].copy_from_slice(&8u64.to_le_bytes());
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    b
}

fn lddw(dst: u8, imm: u64) -> [[u8; 8]; 2] {
    [
        encode_raw(0x18, dst, 0, 0, imm as u32 as i32),
        encode_raw(0, 0, 0, 0, (imm >> 32) as u32 as i32),
    ]
}

/// Guest: r1=INPUT, r2=INPUT+infos_off, r3=2, r4=0, r5=0, invoke, exit.
fn invoke_guest(hash: u32, infos_off: usize) -> Program {
    let [a1, a2] = lddw(1, INPUT_BASE);
    let [b1, b2] = lddw(2, INPUT_BASE + infos_off as u64);
    let text = [
        a1,
        a2,
        b1,
        b2,
        encode_raw(0xb7, 3, 0, 0, 2), // mov64 r3, 2
        encode_raw(0xb7, 4, 0, 0, 0),
        encode_raw(0xb7, 5, 0, 0, 0),
        encode_raw(0x85, 0, 0, 0, hash as i32), // call syscall
        encode_raw(0x95, 0, 0, 0, 0),           // exit
    ];
    Program::from_elf(&make_elf(&text)).unwrap()
}

#[test]
fn guest_invoke_signed_c_end_to_end() {
    let layout = transfer_layout(INPUT_BASE);
    let prog = invoke_guest(SYSCALL_SOL_INVOKE_SIGNED_C, layout.infos_off);
    let mut handler = CpiSyscalls::new(
        root_frame(),
        engine_with_alice(10_000, MAX_CPI_DEPTH),
        SharedComputeBudget::new(1_000_000),
    );
    let out = prog
        .run_with_syscalls(&layout.bytes, &Config::default(), &mut handler)
        .unwrap();
    assert_eq!(out.return_value, 0);
    // 2 lddw (4) + 3 mov (3) + call slot (1) + CPI quote (1000) + exit (1).
    assert_eq!(out.compute_used, 1009);
    assert_eq!(handler.engine().account(&ALICE).unwrap().lamports, 9_700);
    assert_eq!(handler.engine().account(&BOB).unwrap().lamports, 300);
    assert_eq!(handler.budget().used(), 1032, "shared pool charged in full");
}

#[test]
fn guest_invoke_escalation_and_unsupported_paths() {
    let layout = transfer_layout(INPUT_BASE);
    let prog = invoke_guest(SYSCALL_SOL_INVOKE_SIGNED_C, layout.infos_off);
    // Caller frame lacks ALICE's signer privilege.
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    let mut handler = CpiSyscalls::new(
        caller,
        engine_with_alice(10_000, MAX_CPI_DEPTH),
        SharedComputeBudget::new(1_000_000),
    );
    assert_eq!(
        prog.run_with_syscalls(&layout.bytes, &Config::default(), &mut handler)
            .unwrap_err(),
        SbpfError::CpiPrivilegeEscalation {
            account: ALICE,
            signer: true,
            writable: false,
        }
    );
    assert_eq!(handler.engine().account(&ALICE).unwrap().lamports, 10_000);
    assert_eq!(handler.budget().used(), 0);

    // Default handler: CPI still unsupported for both ABIs, never
    // fake success. (The Rust ABI parses and dispatches only through
    // the opt-in CpiSyscalls handler; see sbpf_pda_return_rust.rs.)
    for hash in [SYSCALL_SOL_INVOKE_SIGNED_C, SYSCALL_SOL_INVOKE_SIGNED_RUST] {
        let prog = invoke_guest(hash, layout.infos_off);
        assert_eq!(
            prog.run(&layout.bytes, &Config::default()).unwrap_err(),
            SbpfError::UnsupportedCpi { hash }
        );
    }
}

#[test]
fn guest_invoke_cu_exhaustion_both_pools() {
    let layout = transfer_layout(INPUT_BASE);
    let prog = invoke_guest(SYSCALL_SOL_INVOKE_SIGNED_C, layout.infos_off);
    // Interpreter pool too small for the CPI quote: syscall never runs.
    let mut handler = CpiSyscalls::new(
        root_frame(),
        engine_with_alice(10_000, MAX_CPI_DEPTH),
        SharedComputeBudget::new(1_000_000),
    );
    let cfg = Config {
        compute_limit: 500,
        ..Config::default()
    };
    assert!(matches!(
        prog.run_with_syscalls(&layout.bytes, &cfg, &mut handler),
        Err(SbpfError::ComputeLimitExceeded { .. })
    ));
    assert_eq!(handler.budget().used(), 0);
    assert_eq!(handler.engine().account(&ALICE).unwrap().lamports, 10_000);
    // Shared CPI pool too small for the full invoke cost: parsed and
    // validated, but not dispatched.
    let mut handler = CpiSyscalls::new(
        root_frame(),
        engine_with_alice(10_000, MAX_CPI_DEPTH),
        SharedComputeBudget::new(1031),
    );
    assert!(matches!(
        prog.run_with_syscalls(&layout.bytes, &Config::default(), &mut handler),
        Err(SbpfError::CpiComputeBudgetExceeded { cost: 1032, .. })
    ));
    assert_eq!(handler.budget().used(), 0);
    assert_eq!(handler.engine().account(&ALICE).unwrap().lamports, 10_000);
    assert!(handler.engine().account(&BOB).is_none());
}
