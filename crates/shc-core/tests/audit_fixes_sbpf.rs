#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Audit-fix regressions for internal (`04-sbpf-cpi.md`):
//! CPI effects must roll back when the guest later fails,
//! Account-space allocation must be priced per byte, and
//! PDA bump search must be metered per attempt tried.
//! Model costs only; nothing here claims canonical CU parity.

use shc_core::sbpf::{
    BuiltinSyscalls, CPI_COST_PER_ACCOUNT_SPACE_BYTE, Config, CpiAccountMeta, CpiEngine, CpiFrame,
    CpiInstruction, CpiSyscalls, HEAP_BASE, INPUT_BASE, MAX_CPI_DEPTH, Memory, MemoryRegion,
    Permissions, Program, SYSCALL_ABORT, SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
    SYSCALL_SOL_INVOKE_SIGNED_C, SYSCALL_SOL_SET_RETURN_DATA, SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS,
    SbpfError, SharedComputeBudget, SyscallHandler, encode_raw, find_program_address,
};
use shc_core::system_program::{
    Account, AccountMap, MAX_PERMITTED_DATA_LENGTH, SYSTEM_PROGRAM_ID, SystemError,
    SystemInstruction,
};

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const ROOT: [u8; 32] = [200; 32];
const PROG_A: [u8; 32] = [10; 32];

// ---- Guest program + C-ABI invoke layout helpers -----------------------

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

fn mov_imm(dst: u8, imm: i32) -> [u8; 8] {
    encode_raw(0xb7, dst, 0, 0, imm)
}

fn syscall(hash: u32) -> [u8; 8] {
    encode_raw(0x85, 0, 0, 0, hash as i32)
}

fn exit() -> [u8; 8] {
    encode_raw(0x95, 0, 0, 0, 0)
}

fn put_u64(bytes: &mut [u8], off: usize, v: u64) {
    bytes[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Guest input layout for a C-ABI System transfer of 300 lamports
/// ALICE -> BOB at INPUT_BASE; returns (bytes, account-infos offset).
fn transfer_layout() -> (Vec<u8>, usize) {
    let base = INPUT_BASE;
    let metas: [(bool, bool, [u8; 32]); 2] = [(true, true, ALICE), (false, true, BOB)];
    let data = SystemInstruction::Transfer { lamports: 300 }.encode();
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
    let program_key_ptr = store_key(&mut bytes, SYSTEM_PROGRAM_ID);
    let meta_key_ptrs: Vec<u64> = metas.iter().map(|m| store_key(&mut bytes, m.2)).collect();
    let info_key_ptrs: Vec<u64> = metas.iter().map(|m| store_key(&mut bytes, m.2)).collect();
    let infos_off = key_off;
    put_u64(&mut bytes, 0, program_key_ptr);
    put_u64(&mut bytes, 8, base + metas_off as u64);
    put_u64(&mut bytes, 16, metas.len() as u64);
    put_u64(&mut bytes, 24, base + data_off as u64);
    put_u64(&mut bytes, 32, data.len() as u64);
    bytes[data_off..data_off + data.len()].copy_from_slice(&data);
    for (i, (signer, writable, _)) in metas.iter().enumerate() {
        let off = metas_off + i * 16;
        put_u64(&mut bytes, off, meta_key_ptrs[i]);
        bytes[off + 8] = *writable as u8;
        bytes[off + 9] = *signer as u8;
        let info_off = infos_off + i * 56;
        put_u64(&mut bytes, info_off, info_key_ptrs[i]);
        bytes[info_off + 48] = *signer as u8;
        bytes[info_off + 49] = *writable as u8;
    }
    (bytes, infos_off)
}

/// Guest: invoke the transfer from input, then abort or exit.
fn transfer_guest(infos_off: usize, abort_after: bool) -> Program {
    let [a1, a2] = lddw(1, INPUT_BASE);
    let [b1, b2] = lddw(2, INPUT_BASE + infos_off as u64);
    let mut text = vec![
        a1,
        a2,
        b1,
        b2,
        mov_imm(3, 2),
        mov_imm(4, 0),
        mov_imm(5, 0),
        syscall(SYSCALL_SOL_INVOKE_SIGNED_C),
    ];
    if abort_after {
        text.push(syscall(SYSCALL_ABORT));
    }
    text.push(exit());
    Program::from_elf(&make_elf(&text)).unwrap()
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

fn engine_with_alice(lamports: u64) -> CpiEngine {
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(lamports));
    CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap()
}

// ---- CPI rollback on later guest failure -------------------------

#[test]
fn f02_cpi_transfer_then_guest_abort_rolls_back() {
    let (input, infos_off) = transfer_layout();
    let mut engine = engine_with_alice(10_000);
    engine.seed_return_data(ROOT, b"prior").unwrap();
    let mut handler = CpiSyscalls::new(root_frame(), engine, SharedComputeBudget::new(1_000_000));

    // Successful CPI transfer, then the guest aborts: the whole run
    // must roll back, accounts and return data alike.
    let prog = transfer_guest(infos_off, true);
    assert_eq!(
        prog.run_with_syscalls(&input, &Config::default(), &mut handler)
            .unwrap_err(),
        SbpfError::GuestAbort
    );
    assert_eq!(handler.engine().account(&ALICE).unwrap().lamports, 10_000);
    assert!(handler.engine().account(&BOB).is_none());
    assert_eq!(handler.return_data(), Some((&ROOT, b"prior".as_slice())));
    // Compute charged for the dispatched invoke is kept, not refunded.
    assert_eq!(handler.budget().used(), 1032);
    assert_eq!(handler.engine().dispatched_invokes(), 1);
    assert!(handler.engine().active_programs().is_empty());

    // The same handler then runs the transfer to a clean exit: the
    // effects commit (rollback is per failed run, not a poisoned
    // engine), and the system callee leaves return data empty.
    let prog = transfer_guest(infos_off, false);
    prog.run_with_syscalls(&input, &Config::default(), &mut handler)
        .unwrap();
    assert_eq!(handler.engine().account(&ALICE).unwrap().lamports, 9_700);
    assert_eq!(handler.engine().account(&BOB).unwrap().lamports, 300);
    assert_eq!(handler.return_data(), None);
    assert_eq!(handler.budget().used(), 2 * 1032);
}

#[test]
fn f02_set_return_data_then_guest_abort_rolls_back() {
    // CpiSyscalls path: guest overwrites return data, then aborts.
    let [a1, a2] = lddw(1, INPUT_BASE);
    let text = [
        a1,
        a2,
        mov_imm(2, 4),
        syscall(SYSCALL_SOL_SET_RETURN_DATA),
        syscall(SYSCALL_ABORT),
        exit(),
    ];
    let prog = Program::from_elf(&make_elf(&text)).unwrap();
    let mut engine = engine_with_alice(10_000);
    engine.seed_return_data(ROOT, b"prior").unwrap();
    let mut handler = CpiSyscalls::new(root_frame(), engine, SharedComputeBudget::new(1_000_000));
    assert_eq!(
        prog.run_with_syscalls(b"new!", &Config::default(), &mut handler)
            .unwrap_err(),
        SbpfError::GuestAbort
    );
    assert_eq!(handler.return_data(), Some((&ROOT, b"prior".as_slice())));

    // Standalone BuiltinSyscalls path: same rollback of its slot.
    let mut handler = BuiltinSyscalls::with_program_id(ROOT);
    handler.seed_return_data(ROOT, b"prior").unwrap();
    assert_eq!(
        prog.run_with_syscalls(b"new!", &Config::default(), &mut handler)
            .unwrap_err(),
        SbpfError::GuestAbort
    );
    assert_eq!(handler.return_data(), Some((&ROOT, b"prior".as_slice())));
}

// ---- account-space allocation is priced --------------------------

fn allocate_ix(space: u64) -> CpiInstruction {
    CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![CpiAccountMeta::writable_signer(ALICE)],
        SystemInstruction::Allocate { space }.encode(),
    )
    .unwrap()
}

#[test]
fn f03_allocate_space_priced_per_byte() {
    assert_eq!(CPI_COST_PER_ACCOUNT_SPACE_BYTE, 1);
    // Envelope alone is 1000 + 10 (1 account) + 12 (data); the space
    // itself dominates the quote.
    let ix = allocate_ix(1000);
    assert_eq!(ix.compute_cost().unwrap(), 1022 + 1000);

    // A 10 MiB allocation no longer fits a default-sized pool: it is
    // refused before dispatch and allocates nothing.
    let big = allocate_ix(MAX_PERMITTED_DATA_LENGTH);
    let big_cost = 1022 + MAX_PERMITTED_DATA_LENGTH;
    assert_eq!(big.compute_cost().unwrap(), big_cost);
    let mut engine = engine_with_alice(0);
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert_eq!(
        engine.invoke(&root_frame(), &big, &mut budget).unwrap_err(),
        SbpfError::CpiComputeBudgetExceeded {
            limit: 1_000_000,
            used: 0,
            cost: big_cost,
        }
    );
    assert_eq!(budget.used(), 0, "refused invoke charges nothing");
    assert!(engine.account(&ALICE).unwrap().data.is_empty());
    assert_eq!(engine.dispatched_invokes(), 0);

    // A modest allocation the pool can pay for still succeeds and is
    // charged envelope + space.
    let mut budget = SharedComputeBudget::new(1_000_000);
    let out = engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(out.compute_charged, 2022);
    assert_eq!(budget.used(), 2022);
    assert_eq!(engine.account(&ALICE).unwrap().data.len(), 1000);
}

#[test]
fn f03_create_account_space_priced_and_invalid_space_unpriced() {
    // CreateAccount: space is priced the same way.
    let rent = (100 + 128) * 3_480 * 2;
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable_signer(BOB),
        ],
        SystemInstruction::CreateAccount {
            lamports: rent,
            space: 100,
            owner: PROG_A,
        }
        .encode(),
    )
    .unwrap();
    // 1000 + 2*10 accounts + 52 data bytes + 100 space bytes.
    assert_eq!(ix.compute_cost().unwrap(), 1172);
    let frame = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable_signer(BOB),
        ],
    )
    .unwrap();
    let mut engine = engine_with_alice(10_000_000);
    let mut budget = SharedComputeBudget::new(1171);
    assert!(matches!(
        engine.invoke(&frame, &ix, &mut budget),
        Err(SbpfError::CpiComputeBudgetExceeded { cost: 1172, .. })
    ));
    assert!(engine.account(&BOB).is_none());
    let mut budget = SharedComputeBudget::new(1172);
    engine.invoke(&frame, &ix, &mut budget).unwrap();
    assert_eq!(engine.account(&BOB).unwrap().data.len(), 100);

    // Space above the system cap allocates nothing, so it is not
    // priced: dispatch still reports the invalid space (error
    // precedence preserved) even with an envelope-only budget.
    let invalid = allocate_ix(MAX_PERMITTED_DATA_LENGTH + 1);
    assert_eq!(invalid.compute_cost().unwrap(), 1022);
    let mut engine = engine_with_alice(0);
    let mut budget = SharedComputeBudget::new(1022);
    assert_eq!(
        engine
            .invoke(&root_frame(), &invalid, &mut budget)
            .unwrap_err(),
        SbpfError::CpiSystemProgramError(SystemError::InvalidSpace(MAX_PERMITTED_DATA_LENGTH + 1))
    );
    assert!(engine.account(&ALICE).unwrap().data.is_empty());

    // Allocate-shaped data to a non-system program is not space-priced.
    let other = CpiInstruction::new(
        PROG_A,
        vec![CpiAccountMeta::writable_signer(ALICE)],
        SystemInstruction::Allocate { space: 1000 }.encode(),
    )
    .unwrap();
    assert_eq!(other.compute_cost().unwrap(), 1022);
}

// ---- PDA bump search metered per attempt -------------------------

/// Heap layout: seed descriptors at 0, seed bytes at 256, program id
/// at 1024, result at 2048, bump at 2200.
fn pda_memory(seeds: &[&[u8]], program_id: [u8; 32]) -> Memory {
    let mut bytes = vec![0xaa; 8192];
    let mut seed_off = 256usize;
    for (i, seed) in seeds.iter().enumerate() {
        put_u64(&mut bytes, i * 16, HEAP_BASE + seed_off as u64);
        put_u64(&mut bytes, i * 16 + 8, seed.len() as u64);
        bytes[seed_off..seed_off + seed.len()].copy_from_slice(seed);
        seed_off += seed.len().max(1);
    }
    bytes[1024..1056].copy_from_slice(&program_id);
    Memory::new(vec![
        MemoryRegion {
            base: HEAP_BASE,
            data: bytes,
            permissions: Permissions::READ_WRITE,
        },
        MemoryRegion {
            base: INPUT_BASE,
            data: vec![0xbb; 4096],
            permissions: Permissions::READ_ONLY,
        },
    ])
    .unwrap()
}

fn arg_regs(args: &[u64]) -> [u64; 11] {
    let mut regs = [0u64; 11];
    regs[1..1 + args.len()].copy_from_slice(args);
    regs
}

fn try_find_quote(handler: &mut BuiltinSyscalls, seeds: &[&[u8]]) -> u64 {
    let mem = pda_memory(seeds, ROOT);
    handler
        .syscall_compute_cost(
            SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS,
            &arg_regs(&[
                HEAP_BASE,
                seeds.len() as u64,
                HEAP_BASE + 1024,
                HEAP_BASE + 2048,
                HEAP_BASE + 2200,
            ]),
            &mem,
        )
        .unwrap()
}

#[test]
fn f04_try_find_quote_charges_per_bump_attempt() {
    let mut handler = BuiltinSyscalls::new();
    // ROOT + ["vault"]: bump 255 is on-curve, canonical bump is 254,
    // so the search makes 2 attempts. Each attempt costs
    // 100 + 5 seed bytes + 1 bump byte = 106 (the same as one
    // create_program_address with the bump supplied).
    assert_eq!(find_program_address(&[b"vault"], &ROOT).unwrap().1, 254);
    // Quote is analytic worst case (255 attempts); dispatch
    // refunds unused attempts (net 2 * 106, checked in guest test).
    assert_eq!(try_find_quote(&mut handler, &[b"vault"]), 255 * 106);
    let mem = pda_memory(&[b"vault", &[254]], ROOT);
    assert_eq!(
        handler
            .syscall_compute_cost(
                SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
                &arg_regs(&[HEAP_BASE, 2, HEAP_BASE + 1024, HEAP_BASE + 2048]),
                &mem,
            )
            .unwrap(),
        106,
        "create stays one attempt"
    );

    // A seed whose bump 255 is already off-curve pays one attempt.
    let one_attempt_seed = (0u8..=255)
        .find(|i| find_program_address(&[&[*i]], &ROOT).unwrap().1 == 255)
        .expect("some 1-byte seed has canonical bump 255");
    assert_eq!(
        try_find_quote(&mut handler, &[&[one_attempt_seed]]),
        255 * (100 + 1 + 1)
    );

    // A seed needing many attempts pays for every one of them:
    // attempts = 255 - bump + 1, each at 100 + 2 seed + 1 bump.
    let (seed, bump) = (0u16..10_000)
        .find_map(|i| {
            let seed = i.to_le_bytes();
            let bump = find_program_address(&[&seed], &ROOT).unwrap().1;
            (bump <= 250).then_some((seed, bump))
        })
        .expect("some 2-byte seed needs at least 6 attempts");
    let attempts = u64::from(255 - bump + 1);
    assert!(attempts >= 6);
    assert_eq!(try_find_quote(&mut handler, &[&seed]), 255 * (100 + 2 + 1));

    // Unreadable program id: dispatch will reject before searching,
    // so the quote is one attempt and dispatch gives the real error.
    let mem = pda_memory(&[b"vault"], ROOT);
    assert_eq!(
        handler
            .syscall_compute_cost(
                SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS,
                &arg_regs(&[
                    HEAP_BASE,
                    1,
                    0xdead_0000,
                    HEAP_BASE + 2048,
                    HEAP_BASE + 2200
                ]),
                &mem,
            )
            .unwrap(),
        106
    );
}

#[test]
fn f04_guest_try_find_compute_used_includes_attempts() {
    // Guest finds ROOT + ["vault"] (2 attempts): descriptors, seed,
    // and program id in input; address/bump written to the heap.
    let mut input = vec![0u8; 512];
    put_u64(&mut input, 0, INPUT_BASE + 64);
    put_u64(&mut input, 8, 5);
    input[64..69].copy_from_slice(b"vault");
    input[128..160].copy_from_slice(&ROOT);
    let [a1, a2] = lddw(1, INPUT_BASE);
    let [b1, b2] = lddw(3, INPUT_BASE + 128);
    let [c1, c2] = lddw(4, HEAP_BASE);
    let [d1, d2] = lddw(5, HEAP_BASE + 64);
    let text = [
        a1,
        a2,
        mov_imm(2, 1),
        b1,
        b2,
        c1,
        c2,
        d1,
        d2,
        syscall(SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS),
        exit(),
    ];
    let prog = Program::from_elf(&make_elf(&text)).unwrap();
    let out = prog.run(&input, &Config::default()).unwrap();
    assert_eq!(out.memory.read_bytes(HEAP_BASE + 64, 1).unwrap(), vec![254]);
    // 4 lddw (8 slots) + mov + call slot + exit = 11, plus the
    // per-attempt quote 2 * 106 = 212.
    assert_eq!(out.compute_used, 11 + 212);

    // A compute limit that covered the old flat quote (105) but not
    // the per-attempt quote now stops the search before dispatch.
    let cfg = Config {
        compute_limit: 11 + 105,
        ..Config::default()
    };
    assert!(matches!(
        prog.run(&input, &cfg),
        Err(SbpfError::ComputeLimitExceeded { .. })
    ));
}
