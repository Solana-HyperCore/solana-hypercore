//! Coverage: `sol_get_epoch_stake`
//! (SIMD-0133), previously `UnknownSyscall`.
//!
//! Honest scope: only host-supplied current-epoch stakes are
//! served. No stakes supplied is an explicit error, never a
//! fabricated 0/total; a vote account absent from the supplied
//! set is canonical 0; the null-pointer total is the checked sum
//! of exactly the supplied pairs. Model metering only, NOT
//! Solana compute-unit parity. This does not by itself flip any
//! saved real-block transaction to covered: the saved bundles'
//! uncovered transactions invoke whole application programs, and
//! no epoch-stake set is wired into block replay here.

use shc_core::sbpf::{
    BuiltinSyscalls, Config, CpiEngine, CpiFrame, CpiSyscalls, MAX_EPOCH_STAKE_VOTE_ACCOUNTS,
    Memory, MemoryRegion, Permissions, Program, SYSCALL_COST_GET_EPOCH_STAKE,
    SYSCALL_SOL_GET_EPOCH_STAKE, SbpfError, SharedComputeBudget, SyscallHandler, encode_raw,
};
use shc_core::system_program::AccountMap;

const DATA: u64 = 0x1_8000_0000;
const TEXT_VADDR: u64 = 0x1_0000_0000;
const VOTE_A: [u8; 32] = [7u8; 32];
const VOTE_B: [u8; 32] = [9u8; 32];
const VOTE_UNKNOWN: [u8; 32] = [42u8; 32];

fn scratch(bytes: Vec<u8>) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: DATA,
        data: bytes,
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

fn regs(args: [u64; 5]) -> [u64; 11] {
    let mut r = [0u64; 11];
    r[1..6].copy_from_slice(&args);
    r
}

fn call(
    handler: &mut BuiltinSyscalls,
    args: [u64; 5],
    memory: &mut Memory,
) -> Result<u64, SbpfError> {
    handler.syscall(SYSCALL_SOL_GET_EPOCH_STAKE, &mut regs(args), memory)
}

fn quote(handler: &mut BuiltinSyscalls, args: [u64; 5], memory: &Memory) -> Result<u64, SbpfError> {
    handler.syscall_compute_cost(SYSCALL_SOL_GET_EPOCH_STAKE, &regs(args), memory)
}

/// Scratch holding VOTE_A at DATA, VOTE_B at DATA+32,
/// VOTE_UNKNOWN at DATA+64.
fn vote_scratch() -> Memory {
    let mut buf = vec![0u8; 128];
    buf[0..32].copy_from_slice(&VOTE_A);
    buf[32..64].copy_from_slice(&VOTE_B);
    buf[64..96].copy_from_slice(&VOTE_UNKNOWN);
    scratch(buf)
}

fn supplied_handler() -> BuiltinSyscalls {
    let mut handler = BuiltinSyscalls::new();
    // Deliberately unsorted input; storage must sort it.
    handler
        .set_epoch_stakes(vec![(VOTE_B, 250), (VOTE_A, 1_000)])
        .unwrap();
    handler
}

#[test]
fn epoch_stake_hash_and_quote_are_pinned() {
    // murmur3-32 (seed 0) of "sol_get_epoch_stake".
    assert_eq!(SYSCALL_SOL_GET_EPOCH_STAKE, 0x5be9_2f4a);
    let mut handler = BuiltinSyscalls::new();
    let memory = vote_scratch();
    for args in [[0, 0, 0, 0, 0], [DATA, 0, 0, 0, 0]] {
        assert_eq!(
            quote(&mut handler, args, &memory).unwrap(),
            SYSCALL_COST_GET_EPOCH_STAKE
        );
    }
}

#[test]
fn epoch_stake_unsupplied_is_explicit_error_never_fabricated_zero() {
    let mut handler = BuiltinSyscalls::new();
    let mut memory = vote_scratch();
    assert_eq!(handler.epoch_stakes(), None);
    assert_eq!(handler.epoch_total_stake(), None);
    // Both the total (null) and per-vote forms fail closed.
    for ptr in [0, DATA] {
        assert_eq!(
            call(&mut handler, [ptr, 0, 0, 0, 0], &mut memory).unwrap_err(),
            SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake")
        );
    }
}

#[test]
fn epoch_stake_vote_total_and_absent_account() {
    let mut handler = supplied_handler();
    let mut memory = vote_scratch();
    // Stored sorted by vote account regardless of input order.
    assert_eq!(
        handler.epoch_stakes(),
        Some([(VOTE_A, 1_000), (VOTE_B, 250)].as_slice())
    );
    assert_eq!(handler.epoch_total_stake(), Some(1_250));
    // Per-vote stake; r2..=r5 are ignored.
    assert_eq!(
        call(&mut handler, [DATA, 1, 2, 3, 4], &mut memory).unwrap(),
        1_000
    );
    assert_eq!(
        call(&mut handler, [DATA + 32, 0, 0, 0, 0], &mut memory).unwrap(),
        250
    );
    // Absent from the supplied set (non-vote / nonexistent):
    // canonical 0, not an error.
    assert_eq!(
        call(&mut handler, [DATA + 64, 0, 0, 0, 0], &mut memory).unwrap(),
        0
    );
    // Null pointer: checked total of exactly the supplied pairs.
    assert_eq!(
        call(&mut handler, [0, 9, 9, 9, 9], &mut memory).unwrap(),
        1_250
    );
    // Nothing was written to guest memory.
    assert_eq!(memory.read_bytes(DATA, 32).unwrap(), VOTE_A.to_vec());
}

#[test]
fn epoch_stake_empty_supplied_set_is_zero_total() {
    // Distinct from never supplying: the host asserted an epoch
    // with no active stake.
    let mut handler = BuiltinSyscalls::new();
    handler.set_epoch_stakes(vec![]).unwrap();
    let mut memory = vote_scratch();
    assert_eq!(handler.epoch_total_stake(), Some(0));
    assert_eq!(call(&mut handler, [0, 0, 0, 0, 0], &mut memory).unwrap(), 0);
    assert_eq!(
        call(&mut handler, [DATA, 0, 0, 0, 0], &mut memory).unwrap(),
        0
    );
}

#[test]
fn epoch_stake_bad_vote_pointer_errors() {
    let mut handler = supplied_handler();
    let mut memory = vote_scratch();
    // Fully out of bounds.
    assert!(matches!(
        call(&mut handler, [DATA + 10_000, 0, 0, 0, 0], &mut memory),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    // Only 31 of the 32 address bytes inside the region.
    assert!(matches!(
        call(&mut handler, [DATA + 128 - 31, 0, 0, 0, 0], &mut memory),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    // Non-readable (write-only) region must not be read.
    let mut write_only = Memory::new(vec![MemoryRegion {
        base: DATA,
        data: VOTE_A.to_vec(),
        permissions: Permissions {
            readable: false,
            writable: true,
            executable: false,
        },
    }])
    .unwrap();
    assert!(call(&mut handler, [DATA, 0, 0, 0, 0], &mut write_only).is_err());
    // Read-only region is fine.
    let mut read_only = Memory::new(vec![MemoryRegion {
        base: DATA,
        data: VOTE_A.to_vec(),
        permissions: Permissions::READ_ONLY,
    }])
    .unwrap();
    assert_eq!(
        call(&mut handler, [DATA, 0, 0, 0, 0], &mut read_only).unwrap(),
        1_000
    );
}

#[test]
fn epoch_stake_setter_rejects_and_keeps_previous() {
    let mut handler = supplied_handler();
    // Duplicate vote account: ambiguous, rejected.
    assert_eq!(
        handler
            .set_epoch_stakes(vec![(VOTE_A, 1), (VOTE_A, 2)])
            .unwrap_err(),
        SbpfError::BadConfig("duplicate epoch stake vote account")
    );
    // Total overflow: rejected, never wrapped/saturated.
    assert_eq!(
        handler
            .set_epoch_stakes(vec![(VOTE_A, u64::MAX), (VOTE_B, 1)])
            .unwrap_err(),
        SbpfError::BadConfig("epoch stake total overflow")
    );
    // Over the vote-account cap: rejected before storing.
    let too_many: Vec<([u8; 32], u64)> = (0..=MAX_EPOCH_STAKE_VOTE_ACCOUNTS as u64)
        .map(|i| {
            let mut account = [0u8; 32];
            account[0..8].copy_from_slice(&i.to_le_bytes());
            (account, 1)
        })
        .collect();
    assert!(matches!(
        handler.set_epoch_stakes(too_many),
        Err(SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_get_epoch_stake",
            ..
        })
    ));
    // Previous stakes survived every rejected replacement.
    assert_eq!(handler.epoch_total_stake(), Some(1_250));
    let mut memory = vote_scratch();
    assert_eq!(
        call(&mut handler, [0, 0, 0, 0, 0], &mut memory).unwrap(),
        1_250
    );
    // Transient reset keeps host-supplied stakes, like sysvars.
    handler.reset_transient_state();
    assert_eq!(handler.epoch_total_stake(), Some(1_250));
}

// ---- guest run + CPI delegation -------------------------------------

fn ins(opcode: u8, dst: u8, src: u8, offset: i16, imm: i32) -> [u8; 8] {
    encode_raw(opcode, dst, src, offset, imm)
}

fn make_elf(text: &[[u8; 8]]) -> Vec<u8> {
    let phoff = 64usize;
    let text_off = phoff + 56;
    let text_len = text.len() * 8;
    let mut b = vec![0u8; text_off + text_len];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1; // EV_CURRENT
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&247u16.to_le_bytes()); // EM_BPF
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[48..52].copy_from_slice(&3u32.to_le_bytes()); // sBPF v3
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

#[test]
fn epoch_stake_guest_run_total_metering_and_fail_closed() {
    // r1 = 0 (total); call sol_get_epoch_stake; exit (r0 = total)
    let text = [
        ins(0xb7, 1, 0, 0, 0), // mov64 r1, 0
        ins(0x85, 0, 0, 0, SYSCALL_SOL_GET_EPOCH_STAKE as i32),
        ins(0x95, 0, 0, 0, 0), // exit
    ];
    let program = Program::from_elf(&make_elf(&text)).unwrap();
    // 3 slots + 100 model quote = 103 exactly.
    let mut handler = supplied_handler();
    let config = Config {
        compute_limit: 103,
        ..Config::default()
    };
    let report = program.run_with_syscalls_report(&[], &config, &mut handler);
    assert_eq!(report.result.unwrap().return_value, 1_250);
    assert_eq!(report.compute_used, 103);

    // One unit short: quoted, exceeds, never dispatched.
    let mut handler = supplied_handler();
    let config = Config {
        compute_limit: 102,
        ..Config::default()
    };
    let report = program.run_with_syscalls_report(&[], &config, &mut handler);
    assert!(matches!(
        report.result,
        Err(SbpfError::ComputeLimitExceeded { .. })
    ));

    // No stakes supplied: the guest run fails closed with the
    // explicit context error, not a fabricated total of 0.
    let mut handler = BuiltinSyscalls::new();
    let report = program.run_with_syscalls_report(&[], &Config::default(), &mut handler);
    assert_eq!(
        report.result.unwrap_err(),
        SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake")
    );
}

#[test]
fn epoch_stake_cpi_handler_delegates() {
    let engine = CpiEngine::new(AccountMap::new(), 4).unwrap();
    let frame = CpiFrame::new([200; 32], vec![]).unwrap();
    let mut handler = CpiSyscalls::new(frame, engine, SharedComputeBudget::new(1_000_000));
    let mut memory = vote_scratch();
    // Unsupplied through the CPI handler: still fail-closed.
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_GET_EPOCH_STAKE,
                &mut regs([0, 0, 0, 0, 0]),
                &mut memory
            )
            .unwrap_err(),
        SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake")
    );
    handler
        .set_epoch_stakes(vec![(VOTE_A, 1_000), (VOTE_B, 250)])
        .unwrap();
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_GET_EPOCH_STAKE,
                &mut regs([DATA, 0, 0, 0, 0]),
                &mut memory
            )
            .unwrap(),
        1_000
    );
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_GET_EPOCH_STAKE,
                &mut regs([0, 0, 0, 0, 0]),
                &mut memory
            )
            .unwrap(),
        1_250
    );
}
