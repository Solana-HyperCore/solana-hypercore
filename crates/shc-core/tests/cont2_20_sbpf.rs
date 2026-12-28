//! SBPF core: `sol_log_compute_units_` was missing
//! from the syscall subset, so a real program calling it got
//! `UnknownSyscall` even though the interpreter already tracks the
//! exact remaining-compute snapshot `sol_remaining_compute_units`
//! answers from. These tests pin the implemented syscall (hash,
//! model cost, logged value, log-capture bounds, no guest-memory
//! dereference, CPI-handler delegation) and that genuinely unknown
//! hashes still reject with `UnknownSyscall`, never fake success.
//! Model costs only; nothing here claims canonical Solana CU parity.

use shc_core::sbpf::{
    BuiltinSyscalls, Config, CpiEngine, CpiFrame, CpiSyscalls, HEAP_BASE, LogEntry, MAX_CPI_DEPTH,
    MAX_LOG_ENTRIES, MAX_LOG_TOTAL_BYTES, Memory, MemoryRegion, Permissions, Program,
    SYSCALL_COST_LOG_COMPUTE_UNITS, SYSCALL_SOL_LOG, SYSCALL_SOL_LOG_COMPUTE_UNITS,
    SYSCALL_SOL_REMAINING_COMPUTE_UNITS, SbpfError, SharedComputeBudget, SyscallHandler,
    encode_raw,
};
use shc_core::system_program::AccountMap;

const TEXT_VADDR: u64 = 0x1_0000_0000;
/// murmur3-32 (seed 0) of `sol_keccak256`: no established keccak
/// implementation is available to this subset, so it must stay
/// unknown rather than fake a digest.
const SYSCALL_SOL_KECCAK256: u32 = 0xd779_3abb;

fn syscall(hash: u32) -> [u8; 8] {
    encode_raw(0x85, 0, 0, 0, hash as i32)
}

fn exit() -> [u8; 8] {
    encode_raw(0x95, 0, 0, 0, 0)
}

/// Minimal valid sBPF ELF: one PT_LOAD text segment (PF_R|PF_X),
/// entry at its start.
fn make_elf(text: &[[u8; 8]]) -> Vec<u8> {
    let phoff = 64usize;
    let text_off = phoff + 56;
    let text_len = text.len() * 8;
    let mut b = vec![0u8; text_off + text_len];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // ELFDATA2LSB
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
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

fn heap_memory(len: usize) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: HEAP_BASE,
        data: vec![0xaa; len],
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

#[test]
fn log_compute_units_hash_cost_and_direct_context() {
    // murmur3-32 (seed 0) of "sol_log_compute_units_".
    assert_eq!(SYSCALL_SOL_LOG_COMPUTE_UNITS, 0x52ba_5096);
    assert_eq!(SYSCALL_COST_LOG_COMPUTE_UNITS, 100);

    let mut handler = BuiltinSyscalls::new();
    let mut memory = heap_memory(64);
    let before = memory.clone();
    // Garbage argument registers: the syscall takes no arguments
    // and must dereference no guest buffer.
    let mut regs = [u64::MAX; 11];
    assert_eq!(
        handler
            .syscall_compute_cost(SYSCALL_SOL_LOG_COMPUTE_UNITS, &regs, &memory)
            .unwrap(),
        SYSCALL_COST_LOG_COMPUTE_UNITS
    );
    // Driven directly with no interpreter-supplied remaining
    // compute: explicit error, never a fabricated 0, nothing logged.
    assert_eq!(
        handler
            .syscall(SYSCALL_SOL_LOG_COMPUTE_UNITS, &mut regs, &mut memory)
            .unwrap_err(),
        SbpfError::UnsupportedSyscallContext("sol_log_compute_units_")
    );
    assert!(handler.logs().is_empty());
    assert_eq!(memory, before);

    handler.set_remaining_compute(123_456);
    assert_eq!(
        handler
            .syscall(SYSCALL_SOL_LOG_COMPUTE_UNITS, &mut regs, &mut memory)
            .unwrap(),
        0
    );
    assert_eq!(handler.logs(), &[LogEntry::ComputeUnitsRemaining(123_456)]);
    assert_eq!(memory, before, "no guest memory touched");
}

#[test]
fn log_compute_units_guest_run_matches_remaining_compute() {
    // log_compute (slot 1 + 100), remaining (slot 1 + 10), exit (1)
    // under a 1000 limit: logged 899, returned 888, used 113. The
    // logged value is the remaining after this call's own charge,
    // the same snapshot sol_remaining_compute_units answers from.
    let elf = make_elf(&[
        syscall(SYSCALL_SOL_LOG_COMPUTE_UNITS),
        syscall(SYSCALL_SOL_REMAINING_COMPUTE_UNITS),
        exit(),
    ]);
    let prog = Program::from_elf(&elf).unwrap();
    let cfg = Config {
        compute_limit: 1000,
        ..Config::default()
    };
    let out = prog.run(&[], &cfg).unwrap();
    assert_eq!(out.logs, vec![LogEntry::ComputeUnitsRemaining(899)]);
    assert_eq!(out.return_value, 888);
    assert_eq!(out.compute_used, 113);
}

#[test]
fn log_compute_units_compute_exhaustion_boundary() {
    let elf = make_elf(&[syscall(SYSCALL_SOL_LOG_COMPUTE_UNITS), exit()]);
    let prog = Program::from_elf(&elf).unwrap();

    // Limit 100 cannot pay slot (1) + syscall (100): not dispatched,
    // no log entry kept.
    let mut handler = BuiltinSyscalls::new();
    let cfg = Config {
        compute_limit: 100,
        ..Config::default()
    };
    assert_eq!(
        prog.run_with_syscalls(&[], &cfg, &mut handler).unwrap_err(),
        SbpfError::ComputeLimitExceeded {
            limit: 100,
            used: 1
        }
    );
    assert!(handler.logs().is_empty());

    // Limit 102 pays exactly: logged remaining is 1, total used 102.
    let cfg = Config {
        compute_limit: 102,
        ..Config::default()
    };
    let out = prog.run_with_syscalls(&[], &cfg, &mut handler).unwrap();
    assert_eq!(out.logs, vec![LogEntry::ComputeUnitsRemaining(1)]);
    assert_eq!(out.compute_used, 102);
    assert_eq!(out.return_value, 0);
}

#[test]
fn log_compute_units_respects_log_capture_bounds() {
    // Entry-count bound: MAX_LOG_ENTRIES entries fit, the next is
    // LogCaptureFull and appends nothing.
    let mut handler = BuiltinSyscalls::new();
    handler.set_remaining_compute(7);
    let mut memory = heap_memory(64);
    let mut regs = [0u64; 11];
    for _ in 0..MAX_LOG_ENTRIES {
        handler
            .syscall(SYSCALL_SOL_LOG_COMPUTE_UNITS, &mut regs, &mut memory)
            .unwrap();
    }
    assert_eq!(
        handler
            .syscall(SYSCALL_SOL_LOG_COMPUTE_UNITS, &mut regs, &mut memory)
            .unwrap_err(),
        SbpfError::LogCaptureFull
    );
    assert_eq!(handler.logs().len(), MAX_LOG_ENTRIES);

    // Accounted-byte bound: each entry accounts 8 bytes. Fill the
    // capture to exactly MAX_LOG_TOTAL_BYTES - 8 with sol_log_
    // messages (15 * 1024 + 1016), then one compute entry fits
    // exactly and the next is rejected.
    let mut handler = BuiltinSyscalls::new();
    handler.set_remaining_compute(9);
    let mut memory = heap_memory(2048);
    for len in [1024u64; 15].into_iter().chain([1016]) {
        let mut regs = [0u64; 11];
        regs[1] = HEAP_BASE;
        regs[2] = len;
        handler
            .syscall(SYSCALL_SOL_LOG, &mut regs, &mut memory)
            .unwrap();
    }
    assert_eq!(MAX_LOG_TOTAL_BYTES, 15 * 1024 + 1016 + 8);
    let mut regs = [0u64; 11];
    handler
        .syscall(SYSCALL_SOL_LOG_COMPUTE_UNITS, &mut regs, &mut memory)
        .unwrap();
    assert_eq!(
        handler.logs().last(),
        Some(&LogEntry::ComputeUnitsRemaining(9))
    );
    assert_eq!(
        handler
            .syscall(SYSCALL_SOL_LOG_COMPUTE_UNITS, &mut regs, &mut memory)
            .unwrap_err(),
        SbpfError::LogCaptureFull
    );
}

#[test]
fn unknown_syscall_still_rejects_never_fake_success() {
    // Direct dispatch: quote is 0 (call slot still charged by the
    // interpreter), dispatch rejects, nothing logged or written.
    let mut handler = BuiltinSyscalls::new();
    handler.set_remaining_compute(1000);
    let mut memory = heap_memory(64);
    let before = memory.clone();
    let mut regs = [0u64; 11];
    regs[1] = HEAP_BASE;
    assert_eq!(
        handler
            .syscall_compute_cost(SYSCALL_SOL_KECCAK256, &regs, &memory)
            .unwrap(),
        0
    );
    assert_eq!(
        handler
            .syscall(SYSCALL_SOL_KECCAK256, &mut regs, &mut memory)
            .unwrap_err(),
        SbpfError::UnknownSyscall {
            hash: SYSCALL_SOL_KECCAK256
        }
    );
    assert!(handler.logs().is_empty());
    assert_eq!(memory, before);

    // Guest run: a successful log_compute followed by an unknown
    // hash fails the run; only the real entry was captured (drained
    // into the run report on error), and the unknown call slot was
    // still charged (101 + 1).
    let elf = make_elf(&[
        syscall(SYSCALL_SOL_LOG_COMPUTE_UNITS),
        syscall(0xdead_beef),
        exit(),
    ]);
    let prog = Program::from_elf(&elf).unwrap();
    let mut handler = BuiltinSyscalls::new();
    let cfg = Config {
        compute_limit: 1000,
        ..Config::default()
    };
    let report = prog.run_with_syscalls_report(&[], &cfg, &mut handler);
    assert_eq!(
        report.result.unwrap_err(),
        SbpfError::UnknownSyscall { hash: 0xdead_beef }
    );
    assert_eq!(report.logs, vec![LogEntry::ComputeUnitsRemaining(899)]);
    assert_eq!(report.compute_used, 102);
    assert!(handler.logs().is_empty());
}

#[test]
fn log_compute_units_delegates_through_cpi_handler() {
    // The opt-in CPI handler delegates non-invoke syscalls to the
    // built-in handler, remaining-compute snapshot included; the
    // shared CPI pool is not charged for a plain log syscall (the
    // interpreter pool pays the model cost), and no account state
    // changes.
    let caller = CpiFrame::new([200; 32], Vec::new()).unwrap();
    let engine = CpiEngine::new(AccountMap::new(), MAX_CPI_DEPTH).unwrap();
    let mut handler = CpiSyscalls::new(caller, engine, SharedComputeBudget::new(1_000_000));

    let elf = make_elf(&[syscall(SYSCALL_SOL_LOG_COMPUTE_UNITS), exit()]);
    let prog = Program::from_elf(&elf).unwrap();
    let cfg = Config {
        compute_limit: 1000,
        ..Config::default()
    };
    let out = prog.run_with_syscalls(&[], &cfg, &mut handler).unwrap();
    assert_eq!(out.logs, vec![LogEntry::ComputeUnitsRemaining(899)]);
    assert_eq!(out.compute_used, 102);
    assert_eq!(handler.budget().used(), 0);
    assert!(handler.engine().accounts().is_empty());
    assert_eq!(handler.engine().dispatched_invokes(), 0);

    // Unknown hashes reject through the CPI handler too.
    let mut memory = heap_memory(64);
    let mut regs = [0u64; 11];
    assert_eq!(
        handler
            .syscall(SYSCALL_SOL_KECCAK256, &mut regs, &mut memory)
            .unwrap_err(),
        SbpfError::UnknownSyscall {
            hash: SYSCALL_SOL_KECCAK256
        }
    );
}
