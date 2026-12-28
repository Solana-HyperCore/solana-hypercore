//! Track 2/20 sBPF syscall completeness: audit of the handler
//! against the canonical registered table (41 SIMD-0178 codes
//! plus SIMD-0512 `sol_sha512`).
//!
//! Newly implemented: the deprecated `sol_get_fees_sysvar`
//! (host-supplied only, never invented; excluded from the
//! SIMD-0127 `sol_get_sysvar` set), with CPI-handler delegation.
//! `sol_sha512` is implemented via the established `sha2::Sha512`
//! re-exported by `ed25519-dalek`'s `digest` feature. The ten
//! remaining canonical crypto syscalls are enumerated in
//! `UNIMPLEMENTED_CANONICAL_SYSCALLS` and stay fail-closed
//! `UnknownSyscall`: no established primitive for them is enabled
//! in this crate's dependencies and none is hand-rolled.
//! Model metering only; no canonical CU parity is claimed.

use shc_core::sbpf::{
    BuiltinSyscalls, CURVE25519_RISTRETTO, Config, CpiEngine, CpiFrame, CpiSyscalls,
    FEES_SYSVAR_ID, FEES_SYSVAR_SIZE, FeesSysvar, INPUT_BASE, Memory, MemoryRegion, Permissions,
    Program, SYSCALL_COST_SYSVAR, SYSCALL_SOL_CURVE_VALIDATE_POINT, SYSCALL_SOL_GET_FEES_SYSVAR,
    SYSCALL_SOL_GET_SYSVAR, SYSCALL_SOL_KECCAK256, SYSCALL_SOL_SHA512, SbpfError,
    SharedComputeBudget, SyscallHandler, UNIMPLEMENTED_CANONICAL_SYSCALLS, encode_raw,
};
use shc_core::system_program::AccountMap;

const DATA: u64 = 0x1_8000_0000;
const TEXT_VADDR: u64 = 0x1_0000_0000;
const SENTINEL: u8 = 0xee;

fn scratch(len: usize) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: DATA,
        data: vec![SENTINEL; len],
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

fn regs(args: [u64; 5]) -> [u64; 11] {
    let mut r = [0u64; 11];
    r[1..6].copy_from_slice(&args);
    r
}

fn put(memory: &mut Memory, addr: u64, bytes: &[u8]) {
    for (i, chunk) in bytes.chunks(8).enumerate() {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        // Preserve sentinel bytes past a short final chunk.
        if chunk.len() < 8 {
            let old = memory.read_bytes(addr + (i * 8) as u64, 8).unwrap();
            buf[chunk.len()..].copy_from_slice(&old[chunk.len()..]);
        }
        memory
            .write(addr + (i * 8) as u64, 8, u64::from_le_bytes(buf))
            .unwrap();
    }
}

// ---- sol_get_fees_sysvar -------------------------------------------

#[test]
fn fees_sysvar_host_supplied_only_exact_layout() {
    // Unsupplied: explicit UnsupportedSysvar, nothing written,
    // quote is still the sysvar model cost.
    let mut handler = BuiltinSyscalls::new();
    assert_eq!(handler.fees_sysvar(), None);
    let mut memory = scratch(256);
    assert_eq!(
        handler
            .syscall_compute_cost(
                SYSCALL_SOL_GET_FEES_SYSVAR,
                &regs([DATA, 0, 0, 0, 0]),
                &memory
            )
            .unwrap(),
        SYSCALL_COST_SYSVAR
    );
    let before = memory.clone();
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_GET_FEES_SYSVAR,
            &mut regs([DATA, 0, 0, 0, 0]),
            &mut memory
        ),
        Err(SbpfError::UnsupportedSysvar("sol_get_fees_sysvar"))
    );
    assert_eq!(memory, before);

    // Supplied: exactly the 8-byte little-endian
    // lamports_per_signature, neighbours untouched.
    let mut handler = BuiltinSyscalls::with_fees_sysvar(FeesSysvar {
        lamports_per_signature: 5_000,
    });
    assert_eq!(
        handler.fees_sysvar(),
        Some(FeesSysvar {
            lamports_per_signature: 5_000
        })
    );
    let mut memory = scratch(256);
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_GET_FEES_SYSVAR,
                &mut regs([DATA + 16, 0, 0, 0, 0]),
                &mut memory
            )
            .unwrap(),
        0
    );
    assert_eq!(FEES_SYSVAR_SIZE, 8);
    assert_eq!(
        memory.read_bytes(DATA + 16, 8).unwrap(),
        5_000u64.to_le_bytes()
    );
    assert_eq!(memory.read_bytes(DATA, 16).unwrap(), vec![SENTINEL; 16]);
    assert_eq!(memory.read_bytes(DATA + 24, 8).unwrap(), vec![SENTINEL; 8]);

    // Setter replaces the value (host state, not guest state).
    handler.set_fees_sysvar(FeesSysvar {
        lamports_per_signature: u64::MAX,
    });
    handler
        .syscall(
            SYSCALL_SOL_GET_FEES_SYSVAR,
            &mut regs([DATA, 0, 0, 0, 0]),
            &mut memory,
        )
        .unwrap();
    assert_eq!(memory.read_bytes(DATA, 8).unwrap(), u64::MAX.to_le_bytes());
}

#[test]
fn fees_sysvar_adversarial_and_get_sysvar_exclusion() {
    let mut handler = BuiltinSyscalls::with_fees_sysvar(FeesSysvar {
        lamports_per_signature: 5_000,
    });
    // Destination out of bounds / straddling the region end.
    for dst in [DATA + 100_000, DATA + 256 - 4, 0] {
        let mut memory = scratch(256);
        let before = memory.clone();
        assert!(matches!(
            handler.syscall(
                SYSCALL_SOL_GET_FEES_SYSVAR,
                &mut regs([dst, 0, 0, 0, 0]),
                &mut memory
            ),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        assert_eq!(memory, before);
    }
    // Read-only destination.
    let mut memory = Memory::new(vec![MemoryRegion {
        base: DATA,
        data: vec![SENTINEL; 256],
        permissions: Permissions::READ_ONLY,
    }])
    .unwrap();
    let before = memory.clone();
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_GET_FEES_SYSVAR,
            &mut regs([DATA, 0, 0, 0, 0]),
            &mut memory
        ),
        Err(SbpfError::MemoryPermissionDenied { write: true, .. })
    ));
    assert_eq!(memory, before);

    // SIMD-0127 set excludes the deprecated fees sysvar: even
    // with fees supplied, sol_get_sysvar answers graceful code 2
    // and writes nothing.
    let mut memory = scratch(512);
    put(&mut memory, DATA, &FEES_SYSVAR_ID);
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_GET_SYSVAR,
                &mut regs([DATA, DATA + 64, 0, 8, 0]),
                &mut memory
            )
            .unwrap(),
        2
    );
    assert_eq!(memory.read_bytes(DATA + 64, 8).unwrap(), vec![SENTINEL; 8]);
}

// ---- remaining canonical stubs --------------------------------------

#[test]
fn unimplemented_canonical_syscalls_named_and_fail_closed() {
    // Exact remaining gap, in canonical-code order. This
    // was 10 names; `sol_curve_group_op` and
    // `sol_curve_multiscalar_mul` left the list when Edwards
    // (curve id 0) add/subtract/multiply and multiscalar mul were
    // implemented via the established dalek arithmetic (canonical
    // costs 473/475/2177 and 2273 + 758/point). Ristretto under
    // those hashes still aborts as unsupported curve id, pinned
    // in; it is not an UnknownSyscall gap.
    let names: Vec<&str> = UNIMPLEMENTED_CANONICAL_SYSCALLS
        .iter()
        .map(|(_, name)| *name)
        .collect();
    assert_eq!(
        names,
        [
            "sol_keccak256",
            "sol_secp256k1_recover",
            "sol_blake3",
            "sol_poseidon",
            "sol_curve_pairing_map",
            "sol_alt_bn128_group_op",
            "sol_alt_bn128_compression",
            "sol_big_mod_exp",
        ]
    );
    // Hashes are distinct and none collides with the syscall
    // implemented in this track.
    let mut hashes: Vec<u32> = UNIMPLEMENTED_CANONICAL_SYSCALLS
        .iter()
        .map(|(hash, _)| *hash)
        .collect();
    hashes.sort_unstable();
    hashes.dedup();
    assert_eq!(hashes.len(), UNIMPLEMENTED_CANONICAL_SYSCALLS.len());
    assert!(!hashes.contains(&SYSCALL_SOL_SHA512));
    assert!(!hashes.contains(&SYSCALL_SOL_GET_FEES_SYSVAR));

    // Each: quote 0 (call slot still charged by the interpreter),
    // dispatch UnknownSyscall with its exact hash, memory and
    // logs untouched -- never fake success, whatever the args.
    let mut handler = BuiltinSyscalls::new();
    for (hash, _name) in UNIMPLEMENTED_CANONICAL_SYSCALLS {
        let mut memory = scratch(512);
        let before = memory.clone();
        assert_eq!(
            handler
                .syscall_compute_cost(*hash, &regs([DATA, 1, DATA + 64, 0, 0]), &memory)
                .unwrap(),
            0
        );
        assert_eq!(
            handler.syscall(*hash, &mut regs([DATA, 1, DATA + 64, 0, 0]), &mut memory),
            Err(SbpfError::UnknownSyscall { hash: *hash })
        );
        assert_eq!(memory, before);
    }
    assert!(handler.logs().is_empty());

    // Ristretto validation is canonical but unimplemented here:
    // abort-style error (SIMD-0137), never a guessed verdict.
    let mut memory = scratch(512);
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_CURVE_VALIDATE_POINT,
            &mut regs([CURVE25519_RISTRETTO, DATA, 0, 0, 0]),
            &mut memory
        ),
        Err(SbpfError::UnsupportedSyscallContext(
            "sol_curve_validate_point: unsupported curve_id"
        ))
    );
}

// ---- guest run + CPI delegation -------------------------------------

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
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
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

#[test]
fn guest_run_fees_metering_and_limit_atomicity() {
    // r1 = INPUT+256 (fees dst), call sol_get_fees_sysvar, exit.
    // Slots: 2+1+1 = 4, plus the quoted sysvar model cost.
    let mut text = Vec::new();
    text.extend(lddw(1, INPUT_BASE + 256));
    text.push(encode_raw(
        0x85,
        0,
        0,
        0,
        SYSCALL_SOL_GET_FEES_SYSVAR as i32,
    ));
    text.push(encode_raw(0x95, 0, 0, 0, 0));
    let program = Program::from_elf(&make_elf(&text)).unwrap();
    let input = vec![0u8; 512];
    let total = 4 + SYSCALL_COST_SYSVAR;
    let mut handler = BuiltinSyscalls::with_fees_sysvar(FeesSysvar {
        lamports_per_signature: 5_000,
    });
    let cfg = Config {
        compute_limit: total,
        writable_input: true,
        ..Config::default()
    };
    let out = program
        .run_with_syscalls(&input, &cfg, &mut handler)
        .unwrap();
    assert_eq!(out.return_value, 0);
    assert_eq!(out.compute_used, total);
    assert_eq!(
        out.memory.read_bytes(INPUT_BASE + 256, 8).unwrap(),
        5_000u64.to_le_bytes()
    );
    // One unit short: quoted before dispatch, run fails with
    // ComputeLimitExceeded rather than partially executing.
    let cfg = Config {
        compute_limit: total - 1,
        writable_input: true,
        ..Config::default()
    };
    assert!(matches!(
        program.run_with_syscalls(&input, &cfg, &mut handler),
        Err(SbpfError::ComputeLimitExceeded { .. })
    ));
    // Unsupplied fees in a guest run: explicit error, never a
    // fabricated fee written to guest memory.
    let mut handler = BuiltinSyscalls::new();
    let cfg = Config {
        compute_limit: total,
        writable_input: true,
        ..Config::default()
    };
    assert_eq!(
        program
            .run_with_syscalls(&input, &cfg, &mut handler)
            .unwrap_err(),
        SbpfError::UnsupportedSysvar("sol_get_fees_sysvar")
    );
}

#[test]
fn cpi_handler_delegates_fees_and_stubs_stay_closed() {
    let caller = CpiFrame::new([200; 32], Vec::new()).unwrap();
    let engine = CpiEngine::new(AccountMap::new(), 4).unwrap();
    let mut handler = CpiSyscalls::new(caller, engine, SharedComputeBudget::new(1_000_000));
    handler.set_fees_sysvar(FeesSysvar {
        lamports_per_signature: 7_500,
    });
    let mut memory = scratch(2048);
    assert_eq!(
        handler
            .syscall_compute_cost(
                SYSCALL_SOL_GET_FEES_SYSVAR,
                &regs([DATA + 1500, 0, 0, 0, 0]),
                &memory
            )
            .unwrap(),
        SYSCALL_COST_SYSVAR
    );
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_GET_FEES_SYSVAR,
                &mut regs([DATA + 1500, 0, 0, 0, 0]),
                &mut memory
            )
            .unwrap(),
        0
    );
    assert_eq!(
        memory.read_bytes(DATA + 1500, 8).unwrap(),
        7_500u64.to_le_bytes()
    );
    // Delegation does not widen the surface: unimplemented
    // canonical hashes stay UnknownSyscall through the CPI seam.
    let before = memory.clone();
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_KECCAK256,
            &mut regs([DATA, 0, DATA + 64, 0, 0]),
            &mut memory
        ),
        Err(SbpfError::UnknownSyscall {
            hash: SYSCALL_SOL_KECCAK256
        })
    );
    assert_eq!(memory, before);
}
