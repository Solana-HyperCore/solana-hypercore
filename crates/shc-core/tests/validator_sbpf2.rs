#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Validator-ready sBPF sequence (sBPF/CPI/PDA/syscalls):
//! regression tests for acknowledged findings, partial fixes
//! plus the
//! canonical-SVM gap expansions (ALU32/JMP32/byte-swap/callx/
//! atomics, log_pubkey/log_data, rent/epoch/restart sysvars,
//! remaining-compute/stack-height, writable input, relocations).
//! Model costs only; nothing here claims canonical CU parity,
//! mainnet equivalence, or validator readiness by itself.

use shc_core::rent_sysvar::RentSysvar;
use shc_core::sbpf::{
    AtomicOp, BuiltinSyscalls, Config, CpiAccountMeta, CpiEngine, CpiFrame, CpiInstruction,
    CpiSyscalls, EpochScheduleSysvar, HEAP_BASE, INPUT_BASE, Instruction, LogEntry, Memory,
    MemoryRegion, Permissions, Program, SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR,
    SYSCALL_SOL_GET_LAST_RESTART_SLOT, SYSCALL_SOL_GET_RENT_SYSVAR, SYSCALL_SOL_GET_STACK_HEIGHT,
    SYSCALL_SOL_INVOKE_SIGNED_C, SYSCALL_SOL_LOG_DATA, SYSCALL_SOL_LOG_PUBKEY,
    SYSCALL_SOL_REMAINING_COMPUTE_UNITS, SYSCALL_SOL_SET_RETURN_DATA, SbpfError,
    SharedComputeBudget, SyscallHandler, bind_program, decode_instruction, encode_raw,
    validate_elf,
};
use shc_core::system_program::{Account, AccountMap, SYSTEM_PROGRAM_ID, SystemInstruction};

const TEXT_VADDR: u64 = 0x1_0000_0000;
const DATA_VADDR: u64 = 0x1_8000_0000;
const ROOT: [u8; 32] = [200; 32];
const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const PROG_A: [u8; 32] = [10; 32];

fn ins(opcode: u8, dst: u8, src: u8, offset: i16, imm: i32) -> [u8; 8] {
    encode_raw(opcode, dst, src, offset, imm)
}
fn lddw(dst: u8, imm: u64) -> [[u8; 8]; 2] {
    [
        ins(0x18, dst, 0, 0, imm as u32 as i32),
        ins(0, 0, 0, 0, (imm >> 32) as u32 as i32),
    ]
}
fn exit() -> [u8; 8] {
    ins(0x95, 0, 0, 0, 0)
}
fn mov_imm(dst: u8, imm: i32) -> [u8; 8] {
    ins(0xb7, dst, 0, 0, imm)
}
fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// ELF with one text PT_LOAD plus caller-described extra phdrs.
/// `extra` entries: (p_type, flags, vaddr, payload) laid out after
/// the headers, before text. Returns (bytes, payload file offsets).
fn make_elf_extra(text: &[[u8; 8]], extra: &[(u32, u32, u64, Vec<u8>)]) -> (Vec<u8>, Vec<usize>) {
    let phnum = 1 + extra.len();
    let phoff = 64usize;
    let mut off = phoff + phnum * 56;
    let mut offsets = Vec::new();
    for (_, _, _, payload) in extra {
        off = (off + 7) & !7;
        offsets.push(off);
        off += payload.len();
    }
    let text_off = (off + 7) & !7;
    let text_len = text.len() * 8;
    let mut b = vec![0u8; text_off + text_len];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    put_u16(&mut b, 16, 3);
    put_u16(&mut b, 18, 247);
    put_u32(&mut b, 20, 1);
    put_u64(&mut b, 24, TEXT_VADDR);
    put_u64(&mut b, 32, phoff as u64);
    put_u32(&mut b, 48, 3);
    put_u16(&mut b, 52, 64);
    put_u16(&mut b, 54, 56);
    put_u16(&mut b, 56, phnum as u16);
    for (i, (p_type, flags, vaddr, payload)) in extra.iter().enumerate() {
        let p = phoff + i * 56;
        put_u32(&mut b, p, *p_type);
        put_u32(&mut b, p + 4, *flags);
        put_u64(&mut b, p + 8, offsets[i] as u64);
        put_u64(&mut b, p + 16, *vaddr);
        put_u64(&mut b, p + 32, payload.len() as u64);
        put_u64(&mut b, p + 40, payload.len() as u64);
        put_u64(&mut b, p + 48, 8);
        b[offsets[i]..offsets[i] + payload.len()].copy_from_slice(payload);
    }
    let p = phoff + extra.len() * 56;
    put_u32(&mut b, p, 1);
    put_u32(&mut b, p + 4, 5); // PF_R|PF_X
    put_u64(&mut b, p + 8, text_off as u64);
    put_u64(&mut b, p + 16, TEXT_VADDR);
    put_u64(&mut b, p + 32, text_len as u64);
    put_u64(&mut b, p + 40, text_len as u64);
    put_u64(&mut b, p + 48, 8);
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    (b, offsets)
}

fn make_elf(text: &[[u8; 8]]) -> Vec<u8> {
    make_elf_extra(text, &[]).0
}

fn run_text(text: &[[u8; 8]]) -> Result<shc_core::sbpf::Outcome, SbpfError> {
    Program::from_elf(&make_elf(text))?.run(&[], &Config::default())
}

fn heap_memory(bytes: Vec<u8>) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: HEAP_BASE,
        data: bytes,
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

fn arg_regs(args: &[u64]) -> [u64; 11] {
    let mut regs = [0u64; 11];
    regs[1..1 + args.len()].copy_from_slice(args);
    regs
}

// ---- ELF overlaps, reserved ranges, relocations -------------

#[test]
fn elf_overlapping_data_segments_rejected_at_load() {
    // Two non-executable PT_LOADs overlapping in vaddr: previously
    // load succeeded and run failed in Memory::new.
    let (elf, _) = make_elf_extra(
        &[exit()],
        &[
            (1, 4, DATA_VADDR, vec![1u8; 64]),
            (1, 6, DATA_VADDR + 32, vec![2u8; 64]),
        ],
    );
    assert_eq!(
        validate_elf(&elf).unwrap_err(),
        SbpfError::OverlappingSegments
    );
    assert!(Program::from_elf(&elf).is_err());
}

#[test]
fn elf_segment_in_reserved_range_rejected() {
    for base in [shc_core::sbpf::STACK_BASE, HEAP_BASE, INPUT_BASE] {
        let (elf, _) = make_elf_extra(&[exit()], &[(1, 6, base, vec![0u8; 64])]);
        assert_eq!(
            validate_elf(&elf).unwrap_err(),
            SbpfError::SegmentReservedRange { vaddr: base },
            "base {base:#x}"
        );
    }
    // Just below the stack range is fine.
    let (elf, _) = make_elf_extra(
        &[exit()],
        &[(1, 6, shc_core::sbpf::STACK_BASE - 64, vec![0u8; 64])],
    );
    assert!(validate_elf(&elf).is_ok());
}

fn dynamic_elf(rel_type: u32, target: u64, extra_tag: Option<i64>) -> Vec<u8> {
    // Data segment: [relocated ptr (8)] [pad] [Elf64_Rel (16)].
    let mut data = vec![0u8; 64];
    data[0..8].copy_from_slice(&target.to_le_bytes());
    put_u64(&mut data, 32, DATA_VADDR); // r_offset = place
    put_u64(&mut data, 40, rel_type as u64); // r_info: sym 0, type
    // PT_DYNAMIC entries: DT_REL, DT_RELSZ, DT_RELENT, [extra], DT_NULL.
    let mut dyn_entries: Vec<(i64, u64)> = vec![(17, DATA_VADDR + 32), (18, 16), (19, 16)];
    if let Some(tag) = extra_tag {
        dyn_entries.push((tag, 0));
    }
    dyn_entries.push((0, 0));
    let mut dyn_bytes = Vec::new();
    for (tag, val) in dyn_entries {
        dyn_bytes.extend_from_slice(&tag.to_le_bytes());
        dyn_bytes.extend_from_slice(&val.to_le_bytes());
    }
    // Guest loads the relocated pointer and returns its low bits.
    let [a, b] = lddw(1, DATA_VADDR);
    let text = [a, b, ins(0x79, 0, 1, 0, 0), exit()];
    make_elf_extra(&text, &[(1, 6, DATA_VADDR, data), (2, 4, 0, dyn_bytes)]).0
}

#[test]
fn elf_relative_relocation_validated_and_applied() {
    let elf = dynamic_elf(8, DATA_VADDR + 16, None);
    let info = validate_elf(&elf).unwrap();
    assert_eq!(info.relocations.len(), 1);
    assert_eq!(info.relocations[0].offset, DATA_VADDR);
    assert_eq!(info.relocations[0].value, DATA_VADDR + 16);
    let out = Program::from_elf(&elf)
        .unwrap()
        .run(&[], &Config::default())
        .unwrap();
    assert_eq!(out.return_value, DATA_VADDR + 16);
}

#[test]
fn elf_unsupported_relocation_and_dynamic_linking_rejected() {
    // R_BPF_64_64 (1) is not applied here: explicit load error.
    let elf = dynamic_elf(1, DATA_VADDR, None);
    assert_eq!(
        validate_elf(&elf).unwrap_err(),
        SbpfError::UnsupportedRelocation { tag_or_type: 1 }
    );
    // DT_NEEDED (1): dynamic linking rejected, not ignored.
    let elf = dynamic_elf(8, DATA_VADDR, Some(1));
    assert_eq!(
        validate_elf(&elf).unwrap_err(),
        SbpfError::UnsupportedRelocation { tag_or_type: 1 }
    );
    // DT_RELA (7) likewise.
    let elf = dynamic_elf(8, DATA_VADDR, Some(7));
    assert!(matches!(
        validate_elf(&elf).unwrap_err(),
        SbpfError::UnsupportedRelocation { tag_or_type: 7 }
    ));
    // Relocation target outside every segment: malformed.
    let elf = dynamic_elf(8, 0xdead_0000, None);
    assert!(matches!(
        validate_elf(&elf).unwrap_err(),
        SbpfError::MalformedDynamic(_)
    ));
}

// ---- ALU32 / JMP32 / byte-swap / callx / atomics ------------

#[test]
fn alu32_zero_extends_and_wraps() {
    // r0 = 0xffff_ffff_0000_0001; add32 r0, 0xffffffff -> 0.
    let [a, b] = lddw(0, 0xffff_ffff_0000_0001);
    let out = run_text(&[a, b, ins(0x04, 0, 0, 0, -1), exit()]).unwrap();
    assert_eq!(out.return_value, 0);
    // mov32 sign-extends imm to 32 bits then zero-extends: -1 -> 0xffffffff.
    let out = run_text(&[ins(0xb4, 0, 0, 0, -1), exit()]).unwrap();
    assert_eq!(out.return_value, 0xffff_ffff);
    // div32 by zero is the documented deterministic error.
    let err = run_text(&[mov_imm(0, 7), ins(0x34, 0, 0, 0, 0), exit()]).unwrap_err();
    assert!(matches!(err, SbpfError::DivisionByZero { .. }));
    // arsh32: -16 >> 2 = -4 as u32.
    let out = run_text(&[ins(0xb4, 0, 0, 0, -16), ins(0xc4, 0, 0, 0, 2), exit()]).unwrap();
    assert_eq!(out.return_value, 0xffff_fffc);
}

#[test]
fn jmp32_compares_low_32_bits_signed() {
    // r0 = 0x1_0000_0000 (low32 = 0); jeq32 r0, 0 taken -> return 1.
    let [a, b] = lddw(0, 0x1_0000_0000);
    let out = run_text(&[
        a,
        b,
        ins(0x16, 0, 0, 2, 0), // jeq32 +2
        mov_imm(0, 99),
        exit(),
        mov_imm(0, 1),
        exit(),
    ])
    .unwrap();
    assert_eq!(out.return_value, 1);
    // Signed: low32 0xffffffff is -1 < 0, jslt32 taken.
    let out = run_text(&[
        ins(0xb4, 0, 0, 0, -1),
        ins(0xc6, 0, 0, 2, 0), // jslt32 +2
        mov_imm(0, 99),
        exit(),
        mov_imm(0, 2),
        exit(),
    ])
    .unwrap();
    assert_eq!(out.return_value, 2);
    // Bad jmp32 target rejected at load.
    let elf = make_elf(&[ins(0x16, 0, 0, 50, 0), exit()]);
    assert!(matches!(
        Program::from_elf(&elf).unwrap_err(),
        SbpfError::BadJumpTarget { .. }
    ));
}

#[test]
fn byte_swap_widths_and_rejections() {
    // Canonical: BPF_TO_BE (0xdc) swaps the low
    // 16/32/64 bits; BPF_TO_LE (0xd4) truncates/zero-extends.
    let [a, b] = lddw(0, 0x0102_0304_0506_0708);
    for (imm, to_be, to_le) in [
        (64, 0x0807_0605_0403_0201u64, 0x0102_0304_0506_0708u64),
        (32, 0x0807_0605, 0x0506_0708),
        (16, 0x0807, 0x0708),
    ] {
        let out = run_text(&[a, b, ins(0xdc, 0, 0, 0, imm), exit()]).unwrap();
        assert_eq!(out.return_value, to_be, "TO_BE {imm}");
        let out = run_text(&[a, b, ins(0xd4, 0, 0, 0, imm), exit()]).unwrap();
        assert_eq!(out.return_value, to_le, "TO_LE {imm}");
    }
    // Invalid width and register form are unsupported opcodes.
    for opcode in [0xd4u8, 0xdc] {
        assert!(matches!(
            decode_instruction(&ins(opcode, 0, 0, 0, 24)),
            Err(SbpfError::UnsupportedOpcode(_))
        ));
        assert!(matches!(
            decode_instruction(&ins(opcode, 0, 1, 0, 64)),
            Err(SbpfError::UnsupportedOpcode(_))
        ));
    }
}

#[test]
fn callx_validates_target() {
    // r1 = text+16 (slot 4 after lddw+callx+exit... layout below),
    // callx r1; callee sets r0=7 and exits back; return r0.
    let [a, b] = lddw(1, TEXT_VADDR + 4 * 8);
    let out = run_text(&[
        a,
        b,
        ins(0x8d, 1, 0, 0, 0), // callx r1 -> slot 4
        exit(),
        mov_imm(0, 7),
        exit(),
    ])
    .unwrap();
    assert_eq!(out.return_value, 7);
    // Unaligned / outside-text / wide-second targets all reject.
    for target in [TEXT_VADDR + 4, TEXT_VADDR + 0x1_0000, 0xdead_0000] {
        let [a, b] = lddw(1, target);
        let err = run_text(&[a, b, ins(0x8d, 1, 0, 0, 0), exit()]).unwrap_err();
        assert!(
            matches!(err, SbpfError::BadJumpTarget { .. }),
            "target {target:#x}: {err:?}"
        );
    }
    // Onto an lddw second slot (slot 1).
    let [a, b] = lddw(1, TEXT_VADDR + 8);
    let err = run_text(&[a, b, ins(0x8d, 1, 0, 0, 0), exit()]).unwrap_err();
    assert!(matches!(err, SbpfError::BadJumpTarget { .. }));
}

#[test]
fn atomics_fetch_xchg_cmpxchg_and_permissions() {
    // Heap cell starts 0: fetch-add 5 (r0=old 0), fetch-add 3
    // (r0=old 5), then load cell (8) into r0 via r2.
    let [a, b] = lddw(1, HEAP_BASE);
    let text = [
        a,
        b,
        mov_imm(2, 5),
        ins(0xdb, 1, 2, 0, 0x01), // atomic64 fetch-add [r1], r2
        mov_imm(3, 3),
        ins(0xdb, 1, 3, 0, 0x01),
        ins(0xbf, 4, 0, 0, 0), // r4 = r0 (old = 5)
        ins(0x79, 0, 1, 0, 0), // r0 = cell (8)
        exit(),
    ];
    let out = run_text(&text).unwrap();
    assert_eq!(out.return_value, 8);
    assert_eq!(out.registers[4], 5);
    // cmpxchg: cell=8, r0=8 matches -> store 9, r0=old 8; again
    // with r0=8 now mismatching -> no store, r0=old 9.
    let text2 = [
        a,
        b,
        mov_imm(2, 8),
        ins(0x7b, 1, 2, 0, 0), // store cell = 8
        mov_imm(0, 8),
        mov_imm(2, 9),
        ins(0xdb, 1, 2, 0, 0xf1), // cmpxchg
        ins(0xbf, 4, 0, 0, 0),
        mov_imm(0, 8),
        mov_imm(2, 10),
        ins(0xdb, 1, 2, 0, 0xf1),
        ins(0x79, 5, 1, 0, 0),
        exit(),
    ];
    let out = run_text(&text2).unwrap();
    assert_eq!(out.registers[4], 8);
    assert_eq!(out.registers[5], 9);
    assert_eq!(out.return_value, 9);
    // Atomic on read-only input: permission denied, no mutation.
    let err = Program::from_elf(&make_elf(&[
        mov_imm(2, 1),
        ins(0xdb, 1, 2, 0, 0x01),
        exit(),
    ]))
    .unwrap()
    .run(&[0u8; 16], &Config::default())
    .unwrap_err();
    assert!(matches!(
        err,
        SbpfError::MemoryPermissionDenied { write: true, .. }
    ));
    // Byte-size atomic and unknown atomic op are unsupported.
    assert!(matches!(
        decode_instruction(&ins(0xd3, 1, 2, 0, 0x01)),
        Err(SbpfError::UnsupportedOpcode(_))
    ));
    assert!(matches!(
        decode_instruction(&ins(0xdb, 1, 2, 0, 0x02)),
        Err(SbpfError::UnsupportedOpcode(_))
    ));
    // Decode shape is pinned.
    let (decoded, _) = decode_instruction(&ins(0xdb, 1, 2, -8, 0xe1)).unwrap();
    assert!(matches!(
        decoded,
        Instruction::Atomic {
            op: AtomicOp::Xchg,
            fetch: true,
            ..
        }
    ));
}

// ---- Writable input (canonical runtime buffer, opt-in) ------------

#[test]
fn writable_input_opt_in_bounded_and_visible() {
    let text = [
        mov_imm(2, 0x1234),
        ins(0x7b, 1, 2, 0, 0), // store r2 -> [r1] (input)
        ins(0x79, 0, 1, 0, 0),
        exit(),
    ];
    let prog = Program::from_elf(&make_elf(&text)).unwrap();
    // Default: read-only, exactly as before.
    assert!(matches!(
        prog.run(&[0u8; 16], &Config::default()).unwrap_err(),
        SbpfError::MemoryPermissionDenied {
            addr: INPUT_BASE,
            write: true
        }
    ));
    // Opt-in: write succeeds and is visible for write-back diffing.
    let cfg = Config {
        writable_input: true,
        ..Config::default()
    };
    let out = prog.run(&[0u8; 16], &cfg).unwrap();
    assert_eq!(out.return_value, 0x1234);
    assert_eq!(
        out.memory.read_bytes(INPUT_BASE, 8).unwrap(),
        0x1234u64.to_le_bytes()
    );
    // Still bounded: writing past the input end faults.
    let text = [mov_imm(2, 1), ins(0x7b, 1, 2, 16, 0), exit()];
    let prog = Program::from_elf(&make_elf(&text)).unwrap();
    assert!(matches!(
        prog.run(&[0u8; 16], &cfg).unwrap_err(),
        SbpfError::MemoryOutOfBounds { .. }
    ));
}

// ---- New syscalls ---------------------------------------------------

#[test]
fn log_pubkey_and_log_data_bounded() {
    let mut handler = BuiltinSyscalls::new();
    let mut bytes = vec![0xaa; 4096];
    bytes[0..32].copy_from_slice(&ROOT);
    // log_data descriptors at 256: ("ab", "cde").
    put_u64(&mut bytes, 256, HEAP_BASE + 512);
    put_u64(&mut bytes, 264, 2);
    put_u64(&mut bytes, 272, HEAP_BASE + 520);
    put_u64(&mut bytes, 280, 3);
    bytes[512..514].copy_from_slice(b"ab");
    bytes[520..523].copy_from_slice(b"cde");
    let mut mem = heap_memory(bytes);
    handler
        .syscall(
            SYSCALL_SOL_LOG_PUBKEY,
            &mut arg_regs(&[HEAP_BASE]),
            &mut mem,
        )
        .unwrap();
    handler
        .syscall(
            SYSCALL_SOL_LOG_DATA,
            &mut arg_regs(&[HEAP_BASE + 256, 2]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(
        handler.logs(),
        &[
            LogEntry::Pubkey(ROOT),
            LogEntry::Data(vec![b"ab".to_vec(), b"cde".to_vec()])
        ]
    );
    // Quote: 100 + 10*2 + 5.
    assert_eq!(
        handler
            .syscall_compute_cost(SYSCALL_SOL_LOG_DATA, &arg_regs(&[HEAP_BASE + 256, 2]), &mem)
            .unwrap(),
        125
    );
    // Adversarial: slice count cap fires before descriptor read;
    // unmapped slice appends nothing.
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_LOG_DATA,
            &mut arg_regs(&[0xdead_0000, 33]),
            &mut mem
        ),
        Err(SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_log_data",
            ..
        })
    ));
    let mut bad = heap_memory({
        let mut b = vec![0u8; 4096];
        put_u64(&mut b, 0, 0xdead_0000);
        put_u64(&mut b, 8, 4);
        b
    });
    assert!(
        handler
            .syscall(
                SYSCALL_SOL_LOG_DATA,
                &mut arg_regs(&[HEAP_BASE, 1]),
                &mut bad
            )
            .is_err()
    );
    assert_eq!(handler.logs().len(), 2, "rejected log_data appends nothing");
    // Unmapped pubkey pointer.
    assert!(
        handler
            .syscall(
                SYSCALL_SOL_LOG_PUBKEY,
                &mut arg_regs(&[0xdead_0000]),
                &mut mem
            )
            .is_err()
    );
}

#[test]
fn sysvar_syscalls_host_supplied_or_explicit_unsupported() {
    let mut mem = heap_memory(vec![0xaa; 4096]);
    let mut handler = BuiltinSyscalls::new();
    for (hash, name) in [
        (SYSCALL_SOL_GET_RENT_SYSVAR, "sol_get_rent_sysvar"),
        (
            SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR,
            "sol_get_epoch_schedule_sysvar",
        ),
        (
            SYSCALL_SOL_GET_LAST_RESTART_SLOT,
            "sol_get_last_restart_slot",
        ),
    ] {
        assert_eq!(
            handler
                .syscall(hash, &mut arg_regs(&[HEAP_BASE]), &mut mem)
                .unwrap_err(),
            SbpfError::UnsupportedSysvar(name)
        );
    }
    assert_eq!(mem.read_bytes(HEAP_BASE, 40).unwrap(), vec![0xaa; 40]);

    let mut handler = BuiltinSyscalls::with_rent_sysvar(RentSysvar::legacy());
    handler.set_epoch_schedule(EpochScheduleSysvar {
        slots_per_epoch: 432_000,
        leader_schedule_slot_offset: 432_000,
        warmup: false,
        first_normal_epoch: 14,
        first_normal_slot: 524_256,
    });
    handler.set_last_restart_slot(123_456);
    handler
        .syscall(
            SYSCALL_SOL_GET_RENT_SYSVAR,
            &mut arg_regs(&[HEAP_BASE]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(
        mem.read_bytes(HEAP_BASE, 17).unwrap(),
        RentSysvar::legacy().to_bytes()
    );
    handler
        .syscall(
            SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR,
            &mut arg_regs(&[HEAP_BASE + 64]),
            &mut mem,
        )
        .unwrap();
    let sched = mem.read_bytes(HEAP_BASE + 64, 33).unwrap();
    assert_eq!(u64::from_le_bytes(sched[0..8].try_into().unwrap()), 432_000);
    assert_eq!(sched[16], 0);
    assert_eq!(
        u64::from_le_bytes(sched[25..33].try_into().unwrap()),
        524_256
    );
    handler
        .syscall(
            SYSCALL_SOL_GET_LAST_RESTART_SLOT,
            &mut arg_regs(&[HEAP_BASE + 128]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(mem.read(HEAP_BASE + 128, 8).unwrap(), 123_456);
    // Invalid host rent (burn > 100) is rejected, writes nothing.
    let mut bad_handler = BuiltinSyscalls::with_rent_sysvar(RentSysvar {
        burn_percent: 101,
        ..RentSysvar::default()
    });
    let mut mem2 = heap_memory(vec![0xaa; 256]);
    assert!(matches!(
        bad_handler.syscall(
            SYSCALL_SOL_GET_RENT_SYSVAR,
            &mut arg_regs(&[HEAP_BASE]),
            &mut mem2
        ),
        Err(SbpfError::BadConfig(_))
    ));
    assert_eq!(mem2.read_bytes(HEAP_BASE, 17).unwrap(), vec![0xaa; 17]);
}

#[test]
fn remaining_compute_and_stack_height() {
    // Direct drive: no interpreter context -> explicit error.
    let mut handler = BuiltinSyscalls::new();
    let mut mem = heap_memory(vec![0u8; 256]);
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_REMAINING_COMPUTE_UNITS,
                &mut arg_regs(&[]),
                &mut mem
            )
            .unwrap_err(),
        SbpfError::UnsupportedSyscallContext("sol_remaining_compute_units")
    );
    assert_eq!(
        handler
            .syscall(SYSCALL_SOL_GET_STACK_HEIGHT, &mut arg_regs(&[]), &mut mem)
            .unwrap(),
        1
    );
    // Through the interpreter: limit 1000, call slot 1 + quote 10,
    // so remaining = 989 at dispatch; guest returns it.
    let text = [
        ins(0x85, 0, 0, 0, SYSCALL_SOL_REMAINING_COMPUTE_UNITS as i32),
        exit(),
    ];
    let cfg = Config {
        compute_limit: 1000,
        ..Config::default()
    };
    let out = Program::from_elf(&make_elf(&text))
        .unwrap()
        .run(&[], &cfg)
        .unwrap();
    assert_eq!(out.return_value, 989);
    assert_eq!(out.compute_used, 12);
}

// ---- Return-data host binding ----------------------------------------

#[test]
fn return_data_requires_host_program_id() {
    let mut handler = BuiltinSyscalls::new();
    assert_eq!(handler.program_id(), None);
    let mut mem = heap_memory(b"hello".to_vec());
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_SET_RETURN_DATA,
                &mut arg_regs(&[HEAP_BASE, 5]),
                &mut mem
            )
            .unwrap_err(),
        SbpfError::ReturnDataProgramIdMissing
    );
    assert_eq!(handler.return_data(), None);
    handler.set_program_id(ROOT);
    handler
        .syscall(
            SYSCALL_SOL_SET_RETURN_DATA,
            &mut arg_regs(&[HEAP_BASE, 5]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(handler.return_data(), Some((&ROOT, b"hello".as_slice())));
    // Reset clears transient state, keeps identity.
    handler.reset_transient_state();
    assert_eq!(handler.return_data(), None);
    assert_eq!(handler.program_id(), Some(ROOT));
}

#[test]
fn memory_access_size_never_panics() {
    let mut mem = heap_memory(vec![0u8; 64]);
    for len in [0usize, 3, 5, 9, 64, usize::MAX] {
        assert_eq!(
            mem.read(HEAP_BASE, len).unwrap_err(),
            SbpfError::InvalidMemoryAccessSize { len }
        );
        assert_eq!(
            mem.write(HEAP_BASE, len, 1).unwrap_err(),
            SbpfError::InvalidMemoryAccessSize { len }
        );
    }
    assert_eq!(mem.read_bytes(0xdead_0000, 0).unwrap(), Vec::<u8>::new());
}

// ---- run report ------------------------------------------------

#[test]
fn run_report_charges_on_failure() {
    // mov, abort-syscall: slot costs 1 + (1 + 10 quote) = 12 charged.
    let text = [
        mov_imm(0, 1),
        ins(0x85, 0, 0, 0, shc_core::sbpf::SYSCALL_ABORT as i32),
        exit(),
    ];
    let prog = Program::from_elf(&make_elf(&text)).unwrap();
    let report =
        prog.run_with_syscalls_report(&[], &Config::default(), &mut BuiltinSyscalls::new());
    assert_eq!(report.result.unwrap_err(), SbpfError::GuestAbort);
    assert_eq!(report.compute_used, 12);
    assert_eq!(report.instructions_executed, 2);
    // Setup bytes are host-visible for bounding (partial).
    assert!(prog.setup_bytes(100, &Config::default()) >= 100 + 32 * 1024);
}

// ---- CPI binding, executor scope, write-back -------

fn cpi_engine() -> CpiEngine {
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(1_000_000));
    accounts.insert(BOB, Account::system(0));
    CpiEngine::new(accounts, 4).unwrap()
}

#[test]
fn bind_program_and_strict_program_account() {
    let elf = make_elf(&[exit()]);
    let frame = CpiFrame::new(ROOT, vec![]).unwrap();
    let binding = bind_program(ROOT, &elf, &frame).unwrap();
    assert_eq!(binding.program_id, ROOT);
    assert_eq!(binding.entry, TEXT_VADDR);
    assert_eq!(
        binding.elf_sha256,
        shc_core::hash::sha256(&elf),
        "binding hash is over exact ELF bytes"
    );
    // Frame/program mismatch and malformed ELF both reject.
    let other = CpiFrame::new(PROG_A, vec![]).unwrap();
    assert!(bind_program(ROOT, &elf, &other).is_err());
    assert!(bind_program(ROOT, &[0u8; 8], &frame).is_err());

    // Strict mode: system program account must exist in the map.
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports: 10 }.encode(),
    )
    .unwrap();
    let mut engine = cpi_engine();
    engine.set_require_program_account(true);
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert_eq!(
        engine.invoke(&caller, &ix, &mut budget).unwrap_err(),
        SbpfError::CpiProgramAccountMissing {
            program_id: SYSTEM_PROGRAM_ID
        }
    );
    engine
        .insert_account(SYSTEM_PROGRAM_ID, Account::system(1))
        .unwrap();
    engine.invoke(&caller, &ix, &mut budget).unwrap();
    assert_eq!(engine.account(&BOB).unwrap().lamports, 10);
}

fn peeking_executor(
    ctx: &mut shc_core::sbpf::CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    // BOB is in the engine map but NOT in this executor's frame.
    assert!(ctx.account(&BOB).is_none(), "frame-external read leaked");
    assert!(ctx.account(&ALICE).is_some());
    ctx.charge_compute(500)?;
    Ok(())
}

#[test]
fn executor_reads_frame_only_and_charges_compute() {
    let mut engine = cpi_engine();
    let _ = engine.register_executor(PROG_A, peeking_executor);
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    // Grant the executor ALICE only.
    let ix =
        CpiInstruction::new(PROG_A, vec![CpiAccountMeta::writable_signer(ALICE)], vec![]).unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    let outcome = engine.invoke(&caller, &ix, &mut budget).unwrap();
    // Invoke cost (1000 + 10) plus executor's explicit 500 charge.
    assert_eq!(budget.used(), outcome.compute_charged + 500);
}

#[test]
fn cpi_write_back_c_abi_opt_in() {
    // Guest input layout: SolInstruction at 0, metas at 64, keys at
    // 128.., account-infos after keys; lamports/data/owner buffers
    // in writable input (opt-in) so write-back can land.
    let base = INPUT_BASE;
    let data = SystemInstruction::Transfer { lamports: 300 }.encode();
    let mut input = vec![0u8; 32768];
    let metas_off = 64usize;
    let data_off = metas_off + 32;
    let keys_off = data_off + data.len();
    let prog_key = base + keys_off as u64;
    let alice_key = base + (keys_off + 32) as u64;
    let bob_key = base + (keys_off + 64) as u64;
    input[keys_off + 64..keys_off + 96].copy_from_slice(&BOB);
    input[keys_off + 32..keys_off + 64].copy_from_slice(&ALICE);
    // SYSTEM_PROGRAM_ID is zero bytes; already zero.
    let infos_off = (keys_off + 96 + 7) & !7;
    let buffers_off = infos_off + 2 * 56;
    // Per-account buffers: lamports(8) data+10240 reserve owner(32).
    put_u64(&mut input, 0, prog_key);
    put_u64(&mut input, 8, base + metas_off as u64);
    put_u64(&mut input, 16, 2);
    put_u64(&mut input, 24, base + data_off as u64);
    put_u64(&mut input, 32, data.len() as u64);
    input[data_off..data_off + data.len()].copy_from_slice(&data);
    for (i, (key, signer)) in [(alice_key, true), (bob_key, false)].iter().enumerate() {
        let m = metas_off + i * 16;
        put_u64(&mut input, m, *key);
        input[m + 8] = 1; // writable
        input[m + 9] = *signer as u8;
        let info = infos_off + i * 56;
        let buf = buffers_off + i * (64 + 10_240);
        put_u64(&mut input, info, *key);
        put_u64(&mut input, info + 8, base + buf as u64); // lamports ptr
        put_u64(&mut input, info + 16, 0); // data_len == current engine data len
        put_u64(&mut input, info + 24, base + (buf + 8) as u64); // data ptr
        put_u64(&mut input, info + 32, base + (buf + 24 + 10_240) as u64); // owner ptr
        input[info + 48] = *signer as u8;
        input[info + 49] = 1;
    }
    let [a1, a2] = lddw(1, base);
    let [b1, b2] = lddw(2, base + infos_off as u64);
    let text = [
        a1,
        a2,
        b1,
        b2,
        mov_imm(3, 2),
        mov_imm(4, 0),
        mov_imm(5, 0),
        ins(0x85, 0, 0, 0, SYSCALL_SOL_INVOKE_SIGNED_C as i32),
        exit(),
    ];
    let prog = Program::from_elf(&make_elf(&text)).unwrap();
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    let cfg = Config {
        writable_input: true,
        ..Config::default()
    };
    // Write-back on: guest buffers reflect post-transfer lamports.
    let mut handler = CpiSyscalls::new(
        caller.clone(),
        cpi_engine(),
        SharedComputeBudget::new(1_000_000),
    );
    handler.set_write_back_account_infos(true);
    let out = prog.run_with_syscalls(&input, &cfg, &mut handler).unwrap();
    let alice_buf = buffers_off;
    let bob_buf = buffers_off + 64 + 10_240;
    assert_eq!(
        out.memory.read(base + alice_buf as u64, 8).unwrap(),
        1_000_000 - 300
    );
    assert_eq!(out.memory.read(base + bob_buf as u64, 8).unwrap(), 300);
    assert_eq!(handler.engine().account(&BOB).unwrap().lamports, 300);
    // Write-back off (default): guest buffers untouched (zero).
    let mut handler = CpiSyscalls::new(caller, cpi_engine(), SharedComputeBudget::new(1_000_000));
    let out = prog.run_with_syscalls(&input, &cfg, &mut handler).unwrap();
    assert_eq!(out.memory.read(base + bob_buf as u64, 8).unwrap(), 0);
    assert_eq!(handler.engine().account(&BOB).unwrap().lamports, 300);
}

// Rodata function-pointer relocation into.text loads.
#[test]
fn c4_07_relocation_target_in_text_segment() {
    let elf = dynamic_elf(8, TEXT_VADDR, None);
    let info = validate_elf(&elf).unwrap();
    assert_eq!(info.relocations[0].value, TEXT_VADDR);
}

// Entry r2 is zero, not input length.
#[test]
fn c4_08_entry_r2_zero() {
    // mov r0, r2 (ALU64 mov-reg 0xbf); exit.
    let prog = Program::from_elf(&make_elf(&[ins(0xbf, 0, 2, 0, 0), exit()])).unwrap();
    let out = prog.run(&[1, 2, 3, 4, 5], &Config::default()).unwrap();
    assert_eq!(out.return_value, 0);
}
