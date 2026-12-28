#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Regressions (sbpf/native/memo/rent).

use shc_core::memo_program::{
    memo_covered_shape, memo_covered_shape_accounts, memo_minimum_compute_unit_limit_checked,
};
use shc_core::native_programs::{
    ED25519_PROGRAM_ID, NativeParseError, SECP256K1_PROGRAM_ID, SECP256R1_PROGRAM_ID,
    account_native_coverage, decode_vote_strict, validate_any_native_strict,
    validate_bpf_loader_strict, validate_ed25519_shape_strict, validate_native_strict,
    validate_secp256k1_strict, validate_secp256r1_strict,
};
use shc_core::rent_sysvar::{RentError, RentSysvar, legacy_years_elapsed};
use shc_core::sbpf::{
    BuiltinSyscalls, Config, CpiAccountMeta, CpiEngine, CpiFrame, CpiInstruction, HEAP_BASE,
    Memory, MemoryRegion, Permissions, Program, SbpfError, SharedComputeBudget, SyscallHandler,
    decode_instruction, encode_raw, validate_elf,
};
use shc_core::system_program::{Account, AccountMap, SYSTEM_PROGRAM_ID, SystemInstruction};

const TEXT_VADDR: u64 = 0x1_0000_0000;
const DATA_VADDR: u64 = 0x1_8000_0000;
const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const ROOT: [u8; 32] = [200; 32];

fn ins(op: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
    encode_raw(op, dst, src, off, imm)
}
fn exit() -> [u8; 8] {
    ins(0x95, 0, 0, 0, 0)
}
fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

fn make_elf_extra(text: &[[u8; 8]], extra: &[(u32, u32, u64, Vec<u8>)]) -> Vec<u8> {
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
    put16(&mut b, 16, 3);
    put16(&mut b, 18, 247);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, TEXT_VADDR);
    put64(&mut b, 32, phoff as u64);
    put32(&mut b, 48, 3);
    put16(&mut b, 52, 64);
    put16(&mut b, 54, 56);
    put16(&mut b, 56, phnum as u16);
    for (i, (p_type, flags, vaddr, payload)) in extra.iter().enumerate() {
        let p = phoff + i * 56;
        put32(&mut b, p, *p_type);
        put32(&mut b, p + 4, *flags);
        put64(&mut b, p + 8, offsets[i] as u64);
        put64(&mut b, p + 16, *vaddr);
        put64(&mut b, p + 32, payload.len() as u64);
        put64(&mut b, p + 40, payload.len() as u64);
        put64(&mut b, p + 48, 8);
        b[offsets[i]..offsets[i] + payload.len()].copy_from_slice(payload);
    }
    let p = phoff + extra.len() * 56;
    put32(&mut b, p, 1);
    put32(&mut b, p + 4, 5);
    put64(&mut b, p + 8, text_off as u64);
    put64(&mut b, p + 16, TEXT_VADDR);
    put64(&mut b, p + 32, text_len as u64);
    put64(&mut b, p + 40, text_len as u64);
    put64(&mut b, p + 48, 8);
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    b
}
fn make_elf(text: &[[u8; 8]]) -> Vec<u8> {
    make_elf_extra(text, &[])
}

// Failing signer-seed invoke keeps derivation charge; cheap
// failures and unaffordable invokes charge nothing.
#[test]
fn c01_failing_cpi_derivation_charged() {
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(10_000));
    let mut engine = CpiEngine::new(accounts, 4).unwrap();
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(ALICE),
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
        SystemInstruction::Transfer { lamports: 1 }.encode(),
    )
    .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    let err = engine
        .invoke_signed(&caller, &ix, &vec![vec![b"nope".to_vec()]], &mut budget)
        .unwrap_err();
    assert!(matches!(err, SbpfError::CpiPrivilegeEscalation { .. }));
    assert_eq!(budget.used(), 104); // 100/signer + 4 seed bytes

    // Unaffordable: nothing charged, total cost reported.
    let mut small = SharedComputeBudget::new(10);
    let err = engine
        .invoke_signed(&caller, &ix, &vec![vec![b"nope".to_vec()]], &mut small)
        .unwrap_err();
    assert!(matches!(
        err,
        SbpfError::CpiComputeBudgetExceeded { used: 0, .. }
    ));
    assert_eq!(small.used(), 0);
}

// Dynamic/relocation tightening.
fn dynamic_elf(entries: &[(i64, u64)], rels: &[(u64, u64)], dyn_flags: u32) -> Vec<u8> {
    let mut data = vec![0u8; 128];
    data[0..8].copy_from_slice(&(DATA_VADDR + 16).to_le_bytes());
    for (i, (place, target)) in rels.iter().enumerate() {
        if *target != 0 {
            data[i * 8..i * 8 + 8].copy_from_slice(&target.to_le_bytes());
        }
        put64(&mut data, 32 + i * 16, *place);
        put64(&mut data, 40 + i * 16, 8);
    }
    let mut dyn_bytes = Vec::new();
    for (tag, val) in entries {
        dyn_bytes.extend_from_slice(&tag.to_le_bytes());
        dyn_bytes.extend_from_slice(&val.to_le_bytes());
    }
    make_elf_extra(
        &[exit()],
        &[(1, 6, DATA_VADDR, data), (2, dyn_flags, 0, dyn_bytes)],
    )
}

#[test]
fn c02_dynamic_tightening() {
    let rel = DATA_VADDR + 32;
    // Entry after DT_NULL.
    let elf = dynamic_elf(
        &[(17, rel), (18, 16), (19, 16), (0, 0), (17, rel)],
        &[(DATA_VADDR, DATA_VADDR + 16)],
        4,
    );
    assert!(matches!(
        validate_elf(&elf),
        Err(SbpfError::MalformedDynamic(_))
    ));
    // Duplicate relocation place.
    let elf = dynamic_elf(
        &[(17, rel), (18, 32), (19, 16), (0, 0)],
        &[(DATA_VADDR, DATA_VADDR + 16), (DATA_VADDR, DATA_VADDR + 16)],
        4,
    );
    assert!(matches!(
        validate_elf(&elf),
        Err(SbpfError::MalformedDynamic(_))
    ));
    // Executable PT_DYNAMIC.
    let elf = dynamic_elf(
        &[(17, rel), (18, 16), (19, 16), (0, 0)],
        &[(DATA_VADDR, DATA_VADDR + 16)],
        5,
    );
    assert!(validate_elf(&elf).is_err());
    // Relocation target in executable text segment: valid since
    // (rodata function-pointer tables).
    let elf = dynamic_elf(
        &[(17, rel), (18, 16), (19, 16), (0, 0)],
        &[(DATA_VADDR, TEXT_VADDR)],
        4,
    );
    assert!(validate_elf(&elf).is_ok());
}

// Reserved fields.
#[test]
fn c03_decoder_reserved_fields() {
    // lddw second slot dst nonzero.
    let mut bytes = Vec::new();
    bytes.extend(ins(0x18, 1, 0, 0, 0));
    bytes.extend(ins(0, 2, 0, 0, 0));
    assert!(decode_instruction(&bytes).is_err());
    // ja with imm.
    assert!(decode_instruction(&ins(0x05, 0, 0, 1, 7)).is_err());
    // exit with dst.
    assert!(decode_instruction(&ins(0x95, 1, 0, 0, 0)).is_err());
    // register ALU with imm (add64 reg = 0x0f).
    assert!(decode_instruction(&ins(0x0f, 1, 2, 0, 3)).is_err());
    // imm ALU with src (add64 imm = 0x07).
    assert!(decode_instruction(&ins(0x07, 1, 2, 0, 3)).is_err());
    // neg with imm (0x87).
    assert!(decode_instruction(&ins(0x87, 1, 0, 0, 3)).is_err());
    // valid forms still decode.
    assert!(decode_instruction(&ins(0x07, 1, 0, 0, 3)).is_ok());
    assert!(decode_instruction(&exit()).is_ok());
}

// StoreImm sign extension: store -1 as u64 to heap via r10? Use
// input? Simplest: lddw r1=HEAP, stx? StoreImm opcode 0x7a (st dw imm)
// offset 0 imm -1, then ldx dw r0,[r1+0], exit.
#[test]
fn c04_store_imm_sign_extends() {
    let lddw = [
        ins(0x18, 1, 0, 0, HEAP_BASE as u32 as i32),
        ins(0, 0, 0, 0, (HEAP_BASE >> 32) as u32 as i32),
    ];
    let text = [
        lddw[0],
        lddw[1],
        ins(0x7a, 1, 0, 0, -1),
        ins(0x79, 0, 1, 0, 0),
        exit(),
    ];
    let out = Program::from_elf(&make_elf(&text))
        .unwrap()
        .run(&[], &Config::default())
        .unwrap();
    assert_eq!(out.return_value, u64::MAX);
}

// Handler clobber + log leak + re-entry.
struct Clobber;
impl SyscallHandler for Clobber {
    fn syscall(
        &mut self,
        _hash: u32,
        regs: &mut [u64; 11],
        _memory: &mut Memory,
    ) -> Result<u64, SbpfError> {
        for r in regs.iter_mut().skip(6) {
            *r = 0xdead;
        }
        Ok(7)
    }
}

#[test]
fn c06_callee_saved_restored() {
    // r6=42; call syscall 0x11111111; r0=r6; exit.
    let text = [
        ins(0xb7, 6, 0, 0, 42),
        ins(0x85, 0, 0, 0, 0x1111_1111u32 as i32),
        ins(0xbf, 0, 6, 0, 0), // mov64 reg r0=r6
        exit(),
    ];
    let program = Program::from_elf(&make_elf(&text)).unwrap();
    let out = program
        .run_with_syscalls(&[], &Config::default(), &mut Clobber)
        .unwrap();
    assert_eq!(out.return_value, 42);
}

#[test]
fn c05_failed_run_logs_do_not_leak() {
    // sol_log_ "hi" then abort (syscall hashes via BuiltinSyscalls).
    // Build input-free program using heap string? Use rodata segment.
    let mut data = vec![0u8; 16];
    data[0..2].copy_from_slice(b"hi");
    let lddw1 = [
        ins(0x18, 1, 0, 0, DATA_VADDR as u32 as i32),
        ins(0, 0, 0, 0, (DATA_VADDR >> 32) as u32 as i32),
    ];
    let log_call = ins(0x85, 0, 0, 0, shc_core::sbpf::SYSCALL_SOL_LOG as i32);
    let abort = ins(0x85, 0, 0, 0, shc_core::sbpf::SYSCALL_ABORT as i32);
    let text = [
        lddw1[0],
        lddw1[1],
        ins(0xb7, 2, 0, 0, 2),
        log_call,
        abort,
        exit(),
    ];
    let elf = make_elf_extra(&text, &[(1, 4, DATA_VADDR, data)]);
    let program = Program::from_elf(&elf).unwrap();
    let mut handler = BuiltinSyscalls::new();
    let report = program.run_with_syscalls_report(&[], &Config::default(), &mut handler);
    assert!(report.result.is_err());
    assert_eq!(report.logs.len(), 1);
    // Next run: exit-only program, no leaked log.
    let program2 = Program::from_elf(&make_elf(&[exit()])).unwrap();
    let report2 = program2.run_with_syscalls_report(&[], &Config::default(), &mut handler);
    assert!(report2.result.is_ok());
    assert!(report2.logs.is_empty());
}

// System executor rejected; strict engine requires program acct.
#[test]
fn c08_register_system_executor_rejected() {
    let mut engine = CpiEngine::new(AccountMap::new(), 4).unwrap();
    fn noop(
        _ctx: &mut shc_core::sbpf::CpiCallContext<'_>,
        _ix: &CpiInstruction,
    ) -> Result<(), SbpfError> {
        Ok(())
    }
    assert!(engine.register_executor(SYSTEM_PROGRAM_ID, noop).is_err());
    let mut strict = CpiEngine::new_strict(AccountMap::new(), 4).unwrap();
    strict.register_executor([10; 32], noop).unwrap();
    let caller = CpiFrame::new(ROOT, vec![CpiAccountMeta::writable(BOB)]).unwrap();
    let ix = CpiInstruction::new([10; 32], vec![CpiAccountMeta::writable(BOB)], vec![]).unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert!(strict.invoke(&caller, &ix, &mut budget).is_err());
}

// Coverage cap flag type exists and small input not truncated.
#[test]
fn c10_coverage_accounting() {
    let acc = account_native_coverage(std::iter::empty());
    assert_eq!(acc.total_instructions, 0);
    assert!(!acc.truncated);
}

// Explicit self-index overlap + zero-length message.
fn ed25519_data(sig_index: u16, msg_offset: u16, msg_size: u16) -> Vec<u8> {
    let mut data = vec![0u8; 2 + 14 + 64 + 32];
    data[0] = 1;
    let rec = 2;
    data[rec..rec + 2].copy_from_slice(&16u16.to_le_bytes()); // sig offset (header)
    data[rec + 2..rec + 4].copy_from_slice(&sig_index.to_le_bytes());
    data[rec + 4..rec + 6].copy_from_slice(&80u16.to_le_bytes()); // pubkey offset
    data[rec + 6..rec + 8].copy_from_slice(&u16::MAX.to_le_bytes());
    data[rec + 8..rec + 10].copy_from_slice(&msg_offset.to_le_bytes());
    data[rec + 10..rec + 12].copy_from_slice(&msg_size.to_le_bytes());
    data[rec + 12..rec + 14].copy_from_slice(&u16::MAX.to_le_bytes());
    data
}

#[test]
fn c11_header_overlap_explicit_self() {
    // Signature at offset 16 overlaps records (end=16? records_end=16,
    // offset 16 not < 16) -> use offset 8 inside record.
    let mut data = ed25519_data(0, 0, 0);
    data[2..4].copy_from_slice(&8u16.to_le_bytes());
    assert!(validate_ed25519_shape_strict(&data, &[&data], 0).is_err());
    // Zero-length message at offset 0 is fine; sig at 16.
    let data = ed25519_data(u16::MAX, 0, 0);
    assert!(validate_ed25519_shape_strict(&data, &[&data], 0).is_ok());
    // secp256k1 explicit self overlap.
    let mut k1 = vec![0u8; 1 + 11 + 65 + 20];
    k1[0] = 1;
    k1[1..3].copy_from_slice(&4u16.to_le_bytes()); // sig offset in header
    k1[3] = 0; // explicit self
    k1[4..6].copy_from_slice(&77u16.to_le_bytes());
    k1[6] = u8::MAX;
    k1[7..9].copy_from_slice(&0u16.to_le_bytes());
    k1[9..11].copy_from_slice(&0u16.to_le_bytes());
    k1[11] = u8::MAX;
    assert!(validate_secp256k1_strict(&k1, &[&k1], 0).is_err());
    // secp256r1 explicit self overlap (same record layout as ed25519).
    let mut r1 = ed25519_data(0, 0, 0);
    r1[2..4].copy_from_slice(&8u16.to_le_bytes());
    assert!(validate_secp256r1_strict(&r1, &[&r1], 0).is_err());
}

// Vote strict.
#[test]
fn c12_vote_strict_bounds() {
    // UpdateVoteState (8): lockouts count 0.
    let mut data = Vec::new();
    data.extend(8u32.to_le_bytes());
    data.extend(0u64.to_le_bytes());
    data.push(0); // root none
    data.extend([7u8; 32]);
    data.push(0); // timestamp none
    assert!(decode_vote_strict(&data).is_err());
    // Vote (2?) check discriminant via too many slots: use UpdateVoteState
    // with confirmation_count 0.
    let mut data = Vec::new();
    data.extend(8u32.to_le_bytes());
    data.extend(1u64.to_le_bytes());
    data.extend(100u64.to_le_bytes());
    data.extend(0u32.to_le_bytes());
    data.push(0);
    data.extend([7u8; 32]);
    data.push(0);
    assert!(decode_vote_strict(&data).is_err());
    // Zero hash.
    let mut data = Vec::new();
    data.extend(8u32.to_le_bytes());
    data.extend(1u64.to_le_bytes());
    data.extend(100u64.to_le_bytes());
    data.extend(1u32.to_le_bytes());
    data.push(0);
    data.extend([0u8; 32]);
    data.push(0);
    assert!(decode_vote_strict(&data).is_err());
}

// Loader bounds. Discriminants: Write=1, DeployWithMaxDataLen=2,
// ExtendProgram=6 (check via errors only).
#[test]
fn c13_loader_bounds() {
    // ExtendProgram huge.
    let mut data = Vec::new();
    data.extend(6u32.to_le_bytes());
    data.extend(u32::MAX.to_le_bytes());
    assert!(validate_bpf_loader_strict(&data).is_err());
    // DeployWithMaxDataLen below 45.
    let mut data = Vec::new();
    data.extend(2u32.to_le_bytes());
    data.extend(44u64.to_le_bytes());
    assert!(validate_bpf_loader_strict(&data).is_err());
}

// Additional programs + cross-reference.
#[test]
fn c14_validate_any_native() {
    assert!(matches!(
        validate_native_strict(&SECP256R1_PROGRAM_ID, &[0, 0]),
        Err(NativeParseError::AdditionalNativeProgram { .. })
    ));
    let mut r1 = ed25519_data(u16::MAX, 0, 0);
    r1.resize(128, 0);
    r1[47] = 1;
    r1[79] = 1;
    r1[80] = 2;
    let v = validate_any_native_strict(&SECP256R1_PROGRAM_ID, &r1)
        .unwrap()
        .unwrap();
    assert_eq!(v.label, "secp256r1-precompile");
    assert!(
        validate_any_native_strict(&[0xEE; 32], &[1])
            .unwrap()
            .is_none()
    );
    // Ed25519 cross-reference index 3 needs context.
    let data = ed25519_data(3, 0, 0);
    assert!(matches!(
        validate_native_strict(&ED25519_PROGRAM_ID, &data),
        Err(NativeParseError::NeedsTransactionContext { .. })
    ));
    let _ = SECP256K1_PROGRAM_ID;
}

// Memo.
#[test]
fn c15_memo_shape_and_cu() {
    assert!(memo_covered_shape(b"hi\x07", 0).is_err());
    assert!(memo_covered_shape(b"hi\n", 0).is_ok());
    assert!(memo_covered_shape_accounts(b"hi", &[([1; 32], false), ([1; 32], false)]).is_err());
    assert!(memo_covered_shape_accounts(b"hi", &[([1; 32], true)]).is_err());
    assert_eq!(memo_minimum_compute_unit_limit_checked(usize::MAX, 0), None);
    assert!(memo_minimum_compute_unit_limit_checked(1, 1).is_some());
}

// Rent.
#[test]
fn c16_c17_rent_bounds() {
    let mut rent = RentSysvar::default();
    rent.burn_percent = 101;
    assert!(rent.try_minimum_balance(0).is_err());
    assert!(rent.assess(1_000_000, 0).is_err());
    let tiny = RentSysvar {
        lamports_per_byte: 6960,
        exemption_threshold: 0.5f64.to_le_bytes(),
        burn_percent: 50,
    };
    assert!(tiny.try_minimum_balance(0).is_err());
    let neg_zero = RentSysvar {
        lamports_per_byte: 6960,
        exemption_threshold: (-0.0f64).to_le_bytes(),
        burn_percent: 50,
    };
    assert!(neg_zero.validate().is_err());
    // Exact 2^64 scaled overflow: base * threshold == 2^64.
    // data_len 0 -> effective 128; choose rate so base = 2^62, t=4.
    let big = RentSysvar {
        lamports_per_byte: 1u64 << 55,
        exemption_threshold: 4.0f64.to_le_bytes(),
        burn_percent: 50,
    };
    assert_eq!(big.try_minimum_balance(0), Err(RentError::Overflow));
    // Legacy due invalid elapsed even when exempt.
    let legacy = RentSysvar::legacy();
    assert!(legacy.legacy_due(u64::MAX, 0, -1.0).is_err());
    assert!(legacy_years_elapsed(100, f64::MIN_POSITIVE).is_err());
    assert!(legacy_years_elapsed(100, -0.0).is_err());
}

// Memory region helper kept for future write-back tests.
#[allow(dead_code)]
fn heap(bytes: Vec<u8>) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: HEAP_BASE,
        data: bytes,
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}
