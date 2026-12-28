//! Regression: `i16::MIN` memory offset.
//!
//! `effective_addr` computed `(-offset) as u64` in `i16`, so the
//! most-negative offset (-32768) overflowed: a panic in debug builds
//! (caught at the run boundary and misreported as `HandlerPanicked`)
//! and a wrapped huge subtrahend in release builds (spurious
//! `AddressOverflow`). A guest access whose effective address lands
//! exactly on the stack base via `[r1 - 32768]` is valid and must
//! succeed; a genuinely underflowing base must still be a clean
//! `AddressOverflow`, never a panic.
//!
//! Update to the canonical stack model: entry `r10` is
//! `STACK_BASE + CANONICAL_STACK_FRAME_SIZE` (4096), not the top of
//! a 32 KiB region, so `[r10 - 32768]` is now below the stack base
//! and must fault cleanly with `MemoryOutOfBounds` — pinned below
//! so the old model cannot silently return. The i16::MIN
//! regression itself is rebased onto `r1 = STACK_BASE + 32768`,
//! which exercises the identical effective-address computation at
//! exactly the stack base.

use shc_core::sbpf::{Config, Program, STACK_BASE, SbpfError, encode_raw};

const TEXT_VADDR: u64 = 0x1_0000_0000;
const MOV64_IMM: u8 = 0xb7;
const EXIT: u8 = 0x95;
const LDDW: u8 = 0x18;
const LDXDW: u8 = 0x79;
const STDW: u8 = 0x7a;
/// STX atomic DW (mode 0xc0 | size DW 0x18 | class STX 0x03).
const ATOMIC_DW: u8 = 0xdb;

fn ins(opcode: u8, dst: u8, src: u8, offset: i16, imm: i32) -> [u8; 8] {
    encode_raw(opcode, dst, src, offset, imm)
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

/// Minimal valid sBPF ELF: one PT_LOAD text segment (PF_R|PF_X),
/// entry at its start.
fn make_elf(text: &[[u8; 8]]) -> Vec<u8> {
    let phoff = 64usize;
    let text_off = phoff + 56;
    let text_len = text.len() * 8;
    let mut b = vec![0u8; text_off + text_len];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1; // EV_CURRENT
    put_u16(&mut b, 16, 3); // ET_DYN
    put_u16(&mut b, 18, 247); // EM_BPF
    put_u32(&mut b, 20, 1);
    put_u64(&mut b, 24, TEXT_VADDR); // e_entry
    put_u64(&mut b, 32, phoff as u64);
    put_u32(&mut b, 48, 3); // sBPF v3
    put_u16(&mut b, 52, 64);
    put_u16(&mut b, 54, 56);
    put_u16(&mut b, 56, 1);
    put_u32(&mut b, phoff, 1); // PT_LOAD
    put_u32(&mut b, phoff + 4, 0x4 | 0x1); // PF_R | PF_X
    put_u64(&mut b, phoff + 8, text_off as u64);
    put_u64(&mut b, phoff + 16, TEXT_VADDR);
    put_u64(&mut b, phoff + 32, text_len as u64);
    put_u64(&mut b, phoff + 40, text_len as u64);
    put_u64(&mut b, phoff + 48, 8);
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    b
}

fn run_text(text: &[[u8; 8]]) -> Result<u64, SbpfError> {
    let elf = make_elf(text);
    Ok(Program::from_elf(&elf)?
        .run(&[], &Config::default())?
        .return_value)
}

/// `r1 = STACK_BASE + 32768` via lddw, so `[r1 - 32768]` is
/// exactly the stack base.
fn load_stack_base_plus_32k() -> [[u8; 8]; 2] {
    let addr = STACK_BASE + 32768;
    [
        ins(LDDW, 1, 0, 0, addr as u32 as i32),
        ins(0, 0, 0, 0, (addr >> 32) as u32 as i32),
    ]
}

#[test]
fn store_load_at_i16_min_offset_to_stack_base() {
    // r1 = STACK_BASE + 32768; *(u64 *)(r1 - 32768) = 42;
    // r0 = *(u64 *)(r1 - 32768); exit
    let [a, b] = load_stack_base_plus_32k();
    let out = run_text(&[
        a,
        b,
        ins(STDW, 1, 0, i16::MIN, 42),
        ins(LDXDW, 0, 1, i16::MIN, 0),
        ins(EXIT, 0, 0, 0, 0),
    ])
    .unwrap();
    assert_eq!(out, 42);
}

#[test]
fn i16_min_offset_from_entry_r10_is_below_stack_base() {
    // Canonical stack: entry r10 = STACK_BASE + 4096, so
    // [r10 - 32768] is 28672 bytes below the stack base: a clean
    // MemoryOutOfBounds naming that exact address, never a panic
    // or a wrapped access into some other region.
    let err = run_text(&[ins(LDXDW, 0, 10, i16::MIN, 0), ins(EXIT, 0, 0, 0, 0)]).unwrap_err();
    assert_eq!(
        err,
        SbpfError::MemoryOutOfBounds {
            addr: STACK_BASE + 4096 - 32768,
            len: 8
        }
    );
}

#[test]
fn atomic_fetch_add_at_i16_min_offset_to_stack_base() {
    // r1 = STACK_BASE + 32768; r2 = 7;
    // atomic_fetch_add(*(u64 *)(r1 - 32768), r2) (old 0);
    // r0 = *(u64 *)(r1 - 32768) (7); exit
    let [a, b] = load_stack_base_plus_32k();
    let out = run_text(&[
        a,
        b,
        ins(MOV64_IMM, 2, 0, 0, 7),
        ins(ATOMIC_DW, 1, 2, i16::MIN, 0x01), // fetch-add
        ins(LDXDW, 0, 1, i16::MIN, 0),
        ins(EXIT, 0, 0, 0, 0),
    ])
    .unwrap();
    assert_eq!(out, 7);
}

#[test]
fn i16_min_offset_underflow_is_address_overflow_not_panic() {
    // r1 = 0; r0 = *(u64 *)(r1 - 32768); exit -> clean overflow error.
    let err = run_text(&[
        ins(MOV64_IMM, 1, 0, 0, 0),
        ins(LDXDW, 0, 1, i16::MIN, 0),
        ins(EXIT, 0, 0, 0, 0),
    ])
    .unwrap_err();
    assert_eq!(err, SbpfError::AddressOverflow);
}
