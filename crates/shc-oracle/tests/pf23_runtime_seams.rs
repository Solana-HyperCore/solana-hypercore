//! Runtime-seam fixes behind the fresh sample.
//!
//! Simple words: the capture took exact parent pre-state for devnet
//! slot 536787966, and tx0/tx3/tx4/tx8 still guest-failed. The
//! failures were our runtime model, not the capture and not the
//! programs (every reference `err` is null):
//!
//! - tx0 `AddressOverflow`: entry `r2` was 0, but the canonical
//!   VM sets `r2` to the instruction-data pointer; the program's
//!   first instruction loads the data length at `[r2 - 8]`.
//! - tx3 `MemoryOutOfBounds` at `STACK_BASE + 0x8000`: entry
//!   `r10` sat at the top of a 32 KiB stack region with a 1 KiB
//!   frame stride, so a compiled program's `[r10]` store (and
//!   its 4096-byte frames) faulted / overlapped caller locals.
//!   Canonical: 4096-byte frames, entry `r10 = STACK_BASE +
//! 4096`, frames grow up the contiguous stack region.
//! - tx4 `MemoryMisaligned` at instruction-data offset 9:
//!   guest loads/stores may be unaligned in the canonical VM;
//!   packed instruction-data fields rely on it.
//! - tx0/tx3 then needed the clock sysvar: replay now supplies
//!   sysvars sourced from the replay state accounts (the exact
//!   parent-slot clock/rent accounts were in the snapshot),
//!   never invented values.
//! - tx0's Pinocchio entrypoint stores its borrow marker and
//!   original data length in the serialized reserved bytes;
//!   canonical write-back ignores those bytes, so they no
//!   longer block commit in the replay pipeline.
//!
//! After the fix (pinned by the fresh-sample test): flipped
//! 0 -> 4 (tx0, tx3,
//! tx4, tx8 all commit), compared 0 -> 1 (tx0 status+fee match
//! reference meta), matched 1, diverged 0. This file pins the
//! individual seams with synthetic programs so a regression
//! names the exact seam instead of only moving the counts.

use std::collections::BTreeMap;

use shc_core::hash::sha256;
use shc_core::rent_sysvar::{CLOCK_SYSVAR_ID, SYSVAR_OWNER_ID};
use shc_core::sbpf::{
    CANONICAL_STACK_FRAME_SIZE, Config, INPUT_BASE, Program, STACK_BASE,
    SYSCALL_SOL_GET_CLOCK_SYSVAR, encode_raw,
};
use shc_core::system_program::{Account, AccountMap};
use shc_oracle::devnet_accounts::LoaderKind;
use shc_oracle::sbpf_devnet::{HarnessAccount, serialize_input};
use shc_oracle::sbpf_pipeline::{
    ProgramElf, ProgramElfCache, ReplayAccountMeta, ReplayInstruction, ReplayTx, ReplayTxOutcome,
    SlotBinding, execute_replay_tx,
};

const TEXT_VADDR: u64 = 0x1_0000_0000;
const MOV64_IMM: u8 = 0xb7;
const MOV64_REG: u8 = 0xbf;
const ADD64_IMM: u8 = 0x07;
const ADD64_REG: u8 = 0x0f;
const CALL: u8 = 0x85;
const EXIT: u8 = 0x95;
const LDXDW: u8 = 0x79;
const STXDW: u8 = 0x7b;
const STB: u8 = 0x72; // store imm byte: mode MEM | size B | class ST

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

/// Minimal valid sBPF v3 ELF: one PT_LOAD text segment (PF_R|PF_X),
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

fn run(text: &[[u8; 8]], input: &[u8]) -> u64 {
    Program::from_elf(&make_elf(text))
        .unwrap()
        .run(input, &Config::default())
        .unwrap()
        .return_value
}

#[test]
fn entry_r10_is_top_of_first_canonical_frame() {
    // r0 = r10; exit. Canonical entry frame pointer.
    let out = run(&[ins(MOV64_REG, 0, 10, 0, 0), ins(EXIT, 0, 0, 0, 0)], &[]);
    assert_eq!(out, STACK_BASE + CANONICAL_STACK_FRAME_SIZE as u64);
    assert_eq!(CANONICAL_STACK_FRAME_SIZE, 4096);
}

#[test]
fn store_at_r10_is_next_frame_area_not_out_of_bounds() {
    // tx3 seam: *(u64 *)r10 = 42; r0 = *(u64 *)r10; exit.
    let out = run(
        &[
            ins(MOV64_IMM, 1, 0, 0, 42),
            ins(STXDW, 10, 1, 0, 0),
            ins(LDXDW, 0, 10, 0, 0),
            ins(EXIT, 0, 0, 0, 0),
        ],
        &[],
    );
    assert_eq!(out, 42);
}

#[test]
fn callee_frame_does_not_overlap_caller_locals() {
    // Caller stores 111 at [r10-8], calls a callee that stores
    // 222 at its own [r10-8]; caller must still read 111. With
    // the old 1 KiB stride the callee frame overlapped the
    // caller's 4096-byte frame.
    let out = run(
        &[
            ins(MOV64_IMM, 1, 0, 0, 111),
            ins(STXDW, 10, 1, -8, 0),
            ins(CALL, 0, 1, 0, 2), // internal call to pc 5
            ins(LDXDW, 0, 10, -8, 0),
            ins(EXIT, 0, 0, 0, 0),
            // callee:
            ins(MOV64_IMM, 1, 0, 0, 222),
            ins(STXDW, 10, 1, -8, 0),
            ins(EXIT, 0, 0, 0, 0),
        ],
        &[],
    );
    assert_eq!(out, 111);
    // Callee r10 is exactly one canonical frame above caller's.
    let out = run(
        &[
            ins(CALL, 0, 1, 0, 1), // internal call to pc 2
            ins(EXIT, 0, 0, 0, 0),
            ins(MOV64_REG, 0, 10, 0, 0),
            ins(EXIT, 0, 0, 0, 0),
        ],
        &[],
    );
    assert_eq!(out, STACK_BASE + 2 * CANONICAL_STACK_FRAME_SIZE as u64);
}

#[test]
fn unaligned_guest_load_store_succeed() {
    // tx4 seam: wide access at a packed (odd) offset.
    let out = run(
        &[
            ins(MOV64_IMM, 1, 0, 0, 0x0102_0304),
            ins(STXDW, 10, 1, -13, 0),
            ins(LDXDW, 0, 10, -13, 0),
            ins(EXIT, 0, 0, 0, 0),
        ],
        &[],
    );
    assert_eq!(out, 0x0102_0304);
}

#[test]
fn entry_r2_points_at_instruction_data() {
    // tx0 seam: r0 = *(u64 *)(r2 - 8) + *(u64 *)(r2 + 1), the
    // r2-entrypoint shape with a packed u64 at data offset 1.
    let program_id = [9u8; 32];
    let account = HarnessAccount::new([1u8; 32], program_id, 1_000_000, vec![7u8; 16]);
    let mut ix_data = vec![10u8];
    ix_data.extend_from_slice(&123_456u64.to_le_bytes());
    let input = serialize_input(&program_id, &[account], &ix_data).unwrap();
    let out = run(
        &[
            ins(LDXDW, 0, 2, -8, 0),
            ins(LDXDW, 1, 2, 1, 0),
            ins(ADD64_REG, 0, 1, 0, 0),
            ins(EXIT, 0, 0, 0, 0),
        ],
        &input,
    );
    assert_eq!(out, ix_data.len() as u64 + 123_456);

    // Same with a SIMD-0449 account-pointer array appended:
    // r2 must still be recovered.
    let mut with_array = input.clone();
    while !with_array.len().is_multiple_of(8) {
        with_array.push(0);
    }
    with_array.extend_from_slice(&(INPUT_BASE + 8).to_le_bytes());
    let out = run(
        &[ins(LDXDW, 0, 2, -8, 0), ins(EXIT, 0, 0, 0, 0)],
        &with_array,
    );
    assert_eq!(out, ix_data.len() as u64);
}

#[test]
fn entry_r2_zero_for_non_serialized_input() {
    // A synthetic host buffer that is not the canonical layout
    // must not acquire a fabricated r2.
    let out = run(
        &[ins(MOV64_REG, 0, 2, 0, 0), ins(EXIT, 0, 0, 0, 0)],
        &[1, 2, 3, 4, 5],
    );
    assert_eq!(out, 0);
    // Truncated serialized layout: also no r2.
    let program_id = [9u8; 32];
    let input = serialize_input(&program_id, &[], b"hello").unwrap();
    let out = run(
        &[ins(MOV64_REG, 0, 2, 0, 0), ins(EXIT, 0, 0, 0, 0)],
        &input[..input.len() - 1],
    );
    assert_eq!(out, 0);
}

const PROG: [u8; 32] = [9; 32];
const ALICE: [u8; 32] = [1; 32];

fn replay_one(elf: Vec<u8>, state: &mut AccountMap) -> ReplayTxOutcome {
    let mut cache = ProgramElfCache::default();
    cache
        .insert(ProgramElf {
            program_id: PROG,
            loader: LoaderKind::BpfLoaderV2,
            elf_sha256: sha256(&elf),
            elf,
            programdata_address: None,
            deploy_slot: None,
            upgrade_authority: None,
            slot_binding: SlotBinding::SameSlot(500),
            cluster: "devnet".to_string(),
        })
        .unwrap();
    let tx = ReplayTx {
        instructions: vec![ReplayInstruction {
            program_id: PROG,
            accounts: vec![ReplayAccountMeta {
                key: ALICE,
                is_signer: true,
                is_writable: true,
            }],
            data: Vec::new(),
        }],
    };
    execute_replay_tx(state, &mut cache, "devnet", Some(500), &[], &tx).outcome
}

fn alice_state() -> AccountMap {
    let mut state: AccountMap = BTreeMap::new();
    state.insert(
        ALICE,
        Account {
            lamports: 1_000_000,
            owner: PROG,
            data: vec![0u8; 16],
            nonce: 0,
            version: 0,
        },
    );
    state
}

#[test]
fn clock_sysvar_sourced_from_replay_state() {
    // Guest: sol_get_clock_sysvar(r10 - 40); r0 = slot; exit.
    // A nonzero return is a program error carrying the slot, so
    // the exact sourced value is observable.
    let elf = make_elf(&[
        ins(MOV64_REG, 1, 10, 0, 0),
        ins(ADD64_IMM, 1, 0, 0, -40),
        ins(CALL, 0, 0, 0, SYSCALL_SOL_GET_CLOCK_SYSVAR as i32),
        ins(LDXDW, 0, 10, -40, 0),
        ins(EXIT, 0, 0, 0, 0),
    ]);
    // Without a clock account in state: unsupported, fail closed.
    let mut state = alice_state();
    match replay_one(elf.clone(), &mut state) {
        ReplayTxOutcome::ExecutionFailed { detail, .. } => {
            assert!(detail.contains("UnsupportedClockSysvar"), "{detail}");
        }
        other => panic!("expected clock-unsupported failure, got {other:?}"),
    }
    // With the exact clock account in state: sourced slot.
    let mut clock_data = Vec::new();
    for field in [536_787_965u64, 1_798_105_499, 1242, 1243, 1_798_163_951] {
        clock_data.extend_from_slice(&field.to_le_bytes());
    }
    state.insert(
        CLOCK_SYSVAR_ID,
        Account {
            lamports: 1_169_280,
            owner: SYSVAR_OWNER_ID,
            data: clock_data,
            nonce: 0,
            version: 0,
        },
    );
    assert_eq!(
        replay_one(elf, &mut state),
        ReplayTxOutcome::ProgramError {
            instruction_index: 0,
            return_value: 536_787_965,
        }
    );
}

#[test]
fn reserved_scratch_writes_do_not_block_commit() {
    // Guest writes into the first account record's reserved
    // bytes (input + 8 record start, +4 reserved field — where
    // Pinocchio stores the original data length) and exits 0.
    // Canonical write-back ignores reserved bytes, so this
    // commits; the diff still reports the write in the
    // instruction report.
    let elf = make_elf(&[
        // *(u8 *)(r1 + 12) = 0xfe
        ins(STB, 1, 0, 12, 0xfe),
        ins(MOV64_IMM, 0, 0, 0, 0),
        ins(EXIT, 0, 0, 0, 0),
    ]);
    let mut state = alice_state();
    assert_eq!(replay_one(elf, &mut state), ReplayTxOutcome::Committed);
}
