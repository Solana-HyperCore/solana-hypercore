//! Track 02/20 sBPF syscalls: `sol_get_sysvar` now serves the two
//! remaining SIMD-0127 sysvars that have no dedicated syscall --
//! SlotHashes and StakeHistory -- from typed, validated,
//! host-supplied entries. Nothing is invented: unsupplied sysvars
//! keep graceful code 2, unknown ids keep code 2, and the
//! hash/curve/alt-bn128/big-mod-exp syscalls plus the deprecated
//! `sol_get_fees_sysvar` stay `UnknownSyscall` (no established
//! primitive is a dependency here and none is hand-rolled).
//! Model metering only; no canonical CU parity is claimed.

use shc_core::sbpf::{
    BuiltinSyscalls, Config, CpiEngine, CpiFrame, CpiSyscalls, INPUT_BASE, MAX_SLOT_HASH_ENTRIES,
    MAX_STAKE_HISTORY_ENTRIES, Memory, MemoryRegion, Permissions, Program, SLOT_HASH_ENTRY_SIZE,
    SLOT_HASHES_SYSVAR_ID, SLOT_HASHES_SYSVAR_SIZE, STAKE_HISTORY_ENTRY_SIZE,
    STAKE_HISTORY_SYSVAR_ID, STAKE_HISTORY_SYSVAR_SIZE, SYSCALL_COST_GET_SYSVAR_BASE,
    SYSCALL_SOL_GET_SYSVAR, SbpfError, SharedComputeBudget, SlotHashEntry, StakeHistoryEntry,
    SyscallHandler, encode_raw,
};
use shc_core::system_program::AccountMap;

const DATA: u64 = 0x1_8000_0000;
const TEXT_VADDR: u64 = 0x1_0000_0000;

fn scratch(len: usize) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: DATA,
        data: vec![0xeeu8; len],
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

fn place_id(memory: &mut Memory, addr: u64, id: &[u8; 32]) {
    for (i, chunk) in id.as_chunks::<8>().0.iter().enumerate() {
        memory
            .write(addr + (i * 8) as u64, 8, u64::from_le_bytes(*chunk))
            .unwrap();
    }
}

fn regs(args: [u64; 5]) -> [u64; 11] {
    let mut r = [0u64; 11];
    r[1..6].copy_from_slice(&args);
    r
}

/// sol_get_sysvar with the id at DATA and dst at DATA+64.
fn get_sysvar(
    handler: &mut BuiltinSyscalls,
    memory: &mut Memory,
    id: &[u8; 32],
    offset: u64,
    len: u64,
) -> Result<u64, SbpfError> {
    place_id(memory, DATA, id);
    handler.syscall(
        SYSCALL_SOL_GET_SYSVAR,
        &mut regs([DATA, DATA + 64, offset, len, 0]),
        memory,
    )
}

fn slot_hashes() -> Vec<SlotHashEntry> {
    vec![
        SlotHashEntry {
            slot: 300,
            hash: [0xaa; 32],
        },
        SlotHashEntry {
            slot: 299,
            hash: [0xbb; 32],
        },
    ]
}

fn stake_history() -> Vec<StakeHistoryEntry> {
    vec![
        StakeHistoryEntry {
            epoch: 42,
            effective: 1_000,
            activating: 20,
            deactivating: 3,
        },
        StakeHistoryEntry {
            epoch: 41,
            effective: 900,
            activating: 0,
            deactivating: 0,
        },
    ]
}

#[test]
fn sysvar_ids_and_sizes_are_canonical() {
    // Base58 SysvarS1otHashes111111111111111111111111111 /
    // SysvarStakeHistory1111111111111111111111111, decoded.
    assert_eq!(SLOT_HASHES_SYSVAR_ID[0..4], [6, 167, 213, 23]);
    assert_eq!(STAKE_HISTORY_SYSVAR_ID[0..4], [6, 167, 213, 23]);
    assert_ne!(SLOT_HASHES_SYSVAR_ID, STAKE_HISTORY_SYSVAR_ID);
    assert_eq!(MAX_SLOT_HASH_ENTRIES, 512);
    assert_eq!(MAX_STAKE_HISTORY_ENTRIES, 512);
    assert_eq!(SLOT_HASH_ENTRY_SIZE, 40);
    assert_eq!(STAKE_HISTORY_ENTRY_SIZE, 32);
    assert_eq!(SLOT_HASHES_SYSVAR_SIZE, 8 + 512 * 40);
    assert_eq!(STAKE_HISTORY_SYSVAR_SIZE, 8 + 512 * 32);
}

#[test]
fn slot_hashes_exact_layout_slices_and_padding() {
    let mut handler = BuiltinSyscalls::new();
    handler.set_slot_hashes(slot_hashes()).unwrap();
    assert_eq!(handler.slot_hashes().unwrap().len(), 2);
    let mut memory = scratch(512);

    // Count + first entry, exactly as canonical serialization.
    assert_eq!(
        get_sysvar(&mut handler, &mut memory, &SLOT_HASHES_SYSVAR_ID, 0, 48).unwrap(),
        0
    );
    let out = memory.read_bytes(DATA + 64, 48).unwrap();
    assert_eq!(&out[0..8], &2u64.to_le_bytes());
    assert_eq!(&out[8..16], &300u64.to_le_bytes());
    assert_eq!(&out[16..48], &[0xaa; 32]);

    // Second entry by offset (the guest helper pattern).
    assert_eq!(
        get_sysvar(&mut handler, &mut memory, &SLOT_HASHES_SYSVAR_ID, 48, 40).unwrap(),
        0
    );
    let out = memory.read_bytes(DATA + 64, 40).unwrap();
    assert_eq!(&out[0..8], &299u64.to_le_bytes());
    assert_eq!(&out[8..40], &[0xbb; 32]);

    // Zero padding past the entries, up to the fixed size.
    let pad_at = (8 + 2 * SLOT_HASH_ENTRY_SIZE) as u64;
    assert_eq!(
        get_sysvar(
            &mut handler,
            &mut memory,
            &SLOT_HASHES_SYSVAR_ID,
            pad_at,
            16
        )
        .unwrap(),
        0
    );
    assert_eq!(memory.read_bytes(DATA + 64, 16).unwrap(), vec![0u8; 16]);

    // Last byte of the fixed-size sysvar is readable; one past
    // the end is graceful code 1 and writes nothing.
    let size = SLOT_HASHES_SYSVAR_SIZE as u64;
    assert_eq!(
        get_sysvar(
            &mut handler,
            &mut memory,
            &SLOT_HASHES_SYSVAR_ID,
            size - 1,
            1
        )
        .unwrap(),
        0
    );
    let before = memory.read_bytes(DATA + 64, 32).unwrap();
    assert_eq!(
        get_sysvar(&mut handler, &mut memory, &SLOT_HASHES_SYSVAR_ID, size, 1).unwrap(),
        1
    );
    assert_eq!(
        get_sysvar(
            &mut handler,
            &mut memory,
            &SLOT_HASHES_SYSVAR_ID,
            size - 1,
            2
        )
        .unwrap(),
        1
    );
    assert_eq!(memory.read_bytes(DATA + 64, 32).unwrap(), before);

    // Zero-length read at exactly the end succeeds.
    assert_eq!(
        get_sysvar(&mut handler, &mut memory, &SLOT_HASHES_SYSVAR_ID, size, 0).unwrap(),
        0
    );
}

#[test]
fn stake_history_exact_layout_and_field_order() {
    let mut handler = BuiltinSyscalls::new();
    handler.set_stake_history(stake_history()).unwrap();
    assert_eq!(handler.stake_history().unwrap()[0].epoch, 42);
    let mut memory = scratch(512);

    assert_eq!(
        get_sysvar(&mut handler, &mut memory, &STAKE_HISTORY_SYSVAR_ID, 0, 40).unwrap(),
        0
    );
    let out = memory.read_bytes(DATA + 64, 40).unwrap();
    assert_eq!(&out[0..8], &2u64.to_le_bytes());
    // epoch, effective, activating, deactivating.
    assert_eq!(&out[8..16], &42u64.to_le_bytes());
    assert_eq!(&out[16..24], &1_000u64.to_le_bytes());
    assert_eq!(&out[24..32], &20u64.to_le_bytes());
    assert_eq!(&out[32..40], &3u64.to_le_bytes());

    // Padding to the fixed size, then code 1 past it.
    let size = STAKE_HISTORY_SYSVAR_SIZE as u64;
    assert_eq!(
        get_sysvar(
            &mut handler,
            &mut memory,
            &STAKE_HISTORY_SYSVAR_ID,
            size - 8,
            8
        )
        .unwrap(),
        0
    );
    assert_eq!(memory.read_bytes(DATA + 64, 8).unwrap(), vec![0u8; 8]);
    assert_eq!(
        get_sysvar(&mut handler, &mut memory, &STAKE_HISTORY_SYSVAR_ID, size, 8).unwrap(),
        1
    );
}

#[test]
fn absent_unknown_and_empty_are_distinct() {
    let mut handler = BuiltinSyscalls::new();
    let mut memory = scratch(512);
    let before = memory.read_bytes(DATA + 64, 32).unwrap();

    // Not supplied: code 2, nothing written. Never fabricated.
    for id in [SLOT_HASHES_SYSVAR_ID, STAKE_HISTORY_SYSVAR_ID] {
        assert_eq!(get_sysvar(&mut handler, &mut memory, &id, 0, 8).unwrap(), 2);
    }
    // Unknown id: code 2 even after supplying both sysvars.
    handler.set_slot_hashes(slot_hashes()).unwrap();
    handler.set_stake_history(stake_history()).unwrap();
    assert_eq!(
        get_sysvar(&mut handler, &mut memory, &[9u8; 32], 0, 8).unwrap(),
        2
    );
    assert_eq!(memory.read_bytes(DATA + 64, 32).unwrap(), before);

    // Host-asserted empty history: present, count 0.
    handler.set_slot_hashes(Vec::new()).unwrap();
    assert_eq!(
        get_sysvar(&mut handler, &mut memory, &SLOT_HASHES_SYSVAR_ID, 0, 8).unwrap(),
        0
    );
    assert_eq!(memory.read_bytes(DATA + 64, 8).unwrap(), vec![0u8; 8]);
}

#[test]
fn host_validation_caps_order_and_preserves_previous() {
    let mut handler = BuiltinSyscalls::new();
    handler.set_slot_hashes(slot_hashes()).unwrap();
    handler.set_stake_history(stake_history()).unwrap();

    // Over the canonical 512-entry cap.
    let too_many: Vec<SlotHashEntry> = (0..=MAX_SLOT_HASH_ENTRIES as u64)
        .rev()
        .map(|slot| SlotHashEntry {
            slot,
            hash: [0; 32],
        })
        .collect();
    assert_eq!(too_many.len(), 513);
    assert!(matches!(
        handler.set_slot_hashes(too_many),
        Err(SbpfError::SyscallArgumentTooLarge { max: 512, .. })
    ));
    let too_many: Vec<StakeHistoryEntry> = (0..=MAX_STAKE_HISTORY_ENTRIES as u64)
        .rev()
        .map(|epoch| StakeHistoryEntry {
            epoch,
            ..StakeHistoryEntry::default()
        })
        .collect();
    assert!(matches!(
        handler.set_stake_history(too_many),
        Err(SbpfError::SyscallArgumentTooLarge { max: 512, .. })
    ));

    // Duplicate and ascending keys are rejected: canonical order
    // is strictly descending, and guest binary search relies on it.
    let dup = vec![
        SlotHashEntry {
            slot: 7,
            hash: [1; 32],
        },
        SlotHashEntry {
            slot: 7,
            hash: [2; 32],
        },
    ];
    assert!(matches!(
        handler.set_slot_hashes(dup),
        Err(SbpfError::BadConfig(_))
    ));
    let ascending = vec![
        StakeHistoryEntry {
            epoch: 1,
            ..StakeHistoryEntry::default()
        },
        StakeHistoryEntry {
            epoch: 2,
            ..StakeHistoryEntry::default()
        },
    ];
    assert!(matches!(
        handler.set_stake_history(ascending),
        Err(SbpfError::BadConfig(_))
    ));

    // Every rejection left the previously supplied state intact.
    assert_eq!(handler.slot_hashes().unwrap(), slot_hashes().as_slice());
    assert_eq!(handler.stake_history().unwrap(), stake_history().as_slice());

    // Exactly at the cap is accepted.
    let at_cap: Vec<SlotHashEntry> = (0..MAX_SLOT_HASH_ENTRIES as u64)
        .rev()
        .map(|slot| SlotHashEntry {
            slot,
            hash: [3; 32],
        })
        .collect();
    handler.set_slot_hashes(at_cap).unwrap();
    assert_eq!(handler.slot_hashes().unwrap().len(), 512);
}

#[test]
fn adversarial_pointers_overflow_and_caps_write_nothing() {
    let mut handler = BuiltinSyscalls::new();
    handler.set_slot_hashes(slot_hashes()).unwrap();
    let mut memory = scratch(512);
    place_id(&mut memory, DATA, &SLOT_HASHES_SYSVAR_ID);
    let before = memory.read_bytes(DATA, 512).unwrap();

    let call = |handler: &mut BuiltinSyscalls, memory: &mut Memory, args: [u64; 5]| {
        handler.syscall(SYSCALL_SOL_GET_SYSVAR, &mut regs(args), memory)
    };

    // Bad sysvar-id pointer (outside every region).
    assert!(matches!(
        call(
            &mut handler,
            &mut memory,
            [DATA + 10_000, DATA + 64, 0, 8, 0]
        ),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    // Id pointer spanning the region end.
    assert!(matches!(
        call(
            &mut handler,
            &mut memory,
            [DATA + 512 - 16, DATA + 64, 0, 8, 0]
        ),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    // Bad dst, and dst spanning the region end.
    assert!(matches!(
        call(&mut handler, &mut memory, [DATA, DATA + 10_000, 0, 8, 0]),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    assert!(matches!(
        call(&mut handler, &mut memory, [DATA, DATA + 512 - 4, 0, 8, 0]),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    // offset + len overflow is an abort-style error, not code 1.
    assert_eq!(
        call(
            &mut handler,
            &mut memory,
            [DATA, DATA + 64, u64::MAX - 3, 8, 0]
        ),
        Err(SbpfError::AddressOverflow)
    );
    // Length over the model cap, at quote and at dispatch.
    let over_cap = (1024 * 1024 + 1) as u64;
    assert!(matches!(
        handler.syscall_compute_cost(
            SYSCALL_SOL_GET_SYSVAR,
            &regs([DATA, DATA + 64, 0, over_cap, 0]),
            &memory
        ),
        Err(SbpfError::SyscallArgumentTooLarge { .. })
    ));
    assert!(matches!(
        call(&mut handler, &mut memory, [DATA, DATA + 64, 0, over_cap, 0]),
        Err(SbpfError::SyscallArgumentTooLarge { .. })
    ));
    assert_eq!(memory.read_bytes(DATA, 512).unwrap(), before);

    // Read-only dst is a permission error, nothing written.
    let mut ro = Memory::new(vec![MemoryRegion {
        base: DATA,
        data: {
            let mut d = vec![0xeeu8; 512];
            d[0..32].copy_from_slice(&SLOT_HASHES_SYSVAR_ID);
            d
        },
        permissions: Permissions::READ_ONLY,
    }])
    .unwrap();
    assert!(matches!(
        call(&mut handler, &mut ro, [DATA, DATA + 64, 0, 8, 0]),
        Err(SbpfError::MemoryPermissionDenied { write: true, .. })
    ));

    // dst aliasing the id buffer is deterministic: the id is
    // snapshotted before the write, so the copy still succeeds.
    assert_eq!(
        call(&mut handler, &mut memory, [DATA, DATA, 0, 8, 0]).unwrap(),
        0
    );
    assert_eq!(memory.read_bytes(DATA, 8).unwrap(), 2u64.to_le_bytes());
}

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
fn guest_run_metering_and_compute_limit_atomicity() {
    // r1 = INPUT (id), r2 = INPUT+64 (dst), r3 = 0, r4 = 48,
    // call sol_get_sysvar, exit. Slots: 2+2+1+1+1+1 = 8, plus
    // the quoted 100 + 48 model cost.
    let mut text = Vec::new();
    text.extend(lddw(1, INPUT_BASE));
    text.extend(lddw(2, INPUT_BASE + 64));
    text.push(encode_raw(0xb7, 3, 0, 0, 0)); // mov64 r3, 0
    text.push(encode_raw(0xb7, 4, 0, 0, 48)); // mov64 r4, 48
    text.push(encode_raw(0x85, 0, 0, 0, SYSCALL_SOL_GET_SYSVAR as i32));
    text.push(encode_raw(0x95, 0, 0, 0, 0)); // exit
    let program = Program::from_elf(&make_elf(&text)).unwrap();

    let mut input = vec![0u8; 128];
    input[0..32].copy_from_slice(&SLOT_HASHES_SYSVAR_ID);
    let total = 8 + SYSCALL_COST_GET_SYSVAR_BASE + 48;

    let mut handler = BuiltinSyscalls::new();
    handler.set_slot_hashes(slot_hashes()).unwrap();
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
    let dst = out.memory.read_bytes(INPUT_BASE + 64, 48).unwrap();
    assert_eq!(&dst[0..8], &2u64.to_le_bytes());
    assert_eq!(&dst[8..16], &300u64.to_le_bytes());
    assert_eq!(&dst[16..48], &[0xaa; 32]);

    // One unit short: the syscall is quoted before dispatch, so
    // the run fails with ComputeLimitExceeded instead of copying.
    let cfg = Config {
        compute_limit: total - 1,
        writable_input: true,
        ..Config::default()
    };
    assert!(matches!(
        program.run_with_syscalls(&input, &cfg, &mut handler),
        Err(SbpfError::ComputeLimitExceeded { .. })
    ));
}

#[test]
fn cpi_handler_delegates_slot_hashes_and_stake_history() {
    let caller = CpiFrame::new([200; 32], Vec::new()).unwrap();
    let engine = CpiEngine::new(AccountMap::new(), 4).unwrap();
    let mut handler = CpiSyscalls::new(caller, engine, SharedComputeBudget::new(1_000_000));
    handler.set_slot_hashes(slot_hashes()).unwrap();
    handler.set_stake_history(stake_history()).unwrap();
    assert!(matches!(
        handler.set_slot_hashes(vec![
            SlotHashEntry {
                slot: 1,
                hash: [0; 32]
            },
            SlotHashEntry {
                slot: 2,
                hash: [0; 32]
            },
        ]),
        Err(SbpfError::BadConfig(_))
    ));

    let mut memory = scratch(512);
    place_id(&mut memory, DATA, &STAKE_HISTORY_SYSVAR_ID);
    let args = [DATA, DATA + 64, 8, 32, 0];
    assert_eq!(
        handler
            .syscall_compute_cost(SYSCALL_SOL_GET_SYSVAR, &regs(args), &memory)
            .unwrap(),
        SYSCALL_COST_GET_SYSVAR_BASE + 32
    );
    assert_eq!(
        handler
            .syscall(SYSCALL_SOL_GET_SYSVAR, &mut regs(args), &mut memory)
            .unwrap(),
        0
    );
    let out = memory.read_bytes(DATA + 64, 32).unwrap();
    assert_eq!(&out[0..8], &42u64.to_le_bytes());
    assert_eq!(&out[8..16], &1_000u64.to_le_bytes());
}

#[test]
fn unimplemented_crypto_and_fees_syscalls_stay_fail_closed() {
    // Murmur3-32 (seed 0) hashes of canonical syscall names with
    // no established implementation available to this crate: the
    // 8-name UNIMPLEMENTED_CANONICAL_SYSCALLS gap (this list
    // was 11 when sol_curve_group_op / sol_curve_multiscalar_mul
    // were also unimplemented -- Edwards curve ops are now
    // implemented and pinned separately below, so they must NOT
    // appear here). sol_curve_decompress is kept as an
    // unknown-hash control: it is not a registered canonical
    // syscall in the SIMD-0178 table this handler enumerates.
    // Every one quotes 0, rejects UnknownSyscall, writes nothing:
    // never a fabricated digest/point/recovery/fee value.
    let unimplemented: [(u32, &str); 9] = [
        (0xd779_3abb, "sol_keccak256"),
        (0x174c_5122, "sol_blake3"),
        (0xc494_7c21, "sol_poseidon"),
        (0x17e4_0350, "sol_secp256k1_recover"),
        (0x080c_98b0, "sol_curve_decompress (unknown-hash control)"),
        (0xf111_a47e, "sol_curve_pairing_map"),
        (0xae0c_318b, "sol_alt_bn128_group_op"),
        (0x334f_d5ed, "sol_alt_bn128_compression"),
        (0x780e_4c15, "sol_big_mod_exp"),
    ];
    let mut handler = BuiltinSyscalls::new();
    handler.set_slot_hashes(slot_hashes()).unwrap();
    let mut memory = scratch(512);
    let before = memory.read_bytes(DATA, 512).unwrap();
    for (hash, _name) in unimplemented {
        assert_eq!(
            handler
                .syscall_compute_cost(hash, &regs([DATA, 0, DATA, 0, 0]), &memory)
                .unwrap(),
            0
        );
        assert_eq!(
            handler.syscall(hash, &mut regs([DATA, 0, DATA, 0, 0]), &mut memory),
            Err(SbpfError::UnknownSyscall { hash })
        );
    }
    // Implemented Edwards curve syscalls are NOT unknown: they
    // quote their canonical costs (group-op add 473, multiscalar
    // base 2273) and an unsupported curve id (here r1 = DATA, not
    // Edwards 0) aborts with UnsupportedSyscallContext per
    // SIMD-0137, writing nothing -- never UnknownSyscall and
    // never a guessed point.
    for (hash, cost, message) in [
        (
            0xdd1c_41a6u32, // sol_curve_group_op
            473u64,
            "sol_curve_group_op: unsupported curve_id",
        ),
        (
            0x60a4_0880, // sol_curve_multiscalar_mul
            2_273,
            "sol_curve_multiscalar_mul: unsupported curve_id",
        ),
    ] {
        assert_eq!(
            handler
                .syscall_compute_cost(hash, &regs([DATA, 0, DATA, 0, 0]), &memory)
                .unwrap(),
            cost
        );
        assert_eq!(
            handler.syscall(hash, &mut regs([DATA, 0, DATA, 0, 0]), &mut memory),
            Err(SbpfError::UnsupportedSyscallContext(message))
        );
    }
    // Deprecated fees sysvar: served only when host-supplied;
    // unsupplied it fails closed, never a fabricated fee.
    assert_eq!(
        handler.syscall(
            0x3b97_b73c, // sol_get_fees_sysvar
            &mut regs([DATA, 0, 0, 0, 0]),
            &mut memory
        ),
        Err(SbpfError::UnsupportedSysvar("sol_get_fees_sysvar"))
    );
    assert_eq!(memory.read_bytes(DATA, 512).unwrap(), before);
}
