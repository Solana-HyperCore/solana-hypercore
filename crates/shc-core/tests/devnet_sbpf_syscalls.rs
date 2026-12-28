#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Devnet-relevant sBPF syscall expansion: `sol_alloc_free_`
//! (legacy bump heap), generic `sol_get_sysvar`,
//! `sol_get_epoch_rewards_sysvar`,
//! `sol_get_processed_sibling_instruction`, and Edwards-only
//! `sol_curve_validate_point`, plus their model metering.
//!
//! Honest scope: host-supplied sysvar/sibling values only (nothing
//! is invented), other curve ids and unimplemented hashes stay
//! explicit errors, and costs are this subset's model metering,
//! NOT Solana compute-unit parity. No devnet RPC is contacted;
//! "devnet" here means the syscall surface a devnet program uses.

use shc_core::rent_sysvar::{CLOCK_SYSVAR_ID, RENT_SYSVAR_ID, RentSysvar};
use shc_core::sbpf::{
    BuiltinSyscalls, CURVE25519_EDWARDS, ClockSysvar, Config, CpiEngine, CpiFrame, CpiSyscalls,
    EPOCH_REWARDS_SYSVAR_ID, EPOCH_REWARDS_SYSVAR_SIZE, EPOCH_SCHEDULE_SYSVAR_ID,
    EpochRewardsSysvar, EpochScheduleSysvar, HEAP_BASE, LAST_RESTART_SLOT_SYSVAR_ID,
    MAX_SIBLING_ACCOUNTS, MAX_SIBLING_DATA_LEN, MAX_SIBLING_INSTRUCTIONS, Memory, MemoryRegion,
    Permissions, ProcessedSiblingInstruction, Program, SYSCALL_COST_ALLOC_FREE_BASE,
    SYSCALL_COST_CURVE_VALIDATE_POINT, SYSCALL_COST_GET_SYSVAR_BASE, SYSCALL_COST_SIBLING_BASE,
    SYSCALL_COST_SYSVAR, SYSCALL_SOL_ALLOC_FREE, SYSCALL_SOL_CURVE_VALIDATE_POINT,
    SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR, SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
    SYSCALL_SOL_GET_SYSVAR, SbpfError, SharedComputeBudget, SiblingAccountMeta, SyscallHandler,
    encode_raw,
};
use shc_core::system_program::AccountMap;

const DATA: u64 = 0x1_8000_0000; // guest scratch region base in direct tests
const TEXT_VADDR: u64 = 0x1_0000_0000;

fn scratch(bytes: Vec<u8>) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: DATA,
        data: bytes,
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

fn heap_and_scratch(heap_len: usize, scratch_len: usize) -> Memory {
    Memory::new(vec![
        MemoryRegion {
            base: HEAP_BASE,
            data: vec![0u8; heap_len],
            permissions: Permissions::READ_WRITE,
        },
        MemoryRegion {
            base: DATA,
            data: vec![0xeeu8; scratch_len],
            permissions: Permissions::READ_WRITE,
        },
    ])
    .unwrap()
}

fn regs(args: [u64; 5]) -> [u64; 11] {
    let mut r = [0u64; 11];
    r[1..6].copy_from_slice(&args);
    r
}

fn call(
    handler: &mut BuiltinSyscalls,
    hash: u32,
    args: [u64; 5],
    memory: &mut Memory,
) -> Result<u64, SbpfError> {
    handler.syscall(hash, &mut regs(args), memory)
}

fn quote(
    handler: &mut BuiltinSyscalls,
    hash: u32,
    args: [u64; 5],
    memory: &Memory,
) -> Result<u64, SbpfError> {
    handler.syscall_compute_cost(hash, &regs(args), memory)
}

#[test]
fn new_syscall_hashes_are_pinned_murmur3() {
    // murmur3-32 (seed 0) of each syscall name.
    assert_eq!(SYSCALL_SOL_ALLOC_FREE, 0x83f0_0e8f);
    assert_eq!(SYSCALL_SOL_GET_SYSVAR, 0x13c1_b505);
    assert_eq!(SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR, 0xfdba_2b3b);
    assert_eq!(SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION, 0xadb8_efc8);
    assert_eq!(SYSCALL_SOL_CURVE_VALIDATE_POINT, 0xaa26_07ca);
}

// ---- sol_alloc_free_ ------------------------------------------------

#[test]
fn alloc_free_bump_aligns_never_reclaims_and_fails_soft() {
    let mut handler = BuiltinSyscalls::new();
    let mut memory = heap_and_scratch(64, 16);

    // Quote pays per byte only when the allocation fits.
    assert_eq!(
        quote(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [1, 0, 0, 0, 0],
            &memory
        )
        .unwrap(),
        SYSCALL_COST_ALLOC_FREE_BASE + 1
    );
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [1, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        HEAP_BASE
    );
    // Next allocation is 8-byte aligned past the 1-byte allocation.
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [1, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        HEAP_BASE + 8
    );
    // Free is a no-op returning 0 and never reclaims bump space.
    assert_eq!(
        quote(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [0, HEAP_BASE, 0, 0, 0],
            &memory
        )
        .unwrap(),
        SYSCALL_COST_ALLOC_FREE_BASE
    );
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [0, HEAP_BASE, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        0
    );
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [8, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        HEAP_BASE + 16
    );
    // Does-not-fit and absurd sizes return 0, never an error/wrap,
    // and quote the base cost only.
    for size in [41u64, 64, u64::MAX] {
        assert_eq!(
            quote(
                &mut handler,
                SYSCALL_SOL_ALLOC_FREE,
                [size, 0, 0, 0, 0],
                &memory
            )
            .unwrap(),
            SYSCALL_COST_ALLOC_FREE_BASE,
            "size {size}"
        );
        assert_eq!(
            call(
                &mut handler,
                SYSCALL_SOL_ALLOC_FREE,
                [size, 0, 0, 0, 0],
                &mut memory
            )
            .unwrap(),
            0,
            "size {size}"
        );
    }
    // Exactly the remaining 40 bytes still fits after the failures.
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [40, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        HEAP_BASE + 24
    );
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [1, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        0
    );
}

#[test]
fn alloc_free_without_writable_heap_returns_zero() {
    let mut handler = BuiltinSyscalls::new();
    // No heap region mapped at all.
    let mut memory = scratch(vec![0u8; 16]);
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [8, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        0
    );
    // Heap present but read-only: not an allocator heap.
    let mut memory = Memory::new(vec![MemoryRegion {
        base: HEAP_BASE,
        data: vec![0u8; 64],
        permissions: Permissions::READ_ONLY,
    }])
    .unwrap();
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [8, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        0
    );
}

#[test]
fn alloc_free_offset_resets_each_guest_run() {
    let mut handler = BuiltinSyscalls::new();
    let mut memory = heap_and_scratch(64, 16);
    handler.begin_run().unwrap();
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [16, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        HEAP_BASE
    );
    handler.end_run(true);
    handler.begin_run().unwrap();
    // Fresh heap per invocation: same first address again.
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [16, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        HEAP_BASE
    );
    handler.end_run(false);
    handler.reset_transient_state();
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [16, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        HEAP_BASE
    );
}

// ---- sol_get_sysvar / epoch rewards ---------------------------------

fn rewards() -> EpochRewardsSysvar {
    EpochRewardsSysvar {
        distribution_starting_block_height: 11,
        num_partitions: 22,
        parent_blockhash: [0xab; 32],
        total_points: (1u128 << 100) + 33,
        total_rewards: 44,
        distributed_rewards: 55,
        active: true,
    }
}

fn sysvar_handler() -> BuiltinSyscalls {
    let mut handler = BuiltinSyscalls::with_clock(ClockSysvar {
        slot: 100,
        epoch_start_timestamp: -5,
        epoch: 7,
        leader_schedule_epoch: 8,
        unix_timestamp: 1_700_000_000,
    });
    handler.set_rent_sysvar(RentSysvar::legacy());
    handler.set_epoch_schedule(EpochScheduleSysvar {
        slots_per_epoch: 432_000,
        leader_schedule_slot_offset: 432_000,
        warmup: false,
        first_normal_epoch: 14,
        first_normal_slot: 0,
    });
    handler.set_last_restart_slot(999);
    handler.set_epoch_rewards(rewards());
    handler
}

/// Scratch layout: id at DATA, dst at DATA+64.
fn get_sysvar(
    handler: &mut BuiltinSyscalls,
    id: [u8; 32],
    offset: u64,
    len: u64,
) -> (Result<u64, SbpfError>, Memory) {
    let mut buf = vec![0xeeu8; 256];
    buf[0..32].copy_from_slice(&id);
    let mut memory = scratch(buf);
    let result = call(
        handler,
        SYSCALL_SOL_GET_SYSVAR,
        [DATA, DATA + 64, offset, len, 0],
        &mut memory,
    );
    (result, memory)
}

#[test]
fn get_sysvar_copies_host_supplied_slices_by_canonical_id() {
    let mut handler = sysvar_handler();
    // Clock slice: offset 8, len 8 = epoch_start_timestamp (-5).
    let (result, memory) = get_sysvar(&mut handler, CLOCK_SYSVAR_ID, 8, 8);
    assert_eq!(result.unwrap(), 0);
    assert_eq!(
        memory.read_bytes(DATA + 64, 8).unwrap(),
        (-5i64).to_le_bytes()
    );
    // Full rent / epoch schedule / last restart / epoch rewards.
    for (id, len) in [
        (RENT_SYSVAR_ID, 17u64),
        (EPOCH_SCHEDULE_SYSVAR_ID, 33),
        (LAST_RESTART_SLOT_SYSVAR_ID, 8),
        (EPOCH_REWARDS_SYSVAR_ID, EPOCH_REWARDS_SYSVAR_SIZE as u64),
    ] {
        let (result, memory) = get_sysvar(&mut handler, id, 0, len);
        assert_eq!(result.unwrap(), 0, "id {id:?}");
        assert_ne!(
            memory.read_bytes(DATA + 64, len as usize).unwrap(),
            vec![0xee; len as usize]
        );
    }
    let (result, memory) = get_sysvar(&mut handler, LAST_RESTART_SLOT_SYSVAR_ID, 0, 8);
    assert_eq!(result.unwrap(), 0);
    assert_eq!(
        memory.read_bytes(DATA + 64, 8).unwrap(),
        999u64.to_le_bytes()
    );
    // Quote is base + requested length.
    let memory = scratch(vec![0u8; 256]);
    assert_eq!(
        quote(
            &mut handler,
            SYSCALL_SOL_GET_SYSVAR,
            [DATA, DATA + 64, 0, 40, 0],
            &memory
        )
        .unwrap(),
        SYSCALL_COST_GET_SYSVAR_BASE + 40
    );
}

#[test]
fn get_sysvar_graceful_codes_write_nothing() {
    let mut handler = sysvar_handler();
    // Unknown id -> 2.
    let (result, memory) = get_sysvar(&mut handler, [9; 32], 0, 8);
    assert_eq!(result.unwrap(), 2);
    assert_eq!(memory.read_bytes(DATA + 64, 8).unwrap(), vec![0xee; 8]);
    // Known id but host supplied nothing -> 2, never invented data.
    let mut empty = BuiltinSyscalls::new();
    let (result, memory) = get_sysvar(&mut empty, CLOCK_SYSVAR_ID, 0, 40);
    assert_eq!(result.unwrap(), 2);
    assert_eq!(memory.read_bytes(DATA + 64, 40).unwrap(), vec![0xee; 40]);
    // offset+len beyond the sysvar -> 1.
    let (result, memory) = get_sysvar(&mut handler, CLOCK_SYSVAR_ID, 39, 2);
    assert_eq!(result.unwrap(), 1);
    assert_eq!(memory.read_bytes(DATA + 64, 2).unwrap(), vec![0xee; 2]);
    // Exactly to the end is fine; zero length at the end is fine.
    assert_eq!(
        get_sysvar(&mut handler, CLOCK_SYSVAR_ID, 32, 8).0.unwrap(),
        0
    );
    assert_eq!(
        get_sysvar(&mut handler, CLOCK_SYSVAR_ID, 40, 0).0.unwrap(),
        0
    );
}

#[test]
fn get_sysvar_bad_pointers_and_overflow_abort() {
    let mut handler = sysvar_handler();
    let mut memory = scratch(vec![0xeeu8; 256]);
    // Bad dst aborts even when the id would be unknown (canonical
    // pointer validation runs before the graceful lookup).
    let err = call(
        &mut handler,
        SYSCALL_SOL_GET_SYSVAR,
        [DATA, DATA + 10_000, 0, 8, 0],
        &mut memory,
    )
    .unwrap_err();
    assert!(
        matches!(err, SbpfError::MemoryOutOfBounds { .. }),
        "{err:?}"
    );
    // offset+len overflow aborts, it is not graceful code 1.
    let (result, _) = get_sysvar(&mut handler, CLOCK_SYSVAR_ID, u64::MAX, 2);
    assert_eq!(result.unwrap_err(), SbpfError::AddressOverflow);
    // Length over the subset cap is rejected in quote and dispatch.
    let over = shc_core::sbpf::MAX_MEM_OP_BYTES + 1;
    assert!(matches!(
        quote(
            &mut handler,
            SYSCALL_SOL_GET_SYSVAR,
            [DATA, DATA + 64, 0, over, 0],
            &memory
        ),
        Err(SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_get_sysvar",
            ..
        })
    ));
    assert!(matches!(
        call(
            &mut handler,
            SYSCALL_SOL_GET_SYSVAR,
            [DATA, DATA + 64, 0, over, 0],
            &mut memory
        ),
        Err(SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_get_sysvar",
            ..
        })
    ));
}

#[test]
fn epoch_rewards_sysvar_layout_and_unsupported() {
    let mut handler = BuiltinSyscalls::with_epoch_rewards(rewards());
    let mut memory = scratch(vec![0xeeu8; 128]);
    assert_eq!(
        quote(
            &mut handler,
            SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR,
            [DATA, 0, 0, 0, 0],
            &memory
        )
        .unwrap(),
        SYSCALL_COST_SYSVAR
    );
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR,
            [DATA, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        0
    );
    let bytes = memory.read_bytes(DATA, EPOCH_REWARDS_SYSVAR_SIZE).unwrap();
    assert_eq!(bytes, rewards().to_le_bytes());
    assert_eq!(&bytes[0..8], &11u64.to_le_bytes());
    assert_eq!(&bytes[16..48], &[0xab; 32]);
    assert_eq!(&bytes[48..64], &(((1u128 << 100) + 33).to_le_bytes()));
    assert_eq!(bytes[80], 1);
    // Not supplied: explicit unsupported, nothing written.
    let mut empty = BuiltinSyscalls::new();
    let mut memory = scratch(vec![0xeeu8; 128]);
    assert_eq!(
        call(
            &mut empty,
            SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR,
            [DATA, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap_err(),
        SbpfError::UnsupportedSysvar("sol_get_epoch_rewards_sysvar")
    );
    assert_eq!(memory.read_bytes(DATA, 81).unwrap(), vec![0xee; 81]);
}

// ---- sol_get_processed_sibling_instruction --------------------------

fn sibling() -> ProcessedSiblingInstruction {
    ProcessedSiblingInstruction {
        program_id: [7; 32],
        data: vec![1, 2, 3, 4, 5],
        accounts: vec![
            SiblingAccountMeta {
                pubkey: [1; 32],
                is_signer: true,
                is_writable: false,
            },
            SiblingAccountMeta {
                pubkey: [2; 32],
                is_signer: false,
                is_writable: true,
            },
        ],
    }
}

/// Scratch layout: meta DATA, program id DATA+32, data DATA+96,
/// accounts DATA+128.
fn sibling_memory(meta_data_len: u64, meta_accounts_len: u64) -> Memory {
    let mut buf = vec![0xeeu8; 256];
    buf[0..8].copy_from_slice(&meta_data_len.to_le_bytes());
    buf[8..16].copy_from_slice(&meta_accounts_len.to_le_bytes());
    scratch(buf)
}

fn sibling_args(index: u64) -> [u64; 5] {
    [index, DATA, DATA + 32, DATA + 96, DATA + 128]
}

#[test]
fn sibling_two_phase_discovery_then_exact_write() {
    let mut handler = BuiltinSyscalls::new();
    handler
        .set_processed_sibling_instructions(vec![sibling()])
        .unwrap();

    // Discovery: meta lengths (0,0) do not match, so only the exact
    // required lengths are written; other outputs untouched.
    let mut memory = sibling_memory(0, 0);
    assert_eq!(
        quote(
            &mut handler,
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
            sibling_args(0),
            &memory
        )
        .unwrap(),
        SYSCALL_COST_SIBLING_BASE
    );
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
            sibling_args(0),
            &mut memory
        )
        .unwrap(),
        1
    );
    assert_eq!(memory.read_bytes(DATA, 8).unwrap(), 5u64.to_le_bytes());
    assert_eq!(memory.read_bytes(DATA + 8, 8).unwrap(), 2u64.to_le_bytes());
    assert_eq!(memory.read_bytes(DATA + 32, 32).unwrap(), vec![0xee; 32]);

    // Exact phase: meta now matches; program id, data, and 34-byte
    // metas (pubkey, signer, writable) are written, meta unchanged.
    assert_eq!(
        quote(
            &mut handler,
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
            sibling_args(0),
            &memory
        )
        .unwrap(),
        SYSCALL_COST_SIBLING_BASE + 5 + 2 * 34
    );
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
            sibling_args(0),
            &mut memory
        )
        .unwrap(),
        1
    );
    assert_eq!(memory.read_bytes(DATA, 8).unwrap(), 5u64.to_le_bytes());
    assert_eq!(memory.read_bytes(DATA + 32, 32).unwrap(), vec![7; 32]);
    assert_eq!(
        memory.read_bytes(DATA + 96, 5).unwrap(),
        vec![1, 2, 3, 4, 5]
    );
    let metas = memory.read_bytes(DATA + 128, 68).unwrap();
    assert_eq!(&metas[0..32], &[1; 32]);
    assert_eq!(&metas[32..34], &[1, 0]); // signer, not writable
    assert_eq!(&metas[34..66], &[2; 32]);
    assert_eq!(&metas[66..68], &[0, 1]); // not signer, writable
}

#[test]
fn sibling_not_found_and_bad_buffers() {
    let mut handler = BuiltinSyscalls::new();
    // No host-supplied list = empty: index 0 is not found.
    let mut memory = sibling_memory(0, 0);
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
            sibling_args(0),
            &mut memory
        )
        .unwrap(),
        0
    );
    assert_eq!(memory.read_bytes(DATA, 16).unwrap(), [0u8; 16]);

    handler
        .set_processed_sibling_instructions(vec![sibling()])
        .unwrap();
    // Out-of-range index: 0, nothing written.
    let mut memory = sibling_memory(5, 2);
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
            sibling_args(1),
            &mut memory
        )
        .unwrap(),
        0
    );
    assert_eq!(memory.read_bytes(DATA + 32, 32).unwrap(), vec![0xee; 32]);
    // Bad meta pointer errors even for a missing index.
    let mut bad = sibling_args(99);
    bad[1] = DATA + 10_000;
    assert!(matches!(
        call(
            &mut handler,
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
            bad,
            &mut memory
        ),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    // Exact phase with a bad data dst writes nothing at all.
    let mut bad = sibling_args(0);
    bad[3] = DATA + 10_000;
    assert!(matches!(
        call(
            &mut handler,
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
            bad,
            &mut memory
        ),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    assert_eq!(memory.read_bytes(DATA + 32, 32).unwrap(), vec![0xee; 32]);
}

#[test]
fn sibling_host_caps_reject_and_keep_previous() {
    let mut handler = BuiltinSyscalls::new();
    handler
        .set_processed_sibling_instructions(vec![sibling()])
        .unwrap();
    let too_many = vec![sibling(); MAX_SIBLING_INSTRUCTIONS + 1];
    assert!(
        handler
            .set_processed_sibling_instructions(too_many)
            .is_err()
    );
    let mut big_data = sibling();
    big_data.data = vec![0u8; MAX_SIBLING_DATA_LEN + 1];
    assert!(
        handler
            .set_processed_sibling_instructions(vec![big_data])
            .is_err()
    );
    let mut many_accounts = sibling();
    many_accounts.accounts = vec![
        SiblingAccountMeta {
            pubkey: [1; 32],
            is_signer: false,
            is_writable: false
        };
        MAX_SIBLING_ACCOUNTS + 1
    ];
    assert!(
        handler
            .set_processed_sibling_instructions(vec![many_accounts])
            .is_err()
    );
    // Previous list survived every rejected replacement.
    assert_eq!(handler.processed_sibling_instructions(), &[sibling()]);
}

// ---- sol_curve_validate_point ---------------------------------------

#[test]
fn curve_validate_point_edwards_only() {
    let mut handler = BuiltinSyscalls::new();
    // Ed25519 basepoint, compressed: 0x58 then 0x66 * 31.
    let mut basepoint = [0x66u8; 32];
    basepoint[0] = 0x58;
    let mut buf = vec![0u8; 128];
    buf[0..32].copy_from_slice(&basepoint);
    buf[32] = 2; // y=2: x^2 is a non-residue, not a point
    let mut memory = scratch(buf);
    assert_eq!(
        quote(
            &mut handler,
            SYSCALL_SOL_CURVE_VALIDATE_POINT,
            [CURVE25519_EDWARDS, DATA, 0, 0, 0],
            &memory
        )
        .unwrap(),
        SYSCALL_COST_CURVE_VALIDATE_POINT
    );
    // Null result pointer is fine; valid -> 0, invalid -> 1.
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_CURVE_VALIDATE_POINT,
            [CURVE25519_EDWARDS, DATA, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        0
    );
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_CURVE_VALIDATE_POINT,
            [CURVE25519_EDWARDS, DATA + 32, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        1
    );
    // Ristretto (1) and any other curve id: explicit unsupported,
    // never a guessed verdict. Quote still charges the model cost.
    for curve_id in [1u64, 2, 7, u64::MAX] {
        assert_eq!(
            quote(
                &mut handler,
                SYSCALL_SOL_CURVE_VALIDATE_POINT,
                [curve_id, DATA, 0, 0, 0],
                &memory
            )
            .unwrap(),
            SYSCALL_COST_CURVE_VALIDATE_POINT
        );
        assert_eq!(
            call(
                &mut handler,
                SYSCALL_SOL_CURVE_VALIDATE_POINT,
                [curve_id, DATA, 0, 0, 0],
                &mut memory
            )
            .unwrap_err(),
            SbpfError::UnsupportedSyscallContext("sol_curve_validate_point: unsupported curve_id")
        );
    }
    // Bad point pointer errors for the supported curve.
    assert!(matches!(
        call(
            &mut handler,
            SYSCALL_SOL_CURVE_VALIDATE_POINT,
            [CURVE25519_EDWARDS, DATA + 10_000, 0, 0, 0],
            &mut memory
        ),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
}

#[test]
fn unimplemented_hashes_stay_unknown_syscall() {
    // sol_keccak256: no established implementation is available to
    // this subset, so it must not fake a digest.
    let mut handler = BuiltinSyscalls::new();
    let mut memory = scratch(vec![0u8; 64]);
    assert_eq!(
        quote(&mut handler, 0xd779_3abb, [DATA, 0, DATA, 0, 0], &memory).unwrap(),
        0
    );
    assert_eq!(
        call(
            &mut handler,
            0xd779_3abb,
            [DATA, 0, DATA, 0, 0],
            &mut memory
        )
        .unwrap_err(),
        SbpfError::UnknownSyscall { hash: 0xd779_3abb }
    );
}

// ---- guest-run metering + CPI delegation ----------------------------

fn ins(opcode: u8, dst: u8, src: u8, offset: i16, imm: i32) -> [u8; 8] {
    encode_raw(opcode, dst, src, offset, imm)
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
fn guest_alloc_run_metering_and_limit_atomicity() {
    // r1 = 24; r2 = 0; call sol_alloc_free_; exit (r0 = address)
    let text = [
        ins(0xb7, 1, 0, 0, 24), // mov64 r1, 24
        ins(0xb7, 2, 0, 0, 0),  // mov64 r2, 0
        ins(0x85, 0, 0, 0, SYSCALL_SOL_ALLOC_FREE as i32),
        ins(0x95, 0, 0, 0, 0), // exit
    ];
    let program = Program::from_elf(&make_elf(&text)).unwrap();
    // 4 slots + quote (10 + 24) = 38 model units exactly.
    let mut handler = BuiltinSyscalls::new();
    let config = Config {
        compute_limit: 38,
        ..Config::default()
    };
    let report = program.run_with_syscalls_report(&[], &config, &mut handler);
    let outcome = report.result.unwrap();
    assert_eq!(outcome.return_value, HEAP_BASE);
    assert_eq!(report.compute_used, 38);

    // One unit short: the syscall is quoted, exceeds, and is never
    // dispatched, so the bump offset does not move.
    let mut handler = BuiltinSyscalls::new();
    let config = Config {
        compute_limit: 37,
        ..Config::default()
    };
    let report = program.run_with_syscalls_report(&[], &config, &mut handler);
    assert!(matches!(
        report.result,
        Err(SbpfError::ComputeLimitExceeded { .. })
    ));
    let mut memory = heap_and_scratch(64, 16);
    assert_eq!(
        call(
            &mut handler,
            SYSCALL_SOL_ALLOC_FREE,
            [8, 0, 0, 0, 0],
            &mut memory
        )
        .unwrap(),
        HEAP_BASE
    );
}

#[test]
fn cpi_handler_delegates_new_syscalls() {
    let engine = CpiEngine::new(AccountMap::new(), 4).unwrap();
    let frame = CpiFrame::new([200; 32], vec![]).unwrap();
    let mut handler = CpiSyscalls::new(frame, engine, SharedComputeBudget::new(1_000_000));
    handler.set_epoch_rewards(rewards());
    handler
        .set_processed_sibling_instructions(vec![sibling()])
        .unwrap();
    let mut memory = heap_and_scratch(64, 256);
    // Alloc + sibling discovery + epoch rewards via the CPI handler.
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_ALLOC_FREE,
                &mut regs([16, 0, 0, 0, 0]),
                &mut memory
            )
            .unwrap(),
        HEAP_BASE
    );
    // Scratch region is DATA-based; meta starts zeroed there.
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
                &mut regs(sibling_args(0)),
                &mut memory
            )
            .unwrap(),
        1
    );
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR,
                &mut regs([DATA + 64, 0, 0, 0, 0]),
                &mut memory
            )
            .unwrap(),
        0
    );
    assert_eq!(
        memory
            .read_bytes(DATA + 64, EPOCH_REWARDS_SYSVAR_SIZE)
            .unwrap(),
        rewards().to_le_bytes()
    );
}
