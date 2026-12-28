//! Adversarial regressions for `sbpf.rs`: memory-region
//! shadowing, PT_DYNAMIC loader differentials, CPI write-back
//! allocation amplification, adapter data-write metering, stale
//! per-run syscall state, preflight/dispatch merged-view agreement,
//! and syscall output aliasing. Model costs only; nothing here
//! claims canonical Solana CU parity or mainnet equivalence.

use shc_core::native_programs::ADDRESS_LOOKUP_TABLE_PROGRAM_ID;
use shc_core::sbpf::{
    BuiltinSyscalls, CpiAccountMeta, CpiCallContext, CpiCalleeKind, CpiEngine, CpiFrame,
    CpiInstruction, CpiOutcome, CpiStateEffect, HEAP_BASE, MAX_CPI_DEPTH, Memory, MemoryRegion,
    ParsedAccountInfo, ParsedCpiInvoke, Permissions, ProcessedSiblingInstruction,
    SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION, SYSCALL_SOL_REMAINING_COMPUTE_UNITS,
    SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS, SbpfError, SharedComputeBudget, SiblingAccountMeta,
    SyscallHandler, encode_raw, find_program_address, validate_elf, write_back_account_infos,
};
use shc_core::system_program::{Account, AccountMap};

const TEXT_VADDR: u64 = 0x1_0000_0000;
const DATA_VADDR: u64 = 0x1_8000_0000;
const ROOT: [u8; 32] = [200; 32];
const PROG: [u8; 32] = [10; 32];
const BOB: [u8; 32] = [2; 32];

fn exit() -> [u8; 8] {
    encode_raw(0x95, 0, 0, 0, 0)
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

/// ELF with one text PT_LOAD plus extra phdrs (p_type, flags, vaddr,
/// payload) laid out after the headers, before text. Returns the
/// bytes and each extra payload's file offset.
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

// An empty region at a real region's base must not shadow it for
// base-keyed lookups (bump heap), in either construction order.
#[test]
fn memory_duplicate_base_empty_region_cannot_shadow_heap() {
    let empty = MemoryRegion {
        base: HEAP_BASE,
        data: Vec::new(),
        permissions: Permissions::READ_WRITE,
    };
    let heap = MemoryRegion {
        base: HEAP_BASE,
        data: vec![0u8; 64],
        permissions: Permissions::READ_WRITE,
    };
    for regions in [vec![empty.clone(), heap.clone()], vec![heap, empty]] {
        assert_eq!(
            Memory::new(regions).unwrap_err(),
            SbpfError::OverlappingMemoryRegions
        );
    }
    // A lone empty region (the empty-input shape) stays legal.
    assert!(
        Memory::new(vec![MemoryRegion {
            base: HEAP_BASE,
            data: Vec::new(),
            permissions: Permissions::READ_ONLY,
        }])
        .is_ok()
    );
}

/// Data segment carrying one relative relocation plus, at +64, the
/// PT_DYNAMIC entries; the PT_DYNAMIC phdr is patched by the caller.
fn dynamic_elf() -> (Vec<u8>, Vec<usize>) {
    let mut data = vec![0u8; 128];
    data[0..8].copy_from_slice(&(DATA_VADDR + 16).to_le_bytes()); // relocated ptr
    put_u64(&mut data, 32, DATA_VADDR); // r_offset
    put_u64(&mut data, 40, 8); // r_info: sym 0, R_BPF_64_RELATIVE
    let entries: [(i64, u64); 4] = [(17, DATA_VADDR + 32), (18, 16), (19, 16), (0, 0)];
    let mut dyn_bytes = Vec::new();
    for (tag, val) in entries {
        dyn_bytes.extend_from_slice(&tag.to_le_bytes());
        dyn_bytes.extend_from_slice(&val.to_le_bytes());
    }
    data[64..64 + dyn_bytes.len()].copy_from_slice(&dyn_bytes);
    make_elf_extra(&[exit()], &[(1, 6, DATA_VADDR, data), (2, 4, 0, dyn_bytes)])
}

#[test]
fn pt_dynamic_nonzero_vaddr_must_be_congruent_with_offset() {
    // Congruent: PT_DYNAMIC names the entries inside the data
    // segment by both vaddr and file offset. Valid, relocation kept.
    let (mut elf, offsets) = dynamic_elf();
    let dyn_phdr = 64 + 56; // second phdr
    put_u64(&mut elf, dyn_phdr + 8, (offsets[0] + 64) as u64);
    put_u64(&mut elf, dyn_phdr + 16, DATA_VADDR + 64);
    let info = validate_elf(&elf).unwrap();
    assert_eq!(info.relocations.len(), 1);

    // Incongruent: vaddr points at the segment start while offset
    // points at the entries — a vaddr-following loader would parse
    // different bytes. Rejected.
    let (mut elf, offsets) = dynamic_elf();
    put_u64(&mut elf, dyn_phdr + 8, (offsets[0] + 64) as u64);
    put_u64(&mut elf, dyn_phdr + 16, DATA_VADDR);
    assert!(matches!(
        validate_elf(&elf),
        Err(SbpfError::MalformedDynamic(_))
    ));

    // Non-zero vaddr outside every load segment. Rejected.
    let (mut elf, _) = dynamic_elf();
    put_u64(&mut elf, dyn_phdr + 16, 0xdead_0000);
    assert!(matches!(
        validate_elf(&elf),
        Err(SbpfError::MalformedDynamic(_))
    ));

    // Non-power-of-two p_align on PT_DYNAMIC. Rejected.
    let (mut elf, _) = dynamic_elf();
    put_u64(&mut elf, dyn_phdr + 48, 3);
    assert_eq!(
        validate_elf(&elf).unwrap_err(),
        SbpfError::BadSegmentAlignment
    );
}

fn outcome_for(program_id: [u8; 32]) -> CpiOutcome {
    CpiOutcome {
        program_id,
        depth: 1,
        compute_charged: 0,
        callee_kind: CpiCalleeKind::ModelExecutor,
        return_data: None,
        state_effect: CpiStateEffect::NoStateEffectObserved,
    }
}

// Many writable accounts claiming 10 MiB capacity at one aliased
// buffer: rejected as overlapping, guest memory untouched, and the
// range-first planning means no per-account 10 MiB zero-tail is
// materialized before the rejection.
#[test]
fn write_back_aliased_huge_capacities_rejected_without_writes() {
    let cap = 10 * 1024 * 1024u64;
    let mut metas = Vec::new();
    let mut buffers = Vec::new();
    for i in 0..4u8 {
        let id = [10 + i; 32];
        metas.push(CpiAccountMeta::writable(id));
        let slot = HEAP_BASE + cap + u64::from(i) * 128;
        buffers.push(ParsedAccountInfo {
            key: id,
            key_ptr: HEAP_BASE + cap + 8192 + u64::from(i) * 32,
            lamports_ptr: slot + 64,
            data_ptr: HEAP_BASE, // every account aliases this buffer
            data_capacity: cap,
            owner_ptr: slot + 72,
            info_ptr: slot,
        });
    }
    let parsed = ParsedCpiInvoke {
        instruction: CpiInstruction::new(PROG, metas, Vec::new()).unwrap(),
        signer_seeds: Vec::new(),
        account_info_buffers: Some(buffers),
        protected_ranges: Vec::new(),
    };
    let engine = CpiEngine::new(AccountMap::new(), MAX_CPI_DEPTH).unwrap();
    let mut memory = heap_memory(vec![0xaau8; cap as usize + 16384]);
    let err =
        write_back_account_infos(&mut memory, &parsed, &engine, &outcome_for(PROG)).unwrap_err();
    assert!(matches!(err, SbpfError::CpiWriteBackFailed(_)), "{err:?}");
    assert_eq!(memory.read_bytes(HEAP_BASE, 4).unwrap(), [0xaa; 4]);
    assert_eq!(
        memory.read_bytes(HEAP_BASE + cap + 64, 8).unwrap(),
        [0xaa; 8],
        "no partial write-back"
    );
}

#[test]
fn write_back_valid_account_still_writes_exact_fields() {
    let mut accounts = AccountMap::new();
    let mut bob = Account::system(777);
    bob.owner = PROG;
    bob.data = vec![1, 2, 3];
    accounts.insert(BOB, bob);
    let engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    // Data buffer at HEAP_BASE; every other field sits beyond the
    // capacity+realloc-reserve claimed range (5 + 10240).
    let info_ptr = HEAP_BASE + 11_104;
    let parsed = ParsedCpiInvoke {
        instruction: CpiInstruction::new(PROG, vec![CpiAccountMeta::writable(BOB)], Vec::new())
            .unwrap(),
        signer_seeds: Vec::new(),
        account_info_buffers: Some(vec![ParsedAccountInfo {
            key: BOB,
            key_ptr: HEAP_BASE + 11_200,
            lamports_ptr: HEAP_BASE + 11_000,
            data_ptr: HEAP_BASE,
            data_capacity: 5,
            owner_ptr: HEAP_BASE + 11_016,
            info_ptr,
        }]),
        protected_ranges: Vec::new(),
    };
    let mut memory = heap_memory(vec![0u8; 16_384]);
    write_back_account_infos(&mut memory, &parsed, &engine, &outcome_for(PROG)).unwrap();
    assert_eq!(memory.read_bytes(HEAP_BASE, 5).unwrap(), [1, 2, 3, 0, 0]);
    assert_eq!(memory.read(HEAP_BASE + 11_000, 8).unwrap(), 777);
    assert_eq!(memory.read_bytes(HEAP_BASE + 11_016, 32).unwrap(), PROG);
    assert_eq!(memory.read(info_ptr + 16, 8).unwrap(), 3); // data_len
    assert_eq!(memory.read(info_ptr + 40, 8).unwrap(), u64::MAX); // rent_epoch
    assert_eq!(memory.read_bytes(info_ptr + 48, 2).unwrap(), [0, 1]); // flags
}

fn grower(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_account_data(&BOB, vec![7u8; 100_000])
}

fn grower_engine() -> (CpiEngine, CpiFrame, CpiInstruction) {
    let mut accounts = AccountMap::new();
    let mut bob = Account::system(1_000);
    bob.owner = PROG;
    bob.data = vec![1, 2];
    accounts.insert(BOB, bob);
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine.register_executor(PROG, grower).unwrap();
    let root = CpiFrame::new(ROOT, vec![CpiAccountMeta::writable(BOB)]).unwrap();
    let ix = CpiInstruction::new(PROG, vec![CpiAccountMeta::writable(BOB)], Vec::new()).unwrap();
    (engine, root, ix)
}

// Adapter account-data growth is charged per byte written into the
// shared pool; a budget denial mutates nothing.
#[test]
fn adapter_set_account_data_charged_per_byte_budget_denial_atomic() {
    // Invoke cost: 1000 base + 10 one account + 2 snapshot bytes.
    let (mut engine, root, ix) = grower_engine();
    let mut budget = SharedComputeBudget::new(50_000);
    let err = engine.invoke(&root, &ix, &mut budget).unwrap_err();
    assert!(
        matches!(
            err,
            SbpfError::CpiComputeBudgetExceeded { cost: 100_000, .. }
        ),
        "{err:?}"
    );
    assert_eq!(engine.account(&BOB).unwrap().data, vec![1, 2]);
    assert_eq!(budget.used(), 1012, "only the invoke charge is kept");

    let (mut engine, root, ix) = grower_engine();
    let mut budget = SharedComputeBudget::new(200_000);
    engine.invoke(&root, &ix, &mut budget).unwrap();
    assert_eq!(engine.account(&BOB).unwrap().data.len(), 100_000);
    assert_eq!(budget.used(), 1012 + 100_000);
}

// Remaining-compute and PDA quote/refund state must not outlive a run.
#[test]
fn stale_remaining_compute_and_pda_refund_cleared_at_run_boundary() {
    let mut handler = BuiltinSyscalls::new();
    let mut memory = heap_memory(vec![0u8; 512]);
    let mut regs = arg_regs(&[]);
    handler.set_remaining_compute(123);
    assert_eq!(
        handler
            .syscall(SYSCALL_SOL_REMAINING_COMPUTE_UNITS, &mut regs, &mut memory)
            .unwrap(),
        123
    );
    handler.begin_run().unwrap();
    assert!(matches!(
        handler.syscall(SYSCALL_SOL_REMAINING_COMPUTE_UNITS, &mut regs, &mut memory),
        Err(SbpfError::UnsupportedSyscallContext(_))
    ));
    handler.set_remaining_compute(55);
    handler.end_run(true);
    assert!(matches!(
        handler.syscall(SYSCALL_SOL_REMAINING_COMPUTE_UNITS, &mut regs, &mut memory),
        Err(SbpfError::UnsupportedSyscallContext(_))
    ));

    // PDA find quote inside a run, then the run ends without
    // dispatch: no refund may leak into a later call.
    memory.write(HEAP_BASE, 8, HEAP_BASE + 64).unwrap(); // seed ptr
    memory.write(HEAP_BASE + 8, 8, 3).unwrap(); // seed len
    memory
        .write(HEAP_BASE + 64, 4, u64::from_le_bytes(*b"abc\0\0\0\0\0"))
        .unwrap();
    let regs = arg_regs(&[
        HEAP_BASE,
        1,
        HEAP_BASE + 128,
        HEAP_BASE + 192,
        HEAP_BASE + 224,
    ]);
    handler.begin_run().unwrap();
    let quote = handler
        .syscall_compute_cost(SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS, &regs, &memory)
        .unwrap();
    assert!(quote > 255 * 100, "worst-case quote, got {quote}");
    handler.end_run(false);
    assert_eq!(handler.syscall_compute_refund(), 0);
}

fn noop(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Ok(())
}

// Preflight gates the same merged-duplicate view dispatch gates:
// a duplicated table meta must not shift the positional
// [table, authority] lookup-table-create check in one path only.
#[test]
fn preflight_and_dispatch_agree_on_merged_lookup_table_create() {
    let authority = [42u8; 32];
    let slot = 12_345u64;
    let (table, bump) = find_program_address(
        &[&authority, &slot.to_le_bytes()],
        &ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
    )
    .unwrap();
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&slot.to_le_bytes());
    data.push(bump);
    let ix = CpiInstruction::new(
        ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable(table),
            CpiAccountMeta::writable(table), // duplicate position
            CpiAccountMeta::readonly_signer(authority),
        ],
        data.clone(),
    )
    .unwrap();
    let root = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(table),
            CpiAccountMeta::readonly_signer(authority),
        ],
    )
    .unwrap();
    let mut engine = CpiEngine::new(AccountMap::new(), MAX_CPI_DEPTH).unwrap();
    engine
        .register_native_executor(ADDRESS_LOOKUP_TABLE_PROGRAM_ID, noop)
        .unwrap();
    let budget = SharedComputeBudget::new(1_000_000);
    engine
        .preflight_invoke(&root, &ix, &Vec::new(), &budget)
        .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    engine.invoke(&root, &ix, &mut budget).unwrap();

    // Wrong authority: both paths reject with the native-shape error.
    let wrong = [43u8; 32];
    let bad_ix = CpiInstruction::new(
        ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable(table),
            CpiAccountMeta::writable(table),
            CpiAccountMeta::readonly_signer(wrong),
        ],
        data,
    )
    .unwrap();
    let bad_root = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(table),
            CpiAccountMeta::readonly_signer(wrong),
        ],
    )
    .unwrap();
    let budget = SharedComputeBudget::new(1_000_000);
    assert!(matches!(
        engine.preflight_invoke(&bad_root, &bad_ix, &Vec::new(), &budget),
        Err(SbpfError::CpiNativeInstructionInvalid { .. })
    ));
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert!(matches!(
        engine.invoke(&bad_root, &bad_ix, &mut budget),
        Err(SbpfError::CpiNativeInstructionInvalid { .. })
    ));
}

fn pda_memory() -> Memory {
    let mut memory = heap_memory(vec![0u8; 512]);
    memory.write(HEAP_BASE, 8, HEAP_BASE + 64).unwrap();
    memory.write(HEAP_BASE + 8, 8, 3).unwrap();
    memory
        .write(HEAP_BASE + 64, 4, u64::from_le_bytes(*b"abc\0\0\0\0\0"))
        .unwrap();
    memory
}

// The bump byte aliasing the address result would silently corrupt
// the derived address while reporting success. Rejected, no writes.
#[test]
fn pda_bump_aliasing_result_rejected_writes_nothing() {
    let mut handler = BuiltinSyscalls::new();
    for bump_ptr in [HEAP_BASE + 192, HEAP_BASE + 192 + 31] {
        let mut memory = pda_memory();
        let mut regs = arg_regs(&[HEAP_BASE, 1, HEAP_BASE + 128, HEAP_BASE + 192, bump_ptr]);
        let err = handler
            .syscall(SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS, &mut regs, &mut memory)
            .unwrap_err();
        assert!(
            matches!(err, SbpfError::OverlappingSyscallBuffers { .. }),
            "{err:?}"
        );
        assert_eq!(memory.read_bytes(HEAP_BASE + 192, 32).unwrap(), [0u8; 32]);
    }
    // Non-aliased form still derives the canonical address + bump.
    let mut memory = pda_memory();
    let mut regs = arg_regs(&[
        HEAP_BASE,
        1,
        HEAP_BASE + 128,
        HEAP_BASE + 192,
        HEAP_BASE + 224,
    ]);
    handler
        .syscall(SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS, &mut regs, &mut memory)
        .unwrap();
    let (address, bump) = find_program_address(&[b"abc"], &[0u8; 32]).unwrap();
    assert_eq!(memory.read_bytes(HEAP_BASE + 192, 32).unwrap(), address);
    assert_eq!(memory.read_bytes(HEAP_BASE + 224, 1).unwrap(), [bump]);
}

// Sibling-instruction outputs aliasing each other or the meta
// buffer are rejected with nothing written; distinct outputs work.
#[test]
fn sibling_output_aliasing_rejected_writes_nothing() {
    let mut handler = BuiltinSyscalls::new();
    handler
        .set_processed_sibling_instructions(vec![ProcessedSiblingInstruction {
            program_id: [9u8; 32],
            data: vec![1, 2, 3],
            accounts: vec![SiblingAccountMeta {
                pubkey: [8u8; 32],
                is_signer: true,
                is_writable: false,
            }],
        }])
        .unwrap();
    let sibling_memory = || {
        let mut memory = heap_memory(vec![0u8; 1024]);
        memory.write(HEAP_BASE, 8, 3).unwrap(); // data_len
        memory.write(HEAP_BASE + 8, 8, 1).unwrap(); // accounts_len
        memory
    };
    // data dst aliases program-id dst.
    let mut memory = sibling_memory();
    let mut regs = arg_regs(&[
        0,
        HEAP_BASE,
        HEAP_BASE + 64,
        HEAP_BASE + 64,
        HEAP_BASE + 128,
    ]);
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
            &mut regs,
            &mut memory
        ),
        Err(SbpfError::OverlappingSyscallBuffers { .. })
    ));
    assert_eq!(memory.read_bytes(HEAP_BASE + 64, 32).unwrap(), [0u8; 32]);
    // program-id dst aliases the meta buffer.
    let mut memory = sibling_memory();
    let mut regs = arg_regs(&[0, HEAP_BASE, HEAP_BASE, HEAP_BASE + 128, HEAP_BASE + 192]);
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
            &mut regs,
            &mut memory
        ),
        Err(SbpfError::OverlappingSyscallBuffers { .. })
    ));
    assert_eq!(memory.read(HEAP_BASE, 8).unwrap(), 3, "meta untouched");
    // Distinct outputs: exact-match phase writes all three.
    let mut memory = sibling_memory();
    let mut regs = arg_regs(&[
        0,
        HEAP_BASE,
        HEAP_BASE + 64,
        HEAP_BASE + 128,
        HEAP_BASE + 192,
    ]);
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
                &mut regs,
                &mut memory
            )
            .unwrap(),
        1
    );
    assert_eq!(memory.read_bytes(HEAP_BASE + 64, 32).unwrap(), [9u8; 32]);
    assert_eq!(memory.read_bytes(HEAP_BASE + 128, 3).unwrap(), [1, 2, 3]);
    let meta = memory.read_bytes(HEAP_BASE + 192, 34).unwrap();
    assert_eq!(&meta[..32], &[8u8; 32]);
    assert_eq!(&meta[32..], &[1, 0]);
}
