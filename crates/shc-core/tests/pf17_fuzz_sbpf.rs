//! Track 17/20: security fuzzing of the new sBPF surfaces.
//!
//! Deterministic seeded corpus (xorshift64*, fixed seeds named in
//! every failure context), public API only. Surfaces:
//!
//! 1. **ELF loader malformed inputs** — a valid PT_DYNAMIC /
//!    R_BPF_64_RELATIVE fixture under every truncation, every
//!    single-byte flip, seeded structural mutation, and seeded
//!    program-header / dynamic-tag / relocation field corruption
//!    with extreme values; plus a targeted malformed table (W+X,
//!    caps, reserved-range overlap, entry, dynamic strictness).
//!    Anything accepted must satisfy the loader invariants (caps,
//!    disjoint + reserved-clear load ranges, entry in executable
//!    text, contained relocations); anything rejected must be
//!    rejected identically by `Program::from_elf`.
//! 2. **Syscall argument fuzz** (non-crypto hashes; owns the
//!    crypto syscalls, so those hashes are only checked to never
//!    be mistaken for unknown) — pointer/length-biased registers
//!    against RW/RO/write-only/RX memory with a fully supplied
//!    handler. Quote errors reproduce exactly at dispatch; a
//!    dispatch error leaves memory, logs, and return data
//!    byte-identical; success may only change the writable region;
//!    graceful `sol_get_sysvar` codes write nothing. Exact cap
//!    boundaries (cap, cap+1, u64::MAX) for every length argument.
//! 3. **CPI account-meta fuzz** — both invoke ABIs under seeded
//!    buffer/register mutation (accepted parses obey every cap,
//!    account-info keys are unique and cover the instruction,
//!    signer seeds are capped), targeted malformed metas, and
//!    privilege-ceiling fuzz against the engine: merged duplicate
//!    metas can never escalate signer/writable past the caller
//!    frame, PDA seeds mint signer only for the caller's own PDA,
//!    and a rejected invoke dispatches nothing.
//! 4. **Wire v1 sanitizer fuzz** — truncations, flips, and seeded
//!    mutations of a valid v1 transaction; accepted messages obey
//!    every SIMD-0385/local rule and re-encode byte-identically;
//!    encode-side fuzz over random parts.
//! 5. **Resource-exhaustion caps** — memory amplification (segment
//!    memsz/total caps, run setup cap, input cap, wire size cap,
//!    CPI/syscall length caps checked before dereference) and CU
//!    exhaustion loops (self-jump, log/memset/alloc syscall loops,
//!    repeated CPI invokes against a shared budget): every loop
//!    terminates inside its compute limit.
//!
//! Every API call under test runs inside `catch_unwind` with its
//! seed/iteration context, so a panic is a named fuzz failure.

use std::panic::{AssertUnwindSafe, catch_unwind};

use shc_core::rent_sysvar::{CLOCK_SYSVAR_ID, RentSysvar};
use shc_core::sbpf::{
    BuiltinSyscalls, ClockSysvar, Config, CpiCallContext, CpiEngine, CpiFrame, CpiInstruction,
    EpochRewardsSysvar, EpochScheduleSysvar, FeesSysvar, HEAP_BASE, INPUT_BASE, LogEntry,
    MAX_CPI_ACCOUNTS, MAX_CPI_DATA_LEN, MAX_CPI_SIGNERS, MAX_INPUT_LEN, MAX_LOG_DATA_SLICES,
    MAX_LOG_DATA_TOTAL_BYTES, MAX_LOG_ENTRIES, MAX_LOG_MESSAGE_BYTES, MAX_LOG_TOTAL_BYTES,
    MAX_MEM_OP_BYTES, MAX_PANIC_FILE_BYTES, MAX_PDA_SEED_LEN, MAX_PDA_SEEDS, MAX_RETURN_DATA,
    MAX_SEGMENT_MEMSZ, MAX_SETUP_BYTES, MAX_TOTAL_MEMSZ, Memory, MemoryRegion, PF_R, PF_W, PF_X,
    Permissions, ProcessedSiblingInstruction, Program, STACK_BASE, SYSCALL_ABORT,
    SYSCALL_SOL_ALLOC_FREE, SYSCALL_SOL_CREATE_PROGRAM_ADDRESS, SYSCALL_SOL_CURVE_VALIDATE_POINT,
    SYSCALL_SOL_GET_CLOCK_SYSVAR, SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR,
    SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR, SYSCALL_SOL_GET_EPOCH_STAKE,
    SYSCALL_SOL_GET_FEES_SYSVAR, SYSCALL_SOL_GET_LAST_RESTART_SLOT,
    SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION, SYSCALL_SOL_GET_RENT_SYSVAR,
    SYSCALL_SOL_GET_RETURN_DATA, SYSCALL_SOL_GET_STACK_HEIGHT, SYSCALL_SOL_GET_SYSVAR,
    SYSCALL_SOL_INVOKE_SIGNED_C, SYSCALL_SOL_INVOKE_SIGNED_RUST, SYSCALL_SOL_LOG,
    SYSCALL_SOL_LOG_64, SYSCALL_SOL_LOG_COMPUTE_UNITS, SYSCALL_SOL_LOG_DATA,
    SYSCALL_SOL_LOG_PUBKEY, SYSCALL_SOL_MEMCMP, SYSCALL_SOL_MEMCPY, SYSCALL_SOL_MEMMOVE,
    SYSCALL_SOL_MEMSET, SYSCALL_SOL_PANIC, SYSCALL_SOL_REMAINING_COMPUTE_UNITS,
    SYSCALL_SOL_SET_RETURN_DATA, SYSCALL_SOL_SHA256, SYSCALL_SOL_SHA512,
    SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS, SbpfError, SharedComputeBudget, SiblingAccountMeta,
    SyscallHandler, UNIMPLEMENTED_CANONICAL_SYSCALLS, create_program_address, encode_raw,
    find_program_address, parse_sol_invoke_signed_c, parse_sol_invoke_signed_c_with_seeds,
    parse_sol_invoke_signed_rust, validate_elf,
};
use shc_core::system_program::{Account, AccountMap, AccountMeta};
use shc_core::wire_v1::{
    DetectedVersion, HeaderV1, InstructionV1, MAX_HEAP_SIZE_BYTES, MAX_V1_ADDRESSES,
    MAX_V1_INSTRUCTIONS, MAX_V1_SIGNATURES, MAX_V1_TRANSACTION_BYTES, MIN_HEAP_SIZE_BYTES,
    TransactionConfigV1, V1Error, detect_transaction_version, encode_v1_message,
    encode_v1_transaction_checked, is_v1_transaction, sanitize_v1_message, sanitize_v1_transaction,
};

const TEXT_VADDR: u64 = 0x1_0000_0000;
const DATA_VADDR: u64 = 0x1_8000_0000;

// ---------------------------------------------------------------- RNG

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 32) as u8
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn guarded<T>(what: &str, seed: u64, iter: usize, f: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "non-string panic payload".to_string()
            };
            panic!("PANIC in {what} seed={seed:#x} iter={iter}: {msg}");
        }
    }
}

fn mutate(rng: &mut Rng, seed_bytes: &[u8]) -> Vec<u8> {
    let mut out = seed_bytes.to_vec();
    for _ in 0..1 + rng.below(4) {
        match rng.below(8) {
            0 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            1 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = *rng.pick(&[0u8, 1, 2, 3, 7, 0x7f, 0x80, 0x81, 0xff]);
            }
            2 if out.len() > 1 => out.truncate(rng.below(out.len())),
            3 => {
                for _ in 0..1 + rng.below(32) {
                    out.push(rng.byte());
                }
            }
            4 if out.len() > 4 => {
                let at = rng.below(out.len() - 4);
                let v = *rng.pick(&[0u32, 1, 2, 3, 8, 16, 56, 64, 247, 263, 65_535, u32::MAX]);
                out[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            5 if out.len() > 8 => {
                let at = rng.below(out.len() - 8);
                let v = *rng.pick(&[
                    0u64,
                    1,
                    8,
                    16,
                    64,
                    232,
                    TEXT_VADDR,
                    DATA_VADDR,
                    STACK_BASE,
                    HEAP_BASE,
                    INPUT_BASE,
                    16 * 1024 * 1024,
                    u64::MAX / 2,
                    u64::MAX - 7,
                    u64::MAX,
                ]);
                out[at..at + 8].copy_from_slice(&v.to_le_bytes());
            }
            6 if out.len() > 16 && out.len() < 8192 => {
                let at = rng.below(out.len() - 8);
                let len = 1 + rng.below(64.min(out.len() - at));
                let chunk: Vec<u8> = out[at..at + len].to_vec();
                let insert_at = rng.below(out.len());
                for (j, b) in chunk.into_iter().enumerate() {
                    out.insert(insert_at + j, b);
                }
            }
            _ if out.len() > 16 => {
                let at = rng.below(out.len() - 8);
                let len = 1 + rng.below(64.min(out.len() - at));
                out.drain(at..at + len);
            }
            _ => {}
        }
    }
    out
}

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

// ------------------------------------------------------------ ELF fuzz

#[derive(Clone, Copy)]
struct Ph {
    ty: u32,
    flags: u32,
    off: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

fn build_elf(phs: &[Ph], entry: u64, file_len: usize) -> Vec<u8> {
    let phoff = 64usize;
    let mut b = vec![0u8; file_len.max(phoff + phs.len() * 56)];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&247u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&entry.to_le_bytes());
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[48..52].copy_from_slice(&3u32.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&(phs.len() as u16).to_le_bytes());
    for (i, ph) in phs.iter().enumerate() {
        let at = phoff + i * 56;
        b[at..at + 4].copy_from_slice(&ph.ty.to_le_bytes());
        b[at + 4..at + 8].copy_from_slice(&ph.flags.to_le_bytes());
        b[at + 8..at + 16].copy_from_slice(&ph.off.to_le_bytes());
        b[at + 16..at + 24].copy_from_slice(&ph.vaddr.to_le_bytes());
        b[at + 32..at + 40].copy_from_slice(&ph.filesz.to_le_bytes());
        b[at + 40..at + 48].copy_from_slice(&ph.memsz.to_le_bytes());
        b[at + 48..at + 56].copy_from_slice(&ph.align.to_le_bytes());
    }
    b
}

fn put_u64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn put_i64(b: &mut [u8], at: usize, v: i64) {
    put_u64(b, at, v as u64);
}
fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Valid dynamic ELF: text RX (mov r0,0; exit), data RW 256 bytes
/// holding a 1-entry relocation table at +0, the relocation place
/// at +64 (value = TEXT), and PT_DYNAMIC entries at +128.
/// Returns (bytes, text_off, data_off).
fn dynamic_elf() -> (Vec<u8>, usize, usize) {
    let text_off = 64 + 3 * 56; // 232
    let data_off = text_off + 16; // 248
    let phs = [
        Ph {
            ty: 1,
            flags: PF_R | PF_X,
            off: text_off as u64,
            vaddr: TEXT_VADDR,
            filesz: 16,
            memsz: 16,
            align: 8,
        },
        Ph {
            ty: 1,
            flags: PF_R | PF_W,
            off: data_off as u64,
            vaddr: DATA_VADDR,
            filesz: 256,
            memsz: 256,
            align: 8,
        },
        Ph {
            ty: 2,
            flags: PF_R,
            off: (data_off + 128) as u64,
            vaddr: DATA_VADDR + 128,
            filesz: 96,
            memsz: 96,
            align: 8,
        },
    ];
    let mut b = build_elf(&phs, TEXT_VADDR, data_off + 256);
    let text = [encode_raw(0xb7, 0, 0, 0, 0), encode_raw(0x95, 0, 0, 0, 0)];
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    // Relocation table: r_offset = DATA+64, r_info = type 8, sym 0.
    put_u64(&mut b, data_off, DATA_VADDR + 64);
    put_u64(&mut b, data_off + 8, 8);
    // Place value: TEXT_VADDR.
    put_u64(&mut b, data_off + 64, TEXT_VADDR);
    // Dynamic entries: DT_REL, DT_RELSZ, DT_RELENT, DT_RELCOUNT,
    // DT_FLAGS=DF_BIND_NOW, DT_NULL.
    let dyn_at = data_off + 128;
    for (i, (tag, val)) in [
        (17i64, DATA_VADDR),
        (18, 16),
        (19, 16),
        (0x6fff_fffa, 1),
        (30, 8),
        (0, 0),
    ]
    .iter()
    .enumerate()
    {
        put_i64(&mut b, dyn_at + i * 16, *tag);
        put_u64(&mut b, dyn_at + i * 16 + 8, *val);
    }
    (b, text_off, data_off)
}

#[derive(Default, Clone, Copy, Debug)]
struct ElfStats {
    rejected: usize,
    validated: usize,
    loaded: usize,
    ran_ok: usize,
    ran_err: usize,
}

fn check_elf_case(bytes: &[u8], seed: u64, iter: usize) -> ElfStats {
    let mut stats = ElfStats::default();
    let ctx = format!("seed={seed:#x} iter={iter} len={}", bytes.len());
    let validated = guarded("validate_elf", seed, iter, || validate_elf(bytes));
    assert_eq!(
        validated,
        guarded("validate_elf#2", seed, iter, || validate_elf(bytes)),
        "{ctx}"
    );
    let info = match validated {
        Err(e) => {
            stats.rejected += 1;
            let loaded = guarded("Program::from_elf", seed, iter, || Program::from_elf(bytes));
            assert_eq!(
                loaded.unwrap_err(),
                e,
                "from_elf must reject as validate_elf {ctx}"
            );
            return stats;
        }
        Ok(info) => info,
    };
    stats.validated += 1;
    assert!(
        info.sbpf_version <= 3 && matches!(info.machine, 247 | 263),
        "{ctx}"
    );
    assert_eq!(info.entry % 8, 0, "unaligned entry accepted {ctx}");
    let entry_seg = &info.segments[info.entry_segment];
    assert!(entry_seg.executable(), "entry segment not executable {ctx}");
    assert!(
        info.entry >= entry_seg.vaddr && info.entry < entry_seg.vaddr + entry_seg.memsz,
        "entry outside entry segment {ctx}"
    );
    let mut total: u64 = 0;
    for seg in &info.segments {
        assert_eq!(seg.flags & !(PF_R | PF_W | PF_X), 0, "unknown flags {ctx}");
        assert!(!(seg.writable() && seg.executable()), "W+X accepted {ctx}");
        assert!(seg.filesz <= seg.memsz, "filesz>memsz {ctx}");
        assert!(seg.memsz <= MAX_SEGMENT_MEMSZ, "segment over cap {ctx}");
        total += seg.memsz;
        assert!(
            seg.vaddr.checked_add(seg.memsz).is_some(),
            "vaddr overflow {ctx}"
        );
        assert!(
            seg.offset
                .checked_add(seg.filesz)
                .is_some_and(|e| e <= bytes.len() as u64),
            "segment file range outside file {ctx}"
        );
        if seg.executable() {
            assert!(
                seg.filesz > 0 && seg.filesz == seg.memsz && seg.filesz % 8 == 0,
                "{ctx}"
            );
        }
        if seg.memsz > 0 {
            for (base, len) in [
                (STACK_BASE, MAX_SEGMENT_MEMSZ),
                (HEAP_BASE, MAX_SEGMENT_MEMSZ),
                (INPUT_BASE, MAX_INPUT_LEN as u64),
            ] {
                assert!(
                    !ranges_overlap(seg.vaddr, seg.vaddr + seg.memsz, base, base + len),
                    "segment overlaps reserved range {ctx}"
                );
            }
        }
    }
    assert!(total <= MAX_TOTAL_MEMSZ, "total memsz over cap {ctx}");
    for i in 0..info.segments.len() {
        for j in (i + 1)..info.segments.len() {
            let (a, b) = (&info.segments[i], &info.segments[j]);
            if a.memsz > 0 && b.memsz > 0 {
                assert!(
                    !ranges_overlap(a.vaddr, a.vaddr + a.memsz, b.vaddr, b.vaddr + b.memsz),
                    "overlapping load ranges accepted {ctx}"
                );
            }
        }
    }
    for reloc in &info.relocations {
        assert_eq!(reloc.offset % 8, 0, "unaligned reloc {ctx}");
        assert!(
            info.segments.iter().any(|s| !s.executable()
                && reloc.offset >= s.vaddr
                && reloc.offset + 8 <= s.vaddr + s.memsz),
            "reloc place outside non-exec segment {ctx}"
        );
        assert!(
            reloc.value == 0
                || info
                    .segments
                    .iter()
                    .any(|s| reloc.value >= s.vaddr && reloc.value < s.vaddr + s.memsz),
            "reloc target outside segments {ctx}"
        );
    }
    let loaded = guarded("Program::from_elf", seed, iter, || Program::from_elf(bytes));
    let program = match loaded {
        Err(e) => {
            assert!(
                matches!(
                    e,
                    SbpfError::TruncatedInstruction
                        | SbpfError::UnsupportedOpcode(_)
                        | SbpfError::BadRegister(_)
                        | SbpfError::BadJumpTarget { .. }
                        | SbpfError::EntryNotExecutable { .. }
                        | SbpfError::TextTooLarge
                ),
                "validated ELF failed load with non-decode error {e:?} {ctx}"
            );
            return stats;
        }
        Ok(p) => p,
    };
    stats.loaded += 1;
    assert_eq!(program.info(), &info, "{ctx}");
    let config = Config {
        compute_limit: 2_000,
        stack_size: 4096,
        stack_frame_size: 256,
        max_call_depth: 8,
        heap_size: 4096,
        writable_input: false,
    };
    if program.setup_bytes(0, &config) > 1 << 18 {
        return stats;
    }
    let r1 = guarded("run", seed, iter, || program.run(&[], &config));
    let r2 = guarded("run#2", seed, iter, || program.run(&[], &config));
    match (&r1, &r2) {
        (Ok(a), Ok(b)) => {
            assert_eq!(a.return_value, b.return_value, "{ctx}");
            assert_eq!(a.compute_used, b.compute_used, "{ctx}");
            assert!(a.compute_used <= config.compute_limit, "{ctx}");
            stats.ran_ok += 1;
        }
        (Err(a), Err(b)) => {
            assert_eq!(a, b, "run error diverged {ctx}");
            stats.ran_err += 1;
        }
        _ => panic!("run result diverged {ctx}"),
    }
    stats
}

#[test]
fn elf_dynamic_mutations_fail_closed() {
    let seed = 0x9f17_e1f0u64;
    let (base, _text_off, _data_off) = dynamic_elf();
    let sanity = check_elf_case(&base, seed, usize::MAX);
    assert_eq!(
        (sanity.validated, sanity.loaded, sanity.ran_ok),
        (1, 1, 1),
        "fixture must load+run"
    );
    let info = validate_elf(&base).unwrap();
    assert_eq!(info.relocations.len(), 1);
    assert_eq!(info.relocations[0].offset, DATA_VADDR + 64);
    assert_eq!(info.relocations[0].value, TEXT_VADDR);

    let mut total = ElfStats::default();
    for len in 0..base.len() {
        let s = check_elf_case(&base[..len], seed, len);
        assert_eq!(s.rejected, 1, "prefix len={len} not rejected");
        total.rejected += s.rejected;
    }
    for offset in 0..base.len() {
        let mut m = base.clone();
        m[offset] ^= 0xff;
        let s = check_elf_case(&m, seed, 10_000 + offset);
        total.rejected += s.rejected;
        total.validated += s.validated;
        total.loaded += s.loaded;
        total.ran_ok += s.ran_ok;
        total.ran_err += s.ran_err;
    }
    // Seeded structural mutations + structured field corruption:
    // phdr fields, dynamic tags/values, relocation fields get
    // extreme values at their exact offsets.
    let field_offsets: Vec<usize> = {
        let mut v = vec![16, 18, 20, 24, 32, 48, 52, 54, 56];
        for i in 0..3 {
            for f in [0, 4, 8, 16, 24, 32, 40, 48] {
                v.push(64 + i * 56 + f);
            }
        }
        v
    };
    let mut rng = Rng::new(seed);
    let mut seeded = ElfStats::default();
    for iter in 0..3_000usize {
        let mut m = mutate(&mut rng, &base);
        if m.len() >= base.len() && rng.below(2) == 0 {
            // Corrupt 1-3 structured fields in an intact-length image.
            for _ in 0..1 + rng.below(3) {
                match rng.below(3) {
                    0 => {
                        let at = *rng.pick(&field_offsets);
                        if at + 8 <= m.len() {
                            let v = *rng.pick(&[
                                0u64,
                                1,
                                2,
                                3,
                                7,
                                8,
                                16,
                                56,
                                64,
                                96,
                                232,
                                248,
                                504,
                                TEXT_VADDR,
                                DATA_VADDR,
                                STACK_BASE,
                                HEAP_BASE,
                                INPUT_BASE,
                                MAX_SEGMENT_MEMSZ,
                                MAX_SEGMENT_MEMSZ + 8,
                                u64::MAX - 7,
                                u64::MAX,
                            ]);
                            put_u64(&mut m, at, v);
                        }
                    }
                    1 => {
                        // Dynamic tag/value at data+128.
                        let at = 248 + 128 + rng.below(6) * 16 + rng.below(2) * 8;
                        let v = *rng.pick(&[
                            0u64,
                            1,
                            7,
                            8,
                            17,
                            18,
                            19,
                            24,
                            30,
                            0x6fff_fffa,
                            DATA_VADDR,
                            TEXT_VADDR,
                            u64::MAX,
                        ]);
                        put_u64(&mut m, at, v);
                    }
                    _ => {
                        // Relocation offset/info/place value.
                        let at = *rng.pick(&[248usize, 256, 248 + 64]);
                        let v = *rng.pick(&[
                            0u64,
                            8,
                            9,
                            DATA_VADDR,
                            DATA_VADDR + 1,
                            DATA_VADDR + 64,
                            DATA_VADDR + 128,
                            TEXT_VADDR,
                            STACK_BASE,
                            u64::MAX - 7,
                        ]);
                        put_u64(&mut m, at, v);
                    }
                }
            }
        }
        let s = check_elf_case(&m, seed, 100_000 + iter);
        seeded.rejected += s.rejected;
        seeded.validated += s.validated;
        seeded.loaded += s.loaded;
        seeded.ran_ok += s.ran_ok;
        seeded.ran_err += s.ran_err;
    }
    eprintln!(
        "pf17 elf: flips+prefix rejected={} validated={} loaded={} seeded={seeded:?}",
        total.rejected, total.validated, total.loaded
    );
    assert!(
        total.rejected > 400 && seeded.rejected > 1_500,
        "{total:?} {seeded:?}"
    );
    assert!(seeded.loaded > 50, "accept path under-exercised {seeded:?}");
}

#[test]
fn elf_targeted_malformed_table() {
    let (base, _t, data_off) = dynamic_elf();
    let dyn_at = data_off + 128;
    // Each mutation must be rejected (never accepted, never panic).
    type ElfMutation = Box<dyn Fn(&mut Vec<u8>)>;
    let cases: Vec<(&str, ElfMutation)> = vec![
        ("bad magic", Box::new(|b| b[0] = 0)),
        ("bad class", Box::new(|b| b[4] = 1)),
        ("big endian", Box::new(|b| b[5] = 2)),
        ("sbpf version 4", Box::new(|b| put_u32(b, 48, 4))),
        (
            "phnum 0",
            Box::new(|b| b[56..58].copy_from_slice(&0u16.to_le_bytes())),
        ),
        (
            "phnum 65",
            Box::new(|b| b[56..58].copy_from_slice(&65u16.to_le_bytes())),
        ),
        ("phoff overflow", Box::new(|b| put_u64(b, 32, u64::MAX - 7))),
        ("phoff inside ehdr", Box::new(|b| put_u64(b, 32, 8))),
        (
            "entry unaligned",
            Box::new(|b| put_u64(b, 24, TEXT_VADDR + 1)),
        ),
        ("entry in data", Box::new(|b| put_u64(b, 24, DATA_VADDR))),
        (
            "entry past text",
            Box::new(|b| put_u64(b, 24, TEXT_VADDR + 16)),
        ),
        // Text phdr at 64: flags +4, off +8, vaddr +16, filesz +32, memsz +40.
        ("text W+X", Box::new(|b| put_u32(b, 68, PF_R | PF_W | PF_X))),
        (
            "text unknown flag",
            Box::new(|b| put_u32(b, 68, PF_R | PF_X | 0x8000)),
        ),
        ("text filesz>memsz", Box::new(|b| put_u64(b, 64 + 32, 24))),
        ("text memsz!=filesz", Box::new(|b| put_u64(b, 64 + 40, 24))),
        (
            "text filesz unaligned",
            Box::new(|b| {
                put_u64(b, 64 + 32, 12);
                put_u64(b, 64 + 40, 12);
            }),
        ),
        (
            "data memsz over cap",
            Box::new(|b| put_u64(b, 120 + 40, MAX_SEGMENT_MEMSZ + 8)),
        ),
        (
            "data file range past EOF",
            Box::new(|b| put_u64(b, 120 + 8, 4096)),
        ),
        (
            "data vaddr overflow",
            Box::new(|b| put_u64(b, 120 + 16, u64::MAX - 7)),
        ),
        (
            "data overlaps text vaddr",
            Box::new(|b| put_u64(b, 120 + 16, TEXT_VADDR)),
        ),
        (
            "data overlaps stack reserved",
            Box::new(|b| put_u64(b, 120 + 16, STACK_BASE - 8)),
        ),
        (
            "data overlaps heap reserved",
            Box::new(|b| put_u64(b, 120 + 16, HEAP_BASE)),
        ),
        (
            "data overlaps input reserved",
            Box::new(|b| put_u64(b, 120 + 16, INPUT_BASE + 8)),
        ),
        ("data bad align", Box::new(|b| put_u64(b, 120 + 48, 3))),
        ("unknown phdr type", Box::new(|b| put_u32(b, 176, 6))),
        // PT_DYNAMIC phdr at 176.
        (
            "dynamic executable",
            Box::new(|b| put_u32(b, 180, PF_R | PF_X)),
        ),
        ("dynamic not readable", Box::new(|b| put_u32(b, 180, PF_W))),
        (
            "dynamic memsz!=filesz",
            Box::new(|b| put_u64(b, 176 + 40, 112)),
        ),
        (
            "dynamic vaddr incongruent",
            Box::new(move |b| put_u64(b, 176 + 16, DATA_VADDR + 136)),
        ),
        (
            "dynamic size not multiple of 16",
            Box::new(|b| {
                put_u64(b, 176 + 32, 88);
                put_u64(b, 176 + 40, 88);
            }),
        ),
        // Dynamic entries.
        ("DT_NEEDED", Box::new(move |b| put_i64(b, dyn_at, 1))),
        ("DT_RELA", Box::new(move |b| put_i64(b, dyn_at, 7))),
        (
            "duplicate DT_REL",
            Box::new(move |b| put_i64(b, dyn_at + 16, 17)),
        ),
        (
            "entry after DT_NULL",
            Box::new(move |b| {
                put_i64(b, dyn_at + 64, 0);
                put_u64(b, dyn_at + 72, 0);
            }),
        ),
        ("no DT_NULL", Box::new(move |b| put_i64(b, dyn_at + 80, 24))),
        (
            "DT_NULL nonzero value",
            Box::new(move |b| put_u64(b, dyn_at + 88, 1)),
        ),
        (
            "DT_RELCOUNT mismatch",
            Box::new(move |b| put_u64(b, dyn_at + 56, 2)),
        ),
        (
            "DT_FLAGS bad bit",
            Box::new(move |b| put_u64(b, dyn_at + 72, 0x10)),
        ),
        (
            "DT_RELENT not 16",
            Box::new(move |b| put_u64(b, dyn_at + 40, 24)),
        ),
        (
            "DT_RELSZ not multiple of 16",
            Box::new(move |b| put_u64(b, dyn_at + 24, 24)),
        ),
        (
            "DT_REL outside segments",
            Box::new(move |b| put_u64(b, dyn_at + 8, STACK_BASE)),
        ),
        // Relocation entry + place.
        (
            "reloc type not relative",
            Box::new(move |b| put_u64(b, data_off + 8, 1)),
        ),
        (
            "reloc sym nonzero",
            Box::new(move |b| put_u64(b, data_off + 8, (1u64 << 32) | 8)),
        ),
        (
            "reloc place unaligned",
            Box::new(move |b| put_u64(b, data_off, DATA_VADDR + 65)),
        ),
        (
            "reloc place in text",
            Box::new(move |b| put_u64(b, data_off, TEXT_VADDR)),
        ),
        (
            "reloc place aliases table",
            Box::new(move |b| put_u64(b, data_off, DATA_VADDR)),
        ),
        (
            "reloc place aliases dynamic",
            Box::new(move |b| put_u64(b, data_off, DATA_VADDR + 128)),
        ),
        (
            "reloc place outside",
            Box::new(move |b| put_u64(b, data_off, STACK_BASE)),
        ),
        (
            "reloc target outside",
            Box::new(move |b| put_u64(b, data_off + 64, STACK_BASE)),
        ),
        (
            "reloc count over cap",
            Box::new(move |b| {
                put_u64(b, dyn_at + 24, 16 * 100_001);
                put_u64(b, dyn_at + 56, 100_001);
            }),
        ),
        (
            "DT_REL aliases dynamic entries",
            Box::new(move |b| put_u64(b, dyn_at + 8, DATA_VADDR + 128)),
        ),
        (
            "DT_REL table overlaps dynamic tail",
            Box::new(move |b| {
                put_u64(b, dyn_at + 8, DATA_VADDR + 112);
                put_u64(b, dyn_at + 24, 32);
                put_u64(b, dyn_at + 56, 2);
            }),
        ),
    ];
    for (name, mutate_case) in &cases {
        let mut m = base.clone();
        mutate_case(&mut m);
        let result = guarded("validate_elf targeted", 0x9f17_e1f0, 0, || validate_elf(&m));
        assert!(result.is_err(), "malformed ELF accepted: {name}");
        assert!(
            Program::from_elf(&m).is_err(),
            "malformed ELF loaded: {name}"
        );
    }
    eprintln!(
        "pf17 elf targeted: {} malformed cases rejected",
        cases.len()
    );

    // Entry pointing at the second slot of a wide instruction:
    // validate_elf cannot know, from_elf must reject.
    let mut wide = text_elf(&[
        encode_raw(0x18, 0, 0, 0, 0),
        encode_raw(0x00, 0, 0, 0, 0),
        encode_raw(0x95, 0, 0, 0, 0),
    ]);
    put_u64(&mut wide, 24, TEXT_VADDR + 8);
    assert!(
        Program::from_elf(&wide).is_err(),
        "entry at wide-second loaded"
    );
    // Boundary accepts: segment ending exactly at STACK_BASE, and a
    // single segment claiming the full memsz cap from a tiny file
    // (validate only — templates are priced by setup_bytes at run).
    let phs = [
        Ph {
            ty: 1,
            flags: PF_R | PF_X,
            off: 176,
            vaddr: TEXT_VADDR,
            filesz: 16,
            memsz: 16,
            align: 8,
        },
        Ph {
            ty: 1,
            flags: PF_R | PF_W,
            off: 192,
            vaddr: STACK_BASE - 256,
            filesz: 0,
            memsz: 256,
            align: 8,
        },
    ];
    let mut b = build_elf(&phs, TEXT_VADDR, 256);
    b[176..184].copy_from_slice(&encode_raw(0xb7, 0, 0, 0, 0));
    b[184..192].copy_from_slice(&encode_raw(0x95, 0, 0, 0, 0));
    assert!(
        validate_elf(&b).is_ok(),
        "segment ending at STACK_BASE must accept"
    );
    let phs = [
        Ph {
            ty: 1,
            flags: PF_R | PF_X,
            off: 176,
            vaddr: TEXT_VADDR,
            filesz: 16,
            memsz: 16,
            align: 8,
        },
        Ph {
            ty: 1,
            flags: PF_R | PF_W,
            off: 192,
            vaddr: DATA_VADDR,
            filesz: 0,
            memsz: MAX_SEGMENT_MEMSZ - 16,
            align: 8,
        },
    ];
    let b2 = build_elf(&phs, TEXT_VADDR, 256);
    assert!(validate_elf(&b2).is_ok(), "total memsz at cap must accept");
    // Two segments whose memsz sum exceeds the total cap: reject
    // from the header alone, no allocation against the claim.
    let phs = [
        Ph {
            ty: 1,
            flags: PF_R | PF_X,
            off: 232,
            vaddr: TEXT_VADDR,
            filesz: 16,
            memsz: 16,
            align: 8,
        },
        Ph {
            ty: 1,
            flags: PF_R | PF_W,
            off: 248,
            vaddr: DATA_VADDR,
            filesz: 0,
            memsz: MAX_SEGMENT_MEMSZ - 16,
            align: 8,
        },
        Ph {
            ty: 1,
            flags: PF_R | PF_W,
            off: 248,
            vaddr: DATA_VADDR + MAX_SEGMENT_MEMSZ,
            filesz: 0,
            memsz: 16,
            align: 8,
        },
    ];
    let b3 = build_elf(&phs, TEXT_VADDR, 256);
    assert_eq!(validate_elf(&b3), Err(SbpfError::SegmentTooLarge));
}

// --------------------------------------------------------- syscall fuzz

const RO_VADDR: u64 = DATA_VADDR + 0x1_0000;
const WO_VADDR: u64 = DATA_VADDR + 0x2_0000;
const RX_VADDR: u64 = DATA_VADDR + 0x3_0000;

fn regs(args: [u64; 5]) -> [u64; 11] {
    let mut r = [0u64; 11];
    r[1..6].copy_from_slice(&args);
    r
}

fn put_mem(memory: &mut Memory, addr: u64, bytes: &[u8]) {
    // Host-side setup through read_bytes/write on 8-byte chunks;
    // addresses used here are 8-aligned RW.
    for (i, chunk) in bytes.chunks(8).enumerate() {
        let at = addr + (i * 8) as u64;
        let mut buf = memory.read_bytes(at, 8).unwrap();
        buf[..chunk.len()].copy_from_slice(chunk);
        memory
            .write(at, 8, u64::from_le_bytes(buf.try_into().unwrap()))
            .unwrap();
    }
}

/// RW heap (8192) + RO + write-only + RX regions, with descriptor
/// table, sibling meta, and clock sysvar id planted in RW.
fn syscall_memory() -> Memory {
    let mut rw: Vec<u8> = (0..8192).map(|i| (i * 31 + 7) as u8).collect();
    rw[1024..1056].copy_from_slice(&CLOCK_SYSVAR_ID);
    rw[2048..2056].copy_from_slice(&3u64.to_le_bytes()); // sibling data_len
    rw[2056..2064].copy_from_slice(&1u64.to_le_bytes()); // sibling accounts_len
    let descriptors: [(u64, u64); 4] = [
        (HEAP_BASE, 512),
        (RO_VADDR, 512),
        (HEAP_BASE + 64, 32),
        (0, 0),
    ];
    for (i, (ptr, len)) in descriptors.iter().enumerate() {
        let at = 4096 + i * 16;
        rw[at..at + 8].copy_from_slice(&ptr.to_le_bytes());
        rw[at + 8..at + 16].copy_from_slice(&len.to_le_bytes());
    }
    Memory::new(vec![
        MemoryRegion {
            base: HEAP_BASE,
            data: rw,
            permissions: Permissions::READ_WRITE,
        },
        MemoryRegion {
            base: RO_VADDR,
            data: vec![0xa5; 4096],
            permissions: Permissions::READ_ONLY,
        },
        MemoryRegion {
            base: WO_VADDR,
            data: vec![0x5a; 4096],
            permissions: Permissions {
                readable: false,
                writable: true,
                executable: false,
            },
        },
        MemoryRegion {
            base: RX_VADDR,
            data: vec![0x3c; 4096],
            permissions: Permissions::READ_EXEC,
        },
    ])
    .unwrap()
}

fn supplied_handler() -> BuiltinSyscalls {
    let mut h = BuiltinSyscalls::with_clock(ClockSysvar {
        slot: 42,
        epoch_start_timestamp: 1,
        epoch: 2,
        leader_schedule_epoch: 3,
        unix_timestamp: 4,
    });
    h.set_program_id([7u8; 32]);
    h.set_rent_sysvar(RentSysvar::default());
    h.set_epoch_schedule(EpochScheduleSysvar {
        slots_per_epoch: 432_000,
        leader_schedule_slot_offset: 0,
        warmup: false,
        first_normal_epoch: 0,
        first_normal_slot: 0,
    });
    h.set_last_restart_slot(99);
    h.set_epoch_rewards(EpochRewardsSysvar::default());
    h.set_fees_sysvar(FeesSysvar {
        lamports_per_signature: 5_000,
    });
    h.set_processed_sibling_instructions(vec![ProcessedSiblingInstruction {
        program_id: [9u8; 32],
        data: vec![1, 2, 3],
        accounts: vec![SiblingAccountMeta {
            pubkey: [8u8; 32],
            is_signer: true,
            is_writable: false,
        }],
    }])
    .unwrap();
    h.set_epoch_stakes(vec![([7u8; 32], 100), ([9u8; 32], 250)])
        .unwrap();
    h.seed_return_data([7u8; 32], b"pf17-return").unwrap();
    h
}

const NON_CRYPTO_SYSCALLS: [u32; 26] = [
    SYSCALL_ABORT,
    SYSCALL_SOL_PANIC,
    SYSCALL_SOL_LOG,
    SYSCALL_SOL_LOG_64,
    SYSCALL_SOL_LOG_COMPUTE_UNITS,
    SYSCALL_SOL_MEMCPY,
    SYSCALL_SOL_MEMMOVE,
    SYSCALL_SOL_MEMSET,
    SYSCALL_SOL_MEMCMP,
    SYSCALL_SOL_GET_CLOCK_SYSVAR,
    SYSCALL_SOL_INVOKE_SIGNED_C,
    SYSCALL_SOL_INVOKE_SIGNED_RUST,
    SYSCALL_SOL_SET_RETURN_DATA,
    SYSCALL_SOL_GET_RETURN_DATA,
    SYSCALL_SOL_LOG_PUBKEY,
    SYSCALL_SOL_LOG_DATA,
    SYSCALL_SOL_GET_RENT_SYSVAR,
    SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR,
    SYSCALL_SOL_GET_LAST_RESTART_SLOT,
    SYSCALL_SOL_GET_FEES_SYSVAR,
    SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR,
    SYSCALL_SOL_GET_SYSVAR,
    SYSCALL_SOL_ALLOC_FREE,
    SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
    SYSCALL_SOL_GET_EPOCH_STAKE,
    SYSCALL_SOL_REMAINING_COMPUTE_UNITS,
];

#[test]
fn syscall_argument_fuzz_fail_closed() {
    let seed = 0x9f17_57cau64;
    let ptrs: [u64; 24] = [
        0,
        1,
        8,
        HEAP_BASE,
        HEAP_BASE + 1,
        HEAP_BASE + 64,
        HEAP_BASE + 1024,
        HEAP_BASE + 2048,
        HEAP_BASE + 4096,
        HEAP_BASE + 8160,
        HEAP_BASE + 8192,
        HEAP_BASE - 8,
        RO_VADDR,
        RO_VADDR + 4064,
        WO_VADDR,
        RX_VADDR,
        STACK_BASE,
        INPUT_BASE,
        DATA_VADDR,
        u64::MAX,
        u64::MAX - 7,
        u64::MAX - 31,
        0xdead_0000,
        HEAP_BASE + 8192 - 32,
    ];
    let lens: [u64; 20] = [
        0,
        1,
        3,
        8,
        16,
        17,
        32,
        33,
        40,
        81,
        256,
        257,
        512,
        1024,
        1025,
        4096,
        16_384,
        MAX_MEM_OP_BYTES,
        MAX_MEM_OP_BYTES + 1,
        u64::MAX,
    ];
    let template_memory = syscall_memory();
    let template_handler = supplied_handler();
    let mut rng = Rng::new(seed);
    let (mut ok_count, mut err_count, mut quote_err_count) = (0usize, 0usize, 0usize);
    for iter in 0..6_000usize {
        let hash = *rng.pick(&NON_CRYPTO_SYSCALLS);
        // Bias: half the cases draw every register from the
        // pointer/length pools, half use near-valid shapes.
        let args: [u64; 5] = if iter % 2 == 0 {
            [
                *rng.pick(&ptrs),
                *rng.pick(&lens),
                *rng.pick(&lens),
                *rng.pick(&ptrs),
                *rng.pick(&lens),
            ]
        } else {
            [
                *rng.pick(&ptrs),
                *rng.pick(&ptrs),
                *rng.pick(&lens),
                *rng.pick(&ptrs),
                *rng.pick(&ptrs),
            ]
        };
        let mut handler = template_handler.clone();
        let mut memory = template_memory.clone();
        let before_regions: Vec<(u64, Vec<u8>)> = memory
            .regions()
            .iter()
            .map(|r| (r.base, r.data.clone()))
            .collect();
        let before_logs: Vec<LogEntry> = handler.logs().to_vec();
        let before_return = handler.return_data().map(|(id, d)| (*id, d.to_vec()));
        let quote = guarded("syscall_compute_cost", seed, iter, || {
            handler.syscall_compute_cost(hash, &regs(args), &memory)
        });
        if let Ok(cost) = quote {
            assert!(
                cost <= MAX_MEM_OP_BYTES + 2_000,
                "quote over cap hash={hash:#x} cost={cost} seed={seed:#x} iter={iter}"
            );
        }
        let mut dispatch_regs = regs(args);
        let result = guarded("syscall", seed, iter, || {
            handler.syscall(hash, &mut dispatch_regs, &mut memory)
        });
        let ctx = format!("hash={hash:#x} args={args:?} seed={seed:#x} iter={iter}");
        match (&quote, &result) {
            (Err(q), Err(d)) => {
                quote_err_count += 1;
                assert_eq!(q, d, "quote error must reproduce at dispatch {ctx}");
            }
            (Err(q), Ok(_)) => panic!("quote rejected {q:?} but dispatch succeeded {ctx}"),
            _ => {}
        }
        match result {
            Err(_) => {
                err_count += 1;
                let after: Vec<(u64, Vec<u8>)> = memory
                    .regions()
                    .iter()
                    .map(|r| (r.base, r.data.clone()))
                    .collect();
                assert_eq!(after, before_regions, "failed syscall wrote memory {ctx}");
                assert_eq!(
                    handler.logs(),
                    before_logs.as_slice(),
                    "failed syscall logged {ctx}"
                );
                assert_eq!(
                    handler.return_data().map(|(id, d)| (*id, d.to_vec())),
                    before_return,
                    "failed syscall changed return data {ctx}"
                );
            }
            Ok(value) => {
                ok_count += 1;
                for region in memory.regions() {
                    if !region.permissions.writable {
                        let before = &before_regions
                            .iter()
                            .find(|(b, _)| *b == region.base)
                            .unwrap()
                            .1;
                        assert_eq!(&region.data, before, "syscall wrote read-only region {ctx}");
                    }
                }
                assert!(handler.logs().len() <= MAX_LOG_ENTRIES, "{ctx}");
                if hash == SYSCALL_SOL_GET_SYSVAR && (value == 1 || value == 2) {
                    let after: Vec<(u64, Vec<u8>)> = memory
                        .regions()
                        .iter()
                        .map(|r| (r.base, r.data.clone()))
                        .collect();
                    assert_eq!(
                        after, before_regions,
                        "graceful get_sysvar code wrote {ctx}"
                    );
                }
                if hash == SYSCALL_SOL_ALLOC_FREE {
                    assert!(
                        value == 0 || (HEAP_BASE..HEAP_BASE + 8192).contains(&value),
                        "alloc returned outside heap {value:#x} {ctx}"
                    );
                }
            }
        }
    }
    // Unknown hashes: exactly UnknownSyscall, quote 0, no writes.
    // Crypto hashes and implemented hashes are skipped.
    let known: Vec<u32> = NON_CRYPTO_SYSCALLS
        .iter()
        .copied()
        .chain([
            SYSCALL_SOL_SHA256,
            SYSCALL_SOL_SHA512,
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
            SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS,
            SYSCALL_SOL_CURVE_VALIDATE_POINT,
            SYSCALL_SOL_GET_STACK_HEIGHT,
        ])
        .chain(UNIMPLEMENTED_CANONICAL_SYSCALLS.iter().map(|(h, _)| *h))
        .collect();
    let mut unknown = 0usize;
    for iter in 0..2_000usize {
        let hash = rng.next() as u32;
        if known.contains(&hash) {
            continue;
        }
        unknown += 1;
        let mut handler = template_handler.clone();
        let mut memory = template_memory.clone();
        let before = memory.clone();
        assert_eq!(
            handler.syscall_compute_cost(hash, &regs([0; 5]), &memory),
            Ok(0)
        );
        assert_eq!(
            guarded("unknown syscall", seed, iter, || handler.syscall(
                hash,
                &mut regs([0; 5]),
                &mut memory
            )),
            Err(SbpfError::UnknownSyscall { hash })
        );
        assert_eq!(memory, before);
    }
    eprintln!(
        "pf17 syscall fuzz: ok={ok_count} err={err_count} quote_err={quote_err_count} unknown={unknown}"
    );
    assert!(ok_count > 200 && err_count > 2_000 && unknown > 1_900);
}

#[test]
fn syscall_cap_boundaries_exact() {
    // (hash, args with len slot, syscall name, cap) — len is placed
    // per-ABI below; cap+1 and u64::MAX with dead pointers must be
    // SyscallArgumentTooLarge from both quote and dispatch.
    let dead = 0xdead_0000u64;
    let cases: [(u32, [u64; 5], &str, u64, usize); 10] = [
        (
            SYSCALL_SOL_LOG,
            [dead, 0, 0, 0, 0],
            "sol_log_",
            MAX_LOG_MESSAGE_BYTES,
            1,
        ),
        (
            SYSCALL_SOL_PANIC,
            [dead, 0, 0, 0, 0],
            "sol_panic_",
            MAX_PANIC_FILE_BYTES,
            1,
        ),
        (
            SYSCALL_SOL_MEMCPY,
            [dead, dead, 0, 0, 0],
            "sol_memcpy_",
            MAX_MEM_OP_BYTES,
            2,
        ),
        (
            SYSCALL_SOL_MEMMOVE,
            [dead, dead, 0, 0, 0],
            "sol_memmove_",
            MAX_MEM_OP_BYTES,
            2,
        ),
        (
            SYSCALL_SOL_MEMSET,
            [dead, 0x41, 0, 0, 0],
            "sol_memset_",
            MAX_MEM_OP_BYTES,
            2,
        ),
        (
            SYSCALL_SOL_MEMCMP,
            [dead, dead, 0, 0, dead],
            "sol_memcmp_",
            MAX_MEM_OP_BYTES,
            2,
        ),
        (
            SYSCALL_SOL_SET_RETURN_DATA,
            [dead, 0, 0, 0, 0],
            "sol_set_return_data",
            MAX_RETURN_DATA as u64,
            1,
        ),
        (
            SYSCALL_SOL_GET_RETURN_DATA,
            [dead, 0, dead, 0, 0],
            "sol_get_return_data",
            MAX_MEM_OP_BYTES,
            1,
        ),
        (
            SYSCALL_SOL_GET_SYSVAR,
            [dead, dead, 0, 0, 0],
            "sol_get_sysvar",
            MAX_MEM_OP_BYTES,
            3,
        ),
        (
            SYSCALL_SOL_LOG_DATA,
            [dead, 0, 0, 0, 0],
            "sol_log_data",
            MAX_LOG_DATA_SLICES,
            1,
        ),
    ];
    for (hash, base_args, name, cap, len_index) in cases {
        for len in [cap + 1, u64::MAX] {
            let mut args = base_args;
            args[len_index] = len;
            let mut handler = supplied_handler();
            let mut memory = syscall_memory();
            let before = memory.clone();
            let expected = SbpfError::SyscallArgumentTooLarge {
                syscall: name,
                len,
                max: cap,
            };
            assert_eq!(
                handler.syscall_compute_cost(hash, &regs(args), &memory),
                Err(expected.clone()),
                "{name} quote len={len}"
            );
            assert_eq!(
                handler.syscall(hash, &mut regs(args), &mut memory),
                Err(expected),
                "{name} dispatch len={len}"
            );
            assert_eq!(memory, before, "{name} cap rejection wrote");
        }
    }
    // At-cap successes / graceful outcomes with valid buffers.
    let mut handler = supplied_handler();
    let mut memory = syscall_memory();
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_LOG,
            &mut regs([HEAP_BASE, MAX_LOG_MESSAGE_BYTES, 0, 0, 0]),
            &mut memory
        ),
        Ok(0)
    );
    assert_eq!(handler.logs().len(), 1);
    // Panic at cap: GuestPanic carrying exactly cap file bytes.
    match handler.syscall(
        SYSCALL_SOL_PANIC,
        &mut regs([HEAP_BASE, MAX_PANIC_FILE_BYTES, 7, 9, 0]),
        &mut memory,
    ) {
        Err(SbpfError::GuestPanic {
            file,
            line: 7,
            column: 9,
        }) => {
            assert_eq!(file.len(), MAX_PANIC_FILE_BYTES as usize)
        }
        other => panic!("panic at cap: {other:?}"),
    }
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_SET_RETURN_DATA,
            &mut regs([HEAP_BASE, MAX_RETURN_DATA as u64, 0, 0, 0]),
            &mut memory
        ),
        Ok(0)
    );
    // get_sysvar at cap length, offset beyond data: graceful 1.
    let mut big = Memory::new(vec![MemoryRegion {
        base: HEAP_BASE,
        data: vec![0u8; (MAX_MEM_OP_BYTES as usize) + 4096],
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap();
    put_mem(&mut big, HEAP_BASE, &CLOCK_SYSVAR_ID);
    let mut handler = supplied_handler();
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_GET_SYSVAR,
            &mut regs([HEAP_BASE, HEAP_BASE + 4096, 40, MAX_MEM_OP_BYTES, 0]),
            &mut big
        ),
        Ok(1)
    );
    // Offset+len overflow: pinned abort, no write.
    let before = big.clone();
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_GET_SYSVAR,
            &mut regs([HEAP_BASE, HEAP_BASE + 4096, u64::MAX, 1, 0]),
            &mut big
        ),
        Err(SbpfError::AddressOverflow)
    );
    assert_eq!(big, before);
    // Memset/memcpy at the 1 MiB cap succeed and are fully written.
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_MEMSET,
            &mut regs([HEAP_BASE + 4096, 0x41, MAX_MEM_OP_BYTES, 0, 0]),
            &mut big
        ),
        Ok(0)
    );
    assert!(
        big.read_bytes(HEAP_BASE + 4096, MAX_MEM_OP_BYTES as usize)
            .unwrap()
            .iter()
            .all(|b| *b == 0x41)
    );
    // log_data: total exactly at cap succeeds, cap+1 rejects at quote.
    let mut handler = supplied_handler();
    let mut memory = syscall_memory();
    let desc_at = HEAP_BASE + 4096;
    for i in 0..32u64 {
        put_mem(&mut memory, desc_at + i * 16, &HEAP_BASE.to_le_bytes());
        put_mem(&mut memory, desc_at + i * 16 + 8, &512u64.to_le_bytes());
    }
    assert_eq!(32 * 512, MAX_LOG_DATA_TOTAL_BYTES);
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_LOG_DATA,
            &mut regs([desc_at, MAX_LOG_DATA_SLICES, 0, 0, 0]),
            &mut memory
        ),
        Ok(0)
    );
    put_mem(&mut memory, desc_at + 8, &513u64.to_le_bytes());
    let mut handler = supplied_handler();
    assert!(matches!(
        handler.syscall_compute_cost(
            SYSCALL_SOL_LOG_DATA,
            &regs([desc_at, MAX_LOG_DATA_SLICES, 0, 0, 0]),
            &memory
        ),
        Err(SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_log_data",
            ..
        })
    ));
    // Log capture caps: entries and accounted bytes, never truncation.
    let mut handler = supplied_handler();
    let mut memory = syscall_memory();
    for _ in 0..MAX_LOG_ENTRIES {
        handler
            .syscall(SYSCALL_SOL_LOG_64, &mut regs([1, 2, 3, 4, 5]), &mut memory)
            .unwrap();
    }
    assert_eq!(
        handler.syscall(SYSCALL_SOL_LOG_64, &mut regs([1, 2, 3, 4, 5]), &mut memory),
        Err(SbpfError::LogCaptureFull)
    );
    assert_eq!(handler.logs().len(), MAX_LOG_ENTRIES);
    // Compile-time pin: the entry cap can never exceed the byte cap.
    const { assert!(MAX_LOG_ENTRIES * 40 <= MAX_LOG_TOTAL_BYTES) };
    // Alloc: huge size / free / no-fit all return 0 at base quote.
    let mut handler = supplied_handler();
    let mut memory = syscall_memory();
    for args in [
        [u64::MAX, 0, 0, 0, 0],
        [8193, 0, 0, 0, 0],
        [u64::MAX, HEAP_BASE, 0, 0, 0],
    ] {
        assert_eq!(
            handler.syscall_compute_cost(SYSCALL_SOL_ALLOC_FREE, &regs(args), &memory),
            Ok(10)
        );
        assert_eq!(
            handler.syscall(SYSCALL_SOL_ALLOC_FREE, &mut regs(args), &mut memory),
            Ok(0)
        );
    }
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_ALLOC_FREE,
            &mut regs([8192, 0, 0, 0, 0]),
            &mut memory
        ),
        Ok(HEAP_BASE)
    );
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_ALLOC_FREE,
            &mut regs([8, 0, 0, 0, 0]),
            &mut memory
        ),
        Ok(0),
        "heap exhausted"
    );
}

// ------------------------------------------------------------- CPI fuzz

const CALLER: [u8; 32] = [1u8; 32];
const CALLEE: [u8; 32] = [2u8; 32];
const ACCT_A: [u8; 32] = [3u8; 32];
const ACCT_B: [u8; 32] = [4u8; 32];

fn put_buf(buf: &mut [u8], at: usize, bytes: &[u8]) {
    buf[at..at + bytes.len()].copy_from_slice(bytes);
}
fn put_buf_u64(buf: &mut [u8], at: usize, v: u64) {
    put_buf(buf, at, &v.to_le_bytes());
}

/// C-ABI invoke buffer at DATA_VADDR (8192 bytes): instruction
/// struct, program id, two metas (A signer+writable, B readonly),
/// data, two account-infos, one signer seed set (2 seeds).
fn cpi_c_buffer() -> Vec<u8> {
    let mut b = vec![0u8; 8192];
    let p = |off: usize| DATA_VADDR + off as u64;
    // SolInstruction at 0: program_id, accounts, len, data, len.
    put_buf_u64(&mut b, 0, p(64));
    put_buf_u64(&mut b, 8, p(192));
    put_buf_u64(&mut b, 16, 2);
    put_buf_u64(&mut b, 24, p(256));
    put_buf_u64(&mut b, 32, 4);
    put_buf(&mut b, 64, &CALLEE);
    put_buf(&mut b, 128, &ACCT_A);
    put_buf(&mut b, 160, &ACCT_B);
    // Metas at 192: (key_ptr, writable, signer, padding).
    put_buf_u64(&mut b, 192, p(128));
    b[200] = 1;
    b[201] = 1;
    put_buf_u64(&mut b, 208, p(160));
    // Data at 256.
    put_buf(&mut b, 256, &[9, 8, 7, 6]);
    // Account-infos at 320, 56 bytes each.
    for (i, key_off) in [128usize, 160].iter().enumerate() {
        let at = 320 + i * 56;
        put_buf_u64(&mut b, at, p(*key_off));
        put_buf_u64(&mut b, at + 8, p(1024)); // lamports
        put_buf_u64(&mut b, at + 16, 0); // data_len
        put_buf_u64(&mut b, at + 24, p(2048)); // data
        put_buf_u64(&mut b, at + 32, p(3072)); // owner
        b[at + 48] = 1; // is_signer (guest claim, untrusted)
        b[at + 49] = 1; // is_writable (guest claim, untrusted)
    }
    // Signer seeds: outer at 448, inner descriptors at 480,
    // seed bytes at 544 ("pf17", [255]).
    put_buf_u64(&mut b, 448, p(480));
    put_buf_u64(&mut b, 456, 2);
    put_buf_u64(&mut b, 480, p(544));
    put_buf_u64(&mut b, 488, 4);
    put_buf_u64(&mut b, 496, p(552));
    put_buf_u64(&mut b, 504, 1);
    put_buf(&mut b, 544, b"pf17");
    b[552] = 255;
    b
}

fn cpi_c_regs() -> [u64; 11] {
    regs([DATA_VADDR, DATA_VADDR + 320, 2, DATA_VADDR + 448, 1])
}

/// Rust-ABI invoke buffer, same logical instruction.
fn cpi_rust_buffer() -> Vec<u8> {
    let mut b = vec![0u8; 8192];
    let p = |off: usize| DATA_VADDR + off as u64;
    // StableInstruction at 0: accounts vec, data vec, program id.
    put_buf_u64(&mut b, 0, p(128));
    put_buf_u64(&mut b, 8, 2); // cap
    put_buf_u64(&mut b, 16, 2); // len
    put_buf_u64(&mut b, 24, p(256));
    put_buf_u64(&mut b, 32, 4);
    put_buf_u64(&mut b, 40, 4);
    put_buf(&mut b, 48, &CALLEE);
    // AccountMeta 34 bytes at 128: pubkey, signer, writable.
    put_buf(&mut b, 128, &ACCT_A);
    b[160] = 1;
    b[161] = 1;
    put_buf(&mut b, 162, &ACCT_B);
    put_buf(&mut b, 256, &[9, 8, 7, 6]);
    // AccountInfo 48 bytes at 320: key ptr, flags at 40..42.
    for (i, key) in [ACCT_A, ACCT_B].iter().enumerate() {
        let at = 320 + i * 48;
        put_buf_u64(&mut b, at, p(1024 + i * 32));
        b[at + 40] = 1;
        b[at + 41] = 1;
        put_buf(&mut b, 1024 + i * 32, key);
    }
    put_buf_u64(&mut b, 448, p(480));
    put_buf_u64(&mut b, 456, 2);
    put_buf_u64(&mut b, 480, p(544));
    put_buf_u64(&mut b, 488, 4);
    put_buf_u64(&mut b, 496, p(552));
    put_buf_u64(&mut b, 504, 1);
    put_buf(&mut b, 544, b"pf17");
    b[552] = 255;
    b
}

fn cpi_memory(buf: Vec<u8>) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: DATA_VADDR,
        data: buf,
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

#[test]
fn cpi_account_meta_parse_fuzz() {
    let seed = 0x09f1_7c91u64;
    // Sanity + C/Rust equivalence on the same logical instruction.
    let c =
        parse_sol_invoke_signed_c_with_seeds(&cpi_memory(cpi_c_buffer()), &cpi_c_regs()).unwrap();
    let r = parse_sol_invoke_signed_rust(&cpi_memory(cpi_rust_buffer()), &cpi_c_regs()).unwrap();
    assert_eq!(c.instruction, r.instruction);
    assert_eq!(c.signer_seeds, r.signer_seeds);
    assert_eq!(c.instruction.program_id(), CALLEE);
    assert_eq!(c.instruction.accounts().len(), 2);
    assert!(c.account_info_buffers.is_some() && r.account_info_buffers.is_none());
    assert!(!c.protected_ranges.is_empty());

    let ptr_pool: [u64; 10] = [
        0,
        DATA_VADDR,
        DATA_VADDR + 320,
        DATA_VADDR + 448,
        DATA_VADDR + 8192 - 8,
        DATA_VADDR + 8192,
        DATA_VADDR - 8,
        STACK_BASE,
        u64::MAX - 7,
        0xdead_0000,
    ];
    let count_pool: [u64; 10] = [0, 1, 2, 3, 16, 17, 64, 65, 255, u64::MAX];
    let mut rng = Rng::new(seed);
    let (mut c_ok, mut r_ok, mut rejected) = (0usize, 0usize, 0usize);
    for iter in 0..4_000usize {
        let use_c = iter % 2 == 0;
        let base = if use_c {
            cpi_c_buffer()
        } else {
            cpi_rust_buffer()
        };
        let mut buf = mutate(&mut rng, &base);
        buf.resize(8192, 0);
        buf.truncate(8192);
        let memory = cpi_memory(buf);
        let mut call_regs = cpi_c_regs();
        if rng.below(2) == 0 {
            call_regs[1] = *rng.pick(&ptr_pool);
            call_regs[2] = *rng.pick(&ptr_pool);
            call_regs[3] = *rng.pick(&count_pool);
            call_regs[4] = *rng.pick(&ptr_pool);
            call_regs[5] = *rng.pick(&count_pool);
        }
        let parse = |memory: &Memory, call_regs: &[u64; 11]| {
            if use_c {
                parse_sol_invoke_signed_c_with_seeds(memory, call_regs)
            } else {
                parse_sol_invoke_signed_rust(memory, call_regs)
            }
        };
        let first = guarded("cpi parse", seed, iter, || parse(&memory, &call_regs));
        let second = guarded("cpi parse#2", seed, iter, || parse(&memory, &call_regs));
        assert_eq!(
            first, second,
            "cpi parse diverged seed={seed:#x} iter={iter}"
        );
        match first {
            Err(_) => rejected += 1,
            Ok(parsed) => {
                if use_c {
                    c_ok += 1
                } else {
                    r_ok += 1
                }
                assert!(parsed.instruction.accounts().len() <= MAX_CPI_ACCOUNTS);
                assert!(parsed.instruction.data().len() <= MAX_CPI_DATA_LEN);
                assert!(parsed.signer_seeds.len() <= MAX_CPI_SIGNERS);
                for seeds in &parsed.signer_seeds {
                    assert!(seeds.len() <= MAX_PDA_SEEDS);
                    for s in seeds {
                        assert!(s.len() <= MAX_PDA_SEED_LEN);
                    }
                }
                if let Some(buffers) = &parsed.account_info_buffers {
                    let keys: Vec<_> = buffers.iter().map(|b| b.key).collect();
                    for (i, key) in keys.iter().enumerate() {
                        assert!(!keys[..i].contains(key), "duplicate info key accepted");
                    }
                    for meta in parsed.instruction.accounts() {
                        assert!(
                            keys.contains(&meta.id),
                            "account missing from infos accepted"
                        );
                    }
                }
            }
        }
    }
    eprintln!("pf17 cpi parse fuzz: c_ok={c_ok} rust_ok={r_ok} rejected={rejected}");
    assert!(c_ok > 50 && r_ok > 50 && rejected > 1_000);
}

#[test]
fn cpi_malformed_meta_table() {
    // Flag bytes must be exactly 0/1 in both ABIs (metas + infos).
    for bad in [2u8, 0x80, 0xff] {
        let mut b = cpi_c_buffer();
        b[201] = bad; // C meta signer flag
        assert!(matches!(
            parse_sol_invoke_signed_c_with_seeds(&cpi_memory(b), &cpi_c_regs()),
            Err(SbpfError::CpiMalformedInstruction(_))
        ));
        let mut b = cpi_c_buffer();
        b[320 + 48] = bad; // C info signer flag
        assert!(parse_sol_invoke_signed_c_with_seeds(&cpi_memory(b), &cpi_c_regs()).is_err());
        let mut b = cpi_rust_buffer();
        b[160] = bad; // Rust meta signer flag
        assert!(parse_sol_invoke_signed_rust(&cpi_memory(b), &cpi_c_regs()).is_err());
        let mut b = cpi_rust_buffer();
        b[320 + 40] = bad; // Rust info signer flag
        assert!(parse_sol_invoke_signed_rust(&cpi_memory(b), &cpi_c_regs()).is_err());
    }
    // Count caps fire before dead pointers are dereferenced.
    let dead = 0xdead_0000u64;
    let mut b = cpi_c_buffer();
    put_buf_u64(&mut b, 16, (MAX_CPI_ACCOUNTS + 1) as u64);
    assert_eq!(
        parse_sol_invoke_signed_c_with_seeds(&cpi_memory(b), &cpi_c_regs()).unwrap_err(),
        SbpfError::CpiArgumentTooLarge {
            what: "accounts",
            len: 65,
            max: 64
        }
    );
    let mut b = cpi_c_buffer();
    put_buf_u64(&mut b, 32, (MAX_CPI_DATA_LEN + 1) as u64);
    assert_eq!(
        parse_sol_invoke_signed_c_with_seeds(&cpi_memory(b), &cpi_c_regs()).unwrap_err(),
        SbpfError::CpiArgumentTooLarge {
            what: "data",
            len: 10_241,
            max: 10_240
        }
    );
    let mut call_regs = cpi_c_regs();
    call_regs[3] = u64::MAX;
    assert_eq!(
        parse_sol_invoke_signed_c_with_seeds(&cpi_memory(cpi_c_buffer()), &call_regs).unwrap_err(),
        SbpfError::CpiArgumentTooLarge {
            what: "account_infos",
            len: u64::MAX,
            max: 64
        }
    );
    let mut call_regs = cpi_c_regs();
    call_regs[4] = dead;
    call_regs[5] = (MAX_CPI_SIGNERS + 1) as u64;
    assert_eq!(
        parse_sol_invoke_signed_c_with_seeds(&cpi_memory(cpi_c_buffer()), &call_regs).unwrap_err(),
        SbpfError::CpiArgumentTooLarge {
            what: "signer_seeds",
            len: 17,
            max: 16
        }
    );
    // Inner seed count / seed length caps.
    let mut b = cpi_c_buffer();
    put_buf_u64(&mut b, 456, (MAX_PDA_SEEDS + 1) as u64);
    assert_eq!(
        parse_sol_invoke_signed_c_with_seeds(&cpi_memory(b), &cpi_c_regs()).unwrap_err(),
        SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            len: 17,
            max: 16
        }
    );
    let mut b = cpi_c_buffer();
    put_buf_u64(&mut b, 488, (MAX_PDA_SEED_LEN + 1) as u64);
    assert_eq!(
        parse_sol_invoke_signed_c_with_seeds(&cpi_memory(b), &cpi_c_regs()).unwrap_err(),
        SbpfError::CpiArgumentTooLarge {
            what: "pda_seed_len",
            len: 33,
            max: 32
        }
    );
    // Duplicate info key / instruction account missing from infos.
    let mut b = cpi_c_buffer();
    put_buf_u64(&mut b, 320 + 56, DATA_VADDR + 128);
    assert!(matches!(
        parse_sol_invoke_signed_c_with_seeds(&cpi_memory(b), &cpi_c_regs()),
        Err(SbpfError::CpiMalformedInstruction(_))
    ));
    let mut call_regs = cpi_c_regs();
    call_regs[3] = 1; // only A in infos, B missing
    assert!(parse_sol_invoke_signed_c_with_seeds(&cpi_memory(cpi_c_buffer()), &call_regs).is_err());
    // Duplicate instruction metas are accepted (merged at invoke).
    let mut b = cpi_c_buffer();
    put_buf_u64(&mut b, 208, DATA_VADDR + 128);
    assert!(parse_sol_invoke_signed_c_with_seeds(&cpi_memory(b), &cpi_c_regs()).is_ok());
    // No-seeds convenience parser rejects supplied seeds untouched.
    assert_eq!(
        parse_sol_invoke_signed_c(&cpi_memory(cpi_c_buffer()), &cpi_c_regs()),
        Err(SbpfError::CpiSignerSeedsUnsupported)
    );
    // Rust StableVec cap < len malformed; huge cap never allocated.
    let mut b = cpi_rust_buffer();
    put_buf_u64(&mut b, 8, 1);
    assert!(parse_sol_invoke_signed_rust(&cpi_memory(b), &cpi_c_regs()).is_err());
    let mut b = cpi_rust_buffer();
    put_buf_u64(&mut b, 8, u64::MAX);
    put_buf_u64(&mut b, 32, u64::MAX);
    assert!(parse_sol_invoke_signed_rust(&cpi_memory(b), &cpi_c_regs()).is_ok());
    // Zero accounts/data/infos/seeds with null pointers: accepted.
    let mut b = cpi_c_buffer();
    put_buf_u64(&mut b, 8, 0);
    put_buf_u64(&mut b, 16, 0);
    put_buf_u64(&mut b, 24, 0);
    put_buf_u64(&mut b, 32, 0);
    let call_regs = regs([DATA_VADDR, 0, 0, 0, 0]);
    let parsed = parse_sol_invoke_signed_c_with_seeds(&cpi_memory(b), &call_regs).unwrap();
    assert!(parsed.instruction.accounts().is_empty() && parsed.instruction.data().is_empty());
}

fn ok_executor(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Ok(())
}

fn meta(id: [u8; 32], signer: bool, writable: bool) -> AccountMeta {
    AccountMeta {
        id,
        is_signer: signer,
        is_writable: writable,
    }
}

#[test]
fn cpi_privilege_ceiling_fuzz() {
    let seed = 0x9f17_9917u64;
    // Caller holds: A signer+writable, B readonly, C writable,
    // D signer+readonly. E is not held at all.
    let acct_c = [5u8; 32];
    let acct_d = [6u8; 32];
    let acct_e = [7u8; 32];
    let held = [
        meta(ACCT_A, true, true),
        meta(ACCT_B, false, false),
        meta(acct_c, false, true),
        meta(acct_d, true, false),
    ];
    let caller = CpiFrame::new(CALLER, held.to_vec()).unwrap();
    let mut accounts = AccountMap::new();
    for id in [ACCT_A, ACCT_B, acct_c, acct_d, acct_e] {
        accounts.insert(
            id,
            Account {
                lamports: 100,
                owner: CALLER,
                data: vec![1; 8],
                nonce: 0,
                version: 0,
            },
        );
    }
    let ids = [ACCT_A, ACCT_B, acct_c, acct_d, acct_e];
    let mut rng = Rng::new(seed);
    let (mut dispatched_ok, mut rejected) = (0usize, 0usize);
    for iter in 0..2_000usize {
        let n = rng.below(7);
        let metas: Vec<AccountMeta> = (0..n)
            .map(|_| meta(*rng.pick(&ids), rng.below(2) == 0, rng.below(2) == 0))
            .collect();
        // Independent merged-privilege model.
        let mut merged: Vec<AccountMeta> = Vec::new();
        for m in &metas {
            match merged.iter_mut().find(|x| x.id == m.id) {
                Some(existing) => {
                    existing.is_signer |= m.is_signer;
                    existing.is_writable |= m.is_writable;
                }
                None => merged.push(*m),
            }
        }
        let legal = merged.iter().all(|m| {
            held.iter()
                .find(|h| h.id == m.id)
                .is_some_and(|h| (!m.is_signer || h.is_signer) && (!m.is_writable || h.is_writable))
        });
        let mut engine = CpiEngine::new(accounts.clone(), 4).unwrap();
        engine.register_executor(CALLEE, ok_executor).unwrap();
        let before_accounts = engine.accounts().clone();
        let ix = CpiInstruction::new(CALLEE, metas, vec![1, 2, 3]).unwrap();
        let mut budget = SharedComputeBudget::new(1_000_000);
        let result = guarded("cpi invoke", seed, iter, || {
            engine.invoke(&caller, &ix, &mut budget)
        });
        if legal {
            let outcome = result.unwrap_or_else(|e| {
                panic!("legal invoke rejected {e:?} seed={seed:#x} iter={iter}")
            });
            dispatched_ok += 1;
            assert_eq!(engine.dispatched_invokes(), 1);
            assert_eq!(budget.used(), outcome.compute_charged);
            assert!(budget.used() <= budget.limit());
        } else {
            rejected += 1;
            assert!(
                matches!(
                    result,
                    Err(SbpfError::CpiAccountNotInCaller { .. })
                        | Err(SbpfError::CpiPrivilegeEscalation { .. })
                ),
                "escalating invoke not rejected as privilege failure: {result:?} seed={seed:#x} iter={iter}"
            );
            assert_eq!(engine.dispatched_invokes(), 0, "rejected invoke dispatched");
            assert_eq!(budget.used(), 0, "cheap privilege failure charged budget");
            assert_eq!(
                engine.accounts(),
                &before_accounts,
                "rejected invoke mutated accounts"
            );
        }
    }
    eprintln!("pf17 cpi privilege fuzz: ok={dispatched_ok} rejected={rejected}");
    assert!(dispatched_ok > 100 && rejected > 500);

    // PDA seeds mint signer only, only for the caller's own PDA.
    let (pda, bump) = find_program_address(&[b"pf17"], &CALLER).unwrap();
    let caller = CpiFrame::new(CALLER, vec![meta(pda, false, false)]).unwrap();
    let seeds = vec![vec![b"pf17".to_vec(), vec![bump]]];
    let mut engine = CpiEngine::new(AccountMap::new(), 4).unwrap();
    engine.register_executor(CALLEE, ok_executor).unwrap();
    let ix = CpiInstruction::new(CALLEE, vec![meta(pda, true, false)], vec![]).unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert!(
        engine
            .invoke_signed(&caller, &ix, &seeds, &mut budget)
            .is_ok(),
        "own PDA signer grant"
    );
    // Same seeds, writable escalation: never granted.
    let ix = CpiInstruction::new(CALLEE, vec![meta(pda, true, true)], vec![]).unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert!(matches!(
        engine.invoke_signed(&caller, &ix, &seeds, &mut budget),
        Err(SbpfError::CpiPrivilegeEscalation { writable: true, .. })
    ));
    // PDA of a different program: seeds derive under caller only.
    // Pick a seed whose derivation under the caller is also
    // off-curve, so the failure is the privilege check itself,
    // not an on-curve derivation error.
    let mut foreign_seed = b"pf17-foreign".to_vec();
    let (foreign_pda, foreign_bump) = loop {
        let (pda, bump) = find_program_address(&[&foreign_seed], &CALLEE).unwrap();
        if create_program_address(&[&foreign_seed, &[bump]], &CALLER).is_ok() {
            break (pda, bump);
        }
        foreign_seed.push(b'x');
    };
    let caller = CpiFrame::new(CALLER, vec![meta(foreign_pda, false, false)]).unwrap();
    let ix = CpiInstruction::new(CALLEE, vec![meta(foreign_pda, true, false)], vec![]).unwrap();
    let foreign_seeds = vec![vec![foreign_seed, vec![foreign_bump]]];
    let mut budget = SharedComputeBudget::new(1_000_000);
    let dispatched_before = engine.dispatched_invokes();
    assert!(matches!(
        engine.invoke_signed(&caller, &ix, &foreign_seeds, &mut budget),
        Err(SbpfError::CpiPrivilegeEscalation {
            signer: true,
            writable: false,
            ..
        })
    ));
    assert_eq!(engine.dispatched_invokes(), dispatched_before);
    // Split duplicates: signer on one entry, writable on another,
    // caller holds readonly signer — merged view must escalate.
    let caller = CpiFrame::new(CALLER, vec![meta(acct_d, true, false)]).unwrap();
    let ix = CpiInstruction::new(
        CALLEE,
        vec![meta(acct_d, true, false), meta(acct_d, false, true)],
        vec![],
    )
    .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert!(matches!(
        engine.invoke(&caller, &ix, &mut budget),
        Err(SbpfError::CpiPrivilegeEscalation { writable: true, .. })
    ));
}

// ------------------------------------------------------------ wire fuzz

fn wire_fixture() -> Vec<u8> {
    let header = HeaderV1 {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let config = TransactionConfigV1 {
        priority_fee_lamports: Some(5_000),
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: Some(64 * 1024),
        heap_size: Some(64 * 1024),
    };
    let addresses = [[1u8; 32], [2u8; 32], [3u8; 32]];
    let instructions = vec![
        InstructionV1 {
            program_account_index: 2,
            account_indices: vec![0, 1],
            data: vec![1, 2, 3],
        },
        InstructionV1 {
            program_account_index: 2,
            account_indices: vec![1, 1, 0],
            data: vec![],
        },
    ];
    let message =
        encode_v1_message(&header, &config, &[9u8; 32], &addresses, &instructions).unwrap();
    encode_v1_transaction_checked(&message, &[[7u8; 64]]).unwrap()
}

fn check_wire_message(msg: &shc_core::wire_v1::MessageV1, ctx: &str) {
    assert_eq!(msg.config_mask, msg.config.mask(), "{ctx}");
    assert!(
        msg.header.num_readonly_signed_accounts < msg.header.num_required_signatures,
        "{ctx}"
    );
    assert!(
        (msg.header.num_required_signatures as usize) <= MAX_V1_SIGNATURES,
        "{ctx}"
    );
    assert!(msg.addresses.len() <= MAX_V1_ADDRESSES, "{ctx}");
    assert!(
        !msg.instructions.is_empty() && msg.instructions.len() <= MAX_V1_INSTRUCTIONS,
        "{ctx}"
    );
    assert!(
        msg.addresses.len()
            >= msg.header.num_required_signatures as usize
                + msg.header.num_readonly_unsigned_accounts as usize,
        "{ctx}"
    );
    for (i, addr) in msg.addresses.iter().enumerate() {
        assert!(
            !msg.addresses[..i].contains(addr),
            "duplicate address accepted {ctx}"
        );
    }
    if let Some(heap) = msg.config.heap_size {
        assert!(
            (MIN_HEAP_SIZE_BYTES..=MAX_HEAP_SIZE_BYTES).contains(&heap) && heap % 1024 == 0,
            "{ctx}"
        );
    }
    for ix in &msg.instructions {
        assert!(
            (ix.program_account_index as usize) < msg.addresses.len(),
            "{ctx}"
        );
        for index in &ix.account_indices {
            assert!((*index as usize) < msg.addresses.len(), "{ctx}");
        }
    }
    assert_eq!(msg.fee_payer(), msg.addresses[0], "{ctx}");
    assert!(
        msg.is_signer_index(0) && msg.is_writable_index(0),
        "fee payer not writable signer {ctx}"
    );
    // Accepted messages re-encode byte-identically.
    let reencoded = encode_v1_message(
        &msg.header,
        &msg.config,
        &msg.lifetime_specifier,
        &msg.addresses,
        &msg.instructions,
    )
    .unwrap_or_else(|e| panic!("accepted message does not re-encode {e:?} {ctx}"));
    assert_eq!(reencoded, msg.message_bytes, "re-encode diverged {ctx}");
    assert!(msg.message_bytes.len() <= MAX_V1_TRANSACTION_BYTES, "{ctx}");
}

#[test]
fn wire_v1_sanitizer_fuzz() {
    let seed = 0x9f17_11e1u64;
    let base = wire_fixture();
    let tx = sanitize_v1_transaction(&base).unwrap();
    check_wire_message(&tx.message, "fixture");
    assert_eq!(tx.signatures.len(), 1);
    assert!(tx.is_consistent_with_signed_bytes());
    assert_eq!(detect_transaction_version(&base), Ok(DetectedVersion::V1));
    assert!(is_v1_transaction(&base));

    let mut rng = Rng::new(seed);
    let (mut tx_ok, mut msg_ok, mut rejected) = (0usize, 0usize, 0usize);
    let check =
        |bytes: &[u8], iter: usize, tx_ok: &mut usize, msg_ok: &mut usize, rejected: &mut usize| {
            let ctx = format!("seed={seed:#x} iter={iter} len={}", bytes.len());
            assert_eq!(
                is_v1_transaction(bytes),
                bytes.first() == Some(&0x81),
                "{ctx}"
            );
            let detected = guarded("detect_transaction_version", seed, iter, || {
                detect_transaction_version(bytes)
            });
            let tx_result = guarded("sanitize_v1_transaction", seed, iter, || {
                sanitize_v1_transaction(bytes)
            });
            let tx_result2 = guarded("sanitize_v1_transaction#2", seed, iter, || {
                sanitize_v1_transaction(bytes)
            });
            assert_eq!(tx_result, tx_result2, "sanitizer diverged {ctx}");
            match tx_result {
                Ok(tx) => {
                    *tx_ok += 1;
                    assert_eq!(detected, Ok(DetectedVersion::V1), "{ctx}");
                    assert_eq!(tx.wire_bytes, bytes, "{ctx}");
                    assert_eq!(
                        tx.signatures.len(),
                        tx.message.header.num_required_signatures as usize,
                        "{ctx}"
                    );
                    assert!(tx.is_consistent_with_signed_bytes(), "{ctx}");
                    check_wire_message(&tx.message, &ctx);
                    // Message part alone must sanitize as a message.
                    let msg = sanitize_v1_message(&tx.message.message_bytes).unwrap();
                    assert_eq!(msg, tx.message, "{ctx}");
                }
                Err(_) => *rejected += 1,
            }
            if let Ok(msg) = guarded("sanitize_v1_message", seed, iter, || {
                sanitize_v1_message(bytes)
            }) {
                *msg_ok += 1;
                assert_eq!(msg.message_bytes, bytes, "{ctx}");
                check_wire_message(&msg, &ctx);
            }
            if bytes.len() > MAX_V1_TRANSACTION_BYTES {
                assert_eq!(
                    sanitize_v1_transaction(bytes),
                    Err(V1Error::Oversized { len: bytes.len() }),
                    "{ctx}"
                );
            }
        };
    for len in 0..base.len() {
        let before = tx_ok;
        check(&base[..len], len, &mut tx_ok, &mut msg_ok, &mut rejected);
        assert_eq!(
            tx_ok, before,
            "proper prefix len={len} accepted as transaction"
        );
    }
    for offset in 0..base.len() {
        let mut m = base.clone();
        m[offset] ^= 0xff;
        check(&m, 10_000 + offset, &mut tx_ok, &mut msg_ok, &mut rejected);
    }
    for iter in 0..4_000usize {
        let m = mutate(&mut rng, &base);
        check(&m, 100_000 + iter, &mut tx_ok, &mut msg_ok, &mut rejected);
    }
    eprintln!("pf17 wire fuzz: tx_ok={tx_ok} msg_ok={msg_ok} rejected={rejected}");
    assert!(tx_ok > 20 && rejected > 3_000);

    // Encode-side fuzz: random parts, Ok must sanitize to itself.
    let mut encode_ok = 0usize;
    for iter in 0..2_000usize {
        let header = HeaderV1 {
            num_required_signatures: *rng.pick(&[0u8, 1, 2, 12, 13, 255]),
            num_readonly_signed_accounts: *rng.pick(&[0u8, 1, 12, 255]),
            num_readonly_unsigned_accounts: *rng.pick(&[0u8, 1, 2, 64, 255]),
        };
        let config = TransactionConfigV1 {
            priority_fee_lamports: if rng.below(2) == 0 {
                Some(rng.next())
            } else {
                None
            },
            compute_unit_limit: if rng.below(2) == 0 {
                Some(rng.next() as u32)
            } else {
                None
            },
            loaded_accounts_data_size_limit: if rng.below(2) == 0 {
                Some(rng.next() as u32)
            } else {
                None
            },
            heap_size: if rng.below(2) == 0 {
                Some(*rng.pick(&[
                    0u32,
                    1024,
                    32 * 1024,
                    33 * 1024,
                    256 * 1024,
                    257 * 1024,
                    u32::MAX,
                ]))
            } else {
                None
            },
        };
        let n_addr = *rng.pick(&[0usize, 1, 2, 3, 64, 65, 255, 256]);
        let addresses: Vec<[u8; 32]> = (0..n_addr).map(|i| [(i % 251) as u8; 32]).collect();
        let n_ix = *rng.pick(&[0usize, 1, 2, 64, 65, 256]);
        let instructions: Vec<InstructionV1> = (0..n_ix)
            .map(|_| InstructionV1 {
                program_account_index: rng.byte(),
                account_indices: (0..rng.below(6)).map(|_| rng.byte()).collect(),
                data: (0..rng.below(64)).map(|_| rng.byte()).collect(),
            })
            .collect();
        // Bias half the cases to a valid shape so the accept path
        // (and its round-trip) is exercised, not only rejections.
        let (header, config, addresses, instructions) = if iter % 2 == 0 {
            let config = TransactionConfigV1 {
                heap_size: config.heap_size.filter(|h| {
                    (MIN_HEAP_SIZE_BYTES..=MAX_HEAP_SIZE_BYTES).contains(h) && h % 1024 == 0
                }),
                ..config
            };
            let addresses = vec![[1u8; 32], [2u8; 32], [3u8; 32]];
            let instructions = vec![InstructionV1 {
                program_account_index: 2,
                account_indices: vec![0, 1, 1],
                data: (0..rng.below(128)).map(|_| rng.byte()).collect(),
            }];
            (
                HeaderV1 {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                config,
                addresses,
                instructions,
            )
        } else {
            (header, config, addresses, instructions)
        };
        let result = guarded("encode_v1_message", seed, iter, || {
            encode_v1_message(&header, &config, &[9u8; 32], &addresses, &instructions)
        });
        if let Ok(bytes) = result {
            encode_ok += 1;
            assert!(bytes.len() <= MAX_V1_TRANSACTION_BYTES);
            let msg = sanitize_v1_message(&bytes).unwrap();
            assert_eq!(msg.header, header);
            assert_eq!(msg.config, config);
            assert_eq!(msg.addresses, addresses);
            assert_eq!(msg.instructions, instructions);
            check_wire_message(&msg, "encode fuzz");
        }
    }
    eprintln!("pf17 wire encode fuzz: ok={encode_ok}");
    assert!(encode_ok > 20);
}

// -------------------------------------------------- resource exhaustion

fn text_elf(text: &[[u8; 8]]) -> Vec<u8> {
    let text_off = 64 + 56;
    let phs = [Ph {
        ty: 1,
        flags: PF_R | PF_X,
        off: text_off as u64,
        vaddr: TEXT_VADDR,
        filesz: (text.len() * 8) as u64,
        memsz: (text.len() * 8) as u64,
        align: 8,
    }];
    let mut b = build_elf(&phs, TEXT_VADDR, text_off + text.len() * 8);
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    b
}

fn lddw(dst: u8, imm: u64) -> [[u8; 8]; 2] {
    [
        encode_raw(0x18, dst, 0, 0, imm as u32 as i32),
        encode_raw(0x00, 0, 0, 0, (imm >> 32) as u32 as i32),
    ]
}

#[test]
fn cu_exhaustion_loops_terminate_inside_limit() {
    let small = Config {
        compute_limit: 1_000,
        stack_size: 4096,
        stack_frame_size: 256,
        max_call_depth: 8,
        heap_size: 32 * 1024,
        writable_input: false,
    };
    // Self-jump loop: exactly the limit is charged, then rejected.
    let prog = Program::from_elf(&text_elf(&[encode_raw(0x05, 0, 0, -1, 0)])).unwrap();
    let report = prog.run_with_syscalls_report(&[], &small, &mut BuiltinSyscalls::new());
    assert_eq!(
        report.result.unwrap_err(),
        SbpfError::ComputeLimitExceeded {
            limit: 1_000,
            used: 1_000
        }
    );
    assert_eq!(report.compute_used, 1_000);
    assert_eq!(report.instructions_executed, 1_000);

    // Syscall loop (sol_log_64_): log capture fills first, either
    // way the run terminates inside the limit with bounded logs.
    let prog = Program::from_elf(&text_elf(&[
        encode_raw(0x85, 0, 0, 0, SYSCALL_SOL_LOG_64 as i32),
        encode_raw(0x05, 0, 0, -2, 0),
    ]))
    .unwrap();
    let cfg = Config {
        compute_limit: 100_000,
        ..small
    };
    let report = prog.run_with_syscalls_report(&[], &cfg, &mut BuiltinSyscalls::new());
    assert!(report.result.is_err());
    assert!(report.compute_used <= cfg.compute_limit);
    assert!(report.logs.len() <= MAX_LOG_ENTRIES);

    // Memset loop over 4096 heap bytes: per-byte metering bounds
    // total host copying to roughly the compute limit.
    let mut text = Vec::new();
    text.extend(lddw(1, HEAP_BASE));
    text.push(encode_raw(0xb7, 2, 0, 0, 0x41)); // mov r2, 'A'
    text.push(encode_raw(0xb7, 3, 0, 0, 4096)); // mov r3, 4096
    text.push(encode_raw(0x85, 0, 0, 0, SYSCALL_SOL_MEMSET as i32));
    text.push(encode_raw(0x05, 0, 0, -2, 0)); // ja back to call
    let prog = Program::from_elf(&text_elf(&text)).unwrap();
    let report = prog.run_with_syscalls_report(&[], &cfg, &mut BuiltinSyscalls::new());
    assert!(matches!(
        report.result,
        Err(SbpfError::ComputeLimitExceeded { .. })
    ));
    assert!(report.compute_used <= cfg.compute_limit);
    assert!(
        report.instructions_executed < 1_000,
        "memset loop executed {} instructions",
        report.instructions_executed
    );

    // Alloc loop: heap exhausts (r0=0), base-cost iterations are
    // still bounded by the compute limit.
    let text = vec![
        encode_raw(0xb7, 1, 0, 0, 4096),
        encode_raw(0xb7, 2, 0, 0, 0),
        encode_raw(0x85, 0, 0, 0, SYSCALL_SOL_ALLOC_FREE as i32),
        encode_raw(0x05, 0, 0, -2, 0),
    ];
    let prog = Program::from_elf(&text_elf(&text)).unwrap();
    let report = prog.run_with_syscalls_report(&[], &cfg, &mut BuiltinSyscalls::new());
    assert!(matches!(
        report.result,
        Err(SbpfError::ComputeLimitExceeded { .. })
    ));
    assert!(report.compute_used <= cfg.compute_limit);

    // Recursive internal call: depth cap, not host stack growth.
    let prog = Program::from_elf(&text_elf(&[
        encode_raw(0x85, 0, 1, 0, -1), // call -1 (self)
        encode_raw(0x95, 0, 0, 0, 0),
    ]))
    .unwrap();
    let report = prog.run_with_syscalls_report(&[], &cfg, &mut BuiltinSyscalls::new());
    assert_eq!(
        report.result.unwrap_err(),
        SbpfError::CallDepthExceeded { max_depth: 8 }
    );
    assert!(report.compute_used <= cfg.compute_limit);

    // Repeated CPI invokes draw one shared budget to exhaustion.
    let caller = CpiFrame::new(CALLER, vec![meta(ACCT_A, true, true)]).unwrap();
    let mut engine = CpiEngine::new(AccountMap::new(), 4).unwrap();
    engine.register_executor(CALLEE, ok_executor).unwrap();
    let ix = CpiInstruction::new(
        CALLEE,
        vec![meta(ACCT_A, true, true)],
        vec![0u8; MAX_CPI_DATA_LEN],
    )
    .unwrap();
    let mut budget = SharedComputeBudget::new(100_000);
    let mut invokes = 0usize;
    loop {
        match engine.invoke(&caller, &ix, &mut budget) {
            Ok(_) => invokes += 1,
            Err(SbpfError::CpiComputeBudgetExceeded { .. }) => break,
            Err(e) => panic!("unexpected invoke error {e:?}"),
        }
        assert!(invokes < 1_000, "CPI budget never exhausted");
    }
    assert!(budget.used() <= budget.limit());
    assert_eq!(engine.dispatched_invokes(), invokes as u64);
    eprintln!(
        "pf17 cu loops: cpi invokes before budget exhaustion={invokes} used={}",
        budget.used()
    );
}

#[test]
fn memory_amplification_caps() {
    // Run setup cap: templates + max stack + max heap exceeds
    // MAX_SETUP_BYTES and is rejected before copying, compute 0.
    let prog = Program::from_elf(&text_elf(&[encode_raw(0x95, 0, 0, 0, 0)])).unwrap();
    let cfg = Config {
        compute_limit: 10_000,
        stack_size: MAX_SEGMENT_MEMSZ as usize,
        stack_frame_size: 256,
        max_call_depth: 8,
        heap_size: MAX_SEGMENT_MEMSZ as usize,
        writable_input: false,
    };
    assert!(prog.setup_bytes(0, &cfg) > MAX_SETUP_BYTES);
    let report = prog.run_with_syscalls_report(&[], &cfg, &mut BuiltinSyscalls::new());
    assert!(matches!(
        report.result,
        Err(SbpfError::SetupTooLarge { .. })
    ));
    assert_eq!(report.compute_used, 0);
    // Oversized stack/heap config rejected before allocation.
    let cfg = Config {
        stack_size: usize::MAX - 7,
        ..cfg
    };
    assert!(matches!(prog.run(&[], &cfg), Err(SbpfError::BadConfig(_))));
    // Input cap.
    let input = vec![0u8; MAX_INPUT_LEN + 1];
    assert_eq!(
        prog.run(&input, &Config::default()).unwrap_err(),
        SbpfError::InputTooLarge {
            len: MAX_INPUT_LEN + 1
        }
    );
    // Wire caps: oversized transaction and oversized encode parts
    // reject from lengths alone.
    let mut big_tx = wire_fixture();
    big_tx.resize(MAX_V1_TRANSACTION_BYTES + 1, 0);
    assert_eq!(
        sanitize_v1_transaction(&big_tx),
        Err(V1Error::Oversized {
            len: MAX_V1_TRANSACTION_BYTES + 1
        })
    );
    let header = HeaderV1 {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let huge_ix = vec![InstructionV1 {
        program_account_index: 2,
        account_indices: vec![0],
        data: vec![0u8; 70_000],
    }];
    assert!(
        encode_v1_message(
            &header,
            &TransactionConfigV1::default(),
            &[9u8; 32],
            &[[1u8; 32], [2u8; 32], [3u8; 32]],
            &huge_ix
        )
        .is_err()
    );
    assert!(
        encode_v1_transaction_checked(&vec![0u8; MAX_V1_TRANSACTION_BYTES], &[[0u8; 64]]).is_err()
    );
    // CPI instruction caps at construction.
    assert!(
        CpiInstruction::new(
            CALLEE,
            vec![meta(ACCT_A, false, false); MAX_CPI_ACCOUNTS + 1],
            vec![]
        )
        .is_err()
    );
    assert!(CpiInstruction::new(CALLEE, vec![], vec![0u8; MAX_CPI_DATA_LEN + 1]).is_err());
    assert!(
        CpiFrame::new(
            CALLER,
            vec![meta(ACCT_A, false, false); MAX_CPI_ACCOUNTS + 1]
        )
        .is_err()
    );
}
