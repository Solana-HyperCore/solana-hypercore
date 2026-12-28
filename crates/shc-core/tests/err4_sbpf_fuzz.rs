//! Seeded adversarial fuzz for the sBPF surface.
//!
//! Deterministic (xorshift64*, fixed seeds printed in every failure
//! context), public API only, no `src/` changes. Surfaces:
//!
//! 1. **ELF mutations** — every truncation prefix and every
//!    single-byte `^0xFF` flip of a valid two-segment program, plus
//!    seeded structural mutations (bit flips, field corruption with
//!    extreme u16/u32/u64 values, truncation/extension, chunk
//!    duplication/deletion). Anything `validate_elf` accepts must
//!    satisfy the loader invariants (no W+X, caps, entry inside an
//!    executable segment, no overlapping load ranges, relocations
//!    contained); anything it rejects must be rejected identically
//!    by `Program::from_elf`. Accepted programs are run twice under
//!    a small compute limit and must be deterministic, stay within
//!    the limit, and return with r10 restored.
//! 2. **Instruction decode mutations** — seeded slots biased to
//!    valid opcodes / register nibbles / extreme immediates.
//! 3. **Memory mutations** — seeded region sets (overflow bases,
//!    duplicates, overlaps, empty regions, random permissions)
//!    checked against an exact independent model for construction
//!    and for read/write/read_bytes, including that a failed op
//!    leaves every byte unchanged.
//! 4. **Syscall mutations** — known hashes, bit-flipped hashes and
//!    random hashes with pointer/length-biased mutated registers
//!    against permissioned scratch memory (RW/RO/write-only/none/
//!    RX/heap), for both an unsupplied-context handler and a fully
//!    supplied one. Fail-closed invariants: quote errors are
//!    reproduced exactly at dispatch; any dispatch error leaves
//!    memory, logs and the return-data slot byte-identical; success
//!    may only change writable regions; unknown hashes are exactly
//!    `UnknownSyscall`; unsupplied clock/sysvars/remaining-compute/
//!    epoch-stake are explicit errors, never fabricated values;
//!    CPI on the builtin handler is exactly `UnsupportedCpi`.
//! 5. **Guest syscall-hash mutations** — the same hashes reached
//!    through a real ELF `call` instruction.
//! 6. **`sol_get_epoch_stake` unsupplied** — seeded pointers,
//!    registers, memory shapes, guest runs and the CPI handler:
//!    always the explicit context error, never a fabricated 0 or
//!    total. Rejected `set_epoch_stakes` calls (duplicate, overflow,
//!    over-cap) leave the handler exactly as unsupplied/supplied as
//!    before; supplied lookups are checked against an exact model.
//!
//! Every API call under test runs inside `catch_unwind` with its
//! seed/iteration context, so a panic is reported as a fuzz failure
//! naming the case, not as an anonymous test abort. This file does
//! not claim Solana compute-unit parity or canonical coverage; it
//! pins fail-closed behaviour of this subset only.

use std::panic::{AssertUnwindSafe, catch_unwind};

use shc_core::rent_sysvar::{CLOCK_SYSVAR_ID, RENT_SYSVAR_ID, RentSysvar};
use shc_core::sbpf::{
    BuiltinSyscalls, ClockSysvar, Config, CpiEngine, CpiFrame, CpiSyscalls,
    EPOCH_SCHEDULE_SYSVAR_ID, EpochRewardsSysvar, EpochScheduleSysvar, HEAP_BASE, INPUT_BASE,
    Instruction, LogEntry, MAX_EPOCH_STAKE_VOTE_ACCOUNTS, MAX_LOG_ENTRIES, MAX_LOG_TOTAL_BYTES,
    MAX_RELOCATIONS, MAX_SEGMENT_MEMSZ, MAX_TOTAL_MEMSZ, Memory, MemoryRegion, Operand, PF_R, PF_W,
    PF_X, Permissions, ProcessedSiblingInstruction, Program, RunReport, STACK_BASE, SYSCALL_ABORT,
    SYSCALL_COST_GET_EPOCH_STAKE, SYSCALL_SOL_ALLOC_FREE, SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
    SYSCALL_SOL_CURVE_VALIDATE_POINT, SYSCALL_SOL_GET_CLOCK_SYSVAR,
    SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR, SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR,
    SYSCALL_SOL_GET_EPOCH_STAKE, SYSCALL_SOL_GET_LAST_RESTART_SLOT,
    SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION, SYSCALL_SOL_GET_RENT_SYSVAR,
    SYSCALL_SOL_GET_RETURN_DATA, SYSCALL_SOL_GET_STACK_HEIGHT, SYSCALL_SOL_GET_SYSVAR,
    SYSCALL_SOL_INVOKE_SIGNED_C, SYSCALL_SOL_INVOKE_SIGNED_RUST, SYSCALL_SOL_LOG,
    SYSCALL_SOL_LOG_64, SYSCALL_SOL_LOG_COMPUTE_UNITS, SYSCALL_SOL_LOG_DATA,
    SYSCALL_SOL_LOG_PUBKEY, SYSCALL_SOL_MEMCMP, SYSCALL_SOL_MEMCPY, SYSCALL_SOL_MEMMOVE,
    SYSCALL_SOL_MEMSET, SYSCALL_SOL_PANIC, SYSCALL_SOL_REMAINING_COMPUTE_UNITS,
    SYSCALL_SOL_SET_RETURN_DATA, SYSCALL_SOL_SHA256, SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS,
    SbpfError, SharedComputeBudget, SiblingAccountMeta, SyscallHandler, decode_instruction,
    encode_raw, validate_elf,
};
use shc_core::system_program::AccountMap;

const TEXT_VADDR: u64 = 0x1_0000_0000;
const DATA_VADDR: u64 = 0x1_8000_0000;
const RO_VADDR: u64 = DATA_VADDR + 0x1_0000;
const WO_VADDR: u64 = DATA_VADDR + 0x2_0000;
const NONE_VADDR: u64 = DATA_VADDR + 0x3_0000;
const RX_VADDR: u64 = DATA_VADDR + 0x4_0000;
const VOTE_A: [u8; 32] = [7u8; 32];
const VOTE_B: [u8; 32] = [9u8; 32];

const KNOWN_SYSCALLS: [u32; 30] = [
    SYSCALL_ABORT,
    SYSCALL_SOL_PANIC,
    SYSCALL_SOL_LOG,
    SYSCALL_SOL_LOG_64,
    SYSCALL_SOL_SHA256,
    SYSCALL_SOL_MEMCPY,
    SYSCALL_SOL_MEMMOVE,
    SYSCALL_SOL_MEMSET,
    SYSCALL_SOL_MEMCMP,
    SYSCALL_SOL_GET_CLOCK_SYSVAR,
    SYSCALL_SOL_INVOKE_SIGNED_C,
    SYSCALL_SOL_INVOKE_SIGNED_RUST,
    SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
    SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS,
    SYSCALL_SOL_SET_RETURN_DATA,
    SYSCALL_SOL_GET_RETURN_DATA,
    SYSCALL_SOL_LOG_PUBKEY,
    SYSCALL_SOL_LOG_DATA,
    SYSCALL_SOL_GET_RENT_SYSVAR,
    SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR,
    SYSCALL_SOL_GET_LAST_RESTART_SLOT,
    SYSCALL_SOL_REMAINING_COMPUTE_UNITS,
    SYSCALL_SOL_GET_STACK_HEIGHT,
    SYSCALL_SOL_ALLOC_FREE,
    SYSCALL_SOL_GET_SYSVAR,
    SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR,
    SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION,
    SYSCALL_SOL_CURVE_VALIDATE_POINT,
    SYSCALL_SOL_LOG_COMPUTE_UNITS,
    SYSCALL_SOL_GET_EPOCH_STAKE,
];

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
    fn chance(&mut self, num: usize, den: usize) -> bool {
        self.below(den) < num
    }
}

/// Run one API call; a panic becomes a failure naming the seeded case.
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

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Structural byte mutation: bit flips, structural byte sets,
/// truncation, extension, extreme length-field corruption at a
/// random offset, chunk duplication/deletion. Output stays small.
fn mutate(rng: &mut Rng, seed_bytes: &[u8]) -> Vec<u8> {
    let mut out = seed_bytes.to_vec();
    for _ in 0..1 + rng.below(4) {
        match rng.below(9) {
            0 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            1 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = *rng.pick(&[0u8, 1, 2, 3, 5, 6, 7, 0x7f, 0x80, 0xff]);
            }
            2 if out.len() > 1 => out.truncate(rng.below(out.len())),
            3 => {
                for _ in 0..1 + rng.below(32) {
                    out.push(rng.byte());
                }
            }
            4 if out.len() > 4 => {
                let at = rng.below(out.len() - 4);
                let v = *rng.pick(&[0u32, 1, 2, 3, 56, 64, 247, 263, 65_535, 1 << 24, u32::MAX]);
                out[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            5 if out.len() > 8 => {
                let at = rng.below(out.len() - 8);
                let v = *rng.pick(&[
                    0u64,
                    1,
                    8,
                    64,
                    176,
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
            6 if out.len() > 2 => {
                let at = rng.below(out.len() - 2);
                let v = *rng.pick(&[0u16, 1, 2, 3, 56, 64, 247, 263, u16::MAX]);
                out[at..at + 2].copy_from_slice(&v.to_le_bytes());
            }
            7 if out.len() > 16 && out.len() < 4096 => {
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

// ------------------------------------------------------- ELF fixtures

fn ins(opcode: u8, dst: u8, src: u8, offset: i16, imm: i32) -> [u8; 8] {
    encode_raw(opcode, dst, src, offset, imm)
}

/// 1024-byte data image shared by the ELF data segment and syscall
/// scratch: vote/program ids, sysvar ids, sibling meta, and a
/// descriptor table at +512 pointing back into the image.
fn base_data() -> Vec<u8> {
    let mut data: Vec<u8> = (0..1024).map(|i| (i * 31 + 7) as u8).collect();
    data[0..32].copy_from_slice(&VOTE_A);
    data[32..64].copy_from_slice(&VOTE_B);
    data[64..96].copy_from_slice(&EPOCH_SCHEDULE_SYSVAR_ID);
    data[96..128].copy_from_slice(&CLOCK_SYSVAR_ID);
    data[128..160].copy_from_slice(&RENT_SYSVAR_ID);
    // Sibling meta: data_len=3, accounts_len=1 (exact-match shape).
    data[256..264].copy_from_slice(&3u64.to_le_bytes());
    data[264..272].copy_from_slice(&1u64.to_le_bytes());
    let descriptors: [(u64, u64); 4] = [
        (DATA_VADDR, 16),
        (DATA_VADDR + 32, 32),
        (DATA_VADDR + 64, 16),
        (0, 0),
    ];
    for (i, (ptr, len)) in descriptors.iter().enumerate() {
        let at = 512 + i * 16;
        data[at..at + 8].copy_from_slice(&ptr.to_le_bytes());
        data[at + 8..at + 16].copy_from_slice(&len.to_le_bytes());
    }
    data
}

fn base_text() -> Vec<[u8; 8]> {
    vec![
        ins(0xb7, 0, 0, 0, 0),                        // mov64 r0, 0
        ins(0x18, 1, 0, 0, DATA_VADDR as u32 as i32), // lddw r1, DATA
        ins(0x00, 0, 0, 0, (DATA_VADDR >> 32) as i32),
        ins(0x85, 0, 0, 0, SYSCALL_SOL_LOG_PUBKEY as i32),
        ins(0x05, 0, 0, 1, 0), // ja +1 (skip abort)
        ins(0x85, 0, 0, 0, SYSCALL_ABORT as i32),
        ins(0x95, 0, 0, 0, 0), // exit
    ]
}

fn make_elf(text: &[[u8; 8]], data: &[u8]) -> Vec<u8> {
    let phoff = 64usize;
    let text_off = phoff + 2 * 56;
    let text_len = text.len() * 8;
    let data_off = text_off + text_len;
    let mut b = vec![0u8; data_off + data.len()];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1; // EV_CURRENT
    b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[18..20].copy_from_slice(&247u16.to_le_bytes()); // EM_BPF
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&TEXT_VADDR.to_le_bytes()); // e_entry
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[48..52].copy_from_slice(&3u32.to_le_bytes()); // sBPF v3
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&2u16.to_le_bytes());
    let phdr = |b: &mut [u8], at: usize, flags: u32, off: usize, vaddr: u64, len: usize| {
        b[at..at + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
        b[at + 8..at + 16].copy_from_slice(&(off as u64).to_le_bytes());
        b[at + 16..at + 24].copy_from_slice(&vaddr.to_le_bytes());
        b[at + 32..at + 40].copy_from_slice(&(len as u64).to_le_bytes());
        b[at + 40..at + 48].copy_from_slice(&(len as u64).to_le_bytes());
        b[at + 48..at + 56].copy_from_slice(&8u64.to_le_bytes());
    };
    phdr(&mut b, phoff, PF_R | PF_X, text_off, TEXT_VADDR, text_len);
    phdr(
        &mut b,
        phoff + 56,
        PF_R | PF_W,
        data_off,
        DATA_VADDR,
        data.len(),
    );
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    b[data_off..data_off + data.len()].copy_from_slice(data);
    b
}

fn small_config(writable_input: bool) -> Config {
    Config {
        compute_limit: 5_000,
        stack_size: 4096,
        stack_frame_size: 256,
        max_call_depth: 8,
        heap_size: 4096,
        writable_input,
    }
}

/// Run twice from clones of `template`; assert full determinism and
/// metering invariants. Returns the first report and its handler.
fn run_twice(
    program: &Program,
    input: &[u8],
    config: &Config,
    template: &BuiltinSyscalls,
    seed: u64,
    iter: usize,
) -> (RunReport, BuiltinSyscalls) {
    let mut h1 = template.clone();
    let r1 = guarded("run_with_syscalls_report", seed, iter, || {
        program.run_with_syscalls_report(input, config, &mut h1)
    });
    let mut h2 = template.clone();
    let r2 = guarded("run_with_syscalls_report#2", seed, iter, || {
        program.run_with_syscalls_report(input, config, &mut h2)
    });
    let ctx = format!("seed={seed:#x} iter={iter}");
    assert_eq!(r1.compute_used, r2.compute_used, "compute diverged {ctx}");
    assert_eq!(
        r1.instructions_executed, r2.instructions_executed,
        "executed diverged {ctx}"
    );
    assert_eq!(r1.logs, r2.logs, "logs diverged {ctx}");
    assert!(
        r1.compute_used <= config.compute_limit,
        "compute {} over limit {} {ctx}",
        r1.compute_used,
        config.compute_limit
    );
    assert!(
        r1.instructions_executed <= r1.compute_used,
        "executed {} > compute {} {ctx}",
        r1.instructions_executed,
        r1.compute_used
    );
    match (&r1.result, &r2.result) {
        (Ok(a), Ok(b)) => {
            assert_eq!(a.return_value, b.return_value, "{ctx}");
            assert_eq!(a.registers, b.registers, "{ctx}");
            assert_eq!(a.memory, b.memory, "{ctx}");
            assert_eq!(a.logs, b.logs, "{ctx}");
            assert_eq!(a.compute_used, r1.compute_used, "{ctx}");
            assert_eq!(a.instructions_executed, r1.instructions_executed, "{ctx}");
            assert_eq!(a.return_value, a.registers[0], "{ctx}");
            // Canonical stack: entry r10 is the top of the
            // first frame (STACK_BASE + stack_frame_size), not the
            // top of the whole stack region.
            assert_eq!(
                a.registers[10],
                STACK_BASE + config.stack_frame_size as u64,
                "r10 not restored {ctx}"
            );
            assert_eq!(a.logs, r1.logs, "{ctx}");
        }
        (Err(a), Err(b)) => assert_eq!(a, b, "error diverged {ctx}"),
        _ => panic!(
            "run result diverged {ctx}: {:?} vs {:?}",
            r1.result.is_ok(),
            r2.result.is_ok()
        ),
    }
    (r1, h1)
}

// ------------------------------------------------------------ ELF fuzz

#[derive(Default, Clone, Copy, Debug)]
struct ElfStats {
    rejected: usize,
    validated: usize,
    load_rejected: usize,
    loaded: usize,
    ran_ok: usize,
    ran_err: usize,
    skipped_run: usize,
}

impl ElfStats {
    fn add(&mut self, other: ElfStats) {
        self.rejected += other.rejected;
        self.validated += other.validated;
        self.load_rejected += other.load_rejected;
        self.loaded += other.loaded;
        self.ran_ok += other.ran_ok;
        self.ran_err += other.ran_err;
        self.skipped_run += other.skipped_run;
    }
}

/// One ELF case, whatever its provenance: validation invariants,
/// load classification, and (when setup is small) a deterministic
/// bounded run. Never panics; never accepts a W+X / over-cap /
/// overlapping / entry-outside-text image.
fn check_elf_case(bytes: &[u8], input: &[u8], config: &Config, seed: u64, iter: usize) -> ElfStats {
    let mut stats = ElfStats::default();
    let ctx = format!("seed={seed:#x} iter={iter} len={}", bytes.len());
    let validated = guarded("validate_elf", seed, iter, || validate_elf(bytes));
    let validated2 = guarded("validate_elf#2", seed, iter, || validate_elf(bytes));
    assert_eq!(validated, validated2, "validate_elf diverged {ctx}");
    let info = match validated {
        Err(e) => {
            stats.rejected += 1;
            let loaded = guarded("Program::from_elf", seed, iter, || Program::from_elf(bytes));
            assert_eq!(
                loaded.unwrap_err(),
                e,
                "from_elf must reject exactly as validate_elf {ctx}"
            );
            return stats;
        }
        Ok(info) => info,
    };
    stats.validated += 1;
    assert!(info.sbpf_version <= 3, "{ctx}");
    assert!(matches!(info.machine, 247 | 263), "{ctx}");
    assert_eq!(info.entry % 8, 0, "unaligned entry accepted {ctx}");
    assert!(info.entry_segment < info.segments.len(), "{ctx}");
    let entry_seg = &info.segments[info.entry_segment];
    assert!(entry_seg.executable(), "entry segment not executable {ctx}");
    assert!(
        info.entry >= entry_seg.vaddr && info.entry < entry_seg.vaddr + entry_seg.memsz,
        "entry outside entry segment {ctx}"
    );
    assert_eq!(
        info.entry_pc,
        ((info.entry - entry_seg.vaddr) / 8) as usize,
        "{ctx}"
    );
    let mut total_memsz: u64 = 0;
    for seg in &info.segments {
        assert_eq!(seg.flags & !(PF_R | PF_W | PF_X), 0, "unknown flags {ctx}");
        assert!(
            !(seg.writable() && seg.executable()),
            "W+X segment accepted {ctx}"
        );
        assert!(seg.filesz <= seg.memsz, "filesz>memsz accepted {ctx}");
        assert!(seg.memsz <= MAX_SEGMENT_MEMSZ, "segment over cap {ctx}");
        total_memsz += seg.memsz;
        assert!(
            seg.vaddr.checked_add(seg.memsz).is_some(),
            "vaddr overflow accepted {ctx}"
        );
        assert!(
            seg.offset
                .checked_add(seg.filesz)
                .is_some_and(|end| end <= bytes.len() as u64),
            "segment file range outside file {ctx}"
        );
        if seg.executable() {
            assert!(
                seg.filesz > 0 && seg.filesz == seg.memsz && seg.filesz % 8 == 0,
                "bad executable segment accepted {ctx}"
            );
        }
    }
    assert!(total_memsz <= MAX_TOTAL_MEMSZ, "total memsz over cap {ctx}");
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
    assert!(info.relocations.len() <= MAX_RELOCATIONS, "{ctx}");
    for reloc in &info.relocations {
        assert_eq!(reloc.offset % 8, 0, "unaligned relocation {ctx}");
        assert!(
            info.segments.iter().any(|s| !s.executable()
                && reloc.offset >= s.vaddr
                && reloc.offset + 8 <= s.vaddr + s.memsz),
            "relocation place outside non-exec segment {ctx}"
        );
        assert!(
            reloc.value == 0
                || info
                    .segments
                    .iter()
                    .any(|s| reloc.value >= s.vaddr && reloc.value < s.vaddr + s.memsz),
            "relocation target outside segments {ctx}"
        );
    }

    let loaded = guarded("Program::from_elf", seed, iter, || Program::from_elf(bytes));
    let loaded2 = guarded("Program::from_elf#2", seed, iter, || {
        Program::from_elf(bytes)
    });
    assert_eq!(loaded, loaded2, "from_elf diverged {ctx}");
    let program = match loaded {
        Err(e) => {
            stats.load_rejected += 1;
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
        Ok(program) => program,
    };
    stats.loaded += 1;
    assert_eq!(program.info(), &info, "{ctx}");
    assert_eq!(
        program.instructions().len() as u64,
        entry_seg.filesz / 8,
        "{ctx}"
    );
    assert!(info.entry_pc < program.instructions().len(), "{ctx}");
    assert_ne!(
        program.instructions()[info.entry_pc],
        Instruction::WideSecond,
        "entry on lddw second slot {ctx}"
    );
    for (pc, insn) in program.instructions().iter().enumerate() {
        if *insn == Instruction::WideSecond {
            assert!(
                pc > 0 && matches!(program.instructions()[pc - 1], Instruction::Lddw { .. }),
                "WideSecond not preceded by lddw at pc={pc} {ctx}"
            );
        }
    }
    // Do not materialise multi-MiB templates twice just to run a
    // mutated image; load acceptance is already pinned above.
    if program.setup_bytes(input.len(), config) > 1 << 18 {
        stats.skipped_run += 1;
        return stats;
    }
    let (report, _handler) =
        run_twice(&program, input, config, &BuiltinSyscalls::new(), seed, iter);
    if report.result.is_ok() {
        stats.ran_ok += 1;
    } else {
        stats.ran_err += 1;
    }
    stats
}

#[test]
fn elf_mutations_fail_closed_no_panic() {
    let seed = 0xe1f0_0001u64;
    let base = make_elf(&base_text(), &base_data());
    let config = small_config(false);
    let mut total = ElfStats::default();

    // Sanity: the unmutated fixture loads and runs clean.
    let sanity = check_elf_case(&base, &[], &config, seed, usize::MAX);
    assert_eq!(sanity.loaded, 1);
    assert_eq!(sanity.ran_ok, 1, "base fixture must run ok: {sanity:?}");
    total.add(sanity);

    // Every truncation prefix: the data segment ends at EOF, so
    // every proper prefix must be rejected, never partially loaded.
    for len in 0..base.len() {
        let stats = check_elf_case(&base[..len], &[], &config, seed, len);
        assert_eq!(stats.rejected, 1, "prefix len={len} was not rejected");
        total.add(stats);
    }

    // Every single-byte ^0xFF flip (header, phdrs, text, data).
    let mut flip_stats = ElfStats::default();
    for offset in 0..base.len() {
        let mut mutated = base.clone();
        mutated[offset] ^= 0xff;
        flip_stats.add(check_elf_case(
            &mutated,
            &[],
            &config,
            seed,
            10_000 + offset,
        ));
    }
    total.add(flip_stats);

    // Seeded structural mutations with seeded input / writability.
    let mut rng = Rng::new(seed);
    let mut seeded = ElfStats::default();
    for iter in 0..4_000usize {
        let mutated = mutate(&mut rng, &base);
        let input: Vec<u8> = (0..rng.below(65)).map(|_| rng.byte()).collect();
        let cfg = small_config(iter % 2 == 0);
        seeded.add(check_elf_case(&mutated, &input, &cfg, seed, 100_000 + iter));
    }
    total.add(seeded);
    eprintln!("elf fuzz: flips={flip_stats:?} seeded={seeded:?} total={total:?}");
    // Anti-vacuity: both acceptance and rejection, and both run
    // outcomes, must actually have been exercised.
    assert!(total.rejected > 1_000, "{total:?}");
    assert!(total.loaded > 500, "{total:?}");
    assert!(total.ran_ok > 200, "{total:?}");
    assert!(total.ran_err > 20, "{total:?}");
}

// --------------------------------------------------------- decode fuzz

fn check_decoded_registers(insn: &Instruction, ctx: &str) {
    let writable = |r: u8| assert!(r <= 9, "writable reg r{r} decoded {ctx}");
    let readable = |r: u8| assert!(r <= 10, "readable reg r{r} decoded {ctx}");
    let operand = |op: &Operand| {
        if let Operand::Reg(r) = op {
            readable(*r);
        }
    };
    match *insn {
        Instruction::Alu64 { dst, src, .. } | Instruction::Alu32 { dst, src, .. } => {
            writable(dst);
            operand(&src);
        }
        Instruction::ByteSwap { dst, width, .. } => {
            writable(dst);
            assert!(matches!(width, 16 | 32 | 64), "bad byteswap width {ctx}");
        }
        Instruction::Jump { dst, src, .. } | Instruction::Jump32 { dst, src, .. } => {
            readable(dst);
            operand(&src);
        }
        Instruction::CallX { dst } => readable(dst),
        Instruction::Atomic { dst, src, size, .. } => {
            readable(dst);
            readable(src);
            assert!(matches!(size.0, 4 | 8), "bad atomic size {ctx}");
        }
        Instruction::Load { dst, src, size, .. } => {
            writable(dst);
            readable(src);
            assert!(matches!(size.0, 1 | 2 | 4 | 8), "bad load size {ctx}");
        }
        Instruction::StoreReg { dst, src, size, .. } => {
            readable(dst);
            readable(src);
            assert!(matches!(size.0, 1 | 2 | 4 | 8), "bad store size {ctx}");
        }
        Instruction::StoreImm { dst, size, .. } => {
            readable(dst);
            assert!(matches!(size.0, 1 | 2 | 4 | 8), "bad store size {ctx}");
        }
        Instruction::Lddw { dst, .. } => writable(dst),
        Instruction::Ja { .. }
        | Instruction::CallInternal { .. }
        | Instruction::Syscall { .. }
        | Instruction::Exit
        | Instruction::WideSecond => {}
    }
}

#[test]
fn instruction_decode_mutations_fail_closed_no_panic() {
    let seed = 0xdec0_0002u64;
    let mut rng = Rng::new(seed);
    // Opcodes from the implemented subset, to bias towards the
    // accept boundary instead of uniform-random rejection.
    let opcodes: [u8; 40] = [
        0x18, 0x07, 0x0f, 0x17, 0x1f, 0x27, 0x2f, 0x37, 0x3f, 0x47, 0x4f, 0x57, 0x5f, 0x67, 0x6f,
        0x77, 0x7f, 0x87, 0x8f, 0x97, 0x9f, 0xa7, 0xaf, 0xb7, 0xbf, 0xc7, 0xcf, 0x04, 0xd4, 0xdc,
        0x05, 0x15, 0x85, 0x8d, 0x95, 0x61, 0x62, 0x63, 0x7b, 0xdb,
    ];
    // Valid instruction templates across the implemented subset;
    // mutating these explores the accept/reject boundary far better
    // than uniform-random slots (reserved-field checks reject
    // almost all of those).
    let templates: Vec<Vec<u8>> = vec![
        ins(0xb7, 1, 0, 0, 42).to_vec(),                     // mov64 r1, 42
        ins(0x0f, 1, 2, 0, 0).to_vec(),                      // add64 r1, r2
        ins(0x37, 1, 0, 0, 3).to_vec(),                      // div64 r1, 3
        ins(0x87, 1, 0, 0, 0).to_vec(),                      // neg64 r1
        ins(0x9f, 1, 2, 0, 0).to_vec(),                      // mod64 r1, r2
        ins(0x04, 1, 0, 0, 1).to_vec(),                      // add32 r1, 1
        ins(0xd4, 1, 0, 0, 32).to_vec(),                     // to_le r1, 32
        ins(0xdc, 1, 0, 0, 64).to_vec(),                     // to_be r1, 64
        ins(0x05, 0, 0, 1, 0).to_vec(),                      // ja +1
        ins(0x15, 1, 0, 1, 0).to_vec(),                      // jeq r1, 0, +1
        ins(0x1d, 1, 2, 1, 0).to_vec(),                      // jeq r1, r2, +1
        ins(0x16, 1, 0, 1, 0).to_vec(),                      // jeq32 r1, 0, +1
        ins(0x85, 0, 0, 0, 0x2075_59bd_u32 as i32).to_vec(), // call sol_log_
        ins(0x85, 0, 1, 0, 2).to_vec(),                      // call +2 (internal)
        ins(0x8d, 1, 0, 0, 0).to_vec(),                      // callx r1
        ins(0x95, 0, 0, 0, 0).to_vec(),                      // exit
        ins(0x79, 1, 2, 8, 0).to_vec(),                      // ldxdw r1, [r2+8]
        ins(0x71, 1, 2, 0, 0).to_vec(),                      // ldxb r1, [r2]
        ins(0x7a, 1, 0, 8, 7).to_vec(),                      // stdw [r1+8], 7
        ins(0x7b, 1, 2, 8, 0).to_vec(),                      // stxdw [r1+8], r2
        ins(0xdb, 1, 2, 0, 0x01).to_vec(),                   // atomic fetch-add dw
        ins(0xc3, 1, 2, 0, 0x00).to_vec(),                   // atomic add w
        [ins(0x18, 1, 0, 0, 0x1234), ins(0, 0, 0, 0, 0x5678)].concat(), // lddw
    ];
    let (mut ok, mut err) = (0usize, 0usize);
    for iter in 0..12_000usize {
        let bytes: Vec<u8> = match rng.below(4) {
            // Mutated valid template: 0-2 field mutations.
            0 | 1 => {
                let mut bytes = rng.pick(&templates).clone();
                for _ in 0..rng.below(3) {
                    match rng.below(4) {
                        0 => {
                            let i = rng.below(bytes.len());
                            bytes[i] ^= 1 << rng.below(8);
                        }
                        1 => {
                            // Register nibbles at the r9/r10/r11 boundary.
                            let dst = *rng.pick(&[0u8, 1, 5, 9, 10, 11, 15]);
                            let src = *rng.pick(&[0u8, 1, 5, 9, 10, 11, 15]);
                            bytes[1] = (dst & 0x0f) | (src << 4);
                        }
                        2 => {
                            let imm = *rng.pick(&[0i32, 1, -1, 16, 32, 64, i32::MAX, i32::MIN]);
                            bytes[4..8].copy_from_slice(&imm.to_le_bytes());
                        }
                        _ => {
                            let offset = *rng.pick(&[0i16, 1, -1, 8, i16::MAX, i16::MIN]);
                            bytes[2..4].copy_from_slice(&offset.to_le_bytes());
                        }
                    }
                }
                if rng.chance(1, 8) {
                    bytes.truncate(rng.below(bytes.len() + 1));
                }
                bytes
            }
            // Opcode-biased random slot with reserved fields often zeroed.
            2 => {
                let len = *rng.pick(&[8usize, 8, 16, 24]);
                let mut bytes: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
                bytes[0] = *rng.pick(&opcodes);
                let dst = *rng.pick(&[0u8, 1, 5, 9, 10, 11, 15]);
                let src = *rng.pick(&[0u8, 0, 1, 5, 9, 10, 11, 15]);
                bytes[1] = (dst & 0x0f) | (src << 4);
                if rng.chance(3, 4) {
                    bytes[2..4].copy_from_slice(&0i16.to_le_bytes());
                }
                if rng.chance(1, 2) {
                    bytes[4..8].copy_from_slice(&0i32.to_le_bytes());
                }
                bytes
            }
            // Pure random, including truncated lengths.
            _ => {
                let len = *rng.pick(&[0usize, 1, 7, 8, 15, 16, 24]);
                (0..len).map(|_| rng.byte()).collect()
            }
        };
        let ctx = format!("seed={seed:#x} iter={iter} bytes={bytes:02x?}");
        let first = guarded("decode_instruction", seed, iter, || {
            decode_instruction(&bytes)
        });
        let second = guarded("decode_instruction#2", seed, iter, || {
            decode_instruction(&bytes)
        });
        assert_eq!(first, second, "decode diverged {ctx}");
        if bytes.len() < 8 {
            assert_eq!(first, Err(SbpfError::TruncatedInstruction), "{ctx}");
        }
        match first {
            Ok((insn, consumed)) => {
                ok += 1;
                assert!(matches!(consumed, 1 | 2), "consumed={consumed} {ctx}");
                assert_eq!(
                    consumed == 2,
                    matches!(insn, Instruction::Lddw { .. }),
                    "only lddw consumes two slots {ctx}"
                );
                assert_ne!(insn, Instruction::WideSecond, "{ctx}");
                let expected_cost =
                    if matches!(insn, Instruction::Lddw { .. } | Instruction::Atomic { .. }) {
                        2
                    } else {
                        1
                    };
                assert_eq!(insn.compute_cost(), expected_cost, "{ctx}");
                check_decoded_registers(&insn, &ctx);
            }
            Err(_) => err += 1,
        }
    }
    eprintln!("decode fuzz: ok={ok} err={err}");
    assert!(ok > 500, "decode accept path under-exercised ok={ok}");
    assert!(err > 1_000, "decode reject path under-exercised err={err}");
}

// --------------------------------------------------------- memory fuzz

/// Exact independent model of `Memory` semantics.
#[derive(Clone)]
struct ModelRegion {
    base: u64,
    data: Vec<u8>,
    permissions: Permissions,
}

impl ModelRegion {
    fn end(&self) -> u64 {
        self.base + self.data.len() as u64
    }
    fn as_region(&self) -> MemoryRegion {
        MemoryRegion {
            base: self.base,
            data: self.data.clone(),
            permissions: self.permissions,
        }
    }
}

fn model_locate(
    model: &[ModelRegion],
    addr: u64,
    len: usize,
    write: bool,
) -> Result<(usize, usize), SbpfError> {
    // Canonical memory model: guest accesses may be
    // unaligned (the canonical VM translates the address and
    // accesses the bytes; compiled programs emit wide loads at
    // packed instruction-data offsets). Alignment is therefore
    // NOT checked here; bounds and permissions still are, in
    // this order. `MemoryMisaligned` remains in the error enum
    // for compatibility but is never produced by `Memory`.
    for (i, r) in model.iter().enumerate() {
        if addr >= r.base && addr < r.end() {
            let off = (addr - r.base) as usize;
            if off.checked_add(len).is_none_or(|e| e > r.data.len()) {
                return Err(SbpfError::MemoryOutOfBounds { addr, len });
            }
            let allowed = if write {
                r.permissions.writable
            } else {
                r.permissions.readable
            };
            if !allowed {
                return Err(SbpfError::MemoryPermissionDenied { addr, write });
            }
            return Ok((i, off));
        }
    }
    Err(SbpfError::MemoryOutOfBounds { addr, len })
}

fn model_read(model: &[ModelRegion], addr: u64, len: usize) -> Result<u64, SbpfError> {
    if !matches!(len, 1 | 2 | 4 | 8) {
        return Err(SbpfError::InvalidMemoryAccessSize { len });
    }
    let (i, off) = model_locate(model, addr, len, false)?;
    let mut buf = [0u8; 8];
    buf[..len].copy_from_slice(&model[i].data[off..off + len]);
    Ok(u64::from_le_bytes(buf))
}

fn model_write(
    model: &mut [ModelRegion],
    addr: u64,
    len: usize,
    value: u64,
) -> Result<(), SbpfError> {
    if !matches!(len, 1 | 2 | 4 | 8) {
        return Err(SbpfError::InvalidMemoryAccessSize { len });
    }
    let (i, off) = model_locate(model, addr, len, true)?;
    model[i].data[off..off + len].copy_from_slice(&value.to_le_bytes()[..len]);
    Ok(())
}

fn model_read_bytes(model: &[ModelRegion], addr: u64, len: usize) -> Result<Vec<u8>, SbpfError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    for r in model {
        if addr >= r.base && addr < r.end() {
            let off = (addr - r.base) as usize;
            if off.checked_add(len).is_none_or(|e| e > r.data.len()) {
                return Err(SbpfError::MemoryOutOfBounds { addr, len });
            }
            if !r.permissions.readable {
                return Err(SbpfError::MemoryPermissionDenied { addr, write: false });
            }
            return Ok(r.data[off..off + len].to_vec());
        }
    }
    Err(SbpfError::MemoryOutOfBounds { addr, len })
}

#[test]
fn memory_region_mutations_match_exact_model_no_panic() {
    let seed = 0x3e30_0003u64;
    let mut rng = Rng::new(seed);
    let (mut accepted, mut rejected, mut ops_ok, mut ops_err) = (0usize, 0usize, 0usize, 0usize);
    for iter in 0..3_000usize {
        let region_count = rng.below(6);
        let mut input: Vec<MemoryRegion> = Vec::new();
        for _ in 0..region_count {
            let base = *rng.pick(&[
                0u64,
                0x1000,
                DATA_VADDR,
                DATA_VADDR + 64,
                DATA_VADDR + 128,
                DATA_VADDR + 256,
                HEAP_BASE,
                u64::MAX - 7,
                u64::MAX - 1,
                u64::MAX,
            ]);
            let len = *rng.pick(&[0usize, 1, 8, 64, 128, 256]);
            let permissions = Permissions {
                readable: rng.chance(1, 2),
                writable: rng.chance(1, 2),
                executable: rng.chance(1, 4),
            };
            input.push(MemoryRegion {
                base,
                data: (0..len).map(|_| rng.byte()).collect(),
                permissions,
            });
        }
        // Exact construction prediction: overflow first, then
        // duplicate base / pairwise range overlap.
        let expected_err = if input
            .iter()
            .any(|r| r.base.checked_add(r.data.len() as u64).is_none())
        {
            Some(SbpfError::AddressOverflow)
        } else if input.iter().enumerate().any(|(i, a)| {
            input[i + 1..].iter().any(|b| {
                a.base == b.base
                    || ranges_overlap(
                        a.base,
                        a.base + a.data.len() as u64,
                        b.base,
                        b.base + b.data.len() as u64,
                    )
            })
        }) {
            Some(SbpfError::OverlappingMemoryRegions)
        } else {
            None
        };
        let ctx = format!("seed={seed:#x} iter={iter}");
        let built = guarded("Memory::new", seed, iter, || Memory::new(input.clone()));
        let mut memory = match (built, expected_err) {
            (Err(e), Some(expected)) => {
                rejected += 1;
                assert_eq!(e, expected, "construction error mismatch {ctx}");
                continue;
            }
            (Ok(_), Some(expected)) => {
                panic!("Memory::new accepted invalid regions, expected {expected:?} {ctx}")
            }
            (Err(e), None) => panic!("Memory::new rejected valid regions: {e:?} {ctx}"),
            (Ok(memory), None) => memory,
        };
        accepted += 1;
        let mut model: Vec<ModelRegion> = input
            .iter()
            .map(|r| ModelRegion {
                base: r.base,
                data: r.data.clone(),
                permissions: r.permissions,
            })
            .collect();
        model.sort_by_key(|r| r.base);
        let expected_regions: Vec<MemoryRegion> =
            model.iter().map(ModelRegion::as_region).collect();
        assert_eq!(memory.regions(), expected_regions.as_slice(), "{ctx}");

        for op in 0..10usize {
            let addr = if model.is_empty() || rng.chance(1, 4) {
                *rng.pick(&[0u64, 1, DATA_VADDR, HEAP_BASE, u64::MAX - 7, u64::MAX])
            } else {
                let r = rng.pick(&model).clone();
                let delta = *rng.pick(&[-8i64, -1, 0, 1, 7, 8, 63, 64, 255, 256]);
                r.base.wrapping_add(delta as u64)
            };
            let len = *rng.pick(&[0usize, 1, 2, 3, 4, 5, 8, 16, 64, 300]);
            let before: Vec<MemoryRegion> = memory.regions().to_vec();
            let op_ctx = format!("{ctx} op={op} addr={addr:#x} len={len}");
            match rng.below(3) {
                0 => {
                    let expected = model_read(&model, addr, len);
                    let got = guarded("Memory::read", seed, iter, || memory.read(addr, len));
                    assert_eq!(got, expected, "read mismatch {op_ctx}");
                    if got.is_ok() {
                        ops_ok += 1;
                    } else {
                        ops_err += 1;
                        assert_eq!(
                            memory.regions(),
                            before.as_slice(),
                            "failed read mutated {op_ctx}"
                        );
                    }
                }
                1 => {
                    let value = rng.next();
                    let expected = model_write(&mut model, addr, len, value);
                    let got = guarded("Memory::write", seed, iter, || {
                        memory.write(addr, len, value)
                    });
                    assert_eq!(got, expected, "write mismatch {op_ctx}");
                    if got.is_ok() {
                        ops_ok += 1;
                    } else {
                        ops_err += 1;
                        assert_eq!(
                            memory.regions(),
                            before.as_slice(),
                            "failed write mutated memory {op_ctx}"
                        );
                    }
                }
                _ => {
                    let expected = model_read_bytes(&model, addr, len);
                    let got = guarded("Memory::read_bytes", seed, iter, || {
                        memory.read_bytes(addr, len)
                    });
                    assert_eq!(got, expected, "read_bytes mismatch {op_ctx}");
                    if got.is_ok() {
                        ops_ok += 1;
                    } else {
                        ops_err += 1;
                        assert_eq!(
                            memory.regions(),
                            before.as_slice(),
                            "failed read_bytes mutated {op_ctx}"
                        );
                    }
                }
            }
            let expected_regions: Vec<MemoryRegion> =
                model.iter().map(ModelRegion::as_region).collect();
            assert_eq!(
                memory.regions(),
                expected_regions.as_slice(),
                "memory diverged from model {op_ctx}"
            );
        }
    }
    eprintln!(
        "memory fuzz: accepted={accepted} rejected={rejected} ops_ok={ops_ok} ops_err={ops_err}"
    );
    assert!(accepted > 500, "accepted={accepted}");
    assert!(rejected > 500, "rejected={rejected}");
    assert!(ops_ok > 500, "ops_ok={ops_ok}");
    assert!(ops_err > 1_000, "ops_err={ops_err}");
}

// -------------------------------------------------------- syscall fuzz

fn unsupplied_handler() -> BuiltinSyscalls {
    BuiltinSyscalls::new()
}

fn supplied_handler() -> BuiltinSyscalls {
    let mut handler = BuiltinSyscalls::with_clock(ClockSysvar {
        slot: 42,
        epoch_start_timestamp: 1_700_000_000,
        epoch: 7,
        leader_schedule_epoch: 7,
        unix_timestamp: 1_700_000_100,
    });
    handler.set_program_id([3u8; 32]);
    handler.set_rent_sysvar(RentSysvar::default());
    handler.set_epoch_schedule(EpochScheduleSysvar {
        slots_per_epoch: 432_000,
        leader_schedule_slot_offset: 432_000,
        warmup: false,
        first_normal_epoch: 0,
        first_normal_slot: 0,
    });
    handler.set_last_restart_slot(7);
    handler.set_epoch_rewards(EpochRewardsSysvar {
        active: true,
        ..EpochRewardsSysvar::default()
    });
    handler
        .set_epoch_stakes(vec![(VOTE_B, 250), (VOTE_A, 1_000)])
        .unwrap();
    handler.seed_return_data([3u8; 32], b"seeded").unwrap();
    handler
        .set_processed_sibling_instructions(vec![ProcessedSiblingInstruction {
            program_id: [4u8; 32],
            data: vec![1, 2, 3],
            accounts: vec![SiblingAccountMeta {
                pubkey: [5u8; 32],
                is_signer: true,
                is_writable: false,
            }],
        }])
        .unwrap();
    handler.set_stack_height(2);
    handler
}

/// Permissioned scratch: RW data (seeded byte mutations, sometimes
/// truncated so descriptor/meta tables fall off the end), RO,
/// write-only, no-permission, RX and heap regions, shuffled.
fn scratch_memory(rng: &mut Rng) -> Memory {
    let mut data = base_data();
    for _ in 0..rng.below(9) {
        let i = rng.below(data.len());
        data[i] ^= 1 << rng.below(8);
    }
    data.truncate(*rng.pick(&[128usize, 640, 1024, 1024]));
    let pattern =
        |len: usize, mul: usize| -> Vec<u8> { (0..len).map(|i| (i * mul + 3) as u8).collect() };
    let mut regions = vec![
        MemoryRegion {
            base: DATA_VADDR,
            data,
            permissions: Permissions::READ_WRITE,
        },
        MemoryRegion {
            base: RO_VADDR,
            data: pattern(256, 17),
            permissions: Permissions::READ_ONLY,
        },
        MemoryRegion {
            base: WO_VADDR,
            data: pattern(256, 19),
            permissions: Permissions {
                readable: false,
                writable: true,
                executable: false,
            },
        },
        MemoryRegion {
            base: NONE_VADDR,
            data: pattern(64, 23),
            permissions: Permissions {
                readable: false,
                writable: false,
                executable: false,
            },
        },
        MemoryRegion {
            base: RX_VADDR,
            data: pattern(128, 29),
            permissions: Permissions::READ_EXEC,
        },
        MemoryRegion {
            base: HEAP_BASE,
            data: vec![0u8; 512],
            permissions: Permissions::READ_WRITE,
        },
    ];
    for i in (1..regions.len()).rev() {
        let j = rng.below(i + 1);
        regions.swap(i, j);
    }
    Memory::new(regions).unwrap()
}

fn pick_ptr(rng: &mut Rng) -> u64 {
    if rng.chance(1, 16) {
        return rng.next();
    }
    *rng.pick(&[
        0,
        1,
        DATA_VADDR,
        DATA_VADDR + 1,
        DATA_VADDR + 16,
        DATA_VADDR + 32,
        DATA_VADDR + 64,
        DATA_VADDR + 96,
        DATA_VADDR + 128,
        DATA_VADDR + 256,
        DATA_VADDR + 272,
        DATA_VADDR + 304,
        DATA_VADDR + 336,
        DATA_VADDR + 512,
        DATA_VADDR + 640,
        DATA_VADDR + 1008,
        DATA_VADDR + 1024,
        DATA_VADDR + 4096,
        RO_VADDR,
        RO_VADDR + 224,
        RO_VADDR + 256,
        WO_VADDR,
        NONE_VADDR,
        RX_VADDR,
        HEAP_BASE,
        HEAP_BASE + 256,
        HEAP_BASE + 512,
        STACK_BASE,
        INPUT_BASE,
        u64::MAX - 31,
        u64::MAX - 7,
        u64::MAX,
    ])
}

fn pick_len(rng: &mut Rng) -> u64 {
    *rng.pick(&[
        0,
        1,
        2,
        3,
        4,
        8,
        16,
        17,
        32,
        33,
        64,
        128,
        256,
        512,
        1024,
        1025,
        4096,
        16_384,
        65_536,
        1_048_576,
        1_048_577,
        u64::MAX - 1,
        u64::MAX,
    ])
}

fn pick_mixed(rng: &mut Rng) -> u64 {
    match rng.below(3) {
        0 => pick_ptr(rng),
        1 => pick_len(rng),
        _ => *rng.pick(&[0u64, 1, 2, 3, 4, 5, 16, 32, 255]),
    }
}

fn pick_hash(rng: &mut Rng) -> u32 {
    match rng.below(10) {
        0..=6 => *rng.pick(&KNOWN_SYSCALLS),
        7..=8 => {
            // Bit-flipped known hash (may land on another known
            // hash; classification is by membership, not intent).
            let mut hash = *rng.pick(&KNOWN_SYSCALLS);
            for _ in 0..1 + rng.below(3) {
                hash ^= 1u32 << rng.below(32);
            }
            hash
        }
        _ => rng.next() as u32,
    }
}

fn log_accounted_bytes(logs: &[LogEntry]) -> usize {
    logs.iter()
        .map(|entry| match entry {
            LogEntry::Message(bytes) => bytes.len(),
            LogEntry::Values(_) => 40,
            LogEntry::Pubkey(_) => 32,
            LogEntry::Data(slices) => slices.iter().map(Vec::len).sum(),
            LogEntry::ComputeUnitsRemaining(_) => 8,
        })
        .sum()
}

/// Per-hash fail-closed expectations. `supplied` selects the fully
/// supplied template; otherwise nothing was host-supplied and no
/// value may be fabricated.
#[allow(clippy::too_many_arguments)]
fn assert_syscall_specific(
    hash: u32,
    regs: &[u64; 11],
    quote: &Result<u64, SbpfError>,
    result: &Result<u64, SbpfError>,
    memory_before: &Memory,
    memory_after: &Memory,
    supplied: bool,
    ctx: &str,
) {
    let unchanged = memory_before == memory_after;
    if !KNOWN_SYSCALLS.contains(&hash) {
        assert_eq!(*quote, Ok(0), "unknown hash must quote 0 {ctx}");
        assert_eq!(
            *result,
            Err(SbpfError::UnknownSyscall { hash }),
            "unknown hash must fail closed {ctx}"
        );
        assert!(unchanged, "unknown hash mutated memory {ctx}");
        return;
    }
    match hash {
        SYSCALL_ABORT => assert_eq!(*result, Err(SbpfError::GuestAbort), "{ctx}"),
        SYSCALL_SOL_PANIC => assert!(result.is_err(), "sol_panic_ returned Ok {ctx}"),
        SYSCALL_SOL_INVOKE_SIGNED_C | SYSCALL_SOL_INVOKE_SIGNED_RUST => {
            assert_eq!(
                *result,
                Err(SbpfError::UnsupportedCpi { hash }),
                "builtin CPI must fail closed {ctx}"
            );
            assert!(unchanged, "{ctx}");
        }
        SYSCALL_SOL_GET_CLOCK_SYSVAR => {
            if supplied {
                assert_ne!(*result, Err(SbpfError::UnsupportedClockSysvar), "{ctx}");
                if let Ok(v) = result {
                    assert_eq!(*v, 0, "{ctx}");
                }
            } else {
                assert_eq!(*result, Err(SbpfError::UnsupportedClockSysvar), "{ctx}");
                assert!(unchanged, "fabricated clock written {ctx}");
            }
        }
        SYSCALL_SOL_GET_RENT_SYSVAR
        | SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR
        | SYSCALL_SOL_GET_LAST_RESTART_SLOT
        | SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR => {
            if supplied {
                assert!(
                    !matches!(result, Err(SbpfError::UnsupportedSysvar(_))),
                    "{ctx}"
                );
                if let Ok(v) = result {
                    assert_eq!(*v, 0, "{ctx}");
                }
            } else {
                let name = match hash {
                    SYSCALL_SOL_GET_RENT_SYSVAR => "sol_get_rent_sysvar",
                    SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR => "sol_get_epoch_schedule_sysvar",
                    SYSCALL_SOL_GET_LAST_RESTART_SLOT => "sol_get_last_restart_slot",
                    _ => "sol_get_epoch_rewards_sysvar",
                };
                assert_eq!(*result, Err(SbpfError::UnsupportedSysvar(name)), "{ctx}");
                assert!(unchanged, "fabricated sysvar written {ctx}");
            }
        }
        SYSCALL_SOL_REMAINING_COMPUTE_UNITS => assert_eq!(
            *result,
            Err(SbpfError::UnsupportedSyscallContext(
                "sol_remaining_compute_units"
            )),
            "remaining compute fabricated without interpreter context {ctx}"
        ),
        SYSCALL_SOL_LOG_COMPUTE_UNITS => assert_eq!(
            *result,
            Err(SbpfError::UnsupportedSyscallContext(
                "sol_log_compute_units_"
            )),
            "{ctx}"
        ),
        SYSCALL_SOL_GET_EPOCH_STAKE => {
            assert_eq!(*quote, Ok(SYSCALL_COST_GET_EPOCH_STAKE), "{ctx}");
            assert!(unchanged, "epoch stake wrote guest memory {ctx}");
            if supplied {
                assert_ne!(
                    *result,
                    Err(SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake")),
                    "{ctx}"
                );
                if regs[1] == 0 {
                    assert_eq!(*result, Ok(1_250), "supplied total {ctx}");
                } else if let Ok(v) = result {
                    assert!(
                        matches!(v, 0 | 250 | 1_000),
                        "stake {v} not in supplied set {{0,250,1000}} {ctx}"
                    );
                }
            } else {
                assert_eq!(
                    *result,
                    Err(SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake")),
                    "unsupplied epoch stake fabricated a value {ctx}"
                );
            }
        }
        SYSCALL_SOL_GET_STACK_HEIGHT => {
            assert_eq!(*result, Ok(if supplied { 2 } else { 1 }), "{ctx}");
            assert!(unchanged, "{ctx}");
        }
        SYSCALL_SOL_SET_RETURN_DATA => {
            if regs[2] > 1024 {
                assert_eq!(
                    *result,
                    Err(SbpfError::SyscallArgumentTooLarge {
                        syscall: "sol_set_return_data",
                        len: regs[2],
                        max: 1024,
                    }),
                    "{ctx}"
                );
            } else if supplied {
                assert_ne!(*result, Err(SbpfError::ReturnDataProgramIdMissing), "{ctx}");
                if let Ok(v) = result {
                    assert_eq!(*v, 0, "{ctx}");
                }
            } else {
                assert_eq!(
                    *result,
                    Err(SbpfError::ReturnDataProgramIdMissing),
                    "return data stamped with defaulted identity {ctx}"
                );
            }
            assert!(unchanged, "{ctx}");
        }
        SYSCALL_SOL_GET_RETURN_DATA => {
            if regs[2] > 1_048_576 {
                assert_eq!(
                    *result,
                    Err(SbpfError::SyscallArgumentTooLarge {
                        syscall: "sol_get_return_data",
                        len: regs[2],
                        max: 1_048_576,
                    }),
                    "{ctx}"
                );
            } else if supplied {
                if let Ok(v) = result {
                    assert_eq!(*v, 6, "seeded return-data length {ctx}");
                }
            } else {
                assert_eq!(*result, Ok(0), "empty return data must be 0 {ctx}");
                assert!(unchanged, "empty return data stamped a program id {ctx}");
            }
        }
        SYSCALL_SOL_GET_SYSVAR => match result {
            Ok(2) => assert!(unchanged, "unknown/unsupplied sysvar wrote bytes {ctx}"),
            Ok(1) => {
                assert!(supplied, "unsupplied sysvar claimed offset overflow {ctx}");
                assert!(unchanged, "{ctx}");
            }
            Ok(0) => assert!(supplied, "unsupplied sysvar fabricated bytes {ctx}"),
            Ok(v) => panic!("sol_get_sysvar returned {v} {ctx}"),
            Err(_) => {}
        },
        SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION => match result {
            Ok(0) => assert!(unchanged, "sibling not-found wrote bytes {ctx}"),
            Ok(1) => assert!(supplied, "unsupplied sibling fabricated {ctx}"),
            Ok(v) => panic!("sibling syscall returned {v} {ctx}"),
            Err(_) => {}
        },
        SYSCALL_SOL_ALLOC_FREE => {
            let addr = result.as_ref().expect("alloc_free must not error");
            assert!(
                *addr == 0
                    || (*addr >= HEAP_BASE && *addr < HEAP_BASE + 512 && addr.is_multiple_of(8)),
                "alloc returned {addr:#x} outside heap {ctx}"
            );
            assert!(unchanged, "alloc_free wrote guest memory {ctx}");
        }
        SYSCALL_SOL_CURVE_VALIDATE_POINT => {
            if regs[1] != 0 {
                assert_eq!(
                    *result,
                    Err(SbpfError::UnsupportedSyscallContext(
                        "sol_curve_validate_point: unsupported curve_id"
                    )),
                    "{ctx}"
                );
            } else if let Ok(v) = result {
                assert!(matches!(v, 0 | 1), "curve verdict {v} {ctx}");
                assert!(unchanged, "{ctx}");
            }
        }
        // Log / hash / memory / PDA family: success is exactly 0.
        _ => {
            if let Ok(v) = result {
                assert_eq!(*v, 0, "hash={hash:#x} returned {v} {ctx}");
            }
        }
    }
}

struct SyscallOutcome {
    quote: Result<u64, SbpfError>,
    result: Result<u64, SbpfError>,
    memory: Memory,
    logs: Vec<LogEntry>,
    return_data: Option<([u8; 32], Vec<u8>)>,
}

fn run_syscall_case(
    hash: u32,
    regs_in: [u64; 11],
    memory_in: &Memory,
    template: &BuiltinSyscalls,
    supplied: bool,
    seed: u64,
    iter: usize,
) -> SyscallOutcome {
    let ctx =
        format!("seed={seed:#x} iter={iter} hash={hash:#x} regs={regs_in:?} supplied={supplied}");
    let mut handler = template.clone();
    let mut memory = memory_in.clone();
    let mut regs = regs_in;
    let quote = guarded("syscall_compute_cost", seed, iter, || {
        handler.syscall_compute_cost(hash, &regs, &memory)
    });
    let quote2 = guarded("syscall_compute_cost#2", seed, iter, || {
        handler.syscall_compute_cost(hash, &regs, &memory)
    });
    assert_eq!(quote, quote2, "quote diverged {ctx}");
    assert_eq!(memory, *memory_in, "quote mutated memory {ctx}");
    assert!(handler.logs().is_empty(), "quote logged {ctx}");
    let result = guarded("syscall", seed, iter, || {
        handler.syscall(hash, &mut regs, &mut memory)
    });
    assert_eq!(regs, regs_in, "dispatch mutated register file {ctx}");
    if let Err(e) = &quote {
        assert_eq!(
            result,
            Err(e.clone()),
            "quote error must reproduce at dispatch {ctx}"
        );
    }
    if result.is_err() {
        assert_eq!(
            memory, *memory_in,
            "failed syscall partially mutated memory {ctx}"
        );
        assert!(handler.logs().is_empty(), "failed syscall logged {ctx}");
        assert_eq!(
            handler.return_data(),
            template.return_data(),
            "failed syscall changed return-data slot {ctx}"
        );
    }
    // Success may only change writable regions; shape is immutable.
    assert_eq!(memory.regions().len(), memory_in.regions().len(), "{ctx}");
    for (after, before) in memory.regions().iter().zip(memory_in.regions()) {
        assert_eq!(after.base, before.base, "{ctx}");
        assert_eq!(after.permissions, before.permissions, "{ctx}");
        assert_eq!(after.data.len(), before.data.len(), "{ctx}");
        if !before.permissions.writable {
            assert_eq!(after.data, before.data, "non-writable region changed {ctx}");
        }
    }
    assert!(handler.logs().len() <= MAX_LOG_ENTRIES, "{ctx}");
    assert!(
        log_accounted_bytes(handler.logs()) <= MAX_LOG_TOTAL_BYTES,
        "log capture over cap {ctx}"
    );
    // Host-supplied context is never invented or lost by a guest call.
    if supplied {
        assert_eq!(handler.epoch_total_stake(), Some(1_250), "{ctx}");
        assert!(handler.clock().is_some(), "{ctx}");
        assert_eq!(handler.program_id(), Some([3u8; 32]), "{ctx}");
    } else {
        assert_eq!(handler.epoch_stakes(), None, "{ctx}");
        assert_eq!(handler.epoch_total_stake(), None, "{ctx}");
        assert!(handler.clock().is_none(), "{ctx}");
        assert_eq!(handler.program_id(), None, "{ctx}");
        assert_eq!(handler.return_data(), None, "{ctx}");
    }
    assert_syscall_specific(
        hash, &regs_in, &quote, &result, memory_in, &memory, supplied, &ctx,
    );
    SyscallOutcome {
        quote,
        result,
        memory,
        logs: handler.logs().to_vec(),
        return_data: handler.return_data().map(|(id, data)| (*id, data.to_vec())),
    }
}

#[test]
fn syscall_mutations_fail_closed_no_panic() {
    let seed = 0x515c_0004u64;
    let mut rng = Rng::new(seed);
    let (mut ok, mut err, mut unknown, mut supplied_cases) = (0usize, 0usize, 0usize, 0usize);
    for iter in 0..6_000usize {
        let hash = pick_hash(&mut rng);
        let mut regs = [0u64; 11];
        regs[1] = pick_ptr(&mut rng);
        regs[2] = pick_mixed(&mut rng);
        regs[3] = pick_mixed(&mut rng);
        regs[4] = pick_mixed(&mut rng);
        regs[5] = pick_mixed(&mut rng);
        // Occasionally aim descriptor syscalls at the real table and
        // sibling/return-data outputs at their exact-match buffers.
        if rng.chance(1, 4) {
            regs[1] = DATA_VADDR + 512;
            regs[2] = *rng.pick(&[0u64, 1, 2, 3, 4]);
        }
        if rng.chance(1, 8) {
            regs[2] = DATA_VADDR + 256;
            regs[3] = DATA_VADDR + 272;
            regs[4] = DATA_VADDR + 304;
            regs[5] = DATA_VADDR + 336;
        }
        let memory = scratch_memory(&mut rng);
        let supplied = iter % 3 == 0;
        if supplied {
            supplied_cases += 1;
        }
        let template = if supplied {
            supplied_handler()
        } else {
            unsupplied_handler()
        };
        let first = run_syscall_case(hash, regs, &memory, &template, supplied, seed, iter);
        let second = run_syscall_case(hash, regs, &memory, &template, supplied, seed, iter);
        assert_eq!(
            first.quote, second.quote,
            "quote nondeterministic iter={iter}"
        );
        assert_eq!(
            first.result, second.result,
            "result nondeterministic iter={iter}"
        );
        assert_eq!(
            first.memory, second.memory,
            "memory nondeterministic iter={iter}"
        );
        assert_eq!(first.logs, second.logs, "logs nondeterministic iter={iter}");
        assert_eq!(
            first.return_data, second.return_data,
            "return data nondeterministic iter={iter}"
        );
        if KNOWN_SYSCALLS.contains(&hash) {
            if first.result.is_ok() {
                ok += 1;
            } else {
                err += 1;
            }
        } else {
            unknown += 1;
            err += 1;
        }
    }
    eprintln!("syscall fuzz: ok={ok} err={err} unknown={unknown} supplied={supplied_cases}/6000");
    assert!(ok > 200, "syscall success path under-exercised ok={ok}");
    assert!(err > 1_000, "syscall reject path under-exercised err={err}");
    assert!(
        unknown > 200,
        "unknown-hash path under-exercised unknown={unknown}"
    );
}

// ---------------------------------------------- guest syscall-hash fuzz

fn guest_syscall_program(hash: u32, r1: u64, args: [i32; 4]) -> Program {
    let text = vec![
        ins(0x18, 1, 0, 0, r1 as u32 as i32), // lddw r1, ptr
        ins(0x00, 0, 0, 0, (r1 >> 32) as u32 as i32),
        ins(0xb7, 2, 0, 0, args[0]), // mov64 r2..r5, imm32 (sign-extended)
        ins(0xb7, 3, 0, 0, args[1]),
        ins(0xb7, 4, 0, 0, args[2]),
        ins(0xb7, 5, 0, 0, args[3]),
        ins(0x85, 0, 0, 0, hash as i32), // call <hash>
        ins(0x95, 0, 0, 0, 0),           // exit
    ];
    Program::from_elf(&make_elf(&text, &base_data())).unwrap()
}

#[test]
fn guest_syscall_hash_mutations_fail_closed_no_panic() {
    let seed = 0x9e57_0005u64;
    let mut rng = Rng::new(seed);
    let config = Config {
        compute_limit: 10_000_000,
        ..small_config(false)
    };
    let template = unsupplied_handler();
    let (mut ok, mut err, mut unknown) = (0usize, 0usize, 0usize);
    for iter in 0..512usize {
        let hash = pick_hash(&mut rng);
        let r1 = *rng.pick(&[
            0,
            DATA_VADDR,
            DATA_VADDR + 32,
            DATA_VADDR + 64,
            DATA_VADDR + 256,
            DATA_VADDR + 512,
            DATA_VADDR + 1008,
            DATA_VADDR + 1024,
            HEAP_BASE,
            STACK_BASE + 2048,
            INPUT_BASE,
            u64::MAX - 31,
            u64::MAX,
        ]);
        let imm = |rng: &mut Rng| -> i32 {
            *rng.pick(&[
                0,
                1,
                2,
                3,
                4,
                8,
                16,
                32,
                64,
                256,
                1024,
                1025,
                65_536,
                1_048_576,
                1_048_577,
                -1,
                i32::MAX,
                i32::MIN,
            ])
        };
        let args = [imm(&mut rng), imm(&mut rng), imm(&mut rng), imm(&mut rng)];
        let program = guest_syscall_program(hash, r1, args);
        let input: Vec<u8> = (0..64).map(|_| rng.byte()).collect();
        let (report, handler) = run_twice(&program, &input, &config, &template, seed, iter);
        let ctx = format!("seed={seed:#x} iter={iter} hash={hash:#x} r1={r1:#x} args={args:?}");
        assert_eq!(handler.epoch_stakes(), None, "{ctx}");
        assert!(handler.clock().is_none(), "{ctx}");
        // Straight-line guest: lddw(2) + 4 mov + call slot = 7 model
        // units before the syscall quote; exit adds 1 on success.
        if !KNOWN_SYSCALLS.contains(&hash) {
            unknown += 1;
            err += 1;
            assert_eq!(
                report.result.unwrap_err(),
                SbpfError::UnknownSyscall { hash },
                "{ctx}"
            );
            assert_eq!(report.compute_used, 7, "unknown hash charged a quote {ctx}");
            continue;
        }
        match &report.result {
            Ok(outcome) => {
                ok += 1;
                match hash {
                    SYSCALL_SOL_GET_STACK_HEIGHT => {
                        assert_eq!(outcome.return_value, 1, "{ctx}")
                    }
                    SYSCALL_SOL_GET_RETURN_DATA | SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION => {
                        assert_eq!(outcome.return_value, 0, "{ctx}")
                    }
                    SYSCALL_SOL_GET_SYSVAR => {
                        assert_eq!(outcome.return_value, 2, "unsupplied sysvar {ctx}")
                    }
                    SYSCALL_SOL_ALLOC_FREE => assert!(
                        outcome.return_value == 0
                            || (outcome.return_value >= HEAP_BASE
                                && outcome.return_value < HEAP_BASE + 4096
                                && outcome.return_value.is_multiple_of(8)),
                        "alloc outside heap {ctx}"
                    ),
                    SYSCALL_SOL_CURVE_VALIDATE_POINT => {
                        assert!(matches!(outcome.return_value, 0 | 1), "{ctx}")
                    }
                    // In guest context the interpreter itself
                    // supplies remaining compute (unlike direct
                    // dispatch): limit - (7 setup + 10 quote).
                    SYSCALL_SOL_REMAINING_COMPUTE_UNITS => {
                        assert_eq!(outcome.return_value, 10_000_000 - 17, "{ctx}");
                        assert_eq!(report.compute_used, 18, "{ctx}");
                    }
                    SYSCALL_SOL_LOG_COMPUTE_UNITS => {
                        // Quote is 100 here, not the runtime-query 10.
                        assert_eq!(outcome.return_value, 0, "{ctx}");
                        assert_eq!(
                            outcome.logs,
                            vec![LogEntry::ComputeUnitsRemaining(10_000_000 - 107)],
                            "{ctx}"
                        );
                        assert_eq!(report.compute_used, 108, "{ctx}");
                    }
                    SYSCALL_SOL_GET_EPOCH_STAKE
                    | SYSCALL_SOL_GET_CLOCK_SYSVAR
                    | SYSCALL_SOL_GET_RENT_SYSVAR
                    | SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR
                    | SYSCALL_SOL_GET_LAST_RESTART_SLOT
                    | SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR
                    | SYSCALL_SOL_INVOKE_SIGNED_C
                    | SYSCALL_SOL_INVOKE_SIGNED_RUST
                    | SYSCALL_ABORT
                    | SYSCALL_SOL_PANIC
                    | SYSCALL_SOL_SET_RETURN_DATA => {
                        panic!("unsupplied-context syscall {hash:#x} succeeded {ctx}")
                    }
                    _ => assert_eq!(outcome.return_value, 0, "{ctx}"),
                }
            }
            Err(e) => {
                err += 1;
                match hash {
                    SYSCALL_SOL_GET_EPOCH_STAKE => {
                        assert_eq!(
                            *e,
                            SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake"),
                            "{ctx}"
                        );
                        assert_eq!(
                            report.compute_used,
                            7 + SYSCALL_COST_GET_EPOCH_STAKE,
                            "{ctx}"
                        );
                    }
                    SYSCALL_SOL_GET_CLOCK_SYSVAR => {
                        assert_eq!(*e, SbpfError::UnsupportedClockSysvar, "{ctx}")
                    }
                    SYSCALL_SOL_INVOKE_SIGNED_C | SYSCALL_SOL_INVOKE_SIGNED_RUST => {
                        assert_eq!(*e, SbpfError::UnsupportedCpi { hash }, "{ctx}")
                    }
                    SYSCALL_ABORT => assert_eq!(*e, SbpfError::GuestAbort, "{ctx}"),
                    // Interpreter supplies remaining compute in
                    // guest context; these must not fail closed here.
                    SYSCALL_SOL_REMAINING_COMPUTE_UNITS | SYSCALL_SOL_LOG_COMPUTE_UNITS => {
                        panic!("remaining-compute syscall failed in guest context: {e:?} {ctx}")
                    }
                    SYSCALL_SOL_SET_RETURN_DATA => {
                        // r2 is the sign-extended length immediate.
                        if (args[0] as i64 as u64) > 1024 {
                            assert!(
                                matches!(e, SbpfError::SyscallArgumentTooLarge { .. }),
                                "{ctx}: {e:?}"
                            );
                        } else {
                            assert_eq!(*e, SbpfError::ReturnDataProgramIdMissing, "{ctx}");
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    eprintln!("guest syscall fuzz: ok={ok} err={err} unknown={unknown}");
    assert!(ok > 20, "guest success path under-exercised ok={ok}");
    assert!(err > 100, "guest reject path under-exercised err={err}");
    assert!(
        unknown > 20,
        "guest unknown path under-exercised unknown={unknown}"
    );
}

// ------------------------------------------- epoch stake: never invented

fn regs_with(args: [u64; 5]) -> [u64; 11] {
    let mut regs = [0u64; 11];
    regs[1..6].copy_from_slice(&args);
    regs
}

#[test]
fn epoch_stake_unsupplied_seeded_never_fabricated() {
    let seed = 0xe90c_0006u64;
    let mut rng = Rng::new(seed);
    // Direct dispatch: every pointer shape, register mutation and
    // memory shape must yield the one explicit context error. In
    // particular a bad pointer must not mask it, and the null
    // (total) form must not become a fabricated 0.
    for iter in 0..512usize {
        let ptr = pick_ptr(&mut rng);
        let args = [ptr, rng.next(), rng.next(), rng.next(), rng.next()];
        let mut memory = match iter % 5 {
            0 => scratch_memory(&mut rng),
            1 => Memory::new(vec![]).unwrap(),
            2 => Memory::new(vec![MemoryRegion {
                base: DATA_VADDR,
                data: VOTE_A.to_vec(),
                permissions: Permissions {
                    readable: false,
                    writable: true,
                    executable: false,
                },
            }])
            .unwrap(),
            3 => Memory::new(vec![MemoryRegion {
                base: DATA_VADDR,
                data: VOTE_A[..31].to_vec(),
                permissions: Permissions::READ_WRITE,
            }])
            .unwrap(),
            _ => Memory::new(vec![MemoryRegion {
                base: DATA_VADDR,
                data: VOTE_A.to_vec(),
                permissions: Permissions::READ_ONLY,
            }])
            .unwrap(),
        };
        let before = memory.clone();
        let mut handler = BuiltinSyscalls::new();
        let mut regs = regs_with(args);
        let quote = guarded("epoch stake quote", seed, iter, || {
            handler.syscall_compute_cost(SYSCALL_SOL_GET_EPOCH_STAKE, &regs, &memory)
        });
        assert_eq!(quote, Ok(SYSCALL_COST_GET_EPOCH_STAKE), "iter={iter}");
        let result = guarded("epoch stake dispatch", seed, iter, || {
            handler.syscall(SYSCALL_SOL_GET_EPOCH_STAKE, &mut regs, &mut memory)
        });
        assert_eq!(
            result,
            Err(SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake")),
            "unsupplied epoch stake fabricated/masked ptr={ptr:#x} iter={iter}"
        );
        assert_eq!(memory, before, "iter={iter}");
        assert_eq!(handler.epoch_stakes(), None, "iter={iter}");
        assert_eq!(handler.epoch_total_stake(), None, "iter={iter}");
    }

    // Guest runs: mutated r1 (null, vote pointer, wild) and r2..r5.
    let config = Config {
        compute_limit: 10_000,
        ..small_config(false)
    };
    for iter in 0..128usize {
        let ptr = pick_ptr(&mut rng);
        let args = [
            rng.next() as u32 as i32,
            rng.next() as u32 as i32,
            rng.next() as u32 as i32,
            rng.next() as u32 as i32,
        ];
        let program = guest_syscall_program(SYSCALL_SOL_GET_EPOCH_STAKE, ptr, args);
        let (report, handler) = run_twice(
            &program,
            &[],
            &config,
            &BuiltinSyscalls::new(),
            seed,
            10_000 + iter,
        );
        assert_eq!(
            report.result.unwrap_err(),
            SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake"),
            "guest unsupplied epoch stake ptr={ptr:#x} iter={iter}"
        );
        assert_eq!(
            report.compute_used,
            7 + SYSCALL_COST_GET_EPOCH_STAKE,
            "iter={iter}"
        );
        assert_eq!(handler.epoch_stakes(), None, "iter={iter}");
    }

    // CPI handler: same fail-closed contract through delegation.
    for iter in 0..64usize {
        let ptr = pick_ptr(&mut rng);
        let engine = CpiEngine::new(AccountMap::new(), 4).unwrap();
        let frame = CpiFrame::new([200u8; 32], vec![]).unwrap();
        let mut handler = CpiSyscalls::new(frame, engine, SharedComputeBudget::new(1_000_000));
        let mut memory = scratch_memory(&mut rng);
        let before = memory.clone();
        let mut regs = regs_with([ptr, rng.next(), 0, 0, 0]);
        let result = guarded("cpi epoch stake", seed, iter, || {
            handler.syscall(SYSCALL_SOL_GET_EPOCH_STAKE, &mut regs, &mut memory)
        });
        assert_eq!(
            result,
            Err(SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake")),
            "CPI unsupplied epoch stake ptr={ptr:#x} iter={iter}"
        );
        assert_eq!(memory, before, "iter={iter}");
    }
}

#[test]
fn epoch_stake_setter_rejections_and_supplied_model_seeded() {
    let seed = 0xe90c_0007u64;
    let mut rng = Rng::new(seed);

    // A rejected first supply leaves the handler unsupplied: the
    // syscall still fails closed instead of serving partial state.
    for iter in 0..64usize {
        let stake = rng.next();
        let invalid: Vec<([u8; 32], u64)> = match iter % 3 {
            0 => vec![(VOTE_A, stake), (VOTE_A, rng.next())], // duplicate
            1 => vec![(VOTE_A, u64::MAX), (VOTE_B, 1 + rng.below(1000) as u64)], // overflow
            _ => (0..=MAX_EPOCH_STAKE_VOTE_ACCOUNTS as u64)
                .map(|i| {
                    let mut account = [0u8; 32];
                    account[0..8].copy_from_slice(&i.to_le_bytes());
                    (account, 1)
                })
                .collect(), // over cap
        };
        let mut handler = BuiltinSyscalls::new();
        let rejected = guarded("set_epoch_stakes invalid", seed, iter, || {
            handler.set_epoch_stakes(invalid)
        });
        assert!(rejected.is_err(), "invalid stakes accepted iter={iter}");
        assert_eq!(
            handler.epoch_stakes(),
            None,
            "partial supply stored iter={iter}"
        );
        assert_eq!(handler.epoch_total_stake(), None, "iter={iter}");
        let mut memory = scratch_memory(&mut rng);
        let mut regs = regs_with([0, 0, 0, 0, 0]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_GET_EPOCH_STAKE, &mut regs, &mut memory),
            Err(SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake")),
            "iter={iter}"
        );
    }

    // Supplied model: seeded unique vote accounts (first byte is
    // the index, so uniqueness is structural), shuffled input.
    for iter in 0..256usize {
        let count = rng.below(9);
        let mut pairs: Vec<([u8; 32], u64)> = (0..count)
            .map(|i| {
                let mut account = [0u8; 32];
                account[0] = i as u8;
                for byte in &mut account[1..] {
                    *byte = rng.byte();
                }
                (account, rng.next() % 1_000_000_000_000)
            })
            .collect();
        let expected_total: u64 = pairs.iter().map(|(_, stake)| *stake).sum();
        let mut shuffled = pairs.clone();
        for i in (1..shuffled.len()).rev() {
            let j = rng.below(i + 1);
            shuffled.swap(i, j);
        }
        pairs.sort_by_key(|(account, _)| *account);
        let mut handler = BuiltinSyscalls::new();
        guarded("set_epoch_stakes", seed, iter, || {
            handler.set_epoch_stakes(shuffled).unwrap()
        });
        assert_eq!(
            handler.epoch_stakes(),
            Some(pairs.as_slice()),
            "stored stakes not sorted/exact iter={iter}"
        );
        assert_eq!(
            handler.epoch_total_stake(),
            Some(expected_total),
            "iter={iter}"
        );
        // Total via null pointer; per-vote and absent lookups.
        let mut memory = scratch_memory(&mut rng);
        let mut regs = regs_with([0, rng.next(), 0, 0, 0]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_GET_EPOCH_STAKE, &mut regs, &mut memory),
            Ok(expected_total),
            "iter={iter}"
        );
        for (account, stake) in &pairs {
            let mut mem = Memory::new(vec![MemoryRegion {
                base: DATA_VADDR,
                data: account.to_vec(),
                permissions: Permissions::READ_ONLY,
            }])
            .unwrap();
            let mut regs = regs_with([DATA_VADDR, 0, 0, 0, 0]);
            assert_eq!(
                handler.syscall(SYSCALL_SOL_GET_EPOCH_STAKE, &mut regs, &mut mem),
                Ok(*stake),
                "iter={iter}"
            );
        }
        // Absent account is canonical 0 only because a set was
        // supplied; a bad pointer is an error, never 0.
        let absent = [250u8; 32];
        let mut mem = Memory::new(vec![MemoryRegion {
            base: DATA_VADDR,
            data: absent.to_vec(),
            permissions: Permissions::READ_ONLY,
        }])
        .unwrap();
        let mut regs = regs_with([DATA_VADDR, 0, 0, 0, 0]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_GET_EPOCH_STAKE, &mut regs, &mut mem),
            Ok(0),
            "iter={iter}"
        );
        for bad_ptr in [DATA_VADDR + 1, DATA_VADDR + 4096, u64::MAX - 31] {
            let mut regs = regs_with([bad_ptr, 0, 0, 0, 0]);
            let result = handler.syscall(SYSCALL_SOL_GET_EPOCH_STAKE, &mut regs, &mut mem);
            assert!(
                matches!(
                    result,
                    Err(SbpfError::MemoryOutOfBounds { .. })
                        | Err(SbpfError::MemoryPermissionDenied { .. })
                ),
                "bad vote pointer {bad_ptr:#x} gave {result:?} iter={iter}"
            );
        }
        // A rejected replacement keeps the supplied set exactly.
        let duplicate = if pairs.is_empty() {
            vec![(VOTE_A, 1), (VOTE_A, 2)]
        } else {
            vec![pairs[0], pairs[0]]
        };
        assert!(handler.set_epoch_stakes(duplicate).is_err(), "iter={iter}");
        assert_eq!(
            handler.epoch_total_stake(),
            Some(expected_total),
            "iter={iter}"
        );
    }

    // Boundary contrast: supplied-empty and supplied-MAX are real
    // host assertions, distinct from unsupplied.
    let mut handler = BuiltinSyscalls::new();
    handler.set_epoch_stakes(vec![]).unwrap();
    assert_eq!(handler.epoch_total_stake(), Some(0));
    handler.set_epoch_stakes(vec![(VOTE_A, u64::MAX)]).unwrap();
    assert_eq!(handler.epoch_total_stake(), Some(u64::MAX));
    let mut memory = scratch_memory(&mut rng);
    let mut regs = regs_with([0, 0, 0, 0, 0]);
    assert_eq!(
        handler.syscall(SYSCALL_SOL_GET_EPOCH_STAKE, &mut regs, &mut memory),
        Ok(u64::MAX)
    );
}
